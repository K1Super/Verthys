/*
 * test_quota_state.c — 持久配额桶
 *
 * 覆盖窗口边界、扣减原子性、查询不消耗、重启持久化、损坏失败关闭、
 * 用户隔离与时钟回拨。
 */
#include "test_common.h"
#include "quota_state.h"
#include "service_util.h"

#include <string.h>

#define VTY_QS_TEST_FILE L"quota_state.bin"

static uint8_t g_key[32];
static wchar_t g_dir[VTY_PATH_MAX];
static VtyQuotaState g_state;

static int quota_setup(void)
{
    size_t i;

    for (i = 0; i < 32u; i++) {
        g_key[i] = (uint8_t)(i * 11u + 0x5Au);
    }
    if (test_make_temp_dir(g_dir, VTY_PATH_MAX) != 0) return -1;
    if (vty_quota_state_init(&g_state, g_dir, g_key, 0) != 0) return -1;
    return vty_quota_state_load(&g_state);
}

static void quota_teardown(void)
{
    vty_quota_state_destroy(&g_state);
    test_remove_tree(g_dir);
}

static void fill_hash(uint8_t hash[VTY_QUOTA_SID_BYTES], uint8_t seed)
{
    size_t i;
    for (i = 0; i < VTY_QUOTA_SID_BYTES; i++) {
        hash[i] = (uint8_t)(seed + (uint8_t)i);
    }
}

static void test_export_window(void)
{
    VtyQuotaDecision d;
    uint8_t sid[VTY_QUOTA_SID_BYTES];
    const uint64_t t0 = 1000000ULL;
    int i;

    printf("[ Q1 ] export_starts 3 per hour, 4th locked\n");
    if (quota_setup() != 0) {
        CHECK(0);
        return;
    }
    fill_hash(sid, 0x10u);

    CHECK_EQ_INT(vty_quota_state_take_at(
                     &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 0u, sid, t0,
                     &d),
                 0);
    CHECK_EQ_INT(d.status, VTY_SVC_STATUS_OK);
    CHECK_EQ_U64(d.remaining, 3u);

    for (i = 0; i < 3; i++) {
        CHECK_EQ_INT(vty_quota_state_take_at(
                         &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 1u, sid,
                         t0, &d),
                     0);
        CHECK_EQ_INT(d.status, VTY_SVC_STATUS_OK);
        CHECK_EQ_U64(d.remaining, 2u - (uint32_t)i);
    }

    CHECK_EQ_INT(vty_quota_state_take_at(
                     &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 1u, sid, t0,
                     &d),
                 0);
    CHECK_EQ_INT(d.status, VTY_SVC_STATUS_LOCKED);
    CHECK_EQ_U64(d.remaining, 0u);
    CHECK_EQ_U64(d.retry_after_sec, VTY_QUOTA_EXPORT_STARTS_WINDOW_SEC);

    CHECK_EQ_INT(vty_quota_state_take_at(
                     &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 0u, sid, t0,
                     &d),
                 0);
    CHECK_EQ_INT(d.status, VTY_SVC_STATUS_LOCKED);

    CHECK_EQ_INT(vty_quota_state_take_at(
                     &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 1u, sid,
                     t0 + VTY_QUOTA_EXPORT_STARTS_WINDOW_SEC - 1u, &d),
                 0);
    CHECK_EQ_INT(d.status, VTY_SVC_STATUS_LOCKED);

    CHECK_EQ_INT(vty_quota_state_take_at(
                     &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 1u, sid,
                     t0 + VTY_QUOTA_EXPORT_STARTS_WINDOW_SEC, &d),
                 0);
    CHECK_EQ_INT(d.status, VTY_SVC_STATUS_OK);
    CHECK_EQ_U64(d.remaining, 2u);
    quota_teardown();
}

static void test_unlock_window(void)
{
    VtyQuotaDecision d;
    uint8_t sid[VTY_QUOTA_SID_BYTES];
    const uint64_t t0 = 2000000ULL;
    int i;

    printf("[ Q2 ] unlock_failures 5 per minute, 6th locked\n");
    if (quota_setup() != 0) {
        CHECK(0);
        return;
    }
    fill_hash(sid, 0x20u);
    for (i = 0; i < 5; i++) {
        CHECK_EQ_INT(vty_quota_state_take_at(
                         &g_state, VTY_SVC_QUOTA_KIND_UNLOCK_FAILURES, 1u, sid,
                         t0 + (uint64_t)i, &d),
                     0);
        CHECK_EQ_INT(d.status, VTY_SVC_STATUS_OK);
    }
    CHECK_EQ_INT(vty_quota_state_take_at(
                     &g_state, VTY_SVC_QUOTA_KIND_UNLOCK_FAILURES, 1u, sid,
                     t0 + 10u, &d),
                 0);
    CHECK_EQ_INT(d.status, VTY_SVC_STATUS_LOCKED);
    CHECK_EQ_U64(d.retry_after_sec, VTY_QUOTA_UNLOCK_FAILURES_WINDOW_SEC - 10u);

    CHECK_EQ_INT(vty_quota_state_take_at(
                     &g_state, VTY_SVC_QUOTA_KIND_UNLOCK_FAILURES, 1u, sid,
                     t0 + VTY_QUOTA_UNLOCK_FAILURES_WINDOW_SEC, &d),
                 0);
    CHECK_EQ_INT(d.status, VTY_SVC_STATUS_OK);
    quota_teardown();
}

static void test_query_and_amount(void)
{
    VtyQuotaDecision d;
    uint8_t sid[VTY_QUOTA_SID_BYTES];
    const uint64_t t0 = 3000000ULL;

    printf("[ Q3 ] query does not consume; multi-amount is atomic\n");
    if (quota_setup() != 0) {
        CHECK(0);
        return;
    }
    fill_hash(sid, 0x30u);

    CHECK_EQ_INT(vty_quota_state_take_at(
                     &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 0u, sid, t0,
                     &d),
                 0);
    CHECK_EQ_INT(d.status, VTY_SVC_STATUS_OK);
    CHECK_EQ_U64(d.remaining, 3u);
    CHECK_EQ_INT(vty_quota_state_take_at(
                     &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 0u, sid, t0,
                     &d),
                 0);
    CHECK_EQ_U64(d.remaining, 3u);

    CHECK_EQ_INT(vty_quota_state_take_at(
                     &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 2u, sid, t0,
                     &d),
                 0);
    CHECK_EQ_INT(d.status, VTY_SVC_STATUS_OK);
    CHECK_EQ_U64(d.remaining, 1u);

    CHECK_EQ_INT(vty_quota_state_take_at(
                     &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 2u, sid, t0,
                     &d),
                 0);
    CHECK_EQ_INT(d.status, VTY_SVC_STATUS_LOCKED);
    CHECK_EQ_INT(vty_quota_state_take_at(
                     &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 0u, sid, t0,
                     &d),
                 0);
    CHECK_EQ_U64(d.remaining, 1u);
    quota_teardown();
}

static void test_restart_persistence(void)
{
    VtyQuotaDecision d;
    uint8_t sid[VTY_QUOTA_SID_BYTES];
    const uint64_t t0 = 4000000ULL;
    int i;

    printf("[ Q4 ] counts survive restart\n");
    if (quota_setup() != 0) {
        CHECK(0);
        return;
    }
    fill_hash(sid, 0x40u);
    for (i = 0; i < 3; i++) {
        CHECK_EQ_INT(vty_quota_state_take_at(
                         &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 1u, sid,
                         t0, &d),
                     0);
        CHECK_EQ_INT(d.status, VTY_SVC_STATUS_OK);
    }
    vty_quota_state_destroy(&g_state);
    CHECK_EQ_INT(vty_quota_state_init(&g_state, g_dir, g_key, 0), 0);
    CHECK_EQ_INT(vty_quota_state_load(&g_state), 0);
    CHECK_EQ_INT(vty_quota_state_take_at(
                     &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 0u, sid, t0,
                     &d),
                 0);
    CHECK_EQ_INT(d.status, VTY_SVC_STATUS_LOCKED);
    CHECK_EQ_INT(vty_quota_state_take_at(
                     &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 1u, sid,
                     t0 + 1u, &d),
                 0);
    CHECK_EQ_INT(d.status, VTY_SVC_STATUS_LOCKED);
    quota_teardown();
}

static void test_corrupt_fail_closed(void)
{
    VtyQuotaDecision d;
    uint8_t sid[VTY_QUOTA_SID_BYTES];
    wchar_t path[VTY_PATH_MAX];
    HANDLE file;
    DWORD written = 0;
    const uint8_t garbage[64] = {0x56u, 0x54u, 0x51u, 0x53u};

    printf("[ Q5 ] corrupted state fails closed\n");
    if (quota_setup() != 0) {
        CHECK(0);
        return;
    }
    fill_hash(sid, 0x50u);
    CHECK_EQ_INT(vty_path_join(path, VTY_PATH_MAX, g_dir, VTY_QS_TEST_FILE), 0);
    file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    if (file != INVALID_HANDLE_VALUE) {
        CHECK(WriteFile(file, garbage, (DWORD)sizeof(garbage), &written, NULL));
        CloseHandle(file);
    }
    vty_quota_state_destroy(&g_state);
    CHECK_EQ_INT(vty_quota_state_init(&g_state, g_dir, g_key, 0), 0);
    CHECK_EQ_INT(vty_quota_state_load(&g_state), 0);
    CHECK_EQ_INT(vty_quota_state_take_at(
                     &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 0u, sid,
                     5000000ULL, &d),
                 0);
    CHECK_EQ_INT(d.status, VTY_SVC_STATUS_INTERNAL);
    quota_teardown();
}

static void test_sid_isolation(void)
{
    VtyQuotaDecision d;
    uint8_t sid_a[VTY_QUOTA_SID_BYTES];
    uint8_t sid_b[VTY_QUOTA_SID_BYTES];
    const uint64_t t0 = 6000000ULL;
    int i;

    printf("[ Q6 ] quotas are isolated per SID\n");
    if (quota_setup() != 0) {
        CHECK(0);
        return;
    }
    fill_hash(sid_a, 0x60u);
    fill_hash(sid_b, 0x90u);
    for (i = 0; i < 3; i++) {
        CHECK_EQ_INT(vty_quota_state_take_at(
                         &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 1u, sid_a,
                         t0, &d),
                     0);
        CHECK_EQ_INT(d.status, VTY_SVC_STATUS_OK);
    }
    CHECK_EQ_INT(vty_quota_state_take_at(
                     &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 1u, sid_a, t0,
                     &d),
                 0);
    CHECK_EQ_INT(d.status, VTY_SVC_STATUS_LOCKED);
    CHECK_EQ_INT(vty_quota_state_take_at(
                     &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 1u, sid_b, t0,
                     &d),
                 0);
    CHECK_EQ_INT(d.status, VTY_SVC_STATUS_OK);
    CHECK_EQ_U64(d.remaining, 2u);
    quota_teardown();
}

static void test_clock_rollback(void)
{
    VtyQuotaDecision d;
    uint8_t sid[VTY_QUOTA_SID_BYTES];
    const uint64_t t0 = 7000000ULL;
    int i;

    printf("[ Q7 ] wall-clock rollback does not restore budget\n");
    if (quota_setup() != 0) {
        CHECK(0);
        return;
    }
    fill_hash(sid, 0xA0u);
    for (i = 0; i < 3; i++) {
        CHECK_EQ_INT(vty_quota_state_take_at(
                         &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 1u, sid,
                         t0, &d),
                     0);
    }
    CHECK_EQ_INT(vty_quota_state_take_at(
                     &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 1u, sid,
                     t0 - 1000u, &d),
                 0);
    CHECK_EQ_INT(d.status, VTY_SVC_STATUS_LOCKED);
    quota_teardown();
}

static void test_bad_requests(void)
{
    VtyQuotaDecision d;
    uint8_t sid[VTY_QUOTA_SID_BYTES];
    const uint64_t t0 = 8000000ULL;

    printf("[ Q8 ] unknown kind and over-limit amount are bad requests\n");
    if (quota_setup() != 0) {
        CHECK(0);
        return;
    }
    fill_hash(sid, 0xB0u);
    CHECK_EQ_INT(vty_quota_state_take_at(&g_state, 99u, 1u, sid, t0, &d), 0);
    CHECK_EQ_INT(d.status, VTY_SVC_STATUS_BAD_REQUEST);
    CHECK_EQ_INT(vty_quota_state_take_at(
                     &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS,
                     VTY_QUOTA_EXPORT_STARTS_LIMIT + 1u, sid, t0, &d),
                 0);
    CHECK_EQ_INT(d.status, VTY_SVC_STATUS_BAD_REQUEST);
    CHECK_EQ_INT(vty_quota_state_take_at(
                     &g_state, VTY_SVC_QUOTA_KIND_UNLOCK_FAILURES,
                     VTY_QUOTA_UNLOCK_FAILURES_LIMIT + 1u, sid, t0, &d),
                 0);
    CHECK_EQ_INT(d.status, VTY_SVC_STATUS_BAD_REQUEST);
    quota_teardown();
}

static void test_slot_exhaustion(void)
{
    VtyQuotaDecision d;
    uint8_t sid[VTY_QUOTA_SID_BYTES];
    const uint64_t t0 = 9000000ULL;
    uint32_t i;

    printf("[ Q9 ] slot exhaustion fails closed\n");
    if (quota_setup() != 0) {
        CHECK(0);
        return;
    }
    for (i = 0; i < VTY_QUOTA_SLOTS; i++) {
        fill_hash(sid, (uint8_t)(0xC0u + i));
        CHECK_EQ_INT(vty_quota_state_take_at(
                         &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 1u, sid,
                         t0 + i, &d),
                     0);
        CHECK_EQ_INT(d.status, VTY_SVC_STATUS_OK);
    }
    fill_hash(sid, 0xF0u);
    CHECK_EQ_INT(vty_quota_state_take_at(
                     &g_state, VTY_SVC_QUOTA_KIND_EXPORT_STARTS, 1u, sid, t0,
                     &d),
                 0);
    CHECK_EQ_INT(d.status, VTY_SVC_STATUS_INTERNAL);
    quota_teardown();
}

int test_quota_state_run(void)
{
    test_export_window();
    test_unlock_window();
    test_query_and_amount();
    test_restart_persistence();
    test_corrupt_fail_closed();
    test_sid_isolation();
    test_clock_rollback();
    test_bad_requests();
    test_slot_exhaustion();
    return 0;
}

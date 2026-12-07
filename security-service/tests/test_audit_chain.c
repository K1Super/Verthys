/*
 * test_audit_chain.c — 服务请求日志：链式追加、重载、篡改与滚动
 */
#include "test_common.h"
#include "audit_chain.h"
#include "service_util.h"
#include "state_crypto.h"

#include <string.h>

static uint8_t g_key[32];
static wchar_t g_root[VTY_PATH_MAX];
static wchar_t g_audit_dir[VTY_PATH_MAX];
static wchar_t g_state_dir[VTY_PATH_MAX];
static VtyAuditChain g_chain;

static int setup_dirs(void)
{
    size_t i;

    for (i = 0; i < 32u; i++) g_key[i] = (uint8_t)(0x40u + i * 3u);
    if (test_make_temp_dir(g_root, VTY_PATH_MAX) != 0) return -1;
    if (vty_path_join(g_audit_dir, VTY_PATH_MAX, g_root,
                      VTY_AUDIT_DIR_NAME) != 0) {
        return -1;
    }
    if (!CreateDirectoryW(g_audit_dir, NULL) &&
        GetLastError() != ERROR_ALREADY_EXISTS) {
        return -1;
    }
    return vty_wide_copy(g_state_dir, VTY_PATH_MAX, g_root);
}

static void teardown_dirs(void)
{
    test_remove_tree(g_root);
}

static int chain_start(void)
{
    if (vty_audit_chain_init(&g_chain, g_audit_dir, g_state_dir, g_key, 0) !=
        0) {
        return -1;
    }
    return vty_audit_chain_load(&g_chain);
}

static void fill_request(VtySvcAuditAppend *request, uint8_t seed)
{
    size_t i;

    memset(request, 0, sizeof(*request));
    for (i = 0; i < 16u; i++) {
        request->request_id[i] = (uint8_t)(seed + i);
        request->session_id[i] = (uint8_t)(seed + 0x20u + i);
    }
    for (i = 0; i < 32u; i++) {
        request->object_hash[i] = (uint8_t)(seed + 0x40u + i);
    }
    request->kind = (uint16_t)VTY_SVC_AUDIT_KIND_UNLOCK;
    request->result = 0;
    request->object_count = 1u;
    request->timestamp = 1700000000ull + seed;
}

static int buffer_contains(const uint8_t *buf, size_t len, const char *needle)
{
    size_t needle_len = strlen(needle);
    size_t i;

    if (buf == NULL || needle == NULL || needle_len == 0 || len < needle_len) {
        return 0;
    }
    for (i = 0; i + needle_len <= len; i++) {
        if (memcmp(buf + i, needle, needle_len) == 0) return 1;
    }
    return 0;
}

static int log_path(wchar_t *out)
{
    return vty_path_join(out, VTY_PATH_MAX, g_audit_dir,
                         VTY_AUDIT_LOG_FILE_NAME);
}

static int rotated_path(uint64_t first_seq, wchar_t *out)
{
    wchar_t name[64];

    if (swprintf_s(name, 64, L"%ls.%llu", VTY_AUDIT_LOG_FILE_NAME,
                   (unsigned long long)first_seq) < 0) {
        return -1;
    }
    return vty_path_join(out, VTY_PATH_MAX, g_audit_dir, name);
}

static int count_rotated_files(void)
{
    const wchar_t *prefix = VTY_AUDIT_LOG_FILE_NAME L".";
    size_t prefix_len = wcslen(prefix);
    wchar_t pattern[VTY_PATH_MAX];
    WIN32_FIND_DATAW data;
    HANDLE find;
    int count = 0;

    if (vty_path_join(pattern, VTY_PATH_MAX, g_audit_dir,
                      VTY_AUDIT_LOG_FILE_NAME L".*") != 0) {
        return -1;
    }
    find = FindFirstFileW(pattern, &data);
    if (find == INVALID_HANDLE_VALUE) return 0;
    do {
        const wchar_t *p;
        if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            continue;
        }
        if (wcsncmp(data.cFileName, prefix, prefix_len) != 0) continue;
        p = data.cFileName + prefix_len;
        if (*p == L'\0') continue;
        while (*p >= L'0' && *p <= L'9') p++;
        if (*p == L'\0') count++;
    } while (FindNextFileW(find, &data));
    FindClose(find);
    return count;
}

static void test_chain_append_and_reload(void)
{
    VtySvcAuditAppend request;
    VtyAuditResult result;
    wchar_t path[VTY_PATH_MAX];
    uint8_t blob[2048];
    uint8_t first_hmac[32];
    long len;
    size_t blob_len;

    printf("[ AUDIT ] HMAC chain append and reload\n");
    if (setup_dirs() != 0 || chain_start() != 0) {
        CHECK(0);
        return;
    }
    CHECK_EQ_INT(vty_audit_chain_is_ready(&g_chain), 1);
    CHECK_EQ_INT(vty_audit_chain_is_anomaly(&g_chain), 0);

    fill_request(&request, 0x01u);
    CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), 0);
    CHECK_EQ_INT(result.status, VTY_SVC_STATUS_OK);
    CHECK_EQ_U64(result.sequence, 1u);
    CHECK(vty_svc_reserved_zero(result.prev_hash, 32u));
    memcpy(first_hmac, result.hmac, 32u);

    fill_request(&request, 0x11u);
    CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), 0);
    CHECK_EQ_U64(result.sequence, 2u);
    CHECK(memcmp(result.prev_hash, first_hmac, 32u) == 0);

    CHECK_EQ_INT(log_path(path), 0);
    CHECK(vty_path_exists(path));
    len = test_read_file(path, blob, sizeof(blob));
    CHECK(len > 0);
    if (len > 0) {
        blob_len = (size_t)len;
        if (blob_len > sizeof(blob)) blob_len = sizeof(blob);
        CHECK(buffer_contains(blob, blob_len, "\"scope\":\"request\""));
        CHECK(buffer_contains(blob, blob_len, "\"seq\":1"));
        CHECK(buffer_contains(blob, blob_len, "\"seq\":2"));
        CHECK(buffer_contains(blob, blob_len, "\"request_id\":\""));
        CHECK(!buffer_contains(blob, blob_len, "Verthys"));
    }

    vty_audit_chain_destroy(&g_chain);
    memset(&g_chain, 0, sizeof(g_chain));
    CHECK_EQ_INT(chain_start(), 0);
    CHECK_EQ_U64(g_chain.sequence, 2u);

    fill_request(&request, 0x21u);
    CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), 0);
    CHECK_EQ_U64(result.sequence, 3u);
    vty_audit_chain_destroy(&g_chain);
    teardown_dirs();
}

static int tamper_last_byte(const wchar_t *path)
{
    HANDLE file;
    LARGE_INTEGER size;
    LARGE_INTEGER pos;
    uint8_t value = 0;
    DWORD got = 0;
    int rc = -1;

    file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return -1;
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0) goto done;
    pos.QuadPart = size.QuadPart - 1;
    if (!SetFilePointerEx(file, pos, NULL, FILE_BEGIN)) goto done;
    if (!ReadFile(file, &value, 1u, &got, NULL) || got != 1u) goto done;
    value ^= 0x5Au;
    pos.QuadPart = size.QuadPart - 1;
    if (!SetFilePointerEx(file, pos, NULL, FILE_BEGIN)) goto done;
    if (!WriteFile(file, &value, 1u, &got, NULL) || got != 1u) goto done;
    rc = 0;

done:
    CloseHandle(file);
    return rc;
}

static void test_tamper_detection(void)
{
    VtySvcAuditAppend request;
    VtyAuditResult result;
    wchar_t path[VTY_PATH_MAX];

    printf("[ AUDIT ] tampered tail -> anomaly and refuse append\n");
    if (setup_dirs() != 0 || chain_start() != 0) {
        CHECK(0);
        return;
    }
    fill_request(&request, 0x31u);
    CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), 0);
    vty_audit_chain_destroy(&g_chain);

    CHECK_EQ_INT(log_path(path), 0);
    CHECK_EQ_INT(tamper_last_byte(path), 0);
    memset(&g_chain, 0, sizeof(g_chain));
    CHECK_EQ_INT(chain_start(), -1);
    CHECK_EQ_INT(vty_audit_chain_is_anomaly(&g_chain), 1);
    CHECK_EQ_INT(vty_audit_chain_is_ready(&g_chain), 0);

    fill_request(&request, 0x32u);
    CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), -1);
    CHECK_EQ_INT(result.status, VTY_SVC_STATUS_UNAVAILABLE);
    vty_audit_chain_destroy(&g_chain);
    teardown_dirs();
}

static void test_missing_log(void)
{
    VtySvcAuditAppend request;
    VtyAuditResult result;
    wchar_t path[VTY_PATH_MAX];

    printf("[ AUDIT ] missing request.log after recorded sequence\n");
    if (setup_dirs() != 0 || chain_start() != 0) {
        CHECK(0);
        return;
    }
    fill_request(&request, 0x41u);
    CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), 0);
    vty_audit_chain_destroy(&g_chain);

    CHECK_EQ_INT(log_path(path), 0);
    CHECK(DeleteFileW(path));
    memset(&g_chain, 0, sizeof(g_chain));
    CHECK_EQ_INT(chain_start(), -1);
    CHECK_EQ_INT(vty_audit_chain_is_anomaly(&g_chain), 1);
    vty_audit_chain_destroy(&g_chain);
    teardown_dirs();
}

static void test_missing_state(void)
{
    VtySvcAuditAppend request;
    VtyAuditResult result;
    wchar_t path[VTY_PATH_MAX];

    printf("[ AUDIT ] request.log without audit_state.bin\n");
    if (setup_dirs() != 0 || chain_start() != 0) {
        CHECK(0);
        return;
    }
    fill_request(&request, 0x51u);
    CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), 0);
    vty_audit_chain_destroy(&g_chain);

    CHECK_EQ_INT(vty_path_join(path, VTY_PATH_MAX, g_state_dir,
                               VTY_AUDIT_STATE_FILE_NAME),
                 0);
    CHECK(DeleteFileW(path));
    memset(&g_chain, 0, sizeof(g_chain));
    CHECK_EQ_INT(chain_start(), -1);
    CHECK_EQ_INT(vty_audit_chain_is_anomaly(&g_chain), 1);
    vty_audit_chain_destroy(&g_chain);
    teardown_dirs();
}

static void test_key_missing(void)
{
    VtySvcAuditAppend request;
    VtyAuditResult result;

    printf("[ AUDIT ] missing HMAC key -> unavailable\n");
    if (setup_dirs() != 0) {
        CHECK(0);
        return;
    }
    CHECK_EQ_INT(vty_audit_chain_init(&g_chain, g_audit_dir, g_state_dir, NULL,
                                      0),
                 0);
    CHECK_EQ_INT(vty_audit_chain_load(&g_chain), -1);
    CHECK_EQ_INT(vty_audit_chain_is_anomaly(&g_chain), 1);
    fill_request(&request, 0x61u);
    CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), -1);
    CHECK_EQ_INT(result.status, VTY_SVC_STATUS_UNAVAILABLE);
    vty_audit_chain_destroy(&g_chain);
    teardown_dirs();
}

static void test_rotation(void)
{
    VtySvcAuditAppend request;
    VtyAuditResult result;
    wchar_t path[VTY_PATH_MAX];
    int i;

    printf("[ AUDIT ] 16MB/8 file rotation semantics (short limits)\n");
    if (setup_dirs() != 0 || chain_start() != 0) {
        CHECK(0);
        return;
    }
    vty_audit_chain_set_test_limits(&g_chain, 512u, 3u);
    for (i = 0; i < 4; i++) {
        fill_request(&request, (uint8_t)(0x70u + (uint8_t)i));
        CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), 0);
        CHECK_EQ_U64(result.sequence, (uint64_t)i + 1u);
    }
    CHECK_EQ_INT(rotated_path(2u, path), 0);
    CHECK(vty_path_exists(path));
    CHECK_EQ_INT(rotated_path(3u, path), 0);
    CHECK(vty_path_exists(path));
    CHECK_EQ_INT(rotated_path(1u, path), 0);
    CHECK(!vty_path_exists(path));
    CHECK_EQ_INT(count_rotated_files(), 2);

    vty_audit_chain_destroy(&g_chain);
    memset(&g_chain, 0, sizeof(g_chain));
    CHECK_EQ_INT(chain_start(), 0);
    CHECK_EQ_U64(g_chain.sequence, 4u);
    fill_request(&request, 0x7Fu);
    CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), 0);
    CHECK_EQ_U64(result.sequence, 5u);
    vty_audit_chain_destroy(&g_chain);
    teardown_dirs();
}

static int write_all_bytes(const wchar_t *path, const uint8_t *buf, DWORD len)
{
    HANDLE file;
    DWORD written = 0;
    int rc = -1;

    file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return -1;
    if (WriteFile(file, buf, len, &written, NULL) && written == len) rc = 0;
    CloseHandle(file);
    return rc;
}

static int remove_first_record(const wchar_t *path)
{
    uint8_t blob[4096];
    long len;
    uint32_t first_len;
    size_t offset;

    len = test_read_file(path, blob, sizeof(blob));
    if (len <= 4) return -1;
    first_len = vty_svc_get_u32le(blob);
    offset = 4u + (size_t)first_len + VTY_HASH_BYTES;
    if (offset >= (size_t)len) return -1;
    return write_all_bytes(path, blob + offset, (DWORD)((size_t)len - offset));
}

static void test_rotated_chain_tamper(void)
{
    VtySvcAuditAppend request;
    VtyAuditResult result;
    wchar_t path[VTY_PATH_MAX];
    int i;

    printf("[ AUDIT ] rotated file tamper and index gap\n");
    if (setup_dirs() != 0 || chain_start() != 0) {
        CHECK(0);
        return;
    }
    vty_audit_chain_set_test_limits(&g_chain, 512u, 3u);
    for (i = 0; i < 4; i++) {
        fill_request(&request, (uint8_t)(0x90u + (uint8_t)i));
        CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), 0);
    }
    vty_audit_chain_destroy(&g_chain);
    CHECK_EQ_INT(rotated_path(2u, path), 0);
    CHECK_EQ_INT(tamper_last_byte(path), 0);
    memset(&g_chain, 0, sizeof(g_chain));
    CHECK_EQ_INT(chain_start(), -1);
    CHECK_EQ_INT(vty_audit_chain_is_anomaly(&g_chain), 1);
    vty_audit_chain_destroy(&g_chain);
    teardown_dirs();

    /* 删除中间轮转文件 request.log.3：序号 2 -> 4 跳跃，必须拒绝。 */
    if (setup_dirs() != 0 || chain_start() != 0) {
        CHECK(0);
        return;
    }
    vty_audit_chain_set_test_limits(&g_chain, 512u, 3u);
    for (i = 0; i < 4; i++) {
        fill_request(&request, (uint8_t)(0xA0u + (uint8_t)i));
        CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), 0);
    }
    vty_audit_chain_destroy(&g_chain);
    CHECK_EQ_INT(rotated_path(3u, path), 0);
    CHECK(DeleteFileW(path));
    memset(&g_chain, 0, sizeof(g_chain));
    CHECK_EQ_INT(chain_start(), -1);
    CHECK_EQ_INT(vty_audit_chain_is_anomaly(&g_chain), 1);
    vty_audit_chain_destroy(&g_chain);
    teardown_dirs();
}

static void test_head_truncation(void)
{
    VtySvcAuditAppend request;
    VtyAuditResult result;
    wchar_t path[VTY_PATH_MAX];

    printf("[ AUDIT ] current file head truncation\n");
    if (setup_dirs() != 0 || chain_start() != 0) {
        CHECK(0);
        return;
    }
    fill_request(&request, 0xB1u);
    CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), 0);
    fill_request(&request, 0xB2u);
    CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), 0);
    vty_audit_chain_destroy(&g_chain);

    CHECK_EQ_INT(log_path(path), 0);
    CHECK_EQ_INT(remove_first_record(path), 0);
    memset(&g_chain, 0, sizeof(g_chain));
    CHECK_EQ_INT(chain_start(), -1);
    CHECK_EQ_INT(vty_audit_chain_is_anomaly(&g_chain), 1);
    vty_audit_chain_destroy(&g_chain);
    teardown_dirs();
}

static void test_state_tamper(void)
{
    VtySvcAuditAppend request;
    VtyAuditResult result;
    wchar_t path[VTY_PATH_MAX];
    HANDLE file;
    uint8_t value = 0;
    DWORD got = 0;

    printf("[ AUDIT ] audit_state.bin HMAC tamper\n");
    if (setup_dirs() != 0 || chain_start() != 0) {
        CHECK(0);
        return;
    }
    fill_request(&request, 0xC1u);
    CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), 0);
    vty_audit_chain_destroy(&g_chain);

    CHECK_EQ_INT(vty_path_join(path, VTY_PATH_MAX, g_state_dir,
                               VTY_AUDIT_STATE_FILE_NAME),
                 0);
    file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    if (file != INVALID_HANDLE_VALUE) {
        CHECK(SetFilePointer(file, 8, NULL, FILE_BEGIN) !=
              INVALID_SET_FILE_POINTER);
        CHECK(ReadFile(file, &value, 1u, &got, NULL) && got == 1u);
        value ^= 0x01u;
        CHECK(SetFilePointer(file, 8, NULL, FILE_BEGIN) !=
              INVALID_SET_FILE_POINTER);
        CHECK(WriteFile(file, &value, 1u, &got, NULL) && got == 1u);
        CloseHandle(file);
    }
    memset(&g_chain, 0, sizeof(g_chain));
    CHECK_EQ_INT(chain_start(), -1);
    CHECK_EQ_INT(vty_audit_chain_is_anomaly(&g_chain), 1);
    vty_audit_chain_destroy(&g_chain);
    teardown_dirs();
}

static void test_rotation_crash_window(void)
{
    VtySvcAuditAppend request;
    VtyAuditResult result;
    wchar_t current[VTY_PATH_MAX];
    wchar_t rotated[VTY_PATH_MAX];

    printf("[ AUDIT ] rotation completed without new current\n");
    if (setup_dirs() != 0 || chain_start() != 0) {
        CHECK(0);
        return;
    }
    fill_request(&request, 0xD1u);
    CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), 0);
    CHECK_EQ_U64(result.sequence, 1u);
    vty_audit_chain_destroy(&g_chain);

    CHECK_EQ_INT(log_path(current), 0);
    CHECK_EQ_INT(rotated_path(1u, rotated), 0);
    CHECK(vty_path_exists(current));
    CHECK_EQ_INT(vty_path_rename_replace(current, rotated), 0);
    CHECK(!vty_path_exists(current));

    memset(&g_chain, 0, sizeof(g_chain));
    CHECK_EQ_INT(chain_start(), 0);
    CHECK_EQ_U64(g_chain.sequence, 1u);
    CHECK_EQ_INT(vty_audit_chain_is_ready(&g_chain), 1);
    fill_request(&request, 0xD2u);
    CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), 0);
    CHECK_EQ_U64(result.sequence, 2u);
    CHECK(vty_path_exists(current));
    CHECK_EQ_INT(count_rotated_files(), 1);
    vty_audit_chain_destroy(&g_chain);
    teardown_dirs();
}

static void test_invalid_kind(void)
{
    VtySvcAuditAppend request;
    VtyAuditResult result;

    printf("[ AUDIT ] invalid kind rejected\n");
    if (setup_dirs() != 0 || chain_start() != 0) {
        CHECK(0);
        return;
    }
    fill_request(&request, 0x81u);
    request.kind = 9u;
    CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), -1);
    CHECK_EQ_INT(result.status, VTY_SVC_STATUS_BAD_REQUEST);
    vty_audit_chain_destroy(&g_chain);
    teardown_dirs();
}

static HANDLE hold_log_exclusive(void)
{
    wchar_t path[VTY_PATH_MAX];

    if (log_path(path) != 0) return INVALID_HANDLE_VALUE;
    return CreateFileW(path, GENERIC_READ, 0, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, NULL);
}

static void test_transient_failure_threshold(void)
{
    VtySvcAuditAppend request;
    VtyAuditResult result;
    HANDLE holder;
    int i;

    printf("[ AUDIT ] consecutive transient failures -> anomaly\n");
    if (setup_dirs() != 0 || chain_start() != 0) {
        CHECK(0);
        return;
    }
    fill_request(&request, 0x91u);
    CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), 0);

    /* 单次瞬时失败后成功写入，计数必须清零。 */
    holder = hold_log_exclusive();
    CHECK(holder != INVALID_HANDLE_VALUE);
    if (holder == INVALID_HANDLE_VALUE) {
        vty_audit_chain_destroy(&g_chain);
        teardown_dirs();
        return;
    }
    fill_request(&request, 0xA1u);
    CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), -1);
    CHECK_EQ_INT(result.status, VTY_SVC_STATUS_INTERNAL);
    CHECK_EQ_INT(vty_audit_chain_is_ready(&g_chain), 1);
    CloseHandle(holder);
    fill_request(&request, 0xA2u);
    CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), 0);

    /* 两次瞬时失败后成功写入，仍不得升级。 */
    holder = hold_log_exclusive();
    CHECK(holder != INVALID_HANDLE_VALUE);
    if (holder == INVALID_HANDLE_VALUE) {
        vty_audit_chain_destroy(&g_chain);
        teardown_dirs();
        return;
    }
    for (i = 0; i < 2; i++) {
        fill_request(&request, (uint8_t)(0xB0u + (uint8_t)i));
        CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), -1);
        CHECK_EQ_INT(result.status, VTY_SVC_STATUS_INTERNAL);
        CHECK_EQ_INT(vty_audit_chain_is_ready(&g_chain), 1);
    }
    CloseHandle(holder);
    fill_request(&request, 0xB2u);
    CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), 0);

    /* 连续达到阈值：前两次保持可用，第 N 次转 anomaly。 */
    holder = hold_log_exclusive();
    CHECK(holder != INVALID_HANDLE_VALUE);
    if (holder == INVALID_HANDLE_VALUE) {
        vty_audit_chain_destroy(&g_chain);
        teardown_dirs();
        return;
    }
    for (i = 0; i < (int)VTY_AUDIT_TRANSIENT_FAILURE_LIMIT; i++) {
        fill_request(&request, (uint8_t)(0xC0u + (uint8_t)i));
        CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), -1);
        CHECK_EQ_INT(result.status, VTY_SVC_STATUS_INTERNAL);
        if (i + 1 < (int)VTY_AUDIT_TRANSIENT_FAILURE_LIMIT) {
            CHECK_EQ_INT(vty_audit_chain_is_anomaly(&g_chain), 0);
            CHECK_EQ_INT(vty_audit_chain_is_ready(&g_chain), 1);
        }
    }
    CHECK_EQ_INT(vty_audit_chain_is_anomaly(&g_chain), 1);
    CHECK_EQ_INT(vty_audit_chain_is_ready(&g_chain), 0);

    CloseHandle(holder);
    fill_request(&request, 0xD1u);
    CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), -1);
    CHECK_EQ_INT(result.status, VTY_SVC_STATUS_UNAVAILABLE);

    /* 瞬时失败未推进日志与状态，重新加载应恢复可用。 */
    vty_audit_chain_destroy(&g_chain);
    memset(&g_chain, 0, sizeof(g_chain));
    CHECK_EQ_INT(chain_start(), 0);
    CHECK_EQ_INT(vty_audit_chain_is_anomaly(&g_chain), 0);
    CHECK_EQ_INT(vty_audit_chain_is_ready(&g_chain), 1);
    fill_request(&request, 0xD2u);
    CHECK_EQ_INT(vty_audit_chain_append(&g_chain, &request, &result), 0);
    vty_audit_chain_destroy(&g_chain);
    teardown_dirs();
}

int test_audit_chain_run(void)
{
    test_chain_append_and_reload();
    test_tamper_detection();
    test_missing_log();
    test_missing_state();
    test_key_missing();
    test_rotation();
    test_rotated_chain_tamper();
    test_head_truncation();
    test_state_tamper();
    test_rotation_crash_window();
    test_invalid_kind();
    test_transient_failure_threshold();
    return g_test_failures;
}

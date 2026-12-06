/*
 * test_api_container.c — 记录链路的公共 API 验收
 *
 * 覆盖：Add/Get/Delete/DeleteRecords/Count/Scan/Summary/Has/FindFirst/
 * Verify/Flush/改密/Lock→Unlock 持久化，以及借用指针契约。
 */
#include "verthys_test.h"
#include "verthys.h"
#include "verthys_internal.h"
#include "vty_types.h"
#include "vty_recovery.h"

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REC_PATH "api_records.vty"
#define REC_PW   "rec-pw"
#define REC_PW2  "rec-pw-2"

static VerthysResult rec_add(VerthysHandle h, uint8_t type,
                             const char *name, const char *data, uint64_t *id)
{
    VerthysRecord r;

    memset(&r, 0, sizeof(r));
    r.type = (VerthysRecordType)type;
    r.name = name;
    r.name_len = name != NULL ? strlen(name) : 0u;
    r.data = (const uint8_t *)data;
    r.data_len = data != NULL ? strlen(data) : 0u;
    return Verthys_AddRecord(h, &r, id);
}

TEST(api_records_roundtrip_and_scan)
{
    VerthysHandle h = NULL;
    VerthysContainerInfo info;
    VerthysRecord got;
    VerthysRecord batch[8];
    uint64_t lids[8];
    uint64_t failed[8];
    VerthysSummaryRecord sums[8];
    uint64_t id1 = 0, id2 = 0, id3 = 0;
    uint64_t count = 0, failed_count = 0;
    uint8_t found = 0;
    uint64_t found_id = 0;
    char code[VTY_RECOVERY_TEXT_BUF];
    VerthysScanCursor *cur = NULL;

    remove(REC_PATH);
    CHECK_EQ(Verthys_Init(&h), VERTHYS_OK);
    CHECK_EQ(Verthys_V4Create(h, REC_PATH, REC_PW, strlen(REC_PW),
                              code, sizeof(code)), VERTHYS_OK);

    CHECK_EQ(rec_add(h, VERTHYS_RECORD_ACCOUNT, "alpha", "one", &id1), VERTHYS_OK);
    CHECK_EQ(rec_add(h, VERTHYS_RECORD_ACCOUNT, "beta", "two-two", &id2), VERTHYS_OK);
    CHECK_EQ(rec_add(h, VERTHYS_RECORD_PHOTO, "gamma", "three", &id3), VERTHYS_OK);
    CHECK_EQ(id1, 1u);
    CHECK_EQ(id2, 2u);
    CHECK_EQ(id3, 3u);

    /* GetRecord：借用指针在下次 API 调用前有效 */
    memset(&got, 0, sizeof(got));
    CHECK_EQ(Verthys_GetRecord(h, id2, &got), VERTHYS_OK);
    CHECK_EQ(got.type, VERTHYS_RECORD_ACCOUNT);
    CHECK_EQ(got.name_len, 4u);
    CHECK_EQ(memcmp(got.name, "beta", 4), 0);
    CHECK_EQ(got.data_len, 7u);
    CHECK_EQ(memcmp(got.data, "two-two", 7), 0);
    CHECK_EQ(Verthys_GetRecord(h, 9999, &got), VERTHYS_ERR_NOTFOUND);
    CHECK_EQ(Verthys_ClearRecordCache(h), VERTHYS_OK);

    CHECK_EQ(Verthys_GetSummaryCount(h, &count), VERTHYS_OK);
    CHECK_EQ(count, 3u);
    CHECK_EQ(Verthys_GetContainerInfo(h, &info), VERTHYS_OK);
    CHECK_EQ(info.fmt_version, VERTHYS_FMT_CONTAINER);
    CHECK_EQ(info.record_count, 3u);

    /* 摘要扫描：名称解密，类型未知（0），data_size/offset/hash 透传 */
    CHECK_EQ(Verthys_ScanSummaryOpen(h, 0, 10, &cur), VERTHYS_OK);
    memset(sums, 0, sizeof(sums));
    CHECK_EQ(Verthys_ScanSummaryFetch(cur, sums, lids, 8, &count), VERTHYS_OK);
    CHECK_EQ(count, 3u);
    CHECK_EQ(sums[0].lid, id1);
    /* 摘要不读记录密文：类型恒为未知 0；类型过滤必须走
     * Verthys_ListIdsByType（类型盲索引）。 */
    CHECK_EQ(sums[0].type, 0u);
    CHECK_EQ(sums[0].name_len, 5u);
    CHECK_EQ(memcmp(sums[0].name, "alpha", 5), 0);
    CHECK_EQ(sums[0].data_size, 3u);
    CHECK(sums[0].physical_offset >= VTY_DATA_OFFSET);
    CHECK_EQ(sums[0].slot_state, VERTHYS_SLOT_VALID);
    for (uint64_t i = 0; i < count; i++) {
        CHECK_EQ(Verthys_ScanSummaryRecordFree(&sums[i]), VERTHYS_OK);
    }
    CHECK_EQ(Verthys_ScanClose(cur), VERTHYS_OK);
    cur = NULL;

    /* 全量扫描 start_lid=2：返回 beta/gamma */
    memset(batch, 0, sizeof(batch));
    CHECK_EQ(Verthys_ScanOpenEx(h, 2, 10, VERTHYS_SCAN_PROJECT_FULL, 0, 0, &cur),
             VERTHYS_OK);
    CHECK_EQ(Verthys_ScanFetch(cur, batch, lids, 8, &count, failed, &failed_count),
             VERTHYS_OK);
    CHECK_EQ(count, 2u);
    CHECK_EQ(failed_count, 0u);
    CHECK_EQ(lids[0], id2);
    CHECK_EQ(lids[1], id3);
    CHECK_EQ(batch[0].data_len, 7u);
    CHECK_EQ(memcmp(batch[0].data, "two-two", 7), 0);
    CHECK_EQ(batch[1].type, VERTHYS_RECORD_PHOTO);
    for (uint64_t i = 0; i < count; i++) {
        CHECK_EQ(Verthys_ScanRecordFree(&batch[i]), VERTHYS_OK);
    }
    CHECK_EQ(Verthys_ScanClose(cur), VERTHYS_OK);
    cur = NULL;

    /* 类型索引 */
    CHECK_EQ(Verthys_HasRecordByType(h, VERTHYS_RECORD_PHOTO, &found), VERTHYS_OK);
    CHECK_EQ(found, 1u);
    CHECK_EQ(Verthys_FindFirstLidByType(h, VERTHYS_RECORD_ACCOUNT, &found, &found_id),
             VERTHYS_OK);
    CHECK_EQ(found, 1u);
    CHECK_EQ(found_id, id1);

    CHECK_EQ(Verthys_VerifyIntegrity(h, failed, 8, &failed_count), VERTHYS_OK);
    CHECK_EQ(failed_count, 0u);
    CHECK_EQ(Verthys_Flush(h), VERTHYS_OK);

    /* 删除与批量删除 */
    CHECK_EQ(Verthys_DeleteRecord(h, id2), VERTHYS_OK);
    CHECK_EQ(Verthys_GetRecord(h, id2, &got), VERTHYS_ERR_NOTFOUND);
    CHECK_EQ(Verthys_GetSummaryCount(h, &count), VERTHYS_OK);
    CHECK_EQ(count, 2u);

    {
        uint64_t ids[2] = {id1, 12345u};
        CHECK_EQ(Verthys_DeleteRecords(h, ids, 2), VERTHYS_ERR_NOTFOUND);
        CHECK_EQ(Verthys_GetSummaryCount(h, &count), VERTHYS_OK);
        CHECK_EQ(count, 2u);        /* 整体拒绝，零副作用 */
    }
    {
        uint64_t ids[2] = {id1, id3};
        CHECK_EQ(Verthys_DeleteRecords(h, ids, 2), VERTHYS_OK);
        CHECK_EQ(Verthys_GetSummaryCount(h, &count), VERTHYS_OK);
        CHECK_EQ(count, 0u);
    }

    /* 写入后再改密：epoch 不变，数据仍可解 */
    CHECK_EQ(rec_add(h, VERTHYS_RECORD_ACCOUNT, "delta", "four", &id1), VERTHYS_OK);
    CHECK_EQ(id1, 4u);
    CHECK_EQ(Verthys_ChangePassword(h, REC_PW, strlen(REC_PW),
                                    REC_PW2, strlen(REC_PW2)), VERTHYS_OK);
    CHECK_EQ(Verthys_Lock(h), VERTHYS_OK);
    CHECK_EQ(Verthys_V4Unlock(h, REC_PATH, REC_PW, strlen(REC_PW)),
             VERTHYS_ERR_AUTH);
    CHECK_EQ(Verthys_V4Unlock(h, REC_PATH, REC_PW2, strlen(REC_PW2)),
             VERTHYS_OK);
    memset(&got, 0, sizeof(got));
    CHECK_EQ(Verthys_GetRecord(h, id1, &got), VERTHYS_OK);
    CHECK_EQ(got.name_len, 5u);
    CHECK_EQ(memcmp(got.name, "delta", 5), 0);

    CHECK_EQ(Verthys_Lock(h), VERTHYS_OK);
    CHECK_EQ(Verthys_Deinit(h), VERTHYS_OK);
    remove(REC_PATH);
    return 0;
}

#define LIST_PATH "api_list_ids.vty"

TEST(api_list_ids_by_type_and_verify_persist)
{
    VerthysHandle h = NULL;
    VerPersistVerifyResult verify;
    uint64_t ids[8];
    uint64_t count = 0;
    uint8_t exhausted = 0;
    uint64_t a1 = 0, p1 = 0, a2 = 0, a3 = 0;
    char code[VTY_RECOVERY_TEXT_BUF];

    remove(LIST_PATH);
    memset(ids, 0, sizeof(ids));
    CHECK_EQ(Verthys_Init(&h), VERTHYS_OK);
    CHECK_EQ(Verthys_V4Create(h, LIST_PATH, REC_PW,
                              strlen(REC_PW), code, sizeof(code)),
             VERTHYS_OK);

    CHECK_EQ(rec_add(h, VERTHYS_RECORD_ACCOUNT, "a1", "1", &a1), VERTHYS_OK);
    CHECK_EQ(rec_add(h, VERTHYS_RECORD_PHOTO, "p1", "2", &p1), VERTHYS_OK);
    CHECK_EQ(rec_add(h, VERTHYS_RECORD_ACCOUNT, "a2", "3", &a2), VERTHYS_OK);
    CHECK_EQ(rec_add(h, VERTHYS_RECORD_ACCOUNT, "a3", "4", &a3), VERTHYS_OK);

    /* 首 页：账户类型严格升序 + 未耗尽 */
    CHECK_EQ(Verthys_ListIdsByType(h, VERTHYS_RECORD_ACCOUNT, 0, 2,
                                   ids, &count, &exhausted),
             VERTHYS_OK);
    CHECK_EQ(count, 2u);
    CHECK_EQ(ids[0], a1);
    CHECK_EQ(ids[1], a2);
    CHECK_EQ(exhausted, 0u);

    /* 第二页：从上一页末 ID 继续，末页 exhausted=1 */
    memset(ids, 0, sizeof(ids));
    CHECK_EQ(Verthys_ListIdsByType(h, VERTHYS_RECORD_ACCOUNT, a2, 2,
                                   ids, &count, &exhausted),
             VERTHYS_OK);
    CHECK_EQ(count, 1u);
    CHECK_EQ(ids[0], a3);
    CHECK_EQ(exhausted, 1u);

    /* 其他类型互不串扰 */
    memset(ids, 0, sizeof(ids));
    CHECK_EQ(Verthys_ListIdsByType(h, VERTHYS_RECORD_PHOTO, 0, 8,
                                   ids, &count, &exhausted),
             VERTHYS_OK);
    CHECK_EQ(count, 1u);
    CHECK_EQ(ids[0], p1);
    CHECK_EQ(exhausted, 1u);

    /* 无记录类型：空页 + 已耗尽 */
    memset(ids, 0, sizeof(ids));
    CHECK_EQ(Verthys_ListIdsByType(h, 0xFEu, 0, 8, ids, &count, &exhausted),
             VERTHYS_OK);
    CHECK_EQ(count, 0u);
    CHECK_EQ(exhausted, 1u);

    /* 落盘自查：DataRoot 根段在盘且摘要一致 */
    memset(&verify, 0, sizeof(verify));
    CHECK_EQ(Verthys_VerifyPersist(h, &verify), VERTHYS_PERSIST_OK);
    CHECK(verify.file_size >= (uint64_t)(128u * 1024u));
    CHECK_EQ(verify.header_magic, VTY_MAGIC);
    CHECK_EQ(verify.header_version, VTY_VERSION_MAJOR);

    /* 关闭重开：类型盲索引与落盘自查仍然成立 */
    CHECK_EQ(Verthys_Lock(h), VERTHYS_OK);
    CHECK_EQ(Verthys_V4Unlock(h, LIST_PATH, REC_PW, strlen(REC_PW)),
             VERTHYS_OK);
    memset(ids, 0, sizeof(ids));
    CHECK_EQ(Verthys_ListIdsByType(h, VERTHYS_RECORD_ACCOUNT, 0, 8,
                                   ids, &count, &exhausted),
             VERTHYS_OK);
    CHECK_EQ(count, 3u);
    CHECK_EQ(ids[0], a1);
    CHECK_EQ(ids[1], a2);
    CHECK_EQ(ids[2], a3);
    CHECK_EQ(exhausted, 1u);

    /* 删除后类型索引写墓碑：枚举必须跳过该 ID */
    CHECK_EQ(Verthys_DeleteRecord(h, a2), VERTHYS_OK);
    memset(ids, 0, sizeof(ids));
    CHECK_EQ(Verthys_ListIdsByType(h, VERTHYS_RECORD_ACCOUNT, 0, 8,
                                   ids, &count, &exhausted),
             VERTHYS_OK);
    CHECK_EQ(count, 2u);
    CHECK_EQ(ids[0], a1);
    CHECK_EQ(ids[1], a3);
    CHECK_EQ(exhausted, 1u);

    CHECK_EQ(Verthys_Lock(h), VERTHYS_OK);
    CHECK_EQ(Verthys_Deinit(h), VERTHYS_OK);
    remove(LIST_PATH);
    return 0;
}

#define ALL_LIDS_PATH "api_list_all_lids.vty"

TEST(api_list_all_lids_tracks_live_records)
{
    VerthysHandle h = NULL;
    uint64_t ids[8];
    uint64_t count = 0;
    uint64_t a1 = 0, p1 = 0, a2 = 0;
    uint8_t exhausted = 0;
    char code[VTY_RECOVERY_TEXT_BUF];

    remove(ALL_LIDS_PATH);
    CHECK_EQ(Verthys_Init(&h), VERTHYS_OK);
    CHECK_EQ(Verthys_V4Create(h, ALL_LIDS_PATH, REC_PW,
                              strlen(REC_PW), code, sizeof(code)),
             VERTHYS_OK);

    CHECK_EQ(rec_add(h, VERTHYS_RECORD_ACCOUNT, "a1", "1", &a1), VERTHYS_OK);
    CHECK_EQ(rec_add(h, VERTHYS_RECORD_PHOTO, "p1", "2", &p1), VERTHYS_OK);
    CHECK_EQ(rec_add(h, VERTHYS_RECORD_ACCOUNT, "a2", "3", &a2), VERTHYS_OK);

    /* 跨类型的全量存活 ID：升序、分页、末页耗尽 */
    memset(ids, 0, sizeof(ids));
    CHECK_EQ(Verthys_ListAllLids(h, 0, 2, ids, &count, &exhausted),
             VERTHYS_OK);
    CHECK_EQ(count, 2u);
    CHECK_EQ(ids[0], a1);
    CHECK_EQ(ids[1], p1);
    CHECK_EQ(exhausted, 0u);

    memset(ids, 0, sizeof(ids));
    CHECK_EQ(Verthys_ListAllLids(h, p1, 2, ids, &count, &exhausted),
             VERTHYS_OK);
    CHECK_EQ(count, 1u);
    CHECK_EQ(ids[0], a2);
    CHECK_EQ(exhausted, 1u);

    /* 删除后目录叶墓碑：全量枚举必须跳过该 ID */
    CHECK_EQ(Verthys_DeleteRecord(h, p1), VERTHYS_OK);
    memset(ids, 0, sizeof(ids));
    CHECK_EQ(Verthys_ListAllLids(h, 0, 8, ids, &count, &exhausted),
             VERTHYS_OK);
    CHECK_EQ(count, 2u);
    CHECK_EQ(ids[0], a1);
    CHECK_EQ(ids[1], a2);
    CHECK_EQ(exhausted, 1u);

    /* 非法参数拒绝 */
    CHECK_EQ(Verthys_ListAllLids(h, 0, 0, ids, &count, &exhausted),
             VERTHYS_ERR_INVALID);
    CHECK_EQ(Verthys_ListAllLids(h, 0, 8, NULL, &count, &exhausted),
             VERTHYS_ERR_INVALID);

    CHECK_EQ(Verthys_Lock(h), VERTHYS_OK);
    CHECK_EQ(Verthys_Deinit(h), VERTHYS_OK);
    remove(ALL_LIDS_PATH);
    return 0;
}

#define NAME_PATH "api_find_name.vty"

TEST(api_find_lid_by_name)
{
    VerthysHandle h = NULL;
    uint64_t p1 = 0, a1 = 0, q1 = 0, d1 = 0, d2 = 0;
    uint8_t found = 0;
    uint64_t lid = 0;
    char code[VTY_RECOVERY_TEXT_BUF];

    remove(NAME_PATH);
    CHECK_EQ(Verthys_Init(&h), VERTHYS_OK);
    CHECK_EQ(Verthys_V4Create(h, NAME_PATH, REC_PW, strlen(REC_PW),
                              code, sizeof(code)), VERTHYS_OK);

    CHECK_EQ(rec_add(h, VERTHYS_RECORD_PHOTO, "preview_42", "p", &p1), VERTHYS_OK);
    CHECK_EQ(rec_add(h, VERTHYS_RECORD_ACCOUNT, "alpha", "a", &a1), VERTHYS_OK);
    /* 0x0B 走照片模块路由：名称索引必须与照片记录同域可查 */
    CHECK_EQ(rec_add(h, 0x0Bu, "preview_43", "q", &q1), VERTHYS_OK);

    CHECK_EQ(Verthys_FindLidByName(h, "preview_42", 10, &found, &lid),
             VERTHYS_OK);
    CHECK_EQ(found, 1u);
    CHECK_EQ(lid, p1);

    CHECK_EQ(Verthys_FindLidByName(h, "preview_43", 10, &found, &lid),
             VERTHYS_OK);
    CHECK_EQ(found, 1u);
    CHECK_EQ(lid, q1);

    CHECK_EQ(Verthys_FindLidByName(h, "alpha", 5, &found, &lid), VERTHYS_OK);
    CHECK_EQ(found, 1u);
    CHECK_EQ(lid, a1);

    /* 未命中：正常状态，不报格式错误 */
    CHECK_EQ(Verthys_FindLidByName(h, "absent", 6, &found, &lid), VERTHYS_OK);
    CHECK_EQ(found, 0u);
    CHECK_EQ(lid, 0u);

    /* 非法参数 */
    CHECK_EQ(Verthys_FindLidByName(h, NULL, 0, &found, &lid),
             VERTHYS_ERR_INVALID);
    CHECK_EQ(Verthys_FindLidByName(h, "", 0, &found, &lid),
             VERTHYS_ERR_INVALID);
    CHECK_EQ(Verthys_FindLidByName(h, "x", 1, NULL, &lid),
             VERTHYS_ERR_INVALID);

    /* 删除后名称索引写墓碑：查找跳过 */
    CHECK_EQ(Verthys_DeleteRecord(h, p1), VERTHYS_OK);
    CHECK_EQ(Verthys_FindLidByName(h, "preview_42", 10, &found, &lid),
             VERTHYS_OK);
    CHECK_EQ(found, 0u);

    /* 同名多条：返回首个存活；前一条删除后命中后一条 */
    CHECK_EQ(rec_add(h, VERTHYS_RECORD_PHOTO, "dup", "1", &d1), VERTHYS_OK);
    CHECK_EQ(rec_add(h, VERTHYS_RECORD_PHOTO, "dup", "2", &d2), VERTHYS_OK);
    CHECK_EQ(Verthys_FindLidByName(h, "dup", 3, &found, &lid), VERTHYS_OK);
    CHECK_EQ(found, 1u);
    CHECK_EQ(lid, d1);
    CHECK_EQ(Verthys_DeleteRecord(h, d1), VERTHYS_OK);
    CHECK_EQ(Verthys_FindLidByName(h, "dup", 3, &found, &lid), VERTHYS_OK);
    CHECK_EQ(found, 1u);
    CHECK_EQ(lid, d2);

    /* 跨重启稳定：重开后名称索引仍可查 */
    CHECK_EQ(Verthys_Lock(h), VERTHYS_OK);
    CHECK_EQ(Verthys_V4Unlock(h, NAME_PATH, REC_PW, strlen(REC_PW)),
             VERTHYS_OK);
    CHECK_EQ(Verthys_FindLidByName(h, "preview_43", 10, &found, &lid),
             VERTHYS_OK);
    CHECK_EQ(found, 1u);
    CHECK_EQ(lid, q1);

    CHECK_EQ(Verthys_Lock(h), VERTHYS_OK);
    CHECK_EQ(Verthys_FindLidByName(h, "preview_43", 10, &found, &lid),
             VERTHYS_ERR_LOCKED);

    CHECK_EQ(Verthys_Deinit(h), VERTHYS_OK);
    remove(NAME_PATH);
    return 0;
}

TEST(api_records_require_unlock)
{
    VerthysHandle h = NULL;
    VerthysRecord r;
    uint64_t id = 0;

    remove(REC_PATH);
    CHECK_EQ(Verthys_Init(&h), VERTHYS_OK);
    memset(&r, 0, sizeof(r));
    CHECK_EQ(Verthys_AddRecord(h, &r, &id), VERTHYS_ERR_LOCKED);
    CHECK_EQ(Verthys_GetSummaryCount(h, &id), VERTHYS_ERR_LOCKED);
    CHECK_EQ(Verthys_Deinit(h), VERTHYS_OK);
    return 0;
}

#define RECLAIM_API_PATH "api_reclaim.vty"
#define RECLAIM_API_REC_BYTES (32u * 1024u)
#define RECLAIM_API_RECORDS 30u

static uint64_t api_reclaim_file_size(const char *path)
{
    WIN32_FILE_ATTRIBUTE_DATA data;

    if (!GetFileAttributesExA(path, GetFileExInfoStandard, &data)) return 0;
    return ((uint64_t)data.nFileSizeHigh << 32) | (uint64_t)data.nFileSizeLow;
}

static int api_reclaim_fill(VerthysHandle h, VerthysRecord *records,
                            const uint8_t *payload, uint64_t *ids,
                            uint64_t round)
{
    uint64_t i;

    for (i = 0; i < RECLAIM_API_RECORDS; i++) {
        char name[40];

        snprintf(name, sizeof(name), "reclaim-%llu-%02llu",
                 (unsigned long long)round, (unsigned long long)i);
        memset(records, 0, sizeof(*records));
        records->type = VERTHYS_RECORD_ACCOUNT;
        records->name = name;
        records->name_len = strlen(name);
        records->data = payload;
        records->data_len = RECLAIM_API_REC_BYTES;
        CHECK_EQ(Verthys_AddRecord(h, records, &ids[i]), VERTHYS_OK);
    }
    return 0;
}

/* 分配夹具后的断言统一走清理出口：失败时释放夹具，避免静态分析
 * 把测试提前返回当成堆泄漏。 */
#define API_TEST_REQUIRE(cond) do { \
    if (!(cond)) { \
        printf("  [CHECK FAIL] %s @ %s:%d\n", #cond, __FILE__, __LINE__); \
        rc = 1; \
        goto test_cleanup; \
    } \
} while (0)

#define API_TEST_REQUIRE_EQ(actual, expected) do { \
    long _a = (long)(actual); long _e = (long)(expected); \
    if (_a != _e) { \
        printf("  [CHECK_EQ FAIL] %s=%ld != %s=%ld @ %s:%d\n", \
               #actual, _a, #expected, _e, __FILE__, __LINE__); \
        rc = 1; \
        goto test_cleanup; \
    } \
} while (0)

/* 删除即回收：删除返回后空间立即可复用，尾部落盘随提交截断；
 * 重复「导入 → 全删」不得让容器大小随轮次线性增长。 */
TEST(api_delete_reclaims_space)
{
    VerthysHandle h = NULL;
    VerthysStorageStats st;
    VerthysRecord rec;
    VerthysRecord *records = NULL;
    char code[VTY_RECOVERY_TEXT_BUF];
    uint8_t *payload = NULL;
    uint64_t ids[RECLAIM_API_RECORDS];
    uint64_t live_count = 0;
    uint64_t before_size = 0, after_size = 0, second_size = 0;
    uint64_t i;
    int rc = 1;

    remove(RECLAIM_API_PATH);
    payload = (uint8_t *)malloc(RECLAIM_API_REC_BYTES);
    records = (VerthysRecord *)calloc(1, sizeof(VerthysRecord));
    API_TEST_REQUIRE(payload != NULL);
    API_TEST_REQUIRE(records != NULL);
    memset(payload, 0xA7, RECLAIM_API_REC_BYTES);

    API_TEST_REQUIRE_EQ(Verthys_Init(&h), VERTHYS_OK);
    API_TEST_REQUIRE_EQ(Verthys_V4Create(h, RECLAIM_API_PATH, REC_PW,
                                         strlen(REC_PW), code, sizeof(code)),
                        VERTHYS_OK);

    API_TEST_REQUIRE_EQ(api_reclaim_fill(h, records, payload, ids, 1u), 0);
    before_size = api_reclaim_file_size(RECLAIM_API_PATH);
    API_TEST_REQUIRE(before_size >
                     RECLAIM_API_RECORDS * RECLAIM_API_REC_BYTES);
    for (i = 0; i < RECLAIM_API_RECORDS; i++) {
        API_TEST_REQUIRE_EQ(Verthys_DeleteRecord(h, ids[i]), VERTHYS_OK);
    }
    after_size = api_reclaim_file_size(RECLAIM_API_PATH);
    API_TEST_REQUIRE(after_size > 0u);
    /* 全部删除后活段与退役节点均已回收，文件应明显小于导入后大小。 */
    API_TEST_REQUIRE(after_size +
                         RECLAIM_API_RECORDS * RECLAIM_API_REC_BYTES / 2u <
                     before_size);
    memset(&st, 0, sizeof(st));
    API_TEST_REQUIRE_EQ(Verthys_GetStorageStats(h, &st), VERTHYS_OK);
    API_TEST_REQUIRE(st.record_count == 0u);
    /* 非尾部空洞需由后续写入复用，不要求立即物理压实；这里只要求
     * 文件整体已回落到导入前的量级。 */
    API_TEST_REQUIRE(st.reclaimable_bytes < st.file_size);
    API_TEST_REQUIRE_EQ(Verthys_GetSummaryCount(h, &live_count), VERTHYS_OK);
    API_TEST_REQUIRE_EQ(live_count, 0u);
    API_TEST_REQUIRE_EQ(Verthys_GetRecord(h, ids[0], &rec),
                        VERTHYS_ERR_NOTFOUND);

    /* 第二轮：再次导入并全删，大小必须收敛而不是继续增长。 */
    API_TEST_REQUIRE_EQ(api_reclaim_fill(h, records, payload, ids, 2u), 0);
    for (i = 0; i < RECLAIM_API_RECORDS; i++) {
        API_TEST_REQUIRE_EQ(Verthys_DeleteRecord(h, ids[i]), VERTHYS_OK);
    }
    second_size = api_reclaim_file_size(RECLAIM_API_PATH);
    API_TEST_REQUIRE(second_size > 0u);
    API_TEST_REQUIRE(second_size <= after_size + 64u * 1024u);

    API_TEST_REQUIRE_EQ(Verthys_Lock(h), VERTHYS_OK);
    API_TEST_REQUIRE_EQ(Verthys_V4Unlock(h, RECLAIM_API_PATH, REC_PW,
                                         strlen(REC_PW)),
                        VERTHYS_OK);
    API_TEST_REQUIRE_EQ(Verthys_GetSummaryCount(h, &live_count), VERTHYS_OK);
    API_TEST_REQUIRE_EQ(live_count, 0u);
    API_TEST_REQUIRE_EQ(Verthys_Lock(h), VERTHYS_OK);
    API_TEST_REQUIRE_EQ(Verthys_Deinit(h), VERTHYS_OK);

    remove(RECLAIM_API_PATH);
    rc = 0;

test_cleanup:
    free(records);
    free(payload);
    return rc;
}

#define COMPACT_API_PATH "api_compact.vty"
#define COMPACT_API_REC_BYTES (64u * 1024u)
#define COMPACT_API_RECORDS 20u

typedef struct {
    uint32_t calls;
    uint32_t saw_copied;
    uint32_t saw_committed;
    uint64_t max_records;
} CompactProgressProbe;

static int compact_progress_probe(void *user, const VerthysRotateInfo *info)
{
    CompactProgressProbe *p = (CompactProgressProbe *)user;

    if (p == NULL || info == NULL) return 0;
    p->calls++;
    if (info->stage == VERTHYS_V4_ROTATE_STAGE_COPIED) p->saw_copied = 1u;
    if (info->stage == VERTHYS_V4_ROTATE_STAGE_COMMITTED) p->saw_committed = 1u;
    if (info->records > p->max_records) p->max_records = info->records;
    return 0;
}

/* 取消探针：复制开始后返回非 0，压实必须放弃临时库并保持源库可用。 */
static int compact_cancel_probe(void *user, const VerthysRotateInfo *info)
{
    uint32_t *seen = (uint32_t *)user;

    if (seen == NULL || info == NULL) return 0;
    (*seen)++;
    return *seen >= 3u ? 1 : 0;
}

/* 压实：中间删除留下的空洞必须被物理回收，且记录 ID/内容保持不变。 */
TEST(api_compact_preserves_ids_and_shrinks)
{
    VerthysHandle h = NULL;
    VerthysStorageStats st;
    VerthysRecord rec;
    uint8_t *payload = NULL;
    char code[VTY_RECOVERY_TEXT_BUF];
    char names[COMPACT_API_RECORDS][32];
    uint64_t ids[COMPACT_API_RECORDS];
    uint64_t before_size = 0, deleted_size = 0, compacted_size = 0;
    uint64_t live_count = 0;
    uint64_t i;
    int rc = 1;

    remove(COMPACT_API_PATH);
    payload = (uint8_t *)malloc(COMPACT_API_REC_BYTES);
    API_TEST_REQUIRE(payload != NULL);
    memset(payload, 0x5A, COMPACT_API_REC_BYTES);

    API_TEST_REQUIRE_EQ(Verthys_Init(&h), VERTHYS_OK);
    API_TEST_REQUIRE_EQ(Verthys_V4Create(h, COMPACT_API_PATH, REC_PW,
                                         strlen(REC_PW), code, sizeof(code)),
                        VERTHYS_OK);

    for (i = 0; i < COMPACT_API_RECORDS; i++) {
        snprintf(names[i], sizeof(names[i]), "compact-%02llu",
                 (unsigned long long)i);
        memset(&rec, 0, sizeof(rec));
        rec.type = VERTHYS_RECORD_ACCOUNT;
        rec.name = names[i];
        rec.name_len = strlen(names[i]);
        rec.data = payload;
        rec.data_len = COMPACT_API_REC_BYTES;
        API_TEST_REQUIRE_EQ(Verthys_AddRecord(h, &rec, &ids[i]), VERTHYS_OK);
    }
    before_size = api_reclaim_file_size(COMPACT_API_PATH);
    API_TEST_REQUIRE(before_size > 0u);

    /* 删除前半段：尾部仍有活记录，普通删除不会做物理压实。 */
    for (i = 0; i < COMPACT_API_RECORDS / 2u; i++) {
        API_TEST_REQUIRE_EQ(Verthys_DeleteRecord(h, ids[i]), VERTHYS_OK);
    }
    deleted_size = api_reclaim_file_size(COMPACT_API_PATH);
    API_TEST_REQUIRE(deleted_size > 0u);

    {
        CompactProgressProbe probe;
        memset(&probe, 0, sizeof(probe));
        API_TEST_REQUIRE_EQ(Verthys_CompactEx(h, compact_progress_probe, &probe),
                            VERTHYS_OK);
        API_TEST_REQUIRE(probe.calls > 0u);
        API_TEST_REQUIRE(probe.saw_copied == 1u);
        API_TEST_REQUIRE(probe.saw_committed == 1u);
        API_TEST_REQUIRE(probe.max_records == COMPACT_API_RECORDS / 2u);
    }
    compacted_size = api_reclaim_file_size(COMPACT_API_PATH);
    API_TEST_REQUIRE(compacted_size > 0u);
    API_TEST_REQUIRE(compacted_size +
                         (COMPACT_API_RECORDS / 2u) * COMPACT_API_REC_BYTES / 2u <
                     deleted_size);

    memset(&st, 0, sizeof(st));
    API_TEST_REQUIRE_EQ(Verthys_GetStorageStats(h, &st), VERTHYS_OK);
    API_TEST_REQUIRE(st.record_count == COMPACT_API_RECORDS / 2u);
    API_TEST_REQUIRE(st.reclaimable_bytes < st.file_size / 4u);
    API_TEST_REQUIRE_EQ(Verthys_GetSummaryCount(h, &live_count), VERTHYS_OK);
    API_TEST_REQUIRE(live_count == COMPACT_API_RECORDS / 2u);

    /* ID 与内容保真：压实不允许重排 ID，否则块引用与台账全部失配。 */
    for (i = COMPACT_API_RECORDS / 2u; i < COMPACT_API_RECORDS; i++) {
        memset(&rec, 0, sizeof(rec));
        API_TEST_REQUIRE_EQ(Verthys_GetRecord(h, ids[i], &rec), VERTHYS_OK);
        API_TEST_REQUIRE(rec.type == VERTHYS_RECORD_ACCOUNT);
        API_TEST_REQUIRE(rec.name_len == strlen(names[i]));
        API_TEST_REQUIRE(memcmp(rec.name, names[i], rec.name_len) == 0);
        API_TEST_REQUIRE(rec.data_len == COMPACT_API_REC_BYTES);
        API_TEST_REQUIRE(memcmp(rec.data, payload, COMPACT_API_REC_BYTES) == 0);
    }
    /* 取消必须放弃临时库且源库保持可读：回调返回非 0 后按 POLICY 返回。 */
    {
        uint32_t cancel_calls = 0;
        API_TEST_REQUIRE_EQ(Verthys_CompactEx(h, compact_cancel_probe,
                                              &cancel_calls),
                            VERTHYS_ERR_POLICY);
        API_TEST_REQUIRE(cancel_calls >= 3u);
        API_TEST_REQUIRE_EQ(Verthys_GetSummaryCount(h, &live_count), VERTHYS_OK);
        API_TEST_REQUIRE(live_count == COMPACT_API_RECORDS / 2u);
        memset(&rec, 0, sizeof(rec));
        API_TEST_REQUIRE_EQ(Verthys_GetRecord(h, ids[COMPACT_API_RECORDS - 1u],
                                              &rec),
                            VERTHYS_OK);
        API_TEST_REQUIRE(rec.data_len == COMPACT_API_REC_BYTES);
    }
    API_TEST_REQUIRE_EQ(Verthys_ClearRecordCache(h), VERTHYS_OK);

    API_TEST_REQUIRE_EQ(Verthys_Lock(h), VERTHYS_OK);
    API_TEST_REQUIRE_EQ(Verthys_V4Unlock(h, COMPACT_API_PATH, REC_PW,
                                         strlen(REC_PW)),
                        VERTHYS_OK);
    API_TEST_REQUIRE_EQ(Verthys_GetSummaryCount(h, &live_count), VERTHYS_OK);
    API_TEST_REQUIRE(live_count == COMPACT_API_RECORDS / 2u);
    API_TEST_REQUIRE_EQ(Verthys_GetRecord(h, ids[COMPACT_API_RECORDS - 1u],
                                          &rec),
                        VERTHYS_OK);
    API_TEST_REQUIRE(rec.data_len == COMPACT_API_REC_BYTES);
    API_TEST_REQUIRE_EQ(Verthys_Lock(h), VERTHYS_OK);
    API_TEST_REQUIRE_EQ(Verthys_Deinit(h), VERTHYS_OK);

    remove(COMPACT_API_PATH);
    rc = 0;

test_cleanup:
    free(payload);
    return rc;
}

#undef API_TEST_REQUIRE
#undef API_TEST_REQUIRE_EQ

/* 压实不得要求已销毁模块的密钥：文件模块删除后仍必须可压实/解锁。 */
TEST(api_compact_deleted_file_module)
{
    VerthysHandle h = NULL;
    VerthysStorageStats st;
    VerthysRecord rec;
    char code[VTY_RECOVERY_TEXT_BUF];
    uint64_t id = 0;

    remove(COMPACT_API_PATH);
    CHECK_EQ(Verthys_Init(&h), VERTHYS_OK);
    CHECK_EQ(Verthys_V4Create(h, COMPACT_API_PATH, REC_PW, strlen(REC_PW),
                              code, sizeof(code)), VERTHYS_OK);
    CHECK_EQ(Verthys_V4ModuleDelete(h, VERTHYS_MODULE_FILEVERTHYS,
                                    REC_PW, strlen(REC_PW), "DELETE"),
             VERTHYS_OK);
    memset(&rec, 0, sizeof(rec));
    rec.type = VERTHYS_RECORD_ACCOUNT;
    rec.name = "after-module-delete";
    rec.name_len = strlen(rec.name);
    rec.data = "payload";
    rec.data_len = strlen(rec.data);
    CHECK_EQ(Verthys_AddRecord(h, &rec, &id), VERTHYS_OK);

    CHECK_EQ(Verthys_Compact(h), VERTHYS_OK);
    memset(&st, 0, sizeof(st));
    CHECK_EQ(Verthys_GetStorageStats(h, &st), VERTHYS_OK);
    CHECK(st.record_count >= 1u);
    CHECK_EQ(Verthys_Lock(h), VERTHYS_OK);
    CHECK_EQ(Verthys_V4Unlock(h, COMPACT_API_PATH, REC_PW, strlen(REC_PW)),
             VERTHYS_OK);
    memset(&rec, 0, sizeof(rec));
    CHECK_EQ(Verthys_GetRecord(h, id, &rec), VERTHYS_OK);
    CHECK(rec.data_len == strlen("payload"));
    CHECK_EQ(Verthys_Lock(h), VERTHYS_OK);
    CHECK_EQ(Verthys_Deinit(h), VERTHYS_OK);
    remove(COMPACT_API_PATH);
    return 0;
}

/* 批量新增：单次提交、ID 单调、逐条可读、重开持久，参数边界整批拒绝。 */
TEST(api_add_records_batch_roundtrip)
{
    static const char *path = "api_add_records.vty";
    VerthysHandle h = NULL;
    VerthysRecord recs[4];
    VerthysRecord got;
    VerthysContainerInfo info;
    uint64_t ids[4];
    uint64_t count = 0;
    char code[VTY_RECOVERY_TEXT_BUF];
    uint32_t i;

    remove(path);
    memset(recs, 0, sizeof(recs));
    memset(ids, 0, sizeof(ids));
    CHECK_EQ(Verthys_Init(&h), VERTHYS_OK);
    CHECK_EQ(Verthys_V4Create(h, path, REC_PW, strlen(REC_PW),
                              code, sizeof(code)), VERTHYS_OK);

    for (i = 0u; i < 4u; i++) {
        recs[i].type = (i % 2u == 0u) ? VERTHYS_RECORD_ACCOUNT
                                     : VERTHYS_RECORD_PHOTO;
        recs[i].name = (i == 0u) ? "batch-a" : "batch-b";
        recs[i].name_len = strlen(recs[i].name);
        recs[i].data = (const uint8_t *)"payload";
        recs[i].data_len = 7u;
    }

    CHECK_EQ(Verthys_AddRecords(h, recs, 4, ids), VERTHYS_OK);
    for (i = 0u; i < 4u; i++) {
        CHECK(ids[i] > 0u);
        if (i > 0u) CHECK(ids[i] > ids[i - 1u]);
    }

    /* 逐条可读且类型/名称/数据与输入一致（借用指针即时读取） */
    for (i = 0u; i < 4u; i++) {
        memset(&got, 0, sizeof(got));
        CHECK_EQ(Verthys_GetRecord(h, ids[i], &got), VERTHYS_OK);
        CHECK_EQ((uint32_t)got.type, (uint32_t)recs[i].type);
        CHECK_EQ(got.name_len, recs[i].name_len);
        CHECK_EQ(memcmp(got.name, recs[i].name, recs[i].name_len), 0);
        CHECK_EQ(got.data_len, recs[i].data_len);
        CHECK_EQ(memcmp(got.data, recs[i].data, recs[i].data_len), 0);
        CHECK_EQ(Verthys_ClearRecordCache(h), VERTHYS_OK);
    }

    CHECK_EQ(Verthys_GetSummaryCount(h, &count), VERTHYS_OK);
    CHECK_EQ(count, 4u);
    CHECK_EQ(Verthys_GetContainerInfo(h, &info), VERTHYS_OK);
    CHECK_EQ(info.record_count, 4u);

    /* 参数边界：空批 / 越限 / 空指针 / 非法长度均整批拒绝，且不产生写入 */
    CHECK_EQ(Verthys_AddRecords(h, recs, 0, ids), VERTHYS_ERR_INVALID);
    {
        VerthysRecord many[VERTHYS_ADD_RECORDS_MAX + 1u];
        memset(many, 0, sizeof(many));
        CHECK_EQ(Verthys_AddRecords(h, many, VERTHYS_ADD_RECORDS_MAX + 1u, ids),
                 VERTHYS_ERR_INVALID);
    }
    CHECK_EQ(Verthys_AddRecords(h, NULL, 1, ids), VERTHYS_ERR_INVALID);
    CHECK_EQ(Verthys_AddRecords(h, recs, 1, NULL), VERTHYS_ERR_INVALID);
    {
        VerthysRecord bad;
        memset(&bad, 0, sizeof(bad));
        bad.name = NULL;
        bad.name_len = 3u;
        ids[0] = 777u;
        CHECK_EQ(Verthys_AddRecords(h, &bad, 1, ids), VERTHYS_ERR_INVALID);
        CHECK_EQ(ids[0], 0u);
    }
    {
        VerthysRecord bad;
        memset(&bad, 0, sizeof(bad));
        bad.name = "x";
        bad.name_len = 1u;
        bad.data = (const uint8_t *)"d";
        bad.data_len = 10u * 1024u * 1024u;
        CHECK_EQ(Verthys_AddRecords(h, &bad, 1, ids), VERTHYS_ERR_RESOURCE_LIMIT);
    }
    CHECK_EQ(Verthys_GetSummaryCount(h, &count), VERTHYS_OK);
    CHECK_EQ(count, 4u);

    /* 关闭重开：批量写入的记录与容器计数均持久 */
    CHECK_EQ(Verthys_Lock(h), VERTHYS_OK);
    CHECK_EQ(Verthys_V4Unlock(h, path, REC_PW, strlen(REC_PW)), VERTHYS_OK);
    CHECK_EQ(Verthys_GetSummaryCount(h, &count), VERTHYS_OK);
    CHECK_EQ(count, 4u);
    memset(&got, 0, sizeof(got));
    CHECK_EQ(Verthys_GetRecord(h, ids[3], &got), VERTHYS_OK);
    CHECK_EQ(got.name_len, recs[3].name_len);
    CHECK_EQ(memcmp(got.name, recs[3].name, recs[3].name_len), 0);

    CHECK_EQ(Verthys_ClearRecordCache(h), VERTHYS_OK);
    CHECK_EQ(Verthys_Lock(h), VERTHYS_OK);
    CHECK_EQ(Verthys_Deinit(h), VERTHYS_OK);
    remove(path);
    return 0;
}

/* 原子替换：旧记录墓碑化与新记录写入同一次提交，重开仍单条。 */
TEST(api_replace_record_atomic)
{
    static const char *path = "api_replace_record.vty";
    VerthysHandle h = NULL;
    VerthysRecord r;
    VerthysRecord got;
    uint64_t old_id = 0, new_id = 0, next_id = 0;
    uint64_t count = 0;
    char code[VTY_RECOVERY_TEXT_BUF];

    remove(path);
    CHECK_EQ(Verthys_Init(&h), VERTHYS_OK);
    CHECK_EQ(Verthys_V4Create(h, path, REC_PW, strlen(REC_PW),
                              code, sizeof(code)), VERTHYS_OK);

    CHECK_EQ(rec_add(h, VERTHYS_RECORD_ACCOUNT, "global-key",
                     "old-payload", &old_id), VERTHYS_OK);

    memset(&r, 0, sizeof(r));
    r.type = VERTHYS_RECORD_ACCOUNT;
    r.name = "global-key";
    r.name_len = strlen(r.name);
    r.data = (const uint8_t *)"new-payload";
    r.data_len = strlen((const char *)r.data);

    /* 参数边界：零 ID / 空记录 / 空输出均拒绝 */
    CHECK_EQ(Verthys_ReplaceRecord(h, 0u, &r, &new_id), VERTHYS_ERR_INVALID);
    CHECK_EQ(Verthys_ReplaceRecord(h, old_id, NULL, &new_id), VERTHYS_ERR_INVALID);
    CHECK_EQ(Verthys_ReplaceRecord(h, old_id, &r, NULL), VERTHYS_ERR_INVALID);

    /* 不存在的旧 ID：NOTFOUND 且零副作用 */
    CHECK_EQ(Verthys_ReplaceRecord(h, old_id + 100u, &r, &new_id),
             VERTHYS_ERR_NOTFOUND);
    CHECK_EQ(new_id, 0u);

    /* 成功：新 ID 单调，旧记录不可读，新记录内容正确，存活记录仍单条 */
    CHECK_EQ(Verthys_ReplaceRecord(h, old_id, &r, &new_id), VERTHYS_OK);
    CHECK(new_id > old_id);
    memset(&got, 0, sizeof(got));
    CHECK_EQ(Verthys_GetRecord(h, old_id, &got), VERTHYS_ERR_NOTFOUND);
    CHECK_EQ(Verthys_ClearRecordCache(h), VERTHYS_OK);
    memset(&got, 0, sizeof(got));
    CHECK_EQ(Verthys_GetRecord(h, new_id, &got), VERTHYS_OK);
    CHECK_EQ(got.data_len, r.data_len);
    CHECK_EQ(memcmp(got.data, r.data, r.data_len), 0);
    CHECK_EQ(got.name_len, r.name_len);
    CHECK_EQ(memcmp(got.name, r.name, r.name_len), 0);
    CHECK_EQ(Verthys_GetSummaryCount(h, &count), VERTHYS_OK);
    CHECK_EQ(count, 1u);

    /* 已墓碑化的旧 ID 不可再次替换 */
    CHECK_EQ(Verthys_ReplaceRecord(h, old_id, &r, &next_id),
             VERTHYS_ERR_NOTFOUND);

    /* 关闭重开：仍仅一条，且新内容持久、旧 ID 永久不可读 */
    CHECK_EQ(Verthys_ClearRecordCache(h), VERTHYS_OK);
    CHECK_EQ(Verthys_Lock(h), VERTHYS_OK);
    CHECK_EQ(Verthys_V4Unlock(h, path, REC_PW, strlen(REC_PW)), VERTHYS_OK);
    CHECK_EQ(Verthys_GetSummaryCount(h, &count), VERTHYS_OK);
    CHECK_EQ(count, 1u);
    memset(&got, 0, sizeof(got));
    CHECK_EQ(Verthys_GetRecord(h, new_id, &got), VERTHYS_OK);
    CHECK_EQ(got.data_len, r.data_len);
    CHECK_EQ(memcmp(got.data, r.data, r.data_len), 0);
    CHECK_EQ(Verthys_GetRecord(h, old_id, &got), VERTHYS_ERR_NOTFOUND);

    CHECK_EQ(Verthys_ClearRecordCache(h), VERTHYS_OK);
    CHECK_EQ(Verthys_Lock(h), VERTHYS_OK);
    CHECK_EQ(Verthys_Deinit(h), VERTHYS_OK);
    remove(path);
    return 0;
}

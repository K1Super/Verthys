/*
 * test_api_perf.c — 公共 API 性能基线
 *
 * 覆盖：
 *   - 10,000 条记录的批量写入与全量扫描
 *   - 1,000 条记录的导出
 *
 * 规模由环境变量覆盖：
 *   VERTHYS_PERF_API_SCAN_RECORDS（默认 10000）
 *   VERTHYS_PERF_API_EXPORT_RECORDS（默认 1000）
 *
 * 公共 API 在开启调用者签名校验的构建中会返回 UNAUTHORIZED；此时打印
 * SKIP 并返回成功，由关闭调用者签名的功能测试构建执行真实基准。
 */
#include "verthys_test.h"
#include "verthys.h"
#include "verthys_api_utils.h"
#include "vty_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define API_PERF_BATCH 512u
#define API_PERF_DATA_BYTES 32u
#define API_PERF_NAME_BYTES 32u

static unsigned api_perf_env_u32(const char *name, unsigned fallback)
{
    const char *raw = getenv(name);
    unsigned long value;

    if (raw == NULL || raw[0] == '\0') return fallback;
    value = strtoul(raw, NULL, 10);
    if (value == 0ul || value > 65536ul) return fallback;
    return (unsigned)value;
}

static VerthysResult api_perf_add_batch(VerthysHandle handle,
                                        unsigned start,
                                        unsigned count,
                                        uint8_t *data)
{
    VerthysRecord records[API_PERF_BATCH];
    uint64_t ids[API_PERF_BATCH];
    char names[API_PERF_BATCH][API_PERF_NAME_BYTES];
    unsigned i;

    if (count == 0 || count > API_PERF_BATCH) return VERTHYS_ERR_INVALID;
    memset(records, 0, sizeof(records));
    for (i = 0; i < count; i++) {
        snprintf(names[i], sizeof(names[i]), "api_perf_%08u", start + i);
        records[i].type = VERTHYS_RECORD_ACCOUNT;
        records[i].name = (const uint8_t *)names[i];
        records[i].name_len = strlen(names[i]);
        records[i].data = data;
        records[i].data_len = API_PERF_DATA_BYTES;
    }
    return Verthys_AddRecords(handle, records, count, ids);
}

static VerthysResult api_perf_fill(VerthysHandle handle, unsigned total, uint8_t *data)
{
    unsigned done = 0;
    VerthysResult rc;

    rc = Verthys_BulkImportBegin(handle);
    if (rc != VERTHYS_OK) return rc;
    while (done < total) {
        unsigned count = total - done;
        if (count > API_PERF_BATCH) count = API_PERF_BATCH;
        rc = api_perf_add_batch(handle, done, count, data);
        if (rc != VERTHYS_OK) return rc;
        done += count;
    }
    return Verthys_BulkImportCommit(handle);
}

static VerthysResult api_perf_scan(VerthysHandle handle, unsigned expected, uint64_t *elapsed_ms)
{
    VerthysScanCursor *cursor = NULL;
    VerthysRecord records[API_PERF_BATCH];
    uint64_t lids[API_PERF_BATCH];
    uint64_t failed[API_PERF_BATCH];
    uint64_t total = 0;
    uint64_t t0;
    VerthysResult rc;

    rc = Verthys_ScanOpen(handle, 0, API_PERF_BATCH, &cursor);
    if (rc != VERTHYS_OK) return rc;

    t0 = verthys_monotonic_ms();
    for (;;) {
        uint64_t count = 0;
        uint64_t failed_count = 0;
        uint64_t i;

        rc = Verthys_ScanFetch(cursor, records, lids, API_PERF_BATCH,
                               &count, failed, &failed_count);
        if (rc != VERTHYS_OK) {
            Verthys_ScanClose(cursor);
            return rc;
        }
        if (count == 0) break;
        for (i = 0; i < count; i++) {
            (void)Verthys_ScanRecordFree(&records[i]);
        }
        total += count;
    }
    *elapsed_ms = verthys_monotonic_ms() - t0;
    (void)Verthys_ScanClose(cursor);
    return total == (uint64_t)expected ? VERTHYS_OK : VERTHYS_ERR_CORRUPT;
}

TEST(api_perf_scan_export)
{
    unsigned scan_records = api_perf_env_u32("VERTHYS_PERF_API_SCAN_RECORDS", 10000u);
    unsigned export_records = api_perf_env_u32("VERTHYS_PERF_API_EXPORT_RECORDS", 1000u);
    uint8_t data[API_PERF_DATA_BYTES];
    char code[256];
    VerthysHandle scan_handle = NULL;
    VerthysHandle export_handle = NULL;
    VerthysResult rc;
    uint64_t scan_ms = 0;
    uint64_t export_ms = 0;
    uint64_t t0;
    unsigned i;

    for (i = 0; i < sizeof(data); i++) {
        data[i] = (uint8_t)(i * 37u + 11u);
    }

    remove("perf_api_scan.verthys");
    remove("perf_api_export.verthys");
    remove("perf_api_export.bin");

    rc = Verthys_Init(&scan_handle);
    if (rc == VERTHYS_ERR_UNAUTHORIZED) {
        printf("  [PERF] api scan/export skipped: caller signature required\n");
        return 0;
    }
    CHECK_EQ(rc, VERTHYS_OK);
    CHECK_EQ(Verthys_V4Create(scan_handle, "perf_api_scan.verthys",
                              "api-perf-pass", strlen("api-perf-pass"),
                              code, sizeof(code)),
             VERTHYS_OK);
    CHECK_EQ(api_perf_fill(scan_handle, scan_records, data), VERTHYS_OK);
    CHECK_EQ(api_perf_scan(scan_handle, scan_records, &scan_ms), VERTHYS_OK);
    printf("  [PERF] api scan %u records in %llu ms\n",
           scan_records, (unsigned long long)scan_ms);
    CHECK(scan_ms < 60000u);
    CHECK_EQ(Verthys_Lock(scan_handle), VERTHYS_OK);
    CHECK_EQ(Verthys_Deinit(scan_handle), VERTHYS_OK);

    rc = Verthys_Init(&export_handle);
    CHECK_EQ(rc, VERTHYS_OK);
    CHECK_EQ(Verthys_V4Create(export_handle, "perf_api_export.verthys",
                              "api-perf-pass", strlen("api-perf-pass"),
                              code, sizeof(code)),
             VERTHYS_OK);
    CHECK_EQ(api_perf_fill(export_handle, export_records, data), VERTHYS_OK);
    t0 = verthys_monotonic_ms();
    CHECK_EQ(Verthys_Export(export_handle, "perf_api_export.bin",
                            "api-perf-pass", strlen("api-perf-pass")),
             VERTHYS_OK);
    export_ms = verthys_monotonic_ms() - t0;
    printf("  [PERF] api export %u records in %llu ms\n",
           export_records, (unsigned long long)export_ms);
    CHECK(export_ms < 60000u);
    CHECK_EQ(Verthys_Lock(export_handle), VERTHYS_OK);
    CHECK_EQ(Verthys_Deinit(export_handle), VERTHYS_OK);

    remove("perf_api_scan.verthys");
    remove("perf_api_export.verthys");
    remove("perf_api_export.bin");
    return 0;
}

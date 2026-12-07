/*
 * audit_chain.h — 服务请求日志（独立 HMAC 链、滚动与启动校验）
 *
 * 该日志只记录 host 提交过请求并收到响应，不证明动作真实发生；
 * 文案与事件描述统一称为“请求日志”。
 */
#ifndef VTY_AUDIT_CHAIN_H
#define VTY_AUDIT_CHAIN_H

#include <windows.h>
#include <stddef.h>
#include <stdint.h>

#include "service_util.h"
#include "vty_svc_protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VTY_AUDIT_DIR_NAME L"Audit"
#define VTY_AUDIT_LOG_FILE_NAME L"request.log"
#define VTY_AUDIT_KEY_FILE_NAME L"audit_hmac.key"
#define VTY_AUDIT_STATE_FILE_NAME L"audit_state.bin"
#define VTY_AUDIT_TEMP_FILE_NAME L"audit_state.tmp"

#define VTY_AUDIT_LOG_MAX_BYTES (16ull * 1024ull * 1024ull)
#define VTY_AUDIT_LOG_MAX_FILES 8u
/* 连续非致命写入失败达到该阈值后转为 anomaly，供安全面板反映。 */
#define VTY_AUDIT_TRANSIENT_FAILURE_LIMIT 3u

typedef struct VtyAuditResult {
    uint16_t status;
    uint64_t sequence;
    uint8_t prev_hash[32];
    uint8_t hmac[32];
} VtyAuditResult;

typedef struct VtyAuditChain {
    SRWLOCK lock;
    wchar_t audit_dir[VTY_PATH_MAX];
    wchar_t state_dir[VTY_PATH_MAX];
    uint8_t hmac_key[32];
    uint64_t sequence;
    uint8_t last_hmac[32];
    uint64_t current_first_seq;
    uint64_t max_file_bytes;
    uint32_t max_files;
    uint32_t transient_failures;
    int current_has_records;
    int key_present;
    int initialized;
    int anomaly;
    int emit_events;
} VtyAuditChain;

/*
 * 初始化内存结构，不读写磁盘。key 为 NULL 时链处于不可用状态，
 * AUDIT_APPEND 返回 UNAVAILABLE；用于密钥缺失但服务仍需继续运行。
 */
int vty_audit_chain_init(VtyAuditChain *chain, const wchar_t *audit_dir,
                         const wchar_t *state_dir, const uint8_t key[32],
                         int emit_events);

/*
 * 读取 audit_state.bin 并校验请求日志末条记录。
 * 成功返回 0；日志缺失、末条不一致、状态损坏或密钥缺失返回 -1，
 * 同时置 anomaly 并写事件日志 3010（emit_events 为真时）。
 */
int vty_audit_chain_load(VtyAuditChain *chain);

/*
 * 追加一条请求日志。成功时 out->status=OK 并回填 sequence/prev_hash/hmac；
 * 失败时 out->status 为 UNAVAILABLE（链不可用）或 INTERNAL（写入失败）。
 * 连续非致命写入失败达到 VTY_AUDIT_TRANSIENT_FAILURE_LIMIT 后链转 anomaly，
 * 后续调用返回 UNAVAILABLE；因日志与状态未推进，重新加载（服务重启）可恢复。
 */
int vty_audit_chain_append(VtyAuditChain *chain,
                           const VtySvcAuditAppend *request,
                           VtyAuditResult *out);

int vty_audit_chain_is_anomaly(VtyAuditChain *chain);
int vty_audit_chain_is_ready(VtyAuditChain *chain);

void vty_audit_chain_destroy(VtyAuditChain *chain);

#if defined(VERTHYS_SERVICE_TEST_HOOKS) && VERTHYS_SERVICE_TEST_HOOKS
/* 仅供单元测试缩短滚动阈值；生产构建不暴露。 */
void vty_audit_chain_set_test_limits(VtyAuditChain *chain,
                                     uint64_t max_file_bytes,
                                     uint32_t max_files);
#endif

#ifdef __cplusplus
}
#endif

#endif /* VTY_AUDIT_CHAIN_H */

/*
 * quota_state.h — 持久配额桶（export_starts / unlock_failures）
 *
 * 设计约束：
 *   - 每桶最多 256 个时间戳，按 (kind, sid_hash) 分桶，桶数固定；
 *   - 状态独立持久化到 quota_state.bin（HMAC-SHA256），不改变既有
 *     machine_rate.bin 的 96B 固定格式；
 *   - 文件缺失视为空配额；校验失败进入 fail-closed，仅拒绝配额命令；
 *   - amount=0 为只读查询，不写入文件；amount>0 成功扣减后原子持久化。
 */
#ifndef VTY_QUOTA_STATE_H
#define VTY_QUOTA_STATE_H

#include <stdint.h>
#include <windows.h>

#include "service_util.h"
#include "vty_svc_protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VTY_QUOTA_SLOTS 16u
#define VTY_QUOTA_RING 256u
#define VTY_QUOTA_SID_BYTES 32u

#define VTY_QUOTA_EXPORT_STARTS_LIMIT 3u
#define VTY_QUOTA_EXPORT_STARTS_WINDOW_SEC 3600u
#define VTY_QUOTA_UNLOCK_FAILURES_LIMIT 5u
#define VTY_QUOTA_UNLOCK_FAILURES_WINDOW_SEC 60u

typedef struct VtyQuotaDecision {
    uint16_t status;
    uint32_t remaining;
    uint32_t retry_after_sec;
} VtyQuotaDecision;

typedef struct VtyQuotaSlot {
    int used;
    uint16_t kind;
    uint16_t count;
    uint8_t sid_hash[VTY_QUOTA_SID_BYTES];
    uint64_t timestamps[VTY_QUOTA_RING];
} VtyQuotaSlot;

typedef struct VtyQuotaState {
    SRWLOCK lock;
    wchar_t dir[VTY_PATH_MAX];
    uint8_t hmac_key[32];
    VtyQuotaSlot slots[VTY_QUOTA_SLOTS];
    int initialized;
    int fail_closed;
    int emit_events;
    int64_t test_utc_offset_100ns;
} VtyQuotaState;

int vty_quota_state_init(VtyQuotaState *state, const wchar_t *dir,
                         const uint8_t hmac_key[32], int emit_events);
int vty_quota_state_load(VtyQuotaState *state);
void vty_quota_state_destroy(VtyQuotaState *state);
void vty_quota_state_set_test_offset(VtyQuotaState *state,
                                     int64_t offset_100ns);

/*
 * 扣减或查询配额。返回 0 表示 decision 有效；-1 表示参数或状态错误，
 * 调用方按 INTERNAL 失败关闭。
 */
int vty_quota_state_take(VtyQuotaState *state, uint16_t kind, uint32_t amount,
                         const uint8_t sid_hash[VTY_QUOTA_SID_BYTES],
                         VtyQuotaDecision *decision);

/* 测试用：显式提供当前 UTC 秒，跳过服务时钟与测试偏移。 */
int vty_quota_state_take_at(VtyQuotaState *state, uint16_t kind,
                            uint32_t amount,
                            const uint8_t sid_hash[VTY_QUOTA_SID_BYTES],
                            uint64_t now_utc_sec,
                            VtyQuotaDecision *decision);

#ifdef __cplusplus
}
#endif

#endif /* VTY_QUOTA_STATE_H */

/*
 * quota_state.c — 持久配额桶实现
 *
 * 配额桶按 (kind, sid_hash) 隔离，窗口内保留最多 256 个时间戳。文件采用
 * 定长头 + 变长桶记录 + HMAC-SHA256；每次成功扣减后原子替换，因此服务
 * 重启后计数保留。文件损坏时只拒绝配额命令，不阻断服务启动。
 */

#include "quota_state.h"

#include <stddef.h>
#include <string.h>

#include "state_crypto.h"

#define VTY_QS_STATE_FILE L"quota_state.bin"
#define VTY_QS_TEMP_FILE L"quota_state.tmp"
#define VTY_QS_MAGIC 0x53515456u /* 'VTQS' */
#define VTY_QS_VERSION 1u
#define VTY_QS_HEADER_BYTES 16u
#define VTY_QS_SLOT_FIXED_BYTES 36u
#define VTY_QS_MAX_PAYLOAD                                                    \
    (VTY_QS_HEADER_BYTES +                                                    \
     VTY_QUOTA_SLOTS * (VTY_QS_SLOT_FIXED_BYTES + VTY_QUOTA_RING * 8u))
#define VTY_QS_MAX_BLOB (VTY_QS_MAX_PAYLOAD + VTY_HASH_BYTES)

#define VTY_QS_EVENT_STATE_CORRUPT 3001u

static int quota_kind_params(uint16_t kind, uint32_t *limit,
                             uint32_t *window_sec)
{
    if (kind == (uint16_t)VTY_SVC_QUOTA_KIND_EXPORT_STARTS) {
        *limit = VTY_QUOTA_EXPORT_STARTS_LIMIT;
        *window_sec = VTY_QUOTA_EXPORT_STARTS_WINDOW_SEC;
        return 0;
    }
    if (kind == (uint16_t)VTY_SVC_QUOTA_KIND_UNLOCK_FAILURES) {
        *limit = VTY_QUOTA_UNLOCK_FAILURES_LIMIT;
        *window_sec = VTY_QUOTA_UNLOCK_FAILURES_WINDOW_SEC;
        return 0;
    }
    return -1;
}

static int constant_time_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0;
    size_t i;
    for (i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static void report_corrupt(VtyQuotaState *state)
{
    state->fail_closed = 1;
    if (state->emit_events) {
        vty_event_log(EVENTLOG_ERROR_TYPE, VTY_QS_EVENT_STATE_CORRUPT,
                      L"quota state corrupted; quota commands fail-closed");
    }
}

static size_t serialize_locked(const VtyQuotaState *state, uint8_t *out,
                               size_t cap)
{
    size_t off = VTY_QS_HEADER_BYTES;
    uint16_t live = 0;
    uint32_t i;
    uint16_t j;

    if (cap < VTY_QS_HEADER_BYTES) {
        return 0;
    }
    memset(out, 0, VTY_QS_HEADER_BYTES);
    vty_svc_put_u32le(out, VTY_QS_MAGIC);
    vty_svc_put_u16le(out + 4u, (uint16_t)VTY_QS_VERSION);

    for (i = 0; i < VTY_QUOTA_SLOTS; i++) {
        const VtyQuotaSlot *slot = &state->slots[i];
        size_t need;
        if (!slot->used || slot->count == 0u) {
            continue;
        }
        need = VTY_QS_SLOT_FIXED_BYTES + (size_t)slot->count * 8u;
        if (off + need > cap) {
            return 0;
        }
        vty_svc_put_u16le(out + off, slot->kind);
        vty_svc_put_u16le(out + off + 2u, slot->count);
        memcpy(out + off + 4u, slot->sid_hash, VTY_QUOTA_SID_BYTES);
        for (j = 0; j < slot->count; j++) {
            vty_svc_put_u64le(out + off + VTY_QS_SLOT_FIXED_BYTES + (size_t)j * 8u,
                              slot->timestamps[j]);
        }
        off += need;
        live++;
    }
    vty_svc_put_u16le(out + 6u, live);
    return off;
}

static int deserialize_locked(VtyQuotaState *state, const uint8_t *payload,
                              size_t len)
{
    uint16_t live;
    size_t off = VTY_QS_HEADER_BYTES;
    uint32_t i;
    uint16_t n;

    if (len < VTY_QS_HEADER_BYTES ||
        vty_svc_get_u32le(payload) != VTY_QS_MAGIC ||
        vty_svc_get_u16le(payload + 4u) != (uint16_t)VTY_QS_VERSION) {
        return -1;
    }
    live = vty_svc_get_u16le(payload + 6u);
    if (live > (uint16_t)VTY_QUOTA_SLOTS) {
        return -1;
    }
    memset(state->slots, 0, sizeof(state->slots));

    for (n = 0; n < live; n++) {
        uint16_t kind;
        uint16_t count;
        size_t need;
        VtyQuotaSlot *slot = NULL;

        if (off + VTY_QS_SLOT_FIXED_BYTES > len) {
            return -1;
        }
        kind = vty_svc_get_u16le(payload + off);
        count = vty_svc_get_u16le(payload + off + 2u);
        if ((kind != (uint16_t)VTY_SVC_QUOTA_KIND_EXPORT_STARTS &&
             kind != (uint16_t)VTY_SVC_QUOTA_KIND_UNLOCK_FAILURES) ||
            count == 0u || count > (uint16_t)VTY_QUOTA_RING) {
            return -1;
        }
        need = VTY_QS_SLOT_FIXED_BYTES + (size_t)count * 8u;
        if (off + need > len) {
            return -1;
        }
        for (i = 0; i < VTY_QUOTA_SLOTS; i++) {
            if (!state->slots[i].used) {
                if (slot == NULL) {
                    slot = &state->slots[i];
                }
            } else if (state->slots[i].kind == kind &&
                       memcmp(state->slots[i].sid_hash,
                              payload + off + 4u,
                              VTY_QUOTA_SID_BYTES) == 0) {
                return -1;
            }
        }
        if (slot == NULL) {
            return -1;
        }
        slot->used = 1;
        slot->kind = kind;
        slot->count = count;
        memcpy(slot->sid_hash, payload + off + 4u, VTY_QUOTA_SID_BYTES);
        for (i = 0; i < count; i++) {
            slot->timestamps[i] = vty_svc_get_u64le(
                payload + off + VTY_QS_SLOT_FIXED_BYTES + (size_t)i * 8u);
        }
        off += need;
    }
    return off == len ? 0 : -1;
}

static int persist_locked(VtyQuotaState *state)
{
    uint8_t payload[VTY_QS_MAX_PAYLOAD];
    uint8_t blob[VTY_QS_MAX_BLOB];
    uint8_t mac[VTY_HASH_BYTES];
    wchar_t path[VTY_PATH_MAX];
    size_t payload_len;
    int rc;

    payload_len = serialize_locked(state, payload, sizeof(payload));
    if (payload_len == 0u) {
        return -1;
    }
    if (vty_hmac_sha256(state->hmac_key, payload, payload_len, mac) != 0) {
        vty_secure_zero(payload, sizeof(payload));
        return -1;
    }
    memcpy(blob, payload, payload_len);
    memcpy(blob + payload_len, mac, sizeof(mac));
    if (vty_path_join(path, VTY_PATH_MAX, state->dir, VTY_QS_STATE_FILE) != 0) {
        vty_secure_zero(payload, sizeof(payload));
        vty_secure_zero(blob, sizeof(blob));
        return -1;
    }
    rc = vty_write_file_atomic_named(state->dir, VTY_QS_STATE_FILE,
                                     VTY_QS_TEMP_FILE, blob,
                                     (DWORD)(payload_len + sizeof(mac)));
    vty_secure_zero(payload, sizeof(payload));
    vty_secure_zero(blob, sizeof(blob));
    vty_secure_zero(mac, sizeof(mac));
    return rc;
}

static void compact_slot(VtyQuotaSlot *slot, uint32_t window_sec,
                         uint64_t now_sec)
{
    uint16_t out = 0;
    uint16_t i;
    for (i = 0; i < slot->count; i++) {
        if (slot->timestamps[i] + (uint64_t)window_sec > now_sec) {
            slot->timestamps[out++] = slot->timestamps[i];
        }
    }
    slot->count = out;
}

static uint32_t retry_after_sec(const VtyQuotaSlot *slot, uint32_t window_sec,
                                uint64_t now_sec)
{
    uint64_t oldest;
    uint64_t exit_at;
    uint16_t i;

    if (slot->count == 0u) {
        return 0u;
    }
    oldest = slot->timestamps[0];
    for (i = 1; i < slot->count; i++) {
        if (slot->timestamps[i] < oldest) {
            oldest = slot->timestamps[i];
        }
    }
    exit_at = oldest + (uint64_t)window_sec;
    if (exit_at <= now_sec) {
        return 1u;
    }
    if (exit_at - now_sec > 0xFFFFFFFFu) {
        return 0xFFFFFFFFu;
    }
    return (uint32_t)(exit_at - now_sec);
}

static VtyQuotaSlot *find_slot(VtyQuotaState *state, uint16_t kind,
                               const uint8_t sid_hash[VTY_QUOTA_SID_BYTES])
{
    uint32_t i;
    for (i = 0; i < VTY_QUOTA_SLOTS; i++) {
        if (state->slots[i].used && state->slots[i].kind == kind &&
            memcmp(state->slots[i].sid_hash, sid_hash,
                   VTY_QUOTA_SID_BYTES) == 0) {
            return &state->slots[i];
        }
    }
    return NULL;
}

static VtyQuotaSlot *allocate_slot(VtyQuotaState *state, uint64_t now_sec)
{
    uint32_t i;
    for (i = 0; i < VTY_QUOTA_SLOTS; i++) {
        if (!state->slots[i].used) {
            return &state->slots[i];
        }
    }
    for (i = 0; i < VTY_QUOTA_SLOTS; i++) {
        VtyQuotaSlot *slot = &state->slots[i];
        uint32_t limit = 0;
        uint32_t window = 0;
        uint64_t newest = 0;
        uint16_t j;
        if (quota_kind_params(slot->kind, &limit, &window) != 0) {
            continue;
        }
        (void)limit;
        if (slot->count == 0u) {
            memset(slot, 0, sizeof(*slot));
            return slot;
        }
        newest = slot->timestamps[0];
        for (j = 1; j < slot->count; j++) {
            if (slot->timestamps[j] > newest) {
                newest = slot->timestamps[j];
            }
        }
        if (newest + (uint64_t)window <= now_sec) {
            memset(slot, 0, sizeof(*slot));
            return slot;
        }
    }
    return NULL;
}

int vty_quota_state_init(VtyQuotaState *state, const wchar_t *dir,
                         const uint8_t hmac_key[32], int emit_events)
{
    if (state == NULL || dir == NULL || hmac_key == NULL) {
        return -1;
    }
    memset(state, 0, sizeof(*state));
    InitializeSRWLock(&state->lock);
    if (vty_wide_copy(state->dir, VTY_PATH_MAX, dir) != 0) {
        return -1;
    }
    memcpy(state->hmac_key, hmac_key, sizeof(state->hmac_key));
    state->emit_events = emit_events;
    state->initialized = 1;
    return 0;
}

int vty_quota_state_load(VtyQuotaState *state)
{
    wchar_t path[VTY_PATH_MAX];
    uint8_t blob[VTY_QS_MAX_BLOB];
    uint8_t mac[VTY_HASH_BYTES];
    DWORD len = 0;
    size_t payload_len;
    int corrupt = 0;

    if (state == NULL || !state->initialized) {
        return -1;
    }
    AcquireSRWLockExclusive(&state->lock);
    memset(state->slots, 0, sizeof(state->slots));
    state->fail_closed = 0;

    if (vty_path_join(path, VTY_PATH_MAX, state->dir, VTY_QS_STATE_FILE) != 0) {
        corrupt = 1;
        goto done;
    }
    if (!vty_path_exists(path)) {
        goto done;
    }
    if (vty_read_file_any(path, blob, (DWORD)sizeof(blob), &len) != 0 ||
        len < VTY_QS_HEADER_BYTES + VTY_HASH_BYTES ||
        len > (DWORD)sizeof(blob)) {
        corrupt = 1;
        goto done;
    }
    payload_len = (size_t)len - VTY_HASH_BYTES;
    if (vty_hmac_sha256(state->hmac_key, blob, payload_len, mac) != 0 ||
        !constant_time_equal(mac, blob + payload_len, VTY_HASH_BYTES)) {
        corrupt = 1;
        goto done;
    }
    if (deserialize_locked(state, blob, payload_len) != 0) {
        corrupt = 1;
    }

done:
    vty_secure_zero(blob, sizeof(blob));
    vty_secure_zero(mac, sizeof(mac));
    if (corrupt) {
        memset(state->slots, 0, sizeof(state->slots));
        report_corrupt(state);
    }
    ReleaseSRWLockExclusive(&state->lock);
    return 0;
}

void vty_quota_state_destroy(VtyQuotaState *state)
{
    if (state != NULL) {
        vty_secure_zero(state, sizeof(*state));
    }
}

void vty_quota_state_set_test_offset(VtyQuotaState *state,
                                     int64_t offset_100ns)
{
    if (state != NULL) {
        state->test_utc_offset_100ns = offset_100ns;
    }
}

int vty_quota_state_take_at(VtyQuotaState *state, uint16_t kind,
                            uint32_t amount,
                            const uint8_t sid_hash[VTY_QUOTA_SID_BYTES],
                            uint64_t now_utc_sec,
                            VtyQuotaDecision *decision)
{
    uint32_t limit = 0;
    uint32_t window = 0;
    VtyQuotaSlot *slot;
    int newly_allocated = 0;
    uint16_t old_count = 0;
    int rc = 0;

    if (state == NULL || sid_hash == NULL || decision == NULL ||
        !state->initialized) {
        return -1;
    }
    memset(decision, 0, sizeof(*decision));

    AcquireSRWLockExclusive(&state->lock);
    if (state->fail_closed) {
        decision->status = (uint16_t)VTY_SVC_STATUS_INTERNAL;
        goto done;
    }
    if (quota_kind_params(kind, &limit, &window) != 0 ||
        amount > limit) {
        decision->status = (uint16_t)VTY_SVC_STATUS_BAD_REQUEST;
        goto done;
    }

    slot = find_slot(state, kind, sid_hash);
    if (slot == NULL) {
        if (amount == 0u) {
            decision->status = (uint16_t)VTY_SVC_STATUS_OK;
            decision->remaining = limit;
            goto done;
        }
        slot = allocate_slot(state, now_utc_sec);
        if (slot == NULL) {
            decision->status = (uint16_t)VTY_SVC_STATUS_INTERNAL;
            goto done;
        }
        memset(slot, 0, sizeof(*slot));
        slot->used = 1;
        slot->kind = kind;
        memcpy(slot->sid_hash, sid_hash, VTY_QUOTA_SID_BYTES);
        newly_allocated = 1;
    }

    compact_slot(slot, window, now_utc_sec);
    if (slot->count >= (uint16_t)limit ||
        amount > limit - (uint32_t)slot->count) {
        decision->status = (uint16_t)VTY_SVC_STATUS_LOCKED;
        decision->remaining = 0;
        decision->retry_after_sec = retry_after_sec(slot, window, now_utc_sec);
        goto done;
    }
    if (amount == 0u) {
        decision->status = (uint16_t)VTY_SVC_STATUS_OK;
        decision->remaining = limit - (uint32_t)slot->count;
        goto done;
    }

    old_count = slot->count;
    {
        uint32_t i;
        for (i = 0; i < amount; i++) {
            slot->timestamps[slot->count++] = now_utc_sec;
        }
    }
    if (persist_locked(state) != 0) {
        slot->count = old_count;
        if (newly_allocated) {
            memset(slot, 0, sizeof(*slot));
        }
        decision->status = (uint16_t)VTY_SVC_STATUS_INTERNAL;
        rc = -1;
        goto done;
    }
    decision->status = (uint16_t)VTY_SVC_STATUS_OK;
    decision->remaining = limit - (uint32_t)slot->count;

done:
    ReleaseSRWLockExclusive(&state->lock);
    return rc;
}

int vty_quota_state_take(VtyQuotaState *state, uint16_t kind, uint32_t amount,
                         const uint8_t sid_hash[VTY_QUOTA_SID_BYTES],
                         VtyQuotaDecision *decision)
{
    uint64_t now_sec;
    int64_t adjusted;
    int64_t offset_sec;

    if (state == NULL) {
        return -1;
    }
    now_sec = vty_unix_seconds_now();
    offset_sec = state->test_utc_offset_100ns / 10000000;
    if (offset_sec != 0) {
        adjusted = (int64_t)now_sec + offset_sec;
        if (adjusted > 0) {
            now_sec = (uint64_t)adjusted;
        }
    }
    return vty_quota_state_take_at(state, kind, amount, sid_hash, now_sec,
                                   decision);
}

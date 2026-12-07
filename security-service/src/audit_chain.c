/*
 * audit_chain.c — 服务请求日志：长度前缀 + JSON 行 + HMAC 链
 *
 * 记录格式：
 *   0..3      payload_len（小端）
 *   4..       JSON 行（以 '\n' 结尾）
 *   末尾 32B  HMAC-SHA256(key, JSON 行)
 *
 * JSON 行包含 scope=request、seq、ts、request_id、kind、result、
 * object_hash、object_count、session_id 与 prev_hash。HMAC 密钥只驻留
 * 服务进程与 SYSTEM-only 密钥文件，host 不持有。
 *
 * 不变量：
 *   1. 序号从 1 单调递增，prev_hash 等于上一条记录 HMAC；
 *   2. 日志写入并刷盘后才推进内存状态并持久化 audit_state.bin；
 *   3. 启动时末条记录必须与持久状态一致，否则链不可用（fail-closed）。
 */
#include "audit_chain.h"
#include "state_crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VTY_AUDIT_STATE_PAYLOAD_BYTES 64u
#define VTY_AUDIT_STATE_BYTES 96u
#define VTY_AUDIT_STATE_MAGIC 0x55415456u /* 'VTAU' */
#define VTY_AUDIT_STATE_VERSION 1u
#define VTY_AUDIT_PAYLOAD_MAX 512u
#define VTY_AUDIT_RECORD_MAX \
    (4u + VTY_AUDIT_PAYLOAD_MAX + VTY_HASH_BYTES)

static const char g_hex[] = "0123456789abcdef";

static void bytes_to_hex(const uint8_t *in, size_t len, char *out)
{
    size_t i;

    for (i = 0; i < len; i++) {
        out[i * 2u] = g_hex[(in[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = g_hex[in[i] & 0x0Fu];
    }
    out[len * 2u] = '\0';
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_to_bytes(const char *in, size_t chars, uint8_t *out)
{
    size_t i;

    if (chars % 2u != 0) return -1;
    for (i = 0; i < chars / 2u; i++) {
        int hi = hex_nibble(in[i * 2u]);
        int lo = hex_nibble(in[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int audit_log_path(const VtyAuditChain *chain, wchar_t *out)
{
    if (chain == NULL || out == NULL) return -1;
    return vty_path_join(out, VTY_PATH_MAX, chain->audit_dir,
                         VTY_AUDIT_LOG_FILE_NAME);
}

static int audit_rotated_path(const VtyAuditChain *chain, uint64_t first_seq,
                              wchar_t *out)
{
    wchar_t name[64];

    if (chain == NULL || out == NULL) return -1;
    if (swprintf_s(name, 64, L"%ls.%llu", VTY_AUDIT_LOG_FILE_NAME,
                   (unsigned long long)first_seq) < 0) {
        return -1;
    }
    return vty_path_join(out, VTY_PATH_MAX, chain->audit_dir, name);
}

/* 只接受 request.log.<十进制序号>，序号即该文件首条记录序号。 */
static int parse_rotated_name(const wchar_t *name, uint64_t *first_seq)
{
    const wchar_t *prefix = VTY_AUDIT_LOG_FILE_NAME L".";
    size_t prefix_len = wcslen(prefix);
    const wchar_t *p;
    uint64_t value = 0;

    if (name == NULL || first_seq == NULL) return -1;
    if (wcsncmp(name, prefix, prefix_len) != 0) return -1;
    p = name + prefix_len;
    if (*p == L'\0') return -1;
    while (*p != L'\0') {
        if (*p < L'0' || *p > L'9') return -1;
        if (value > (UINT64_MAX - (uint64_t)(*p - L'0')) / 10u) return -1;
        value = value * 10u + (uint64_t)(*p - L'0');
        p++;
    }
    if (value == 0) return -1;
    *first_seq = value;
    return 0;
}

static int file_read_exact(HANDLE file, uint8_t *buf, DWORD len,
                           DWORD *got_total)
{
    DWORD total = 0;
    DWORD got = 0;

    if (file == NULL || file == INVALID_HANDLE_VALUE || buf == NULL ||
        got_total == NULL) {
        return -1;
    }
    while (total < len) {
        if (!ReadFile(file, buf + total, len - total, &got, NULL)) return -1;
        if (got == 0) break;
        total += got;
    }
    *got_total = total;
    return 0;
}

static int json_u64(const char *payload, const char *key, uint64_t *value)
{
    const char *p;
    char *end = NULL;
    unsigned long long parsed;

    if (payload == NULL || key == NULL || value == NULL) return -1;
    p = strstr(payload, key);
    if (p == NULL) return -1;
    p += strlen(key);
    if (*p < '0' || *p > '9') return -1;
    parsed = _strtoui64(p, &end, 10);
    if (end == NULL || (*end != ',' && *end != '}')) return -1;
    *value = (uint64_t)parsed;
    return 0;
}

static int json_hex(const char *payload, const char *key, size_t bytes,
                    uint8_t *out)
{
    const char *p;
    size_t chars = bytes * 2u;

    if (payload == NULL || key == NULL || out == NULL) return -1;
    p = strstr(payload, key);
    if (p == NULL) return -1;
    p += strlen(key);
    if (hex_to_bytes(p, chars, out) != 0) return -1;
    return p[chars] == '"' ? 0 : -1;
}

static int parse_record_payload(const char *payload, uint64_t *sequence,
                                uint8_t prev_hash[32])
{
    if (payload == NULL || sequence == NULL || prev_hash == NULL) return -1;
    if (strstr(payload, "\"scope\":\"request\"") == NULL) return -1;
    if (json_u64(payload, "\"seq\":", sequence) != 0) return -1;
    if (*sequence == 0) return -1;
    return json_hex(payload, "\"prev_hash\":\"", 32u, prev_hash);
}

typedef struct AuditFileInfo {
    int exists;
    int has_records;
    int is_current;
    uint64_t first_seq;
    uint8_t first_prev[VTY_HASH_BYTES];
    uint64_t last_seq;
    uint8_t last_hmac[VTY_HASH_BYTES];
} AuditFileInfo;

#define VTY_AUDIT_SCAN_MAX 128u
#define VTY_AUDIT_PRUNE_MAX 32u

static int validate_log_file(const wchar_t *path, const uint8_t key[32],
                             AuditFileInfo *info)
{
    HANDLE file;
    uint8_t len_buf[4];
    uint8_t payload[VTY_AUDIT_PAYLOAD_MAX + 1u];
    uint8_t mac[VTY_HASH_BYTES];
    uint8_t calc[VTY_HASH_BYTES];
    uint8_t prev_hash[32];
    uint8_t prev_mac[VTY_HASH_BYTES];
    uint64_t sequence = 0;
    uint64_t prev_sequence = 0;
    DWORD got = 0;
    int have_prev = 0;
    int rc = -1;

    if (path == NULL || key == NULL || info == NULL) return -1;
    memset(info, 0, sizeof(*info));
    file = CreateFileW(path, GENERIC_READ,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        return GetLastError() == ERROR_FILE_NOT_FOUND ? 0 : -1;
    }
    info->exists = 1;

    for (;;) {
        uint32_t payload_len;

        if (file_read_exact(file, len_buf, 4u, &got) != 0) goto done;
        if (got == 0) break;
        if (got != 4u) goto done;
        payload_len = vty_svc_get_u32le(len_buf);
        if (payload_len < 16u || payload_len > VTY_AUDIT_PAYLOAD_MAX) {
            goto done;
        }
        if (file_read_exact(file, payload, payload_len, &got) != 0 ||
            got != payload_len) {
            goto done;
        }
        payload[payload_len] = '\0';
        if (file_read_exact(file, mac, VTY_HASH_BYTES, &got) != 0 ||
            got != VTY_HASH_BYTES) {
            goto done;
        }
        if (vty_hmac_sha256(key, payload, payload_len, calc) != 0) goto done;
        if (!vty_const_time_equal(calc, mac, VTY_HASH_BYTES)) goto done;
        if (parse_record_payload((const char *)payload, &sequence, prev_hash) !=
            0) {
            goto done;
        }
        if (have_prev) {
            if (sequence != prev_sequence + 1u) goto done;
            if (memcmp(prev_hash, prev_mac, VTY_HASH_BYTES) != 0) goto done;
        } else {
            info->first_seq = sequence;
            memcpy(info->first_prev, prev_hash, VTY_HASH_BYTES);
        }
        memcpy(prev_mac, mac, VTY_HASH_BYTES);
        prev_sequence = sequence;
        have_prev = 1;
    }

    if (have_prev) {
        info->has_records = 1;
        info->last_seq = sequence;
        memcpy(info->last_hmac, prev_mac, VTY_HASH_BYTES);
    }
    rc = 0;

done:
    CloseHandle(file);
    vty_secure_zero(payload, sizeof(payload));
    vty_secure_zero(mac, sizeof(mac));
    vty_secure_zero(calc, sizeof(calc));
    return rc;
}

static void sort_file_infos(AuditFileInfo *files, size_t count)
{
    size_t i;
    size_t j;

    for (i = 1; i < count; i++) {
        AuditFileInfo key = files[i];
        j = i;
        while (j > 0u && files[j - 1u].first_seq > key.first_seq) {
            files[j] = files[j - 1u];
            j--;
        }
        files[j] = key;
    }
}

/*
 * 校验全部保留文件的内容链：
 *   - 轮转文件名 request.log.<首条序号>，索引不再参与排序；
 *   - 每个文件内部序号连续、prev_hash 链接正确（validate_log_file）；
 *   - 所有文件按首条序号升序排序后，相邻文件必须序号加一、prev_hash 相接；
 *   - 当前文件若非空必须是链尾；若为空或缺失，允许轮转后崩溃窗口。
 * 中途删除轮转文件会形成序号跳跃；删除最旧文件与保留策略等价，不检测。
 */
static int find_tail(const VtyAuditChain *chain, int *found, uint64_t *sequence,
                     uint8_t last_hmac[32], int *current_has_records,
                     uint64_t *current_first_seq)
{
    AuditFileInfo current;
    AuditFileInfo files[VTY_AUDIT_SCAN_MAX];
    size_t count = 0;
    size_t i;
    wchar_t path[VTY_PATH_MAX];
    wchar_t pattern[VTY_PATH_MAX];
    WIN32_FIND_DATAW data;
    HANDLE find = INVALID_HANDLE_VALUE;
    int have_prev = 0;
    uint64_t prev_seq = 0;
    uint8_t prev_hmac[VTY_HASH_BYTES];
    int rc = -1;

    if (chain == NULL || found == NULL || sequence == NULL ||
        last_hmac == NULL || current_has_records == NULL ||
        current_first_seq == NULL) {
        return -1;
    }
    *found = 0;
    *current_has_records = 0;
    *current_first_seq = 0;
    memset(&current, 0, sizeof(current));
    memset(files, 0, sizeof(files));
    memset(prev_hmac, 0, sizeof(prev_hmac));

    if (audit_log_path(chain, path) != 0) return -1;
    if (validate_log_file(path, chain->hmac_key, &current) != 0) return -1;
    if (current.exists && current.has_records) {
        current.is_current = 1;
        files[count++] = current;
    }

    if (vty_path_join(pattern, VTY_PATH_MAX, chain->audit_dir,
                      VTY_AUDIT_LOG_FILE_NAME L".*") != 0) {
        return -1;
    }
    find = FindFirstFileW(pattern, &data);
    if (find == INVALID_HANDLE_VALUE) {
        if (GetLastError() != ERROR_FILE_NOT_FOUND) return -1;
    } else {
        do {
            uint64_t name_seq = 0;
            AuditFileInfo info;
            wchar_t full[VTY_PATH_MAX];

            if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                continue;
            }
            if (parse_rotated_name(data.cFileName, &name_seq) != 0) continue;
            if (count >= VTY_AUDIT_SCAN_MAX) goto done;
            if (vty_path_join(full, VTY_PATH_MAX, chain->audit_dir,
                              data.cFileName) != 0) {
                goto done;
            }
            if (validate_log_file(full, chain->hmac_key, &info) != 0) {
                goto done;
            }
            if (!info.exists) continue;
            if (!info.has_records || info.first_seq != name_seq) goto done;
            files[count++] = info;
        } while (FindNextFileW(find, &data));
        if (GetLastError() != ERROR_NO_MORE_FILES) goto done;
    }
    if (find != INVALID_HANDLE_VALUE) {
        FindClose(find);
        find = INVALID_HANDLE_VALUE;
    }

    sort_file_infos(files, count);
    for (i = 1; i < count; i++) {
        if (files[i].first_seq == files[i - 1u].first_seq) goto done;
    }
    if (current.exists && current.has_records) {
        if (count == 0u || !files[count - 1u].is_current) goto done;
    }
    if (count == 1u && files[0].is_current && files[0].first_seq != 1u) {
        /* 从未轮转过：当前文件首条必须是 1，检测头部截断。 */
        goto done;
    }
    for (i = 0; i < count; i++) {
        if (have_prev) {
            if (files[i].first_seq != prev_seq + 1u) goto done;
            if (memcmp(files[i].first_prev, prev_hmac, VTY_HASH_BYTES) != 0) {
                goto done;
            }
        }
        memcpy(prev_hmac, files[i].last_hmac, VTY_HASH_BYTES);
        prev_seq = files[i].last_seq;
        have_prev = 1;
    }
    if (have_prev) {
        *found = 1;
        *sequence = prev_seq;
        memcpy(last_hmac, prev_hmac, VTY_HASH_BYTES);
    }
    *current_has_records = current.exists && current.has_records;
    *current_first_seq =
        (current.exists && current.has_records) ? current.first_seq : 0;
    rc = 0;

done:
    if (find != INVALID_HANDLE_VALUE) FindClose(find);
    return rc;
}

static int load_state(const VtyAuditChain *chain, uint64_t *sequence,
                      uint8_t last_hmac[32], int *have_state)
{
    wchar_t path[VTY_PATH_MAX];
    uint8_t blob[VTY_AUDIT_STATE_BYTES];
    uint8_t mac[VTY_HASH_BYTES];
    int rc = -1;

    if (chain == NULL || sequence == NULL || last_hmac == NULL ||
        have_state == NULL) {
        return -1;
    }
    *have_state = 0;
    if (vty_path_join(path, VTY_PATH_MAX, chain->state_dir,
                      VTY_AUDIT_STATE_FILE_NAME) != 0) {
        return -1;
    }
    if (!vty_path_exists(path)) return 0;
    if (vty_read_file_exact(path, blob, VTY_AUDIT_STATE_BYTES,
                            VTY_AUDIT_STATE_BYTES) != 0) {
        goto done;
    }
    if (vty_svc_get_u32le(blob) != VTY_AUDIT_STATE_MAGIC) goto done;
    if (vty_svc_get_u16le(blob + 4) != (uint16_t)VTY_AUDIT_STATE_VERSION) {
        goto done;
    }
    if (!vty_svc_reserved_zero(blob + 6, 2u) ||
        !vty_svc_reserved_zero(blob + 48, 16u)) {
        goto done;
    }
    if (vty_hmac_sha256(chain->hmac_key, blob, VTY_AUDIT_STATE_PAYLOAD_BYTES,
                        mac) != 0) {
        goto done;
    }
    if (!vty_const_time_equal(mac, blob + VTY_AUDIT_STATE_PAYLOAD_BYTES,
                              VTY_HASH_BYTES)) {
        goto done;
    }
    *sequence = vty_svc_get_u64le(blob + 8);
    memcpy(last_hmac, blob + 16, VTY_HASH_BYTES);
    *have_state = 1;
    rc = 0;

done:
    vty_secure_zero(blob, sizeof(blob));
    vty_secure_zero(mac, sizeof(mac));
    return rc;
}

static int persist_state(VtyAuditChain *chain)
{
    uint8_t payload[VTY_AUDIT_STATE_PAYLOAD_BYTES];
    uint8_t mac[VTY_HASH_BYTES];
    uint8_t blob[VTY_AUDIT_STATE_BYTES];
    int rc;

    memset(payload, 0, sizeof(payload));
    vty_svc_put_u32le(payload, VTY_AUDIT_STATE_MAGIC);
    vty_svc_put_u16le(payload + 4, (uint16_t)VTY_AUDIT_STATE_VERSION);
    vty_svc_put_u64le(payload + 8, chain->sequence);
    memcpy(payload + 16, chain->last_hmac, VTY_HASH_BYTES);
    if (vty_hmac_sha256(chain->hmac_key, payload, sizeof(payload), mac) != 0) {
        vty_secure_zero(payload, sizeof(payload));
        return -1;
    }
    memcpy(blob, payload, sizeof(payload));
    memcpy(blob + sizeof(payload), mac, sizeof(mac));
    rc = vty_write_file_atomic_named(chain->state_dir,
                                     VTY_AUDIT_STATE_FILE_NAME,
                                     VTY_AUDIT_TEMP_FILE_NAME, blob,
                                     VTY_AUDIT_STATE_BYTES);
    vty_secure_zero(payload, sizeof(payload));
    vty_secure_zero(mac, sizeof(mac));
    vty_secure_zero(blob, sizeof(blob));
    return rc;
}

int vty_audit_chain_init(VtyAuditChain *chain, const wchar_t *audit_dir,
                         const wchar_t *state_dir, const uint8_t key[32],
                         int emit_events)
{
    if (chain == NULL || audit_dir == NULL || state_dir == NULL) return -1;
    memset(chain, 0, sizeof(*chain));
    InitializeSRWLock(&chain->lock);
    if (vty_wide_copy(chain->audit_dir, VTY_PATH_MAX, audit_dir) != 0 ||
        vty_wide_copy(chain->state_dir, VTY_PATH_MAX, state_dir) != 0) {
        return -1;
    }
    if (key != NULL) {
        memcpy(chain->hmac_key, key, 32u);
        chain->key_present = 1;
    }
    chain->max_file_bytes = VTY_AUDIT_LOG_MAX_BYTES;
    chain->max_files = VTY_AUDIT_LOG_MAX_FILES;
    chain->emit_events = emit_events ? 1 : 0;
    return 0;
}

int vty_audit_chain_load(VtyAuditChain *chain)
{
    uint64_t state_sequence = 0;
    uint8_t state_hmac[VTY_HASH_BYTES];
    uint64_t tail_sequence = 0;
    uint8_t tail_hmac[VTY_HASH_BYTES];
    int have_state = 0;
    int tail_found = 0;
    int current_has_records = 0;
    uint64_t current_first_seq = 0;
    const wchar_t *detail = NULL;
    int rc = -1;

    if (chain == NULL) return -1;
    memset(state_hmac, 0, sizeof(state_hmac));
    memset(tail_hmac, 0, sizeof(tail_hmac));

    AcquireSRWLockExclusive(&chain->lock);
    chain->initialized = 0;
    if (!chain->key_present) {
        detail = L"audit HMAC key missing";
        goto fail;
    }
    if (load_state(chain, &state_sequence, state_hmac, &have_state) != 0) {
        detail = L"audit state missing or corrupted";
        goto fail;
    }
    if (find_tail(chain, &tail_found, &tail_sequence, tail_hmac,
                  &current_has_records, &current_first_seq) != 0) {
        detail = L"request log corrupted";
        goto fail;
    }
    if (tail_found) {
        if (!have_state) {
            detail = L"request log exists without audit state";
            goto fail;
        }
        if (tail_sequence != state_sequence ||
            memcmp(tail_hmac, state_hmac, VTY_HASH_BYTES) != 0) {
            detail = L"request log tail mismatch";
            goto fail;
        }
    } else if (have_state && state_sequence != 0) {
        /* K-06：状态表明已有记录，但当前与历史日志均不存在。 */
        detail = L"request log missing";
        goto fail;
    } else if (!have_state) {
        memset(chain->last_hmac, 0, sizeof(chain->last_hmac));
        chain->sequence = 0;
        if (persist_state(chain) != 0) {
            detail = L"audit state create failed";
            goto fail;
        }
    }

    chain->sequence = state_sequence;
    memcpy(chain->last_hmac, state_hmac, VTY_HASH_BYTES);
    chain->current_has_records = current_has_records;
    chain->current_first_seq = current_first_seq;
    chain->transient_failures = 0;
    chain->anomaly = 0;
    chain->initialized = 1;
    rc = 0;
    goto done;

fail:
    chain->anomaly = 1;
    chain->initialized = 0;
    chain->current_has_records = 0;
    chain->current_first_seq = 0;
    if (chain->emit_events && detail != NULL) {
        vty_event_log(EVENTLOG_ERROR_TYPE, 3010, detail);
    }

done:
    ReleaseSRWLockExclusive(&chain->lock);
    return rc;
}

typedef struct AuditRotatedEntry {
    uint64_t first_seq;
    wchar_t path[VTY_PATH_MAX];
} AuditRotatedEntry;

/*
 * 保留策略：最多保留 max_files-1 个轮转文件。删除最旧文件失败时只写
 * 警告，不影响当前写入；下一次轮转继续尝试，日志内容不会丢失。
 */
static void prune_rotated_logs(VtyAuditChain *chain)
{
    AuditRotatedEntry entries[VTY_AUDIT_PRUNE_MAX];
    size_t count = 0;
    size_t i;
    size_t j;
    size_t keep;
    wchar_t pattern[VTY_PATH_MAX];
    WIN32_FIND_DATAW data;
    HANDLE find;

    if (chain == NULL || chain->max_files < 2u) return;
    if (vty_path_join(pattern, VTY_PATH_MAX, chain->audit_dir,
                      VTY_AUDIT_LOG_FILE_NAME L".*") != 0) {
        return;
    }
    find = FindFirstFileW(pattern, &data);
    if (find == INVALID_HANDLE_VALUE) return;
    do {
        uint64_t name_seq = 0;
        if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            continue;
        }
        if (parse_rotated_name(data.cFileName, &name_seq) != 0) continue;
        if (count >= VTY_AUDIT_PRUNE_MAX) break;
        if (vty_path_join(entries[count].path, VTY_PATH_MAX, chain->audit_dir,
                          data.cFileName) != 0) {
            break;
        }
        entries[count].first_seq = name_seq;
        count++;
    } while (FindNextFileW(find, &data));
    FindClose(find);

    for (i = 1; i < count; i++) {
        AuditRotatedEntry key = entries[i];
        j = i;
        while (j > 0u && entries[j - 1u].first_seq > key.first_seq) {
            entries[j] = entries[j - 1u];
            j--;
        }
        entries[j] = key;
    }
    keep = (size_t)chain->max_files - 1u;
    for (i = 0; i + keep < count; i++) {
        if (!DeleteFileW(entries[i].path)) {
            if (chain->emit_events) {
                vty_event_log(EVENTLOG_WARNING_TYPE, 3005,
                              L"request log retention prune failed");
            }
            break;
        }
    }
}

static int rotate_logs(VtyAuditChain *chain)
{
    wchar_t current_path[VTY_PATH_MAX];
    wchar_t target[VTY_PATH_MAX];

    if (chain == NULL || chain->max_files < 2u ||
        chain->max_files > VTY_AUDIT_LOG_MAX_FILES) {
        return -1;
    }
    if (!chain->current_has_records) return 0;
    if (chain->current_first_seq == 0u) return -2;
    if (audit_log_path(chain, current_path) != 0 ||
        audit_rotated_path(chain, chain->current_first_seq, target) != 0) {
        return -1;
    }
    if (vty_path_exists(target)) return -2;
    if (vty_path_rename_replace(current_path, target) != 0) return -1;
    chain->current_has_records = 0;
    chain->current_first_seq = 0;
    prune_rotated_logs(chain);
    return 0;
}

static int log_size(const wchar_t *path, uint64_t *size)
{
    WIN32_FILE_ATTRIBUTE_DATA data;

    if (path == NULL || size == NULL) return -1;
    *size = 0;
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &data)) {
        return GetLastError() == ERROR_FILE_NOT_FOUND ? 0 : -1;
    }
    *size = ((uint64_t)data.nFileSizeHigh << 32) | data.nFileSizeLow;
    return 0;
}

static int write_record(VtyAuditChain *chain, const uint8_t *record, DWORD len,
                        int *touched)
{
    wchar_t path[VTY_PATH_MAX];
    HANDLE file;
    DWORD total = 0;
    DWORD written = 0;
    int rc = -1;

    *touched = 0;
    if (audit_log_path(chain, path) != 0) return -1;
    file = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ, NULL,
                       OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return -1;
    while (total < len) {
        if (!WriteFile(file, record + total, len - total, &written, NULL) ||
            written == 0) {
            goto done;
        }
        *touched = 1;
        total += written;
    }
    if (!FlushFileBuffers(file)) goto done;
    rc = 0;

done:
    CloseHandle(file);
    return rc;
}

static int build_payload(uint64_t sequence, const VtySvcAuditAppend *request,
                         const uint8_t prev_hash[32], char *out, size_t cap,
                         size_t *out_len)
{
    char request_id[33];
    char object_hash[65];
    char session_id[33];
    char prev_hex[65];
    int written;

    bytes_to_hex(request->request_id, 16u, request_id);
    bytes_to_hex(request->object_hash, 32u, object_hash);
    bytes_to_hex(request->session_id, 16u, session_id);
    bytes_to_hex(prev_hash, 32u, prev_hex);
    written = _snprintf_s(
        out, cap, _TRUNCATE,
        "{\"scope\":\"request\",\"seq\":%llu,\"ts\":%llu,"
        "\"request_id\":\"%s\",\"kind\":%u,\"result\":%u,"
        "\"object_hash\":\"%s\",\"object_count\":%lu,"
        "\"session_id\":\"%s\",\"prev_hash\":\"%s\"}\n",
        (unsigned long long)sequence, (unsigned long long)request->timestamp,
        request_id, (unsigned)request->kind, (unsigned)request->result,
        object_hash, (unsigned long)request->object_count, session_id,
        prev_hex);
    if (written <= 0 || (size_t)written >= cap) return -1;
    *out_len = (size_t)written;
    return 0;
}

int vty_audit_chain_append(VtyAuditChain *chain,
                           const VtySvcAuditAppend *request,
                           VtyAuditResult *out)
{
    char payload[VTY_AUDIT_PAYLOAD_MAX];
    uint8_t mac[VTY_HASH_BYTES];
    uint8_t record[VTY_AUDIT_RECORD_MAX];
    uint8_t prev_hash[32];
    size_t payload_len = 0;
    uint64_t size = 0;
    uint64_t sequence;
    const wchar_t *fail_detail = NULL;
    int fatal = 0;
    int touched = 0;
    int rc = -1;

    if (chain == NULL || request == NULL || out == NULL) return -1;
    memset(out, 0, sizeof(*out));
    out->status = (uint16_t)VTY_SVC_STATUS_INTERNAL;

    AcquireSRWLockExclusive(&chain->lock);
    if (!chain->initialized || !chain->key_present || chain->anomaly) {
        out->status = (uint16_t)VTY_SVC_STATUS_UNAVAILABLE;
        ReleaseSRWLockExclusive(&chain->lock);
        return -1;
    }
    if (request->kind != VTY_SVC_AUDIT_KIND_UNLOCK &&
        request->kind != VTY_SVC_AUDIT_KIND_EXPORT) {
        out->status = (uint16_t)VTY_SVC_STATUS_BAD_REQUEST;
        ReleaseSRWLockExclusive(&chain->lock);
        return -1;
    }
    if (chain->sequence == UINT64_MAX) {
        fail_detail = L"request log sequence exhausted";
        fatal = 1;
        goto fail;
    }

    sequence = chain->sequence + 1u;
    memcpy(prev_hash, chain->last_hmac, sizeof(prev_hash));
    if (build_payload(sequence, request, prev_hash, payload, sizeof(payload),
                      &payload_len) != 0) {
        fail_detail = L"request log payload build failed";
        fatal = 1;
        goto fail;
    }
    if (vty_hmac_sha256(chain->hmac_key, (const uint8_t *)payload, payload_len,
                        mac) != 0) {
        fail_detail = L"request log HMAC failed";
        fatal = 1;
        goto fail;
    }
    vty_svc_put_u32le(record, (uint32_t)payload_len);
    memcpy(record + 4, payload, payload_len);
    memcpy(record + 4 + payload_len, mac, VTY_HASH_BYTES);

    {
        wchar_t path[VTY_PATH_MAX];
        if (audit_log_path(chain, path) != 0 ||
            log_size(path, &size) != 0) {
            fail_detail = L"request log size check failed";
            goto fail;
        }
    }
    if (chain->current_has_records &&
        size + 4u + payload_len + VTY_HASH_BYTES > chain->max_file_bytes) {
        int rotate_rc = rotate_logs(chain);
        if (rotate_rc != 0) {
            fail_detail = L"request log rotation failed";
            fatal = (rotate_rc == -2) ? 1 : 0;
            goto fail;
        }
        size = 0;
    }
    if (write_record(chain, record, (DWORD)(4u + payload_len + VTY_HASH_BYTES),
                     &touched) != 0) {
        fail_detail = touched ? L"request log append failed"
                              : L"request log write failed";
        fatal = touched ? 1 : 0;
        goto fail;
    }
    if (!chain->current_has_records) {
        chain->current_first_seq = sequence;
        chain->current_has_records = 1;
    }

    chain->sequence = sequence;
    memcpy(chain->last_hmac, mac, VTY_HASH_BYTES);
    if (persist_state(chain) != 0) {
        fail_detail = L"audit state persist failed";
        fatal = 1;
        goto fail;
    }
    chain->transient_failures = 0;
    out->status = (uint16_t)VTY_SVC_STATUS_OK;
    out->sequence = sequence;
    memcpy(out->prev_hash, prev_hash, sizeof(prev_hash));
    memcpy(out->hmac, mac, VTY_HASH_BYTES);
    rc = 0;
    goto done;

fail:
    if (fatal) {
        chain->anomaly = 1;
        chain->initialized = 0;
    } else {
        chain->transient_failures++;
        if (chain->transient_failures >=
            VTY_AUDIT_TRANSIENT_FAILURE_LIMIT) {
            chain->anomaly = 1;
            chain->initialized = 0;
            fatal = 1;
        }
    }
    if (chain->emit_events && fail_detail != NULL) {
        vty_event_log(fatal ? EVENTLOG_ERROR_TYPE : EVENTLOG_WARNING_TYPE, 3005,
                      fail_detail);
    }

done:
    vty_secure_zero(payload, sizeof(payload));
    vty_secure_zero(mac, sizeof(mac));
    vty_secure_zero(record, sizeof(record));
    ReleaseSRWLockExclusive(&chain->lock);
    return rc;
}

int vty_audit_chain_is_anomaly(VtyAuditChain *chain)
{
    int anomaly;

    if (chain == NULL) return 1;
    AcquireSRWLockShared(&chain->lock);
    anomaly = chain->anomaly;
    ReleaseSRWLockShared(&chain->lock);
    return anomaly;
}

int vty_audit_chain_is_ready(VtyAuditChain *chain)
{
    int ready;

    if (chain == NULL) return 0;
    AcquireSRWLockShared(&chain->lock);
    ready = chain->initialized && chain->key_present && !chain->anomaly;
    ReleaseSRWLockShared(&chain->lock);
    return ready;
}

void vty_audit_chain_destroy(VtyAuditChain *chain)
{
    if (chain == NULL) return;
    AcquireSRWLockExclusive(&chain->lock);
    vty_secure_zero(chain->hmac_key, sizeof(chain->hmac_key));
    vty_secure_zero(chain->last_hmac, sizeof(chain->last_hmac));
    chain->sequence = 0;
    chain->key_present = 0;
    chain->initialized = 0;
    ReleaseSRWLockExclusive(&chain->lock);
}

#if defined(VERTHYS_SERVICE_TEST_HOOKS) && VERTHYS_SERVICE_TEST_HOOKS
void vty_audit_chain_set_test_limits(VtyAuditChain *chain,
                                     uint64_t max_file_bytes,
                                     uint32_t max_files)
{
    if (chain == NULL) return;
    AcquireSRWLockExclusive(&chain->lock);
    if (max_file_bytes >= 256u) chain->max_file_bytes = max_file_bytes;
    if (max_files >= 2u && max_files <= VTY_AUDIT_LOG_MAX_FILES) {
        chain->max_files = max_files;
    }
    ReleaseSRWLockExclusive(&chain->lock);
}
#endif

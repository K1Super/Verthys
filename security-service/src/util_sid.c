/*
 * util_sid.c — SID 查询、比较、哈希与日志十六进制
 *
 * 运行时与安装器共用的 SID 工具；不包含特权启用。
 */

#include "service_util.h"
#include "state_crypto.h"

int vty_get_well_known_sid(WELL_KNOWN_SID_TYPE type, PSID sid, DWORD *len)
{
    DWORD cap;

    if (sid == NULL || len == NULL) return -1;
    cap = *len;
    if (cap < SECURITY_MAX_SID_SIZE) return -1;
    if (!CreateWellKnownSid(type, NULL, sid, &cap)) return -1;
    *len = cap;
    return 0;
}

int vty_sid_equal(PSID a, PSID b)
{
    return (a != NULL && b != NULL && EqualSid(a, b)) ? 1 : 0;
}

int vty_sid_hash(PSID sid, uint8_t out[32])
{
    DWORD len;

    if (sid == NULL || out == NULL) return -1;
    len = GetLengthSid(sid);
    if (len == 0) return -1;
    return vty_sha256((const uint8_t *)sid, (size_t)len, out);
}

int vty_sid_hash_log_hex(const uint8_t hash[32],
                         wchar_t out[VTY_SID_LOG_HEX_CHARS + 1u])
{
    static const wchar_t hex[] = L"0123456789abcdef";
    size_t i;

    if (hash == NULL || out == NULL) return -1;
    for (i = 0; i < VTY_SID_LOG_HEX_CHARS / 2u; i++) {
        out[i * 2u] = hex[(hash[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = hex[hash[i] & 0x0Fu];
    }
    out[VTY_SID_LOG_HEX_CHARS] = L'\0';
    return 0;
}

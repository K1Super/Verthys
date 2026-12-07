/*
 * protocol.c — 响应构造与签名
 */
#include "protocol.h"
#include "state_crypto.h"

#include <string.h>

int vty_svc_build_signed_response(BCRYPT_KEY_HANDLE key,
                                  const VtySvcRequestFields *request,
                                  uint16_t status, uint32_t retry_after_sec,
                                  uint32_t remaining_tokens,
                                  uint64_t server_time_sec,
                                  uint8_t raw[VTY_SVC_RESPONSE_BYTES])
{
    uint8_t hash[VTY_HASH_BYTES];
    int rc;

    if (key == NULL || request == NULL || raw == NULL) return -1;
    vty_svc_response_encode(raw, status, request->request_id,
                            retry_after_sec, request->nonce_lo,
                            request->nonce_hi, remaining_tokens,
                            server_time_sec);
    if (vty_sha256(raw, VTY_SVC_RESPONSE_HEADER_BYTES, hash) != 0) return -1;
    rc = vty_ecc_sign(key, hash, raw + VTY_SVC_RESPONSE_HEADER_BYTES);
    vty_secure_zero(hash, sizeof(hash));
    return rc;
}

int vty_svc_build_signed_kernel_response(
    BCRYPT_KEY_HANDLE key,
    const VtySvcRequestFields *request,
    uint16_t status,
    uint32_t retry_after_sec,
    uint32_t remaining_tokens,
    uint64_t server_time_sec,
    uint32_t kernel_state,
    uint32_t kernel_reason,
    uint32_t kernel_capabilities,
    uint16_t kernel_protocol_major,
    uint16_t kernel_protocol_minor,
    uint8_t raw[VTY_SVC_RESPONSE_BYTES])
{
    uint8_t hash[VTY_HASH_BYTES];
    int rc;

    if (key == NULL || request == NULL || raw == NULL) return -1;
    vty_svc_response_encode_kernel(raw, status, request->request_id,
                                   retry_after_sec, request->nonce_lo,
                                   request->nonce_hi, remaining_tokens,
                                   server_time_sec, kernel_state, kernel_reason,
                                   kernel_capabilities, kernel_protocol_major,
                                   kernel_protocol_minor);
    if (vty_sha256(raw, VTY_SVC_RESPONSE_HEADER_BYTES, hash) != 0) return -1;
    rc = vty_ecc_sign(key, hash, raw + VTY_SVC_RESPONSE_HEADER_BYTES);
    vty_secure_zero(hash, sizeof(hash));
    return rc;
}

int vty_svc_verify_response_signature(BCRYPT_KEY_HANDLE key,
                                      const uint8_t raw[VTY_SVC_RESPONSE_BYTES])
{
    uint8_t hash[VTY_HASH_BYTES];
    int rc;

    if (key == NULL || raw == NULL) return -1;
    if (vty_sha256(raw, VTY_SVC_RESPONSE_HEADER_BYTES, hash) != 0) return -1;
    rc = vty_ecc_verify_with_key(
        key, hash, raw + VTY_SVC_RESPONSE_HEADER_BYTES);
    vty_secure_zero(hash, sizeof(hash));
    return rc;
}

int vty_svc_build_signed_audit_response(
    BCRYPT_KEY_HANDLE key, const VtySvcAuditAppend *request, uint16_t status,
    uint64_t sequence, uint64_t server_time_sec, const uint8_t prev_hash[32],
    const uint8_t hmac[32], uint8_t raw[VTY_SVC_AUDIT_RESPONSE_BYTES])
{
    uint8_t hash[VTY_HASH_BYTES];
    int rc;

    if (key == NULL || request == NULL || prev_hash == NULL || hmac == NULL ||
        raw == NULL) {
        return -1;
    }
    vty_svc_audit_response_encode(raw, status, request->request_id, sequence,
                                  server_time_sec, prev_hash, hmac);
    if (vty_sha256(raw, VTY_SVC_AUDIT_RESPONSE_SIGNED_BYTES, hash) != 0) {
        return -1;
    }
    rc = vty_ecc_sign(key, hash,
                      raw + VTY_SVC_AUDIT_RESP_SIGNATURE_OFF);
    vty_secure_zero(hash, sizeof(hash));
    return rc;
}

int vty_svc_verify_audit_response_signature(
    BCRYPT_KEY_HANDLE key,
    const uint8_t raw[VTY_SVC_AUDIT_RESPONSE_BYTES])
{
    uint8_t hash[VTY_HASH_BYTES];
    int rc;

    if (key == NULL || raw == NULL) return -1;
    if (vty_sha256(raw, VTY_SVC_AUDIT_RESPONSE_SIGNED_BYTES, hash) != 0) {
        return -1;
    }
    rc = vty_ecc_verify_with_key(
        key, hash, raw + VTY_SVC_AUDIT_RESP_SIGNATURE_OFF);
    vty_secure_zero(hash, sizeof(hash));
    return rc;
}

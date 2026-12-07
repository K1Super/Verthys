/*
 * probe_main.c — 协议探针（集成测试/攻击回归使用，不随生产分发）
 *
 * 用法示例：
 *   verthys_service_probe.exe --pipe \\.\pipe\VerthysSecuritySvcTest-1 \
 *       --registry-root Software\VerthysTest\SecurityService-1 \
 *       --command check --expect-status 0
 *
 * 退出码：0 期望匹配；10 连接失败；11 响应验签/字段不符；
 *         20 状态与期望不符；其余为实际状态码（1=LOCKED 等）。
 */
#include "protocol.h"
#include "service_state.h"
#include "service_util.h"
#include "state_crypto.h"
#include "vty_svc_protocol.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

static int read_response(HANDLE pipe, uint8_t *buf, DWORD cap, DWORD *len,
                         DWORD timeout_ms)
{
    OVERLAPPED ov;
    HANDLE event;
    BOOL ok;
    DWORD err;
    DWORD transferred = 0;
    int rc = -1;

    memset(&ov, 0, sizeof(ov));
    event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (event == NULL) return -1;
    ov.hEvent = event;
    ok = ReadFile(pipe, buf, cap, &transferred, &ov);
    if (ok) {
        *len = transferred;
        rc = 0;
        goto done;
    }
    err = GetLastError();
    if (err == ERROR_MORE_DATA) {
        rc = -2;
        goto done;
    }
    if (err != ERROR_IO_PENDING) goto done;
    if (WaitForSingleObject(event, timeout_ms) != WAIT_OBJECT_0) {
        CancelIoEx(pipe, &ov);
        (void)WaitForSingleObject(event, 1000u);
        goto done;
    }
    if (GetOverlappedResult(pipe, &ov, &transferred, FALSE)) {
        *len = transferred;
        rc = 0;
    } else if (GetLastError() == ERROR_MORE_DATA) {
        rc = -2;
    }

done:
    CloseHandle(event);
    return rc;
}

static int write_request(HANDLE pipe, const uint8_t *buf, DWORD len,
                         DWORD timeout_ms)
{
    OVERLAPPED ov;
    HANDLE event;
    BOOL ok;
    DWORD err;
    DWORD transferred = 0;
    int rc = -1;

    memset(&ov, 0, sizeof(ov));
    event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (event == NULL) return -1;
    ov.hEvent = event;
    ok = WriteFile(pipe, buf, len, &transferred, &ov);
    if (ok) {
        rc = (transferred == len) ? 0 : -1;
        goto done;
    }
    err = GetLastError();
    if (err != ERROR_IO_PENDING) goto done;
    if (WaitForSingleObject(event, timeout_ms) != WAIT_OBJECT_0) {
        CancelIoEx(pipe, &ov);
        (void)WaitForSingleObject(event, 1000u);
        goto done;
    }
    if (GetOverlappedResult(pipe, &ov, &transferred, FALSE) &&
        transferred == len) {
        rc = 0;
    }

done:
    CloseHandle(event);
    return rc;
}

static int load_pubkey(const wchar_t *pubkey_file, const wchar_t *registry_root,
                       uint8_t *pub, DWORD cap, DWORD *pub_len)
{
    if (pubkey_file != NULL && pubkey_file[0] != L'\0') {
        return vty_read_file_any(pubkey_file, pub, cap, pub_len);
    }
    if (registry_root != NULL && registry_root[0] != L'\0') {
        HKEY key = NULL;
        int rc;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, registry_root, 0, KEY_READ,
                          &key) != ERROR_SUCCESS) {
            return -1;
        }
        rc = vty_registry_read_binary(key, VTY_SVC_REG_SERVER_PUBKEY, pub, cap,
                                      pub_len);
        RegCloseKey(key);
        return rc;
    }
    return -1;
}

static uint16_t command_from_name(const wchar_t *name)
{
    if (wcscmp(name, L"check") == 0) return (uint16_t)VTY_SVC_CMD_CHECK;
    if (wcscmp(name, L"record") == 0) {
        return (uint16_t)VTY_SVC_CMD_RECORD_FAILURE;
    }
    if (wcscmp(name, L"reset") == 0) return (uint16_t)VTY_SVC_CMD_RESET;
    return (uint16_t)VTY_SVC_CMD_PING;
}

int wmain(int argc, wchar_t **argv)
{
    wchar_t pipe_name[128];
    wchar_t pubkey_file[VTY_PATH_MAX];
    wchar_t registry_root[VTY_REGISTRY_TEXT_MAX];
    wchar_t command_name[32];
    wchar_t quota_kind_name[32];
    wchar_t module_path[VTY_PATH_MAX];
    unsigned long quota_amount = 1;
    int expect_status = -1;
    int expect_sequence = -1;
    int repeat = 1;
    int delay_ms = 0;
    int skip_verify = 0;
    int i;
    int attempt;
    int is_audit = 0;
    int is_quota = 0;
    unsigned __int64 request_id;
    uint64_t nonce_lo;
    uint64_t nonce_hi;
    uint8_t pub[VTY_ECC_BLOB_MAX];
    DWORD pub_len = 0;
    int last_status = 10;
    long long last_sequence = -1;

    (void)vty_wide_copy(pipe_name, 128,
                        L"\\\\.\\pipe\\VerthysSecuritySvcTest");
    (void)vty_wide_copy(command_name, 32, L"ping");
    (void)vty_wide_copy(quota_kind_name, 32, L"export");
    pubkey_file[0] = L'\0';
    registry_root[0] = L'\0';
    module_path[0] = L'\0';

    for (i = 1; i < argc; i++) {
        if (wcscmp(argv[i], L"--pipe") == 0 && i + 1 < argc) {
            (void)vty_wide_copy(pipe_name, 128, argv[++i]);
        } else if (wcscmp(argv[i], L"--pubkey-file") == 0 && i + 1 < argc) {
            (void)vty_wide_copy(pubkey_file, VTY_PATH_MAX, argv[++i]);
        } else if (wcscmp(argv[i], L"--registry-root") == 0 && i + 1 < argc) {
            (void)vty_wide_copy(registry_root, VTY_REGISTRY_TEXT_MAX,
                                argv[++i]);
        } else if (wcscmp(argv[i], L"--module-path") == 0 && i + 1 < argc) {
            (void)vty_wide_copy(module_path, VTY_PATH_MAX, argv[++i]);
        } else if (wcscmp(argv[i], L"--command") == 0 && i + 1 < argc) {
            (void)vty_wide_copy(command_name, 32, argv[++i]);
        } else if (wcscmp(argv[i], L"--quota-kind") == 0 && i + 1 < argc) {
            (void)vty_wide_copy(quota_kind_name, 32, argv[++i]);
        } else if (wcscmp(argv[i], L"--quota-amount") == 0 && i + 1 < argc) {
            quota_amount = (unsigned long)wcstoul(argv[++i], NULL, 10);
        } else if (wcscmp(argv[i], L"--expect-status") == 0 && i + 1 < argc) {
            expect_status = (int)wcstol(argv[++i], NULL, 10);
        } else if (wcscmp(argv[i], L"--expect-sequence") == 0 &&
                   i + 1 < argc) {
            expect_sequence = (int)wcstol(argv[++i], NULL, 10);
        } else if (wcscmp(argv[i], L"--repeat") == 0 && i + 1 < argc) {
            repeat = (int)wcstol(argv[++i], NULL, 10);
        } else if (wcscmp(argv[i], L"--delay-ms") == 0 && i + 1 < argc) {
            delay_ms = (int)wcstol(argv[++i], NULL, 10);
        } else if (wcscmp(argv[i], L"--skip-verify") == 0) {
            skip_verify = 1;
        } else {
            fprintf(stderr, "unknown argument: %ls\n", argv[i]);
            return 2;
        }
    }
    if (repeat < 1) repeat = 1;
    if (repeat > 10000) repeat = 10000;

    if (module_path[0] != L'\0') {
        HMODULE module = LoadLibraryW(module_path);
        if (module == NULL) {
            fprintf(stderr, "failed to load client module: %lu\n",
                    (unsigned long)GetLastError());
            return 12;
        }
    }

    if (!skip_verify) {
        if (load_pubkey(pubkey_file[0] ? pubkey_file : NULL,
                        registry_root[0] ? registry_root : NULL, pub,
                        VTY_ECC_BLOB_MAX, &pub_len) != 0 ||
            pub_len == 0) {
            fprintf(stderr, "failed to load server public key\n");
            return 11;
        }
    }

    is_audit = wcscmp(command_name, L"audit") == 0;
    is_quota = wcscmp(command_name, L"quota") == 0;

    for (attempt = 0; attempt < repeat; attempt++) {
        HANDLE pipe;
        uint8_t request[VTY_SVC_REQUEST_BYTES];
        uint8_t audit_raw[VTY_SVC_AUDIT_REQUEST_BYTES];
        uint8_t response[VTY_SVC_AUDIT_RESPONSE_BYTES];
        uint8_t audit_id[16];
        uint8_t audit_session[16];
        VtySvcAuditAppend audit_request;
        DWORD response_len = 0;
        VtySvcResponseFields fields;
        VtySvcAuditResponseFields audit_fields;
        uint16_t decode_status;
        const uint8_t *payload = request;
        DWORD payload_len = (DWORD)sizeof(request);

        if (BCryptGenRandom(NULL, (PUCHAR)&request_id, sizeof(request_id),
                            BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
            request_id = GetTickCount64();
        }
        if (BCryptGenRandom(NULL, (PUCHAR)&nonce_lo, sizeof(nonce_lo),
                            BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
            nonce_lo = GetTickCount64();
        }
        if (BCryptGenRandom(NULL, (PUCHAR)&nonce_hi, sizeof(nonce_hi),
                            BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
            nonce_hi = (uint64_t)GetCurrentProcessId();
        }
        vty_svc_request_encode(request, command_from_name(command_name),
                               (uint32_t)request_id, nonce_lo, nonce_hi);
        if (is_audit) {
            if (BCryptGenRandom(NULL, audit_id, sizeof(audit_id),
                                BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
                memset(audit_id, 0xA5, sizeof(audit_id));
            }
            if (BCryptGenRandom(NULL, audit_session, sizeof(audit_session),
                                BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
                memset(audit_session, 0x5A, sizeof(audit_session));
            }
            memset(&audit_request, 0, sizeof(audit_request));
            memcpy(audit_request.request_id, audit_id, sizeof(audit_id));
            memcpy(audit_request.session_id, audit_session,
                   sizeof(audit_session));
            memset(audit_request.object_hash, 0x33,
                   sizeof(audit_request.object_hash));
            audit_request.kind = (uint16_t)VTY_SVC_AUDIT_KIND_UNLOCK;
            audit_request.result = (uint16_t)VTY_SVC_AUDIT_RESULT_SUCCESS;
            audit_request.object_count = 1u;
            audit_request.timestamp = (uint64_t)time(NULL);
            vty_svc_audit_request_encode(audit_raw, &audit_request);
            payload = audit_raw;
            payload_len = (DWORD)sizeof(audit_raw);
        } else if (is_quota) {
            VtySvcQuotaRequest quota_request;
            uint16_t quota_kind;

            if (BCryptGenRandom(NULL, audit_id, sizeof(audit_id),
                                BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
                memset(audit_id, 0xA5, sizeof(audit_id));
            }
            if (audit_id[0] == 0u && audit_id[1] == 0u && audit_id[2] == 0u &&
                audit_id[3] == 0u) {
                audit_id[0] = 1u;
            }
            if (wcscmp(quota_kind_name, L"unlock") == 0 ||
                wcscmp(quota_kind_name, L"unlock_failures") == 0) {
                quota_kind = (uint16_t)VTY_SVC_QUOTA_KIND_UNLOCK_FAILURES;
            } else if (wcscmp(quota_kind_name, L"export") == 0 ||
                       wcscmp(quota_kind_name, L"export_starts") == 0) {
                quota_kind = (uint16_t)VTY_SVC_QUOTA_KIND_EXPORT_STARTS;
            } else {
                quota_kind = (uint16_t)wcstoul(quota_kind_name, NULL, 10);
            }
            memset(&quota_request, 0, sizeof(quota_request));
            memcpy(quota_request.request_id, audit_id, sizeof(audit_id));
            quota_request.kind = quota_kind;
            quota_request.amount = (uint32_t)quota_amount;
            quota_request.timestamp = (uint64_t)time(NULL);
            vty_svc_quota_request_encode(request, &quota_request);
            request_id = (unsigned __int64)vty_svc_get_u32le(audit_id);
            nonce_lo = 0;
            nonce_hi = 0;
        }
        pipe = CreateFileW(pipe_name, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                           OPEN_EXISTING, 0, NULL);
        if (pipe == INVALID_HANDLE_VALUE &&
            GetLastError() == ERROR_PIPE_BUSY) {
            (void)WaitNamedPipeW(pipe_name, VTY_SVC_CLIENT_CONNECT_TIMEOUT_MS);
            pipe = CreateFileW(pipe_name, GENERIC_READ | GENERIC_WRITE, 0,
                               NULL, OPEN_EXISTING, 0, NULL);
        }
        if (pipe == INVALID_HANDLE_VALUE) {
            fprintf(stderr, "connect failed: %lu\n",
                    (unsigned long)GetLastError());
            return 10;
        }
        {
            DWORD mode = PIPE_READMODE_MESSAGE;
            if (!SetNamedPipeHandleState(pipe, &mode, NULL, NULL)) {
                CloseHandle(pipe);
                fprintf(stderr, "SetNamedPipeHandleState failed\n");
                return 10;
            }
        }
        if (write_request(pipe, payload, payload_len,
                          VTY_SVC_CLIENT_REPLY_TIMEOUT_MS) != 0) {
            CloseHandle(pipe);
            fprintf(stderr, "write failed\n");
            return 10;
        }
        if (read_response(pipe, response, sizeof(response), &response_len,
                          VTY_SVC_CLIENT_REPLY_TIMEOUT_MS) != 0) {
            CloseHandle(pipe);
            fprintf(stderr, "read failed\n");
            return 10;
        }
        CloseHandle(pipe);

        if (is_audit) {
            if (response_len != VTY_SVC_AUDIT_RESPONSE_BYTES) {
                fprintf(stderr, "bad audit response length: %lu\n",
                        (unsigned long)response_len);
                return 11;
            }
            decode_status = vty_svc_audit_response_decode(
                response, response_len, audit_id, &audit_fields);
            if (decode_status != (uint16_t)VTY_SVC_STATUS_OK) {
                fprintf(stderr, "audit response header validation failed\n");
                return 11;
            }
            if (!skip_verify) {
                uint8_t hash[VTY_HASH_BYTES];
                if (vty_sha256(response,
                               VTY_SVC_AUDIT_RESPONSE_SIGNED_BYTES, hash) !=
                    0) {
                    return 11;
                }
                if (vty_ecc_verify(pub, pub_len, hash,
                                   response +
                                       VTY_SVC_AUDIT_RESP_SIGNATURE_OFF) !=
                    0) {
                    fprintf(stderr,
                            "audit response signature verification failed\n");
                    return 11;
                }
                vty_secure_zero(hash, sizeof(hash));
            }
            printf("status=%u retry=0 remaining=0 sequence=%llu\n",
                   (unsigned)audit_fields.status,
                   (unsigned long long)audit_fields.sequence);
            fflush(stdout);
            last_status = (int)audit_fields.status;
            last_sequence = (long long)audit_fields.sequence;
        } else {
            if (response_len != VTY_SVC_RESPONSE_BYTES) {
                fprintf(stderr, "bad response length: %lu\n",
                        (unsigned long)response_len);
                return 11;
            }
            decode_status = vty_svc_response_decode(
                response, response_len, (uint32_t)request_id, nonce_lo,
                nonce_hi, &fields);
            if (decode_status != (uint16_t)VTY_SVC_STATUS_OK) {
                fprintf(stderr, "response header validation failed\n");
                return 11;
            }
            if (!skip_verify) {
                uint8_t hash[VTY_HASH_BYTES];
                if (vty_sha256(response, VTY_SVC_RESPONSE_HEADER_BYTES,
                               hash) != 0) {
                    return 11;
                }
                if (vty_ecc_verify(pub, pub_len, hash,
                                   response +
                                       VTY_SVC_RESPONSE_HEADER_BYTES) != 0) {
                    fprintf(stderr,
                            "response signature verification failed\n");
                    return 11;
                }
                vty_secure_zero(hash, sizeof(hash));
            }
            printf("status=%u retry=%lu remaining=%lu\n",
                   (unsigned)fields.status,
                   (unsigned long)fields.retry_after_sec,
                   (unsigned long)fields.remaining_tokens);
            fflush(stdout);
            last_status = (int)fields.status;
        }
        if (delay_ms > 0 && attempt + 1 < repeat) {
            Sleep((DWORD)delay_ms);
        }
    }

    if (expect_status >= 0 && last_status != expect_status) {
        fprintf(stderr, "expected status %d, got %d\n", expect_status,
                last_status);
        return 20;
    }
    if (expect_sequence >= 0 && last_sequence != (long long)expect_sequence) {
        fprintf(stderr, "expected sequence %d, got %lld\n", expect_sequence,
                last_sequence);
        return 20;
    }
    if (expect_status >= 0 || expect_sequence >= 0) return 0;
    return last_status;
}

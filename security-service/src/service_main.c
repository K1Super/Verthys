/*
 * service_main.c — SCM 入口、进程加固、控制处理与测试控制台模式
 *
 * 生产构建不包含任何 --test-* 分支；控制台模式只在
 * VERTHYS_SERVICE_TEST_HOOKS=1 的测试构建中编译。
 */
#include "client_auth.h"
#include "pipe_server.h"
#include "service_state.h"
#include "service_util.h"
#include "setup_entry.h"

#include <stdio.h>
#include <string.h>

static VtyServiceContext g_context;
static SERVICE_STATUS_HANDLE g_status_handle;
static SERVICE_STATUS g_status;
static DWORD g_checkpoint = 1;

static void set_status(DWORD state, DWORD win32_exit_code,
                       DWORD service_exit_code, DWORD wait_hint)
{
    if (g_status_handle == NULL) return;
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = state;
    g_status.dwControlsAccepted =
        (state == SERVICE_RUNNING)
            ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
            : 0;
    g_status.dwWin32ExitCode = win32_exit_code;
    g_status.dwServiceSpecificExitCode = service_exit_code;
    g_status.dwCheckPoint =
        (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING)
            ? g_checkpoint++
            : 0;
    g_status.dwWaitHint = wait_hint;
    (void)SetServiceStatus(g_status_handle, &g_status);
}

/*
 * 分层加固（04 §2/§6）：DEP(Permanent)、DynamicCode、ExtensionPointDisable、
 * ImageLoad 为 service Tier-1，任一 Set 失败或读回缺位即停止服务；CFG 由
 * /guard:cf 在构建期开启，RedirectionTrust 为 Tier-2，二者失败只记录并写
 * 事件日志。策略只增不减：Set 返回失败但读回已满足期望位时按生效处理。
 */
typedef struct VtyMitigationSpec {
    PROCESS_MITIGATION_POLICY policy;
    const wchar_t *name;
    DWORD expected_mask;
    DWORD forbidden_mask;
    int tier;     /* 1 = 失败关闭；2 = 记录后继续 */
    int settable; /* 0 = 只读回验证（CFG 无运行期设置通道） */
} VtyMitigationSpec;

enum {
    VTY_MIT_DEP = 0,
    VTY_MIT_DYNAMIC_CODE,
    VTY_MIT_EXTENSION_POINT,
    VTY_MIT_IMAGE_LOAD,
    VTY_MIT_REDIRECTION_TRUST,
    VTY_MIT_CFG,
    VTY_MIT_COUNT
};

static const VtyMitigationSpec g_mitigations[VTY_MIT_COUNT] = {
    { ProcessDEPPolicy, L"dep", 0x3u, 0x0u, 1, 1 },
    { ProcessDynamicCodePolicy, L"dynamic_code", 0x1u, 0x6u, 1, 1 },
    { ProcessExtensionPointDisablePolicy, L"extension_point", 0x1u, 0x0u, 1, 1 },
    { ProcessImageLoadPolicy, L"image_load", 0x7u, 0x0u, 1, 1 },
    { ProcessRedirectionTrustPolicy, L"redirection_trust", 0x1u, 0x0u, 2, 1 },
    { ProcessControlFlowGuardPolicy, L"cfg", 0x1u, 0x0u, 2, 0 }
};

#if defined(VERTHYS_SERVICE_TEST_HOOKS) && VERTHYS_SERVICE_TEST_HOOKS
static wchar_t g_skip_mitigation[32];

static int mitigation_should_skip(const VtyMitigationSpec *spec)
{
    return g_skip_mitigation[0] != L'\0' &&
           wcscmp(g_skip_mitigation, spec->name) == 0;
}

static int mitigation_is_settable_name(const wchar_t *name)
{
    size_t i;
    for (i = 0; i < VTY_MIT_COUNT; i++) {
        if (g_mitigations[i].settable != 0 &&
            wcscmp(g_mitigations[i].name, name) == 0) {
            return 1;
        }
    }
    return 0;
}
#else
static int mitigation_should_skip(const VtyMitigationSpec *spec)
{
    (void)spec;
    return 0;
}
#endif

/* 统一读回规范化位：DEP 把 Permanent 映射到 bit1，避免 Set 未持久化时误判。 */
static int read_mitigation_flags(PROCESS_MITIGATION_POLICY policy,
                                 DWORD *flags, DWORD *error_code)
{
    *flags = 0;
    *error_code = 0;
    switch (policy) {
    case ProcessDEPPolicy: {
        PROCESS_MITIGATION_DEP_POLICY value;
        memset(&value, 0, sizeof(value));
        if (!GetProcessMitigationPolicy(GetCurrentProcess(), policy, &value,
                                        sizeof(value))) {
            *error_code = GetLastError();
            return -1;
        }
        *flags = (value.Enable ? 0x1u : 0u) |
                 (value.Permanent ? 0x2u : 0u);
        return 0;
    }
    case ProcessDynamicCodePolicy: {
        PROCESS_MITIGATION_DYNAMIC_CODE_POLICY value;
        memset(&value, 0, sizeof(value));
        if (!GetProcessMitigationPolicy(GetCurrentProcess(), policy, &value,
                                        sizeof(value))) {
            *error_code = GetLastError();
            return -1;
        }
        *flags = value.Flags;
        return 0;
    }
    case ProcessExtensionPointDisablePolicy: {
        PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY value;
        memset(&value, 0, sizeof(value));
        if (!GetProcessMitigationPolicy(GetCurrentProcess(), policy, &value,
                                        sizeof(value))) {
            *error_code = GetLastError();
            return -1;
        }
        *flags = value.Flags;
        return 0;
    }
    case ProcessImageLoadPolicy: {
        PROCESS_MITIGATION_IMAGE_LOAD_POLICY value;
        memset(&value, 0, sizeof(value));
        if (!GetProcessMitigationPolicy(GetCurrentProcess(), policy, &value,
                                        sizeof(value))) {
            *error_code = GetLastError();
            return -1;
        }
        *flags = value.Flags;
        return 0;
    }
    case ProcessRedirectionTrustPolicy: {
        PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY value;
        memset(&value, 0, sizeof(value));
        if (!GetProcessMitigationPolicy(GetCurrentProcess(), policy, &value,
                                        sizeof(value))) {
            *error_code = GetLastError();
            return -1;
        }
        *flags = value.Flags;
        return 0;
    }
    case ProcessControlFlowGuardPolicy: {
        PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY value;
        memset(&value, 0, sizeof(value));
        if (!GetProcessMitigationPolicy(GetCurrentProcess(), policy, &value,
                                        sizeof(value))) {
            *error_code = GetLastError();
            return -1;
        }
        *flags = value.EnableControlFlowGuard ? 0x1u : 0u;
        return 0;
    }
    default:
        *error_code = ERROR_INVALID_PARAMETER;
        return -1;
    }
}

static void apply_mitigation_policy(const VtyMitigationSpec *spec,
                                    void *value, DWORD size,
                                    DWORD *set_error)
{
    *set_error = 0;
    if (spec->settable == 0 || mitigation_should_skip(spec)) return;
    if (!SetProcessMitigationPolicy(spec->policy, value, size)) {
        *set_error = GetLastError();
    }
}

static void append_mitigation_failure(wchar_t *detail, size_t cap,
                                      const VtyMitigationSpec *spec,
                                      DWORD code, DWORD observed)
{
    wchar_t entry[256];
    size_t used = wcslen(detail);
    size_t len;

    if (_snwprintf_s(entry, sizeof(entry) / sizeof(entry[0]), _TRUNCATE,
                     L"%lsTier-%d 策略 %ls 未生效"
                     L"（code=%lu, observed=0x%lx, expected=0x%lx）",
                     used == 0 ? L"" : L"; ", spec->tier, spec->name,
                     (unsigned long)code, (unsigned long)observed,
                     (unsigned long)spec->expected_mask) <= 0) {
        return;
    }
    len = wcslen(entry);
    if (used + len + 1 > cap) return;
    wmemcpy(detail + used, entry, len + 1);
}

static int apply_process_mitigations(void)
{
    PROCESS_MITIGATION_DEP_POLICY dep;
    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY dynamic_code;
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY extension;
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY image_load;
    PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY redirection;
    DWORD observed[VTY_MIT_COUNT];
    DWORD set_errors[VTY_MIT_COUNT];
    wchar_t failures[2048];
    wchar_t summary[256];
    size_t i;
    int tier1_failed = 0;
    int tier2_failed = 0;

    memset(observed, 0, sizeof(observed));
    memset(set_errors, 0, sizeof(set_errors));
    failures[0] = L'\0';

    /*
     * 顺序固定：DEP → ACG → ExtensionPointDisable → ImageLoad →
     * RedirectionTrust；CFG 已由 /guard:cf 写入 PE，仅读回验证。
     */
    memset(&dep, 0, sizeof(dep));
    dep.Enable = 1;
    dep.Permanent = 1;
    apply_mitigation_policy(&g_mitigations[VTY_MIT_DEP], &dep, sizeof(dep),
                            &set_errors[VTY_MIT_DEP]);

    memset(&dynamic_code, 0, sizeof(dynamic_code));
    dynamic_code.ProhibitDynamicCode = 1;
    apply_mitigation_policy(&g_mitigations[VTY_MIT_DYNAMIC_CODE],
                            &dynamic_code, sizeof(dynamic_code),
                            &set_errors[VTY_MIT_DYNAMIC_CODE]);

    memset(&extension, 0, sizeof(extension));
    extension.DisableExtensionPoints = 1;
    apply_mitigation_policy(&g_mitigations[VTY_MIT_EXTENSION_POINT],
                            &extension, sizeof(extension),
                            &set_errors[VTY_MIT_EXTENSION_POINT]);

    memset(&image_load, 0, sizeof(image_load));
    image_load.NoRemoteImages = 1;
    image_load.NoLowMandatoryLabelImages = 1;
    image_load.PreferSystem32Images = 1;
    apply_mitigation_policy(&g_mitigations[VTY_MIT_IMAGE_LOAD], &image_load,
                            sizeof(image_load),
                            &set_errors[VTY_MIT_IMAGE_LOAD]);

    memset(&redirection, 0, sizeof(redirection));
    redirection.EnforceRedirectionTrust = 1;
    apply_mitigation_policy(&g_mitigations[VTY_MIT_REDIRECTION_TRUST],
                            &redirection, sizeof(redirection),
                            &set_errors[VTY_MIT_REDIRECTION_TRUST]);

    /* 应用完成后统一读回：Set 成功不代表目标位已生效。 */
    for (i = 0; i < VTY_MIT_COUNT; i++) {
        DWORD read_error = 0;

        if (read_mitigation_flags(g_mitigations[i].policy, &observed[i],
                                  &read_error) != 0) {
            if (g_mitigations[i].tier == 1) {
                tier1_failed = 1;
            } else {
                tier2_failed = 1;
            }
            append_mitigation_failure(
                failures, sizeof(failures) / sizeof(failures[0]),
                &g_mitigations[i],
                set_errors[i] != 0 ? set_errors[i] : read_error, 0);
            continue;
        }
        if ((observed[i] & g_mitigations[i].expected_mask) !=
                g_mitigations[i].expected_mask ||
            (observed[i] & g_mitigations[i].forbidden_mask) != 0) {
            if (g_mitigations[i].tier == 1) {
                tier1_failed = 1;
            } else {
                tier2_failed = 1;
            }
            append_mitigation_failure(
                failures, sizeof(failures) / sizeof(failures[0]),
                &g_mitigations[i], set_errors[i], observed[i]);
        }
    }

    if (tier1_failed || tier2_failed) {
        vty_event_log(tier1_failed ? EVENTLOG_ERROR_TYPE
                                   : EVENTLOG_WARNING_TYPE,
                      3006, failures);
    }
    (void)swprintf_s(
        summary, sizeof(summary) / sizeof(summary[0]),
        L"dep=0x%lx dynamic_code=0x%lx extension_point=0x%lx "
        L"image_load=0x%lx redirection_trust=0x%lx cfg=0x%lx",
        (unsigned long)observed[VTY_MIT_DEP],
        (unsigned long)observed[VTY_MIT_DYNAMIC_CODE],
        (unsigned long)observed[VTY_MIT_EXTENSION_POINT],
        (unsigned long)observed[VTY_MIT_IMAGE_LOAD],
        (unsigned long)observed[VTY_MIT_REDIRECTION_TRUST],
        (unsigned long)observed[VTY_MIT_CFG]);
    vty_event_log(EVENTLOG_INFORMATION_TYPE, 1003, summary);

    if (tier1_failed) {
        fprintf(stderr,
                "process mitigation tier-1 failure; service refuses to start\n");
        fflush(stderr);
        return -1;
    }
    return 0;
}

static int verify_self_signature(const wchar_t *publisher_sha256)
{
    wchar_t path[VTY_PATH_MAX];

    if (publisher_sha256 == NULL || publisher_sha256[0] == L'\0') {
        /* 本地构建未注入发布者指纹；生产构建由 CMake 强制非空。 */
        return 0;
    }
    if (vty_get_self_image_path(path, VTY_PATH_MAX) != 0) return -1;
    return vty_auth_verify_authenticode(path, publisher_sha256);
}

static DWORD WINAPI service_control_handler(DWORD control, DWORD event_type,
                                            LPVOID event_data,
                                            LPVOID context)
{
    (void)event_type;
    (void)event_data;
    (void)context;
    switch (control) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        if (g_context.stop_event != NULL) {
            SetEvent(g_context.stop_event);
        }
        return NO_ERROR;
    default:
        return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

static VOID WINAPI service_main(DWORD argc, LPWSTR *argv)
{
    VtyServiceRuntimeConfig cfg;
    VtyServiceInitResult init_result;
    int pipe_rc;

    (void)argc;
    (void)argv;
    g_status_handle = RegisterServiceCtrlHandlerExW(
        VTY_SVC_SERVICE_NAME, service_control_handler, NULL);
    if (g_status_handle == NULL) return;
    set_status(SERVICE_START_PENDING, NO_ERROR, 0, 10000);

    if (apply_process_mitigations() != 0) {
        set_status(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR, 1, 0);
        return;
    }

    vty_service_runtime_config_production(&cfg);
    if (verify_self_signature(cfg.publisher_sha256) != 0) {
        vty_event_log(EVENTLOG_ERROR_TYPE, 3003,
                      L"self signature verification failed; refuse start");
        set_status(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR, 2, 0);
        return;
    }

    init_result = vty_service_context_init(&g_context, &cfg);
    if (init_result == VTY_SERVICE_INIT_REFUSE) {
        vty_event_log(EVENTLOG_ERROR_TYPE, 3001,
                      L"service initialization refused; stopping");
        vty_service_context_cleanup(&g_context);
        set_status(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR, 3, 0);
        return;
    }
    if (init_result == VTY_SERVICE_INIT_FAIL_CLOSED) {
        vty_event_log(EVENTLOG_ERROR_TYPE, 3001,
                      L"service running fail-closed");
    }

    set_status(SERVICE_RUNNING, NO_ERROR, 0, 0);
    vty_event_log(EVENTLOG_INFORMATION_TYPE, 1000,
                  L"service started");

    pipe_rc = vty_pipe_server_run(&g_context);

    set_status(SERVICE_STOP_PENDING, NO_ERROR, 0, 10000);
    if (vty_machine_state_flush(&g_context.state) != 0) {
        vty_event_log(EVENTLOG_ERROR_TYPE, 3005,
                      L"state flush failed during shutdown");
    }
    vty_service_context_cleanup(&g_context);
    vty_event_log(EVENTLOG_INFORMATION_TYPE, 1001, L"service stopped");
    set_status(SERVICE_STOPPED,
               pipe_rc == 0 ? NO_ERROR : ERROR_SERVICE_SPECIFIC_ERROR,
               pipe_rc == 0 ? 0 : 4, 0);
}

#if defined(VERTHYS_SERVICE_TEST_HOOKS) && VERTHYS_SERVICE_TEST_HOOKS
static void dump_mitigation_readback(void)
{
    size_t i;

    for (i = 0; i < VTY_MIT_COUNT; i++) {
        DWORD observed = 0;
        DWORD read_error = 0;

        if (read_mitigation_flags(g_mitigations[i].policy, &observed,
                                  &read_error) == 0) {
            fprintf(stderr, "MITIGATION %ls=0x%lx tier=%d\n",
                    g_mitigations[i].name, (unsigned long)observed,
                    g_mitigations[i].tier);
        } else {
            fprintf(stderr, "MITIGATION %ls=read_error:%lu tier=%d\n",
                    g_mitigations[i].name, (unsigned long)read_error,
                    g_mitigations[i].tier);
        }
    }
    fflush(stderr);
}

static BOOL WINAPI console_control_handler(DWORD control)
{
    if (control == CTRL_C_EVENT || control == CTRL_BREAK_EVENT) {
        if (g_context.stop_event != NULL) {
            SetEvent(g_context.stop_event);
        }
        return TRUE;
    }
    return FALSE;
}

static int arg_value(int argc, wchar_t **argv, int *index, wchar_t *out,
                     size_t cap)
{
    if (*index + 1 >= argc) return -1;
    (*index)++;
    return vty_wide_copy(out, cap, argv[*index]);
}

static int run_console(int argc, wchar_t **argv)
{
    VtyServiceRuntimeConfig cfg;
    VtyServiceInitResult init_result;
    wchar_t state_dir[VTY_PATH_MAX];
    wchar_t pipe_name[128];
    wchar_t registry_root[VTY_REGISTRY_TEXT_MAX];
    wchar_t publisher[65];
    wchar_t value[VTY_PATH_MAX];
    int have_state_dir = 0;
    int have_registry = 0;
    int apply_mitigations = 0;
    int mitigation_rc;
    int i;
    int pipe_rc;

    memset(state_dir, 0, sizeof(state_dir));
    memset(pipe_name, 0, sizeof(pipe_name));
    memset(registry_root, 0, sizeof(registry_root));
    memset(publisher, 0, sizeof(publisher));
    memset(&cfg, 0, sizeof(cfg));
    vty_service_runtime_config_production(&cfg);
    cfg.test_mode = 1;

    for (i = 2; i < argc; i++) {
        if (wcscmp(argv[i], L"--test-state-dir") == 0) {
            if (arg_value(argc, argv, &i, state_dir, VTY_PATH_MAX) != 0) return 2;
            have_state_dir = 1;
        } else if (wcscmp(argv[i], L"--test-pipe") == 0) {
            if (arg_value(argc, argv, &i, pipe_name, 128) != 0) return 2;
        } else if (wcscmp(argv[i], L"--test-registry-root") == 0) {
            if (arg_value(argc, argv, &i, registry_root,
                          VTY_REGISTRY_TEXT_MAX) != 0) {
                return 2;
            }
            have_registry = 1;
        } else if (wcscmp(argv[i], L"--test-clock-offset-sec") == 0) {
            long sec;
            if (arg_value(argc, argv, &i, value, VTY_PATH_MAX) != 0) return 2;
            sec = wcstol(value, NULL, 10);
            cfg.test_utc_offset_100ns = (int64_t)sec * 10000000LL;
            cfg.test_ms_offset = (int64_t)sec * 1000LL;
        } else if (wcscmp(argv[i], L"--test-run-seconds") == 0) {
            unsigned long sec;
            if (arg_value(argc, argv, &i, value, VTY_PATH_MAX) != 0) return 2;
            sec = wcstoul(value, NULL, 10);
            cfg.test_run_seconds = (int)sec;
        } else if (wcscmp(argv[i], L"--test-ignore-user-quota") == 0) {
            cfg.test_ignore_user_quota = 1;
        } else if (wcscmp(argv[i], L"--test-ignore-client-auth") == 0) {
            cfg.test_ignore_client_auth = 1;
        } else if (wcscmp(argv[i], L"--test-publisher-sha256") == 0) {
            if (arg_value(argc, argv, &i, publisher, 65) != 0) return 2;
        } else if (wcscmp(argv[i], L"--test-apply-mitigations") == 0) {
            apply_mitigations = 1;
        } else if (wcscmp(argv[i], L"--test-skip-mitigation") == 0) {
            if (arg_value(argc, argv, &i, value, VTY_PATH_MAX) != 0) return 2;
            if (!mitigation_is_settable_name(value)) {
                fprintf(stderr, "unknown mitigation: %ls\n", value);
                return 2;
            }
            (void)vty_wide_copy(g_skip_mitigation, 32, value);
        } else {
            fprintf(stderr, "unknown argument: %ls\n", argv[i]);
            return 2;
        }
    }

    if (!have_state_dir) {
        fprintf(stderr, "--test-state-dir is required in console mode\n");
        return 2;
    }
    if (!have_registry) {
        if (swprintf_s(registry_root, VTY_REGISTRY_TEXT_MAX,
                       L"Software\\VerthysTest\\SecurityService-%lu",
                       (unsigned long)GetCurrentProcessId()) < 0) {
            return 2;
        }
    }

    cfg.test_ignore_client_auth = cfg.test_ignore_client_auth ? 1 : 0;
    (void)vty_wide_copy(cfg.test_state_dir, VTY_PATH_MAX, state_dir);
    (void)vty_wide_copy(cfg.registry_root, VTY_REGISTRY_TEXT_MAX,
                        registry_root);
    if (pipe_name[0] != L'\0') {
        (void)vty_wide_copy(cfg.pipe_name, 128, pipe_name);
    } else if (swprintf_s(cfg.pipe_name, 128,
                          L"\\\\.\\pipe\\VerthysSecuritySvcTest-%lu",
                          (unsigned long)GetCurrentProcessId()) < 0) {
        return 2;
    }
    if (publisher[0] != L'\0') {
        (void)vty_wide_copy(cfg.publisher_sha256, 65, publisher);
    }

    SetConsoleCtrlHandler(console_control_handler, TRUE);
    if (apply_mitigations) {
        mitigation_rc = apply_process_mitigations();
        dump_mitigation_readback();
        if (mitigation_rc != 0) {
            fprintf(stderr, "MITIGATION_FAILED\n");
            return 5;
        }
    }
    init_result = vty_service_context_init(&g_context, &cfg);
    if (init_result == VTY_SERVICE_INIT_REFUSE) {
        fprintf(stderr, "REFUSE\n");
        vty_service_context_cleanup(&g_context);
        return 3;
    }
    if (init_result == VTY_SERVICE_INIT_FAIL_CLOSED) {
        fprintf(stderr, "FAIL_CLOSED\n");
    }

    pipe_rc = vty_pipe_server_run(&g_context);
    (void)vty_machine_state_flush(&g_context.state);
    vty_service_context_cleanup(&g_context);
    fprintf(stderr, "STOPPED rc=%d\n", pipe_rc);
    fflush(stderr);
    return pipe_rc == 0 ? 0 : 4;
}
#endif

int wmain(int argc, wchar_t **argv)
{
#if defined(VERTHYS_SERVICE_TEST_HOOKS) && VERTHYS_SERVICE_TEST_HOOKS
    if (argc > 1 && wcscmp(argv[1], L"--test-console") == 0) {
        return run_console(argc, argv);
    }
#endif

    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    (void)SetDllDirectoryW(L"");
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX |
                 SEM_NOOPENFILEERRORBOX);

    /* 安装/卸载/修复子命令：由提权后的应用安装器或管理员调用。
     * SCM 启动时 argc 为 1，不会进入此分支。 */
    if (argc > 1 && argv[1][0] == L'/') {
        return vty_service_setup_main(argc, argv);
    }
    if (argc > 1) {
        fwprintf(stderr, L"[VerthysSecuritySvc] unknown argument: %ls\n",
                 argv[1]);
        return 2;
    }

    {
        SERVICE_TABLE_ENTRYW table[2];
        table[0].lpServiceName = (LPWSTR)VTY_SVC_SERVICE_NAME;
        table[0].lpServiceProc = service_main;
        table[1].lpServiceName = NULL;
        table[1].lpServiceProc = NULL;
        if (!StartServiceCtrlDispatcherW(table)) {
            fprintf(stderr,
                    "[VerthysSecuritySvc] StartServiceCtrlDispatcher failed: %lu\n",
                    (unsigned long)GetLastError());
            return 1;
        }
    }
    return 0;
}

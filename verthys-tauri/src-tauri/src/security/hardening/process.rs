/*
 * security/hardening/process.rs — host 进程加固
 *
 * Tier-1：DEP(Permanent)、ExtensionPointDisable、ImageLoad、RedirectionTrust、
 *         StrictHandle。设置失败或读回不一致时，宿主进入受限模式并拒绝敏感
 *         命令，不退出进程（ADR-16）。
 * Tier-2：SignaturePolicy(Audit)、CFG 运行时验证。失败只记录审计与日志，
 *         不改变网关状态。
 *
 * 调用点必须在创建窗口、加载 WebView2 与业务 DLL 之前；策略只增不减，
 * 已生效的策略即使 Set 返回失败也按读回结果判定。
 */

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tier {
    One,
    Two,
}

#[derive(Debug, Clone, Copy)]
struct PolicyFailure {
    policy: &'static str,
    tier: Tier,
    code: u32,
    /// Tier-1 失败位；Tier-2 为 0
    bit: u32,
}

/// host 加固结果。
#[derive(Debug, Default)]
pub struct HardeningReport {
    failures: Vec<PolicyFailure>,
}

impl HardeningReport {
    /// 任一 Tier-1 失败即受限；Full 只在全部 Tier-1 生效时成立。
    pub fn tier1_failed(&self) -> bool {
        self.failures.iter().any(|failure| failure.tier == Tier::One)
    }

    /// 受限模式诊断码：失败策略位掩码，不暴露策略名。
    pub fn restricted_code(&self) -> u32 {
        self.failures
            .iter()
            .filter(|failure| failure.tier == Tier::One)
            .fold(0, |acc, failure| acc | failure.bit)
    }

    pub fn is_empty(&self) -> bool {
        self.failures.is_empty()
    }

    /// 审计明细：策略名与错误码，仅写本地审计链。
    pub fn audit_detail(&self) -> String {
        let mut tiers: Vec<String> = Vec::new();
        let mut two: Vec<String> = Vec::new();
        for failure in &self.failures {
            let entry = format!("{}(code={})", failure.policy, failure.code);
            match failure.tier {
                Tier::One => tiers.push(entry),
                Tier::Two => two.push(entry),
            }
        }
        let mut detail = String::from("host 加固降级");
        if !tiers.is_empty() {
            detail.push_str(&format!("; Tier-1 失败: {}", tiers.join(",")));
        }
        if !two.is_empty() {
            detail.push_str(&format!("; Tier-2 降级: {}", two.join(",")));
        }
        detail
    }
}

/* Tier-1 失败位：用于受限模式诊断码 */
const BIT_DEP: u32 = 0x01;
const BIT_EXTENSION_POINT: u32 = 0x02;
const BIT_IMAGE_LOAD: u32 = 0x04;
const BIT_REDIRECTION_TRUST: u32 = 0x08;
const BIT_STRICT_HANDLE: u32 = 0x10;

#[cfg(windows)]
pub fn apply_host_hardening() -> HardeningReport {
    use std::ffi::c_void;
    use std::mem::{size_of, MaybeUninit};

    use windows::Win32::Foundation::BOOLEAN;
    use windows::Win32::System::SystemServices::{
        PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY,
        PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY_0,
        PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY, PROCESS_MITIGATION_DEP_POLICY,
        PROCESS_MITIGATION_DEP_POLICY_0, PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY,
        PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY_0, PROCESS_MITIGATION_IMAGE_LOAD_POLICY,
        PROCESS_MITIGATION_IMAGE_LOAD_POLICY_0, PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY,
        PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY_0,
        PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY,
        PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY_0,
    };
    use windows::Win32::System::Threading::{
        GetCurrentProcess, GetProcessMitigationPolicy, ProcessControlFlowGuardPolicy,
        ProcessDEPPolicy, ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy,
        ProcessRedirectionTrustPolicy, ProcessSignaturePolicy, ProcessStrictHandleCheckPolicy,
        SetProcessMitigationPolicy, PROCESS_MITIGATION_POLICY,
    };

    fn win32_code(error: windows::core::Error) -> u32 {
        (error.code().0 as u32) & 0xFFFF
    }

    /// 设置并读回单条策略。读回命中期望位即视为生效：
    /// 已被加载器或父进程设置的策略可能让 Set 返回失败，但安全状态已成立。
    fn apply_and_verify<T>(
        policy: PROCESS_MITIGATION_POLICY,
        value: &T,
        expected_mask: u32,
        flags_of: impl Fn(&T) -> u32,
        name: &'static str,
        tier1_bit: u32,
        report: &mut HardeningReport,
    ) {
        let set_result = unsafe {
            SetProcessMitigationPolicy(
                policy,
                value as *const T as *const c_void,
                size_of::<T>(),
            )
        };

        let mut readback = MaybeUninit::<T>::zeroed();
        let read_result = unsafe {
            GetProcessMitigationPolicy(
                GetCurrentProcess(),
                policy,
                readback.as_mut_ptr() as *mut c_void,
                size_of::<T>(),
            )
        };
        let observed = if read_result.is_ok() {
            Some(flags_of(unsafe { &*readback.as_ptr() }))
        } else {
            None
        };

        if observed.is_some_and(|flags| flags & expected_mask == expected_mask) {
            log::info!(
                "[hardening] host 策略已生效: {} flags=0x{:x}",
                name,
                observed.unwrap_or(0)
            );
            return;
        }

        let code = set_result
            .err()
            .map(win32_code)
            .or_else(|| read_result.err().map(win32_code))
            .unwrap_or(0);
        log::warn!(
            "[hardening] host 策略未生效: {} observed={:?} code={}",
            name,
            observed,
            code
        );
        report.failures.push(PolicyFailure {
            policy: name,
            tier: if tier1_bit == 0 { Tier::Two } else { Tier::One },
            code,
            bit: tier1_bit,
        });
    }

    let mut report = HardeningReport::default();

    // 顺序固定：DEP → ExtensionPointDisable → ImageLoad → RedirectionTrust
    // → StrictHandle → SignaturePolicy(Audit) → CFG 运行时验证。
    /* DEP 的 Flags 只有 Enable(bit0) 与 DisableAtlThunkEmulation(bit1)；
     * Permanent 是独立 BOOLEAN 字段，不能从 Flags 推断。读回把 Permanent
     * 映射到 bit1 仅用于统一比较，避免 Set 失败但未永久时误判 Full。 */
    let dep = PROCESS_MITIGATION_DEP_POLICY {
        Anonymous: PROCESS_MITIGATION_DEP_POLICY_0 { Flags: 0x1 },
        Permanent: BOOLEAN(1),
    };
    apply_and_verify(
        ProcessDEPPolicy,
        &dep,
        0x3,
        |policy| unsafe {
            (policy.Anonymous.Flags & 0x1) | (u32::from(policy.Permanent.0 != 0) << 1)
        },
        "dep_permanent",
        BIT_DEP,
        &mut report,
    );

    let extension_point = PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY {
        Anonymous: PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY_0 { Flags: 0x1 },
    };
    apply_and_verify(
        ProcessExtensionPointDisablePolicy,
        &extension_point,
        0x1,
        |policy| unsafe { policy.Anonymous.Flags },
        "extension_point_disable",
        BIT_EXTENSION_POINT,
        &mut report,
    );

    let image_load = PROCESS_MITIGATION_IMAGE_LOAD_POLICY {
        Anonymous: PROCESS_MITIGATION_IMAGE_LOAD_POLICY_0 { Flags: 0x7 },
    };
    apply_and_verify(
        ProcessImageLoadPolicy,
        &image_load,
        0x7,
        |policy| unsafe { policy.Anonymous.Flags },
        "image_load",
        BIT_IMAGE_LOAD,
        &mut report,
    );

    let redirection_trust = PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY {
        Anonymous: PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY_0 { Flags: 0x1 },
    };
    apply_and_verify(
        ProcessRedirectionTrustPolicy,
        &redirection_trust,
        0x1,
        |policy| unsafe { policy.Anonymous.Flags },
        "redirection_trust",
        BIT_REDIRECTION_TRUST,
        &mut report,
    );

    /* StrictHandle 必须同时置位 RaiseExceptionOnInvalidHandleReference 与
     * HandleExceptionsPermanentlyEnabled：只置前者会被 OS 以
     * ERROR_INVALID_PARAMETER 拒绝，永久启用同时满足 Tier-1 要求。
     * 兼容性 E2E 只置前者，复现真实拒绝路径进入受限模式；release 不编译。 */
    #[cfg(feature = "e2e_compat")]
    let strict_handle_flags = if std::env::var("VERTHYS_E2E_COMPAT_FORCE_TIER1")
        .as_deref()
        == Ok("strict_handle")
    {
        0x1
    } else {
        0x3
    };
    #[cfg(not(feature = "e2e_compat"))]
    let strict_handle_flags = 0x3;
    let strict_handle = PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY {
        Anonymous: PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY_0 {
            Flags: strict_handle_flags,
        },
    };
    apply_and_verify(
        ProcessStrictHandleCheckPolicy,
        &strict_handle,
        0x3,
        |policy| unsafe { policy.Anonymous.Flags },
        "strict_handle",
        BIT_STRICT_HANDLE,
        &mut report,
    );

    // Tier-2：审计态签名策略，失败不改变网关状态。
    let signature = PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY {
        Anonymous: PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY_0 { Flags: 0x8 },
    };
    apply_and_verify(
        ProcessSignaturePolicy,
        &signature,
        0x8,
        |policy| unsafe { policy.Anonymous.Flags },
        "signature_audit",
        0,
        &mut report,
    );

    // Tier-2：CFG 由构建期开启，运行时只读回验证。
    let mut cfg = PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY::default();
    let cfg_result = unsafe {
        GetProcessMitigationPolicy(
            GetCurrentProcess(),
            ProcessControlFlowGuardPolicy,
            &mut cfg as *mut _ as *mut c_void,
            size_of::<PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY>(),
        )
    };
    let cfg_flags = unsafe { cfg.Anonymous.Flags };
    if cfg_result.is_ok() && cfg_flags & 0x1 == 0x1 {
        log::info!("[hardening] host 策略已生效: cfg flags=0x{cfg_flags:x}");
    } else {
        let code = cfg_result.err().map(win32_code).unwrap_or(0);
        log::warn!("[hardening] host 策略未生效: cfg observed=0x{cfg_flags:x} code={code}");
        report.failures.push(PolicyFailure {
            policy: "cfg",
            tier: Tier::Two,
            code,
            bit: 0,
        });
    }

    report
}

#[cfg(not(windows))]
pub fn apply_host_hardening() -> HardeningReport {
    HardeningReport::default()
}

/// 受限模式原生提示：只说明能力受限，不暴露未生效的具体策略。
#[cfg(windows)]
pub fn show_restricted_warning(code: u32) {
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::Controls::{
        TaskDialogIndirect, TASKDIALOGCONFIG, TASKDIALOG_BUTTON, TDF_ALLOW_DIALOG_CANCELLATION,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, IDOK, MB_ICONWARNING, MB_OK, MessageBoxW,
    };

    let title = HSTRING::from("Verthys 安全提示");
    let instruction = HSTRING::from("部分安全策略不可用，已进入受限模式");
    let content = HSTRING::from(format!(
        "解锁、导出、导入等敏感操作在当前会话不可用。请重启应用；若问题持续，请联系支持。（代码 {code}）"
    ));
    let ok_text = HSTRING::from("确定");

    let buttons = [TASKDIALOG_BUTTON {
        nButtonID: IDOK.0,
        pszButtonText: PCWSTR(ok_text.as_ptr()),
    }];

    let parent = unsafe { GetForegroundWindow() };
    let config = TASKDIALOGCONFIG {
        cbSize: std::mem::size_of::<TASKDIALOGCONFIG>() as u32,
        hwndParent: parent,
        dwFlags: TDF_ALLOW_DIALOG_CANCELLATION,
        pszWindowTitle: PCWSTR(title.as_ptr()),
        pszMainInstruction: PCWSTR(instruction.as_ptr()),
        pszContent: PCWSTR(content.as_ptr()),
        cButtons: buttons.len() as u32,
        pButtons: buttons.as_ptr(),
        nDefaultButton: IDOK.0,
        ..Default::default()
    };

    let mut clicked = IDOK.0;
    if unsafe { TaskDialogIndirect(&config, Some(&mut clicked), None, None) }.is_ok() {
        return;
    }

    unsafe {
        MessageBoxW(
            HWND(std::ptr::null_mut()),
            &content,
            &title,
            MB_OK | MB_ICONWARNING,
        );
    }
}

#[cfg(not(windows))]
pub fn show_restricted_warning(_code: u32) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn failure(policy: &'static str, tier: Tier, code: u32, bit: u32) -> PolicyFailure {
        PolicyFailure {
            policy,
            tier,
            code,
            bit,
        }
    }

    #[test]
    fn tier1_failure_marks_restricted_with_bitmask() {
        let report = HardeningReport {
            failures: vec![
                failure("extension_point_disable", Tier::One, 5, BIT_EXTENSION_POINT),
                failure("strict_handle", Tier::One, 87, BIT_STRICT_HANDLE),
                failure("cfg", Tier::Two, 0, 0),
            ],
        };
        assert!(report.tier1_failed());
        assert_eq!(
            report.restricted_code(),
            BIT_EXTENSION_POINT | BIT_STRICT_HANDLE
        );
        assert!(report.audit_detail().contains("Tier-1 失败"));
        assert!(report.audit_detail().contains("Tier-2 降级"));
    }

    #[test]
    fn tier2_failure_keeps_full() {
        let report = HardeningReport {
            failures: vec![
                failure("signature_audit", Tier::Two, 87, 0),
                failure("cfg", Tier::Two, 0, 0),
            ],
        };
        assert!(!report.tier1_failed());
        assert_eq!(report.restricted_code(), 0);
        assert!(!report.is_empty());
    }

    #[test]
    fn any_single_tier1_failure_blocks_full() {
        for (policy, bit) in [
            ("dep_permanent", BIT_DEP),
            ("extension_point_disable", BIT_EXTENSION_POINT),
            ("image_load", BIT_IMAGE_LOAD),
            ("redirection_trust", BIT_REDIRECTION_TRUST),
            ("strict_handle", BIT_STRICT_HANDLE),
        ] {
            let report = HardeningReport {
                failures: vec![failure(policy, Tier::One, 5, bit)],
            };
            assert!(report.tier1_failed(), "{policy} 失败必须拒绝 Full");
            assert_eq!(report.restricted_code(), bit);
        }
    }

    #[test]
    fn all_policies_pass_is_empty_report() {
        let report = HardeningReport::default();
        assert!(report.is_empty());
        assert!(!report.tier1_failed());
        assert_eq!(report.restricted_code(), 0);
    }
}

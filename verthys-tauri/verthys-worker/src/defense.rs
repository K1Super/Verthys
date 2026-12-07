/*
 * defense.rs — Worker 进程级防御策略应用
 *
 * 职责边界：只负责进程级 mitigation、DLL 搜索策略与调试线程隐藏；
 * 不接触密钥、不处理业务数据。
 *
 * 关键约束：
 *   - 必须在 Worker 进程入口最早期调用 SetDefaultDllDirectories 与 System32
 *     only 预加载，随后再应用不可撤销的进程策略；
 *   - 关键策略应用失败必须失败关闭，禁止以“旧版 Windows 兼容”为由降级放行；
 *   - Tier-1 策略按固定顺序应用，启动后按分类表逐项读回并与期望掩码比对；
 *   - Tier-2（CFG）只在启动后读回记录，缺位不阻断启动；
 *   - 所有预加载 DLL 必须校验最终路径位于 %SystemRoot%\System32。
 *
 * 线程与安全：全部调用发生在主线程启动阶段；策略状态使用原子变量发布。
 */

#![allow(non_snake_case, non_camel_case_types, dead_code, clippy::upper_case_acronyms, clippy::enum_variant_names)]

use std::ffi::{CStr, OsStr};
use std::os::raw::{c_char, c_int, c_void};
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::log::init_diag;

type BOOL = c_int;
type DWORD = u32;
type HMODULE = *mut c_void;
type HANDLE = *mut c_void;
type SIZE_T = usize;

const FALSE: BOOL = 0;
const LOAD_LIBRARY_SEARCH_SYSTEM32: DWORD = 0x00000800;
const MAX_PATH_W: usize = 260;

/* ---------- ProcessMitigationPolicy 枚举 ---------- */

/* 策略编号必须与系统枚举一致；编号错位会把结构体传给另一策略，
 * 轻则无效，重则以 ERROR_INVALID_PARAMETER 失败。 */
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(non_camel_case_types)]
enum ProcessMitigationPolicy {
    ProcessDEPPolicy = 0,
    ProcessDynamicCodePolicy = 2,
    ProcessStrictHandleCheckPolicy = 3,
    ProcessExtensionPointDisablePolicy = 6,
    ProcessControlFlowGuardPolicy = 7,
    ProcessImageLoadPolicy = 10,
    ProcessChildProcessPolicy = 13,
    ProcessRedirectionTrustPolicy = 16,
}

/* ---------- Mitigation Policy 结构体 ---------- */

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct PROCESS_MITIGATION_DEP_POLICY {
    Flags: DWORD,
    /* Permanent 是独立 BOOLEAN 字段；Flags bit1 是
     * DisableAtlThunkEmulation，不参与永久性判定。 */
    Permanent: u8,
}

const DEP_ENABLE: DWORD = 0x1;
const DEP_EXPECTED_MASK: u32 = 0x3;

impl PROCESS_MITIGATION_DEP_POLICY {
    fn new_permanent() -> Self {
        Self {
            Flags: DEP_ENABLE,
            Permanent: 1,
        }
    }
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct PROCESS_MITIGATION_CHILD_PROCESS_POLICY {
    Flags: DWORD,
}

const CHILD_PROCESS_EXPECTED_MASK: u32 = 0x1;

impl PROCESS_MITIGATION_CHILD_PROCESS_POLICY {
    fn new_no_child_process() -> Self {
        Self { Flags: 0x1 }
    }
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct PROCESS_MITIGATION_IMAGE_LOAD_POLICY {
    Flags: DWORD,
}

const IMAGE_LOAD_NO_REMOTE: DWORD = 0x1;
const IMAGE_LOAD_NO_LOW_LABEL: DWORD = 0x2;
const IMAGE_LOAD_PREFER_SYSTEM32: DWORD = 0x4;
const IMAGE_LOAD_EXPECTED_MASK: u32 =
    IMAGE_LOAD_NO_REMOTE | IMAGE_LOAD_NO_LOW_LABEL | IMAGE_LOAD_PREFER_SYSTEM32;

impl PROCESS_MITIGATION_IMAGE_LOAD_POLICY {
    fn required_flags() -> DWORD {
        IMAGE_LOAD_EXPECTED_MASK
    }
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct PROCESS_MITIGATION_DYNAMIC_CODE_POLICY {
    Flags: DWORD,
}

const ACG_EXPECTED_MASK: u32 = 0x1;
/* AllowThreadOptOut = bit1，AllowRemoteDowngrade = bit2。
 * 父进程继承后无法用 Set 清除（只增不减）；出现任一位都表示 ACG
 * 可被线程级或远程降级绕过，必须按 Tier-1 失败处理。 */
const ACG_FORBIDDEN_MASK: u32 = 0x6;

impl PROCESS_MITIGATION_DYNAMIC_CODE_POLICY {
    fn new_prohibit_dynamic_code() -> Self {
        /* ProhibitDynamicCode = bit0；不提供线程级 opt-out 与远程降级，
         * 避免攻击者借 opt-out 恢复可写可执行内存。 */
        Self { Flags: 0x1 }
    }
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY {
    Flags: DWORD,
}

const STRICT_HANDLE_EXPECTED_MASK: u32 = 0x3;

impl PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY {
    fn new_raise_on_invalid_handle() -> Self {
        /* RaiseExceptionOnInvalidHandleReference = bit0；
         * HandleExceptionsPermanentlyEnabled = bit1。只置 bit0 会被
         * Windows 以 ERROR_INVALID_PARAMETER 拒绝。 */
        Self { Flags: STRICT_HANDLE_EXPECTED_MASK }
    }
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY {
    Flags: DWORD,
}

const EXTENSION_POINT_EXPECTED_MASK: u32 = 0x1;

impl PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY {
    fn new_disable() -> Self {
        Self { Flags: 0x1 }
    }
}

/* CFG 由构建期 /guard:cf 写入 PE，运行期无设置通道；只读回 bit0。 */
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY {
    Flags: DWORD,
}

const CFG_EXPECTED_MASK: u32 = 0x1;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY {
    Flags: DWORD,
}

const REDIRECTION_TRUST_ENFORCE: DWORD = 0x1;
const REDIRECTION_TRUST_EXPECTED_MASK: u32 = REDIRECTION_TRUST_ENFORCE;

impl PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY {
    fn new_enforce() -> Self {
        Self {
            Flags: REDIRECTION_TRUST_ENFORCE,
        }
    }
}

/* ---------- Tier 分类与失败报告 ---------- */

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tier {
    One,
    Two,
}

impl Tier {
    fn label(self) -> &'static str {
        match self {
            Tier::One => "Tier-1",
            Tier::Two => "Tier-2",
        }
    }
}

/// 策略读回期望：策略名、级别与必须置位的掩码。
/// 应用完成后按本表逐项 GetProcessMitigationPolicy 比对。
#[derive(Clone, Copy)]
struct PolicySpec {
    name: &'static str,
    tier: Tier,
    policy: ProcessMitigationPolicy,
    expected: u32,
    forbidden: u32,
}

const TIER1_POLICIES: [PolicySpec; 7] = [
    PolicySpec {
        name: "dep_permanent",
        tier: Tier::One,
        policy: ProcessMitigationPolicy::ProcessDEPPolicy,
        expected: DEP_EXPECTED_MASK,
        forbidden: 0,
    },
    PolicySpec {
        name: "extension_point_disable",
        tier: Tier::One,
        policy: ProcessMitigationPolicy::ProcessExtensionPointDisablePolicy,
        expected: EXTENSION_POINT_EXPECTED_MASK,
        forbidden: 0,
    },
    PolicySpec {
        name: "image_load",
        tier: Tier::One,
        policy: ProcessMitigationPolicy::ProcessImageLoadPolicy,
        expected: IMAGE_LOAD_EXPECTED_MASK,
        forbidden: 0,
    },
    PolicySpec {
        name: "redirection_trust",
        tier: Tier::One,
        policy: ProcessMitigationPolicy::ProcessRedirectionTrustPolicy,
        expected: REDIRECTION_TRUST_EXPECTED_MASK,
        forbidden: 0,
    },
    PolicySpec {
        name: "strict_handle",
        tier: Tier::One,
        policy: ProcessMitigationPolicy::ProcessStrictHandleCheckPolicy,
        expected: STRICT_HANDLE_EXPECTED_MASK,
        forbidden: 0,
    },
    PolicySpec {
        name: "child_process",
        tier: Tier::One,
        policy: ProcessMitigationPolicy::ProcessChildProcessPolicy,
        expected: CHILD_PROCESS_EXPECTED_MASK,
        forbidden: 0,
    },
    PolicySpec {
        name: "dynamic_code",
        tier: Tier::One,
        policy: ProcessMitigationPolicy::ProcessDynamicCodePolicy,
        expected: ACG_EXPECTED_MASK,
        forbidden: ACG_FORBIDDEN_MASK,
    },
];

const TIER2_POLICIES: [PolicySpec; 1] = [PolicySpec {
    name: "control_flow_guard",
    tier: Tier::Two,
    policy: ProcessMitigationPolicy::ProcessControlFlowGuardPolicy,
    expected: CFG_EXPECTED_MASK,
    forbidden: 0,
}];

/// 策略应用或读回失败。Display 输出级别、策略名与 Win32 错误码，
/// 供入口写入 stderr 并决定退出码。secondary_code 仅在同一策略的
/// Set 与读回都失败时保留第二个错误码。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MitigationFailure {
    policy: &'static str,
    tier: Tier,
    code: u32,
    secondary_code: u32,
    observed: Option<u32>,
    expected: u32,
}

impl std::fmt::Display for MitigationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.observed {
            Some(observed) => write!(
                f,
                "{} 策略 {} 未生效（code={}, observed=0x{:x}, expected=0x{:x}）",
                self.tier.label(),
                self.policy,
                self.code,
                observed,
                self.expected
            ),
            None if self.secondary_code != 0 => write!(
                f,
                "{} 策略 {} 读回失败（code={}, secondary_code={}, expected=0x{:x}）",
                self.tier.label(),
                self.policy,
                self.code,
                self.secondary_code,
                self.expected
            ),
            None => write!(
                f,
                "{} 策略 {} 读回失败（code={}, expected=0x{:x}）",
                self.tier.label(),
                self.policy,
                self.code,
                self.expected
            ),
        }
    }
}

fn policy_bits_ok(observed: u32, expected: u32, forbidden: u32) -> bool {
    observed & expected == expected && observed & forbidden == 0
}

/// DEP 读回归一：Enable 与独立的 Permanent 字段映射为 bit0/bit1。
fn dep_readback_flags(policy: &PROCESS_MITIGATION_DEP_POLICY) -> u32 {
    (policy.Flags & DEP_ENABLE) | (((policy.Permanent != 0) as u32) << 1)
}

/* ---------- 模块状态 ---------- */

const SANDBOX_ATTR_PROCESS_CREATE_DISABLE: u32 = 0x02;
const SANDBOX_ATTR_IMAGE_PREFER_SYS32: u32 = 0x04;
const SANDBOX_ATTR_IMAGE_NO_REMOTE: u32 = 0x08;
const SANDBOX_ATTR_IMAGE_NO_LOW_LABEL: u32 = 0x10;
const SANDBOX_ATTR_ACG: u32 = 0x20;
const SANDBOX_ATTR_STRICT_HANDLE: u32 = 0x40;
const SANDBOX_ATTR_EXTENSION_POINT: u32 = 0x80;

static ACTIVE_ATTRS: AtomicU32 = AtomicU32::new(0);

/* ---------- FFI ---------- */

extern "system" {
    fn GetModuleHandleA(lpModuleName: *const c_char) -> HMODULE;
    fn GetProcAddress(hModule: HMODULE, lpProcName: *const c_char)
        -> Option<unsafe extern "system" fn() -> isize>;
    fn LoadLibraryExW(lpLibFileName: *const u16, hFile: HANDLE, dwFlags: DWORD) -> HMODULE;
    fn GetModuleFileNameW(hModule: HMODULE, lpFilename: *mut u16, nSize: DWORD) -> DWORD;
    fn GetWindowsDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
    fn GetCurrentThread() -> HANDLE;
    fn GetCurrentProcess() -> HANDLE;
    fn GetLastError() -> DWORD;
    fn GetProcessMitigationPolicy(
        hProcess: HANDLE,
        policy: ProcessMitigationPolicy,
        lpBuffer: *mut c_void,
        dwLength: SIZE_T,
    ) -> BOOL;
}

#[link(name = "ntdll")]
extern "system" {
    fn NtSetInformationThread(
        thread_handle: HANDLE,
        thread_information_class: u32,
        thread_information: *mut c_void,
        thread_information_length: u32,
    ) -> i32;
}

type SetProcessMitigationPolicyFn = unsafe extern "system" fn(
    policy: ProcessMitigationPolicy,
    buffer: *const c_void,
    length: SIZE_T,
) -> BOOL;

type SetDefaultDllDirectoriesFn = unsafe extern "system" fn(directory_flags: DWORD) -> BOOL;

/* ---------- 辅助 ---------- */

unsafe fn resolve_kernel32_proc(name: &CStr) -> Option<unsafe extern "system" fn() -> isize> {
    let kernel32 = c"kernel32.dll";
    let h = GetModuleHandleA(kernel32.as_ptr());
    if !h.is_null() {
        return GetProcAddress(h, name.as_ptr());
    }
    None
}

unsafe fn read_mitigation<T: Default>(policy: ProcessMitigationPolicy) -> Result<T, u32> {
    let mut data = T::default();
    let ok = GetProcessMitigationPolicy(
        GetCurrentProcess(),
        policy,
        &mut data as *mut T as *mut c_void,
        std::mem::size_of::<T>(),
    );
    if ok != FALSE {
        Ok(data)
    } else {
        Err(GetLastError())
    }
}

unsafe fn apply_mitigation<T>(policy: ProcessMitigationPolicy, data: &T) -> bool {
    let raw = match resolve_kernel32_proc(c"SetProcessMitigationPolicy") {
        Some(p) => p,
        None => return false,
    };
    let func: SetProcessMitigationPolicyFn = std::mem::transmute(raw);
    let r = func(
        policy,
        data as *const T as *const c_void,
        std::mem::size_of::<T>(),
    );
    r != FALSE
}

unsafe fn set_default_dll_directories() -> bool {
    let raw = match resolve_kernel32_proc(c"SetDefaultDllDirectories") {
        Some(p) => p,
        None => return false,
    };
    let func: SetDefaultDllDirectoriesFn = std::mem::transmute(raw);
    func(LOAD_LIBRARY_SEARCH_SYSTEM32) != FALSE
}

/* 按策略类型读回原始标志；DEP 把独立的 Permanent 字段映射到 bit1，
 * 便于与统一掩码比较。 */
unsafe fn read_policy_flags(
    policy: ProcessMitigationPolicy,
    name: &'static str,
    expected: u32,
    tier: Tier,
) -> Result<u32, MitigationFailure> {
    let flags = match policy {
        ProcessMitigationPolicy::ProcessDEPPolicy => {
            read_mitigation::<PROCESS_MITIGATION_DEP_POLICY>(policy).map(|p| dep_readback_flags(&p))
        }
        ProcessMitigationPolicy::ProcessDynamicCodePolicy => {
            read_mitigation::<PROCESS_MITIGATION_DYNAMIC_CODE_POLICY>(policy).map(|p| p.Flags)
        }
        ProcessMitigationPolicy::ProcessStrictHandleCheckPolicy => {
            read_mitigation::<PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY>(policy)
                .map(|p| p.Flags)
        }
        ProcessMitigationPolicy::ProcessExtensionPointDisablePolicy => {
            read_mitigation::<PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY>(policy)
                .map(|p| p.Flags)
        }
        ProcessMitigationPolicy::ProcessControlFlowGuardPolicy => {
            read_mitigation::<PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY>(policy)
                .map(|p| p.Flags)
        }
        ProcessMitigationPolicy::ProcessImageLoadPolicy => {
            read_mitigation::<PROCESS_MITIGATION_IMAGE_LOAD_POLICY>(policy).map(|p| p.Flags)
        }
        ProcessMitigationPolicy::ProcessChildProcessPolicy => {
            read_mitigation::<PROCESS_MITIGATION_CHILD_PROCESS_POLICY>(policy).map(|p| p.Flags)
        }
        ProcessMitigationPolicy::ProcessRedirectionTrustPolicy => {
            read_mitigation::<PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY>(policy).map(|p| p.Flags)
        }
    };
    flags.map_err(|code| MitigationFailure {
        policy: name,
        tier,
        code,
        secondary_code: 0,
        observed: None,
        expected,
    })
}

/// 应用单条策略并以读回结果判定。
///
/// Set 返回失败但读回已满足期望时不算失败：策略可能已由父进程或加载器
/// 提前置位，安全状态已经成立。只有读回缺位、出现禁止位或读回本身失败
/// 才返回错误。
unsafe fn apply_and_verify<T: Copy + Default>(
    name: &'static str,
    policy: ProcessMitigationPolicy,
    desired: &T,
    expected: u32,
    forbidden: u32,
    flags_of: impl Fn(&T) -> u32,
) -> Result<(), MitigationFailure> {
    let set_ok = apply_mitigation(policy, desired);
    let set_code = if set_ok { 0 } else { GetLastError() };

    match read_mitigation::<T>(policy) {
        Ok(value) => {
            let observed = flags_of(&value);
            if policy_bits_ok(observed, expected, forbidden) {
                Ok(())
            } else {
                Err(MitigationFailure {
                    policy: name,
                    tier: Tier::One,
                    code: set_code,
                    secondary_code: 0,
                    observed: Some(observed),
                    expected,
                })
            }
        }
        Err(read_code) => Err(MitigationFailure {
            policy: name,
            tier: Tier::One,
            code: if set_code != 0 { set_code } else { read_code },
            secondary_code: if set_code != 0 { read_code } else { 0 },
            observed: None,
            expected,
        }),
    }
}

/// 仅 debug 构建：按环境变量跳过单条策略应用，用于验证 Tier-1 读回失败
/// 与入口退出码。release 构建不编译该函数，生产二进制不存在跳过通道。
#[cfg(debug_assertions)]
fn skip_policy_for_test(name: &str) -> bool {
    std::env::var("VERTHYS_WORKER_TEST_SKIP_POLICY")
        .map(|value| value == name)
        .unwrap_or(false)
}

unsafe fn enforce_tier1<T: Copy + Default>(
    name: &'static str,
    policy: ProcessMitigationPolicy,
    desired: &T,
    expected: u32,
    forbidden: u32,
    flags_of: impl Fn(&T) -> u32,
) -> Result<(), MitigationFailure> {
    #[cfg(debug_assertions)]
    if skip_policy_for_test(name) {
        return Ok(());
    }
    apply_and_verify(name, policy, desired, expected, forbidden, flags_of)
}

/// 启动配置完成后读回全部 Tier-1 策略并与期望掩码比对。
///
/// 任一项读回失败、缺少期望位或出现禁止位即返回该策略的失败详情；
/// 全部一致才发布沙盒属性。读回日志供验收 H-02 逐项核对。
unsafe fn verify_tier1_readback() -> Result<(), MitigationFailure> {
    for spec in TIER1_POLICIES {
        let observed = read_policy_flags(spec.policy, spec.name, spec.expected, spec.tier)?;
        if !policy_bits_ok(observed, spec.expected, spec.forbidden) {
            return Err(MitigationFailure {
                policy: spec.name,
                tier: spec.tier,
                code: 0,
                secondary_code: 0,
                observed: Some(observed),
                expected: spec.expected,
            });
        }
        init_diag!(
            "[worker] tier-1 策略读回一致: {} observed=0x{:X} expected=0x{:X}",
            spec.name,
            observed,
            spec.expected
        );
    }
    Ok(())
}

/// 读回 Tier-2 策略并记录结果。CFG 由构建期 `/guard:cf` 开启，运行期
/// 没有设置通道；缺位说明构建链未带 CFG，按 04 §2 记录但不阻断启动。
unsafe fn verify_tier2_readback() {
    for spec in TIER2_POLICIES {
        match read_policy_flags(spec.policy, spec.name, spec.expected, spec.tier) {
            Ok(observed) if policy_bits_ok(observed, spec.expected, spec.forbidden) => {
                init_diag!(
                    "[worker] tier-2 策略读回一致: {} observed=0x{:X} expected=0x{:X}",
                    spec.name,
                    observed,
                    spec.expected
                );
            }
            Ok(observed) => {
                init_diag!(
                    "[worker] tier-2 策略未生效: {} observed=0x{:X} expected=0x{:X}",
                    spec.name,
                    observed,
                    spec.expected
                );
            }
            Err(failure) => {
                init_diag!("[worker] tier-2 策略读回失败: {}", failure);
            }
        }
    }
}

fn wide(path: &str) -> Vec<u16> {
    OsStr::new(path).encode_wide().chain(Some(0)).collect()
}

unsafe fn module_path(module: HMODULE) -> Option<String> {
    let mut buffer = [0u16; MAX_PATH_W];
    let len = GetModuleFileNameW(module, buffer.as_mut_ptr(), MAX_PATH_W as DWORD);
    if len == 0 || len as usize >= MAX_PATH_W {
        return None;
    }
    Some(String::from_utf16_lossy(&buffer[..len as usize]))
}

unsafe fn windows_system32_prefix() -> Option<String> {
    let mut buffer = [0u16; MAX_PATH_W];
    let len = GetWindowsDirectoryW(buffer.as_mut_ptr(), MAX_PATH_W as u32);
    if len == 0 || len as usize >= MAX_PATH_W {
        return None;
    }
    let root = String::from_utf16_lossy(&buffer[..len as usize]);
    Some(format!("{}\\System32\\", root).to_ascii_lowercase())
}

/* 预加载列表：只包含不依赖 Win32k 的导入，确保可以在禁用 Win32k 系统调用
 * 之前完成 DllMain 初始化。shell32/user32 依赖 win32u，加载后再禁用会失败；
 * 核心代码由 worker 静态链接，其导入在进程加载期由加载器解析，早于 mitigation 应用。
 * 全部使用 System32-only 搜索，禁止应用目录/当前目录同名 DLL 抢占。 */
const PRELOAD_DLLS: [&str; 4] = [
    "shlwapi.dll",
    "wintrust.dll",
    "crypt32.dll",
    "advapi32.dll",
];

unsafe fn preload_system32_only() -> Result<(), String> {
    let system32 = windows_system32_prefix()
        .ok_or_else(|| "无法解析 Windows System32 路径".to_string())?;
    for name in PRELOAD_DLLS {
        let name_w = wide(name);
        let module = LoadLibraryExW(name_w.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if module.is_null() {
            return Err(format!("预加载 {} 失败", name));
        }
        let path = module_path(module)
            .ok_or_else(|| format!("无法读取 {} 的最终路径", name))?;
        if !path.to_ascii_lowercase().starts_with(&system32) {
            return Err(format!("{} 最终路径不在 System32: {}", name, path));
        }
    }
    Ok(())
}

/* ---------- 公共接口 ---------- */

/// 启动最早期 DLL 搜索策略。
///
/// 必须在任何日志、panic hook、业务 DLL 或第三方库加载之前调用。
/// 先固定 System32-only 搜索，再预加载不依赖 Win32k 的导入；任一失败即失败关闭。
pub fn apply_early_dll_policy() -> Result<(), String> {
    unsafe {
        if !set_default_dll_directories() {
            return Err("SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) 失败".to_string());
        }
        preload_system32_only()?;
    }
    Ok(())
}

/// 应用 Worker 进程级 mitigation。
///
/// 必须在静态核心初始化与任何第三方库加载之前调用；Tier-1 策略任一失败
/// 即失败关闭。全部策略应用完成后读回 Tier-1 集合复核，不一致同样失败。
/// 返回与 process_sandbox.h 对齐的属性位掩码。
pub(crate) fn apply_process_sandbox() -> Result<u32, MitigationFailure> {
    unsafe {
        let mut attrs: u32 = 0;

        /* DEP 永久启用：链接器默认只保证 Enable，Permanent 必须显式设置，
         * 否则运行期仍可被关闭。该策略最先应用，作为其余加固的基线。 */
        enforce_tier1(
            "dep_permanent",
            ProcessMitigationPolicy::ProcessDEPPolicy,
            &PROCESS_MITIGATION_DEP_POLICY::new_permanent(),
            DEP_EXPECTED_MASK,
            0,
            dep_readback_flags,
        )?;

        /* Win32k 系统调用禁用与 C 核心的 shell32 静态导入不兼容：
         * shell32 依赖 win32u，加载它之后策略无法应用；若先应用策略，
         * shell32 的 DllMain 会在 Win32k 调用被拦截后失败（ERROR_DLL_INIT_FAILED）。
         * 因此本策略不作为强制项，worker 改为依赖 ACG、ImageLoad、Job Object
         * 与受限 DACL 收敛注入面。 */
        enforce_tier1(
            "child_process",
            ProcessMitigationPolicy::ProcessChildProcessPolicy,
            &PROCESS_MITIGATION_CHILD_PROCESS_POLICY::new_no_child_process(),
            CHILD_PROCESS_EXPECTED_MASK,
            0,
            |policy| policy.Flags,
        )?;
        attrs |= SANDBOX_ATTR_PROCESS_CREATE_DISABLE;

        /* System32-only 搜索已在 apply_early_dll_policy 固定；
         * 此处再次设置用于确认策略仍生效。 */
        if set_default_dll_directories() {
            attrs |= SANDBOX_ATTR_IMAGE_PREFER_SYS32;
        } else {
            return Err(MitigationFailure {
                policy: "system32_dll_search",
                tier: Tier::One,
                code: GetLastError(),
                secondary_code: 0,
                observed: None,
                expected: 0x1,
            });
        }

        /* 父进程可能已对自身启用图像加载策略并被当前进程继承。
         * 直接写入仅含必需位的值会清除继承的审计位或 PreferSystem32Images，
         * 属于放宽既有策略，系统以 ERROR_ACCESS_DENIED 拒绝。
         * 因此先读取当前值，再按并集只增不减地写入。 */
        let inherited = read_mitigation::<PROCESS_MITIGATION_IMAGE_LOAD_POLICY>(
            ProcessMitigationPolicy::ProcessImageLoadPolicy,
        )
        .map(|p| p.Flags)
        .unwrap_or(0);
        let required = PROCESS_MITIGATION_IMAGE_LOAD_POLICY::required_flags();
        let image_load = PROCESS_MITIGATION_IMAGE_LOAD_POLICY {
            Flags: inherited | required,
        };
        enforce_tier1(
            "image_load",
            ProcessMitigationPolicy::ProcessImageLoadPolicy,
            &image_load,
            IMAGE_LOAD_EXPECTED_MASK,
            0,
            |policy| policy.Flags,
        )?;
        attrs |= SANDBOX_ATTR_IMAGE_NO_REMOTE | SANDBOX_ATTR_IMAGE_NO_LOW_LABEL;

        /* ACG：禁止动态代码与非镜像可执行内存，提高远程线程载荷执行门槛。 */
        enforce_tier1(
            "dynamic_code",
            ProcessMitigationPolicy::ProcessDynamicCodePolicy,
            &PROCESS_MITIGATION_DYNAMIC_CODE_POLICY::new_prohibit_dynamic_code(),
            ACG_EXPECTED_MASK,
            ACG_FORBIDDEN_MASK,
            |policy| policy.Flags,
        )?;
        attrs |= SANDBOX_ATTR_ACG;

        /* 严格句柄校验：非法句柄引用立即异常，阻断句柄复用/猜测攻击。 */
        enforce_tier1(
            "strict_handle",
            ProcessMitigationPolicy::ProcessStrictHandleCheckPolicy,
            &PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY::new_raise_on_invalid_handle(),
            STRICT_HANDLE_EXPECTED_MASK,
            0,
            |policy| policy.Flags,
        )?;
        attrs |= SANDBOX_ATTR_STRICT_HANDLE;

        /* 禁用旧式扩展点，降低第三方 DLL 注入面。 */
        enforce_tier1(
            "extension_point_disable",
            ProcessMitigationPolicy::ProcessExtensionPointDisablePolicy,
            &PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY::new_disable(),
            EXTENSION_POINT_EXPECTED_MASK,
            0,
            |policy| policy.Flags,
        )?;
        attrs |= SANDBOX_ATTR_EXTENSION_POINT;

        /* 重定向信任：阻止经重解析点（junction/symlink）绕过的路径重定向。 */
        enforce_tier1(
            "redirection_trust",
            ProcessMitigationPolicy::ProcessRedirectionTrustPolicy,
            &PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY::new_enforce(),
            REDIRECTION_TRUST_EXPECTED_MASK,
            0,
            |policy| policy.Flags,
        )?;

        /* 配置完成后按分类表读回全部 Tier-1：Set 成功不等于最终生效，
         * 任何缺位都必须按 Tier-1 失败关闭。 */
        verify_tier1_readback()?;

        /* CFG 为 Tier-2：构建期开启、运行期只读回记录。 */
        verify_tier2_readback();

        ACTIVE_ATTRS.store(attrs, Ordering::SeqCst);
        Ok(attrs)
    }
}

/// 将当前线程从调试器可见列表中隐藏。
///
/// 该调用只提高调试附加门槛，不替代进程访问控制；失败时不阻断启动。
pub fn hide_current_thread_from_debugger() {
    unsafe {
        /* ThreadHideFromDebugger = 0x11，信息长度为 0。 */
        let _ = NtSetInformationThread(GetCurrentThread(), 0x11, std::ptr::null_mut(), 0);
    }
}

/// 查询已应用的沙盒属性位掩码。
pub fn get_active_attrs() -> u32 {
    ACTIVE_ATTRS.load(Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(name: &str) -> PolicySpec {
        TIER1_POLICIES
            .iter()
            .copied()
            .find(|spec| spec.name == name)
            .unwrap_or_else(|| panic!("Tier-1 表缺少 {name}"))
    }

    #[test]
    fn tier1_table_covers_documented_worker_policies() {
        assert_eq!(TIER1_POLICIES.len(), 7);
        for name in [
            "dep_permanent",
            "extension_point_disable",
            "image_load",
            "redirection_trust",
            "strict_handle",
            "child_process",
            "dynamic_code",
        ] {
            assert_eq!(spec(name).tier, Tier::One, "{name} 必须是 Tier-1");
        }
    }

    #[test]
    fn tier2_table_covers_cfg_readback_only() {
        assert_eq!(TIER2_POLICIES.len(), 1);
        let cfg = TIER2_POLICIES[0];
        assert_eq!(cfg.name, "control_flow_guard");
        assert_eq!(cfg.tier, Tier::Two);
        assert_eq!(
            cfg.policy,
            ProcessMitigationPolicy::ProcessControlFlowGuardPolicy
        );
        assert_eq!(cfg.expected, CFG_EXPECTED_MASK);
        assert_eq!(cfg.forbidden, 0);
    }

    #[test]
    fn cfg_policy_is_enabled_for_test_binary() {
        let observed = unsafe {
            read_mitigation::<PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY>(
                ProcessMitigationPolicy::ProcessControlFlowGuardPolicy,
            )
        }
        .expect("GetProcessMitigationPolicy(CFG)");
        assert_eq!(
            observed.Flags & CFG_EXPECTED_MASK,
            CFG_EXPECTED_MASK,
            "测试二进制缺少 Guard CF；请从 crate 目录运行 cargo test，\
             确保 .cargo/config.toml 的 CFG 链接参数生效"
        );
    }

    #[test]
    fn tier1_table_expected_masks_match_policy_bits() {
        assert_eq!(spec("dep_permanent").expected, DEP_ENABLE | 0x2);
        assert_eq!(
            spec("extension_point_disable").expected,
            PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY::new_disable().Flags
        );
        assert_eq!(
            spec("image_load").expected,
            IMAGE_LOAD_NO_REMOTE | IMAGE_LOAD_NO_LOW_LABEL | IMAGE_LOAD_PREFER_SYSTEM32
        );
        assert_eq!(
            spec("redirection_trust").expected,
            PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY::new_enforce().Flags
        );
        assert_eq!(
            spec("strict_handle").expected,
            PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY::new_raise_on_invalid_handle().Flags
        );
        assert_eq!(
            spec("child_process").expected,
            PROCESS_MITIGATION_CHILD_PROCESS_POLICY::new_no_child_process().Flags
        );
        assert_eq!(
            spec("dynamic_code").expected,
            PROCESS_MITIGATION_DYNAMIC_CODE_POLICY::new_prohibit_dynamic_code().Flags
        );
    }

    #[test]
    fn image_load_requires_low_label_and_system32_bits() {
        let required = PROCESS_MITIGATION_IMAGE_LOAD_POLICY::required_flags();
        assert_ne!(required & IMAGE_LOAD_NO_LOW_LABEL, 0);
        assert_ne!(required & IMAGE_LOAD_PREFER_SYSTEM32, 0);
        assert_eq!(required, 0x7);
    }

    #[test]
    fn dep_requests_permanent_enable() {
        let dep = PROCESS_MITIGATION_DEP_POLICY::new_permanent();
        assert_eq!(dep.Flags & DEP_ENABLE, DEP_ENABLE);
        assert_ne!(dep.Permanent, 0);
    }

    #[test]
    fn strict_handle_sets_both_bits() {
        let strict = PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY::new_raise_on_invalid_handle();
        assert_eq!(strict.Flags, 0x3);
    }

    #[test]
    fn policy_bits_requires_expected_and_rejects_forbidden() {
        assert!(policy_bits_ok(0x7, 0x7, 0));
        assert!(policy_bits_ok(0xFF, 0x7, 0));
        assert!(!policy_bits_ok(0x5, 0x7, 0));
        assert!(!policy_bits_ok(0, 0x1, 0));
        /* ACG：bit0 已置位但继承 opt-out/downgrade 位时必须判失败。 */
        assert!(policy_bits_ok(0x1, ACG_EXPECTED_MASK, ACG_FORBIDDEN_MASK));
        assert!(!policy_bits_ok(0x3, ACG_EXPECTED_MASK, ACG_FORBIDDEN_MASK));
        assert!(!policy_bits_ok(0x5, ACG_EXPECTED_MASK, ACG_FORBIDDEN_MASK));
        assert!(!policy_bits_ok(0x7, ACG_EXPECTED_MASK, ACG_FORBIDDEN_MASK));
    }

    #[test]
    fn acg_table_entry_forbids_opt_out_and_remote_downgrade() {
        let dynamic_code = spec("dynamic_code");
        assert_eq!(dynamic_code.expected, ACG_EXPECTED_MASK);
        assert_eq!(dynamic_code.forbidden, ACG_FORBIDDEN_MASK);
        for other in ["dep_permanent", "image_load", "strict_handle"] {
            assert_eq!(spec(other).forbidden, 0, "{other} 不应有禁止位");
        }
    }

    #[test]
    fn policy_enum_discriminants_match_windows_headers() {
        assert_eq!(ProcessMitigationPolicy::ProcessDEPPolicy as i32, 0);
        assert_eq!(ProcessMitigationPolicy::ProcessDynamicCodePolicy as i32, 2);
        assert_eq!(
            ProcessMitigationPolicy::ProcessStrictHandleCheckPolicy as i32,
            3
        );
        assert_eq!(
            ProcessMitigationPolicy::ProcessExtensionPointDisablePolicy as i32,
            6
        );
        assert_eq!(
            ProcessMitigationPolicy::ProcessControlFlowGuardPolicy as i32,
            7
        );
        assert_eq!(ProcessMitigationPolicy::ProcessImageLoadPolicy as i32, 10);
        assert_eq!(ProcessMitigationPolicy::ProcessChildProcessPolicy as i32, 13);
        assert_eq!(
            ProcessMitigationPolicy::ProcessRedirectionTrustPolicy as i32,
            16
        );
    }

    #[test]
    fn mitigation_structs_match_windows_abi_size() {
        assert_eq!(std::mem::size_of::<PROCESS_MITIGATION_DEP_POLICY>(), 8);
        assert_eq!(
            std::mem::size_of::<PROCESS_MITIGATION_CHILD_PROCESS_POLICY>(),
            4
        );
        assert_eq!(std::mem::size_of::<PROCESS_MITIGATION_IMAGE_LOAD_POLICY>(), 4);
        assert_eq!(
            std::mem::size_of::<PROCESS_MITIGATION_DYNAMIC_CODE_POLICY>(),
            4
        );
        assert_eq!(
            std::mem::size_of::<PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY>(),
            4
        );
        assert_eq!(
            std::mem::size_of::<PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY>(),
            4
        );
        assert_eq!(
            std::mem::size_of::<PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY>(),
            4
        );
        assert_eq!(
            std::mem::size_of::<PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY>(),
            4
        );
    }

    #[test]
    fn dep_readback_maps_enable_and_permanent_bits() {
        let mut dep = PROCESS_MITIGATION_DEP_POLICY {
            Flags: DEP_ENABLE,
            Permanent: 0,
        };
        assert_eq!(dep_readback_flags(&dep), 0x1);
        dep.Permanent = 1;
        assert_eq!(dep_readback_flags(&dep), DEP_EXPECTED_MASK);
        let enabled_without_permanent = PROCESS_MITIGATION_DEP_POLICY {
            Flags: DEP_ENABLE,
            Permanent: 0,
        };
        assert!(!policy_bits_ok(
            dep_readback_flags(&enabled_without_permanent),
            DEP_EXPECTED_MASK,
            0
        ));
    }

    #[test]
    fn tier_labels_are_stable() {
        assert_eq!(Tier::One.label(), "Tier-1");
        assert_eq!(Tier::Two.label(), "Tier-2");
    }

    #[test]
    fn failure_display_contains_tier_policy_and_code() {
        let failure = MitigationFailure {
            policy: "redirection_trust",
            tier: Tier::One,
            code: 87,
            secondary_code: 0,
            observed: Some(0),
            expected: REDIRECTION_TRUST_EXPECTED_MASK,
        };
        let text = failure.to_string();
        assert!(text.contains("Tier-1"));
        assert!(text.contains("redirection_trust"));
        assert!(text.contains("87"));
        assert!(text.contains("observed=0x0"));
        assert!(text.contains("expected=0x1"));
    }

    #[test]
    fn failure_display_handles_readback_error() {
        let failure = MitigationFailure {
            policy: "image_load",
            tier: Tier::One,
            code: 5,
            secondary_code: 87,
            observed: None,
            expected: IMAGE_LOAD_EXPECTED_MASK,
        };
        let text = failure.to_string();
        assert!(text.contains("image_load"));
        assert!(text.contains("读回失败"));
        assert!(text.contains("code=5"));
        assert!(text.contains("secondary_code=87"));
    }
}



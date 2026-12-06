/*
 * main.rs — 静态链接 spike 验证入口
 *
 * 只验证“Rust EXE 静态链接 C 核心后完整性链路仍成立”，不实现 P1 生产逻辑：
 *   --vsec-only   .vsec 文件基准验签（clean 返回 0；篡改触发 KILL）
 *   --rhat-only   .rhat 内存函数哈希扫描（clean 返回 0 失配）
 *   --rhat-memory 对 vty_repo_read 运行时改一字节，期望扫描检出
 *   --self-sign   WinVerifyTrust 校验自身 Authenticode（clean 通过；patch 副本失败）
 *   selftest      组合执行 vsec + rhat
 *
 * 生产 worker 的自签名 pin、父进程校验与退出码映射在 P1-2 实现；
 * 本文件只提供 S-5/S-6 所需的运行时证据。
 */

use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::ptr;

#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
struct WintrustFileInfo {
    cb_struct: u32,
    file_path: *const u16,
    file_handle: isize,
    known_subject: *const Guid,
}

#[repr(C)]
struct WintrustData {
    cb_struct: u32,
    policy_callback_data: *mut c_void,
    sip_client_data: *mut c_void,
    ui_choice: u32,
    revocation_checks: u32,
    union_choice: u32,
    file: *mut WintrustFileInfo,
    state_action: u32,
    wvt_state_data: isize,
    url_reference: *const u16,
    prov_flags: u32,
    ui_context: u32,
    signature_settings: *mut c_void,
}

const WINTRUST_ACTION_GENERIC_VERIFY_V2: Guid = Guid {
    data1: 0x00AA_C56B,
    data2: 0xCD44,
    data3: 0x11D0,
    data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
};

const WTD_UI_NONE: u32 = 2;
const WTD_REVOKE_NONE: u32 = 0;
const WTD_CHOICE_FILE: u32 = 1;
const WTD_STATEACTION_VERIFY: u32 = 1;
const WTD_STATEACTION_CLOSE: u32 = 2;
const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_1000;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;

#[link(name = "wintrust")]
extern "system" {
    fn WinVerifyTrust(hwnd: *mut c_void, action: *const Guid, data: *mut c_void) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn VirtualProtect(
        address: *mut c_void,
        size: usize,
        new_protect: u32,
        old_protect: *mut u32,
    ) -> i32;
}

extern "C" {
    fn integrity_verify_startup() -> i32;
    fn runtime_hash_scan() -> i32;
    fn runtime_hash_configured() -> i32;
    fn vty_repo_read();
}

#[allow(unused_assignments)] // state_action 通过原始指针传给 WinVerifyTrust，编译器看不到读取
fn verify_self_signature() -> i32 {
    let exe = std::env::current_exe().expect("current_exe 失败");
    let wide: Vec<u16> = exe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut file_info = WintrustFileInfo {
        cb_struct: size_of::<WintrustFileInfo>() as u32,
        file_path: wide.as_ptr(),
        file_handle: 0,
        known_subject: ptr::null(),
    };
    let mut data = WintrustData {
        cb_struct: size_of::<WintrustData>() as u32,
        policy_callback_data: ptr::null_mut(),
        sip_client_data: ptr::null_mut(),
        ui_choice: WTD_UI_NONE,
        revocation_checks: WTD_REVOKE_NONE,
        union_choice: WTD_CHOICE_FILE,
        file: &mut file_info,
        state_action: WTD_STATEACTION_VERIFY,
        wvt_state_data: 0,
        url_reference: ptr::null(),
        prov_flags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ui_context: 0,
        signature_settings: ptr::null_mut(),
    };
    let data_ptr = &mut data as *mut WintrustData as *mut c_void;
    let rc = unsafe {
        WinVerifyTrust(
            ptr::null_mut(),
            &WINTRUST_ACTION_GENERIC_VERIFY_V2,
            data_ptr,
        )
    };
    data.state_action = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(
            ptr::null_mut(),
            &WINTRUST_ACTION_GENERIC_VERIFY_V2,
            data_ptr,
        );
    }
    rc
}

/// 对 X 清单中的 vty_repo_read 改一个字节，再执行运行时哈希扫描。
/// 该函数不在本进程调用路径上，改写不会触发执行崩溃。
fn tamper_runtime_function() -> Result<(i32, i32), String> {
    let before = unsafe { runtime_hash_scan() };
    let address = vty_repo_read as *const () as *mut u8;
    let mut old_protect = 0u32;
    let changed = unsafe {
        VirtualProtect(
            address as *mut c_void,
            1,
            PAGE_EXECUTE_READWRITE,
            &mut old_protect,
        )
    };
    if changed == 0 {
        return Err("VirtualProtect(PAGE_EXECUTE_READWRITE) 失败".to_string());
    }
    unsafe {
        let original = ptr::read_volatile(address);
        ptr::write_volatile(address, original ^ 0xFF);
    }
    let mut restore = 0u32;
    unsafe {
        VirtualProtect(address as *mut c_void, 1, old_protect, &mut restore);
    }
    let after = unsafe { runtime_hash_scan() };
    Ok((before, after))
}

fn main() {
    let mode = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "selftest".to_string());

    match mode.as_str() {
        "--vsec-only" => {
            let rc = unsafe { integrity_verify_startup() };
            println!("vsec_rc={}", rc);
            std::process::exit(if rc == 0 { 0 } else { 1 });
        }
        "--rhat-only" => {
            let configured = unsafe { runtime_hash_configured() };
            let mismatches = unsafe { runtime_hash_scan() };
            println!("rhat_configured={}", configured);
            println!("rhat_mismatches={}", mismatches);
            std::process::exit(if mismatches == 0 { 0 } else { 2 });
        }
        "--rhat-memory" => match tamper_runtime_function() {
            Ok((before, after)) => {
                println!("rhat_before={}", before);
                println!("rhat_after_tamper={}", after);
                std::process::exit(if before == 0 && after > 0 { 0 } else { 3 });
            }
            Err(error) => {
                eprintln!("rhat_memory_error={}", error);
                std::process::exit(4);
            }
        },
        "--self-sign" => {
            let rc = verify_self_signature();
            println!("winverifytrust_rc={:#010X}", rc as u32);
            std::process::exit(if rc == 0 { 0 } else { 5 });
        }
        "selftest" => {
            let vsec = unsafe { integrity_verify_startup() };
            let configured = unsafe { runtime_hash_configured() };
            let mismatches = unsafe { runtime_hash_scan() };
            println!("vsec_rc={}", vsec);
            println!("rhat_configured={}", configured);
            println!("rhat_mismatches={}", mismatches);
            std::process::exit(if vsec == 0 && mismatches == 0 { 0 } else { 6 });
        }
        other => {
            eprintln!("unknown mode: {}", other);
            std::process::exit(64);
        }
    }
}

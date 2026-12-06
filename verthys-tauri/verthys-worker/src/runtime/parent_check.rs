/*
 * runtime/parent_check.rs — Worker 父进程身份校验
 *
 * 目标：release worker 只能在父进程为安装目录内、签名者等于固定 pin 的
 * Verthys.exe 时启动。校验失败退出 0xE02，不读取攻击者提供的 bootstrap。
 *
 * 边界：
 *   - Toolhelp 快照 + 创建时间只能降低 PID 复用概率，不能证明血缘；
 *   - patch 副本由自签名与 .vsec/.rhat 检出，不由本模块承诺；
 *   - debug 构建允许 --allow-untrusted-parent 与未签名父进程，
 *     该字符串只存在于 debug 二进制。
 */

use std::path::{Path, PathBuf};

#[cfg(not(debug_assertions))]
use subtle::ConstantTimeEq;
use windows::Win32::Foundation::{CloseHandle, BOOL, FILETIME};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
    TH32CS_SNAPPROCESS,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetProcessTimes, OpenProcess,
    QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

#[cfg(not(debug_assertions))]
use super::authenticode;
#[cfg(not(debug_assertions))]
use super::authenticode::{HAS_PUBLISHER_PIN, PUBLISHER_SHA256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(debug_assertions, allow(dead_code))]
pub(crate) enum ParentCheckError {
    PpidInvalid,
    DirMismatch,
    SessionMismatch,
    TimeAnomaly,
    SignerMismatch,
    PinMissing,
}

impl ParentCheckError {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::PpidInvalid => "PPID_INVALID",
            Self::DirMismatch => "DIR_MISMATCH",
            Self::SessionMismatch => "SESSION_MISMATCH",
            Self::TimeAnomaly => "TIME_ANOMALY",
            Self::SignerMismatch => "SIGNER_MISMATCH",
            Self::PinMissing => "PIN_MISSING",
        }
    }
}

pub(crate) fn verify_parent() -> Result<(), ParentCheckError> {
    #[cfg(debug_assertions)]
    if std::env::args().any(|arg| arg == "--allow-untrusted-parent") {
        return Ok(());
    }

    let parent_pid = query_parent_pid()?;
    let self_pid = unsafe { GetCurrentProcessId() };
    if parent_pid == 0
        || parent_pid == self_pid
        || parent_pid == 4
        || parent_pid == u32::MAX
    {
        return Err(ParentCheckError::PpidInvalid);
    }

    let parent_path = query_process_path(parent_pid)?;
    let self_path = std::env::current_exe().map_err(|_| ParentCheckError::DirMismatch)?;

    let parent_dir = canonical_dir(&parent_path)?;
    let self_dir = canonical_dir(&self_path)?;
    if parent_dir != self_dir {
        return Err(ParentCheckError::DirMismatch);
    }

    if process_session(parent_pid)? != process_session(self_pid)? {
        return Err(ParentCheckError::SessionMismatch);
    }

    let parent_created = process_creation_time(parent_pid)?;
    let self_created = process_creation_time(self_pid)?;
    if parent_created > self_created {
        return Err(ParentCheckError::TimeAnomaly);
    }

    #[cfg(not(debug_assertions))]
    {
        if !HAS_PUBLISHER_PIN {
            return Err(ParentCheckError::PinMissing);
        }
        let signer = authenticode::verify_signer_hash(&parent_path)
            .map_err(|_| ParentCheckError::SignerMismatch)?;
        if signer.ct_eq(&PUBLISHER_SHA256).unwrap_u8() != 1 {
            return Err(ParentCheckError::SignerMismatch);
        }
    }

    Ok(())
}

fn query_parent_pid() -> Result<u32, ParentCheckError> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
        .map_err(|_| ParentCheckError::PpidInvalid)?;
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut found = None;
    let current_pid = unsafe { GetCurrentProcessId() };

    let mut ok = unsafe { Process32FirstW(snapshot, &mut entry) }.is_ok();
    while ok {
        if entry.th32ProcessID == current_pid {
            found = Some(entry.th32ParentProcessID);
            break;
        }
        ok = unsafe { Process32NextW(snapshot, &mut entry) }.is_ok();
    }
    let _ = unsafe { CloseHandle(snapshot) };

    found.ok_or(ParentCheckError::PpidInvalid)
}

fn query_process_path(pid: u32) -> Result<PathBuf, ParentCheckError> {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, BOOL(0), pid) }
        .map_err(|_| ParentCheckError::PpidInvalid)?;

    let mut buffer = vec![0u16; 32768];
    let mut size = buffer.len() as u32;
    let result = unsafe {
        QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buffer.as_mut_ptr()),
            &mut size,
        )
    };
    let _ = unsafe { CloseHandle(process) };
    result.map_err(|_| ParentCheckError::DirMismatch)?;

    let path = String::from_utf16_lossy(&buffer[..size as usize]);
    Ok(PathBuf::from(path))
}

fn canonical_dir(path: &Path) -> Result<PathBuf, ParentCheckError> {
    let canonical = std::fs::canonicalize(path).map_err(|_| ParentCheckError::DirMismatch)?;
    let parent = canonical
        .parent()
        .ok_or(ParentCheckError::DirMismatch)?;
    let normalized = parent
        .to_string_lossy()
        .to_lowercase()
        .trim_end_matches('\\')
        .to_string();
    Ok(PathBuf::from(normalized))
}

fn process_session(pid: u32) -> Result<u32, ParentCheckError> {
    let mut session = 0u32;
    unsafe { ProcessIdToSessionId(pid, &mut session) }
        .map_err(|_| ParentCheckError::SessionMismatch)?;
    Ok(session)
}

fn process_creation_time(pid: u32) -> Result<u64, ParentCheckError> {
    let (process, owned) = if pid == unsafe { GetCurrentProcessId() } {
        (unsafe { GetCurrentProcess() }, false)
    } else {
        (
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, BOOL(0), pid) }
                .map_err(|_| ParentCheckError::TimeAnomaly)?,
            true,
        )
    };

    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    let result = unsafe { GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user) };
    if owned {
        let _ = unsafe { CloseHandle(process) };
    }
    result.map_err(|_| ParentCheckError::TimeAnomaly)?;

    Ok(((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64)
}

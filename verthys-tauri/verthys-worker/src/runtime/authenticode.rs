/*
 * runtime/authenticode.rs — Authenticode 验签与签名者指纹
 *
 * 职责边界：
 *   - release 构建校验 worker 自身签名与编译期发布者 pin；
 *   - 父进程校验复用同一签名者指纹提取逻辑。
 *
 * 安全约束：
 *   - 证书链验证使用 WTD_REVOKE_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL，
 *     不依赖网络吊销查询；
 *   - 签名者指纹 = 签名证书 DER 的 SHA-256，与核心 caller_auth 口径一致；
 *   - pin 比较使用常量时间比较；
 *   - debug 构建跳过自身验签，允许开发运行时未签名。
 */

use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use sha2::{Digest, Sha256};
#[cfg(not(debug_assertions))]
use subtle::ConstantTimeEq;
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{BOOL, HANDLE, HWND};
use windows::Win32::Security::Cryptography::CERT_CONTEXT;
use windows::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTD_UICONTEXT_EXECUTE,
};

include!(concat!(env!("OUT_DIR"), "/publisher_pin.rs"));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(debug_assertions, allow(dead_code))]
pub(crate) enum AuthenticodeError {
    TrustFailed,
    ProviderUnavailable,
    SignerUnavailable,
    CertificateUnavailable,
    PinMissing,
    SignerMismatch,
    Io,
}

impl AuthenticodeError {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::TrustFailed => "TRUST_FAILED",
            Self::ProviderUnavailable => "PROVIDER_UNAVAILABLE",
            Self::SignerUnavailable => "SIGNER_UNAVAILABLE",
            Self::CertificateUnavailable => "CERTIFICATE_UNAVAILABLE",
            Self::PinMissing => "PIN_MISSING",
            Self::SignerMismatch => "SIGNER_MISMATCH",
            Self::Io => "IO",
        }
    }
}

/// 对 PE 执行 WinVerifyTrust 并提取签名者证书 DER 的 SHA-256。
///
/// 任何链验证失败、签名者缺失或证书编码缺失都返回错误；调用方不得
/// 以“未签名”继续执行高风险路径。
#[cfg_attr(debug_assertions, allow(dead_code))]
pub(crate) fn verify_signer_hash(path: &Path) -> Result<[u8; 32], AuthenticodeError> {
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        hFile: HANDLE(ptr::null_mut()),
        pgKnownSubject: ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: ptr::null_mut(),
        pSIPClientData: ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: HANDLE(ptr::null_mut()),
        pwszURLReference: PWSTR(ptr::null_mut()),
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        dwUIContext: WTD_UICONTEXT_EXECUTE,
        pSignatureSettings: ptr::null_mut(),
    };

    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let verify_rc = unsafe {
        WinVerifyTrust(
            HWND(ptr::null_mut()),
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut core::ffi::c_void,
        )
    };

    let result = if verify_rc != 0 {
        Err(AuthenticodeError::TrustFailed)
    } else {
        extract_signer_hash(&data)
    };

    // 无论成功失败都关闭 WinTrust 状态，避免证书链状态驻留。
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(
            HWND(ptr::null_mut()),
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut core::ffi::c_void,
        );
    }

    result
}

#[cfg_attr(debug_assertions, allow(dead_code))]
fn extract_signer_hash(data: &WINTRUST_DATA) -> Result<[u8; 32], AuthenticodeError> {
    let provider = unsafe { WTHelperProvDataFromStateData(data.hWVTStateData) };
    if provider.is_null() {
        return Err(AuthenticodeError::ProviderUnavailable);
    }

    let signer = unsafe { WTHelperGetProvSignerFromChain(provider, 0, BOOL(0), 0) };
    if signer.is_null() {
        return Err(AuthenticodeError::SignerUnavailable);
    }

    let certificate = unsafe { WTHelperGetProvCertFromChain(signer, 0) };
    if certificate.is_null() {
        return Err(AuthenticodeError::CertificateUnavailable);
    }

    let cert_context: *const CERT_CONTEXT = unsafe { (*certificate).pCert };
    if cert_context.is_null() {
        return Err(AuthenticodeError::CertificateUnavailable);
    }

    let encoded = unsafe {
        std::slice::from_raw_parts(
            (*cert_context).pbCertEncoded,
            (*cert_context).cbCertEncoded as usize,
        )
    };
    if encoded.is_empty() {
        return Err(AuthenticodeError::CertificateUnavailable);
    }

    let digest = Sha256::digest(encoded);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// release 构建：校验自身签名者等于编译期 pin。
#[cfg(not(debug_assertions))]
pub(crate) fn verify_self_signature() -> Result<(), AuthenticodeError> {
    if !HAS_PUBLISHER_PIN {
        return Err(AuthenticodeError::PinMissing);
    }
    let self_path = std::env::current_exe().map_err(|_| AuthenticodeError::Io)?;
    let signer = verify_signer_hash(&self_path)?;
    if signer.ct_eq(&PUBLISHER_SHA256).unwrap_u8() != 1 {
        return Err(AuthenticodeError::SignerMismatch);
    }
    Ok(())
}

/// debug 构建：允许未签名开发运行时；父进程校验同样跳过签名项。
#[cfg(debug_assertions)]
pub(crate) fn verify_self_signature() -> Result<(), AuthenticodeError> {
    Ok(())
}

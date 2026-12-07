/*
 * security/audit_sign.rs — unlock/export 服务请求日志会签
 *
 * 职责边界：把敏感操作结果提交给安全服务请求日志。request_id 由本模块
 * 生成并返回，供本地审计链写入同一标识；服务日志只证明 host 提交过请求
 * 并收到响应，不证明动作真实发生。
 *
 * 跨链关联约定：
 *   - request_id：16 字节 CSPRNG，本地链存 32 位小写 hex，服务日志存同值；
 *   - session_id：协议固定 16 字节，取会话标识 UTF-8 的 SHA-256 前 16 字节；
 *   - object_hash：SHA-256(资源字符串)，不提交路径明文。
 */

use crate::infrastructure::security_service_client::{audit_append, AuditAppend, AuditKind};
use crate::util::audit_log::{new_request_id, request_id_hex};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

const AUDIT_RESULT_FAILURE: u16 = 0;
const AUDIT_RESULT_SUCCESS: u16 = 1;
const SESSION_BYTES: usize = 16;
const OBJECT_HASH_BYTES: usize = 32;

/// 会签票据：配额扣减与服务会签共用同一 request_id，形成跨链关联。
pub(crate) struct AuditTicket {
    request_id: [u8; 16],
}

impl AuditTicket {
    pub(crate) fn new() -> Result<Self, String> {
        Ok(Self {
            request_id: new_request_id()?,
        })
    }

    pub(crate) fn request_id(&self) -> &[u8; 16] {
        &self.request_id
    }

    pub(crate) fn request_id_hex(&self) -> String {
        request_id_hex(&self.request_id)
    }
}

/// 使用既有票据提交 unlock 会签，复用配额请求的 request_id。
pub(crate) fn append_unlock_with(
    ticket: &AuditTicket,
    verthys_path: &str,
    session_id: &str,
) -> Result<String, String> {
    append(
        ticket,
        AuditKind::Unlock,
        verthys_path,
        0,
        session_id,
        true,
    )
}

/// 使用既有票据提交 unlock 失败会签：worker 通信或响应解析失败时，
/// 请求已提交但结果未确认，按失败记录而不是静默丢弃。
pub(crate) fn append_unlock_failure_with(
    ticket: &AuditTicket,
    verthys_path: &str,
    session_id: &str,
) -> Result<String, String> {
    append(
        ticket,
        AuditKind::Unlock,
        verthys_path,
        0,
        session_id,
        false,
    )
}

/// 使用既有票据提交 export 会签，复用配额请求的 request_id。
pub(crate) fn append_export_with(
    ticket: &AuditTicket,
    resource: &str,
    object_count: u32,
    session_id: &str,
    success: bool,
) -> Result<String, String> {
    append(
        ticket,
        AuditKind::Export,
        resource,
        object_count,
        session_id,
        success,
    )
}

fn append(
    ticket: &AuditTicket,
    kind: AuditKind,
    resource: &str,
    object_count: u32,
    session_id: &str,
    success: bool,
) -> Result<String, String> {
    if session_id.is_empty() {
        return Err("会签会话标识为空".to_string());
    }
    let object_hash = object_hash(resource);
    let session = session_bytes(session_id);
    audit_append(&AuditAppend {
        kind,
        result: if success {
            AUDIT_RESULT_SUCCESS
        } else {
            AUDIT_RESULT_FAILURE
        },
        request_id: ticket.request_id(),
        object_hash: &object_hash,
        object_count,
        session_id: &session,
        timestamp: unix_seconds()?,
    })?;
    Ok(ticket.request_id_hex())
}

/// 会话标识的 16 字节表示：SHA-256 前 16 字节，与本地链 session_id 字符串
/// 构成可复算的关联。
pub(crate) fn session_bytes(session_id: &str) -> [u8; SESSION_BYTES] {
    let digest = Sha256::digest(session_id.as_bytes());
    let mut out = [0u8; SESSION_BYTES];
    out.copy_from_slice(&digest[..SESSION_BYTES]);
    out
}

/// 资源标识的 32 字节哈希：完整 SHA-256，不接受明文路径。
pub(crate) fn object_hash(resource: &str) -> [u8; OBJECT_HASH_BYTES] {
    let digest = Sha256::digest(resource.as_bytes());
    let mut out = [0u8; OBJECT_HASH_BYTES];
    out.copy_from_slice(&digest);
    out
}

fn unix_seconds() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| "系统时间早于 UNIX 纪元".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{:02x}", byte)).collect()
    }

    /// SHA-256 已知向量：证明使用标准 SHA-256 且按约定截断。
    #[test]
    fn session_bytes_is_sha256_prefix() {
        assert_eq!(
            hex(&session_bytes("abc")),
            "ba7816bf8f01cfea414140de5dae2223"
        );
    }

    #[test]
    fn object_hash_is_full_sha256() {
        assert_eq!(
            hex(&object_hash("abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn different_resources_produce_different_hashes() {
        assert_ne!(object_hash("a"), object_hash("b"));
        assert_ne!(session_bytes("session-a"), session_bytes("session-b"));
    }

    #[test]
    fn empty_session_is_rejected_before_service_call() {
        let ticket = AuditTicket::new().expect("票据生成");
        let error =
            append_export_with(&ticket, "resource", 1, "", true).expect_err("空会话必须拒绝");
        assert!(error.contains("会话标识"));
    }
}

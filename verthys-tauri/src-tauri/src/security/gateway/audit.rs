/*
 * gateway/audit.rs — 网关审计写入
 *
 * 与业务审计共用本地 HMAC 链；只记录命令名、路径哈希、grant 前缀与
 * 结果码，不记录路径明文、口令或流内容。敏感操作采用 fail-closed：
 * 放行审计写入失败时由 guard 拒绝执行（K-10）；拒绝路径与配额事件的
 * 审计是补充记录，写入失败不改变已经确定的拒绝结果。
 */
use std::path::Path;

use tauri::AppHandle;

use crate::infrastructure::audit::{get_audit_hmac_key, get_audit_log_path};
use crate::util::audit_log::{append_audit, AuditEvent, AuditEventType, AuditResult};

use super::authorize::GatewayError;

/// 写入一条网关审计。返回 Err 表示审计链不可用。
pub(crate) fn write_gateway_audit(
    app: &AppHandle,
    event_type: AuditEventType,
    command: &str,
    resource: Option<&str>,
    result: AuditResult,
    detail: Option<String>,
) -> Result<(), String> {
    let log_path = get_audit_log_path(app).ok_or_else(|| "审计日志路径不可用".to_string())?;
    let hmac_key = get_audit_hmac_key().ok_or_else(|| "审计 HMAC 密钥不可用".to_string())?;
    write_gateway_audit_at(
        &log_path,
        &hmac_key,
        event_type,
        command,
        resource,
        result,
        detail,
    )
}

/// 与 `write_gateway_audit` 相同的记录内容，路径与密钥显式传入；
/// 用于在不构造 AppHandle 的情况下验证写入失败分支。
fn write_gateway_audit_at(
    log_path: &Path,
    hmac_key: &[u8],
    event_type: AuditEventType,
    command: &str,
    resource: Option<&str>,
    result: AuditResult,
    detail: Option<String>,
) -> Result<(), String> {
    let session_id = format!("pid-{}", std::process::id());
    let mut event = AuditEvent::new(event_type, &session_id, "gateway", result);
    if let Some(resource) = resource {
        event = event.with_resource(resource);
    }
    event = event.with_detail(detail.unwrap_or_else(|| command.to_string()));
    append_audit(log_path, hmac_key, event)
}

/// 敏感命令放行审计的失败姿态：写入失败必须拒绝执行（K-10）。
pub(crate) fn enforce_allowed_audit(
    write: impl FnOnce() -> Result<(), String>,
) -> Result<(), GatewayError> {
    match write() {
        Ok(()) => Ok(()),
        Err(error) => {
            log::error!("[gateway] 放行审计写入失败，按 fail-closed 拒绝执行: {error}");
            Err(GatewayError::Denied)
        }
    }
}

/// 拒绝路径的审计：写入失败不改变拒绝结果（仍拒绝）。
pub(crate) fn audit_denied(
    app: &AppHandle,
    command: &str,
    resource: Option<&str>,
    code: &str,
    detail: Option<String>,
) {
    let payload = match detail {
        Some(detail) => format!("{command}: {code}: {detail}"),
        None => format!("{command}: {code}"),
    };
    if let Err(error) = write_gateway_audit(
        app,
        AuditEventType::GatewayCommand,
        command,
        resource,
        AuditResult::Denied,
        Some(payload),
    ) {
        log::warn!("[gateway] 拒绝审计写入失败（拒绝仍然生效）: {error}");
    }
}

/// 配额事件审计：写入失败不改变拒绝结果。
pub(crate) fn audit_quota(app: &AppHandle, command: &str, resource: Option<&str>, detail: String) {
    if let Err(error) = write_gateway_audit(
        app,
        AuditEventType::GatewayQuota,
        command,
        resource,
        AuditResult::Denied,
        Some(detail),
    ) {
        log::warn!("[gateway] 配额审计写入失败: {error}");
    }
}

/// 凭证签发/消费审计：best-effort，失败只告警。
pub(crate) fn audit_grant(
    app: &AppHandle,
    command: &str,
    resource: Option<&str>,
    detail: String,
) {
    if let Err(error) = write_gateway_audit(
        app,
        AuditEventType::GatewayGrant,
        command,
        resource,
        AuditResult::Success,
        Some(detail),
    ) {
        log::warn!("[gateway] 凭证审计写入失败: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// K-10：放行审计写入失败必须映射为拒绝执行。
    #[test]
    fn allowed_audit_failure_denies_command() {
        assert_eq!(
            enforce_allowed_audit(|| Err("审计链不可用".to_string())),
            Err(GatewayError::Denied)
        );
        assert_eq!(enforce_allowed_audit(|| Ok(())), Ok(()));
    }

    /// 审计目标不可写时错误必须向上返回，不能被吞掉。
    #[test]
    fn audit_write_to_unwritable_target_fails() {
        let dir = std::env::temp_dir();
        let error = write_gateway_audit_at(
            &dir,
            &[7u8; 32],
            AuditEventType::GatewayCommand,
            "verthys_export",
            None,
            AuditResult::Success,
            None,
        )
        .expect_err("目录路径必须写入失败");
        assert!(!error.is_empty());
    }
}

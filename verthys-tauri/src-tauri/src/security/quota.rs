/*
 * security/quota.rs — 敏感操作前的服务持久配额
 *
 * export_starts 与 unlock_failures 由安全服务跨重启计数。所有调用点必须
 * 在动作开始前申请；配额耗尽返回 E_GATEWAY_QUOTA 语义，服务不可用或应答
 * 异常一律失败关闭。request_id 由会签票据提供，配额与服务会签共用同一值。
 */

use crate::infrastructure::security_service_client::{
    quota_take, QuotaKind, QuotaOutcome, QuotaTake,
};
use crate::security::audit_sign::AuditTicket;
use std::time::{SystemTime, UNIX_EPOCH};

/// 配额拒绝原因。`Exhausted` 携带服务给出的等待秒数；`Unavailable`
/// 表示服务未安装、不可达或应答校验失败。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum QuotaDenied {
    Exhausted { retry_after_sec: u32 },
    Unavailable(String),
}

impl QuotaDenied {
    /// 面向调用方的固定文案；内部错误细节只进日志，不进入响应。
    pub(crate) fn message(&self) -> String {
        match self {
            QuotaDenied::Exhausted { retry_after_sec } => format!(
                "E_GATEWAY_QUOTA: 操作次数已达上限，请在 {} 秒后重试",
                retry_after_sec
            ),
            QuotaDenied::Unavailable(_) => "安全服务不可用，操作已拒绝".to_string(),
        }
    }

    /// 本地链详情：只写配额结论与等待秒数，不写服务内部错误。
    pub(crate) fn audit_detail(&self) -> String {
        match self {
            QuotaDenied::Exhausted { retry_after_sec } => format!(
                "服务持久配额超限；retry_after_sec={}",
                retry_after_sec
            ),
            QuotaDenied::Unavailable(_) => "服务持久配额不可用；失败关闭".to_string(),
        }
    }
}

/// 申请配额。amount=0 只做只读预检，不消耗窗口额度。
pub(crate) fn take(
    ticket: &AuditTicket,
    kind: QuotaKind,
    amount: u32,
) -> Result<u32, QuotaDenied> {
    let timestamp = unix_seconds().map_err(QuotaDenied::Unavailable)?;
    match quota_take(&QuotaTake {
        kind,
        amount,
        request_id: ticket.request_id(),
        timestamp,
    }) {
        Ok(QuotaOutcome::Allowed { remaining }) => Ok(remaining),
        Ok(QuotaOutcome::Exhausted { retry_after_sec }) => {
            Err(QuotaDenied::Exhausted { retry_after_sec })
        }
        Err(error) => Err(QuotaDenied::Unavailable(error)),
    }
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

    #[test]
    fn exhausted_message_carries_retry_and_gateway_code() {
        let message = QuotaDenied::Exhausted {
            retry_after_sec: 42,
        }
        .message();
        assert!(message.starts_with("E_GATEWAY_QUOTA"));
        assert!(message.contains("42"));
    }

    #[test]
    fn unavailable_message_hides_internal_detail() {
        let message = QuotaDenied::Unavailable("pipe=\\\\.\\pipe\\x".to_string()).message();
        assert_eq!(message, "安全服务不可用，操作已拒绝");
    }
}

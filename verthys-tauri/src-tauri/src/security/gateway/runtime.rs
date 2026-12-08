/*
 * gateway/runtime.rs — 网关运行时状态
 *
 * 职责边界：
 *   - 持有 host 内存中的 grant、配额、会话代际与受限模式标志
 *   - 提供原生确认入口；测试可注入固定结果，不弹真实对话框
 *   - 不依赖业务 handler；命令层通过 guard 模块访问
 *
 * 会话代际：
 *   - 每次成功解锁/锁定递增，path/stream 凭证与旧代际一起失效
 *   - dialog 凭证不绑定会话（签发于锁定态，用于进入解锁态）
 */
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;

use super::grant::{GrantStore, SystemClock};
use super::quota::QuotaTracker;

/// 原生确认抽象。
///
/// 生产实现调用 Win32 模态对话框；单元测试注入固定结果，
/// 避免测试进程弹出窗口或依赖桌面会话。
pub trait Confirmer: Send + Sync {
    /// 返回 true 表示用户明确选择继续。
    fn confirm(&self, command: &str, message: &str) -> bool;
}

/// 生产确认实现：Win32 TaskDialogIndirect（失败回退 MessageBoxW）。
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemConfirmer;

impl Confirmer for SystemConfirmer {
    fn confirm(&self, command: &str, message: &str) -> bool {
        super::confirm::native_confirm(command, message)
    }
}

/// host 网关状态。
pub struct GatewayState {
    grants: GrantStore<SystemClock>,
    quota: QuotaTracker<SystemClock>,
    /// 会话代际（解锁会话与 path/stream 凭证的绑定键）
    session_id: AtomicU64,
    /// 0 = Full，1 = Restricted
    hardening: AtomicU8,
    /// 受限模式触发码（诊断用，不含策略细节）
    hardening_code: AtomicU32,
    confirmer: Arc<dyn Confirmer>,
}

/// 宿主 E2E 专用确认器：仅 debug + e2e_rotate/e2e_photo 构建且显式设置
/// 对应环境变量时启用，让非交互测试可跳过原生确认；release 构建不编入
/// 该分支，原生确认本身由网关桌面 E2E 覆盖。
#[cfg(all(
    any(feature = "e2e_rotate", feature = "e2e_photo"),
    debug_assertions
))]
#[derive(Debug, Default, Clone, Copy)]
struct E2eTestConfirmer;

#[cfg(all(
    any(feature = "e2e_rotate", feature = "e2e_photo"),
    debug_assertions
))]
impl Confirmer for E2eTestConfirmer {
    fn confirm(&self, _command: &str, _message: &str) -> bool {
        true
    }
}

impl GatewayState {
    pub fn new() -> Self {
        #[cfg(all(feature = "e2e_rotate", debug_assertions))]
        {
            if std::env::var_os("VERTHYS_E2E_ROTATE").is_some() {
                log::info!("[gateway] e2e_rotate: 使用测试确认器");
                return Self::with_confirmer(Arc::new(E2eTestConfirmer));
            }
        }
        #[cfg(all(feature = "e2e_photo", debug_assertions))]
        {
            if std::env::var_os("VERTHYS_E2E_PHOTO").is_some() {
                log::info!("[gateway] e2e_photo: 使用测试确认器");
                return Self::with_confirmer(Arc::new(E2eTestConfirmer));
            }
        }
        Self::with_confirmer(Arc::new(SystemConfirmer))
    }
    pub fn with_confirmer(confirmer: Arc<dyn Confirmer>) -> Self {
        Self {
            grants: GrantStore::new(SystemClock),
            quota: QuotaTracker::new(),
            session_id: AtomicU64::new(1),
            hardening: AtomicU8::new(0),
            hardening_code: AtomicU32::new(0),
            confirmer,
        }
    }

    pub fn grants(&self) -> &GrantStore<SystemClock> {
        &self.grants
    }

    pub fn quota(&self) -> &QuotaTracker<SystemClock> {
        &self.quota
    }

    pub fn session_id(&self) -> u64 {
        self.session_id.load(Ordering::SeqCst)
    }

    /// 新会话建立：递增代际并清空 path/stream 凭证与会话配额。
    pub fn begin_session(&self) -> u64 {
        let next = self.session_id.fetch_add(1, Ordering::SeqCst) + 1;
        self.grants.clear_path_and_stream();
        self.quota.reset_all_sessions();
        next
    }

    /// 会话销毁：递增代际并清空 path/stream 凭证与会话配额。
    pub fn end_session(&self) -> u64 {
        self.begin_session()
    }

    pub fn confirmer(&self) -> Arc<dyn Confirmer> {
        Arc::clone(&self.confirmer)
    }

    pub fn set_restricted(&self, code: u32) {
        self.hardening_code.store(code, Ordering::SeqCst);
        self.hardening.store(1, Ordering::SeqCst);
    }

    pub fn is_restricted(&self) -> bool {
        self.hardening.load(Ordering::SeqCst) == 1
    }

    pub fn restricted_code(&self) -> u32 {
        self.hardening_code.load(Ordering::SeqCst)
    }
}

impl Default for GatewayState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::time::Duration;

    use crate::security::gateway::grant::{DialogOperation, PathOps, StreamDirection};

    struct Fixed(bool);

    impl Confirmer for Fixed {
        fn confirm(&self, _command: &str, _message: &str) -> bool {
            self.0
        }
    }

    fn state(allow: bool) -> GatewayState {
        GatewayState::with_confirmer(Arc::new(Fixed(allow)))
    }

    #[test]
    fn session_change_invalidates_path_and_stream_grants() {
        let gateway = state(true);
        let path = Path::new("C:\\Users\\a\\f.bin");
        gateway
            .grants()
            .issue_path(path, PathOps::READ, gateway.session_id(), Duration::from_secs(60), false)
            .unwrap();
        gateway
            .grants()
            .issue_stream(path, gateway.session_id(), 7, StreamDirection::Read, Duration::from_secs(60))
            .unwrap();
        assert!(gateway
            .grants()
            .authorize_path_by_path(path, crate::security::gateway::grant::PathOperation::Read, gateway.session_id())
            .is_ok());

        gateway.end_session();
        assert_eq!(
            gateway.grants().authorize_path_by_path(
                path,
                crate::security::gateway::grant::PathOperation::Read,
                gateway.session_id()
            ),
            Err(crate::security::gateway::grant::GrantError::NotFound)
        );
        assert_eq!(
            gateway
                .grants()
                .authorize_stream_key(gateway.session_id(), 7, StreamDirection::Read, None),
            Err(crate::security::gateway::grant::GrantError::NotFound)
        );
    }

    #[test]
    fn dialog_grants_survive_session_change() {
        let gateway = state(true);
        let path = Path::new("C:\\vault\\a.verthys");
        let id = gateway
            .grants()
            .issue_dialog(path, DialogOperation::Unlock, Duration::from_secs(30))
            .unwrap();
        gateway.begin_session();
        gateway
            .grants()
            .consume_dialog(id, path, DialogOperation::Unlock)
            .unwrap();
    }

    #[test]
    fn restricted_flag_is_one_way() {
        let gateway = state(true);
        assert!(!gateway.is_restricted());
        gateway.set_restricted(7);
        assert!(gateway.is_restricted());
        assert_eq!(gateway.restricted_code(), 7);
    }

    #[test]
    fn restricted_state_blocks_unlock_and_export() {
        use crate::security::gateway::args::CommandArgs;
        use crate::security::gateway::authorize::{authorize, AuthContext, GatewayError, SessionState};
        use crate::security::gateway::policy::PolicyTable;

        let gateway = state(true);
        gateway.set_restricted(9);
        let ctx = AuthContext {
            session: SessionState::Unlocked,
            restricted: gateway.is_restricted(),
            release_build: true,
            grants: Default::default(),
            confirm_ok: true,
        };
        let vault = CommandArgs {
            path: Some("C:\\vault\\main.verthys"),
            stream_id: None,
        };
        assert_eq!(
            authorize(PolicyTable::global(), "verthys_unlock", &vault, &ctx),
            Err(GatewayError::Restricted)
        );
        assert_eq!(
            authorize(PolicyTable::global(), "verthys_export", &CommandArgs::default(), &ctx),
            Err(GatewayError::Restricted)
        );
    }
}

/*
 * gateway/authorize.rs — 命令授权决策
 *
 * 纯函数入口：策略查找 → 分类/状态前置 → grant 凭证 → 原生确认 → 参数 schema。
 * 默认拒绝：未登记、内部命令、发布态开发命令、受限模式敏感命令一律拒绝。
 *
 * P2a 只交付决策原语；会话状态、HardeningState、grant 签发与原生确认由
 * P2b 接入后传入本模块。confirm_when 的条件判定也在 P2b 完成。
 */
use super::args::{self, ArgError, CommandArgs};
use super::policy::{CommandClass, CommandPolicy, GrantKind, PolicyTable};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Locked,
    Unlocked,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GrantEvidence {
    pub dialog: bool,
    pub path: bool,
    pub stream: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthContext {
    pub session: SessionState,
    pub restricted: bool,
    pub release_build: bool,
    pub grants: GrantEvidence,
    pub confirm_ok: bool,
}

impl Default for AuthContext {
    fn default() -> Self {
        Self {
            session: SessionState::Locked,
            restricted: false,
            release_build: true,
            grants: GrantEvidence::default(),
            confirm_ok: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayError {
    Unregistered,
    Denied,
    Arg,
    Grant,
    Confirm,
    Quota,
    State,
    Restricted,
}

impl GatewayError {
    pub fn code(self) -> &'static str {
        match self {
            Self::Unregistered => "E_GATEWAY_UNREGISTERED",
            Self::Denied => "E_GATEWAY_DENIED",
            Self::Arg => "E_GATEWAY_ARG",
            Self::Grant => "E_GATEWAY_GRANT",
            Self::Confirm => "E_GATEWAY_CONFIRM",
            Self::Quota => "E_GATEWAY_QUOTA",
            Self::State => "E_GATEWAY_STATE",
            Self::Restricted => "E_GATEWAY_RESTRICTED",
        }
    }
}

impl std::fmt::Display for GatewayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::Unregistered => "命令未登记策略",
            Self::Denied => "命令被网关拒绝",
            Self::Arg => "参数不符合策略要求",
            Self::Grant => "授权凭证缺失、过期或不匹配",
            Self::Confirm => "原生确认被取消",
            Self::Quota => "配额超限",
            Self::State => "当前会话状态不允许该命令",
            Self::Restricted => "宿主处于受限模式",
        };
        write!(f, "{}: {}", self.code(), message)
    }
}

impl std::error::Error for GatewayError {}

impl From<GatewayError> for String {
    fn from(error: GatewayError) -> Self {
        error.to_string()
    }
}

fn grant_satisfied(policy: &CommandPolicy, grants: &GrantEvidence) -> bool {
    match policy.grant {
        GrantKind::None => true,
        GrantKind::Dialog => grants.dialog,
        GrantKind::Path => grants.path,
        GrantKind::Stream => grants.stream,
    }
}

fn requires_unlocked(policy: &CommandPolicy) -> bool {
    if policy.allowed_when_locked {
        return false;
    }
    match policy.class {
        CommandClass::Read | CommandClass::Write | CommandClass::File => true,
        // unlock/create 是显式未解锁场景：凭 dialog grant 完成锁定态到解锁态的迁移。
        CommandClass::Sensitive => policy.grant != GrantKind::Dialog,
        CommandClass::Meta | CommandClass::Update | CommandClass::Internal | CommandClass::Dev => {
            false
        }
    }
}

pub fn authorize<'a>(
    table: &'a PolicyTable,
    command: &str,
    args: &CommandArgs<'_>,
    ctx: &AuthContext,
) -> Result<&'a CommandPolicy, GatewayError> {
    let policy = table.get(command).ok_or(GatewayError::Unregistered)?;

    if policy.class == CommandClass::Internal {
        return Err(GatewayError::Denied);
    }
    if policy.class == CommandClass::Dev && ctx.release_build {
        return Err(GatewayError::Denied);
    }
    if ctx.restricted &&
        matches!(
            policy.class,
            CommandClass::Read
                | CommandClass::Write
                | CommandClass::File
                | CommandClass::Sensitive
                | CommandClass::Update
        )
    {
        return Err(GatewayError::Restricted);
    }
    if requires_unlocked(policy) && ctx.session != SessionState::Unlocked {
        return Err(GatewayError::State);
    }
    if !grant_satisfied(policy, &ctx.grants) {
        return Err(GatewayError::Grant);
    }
    if policy.confirm && !ctx.confirm_ok {
        return Err(GatewayError::Confirm);
    }
    args::validate(policy, args).map_err(|error| match error {
        ArgError::MissingPath | ArgError::InvalidPath | ArgError::MissingStreamId => {
            GatewayError::Arg
        }
    })?;
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::gateway::policy::PolicyTable;

    fn ctx() -> AuthContext {
        AuthContext {
            session: SessionState::Unlocked,
            restricted: false,
            release_build: true,
            grants: GrantEvidence::default(),
            confirm_ok: true,
        }
    }

    fn vault_path() -> CommandArgs<'static> {
        CommandArgs {
            path: Some("C:\\vault\\main.verthys"),
            stream_id: None,
        }
    }

    #[test]
    fn unregistered_command_is_denied_by_default() {
        let table = PolicyTable::global();
        assert_eq!(
            authorize(table, "not_registered", &CommandArgs::default(), &ctx()),
            Err(GatewayError::Unregistered)
        );
        assert_eq!(
            GatewayError::Unregistered.code(),
            "E_GATEWAY_UNREGISTERED"
        );
    }

    #[test]
    fn meta_commands_are_allowed_while_locked() {
        let table = PolicyTable::global();
        let mut locked = ctx();
        locked.session = SessionState::Locked;
        assert!(authorize(table, "log_fatal", &CommandArgs::default(), &locked).is_ok());
    }

    #[test]
    fn session_read_requires_unlocked() {
        let table = PolicyTable::global();
        let mut locked = ctx();
        locked.session = SessionState::Locked;
        assert_eq!(
            authorize(table, "verthys_get_record", &CommandArgs::default(), &locked),
            Err(GatewayError::State)
        );
    }

    #[test]
    fn unlock_requires_dialog_grant_but_is_allowed_while_locked() {
        let table = PolicyTable::global();
        let mut locked = ctx();
        locked.session = SessionState::Locked;
        assert_eq!(
            authorize(table, "verthys_unlock", &vault_path(), &locked),
            Err(GatewayError::Grant)
        );
        locked.grants.dialog = true;
        assert!(authorize(table, "verthys_unlock", &vault_path(), &locked).is_ok());
    }

    #[test]
    fn confirm_required_for_sensitive_command() {
        let table = PolicyTable::global();
        let mut unlocked = ctx();
        unlocked.confirm_ok = false;
        assert_eq!(
            authorize(
                table,
                "security_usb_purge",
                &CommandArgs::default(),
                &unlocked
            ),
            Err(GatewayError::Confirm)
        );
    }

    #[test]
    fn export_no_longer_requires_confirm() {
        let table = PolicyTable::global();
        let mut unlocked = ctx();
        unlocked.confirm_ok = false;
        assert!(authorize(table, "verthys_export", &CommandArgs::default(), &unlocked).is_ok());
    }

    #[test]
    fn path_grant_is_required_for_file_commands() {
        let table = PolicyTable::global();
        let mut unlocked = ctx();
        unlocked.session = SessionState::Unlocked;
        assert_eq!(
            authorize(table, "read_file_bytes", &vault_path(), &unlocked),
            Err(GatewayError::Grant)
        );
        unlocked.grants.path = true;
        assert!(authorize(table, "read_file_bytes", &vault_path(), &unlocked).is_ok());
    }

    #[test]
    fn invalid_path_arguments_are_rejected() {
        let table = PolicyTable::global();
        let mut unlocked = ctx();
        unlocked.grants.dialog = true;
        let args = CommandArgs {
            path: Some("relative\\vault.verthys"),
            stream_id: None,
        };
        assert_eq!(
            authorize(table, "verthys_unlock", &args, &unlocked),
            Err(GatewayError::Arg)
        );
    }

    #[test]
    fn recovery_command_may_run_while_locked() {
        let table = PolicyTable::global();
        let mut locked = ctx();
        locked.session = SessionState::Locked;
        assert!(authorize(
            table,
            "verthys_wal_recover",
            &CommandArgs::default(),
            &locked
        )
        .is_ok());
    }

    #[test]
    fn restricted_mode_blocks_sensitive_file_and_update() {
        let table = PolicyTable::global();
        let mut restricted = ctx();
        restricted.restricted = true;
        restricted.grants.dialog = true;
        assert_eq!(
            authorize(table, "verthys_unlock", &vault_path(), &restricted),
            Err(GatewayError::Restricted)
        );
        assert_eq!(
            authorize(table, "read_file_bytes", &vault_path(), &restricted),
            Err(GatewayError::Restricted)
        );
        assert_eq!(
            authorize(
                table,
                "verthys_add_record",
                &CommandArgs::default(),
                &restricted
            ),
            Err(GatewayError::Restricted)
        );
        assert_eq!(
            authorize(table, "verthys_import", &CommandArgs::default(), &restricted),
            Err(GatewayError::Restricted)
        );
        assert_eq!(
            authorize(table, "verthys_export", &CommandArgs::default(), &restricted),
            Err(GatewayError::Restricted)
        );
    }

    #[test]
    fn release_build_rejects_dev_commands() {
        let table = PolicyTable::global();
        let mut release = ctx();
        release.release_build = true;
        assert_eq!(
            authorize(table, "devfixture_status", &CommandArgs::default(), &release),
            Err(GatewayError::Denied)
        );
        release.release_build = false;
        assert!(authorize(table, "devfixture_status", &CommandArgs::default(), &release).is_ok());
    }
}

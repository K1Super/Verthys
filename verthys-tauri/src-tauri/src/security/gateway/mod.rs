/*
 * gateway/mod.rs — 命令网关
 *
 * P2b 交付：运行时 guard、dialog/path/stream 凭证签发、原生确认、
 * 配额扣减与网关审计；命令层在入口调用 guard，未登记命令默认拒绝。
 */
pub mod args;
pub mod audit;
pub mod authorize;
pub mod confirm;
pub mod grant;
pub mod guard;
pub mod path;
pub mod policy;
pub mod quota;
pub mod runtime;

pub use args::{ArgError, CommandArgs};
pub use authorize::{authorize, AuthContext, GatewayError, GrantEvidence, SessionState};
pub use grant::{
    stream_key, Clock, DialogOperation, GrantError, GrantId, GrantStore, PathHash, PathOperation,
    PathOps, StreamDirection, SystemClock,
};
pub use guard::{
    charge_records, charge_unlock_failure, ensure_unlock_failure_budget, guard, guard_dialog,
    guard_optional_path, guard_path,
    guard_path_sync, guard_skip_confirm, guard_stream, guard_stream_start, guard_sync,
    guard_sync_skip_confirm, issue_dialog_grant, issue_path_grant, issue_path_grants_batch,
    issue_stream_grant, on_lock, on_unlock_success, record_hardening_degraded,
    renew_dialog_grant, request_path, revoke_stream_grant, set_restricted, stream_grant_valid,
    GuardInput,
};
pub use path::{normalize_for_grant, PathError};
pub use policy::{
    ArgRequirement, ArgSpec, CommandClass, CommandPolicy, GrantKind, PolicyError, PolicyTable,
    QuotaKind, QuotaScope, QuotaSpec,
};
pub use quota::{QuotaError, QuotaTracker};
pub use runtime::{Confirmer, GatewayState, SystemConfirmer};

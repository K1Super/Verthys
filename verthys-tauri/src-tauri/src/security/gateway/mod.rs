/*
 * gateway/mod.rs — 命令网关
 *
 * P2a 交付：策略表、参数 schema、授权决策、grant 模型与配额计数。
 * 运行时接线（逐命令 authorize、grant 签发、原生确认）在 P2b 完成；
 * 在此之前这些原语只被单元测试引用，dead_code 豁免仅覆盖该窗口。
 */
#![allow(dead_code)]

pub mod args;
pub mod authorize;
pub mod grant;
pub mod path;
pub mod policy;
pub mod quota;

pub use args::{ArgError, CommandArgs};
pub use authorize::{authorize, AuthContext, GatewayError, GrantEvidence, SessionState};
pub use grant::{
    Clock, DialogOperation, GrantError, GrantId, GrantStore, PathHash, PathOperation, PathOps,
    StreamDirection, SystemClock,
};
pub use path::{normalize_for_grant, PathError};
pub use policy::{
    ArgRequirement, ArgSpec, CommandClass, CommandPolicy, GrantKind, PolicyError, PolicyTable,
    QuotaKind, QuotaScope, QuotaSpec,
};
pub use quota::{QuotaError, QuotaTracker};

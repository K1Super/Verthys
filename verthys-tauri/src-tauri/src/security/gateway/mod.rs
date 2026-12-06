/*
 * gateway/mod.rs — 命令网关授权原语
 *
 * 当前只提供策略表、分类台账、路径规范化与 grant 模型；命令包装、
 * capability 运行时校验与审计接入尚未接线。本模块当前不被业务调用，
 * dead_code 豁免只针对这段未接线状态。
 */
#![allow(dead_code)]

pub mod grant;
pub mod path;

pub use grant::{
    Clock, DialogOperation, GrantError, GrantId, GrantStore, PathHash, PathOperation, PathOps,
    StreamDirection, SystemClock,
};
pub use path::{normalize_for_grant, PathError};

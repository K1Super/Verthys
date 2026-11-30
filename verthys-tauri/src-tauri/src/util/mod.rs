/*
 * util/mod.rs — 工具层模块入口
 *
 * 分层架构（强制约束）：
 *   工具层是最底层，无日志权限，不引用上层模块。
 *   仅通过 pub 接口对外暴露纯函数与错误枚举。
 *
 * 禁止行为（CI 红线）：
 *   - use crate::controller::...
 *   - use crate::service::...
 *   - use crate::middleware::...  （例外：VerthysError 可被上层引用）
 *   - 任何 println! / eprintln! / log::* 调用
 *
 * 模块清单：
 *   - base64:    Base64 编解码（标准 base64 crate）
 *   - disk:      磁盘空间查询
 *   - error:     项目统一错误枚举 VerthysError / VerthysResult
 *   - path:      路径处理（输入硬校验 + canonicalize 全解析）
 *   - random:    随机字节生成（getrandom crate，系统 CSPRNG）
 *   - crypto:    密码学工具（PBKDF2/DPAPI/HMAC/ct_eq）
 *   - container_secret: 本机容器口令生成与 DPAPI 密封保管
 *   - audit_log: 审计日志（HMAC 链式防篡改）
 *   - sandbox:   路径沙箱（白名单基目录 + resolve_and_validate）
 *   - rate_limiter: 滑动窗口频率限制（共用实现，按用途分离实例）
 */
/// HMAC 链式防篡改审计日志
#[path = "security/audit_log.rs"]
pub mod audit_log;
#[path = "codec/base64.rs"]
pub mod base64;
/// 密码学工具（PBKDF2/DPAPI/HMAC/ct_eq）
#[path = "security/crypto.rs"]
pub mod crypto;
/// 本机容器口令生成与 DPAPI 密封保管
#[path = "fs/container_secret.rs"]
pub mod container_secret;
/// 跨层共享数据契约（记录条目、批量协议与响应结构）
#[path = "types/contracts.rs"]
pub mod contracts;
#[path = "fs/disk.rs"]
pub mod disk;
/// Windows 文件身份（导出暂存身份校验）
#[path = "fs/file_identity.rs"]
pub mod file_identity;
#[path = "types/error.rs"]
pub mod error;
/// 日志敏感负载脱敏（白名单字段保留，其余值只留类型与规模）
#[path = "security/log_sanitizer.rs"]
pub mod log_sanitizer;
#[path = "fs/path.rs"]
pub mod path;
/// 日志导出的路径与长哈希脱敏（应用日志/更新日志共用）
#[path = "security/redaction.rs"]
pub mod redaction;
#[path = "security/random.rs"]
pub mod random;
/// 滑动窗口频率限制（共用实现，按用途分离实例）
#[path = "security/rate_limiter.rs"]
pub mod rate_limiter;
/// 路径沙箱白名单 + resolve_and_validate
#[path = "fs/sandbox.rs"]
pub mod sandbox;
/// 零化擦除的安全字符串包装（Zeroizing<String> + 透明 serde）
#[path = "security/secured_string.rs"]
pub mod secured_string;

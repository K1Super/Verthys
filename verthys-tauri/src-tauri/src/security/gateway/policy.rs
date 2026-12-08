/*
 * gateway/policy.rs — 命令策略表与强类型映射
 *
 * policy.toml 是唯一真相：build.rs 在编译期校验字段与降级不变式，
 * 运行时只做一次解析并建立命令索引。未登记命令一律默认拒绝。
 */
include!("policy_parse.rs");

use std::collections::HashMap;
use std::fmt;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandClass {
    Meta,
    Read,
    Write,
    Sensitive,
    File,
    Update,
    Internal,
    Dev,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantKind {
    None,
    Dialog,
    Path,
    Stream,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ArgRequirement {
    #[default]
    None,
    Optional,
    Required,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuotaKind {
    SessionReadRecords,
    ExportStarts,
    ImportStarts,
    UnlockFailures,
    FileWriteOps,
    StreamBytes,
}

impl QuotaKind {
    /// 审计/提示用的稳定标识，不随本地化改变。
    pub const fn label(self) -> &'static str {
        match self {
            Self::SessionReadRecords => "session_read_records",
            Self::ExportStarts => "export_starts",
            Self::ImportStarts => "import_starts",
            Self::UnlockFailures => "unlock_failures",
            Self::FileWriteOps => "file_write_ops",
            Self::StreamBytes => "stream_bytes",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaScope {
    Session,
    UserHour,
    UserMinute,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaSpec {
    pub kind: QuotaKind,
    pub amount: u64,
    pub scope: QuotaScope,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ArgSpec {
    pub path: ArgRequirement,
    pub stream_id: ArgRequirement,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandPolicy {
    pub name: String,
    pub class: CommandClass,
    pub grant: GrantKind,
    pub confirm: bool,
    pub confirm_when: Option<String>,
    pub confirm_action: Option<String>,
    pub confirm_detail: Option<String>,
    pub reduces_protection: bool,
    pub allowed_when_locked: bool,
    pub quota: Option<QuotaSpec>,
    pub args: ArgSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    Parse(String),
    Empty,
    Duplicate(String),
    UnknownClass(String),
    UnknownGrant(String),
    UnknownArg(String),
    UnknownQuotaKind(String),
    UnknownQuotaScope(String),
    Invariant(String),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(message) => write!(f, "策略表解析失败: {message}"),
            Self::Empty => write!(f, "策略表为空"),
            Self::Duplicate(name) => write!(f, "命令重复登记: {name}"),
            Self::UnknownClass(value) => write!(f, "未知 class: {value}"),
            Self::UnknownGrant(value) => write!(f, "未知 grant: {value}"),
            Self::UnknownArg(value) => write!(f, "未知 args 取值: {value}"),
            Self::UnknownQuotaKind(value) => write!(f, "未知 quota.kind: {value}"),
            Self::UnknownQuotaScope(value) => write!(f, "未知 quota.scope: {value}"),
            Self::Invariant(message) => write!(f, "策略不变式失败: {message}"),
        }
    }
}

impl std::error::Error for PolicyError {}

fn map_class(raw: &str) -> Result<CommandClass, PolicyError> {
    match raw {
        "metadata" => Ok(CommandClass::Meta),
        "read" => Ok(CommandClass::Read),
        "write" => Ok(CommandClass::Write),
        "sensitive" => Ok(CommandClass::Sensitive),
        "file" => Ok(CommandClass::File),
        "update" => Ok(CommandClass::Update),
        "internal" => Ok(CommandClass::Internal),
        "dev" => Ok(CommandClass::Dev),
        other => Err(PolicyError::UnknownClass(other.to_string())),
    }
}

fn map_grant(raw: &str) -> Result<GrantKind, PolicyError> {
    match raw {
        "none" => Ok(GrantKind::None),
        "dialog" => Ok(GrantKind::Dialog),
        "path" => Ok(GrantKind::Path),
        "stream" => Ok(GrantKind::Stream),
        other => Err(PolicyError::UnknownGrant(other.to_string())),
    }
}

fn map_requirement(raw: &Option<String>, key: &str) -> Result<ArgRequirement, PolicyError> {
    match raw.as_deref() {
        None => Ok(ArgRequirement::None),
        Some("required") => Ok(ArgRequirement::Required),
        Some("optional") => Ok(ArgRequirement::Optional),
        Some(other) => Err(PolicyError::UnknownArg(format!("{key}={other}"))),
    }
}

fn map_quota(raw: &RawQuota) -> Result<QuotaSpec, PolicyError> {
    let kind = match raw.kind.as_str() {
        "session_read_records" => QuotaKind::SessionReadRecords,
        "export_starts" => QuotaKind::ExportStarts,
        "import_starts" => QuotaKind::ImportStarts,
        "unlock_failures" => QuotaKind::UnlockFailures,
        "file_write_ops" => QuotaKind::FileWriteOps,
        "stream_bytes" => QuotaKind::StreamBytes,
        other => return Err(PolicyError::UnknownQuotaKind(other.to_string())),
    };
    let scope = match raw.scope.as_str() {
        "session" => QuotaScope::Session,
        "user_hour" => QuotaScope::UserHour,
        "user_minute" => QuotaScope::UserMinute,
        other => return Err(PolicyError::UnknownQuotaScope(other.to_string())),
    };
    Ok(QuotaSpec {
        kind,
        amount: raw.amount,
        scope,
    })
}

pub struct PolicyTable {
    commands: Vec<CommandPolicy>,
    index: HashMap<String, usize>,
}

impl fmt::Debug for PolicyTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyTable")
            .field("commands", &self.commands.len())
            .finish()
    }
}

impl PolicyTable {
    pub fn from_toml(text: &str) -> Result<Self, PolicyError> {
        let raw_entries =
            parse_policy_toml(text).map_err(PolicyError::Parse)?;
        if raw_entries.is_empty() {
            return Err(PolicyError::Empty);
        }
        let mut commands = Vec::with_capacity(raw_entries.len());
        let mut index = HashMap::with_capacity(raw_entries.len());
        for raw in raw_entries {
            let class = map_class(&raw.class)?;
            let grant = map_grant(&raw.grant)?;
            let args = match &raw.args {
                Some(args) => ArgSpec {
                    path: map_requirement(&args.path, "path")?,
                    stream_id: map_requirement(&args.stream_id, "stream_id")?,
                },
                None => ArgSpec::default(),
            };
            let quota = raw.quota.as_ref().map(map_quota).transpose()?;
            if let Some(confirm_when) = &raw.confirm_when {
                if !matches!(confirm_when.as_str(), "recovery_or_rebind" | "overwrite") {
                    return Err(PolicyError::Invariant(format!(
                        "{} 的 confirm_when 非法: {confirm_when}",
                        raw.name
                    )));
                }
            }
            if let Some(quota) = &raw.quota {
                if quota.unit.is_empty() {
                    return Err(PolicyError::Invariant(format!(
                        "{} 的 quota.unit 为空",
                        raw.name
                    )));
                }
            }
            if raw.reduces_protection && class != CommandClass::Sensitive {
                return Err(PolicyError::Invariant(format!(
                    "{} 标记 reduces_protection 但不是 sensitive",
                    raw.name
                )));
            }
            let confirm_action = raw
                .confirm_action
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string);
            let confirm_detail = raw
                .confirm_detail
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string);
            match (&confirm_action, &confirm_detail) {
                (None, None) => {
                    if raw.confirm || raw.confirm_when.is_some() {
                        return Err(PolicyError::Invariant(format!(
                            "{} 会弹原生确认但缺少 confirm_action/confirm_detail",
                            raw.name
                        )));
                    }
                }
                (Some(action), Some(detail)) => {
                    if !raw.confirm && raw.confirm_when.is_none() {
                        return Err(PolicyError::Invariant(format!(
                            "{} 不弹原生确认却配置了确认文案",
                            raw.name
                        )));
                    }
                    if action.chars().count() > 40 {
                        return Err(PolicyError::Invariant(format!(
                            "{} 的 confirm_action 超过 40 字",
                            raw.name
                        )));
                    }
                    if detail.chars().count() > 200 {
                        return Err(PolicyError::Invariant(format!(
                            "{} 的 confirm_detail 超过 200 字",
                            raw.name
                        )));
                    }
                }
                _ => {
                    return Err(PolicyError::Invariant(format!(
                        "{} 的 confirm_action/confirm_detail 必须成对出现",
                        raw.name
                    )))
                }
            }
            match grant {
                GrantKind::Dialog | GrantKind::Path => {
                    if args.path != ArgRequirement::Required {
                        return Err(PolicyError::Invariant(format!(
                            "{} 的 grant 需要 args.path = required",
                            raw.name
                        )));
                    }
                }
                GrantKind::Stream => {
                    if args.stream_id != ArgRequirement::Required {
                        return Err(PolicyError::Invariant(format!(
                            "{} 的 stream grant 需要 args.stream_id = required",
                            raw.name
                        )));
                    }
                }
                GrantKind::None => {}
            }
            if index.contains_key(&raw.name) {
                return Err(PolicyError::Duplicate(raw.name));
            }
            index.insert(raw.name.clone(), commands.len());
            commands.push(CommandPolicy {
                name: raw.name,
                class,
                grant,
                confirm: raw.confirm,
                confirm_when: raw.confirm_when,
                confirm_action,
                confirm_detail,
                reduces_protection: raw.reduces_protection,
                allowed_when_locked: raw.allowed_when_locked,
                quota,
                args,
            });
        }
        if commands.is_empty() {
            return Err(PolicyError::Empty);
        }
        Ok(Self { commands, index })
    }

    /// 全局策略表：build.rs 已做同源校验，此处失败只可能是构建产物被篡改。
    pub fn global() -> &'static Self {
        static TABLE: OnceLock<PolicyTable> = OnceLock::new();
        TABLE.get_or_init(|| {
            Self::from_toml(include_str!("policy.toml"))
                .expect("policy.toml 未通过构建期校验")
        })
    }

    pub fn get(&self, name: &str) -> Option<&CommandPolicy> {
        self.index.get(name).map(|index| &self.commands[*index])
    }

    pub fn len(&self) -> usize {
        self.commands.len()
    }

    pub fn is_empty(&self) -> bool {
        self.commands.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &CommandPolicy> {
        self.commands.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_policy_covers_all_commands_once() {
        let table = PolicyTable::global();
        assert_eq!(table.len(), 170);
        let mut names = std::collections::HashSet::new();
        for policy in table.iter() {
            assert!(names.insert(policy.name.clone()), "duplicate: {}", policy.name);
        }
    }

    #[test]
    fn unlock_requires_dialog_grant_without_native_confirm() {
        let policy = PolicyTable::global().get("verthys_unlock").unwrap();
        assert_eq!(policy.class, CommandClass::Sensitive);
        assert_eq!(policy.grant, GrantKind::Dialog);
        assert!(!policy.confirm);
        assert!(policy.confirm_when.is_none());
        assert_eq!(policy.quota.unwrap().kind, QuotaKind::UnlockFailures);
        assert_eq!(policy.args.path, ArgRequirement::Required);
    }

    #[test]
    fn export_is_quota_bounded_without_native_confirm() {
        let policy = PolicyTable::global().get("verthys_export").unwrap();
        assert_eq!(policy.class, CommandClass::Sensitive);
        assert!(!policy.confirm);
        assert!(policy.confirm_action.is_none());
        let quota = policy.quota.unwrap();
        assert_eq!(quota.kind, QuotaKind::ExportStarts);
        assert_eq!(quota.amount, 3);
        assert_eq!(quota.scope, QuotaScope::UserHour);
    }

    #[test]
    fn module_hot_path_commands_do_not_confirm() {
        for name in ["verthys_module_open", "verthys_module_key_unlock"] {
            let policy = PolicyTable::global().get(name).unwrap();
            assert!(!policy.confirm, "{name}");
            assert!(!policy.reduces_protection, "{name}");
            assert!(policy.confirm_action.is_none(), "{name}");
        }
    }

    #[test]
    fn confirmed_commands_have_user_facing_text() {
        for policy in PolicyTable::global().iter() {
            if !policy.confirm && policy.confirm_when.is_none() {
                continue;
            }
            let action = policy.confirm_action.as_deref().unwrap_or_default();
            let detail = policy.confirm_detail.as_deref().unwrap_or_default();
            assert!(!action.is_empty(), "{} 缺少 confirm_action", policy.name);
            assert!(!detail.is_empty(), "{} 缺少 confirm_detail", policy.name);
            assert!(
                !action.contains(&policy.name),
                "{} 的 confirm_action 不应包含内部命令名",
                policy.name
            );
            assert!(
                !detail.contains(&policy.name),
                "{} 的 confirm_detail 不应包含内部命令名",
                policy.name
            );
        }
    }

    #[test]
    fn stream_commands_require_stream_id() {
        let policy = PolicyTable::global()
            .get("write_user_file_stream")
            .unwrap();
        assert_eq!(policy.grant, GrantKind::Stream);
        assert_eq!(policy.args.stream_id, ArgRequirement::Required);
    }

    #[test]
    fn every_reduces_protection_command_is_sensitive() {
        for policy in PolicyTable::global().iter() {
            if policy.reduces_protection {
                assert_eq!(policy.class, CommandClass::Sensitive, "{}", policy.name);
            }
        }
    }

    #[test]
    fn only_core_commands_require_native_confirm() {
        let confirmed: Vec<&str> = PolicyTable::global()
            .iter()
            .filter(|policy| policy.confirm || policy.confirm_when.is_some())
            .map(|policy| policy.name.as_str())
            .collect();
        assert_eq!(
            confirmed,
            vec![
                "verthys_rollback_anchor_scan_forget_root",
                "security_secure_delete",
                "security_usb_rebind_device",
                "security_usb_purge",
            ]
        );
    }

    #[test]
    fn duplicate_command_is_rejected() {
        let text = "[[command]]\nname = \"a\"\nclass = \"metadata\"\ngrant = \"none\"\nconfirm = false\nreduces_protection = false\n[[command]]\nname = \"a\"\nclass = \"metadata\"\ngrant = \"none\"\nconfirm = false\nreduces_protection = false\n";
        assert_eq!(
            PolicyTable::from_toml(text).unwrap_err(),
            PolicyError::Duplicate("a".to_string())
        );
    }

    #[test]
    fn reduces_protection_outside_sensitive_is_rejected() {
        let text = "[[command]]\nname = \"a\"\nclass = \"write\"\ngrant = \"none\"\nconfirm = false\nreduces_protection = true\n";
        assert!(matches!(
            PolicyTable::from_toml(text).unwrap_err(),
            PolicyError::Invariant(_)
        ));
    }

    #[test]
    fn grant_without_required_args_is_rejected() {
        let text = "[[command]]\nname = \"a\"\nclass = \"sensitive\"\ngrant = \"path\"\nconfirm = true\nreduces_protection = false\n";
        assert!(matches!(
            PolicyTable::from_toml(text).unwrap_err(),
            PolicyError::Invariant(_)
        ));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let text = "[[command]]\nname = \"a\"\nclass = \"meta\"\ngrant = \"none\"\nconfirm = false\nreduces_protection = false\nunknown = \"x\"\n";
        assert!(matches!(
            PolicyTable::from_toml(text).unwrap_err(),
            PolicyError::Parse(_)
        ));
    }
}

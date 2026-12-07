/*
 * gateway/args.rs — 命令参数 schema 校验
 *
 * 只校验与授权绑定的参数（路径、stream id）是否按策略声明出现，
 * 并复用 path.rs 的词法规范化拒绝相对路径、UNC、设备路径与父目录跳转。
 * 业务参数语义由 handler 自行校验，网关不重复解释业务载荷。
 */
use super::path::normalize_for_grant;
use super::policy::{ArgRequirement, CommandPolicy};

#[derive(Debug, Clone, Copy, Default)]
pub struct CommandArgs<'a> {
    pub path: Option<&'a str>,
    pub stream_id: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgError {
    MissingPath,
    InvalidPath,
    MissingStreamId,
}

pub fn validate(policy: &CommandPolicy, args: &CommandArgs<'_>) -> Result<(), ArgError> {
    match policy.args.path {
        ArgRequirement::Required => {
            let path = args.path.ok_or(ArgError::MissingPath)?;
            let _ = normalize_for_grant(path).map_err(|_| ArgError::InvalidPath)?;
        }
        ArgRequirement::Optional => {
            if let Some(path) = args.path {
                let _ = normalize_for_grant(path).map_err(|_| ArgError::InvalidPath)?;
            }
        }
        ArgRequirement::None => {}
    }
    if policy.args.stream_id == ArgRequirement::Required && args.stream_id.is_none() {
        return Err(ArgError::MissingStreamId);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::gateway::policy::PolicyTable;

    #[test]
    fn required_path_must_be_present_and_absolute() {
        let policy = PolicyTable::global().get("verthys_unlock").unwrap();
        assert_eq!(
            validate(policy, &CommandArgs::default()),
            Err(ArgError::MissingPath)
        );
        assert_eq!(
            validate(
                policy,
                &CommandArgs {
                    path: Some("relative\\vault.verthys"),
                    stream_id: None
                }
            ),
            Err(ArgError::InvalidPath)
        );
        assert_eq!(
            validate(
                policy,
                &CommandArgs {
                    path: Some("C:\\vault\\main.verthys"),
                    stream_id: None
                }
            ),
            Ok(())
        );
    }

    #[test]
    fn stream_grant_requires_stream_id() {
        let policy = PolicyTable::global()
            .get("write_user_file_stream")
            .unwrap();
        assert_eq!(
            validate(policy, &CommandArgs::default()),
            Err(ArgError::MissingStreamId)
        );
        assert_eq!(
            validate(
                policy,
                &CommandArgs {
                    path: Some("C:\\Users\\a\\out.bin"),
                    stream_id: Some(7)
                }
            ),
            Ok(())
        );
    }

    #[test]
    fn optional_path_is_still_normalized_when_present() {
        let policy = PolicyTable::global()
            .get("write_user_file_stream")
            .unwrap();
        assert_eq!(
            validate(
                policy,
                &CommandArgs {
                    path: Some("\\\\server\\share\\out.bin"),
                    stream_id: Some(7)
                }
            ),
            Err(ArgError::InvalidPath)
        );
    }

    #[test]
    fn commands_without_arg_contract_ignore_extra_args() {
        let policy = PolicyTable::global().get("log_fatal").unwrap();
        assert_eq!(
            validate(
                policy,
                &CommandArgs {
                    path: Some("relative"),
                    stream_id: None
                }
            ),
            Ok(())
        );
    }
}

/*
 * gateway/path.rs — 授权路径规范化
 *
 * 职责边界：
 *   - 只做词法规范化与拒绝规则，不访问文件系统
 *   - 输出稳定的路径表示，供 grant 绑定哈希
 *
 * 必须拒绝：
 *   - 空路径、相对路径、UNC、设备路径、父目录跳转、NUL
 *   - 非盘符前缀的绝对路径、备用数据流、保留设备名
 *
 * 重解析点/符号链接检查需要文件系统访问，由后续路径校验器在签发
 * grant 前完成；本模块不把“未检查重解析点”包装成“已经安全”。
 */
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    Empty,
    Relative,
    Unc,
    DevicePath,
    ParentTraversal,
    Invalid,
}

const MAX_PATH_CHARS: usize = 4096;

pub fn normalize_for_grant(raw: &str) -> Result<PathBuf, PathError> {
    if raw.is_empty() {
        return Err(PathError::Empty);
    }
    if raw.contains('\0') {
        return Err(PathError::Invalid);
    }
    if raw.len() > MAX_PATH_CHARS {
        return Err(PathError::Invalid);
    }

    let normalized = raw.replace('/', "\\");
    if normalized.starts_with("\\\\.\\") || normalized.starts_with("\\\\?\\") {
        return Err(PathError::DevicePath);
    }
    if normalized.starts_with("\\\\") {
        return Err(PathError::Unc);
    }

    let path = Path::new(&normalized);
    if !path.is_absolute() {
        return Err(PathError::Relative);
    }

    let mut components = path.components();
    let mut output = String::with_capacity(normalized.len());
    match components.next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            std::path::Prefix::Disk(_) => {
                output.push_str(&prefix.as_os_str().to_string_lossy().to_lowercase());
            }
            _ => return Err(PathError::DevicePath),
        },
        _ => return Err(PathError::Relative),
    }
    for component in components {
        match component {
            Component::RootDir => output.push('\\'),
            Component::CurDir => {}
            Component::ParentDir => return Err(PathError::ParentTraversal),
            Component::Prefix(_) => return Err(PathError::DevicePath),
            Component::Normal(name) => {
                let name = name.to_string_lossy();
                if name.contains(':') {
                    return Err(PathError::Invalid);
                }
                if name.ends_with(' ') || name.ends_with('.') {
                    return Err(PathError::Invalid);
                }
                if is_reserved_device_name(&name) {
                    return Err(PathError::Invalid);
                }
                if !output.ends_with('\\') {
                    output.push('\\');
                }
                output.push_str(&name.to_lowercase());
            }
        }
    }

    if output.is_empty() {
        return Err(PathError::Invalid);
    }
    if output.len() > 3 && output.ends_with('\\') {
        output.pop();
    }
    Ok(PathBuf::from(output))
}

fn is_reserved_device_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or(name)
        .trim_end_matches([' ', '.'])
        .to_ascii_lowercase();
    matches!(
        stem.as_str(),
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_case_separators_and_trailing_separator() {
        let path = normalize_for_grant("C:/Users/Alice/Secret.TXT/").unwrap();
        assert_eq!(path, PathBuf::from("c:\\users\\alice\\secret.txt"));
    }

    #[test]
    fn keeps_drive_root() {
        let path = normalize_for_grant("C:\\").unwrap();
        assert_eq!(path, PathBuf::from("c:\\"));
    }

    #[test]
    fn rejects_empty_and_relative() {
        assert_eq!(normalize_for_grant(""), Err(PathError::Empty));
        assert_eq!(
            normalize_for_grant("relative\\file"),
            Err(PathError::Relative)
        );
    }

    #[test]
    fn rejects_unc_and_device_paths() {
        assert_eq!(
            normalize_for_grant("\\\\server\\share\\a"),
            Err(PathError::Unc)
        );
        assert_eq!(
            normalize_for_grant("\\\\.\\PhysicalDrive0"),
            Err(PathError::DevicePath)
        );
        assert_eq!(
            normalize_for_grant("\\\\?\\C:\\a"),
            Err(PathError::DevicePath)
        );
    }

    #[test]
    fn rejects_parent_traversal() {
        assert_eq!(
            normalize_for_grant("C:\\Users\\..\\Windows\\System32"),
            Err(PathError::ParentTraversal)
        );
    }

    #[test]
    fn rejects_alternate_data_stream_and_reserved_names() {
        assert_eq!(
            normalize_for_grant("C:\\a\\file.txt:stream"),
            Err(PathError::Invalid)
        );
        assert_eq!(
            normalize_for_grant("C:\\a\\NUL.txt"),
            Err(PathError::Invalid)
        );
        assert_eq!(normalize_for_grant("C:\\a\\COM1"), Err(PathError::Invalid));
        assert_eq!(
            normalize_for_grant("C:\\a\\con .txt"),
            Err(PathError::Invalid)
        );
        assert_eq!(
            normalize_for_grant("C:\\a\\com1 .x"),
            Err(PathError::Invalid)
        );
    }

    #[test]
    fn rejects_trailing_space_or_dot_components() {
        assert_eq!(
            normalize_for_grant("C:\\a\\file. "),
            Err(PathError::Invalid)
        );
        assert_eq!(normalize_for_grant("C:\\a\\file."), Err(PathError::Invalid));
    }
}

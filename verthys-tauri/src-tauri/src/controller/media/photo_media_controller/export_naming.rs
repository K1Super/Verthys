/*
 * 导出文件名净化与唯一化
 *
 * 职责边界：只实现与前端一致的名称规则；不触碰文件系统，不决定目录。
 */

use std::collections::HashSet;
use std::path::Path;

/// 导出文件名 UTF-8 字节上限（含扩展名，与前端 MAX_EXPORT_FILENAME_BYTES 一致）
pub(super) const MAX_EXPORT_FILENAME_BYTES: usize = 200;

/// 文件名净化：与前端 `sanitizeFileName` 同规则。
pub(super) fn sanitize_file_name(name: &str, max_utf8_bytes: usize) -> String {
    let mut cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
                ' '
            } else {
                c
            }
        })
        .collect();
    cleaned = cleaned
        .trim_matches(|c: char| c.is_whitespace() || c == '.')
        .trim()
        .to_string();
    if cleaned.is_empty() {
        return "photo".to_string();
    }
    let stem = cleaned.split('.').next().unwrap_or("").to_ascii_lowercase();
    if matches!(
        stem.as_str(),
        "con" | "prn" | "aux" | "nul" | "com1" | "com2" | "com3" | "com4" | "com5" | "com6"
            | "com7" | "com8" | "com9" | "lpt1" | "lpt2" | "lpt3" | "lpt4" | "lpt5" | "lpt6"
            | "lpt7" | "lpt8" | "lpt9"
    ) {
        cleaned = format!("_{}", cleaned);
    }
    if cleaned.len() <= max_utf8_bytes {
        return cleaned;
    }
    let mut out = String::new();
    for ch in cleaned.chars() {
        let mut candidate = out.clone();
        candidate.push(ch);
        if candidate.len() > max_utf8_bytes {
            break;
        }
        out = candidate;
    }
    if out.is_empty() {
        "photo".to_string()
    } else {
        out
    }
}

/// 批次内大小写不敏感唯一化；与前端 `uniqueFileName` 同规则。
pub(super) fn unique_file_name(base: &str, used: &mut HashSet<String>) -> String {
    let (stem, ext) = match base.rfind('.') {
        Some(idx) if idx > 0 => (&base[..idx], &base[idx..]),
        _ => (base, ""),
    };
    let mut candidate = base.to_string();
    let mut n = 0u32;
    while used.contains(&candidate.to_lowercase()) {
        n += 1;
        candidate = format!("{}_{}{}", stem, n, ext);
    }
    used.insert(candidate.to_lowercase());
    candidate
}

fn mime_extension(mime: &str) -> &'static str {
    match mime {
        "image/jpeg" => "jpg",
        "image/png" => "png",
        "image/webp" => "webp",
        "image/gif" => "gif",
        "image/bmp" => "bmp",
        "image/apng" => "apng",
        _ => "bin",
    }
}

pub(super) fn export_file_name(
    format: &str,
    raw_name: &str,
    mime: &str,
    used: &mut HashSet<String>,
) -> String {
    match format {
        "venc-multiple" => {
            let cleaned = sanitize_file_name(raw_name, MAX_EXPORT_FILENAME_BYTES - 5);
            unique_file_name(&format!("{}.venc", cleaned), used)
        }
        _ => {
            if Path::new(raw_name).extension().is_some() {
                let cleaned = sanitize_file_name(raw_name, MAX_EXPORT_FILENAME_BYTES);
                unique_file_name(&cleaned, used)
            } else {
                let ext = mime_extension(mime);
                let budget = MAX_EXPORT_FILENAME_BYTES.saturating_sub(ext.len() + 1);
                let cleaned = sanitize_file_name(raw_name, budget);
                unique_file_name(&format!("{}.{}", cleaned, ext), used)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_matches_frontend_rules() {
        assert_eq!(sanitize_file_name("a/b:c?.jpg", 200), "a b c .jpg");
        assert_eq!(sanitize_file_name("  ...jpg...  ", 200), "jpg");
        assert_eq!(sanitize_file_name("", 200), "photo");
        assert_eq!(sanitize_file_name("CON.venc", 200), "_CON.venc");
        assert_eq!(sanitize_file_name("con", 200), "_con");
        assert_eq!(sanitize_file_name("console.txt", 200), "console.txt");

        let long = format!("{}.jpg", "a".repeat(300));
        let cleaned = sanitize_file_name(&long, 200);
        assert_eq!(cleaned.len(), 200, "必须按 UTF-8 字节截断");
        assert!(cleaned.chars().all(|c| c == 'a'));

        // 多字节字符不得被截断成半个码点
        let cjk = "照".repeat(100);
        let cleaned = sanitize_file_name(&cjk, 199);
        assert!(cleaned.len() <= 199);
        assert!(cleaned.is_char_boundary(cleaned.len()));
    }

    #[test]
    fn unique_names_are_case_insensitive_and_keep_extension() {
        let mut used = HashSet::new();
        assert_eq!(unique_file_name("A.jpg", &mut used), "A.jpg");
        assert_eq!(unique_file_name("a.jpg", &mut used), "a_1.jpg");
        assert_eq!(unique_file_name("a.jpg", &mut used), "a_2.jpg");
        assert_eq!(unique_file_name("noext", &mut used), "noext");
        assert_eq!(unique_file_name("noext", &mut used), "noext_1");
    }

    #[test]
    fn export_file_names_follow_format_rules() {
        let mut used = HashSet::new();
        assert_eq!(
            export_file_name("venc-multiple", "x.jpg", "image/jpeg", &mut used),
            "x.jpg.venc"
        );
        assert_eq!(
            export_file_name("original", "noext", "image/jpeg", &mut used),
            "noext.jpg"
        );
        let long = "a".repeat(300);
        let file = export_file_name("original", &long, "image/jpeg", &mut used);
        assert!(file.len() <= MAX_EXPORT_FILENAME_BYTES);
        assert!(file.ends_with(".jpg"));
    }
}

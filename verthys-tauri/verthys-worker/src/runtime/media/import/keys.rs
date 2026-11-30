/*
 * media/import/keys — 导入键与记录名
 *
 * 单一职责：分块数、条目键、分块键、记录名与文件名派生。
 * 不负责：文件读取、job 状态与响应装配。
 */

use sha2::{Digest, Sha256};

use crate::runtime::budget::{PB_MAX_RECORD_NAME_BYTES, PB_PHOTO_CHUNK_SIZE_BYTES};

pub(super) const CHUNK_BYTES: usize = PB_PHOTO_CHUNK_SIZE_BYTES as usize;

pub(super) fn chunk_count(size: u64) -> u32 {
    chunk_count_for(size, CHUNK_BYTES)
}

/// 按指定分块大小的块数：照片 4MiB、视频 8MiB 共用同一计算口径。
pub(super) fn chunk_count_for(size: u64, chunk_bytes: usize) -> u32 {
    size.div_ceil(chunk_bytes as u64) as u32
}

/// 文件修改时间（Unix 毫秒）；不可得为 0。
pub(super) fn mtime_ms(meta: &std::fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 当前时间（Unix 毫秒）。
pub(super) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub(super) fn entry_key(name: &str, size: u64, mtime_ms: u64) -> String {
    sha256_hex(format!("file|{}|{}|{}", name, size, mtime_ms).as_bytes())
}

pub(super) fn chunk_key(entry_key: &str, seq: u32) -> String {
    sha256_hex(format!("chunk|{}|{}", entry_key, seq).as_bytes())
}

/// 媒体索引块键：由条目键确定性派生，宿主据此生成 `cset_<key>` 记录名。
///
/// 与数据块键使用不同前缀，避免索引与数据块在同一 job 内键空间相撞；
/// 重试与还原复用同一条目键时键值稳定，幂等提交可直接命中。
pub(crate) fn media_index_key(entry_key: &str) -> String {
    sha256_hex(format!("cset|{}", entry_key).as_bytes())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

pub(super) fn meta_record_name(name: &str) -> Result<String, String> {
    let record = format!("meta_{}", name);
    if record.len() <= PB_MAX_RECORD_NAME_BYTES as usize {
        return Ok(record);
    }
    Err("文件名过长，无法生成照片记录名".to_string())
}

pub(super) fn file_name(path: &std::path::Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("photo")
        .to_string()
}

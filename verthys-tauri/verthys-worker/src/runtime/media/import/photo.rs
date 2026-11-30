/*
 * media/import/photo — 单文件打开与照片准备
 *
 * 单一职责：文件属性/上限校验、BLAKE3 文件哈希、MIME/缩略图/动图探测与游标构造。
 * 不负责：job 推进、分块封装、键与记录名派生。
 */

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use zeroize::Zeroizing;

use crate::runtime::budget::PB_PHOTO_MAX_BYTES;

use super::super::{animated, decoder, mime};
use super::job::FileCursor;
use super::keys::{chunk_count, entry_key, file_name, mtime_ms, now_ms, CHUNK_BYTES};

const HASH_BUF_BYTES: usize = 1024 * 1024;

/// JPEG 魔数判定：只有 JPEG 走缩放解码，可安全并行预取。
pub(super) fn is_jpeg_path(path: &Path) -> bool {
    let mut head = [0u8; 2];
    File::open(path)
        .and_then(|mut file| file.read_exact(&mut head))
        .is_ok()
        && head == [0xFF, 0xD8]
}

/// 仅用元数据计算条目键；文件不可 stat 或为空时返回 None。
/// 公式必须与 `open_file` 的 entry_key 一致，否则去重会漏判。
pub(super) fn stat_entry_key(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    let size = meta.len();
    if size == 0 {
        return None;
    }
    Some(entry_key(&file_name(path), size, mtime_ms(&meta)))
}

pub(super) fn open_file(path: &Path) -> Result<FileCursor, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("读取文件属性失败: {}", e))?;
    let size = meta.len();
    if size == 0 {
        return Err("文件为空".to_string());
    }
    if size > PB_PHOTO_MAX_BYTES {
        return Err(format!(
            "文件超过单张照片上限（{} > {} 字节）",
            size, PB_PHOTO_MAX_BYTES
        ));
    }
    let modified_ms = mtime_ms(&meta);
    let mime_type = mime::detect_mime(path)?;
    let file_hash = blake3_file_hash(path)?;
    /* 导入路径只生成网格缩略图；2048px 预览由首次查看懒生成，
     * 避免为每张大图在关键路径上多付一次整图编码。 */
    let thumb_b64 = decoder::generate_thumb_b64(path)?;
    let animated = animated::detect(path, mime_type)?;
    let name = file_name(path);
    let entry_key = entry_key(&name, size, modified_ms);
    let total_chunks = chunk_count(size);

    let mut file = File::open(path).map_err(|e| format!("打开文件失败: {}", e))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("文件定位失败: {}", e))?;

    Ok(FileCursor {
        file,
        name,
        mime: mime_type.to_string(),
        size,
        file_hash,
        entry_key,
        total_chunks,
        next_chunk: 0,
        thumb_b64,
        animated,
        created_at: now_ms(),
        chunk_hashes: Vec::with_capacity(total_chunks as usize),
        verify_hasher: blake3::Hasher::new(),
        media_kind: "image".to_string(),
        duration_ms: 0,
        width: 0,
        height: 0,
        codec: String::new(),
        chunk_size: CHUNK_BYTES as u64,
        index_ref: None,
        path: path.to_path_buf(),
        mtime_ms: modified_ms,
        preview_jpeg: None,
    })
}

fn blake3_file_hash(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("打开文件失败: {}", e))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = Zeroizing::new(vec![0u8; HASH_BUF_BYTES]);
    loop {
        let n = file
            .read(&mut buf[..])
            .map_err(|e| format!("读取文件失败: {}", e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

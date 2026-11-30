/*
 * media/import/video — 视频文件打开与游标构造
 *
 * 单一职责：大小/上限校验、系统解码探测、键与块数派生、游标初始化。
 * 不负责：容器识别（video::detect_container）、分块封装（job）、收尾（finish）。
 *
 * 视频不预哈希：分片域由条目键派生，内容哈希在单遍分块中累计，收尾时
 * 复核源文件大小与 mtime 未变。
 */

use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::path::Path;

use crate::runtime::budget::{
    PB_VIDEO_CHUNK_SIZE_BYTES, PB_VIDEO_MAX_BYTES, PB_VIDEO_MAX_CHUNKS,
};
use crate::runtime::protocol::base64_encode;

use super::job::FileCursor;
use super::keys::{chunk_count_for, entry_key, file_name, mtime_ms, now_ms};

pub(super) fn open_video_file(path: &Path) -> Result<FileCursor, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("读取文件属性失败: {}", e))?;
    let size = meta.len();
    if size == 0 {
        return Err("文件为空".to_string());
    }
    if size > PB_VIDEO_MAX_BYTES {
        return Err(format!(
            "文件超过单个视频上限（{} > {} 字节）",
            size, PB_VIDEO_MAX_BYTES
        ));
    }
    let modified_ms = mtime_ms(&meta);
    let probe = super::super::video::probe(path)?;
    let name = file_name(path);
    let entry_key = entry_key(&name, size, modified_ms);
    let total_chunks = chunk_count_for(size, PB_VIDEO_CHUNK_SIZE_BYTES as usize);
    if total_chunks as u64 > PB_VIDEO_MAX_CHUNKS {
        return Err("视频块数超出上限".to_string());
    }

    let mut file = File::open(path).map_err(|e| format!("打开文件失败: {}", e))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("文件定位失败: {}", e))?;

    Ok(FileCursor {
        file,
        name,
        mime: video_mime(path),
        size,
        file_hash: String::new(),
        entry_key,
        total_chunks,
        next_chunk: 0,
        thumb_b64: base64_encode(&probe.thumb_jpeg),
        animated: None,
        created_at: now_ms(),
        chunk_hashes: Vec::with_capacity(total_chunks as usize),
        verify_hasher: blake3::Hasher::new(),
        media_kind: "video".to_string(),
        duration_ms: probe.duration_ms,
        width: probe.width,
        height: probe.height,
        codec: probe.codec,
        chunk_size: PB_VIDEO_CHUNK_SIZE_BYTES,
        index_ref: None,
        path: path.to_path_buf(),
        mtime_ms: modified_ms,
        preview_jpeg: Some(probe.preview_jpeg),
    })
}

/// MIME 只用于播放响应头；容器准入已由内容嗅探与解码探测完成。
fn video_mime(path: &Path) -> String {
    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match extension.as_str() {
        "mov" => "video/quicktime".to_string(),
        _ => "video/mp4".to_string(),
    }
}

/*
 * media/export_file.rs — original / venc-multiple 单文件准备
 *
 * 职责边界：读取单张照片元数据、解析块引用并构建容器清单。
 * 实际写入由 export_stream 的有界游标完成；本文件不管理 job 生命周期、
 * 不创建目标、不做块读写。
 */

use crate::runtime::budget::{
    PB_PHOTO_MAX_BYTES, PB_VIDEO_CHUNK_SIZE_BYTES, PB_VIDEO_MAX_BYTES,
};
use crate::runtime::worker::Worker;

use super::export_common::{display_name, failure, Format, PhotoOutcome};
use super::export_state::PendingFile;
use super::source::{self, read_meta, PhotoMetaIn};
use super::venc::MediaLightMeta;

/// 读取并校验单张照片的元数据；块明文在写入阶段逐块读取。
pub(super) fn prepare_file(
    worker: &Worker,
    format: Format,
    index: usize,
    id: u64,
) -> Result<PendingFile, PhotoOutcome> {
    let mut meta = match read_meta(worker, id) {
        Ok(meta) => meta,
        Err(_) => return Err(failure(index, format!("照片 #{}", id), "data-missing")),
    };
    let name = display_name(&meta);
    if source::resolve_chunk_refs(worker, &mut meta).is_err() {
        return Err(failure(index, name, "data-missing"));
    }
    let max_bytes = if meta.is_video() {
        PB_VIDEO_MAX_BYTES
    } else {
        PB_PHOTO_MAX_BYTES
    };
    if meta.size == 0 || meta.size > max_bytes {
        return Err(failure(index, name, "data-missing"));
    }
    let total = match meta.chunk_total() {
        Ok(total) => total,
        Err(_) => return Err(failure(index, name, "data-missing")),
    };
    let light = if format == Format::Original {
        None
    } else {
        match build_media_manifest(worker, &meta, total) {
            Ok(light) => Some(light),
            Err(_) => return Err(failure(index, name, "pack-failed")),
        }
    };
    let mime = if format == Format::Original {
        meta.mime.clone()
    } else {
        "application/octet-stream".to_string()
    };
    Ok(PendingFile {
        id,
        file_index: index as u32,
        name,
        mime,
        size: meta.size,
        total_chunks: total,
        meta,
        light,
        target: None,
        cursor: None,
        skip: false,
    })
}

/// 构建媒体版本清单：图片与视频共用同一结构，媒体字段直取 meta。
///
/// 缩略图缺省不阻塞导出；视频封面由导入期写入的缩略图记录提供。
pub(super) fn build_media_manifest(
    worker: &Worker,
    meta: &PhotoMetaIn,
    total_chunks: u32,
) -> Result<MediaLightMeta, ()> {
    let thumb_b64 = if meta.thumb_b64.is_empty() {
        source::load_thumb_b64(worker, meta)
            .ok()
            .flatten()
            .unwrap_or_default()
    } else {
        meta.thumb_b64.clone()
    };
    let manifest = MediaLightMeta {
        name: meta.name.clone(),
        mime: meta.mime.clone(),
        size: meta.size,
        thumb_b64,
        file_hash: meta.file_hash.clone(),
        created_at: meta.created_at,
        chunk_count: total_chunks,
        media_kind: if meta.is_video() { "video" } else { "image" }.to_string(),
        duration_ms: meta.duration_ms,
        width: meta.width,
        height: meta.height,
        codec: meta.codec.clone(),
        chunk_size: if meta.is_video() {
            PB_VIDEO_CHUNK_SIZE_BYTES
        } else {
            0
        },
    };
    manifest.validate().map_err(|_| ())?;
    Ok(manifest)
}

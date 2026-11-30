/*
 * media/export_stream.rs — 单文件有界写入游标
 *
 * 职责边界：在既有暂存目标上按批次推进单文件写入（原图明文或 VENC 帧），
 * 跨多次 next 保留目标、哈希器与容器写入器状态。不管理 job 生命周期、
 * 不创建目标、不决定文件名。
 *
 * 批次预算：单次最多 64 MiB 或 250 ms（以先到者为准）。视频播放的 Range
 * 请求因此可在导出期间穿插执行，不会出现分钟级阻塞。
 */

use std::time::{Duration, Instant};

use crate::runtime::worker::Worker;

use super::catalog::{CatalogInput, PhotoCatalog, PHOTO_CATALOG_VERSION};
use super::export_common::{map_chunk_reason, FileFailure, Format};
use super::export_state::{FileCursor, PendingFile};
use super::source;
use super::venc::{VencError, VencWriter};

/// 单次 next 的明文字节预算。
pub(super) const NEXT_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// 单次 next 的时间预算。
pub(super) const NEXT_MAX_TIME: Duration = Duration::from_millis(250);

pub(super) enum StepOutcome {
    /// 本批次已处理到预算边界，文件尚未完成。
    Progress { processed: u64 },
    /// 文件已完成并关闭，返回实际写入字节数。
    Done(u64),
}

/// 有界推进一步：返回进度或完成；文件级失败不迁移 job 状态。
pub(super) fn step_pending(
    worker: &Worker,
    format: Format,
    token: &str,
    catalog: Option<&CatalogInput>,
    category_index: Option<u32>,
    pending: &mut PendingFile,
) -> Result<StepOutcome, FileFailure> {
    if pending.cursor.is_none() {
        begin_cursor(format, token, pending)?;
    }
    let deadline = Instant::now() + NEXT_MAX_TIME;
    let total = pending.total_chunks;
    let expected_size = pending.size;

    let mut batch_bytes = 0u64;
    loop {
        let next_seq = pending
            .cursor
            .as_ref()
            .expect("游标已初始化")
            .next_seq;
        if next_seq >= total {
            break;
        }
        let plain = source::read_plain_chunk(worker, &pending.meta, next_seq, total)
            .map_err(|error| FileFailure::Photo(map_chunk_reason(&error)))?;
        let cursor = pending.cursor.as_mut().expect("游标已初始化");
        if cursor.processed.saturating_add(plain.len() as u64) > expected_size {
            return Err(FileFailure::Photo("decrypt-failed"));
        }
        cursor.hasher.update(&plain);
        match format {
            Format::Original => cursor
                .target
                .write_all(&plain)
                .map_err(|_| FileFailure::Photo("write-failed"))?,
            Format::VencMultiple => {
                let writer = cursor
                    .writer
                    .as_mut()
                    .ok_or_else(|| FileFailure::Fatal("容器写入器未初始化".to_string()))?;
                let frame = writer.write_chunk(&plain).map_err(venc_file_error)?;
                cursor
                    .target
                    .write_all(&frame)
                    .map_err(|_| FileFailure::Photo("write-failed"))?;
            }
            Format::VencSingle => {
                return Err(FileFailure::Fatal("单文件导出状态非法".to_string()))
            }
        }
        cursor.processed += plain.len() as u64;
        cursor.next_seq += 1;
        batch_bytes += plain.len() as u64;
        if batch_bytes >= NEXT_MAX_BYTES || Instant::now() >= deadline {
            break;
        }
    }

    let cursor = pending.cursor.as_ref().expect("游标已初始化");
    if cursor.next_seq < total {
        return Ok(StepOutcome::Progress {
            processed: cursor.processed,
        });
    }
    let processed = cursor.processed;
    let hash = cursor.hasher.finalize().to_hex().to_string();
    if processed != expected_size || hash != pending.meta.file_hash {
        return Err(FileFailure::Photo("decrypt-failed"));
    }

    if format == Format::VencMultiple {
        let cursor = pending.cursor.as_mut().expect("游标已初始化");
        if let (Some(input), Some(index)) = (catalog, category_index) {
            let category = input
                .categories
                .get(index as usize)
                .ok_or(FileFailure::Photo("pack-failed"))?;
            let per_file = PhotoCatalog {
                v: PHOTO_CATALOG_VERSION,
                categories: vec![category.clone()],
                assignments: vec![(hash.clone(), 0)],
            };
            let payload = per_file
                .to_json()
                .map_err(|_| FileFailure::Photo("pack-failed"))?;
            let writer = cursor
                .writer
                .as_mut()
                .ok_or_else(|| FileFailure::Fatal("容器写入器未初始化".to_string()))?;
            let frame = writer.write_catalog(&payload).map_err(venc_file_error)?;
            cursor
                .target
                .write_all(&frame)
                .map_err(|_| FileFailure::Photo("write-failed"))?;
        }
        let writer = cursor
            .writer
            .as_mut()
            .ok_or_else(|| FileFailure::Fatal("容器写入器未初始化".to_string()))?;
        let trailer = writer.finish().map_err(venc_file_error)?;
        cursor
            .target
            .write_all(&trailer)
            .map_err(|_| FileFailure::Photo("write-failed"))?;
    }

    let cursor = pending.cursor.take().expect("游标已初始化");
    let total_bytes = cursor
        .target
        .sync_and_close()
        .map_err(|_| FileFailure::Photo("write-failed"))?;
    Ok(StepOutcome::Done(total_bytes))
}

/// 首个 next：移入宿主目标，venc-multiple 先写容器前缀与媒体清单。
fn begin_cursor(
    format: Format,
    token: &str,
    pending: &mut PendingFile,
) -> Result<(), FileFailure> {
    let mut target = pending
        .target
        .take()
        .ok_or_else(|| FileFailure::Fatal("导出目标未就绪".to_string()))?;
    let mut writer = None;
    if format == Format::VencMultiple {
        let light = pending
            .light
            .as_ref()
            .ok_or_else(|| FileFailure::Fatal("导出清单未准备".to_string()))?;
        let (mut created, prefix) = VencWriter::new_media(token).map_err(venc_file_error)?;
        target
            .write_all(&prefix)
            .map_err(|_| FileFailure::Photo("write-failed"))?;
        let manifest = created
            .write_media_manifest(light)
            .map_err(venc_file_error)?;
        target
            .write_all(&manifest)
            .map_err(|_| FileFailure::Photo("write-failed"))?;
        writer = Some(created);
    }
    pending.cursor = Some(FileCursor {
        target,
        hasher: blake3::Hasher::new(),
        writer,
        next_seq: 0,
        processed: 0,
    });
    Ok(())
}

fn venc_file_error(err: VencError) -> FileFailure {
    match err {
        VencError::TooLarge => FileFailure::TooLarge,
        _ => FileFailure::Photo("pack-failed"),
    }
}

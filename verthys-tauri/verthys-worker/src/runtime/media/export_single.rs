/*
 * media/export_single.rs — venc-single 单容器写入策略
 *
 * 职责边界：单容器逐项有界写入、检查点回滚与收尾帧。
 * 不管理 job 生命周期、不创建目标、不决定文件名。
 *
 * 项内失败回滚：项开始时记录目标写入位置与容器写入器快照；任一块读取、
 * 解密、加密或写盘失败（含哈希不符）时截断到检查点并恢复写入器，记该项
 * 失败后继续下一项。截断失败视为任务级致命错误，不产出半成品。
 */

use std::time::Instant;

use crate::runtime::budget::{PB_PHOTO_MAX_BYTES, PB_VIDEO_MAX_BYTES};
use crate::runtime::protocol::Response;
use crate::runtime::worker::Worker;

use super::export_common::{
    display_name, error, event, map_chunk_reason, simple, venc_error, PhotoOutcome, OP_NEXT,
};
use super::export_file::build_media_manifest;
use super::export_state::{Job, SingleItem};
use super::export_stream::{NEXT_MAX_BYTES, NEXT_MAX_TIME};
use super::source::{self, read_meta};
use super::venc::VencError;

/// 首项/下一项的开始结果。
pub(super) enum StartResult {
    Started,
    ItemFailed(PhotoOutcome),
    /// 全部项已处理完成：收尾帧已写入并关闭目标。
    /// Response 体量远大于其它分支，装箱避免整枚举按最大变体占栈。
    Finished(Box<Response>),
    Venc(VencError),
    Fatal(String),
}

pub(super) enum SingleStep {
    Progress { processed: u64 },
    ItemOk { index: u32, name: String },
    ItemFailed {
        index: u32,
        name: String,
        reason: &'static str,
    },
    Venc(VencError),
    Fatal(String),
}

/// 开始下一项：读取元数据、写媒体清单帧并建立检查点。
pub(super) fn start_single_item(worker: &Worker, job: &mut Job) -> StartResult {
    if job.index >= job.ids.len() {
        return StartResult::Finished(Box::new(finish_single(job)));
    }
    let index = job.index;
    job.index += 1;
    let id = job.ids[index];

    let mut meta = match read_meta(worker, id) {
        Ok(meta) => meta,
        Err(_) => {
            return StartResult::ItemFailed(photo_failure(
                index,
                format!("照片 #{}", id),
                "data-missing",
            ))
        }
    };
    let name = display_name(&meta);
    if source::resolve_chunk_refs(worker, &mut meta).is_err() {
        return StartResult::ItemFailed(photo_failure(index, name, "data-missing"));
    }
    let max_bytes = if meta.is_video() {
        PB_VIDEO_MAX_BYTES
    } else {
        PB_PHOTO_MAX_BYTES
    };
    if meta.size == 0 || meta.size > max_bytes {
        return StartResult::ItemFailed(photo_failure(index, name, "data-missing"));
    }
    let total = match meta.chunk_total() {
        Ok(total) => total,
        Err(_) => return StartResult::ItemFailed(photo_failure(index, name, "data-missing")),
    };
    let manifest = match build_media_manifest(worker, &meta, total) {
        Ok(manifest) => manifest,
        Err(_) => return StartResult::ItemFailed(photo_failure(index, name, "pack-failed")),
    };

    let Some(container) = job.container.as_mut() else {
        return StartResult::Fatal("单文件容器未初始化".to_string());
    };
    let Some(target) = job.single_target.as_mut() else {
        return StartResult::Fatal("单文件导出目标未就绪".to_string());
    };
    let checkpoint_offset = target.position();
    let checkpoint_writer = container.clone();
    let frame = match container.write_media_manifest(&manifest) {
        Ok(frame) => frame,
        Err(e) => return StartResult::Venc(e),
    };
    if let Err(e) = target.write_all(&frame) {
        return StartResult::Fatal(format!("写入单文件容器失败: {}", e));
    }

    job.single_item = Some(SingleItem {
        id,
        file_index: index as u32,
        name,
        meta,
        total_chunks: total,
        hasher: blake3::Hasher::new(),
        next_seq: 0,
        processed: 0,
        checkpoint_offset,
        checkpoint_writer,
    });
    StartResult::Started
}

/// 有界推进一步当前项。
pub(super) fn step_single_item(worker: &Worker, job: &mut Job) -> SingleStep {
    let deadline = Instant::now() + NEXT_MAX_TIME;
    let mut batch_bytes = 0u64;
    loop {
        let (next_seq, total, processed, expected_size) = {
            let Some(item) = job.single_item.as_ref() else {
                return SingleStep::Fatal("单文件导出状态非法".to_string());
            };
            (item.next_seq, item.total_chunks, item.processed, item.meta.size)
        };
        if next_seq >= total {
            break;
        }
        let plain = {
            let Some(item) = job.single_item.as_ref() else {
                return SingleStep::Fatal("单文件导出状态非法".to_string());
            };
            match source::read_plain_chunk(worker, &item.meta, next_seq, total) {
                Ok(plain) => plain,
                Err(error) => {
                    return rollback_and_fail(job, map_chunk_reason(&error));
                }
            }
        };
        if processed.saturating_add(plain.len() as u64) > expected_size {
            return rollback_and_fail(job, "decrypt-failed");
        }
        let write_error = {
            let Some(item) = job.single_item.as_mut() else {
                return SingleStep::Fatal("单文件导出状态非法".to_string());
            };
            item.hasher.update(&plain);
            let Some(container) = job.container.as_mut() else {
                return SingleStep::Fatal("单文件容器未初始化".to_string());
            };
            match container.write_chunk(&plain) {
                Ok(frame) => {
                    let Some(target) = job.single_target.as_mut() else {
                        return SingleStep::Fatal("单文件导出目标未就绪".to_string());
                    };
                    target.write_all(&frame).err()
                }
                Err(e) => {
                    return match e {
                        VencError::TooLarge => SingleStep::Venc(e),
                        _ => rollback_and_fail(job, "pack-failed"),
                    }
                }
            }
        };
        if write_error.is_some() {
            return rollback_and_fail(job, "write-failed");
        }
        let Some(item) = job.single_item.as_mut() else {
            return SingleStep::Fatal("单文件导出状态非法".to_string());
        };
        item.processed += plain.len() as u64;
        item.next_seq += 1;
        batch_bytes += plain.len() as u64;
        if batch_bytes >= NEXT_MAX_BYTES || Instant::now() >= deadline {
            break;
        }
    }

    let (processed, complete) = {
        let Some(item) = job.single_item.as_ref() else {
            return SingleStep::Fatal("单文件导出状态非法".to_string());
        };
        (item.processed, item.next_seq >= item.total_chunks)
    };
    if !complete {
        return SingleStep::Progress { processed };
    }
    let hash = {
        let Some(item) = job.single_item.as_ref() else {
            return SingleStep::Fatal("单文件导出状态非法".to_string());
        };
        item.hasher.finalize().to_hex().to_string()
    };
    let Some(item) = job.single_item.as_ref() else {
        return SingleStep::Fatal("单文件导出状态非法".to_string());
    };
    if processed != item.meta.size || hash != item.meta.file_hash {
        return rollback_and_fail(job, "decrypt-failed");
    }

    let Some(item) = job.single_item.take() else {
        return SingleStep::Fatal("单文件导出状态非法".to_string());
    };
    if let Some(category_index) = job.catalog_index_by_id.get(&item.id).copied() {
        job.catalog_exported
            .push((item.meta.file_hash.clone(), category_index));
    }
    job.single_any_ok = true;
    SingleStep::ItemOk {
        index: item.file_index,
        name: item.name,
    }
}

/// 截断到项检查点并恢复容器状态；截断失败升级为任务级致命错误。
fn rollback_and_fail(job: &mut Job, reason: &'static str) -> SingleStep {
    let Some(item) = job.single_item.take() else {
        return SingleStep::Fatal("单文件导出状态非法".to_string());
    };
    let Some(target) = job.single_target.as_mut() else {
        return SingleStep::Fatal("单文件导出目标未就绪".to_string());
    };
    if let Err(message) = target.truncate(item.checkpoint_offset) {
        return SingleStep::Fatal(format!("单文件容器截断失败: {}", message));
    }
    job.container = Some(item.checkpoint_writer);
    SingleStep::ItemFailed {
        index: item.file_index,
        name: item.name,
        reason,
    }
}

/// 全部项处理完成后写分类帧与尾部帧，并同步关闭容器目标。
pub(super) fn finish_single(job: &mut Job) -> Response {
    if !job.single_any_ok {
        return error(OP_NEXT, "没有可导出的照片");
    }
    let mut container = match job.container.take() {
        Some(container) => container,
        None => return error(OP_NEXT, "单文件容器未初始化"),
    };
    let catalog_frame = if let Some(input) = job.catalog.as_ref() {
        let catalog = input.to_catalog(std::mem::take(&mut job.catalog_exported));
        let payload = match catalog.to_json() {
            Ok(payload) => payload,
            Err(message) => {
                job.fatal = Some(message.clone());
                return error(OP_NEXT, &message);
            }
        };
        match container.write_catalog(&payload) {
            Ok(frame) => Some(frame),
            Err(e) => {
                job.fatal = Some("单文件容器分类帧写入失败".to_string());
                return venc_error(OP_NEXT, e);
            }
        }
    } else {
        None
    };
    let trailer = match container.finish() {
        Ok(trailer) => trailer,
        Err(e) => return venc_error(OP_NEXT, e),
    };
    let mut bytes = Vec::new();
    if let Some(frame) = catalog_frame {
        bytes.extend_from_slice(&frame);
    }
    bytes.extend_from_slice(&trailer);

    let Some(mut target) = job.single_target.take() else {
        job.fatal = Some("单文件导出目标未就绪".to_string());
        return error(OP_NEXT, "单文件导出目标未就绪");
    };
    if let Err(e) = target.write_all(&bytes) {
        job.fatal = Some(format!("写入单文件容器失败: {}", e));
        return error(OP_NEXT, "写入单文件容器失败");
    }
    let total = match target.sync_and_close() {
        Ok(total) => total,
        Err(e) => {
            job.fatal = Some(e.clone());
            return error(OP_NEXT, &e);
        }
    };
    job.finished = true;
    let mut payload = simple("file_end");
    payload.file_index = Some(0);
    payload.file_ok = Some(true);
    payload.total_bytes = Some(total);
    event(OP_NEXT, payload)
}

fn photo_failure(index: usize, name: String, reason: &'static str) -> PhotoOutcome {
    PhotoOutcome {
        index: index as u32,
        name,
        status: "failed",
        reason: Some(reason),
    }
}



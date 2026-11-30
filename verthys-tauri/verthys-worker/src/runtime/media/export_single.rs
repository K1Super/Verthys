/*
 * media/export_single.rs — venc-single 单容器写入策略
 *
 * 职责边界：逐张校验照片并在校验通过后写入共享容器、写分类帧与尾部帧。
 * 不管理 job 生命周期、不创建目标、不决定文件名。
 *
 * 失败照片不向容器写入任何字节：先在容器副本上产出当前照片的帧并计算
 * BLAKE3，通过后才写真实容器。
 */

use crate::runtime::budget::PB_PHOTO_MAX_BYTES;
use crate::runtime::protocol::Response;
use crate::runtime::worker::Worker;

use super::export_common::{
    display_name, error, event, map_chunk_reason, simple, venc_error, OP_NEXT,
};
use super::export_state::Job;
use super::source::{self, read_meta};
use super::venc::{LightMeta, VencError, VENC_FRAME_OVERHEAD};

pub(super) enum SingleFailure {
    Photo(&'static str, String),
    TooLarge,
    Fatal(String),
}

/// 校验并写入一张照片；校验失败时不向容器写入任何字节。
pub(super) fn write_single_photo(
    worker: &Worker,
    job: &mut Job,
    index: usize,
) -> Result<String, SingleFailure> {
    let id = job.ids[index];
    let mut meta = match read_meta(worker, id) {
        Ok(meta) => meta,
        Err(_) => {
            return Err(SingleFailure::Photo(
                "data-missing",
                format!("照片 #{}", id),
            ))
        }
    };
    let name = display_name(&meta);
    if source::resolve_chunk_refs(worker, &mut meta).is_err() {
        return Err(SingleFailure::Photo("data-missing", name));
    }
    if meta.size == 0 || meta.size > PB_PHOTO_MAX_BYTES {
        return Err(SingleFailure::Photo("data-missing", name));
    }
    let total = match meta.chunk_total() {
        Ok(total) => total,
        Err(_) => return Err(SingleFailure::Photo("data-missing", name)),
    };
    let thumb_b64 = if meta.thumb_b64.is_empty() {
        source::load_thumb_b64(worker, &meta)
            .ok()
            .flatten()
            .unwrap_or_default()
    } else {
        meta.thumb_b64.clone()
    };
    let light = LightMeta {
        name: meta.name.clone(),
        mime: meta.mime.clone(),
        size: meta.size,
        thumb_b64,
        file_hash: meta.file_hash.clone(),
        created_at: meta.created_at,
        chunk_count: total,
    };
    if light.validate().is_err() {
        return Err(SingleFailure::Photo("pack-failed", name));
    }

    let mut tentative = match job.container.as_ref() {
        Some(container) => container.clone(),
        None => return Err(SingleFailure::Fatal("单文件容器未初始化".to_string())),
    };
    let mut frames = match tentative.write_manifest(&light) {
        Ok(frame) => frame,
        Err(e) => return Err(single_pack_error(e, name)),
    };
    /* 为整张照片的密文帧预留容量（清单帧已在 frames 内），避免 Vec 扩容
     * 复制把峰值放大到 2–3×。 */
    let reserve =
        (meta.size as usize).saturating_add((total as usize).saturating_mul(VENC_FRAME_OVERHEAD));
    frames.reserve(reserve);
    let mut hasher = blake3::Hasher::new();
    let mut pack_error: Option<VencError> = None;
    let written = source::for_each_plain_chunk(worker, &mut meta, |_seq, plain| {
        hasher.update(plain);
        match tentative.write_chunk(plain) {
            Ok(frame) => {
                frames.extend_from_slice(&frame);
                Ok(())
            }
            Err(e) => {
                pack_error = Some(e);
                Err("pack".to_string())
            }
        }
    });
    if let Some(err) = pack_error {
        return Err(single_pack_error(err, name));
    }
    let written = match written {
        Ok(written) => written,
        Err(e) => return Err(SingleFailure::Photo(map_chunk_reason(&e), name)),
    };
    if written != meta.size || hasher.finalize().to_hex().to_string() != meta.file_hash {
        return Err(SingleFailure::Photo("decrypt-failed", name));
    }

    let Some(target) = job.single_target.as_mut() else {
        return Err(SingleFailure::Fatal("单文件导出目标未就绪".to_string()));
    };
    if let Err(e) = target.write_all(&frames) {
        return Err(SingleFailure::Fatal(format!("写入单文件容器失败: {}", e)));
    }
    job.container = Some(tentative);
    if let Some(category_index) = job.catalog_index_by_id.get(&id).copied() {
        job.catalog_exported
            .push((meta.file_hash.clone(), category_index));
    }
    job.single_any_ok = true;
    Ok(name)
}

/// 全部照片处理完成后写分类帧与尾部帧，并同步关闭容器目标。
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

fn single_pack_error(err: VencError, name: String) -> SingleFailure {
    match err {
        VencError::TooLarge => SingleFailure::TooLarge,
        _ => SingleFailure::Photo("pack-failed", name),
    }
}

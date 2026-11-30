/*
 * media/restore/next — 还原 job 生命周期与块推进
 *
 * 单一职责：begin/next/cancel/end、清单与块帧推进、分块重封装。
 * 不负责：预览扫描（inspect）、单张收尾落库（finish）。
 */

use std::fs::File;
use std::io::BufReader;
use std::time::Instant;

use zeroize::Zeroizing;

use crate::runtime::module_keys;
use crate::runtime::path_grants;
use crate::runtime::protocol::{Request, Response};
use crate::runtime::worker::Worker;

use super::super::catalog::{self, PhotoCatalog};
use super::super::venc::{LightMeta, MediaLightMeta, VencError, VencFrame, VencReader};
use super::super::{mime, staged};
use super::{
    chunk_key, error, lock_jobs, next_payload, parsed_entry_key, photo_response, prune_stale,
    venc_message, Job, RestorePhoto, CHUNK_BYTES, MAX_RESTORE_JOBS, MIN_TOKEN_LENGTH,
    OP_BEGIN, OP_NEXT,
};

pub(crate) fn handle_begin(req: &Request) -> Response {
    let job_id = req.job_id.trim();
    if job_id.is_empty() {
        return error(OP_BEGIN, "job_id 不能为空");
    }
    if req.path.is_empty() {
        return error(OP_BEGIN, "备份路径为空");
    }
    if !path_grants::job_contains_for("photo_restore", job_id, &req.path) {
        return error(OP_BEGIN, "路径未授权或授权已过期");
    }
    let token = req.token.trim();
    if token.len() < MIN_TOKEN_LENGTH {
        return error(OP_BEGIN, "令牌格式不正确");
    }
    for hash in &req.expected_hashes {
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return error(OP_BEGIN, "预览清单哈希非法");
        }
    }
    let expected_catalog_hash = req.expected_catalog_hash.trim().to_string();
    if !expected_catalog_hash.is_empty()
        && (expected_catalog_hash.len() != 64
            || !expected_catalog_hash.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return error(OP_BEGIN, "预览分类指纹非法");
    }
    let file = match File::open(&req.path) {
        Ok(f) => f,
        Err(_) => return error(OP_BEGIN, "无法打开备份文件"),
    };
    let total_bytes = match file.metadata() {
        Ok(m) => m.len(),
        Err(_) => return error(OP_BEGIN, "无法读取备份文件属性"),
    };
    let reader = match VencReader::open(BufReader::new(file), total_bytes, token) {
        Ok(r) => r,
        Err(e) => return error(OP_BEGIN, &venc_message(e)),
    };

    let mut jobs = lock_jobs();
    prune_stale(&mut jobs);
    if jobs.len() >= MAX_RESTORE_JOBS {
        return error(OP_BEGIN, "并发还原 job 已达上限");
    }
    if jobs.contains_key(job_id) {
        return error(OP_BEGIN, "job 已存在");
    }
    staged::clear(job_id);
    jobs.insert(
        job_id.to_string(),
        Job {
            reader,
            expected_hashes: req.expected_hashes.clone(),
            expected_catalog_hash: if expected_catalog_hash.is_empty() {
                None
            } else {
                Some(expected_catalog_hash)
            },
            catalog_payload: None,
            catalog_hash: None,
            catalog_warning: None,
            photo_index: 0,
            current: None,
            skip_current: false,
            awaiting_finish: false,
            cancelled: false,
            finished: false,
            last_touch: Instant::now(),
        },
    );
    Response::ok(OP_BEGIN)
}

pub(crate) fn handle_next(worker: &Worker, req: &Request) -> Response {
    let mut jobs = lock_jobs();
    prune_stale(&mut jobs);
    let Some(job) = jobs.get_mut(&req.job_id) else {
        return error(OP_NEXT, "job 不存在或已结束");
    };
    job.last_touch = Instant::now();

    if job.cancelled {
        return photo_response(OP_NEXT, next_payload("cancelled"));
    }
    if job.finished {
        return photo_response(OP_NEXT, next_payload("done"));
    }
    if job.awaiting_finish {
        return error(OP_NEXT, "上一张照片尚未收尾");
    }
    /* 跳过当前项：释放已暂存密文，后续块只消费不封装，避免暂存触顶
     * 把单项目失败升级为整任务失败。 */
    if req.skip_current && !job.skip_current {
        job.skip_current = true;
        staged::clear(&req.job_id);
    }

    if job.current.is_some() {
        return read_chunk(worker, &req.job_id, job);
    }

    let frame = loop {
        let frame = match job.reader.next_frame() {
            Ok(frame) => frame,
            Err(e) => return error(OP_NEXT, &venc_message(e)),
        };
        match frame {
            Some(VencFrame::Catalog(payload)) => {
                if job.photo_index == 0 {
                    return error(OP_NEXT, "分类帧出现在照片清单之前");
                }
                let digest = catalog::catalog_hash(&payload);
                match job.expected_catalog_hash.as_deref() {
                    Some(expected) if expected.eq_ignore_ascii_case(&digest) => {}
                    Some(_) | None => {
                        return error(
                            OP_NEXT,
                            "备份文件在预览后已变更，请重新选择文件",
                        )
                    }
                }
                job.catalog_warning = PhotoCatalog::from_json(&payload)
                    .err()
                    .map(|message| format!("分类清单不可用（{}），导入时将跳过分类", message));
                job.catalog_payload = Some(payload);
                job.catalog_hash = Some(digest);
            }
            other => break other,
        }
    };
    match frame {
        Some(VencFrame::Manifest(meta)) => {
            start_photo(job, &req.job_id, legacy_media_meta(meta))
        }
        Some(VencFrame::MediaManifest(meta)) => start_photo(job, &req.job_id, meta),
        Some(VencFrame::Chunk(_)) | Some(VencFrame::ChunkSkipped) => {
            error(OP_NEXT, "块帧先于清单帧出现")
        }
        Some(VencFrame::Trailer {
            frame_count,
            body_bytes,
        }) => {
            if job.reader.verify_trailer(frame_count, body_bytes).is_err() {
                return error(OP_NEXT, &venc_message(VencError::Corrupt));
            }
            // 尾部帧后不得再有字节（与解析器/前端容器契约一致）
            match job.reader.next_frame() {
                Ok(None) => {}
                Ok(Some(_)) => return error(OP_NEXT, &venc_message(VencError::Corrupt)),
                Err(e) => return error(OP_NEXT, &venc_message(e)),
            }
            if !job.expected_hashes.is_empty()
                && job.photo_index as usize != job.expected_hashes.len()
            {
                return error(OP_NEXT, "容器照片数量与预览结果不一致");
            }
            if job.photo_index == 0 {
                return error(OP_NEXT, "容器内无照片");
            }
            if job.expected_catalog_hash.is_some() && job.catalog_payload.is_none() {
                return error(OP_NEXT, "备份文件在预览后已变更，请重新选择文件");
            }
            let (catalog_json, catalog_warning) = match job.catalog_payload.as_deref() {
                Some(payload) => match PhotoCatalog::from_json(payload) {
                    Ok(parsed) => match serde_json::to_string(&parsed) {
                        Ok(json) => (Some(json), None),
                        Err(_) => (
                            None,
                            Some("分类清单序列化失败，导入时已跳过分类".to_string()),
                        ),
                    },
                    Err(message) => (
                        None,
                        Some(format!("分类清单不可用（{}），导入时已跳过分类", message)),
                    ),
                },
                None => (None, job.catalog_warning.clone()),
            };
            job.finished = true;
            let mut resp = photo_response(OP_NEXT, next_payload("done"));
            resp.photo_catalog = catalog_json;
            resp.photo_catalog_hash = job.catalog_hash.clone();
            resp.photo_catalog_warning = catalog_warning;
            resp
        }
        Some(VencFrame::Catalog(_)) => unreachable!("分类帧已在读取循环内消费"),
        None => error(OP_NEXT, "缺少尾部校验帧"),
    }
}

/// 新旧版本清单统一为媒体清单：v3/v4 按图片语义补齐媒体字段。
fn legacy_media_meta(meta: LightMeta) -> MediaLightMeta {
    MediaLightMeta {
        name: meta.name,
        mime: meta.mime,
        size: meta.size,
        thumb_b64: meta.thumb_b64,
        file_hash: meta.file_hash,
        created_at: meta.created_at,
        chunk_count: meta.chunk_count,
        media_kind: "image".to_string(),
        duration_ms: 0,
        width: 0,
        height: 0,
        codec: String::new(),
        chunk_size: 0,
    }
}

/// 开始一项还原：校验预览哈希对应关系并返回清单事件。
fn start_photo(job: &mut Job, job_id: &str, meta: MediaLightMeta) -> Response {
    if job.catalog_payload.is_some() {
        return error(OP_NEXT, "分类帧之后不得再出现照片");
    }
    if let Some(expected) = job.expected_hashes.get(job.photo_index as usize) {
        if meta.file_hash != *expected {
            return error(OP_NEXT, "备份文件在预览后已变更，请重新选择文件");
        }
    } else if !job.expected_hashes.is_empty() {
        return error(OP_NEXT, "容器照片数量与预览结果不一致");
    }
    /* 新照片开始：上一张已收尾，残留暂存必须释放。 */
    staged::clear(job_id);
    job.skip_current = false;
    let entry_key = parsed_entry_key(&meta.file_hash);
    let blob = if mime::is_animated_candidate(&meta.mime) {
        Some(Zeroizing::new(Vec::new()))
    } else {
        None
    };
    let photo = RestorePhoto {
        entry_key,
        next_chunk: 0,
        chunk_hashes: Vec::with_capacity(meta.chunk_count as usize),
        hasher: blake3::Hasher::new(),
        size: 0,
        blob,
        index_ref: None,
        meta,
    };
    let mut payload = next_payload("photo");
    payload.file_index = Some(job.photo_index);
    payload.file_name = Some(photo.meta.name.clone());
    payload.mime = Some(photo.meta.mime.clone());
    payload.size = Some(photo.meta.size);
    payload.file_hash = Some(photo.meta.file_hash.clone());
    payload.entry_key = Some(photo.entry_key.clone());
    payload.chunk_total = Some(photo.meta.chunk_count);
    payload.thumb_b64 = Some(photo.meta.thumb_b64.clone());
    payload.created_at = Some(photo.meta.created_at);
    payload.media_kind = Some(photo.meta.media_kind.clone());
    payload.duration_ms = Some(photo.meta.duration_ms);
    payload.total_bytes = Some(photo.meta.size);
    job.current = Some(photo);
    job.photo_index += 1;
    photo_response(OP_NEXT, payload)
}

/// 视频块长必须与清单声明的 chunkSize 完全一致（末块取余量）；
/// 图片保持既有“单块不超过 CHUNK_BYTES + 总字节校验”的兼容口径。
fn expected_chunk_len(meta: &MediaLightMeta, seq: u32) -> Result<Option<u64>, String> {
    if meta.chunk_size == 0 {
        return Ok(None);
    }
    let full_chunks = meta.chunk_count as u64;
    let last = meta
        .size
        .checked_sub(full_chunks.saturating_sub(1).saturating_mul(meta.chunk_size))
        .ok_or_else(|| "视频块长与清单声明不一致".to_string())?;
    if last == 0 || last > meta.chunk_size {
        return Err("视频块长与清单声明不一致".to_string());
    }
    Ok(Some(if (seq as u64) + 1 < full_chunks {
        meta.chunk_size
    } else {
        last
    }))
}

fn read_chunk(worker: &Worker, job_id: &str, job: &mut Job) -> Response {
    let mut photo = job.current.take().expect("current 已确认存在");
    let frame = match job.reader.next_frame() {
        Ok(frame) => frame,
        Err(e) => return error(OP_NEXT, &venc_message(e)),
    };
    let Some(VencFrame::Chunk(plain)) = frame else {
        return error(OP_NEXT, "照片块数少于清单声明");
    };
    let seq = photo.next_chunk;
    if seq >= photo.meta.chunk_count {
        return error(OP_NEXT, "照片块数超过清单声明");
    }
    if plain.is_empty() {
        return error(OP_NEXT, "照片块长度非法");
    }
    match expected_chunk_len(&photo.meta, seq) {
        Ok(None) => {
            if plain.len() > CHUNK_BYTES {
                return error(OP_NEXT, "照片块长度非法");
            }
        }
        Ok(Some(expected)) => {
            if plain.len() as u64 != expected {
                return error(OP_NEXT, "照片块长度与清单声明不一致");
            }
        }
        Err(message) => return error(OP_NEXT, &message),
    }
    /* 跳过项：帧仍完整认证，但不封装、不暂存，宿主也不会有对应块引用。 */
    if job.skip_current {
        photo.next_chunk += 1;
        if photo.next_chunk >= photo.meta.chunk_count {
            job.awaiting_finish = true;
        }
        let mut payload = next_payload("chunk");
        payload.file_index = Some(job.photo_index.saturating_sub(1));
        payload.file_name = Some(photo.meta.name.clone());
        payload.chunk_index = Some(seq);
        payload.chunk_total = Some(photo.meta.chunk_count);
        payload.chunk_staged = Some(false);
        payload.media_kind = Some(photo.meta.media_kind.clone());
        job.current = Some(photo);
        return photo_response(OP_NEXT, payload);
    }

    let sealed = match module_keys::seal_photo_chunk(
        worker,
        &photo.meta.file_hash,
        seq,
        photo.meta.chunk_count,
        &plain,
    ) {
        Ok(v) => v,
        Err(e) => return error(OP_NEXT, &format!("加密照片块失败: {:?}", e)),
    };
    let chunk_hash = blake3::hash(&sealed).to_hex().to_string();
    let chunk_key_value = chunk_key(&photo.entry_key, seq);
    if let Err(e) = staged::stage(
        job_id,
        &chunk_key_value,
        chunk_hash.clone(),
        Zeroizing::new(sealed),
    ) {
        job.current = Some(photo);
        return error(OP_NEXT, &e);
    }
    photo.hasher.update(&plain);
    photo.size = photo.size.saturating_add(plain.len() as u64);
    if photo.size > photo.meta.size {
        return error(OP_NEXT, "照片明文字节超过清单声明");
    }
    if let Some(blob) = photo.blob.as_mut() {
        blob.extend_from_slice(&plain);
    }
    photo.chunk_hashes.push(chunk_hash.clone());
    photo.next_chunk += 1;

    let mut payload = next_payload("chunk");
    payload.file_index = Some(job.photo_index.saturating_sub(1));
    payload.file_name = Some(photo.meta.name.clone());
    payload.chunk_index = Some(seq);
    payload.chunk_total = Some(photo.meta.chunk_count);
    payload.chunk_key = Some(chunk_key_value);
    payload.chunk_staged = Some(true);
    payload.chunk_hash = Some(chunk_hash);
    payload.media_kind = Some(photo.meta.media_kind.clone());
    payload.processed_bytes = Some(photo.size);
    payload.total_bytes = Some(photo.meta.size);

    if photo.next_chunk >= photo.meta.chunk_count {
        job.awaiting_finish = true;
    }
    job.current = Some(photo);
    photo_response(OP_NEXT, payload)
}

pub(crate) fn handle_cancel(req: &Request) -> Response {
    let mut jobs = lock_jobs();
    if let Some(job) = jobs.get_mut(&req.job_id) {
        job.cancelled = true;
        job.current = None;
    }
    staged::clear(&req.job_id);
    Response::ok("photo_restore_job_cancel")
}

pub(crate) fn handle_end(req: &Request) -> Response {
    lock_jobs().remove(&req.job_id);
    staged::clear(&req.job_id);
    path_grants::revoke_job(&req.job_id);
    Response::ok("photo_restore_job_end")
}

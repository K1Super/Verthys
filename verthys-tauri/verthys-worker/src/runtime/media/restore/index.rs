/*
 * media/restore/index — 还原视频媒体索引阶段
 *
 * 单一职责：块引用/哈希校验后封装媒体索引（{ids,hashes}）并放入暂存区。
 * 不负责：容器读取、数据块重封装与 meta 收尾；两阶段落库语义与导入一致。
 */

use zeroize::Zeroizing;

use crate::runtime::module_keys;
use crate::runtime::protocol::{MediaIndexPayload, Request, Response};
use crate::runtime::worker::Worker;

use super::super::import::{build_index_payload, media_index_key};
use super::super::staged;
use super::{error, lock_jobs, RestoreIndexRef, OP_INDEX};

/// 索引阶段：宿主提交完数据块后调用，返回索引暂存引用。
pub(crate) fn handle_index(worker: &Worker, req: &Request) -> Response {
    let mut jobs = lock_jobs();
    let Some(job) = jobs.get_mut(&req.job_id) else {
        return error(OP_INDEX, "job 不存在或已结束");
    };
    job.last_touch = std::time::Instant::now();
    let Some(photo) = job.current.as_mut() else {
        return error(OP_INDEX, "当前没有待索引的照片");
    };
    if photo.meta.media_kind != "video" {
        return error(OP_INDEX, "仅视频需要媒体索引");
    }
    if photo.next_chunk < photo.meta.chunk_count
        || photo.chunk_hashes.len() != photo.meta.chunk_count as usize
    {
        return error(OP_INDEX, "照片分块尚未完成");
    }
    if req.chunk_ids.len() != photo.meta.chunk_count as usize {
        return error(OP_INDEX, "块记录数与该照片块数不一致");
    }

    /* 幂等：宿主超时重试返回同一暂存引用；块 ID 变化说明宿主状态错乱。 */
    if let Some(existing) = photo.index_ref.as_ref() {
        if existing.chunk_ids != req.chunk_ids {
            return error(OP_INDEX, "索引块引用与首次提交不一致");
        }
        return index_response(MediaIndexPayload {
            chunk_key: existing.chunk_key.clone(),
            chunk_hash: existing.chunk_hash.clone(),
        });
    }

    let payload = match build_index_payload(&req.chunk_ids, &photo.chunk_hashes) {
        Ok(payload) => payload,
        Err(message) => return error(OP_INDEX, &message),
    };
    let sealed = match module_keys::seal_photo_record(worker, "chunkset", &payload) {
        Ok(sealed) => sealed,
        Err(e) => return error(OP_INDEX, &format!("加密媒体索引失败: {:?}", e)),
    };
    let chunk_hash = blake3::hash(&sealed).to_hex().to_string();
    let chunk_key = media_index_key(&photo.entry_key);
    if let Err(e) = staged::stage(
        &req.job_id,
        &chunk_key,
        chunk_hash.clone(),
        Zeroizing::new(sealed),
    ) {
        return error(OP_INDEX, &e);
    }
    photo.index_ref = Some(RestoreIndexRef {
        chunk_ids: req.chunk_ids.clone(),
        chunk_key: chunk_key.clone(),
        chunk_hash: chunk_hash.clone(),
    });

    index_response(MediaIndexPayload {
        chunk_key,
        chunk_hash,
    })
}

fn index_response(payload: MediaIndexPayload) -> Response {
    let mut resp = Response::ok(OP_INDEX);
    resp.photo_index = Some(payload);
    resp
}

/*
 * media/import/index — 视频媒体索引阶段
 *
 * 单一职责：校验数据块引用、封装媒体索引（{ids,hashes}）并放入暂存区。
 * 不负责：数据块读取与封装（job/photo）、meta 封装（finish）、job 推进。
 *
 * 索引与数据块分两阶段落库：worker 只持有暂存密文引用，宿主把索引作为
 * 块集记录上传后得到记录 ID，再随 finish 回传，meta 只承载该 ID。
 */

use serde::Serialize;
use zeroize::Zeroizing;

use crate::runtime::budget::PB_MEDIA_INDEX_PLAIN_MAX_BYTES;
use crate::runtime::module_keys;
use crate::runtime::protocol::{MediaIndexPayload, Request, Response};
use crate::runtime::worker::Worker;

use super::super::staged;
use super::job::{error, lock_jobs, MediaIndexRef};
use super::keys::media_index_key;

/// 索引阶段：宿主提交完数据块后调用，返回索引暂存引用。
pub(crate) fn handle_index(worker: &Worker, req: &Request) -> Response {
    const OP: &str = "photo_import_job_index";
    let mut jobs = lock_jobs();
    let Some(job) = jobs.get_mut(&req.job_id) else {
        return error(OP, "job 不存在或已结束");
    };
    let job_id = job.job_id.clone();
    let Some(cursor) = job.current.as_mut() else {
        return error(OP, "没有待索引的文件");
    };
    if cursor.media_kind != "video" {
        return error(OP, "仅视频需要媒体索引");
    }
    if cursor.next_chunk < cursor.total_chunks
        || cursor.chunk_hashes.len() != cursor.total_chunks as usize
    {
        return error(OP, "文件分块尚未完成");
    }
    if req.chunk_ids.len() != cursor.total_chunks as usize {
        return error(OP, "块记录数与该文件块数不一致");
    }

    /* 幂等：宿主超时重试返回同一暂存引用，不重复封装与暂存；
     * 块 ID 与首次提交不一致说明宿主状态错乱，显式拒绝。 */
    if let Some(existing) = cursor.index_ref.as_ref() {
        if existing.chunk_ids != req.chunk_ids {
            return error(OP, "索引块引用与首次提交不一致");
        }
        let mut resp = Response::ok(OP);
        resp.photo_index = Some(MediaIndexPayload {
            chunk_key: existing.chunk_key.clone(),
            chunk_hash: existing.chunk_hash.clone(),
        });
        return resp;
    }

    let payload = match build_index_payload(&req.chunk_ids, &cursor.chunk_hashes) {
        Ok(payload) => payload,
        Err(e) => return error(OP, &e),
    };
    let sealed = match module_keys::seal_photo_record(worker, "chunkset", &payload) {
        Ok(sealed) => sealed,
        Err(e) => return error(OP, &format!("加密媒体索引失败: {:?}", e)),
    };
    let chunk_hash = blake3::hash(&sealed).to_hex().to_string();
    let chunk_key = media_index_key(&cursor.entry_key);
    if let Err(e) = staged::stage(
        &job_id,
        &chunk_key,
        chunk_hash.clone(),
        Zeroizing::new(sealed),
    ) {
        return error(OP, &e);
    }
    cursor.index_ref = Some(MediaIndexRef {
        chunk_ids: req.chunk_ids.clone(),
        chunk_key: chunk_key.clone(),
        chunk_hash: chunk_hash.clone(),
    });

    let mut resp = Response::ok(OP);
    resp.photo_index = Some(MediaIndexPayload {
        chunk_key,
        chunk_hash,
    });
    resp
}

#[derive(Serialize)]
struct MediaIndexOut<'a> {
    ids: &'a [u64],
    hashes: &'a [String],
}

/// 构造索引明文：项数与哈希一一对应，ID 与哈希格式在序列化前校验。
///
/// 导入与还原共用同一索引结构，避免两处实现漂移。
pub(crate) fn build_index_payload(
    ids: &[u64],
    hashes: &[String],
) -> Result<Zeroizing<Vec<u8>>, String> {
    if ids.is_empty() || ids.len() != hashes.len() {
        return Err("媒体索引项数不一致".to_string());
    }
    if ids.contains(&0) {
        return Err("媒体索引包含未分配块".to_string());
    }
    if hashes.iter().any(|hash| hash.len() != 64) {
        return Err("媒体索引块哈希非法".to_string());
    }
    let payload = serde_json::to_vec(&MediaIndexOut { ids, hashes })
        .map_err(|e| format!("序列化媒体索引失败: {}", e))?;
    if payload.len() as u64 > PB_MEDIA_INDEX_PLAIN_MAX_BYTES {
        return Err("媒体索引超出上限".to_string());
    }
    Ok(Zeroizing::new(payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_keeps_ids_and_hashes_aligned() {
        let ids = vec![7, 8];
        let hashes = vec!["a".repeat(64), "b".repeat(64)];
        let payload = build_index_payload(&ids, &hashes).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(value["ids"], serde_json::json!([7, 8]));
        assert_eq!(value["hashes"].as_array().map(|v| v.len()), Some(2));
    }

    #[test]
    fn payload_rejects_malformed_input() {
        let hashes = vec!["a".repeat(64)];
        assert!(build_index_payload(&[], &[]).is_err());
        assert!(build_index_payload(&[1], &[]).is_err());
        assert!(build_index_payload(&[0], &hashes).is_err());
        assert!(build_index_payload(&[1], &["short".to_string()]).is_err());
    }

    #[test]
    fn full_video_index_stays_within_plain_budget() {
        let count = 2_048usize;
        let ids: Vec<u64> = (1..=count as u64).collect();
        let hashes: Vec<String> = (0..count).map(|_| "f".repeat(64)).collect();
        let payload = build_index_payload(&ids, &hashes).unwrap();
        assert!((payload.len() as u64) < PB_MEDIA_INDEX_PLAIN_MAX_BYTES);
    }
}

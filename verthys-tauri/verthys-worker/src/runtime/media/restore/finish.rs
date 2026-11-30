/*
 * media/restore/finish — 单张还原收尾
 *
 * 单一职责：块数/字节/哈希校验、动图探测与 meta 记录封装。
 * 不负责：容器预览、job 推进与块暂存。
 */

use serde::Serialize;
use zeroize::Zeroizing;

use crate::runtime::module_keys;
use crate::runtime::protocol::{base64_encode, MediaFinishPayload, Request, Response};
use crate::runtime::worker::Worker;

use super::super::{animated, staged};
use super::{error, finish_response, lock_jobs, OP_FINISH};

pub(crate) fn handle_finish(worker: &Worker, req: &Request) -> Response {
    let mut jobs = lock_jobs();
    let Some(job) = jobs.get_mut(&req.job_id) else {
        return error(OP_FINISH, "job 不存在或已结束");
    };
    if !job.awaiting_finish {
        return error(OP_FINISH, "当前没有待收尾的照片");
    }
    let Some(photo) = job.current.take() else {
        return error(OP_FINISH, "当前没有待收尾的照片");
    };
    if photo.next_chunk != photo.meta.chunk_count {
        return error(OP_FINISH, "照片块数不完整");
    }
    /* 本张收尾：暂存与幂等映射立即释放。 */
    staged::clear(&req.job_id);
    job.awaiting_finish = false;

    /* 跳过项（已存在/宿主侧失败）不参与字节与哈希校验：
     * 分块上传被跳过时未累计明文，校验必然失败。 */
    if req.skip_photo {
        return finish_response(MediaFinishPayload {
            meta_b64: String::new(),
            record_name: String::new(),
            preview_b64: None,
            preview_record_name: None,
            animated: None,
            file_hash: None,
        });
    }
    if photo.size != photo.meta.size {
        return error(OP_FINISH, "照片字节数与清单声明不一致");
    }
    let digest = photo.hasher.finalize().to_hex().to_string();
    if digest != photo.meta.file_hash {
        return error(OP_FINISH, "照片完整性校验失败");
    }

    if req.chunk_ids.len() != photo.meta.chunk_count as usize {
        return error(OP_FINISH, "块记录数与该照片块数不一致");
    }
    if req.chunk_ids.contains(&0) {
        return error(OP_FINISH, "存在未分配的块记录 ID");
    }

    let animated = photo
        .blob
        .as_deref()
        .and_then(|bytes| animated::detect_bytes(bytes, &photo.meta.mime).ok().flatten());

    /* 视频的逐块引用只存在于媒体索引记录；meta 只承载该记录 ID。
     * 图片保持既有内联引用布局，字段与序列化形状不变。 */
    let is_video = photo.meta.media_kind == "video";
    if is_video && req.chunk_set_id == 0 {
        return error(OP_FINISH, "视频缺少媒体索引记录");
    }
    let empty_ids: [u64; 0] = [];
    let empty_hashes: [String; 0] = [];
    let (chunk_ids, chunk_hashes): (&[u64], &[String]) = if is_video {
        (&empty_ids, &empty_hashes)
    } else {
        (&req.chunk_ids, &photo.chunk_hashes)
    };

    let meta = RestoreMetaOut {
        name: &photo.meta.name,
        mime: &photo.meta.mime,
        size: photo.meta.size,
        thumb_b64: &photo.meta.thumb_b64,
        chunk_ids,
        chunk_data_b64: Vec::new(),
        chunk_hashes,
        file_hash: &photo.meta.file_hash,
        entry_key: &photo.entry_key,
        created_at: photo.meta.created_at,
        animated,
        media_kind: is_video.then_some("video"),
        duration_ms: is_video.then_some(photo.meta.duration_ms),
        width: is_video.then_some(photo.meta.width),
        height: is_video.then_some(photo.meta.height),
        codec: is_video.then_some(photo.meta.codec.as_str()),
        chunk_size: is_video.then_some(photo.meta.chunk_size),
        chunk_count: is_video.then_some(photo.meta.chunk_count),
        chunk_set_id: is_video.then_some(req.chunk_set_id),
    };
    let meta_json = match serde_json::to_vec(&meta) {
        Ok(v) => Zeroizing::new(v),
        Err(e) => return error(OP_FINISH, &format!("序列化照片索引失败: {}", e)),
    };
    let sealed = match module_keys::seal_photo_meta(worker, &meta_json) {
        Ok(v) => v,
        Err(e) => return error(OP_FINISH, &format!("加密照片索引失败: {:?}", e)),
    };

    job.awaiting_finish = false;
    finish_response(MediaFinishPayload {
        meta_b64: base64_encode(&sealed),
        record_name: String::new(),
        preview_b64: None,
        preview_record_name: None,
        animated,
        file_hash: None,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RestoreMetaOut<'a> {
    name: &'a str,
    mime: &'a str,
    size: u64,
    thumb_b64: &'a str,
    chunk_ids: &'a [u64],
    chunk_data_b64: Vec<String>,
    chunk_hashes: &'a [String],
    file_hash: &'a str,
    entry_key: &'a str,
    created_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    animated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    media_kind: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    width: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    height: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    codec: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    chunk_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    chunk_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    chunk_set_id: Option<u64>,
}

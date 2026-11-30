/*
 * media/import/finish — 导入收尾与索引落库
 *
 * 单一职责：文件内容校验、meta 记录封装与收尾响应。
 * 不负责：job 推进、文件打开、键派生。
 */

use serde::Serialize;
use zeroize::Zeroizing;

use crate::runtime::module_keys;
use crate::runtime::protocol::{base64_encode, MediaFinishPayload, Request, Response};
use crate::runtime::worker::Worker;

use super::super::{preview, staged};
use super::job::{error, lock_jobs};
use super::keys::{meta_record_name, mtime_ms};

pub(crate) fn handle_finish(worker: &Worker, req: &Request) -> Response {
    const OP: &str = "photo_import_job_finish";
    let mut jobs = lock_jobs();
    let Some(job) = jobs.get_mut(&req.job_id) else {
        return error(OP, "job 不存在或已结束");
    };
    let Some(cursor) = job.current.take() else {
        return error(OP, "没有待收尾的文件");
    };
    if req.chunk_ids.len() != cursor.total_chunks as usize {
        return error(OP, "块记录数与该文件块数不一致");
    }
    if req.chunk_ids.contains(&0) {
        return error(OP, "存在未分配的块记录 ID");
    }
    let is_video = cursor.media_kind == "video";
    if is_video && req.chunk_set_id == 0 {
        return error(OP, "视频收尾缺少媒体索引");
    }
    if !is_video && req.chunk_set_id != 0 {
        return error(OP, "图片收尾不接受媒体索引");
    }

    let digest = cursor.verify_hasher.finalize().to_hex().to_string();
    /* 照片在打开时已整文件预哈希，收尾比对同一值；视频不预哈希，
     * 以大小与 mtime 证明分块期间源文件未被改写，内容哈希取单遍结果。 */
    let file_hash = if is_video {
        let unchanged = std::fs::metadata(&cursor.path)
            .map(|meta| meta.len() == cursor.size && mtime_ms(&meta) == cursor.mtime_ms)
            .unwrap_or(false);
        if !unchanged {
            return error(OP, "源文件在导入过程中发生变化，已拒绝收尾");
        }
        digest
    } else {
        if digest != cursor.file_hash {
            return error(OP, "源文件在导入过程中发生变化，已拒绝收尾");
        }
        cursor.file_hash.clone()
    };
    /* 收尾成功：本文件的暂存与幂等映射不再需要，立即释放内存。 */
    staged::clear(&req.job_id);

    /* 视频的逐块引用与哈希只存在于媒体索引记录；meta 只承载索引 ID。
     * 图片保持既有内联引用布局，字段与序列化形状不变。 */
    let empty_ids: [u64; 0] = [];
    let empty_hashes: [String; 0] = [];
    let (chunk_ids, chunk_hashes): (&[u64], &[String]) = if is_video {
        (&empty_ids, &empty_hashes)
    } else {
        (&req.chunk_ids, &cursor.chunk_hashes)
    };
    let meta = PhotoMetaOut {
        name: &cursor.name,
        mime: &cursor.mime,
        size: cursor.size,
        thumb_b64: &cursor.thumb_b64,
        chunk_ids,
        chunk_data_b64: Vec::new(),
        chunk_hashes,
        file_hash: &file_hash,
        entry_key: &cursor.entry_key,
        created_at: cursor.created_at,
        animated: cursor.animated,
        media_kind: is_video.then_some("video"),
        duration_ms: is_video.then_some(cursor.duration_ms),
        width: is_video.then_some(cursor.width),
        height: is_video.then_some(cursor.height),
        codec: is_video.then_some(cursor.codec.as_str()),
        chunk_size: is_video.then_some(cursor.chunk_size),
        chunk_count: is_video.then_some(cursor.total_chunks),
        chunk_set_id: is_video.then_some(req.chunk_set_id),
    };
    let meta_json = match serde_json::to_vec(&meta) {
        Ok(v) => Zeroizing::new(v),
        Err(e) => return error(OP, &format!("序列化照片索引失败: {}", e)),
    };
    let sealed = match module_keys::seal_photo_meta(worker, &meta_json) {
        Ok(v) => v,
        Err(e) => return error(OP, &format!("加密照片索引失败: {:?}", e)),
    };
    let record_name = match meta_record_name(&cursor.name) {
        Ok(name) => name,
        Err(e) => return error(OP, &e),
    };

    /* 视频随导入同批写入 1280px 预览（备份只携带 400px 封面，见 D11）；
     * 照片不使用该派生路径：首次查看时由读取 job 懒生成并回写。 */
    let preview = if is_video {
        let Some(jpeg) = cursor.preview_jpeg.as_deref() else {
            return error(OP, "视频预览缺失");
        };
        match build_video_preview(worker, jpeg, &file_hash, &cursor.entry_key) {
            Ok(value) => Some(value),
            Err(e) => return error(OP, &e),
        }
    } else {
        None
    };
    let (preview_b64, preview_record_name) = match preview {
        Some((data, name)) => (Some(data), Some(name)),
        None => (None, None),
    };

    let mut resp = Response::ok(OP);
    resp.photo_finish = Some(MediaFinishPayload {
        meta_b64: base64_encode(&sealed),
        record_name,
        preview_b64,
        preview_record_name,
        animated: None,
        file_hash: Some(file_hash),
    });
    resp
}

/// 封装视频预览派生记录：明文头绑定内容哈希，名称由条目键确定性派生。
fn build_video_preview(
    worker: &Worker,
    jpeg: &[u8],
    file_hash: &str,
    entry_key: &str,
) -> Result<(String, String), String> {
    let payload = preview::build_payload(file_hash, jpeg)?;
    let sealed = module_keys::seal_photo_preview(worker, &payload)
        .map_err(|e| format!("加密视频预览失败: {:?}", e))?;
    let name = preview::record_name(Some(entry_key), 0)?;
    Ok((base64_encode(&sealed), name))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PhotoMetaOut<'a> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_meta_keeps_legacy_shape() {
        let ids = [1u64, 2];
        let hashes = ["a".repeat(64), "b".repeat(64)];
        let meta = PhotoMetaOut {
            name: "a.jpg",
            mime: "image/jpeg",
            size: 10,
            thumb_b64: "",
            chunk_ids: &ids,
            chunk_data_b64: Vec::new(),
            chunk_hashes: &hashes,
            file_hash: "f",
            entry_key: "e",
            created_at: 1,
            animated: None,
            media_kind: None,
            duration_ms: None,
            width: None,
            height: None,
            codec: None,
            chunk_size: None,
            chunk_count: None,
            chunk_set_id: None,
        };
        let value = serde_json::to_value(&meta).unwrap();
        assert!(value.get("mediaKind").is_none());
        assert!(value.get("chunkSetId").is_none());
        assert_eq!(value["chunkIds"], serde_json::json!([1, 2]));
        assert_eq!(value["chunkHashes"].as_array().map(Vec::len), Some(2));
    }

    #[test]
    fn video_meta_carries_index_without_data_refs() {
        let empty_ids: [u64; 0] = [];
        let empty_hashes: [String; 0] = [];
        let meta = PhotoMetaOut {
            name: "v.mp4",
            mime: "video/mp4",
            size: 10,
            thumb_b64: "",
            chunk_ids: &empty_ids,
            chunk_data_b64: Vec::new(),
            chunk_hashes: &empty_hashes,
            file_hash: "f",
            entry_key: "e",
            created_at: 1,
            animated: None,
            media_kind: Some("video"),
            duration_ms: Some(1_000),
            width: Some(1_920),
            height: Some(1_080),
            codec: Some("avc1"),
            chunk_size: Some(8_388_608),
            chunk_count: Some(2),
            chunk_set_id: Some(9),
        };
        let value = serde_json::to_value(&meta).unwrap();
        assert_eq!(value["mediaKind"], "video");
        assert_eq!(value["chunkSetId"], 9);
        assert_eq!(value["chunkIds"], serde_json::json!([]));
        assert_eq!(value["chunkHashes"], serde_json::json!([]));
        assert_eq!(value["chunkCount"], 2);
    }
}

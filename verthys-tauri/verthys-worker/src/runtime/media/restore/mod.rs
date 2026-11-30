/*
 * media/restore — 原生备份还原 job
 *
 * 数据面：VENC 流式解析、逐块重封装、暂存引用回传与单张 meta 收尾。
 * 宿主按拉取节奏取走块引用并写入容器；本模块不接触最终路径。
 *
 * 子模块边界：
 *   inspect  流式认证与清单/分类预览扫描
 *   next     job 生命周期、清单/块帧推进与分块重封装
 *   finish   单张收尾校验、动图探测与 meta 记录封装
 */

use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::runtime::budget::PB_PHOTO_CHUNK_SIZE_BYTES;
use crate::runtime::protocol::{MediaFinishPayload, MediaNextPayload, Response};

use super::venc::{MediaLightMeta, VencError, VencReader};

mod finish;
mod index;
mod inspect;
mod next;

pub(crate) use finish::handle_finish;
pub(crate) use index::handle_index;
pub(crate) use inspect::{
    handle_cancel as handle_inspect_cancel, handle_end as handle_inspect_end,
    handle_next as handle_inspect_next, handle_start as handle_inspect_start,
};
pub(crate) use next::{handle_begin, handle_cancel, handle_end, handle_next};

pub(super) const MAX_RESTORE_JOBS: usize = 2;
/// 空闲 job 回收窗口：单次 next 可能解密并重封装大块，阈值与长任务超时对齐。
const JOB_IDLE_TTL: Duration = Duration::from_secs(600);
pub(super) const CHUNK_BYTES: usize = PB_PHOTO_CHUNK_SIZE_BYTES as usize;
pub(super) const MIN_TOKEN_LENGTH: usize = 8;

pub(super) const OP_BEGIN: &str = "photo_restore_job_begin";
pub(super) const OP_NEXT: &str = "photo_restore_job_next";
pub(super) const OP_FINISH: &str = "photo_restore_photo_finish";
pub(super) const OP_INDEX: &str = "photo_restore_photo_index";

/// 媒体索引暂存引用：宿主上传块集记录后得到记录 ID，再随 finish 回传。
pub(super) struct RestoreIndexRef {
    pub(super) chunk_ids: Vec<u64>,
    pub(super) chunk_key: String,
    pub(super) chunk_hash: String,
}

pub(super) struct RestorePhoto {
    /// 统一媒体清单：v3/v4 转换为图片语义，v5 直取清单字段。
    pub(super) meta: MediaLightMeta,
    pub(super) entry_key: String,
    pub(super) next_chunk: u32,
    pub(super) chunk_hashes: Vec<String>,
    pub(super) hasher: blake3::Hasher,
    pub(super) size: u64,
    /// 候选动图格式保留明文，用于收尾时按字节探测
    pub(super) blob: Option<Zeroizing<Vec<u8>>>,
    /// 视频媒体索引暂存引用（幂等重试返回同一引用）
    pub(super) index_ref: Option<RestoreIndexRef>,
}

pub(super) struct Job {
    pub(super) reader: VencReader<BufReader<File>>,
    pub(super) expected_hashes: Vec<String>,
    /// 预览得到的分类帧指纹；空=预览时无分类帧
    pub(super) expected_catalog_hash: Option<String>,
    pub(super) catalog_payload: Option<Zeroizing<Vec<u8>>>,
    pub(super) catalog_hash: Option<String>,
    pub(super) catalog_warning: Option<String>,
    pub(super) photo_index: u32,
    pub(super) current: Option<RestorePhoto>,
    /// 当前项跳过分块上传：只消费帧，不封装/暂存。
    pub(super) skip_current: bool,
    pub(super) awaiting_finish: bool,
    pub(super) cancelled: bool,
    pub(super) finished: bool,
    pub(super) last_touch: Instant,
}

static JOBS: std::sync::LazyLock<Mutex<HashMap<String, Job>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

/* ------------------------------------------------------------------ *
 * 键与响应                                                            *
 * ------------------------------------------------------------------ */

pub(super) fn parsed_entry_key(file_hash: &str) -> String {
    sha256_hex(format!("parsed|{}", file_hash).as_bytes())
}

pub(super) fn chunk_key(entry_key: &str, seq: u32) -> String {
    sha256_hex(format!("chunk|{}|{}", entry_key, seq).as_bytes())
}

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

pub(super) fn next_payload(status: &str) -> MediaNextPayload {
    MediaNextPayload {
        status: status.to_string(),
        job_id: None,
        file_index: None,
        file_name: None,
        mime: None,
        size: None,
        file_hash: None,
        entry_key: None,
        chunk_index: None,
        chunk_total: None,
        chunk_key: None,
        chunk_hash: None,
        chunk_staged: None,
        file_done: false,
        thumb_b64: None,
        animated: None,
        created_at: None,
        media_kind: None,
        processed_bytes: None,
        total_bytes: None,
        duration_ms: None,
        error: None,
    }
}

pub(super) fn photo_response(op: &str, payload: MediaNextPayload) -> Response {
    let mut resp = Response::ok(op);
    resp.photo = Some(payload);
    resp
}

pub(super) fn finish_response(payload: MediaFinishPayload) -> Response {
    let mut resp = Response::ok(OP_FINISH);
    resp.photo_finish = Some(payload);
    resp
}

pub(super) fn error(op: &str, message: &str) -> Response {
    let mut resp = Response::ok(op);
    resp.ok = false;
    resp.error = Some(message.to_string());
    resp
}

pub(super) fn venc_message(err: VencError) -> String {
    match err {
        VencError::Auth => "TAG_VERIFICATION_FAILED: 令牌错误或文件被篡改".to_string(),
        VencError::Unsupported => {
            "UNSUPPORTED_VERSION: 备份格式版本或加密参数不受支持".to_string()
        }
        VencError::TooLarge => "容器超过解析上限".to_string(),
        VencError::Corrupt => "备份文件结构损坏".to_string(),
        VencError::Invalid | VencError::Internal => "备份解析失败".to_string(),
    }
}

pub(super) fn prune_stale(jobs: &mut HashMap<String, Job>) {
    let now = Instant::now();
    jobs.retain(|_, job| now.saturating_duration_since(job.last_touch) < JOB_IDLE_TTL);
    super::staged::prune_all();
}

pub(super) fn lock_jobs() -> std::sync::MutexGuard<'static, HashMap<String, Job>> {
    JOBS.lock().unwrap_or_else(|poison| poison.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_and_chunk_keys_match_frontend_derivation() {
        let hash = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";
        let entry = parsed_entry_key(hash);
        let expected = sha256_hex(format!("parsed|{}", hash).as_bytes());
        assert_eq!(entry, expected);
        assert_eq!(entry.len(), 64);
        assert_eq!(chunk_key(&entry, 3), sha256_hex(format!("chunk|{}|3", entry).as_bytes()));
    }

    #[test]
    fn venc_messages_keep_frontend_classification_tokens() {
        assert!(venc_message(VencError::Auth).starts_with("TAG_VERIFICATION_FAILED"));
        assert!(venc_message(VencError::Unsupported).starts_with("UNSUPPORTED_VERSION"));
        assert!(!venc_message(VencError::Corrupt).contains("TAG_VERIFICATION_FAILED"));
    }
}

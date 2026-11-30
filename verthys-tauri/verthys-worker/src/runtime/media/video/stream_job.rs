/*
 * media/video/stream_job — 视频范围解密与共享内存输出
 *
 * 单一职责：会话内缓存媒体索引与最近一块明文，按 [offset,len) 解密并
 * 写入共享内存；不解析 HTTP Range、不持有播放令牌、不落盘。
 *
 * 失败语义：任何块序号/总数/索引不一致都显式失败；明文只存在于
 * Zeroizing 缓冲与 SHM，Drop 时擦除。
 */

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::runtime::budget::{
    PB_VIDEO_MAX_BYTES, PB_VIDEO_RANGE_MAX_BYTES, PB_VIDEO_READ_SHM_SIZE,
};
use crate::runtime::module_keys;
use crate::runtime::protocol::{MediaVideoStreamPayload, Request, Response};
use crate::runtime::worker::Worker;

use super::super::source::{self, PhotoMetaIn};
#[cfg(windows)]
use crate::runtime::scan_shm::ScanShm;

/// 并发播放 job 上限：与宿主播放会话上限一致。
const MAX_STREAM_JOBS: usize = 2;
/// 空闲 job 回收窗口：查看器暂停/长时间无请求不得永久占用槽位。
const JOB_IDLE_TTL: Duration = Duration::from_secs(30 * 60);

struct StreamJob {
    meta: PhotoMetaIn,
    total: u32,
    chunk_size: u64,
    size: u64,
    mime: String,
    duration_ms: u64,
    width: u32,
    height: u32,
    #[cfg(windows)]
    shm: Option<ScanShm>,
    /// 与宿主共享的 SHM 载荷认证密钥（每 job 随机，随 job 销毁清零）
    shm_key: Option<Zeroizing<Vec<u8>>>,
    last_seq: Option<u32>,
    last_plain: Option<Zeroizing<Vec<u8>>>,
    cancelled: bool,
    last_touch: Instant,
}

static JOBS: LazyLock<Mutex<HashMap<String, StreamJob>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static JOB_SEQ: AtomicU64 = AtomicU64::new(1);

fn lock_jobs() -> MutexGuard<'static, HashMap<String, StreamJob>> {
    JOBS.lock().unwrap_or_else(|poison| poison.into_inner())
}

pub(crate) fn handle_begin(
    worker: &Worker,
    req: &Request,
    shm_key: Option<Zeroizing<Vec<u8>>>,
) -> Response {
    const OP: &str = "video_stream_job_begin";
    if req.meta_id == 0 {
        return error(OP, "meta_id 不能为空");
    }
    let job_id = if req.job_id.is_empty() {
        format!(
            "video-{}-{}",
            req.meta_id,
            JOB_SEQ.fetch_add(1, Ordering::Relaxed)
        )
    } else {
        req.job_id.clone()
    };
    if job_id.len() > 128 {
        return error(OP, "job_id 非法");
    }

    let mut meta = match source::read_meta(worker, req.meta_id) {
        Ok(meta) => meta,
        Err(e) => return error(OP, &e),
    };
    if !meta.is_video() {
        return error(OP, "目标不是视频");
    }
    if let Err(e) = source::resolve_chunk_refs(worker, &mut meta) {
        return error(OP, &e);
    }
    let total = match meta.chunk_total() {
        Ok(total) => total,
        Err(e) => return error(OP, &e),
    };
    if meta.size == 0 || meta.size > PB_VIDEO_MAX_BYTES {
        return error(OP, "视频大小超出播放范围");
    }
    let chunk_size = meta.chunk_size.unwrap_or(0);
    if chunk_size == 0 {
        return error(OP, "视频索引缺少分块大小");
    }

    let mut jobs = lock_jobs();
    prune_stale(&mut jobs);
    if jobs.len() >= MAX_STREAM_JOBS {
        return error(OP, "并发播放会话已达上限");
    }
    if jobs.contains_key(&job_id) {
        return error(OP, "job 已存在");
    }

    #[cfg(windows)]
    let shm = match shm_key.as_ref() {
        Some(_) => match ScanShm::create(PB_VIDEO_READ_SHM_SIZE as usize) {
            Ok(segment) => Some(segment),
            Err(_) => return error(OP, "视频共享内存创建失败"),
        },
        None => return error(OP, "缺少共享内存认证密钥"),
    };
    #[cfg(not(windows))]
    let _ = &shm_key;

    let size = meta.size;
    let mime = meta.mime.clone();
    let duration_ms = meta.duration_ms;
    let width = meta.width;
    let height = meta.height;
    let payload = MediaVideoStreamPayload {
        status: "ready".to_string(),
        offset: 0,
        len: 0,
        shm_name: None,
        shm_len: None,
        eof: false,
        size: Some(size),
        mime: Some(mime.clone()),
        duration_ms: Some(duration_ms),
        width: Some(width),
        height: Some(height),
    };
    jobs.insert(
        job_id.clone(),
        StreamJob {
            meta,
            total,
            chunk_size,
            size,
            mime,
            duration_ms,
            width,
            height,
            #[cfg(windows)]
            shm,
            shm_key,
            last_seq: None,
            last_plain: None,
            cancelled: false,
            last_touch: Instant::now(),
        },
    );
    let mut resp = Response::ok(OP);
    resp.video_stream = Some(payload);
    resp
}

pub(crate) fn handle_read(worker: &Worker, req: &Request) -> Response {
    const OP: &str = "video_stream_job_read";
    let mut jobs = lock_jobs();
    prune_stale(&mut jobs);
    let Some(job) = jobs.get_mut(&req.job_id) else {
        return error(OP, "播放 job 不存在或已结束");
    };
    job.last_touch = Instant::now();
    if job.cancelled {
        return video_response(OP, status_payload(job, "cancelled", 0, 0, false, None));
    }
    if req.offset >= job.size {
        return error(OP, "读取偏移超出视频大小");
    }
    if req.len == 0 || req.len as u64 > PB_VIDEO_RANGE_MAX_BYTES {
        return error(OP, "读取长度超出范围");
    }
    let remaining = job.size.saturating_sub(req.offset);
    let actual_len = remaining.min(req.len as u64) as usize;
    let eof = req.offset + actual_len as u64 >= job.size;

    let plain = match read_range(worker, job, req.offset, actual_len) {
        Ok(plain) => plain,
        Err(e) => return error(OP, &e),
    };

    #[cfg(windows)]
    {
        let Some(shm) = job.shm.as_mut() else {
            return error(OP, "视频共享内存不可用");
        };
        let shm_name = shm.name().to_string();
        let key = job.shm_key.as_ref().map(|k| k.as_slice());
        if let Err(e) = shm.write_blob(0, 1, true, &plain, key) {
            return error(OP, e);
        }
        let payload = status_payload(
            job,
            "chunk",
            req.offset,
            actual_len as u32,
            eof,
            Some((shm_name, actual_len as u64)),
        );
        return video_response(OP, payload);
    }
    #[cfg(not(windows))]
    {
        let _ = eof;
        error(OP, "视频播放仅支持 Windows")
    }
}

pub(crate) fn handle_cancel(req: &Request) -> Response {
    const OP: &str = "video_stream_job_cancel";
    let mut jobs = lock_jobs();
    if let Some(job) = jobs.get_mut(&req.job_id) {
        job.cancelled = true;
        job.last_plain = None;
        job.last_seq = None;
        /* 立即销毁 SHM：Drop 擦除明文并释放映射，不等空闲回收 */
        #[cfg(windows)]
        {
            job.shm.take();
        }
    }
    Response::ok(OP)
}

pub(crate) fn handle_end(req: &Request) -> Response {
    const OP: &str = "video_stream_job_end";
    lock_jobs().remove(&req.job_id);
    Response::ok(OP)
}

/// 解密 [offset, offset+len) 范围内的块，最多跨两块 8MiB。
fn read_range(
    worker: &Worker,
    job: &mut StreamJob,
    offset: u64,
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let end = offset
        .checked_add(len as u64)
        .ok_or_else(|| "范围溢出".to_string())?;
    let first = offset / job.chunk_size;
    let last = (end - 1) / job.chunk_size;
    if last >= job.total as u64 {
        return Err("范围超出块索引".to_string());
    }
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    for seq in first..=last {
        let seq = seq as u32;
        let chunk_start = seq as u64 * job.chunk_size;
        let from = offset.saturating_sub(chunk_start) as usize;
        let to = (end.min(chunk_start + job.chunk_size) - chunk_start) as usize;
        if job.last_seq == Some(seq) {
            if let Some(cached) = job.last_plain.as_ref() {
                if to <= cached.len() {
                    out.extend_from_slice(&cached[from..to]);
                    continue;
                }
            }
        }
        let cipher = source::load_chunk_cipher(worker, &mut job.meta, seq)?;
        let (plain, header_seq, header_total) = module_keys::open_photo_chunk_any(worker, &cipher)
            .map_err(|e| format!("解密视频块失败: {:?}", e))?;
        if header_seq != seq || header_total != job.total {
            return Err("视频块序号与索引声明不一致".to_string());
        }
        if to > plain.len() {
            return Err("视频块长度与索引声明不一致".to_string());
        }
        out.extend_from_slice(&plain[from..to]);
        job.last_seq = Some(seq);
        job.last_plain = Some(plain);
    }
    Ok(out)
}

fn status_payload(
    job: &StreamJob,
    status: &str,
    offset: u64,
    len: u32,
    eof: bool,
    shm: Option<(String, u64)>,
) -> MediaVideoStreamPayload {
    let (shm_name, shm_len) = match shm {
        Some((name, len)) => (Some(name), Some(len)),
        None => (None, None),
    };
    MediaVideoStreamPayload {
        status: status.to_string(),
        offset,
        len,
        shm_name,
        shm_len,
        eof,
        size: Some(job.size),
        mime: Some(job.mime.clone()),
        duration_ms: Some(job.duration_ms),
        width: Some(job.width),
        height: Some(job.height),
    }
}

fn video_response(op: &str, payload: MediaVideoStreamPayload) -> Response {
    let mut resp = Response::ok(op);
    resp.video_stream = Some(payload);
    resp
}

fn prune_stale(jobs: &mut HashMap<String, StreamJob>) {
    let now = Instant::now();
    jobs.retain(|_, job| now.saturating_duration_since(job.last_touch) < JOB_IDLE_TTL);
}

fn error(op: &str, message: &str) -> Response {
    let mut resp = Response::ok(op);
    resp.ok = false;
    resp.error = Some(message.to_string());
    resp
}

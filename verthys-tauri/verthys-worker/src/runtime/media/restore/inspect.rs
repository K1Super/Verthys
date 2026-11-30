/*
 * media/restore/inspect — 备份预览有界扫描 job
 *
 * 单一职责：分步认证容器帧并累计清单预览、分类帧与尾部校验结果。
 * 不负责：还原 job 状态、分块重封装与落库。
 *
 * 有界预算：单次 next 最多 64 MiB / 250 ms / 256 帧，达到任一上限即
 * 返回进度并让出 worker，避免大容器预览阻塞播放与其它数据面请求。
 */

use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::runtime::path_grants;
use crate::runtime::protocol::{MediaInspectPayload, MediaVencPreview, Request, Response};

use super::super::catalog::{self, PhotoCatalog};
use super::super::venc::{VencError, VencFrame, VencReader, VENC_VERSION_MEDIA};
use super::{error, venc_message, MIN_TOKEN_LENGTH};

const OP_START: &str = "photo_venc_inspect_start";
const OP_NEXT: &str = "photo_venc_inspect_next";
const OP_CANCEL: &str = "photo_venc_inspect_cancel";
const OP_END: &str = "photo_venc_inspect_end";

/// 并发预览 job 上限：预览只读，留一个槽位给用户误触重开。
const MAX_INSPECT_JOBS: usize = 2;
const MAX_PREVIEWS: usize = 10_000;
/// 缩略图预算：超过后仅返回清单字段（缩略图为空），避免撑爆响应行。
const MAX_THUMB_BYTES: usize = 16 * 1024 * 1024;
/// 单次 next 预算（与导出/还原一致）。
const NEXT_MAX_BYTES: u64 = 64 * 1024 * 1024;
const NEXT_MAX_FRAMES: u32 = 256;
const NEXT_MAX_TIME: Duration = Duration::from_millis(250);
/// 空闲 job 回收窗口。
const JOB_IDLE_TTL: Duration = Duration::from_secs(600);

struct InspectJob {
    reader: VencReader<BufReader<File>>,
    /// true=完整认证每个块帧；false=媒体版本仅认证清单/分类/尾部
    deep: bool,
    total_bytes: u64,
    previews: Vec<MediaVencPreview>,
    thumb_bytes: usize,
    catalog_payload: Option<Zeroizing<Vec<u8>>>,
    catalog_digest: Option<String>,
    checked_frames: u32,
    done: bool,
    cancelled: bool,
    last_touch: Instant,
}

static JOBS: std::sync::LazyLock<Mutex<HashMap<String, InspectJob>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

/// 开始预览：打开容器、校验头部并登记 job。
pub(crate) fn handle_start(req: &Request) -> Response {
    let job_id = req.job_id.trim();
    if job_id.is_empty() || req.path.is_empty() {
        return error(OP_START, "预览任务参数不完整");
    }
    if !path_grants::job_contains_for("photo_parse", job_id, &req.path) {
        return error(OP_START, "路径未授权或授权已过期");
    }
    let token = req.token.trim();
    if token.len() < MIN_TOKEN_LENGTH {
        return error(OP_START, "令牌格式不正确");
    }
    let file = match File::open(&req.path) {
        Ok(file) => file,
        Err(_) => return error(OP_START, "无法打开备份文件"),
    };
    let total_bytes = match file.metadata() {
        Ok(metadata) => metadata.len(),
        Err(_) => return error(OP_START, "无法读取备份文件属性"),
    };
    let reader = match VencReader::open(BufReader::new(file), total_bytes, token) {
        Ok(reader) => reader,
        Err(e) => return error(OP_START, &venc_message(e)),
    };

    let mut jobs = lock_jobs();
    prune_stale(&mut jobs);
    if jobs.len() >= MAX_INSPECT_JOBS {
        return error(OP_START, "并发预览任务已达上限");
    }
    if jobs.contains_key(job_id) {
        return error(OP_START, "预览任务已存在");
    }
    jobs.insert(
        job_id.to_string(),
        InspectJob {
            reader,
            deep: req.deep,
            total_bytes,
            previews: Vec::new(),
            thumb_bytes: 0,
            catalog_payload: None,
            catalog_digest: None,
            checked_frames: 0,
            done: false,
            cancelled: false,
            last_touch: Instant::now(),
        },
    );
    Response::ok(OP_START)
}

/// 有界推进一步；完成时随响应返回完整预览与分类清单。
pub(crate) fn handle_next(req: &Request) -> Response {
    let mut jobs = lock_jobs();
    prune_stale(&mut jobs);
    let Some(job) = jobs.get_mut(&req.job_id) else {
        return error(OP_NEXT, "预览任务不存在或已结束");
    };
    job.last_touch = Instant::now();
    if job.cancelled {
        return progress_response(job, "cancelled");
    }
    if job.done {
        return progress_response(job, "done");
    }

    let deadline = Instant::now() + NEXT_MAX_TIME;
    let start_bytes = job.reader.bytes_read();
    let shallow = !job.deep && job.reader.version() == VENC_VERSION_MEDIA;
    let mut frames = 0u32;
    loop {
        if frames >= NEXT_MAX_FRAMES
            || job.reader.bytes_read().saturating_sub(start_bytes) >= NEXT_MAX_BYTES
            || Instant::now() >= deadline
        {
            return progress_response(job, "scanning");
        }
        let frame = if shallow {
            job.reader.next_frame_shallow()
        } else {
            job.reader.next_frame()
        };
        let frame = match frame {
            Ok(frame) => frame,
            Err(e) => return error(OP_NEXT, &venc_message(e)),
        };
        let Some(frame) = frame else {
            return error(OP_NEXT, "缺少尾部校验帧");
        };
        frames = frames.saturating_add(1);

        match frame {
            VencFrame::Catalog(payload) => {
                if job.previews.is_empty() {
                    return error(OP_NEXT, "分类帧出现在照片清单之前");
                }
                job.catalog_digest = Some(catalog::catalog_hash(&payload));
                job.catalog_payload = Some(payload);
                job.checked_frames = job.checked_frames.saturating_add(1);
            }
            VencFrame::Manifest(meta) => {
                if job.catalog_payload.is_some() {
                    return error(OP_NEXT, "分类帧之后不得再出现照片");
                }
                if job.previews.len() >= MAX_PREVIEWS {
                    return error(OP_NEXT, "备份预览数量超出上限");
                }
                let thumb_b64 =
                    take_thumb(&mut job.thumb_bytes, meta.thumb_b64);
                job.previews.push(MediaVencPreview {
                    name: meta.name,
                    mime: meta.mime,
                    size: meta.size,
                    file_hash: meta.file_hash,
                    thumb_b64,
                    chunk_count: meta.chunk_count,
                    created_at: meta.created_at,
                    media_kind: None,
                    duration_ms: None,
                });
                job.checked_frames = job.checked_frames.saturating_add(1);
            }
            VencFrame::MediaManifest(meta) => {
                if job.catalog_payload.is_some() {
                    return error(OP_NEXT, "分类帧之后不得再出现照片");
                }
                if job.previews.len() >= MAX_PREVIEWS {
                    return error(OP_NEXT, "备份预览数量超出上限");
                }
                let thumb_b64 =
                    take_thumb(&mut job.thumb_bytes, meta.thumb_b64);
                let is_video = meta.media_kind == "video";
                job.previews.push(MediaVencPreview {
                    name: meta.name,
                    mime: meta.mime,
                    size: meta.size,
                    file_hash: meta.file_hash,
                    thumb_b64,
                    chunk_count: meta.chunk_count,
                    created_at: meta.created_at,
                    media_kind: is_video.then(|| "video".to_string()),
                    duration_ms: is_video.then_some(meta.duration_ms),
                });
                job.checked_frames = job.checked_frames.saturating_add(1);
            }
            VencFrame::Chunk(_) | VencFrame::ChunkSkipped => {
                if job.catalog_payload.is_some() {
                    return error(OP_NEXT, "分类帧之后不得再出现块帧");
                }
                job.checked_frames = job.checked_frames.saturating_add(1);
            }
            VencFrame::Trailer {
                frame_count,
                body_bytes,
            } => {
                if job.reader.verify_trailer(frame_count, body_bytes).is_err() {
                    return error(OP_NEXT, &venc_message(VencError::Corrupt));
                }
                // 尾部帧必须是最后一帧：任何尾随字节都视为结构损坏
                match job.reader.next_frame() {
                    Ok(None) => {}
                    Ok(Some(_)) | Err(_) => {
                        return error(OP_NEXT, &venc_message(VencError::Corrupt))
                    }
                }
                if job.previews.is_empty() {
                    return error(OP_NEXT, "容器内无照片");
                }
                let (catalog_json, catalog_warning) = match job.catalog_payload.as_deref() {
                    Some(payload) => match PhotoCatalog::from_json(payload) {
                        Ok(parsed) => match serde_json::to_string(&parsed) {
                            Ok(json) => (Some(json), None),
                            Err(_) => (
                                None,
                                Some("分类清单序列化失败，导入时将跳过分类".to_string()),
                            ),
                        },
                        Err(message) => (
                            None,
                            Some(format!("分类清单不可用（{}），导入时将跳过分类", message)),
                        ),
                    },
                    None => (None, None),
                };
                job.done = true;
                let mut resp = progress_response(job, "done");
                resp.photo_previews = Some(std::mem::take(&mut job.previews));
                resp.photo_catalog = catalog_json;
                resp.photo_catalog_hash = job.catalog_digest.clone();
                resp.photo_catalog_warning = catalog_warning;
                return resp;
            }
        }
    }
}

pub(crate) fn handle_cancel(req: &Request) -> Response {
    let mut jobs = lock_jobs();
    if let Some(job) = jobs.get_mut(&req.job_id) {
        job.cancelled = true;
    }
    Response::ok(OP_CANCEL)
}

pub(crate) fn handle_end(req: &Request) -> Response {
    lock_jobs().remove(&req.job_id);
    path_grants::revoke_job(&req.job_id);
    Response::ok(OP_END)
}

fn take_thumb(thumb_bytes: &mut usize, thumb: String) -> String {
    let next = thumb_bytes.saturating_add(thumb.len());
    if next > MAX_THUMB_BYTES {
        return String::new();
    }
    *thumb_bytes = next;
    thumb
}

fn progress_response(job: &InspectJob, status: &str) -> Response {
    let mut resp = Response::ok(OP_NEXT);
    resp.photo_inspect = Some(MediaInspectPayload {
        status: status.to_string(),
        checked_bytes: job.reader.bytes_read(),
        checked_frames: job.checked_frames,
        total_bytes: job.total_bytes,
    });
    resp
}

fn prune_stale(jobs: &mut HashMap<String, InspectJob>) {
    let now = Instant::now();
    jobs.retain(|_, job| now.saturating_duration_since(job.last_touch) < JOB_IDLE_TTL);
}

fn lock_jobs() -> std::sync::MutexGuard<'static, HashMap<String, InspectJob>> {
    JOBS.lock().unwrap_or_else(|poison| poison.into_inner())
}

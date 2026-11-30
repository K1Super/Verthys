/*
 * media/import/job — 导入 job 生命周期与推进
 *
 * 单一职责：job 注册表、文件游标与预取、begin/next/cancel/end 处理、响应装配。
 * 不负责：单文件打开与照片准备（photo）、键派生（keys）、收尾落库（finish）。
 */

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::runtime::module_keys;
use crate::runtime::path_grants;
use crate::runtime::protocol::{MediaNextPayload, Request, Response};
use crate::runtime::worker::Worker;

use super::super::staged;
use super::super::video::{self, ContainerKind};
use super::keys::{chunk_key, file_name};
use super::photo::{is_jpeg_path, open_file, stat_entry_key};

const MAX_JOB_PATHS: usize = 10_000;
const MAX_OPEN_JOBS: usize = 4;
/// 空闲 job 回收窗口：宿主异常退出后不得永久占用 job 槽与文件句柄。
const JOB_IDLE_TTL: Duration = Duration::from_secs(600);

pub(super) struct FileCursor {
    pub(super) file: File,
    pub(super) name: String,
    pub(super) mime: String,
    pub(super) size: u64,
    pub(super) file_hash: String,
    pub(super) entry_key: String,
    pub(super) total_chunks: u32,
    pub(super) next_chunk: u32,
    pub(super) thumb_b64: String,
    pub(super) animated: Option<bool>,
    pub(super) created_at: i64,
    pub(super) chunk_hashes: Vec<String>,
    pub(super) verify_hasher: blake3::Hasher,
    /// 媒体类型：图片 / 视频；收尾据此决定 meta 布局。
    pub(super) media_kind: String,
    /// 视频时长（毫秒）；图片为 0。
    pub(super) duration_ms: u64,
    pub(super) width: u32,
    pub(super) height: u32,
    /// 视频编码标识；图片为空。
    pub(super) codec: String,
    /// 该媒体的存储分块大小。
    pub(super) chunk_size: u64,
    /// index 阶段的幂等引用：同一 job 重试返回同一暂存块键与哈希。
    pub(super) index_ref: Option<MediaIndexRef>,
    /// 源文件路径：收尾时复核大小与 mtime 未变（视频不做整文件预哈希）。
    pub(super) path: std::path::PathBuf,
    /// 打开时的文件修改时间（Unix 毫秒）。
    pub(super) mtime_ms: u64,
    /// 视频 1280px 预览 JPEG；随 meta 同批写入派生记录。
    pub(super) preview_jpeg: Option<Vec<u8>>,
}

/// 媒体索引暂存引用。
pub(super) struct MediaIndexRef {
    pub(super) chunk_ids: Vec<u64>,
    pub(super) chunk_key: String,
    pub(super) chunk_hash: String,
}

/// 单文件预取（哈希 + 缩略图 + 动图探测）的等待上限。
///
/// 预取在宿主写当前文件期间并行执行，正常已就绪；上限只防预取线程异常
/// 挂起拖死导入循环（与宿主 next 超时同量级）。
const PREFETCH_WAIT: Duration = Duration::from_secs(300);

/// 预取深度：缩略图解码是单文件关键路径上最重的 CPU 项，
/// 单项即可接近宿主处理一张照片的耗时；2 路并行让下一张的准备
/// 时间被当前文件处理完全覆盖，而不是每张都等待缩略图完成。
const PREFETCH_DEPTH: usize = 2;

/// 预取槽：索引固定为启动预取时的待打开位置，结果经单向通道回传。
pub(super) struct PrefetchSlot {
    index: usize,
    rx: std::sync::mpsc::Receiver<Result<FileCursor, String>>,
}

pub(super) struct Job {
    pub(super) job_id: String,
    pub(super) paths: Vec<String>,
    /// 宿主已提交的条目键：命中即跳过，不读文件、不解码。
    pub(super) committed: HashSet<String>,
    pub(super) next_path: usize,
    pub(super) current: Option<FileCursor>,
    /// 接下来若干文件的预取结果：宿主处理当前文件期间提前完成
    /// 读盘/哈希/缩略图；按索引有序消费。
    pub(super) prefetch: VecDeque<PrefetchSlot>,
    pub(super) cancelled: bool,
    pub(super) last_touch: Instant,
}

static JOBS: std::sync::LazyLock<Mutex<HashMap<String, Job>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

/* ------------------------------------------------------------------ *
 * 入口                                                                *
 * ------------------------------------------------------------------ */

pub(crate) fn handle_begin(req: &Request) -> Response {
    const OP: &str = "photo_import_job_begin";
    let job_id = req.job_id.trim();
    if job_id.is_empty() {
        return error(OP, "job_id 不能为空");
    }
    if req.paths.is_empty() {
        return error(OP, "路径列表为空");
    }
    if req.paths.len() > MAX_JOB_PATHS {
        return error(OP, "路径数量超过单 job 上限");
    }
    for path in &req.paths {
        if !path_grants::job_contains_for("photo_import", job_id, path) {
            return error(OP, "存在未授权路径");
        }
    }

    let mut jobs = lock_jobs();
    prune_stale(&mut jobs);
    if jobs.len() >= MAX_OPEN_JOBS {
        return error(OP, "并发导入 job 已达上限");
    }
    if jobs.contains_key(job_id) {
        return error(OP, "job 已存在");
    }
    jobs.insert(
        job_id.to_string(),
        Job {
            job_id: job_id.to_string(),
            paths: req.paths.clone(),
            committed: req.committed_entry_keys.iter().cloned().collect(),
            next_path: 0,
            current: None,
            prefetch: VecDeque::new(),
            cancelled: false,
            last_touch: Instant::now(),
        },
    );
    Response::ok(OP)
}

pub(crate) fn handle_next(worker: &Worker, req: &Request) -> Response {
    const OP: &str = "photo_import_job_next";
    let mut jobs = lock_jobs();
    prune_stale(&mut jobs);
    let Some(job) = jobs.get_mut(&req.job_id) else {
        return error(OP, "job 不存在或已结束");
    };
    job.last_touch = Instant::now();
    if job.cancelled {
        return photo_response(OP, next_payload(&job.job_id, "cancelled"));
    }

    if job.current.is_none() {
        /* 新文件开始：上一文件已由宿主 finish/放弃，残留暂存与幂等映射必须释放。 */
        staged::clear(&job.job_id);
        match open_next(job) {
            Ok(None) => {}
            Ok(Some(payload)) => return photo_response(OP, payload),
            Err(e) => return error(OP, &e),
        }
    }

    let Some(mut cursor) = job.current.take() else {
        return photo_response(OP, next_payload(&job.job_id, "done"));
    };
    let seq = cursor.next_chunk;
    if seq >= cursor.total_chunks {
        return error(OP, "当前文件分块状态异常");
    }
    let is_video = cursor.media_kind == "video";
    let start = seq as u64 * cursor.chunk_size;
    let remaining = cursor.size.saturating_sub(start);
    let len = remaining.min(cursor.chunk_size) as usize;
    if len == 0 {
        return error(OP, "当前文件分块为空");
    }

    let mut plain = Zeroizing::new(vec![0u8; len]);
    if let Err(e) = cursor.file.read_exact(&mut plain[..]) {
        staged::clear(&job.job_id);
        let what = if is_video { "读取视频块失败" } else { "读取照片块失败" };
        return skipped_response(
            &job.job_id,
            job.next_path.saturating_sub(1),
            &cursor.name,
            format!("{}: {}", what, e),
        );
    }

    let sealed = if is_video {
        module_keys::seal_media_chunk(
            worker,
            &cursor.entry_key,
            seq,
            cursor.total_chunks,
            &plain,
        )
    } else {
        module_keys::seal_photo_chunk(
            worker,
            &cursor.file_hash,
            seq,
            cursor.total_chunks,
            &plain,
        )
    };
    let sealed = match sealed {
        Ok(data) => data,
        Err(e) => {
            staged::clear(&job.job_id);
            let what = if is_video { "加密视频块失败" } else { "加密照片块失败" };
            return skipped_response(
                &job.job_id,
                job.next_path.saturating_sub(1),
                &cursor.name,
                format!("{}: {:?}", what, e),
            );
        }
    };
    cursor.verify_hasher.update(&plain[..]);
    let sealed_hash = blake3::hash(&sealed).to_hex().to_string();
    let chunk_key_value = chunk_key(&cursor.entry_key, seq);
    if let Err(e) = staged::stage(
        &job.job_id,
        &chunk_key_value,
        sealed_hash.clone(),
        Zeroizing::new(sealed),
    ) {
        staged::clear(&job.job_id);
        return error(OP, &e);
    }
    cursor.chunk_hashes.push(sealed_hash.clone());
    cursor.next_chunk += 1;

    let file_done = cursor.next_chunk >= cursor.total_chunks;
    let payload = MediaNextPayload {
        status: "chunk".to_string(),
        job_id: Some(job.job_id.clone()),
        file_index: Some(job.next_path.saturating_sub(1) as u32),
        file_name: Some(cursor.name.clone()),
        mime: Some(cursor.mime.clone()),
        size: Some(cursor.size),
        file_hash: Some(cursor.file_hash.clone()),
        entry_key: Some(cursor.entry_key.clone()),
        chunk_index: Some(seq),
        chunk_total: Some(cursor.total_chunks),
        chunk_key: Some(chunk_key_value),
        chunk_hash: Some(sealed_hash),
        chunk_staged: Some(true),
        file_done,
        thumb_b64: if file_done { Some(cursor.thumb_b64.clone()) } else { None },
        animated: if file_done { cursor.animated } else { None },
        created_at: if file_done { Some(cursor.created_at) } else { None },
        media_kind: Some(cursor.media_kind.clone()),
        processed_bytes: Some(start + len as u64),
        total_bytes: Some(cursor.size),
        duration_ms: is_video.then_some(cursor.duration_ms),
        error: None,
    };
    job.current = Some(cursor);
    photo_response(OP, payload)
}

pub(crate) fn handle_cancel(req: &Request) -> Response {
    const OP: &str = "photo_import_job_cancel";
    let mut jobs = lock_jobs();
    if let Some(job) = jobs.get_mut(&req.job_id) {
        job.cancelled = true;
        job.current = None;
        staged::clear(&req.job_id);
    }
    Response::ok(OP)
}

pub(crate) fn handle_end(req: &Request) -> Response {
    const OP: &str = "photo_import_job_end";
    {
        let mut jobs = lock_jobs();
        jobs.remove(&req.job_id);
    }
    staged::clear(&req.job_id);
    path_grants::revoke_job(&req.job_id);
    Response::ok(OP)
}

/* ------------------------------------------------------------------ *
 * 文件推进                                                            *
 * ------------------------------------------------------------------ */

/// 打开下一个文件；Ok(None) 表示 current 已就绪。
///
/// 优先消费预取结果：预取在宿主写上一张照片期间并行完成读盘/哈希/缩略图，
/// 命中时本函数只剩一次通道接收。预取索引与待打开位置不一致（取消/重排）
/// 时丢弃并回退同步打开，语义与未启用预取完全一致。
pub(super) fn open_next(job: &mut Job) -> Result<Option<MediaNextPayload>, String> {
    /* 过期槽（取消/重排后索引不再匹配）直接丢弃，不阻塞后续推进。 */
    while let Some(front) = job.prefetch.front() {
        if front.index < job.next_path {
            job.prefetch.pop_front();
        } else {
            break;
        }
    }
    let front_matches = job
        .prefetch
        .front()
        .map(|slot| slot.index == job.next_path && slot.index < job.paths.len())
        .unwrap_or(false);
    if front_matches {
        if let Some(slot) = job.prefetch.pop_front() {
            let index = slot.index;
            job.next_path += 1;
            let path = job.paths[index].clone();
            let prepared = match slot.rx.recv_timeout(PREFETCH_WAIT) {
                Ok(result) => result,
                Err(_) => Err("照片预取超时".to_string()),
            };
            return match prepared {
                Ok(cursor) => {
                    job.current = Some(cursor);
                    start_prefetch(job);
                    Ok(None)
                }
                Err(e) => Ok(Some(skipped_payload(
                    &job.job_id,
                    index,
                    file_name(Path::new(&path)),
                    e,
                ))),
            };
        }
    }
    /* 单次推进：任一分支都向上返回一个事件（打开成功 / 去重 / 跳过 /
     * 完成），由宿主下一次 next 继续推进；循环体不存在可重复路径。 */
    if job.next_path < job.paths.len() {
        let index = job.next_path;
        job.next_path += 1;
        let path = job.paths[index].clone();
        if !path_grants::job_contains_for("photo_import", &job.job_id, &path) {
            return Ok(Some(skipped_payload(
                &job.job_id,
                index,
                file_name(Path::new(&path)),
                "路径未授权或授权已过期".to_string(),
            )));
        }
        /* 去重前置：entry_key 只依赖元数据，命中时不读文件、不哈希、不解码。
         * 元数据不可读时交给 open_file 报具体错误。 */
        if let Some(key) = stat_entry_key(Path::new(&path)) {
            if job.committed.contains(&key) {
                return Ok(Some(deduped_payload(
                    &job.job_id,
                    index,
                    file_name(Path::new(&path)),
                )));
            }
        }
        match open_media_file(Path::new(&path)) {
            Ok(cursor) => {
                job.current = Some(cursor);
                start_prefetch(job);
                return Ok(None);
            }
            Err(e) => {
                return Ok(Some(skipped_payload(
                    &job.job_id,
                    index,
                    file_name(Path::new(&path)),
                    e,
                )));
            }
        }
    }
    Ok(Some(next_payload(&job.job_id, "done")))
}

/// 为后续待打开文件填充预取队列。
///
/// 只在当前文件已打开后调用：宿主随后写块/索引的时间窗口正好覆盖预取的
/// 读盘与解码成本。缩略图解码单文件即可接近一张照片的处理耗时，
/// 因此允许 2 路并行预取；路径授权与去重判定与同步路径同一规则，
/// 线程启动失败时静默回退同步打开，不影响导入语义。
fn start_prefetch(job: &mut Job) {
    while job.prefetch.len() < PREFETCH_DEPTH {
        let index = job.next_path + job.prefetch.len();
        if index >= job.paths.len() {
            return;
        }
        let path = job.paths[index].clone();
        if !path_grants::job_contains_for("photo_import", &job.job_id, &path) {
            return;
        }
        if let Some(key) = stat_entry_key(Path::new(&path)) {
            if job.committed.contains(&key) {
                return; /* 去重命中：无需读盘解码 */
            }
        }
        /* JPEG 走缩放解码，驻留内存很小，可 2 路并行；
         * 其他格式需要整图解码，串行预取以把峰值内存限制在单张预算内。 */
        if !is_jpeg_path(Path::new(&path)) && !job.prefetch.is_empty() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("photo-import-prefetch".into())
            .spawn(move || {
                /* 预取线程 panic 必须转成显式失败：否则接收方会一直等到
                 * PREFETCH_WAIT 超时才推进，单张异常会拖住整批导入。 */
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    open_media_file(Path::new(&path))
                }))
                .unwrap_or_else(|_| Err("照片预取线程异常".to_string()));
                let _ = tx.send(result);
            });
        if spawned.is_err() {
            return;
        }
        job.prefetch.push_back(PrefetchSlot { index, rx });
    }
}

/* ------------------------------------------------------------------ *
 * 响应装配                                                            *
 * ------------------------------------------------------------------ */

/// 按内容分派单文件打开：MP4/MOV 家族走视频探测，其它交给照片链路。
///
/// 嗅探失败但扩展名是视频时必须按视频显式拒绝：落入照片链路会撞上
/// 100 MiB 照片上限，把“无法识别的视频容器”误报成“文件过大”。
pub(super) fn open_media_file(path: &Path) -> Result<FileCursor, String> {
    match video::detect_container(path)? {
        ContainerKind::Mp4 => super::video::open_video_file(path),
        ContainerKind::Rejected(reason) => Err(reason.to_string()),
        ContainerKind::NotVideo => {
            if video::has_video_extension(path) {
                return Err("无法识别的视频容器（文件可能损坏或使用了非常规封装）".to_string());
            }
            open_file(path)
        }
    }
}

pub(super) fn next_payload(job_id: &str, status: &str) -> MediaNextPayload {
    MediaNextPayload {
        status: status.to_string(),
        job_id: Some(job_id.to_string()),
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

pub(super) fn skipped_payload(job_id: &str, index: usize, name: String, reason: String) -> MediaNextPayload {
    let mut payload = next_payload(job_id, "skipped");
    payload.file_index = Some(index as u32);
    payload.file_name = Some(name);
    payload.error = Some(reason);
    payload
}

/// 去重命中：条目键已在宿主 WAL 提交，未新增记录，也不是失败。
fn deduped_payload(job_id: &str, index: usize, name: String) -> MediaNextPayload {
    let mut payload = next_payload(job_id, "deduped");
    payload.file_index = Some(index as u32);
    payload.file_name = Some(name);
    payload
}

fn skipped_response(job_id: &str, index: usize, name: &str, reason: String) -> Response {
    photo_response(
        "photo_import_job_next",
        skipped_payload(job_id, index, name.to_string(), reason),
    )
}

fn photo_response(op: &str, payload: MediaNextPayload) -> Response {
    let mut resp = Response::ok(op);
    resp.photo = Some(payload);
    resp
}

pub(super) fn error(op: &str, message: &str) -> Response {
    let mut resp = Response::ok(op);
    resp.ok = false;
    resp.error = Some(message.to_string());
    resp
}

fn prune_stale(jobs: &mut HashMap<String, Job>) {
    let now = Instant::now();
    jobs.retain(|_, job| now.saturating_duration_since(job.last_touch) < JOB_IDLE_TTL);
    staged::prune_all();
}

pub(super) fn lock_jobs() -> std::sync::MutexGuard<'static, HashMap<String, Job>> {
    JOBS.lock().unwrap_or_else(|poison| poison.into_inner())
}

/*
 * media/export_job.rs — 原生照片导出 job 生命周期
 *
 * worker 直接写入宿主创建的暂存文件：宿主负责命名、暂存文件生命周期与
 * 原子替换，worker 只按一次性写授权打开暂存、顺序写入并 fsync。
 *
 * 职责边界：本文件只管理 job 注册、begin/target/next/cancel/end 与
 * 单张/单文件策略的调度；单容器策略见 export_single，多文件/原图策略见
 * export_file，状态定义见 export_state，协议装配见 export_common。
 */

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::runtime::protocol::{Request, Response};
use crate::runtime::worker::Worker;

use super::export_common::{
    error, error_code, event, photo_event, progress_event, simple, venc_error, FileFailure, Format,
    PhotoOutcome, OP_BEGIN, OP_NEXT, OP_TARGET,
};
use super::export_file::prepare_file;
use super::export_single::{finish_single, start_single_item, step_single_item, SingleStep, StartResult};
use super::export_stream::{step_pending, StepOutcome};
use super::source::read_meta;
use super::venc::{VencLimits, VENC_PREFIX_BYTES, VENC_VERSION_MEDIA};
use super::export_state::Job;
use super::export_target::ExportTarget;
use super::venc::VencWriter;

/// 并发导出 job 上限：导出与导入共享宿主槽位，worker 侧留少量余量。
const MAX_EXPORT_JOBS: usize = 2;
/// 空闲 job 回收窗口：单次 next 有界推进，阈值按整任务时长对齐。
const JOB_IDLE_TTL: Duration = Duration::from_secs(600);
/// 单次导出最多照片数。
const MAX_EXPORT_IDS: usize = 10_000;
/// 令牌最小长度（与前端 MIN_TOKEN_LENGTH 一致）。
const MIN_TOKEN_LENGTH: usize = 8;
/// 单容器逐项固定开销估算：媒体清单帧、缩略图与帧开销的保守上界。
const SINGLE_ITEM_ESTIMATE_OVERHEAD: u64 = 4 * 1024 * 1024;

static JOBS: std::sync::LazyLock<Mutex<HashMap<String, Job>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

/* ------------------------------------------------------------------ *
 * 入口                                                                *
 * ------------------------------------------------------------------ */

pub(crate) fn handle_begin(worker: &Worker, req: &Request) -> Response {
    let job_id = req.job_id.trim();
    if job_id.is_empty() {
        return error(OP_BEGIN, "job_id 不能为空");
    }
    let Some(format) = Format::parse(req.format.as_str()) else {
        return error(OP_BEGIN, "导出格式非法");
    };
    if req.ids.is_empty() {
        return error(OP_BEGIN, "照片列表为空");
    }
    if req.ids.len() > MAX_EXPORT_IDS {
        return error(OP_BEGIN, "照片数量超过单次导出上限");
    }
    if req.ids.contains(&0) {
        return error(OP_BEGIN, "照片 ID 非法");
    }
    let token = Zeroizing::new(req.token.trim().to_string());
    if format.needs_token() && token.len() < MIN_TOKEN_LENGTH {
        return error(OP_BEGIN, "加密令牌过短");
    }

    /* 分类清单只随加密容器移动；明文格式必须显式拒绝，避免调用方误以为
     * 分类会随原图落盘。 */
    let catalog = match (format, req.catalog.clone()) {
        (Format::Original, Some(_)) => {
            return error(OP_BEGIN, "原图导出不携带分类");
        }
        (_, None) => None,
        (_, Some(catalog)) => {
            if let Err(message) = catalog.validate() {
                return error(OP_BEGIN, &message);
            }
            let ids: std::collections::HashSet<u64> = req.ids.iter().copied().collect();
            if catalog.assignments.iter().any(|(id, _)| !ids.contains(id)) {
                return error(OP_BEGIN, "分类归属包含未选中的照片");
            }
            Some(catalog)
        }
    };
    let mut catalog_index_by_id = HashMap::new();
    if let Some(catalog) = catalog.as_ref() {
        for (meta_id, index) in &catalog.assignments {
            catalog_index_by_id.insert(*meta_id, *index);
        }
    }

    /* 单容器体量必须在写盘前估算：预计超过媒体版本上限时直接拒绝，
     * 不允许写到上限才发现失败。缺失项按逐项失败处理，不计入估算。 */
    let estimated_bytes = if format == Format::VencSingle {
        match estimate_single_container(worker, &req.ids) {
            Ok(bytes) => Some(bytes),
            Err(message) => return error_code(OP_BEGIN, "E_EXPORT_TOO_LARGE", &message),
        }
    } else {
        None
    };

    /* 先登记 job，再做可能耗时的 KDF/暂存打开：宿主 begin 超时后发出的
     * end 请求在本次 begin 返回后才出队，仍能找到 job 并释放目标句柄。 */
    {
        let mut jobs = lock_jobs();
        prune_stale(&mut jobs);
        if jobs.len() >= MAX_EXPORT_JOBS {
            return error(OP_BEGIN, "并发导出 job 已达上限");
        }
        if jobs.contains_key(job_id) {
            return error(OP_BEGIN, "job 已存在");
        }
        jobs.insert(
            job_id.to_string(),
            Job {
                ids: req.ids.clone(),
                format,
                token: token.clone(),
                index: 0,
                container: None,
                single_target: None,
                single_any_ok: false,
                single_item: None,
                pending: None,
                ready_photo: None,
                finished: false,
                cancelled: false,
                fatal: None,
                catalog,
                catalog_index_by_id,
                catalog_exported: Vec::new(),
                last_touch: Instant::now(),
            },
        );
    }

    if format != Format::VencSingle {
        return Response::ok(OP_BEGIN);
    }

    /* 单文件导出目标在 begin 前由宿主创建并签发一次性写授权：
     * 这里打开暂存并写入容器前缀，后续帧在同一句柄上顺序追加。 */
    if req.target_path.is_empty() {
        lock_jobs().remove(job_id);
        return error(OP_BEGIN, "缺少导出目标路径");
    }
    let Some(file_id) = req.target_file_id else {
        lock_jobs().remove(job_id);
        return error(OP_BEGIN, "缺少导出目标身份");
    };
    let mut target = match ExportTarget::open(&req.target_path, file_id) {
        Ok(target) => target,
        Err(e) => {
            lock_jobs().remove(job_id);
            return error(OP_BEGIN, &e);
        }
    };
    let (writer, prefix) = match VencWriter::new_media(token.as_str()) {
        Ok(created) => created,
        Err(e) => {
            lock_jobs().remove(job_id);
            return venc_error(OP_BEGIN, e);
        }
    };
    if let Err(e) = target.write_all(&prefix) {
        lock_jobs().remove(job_id);
        return error(OP_BEGIN, &e);
    }
    {
        let mut jobs = lock_jobs();
        match jobs.get_mut(job_id) {
            Some(job) => {
                job.container = Some(writer);
                job.single_target = Some(target);
            }
            None => {
                // job 已被结束请求移除：目标在局部析构时清理
                drop(target);
                drop(writer);
                return error(OP_BEGIN, "导出任务已结束");
            }
        }
    }
    let mut resp = Response::ok(OP_BEGIN);
    resp.estimated_bytes = estimated_bytes;
    resp
}

/// 单容器体量估算：按选中项 meta 大小 + 逐项固定开销累计。
fn estimate_single_container(worker: &Worker, ids: &[u64]) -> Result<u64, String> {
    let limits = VencLimits::for_version(VENC_VERSION_MEDIA)
        .map_err(|_| "单文件容器上限不可用".to_string())?;
    let mut estimated = VENC_PREFIX_BYTES as u64;
    for id in ids {
        let Ok(meta) = read_meta(worker, *id) else {
            continue;
        };
        estimated = estimated
            .saturating_add(meta.size)
            .saturating_add(SINGLE_ITEM_ESTIMATE_OVERHEAD);
        if estimated > limits.max_container_bytes {
            return Err("预计容器体积超过单文件上限，请改用多文件导出".to_string());
        }
    }
    Ok(estimated)
}

/// 宿主回传多文件/原图的暂存目标（或声明创建失败）。
pub(crate) fn handle_target(req: &Request) -> Response {
    let mut jobs = lock_jobs();
    let Some(job) = jobs.get_mut(&req.job_id) else {
        return error(OP_TARGET, "job 不存在或已结束");
    };
    job.last_touch = Instant::now();
    if job.cancelled {
        return error(OP_TARGET, "导出已取消");
    }
    if job.format == Format::VencSingle {
        return error(OP_TARGET, "单文件导出目标已固定");
    }
    if job.fatal.is_some() {
        return error(OP_TARGET, "导出任务已失败");
    }
    let Some(index) = req.target_file_index else {
        return error(OP_TARGET, "缺少目标文件序号");
    };
    let Some(pending) = job.pending.as_mut() else {
        return error(OP_TARGET, "当前没有待写文件");
    };
    if pending.file_index != index {
        return error(OP_TARGET, "导出目标序号不匹配");
    }
    if pending.target.is_some() || pending.cursor.is_some() || pending.skip {
        return error(OP_TARGET, "导出目标重复提供");
    }
    if req.skip_target {
        pending.skip = true;
        return Response::ok(OP_TARGET);
    }
    let Some(file_id) = req.target_file_id else {
        return error(OP_TARGET, "缺少暂存文件身份");
    };
    if req.target_path.is_empty() {
        return error(OP_TARGET, "缺少暂存路径");
    }
    match ExportTarget::open(&req.target_path, file_id) {
        Ok(target) => {
            pending.target = Some(target);
            Response::ok(OP_TARGET)
        }
        Err(e) => error(OP_TARGET, &e),
    }
}

pub(crate) fn handle_next(worker: &Worker, req: &Request) -> Response {
    let mut jobs = lock_jobs();
    prune_stale(&mut jobs);
    let Some(job) = jobs.get_mut(&req.job_id) else {
        return error(OP_NEXT, "job 不存在或已结束");
    };
    job.last_touch = Instant::now();

    if job.cancelled {
        return event(OP_NEXT, simple("cancelled"));
    }
    if let Some(message) = job.fatal.clone() {
        return error(OP_NEXT, &message);
    }
    if job.finished {
        return event(OP_NEXT, simple("done"));
    }
    if let Some(outcome) = job.ready_photo.take() {
        return event(OP_NEXT, photo_event(&outcome));
    }

    // ===== 多文件/原图：当前文件已拿到目标，写入并收尾 =====
    if let Some(mut pending) = job.pending.take() {
        if pending.skip {
            return event(
                OP_NEXT,
                photo_event(&PhotoOutcome {
                    index: pending.file_index,
                    name: pending.name,
                    status: "failed",
                    reason: Some("write-failed"),
                }),
            );
        }
        if pending.target.is_none() && pending.cursor.is_none() {
            job.pending = Some(pending);
            job.fatal = Some("导出目标未就绪".to_string());
            return error(OP_NEXT, "导出目标未就绪");
        }
        let category_index = job.catalog_index_by_id.get(&pending.id).copied();
        let result = step_pending(
            worker,
            job.format,
            job.token.as_str(),
            job.catalog.as_ref(),
            category_index,
            &mut pending,
        );
        match result {
            Ok(StepOutcome::Progress { processed }) => {
                let payload = progress_event(
                    pending.file_index,
                    &pending.name,
                    processed,
                    pending.size,
                );
                job.pending = Some(pending);
                return event(OP_NEXT, payload);
            }
            Ok(StepOutcome::Done(total)) => {
                let index = pending.file_index;
                let name = pending.name.clone();
                job.ready_photo = Some(PhotoOutcome {
                    index,
                    name,
                    status: "ok",
                    reason: None,
                });
                let mut payload = simple("file_end");
                payload.file_index = Some(index);
                payload.file_ok = Some(true);
                payload.total_bytes = Some(total);
                return event(OP_NEXT, payload);
            }
            Err(FileFailure::Photo(reason)) => {
                let index = pending.file_index;
                let name = pending.name.clone();
                job.ready_photo = Some(PhotoOutcome {
                    index,
                    name,
                    status: "failed",
                    reason: Some(reason),
                });
                let mut payload = simple("file_end");
                payload.file_index = Some(index);
                payload.file_ok = Some(false);
                payload.reason = Some(reason.to_string());
                return event(OP_NEXT, payload);
            }
            Err(FileFailure::TooLarge) => {
                return error_code(OP_NEXT, "E_EXPORT_TOO_LARGE", "容器体积超过单文件上限");
            }
            Err(FileFailure::Fatal(message)) => {
                job.fatal = Some(message.clone());
                return error(OP_NEXT, &message);
            }
        }
    }

    // ===== venc-single：逐项有界写入共享容器 =====
    if job.format == Format::VencSingle {
        if job.single_item.is_none() {
            if job.index >= job.ids.len() {
                return finish_single(job);
            }
            match start_single_item(worker, job) {
                StartResult::Started => {}
                StartResult::ItemFailed(outcome) => {
                    return event(OP_NEXT, photo_event(&outcome));
                }
                StartResult::Finished(resp) => return *resp,
                StartResult::Venc(err) => return venc_error(OP_NEXT, err),
                StartResult::Fatal(message) => {
                    job.fatal = Some(message.clone());
                    return error(OP_NEXT, &message);
                }
            }
        }
        return match step_single_item(worker, job) {
            SingleStep::Progress { processed } => {
                let Some(item) = job.single_item.as_ref() else {
                    job.fatal = Some("单文件导出状态非法".to_string());
                    return error(OP_NEXT, "单文件导出状态非法");
                };
                event(
                    OP_NEXT,
                    progress_event(item.file_index, &item.name, processed, item.meta.size),
                )
            }
            SingleStep::ItemOk { index, name } => event(
                OP_NEXT,
                photo_event(&PhotoOutcome {
                    index,
                    name,
                    status: "ok",
                    reason: None,
                }),
            ),
            SingleStep::ItemFailed { index, name, reason } => event(
                OP_NEXT,
                photo_event(&PhotoOutcome {
                    index,
                    name,
                    status: "failed",
                    reason: Some(reason),
                }),
            ),
            SingleStep::Venc(err) => venc_error(OP_NEXT, err),
            SingleStep::Fatal(message) => {
                job.fatal = Some(message.clone());
                error(OP_NEXT, &message)
            }
        };
    }

    // ===== 全部照片处理完成 =====
    if job.index >= job.ids.len() {
        job.finished = true;
        return event(OP_NEXT, simple("done"));
    }

    let index = job.index;
    job.index += 1;

    // ===== 多文件/原图：准备清单并通知宿主创建目标 =====
    let id = job.ids[index];
    match prepare_file(worker, job.format, index, id) {
        Ok(pending) => {
            let mut payload = simple("file_begin");
            payload.file_index = Some(pending.file_index);
            payload.file_name = Some(pending.name.clone());
            payload.mime = Some(pending.mime.clone());
            payload.size = Some(pending.size);
            job.pending = Some(pending);
            event(OP_NEXT, payload)
        }
        Err(outcome) => event(OP_NEXT, photo_event(&outcome)),
    }
}

pub(crate) fn handle_cancel(req: &Request) -> Response {
    let mut jobs = lock_jobs();
    if let Some(job) = jobs.get_mut(&req.job_id) {
        job.cancelled = true;
        job.pending = None;
        job.single_item = None;
        job.single_target = None;
        job.container = None;
    }
    Response::ok("photo_export_job_cancel")
}

pub(crate) fn handle_end(req: &Request) -> Response {
    lock_jobs().remove(&req.job_id);
    Response::ok("photo_export_job_end")
}

fn prune_stale(jobs: &mut HashMap<String, Job>) {
    let now = Instant::now();
    jobs.retain(|_, job| now.saturating_duration_since(job.last_touch) < JOB_IDLE_TTL);
}

fn lock_jobs() -> std::sync::MutexGuard<'static, HashMap<String, Job>> {
    JOBS.lock().unwrap_or_else(|poison| poison.into_inner())
}

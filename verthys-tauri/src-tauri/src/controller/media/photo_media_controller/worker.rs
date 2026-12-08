/*
 * worker IPC 桥接与导入/还原共享辅助
 *
 * 职责边界：统一封装阻塞 worker 调用、回包解析、路径批授权、job 生命周期、
 * 分块缓冲提交、meta 追加、进度推送与作业 ID 生成。导入、读取、导出、
 * 还原四条流水线共用本模块，禁止各自复制协议细节。
 */

use crate::constants::record_types::{
    TYPE_PHOTO_CHUNK, TYPE_PHOTO_CHUNK_SET, TYPE_PHOTO_PREVIEW,
};
use crate::controller::vault::verthys_batch_controller::submit_writer_cmd;
use crate::state::import_writer::{self, BatchAppendOutcome, ChunkAppendOutcome, WriterCommand};
use crate::state::AppState;
use crate::util::contracts::{BatchRecordInput, ChunkBlob};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::ipc::Channel;
use tauri::Manager;

use super::*;

/// 源文件路径安全校验：字符级校验 + 系统关键目录拒绝。
///
/// 无法 canonicalize 的路径（文件已移除 / 无权限）交给 worker 按文件级错误
/// 报告，不能让单个不可解析文件毁掉整批导入。
pub(super) fn ensure_source_allowed(path: &str) -> Result<(), String> {
    if path.is_empty() || path.contains('\0') {
        return Err("文件路径非法".to_string());
    }
    crate::util::path::validate_path_input(path).map_err(|_| "文件路径非法".to_string())?;
    if let Ok(canonical) = std::fs::canonicalize(path) {
        if crate::controller::files::file_controller::is_system_critical_path(&canonical) {
            return Err("拒绝读取系统关键目录".to_string());
        }
    }
    Ok(())
}

pub(super) async fn send_worker(
    app: &tauri::AppHandle,
    payload: serde_json::Value,
    timeout: Duration,
) -> Result<String, String> {
    let app = app.clone();
    let json = payload.to_string();
    match tauri::async_runtime::spawn_blocking(move || {
        app.state::<AppState>()
            .send_with_timeout(&json, timeout)
    })
    .await
    {
        Ok(result) => result,
        Err(e) => Err(format!("worker 通信任务异常: {}", e)),
    }
}

pub(super) fn parse_reply(what: &str, raw: &str) -> Result<WorkerReply, String> {
    serde_json::from_str(raw).map_err(|e| format!("{} 响应解析失败: {}", what, e))
}

pub(super) async fn authorize_batch(
    app: &tauri::AppHandle,
    job_id: &str,
    paths: &[String],
) -> Result<(), String> {
    let raw = send_worker(
        app,
        serde_json::json!({
            "op": "authorize_path_batch",
            "job_id": job_id,
            "paths": paths,
        }),
        AUTHORIZE_TIMEOUT,
    )
    .await?;
    let reply = parse_reply("authorize_path_batch", &raw)?;
    if reply.ok {
        Ok(())
    } else {
        Err(reply
            .error
            .unwrap_or_else(|| "照片路径授权失败".to_string()))
    }
}

pub(super) async fn begin_job(
    app: &tauri::AppHandle,
    job_id: &str,
    paths: &[String],
    committed_entry_keys: &[String],
) -> Result<(), String> {
    let raw = send_worker(
        app,
        serde_json::json!({
            "op": "photo_import_job_begin",
            "job_id": job_id,
            "paths": paths,
            "committed_entry_keys": committed_entry_keys,
        }),
        BEGIN_TIMEOUT,
    )
    .await?;
    let reply = parse_reply("photo_import_job_begin", &raw)?;
    if reply.ok {
        Ok(())
    } else {
        Err(reply
            .error
            .unwrap_or_else(|| "照片导入任务建立失败".to_string()))
    }
}

pub(super) async fn end_job(app: &tauri::AppHandle, job_id: &str) -> Result<(), String> {
    let raw = send_worker(
        app,
        serde_json::json!({"op": "photo_import_job_end", "job_id": job_id}),
        END_TIMEOUT,
    )
    .await?;
    let reply = parse_reply("photo_import_job_end", &raw)?;
    if reply.ok {
        Ok(())
    } else {
        Err(reply
            .error
            .unwrap_or_else(|| "照片导入任务结束失败".to_string()))
    }
}

/// 收尾单文件：worker 校验块数与增量哈希后返回 meta 密文。
///
/// 视频必须携带 `chunk_set_id`（宿主上传媒体索引后获得）；照片为 None。
pub(super) async fn finish_job(
    app: &tauri::AppHandle,
    job_id: &str,
    chunk_ids: &[u64],
    chunk_set_id: Option<u64>,
) -> Result<PhotoFinishPayload, String> {
    let raw = send_worker(
        app,
        serde_json::json!({
            "op": "photo_import_job_finish",
            "job_id": job_id,
            "chunk_ids": chunk_ids,
            "chunk_set_id": chunk_set_id.unwrap_or(0),
        }),
        FINISH_TIMEOUT,
    )
    .await?;
    let reply = parse_reply("photo_import_job_finish", &raw)?;
    if !reply.ok {
        return Err(reply
            .error
            .unwrap_or_else(|| "照片收尾失败".to_string()));
    }
    reply
        .photo_finish
        .ok_or_else(|| "照片收尾响应缺少结果".to_string())
}

/// 视频媒体索引阶段：worker 校验数据块数并暂存索引密文。
///
/// 导入与还原共用同一阶段协议，仅 op 不同；调用方显式传入避免两处漂移。
pub(super) async fn index_job(
    app: &tauri::AppHandle,
    op: &str,
    job_id: &str,
    chunk_ids: &[u64],
) -> Result<PhotoIndexPayload, String> {
    let raw = send_worker(
        app,
        serde_json::json!({
            "op": op,
            "job_id": job_id,
            "chunk_ids": chunk_ids,
        }),
        FINISH_TIMEOUT,
    )
    .await?;
    let reply = parse_reply(op, &raw)?;
    if !reply.ok {
        return Err(reply
            .error
            .unwrap_or_else(|| "视频索引生成失败".to_string()));
    }
    reply
        .photo_index
        .ok_or_else(|| "视频索引响应缺少结果".to_string())
}

/// 上传媒体索引为块集记录：密文留在 worker 暂存区，宿主只提交引用。
pub(super) async fn upload_media_index(
    app: &tauri::AppHandle,
    job_id: &str,
    file: &mut FileProgress,
    index: PhotoIndexPayload,
) -> Result<u64, String> {
    let writer = import_writer::ensure(app)?;
    let chunks = vec![ChunkBlob {
        chunk_key: index.chunk_key,
        data_b64: String::new(),
        rtype: Some(TYPE_PHOTO_CHUNK_SET),
        staged: true,
        job_id: job_id.to_string(),
        chunk_hash: index.chunk_hash,
    }];
    let (reply_tx, reply_rx) =
        tokio::sync::oneshot::channel::<Result<ChunkAppendOutcome, String>>();
    let cmd = WriterCommand::AppendChunks {
        chunks,
        reply: reply_tx,
    };
    let outcome = submit_writer_cmd(&writer, cmd, reply_rx).await?;
    if !outcome.failed_indices.is_empty() || outcome.ids.len() != 1 {
        return Err("媒体索引写入被拒绝".to_string());
    }
    let id = outcome.ids[0];
    if id == 0 {
        return Err("媒体索引未分配记录 ID".to_string());
    }
    file.index_chunk_id = Some(id);
    Ok(id)
}

/* ------------------------------------------------------------------ *
 * 写者通道辅助                                                        *
 * ------------------------------------------------------------------ */

/// 提交当前缓冲的全部块；块数/失败下标/0 ID 任一异常即视为该文件失败
pub(super) async fn flush_chunk_buffer(
    app: &tauri::AppHandle,
    file: &mut FileProgress,
) -> Result<(), String> {
    if file.buffer.is_empty() {
        return Ok(());
    }
    let writer = import_writer::ensure(app)?;
    let chunks = std::mem::take(&mut file.buffer);
    let expected = chunks.len();
    let (reply_tx, reply_rx) =
        tokio::sync::oneshot::channel::<Result<ChunkAppendOutcome, String>>();
    let cmd = WriterCommand::AppendChunks {
        chunks,
        reply: reply_tx,
    };
    let outcome = submit_writer_cmd(&writer, cmd, reply_rx).await?;
    if !outcome.failed_indices.is_empty() || outcome.ids.len() != expected {
        return Err("照片块写入被拒绝".to_string());
    }
    if outcome.ids.contains(&0) {
        return Err("照片块未分配记录 ID".to_string());
    }
    file.chunk_ids.extend(outcome.ids);
    Ok(())
}

/// 把 worker 返回的暂存块引用加入缓冲。
///
/// 照片导入只接受 worker 暂存通道：引用不完整或 worker 未启用暂存即失败，
/// 绝不回退到内联块密文（回退会重新引入 base64 大字符串搬运）。
pub(super) fn buffer_staged_chunk(
    file: &mut FileProgress,
    job_id: &str,
    photo: &PhotoPayload,
) -> Result<(), String> {
    if photo.chunk_staged != Some(true) {
        return Err("worker 未启用块暂存通道".to_string());
    }
    let chunk_key = photo.chunk_key.clone().unwrap_or_default();
    let chunk_hash = photo.chunk_hash.clone().unwrap_or_default();
    if chunk_key.is_empty() || chunk_hash.is_empty() {
        return Err("worker 返回的暂存块引用不完整".to_string());
    }
    file.chunk_hashes.push(chunk_hash.clone());
    file.buffer.push(ChunkBlob {
        chunk_key,
        data_b64: String::new(),
        rtype: Some(TYPE_PHOTO_CHUNK),
        staged: true,
        job_id: job_id.to_string(),
        chunk_hash,
    });
    Ok(())
}

/* ------------------------------------------------------------------ *
 * meta 批量攒批：跨照片合并 meta+preview，减少 C 事务与锚点提交
 * ------------------------------------------------------------------ */

/// 每批合并的照片数。每张最多 meta+preview 两条记录，64 张 ≤ 128 条，
/// 落在写者单子批上限内；批次字节超限时写者会再切子批。
pub(super) const META_BATCH_PHOTOS: usize = 64;

pub(super) struct PendingMetaEntry {
    record_start: usize,
    record_count: usize,
    item: PhotoImportItem,
    file_index: Option<u32>,
    file_name: String,
    batch_offset: u32,
}

#[derive(Default)]
pub(super) struct PendingMetaBatch {
    records: Vec<BatchRecordInput>,
    entries: Vec<PendingMetaEntry>,
}

impl PendingMetaBatch {
    pub(super) fn should_flush(&self) -> bool {
        self.entries.len() >= META_BATCH_PHOTOS
    }
}

/// 将一张照片的 meta+preview 追加到待提交批次（不落盘）。
/// 依赖写者按 entry_key 做幂等去重。
pub(super) fn queue_meta(
    batch: &mut PendingMetaBatch,
    file: &FileProgress,
    finish: &PhotoFinishPayload,
    batch_offset: u32,
) {
    let record_start = batch.records.len();
    batch.records.push(BatchRecordInput {
        rtype: PHOTO_META_RTYPE,
        name: finish.record_name.clone(),
        entry_key: file.entry_key.clone(),
        data_b64: finish.meta_b64.clone(),
        /* 视频 meta 只引用媒体索引 ID，但台账领属必须同时覆盖数据块与
         * 索引记录；两者都在本会话上传，可被写者校验。 */
        chunk_ids: Some(file.ownership_ids()),
        chunk_hashes: Some(file.chunk_hashes.clone()),
    });
    let mut record_count = 1usize;
    /* 预览与 meta 共用条目键：同一批次提交，导入重试时一起幂等跳过。
     * 预览是派生缓存，缺失不影响照片可用性。 */
    if let (Some(preview_b64), Some(preview_name)) =
        (finish.preview_b64.as_ref(), finish.preview_record_name.as_ref())
    {
        batch.records.push(BatchRecordInput {
            rtype: TYPE_PHOTO_PREVIEW,
            name: preview_name.clone(),
            entry_key: file.entry_key.clone(),
            data_b64: preview_b64.clone(),
            chunk_ids: None,
            chunk_hashes: None,
        });
        record_count += 1;
    }
    batch.entries.push(PendingMetaEntry {
        record_start,
        record_count,
        item: PhotoImportItem {
            meta_id: 0,
            name: finish.record_name.clone(),
            display_name: file.file_name.clone(),
            thumb_b64: file.thumb_b64.clone(),
            size: file.size,
            mime: file.mime.clone(),
            file_hash: file.file_hash.clone(),
            media_kind: file.media_kind.clone(),
            duration_ms: file.duration_ms,
            animated: file.animated,
        },
        file_index: file.file_index,
        file_name: file.file_name.clone(),
        batch_offset,
    });
}

/// 提交当前攒批。失败按条/按批计入 failed_records，不中止导入。
pub(super) async fn flush_meta_batch(
    app: &tauri::AppHandle,
    batch: &mut PendingMetaBatch,
    imported: &mut Vec<PhotoImportItem>,
    totals: &mut ImportTotals,
    failed_records: &mut Vec<PhotoImportFailure>,
) {
    if batch.records.is_empty() {
        return;
    }
    let records = std::mem::take(&mut batch.records);
    let entries = std::mem::take(&mut batch.entries);

    let writer = match import_writer::ensure(app) {
        Ok(w) => w,
        Err(e) => {
            log::warn!("[photo_import] meta 写者不可用: {}", e);
            for entry in &entries {
                record_meta_failure(totals, failed_records, entry, "server-rejected", true);
            }
            return;
        }
    };
    let (reply_tx, reply_rx) =
        tokio::sync::oneshot::channel::<Result<BatchAppendOutcome, String>>();
    let cmd = WriterCommand::AppendPending {
        records,
        progress: None,
        reply: reply_tx,
    };
    let outcome = match submit_writer_cmd(&writer, cmd, reply_rx).await {
        Ok(o) => o,
        Err(e) => {
            log::warn!("[photo_import] meta 批量写入失败: {}", e);
            let storage_full = is_storage_full(&e);
            let reason = if storage_full {
                "storage-full"
            } else {
                "server-rejected"
            };
            for entry in &entries {
                record_meta_failure(totals, failed_records, entry, reason, !storage_full);
            }
            return;
        }
    };

    apply_meta_outcome(entries, &outcome, imported, totals, failed_records);
}

/// 把一次批量写入结果映射回逐照片语义；与写者解耦，便于单测。
fn apply_meta_outcome(
    entries: Vec<PendingMetaEntry>,
    outcome: &BatchAppendOutcome,
    imported: &mut Vec<PhotoImportItem>,
    totals: &mut ImportTotals,
    failed_records: &mut Vec<PhotoImportFailure>,
) {
    for entry in entries {
        let meta_id = outcome.ids.get(entry.record_start).copied().unwrap_or(0);
        let meta_failed = outcome
            .failed_indices
            .contains(&(entry.record_start as u64));
        if meta_id > 0 {
            /* 预览失败只丢派生缓存，照片本身已导入。 */
            if entry.record_count > 1 {
                let preview_failed = outcome.failed_indices.iter().any(|idx| {
                    *idx > entry.record_start as u64
                        && *idx < (entry.record_start + entry.record_count) as u64
                });
                if preview_failed {
                    log::warn!(
                        "[photo_import] 预览记录写入失败（照片已导入）: index={}",
                        entry.record_start + 1
                    );
                }
            }
            let mut item = entry.item;
            item.meta_id = meta_id;
            imported.push(item);
        } else if meta_failed {
            record_meta_failure(totals, failed_records, &entry, "server-rejected", true);
        } else {
            totals.skipped += 1;
        }
    }
}

fn record_meta_failure(
    totals: &mut ImportTotals,
    failed_records: &mut Vec<PhotoImportFailure>,
    entry: &PendingMetaEntry,
    reason: &str,
    retryable: bool,
) {
    totals.failed += 1;
    failed_records.push(PhotoImportFailure {
        index: entry
            .batch_offset
            .saturating_add(entry.file_index.unwrap_or(0)),
        name: meta_name(&entry.file_name),
        reason: reason.to_string(),
        retryable,
    });
}

/* ------------------------------------------------------------------ *
 * 失败归类                                                            *
 * ------------------------------------------------------------------ */

pub(super) fn is_storage_full(msg: &str) -> bool {
    msg.contains("ERR_0000000F")
}

/// worker skipped 的原因文本 → 前端既有枚举
pub(super) fn map_skipped_reason(reason: &str) -> (&'static str, bool) {
    if reason.contains("超过单张照片上限") || reason.contains("超过单个视频上限") {
        ("file-too-large", false)
    } else if reason.contains("容器暂不支持")
        || reason.contains("视频容器")
        || reason.contains("转封装")
        || reason.contains("编码不受支持")
        || reason.contains("视频解码不可用")
        || reason.contains("音频轨不可解码")
        || reason.contains("HDR")
    {
        ("unsupported-codec", false)
    } else if reason.contains("探测")
        || reason.contains("视频帧")
        || reason.contains("打开视频")
        || reason.contains("视频轨不可用")
        || reason.contains("视频时长")
        || reason.contains("视频尺寸")
    {
        ("probe-failed", false)
    } else if reason.contains("加密") {
        ("encrypt-failed", false)
    } else if reason.contains("授权") {
        // 授权过期可通过重试恢复；本地读取失败需要用户介入
        ("read-failed", true)
    } else if reason.contains("读取")
        || reason.contains("打开")
        || reason.contains("定位")
        || reason.contains("为空")
        || reason.contains("不支持")
    {
        ("read-failed", false)
    } else {
        ("unknown", false)
    }
}

pub(super) fn meta_name(file_name: &str) -> String {
    format!("meta_{}", file_name)
}

pub(super) fn record_file_failure(
    totals: &mut ImportTotals,
    failed_records: &mut Vec<PhotoImportFailure>,
    file: &mut FileProgress,
    batch_offset: u32,
    reason: &str,
    retryable: bool,
) {
    if file.failure_recorded {
        return;
    }
    file.failure_recorded = true;
    totals.failed += 1;
    failed_records.push(PhotoImportFailure {
        index: batch_offset.saturating_add(file.file_index.unwrap_or(0)),
        name: meta_name(&file.file_name),
        reason: reason.to_string(),
        retryable,
    });
}

pub(super) fn is_job_gone(err: &str) -> bool {
    err.contains("job 不存在") || err.contains("已结束")
}

/// 丢弃残留导入会话（锁库/崩溃后未 end）：不压缩 WAL，保留磁盘续传状态。
///
/// 只丢弃绑定到其他容器路径的会话；当前容器的活跃会话（例如清藏在导入）
/// 不在此处抢占，调用方继续按 E_IMPORT_SESSION_BUSY 提示用户。
pub(super) fn discard_stale_import_session(app: &tauri::AppHandle) -> bool {
    let state = app.state::<AppState>();
    let current = state.verthys_session_path();
    let stale = {
        let mut guard = state.lock_import_session();
        let belongs_to_current = guard
            .as_ref()
            .map(|session| current.as_deref() == Some(session.verthys_path.as_str()))
            .unwrap_or(false);
        if belongs_to_current {
            None
        } else {
            guard.take()
        }
    };
    match stale {
        Some(session) => {
            log::warn!(
                "[photo_media] 丢弃残留导入会话 import_id={}（保留磁盘 WAL）",
                session.import_id
            );
            state.set_bulk_defer(false);
            true
        }
        None => false,
    }
}

/* ------------------------------------------------------------------ *
 * 进度推送                                                            *
 * ------------------------------------------------------------------ */

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_progress(
    channel: &Channel<PhotoImportProgress>,
    totals: &ImportTotals,
    phase: &str,
    current_name: &str,
    current_chunk: u32,
    total_chunks: u32,
    elapsed: Duration,
    bytes_done: u64,
    bytes_total: u64,
    media_kind: &str,
) {
    let percent = if phase == PHASE_FINISHING || phase == PHASE_DONE {
        100
    } else {
        totals
            .done
            .saturating_mul(100)
            .checked_div(totals.total)
            .map_or(0, |value| value.min(99) as u8)
    };
    // 进度只是展示，Channel 断开不应阻断存储路径
    let _ = channel.send(PhotoImportProgress {
        total_files: totals.total,
        done_files: totals.done,
        skipped: totals.skipped,
        failed: totals.failed,
        current_name: current_name.to_string(),
        current_chunk,
        total_chunks,
        percent,
        elapsed_ms: elapsed.as_millis() as u64,
        phase: phase.to_string(),
        bytes_done,
        bytes_total,
        media_kind: media_kind.to_string(),
    });
}

/* ------------------------------------------------------------------ *
 * job_id 生成                                                         *
 * ------------------------------------------------------------------ */

pub(super) fn generate_job_id() -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let mut rand_buf = [0u8; 4];
    let random = match getrandom::getrandom(&mut rand_buf) {
        Ok(()) => u32::from_le_bytes(rand_buf),
        // 随机源不可用时用时间低位兜底：job_id 只需进程内唯一
        Err(_) => ts as u32,
    };
    format!("photo-{}-{:x}", ts, random)
}

pub(super) fn failure_result(
    total: u64,
    started: Instant,
    error: String,
    error_code: Option<String>,
) -> PhotoImportResult {
    PhotoImportResult {
        ok: false,
        imported: Vec::new(),
        failed_records: Vec::new(),
        skipped: 0,
        total,
        elapsed_ms: started.elapsed().as_millis() as u64,
        error: Some(error),
        error_code,
        cancelled: false,
    }
}

pub(super) async fn authorize_batch_for(
    app: &tauri::AppHandle,
    job_id: &str,
    paths: &[String],
    target_op: &str,
) -> Result<(), String> {
    let raw = send_worker(
        app,
        serde_json::json!({
            "op": "authorize_path_batch",
            "job_id": job_id,
            "paths": paths,
            "target_op": target_op,
        }),
        AUTHORIZE_TIMEOUT,
    )
    .await?;
    let reply = parse_reply("authorize_path_batch", &raw)?;
    if reply.ok {
        Ok(())
    } else {
        Err(reply
            .error
            .unwrap_or_else(|| "备份还原路径授权失败".to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        apply_meta_outcome, map_skipped_reason, queue_meta, PendingMetaBatch,
    };
    use crate::controller::media::photo_media_controller::types::{
        FileProgress, ImportTotals, PhotoFinishPayload,
    };
    use crate::state::import_writer::BatchAppendOutcome;

    fn file(index: u32, name: &str) -> FileProgress {
        FileProgress {
            file_index: Some(index),
            file_name: name.to_string(),
            entry_key: format!("key-{index}"),
            ..Default::default()
        }
    }

    fn finish(name: &str, preview: bool) -> PhotoFinishPayload {
        PhotoFinishPayload {
            meta_b64: format!("meta-{name}"),
            record_name: format!("record-{name}"),
            preview_b64: preview.then(|| format!("preview-{name}")),
            preview_record_name: preview.then(|| format!("preview-record-{name}")),
            animated: None,
            file_hash: Some(format!("hash-{name}")),
        }
    }

    fn outcome(ids: Vec<u64>, failed: Vec<u64>) -> BatchAppendOutcome {
        BatchAppendOutcome {
            batch_id: 1,
            ids,
            failed_indices: failed,
            processed_in_batch: 0,
            skipped_in_batch: 0,
            committed_in_batch: 0,
            total_committed: 0,
            elapsed_ms: 0,
        }
    }

    /// 跨照片攒批：两张照片合成 3 条记录；导入/失败/跳过按记录位置映射回照片。
    #[test]
    fn meta_batch_maps_outcomes_back_to_photos() {
        let mut batch = PendingMetaBatch::default();
        queue_meta(&mut batch, &file(0, "a.jpg"), &finish("a", true), 0);
        queue_meta(&mut batch, &file(1, "b.jpg"), &finish("b", false), 0);
        assert_eq!(batch.records.len(), 3);
        assert_eq!(batch.entries.len(), 2);
        assert!(!batch.should_flush());

        let mut imported = Vec::new();
        let mut totals = ImportTotals::default();
        let mut failed = Vec::new();
        apply_meta_outcome(
            std::mem::take(&mut batch.entries),
            &outcome(vec![11, 0, 0], vec![1, 2]),
            &mut imported,
            &mut totals,
            &mut failed,
        );
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].meta_id, 11);
        assert_eq!(imported[0].display_name, "a.jpg");
        assert_eq!(totals.failed, 1);
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].index, 1);

        let mut batch = PendingMetaBatch::default();
        queue_meta(&mut batch, &file(2, "c.jpg"), &finish("c", true), 0);
        queue_meta(&mut batch, &file(3, "d.jpg"), &finish("d", false), 0);
        let mut imported = Vec::new();
        let mut totals = ImportTotals::default();
        let mut failed = Vec::new();
        apply_meta_outcome(
            std::mem::take(&mut batch.entries),
            &outcome(vec![0, 0, 21], vec![]),
            &mut imported,
            &mut totals,
            &mut failed,
        );
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].meta_id, 21);
        assert_eq!(totals.skipped, 1);
        assert!(failed.is_empty());
    }

    /// 达到 64 张时触发一次批量提交，而不是逐张提交。
    #[test]
    fn meta_batch_flushes_every_64_photos() {
        let mut batch = PendingMetaBatch::default();
        for i in 0..63 {
            queue_meta(&mut batch, &file(i, "x.jpg"), &finish("x", false), 0);
            assert!(!batch.should_flush());
        }
        queue_meta(&mut batch, &file(63, "x.jpg"), &finish("x", false), 0);
        assert!(batch.should_flush());
        assert_eq!(batch.records.len(), 64);
    }

    #[test]
    fn video_skip_reasons_map_to_stable_codes() {
        assert_eq!(
            map_skipped_reason("文件超过单个视频上限（10 > 5 字节）"),
            ("file-too-large", false)
        );
        assert_eq!(
            map_skipped_reason("AVI 容器暂不支持，请先转封装为 MP4"),
            ("unsupported-codec", false)
        );
        assert_eq!(
            map_skipped_reason("视频编码不受支持（仅 H.264 / HEVC）"),
            ("unsupported-codec", false)
        );
        assert_eq!(
            map_skipped_reason("音频轨不可解码，已拒绝导入"),
            ("unsupported-codec", false)
        );
        assert_eq!(
            map_skipped_reason("无法解码视频帧，已拒绝导入"),
            ("probe-failed", false)
        );
        assert_eq!(
            map_skipped_reason("读取视频块失败: 句柄无效"),
            ("read-failed", false)
        );
    }
}

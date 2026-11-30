/*
 * controller/media/photo_media_controller/restore/run — 还原主循环
 *
 * 职责边界：读取 worker 还原帧、块暂存/提交、单文件收尾与 meta 落库、
 * 进度聚合、取消与导入会话收口。不负责命令入口与结果契约拼装。
 */

use crate::controller::vault::verthys_batch_controller::{
    verthys_import_begin, verthys_import_end, IMPORT_SESSION_BUSY_CODE,
};
use crate::state::AppState;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::ipc::Channel;
use tauri::Manager;

use super::super::*;
use super::finish::{append_restored_meta, finish_restore_photo};
use super::{end_restore_job, RestoreExtras};

const RESTORE_NEXT_TIMEOUT: Duration = Duration::from_secs(120);

/// 备份还原批次时间戳序：与前端 `nextImportTimestamp` 同语义，
/// 保证 `parsed_<ts>_<index>` 记录名跨批次唯一。
static LAST_IMPORT_TIMESTAMP: AtomicI64 = AtomicI64::new(0);

pub(super) fn next_import_timestamp() -> i64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64;
    let mut previous = LAST_IMPORT_TIMESTAMP.load(Ordering::SeqCst);
    loop {
        let next = now.max(previous.saturating_add(1));
        match LAST_IMPORT_TIMESTAMP.compare_exchange(
            previous,
            next,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => return next,
            Err(current) => previous = current,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_restore(
    app: &tauri::AppHandle,
    job_id: &str,
    cancel: Arc<AtomicBool>,
    path: String,
    token: String,
    expected_hashes: Vec<String>,
    expected_catalog_hash: String,
    channel: Channel<PhotoImportProgress>,
    started: Instant,
    extras: &mut RestoreExtras,
) -> PhotoImportResult {
    let mut totals = ImportTotals {
        total: expected_hashes.len() as u64,
        ..Default::default()
    };
    let mut imported: Vec<PhotoImportItem> = Vec::new();
    let mut failed_records: Vec<PhotoImportFailure> = Vec::new();
    let mut cancelled = false;
    let mut session_error: Option<String> = None;
    let mut file = FileProgress::default();
    let mut skip_current = false;
    let import_timestamp = next_import_timestamp();
    let mut grant_refreshed_at = Instant::now();
    let path_for_grant = path.clone();

    emit_progress(
        &channel,
        &totals,
        PHASE_SCANNING,
        "",
        0,
        0,
        started.elapsed(),
        0,
        0,
        "",
    );

    if let Err(e) =
        authorize_batch_for(app, job_id, std::slice::from_ref(&path), "photo_restore").await
    {
        return PhotoImportResult {
            ok: false,
            imported,
            failed_records,
            skipped: 0,
            total: totals.total,
            elapsed_ms: started.elapsed().as_millis() as u64,
            error: Some(e),
            error_code: None,
            cancelled: false,
        };
    }

    let mut begin = match verthys_import_begin(app.clone(), app.state::<AppState>(), None, Some(true)).await {
        Ok(resp) => resp,
        Err(e) => {
            let _ = end_restore_job(app, job_id).await;
            return PhotoImportResult {
                ok: false,
                imported,
                failed_records,
                skipped: 0,
                total: totals.total,
                elapsed_ms: started.elapsed().as_millis() as u64,
                error: Some(e),
                error_code: None,
                cancelled: false,
            };
        }
    };
    if !begin.ok
        && begin.error_code.as_deref() == Some(IMPORT_SESSION_BUSY_CODE)
        && discard_stale_import_session(app)
    {
        log::warn!("[photo_restore] 已丢弃其他容器的残留导入会话，重试建立会话");
        begin = match verthys_import_begin(app.clone(), app.state::<AppState>(), None, Some(true)).await {
            Ok(resp) => resp,
            Err(e) => {
                let _ = end_restore_job(app, job_id).await;
                return PhotoImportResult {
                    ok: false,
                    imported,
                    failed_records,
                    skipped: 0,
                    total: totals.total,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    error: Some(e),
                    error_code: None,
                    cancelled: false,
                };
            }
        };
    }
    if !begin.ok {
        let _ = end_restore_job(app, job_id).await;
        return PhotoImportResult {
            ok: false,
            imported,
            failed_records,
            skipped: 0,
            total: totals.total,
            elapsed_ms: started.elapsed().as_millis() as u64,
            error: begin.error,
            error_code: begin.error_code,
            cancelled: false,
        };
    }
    let committed: HashSet<String> = begin.entry_keys.unwrap_or_default().into_iter().collect();
    let committed_ids = begin.committed_ids.unwrap_or_default();

    let begin_restore = send_worker(
        app,
        serde_json::json!({
            "op": "photo_restore_job_begin",
            "job_id": job_id,
            "path": path_for_grant.clone(),
            "token": token,
            "expected_hashes": expected_hashes,
            "expected_catalog_hash": expected_catalog_hash,
        }),
        super::RESTORE_BEGIN_TIMEOUT,
    )
    .await;
    let begin_reply = match begin_restore {
        Ok(raw) => match parse_reply("photo_restore_job_begin", &raw) {
            Ok(reply) => reply,
            Err(e) => {
                let _ = verthys_import_end(app.clone(), app.state::<AppState>(), false).await;
                return PhotoImportResult {
                    ok: false,
                    imported,
                    failed_records,
                    skipped: 0,
                    total: totals.total,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    error: Some(e),
                    error_code: None,
                    cancelled: false,
                };
            }
        },
        Err(e) => {
            let _ = verthys_import_end(app.clone(), app.state::<AppState>(), false).await;
            return PhotoImportResult {
                ok: false,
                imported,
                failed_records,
                skipped: 0,
                total: totals.total,
                elapsed_ms: started.elapsed().as_millis() as u64,
                error: Some(e),
                error_code: None,
                cancelled: false,
            };
        }
    };
    if !begin_reply.ok {
        let _ = verthys_import_end(app.clone(), app.state::<AppState>(), false).await;
        let _ = end_restore_job(app, job_id).await;
        return PhotoImportResult {
            ok: false,
            imported,
            failed_records,
            skipped: 0,
            total: totals.total,
            elapsed_ms: started.elapsed().as_millis() as u64,
            error: begin_reply.error,
            error_code: begin_reply.error_code,
            cancelled: false,
        };
    }

    loop {
        if cancel.load(Ordering::SeqCst) {
            cancelled = true;
            break;
        }
        // 大容器还原可能超过 worker 侧 600s 授权窗口：滚动续期同一路径
        if grant_refreshed_at.elapsed() >= GRANT_REFRESH_INTERVAL {
            if let Err(e) = authorize_batch_for(
                app,
                job_id,
                std::slice::from_ref(&path_for_grant),
                "photo_restore",
            )
            .await
            {
                session_error = Some(e);
                break;
            }
            grant_refreshed_at = Instant::now();
        }
        let raw = match send_worker(
            app,
            serde_json::json!({
                "op": "photo_restore_job_next",
                "job_id": job_id,
                /* 已存在或宿主侧失败的文件：让 worker 只消费帧不暂存，
                 * 避免大视频把暂存预算顶穿而中断整批还原。 */
                "skip_current": skip_current || file.abandoned,
            }),
            RESTORE_NEXT_TIMEOUT,
        )
        .await
        {
            Ok(raw) => raw,
            Err(e) => {
                session_error = Some(e);
                break;
            }
        };
        let reply = match parse_reply("photo_restore_job_next", &raw) {
            Ok(reply) => reply,
            Err(e) => {
                session_error = Some(e);
                break;
            }
        };
        if !reply.ok {
            let err = reply
                .error
                .unwrap_or_else(|| "备份还原失败".to_string());
            if is_job_gone(&err) {
                log::warn!("[photo_restore] worker job 已结束: {}", err);
            } else {
                session_error = Some(err);
            }
            break;
        }
        let catalog_raw = reply.photo_catalog.clone();
        let catalog_warning = reply.photo_catalog_warning.clone();
        let Some(photo) = reply.photo else {
            session_error = Some("备份还原响应缺少 photo 字段".to_string());
            break;
        };

        match photo.status.as_str() {
            "photo" => {
                file = FileProgress {
                    file_index: photo.file_index,
                    file_name: photo.file_name.clone().unwrap_or_default(),
                    mime: photo.mime.clone().unwrap_or_default(),
                    size: photo.size.unwrap_or(0),
                    file_hash: photo.file_hash.clone().unwrap_or_default(),
                    entry_key: photo.entry_key.clone().unwrap_or_default(),
                    thumb_b64: photo.thumb_b64.clone().unwrap_or_default(),
                    media_kind: photo.media_kind.clone().unwrap_or_default(),
                    duration_ms: photo.duration_ms.unwrap_or(0),
                    bytes_total: photo.total_bytes.unwrap_or(0),
                    ..Default::default()
                };
                skip_current = !file.entry_key.is_empty() && committed.contains(&file.entry_key);
            }
            "chunk" => {
                let last = photo
                    .chunk_index
                    .zip(photo.chunk_total)
                    .map(|(index, total)| index.saturating_add(1) >= total)
                    .unwrap_or(false);
                file.bytes_done = photo.processed_bytes.unwrap_or(file.bytes_done);
                if file.bytes_total == 0 {
                    file.bytes_total = photo.total_bytes.unwrap_or(0);
                }
                emit_progress(
                    &channel,
                    &totals,
                    PHASE_IMPORTING,
                    &file.file_name,
                    photo
                        .chunk_index
                        .map(|index| index.saturating_add(1))
                        .unwrap_or(0),
                    photo.chunk_total.unwrap_or(0),
                    started.elapsed(),
                    file.bytes_done,
                    file.bytes_total,
                    &file.media_kind,
                );
                if !skip_current && !file.abandoned {
                    if let Err(e) = buffer_staged_chunk(&mut file, job_id, &photo) {
                        log::warn!(
                            "[photo_restore] 文件 {} 块暂存引用非法: {}",
                            file.file_name,
                            e
                        );
                        file.abandoned = true;
                        record_file_failure(
                            &mut totals,
                            &mut failed_records,
                            &mut file,
                            0,
                            "chunk-upload-failed",
                            true,
                        );
                    } else if file.buffer.len() >= chunk_buffer_limit(&file.media_kind) {
                        if let Err(e) = flush_chunk_buffer(app, &mut file).await {
                            log::warn!(
                                "[photo_restore] 文件 {} 块写入失败: {}",
                                file.file_name,
                                e
                            );
                            file.abandoned = true;
                            let reason = if is_storage_full(&e) {
                                "storage-full"
                            } else {
                                "chunk-upload-failed"
                            };
                            record_file_failure(
                                &mut totals,
                                &mut failed_records,
                                &mut file,
                                0,
                                reason,
                                !is_storage_full(&e),
                            );
                        }
                    }
                }
                if !last {
                    continue;
                }

                if skip_current {
                    if let Some(meta_id) = committed_ids.get(&file.entry_key).copied() {
                        extras.existing.push(PhotoExistingRef {
                            meta_id,
                            file_hash: file.file_hash.clone(),
                            display_name: file.file_name.clone(),
                        });
                    } else {
                        extras.unresolved_existing += 1;
                    }
                    if let Err(e) =
                        finish_restore_photo(app, job_id, &[], None, true).await
                    {
                        session_error = Some(e);
                        break;
                    }
                    totals.skipped += 1;
                } else if file.abandoned {
                    if let Err(e) =
                        finish_restore_photo(app, job_id, &[], None, true).await
                    {
                        session_error = Some(e);
                        break;
                    }
                } else {
                    if let Err(e) = flush_chunk_buffer(app, &mut file).await {
                        log::warn!(
                            "[photo_restore] 文件 {} 尾块写入失败: {}",
                            file.file_name,
                            e
                        );
                        let reason = if is_storage_full(&e) {
                            "storage-full"
                        } else {
                            "chunk-upload-failed"
                        };
                        record_file_failure(
                            &mut totals,
                            &mut failed_records,
                            &mut file,
                            0,
                            reason,
                            !is_storage_full(&e),
                        );
                        if let Err(e) = finish_restore_photo(app, job_id, &[], None, true).await {
                            session_error = Some(e);
                            break;
                        }
                    } else {
                        /* 视频需要先把本次还原的数据块记录聚合成媒体索引，
                         * 宿主上传块集记录后再以 chunkSetId 收尾 meta。 */
                        let mut index_ready = true;
                        let chunk_set_id = if file.is_video() {
                            match index_job(
                                app,
                                "photo_restore_photo_index",
                                job_id,
                                &file.chunk_ids,
                            )
                            .await
                            {
                                Ok(index) => {
                                    match upload_media_index(app, job_id, &mut file, index).await {
                                        Ok(id) => Some(id),
                                        Err(e) => {
                                            log::warn!(
                                                "[photo_restore] 文件 {} 媒体索引写入失败: {}",
                                                file.file_name,
                                                e
                                            );
                                            index_ready = false;
                                            None
                                        }
                                    }
                                }
                                Err(e) => {
                                    log::warn!(
                                        "[photo_restore] 文件 {} 媒体索引生成失败: {}",
                                        file.file_name,
                                        e
                                    );
                                    index_ready = false;
                                    None
                                }
                            }
                        } else {
                            None
                        };
                        if !index_ready {
                            record_file_failure(
                                &mut totals,
                                &mut failed_records,
                                &mut file,
                                0,
                                "chunk-upload-failed",
                                true,
                            );
                            if let Err(e) =
                                finish_restore_photo(app, job_id, &[], None, true).await
                            {
                                session_error = Some(e);
                                break;
                            }
                        } else {
                            let finish = match finish_restore_photo(
                                app,
                                job_id,
                                &file.chunk_ids,
                                chunk_set_id,
                                false,
                            )
                            .await
                            {
                                Ok(finish) => finish,
                                Err(e) => {
                                    session_error = Some(e);
                                    break;
                                }
                            };
                            let record_name = format!(
                                "parsed_{}_{}",
                                import_timestamp,
                                file.file_index.unwrap_or(0)
                            );
                            /* 视频 meta 只引用索引 ID，但台账领属必须覆盖数据块
                             * 与索引记录；两者都在本会话上传。 */
                            let ownership = file.ownership_ids();
                            match append_restored_meta(
                                app,
                                &record_name,
                                &file.entry_key,
                                &finish.meta_b64,
                                &ownership,
                                &file.chunk_hashes,
                            )
                            .await
                            {
                                MetaAppend::Imported(meta_id) => {
                                    imported.push(PhotoImportItem {
                                        meta_id,
                                        name: record_name,
                                        display_name: file.file_name.clone(),
                                        thumb_b64: file.thumb_b64.clone(),
                                        size: file.size,
                                        mime: file.mime.clone(),
                                        file_hash: file.file_hash.clone(),
                                        media_kind: if file.is_video() {
                                            "video".to_string()
                                        } else {
                                            "image".to_string()
                                        },
                                        duration_ms: file.duration_ms,
                                        animated: finish.animated,
                                    })
                                }
                                MetaAppend::Skipped => totals.skipped += 1,
                                MetaAppend::Failed(e) => {
                                    let reason = if is_storage_full(&e) {
                                        "storage-full"
                                    } else {
                                        "server-rejected"
                                    };
                                    record_file_failure(
                                        &mut totals,
                                        &mut failed_records,
                                        &mut file,
                                        0,
                                        reason,
                                        !is_storage_full(&e),
                                    );
                                }
                            }
                        }
                    }
                }

                totals.done += 1;
                emit_progress(
                    &channel,
                    &totals,
                    PHASE_IMPORTING,
                    &file.file_name,
                    0,
                    0,
                    started.elapsed(),
                    0,
                    0,
                    "",
                );
                file = FileProgress::default();
                skip_current = false;
            }
            "done" => {
                extras.catalog = catalog_raw
                    .as_deref()
                    .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
                extras.catalog_warning = catalog_warning.or_else(|| {
                    if catalog_raw.is_some() && extras.catalog.is_none() {
                        Some("分类清单结构非法，导入时已跳过分类".to_string())
                    } else {
                        None
                    }
                });
                if extras.catalog.is_some() && extras.unresolved_existing > 0 {
                    let note = format!(
                        "{} 张已存在照片未匹配到分类",
                        extras.unresolved_existing
                    );
                    extras.catalog_warning = Some(match extras.catalog_warning.take() {
                        Some(prev) => format!("{}；{}", prev, note),
                        None => note,
                    });
                }
                break;
            }
            "cancelled" => {
                cancelled = true;
                break;
            }
            other => {
                session_error = Some(format!("未知的还原状态: {}", other));
                break;
            }
        }
    }

    // 在途照片未收尾：显式释放 worker 状态（失败只记录日志）
    let _ = finish_restore_photo(app, job_id, &[], None, true).await;
    let _ = end_restore_job(app, job_id).await;

    let success = !cancelled && session_error.is_none() && failed_records.is_empty();
    let mut end_error: Option<String> = None;
    let mut end_code: Option<String> = None;
    match verthys_import_end(app.clone(), app.state::<AppState>(), success).await {
        Ok(resp) => {
            if !resp.ok {
                end_error = Some(
                    resp.error
                        .unwrap_or_else(|| "结束导入会话失败".to_string()),
                );
                end_code = resp.error_code;
            }
        }
        Err(e) => end_error = Some(e),
    }

    emit_progress(
        &channel,
        &totals,
        if cancelled {
            PHASE_CANCELLED
        } else {
            PHASE_FINISHING
        },
        "",
        0,
        0,
        started.elapsed(),
        0,
        0,
        "",
    );

    if let Some(end_msg) = end_error {
        let merged = match session_error {
            Some(prev) => format!("{}；{}", prev, end_msg),
            None => end_msg,
        };
        return PhotoImportResult {
            ok: false,
            imported,
            failed_records,
            skipped: totals.skipped,
            total: totals.total,
            elapsed_ms: started.elapsed().as_millis() as u64,
            error: Some(merged),
            error_code: end_code,
            cancelled,
        };
    }

    PhotoImportResult {
        ok: !cancelled && session_error.is_none() && failed_records.is_empty(),
        imported,
        failed_records,
        skipped: totals.skipped,
        total: totals.total,
        elapsed_ms: started.elapsed().as_millis() as u64,
        error: session_error,
        error_code: None,
        cancelled,
    }
}

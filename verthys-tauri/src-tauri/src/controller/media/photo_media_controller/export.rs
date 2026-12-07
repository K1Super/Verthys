/*
 * 原生导出流水线
 *
 * 职责边界：导出命令入口、运行编排、失败隔离、取消与结果汇总。
 * 暂存目标生命周期见 export_target；命名规则见 export_naming；
 * 进度载荷见 export_progress。worker 按一次性写授权直接写入暂存，
 * 宿主只负责命名、创建暂存、校验总长并原子替换目标。
 */

use crate::controller::files::file_controller::audit_export_event;
use crate::controller::vault::verthys_controller::{
    require_unlocked, try_write_verthys_audit_signed, write_verthys_audit_signed,
};
use crate::state::AppState;
use crate::util::audit_log::{AuditEventType, AuditResult};
use serde::Serialize;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::ipc::Channel;
use tauri::State;

use super::export_naming::export_file_name;
use super::export_progress::{
    emit_export_progress, ExportBytes, ExportCounts, PhotoExportProgress, EXPORT_PHASE_CANCELLED,
    EXPORT_PHASE_EXPORTING, EXPORT_PHASE_FINISHING, EXPORT_PHASE_SCANNING,
};
use super::export_target::{
    abort_export_temp, authorize_export_target_async, cleanup_stale_export_temps,
    create_export_temp_async, submit_export_target, ActiveExportFile, ExportTemp,
};
use crate::util::disk::get_volume_filesystem;
use crate::util::file_identity::ExportFileId;
use super::*;

/* ------------------------------------------------------------------ *
 * Phase 3：原生导出                                                   *
 * ------------------------------------------------------------------ */

const EXPORT_BEGIN_TIMEOUT: Duration = Duration::from_secs(30);
/// 单次 next 只推进一个 64 MiB / 250 ms 批次；超时即视为 worker 失联
const EXPORT_NEXT_TIMEOUT: Duration = Duration::from_secs(60);
const EXPORT_END_TIMEOUT: Duration = Duration::from_secs(15);
/// FAT32 单文件上限（4 GiB - 1）：超过时必须在落盘前拒绝。
const FAT32_MAX_FILE_BYTES: u64 = 4 * 1024 * 1024 * 1024 - 1;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PhotoExportFailure {
    pub index: u32,
    pub name: String,
    pub reason: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PhotoExportResult {
    pub ok: bool,
    pub exported: u64,
    pub failed: Vec<PhotoExportFailure>,
    pub total: u64,
    pub elapsed_ms: u64,
    pub cancelled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

fn early_failure(total: u64, started: Instant, error: String) -> PhotoExportResult {
    PhotoExportResult {
        ok: false,
        exported: 0,
        failed: Vec::new(),
        total,
        elapsed_ms: started.elapsed().as_millis() as u64,
        cancelled: false,
        error: Some(error),
        error_code: None,
    }
}

fn rollback_single(
    exported: &mut u64,
    single_ok_photos: &mut Vec<(u32, String)>,
    failed_indices: &mut HashSet<u32>,
    failures: &mut Vec<PhotoExportFailure>,
) {
    *exported = 0;
    for (index, name) in single_ok_photos.drain(..) {
        if failed_indices.insert(index) {
            failures.push(PhotoExportFailure {
                index,
                name,
                reason: "write-failed".to_string(),
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn photo_export_start(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    ids: Vec<u64>,
    format: String,
    dest: String,
    token: Option<String>,
    catalog: Option<super::catalog::CatalogInput>,
    on_progress: Channel<PhotoExportProgress>,
) -> Result<PhotoExportResult, String> {
    crate::security::gateway::guard_optional_path(&app, "photo_export_start", Some(dest.as_str()), crate::security::gateway::PathOperation::Write).await?;
    let started = Instant::now();
    let total = ids.len() as u64;
    if let Err(msg) = require_unlocked(&app, &state, "photo_export_start") {
        return Ok(PhotoExportResult {
            ok: false,
            exported: 0,
            failed: Vec::new(),
            total,
            elapsed_ms: 0,
            cancelled: false,
            error: Some(msg),
            error_code: Some(ERROR_CODE_NOT_READY.to_string()),
        });
    }
    if !matches!(
        format.as_str(),
        "original" | "venc-single" | "venc-multiple"
    ) {
        return Ok(PhotoExportResult {
            ok: false,
            exported: 0,
            failed: Vec::new(),
            total,
            elapsed_ms: 0,
            cancelled: false,
            error: Some("导出格式非法".to_string()),
            error_code: None,
        });
    }
    let needs_token = matches!(format.as_str(), "venc-single" | "venc-multiple");
    let catalog = match super::catalog::validate_for_export(catalog, &ids, &format) {
        Ok(catalog) => catalog,
        Err(message) => {
            return Ok(PhotoExportResult {
                ok: false,
                exported: 0,
                failed: Vec::new(),
                total,
                elapsed_ms: 0,
                cancelled: false,
                error: Some(message),
                error_code: None,
            })
        }
    };
    let token = token.unwrap_or_default().trim().to_string();
    if needs_token && token.len() < 8 {
        return Ok(PhotoExportResult {
            ok: false,
            exported: 0,
            failed: Vec::new(),
            total,
            elapsed_ms: 0,
            cancelled: false,
            error: Some("加密令牌至少 8 位字符".to_string()),
            error_code: None,
        });
    }
    if dest.trim().is_empty() {
        return Ok(PhotoExportResult {
            ok: false,
            exported: 0,
            failed: Vec::new(),
            total,
            elapsed_ms: 0,
            cancelled: false,
            error: Some("未选择导出位置".to_string()),
            error_code: None,
        });
    }
    if format != "venc-single" && !Path::new(&dest).is_dir() {
        return Ok(PhotoExportResult {
            ok: false,
            exported: 0,
            failed: Vec::new(),
            total,
            elapsed_ms: 0,
            cancelled: false,
            error: Some("导出目录不存在".to_string()),
            error_code: None,
        });
    }

    let job_id = generate_job_id();
    let cancel = match state.try_begin_data_plane_job(&job_id) {
        Ok(flag) => flag,
        Err(msg) => {
            return Ok(PhotoExportResult {
                ok: false,
                exported: 0,
                failed: Vec::new(),
                total,
                elapsed_ms: 0,
                cancelled: false,
                error: Some(msg),
                error_code: Some(ERROR_CODE_BUSY.to_string()),
            })
        }
    };

    if let Err(error) = crate::security::gateway::issue_stream_grant(
        &app,
        &job_id,
        crate::security::gateway::StreamDirection::Write,
        Some(&dest),
    ) {
        state.finish_data_plane_job(&job_id);
        let code = error.code();
        return Ok(PhotoExportResult {
            ok: false,
            exported: 0,
            failed: Vec::new(),
            total,
            elapsed_ms: 0,
            cancelled: false,
            error: Some(String::from(error)),
            error_code: Some(code.to_string()),
        });
    }

    /* 服务持久配额：所有校验与流授权完成后、真正导出前扣减
     * export_starts；拒绝时撤销已发放的写授权，不留下半完成状态。 */
    let audit_ticket = match crate::security::audit_sign::AuditTicket::new() {
        Ok(ticket) => ticket,
        Err(e) => {
            log::error!("[photo_export] 安全审计票据生成失败: {}", e);
            crate::security::gateway::revoke_stream_grant(&app, &job_id);
            state.finish_data_plane_job(&job_id);
            return Ok(PhotoExportResult {
                ok: false,
                exported: 0,
                failed: Vec::new(),
                total,
                elapsed_ms: started.elapsed().as_millis() as u64,
                cancelled: false,
                error: Some("安全审计不可用，导出已终止".to_string()),
                error_code: None,
            });
        }
    };
    if let Err(denied) = crate::security::quota::take(
        &audit_ticket,
        crate::infrastructure::security_service_client::QuotaKind::ExportStarts,
        1,
    ) {
        log::warn!("[photo_export] 服务配额拒绝: {:?}", denied);
        crate::security::gateway::audit::audit_quota(
            &app,
            "photo_export_start",
            Some(&dest),
            denied.audit_detail(),
        );
        crate::security::gateway::revoke_stream_grant(&app, &job_id);
        state.finish_data_plane_job(&job_id);
        let error_code = match &denied {
            crate::security::quota::QuotaDenied::Exhausted { .. } => {
                Some(String::from("E_GATEWAY_QUOTA"))
            }
            _ => None,
        };
        return Ok(PhotoExportResult {
            ok: false,
            exported: 0,
            failed: Vec::new(),
            total,
            elapsed_ms: started.elapsed().as_millis() as u64,
            cancelled: false,
            error: Some(denied.message()),
            error_code,
        });
    }

    let audit_resource = dest.clone();
    let mut result = run_export(
        &app, &job_id, cancel, ids, format, dest, token, catalog, on_progress, started,
    )
    .await;
    state.finish_data_plane_job(&job_id);
    crate::security::gateway::revoke_stream_grant(&app, &job_id);

    /* 服务请求日志会签：成功、部分失败与取消都在动作结束后提交；会签
     * 失败时成功结果必须降级为失败，禁止把未留痕的导出报告为成功。 */
    let session_id = state.verthys_session_id();
    let audit = match session_id.as_deref() {
        Some(session_id) => crate::security::audit_sign::append_export_with(
            &audit_ticket,
            &audit_resource,
            total as u32,
            session_id,
            result.ok,
        ),
        None => Err("容器会话已失效".to_string()),
    };
    let local_session = session_id.unwrap_or_else(|| format!("pid-{}", std::process::id()));
    match audit {
        Ok(request_id) => {
            /* 本地链成功记录失败按敏感操作失败处理（K-10）：服务请求
             * 日志已记录结果，但本地链无法留痕时不得把导出报告为成功。 */
            if let Err(e) = try_write_verthys_audit_signed(
                &app,
                AuditEventType::FileWrite,
                &audit_resource,
                if result.ok {
                    AuditResult::Success
                } else {
                    AuditResult::Failure
                },
                Some(format!(
                    "照片导出结束: exported={}, failed={}, cancelled={}",
                    result.exported,
                    result.failed.len(),
                    result.cancelled
                )),
                &local_session,
                Some(&request_id),
            ) {
                log::error!("[photo_export] 本地审计链写入失败: {}", e);
                write_verthys_audit_signed(
                    &app,
                    AuditEventType::FileWrite,
                    &audit_resource,
                    AuditResult::Failure,
                    Some(format!("本地审计链写入失败: {}", e)),
                    &local_session,
                    Some(&request_id),
                );
                if result.ok {
                    result.ok = false;
                    result.error = Some("安全审计不可用，导出结果未确认".to_string());
                }
            }
        }
        Err(e) => {
            log::error!("[photo_export] 服务请求日志写入失败: {}", e);
            write_verthys_audit_signed(
                &app,
                AuditEventType::FileWrite,
                &audit_resource,
                AuditResult::Failure,
                Some(format!("服务请求日志写入失败: {}", e)),
                &local_session,
                None,
            );
            if result.ok {
                result.ok = false;
                result.error = Some("安全审计不可用，导出结果未确认".to_string());
            }
        }
    }
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
async fn run_export(
    app: &tauri::AppHandle,
    job_id: &str,
    cancel: Arc<AtomicBool>,
    ids: Vec<u64>,
    format: String,
    dest: String,
    token: String,
    catalog: Option<super::catalog::CatalogInput>,
    channel: Channel<PhotoExportProgress>,
    started: Instant,
) -> PhotoExportResult {
    let total = ids.len() as u64;
    let mut exported = 0u64;
    let mut done = 0u64;
    let mut failures: Vec<PhotoExportFailure> = Vec::new();
    let mut failed_indices: HashSet<u32> = HashSet::new();
    let mut cancelled = false;
    let mut session_error: Option<String> = None;
    let mut error_code: Option<String> = None;
    let single = format == "venc-single";
    let dest_dir = if single {
        None
    } else {
        Some(PathBuf::from(&dest))
    };
    /* FAT32 单文件上限按卷一次性判定：单文件模式探测目标文件所在目录，
     * 多文件/原图探测导出目录；未知文件系统不拦截，交由写盘失败路径处理，
     * 避免误拒正常卷。 */
    let volume_probe = if single {
        Path::new(&dest).parent().map(|parent| parent.to_path_buf())
    } else {
        Some(PathBuf::from(&dest))
    };
    let dest_fat32 = volume_probe
        .as_deref()
        .and_then(get_volume_filesystem)
        .map(|fs| fs.eq_ignore_ascii_case("FAT32"))
        .unwrap_or(false);
    let mut used_names: HashSet<String> = HashSet::new();
    let mut active: Option<ActiveExportFile> = None;
    // venc-single 只有一个目标文件：任一写盘失败都必须回滚整批成功计数
    let mut single_temp: Option<ExportTemp> = None;
    let mut single_begin_target: Option<(String, ExportFileId)> = None;
    let mut single_write_failed = false;
    let mut single_ok_photos: Vec<(u32, String)> = Vec::new();
    // 单文件容器的字节进度：已完成项大小 + 当前项已处理字节
    let mut single_done_bytes = 0u64;
    let mut single_item_total: Option<u64> = None;
    // 只有 finish 成功（目标文件已原子替换）才允许保留成功计数
    let mut single_finalized = false;

    emit_export_progress(
        &channel,
        ExportCounts {
            total,
            done: 0,
            failed: 0,
            exported: 0,
        },
        "",
        EXPORT_PHASE_SCANNING,
        started,
        None,
    );

    /* 暂存残留清理每个 job 每目录执行一次：多文件导出不得逐文件全目录枚举。 */
    let cleanup_dir = if single {
        Path::new(&dest).parent().map(|parent| parent.to_path_buf())
    } else {
        dest_dir.clone()
    };
    if let Some(dir) = cleanup_dir {
        let _ = tauri::async_runtime::spawn_blocking(move || {
            cleanup_stale_export_temps(&dir);
        })
        .await;
    }

    /* venc-single：目标在 begin 前创建并授权，worker 在 begin 时写入容器前缀。 */
    if single {
        match create_export_temp_async(dest.clone(), job_id.to_string(), 0).await {
            Ok(temp) => {
                let temp_path = temp.temp_path().to_string_lossy().to_string();
                if let Err(e) = authorize_export_target_async(app, &temp_path).await {
                    audit_export_event(app, &dest, false, None, Some(e.clone()));
                    abort_export_temp(temp);
                    return early_failure(total, started, format!("导出目标授权失败: {}", e));
                }
                single_begin_target = Some((temp_path, temp.file_id()));
                single_temp = Some(temp);
            }
            Err(e) => {
                audit_export_event(app, &dest, false, None, Some(e.clone()));
                return early_failure(total, started, format!("创建导出目标失败: {}", e));
            }
        }
    }

    let mut begin_payload = serde_json::json!({
        "op": "photo_export_job_begin",
        "job_id": job_id,
        "ids": ids,
        "format": format,
        "token": token,
        "catalog": catalog,
    });
    if let Some((path, file_id)) = single_begin_target.as_ref() {
        let file_id = match serde_json::to_value(file_id) {
            Ok(value) => value,
            Err(e) => {
                if let Some(temp) = single_temp.take() {
                    abort_export_temp(temp);
                }
                return early_failure(
                    total,
                    started,
                    format!("导出目标身份序列化失败: {}", e),
                );
            }
        };
        begin_payload["target_path"] = serde_json::Value::String(path.clone());
        begin_payload["target_file_id"] = file_id;
        begin_payload["target_file_index"] = serde_json::json!(0);
    }

    let begin_reply = match send_worker(app, begin_payload, EXPORT_BEGIN_TIMEOUT).await {
        Ok(raw) => match parse_reply("photo_export_job_begin", &raw) {
            Ok(reply) => reply,
            Err(e) => {
                if let Some(temp) = single_temp.take() {
                    abort_export_temp(temp);
                }
                audit_export_event(app, &dest, false, None, Some(e.clone()));
                let _ = end_export_job(app, job_id).await;
                return early_failure(total, started, e);
            }
        },
        Err(e) => {
            if let Some(temp) = single_temp.take() {
                abort_export_temp(temp);
            }
            audit_export_event(app, &dest, false, None, Some(e.clone()));
            let _ = end_export_job(app, job_id).await;
            return early_failure(total, started, e);
        }
    };
    if !begin_reply.ok {
        let message = begin_reply
            .error
            .clone()
            .unwrap_or_else(|| "导出任务建立失败".to_string());
        if let Some(temp) = single_temp.take() {
            abort_export_temp(temp);
        }
        audit_export_event(app, &dest, false, None, Some(message.clone()));
        let _ = end_export_job(app, job_id).await;
        return early_failure(total, started, message);
    }

    /* 单容器预检：FAT32 卷无法容纳超过 4 GiB-1 的文件，按 worker 估算在
     * 写入任何数据前拒绝，并提示改用 NTFS/exFAT 或多文件模式。 */
    if single && dest_fat32 && begin_reply.estimated_bytes.unwrap_or(0) > FAT32_MAX_FILE_BYTES {
        let message =
            "目标卷为 FAT32，单文件不能超过 4 GB，请改用 NTFS/exFAT 或改用多文件导出".to_string();
        let _ = end_export_job(app, job_id).await;
        if let Some(temp) = single_temp.take() {
            abort_export_temp(temp);
        }
        audit_export_event(app, &dest, false, None, Some(message.clone()));
        return early_failure(total, started, message);
    }

    loop {
        if cancel.load(Ordering::SeqCst) {
            cancelled = true;
            break;
        }
        let raw = match send_worker(
            app,
            serde_json::json!({"op": "photo_export_job_next", "job_id": job_id}),
            EXPORT_NEXT_TIMEOUT,
        )
        .await
        {
            Ok(raw) => raw,
            Err(e) => {
                session_error = Some(e);
                break;
            }
        };
        let reply = match parse_reply("photo_export_job_next", &raw) {
            Ok(reply) => reply,
            Err(e) => {
                session_error = Some(e);
                break;
            }
        };
        if !reply.ok {
            session_error = reply.error.clone();
            error_code = reply.error_code.clone();
            break;
        }
        let Some(event) = reply.photo_export else {
            session_error = Some("导出响应缺少事件".to_string());
            break;
        };

        match event.status.as_str() {
            "file_begin" => {
                if single {
                    continue;
                }
                if active.is_some() {
                    session_error = Some("导出事件顺序非法".to_string());
                    break;
                }
                let index = event.file_index.unwrap_or(0);
                let raw_name = event.file_name.unwrap_or_default();
                let mime = event.mime.unwrap_or_default();
                let dir = dest_dir.as_ref().expect("非单文件模式必须有目录");
                let file_name = export_file_name(&format, &raw_name, &mime, &mut used_names);
                let target = dir.join(file_name);
                let target_text = target.to_string_lossy().to_string();
                let file_size = event.size.unwrap_or(0);
                /* FAT32 无法容纳超过 4 GiB-1 的单文件：不创建暂存，直接回传
                 * skip，避免写到上限才失败并留下半成品。 */
                if dest_fat32 && file_size > FAT32_MAX_FILE_BYTES {
                    log::warn!("[photo_export] FAT32 单文件上限: {}", target_text);
                    audit_export_event(
                        app,
                        &target_text,
                        false,
                        None,
                        Some("FAT32 单文件上限".to_string()),
                    );
                    if let Err(e) = submit_export_target(app, job_id, index, None).await {
                        log::warn!("[photo_export] 跳过目标提交失败: {}", e);
                        session_error = Some(e);
                        break;
                    }
                    if failed_indices.insert(index) {
                        failures.push(PhotoExportFailure {
                            index,
                            name: raw_name,
                            reason: "target-filesystem".to_string(),
                        });
                    }
                    continue;
                }
                match create_export_temp_async(target_text.clone(), job_id.to_string(), index)
                    .await
                {
                    Ok(temp) => {
                        let temp_path = temp.temp_path().to_string_lossy().to_string();
                        let file_id = temp.file_id();
                        if let Err(e) = authorize_export_target_async(app, &temp_path).await {
                            log::warn!("[photo_export] 导出目标授权失败: {}", e);
                            audit_export_event(
                                app,
                                &target_text,
                                false,
                                None,
                                Some(e.clone()),
                            );
                            abort_export_temp(temp);
                            session_error = Some(format!("导出目标授权失败: {}", e));
                            break;
                        }
                        if let Err(e) =
                            submit_export_target(app, job_id, index, Some((&temp_path, file_id)))
                                .await
                        {
                            log::warn!("[photo_export] 导出目标提交失败: {}", e);
                            audit_export_event(
                                app,
                                &target_text,
                                false,
                                None,
                                Some(e.clone()),
                            );
                            abort_export_temp(temp);
                            session_error = Some(e);
                            break;
                        }
                        active = Some(ActiveExportFile {
                            temp,
                            file_index: index,
                            target: target_text,
                            name: raw_name,
                        });
                    }
                    Err(e) => {
                        log::warn!("[photo_export] 创建目标文件失败: {}", e);
                        audit_export_event(app, &target_text, false, None, Some(e.clone()));
                        if let Err(send_err) =
                            submit_export_target(app, job_id, index, None).await
                        {
                            log::warn!("[photo_export] 跳过目标提交失败: {}", send_err);
                            session_error = Some(send_err);
                            break;
                        }
                    }
                }
            }
            "file_end" => {
                if single {
                    let Some(temp) = single_temp.take() else {
                        session_error = Some("导出事件顺序非法".to_string());
                        break;
                    };
                    let file_ok = event.file_ok.unwrap_or(false);
                    if file_ok {
                        let Some(expected_total) = event.total_bytes else {
                            audit_export_event(
                                app,
                                &dest,
                                false,
                                None,
                                Some("导出结果缺少总长".to_string()),
                            );
                            abort_export_temp(temp);
                            single_write_failed = true;
                            session_error = Some("导出结果缺少总长".to_string());
                            rollback_single(
                                &mut exported,
                                &mut single_ok_photos,
                                &mut failed_indices,
                                &mut failures,
                            );
                            continue;
                        };
                        match temp.finish(expected_total) {
                            Ok(size) => {
                                audit_export_event(app, &dest, true, Some(size), None);
                                single_finalized = true;
                            }
                            Err(e) => {
                                log::warn!("[photo_export] 落盘失败: {}", e);
                                audit_export_event(
                                    app,
                                    &dest,
                                    false,
                                    None,
                                    Some(e.clone()),
                                );
                                single_write_failed = true;
                                session_error = Some(e);
                                rollback_single(
                                    &mut exported,
                                    &mut single_ok_photos,
                                    &mut failed_indices,
                                    &mut failures,
                                );
                            }
                        }
                    } else {
                        audit_export_event(
                            app,
                            &dest,
                            false,
                            None,
                            Some("file_ok=false".to_string()),
                        );
                        abort_export_temp(temp);
                        single_write_failed = true;
                        session_error = Some("导出文件写入失败".to_string());
                        rollback_single(
                            &mut exported,
                            &mut single_ok_photos,
                            &mut failed_indices,
                            &mut failures,
                        );
                    }
                    continue;
                }
                let Some(file) = active.take() else {
                    session_error = Some("导出事件顺序非法".to_string());
                    break;
                };
                let file_ok = event.file_ok.unwrap_or(false);
                if file_ok {
                    let Some(expected_total) = event.total_bytes else {
                        audit_export_event(
                            app,
                            &file.target,
                            false,
                            None,
                            Some("导出结果缺少总长".to_string()),
                        );
                        abort_export_temp(file.temp);
                        if failed_indices.insert(file.file_index) {
                            failures.push(PhotoExportFailure {
                                index: file.file_index,
                                name: file.name,
                                reason: "write-failed".to_string(),
                            });
                        }
                        continue;
                    };
                    match file.temp.finish(expected_total) {
                        Ok(size) => {
                            audit_export_event(app, &file.target, true, Some(size), None);
                            /* 文件已原子替换：以 rename 成功作为导出成功口径，
                             * 不依赖后续 photo 事件的到达时机（取消窗口）。 */
                            if !failed_indices.contains(&file.file_index) {
                                exported += 1;
                            }
                        }
                        Err(e) => {
                            log::warn!("[photo_export] 落盘失败: {}", e);
                            audit_export_event(
                                app,
                                &file.target,
                                false,
                                None,
                                Some(e.clone()),
                            );
                            if failed_indices.insert(file.file_index) {
                                failures.push(PhotoExportFailure {
                                    index: file.file_index,
                                    name: file.name,
                                    reason: "write-failed".to_string(),
                                });
                            }
                        }
                    }
                } else {
                    audit_export_event(
                        app,
                        &file.target,
                        false,
                        None,
                        Some("file_ok=false".to_string()),
                    );
                    abort_export_temp(file.temp);
                    if failed_indices.insert(file.file_index) {
                        failures.push(PhotoExportFailure {
                            index: file.file_index,
                            name: file.name,
                            reason: event
                                .reason
                                .unwrap_or_else(|| "write-failed".to_string()),
                        });
                    }
                }
            }
            "file_progress" => {
                let name = event.file_name.unwrap_or_default();
                let processed = event.processed_bytes.unwrap_or(0);
                let file_total = event.total_bytes.unwrap_or(0);
                let bytes = if single {
                    single_item_total = Some(file_total);
                    ExportBytes {
                        done: single_done_bytes.saturating_add(processed),
                        total: None,
                    }
                } else {
                    ExportBytes {
                        done: processed,
                        total: Some(file_total),
                    }
                };
                emit_export_progress(
                    &channel,
                    ExportCounts {
                        total,
                        done,
                        failed: failures.len() as u64,
                        exported,
                    },
                    &name,
                    EXPORT_PHASE_EXPORTING,
                    started,
                    Some(bytes),
                );
            }
            "photo" => {
                let index = event.file_index.unwrap_or(0);
                let name = event.name.unwrap_or_default();
                match event.photo_status.as_deref() {
                    Some("ok") => {
                        if single {
                            if single_write_failed {
                                if failed_indices.insert(index) {
                                    failures.push(PhotoExportFailure {
                                        index,
                                        name: name.clone(),
                                        reason: "write-failed".to_string(),
                                    });
                                }
                            } else if !failed_indices.contains(&index) {
                                exported += 1;
                                single_ok_photos.push((index, name.clone()));
                            }
                            if let Some(item_total) = single_item_total.take() {
                                single_done_bytes =
                                    single_done_bytes.saturating_add(item_total);
                            }
                        }
                        /* 多文件/原图的成功计数已在 file_end rename 成功时完成；
                         * photo ok 只推进进度，防止重复计数或未落盘却计为成功。 */
                    }
                    Some("failed") => {
                        if single {
                            single_item_total = None;
                        }
                        if failed_indices.insert(index) {
                            failures.push(PhotoExportFailure {
                                index,
                                name: name.clone(),
                                reason: event.reason.unwrap_or_else(|| "unknown".to_string()),
                            });
                        }
                    }
                    _ => {}
                }
                done += 1;
                emit_export_progress(
                    &channel,
                    ExportCounts {
                        total,
                        done,
                        failed: failures.len() as u64,
                        exported,
                    },
                    &name,
                    EXPORT_PHASE_EXPORTING,
                    started,
                    None,
                );
            }
            "done" => break,
            "cancelled" => {
                cancelled = true;
                break;
            }
            other => {
                session_error = Some(format!("未知的导出状态: {}", other));
                break;
            }
        }
    }

    /* 先结束 worker job 释放暂存句柄，再清理宿主暂存：
     * 句柄仍打开时 deny-delete 共享会让删除失败。 */
    let _ = end_export_job(app, job_id).await;
    if let Some(file) = active.take() {
        audit_export_event(app, &file.target, false, None, Some("导出中止".to_string()));
        abort_export_temp(file.temp);
    }
    if let Some(temp) = single_temp.take() {
        audit_export_event(app, &dest, false, None, Some("导出中止".to_string()));
        abort_export_temp(temp);
    }
    /* 单文件容器未 finalize（取消/会话错误）时目标文件不存在：
     * 不得保留 exported 计数，已通过的照片按 write-failed 记账。 */
    if single && !single_finalized {
        rollback_single(
            &mut exported,
            &mut single_ok_photos,
            &mut failed_indices,
            &mut failures,
        );
    }

    /* 成功收尾必须覆盖全部选中照片：done 统计 worker 事件，exported 只统计
     * 已原子替换的文件/已计入单文件容器的照片。任一不一致即拒绝假成功。 */
    if !cancelled && session_error.is_none() {
        if done != total {
            session_error = Some("导出结果数量不一致".to_string());
        } else if exported + failures.len() as u64 != total {
            session_error = Some("导出结果计数不一致".to_string());
        }
    }

    emit_export_progress(
        &channel,
        ExportCounts {
            total,
            done,
            failed: failures.len() as u64,
            exported,
        },
        "",
        if cancelled {
            EXPORT_PHASE_CANCELLED
        } else {
            EXPORT_PHASE_FINISHING
        },
        started,
        None,
    );

    PhotoExportResult {
        ok: !cancelled && session_error.is_none() && failures.is_empty(),
        exported,
        failed: failures,
        total,
        elapsed_ms: started.elapsed().as_millis() as u64,
        cancelled,
        error: session_error,
        error_code,
    }
}

async fn end_export_job(app: &tauri::AppHandle, job_id: &str) {
    let _ = send_worker(
        app,
        serde_json::json!({"op": "photo_export_job_end", "job_id": job_id}),
        EXPORT_END_TIMEOUT,
    )
    .await;
}

#[tauri::command]
pub async fn photo_export_cancel(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let Some(job_id) = state.data_plane_job_id() else {
        return Ok(());
    };
    /* 共享数据面槽位同时承载清藏任务：仅取消照片作业。 */
    if !job_id.starts_with("photo-") {
        return Ok(());
    }
    crate::security::gateway::guard_stream(
        &app,
        "photo_export_cancel",
        &job_id,
        crate::security::gateway::StreamDirection::Write,
    )
    .await?;
    if let Some(flag) = state.data_plane_job_cancel_flag(&job_id) {
        flag.store(true, Ordering::SeqCst);
    }
    crate::security::gateway::revoke_stream_grant(&app, &job_id);
    tauri::async_runtime::spawn(async move {
        let _ = send_worker(
            &app,
            serde_json::json!({"op": "photo_export_job_cancel", "job_id": job_id}),
            EXPORT_END_TIMEOUT,
        )
        .await;
    });
    Ok(())
}

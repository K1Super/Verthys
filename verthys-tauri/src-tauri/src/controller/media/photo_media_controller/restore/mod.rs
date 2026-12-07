/*
 * controller/media/photo_media_controller/restore — 原生备份还原
 *
 * 子模块边界：
 *   run     还原主循环（worker 帧读取、块暂存/提交、失败聚合、进度）
 *   finish  单文件收尾与 meta 记录写入
 *
 * 职责边界：命令入口、结果契约拼装、批次时间戳、job 结束与取消。
 */

mod finish;
mod run;

use crate::controller::vault::verthys_batch_controller::gc_orphan_chunks_impl;
use crate::controller::vault::verthys_controller::require_unlocked;
use crate::state::AppState;
use std::time::{Duration, Instant};
use tauri::ipc::Channel;
use tauri::{Manager, State};

use super::*;
use run::run_restore;

const RESTORE_BEGIN_TIMEOUT: Duration = Duration::from_secs(60);
const RESTORE_END_TIMEOUT: Duration = Duration::from_secs(15);

/// 还原附带产物：分类清单与已存在照片引用。
#[derive(Default)]
struct RestoreExtras {
    existing: Vec<PhotoExistingRef>,
    catalog: Option<serde_json::Value>,
    catalog_warning: Option<String>,
    /// 去重跳过但无法从 WAL 映射到 metaId 的照片数
    unresolved_existing: u64,
}

/// 把还原结果与附带产物拼成前端契约（camelCase 由结果结构自身保证）。
fn restore_payload(
    result: PhotoImportResult,
    extras: RestoreExtras,
) -> Result<serde_json::Value, String> {
    let mut value =
        serde_json::to_value(&result).map_err(|e| format!("还原结果序列化失败: {}", e))?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| "还原结果结构异常".to_string())?;
    object.insert(
        "existing".to_string(),
        serde_json::to_value(extras.existing).map_err(|e| format!("已存在照片序列化失败: {}", e))?,
    );
    if let Some(catalog) = extras.catalog {
        object.insert("catalog".to_string(), catalog);
    }
    if let Some(warning) = extras.catalog_warning {
        object.insert("catalogWarning".to_string(), serde_json::json!(warning));
    }
    Ok(value)
}

#[tauri::command]
pub async fn photo_restore_start(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    path: String,
    token: String,
    expected_hashes: Vec<String>,
    expected_catalog_hash: Option<String>,
    on_progress: Channel<PhotoImportProgress>,
) -> Result<serde_json::Value, String> {
    crate::security::gateway::guard_optional_path(&app, "photo_restore_start", Some(path.as_str()), crate::security::gateway::PathOperation::Read).await?;
    let started = Instant::now();
    let total = expected_hashes.len() as u64;
    if let Err(msg) = require_unlocked(&app, &state, "photo_restore_start") {
        return restore_payload(
            failure_result(total, started, msg, Some(ERROR_CODE_NOT_READY.to_string())),
            RestoreExtras::default(),
        );
    }
    let token = token.trim().to_string();
    if token.len() < 8 {
        return restore_payload(
            failure_result(
                total,
                started,
                "令牌格式不正确（至少 8 位字符）".to_string(),
                None,
            ),
            RestoreExtras::default(),
        );
    }
    if path.trim().is_empty() {
        return restore_payload(
            failure_result(total, started, "未选择备份文件".to_string(), None),
            RestoreExtras::default(),
        );
    }
    if let Err(msg) = ensure_source_allowed(&path) {
        return restore_payload(
            failure_result(total, started, msg, None),
            RestoreExtras::default(),
        );
    }

    let job_id = generate_job_id();
    let cancel = match state.try_begin_data_plane_job(&job_id) {
        Ok(flag) => flag,
        Err(msg) => {
            return restore_payload(
                failure_result(total, started, msg, Some(ERROR_CODE_BUSY.to_string())),
                RestoreExtras::default(),
            )
        }
    };

    if let Err(error) = crate::security::gateway::issue_stream_grant(
        &app,
        &job_id,
        crate::security::gateway::StreamDirection::Write,
        Some(&path),
    ) {
        state.finish_data_plane_job(&job_id);
        let code = error.code();
        return restore_payload(
            failure_result(
                total,
                started,
                String::from(error),
                Some(code.to_string()),
            ),
            RestoreExtras::default(),
        );
    }

    let mut extras = RestoreExtras::default();
    let result = run_restore(
        &app,
        &job_id,
        cancel,
        path,
        token,
        expected_hashes,
        expected_catalog_hash.unwrap_or_default().trim().to_string(),
        on_progress,
        started,
        &mut extras,
    )
    .await;
    state.finish_data_plane_job(&job_id);
    crate::security::gateway::revoke_stream_grant(&app, &job_id);

    {
        let gc_app = app.clone();
        tauri::async_runtime::spawn(async move {
            let gc_state = gc_app.state::<AppState>();
            match gc_orphan_chunks_impl(gc_app.clone(), gc_state).await {
                Ok(resp) if !resp.ok => log::warn!(
                    "[photo_restore] 孤儿块清理失败: {}",
                    resp.error.unwrap_or_else(|| "未知错误".to_string())
                ),
                Err(e) => log::warn!("[photo_restore] 孤儿块清理异常: {}", e),
                _ => {}
            }
        });
    }
    restore_payload(result, extras)
}

pub(super) async fn end_restore_job(app: &tauri::AppHandle, job_id: &str) {
    let _ = send_worker(
        app,
        serde_json::json!({"op": "photo_restore_job_end", "job_id": job_id}),
        RESTORE_END_TIMEOUT,
    )
    .await;
}

#[tauri::command]
pub async fn photo_restore_cancel(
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
        "photo_restore_cancel",
        &job_id,
        crate::security::gateway::StreamDirection::Write,
    )
    .await?;
    if let Some(flag) = state.data_plane_job_cancel_flag(&job_id) {
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    crate::security::gateway::revoke_stream_grant(&app, &job_id);
    tauri::async_runtime::spawn(async move {
        let _ = send_worker(
            &app,
            serde_json::json!({"op": "photo_restore_job_cancel", "job_id": job_id}),
            RESTORE_END_TIMEOUT,
        )
        .await;
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::run::next_import_timestamp;
    use super::*;

    #[test]
    fn import_timestamp_is_monotonic() {
        let a = next_import_timestamp();
        let b = next_import_timestamp();
        assert!(b > a, "记录名时间戳必须严格递增");
    }

    #[test]
    fn restore_payload_injects_catalog_and_existing_refs() {
        let result = PhotoImportResult {
            ok: true,
            imported: Vec::new(),
            failed_records: Vec::new(),
            skipped: 1,
            total: 1,
            elapsed_ms: 3,
            error: None,
            error_code: None,
            cancelled: false,
        };
        let extras = RestoreExtras {
            existing: vec![PhotoExistingRef {
                meta_id: 7,
                file_hash: "a".repeat(64),
                display_name: "a.jpg".to_string(),
            }],
            catalog: Some(serde_json::json!({"v":1,"categories":[],"assignments":[]})),
            catalog_warning: Some("降级".to_string()),
            ..Default::default()
        };
        let value = restore_payload(result, extras).unwrap();
        assert_eq!(value["existing"][0]["metaId"], 7);
        assert_eq!(value["existing"][0]["fileHash"], "a".repeat(64));
        assert_eq!(value["catalog"]["v"], 1);
        assert_eq!(value["catalogWarning"], "降级");
    }
}

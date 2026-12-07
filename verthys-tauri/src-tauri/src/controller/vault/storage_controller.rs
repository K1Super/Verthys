/*
 * controller/storage_controller.rs — 存储统计与压实命令
 *
 * 删除后的记录/分片段与退役 COW 节点由 C 存储引擎在提交时立即回收，
 * 后续写入优先复用空闲区、尾部落盘随提交截断。中间空洞无法通过尾部
 * 截断还盘，因此本模块额外暴露显式压实：同密钥重建紧凑容器并原子替换。
 */
use std::time::Duration;

use tauri::{AppHandle, State};

use crate::constants::command_names::cmd;
use crate::controller::types::{StorageStatsDto, VerthysResponse};
use crate::controller::vault::verthys_controller::require_unlocked;
use crate::state::AppState;

async fn stats_inner(app: &AppHandle, state: &AppState) -> Result<StorageStatsDto, String> {
    require_unlocked(app, state, cmd::STORAGE_STATS)?;
    let raw = state.send_with_timeout(
        &serde_json::json!({"op": "storage_stats"}).to_string(),
        Duration::from_secs(120),
    )?;
    let resp: VerthysResponse =
        serde_json::from_str(&raw).map_err(|e| format!("存储统计响应解析失败: {}", e))?;
    if !resp.ok {
        return Err(resp.error.unwrap_or_else(|| "存储统计失败".to_string()));
    }
    resp.storage_stats
        .ok_or_else(|| "存储统计响应缺少字段".to_string())
}

#[tauri::command]
pub async fn verthys_storage_stats(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<VerthysResponse, String> {
    let stats = stats_inner(&app, state.inner()).await?;
    let mut resp = VerthysResponse::ok(cmd::STORAGE_STATS);
    resp.storage_stats = Some(stats);
    Ok(resp)
}

/// 存储压实：同密钥重建容器并原子替换。
///
/// 成功后容器文件身份已更换：必须重建会话哨兵锁，否则锁仍指向被替换的
/// 旧文件对象。压实保留记录 ID 与内容，前端缓存无需失效。
#[tauri::command]
pub async fn verthys_compact_storage(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<VerthysResponse, String> {
    crate::security::gateway::guard(&app, "verthys_compact_storage").await?;
    let _io = state.io_guard();
    require_unlocked(&app, state.inner(), cmd::COMPACT_STORAGE)?;
    if state.has_import_session() {
        return Ok(VerthysResponse::err(
            cmd::COMPACT_STORAGE,
            "导入进行中，暂不能整理存储空间",
        ));
    }
    /* 压实是长任务：改用进度感知等待，每条进度重置空闲超时。不能用固定
     * 总超时，否则大容器或慢盘会在复制中途被强杀 worker，丢掉会话。 */
    let raw = state.send_with_compact_progress(
        &serde_json::json!({"op": "compact_storage"}).to_string(),
        &|p| {
            log::debug!(
                "[verthys_compact_storage] 进度: stage={} records={} files={} chunks={} bytes={}",
                p.stage,
                p.records,
                p.files,
                p.chunks,
                p.bytes
            );
        },
    )?;
    let resp: VerthysResponse =
        serde_json::from_str(&raw).map_err(|e| format!("存储压实响应解析失败: {}", e))?;
    if resp.ok {
        if let Err(e) = crate::service::vault_rotate::refresh_session_after_commit(&app) {
            log::warn!(
                "[verthys_compact_storage] 压实已生效，但会话哨兵锁重建失败: {}",
                e
            );
        }
    }
    Ok(resp)
}

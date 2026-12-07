/*
 * 网格元数据、损坏探测与备份预览
 *
 * 职责边界：批量读取网格展示元数据与缩略图、损坏探测以及备份文件解析
 * 预览。解密与缩略图生成在 worker 内完成，宿主只转发与校验参数。
 */

use crate::controller::vault::verthys_controller::require_unlocked;
use crate::state::AppState;
use serde::Serialize;
use std::time::Duration;
use tauri::State;

use super::*;
/* ------------------------------------------------------------------ *
 * Phase 4：网格元数据、损坏探测与备份预览                             *
 * ------------------------------------------------------------------ */

const META_BATCH_MAX: usize = 32;
const META_TIMEOUT: Duration = Duration::from_secs(30);
const PROBE_BATCH_MAX: usize = 512;
const PROBE_TIMEOUT: Duration = Duration::from_secs(120);
const PARSE_TIMEOUT: Duration = Duration::from_secs(600);
/// 单次预览推进只处理 64 MiB / 250 ms；超时即视为 worker 失联。
const PARSE_NEXT_TIMEOUT: Duration = Duration::from_secs(30);
const PARSE_END_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PhotoMetaItem {
    pub meta_id: u64,
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub file_hash: String,
    pub entry_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thumb_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub animated: Option<bool>,
    pub created_at: i64,
    pub slim: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_kind: Option<String>,
    pub duration_ms: u64,
    pub width: u32,
    pub height: u32,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub codec: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PhotoMetaBatch {
    pub items: Vec<PhotoMetaItem>,
    pub failed_ids: Vec<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PhotoDamageScan {
    pub checked: u64,
    pub damaged: Vec<u64>,
    pub inconclusive: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PhotoParsePreview {
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub file_hash: String,
    pub thumb_b64: String,
    pub chunk_count: u32,
    pub created_at: i64,
    /// 媒体类型：image / video（缺省按图片处理）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_kind: Option<String>,
    /// 视频时长（毫秒）；图片缺省
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

/// 备份预览结果：照片清单 + 可选的分类清单与指纹。
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PhotoParseOutcome {
    pub previews: Vec<PhotoParsePreview>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog_warning: Option<String>,
}

/// 批量读取网格展示元数据与缩略图（worker 内解密，前端不再接触记录密文）。
///
/// skip_thumb：仅需元数据字段（媒体类型识别、筛选判定）时跳过缩略图读取，
/// 避免大库在筛选切换时为不可见条目付出缩略图 I/O 与传输成本。
#[tauri::command]
pub async fn photo_meta_get(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    meta_ids: Vec<u64>,
    skip_thumb: bool,
) -> Result<PhotoMetaBatch, String> {
    crate::security::gateway::guard(&app, "photo_meta_get").await?;
    require_unlocked(&app, &state, "photo_meta_get")?;
    let mut items = Vec::with_capacity(meta_ids.len());
    let mut failed_ids = Vec::new();
    for batch in meta_ids.chunks(META_BATCH_MAX) {
        let raw = send_worker(
            &app,
            serde_json::json!({
                "op": "photo_meta_get",
                "ids": batch,
                "skip_thumb": skip_thumb,
            }),
            META_TIMEOUT,
        )
        .await?;
        let reply = parse_reply("photo_meta_get", &raw)?;
        if !reply.ok {
            return Err(reply
                .error
                .unwrap_or_else(|| "照片元数据读取失败".to_string()));
        }
        for item in reply.photo_meta.unwrap_or_default() {
            items.push(PhotoMetaItem {
                meta_id: item.meta_id,
                name: item.name,
                mime: item.mime,
                size: item.size,
                file_hash: item.file_hash,
                entry_key: item.entry_key,
                thumb_b64: item.thumb_b64,
                animated: item.animated,
                created_at: item.created_at,
                slim: item.slim,
                media_kind: item.media_kind,
                duration_ms: item.duration_ms,
                width: item.width,
                height: item.height,
                codec: item.codec,
            });
        }
        failed_ids.extend(reply.failed_ids.unwrap_or_default());
    }
    Ok(PhotoMetaBatch { items, failed_ids })
}

/// 损坏扫描：只把内容层认证失败且非历史明文的记录判为确定损坏。
#[tauri::command]
pub async fn photo_meta_probe(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    meta_ids: Vec<u64>,
) -> Result<PhotoDamageScan, String> {
    crate::security::gateway::guard(&app, "photo_meta_probe").await?;
    require_unlocked(&app, &state, "photo_meta_probe")?;
    let mut scan = PhotoDamageScan {
        checked: 0,
        damaged: Vec::new(),
        inconclusive: 0,
    };
    for batch in meta_ids.chunks(PROBE_BATCH_MAX) {
        let raw = send_worker(
            &app,
            serde_json::json!({"op": "photo_meta_probe", "ids": batch}),
            PROBE_TIMEOUT,
        )
        .await?;
        let reply = parse_reply("photo_meta_probe", &raw)?;
        if !reply.ok {
            return Err(reply
                .error
                .unwrap_or_else(|| "照片损坏扫描失败".to_string()));
        }
        let Some(part) = reply.photo_damage else {
            return Err("损坏扫描响应缺少结果".to_string());
        };
        scan.checked += part.checked;
        scan.damaged.extend(part.damaged);
        scan.inconclusive += part.inconclusive;
    }
    Ok(scan)
}

/// 结束预览 job 并撤销路径授权（幂等，失败只记日志）。
async fn end_inspect_job(app: &tauri::AppHandle, job_id: &str) {
    let reply = send_worker(
        app,
        serde_json::json!({"op": "photo_venc_inspect_end", "job_id": job_id}),
        PARSE_END_TIMEOUT,
    )
    .await;
    if let Err(e) = reply {
        log::warn!("[photo_parse] 结束预览 job 失败: {}", e);
    }
}

/// 备份预览：worker 有界解析 .venc 清单，不把容器读入前端。
#[tauri::command]
pub async fn photo_parse_start(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    path: String,
    token: String,
    deep: Option<bool>,
) -> Result<PhotoParseOutcome, String> {
    crate::security::gateway::guard(&app, "photo_parse_start").await?;
    require_unlocked(&app, &state, "photo_parse_start")?;
    if path.trim().is_empty() {
        return Err("未选择备份文件".to_string());
    }
    ensure_source_allowed(&path)?;
    let token = token.trim().to_string();
    if token.len() < 8 {
        return Err("令牌格式不正确（至少 8 位字符）".to_string());
    }
    let job_id = format!("parse-{}", generate_job_id());
    authorize_batch_for(&app, &job_id, std::slice::from_ref(&path), "photo_parse").await?;
    let deep = deep.unwrap_or(false);

    /* 有界预览：worker 单次只处理 64 MiB / 250 ms，宿主循环推进；
     * 大容器不再触发单次整包扫描超时，也不长时间占用 worker。 */
    let start = send_worker(
        &app,
        serde_json::json!({
            "op": "photo_venc_inspect_start",
            "job_id": job_id,
            "path": path,
            "token": token,
            "deep": deep,
        }),
        PARSE_TIMEOUT,
    )
    .await;
    let start_reply = match start {
        Ok(raw) => match parse_reply("photo_venc_inspect_start", &raw) {
            Ok(reply) => reply,
            Err(e) => {
                end_inspect_job(&app, &job_id).await;
                return Err(e);
            }
        },
        Err(e) => {
            end_inspect_job(&app, &job_id).await;
            return Err(e);
        }
    };
    if !start_reply.ok {
        end_inspect_job(&app, &job_id).await;
        return Err(start_reply
            .error
            .unwrap_or_else(|| "备份文件解析失败".to_string()));
    }

    let reply = loop {
        let raw = match send_worker(
            &app,
            serde_json::json!({"op": "photo_venc_inspect_next", "job_id": job_id}),
            PARSE_NEXT_TIMEOUT,
        )
        .await
        {
            Ok(raw) => raw,
            Err(e) => {
                end_inspect_job(&app, &job_id).await;
                return Err(e);
            }
        };
        let reply = match parse_reply("photo_venc_inspect_next", &raw) {
            Ok(reply) => reply,
            Err(e) => {
                end_inspect_job(&app, &job_id).await;
                return Err(e);
            }
        };
        if !reply.ok {
            let message = reply
                .error
                .unwrap_or_else(|| "备份文件解析失败".to_string());
            end_inspect_job(&app, &job_id).await;
            return Err(message);
        }
        let Some(progress) = reply.photo_inspect.as_ref() else {
            end_inspect_job(&app, &job_id).await;
            return Err("预览响应缺少进度".to_string());
        };
        /* 进度字段做边界自检：异常值意味着 worker 状态损坏，不能当成
         * 正常扫描继续等待。 */
        if progress.checked_bytes > progress.total_bytes {
            end_inspect_job(&app, &job_id).await;
            return Err("预览进度非法".to_string());
        }
        match progress.status.as_str() {
            "scanning" => continue,
            "done" => {
                if progress.checked_frames == 0 {
                    end_inspect_job(&app, &job_id).await;
                    return Err("预览结果缺少帧计数".to_string());
                }
                break reply;
            }
            "cancelled" => {
                end_inspect_job(&app, &job_id).await;
                return Err("解析已取消".to_string());
            }
            other => {
                end_inspect_job(&app, &job_id).await;
                return Err(format!("未知的预览状态: {}", other));
            }
        }
    };
    // 预览不保留 worker job；end 幂等清理并撤销路径授权
    end_inspect_job(&app, &job_id).await;
    let previews = reply
        .photo_previews
        .unwrap_or_default()
        .into_iter()
        .map(|p| PhotoParsePreview {
            name: p.name,
            mime: p.mime,
            size: p.size,
            file_hash: p.file_hash,
            thumb_b64: p.thumb_b64,
            chunk_count: p.chunk_count,
            created_at: p.created_at,
            media_kind: p.media_kind,
            duration_ms: p.duration_ms,
        })
        .collect();
    let catalog_raw = reply.photo_catalog;
    let catalog = catalog_raw
        .as_deref()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
    let catalog_warning = reply.photo_catalog_warning.or_else(|| {
        if catalog_raw.is_some() && catalog.is_none() {
            Some("分类清单结构非法，导入时将跳过分类".to_string())
        } else {
            None
        }
    });
    Ok(PhotoParseOutcome {
        previews,
        catalog,
        catalog_hash: reply.photo_catalog_hash,
        catalog_warning,
    })
}

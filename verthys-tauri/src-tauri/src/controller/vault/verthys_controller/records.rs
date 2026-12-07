/*
 * 记录 CRUD 与分页枚举
 *
 * 职责边界：单条增删读、批量删除（含外置块级联展开）、流式分页枚举与
 * 摘要计数。所有入口先经数据域会话闸门；写入侧按 worker 行协议上限
 * 前置拒绝超限载荷，避免超限请求打断 worker 连接。
 */

use super::*;
use crate::constants::import_writer as wconst;
use crate::constants::record_types::TYPE_FILEVERTHYS_META;
use crate::controller::types::{EnumerateBatch, VerthysResponse};
use crate::controller::vault::verthys_batch_controller::collect_live_record_ids;
use crate::repository::verthys_chunks::{ChunkLedger, UNVERIFIABLE_OWNER};
use crate::state::AppState;
use std::collections::HashSet;
use tauri::State;
use zeroize::Zeroizing;

const OP_PHOTO_META_CHILDREN: &str = "photo_meta_children";
const TYPE_PHOTO_META: u32 = 0x01;
/// 单批派生记录查询照片数：限制单行响应中块 ID 总量，避免超长 meta 撑爆协议行
const PHOTO_CHILD_BATCH: usize = 8;

#[derive(serde::Deserialize)]
struct PhotoChildGroup {
    meta_id: u64,
    child_ids: Vec<u64>,
}

#[derive(serde::Deserialize)]
struct PhotoChildrenReply {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    photo_children: Option<Vec<PhotoChildGroup>>,
    #[serde(default)]
    failed_ids: Option<Vec<u64>>,
}

/// 查询照片 meta 的全部派生记录 ID（块/缩略图/块集/预览）。
///
/// 这是删除级联的第一权威来源：不依赖块台账，因此台账缺失时仍能完整
/// 删除可解密照片；不可解密的 meta 进入 failed 集合，由调用方决定是否
/// 用台账兜底或 fail-closed。
fn collect_photo_children(
    state: &AppState,
    ids: &[u64],
) -> Result<(Vec<PhotoChildGroup>, HashSet<u64>), String> {
    let mut groups = Vec::new();
    let mut failed = HashSet::new();
    for batch in ids.chunks(PHOTO_CHILD_BATCH) {
        let req = serde_json::json!({
            "op": OP_PHOTO_META_CHILDREN,
            "ids": batch,
        });
        let raw = state.send(&req.to_string())?;
        let resp: PhotoChildrenReply = serde_json::from_str(&raw)
            .map_err(|e| format!("照片派生记录响应解析失败: {}", e))?;
        if !resp.ok {
            return Err(resp
                .error
                .unwrap_or_else(|| "照片派生记录查询失败".to_string()));
        }
        groups.extend(resp.photo_children.unwrap_or_default());
        failed.extend(resp.failed_ids.unwrap_or_default());
    }
    Ok((groups, failed))
}

/// 兼容兜底：对无法一次返回全部派生记录的照片，再按名称索引定位预览。
///
/// 与 photo_meta_children 同源读取 meta；正常路径不会产生额外 ID，仅在
/// 该批响应失败/被截断时补漏，避免预览记录脱离删除级联。
fn collect_fallback_preview_ids(state: &AppState, ids: &[u64]) -> HashSet<u64> {
    if ids.is_empty() {
        return HashSet::new();
    }
    let req = serde_json::json!({ "op": "photo_preview_ids", "ids": ids });
    match state.send(&req.to_string()) {
        Ok(raw) => match serde_json::from_str::<VerthysResponse>(&raw) {
            Ok(resp) if resp.ok => resp.ids.unwrap_or_default().into_iter().collect(),
            Ok(resp) => {
                log::warn!(
                    "[verthys_delete_records] 预览兜底定位失败（继续删除）: {:?}",
                    resp.error
                );
                HashSet::new()
            }
            Err(e) => {
                log::warn!(
                    "[verthys_delete_records] 预览兜底响应解析失败（继续删除）: {}",
                    e
                );
                HashSet::new()
            }
        },
        Err(e) => {
            log::warn!(
                "[verthys_delete_records] 预览兜底 worker 通信失败（继续删除）: {}",
                e
            );
            HashSet::new()
        }
    }
}


/// add_record 请求体（name 与 data 为用户记录明文，一并借用序列化）
#[derive(serde::Serialize)]
struct AddRecordReq<'a> {
    op: &'static str,
    rtype: u32,
    name: &'a str,
    data: &'a str,
}

// ===== 记录 CRUD =====

/// 添加单条记录。
#[tauri::command]
pub async fn verthys_add_record(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    rtype: u32,
    name: String,
    data_b64: String,
) -> Result<VerthysResponse, String> {
    crate::security::gateway::guard(&app, "verthys_add_record").await?;
    let _io = state.io_guard();
    // 数据域统一解锁态闸门：未解锁直接拒绝（审计 Denied 已写入）
    if let Err(msg) = require_unlocked(&app, &state, "add_record") {
        return Ok(VerthysResponse::err("add_record", &msg));
    }

    // 记录名与数据 base64 均为用户明文，包装进 Zeroizing 统一擦除
    let name = Zeroizing::new(name);
    let data_b64 = Zeroizing::new(data_b64);

    // 写入侧协议护栏：与批量写入路径同一上限（记录载荷 base64 长度）。
    // worker 行协议单行硬上限 16MiB，超限请求会被 worker 侧判定协议异常并
    // 断开连接（worker 失联，后续全部操作级联失败）。此处前置拒绝，把
    // 「超限即断链」的系统级故障收敛为可读的按条错误。
    if name.is_empty() || name.len() > wconst::MAX_RECORD_NAME_LEN {
        log::warn!("[verthys_add_record] 拒绝非法记录名（长度 {}）", name.len());
        return Ok(VerthysResponse::err(
            "add_record",
            "记录名长度非法（空或超上限）",
        ));
    }
    if data_b64.is_empty() || data_b64.len() > wconst::MAX_IPC_PAYLOAD_BYTES {
        log::warn!(
            "[verthys_add_record] 拒绝越限记录载荷: {} 字节（上限 {}）",
            data_b64.len(),
            wconst::MAX_IPC_PAYLOAD_BYTES
        );
        return Ok(VerthysResponse::err(
            "add_record",
            &format!(
                "记录载荷超过单条上限 {} 字节",
                wconst::MAX_IPC_PAYLOAD_BYTES
            ),
        ));
    }

    let req_str = Zeroizing::new(
        serde_json::to_string(&AddRecordReq {
            op: "add_record",
            rtype,
            name: &name,
            data: &data_b64,
        })
        .map_err(|e| format!("serialize request: {}", e))?,
    );

    let resp_json = state.send(req_str.as_str())?;

    // 发送完成：序列化副本与记录明文原件统一销毁
    drop(req_str);
    drop(data_b64);
    drop(name);

    let resp: VerthysResponse =
        serde_json::from_str(&resp_json).map_err(|e| format!("parse response: {}", e))?;
    Ok(resp)
}

/// 按 ID 读取记录。
#[tauri::command]
pub async fn verthys_get_record(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    id: u64,
) -> Result<VerthysResponse, String> {
    crate::security::gateway::guard(&app, "verthys_get_record").await?;
    let _io = state.io_guard();
    if let Err(msg) = require_unlocked(&app, &state, "get_record") {
        return Ok(VerthysResponse::err("get_record", &msg));
    }

    let req = serde_json::json!({
        "op": "get_record",
        "id": id,
    });
    let resp_json = state.send(&req.to_string())?;
    let resp: VerthysResponse =
        serde_json::from_str(&resp_json).map_err(|e| format!("parse response: {}", e))?;
    if resp.ok {
        crate::security::gateway::charge_records(&app, "verthys_get_record", 1).await?;
    }
    Ok(resp)
}

/// 一次性枚举全部记录（自 start_id 开始），适用于记录数较少时。
/// 超时 60 秒，若记录数巨大建议使用流式版本。
///
/// 实现：worker 侧 enumerate_records 受响应行字节预算约束（防单行超限
/// 断开协议），单次调用可能只返回预算内的前缀批次，故此处按游标循环
/// 聚合全部批次后一次性返回，对调用方保持「一次调用拿到全量记录」契约。
#[tauri::command]
pub async fn verthys_enumerate_records(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    start_id: u64,
) -> Result<VerthysResponse, String> {
    crate::security::gateway::guard(&app, "verthys_enumerate_records").await?;
    let _io = state.io_guard();
    if let Err(msg) = require_unlocked(&app, &state, "enumerate_records") {
        return Ok(VerthysResponse::err("enumerate_records", &msg));
    }

    /// 聚合安全阀：与流式枚举同量级（200 万条），防异常游标导致无限循环
    const ENUM_LOOP_SAFETY_LIMIT: usize = 2_000_000;

    let mut current_id: u64 = if start_id > 0 { start_id } else { 1 };
    let mut all_records: Vec<crate::controller::types::VerthysRecordEntry> = Vec::new();
    let mut exhausted = false;

    while !exhausted {
        let req = serde_json::json!({
            "op": "enumerate_records",
            "id": current_id,
        });
        let resp_json =
            state.send_with_timeout(&req.to_string(), std::time::Duration::from_secs(60))?;
        let resp: VerthysResponse =
            serde_json::from_str(&resp_json).map_err(|e| format!("parse response: {}", e))?;

        if !resp.ok {
            log::warn!(
                "[verthys_enumerate_records] worker 返回失败: {:?}",
                resp.error
            );
            return Ok(resp);
        }

        let batch = resp.records.unwrap_or_default();
        let count = batch.len();
        let last_id = resp.id.unwrap_or(0);
        exhausted = resp.exhausted.unwrap_or(false);
        all_records.extend(batch);

        if count == 0 && !exhausted {
            // 空批次且未标注遍历结束：防御性收敛，避免死循环
            log::warn!("[verthys_enumerate_records] 空批次且未 exhausted，强制终止");
            exhausted = true;
        }
        if last_id > 0 {
            current_id = last_id + 1;
        } else if !exhausted {
            log::warn!("[verthys_enumerate_records] 游标无进展且未 exhausted，强制终止");
            exhausted = true;
        }
        if all_records.len() > ENUM_LOOP_SAFETY_LIMIT {
            log::error!(
                "[verthys_enumerate_records] 超过安全阀 {} 条，强制终止",
                ENUM_LOOP_SAFETY_LIMIT
            );
            break;
        }
    }

    log::info!(
        "[verthys_enumerate_records] 枚举完成: total={}",
        all_records.len()
    );

    crate::security::gateway::charge_records(
        &app,
        "verthys_enumerate_records",
        all_records.len() as u64,
    )
    .await?;

    Ok(VerthysResponse {
        records: Some(all_records),
        exhausted: Some(true),
        ..VerthysResponse::ok("enumerate_records")
    })
}

/// 流式枚举记录，通过 Tauri Channel 分批次推送，避免一次性序列化大 JSON。
///
/// 适用于数千条以上记录的场景。后端循环调用 worker enumerate_records，
/// 每批最多 batch_size 条，通过 Channel 推送给前端，前端收到即渲染。
/// 返回累计推送总数。
#[tauri::command]
pub async fn verthys_enumerate_records_stream(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    start_id: u64,
    batch_size: u64,
    on_batch: tauri::ipc::Channel<EnumerateBatch>,
) -> Result<VerthysResponse, String> {
    crate::security::gateway::guard(&app, "verthys_enumerate_records_stream").await?;
    let _io = state.io_guard();
    if let Err(msg) = require_unlocked(&app, &state, "enumerate_records_stream") {
        return Ok(VerthysResponse::err("enumerate_records_stream", &msg));
    }

    let batch = if batch_size == 0 {
        200u64
    } else {
        batch_size.min(500)
    };
    let mut current_id: u64 = if start_id > 0 { start_id } else { 1 };
    let mut total_pushed: u64 = 0;
    let mut exhausted = false;

    log::info!(
        "[verthys_enumerate_records_stream] 开始流式枚举: start_id={}, batch_size={}",
        start_id,
        batch
    );

    while !exhausted {
        let req = serde_json::json!({
            "op": "enumerate_records",
            "id": current_id,
            "max_count": batch,
        });
        let resp_json =
            state.send_with_timeout(&req.to_string(), std::time::Duration::from_secs(60))?;
        let resp: VerthysResponse =
            serde_json::from_str(&resp_json).map_err(|e| format!("parse response: {}", e))?;

        if !resp.ok {
            log::warn!(
                "[verthys_enumerate_records_stream] worker 返回失败: {:?}",
                resp.error
            );
            return Ok(resp);
        }

        let records = resp.records.unwrap_or_default();
        let count = records.len() as u64;
        let last_id = resp.id.unwrap_or(0);
        exhausted = resp.exhausted.unwrap_or(false);

        if count == 0 && !exhausted {
            log::warn!("[verthys_enumerate_records_stream] 空批次且未 exhausted，强制终止");
            exhausted = true;
        }

        total_pushed += count;

        /* 逐批扣减会话读取配额：Channel 推送后前端即已收到数据，
         * 不能等循环结束再计费，否则中途断链/取消可绕过配额。 */
        crate::security::gateway::charge_records(
            &app,
            "verthys_enumerate_records_stream",
            count,
        )
        .await?;

        let batch_payload = EnumerateBatch {
            records,
            last_id,
            count,
            exhausted,
            total_pushed,
            error: None,
        };
        if let Err(e) = on_batch.send(batch_payload) {
            log::warn!(
                "[verthys_enumerate_records_stream] Channel 推送失败（前端可能已关闭）: {}",
                e
            );
            return Ok(VerthysResponse {
                record_count: Some(total_pushed),
                exhausted: Some(true),
                ..VerthysResponse::ok("enumerate_records_stream")
            });
        }

        if last_id > 0 {
            current_id = last_id + 1;
        }

        if exhausted {
            break;
        }

        if total_pushed > 2_000_000 {
            log::error!("[verthys_enumerate_records_stream] 超过安全阀 200 万条，强制终止");
            break;
        }
    }

    log::info!(
        "[verthys_enumerate_records_stream] 流式枚举完成: total_pushed={}",
        total_pushed
    );

    Ok(VerthysResponse {
        record_count: Some(total_pushed),
        exhausted: Some(true),
        ..VerthysResponse::ok("enumerate_records_stream")
    })
}

/// 批量删除的单次 IPC 超时：基础 15s + 每千条 2s，上限 300s。
///
/// 删除是单事务提交，耗时随记录数增长但远低于线性；上限用于防止
/// worker 挂死时永久阻塞。前端不设超时，等待本命令的真实结果。
const DELETE_BATCH_BASE_TIMEOUT_SECS: u64 = 15;
const DELETE_BATCH_TIMEOUT_PER_1K: u64 = 2;
const DELETE_BATCH_MAX_TIMEOUT_SECS: u64 = 300;

pub(crate) fn delete_batch_timeout(count: usize) -> std::time::Duration {
    let scaled = DELETE_BATCH_BASE_TIMEOUT_SECS
        .saturating_add((count as u64 / 1000).saturating_mul(DELETE_BATCH_TIMEOUT_PER_1K));
    std::time::Duration::from_secs(scaled.min(DELETE_BATCH_MAX_TIMEOUT_SECS))
}

/// 删除单条记录。
#[tauri::command]
pub async fn verthys_delete_record(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    id: u64,
) -> Result<VerthysResponse, String> {
    crate::security::gateway::guard(&app, "verthys_delete_record").await?;
    let _io = state.io_guard();
    if let Err(msg) = require_unlocked(&app, &state, "delete_record") {
        return Ok(VerthysResponse::err("delete_record", &msg));
    }

    let req = serde_json::json!({
        "op": "delete_record",
        "id": id,
    });
    let resp_json = state.send(&req.to_string())?;
    let resp: VerthysResponse =
        serde_json::from_str(&resp_json).map_err(|e| format!("parse response: {}", e))?;
    Ok(resp)
}

/// 判定一个非照片输入是否缺少块归属证明。
///
/// 派生记录（块/缩略图/块集/预览）被调用方显式列出时本身就是删除目标，
/// 调用方不应把它当作 owner 再要求展开；只有文件 meta 需要证明其外置块
/// 要么随本次一起删除，要么仍在台账中归属于该 meta。无法读取或解析时
/// 按不可证明处理，保持 fail-closed。
fn file_chunk_refs_proven(
    chunks: &[u64],
    ledger: &ChunkLedger,
    owner: u64,
    input_set: &HashSet<u64>,
) -> bool {
    chunks
        .iter()
        .all(|chunk| input_set.contains(chunk) || ledger.owner_of(*chunk) == Some(owner))
}

fn owner_proof_missing(
    state: &AppState,
    ledger: &ChunkLedger,
    id: u64,
    input_set: &HashSet<u64>,
) -> bool {
    match super::ledger::get_record_via_state(state, id) {
        Ok((rtype, data)) if rtype == TYPE_FILEVERTHYS_META => {
            match super::ledger::file_meta_chunk_ids(&data) {
                Ok(chunks) => !file_chunk_refs_proven(&chunks, ledger, id, input_set),
                Err(_) => true,
            }
        }
        Ok((TYPE_PHOTO_META, _)) => {
            let owners: HashSet<u64> = std::iter::once(id).collect();
            ledger.chunk_ids_for_owners(&owners).is_empty()
        }
        Ok(_) => false,
        Err(_) => true,
    }
}

/// 规范化删除输入：拒绝台账占位值，去掉 0 并排序去重。
fn sanitize_delete_input_ids(ids: Vec<u64>) -> Result<Vec<u64>, &'static str> {
    if ids.contains(&UNVERIFIABLE_OWNER) {
        return Err("记录 ID 非法");
    }
    let mut input_ids: Vec<u64> = ids.into_iter().filter(|id| *id != 0).collect();
    input_ids.sort_unstable();
    input_ids.dedup();
    Ok(input_ids)
}

/// 批量删除记录，一次性传递 ID 列表，worker 在单次事务内完成删除。
///
/// 级联展开：输入通常是索引记录 ID（照片/文件 meta）。删除面由三路取并集：
///   1. 照片 meta 自带引用（块/缩略图/块集/预览，worker 解密后返回）；
///   2. 外置块台账（缺失/损坏时先从容器记录重建）；
///   3. 存活记录集合过滤，避免残留 ID 让整批删除回滚。
/// 三路都无法证明某 meta 的子记录归属时 fail-closed，绝不以“只删 meta”
/// 换取表面成功。
#[tauri::command]
pub async fn verthys_delete_records(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    ids: Vec<u64>,
) -> Result<VerthysResponse, String> {
    crate::security::gateway::guard(&app, "verthys_delete_records").await?;
    let _io = state.io_guard();
    // 数据域统一解锁态闸门：未解锁直接拒绝（审计 Denied 已写入）
    if let Err(msg) = require_unlocked(&app, &state, "delete_records") {
        return Ok(VerthysResponse::err("delete_records", &msg));
    }

    let mut input_ids = match sanitize_delete_input_ids(ids) {
        Ok(ids) => ids,
        Err(message) => {
            log::warn!("[verthys_delete_records] 拒绝非法记录 ID: {}", message);
            return Ok(VerthysResponse::err("delete_records", message));
        }
    };
    if input_ids.is_empty() {
        return Ok(VerthysResponse::ok("delete_records"));
    }

    let Some(vpath) = state.verthys_session_path() else {
        return Ok(VerthysResponse::err(
            "delete_records",
            "无法确定加密库路径，请先解锁",
        ));
    };

    /* 存活 ID 是删除面的硬边界：meta 已被删除但台账仍有残留时，按存活
     * 集合过滤可避免“任一 ID 不存在整批回滚”，同时保留其仍存活的块。 */
    let live = match collect_live_record_ids(&app) {
        Ok(live) => live,
        Err(e) => {
            log::warn!("[verthys_delete_records] 存活记录枚举失败: {}", e);
            return Ok(VerthysResponse::err(
                "delete_records",
                "无法确认记录存活状态，已取消删除；请重试",
            ));
        }
    };
    /* 按存活集合先行过滤：已在容器中不存在的输入不应再触发展开
     * （尤其是台账中仍残留的旧 owner 条目），保持删除幂等。 */
    input_ids.retain(|id| live.contains(id));
    if input_ids.is_empty() {
        log::info!("[verthys_delete_records] 输入记录均已不存在，删除幂等完成");
        return Ok(VerthysResponse::ok("delete_records"));
    }
    let input_set: HashSet<u64> = input_ids.iter().copied().collect();

    /* 第一权威：照片 meta 自带的派生记录引用（不依赖台账）。 */
    let (photo_groups, failed_photo_ids) = match collect_photo_children(&state, &input_ids) {
        Ok(v) => v,
        Err(e) => {
            log::warn!("[verthys_delete_records] 照片派生记录查询失败: {}", e);
            return Ok(VerthysResponse::err(
                "delete_records",
                "照片派生记录查询失败，已取消删除；请重试",
            ));
        }
    };
    let mut all_ids = input_ids.clone();
    for group in &photo_groups {
        all_ids.extend(group.child_ids.iter().copied());
    }
    if !failed_photo_ids.is_empty() {
        let fallback_ids: Vec<u64> = failed_photo_ids
            .iter()
            .copied()
            .filter(|id| input_set.contains(id))
            .collect();
        all_ids.extend(collect_fallback_preview_ids(&state, &fallback_ids));
    }

    /* 第二权威：块台账（缺失/损坏时先从容器记录重建）。
     * 重建可能遍历大量 meta 并解密，必须离开异步执行线程。 */
    let ledger_app = app.clone();
    let ledger_vpath = vpath.clone();
    let (ledger, ledger_source, _rebuilt) = match tauri::async_runtime::spawn_blocking(move || {
        load_or_rebuild_ledger(&ledger_app, &ledger_vpath)
    })
    .await
    {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            log::warn!("[verthys_delete_records] 块台账不可用且重建失败: {}", e);
            return Ok(VerthysResponse::err(
                "delete_records",
                "块归属台账不可用且重建失败，已取消删除以避免残留外置块；请重试",
            ));
        }
        Err(e) => {
            log::warn!("[verthys_delete_records] 台账重建任务异常: {}", e);
            return Ok(VerthysResponse::err(
                "delete_records",
                "块归属台账加载异常，已取消删除；请重试",
            ));
        }
    };
    all_ids.extend(ledger.chunk_ids_for_owners(&input_set));
    all_ids.retain(|id| live.contains(id));
    all_ids.sort_unstable();
    all_ids.dedup();

    /* 无法解密的照片 meta 必须由台账证明其派生记录归属：台账为空时只删
     * meta 会留下无主块。该检查不依赖“本次是否重建”，避免首次重建报错后
     * 第二次重试绕过拦截。 */
    let mut unproven: Vec<u64> = Vec::new();
    for id in failed_photo_ids.iter().copied() {
        if !input_set.contains(&id) || !live.contains(&id) {
            continue;
        }
        let owners: HashSet<u64> = std::iter::once(id).collect();
        if ledger.chunk_ids_for_owners(&owners).is_empty() {
            unproven.push(id);
        }
    }
    /* 台账含冻结条目说明容器内存在不可解密 meta：文件 meta 同样必须有
     * 台账归属证明，否则只删 meta 会把块永久留在冻结区。派生记录被显式
     * 列出时本身就是删除目标（前端删除文件会随 meta 一并传入块 ID），
     * 不能再把它当作 owner 要求展开，否则冻结状态下所有文件删除都会
     * 被永久拒绝。 */
    if ledger.has_unverifiable() {
        let expanded: HashSet<u64> =
            photo_groups.iter().map(|group| group.meta_id).collect();
        for id in input_ids.iter().copied() {
            if !live.contains(&id) || expanded.contains(&id) {
                continue;
            }
            if ledger.owner_of(id).is_some() {
                continue;
            }
            if owner_proof_missing(&state, &ledger, id, &input_set) {
                unproven.push(id);
            }
        }
    }
    if !unproven.is_empty() {
        log::warn!(
            "[verthys_delete_records] 元数据不可解密且台账无法证明归属: {:?}",
            unproven
        );
        return Ok(VerthysResponse::err(
            "delete_records",
            "记录元数据不可解密且块归属无法证明，已拒绝删除；请先解锁对应模块或修复数据",
        ));
    }

    if all_ids.is_empty() {
        log::info!("[verthys_delete_records] 输入记录均已不存在，删除幂等完成");
        return Ok(VerthysResponse::ok("delete_records"));
    }

    let timeout = delete_batch_timeout(all_ids.len());
    log::info!(
        "[verthys_delete_records] 批量删除 {} 条记录（超时 {}s）",
        all_ids.len(),
        timeout.as_secs()
    );
    let req = serde_json::json!({
        "op": "delete_records",
        "ids": all_ids,
    });
    let resp_json = state.send_with_timeout(&req.to_string(), timeout)?;
    let mut resp: VerthysResponse =
        serde_json::from_str(&resp_json).map_err(|e| format!("parse response: {}", e))?;
    if !resp.ok
        && matches!(
            resp.error.as_deref(),
            Some("ERR_00000017") | Some("ERR_0000001D")
        )
    {
        /* 模块锁定/策略拒绝是可操作状态：保留原始错误码供诊断，提示改为
         * 用户能执行的下一步，避免界面只显示 ERR_00000017。 */
        resp.error_code = resp.error.take();
        resp.error = Some("请先解锁对应模块后再删除".to_string());
    }
    if resp.ok {
        resp.processed_count = Some(all_ids.len() as u64);
        /* 删除成功后对账台账：移除已删条目，把失主块标为孤儿候选。
         * 落盘失败只记日志，下一次删除/GC 会再次对账并收敛。 */
        if matches!(ledger_source, super::ledger::LedgerSource::Disk) {
            /* 对账入口自行重载磁盘台账并按存活集合收敛，无需在此先改内存副本。 */
            reconcile_and_save(&app, &vpath);
        } else {
            /* 活跃导入会话：同步内存台账，避免会话结束时把已删块写回磁盘 */
            let mut guard = state.lock_import_session();
            if let Some(session) = guard.as_mut() {
                session.chunk_ledger.remove_many(&all_ids);
            }
        }
    }
    /* 删除已提交：空间回收由 C 存储引擎在事务提交时完成，本层不再
     * 触发任何后台压缩，删除响应也不等待空间整理。 */
    Ok(resp)
}

/// 获取当前已加载的轻量摘要记录数（用于 UI 展示）。
#[tauri::command]
pub async fn verthys_get_summary_count(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<VerthysResponse, String> {
    crate::security::gateway::guard(&app, "verthys_get_summary_count").await?;
    let _io = state.io_guard();
    if let Err(msg) = require_unlocked(&app, &state, "get_summary_count") {
        return Ok(VerthysResponse::err("get_summary_count", &msg));
    }

    let req = serde_json::json!({
        "op": "get_summary_count",
    });
    let resp_json = state.send(&req.to_string())?;
    let resp: VerthysResponse =
        serde_json::from_str(&resp_json).map_err(|e| format!("parse response: {}", e))?;
    Ok(resp)
}

/// 轻量级检查是否存在指定类型的记录（只扫描摘要索引，不读数据块）。
#[tauri::command]
pub async fn verthys_has_record_by_type(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    rtype: u32,
) -> Result<VerthysResponse, String> {
    crate::security::gateway::guard(&app, "verthys_has_record_by_type").await?;
    let _io = state.io_guard();
    if let Err(msg) = require_unlocked(&app, &state, "has_record_by_type") {
        return Ok(VerthysResponse::err("has_record_by_type", &msg));
    }

    let req = serde_json::json!({
        "op": "has_record_by_type",
        "rtype": rtype,
    });
    let resp_json = state.send(&req.to_string())?;
    let resp: VerthysResponse =
        serde_json::from_str(&resp_json).map_err(|e| format!("parse response: {}", e))?;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repository::verthys_chunks::UNVERIFIABLE_OWNER;

    #[test]
    fn delete_input_rejects_unverifiable_placeholder() {
        assert!(sanitize_delete_input_ids(vec![UNVERIFIABLE_OWNER]).is_err());
        assert_eq!(
            sanitize_delete_input_ids(vec![0, 3, 1, 3]).unwrap(),
            vec![1, 3]
        );
    }

    #[test]
    fn explicit_chunk_inputs_prove_file_delete_under_frozen_ledger() {
        /* 前端删除文件会把 chunkIds 与 metaId 一并传入。冻结台账下，
         * 显式列出的块本身就是要删除的目标，不得再被当作无归属 owner
         * 拒绝整批删除（否则解锁后仍永远删不掉）。 */
        let mut ledger = ChunkLedger::default();
        ledger.set_owner(501, UNVERIFIABLE_OWNER);

        let with_chunks: HashSet<u64> = [900u64, 501].into_iter().collect();
        assert!(file_chunk_refs_proven(&[501], &ledger, 900, &with_chunks));

        let only_meta: HashSet<u64> = [900u64].into_iter().collect();
        assert!(!file_chunk_refs_proven(&[501], &ledger, 900, &only_meta));

        ledger.set_owner(501, 900);
        assert!(file_chunk_refs_proven(&[501], &ledger, 900, &only_meta));
    }
}

/*
 * 块归属台账加载、对账与重建
 *
 * 职责边界：为删除/孤儿回收提供“可证明的块归属”
 * 台账缺失不能被当作空台账：那会让照片删除只删 meta、把全部块
 * 留成无主密文。本模块优先从容器内可解密 meta 重建归属；存在不可解密
 * meta 时，无法归属的派生记录一律冻结，绝不交给 GC 误删。
 */

use std::collections::{HashMap, HashSet};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use tauri::Manager;

use crate::constants::record_types::{
    TYPE_FILEVERTHYS_CHUNK, TYPE_FILEVERTHYS_META, TYPE_PHOTO_CHUNK, TYPE_PHOTO_CHUNK_SET,
    TYPE_PHOTO_PREVIEW, TYPE_PHOTO_THUMB,
};
use crate::controller::types::VerthysResponse;
use crate::controller::vault::verthys_batch_controller::collect_live_record_ids;
use crate::repository::verthys_chunks::{
    self, ChunkLedger, ChunkLedgerState, UNVERIFIABLE_OWNER,
};
use crate::state::AppState;

const OP_PHOTO_META_CHILDREN: &str = "photo_meta_children";
const OP_LIST_IDS_BY_TYPE: &str = "list_ids_by_type";
const OP_GET_RECORD: &str = "get_record";
const TYPE_PHOTO_META: u32 = 0x01;
const ID_PAGE_MAX: u32 = 4096;
const PHOTO_CHILD_BATCH: usize = 64;

/// 台账来源（删除路径据此决定是否需要重建）
pub(crate) enum LedgerSource {
    /// 活跃导入会话的内存台账（磁盘视图可能滞后）
    Session,
    /// 磁盘台账（Ready 或已重建）
    Disk,
}

/// 台账重建统计（仅诊断与日志）
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LedgerRebuildStats {
    pub photo_metas: u64,
    pub file_metas: u64,
    pub owned_records: u64,
    pub orphan_candidates: u64,
    pub frozen_records: u64,
    pub unreadable_metas: u64,
}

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

#[derive(serde::Deserialize)]
struct GetRecordReply {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    rtype: Option<u32>,
    #[serde(default)]
    data: Option<String>,
}

fn send_json(app: &tauri::AppHandle, req: &serde_json::Value) -> Result<String, String> {
    let state = app.state::<AppState>();
    state.send(&req.to_string())
}

/// 枚举指定类型的全部存活记录 ID（分页，走类型盲索引，不解密记录）
fn list_ids_by_type(app: &tauri::AppHandle, rtype: u32) -> Result<Vec<u64>, String> {
    let mut out = Vec::new();
    let mut after = 0u64;
    loop {
        let req = serde_json::json!({
            "op": OP_LIST_IDS_BY_TYPE,
            "rtype": rtype,
            "id": after,
            "max_count": ID_PAGE_MAX,
        });
        let raw = send_json(app, &req)?;
        let resp: VerthysResponse = serde_json::from_str(&raw)
            .map_err(|e| format!("按类型枚举响应解析失败: {}", e))?;
        if !resp.ok {
            return Err(resp
                .error
                .unwrap_or_else(|| "按类型枚举失败".to_string()));
        }
        let ids = resp.ids.unwrap_or_default();
        let exhausted = resp.exhausted.unwrap_or(false);
        let Some(last) = ids.last().copied() else {
            if exhausted {
                break;
            }
            return Err("按类型枚举未推进".to_string());
        };
        if last <= after {
            return Err("按类型枚举游标未推进".to_string());
        }
        out.extend(ids);
        after = last;
        if exhausted {
            break;
        }
    }
    Ok(out)
}

/// 读取单条记录（rtype + base64 data），不解密内容层。
///
/// 删除 fail-closed 判定也复用：只有确认输入是文件/照片 meta 时才要求
/// 台账提供块归属证明；派生记录被显式列出时本身就是删除目标。
pub(crate) fn get_record_via_state(state: &AppState, id: u64) -> Result<(u32, String), String> {
    let req = serde_json::json!({ "op": OP_GET_RECORD, "id": id });
    let raw = state.send(&req.to_string())?;
    let resp: GetRecordReply =
        serde_json::from_str(&raw).map_err(|e| format!("读取记录响应解析失败: {}", e))?;
    if !resp.ok {
        return Err(resp
            .error
            .unwrap_or_else(|| "读取记录失败".to_string()));
    }
    let rtype = resp.rtype.unwrap_or(0);
    let data = resp.data.unwrap_or_default();
    Ok((rtype, data))
}

fn get_record(app: &tauri::AppHandle, id: u64) -> Result<(u32, String), String> {
    get_record_via_state(&app.state::<AppState>(), id)
}

/// 从文件 meta 明文 JSON 提取外置块引用（兼容 camelCase / snake_case）
pub(crate) fn file_meta_chunk_ids(data_b64: &str) -> Result<Vec<u64>, String> {
    let bytes = STANDARD
        .decode(data_b64)
        .map_err(|e| format!("文件 meta base64 解码失败: {}", e))?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("文件 meta JSON 解析失败: {}", e))?;
    let arr = value
        .get("chunkIds")
        .or_else(|| value.get("chunk_ids"))
        .and_then(|v| v.as_array());
    let Some(arr) = arr else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(id) = item.as_u64() else {
            return Err("文件 meta 块引用包含非整数".to_string());
        };
        if id != 0 {
            out.push(id);
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// 查询照片 meta 的派生记录（块/缩略图/块集/预览）；失败 meta 计入 unreadable
fn photo_children(
    app: &tauri::AppHandle,
    ids: &[u64],
) -> Result<(Vec<PhotoChildGroup>, Vec<u64>), String> {
    let mut groups = Vec::new();
    let mut failed = Vec::new();
    for batch in ids.chunks(PHOTO_CHILD_BATCH) {
        let req = serde_json::json!({
            "op": OP_PHOTO_META_CHILDREN,
            "ids": batch,
        });
        let raw = send_json(app, &req)?;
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

/// 从容器记录重建台账。
///
/// 安全语义：
///   - 可解密照片/文件 meta → 其子记录归属明确；
///   - 存在不可解密 meta 时，所有无法归属的派生记录冻结为不可回收值，
///     避免把损坏 meta 仍可能引用的块交给 GC；
///   - 全部 meta 可读时，剩余派生记录确定无引用，标记 owner=0 交给 GC。
pub(crate) fn rebuild_chunk_ledger(
    app: &tauri::AppHandle,
    vpath: &str,
) -> Result<LedgerRebuildStats, String> {
    let live = collect_live_record_ids(app)?;
    let mut stats = LedgerRebuildStats::default();

    let photo_ids = list_ids_by_type(app, TYPE_PHOTO_META)?;
    stats.photo_metas = photo_ids.len() as u64;
    let (groups, failed_photo_ids) = photo_children(app, &photo_ids)?;
    stats.unreadable_metas += failed_photo_ids.len() as u64;

    let mut owner_by_child: HashMap<u64, u64> = HashMap::new();
    for group in groups {
        for child in group.child_ids {
            if child != 0 && live.contains(&child) {
                owner_by_child.insert(child, group.meta_id);
            }
        }
    }

    let file_ids = list_ids_by_type(app, TYPE_FILEVERTHYS_META)?;
    stats.file_metas = file_ids.len() as u64;
    for id in file_ids {
        match get_record(app, id) {
            Ok((rtype, data)) if rtype == TYPE_FILEVERTHYS_META => {
                match file_meta_chunk_ids(&data) {
                    Ok(children) => {
                        for child in children {
                            if live.contains(&child) {
                                owner_by_child.insert(child, id);
                            }
                        }
                    }
                    Err(e) => {
                        log::warn!(
                            "[ledger_rebuild] 文件 meta 解析失败，无法证明其块归属: id={} err={}",
                            id,
                            e
                        );
                        stats.unreadable_metas += 1;
                    }
                }
            }
            Ok(_) => stats.unreadable_metas += 1,
            Err(e) => {
                log::warn!(
                    "[ledger_rebuild] 文件 meta 读取失败，无法证明其块归属: id={} err={}",
                    id,
                    e
                );
                stats.unreadable_metas += 1;
            }
        }
    }

    let derived_types = [
        TYPE_PHOTO_CHUNK,
        TYPE_FILEVERTHYS_CHUNK,
        TYPE_PHOTO_THUMB,
        TYPE_PHOTO_CHUNK_SET,
        TYPE_PHOTO_PREVIEW,
    ];
    let mut derived_ids: HashSet<u64> = HashSet::new();
    for rtype in derived_types {
        for id in list_ids_by_type(app, rtype)? {
            if live.contains(&id) {
                derived_ids.insert(id);
            }
        }
    }

    let mut ledger = ChunkLedger::default();
    let freeze_unmapped = stats.unreadable_metas > 0;
    for id in derived_ids {
        if let Some(owner) = owner_by_child.get(&id) {
            ledger.set_owner(id, *owner);
            stats.owned_records += 1;
        } else if freeze_unmapped {
            ledger.set_owner(id, UNVERIFIABLE_OWNER);
            stats.frozen_records += 1;
        } else {
            ledger.set_owner(id, 0);
            stats.orphan_candidates += 1;
        }
    }

    verthys_chunks::save_chunk_ledger(vpath, &ledger)?;
    log::info!(
        "[ledger_rebuild] 台账重建完成: photo_metas={} file_metas={} owned={} orphan={} frozen={} unreadable={}",
        stats.photo_metas,
        stats.file_metas,
        stats.owned_records,
        stats.orphan_candidates,
        stats.frozen_records,
        stats.unreadable_metas
    );
    Ok(stats)
}

/// 为删除/回收取得台账：
///   - 活跃导入会话：使用会话内存台账（磁盘快照滞后）；
///   - 磁盘台账缺失/损坏：先重建；重建失败则返回错误（调用方 fail-closed）。
pub(crate) fn load_or_rebuild_ledger(
    app: &tauri::AppHandle,
    vpath: &str,
) -> Result<(ChunkLedger, LedgerSource, Option<LedgerRebuildStats>), String> {
    let state = app.state::<AppState>();
    if state.has_import_session() {
        let guard = state.lock_import_session();
        if let Some(session) = guard.as_ref() {
            return Ok((session.chunk_ledger.clone(), LedgerSource::Session, None));
        }
    }

    match verthys_chunks::load_chunk_ledger_state(vpath) {
        Ok(load)
            if load.state == ChunkLedgerState::Ready && !load.ledger.is_empty() =>
        {
            Ok((load.ledger, LedgerSource::Disk, None))
        }
        Ok(load) if load.state == ChunkLedgerState::Ready => {
            /* 空台账不等于“无块”：容器可能含照片/文件而台账被清空。
             * 重建能修复可解密记录的归属；全部元数据可读时还会把无引用
             * 派生记录标记为孤儿候选。 */
            log::warn!("[ledger] 台账为空，删除前从容器记录重建");
            let stats = rebuild_chunk_ledger(app, vpath)?;
            let reload = verthys_chunks::load_chunk_ledger_state(vpath)?;
            Ok((reload.ledger, LedgerSource::Disk, Some(stats)))
        }
        Ok(_) => {
            log::warn!("[ledger] 台账缺失，删除前从容器记录重建");
            let stats = rebuild_chunk_ledger(app, vpath)?;
            let load = verthys_chunks::load_chunk_ledger_state(vpath)?;
            Ok((load.ledger, LedgerSource::Disk, Some(stats)))
        }
        Err(e) => {
            log::warn!("[ledger] 台账损坏，删除前从容器记录重建: {}", e);
            let stats = rebuild_chunk_ledger(app, vpath)?;
            let load = verthys_chunks::load_chunk_ledger_state(vpath)?;
            Ok((load.ledger, LedgerSource::Disk, Some(stats)))
        }
    }
}

/// 删除/回收提交后对账：移除已不存在的块条目，把失主块标为孤儿候选。
/// 落盘失败只记日志；下一次删除/GC 会再次对账并收敛。
pub(crate) fn reconcile_and_save(
    app: &tauri::AppHandle,
    vpath: &str,
    ledger: &mut ChunkLedger,
) {
    if app.state::<AppState>().has_import_session() {
        return;
    }
    let live = match collect_live_record_ids(app) {
        Ok(live) => live,
        Err(e) => {
            log::warn!("[ledger] 对账跳过：存活记录枚举失败: {}", e);
            return;
        }
    };
    let stats = verthys_chunks::reconcile_chunk_ledger(ledger, &live);
    if stats.removed == 0 && stats.orphaned == 0 {
        return;
    }
    if let Err(e) = verthys_chunks::save_chunk_ledger(vpath, ledger) {
        log::warn!(
            "[ledger] 对账落盘失败（下次删除/GC 重试）: removed={} orphaned={} err={}",
            stats.removed,
            stats.orphaned,
            e
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(value: &serde_json::Value) -> String {
        STANDARD.encode(serde_json::to_vec(value).unwrap())
    }

    #[test]
    fn file_meta_chunk_ids_supports_both_key_styles() {
        let camel = b64(&serde_json::json!({"chunkIds": [9, 3, 9, 0]}));
        assert_eq!(file_meta_chunk_ids(&camel).unwrap(), vec![3, 9]);

        let snake = b64(&serde_json::json!({"chunk_ids": [7]}));
        assert_eq!(file_meta_chunk_ids(&snake).unwrap(), vec![7]);

        let inline = b64(&serde_json::json!({"chunkDataB64": ["x"]}));
        assert!(file_meta_chunk_ids(&inline).unwrap().is_empty());
    }

    #[test]
    fn file_meta_chunk_ids_rejects_malformed_entries() {
        let bad = b64(&serde_json::json!({"chunkIds": ["not-a-number"]}));
        assert!(file_meta_chunk_ids(&bad).is_err());
        assert!(file_meta_chunk_ids("not-base64").is_err());
    }
}

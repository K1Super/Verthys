/*
 * 容器导出与导入
 *
 * 职责边界：整库加密导出与按口令导入。口令以 Zeroizing 持有，序列化完成
 * 即擦除原件；导出/导入路径必须先取得 worker exact-path 授权。
 */

use super::*;
use crate::controller::types::VerthysResponse;
use crate::state::AppState;
use crate::util::audit_log::{AuditEventType, AuditResult};
use tauri::State;
use zeroize::Zeroizing;
/// export / import 请求体（共用 path + password 两字段结构）
#[derive(serde::Serialize)]
struct PathPasswordReq<'a> {
    op: &'static str,
    path: &'a str,
    password: &'a str,
}

// ===== 导入导出 =====

/// 导出整个容器为加密文件（用新密码加密）。
/// 密码发送后立即擦除。
#[tauri::command]
pub async fn verthys_export(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    export_path: String,
    password: String,
) -> Result<VerthysResponse, String> {
    crate::security::gateway::guard_optional_path(&app, "verthys_export", Some(export_path.as_str()), crate::security::gateway::PathOperation::Write).await?;
    let _io = state.io_guard();
    // 数据域统一解锁态闸门：未解锁直接拒绝（审计 Denied 已写入）
    if let Err(msg) = require_unlocked(&app, &state, "export") {
        return Ok(VerthysResponse::err("export", &msg));
    }

    let password = Zeroizing::new(password);

    state
        .authorize_worker_path("export", "write", &export_path)
        .map_err(|e| format!("导出路径未授权: {}", e))?;

    /* 服务持久配额：动作开始前扣减 export_starts，拒绝则导出不执行。
     * 票据用于结果会签，保证 request_id 同源。 */
    let audit_ticket = crate::security::audit_sign::AuditTicket::new()
        .map_err(|e| format!("安全审计票据生成失败: {}", e))?;
    if let Err(denied) = crate::security::quota::take(
        &audit_ticket,
        crate::infrastructure::security_service_client::QuotaKind::ExportStarts,
        1,
    ) {
        log::warn!("[verthys_export] 服务配额拒绝: {:?}", denied);
        crate::security::gateway::audit::audit_quota(
            &app,
            "verthys_export",
            Some(&export_path),
            denied.audit_detail(),
        );
        return Ok(VerthysResponse::err("export", &denied.message()));
    }

    let req_str = Zeroizing::new(
        serde_json::to_string(&PathPasswordReq {
            op: "export",
            path: &export_path,
            password: &password,
        })
        .map_err(|e| format!("serialize request: {}", e))?,
    );

    // 序列化完成即销毁口令原件，仅保留 Zeroizing 序列化副本直至发送
    drop(password);

    let resp_json = state.send(req_str.as_str())?;
    drop(req_str);
    let resp: VerthysResponse =
        serde_json::from_str(&resp_json).map_err(|e| format!("parse response: {}", e))?;

    /* 服务请求日志会签：导出动作完成后提交，失败按敏感操作失败处理。
     * 本地链写入同一 request_id，服务日志 session_id 由本地会话标识哈希派生。 */
    let session_id = state.verthys_session_id();
    let audit = match session_id.as_deref() {
        Some(session_id) => crate::security::audit_sign::append_export_with(
            &audit_ticket,
            &export_path,
            1,
            session_id,
            resp.ok,
        ),
        None => Err("容器会话已失效".to_string()),
    };
    let local_session = session_id.unwrap_or_else(|| format!("pid-{}", std::process::id()));
    match audit {
        Ok(request_id) => {
            write_verthys_audit_signed(
                &app,
                AuditEventType::FileWrite,
                &export_path,
                if resp.ok {
                    AuditResult::Success
                } else {
                    AuditResult::Failure
                },
                Some(if resp.ok {
                    "容器导出完成".to_string()
                } else {
                    "容器导出失败".to_string()
                }),
                &local_session,
                Some(&request_id),
            );
        }
        Err(e) => {
            log::error!("[verthys_export] 服务请求日志写入失败: {}", e);
            write_verthys_audit_signed(
                &app,
                AuditEventType::FileWrite,
                &export_path,
                AuditResult::Failure,
                Some(format!("服务请求日志写入失败: {}", e)),
                &local_session,
                None,
            );
            if resp.ok {
                return Ok(VerthysResponse::err(
                    "export",
                    "安全审计不可用，导出结果未确认",
                ));
            }
        }
    }
    Ok(resp)
}

/// 从加密文件导入容器（用给定密码解密）。
/// 密码发送后立即擦除。
#[tauri::command]
pub async fn verthys_import(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    import_path: String,
    password: String,
) -> Result<VerthysResponse, String> {
    crate::security::gateway::guard_optional_path(&app, "verthys_import", Some(import_path.as_str()), crate::security::gateway::PathOperation::Read).await?;
    let _io = state.io_guard();
    if let Err(msg) = require_unlocked(&app, &state, "import") {
        return Ok(VerthysResponse::err("import", &msg));
    }

    let password = Zeroizing::new(password);

    state
        .authorize_worker_path("import", "read", &import_path)
        .map_err(|e| format!("导入路径未授权: {}", e))?;

    let req_str = Zeroizing::new(
        serde_json::to_string(&PathPasswordReq {
            op: "import",
            path: &import_path,
            password: &password,
        })
        .map_err(|e| format!("serialize request: {}", e))?,
    );

    // 序列化完成即销毁口令原件，仅保留 Zeroizing 序列化副本直至发送
    drop(password);

    let resp_json = state.send(req_str.as_str())?;
    drop(req_str);
    let resp: VerthysResponse =
        serde_json::from_str(&resp_json).map_err(|e| format!("parse response: {}", e))?;
    Ok(resp)
}

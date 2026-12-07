/*
 * gateway/guard.rs — 命令运行时授权入口
 *
 * 每个有状态命令在入口调用 guard：策略查找 → 分类/受限/会话前置 →
 * 参数 schema → grant 凭证 → 原生确认 → 配额 → 审计。
 *
 * 设计约束：
 *   - 未登记命令默认拒绝；M/X 类由构建期 GATE-05 与 Tauri ACL 拦截
 *   - grant 只由 host 签发；前端只能传 id 或路径，不能自签
 *   - 审计对 W/S/F/U 采用 fail-closed（写入失败即拒绝执行）
 *   - 确认对话框由 host 同步调用，文本固定，不含用户可控内容
 */
use std::path::{Path, PathBuf};
use std::time::Duration;

use tauri::{AppHandle, Manager};

use crate::state::AppState;
use crate::util::audit_log::AuditResult;

use super::args::CommandArgs;
use super::audit::{audit_denied, audit_grant, audit_quota, write_gateway_audit};
use super::authorize::{authorize, AuthContext, GatewayError, GrantEvidence, SessionState};
use super::grant::{
    stream_key, DialogOperation, GrantId, PathOperation, PathOps, StreamDirection,
};
use super::path::normalize_for_grant;
use super::policy::{CommandClass, CommandPolicy, GrantKind, PolicyTable, QuotaKind};
use super::runtime::GatewayState;

const DIALOG_TTL: Duration = Duration::from_secs(30);
const PATH_TTL: Duration = Duration::from_secs(600);
const STREAM_TTL: Duration = Duration::from_secs(12 * 3600);

/// 单次命令的授权输入。
#[derive(Debug, Clone, Copy, Default)]
pub struct GuardInput<'a> {
    /// 与策略 args.path 对应的参数原文。
    pub path: Option<&'a str>,
    /// 流式会话标识原文（job id / 令牌 / hex 会话标识）。
    pub stream_id: Option<&'a str>,
    /// unlock/create 携带的一次性 dialog grant 编号。
    pub dialog_grant: Option<u64>,
    /// dialog grant 的操作绑定。
    pub dialog_operation: Option<DialogOperation>,
    /// path grant 的操作绑定。
    pub path_operation: Option<PathOperation>,
    /// stream grant 的方向绑定。
    pub stream_direction: Option<StreamDirection>,
    /// 流式签发点：本命令生成新的 stream id，不要求既有 stream 凭证。
    pub stream_issue: bool,
    /// confirm_when 的动态条件（恢复码/设备重绑）。
    pub confirm_trigger: bool,
    /// 调用方已证明本次请求与受信持久化状态一致（幂等恢复），
    /// 不构成保护变更，可跳过原生确认。仅用于预设/会话硬化的恢复链。
    pub skip_confirm: bool,
}

/* ====================================================================== *
 *  公开入口
 * ====================================================================== */

/// 无 grant、无路径参数的命令入口。
pub async fn guard(app: &AppHandle, command: &str) -> Result<(), GatewayError> {
    guard_with(app, command, GuardInput::default()).await
}

/// 幂等恢复入口：调用方已证明请求与受信持久化状态一致。
///
/// 仅用于安全预设/会话硬化的启动恢复链；不得用于用户主动变更。
pub async fn guard_skip_confirm(app: &AppHandle, command: &str) -> Result<(), GatewayError> {
    guard_with(
        app,
        command,
        GuardInput {
            skip_confirm: true,
            ..GuardInput::default()
        },
    )
    .await
}

/// 同步版幂等恢复入口。
pub fn guard_sync_skip_confirm(app: &AppHandle, command: &str) -> Result<(), GatewayError> {
    guard_sync_with(
        app,
        command,
        GuardInput {
            skip_confirm: true,
            ..GuardInput::default()
        },
    )
}

/// 路径型命令入口（读/写/删除）。
pub async fn guard_path(
    app: &AppHandle,
    command: &str,
    path: &str,
    operation: PathOperation,
) -> Result<(), GatewayError> {
    guard_with(
        app,
        command,
        GuardInput {
            path: Some(path),
            path_operation: Some(operation),
            ..GuardInput::default()
        },
    )
    .await
}

/// 可选路径参数的命令入口（导出/导入）。
pub async fn guard_optional_path(
    app: &AppHandle,
    command: &str,
    path: Option<&str>,
    operation: PathOperation,
) -> Result<(), GatewayError> {
    guard_with(
        app,
        command,
        GuardInput {
            path,
            path_operation: Some(operation),
            ..GuardInput::default()
        },
    )
    .await
}

/// stream 消费端命令入口（next/cancel/close/finalize/abort）。
pub async fn guard_stream(
    app: &AppHandle,
    command: &str,
    stream_id: &str,
    direction: StreamDirection,
) -> Result<(), GatewayError> {
    guard_with(
        app,
        command,
        GuardInput {
            stream_id: Some(stream_id),
            stream_direction: Some(direction),
            ..GuardInput::default()
        },
    )
    .await
}

/// stream 签发点入口（write_user_file_stream）。
///
/// 签发点不要求既有 stream 凭证，但写入目标必须先有 path grant。
pub async fn guard_stream_start(
    app: &AppHandle,
    command: &str,
    path: Option<&str>,
) -> Result<(), GatewayError> {
    guard_with(
        app,
        command,
        GuardInput {
            path,
            stream_issue: true,
            path_operation: Some(PathOperation::Write),
            ..GuardInput::default()
        },
    )
    .await
}

/// unlock/create 入口：dialog grant + 条件确认。
pub async fn guard_dialog(
    app: &AppHandle,
    command: &str,
    path: &str,
    operation: DialogOperation,
    grant: Option<u64>,
    confirm_trigger: bool,
) -> Result<(), GatewayError> {
    guard_with(
        app,
        command,
        GuardInput {
            path: Some(path),
            dialog_grant: grant,
            dialog_operation: Some(operation),
            confirm_trigger,
            ..GuardInput::default()
        },
    )
    .await
}

/// 同步命令入口（Tauri 同步命令无法 await）。
pub fn guard_sync(app: &AppHandle, command: &str) -> Result<(), GatewayError> {
    guard_sync_with(app, command, GuardInput::default())
}

/// 同步路径型命令入口（诊断/更新日志导出）。
pub fn guard_path_sync(
    app: &AppHandle,
    command: &str,
    path: &str,
    operation: PathOperation,
) -> Result<(), GatewayError> {
    guard_sync_with(
        app,
        command,
        GuardInput {
            path: Some(path),
            path_operation: Some(operation),
            ..GuardInput::default()
        },
    )
}

fn guard_sync_with(
    app: &AppHandle,
    command: &str,
    input: GuardInput<'_>,
) -> Result<(), GatewayError> {
    let prepared = prepare(app, command, input)?;
    let confirmed = if prepared.needs_confirm {
        let gateway = require_gateway(app)?;
        gateway
            .confirmer()
            .confirm(&prepared.command, &prepared.confirm_message)
    } else {
        true
    };
    finish(app, prepared, confirmed)
}

/// 从二进制 IPC 请求头读取并百分号解码路径（x-path）。
///
/// 文件面命令的 raw body 与 JSON 参数互斥，路径只能经请求头传递；
/// 此函数只做解码，不校验路径合法性（guard 内部统一规范化）。
pub fn request_path(request: &tauri::ipc::Request<'_>, header: &str) -> Option<String> {
    request
        .headers()
        .get(header)
        .and_then(|value| value.to_str().ok())
        .map(|raw| {
            percent_encoding::percent_decode_str(raw)
                .decode_utf8_lossy()
                .to_string()
        })
}

async fn guard_with(
    app: &AppHandle,
    command: &str,
    input: GuardInput<'_>,
) -> Result<(), GatewayError> {
    let prepared = prepare(app, command, input)?;
    let confirmed = if prepared.needs_confirm {
        let gateway = require_gateway(app)?;
        let confirmer = gateway.confirmer();
        let command_name = prepared.command.clone();
        let message = prepared.confirm_message.clone();
        tokio::task::spawn_blocking(move || confirmer.confirm(&command_name, &message))
            .await
            .unwrap_or(false)
    } else {
        true
    };
    finish(app, prepared, confirmed)
}

/* ====================================================================== *
 *  内部准备与收尾
 * ====================================================================== */

struct Prepared {
    policy: &'static CommandPolicy,
    command: String,
    session: SessionState,
    session_id: u64,
    needs_confirm: bool,
    confirm_message: String,
    resource: Option<String>,
    grant_note: String,
}

fn require_gateway(app: &AppHandle) -> Result<&GatewayState, GatewayError> {
    app.try_state::<GatewayState>()
        .map(|state| state.inner())
        .ok_or(GatewayError::Denied)
}

fn prepare(
    app: &AppHandle,
    command: &str,
    input: GuardInput<'_>,
) -> Result<Prepared, GatewayError> {
    let table = PolicyTable::global();
    let Some(policy) = table.get(command) else {
        audit_denied(app, command, input.path, GateCode::UNREGISTERED, None);
        return Err(GatewayError::Unregistered);
    };

    let gateway = require_gateway(app)?;
    let session = match app.try_state::<AppState>() {
        Some(state) if state.has_verthys_session() => SessionState::Unlocked,
        _ => SessionState::Locked,
    };
    let restricted = gateway.is_restricted();

    /* 先用纯决策函数执行分类/受限/会话/参数前置；grant 与 confirm
     * 由本模块验证后传入真实证据，避免两套规则漂移。 */
    let args = CommandArgs {
        path: input.path,
        stream_id: if input.stream_id.is_some() || input.stream_issue {
            Some(0)
        } else {
            None
        },
    };
    let pre_ctx = AuthContext {
        session,
        restricted,
        release_build: !cfg!(debug_assertions),
        grants: GrantEvidence {
            dialog: true,
            path: true,
            stream: true,
        },
        confirm_ok: true,
    };
    if let Err(error) = authorize(table, command, &args, &pre_ctx) {
        audit_denied(app, command, input.path, error.code(), None);
        return Err(error);
    }

    let normalized_path = match input.path {
        Some(raw) => Some(normalize_for_grant(raw).map_err(|_| {
            audit_denied(app, command, input.path, GateCode::ARG, None);
            GatewayError::Arg
        })?),
        None => None,
    };

    let session_id = gateway.session_id();
    let mut grant_note = String::from("grant=none");

    match policy.grant {
        GrantKind::None => {}
        GrantKind::Dialog => {
            let id = input.dialog_grant.ok_or_else(|| {
                audit_denied(app, command, input.path, GateCode::GRANT, Some("缺少 dialog grant".into()));
                GatewayError::Grant
            })?;
            let operation = input.dialog_operation.ok_or(GatewayError::Grant)?;
            let path = normalized_path.as_deref().ok_or(GatewayError::Arg)?;
            gateway
                .grants()
                .consume_dialog(GrantId::from_u64(id), path, operation)
                .map_err(|error| {
                    audit_denied(
                        app,
                        command,
                        input.path,
                        GateCode::GRANT,
                        Some(format!("dialog grant 拒绝: {error:?}")),
                    );
                    GatewayError::Grant
                })?;
            grant_note = format!("grant=dialog:{id}");
        }
        GrantKind::Path => {
            let operation = input.path_operation.unwrap_or(PathOperation::Read);
            let path = normalized_path.as_deref().ok_or(GatewayError::Arg)?;
            gateway
                .grants()
                .authorize_path_by_path(path, operation, session_id)
                .map_err(|error| {
                    audit_denied(
                        app,
                        command,
                        input.path,
                        GateCode::GRANT,
                        Some(format!("path grant 拒绝: {error:?}")),
                    );
                    GatewayError::Grant
                })?;
            grant_note = format!("grant=path:{operation:?}");
        }
        GrantKind::Stream => {
            if input.stream_issue {
                let operation = input.path_operation.unwrap_or(PathOperation::Write);
                if let Some(path) = normalized_path.as_deref() {
                    gateway
                        .grants()
                        .authorize_path_by_path(path, operation, session_id)
                        .map_err(|error| {
                            audit_denied(
                                app,
                                command,
                                input.path,
                                GateCode::GRANT,
                                Some(format!("stream 签发路径未授权: {error:?}")),
                            );
                            GatewayError::Grant
                        })?;
                } else {
                    audit_denied(app, command, input.path, GateCode::GRANT, Some("流式写入缺少路径".into()));
                    return Err(GatewayError::Grant);
                }
                grant_note = String::from("grant=stream-issue");
            } else {
                let raw = input.stream_id.ok_or_else(|| {
                    audit_denied(app, command, input.path, GateCode::GRANT, Some("缺少 stream id".into()));
                    GatewayError::Grant
                })?;
                let key = stream_key(raw);
                let direction = input.stream_direction.unwrap_or(StreamDirection::Read);
                gateway
                    .grants()
                    .authorize_stream_key(session_id, key, direction, normalized_path.as_deref())
                    .map_err(|error| {
                        audit_denied(
                            app,
                            command,
                            input.path,
                            GateCode::GRANT,
                            Some(format!("stream grant 拒绝: {error:?}")),
                        );
                        GatewayError::Grant
                    })?;
                grant_note = format!("grant=stream:{key:016x}");
            }
        }
    }

    /* 配额预检先于原生确认：必然超限的操作不应先让用户确认再拒绝。
     * 写入/导出/导入按次数计，超限直接拒绝。 */
    if let Some(quota) = policy.quota {
        let precheck = matches!(
            quota.kind,
            QuotaKind::ExportStarts | QuotaKind::ImportStarts | QuotaKind::FileWriteOps
        );
        if precheck && gateway.quota().would_exceed(&quota, session_id, 1) {
            audit_quota(
                app,
                command,
                input.path,
                format!("{} 配额预检超限（会话 {}）", quota.kind.label(), session_id),
            );
            return Err(GatewayError::Quota);
        }
    }

    let (needs_confirm, confirm_message) = confirm_required(
        policy,
        command,
        session,
        input.confirm_trigger,
        normalized_path.as_deref(),
        input.skip_confirm,
    );

    Ok(Prepared {
        policy,
        command: command.to_string(),
        session,
        session_id,
        needs_confirm,
        confirm_message,
        resource: input.path.map(str::to_string),
        grant_note,
    })
}

fn finish(app: &AppHandle, prepared: Prepared, confirmed: bool) -> Result<(), GatewayError> {
    if !confirmed {
        audit_denied(
            app,
            &prepared.command,
            prepared.resource.as_deref(),
            GateCode::CONFIRM,
            None,
        );
        return Err(GatewayError::Confirm);
    }

    let gateway = require_gateway(app)?;
    if let Some(quota) = prepared.policy.quota {
        let pre_charge = matches!(
            quota.kind,
            QuotaKind::ExportStarts | QuotaKind::ImportStarts | QuotaKind::FileWriteOps
        );
        if pre_charge && gateway.quota().charge(&quota, prepared.session_id, 1).is_err() {
            audit_quota(
                app,
                &prepared.command,
                prepared.resource.as_deref(),
                format!("{} 配额超限（会话 {}）", quota.kind.label(), prepared.session_id),
            );
            return Err(GatewayError::Quota);
        }
    }

    if matches!(
        prepared.policy.class,
        CommandClass::Write | CommandClass::Sensitive | CommandClass::File | CommandClass::Update
    ) {
        let detail = format!(
            "{}: allowed session={} {} classified={:?}",
            prepared.command, prepared.session_id, prepared.grant_note, prepared.policy.class
        );
        if let Err(error) = write_gateway_audit(
            app,
            crate::util::audit_log::AuditEventType::GatewayCommand,
            &prepared.command,
            prepared.resource.as_deref(),
            AuditResult::Success,
            Some(detail),
        ) {
            log::error!("[gateway] 放行审计写入失败，按 fail-closed 拒绝执行: {error}");
            return Err(GatewayError::Denied);
        }
    }

    log::debug!(
        "[gateway] allow {} session={} restricted={:?}",
        prepared.command,
        prepared.session_id,
        prepared.session
    );
    Ok(())
}

fn confirm_required(
    policy: &CommandPolicy,
    command: &str,
    session: SessionState,
    trigger: bool,
    path: Option<&Path>,
    skip_confirm: bool,
) -> (bool, String) {
    let mut needs_confirm = policy.confirm;
    let mut confirm_message = confirm_hint(policy);
    if skip_confirm {
        needs_confirm = false;
        return (needs_confirm, confirm_message);
    }
    if !needs_confirm {
        if let Some(trigger_name) = policy.confirm_when.as_deref() {
            match trigger_name {
                "recovery_or_rebind" if trigger => {
                    needs_confirm = true;
                    confirm_message = String::from(
                        "该操作使用恢复码或更换设备绑定，会改变容器的逃生通道。继续吗？",
                    );
                }
                "overwrite" if path.is_some_and(Path::exists) => {
                    needs_confirm = true;
                    confirm_message = String::from(
                        "目标文件已存在，继续将覆盖原容器。该操作不可撤销。",
                    );
                }
                _ => {}
            }
        }
    }

    /* 锁定态停止会话守卫不会降低当前保护：容器已锁定，且下次解锁
     * 会重新启动守卫。自动锁定流程因此不会弹出无人应答的确认框。 */
    if needs_confirm && command == "security_session_stop" && session == SessionState::Locked {
        needs_confirm = false;
    }

    (needs_confirm, confirm_message)
}

fn confirm_hint(policy: &CommandPolicy) -> String {
    let hint = match policy.class {
        CommandClass::Sensitive => "该操作会改变密钥、设备绑定或安全策略。",
        CommandClass::File => "该操作会写入或修改用户选择的文件。",
        CommandClass::Update => "该操作会影响应用程序更新或安装。",
        _ => "该操作需要用户明确确认。",
    };
    format!("{hint}操作不会向页面暴露口令或文件内容。")
}

/* ====================================================================== *
 *  凭证签发与会话钩子
 * ====================================================================== */

pub fn issue_dialog_grant(
    app: &AppHandle,
    path: &str,
    operation: DialogOperation,
) -> Result<u64, GatewayError> {
    let normalized = normalize_for_grant(path).map_err(|_| GatewayError::Arg)?;
    let gateway = require_gateway(app)?;
    let id = gateway
        .grants()
        .issue_dialog(&normalized, operation, DIALOG_TTL)
        .map_err(|_| GatewayError::Grant)?;
    audit_grant(
        app,
        "verthys_dialog_grant",
        Some(path),
        format!("dialog grant 签发 id={} op={operation:?}", id.get()),
    );
    Ok(id.get())
}

pub fn issue_path_grant(
    app: &AppHandle,
    path: &str,
    operations: PathOps,
    single_use: bool,
) -> Result<u64, GatewayError> {
    let normalized = normalize_for_grant(path).map_err(|_| GatewayError::Arg)?;
    let gateway = require_gateway(app)?;
    let id = gateway
        .grants()
        .issue_path(&normalized, operations, gateway.session_id(), PATH_TTL, single_use)
        .map_err(|_| GatewayError::Grant)?;
    audit_grant(
        app,
        "verthys_dialog_path",
        Some(path),
        format!("path grant 签发 id={}", id.get()),
    );
    Ok(id.get())
}

/// 批量签发 path 凭证（多选导入/保存目录）。
///
/// 一次多选可能返回数百个路径；逐条写审计会放大 I/O 成本。
/// 这里只写一条批次审计，不记录路径明文。
pub fn issue_path_grants_batch(
    app: &AppHandle,
    paths: &[String],
    operations: PathOps,
) -> Result<usize, GatewayError> {
    if paths.is_empty() {
        return Ok(0);
    }
    let gateway = require_gateway(app)?;
    let session_id = gateway.session_id();
    for path in paths {
        let normalized = normalize_for_grant(path).map_err(|_| GatewayError::Arg)?;
        gateway
            .grants()
            .issue_path(&normalized, operations, session_id, PATH_TTL, false)
            .map_err(|_| GatewayError::Grant)?;
    }
    audit_grant(
        app,
        "verthys_dialog_path_batch",
        None,
        format!("path grant 批量签发 count={} ops={operations:?}", paths.len()),
    );
    Ok(paths.len())
}

/// 为流式命令签发凭证；stream_id 为命令实际返回给前端的标识。
pub fn issue_stream_grant(
    app: &AppHandle,
    stream_id: &str,
    direction: StreamDirection,
    path: Option<&str>,
) -> Result<(), GatewayError> {
    let normalized = match path {
        Some(path) => Some(normalize_for_grant(path).map_err(|_| GatewayError::Arg)?),
        None => None,
    };
    let gateway = require_gateway(app)?;
    let key = stream_key(stream_id);
    let synthetic = PathBuf::from("verthys-stream");
    gateway
        .grants()
        .issue_stream(
            normalized.as_deref().unwrap_or(&synthetic),
            gateway.session_id(),
            key,
            direction,
            STREAM_TTL,
        )
        .map_err(|_| GatewayError::Grant)?;
    audit_grant(
        app,
        "verthys_dialog_stream",
        path,
        format!("stream grant 签发 key={key:016x} direction={direction:?}"),
    );
    Ok(())
}

pub fn revoke_stream_grant(app: &AppHandle, stream_id: &str) {
    let Ok(gateway) = require_gateway(app) else {
        return;
    };
    let removed = gateway
        .grants()
        .revoke_stream(gateway.session_id(), stream_key(stream_id));
    if removed > 0 {
        log::debug!("[gateway] stream grant 已吊销 key={:016x}", stream_key(stream_id));
    }
}

/// 非消费式检查 stream 凭证是否仍然有效（自定义协议每次 Range 读取调用）。
pub fn stream_grant_valid(
    app: &AppHandle,
    stream_id: &str,
    direction: StreamDirection,
) -> bool {
    let Ok(gateway) = require_gateway(app) else {
        return false;
    };
    gateway
        .grants()
        .authorize_stream_key(gateway.session_id(), stream_key(stream_id), direction, None)
        .is_ok()
}

/// dialog grant 续期：仅对用户在前 10 分钟内通过原生对话框选择过的同一路径签发。
///
/// 用于 unlock/create 失败重试与 USB 重绑确认，避免用户重新选文件；
/// 不扩大路径授权面，只把 30 秒窗口滚动到当前操作。
pub fn renew_dialog_grant(
    app: &AppHandle,
    path: &str,
    operation: DialogOperation,
) -> Result<u64, GatewayError> {
    let normalized = normalize_for_grant(path).map_err(|_| GatewayError::Arg)?;
    let gateway = require_gateway(app)?;
    let operation_scope = match operation {
        DialogOperation::Unlock => PathOperation::SelectUnlock,
        DialogOperation::Create => PathOperation::SelectCreate,
    };
    if !gateway
        .grants()
        .has_path_grant(&normalized, operation_scope, gateway.session_id())
    {
        audit_denied(
            app,
            "verthys_dialog_renew",
            Some(path),
            GateCode::GRANT,
            Some("没有可续期的路径选择记录".into()),
        );
        return Err(GatewayError::Grant);
    }
    issue_dialog_grant(app, path, operation)
}

pub fn on_unlock_success(app: &AppHandle) {
    if let Some(gateway) = app.try_state::<GatewayState>() {
        let next = gateway.begin_session();
        log::info!("[gateway] 新解锁会话已建立: session={next}");
    }
}

pub fn on_lock(app: &AppHandle) {
    if let Some(gateway) = app.try_state::<GatewayState>() {
        let next = gateway.end_session();
        log::debug!("[gateway] 会话已销毁，path/stream 凭证失效: session={next}");
    }
}

fn audit_hardening_degraded(app: &AppHandle, detail: String) {
    let detail_for_log = detail.clone();
    if let Err(error) = write_gateway_audit(
        app,
        crate::util::audit_log::AuditEventType::HardeningDegraded,
        "host_hardening",
        None,
        AuditResult::Failure,
        Some(detail),
    ) {
        log::error!(
            "[gateway] 加固降级审计写入失败: {error}; detail={detail_for_log}"
        );
    }
}

/// host Tier-1 失败：置受限模式并写 `HardeningDegraded` 审计。
pub fn set_restricted(app: &AppHandle, code: u32, detail: Option<String>) {
    if let Some(gateway) = app.try_state::<GatewayState>() {
        gateway.set_restricted(code);
        audit_hardening_degraded(
            app,
            detail.unwrap_or_else(|| format!("host 进入受限模式 code={code}")),
        );
    }
}

/// host Tier-2 降级：只写审计，不改变网关状态。
pub fn record_hardening_degraded(app: &AppHandle, detail: String) {
    audit_hardening_degraded(app, detail);
}

/* ====================================================================== *
 *  配额扣减
 * ====================================================================== */

/// 会话读配额扣减：handler 返回 records_returned 后调用。
///
/// 超限时请求原生确认重置；取消则返回 E_GATEWAY_QUOTA，调用方不得返回数据。
pub async fn charge_records(
    app: &AppHandle,
    command: &str,
    records_returned: u64,
) -> Result<(), GatewayError> {
    if records_returned == 0 {
        return Ok(());
    }
    let table = PolicyTable::global();
    let Some(policy) = table.get(command) else {
        return Err(GatewayError::Unregistered);
    };
    let Some(quota) = policy.quota else {
        return Ok(());
    };
    if quota.kind != QuotaKind::SessionReadRecords {
        return Ok(());
    }
    let gateway = require_gateway(app)?;
    let session_id = gateway.session_id();
    if gateway.quota().charge(&quota, session_id, records_returned).is_ok() {
        return Ok(());
    }

    let confirmer = gateway.confirmer();
    let message = format!(
        "本次会话读取记录数已达到 {} 条上限。是否重置配额并继续？",
        quota.amount
    );
    let confirmed = tokio::task::spawn_blocking(move || {
        confirmer.confirm("verthys_session_read_quota", &message)
    })
    .await
    .unwrap_or(false);
    if confirmed {
        gateway
            .quota()
            .reset_session_kind(session_id, QuotaKind::SessionReadRecords);
        if gateway.quota().charge(&quota, session_id, records_returned).is_ok() {
            return Ok(());
        }
    }
    audit_quota(
        app,
        command,
        None,
        format!("session_read_records 超限（会话 {session_id}）"),
    );
    Err(GatewayError::Quota)
}

/// 解锁尝试预检：窗口内失败次数已达上限时直接拒绝，不再触达 worker。
///
/// `charge_unlock_failure` 只在认证失败后计数；没有预检时第 6 次尝试
/// 仍会执行口令校验，配额只留审计不构成拦截。
pub fn ensure_unlock_failure_budget(app: &AppHandle) -> Result<(), GatewayError> {
    let Some(policy) = PolicyTable::global().get("verthys_unlock") else {
        return Ok(());
    };
    let Some(quota) = policy.quota else {
        return Ok(());
    };
    if quota.kind != QuotaKind::UnlockFailures {
        return Ok(());
    }
    let Some(gateway) = app.try_state::<GatewayState>() else {
        return Ok(());
    };
    if gateway
        .quota()
        .would_exceed(&quota, gateway.session_id(), 1)
    {
        audit_quota(
            app,
            "verthys_unlock",
            None,
            String::from("unlock_failures 超限"),
        );
        return Err(GatewayError::Quota);
    }
    Ok(())
}

/// 解锁失败计数（仅失败时调用）。
pub fn charge_unlock_failure(app: &AppHandle) {
    let Some(policy) = PolicyTable::global().get("verthys_unlock") else {
        return;
    };
    let Some(quota) = policy.quota else {
        return;
    };
    if let Some(gateway) = app.try_state::<GatewayState>() {
        if gateway.quota().charge(&quota, gateway.session_id(), 1).is_err() {
            audit_quota(app, "verthys_unlock", None, String::from("unlock_failures 超限"));
        }
    }
}

/* ====================================================================== *
 *  错误码常量
 * ====================================================================== */

struct GateCode;

impl GateCode {
    const UNREGISTERED: &'static str = "E_GATEWAY_UNREGISTERED";
    const ARG: &'static str = "E_GATEWAY_ARG";
    const GRANT: &'static str = "E_GATEWAY_GRANT";
    const CONFIRM: &'static str = "E_GATEWAY_CONFIRM";
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use super::super::grant::GrantError;
    use super::super::runtime::{Confirmer, GatewayState};
    use super::super::policy::PolicyTable;

    struct Fixed(bool);

    impl Confirmer for Fixed {
        fn confirm(&self, _command: &str, _message: &str) -> bool {
            self.0
        }
    }

    fn gateway(allow: bool) -> GatewayState {
        GatewayState::with_confirmer(Arc::new(Fixed(allow)))
    }

    fn policy(name: &str) -> &'static CommandPolicy {
        PolicyTable::global().get(name).unwrap()
    }

    #[test]
    fn dialog_grant_is_required_and_one_time() {
        let state = gateway(true);
        let path = normalize_for_grant("C:\\vault\\main.verthys").unwrap();
        assert_eq!(
            state
                .grants()
                .consume_dialog(GrantId::from_u64(99), &path, DialogOperation::Unlock),
            Err(GrantError::NotFound)
        );
        let id = state
            .grants()
            .issue_dialog(&path, DialogOperation::Unlock, DIALOG_TTL)
            .unwrap();
        state
            .grants()
            .consume_dialog(id, &path, DialogOperation::Unlock)
            .unwrap();
        assert_eq!(
            state
                .grants()
                .consume_dialog(id, &path, DialogOperation::Unlock),
            Err(GrantError::NotFound)
        );
    }

    #[test]
    fn create_dialog_grant_is_operation_bound() {
        let state = gateway(true);
        let path = normalize_for_grant("C:\\vault\\new.verthys").unwrap();
        let id = state
            .grants()
            .issue_dialog(&path, DialogOperation::Create, DIALOG_TTL)
            .unwrap();
        assert_eq!(
            state
                .grants()
                .consume_dialog(id, &path, DialogOperation::Unlock),
            Err(GrantError::OperationMismatch)
        );
    }

    #[test]
    fn path_grant_rejects_other_path() {
        let state = gateway(true);
        let a = normalize_for_grant("C:\\Users\\a\\f.bin").unwrap();
        let b = normalize_for_grant("C:\\Users\\a\\g.bin").unwrap();
        state
            .grants()
            .issue_path(&a, PathOps::READ.union(PathOps::WRITE), state.session_id(), PATH_TTL, false)
            .unwrap();
        state
            .grants()
            .authorize_path_by_path(&a, PathOperation::Read, state.session_id())
            .unwrap();
        assert_eq!(
            state
                .grants()
                .authorize_path_by_path(&b, PathOperation::Read, state.session_id()),
            Err(GrantError::NotFound)
        );
    }

    #[test]
    fn stream_grant_binds_stream_and_direction() {
        let state = gateway(true);
        let path = normalize_for_grant("C:\\Users\\a\\out.bin").unwrap();
        let key = stream_key("stream-a");
        state
            .grants()
            .issue_stream(&path, state.session_id(), key, StreamDirection::Write, STREAM_TTL)
            .unwrap();
        state
            .grants()
            .authorize_stream_key(state.session_id(), key, StreamDirection::Write, None)
            .unwrap();
        assert_eq!(
            state.grants().authorize_stream_key(
                state.session_id(),
                stream_key("stream-b"),
                StreamDirection::Write,
                None
            ),
            Err(GrantError::NotFound)
        );
        assert_eq!(
            state
                .grants()
                .authorize_stream_key(state.session_id(), key, StreamDirection::Read, None),
            Err(GrantError::DirectionMismatch)
        );
    }

    #[test]
    fn renew_requires_prior_path_selection() {
        let state = gateway(true);
        let path = normalize_for_grant("C:\\vault\\g.verthys").unwrap();
        assert!(!state
            .grants()
            .has_path_grant(&path, PathOperation::Read, state.session_id()));
        state
            .grants()
            .issue_path(&path, PathOps::READ.union(PathOps::SELECT_UNLOCK), state.session_id(), PATH_TTL, false)
            .unwrap();
        assert!(state
            .grants()
            .has_path_grant(&path, PathOperation::Read, state.session_id()));
    }

    #[test]
    fn restricted_policy_denies_file_and_sensitive_classes() {
        for name in ["verthys_unlock", "verthys_export", "read_user_file"] {
            let policy = policy(name);
            assert!(matches!(
                policy.class,
                CommandClass::Sensitive | CommandClass::File
            ));
        }
    }

    #[test]
    fn session_stop_requires_confirm_only_while_unlocked() {
        let policy = policy("security_session_stop");
        let (unlocked, _) = confirm_required(
            policy,
            "security_session_stop",
            SessionState::Unlocked,
            false,
            None,
            false,
        );
        assert!(unlocked);
        let (locked, _) = confirm_required(
            policy,
            "security_session_stop",
            SessionState::Locked,
            false,
            None,
            false,
        );
        assert!(!locked);
    }

    #[test]
    fn idempotent_restore_can_skip_confirm() {
        let policy = policy("security_apply_preset");
        let (normal, _) = confirm_required(
            policy,
            "security_apply_preset",
            SessionState::Unlocked,
            false,
            None,
            false,
        );
        assert!(normal);
        let (restored, _) = confirm_required(
            policy,
            "security_apply_preset",
            SessionState::Unlocked,
            false,
            None,
            true,
        );
        assert!(!restored);
    }

    #[test]
    fn unlock_confirm_follows_recovery_or_rebind_trigger() {
        let policy = policy("verthys_unlock");
        let (quiet, _) = confirm_required(
            policy,
            "verthys_unlock",
            SessionState::Locked,
            false,
            None,
            false,
        );
        assert!(!quiet);
        let (confirmed, message) = confirm_required(
            policy,
            "verthys_unlock",
            SessionState::Locked,
            true,
            None,
            false,
        );
        assert!(confirmed);
        assert!(message.contains("恢复码"));
    }

    #[test]
    fn create_confirm_follows_existing_target() {
        let policy = policy("verthys_create");
        let dir = std::env::temp_dir();
        let existing = dir.join("verthys-gateway-create-test.verthys");
        std::fs::write(&existing, b"x").unwrap();
        let (needs, _) = confirm_required(
            policy,
            "verthys_create",
            SessionState::Locked,
            false,
            Some(existing.as_path()),
            false,
        );
        assert!(needs);
        let _ = std::fs::remove_file(&existing);
        let (skip, _) = confirm_required(
            policy,
            "verthys_create",
            SessionState::Locked,
            false,
            Some(dir.join("verthys-gateway-missing.verthys").as_path()),
            false,
        );
        assert!(!skip);
    }
}

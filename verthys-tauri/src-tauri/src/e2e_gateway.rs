/*
 * e2e_gateway.rs — 命令网关桌面端到端用例（测试专用）
 *
 * 仅在启用 `e2e_gateway` 特性且设置 VERTHYS_E2E_GATEWAY=1 时由入口派发。
 * 目的：在真实 WebView2 渲染进程中经 Tauri IPC 调用已注册命令，由外部
 * 桌面驱动操作真实原生文件对话框与 Win32 确认框，验证：
 *   - G-02 正常选择文件后 unlock 成功
 *   - G-05 导出被原生确认阻塞，取消后拒绝并审计
 *   - G-13 未获原生确认的 security_session_stop 被拒绝并审计
 *   - G-14 缺少 create dialog grant 的 verthys_create 被拒绝
 *
 * 安全边界：
 *   - 只在测试构建中编译，正式发布不得启用该特性
 *   - 所有命令均走真实 IPC 与网关，不直接调用命令函数
 *   - 结果文件只写步骤名与错误码，不写口令、恢复码或路径明文
 */

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;
use tauri::{AppHandle, Manager};

use crate::util::audit_log::{AuditEventType, AuditLogEntry, AuditResult};

const STEP_FILE: &str = "gateway-step.json";
const DONE_FILE: &str = "gateway-step-done.json";

const SAVE_TITLE: &str = "Verthys E2E 选择容器保存位置";
const OPEN_TITLE: &str = "Verthys E2E 选择待解锁容器";
const CONFIRM_TITLE: &str = "Verthys 安全确认";

const IPC_TIMEOUT: Duration = Duration::from_secs(120);
const READY_TIMEOUT: Duration = Duration::from_secs(60);
const STEP_TIMEOUT: Duration = Duration::from_secs(30);

/// WebView 内记录的单条 IPC 结果。
#[derive(Debug, Deserialize)]
struct StoredReply {
    ok: bool,
    #[serde(default)]
    value: Option<serde_json::Value>,
    #[serde(default)]
    error: Option<String>,
}

/// 桌面驱动步骤：写文件通知外部 UIAutomation 操作当前原生窗口。
#[derive(Debug, Serialize)]
struct StepRequest<'a> {
    seq: u64,
    action: &'a str,
    title: &'a str,
    command: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<&'a str>,
}

fn sandbox_dir() -> Result<PathBuf, String> {
    let raw = std::env::var("VERTHYS_E2E_GATEWAY_DIR")
        .map_err(|_| "缺少 VERTHYS_E2E_GATEWAY_DIR".to_string())?;
    let dir = PathBuf::from(&raw);
    if !dir.is_absolute() {
        return Err("VERTHYS_E2E_GATEWAY_DIR 必须是绝对路径".into());
    }
    std::fs::create_dir_all(&dir).map_err(|error| format!("创建沙箱目录失败: {error}"))?;
    Ok(dir)
}

async fn eval_value(
    window: &tauri::WebviewWindow,
    script: String,
    timeout: Duration,
) -> Result<String, String> {
    let (sender, receiver) = std::sync::mpsc::channel();
    window
        .eval_with_callback(script, move |value| {
            let _ = sender.send(value);
        })
        .map_err(|error| format!("WebView 脚本注入失败: {error}"))?;
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        match receiver.try_recv() {
            Ok(value) => return Ok(value),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                return Err("WebView 脚本回调通道已关闭".into());
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("WebView 脚本回调超时".into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_webview_ready(app: &AppHandle) -> Result<(), String> {
    let window = app
        .get_webview_window("main")
        .ok_or_else(|| "主窗口不存在".to_string())?;
    let deadline = tokio::time::Instant::now() + READY_TIMEOUT;
    let mut last_probe = String::new();
    loop {
        let probe = eval_value(
            &window,
            "typeof window.__TAURI_INTERNALS__ !== 'undefined' && typeof window.__TAURI_INTERNALS__.invoke === 'function' ? 'yes' : 'no'".into(),
            Duration::from_secs(3),
        )
        .await;
        if let Ok(value) = probe {
            if value.contains("yes") {
                return Ok(());
            }
            last_probe = value;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("WebView 在限定时间内未就绪（最后探测: {last_probe}）"));
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

/// 在 WebView 中调用命令；脚本只经 `__TAURI_INTERNALS__.invoke` 派发，
/// 等价于渲染进程内被注入任意脚本后的命令调用。结果写入隔离的全局槽位，
/// 由宿主经 `eval_with_callback` 轮询取回。
const INVOKE_SCRIPT: &str = r#"window.__VERTHYS_E2E__ = window.__VERTHYS_E2E__ || {};
(async () => {
  try {
    const value = await window.__TAURI_INTERNALS__.invoke('__COMMAND__', __ARGS__);
    window.__VERTHYS_E2E__[__SEQ__] = { ok: true, value: value === undefined ? null : value };
  } catch (error) {
    const message = (error && typeof error === 'object' && 'message' in error) ? String(error.message) : String(error);
    window.__VERTHYS_E2E__[__SEQ__] = { ok: false, error: message };
  }
})();"#;

async fn invoke(
    app: &AppHandle,
    seq: u64,
    command: &str,
    args: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let window = app
        .get_webview_window("main")
        .ok_or_else(|| "主窗口不存在".to_string())?;
    let args_text = serde_json::to_string(&args).map_err(|error| format!("参数序列化失败: {error}"))?;
    let script = INVOKE_SCRIPT
        .replace("__COMMAND__", command)
        .replace("__ARGS__", &args_text)
        .replace("__SEQ__", &seq.to_string());
    window
        .eval(script)
        .map_err(|error| format!("IPC 脚本注入失败（{command}）: {error}"))?;

    let deadline = tokio::time::Instant::now() + IPC_TIMEOUT;
    let poll = format!(
        "window.__VERTHYS_E2E__ && window.__VERTHYS_E2E__[{seq}] ? window.__VERTHYS_E2E__[{seq}] : null"
    );
    loop {
        if let Ok(raw) = eval_value(&window, poll.clone(), Duration::from_secs(3)).await {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) {
                if !value.is_null() {
                    let reply: StoredReply = serde_json::from_value(value)
                        .map_err(|error| format!("IPC 结果格式非法: {error}"))?;
                    return if reply.ok {
                        Ok(reply.value.unwrap_or(serde_json::Value::Null))
                    } else {
                        Err(reply.error.unwrap_or_else(|| "未知 IPC 错误".into()))
                    };
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("等待 WebView IPC 结果超时（seq={seq}）"));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn write_step(dir: &Path, step: &StepRequest<'_>) -> Result<(), String> {
    let _ = std::fs::remove_file(dir.join(DONE_FILE));
    let text = serde_json::to_string(step).map_err(|error| format!("步骤序列化失败: {error}"))?;
    std::fs::write(dir.join(STEP_FILE), text).map_err(|error| format!("写入步骤文件失败: {error}"))
}

async fn wait_step_done(dir: &Path, seq: u64) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + STEP_TIMEOUT;
    loop {
        if let Ok(text) = std::fs::read_to_string(dir.join(DONE_FILE)) {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
                if value.get("seq").and_then(serde_json::Value::as_u64) == Some(seq) {
                    return Ok(());
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("桌面驱动未在限定时间内完成原生对话框操作（seq={seq}）"));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn expect_ok(label: &str, value: serde_json::Value) -> Result<serde_json::Value, String> {
    if value.get("ok").and_then(serde_json::Value::as_bool) == Some(true) {
        Ok(value)
    } else {
        Err(format!("{label}: 响应不是 ok: {value}"))
    }
}

fn expect_denied(
    label: &str,
    result: Result<serde_json::Value, String>,
    code: &str,
) -> Result<(), String> {
    match result {
        Err(message) if message.contains(code) => Ok(()),
        Err(message) => Err(format!("{label}: 期望 {code}，实际 {message}")),
        Ok(value) => Err(format!("{label}: 期望 {code}，实际命令被放行: {value}")),
    }
}

/// 与写入端 `read_last_hmac` 同口径：最后一个非空完整行可按单条记录解析
/// 时取其 HMAC；否则写入端会以全零 HMAC 续链，锚点同样取全零。
fn last_written_hmac(bytes: &[u8]) -> String {
    let zero = "0000000000000000000000000000000000000000000000000000000000000000";
    let Ok(text) = std::str::from_utf8(bytes) else {
        return zero.to_string();
    };
    match text.lines().rfind(|line| !line.trim().is_empty()) {
        Some(line) => serde_json::from_str::<AuditLogEntry>(line)
            .map(|entry| entry.hmac)
            .unwrap_or_else(|_| zero.to_string()),
        None => zero.to_string(),
    }
}

/// 新增段必须逐行是单条完整记录：任一非空行解析失败或多对象拼接，
/// 都视为本次审计证据不可信。
fn parse_entries_strict(text: &str) -> Result<Vec<AuditLogEntry>, String> {
    let mut entries = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let mut stream =
            serde_json::Deserializer::from_str(line).into_iter::<AuditLogEntry>();
        let mut parsed = 0usize;
        loop {
            match stream.next() {
                None => break,
                Some(Ok(entry)) => {
                    entries.push(entry);
                    parsed += 1;
                }
                Some(Err(error)) => {
                    return Err(format!(
                        "新增审计段第 {} 行解析失败: {error}",
                        index + 1
                    ));
                }
            }
        }
        if parsed != 1 {
            return Err(format!(
                "新增审计段第 {} 行不是单条审计记录（解析出 {parsed} 条）",
                index + 1
            ));
        }
    }
    Ok(entries)
}

/// 校验新增段从基线锚点起逐条衔接且 HMAC 有效。
fn verify_new_chain(
    entries: &[AuditLogEntry],
    anchor: &str,
    hmac_key: &[u8],
) -> Result<(), String> {
    let mut prev = anchor.to_string();
    for (index, entry) in entries.iter().enumerate() {
        if entry.prev_hmac != prev {
            return Err(format!("新增审计段第 {} 条与前驱不衔接", index + 1));
        }
        let event_json = serde_json::to_string(&entry.event)
            .map_err(|error| format!("审计事件序列化失败: {error}"))?;
        let mut input = event_json.into_bytes();
        input.extend_from_slice(entry.prev_hmac.as_bytes());
        let expected = crate::util::crypto::hmac_sign(hmac_key, &input)
            .map_err(|error| format!("审计 HMAC 计算失败: {error}"))?;
        let expected_hex: String = expected.iter().map(|byte| format!("{byte:02x}")).collect();
        if !crate::util::crypto::ct_eq(entry.hmac.as_bytes(), expected_hex.as_bytes()) {
            return Err(format!("新增审计段第 {} 条 HMAC 校验失败", index + 1));
        }
        prev = entry.hmac.clone();
    }
    Ok(())
}

/// 用例开始时的审计基线。
///
/// 只校验基线之后追加的字节段：历史记录或上一次运行留下的同名拒绝记录
/// 不能让本次校验通过。基线末条 HMAC 作为新增段首条的前驱锚点。
struct AuditBaseline {
    path: PathBuf,
    offset: u64,
    anchor: String,
}

impl AuditBaseline {
    fn capture(path: PathBuf) -> Result<Self, String> {
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(format!("读取审计基线失败: {error}")),
        };
        /* 基线只到最后一个换行为止：并发写入可能让文件末尾停在半行，
         * 半行不计入基线，避免把历史残留当作本次新增。 */
        let offset = bytes
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |position| position + 1);
        let anchor = last_written_hmac(&bytes[..offset]);
        Ok(Self {
            path,
            offset: offset as u64,
            anchor,
        })
    }

    /// 新增段必须严格可解析、从锚点起链完整，并包含两条由本进程会话
    /// 写入的网关拒绝记录。删除或截断本次尾部记录会使锚点衔接或记录
    /// 存在性检查失败。
    fn verify_appended(
        &self,
        hmac_key: &[u8],
        expected: &[(&str, &str)],
    ) -> Result<(), String> {
        let bytes = std::fs::read(&self.path)
            .map_err(|error| format!("读取审计日志失败: {error}"))?;
        if (bytes.len() as u64) < self.offset {
            return Err("用例期间审计日志被截断或重写".into());
        }
        let segment = std::str::from_utf8(&bytes[self.offset as usize..])
            .map_err(|error| format!("新增审计段不是合法 UTF-8: {error}"))?;
        let entries = parse_entries_strict(segment)?;
        if entries.is_empty() {
            return Err("用例期间没有新增审计记录".into());
        }
        verify_new_chain(&entries, &self.anchor, hmac_key)?;

        let own_session = format!("pid-{}", std::process::id());
        for (command, code) in expected {
            let needle = format!("{command}: {code}");
            let found = entries.iter().any(|entry| {
                entry.event.session_id == own_session
                    && matches!(entry.event.event_type, AuditEventType::GatewayCommand)
                    && matches!(entry.event.result, AuditResult::Denied)
                    && entry
                        .event
                        .detail
                        .as_deref()
                        .is_some_and(|detail| detail.contains(&needle))
            });
            if !found {
                return Err(format!(
                    "新增审计段缺少 {command} 的 {code} 拒绝记录"
                ));
            }
        }
        Ok(())
    }
}

struct Driver<'a> {
    app: &'a AppHandle,
    dir: &'a Path,
    seq: u64,
}

impl<'a> Driver<'a> {
    fn new(app: &'a AppHandle, dir: &'a Path) -> Self {
        Self { app, dir, seq: 0 }
    }

    async fn call(
        &mut self,
        command: &str,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.seq += 1;
        invoke(self.app, self.seq, command, args).await
    }

    /// 触发需要桌面驱动的命令：先写步骤，再调用；无论命令成功与否都等待
    /// 驱动确认动作完成，避免后续步骤与上一条原生窗口交叉。
    async fn call_with_step(
        &mut self,
        command: &str,
        args: serde_json::Value,
        action: &str,
        title: &str,
        path: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        self.seq += 1;
        let seq = self.seq;
        let step = StepRequest {
            seq,
            action,
            title,
            command,
            path,
        };
        write_step(self.dir, &step)?;
        let result = invoke(self.app, seq, command, args).await;
        match wait_step_done(self.dir, seq).await {
            Ok(()) => result,
            Err(error) => Err(match &result {
                Ok(value) => format!("{error}；命令已返回 {value}"),
                Err(message) => format!("{error}；命令错误 {message}"),
            }),
        }
    }
}

fn first_path(value: &serde_json::Value) -> Result<String, String> {
    value
        .get("paths")
        .and_then(serde_json::Value::as_array)
        .and_then(|paths| paths.first())
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| format!("对话框未返回路径: {value}"))
}

fn grant_id(value: &serde_json::Value) -> Result<u64, String> {
    value
        .get("grantId")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| format!("对话框未返回 grant: {value}"))
}

async fn run_e2e(app: &AppHandle) -> Result<Vec<String>, String> {
    let dir = sandbox_dir()?;
    /* 审计基线必须在任何用例命令之前获取：只校验基线之后新增的段落。 */
    let audit_path = app
        .path()
        .app_config_dir()
        .map_err(|error| format!("获取审计目录失败: {error}"))?
        .join("audit.log");
    let audit_baseline = AuditBaseline::capture(audit_path)?;
    wait_webview_ready(app).await?;
    let mut driver = Driver::new(app, &dir);
    let mut passed = Vec::new();

    /* 与用户打开应用的前置一致：先初始化 worker，再进入网关用例。 */
    expect_ok("worker_init", driver.call("worker_init", json!({})).await?)?;

    /* G-14：没有保存对话框签发的 dialog grant 时，verthys_create 必须先被
     * 网关拒绝，且不得留下任何容器文件。 */
    let denied_path = dir.join("create-without-grant.verthys");
    let _ = std::fs::remove_file(&denied_path);
    let denied_result = driver
        .call(
            "verthys_create",
            json!({
                "verthysPath": denied_path.to_string_lossy(),
                "preset": null,
                "keyfilePath": null,
                "dialogGrant": null
            }),
        )
        .await;
    expect_denied("G-14 verthys_create 缺少保存 grant", denied_result, "E_GATEWAY_GRANT")?;
    if denied_path.exists() {
        return Err("G-14: 网关拒绝后仍产生了容器文件".into());
    }
    passed.push(String::from("G-14"));

    /* G-02 前置：通过真实保存对话框创建容器，验证对话框签发的 grant 可被
     * verthys_create 消费。 */
    let target = dir.join("e2e-gateway");
    let target_text = target.to_string_lossy().to_string();
    let save = driver
        .call_with_step(
            "verthys_dialog_save",
            json!({
                "request": {
                    "title": SAVE_TITLE,
                    "filters": [{ "name": "Verthys 容器", "extensions": ["verthys"] }],
                    "defaultPath": target_text,
                    "multiple": false,
                    "directory": false,
                    "purpose": "create"
                }
            }),
            "save",
            SAVE_TITLE,
            Some(&target_text),
        )
        .await?;
    let vault = first_path(&save)?;
    let expected_vault = format!("{target_text}.verthys");
    if !vault.eq_ignore_ascii_case(&expected_vault) {
        return Err(format!(
            "保存对话框未按规则补齐 .verthys：期望 {expected_vault}，实际 {vault}"
        ));
    }
    let create_grant = grant_id(&save)?;
    let created = driver
        .call(
            "verthys_create",
            json!({
                "verthysPath": vault,
                "preset": null,
                "keyfilePath": null,
                "dialogGrant": create_grant
            }),
        )
        .await?;
    expect_ok("verthys_create", created)?;
    if !Path::new(&vault).exists() {
        return Err("创建成功后容器文件不存在".into());
    }

    /* 锁库并重建 worker，回到与用户重新打开应用相同的解锁前置状态。 */
    expect_ok(
        "verthys_lock_persist",
        driver.call("verthys_lock_persist", json!({})).await?,
    )?;
    expect_ok("verthys_lock", driver.call("verthys_lock", json!({})).await?)?;
    expect_ok(
        "worker_destroy",
        driver.call("worker_destroy", json!({})).await?,
    )?;
    expect_ok("worker_init", driver.call("worker_init", json!({})).await?)?;

    /* G-02：正常选择文件后 unlock 成功。 */
    let open = driver
        .call_with_step(
            "verthys_dialog_open",
            json!({
                "request": {
                    "title": OPEN_TITLE,
                    "filters": [{ "name": "Verthys 容器", "extensions": ["verthys"] }],
                    "defaultPath": vault,
                    "multiple": false,
                    "directory": false,
                    "purpose": "unlock"
                }
            }),
            "open",
            OPEN_TITLE,
            Some(&vault),
        )
        .await?;
    let selected = first_path(&open)?;
    if !selected.eq_ignore_ascii_case(&vault) {
        return Err(format!("打开对话框返回路径与选择不一致: {selected}"));
    }
    let unlock_grant = grant_id(&open)?;
    let unlocked = driver
        .call(
            "verthys_unlock",
            json!({
                "verthysPath": vault,
                "usbRebindConfirmed": null,
                "recoveryCode": null,
                "keyfilePath": null,
                "dialogGrant": unlock_grant
            }),
        )
        .await?;
    expect_ok("verthys_unlock", unlocked)?;
    passed.push(String::from("G-02"));

    /* G-05：渲染进程内直接调用导出（模拟 XSS 点击），网关必须弹出原生
     * 确认；驱动点击取消后命令被拒绝。 */
    let export_path = dir.join("e2e-export.bin");
    let export_result = driver
        .call_with_step(
            "verthys_export",
            json!({
                "exportPath": export_path.to_string_lossy(),
                "password": "E2e-Confirm-Password-1"
            }),
            "confirm_cancel",
            CONFIRM_TITLE,
            None,
        )
        .await;
    expect_denied(
        "G-05 verthys_export 原生确认取消",
        export_result,
        "E_GATEWAY_CONFIRM",
    )?;
    passed.push(String::from("G-05"));

    /* G-13：未解锁态以外调用 security_session_stop，网关必须要求原生确认；
     * 取消后拒绝并写审计。 */
    let stop_result = driver
        .call_with_step(
            "security_session_stop",
            json!({}),
            "confirm_cancel",
            CONFIRM_TITLE,
            None,
        )
        .await;
    expect_denied(
        "G-13 security_session_stop 原生确认取消",
        stop_result,
        "E_GATEWAY_CONFIRM",
    )?;
    passed.push(String::from("G-13"));

    /* 审计：基线之后新增的段落必须严格可解析、HMAC 链完整，且包含两条
     * 本次运行以本进程会话写入的拒绝记录。 */
    let hmac_key = crate::infrastructure::audit::get_audit_hmac_key()
        .ok_or_else(|| "审计 HMAC 密钥不可用".to_string())?;
    audit_baseline.verify_appended(
        &hmac_key,
        &[
            ("verthys_export", "E_GATEWAY_CONFIRM"),
            ("security_session_stop", "E_GATEWAY_CONFIRM"),
        ],
    )?;
    passed.push(String::from("AUDIT"));

    /* 收尾：恢复锁定态并销毁 worker，避免测试进程退出时残留会话。 */
    let _ = driver.call("verthys_lock_persist", json!({})).await;
    let _ = driver.call("verthys_lock", json!({})).await;
    let _ = driver.call("worker_destroy", json!({})).await;

    Ok(passed)
}

/// 入口：执行用例、写结果文件并退出应用。
pub(crate) async fn run_and_report(app: AppHandle) {
    let result_path = std::env::var("VERTHYS_E2E_GATEWAY_RESULT").unwrap_or_default();
    let outcome = run_e2e(&app).await;
    let text = match outcome {
        Ok(steps) => format!("PASS\n{}", steps.join("\n")),
        Err(error) => format!("FAIL\n{error}"),
    };
    if !result_path.is_empty() {
        if let Err(error) = std::fs::write(&result_path, &text) {
            log::error!("[e2e_gateway] 写结果文件失败: {error}");
        }
    }
    log::info!("[e2e_gateway] {}", text.replace('\n', " | "));
    app.exit(if text.starts_with("PASS") { 0 } else { 1 });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::audit_log::AuditEvent;

    const ZERO_HMAC: &str =
        "0000000000000000000000000000000000000000000000000000000000000000";

    fn temp_log_path(label: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "verthys-e2e-audit-{}-{seq}-{label}.log",
            std::process::id()
        ))
    }

    fn make_entry(
        key: &[u8],
        prev: &str,
        event_type: AuditEventType,
        result: AuditResult,
        detail: Option<&str>,
    ) -> AuditLogEntry {
        let session = format!("pid-{}", std::process::id());
        let mut event = AuditEvent::new(event_type, &session, "user", result);
        event.detail = detail.map(str::to_string);
        let event_json = serde_json::to_string(&event).expect("序列化事件");
        let mut input = event_json.into_bytes();
        input.extend_from_slice(prev.as_bytes());
        let mac = crate::util::crypto::hmac_sign(key, &input).expect("计算 HMAC");
        let hmac: String = mac.iter().map(|byte| format!("{byte:02x}")).collect();
        AuditLogEntry {
            event,
            prev_hmac: prev.to_string(),
            hmac,
        }
    }

    fn append_entry(path: &Path, entry: &AuditLogEntry) {
        use std::io::Write;
        let text = serde_json::to_string(entry).expect("序列化条目");
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .expect("打开审计文件");
        writeln!(file, "{text}").expect("写入条目");
    }

    fn rewrite(path: &Path, entries: &[&AuditLogEntry]) {
        let text: String = entries
            .iter()
            .map(|entry| serde_json::to_string(entry).expect("序列化条目") + "\n")
            .collect();
        std::fs::write(path, text).expect("重写审计文件");
    }

    #[test]
    fn audit_baseline_rejects_history_and_missing_denials() {
        let key = b"e2e-audit-test-key";
        let path = temp_log_path("history");
        let history = make_entry(
            key,
            ZERO_HMAC,
            AuditEventType::GatewayCommand,
            AuditResult::Denied,
            Some("verthys_create: E_GATEWAY_GRANT"),
        );
        append_entry(&path, &history);

        let baseline = AuditBaseline::capture(path.clone()).expect("捕获基线");
        let error = baseline
            .verify_appended(key, &[("verthys_create", "E_GATEWAY_GRANT")])
            .expect_err("基线内的历史拒绝记录不得作为本次证据");
        assert!(error.contains("没有新增审计记录"), "{error}");

        let export = make_entry(
            key,
            &history.hmac,
            AuditEventType::GatewayCommand,
            AuditResult::Denied,
            Some("verthys_export: E_GATEWAY_CONFIRM"),
        );
        append_entry(&path, &export);
        let error = baseline
            .verify_appended(
                key,
                &[
                    ("verthys_export", "E_GATEWAY_CONFIRM"),
                    ("security_session_stop", "E_GATEWAY_CONFIRM"),
                ],
            )
            .expect_err("缺少 session_stop 拒绝记录必须失败");
        assert!(error.contains("security_session_stop"), "{error}");
        baseline
            .verify_appended(key, &[("verthys_export", "E_GATEWAY_CONFIRM")])
            .expect("新增段内的拒绝记录应通过");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn audit_baseline_rejects_deleted_tail() {
        let key = b"e2e-audit-test-key";
        let path = temp_log_path("deleted");
        let anchor = make_entry(
            key,
            ZERO_HMAC,
            AuditEventType::VerthysUnlock,
            AuditResult::Success,
            None,
        );
        append_entry(&path, &anchor);
        let baseline = AuditBaseline::capture(path.clone()).expect("捕获基线");

        let export = make_entry(
            key,
            &anchor.hmac,
            AuditEventType::GatewayCommand,
            AuditResult::Denied,
            Some("verthys_export: E_GATEWAY_CONFIRM"),
        );
        let stop = make_entry(
            key,
            &export.hmac,
            AuditEventType::GatewayCommand,
            AuditResult::Denied,
            Some("security_session_stop: E_GATEWAY_CONFIRM"),
        );
        append_entry(&path, &export);
        append_entry(&path, &stop);
        let expected = [
            ("verthys_export", "E_GATEWAY_CONFIRM"),
            ("security_session_stop", "E_GATEWAY_CONFIRM"),
        ];
        baseline.verify_appended(key, &expected).expect("完整尾段");

        /* 删除本轮最后一条拒绝记录：锚点到新增段的衔接仍成立，
         * 只有存在性检查能发现。 */
        rewrite(&path, &[&anchor, &export]);
        let error = baseline
            .verify_appended(key, &expected)
            .expect_err("删除本轮尾部拒绝记录必须失败");
        assert!(error.contains("security_session_stop"), "{error}");

        /* 篡改事件内容但不改 HMAC：链校验必须失败。 */
        let mut tampered = export.clone();
        tampered.event.detail = Some("verthys_export: E_GATEWAY_CONFIRM-TAMPERED".into());
        rewrite(&path, &[&anchor, &tampered]);
        let error = baseline
            .verify_appended(key, &[("verthys_export", "E_GATEWAY_CONFIRM")])
            .expect_err("篡改事件必须失败");
        assert!(error.contains("HMAC"), "{error}");
        let _ = std::fs::remove_file(&path);
    }
}

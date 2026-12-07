/*
 * e2e_support.rs — 桌面 E2E 共用的 WebView 辅助（测试专用）
 *
 * 由 e2e_gateway 与 e2e_compat 共用：脚本注入、回调轮询与命令派发。
 * 只在对应测试特性构建中编译，正式发布不包含。
 */

use std::time::Duration;

use tauri::{AppHandle, Manager};

pub(crate) const READY_TIMEOUT: Duration = Duration::from_secs(60);
pub(crate) const IPC_TIMEOUT: Duration = Duration::from_secs(120);

/// WebView 内记录的单条 IPC 结果。
#[derive(Debug, serde::Deserialize)]
pub(crate) struct StoredReply {
    pub(crate) ok: bool,
    #[serde(default)]
    pub(crate) value: Option<serde_json::Value>,
    #[serde(default)]
    pub(crate) error: Option<String>,
}

/// 执行脚本并等待回调；超时或通道关闭都返回错误。
pub(crate) async fn eval_value(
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

/// 等待 WebView2 完成初始化并能派发 Tauri IPC。
pub(crate) async fn wait_webview_ready(app: &AppHandle) -> Result<(), String> {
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

pub(crate) async fn invoke(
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

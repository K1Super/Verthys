/*
 * e2e_compat.rs — 加固兼容性桌面端到端用例（测试专用）
 *
 * 仅在启用 `e2e_compat` 特性且设置 VERTHYS_E2E_COMPAT=1 时由入口派发。
 * 覆盖真实 WebView2 页面加载与中文输入法按键输入；受限模式下页面可用、
 * 中文仍可输入、敏感命令返回 E_GATEWAY_RESTRICTED 并留审计。
 *
 * 安全边界：
 *   - 只在 debug 测试构建中编译，正式发布不包含
 *   - 输入经 SendInput 进入系统输入队列，由真实输入法组词与提交，
 *     不直接写 DOM 值
 *   - 结果文件只写步骤名、提交文本与错误码，不写口令或路径明文
 */

use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;
use serde_json::json;
use tauri::{AppHandle, Manager};

use crate::e2e_support::{eval_value, invoke, wait_webview_ready};

const EVAL_TIMEOUT: Duration = Duration::from_secs(10);
const IME_LETTERS: [char; 5] = ['n', 'i', 'h', 'a', 'o'];

/// WebView 页面状态：用于确认 WebView2 正常加载而不是错误页。
#[derive(Debug, Deserialize)]
struct PageState {
    ready: String,
    href: String,
    title: String,
    app_children: i64,
    text_len: i64,
    tauri: bool,
}

/// IME 探针输入框状态：焦点与屏幕坐标。
#[derive(Debug, Deserialize)]
struct ProbeState {
    focused: bool,
    has_focus: bool,
    active_id: String,
    dpr: f64,
    x: f64,
    y: f64,
    width: f64,
    height: f64,
}

fn decode_string(raw: &str) -> Result<String, String> {
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(serde_json::Value::String(text)) => Ok(text),
        Ok(value) => Ok(value.to_string()),
        Err(error) => Err(format!("WebView 返回值解析失败: {error}")),
    }
}

async fn eval_text(app: &AppHandle, script: &str) -> Result<String, String> {
    let window = app
        .get_webview_window("main")
        .ok_or_else(|| "主窗口不存在".to_string())?;
    let raw = eval_value(&window, script.to_string(), EVAL_TIMEOUT).await?;
    decode_string(&raw)
}

async fn page_state(app: &AppHandle) -> Result<PageState, String> {
    let text = eval_text(
        app,
        r#"JSON.stringify({
            ready: document.readyState,
            href: location.href,
            title: document.title,
            app_children: document.querySelector('#app') ? document.querySelector('#app').childElementCount : -1,
            text_len: document.body ? document.body.innerText.length : -1,
            tauri: typeof window.__TAURI_INTERNALS__ !== 'undefined' && typeof window.__TAURI_INTERNALS__.invoke === 'function'
        })"#,
    )
    .await?;
    serde_json::from_str(&text).map_err(|error| format!("页面状态解析失败: {error}（原始: {text}）"))
}

async fn wait_page_loaded(app: &AppHandle) -> Result<PageState, String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut last: String;
    loop {
        match page_state(app).await {
            Ok(state)
                if state.ready == "complete"
                    && state.href.starts_with("http://localhost:1420/")
                    && state.title.contains("Verthys")
                    && state.app_children > 0
                    && state.text_len > 0
                    && state.tauri =>
            {
                return Ok(state);
            }
            Ok(state) => {
                last = format!(
                    "ready={} href={} title={} app_children={} text_len={} tauri={}",
                    state.ready,
                    state.href,
                    state.title,
                    state.app_children,
                    state.text_len,
                    state.tauri
                );
            }
            Err(error) => last = error,
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("WebView 页面未在限定时间内完成渲染（{last}）"));
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

const PROBE_FOCUS_SCRIPT: &str = r#"(() => {
  const id = '__verthys_ime_probe__';
  let el = document.getElementById(id);
  if (!el) {
    el = document.createElement('input');
    el.id = id;
    el.type = 'text';
    el.autocomplete = 'off';
    el.style.cssText = 'position:fixed;left:16px;top:16px;width:360px;height:44px;z-index:2147483647;background:#ffffff;color:#000000;font-size:20px;border:2px solid #cc0000';
    document.body.appendChild(el);
  }
  el.focus();
  return 'ok';
})()"#;

const PROBE_CLEAR_SCRIPT: &str = r#"(() => {
  const el = document.getElementById('__verthys_ime_probe__');
  if (!el) return 'missing';
  el.value = '';
  el.focus();
  return 'ok';
})()"#;

async fn probe_state(app: &AppHandle) -> Result<ProbeState, String> {
    let text = eval_text(
        app,
        r#"(() => {
            const el = document.getElementById('__verthys_ime_probe__');
            if (!el) return JSON.stringify({ focused: false, has_focus: false, active_id: '', dpr: 0, x: 0, y: 0, width: 0, height: 0 });
            const rect = el.getBoundingClientRect();
            return JSON.stringify({
                focused: document.activeElement === el,
                has_focus: document.hasFocus(),
                active_id: (document.activeElement && document.activeElement.id) || '',
                dpr: window.devicePixelRatio,
                x: rect.left,
                y: rect.top,
                width: rect.width,
                height: rect.height
            });
        })()"#,
    )
    .await?;
    serde_json::from_str(&text).map_err(|error| format!("探针状态解析失败: {error}（原始: {text}）"))
}

async fn read_probe_value(app: &AppHandle) -> Result<String, String> {
    eval_text(
        app,
        "String((document.getElementById('__verthys_ime_probe__') || {}).value || '')",
    )
    .await
}

/// 聚焦探针输入框；12 次调度后仍无原生焦点则用真实鼠标点击兜底。
async fn ensure_probe_focus(app: &AppHandle) -> Result<ProbeState, String> {
    let window = app
        .get_webview_window("main")
        .ok_or_else(|| "主窗口不存在".to_string())?;
    let _ = window.set_focus();
    for attempt in 0..12 {
        let _ = eval_text(app, PROBE_FOCUS_SCRIPT).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let state = probe_state(app).await?;
        if state.focused && state.has_focus {
            return Ok(state);
        }
        if attempt == 5 {
            click_probe(app).await?;
        }
        let _ = window.set_focus();
    }
    let state = probe_state(app).await?;
    Err(format!(
        "IME 探针未获得焦点（focused={} has_focus={} active_id={}）",
        state.focused, state.has_focus, state.active_id
    ))
}

#[cfg(windows)]
async fn click_probe(app: &AppHandle) -> Result<(), String> {
    use windows::Win32::Foundation::POINT;
    use windows::Win32::Graphics::Gdi::ClientToScreen;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_MOUSE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN,
        MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_VIRTUALDESK, MOUSEINPUT,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
        SM_YVIRTUALSCREEN,
    };

    let state = probe_state(app).await?;
    let window = app
        .get_webview_window("main")
        .ok_or_else(|| "主窗口不存在".to_string())?;
    let raw_hwnd = window
        .hwnd()
        .map_err(|error| format!("获取窗口句柄失败: {error}"))?;
    /* Tauri 的 HWND 来自其 windows 依赖版本，本 crate 的 Win32 绑定另一版本；
     * 句柄本身只是指针值，跨版本按原始指针重建。 */
    let hwnd = windows::Win32::Foundation::HWND(raw_hwnd.0);

    let mut origin = POINT { x: 0, y: 0 };
    if !unsafe { ClientToScreen(hwnd, &mut origin) }.as_bool() {
        return Err(format!(
            "ClientToScreen 失败: {}",
            std::io::Error::last_os_error()
        ));
    }
    let screen_x = origin.x as f64 + (state.x + state.width / 2.0) * state.dpr;
    let screen_y = origin.y as f64 + (state.y + state.height / 2.0) * state.dpr;

    let (vx, vy, vw, vh) = unsafe {
        (
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CXVIRTUALSCREEN),
            GetSystemMetrics(SM_CYVIRTUALSCREEN),
        )
    };
    if vw <= 1 || vh <= 1 {
        return Err("虚拟屏幕尺寸不可用".into());
    }
    let dx = (((screen_x - vx as f64) * 65535.0) / (vw - 1) as f64).round() as i32;
    let dy = (((screen_y - vy as f64) * 65535.0) / (vh - 1) as f64).round() as i32;

    let mut inputs: [INPUT; 3] = unsafe { std::mem::zeroed() };
    let move_flags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
    inputs[0].r#type = INPUT_MOUSE;
    inputs[0].Anonymous.mi = MOUSEINPUT {
        dx,
        dy,
        mouseData: 0,
        dwFlags: move_flags,
        time: 0,
        dwExtraInfo: 0,
    };
    inputs[1].r#type = INPUT_MOUSE;
    inputs[1].Anonymous.mi = MOUSEINPUT {
        dx,
        dy,
        mouseData: 0,
        dwFlags: move_flags | MOUSEEVENTF_LEFTDOWN,
        time: 0,
        dwExtraInfo: 0,
    };
    inputs[2].r#type = INPUT_MOUSE;
    inputs[2].Anonymous.mi = MOUSEINPUT {
        dx,
        dy,
        mouseData: 0,
        dwFlags: move_flags | MOUSEEVENTF_LEFTUP,
        time: 0,
        dwExtraInfo: 0,
    };
    let sent = unsafe { SendInput(&inputs, std::mem::size_of::<INPUT>() as i32) };
    if sent != inputs.len() as u32 {
        return Err(format!(
            "鼠标点击注入失败: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
async fn click_probe(_app: &AppHandle) -> Result<(), String> {
    Err("非 Windows 平台不支持输入注入".into())
}

#[cfg(windows)]
fn send_key(vk: u16, key_up: bool) -> Result<(), String> {
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        MapVirtualKeyW, SendInput, INPUT, INPUT_KEYBOARD, KEYBDINPUT, KEYBD_EVENT_FLAGS,
        KEYEVENTF_KEYUP, MAP_VIRTUAL_KEY_TYPE, VIRTUAL_KEY,
    };

    let scan = unsafe { MapVirtualKeyW(vk as u32, MAP_VIRTUAL_KEY_TYPE(0)) } as u16;
    let mut input: INPUT = unsafe { std::mem::zeroed() };
    input.r#type = INPUT_KEYBOARD;
    input.Anonymous.ki = KEYBDINPUT {
        wVk: VIRTUAL_KEY(vk),
        wScan: scan,
        dwFlags: if key_up {
            KEYEVENTF_KEYUP
        } else {
            KEYBD_EVENT_FLAGS(0)
        },
        time: 0,
        dwExtraInfo: 0,
    };
    let sent = unsafe { SendInput(&[input], std::mem::size_of::<INPUT>() as i32) };
    if sent != 1 {
        return Err(format!(
            "键盘输入注入失败: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn send_key(_vk: u16, _key_up: bool) -> Result<(), String> {
    Err("非 Windows 平台不支持输入注入".into())
}

/// 在主线程切换到中文键盘布局；输入路由使用主线程布局，不能在其他线程激活。
#[cfg(windows)]
fn activate_chinese_layout(app: &AppHandle) -> Result<(), String> {
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        ActivateKeyboardLayout, LoadKeyboardLayoutW, KLF_ACTIVATE,
    };

    let (sender, receiver) = std::sync::mpsc::channel();
    app.run_on_main_thread(move || {
        let result = unsafe {
            LoadKeyboardLayoutW(windows::core::w!("00000804"), KLF_ACTIVATE)
                .and_then(|hkl| ActivateKeyboardLayout(hkl, KLF_ACTIVATE))
                .map(|_| ())
                .map_err(|error| format!("切换中文键盘布局失败: {error}"))
        };
        let _ = sender.send(result);
    })
    .map_err(|error| format!("调度主线程失败: {error}"))?;
    receiver
        .recv_timeout(Duration::from_secs(5))
        .map_err(|_| "等待键盘布局切换超时".to_string())?
}

#[cfg(not(windows))]
fn activate_chinese_layout(_app: &AppHandle) -> Result<(), String> {
    Err("非 Windows 平台不支持输入法验证".into())
}

fn contains_cjk(text: &str) -> bool {
    text.chars()
        .any(|character| ('\u{4e00}'..='\u{9fff}').contains(&character))
}

fn key_press(vk: u16) -> Result<(), String> {
    send_key(vk, false)?;
    send_key(vk, true)?;
    Ok(())
}

/// 真实输入法提交：切换布局后按拼音按键并提交候选；失败时尝试
/// Shift 与 Ctrl+Space 两种中英切换，最多四轮。
async fn ime_probe(app: &AppHandle) -> Result<String, String> {
    activate_chinese_layout(app)?;
    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut last_value = String::new();
    for attempt in 0..4 {
        match attempt {
            1 | 3 => {
                key_press(0x10)?;
                tokio::time::sleep(Duration::from_millis(600)).await;
            }
            2 => {
                send_key(0x11, false)?;
                key_press(0x20)?;
                send_key(0x11, true)?;
                tokio::time::sleep(Duration::from_millis(600)).await;
            }
            _ => {}
        }

        ensure_probe_focus(app).await?;
        let _ = eval_text(app, PROBE_CLEAR_SCRIPT).await;
        for letter in IME_LETTERS {
            let vk = letter.to_ascii_uppercase() as u16;
            send_key(vk, false)?;
            send_key(vk, true)?;
            tokio::time::sleep(Duration::from_millis(70)).await;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
        key_press(0x20)?;
        tokio::time::sleep(Duration::from_millis(900)).await;

        let value = read_probe_value(app).await?;
        if contains_cjk(&value) {
            return Ok(value);
        }
        last_value = value;
    }
    Err(format!("输入法未提交中文字符（最后一次输入值: {last_value}）"))
}

/// 审计基线：只校验本进程在受限拒绝之后追加的记录。
struct AuditTail {
    path: PathBuf,
    offset: u64,
}

impl AuditTail {
    fn capture(app: &AppHandle) -> Result<Self, String> {
        let path = app
            .path()
            .app_config_dir()
            .map_err(|error| format!("获取审计目录失败: {error}"))?
            .join("audit.log");
        let offset = std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
        Ok(Self { path, offset })
    }

    /// 受限进入发生在用例驱动启动前，HardeningDegraded 记录早于审计基线，
    /// 因此按整份日志校验本进程会话与失败策略名。
    fn verify_hardening_degraded(&self) -> Result<(), String> {
        let text = std::fs::read_to_string(&self.path)
            .map_err(|error| format!("读取审计日志失败: {error}"))?;
        let session = format!("pid-{}", std::process::id());
        /* 审计条目由 serde 序列化枚举变体名（HardeningDegraded），
         * 不是 AuditEventType::as_str() 的大写下划线形式。 */
        let found = text.lines().any(|line| {
            line.contains(&session)
                && line.contains("HardeningDegraded")
                && line.contains("strict_handle")
        });
        if !found {
            return Err("审计缺少本进程 HARDENING_DEGRADED(strict_handle) 记录".into());
        }
        Ok(())
    }

    fn verify(&self, commands: &[&str]) -> Result<(), String> {
        let bytes = std::fs::read(&self.path).map_err(|error| format!("读取审计日志失败: {error}"))?;
        if (bytes.len() as u64) < self.offset {
            return Err("用例期间审计日志被截断".into());
        }
        let text = std::str::from_utf8(&bytes[self.offset as usize..])
            .map_err(|error| format!("审计新增段不是合法 UTF-8: {error}"))?;
        let session = format!("pid-{}", std::process::id());
        for command in commands {
            let needle = format!("{command}: E_GATEWAY_RESTRICTED");
            let found = text
                .lines()
                .filter(|line| !line.trim().is_empty())
                .any(|line| line.contains(&session) && line.contains(&needle));
            if !found {
                return Err(format!("审计新增段缺少 {needle} 拒绝记录"));
            }
        }
        Ok(())
    }
}

fn expect_restricted(label: &str, result: Result<serde_json::Value, String>) -> Result<(), String> {
    match result {
        Err(message) if message.contains("E_GATEWAY_RESTRICTED") => Ok(()),
        Err(message) => Err(format!("{label}: 期望 E_GATEWAY_RESTRICTED，实际 {message}")),
        Ok(value) => Err(format!("{label}: 受限模式仍放行了命令: {value}")),
    }
}

async fn restricted_commands(app: &AppHandle, audit: &AuditTail) -> Result<Vec<String>, String> {
    let gateway = app.state::<crate::security::gateway::GatewayState>();
    if !gateway.is_restricted() {
        return Err("受限模式未置位：GatewayState 为 Full".into());
    }
    let code = gateway.restricted_code();

    let unlock = invoke(
        app,
        9001,
        "verthys_unlock",
        json!({
            "verthysPath": "C:\\__verthys_compat_missing__.verthys",
            "usbRebindConfirmed": null,
            "recoveryCode": null,
            "keyfilePath": null,
            "dialogGrant": null
        }),
    )
    .await;
    expect_restricted("verthys_unlock", unlock)?;

    let export = invoke(
        app,
        9002,
        "verthys_export",
        json!({
            "exportPath": "C:\\__verthys_compat_missing__.bin",
            "password": "E2e-Restricted-Password-1"
        }),
    )
    .await;
    expect_restricted("verthys_export", export)?;

    audit.verify(&["verthys_unlock", "verthys_export"])?;
    audit.verify_hardening_degraded()?;
    Ok(vec![
        format!("RESTRICTED_STATE code={code}"),
        String::from("RESTRICTED_GATEWAY unlock/export=E_GATEWAY_RESTRICTED"),
        String::from("RESTRICTED_AUDIT unlock/export denied"),
        String::from("RESTRICTED_HARDENING_AUDIT HardeningDegraded=strict_handle"),
    ])
}

async fn run_e2e(app: &AppHandle) -> Result<Vec<String>, String> {
    let mode = std::env::var("VERTHYS_E2E_COMPAT_MODE").unwrap_or_else(|_| "full".into());
    let restricted_mode = match mode.as_str() {
        "full" => false,
        "restricted" => true,
        other => return Err(format!("未知兼容性用例模式: {other}")),
    };

    /* 受限拒绝审计只应出现在本次命令之后，基线在任何用例动作前采集。 */
    let audit_tail = AuditTail::capture(app)?;
    wait_webview_ready(app).await?;
    let page = wait_page_loaded(app).await?;

    let gateway = app.state::<crate::security::gateway::GatewayState>();
    let restricted = gateway.is_restricted();
    if restricted != restricted_mode {
        return Err(format!(
            "网关状态与用例模式不一致：mode={mode} restricted={restricted}"
        ));
    }

    let prefix = if restricted_mode { "RESTRICTED" } else { "FULL" };
    let mut passed = Vec::new();
    passed.push(format!(
        "{prefix}_WEBVIEW ready={} href={} title={} app_children={} text_len={}",
        page.ready, page.href, page.title, page.app_children, page.text_len
    ));

    let ime_value = ime_probe(app).await?;
    passed.push(format!("{prefix}_IME value={ime_value}"));

    if restricted_mode {
        passed.extend(restricted_commands(app, &audit_tail).await?);
    } else {
        passed.push(String::from("FULL_STATE gateway=full"));
    }

    Ok(passed)
}

/// 入口：执行用例、写结果文件并退出应用。
pub(crate) async fn run_and_report(app: AppHandle) {
    let result_path = std::env::var("VERTHYS_E2E_COMPAT_RESULT").unwrap_or_default();
    let outcome = run_e2e(&app).await;
    let text = match outcome {
        Ok(steps) => format!("PASS\n{}", steps.join("\n")),
        Err(error) => format!("FAIL\n{error}"),
    };
    if !result_path.is_empty() {
        if let Err(error) = std::fs::write(&result_path, &text) {
            log::error!("[e2e_compat] 写结果文件失败: {error}");
        }
    }
    log::info!("[e2e_compat] {}", text.replace('\n', " | "));
    app.exit(if text.starts_with("PASS") { 0 } else { 1 });
}

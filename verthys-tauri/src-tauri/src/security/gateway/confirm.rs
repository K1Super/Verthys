/*
 * gateway/confirm.rs — 宿主原生确认对话框
 *
 * 只由 host 在命令执行线程同步调用，不使用 WebView DOM 或 plugin-dialog
 * 的 message/ask（JS 可伪造按钮文本）。文案来自策略表，不包含用户可控内容。
 * 主提示承载动作，正文承载后果与可逆性；首选 TaskDialogIndirect，
 * 调用失败时回退 MessageBoxW，仍为原生模态框。
 */
#[cfg(windows)]
pub fn native_confirm(action: &str, detail: &str) -> bool {
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::Controls::{
        TaskDialogIndirect, TASKDIALOGCONFIG, TASKDIALOG_BUTTON, TDF_ALLOW_DIALOG_CANCELLATION,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, IDNO, IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_YESNO, MessageBoxW,
    };

    let title = HSTRING::from("Verthys 安全确认");
    let instruction = HSTRING::from(action);
    let content = HSTRING::from(detail);
    let yes_text = HSTRING::from("继续");
    let no_text = HSTRING::from("取消");

    let buttons = [
        TASKDIALOG_BUTTON {
            nButtonID: IDYES.0,
            pszButtonText: PCWSTR(yes_text.as_ptr()),
        },
        TASKDIALOG_BUTTON {
            nButtonID: IDNO.0,
            pszButtonText: PCWSTR(no_text.as_ptr()),
        },
    ];

    let parent = unsafe { GetForegroundWindow() };
    let config = TASKDIALOGCONFIG {
        cbSize: std::mem::size_of::<TASKDIALOGCONFIG>() as u32,
        hwndParent: parent,
        dwFlags: TDF_ALLOW_DIALOG_CANCELLATION,
        pszWindowTitle: PCWSTR(title.as_ptr()),
        pszMainInstruction: PCWSTR(instruction.as_ptr()),
        pszContent: PCWSTR(content.as_ptr()),
        cButtons: buttons.len() as u32,
        pButtons: buttons.as_ptr(),
        nDefaultButton: IDNO.0,
        ..Default::default()
    };

    let mut clicked = IDNO.0;
    let result = unsafe { TaskDialogIndirect(&config, Some(&mut clicked), None, None) };
    if result.is_ok() {
        return clicked == IDYES.0;
    }

    let style = MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2;
    let text = HSTRING::from(format!("{action}\r\n\r\n{detail}"));
    let fallback = unsafe {
        MessageBoxW(
            HWND(std::ptr::null_mut()),
            &text,
            &title,
            style,
        )
    };
    fallback == IDYES
}

#[cfg(not(windows))]
pub fn native_confirm(_action: &str, _detail: &str) -> bool {
    // 非 Windows 目标没有可用的宿主原生确认；fail-closed。
    false
}

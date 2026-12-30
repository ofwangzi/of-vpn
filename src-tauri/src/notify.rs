//! OS-level system notifications for critical AI Guard events (line drop / conflict).
//!
//! On Windows, uses Win32 `Shell_NotifyIconW` (`NIF_INFO` + `NIIF_WARNING`) on a dedicated
//! hidden message-only window so alerts are delivered natively to the Windows notification
//! center even when the main window is closed to tray, with no MSIX/AUMID requirement and no
//! external crate dependencies.

use std::sync::OnceLock;
use tauri::AppHandle;

/// Maximum UTF-16 code units in `NOTIFYICONDATAW::szInfoTitle` (including trailing NUL).
pub const MAX_TITLE_UTF16: usize = 64;
/// Maximum UTF-16 code units in `NOTIFYICONDATAW::szInfo` (including trailing NUL).
pub const MAX_BODY_UTF16: usize = 256;

/// Normalize control characters and encode `text` into a fixed-size NUL-terminated UTF-16 buffer
/// without splitting surrogate pairs.
pub fn encode_utf16_fixed<const N: usize>(text: &str) -> [u16; N] {
    let mut buf = [0u16; N];
    if N <= 1 {
        return buf;
    }
    let max_units = N - 1;
    let mut pos = 0usize;
    let mut prev_space = false;

    for ch in text.trim().chars() {
        let ch = if ch == '\r' || ch == '\n' || ch == '\t' {
            ' '
        } else if ch.is_control() {
            continue;
        } else {
            ch
        };
        if ch == ' ' {
            if prev_space {
                continue;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }

        let mut tmp = [0u16; 2];
        let units = ch.encode_utf16(&mut tmp);
        if pos + units.len() > max_units {
            break;
        }
        buf[pos..pos + units.len()].copy_from_slice(units);
        pos += units.len();
    }
    buf[pos] = 0;
    buf
}

/// Localize known backend Chinese AI Guard alert strings when the UI language is English.
pub fn localize_alert(title: &str, body: &str, english: bool) -> (String, String) {
    if !english {
        return (title.to_string(), body.to_string());
    }
    let t = if title.trim() == "AI 已断开" {
        "AI Disconnected".to_string()
    } else {
        title.to_string()
    };
    let b = localize_alert_body(body);
    (t, b)
}

fn localize_alert_body(body: &str) -> String {
    let s = body.trim();
    if s == "未选择 AI 固定线路。线路恢复前，AI 服务不会切换线路，也不会直连。" {
        return "No AI fixed line selected. AI services will not switch lines or connect directly.".into();
    }
    if let Some(line) = s.strip_suffix("线路掉线。线路恢复前，AI 服务不会切换线路，也不会直连。") {
        let line = if line == "固定 ISP 出口" { "Fixed ISP Exit" } else { line };
        return format!(
            "{line} is down. AI services will not switch lines or connect directly until it recovers."
        );
    }
    if let Some(rest) = s.strip_prefix("固定线路出口 IP ") {
        if let Some((ip, tail)) = rest.split_once(" 落入公司 VPN 排除网段 ") {
            if let Some(cidr) = tail.strip_suffix("，AI 流量可能绕过固定线路") {
                return format!(
                    "Fixed line exit IP {ip} falls inside corporate VPN excluded range {cidr}; AI traffic could bypass the fixed line."
                );
            }
        }
    }
    if let Some(rest) = s.strip_prefix("AI 服务地址 ") {
        if let Some((ip, tail)) = rest.split_once(" 落入公司 VPN 排除网段 ") {
            if let Some(cidr) = tail.strip_suffix("，可能导致 AI 流量经公司网络或直连发出") {
                return format!(
                    "AI service address {ip} falls inside corporate VPN excluded range {cidr}; AI traffic could leak via corporate VPN or direct."
                );
            }
        }
    }
    s.to_string()
}

#[cfg(windows)]
mod platform {
    use super::{encode_utf16_fixed, MAX_BODY_UTF16, MAX_TITLE_UTF16};
    use std::sync::mpsc::{self, Sender};
    use std::sync::{Mutex, OnceLock};
    use tauri::AppHandle;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_RESPECT_QUIET_TIME,
        NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIN_BALLOONHIDE, NIN_BALLOONTIMEOUT,
        NIN_BALLOONUSERCLICK, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW, LoadIconW,
        PostMessageW, PostQuitMessage, RegisterClassW, TranslateMessage, HWND_MESSAGE, IDI_WARNING,
        MSG, WM_APP, WM_DESTROY, WNDCLASSW,
    };

    const NOTIFY_ICON_ID: u32 = 0x4F46_4149;
    const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
    const WM_APP_SHOW: u32 = WM_APP + 2;
    const WM_APP_QUIT: u32 = WM_APP + 3;

    enum Cmd {
        Show { title: String, body: String },
        Quit,
    }

    struct Worker {
        tx: Sender<Cmd>,
        hwnd: isize,
    }

    static WORKER: OnceLock<Mutex<Option<Worker>>> = OnceLock::new();
    static APP: OnceLock<AppHandle> = OnceLock::new();

    struct WindowState {
        icon_added: bool,
    }

    thread_local! {
        static STATE: std::cell::RefCell<WindowState> = const { std::cell::RefCell::new(WindowState { icon_added: false }) };
    }

    pub fn init(app: AppHandle) {
        let _ = APP.set(app);
        let _ = WORKER.get_or_init(|| Mutex::new(spawn_worker()));
    }

    pub fn show_warning(title: String, body: String) {
        let cell = WORKER.get_or_init(|| Mutex::new(spawn_worker()));
        if let Ok(guard) = cell.lock() {
            if let Some(w) = guard.as_ref() {
                if w.tx.send(Cmd::Show { title, body }).is_ok() {
                    unsafe {
                        let _ = PostMessageW(w.hwnd as HWND, WM_APP_SHOW, 0, 0);
                    }
                }
            }
        }
    }

    pub fn shutdown() {
        let Some(cell) = WORKER.get() else { return };
        if let Ok(mut guard) = cell.lock() {
            if let Some(w) = guard.take() {
                let _ = w.tx.send(Cmd::Quit);
                unsafe {
                    let _ = PostMessageW(w.hwnd as HWND, WM_APP_QUIT, 0, 0);
                }
            }
        }
    }

    fn spawn_worker() -> Option<Worker> {
        let (tx, rx) = mpsc::channel::<Cmd>();
        let (ready_tx, ready_rx) = mpsc::channel::<Option<isize>>();

        let spawn_res = std::thread::Builder::new().name("ai-guard-notify".into()).spawn(move || {
            let hwnd = unsafe { create_message_window() };
            if hwnd.is_null() {
                let _ = ready_tx.send(None);
                return;
            }
            let _ = ready_tx.send(Some(hwnd as isize));

            let mut msg: MSG = unsafe { std::mem::zeroed() };
            loop {
                let rc = unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) };
                if rc <= 0 {
                    break;
                }
                if msg.message == WM_APP_SHOW || msg.message == WM_APP_QUIT {
                    while let Ok(cmd) = rx.try_recv() {
                        match cmd {
                            Cmd::Show { title, body } => unsafe { present_balloon(hwnd, &title, &body) },
                            Cmd::Quit => unsafe {
                                remove_icon(hwnd);
                                let _ = DestroyWindow(hwnd);
                                PostQuitMessage(0);
                            },
                        }
                    }
                } else {
                    unsafe {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                }
            }
            unsafe { remove_icon(hwnd) };
        });

        if let Err(e) = spawn_res {
            log::warn!("ai_guard notify thread failed to start: {e}");
            return None;
        }
        let hwnd = ready_rx.recv().ok().flatten()?;
        Some(Worker { tx, hwnd })
    }

    unsafe fn create_message_window() -> HWND {
        let class_name: Vec<u16> = "ofvpn_aiguard_notify_wnd\0".encode_utf16().collect();
        let hinstance = GetModuleHandleW(std::ptr::null());
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        RegisterClassW(&wc);
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            class_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            std::ptr::null_mut(),
            hinstance,
            std::ptr::null(),
        )
    }

    unsafe fn present_balloon(hwnd: HWND, title: &str, body: &str) {
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = NOTIFY_ICON_ID;
        nid.uFlags = NIF_ICON | NIF_TIP | NIF_INFO | NIF_MESSAGE;
        nid.uCallbackMessage = WM_TRAY_CALLBACK;
        nid.hIcon = LoadIconW(std::ptr::null_mut(), IDI_WARNING);
        nid.szTip = encode_utf16_fixed::<128>("ofVPN");
        nid.szInfoTitle = encode_utf16_fixed::<MAX_TITLE_UTF16>(title);
        nid.szInfo = encode_utf16_fixed::<MAX_BODY_UTF16>(body);
        nid.dwInfoFlags = NIIF_WARNING | NIIF_RESPECT_QUIET_TIME;

        let already_added = STATE.with(|s| s.borrow().icon_added);
        let msg = if already_added { NIM_MODIFY } else { NIM_ADD };
        if Shell_NotifyIconW(msg, &nid) != 0 {
            STATE.with(|s| s.borrow_mut().icon_added = true);
        } else if already_added && Shell_NotifyIconW(NIM_ADD, &nid) != 0 {
            STATE.with(|s| s.borrow_mut().icon_added = true);
        } else {
            log::warn!("ai_guard: Shell_NotifyIconW failed to present system notification");
        }
    }

    unsafe fn remove_icon(hwnd: HWND) {
        let should_delete = STATE.with(|s| {
            let mut st = s.borrow_mut();
            let was = st.icon_added;
            st.icon_added = false;
            was
        });
        if !should_delete {
            return;
        }
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = NOTIFY_ICON_ID;
        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
    }

    unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        if msg == WM_TRAY_CALLBACK {
            let event = (lparam as u32) & 0xFFFF;
            if event == NIN_BALLOONUSERCLICK {
                remove_icon(hwnd);
                if let Some(app) = APP.get() {
                    let handle = app.clone();
                    let _ = app.run_on_main_thread(move || {
                        let _ = crate::show_main(&handle);
                    });
                }
                return 0;
            }
            if event == NIN_BALLOONTIMEOUT || event == NIN_BALLOONHIDE {
                remove_icon(hwnd);
                return 0;
            }
        }
        if msg == WM_DESTROY {
            remove_icon(hwnd);
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }
}

#[cfg(not(windows))]
mod platform {
    use tauri::AppHandle;

    pub fn init(_app: AppHandle) {}

    pub fn show_warning(title: String, body: String) {
        log::info!("ai_guard system notification: {title} — {body}");
    }

    pub fn shutdown() {}
}

static INITIALIZED: OnceLock<()> = OnceLock::new();

pub fn init(app: AppHandle) {
    let _ = INITIALIZED.get_or_init(|| platform::init(app));
}

pub fn show_warning(title: &str, body: &str, english: bool) {
    let (title, body) = localize_alert(title, body, english);
    platform::show_warning(title, body);
}

pub fn shutdown() {
    platform::shutdown();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_z(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16(&buf[..end]).expect("must always produce valid UTF-16 without split surrogates")
    }

    #[test]
    fn encodes_utf16_fixed_without_splitting_surrogates_and_normalizes_controls() {
        let title = encode_utf16_fixed::<MAX_TITLE_UTF16>("AI 已断开\n\t");
        assert_eq!(decode_z(&title), "AI 已断开");

        let body = encode_utf16_fixed::<MAX_BODY_UTF16>(
            "美国·洛杉矶线路掉线。\r\n线路恢复前，AI 服务不会切换线路，也不会直连。",
        );
        assert_eq!(decode_z(&body), "美国·洛杉矶线路掉线。 线路恢复前，AI 服务不会切换线路，也不会直连。");

        // Surrogate pair (2 UTF-16 code units) at exact boundary must not be split.
        let tiny = encode_utf16_fixed::<4>("ab😀cd");
        assert_eq!(decode_z(&tiny), "ab");
        assert_eq!(tiny[2], 0);
    }

    #[test]
    fn localizes_ai_guard_system_notifications_in_english_and_preserves_chinese() {
        let (zh_t, zh_b) = localize_alert(
            "AI 已断开",
            "美国·洛杉矶线路掉线。线路恢复前，AI 服务不会切换线路，也不会直连。",
            false,
        );
        assert_eq!(zh_t, "AI 已断开");
        assert_eq!(zh_b, "美国·洛杉矶线路掉线。线路恢复前，AI 服务不会切换线路，也不会直连。");

        let (en_t, en_b) = localize_alert(
            "AI 已断开",
            "美国·洛杉矶线路掉线。线路恢复前，AI 服务不会切换线路，也不会直连。",
            true,
        );
        assert_eq!(en_t, "AI Disconnected");
        assert!(en_b.contains("美国·洛杉矶"));
        assert!(en_b.contains("will not switch lines or connect directly"));
    }
}

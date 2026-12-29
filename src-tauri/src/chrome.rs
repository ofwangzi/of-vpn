//! Windows 11 chrome: Mica backdrop, system accent, rounded corners, Snap Layouts overlay.
//!
//! Snap Layouts: a frameless WebView2 window never receives `WM_NCHITTEST` for HTML caption
//! buttons (the child Chromium HWND eats the hit-test). The supported workaround is a
//! transparent native child HWND sitting on the maximize button that always returns
//! `HTMAXBUTTON`. Hover/click are forwarded to the UI as `snap-hover` / `toggle_maximize`.
//! This path is compiled only for Windows and must be verified on a real Windows 11 machine
//! (DPI, multi-monitor, flyout vs. click-to-maximize). If the flyout does not appear, this
//! overlay is the first thing to re-check.
//!
//! Mica is applied through Tauri's window effects (`Effect::Mica` / `MicaDark` / `MicaLight`,
//! which call `window_vibrancy::apply_mica`). On Windows 10 (build < 22000) we leave a solid
//! background and report `backdrop: "solid"` so the UI does not go translucent over the desktop.

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, Theme, WebviewWindow};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Chrome {
    pub backdrop: &'static str,
    pub accent_light: String,
    pub accent_dark: String,
}

pub const DEFAULT_ACCENT_LIGHT: &str = "#0067C0";
pub const DEFAULT_ACCENT_DARK: &str = "#4CC2FF";

pub fn chrome_info() -> Chrome {
    let classic = current_style() == "classic";
    let (light, dark, mica) = {
        #[cfg(windows)]
        {
            let (l, d) = windows_impl::accent_colors();
            (l, d, !classic && windows_impl::is_windows_11())
        }
        #[cfg(not(windows))]
        {
            let _ = classic;
            (DEFAULT_ACCENT_LIGHT.to_string(), DEFAULT_ACCENT_DARK.to_string(), false)
        }
    };
    Chrome { backdrop: if mica { "mica" } else { "solid" }, accent_light: light, accent_dark: dark }
}

/// Apply Mica (Win11 style) or a solid backdrop (classic / Win10), plus rounded corners and the window theme.
/// Clearing or applying Mica is done live via `set_effects`; if a particular WebView2 build does not
/// update the backdrop until the window is reopened, the UI shows a short hint.
pub fn apply_backdrop(win: &WebviewWindow, theme: &str, style: &str) {
    let dark = match theme {
        "light" => false,
        "dark" => true,
        _ => system_prefers_dark(),
    };
    let _ = win.set_theme(match theme {
        "light" => Some(Theme::Light),
        "dark" => Some(Theme::Dark),
        _ => None,
    });
    let classic = style == "classic";
    if classic {
        let c = if dark {
            tauri::window::Color(0x14, 0x15, 0x18, 255)
        } else {
            tauri::window::Color(0xF3, 0xF2, 0xEC, 255)
        };
        let _ = win.set_background_color(Some(c));
    } else {
        let _ = win.set_background_color(Some(tauri::window::Color(0, 0, 0, 0)));
    }
    #[cfg(windows)]
    windows_impl::apply_backdrop(win, theme, classic);
}

pub fn emit_chrome(app: &AppHandle) {
    let info = chrome_info();
    let _ = app.emit("chrome", &info);
}

pub fn apply_for_theme(app: &AppHandle, theme: &str, style: &str) {
    remember_style(style);
    if let Some(w) = app.get_webview_window("main") {
        apply_backdrop(&w, theme, style);
        #[cfg(windows)]
        {
            windows_impl::set_snap_visible(style != "classic");
            windows_impl::position_snap_overlay(&w);
        }
    }
    emit_chrome(app);
}

pub fn on_main_resized(win: &tauri::Window) {
    if win.label() != "main" {
        return;
    }
    if let Some(w) = win.app_handle().get_webview_window("main") {
        #[cfg(windows)]
        windows_impl::position_snap_overlay(&w);
        let maxed = w.is_maximized().unwrap_or(false);
        let _ = w.emit("maximized", maxed);
    }
}

pub fn theme_of(settings: &serde_json::Value) -> String {
    let raw = settings.get("theme").and_then(|v| v.as_str()).unwrap_or("system");
    if raw == "auto" {
        return crate::schedule::resolve(settings.get("themeSchedule")).to_string();
    }
    raw.to_string()
}

pub fn style_of(settings: &serde_json::Value) -> String {
    match settings.get("uiStyle").and_then(|v| v.as_str()) {
        Some("win11") => "win11".into(),
        _ => "classic".into(),
    }
}

fn remember_style(style: &str) {
    if let Ok(mut g) = CURRENT_STYLE.lock() {
        *g = style.to_string();
    }
}

fn current_style() -> String {
    match CURRENT_STYLE.lock() {
        Ok(g) if g.as_str() == "win11" => "win11".into(),
        _ => "classic".into(),
    }
}

static CURRENT_STYLE: std::sync::Mutex<String> = std::sync::Mutex::new(String::new()); // 由 install / apply_for_theme 写入；空值默认按 classic (Apple 风格) 处理

pub fn install(app: &AppHandle, theme: &str, style: &str) {
    remember_style(style);
    if let Some(w) = app.get_webview_window("main") {
        apply_backdrop(&w, theme, style);
        #[cfg(windows)]
        {
            windows_impl::install_snap_overlay(app, &w);
            windows_impl::set_snap_visible(style != "classic");
        }
        let _ = w.emit("maximized", w.is_maximized().unwrap_or(false));
    }
    emit_chrome(app);
}

fn system_prefers_dark() -> bool {
    #[cfg(windows)]
    {
        windows_impl::apps_use_dark()
    }
    #[cfg(not(windows))]
    false
}

/// ABGR DWORD (DWM `AccentColor`) → `#RRGGBB`.
#[cfg_attr(not(windows), allow(dead_code))] // used by the Windows accent reader + tests
pub fn abgr_to_hex(abgr: u32) -> String {
    let r = abgr & 0xff;
    let g = (abgr >> 8) & 0xff;
    let b = (abgr >> 16) & 0xff;
    format!("#{r:02X}{g:02X}{b:02X}")
}

/// BGR0 palette entry → `#RRGGBB`.
#[cfg_attr(not(windows), allow(dead_code))] // used by the Windows accent reader + tests
pub fn bgr0_to_hex(bytes: &[u8], index: usize) -> Option<String> {
    let o = index.checked_mul(4)?;
    if bytes.len() < o + 3 {
        return None;
    }
    Some(format!("#{:02X}{:02X}{:02X}", bytes[o + 2], bytes[o + 1], bytes[o]))
}

/// Lighten a `#RRGGBB` color towards white (dark-theme accent fallback).
#[cfg_attr(not(windows), allow(dead_code))] // used by the Windows accent reader + tests
pub fn lighten_hex(hex: &str, t: f32) -> String {
    let hex = hex.trim().trim_start_matches('#');
    if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) || !t.is_finite() {
        return DEFAULT_ACCENT_DARK.to_string();
    }
    let ok = u8::from_str_radix(&hex[0..2], 16)
        .ok()
        .zip(u8::from_str_radix(&hex[2..4], 16).ok())
        .zip(u8::from_str_radix(&hex[4..6], 16).ok());
    let Some(((r, g), b)) = ok else {
        return DEFAULT_ACCENT_DARK.to_string();
    };
    let mix = |c: u8| -> u8 { (c as f32 + (255.0 - c as f32) * t.clamp(0.0, 1.0)).round() as u8 };
    format!("#{:02X}{:02X}{:02X}", mix(r), mix(g), mix(b))
}

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use std::sync::{Mutex, OnceLock};
    use tauri::window::{Effect, EffectsBuilder};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ,
        REG_BINARY, REG_DWORD, REG_SZ,
    };
    use windows_sys::Win32::UI::Controls::WM_MOUSELEAVE;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{TrackMouseEvent, TME_LEAVE, TME_NONCLIENT, TRACKMOUSEEVENT};
    use windows_sys::Win32::UI::Shell::{DefSubclassProc, SetWindowSubclass};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, GetClientRect, LoadCursorW, RegisterClassExW,
        SetLayeredWindowAttributes, SetWindowPos, ShowWindow, CS_HREDRAW, CS_VREDRAW, HTMAXBUTTON, IDC_ARROW,
        LWA_ALPHA, SWP_NOACTIVATE, SWP_NOZORDER, SW_HIDE, SW_SHOW, WM_DESTROY, WM_DWMCOLORIZATIONCOLORCHANGED,
        WM_LBUTTONUP, WM_MOUSEMOVE, WM_NCHITTEST, WM_NCLBUTTONUP, WM_NCMOUSELEAVE, WM_NCMOUSEMOVE, WM_SETTINGCHANGE,
        WNDCLASSEXW, WS_CHILD, WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_VISIBLE,
    };

    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWCP_ROUND: i32 = 2;
    const BUILD_WIN11: u32 = 22000;
    const CAP_W: i32 = 46;
    const CAP_H: i32 = 32;
    const SNAP_CLASS: &[u16] = &[
        b'o' as u16,
        b'f' as u16,
        b'V' as u16,
        b'P' as u16,
        b'N' as u16,
        b'S' as u16,
        b'n' as u16,
        b'a' as u16,
        b'p' as u16,
        b'M' as u16,
        b'a' as u16,
        b'x' as u16,
        0,
    ];

    #[derive(Clone)]
    struct Snap {
        hwnd: isize,
        app: AppHandle,
    }
    static SNAP: Mutex<Option<Snap>> = Mutex::new(None);
    static CLASS: OnceLock<u16> = OnceLock::new();

    // Window operations can synchronously re-enter snap_proc or a resize callback.
    // Snapshot the handles and release the mutex before calling Windows or Tauri.
    fn snap() -> Option<Snap> {
        SNAP.lock().ok()?.clone()
    }

    pub fn is_windows_11() -> bool {
        nt_build() >= BUILD_WIN11
    }

    fn nt_build() -> u32 {
        read_sz(HKEY_LOCAL_MACHINE, w("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"), w("CurrentBuildNumber"))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    }

    pub fn apps_use_dark() -> bool {
        // 0 = dark, 1 = light (default light)
        read_dword(
            HKEY_CURRENT_USER,
            w("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
            w("AppsUseLightTheme"),
        )
        .map(|v| v == 0)
        .unwrap_or(false)
    }

    pub fn accent_colors() -> (String, String) {
        // Explorer AccentPalette is 8 BGR0 colours; index 3 ≈ accent, 5 ≈ AccentLight2 (dark UI).
        if let Some(pal) = read_bin(
            HKEY_CURRENT_USER,
            w("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Accent"),
            w("AccentPalette"),
        ) {
            if let (Some(light), Some(dark)) = (bgr0_to_hex(&pal, 3), bgr0_to_hex(&pal, 5)) {
                return (light, dark);
            }
        }
        if let Some(dw) = read_dword(HKEY_CURRENT_USER, w("Software\\Microsoft\\Windows\\DWM"), w("AccentColor")) {
            let light = abgr_to_hex(dw);
            let dark = lighten_hex(&light, 0.45);
            return (light, dark);
        }
        (DEFAULT_ACCENT_LIGHT.to_string(), DEFAULT_ACCENT_DARK.to_string())
    }

    pub fn apply_backdrop(win: &WebviewWindow, theme: &str, classic: bool) {
        if let Some(hwnd) = hwnd_of(win) {
            round_corners(hwnd);
        }
        if classic || !is_windows_11() {
            let _ = win.set_effects(None);
            return;
        }
        let effect = match theme {
            "light" => Effect::MicaLight,
            "dark" => Effect::MicaDark,
            _ => Effect::Mica,
        };
        let _ = win.set_effects(EffectsBuilder::new().effect(effect).build());
    }

    pub fn set_snap_visible(on: bool) {
        let Some(s) = snap() else { return };
        unsafe {
            let _ = ShowWindow(s.hwnd as HWND, if on { SW_SHOW } else { SW_HIDE });
        }
    }

    fn round_corners(hwnd: HWND) {
        let pref = DWMWCP_ROUND;
        unsafe {
            let _ = DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &pref as *const _ as *const _, 4);
        }
    }

    fn toggle_max(win: &WebviewWindow) {
        if win.is_maximized().unwrap_or(false) {
            let _ = win.unmaximize();
        } else {
            let _ = win.maximize();
        }
    }

    fn hwnd_of(win: &WebviewWindow) -> Option<HWND> {
        // tauri's HWND is windows::Win32::Foundation::HWND(pub *mut c_void)
        win.hwnd().ok().map(|h| h.0 as HWND)
    }

    pub fn install_snap_overlay(app: &AppHandle, win: &WebviewWindow) {
        subclass_main(app, win);
        let Some(parent) = hwnd_of(win) else { return };
        register_class();
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_LAYERED | WS_EX_NOACTIVATE,
                SNAP_CLASS.as_ptr(),
                std::ptr::null(),
                WS_CHILD | WS_VISIBLE,
                0,
                0,
                1,
                1,
                parent,
                std::ptr::null_mut(),
                GetModuleHandleW(std::ptr::null()),
                std::ptr::null(),
            )
        };
        if hwnd.is_null() {
            log::warn!("ofVPN: Snap Layouts overlay HWND was not created");
            return;
        }
        unsafe {
            SetLayeredWindowAttributes(hwnd, 0, 1, LWA_ALPHA);
        }
        let prev = SNAP.lock().ok().and_then(|mut g| g.replace(Snap { hwnd: hwnd as isize, app: app.clone() }));
        if let Some(prev) = prev {
            unsafe { DestroyWindow(prev.hwnd as HWND) };
        }
        position_snap_overlay(win);
    }

    pub fn position_snap_overlay(win: &WebviewWindow) {
        let Some(s) = snap() else { return };
        let scale = crate::placement::scale(win.scale_factor().unwrap_or(1.0));
        let Some(native) = hwnd_of(win) else { return };
        let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
        if unsafe { GetClientRect(native, &mut rc) } == 0 {
            return;
        }
        let w = ((CAP_W as f64) * scale).round() as i32;
        let h = ((CAP_H as f64) * scale).round() as i32;
        let x = rc.right.saturating_sub(rc.left).saturating_sub(w.saturating_mul(2));
        let y = 0;
        unsafe {
            let _ = SetWindowPos(s.hwnd as HWND, std::ptr::null_mut(), x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
        }
    }

    fn register_class() {
        CLASS.get_or_init(|| unsafe {
            let inst = GetModuleHandleW(std::ptr::null());
            let cls = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                style: CS_HREDRAW | CS_VREDRAW,
                lpfnWndProc: Some(snap_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: inst,
                hIcon: std::ptr::null_mut(),
                hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
                hbrBackground: std::ptr::null_mut(),
                lpszMenuName: std::ptr::null(),
                lpszClassName: SNAP_CLASS.as_ptr(),
                hIconSm: std::ptr::null_mut(),
            };
            RegisterClassExW(&cls)
        });
    }

    unsafe extern "system" fn snap_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        match msg {
            WM_NCHITTEST => HTMAXBUTTON as LRESULT,
            WM_MOUSEMOVE | WM_NCMOUSEMOVE => {
                track_leave(hwnd, msg == WM_NCMOUSEMOVE);
                emit_snap_hover(true);
                0
            }
            WM_MOUSELEAVE | WM_NCMOUSELEAVE => {
                emit_snap_hover(false);
                0
            }
            WM_NCLBUTTONUP | WM_LBUTTONUP => {
                if let Some(w) = snap().and_then(|s| s.app.get_webview_window("main")) {
                    toggle_max(&w);
                }
                0
            }
            WM_DESTROY => {
                if let Ok(mut g) = SNAP.lock() {
                    g.take_if(|s| s.hwnd == hwnd as isize);
                }
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    fn track_leave(hwnd: HWND, non_client: bool) {
        let mut tme = TRACKMOUSEEVENT {
            cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
            dwFlags: TME_LEAVE | if non_client { TME_NONCLIENT } else { 0 },
            hwndTrack: hwnd,
            dwHoverTime: 0,
        };
        unsafe {
            let _ = TrackMouseEvent(&mut tme);
        }
    }

    fn emit_snap_hover(on: bool) {
        if let Some(s) = snap() {
            let _ = s.app.emit("snap-hover", on);
        }
    }

    fn subclass_main(app: &AppHandle, win: &WebviewWindow) {
        // Listen for accent / theme changes on the top-level HWND. Size is handled via Tauri events.
        let Some(native) = hwnd_of(win) else { return };
        let boxed = Box::into_raw(Box::new(app.clone()));
        let ok = unsafe { SetWindowSubclass(native, Some(main_subclass), 0x0F56_504E, boxed as usize) };
        if ok == 0 {
            unsafe {
                drop(Box::from_raw(boxed));
            }
            log::warn!("ofVPN: could not subclass the main window for accent changes");
        }
    }

    const WM_NCDESTROY: u32 = 0x0082;

    unsafe extern "system" fn main_subclass(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
        _id: usize,
        data: usize,
    ) -> LRESULT {
        match msg {
            WM_SETTINGCHANGE | WM_DWMCOLORIZATIONCOLORCHANGED if data != 0 => {
                let app = unsafe { &*(data as *const AppHandle) };
                emit_chrome(app);
            }
            WM_NCDESTROY if data != 0 => {
                unsafe { drop(Box::from_raw(data as *mut AppHandle)) };
            }
            _ => {}
        }
        unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
    }

    // ── registry helpers ────────────────────────────────────────────────────
    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn open(root: HKEY, path: &[u16]) -> Option<HKEY> {
        let mut key = std::ptr::null_mut();
        let r = unsafe { RegOpenKeyExW(root, path.as_ptr(), 0, KEY_READ, &mut key) };
        if r == 0 {
            Some(key)
        } else {
            None
        }
    }

    fn read_dword(root: HKEY, path: Vec<u16>, name: Vec<u16>) -> Option<u32> {
        let key = open(root, &path)?;
        let mut kind = 0u32;
        let mut buf = [0u8; 4];
        let mut len = 4u32;
        let r = unsafe {
            RegQueryValueExW(key, name.as_ptr(), std::ptr::null_mut(), &mut kind, buf.as_mut_ptr(), &mut len)
        };
        unsafe { RegCloseKey(key) };
        if r == 0 && kind == REG_DWORD && len >= 4 {
            Some(u32::from_le_bytes(buf))
        } else {
            None
        }
    }

    fn read_bin(root: HKEY, path: Vec<u16>, name: Vec<u16>) -> Option<Vec<u8>> {
        let key = open(root, &path)?;
        let mut kind = 0u32;
        let mut len = 0u32;
        let status = unsafe {
            RegQueryValueExW(key, name.as_ptr(), std::ptr::null_mut(), &mut kind, std::ptr::null_mut(), &mut len)
        };
        if status != 0 || kind != REG_BINARY || !(1..=4096).contains(&len) {
            unsafe { RegCloseKey(key) };
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        let r = unsafe {
            RegQueryValueExW(key, name.as_ptr(), std::ptr::null_mut(), &mut kind, buf.as_mut_ptr(), &mut len)
        };
        unsafe { RegCloseKey(key) };
        if r != 0 || kind != REG_BINARY {
            return None;
        }
        buf.truncate(len as usize);
        Some(buf)
    }

    fn read_sz(root: HKEY, path: Vec<u16>, name: Vec<u16>) -> Option<String> {
        let key = open(root, &path)?;
        let mut kind = 0u32;
        let mut len = 0u32;
        let status = unsafe {
            RegQueryValueExW(key, name.as_ptr(), std::ptr::null_mut(), &mut kind, std::ptr::null_mut(), &mut len)
        };
        if status != 0 || kind != REG_SZ || !(2..=4096).contains(&len) || !len.is_multiple_of(2) {
            unsafe { RegCloseKey(key) };
            return None;
        }
        let mut buf = vec![0u16; (len as usize / 2).max(1)];
        let mut bytes = (buf.len() * 2) as u32;
        let r = unsafe {
            RegQueryValueExW(
                key,
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut kind,
                buf.as_mut_ptr() as *mut u8,
                &mut bytes,
            )
        };
        unsafe { RegCloseKey(key) };
        if r != 0 || kind != REG_SZ || !bytes.is_multiple_of(2) {
            return None;
        }
        let n = (bytes as usize) / 2;
        let s = &buf[..n.min(buf.len())];
        let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
        String::from_utf16(&s[..end]).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abgr_swaps_to_rgb() {
        assert_eq!(abgr_to_hex(0xFF_C0_67_00), "#0067C0");
        assert_eq!(abgr_to_hex(0x00_00_00_FF), "#FF0000");
    }

    #[test]
    fn palette_bgr0() {
        let mut pal = vec![0u8; 32];
        pal[12] = 0xC0;
        pal[13] = 0x67;
        pal[14] = 0x00;
        pal[20] = 0xFF;
        pal[21] = 0xC2;
        pal[22] = 0x4C;
        assert_eq!(bgr0_to_hex(&pal, 3).as_deref(), Some("#0067C0"));
        assert_eq!(bgr0_to_hex(&pal, 5).as_deref(), Some("#4CC2FF"));
    }

    #[test]
    fn lighten_moves_toward_white() {
        let out = lighten_hex("#0067C0", 0.45);
        assert!(out.starts_with('#'), "{out}");
        assert_ne!(out, "#0067C0");
    }

    #[test]
    fn malformed_accent_input_does_not_slice_through_utf8() {
        assert_eq!(lighten_hex("a界bc", 0.5), DEFAULT_ACCENT_DARK);
        assert_eq!(lighten_hex("++1234", 0.5), DEFAULT_ACCENT_DARK);
        assert_eq!(lighten_hex(DEFAULT_ACCENT_LIGHT, f32::NAN), DEFAULT_ACCENT_DARK);
        assert_eq!(bgr0_to_hex(&[], usize::MAX), None);
    }
}

//! ofVPN desktop app (unprivileged). Thin Tauri shell around `ofvpn_client::ctl::Ctl`:
//! commands → controller, controller events → webview events (`state`, `toast`, `traffic`,
//! `visibility`). The elevated part is the separate `ofvpn-service` Windows service.
//!
//! NEEDS REAL-WINDOWS / WEBVIEW2 TESTING: tray icon + tray card positioning, transparent tray
//! window, drag region, autostart `--tray`, clipboard, UAC service install, Mica/accent/Snap Layouts.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod chrome;

use ofvpn_client::ctl::{AppState, ClipOffer, Ctl, EventSink, IpcBackend, Paths, Preview, Secrets, ToastMsg};
use ofvpn_client::settings::IspSettings;
use ofvpn_client::stats::Stats;
use ofvpn_core::user_error::{self, UserError};
use serde_json::{json, Value};
use std::sync::Arc;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, PhysicalPosition, State, WebviewWindow, WindowEvent};

struct Sink(AppHandle);

impl EventSink for Sink {
    fn state(&self, s: &AppState) {
        let _ = self.0.emit("state", s);
    }
    fn toast(&self, t: &ToastMsg) {
        let _ = self.0.emit("toast", t);
    }
    fn traffic(&self, up: u64, down: u64) {
        let _ = self.0.emit("traffic", json!({ "up": up, "down": down }));
    }
}

type R<T> = Result<T, UserError>;

fn task_err(e: impl std::fmt::Display) -> UserError {
    let u = user_error::classify(&e.to_string());
    log::warn!("task {}: {}", u.code, u.detail);
    u
}

#[tauri::command]
fn get_state(c: State<'_, Ctl>) -> AppState {
    c.state()
}
#[tauri::command]
fn get_stats(c: State<'_, Ctl>) -> Stats {
    c.stats()
}
#[tauri::command]
async fn preview_import(c: State<'_, Ctl>, input: String, own: bool) -> R<Preview> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.preview(&input, own)).await.map_err(task_err)
}
#[tauri::command]
async fn import_source(c: State<'_, Ctl>, input: String, own: bool, name: Option<String>) -> R<Preview> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.import(&input, own, name)).await.map_err(task_err)?
}
#[tauri::command]
async fn refresh_sources(c: State<'_, Ctl>, id: Option<String>) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.refresh(id)).await.map_err(task_err)?
}
#[tauri::command]
fn remove_source(c: State<'_, Ctl>, id: String) -> R<()> {
    c.remove_source(&id)
}
#[tauri::command]
fn set_source(c: State<'_, Ctl>, id: String, patch: Value) -> R<()> {
    c.set_source(&id, &patch)
}
#[tauri::command]
fn reveal_own(c: State<'_, Ctl>) -> R<String> {
    c.reveal_own()
}
#[tauri::command]
fn copy_source_url(c: State<'_, Ctl>, id: String) -> R<()> {
    c.copy_source_url(&id)
}
#[tauri::command]
fn clear_subscription(c: State<'_, Ctl>) -> R<()> {
    c.clear_subscription()
}
#[tauri::command]
fn select_node(c: State<'_, Ctl>, id: Option<String>) -> R<()> {
    c.select_node(id)
}
#[tauri::command]
fn connect(c: State<'_, Ctl>) {
    c.connect()
}
#[tauri::command]
fn disconnect(c: State<'_, Ctl>) {
    let c = c.inner().clone();
    std::thread::spawn(move || c.disconnect());
}
#[tauri::command]
fn run_test(c: State<'_, Ctl>) {
    c.run_test()
}
#[tauri::command]
fn set_settings(app: AppHandle, c: State<'_, Ctl>, patch: Value) -> R<()> {
    c.set_settings(&patch)?;
    if patch.get("theme").is_some() || patch.get("uiStyle").is_some() {
        let s = c.state().settings;
        chrome::apply_for_theme(&app, &chrome::theme_of(&s), &chrome::style_of(&s));
    }
    Ok(())
}
#[tauri::command]
fn save_isp(c: State<'_, Ctl>, isp: IspSettings, password: Option<String>) -> R<()> {
    c.save_isp(isp, password)
}
#[tauri::command]
fn save_upload_key(c: State<'_, Ctl>, key: Option<String>) -> R<()> {
    c.save_upload_key(key)
}
#[tauri::command]
fn reset_config(c: State<'_, Ctl>) -> R<()> {
    c.reset_config()
}
#[tauri::command]
fn clear_local_data(c: State<'_, Ctl>) -> R<()> {
    c.clear_local_data()
}
#[tauri::command]
fn clipboard_check(c: State<'_, Ctl>) -> Option<ClipOffer> {
    c.clipboard_check()
}
#[tauri::command]
fn clipboard_take(c: State<'_, Ctl>) -> Option<String> {
    c.clipboard_take()
}
#[tauri::command]
fn clipboard_dismiss(c: State<'_, Ctl>) {
    c.clipboard_dismiss()
}
#[tauri::command]
fn open_main(app: AppHandle) {
    show_main(&app);
}
#[tauri::command]
fn hide_window(w: WebviewWindow) {
    let _ = w.hide();
    let _ = w.emit_to(w.label(), "visibility", false);
}
#[tauri::command]
fn quit_app(app: AppHandle, c: State<'_, Ctl>) {
    c.shutdown();
    app.exit(0);
}

/// 安装/修复核心服务: UAC prompt + wait, off the UI thread.
#[tauri::command]
async fn repair_service(c: State<'_, Ctl>) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.repair_service()).await.map_err(task_err)?
}
/// 恢复系统代理 after another program changed it while connected.
#[tauri::command]
fn restore_system_proxy(c: State<'_, Ctl>) -> R<()> {
    c.reassert_system_proxy()
}

#[tauri::command]
fn get_chrome() -> chrome::Chrome {
    chrome::chrome_info()
}

fn show_main(app: &AppHandle) {
    if let Some(t) = app.get_webview_window("tray") {
        let _ = t.hide();
        let _ = t.emit_to(t.label(), "visibility", false);
    }
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        let _ = w.emit_to(w.label(), "visibility", true);
    }
}

/// Places the tray card above (or below) the tray icon, clamped to the monitor work area.
fn toggle_tray(app: &AppHandle, icon: tauri::Rect) {
    let Some(w) = app.get_webview_window("tray") else { return };
    if w.is_visible().unwrap_or(false) {
        let _ = w.hide();
        let _ = w.emit_to(w.label(), "visibility", false);
        return;
    }
    let scale = w.scale_factor().unwrap_or(1.0);
    let size = w.outer_size().unwrap_or(tauri::PhysicalSize::new(360, 560));
    let (ix, iy) = match icon.position {
        tauri::Position::Physical(p) => (p.x as f64, p.y as f64),
        tauri::Position::Logical(p) => (p.x * scale, p.y * scale),
    };
    let (iw, ih) = match icon.size {
        tauri::Size::Physical(s) => (s.width as f64, s.height as f64),
        tauri::Size::Logical(s) => (s.width * scale, s.height * scale),
    };
    let mut x = ix + iw / 2.0 - size.width as f64 / 2.0;
    let mut y = iy - size.height as f64 - 8.0;
    if let Ok(Some(m)) = w.current_monitor() {
        let (mx, my) = (m.position().x as f64, m.position().y as f64);
        let (mw, mh) = (m.size().width as f64, m.size().height as f64);
        if y < my {
            y = iy + ih + 8.0; // taskbar at the top
        }
        x = x.clamp(mx + 8.0, mx + mw - size.width as f64 - 8.0);
        y = y.clamp(my + 8.0, my + mh - size.height as f64 - 8.0);
    }
    let _ = w.set_position(PhysicalPosition::new(x.round() as i32, y.round() as i32));
    let _ = w.show();
    let _ = w.set_focus();
    let _ = w.emit_to(w.label(), "visibility", true);
}

fn paths(app: &AppHandle) -> Paths {
    let exe = std::env::current_exe().unwrap_or_default();
    let install_dir = exe.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let config_dir = app.path().app_config_dir().unwrap_or_else(|_| install_dir.join("data"));
    Paths { config_dir, install_dir, app_exe: exe }
}

#[cfg(windows)]
fn secrets(p: &Paths) -> Secrets {
    use ofvpn_core::secrets::{CredManStore, DpapiStore};
    Secrets {
        small: Box::new(CredManStore::default()),
        big: Box::new(DpapiStore::new(p.config_dir.join("cache.dpapi.json"))),
    }
}

#[cfg(not(windows))]
fn secrets(p: &Paths) -> Secrets {
    // development builds only — plaintext 0600 files
    use ofvpn_core::secrets::FileStore;
    Secrets {
        small: Box::new(FileStore::new(p.config_dir.join("dev-secrets.json"))),
        big: Box::new(FileStore::new(p.config_dir.join("dev-cache.json"))),
    }
}

fn main() {
    let start_in_tray = std::env::args().any(|a| a == "--tray");
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_state,
            get_stats,
            preview_import,
            import_source,
            refresh_sources,
            remove_source,
            set_source,
            reveal_own,
            copy_source_url,
            clear_subscription,
            select_node,
            connect,
            disconnect,
            run_test,
            set_settings,
            save_isp,
            save_upload_key,
            reset_config,
            clear_local_data,
            clipboard_check,
            clipboard_take,
            clipboard_dismiss,
            open_main,
            hide_window,
            quit_app,
            get_chrome,
            repair_service,
            restore_system_proxy
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            let p = paths(&handle);
            let s = secrets(&p);
            let backend = Arc::new(IpcBackend { install_dir: p.install_dir.clone() });
            let ctl = Ctl::new(p, s, backend, Arc::new(Sink(handle.clone())));
            ctl.spawn_scheduler();
            let st = ctl.state().settings;
            let theme = chrome::theme_of(&st);
            let style = chrome::style_of(&st);
            app.manage(ctl);
            chrome::install(&handle, &theme, &style);

            let open = MenuItem::with_id(app, "open", "打开 ofVPN", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "退出（断开连接）", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &quit])?;
            TrayIconBuilder::with_id("ofvpn")
                .icon(app.default_window_icon().cloned().ok_or("no icon")?)
                .tooltip("ofVPN")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, e| match e.id.as_ref() {
                    "open" => show_main(app),
                    "quit" => {
                        app.state::<Ctl>().shutdown();
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, e| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        rect,
                        ..
                    } = e
                    {
                        toggle_tray(tray.app_handle(), rect);
                    }
                })
                .build(app)?;

            if start_in_tray {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.hide();
                }
            }
            Ok(())
        })
        .on_window_event(|w, e| match e {
            WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. } if w.label() == "main" => {
                chrome::on_main_resized(w);
            }
            // closing the main window keeps the app (and the connection) in the tray
            WindowEvent::CloseRequested { api, .. } if w.label() == "main" => {
                api.prevent_close();
                let _ = w.hide();
                let _ = w.emit_to(w.label(), "visibility", false);
            }
            WindowEvent::Focused(false) if w.label() == "tray" => {
                let _ = w.hide();
                let _ = w.emit_to(w.label(), "visibility", false);
            }
            WindowEvent::Focused(true) => {
                let _ = w.emit_to(w.label(), "visibility", true);
            }
            _ => {}
        })
        .run(tauri::generate_context!())
        .expect("error while running ofVPN");
}

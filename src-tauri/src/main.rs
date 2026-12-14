//! ofVPN desktop app (unprivileged). Thin Tauri shell around `ofvpn_client::ctl::Ctl`:
//! commands → controller, controller events → webview events (`state`, `toast`, `traffic`,
//! `visibility`). The elevated part is the separate `ofvpn-service` Windows service.
//!
//! NEEDS REAL-WINDOWS / WEBVIEW2 TESTING: tray icon + tray card positioning, transparent tray
//! window, drag region, autostart `--tray`, clipboard, UAC service install, Mica/accent/Snap Layouts.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod chrome;
mod instance;

use ofvpn_client::backup::{ExportReport, ImportReport};
use ofvpn_client::ctl::{AppState, ClipOffer, Ctl, EventSink, IpcBackend, Paths, Preview, Secrets, ToastMsg, UiConn, UiLog};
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
async fn get_state(c: State<'_, Ctl>) -> R<AppState> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.state()).await.map_err(task_err)
}
#[tauri::command]
async fn get_stats(c: State<'_, Ctl>) -> R<Stats> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.stats()).await.map_err(task_err)
}
/// Live connection list (Clash-style). Polled by the 连接 page while it is open.
#[tauri::command]
async fn get_connections(c: State<'_, Ctl>) -> R<Vec<UiConn>> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.connections()).await.map_err(task_err)?
}
#[tauri::command]
async fn close_connection(c: State<'_, Ctl>, id: String) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.close_connection(&id)).await.map_err(task_err)?
}
#[tauri::command]
async fn close_all_connections(c: State<'_, Ctl>) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.close_all_connections()).await.map_err(task_err)?
}
/// Tail of the service log. The client is unprivileged and the log lives in `core-data`
/// (SYSTEM + Administrators only), so the service reads it on request.
#[tauri::command]
async fn get_logs(c: State<'_, Ctl>, lines: Option<usize>) -> R<UiLog> {
    let c = c.inner().clone();
    let n = lines.unwrap_or(0);
    tauri::async_runtime::spawn_blocking(move || c.logs(n)).await.map_err(task_err)?
}
#[tauri::command]
async fn get_app_logs(c: State<'_, Ctl>, lines: Option<usize>) -> R<UiLog> {
    let c = c.inner().clone();
    let n = lines.unwrap_or(0);
    tauri::async_runtime::spawn_blocking(move || c.app_logs(n)).await.map_err(task_err)?
}
#[tauri::command]
async fn export_diagnostics(c: State<'_, Ctl>) -> R<String> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.export_diagnostics()).await.map_err(task_err)?
}
/// 配置方案: snapshot the current setup (`id` = overwrite that profile, 更新).
#[tauri::command]
async fn save_profile(c: State<'_, Ctl>, name: String, id: Option<String>) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.save_profile(&name, id)).await.map_err(task_err)?
}
/// Switching restarts the core when connected, so it runs off the UI thread.
#[tauri::command]
async fn apply_profile(c: State<'_, Ctl>, id: String) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.apply_profile(&id)).await.map_err(task_err)?
}
#[tauri::command]
async fn apply_pending_reload(c: State<'_, Ctl>) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.apply_pending_reload()).await.map_err(task_err)?
}
#[tauri::command]
async fn rename_profile(c: State<'_, Ctl>, id: String, name: String) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.rename_profile(&id, &name)).await.map_err(task_err)?
}
#[tauri::command]
async fn delete_profile(c: State<'_, Ctl>, id: String) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.delete_profile(&id)).await.map_err(task_err)?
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
async fn remove_source(c: State<'_, Ctl>, id: String) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.remove_source(&id)).await.map_err(task_err)?
}
#[tauri::command]
async fn set_source(c: State<'_, Ctl>, id: String, patch: Value) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.set_source(&id, &patch)).await.map_err(task_err)?
}
#[tauri::command]
async fn reveal_own(c: State<'_, Ctl>) -> R<String> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.reveal_own()).await.map_err(task_err)?
}

#[tauri::command]
async fn reveal_source(c: State<'_, Ctl>, id: String) -> R<String> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.reveal_source(&id)).await.map_err(task_err)?
}

#[tauri::command]
async fn probe_health(c: State<'_, Ctl>) -> R<ofvpn_client::ctl::UiHealth> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.probe_health()).await.map_err(task_err)?
}

#[tauri::command]
async fn lookup_ip_info(c: State<'_, Ctl>, ip: String) -> R<ofvpn_core::ipinfo::IpInfo> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.lookup_ip_info(&ip)).await.map_err(task_err)?
}

#[tauri::command]
async fn select_group_member(c: State<'_, Ctl>, id: String, member: String) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.select_group_member(&id, &member)).await.map_err(task_err)?
}

#[tauri::command]
async fn resume_group_auto(c: State<'_, Ctl>, id: String) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.resume_group_auto(&id)).await.map_err(task_err)?
}

#[tauri::command]
async fn confirm_group_switch(c: State<'_, Ctl>, id: String, accept: bool) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.confirm_group_switch(&id, accept)).await.map_err(task_err)?
}
#[tauri::command]
async fn copy_source_url(c: State<'_, Ctl>, id: String) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.copy_source_url(&id)).await.map_err(task_err)?
}
#[tauri::command]
async fn clear_subscription(c: State<'_, Ctl>) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.clear_subscription()).await.map_err(task_err)?
}
#[tauri::command]
async fn select_node(c: State<'_, Ctl>, id: Option<String>) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.select_node(id)).await.map_err(task_err)?
}
#[tauri::command]
async fn connect(c: State<'_, Ctl>) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.connect()).await.map_err(task_err)
}
#[tauri::command]
async fn disconnect(c: State<'_, Ctl>) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.disconnect()).await.map_err(task_err)
}
#[tauri::command]
async fn run_test(c: State<'_, Ctl>) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.run_test()).await.map_err(task_err)
}
#[tauri::command]
async fn test_nodes(c: State<'_, Ctl>, id: Option<String>) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.test_nodes(id)).await.map_err(task_err)?
}
struct TrayMenuItems {
    open: MenuItem<tauri::Wry>,
    quit: MenuItem<tauri::Wry>,
}

/// 根据设置值与系统默认区域解析托盘右键菜单语言（"zh-CN" | "en"）。
fn resolve_tray_lang(setting: &str) -> &'static str {
    match setting {
        "zh-CN" => "zh-CN",
        "en" => "en",
        _ => detect_system_lang(),
    }
}

#[cfg(windows)]
fn detect_system_lang() -> &'static str {
    use windows_sys::Win32::Globalization::GetUserDefaultLocaleName;
    let mut buf = [0u16; 85];
    let len = unsafe { GetUserDefaultLocaleName(buf.as_mut_ptr(), buf.len() as i32) };
    if len > 1 {
        let name = String::from_utf16_lossy(&buf[..(len as usize - 1)]).to_ascii_lowercase();
        if name.starts_with("zh") {
            return "zh-CN";
        }
        return "en";
    }
    "zh-CN"
}

#[cfg(not(windows))]
fn detect_system_lang() -> &'static str {
    for k in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(v) = std::env::var(k) {
            let low = v.to_ascii_lowercase();
            if !low.is_empty() && low != "c" && low != "posix" {
                return if low.starts_with("zh") { "zh-CN" } else { "en" };
            }
        }
    }
    "zh-CN"
}

fn tray_labels(lang: &str) -> (&'static str, &'static str) {
    match resolve_tray_lang(lang) {
        "en" => ("Open ofVPN", "Quit (Disconnect)"),
        _ => ("打开 ofVPN", "退出（断开连接）"),
    }
}

fn apply_tray_language(app: &AppHandle, lang: &str) {
    if let Some(items) = app.try_state::<TrayMenuItems>() {
        let (open_lbl, quit_lbl) = tray_labels(lang);
        let _ = items.open.set_text(open_lbl);
        let _ = items.quit.set_text(quit_lbl);
    }
}

#[tauri::command]
async fn set_settings(app: AppHandle, c: State<'_, Ctl>, patch: Value) -> R<()> {
    let ctl = c.inner().clone();
    let patch_theme = patch.get("theme").is_some()
        || patch.get("themeSchedule").is_some()
        || patch.get("uiStyle").is_some();
    let patch_lang = patch.get("language").is_some();
    let patch_clone = patch.clone();
    let s = tauri::async_runtime::spawn_blocking(move || -> R<Option<Value>> {
        ctl.set_settings(&patch_clone)?;
        Ok((patch_theme || patch_lang).then(|| ctl.state().settings))
    })
    .await
    .map_err(task_err)??;
    if let Some(s) = s {
        if patch_theme {
            chrome::apply_for_theme(&app, &chrome::theme_of(&s), &chrome::style_of(&s));
        }
        if patch_lang {
            let lang = s.get("language").and_then(Value::as_str).unwrap_or("system");
            apply_tray_language(&app, lang);
        }
    }
    Ok(())
}
#[tauri::command]
async fn save_isp(c: State<'_, Ctl>, isp: IspSettings, password: Option<String>) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.save_isp(isp, password)).await.map_err(task_err)?
}
#[tauri::command]
async fn launch_caged(c: State<'_, Ctl>, id: String, spec: Value) -> R<ofvpn_client::ctl::Launched> {
    let ctl = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || ctl.launch_caged(&id, &spec)).await.map_err(task_err)?
}
#[tauri::command]
async fn get_cage_telemetry(c: State<'_, Ctl>, id: String) -> R<ofvpn_client::ctl::CageTelemetryReport> {
    let ctl = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || ctl.cage_telemetry(&id)).await.map_err(task_err)?
}
#[tauri::command]
async fn ack_cage_host(c: State<'_, Ctl>, id: String, host: String) -> R<()> {
    let ctl = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || ctl.ack_cage_host(&id, &host)).await.map_err(task_err)?
}
#[tauri::command]
async fn clear_cage_telemetry(c: State<'_, Ctl>, id: String) -> R<()> {
    let ctl = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || ctl.clear_cage_telemetry(&id)).await.map_err(task_err)?
}
#[tauri::command]
async fn run_env_check(c: State<'_, Ctl>, target: String) -> R<ofvpn_core::env_check::EnvCheckReport> {
    let ctl = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || ctl.run_env_check(&target)).await.map_err(task_err)?
}
#[tauri::command]
async fn detect_desktop_agents(c: State<'_, Ctl>) -> R<Vec<ofvpn_core::env_check::DetectedDesktopApp>> {
    let ctl = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || ctl.detect_desktop_agents()).await.map_err(task_err)
}
/// A single local executable. Picking a path never executes the file or grants WebView filesystem access.
#[tauri::command]
async fn pick_desktop_app(window: WebviewWindow) -> R<Option<String>> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::Controls::Dialogs::{
            CommDlgExtendedError, GetOpenFileNameW, OFN_DONTADDTORECENT, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR,
            OFN_PATHMUSTEXIST, OPENFILENAMEW,
        };
        let owner = window.hwnd().map_err(task_err)?.0 as usize;
        tauri::async_runtime::spawn_blocking(move || {
            let filter: Vec<u16> = "Windows (*.exe)\0*.exe\0\0".encode_utf16().collect();
            let mut path = vec![0u16; 32768];
            // SAFETY: remaining fields are optional/null. Both buffers live throughout the synchronous call.
            let mut dialog = OPENFILENAMEW {
                lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
                hwndOwner: owner as _,
                lpstrFilter: filter.as_ptr(),
                lpstrFile: path.as_mut_ptr(),
                nMaxFile: path.len() as u32,
                Flags: OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR | OFN_DONTADDTORECENT,
                ..unsafe { std::mem::zeroed() }
            };
            if unsafe { GetOpenFileNameW(&mut dialog) } == 0 {
                let err = unsafe { CommDlgExtendedError() };
                return if err == 0 { Ok(None) } else { Err(task_err(format!("File dialog error {err}"))) };
            }
            let len = path.iter().position(|&c| c == 0).unwrap_or(path.len());
            let value = String::from_utf16(&path[..len]).map_err(task_err)?;
            if !value.to_ascii_lowercase().ends_with(".exe") {
                return Err(task_err("Expected a Windows executable"));
            }
            Ok(Some(value))
        })
        .await
        .map_err(task_err)?
    }
    #[cfg(not(windows))]
    {
        let _ = window;
        Ok(None)
    }
}
#[tauri::command]
async fn save_upload_key(c: State<'_, Ctl>, key: Option<String>) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.save_upload_key(key)).await.map_err(task_err)?
}
fn sync_app_appearance_and_tray(app: &AppHandle, s: &Value) {
    chrome::apply_for_theme(app, &chrome::theme_of(s), &chrome::style_of(s));
    let lang = s.get("language").and_then(Value::as_str).unwrap_or("system");
    apply_tray_language(app, lang);
}

#[tauri::command]
async fn reset_config(app: AppHandle, c: State<'_, Ctl>) -> R<()> {
    let c = c.inner().clone();
    let s = tauri::async_runtime::spawn_blocking(move || -> R<Value> {
        c.reset_config()?;
        Ok(c.state().settings)
    })
    .await
    .map_err(task_err)??;
    sync_app_appearance_and_tray(&app, &s);
    Ok(())
}
/// 导出备份: writes the file itself (the UI has no file dialog) and returns where it went.
#[tauri::command]
async fn export_backup(c: State<'_, Ctl>, with_secrets: bool) -> R<ExportReport> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.export_backup(with_secrets)).await.map_err(task_err)?
}
/// 恢复备份: the UI reads the picked file and hands the text over.
#[tauri::command]
async fn import_backup(app: AppHandle, c: State<'_, Ctl>, json: String) -> R<ImportReport> {
    let c = c.inner().clone();
    let (report, s) = tauri::async_runtime::spawn_blocking(move || -> R<(ImportReport, Value)> {
        let report = c.import_backup(&json)?;
        Ok((report, c.state().settings))
    })
    .await
    .map_err(task_err)??;
    sync_app_appearance_and_tray(&app, &s);
    Ok(report)
}
#[tauri::command]
async fn clear_local_data(app: AppHandle, c: State<'_, Ctl>) -> R<()> {
    let c = c.inner().clone();
    let s = tauri::async_runtime::spawn_blocking(move || -> R<Value> {
        c.clear_local_data()?;
        Ok(c.state().settings)
    })
    .await
    .map_err(task_err)??;
    sync_app_appearance_and_tray(&app, &s);
    Ok(())
}
#[tauri::command]
async fn clipboard_check(c: State<'_, Ctl>) -> R<Option<ClipOffer>> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.clipboard_check()).await.map_err(task_err)
}
#[tauri::command]
async fn clipboard_take(c: State<'_, Ctl>) -> R<Option<String>> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.clipboard_take()).await.map_err(task_err)
}
#[tauri::command]
async fn clipboard_dismiss(c: State<'_, Ctl>) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.clipboard_dismiss()).await.map_err(task_err)
}
/// 深链 (clash:// / ofvpn://): "添加" on the prompt — fetches and saves the subscription.
#[tauri::command]
async fn accept_link(c: State<'_, Ctl>) -> R<Preview> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.accept_link()).await.map_err(task_err)?
}
#[tauri::command]
async fn dismiss_link(c: State<'_, Ctl>) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.dismiss_link()).await.map_err(task_err)
}
/// 节点解析兜底确认: the user's answer to the one-time domestic-DNS consent dialog.
#[tauri::command]
async fn answer_dns_fallback(c: State<'_, Ctl>, allow: bool, remember: bool) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.answer_dns_fallback(allow, remember)).await.map_err(task_err)
}
/// Cancels either test; completed independent line delays are retained.
#[tauri::command]
async fn cancel_test(c: State<'_, Ctl>) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.cancel_test()).await.map_err(task_err)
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
async fn quit_app(app: AppHandle, c: State<'_, Ctl>) -> R<()> {
    let ctl = c.inner().clone();
    let _ = tauri::async_runtime::spawn_blocking(move || ctl.shutdown()).await;
    app.exit(0);
    Ok(())
}

/// 安装/修复核心服务: UAC prompt + wait, off the UI thread.
#[tauri::command]
async fn repair_service(c: State<'_, Ctl>) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.repair_service()).await.map_err(task_err)?
}
/// 恢复系统代理 after another program changed it while connected.
#[tauri::command]
async fn restore_system_proxy(c: State<'_, Ctl>) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.reassert_system_proxy()).await.map_err(task_err)?
}

#[tauri::command]
fn get_chrome() -> chrome::Chrome {
    chrome::chrome_info()
}
#[tauri::command]
async fn check_update(c: State<'_, Ctl>) -> R<ofvpn_client::updater::UiUpdateState> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.check_update(true)).await.map_err(task_err)?
}
#[tauri::command]
async fn download_update(c: State<'_, Ctl>) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.download_update()).await.map_err(task_err)?
}
#[tauri::command]
async fn cancel_update_download(c: State<'_, Ctl>) -> R<()> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.cancel_update_download()).await.map_err(task_err)
}
#[tauri::command]
async fn install_update(app: AppHandle, c: State<'_, Ctl>) -> R<()> {
    let ctl = c.inner().clone();
    let ok = tauri::async_runtime::spawn_blocking(move || ctl.install_update()).await.map_err(task_err)??;
    if ok {
        app.exit(0);
    }
    Ok(())
}
#[tauri::command]
async fn open_feedback_issue(c: State<'_, Ctl>, category: Option<String>, summary: Option<String>) -> R<String> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.open_feedback_issue(category.as_deref(), summary.as_deref()))
        .await
        .map_err(task_err)?
}
#[tauri::command]
async fn open_release_page(c: State<'_, Ctl>) -> R<String> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.open_release_page()).await.map_err(task_err)?
}
#[tauri::command]
fn sync_window_theme(app: AppHandle, c: State<'_, Ctl>, mode: String) {
    let theme = match mode.as_str() {
        "light" => "light",
        "dark" => "dark",
        _ => return,
    };
    let s = c.state().settings;
    chrome::apply_for_theme(&app, theme, &chrome::style_of(&s));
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
        x = clamp_tray_axis(x, mx, mw, size.width as f64);
        y = clamp_tray_axis(y, my, mh, size.height as f64);
    }
    let _ = w.set_position(PhysicalPosition::new(x.round() as i32, y.round() as i32));
    let _ = w.show();
    let _ = w.set_focus();
    let _ = w.emit_to(w.label(), "visibility", true);
}

fn clamp_tray_axis(pos: f64, origin: f64, monitor_size: f64, window_size: f64) -> f64 {
    let near_edge = origin + 8.0;
    let far_edge = origin + monitor_size - window_size - 8.0;
    pos.clamp(near_edge, far_edge.max(near_edge))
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

/// Polls the handoff file a second instance left behind (see `instance`): a deep link to offer, or
/// just "bring the window up" after a double click while we were sitting in the tray.
fn spawn_handoff(app: AppHandle) {
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(2));
        let Some(p) = instance::take_pending(&instance::config_dir()) else { continue };
        show_main(&app);
        if p.cmd == "import" {
            if let Some(link) = p.link {
                app.state::<Ctl>().offer_link(&link);
            }
        }
    });
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // The clipboard reader must exit before taking the UI's single-instance lock.
    #[cfg(windows)]
    if args.len() == 1 && args[0] == ofvpn_client::platform::CLIPBOARD_READER_ARG {
        if ofvpn_client::platform::write_clipboard_reader_reply().is_err() {
            std::process::exit(1);
        }
        return;
    }
    let start_in_tray = args.iter().any(|a| a == "--tray");
    // `clash://install-config?url=…` from a provider's page, or `ofvpn://…`.
    let link = args.iter().find(|a| ofvpn_client::deeplink::looks_like(a)).cloned();

    // App-side log: `warn!` calls in this process were silently dropped — only ofvpn-service
    // installed a logger, and `log::set_logger` is process-global, so the service's logger never
    // covered the app. Must run before the single-instance handoff below: the handoff failure
    // warning was among the lost ones. Best effort; a failed install changes nothing.
    ofvpn_client::applog::init(&instance::config_dir());

    if args.iter().any(|a| a == "--cleanup-user-state") {
        let cfg = instance::config_dir();
        let restored = ofvpn_client::sysproxy::SysProxy::platform(cfg.join("sysproxy-backup.json"))
            .restore_any_leftover();
        let _ = ofvpn_client::platform::set_autostart(false);
        log::info!("cleanup user state finished (proxy_restored={restored})");
        return;
    }

    // One instance per session: the service pipe has a single owner and the app keeps running in
    // the tray, so a second launch (a link, or another double click) hands its intent over and
    // exits instead of starting a second controller that would lose the pipe.
    if !instance::claim() {
        if link.is_some() || !start_in_tray {
            let p = match &link {
                Some(l) => instance::Pending::import(l.clone()),
                None => instance::Pending::show(),
            };
            if !instance::write_pending(&instance::config_dir(), &p) {
                log::warn!("could not hand this launch over to the running instance");
            }
        }
        return;
    }
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_state,
            get_stats,
            get_connections,
            close_connection,
            close_all_connections,
            get_logs,
            get_app_logs,
            export_diagnostics,
            save_profile,
            apply_profile,
            apply_pending_reload,
            rename_profile,
            delete_profile,
            preview_import,
            import_source,
            refresh_sources,
            remove_source,
            set_source,
            reveal_own,
            reveal_source,
            probe_health,
            lookup_ip_info,
            select_group_member,
            resume_group_auto,
            confirm_group_switch,
            copy_source_url,
            clear_subscription,
            select_node,
            connect,
            disconnect,
            run_test,
            test_nodes,
            set_settings,
            launch_caged,
            get_cage_telemetry,
            ack_cage_host,
            clear_cage_telemetry,
            run_env_check,
            detect_desktop_agents,
            pick_desktop_app,
            save_isp,
            save_upload_key,
            reset_config,
            export_backup,
            import_backup,
            clear_local_data,
            clipboard_check,
            clipboard_take,
            clipboard_dismiss,
            accept_link,
            dismiss_link,
            answer_dns_fallback,
            cancel_test,
            open_main,
            hide_window,
            quit_app,
            get_chrome,
            check_update,
            download_update,
            cancel_update_download,
            install_update,
            open_feedback_issue,
            open_release_page,
            sync_window_theme,
            repair_service,
            restore_system_proxy
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            let p = paths(&handle);
            instance::check_dir(&p.config_dir);
            let s = secrets(&p);
            let backend = Arc::new(IpcBackend { install_dir: p.install_dir.clone() });
            let ctl = Ctl::new(p, s, backend, Arc::new(Sink(handle.clone())));
            ctl.spawn_scheduler();
            let ctl_watch = ctl.clone();
            ofvpn_client::platform::spawn_network_watcher(Arc::new(move |reason| {
                ctl_watch.on_network_or_power_resume(reason);
            }));
            let st = ctl.state().settings;
            #[cfg(windows)]
            if !start_in_tray && link.is_none() && st.get("autostart").and_then(Value::as_bool) == Some(true) {
                if let Err(e) = ofvpn_client::platform::repair_missing_installed_autostart() {
                    log::warn!("could not restore the configured startup registration: {e}");
                }
            }
            let theme = chrome::theme_of(&st);
            let style = chrome::style_of(&st);
            app.manage(ctl);
            chrome::install(&handle, &theme, &style);

            let lang = st.get("language").and_then(Value::as_str).unwrap_or("system");
            let (open_lbl, quit_lbl) = tray_labels(lang);
            let open = MenuItem::with_id(app, "open", open_lbl, true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", quit_lbl, true, None::<&str>)?;
            app.manage(TrayMenuItems { open: open.clone(), quit: quit.clone() });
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

            spawn_handoff(handle.clone());
            // a link that started this process needs no file round trip
            if let Some(l) = link.clone() {
                app.state::<Ctl>().offer_link(&l);
            }
            if start_in_tray && link.is_none() {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.hide();
                }
                // Capture the user's selection now; the controller waits asynchronously.
                let _ = app.state::<Ctl>().auto_connect_on_startup();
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
        .build(tauri::generate_context!())
        .expect("error while building ofVPN")
        .run(|_, event| {
            if matches!(event, tauri::RunEvent::Exit) {
                ofvpn_client::platform::stop_network_watcher();
            }
        });
}

#[cfg(test)]
mod tests {
    use super::clamp_tray_axis;

    #[test]
    fn tray_larger_than_its_monitor_anchors_to_the_near_edge() {
        assert_eq!(clamp_tray_axis(500.0, 0.0, 768.0, 840.0), 8.0);
        assert_eq!(clamp_tray_axis(500.0, -1200.0, 540.0, 540.0), -1192.0);
    }

    #[test]
    fn tray_that_fits_is_clamped_within_monitor_margins() {
        assert_eq!(clamp_tray_axis(500.0, 0.0, 1080.0, 840.0), 232.0);
        assert_eq!(clamp_tray_axis(-100.0, 0.0, 1080.0, 840.0), 8.0);
        assert_eq!(clamp_tray_axis(100.0, 0.0, 1080.0, 840.0), 100.0);
    }
}

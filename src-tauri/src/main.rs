//! ofVPN desktop app (unprivileged). Thin Tauri shell around `ofvpn_client::ctl::Ctl`:
//! commands → controller, controller events → webview events (`state`, `toast`, `traffic`,
//! `visibility`). The elevated part is the separate `ofvpn-service` Windows service.
//!
//! NEEDS REAL-WINDOWS / WEBVIEW2 TESTING: tray icon + tray card positioning, transparent tray
//! window, drag region, autostart `--tray`, clipboard, UAC service install, Mica/accent/Snap Layouts.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod chrome;
mod hotkeys;
mod instance;
mod notify;
mod placement;
#[cfg(not(windows))]
mod resources;
mod schedule;
mod tray_menu;
use hotkeys::{get_hotkey_status, set_hotkey_recording};

use placement::{Display, Rect};

use ofvpn_client::backup::{ExportReport, ImportReport};
use ofvpn_client::ctl::{
    AiGuardAlert, AppState, ClipOffer, Ctl, EventSink, IpcBackend, Paths, Preview, Secrets, ToastMsg, UiConn, UiLog,
};
use ofvpn_client::exit_lifecycle::{ExitCoordinator, QuitStart, UpdateStart};
use ofvpn_client::locale_align::{AlignResult, LocalePreview, RestoreResult};
use ofvpn_client::settings::IspSettings;
use ofvpn_client::stability::AiLineCandidate;
use ofvpn_client::stats::Stats;
use ofvpn_core::aiguard::{AiGuardConfig, AiGuardStatus};
use ofvpn_core::user_error::{self, UserError};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, PhysicalPosition, State, WebviewWindow, WindowEvent};

static UI_LANG_EN: AtomicBool = AtomicBool::new(false);
static EXIT_LIFECYCLE: ExitCoordinator = ExitCoordinator::new();

pub(crate) fn is_quitting() -> bool {
    EXIT_LIFECYCLE.is_quitting()
}

struct Sink(AppHandle);

impl EventSink for Sink {
    fn state(&self, s: &AppState) {
        let _ = self.0.emit("state", s);
        // Keep the tray quick switches in step with changes made from the UI or elsewhere.
        let app = self.0.clone();
        let snap = tray_menu::TraySnapshot::from_state(s);
        let lang = s.settings.get("language").and_then(Value::as_str).unwrap_or("system").to_string();
        UI_LANG_EN.store(resolve_tray_lang(&lang) == "en", Ordering::Release);
        if matches!(
            s.ai_guard.state,
            ofvpn_core::aiguard::AiGuardState::Protected | ofvpn_core::aiguard::AiGuardState::Off
        ) {
            notify::clear_warning();
        }
        let _ = self.0.run_on_main_thread(move || sync_tray_menu(&app, &snap, &lang));
        hotkeys::schedule(&self.0);
    }
    fn toast(&self, t: &ToastMsg) {
        let _ = self.0.emit("toast", t);
    }
    fn traffic(&self, up: u64, down: u64) {
        let _ = self.0.emit("traffic", json!({ "up": up, "down": down }));
    }
    fn ai_guard_alert(&self, alert: &AiGuardAlert) {
        let _ = self.0.emit("ai-guard-alert", alert);
        let _ = self.0.emit(
            "toast",
            ToastMsg {
                title: alert.title.clone(),
                description: Some(alert.body.clone()),
                tone: "bad".into(),
            },
        );
        notify::show_warning(&alert.title, &alert.body, UI_LANG_EN.load(Ordering::Acquire));
    }
}

type R<T> = Result<T, UserError>;

fn task_err(e: impl std::fmt::Display) -> UserError {
    let u = user_error::classify(&e.to_string());
    log::warn!("task {}: {}", u.code, u.detail);
    u
}

fn ai_guard_err(msg: String) -> UserError {
    log::warn!("ai_guard: {msg}");
    let code = match msg.as_str() {
        "请选择一条固定的 AI 线路" => "AI_GUARD_NO_LINE",
        "AI 防泄露只能选择具体单节点或固定 ISP 出口，不能选择自动选择或策略组" => "AI_GUARD_INVALID_LINE",
        "AI 防泄露未开启" => "AI_GUARD_NOT_ENABLED",
        "当前没有待确认的出口 IP 变更" => "AI_GUARD_NO_PENDING_IP",
        "未检测到新的出口 IP" => "AI_GUARD_NO_OBSERVED_IP",
        "未知地区不允许对齐" => "AI_GUARD_UNKNOWN_REGION",
        "当前没有可还原的时区和地区原始快照" => "AI_GUARD_NO_LOCALE_SNAPSHOT",
        _ => "",
    };
    UserError { code, msg: msg.clone(), detail: msg }
}

fn require_id(id: &str) -> R<()> {
    if id.trim().is_empty() || id.chars().any(char::is_control) {
        return Err(user_error::classify("invalid identifier"));
    }
    Ok(())
}

fn require_patch(patch: &Value) -> R<()> {
    if !patch.is_object() {
        return Err(user_error::classify("expected an object patch"));
    }
    Ok(())
}

fn log_lines(lines: Option<usize>) -> R<usize> {
    // Zero retains the controller default. Bound untrusted counts before any allocations.
    let n = lines.unwrap_or(0);
    if n > 100_000 {
        return Err(user_error::classify("too many log lines"));
    }
    Ok(n)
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
    require_id(&id)?;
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
    let n = log_lines(lines)?;
    tauri::async_runtime::spawn_blocking(move || c.logs(n)).await.map_err(task_err)?
}
#[tauri::command]
async fn get_app_logs(c: State<'_, Ctl>, lines: Option<usize>) -> R<UiLog> {
    let c = c.inner().clone();
    let n = log_lines(lines)?;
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
    if let Some(id) = &id {
        require_id(id)?;
    }
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.save_profile(&name, id)).await.map_err(task_err)?
}
/// Switching restarts the core when connected, so it runs off the UI thread.
#[tauri::command]
async fn apply_profile(c: State<'_, Ctl>, id: String) -> R<()> {
    require_id(&id)?;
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
    require_id(&id)?;
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.rename_profile(&id, &name)).await.map_err(task_err)?
}
#[tauri::command]
async fn delete_profile(c: State<'_, Ctl>, id: String) -> R<()> {
    require_id(&id)?;
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.delete_profile(&id)).await.map_err(task_err)?
}
#[tauri::command]
async fn preview_import(c: State<'_, Ctl>, input: String, own: bool, inline_only: Option<bool>) -> R<Preview> {
    let c = c.inner().clone();
    let inline = inline_only.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || c.preview_with_options(&input, own, inline)).await.map_err(task_err)
}
#[tauri::command]
async fn import_source(
    c: State<'_, Ctl>,
    input: String,
    own: bool,
    name: Option<String>,
    migrate_rules: Option<bool>,
    locale: Option<String>,
    inline_only: Option<bool>,
) -> R<Preview> {
    let c = c.inner().clone();
    let inline = inline_only.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        let migrate = migrate_rules.unwrap_or(false);
        let locale = match locale.as_deref() {
            Some(l @ ("en" | "zh-CN")) => Some(l.to_string()),
            _ if migrate => {
                let setting =
                    c.state().settings.get("language").and_then(Value::as_str).unwrap_or("system").to_string();
                Some(resolve_tray_lang(&setting).to_string())
            }
            _ => None,
        };
        c.import_with_locale_and_options(&input, own, name, migrate, locale.as_deref(), inline)
    })
    .await
    .map_err(task_err)?
}
#[tauri::command]
async fn refresh_sources(c: State<'_, Ctl>, id: Option<String>) -> R<()> {
    if let Some(id) = &id {
        require_id(id)?;
    }
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.refresh(id)).await.map_err(task_err)?
}
#[tauri::command]
async fn remove_source(c: State<'_, Ctl>, id: String) -> R<()> {
    require_id(&id)?;
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.remove_source(&id)).await.map_err(task_err)?
}

#[tauri::command]
async fn add_manual_node(c: State<'_, Ctl>, link: Option<String>, node: Option<Value>) -> R<String> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.add_manual_node(link, node)).await.map_err(task_err)?
}
#[tauri::command]
async fn get_manual_node(c: State<'_, Ctl>, name: String) -> R<Value> {
    require_id(&name)?;
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.get_manual_node(&name)).await.map_err(task_err)?
}
#[tauri::command]
async fn update_manual_node(c: State<'_, Ctl>, name: String, node: Value) -> R<String> {
    require_id(&name)?;
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.update_manual_node(&name, node)).await.map_err(task_err)?
}
#[tauri::command]
async fn delete_manual_node(c: State<'_, Ctl>, name: String) -> R<()> {
    require_id(&name)?;
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.delete_manual_node(&name)).await.map_err(task_err)?
}
#[tauri::command]
async fn duplicate_manual_node(c: State<'_, Ctl>, name: String) -> R<String> {
    require_id(&name)?;
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.duplicate_manual_node(&name)).await.map_err(task_err)?
}
#[tauri::command]
async fn set_source(c: State<'_, Ctl>, id: String, patch: Value) -> R<()> {
    require_id(&id)?;
    require_patch(&patch)?;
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
    require_id(&id)?;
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
    require_id(&id)?;
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.select_group_member(&id, &member)).await.map_err(task_err)?
}

#[tauri::command]
async fn resume_group_auto(c: State<'_, Ctl>, id: String) -> R<()> {
    require_id(&id)?;
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.resume_group_auto(&id)).await.map_err(task_err)?
}

#[tauri::command]
async fn confirm_group_switch(c: State<'_, Ctl>, id: String, accept: bool) -> R<()> {
    require_id(&id)?;
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.confirm_group_switch(&id, accept)).await.map_err(task_err)?
}
#[tauri::command]
async fn copy_source_url(c: State<'_, Ctl>, id: String) -> R<()> {
    require_id(&id)?;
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
    if let Some(id) = &id {
        require_id(id)?;
    }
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
    if let Some(id) = &id {
        require_id(id)?;
    }
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.test_nodes(id)).await.map_err(task_err)?
}
struct TrayMenuItems {
    toggle: MenuItem<tauri::Wry>,
    takeover: Submenu<tauri::Wry>,
    modes: [CheckMenuItem<tauri::Wry>; 3],
    routing: Submenu<tauri::Wry>,
    routes: [CheckMenuItem<tauri::Wry>; 2],
    open: MenuItem<tauri::Wry>,
    quit: MenuItem<tauri::Wry>,
    /// Last applied model, to skip redundant native updates on frequent state events.
    applied: std::sync::Mutex<Option<(tray_menu::TrayMenuModel, &'static str)>>,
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

fn apply_tray_language(app: &AppHandle, lang: &str) {
    if let Some(c) = app.try_state::<Ctl>() {
        let snap = tray_menu::TraySnapshot::from_state(&c.state());
        sync_tray_menu(app, &snap, lang);
    }
}

/// Applies the menu model for `snap` to the native tray menu (labels, enabled, checked).
fn sync_tray_menu(app: &AppHandle, snap: &tray_menu::TraySnapshot, lang: &str) {
    let Some(items) = app.try_state::<TrayMenuItems>() else { return };
    let lang = resolve_tray_lang(lang);
    let m = tray_menu::model(snap, lang);
    let mut applied = items.applied.lock().unwrap_or_else(|p| p.into_inner());
    if applied.as_ref() == Some(&(m.clone(), lang)) {
        return;
    }
    let _ = items.toggle.set_text(m.toggle.label);
    let _ = items.toggle.set_enabled(m.toggle.enabled);
    let _ = items.takeover.set_text(m.takeover_label);
    let _ = items.takeover.set_enabled(m.takeover_enabled);
    for (item, want) in items.modes.iter().zip(&m.modes) {
        let _ = item.set_text(want.label);
        let _ = item.set_enabled(want.enabled);
        let _ = item.set_checked(want.checked.unwrap_or(false));
    }
    let _ = items.routing.set_text(m.routing_label);
    let _ = items.routing.set_enabled(m.routing_enabled);
    for (item, want) in items.routes.iter().zip(&m.routes) {
        let _ = item.set_text(want.label);
        let _ = item.set_enabled(want.enabled);
        let _ = item.set_checked(want.checked.unwrap_or(false));
    }
    let _ = items.open.set_text(m.open.label);
    let _ = items.quit.set_text(m.quit.label);
    *applied = Some((m, lang));
}

/// Re-reads the controller state and refreshes the tray menu (after a tray action).
fn refresh_tray_menu(app: &AppHandle) {
    let Some(c) = app.try_state::<Ctl>() else { return };
    let st = c.state();
    let lang = st.settings.get("language").and_then(Value::as_str).unwrap_or("system").to_string();
    let snap = tray_menu::TraySnapshot::from_state(&st);
    let app2 = app.clone();
    let _ = app.run_on_main_thread(move || sync_tray_menu(&app2, &snap, &lang));
}

/// Surfaces a failed tray action through the same toast event the UI listens to, and brings
/// the main window up so the (persistent) error toast is actually visible from the tray.
fn tray_error(app: &AppHandle, e: &UserError) {
    log::warn!("tray action {}: {}", e.code, e.detail);
    let _ = app.emit("toast", ToastMsg { title: e.msg.clone(), description: None, tone: "bad".into() });
    if let Err(err) = show_main(app) {
        log::warn!("could not show main window: {err}");
    }
}

fn handle_tray_menu(app: &AppHandle, id: &str) {
    let Some(c) = app.try_state::<Ctl>() else { return };
    let ctl = c.inner().clone();
    let st = ctl.state();
    let Some(action) = tray_menu::action_for(id, &st.conn) else { return };
    match action {
        tray_menu::Action::Open => {
            if let Err(e) = show_main(app) {
                log::warn!("could not show main window: {e}");
            }
            return;
        }
        tray_menu::Action::Quit => {
            request_quit(app);
            return;
        }
        _ => {}
    }
    if action == tray_menu::Action::ConfirmProxyOnly {
        let snap = tray_menu::TraySnapshot::from_state(&st);
        // Never switch to 仅系统代理 from the tray without the UI's 「保护不完整」 confirmation.
        if tray_menu::proxy_only_needs_confirm(&snap) {
            if let Err(e) = show_main(app) {
                log::warn!("could not show main window: {e}");
            }
            if let Err(e) = app.emit_to("main", tray_menu::EV_CONFIRM_PROXY_ONLY, ()) {
                log::warn!("could not ask main window to confirm proxy-only: {e}");
            }
        }
        // Windows toggles the check mark natively on click; restore the state-derived checks.
        if let Some(items) = app.try_state::<TrayMenuItems>() {
            items.applied.lock().unwrap_or_else(|p| p.into_inner()).take();
        }
        refresh_tray_menu(app);
        return;
    }
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let result = tauri::async_runtime::spawn_blocking(move || -> R<()> {
            match action {
                // Same controller calls as the `connect` / `disconnect` / `set_settings` commands.
                tray_menu::Action::Connect => ctl.connect(),
                tray_menu::Action::Disconnect => ctl.disconnect(),
                tray_menu::Action::SetMode(mode) => ctl.set_traffic_mode(mode)?,
                tray_menu::Action::SetCnDirect(on) => ctl.set_cn_direct(on)?,
                tray_menu::Action::Open | tray_menu::Action::Quit | tray_menu::Action::ConfirmProxyOnly => {}
            }
            Ok(())
        })
        .await
        .map_err(task_err)
        .and_then(|r| r);
        if let Err(e) = result {
            tray_error(&handle, &e);
        }
        // Windows toggles check marks natively on click; restore the state-derived checks.
        if let Some(items) = handle.try_state::<TrayMenuItems>() {
            items.applied.lock().unwrap_or_else(|p| p.into_inner()).take();
        }
        refresh_tray_menu(&handle);
    });
}

#[tauri::command]
async fn set_settings(app: AppHandle, c: State<'_, Ctl>, patch: Value) -> R<()> {
    require_patch(&patch)?;
    let ctl = c.inner().clone();
    let patch_theme =
        patch.get("theme").is_some() || patch.get("themeSchedule").is_some() || patch.get("uiStyle").is_some();
    let patch_lang = patch.get("language").is_some();
    let patch_hotkeys = patch.get("hotkeys").is_some();
    let s = tauri::async_runtime::spawn_blocking(move || -> R<Option<Value>> {
        ctl.set_settings(&patch)?;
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
    if patch_hotkeys {
        hotkeys::sync_now(&app, false).await?;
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
    require_id(&id)?;
    let ctl = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || ctl.launch_caged(&id, &spec)).await.map_err(task_err)?
}
#[tauri::command]
async fn get_cage_telemetry(c: State<'_, Ctl>, id: String) -> R<ofvpn_client::ctl::CageTelemetryReport> {
    require_id(&id)?;
    let ctl = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || ctl.cage_telemetry(&id)).await.map_err(task_err)?
}
#[tauri::command]
async fn ack_cage_host(c: State<'_, Ctl>, id: String, host: String) -> R<()> {
    require_id(&id)?;
    let ctl = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || ctl.ack_cage_host(&id, &host)).await.map_err(task_err)?
}
#[tauri::command]
async fn clear_cage_telemetry(c: State<'_, Ctl>, id: String) -> R<()> {
    require_id(&id)?;
    let ctl = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || ctl.clear_cage_telemetry(&id)).await.map_err(task_err)?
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
async fn export_backup(c: State<'_, Ctl>, with_secrets: bool, passphrase: Option<String>) -> R<ExportReport> {
    let c = c.inner().clone();
    let passphrase = passphrase.map(zeroize::Zeroizing::new);
    tauri::async_runtime::spawn_blocking(move || {
        c.export_backup(with_secrets, passphrase.as_deref().map(String::as_str))
    })
    .await
    .map_err(task_err)?
}
/// 恢复备份: the UI reads the picked file and hands the text over.
#[tauri::command]
async fn import_backup(app: AppHandle, c: State<'_, Ctl>, json: String, passphrase: Option<String>) -> R<ImportReport> {
    let c = c.inner().clone();
    let passphrase = passphrase.map(zeroize::Zeroizing::new);
    let (report, s) = tauri::async_runtime::spawn_blocking(move || -> R<(ImportReport, Value)> {
        let report = c.import_backup(&json, passphrase.as_deref().map(String::as_str))?;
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
fn open_main(app: AppHandle) -> R<()> {
    show_main(&app).map_err(task_err)
}

#[tauri::command]
fn hide_window(w: WebviewWindow) -> R<()> {
    hide(&w).map_err(task_err)
}

#[tauri::command]
async fn quit_app(app: AppHandle, c: State<'_, Ctl>) -> R<()> {
    quit(app, c.inner().clone()).await
}

async fn quit(app: AppHandle, ctl: Ctl) -> R<()> {
    if EXIT_LIFECYCLE.begin_quit() != QuitStart::Proceed {
        return Ok(());
    }
    hotkeys::stop_for_exit(&app).await;
    let ctl_restore = ctl.clone();
    if let Err(e) = tauri::async_runtime::spawn_blocking(move || ctl.shutdown()).await {
        let restored = match tauri::async_runtime::spawn_blocking(move || {
            EXIT_LIFECYCLE.recover_failed_quit(|| ctl_restore.ai_guard_restore_after_failed_exit())
        })
        .await
        {
            Ok(restored) => restored,
            Err(_) => EXIT_LIFECYCLE.abort_failed_quit_recovery(),
        };
        if restored {
            hotkeys::restore_after_failed_quit(&app).await;
        }
        return Err(task_err(e));
    }
    EXIT_LIFECYCLE.commit_quit_exit();
    app.exit(0);
    Ok(())
}

fn request_quit(app: &AppHandle) {
    let Some(c) = app.try_state::<Ctl>() else { return };
    let ctl = c.inner().clone();
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let _ = quit(handle, ctl).await;
    });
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
async fn ai_guard_status(c: State<'_, Ctl>) -> R<AiGuardStatus> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.ai_guard_status()).await.map_err(task_err)
}
#[tauri::command]
async fn ai_guard_config(c: State<'_, Ctl>) -> R<AiGuardConfig> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.ai_guard_config()).await.map_err(task_err)
}
#[tauri::command]
async fn ai_guard_set_config(c: State<'_, Ctl>, config: AiGuardConfig) -> R<AiGuardStatus> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.ai_guard_set_config(config).map_err(ai_guard_err))
        .await
        .map_err(task_err)?
}
#[tauri::command]
async fn ai_guard_candidates(c: State<'_, Ctl>) -> R<Vec<AiLineCandidate>> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.ai_guard_candidates()).await.map_err(task_err)
}
#[tauri::command]
async fn ai_guard_retry(c: State<'_, Ctl>) -> R<AiGuardStatus> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.ai_guard_retry().map_err(ai_guard_err))
        .await
        .map_err(task_err)?
}
#[tauri::command]
async fn ai_guard_confirm_ip(c: State<'_, Ctl>) -> R<AiGuardStatus> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.ai_guard_confirm_ip().map_err(ai_guard_err))
        .await
        .map_err(task_err)?
}
#[tauri::command]
async fn ai_guard_locale_preview(c: State<'_, Ctl>) -> R<LocalePreview> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.ai_guard_locale_preview()).await.map_err(task_err)
}
#[tauri::command]
async fn ai_guard_align_locale(c: State<'_, Ctl>) -> R<AlignResult> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.ai_guard_align_locale().map_err(ai_guard_err))
        .await
        .map_err(task_err)?
}
#[tauri::command]
async fn ai_guard_restore_locale(c: State<'_, Ctl>) -> R<RestoreResult> {
    let c = c.inner().clone();
    tauri::async_runtime::spawn_blocking(move || c.ai_guard_restore_locale().map_err(ai_guard_err))
        .await
        .map_err(task_err)?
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
    if EXIT_LIFECYCLE.begin_update() != UpdateStart::Proceed {
        return Ok(());
    }
    let ctl = c.inner().clone();
    let ctl_restore = ctl.clone();
    let should_exit = match tauri::async_runtime::spawn_blocking(move || ctl.install_update()).await {
        Ok(Ok(should_exit)) => should_exit,
        Ok(Err(err)) => {
            if EXIT_LIFECYCLE.finish_update_without_exit() {
                request_quit(&app);
            }
            return Err(err);
        }
        Err(e) => {
            let should_quit = match tauri::async_runtime::spawn_blocking(move || {
                EXIT_LIFECYCLE.recover_failed_update(|| ctl_restore.ai_guard_restore_after_failed_exit())
            })
            .await
            {
                Ok(rec) => rec.should_quit,
                Err(_) => EXIT_LIFECYCLE.finish_update_without_exit(),
            };
            if should_quit {
                request_quit(&app);
            }
            return Err(task_err(e));
        }
    };
    if should_exit {
        EXIT_LIFECYCLE.commit_update_exit();
        hotkeys::stop_for_exit(&app).await;
        app.exit(0);
    } else if EXIT_LIFECYCLE.finish_update_without_exit() {
        request_quit(&app);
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
fn sync_window_theme(app: AppHandle, c: State<'_, Ctl>, mode: String) -> R<()> {
    let theme = match mode.as_str() {
        "light" => "light",
        "dark" => "dark",
        _ => return Err(user_error::classify("invalid window theme")),
    };
    let s = c.state().settings;
    chrome::apply_for_theme(&app, theme, &chrome::style_of(&s));
    Ok(())
}

fn hide(w: &WebviewWindow) -> tauri::Result<()> {
    w.hide()?;
    w.emit_to(w.label(), "visibility", false)
}

fn show(w: &WebviewWindow) -> tauri::Result<()> {
    // An unconditional restore also unmaximizes normal maximized windows on Windows.
    if w.is_minimized()? {
        w.unminimize()?;
    }
    w.show()?;
    if w.label() == "main" {
        keep_main_visible(w);
    }
    // The window is visible even if the OS denies foreground focus.
    let focus = w.set_focus();
    w.emit_to(w.label(), "visibility", true)?;
    focus
}

fn show_main(app: &AppHandle) -> tauri::Result<()> {
    let w = app.get_webview_window("main").ok_or(tauri::Error::WindowNotFound)?;
    if let Some(t) = app.get_webview_window("tray") {
        if let Err(e) = hide(&t) {
            log::warn!("could not hide tray: {e}");
        }
    }
    show(&w)
}

fn display(m: &tauri::Monitor) -> Option<Display> {
    let work = m.work_area();
    Display::new(
        Rect {
            x: m.position().x.into(),
            y: m.position().y.into(),
            w: m.size().width.into(),
            h: m.size().height.into(),
        },
        Rect {
            x: work.position.x.into(),
            y: work.position.y.into(),
            w: work.size.width.into(),
            h: work.size.height.into(),
        },
        m.scale_factor(),
    )
}

fn current_display(w: &WebviewWindow) -> Option<Display> {
    w.current_monitor()
        .ok()
        .flatten()
        .as_ref()
        .and_then(display)
        .or_else(|| w.primary_monitor().ok().flatten().as_ref().and_then(display))
}

fn keep_main_visible(w: &WebviewWindow) {
    if w.is_minimized().unwrap_or(true) || w.is_maximized().unwrap_or(true) || w.is_fullscreen().unwrap_or(true) {
        return;
    }
    let (Ok(pos), Ok(size), Some(screen)) = (w.outer_position(), w.outer_size(), current_display(w)) else { return };
    let rect = Rect { x: pos.x.into(), y: pos.y.into(), w: size.width.into(), h: size.height.into() };
    if rect.valid() {
        let (x, y) = rect.clamped(screen.work, 0.0);
        if (pos.x, pos.y) != (x, y) {
            if let Err(e) = w.set_position(PhysicalPosition::new(x, y)) {
                log::warn!("could not keep main window in work area: {e}");
            }
        }
    }
}

fn toggle_tray(app: &AppHandle, icon: tauri::Rect, click: PhysicalPosition<f64>) -> tauri::Result<()> {
    let w = app.get_webview_window("tray").ok_or(tauri::Error::WindowNotFound)?;
    if w.is_visible()? && !w.is_minimized()? {
        return hide(&w);
    }
    // The click is always physical, even if the tray rectangle is logical. The hidden
    // webview can still be on a different monitor at the previous monitor's DPI.
    let displays: Vec<_> = w.available_monitors().unwrap_or_default().iter().filter_map(display).collect();
    let icon_at = |scale| {
        let pos = icon.position.to_physical::<f64>(scale);
        let size = icon.size.to_physical::<f64>(scale);
        Rect { x: pos.x, y: pos.y, w: size.width, h: size.height }
    };
    let point = (click.x, click.y);
    let screen = placement::display_at(&displays, point)
        .or_else(|| {
            displays.iter().copied().find(|d| {
                let rect = icon_at(d.scale);
                rect.valid() && d.bounds.contains(rect.center())
            })
        })
        .or_else(|| current_display(&w));
    if let Some(screen) = screen {
        let mut rect = icon_at(screen.scale);
        if !rect.valid() || !screen.bounds.contains(rect.center()) {
            let (x, y) = if screen.bounds.contains(point) { point } else { screen.work.center() };
            rect = Rect { x, y, w: 0.0, h: 0.0 };
        }
        let old_scale = placement::scale(w.scale_factor().unwrap_or(screen.scale));
        let size = match w.outer_size() {
            Ok(s) if s.width > 0 && s.height > 0 => (s.width as f64 / old_scale, s.height as f64 / old_scale),
            _ => (360.0, 560.0),
        };
        let (x, y) = screen.tray_position(rect, size);
        w.set_position(PhysicalPosition::new(x, y))?;
    }
    show(&w)
}

fn should_prevent_close(label: &str) -> bool {
    matches!(label, "main" | "tray")
}

fn paths(app: &AppHandle) -> Result<Paths, Box<dyn std::error::Error>> {
    let exe = std::env::current_exe()?;
    let install_dir = exe.parent().ok_or("missing executable directory")?.to_path_buf();
    #[cfg(not(windows))]
    let install_dir = resources::resource_or_exe_dir(app.path().resource_dir().ok(), install_dir);
    Ok(Paths { config_dir: app.path().app_config_dir()?, install_dir, app_exe: exe })
}

#[cfg(windows)]
fn secrets(p: &Paths) -> Secrets {
    use ofvpn_core::secrets::{CredManStore, DpapiStore};
    Secrets {
        small: Box::new(CredManStore::default()),
        big: Box::new(DpapiStore::new(p.config_dir.join("cache.dpapi.json"))),
    }
}

#[cfg(target_os = "linux")]
fn secrets(p: &Paths) -> Secrets {
    use ofvpn_core::secrets::SecretServiceStore;
    Secrets {
        small: Box::new(SecretServiceStore::new(&p.config_dir, "credentials")),
        big: Box::new(SecretServiceStore::new(&p.config_dir, "cache")),
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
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
fn spawn_handoff(app: AppHandle, dir: std::path::PathBuf) -> std::io::Result<()> {
    std::thread::Builder::new().name("handoff".into()).spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(2));
        if is_quitting() {
            break;
        }
        let Some(p) = instance::take_pending(&dir) else { continue };
        if let Err(e) = show_main(&app) {
            log::warn!("could not show main window: {e}");
        }
        if let (Some(link), Some(ctl)) = (p.link, app.try_state::<Ctl>()) {
            ctl.offer_link(&link);
        }
    })?;
    Ok(())
}

fn main() -> std::process::ExitCode {
    if let Err(e) = run() {
        log::error!("ofVPN: {e}");
        eprintln!("ofVPN: {e}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    // The clipboard reader must exit before taking the UI's single-instance lock.
    #[cfg(windows)]
    if args.len() == 1 && args[0] == ofvpn_client::platform::CLIPBOARD_READER_ARG {
        if ofvpn_client::platform::write_clipboard_reader_reply().is_err() {
            return Err("clipboard reader failed".into());
        }
        return Ok(());
    }

    // Install the app logger before a possible handoff failure.
    let cfg = instance::config_dir()?;
    ofvpn_client::applog::init(&cfg);
    if args.len() == 1 && args[0] == "--cleanup-user-state" {
        let restored =
            ofvpn_client::sysproxy::SysProxy::platform(cfg.join("sysproxy-backup.json")).restore_any_leftover();
        let _ = ofvpn_client::platform::set_autostart(false);
        log::info!("cleanup user state finished (proxy_restored={restored})");
        return Ok(());
    }

    let launch = instance::Launch::parse(&args);
    // Hold the claim until the event loop exits. Failing to create a lock is not evidence
    // that we can safely start a second controller.
    let Some(_claim) = instance::claim(&cfg)? else {
        if let Some(pending) = launch.handoff() {
            instance::write_pending(&cfg, &pending)?;
        }
        return Ok(());
    };
    let instance::Launch { tray: start_in_tray, link } = launch;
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
            add_manual_node,
            get_manual_node,
            update_manual_node,
            delete_manual_node,
            duplicate_manual_node,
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
            get_hotkey_status,
            set_hotkey_recording,
            launch_caged,
            get_cage_telemetry,
            ack_cage_host,
            clear_cage_telemetry,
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
            restore_system_proxy,
            ai_guard_status,
            ai_guard_config,
            ai_guard_set_config,
            ai_guard_candidates,
            ai_guard_retry,
            ai_guard_confirm_ip,
            ai_guard_locale_preview,
            ai_guard_align_locale,
            ai_guard_restore_locale
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            let p = paths(&handle)?;
            if p.config_dir != cfg {
                log::warn!("handoff directory differs from Tauri app config directory");
            }
            let s = secrets(&p);
            let backend = Arc::new(IpcBackend { install_dir: p.install_dir.clone() });
            let ctl = Ctl::new(p, s, backend, Arc::new(Sink(handle.clone())));
            ctl.spawn_scheduler();
            let ctl_watch = ctl.clone();
            ofvpn_client::platform::spawn_network_watcher(Arc::new(move |reason| {
                if !is_quitting() {
                    ctl_watch.on_network_or_power_resume(reason);
                }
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
            UI_LANG_EN.store(resolve_tray_lang(lang) == "en", Ordering::Release);
            notify::init(handle.clone());
            let initial = tray_menu::model(
                &tray_menu::TraySnapshot::from_state(&app.state::<Ctl>().state()),
                resolve_tray_lang(lang),
            );
            let toggle = MenuItem::with_id(
                app,
                tray_menu::ID_TOGGLE,
                initial.toggle.label,
                initial.toggle.enabled,
                None::<&str>,
            )?;
            let mut modes = Vec::new();
            for it in &initial.modes {
                modes.push(CheckMenuItem::with_id(
                    app,
                    it.id,
                    it.label,
                    it.enabled,
                    it.checked.unwrap_or(false),
                    None::<&str>,
                )?);
            }
            let modes: [CheckMenuItem<tauri::Wry>; 3] = modes.try_into().map_err(|_| "tray mode items")?;
            let takeover = Submenu::with_id(app, tray_menu::ID_TAKEOVER, initial.takeover_label, true)?;
            for it in &modes {
                takeover.append(it)?;
            }
            let mut routes = Vec::new();
            for it in &initial.routes {
                routes.push(CheckMenuItem::with_id(
                    app,
                    it.id,
                    it.label,
                    it.enabled,
                    it.checked.unwrap_or(false),
                    None::<&str>,
                )?);
            }
            let routes: [CheckMenuItem<tauri::Wry>; 2] = routes.try_into().map_err(|_| "tray routing items")?;
            let routing = Submenu::with_id(app, tray_menu::ID_ROUTING, initial.routing_label, true)?;
            for it in &routes {
                routing.append(it)?;
            }
            let open = MenuItem::with_id(app, "open", initial.open.label, true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", initial.quit.label, true, None::<&str>)?;
            let sep1 = PredefinedMenuItem::separator(app)?;
            let sep2 = PredefinedMenuItem::separator(app)?;
            app.manage(TrayMenuItems {
                toggle: toggle.clone(),
                takeover: takeover.clone(),
                modes: modes.clone(),
                routing: routing.clone(),
                routes: routes.clone(),
                open: open.clone(),
                quit: quit.clone(),
                applied: std::sync::Mutex::new(Some((initial, resolve_tray_lang(lang)))),
            });
            let menu = Menu::with_items(app, &[&toggle, &sep1, &takeover, &routing, &sep2, &open, &quit])?;
            TrayIconBuilder::with_id("ofvpn")
                .icon(app.default_window_icon().cloned().ok_or("no icon")?)
                .tooltip("ofVPN")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, e| handle_tray_menu(app, e.id.as_ref()))
                .on_tray_icon_event(|tray, e| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        rect,
                        position,
                        ..
                    } = e
                    {
                        if let Err(e) = toggle_tray(tray.app_handle(), rect, position) {
                            log::warn!("could not toggle tray: {e}");
                        }
                    }
                })
                .build(app)?;

            hotkeys::init(&handle);
            spawn_handoff(handle.clone(), cfg)?;
            // a link that started this process needs no file round trip
            if let Some(l) = link {
                app.state::<Ctl>().offer_link(&l);
                if let Err(e) = show_main(&handle) {
                    log::warn!("could not show main window: {e}");
                }
            } else if start_in_tray {
                if let Some(w) = app.get_webview_window("main") {
                    if let Err(e) = hide(&w) {
                        log::warn!("could not hide startup window: {e}");
                    }
                }
                // 开机静默启动后延迟 2 秒按历史记录单次尝试恢复连接（需用户显式开启）
                let ctl_boot = app.state::<Ctl>().inner().clone();
                std::thread::Builder::new().name("auto-connect".into()).spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                    if !is_quitting() {
                        let _ = ctl_boot.auto_connect_on_startup();
                    }
                })?;
            }
            Ok(())
        })
        .on_window_event(|w, e| match e {
            WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. } if w.label() == "main" => {
                if let Some(main) = w.app_handle().get_webview_window("main") {
                    keep_main_visible(&main);
                }
                chrome::on_main_resized(w);
            }
            // closing the main or tray window hides it instead of destroying the webview
            WindowEvent::CloseRequested { api, .. } if should_prevent_close(w.label()) => {
                api.prevent_close();
                if let Err(e) = w.hide().and_then(|()| w.emit_to(w.label(), "visibility", false)) {
                    log::warn!("could not hide {}: {e}", w.label());
                }
            }
            WindowEvent::Focused(false) if w.label() == "tray" => {
                if let Err(e) = w.hide().and_then(|()| w.emit_to(w.label(), "visibility", false)) {
                    log::warn!("could not hide {}: {e}", w.label());
                }
            }
            WindowEvent::Focused(false) if w.label() == "main" => hotkeys::stop_recording(w.app_handle()),
            WindowEvent::Focused(true) if w.is_visible().unwrap_or(false) && !w.is_minimized().unwrap_or(true) => {
                let _ = w.emit_to(w.label(), "visibility", true);
            }
            _ => {}
        })
        .build(tauri::generate_context!())?
        .run(|app, event| match event {
            tauri::RunEvent::ExitRequested { code: None, api, .. } if app.try_state::<Ctl>().is_some() => {
                api.prevent_exit();
                request_quit(app);
            }
            tauri::RunEvent::Exit => {
                // 正常 `quit()` 和 `install_update()` 已在后台线程完成 `ai_guard_prepare_exit()`，
                // 仅在绕过常规退出路径或并发恢复未清理时执行一次同步兜底清理。
                EXIT_LIFECYCLE.on_run_event_exit(|| {
                    if let Some(c) = app.try_state::<Ctl>() {
                        c.ai_guard_prepare_exit();
                    }
                });
                notify::shutdown();
                hotkeys::shutdown(app);
            }
            _ => {}
        });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_desktop_requires_the_keyring_for_both_stores() {
        use ofvpn_core::{secrets::Secret, Error};
        use std::os::unix::fs::DirBuilderExt;
        use std::{env, fs};

        // Isolate GLib's session bus from the user and from other desktop tests.
        const NO_BUS: &str = "unix:path=/dev/null/ofvpn-test";
        let exe = env::current_exe().unwrap();
        if env::var("DBUS_SESSION_BUS_ADDRESS").as_deref() != Ok(NO_BUS) {
            let status = std::process::Command::new(exe)
                .env_clear()
                .env("DBUS_SESSION_BUS_ADDRESS", NO_BUS)
                .args(["--exact", std::thread::current().name().unwrap()])
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }

        let dir = env::temp_dir().join(format!("ofvpn-desktop-keyring-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let stores = secrets(&Paths { config_dir: dir.clone(), install_dir: dir.clone(), app_exe: exe });
        for store in [stores.small, stores.big] {
            assert!(matches!(store.get("demo"), Err(Error::KeyringUnavailable)));
            assert!(matches!(store.set("demo", &Secret::new("dummy")), Err(Error::KeyringUnavailable)));
        }
        assert!(fs::read_dir(&dir).unwrap().next().is_none());
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn validates_ipc_identifiers_patches_and_log_bounds() {
        for id in ["", "  ", "line\nend", "test\0arg"] {
            assert!(require_id(id).is_err());
        }
        assert!(require_id("test-arg").is_ok());
        assert!(require_patch(&json!({"theme":"system"})).is_ok());
        for patch in [json!(null), json!([]), json!("test-arg")] {
            assert!(require_patch(&patch).is_err());
        }
        assert!(matches!(log_lines(None), Ok(0)));
        assert!(matches!(log_lines(Some(100_000)), Ok(100_000)));
        assert!(log_lines(Some(100_001)).is_err());
        assert!(log_lines(Some(usize::MAX)).is_err());
    }

    #[test]
    fn close_is_prevented_for_both_main_and_tray_windows() {
        assert!(should_prevent_close("main"));
        assert!(should_prevent_close("tray"));
        assert!(!should_prevent_close("other"));
    }

    #[test]
    fn ai_guard_err_maps_known_messages_to_stable_codes() {
        assert_eq!(ai_guard_err("请选择一条固定的 AI 线路".into()).code, "AI_GUARD_NO_LINE");
        assert_eq!(ai_guard_err("未知地区不允许对齐".into()).code, "AI_GUARD_UNKNOWN_REGION");
        assert_eq!(ai_guard_err("AI 防泄露未开启".into()).code, "AI_GUARD_NOT_ENABLED");
        assert_eq!(
            ai_guard_err("当前没有可还原的时区和地区原始快照".into()).code,
            "AI_GUARD_NO_LOCALE_SNAPSHOT"
        );
    }
}

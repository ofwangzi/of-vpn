//! Desktop integration of optional global shortcuts.

use crate::*;
use ofvpn_client::hotkeys::{HotkeyStatus, Registrar, RegistrationError, Registry};
use std::str::FromStr;
use std::sync::Mutex;
use tauri_plugin_global_shortcut::{GlobalShortcut, Shortcut, ShortcutState};

const EV_STATUS: &str = "hotkeys-status";

#[derive(Default)]
pub struct HotkeyManager {
    registry: Mutex<Registry>,
    pending: AtomicBool,
    emitted: Mutex<Vec<HotkeyStatus>>,
}

struct Os<'a>(&'a AppHandle);

impl Registrar for Os<'_> {
    fn ensure_available(&mut self) -> bool {
        if self.0.try_state::<GlobalShortcut<tauri::Wry>>().is_some() {
            return true;
        }
        // Load lazily: with the default (all shortcuts off) nothing is registered with the OS.
        // A failure here must not prevent the VPN client from starting.
        let plugin = tauri_plugin_global_shortcut::Builder::new()
            .with_handler(|app, shortcut, event| {
                if event.state() == ShortcutState::Pressed {
                    on_pressed(app, shortcut);
                }
            })
            .build();
        match self.0.plugin(plugin) {
            Ok(()) => self.0.try_state::<GlobalShortcut<tauri::Wry>>().is_some(),
            Err(e) => {
                log::warn!("global shortcuts unavailable: {e}");
                false
            }
        }
    }

    fn register(&mut self, shortcut: &str) -> Result<(), RegistrationError> {
        let plugin = self.0.try_state::<GlobalShortcut<tauri::Wry>>().ok_or(RegistrationError::Unavailable)?;
        let parsed = Shortcut::from_str(shortcut).map_err(|_| RegistrationError::Failed)?;
        plugin.register(parsed).map_err(|e| {
            log::warn!("global shortcut {shortcut}: {e}");
            if e.to_string().starts_with("HotKey already registered") {
                RegistrationError::Conflict
            } else {
                RegistrationError::Failed
            }
        })
    }

    fn unregister(&mut self, shortcut: &str) -> Result<(), String> {
        let plugin = self
            .0
            .try_state::<GlobalShortcut<tauri::Wry>>()
            .ok_or_else(|| "global shortcuts unavailable".to_string())?;
        let parsed = Shortcut::from_str(shortcut).map_err(|e| e.to_string())?;
        plugin.unregister(parsed).map_err(|e| e.to_string())
    }
}

pub fn init(app: &AppHandle) {
    app.manage(HotkeyManager::default());
    apply(app, false);
}

/// All registry operations run on the main thread, which is also where the plugin works.
fn apply(app: &AppHandle, retry: bool) -> Vec<HotkeyStatus> {
    let Some(m) = app.try_state::<HotkeyManager>() else { return Vec::new() };
    let Some(c) = app.try_state::<Ctl>() else { return Vec::new() };
    let desired = c.hotkeys();
    let status = {
        let mut r = m.registry.lock().unwrap_or_else(|p| p.into_inner());
        r.sync(&desired, retry, &mut Os(app));
        r.status()
    };
    publish(app, &m, &status);
    status
}

fn publish(app: &AppHandle, m: &HotkeyManager, status: &[HotkeyStatus]) {
    let changed = {
        let mut last = m.emitted.lock().unwrap_or_else(|p| p.into_inner());
        if last.as_slice() == status {
            false
        } else {
            *last = status.to_vec();
            true
        }
    };
    if changed {
        let _ = app.emit_to("main", EV_STATUS, status);
    }
}

/// Coalesces controller state changes (settings, backup restore, reset) into one sync.
pub fn schedule(app: &AppHandle) {
    let Some(m) = app.try_state::<HotkeyManager>() else { return };
    if m.pending.swap(true, Ordering::AcqRel) {
        return;
    }
    let handle = app.clone();
    if let Err(e) = app.run_on_main_thread(move || {
        if let Some(m) = handle.try_state::<HotkeyManager>() {
            m.pending.store(false, Ordering::Release);
            apply(&handle, false);
        }
    }) {
        m.pending.store(false, Ordering::Release);
        log::warn!("could not schedule global shortcut update: {e}");
    }
}

async fn on_main<T: Send + 'static>(app: &AppHandle, f: impl FnOnce(&AppHandle) -> T + Send + 'static) -> R<T> {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let handle = app.clone();
    app.run_on_main_thread(move || {
        let _ = tx.send(f(&handle));
    })
    .map_err(task_err)?;
    tauri::async_runtime::spawn_blocking(move || rx.recv()).await.map_err(task_err)?.map_err(task_err)
}

pub async fn sync_now(app: &AppHandle, retry: bool) -> R<Vec<HotkeyStatus>> {
    on_main(app, move |h| apply(h, retry)).await
}

#[tauri::command]
pub async fn get_hotkey_status(app: AppHandle, retry: Option<bool>) -> R<Vec<HotkeyStatus>> {
    sync_now(&app, retry.unwrap_or(false)).await
}

fn set_recording(app: &AppHandle, recording: bool) {
    let Some(m) = app.try_state::<HotkeyManager>() else { return };
    {
        let mut r = m.registry.lock().unwrap_or_else(|p| p.into_inner());
        if r.is_suspended() == recording {
            return;
        }
        r.set_suspended(recording, &mut Os(app));
    }
    if !recording {
        apply(app, false);
    }
}

/// While recording, existing shortcuts are released so pressing one reaches the recorder.
#[tauri::command]
pub async fn set_hotkey_recording(app: AppHandle, recording: bool) -> R<Vec<HotkeyStatus>> {
    on_main(&app, move |h| {
        set_recording(h, recording);
        h.try_state::<HotkeyManager>()
            .map(|m| m.registry.lock().unwrap_or_else(|p| p.into_inner()).status())
            .unwrap_or_default()
    })
    .await
}

pub fn stop_recording(app: &AppHandle) {
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || set_recording(&handle, false));
}

pub fn shutdown(app: &AppHandle) {
    let Some(m) = app.try_state::<HotkeyManager>() else { return };
    let mut r = m.registry.lock().unwrap_or_else(|p| p.into_inner());
    r.shutdown(&mut Os(app));
}

pub async fn stop_for_exit(app: &AppHandle) {
    let handle = app.clone();
    let result = on_main(app, move |_| shutdown(&handle)).await;
    if let Err(e) = result {
        log::warn!("could not stop global shortcuts: {}", e.detail);
    }
}

pub async fn restore_after_failed_quit(app: &AppHandle) {
    let _ = on_main(app, |h| {
        if let Some(m) = h.try_state::<HotkeyManager>() {
            let mut r = m.registry.lock().unwrap_or_else(|p| p.into_inner());
            r.resume_after_failed_quit(&mut Os(h));
        }
        apply(h, false);
    })
    .await;
}

fn on_pressed(app: &AppHandle, shortcut: &Shortcut) {
    if QUITTING.load(Ordering::Acquire) {
        return;
    }
    let Some(m) = app.try_state::<HotkeyManager>() else { return };
    let action = {
        let r = m.registry.lock().unwrap_or_else(|p| p.into_inner());
        r.action_for(|s| Shortcut::from_str(s).is_ok_and(|p| p.id() == shortcut.id()))
    };
    let Some(action) = action else { return };
    match action {
        "toggleConnection" | "toggleRouting" => {
            let Some(c) = app.try_state::<Ctl>() else { return };
            let snap = tray_menu::TraySnapshot::from_state(&c.state());
            let model = tray_menu::model(&snap, "zh-CN");
            if action == "toggleConnection" {
                if model.toggle.enabled {
                    handle_tray_menu(app, tray_menu::ID_TOGGLE);
                } else if snap.conn != "connecting" {
                    // No usable line: bring up the window so the user can import or enable one.
                    if let Err(e) = show_main(app) {
                        log::warn!("could not show main window: {e}");
                    }
                }
            } else if model.routes[0].enabled {
                // While connecting, the tray disables routing switches as well.
                let id = if snap.cn_direct { tray_menu::ID_ROUTE_GLOBAL } else { tray_menu::ID_ROUTE_CN };
                handle_tray_menu(app, id);
            }
        }
        "toggleWindow" => {
            let Some(w) = app.get_webview_window("main") else { return };
            let visible = w.is_visible().unwrap_or(false) && !w.is_minimized().unwrap_or(false);
            let result = if visible && w.is_focused().unwrap_or(true) { hide(&w) } else { show_main(app) };
            if let Err(e) = result {
                log::warn!("could not toggle main window: {e}");
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validated_shortcuts_parse_as_plugin_shortcuts() {
        let mut ids = std::collections::HashSet::new();
        let keys = ('A'..='Z')
            .map(String::from)
            .chain((0..=9).map(|n| n.to_string()))
            .chain((0..=9).map(|n| format!("Numpad{n}")))
            .chain((1..=24).filter(|n| *n != 12).map(|n| format!("F{n}")))
            .chain(
                [
                    "Space",
                    "ArrowUp",
                    "ArrowDown",
                    "ArrowLeft",
                    "ArrowRight",
                    "Home",
                    "End",
                    "PageUp",
                    "PageDown",
                    "Insert",
                    "Delete",
                    "Backquote",
                    "Minus",
                    "Equal",
                    "BracketLeft",
                    "BracketRight",
                    "Backslash",
                    "Semicolon",
                    "Quote",
                    "Comma",
                    "Period",
                    "Slash",
                ]
                .map(String::from),
            );
        for key in keys {
            let combo = ofvpn_client::hotkeys::normalize(&format!("Ctrl+Alt+Shift+Super+{key}")).unwrap();
            let parsed = Shortcut::from_str(&combo).unwrap_or_else(|e| panic!("{combo}: {e}"));
            assert!(ids.insert(parsed.id()), "{combo}");
        }
    }
}

//! Optional system-wide shortcuts. Every action is disabled until the user records a combination.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const ACTIONS: [&str; 3] = ["toggleConnection", "toggleWindow", "toggleRouting"];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Hotkeys {
    pub toggle_connection: Option<String>,
    pub toggle_window: Option<String>,
    pub toggle_routing: Option<String>,
}

const NAMED_KEYS: &[&str] = &[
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
];

fn canonical_key(key: &str) -> Option<String> {
    let k = key.to_ascii_uppercase();
    if !k.is_ascii() {
        return None;
    }
    let bytes = k.as_bytes();
    if bytes.len() == 1 {
        let c = bytes[0] as char;
        if c.is_ascii_uppercase() {
            return Some(k);
        }
        if c.is_ascii_digit() {
            return Some(k);
        }
    }
    if let Some(n) = k.strip_prefix('F') {
        if let Ok(num) = n.parse::<u8>() {
            // Windows reserves F12 for debuggers.
            if (1..=24).contains(&num) && num != 12 && n == num.to_string() {
                return Some(format!("F{num}"));
            }
        }
    }
    for (prefix, dest) in [("KEY", ""), ("DIGIT", ""), ("NUMPAD", "Numpad")] {
        if let Some(rest) = k.strip_prefix(prefix) {
            if rest.len() == 1 {
                let c = rest.as_bytes()[0] as char;
                let ok = if prefix == "KEY" { c.is_ascii_uppercase() } else { c.is_ascii_digit() };
                if ok {
                    return Some(format!("{dest}{c}"));
                }
            }
        }
    }
    NAMED_KEYS.iter().find(|n| n.eq_ignore_ascii_case(&k)).map(|n| (*n).to_string())
}

/// Validates a combination and returns its canonical form, e.g. \`Ctrl+Alt+K\`.
/// At least one of Ctrl, Alt or the Windows key is required so normal typing is never captured.
pub fn normalize(combo: &str) -> Result<String, String> {
    let bad = || "全局快捷键无效：需要 Ctrl、Alt 或 Win 加上一个按键".to_string();
    if combo.is_empty() || combo.len() > 64 || !combo.is_ascii() || combo.chars().any(char::is_control) {
        return Err(bad());
    }
    let parts: Vec<&str> = combo.split('+').map(str::trim).collect();
    let (key, mods) = parts.split_last().ok_or_else(bad)?;
    let mut found = [false; 4];
    for m in mods {
        let i = match m.to_ascii_uppercase().as_str() {
            "CTRL" | "CONTROL" => 0,
            "ALT" => 1,
            "SHIFT" => 2,
            "SUPER" | "WIN" | "META" => 3,
            _ => return Err(bad()),
        };
        if found[i] {
            return Err(bad());
        }
        found[i] = true;
    }
    if !(found[0] || found[1] || found[3]) {
        return Err(bad());
    }
    let key = canonical_key(key).ok_or_else(bad)?;
    let mut out: Vec<&str> = Vec::new();
    for (i, name) in ["Ctrl", "Alt", "Shift", "Super"].iter().enumerate() {
        if found[i] {
            out.push(name);
        }
    }
    out.push(&key);
    let result = out.join("+");
    if matches!(result.as_str(), "Alt+F4" | "Ctrl+Alt+Delete" | "Super+L") {
        return Err("该组合键由系统保留，请换一个快捷键".into());
    }
    Ok(result)
}

impl Hotkeys {
    pub fn entries(&self) -> [Option<&str>; 3] {
        [self.toggle_connection.as_deref(), self.toggle_window.as_deref(), self.toggle_routing.as_deref()]
    }

    pub fn is_empty(&self) -> bool {
        self.entries().iter().all(Option::is_none)
    }

    pub fn validated(&self) -> Result<Hotkeys, String> {
        let mut seen = HashSet::new();
        let mut check = |v: &Option<String>| -> Result<Option<String>, String> {
            match v {
                None => Ok(None),
                Some(s) => {
                    let n = normalize(s)?;
                    if !seen.insert(n.clone()) {
                        return Err("同一个快捷键不能分配给多个操作".into());
                    }
                    Ok(Some(n))
                }
            }
        };
        Ok(Hotkeys {
            toggle_connection: check(&self.toggle_connection)?,
            toggle_window: check(&self.toggle_window)?,
            toggle_routing: check(&self.toggle_routing)?,
        })
    }

    /// On-disk recovery: invalid or duplicate bindings are turned off, never replaced by others.
    pub fn sanitize(&mut self) {
        let mut seen = HashSet::new();
        for v in [&mut self.toggle_connection, &mut self.toggle_window, &mut self.toggle_routing] {
            *v = v.as_deref().and_then(|s| normalize(s).ok()).filter(|s| seen.insert(s.clone()));
        }
    }

    /// Strict validation of an incoming patch object before it is merged.
    pub fn check_patch(v: &serde_json::Value) -> Result<&serde_json::Map<String, serde_json::Value>, String> {
        let o = v.as_object().ok_or("bad hotkeys")?;
        for (k, value) in o {
            if !ACTIONS.contains(&k.as_str()) {
                return Err("bad hotkeys action".into());
            }
            match value {
                serde_json::Value::Null => {}
                serde_json::Value::String(s) => {
                    normalize(s)?;
                }
                _ => return Err("bad hotkeys".into()),
            }
        }
        Ok(o)
    }

    pub fn recover(v: &mut serde_json::Value) {
        match v.as_object_mut() {
            Some(o) => o.retain(|k, value| {
                ACTIONS.contains(&k.as_str())
                    && (value.is_null() || value.as_str().is_some_and(|s| normalize(s).is_ok()))
            }),
            None => *v = serde_json::json!({}),
        }
    }

    pub fn from_settings(settings: &serde_json::Value) -> Hotkeys {
        let mut h: Hotkeys =
            settings.get("hotkeys").and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
        h.sanitize();
        h
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum RegistrationError {
    Conflict,
    Failed,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HotkeyStatus {
    pub action: &'static str,
    pub shortcut: Option<String>,
    pub registered: bool,
    pub error: Option<RegistrationError>,
}

/// OS registration, abstracted so lifecycle behaviour can be tested without a desktop.
pub trait Registrar {
    fn ensure_available(&mut self) -> bool;
    fn register(&mut self, shortcut: &str) -> Result<(), RegistrationError>;
    fn unregister(&mut self, shortcut: &str) -> Result<(), String>;
}

#[derive(Debug, Clone, Default)]
pub struct Registry {
    desired: Hotkeys,
    registered: [Option<String>; 3],
    errors: [Option<RegistrationError>; 3],
    initialized: bool,
    suspended: bool,
    stopped: bool,
}

impl Registry {
    /// Applies the saved bindings. \`retry\` re-attempts combinations that previously failed.
    pub fn sync(&mut self, desired: &Hotkeys, retry: bool, os: &mut impl Registrar) {
        if self.stopped {
            return;
        }
        let next = desired.entries();
        // Unregister everything that is no longer wanted before registering new combinations,
        // which also allows two actions to swap their shortcuts.
        for i in 0..3 {
            if let Some(cur) = self.registered[i].clone() {
                if self.suspended || next[i] != Some(cur.as_str()) {
                    match os.unregister(&cur) {
                        Ok(()) => self.registered[i] = None,
                        Err(e) => {
                            log::warn!("could not unregister global shortcut {cur}: {e}");
                            // Keep tracking it so a later sync can try again.
                        }
                    }
                }
            }
        }
        let previous = self.desired.clone();
        self.desired = desired.clone();
        if self.suspended {
            return;
        }
        let available = if desired.is_empty() { true } else { os.ensure_available() };
        for i in 0..3 {
            let changed = !self.initialized || previous.entries()[i] != next[i];
            // A shortcut may only just have been released by another action (swap).
            let moved_owner =
                next[i].is_some() && previous.entries().iter().enumerate().any(|(j, p)| j != i && *p == next[i]);
            if self.registered[i].as_deref() == next[i] {
                self.errors[i] = None;
                continue;
            }
            if self.registered[i].is_some() {
                // The previous registration could not be removed; do not leak another one.
                self.errors[i] = Some(RegistrationError::Failed);
                continue;
            }
            let Some(combo) = next[i] else {
                self.errors[i] = None;
                continue;
            };
            if !(changed || moved_owner || retry) && self.errors[i].is_some() {
                continue;
            }
            if !available {
                self.errors[i] = Some(RegistrationError::Unavailable);
                continue;
            }
            match os.register(combo) {
                Ok(()) => {
                    self.registered[i] = Some(combo.to_string());
                    self.errors[i] = None;
                }
                Err(e) => {
                    log::warn!("could not register global shortcut {combo}: {e:?}");
                    self.errors[i] = Some(e);
                }
            }
        }
        self.initialized = true;
    }

    /// Temporarily releases shortcuts while the user records a new combination.
    pub fn set_suspended(&mut self, suspended: bool, os: &mut impl Registrar) {
        if self.stopped || self.suspended == suspended {
            return;
        }
        self.suspended = suspended;
        let desired = self.desired.clone();
        self.initialized = false;
        self.sync(&desired, true, os);
    }

    pub fn action_for(&self, shortcut_matches: impl Fn(&str) -> bool) -> Option<&'static str> {
        if self.stopped || self.suspended {
            return None;
        }
        for (i, r) in self.registered.iter().enumerate() {
            if let Some(s) = r {
                if self.desired.entries()[i] == Some(s.as_str()) && shortcut_matches(s) {
                    return Some(ACTIONS[i]);
                }
            }
        }
        None
    }

    pub fn is_suspended(&self) -> bool {
        self.suspended
    }

    pub fn status(&self) -> Vec<HotkeyStatus> {
        (0..3)
            .map(|i| {
                let shortcut = self.desired.entries()[i].map(str::to_string);
                HotkeyStatus {
                    action: ACTIONS[i],
                    registered: shortcut.is_some() && self.registered[i] == shortcut,
                    shortcut,
                    error: self.errors[i],
                }
            })
            .collect()
    }

    pub fn shutdown(&mut self, os: &mut impl Registrar) {
        self.stopped = true;
        for r in &mut self.registered {
            if let Some(cur) = r.take() {
                if let Err(e) = os.unregister(&cur) {
                    log::warn!("could not unregister global shortcut {cur}: {e}");
                }
            }
        }
    }

    pub fn resume_after_failed_quit(&mut self, os: &mut impl Registrar) {
        self.stopped = false;
        self.initialized = false;
        let desired = self.desired.clone();
        self.sync(&desired, true, os);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::Settings;
    use serde_json::json;

    #[derive(Default)]
    struct Fake {
        active: HashSet<String>,
        taken: HashSet<String>,
        init: usize,
    }
    impl Registrar for Fake {
        fn ensure_available(&mut self) -> bool {
            self.init += 1;
            true
        }
        fn register(&mut self, s: &str) -> Result<(), RegistrationError> {
            if self.taken.contains(s) {
                return Err(RegistrationError::Conflict);
            }
            assert!(self.active.insert(s.to_string()), "double registration of {s}");
            Ok(())
        }
        fn unregister(&mut self, s: &str) -> Result<(), String> {
            assert!(self.active.remove(s), "unregister of inactive {s}");
            Ok(())
        }
    }

    fn h(a: Option<&str>, b: Option<&str>, c: Option<&str>) -> Hotkeys {
        Hotkeys {
            toggle_connection: a.map(str::to_string),
            toggle_window: b.map(str::to_string),
            toggle_routing: c.map(str::to_string),
        }
    }

    #[test]
    fn defaults_off_and_old_settings_load() {
        assert!(Settings::default().hotkeys.is_empty());
        assert!(Settings::from_value(json!({"theme": "dark"})).hotkeys.is_empty());
        let mut os = Fake::default();
        let mut r = Registry::default();
        r.sync(&Hotkeys::default(), false, &mut os);
        assert!(os.active.is_empty());
        assert_eq!(os.init, 0);
    }

    #[test]
    fn canonicalizes_and_rejects_unsafe_combinations() {
        assert_eq!(normalize("shift + control + keyk").unwrap(), "Ctrl+Shift+K");
        assert_eq!(normalize("Super+Alt+Digit1").unwrap(), "Alt+Super+1");
        assert_eq!(normalize("Ctrl+Numpad3").unwrap(), "Ctrl+Numpad3");
        assert_eq!(normalize("alt+f9").unwrap(), "Alt+F9");
        for bad in [
            "",
            "K",
            "Shift+K",
            "Ctrl",
            "Ctrl+",
            "Ctrl+Ctrl+K",
            "Ctrl+K+L",
            "Ctrl+Escape",
            "Ctrl+F12",
            "Ctrl+F01",
            "Ctrl+F25",
            "Alt+F4",
            "Ctrl+Alt+Delete",
            "Super+L",
            "Ctrl+中",
            "Ctrl+\nK",
        ] {
            assert!(normalize(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn patches_persist_merge_and_reject_duplicates() {
        let s = Settings::default().patched(&json!({"hotkeys": {"toggleConnection": "alt+ctrl+c"}})).unwrap();
        let s = s.patched(&json!({"hotkeys": {"toggleWindow": "Ctrl+Alt+W"}})).unwrap();
        assert_eq!(s.hotkeys, h(Some("Ctrl+Alt+C"), Some("Ctrl+Alt+W"), None));
        for bad in [
            json!(null),
            json!("Ctrl+Alt+C"),
            json!({"toggleRouting": "Alt+Control+C"}),
            json!({"toggleRouting": "A"}),
            json!({"toggleRouting": 3}),
            json!({"proxyOnly": "Ctrl+Alt+P"}),
        ] {
            assert!(s.patched(&json!({ "hotkeys": bad })).is_err(), "{bad}");
        }
        let dir = std::env::temp_dir().join(format!("ofvpn-hotkeys-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        s.save(&path).unwrap();
        assert_eq!(Settings::load(&path).hotkeys, s.hotkeys);
        let cleared = s.patched(&json!({"hotkeys": {"toggleConnection": null}})).unwrap();
        cleared.save(&path).unwrap();
        assert_eq!(Settings::load(&path).hotkeys, h(None, Some("Ctrl+Alt+W"), None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn damaged_saved_bindings_are_disabled() {
        let s = Settings::from_value(json!({"theme": "dark", "hotkeys": {
            "toggleConnection": "Ctrl+Alt+C", "toggleWindow": 5, "toggleRouting": "alt+ctrl+c", "unknown": 1
        }}));
        assert_eq!(s.theme, "dark");
        assert_eq!(s.hotkeys, h(Some("Ctrl+Alt+C"), None, None));
        let s = Settings::from_value(json!({"theme": "dark", "hotkeys": false}));
        assert_eq!(s.theme, "dark");
        assert!(s.hotkeys.is_empty());
    }

    #[test]
    fn registry_changes_swaps_suspends_and_stops() {
        let mut os = Fake::default();
        let mut r = Registry::default();
        let a = h(Some("Ctrl+Alt+C"), Some("Ctrl+Alt+W"), None);
        r.sync(&a, false, &mut os);
        assert_eq!(os.active.len(), 2);
        let swapped = h(Some("Ctrl+Alt+W"), Some("Ctrl+Alt+C"), Some("Ctrl+Alt+R"));
        r.sync(&swapped, false, &mut os);
        assert_eq!(r.action_for(|s| s == "Ctrl+Alt+W"), Some("toggleConnection"));
        assert_eq!(os.active.len(), 3);
        r.set_suspended(true, &mut os);
        assert!(os.active.is_empty());
        assert_eq!(r.action_for(|_| true), None);
        r.set_suspended(false, &mut os);
        assert_eq!(os.active.len(), 3);
        r.sync(&h(None, None, None), false, &mut os);
        assert!(os.active.is_empty());
        r.sync(&a, false, &mut os);
        r.shutdown(&mut os);
        assert!(os.active.is_empty());
        r.sync(&a, true, &mut os);
        assert!(os.active.is_empty());
    }

    #[test]
    fn conflicts_do_not_affect_other_shortcuts_and_can_retry() {
        let mut os = Fake::default();
        os.taken.insert("Ctrl+Alt+C".into());
        let mut r = Registry::default();
        let a = h(Some("Ctrl+Alt+C"), Some("Ctrl+Alt+W"), None);
        r.sync(&a, false, &mut os);
        let st = r.status();
        assert_eq!(st[0].error, Some(RegistrationError::Conflict));
        assert!(!st[0].registered);
        assert!(st[1].registered);
        os.taken.clear();
        r.sync(&a, true, &mut os);
        assert!(r.status()[0].registered);
        assert_eq!(r.status()[0].error, None);
    }
}

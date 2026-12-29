//! Pure model of the tray right-click menu: which quick switches exist, their labels in the
//! app language, and their enabled / checked state for a given `AppState`. Kept free of Tauri
//! types so it can be unit-tested on hosts that cannot build the desktop shell.

use ofvpn_client::ctl::AppState;
use serde_json::{json, Value};

pub const ID_TOGGLE: &str = "tray-toggle";
pub const ID_TAKEOVER: &str = "tray-takeover";
pub const ID_MODE_TUN: &str = "tray-mode-tun";
pub const ID_MODE_PROXY: &str = "tray-mode-proxy";
pub const ID_MODE_BOTH: &str = "tray-mode-both";
pub const ID_ROUTING: &str = "tray-routing";
pub const ID_ROUTE_CN: &str = "tray-route-cn";
pub const ID_ROUTE_GLOBAL: &str = "tray-route-global";
pub const ID_OPEN: &str = "open";
pub const ID_QUIT: &str = "quit";

/// Takeover modes the app already has (`settings.traffic.mode`), in UI order.
pub const MODES: [&str; 3] = ["tun", "proxy", "both"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub id: &'static str,
    pub label: &'static str,
    pub enabled: bool,
    /// `Some` for check items (takeover modes, routing modes).
    pub checked: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayMenuModel {
    pub toggle: Item,
    pub takeover_label: &'static str,
    pub takeover_enabled: bool,
    pub modes: [Item; 3],
    pub routing_label: &'static str,
    pub routing_enabled: bool,
    pub routes: [Item; 2],
    pub open: Item,
    pub quit: Item,
}

/// The slice of `AppState` the menu depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraySnapshot {
    pub conn: String,
    /// At least one line that is not skipped.
    pub usable_node: bool,
    /// `settings.traffic.mode` ("tun" | "proxy" | "both").
    pub mode: String,
    pub allow_lan: bool,
    /// `settings.routing.cnDirect`.
    pub cn_direct: bool,
    /// Full `settings.routing`, carried over when flipping 国内直连.
    pub routing: Value,
}

impl TraySnapshot {
    pub fn from_state(s: &AppState) -> Self {
        let traffic = s.settings.get("traffic");
        let routing = s.settings.get("routing").cloned().unwrap_or(Value::Null);
        TraySnapshot {
            conn: s.conn.clone(),
            usable_node: s.nodes.iter().any(|n| !n.skipped),
            mode: traffic
                .and_then(|t| t.get("mode"))
                .and_then(Value::as_str)
                .filter(|m| MODES.contains(m))
                .unwrap_or("tun")
                .to_string(),
            allow_lan: traffic.and_then(|t| t.get("allowLan")).and_then(Value::as_bool) == Some(true),
            cn_direct: routing.get("cnDirect").and_then(Value::as_bool).unwrap_or(true),
            routing,
        }
    }
}

/// What a click on a menu entry asks the backend to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Connect,
    Disconnect,
    SetMode(&'static str),
    /// 仅系统代理 weakens protection: the tray must not switch directly. The main window is
    /// brought up and shows the same 「保护不完整」 confirmation the settings page uses.
    ConfirmProxyOnly,
    SetCnDirect(bool),
    Open,
    Quit,
}

pub fn action_for(id: &str, conn: &str) -> Option<Action> {
    Some(match id {
        ID_TOGGLE => {
            if is_active(conn) {
                Action::Disconnect
            } else {
                Action::Connect
            }
        }
        ID_MODE_TUN => Action::SetMode("tun"),
        ID_MODE_PROXY => Action::ConfirmProxyOnly,
        ID_MODE_BOTH => Action::SetMode("both"),
        ID_ROUTE_CN => Action::SetCnDirect(true),
        ID_ROUTE_GLOBAL => Action::SetCnDirect(false),
        ID_OPEN => Action::Open,
        ID_QUIT => Action::Quit,
        _ => return None,
    })
}

/// Connected, connecting or interrupted-but-protected: the primary action is 断开.
fn is_active(conn: &str) -> bool {
    matches!(conn, "connecting" | "on" | "down")
}

struct Copy {
    connect: &'static str,
    disconnect: &'static str,
    connecting: &'static str,
    takeover: &'static str,
    modes: [&'static str; 3],
    routing: &'static str,
    cn_direct: &'static str,
    global: &'static str,
    open: &'static str,
    quit: &'static str,
}

/// Labels reuse the UI copy (`conn.*`, `traffic.mode*`, `rules.cnDirect`, `nav.network`).
fn copy(lang: &str) -> Copy {
    if lang == "en" {
        Copy {
            connect: "Connect",
            disconnect: "Disconnect",
            connecting: "Connecting…",
            takeover: "Traffic Mode",
            modes: ["TUN", "Proxy Only", "Both"],
            routing: "Routing",
            cn_direct: "Bypass China Mainland",
            global: "Global Mode",
            open: "Open ofVPN",
            quit: "Quit (Disconnect)",
        }
    } else {
        Copy {
            connect: "连接",
            disconnect: "断开",
            connecting: "连接中…",
            takeover: "接管方式",
            modes: ["虚拟网卡", "仅系统代理", "两者都开"],
            routing: "分流",
            cn_direct: "国内直连",
            global: "全局模式",
            open: "打开 ofVPN",
            quit: "退出（断开连接）",
        }
    }
}

/// Settings patch that switches the takeover mode, mirroring the UI's `saveTraffic`.
/// `None` when the mode is already active or cannot apply (局域网共享 needs a proxy listener).
pub fn mode_patch(s: &TraySnapshot, mode: &str) -> Option<Value> {
    if !MODES.contains(&mode) || s.mode == mode {
        return None;
    }
    if mode == "tun" && s.allow_lan {
        return None;
    }
    Some(json!({ "traffic": { "mode": mode } }))
}

/// Event sent to the main window when the tray asks to switch to 仅系统代理.
pub const EV_CONFIRM_PROXY_ONLY: &str = "tray-confirm-proxy-only";

/// Whether a tray request to switch to 仅系统代理 should open the confirmation: only when the
/// switch would actually change something (not already in proxy mode).
pub fn proxy_only_needs_confirm(s: &TraySnapshot) -> bool {
    mode_patch(s, "proxy").is_some()
}

/// Settings patch that flips 国内直连. `routing` is replaced as a whole on save, so the
/// current rules and policy groups are carried over unchanged.
pub fn cn_direct_patch(s: &TraySnapshot, on: bool) -> Option<Value> {
    if s.cn_direct == on {
        return None;
    }
    let mut routing = if s.routing.is_object() { s.routing.clone() } else { json!({}) };
    routing["cnDirect"] = json!(on);
    Some(json!({ "routing": routing }))
}

/// `lang` is the resolved app language ("zh-CN" | "en").
pub fn model(s: &TraySnapshot, lang: &str) -> TrayMenuModel {
    let c = copy(lang);
    let connecting = s.conn == "connecting";
    let active = is_active(&s.conn);
    let usable = s.usable_node;
    let (toggle_label, toggle_enabled) = if connecting {
        (c.connecting, false)
    } else if active {
        (c.disconnect, true)
    } else {
        (c.connect, usable)
    };
    let mode = s.mode.as_str();
    let lan = s.allow_lan;
    let switches_enabled = !connecting;
    let modes = [
        (ID_MODE_TUN, c.modes[0], "tun", !(lan && mode != "tun")),
        (ID_MODE_PROXY, c.modes[1], "proxy", true),
        (ID_MODE_BOTH, c.modes[2], "both", true),
    ]
    .map(|(id, label, m, ok)| Item { id, label, enabled: switches_enabled && ok, checked: Some(mode == m) });
    let cn = s.cn_direct;
    let routes = [
        Item { id: ID_ROUTE_CN, label: c.cn_direct, enabled: switches_enabled, checked: Some(cn) },
        Item { id: ID_ROUTE_GLOBAL, label: c.global, enabled: switches_enabled, checked: Some(!cn) },
    ];
    TrayMenuModel {
        toggle: Item { id: ID_TOGGLE, label: toggle_label, enabled: toggle_enabled, checked: None },
        takeover_label: c.takeover,
        takeover_enabled: true,
        modes,
        routing_label: c.routing,
        routing_enabled: true,
        routes,
        open: Item { id: ID_OPEN, label: c.open, enabled: true, checked: None },
        quit: Item { id: ID_QUIT, label: c.quit, enabled: true, checked: None },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(conn: &str, mode: &str, cn: bool, usable: bool) -> TraySnapshot {
        TraySnapshot {
            conn: conn.into(),
            usable_node: usable,
            mode: mode.into(),
            allow_lan: false,
            cn_direct: cn,
            routing: json!({ "cnDirect": cn, "rules": [], "groups": [] }),
        }
    }

    #[test]
    fn toggle_label_follows_connection_state() {
        let off = model(&state("off", "tun", true, true), "zh-CN");
        assert_eq!((off.toggle.label, off.toggle.enabled), ("连接", true));
        let on = model(&state("on", "tun", true, true), "zh-CN");
        assert_eq!((on.toggle.label, on.toggle.enabled), ("断开", true));
        let down = model(&state("down", "tun", true, false), "zh-CN");
        assert_eq!((down.toggle.label, down.toggle.enabled), ("断开", true));
        let connecting = model(&state("connecting", "tun", true, true), "zh-CN");
        assert_eq!((connecting.toggle.label, connecting.toggle.enabled), ("连接中…", false));
        let en = model(&state("on", "tun", true, true), "en");
        assert_eq!(en.toggle.label, "Disconnect");
        assert_eq!(model(&state("off", "tun", true, true), "en").toggle.label, "Connect");
    }

    #[test]
    fn connect_disabled_without_usable_nodes() {
        assert!(!model(&state("off", "tun", true, false), "zh-CN").toggle.enabled);
        assert!(!model(&state("off", "tun", true, false), "zh-CN").toggle.enabled);
        assert!(model(&state("off", "tun", true, true), "zh-CN").toggle.enabled);
    }

    #[test]
    fn takeover_and_routing_are_exclusive_checks() {
        let m = model(&state("on", "proxy", false, true), "zh-CN");
        assert_eq!(m.takeover_label, "接管方式");
        assert_eq!(m.modes.iter().map(|i| i.label).collect::<Vec<_>>(), ["虚拟网卡", "仅系统代理", "两者都开"]);
        assert_eq!(m.modes.iter().map(|i| i.checked).collect::<Vec<_>>(), [Some(false), Some(true), Some(false)]);
        assert_eq!(m.routing_label, "分流");
        assert_eq!(
            m.routes.iter().map(|i| (i.label, i.checked)).collect::<Vec<_>>(),
            [("国内直连", Some(false)), ("全局模式", Some(true))]
        );
        let en = model(&state("off", "both", true, true), "en");
        assert_eq!(en.modes.iter().map(|i| i.label).collect::<Vec<_>>(), ["TUN", "Proxy Only", "Both"]);
        assert_eq!(en.modes[2].checked, Some(true));
        assert_eq!(en.routes[0].checked, Some(true));
        assert_eq!((en.open.label, en.quit.label), ("Open ofVPN", "Quit (Disconnect)"));
    }

    #[test]
    fn switches_disabled_while_connecting_and_tun_disabled_with_lan_sharing() {
        let m = model(&state("connecting", "both", true, true), "zh-CN");
        assert!(m.modes.iter().all(|i| !i.enabled));
        assert!(m.routes.iter().all(|i| !i.enabled));
        let mut s = state("on", "both", true, true);
        s.allow_lan = true;
        let m = model(&s, "zh-CN");
        assert!(!m.modes[0].enabled);
        assert!(m.modes[1].enabled && m.modes[2].enabled);
        assert!(mode_patch(&s, "tun").is_none());
    }

    #[test]
    fn existing_show_and_quit_entries_are_kept() {
        let m = model(&state("off", "tun", true, false), "zh-CN");
        assert_eq!((m.open.id, m.open.label, m.open.enabled), ("open", "打开 ofVPN", true));
        assert_eq!((m.quit.id, m.quit.label, m.quit.enabled), ("quit", "退出（断开连接）", true));
    }

    #[test]
    fn actions_map_menu_ids_to_backend_calls() {
        assert_eq!(action_for(ID_TOGGLE, "off"), Some(Action::Connect));
        assert_eq!(action_for(ID_TOGGLE, "down"), Some(Action::Disconnect));
        assert_eq!(action_for(ID_TOGGLE, "on"), Some(Action::Disconnect));
        assert_eq!(action_for(ID_MODE_PROXY, "off"), Some(Action::ConfirmProxyOnly));
        assert_eq!(action_for(ID_MODE_TUN, "off"), Some(Action::SetMode("tun")));
        assert_eq!(action_for(ID_MODE_BOTH, "off"), Some(Action::SetMode("both")));
        assert_eq!(action_for(ID_ROUTE_GLOBAL, "off"), Some(Action::SetCnDirect(false)));
        assert_eq!(action_for(ID_OPEN, "off"), Some(Action::Open));
        assert_eq!(action_for(ID_QUIT, "off"), Some(Action::Quit));
        assert_eq!(action_for("nope", "off"), None);
    }

    #[test]
    fn tray_proxy_only_asks_for_confirmation_unless_already_active() {
        assert!(proxy_only_needs_confirm(&state("off", "tun", true, true)));
        assert!(proxy_only_needs_confirm(&state("on", "both", true, true)));
        assert!(!proxy_only_needs_confirm(&state("on", "proxy", true, true)));
        let mut lan = state("off", "both", true, true);
        lan.allow_lan = true;
        assert!(proxy_only_needs_confirm(&lan));
    }

    #[test]
    fn cn_direct_patch_keeps_rules_and_groups() {
        let mut s = state("off", "tun", true, true);
        s.routing["rules"] = json!([{ "id": "r1" }]);
        s.routing["groups"] = json!([{ "id": "g1" }]);
        let p = cn_direct_patch(&s, false).expect("patch");
        assert_eq!(p["routing"]["cnDirect"], json!(false));
        assert_eq!(p["routing"]["rules"], json!([{ "id": "r1" }]));
        assert_eq!(p["routing"]["groups"], json!([{ "id": "g1" }]));
        assert!(cn_direct_patch(&s, true).is_none());
        assert_eq!(mode_patch(&s, "both"), Some(json!({ "traffic": { "mode": "both" } })));
        assert!(mode_patch(&s, "tun").is_none());
        assert!(mode_patch(&s, "bogus").is_none());
    }
}

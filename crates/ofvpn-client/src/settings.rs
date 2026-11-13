//! Non-secret, persisted app settings (`settings.json` in the app config dir). Secrets live in
//! the secret store (Credential Manager / DPAPI), never here.

use ofvpn_core::cfip::CfSelection;
use ofvpn_core::rules::Routing;
use ofvpn_core::traffic::{DnsSettings, TrafficSettings};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct IspSettings {
    pub enabled: bool,
    /// "socks" | "http"
    pub protocol: String,
    pub server: String,
    pub port: u16,
    pub username: String,
}

impl Default for IspSettings {
    fn default() -> Self {
        IspSettings {
            enabled: false,
            protocol: "socks".into(),
            server: String::new(),
            port: 1080,
            username: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CfIp {
    pub ip: String,
    pub ms: f64,
    pub mbps: Option<f64>,
}

/// A subscription source. `id == "own"` is ofVPN's own subscription (always first, the only one
/// eligible for ISP exit / CF optimized IPs / upload). Other sources are third-party.
/// The URL (or inline link list) is a secret and lives in the secret store, not here.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct SourceMeta {
    pub id: String,
    pub name: String,
    /// "url" (refreshable) | "inline" (pasted link list / YAML)
    pub origin: String,
    /// "links" | "clash" | "ofvpn"
    pub format: String,
    /// Disabled sources contribute no nodes.
    pub enabled: bool,
    /// Third-party only: nodes may join automatic selection. Own source: always true.
    pub in_auto: bool,
    /// Third-party only: user allowed nodes that skip certificate verification (manual use only).
    pub allow_insecure: bool,
    pub updated_at: Option<u64>,
    pub node_count: usize,
    pub skipped: usize,
    /// distinct labels of skipped entries (e.g. "WireGuard"), for display only
    pub skipped_labels: Vec<String>,
    pub userinfo: Option<ofvpn_core::subscription::UserInfo>,
    pub last_error: Option<String>,
}

impl Default for SourceMeta {
    fn default() -> Self {
        SourceMeta {
            id: String::new(),
            name: String::new(),
            origin: "url".into(),
            format: "links".into(),
            enabled: true,
            in_auto: false,
            allow_insecure: false,
            updated_at: None,
            node_count: 0,
            skipped: 0,
            skipped_labels: Vec::new(),
            userinfo: None,
            last_error: None,
        }
    }
}

pub const OWN: &str = "own";

impl SourceMeta {
    pub fn is_own(&self) -> bool {
        self.id == OWN
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub theme: String,
    /// "win11" | "classic" — window / control language; default Windows 11. User can switch until a style is confirmed.
    #[serde(default = "default_ui_style")]
    pub ui_style: String,
    /// Upload optimized IPs to the subscription service. Default OFF.
    pub sync_sub: bool,
    /// "off" | "daily" | "weekly"
    pub schedule: String,
    pub autostart: bool,
    pub isp: IspSettings,
    /// "auto" | "none" | "only"
    pub cf_mode: String,
    pub cf_names: Vec<String>,
    pub cf_ips: Vec<CfIp>,
    pub prev_cf_ips: Vec<CfIp>,
    pub cf_tested_at: Option<u64>,
    /// sing-box version the config is generated for (gates Hysteria2 pinning). Always forced to
    /// ofvpn_core::PINNED_SING_BOX_VERSION (1.14.4) on load; not user-changeable.
    pub core_version: String,
    /// Selected node tag; None = automatic (urltest).
    pub selected: Option<String>,
    /// Own source first, then third-party sources in insertion order.
    pub sources: Vec<SourceMeta>,
    /// Set after the user dismissed / acted on a clipboard prompt for this content hash.
    pub clipboard_seen: Option<String>,
    /// User routing rules + the 国内直连 switch (P0-1). Only ever set by the user; rules shipped
    /// with subscriptions are never merged in.
    pub routing: Routing,
    /// Takeover mode (TUN / system proxy / both) and the loopback proxy port (P0-2).
    pub traffic: TrafficSettings,
    /// DNS policy: remote / CN resolver presets, fake IP, hijack (P0-2). Presets only.
    pub dns: DnsSettings,
}

fn default_ui_style() -> String { "win11".into() }

impl Default for Settings {
    fn default() -> Self {
        Settings {
            theme: "system".into(),
            ui_style: "win11".into(),
            sync_sub: false,
            schedule: "weekly".into(),
            autostart: false,
            isp: IspSettings::default(),
            cf_mode: "auto".into(),
            cf_names: Vec::new(),
            cf_ips: Vec::new(),
            prev_cf_ips: Vec::new(),
            cf_tested_at: None,
            core_version: ofvpn_core::PINNED_SING_BOX_VERSION.into(),
            selected: None,
            sources: Vec::new(),
            clipboard_seen: None,
            routing: Routing::default(),
            traffic: TrafficSettings::default(),
            dns: DnsSettings::default(),
        }
    }
}

/// Fields the UI may change through `set_settings`.
const PATCHABLE: &[&str] =
    &["theme", "uiStyle", "syncSub", "schedule", "autostart", "cfMode", "cfNames", "routing", "traffic", "dns"];

impl Settings {
    pub fn load(path: &Path) -> Settings {
        let mut raw: Value = std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        // An invalid takeover / DNS section (hand-edited, newer version) falls back to the safe
        // defaults (TUN, hijack on) instead of resetting every other setting.
        if let Some(o) = raw.as_object_mut() {
            let bad_traffic = o.get("traffic").is_some_and(|t| {
                serde_json::from_value::<TrafficSettings>(t.clone()).map_or(true, |t| ofvpn_core::traffic::validate_traffic(&t).is_err())
            });
            if bad_traffic {
                o.remove("traffic");
            }
            let bad_dns = o.get("dns").is_some_and(|d| {
                serde_json::from_value::<DnsSettings>(d.clone()).map_or(true, |d| ofvpn_core::traffic::validate_dns(&d).is_err())
            });
            if bad_dns {
                o.remove("dns");
            }
        }
        let mut s: Settings = serde_json::from_value(raw).unwrap_or_default();
        // The core is pinned at build time (scripts/assets.lock, verified by the service); the
        // config is always generated for exactly that version, whatever an old settings file says.
        s.core_version = ofvpn_core::PINNED_SING_BOX_VERSION.into();
        if s.ui_style != "classic" && s.ui_style != "win11" {
            s.ui_style = "win11".into();
        }
        s
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(tmp, path)
    }

    pub fn cf_selection(&self) -> CfSelection {
        match self.cf_mode.as_str() {
            "none" => CfSelection::None,
            "only" => CfSelection::Only(self.cf_names.clone()),
            _ => CfSelection::Auto,
        }
    }

    /// Applies a partial JSON patch restricted to [`PATCHABLE`] keys, with validation.
    pub fn patched(&self, patch: &Value) -> Result<Settings, String> {
        let obj = patch.as_object().ok_or("patch must be an object")?;
        let mut cur = serde_json::to_value(self).map_err(|e| e.to_string())?;
        for (k, v) in obj {
            if !PATCHABLE.contains(&k.as_str()) {
                return Err(format!("setting {k} is not patchable"));
            }
            cur[k] = v.clone();
        }
        let s: Settings = serde_json::from_value(cur).map_err(|e| e.to_string())?;
        if !["system", "light", "dark"].contains(&s.theme.as_str()) {
            return Err("bad theme".into());
        }
        if !["win11", "classic"].contains(&s.ui_style.as_str()) {
            return Err("bad uiStyle".into());
        }
        if !["off", "daily", "weekly"].contains(&s.schedule.as_str()) {
            return Err("bad schedule".into());
        }
        if !["auto", "none", "only"].contains(&s.cf_mode.as_str()) {
            return Err("bad cfMode".into());
        }
        if ofvpn_core::version::CoreVersion::parse(&s.core_version).is_none() {
            return Err("bad coreVersion".into());
        }
        let mut s = s;
        // whole table validated and stored normalized (lowercase domains, canonical CIDRs, ...)
        s.routing = ofvpn_core::rules::validate(&s.routing)?;
        ofvpn_core::traffic::validate_traffic(&s.traffic)?;
        ofvpn_core::traffic::validate_dns(&s.dns)?;
        Ok(s)
    }

    pub fn source(&self, id: &str) -> Option<&SourceMeta> {
        self.sources.iter().find(|x| x.id == id)
    }

    pub fn source_mut(&mut self, id: &str) -> Option<&mut SourceMeta> {
        self.sources.iter_mut().find(|x| x.id == id)
    }

    /// Inserts or replaces a source, keeping the own source first.
    pub fn upsert_source(&mut self, m: SourceMeta) {
        match self.sources.iter_mut().find(|x| x.id == m.id) {
            Some(x) => *x = m,
            None => self.sources.push(m),
        }
        self.sources.sort_by_key(|x| !x.is_own());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_and_patch() {
        let s = Settings::default();
        assert!(!s.sync_sub, "sync to subscription must default to OFF");
        assert!(!s.isp.enabled);
        let p = s.patched(&json!({"syncSub": true, "theme": "dark"})).unwrap();
        assert!(p.sync_sub);
        assert_eq!(s.ui_style, "win11");
        let p2 = s.patched(&json!({"uiStyle": "classic"})).unwrap();
        assert_eq!(p2.ui_style, "classic");
        assert!(s.patched(&json!({"cfIps": []})).is_err());
        assert!(s.patched(&json!({"theme": "neon"})).is_err());
        assert!(s.patched(&json!({"uiStyle": "fluent"})).is_err());
        assert!(s.patched(&json!({"sources": []})).is_err());
        // routing: normalized on save, leaking / malformed tables refused with a readable error
        let p3 = s
            .patched(&json!({"routing": {"cnDirect": false, "rules": [
                {"id": "r1", "kind": "domainSuffix", "value": "*.Corp.Example", "action": "direct"}
            ]}}))
            .unwrap();
        assert!(!p3.routing.cn_direct);
        assert_eq!(p3.routing.rules[0].value, "corp.example");
        assert!(p3.routing.rules[0].enabled);
        let e = s
            .patched(&json!({"routing": {"rules": [{"id": "r1", "kind": "ipCidr", "value": "0.0.0.0/0", "action": "direct"}]}}))
            .unwrap_err();
        assert!(e.contains("第 1 条"), "{e}");
        assert!(s.patched(&json!({"routing": {"rules": [{"id": "r1", "kind": "regex", "value": "x", "action": "direct"}]}})).is_err());
        assert!(Settings::default().routing.cn_direct, "国内直连 defaults on");
        let no_style: Settings = serde_json::from_value(json!({"theme": "dark"})).unwrap();
        assert_eq!(no_style.ui_style, "win11");
    }

    #[test]
    fn traffic_and_dns_settings() {
        use ofvpn_core::traffic::Mode;
        let s = Settings::default();
        assert_eq!(s.traffic.mode, Mode::Tun, "TUN by default");
        assert!(s.dns.hijack && s.dns.fakeip);
        let p = s.patched(&json!({"traffic": {"mode": "proxy", "proxyPort": 20808}})).unwrap();
        assert_eq!(p.traffic.mode, Mode::Proxy);
        assert_eq!(p.traffic.proxy_port, 20808);
        assert!(s.patched(&json!({"traffic": {"mode": "proxy", "proxyPort": 80}})).is_err());
        assert!(s.patched(&json!({"traffic": {"mode": "off"}})).is_err());
        let p = s.patched(&json!({"dns": {"remote": "google", "cn": "dnspod", "fakeip": false, "hijack": false}})).unwrap();
        assert_eq!((p.dns.remote.as_str(), p.dns.cn.as_str(), p.dns.fakeip, p.dns.hijack), ("google", "dnspod", false, false));
        assert!(s.patched(&json!({"dns": {"remote": "9.9.9.11"}})).is_err(), "presets only");
        assert!(s.patched(&json!({"dns": {"remote": "alidns"}})).is_err(), "a CN resolver can't be the remote one");
        // a broken section on disk falls back to the defaults, the rest is kept
        let d = std::env::temp_dir().join(format!("ofvpn-settings-p02-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("settings.json");
        std::fs::write(&f, r#"{"theme":"dark","traffic":{"mode":"wfp"},"dns":{"remote":"1.2.3.4","cn":"alidns"}}"#).unwrap();
        let l = Settings::load(&f);
        assert_eq!(l.theme, "dark");
        assert_eq!(l.traffic, TrafficSettings::default());
        assert_eq!(l.dns, DnsSettings::default());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn own_source_first() {
        let mut s = Settings::default();
        s.upsert_source(SourceMeta { id: "t1".into(), ..Default::default() });
        s.upsert_source(SourceMeta { id: OWN.into(), ..Default::default() });
        assert_eq!(s.sources[0].id, OWN);
        assert_eq!(s.sources.len(), 2);
    }
}

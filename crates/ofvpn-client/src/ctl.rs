//! UI-framework-independent controller: owns settings, sources, nodes, the connection and the
//! speed test, and talks to the elevated core service over IPC. `src-tauri` wraps it in
//! commands and forwards [`EventSink`] events to the webview.
//!
//! Policy recap (docs/DESIGN.md "Third-party subscriptions"):
//! * own source (`id == "own"`) first; fetched with `?fmt=ofvpn` (Hy2 SPKI pins);
//! * third-party sources: share links or Clash/mihomo YAML only; nodes only (rules/DNS/scripts
//!   ignored); not in auto unless opted in; insecure nodes skipped unless allowed per source and
//!   then manual-only; no ISP exit / CF optimized IPs / upload;
//! * secrets (source URLs / inline bodies, upload key, ISP password, clash secret) live in the
//!   secret store; nothing secret is logged or put in settings.json.

use crate::nodepin;
use crate::platform;
use crate::settings::{CfIp, IspSettings, Settings, SourceMeta, OWN};
use crate::stats::{Failover, Stats};
use ofvpn_core::cfip::{self, SpeedtestOptions};
use ofvpn_core::clash::ClashClient;
use ofvpn_core::ipc::{self, CoreStatus, Request, Response};
use ofvpn_core::secrets::{keys, Secret, SecretStore};
use ofvpn_core::singbox::{generate, GenOptions, IspExit, TAG_AUTO, TAG_PROXY};
use ofvpn_core::subscription::{self, Format, ParseReport, UserInfo};
use ofvpn_core::version::CoreVersion;
use ofvpn_core::{geo, Node};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn uniq_labels(v: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for x in v {
        if !out.contains(x) {
            out.push(x.clone());
        }
    }
    out.truncate(8);
    out
}

pub fn now_s() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

// ───────────────────────────── outward types ─────────────────────────────

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToastMsg {
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// "ok" | "warn" | "bad"
    pub tone: String,
}

pub trait EventSink: Send + Sync + 'static {
    fn state(&self, s: &AppState);
    fn toast(&self, t: &ToastMsg);
    /// bytes per second
    fn traffic(&self, up: u64, down: u64);
}

/// Abstraction over the elevated service (real: named pipe + UAC install; tests: fake).
pub trait CoreBackend: Send + Sync + 'static {
    fn call(&self, req: &Request) -> Result<Response, String>;
    /// Install / repair the service (Windows: UAC prompt). Blocking.
    fn install(&self) -> Result<(), String>;
}

pub struct IpcBackend {
    pub install_dir: PathBuf,
}

impl CoreBackend for IpcBackend {
    fn call(&self, req: &Request) -> Result<Response, String> {
        ipc::call(req).map_err(|e| e.to_string())
    }
    fn install(&self) -> Result<(), String> {
        platform::install_service(&self.install_dir)
    }
}

pub struct Paths {
    /// %APPDATA%\ofVPN (settings.json, stats.json, DPAPI cache)
    pub config_dir: PathBuf,
    /// install dir: sing-box.exe, ofvpn-service.exe, rules\
    pub install_dir: PathBuf,
    /// this executable (route bypass for the UI's own Cloudflare speed test)
    pub app_exe: PathBuf,
}

pub struct Secrets {
    /// small secrets: Credential Manager on Windows
    pub small: Box<dyn SecretStore + Send + Sync>,
    /// large blobs (cached subscription bodies): DPAPI file on Windows
    pub big: Box<dyn SecretStore + Send + Sync>,
}

fn key_url(id: &str) -> String {
    format!("source.{id}.url")
}
fn key_body(id: &str) -> String {
    format!("source.{id}.body")
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UiNode {
    pub id: String,
    pub name: String,
    pub city: String,
    pub group: String,
    pub proto: String,
    pub ms: Option<u32>,
    pub geo: [f64; 2],
    pub src: String,
    pub insecure: bool,
    /// insecure and the source did not allow it, or a pin unsupported by this core, etc.
    pub skipped: bool,
    pub skip_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UiSource {
    pub id: String,
    pub name: String,
    pub own: bool,
    /// "自建订阅" | "Clash YAML" | "分享链接"
    pub format: String,
    /// URL with the token part masked; None for pasted content
    pub masked: Option<String>,
    pub origin: String,
    pub count: usize,
    pub skipped: usize,
    pub skipped_labels: Vec<String>,
    pub updated_at: Option<u64>,
    pub userinfo: Option<UserInfo>,
    pub enabled: bool,
    pub auto: bool,
    pub allow_insecure: bool,
    pub insecure_count: usize,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppState {
    pub conn: String,
    pub since: Option<u64>,
    pub selected: Option<String>,
    pub active: Option<String>,
    pub exit_ip: Option<String>,
    pub nodes: Vec<UiNode>,
    pub sources: Vec<UiSource>,
    pub test: String,
    pub tested: Vec<String>,
    pub cf_ips: Vec<CfIp>,
    pub prev_cf_ips: Vec<CfIp>,
    pub cf_tested_at: Option<u64>,
    pub settings: Value,
    pub isp: IspSettings,
    pub isp_has_password: bool,
    pub has_upload_key: bool,
    pub service: String,
    /// Connected (or down) but the service's kill switch is not armed / the service is gone.
    pub protection_lost: bool,
    pub core_version: String,
    pub pinned_core_version: String,
    pub app_version: String,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Preview {
    /// "订阅地址" | "Clash YAML" | "分享链接" | "无法识别"
    pub format: String,
    pub ok: usize,
    pub protos: Vec<(String, usize)>,
    pub skipped: Vec<String>,
    pub insecure: usize,
    pub ignored: Vec<String>,
    pub error: Option<String>,
    pub suggested_name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClipOffer {
    /// "url" | "links" | "clash"
    pub kind: String,
    /// display-safe hint (host only, or "N 条链接")
    pub hint: String,
}

// ───────────────────────────── internals ─────────────────────────────

#[derive(Default)]
struct Inner {
    settings: Settings,
    /// per source id: parsed nodes (source field set)
    parsed: BTreeMap<String, Vec<Node>>,
    masked: HashMap<String, String>,
    conn: String,
    since: Option<u64>,
    active: Option<String>,
    exit_ip: Option<String>,
    delays: HashMap<String, u32>,
    test: String,
    tested: Vec<String>,
    service: String,
    protection_lost: bool,
    gen: u64,
    clash: Option<Arc<ClashClient>>,
    stats: Stats,
    clip_offer: Option<String>,
    last_cfg_warnings: Vec<String>,
    pins: nodepin::Pins,
}

#[derive(Clone)]
pub struct Ctl {
    inner: Arc<Mutex<Inner>>,
    sink: Arc<dyn EventSink>,
    backend: Arc<dyn CoreBackend>,
    secrets: Arc<Secrets>,
    paths: Arc<Paths>,
    /// Node name → IP through foreign DoH ([`nodepin::resolve_doh`]); no network in unit tests.
    pin_resolver: PinResolver,
}

pub type PinResolver = Arc<dyn Fn(&str) -> Option<std::net::IpAddr> + Send + Sync>;

fn mask_url(u: &str) -> String {
    match url::Url::parse(u) {
        Ok(p) => {
            let first = p.path_segments().and_then(|mut s| s.next()).filter(|s| !s.is_empty());
            match first {
                Some(f) => format!("{}://{}/{}/••••••••", p.scheme(), p.host_str().unwrap_or(""), f),
                None => format!("{}://{}/••••••••", p.scheme(), p.host_str().unwrap_or("")),
            }
        }
        Err(_) => "••••••••".into(),
    }
}

fn format_label(own: bool, f: &str) -> String {
    if own {
        "自建订阅".into()
    } else if f == "clash" {
        "Clash YAML".into()
    } else {
        "分享链接".into()
    }
}

fn fmt_key(f: Format) -> &'static str {
    match f {
        Format::Clash => "clash",
        Format::Links => "links",
    }
}

fn hash_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.trim().as_bytes()))
}

/// Classifies pasted / clipboard text without retaining it.
fn classify(text: &str) -> Option<ClipOffer> {
    let t = text.trim();
    if t.is_empty() || t.len() > 2 * 1024 * 1024 {
        return None;
    }
    if !t.contains('\n') && (t.starts_with("https://") || t.starts_with("http://")) {
        let host = url::Url::parse(t).ok()?.host_str()?.to_string();
        return Some(ClipOffer { kind: "url".into(), hint: host });
    }
    if subscription::detect_format(t) == Format::Clash {
        return Some(ClipOffer { kind: "clash".into(), hint: "Clash YAML".into() });
    }
    let n = t
        .split_whitespace()
        .filter(|l| {
            ["vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://"]
                .iter()
                .any(|p| l.starts_with(p))
        })
        .count();
    (n > 0).then(|| ClipOffer { kind: "links".into(), hint: format!("{n} 条分享链接") })
}

fn build_preview(fmt: Option<Format>, r: &ParseReport, is_url: bool) -> Preview {
    let mut protos: BTreeMap<String, usize> = BTreeMap::new();
    for n in &r.nodes {
        *protos.entry(subscription::proto_label(n.protocol())).or_default() += 1;
    }
    let ignored = r
        .ignored
        .iter()
        .map(|k| match k.as_str() {
            "rules" | "rule-providers" => "分流规则".to_string(),
            "dns" | "hosts" => "DNS".to_string(),
            "script" => "脚本".to_string(),
            "proxy-groups" | "proxy-providers" => "策略组".to_string(),
            o => o.to_string(),
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    Preview {
        format: match (is_url, fmt) {
            (true, _) => "订阅地址".into(),
            (false, Some(Format::Clash)) => "Clash YAML".into(),
            (false, Some(Format::Links)) => "分享链接".into(),
            (false, None) => "无法识别".into(),
        },
        ok: r.nodes.len(),
        protos: protos.into_iter().collect(),
        skipped: r.skipped.clone(),
        insecure: r.nodes.iter().filter(|n| n.is_insecure()).count(),
        ignored,
        error: None,
        suggested_name: None,
    }
}

impl Ctl {
    pub fn new(paths: Paths, secrets: Secrets, backend: Arc<dyn CoreBackend>, sink: Arc<dyn EventSink>) -> Ctl {
        let settings = Settings::load(&paths.config_dir.join("settings.json"));
        let stats = Stats::load(&paths.config_dir.join("stats.json"));
        let ctl = Ctl {
            inner: Arc::new(Mutex::new(Inner {
                settings,
                stats,
                conn: "off".into(),
                test: "idle".into(),
                service: "unknown".into(),
                ..Default::default()
            })),
            sink,
            backend,
            secrets: Arc::new(secrets),
            paths: Arc::new(paths),
            pin_resolver: if cfg!(test) { Arc::new(|_: &str| None) } else { Arc::new(nodepin::resolve_doh) },
        };
        ctl.load_cached();
        ctl
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn save_settings(&self, s: &Settings) {
        if let Err(e) = s.save(&self.paths.config_dir.join("settings.json")) {
            log::warn!("settings save failed: {}", e.kind());
        }
    }

    fn toast(&self, title: &str, desc: Option<String>, tone: &str) {
        self.sink.toast(&ToastMsg { title: title.into(), description: desc, tone: tone.into() });
    }

    fn emit(&self) {
        let s = self.state();
        self.sink.state(&s);
    }

    /// Re-parses cached bodies (no network) — startup and after settings changes.
    fn load_cached(&self) {
        let metas = self.lock().settings.sources.clone();
        let mut parsed = BTreeMap::new();
        let mut masked = HashMap::new();
        for m in &metas {
            if let Ok(Some(body)) = self.secrets.big.get(&key_body(&m.id)) {
                if let Ok((_, mut r)) = subscription::parse_any(body.expose()) {
                    r.nodes.iter_mut().for_each(|n| n.source = if m.is_own() { String::new() } else { m.id.clone() });
                    parsed.insert(m.id.clone(), r.nodes);
                }
            }
            if m.origin == "url" {
                if let Ok(Some(u)) = self.secrets.small.get(&key_url(&m.id)) {
                    masked.insert(m.id.clone(), mask_url(u.expose()));
                }
            }
        }
        let pins: nodepin::Pins = self
            .secrets
            .big
            .get(keys::NODE_IPS)
            .ok()
            .flatten()
            .and_then(|s| serde_json::from_str(s.expose()).ok())
            .unwrap_or_default();
        let mut g = self.lock();
        g.parsed = parsed;
        g.masked = masked;
        g.pins = pins;
    }

    #[cfg(test)]
    pub(crate) fn set_pin_resolver(&mut self, r: PinResolver) {
        self.pin_resolver = r;
    }

    /// Node server names (all sources, also disabled ones), lower case, without IP literals.
    fn node_hosts(g: &Inner) -> Vec<String> {
        let mut hs: Vec<String> = g
            .parsed
            .values()
            .flatten()
            .map(|n| n.server.to_ascii_lowercase())
            .filter(|h| h.parse::<std::net::IpAddr>().is_err())
            .collect();
        hs.sort();
        hs.dedup();
        hs
    }

    /// Re-resolves every node name through foreign DoH and stores the pins. Returns whether the
    /// usable pins changed (caller reapplies a running connection).
    fn repin(&self) -> bool {
        let (hosts, before) = {
            let g = self.lock();
            (Self::node_hosts(&g), nodepin::usable(&g.pins, now_s()))
        };
        let fresh = nodepin::resolve_all(&hosts, &*self.pin_resolver);
        let pins = {
            let mut g = self.lock();
            g.pins = nodepin::merge(&g.pins, &hosts, &fresh, now_s());
            g.pins.clone()
        };
        let body = serde_json::to_string(&pins).unwrap_or_default();
        if let Err(e) = self.secrets.big.set(keys::NODE_IPS, &Secret::new(body)) {
            log::warn!("node pins not saved: {e}");
        }
        nodepin::usable(&pins, now_s()) != before
    }

    /// Start-up: pins missing for some node or older than a day → re-pin in the background.
    fn spawn_repin_if_stale(&self) {
        let stale = {
            let g = self.lock();
            let now = now_s();
            Self::node_hosts(&g)
                .iter()
                .any(|h| g.pins.get(h).is_none_or(|p| now.saturating_sub(p.at) >= nodepin::REFRESH_AFTER))
        };
        if stale {
            let me = self.clone();
            std::thread::spawn(move || {
                if me.repin() && matches!(me.lock().conn.as_str(), "on" | "down") {
                    me.reapply();
                }
            });
        }
    }

    // ── state ──

    fn all_nodes(g: &Inner) -> Vec<Node> {
        // own first, then third-party in settings order; unique tags across sources
        let mut out = Vec::new();
        for m in g.settings.sources.iter().filter(|m| m.enabled) {
            if let Some(ns) = g.parsed.get(&m.id) {
                out.extend(ns.iter().cloned());
            }
        }
        subscription::dedupe_names(&mut out);
        out
    }

    fn node_skip_reason(g: &Inner, n: &Node, core: &CoreVersion) -> Option<String> {
        let m = g.settings.sources.iter().find(|m| (m.is_own() && n.is_own()) || m.id == n.source)?;
        if let Some(why) = n.insecure_reason() {
            if n.is_own() || !m.allow_insecure {
                return Some(match why {
                    ofvpn_core::Insecure::SkipVerify => "不校验证书，已跳过".into(),
                    ofvpn_core::Insecure::Plaintext => "没有加密（VLESS 未启用 TLS/Reality），已跳过".into(),
                });
            }
        }
        if let ofvpn_core::NodeKind::Hysteria2 { certificate_sha256, public_key_sha256, .. } = &n.kind {
            if public_key_sha256.is_none() && certificate_sha256.is_some() && !core.supports_certificate_sha256() {
                return Some("证书指纹需要内核 1.15，已跳过".into());
            }
            if n.is_own() && public_key_sha256.is_none() && certificate_sha256.is_none() {
                return Some("缺少公钥锁定，已跳过".into());
            }
        }
        None
    }

    pub fn state(&self) -> AppState {
        let g = self.lock();
        let core =
            CoreVersion::parse(&g.settings.core_version).unwrap_or(CoreVersion { major: 1, minor: 14, patch: 4 });
        let nodes = Self::all_nodes(&g);
        let ui_nodes: Vec<UiNode> = nodes
            .iter()
            .map(|n| {
                let gg = geo::lookup(&n.name);
                // latency for CF base nodes = best of base + optimized copies
                let best = g
                    .delays
                    .iter()
                    .filter(|(k, v)| **v > 0 && (*k == &n.name || k.starts_with(&format!("{}-优选", n.name))))
                    .map(|(_, v)| *v)
                    .min();
                let reason = Self::node_skip_reason(&g, n, &core);
                UiNode {
                    id: n.name.clone(),
                    name: n.name.clone(),
                    city: gg.city.clone(),
                    group: n.group().into(),
                    proto: subscription::proto_label(n.protocol()),
                    ms: best,
                    geo: [gg.lon, gg.lat],
                    src: if n.is_own() { OWN.into() } else { n.source.clone() },
                    insecure: n.is_insecure(),
                    skipped: reason.is_some(),
                    skip_reason: reason,
                }
            })
            .collect();
        let sources = g
            .settings
            .sources
            .iter()
            .map(|m| UiSource {
                id: m.id.clone(),
                name: m.name.clone(),
                own: m.is_own(),
                format: format_label(m.is_own(), &m.format),
                masked: g.masked.get(&m.id).cloned(),
                origin: m.origin.clone(),
                count: m.node_count,
                skipped: m.skipped,
                skipped_labels: m.skipped_labels.clone(),
                updated_at: m.updated_at,
                userinfo: m.userinfo.clone(),
                enabled: m.enabled,
                auto: m.is_own() || m.in_auto,
                allow_insecure: m.allow_insecure,
                insecure_count: g.parsed.get(&m.id).map(|v| v.iter().filter(|n| n.is_insecure()).count()).unwrap_or(0),
                last_error: m.last_error.clone(),
            })
            .collect();
        let mut settings = serde_json::to_value(&g.settings).unwrap_or(Value::Null);
        if let Some(o) = settings.as_object_mut() {
            for k in ["sources", "cfIps", "prevCfIps", "isp", "clipboardSeen"] {
                o.remove(k);
            }
        }
        AppState {
            conn: g.conn.clone(),
            since: g.since,
            selected: g.settings.selected.clone(),
            active: g.active.clone(),
            exit_ip: g.exit_ip.clone(),
            nodes: ui_nodes,
            sources,
            test: g.test.clone(),
            tested: g.tested.clone(),
            cf_ips: g.settings.cf_ips.clone(),
            prev_cf_ips: g.settings.prev_cf_ips.clone(),
            cf_tested_at: g.settings.cf_tested_at,
            settings,
            isp: g.settings.isp.clone(),
            isp_has_password: self.secrets.small.get(keys::ISP_PASSWORD).ok().flatten().is_some(),
            has_upload_key: self.secrets.small.get(keys::UPLOAD_KEY).ok().flatten().is_some(),
            service: g.service.clone(),
            protection_lost: g.protection_lost,
            core_version: g.settings.core_version.clone(),
            pinned_core_version: ofvpn_core::PINNED_SING_BOX_VERSION.into(),
            app_version: env!("CARGO_PKG_VERSION").into(),
        }
    }

    pub fn stats(&self) -> Stats {
        self.lock().stats.clone()
    }

    // ── sources ──

    fn fetch_body(&self, id: &str, url: &str) -> Result<subscription::Fetched, String> {
        let u = if id == OWN {
            ofvpn_core::ofvpn_format::own_fetch_url(url).ok_or("订阅地址格式不对")?
        } else {
            url.to_string()
        };
        subscription::fetch(&Secret::new(u)).map_err(|e| e.to_string())
    }

    /// Parses (and for URLs fetches) without storing anything.
    pub fn preview(&self, input: &str, own: bool) -> Preview {
        let t = input.trim();
        if t.is_empty() {
            return Preview { format: "无法识别".into(), ..Default::default() };
        }
        let is_url = !t.contains('\n') && t.starts_with("https://");
        if !t.contains('\n') && t.starts_with("http://") {
            return Preview {
                format: "订阅地址".into(),
                error: Some("只支持 https 订阅地址".into()),
                ..Default::default()
            };
        }
        let body = if is_url {
            match self.fetch_body(if own { OWN } else { "" }, t) {
                Ok(f) => f.body,
                Err(e) => return Preview { format: "订阅地址".into(), error: Some(e), ..Default::default() },
            }
        } else {
            t.to_string()
        };
        match subscription::parse_any(&body) {
            Ok((f, r)) => {
                let mut p = build_preview(Some(f), &r, is_url);
                if is_url {
                    p.suggested_name = url::Url::parse(t).ok().and_then(|u| u.host_str().map(String::from));
                }
                p
            }
            Err(e) => Preview {
                format: if is_url { "订阅地址".into() } else { "无法识别".into() },
                error: Some(e.to_string()),
                ..Default::default()
            },
        }
    }

    /// Imports a subscription URL, share-link list or Clash YAML. `own` = our subscription.
    pub fn import(&self, input: &str, own: bool, name: Option<String>) -> Result<Preview, String> {
        let t = input.trim().to_string();
        if t.is_empty() {
            return Err("内容为空".into());
        }
        let is_url = !t.contains('\n') && t.starts_with("https://");
        if !t.contains('\n') && t.starts_with("http://") {
            return Err("只支持 https 订阅地址".into());
        }
        if own && !is_url {
            return Err("自己的订阅需要填订阅地址".into());
        }
        let id = if own { OWN.to_string() } else { format!("s{}", hex::encode(rand::random::<[u8; 4]>())) };
        let (body, userinfo) = if is_url {
            let f = self.fetch_body(&id, &t)?;
            (f.body, f.userinfo)
        } else {
            (t.clone(), None)
        };
        let (fmt, mut r) = subscription::parse_any(&body).map_err(|e| e.to_string())?;
        if r.nodes.is_empty() {
            return Err(format!("没有可用节点（跳过 {} 个）", r.skipped.len()));
        }
        r.nodes.iter_mut().for_each(|n| n.source = if own { String::new() } else { id.clone() });
        let preview = build_preview(Some(fmt), &r, is_url);
        if is_url {
            self.secrets.small.set(&key_url(&id), &Secret::new(t.clone())).map_err(|e| e.to_string())?;
        }
        self.secrets.big.set(&key_body(&id), &Secret::new(body)).map_err(|e| e.to_string())?;
        let default_name = if own {
            "ofVPN 自建".to_string()
        } else if is_url {
            url::Url::parse(&t).ok().and_then(|u| u.host_str().map(String::from)).unwrap_or_else(|| "新订阅".into())
        } else {
            "导入的节点".into()
        };
        let meta = SourceMeta {
            id: id.clone(),
            name: name
                .filter(|n| !n.trim().is_empty())
                .map(|n| n.trim().chars().take(40).collect())
                .unwrap_or(default_name),
            origin: if is_url { "url".into() } else { "inline".into() },
            format: fmt_key(fmt).into(),
            enabled: true,
            in_auto: false,
            allow_insecure: false,
            updated_at: Some(now_s()),
            node_count: r.nodes.len(),
            skipped: r.skipped.len(),
            skipped_labels: uniq_labels(&r.skipped),
            userinfo,
            last_error: None,
        };
        let settings = {
            let mut g = self.lock();
            let keep = g.settings.source(&id).cloned();
            let mut meta = meta;
            if let Some(k) = keep {
                meta.in_auto = k.in_auto;
                meta.allow_insecure = k.allow_insecure;
                meta.enabled = k.enabled;
            }
            g.settings.upsert_source(meta);
            g.parsed.insert(id.clone(), r.nodes);
            if is_url {
                g.masked.insert(id.clone(), mask_url(&t));
            }
            g.settings.clone()
        };
        self.save_settings(&settings);
        self.repin();
        self.after_sources_changed();
        Ok(preview)
    }

    pub fn refresh(&self, id: Option<String>) -> Result<(), String> {
        let ids: Vec<String> = {
            let g = self.lock();
            g.settings
                .sources
                .iter()
                .filter(|m| m.origin == "url" && id.as_ref().is_none_or(|x| x == &m.id))
                .map(|m| m.id.clone())
                .collect()
        };
        let mut errors = Vec::new();
        for sid in ids {
            let url = match self.secrets.small.get(&key_url(&sid)) {
                Ok(Some(u)) => u,
                _ => continue,
            };
            let res = self.fetch_body(&sid, url.expose()).and_then(|f| {
                let (fmt, mut r) = subscription::parse_any(&f.body).map_err(|e| e.to_string())?;
                if r.nodes.is_empty() {
                    return Err("订阅里没有可用节点，保留旧节点".to_string());
                }
                r.nodes.iter_mut().for_each(|n| n.source = if sid == OWN { String::new() } else { sid.clone() });
                self.secrets.big.set(&key_body(&sid), &Secret::new(f.body)).map_err(|e| e.to_string())?;
                Ok((fmt, r, f.userinfo))
            });
            let settings = {
                let mut g = self.lock();
                match res {
                    Ok((fmt, r, ui)) => {
                        if let Some(m) = g.settings.source_mut(&sid) {
                            m.format = fmt_key(fmt).into();
                            m.node_count = r.nodes.len();
                            m.skipped = r.skipped.len();
                            m.skipped_labels = uniq_labels(&r.skipped);
                            m.updated_at = Some(now_s());
                            m.userinfo = ui.or(m.userinfo.take());
                            m.last_error = None;
                        }
                        g.parsed.insert(sid.clone(), r.nodes);
                    }
                    Err(e) => {
                        if let Some(m) = g.settings.source_mut(&sid) {
                            m.last_error = Some(e.clone());
                        }
                        errors.push(e);
                    }
                }
                g.settings.clone()
            };
            self.save_settings(&settings);
        }
        self.repin();
        self.after_sources_changed();
        match errors.first() {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        }
    }

    pub fn remove_source(&self, id: &str) -> Result<(), String> {
        let _ = self.secrets.small.delete(&key_url(id));
        let _ = self.secrets.big.delete(&key_body(id));
        let settings = {
            let mut g = self.lock();
            g.settings.sources.retain(|m| m.id != id);
            g.parsed.remove(id);
            g.masked.remove(id);
            g.settings.clone()
        };
        self.save_settings(&settings);
        self.after_sources_changed();
        Ok(())
    }

    /// patch keys: name, enabled, auto, allowInsecure (the last two: third-party only).
    pub fn set_source(&self, id: &str, patch: &Value) -> Result<(), String> {
        let settings = {
            let mut g = self.lock();
            let m = g.settings.source_mut(id).ok_or("没有这个订阅")?;
            for (k, v) in patch.as_object().ok_or("patch must be an object")? {
                match (k.as_str(), v) {
                    ("name", Value::String(s)) if !s.trim().is_empty() => m.name = s.trim().chars().take(40).collect(),
                    ("enabled", Value::Bool(b)) => m.enabled = *b,
                    ("auto", Value::Bool(b)) if !m.is_own() => m.in_auto = *b,
                    ("allowInsecure", Value::Bool(b)) if !m.is_own() => m.allow_insecure = *b,
                    _ => return Err(format!("不能修改 {k}")),
                }
            }
            g.settings.clone()
        };
        self.save_settings(&settings);
        self.after_sources_changed();
        Ok(())
    }

    /// Own subscription only: the full URL for the 显示 button.
    pub fn reveal_own(&self) -> Result<String, String> {
        self.secrets
            .small
            .get(&key_url(OWN))
            .map_err(|e| e.to_string())?
            .map(|s| s.expose().to_string())
            .ok_or("没有订阅地址".into())
    }

    /// Third-party: copy the URL to the clipboard (never shown); cleared after 30 s if unchanged.
    pub fn copy_source_url(&self, id: &str) -> Result<(), String> {
        let u = self.secrets.small.get(&key_url(id)).map_err(|e| e.to_string())?.ok_or("没有订阅地址")?;
        let text = u.expose().to_string();
        platform::write_clipboard_text(&text)?;
        let h = hash_hex(&text);
        self.lock().settings.clipboard_seen = Some(h.clone()); // don't offer to re-import our own copy
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(30));
            if platform::read_clipboard_text().map(|c| hash_hex(&c)) == Some(h) {
                let _ = platform::write_clipboard_text("");
            }
        });
        Ok(())
    }

    fn after_sources_changed(&self) {
        let reapply = matches!(self.lock().conn.as_str(), "on" | "down");
        self.emit();
        if reapply {
            self.reapply();
        }
    }

    // ── clipboard prompt ──

    /// Called once per window focus. Reads the clipboard, never logs or returns its content.
    pub fn clipboard_check(&self) -> Option<ClipOffer> {
        let text = platform::read_clipboard_text()?;
        let h = hash_hex(&text);
        let offer = classify(&text)?;
        let mut g = self.lock();
        if g.settings.clipboard_seen.as_deref() == Some(h.as_str()) {
            return None;
        }
        // don't offer a subscription we already have
        if offer.kind == "url" {
            for m in g.settings.sources.iter().filter(|m| m.origin == "url") {
                if let Ok(Some(u)) = self.secrets.small.get(&key_url(&m.id)) {
                    if hash_hex(u.expose()) == h {
                        return None;
                    }
                }
            }
        }
        g.settings.clipboard_seen = Some(h.clone());
        g.clip_offer = Some(h);
        let s = g.settings.clone();
        drop(g);
        self.save_settings(&s);
        Some(offer)
    }

    /// "导入" on the prompt: returns the clipboard text to prefill the add dialog (only if it is
    /// still the content that was offered). Nothing is imported here.
    pub fn clipboard_take(&self) -> Option<String> {
        let want = self.lock().clip_offer.take()?;
        let text = platform::read_clipboard_text()?;
        (hash_hex(&text) == want).then_some(text)
    }

    pub fn clipboard_dismiss(&self) {
        self.lock().clip_offer = None;
    }

    // ── settings / secrets ──

    pub fn set_settings(&self, patch: &Value) -> Result<(), String> {
        let (old, new) = {
            let g = self.lock();
            (g.settings.clone(), g.settings.patched(patch)?)
        };
        if old.autostart != new.autostart {
            platform::set_autostart(new.autostart)?;
        }
        self.lock().settings = new.clone();
        self.save_settings(&new);
        let reapply =
            old.core_version != new.core_version || old.cf_mode != new.cf_mode || old.cf_names != new.cf_names;
        if reapply {
            self.after_sources_changed();
        } else {
            self.emit();
        }
        Ok(())
    }

    pub fn save_isp(&self, isp: IspSettings, password: Option<String>) -> Result<(), String> {
        if isp.enabled {
            if !["socks", "http"].contains(&isp.protocol.as_str()) {
                return Err("协议只能是 SOCKS5 或 HTTP".into());
            }
            if isp.server.trim().is_empty() || isp.port == 0 {
                return Err("请填写地址和端口".into());
            }
        }
        match password {
            Some(p) if p.is_empty() => {
                let _ = self.secrets.small.delete(keys::ISP_PASSWORD);
            }
            Some(p) => self.secrets.small.set(keys::ISP_PASSWORD, &Secret::new(p)).map_err(|e| e.to_string())?,
            None => {}
        }
        let s = {
            let mut g = self.lock();
            g.settings.isp =
                IspSettings { server: isp.server.trim().into(), username: isp.username.trim().into(), ..isp };
            g.settings.clone()
        };
        self.save_settings(&s);
        self.after_sources_changed();
        Ok(())
    }

    pub fn save_upload_key(&self, key: Option<String>) -> Result<(), String> {
        match key.map(|k| k.trim().to_string()) {
            None => {
                let _ = self.secrets.small.delete(keys::UPLOAD_KEY);
            }
            Some(k) if k.len() >= 32 && k.chars().all(|c| c.is_ascii_hexdigit()) => {
                self.secrets.small.set(keys::UPLOAD_KEY, &Secret::new(k)).map_err(|e| e.to_string())?
            }
            Some(_) => return Err("上传密钥应为至少 32 位十六进制".into()),
        }
        self.emit();
        Ok(())
    }

    /// 清除订阅令牌: removes the own subscription URL + cached nodes.
    pub fn clear_subscription(&self) -> Result<(), String> {
        self.remove_source(OWN)
    }

    /// 重置配置: settings back to defaults, keeping sources and secrets.
    pub fn reset_config(&self) -> Result<(), String> {
        let s = {
            let mut g = self.lock();
            let sources = std::mem::take(&mut g.settings.sources);
            g.settings = Settings { sources, ..Settings::default() };
            g.settings.clone()
        };
        let _ = platform::set_autostart(false);
        self.save_settings(&s);
        self.after_sources_changed();
        Ok(())
    }

    /// 清除本地数据: disconnect, delete every source, secret, setting and statistic.
    pub fn clear_local_data(&self) -> Result<(), String> {
        self.disconnect();
        let ids: Vec<String> = self.lock().settings.sources.iter().map(|m| m.id.clone()).collect();
        for id in ids {
            let _ = self.secrets.small.delete(&key_url(&id));
            let _ = self.secrets.big.delete(&key_body(&id));
        }
        for k in [keys::UPLOAD_KEY, keys::ISP_PASSWORD, keys::CLASH_SECRET, keys::SUBSCRIPTION_URL] {
            let _ = self.secrets.small.delete(k);
        }
        let _ = self.secrets.big.delete(keys::NODE_IPS);
        let _ = platform::set_autostart(false);
        {
            let mut g = self.lock();
            g.settings = Settings::default();
            g.parsed.clear();
            g.masked.clear();
            g.pins.clear();
            g.stats = Stats::default();
            g.delays.clear();
        }
        for f in ["settings.json", "stats.json"] {
            let _ = std::fs::remove_file(self.paths.config_dir.join(f));
        }
        self.emit();
        Ok(())
    }

    // ── config ──

    fn build_config(&self, listen: &str) -> Result<(Value, Vec<String>), String> {
        let g = self.lock();
        let core = CoreVersion::parse(&g.settings.core_version).ok_or("内核版本设置无效")?;
        let nodes = Self::all_nodes(&g);
        let (own, third): (Vec<Node>, Vec<Node>) = nodes.into_iter().partition(|n| n.is_own());
        let cf_ips: Vec<Ipv4Addr> = g.settings.cf_ips.iter().filter_map(|c| c.ip.parse().ok()).collect();
        let mut all = cfip::expand(&own, &g.settings.cf_selection(), &cf_ips);
        all.extend(third);
        let secret = self.secrets.small.clash_secret().map_err(|e| e.to_string())?;
        let mut o = GenOptions::new(core, secret, self.paths.install_dir.join("rules").to_string_lossy().into_owned());
        o.clash_listen = listen.into();
        let own_count = all.iter().filter(|n| n.is_own()).count();
        for m in g.settings.sources.iter().filter(|m| !m.is_own() && m.enabled) {
            // no own nodes at all → the user's third-party sources drive auto
            if m.in_auto || own_count == 0 {
                o.auto_sources.insert(m.id.clone());
            }
            if m.allow_insecure {
                o.insecure_sources.insert(m.id.clone());
            }
        }
        if g.settings.isp.enabled {
            let i = &g.settings.isp;
            o.isp_exit = Some(IspExit {
                enabled: true,
                protocol: i.protocol.clone(),
                server: i.server.clone(),
                port: i.port,
                username: Some(i.username.clone()).filter(|u| !u.is_empty()),
                password: self.secrets.small.get(keys::ISP_PASSWORD).ok().flatten(),
            });
        }
        // the UI's own Cloudflare speed test must measure the real path, not the tunnel
        let cidrs: Vec<String> = cfip::bundled_ranges().iter().map(|c| c.to_string()).collect();
        o.pinned_ips = nodepin::usable(&g.pins, now_s());
        o.pre_rules.push(json!({
            "process_path": [self.paths.app_exe.to_string_lossy()],
            "ip_cidr": cidrs,
            "port": [443],
            "outbound": "direct",
        }));
        drop(g);
        let gen = generate(&all, &o).map_err(|e| e.to_string())?;
        let v = ofvpn_core::killswitch::audit(&gen.config);
        if !v.is_empty() {
            return Err(format!("断网保护检查未通过：{}", v.join("; ")));
        }
        Ok((gen.config, gen.warnings))
    }

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).map(|a| a.port()).unwrap_or(9090)
    }

    // ── connection ──

    pub fn connect(&self) {
        {
            let mut g = self.lock();
            if g.conn == "connecting" {
                return;
            }
            g.conn = "connecting".into();
            g.gen += 1;
        }
        self.emit();
        let me = self.clone();
        std::thread::spawn(move || {
            if let Err(e) = me.start_core() {
                {
                    let mut g = me.lock();
                    g.conn = "off".into();
                    g.clash = None;
                }
                let _ = me.backend.call(&Request::Stop);
                me.toast("连接失败", Some(e), "bad");
                me.emit();
            }
        });
    }

    fn ensure_service(&self) -> Result<(), String> {
        if matches!(self.backend.call(&Request::Ping), Ok(Response::Pong { .. })) {
            self.lock().service = "ok".into();
            return Ok(());
        }
        self.lock().service = "missing".into();
        self.emit();
        self.backend.install()?;
        for _ in 0..20 {
            if matches!(self.backend.call(&Request::Ping), Ok(Response::Pong { .. })) {
                self.lock().service = "ok".into();
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        Err("核心服务没有响应".into())
    }

    fn start_core(&self) -> Result<(), String> {
        let port = Self::free_port();
        let listen = format!("127.0.0.1:{port}");
        let (config, warnings) = self.build_config(&listen)?;
        let new_warn = {
            let mut g = self.lock();
            let changed = g.last_cfg_warnings != warnings;
            g.last_cfg_warnings = warnings.clone();
            changed
        };
        if new_warn && !warnings.is_empty() {
            self.toast(
                &format!("已跳过 {} 个节点", warnings.len()),
                Some(warnings.iter().take(3).cloned().collect::<Vec<_>>().join("；")),
                "warn",
            );
        }
        self.ensure_service()?;
        match self.backend.call(&Request::Start { config })? {
            Response::Status(CoreStatus { running: true, .. }) => {}
            Response::Error { message } => return Err(message),
            _ => return Err("核心服务返回了意外结果".into()),
        }
        let secret = self.secrets.small.clash_secret().map_err(|e| e.to_string())?;
        let clash = Arc::new(ClashClient::new(&listen, secret).map_err(|e| e.to_string())?);
        let mut alive = false;
        for _ in 0..60 {
            if clash.alive() {
                alive = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        if !alive {
            return Err("内核没有启动（clash_api 无响应）".into());
        }
        let gen = {
            let mut g = self.lock();
            g.clash = Some(clash.clone());
            g.conn = "on".into();
            if g.since.is_none() {
                g.since = Some(now_ms());
            }
            g.gen += 1;
            g.gen
        };
        self.apply_selection(&clash);
        self.emit();
        self.spawn_monitor(gen, clash.clone());
        self.spawn_traffic(gen, clash);
        self.spawn_exit_ip(gen);
        Ok(())
    }

    /// Regenerates the config and restarts the core with it (selection / sources / CF IPs).
    fn reapply(&self) {
        let me = self.clone();
        std::thread::spawn(move || {
            if let Err(e) = me.start_core() {
                // keep the old core running (the service validates before stopping) — fail closed
                me.toast("新配置没有生效", Some(e), "warn");
            }
        });
    }

    pub fn disconnect(&self) {
        {
            let mut g = self.lock();
            g.gen += 1;
            g.conn = "off".into();
            g.since = None;
            g.active = None;
            g.exit_ip = None;
            g.clash = None;
        }
        let _ = self.backend.call(&Request::Stop);
        self.save_stats();
        self.emit();
    }

    fn save_stats(&self) {
        let st = self.lock().stats.clone();
        let _ = st.save(&self.paths.config_dir.join("stats.json"));
    }

    /// Resolves a UI node id (base tag) to the outbound tag to select: CF nodes use their
    /// fastest optimized-IP copy when one exists.
    fn resolve(g: &Inner, id: &str) -> String {
        let prefix = format!("{id}-优选");
        g.delays
            .iter()
            .filter(|(k, v)| **v > 0 && (*k == id || k.starts_with(&prefix)))
            .min_by_key(|(_, v)| **v)
            .map(|(k, _)| k.clone())
            .unwrap_or_else(|| id.to_string())
    }

    fn apply_selection(&self, clash: &ClashClient) {
        let target = {
            let g = self.lock();
            match &g.settings.selected {
                Some(id) => Self::resolve(&g, id),
                None => TAG_AUTO.to_string(),
            }
        };
        if clash.select(TAG_PROXY, &target).is_err() {
            self.toast("切换节点失败", Some("该节点不在当前配置里（可能被跳过）".into()), "warn");
        }
    }

    /// None = automatic.
    pub fn select_node(&self, id: Option<String>) -> Result<(), String> {
        let (settings, clash) = {
            let mut g = self.lock();
            if let Some(i) = &id {
                let core = CoreVersion::parse(&g.settings.core_version).unwrap_or(CoreVersion {
                    major: 1,
                    minor: 14,
                    patch: 4,
                });
                let nodes = Self::all_nodes(&g);
                let n = nodes.iter().find(|n| &n.name == i).ok_or("没有这个节点")?;
                if let Some(r) = Self::node_skip_reason(&g, n, &core) {
                    return Err(r);
                }
            }
            g.settings.selected = id;
            (g.settings.clone(), g.clash.clone())
        };
        self.save_settings(&settings);
        if let Some(c) = clash {
            let me = self.clone();
            std::thread::spawn(move || {
                me.apply_selection(&c);
                me.emit();
            });
        }
        self.emit();
        Ok(())
    }

    fn spawn_monitor(&self, gen: u64, clash: Arc<ClashClient>) {
        let me = self.clone();
        std::thread::spawn(move || {
            let mut fails = 0;
            let mut tick = 0u64;
            loop {
                std::thread::sleep(Duration::from_secs(3));
                if me.lock().gen != gen {
                    return;
                }
                tick += 1;
                let delays = clash.last_delays();
                let now_proxy = clash.now(TAG_PROXY).ok().flatten();
                let active = match now_proxy.as_deref() {
                    Some(TAG_AUTO) => clash.now(TAG_AUTO).ok().flatten(),
                    other => other.map(String::from),
                };
                let mut changed = false;
                let mut down_toast = false;
                let mut up_toast = false;
                {
                    let mut g = me.lock();
                    if g.gen != gen {
                        return;
                    }
                    match delays {
                        Ok(d) => {
                            fails = 0;
                            // urltest delays of the active member: all members failing → down
                            let auto_alive = active.as_ref().and_then(|a| d.get(a)).map(|v| *v > 0);
                            if let Some(a) = &active {
                                if g.active.as_ref().is_some_and(|p| p != a) && g.settings.selected.is_none() {
                                    let from = g.active.clone().unwrap_or_default();
                                    g.stats.add_failover(Failover {
                                        at: now_ms(),
                                        from,
                                        to: a.clone(),
                                        why: "自动切换（延迟 / 超时）".into(),
                                    });
                                }
                                if let Some(ms) = d.get(a).filter(|v| **v > 0) {
                                    g.stats.add_latency(now_s(), *ms);
                                }
                                let grp = Self::all_nodes(&g)
                                    .iter()
                                    .find(|n| a.starts_with(&n.name))
                                    .map(|n| n.group().to_string());
                                if let Some(grp) = grp {
                                    g.stats.add_group_secs(&grp, 3);
                                }
                            }
                            let any_ok = d.values().any(|v| *v > 0);
                            let tested = d.values().any(|v| *v > 0) || tick > 3;
                            if tested && !any_ok && auto_alive == Some(false) && g.conn == "on" {
                                g.conn = "down".into();
                                down_toast = true;
                            } else if any_ok && g.conn == "down" && !g.settings.isp.enabled {
                                g.conn = "on".into();
                                up_toast = true;
                            }
                            if g.delays != d {
                                g.delays = d;
                                changed = true;
                            }
                        }
                        Err(_) => {
                            fails += 1;
                            if fails >= 3 && g.conn == "on" {
                                g.conn = "down".into();
                                down_toast = true;
                            }
                        }
                    }
                    if g.active != active {
                        g.active = active;
                        changed = true;
                    }
                }
                if down_toast {
                    me.toast("所有节点不可用", Some("不会回落直连，流量已阻断".into()), "bad");
                    changed = true;
                }
                if up_toast {
                    me.toast("已恢复连接", None, "ok");
                    changed = true;
                }
                if tick.is_multiple_of(20) {
                    me.save_stats();
                }
                if changed {
                    me.emit();
                }
            }
        });
    }

    fn spawn_traffic(&self, gen: u64, clash: Arc<ClashClient>) {
        let me = self.clone();
        std::thread::spawn(move || {
            while me.lock().gen == gen {
                let _ = clash.stream_traffic(|t| {
                    let mut g = me.lock();
                    if g.gen != gen {
                        return false;
                    }
                    g.stats.add_traffic(now_s(), t.up, t.down);
                    drop(g);
                    me.sink.traffic(t.up, t.down);
                    true
                });
                std::thread::sleep(Duration::from_secs(2));
            }
        });
    }

    /// Exit IP through the tunnel (checkip.amazonaws.com is not on Cloudflare, so it is not
    /// affected by the speed-test bypass rule). With ISP exit enabled, failure = down.
    fn spawn_exit_ip(&self, gen: u64) {
        let me = self.clone();
        std::thread::spawn(move || {
            let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(8)).redirects(0).build();
            for attempt in 0..3 {
                std::thread::sleep(Duration::from_secs(if attempt == 0 { 1 } else { 4 }));
                if me.lock().gen != gen {
                    return;
                }
                if let Ok(r) = agent.get("https://checkip.amazonaws.com/").call() {
                    let ip = r.into_string().unwrap_or_default().trim().to_string();
                    if ip.parse::<std::net::IpAddr>().is_ok() {
                        let mut g = me.lock();
                        if g.gen == gen {
                            g.exit_ip = Some(ip);
                        }
                        drop(g);
                        me.emit();
                        return;
                    }
                }
            }
            let isp = {
                let mut g = me.lock();
                if g.gen != gen {
                    return;
                }
                let isp = g.settings.isp.enabled;
                if isp {
                    g.conn = "down".into();
                }
                isp
            };
            if isp {
                me.toast("ISP 出口失败，已断开", Some("不会回落直连，流量保持阻断".into()), "bad");
            }
            me.emit();
        });
    }

    // ── speed test ──

    pub fn run_test(&self) {
        {
            let mut g = self.lock();
            if g.test == "running" {
                return;
            }
            g.test = "running".into();
            g.tested.clear();
        }
        self.emit();
        let me = self.clone();
        std::thread::spawn(move || {
            let r = me.test_inner();
            {
                let mut g = me.lock();
                g.test = if r.is_ok() { "done".into() } else { "error".into() };
            }
            match r {
                Ok(msg) => me.toast("优选 IP 已更新", Some(msg), "ok"),
                Err(e) => me.toast("测速失败", Some(e), "bad"),
            }
            me.emit();
        });
    }

    fn test_inner(&self) -> Result<String, String> {
        let (clash, nodes, sel, own_url) = {
            let g = self.lock();
            let own_url = g.settings.source(OWN).map(|_| ());
            (g.clash.clone(), Self::all_nodes(&g), g.settings.cf_selection(), own_url)
        };
        // 1) node latency
        if let Some(c) = &clash {
            if let Ok(d) = c.group_delay(TAG_PROXY, "https://www.gstatic.com/generate_204", 5000) {
                let mut g = self.lock();
                g.delays.extend(d);
                g.tested = nodes.iter().map(|n| n.name.clone()).collect();
            }
            self.emit();
        } else {
            let tcp: Vec<&Node> = nodes.iter().filter(|n| !matches!(n.protocol(), "hysteria2" | "tuic")).collect();
            for chunk in tcp.chunks(16) {
                let res: Vec<(String, Option<u32>)> = std::thread::scope(|s| {
                    let hs: Vec<_> = chunk
                        .iter()
                        .map(|n| {
                            s.spawn(move || {
                                let addr: Option<SocketAddr> =
                                    (n.server.as_str(), n.port).to_socket_addrs().ok().and_then(|mut a| a.next());
                                let ms = addr
                                    .and_then(|a| cfip::tcp_latency(a, Duration::from_millis(1500), 2))
                                    .map(|d| d.as_millis().max(1) as u32);
                                (n.name.clone(), ms)
                            })
                        })
                        .collect();
                    hs.into_iter().filter_map(|h| h.join().ok()).collect()
                });
                {
                    let mut g = self.lock();
                    for (k, v) in res {
                        g.delays.insert(k.clone(), v.unwrap_or(0));
                        g.tested.push(k);
                    }
                }
                self.emit();
            }
            let mut g = self.lock();
            g.tested = nodes.iter().map(|n| n.name.clone()).collect();
        }
        // 2) Cloudflare optimized IPs (own CF nodes only)
        let has_cf = nodes.iter().any(|n| n.is_own() && sel.is_cf(n));
        if !has_cf {
            return Ok("没有可用的 Cloudflare 节点，只更新了延迟".into());
        }
        let ranges = cfip::bundled_ranges();
        let results = cfip::speedtest(&ranges, &SpeedtestOptions::default());
        if results.is_empty() {
            return Err("没有测到可用的 Cloudflare IP".into());
        }
        let ips: Vec<CfIp> = results
            .iter()
            .take(5)
            .map(|r| CfIp {
                ip: r.ip.to_string(),
                ms: (r.latency_us as f64 / 1000.0 * 10.0).round() / 10.0,
                mbps: r.download_bps.map(|b| (b as f64 * 8.0 / 1e6 * 10.0).round() / 10.0),
            })
            .collect();
        let (settings, sync) = {
            let mut g = self.lock();
            g.settings.prev_cf_ips = std::mem::replace(&mut g.settings.cf_ips, ips.clone());
            g.settings.cf_tested_at = Some(now_s());
            (g.settings.clone(), g.settings.sync_sub)
        };
        self.save_settings(&settings);
        // 3) optional upload to OUR subscription service only
        let mut msg = "仅测 Cloudflare 官方 IP 段，保留前 5 个".to_string();
        if sync && own_url.is_some() {
            msg = match self.upload(&ips, &ranges) {
                Ok(()) => "已同步到订阅".into(),
                Err(e) => format!("同步到订阅失败：{e}"),
            };
        }
        if matches!(self.lock().conn.as_str(), "on" | "down") {
            self.reapply();
        }
        Ok(msg)
    }

    fn upload(&self, ips: &[CfIp], ranges: &[cfip::Cidr4]) -> Result<(), String> {
        let key = self.secrets.small.get(keys::UPLOAD_KEY).map_err(|e| e.to_string())?.ok_or("未设置上传密钥")?;
        let url = self.secrets.small.get(&key_url(OWN)).map_err(|e| e.to_string())?.ok_or("没有自己的订阅")?;
        let u = url::Url::parse(url.expose()).map_err(|_| "订阅地址格式不对")?;
        let base = format!("{}://{}", u.scheme(), u.host_str().ok_or("订阅地址格式不对")?);
        let v4: Vec<Ipv4Addr> = ips.iter().filter_map(|c| c.ip.parse().ok()).collect();
        ofvpn_core::upload::upload(&base, &key, &v4, ranges).map_err(|e| e.to_string())
    }

    /// Background: scheduled CF re-test and subscription refresh. Call once.
    /// Pings the service over the pipe and updates `service` ("ok" | "missing"); emits on change.
    pub fn probe_service(&self) {
        let ok = matches!(self.backend.call(&Request::Ping), Ok(Response::Pong { .. }));
        let new = if ok { "ok" } else { "missing" };
        // While connected: is the layer-2 kill switch really armed? (service crashed and not yet
        // restarted, or could not re-arm → warn; never silently)
        let connected = matches!(self.lock().conn.as_str(), "on" | "down");
        let lost = connected
            && match self.backend.call(&Request::Status) {
                Ok(Response::Status(st)) => st.wanted && !st.protected,
                _ => true,
            };
        let (changed, became_lost, recovered) = {
            let mut g = self.lock();
            let c = g.service != new || g.protection_lost != lost;
            let became = lost && !g.protection_lost;
            let rec = !lost && g.protection_lost;
            g.service = new.into();
            g.protection_lost = lost;
            (c, became, rec)
        };
        if became_lost {
            self.toast(
                "断网保护已失效",
                Some("后台服务异常，节点断开时流量可能直接出去。请断开后重新连接；仍不行请修复服务。".into()),
                "bad",
            );
        } else if recovered {
            self.toast("断网保护已恢复", None, "ok");
        }
        if changed {
            self.emit();
        }
    }

    pub fn spawn_scheduler(&self) {
        self.spawn_repin_if_stale();
        // service status for the UI (版本 · 服务正常 / 服务未运行): at start, then every 30 s
        let probe = self.clone();
        std::thread::spawn(move || loop {
            probe.probe_service();
            // connected: check the kill switch often (a crashed service is restarted within ~1 s)
            let connected = matches!(probe.lock().conn.as_str(), "on" | "down");
            std::thread::sleep(Duration::from_secs(if connected { 5 } else { 30 }));
        });
        let me = self.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(600));
            let (due_test, due_refresh) = {
                let g = me.lock();
                let every = match g.settings.schedule.as_str() {
                    "daily" => Some(86_400),
                    "weekly" => Some(604_800),
                    _ => None,
                };
                let due_test = every
                    .is_some_and(|e| g.settings.cf_tested_at.is_none_or(|t| now_s().saturating_sub(t) >= e))
                    && g.test != "running"
                    && g.settings.source(OWN).is_some();
                let due_refresh =
                    g.settings.sources.iter().any(|m| {
                        m.origin == "url" && m.updated_at.is_none_or(|t| now_s().saturating_sub(t) >= 12 * 3600)
                    });
                (due_test, due_refresh)
            };
            if due_refresh {
                let _ = me.refresh(None);
            }
            if due_test {
                me.run_test();
            }
        });
    }

    /// Stop the core (quit). The kill switch is explicit-disconnect only.
    pub fn shutdown(&self) {
        if self.lock().conn != "off" {
            self.disconnect();
        }
        self.save_stats();
    }
}

#[cfg(test)]
mod tests;

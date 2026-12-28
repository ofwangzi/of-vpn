//! Non-secret, persisted app settings (`settings.json` in the app config dir). Secrets live in
//! the secret store (Credential Manager / DPAPI), never here.

use ofvpn_core::cage::Cage;
use ofvpn_core::cfip::CfSelection;
use ofvpn_core::rules::Routing;
use ofvpn_core::singbox::Hy2Bandwidth;
use ofvpn_core::traffic::{DnsSettings, TrafficSettings};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct IspSettings {
    pub enabled: bool,
    /// 出口方式："server"（手动 SOCKS5/HTTP 服务器）| "node"（订阅线路链式出口）
    pub exit_kind: String,
    /// 当 `exit_kind == "node"` 时的出口线路名称
    pub exit_node: Option<String>,
    /// 入口作用范围："own"（仅自建）| "sources"（指定订阅来源）| "all"（全部线路）
    pub scope: String,
    /// 当 `scope == "sources"` 时生效的入口订阅来源 ID 列表
    pub entry_sources: Vec<String>,
    /// 可选：指定入口策略组 ID（留空时走默认入口集合 `proxy`）
    pub entry_group: Option<String>,
    /// "socks" | "http"（`exit_kind == "server"` 时有效）
    pub protocol: String,
    pub server: String,
    pub port: u16,
    pub username: String,
}

impl Default for IspSettings {
    fn default() -> Self {
        IspSettings {
            enabled: false,
            exit_kind: "server".into(),
            exit_node: None,
            scope: "own".into(),
            entry_sources: Vec::new(),
            entry_group: None,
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

/// What one line gained from 优选 IP: latency to the address it would use anyway (the pinned
/// Cloudflare edge behind its domain) vs latency to the best sampled edge.
///
/// A measurement, not a setting: it carries its own timestamp and may be stale, which is why the
/// UI shows when it was taken instead of pretending it is live.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct CfLineMeas {
    /// node name (the original line, not the `-优选N` copy)
    pub node: String,
    /// the domain the node points at
    pub server: String,
    /// latency to the address the node resolves to (ms)
    pub base_ms: f64,
    /// the 优选 IP this was compared against (rank 1)
    pub ip: String,
    /// latency to that IP (ms)
    pub ip_ms: f64,
    /// unix seconds
    pub at: u64,
}

/// A subscription source. `id == "own"` is ofVPN's own subscription (always first, the only one
/// eligible for ISP exit / CF optimized IPs / upload). Other sources are third-party.
/// The URL (or inline link list) is a secret and lives in the secret store, not here.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct SourceMeta {
    pub id: String,
    pub name: String,
    /// "self" (own VPS) | "third". Chosen at import; drives ordering, default auto and
    /// whether the URL may be revealed. Empty in old files; normalized on load.
    #[serde(default)]
    pub kind: String,
    /// "url" (refreshable) | "inline" (pasted link list / YAML)
    pub origin: String,
    /// "links" | "clash" | "ofvpn"
    pub format: String,
    /// Source-local tags renamed to avoid collisions with another subscription. Remember the
    /// suffix even when that other source is disabled or removed, including across restarts.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub tag_aliases: BTreeMap<String, String>,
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
            kind: String::new(),
            origin: "url".into(),
            format: "links".into(),
            tag_aliases: BTreeMap::new(),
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
        // Before migration (or in tests) the kind may be unset; the legacy id still marks the
        // user's own source. Settings::normalize writes an explicit kind on every load.
        self.kind == "self" || (self.kind.is_empty() && self.id == OWN)
    }
}

/// Upper bound on saved profiles. Each one is a few hundred bytes; the limit only exists so a
/// runaway UI cannot grow `settings.json` without bound.
pub const MAX_PROFILES: usize = 20;
/// Longest accepted profile name (characters, not bytes).
pub const MAX_PROFILE_NAME: usize = 40;

/// Built-in second probe target: a different provider than the primary Google target, so a
/// line that blocks Google can still be told apart from a dead line.
pub const DEFAULT_NODE_TEST_FALLBACK: &str = "https://cp.cloudflare.com/generate_204";

/// Empty = write-back disabled. Otherwise an HTTPS base URL (the client POSTs to `{base}/upload`).
pub fn normalize_upload_base(raw: &str) -> Result<String, String> {
    let s = raw.trim().trim_end_matches('/');
    if s.is_empty() {
        return Ok(String::new());
    }
    if s.len() > 512 {
        return Err("写回地址过长".into());
    }
    let u = url::Url::parse(s).map_err(|_| "写回地址格式不正确，请填写 https 根地址".to_string())?;
    if u.scheme() != "https" {
        return Err("写回地址必须以 https:// 开头".into());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("写回地址不能包含用户名或密码".into());
    }
    if u.fragment().is_some() || u.query().is_some() {
        return Err("写回地址不能包含 ? 或 # 部分".into());
    }
    if u.host_str().is_none_or(str::is_empty) {
        return Err("写回地址缺少主机名".into());
    }
    Ok(s.to_string())
}

/// Empty = no second probe. Otherwise a plain HTTPS URL (credentials and fragments refused).
pub fn normalize_probe_url(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    if s.len() > 2048 {
        return Err("复核目标过长".into());
    }
    let u = url::Url::parse(s).map_err(|_| "复核目标格式不正确，请填写完整的 https 地址".to_string())?;
    if u.scheme() != "https" {
        return Err("复核目标必须以 https:// 开头".into());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("复核目标不能包含用户名或密码".into());
    }
    if u.fragment().is_some() {
        return Err("复核目标不能包含 # 片段".into());
    }
    if u.host_str().is_none_or(str::is_empty) {
        return Err("复核目标缺少主机名".into());
    }
    Ok(u.as_str().to_string())
}

/// 配置方案: a named bundle of *what is in effect* — which subscriptions are enabled, which line,
/// which routing rules, takeover mode and DNS policy.
///
/// Sources themselves stay global: a profile references them by id instead of copying them, so two
/// profiles can share one subscription without fetching it twice or duplicating its keyring entry.
/// A source listed here that has since been deleted is simply skipped when the profile is applied.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Profile {
    pub id: String,
    pub name: String,
    /// Unix seconds; used only for stable ordering in the UI.
    pub created_at: u64,
    /// ids of the sources that are enabled in this profile (settings order)
    pub sources: Vec<String>,
    /// node tag; None = 自动
    pub selected: Option<String>,
    pub routing: Routing,
    pub traffic: TrafficSettings,
    pub dns: DnsSettings,
}

/// 自动深浅色切换计划：支持自定义深色时段（`custom`）或按本地经纬度离线计算日出日落（`sun`）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct ThemeSchedule {
    /// "custom"（固定时间段） | "sun"（离线计算日出日落）
    pub mode: String,
    /// 深色开始时间（HH:MM，默认 19:00）
    pub dark_start: String,
    /// 深色结束时间（HH:MM，默认 07:00）
    pub dark_end: String,
    /// 日出日落模式纬度（None = 使用默认东八区/时区估算）
    pub lat: Option<f64>,
    /// 日出日落模式经度（None = 使用默认东八区/时区估算）
    pub lon: Option<f64>,
    /// 所选预设城市名称（仅界面回显，不用于联网）
    pub city: Option<String>,
}

impl Default for ThemeSchedule {
    fn default() -> Self {
        ThemeSchedule {
            mode: "custom".into(),
            dark_start: "19:00".into(),
            dark_end: "07:00".into(),
            lat: None,
            lon: None,
            city: None,
        }
    }
}

fn valid_hhmm(s: &str) -> bool {
    let Some((h, m)) = s.split_once(':') else { return false };
    if h.len() != 2 || m.len() != 2 {
        return false;
    }
    matches!((h.parse::<u8>(), m.parse::<u8>()), (Ok(hh), Ok(mm)) if hh < 24 && mm < 60)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub hy2_bandwidth: BTreeMap<String, Hy2Bandwidth>,
    pub theme: String,
    /// 主题自动切换计划（`theme == "auto"` 时生效）。
    #[serde(default)]
    pub theme_schedule: ThemeSchedule,
    /// "classic" (Apple 风格，默认) | "win11" (Windows 11) — 窗口与控件风格语言，支持随时切换。
    #[serde(default = "default_ui_style")]
    pub ui_style: String,
    /// 界面语言："system"（默认，跟随系统）| "zh-CN" | "en"
    #[serde(default = "default_language")]
    pub language: String,
    /// Upload optimized IPs to the subscription service. Default OFF.
    pub sync_sub: bool,
    /// "off" | "daily" | "weekly"
    pub schedule: String,
    pub autostart: bool,
    /// 开机静默启动时是否按历史记录自动连回上次连接成功的线路（默认关闭，需用户显式开启）。
    #[serde(default)]
    pub auto_connect_on_start: bool,
    /// 最近一次真实连接成功的线路名（由后端自动记录，仅用于开机按历史恢复，不可由 UI 直接 patch）。
    #[serde(default)]
    pub last_connected_line: Option<String>,
    pub isp: IspSettings,
    /// 严格出口笼：每个笼把一个 AI 应用钉死在唯一出口上。空 = 不启用。
    #[serde(default)]
    pub cages: Vec<Cage>,
    /// 运行期端口分配（笼 id → loopback 端口）。由后端在生成配置时写回，保证热重载与重启后
    /// 已启动的浏览器 / CLI 仍指向同一端口；UI 不可 patch。
    #[serde(default)]
    pub cage_ports: BTreeMap<String, u16>,
    /// 运行期探活入口 `cage-probe-in` 的端口，同样由后端写回；UI 不可 patch。
    #[serde(default)]
    pub cage_probe_port: Option<u16>,
    /// "auto" | "none" | "only"
    pub cf_mode: String,
    pub cf_names: Vec<String>,
    pub cf_ips: Vec<CfIp>,
    pub prev_cf_ips: Vec<CfIp>,
    pub cf_tested_at: Option<u64>,
    /// Per-line gain of the last 优选 IP test (see [`CfLineMeas`]).
    pub cf_lines: Vec<CfLineMeas>,
    /// sing-box version the config is generated for (gates Hysteria2 pinning). Always forced to
    /// ofvpn_core::PINNED_SING_BOX_VERSION (1.14.4) on load; not user-changeable.
    pub core_version: String,
    /// Selected node tag; None = automatic (urltest).
    pub selected: Option<String>,
    /// Own source first, then third-party sources in insertion order.
    pub sources: Vec<SourceMeta>,
    /// Set after the user dismissed / acted on a clipboard prompt for this content hash.
    pub clipboard_seen: Option<String>,
    /// User routing rules, the 国内直连 switch and policy groups. Subscriptions can supply
    /// groups, but never rules or changes to the switch.
    pub routing: Routing,
    /// Takeover mode (TUN / system proxy / both) and the loopback proxy port (P0-2).
    pub traffic: TrafficSettings,
    /// DNS policy: remote / CN resolver presets, fake IP, hijack (P0-2). Presets only.
    pub dns: DnsSettings,
    /// Node-name resolution when every foreign DoH endpoint is unreachable: "ask" (default,
    /// one-time consent dialog) | "allow" (disclosed domestic DoH, node names only) | "never"
    /// (refuse to connect). Set by the consent dialog's "remember" or by the user in settings.
    #[serde(default = "default_node_dns_fallback")]
    pub node_dns_fallback: String,
    /// Second URL probed when the primary latency test fails, to tell "this site is blocked"
    /// apart from "the line is down". Empty = no second probe.
    #[serde(default = "default_node_test_fallback")]
    pub node_test_fallback: String,
    /// Explicit write-back target for optimized IPs: `{base}/upload`. Empty = disabled.
    /// Never derived from a subscription URL — the user types the VPS/service address.
    #[serde(default)]
    pub upload_base: String,
    /// Saved 配置方案. Which one is in effect is derived by matching, not stored: see
    /// [`Settings::active_profile`].
    pub profiles: Vec<Profile>,
    /// Loopback address (`127.0.0.1:port`) of the clash_api of the core that was last started.
    /// The port is picked per start; keeping it lets a restarted UI re-attach to a core the
    /// service still runs (crash / app restart) instead of showing "未连接" over a live tunnel.
    /// Runtime state, never patched from the UI.
    pub last_listen: Option<String>,
    /// 启动后与后台每 24 小时自动静默检查更新并后台预下载，仅红点提示而不自动安装。
    #[serde(default = "default_auto_check_update")]
    pub auto_check_update: bool,
    /// 上一次完成更新检查的 Unix 秒时间戳（用于 24 小时周期判定）。
    #[serde(default)]
    pub last_update_check_at: Option<u64>,
    /// 用户主动选择跳过提示的版本号（不再对其亮红点，除非更新版本出现）。
    #[serde(default)]
    pub skipped_update_version: Option<String>,
}

fn default_ui_style() -> String { "classic".into() }
fn default_language() -> String { "system".into() }
fn default_node_dns_fallback() -> String { "ask".into() }
fn default_node_test_fallback() -> String { DEFAULT_NODE_TEST_FALLBACK.into() }
fn default_auto_check_update() -> bool { true }

impl Default for Settings {
    fn default() -> Self {
        Settings {
            hy2_bandwidth: BTreeMap::new(),
            theme: "system".into(),
            theme_schedule: ThemeSchedule::default(),
            ui_style: "classic".into(),
            language: "system".into(),
            sync_sub: false,
            schedule: "weekly".into(),
            autostart: false,
            auto_connect_on_start: false,
            last_connected_line: None,
            isp: IspSettings::default(),
            cages: Vec::new(),
            cage_ports: BTreeMap::new(),
            cage_probe_port: None,
            cf_mode: "auto".into(),
            cf_names: Vec::new(),
            cf_ips: Vec::new(),
            prev_cf_ips: Vec::new(),
            cf_tested_at: None,
            cf_lines: Vec::new(),
            core_version: ofvpn_core::PINNED_SING_BOX_VERSION.into(),
            selected: None,
            sources: Vec::new(),
            clipboard_seen: None,
            routing: Routing::default(),
            traffic: TrafficSettings::default(),
            dns: DnsSettings::default(),
            node_dns_fallback: "ask".into(),
            node_test_fallback: DEFAULT_NODE_TEST_FALLBACK.into(),
            upload_base: String::new(),
            profiles: Vec::new(),
            last_listen: None,
            auto_check_update: true,
            last_update_check_at: None,
            skipped_update_version: None,
        }
    }
}

/// Fields the UI may change through `set_settings`.
const PATCHABLE: &[&str] =
    &["theme", "themeSchedule", "uiStyle", "language", "syncSub", "schedule", "autostart", "autoConnectOnStart", "cfMode", "cfNames", "routing", "traffic", "dns", "nodeDnsFallback", "nodeTestFallback", "uploadBase", "hy2Bandwidth", "autoCheckUpdate", "skippedUpdateVersion", "cages"];

impl Settings {
    pub fn load(path: &Path) -> Settings {
        let raw: Value = match std::fs::read(path) {
            Ok(b) => match serde_json::from_slice(&b) {
                Ok(v) => v,
                Err(e) => {
                    log::warn!("settings.json could not be parsed ({e}); falling back to defaults");
                    Value::Null
                }
            },
            Err(_) => Value::Null,
        };
        Settings::from_value(raw)
    }

    /// Normalises an arbitrary JSON object into settings: an invalid takeover / DNS section
    /// (hand-edited, newer version, restored backup) falls back to the safe defaults (TUN,
    /// hijack on) instead of resetting every other setting, and the core version is always the
    /// pinned one.
    pub fn from_value(raw: Value) -> Settings {
        let mut raw = raw;
        // An invalid takeover / DNS section (hand-edited, newer version) falls back to the safe
        // defaults (TUN, hijack on) instead of resetting every other setting.
        if let Some(o) = raw.as_object_mut() {
            if o.get("hy2Bandwidth").is_some_and(|v| !v.is_object()) {
                o.remove("hy2Bandwidth");
            }
            if let Some(overrides) = o.get_mut("hy2Bandwidth").and_then(Value::as_object_mut) {
                overrides.retain(|_, v| serde_json::from_value::<Hy2Bandwidth>(v.clone()).is_ok());
            }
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
            // A routing / themeSchedule / cage section in a corrupt or newer shape would fail the
            // whole struct and wipe every other setting (sources, profiles); drop just that section.
            if o.get("routing").is_some_and(|r| serde_json::from_value::<Routing>(r.clone()).is_err()) {
                o.remove("routing");
            }
            if o.get("themeSchedule").is_some_and(|t| serde_json::from_value::<ThemeSchedule>(t.clone()).is_err()) {
                o.remove("themeSchedule");
            }
            let bad_cages = o.get("cages").is_some_and(|c| {
                serde_json::from_value::<Vec<Cage>>(c.clone())
                    .map_or(true, |cages| ofvpn_core::cage::validate(cages.iter()).is_err())
            });
            if bad_cages {
                o.remove("cages");
            }
        }
        let mut s: Settings = serde_json::from_value(raw).unwrap_or_default();
        s.normalize();
        if ofvpn_core::traffic::validate_split_dns(&s.traffic, &s.dns).is_err() {
            s.dns.hijack = true;
        }
        s.traffic.split_tunnel = s.traffic.split_tunnel.and_then(|split| split.normalized().ok());
        s.dns.real_ip_domains = ofvpn_core::traffic::normalize_real_ip_domains(&s.dns.real_ip_domains).unwrap_or_default();
        for profile in &mut s.profiles {
            if ofvpn_core::traffic::validate_split_dns(&profile.traffic, &profile.dns).is_err() {
                profile.dns.hijack = true;
            }
            profile.traffic.split_tunnel = profile.traffic.split_tunnel.take().and_then(|split| split.normalized().ok());
            profile.dns.real_ip_domains =
                ofvpn_core::traffic::normalize_real_ip_domains(&profile.dns.real_ip_domains).unwrap_or_default();
        }
        s
    }

    /// The fields a hand-edited / older file may carry in a shape the app no longer accepts.
    pub fn normalize(&mut self) {
        // The core is pinned at build time (scripts/assets.lock, verified by the service); the
        // config is always generated for exactly that version, whatever an old settings file says.
        self.core_version = ofvpn_core::PINNED_SING_BOX_VERSION.into();
        if self.ui_style != "classic" && self.ui_style != "win11" {
            self.ui_style = "classic".into();
        }
        if !["system", "zh-CN", "en"].contains(&self.language.as_str()) {
            self.language = "system".into();
        }
        if !["ask", "allow", "never"].contains(&self.node_dns_fallback.as_str()) {
            self.node_dns_fallback = "ask".into();
        }
        // A hand-edited / older file with a broken URL falls back to the built-in target.
        self.node_test_fallback =
            normalize_probe_url(&self.node_test_fallback).unwrap_or_else(|_| DEFAULT_NODE_TEST_FALLBACK.into());
        self.upload_base = normalize_upload_base(&self.upload_base).unwrap_or_default();
        // Source kinds: old files predate the field. The singleton "own" source was the user's
        // own subscription; everything else is third-party. Self sources sort first (stable).
        for m in &mut self.sources {
            if m.kind != "self" && m.kind != "third" {
                m.kind = if m.id == OWN { "self".into() } else { "third".into() };
            }
        }
        self.sources.sort_by_key(|m| !m.is_own());
        // Keep a removed strict pin so the generator blocks the group until the user
        // changes it. Auto groups cannot honour pins (urltest picks by latency).
        for g in &mut self.routing.groups {
            if g.kind == ofvpn_core::rules::GroupKind::Auto
                || (!g.fail_closed && g.manual_member.as_ref().is_some_and(|m| !g.members.contains(m)))
            {
                g.manual_member = None;
            }
        }
        if self.skipped_update_version.as_deref().is_some_and(|v| v.trim().is_empty()) {
            self.skipped_update_version = None;
        }
        if !["system", "light", "dark", "auto"].contains(&self.theme.as_str()) {
            self.theme = "system".into();
        }
        if !["custom", "sun"].contains(&self.theme_schedule.mode.as_str()) {
            self.theme_schedule.mode = "custom".into();
        }
        if !valid_hhmm(&self.theme_schedule.dark_start) {
            self.theme_schedule.dark_start = "19:00".into();
        }
        if !valid_hhmm(&self.theme_schedule.dark_end) {
            self.theme_schedule.dark_end = "07:00".into();
        }
        if self.theme_schedule.lat.is_some_and(|v| !v.is_finite() || !(-90.0..=90.0).contains(&v)) {
            self.theme_schedule.lat = None;
        }
        if self.theme_schedule.lon.is_some_and(|v| !v.is_finite() || !(-180.0..=180.0).contains(&v)) {
            self.theme_schedule.lon = None;
        }
        if self.theme_schedule.city.as_deref().is_some_and(|s| s.trim().is_empty()) {
            self.theme_schedule.city = None;
        }
        if self.last_connected_line.as_deref().is_some_and(|s| s.trim().is_empty()) {
            self.last_connected_line = None;
        }
        if !["server", "node"].contains(&self.isp.exit_kind.as_str()) {
            self.isp.exit_kind = "server".into();
        }
        if !["own", "sources", "all"].contains(&self.isp.scope.as_str()) {
            self.isp.scope = "own".into();
        }
        if self.isp.exit_node.as_deref().is_some_and(|s| s.trim().is_empty()) {
            self.isp.exit_node = None;
        }
        if self.isp.entry_group.as_deref().is_some_and(|s| s.trim().is_empty()) {
            self.isp.entry_group = None;
        }
        self.isp.entry_sources.retain(|s| !s.trim().is_empty());
        // Ports belong to cages that still exist; a renamed / deleted cage must not keep a port
        // reserved in the persisted table.
        let ids: std::collections::HashSet<&str> = self.cages.iter().map(|c| c.id.as_str()).collect();
        self.cage_ports.retain(|id, _| ids.contains(id.as_str()));
        if self.cages.is_empty() {
            self.cage_probe_port = None;
        }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        write_atomic(path, &serde_json::to_vec_pretty(self)?)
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
            if k == "hy2Bandwidth" {
                let updates = v.as_object().ok_or("Hy2 带宽设置格式有误")?;
                let overrides = cur[k].as_object_mut().ok_or("Hy2 带宽设置格式有误")?;
                for (key, bandwidth) in updates {
                    if bandwidth.is_null() {
                        overrides.remove(key);
                    } else {
                        serde_json::from_value::<Hy2Bandwidth>(bandwidth.clone())
                            .map_err(|_| "上传和下载带宽都必须是 1 到 65535 的整数")?;
                        overrides.insert(key.clone(), bandwidth.clone());
                    }
                }
            } else if k == "dns" {
                let updates = v.as_object().ok_or("DNS 设置格式有误")?;
                let current = cur[k].as_object_mut().ok_or("DNS 设置格式有误")?;
                current.extend(updates.clone());
            } else if k == "traffic" {
                let updates = v.as_object().ok_or("流量接管设置格式有误")?;
                let current = cur[k].as_object_mut().ok_or("流量接管设置格式有误")?;
                current.extend(updates.clone());
            } else {
                cur[k] = v.clone();
            }
        }
        let s: Settings = serde_json::from_value(cur).map_err(|e| e.to_string())?;
        if !["system", "light", "dark", "auto"].contains(&s.theme.as_str()) {
            return Err("bad theme".into());
        }
        if !["custom", "sun"].contains(&s.theme_schedule.mode.as_str()) {
            return Err("bad themeSchedule.mode".into());
        }
        if !valid_hhmm(&s.theme_schedule.dark_start) || !valid_hhmm(&s.theme_schedule.dark_end) {
            return Err("bad themeSchedule time".into());
        }
        if s.theme_schedule.lat.is_some_and(|v| !v.is_finite() || !(-90.0..=90.0).contains(&v))
            || s.theme_schedule.lon.is_some_and(|v| !v.is_finite() || !(-180.0..=180.0).contains(&v))
        {
            return Err("bad themeSchedule coordinates".into());
        }
        if !["win11", "classic"].contains(&s.ui_style.as_str()) {
            return Err("bad uiStyle".into());
        }
        if !["system", "zh-CN", "en"].contains(&s.language.as_str()) {
            return Err("bad language".into());
        }
        if !["off", "daily", "weekly"].contains(&s.schedule.as_str()) {
            return Err("bad schedule".into());
        }
        if !["auto", "none", "only"].contains(&s.cf_mode.as_str()) {
            return Err("bad cfMode".into());
        }
        if !["ask", "allow", "never"].contains(&s.node_dns_fallback.as_str()) {
            return Err("bad nodeDnsFallback".into());
        }
        if ofvpn_core::version::CoreVersion::parse(&s.core_version).is_none() {
            return Err("bad coreVersion".into());
        }
        let mut s = s;
        if s.skipped_update_version.as_deref().is_some_and(|v| v.trim().is_empty()) {
            s.skipped_update_version = None;
        }
        if s.theme_schedule.city.as_deref().is_some_and(|v| v.trim().is_empty()) {
            s.theme_schedule.city = None;
        }
        s.node_test_fallback = normalize_probe_url(&s.node_test_fallback)?;
        s.upload_base = normalize_upload_base(&s.upload_base)?;
        // whole table validated and stored normalized (lowercase domains, canonical CIDRs, ...)
        s.routing = ofvpn_core::rules::validate(&s.routing)?;
        ofvpn_core::traffic::validate_traffic(&s.traffic)?;
        ofvpn_core::traffic::validate_dns(&s.dns)?;
        ofvpn_core::traffic::validate_split_dns(&s.traffic, &s.dns)?;
        s.traffic.split_tunnel = s.traffic.split_tunnel.map(|split| split.normalized()).transpose()?;
        s.dns.real_ip_domains = ofvpn_core::traffic::normalize_real_ip_domains(&s.dns.real_ip_domains)?;
        ofvpn_core::cage::validate(s.cages.iter()).map_err(|e| format!("严格出口笼设置无效：{e}"))?;
        Ok(s)
    }

    pub fn source(&self, id: &str) -> Option<&SourceMeta> {
        self.sources.iter().find(|x| x.id == id)
    }

    pub fn source_mut(&mut self, id: &str) -> Option<&mut SourceMeta> {
        self.sources.iter_mut().find(|x| x.id == id)
    }

    /// Inserts or replaces a source; self sources stay ahead of third-party ones (stable order).
    pub fn upsert_source(&mut self, m: SourceMeta) {
        match self.sources.iter_mut().find(|x| x.id == m.id) {
            Some(x) => *x = m,
            None => self.sources.push(m),
        }
        self.sources.sort_by_key(|x| !x.is_own());
    }

    /// ids of the sources currently enabled, in settings order: the half of a profile that says
    /// which subscriptions it uses.
    pub fn enabled_source_ids(&self) -> Vec<String> {
        self.sources.iter().filter(|m| m.enabled).map(|m| m.id.clone()).collect()
    }

    pub fn profile(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.id == id)
    }

    pub fn profile_mut(&mut self, id: &str) -> Option<&mut Profile> {
        self.profiles.iter_mut().find(|p| p.id == id)
    }

    /// Does `p` describe exactly what is in effect right now?
    pub fn matches_profile(&self, p: &Profile) -> bool {
        p.selected == self.selected
            && p.routing == self.routing
            && p.traffic == self.traffic
            && p.dns == self.dns
            && p.sources == self.enabled_source_ids()
    }

    /// The profile that is in effect, derived instead of stored: a stored "active" flag would go
    /// stale the moment the user edits a rule, enables a subscription or picks another line, and
    /// the UI would keep claiming 当前方案 while nothing of it is left.
    pub fn active_profile(&self) -> Option<&Profile> {
        self.profiles.iter().find(|p| self.matches_profile(p))
    }
}

/// Writes `bytes` to `path` atomically: a unique temp file next to the target, flushed to disk,
/// then renamed over it.
///
/// A fixed temp name (`path.with_extension("tmp")`) is not safe here: `save` runs on the UI thread
/// and on the background refresh/scheduler threads, and two concurrent savers sharing one temp
/// file interleave their writes into the real file. `settings.json` then fails to parse,
/// [`Settings::load`] falls back to the defaults and every source is gone (the next save makes
/// that permanent).
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    // Windows can reject overlapping MoveFileEx replacements even with unique source files.
    // Keep the replace operations ordered across the controller and background writers.
    static WRITER: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _writer = WRITER.lock().unwrap_or_else(|p| p.into_inner());
    static SEQ: AtomicU64 = AtomicU64::new(0);
    if let Some(d) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(d)?;
    }
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "ofvpn".into());
    let tmp = path.with_file_name(format!(".{name}.{}.{}.tmp", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    let write = || -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()
    };
    if let Err(e) = write() {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_and_patch() {        let s = Settings::default();
        assert!(!s.sync_sub, "sync to subscription must default to OFF");
        assert!(!s.isp.enabled);
        let p = s.patched(&json!({"syncSub": true, "theme": "dark"})).unwrap();
        assert!(p.sync_sub);
        assert_eq!(s.ui_style, "classic");
        let p2 = s.patched(&json!({"uiStyle": "win11"})).unwrap();
        assert_eq!(p2.ui_style, "win11");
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
        assert_eq!(no_style.ui_style, "classic");
        assert_eq!(no_style.language, "system");
        let p_en = s.patched(&json!({"language": "en"})).unwrap();
        assert_eq!(p_en.language, "en");
        let p_zh = s.patched(&json!({"language": "zh-CN"})).unwrap();
        assert_eq!(p_zh.language, "zh-CN");
        assert!(s.patched(&json!({"language": "fr"})).is_err());
        let bad_lang = Settings::from_value(json!({"language": "invalid"}));
        assert_eq!(bad_lang.language, "system");
    }

    #[test]
    fn strict_policy_groups_keep_removed_pins_through_patches_and_loads() {
        let patch = json!({"routing": {
            "groups": [{
                "id": "work", "name": " Work ", "type": "fallback", "members": ["backup"],
                "manualMember": " removed ", "failClosed": true
            }],
            "rules": [{"id": "r1", "kind": "processName", "value": "work.exe", "action": "proxy", "group": "work"}]
        }});
        let settings = Settings::default().patched(&patch).unwrap();
        let settings = settings.patched(&json!({"language": "en"})).unwrap();
        let loaded = Settings::from_value(serde_json::to_value(&settings).unwrap());
        assert_eq!(settings.routing, loaded.routing);
        let group = &loaded.routing.groups[0];
        assert!(group.fail_closed);
        assert_eq!(group.manual_member.as_deref(), Some("removed"));

        let mut legacy = patch;
        legacy["routing"]["groups"][0].as_object_mut().unwrap().remove("failClosed");
        let loaded = Settings::from_value(legacy);
        assert!(!loaded.routing.groups[0].fail_closed);
        assert!(loaded.routing.groups[0].manual_member.is_none());
    }

    #[test]
    fn hy2_bandwidth_updates_merge_and_allow_removal() {
        let s = Settings::from_value(json!({"theme":"dark","hy2Bandwidth":{"invalid":{"upMbps":0,"downMbps":20}}}));
        assert_eq!(s.theme, "dark");
        assert!(s.hy2_bandwidth.is_empty());
        let s = s.patched(&json!({"hy2Bandwidth":{"one":{"upMbps":5,"downMbps":20}}})).unwrap();
        let s = s.patched(&json!({"hy2Bandwidth":{"two":{"upMbps":10,"downMbps":50}}})).unwrap();
        assert_eq!(s.hy2_bandwidth.len(), 2);
        assert!(s.patched(&json!({"hy2Bandwidth":{"two":{"upMbps":10}}})).is_err());
        assert!(s.patched(&json!({"hy2Bandwidth":{"two":{"upMbps":0,"downMbps":50}}})).is_err());
        let s = s.patched(&json!({"hy2Bandwidth":{"one":null}})).unwrap();
        assert_eq!(s.hy2_bandwidth.keys().map(String::as_str).collect::<Vec<_>>(), ["two"]);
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
        let saved = p.patched(&json!({"dns": {"realIpDomains": ["CAM.Example.", "*.device.example"]}})).unwrap();
        assert_eq!(saved.dns.remote, "google");
        assert!(!saved.dns.fakeip);
        assert_eq!(saved.dns.real_ip_domains, ["*.device.example", "cam.example"]);
        assert!(saved.patched(&json!({"dns": {"realIpDomains": ["*.local"]}})).is_err());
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
    fn source_kinds_migrate_and_self_sources_sort_first() {
        let mut s = Settings::default();
        // old file: a third-party source and the legacy own source, no kind field
        s.upsert_source(SourceMeta { id: "t1".into(), ..Default::default() });
        s.upsert_source(SourceMeta { id: OWN.into(), ..Default::default() });
        s.upsert_source(SourceMeta { id: "s2".into(), kind: "self".into(), ..Default::default() });
        s.upsert_source(SourceMeta { id: "s3".into(), kind: "weird".into(), ..Default::default() });
        s.normalize();
        let kind = |id: &str| s.source(id).unwrap().kind.clone();
        assert_eq!(kind(OWN), "self", "legacy own migrates to self");
        assert_eq!(kind("t1"), "third");
        assert_eq!(kind("s2"), "self");
        assert_eq!(kind("s3"), "third", "unknown kind falls back to third");
        let ids: Vec<&str> = s.sources.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids, ["own", "s2", "t1", "s3"], "self sources keep their order ahead of third");
        assert!(s.source(OWN).unwrap().is_own());
        assert!(!s.source("t1").unwrap().is_own());
    }

    #[test]
    fn upload_base_validates_and_is_never_derived() {
        let s = Settings::default();
        assert!(s.upload_base.is_empty(), "write-back starts disabled");
        let p = s.patched(&json!({"uploadBase": "  https://sub.example.com/  "})).unwrap();
        assert_eq!(p.upload_base, "https://sub.example.com");
        assert!(p.patched(&json!({"uploadBase": ""})).is_ok());
        for bad in ["http://sub.example.com", "https://u:p@sub.example.com", "https://sub.example.com/x?y=1", "https://sub.example.com/x#f"] {
            assert!(s.patched(&json!({"uploadBase": bad})).is_err(), "{bad}");
        }
        let mut raw = serde_json::to_value(Settings::default()).unwrap();
        raw["uploadBase"] = json!("ftp://broken");
        assert!(Settings::from_value(raw).upload_base.is_empty(), "broken value falls back to disabled");
    }

    #[test]
    fn own_source_first() {
        let mut s = Settings::default();
        s.upsert_source(SourceMeta { id: "t1".into(), ..Default::default() });
        s.upsert_source(SourceMeta { id: OWN.into(), ..Default::default() });
        assert_eq!(s.sources[0].id, OWN);
        assert_eq!(s.sources.len(), 2);
    }

    /// 配置方案 is derived, not flagged: the moment one of its parts changes the profile is no
    /// longer "current", and the UI must stop saying so.
    #[test]
    fn a_profile_stops_matching_as_soon_as_anything_changes() {
        let mut s = Settings::default();
        s.upsert_source(SourceMeta { id: OWN.into(), ..Default::default() });
        s.upsert_source(SourceMeta { id: "t1".into(), enabled: false, ..Default::default() });
        let snap = Profile { id: "p1".into(), name: "家里".into(), created_at: 1, sources: s.enabled_source_ids(), ..Default::default() };
        assert_eq!(snap.sources, vec![OWN.to_string()], "only enabled sources are recorded");
        s.profiles.push(snap);
        assert_eq!(s.active_profile().map(|p| p.id.as_str()), Some("p1"));

        s.source_mut("t1").unwrap().enabled = true;
        assert!(s.active_profile().is_none(), "enabling a subscription changes the profile");
        s.source_mut("t1").unwrap().enabled = false;
        assert!(s.active_profile().is_some());

        s.selected = Some("line-a".into());
        assert!(s.active_profile().is_none(), "the line is part of the profile");
        s.selected = None;

        s.traffic = TrafficSettings { mode: ofvpn_core::traffic::Mode::Proxy, ..TrafficSettings::default() };
        assert!(s.active_profile().is_none(), "takeover mode is part of the profile");
        s.traffic = TrafficSettings::default();

        s.routing.cn_direct = false;
        assert!(s.active_profile().is_none(), "rules are part of the profile");
    }

    #[test]
    fn profiles_survive_a_round_trip_and_old_files_still_load() {
        let mut s = Settings::default();
        s.profiles.push(Profile { id: "p1".into(), name: "公司".into(), created_at: 7, ..Default::default() });
        let d = std::env::temp_dir().join(format!("ofvpn-settings-profiles-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("settings.json");
        s.save(&f).unwrap();
        assert_eq!(Settings::load(&f).profiles, s.profiles);
        let _ = std::fs::remove_dir_all(&d);
        // a settings.json written before profiles existed has no such key
        let legacy: Settings = serde_json::from_value(json!({"theme": "dark"})).unwrap();
        assert!(legacy.profiles.is_empty());
        assert_eq!(legacy.theme, "dark");
    }

    #[test]
    fn split_dns_requires_hijack_only_when_tun_is_enabled() {
        let split = json!({
            "interface": "Company Ethernet",
            "cidrs": ["10.72.1.10/24"],
            "dnsServer": "10.72.1.53",
            "dnsSuffixes": [".Corp.Local."]
        });
        let original = Settings::default();
        let bad = json!({"traffic":{"splitTunnel":split},"dns":{"hijack":false}});
        assert!(original.patched(&bad).unwrap_err().contains("DNS 接管"));
        let proxy = original.patched(&json!({
            "traffic":{"mode":"proxy","splitTunnel":split},
            "dns":{"hijack":false}
        })).unwrap();
        assert_eq!(proxy.traffic.split_tunnel.as_ref().unwrap().dns_suffixes, ["corp.local"]);
        assert!(proxy.patched(&json!({"traffic":{"mode":"tun"}})).is_err());
        let active = proxy.patched(&json!({"traffic":{"mode":"tun"}, "dns":{"hijack":true}})).unwrap();
        let saved = active.traffic.split_tunnel.as_ref().unwrap();
        assert_eq!(saved.cidrs, ["10.72.1.0/24"]);
        assert_eq!(saved.dns_server.as_deref(), Some("10.72.1.53"));
        assert!(Settings::from_value(bad).dns.hijack);
    }

    /// Concurrent savers (UI thread + background refresh) must never leave an unparseable
    /// `settings.json`: with a fixed temp name they interleaved into the real file, and
    /// `Settings::load` then silently dropped every source.
    #[test]
    fn concurrent_saves_never_corrupt_the_file() {
        let d = std::env::temp_dir().join(format!("ofvpn-settings-race-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("settings.json");
        let handles: Vec<_> = (0..8)
            .map(|n| {
                let f = f.clone();
                std::thread::spawn(move || {
                    for _ in 0..40 {
                        let s = Settings { theme: format!("t{n}"), ..Default::default() };
                        s.save(&f).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let raw = std::fs::read(&f).unwrap();
        let parsed: Value = serde_json::from_slice(&raw).expect("settings.json must stay valid JSON");
        assert!(parsed.get("theme").is_some());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn node_test_fallback_defaults_validates_and_migrates() {
        let s = Settings::default();
        assert_eq!(s.node_test_fallback, DEFAULT_NODE_TEST_FALLBACK);
        let p = s.patched(&json!({"nodeTestFallback": "  https://example.com/generate_204  "})).unwrap();
        assert_eq!(p.node_test_fallback, "https://example.com/generate_204");
        let off = s.patched(&json!({"nodeTestFallback": ""})).unwrap();
        assert!(off.node_test_fallback.is_empty(), "empty disables the second probe");
        for bad in ["http://example.com/x", "https://u:p@example.com/x", "https://example.com/x#f", "not a url"] {
            assert!(s.patched(&json!({"nodeTestFallback": bad})).is_err(), "{bad}");
        }
        // A hand-edited file with a broken value falls back to the built-in target.
        let mut raw = serde_json::to_value(Settings::default()).unwrap();
        raw["nodeTestFallback"] = json!("ftp://broken");
        assert_eq!(Settings::from_value(raw).node_test_fallback, DEFAULT_NODE_TEST_FALLBACK);
    }

    #[test]
    fn auto_theme_and_schedule_validate() {
        let s = Settings::default();
        assert_eq!(s.theme_schedule.mode, "custom");
        assert_eq!(s.theme_schedule.dark_start, "19:00");
        assert_eq!(s.theme_schedule.dark_end, "07:00");

        let p = s
            .patched(&json!({
                "theme": "auto",
                "themeSchedule": {
                    "mode": "custom",
                    "darkStart": "20:30",
                    "darkEnd": "06:15"
                }
            }))
            .unwrap();
        assert_eq!(p.theme, "auto");
        assert_eq!(p.theme_schedule.mode, "custom");
        assert_eq!(p.theme_schedule.dark_start, "20:30");
        assert_eq!(p.theme_schedule.dark_end, "06:15");

        let p_sun = p
            .patched(&json!({
                "themeSchedule": {
                    "mode": "sun",
                    "lat": 39.9042,
                    "lon": 116.4074,
                    "city": "北京"
                }
            }))
            .unwrap();
        assert_eq!(p_sun.theme_schedule.mode, "sun");
        assert_eq!(p_sun.theme_schedule.city.as_deref(), Some("北京"));
        assert!((p_sun.theme_schedule.lat.unwrap() - 39.9042).abs() < 1e-6);

        // 非法时段或坐标必须被拒绝
        assert!(s.patched(&json!({"themeSchedule": {"mode": "lunar"}})).is_err());
        assert!(s.patched(&json!({"themeSchedule": {"darkStart": "25:00"}})).is_err());
        assert!(s.patched(&json!({"themeSchedule": {"darkEnd": "7:00"}})).is_err());
        assert!(s.patched(&json!({"themeSchedule": {"lat": 95.0}})).is_err());
        assert!(s.patched(&json!({"themeSchedule": {"lon": -181.0}})).is_err());

        // 损坏的磁盘字段回退到默认值
        let mut raw = serde_json::to_value(Settings::default()).unwrap();
        raw["theme"] = json!("auto");
        raw["themeSchedule"] = json!({"mode": "broken", "darkStart": "99:99", "lat": 999.0});
        let loaded = Settings::from_value(raw);
        assert_eq!(loaded.theme, "auto");
        assert_eq!(loaded.theme_schedule, ThemeSchedule::default());
    }

    #[test]
    fn from_value_recovers_from_corrupt_routing_theme_schedule_and_invalid_cages() {
        let raw = serde_json::json!({
            "theme": "dark",
            "routing": "corrupt-routing",
            "themeSchedule": 12345,
            "cages": [
                { "id": "dup", "name": "A", "exit": "node1" },
                { "id": "dup", "name": "B", "exit": "node2" }
            ]
        });
        let s = Settings::from_value(raw);
        assert_eq!(s.theme, "dark", "valid fields survive corrupt sibling sections");
        assert_eq!(s.routing, Routing::default());
        assert_eq!(s.theme_schedule, ThemeSchedule::default());
        assert!(s.cages.is_empty(), "invalid cages are dropped so patched() remains usable");
        assert!(s.patched(&serde_json::json!({ "theme": "light" })).is_ok());
    }

    #[test]
    fn patched_clears_whitespace_only_optional_strings() {
        let s = Settings::default()
            .patched(&serde_json::json!({
                "skippedUpdateVersion": "   ",
                "themeSchedule": {
                    "mode": "custom",
                    "darkStart": "19:00",
                    "darkEnd": "07:00",
                    "city": "  "
                }
            }))
            .unwrap();
        assert_eq!(s.skipped_update_version, None);
        assert_eq!(s.theme_schedule.city, None);
    }
}

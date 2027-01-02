//! Non-secret, persisted app settings (`settings.json` in the app config dir). Secrets live in
//! the secret store (Credential Manager / DPAPI), never here.

use ofvpn_core::cage::Cage;
use ofvpn_core::cfip::CfSelection;
use ofvpn_core::rules::Routing;
use ofvpn_core::singbox::Hy2Bandwidth;
use ofvpn_core::traffic::{DnsSettings, TrafficSettings};
use serde::de::{DeserializeOwned, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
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

impl IspSettings {
    pub(crate) fn eligible_entry_source(&self, source: &SourceMeta) -> bool {
        source.enabled
            && match self.scope.as_str() {
                "sources" => self.entry_sources.contains(&source.id),
                "all" => true,
                _ => source.is_own(),
            }
    }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_id: Option<String>,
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
            sync_id: None,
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
    let s = raw.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    if s.len() > 512 {
        return Err("写回地址过长".into());
    }
    let u = crate::deeplink::parse_http_url(s).ok_or("写回地址格式不正确，请填写 https 根地址")?;
    if u.scheme() != "https" {
        return Err("写回地址必须以 https:// 开头".into());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("写回地址不能包含用户名或密码".into());
    }
    if u.fragment().is_some() || u.query().is_some() {
        return Err("写回地址不能包含 ? 或 # 部分".into());
    }
    Ok(s.trim_end_matches('/').to_owned())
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
    let u = crate::deeplink::parse_http_url(s).ok_or("复核目标格式不正确，请填写完整的 https 地址")?;
    if u.scheme() != "https" {
        return Err("复核目标必须以 https:// 开头".into());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("复核目标不能包含用户名或密码".into());
    }
    if u.fragment().is_some() {
        return Err("复核目标不能包含 # 片段".into());
    }
    if u.as_str().len() > 2048 {
        return Err("复核目标过长".into());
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_id: Option<String>,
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
    if h.len() != 2 || m.len() != 2 || !h.bytes().chain(m.bytes()).all(|c| c.is_ascii_digit()) {
        return false;
    }
    matches!((h.parse::<u8>(), m.parse::<u8>()), (Ok(hh), Ok(mm)) if hh < 24 && mm < 60)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    #[serde(default, skip_serializing_if = "crate::sync::SyncAliases::is_empty")]
    pub sync_aliases: crate::sync::SyncAliases,
    /// Inert until separately reviewed and confirmed on this device.
    #[serde(default, skip_serializing_if = "crate::sync::PendingSyncTemplates::is_empty")]
    pub pending_sync_templates: crate::sync::PendingSyncTemplates,
    #[serde(default, skip_serializing_if = "crate::sync::PendingSyncRefs::is_empty")]
    pub pending_sync_refs: crate::sync::PendingSyncRefs,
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
    /// 线路页排序："default"（订阅顺序）| "latency"（延迟升序，未测速/超时排最后）。
    #[serde(default = "default_node_sort")]
    pub node_sort: String,
    /// 收藏（置顶）的线路，按节点 tag 记录。tag 由 SourceMeta 的 tag_aliases 在订阅刷新间保持稳定，
    /// 与 selected 同一口径；已不存在的线路静默剔除。
    #[serde(default)]
    pub favorite_nodes: Vec<String>,
    /// 订阅自动刷新间隔："3h" | "6h" | "12h"（默认）| "24h" | "off"。只作用于带地址的订阅；
    /// 本地文件 / 粘贴导入的静态订阅（origin == "inline"）从不自动刷新。
    #[serde(default = "default_sub_refresh_interval")]
    pub sub_refresh_interval: String,
    /// 允许未加密的 HTTP 订阅链接（默认关闭，仅作用于订阅导入、编辑、刷新与重定向）。
    #[serde(default)]
    pub allow_http_subscriptions: bool,
    /// 全局快捷键，默认全部关闭。
    #[serde(default)]
    pub hotkeys: crate::hotkeys::Hotkeys,
    /// AI 防泄露（AI Guard）持久化设置，默认关闭。
    #[serde(default)]
    pub ai_guard: ofvpn_core::aiguard::AiGuardConfig,
}

/// Accepted presets for the subscription auto-refresh interval.
pub const SUB_REFRESH_INTERVALS: [&str; 5] = ["3h", "6h", "12h", "24h", "off"];

fn default_sub_refresh_interval() -> String {
    "12h".into()
}

/// Seconds between automatic subscription refreshes; None when automatic refresh is off.
/// Unknown values fall back to the 12 hour default.
pub fn sub_refresh_interval_secs(interval: &str) -> Option<u64> {
    match interval {
        "3h" => Some(3 * 3600),
        "6h" => Some(6 * 3600),
        "24h" => Some(24 * 3600),
        "off" => None,
        _ => Some(12 * 3600),
    }
}

/// Check the age of eligible sources. A timestamp from a later clock (for
/// example, after a restore) must not postpone the next refresh indefinitely.
pub fn subscription_auto_refresh_due<'a>(
    sources: impl IntoIterator<Item = (&'a str, Option<u64>)>,
    interval: &str,
    now: u64,
) -> bool {
    let Some(secs) = sub_refresh_interval_secs(interval) else { return false };
    sources
        .into_iter()
        .any(|(origin, updated_at)| origin == "url" && updated_at.is_none_or(|t| t > now || now - t >= secs))
}

/// Upper bound on stored favorites (a hand-edited or imported file cannot grow without limit).
pub const MAX_FAVORITE_NODES: usize = 2000;
const MAX_FAVORITE_TAG_CHARS: usize = 512;

fn default_node_sort() -> String {
    "default".into()
}

/// Trims, drops empty / oversized tags and removes duplicates while keeping the first occurrence.
pub fn normalize_favorite_nodes(list: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    list.into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty() && t.chars().count() <= MAX_FAVORITE_TAG_CHARS && !t.chars().any(char::is_control))
        .filter(|t| seen.insert(t.clone()))
        .take(MAX_FAVORITE_NODES)
        .collect()
}

fn default_ui_style() -> String {
    "classic".into()
}
fn default_language() -> String {
    "system".into()
}
fn default_node_dns_fallback() -> String {
    "ask".into()
}
fn default_node_test_fallback() -> String {
    DEFAULT_NODE_TEST_FALLBACK.into()
}
fn default_auto_check_update() -> bool {
    true
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            hy2_bandwidth: BTreeMap::new(),
            pending_sync_templates: Default::default(),
            sync_aliases: Default::default(),
            pending_sync_refs: Default::default(),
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
            node_sort: "default".into(),
            favorite_nodes: Vec::new(),
            sub_refresh_interval: "12h".into(),
            allow_http_subscriptions: false,
            hotkeys: crate::hotkeys::Hotkeys::default(),
            ai_guard: ofvpn_core::aiguard::AiGuardConfig::default(),
        }
    }
}

/// Fields the UI may change through `set_settings`.
const PATCHABLE: &[&str] = &[
    "theme",
    "themeSchedule",
    "uiStyle",
    "language",
    "syncSub",
    "schedule",
    "autostart",
    "autoConnectOnStart",
    "cfMode",
    "cfNames",
    "routing",
    "traffic",
    "dns",
    "nodeDnsFallback",
    "nodeTestFallback",
    "uploadBase",
    "hy2Bandwidth",
    "autoCheckUpdate",
    "skippedUpdateVersion",
    "cages",
    "nodeSort",
    "favoriteNodes",
    "subRefreshInterval",
    "allowHttpSubscriptions",
    "hotkeys",
];

/// A truncated file can still contain complete fields. Let serde identify their
/// boundaries so incomplete strings, numbers and nested sections are never guessed.
pub(crate) fn read_json_object(path: &Path) -> Value {
    struct Fields<'a>(&'a mut serde_json::Map<String, Value>);

    impl<'de> Visitor<'de> for Fields<'_> {
        type Value = ();

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
            while let Some((key, value)) = map.next_entry()? {
                self.0.insert(key, value);
            }
            Ok(())
        }
    }

    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                log::warn!("could not read {}: {e}", path.display());
            }
            return Value::Null;
        }
    };
    let mut fields = serde_json::Map::new();
    let mut de = serde_json::Deserializer::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes));
    if let Err(e) = de.deserialize_map(Fields(&mut fields)).and_then(|()| de.end()) {
        log::warn!("invalid JSON in {} at line {}, column {}", path.display(), e.line(), e.column());
        if !e.is_eof() {
            return Value::Null;
        }
    }
    Value::Object(fields)
}

/// Only persisted objects get this fallback. UI patches must still fail on bad types.
fn recover_fields<T: DeserializeOwned + Default>(raw: &mut Value) {
    if !raw.is_object() {
        *raw = Value::Object(Default::default());
    } else if T::deserialize(&*raw).is_err() {
        // All these structs have serde defaults. Isolate bad fields only on the error path.
        if let Some(obj) = raw.as_object_mut() {
            obj.retain(|key, value| {
                let field = std::iter::once((key.as_str(), &*value));
                T::deserialize(serde::de::value::MapDeserializer::new(field)).is_ok()
            });
        }
    }
}

fn normalize_policy(routing: &mut Routing, traffic: &mut TrafficSettings, dns: &mut DnsSettings) {
    // Keep a removed strict pin so the generator blocks the group until the user
    // changes it. Auto groups cannot honour pins (urltest picks by latency).
    for g in &mut routing.groups {
        if g.kind == ofvpn_core::rules::GroupKind::Auto
            || (!g.fail_closed && g.manual_member.as_ref().is_some_and(|m| !g.members.contains(m)))
        {
            g.manual_member = None;
        }
    }
    // A semantic error must not erase a typed policy (including fail-closed
    // groups). Keep it available for correction and let patch validation report it.
    if let Ok(normalized) = ofvpn_core::rules::validate(routing) {
        *routing = normalized;
    }
    if ofvpn_core::traffic::validate_traffic(traffic).is_err() {
        *traffic = TrafficSettings::default();
    }
    if ofvpn_core::traffic::validate_dns(dns).is_err() {
        *dns = DnsSettings::default();
    }
    if ofvpn_core::traffic::validate_split_dns(traffic, dns).is_err() {
        dns.hijack = true;
    }
    traffic.split_tunnel = traffic.split_tunnel.take().and_then(|split| split.normalized().ok());
    dns.real_ip_domains = ofvpn_core::traffic::normalize_real_ip_domains(&dns.real_ip_domains).unwrap_or_default();
}

impl Settings {
    pub fn load(path: &Path) -> Settings {
        Self::from_value(read_json_object(path))
    }

    /// Normalises an arbitrary JSON object into settings: an invalid takeover / DNS section
    /// (hand-edited, newer version, restored backup) falls back to the safe defaults (TUN,
    /// hijack on) instead of resetting every other setting, and the core version is always the
    /// pinned one.
    pub fn from_value(mut raw: Value) -> Settings {
        if let Some(o) = raw.as_object_mut() {
            if let Some(overrides) = o.get_mut("hy2Bandwidth").and_then(Value::as_object_mut) {
                overrides.retain(|_, v| Hy2Bandwidth::deserialize(&*v).is_ok());
            }
            if let Some(ports) = o.get_mut("cagePorts").and_then(Value::as_object_mut) {
                ports.retain(|_, v| u16::deserialize(&*v).is_ok());
            }
            if let Some(hotkeys) = o.get_mut("hotkeys") {
                crate::hotkeys::Hotkeys::recover(hotkeys);
            }
            if let Some(schedule) = o.get_mut("themeSchedule") {
                recover_fields::<ThemeSchedule>(schedule);
            }
            if let Some(routing) = o.get_mut("routing") {
                recover_fields::<Routing>(routing);
            }
            if let Some(ai_guard) = o.get_mut("aiGuard") {
                recover_fields::<ofvpn_core::aiguard::AiGuardConfig>(ai_guard);
            }
            if let Some(isp) = o.get_mut("isp") {
                // An invalid explicit port is different from a missing legacy field.
                if isp.get("port").is_some_and(|v| u16::deserialize(v).is_err()) {
                    isp["port"] = Value::from(0);
                }
                recover_fields::<IspSettings>(isp);
            }
            if let Some(sources) = o.get_mut("sources").and_then(Value::as_array_mut) {
                for source in sources {
                    // Do not accidentally re-enable a source with a damaged opt-out.
                    if source.get("enabled").is_some_and(|v| !v.is_boolean()) {
                        source["enabled"] = Value::Bool(false);
                    }
                    recover_fields::<SourceMeta>(source);
                }
            }
            if let Some(profiles) = o.get_mut("profiles").and_then(Value::as_array_mut) {
                for profile in profiles {
                    if let Some(routing) = profile.get_mut("routing") {
                        recover_fields::<Routing>(routing);
                    }
                    recover_fields::<Profile>(profile);
                }
            }
            for key in ["cfIps", "prevCfIps"] {
                if let Some(ips) = o.get_mut(key).and_then(Value::as_array_mut) {
                    ips.retain(|v| v.is_object() && CfIp::deserialize(v).is_ok());
                }
            }
            if let Some(lines) = o.get_mut("cfLines").and_then(Value::as_array_mut) {
                lines.retain(|v| v.is_object() && CfLineMeas::deserialize(v).is_ok());
            }
        }
        recover_fields::<Settings>(&mut raw);
        let mut s: Settings = serde_json::from_value(raw).unwrap_or_default();
        if ofvpn_core::cage::validate(s.cages.iter()).is_err() {
            s.cages.clear();
        }
        s.sanitize_loaded();
        s.normalize();
        s
    }

    /// Lossy recovery for on-disk settings files: drops malformed/duplicate rows,
    /// enforces profile limits, and resets invalid policies to safe defaults.
    /// Kept separate from `normalize()` so `Backup::parse` can reject corrupt backups
    /// instead of silently repairing them.
    fn sanitize_loaded(&mut self) {
        self.hotkeys.sanitize();
        let mut ids = HashSet::new();
        self.sources.retain(|m| !m.id.trim().is_empty() && ids.insert(m.id.clone()));
        normalize_policy(&mut self.routing, &mut self.traffic, &mut self.dns);
        ids.clear();
        self.profiles.retain(|p| !p.id.trim().is_empty() && ids.insert(p.id.clone()));
        self.profiles.truncate(MAX_PROFILES);
        for p in &mut self.profiles {
            p.name = p.name.trim().chars().take(MAX_PROFILE_NAME).collect::<String>().trim_end().to_owned();
            normalize_policy(&mut p.routing, &mut p.traffic, &mut p.dns);
        }
    }

    /// The fields a hand-edited / older file may carry in a shape the app no longer accepts.
    pub fn normalize(&mut self) {
        // The core is pinned at build time (scripts/assets.lock, verified by the service); the
        // config is always generated for exactly that version, whatever an old settings file says.
        self.core_version = ofvpn_core::PINNED_SING_BOX_VERSION.into();
        if !["off", "daily", "weekly"].contains(&self.schedule.as_str()) {
            self.schedule = "weekly".into();
        }
        if !["auto", "none", "only"].contains(&self.cf_mode.as_str()) {
            self.cf_mode = "auto".into();
        }
        if self.node_sort != "default" && self.node_sort != "latency" {
            self.node_sort = "default".into();
        }
        self.favorite_nodes = normalize_favorite_nodes(std::mem::take(&mut self.favorite_nodes));
        if !SUB_REFRESH_INTERVALS.contains(&self.sub_refresh_interval.as_str()) {
            self.sub_refresh_interval = "12h".into();
        }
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
            if m.id == OWN && m.is_own() {
                m.in_auto = true;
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
        if self.last_listen.as_deref().is_some_and(|s| {
            s.parse::<std::net::SocketAddrV4>()
                .map_or(true, |a| *a.ip() != std::net::Ipv4Addr::LOCALHOST || a.port() == 0)
        }) {
            self.last_listen = None;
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
        let valid_protocol = ["socks", "http"].contains(&self.isp.protocol.as_str());
        self.isp.server = self.isp.server.trim().to_owned();
        if self.isp.exit_kind != "node" {
            let host = &self.isp.server;
            if !valid_protocol
                || self.isp.port == 0
                || host.is_empty()
                || host.contains(|c: char| c.is_control() || c.is_whitespace())
                || (host.parse::<std::net::Ipv6Addr>().is_err() && url::Host::parse(host).is_err())
            {
                self.isp.enabled = false;
            }
        }
        if !valid_protocol {
            self.isp.protocol = "socks".into();
        }
        if self.isp.port == 0 {
            self.isp.port = IspSettings::default().port;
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
        self.ai_guard.sanitize();
        if self.ai_guard.enabled && !self.dns.hijack {
            self.dns.hijack = true;
        }
        // Ports belong to cages that still exist; a renamed / deleted cage must not keep a port
        // reserved in the persisted table.
        self.normalize_cage_ports();
    }

    fn normalize_cage_ports(&mut self) {
        let ids: HashSet<&str> = self.cages.iter().map(|c| c.id.as_str()).collect();
        let mut ports = HashSet::new();
        self.cage_ports.retain(|id, port| ids.contains(id.as_str()) && *port != 0 && ports.insert(*port));
        let needs_probe = self.ai_guard.enabled || !self.cages.is_empty();
        if !needs_probe || self.cage_probe_port.is_some_and(|p| p == 0 || ports.contains(&p)) {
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
            } else if k == "hotkeys" {
                let updates = crate::hotkeys::Hotkeys::check_patch(v)?;
                cur[k].as_object_mut().ok_or("bad hotkeys")?.extend(updates.clone());
            } else if k == "themeSchedule" {
                let updates = v.as_object().ok_or("bad themeSchedule")?;
                cur[k].as_object_mut().ok_or("bad themeSchedule")?.extend(updates.clone());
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
        if !["default", "latency"].contains(&s.node_sort.as_str()) {
            return Err("bad nodeSort".into());
        }
        if !SUB_REFRESH_INTERVALS.contains(&s.sub_refresh_interval.as_str()) {
            return Err("bad subRefreshInterval".into());
        }
        if s.favorite_nodes.len() > MAX_FAVORITE_NODES {
            return Err("收藏的线路过多".into());
        }
        if !["ask", "allow", "never"].contains(&s.node_dns_fallback.as_str()) {
            return Err("bad nodeDnsFallback".into());
        }
        if ofvpn_core::version::CoreVersion::parse(&s.core_version).is_none() {
            return Err("bad coreVersion".into());
        }
        let mut s = s;
        s.hotkeys = s.hotkeys.validated()?;
        s.favorite_nodes = normalize_favorite_nodes(std::mem::take(&mut s.favorite_nodes));
        if s.skipped_update_version.as_deref().is_some_and(|v| v.trim().is_empty()) {
            s.skipped_update_version = None;
        }
        if s.theme_schedule.city.as_deref().is_some_and(|v| v.trim().is_empty()) {
            s.theme_schedule.city = None;
        }
        s.node_test_fallback = normalize_probe_url(&s.node_test_fallback)?;
        s.upload_base = normalize_upload_base(&s.upload_base)?;
        // whole table validated and stored normalized (lowercase domains, canonical CIDRs, ...)
        // Older editors replace whole rows without the sync field. Only the
        // backend assigns identities, never accept a new one from a UI patch.
        for r in &mut s.routing.rules {
            r.sync_id = self.routing.rules.iter().find(|old| old.id == r.id).and_then(|old| old.sync_id.clone());
        }
        for g in &mut s.routing.groups {
            g.sync_id = self.routing.groups.iter().find(|old| old.id == g.id).and_then(|old| old.sync_id.clone());
        }
        for c in &mut s.cages {
            c.sync_id = self.cages.iter().find(|old| old.id == c.id).and_then(|old| old.sync_id.clone());
        }
        s.routing = ofvpn_core::rules::validate(&s.routing)?;
        ofvpn_core::traffic::validate_traffic(&s.traffic)?;
        ofvpn_core::traffic::validate_dns(&s.dns)?;
        ofvpn_core::traffic::validate_split_dns(&s.traffic, &s.dns)?;
        if s.ai_guard.enabled && !s.dns.hijack {
            return Err("开启 AI 防泄露时需要启用 DNS 接管".into());
        }
        s.traffic.split_tunnel = s.traffic.split_tunnel.map(|split| split.normalized()).transpose()?;
        s.dns.real_ip_domains = ofvpn_core::traffic::normalize_real_ip_domains(&s.dns.real_ip_domains)?;
        ofvpn_core::cage::validate(s.cages.iter()).map_err(|e| format!("严格出口笼设置无效：{e}"))?;
        s.normalize_cage_ports();
        Ok(s)
    }

    /// Drops favorites whose node tag no longer exists. Returns whether anything was removed.
    pub fn prune_favorite_nodes(&mut self, live: &std::collections::HashSet<String>) -> bool {
        let before = self.favorite_nodes.len();
        self.favorite_nodes.retain(|t| live.contains(t));
        self.favorite_nodes.len() != before
    }

    /// Apply a complete old-tag to new-tag map once. A removed tag maps to None.
    /// This runs on a candidate snapshot before changing either persistent store.
    pub(crate) fn update_node_refs(&mut self, changes: &HashMap<String, Option<String>>) -> Result<(), &'static str> {
        if changes.is_empty() {
            return Ok(());
        }
        let removed = |tag: &str| matches!(changes.get(tag), Some(None));
        let update = |tag: &mut Option<String>| {
            if let Some(next) = tag.as_ref().and_then(|s| changes.get(s)) {
                tag.clone_from(next);
            }
        };
        let update_list = |items: &mut Vec<String>| {
            let mut seen = HashSet::new();
            items.retain_mut(|tag| {
                match changes.get(tag) {
                    Some(None) => return false,
                    Some(Some(next)) => tag.clone_from(next),
                    None => {}
                }
                seen.insert(tag.clone())
            });
        };

        if self.isp.enabled && self.isp.exit_kind == "node" && self.isp.exit_node.as_deref().is_some_and(removed) {
            return Err("请先更换或停用正在使用这条线路的固定出口");
        }
        update(&mut self.isp.exit_node);
        for cage in &mut self.cages {
            if let ofvpn_core::cage::CageEgress::Node(tag) = &mut cage.egress {
                if let Some(next) = changes.get(tag) {
                    tag.clone_from(next.as_ref().ok_or("请先更换绑定这条线路的严格出口笼")?);
                }
            }
        }
        update(&mut self.selected);
        update(&mut self.last_connected_line);
        update_list(&mut self.favorite_nodes);
        update_list(&mut self.cf_names);
        self.cf_lines.retain_mut(|line| match changes.get(&line.node) {
            Some(None) => false,
            Some(Some(next)) => {
                line.node.clone_from(next);
                true
            }
            None => true,
        });
        for profile in &mut self.profiles {
            update(&mut profile.selected);
        }
        for routing in std::iter::once(&mut self.routing).chain(self.profiles.iter_mut().map(|p| &mut p.routing)) {
            let mut empty = HashSet::new();
            for group in &mut routing.groups {
                update_list(&mut group.members);
                if group.fail_closed
                    && (group.members.is_empty() || group.manual_member.as_deref().is_some_and(removed))
                {
                    return Err("请先修改使用这条线路的严格策略组（包括已保存的配置方案）");
                }
                update(&mut group.manual_member);
                if group.members.is_empty() {
                    empty.insert(group.id.clone());
                }
            }
            // Ordinary groups that lose their only member follow subscription removal:
            // explicit proxy rules retain their action and use the default selector.
            routing.groups.retain(|g| !empty.contains(&g.id));
            for target in
                routing.rules.iter_mut().map(|r| &mut r.group).chain(routing.rule_sets.iter_mut().map(|r| &mut r.group))
            {
                if target.as_ref().is_some_and(|id| empty.contains(id)) {
                    *target = None;
                }
            }
        }
        if self.isp.entry_group.as_ref().is_some_and(|id| !self.routing.groups.iter().any(|g| &g.id == id)) {
            if self.isp.enabled {
                return Err("请先修改固定出口的入口策略组");
            }
            self.isp.entry_group = None;
        }
        Ok(())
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
    use std::io::{Error, ErrorKind, Write};
    if path.file_name().is_none() {
        return Err(Error::new(ErrorKind::InvalidInput, "missing file name"));
    }
    // Windows can reject overlapping MoveFileEx replacements even with unique source files.
    // Keep the replace operations ordered across the controller and background writers.
    static WRITER: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _writer = WRITER.lock().unwrap_or_else(|p| p.into_inner());
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // WRITER serializes this process. Skip stale names after a PID is reused and
    // never remove a file unless this call created it. Keep names short even for
    // non-Unicode or near-limit destination names.
    let mut attempt = 0;
    let (tmp, mut file) = loop {
        let tmp = dir.join(format!(".ofvpn.{}.{attempt}.tmp", std::process::id()));
        attempt += 1;
        if tmp.file_name() == path.file_name() {
            continue;
        }
        match options.open(&tmp) {
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == ErrorKind::AlreadyExists && attempt < 64 => continue,
            Err(e) => return Err(e),
        }
    };
    let result = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = result.and_then(|()| std::fs::rename(&tmp, path)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    #[cfg(unix)]
    {
        // Persist the directory entry where supported. Replacement already succeeded.
        let _ = std::fs::File::open(dir).and_then(|dir| dir.sync_all());
    }
    Ok(())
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
        assert!(s
            .patched(&json!({"routing": {"rules": [{"id": "r1", "kind": "regex", "value": "x", "action": "direct"}]}}))
            .is_err());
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
    fn corrupt_routing_siblings_do_not_delete_strict_pins() {
        for rules in [
            json!("invalid"),
            json!([
                {"id": "bad", "kind": "ipCidr", "value": "0.0.0.0/0", "action": "direct"}
            ]),
        ] {
            let routing = json!({
                "cnDirect": false,
                "groups": [{
                    "id": "work", "name": "demo-name", "type": "fallback", "members": ["spare"],
                    "manualMember": "removed", "failClosed": true
                }],
                "rules": rules
            });
            let loaded = Settings::from_value(json!({
                "routing": routing, "profiles": [{"id": "home", "routing": routing}]
            }));
            for policy in [&loaded.routing, &loaded.profiles[0].routing] {
                assert!(!policy.cn_direct);
                assert!(policy.groups[0].fail_closed);
                assert_eq!(policy.groups[0].manual_member.as_deref(), Some("removed"));
            }
        }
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
        let p =
            s.patched(&json!({"dns": {"remote": "google", "cn": "dnspod", "fakeip": false, "hijack": false}})).unwrap();
        assert_eq!(
            (p.dns.remote.as_str(), p.dns.cn.as_str(), p.dns.fakeip, p.dns.hijack),
            ("google", "dnspod", false, false)
        );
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
        std::fs::write(&f, r#"{"theme":"dark","traffic":{"mode":"wfp"},"dns":{"remote":"1.2.3.4","cn":"alidns"}}"#)
            .unwrap();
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
        for bad in [
            "http://sub.example.com",
            "https://u:p@sub.example.com",
            "https://sub.example.com/x?y=1",
            "https://sub.example.com/x#f",
        ] {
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
        let snap = Profile {
            id: "p1".into(),
            name: "家里".into(),
            created_at: 1,
            sources: s.enabled_source_ids(),
            ..Default::default()
        };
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
        let proxy = original
            .patched(&json!({
                "traffic":{"mode":"proxy","splitTunnel":split},
                "dns":{"hijack":false}
            }))
            .unwrap();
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
    fn damaged_fields_and_rows_do_not_reset_siblings() {
        let raw = json!({
            "theme": "dark", "language": null, "schedule": "bad", "cfMode": "bad",
            "syncSub": 1, "autoCheckUpdate": false, "lastUpdateCheckAt": -1,
            "isp": {"port": 70000, "username": "demo-name", "protocol": "bad"},
            "themeSchedule": {"darkStart": "21:15", "lat": "bad"},
            "sources": [
                null, {"id": "first", "nodeCount": -1, "enabled": false},
                {"id": "own"}, {"id": "first"}, {"id": "  "}, {"id": "last", "enabled": "bad"}
            ],
            "profiles": [
                false, {"id": "home", "name": "家", "traffic": {"proxyPort": 80},
                        "dns": {"remote": "invalid"}, "createdAt": -1},
                {"id": "work", "traffic": {"mode": "invalid"}}
            ],
            "cfIps": [null, {"ip": "test-host", "ms": 1.0}, {"ip": "bad"}]
        });
        let s = Settings::from_value(raw);
        assert_eq!((&*s.theme, &*s.language, &*s.schedule, &*s.cf_mode), ("dark", "system", "weekly", "auto"));
        assert!(!s.sync_sub && !s.auto_check_update);
        assert_eq!(s.last_update_check_at, None);
        assert_eq!(s.isp.username, "demo-name");
        assert_eq!((s.isp.port, s.isp.protocol.as_str()), (1080, "socks"));
        assert_eq!(s.theme_schedule.dark_start, "21:15");
        assert_eq!(s.sources.len(), 3);
        assert!(s.sources[0].is_own() && s.sources[0].in_auto);
        assert_eq!(s.enabled_source_ids(), [OWN]);
        assert_eq!(s.cf_ips.len(), 1);
        assert_eq!(s.profiles.len(), 2);
        assert_eq!(s.profiles[0].name, "家");
        for p in &s.profiles {
            assert_eq!(p.traffic, TrafficSettings::default());
            assert_eq!(p.dns, DnsSettings::default());
        }
        assert!(s.patched(&json!({"theme": "light"})).is_ok());
        assert_eq!(Settings::from_value(serde_json::to_value(&s).unwrap()), s);
    }

    #[test]
    fn truncated_json_keeps_only_complete_top_level_fields() {
        let path = std::env::temp_dir().join(format!("ofvpn-partial-{}.json", std::process::id()));
        std::fs::write(&path, "\u{feff}{\"theme\":\"dark\",\"sources\":[{\"id\":\"demo\"}],\"isp\":{\"port\":")
            .unwrap();
        let s = Settings::load(&path);
        assert_eq!(s.theme, "dark");
        assert!(s.source("demo").is_some());
        assert_eq!(s.isp, IspSettings::default());
        for bytes in [b"".as_slice(), b"{broken", b"[]", b"{}\0", &[0xff]] {
            std::fs::write(&path, bytes).unwrap();
            assert_eq!(Settings::load(&path), Settings::default());
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn damaged_manual_isp_endpoints_do_not_activate_a_default_destination() {
        for (server, port) in [
            ("", 1080),
            ("test-host:1234", 1080),
            ("test host", 1080),
            ("test-host", 0),
            ("test-host", 65536),
            ("https://test-host", 1080),
        ] {
            let s = Settings::from_value(json!({"isp": {"enabled": true, "server": server, "port": port}}));
            assert!(!s.isp.enabled, "{server}:{port}");
        }
        for server in ["test-host", "127.0.0.1", "::1", "[::1]"] {
            let s = Settings::from_value(json!({"isp": {"enabled": true, "server": server}}));
            assert!(s.isp.enabled, "{server}");
            assert_eq!(s.isp.port, 1080);
        }
        let node = Settings::from_value(json!({"isp": {"enabled":true, "exitKind":"node", "exitNode":"demo-name"}}));
        assert!(node.isp.enabled);
    }

    #[test]
    fn profile_limits_and_runtime_endpoint_are_enforced_on_load() {
        let profiles: Vec<_> = (0..=MAX_PROFILES)
            .map(|i| json!({"id": format!("item-{i}"), "name": "字".repeat(MAX_PROFILE_NAME + 1)}))
            .collect();
        let s = Settings::from_value(json!({"profiles": profiles, "lastListen": "127.0.0.1:1234"}));
        assert_eq!(s.profiles.len(), MAX_PROFILES);
        assert_eq!(s.profiles[0].name.chars().count(), MAX_PROFILE_NAME);
        assert_eq!(s.last_listen.as_deref(), Some("127.0.0.1:1234"));
        for endpoint in ["127.0.0.1:0", "127.0.0.1:65536", "test-host:1234", "0.0.0.0:1234"] {
            assert!(Settings::from_value(json!({"lastListen": endpoint})).last_listen.is_none());
        }
    }

    #[test]
    fn schedule_patch_preserves_other_fields_and_rejects_signed_times() {
        let s = Settings::default()
            .patched(&json!({"themeSchedule": {
                "darkStart": "21:15", "city": "demo-name", "lat": 42.0
            }}))
            .unwrap();
        let updated = s.patched(&json!({"themeSchedule": {"darkEnd": "08:45", "city": null}})).unwrap();
        assert_eq!(updated.theme_schedule.dark_start, "21:15");
        assert_eq!(updated.theme_schedule.lat, Some(42.0));
        assert_eq!(updated.theme_schedule.city, None);
        for time in ["+1:00", "00:+1"] {
            assert!(s.patched(&json!({"themeSchedule": {"darkStart": time}})).is_err());
        }
    }

    #[test]
    fn https_settings_require_a_real_authority() {
        for url in [
            "/",
            "https:test-host",
            "https:///path",
            "https://test-host:0",
            "https://test-host/a b",
            "https://test-\nhost",
            r"https://test-host\path",
        ] {
            assert!(normalize_upload_base(url).is_err(), "{url:?}");
            assert!(normalize_probe_url(url).is_err(), "{url:?}");
        }
        assert!(normalize_probe_url(&format!("https://test-host/{}", "字".repeat(300))).is_err());
    }

    #[test]
    fn atomic_save_skips_collisions_and_only_cleans_its_own_temp_file() {
        let dir = std::env::temp_dir().join(format!("ofvpn-save-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let other = dir.join(format!(".ofvpn.{}.0.tmp", std::process::id()));
        std::fs::write(&other, "keep").unwrap();
        let path = dir.join("demo name.json");
        write_atomic(&path, b"old").unwrap();
        write_atomic(&path, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        let blocked = dir.join("directory");
        std::fs::create_dir(&blocked).unwrap();
        assert!(write_atomic(&blocked, b"bad").is_err());
        assert_eq!(std::fs::read(&other).unwrap(), b"keep");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 3);
        assert!(write_atomic(Path::new(""), b"bad").is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn atomic_save_supports_long_non_utf8_filenames_and_private_permissions() {
        use std::os::unix::{ffi::OsStrExt, fs::PermissionsExt};
        let dir = std::env::temp_dir().join(format!("ofvpn-long-{}", std::process::id()));
        let path = dir.join(std::ffi::OsStr::from_bytes(&[0xff; 250]));
        write_atomic(&path, b"data").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"data");
        assert_eq!(std::fs::metadata(path).unwrap().permissions().mode() & 0o077, 0);
        std::fs::remove_dir_all(dir).unwrap();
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

#[cfg(test)]
mod favorite_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn node_sort_and_favorites_default_patch_and_validate() {
        let s = Settings::default();
        assert_eq!(s.node_sort, "default");
        assert!(s.favorite_nodes.is_empty());
        let p = s.patched(&json!({"nodeSort": "latency", "favoriteNodes": [" 东京 Hysteria2 ", "洛杉矶 REALITY", "东京 Hysteria2", "", "bad\u{7}tag"]})).unwrap();
        assert_eq!(p.node_sort, "latency");
        assert_eq!(p.favorite_nodes, vec!["东京 Hysteria2".to_string(), "洛杉矶 REALITY".to_string()]);
        assert!(p.patched(&json!({"nodeSort": "name"})).is_err());
        assert!(p.patched(&json!({"favoriteNodes": "x"})).is_err());
        let too_many: Vec<String> = (0..=MAX_FAVORITE_NODES).map(|i| format!("n{i}")).collect();
        assert!(p.patched(&json!({"favoriteNodes": too_many})).is_err());
        let q = p.patched(&json!({"theme": "dark"})).unwrap();
        assert_eq!(q.node_sort, "latency");
        assert_eq!(q.favorite_nodes, p.favorite_nodes);
    }

    #[test]
    fn favorites_survive_settings_round_trip_and_old_files_load_defaults() {
        let s = Settings {
            node_sort: "latency".into(),
            favorite_nodes: vec!["香港 01".into(), "新加坡 02".into()],
            ..Default::default()
        };
        let text = serde_json::to_string(&s).unwrap();
        let back: Settings = serde_json::from_str(&text).unwrap();
        assert_eq!(back.node_sort, "latency");
        assert_eq!(back.favorite_nodes, s.favorite_nodes);
        let old: Settings = serde_json::from_str(r#"{"theme":"dark"}"#).unwrap();
        assert_eq!(old.node_sort, "default");
        assert!(old.favorite_nodes.is_empty());
        let mut broken: Settings =
            serde_json::from_str(r#"{"nodeSort":"weird","favoriteNodes":["a","a"," "]}"#).unwrap();
        broken.normalize();
        assert_eq!(broken.node_sort, "default");
        assert_eq!(broken.favorite_nodes, vec!["a".to_string()]);
    }

    #[test]
    fn stale_favorites_are_dropped_quietly() {
        let mut s = Settings {
            favorite_nodes: vec!["keep".into(), "gone".into(), "keep-优选1".into()],
            ..Default::default()
        };
        let live: std::collections::HashSet<String> = ["keep".to_string(), "other".to_string()].into_iter().collect();
        assert!(s.prune_favorite_nodes(&live));
        assert_eq!(s.favorite_nodes, vec!["keep".to_string()]);
        assert!(!s.prune_favorite_nodes(&live));
    }

    #[test]
    fn sub_refresh_interval_default_patch_and_validate() {
        let s = Settings::default();
        assert_eq!(s.sub_refresh_interval, "12h");
        for v in SUB_REFRESH_INTERVALS {
            let p = s.patched(&json!({ "subRefreshInterval": v })).unwrap();
            assert_eq!(p.sub_refresh_interval, v);
        }
        for bad in [json!("1h"), json!(""), json!("OFF"), json!(12), json!(null), json!("12H")] {
            assert!(s.patched(&json!({ "subRefreshInterval": bad })).is_err(), "{bad}");
        }
        // patching another field keeps the chosen interval
        let p = s.patched(&json!({ "subRefreshInterval": "3h" })).unwrap();
        let q = p.patched(&json!({ "nodeSort": "latency" })).unwrap();
        assert_eq!(q.sub_refresh_interval, "3h");
        let back: Settings = serde_json::from_str(&serde_json::to_string(&q).unwrap()).unwrap();
        assert_eq!(back.sub_refresh_interval, "3h");
        // older files without the field keep the previous 12 hour behaviour
        let old: Settings = serde_json::from_str(r#"{"theme":"dark"}"#).unwrap();
        assert_eq!(old.sub_refresh_interval, "12h");
        let mut broken: Settings = serde_json::from_str(r#"{"subRefreshInterval":"weekly"}"#).unwrap();
        broken.normalize();
        assert_eq!(broken.sub_refresh_interval, "12h");
    }

    #[test]
    fn subscription_auto_refresh_respects_interval_and_skips_inline_sources() {
        let now = 1_000_000u64;
        let h = 3600u64;
        assert_eq!(sub_refresh_interval_secs("3h"), Some(3 * h));
        assert_eq!(sub_refresh_interval_secs("6h"), Some(6 * h));
        assert_eq!(sub_refresh_interval_secs("12h"), Some(12 * h));
        assert_eq!(sub_refresh_interval_secs("24h"), Some(24 * h));
        assert_eq!(sub_refresh_interval_secs("off"), None);
        assert_eq!(sub_refresh_interval_secs("bogus"), Some(12 * h));

        let four_hours_old = [("url", Some(now - 4 * h))];
        assert!(subscription_auto_refresh_due(four_hours_old, "3h", now));
        assert!(!subscription_auto_refresh_due(four_hours_old, "6h", now));
        assert!(!subscription_auto_refresh_due(four_hours_old, "12h", now));
        assert!(!subscription_auto_refresh_due(four_hours_old, "24h", now));

        let thirteen_hours_old = [("url", Some(now - 13 * h))];
        assert!(subscription_auto_refresh_due(thirteen_hours_old, "12h", now));
        assert!(!subscription_auto_refresh_due(thirteen_hours_old, "24h", now));
        let day_old = [("url", Some(now - 25 * h))];
        assert!(subscription_auto_refresh_due(day_old, "24h", now));

        // never refreshed yet: due unless automatic refresh is off
        assert!(subscription_auto_refresh_due([("url", None)], "24h", now));
        assert!(subscription_auto_refresh_due([("url", Some(u64::MAX))], "24h", now));
        assert!(!subscription_auto_refresh_due([("url", Some(now + h))], "off", now));
        assert!(!subscription_auto_refresh_due([("url", Some(now))], "3h", now));
        assert!(!subscription_auto_refresh_due([("url", None)], "off", now));
        assert!(!subscription_auto_refresh_due(day_old, "off", now));

        // static / inline sources never trigger a refresh, however old
        assert!(!subscription_auto_refresh_due([("inline", None), ("inline", Some(0))], "3h", now));
        assert!(!subscription_auto_refresh_due([("inline", Some(0)), ("url", Some(now - h))], "3h", now));
        assert!(subscription_auto_refresh_due([("inline", Some(0)), ("url", Some(now - 3 * h))], "3h", now));
        assert!(!subscription_auto_refresh_due([], "3h", now));
    }

    #[test]
    fn ai_guard_requires_dns_hijack_in_patched_and_normalized_settings() {
        let mut s = Settings::default();
        s.ai_guard.enabled = true;
        s.ai_guard.pinned_node_id = Some("US-LA-01".into());
        assert!(s.dns.hijack);

        // Disabling dns.hijack while AI Guard is enabled must be rejected.
        let err = s.patched(&json!({ "dns": { "hijack": false } })).unwrap_err();
        assert!(err.contains("AI 防泄露") && err.contains("DNS"), "unexpected err: {err}");

        // Other unrelated patches succeed when dns.hijack stays true.
        let ok = s.patched(&json!({ "theme": "dark" })).unwrap();
        assert!(ok.dns.hijack);

        // On-disk / imported settings with aiGuard.enabled=true and dns.hijack=false normalize to hijack=true.
        let loaded = Settings::from_value(json!({
            "aiGuard": { "enabled": true, "pinned_node_id": "US-LA-01" },
            "dns": { "hijack": false }
        }));
        assert!(loaded.ai_guard.enabled);
        assert!(loaded.dns.hijack, "Settings::from_value must force dns.hijack=true while AI Guard is enabled");

        // When AI Guard is disabled, dns.hijack=false remains allowed.
        let mut off = Settings::default();
        off.ai_guard.enabled = false;
        let off_patched = off.patched(&json!({ "dns": { "hijack": false } })).unwrap();
        assert!(!off_patched.dns.hijack);
    }

    #[test]
    fn normalize_cage_ports_preserves_probe_port_while_ai_guard_enabled_without_cages() {
        let mut s = Settings::default();
        s.ai_guard.enabled = true;
        s.ai_guard.pinned_node_id = Some("US-LA-01".into());
        s.cage_probe_port = Some(24567);
        assert!(s.cages.is_empty());

        // Unrelated non-reapply patches must NOT wipe cage_probe_port while AI Guard is enabled.
        for patch in [
            json!({ "theme": "dark" }),
            json!({ "language": "en" }),
            json!({ "nodeSort": "latency" }),
            json!({ "favoriteNodes": ["US-LA-01"] }),
        ] {
            let next = s.patched(&patch).unwrap();
            assert_eq!(
                next.cage_probe_port,
                Some(24567),
                "patch {patch} must preserve cage_probe_port when AI Guard is enabled and cages is empty"
            );
            s = next;
        }

        // Loading from disk with aiGuard.enabled=true and cages=[] preserves cage_probe_port.
        let reloaded = Settings::from_value(serde_json::to_value(&s).unwrap());
        assert_eq!(reloaded.cage_probe_port, Some(24567));

        // Zero port is still cleared.
        let zero = Settings::from_value(json!({
            "aiGuard": { "enabled": true, "pinned_node_id": "US-LA-01" },
            "cageProbePort": 0
        }));
        assert_eq!(zero.cage_probe_port, None);

        // When BOTH AI Guard is disabled AND cages is empty, cage_probe_port is cleared.
        let mut off = s.clone();
        off.ai_guard.enabled = false;
        let off_patched = off.patched(&json!({ "theme": "light" })).unwrap();
        assert_eq!(off_patched.cage_probe_port, None);
    }

    #[test]
    fn allow_http_subscriptions_defaults_off_and_is_backward_compatible() {
        let s = Settings::default();
        assert!(!s.allow_http_subscriptions, "allow_http_subscriptions must default OFF");

        // Old config JSON without the field loads cleanly as OFF.
        let legacy: Settings = serde_json::from_value(json!({ "theme": "dark" })).unwrap();
        assert!(!legacy.allow_http_subscriptions);
        let legacy_loaded = Settings::from_value(json!({ "theme": "dark" }));
        assert!(!legacy_loaded.allow_http_subscriptions);

        // Corrupt non-boolean value recovers safely to OFF without dropping sibling fields.
        let corrupt = Settings::from_value(json!({ "theme": "dark", "allowHttpSubscriptions": "yes" }));
        assert_eq!(corrupt.theme, "dark");
        assert!(!corrupt.allow_http_subscriptions);
        assert!(s.patched(&json!({ "allowHttpSubscriptions": "yes" })).is_err());

        // Patching ON and OFF persists across save/load.
        let on = s.patched(&json!({ "allowHttpSubscriptions": true })).unwrap();
        assert!(on.allow_http_subscriptions);
        let d = std::env::temp_dir().join(format!("ofvpn-settings-http-sub-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("settings.json");
        on.save(&f).unwrap();
        let reloaded = Settings::load(&f);
        assert!(reloaded.allow_http_subscriptions);

        let off = reloaded.patched(&json!({ "allowHttpSubscriptions": false })).unwrap();
        assert!(!off.allow_http_subscriptions);
        off.save(&f).unwrap();
        assert!(!Settings::load(&f).allow_http_subscriptions);
        let _ = std::fs::remove_dir_all(&d);
    }
}

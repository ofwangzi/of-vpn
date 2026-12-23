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

use crate::backup;
use crate::deeplink;
use crate::nodepin;
use crate::platform;
use crate::settings::{write_atomic, CfIp, CfLineMeas, IspSettings, Profile, Settings, SourceMeta, MAX_PROFILES, MAX_PROFILE_NAME, OWN};
use crate::stats::{Failover, Stats};
use ofvpn_core::cfip::{self, CfSelection, SpeedtestOptions};
use ofvpn_core::clash::ClashClient;
use ofvpn_core::ipc::{self, CoreStatus, Request, Response};
use ofvpn_core::secrets::{keys, Secret, SecretStore};
use ofvpn_core::singbox::{generate, hy2_certificate_pin_version_error, GenOptions, IspExit, TAG_AUTO, TAG_ISP, TAG_PROXY};
use ofvpn_core::traffic::{Mode, TrafficSettings};
use crate::sysproxy::SysProxy;
use crate::updater;
use ofvpn_core::subscription::{self, Format, ParseReport, UserInfo};
use ofvpn_core::user_error::{self, UserError};
use ofvpn_core::version::CoreVersion;
use ofvpn_core::{geo, Node};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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

/// Largest pasted subscription body we parse. A URL fetch is capped at 2 MB by the HTTP layer; a
/// pasted link list or Clash YAML had no cap at all, and a 100 MB paste (or a malicious backup that
/// sets one) would be parsed — and deduped — on the UI thread.
pub const MAX_IMPORT: usize = 4 * 1024 * 1024;

pub fn now_s() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn logged(u: UserError) -> UserError {
    log::warn!("{}: {}", u.code, u.detail);
    u
}
fn ue_core(raw: &str) -> UserError {
    logged(classify_connection_error(raw))
}

/// Same text as the `ISP_ENTRY_EXCLUDED` table entry, so it classifies to that code.
const SELECTED_LINE_OUTSIDE_ISP: &str = "这条线路不在当前链式代理的入口范围内";
const SELECTED_LINE_UNAVAILABLE: &str = "所选线路当前不可用，请检查订阅和线路状态，或手动选择其他线路";

fn classify_connection_error(raw: &str) -> UserError {
    match raw {
        SELECTED_LINE_UNAVAILABLE => {
            UserError { code: "NO_SUCH_LINE", msg: raw.into(), detail: raw.into() }
        }
        _ => user_error::classify_core(raw),
    }
}
fn configured_core_version(settings: &Settings) -> CoreVersion {
    CoreVersion::parse(&settings.core_version).unwrap_or_else(|| {
        CoreVersion::parse(ofvpn_core::PINNED_SING_BOX_VERSION).expect("valid pinned sing-box version")
    })
}

fn ue(raw: &str) -> UserError {
    logged(user_error::classify(raw))
}
fn ue_sub(raw: &str) -> UserError {
    logged(user_error::classify_subscription(raw))
}
fn ue_up(raw: &str) -> UserError {
    logged(user_error::classify_upload(raw))
}
fn code(c: &'static str, detail: impl Into<String>) -> UserError {
    logged(UserError::from_code(c, detail))
}

/// Per-line gain of 优选 IP: the address the line uses today vs the rank-1 sampled edge.
///
/// Both numbers are a direct TCP connect to :443 — the same leg 优选 IP replaces — so they are
/// comparable, and neither goes through the tunnel (the app has its own `direct` rule for the
/// Cloudflare ranges on :443). Other ports are skipped on purpose: that rule does not cover them,
/// so the "base" would silently be measured through the proxy.
fn measure_cf_lines(nodes: &[Node], sel: &CfSelection, pins: &nodepin::Pins, ips: &[CfIp], at: u64) -> Vec<CfLineMeas> {
    let Some(best) = ips.first() else { return Vec::new() };
    let Ok(best_ip) = best.ip.parse::<Ipv4Addr>() else { return Vec::new() };
    let targets: Vec<&Node> = nodes.iter().filter(|n| n.port == 443 && sel.is_cf(n)).collect();
    let to = Duration::from_millis(1500);
    let ms = |d: Duration| (d.as_micros() as f64 / 1000.0 * 10.0).round() / 10.0;
    let mut out = Vec::new();
    for chunk in targets.chunks(8) {
        let res: Vec<Option<CfLineMeas>> = std::thread::scope(|s| {
            let hs: Vec<_> = chunk
                .iter()
                .map(|n| {
                    s.spawn(move || {
                        // 仅使用已通过远程 DoH 固定的地址或节点自身的 IP 字面量，严禁回退系统明文 DNS
                        let base = pins
                            .get(&n.server.to_ascii_lowercase())
                            .map(|p| p.ip)
                            .or_else(|| n.server.parse::<IpAddr>().ok())?;
                        let sni = match &n.kind {
                            ofvpn_core::NodeKind::Vless {
                                security: ofvpn_core::VlessSecurity::Tls { sni: Some(s), .. },
                                ..
                            } if !s.trim().is_empty() => s.as_str(),
                            _ => n.server.as_str(),
                        };
                        let b = cfip::tls_latency(SocketAddr::new(base, n.port), sni, to, 2)?;
                        let o = cfip::tls_latency(SocketAddr::new(std::net::IpAddr::V4(best_ip), n.port), sni, to, 2)?;
                        Some(CfLineMeas {
                            node: n.name.clone(),
                            server: n.server.clone(),
                            base_ms: ms(b),
                            ip: best_ip.to_string(),
                            ip_ms: ms(o),
                            at,
                        })
                    })
                })
                .collect();
            hs.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        out.extend(res.into_iter().flatten());
    }
    out
}

/// Trims and validates a 配置方案 name: empty or overlong names are refused, never silently cut.
fn profile_name(raw: &str) -> Result<String, UserError> {
    let n = raw.trim();
    if n.is_empty() || n.chars().count() > MAX_PROFILE_NAME {
        return Err(code("PROFILE_NAME", "profile name"));
    }
    Ok(n.to_string())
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
    fn has_active_connections(&self, clash: &ClashClient) -> Result<bool, String> {
        clash.has_active_connections().map_err(|e| e.to_string())
    }
    fn call(&self, req: &Request) -> Result<Response, String>;
    /// Startup must never infer service readiness from the mere existence of a pipe.
    fn startup_status(&self, _timeout: Duration) -> Result<Response, String> {
        self.call(&Request::Status)
    }
    fn startup_route_ready(&self) -> bool {
        true
    }
    /// How long a silent service is worth waiting for before offering the elevated repair.
    /// Zero when it is not installed at all.
    fn service_start_wait(&self) -> Duration {
        Duration::ZERO
    }
    /// Tests inject readiness here; production probes the authenticated Clash endpoint.
    fn is_ready(&self, clash: &ClashClient) -> bool {
        clash.alive()
    }
    /// Returns whether the live primary selector needed a change.
    fn select_primary_if_needed(&self, clash: &ClashClient, target: &str) -> Result<bool, String> {
        if clash.now(TAG_PROXY).map_err(|e| e.to_string())?.as_deref() == Some(target) {
            return Ok(false);
        }
        clash.select(TAG_PROXY, target).map_err(|e| e.to_string())?;
        Ok(true)
    }
    /// Install / repair the service (Windows: UAC prompt). Blocking.
    fn install(&self) -> Result<(), String>;
}

pub struct IpcBackend {
    pub install_dir: PathBuf,
}

impl CoreBackend for IpcBackend {
    fn startup_status(&self, timeout: Duration) -> Result<Response, String> {
        ipc::call_timeout(&Request::Status, timeout).map_err(|e| e.to_string())
    }
    #[cfg(windows)]
    fn startup_route_ready(&self) -> bool {
        startup::route_ready()
    }
    #[cfg(windows)]
    fn service_start_wait(&self) -> Duration {
        platform::service_start_wait()
    }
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

struct SecretChange {
    big: bool,
    key: String,
    before: Option<Secret>,
    after: Option<Secret>,
}

// A missing entry is valid. A failed read must abort before writing any file or
// applying a restore. Store errors may contain sensitive details; never log them.
fn backup_read_error(_: ofvpn_core::error::Error) -> UserError {
    code("BACKUP_CREDENTIAL_READ", "backup credential read failed")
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
    pub delay_test_failed: bool,
    /// "google" (line works, primary probe target unreachable) | "line" (both probes failed).
    pub delay_test_reason: Option<String>,
    /// Fallback probe latency for the "google" case; shown in the UI explanation.
    pub delay_fallback_ms: Option<u32>,
    /// Optimized local copy: 1-based index and the original line's name; None for originals.
    pub optimized_index: Option<u8>,
    pub optimized_base: Option<String>,
    /// IP an optimized copy dials (the original line's server otherwise).
    pub optimized_ip: Option<String>,
    pub hy2_bandwidth_key: Option<String>,
    pub geo: [f64; 2],
    /// 分组语义来源（所有自建源统一为 `"own"`，第三方源为订阅 `id`）。
    pub src: String,
    /// 真实订阅源 `id`，用于在多个自建 VPS 来源之间精确筛选与展示来源名称。
    pub source_id: String,
    pub insecure: bool,
    /// insecure and the source did not allow it, or a pin unsupported by this core, etc.
    pub skipped: bool,
    pub skip_reason: Option<String>,
    /// An excluded entry may still be a valid choice for the chain's exit.
    pub entry_excluded: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UiSource {
    pub id: String,
    pub name: String,
    pub own: bool,
    /// "self" | "third" — chosen at import, shown as a tag and drives the default auto flag.
    pub kind: String,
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

/// One row of the live connection list (see [`Ctl::connections`]).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UiConn {
    pub id: String,
    /// hostname when the core sniffed one, else the destination IP
    pub host: String,
    /// `host:port`
    pub dest: String,
    /// "tcp" | "udp"
    pub network: String,
    /// inbound that carried it: "tun" | "http" | "socks" | ...
    pub kind: String,
    /// file name of the process that opened it (empty when unknown)
    pub process: String,
    pub process_path: String,
    /// node → group → ... , leaf first
    pub chain: String,
    /// matched rule ("final" when nothing matched)
    pub rule: String,
    pub up: u64,
    pub down: u64,
    /// seconds since the connection was opened
    pub age: u64,
}

/// Tail of the service log, as handed over by the service (the client cannot read
/// `core-data\service.log` itself — SYSTEM + Administrators only).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UiLog {
    /// oldest first
    pub lines: Vec<String>,
    /// the file these came from (for "open it as Administrator")
    pub path: String,
    /// older lines exist that are not included
    pub truncated: bool,
}

/// One connectivity check through the active line (Google / Cloudflare / GitHub).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UiProbe {
    pub name: String,
    pub ms: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UiHealth {
    /// Outbound tag probed (the line the tunnel currently uses).
    pub line: String,
    pub targets: Vec<UiProbe>,
}

/// Runtime state of one policy group (fallback groups in particular).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UiGroupStatus {
    pub id: String,
    pub current: Option<String>,
    /// ok | manual | pending | dead
    pub state: String,
    pub pending_to: Option<String>,
    pub from_ip: Option<String>,
    pub to_ip: Option<String>,
}

#[derive(Debug, Clone)]
struct PendingGroupSwitch {
    from: String,
    to: String,
    from_ip: Option<String>,
    to_ip: Option<String>,
}

struct BuiltConfig {
    isp_enabled: bool,
    config: Value,
    fingerprint: [u8; 32],
    reload_safety: Option<reload::ReloadSafety>,
    primary_selector: usize,
    profile: Option<String>,
    selected: Option<String>,
    warnings: Vec<String>,
    traffic: TrafficSettings,
    group_members: BTreeMap<String, Vec<String>>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Reload {
    WhenIdle,
    Now,
}

/// Configuration inputs that can change outside the settings operation lock while the user
/// applies a pending reload. Keep the retry only if they still describe the same intent.
#[derive(PartialEq)]
struct PendingReloadRetry {
    routing: ofvpn_core::rules::Routing,
    cf_ips: Vec<CfIp>,
    pins: BTreeMap<String, IpAddr>,
}

impl PendingReloadRetry {
    fn snapshot(g: &Inner) -> Self {
        Self {
            routing: g.settings.routing.clone(),
            cf_ips: g.settings.cf_ips.clone(),
            pins: nodepin::usable(&g.pins),
        }
    }
}

/// 优选 IP, per line: whether the feature can touch this line at all, whether it does right now,
/// and what the last test measured. Eligibility is computed live from the node list (so it follows
/// subscription changes); the numbers come from the last test and carry its timestamp.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UiCfLine {
    pub node: String,
    pub server: String,
    pub port: u16,
    /// Display source: the subscription's name, or "自建 VPS" for self sources.
    pub source_name: String,
    pub self_hosted: bool,
    /// VLESS + TLS + WS/gRPC with a domain server — the only shape a 优选 IP can be swapped into
    pub capable: bool,
    /// ... and this run actually fronts it (cfMode 自动 / 仅指定)
    pub active: bool,
    /// why not (empty when active)
    pub reason: String,
    /// latency to the address the line uses today; the last test's number, else the live delay
    pub base_ms: Option<f64>,
    /// rank-1 优选 IP this was compared against
    pub best_ip: Option<String>,
    pub best_ms: Option<f64>,
    /// when the comparison was measured (unix seconds)
    pub at: Option<u64>,
}

/// A deep link waiting for confirmation (`clash://install-config?url=…`). Carries no token: the
/// dialog shows the host and a masked URL, and the real link never leaves the controller.
#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LinkOffer {
    /// host of the subscription, what the user can actually recognise
    pub host: String,
    /// the URL with its token masked, for the dialog
    pub masked: String,
    /// the name the link suggested
    pub name: Option<String>,
    /// the link asks to replace the own (ofVPN) subscription
    pub own: bool,
}

/// Every foreign DoH endpoint failed and no pin exists: connecting would be refused. The user
/// is asked once whether node names may be resolved through disclosed domestic DoH this time.
/// Only node names — general DNS policy (and thus Claude-style leak protection) never changes.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsFallbackOffer {
    /// how many node names need the fallback
    pub hosts: usize,
}

/// Progress of the running speed test's current stage, so the UI shows x/y instead of a spinner.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestProgress {
    pub stage: String,
    pub done: usize,
    pub total: usize,
}

/// Independent line latency test. IDs are the original outbound names.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeTestProgress {
    pub pending: Vec<String>,
    pub done: usize,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppState {
    pub conn: String,
    pub connection_epoch: u64,
    pub since: Option<u64>,
    pub selected: Option<String>,
    pub active: Option<String>,
    pub exit_ip: Option<String>,
    pub nodes: Vec<UiNode>,
    pub sources: Vec<UiSource>,
    pub test: String,
    pub tested: Vec<String>,
    /// What the connect is doing right now; "" unless connecting.
    pub conn_stage: String,
    pub pending_reload: bool,
    /// Speed-test progress of the current stage (nodes / latency / download); None unless running.
    pub test_progress: Option<TestProgress>,
    pub node_test: Option<NodeTestProgress>,
    pub cf_ips: Vec<CfIp>,
    pub prev_cf_ips: Vec<CfIp>,
    pub cf_tested_at: Option<u64>,
    pub settings: Value,
    pub isp: IspSettings,
    pub isp_has_password: bool,
    pub has_upload_key: bool,
    pub service: String,
    /// Connected (or down) but the service's kill switch is not armed / the service is gone.
    /// Only for takeover modes with TUN (system proxy only has no kill switch by design).
    pub protection_lost: bool,
    /// Takeover mode of the running core ("tun" | "proxy" | "both"); None while off.
    pub applied_mode: Option<String>,
    /// System proxy modes: another program changed the system proxy while connected.
    pub proxy_drift: bool,
    /// "idle" | "running" — 安装/修复核心服务 in progress (UAC prompt open).
    pub service_repair: String,
    pub core_version: String,
    pub pinned_core_version: String,
    pub app_version: String,
    /// Saved 配置方案, oldest first.
    pub profiles: Vec<Profile>,
    /// The profile that is in effect right now (derived by matching), None = 已修改.
    pub active_profile: Option<String>,
    /// 优选 IP per line (own subscription only), most relevant first.
    pub cf_lines: Vec<UiCfLine>,
    /// Runtime status of every policy group.
    pub group_status: Vec<UiGroupStatus>,
    /// A `clash://` / `ofvpn://` link is waiting for the user to confirm it. Never imported by
    /// itself: it came from a web page.
    pub link_offer: Option<LinkOffer>,
    /// Foreign DoH is unreachable and no pin exists: the user must consent to disclosed
    /// domestic resolution of node names (once) before this connect can proceed.
    pub dns_fallback_offer: Option<DnsFallbackOffer>,
    /// 客户端应用更新状态（静默/手动检查、后台预下载、红点提示与就绪安装包路径）。
    pub update: updater::UiUpdateState,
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
    /// Chinese sentence only. The raw cause stays in the log.
    pub error: Option<String>,
    pub error_code: Option<String>,
    pub suggested_name: Option<String>,
}

fn preview_err(format: &str, u: UserError) -> Preview {
    Preview { format: format.into(), error: Some(u.msg), error_code: Some(u.code.into()), ..Default::default() }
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

/// One explicit latency-test outcome for one line.
///
/// The primary probe goes to Google's generate_204 (the same URL urltest uses, so the numbers
/// stay comparable). A failure is re-probed against the user's fallback target: when that
/// succeeds the line is fine and only the primary target is unreachable for it.
#[derive(Debug, Clone, PartialEq)]
enum DelayProbe {
    Ok(u32),
    GoogleBlocked(u32),
    Unreachable,
}

impl DelayProbe {
    fn ms(&self) -> Option<u32> {
        match self {
            Self::Ok(ms) | Self::GoogleBlocked(ms) => Some(*ms),
            Self::Unreachable => None,
        }
    }
}

const PROBE_PRIMARY: &str = "https://www.gstatic.com/generate_204";

#[derive(Clone, Copy, PartialEq, Eq)]
enum SpeedtestOrigin {
    Manual,
    Scheduled,
}

#[derive(Default)]
struct Inner {
    settings: Settings,
    /// per source id: parsed nodes (source field set)
    parsed: BTreeMap<String, Vec<Node>>,
    masked: HashMap<String, String>,
    conn: String,
    since: Option<u64>,
    active: Option<String>,
    /// Tracks the running route, even while replacement settings are pending or rejected.
    applied_isp: bool,
    exit_ip: Option<String>,
    exit_ip_pending: Option<u64>,
    exit_ip_worker: bool,
    delays: HashMap<String, u32>,
    test: String,
    tested: Vec<String>,
    /// Keep a deferred run due without repeating the proxy delay stage on each scheduler tick.
    scheduled_cf_deferred: bool,
    /// Set while a speed test runs; 取消 flips it and the workers stop taking new work.
    test_cancel: Option<Arc<AtomicBool>>,
    node_test: Option<NodeTestProgress>,
    /// Explicit original-tag results take precedence over possibly stale urltest history.
    /// Keep node identity and connection epoch so a replaced subscription cannot inherit them.
    node_delays: HashMap<String, (u64, Node, DelayProbe)>,
    /// Policy-group watchdog state (runtime, reset with each connection epoch).
    group_fails: HashMap<String, u32>,
    group_current: HashMap<String, String>,
    /// 本次生效内核中各策略组实际包含的成员列表，确保回退只命中真实出站。
    group_available: HashMap<String, Vec<String>>,
    group_pending: HashMap<String, PendingGroupSwitch>,
    group_dead: HashSet<String>,
    /// Exit IP learned for a node while it was the globally active line; used to decide whether
    /// a failover stays on the same public IP (unknown counts as "different").
    node_exit_ips: HashMap<String, String>,
    /// What the connect is doing right now (解析节点地址 / 启动内核 / 接管流量); "" when not connecting.
    conn_stage: String,
    /// Speed-test progress: stage = nodes | latency | download; done/total of the current stage.
    test_stage: String,
    test_done: usize,
    test_total: usize,
    /// 使用 IPv6 was on but the machine has no IPv6 route: already told the user once this run.
    v6_notified: bool,
    /// Node names whose line went down on the current address: look them up again on the next
    /// connect, however recent the pin is (the server may have moved).
    suspect_hosts: HashSet<String>,
    service: String,
    protection_lost: bool,
    gen: u64,
    /// A failed Stop can still be shown as down, but only a new connect may restart it.
    disconnect_requested: bool,
    last_disconnect_epoch: u64,
    /// A settings/source change arrived since the last worker pass. Disconnect cancels it.
    reapply_pending: Option<Reload>,
    /// The running core is allowed to keep serving connections while an update waits.
    pending_reload: bool,
    /// 推迟重载后连续探测 Clash `/connections` 失败的次数，达到上限后回退为立即应用，防永久挂起。
    deferred_reload_probe_errs: u8,
    /// Exactly one worker owns the queue, including while waiting on connection_ops.
    reapply_worker: bool,
    clash: Option<Arc<ClashClient>>,
    stats: Stats,
    clip_offer: Option<String>,
    /// A deep link waiting for the user: the raw link stays here, only [`LinkOffer`] is emitted.
    link_offer: Option<(deeplink::DeepLink, LinkOffer)>,
    /// A domestic-DNS fallback consent waiting for the user (see [`DnsFallbackOffer`]).
    dns_fallback_offer: Option<DnsFallbackOffer>,
    last_cfg_warnings: Vec<String>,
    pins: nodepin::Pins,
    /// Takeover of the running core (set when it is up, cleared on disconnect).
    applied: Option<TrafficSettings>,
    /// From the last successful Start in this UI session. An adopted core has unknown settings.
    applied_fingerprint: Option<[u8; 32]>,
    applied_reload_safety: Option<reload::ReloadSafety>,
    /// Profile whose settings the RUNNING core was started with (None while off). The UI badge
    /// must reflect the running config, not the saved intent — a failed reapply keeps the old one.
    running_profile: Option<String>,
    proxy_drift: bool,
    repairing: bool,
    isp_has_password: bool,
    has_upload_key: bool,
    sources_rev: u64,
    preview_cache: Option<(String, bool, Instant, subscription::Fetched)>,
    last_net_resume: Option<Instant>,
    /// 防抖窗口内被抑制的最近一次恢复事件原因，窗口结束后补做一次尾随复核。
    net_resume_trailing: Option<String>,
    /// 应用内更新状态、已验签的远端清单以及可中止的后台下载取消标志。
    update: updater::UiUpdateState,
    update_checking: bool,
    update_retry: Option<UpdateRetry>,
    update_manifest: Option<updater::UpdateManifest>,
    update_cancel: Option<Arc<AtomicBool>>,
}

struct UpdateRetry {
    delay: Duration,
    not_before: Instant,
}

impl UpdateRetry {
    fn after_failure(previous: Option<&Self>, now: Instant) -> Self {
        let maximum = Duration::from_secs(updater::CHECK_INTERVAL_SECS);
        let delay = previous.map_or(Duration::from_secs(3600), |retry| (retry.delay * 2).min(maximum));
        Self { delay, not_before: now + delay }
    }
}

/// Longest a connect waits for old node addresses to be looked up again.
const CONNECT_PIN_WAIT: Duration = Duration::from_secs(4);

impl Inner {
    fn current_clash(&self, epoch: u64, client: &Arc<ClashClient>) -> bool {
        self.gen == epoch && self.clash.as_ref().is_some_and(|c| Arc::ptr_eq(c, client))
    }

    /// The line in use stopped working. Its server may have moved, so its name (every name in
    /// automatic mode, plus a chained exit node's) is looked up again on the next connect.
    fn suspect_active_hosts(&mut self) {
        let active = self.active.as_deref().unwrap_or_default();
        let exit = self.settings.isp.exit_node.as_deref().filter(|_| self.applied_isp);
        let auto = self.settings.selected.is_none();
        let hosts: Vec<String> = Ctl::all_nodes(self)
            .iter()
            .filter(|n| auto || n.name == active || Some(n.name.as_str()) == exit)
            .map(|n| n.server.to_ascii_lowercase())
            .filter(|h| h.parse::<IpAddr>().is_err())
            .collect();
        self.suspect_hosts.extend(hosts);
    }

    /// A new connection epoch invalidates measured delays and group state from the old tunnel.
    fn reset_group_runtime(&mut self) {
        self.node_delays.clear();
        self.group_fails.clear();
        self.group_current.clear();
        self.group_available.clear();
        self.group_pending.clear();
        self.group_dead.clear();
        self.node_exit_ips.clear();
    }
}

#[derive(Clone)]
pub struct Ctl {
    inner: Arc<Mutex<Inner>>,
    /// Serialize connection IO, including cancellation cleanup. State changes may cancel the
    /// current operation immediately; the next operation cannot start a core before it exits.
    connection_ops: Arc<Mutex<()>>,
    /// Serializes settings + secret mutations, including backup rollback / commit.
    data_ops: Arc<Mutex<()>>,
    /// One node-pin run at a time: the start-up background re-pin and a connect's `pin_missing`
    /// share it, so the late one re-checks the pins instead of racing a second full DoH round.
    repin_ops: Arc<Mutex<()>>,
    /// A newer exit request interrupts the old probe's retry delay.
    exit_ip_wake: Arc<Condvar>,
    /// The connect thread waits here for the user's answer to a [`DnsFallbackOffer`].
    dns_fallback_answer: Arc<(Mutex<Option<bool>>, Condvar)>,
    sink: Arc<dyn EventSink>,
    backend: Arc<dyn CoreBackend>,
    secrets: Arc<Secrets>,
    paths: Arc<Paths>,
    /// Node name → IP. None = foreign DoH ([`nodepin::DohResolver`], fresh per run); unit tests
    /// inject a fake (no network).
    pin_resolver: Option<PinResolver>,
    /// Does this machine have an IPv6 route? None = ask the OS ([`platform::has_global_ipv6`]);
    /// unit tests inject a fixed answer so the generated config is deterministic.
    ipv6_probe: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    #[cfg(test)]
    exit_ip_probe: Option<Arc<dyn Fn() -> Option<String> + Send + Sync>>,
    #[cfg(test)]
    cf_speedtest: Option<CfSpeedtest>,
    /// Current user's system proxy (P0-2 takeover modes with a system proxy).
    sysproxy: Arc<SysProxy>,
    /// 测试注入的订阅拉取器；生产环境为 None，直接调用 `subscription::fetch_with_proxy`。
    sub_fetcher: Option<SubFetcher>,
    /// 测试注入的双 TUN 虚拟网卡冲突探针；生产环境为 None，调用 `platform::detect_conflicting_tun()`。
    tun_conflict_probe: Option<Arc<dyn Fn() -> Option<String> + Send + Sync>>,
    /// 网络/休眠恢复防抖窗口（默认 3 秒，测试可覆写）。
    net_resume_debounce: Duration,
    /// 更新源列表（默认 GitHub Releases，后续可按序加入自建/R2 镜像），支持多源回退。
    update_endpoints: Vec<String>,
    /// 内置 Ed25519 公钥（64 位 hex），测试可注入测试公钥。
    update_pubkey_hex: String,
    /// 仅单测允许回环 HTTP 更新源，生产环境强制仅 HTTPS。
    update_allow_http_loopback: bool,
    /// 测试注入的安装包启动器；生产环境为 None，调用 `platform::launch_installer_update`。
    update_installer_launcher: Option<InstallerLauncher>,
    /// 测试注入的外链打开器；生产环境为 None，调用 `platform::open_external_url`。
    external_url_opener: Option<ExternalUrlOpener>,
}

pub type PinResolver = Arc<dyn Fn(&str) -> Option<std::net::IpAddr> + Send + Sync>;
pub type SubFetcher = Arc<dyn Fn(&Secret, Option<&str>) -> ofvpn_core::error::Result<subscription::Fetched> + Send + Sync>;
type InstallerLauncher = Arc<dyn Fn(&std::path::Path) -> Result<(), String> + Send + Sync>;
type ExternalUrlOpener = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;
#[cfg(test)]
type CfSpeedtest = Arc<dyn Fn(&[cfip::Cidr4], &SpeedtestOptions) -> Vec<cfip::IpResult> + Send + Sync>;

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

fn mode_id(m: Mode) -> &'static str {
    match m {
        Mode::Tun => "tun",
        Mode::Proxy => "proxy",
        Mode::Both => "both",
    }
}

fn format_label(_own: bool, f: &str) -> String {
    if f == "clash" {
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
            ["vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://", "anytls://", "hysteria://"]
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
        error_code: None,
        suggested_name: None,
    }
}

impl Ctl {
    pub fn new(paths: Paths, secrets: Secrets, backend: Arc<dyn CoreBackend>, sink: Arc<dyn EventSink>) -> Ctl {
        let settings = Settings::load(&paths.config_dir.join("settings.json"));
        let paths_cfg = paths.config_dir.clone();
        let stats = Stats::load(&paths.config_dir.join("stats.json"));
        let isp_has_password = secrets.small.get(keys::ISP_PASSWORD).ok().flatten().is_some();
        let has_upload_key = secrets.small.get(keys::UPLOAD_KEY).ok().flatten().is_some();
        let last_update_check_at = settings.last_update_check_at;
        let ctl = Ctl {
            connection_ops: Arc::new(Mutex::new(())),
            data_ops: Arc::new(Mutex::new(())),
            repin_ops: Arc::new(Mutex::new(())),
            exit_ip_wake: Arc::new(Condvar::new()),
            dns_fallback_answer: Arc::new((Mutex::new(None), Condvar::new())),
            inner: Arc::new(Mutex::new(Inner {
                settings,
                stats,
                conn: "off".into(),
                test: "idle".into(),
                service: "unknown".into(),
                isp_has_password,
                has_upload_key,
                update: updater::UiUpdateState { last_checked_at: last_update_check_at, ..Default::default() },
                ..Default::default()
            })),
            sink,
            backend,
            secrets: Arc::new(secrets),
            paths: Arc::new(paths),
            pin_resolver: if cfg!(test) { Some(Arc::new(|_: &str| Some(std::net::IpAddr::from([198, 51, 100, 77])))) } else { None },
            // Tests get "IPv6 works" so the generated configs stay deterministic.
            ipv6_probe: if cfg!(test) { Some(Arc::new(|| true)) } else { None },
            #[cfg(test)]
            exit_ip_probe: None,
            #[cfg(test)]
            cf_speedtest: None,
            sysproxy: Arc::new(SysProxy::platform(paths_cfg.join("sysproxy-backup.json"))),
            sub_fetcher: None,
            tun_conflict_probe: if cfg!(test) { Some(Arc::new(|| None)) } else { None },
            net_resume_debounce: Duration::from_secs(3),
            update_endpoints: updater::DEFAULT_ENDPOINTS.iter().map(|s| (*s).to_string()).collect(),
            update_pubkey_hex: updater::DEFAULT_PUBLIC_KEY_HEX.into(),
            update_allow_http_loopback: false,
            update_installer_launcher: None,
            external_url_opener: None,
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
        Self::reconcile_isp_selection(&mut g);
    }

    #[cfg(test)]
    pub(crate) fn set_pin_resolver(&mut self, r: PinResolver) {
        self.pin_resolver = Some(r);
    }

    #[cfg(test)]
    pub(crate) fn set_ipv6_probe(&mut self, f: impl Fn() -> bool + Send + Sync + 'static) {
        self.ipv6_probe = Some(Arc::new(f));
    }

    #[cfg(test)]
    pub(crate) fn set_sysproxy(&mut self, p: SysProxy) {
        self.sysproxy = Arc::new(p);
    }

    #[cfg(test)]
    pub(crate) fn set_sub_fetcher(&mut self, f: SubFetcher) {
        self.sub_fetcher = Some(f);
    }

    #[cfg(test)]
    pub(crate) fn set_tun_conflict_probe(&mut self, f: impl Fn() -> Option<String> + Send + Sync + 'static) {
        self.tun_conflict_probe = Some(Arc::new(f));
    }

    #[cfg(test)]
    pub(crate) fn set_net_resume_debounce(&mut self, d: Duration) {
        self.net_resume_debounce = d;
    }

    #[cfg(test)]
    pub(crate) fn set_update_config(&mut self, endpoints: Vec<String>, pubkey_hex: String, allow_http_loopback: bool) {
        self.update_endpoints = endpoints;
        self.update_pubkey_hex = pubkey_hex;
        self.update_allow_http_loopback = allow_http_loopback;
    }

    #[cfg(test)]
    pub(crate) fn set_update_installer_launcher(&mut self, f: impl Fn(&std::path::Path) -> Result<(), String> + Send + Sync + 'static) {
        self.update_installer_launcher = Some(Arc::new(f));
    }

    #[cfg(test)]
    pub(crate) fn set_external_url_opener(&mut self, f: impl Fn(&str) -> Result<(), String> + Send + Sync + 'static) {
        self.external_url_opener = Some(Arc::new(f));
    }

    /// 探测除 ofVPN 自身以外的活跃 TUN 虚拟网卡。
    fn detect_tun_conflict(&self, allowed_interface: Option<&str>) -> Option<String> {
        match &self.tun_conflict_probe {
            Some(f) => f(),
            None => platform::detect_conflicting_tun(allowed_interface),
        }
    }

    /// Node server names (all sources, also disabled ones), lower case, without IP literals.
    fn node_hosts(g: &Inner) -> Vec<String> {
        let core = configured_core_version(&g.settings);
        let mut hs: Vec<String> = g
            .parsed
            .values()
            .flatten()
            .filter(|node| hy2_certificate_pin_version_error(node, &core).is_none())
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
        let _run = self.repin_ops.lock().unwrap_or_else(|p| p.into_inner());
        self.repin_locked()
    }

    fn repin_after_import(&self) {
        let _run = self.repin_ops.lock().unwrap_or_else(|p| p.into_inner());
        self.repin_hosts_locked(true);
    }

    /// The actual pin run; callers hold [`Self::repin_ops`]. While connected, queries go
    /// through the tunnel (see [`Self::tunnel_doh`]), so a refresh never hands node names to
    /// an outside resolver.
    fn repin_locked(&self) -> bool {
        self.repin_hosts_locked(false)
    }

    fn repin_hosts_locked(&self, keep_fresh: bool) -> bool {
        let (hosts, pending, before) = {
            let g = self.lock();
            let hosts = Self::node_hosts(&g);
            let now = now_s();
            let pending: Vec<String> = hosts.iter().filter(|h| {
                !keep_fresh || g.pins.get(h.as_str()).is_none_or(|pin| {
                    pin.via != nodepin::PinVia::Foreign || now.saturating_sub(pin.at) >= nodepin::REFRESH_AFTER
                })
            }).cloned().collect();
            (hosts, pending, nodepin::usable(&g.pins))
        };
        let fresh = self.resolve_foreign(&pending);
        self.store_pins(&hosts, &fresh, nodepin::PinVia::Foreign);
        nodepin::usable(&self.lock().pins) != before
    }

    fn resolve_foreign(&self, hosts: &[String]) -> BTreeMap<String, IpAddr> {
        match &self.pin_resolver {
            Some(r) => nodepin::resolve_all(hosts, &**r),
            None => {
                let doh = self.tunnel_doh();
                nodepin::resolve_all(hosts, &|h: &str| doh.resolve(h))
            }
        }
    }

    /// Names of enabled nodes whose pin is a day old or whose line went down on it, split into
    /// the selected line's name and the rest.
    fn due_hosts(&self) -> (Vec<String>, Vec<String>) {
        let g = self.lock();
        let core = configured_core_version(&g.settings);
        let now = now_s();
        let nodes = Self::all_nodes(&g);
        let selected = nodes.iter()
            .find(|n| Some(n.name.as_str()) == g.settings.selected.as_deref())
            .map(|n| n.server.to_ascii_lowercase());
        let due: BTreeSet<String> = nodes.iter()
            .filter(|node| hy2_certificate_pin_version_error(node, &core).is_none())
            .map(|n| n.server.to_ascii_lowercase())
            .filter(|h| g.pins.get(h).is_some_and(|p| {
                g.suspect_hosts.contains(h) || now.saturating_sub(p.at) >= nodepin::REFRESH_AFTER
            }))
            .collect();
        due.into_iter().partition(|h| Some(h) == selected.as_ref())
    }

    /// Before connecting: look up old or suspect addresses again, so a server that moved is found
    /// without restarting the app. The wait is bounded because foreign DoH may be blocked here;
    /// the saved addresses are then used as before, and a late answer is applied once idle.
    fn refresh_due_pins(&self, epoch: u64) {
        if self.lock().conn != "connecting" || self.due_hosts() == Default::default() {
            return;
        }
        let late = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let (me, gave_up) = (self.clone(), late.clone());
        std::thread::spawn(move || {
            // Dropped when the lookup ends, also on a panic: that is what wakes the waiter.
            let _done = tx;
            let _run = me.repin_ops.lock().unwrap_or_else(|p| p.into_inner());
            let before = nodepin::usable(&me.lock().pins);
            // An earlier run may have refreshed them while we waited for the lock.
            let (selected, rest) = me.due_hosts();
            for hosts in [selected, rest].iter().filter(|hosts| !hosts.is_empty()) {
                let fresh = me.resolve_foreign(hosts);
                let known = Self::node_hosts(&me.lock());
                me.store_pins(&known, &fresh, nodepin::PinVia::Foreign);
            }
            if gave_up.load(Ordering::SeqCst) && nodepin::usable(&me.lock().pins) != before {
                me.queue_reapply(Reload::WhenIdle);
            }
        });
        let deadline = Instant::now() + CONNECT_PIN_WAIT;
        while !self.aborted(epoch) && Instant::now() < deadline {
            if rx.recv_timeout(Duration::from_millis(100)) == Err(std::sync::mpsc::RecvTimeoutError::Disconnected) {
                return;
            }
        }
        late.store(true, Ordering::SeqCst);
    }

    /// Foreign DoH transport for the current state: through the tunnel while connected (zero
    /// leak), direct otherwise. TUN takes this process's sockets over at the IP layer (public
    /// DNS ranges are routed via the proxy, never the app's direct-bypass rule); system-proxy
    /// mode must dial the local mixed inbound explicitly — our own sockets do not honour the
    /// system proxy.
    fn tunnel_doh(&self) -> nodepin::DohResolver {
        let via_proxy = {
            let g = self.lock();
            if g.conn == "on" {
                g.applied.as_ref().filter(|a| a.mode.system_proxy()).map(|a| a.proxy_port)
            } else {
                None
            }
        };
        via_proxy
            .and_then(|p| nodepin::DohResolver::proxied(&format!("http://127.0.0.1:{p}")).ok())
            .unwrap_or_default()
    }

    fn store_pins(&self, hosts: &[String], fresh: &BTreeMap<String, std::net::IpAddr>, via: nodepin::PinVia) {
        let pins = {
            let mut g = self.lock();
            g.pins = nodepin::merge(&g.pins, hosts, fresh, now_s(), via);
            g.suspect_hosts.retain(|h| !fresh.contains_key(h));
            g.pins.clone()
        };
        let body = serde_json::to_string(&pins).unwrap_or_default();
        if let Err(e) = self.secrets.big.set(keys::NODE_IPS, &Secret::new(body)) {
            log::warn!("node pins not saved: {e}");
        }
    }

    fn has_unpinned(&self) -> bool {
        let g = self.lock();
        let core = configured_core_version(&g.settings);
        Self::all_nodes(&g)
            .iter()
            .filter(|node| hy2_certificate_pin_version_error(node, &core).is_none())
            .map(|n| n.server.to_ascii_lowercase())
            .any(|h| h.parse::<std::net::IpAddr>().is_err() && !g.pins.contains_key(&h))
    }

    /// Unpinned name hosts of enabled sources only (the fallback must not resolve names the
    /// user disabled).
    fn unpinned_hosts(&self) -> Vec<String> {
        let g = self.lock();
        let core = configured_core_version(&g.settings);
        let mut hs: Vec<String> = Self::all_nodes(&g)
            .iter()
            .filter(|node| hy2_certificate_pin_version_error(node, &core).is_none())
            .map(|n| n.server.to_ascii_lowercase())
            .filter(|h| h.parse::<std::net::IpAddr>().is_err() && !g.pins.contains_key(h))
            .collect();
        hs.sort();
        hs.dedup();
        hs
    }

    fn check_hy2_pin_compatibility(g: &Inner) -> Result<(), String> {
        let core = configured_core_version(&g.settings);
        let (nodes, source_ids) = Self::all_nodes_with_source(g);
        let isp = &g.settings.isp;
        let exit = if isp.enabled && isp.exit_kind == "node" {
            isp.exit_node.as_deref().map(str::trim)
        } else {
            None
        };
        let selected = g.settings.selected.as_deref();
        let candidates = nodes.iter().filter(|node| {
            Self::node_security_skip_reason(g, node).is_none()
                && (exit == Some(node.name.as_str())
                    || Self::node_in_isp_entry(isp, node, source_ids.get(&node.name)))
        });
        let mut incompatible_entry = None;
        let mut other_entry = false;
        for node in candidates {
            let is_exit = exit == Some(node.name.as_str());
            if let Some(error) = hy2_certificate_pin_version_error(node, &core) {
                if is_exit || selected == Some(node.name.as_str()) {
                    return Err(error.to_string());
                }
                incompatible_entry = Some(error);
            } else if !is_exit {
                other_entry = true;
            }
        }
        if selected.is_none() && !other_entry {
            if let Some(error) = incompatible_entry {
                return Err(error.to_string());
            }
        }
        Ok(())
    }

    /// Before connecting: every node name needs a pin. Waits for an in-flight pin run (the
    /// start-up background re-pin) instead of racing a second full DoH round, then resolves
    /// what is still missing through foreign DoH. If names remain unpinned, the disclosed
    /// domestic fallback applies per the user's policy — "ask" offers a one-time consent when
    /// the connect would otherwise be refused. Never a silent downgrade; node names only.
    fn ensure_pins(&self, epoch: u64) -> Result<(), String> {
        if !self.has_unpinned() {
            self.refresh_due_pins(epoch);
            return Ok(());
        }
        {
            let _run = self.repin_ops.lock().unwrap_or_else(|p| p.into_inner());
            if self.has_unpinned() {
                self.repin_locked();
            }
        }
        let missing = self.unpinned_hosts();
        if missing.is_empty() {
            return Ok(());
        }
        // Partial loss connects with the pinned nodes (the generator skips unpinned names);
        // only a total loss — nothing usable left — needs the fallback / consent decision.
        let refused = {
            let g = self.lock();
            let core = configured_core_version(&g.settings);
            !Self::all_nodes(&g).iter()
                .filter(|node| hy2_certificate_pin_version_error(node, &core).is_none())
                .any(|n| n.server.parse::<IpAddr>().is_ok() || g.pins.contains_key(&n.server.to_ascii_lowercase()))
        };
        let policy = self.lock().settings.node_dns_fallback.clone();
        match policy.as_str() {
            "allow" => {
                self.domestic_fallback();
                Ok(())
            }
            "never" => {
                if refused { Err(nodepin::ALL_UNRESOLVED.into()) } else { Ok(()) }
            }
            _ => {
                if !refused {
                    return Ok(());
                }
                self.ask_dns_fallback(epoch, missing.len())?;
                self.domestic_fallback();
                Ok(())
            }
        }
    }

    /// One-time consent: block this connect until the user answers, cancels, or 120 s pass.
    fn ask_dns_fallback(&self, epoch: u64, hosts: usize) -> Result<(), String> {
        let (lock, cv) = &*self.dns_fallback_answer;
        *lock.lock().unwrap_or_else(|p| p.into_inner()) = None;
        self.lock().dns_fallback_offer = Some(DnsFallbackOffer { hosts });
        self.emit();
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut g = lock.lock().unwrap_or_else(|p| p.into_inner());
        while g.is_none() && !self.aborted(epoch) && Instant::now() < deadline {
            let (ng, _) = cv.wait_timeout(g, Duration::from_millis(500)).unwrap_or_else(|p| p.into_inner());
            g = ng;
        }
        let answer = *g;
        drop(g);
        self.lock().dns_fallback_offer = None;
        self.emit();
        if self.aborted(epoch) {
            return Err("cancelled".into());
        }
        match answer {
            Some(true) => Ok(()),
            Some(false) => Err(nodepin::ALL_UNRESOLVED.into()),
            None => Err("等待确认超时，已取消连接".into()),
        }
    }

    /// The consent dialog's answer. `remember` stores the choice so the dialog never repeats.
    pub fn answer_dns_fallback(&self, allow: bool, remember: bool) {
        let had = self.lock().dns_fallback_offer.take().is_some();
        if remember {
            let settings = {
                let mut g = self.lock();
                g.settings.node_dns_fallback = if allow { "allow" } else { "never" }.into();
                g.settings.clone()
            };
            self.save_settings(&settings);
        }
        let (lock, cv) = &*self.dns_fallback_answer;
        *lock.lock().unwrap_or_else(|p| p.into_inner()) = Some(allow);
        cv.notify_all();
        if had || remember {
            self.emit();
        }
    }

    /// Disclosed domestic DoH for the missing node names only. Pins are marked Domestic so the
    /// post-connect tunnel refresh replaces them. Says what happened — never silent.
    fn domestic_fallback(&self) {
        let _run = self.repin_ops.lock().unwrap_or_else(|p| p.into_inner());
        let missing = self.unpinned_hosts();
        if missing.is_empty() {
            return;
        }
        let doh = nodepin::DohResolver::domestic();
        let fresh = match &self.pin_resolver {
            Some(r) => nodepin::resolve_all(&missing, &**r),
            None => nodepin::resolve_all(&missing, &|h: &str| doh.resolve(h)),
        };
        if fresh.is_empty() {
            return;
        }
        let hosts = {
            let g = self.lock();
            Self::node_hosts(&g)
        };
        self.store_pins(&hosts, &fresh, nodepin::PinVia::Domestic);
        self.toast(
            "节点地址经国内加密 DNS 解析",
            Some("境外加密 DNS 不可达，本次节点域名由阿里 DNS（223.5.5.5 / 223.6.6.6）解析，国内 DNS 服务商可见节点域名。连接建立后会自动经隧道重新解析替换。".into()),
            "warn",
        );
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
                // A core adopted from an earlier run may be serving connections right now.
                if me.repin() {
                    me.queue_reapply(Reload::WhenIdle);
                }
            });
        }
    }

    // ── state ──

    fn all_nodes_with_source(g: &Inner) -> (Vec<Node>, HashMap<String, String>) {
        // own first, then third-party in settings order; unique tags across sources
        let mut out = Vec::new();
        let mut src_ids = Vec::new();
        for m in g.settings.sources.iter().filter(|m| m.enabled) {
            if let Some(ns) = g.parsed.get(&m.id) {
                for n in ns {
                    out.push(n.clone());
                    src_ids.push(m.id.clone());
                }
            }
        }
        subscription::dedupe_names(&mut out);
        let mut by_name = HashMap::with_capacity(out.len());
        for (n, sid) in out.iter().zip(src_ids) {
            by_name.insert(n.name.clone(), sid);
        }
        (out, by_name)
    }

    fn all_nodes(g: &Inner) -> Vec<Node> {
        Self::all_nodes_with_source(g).0
    }

    /// 返回包含本地 CF 优选副本在内的全量已展开节点列表，供手动点选与配置生成保持同口径。
    fn expanded_nodes(g: &Inner) -> Vec<Node> {
        let cf_ips: Vec<Ipv4Addr> = g.settings.cf_ips.iter().filter_map(|c| c.ip.parse().ok()).collect();
        cfip::expand(&Self::all_nodes(g), &g.settings.cf_selection(), &cf_ips)
    }

    fn expanded_nodes_with_source(g: &Inner) -> (Vec<Node>, HashMap<String, String>) {
        let (nodes, mut source_ids) = Self::all_nodes_with_source(g);
        let ips: Vec<Ipv4Addr> = g.settings.cf_ips.iter().filter_map(|ip| ip.ip.parse().ok()).collect();
        let expanded = cfip::expand_indexed(&nodes, &g.settings.cf_selection(), &ips)
            .into_iter()
            .map(|(node, copy)| {
                if let Some((_, base)) = copy {
                    if let Some(id) = source_ids.get(&base).cloned() {
                        source_ids.entry(node.name.clone()).or_insert(id);
                    }
                }
                node
            })
            .collect();
        (expanded, source_ids)
    }

    /// 优选 IP per line. Own subscription only: `cfip::expand` never touches third-party sources,
    /// which is a real limitation and is reported as a count instead of being hidden.
    fn cf_rows(g: &Inner, nodes: &[Node]) -> Vec<UiCfLine> {
        let sel = g.settings.cf_selection();
        let mode = g.settings.cf_mode.as_str();
        let mut rows = Vec::new();
        // Every source is listed: optimization is shape-based, not identity-based.
        for n in nodes {
            let capable = n.is_cf_capable() && !n.server_is_ip();
            let active = capable && sel.is_cf(n);
            let reason = if !capable {
                if n.server_is_ip() {
                    "服务端写的是 IP，没有域名可以换".to_string()
                } else {
                    format!("{} 换不了 IP（需要 VLESS + TLS + WS/gRPC）", subscription::proto_label(n.protocol()))
                }
            } else if active {
                String::new()
            } else if mode == "none" {
                "优选已关闭".to_string()
            } else {
                "不在指定的线路里".to_string()
            };
            let m = g.settings.cf_lines.iter().find(|m| m.node == n.name);
            let source_name = if n.is_own() {
                "自建 VPS".to_string()
            } else {
                g.settings.source(&n.source).map(|s| s.name.clone()).unwrap_or_default()
            };
            rows.push(UiCfLine {
                node: n.name.clone(),
                server: n.server.clone(),
                port: n.port,
                source_name,
                self_hosted: n.is_own(),
                capable,
                active,
                reason,
                // 仅展示同口径的直连测速对比结果或单点实时测速结果，不回退到混杂的历史 delays
                base_ms: m.map(|m| m.base_ms).or_else(|| {
                    g.node_delays
                        .get(&n.name)
                        .filter(|(epoch, _, _)| *epoch == g.gen)
                        .and_then(|(_, _, p)| p.ms())
                        .filter(|v| *v > 0)
                        .map(|v| v as f64)
                }),
                best_ip: m.map(|m| m.ip.clone()),
                best_ms: m.map(|m| m.ip_ms),
                at: m.map(|m| m.at),
            });
        }
        // used lines first, then the ones that merely could be, then the rest
        rows.sort_by_key(|r| (!r.active, !r.capable));
        rows
    }

    fn node_skip_reason(g: &Inner, n: &Node, core: &CoreVersion) -> Option<String> {
        Self::node_security_skip_reason(g, n).or_else(|| {
            hy2_certificate_pin_version_error(n, core).map(|_| user_error::msg("HY2_CERT_PIN_UNSUPPORTED").into())
        })
    }

    fn node_security_skip_reason(g: &Inner, n: &Node) -> Option<String> {
        let m = g.settings.sources.iter().find(|m| (m.is_own() && n.is_own()) || m.id == n.source)?;
        if let Some(why) = n.insecure_reason() {
            if n.is_own() || !m.allow_insecure {
                return Some(match why {
                    ofvpn_core::Insecure::SkipVerify => user_error::msg("LINE_INSECURE").into(),
                    ofvpn_core::Insecure::Plaintext => "这条线路没有加密（明文传输），已略过".into(),
                });
            }
        }
        if n.is_own()
            && matches!(n.kind, ofvpn_core::NodeKind::Hysteria2 { certificate_sha256: None, public_key_sha256: None, .. })
        {
            return Some(user_error::msg("LINE_NO_PIN").into());
        }
        None
    }

    pub fn state(&self) -> AppState {
        let g = self.lock();
        let isp_has_password = g.isp_has_password;
        let has_upload_key = g.has_upload_key;
        let core =
            configured_core_version(&g.settings);
        let (nodes, source_ids) = Self::all_nodes_with_source(&g);
        let cf_ips: Vec<Ipv4Addr> = g.settings.cf_ips.iter().filter_map(|c| c.ip.parse().ok()).collect();
        let ui_nodes: Vec<UiNode> = cfip::iter_expanded(&nodes, &g.settings.cf_selection(), &cf_ips)
            .map(|(n, copy)| {
                let gg = geo::lookup(&n.name);
                // Explicit tests measure this exact tag; history is per tag too (originals and
                // copies are compared side by side, so never mix their readings).
                let delay_test = g.node_delays.get(&n.name).filter(|(epoch, node, _)| *epoch == g.gen && node == n.as_ref());
                let (explicit_ms, probe_reason, fallback_ms) = match delay_test.map(|t| &t.2) {
                    Some(DelayProbe::Ok(ms)) => (Some(*ms), None, None),
                    Some(DelayProbe::GoogleBlocked(fb)) => (None, Some("google".to_string()), Some(*fb)),
                    Some(DelayProbe::Unreachable) => (None, Some("line".to_string()), None),
                    None => (None, None, None),
                };
                let best = explicit_ms.or_else(|| {
                    if delay_test.is_some() {
                        return None;
                    }
                    g.delays.get(&n.name).filter(|v| **v > 0).copied()
                });
                let reason = Self::node_skip_reason(&g, &n, &core);
                let (opt_index, opt_base) = copy.unzip();
                let opt_ip = copy.as_ref().map(|_| n.server.clone());
                let real_source_id = opt_base
                    .and_then(|b| source_ids.get(b))
                    .or_else(|| source_ids.get(&n.name))
                    .cloned()
                    .unwrap_or_else(|| if n.is_own() { OWN.into() } else { n.source.clone() });
                UiNode {
                    id: n.name.clone(),
                    name: n.name.clone(),
                    city: gg.city.clone(),
                    group: n.group().into(),
                    proto: subscription::proto_label(n.protocol()),
                    ms: best,
                    delay_test_failed: probe_reason.is_some(),
                    delay_test_reason: probe_reason,
                    delay_fallback_ms: fallback_ms,
                    optimized_index: opt_index,
                    optimized_base: opt_base.map(str::to_owned),
                    optimized_ip: opt_ip,
                    hy2_bandwidth_key: n.hy2_bandwidth_key(),
                    geo: [gg.lon, gg.lat],
                    src: if n.is_own() { OWN.into() } else { n.source.clone() },
                    source_id: real_source_id,
                    insecure: n.is_insecure(),
                    skipped: reason.is_some(),
                    skip_reason: reason,
                    entry_excluded: !Self::node_in_isp_entry(&g.settings.isp, &n, source_ids.get(&n.name)),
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
                kind: m.kind.clone(),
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
        let cf_lines = Self::cf_rows(&g, &nodes);
        let group_status = g.settings.routing.groups.iter().map(|gr| {
            let pending = g.group_pending.get(&gr.id);
            let manual = gr.manual_member.clone();
            // An auto group's real member is only known from the core (urltest); guessing the
            // first member would show a line the tunnel is not using.
            let first_if_fallback = (gr.kind == ofvpn_core::rules::GroupKind::Fallback)
                .then(|| {
                    g.group_available
                        .get(&gr.id)
                        .and_then(|v| v.first())
                        .cloned()
                        .or_else(|| gr.members.first().cloned())
                })
                .flatten();
            let current = manual.clone()
                .or_else(|| g.group_current.get(&gr.id).cloned())
                .or(first_if_fallback);
            let state = if pending.is_some() {
                "pending"
            } else if manual.is_some() {
                "manual"
            } else if g.group_dead.contains(&gr.id) {
                "dead"
            } else {
                "ok"
            };
            UiGroupStatus {
                id: gr.id.clone(),
                current,
                state: state.into(),
                pending_to: pending.map(|p| p.to.clone()),
                from_ip: pending.and_then(|p| p.from_ip.clone()),
                to_ip: pending.and_then(|p| p.to_ip.clone()),
            }
        }).collect();
        let mut settings = serde_json::to_value(&g.settings).unwrap_or(Value::Null);
        if let Some(o) = settings.as_object_mut() {
            for k in ["sources", "cfIps", "prevCfIps", "cfLines", "isp", "clipboardSeen", "profiles"] {
                o.remove(k);
            }
        }
        AppState {
            connection_epoch: g.gen,
            conn: g.conn.clone(),
            since: g.since,
            selected: g.settings.selected.clone(),
            active: g.active.clone(),
            exit_ip: g.exit_ip.clone(),
            nodes: ui_nodes,
            sources,
            test: g.test.clone(),
            tested: g.tested.clone(),
            conn_stage: g.conn_stage.clone(),
            pending_reload: g.pending_reload,
            test_progress: if g.test == "running" {
                Some(TestProgress { stage: g.test_stage.clone(), done: g.test_done, total: g.test_total })
            } else {
                None
            },
            node_test: g.node_test.clone(),
            cf_ips: g.settings.cf_ips.clone(),
            prev_cf_ips: g.settings.prev_cf_ips.clone(),
            cf_tested_at: g.settings.cf_tested_at,
            settings,
            isp: g.settings.isp.clone(),
            isp_has_password,
            has_upload_key,
            service: g.service.clone(),
            protection_lost: g.protection_lost,
            applied_mode: g.applied.as_ref().map(|t| mode_id(t.mode).to_string()),
            proxy_drift: g.proxy_drift,
            service_repair: if g.repairing { "running" } else { "idle" }.into(),
            core_version: g.settings.core_version.clone(),
            pinned_core_version: ofvpn_core::PINNED_SING_BOX_VERSION.into(),
            app_version: env!("CARGO_PKG_VERSION").into(),
            profiles: g.settings.profiles.clone(),
            active_profile: if matches!(g.conn.as_str(), "on" | "down") {
                g.running_profile.clone()
            } else {
                g.settings.active_profile().map(|p| p.id.clone())
            },
            cf_lines,
            group_status,
            link_offer: g.link_offer.as_ref().map(|(_, o)| o.clone()),
            dns_fallback_offer: g.dns_fallback_offer.clone(),
            update: g.update.clone(),
        }
    }

    pub fn stats(&self) -> Stats {
        self.lock().stats.clone()
    }

    // ── live connections ──

    /// What the core is carrying right now (Clash-style connection list). Read-only: the core
    /// owns these; closing one only drops that socket.
    pub fn connections(&self) -> Result<Vec<UiConn>, UserError> {
        let clash = self.lock().clash.clone().ok_or_else(|| code("NOT_CONNECTED", "not connected"))?;
        let list = clash.connections().map_err(|e| ue_core(&e.to_string()))?;
        let now = now_s();
        let mut out: Vec<UiConn> = list
            .iter()
            .map(|c| {
                let process = c
                    .metadata
                    .process_path
                    .rsplit(['\\', '/'])
                    .next()
                    .unwrap_or_default()
                    .to_string();
                UiConn {
                    id: c.id.clone(),
                    host: c.host().to_string(),
                    dest: c.dest(),
                    network: c.metadata.network.clone(),
                    kind: c.metadata.kind.clone(),
                    process,
                    process_path: c.metadata.process_path.clone(),
                    // chains: [proxy, auto, node] — show the node first, the way the UI reads
                    chain: c.chains.iter().rev().cloned().collect::<Vec<_>>().join(" → "),
                    rule: if c.rule_payload.is_empty() { c.rule.clone() } else { format!("{}:{}", c.rule, c.rule_payload) },
                    up: c.upload,
                    down: c.download,
                    age: c.age_secs(now),
                }
            })
            .collect();
        // busiest first: what the user is looking for is usually moving bytes
        out.sort_by_key(|c| std::cmp::Reverse(c.up + c.down));
        Ok(out)
    }

    pub fn close_connection(&self, id: &str) -> Result<(), UserError> {
        let clash = self.lock().clash.clone().ok_or_else(|| code("NOT_CONNECTED", "not connected"))?;
        clash.close_connection(id).map_err(|e| ue_core(&e.to_string()))
    }

    pub fn close_all_connections(&self) -> Result<(), UserError> {
        let clash = self.lock().clash.clone().ok_or_else(|| code("NOT_CONNECTED", "not connected"))?;
        clash.close_all().map_err(|e| ue_core(&e.to_string()))
    }

    /// Tail of the service log (newest `lines` lines, oldest first). Available whether or not the
    /// tunnel is up: the interesting part is usually why it is down.
    pub fn logs(&self, lines: usize) -> Result<UiLog, UserError> {
        match self.backend.call(&Request::Logs { lines }) {
            Ok(Response::Logs { lines, path, truncated }) => Ok(UiLog {
                lines: lines.into_iter().map(|l| redact_diagnostic_text(&l)).collect(),
                path,
                truncated,
            }),
            Ok(Response::Error { message }) => Err(ue(&message)),
            Ok(_) => Err(code("SERVICE_BAD_ANSWER", "unexpected answer for logs")),
            Err(e) => Err(ue(&e)),
        }
    }

    /// 读取客户端应用日志（`ofvpn.log`）尾部并做统一脱敏。
    pub fn app_logs(&self, lines: usize) -> Result<UiLog, UserError> {
        let want = if lines == 0 { 500 } else { lines.clamp(1, 2000) };
        let path = self.paths.config_dir.join(crate::applog::LOG_FILE);
        let (raw, truncated) = crate::applog::tail(&path, want).map_err(|e| ue(&e.to_string()))?;
        Ok(UiLog {
            lines: raw.into_iter().map(|l| redact_diagnostic_text(&l)).collect(),
            path: path.to_string_lossy().into_owned(),
            truncated,
        })
    }

    /// 导出脱敏后的运行诊断报告到本地 `diagnostics` 目录，并返回文件路径。
    pub fn export_diagnostics(&self) -> Result<String, UserError> {
        let app_log = self.app_logs(300)?;
        let svc_log = self.logs(300);
        let (summary, snap) = {
            let g = self.lock();
            let enabled_sources = g.settings.sources.iter().filter(|m| m.enabled).count();
            let total_nodes: usize = g.parsed.values().map(Vec::len).sum();
            let pin_foreign = g.pins.values().filter(|p| p.via == nodepin::PinVia::Foreign).count();
            let pin_domestic = g.pins.values().filter(|p| p.via == nodepin::PinVia::Domestic).count();
            let applied = g.applied.as_ref().map(|a| format!("{:?} port={} ipv6={}", a.mode, a.proxy_port, a.ipv6));
            let text = format!(
                "ofVPN Diagnostic Report\n\
                 generated_at_unix: {}\n\
                 os: {} ({})\n\
                 app_version: {}\n\
                 core_version: {}\n\
                 service_status: {}\n\
                 conn: {}\n\
                 conn_stage: {}\n\
                 protection_lost: {}\n\
                 proxy_drift: {}\n\
                 traffic_mode: {:?} ipv6_cfg={} allow_lan={} port={}\n\
                 applied: {}\n\
                 fixed_exit: configured={} applied={}\n\
                 dns: remote={} cn={} fakeip={} hijack={}\n\
                 sources_enabled: {}/{} nodes_parsed: {}\n\
                 pins: foreign={} domestic={}\n",
                now_s(),
                std::env::consts::OS,
                std::env::consts::ARCH,
                env!("CARGO_PKG_VERSION"),
                g.settings.core_version,
                g.service,
                g.conn,
                g.conn_stage,
                g.protection_lost,
                g.proxy_drift,
                g.settings.traffic.mode,
                g.settings.traffic.ipv6,
                g.settings.traffic.allow_lan,
                g.settings.traffic.proxy_port,
                applied.unwrap_or_else(|| "none".into()),
                g.settings.isp.enabled,
                g.applied_isp,
                g.settings.dns.remote,
                g.settings.dns.cn,
                g.settings.dns.fakeip,
                g.settings.dns.hijack,
                enabled_sources,
                g.settings.sources.len(),
                total_nodes,
                pin_foreign,
                pin_domestic,
            );
            (text, self.paths.config_dir.join("diagnostics"))
        };
        let mut out = String::new();
        out.push_str(&summary);
        out.push_str("\n=== Client Log (ofvpn.log, redacted) ===\n");
        if app_log.lines.is_empty() {
            out.push_str("(empty)\n");
        } else {
            for l in &app_log.lines {
                out.push_str(l);
                out.push('\n');
            }
        }
        out.push_str("\n=== Service Log (service.log, redacted) ===\n");
        match svc_log {
            Ok(s) if s.lines.is_empty() => out.push_str("(empty)\n"),
            Ok(s) => {
                for l in &s.lines {
                    out.push_str(l);
                    out.push('\n');
                }
            }
            Err(e) => out.push_str(&format!("(unavailable: {})\n", e.code)),
        }
        let redacted = redact_diagnostic_text(&out);
        let file = snap.join(format!("ofvpn-diag-{}.txt", backup::stamp(now_s())));
        write_atomic(&file, redacted.as_bytes()).map_err(|e| ue(&format!("diagnostic export: {e}")))?;
        Ok(file.to_string_lossy().into_owned())
    }

    // ── sources ──

    /// 执行单次订阅 HTTP 请求（测试可注入替身，默认调用真实网络实现）。
    fn run_sub_fetch(&self, url: &Secret, proxy: Option<&str>) -> ofvpn_core::error::Result<subscription::Fetched> {
        if let Some(f) = &self.sub_fetcher {
            f(url, proxy)
        } else {
            subscription::fetch_with_proxy(url, proxy)
        }
    }

    /// 按当前代理状态拉取订阅：系统代理处于 `on`/`down` 时禁止回退直连，代理失败返回 `SUB_PROXY_UNAVAILABLE`。
    fn fetch_body(&self, own: bool, url: &str) -> Result<subscription::Fetched, UserError> {
        let u = if own {
            ofvpn_core::ofvpn_format::own_fetch_url(url).ok_or_else(|| code("SUB_URL_INCOMPLETE", "own url"))?
        } else {
            url.to_string()
        };
        let proxy_url = {
            let g = self.lock();
            if matches!(g.conn.as_str(), "on" | "down") {
                g.applied
                    .as_ref()
                    .filter(|a| a.mode.system_proxy())
                    .map(|a| format!("http://127.0.0.1:{}", a.proxy_port))
            } else {
                None
            }
        };
        if let Some(proxy) = proxy_url {
            return match self.run_sub_fetch(&Secret::new(u), Some(&proxy)) {
                Ok(f) => Ok(f),
                Err(ofvpn_core::error::Error::Invalid(msg)) => Err(ue_sub(&msg)),
                Err(ofvpn_core::error::Error::Http(msg)) if msg.starts_with("server returned HTTP ") => {
                    Err(ue_sub(&msg))
                }
                Err(e) => Err(code(
                    "SUB_PROXY_UNAVAILABLE",
                    format!("subscription fetch via proxy failed: {e}"),
                )),
            };
        }
        self.run_sub_fetch(&Secret::new(u), None).map_err(|e| ue_sub(&e.to_string()))
    }

    fn reject_own_body(&self, body: &str) -> Result<(), UserError> {
        if ofvpn_core::ofvpn_format::is_ofvpn_subscription_body(body) {
            Ok(())
        } else {
            Err(code("SUB_NOT_OFVPN", "not ofvpn format"))
        }
    }

    /// Parses (and for URLs fetches) without storing anything.
    pub fn preview(&self, input: &str, own: bool) -> Preview {
        if input.len() > MAX_IMPORT {
            return preview_err("无法识别", code("IMPORT_TOO_LARGE", format!("preview {} bytes", input.len())));
        }
        let t = input.trim();
        if t.is_empty() {
            return Preview { format: "无法识别".into(), ..Default::default() };
        }
        let is_url = !t.contains('\n') && t.starts_with("https://");
        if !t.contains('\n') && t.starts_with("http://") {
            return preview_err("订阅地址", code("SUB_URL_NOT_HTTPS", "http url"));
        }
        // Self sources are added as URLs; pasted content is a third-party import.
        if own && !is_url {
            return preview_err("订阅地址", code("OWN_NEEDS_URL", "self preview is not a url"));
        }
        let body = if is_url {
            match self.fetch_body(own, t) {
                Ok(f) => {
                    let body = f.body.clone();
                    self.lock().preview_cache = Some((t.to_string(), own, Instant::now(), f));
                    body
                }
                Err(e) => return preview_err("订阅地址", e),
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
            Err(e) => preview_err(if is_url { "订阅地址" } else { "无法识别" }, ue_sub(&e.to_string())),
        }
    }

    /// Imports a subscription URL, share-link list or Clash YAML. `own` = our subscription.
    pub fn import(&self, input: &str, own: bool, name: Option<String>) -> Result<Preview, UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        if input.len() > MAX_IMPORT {
            return Err(code("IMPORT_TOO_LARGE", format!("import {} bytes", input.len())));
        }
        let t = input.trim().to_string();
        if t.is_empty() {
            return Err(code("EMPTY_INPUT", "empty import"));
        }
        let is_url = !t.contains('\n') && t.starts_with("https://");
        if !t.contains('\n') && t.starts_with("http://") {
            return Err(code("SUB_URL_NOT_HTTPS", "http url"));
        }
        if own && !is_url {
            return Err(code("OWN_NEEDS_URL", "self import is not a url"));
        }
        // Self sources are no longer a singleton: every import gets its own id, and the type
        // ("self"/"third") is stored on the source. Legacy `own` keeps its id for its URL/format.
        let id = format!("s{}", hex::encode(rand::random::<[u8; 4]>()));
        let kind = if own { "self" } else { "third" };
        let (body, userinfo) = if is_url {
            let cached = {
                let mut g = self.lock();
                g.preview_cache.take().and_then(|(u, o, at, f)| {
                    (u == t && o == own && at.elapsed() <= Duration::from_secs(60)).then_some(f)
                })
            };
            let f = match cached {
                Some(f) => f,
                None => self.fetch_body(own, &t)?,
            };
            (f.body, f.userinfo)
        } else {
            (t.clone(), None)
        };
        let (fmt, mut r) = subscription::parse_any(&body).map_err(|e| ue_sub(&e.to_string()))?;
        if r.nodes.is_empty() {
            return Err(code("NO_USABLE_LINES", format!("import skipped {}", r.skipped.len())));
        }
        r.nodes.iter_mut().for_each(|n| n.source = if own { String::new() } else { id.clone() });
        let preview = build_preview(Some(fmt), &r, is_url);
        if is_url {
            self.secrets.small.set(&key_url(&id), &Secret::new(t.clone())).map_err(|e| ue(&e.to_string()))?;
        }
        self.secrets.big.set(&key_body(&id), &Secret::new(body)).map_err(|e| ue(&e.to_string()))?;
        let default_name = if own {
            url::Url::parse(&t).ok().and_then(|u| u.host_str().map(String::from)).unwrap_or_else(|| "我的 VPS".into())
        } else if is_url {
            url::Url::parse(&t).ok().and_then(|u| u.host_str().map(String::from)).unwrap_or_else(|| "新订阅".into())
        } else {
            "导入的线路".into()
        };
        let meta = SourceMeta {
            id: id.clone(),
            kind: kind.into(),
            name: name
                .filter(|n| !n.trim().is_empty())
                .map(|n| n.trim().chars().take(40).collect())
                .unwrap_or(default_name),
            origin: if is_url { "url".into() } else { "inline".into() },
            format: fmt_key(fmt).into(),
            enabled: true,
            // Self VPS sources join automatic selection by default; third-party stay manual.
            in_auto: own,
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
        self.repin_after_import();
        self.after_sources_changed();
        Ok(preview)
    }

    pub fn refresh(&self, id: Option<String>) -> Result<(), UserError> {
        self.refresh_inner(id, false)
    }

    /// 后台定时静默刷新：失败时保留上次可用订阅，不修改缓存或错误提示，也不弹窗。
    pub(crate) fn refresh_background(&self) {
        let _ = self.refresh_inner(None, true);
    }

    fn refresh_inner(&self, id: Option<String>, background: bool) -> Result<(), UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let ids: Vec<(String, bool)> = {
            let g = self.lock();
            g.settings
                .sources
                .iter()
                .filter(|m| m.origin == "url" && id.as_ref().is_none_or(|x| x == &m.id))
                .map(|m| (m.id.clone(), m.is_own()))
                .collect()
        };
        let mut errors: Vec<UserError> = Vec::new();
        let mut any_updated = false;
        for (sid, self_hosted) in ids {
            let url = match self.secrets.small.get(&key_url(&sid)) {
                Ok(Some(u)) => u,
                _ => continue,
            };
            let res = self.fetch_body(self_hosted, url.expose()).and_then(|f| {
                if sid == OWN {
                    self.reject_own_body(&f.body)?;
                }
                let (fmt, mut r) = subscription::parse_any(&f.body).map_err(|e| ue_sub(&e.to_string()))?;
                if r.nodes.is_empty() {
                    return Err(code("REFRESH_KEPT_OLD", "refresh produced no lines"));
                }
                r.nodes.iter_mut().for_each(|n| n.source = if self_hosted { String::new() } else { sid.clone() });
                self.secrets.big.set(&key_body(&sid), &Secret::new(f.body)).map_err(|e| ue(&e.to_string()))?;
                Ok((fmt, r, f.userinfo))
            });
            match res {
                Ok((fmt, r, ui)) => {
                    any_updated = true;
                    let settings = {
                        let mut g = self.lock();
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
                        g.settings.clone()
                    };
                    self.save_settings(&settings);
                }
                Err(e) => {
                    if background {
                        log::warn!("background refresh skipped for {sid}: {}", e.code);
                    } else {
                        let settings = {
                            let mut g = self.lock();
                            if let Some(m) = g.settings.source_mut(&sid) {
                                m.last_error = Some(e.msg.clone());
                            }
                            errors.push(e);
                            g.settings.clone()
                        };
                        self.save_settings(&settings);
                    }
                }
            }
        }
        if any_updated {
            self.repin();
            self.sources_changed(if background { Reload::WhenIdle } else { Reload::Now });
        } else if !background && !errors.is_empty() {
            self.emit();
        }
        match errors.first() {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        }
    }

    pub fn remove_source(&self, id: &str) -> Result<(), UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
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
    pub fn set_source(&self, id: &str, patch: &Value) -> Result<(), UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        // Content (url / body) is fetched and parsed before anything is written; the cheap switches
        // are applied under the lock. They are kept apart so a broken new link cannot leave the
        // source half-edited.
        let mut content: Option<(String, bool)> = None;
        {
            let mut g = self.lock();
            let m = g.settings.source_mut(id).ok_or_else(|| code("NO_SUCH_SUB", "no source"))?;
            let obj = patch.as_object().ok_or_else(|| code("CANNOT_CHANGE", "patch not object"))?;
            for (k, v) in obj {
                match (k.as_str(), v) {
                    ("name", Value::String(s)) if !s.trim().is_empty() => m.name = s.trim().chars().take(40).collect(),
                    ("enabled", Value::Bool(b)) => m.enabled = *b,
                    ("auto", Value::Bool(b)) if !m.is_own() => m.in_auto = *b,
                    ("allowInsecure", Value::Bool(b)) if !m.is_own() => m.allow_insecure = *b,
                    // 编辑订阅: replace the link or the pasted list in place. The id (and with it the
                    // 配置方案 references and the switches above) stays the same.
                    ("url", Value::String(s)) if m.origin == "url" => content = Some((s.clone(), true)),
                    ("body", Value::String(s)) if m.origin == "inline" => content = Some((s.clone(), false)),
                    _ => return Err(code("CANNOT_CHANGE", k.clone())),
                }
            }
        }
        if let Some((input, is_url)) = content {
            self.replace_source_content(id, &input, is_url)?;
            self.repin();
        }
        // 在 replace_source_content 更新元数据后再获取快照保存，避免旧快照覆盖更新后的状态
        let settings = self.lock().settings.clone();
        self.save_settings(&settings);
        self.after_sources_changed();
        Ok(())
    }

    /// 编辑已有订阅: fetch + parse the replacement first, then swap it in. On any error the
    /// existing URL, body and node list are untouched — the user keeps a working subscription.
    fn replace_source_content(&self, id: &str, input: &str, is_url: bool) -> Result<Preview, UserError> {
        let own = id == OWN || self.lock().settings.source(id).is_some_and(|m| m.is_own());
        let t = input.trim().to_string();
        if t.is_empty() {
            return Err(code("EMPTY_INPUT", "edit source"));
        }
        if t.len() > MAX_IMPORT {
            return Err(code("IMPORT_TOO_LARGE", format!("edit {} bytes", t.len())));
        }
        if is_url && !t.starts_with("https://") {
            return Err(code("SUB_URL_NOT_HTTPS", "edit url"));
        }
        // Credential Manager entries are capped; a longer "URL" is a paste of the whole body.
        if is_url && t.len() > 2560 {
            return Err(code("SUB_URL_INCOMPLETE", "edit url too long"));
        }
        let (body, userinfo) = if is_url {
            let f = self.fetch_body(own, &t)?;
            (f.body, f.userinfo)
        } else {
            (t.clone(), None)
        };
        if id == OWN {
            self.reject_own_body(&body)?;
        }
        let (fmt, mut r) = subscription::parse_any(&body).map_err(|e| ue_sub(&e.to_string()))?;
        if r.nodes.is_empty() {
            return Err(code("NO_USABLE_LINES", format!("edit skipped {}", r.skipped.len())));
        }
        r.nodes.iter_mut().for_each(|n| n.source = if own { String::new() } else { id.to_string() });
        let preview = build_preview(Some(fmt), &r, is_url);
        // commit only now
        if is_url {
            self.secrets.small.set(&key_url(id), &Secret::new(t.clone())).map_err(|e| ue(&e.to_string()))?;
        }
        self.secrets.big.set(&key_body(id), &Secret::new(body)).map_err(|e| ue(&e.to_string()))?;
        {
            let mut g = self.lock();
            let node_count = r.nodes.len();
            let skipped = r.skipped.len();
            let labels = uniq_labels(&r.skipped);
            if let Some(m) = g.settings.source_mut(id) {
                m.format = fmt_key(fmt).into();
                m.updated_at = Some(now_s());
                m.node_count = node_count;
                m.skipped = skipped;
                m.skipped_labels = labels;
                m.userinfo = userinfo;
                m.last_error = None;
            }
            g.parsed.insert(id.to_string(), r.nodes);
            if is_url {
                g.masked.insert(id.to_string(), mask_url(&t));
            }
        }
        log::info!("source {id} content replaced ({})", if is_url { "url" } else { "inline" });
        Ok(preview)
    }

    /// Own subscription only: the full URL for the 显示 button.
    /// Self VPS sources only: the full URL for the 显示 button. Third-party URLs stay masked
    /// and can only be copied (see [`Self::copy_source_url`]).
    pub fn reveal_source(&self, id: &str) -> Result<String, UserError> {
        let self_hosted = self.lock().settings.source(id).is_some_and(|m| m.is_own());
        if !self_hosted {
            return Err(code("NOT_SELF_SOURCE", "reveal non-self source"));
        }
        self.secrets
            .small
            .get(&key_url(id))
            .map_err(|e| ue(&e.to_string()))?
            .map(|s| s.expose().to_string())
            .ok_or_else(|| code("NO_SUB_URL", "reveal source"))
    }

    pub fn reveal_own(&self) -> Result<String, UserError> {
        self.reveal_source(OWN)
    }

    /// Third-party: copy the URL to the clipboard (never shown); cleared after 30 s if unchanged.
    pub fn copy_source_url(&self, id: &str) -> Result<(), UserError> {
        let u = self
            .secrets
            .small
            .get(&key_url(id))
            .map_err(|e| ue(&e.to_string()))?
            .ok_or_else(|| code("NO_SUB_URL", "copy url"))?;
        let text = u.expose().to_string();
        platform::write_clipboard_text(&text).map_err(|e| ue(&e))?;
        let h = hash_hex(&text);
        self.lock().settings.clipboard_seen = Some(h.clone()); // don't offer to re-import our own copy
        let app_exe = self.paths.app_exe.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(30));
            if platform::read_clipboard_text(&app_exe).map(|c| hash_hex(&c)) == Some(h) {
                let _ = platform::write_clipboard_text("");
            }
        });
        Ok(())
    }

    fn after_sources_changed(&self) {
        self.sources_changed(Reload::Now);
    }

    fn sources_changed(&self, reload: Reload) {
        {
            // Latency samples are keyed by node name. Without this, every subscription refresh left
            // the old names in memory forever (a refresh that renames the nodes leaked one entry per
            // node, for the life of the process).
            let mut g = self.lock();
            g.sources_rev += 1;
            let live: std::collections::BTreeSet<String> =
                g.parsed.values().flatten().map(|n| n.name.clone()).collect();
            g.delays.retain(|k, _| live.contains(k));
            let available = Self::expanded_nodes(&g);
            if !available.is_empty() && g.settings.selected.as_ref().is_some_and(|id| !available.iter().any(|n| &n.name == id)) {
                g.settings.selected = None;
            }
            Self::reconcile_isp_selection(&mut g);
            // 节点池变更可能令策略组待确认切换失效，立即作废避免 reapply 窗口期误点击。
            g.group_pending.clear();
            g.group_fails.clear();
            g.group_dead.clear();
        }
        self.emit();
        self.queue_reapply(reload);
    }

    // ── clipboard prompt ──

    /// Called once per window focus. Reads the clipboard, never logs or returns its content.
    pub fn clipboard_check(&self) -> Option<ClipOffer> {
        let text = platform::read_clipboard_text(&self.paths.app_exe)?;
        let h = hash_hex(&text);
        let offer = classify(&text)?;
        // Hash the URLs we already have *before* taking the lock: this runs on every window focus
        // and each `get` is a Credential Manager round trip.
        let known: Vec<String> = if offer.kind == "url" {
            let ids: Vec<String> =
                self.lock().settings.sources.iter().filter(|m| m.origin == "url").map(|m| m.id.clone()).collect();
            ids.iter()
                .filter_map(|id| self.secrets.small.get(&key_url(id)).ok().flatten())
                .map(|u| hash_hex(u.expose()))
                .collect()
        } else {
            Vec::new()
        };
        let mut g = self.lock();
        if g.settings.clipboard_seen.as_deref() == Some(h.as_str()) {
            return None;
        }
        // don't offer a subscription we already have
        if known.contains(&h) {
            return None;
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
        let text = platform::read_clipboard_text(&self.paths.app_exe)?;
        (hash_hex(&text) == want).then_some(text)
    }

    pub fn clipboard_dismiss(&self) {
        self.lock().clip_offer = None;
    }

    // ── 深链 (clash:// / ofvpn://) ──

    /// A `clash://install-config?url=…` link was opened — from a browser, or by a second launch
    /// that forwarded it here. Only turns it into a prompt: the link comes from a web page, so
    /// nothing is imported before the user says yes.
    ///
    /// Returns false when the argument is not one of our links at all (the caller may then ignore
    /// it silently); a link that *is* ours but broken gets a toast.
    pub fn offer_link(&self, raw: &str) -> bool {
        if !deeplink::looks_like(raw) {
            return false;
        }
        let Some(link) = deeplink::parse(raw) else {
            self.toast("这个链接打不开", Some("链接里的订阅地址不完整，请让提供方重新复制一次".into()), "bad");
            return true;
        };
        let offer = LinkOffer {
            host: deeplink::host_of(&link.url),
            masked: mask_url(&link.url),
            name: link.name.clone(),
            own: link.own,
        };
        log::info!("deep link offered: {link}");
        self.lock().link_offer = Some((link, offer));
        self.emit();
        true
    }

    pub fn dismiss_link(&self) {
        if self.lock().link_offer.take().is_some() {
            self.emit();
        }
    }

    /// "添加" on the prompt: fetch and save it as a subscription (the same path as 添加订阅).
    pub fn accept_link(&self) -> Result<Preview, UserError> {
        let (link, _) = self.lock().link_offer.take().ok_or_else(|| code("NO_LINK", "accept link"))?;
        self.emit();
        self.import(&link.url, link.own, link.name.clone())
    }

    // ── settings / secrets ──

    pub fn set_settings(&self, patch: &Value) -> Result<(), UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let (old, new) = {
            let g = self.lock();
            (g.settings.clone(), g.settings.patched(patch).map_err(|e| ue(&e))?)
        };
        if old.autostart != new.autostart {
            platform::set_autostart(new.autostart).map_err(|e| ue(&e))?;
        }
        {
            let mut g = self.lock();
            if old.routing != new.routing {
                // 策略组编辑或删除后，立即清理待确认弹窗与失效计数，并移除被删/成员已变更组的运行时快照。
                g.group_pending.clear();
                g.group_fails.clear();
                g.group_dead.clear();
                let old_members: HashMap<&str, &Vec<String>> =
                    old.routing.groups.iter().map(|gr| (gr.id.as_str(), &gr.members)).collect();
                let keep_ids: HashSet<&str> = new
                    .routing
                    .groups
                    .iter()
                    .filter(|gr| old_members.get(gr.id.as_str()) == Some(&&gr.members))
                    .map(|gr| gr.id.as_str())
                    .collect();
                g.group_current.retain(|id, _| keep_ids.contains(id.as_str()));
                g.group_available.retain(|id, _| keep_ids.contains(id.as_str()));
            }
            if old.skipped_update_version != new.skipped_update_version {
                g.update.has_badge = g.update.latest_version.as_deref().is_some_and(|v| {
                    matches!(g.update.status.as_str(), "available" | "downloading" | "ready")
                        && new.skipped_update_version.as_deref() != Some(v)
                });
            }
            g.settings = new.clone();
        }
        self.save_settings(&new);
        let reapply =
            old.core_version != new.core_version || old.cf_mode != new.cf_mode
            || old.cf_names != new.cf_names
            || old.routing != new.routing
            || old.traffic != new.traffic
            || old.dns != new.dns
            || old.hy2_bandwidth != new.hy2_bandwidth;
        if reapply {
            self.after_sources_changed();
        } else {
            self.emit();
        }
        Ok(())
    }

    // ── 配置方案 (profiles) ──

    /// Saves what is in effect right now as a profile. `id` = replace that profile instead
    /// (更新), otherwise a new one is created.
    pub fn save_profile(&self, name: &str, id: Option<String>) -> Result<(), UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let name = profile_name(name)?;
        let s = {
            let mut g = self.lock();
            let snap = Profile {
                id: id.clone().unwrap_or_else(|| format!("p{}", now_ms())),
                name,
                created_at: now_s(),
                sources: g.settings.enabled_source_ids(),
                selected: g.settings.selected.clone(),
                routing: g.settings.routing.clone(),
                traffic: g.settings.traffic.clone(),
                dns: g.settings.dns.clone(),
            };
            match id {
                Some(i) => {
                    let p = g.settings.profile_mut(&i).ok_or_else(|| code("NO_SUCH_PROFILE", "no profile"))?;
                    // 更新 keeps the original position and creation time
                    let created_at = p.created_at;
                    *p = Profile { created_at, ..snap };
                }
                None => {
                    if g.settings.profiles.len() >= MAX_PROFILES {
                        return Err(code("PROFILE_LIMIT", "too many profiles"));
                    }
                    g.settings.profiles.push(snap);
                }
            }
            g.settings.clone()
        };
        self.save_settings(&s);
        self.emit();
        Ok(())
    }

    /// Switches to a profile, including its subscriptions, line, rules, takeover and DNS.
    /// Reuse the live core when its only change is the primary selector.
    pub fn apply_profile(&self, id: &str) -> Result<(), UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let s = {
            let mut g = self.lock();
            let p = g.settings.profile(id).cloned().ok_or_else(|| code("NO_SUCH_PROFILE", "no profile"))?;
            // a source the profile lists but that has since been deleted is simply skipped
            for m in g.settings.sources.iter_mut() {
                m.enabled = p.sources.iter().any(|x| x == &m.id);
            }
            g.settings.selected = p.selected;
            g.settings.routing = p.routing;
            g.settings.traffic = p.traffic;
            g.settings.dns = p.dns;
            // the saved line may live in a subscription this profile does not enable: fall back to
            // 自动 instead of handing the generator a tag that does not exist. When nothing has been
            // fetched yet the node list is empty, and the saved choice is kept as-is.
            if let Some(sel) = g.settings.selected.clone() {
                let names: Vec<String> = Self::expanded_nodes(&g).into_iter().map(|n| n.name).collect();
                if !names.is_empty() && !names.contains(&sel) {
                    g.settings.selected = None;
                }
            }
            Self::reconcile_isp_selection(&mut g);
            g.settings.clone()
        };
        self.save_settings(&s);
        {
            let mut g = self.lock();
            let live: BTreeSet<String> = g.parsed.values().flatten().map(|n| n.name.clone()).collect();
            g.delays.retain(|k, _| live.contains(k));
        }
        self.emit();
        // 先释放 data_ops 再等待 connection_ops，避免长耗时重载阻塞并发数据读写或破坏锁序。
        drop(_data);
        // While connected the switch is only real once the core runs the new config: apply
        // synchronously so the caller's success toast / badge cannot precede the fact.
        if matches!(self.lock().conn.as_str(), "connecting" | "on" | "down") {
            let _op = self.connection_ops.lock().unwrap_or_else(|p| p.into_inner());
            let epoch = {
                let g = self.lock();
                (!g.disconnect_requested && matches!(g.conn.as_str(), "on" | "down")).then_some(g.gen)
            };
            // A queued initial connect will build from the new profile. An in-flight one
            // already held the lock and may have just finished applying the previous profile.
            if let Some(epoch) = epoch {
                self.reapply_core(epoch)?;
            }
        }
        Ok(())
    }

    pub fn rename_profile(&self, id: &str, name: &str) -> Result<(), UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let name = profile_name(name)?;
        let s = {
            let mut g = self.lock();
            g.settings.profile_mut(id).ok_or_else(|| code("NO_SUCH_PROFILE", "no profile"))?.name = name;
            g.settings.clone()
        };
        self.save_settings(&s);
        self.emit();
        Ok(())
    }

    pub fn delete_profile(&self, id: &str) -> Result<(), UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let s = {
            let mut g = self.lock();
            let before = g.settings.profiles.len();
            g.settings.profiles.retain(|p| p.id != id);
            if g.settings.profiles.len() == before {
                return Err(code("NO_SUCH_PROFILE", "no profile"));
            }
            g.settings.clone()
        };
        self.save_settings(&s);
        self.emit();
        Ok(())
    }

    /// 判断节点是否符合当前链式代理的前置入口约束（不与出口节点重合且属于允许的入口来源范围）。
    fn node_in_isp_entry(
        isp: &IspSettings,
        node: &Node,
        source_id: Option<&String>,
    ) -> bool {
        if !isp.enabled {
            return true;
        }
        if isp.exit_kind == "node" && isp.exit_node.as_deref() == Some(node.name.as_str()) {
            return false;
        }
        match isp.scope.as_str() {
            "all" => true,
            "sources" => {
                let id = source_id.map(String::as_str).unwrap_or(&node.source);
                isp.entry_sources.iter().any(|source| source == id)
            }
            _ => node.is_own(),
        }
    }

    /// Mirror the generator's Auto pool for both user selections and ISP scope changes.
    fn auto_sources(settings: &Settings, nodes: &[Node]) -> BTreeSet<String> {
        let isp = &settings.isp;
        let has_own = nodes.iter().any(Node::is_own);
        let third_party_entry = isp.enabled && isp.scope == "sources"
            && !settings.sources.iter().any(|m| m.enabled && m.is_own() && isp.entry_sources.contains(&m.id));
        settings.sources.iter()
            .filter(|m| m.enabled && !m.is_own())
            .filter(|m| m.in_auto || !has_own || (third_party_entry && isp.entry_sources.contains(&m.id)))
            .map(|m| m.id.clone()).collect()
    }

    /// Older clients saved a rejected selector value. Drop it only when the cached
    /// pool proves a conflict and Auto can safely pick a replacement within scope.
    /// Never silently pick a manual-only (possibly insecure) line.
    fn reconcile_isp_selection(g: &mut Inner) {
        if !g.settings.isp.enabled {
            return;
        }
        let Some(selected) = g.settings.selected.as_deref() else { return };
        let (expanded, ids) = Self::expanded_nodes_with_source(g);
        let Some(node) = expanded.iter().find(|n| n.name == selected) else { return };
        let Some(core) = CoreVersion::parse(&g.settings.core_version) else { return };
        if !Self::node_in_isp_entry(&g.settings.isp, node, ids.get(&node.name))
            && Self::has_auto_entry(g, &expanded, &ids, &core)
        {
            g.settings.selected = None;
        }
    }

    fn has_auto_entry(g: &Inner, nodes: &[Node], ids: &HashMap<String, String>, core: &CoreVersion) -> bool {
        let auto = Self::auto_sources(&g.settings, nodes);
        nodes.iter().any(|n| !n.is_insecure() && (n.is_own() || auto.contains(&n.source))
            && Self::node_in_isp_entry(&g.settings.isp, n, ids.get(&n.name))
            && Self::node_skip_reason(g, n, core).is_none())
    }

    pub fn save_isp(&self, mut isp: IspSettings, password: Option<String>) -> Result<(), UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        if !["server", "node"].contains(&isp.exit_kind.as_str()) {
            isp.exit_kind = "server".into();
        }
        if !["own", "sources", "all"].contains(&isp.scope.as_str()) {
            isp.scope = "own".into();
        }
        isp.exit_node = isp.exit_node.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        isp.entry_group = isp.entry_group.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        isp.entry_sources = isp
            .entry_sources
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        if isp.enabled {
            let g = self.lock();
            if isp.exit_kind == "server" {
                if !["socks", "http"].contains(&isp.protocol.as_str()) || isp.server.trim().is_empty() || isp.port == 0 {
                    return Err(code("ISP_INPUT", "isp input"));
                }
            } else {
                let exit_tag = isp
                    .exit_node
                    .as_deref()
                    .ok_or_else(|| code("ISP_EXIT_NODE_MISSING", "missing exit node"))?;
                let nodes = Self::expanded_nodes(&g);
                let Some(exit_node) = nodes.iter().find(|n| n.name == exit_tag) else {
                    return Err(logged(UserError {
                        code: "ISP_EXIT_NODE_UNAVAILABLE",
                        msg: format!("所选出口线路「{exit_tag}」不存在或所属订阅已停用"),
                        detail: "exit node missing".into(),
                    }));
                };
                let core = CoreVersion::parse(&g.settings.core_version)
                    .ok_or_else(|| code("CANNOT_CHANGE", "invalid core version"))?;
                if let Some(reason) = Self::node_skip_reason(&g, exit_node, &core) {
                    return Err(ue(&reason));
                }
            }
            if let Some(gid) = &isp.entry_group {
                if !g.settings.routing.groups.iter().any(|grp| grp.id == *gid) {
                    return Err(code("ISP_ENTRY_GROUP_MISSING", "entry group missing"));
                }
            }
            match isp.scope.as_str() {
                "own" => {
                    if !g.settings.sources.iter().any(|m| m.enabled && m.is_own()) {
                        return Err(code("ISP_SCOPE_NO_OWN", "no enabled own source for scope=own"));
                    }
                }
                "sources" => {
                    let valid_src = isp
                        .entry_sources
                        .iter()
                        .any(|id| g.settings.sources.iter().any(|m| m.enabled && m.id == *id));
                    if !valid_src {
                        return Err(code("ISP_SCOPE_NO_SOURCES", "no enabled entry source for scope=sources"));
                    }
                }
                _ => {
                    if !g.settings.sources.iter().any(|m| m.enabled) {
                        return Err(code("ISP_SCOPE_NO_ENABLED", "no enabled source for scope=all"));
                    }
                }
            }
        }
        let isp_has_password = match password {
            Some(p) if p.is_empty() => {
                self.secrets.small.delete(keys::ISP_PASSWORD).map_err(|e| ue(&e.to_string()))?;
                Some(false)
            }
            Some(p) => {
                self.secrets.small.set(keys::ISP_PASSWORD, &Secret::new(p)).map_err(|e| ue(&e.to_string()))?;
                Some(true)
            }
            None => None,
        };
        let s = {
            let mut g = self.lock();
            if let Some(has) = isp_has_password {
                g.isp_has_password = has;
            }
            g.settings.isp =
                IspSettings { server: isp.server.trim().into(), username: isp.username.trim().into(), ..isp };
            Self::reconcile_isp_selection(&mut g);
            g.settings.clone()
        };
        self.save_settings(&s);
        self.after_sources_changed();
        Ok(())
    }

    pub fn save_upload_key(&self, key: Option<String>) -> Result<(), UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let has_key = match key.map(|k| k.trim().to_string()) {
            None => {
                let _ = self.secrets.small.delete(keys::UPLOAD_KEY);
                false
            }
            Some(k) if k.len() >= 32 && k.chars().all(|c| c.is_ascii_hexdigit()) => {
                self.secrets.small.set(keys::UPLOAD_KEY, &Secret::new(k)).map_err(|e| ue(&e.to_string()))?;
                true
            }
            Some(_) => return Err(code("UPLOAD_KEY_FORMAT", "upload key format")),
        };
        self.lock().has_upload_key = has_key;
        self.emit();
        Ok(())
    }

    /// 清除订阅令牌: 清理所有自建订阅源的 URL 与缓存节点。
    pub fn clear_subscription(&self) -> Result<(), UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let ids: Vec<String> = {
            let g = self.lock();
            g.settings.sources.iter().filter(|m| m.is_own()).map(|m| m.id.clone()).collect()
        };
        if ids.is_empty() {
            return Ok(());
        }
        for id in &ids {
            let _ = self.secrets.small.delete(&key_url(id));
            let _ = self.secrets.big.delete(&key_body(id));
        }
        let settings = {
            let mut g = self.lock();
            g.settings.sources.retain(|m| !m.is_own());
            for id in &ids {
                g.parsed.remove(id);
                g.masked.remove(id);
            }
            g.settings.clone()
        };
        self.save_settings(&settings);
        self.after_sources_changed();
        Ok(())
    }

    /// 重置配置: settings back to defaults, keeping sources, saved profiles and secrets.
    pub fn reset_config(&self) -> Result<(), UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let s = {
            let mut g = self.lock();
            let sources = std::mem::take(&mut g.settings.sources);
            // a profile is user data, not a setting: resetting the config must not delete them
            let profiles = std::mem::take(&mut g.settings.profiles);
            g.settings = Settings { sources, profiles, ..Settings::default() };
            g.settings.clone()
        };
        let _ = platform::set_autostart(false);
        self.save_settings(&s);
        self.after_sources_changed();
        Ok(())
    }

    // ── 备份 / 恢复 ──

    /// 导出备份: settings + sources + saved profiles into one JSON file under
    /// `%APPDATA%\ofVPN\backups\`, returning its path so the UI can show it.
    ///
    /// Secrets (subscription URLs, pasted link lists, upload key, ISP password) are included only
    /// when asked. They are then in clear text: DPAPI would tie the file to this Windows account on
    /// this machine, which defeats the point of a backup that can be restored on another PC.
    pub fn export_backup(&self, with_secrets: bool) -> Result<backup::ExportReport, UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let settings = {
            let g = self.lock();
            let mut s = g.settings.clone();
            s.last_listen = None;
            s.clipboard_seen = None;
            s.last_connected_line = None;
            s.last_update_check_at = None;
            s
        };
        let mut secrets = backup::BackupSecrets::default();
        if with_secrets {
            for m in &settings.sources {
                // an inline source *is* its body: without it there is nothing to restore
                if m.origin == "inline" {
                    if let Some(b) = self.secrets.big.get(&key_body(&m.id)).map_err(backup_read_error)? {
                        secrets.bodies.insert(m.id.clone(), b.expose().to_string());
                    }
                } else if let Some(u) = self.secrets.small.get(&key_url(&m.id)).map_err(backup_read_error)? {
                    secrets.urls.insert(m.id.clone(), u.expose().to_string());
                }
            }
            if let Some(k) = self.secrets.small.get(keys::UPLOAD_KEY).map_err(backup_read_error)? {
                secrets.upload_key = Some(k.expose().to_string());
            }
            if let Some(p) = self.secrets.small.get(keys::ISP_PASSWORD).map_err(backup_read_error)? {
                secrets.isp_password = Some(p.expose().to_string());
            }
        }
        let with_secrets = !secrets.is_empty();
        let text = backup::Backup::new(settings.clone(), secrets).to_json();
        let dir = self.paths.config_dir.join("backups");
        let base = format!("ofvpn-backup-{}", backup::stamp(now_s()));
        // Two exports inside the same minute must not overwrite each other: the second one is
        // often the one the user meant to keep.
        let mut path = dir.join(format!("{base}.json"));
        for n in 1..1000 {
            if !path.exists() {
                break;
            }
            path = dir.join(format!("{base}-{n}.json"));
        }
        write_atomic(&path, text.as_bytes()).map_err(|e| code("BACKUP_WRITE", e.to_string()))?;
        log::info!("backup written to {} ({} bytes, secrets: {with_secrets})", path.display(), text.len());
        Ok(backup::ExportReport {
            path: path.to_string_lossy().into_owned(),
            bytes: text.len() as u64,
            sources: settings.sources.len(),
            profiles: settings.profiles.len(),
            with_secrets,
        })
    }

    /// 恢复备份: replaces the whole setup with the file's (settings, sources, profiles).
    ///
    /// Replace, not merge: a half-merged setup is a third thing neither file describes. A source
    /// that came back without its URL is restored **disabled** with the reason on it, so a refresh
    /// does not fail on every start — the user re-enters that one link and turns it back on.
    pub fn import_backup(&self, text: &str) -> Result<backup::ImportReport, UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let _connection = self.connection_ops.lock().unwrap_or_else(|p| p.into_inner());
        let b = backup::Backup::parse(text).map_err(|e| UserError { code: "BACKUP_INVALID", msg: e.clone(), detail: e })?;
        let previous = self.lock().settings.clone();
        let mut report = backup::ImportReport { sources: b.settings.sources.len(), profiles: b.settings.profiles.len(), ..Default::default() };
        let ids: BTreeSet<String> = previous.sources.iter().chain(&b.settings.sources).map(|m| m.id.clone()).collect();
        let mut changes = Vec::new();
        // Snapshot every value before touching any store. Missing values are explicit deletes:
        // a secret-less restore must never resurrect a source's old URL or cached inline body.
        for id in ids {
            changes.push(SecretChange {
                big: false, key: key_url(&id),
                before: self.secrets.small.get(&key_url(&id)).map_err(backup_read_error)?,
                after: b.secrets.urls.get(&id).cloned().map(Secret::new),
            });
            changes.push(SecretChange {
                big: true, key: key_body(&id),
                before: self.secrets.big.get(&key_body(&id)).map_err(backup_read_error)?,
                after: b.secrets.bodies.get(&id).cloned().map(Secret::new),
            });
        }
        for (key, value) in [(keys::UPLOAD_KEY, &b.secrets.upload_key), (keys::ISP_PASSWORD, &b.secrets.isp_password)] {
            changes.push(SecretChange {
                big: false, key: key.into(),
                before: self.secrets.small.get(key).map_err(backup_read_error)?,
                after: value.clone().map(Secret::new),
            });
        }
        report.restored_secrets = b.secrets.urls.len() + b.secrets.bodies.len()
            + usize::from(b.secrets.upload_key.is_some()) + usize::from(b.secrets.isp_password.is_some());
        let mut s = b.settings;
        for m in s.sources.iter_mut() {
            let restored = if m.origin == "inline" { b.secrets.bodies.contains_key(&m.id) } else { b.secrets.urls.contains_key(&m.id) };
            if !restored {
                m.enabled = false;
                m.last_error = Some("这个备份里没有它的订阅链接，重新填写后再打开".into());
                report.missing_urls += 1;
            }
        }
        s.last_listen = previous.last_listen.clone();
        for (i, c) in changes.iter().enumerate() {
            if let Err(e) = self.write_secret_change(c, false) {
                return Err(self.backup_rollback_error(&changes[..=i], &e.to_string(), None));
            }
        }
        let restore_autostart = (s.autostart != previous.autostart).then_some(previous.autostart);
        if restore_autostart.is_some() {
            if let Err(e) = platform::set_autostart(s.autostart) {
                return Err(self.backup_rollback_error(&changes, &e, restore_autostart));
            }
        }
        if let Err(e) = s.save(&self.paths.config_dir.join("settings.json")) {
            return Err(self.backup_rollback_error(&changes, &e.to_string(), restore_autostart));
        }
        let has_isp_password = b.secrets.isp_password.is_some();
        let has_upload_key = b.secrets.upload_key.is_some();
        {
            let mut g = self.lock();
            g.settings = s;
            g.isp_has_password = has_isp_password;
            g.has_upload_key = has_upload_key;
        }
        // no network: re-parse whatever bodies the backup did carry, so the line list is there
        // immediately instead of after a manual refresh
        self.load_cached();
        self.after_sources_changed();
        log::info!("backup restored: {} sources, {} profiles, {} secrets, {} without url", report.sources, report.profiles, report.restored_secrets, report.missing_urls);
        Ok(report)
    }

    fn write_secret_change(&self, c: &SecretChange, rollback: bool) -> ofvpn_core::error::Result<()> {
        let store = if c.big { &self.secrets.big } else { &self.secrets.small };
        match if rollback { &c.before } else { &c.after } {
            Some(value) => store.set(&c.key, value),
            None => store.delete(&c.key),
        }
    }

    fn backup_rollback_error(&self, changes: &[SecretChange], detail: &str, autostart: Option<bool>) -> UserError {
        let failed = changes.iter().rev().filter(|c| self.write_secret_change(c, true).is_err()).count()
            + usize::from(autostart.is_some_and(|v| platform::set_autostart(v).is_err()));
        UserError {
            code: "BACKUP_WRITE",
            msg: if failed == 0 { "备份没有恢复，已保留原来的设置和密钥" } else { "恢复失败，部分设置或密钥未能还原，请保留备份文件并重试" }.into(),
            detail: format!("{detail}; rollback failures: {failed}"),
        }
    }

    /// 清除本地数据: disconnect, delete every source, secret, setting and statistic.
    pub fn clear_local_data(&self) -> Result<(), UserError> {
        self.disconnect();
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        if self.lock().conn != "off" {
            return Err(code("CANNOT_CHANGE", "the core has not confirmed disconnection"));
        }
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
            g.node_delays.clear();
            g.isp_has_password = false;
            g.has_upload_key = false;
            g.sources_rev += 1;
        }
        for f in ["settings.json", "stats.json"] {
            let _ = std::fs::remove_file(self.paths.config_dir.join(f));
        }
        self.emit();
        Ok(())
    }

    // ── config ──

    /// Does this machine have an IPv6 route? Injectable for tests.
    fn ipv6_available(&self) -> bool {
        match &self.ipv6_probe {
            Some(f) => f(),
            None => platform::has_global_ipv6(),
        }
    }

    /// 使用 IPv6 on a machine with no IPv6 route: with the CN split on, mainland IPv6 destinations
    /// are routed `direct` out the physical NIC and every dial fails with "unreachable network".
    /// The setting's own tooltip says to turn IPv6 off in that case, so do it for this connect and
    /// say so once (the setting itself is left alone — the network may get IPv6 later).
    fn note_ipv6_downgrade(&self, applied: &TrafficSettings) {
        if applied.ipv6 || !self.lock().settings.traffic.ipv6 {
            return;
        }
        let first = {
            let mut g = self.lock();
            !std::mem::replace(&mut g.v6_notified, true)
        };
        if first {
            log::warn!("no IPv6 route on this machine; connecting with IPv6 disabled");
            self.toast(
                "这台电脑没有可用的 IPv6",
                Some("已按 IPv4 连接。设置里的「使用 IPv6」保持开启，网络恢复 IPv6 后下次连接自动生效".into()),
                "warn",
            );
        }
    }

    #[cfg(test)]
    fn build_config(&self, listen: &str) -> Result<BuiltConfig, String> {
        self.build_for_connect(listen, None)
    }

    fn build_for_connect(&self, listen: &str, startup: Option<&startup::Plan>) -> Result<BuiltConfig, String> {
        // Snapshot under the lock, then do the work outside it. The Credential Manager read, the
        // Cloudflare range math, `generate()` and the kill-switch audit are all slow, and this runs
        // on every connect attempt while the UI keeps calling `get_state` (which needs the same
        // lock). Holding it here stalled the whole window during a connect.
        let (settings, nodes, base_source_ids, pins) = {
            let g = self.lock();
            Self::check_hy2_pin_compatibility(&g)?;
            let (ns, sids) = Self::all_nodes_with_source(&g);
            let mut settings = g.settings.clone();
            if let Some(plan) = startup {
                plan.validate(&g)?;
                // Only override the generated config. Never persist a provisional selection.
                settings.selected = Some(plan.target().to_owned());
            }
            (settings, ns, sids, g.pins.clone())
        };
        let core = CoreVersion::parse(&settings.core_version).ok_or("内核版本设置无效")?;
        let cf_ips: Vec<Ipv4Addr> = settings.cf_ips.iter().filter_map(|c| c.ip.parse().ok()).collect();
        // Every source is optimized by shape (VLESS + TLS + WS/gRPC on a domain); copies stay
        // local and inherit the source, so a third-party copy only joins auto when that source does.
        let expanded = cfip::expand_indexed(&nodes, &settings.cf_selection(), &cf_ips);
        let originals: HashSet<&str> = nodes.iter().map(|node| node.name.as_str()).collect();
        let mut optimized = HashSet::new();
        let mut node_sources = BTreeMap::new();
        let all: Vec<Node> = expanded
            .into_iter()
            .map(|(n, copy)| {
                if copy.is_some() && !originals.contains(n.name.as_str()) {
                    optimized.insert(n.name.clone());
                }
                let base_name = copy.as_ref().map(|(_, orig)| orig.as_str()).unwrap_or(n.name.as_str());
                if let Some(sid) = base_source_ids.get(base_name) {
                    // The generator uses the first occurrence when a copy tag collides with an original.
                node_sources.entry(n.name.clone()).or_insert_with(|| sid.clone());
                }
                n
            })
            .collect();
        let secret = self.secrets.small.clash_secret().map_err(|e| e.to_string())?;
        let mut o = GenOptions::new(core, secret, self.paths.install_dir.join("rules").to_string_lossy().into_owned());
        if settings.isp.enabled {
            if let Some(node) = all.iter().find(|node| Some(node.name.as_str()) == settings.selected.as_deref()) {
                if !Self::node_in_isp_entry(&settings.isp, node, node_sources.get(&node.name)) {
                    return Err(SELECTED_LINE_OUTSIDE_ISP.into());
                }
            }
        }
        o.manual_selection = settings.selected.clone();
        o.clash_listen = listen.into();
        o.hy2_bandwidth = settings.hy2_bandwidth.clone();
        o.node_sources = node_sources;
        o.auto_sources = Self::auto_sources(&settings, &all);
        for m in settings.sources.iter().filter(|m| !m.is_own() && m.enabled) {
            if m.allow_insecure {
                o.insecure_sources.insert(m.id.clone());
            }
        }
        if settings.isp.enabled {
            let i = &settings.isp;
            o.isp_exit = Some(IspExit {
                enabled: true,
                exit_kind: i.exit_kind.clone(),
                exit_node: i.exit_node.clone(),
                scope: i.scope.clone(),
                entry_sources: i.entry_sources.clone(),
                entry_group: i.entry_group.clone(),
                protocol: i.protocol.clone(),
                server: i.server.clone(),
                port: i.port,
                username: Some(i.username.clone()).filter(|u| !u.is_empty()),
                password: if i.exit_kind == "node" {
                    None
                } else {
                    self.secrets.small.get(keys::ISP_PASSWORD)
                        .map_err(|_| user_error::msg("ISP_PASSWORD_READ_FAILED"))?
                },
            });
        }
        // the UI's own Cloudflare speed test must measure the real path, not the tunnel
        // minus public DNS ranges (Cloudflare's DoH lives inside its CDN ranges): the audit refuses
        // direct routes to them, and the app has no business reaching them outside the tunnel
        let cf_ranges = cfip::bundled_ranges();
        let ranges: Vec<ofvpn_core::rules::Cidr> =
            cf_ranges.iter().filter_map(|c| ofvpn_core::rules::Cidr::parse(&c.to_string())).collect();
        let dns: Vec<ofvpn_core::rules::Cidr> =
            ofvpn_core::rules::PUBLIC_DNS_NETS.iter().filter_map(|n| ofvpn_core::rules::Cidr::parse(n)).collect();
        let cidrs: Vec<String> = ofvpn_core::rules::subtract(&ranges, &dns).iter().map(|c| c.to_string()).collect();
        o.pinned_ips = nodepin::usable(&pins);
        o.pre_rules.push(json!({
            "process_path": [self.paths.app_exe.to_string_lossy()],
            "ip_cidr": cidrs,
            "port": [443],
            "outbound": "direct",
        }));
        o.routing = settings.routing.clone();
        // P0-2 takeover + DNS policy: preset ids or custom DoH URLs (validated on save, enforced
        // by the generator and audited by the service)
        let mut traffic = settings.traffic.clone();
        if traffic.ipv6 && !self.ipv6_available() {
            traffic.ipv6 = false;
        }
        o.tun = traffic.mode.tun();
        o.mixed_port = traffic.mode.system_proxy().then_some(traffic.proxy_port);
        o.allow_lan = traffic.allow_lan;
        o.split_tunnel.clone_from(&traffic.split_tunnel);
        o.ipv6 = traffic.ipv6;
        o.preserve_connections = traffic.preserve_connections;
        let dns = &settings.dns;
        o.remote_dns = ofvpn_core::traffic::remote_spec(&dns.remote)?;
        o.cn_dns = ofvpn_core::traffic::cn_spec(&dns.cn)?;
        o.fakeip = dns.fakeip;
        o.real_ip_domains.clone_from(&dns.real_ip_domains);
        o.dns_hijack = dns.hijack;
        // Unpinned names are skipped by the generator; with nothing left, say why (no CN fallback).
        let mut dns_candidates = all.iter().filter(|node| hy2_certificate_pin_version_error(node, &core).is_none()).peekable();
        if dns_candidates.peek().is_some() && dns_candidates.all(|node| {
            node.server.parse::<IpAddr>().is_err() && !o.pinned_ips.contains_key(&node.server.to_ascii_lowercase())
        }) {
            return Err(nodepin::ALL_UNRESOLVED.into());
        }
        let mut gen = generate(&all, &o).map_err(|e| match &e {
            ofvpn_core::error::Error::Invalid(reason) if reason == "selected node is not available" => {
                SELECTED_LINE_UNAVAILABLE.to_owned()
            }
            _ => e.to_string(),
        })?;
        let v = ofvpn_core::killswitch::audit_with(&gen.config, o.allow_lan);
        if !v.is_empty() {
            return Err(format!("断网保护检查未通过：{}", v.join("; ")));
        }
        // The controller port is ephemeral and the main selector's choice can be changed
        // through Clash. Everything else still has to match the running config exactly.
        let primary_selector = gen.config["outbounds"].as_array().and_then(|outbounds| {
            outbounds.iter().position(|o| o["type"] == "selector" && o["tag"] == TAG_PROXY)
        }).ok_or("missing primary selector")?;
        let addr = gen.config["experimental"]["clash_api"]["external_controller"].take();
        let default = gen.config["outbounds"][primary_selector]["default"].take();
        let mut digest = Sha256::new();
        digest.update([u8::from(o.allow_lan)]);
        digest.update(serde_json::to_vec(&gen.config).map_err(|e| e.to_string())?);
        // Pinning the first fallback member can leave JSON unchanged but pauses its watchdog.
        let watchdog_pins: Vec<_> = settings.routing.groups.iter().filter_map(|group| {
            Some((group.id.as_str(), group.manual_member.as_deref()?))
        }).collect();
        for pin in &watchdog_pins {
            digest.update(serde_json::to_vec(pin).map_err(|e| e.to_string())?);
        }
        let pinned_hosts: HashMap<&str, String> = all.iter()
            .map(|n| (n.name.as_str(), n.server.to_ascii_lowercase()))
            .filter(|(_, host)| o.pinned_ips.contains_key(host))
            .collect();
        let reload_safety = reload::ReloadSafety::capture(
            &gen.config, &optimized, &pinned_hosts, &cf_ranges, o.allow_lan, &watchdog_pins,
        ).ok();
        gen.config["experimental"]["clash_api"]["external_controller"] = addr;
        gen.config["outbounds"][primary_selector]["default"] = default;
        Ok(BuiltConfig {
            isp_enabled: settings.isp.enabled,
            config: gen.config,
            fingerprint: digest.finalize().into(),
            reload_safety,
            primary_selector,
            profile: settings.active_profile().map(|p| p.id.clone()),
            selected: settings.selected,
            warnings: gen.warnings,
            traffic,
            group_members: gen.group_members,
        })
    }

    /// A loopback port for clash_api. Never a fixed fallback: silently reusing 9090 would collide
    /// with Clash / mihomo (and with a second ofVPN) and fail the connect for a confusing reason.
    fn free_port(previous: Option<u16>) -> Result<u16, String> {
        let mut last = String::new();
        for _ in 0..8 {
            match std::net::TcpListener::bind(("127.0.0.1", 0)) {
                Ok(l) => match l.local_addr() {
                    Ok(a) if a.port() >= 1024 && Some(a.port()) != previous => return Ok(a.port()),
                    Ok(_) => last = "kernel did not assign a fresh unprivileged port".into(),
                    Err(e) => last = e.to_string(),
                },
                Err(e) => return Err(format!("没有可用的本机端口：{e}")),
            }
        }
        Err(format!("没有可用的本机端口：{last}"))
    }

    // ── connection ──

    pub fn connect(&self) {
        self.connect_inner(None);
    }

    /// Snapshot the user's login intent before yielding to any worker. Readiness polling is
    /// bounded and cancellable; the sole Start must still target the same recorded line.
    pub fn auto_connect_on_startup(&self) -> Result<(), String> {
        let captured = startup::Plan::capture(&self.lock());
        let plan = match captured {
            Ok(Some(plan)) => plan,
            Ok(None) => return Ok(()),
            Err(msg) => {
                self.toast("开机自动连接已跳过", Some(msg.clone()), "warn");
                return Err(msg);
            }
        };
        let me = self.clone();
        std::thread::spawn(move || match plan.wait(&me, Instant::now, std::thread::park_timeout) {
            Ok(true) => me.connect_inner(Some(plan)),
            Err(reason) if plan.pending(&me.lock()) => me.toast("开机自动连接失败", Some(reason.into()), "warn"),
            _ => {}
        });
        Ok(())
    }

    fn connect_inner(&self, mut startup: Option<startup::Plan>) {
        let (retry, epoch) = {
            let mut g = self.lock();
            if matches!(g.conn.as_str(), "connecting" | "on") {
                return;
            }
            if startup.as_ref().is_some_and(|plan| !plan.pending(&g)) {
                return;
            }
            // `down` means protection is already holding. A failed retry must not Stop the core
            // and must not leave `down` for `off` unless the user confirmed a disconnect.
            let retry = g.conn == "down";
            g.disconnect_requested = false;
            g.conn = "connecting".into();
            // A retry keeps the current generation so the running core's monitor stays up if
            // start_core fails before replacing it. A first connect invalidates any old monitor.
            if !retry {
                g.gen += 1;
                g.reset_group_runtime();
            }
            (retry, g.gen)
        };
        self.emit();
        let me = self.clone();
        std::thread::spawn(move || {
            let _operation = me.connection_ops.lock().unwrap_or_else(|p| p.into_inner());
            if let Err(e) = me.start_or_defer_core(epoch, Reload::Now, startup.as_mut()) {
                let u = classify_connection_error(&e);
                log::warn!("start_core {}: {}", u.code, u.detail);
                let mut g = me.lock();
                if g.gen != epoch || g.conn == "off" {
                    return;
                }
                g.conn_stage = String::new();
                if startup.as_ref().is_some_and(|plan| !plan.sent_start) {
                    // No Start was sent. In particular, don't Stop a session we did not create.
                    g.conn = "off".into();
                    drop(g);
                } else if retry {
                    g.conn = "down".into();
                    drop(g);
                } else {
                    drop(g);
                    let stopped = matches!(me.backend.call(&Request::Stop),
                        Ok(Response::Status(st)) if !st.running && !st.wanted && !st.protected);
                    let mut g = me.lock();
                    if g.gen != epoch || g.conn == "off" {
                        return;
                    }
                    // A failed Start may have left persistent protection installed. Do not
                    // claim disconnected until the service acknowledges successful cleanup.
                    g.conn = if stopped { "off" } else { "down" }.into();
                    g.clash = None;
                    drop(g);
                    if stopped {
                        me.restore_system_proxy();
                    }
                }
                if startup.is_some() {
                    if e == "开机自动连接已跳过" {
                        me.toast("开机自动连接已跳过", None, "warn");
                    } else {
                        let reason = if e == startup::NETWORK_PENDING || e == user_error::msg("SWITCH_FAILED") { e } else { u.msg };
                        me.toast("开机自动连接失败", Some(reason), "warn");
                    }
                } else {
                    me.toast(&u.msg, None, "bad");
                }
                me.emit();
            }
        });
    }

    fn aborted(&self, epoch: u64) -> bool {
        let g = self.lock();
        g.gen != epoch || g.conn == "off"
    }

    fn set_stage(&self, epoch: u64, stage: &str) -> Result<(), String> {
        let mut g = self.lock();
        if g.gen != epoch || g.conn == "off" {
            return Err("cancelled".into());
        }
        g.conn_stage = stage.into();
        drop(g);
        self.emit();
        Ok(())
    }

    fn ensure_service(&self, epoch: u64) -> Result<(), String> {
        let mut deadline = None;
        loop {
            match self.backend.call(&Request::Ping) {
                Ok(Response::Pong { .. }) => {
                    self.lock().service = "ok".into();
                    return Ok(());
                }
                // The pipe exists but belongs to something else (a squatter on the name): reinstalling
                // the service cannot help, and the UAC prompt it triggers would be pure noise.
                Err(e) if e.contains(ofvpn_core::ipc::ERR_UNVERIFIED) => {
                    self.lock().service = "unknown".into();
                    self.emit();
                    return Err("有别的程序占用了 ofVPN 的通信管道（\\\\.\\pipe\\\\ofvpn-core），为了不把节点信息交给它，已拒绝连接。请重启电脑后再试".into());
                }
                // An unexpected answer means a service that is there but not behaving; treat it as
                // missing (a repair is the right next step) instead of silently ignoring it.
                Ok(_) => break,
                // Right after sign-in or a service restart the pipe is not up yet. Asking for
                // administrator rights then would reinstall a service that is merely starting.
                Err(_) => {
                    let until = *deadline.get_or_insert_with(|| Instant::now() + self.backend.service_start_wait());
                    if Instant::now() >= until {
                        break;
                    }
                }
            }
            if self.aborted(epoch) {
                return Err("cancelled".into());
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        if self.aborted(epoch) {
            return Err("cancelled".into());
        }
        self.lock().service = "missing".into();
        self.emit();
        self.backend.install()?;
        for _ in 0..20 {
            if self.aborted(epoch) {
                return Err("cancelled".into());
            }
            if matches!(self.backend.call(&Request::Ping), Ok(Response::Pong { .. })) {
                self.lock().service = "ok".into();
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        Err("核心服务没有响应".into())
    }

    fn start_or_defer_core(
        &self, epoch: u64, reload: Reload, mut startup: Option<&mut startup::Plan>,
    ) -> Result<(), String> {
        Self::check_hy2_pin_compatibility(&self.lock())?;
        self.set_stage(epoch, "解析节点地址")?;
        self.ensure_pins(epoch)?;
        // The clash_api port is picked per start. Probing by bind-then-release is a TOCTOU: any
        // process can take the port before sing-box binds it. That cannot be closed without
        // handing the socket over, so a core that never answers is retried once on a fresh port
        // instead of failing the connect.
        let secret = self.secrets.small.clash_secret().map_err(|e| e.to_string())?;
        let mut previous_port = None;
        let (clash, listen, built, target) = loop {
            let first_attempt = previous_port.is_none();
            let port = Self::free_port(previous_port)?;
            previous_port = Some(port);
            let listen = format!("127.0.0.1:{port}");
            let mut built = self.build_for_connect(&listen, startup.as_deref())?;
            let traffic = &built.traffic;
            self.note_ipv6_downgrade(traffic);
            // 连接前预检：避免与其他客户端的 TUN 网卡双开套娃，或纯 TUN 下被残留外部系统代理劫持/阻断
            if traffic.mode.tun() {
                let allowed = traffic.split_tunnel.as_ref().map(|split| split.interface.trim());
                if let Some(other_tun) = self.detect_tun_conflict(allowed) {
                    return Err(format!("conflict: tun: {other_tun}"));
                }
            }
            if traffic.mode == Mode::Tun {
                if let Some(ext_proxy) = self.sysproxy.external_proxy_conflict() {
                    return Err(format!("conflict: sysproxy: {ext_proxy}"));
                }
            }
            // The loopback proxy port must be free — unless it is held by our own running core with
            // the same port (reapply while connected).
            if traffic.mode.system_proxy() {
                let ours =
                    self.lock().applied.as_ref().is_some_and(|a| a.mode.system_proxy() && a.proxy_port == traffic.proxy_port);
                if !ours && std::net::TcpListener::bind(("127.0.0.1", traffic.proxy_port)).is_err() {
                    return Err(format!("proxy port in use: {}", traffic.proxy_port));
                }
            }
            if first_attempt {
                let new_warn = {
                    let mut g = self.lock();
                    let changed = g.last_cfg_warnings != built.warnings;
                    if changed {
                        g.last_cfg_warnings.clone_from(&built.warnings);
                    }
                    changed
                };
                if new_warn && !built.warnings.is_empty() {
                    let u = user_error::lines_skipped(built.warnings.len());
                    let mut buckets = Vec::new();
                    for w in &built.warnings {
                        let b = user_error::warning_bucket(w);
                        if !buckets.contains(&b) {
                            buckets.push(b);
                        }
                    }
                    log::warn!("{}: {}", u.code, built.warnings.join(" | "));
                    self.toast(&u.msg, Some(buckets.join("、")), "warn");
                }
            }
            if startup.is_none() && self.reuse_running_config(epoch, &built)? {
                return Ok(());
            }
            if reload == Reload::WhenIdle && self.defer_busy_reload(epoch, &built) {
                return Ok(());
            }
            self.set_stage(epoch, "启动内核")?;
            if startup.is_none() {
                self.ensure_service(epoch)?;
            }
            if self.aborted(epoch) {
                return Err("cancelled".into());
            }
            let target = if let Some(plan) = startup.as_deref() {
                // The generator can fall back to auto for a missing pin or a newly chained line.
                // Neither auto nor a faster optimized copy is an acceptable login substitute.
                if built.config["outbounds"][built.primary_selector]["default"].as_str() != Some(plan.target()) {
                    return Err("开机自动连接已跳过".into());
                }
                plan.target().to_owned()
            } else {
                Self::configured_primary(&self.lock(), &built, false)?
            };
            if reload == Reload::WhenIdle && self.defer_busy_reload(epoch, &built) {
                return Ok(());
            }
            if self.aborted(epoch) {
                return Err("cancelled".into());
            }
            if let Some(plan) = startup.as_deref_mut() {
                // Pins/config generation can take time. Recheck the verified service and the
                // user's intent immediately before dispatch, without prompting for elevation.
                let Ok(Response::Status(st)) = self.backend.startup_status(ipc::PING_TIMEOUT) else {
                    return Err("核心服务没有响应".into());
                };
                if st.running || st.wanted || st.protected {
                    return Err("开机自动连接已跳过".into());
                }
                if !self.backend.startup_route_ready() {
                    return Err(startup::NETWORK_PENDING.into());
                }
                let g = self.lock();
                if g.gen != epoch || g.conn != "connecting" {
                    return Err("cancelled".into());
                }
                plan.validate(&g)?;
                plan.sent_start = true;
            }
            match self.backend.call(&Request::Start { config: built.config.take(), allow_lan: traffic.allow_lan })? {
                Response::Status(CoreStatus { running: true, .. }) => {
                    let mut g = self.lock();
                    g.applied_fingerprint = None;
                    g.applied_reload_safety = None;
                }
                Response::Error { message } if startup.is_none() && first_attempt && message.starts_with(ipc::STARTUP_NOT_READY) => {
                    if self.aborted(epoch) {
                        return Err("cancelled".into());
                    }
                    continue;
                }
                Response::Error { message } => return Err(message),
                _ => return Err("核心服务返回了意外结果".into()),
            }
            // The service has accepted Start, so it may already have armed the kill switch. From
            // here an early exit must stop it again: the caller's failure path returns without a
            // Stop when the user pressed 断开 during this start (`conn == "off"`), and that used to
            // leave a running core under a UI that says 未连接 — with all traffic still blocked.
            let stop_now = || {
                let _ = self.backend.call(&Request::Stop);
            };
            let clash = match ClashClient::new(&listen, secret.clone()) {
                Ok(c) => Arc::new(c),
                Err(e) => {
                    if self.aborted(epoch) {
                        stop_now();
                        return Err("cancelled".into());
                    }
                    return Err(e.to_string());
                }
            };
            let mut alive = false;
            for _ in 0..60 {
                if self.backend.is_ready(&clash) {
                    alive = true;
                    break;
                }
                if self.aborted(epoch) {
                    stop_now();
                    return Err("cancelled".into());
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            if alive {
                // /version can answer before a restart temporarily interrupts the selector.
                // Confirm the requested line before applying system proxy or publishing "on".
                match self.select_primary(&clash, &target, || !self.aborted(epoch)) {
                    Ok(_) => break (clash, listen, built, target),
                    Err(e) if self.aborted(epoch) => {
                        stop_now();
                        return Err(e);
                    }
                    Err(e) if startup.is_none() && first_attempt && Self::clash_connection_failed(&e) && !self.backend.is_ready(&clash) => {
                        log::warn!("clash selector lost its listener on {listen}, retrying on another loopback port");
                        continue;
                    }
                    Err(e) if startup.is_some() => {
                        log::warn!("startup selector rejected the line: {e}");
                        return Err(user_error::msg("SWITCH_FAILED").into());
                    }
                    Err(e) => return Err(format!("primary selector: {e}")),
                }
            }
            if self.aborted(epoch) {
                stop_now();
                return Err("cancelled".into());
            }
            if !first_attempt || startup.is_some() {
                return Err("内核没有启动（clash_api 无响应）".into());
            }
            log::warn!("clash_api did not answer on {listen}, retrying on another loopback port");
        };
        if self.aborted(epoch) {
            // 断开 arrived while the listener was coming up: stop it, the user asked for 未连接.
            let _ = self.backend.call(&Request::Stop);
            return Err("cancelled".into());
        }
        // System proxy only once the listener answers (never point apps at a dead port first).
        // Failing to set it fails the connect: "connected" must mean traffic is taken over.
        if let Err(error) = self.set_stage(epoch, "接管流量") {
            let _ = self.backend.call(&Request::Stop);
            return Err(error);
        }
        let BuiltConfig { traffic, group_members, fingerprint, reload_safety, profile, selected, .. } = built;
        if traffic.mode.system_proxy() {
            if let Err(e) = self.sysproxy.apply(traffic.proxy_port) {
                if !self.lock().applied.as_ref().is_some_and(|a| a.mode.system_proxy()) {
                    let _ = self.sysproxy.restore();
                }
                if self.aborted(epoch) {
                    let _ = self.backend.call(&Request::Stop);
                    return Err("cancelled".into());
                }
                return Err(format!("system proxy: {e}"));
            }
        } else if self.sysproxy.pending() {
            // switched to TUN only: give the user's own proxy settings back
            if let Err(e) = self.sysproxy.restore() {
                log::warn!("system proxy not restored: {e}");
            }
        }
        let (gen, settings) = {
            let mut g = self.lock();
            if g.gen != epoch || g.conn == "off" {
                // disconnected while starting: undo a system proxy this attempt just set and stop core
                let ours = g.applied.is_some();
                drop(g);
                if traffic.mode.system_proxy() && !ours {
                    self.restore_system_proxy();
                }
                let _ = self.backend.call(&Request::Stop);
                return Err("cancelled".into());
            }
            g.clash = Some(clash.clone());
            g.applied_isp = built.isp_enabled;
            g.active = (target != TAG_AUTO).then(|| target.clone());
            g.exit_ip = None;
            g.conn = "on".into();
            g.conn_stage = String::new();
            g.pending_reload = false;
            g.deferred_reload_probe_errs = 0;
            g.applied = Some(traffic.clone());
            g.applied_fingerprint = Some(fingerprint);
            g.applied_reload_safety = reload_safety;
            g.running_profile = if g.settings.selected == selected { profile } else { None };
            g.proxy_drift = false;
            if g.since.is_none() {
                g.since = Some(now_ms());
            }
            // Remembered so a UI restart can re-attach to this core instead of showing 未连接
            // over a live tunnel (see `adopt_running_core`).
            g.settings.last_listen = Some(listen.clone());
            // 记录最近一次真实连接成功的线路，供「开机自动连回上次线路」使用。
            if target != TAG_AUTO {
                g.settings.last_connected_line = Some(target);
            }
            g.gen += 1;
            g.reset_group_runtime();
            g.group_available = group_members.into_iter().collect();
            (g.gen, g.settings.clone())
        };
        self.save_settings(&settings);
        self.emit();
        self.spawn_monitor(gen, clash.clone());
        self.spawn_group_monitor(gen, clash.clone());
        self.spawn_traffic(gen, clash);
        self.spawn_exit_ip(gen);
        self.spawn_tunnel_repin(gen);
        Ok(())
    }

    fn reuse_running_config(&self, epoch: u64, built: &BuiltConfig) -> Result<bool, String> {
        let clash = {
            let g = self.lock();
            if g.gen != epoch || g.conn != "on" || g.applied_fingerprint != Some(built.fingerprint) {
                return Ok(false);
            }
            g.clash.clone()
        };
        let Some(clash) = clash else { return Ok(false) };
        let traffic = &built.traffic;
        if !matches!(self.backend.call(&Request::Status),
            Ok(Response::Status(st)) if st.wanted && st.running && st.protected == traffic.mode.tun())
            || (traffic.mode.system_proxy() && !self.sysproxy.is_applied(traffic.proxy_port))
        {
            return Ok(false);
        }
        if !self.backend.is_ready(&clash) {
            // Resume can interrupt one local request while the matching, protected core is still up.
            // Recheck it before replacing the existing process and its connections.
            std::thread::sleep(Duration::from_millis(150));
            if self.aborted(epoch) {
                return Err("cancelled".into());
            }
            if !self.backend.is_ready(&clash) {
                return Ok(false);
            }
        }
        let target = {
            let g = self.lock();
            if g.gen != epoch || g.conn != "on" {
                return Ok(false);
            }
            Self::configured_primary(&g, built, true)?
        };
        let changed = match self.select_primary(&clash, &target, || {
            let g = self.lock();
            g.gen == epoch && g.conn == "on"
        }) {
            Ok(changed) => changed,
            Err(e) if Self::clash_connection_failed(&e) && !self.backend.is_ready(&clash) => return Ok(false),
            Err(e) => return Err(format!("primary selector: {e}")),
        };
        let settings = {
            let mut g = self.lock();
            if g.gen != epoch || g.conn != "on" {
                return Err("cancelled".into());
            }
            g.applied = Some(traffic.clone());
            g.applied_isp = built.isp_enabled;
            g.running_profile = if g.settings.selected == built.selected { built.profile.clone() } else { None };
            if changed {
                // 热切主线路后立即同步当前生效线路，避免随后的出口 IP 探测写入旧线路缓存。
                g.active = (target != TAG_AUTO).then(|| target.clone());
                g.exit_ip = None;
            }
            g.conn_stage.clear();
            g.pending_reload = false;
            g.deferred_reload_probe_errs = 0;
            if target != TAG_AUTO && g.settings.last_connected_line.as_deref() != Some(target.as_str()) {
                g.settings.last_connected_line = Some(target);
                Some(g.settings.clone())
            } else {
                None
            }
        };
        if let Some(settings) = settings {
            self.save_settings(&settings);
        }
        self.emit();
        if changed {
            self.spawn_exit_ip(epoch);
        }
        Ok(true)
    }

    fn configured_primary(g: &Inner, built: &BuiltConfig, keep_recent: bool) -> Result<String, String> {
        let selector = &built.config["outbounds"][built.primary_selector];
        let default = selector["default"].as_str().ok_or("missing primary selector default")?;
        // The generator may choose auto when the saved line is now used as a chained exit.
        if default == TAG_AUTO {
            return Ok(default.to_owned());
        }
        let members = selector["outbounds"].as_array().ok_or("missing primary selector members")?;
        let allowed = |tag: &str| members.iter().any(|member| member == tag);
        if keep_recent {
            // A metadata-only update should not retune a manual line's valid optimized IP.
            let optimized = format!("{default}-优选");
            if let Some(last) = g.settings.last_connected_line.as_deref().filter(|last| {
                (*last == default || last.strip_prefix(&optimized).is_some_and(|i| i.parse::<u8>().is_ok())) && allowed(last)
            }) {
                return Ok(last.to_owned());
            }
        }
        let resolved = Self::resolve(g, default);
        Ok(if allowed(&resolved) { resolved } else { default.to_owned() })
    }

    /// Once the tunnel is up: replace domestic fallback pins (and day-old ones) through the
    /// tunnel — zero leak, fresh IPs. Reapply only if the usable pins actually changed. A line
    /// that is working keeps its connections: CDN names answer with another address every time,
    /// so the new one waits until the core is idle (or the line fails).
    fn spawn_tunnel_repin(&self, gen: u64) {
        let need = {
            let g = self.lock();
            g.pins.values().any(|p| p.via == nodepin::PinVia::Domestic || now_s().saturating_sub(p.at) >= nodepin::REFRESH_AFTER)
        };
        if !need {
            return;
        }
        let me = self.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(2));
            if me.lock().gen != gen || me.lock().conn != "on" {
                return;
            }
            let before = me.lock().pins.clone();
            if me.repin() {
                // The disclosed domestic fallback promises to be replaced as soon as possible.
                let domestic = {
                    let g = me.lock();
                    before.iter().any(|(h, p)| {
                        p.via == nodepin::PinVia::Domestic && g.pins.get(h).is_some_and(|new| new.ip != p.ip)
                    })
                };
                let down = me.lock().conn == "down";
                let reload = if domestic || down { Reload::Now } else { Reload::WhenIdle };
                me.queue_reapply_if(reload, |g| g.gen == gen && matches!(g.conn.as_str(), "on" | "down"));
            }
        });
    }

    /// Fold settings/source changes into one pending pass, including changes made during Start.
    fn queue_reapply(&self, reload: Reload) {
        self.queue_reapply_if(reload, |_| true);
    }

    fn queue_reapply_if(&self, reload: Reload, current: impl FnOnce(&Inner) -> bool) {
        {
            let mut g = self.lock();
            if g.disconnect_requested || !matches!(g.conn.as_str(), "connecting" | "on" | "down") || !current(&g) {
                return;
            }
            if g.reapply_pending != Some(Reload::Now) {
                g.reapply_pending = Some(reload);
            }
            if g.reapply_worker {
                return;
            }
            g.reapply_worker = true;
        }
        let me = self.clone();
        std::thread::spawn(move || {
            // RAII 守卫：即使工作线程内出现 panic 也必须复位 reapply_worker，避免后续重载永久停摆。
            struct ReapplyWorkerGuard(Ctl);
            impl Drop for ReapplyWorkerGuard {
                fn drop(&mut self) {
                    self.0.lock().reapply_worker = false;
                }
            }
            let _guard = ReapplyWorkerGuard(me.clone());
            loop {
                let _operation = me.connection_ops.lock().unwrap_or_else(|p| p.into_inner());
                let (epoch, reload) = {
                    let mut g = me.lock();
                    // If a connect is still queued behind us, it will build the latest config itself.
                    let request = g.reapply_pending.take().filter(|_| matches!(g.conn.as_str(), "on" | "down"));
                    let Some(reload) = request else {
                        return;
                    };
                    (g.gen, reload)
                };
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    me.reapply_core_with_mode(epoch, reload, None)
                }));
                match outcome {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        if me.aborted(epoch) {
                            continue;
                        }
                        let inner = classify_connection_error(&error.detail);
                        log::warn!("reapply {}: {}", inner.code, inner.detail);
                        let desc = (inner.code != "UNKNOWN" && inner.msg != error.msg)
                            .then_some(inner.msg);
                        me.toast(&error.msg, desc, "warn");
                    }
                    Err(_) => {
                        log::error!("reapply worker panicked; resetting worker state");
                        return;
                    }
                }
            }
        });
    }

    /// Only postpone a candidate whose predecessors remain permitted. This avoids keeping
    /// revoked credentials, removed nodes or relaxed network policy in the running tunnel.
    fn defer_busy_reload(&self, epoch: u64, built: &BuiltConfig) -> bool {
        let clash = {
            let g = self.lock();
            if g.gen != epoch || !matches!(g.conn.as_str(), "on" | "down") || g.protection_lost || g.proxy_drift {
                return false;
            }
            let compatible = g.applied_reload_safety.as_ref().zip(built.reload_safety.as_ref())
                .is_some_and(|(current, next)| current.may_wait_for_idle(next));
            if !compatible {
                return false;
            }
            g.clash.clone()
        };
        // 没有可用的 Clash 控制端时无法探测空闲或恢复待应用状态，不应推迟重载。
        let Some(clash) = clash else {
            return false;
        };
        let probe_err = match self.backend.has_active_connections(&clash) {
            Ok(false) => return false,
            Ok(true) => false,
            Err(_) => true,
        };
        let mut g = self.lock();
        if g.gen != epoch || !matches!(g.conn.as_str(), "on" | "down") {
            return false;
        }
        g.pending_reload = true;
        g.deferred_reload_probe_errs = if probe_err { 1 } else { 0 };
        g.conn_stage.clear();
        drop(g);
        self.emit();
        true
    }

    fn resume_deferred_reload(&self, epoch: u64, clash: &ClashClient) {
        const MAX_PROBE_ERRS: u8 = 3;
        {
            let g = self.lock();
            if g.gen != epoch || !matches!(g.conn.as_str(), "on" | "down") || !g.pending_reload || g.reapply_worker {
                return;
            }
        }
        let next_reload = match self.backend.has_active_connections(clash) {
            Ok(true) => {
                let mut g = self.lock();
                if g.gen == epoch {
                    g.deferred_reload_probe_errs = 0;
                }
                return;
            }
            Ok(false) => {
                let mut g = self.lock();
                if g.gen == epoch {
                    g.deferred_reload_probe_errs = 0;
                }
                Reload::WhenIdle
            }
            Err(_) => {
                let mut g = self.lock();
                if g.gen != epoch || !matches!(g.conn.as_str(), "on" | "down") || !g.pending_reload || g.reapply_worker {
                    return;
                }
                g.deferred_reload_probe_errs = g.deferred_reload_probe_errs.saturating_add(1);
                if g.deferred_reload_probe_errs < MAX_PROBE_ERRS {
                    return;
                }
                g.deferred_reload_probe_errs = 0;
                log::warn!("deferred reload: /connections probe failed {MAX_PROBE_ERRS} times, forcing reload");
                Reload::Now
            }
        };
        self.queue_reapply_if(next_reload, |g| {
            g.gen == epoch && matches!(g.conn.as_str(), "on" | "down") && g.pending_reload && !g.reapply_worker
        });
    }

    pub fn apply_pending_reload(&self) -> Result<(), UserError> {
        let _operation = self.connection_ops.lock().unwrap_or_else(|p| p.into_inner());
        let pending = {
            let g = self.lock();
            (g.pending_reload && matches!(g.conn.as_str(), "on" | "down") && g.applied_reload_safety.is_some())
                .then(|| (g.gen, PendingReloadRetry::snapshot(&g)))
        };
        if let Some((epoch, retry)) = pending {
            self.reapply_core_with_mode(epoch, Reload::Now, Some(retry))?;
        }
        Ok(())
    }

    /// A rejected config may leave the previous core running, restore it, or leave it down.
    fn reapply_core(&self, epoch: u64) -> Result<(), UserError> {
        self.reapply_core_with_mode(epoch, Reload::Now, None)
    }

    fn reapply_core_with_mode(
        &self,
        epoch: u64,
        reload: Reload,
        retry: Option<PendingReloadRetry>,
    ) -> Result<(), UserError> {
        self.start_or_defer_core(epoch, reload, None).map_err(|reason| {
            if self.aborted(epoch) {
                return UserError::from_code("SETTINGS_NOT_APPLIED", reason);
            }
            let (clash, applied) = {
                let g = self.lock();
                (g.clash.clone(), g.applied.clone())
            };
            let status = self.backend.call(&Request::Status);
            let old_running = matches!(&status,
                Ok(Response::Status(st)) if st.wanted && st.running
                    && applied.as_ref().is_some_and(|a| a.mode.tun() == st.protected))
                && clash.is_some_and(|c| self.backend.is_ready(&c))
                && applied.as_ref().is_some_and(|a| !a.mode.system_proxy() || self.sysproxy.is_applied(a.proxy_port));
            let protection_lost = applied.as_ref().is_some_and(|a| a.mode.tun())
                && !matches!(&status, Ok(Response::Status(st)) if st.protected);
            let mut g = self.lock();
            if g.gen == epoch && g.conn != "off" {
                g.conn_stage.clear();
                g.pending_reload = g.pending_reload && old_running && g.applied_reload_safety.is_some() && g.reapply_pending.is_none()
                    && retry.is_some_and(|retry| retry == PendingReloadRetry::snapshot(&g));
                if !old_running {
                    g.conn = "down".into();
                    g.clash = None;
                    g.running_profile = None;
                    g.applied_fingerprint = None;
                    g.applied_reload_safety = None;
                    g.protection_lost = protection_lost;
                    g.deferred_reload_probe_errs = 0;
                }
                drop(g);
                self.emit();
            }
            let code = if old_running { "SETTINGS_KEPT_PREVIOUS" } else { "SETTINGS_NOT_APPLIED" };
            UserError::from_code(code, reason)
        })
    }

    pub fn disconnect(&self) {
        let (epoch, applied) = {
            let mut g = self.lock();
            let applied = g.applied.clone();
            g.disconnect_requested = true;
            g.last_net_resume = None;
            g.net_resume_trailing = None;
            g.reapply_pending = None;
            g.pending_reload = false;
            g.deferred_reload_probe_errs = 0;
            g.gen += 1;
            g.last_disconnect_epoch = g.gen;
            g.reset_group_runtime();
            g.conn = "off".into();
            g.conn_stage = String::new();
            g.since = None;
            g.active = None;
            g.exit_ip = None;
            g.exit_ip_pending = None;
            self.exit_ip_wake.notify_one();
            g.running_profile = None;
            g.clash = None;
            g.applied = None;
            g.applied_isp = false;
            g.applied_fingerprint = None;
            g.applied_reload_safety = None;
            g.proxy_drift = false;
            (g.gen, applied)
        };
        self.emit();
        let _operation = self.connection_ops.lock().unwrap_or_else(|p| p.into_inner());
        // A newer connect may already be queued while the previous start cleans up.
        if self.lock().gen != epoch {
            return;
        }
        let stopped = matches!(self.backend.call(&Request::Stop),
            Ok(Response::Status(st)) if !st.running && !st.wanted && !st.protected);
        if stopped {
            self.restore_system_proxy();
        } else {
            let mut g = self.lock();
            if g.gen == epoch {
                g.conn = "down".into();
                g.applied = applied;
            }
            drop(g);
            self.toast("没能确认连接已断开", Some("后台服务未确认停止，系统代理仍保留。请重试断开，或修复服务后再试。".into()), "bad");
        }
        self.save_stats();
        self.emit();
    }

    /// Gives the user's own system proxy settings back (explicit disconnect / quit / stale
    /// leftover). Kept while connected or down: proxy-aware apps then fail closed on the dead port.
    fn restore_system_proxy(&self) {
        match self.sysproxy.restore() {
            Ok(_) => {}
            Err(e) => {
                log::warn!("system proxy not restored: {e}");
                self.toast(
                    "没能还原系统代理",
                    Some("请在 Windows 设置 → 网络和 Internet → 代理 里关闭「使用代理服务器」。".into()),
                    "warn",
                );
            }
        }
    }

    /// 恢复系统代理: the system proxy was changed by another program while connected — point it
    /// back at ofVPN (the user's original settings stay saved for disconnect).
    pub fn reassert_system_proxy(&self) -> Result<(), UserError> {
        let epoch = self.lock().gen;
        let _operation = self.connection_ops.lock().unwrap_or_else(|p| p.into_inner());
        let port = {
            let g = self.lock();
            match &g.applied {
                Some(a) if g.gen == epoch && !g.disconnect_requested
                    && a.mode.system_proxy() && matches!(g.conn.as_str(), "on" | "down") => a.proxy_port,
                _ => return Err(code("CANNOT_CHANGE", "system proxy not in use")),
            }
        };
        self.sysproxy.apply(port).map_err(|e| ue_core(&format!("system proxy: {e}")))?;
        self.lock().proxy_drift = false;
        self.emit();
        Ok(())
    }

    /// 安装/修复核心服务 (Windows: UAC prompt). Blocking; run it off the UI thread.
    pub fn repair_service(&self) -> Result<(), UserError> {
        {
            let mut g = self.lock();
            if g.repairing {
                return Ok(());
            }
            g.repairing = true;
        }
        self.emit();
        let r = self.backend.install().and_then(|_| {
            for _ in 0..20 {
                if matches!(self.backend.call(&Request::Ping), Ok(Response::Pong { .. })) {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            Err("核心服务没有响应".into())
        });
        {
            let mut g = self.lock();
            g.repairing = false;
            if r.is_ok() {
                g.service = "ok".into();
            }
        }
        match r {
            Ok(()) => {
                self.toast("核心服务已安装好", Some("可以连接了。".into()), "ok");
                self.emit();
                Ok(())
            }
            Err(e) => {
                self.emit();
                let u = user_error::classify_core(&e);
                log::warn!("repair_service {}: {}", u.code, u.detail);
                Err(u)
            }
        }
    }

    fn save_stats(&self) {
        let st = self.lock().stats.clone();
        let _ = st.save(&self.paths.config_dir.join("stats.json"));
    }

    /// Resolves a UI node id (base tag) to the outbound tag to select: CF nodes use their
    /// fastest optimized-IP copy when one exists.
    fn resolve(g: &Inner, id: &str) -> String {
        // 用户直接点选了展开后的 `-优选k` 副本，保持所选副本不再重映射
        if !Self::all_nodes(g).iter().any(|n| n.name == id) {
            return id.to_string();
        }
        let prefix = format!("{id}-优选");
        if let Some((best, _)) = g
            .node_delays
            .iter()
            .filter(|(k, (epoch, _, _))| *epoch == g.gen && (*k == id || k.starts_with(&prefix)))
            .filter_map(|(k, (_, _, v))| v.ms().filter(|ms| *ms > 0).map(|ms| (k, ms)))
            .min_by_key(|(_, ms)| *ms)
        {
            return best.clone();
        }
        g.delays
            .iter()
            .filter(|(k, v)| **v > 0 && (*k == id || k.starts_with(&prefix)))
            .min_by_key(|(_, v)| **v)
            .map(|(k, _)| k.clone())
            .unwrap_or_else(|| id.to_string())
    }

    fn clash_connection_failed(error: &str) -> bool {
        error == "http error: clash api unreachable (ConnectionFailed)"
    }

    fn select_primary(
        &self, clash: &ClashClient, target: &str, current: impl Fn() -> bool,
    ) -> Result<bool, String> {
        if !current() {
            return Err("cancelled".into());
        }
        let result = self.backend.select_primary_if_needed(clash, target);
        if !result.as_ref().is_err_and(|error| Self::clash_connection_failed(error)) {
            return result;
        }
        // Repeat the idempotent GET/PUT once on the same authenticated local listener.
        std::thread::sleep(Duration::from_millis(150));
        if !current() {
            return Err("cancelled".into());
        }
        self.backend.select_primary_if_needed(clash, target)
    }

    fn selection_target(g: &Inner, id: Option<&str>) -> Result<String, UserError> {
        let core = CoreVersion::parse(&g.settings.core_version)
            .ok_or_else(|| code("CANNOT_CHANGE", "invalid core version"))?;
        let (nodes, source_ids) = Self::expanded_nodes_with_source(g);
        let allowed = |n: &Node| Self::node_in_isp_entry(&g.settings.isp, n, source_ids.get(&n.name));
        let Some(id) = id else {
            if !Self::has_auto_entry(g, &nodes, &source_ids, &core) {
                return Err(code("NO_AUTO_LINES", "no node is eligible for automatic selection"));
            }
            return Ok(TAG_AUTO.into());
        };
        let node = nodes.iter().find(|n| n.name == id).ok_or_else(|| code("NO_SUCH_LINE", "no such line"))?;
        if !allowed(node) {
            return Err(code("ISP_ENTRY_EXCLUDED", "line excluded by ISP entry scope or used as exit"));
        }
        if let Some(reason) = Self::node_skip_reason(g, node, &core) {
            return Err(ue(&reason));
        }
        // Old CF samples may refer to a removed copy or the current second hop.
        let target = Self::resolve(g, id);
        if target != id && !nodes.iter().any(|n| n.name == target && allowed(n) && Self::node_skip_reason(g, n, &core).is_none()) {
            return Ok(id.into());
        }
        Ok(target)
    }

    /// The Tauri command runs on a blocking worker. Commit a live choice only after
    /// the selector accepts it so rejection is retryable and never poisons the next start.
    pub fn select_node(&self, id: Option<String>) -> Result<(), UserError> {
        let (requested_epoch, last_disconnect) = {
            let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
            let mut g = self.lock();
            // After a disconnect request (even one that failed) the choice only affects the next connect.
            if g.conn == "off" || g.disconnect_requested {
                if g.settings.selected == id {
                    return Ok(());
                }
                Self::selection_target(&g, id.as_deref())?;
                g.settings.selected = id;
                let settings = g.settings.clone();
                drop(g);
                self.save_settings(&settings);
                self.emit();
                return Ok(());
            }
            ((g.conn != "connecting").then_some(g.gen), g.last_disconnect_epoch)
        };
        // Do not hold data_ops across a pending core start or a Clash request.
        let _operation = self.connection_ops.lock().unwrap_or_else(|p| p.into_inner());
        let (target, clash, epoch, revision, previous) = {
            let g = self.lock();
            if g.conn == "off"
                || g.disconnect_requested
                || g.last_disconnect_epoch != last_disconnect
                || requested_epoch.is_some_and(|epoch| epoch != g.gen)
            {
                return Err(code("NOT_CONNECTED", "disconnected before selection"));
            }
            if g.conn == "on" && g.clash.is_none() {
                return Err(code("SWITCH_FAILED", "no running selector"));
            }
            let target = Self::selection_target(&g, id.as_deref())?;
            (target, g.clash.clone(), g.gen, g.sources_rev, g.settings.selected.clone())
        };
        let changed = if let Some(c) = &clash {
            self.select_primary(c, &target, || {
                let g = self.lock();
                g.gen == epoch && !g.disconnect_requested && g.settings.selected == previous
            })
            .map_err(|e| code("SWITCH_FAILED", format!("primary selector: {e}")))?
        } else {
            false
        };
        let settings = {
            let mut g = self.lock();
            if g.gen != epoch || g.disconnect_requested || g.sources_rev != revision || g.settings.selected != previous {
                return Err(code("SWITCH_FAILED", "connection or selection changed during switch"));
            }
            if !changed && previous == id && (target == TAG_AUTO || g.active.as_deref() == Some(target.as_str())) {
                return Ok(());
            }
            g.settings.selected = id;
            if clash.is_some() {
                if changed || target != TAG_AUTO {
                    g.active = (target != TAG_AUTO).then(|| target.clone());
                    g.exit_ip = None;
                }
                if g.conn == "on" {
                    g.running_profile = g.settings.active_profile().map(|p| p.id.clone());
                    if target != TAG_AUTO {
                        g.settings.last_connected_line = Some(target);
                    }
                }
            }
            g.settings.clone()
        };
        self.save_settings(&settings);
        self.emit();
        if clash.is_some() {
            self.spawn_exit_ip(epoch);
        }
        Ok(())
    }

    fn spawn_monitor(&self, gen: u64, clash: Arc<ClashClient>) {
        let me = self.clone();
        std::thread::spawn(move || {
            let mut fails = 0;
            let mut active_fails = 0u32;
            let mut isp_fails = 0u32;
            let mut last_route = None;
            let mut tick = 0u64;
            loop {
                std::thread::sleep(Duration::from_secs(3));
                let (previous, selected, isp, down, fallback) = {
                    let g = me.lock();
                    if !g.current_clash(gen, &clash) {
                        return;
                    }
                    (g.active.clone(), g.settings.selected.clone(), g.applied_isp, g.conn == "down",
                        g.settings.node_test_fallback.clone())
                };
                tick += 1;
                let delays = clash.last_delays();
                let now_proxy = clash.now(TAG_PROXY).ok().flatten();
                let active = match now_proxy.as_deref() {
                    Some(TAG_AUTO) => clash.now(TAG_AUTO).ok().flatten(),
                    other => other.map(String::from),
                }.filter(|tag| !tag.is_empty());
                let route = (selected.clone(), active.clone());
                if last_route.as_ref() != Some(&route) {
                    active_fails = 0;
                    isp_fails = 0;
                    last_route = Some(route);
                }
                let mut changed = false;
                let mut active_changed = false;
                let mut down_toast = false;
                let mut up_toast = false;
                let mut apply_waiting = false;
                // A positive delay can be an arbitrarily old sample. Recheck every five ticks
                // and confirm failures on the next poll. A healthy first hop says nothing
                // about a chained exit.
                let tag = if isp { TAG_ISP } else { TAG_PROXY };
                let sample = if isp { Some(TAG_ISP) } else { active.as_deref() };
                let active_alive = match &delays {
                    Ok(d) if tick == 1 || tick.is_multiple_of(5) || down || active_fails > 0
                        || active != previous || sample.and_then(|a| d.get(a)).copied().unwrap_or(0) == 0 =>
                    {
                        match Self::probe_ok(&clash, tag, PROBE_PRIMARY, 2500) {
                            Ok(false) => match crate::settings::normalize_probe_url(&fallback).ok().filter(|u| !u.is_empty()) {
                                Some(url) => Self::probe_ok(&clash, tag, &url, 2500).ok(),
                                None => Some(false),
                            },
                            result => result.ok(),
                        }
                    }
                    _ => None,
                };
                {
                    let mut g = me.lock();
                    if !g.current_clash(gen, &clash) {
                        return;
                    }
                    if g.active != previous || g.settings.selected != selected {
                        active_fails = 0;
                        continue;
                    }
                    match delays {
                        Ok(d) => {
                            fails = 0;
                            // `active_alive` was resolved above, outside the lock.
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
                                let grp = g
                                    .settings
                                    .sources
                                    .iter()
                                    .filter(|m| m.enabled)
                                    .filter_map(|m| g.parsed.get(&m.id))
                                    .flatten()
                                    .find(|n| a.starts_with(&n.name))
                                    .map(|n| n.group().to_string());
                                if let Some(grp) = grp {
                                    g.stats.add_group_secs(&grp, 3);
                                }
                            }
                            match active_alive {
                                Some(false) => {
                                    active_fails += 1;
                                    if active_fails >= 2 && g.conn == "on" {
                                        g.conn = "down".into();
                                        down_toast = true;
                                        g.suspect_active_hosts();
                                        // Nothing left to protect from a short interruption, and
                                        // the waiting config may hold the server's new address.
                                        apply_waiting = g.pending_reload;
                                    }
                                }
                                Some(true) => {
                                    active_fails = 0;
                                    if g.conn == "down" && !isp && !g.protection_lost {
                                        g.conn = "on".into();
                                        up_toast = true;
                                    }
                                }
                                None => {
                                    active_fails = 0;
                                }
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
                    let mut save_last_line = None;
                    if active.is_some() && g.active != active {
                        g.active = active.clone();
                        g.exit_ip = None;
                        active_changed = true;
                        changed = true;
                    }
                    if g.conn == "on" {
                        if let Some(ref cur) = active {
                            if g.settings.last_connected_line.as_deref() != Some(cur.as_str()) {
                                g.settings.last_connected_line = Some(cur.clone());
                                save_last_line = Some(g.settings.clone());
                                changed = true;
                            }
                        }
                    }
                    drop(g);
                    if let Some(s) = save_last_line {
                        me.save_settings(&s);
                    }
                }
                if apply_waiting {
                    me.queue_reapply_if(Reload::Now, |g| g.gen == gen && g.conn == "down");
                }
                // ISP exit: periodic re-probe recovers (or pauses) without a reconnect (FR06).
                if isp && !down_toast && (tick.is_multiple_of(20) || (down && active_alive == Some(true))) {
                    let agent = me.exit_agent();
                    match me.probe_exit_once(&agent) {
                        Some(ip) => {
                            let mut g = me.lock();
                            if g.current_clash(gen, &clash) && g.active == active && g.settings.selected == selected {
                                g.exit_ip = Some(ip);
                                isp_fails = 0;
                                if g.conn == "down" && active_alive == Some(true) && !g.protection_lost {
                                    g.conn = "on".into();
                                    up_toast = true;
                                }
                                changed = true;
                            }
                        }
                        None => {
                            let mut g = me.lock();
                            if g.current_clash(gen, &clash) && g.active == active && g.settings.selected == selected {
                                isp_fails += 1;
                                if isp_fails >= 2 && g.conn == "on" {
                                    g.conn = "down".into();
                                    down_toast = true;
                                    changed = true;
                                }
                            }
                        }
                    }
                }
                // A switch (manual or failover) changes the exit: re-probe what websites see (FR07).
                if active_changed && matches!(me.lock().conn.as_str(), "on" | "down") {
                    me.spawn_exit_ip(gen);
                }
                if down_toast {
                    me.notify_connection_down(gen);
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
                if tick.is_multiple_of(3) {
                    me.resume_deferred_reload(gen, &clash);
                }
            }
        });
    }

    fn notify_connection_down(&self, gen: u64) {
        let status = self.backend.call(&Request::Status);
        let g = self.lock();
        if g.gen != gen || g.conn != "down" {
            return;
        }
        let reason = match &status {
            Ok(Response::Status(st)) => st.last_error.as_deref(),
            _ => None,
        };
        let cause = if g.applied_isp && reason.is_some_and(user_error::is_isp_auth_failed) {
            "ISP_AUTH_FAILED"
        } else if reason.is_some_and(user_error::is_hy2_pin_mismatch) {
            "HY2_PIN_MISMATCH"
        } else if g.applied_isp {
            "ISP_ROUTE_FAILED"
        } else {
            "PROTECTION_PAUSED"
        };
        drop(g);
        log::warn!("connection down: {cause}");
        self.toast(user_error::msg(cause), None, "bad");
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

    /// 仅系统代理 mode: this process's own sockets do NOT go through the tunnel (only apps
    /// that honour the system proxy do), so a direct probe would report the real local IP
    /// as the "exit". Probe through our loopback listener instead. In TUN mode the route is
    /// taken over at the IP layer and a direct probe is correct.
    fn exit_agent(&self) -> ureq::Agent {
        let via_proxy = {
            let g = self.lock();
            g.applied.as_ref().filter(|a| a.mode.system_proxy()).map(|a| a.proxy_port)
        };
        match via_proxy.and_then(|p| ureq::Proxy::new(format!("http://127.0.0.1:{p}")).ok()) {
            Some(proxy) => ureq::AgentBuilder::new().timeout(Duration::from_secs(8)).redirects(0).proxy(proxy).build(),
            None => ureq::AgentBuilder::new().timeout(Duration::from_secs(8)).redirects(0).build(),
        }
    }

    fn probe_exit_once(&self, agent: &ureq::Agent) -> Option<String> {
        #[cfg(test)]
        if let Some(probe) = &self.exit_ip_probe {
            return probe();
        }
        use std::io::Read;
        const MAX_IP_RESPONSE: usize = 128;
        let r = agent.get("https://checkip.amazonaws.com/").call().ok()?;
        let mut body = String::new();
        r.into_reader().take((MAX_IP_RESPONSE + 1) as u64).read_to_string(&mut body).ok()?;
        if body.len() > MAX_IP_RESPONSE {
            return None;
        }
        let ip = body.trim();
        ip.parse::<IpAddr>().is_ok().then(|| ip.to_owned())
    }

    /// Exit IP through the tunnel (checkip.amazonaws.com is not on Cloudflare, so it is not
    /// affected by the speed-test bypass rule). With ISP exit enabled, failure = down.
    fn spawn_exit_ip(&self, gen: u64) {
        {
            let mut g = self.lock();
            if g.gen != gen || g.disconnect_requested || !matches!(g.conn.as_str(), "on" | "down") {
                return;
            }
            g.exit_ip_pending = Some(gen);
            if g.exit_ip_worker {
                self.exit_ip_wake.notify_one();
                return;
            }
            g.exit_ip_worker = true;
        }
        let me = self.clone();
        std::thread::spawn(move || {
            struct ExitIpWorkerGuard(Ctl);
            impl Drop for ExitIpWorkerGuard {
                fn drop(&mut self) {
                    self.0.lock().exit_ip_worker = false;
                }
            }
            let _guard = ExitIpWorkerGuard(me.clone());
            loop {
                let (gen, active, selected) = {
                    let g = me.lock();
                    if g.exit_ip_pending.is_none() {
                        return;
                    }
                    // Let a line switch settle and take the latest request at the end of the window.
                    let (mut g, _) = me.exit_ip_wake.wait_timeout_while(
                        g, Duration::from_secs(1), |state| state.exit_ip_pending.is_some(),
                    ).unwrap_or_else(|p| p.into_inner());
                    let Some(gen) = g.exit_ip_pending.take() else { continue };
                    if g.gen != gen || !matches!(g.conn.as_str(), "on" | "down") || !g.conn_stage.is_empty() {
                        continue;
                    }
                    (gen, g.active.clone(), g.settings.selected.clone())
                };
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    me.refresh_exit_ip(gen, active, selected);
                })).is_err() {
                    log::error!("exit ip worker panicked; resetting worker state");
                    return;
                }
            }
        });
    }

    fn refresh_exit_ip(&self, gen: u64, active: Option<String>, selected: Option<String>) {
        let current = |g: &Inner| {
            g.gen == gen && matches!(g.conn.as_str(), "on" | "down") && g.conn_stage.is_empty()
                && g.exit_ip_pending.is_none() && g.active == active && g.settings.selected == selected
        };
        let agent = self.exit_agent();
        for attempt in 0..3 {
            let g = self.lock();
            let g = if attempt == 0 {
                g
            } else {
                self.exit_ip_wake.wait_timeout_while(g, Duration::from_secs(4), |g| current(g))
                    .unwrap_or_else(|p| p.into_inner()).0
            };
            if !current(&g) {
                return;
            }
            drop(g);
            let ip = self.probe_exit_once(&agent);
            let mut g = self.lock();
            if !current(&g) {
                return;
            }
            if let Some(ip) = ip {
                g.exit_ip = Some(ip.clone());
                if let Some(active) = active.filter(|_| !g.applied_isp) {
                    g.node_exit_ips.insert(active, ip);
                }
                drop(g);
                self.emit();
                return;
            }
        }
        let mut g = self.lock();
        if current(&g) && g.applied_isp && g.conn == "on" {
            g.conn = "down".into();
            drop(g);
            self.notify_connection_down(gen);
            self.emit();
        }
    }

    // ── speed test ──

    fn node_test_targets(g: &Inner) -> Vec<Node> {
        let core = configured_core_version(&g.settings);
        let cf_ips: Vec<Ipv4Addr> = g.settings.cf_ips.iter().filter_map(|c| c.ip.parse().ok()).collect();
        let (base, source_ids) = Self::all_nodes_with_source(g);
        let all = cfip::expand(&base, &g.settings.cf_selection(), &cf_ips);
        all.into_iter().filter(|n| Self::node_in_isp_entry(&g.settings.isp, n, source_ids.get(&n.name))
            && Self::node_skip_reason(g, n, &core).is_none()).collect()
    }

    fn node_test_current(g: &Inner, epoch: u64, clash: &Arc<ClashClient>, cancel: &Arc<AtomicBool>) -> bool {
        g.gen == epoch && matches!(g.conn.as_str(), "on" | "down")
            && g.clash.as_ref().is_some_and(|c| Arc::ptr_eq(c, clash))
            && g.test_cancel.as_ref().is_some_and(|c| Arc::ptr_eq(c, cancel))
    }

    fn node_still_eligible(g: &Inner, node: &Node) -> bool {
        let core = configured_core_version(&g.settings);
        if Self::node_skip_reason(g, node, &core).is_some() {
            return false;
        }
        let in_source = |cand: &Node| {
            g.settings
                .sources
                .iter()
                .filter(|m| m.enabled && ((cand.is_own() && m.is_own()) || m.id == cand.source))
                .any(|m| g.parsed.get(&m.id).is_some_and(|list| list.iter().any(|n| n == cand)))
        };
        if in_source(node) {
            return true;
        }
        Self::expanded_nodes(g).iter().any(|live| live == node)
    }

    /// Measures original outbounds through the running core, without changing selection or CF IPs.
    pub fn test_nodes(&self, id: Option<String>) -> Result<(), UserError> {
        let cancel = Arc::new(AtomicBool::new(false));
        let (clash, nodes, epoch, sources_rev, fallback) = {
            let mut g = self.lock();
            if !matches!(g.conn.as_str(), "on" | "down") || g.clash.is_none() {
                return Err(code("NOT_CONNECTED", "node delay requires a running Clash API"));
            }
            if g.test == "running" || g.node_test.is_some() {
                return Err(code("TEST_BUSY", "a speed test is already running"));
            }
            let mut nodes = Self::node_test_targets(&g);
            if let Some(id) = id {
                // "group:<base>" tests the original line together with its optimized copies so the
                // list can show the comparison in one round. "set:<json array>" tests exactly the
                // names the UI currently shows (filtered rows), each with its own copies.
                if let Some(base) = id.strip_prefix("group:") {
                    let prefix = format!("{base}-优选");
                    nodes.retain(|n| n.name == base || n.name.starts_with(&prefix));
                } else if let Some(raw) = id.strip_prefix("set:") {
                    let bases: Vec<String> = serde_json::from_str(raw).unwrap_or_default();
                    nodes.retain(|n| bases.iter().any(|b| n.name == *b || n.name.starts_with(&format!("{b}-优选"))));
                } else {
                    nodes.retain(|n| n.name == id);
                }
                if nodes.is_empty() {
                    return Err(code("NODE_UNAVAILABLE", "no eligible target for the requested set"));
                }
            }
            if nodes.is_empty() {
                return Err(code("NO_USABLE_LINES", "no eligible node to test"));
            }
            g.node_test = Some(NodeTestProgress { pending: nodes.iter().map(|n| n.name.clone()).collect(), done: 0, total: nodes.len() });
            g.test_cancel = Some(cancel.clone());
            let fallback = crate::settings::normalize_probe_url(&g.settings.node_test_fallback)
                .ok()
                .filter(|u| !u.is_empty());
            (g.clash.clone().unwrap(), nodes, g.gen, g.sources_rev, fallback)
        };
        self.emit();
        let me = self.clone();
        std::thread::spawn(move || {
            let failed = std::sync::atomic::AtomicUsize::new(0);
            let api_failed = AtomicBool::new(false);
            let stale = AtomicBool::new(false);
            let workers = nodes.len().min(8);
            let queue = Mutex::new(VecDeque::from(nodes));
            let last_emit = Mutex::new(Instant::now() - Duration::from_millis(250));
            std::thread::scope(|scope| {
                for _ in 0..workers {
                    let (me, clash, cancel, failed, api_failed, stale, fallback, queue, last_emit) =
                        (&me, &clash, &cancel, &failed, &api_failed, &stale, &fallback, &queue, &last_emit);
                    scope.spawn(move || loop {
                        if cancel.load(Ordering::Relaxed) || api_failed.load(Ordering::Relaxed) || stale.load(Ordering::Relaxed) {
                            return;
                        }
                        let Some(node) = queue.lock().unwrap_or_else(|p| p.into_inner()).pop_front() else {
                            return;
                        };
                        {
                            let g = me.lock();
                            if g.sources_rev != sources_rev
                                || !Self::node_test_current(&g, epoch, clash, cancel)
                                || !Self::node_still_eligible(&g, &node)
                            {
                                stale.store(true, Ordering::Relaxed);
                                return;
                            }
                        }
                        let probe = |url: &str| -> Result<Option<u32>, ()> {
                            match clash.proxy_delay(&node.name, url, 5000) {
                                Ok(ms) if ms > 0 => Ok(Some(ms)),
                                Ok(_) => Ok(None),
                                Err(_) => {
                                    api_failed.store(true, Ordering::Relaxed);
                                    Err(())
                                }
                            }
                        };
                        let verdict = match probe(PROBE_PRIMARY) {
                            Err(()) => return,
                            Ok(Some(ms)) => DelayProbe::Ok(ms),
                            Ok(None) => match fallback.as_deref() {
                                None => DelayProbe::Unreachable,
                                Some(url) => match probe(url) {
                                    Err(()) => return,
                                    Ok(Some(ms)) => DelayProbe::GoogleBlocked(ms),
                                    Ok(None) => DelayProbe::Unreachable,
                                },
                            },
                        };
                        {
                            let mut g = me.lock();
                            if cancel.load(Ordering::Relaxed) {
                                return;
                            }
                            if g.sources_rev != sources_rev
                                || !Self::node_test_current(&g, epoch, clash, cancel)
                                || !Self::node_still_eligible(&g, &node)
                            {
                                stale.store(true, Ordering::Relaxed);
                                return;
                            }
                            let name = node.name.clone();
                            g.node_delays.insert(name.clone(), (epoch, node, verdict.clone()));
                            if !matches!(verdict, DelayProbe::Ok(_)) {
                                failed.fetch_add(1, Ordering::Relaxed);
                            }
                            if let Some(p) = &mut g.node_test {
                                p.pending.retain(|id| id != &name);
                                p.done += 1;
                            }
                        }
                        let due = {
                            let mut t = last_emit.lock().unwrap_or_else(|p| p.into_inner());
                            if t.elapsed() >= Duration::from_millis(200) {
                                *t = Instant::now();
                                true
                            } else {
                                false
                            }
                        };
                        if due {
                            me.emit();
                        }
                    });
                }
            });
            let (cancelled, done) = {
                let mut g = me.lock();
                if !g.test_cancel.as_ref().is_some_and(|c| Arc::ptr_eq(c, &cancel)) { return; }
                if g.sources_rev != sources_rev || !Self::node_test_current(&g, epoch, &clash, &cancel) {
                    stale.store(true, Ordering::Relaxed);
                }
                let done = g.node_test.take().map_or(0, |p| p.done);
                g.test_cancel = None;
                (cancel.load(Ordering::Relaxed), done)
            };
            if cancelled {
                me.toast("已取消线路测速", Some(format!("已保留 {done} 条已完成结果，未完成线路保持原样")), "warn");
            } else if stale.load(Ordering::Relaxed) {
                me.toast("线路测速已停止", Some(format!("连接或线路已变化，过期结果已忽略；已保留 {done} 条已完成结果")), "warn");
            } else if api_failed.load(Ordering::Relaxed) {
                me.toast("线路测速已停止", Some(format!("连接组件的测速接口不可达或响应异常，无法判断线路好坏；已保留 {done} 条已完成结果，其余保持原样")), "warn");
            } else {
                let failed = failed.load(Ordering::Relaxed);
                me.toast("线路测速完成", Some(format!("已完成 {done} 条线路，{failed} 条未测通")), if failed > 0 { "warn" } else { "ok" });
            }
            me.emit();
        });
        Ok(())
    }

    pub fn run_test(&self) {
        self.spawn_speedtest(SpeedtestOrigin::Manual);
    }

    fn spawn_speedtest(&self, origin: SpeedtestOrigin) {
        {
            let mut g = self.lock();
            if g.test == "running" || g.node_test.is_some() {
                drop(g);
                if origin == SpeedtestOrigin::Manual {
                    self.toast("正在测速，请等待完成或先取消", None, "warn");
                }
                return;
            }
            g.test = "running".into();
            if origin == SpeedtestOrigin::Manual {
                // 仅手动全量测速时清空单线精细测速缓存，后台定时任务不应擦除用户手动测速结果。
                g.node_delays.clear();
            }
            g.tested.clear();
            g.test_cancel = Some(Arc::new(AtomicBool::new(false)));
        }
        self.emit();
        let me = self.clone();
        std::thread::spawn(move || {
            let r = me.test_inner(origin);
            let cancelled = r.as_ref().err().is_some_and(|e| e == "cancelled");
            let deferred = matches!(&r, Ok(None));
            {
                let mut g = me.lock();
                if origin == SpeedtestOrigin::Scheduled {
                    g.scheduled_cf_deferred = deferred;
                }
                g.test_cancel = None;
                g.test = if cancelled || deferred {
                    "idle".into()
                } else if r.is_ok() {
                    "done".into()
                } else {
                    "error".into()
                };
            }
            match r {
                Ok(Some(msg)) => me.toast("优选 IP 已更新", Some(msg), "ok"),
                Ok(None) => {}
                Err(e) if e == "cancelled" => me.toast("已取消测速", Some("已经测到的结果不会保存".into()), "warn"),
                Err(e) => {
                    let u = ue(&e);
                    me.toast(&u.msg, None, "bad");
                }
            }
            me.emit();
        });
    }

    /// Cancels the current test: line latency keeps completed results; CF keeps its existing policy.
    pub fn cancel_test(&self) {
        if let Some(c) = &self.lock().test_cancel {
            c.store(true, Ordering::Relaxed);
        }
    }

    /// Explicitly triggered (the UI confirms first): sends the exit IP to api.ip.sb and returns
    /// its public registration fields. Never called automatically.
    pub fn lookup_ip_info(&self, ip: &str) -> Result<ofvpn_core::ipinfo::IpInfo, UserError> {
        let agent = self.exit_agent();
        ofvpn_core::ipinfo::lookup_with_agent(&agent, Some(ip)).map_err(|_| logged(UserError {
            code: "IP_INFO_FAILED",
            msg: "查询归属失败，请检查网络后重试".into(),
            detail: "ipinfo lookup failed".into(),
        }))
    }

    /// Pin the requested member, or restore the first available member and resume fallback.
    pub fn select_group_member(&self, id: &str, member: &str) -> Result<(), UserError> {
        self.set_group_choice(id, Some(member))
    }

    pub fn resume_group_auto(&self, id: &str) -> Result<(), UserError> {
        self.set_group_choice(id, None)
    }

    fn set_group_choice(&self, id: &str, pin: Option<&str>) -> Result<(), UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let (epoch, clash, target) = {
            let g = self.lock();
            let gr = g.settings.routing.groups.iter().find(|gr| gr.id == id)
                .ok_or_else(|| code("CANNOT_CHANGE", "策略组不存在"))?;
            if gr.kind != ofvpn_core::rules::GroupKind::Fallback {
                return Err(code("CANNOT_CHANGE", "只有顺序回退组可以手动选线"));
            }
            let available = g.group_available.get(id);
            let entries: HashSet<_> = Self::node_test_targets(&g).into_iter().map(|n| n.name).collect();
            let eligible = |m: &String| entries.contains(m) && available.is_none_or(|v| v.contains(m));
            let target = gr.members.iter().find(|m| pin.is_none_or(|p| p == *m) && eligible(m)).cloned();
            if target.is_none() && pin.is_some() {
                return Err(code("NODE_UNAVAILABLE", "line is not an eligible policy group member"));
            }
            let clash = if matches!(g.conn.as_str(), "on" | "down") {
                Some(g.clash.clone().ok_or_else(|| code("SWITCH_FAILED", "no running group selector"))?)
            } else {
                None
            };
            (g.gen, clash, target)
        };
        if let (Some(c), Some(member)) = (&clash, &target) {
            c.select(&format!("group-{id}"), member)
                .map_err(|e| code("SWITCH_FAILED", format!("group selector: {e}")))?;
        }
        let settings = {
            let mut g = self.lock();
            if g.gen != epoch || clash.as_ref().is_some_and(|c| !g.current_clash(epoch, c)) {
                return Err(code("SWITCH_FAILED", "connection changed during group switch"));
            }
            let gr = g.settings.routing.groups.iter_mut().find(|gr| gr.id == id)
                .ok_or_else(|| code("CANNOT_CHANGE", "策略组不存在"))?;
            gr.manual_member = pin.map(str::to_owned);
            g.group_pending.remove(id);
            g.group_dead.remove(id);
            g.group_fails.remove(id);
            if let Some(member) = target {
                g.group_current.insert(id.to_owned(), member);
            } else {
                g.group_current.remove(id);
            }
            g.settings.clone()
        };
        self.save_settings(&settings);
        self.emit();
        Ok(())
    }

    /// Answers a cross-IP failover prompt. Decline pins the current member (fallback paused)
    /// instead of retrying every few seconds.
    pub fn confirm_group_switch(&self, id: &str, accept: bool) -> Result<(), UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let (p, clash, epoch) = {
            let mut g = self.lock();
            let Some(p) = g.group_pending.get(id).cloned() else { return Ok(()); };
            let group_valid = g
                .settings
                .routing
                .groups
                .iter()
                .find(|x| x.id == id && x.kind == ofvpn_core::rules::GroupKind::Fallback && x.manual_member.is_none());
            let Some(gr) = group_valid else {
                g.group_pending.remove(id);
                drop(g);
                self.emit();
                return Ok(());
            };
            if accept {
                let in_members = gr.members.iter().any(|m| m == &p.to);
                let in_avail = g.group_available.get(id).is_none_or(|v| v.is_empty() || v.iter().any(|m| m == &p.to));
                if !in_members || !in_avail {
                    g.group_pending.remove(id);
                    drop(g);
                    self.emit();
                    return Err(code("CANNOT_CHANGE", "目标线路已不在当前策略组中"));
                }
                if !matches!(g.conn.as_str(), "on" | "down") || g.clash.is_none() {
                    return Err(code("NOT_CONNECTED", "策略组所在的连接已断开"));
                }
            }
            (p, g.clash.clone(), g.gen)
        };
        let tag = format!("group-{id}");
        if accept {
            let clash = clash.ok_or_else(|| code("NOT_CONNECTED", "策略组所在的连接已断开"))?;
            clash.select(&tag, &p.to).map_err(|e| {
                log::warn!("policy group switch failed: {e}");
                code("CANNOT_CHANGE", "内核未能切换策略组线路，请重试")
            })?;
            let mut g = self.lock();
            let still_valid = g.gen == epoch
                && matches!(g.conn.as_str(), "on" | "down")
                && g.settings.routing.groups.iter().any(|gr| {
                    gr.id == id
                        && gr.kind == ofvpn_core::rules::GroupKind::Fallback
                        && gr.manual_member.is_none()
                        && gr.members.iter().any(|m| m == &p.to)
                })
                && g.group_available.get(id).is_none_or(|v| v.is_empty() || v.iter().any(|m| m == &p.to));
            g.group_pending.remove(id);
            if !still_valid {
                drop(g);
                self.emit();
                return Ok(());
            }
            g.group_current.insert(id.to_string(), p.to.clone());
            g.group_fails.remove(id);
            g.group_dead.remove(id);
            g.stats.add_failover(Failover { at: now_ms(), from: p.from.clone(), to: p.to.clone(), why: "策略组回退（已确认换出口 IP）".into() });
            drop(g);
            self.toast("已切换策略组出口", Some(format!("{} → {}", p.from, p.to)), "warn");
        } else {
            let (settings, pinned) = {
                let mut g = self.lock();
                g.group_pending.remove(id);
                g.group_fails.remove(id);
                if g.gen != epoch {
                    drop(g);
                    self.emit();
                    return Ok(());
                }
                let mut pinned = false;
                let mut candidate_routing = g.settings.routing.clone();
                if let Some(gr) = candidate_routing.groups.iter_mut().find(|x| {
                    x.id == id && x.kind == ofvpn_core::rules::GroupKind::Fallback && x.manual_member.is_none()
                }) {
                    if gr.members.iter().any(|m| m == &p.from) {
                        gr.manual_member = Some(p.from.clone());
                        if ofvpn_core::rules::validate(&candidate_routing).is_ok() {
                            g.settings.routing = candidate_routing;
                            g.group_current.insert(id.to_string(), p.from.clone());
                            pinned = true;
                        } else {
                            log::warn!("decline group {id}: skipped invalid manual_member {}", p.from);
                        }
                    } else {
                        log::warn!("decline group {id}: member {} no longer in group", p.from);
                    }
                }
                (g.settings.clone(), pinned)
            };
            if pinned {
                self.save_settings(&settings);
                self.toast("已保持当前出口", Some(format!("策略组回退暂停，固定使用 {}", p.from)), "ok");
            }
        }
        self.emit();
        Ok(())
    }

    fn probe_ok(clash: &ClashClient, tag: &str, url: &str, timeout: u32) -> Result<bool, ()> {
        clash.proxy_delay(tag, url, timeout).map(|ms| ms > 0).map_err(|_| ())
    }

    /// Same public IP either from learned exit IPs or from an identical server address (REALITY
    /// and Hy2 on one VPS). Unknown counts as different: the UI asks before changing exit IP.
    fn same_exit_ip(g: &Inner, cur: &str, next: &str) -> bool {
        if let (Some(a), Some(b)) = (g.node_exit_ips.get(cur), g.node_exit_ips.get(next)) {
            if a == b {
                return true;
            }
        }
        if !g.applied_isp && g.active.as_deref() == Some(cur) {
            if let (Some(a), Some(b)) = (g.exit_ip.as_ref(), g.node_exit_ips.get(next)) {
                if a == b {
                    return true;
                }
            }
        }
        let nodes = Self::all_nodes(g);
        let server = |name: &str| {
            nodes.iter().find(|n| n.name == name).map(|n| n.server.trim().to_ascii_lowercase()).filter(|s| !s.is_empty())
        };
        matches!((server(cur), server(next)), (Some(a), Some(b)) if a == b)
    }

    /// Every 6 s: for each unpinned fallback group, probe the current member on two targets.
    /// Two consecutive dual failures move to the next member — automatically when the exit IP
    /// stays the same, otherwise a pending switch waits for the user.
    fn check_groups(&self, gen: u64, clash: &Arc<ClashClient>) {
        enum Act {
            Select(String),
            Pending(PendingGroupSwitch),
            Dead(String),
        }
        let groups: Vec<ofvpn_core::rules::PolicyGroup> = {
            let g = self.lock();
            if g.gen != gen || g.conn != "on" {
                return;
            }
            g.settings.routing.groups.clone()
        };
        for gr in groups {
            let tag = format!("group-{}", gr.id);
            if gr.kind == ofvpn_core::rules::GroupKind::Auto {
                // urltest owns the choice; mirror its current pick so the UI shows the real line.
                if let Ok(Some(cur)) = clash.now(&tag) {
                    let mut g = self.lock();
                    if g.gen != gen {
                        return;
                    }
                    g.group_current.insert(gr.id.clone(), cur);
                }
                continue;
            }
            if gr.manual_member.is_some() {
                continue;
            }
            let cached_avail = {
                let g = self.lock();
                if g.gen != gen || g.conn != "on" {
                    return;
                }
                if g.group_pending.contains_key(&gr.id) {
                    continue;
                }
                g.group_available.get(&gr.id).filter(|v| !v.is_empty()).cloned()
            };
            // 优先使用内核实际存在的成员列表：若尚未缓存（如接管已有内核），先从 clash_api 同步一次。
            let effective: Vec<String> = match cached_avail {
                Some(v) => v,
                None => match clash.group_members(&tag) {
                    Ok(all) if !all.is_empty() => {
                        let filtered: Vec<String> = if gr.members.is_empty() {
                            all
                        } else {
                            let in_core: HashSet<String> = all.into_iter().collect();
                            gr.members.iter().filter(|m| in_core.contains(*m)).cloned().collect()
                        };
                        if !filtered.is_empty() {
                            let mut g = self.lock();
                            if g.gen != gen {
                                return;
                            }
                            g.group_available.insert(gr.id.clone(), filtered.clone());
                            filtered
                        } else {
                            gr.members.clone()
                        }
                    }
                    _ => gr.members.clone(),
                },
            };
            if effective.is_empty() {
                continue;
            }
            let clash_now = clash.now(&tag).ok().flatten().filter(|m| effective.contains(m));
            let current = {
                let g = self.lock();
                if g.gen != gen {
                    return;
                }
                clash_now
                    .or_else(|| g.group_current.get(&gr.id).filter(|m| effective.contains(*m)).cloned())
                    .unwrap_or_else(|| effective[0].clone())
            };
            let google = Self::probe_ok(clash, &current, PROBE_PRIMARY, 1500);
            let cloudflare = Self::probe_ok(clash, &current, "https://cp.cloudflare.com/generate_204", 1500);
            let failed = match (google, cloudflare) {
                (Ok(a), Ok(b)) => !(a || b),
                // Probe API failure says nothing about the line.
                _ => continue,
            };
            let mut act = None;
            {
                let mut g = self.lock();
                if g.gen != gen {
                    return;
                }
                g.group_current.insert(gr.id.clone(), current.clone());
                if failed {
                    let fails = g.group_fails.entry(gr.id.clone()).or_insert(0);
                    *fails += 1;
                    if *fails >= 2 {
                        let next_opt = if let Some(idx) = effective.iter().position(|m| m == &current) {
                            effective.get(idx + 1).cloned()
                        } else {
                            effective.first().cloned()
                        };
                        let Some(next) = next_opt else {
                            if g.group_dead.insert(gr.id.clone()) {
                                act = Some(Act::Dead(gr.name.clone()));
                            }
                            drop(g);
                            if let Some(Act::Dead(name)) = act {
                                self.toast(&format!("策略组「{name}」所有线路都不可用"), None, "bad");
                                self.emit();
                            }
                            continue;
                        };
                        let from_ip = if !g.applied_isp && g.active.as_deref() == Some(current.as_str()) {
                            g.exit_ip.clone()
                        } else {
                            g.node_exit_ips.get(&current).cloned()
                        };
                        let to_ip = g.node_exit_ips.get(&next).cloned();
                        if Self::same_exit_ip(&g, &current, &next) {
                            act = Some(Act::Select(next));
                        } else {
                            let p = PendingGroupSwitch { from: current.clone(), to: next.clone(), from_ip, to_ip };
                            g.group_pending.insert(gr.id.clone(), p.clone());
                            act = Some(Act::Pending(p));
                        }
                    }
                } else {
                    g.group_fails.remove(&gr.id);
                    g.group_dead.remove(&gr.id);
                }
            }
            match act {
                Some(Act::Select(next)) => {
                    if let Err(e) = clash.select(&tag, &next) {
                        log::warn!("policy group {} auto-switch {} -> {} failed: {e}", gr.id, current, next);
                        continue;
                    }
                    {
                        let mut g = self.lock();
                        if g.gen != gen {
                            return;
                        }
                        g.group_fails.remove(&gr.id);
                        g.group_current.insert(gr.id.clone(), next.clone());
                        g.group_dead.remove(&gr.id);
                        g.stats.add_failover(Failover {
                            at: now_ms(), from: current, to: next.clone(), why: "策略组回退（同出口 IP）".into(),
                        });
                    }
                    self.toast(&format!("策略组「{}」已回退", gr.name), Some(format!("切换到 {next}")), "warn");
                    self.emit();
                }
                Some(Act::Pending(p)) => {
                    self.toast(
                        &format!("策略组「{}」需要确认切换出口 IP", gr.name),
                        Some(format!(
                            "{} → {}（{} → {}）",
                            p.from, p.to,
                            p.from_ip.clone().unwrap_or_else(|| "未知".into()),
                            p.to_ip.clone().unwrap_or_else(|| "未知".into())
                        )),
                        "warn",
                    );
                    self.emit();
                }
                Some(Act::Dead(name)) => {
                    self.toast(&format!("策略组「{name}」所有线路都不可用"), None, "bad");
                    self.emit();
                }
                None => {}
            }
        }
    }

    /// Probe through the live selector before the first Auto poll, and through the
    /// final outbound (including both hops) whenever the running route is chained.
    pub fn probe_health(&self) -> Result<UiHealth, UserError> {
        let (clash, tag, epoch, mut active, selected) = {
            let g = self.lock();
            let Some(clash) = g.clash.clone().filter(|_| matches!(g.conn.as_str(), "on" | "down")) else {
                return Err(code("NOT_CONNECTED", "health requires a running Clash API"));
            };
            let tag = if g.applied_isp { TAG_ISP } else { TAG_PROXY };
            (clash, tag, g.gen, g.active.clone(), g.settings.selected.clone())
        };
        const CF_PROBE: &str = "https://cp.cloudflare.com/generate_204";
        const GH_PROBE: &str = "https://github.com/robots.txt";
        let mut targets = Vec::new();
        for (name, url) in [("Google", PROBE_PRIMARY), ("Cloudflare", CF_PROBE), ("GitHub", GH_PROBE)] {
            let result = clash.proxy_delay(tag, url, 5000);
            let g = self.lock();
            if !g.current_clash(epoch, &clash) || g.settings.selected != selected
                || (active.is_some() && g.active != active) || !matches!(g.conn.as_str(), "on" | "down")
            {
                return Err(UserError::from_code("PROBE_FAILED", "route changed during health probe"));
            }
            active.clone_from(&g.active);
            let ms = result.map_err(|e| code("PROBE_FAILED", format!("health probe {name}: {e}")))?;
            targets.push(UiProbe { name: name.into(), ms: (ms > 0).then_some(ms) });
        }
        let line = if tag == TAG_ISP { TAG_ISP.into() } else { active.unwrap_or_else(|| TAG_PROXY.into()) };
        Ok(UiHealth { line, targets })
    }

    fn scheduled_cf_path_open(g: &Inner) -> bool {
        g.settings.schedule != "off" && g.conn_stage.is_empty()
            && match g.conn.as_str() {
                "off" => true,
                "on" | "down" => g.applied.as_ref().is_some_and(|a| a.mode == Mode::Proxy),
                _ => false,
            }
    }

    /// Confirm the service's actual WFP state. The UI can say "off" before Stop completes or
    /// before startup has adopted a previous service session.
    fn scheduled_cf_epoch(&self) -> Option<u64> {
        let epoch = {
            let g = self.lock();
            Self::scheduled_cf_path_open(&g).then_some(g.gen)?
        };
        let Ok(Response::Status(status)) = self.backend.call(&Request::Status) else { return None };
        let g = self.lock();
        (Self::scheduled_cf_path_open(&g) && g.gen == epoch && !status.protected
            && (g.conn != "off" || (!status.wanted && !status.running)))
            .then_some(epoch)
    }

    fn run_scheduled_test(&self) {
        let deferred = {
            let g = self.lock();
            let interval = match g.settings.schedule.as_str() {
                "daily" => 86_400,
                "weekly" => 604_800,
                _ => return,
            };
            if g.test == "running" || g.node_test.is_some()
                || g.settings.cf_tested_at.is_some_and(|t| now_s().saturating_sub(t) < interval)
            {
                return;
            }
            let sel = g.settings.cf_selection();
            let has_cf = g.settings.sources.iter().filter(|m| m.enabled)
                .filter_map(|m| g.parsed.get(&m.id)).flatten().any(|n| sel.is_cf(n));
            if !has_cf {
                return;
            }
            g.scheduled_cf_deferred
        };
        if !deferred || self.scheduled_cf_epoch().is_some() {
            self.spawn_speedtest(SpeedtestOrigin::Scheduled);
        }
    }

    fn measure_cf_ips(&self, ranges: &[cfip::Cidr4], opts: &SpeedtestOptions) -> Vec<cfip::IpResult> {
        #[cfg(test)]
        if let Some(speedtest) = &self.cf_speedtest {
            return speedtest(ranges, opts);
        }
        cfip::speedtest(ranges, opts)
    }

    fn test_inner(&self, origin: SpeedtestOrigin) -> Result<Option<String>, String> {
        let (clash, nodes, sel, cancel) = {
            let g = self.lock();
            (g.clash.clone(), Self::all_nodes(&g), g.settings.cf_selection(), g.test_cancel.clone())
        };
        {
            let mut g = self.lock();
            g.test_stage = "nodes".into();
            g.test_done = 0;
            g.test_total = nodes.len();
        }
        self.emit();
        let cancelled = || cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed));
        // 1) 节点延迟：仅在已连接时经隧道测量真实可用性；未连接时不再离线做直连 TCPing / 系统 DNS 解析
        if let Some(c) = &clash {
            if let Ok(d) = c.group_delay(TAG_PROXY, "https://www.gstatic.com/generate_204", 5000) {
                let mut g = self.lock();
                g.delays.extend(d);
                g.tested = nodes.iter().map(|n| n.name.clone()).collect();
                g.test_done = g.tested.len();
            }
            self.emit();
        } else {
            let mut g = self.lock();
            g.tested.clear();
            g.test_done = 0;
        }
        // 2) Cloudflare optimized IPs (所有已启用源中满足 CF 条件的节点)
        let has_cf = nodes.iter().any(|n| sel.is_cf(n));
        if !has_cf {
            return Ok(Some(if clash.is_some() {
                "没有能优选的线路，只更新了延迟"
            } else {
                "未连接时仅支持优选 Cloudflare IP，请先连接后再测节点延迟"
            }
            .into()));
        }
        if cancelled() {
            return Err("cancelled".into());
        }
        let scheduled_epoch = if origin == SpeedtestOrigin::Scheduled {
            let Some(epoch) = self.scheduled_cf_epoch() else { return Ok(None) };
            Some(epoch)
        } else {
            None
        };
        let ranges = cfip::bundled_ranges();
        let me2 = self.clone();
        let cf_last_emit = Arc::new(Mutex::new(Instant::now() - Duration::from_millis(250)));
        let opts = SpeedtestOptions {
            cancel: cancel.clone(),
            progress: Some(Arc::new(move |stage, done, total| {
                {
                    let mut g = me2.lock();
                    g.test_stage = stage.into();
                    g.test_done = done;
                    g.test_total = total;
                }
                let due = {
                    let mut t = cf_last_emit.lock().unwrap_or_else(|p| p.into_inner());
                    if done >= total || t.elapsed() >= Duration::from_millis(200) {
                        *t = Instant::now();
                        true
                    } else {
                        false
                    }
                };
                if due {
                    me2.emit();
                }
            })),
            ..SpeedtestOptions::default()
        };
        let results = self.measure_cf_ips(&ranges, &opts);
        if cancelled() {
            return Err("cancelled".into());
        }
        if scheduled_epoch.is_some_and(|epoch| self.scheduled_cf_epoch() != Some(epoch)) {
            return Ok(None);
        }
        if results.is_empty() {
            return Err(user_error::msg("CF_EMPTY").into());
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
        if cancelled() {
            return Err("cancelled".into());
        }
        let (settings, sync) = {
            let pins = self.lock().pins.clone();
            // what 优选 actually changes, per line (own CF-capable lines only)
            let lines = measure_cf_lines(&nodes, &sel, &pins, &ips, now_s());
            let mut g = self.lock();
            if scheduled_epoch.is_some_and(|epoch| g.gen != epoch || !Self::scheduled_cf_path_open(&g)) {
                return Ok(None);
            }
            g.settings.prev_cf_ips = std::mem::replace(&mut g.settings.cf_ips, ips.clone());
            g.settings.cf_tested_at = Some(now_s());
            g.settings.cf_lines = lines;
            (g.settings.clone(), g.settings.sync_sub)
        };
        self.save_settings(&settings);
        // 3) optional upload to OUR subscription service only
        let mut msg = "只在官方地址段里测，保留前 5 个".to_string();
        if sync && !settings.upload_base.is_empty() {
            match self.upload(&ips, &ranges) {
                Ok(()) => msg = "已写回订阅".into(),
                Err(e) => {
                    let u = ue_up(&e);
                    self.toast(&u.msg, None, "bad");
                    msg = "结果已保存在本机".into();
                }
            }
        }
        if let Some(epoch) = scheduled_epoch {
            self.queue_reapply_if(Reload::WhenIdle, |g| g.gen == epoch && Self::scheduled_cf_path_open(g));
        } else {
            self.queue_reapply(Reload::Now);
        }
        Ok(Some(msg))
    }

    fn upload(&self, ips: &[CfIp], ranges: &[cfip::Cidr4]) -> Result<(), String> {
        let key = self.secrets.small.get(keys::UPLOAD_KEY).map_err(|e| e.to_string())?.ok_or("未设置上传密钥")?;
        let base = self.lock().settings.upload_base.clone();
        if base.is_empty() {
            return Err("先填写写回地址".into());
        }
        let v4: Vec<Ipv4Addr> = ips.iter().filter_map(|c| c.ip.parse().ok()).collect();
        ofvpn_core::upload::upload(&base, &key, &v4, ranges).map_err(|e| e.to_string())
    }

    /// Background: scheduled CF re-test and subscription refresh. Call once.
    /// Pings the service over the pipe and updates `service` ("ok" | "missing"); emits on change.
    pub fn probe_service(&self) {
        let (epoch, connected, applied) = {
            let g = self.lock();
            (g.gen, matches!(g.conn.as_str(), "on" | "down"), g.applied.clone())
        };
        let ok = matches!(self.backend.call(&Request::Ping), Ok(Response::Pong { .. }));
        let new = if ok { "ok" } else { "missing" };
        // A proxy-only core has no kill switch; unknown takeover is treated as TUN.
        let tun_expected = applied.as_ref().is_none_or(|a| a.mode.tun());
        let lost = connected
            && tun_expected
            && match self.backend.call(&Request::Status) {
                Ok(Response::Status(st)) => !st.wanted || !st.protected,
                _ => true,
            };
        let drift = connected
            && applied.as_ref().is_some_and(|a| a.mode.system_proxy() && !self.sysproxy.is_applied(a.proxy_port));
        let (changed, became_lost, recovered, new_drift) = {
            let mut g = self.lock();
            if g.gen != epoch || connected != matches!(g.conn.as_str(), "on" | "down") {
                return;
            }
            let changed = g.service != new || g.protection_lost != lost || g.proxy_drift != drift;
            let became_lost = lost && !g.protection_lost;
            let recovered = !lost && g.protection_lost;
            let new_drift = drift && !g.proxy_drift;
            g.service = new.into();
            g.protection_lost = lost;
            g.proxy_drift = drift;
            (changed, became_lost, recovered, new_drift)
        };
        if new_drift {
            self.toast(
                "系统代理被其他程序改掉了",
                Some("走系统代理的应用现在可能不经过 ofVPN。点横幅里的「恢复」重新接管。".into()),
                "warn",
            );
        }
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

    /// A UI restart (crash, update, quit-without-disconnect) must not hide a tunnel the service
    /// still runs: the core keeps running, the kill switch stays armed and traffic keeps flowing.
    /// Showing 未连接 in that state is wrong, and the user's next click would start a second core.
    /// Re-attaches to the clash_api of the core recorded in `settings.last_listen`.
    pub fn adopt_running_core(&self) {
        let _operation = self.connection_ops.lock().unwrap_or_else(|p| p.into_inner());
        // `running` matters: with `wanted` alone (core crashed, restart pending) `last_listen` may
        // still point at an orphaned core that the service no longer supervises — adopting it would
        // show 已连接 over a process nothing restarts.
        let st = match self.backend.call(&Request::Status) {
            Ok(Response::Status(st)) if st.wanted => st,
            _ => return,
        };
        if !st.running {
            let mut g = self.lock();
            if g.conn == "off" && !g.disconnect_requested {
                g.conn = "down".into();
                g.applied = Some(g.settings.traffic.clone());
                g.protection_lost = !st.protected && g.settings.traffic.mode.tun();
            }
            drop(g);
            self.emit();
            return;
        }
        let Some(listen) = self.lock().settings.last_listen.clone() else { return };
        let Ok(secret) = self.secrets.small.clash_secret() else { return };
        let Ok(clash) = ClashClient::new(&listen, secret) else { return };
        if !self.backend.is_ready(&clash) {
            // the service is (re)starting its core; a normal connect reuses or replaces it
            return;
        }
        let clash = Arc::new(clash);
        // A previous UI may have exited before a changed ISP setting took effect.
        let applied_isp = clash.last_delays().ok().map(|d| d.contains_key(TAG_ISP));
        let (gen, traffic) = {
            let mut g = self.lock();
            if g.conn != "off" || g.disconnect_requested || g.clash.is_some() {
                return;
            }
            // `protected` = the kill switch is really armed; without it the tunnel is up but the
            // "protection paused" state is the honest one (probe_service keeps checking).
            g.conn = if st.protected || !g.settings.traffic.mode.tun() { "on" } else { "down" }.into();
            g.since = st.since.map(|s| s.saturating_mul(1000));
            g.clash = Some(clash.clone());
            g.applied_isp = applied_isp.unwrap_or(g.settings.isp.enabled);
            let traffic = g.settings.traffic.clone();
            g.applied = Some(traffic.clone());
            g.gen += 1;
            g.reset_group_runtime();
            (g.gen, traffic)
        };
        // Windows may have dropped our system proxy while the app was gone.
        if traffic.mode.system_proxy() && !self.sysproxy.is_applied(traffic.proxy_port) {
            if let Err(e) = self.sysproxy.apply(traffic.proxy_port) {
                log::warn!("system proxy not re-applied after restart: {e}");
            }
        }
        log::info!("adopted the running core at {listen}");
        self.emit();
        self.spawn_monitor(gen, clash.clone());
        self.spawn_group_monitor(gen, clash.clone());
        self.spawn_traffic(gen, clash);
        self.spawn_exit_ip(gen);
    }

    /// 独立的策略组巡检线程（每 6 秒检查一次组内切线与恢复），不与主探活循环互相阻塞。
    fn spawn_group_monitor(&self, gen: u64, clash: Arc<ClashClient>) {
        let me = self.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(6));
            if me.lock().gen != gen {
                return;
            }
            me.check_groups(gen, &clash);
        });
    }

    fn restore_stale_system_proxy(&self) {
        let _operation = self.connection_ops.lock().unwrap_or_else(|p| p.into_inner());
        let idle = || {
            let g = self.lock();
            g.conn == "off" && !g.disconnect_requested
        };
        if self.sysproxy.pending() && idle() {
            let core_wants_connection =
                matches!(self.backend.call(&Request::Status), Ok(Response::Status(st)) if st.wanted || st.running || st.protected);
            if !core_wants_connection && idle() {
                self.restore_system_proxy();
            }
        }
    }

    pub fn spawn_scheduler(&self) {
        self.spawn_repin_if_stale();
        // A system proxy left over by a crash / kill: restore it unless the service still runs a
        // core that wants to be connected (then it keeps working, and the next disconnect restores).
        {
            let me = self.clone();
            std::thread::spawn(move || {
                // re-attach first: after adopting, `conn` is no longer "off" and the core must keep
                // the system proxy it is serving
                me.adopt_running_core();
                me.restore_stale_system_proxy();
            });
        }
        // service status for the UI (版本 · 服务正常 / 服务未运行): at start, then every 30 s
        let probe = self.clone();
        std::thread::spawn(move || loop {
            probe.probe_service();
            // connected: check the kill switch often (a crashed service is restarted within ~1 s)
            let connected = matches!(probe.lock().conn.as_str(), "on" | "down");
            std::thread::sleep(Duration::from_secs(if connected { 5 } else { 30 }));
        });
        // 启动后延迟 15 秒检查一次是否到达 24 小时更新检查周期（静默检查 + 自动预下载，仅亮红点提示）
        {
            let me = self.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(15));
                let _ = me.check_update(false);
            });
        }
        let me = self.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(600));
            let due_refresh = me.lock().settings.sources.iter().any(|m| {
                m.origin == "url" && m.updated_at.is_none_or(|t| now_s().saturating_sub(t) >= 12 * 3600)
            });
            if due_refresh {
                me.refresh_background();
            }
            me.run_scheduled_test();
            let _ = me.check_update(false);
        });
    }

    // ── 应用更新与帮助反馈 ──

    fn update_agent(&self) -> ureq::Agent {
        let via_proxy = {
            let g = self.lock();
            g.applied.as_ref().filter(|a| a.mode.system_proxy()).map(|a| a.proxy_port)
        };
        let mut builder = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .redirects(0);
        if let Some(proxy) = via_proxy.and_then(|p| ureq::Proxy::new(format!("http://127.0.0.1:{p}")).ok()) {
            builder = builder.proxy(proxy);
        }
        builder.build()
    }

    fn updates_dir(&self) -> PathBuf {
        self.paths.config_dir.join("updates")
    }

    /// 检查更新：支持多源回退与 Ed25519 验签。发现新版本时亮起红点并自动后台预下载。
    pub fn check_update(&self, manual: bool) -> Result<updater::UiUpdateState, UserError> {
        self.check_update_with(
            manual,
            || (now_s(), Instant::now()),
            || updater::fetch_manifest(
                &self.update_agent(),
                &self.update_endpoints,
                &self.update_pubkey_hex,
                self.update_allow_http_loopback,
            ),
        )
    }

    fn check_update_with(
        &self,
        manual: bool,
        clock: impl Fn() -> (u64, Instant),
        fetch_manifest: impl FnOnce() -> Result<updater::UpdateManifest, String>,
    ) -> Result<updater::UiUpdateState, UserError> {
        {
            let mut g = self.lock();
            let (wall_now, now) = clock();
            let auto_due = g.settings.auto_check_update
                && g.settings.last_update_check_at.is_none_or(|t| wall_now.saturating_sub(t) >= updater::CHECK_INTERVAL_SECS)
                && g.update_retry.as_ref().is_none_or(|retry| now >= retry.not_before);
            if g.update_checking || (!manual && !auto_due) {
                return Ok(g.update.clone());
            }
            g.update_checking = true;
            if !matches!(g.update.status.as_str(), "downloading" | "ready") {
                g.update.status = "checking".into();
            }
            g.update.error = None;
        }
        self.emit();

        let manifest = match fetch_manifest() {
            Ok(m) => m,
            Err(e) => {
                let code_str = if e.contains("signature") { "UPDATE_SIG_INVALID" } else { "UPDATE_CHECK_FAILED" };
                let u = code(code_str, e);
                let state = {
                    let mut g = self.lock();
                    g.update_checking = false;
                    g.update_retry = Some(UpdateRetry::after_failure(g.update_retry.as_ref(), clock().1));
                    if !matches!(g.update.status.as_str(), "downloading" | "ready") {
                        g.update.status = "error".into();
                    }
                    g.update.error = Some(u.msg.clone());
                    g.update.clone()
                };
                self.emit();
                return if manual { Err(u) } else { Ok(state) };
            }
        };

        let checked_at = clock().0;
        let current_ver = self.lock().update.current_version.clone();
        if !updater::is_newer(&manifest.version, &current_ver) {
            let settings = {
                let mut g = self.lock();
                g.update_checking = false;
                g.update_retry = None;
                g.settings.last_update_check_at = Some(checked_at);
                g.update = updater::UiUpdateState {
                    status: "latest".into(),
                    has_badge: false,
                    current_version: current_ver.clone(),
                    latest_version: None,
                    notes: None,
                    pub_date: None,
                    downloaded_bytes: 0,
                    total_bytes: 0,
                    downloaded_path: None,
                    last_checked_at: Some(checked_at),
                    error: None,
                    release_url: updater::GITHUB_RELEASES_LATEST_URL.into(),
                };
                g.update_manifest = None;
                g.settings.clone()
            };
            self.save_settings(&settings);
            self.emit();
            if manual {
                self.toast("已是最新版本", Some(format!("当前版本 v{current_ver}")), "ok");
            }
            return Ok(self.lock().update.clone());
        }

        let candidate_path = self.updates_dir().join(updater::installer_filename(&manifest.version));
        let already_verified = updater::verify_installer_before_exec(
            &candidate_path,
            &manifest,
            &self.update_pubkey_hex,
            self.update_allow_http_loopback,
        )
        .is_ok();

        let (already_downloading, settings, state_now) = {
            let mut g = self.lock();
            g.update_checking = false;
            g.update_retry = None;
            g.settings.last_update_check_at = Some(checked_at);
            let show_badge = g.settings.skipped_update_version.as_deref() != Some(manifest.version.as_str());
            let same_downloading =
                g.update.status == "downloading" && g.update.latest_version.as_deref() == Some(manifest.version.as_str());
            g.update.latest_version = Some(manifest.version.clone());
            g.update.notes = (!manifest.notes.trim().is_empty()).then(|| manifest.notes.clone());
            g.update.pub_date = (!manifest.pub_date.trim().is_empty()).then(|| manifest.pub_date.clone());
            g.update.total_bytes = manifest.size;
            g.update.last_checked_at = Some(checked_at);
            g.update.error = None;
            g.update.has_badge = show_badge;
            g.update_manifest = Some(manifest.clone());

            if already_verified {
                g.update.status = "ready".into();
                g.update.downloaded_bytes = manifest.size;
                g.update.downloaded_path = Some(candidate_path.to_string_lossy().into_owned());
            } else if !same_downloading {
                g.update.status = "available".into();
                g.update.downloaded_bytes = 0;
                g.update.downloaded_path = None;
            }
            (same_downloading, g.settings.clone(), g.update.clone())
        };
        self.save_settings(&settings);
        self.emit();

        if !already_verified && !already_downloading {
            self.spawn_update_download(manifest, manual);
        } else if already_verified && manual {
            self.toast(
                "新版本已就绪",
                Some(format!("v{} 已完成校验下载，可立即安装", state_now.latest_version.as_deref().unwrap_or(""))),
                "ok",
            );
        }
        Ok(self.lock().update.clone())
    }

    fn spawn_update_download(&self, manifest: updater::UpdateManifest, manual_feedback: bool) {
        let cancel = Arc::new(AtomicBool::new(false));
        {
            let mut g = self.lock();
            if let Some(prev) = g.update_cancel.replace(cancel.clone()) {
                prev.store(true, Ordering::Relaxed);
            }
            g.update.status = "downloading".into();
            g.update.downloaded_bytes = 0;
            g.update.total_bytes = manifest.size;
            g.update.downloaded_path = None;
            g.update.error = None;
            g.update.has_badge = g.settings.skipped_update_version.as_deref() != Some(manifest.version.as_str());
        }
        self.emit();

        let me = self.clone();
        std::thread::spawn(move || {
            let agent = me.update_agent();
            let dir = me.updates_dir();
            let last_emitted = std::sync::atomic::AtomicU64::new(0);
            let res = updater::download_and_verify(
                &agent,
                &manifest,
                &dir,
                &me.update_pubkey_hex,
                me.update_allow_http_loopback,
                &cancel,
                |done, total| {
                    let prev = last_emitted.load(Ordering::Relaxed);
                    if done == total || done.saturating_sub(prev) >= 128 * 1024 {
                        last_emitted.store(done, Ordering::Relaxed);
                        {
                            let mut g = me.lock();
                            g.update.downloaded_bytes = done;
                            g.update.total_bytes = total;
                        }
                        me.emit();
                    }
                },
            );
            match res {
                Ok(path) => {
                    if cancel.load(Ordering::Relaxed) {
                        return;
                    }
                    let notify = {
                        let mut g = me.lock();
                        if g.update_manifest.as_ref().is_some_and(|m| m.version != manifest.version) {
                            return;
                        }
                        let badge = g.settings.skipped_update_version.as_deref() != Some(manifest.version.as_str());
                        g.update.status = "ready".into();
                        g.update.downloaded_bytes = manifest.size;
                        g.update.total_bytes = manifest.size;
                        g.update.downloaded_path = Some(path.to_string_lossy().into_owned());
                        g.update.error = None;
                        g.update.has_badge = badge;
                        badge
                    };
                    me.emit();
                    if notify {
                        me.toast(
                            "发现新版本并已就绪",
                            Some(format!("v{} 已自动下载并完成安全校验，可在「关于与帮助」中安装", manifest.version)),
                            "ok",
                        );
                    }
                }
                Err(e) if e == "cancelled" => {
                    let mut g = me.lock();
                    if g.update.status == "downloading" {
                        g.update.status = if g.update.latest_version.is_some() { "available" } else { "idle" }.into();
                        g.update.downloaded_bytes = 0;
                    }
                    drop(g);
                    me.emit();
                }
                Err(e) => {
                    log::warn!("update download failed: {e}");
                    let code_str = if e.contains("sha256") || e.contains("signature") {
                        "UPDATE_SIG_INVALID"
                    } else {
                        "UPDATE_DOWNLOAD_FAILED"
                    };
                    let u = code(code_str, e);
                    {
                        let mut g = me.lock();
                        g.update.status = "error".into();
                        g.update.downloaded_bytes = 0;
                        g.update.downloaded_path = None;
                        g.update.error = Some(u.msg.clone());
                    }
                    me.emit();
                    if manual_feedback {
                        me.toast(&u.msg, None, "bad");
                    }
                }
            }
        });
    }

    /// 手动重试或继续下载当前已发现的更新包。
    pub fn download_update(&self) -> Result<(), UserError> {
        let manifest = self
            .lock()
            .update_manifest
            .clone()
            .ok_or_else(|| code("UPDATE_NOT_READY", "no update manifest available"))?;
        self.spawn_update_download(manifest, true);
        Ok(())
    }

    pub fn cancel_update_download(&self) {
        if let Some(c) = self.lock().update_cancel.as_ref() {
            c.store(true, Ordering::Relaxed);
        }
    }

    /// 安全断开连接并确认服务放行 → 持只读共享锁复验签名与 SHA-256 → 持锁状态下提权拉起安装程序。
    pub fn install_update(&self) -> Result<bool, UserError> {
        let (manifest, path) = {
            let g = self.lock();
            let manifest = g
                .update_manifest
                .clone()
                .ok_or_else(|| code("UPDATE_NOT_READY", "missing update manifest"))?;
            let path = g
                .update
                .downloaded_path
                .as_deref()
                .map(PathBuf::from)
                .ok_or_else(|| code("UPDATE_NOT_READY", "installer not downloaded"))?;
            (manifest, path)
        };

        // 先做一次快速前置检查（避免安装器已缺失或损坏时白白断开当前连接）
        if let Err(e) = updater::verify_installer_before_exec(
            &path,
            &manifest,
            &self.update_pubkey_hex,
            self.update_allow_http_loopback,
        ) {
            let mut g = self.lock();
            g.update.status = "error".into();
            g.update.downloaded_path = None;
            g.update.error = Some(user_error::msg("UPDATE_SIG_INVALID").into());
            drop(g);
            self.emit();
            return Err(code("UPDATE_SIG_INVALID", e));
        }

        if self.lock().conn != "off" {
            self.disconnect();
            if self.lock().conn != "off" {
                return Err(code("UPDATE_DISCONNECT_FAILED", "connection did not return to off before install"));
            }
        }

        // 断开完成后立即以 FILE_SHARE_READ 锁定安装包并再次校验签名与 SHA-256，
        // 持有该句柄直至安装器完成提权启动，消除本地 TOCTOU 替换窗口。
        let _locked_installer = match updater::verify_and_lock_installer_before_exec(
            &path,
            &manifest,
            &self.update_pubkey_hex,
            self.update_allow_http_loopback,
        ) {
            Ok(f) => f,
            Err(e) => {
                let mut g = self.lock();
                g.update.status = "error".into();
                g.update.downloaded_path = None;
                g.update.error = Some(user_error::msg("UPDATE_SIG_INVALID").into());
                drop(g);
                self.emit();
                return Err(code("UPDATE_SIG_INVALID", e));
            }
        };

        let res = match &self.update_installer_launcher {
            Some(f) => f(&path),
            None => platform::launch_installer_update(&path),
        };
        drop(_locked_installer);
        res.map_err(|e| code("UPDATE_INSTALL_FAILED", e))?;
        Ok(true)
    }

    /// 构造仅包含非私密运行摘要的 GitHub New Issue URL，用于帮助与反馈一键上报。
    pub fn build_feedback_issue_url(&self, category: Option<&str>, summary: Option<&str>) -> String {
        let (title, body, labels) = {
            let g = self.lock();
            let cat = category.unwrap_or("bug").trim().to_ascii_lowercase();
            let (prefix, labels) = match cat.as_str() {
                "feature" | "enhancement" => ("[Feature]", "enhancement"),
                "question" | "help" => ("[Question]", "question"),
                _ => ("[Bug]", "bug"),
            };
            let clean_summary: String = summary
                .unwrap_or("")
                .trim()
                .chars()
                .filter(|c| !c.is_control())
                .take(100)
                .collect();
            let title = if clean_summary.is_empty() {
                format!("{prefix} 问题反馈")
            } else {
                format!("{prefix} {clean_summary}")
            };
            let total_nodes: usize = g.parsed.values().map(Vec::len).sum();
            let body = format!(
                "### 问题描述\n请描述你遇到的问题或建议：\n\n### 复现步骤\n1. \n2. \n\n### 环境摘要（已自动脱敏，不含订阅链接与节点密钥）\n- 客户端版本: {}\n- 核心版本: {} (pinned {})\n- 系统平台: {} ({})\n- 接管模式: {}\n- 连接状态: {}\n- 核心服务: {}\n- 选项: ipv6={}, fakeip={}, dns_hijack={}\n- 订阅/节点数量: {} 个订阅 / {} 条节点\n",
                env!("CARGO_PKG_VERSION"),
                g.settings.core_version,
                ofvpn_core::PINNED_SING_BOX_VERSION,
                std::env::consts::OS,
                std::env::consts::ARCH,
                mode_id(g.settings.traffic.mode),
                g.conn,
                g.service,
                g.settings.traffic.ipv6,
                g.settings.dns.fakeip,
                g.settings.dns.hijack,
                g.settings.sources.len(),
                total_nodes,
            );
            (title, body, labels)
        };
        let mut u = url::Url::parse(&format!("{}/issues/new", updater::GITHUB_REPO_URL))
            .expect("static GitHub issue URL");
        u.query_pairs_mut()
            .append_pair("title", &title)
            .append_pair("labels", labels)
            .append_pair("body", &body);
        u.to_string()
    }

    pub fn open_feedback_issue(&self, category: Option<&str>, summary: Option<&str>) -> Result<String, UserError> {
        let url = self.build_feedback_issue_url(category, summary);
        let res = match &self.external_url_opener {
            Some(f) => f(&url),
            None => platform::open_external_url(&url),
        };
        res.map_err(|e| code("OPEN_URL_FAILED", e))?;
        Ok(url)
    }

    pub fn open_release_page(&self) -> Result<String, UserError> {
        let url = updater::GITHUB_RELEASES_LATEST_URL;
        let res = match &self.external_url_opener {
            Some(f) => f(url),
            None => platform::open_external_url(url),
        };
        res.map_err(|e| code("OPEN_URL_FAILED", e))?;
        Ok(url.into())
    }

    /// 系统睡眠唤醒或网卡变动时的状态复核（leading + trailing 防抖）：
    /// 窗口内收到的新通知会在防抖到期后补查一次，避免 IPv6 RA 慢收敛被丢失。
    pub fn on_network_or_power_resume(&self, reason: &str) {
        let epoch = {
            let mut g = self.lock();
            if g.disconnect_requested || !matches!(g.conn.as_str(), "on" | "down") {
                return;
            }
            if let Some(last) = g.last_net_resume {
                let elapsed = last.elapsed();
                if elapsed < self.net_resume_debounce {
                    let wait = self.net_resume_debounce.saturating_sub(elapsed) + Duration::from_millis(5);
                    let should_spawn = g.net_resume_trailing.is_none();
                    g.net_resume_trailing = Some(reason.to_string());
                    drop(g);
                    if should_spawn {
                        let me = self.clone();
                        std::thread::spawn(move || {
                            std::thread::sleep(wait);
                            me.run_trailing_network_resume(last);
                        });
                    }
                    return;
                }
            }
            g.last_net_resume = Some(Instant::now());
            g.net_resume_trailing = None;
            g.gen
        };
        self.check_network_after_resume(epoch, reason);
    }

    fn run_trailing_network_resume(&self, window: Instant) {
        let (epoch, reason) = {
            let mut g = self.lock();
            // Normal reapply can replace the core within this window. Only the owner of the
            // window can take the pending notification, and disconnect invalidates the window.
            if g.last_net_resume != Some(window) || g.disconnect_requested || !matches!(g.conn.as_str(), "on" | "down") {
                return;
            }
            let Some(reason) = g.net_resume_trailing.take() else { return };
            g.last_net_resume = Some(Instant::now());
            (g.gen, reason)
        };
        self.check_network_after_resume(epoch, &reason);
    }

    fn check_network_after_resume(&self, epoch: u64, reason: &str) {
        let (want_v6, cur_v6) = {
            let g = self.lock();
            if g.gen != epoch || g.disconnect_requested || !matches!(g.conn.as_str(), "on" | "down") {
                return;
            }
            (g.settings.traffic.ipv6, g.applied.as_ref().is_some_and(|a| a.ipv6))
        };
        let target_v6 = want_v6 && self.ipv6_available();
        if target_v6 != cur_v6 {
            log::info!("resume ({reason}): ipv6 availability changed ({cur_v6} -> {target_v6}), reapplying");
            self.queue_reapply_if(Reload::Now, |g| {
                g.gen == epoch && matches!(g.conn.as_str(), "on" | "down") && g.settings.traffic.ipv6 == want_v6
            });
        } else {
            log::info!("resume ({reason}): refreshing exit ip");
            self.spawn_exit_ip(epoch);
        }
    }

    /// Stop the core (quit). The kill switch is explicit-disconnect only.
    pub fn shutdown(&self) {
        let mut g = self.lock();
        if g.conn == "off" {
            g.gen += 1; // Cancel queued login intent without stopping an unowned session.
            drop(g);
        } else {
            drop(g);
            self.disconnect();
        }
        self.save_stats();
    }
}

/// 匹配文本中的敏感键值凭据（如 `{"password": "..."}`、`password = ...`、`password is ...`、`Bearer ...`），
/// 返回需要替换为 `[REDACTED]` 的字节区间 `(val_start, val_end)`；空引号值返回 `None`。
fn match_sensitive_kv(raw: &str, i: usize) -> Option<(usize, usize)> {
    let boundary_ok = i == 0
        || !raw[..i]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    if !boundary_ok {
        return None;
    }
    let rest = &raw[i..];
    let bytes = rest.as_bytes();
    let skip_hspace = |mut pos: usize| -> usize {
        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
        pos
    };

    let mut pos = if bytes.len() > 6 && bytes[..6].eq_ignore_ascii_case(b"bearer") {
        let after = skip_hspace(6);
        if after == 6 {
            return None;
        }
        after
    } else {
        const KEYS: &[&str] = &["upload_key", "uploadkey", "password", "passwd", "auth_str", "token", "secret"];
        let key = KEYS
            .iter()
            .find(|k| bytes.len() >= k.len() && bytes[..k.len()].eq_ignore_ascii_case(k.as_bytes()))?;
        let mut cur = key.len();
        // 允许键名紧跟 JSON / YAML 闭合引号（例如 "password": "..."）
        if cur < bytes.len() && matches!(bytes[cur], b'"' | b'\'') {
            cur += 1;
        }
        cur = skip_hspace(cur);
        if cur >= bytes.len() {
            return None;
        }
        if matches!(bytes[cur], b'=' | b':') {
            cur += 1;
        } else if bytes.len() > cur + 2
            && bytes[cur..cur + 2].eq_ignore_ascii_case(b"is")
            && matches!(bytes[cur + 2], b' ' | b'\t')
        {
            cur += 3;
        } else {
            return None;
        }
        skip_hspace(cur)
    };

    if pos >= bytes.len() {
        return None;
    }
    if matches!(bytes[pos], b'"' | b'\'') {
        let quote = bytes[pos] as char;
        pos += 1;
        let val_start = i + pos;
        let mut escaped = false;
        let mut val_end = raw.len();
        for (off, ch) in raw[val_start..].char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == quote || ch == '\r' || ch == '\n' {
                val_end = val_start + off;
                break;
            }
        }
        (val_end > val_start).then_some((val_start, val_end))
    } else {
        let val_start = i + pos;
        let val_end = raw[val_start..]
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '&' | '}' | ']' | ')'))
            .map(|o| val_start + o)
            .unwrap_or(raw.len());
        (val_end > val_start).then_some((val_start, val_end))
    }
}

/// 对日志和诊断导出文本执行脱敏：隐藏订阅/代理 URL 的路径与凭证、UUID、长 hex 密钥和 bearer 凭据。
pub fn redact_diagnostic_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    let b = raw.as_bytes();
    let schemes: &[(&str, bool)] = &[
        ("vless://", true),
        ("vmess://", true),
        ("trojan://", true),
        ("ss://", true),
        ("hysteria2://", true),
        ("hy2://", true),
        ("tuic://", true),
        ("anytls://", true),
        ("hysteria://", true),
        ("https://", false),
        ("http://", false),
    ];
    while i < b.len() {
        let rest = &raw[i..];
        let lower_prefix: String = rest.chars().take(12).collect::<String>().to_ascii_lowercase();
        if let Some(&(sch, proxy_uri)) = schemes.iter().find(|(s, _)| lower_prefix.starts_with(s)) {
            let end = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | ','))
                .map(|o| i + o)
                .unwrap_or(raw.len());
            let body = &raw[i + sch.len()..end];
            if proxy_uri {
                out.push_str(sch);
                out.push_str("[REDACTED]");
            } else {
                let (auth, has_path) = match body.find(['/', '?', '#']) {
                    Some(k) => (&body[..k], true),
                    None => (body, false),
                };
                let host = auth.rsplit('@').next().unwrap_or(auth);
                out.push_str(&raw[i..i + sch.len()]);
                if auth.contains('@') {
                    out.push_str("[REDACTED]@");
                }
                out.push_str(host);
                if has_path && &body[auth.len()..] != "/" {
                    out.push_str("/[REDACTED]");
                } else if has_path {
                    out.push('/');
                }
            }
            i = end;
            continue;
        }
        // key/token/password/secret/bearer 凭据后紧跟的值脱敏（兼容 JSON 引号、空格与 "is"）
        if let Some((val_start, val_end)) = match_sensitive_kv(raw, i) {
            out.push_str(&raw[i..val_start]);
            out.push_str("[REDACTED]");
            i = val_end;
            continue;
        }
        // UUID (8-4-4-4-12 hex)
        if rest.len() >= 36 && rest.is_ascii() {
            let cand = &rest[..36];
            let bytes = cand.as_bytes();
            let is_uuid = bytes[8] == b'-'
                && bytes[13] == b'-'
                && bytes[18] == b'-'
                && bytes[23] == b'-'
                && bytes
                    .iter()
                    .enumerate()
                    .all(|(idx, c)| matches!(idx, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit());
            if is_uuid
                && (i == 0 || !raw[..i].chars().next_back().is_some_and(|c| c.is_ascii_hexdigit()))
                && !raw[i + 36..].chars().next().is_some_and(|c| c.is_ascii_hexdigit())
            {
                out.push_str("[UUID_REDACTED]");
                i += 36;
                continue;
            }
        }
        // 长度 >= 32 位的连续十六进制秘钥（如上传密钥 / hash token）
        if b[i].is_ascii_hexdigit() && (i == 0 || !b[i - 1].is_ascii_hexdigit()) {
            let mut hex_end = i;
            while hex_end < b.len() && b[hex_end].is_ascii_hexdigit() {
                hex_end += 1;
            }
            if hex_end - i >= 32 {
                out.push_str("[HEX_REDACTED]");
                i = hex_end;
                continue;
            }
        }
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

mod reload;
mod startup;
#[cfg(test)]
mod tests;

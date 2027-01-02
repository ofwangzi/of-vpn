//! UI-framework-independent controller: owns settings, sources, nodes, the connection and the
//! speed test, and talks to the elevated core service over IPC. `src-tauri` wraps it in
//! commands and forwards [`EventSink`] events to the webview.
//!
//! Policy recap (docs/DESIGN.md "Third-party subscriptions"):
//! * own source (`id == "own"`) first; fetched with `?fmt=ofvpn` (Hy2 SPKI pins);
//! * third-party sources: share links or Clash/mihomo YAML only; nodes and groups (rules/DNS/scripts
//!   ignored); not in auto unless opted in; insecure nodes skipped unless allowed per source and
//!   then manual-only; no ISP exit / CF optimized IPs / upload;
//! * secrets (source URLs / inline bodies, upload key, ISP password, clash secret) live in the
//!   secret store; nothing secret is logged or put in settings.json.

use crate::backup;
use crate::deeplink;
use crate::nodepin;
use crate::platform;
use crate::settings::{
    write_atomic, CfIp, CfLineMeas, IspSettings, Profile, Settings, SourceMeta, MAX_PROFILES, MAX_PROFILE_NAME, OWN,
};
use crate::stats::{Failover, Stats};
use crate::sysproxy::SysProxy;
use crate::updater;
use ofvpn_core::cfip::{self, CfSelection, SpeedtestOptions};
use ofvpn_core::clash::ClashClient;
use ofvpn_core::ipc::{self, CoreStatus, Request, Response};
#[cfg(test)]
use ofvpn_core::netguard::NetworkSnapshot;
use ofvpn_core::netguard::{self, ConflictInfo, ConflictKind, DetectedCorpVpn};
use ofvpn_core::secrets::{keys, Secret, SecretStore};
use ofvpn_core::singbox::{generate, GenOptions, IspExit, TAG_AUTO, TAG_PROXY};
use ofvpn_core::subscription::{self, Format, ParseReport, UserInfo};
use ofvpn_core::traffic::{Mode, TrafficSettings};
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
pub const MAX_IMPORT: usize = 5 * 1024 * 1024;

// Persisted on settings-only restore, cleared when the user supplies content.
// A profile or the enable switch can turn such a placeholder back on.
const RESTORED_WITHOUT_CONTENT: &str = "这个备份里没有它的订阅链接，重新填写后再打开";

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
    logged(user_error::classify_core(raw))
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

/// AI 防泄露（AI Guard）故障告警通知（同一故障仅发送一次，恢复静默）。
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AiGuardAlert {
    pub title: String,
    pub body: String,
}

pub trait EventSink: Send + Sync + 'static {
    fn state(&self, s: &AppState);
    fn toast(&self, t: &ToastMsg);
    /// bytes per second
    fn traffic(&self, up: u64, down: u64);
    /// AI 防泄露单次故障通知；默认转发至 `toast`，宿主应用可覆写为系统原生通知或独立事件。
    fn ai_guard_alert(&self, alert: &AiGuardAlert) {
        self.toast(&ToastMsg { title: alert.title.clone(), description: Some(alert.body.clone()), tone: "bad".into() });
    }
}

/// Abstraction over the elevated service (real: named pipe + UAC install; tests: fake).
pub trait CoreBackend: Send + Sync + 'static {
    fn has_active_connections(&self, clash: &ClashClient) -> Result<bool, String> {
        clash.has_active_connections().map_err(|e| e.to_string())
    }
    fn list_connections(&self, clash: &ClashClient) -> Result<Vec<ofvpn_core::clash::Connection>, String> {
        clash.connections().map_err(|e| e.to_string())
    }
    fn close_connection(&self, clash: &ClashClient, id: &str) -> Result<(), String> {
        clash.close_connection(id).map_err(|e| e.to_string())
    }
    fn call(&self, req: &Request) -> Result<Response, String>;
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

fn confirmed_stopped(reply: Result<Response, String>) -> bool {
    matches!(reply, Ok(Response::Status(st)) if !st.running && !st.wanted && !st.protected)
}

fn start_protection_lost(status: &CoreStatus, tun: bool) -> Result<bool, String> {
    if !status.running || !status.wanted {
        return Err(status.last_error.clone().unwrap_or_else(|| "核心服务返回了意外结果".into()));
    }
    // Older services omit protected. Preserve Start compatibility and show the warning.
    Ok(tun && !status.protected)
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

struct SecretChange {
    big: bool,
    key: String,
    before: Option<Secret>,
    after: Option<Secret>,
}

/// One consistent read of the editable body and its UI identities, under data_ops.
struct ManualNodes {
    body: Option<Secret>,
    nodes: Vec<Node>,
    tags: Vec<String>,
}

impl ManualNodes {
    fn index(&self, tag: &str) -> Result<usize, UserError> {
        self.tags.iter().position(|t| t == tag).ok_or_else(|| Ctl::manual_err("手动节点不存在"))
    }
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
    /// 若该连接经由某个严格出口隔离笼出站，记录对应笼 ID；普通流量为 None。
    pub cage_id: Option<String>,
    /// 内置只读流量情报（服务商、用途、可信度、混合用途与依据码）。
    pub intel: ofvpn_core::intel::TrafficIntel,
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
    /// ok | manual | pending | dead | blocked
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
    config: Value,
    corp_vpns: Vec<DetectedCorpVpn>,
    fingerprint: [u8; 32],
    reload_safety: Option<reload::ReloadSafety>,
    primary_selector: usize,
    profile: Option<String>,
    selected: Option<String>,
    warnings: Vec<String>,
    traffic: TrafficSettings,
    group_members: BTreeMap<String, Vec<String>>,
    /// 进程级绑定的笼 id：服务侧据此把笼口守卫从「同用户」收紧成「本笼 AppContainer」。
    bound_cages: Vec<String>,
    /// 本份配置实际下发给 sing-box 的 `cage-probe-in` 端口（仅在 `Request::Start` 成功后提交到 `Inner`）。
    applied_probe_port: Option<u16>,
    /// 本份配置实际下发给 sing-box 的 AI 防泄露路由规则快照（仅在 `Request::Start` 成功后提交到 `Inner`）。
    applied_ai_guard: Option<ofvpn_core::singbox::AiGuardRouting>,
    /// 生成本份配置时快照的 AI 防泄露固定节点 ID（仅启用时为 `Some`）。
    ai_guard_pinned_id: Option<String>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Reload {
    WhenIdle,
    Now,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum StartCheck {
    Initial,
    Recheck,
    AfterStart,
}

/// Track cleanup responsibility across IPC failures and repeated config builds.
#[derive(Clone, Copy, Eq, PartialEq)]
enum StartProgress {
    Preflight,
    /// The service rejected the request, or only the old controller was verified.
    Unapplied,
    /// Start may have taken effect. Every subsequent failure requires cleanup.
    Sent,
    /// The service is holding a ready core with stale routes until the next
    /// Start replaces it. Its mixed listener may already occupy the port.
    RebuildingRoutes {
        proxy_port: Option<u16>,
    },
    StopAttempted {
        confirmed: bool,
    },
}

impl StartProgress {
    fn stop(&mut self, ctl: &Ctl) -> bool {
        let confirmed = ctl.stop_core_with_dns_block();
        *self = Self::StopAttempted { confirmed };
        confirmed
    }

    fn stop_outcome(self) -> Option<bool> {
        match self {
            Self::StopAttempted { confirmed } => Some(confirmed),
            Self::Preflight | Self::Unapplied | Self::Sent | Self::RebuildingRoutes { .. } => None,
        }
    }

    /// A rejected replacement can leave the interim core running with stale
    /// routes. Any terminal failure then requires confirmed cleanup.
    fn needs_cleanup(self) -> bool {
        !matches!(self, Self::Preflight | Self::Unapplied)
    }
}

enum Replacement {
    Applied(CoreStatus),
    Previous,
    Unknown,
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
        Self { routing: g.settings.routing.clone(), cf_ips: g.settings.cf_ips.clone(), pins: nodepin::usable(&g.pins) }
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

/// Runtime status of one strict exit cage (the cage itself lives in `settings.cages`).
#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UiCage {
    pub id: String,
    /// loopback 端口：浏览器 / CLI 就是通过它进笼的。
    pub port: Option<u16>,
    /// "blocked" | "open" | "tripped" | "unavailable"
    pub state: String,
    /// 原因码（noCoreCage / noEgress / probeUnavailable / openFailed / unreachable / drift）；空 = 正常。
    pub reason_code: String,
    pub exit_ip: Option<String>,
    pub pinned_ip: Option<String>,
    /// 内核里实际选中的出口出站 tag。
    pub egress: Option<String>,
    pub checked_at: Option<u64>,
    /// 本次会话内已观测到的主机数量。
    pub observed_hosts: usize,
    /// 本次会话内尚未确认的未知主机数量（用于 UI 提醒）。
    pub unknown_hosts: usize,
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
    /// Runtime status of every strict exit cage.
    pub cages: Vec<UiCage>,
    /// A `clash://` / `ofvpn://` link is waiting for the user to confirm it. Never imported by
    /// itself: it came from a web page.
    pub link_offer: Option<LinkOffer>,
    /// Foreign DoH is unreachable and no pin exists: the user must consent to disclosed
    /// domestic resolution of node names (once) before this connect can proceed.
    pub dns_fallback_offer: Option<DnsFallbackOffer>,
    /// 客户端应用更新状态（静默/手动检查、后台预下载、红点提示与就绪安装包路径）。
    pub update: updater::UiUpdateState,
    /// 检测到的外部接管冲突（默认路由接管、全隧道企业 VPN、外部系统代理）。
    pub conflict: Option<ConflictInfo>,
    /// 检测到的分流模式企业 VPN 列表（自动排除内网网段与企业 DNS）。
    pub corp_vpns: Vec<DetectedCorpVpn>,
    /// AI 防泄露（AI Guard）实时状态快照。
    pub ai_guard: ofvpn_core::aiguard::AiGuardStatus,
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
    /// Number of Clash rules that can be migrated to custom rules (after normalization & dedupe).
    pub migratable_rules: usize,
    /// Skipped/unsupported Clash rule types and their counts, e.g. [("GEOSITE", 12), ("MATCH", 1)].
    pub skipped_rule_types: Vec<(String, usize)>,
    /// Number of migratable Clash rules dropped due to the MAX_RULES cap.
    pub truncated_rules: usize,
    /// Number of rules actually migrated during import (0 on preview or when opt-in is off).
    pub migrated_rules: usize,
    /// Number of migratable rules skipped during import because an identical rule already existed.
    pub deduped_rules: usize,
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

/// WinINet recovery can outlive the traffic mode that installed the listener.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum ProxyRecovery {
    #[default]
    None,
    /// The service still wants a core, but its installed mode is unknown.
    Adopting,
    /// A TUN-only core is running. Successful network reads cannot prove
    /// that WinINet accepted a restore write, so count failed patrols separately.
    Restoring { port: u16, failures: u8 },
}

/// Serialized by connection_ops. A cancelled operation can acknowledge Stop
/// for a waiting disconnect. WinINet cleanup may still need local retries
/// after the service goes offline, scoped to the same listener when known.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum StopState {
    #[default]
    Unconfirmed,
    Confirmed,
    RestorePending {
        port: Option<u16>,
    },
}

impl StopState {
    fn restore_pending(self) -> bool {
        matches!(self, Self::RestorePending { .. })
    }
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
    /// An empty list marks a blocked strict group. A missing entry is unknown after adoption.
    group_available: HashMap<String, Vec<String>>,
    group_pending: HashMap<String, PendingGroupSwitch>,
    group_dead: HashSet<String>,
    /// 严格出口笼的运行期状态（探活 / 钉定 / 熔断），随连接纪元重置。
    cage_runtime: HashMap<String, cages::CageRuntime>,
    /// 严格出口笼的当次会话内存流量观测（绝不落盘，断开或重置连接纪元时清空）。
    cage_telemetry: HashMap<String, cages::CageTelemetryStore>,
    /// 笼设置变了（重新钉定 / 改出口 / 启用）：让探活线程立刻醒来重探，而不是等满 20 秒。
    cage_kick: bool,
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
    service: String,
    protection_lost: bool,
    gen: u64,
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
    proxy_recovery: ProxyRecovery,
    /// From the last successful Start in this UI session. An adopted core has unknown settings.
    applied_fingerprint: Option<[u8; 32]>,
    applied_reload_safety: Option<reload::ReloadSafety>,
    /// Loopback `cage-probe-in` port actually listening in the running core (committed on Start).
    applied_probe_port: Option<u16>,
    /// Profile whose settings the RUNNING core was started with (None while off). The UI badge
    /// must reflect the running config, not the saved intent — a failed reapply keeps the old one.
    running_profile: Option<String>,
    proxy_drift: bool,
    repairing: bool,
    isp_has_password: bool,
    has_upload_key: bool,
    sources_rev: u64,
    preview_cache: Option<(String, bool, Instant, subscription::Fetched)>,
    preview_cache_epoch: u64,
    last_net_resume: Option<Instant>,
    /// 防抖窗口内被抑制的最近一次恢复事件原因，窗口结束后补做一次尾随复核。
    net_resume_trailing: Option<String>,
    /// 应用内更新状态、已验签的远端清单以及可中止的后台下载取消标志。
    update: updater::UiUpdateState,
    update_manifest: Option<updater::UpdateManifest>,
    update_cancel: Option<Arc<AtomicBool>>,
    /// 最近一次网络环境检测发现的外部接管冲突与分流模式企业 VPN 列表。
    conflict: Option<ConflictInfo>,
    corp_vpns: Vec<DetectedCorpVpn>,
    // The last observed snapshot can differ from the config the service actually accepted.
    applied_corp_vpns: Option<Vec<DetectedCorpVpn>>,
    network_check_failures: u8,
    pending_stop: Option<(String, bool)>,
    stop_state: StopState,
    /// AI 防泄露运行期状态、告警去重与 24h 线路稳定率追踪。
    ai_guard: aiguard::AiGuardRuntime,
    /// 主动唤醒 AI 防泄露巡检线程的标记（配对 `Ctl.ai_guard_wake`）。
    ai_guard_kick: bool,
}

impl Inner {
    /// Clears cached subscription preview and advances its epoch so an in-flight preview
    /// started before a reset, restore, clear, or HTTP policy change cannot repopulate it.
    fn invalidate_preview_cache(&mut self) {
        self.preview_cache = None;
        self.preview_cache_epoch = self.preview_cache_epoch.wrapping_add(1);
    }

    /// Results from blocking service calls belong to the connection that issued them.
    fn same_connection(&self, epoch: u64, state: &str) -> bool {
        self.gen == epoch && self.conn == state
    }

    fn cleanup_pending(&self) -> bool {
        self.pending_stop.is_some() || self.stop_state.restore_pending()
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
        self.cage_runtime.clear();
        self.cage_telemetry.clear();
        self.ai_guard.last_seen_probe_times.clear();
        self.ai_guard.recent_direct_probes.clear();
    }
}

const LIVE_CHECK_FAILURE_LIMIT: u8 = 5;

type NetworkProbe = Arc<dyn Fn() -> Result<platform::NetworkCapture, String> + Send + Sync>;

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
    /// Serializes `cage-probe` selector switching + HTTP IP probes shared by strict exit cages
    /// and AI Guard egress IPv4 verification.
    cage_probe_ops: Arc<Mutex<()>>,
    /// Serializes `align_locale` / `restore_locale` mutations to `ai_guard_locale_snapshot.json`
    /// and Windows timezone/locale/browser settings.
    locale_ops: Arc<Mutex<()>>,
    /// Serializes AI Guard NRPT (`SetAiDnsBlock` / `ClearAiDnsBlock`) IPC requests together with
    /// live `settings.ai_guard` / `conn` reads so concurrent ticks and config/lifecycle changes
    /// cannot overwrite newer protection with stale snapshots. Leaf lock above `inner`.
    nrpt_ops: Arc<Mutex<()>>,
    /// A newer exit request interrupts the old probe's retry delay.
    exit_ip_wake: Arc<Condvar>,
    /// Wakes the cage probe thread early (paired with `Inner.cage_kick`).
    cage_wake: Arc<Condvar>,
    /// Wakes the AI Guard monitor thread early (paired with `Inner.ai_guard_kick`).
    ai_guard_wake: Arc<Condvar>,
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
    /// Test hook between the initial route check and the final preflight.
    #[cfg(test)]
    tun_conflict_probe: Option<Arc<dyn Fn() -> Option<String> + Send + Sync>>,
    /// 测试注入的网络环境快照探针；生产环境为 None，调用 `platform::capture_network()`。
    netguard_probe: Option<NetworkProbe>,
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
    /// 测试注入的 AI 防泄露固定线路探测钩子；生产环境为 None，使用 Clash API + 出口探测。
    ai_guard_probe: Option<aiguard::AiGuardProbe>,
    /// 测试注入的时区与地区对齐 OS 后端；生产环境为 None，使用 `SystemLocaleBackend`。
    locale_backend: Option<Arc<dyn crate::locale_align::LocaleBackend + Send + Sync>>,
}

pub type PinResolver = Arc<dyn Fn(&str) -> Option<std::net::IpAddr> + Send + Sync>;
pub type SubFetcher =
    Arc<dyn Fn(&Secret, Option<&str>) -> ofvpn_core::error::Result<subscription::Fetched> + Send + Sync>;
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

fn starts_with_scheme_ci(s: &str, prefix: &str) -> bool {
    s.as_bytes().get(..prefix.len()).is_some_and(|b| b.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// Match the UI's trimImportInput for URL detection and empty input. Inline bodies
/// retain their BOM when parsed and stored, as they did before URL normalization.
fn trim_import_input(input: &str) -> &str {
    input.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
}

/// Classifies pasted / clipboard text without retaining it.
fn classify(text: &str) -> Option<ClipOffer> {
    let t = text.trim();
    if t.is_empty() || t.len() > 2 * 1024 * 1024 {
        return None;
    }
    if !t.contains('\n') && (starts_with_scheme_ci(t, "https://") || starts_with_scheme_ci(t, "http://")) {
        let host = url::Url::parse(t).ok()?.host_str()?.to_string();
        return Some(ClipOffer { kind: "url".into(), hint: host });
    }
    if subscription::detect_format(t) == Format::Clash {
        return Some(ClipOffer { kind: "clash".into(), hint: "Clash YAML".into() });
    }
    let n = t
        .split_whitespace()
        .filter(|l| {
            ["vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://", "anytls://"]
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
            "proxy-providers" => "代理提供者".to_string(),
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
        migratable_rules: r.rules.len() + r.geosite_categories.len(),
        skipped_rule_types: r.skipped_rules.clone(),
        truncated_rules: r.truncated_rules,
        migrated_rules: 0,
        deduped_rules: 0,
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
        let ai_guard_rt = aiguard::AiGuardRuntime::load(&paths.config_dir, settings.ai_guard.enabled);
        let isp_has_password = secrets.small.get(keys::ISP_PASSWORD).ok().flatten().is_some();
        let has_upload_key = secrets.small.get(keys::UPLOAD_KEY).ok().flatten().is_some();
        let last_update_check_at = settings.last_update_check_at;
        let ctl = Ctl {
            connection_ops: Arc::new(Mutex::new(())),
            data_ops: Arc::new(Mutex::new(())),
            repin_ops: Arc::new(Mutex::new(())),
            cage_probe_ops: Arc::new(Mutex::new(())),
            locale_ops: Arc::new(Mutex::new(())),
            nrpt_ops: Arc::new(Mutex::new(())),
            exit_ip_wake: Arc::new(Condvar::new()),
            cage_wake: Arc::new(Condvar::new()),
            ai_guard_wake: Arc::new(Condvar::new()),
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
                ai_guard: ai_guard_rt,
                ..Default::default()
            })),
            sink,
            backend,
            secrets: Arc::new(secrets),
            paths: Arc::new(paths),
            pin_resolver: if cfg!(test) {
                Some(Arc::new(|_: &str| Some(std::net::IpAddr::from([198, 51, 100, 77]))))
            } else {
                None
            },
            // Tests get "IPv6 works" so the generated configs stay deterministic.
            ipv6_probe: if cfg!(test) { Some(Arc::new(|| true)) } else { None },
            #[cfg(test)]
            exit_ip_probe: None,
            #[cfg(test)]
            cf_speedtest: None,
            sysproxy: Arc::new(SysProxy::platform(paths_cfg.join("sysproxy-backup.json"))),
            sub_fetcher: None,
            #[cfg(test)]
            tun_conflict_probe: None,
            netguard_probe: if cfg!(test) { Some(Arc::new(|| Ok(Default::default()))) } else { None },
            net_resume_debounce: Duration::from_secs(3),
            update_endpoints: updater::DEFAULT_ENDPOINTS.iter().map(|s| (*s).to_string()).collect(),
            update_pubkey_hex: updater::DEFAULT_PUBLIC_KEY_HEX.into(),
            update_allow_http_loopback: false,
            update_installer_launcher: None,
            external_url_opener: None,
            ai_guard_probe: None,
            locale_backend: None,
        };
        ctl.load_cached();
        aiguard::on_startup(&ctl);
        ctl
    }

    fn locale_backend(&self) -> &dyn crate::locale_align::LocaleBackend {
        static SYSTEM: crate::locale_align::SystemLocaleBackend = crate::locale_align::SystemLocaleBackend;
        match &self.locale_backend {
            Some(b) => b.as_ref(),
            None => &SYSTEM,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Some background writers (e.g. DNS consent and connection state) cannot take
    /// data_ops. Always save the live settings under inner, so a delayed write cannot
    /// undo a newer manual edit or restore.
    fn save_settings(&self) {
        if let Err(e) = self.lock().settings.save(&self.paths.config_dir.join("settings.json")) {
            log::warn!("settings save failed: {}", e.kind());
        }
    }

    /// Queue a deferred write behind any in-flight data transaction.
    fn persist_settings(&self) {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        self.save_settings();
    }

    fn toast(&self, title: &str, desc: Option<String>, tone: &str) {
        self.sink.toast(&ToastMsg { title: title.into(), description: desc, tone: tone.into() });
    }

    fn emit(&self) {
        let s = self.state();
        self.sink.state(&s);
    }

    /// Upgrade older caches whose names were deduplicated only for enabled
    /// sources. Startup and restore must assign the same aliases.
    fn assign_cached_tags(metas: &mut [SourceMeta], parsed: &mut BTreeMap<String, Vec<Node>>) {
        let mut ordered: Vec<_> = metas.iter_mut().collect();
        ordered.sort_by_key(|m| !m.enabled);
        let mut used = HashSet::new();
        for m in ordered {
            if let Some(nodes) = parsed.get_mut(&m.id) {
                m.assign_tags(nodes, &mut used);
            }
        }
    }

    /// Re-parses cached bodies at startup without network access.
    fn load_cached(&self) {
        let mut metas = self.lock().settings.sources.clone();
        let mut parsed = BTreeMap::new();
        let mut masked = HashMap::new();
        for m in &metas {
            if let Ok(Some(body)) = self.secrets.big.get(&key_body(&m.id)) {
                let report = if m.id == crate::manual::MANUAL_SOURCE {
                    crate::manual::manual_report(body.expose()).ok()
                } else {
                    subscription::parse_any(body.expose()).ok().map(|(_, r)| r)
                };
                if let Some(r) = report {
                    parsed.insert(m.id.clone(), r.nodes);
                }
            }
            if m.origin == "url" {
                if let Ok(Some(u)) = self.secrets.small.get(&key_url(&m.id)) {
                    masked.insert(m.id.clone(), mask_url(u.expose()));
                }
            }
        }
        Self::assign_cached_tags(&mut metas, &mut parsed);
        let pins: nodepin::Pins = self
            .secrets
            .big
            .get(keys::NODE_IPS)
            .ok()
            .flatten()
            .and_then(|s| serde_json::from_str(s.expose()).ok())
            .unwrap_or_default();
        let mut g = self.lock();
        for meta in metas {
            if let Some(source) = g.settings.source_mut(&meta.id) {
                source.tag_aliases = meta.tag_aliases;
            }
        }
        g.parsed = parsed;
        g.prune_favorites();
        g.masked = masked;
        g.pins = pins;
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
    pub(crate) fn set_netguard_probe(&mut self, f: impl Fn() -> NetworkSnapshot + Send + Sync + 'static) {
        self.netguard_probe = Some(Arc::new(move || Ok(platform::NetworkCapture { snapshot: f(), incomplete: false })));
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
    pub(crate) fn set_update_installer_launcher(
        &mut self,
        f: impl Fn(&std::path::Path) -> Result<(), String> + Send + Sync + 'static,
    ) {
        self.update_installer_launcher = Some(Arc::new(f));
    }

    #[cfg(test)]
    pub(crate) fn set_external_url_opener(&mut self, f: impl Fn(&str) -> Result<(), String> + Send + Sync + 'static) {
        self.external_url_opener = Some(Arc::new(f));
    }

    #[cfg(test)]
    pub(crate) fn set_ai_guard_probe(
        &mut self,
        f: impl Fn(&str) -> aiguard::AiGuardProbeResult + Send + Sync + 'static,
    ) {
        self.ai_guard_probe = Some(Arc::new(f));
    }

    #[cfg(test)]
    pub(crate) fn set_locale_backend(&mut self, b: Arc<dyn crate::locale_align::LocaleBackend + Send + Sync>) {
        self.locale_backend = Some(b);
    }

    fn owned_proxy_port(&self) -> Option<u16> {
        let g = self.lock();
        if g.conn == "off" {
            return None;
        }
        if let ProxyRecovery::Restoring { port, .. } = g.proxy_recovery {
            return Some(port);
        }
        let current = g.applied.as_ref()?;
        // A protected pause retains WinINet even when clash_api is unavailable.
        // SysProxy still requires the active backup and a matching WinINet state.
        current.mode.system_proxy().then_some(current.proxy_port)
    }

    /// Use identical evidence for the disconnected banner, connect preflight and live checks.
    fn network_report(
        &self,
        traffic: &TrafficSettings,
        starting_tun: bool,
    ) -> Result<netguard::NetGuardReport, String> {
        let applied_tun = starting_tun || self.lock().applied.as_ref().is_some_and(|current| current.mode.tun());
        let capture = || -> Result<_, String> {
            let routes = match &self.netguard_probe {
                Some(f) => f(),
                None => platform::capture_network(),
            };
            let recovery = self.lock().proxy_recovery;
            let proxy = match recovery {
                ProxyRecovery::Adopting => self.sysproxy.external_during_recovery(None),
                ProxyRecovery::Restoring { port, .. } => self.sysproxy.external_during_recovery(Some(port)),
                ProxyRecovery::None => self.sysproxy.external_proxy(self.owned_proxy_port()),
            };
            // Either source alone can establish a conflict. Both must succeed to allow a start.
            let error = routes.as_ref().err().or_else(|| proxy.as_ref().err()).cloned();
            let platform::NetworkCapture { mut snapshot, incomplete } = routes.unwrap_or_default();
            let error = error.or_else(|| incomplete.then(|| "incomplete adapter/route snapshot".into()));
            snapshot.system_proxy = proxy.unwrap_or_default().or(snapshot.system_proxy);
            // A supervised TUN can predate UI adoption. Require both interface evidence
            // and service protection before treating an otherwise unknown TUN as ours.
            let own_tun = applied_tun
                || (snapshot.adapters.iter().any(|a| netguard::is_our_tun(a, "ofVPN"))
                    && matches!(self.backend.call(&Request::Status), Ok(Response::Status(st)) if st.wanted && st.protected));
            let mut report = netguard::analyze_network_with_split(
                &snapshot,
                if own_tun { "ofVPN" } else { "" },
                None, // ownership has already been checked against WinINet, backup and applied listener
                true,
                traffic.split_tunnel.as_ref().filter(|_| traffic.mode.tun()),
            );
            if let Some(e) = error {
                if report.conflict.is_none() {
                    return Err(e);
                }
                // A partial capture can prove a takeover but cannot establish that
                // any previously observed corporate routes have disappeared.
                report.corp_vpns.clone_from(&self.lock().corp_vpns);
            }
            Ok(report)
        };
        // A network transition may straddle the two IP Helper calls. Retry outside the state lock.
        capture().or_else(|_| {
            std::thread::sleep(Duration::from_millis(80));
            capture()
        })
    }

    /// Node server names (all sources, also disabled ones), lower case, without IP literals.
    fn node_hosts(g: &Inner) -> Vec<String> {
        let mut hs: Vec<String> = g
            .parsed
            .values()
            .flatten()
            .flat_map(|n| {
                let mut hosts = vec![n.server.to_ascii_lowercase()];
                // Extra WireGuard peers (Clash multi-peer) are pinned like the node server.
                if let ofvpn_core::node::NodeKind::Wireguard { peers, .. } = &n.kind {
                    hosts.extend(peers.iter().skip(1).map(|p| p.server.to_ascii_lowercase()));
                }
                hosts
            })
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

    /// The actual pin run; callers hold [`Self::repin_ops`]. While connected, queries go
    /// through the tunnel (see [`Self::tunnel_doh`]), so a refresh never hands node names to
    /// an outside resolver.
    fn repin_locked(&self) -> bool {
        let (hosts, before) = {
            let g = self.lock();
            (Self::node_hosts(&g), nodepin::usable(&g.pins))
        };
        let fresh = match &self.pin_resolver {
            Some(r) => nodepin::resolve_all(&hosts, &**r),
            None => {
                let doh = self.tunnel_doh();
                nodepin::resolve_all(&hosts, &|h: &str| doh.resolve(h))
            }
        };
        self.store_pins(&hosts, &fresh, nodepin::PinVia::Foreign);
        nodepin::usable(&self.lock().pins) != before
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
        via_proxy.and_then(|p| nodepin::DohResolver::proxied(&format!("http://127.0.0.1:{p}")).ok()).unwrap_or_default()
    }

    fn store_pins(&self, hosts: &[String], fresh: &BTreeMap<String, std::net::IpAddr>, via: nodepin::PinVia) {
        let pins = {
            let mut g = self.lock();
            g.pins = nodepin::merge(&g.pins, hosts, fresh, now_s(), via);
            g.pins.clone()
        };
        let body = serde_json::to_string(&pins).unwrap_or_default();
        if let Err(e) = self.secrets.big.set(keys::NODE_IPS, &Secret::new(body)) {
            log::warn!("node pins not saved: {e}");
        }
    }

    fn has_unpinned(&self) -> bool {
        let g = self.lock();
        Self::all_nodes(&g)
            .iter()
            .map(|n| n.server.to_ascii_lowercase())
            .any(|h| h.parse::<std::net::IpAddr>().is_err() && !g.pins.contains_key(&h))
    }

    /// Unpinned name hosts of enabled sources only (the fallback must not resolve names the
    /// user disabled).
    fn unpinned_hosts(&self) -> Vec<String> {
        let g = self.lock();
        let mut hs: Vec<String> = Self::all_nodes(&g)
            .iter()
            .map(|n| n.server.to_ascii_lowercase())
            .filter(|h| h.parse::<std::net::IpAddr>().is_err() && !g.pins.contains_key(h))
            .collect();
        hs.sort();
        hs.dedup();
        hs
    }

    /// Before connecting: every node name needs a pin. Waits for an in-flight pin run (the
    /// start-up background re-pin) instead of racing a second full DoH round, then resolves
    /// what is still missing through foreign DoH. If names remain unpinned, the disclosed
    /// domestic fallback applies per the user's policy — "ask" offers a one-time consent when
    /// the connect would otherwise be refused. Never a silent downgrade; node names only.
    fn ensure_pins(&self, epoch: u64) -> Result<(), String> {
        if !self.has_unpinned() {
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
            !Self::all_nodes(&g).iter().any(|n| {
                n.server.parse::<std::net::IpAddr>().is_ok() || g.pins.contains_key(&n.server.to_ascii_lowercase())
            })
        };
        let policy = self.lock().settings.node_dns_fallback.clone();
        match policy.as_str() {
            "allow" => {
                self.domestic_fallback();
                Ok(())
            }
            "never" => {
                if refused {
                    Err(nodepin::ALL_UNRESOLVED.into())
                } else {
                    Ok(())
                }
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
            self.lock().settings.node_dns_fallback = if allow { "allow" } else { "never" }.into();
            self.save_settings();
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
                if me.repin() {
                    me.reapply();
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
        let m = g.settings.sources.iter().find(|m| (m.is_own() && n.is_own()) || m.id == n.source)?;
        if let Some(why) = n.insecure_reason() {
            if n.is_own() || !m.allow_insecure {
                return Some(match why {
                    ofvpn_core::Insecure::SkipVerify => user_error::msg("LINE_INSECURE").into(),
                    ofvpn_core::Insecure::Plaintext => "这条线路没有加密（明文传输），已略过".into(),
                });
            }
        }
        if let ofvpn_core::NodeKind::Hysteria2 { certificate_sha256, public_key_sha256, .. } = &n.kind {
            if public_key_sha256.is_none() && certificate_sha256.is_some() && !core.supports_certificate_sha256() {
                return Some(user_error::msg("CORE_TOO_OLD").into());
            }
            if n.is_own() && public_key_sha256.is_none() && certificate_sha256.is_none() {
                return Some(user_error::msg("LINE_NO_PIN").into());
            }
        }
        None
    }

    /// Current global shortcut settings, without building a full application snapshot.
    pub fn hotkeys(&self) -> crate::hotkeys::Hotkeys {
        self.lock().settings.hotkeys.clone()
    }

    pub fn state(&self) -> AppState {
        let g = self.lock();
        let isp_has_password = g.isp_has_password;
        let has_upload_key = g.has_upload_key;
        let core =
            CoreVersion::parse(&g.settings.core_version).unwrap_or(CoreVersion { major: 1, minor: 14, patch: 4 });
        let (nodes, source_ids) = Self::all_nodes_with_source(&g);
        let cf_ips: Vec<Ipv4Addr> = g.settings.cf_ips.iter().filter_map(|c| c.ip.parse().ok()).collect();
        let ui_nodes: Vec<UiNode> = cfip::iter_expanded(&nodes, &g.settings.cf_selection(), &cf_ips)
            .map(|(n, copy)| {
                let gg = geo::lookup(&n.name);
                // Explicit tests measure this exact tag; history is per tag too (originals and
                // copies are compared side by side, so never mix their readings).
                let delay_test =
                    g.node_delays.get(&n.name).filter(|(epoch, node, _)| *epoch == g.gen && node == n.as_ref());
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
        let group_status = g
            .settings
            .routing
            .groups
            .iter()
            .map(|gr| {
                let pending = g.group_pending.get(&gr.id);
                let manual = gr.manual_member.clone();
                let blocked = gr.fail_closed && g.group_available.get(&gr.id).is_some_and(Vec::is_empty);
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
                let current = manual.clone().or_else(|| g.group_current.get(&gr.id).cloned()).or(first_if_fallback);
                let state = if blocked {
                    "blocked"
                } else if pending.is_some() {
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
                    current: if blocked { None } else { current },
                    state: state.into(),
                    pending_to: pending.map(|p| p.to.clone()),
                    from_ip: pending.and_then(|p| p.from_ip.clone()),
                    to_ip: pending.and_then(|p| p.to_ip.clone()),
                }
            })
            .collect();
        let mut settings = serde_json::to_value(&g.settings).unwrap_or(Value::Null);
        if let Some(o) = settings.as_object_mut() {
            for k in ["sources", "cfIps", "prevCfIps", "cfLines", "isp", "clipboardSeen", "profiles"] {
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
            cages: g
                .settings
                .cages
                .iter()
                .map(|c| {
                    let rt = g.cage_runtime.get(&c.id);
                    let tel = g.cage_telemetry.get(&c.id);
                    UiCage {
                        id: c.id.clone(),
                        port: g.settings.cage_ports.get(&c.id).copied(),
                        state: rt
                            .map(|r| r.state.as_str())
                            .filter(|s| !s.is_empty())
                            .unwrap_or(cages::STATE_BLOCKED)
                            .to_owned(),
                        reason_code: rt.map(|r| r.reason_code.clone()).unwrap_or_default(),
                        exit_ip: rt.and_then(|r| r.exit_ip.clone()),
                        pinned_ip: c.pinned_ip.map(|p| p.to_string()),
                        egress: rt.and_then(|r| r.egress.clone()),
                        checked_at: rt.and_then(|r| r.checked_at),
                        observed_hosts: tel.map_or(0, |t| t.hosts.len()),
                        unknown_hosts: tel.map_or(0, cages::CageTelemetryStore::unacked_unknown_count),
                    }
                })
                .collect(),
            link_offer: g.link_offer.as_ref().map(|(_, o)| o.clone()),
            dns_fallback_offer: g.dns_fallback_offer.clone(),
            update: g.update.clone(),
            conflict: g.conflict.clone(),
            corp_vpns: g.corp_vpns.clone(),
            ai_guard: aiguard::status_from_inner(&g),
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
        let cage_changed = {
            let mut g = self.lock();
            cages::ingest_connections(&mut g.cage_telemetry, &list, now)
        };
        if cage_changed {
            self.emit();
        }
        let mut out: Vec<UiConn> = list
            .iter()
            .map(|c| {
                let process = c.metadata.process_path.rsplit(['\\', '/']).next().unwrap_or_default().to_string();
                let host = c.host().to_string();
                let cage_id = ofvpn_core::intel::cage_from_chains(&c.chains);
                let intel = ofvpn_core::intel::classify(&host);
                UiConn {
                    id: c.id.clone(),
                    host,
                    dest: c.dest(),
                    network: c.metadata.network.clone(),
                    kind: c.metadata.kind.clone(),
                    process,
                    process_path: c.metadata.process_path.clone(),
                    // chains: [proxy, auto, node] — show the node first, the way the UI reads
                    chain: c.chains.iter().rev().cloned().collect::<Vec<_>>().join(" → "),
                    rule: if c.rule_payload.is_empty() {
                        c.rule.clone()
                    } else {
                        format!("{}:{}", c.rule, c.rule_payload)
                    },
                    up: c.upload,
                    down: c.download,
                    age: c.age_secs(now),
                    cage_id,
                    intel,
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
            Ok(Response::Logs { lines, path, truncated }) => {
                Ok(UiLog { lines: lines.into_iter().map(|l| redact_diagnostic_text(&l)).collect(), path, truncated })
            }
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

    /// 执行单次订阅请求（测试可注入替身，默认调用真实网络实现）；每次请求前均校验协议门控。
    fn run_sub_fetch(
        &self,
        url: &Secret,
        proxy: Option<&str>,
        allow_http: bool,
    ) -> ofvpn_core::error::Result<subscription::Fetched> {
        subscription::validate_subscription_url(url.expose(), allow_http)?;
        if let Some(f) = &self.sub_fetcher {
            f(url, proxy)
        } else {
            subscription::fetch_with_options(url, proxy, allow_http)
        }
    }

    /// 按当前持久化设置与代理状态拉取订阅：每次均重新检查 `allow_http_subscriptions`；
    /// 系统代理处于 `on`/`down` 时禁止回退直连，代理失败返回 `SUB_PROXY_UNAVAILABLE`。
    fn fetch_body(&self, own: bool, url: &str) -> Result<subscription::Fetched, UserError> {
        let (allow_http, proxy_url) = {
            let g = self.lock();
            let proxy = if matches!(g.conn.as_str(), "on" | "down") {
                g.applied
                    .as_ref()
                    .filter(|a| a.mode.system_proxy())
                    .map(|a| format!("http://127.0.0.1:{}", a.proxy_port))
            } else {
                None
            };
            (g.settings.allow_http_subscriptions, proxy)
        };
        subscription::validate_subscription_url(url, allow_http).map_err(|e| ue_sub(&e.to_string()))?;
        let u = if own {
            ofvpn_core::ofvpn_format::own_fetch_url(url).ok_or_else(|| code("SUB_URL_INCOMPLETE", "own url"))?
        } else {
            url.to_string()
        };
        if let Some(proxy) = proxy_url {
            return match self.run_sub_fetch(&Secret::new(u), Some(&proxy), allow_http) {
                Ok(f) => Ok(f),
                Err(ofvpn_core::error::Error::Invalid(msg)) => Err(ue_sub(&msg)),
                Err(ofvpn_core::error::Error::Http(msg)) if msg.starts_with("server returned HTTP ") => {
                    Err(ue_sub(&msg))
                }
                Err(e) => Err(code("SUB_PROXY_UNAVAILABLE", format!("subscription fetch via proxy failed: {e}"))),
            };
        }
        self.run_sub_fetch(&Secret::new(u), None, allow_http).map_err(|e| ue_sub(&e.to_string()))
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
        self.preview_with_options(input, own, false)
    }

    /// Parses without storing anything. When `inline_only` is true (e.g. local file import),
    /// content is always treated as inline text and never fetched as a remote URL.
    pub fn preview_with_options(&self, input: &str, own: bool, inline_only: bool) -> Preview {
        if input.len() > MAX_IMPORT {
            return preview_err("无法识别", code("IMPORT_TOO_LARGE", format!("preview {} bytes", input.len())));
        }
        let t = trim_import_input(input);
        if t.is_empty() {
            return Preview { format: "无法识别".into(), ..Default::default() };
        }
        let (allow_http, cache_epoch) = {
            let g = self.lock();
            (g.settings.allow_http_subscriptions, g.preview_cache_epoch)
        };
        let (is_http, is_url) = if inline_only {
            (false, false)
        } else {
            let is_https = !t.contains('\n') && starts_with_scheme_ci(t, "https://");
            let is_http = !t.contains('\n') && starts_with_scheme_ci(t, "http://");
            if is_http && !allow_http {
                return preview_err("订阅地址", code("SUB_URL_NOT_HTTPS", "http url"));
            }
            (is_http, is_https || (is_http && allow_http))
        };
        // Self sources are added as URLs; pasted content is a third-party import.
        if own && !is_url {
            return preview_err("订阅地址", code("OWN_NEEDS_URL", "self preview is not a url"));
        }
        let body = if is_url {
            match self.fetch_body(own, t) {
                Ok(f) => {
                    let body = f.body.clone();
                    let mut g = self.lock();
                    if g.preview_cache_epoch == cache_epoch && (!is_http || g.settings.allow_http_subscriptions) {
                        g.preview_cache = Some((t.to_string(), own, Instant::now(), f));
                    }
                    body
                }
                Err(e) => return preview_err("订阅地址", e),
            }
        } else {
            input.trim().to_string()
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
        self.import_with_options(input, own, name, false)
    }

    /// Imports a subscription with optional Clash rule migration into custom routing rules.
    pub fn import_with_options(
        &self,
        input: &str,
        own: bool,
        name: Option<String>,
        migrate_rules: bool,
    ) -> Result<Preview, UserError> {
        self.import_with_locale(input, own, name, migrate_rules, None)
    }

    /// Same as import_with_options; locale is the UI language at import time and decides the
    /// language of notes written on newly migrated rules. Existing stored notes are not changed.
    pub fn import_with_locale(
        &self,
        input: &str,
        own: bool,
        name: Option<String>,
        migrate_rules: bool,
        locale: Option<&str>,
    ) -> Result<Preview, UserError> {
        self.import_with_locale_and_options(input, own, name, migrate_rules, locale, false)
    }

    /// Same as [`Self::import_with_locale`]; when `inline_only` is true (e.g. local file import),
    /// content is never fetched as a remote URL or stored with `origin = "url"`.
    pub fn import_with_locale_and_options(
        &self,
        input: &str,
        own: bool,
        name: Option<String>,
        migrate_rules: bool,
        locale: Option<&str>,
        inline_only: bool,
    ) -> Result<Preview, UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        if input.len() > MAX_IMPORT {
            return Err(code("IMPORT_TOO_LARGE", format!("import {} bytes", input.len())));
        }
        let t = trim_import_input(input).to_string();
        if t.is_empty() {
            return Err(code("EMPTY_INPUT", "empty import"));
        }
        let is_url = if inline_only {
            false
        } else {
            let is_https = !t.contains('\n') && starts_with_scheme_ci(&t, "https://");
            let is_http = !t.contains('\n') && starts_with_scheme_ci(&t, "http://");
            let allow_http = self.lock().settings.allow_http_subscriptions;
            if is_http && !allow_http {
                return Err(code("SUB_URL_NOT_HTTPS", "http url"));
            }
            is_https || (is_http && allow_http)
        };
        if own && !is_url {
            return Err(code("OWN_NEEDS_URL", "self import is not a url"));
        }
        // Self sources are no longer a singleton: every import gets its own id, and the type
        // ("self"/"third") is stored on the source. Legacy `own` keeps its id for its URL/format.
        let id = loop {
            let candidate = format!("s{}", hex::encode(rand::random::<[u8; 4]>()));
            if self.lock().settings.source(&candidate).is_none() {
                break candidate;
            }
        };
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
            (input.trim().to_string(), None)
        };
        let (fmt, mut r) = subscription::parse_any(&body).map_err(|e| ue_sub(&e.to_string()))?;
        if r.nodes.is_empty() {
            return Err(code("NO_USABLE_LINES", format!("import skipped {}", r.skipped.len())));
        }
        let mut preview = build_preview(Some(fmt), &r, is_url);
        let imported_rules = if migrate_rules { std::mem::take(&mut r.rules) } else { Vec::new() };
        let imported_geosite = if migrate_rules { std::mem::take(&mut r.geosite_categories) } else { Vec::new() };
        let mut changes = Vec::new();
        if is_url {
            changes.push(self.stage_source_change(false, key_url(&id), Some(Secret::new(t.clone())))?);
        }
        changes.push(self.stage_source_change(true, key_body(&id), Some(Secret::new(body)))?);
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
            tag_aliases: BTreeMap::new(),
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
        let sub_name = meta.name.clone();
        self.commit_source_changes(&[&id], &changes, |g| {
            g.settings.upsert_source(meta);
            let full_names = g.install_subscription(&id, r);
            if migrate_rules && (!imported_rules.is_empty() || !imported_geosite.is_empty()) {
                let mut exact_groups: HashMap<String, String> = HashMap::new();
                let mut lower_groups: HashMap<String, String> = HashMap::new();
                for grp in &g.settings.routing.groups {
                    if grp.source_subscription.as_deref() == Some(id.as_str()) {
                        let target = full_names.get(&grp.id).unwrap_or(&grp.name);
                        exact_groups.insert(target.clone(), grp.id.clone());
                        lower_groups.entry(target.to_ascii_lowercase()).or_insert_with(|| grp.id.clone());
                    }
                }
                let kind_disc = |k: ofvpn_core::rules::RuleKind| -> u8 {
                    match k {
                        ofvpn_core::rules::RuleKind::Domain => 0,
                        ofvpn_core::rules::RuleKind::DomainSuffix => 1,
                        ofvpn_core::rules::RuleKind::DomainKeyword => 2,
                        ofvpn_core::rules::RuleKind::IpCidr => 3,
                        ofvpn_core::rules::RuleKind::ProcessName => 4,
                        ofvpn_core::rules::RuleKind::ProcessPath => 5,
                    }
                };
                let key_of = |k: ofvpn_core::rules::RuleKind, v: &str| -> (u8, String) {
                    let norm_v = if k == ofvpn_core::rules::RuleKind::ProcessName {
                        v.to_ascii_lowercase()
                    } else {
                        v.to_string()
                    };
                    (kind_disc(k), norm_v)
                };
                let mut existing_keys: HashSet<(u8, String)> =
                    g.settings.routing.rules.iter().map(|rule| key_of(rule.kind, &rule.value)).collect();
                let mut existing_ids: HashSet<String> =
                    g.settings.routing.rules.iter().map(|rule| rule.id.clone()).collect();
                let mut migrated = 0usize;
                let mut deduped = 0usize;
                let mut truncated = 0usize;
                let english = match locale {
                    Some("en") => true,
                    Some("zh-CN") => false,
                    _ => g.settings.language == "en",
                };
                let note = if english { format!("Imported from {sub_name}") } else { format!("导入自 {sub_name}") };
                let mut candidate_routing = g.settings.routing.clone();
                for ir in imported_rules {
                    let key = key_of(ir.kind, &ir.value);
                    if existing_keys.contains(&key) {
                        deduped += 1;
                        continue;
                    }
                    if candidate_routing.rules.len() >= ofvpn_core::rules::MAX_RULES {
                        truncated += 1;
                        continue;
                    }
                    let group = if ir.action == ofvpn_core::rules::RuleAction::Proxy {
                        ir.target.as_deref().and_then(|target| {
                            exact_groups.get(target).or_else(|| lower_groups.get(&target.to_ascii_lowercase())).cloned()
                        })
                    } else {
                        None
                    };
                    let rule_id = loop {
                        let cand = format!("clash-r-{}", hex::encode(rand::random::<[u8; 4]>()));
                        if existing_ids.insert(cand.clone()) {
                            break cand;
                        }
                    };
                    let candidate = ofvpn_core::rules::UserRule {
                        id: rule_id,
                        kind: ir.kind,
                        value: ir.value,
                        action: ir.action,
                        group,
                        enabled: true,
                        note: note.clone(),
                    };
                    if let Ok(norm) = ofvpn_core::rules::normalize(&candidate) {
                        existing_keys.insert(key);
                        candidate_routing.rules.push(norm);
                        migrated += 1;
                    }
                }
                for geo in imported_geosite {
                    if geo.id == "cn" {
                        let want = match geo.action {
                            ofvpn_core::rules::RuleAction::Direct => true,
                            ofvpn_core::rules::RuleAction::Proxy => false,
                            ofvpn_core::rules::RuleAction::Reject => {
                                deduped += 1;
                                continue;
                            }
                        };
                        if candidate_routing.cn_direct == want {
                            deduped += 1;
                        } else {
                            candidate_routing.cn_direct = want;
                            migrated += 1;
                        }
                        continue;
                    }
                    if candidate_routing.rule_sets.iter().any(|c| c.id == geo.id) {
                        // Keep a category the user already configured.
                        deduped += 1;
                        continue;
                    }
                    let group = if geo.action == ofvpn_core::rules::RuleAction::Proxy {
                        geo.target.as_deref().and_then(|target| {
                            exact_groups.get(target).or_else(|| lower_groups.get(&target.to_ascii_lowercase())).cloned()
                        })
                    } else {
                        None
                    };
                    candidate_routing.rule_sets.push(ofvpn_core::rules::CuratedRuleSet {
                        id: geo.id,
                        enabled: true,
                        action: geo.action,
                        group,
                    });
                    migrated += 1;
                }
                if let Ok(validated) = ofvpn_core::rules::validate(&candidate_routing) {
                    g.settings.routing = validated;
                    preview.migrated_rules = migrated;
                    preview.deduped_rules = deduped;
                    preview.truncated_rules += truncated;
                }
            }
            if is_url {
                g.masked.insert(id.clone(), mask_url(&t));
            }
        })?;
        self.repin();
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
        let ids: Vec<String> = {
            let g = self.lock();
            let now = now_s();
            g.settings
                .sources
                .iter()
                .filter(|m| {
                    if !background {
                        return m.origin == "url" && id.as_ref().is_none_or(|x| x == &m.id);
                    }
                    // Select each due source under data_ops. A failed refresh
                    // leaves its own timestamp stale, never its neighbours'.
                    m.enabled
                        && m.last_error.as_deref() != Some(RESTORED_WITHOUT_CONTENT)
                        && crate::settings::subscription_auto_refresh_due(
                            [(m.origin.as_str(), m.updated_at)],
                            &g.settings.sub_refresh_interval,
                            now,
                        )
                })
                .map(|m| m.id.clone())
                .collect()
        };
        let mut errors: Vec<UserError> = Vec::new();
        let mut any_updated = false;
        for sid in ids {
            match self.refresh_one(&sid) {
                Ok(()) => any_updated = true,
                Err(e) => {
                    if background {
                        log::warn!("background refresh skipped for {sid}: {}", e.code);
                    } else {
                        {
                            let mut g = self.lock();
                            if let Some(m) = g.settings.source_mut(&sid) {
                                // Restored placeholders must remain excluded from auto refresh and export.
                                if m.last_error.as_deref() != Some(RESTORED_WITHOUT_CONTENT) {
                                    m.last_error = Some(e.msg.clone());
                                }
                            }
                            errors.push(e);
                        }
                        self.save_settings();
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

    // Called under data_ops. Commit the cache and its metadata together, as for a source edit.
    fn refresh_one(&self, id: &str) -> Result<(), UserError> {
        let url = self
            .secrets
            .small
            .get(&key_url(id))
            .map_err(|_| code("SECRET_STORE", "refresh URL read failed"))?
            .ok_or_else(|| code("NO_SUB_URL", "refresh URL missing"))?;
        let mut m = self.lock().settings.source(id).cloned().ok_or_else(|| code("NO_SUCH_SUB", "no source"))?;
        let f = self.fetch_body(m.is_own(), url.expose())?;
        if id == OWN {
            self.reject_own_body(&f.body)?;
        }
        let (fmt, r) = subscription::parse_any(&f.body).map_err(|e| ue_sub(&e.to_string()))?;
        if r.nodes.is_empty() {
            return Err(code("REFRESH_KEPT_OLD", "refresh produced no lines"));
        }
        let change = self.stage_source_change(true, key_body(id), Some(Secret::new(f.body)))?;
        m.format = fmt_key(fmt).into();
        m.node_count = r.nodes.len();
        m.skipped = r.skipped.len();
        m.skipped_labels = uniq_labels(&r.skipped);
        m.updated_at = Some(now_s());
        m.userinfo = f.userinfo.or(m.userinfo);
        m.last_error = None;
        self.commit_source_edit(id, m, Some(r), &[change], None)
    }

    pub fn remove_source(&self, id: &str) -> Result<(), UserError> {
        if id == crate::manual::MANUAL_SOURCE {
            return Err(code("CANNOT_CHANGE", "手动节点请在线路列表中删除"));
        }
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        self.remove_sources(&[id])
    }

    // The caller holds data_ops. Read every affected entry before the first
    // delete so clearing several self-hosted sources is a single transaction.
    fn remove_sources(&self, ids: &[&str]) -> Result<(), UserError> {
        let mut changes = Vec::new();
        for id in ids {
            for (big, key) in [(false, key_url(id)), (true, key_body(id))] {
                let change = self.stage_source_change(big, key, None)?;
                if change.before.is_some() {
                    changes.push(change);
                }
            }
        }
        self.commit_source_changes(ids, &changes, |g| {
            for id in ids {
                g.forget_subscription(id);
            }
            g.prune_favorites();
        })?;
        self.after_sources_changed();
        Ok(())
    }

    fn manual_err(msg: impl Into<String>) -> UserError {
        let msg = msg.into();
        // Keep detail generic so node secrets or raw links can never enter logs.
        logged(UserError { code: "MANUAL_NODE_INVALID", msg, detail: "manual node validation".into() })
    }

    fn manual_nodes(&self) -> Result<ManualNodes, UserError> {
        let body = self
            .secrets
            .big
            .get(&key_body(crate::manual::MANUAL_SOURCE))
            .map_err(|_| Self::manual_err("无法读取手动节点，请稍后重试"))?;
        let nodes = match &body {
            Some(value) => crate::manual::decode_manual(value.expose()).map_err(Self::manual_err)?,
            None => Vec::new(),
        };
        let g = self.lock();
        let meta = g.settings.source(crate::manual::MANUAL_SOURCE);
        if nodes.is_empty()
            && (meta.is_some_and(|m| m.node_count > 0)
                || g.parsed.get(crate::manual::MANUAL_SOURCE).is_some_and(|ns| !ns.is_empty()))
        {
            return Err(Self::manual_err("手动节点数据缺失，未覆盖已有设置"));
        }
        let tags: Vec<_> = nodes
            .iter()
            .map(|node| meta.and_then(|m| m.tag_aliases.get(&node.name)).unwrap_or(&node.name).clone())
            .collect();
        if tags.iter().collect::<HashSet<_>>().len() != tags.len() {
            return Err(Self::manual_err("手动节点名称冲突，未覆盖已有设置"));
        }
        Ok(ManualNodes { body, nodes, tags })
    }

    /// The index is in the unmodified body. Append at len, replace in place, or remove
    /// with None. Publish the new node list only once the body and settings both persist.
    fn store_manual(&self, list: ManualNodes, index: usize, replacement: Option<Node>) -> Result<String, UserError> {
        use crate::manual::MANUAL_SOURCE;
        let deleting = replacement.is_none();
        let mut nodes = list.nodes.clone();
        if let Some(node) = replacement {
            if nodes.iter().enumerate().any(|(i, n)| i != index && n.name == node.name) {
                return Err(Self::manual_err("已有同名手动节点"));
            }
            if matches!(node.name.as_str(), "." | "..") || ofvpn_core::singbox::is_reserved_node_tag(&node.name) {
                return Err(Self::manual_err("名称与内置线路冲突，请换一个名称"));
            }
            if index == nodes.len() {
                nodes.push(node);
            } else {
                nodes[index] = node;
            }
        } else {
            nodes.remove(index);
        }
        if nodes.len() > crate::manual::MAX_MANUAL {
            return Err(Self::manual_err("手动节点最多 200 个"));
        }
        let after = if nodes.is_empty() {
            None
        } else {
            let body = crate::manual::encode_manual(&nodes);
            if body.len() > MAX_IMPORT {
                return Err(Self::manual_err("手动节点数据超过备份大小限制"));
            }
            Some(Secret::new(body))
        };
        // data_ops serializes edits to the body. Keep inner from snapshot through
        // publication as well, including while the two writes can still roll back.
        let mut g = self.lock();
        let mut settings = g.settings.clone();
        let mut used = g.reserved_node_tags(MANUAL_SOURCE);
        let new_index = |old: usize| {
            if deleting && old == index {
                None
            } else {
                Some(old - usize::from(deleting && old > index))
            }
        };
        if nodes.is_empty() {
            if settings.isp.enabled && settings.isp.scope == "sources" && settings.isp.entry_sources == [MANUAL_SOURCE]
            {
                return Err(Self::manual_err("请先修改固定出口的入口来源"));
            }
            settings.isp.entry_sources.retain(|s| s != MANUAL_SOURCE);
            settings.sources.retain(|m| m.id != MANUAL_SOURCE);
            for profile in &mut settings.profiles {
                profile.sources.retain(|s| s != MANUAL_SOURCE);
            }
        } else {
            if settings.source(MANUAL_SOURCE).is_none() {
                settings.upsert_source(SourceMeta {
                    id: MANUAL_SOURCE.into(),
                    name: "手动节点".into(),
                    kind: "third".into(),
                    origin: "inline".into(),
                    in_auto: true,
                    ..SourceMeta::default()
                });
            }
            let meta = settings.source_mut(MANUAL_SOURCE).unwrap();
            if meta.node_count == 0 && list.body.is_none() && meta.last_error.is_some() {
                // A settings-only restore has no manual nodes to enable until the first add.
                meta.enabled = true;
            }
            meta.node_count = nodes.len();
            meta.last_error = None;
            meta.updated_at = Some(now_s());
            // Reserve every surviving identity first, including names with literal suffixes.
            // An earlier renamed row must not take a later row's tag.
            meta.tag_aliases.clear();
            for (i, old) in list.nodes.iter().enumerate() {
                if new_index(i).is_some_and(|j| nodes[j].name == old.name) {
                    meta.tag_aliases.insert(old.name.clone(), list.tags[i].clone());
                }
            }
            meta.assign_tags(&mut nodes, &mut used);
        }

        let mut changes = HashMap::new();
        let mut old_nodes = list.nodes;
        for (i, old) in old_nodes.iter_mut().enumerate() {
            old.name.clone_from(&list.tags[i]);
            let next = new_index(i).map(|j| &nodes[j]);
            if next.is_none_or(|n| n.name != old.name) {
                changes.insert(old.name.clone(), next.map(|n| n.name.clone()));
            }
            if let Some(key) = old.hy2_bandwidth_key() {
                let new_key =
                    next.filter(|n| n.server == old.server && n.port == old.port).and_then(Node::hy2_bandwidth_key);
                if new_key.as_ref() != Some(&key) {
                    if let (Some(limit), Some(new_key)) = (settings.hy2_bandwidth.remove(&key), new_key) {
                        settings.hy2_bandwidth.insert(new_key, limit);
                    }
                }
            }
        }
        // The selected line, an exit or a group can point at an optimized copy.
        // Only rewrite copies actually generated from these nodes, never another literal tag.
        if !changes.is_empty() {
            let ips: Vec<Ipv4Addr> = settings.cf_ips.iter().filter_map(|ip| ip.ip.parse().ok()).collect();
            for (copy, origin) in cfip::iter_expanded(&old_nodes, &settings.cf_selection(), &ips) {
                let Some((_, base)) = origin else { continue };
                if used.contains(&copy.name) || list.tags.contains(&copy.name) {
                    continue;
                }
                if let (Some(next), Some(suffix)) = (changes.get(base), copy.name.strip_prefix(base)) {
                    changes.insert(copy.name.clone(), next.as_ref().map(|tag| format!("{tag}{suffix}")));
                }
            }
            settings.update_node_refs(&changes).map_err(Self::manual_err)?;
        }
        let change = SecretChange { key: key_body(MANUAL_SOURCE), big: true, before: list.body, after };
        if self.write_secret_change(&change, false).is_err()
            || settings.save(&self.paths.config_dir.join("settings.json")).is_err()
        {
            let msg = if self.write_secret_change(&change, true).is_ok() {
                "无法保存手动节点，已保留原来的数据"
            } else {
                "无法保存或还原手动节点，请检查本机存储"
            };
            return Err(Self::manual_err(msg));
        }
        let assigned = if deleting { String::new() } else { nodes[index].name.clone() };
        let need_pins = {
            let before = Self::node_hosts(&g);
            g.settings = settings;
            if nodes.is_empty() {
                g.parsed.remove(MANUAL_SOURCE);
            } else {
                g.parsed.insert(MANUAL_SOURCE.into(), nodes);
            }
            g.group_current.retain(|_, tag| !changes.contains_key(tag));
            g.group_available.retain(|_, members| !members.iter().any(|m| changes.contains_key(m)));
            g.node_delays.retain(|tag, _| !changes.contains_key(tag));
            g.node_exit_ips.retain(|tag, _| !changes.contains_key(tag));
            Self::node_hosts(&g) != before
        };
        drop(g);
        if need_pins {
            self.repin();
        }
        self.after_sources_changed();
        Ok(assigned)
    }

    /// Add one manual node from a share link or a structured node. Returns the assigned runtime tag.
    pub fn add_manual_node(&self, link: Option<String>, node: Option<Value>) -> Result<String, UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let mut parsed = if let Some(link) = link.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            crate::manual::parse_single_share_link(link).map_err(Self::manual_err)?
        } else if let Some(node) = node {
            serde_json::from_value::<Node>(node).map_err(|_| Self::manual_err("节点参数无效"))?
        } else {
            return Err(Self::manual_err("请粘贴分享链接或填写节点"));
        };
        if parsed.name.trim().is_empty() && !parsed.server.trim().is_empty() && parsed.port != 0 {
            parsed.name = format!("{}:{}", parsed.server.trim(), parsed.port);
        }
        let node = crate::manual::normalize_node(parsed).map_err(Self::manual_err)?;
        let list = self.manual_nodes()?;
        let index = list.nodes.len();
        self.store_manual(list, index, Some(node))
    }

    pub fn get_manual_node(&self, name: &str) -> Result<Value, UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let list = self.manual_nodes()?;
        let idx = list.index(name)?;
        serde_json::to_value(&list.nodes[idx]).map_err(|_| Self::manual_err("节点参数无效"))
    }

    pub fn update_manual_node(&self, name: &str, node: Value) -> Result<String, UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let next = serde_json::from_value::<Node>(node).map_err(|_| Self::manual_err("节点参数无效"))?;
        let next = crate::manual::normalize_node(next).map_err(Self::manual_err)?;
        let list = self.manual_nodes()?;
        let index = list.index(name)?;
        self.store_manual(list, index, Some(next))
    }

    pub fn delete_manual_node(&self, name: &str) -> Result<(), UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let list = self.manual_nodes()?;
        let index = list.index(name)?;
        self.store_manual(list, index, None)?;
        Ok(())
    }

    pub fn duplicate_manual_node(&self, name: &str) -> Result<String, UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let found = {
            let g = self.lock();
            g.parsed.values().flatten().find(|n| n.name == name).cloned()
        };
        let mut node = found.ok_or_else(|| Self::manual_err("线路不存在"))?;
        let list = self.manual_nodes()?;
        node.name = crate::manual::make_duplicate_name(&node.name, &list.nodes);
        let node = crate::manual::normalize_node(node).map_err(Self::manual_err)?;
        let index = list.nodes.len();
        self.store_manual(list, index, Some(node))
    }

    /// Patch keys: name, enabled, auto, allowInsecure (the last two: third-party only),
    /// and either url or body according to the source's existing origin.
    pub fn set_source(&self, id: &str, patch: &Value) -> Result<(), UserError> {
        if id == crate::manual::MANUAL_SOURCE
            && patch.as_object().is_some_and(|o| o.contains_key("body") || o.contains_key("url"))
        {
            return Err(code("CANNOT_CHANGE", "手动节点请在线路列表中编辑"));
        }
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        // Stage switches too: validation, fetching or writing the replacement can still fail.
        let mut m = self.lock().settings.source(id).cloned().ok_or_else(|| code("NO_SUCH_SUB", "no source"))?;
        let mut content = None;
        let obj = patch.as_object().ok_or_else(|| code("CANNOT_CHANGE", "patch not object"))?;
        for (k, v) in obj {
            match (k.as_str(), v) {
                ("name", Value::String(s)) if !s.trim().is_empty() => m.name = s.trim().chars().take(40).collect(),
                ("enabled", Value::Bool(b)) => m.enabled = *b,
                ("auto", Value::Bool(b)) if !m.is_own() => m.in_auto = *b,
                ("allowInsecure", Value::Bool(b)) if !m.is_own() => m.allow_insecure = *b,
                ("url", Value::String(s)) if m.origin == "url" => content = Some(s),
                ("body", Value::String(s)) if m.origin == "inline" => content = Some(s),
                _ => return Err(code("CANNOT_CHANGE", k.clone())),
            }
        }
        let mut changes = Vec::new();
        let report = content.map(|input| self.prepare_source_edit(&mut m, input, &mut changes)).transpose()?;
        self.commit_source_edit(id, m, report, &changes, obj.get("url").and_then(Value::as_str))?;
        if content.is_some() {
            log::info!("source {id} content replaced");
            self.repin();
        }
        self.after_sources_changed();
        Ok(())
    }

    fn stage_source_change(&self, big: bool, key: String, after: Option<Secret>) -> Result<SecretChange, UserError> {
        let store = if big { &self.secrets.big } else { &self.secrets.small };
        let before = store.get(&key).map_err(|_| code("SECRET_STORE", "source storage read failed"))?;
        Ok(SecretChange { big, key, before, after })
    }

    fn commit_source_edit(
        &self,
        id: &str,
        m: SourceMeta,
        report: Option<ParseReport>,
        changes: &[SecretChange],
        new_url: Option<&str>,
    ) -> Result<(), UserError> {
        let replaced = [id];
        self.commit_source_changes(if report.is_some() { &replaced } else { &[] }, changes, |g| {
            g.settings.upsert_source(m);
            if let Some(r) = report {
                g.install_subscription(id, r);
            }
            if let Some(url) = new_url {
                g.masked.insert(id.to_owned(), mask_url(trim_import_input(url)));
            }
        })
    }

    // Hold inner through the settings commit. Move only the node lists being
    // replaced or removed so rollback does not need to clone their contents.
    fn commit_source_changes(
        &self,
        replaced: &[&str],
        changes: &[SecretChange],
        apply: impl FnOnce(&mut Inner),
    ) -> Result<(), UserError> {
        let rollback = |written: &[SecretChange]| {
            // A store can fail after changing its value. Include the failing write in the rollback.
            let failed = written.iter().rev().filter(|c| self.write_secret_change(c, true).is_err()).count();
            code("SECRET_STORE", format!("source update failed; rollback failures: {failed}"))
        };
        let mut g = self.lock();
        for (i, change) in changes.iter().enumerate() {
            if self.write_secret_change(change, false).is_err() {
                return Err(rollback(&changes[..=i]));
            }
        }
        let previous = g.settings.clone();
        let old_content = (!replaced.is_empty()).then(|| {
            let nodes: Vec<_> = replaced.iter().filter_map(|id| g.parsed.remove_entry(*id)).collect();
            (nodes, g.masked.clone(), g.group_current.clone(), g.group_available.clone())
        });
        apply(&mut g);
        if g.settings.save(&self.paths.config_dir.join("settings.json")).is_err() {
            g.settings = previous;
            if let Some((nodes, masked, current, available)) = old_content {
                for id in replaced {
                    g.parsed.remove(*id);
                }
                g.parsed.extend(nodes);
                g.masked = masked;
                g.group_current = current;
                g.group_available = available;
            }
            return Err(rollback(changes));
        }
        Ok(())
    }

    fn prepare_source_edit(
        &self,
        m: &mut SourceMeta,
        input: &str,
        changes: &mut Vec<SecretChange>,
    ) -> Result<ParseReport, UserError> {
        let id = &m.id;
        let own = id == OWN || m.is_own();
        let is_url = m.origin == "url";
        let trimmed = trim_import_input(input);
        if trimmed.is_empty() {
            return Err(code("EMPTY_INPUT", "edit source"));
        }
        // Match preview and import: normalize URLs, but keep a nonempty inline body's BOM.
        let t = if is_url { trimmed } else { input.trim() };
        if t.len() > MAX_IMPORT {
            return Err(code("IMPORT_TOO_LARGE", format!("edit {} bytes", t.len())));
        }
        if is_url {
            let allow_http = self.lock().settings.allow_http_subscriptions;
            subscription::validate_subscription_url(t, allow_http).map_err(|e| ue_sub(&e.to_string()))?;
            // Credential Manager entries are capped; a longer "URL" is a paste of the whole body.
            if t.len() > 2560 {
                return Err(code("SUB_URL_INCOMPLETE", "edit url too long"));
            }
        }
        let (body, userinfo) = if is_url {
            let f = self.fetch_body(own, t)?;
            (f.body, f.userinfo)
        } else {
            (t.to_owned(), None)
        };
        if id == OWN {
            self.reject_own_body(&body)?;
        }
        let (fmt, r) = subscription::parse_any(&body).map_err(|e| ue_sub(&e.to_string()))?;
        if r.nodes.is_empty() {
            return Err(code("NO_USABLE_LINES", format!("edit skipped {}", r.skipped.len())));
        }
        if is_url {
            changes.push(self.stage_source_change(false, key_url(id), Some(Secret::new(t.to_owned())))?);
        }
        changes.push(self.stage_source_change(true, key_body(id), Some(Secret::new(body)))?);
        m.format = fmt_key(fmt).into();
        m.updated_at = Some(now_s());
        m.node_count = r.nodes.len();
        m.skipped = r.skipped.len();
        m.skipped_labels = uniq_labels(&r.skipped);
        m.userinfo = userinfo;
        m.last_error = None;
        Ok(r)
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

    fn prepare_sources_changed(&self) {
        // Latency samples are keyed by node name. Without this, every subscription refresh left
        // the old names in memory forever (a refresh that renames the nodes leaked one entry per
        // node, for the life of the process).
        let mut g = self.lock();
        g.sources_rev += 1;
        let live: std::collections::BTreeSet<String> = g.parsed.values().flatten().map(|n| n.name.clone()).collect();
        g.delays.retain(|k, _| live.contains(k));
        let available = Self::expanded_nodes(&g);
        if !available.is_empty()
            && g.settings.selected.as_ref().is_some_and(|id| !available.iter().any(|n| &n.name == id))
        {
            g.settings.selected = None;
        }
        // 节点池变更可能令策略组待确认切换失效，立即作废避免 reapply 窗口期误点击。
        g.group_pending.clear();
        g.group_fails.clear();
        g.group_dead.clear();
    }

    fn sources_changed(&self, reload: Reload) {
        self.prepare_sources_changed();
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
        drop(g);
        self.save_settings();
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
        self.apply_settings_update(|_, _| Ok(Some(patch.clone())))
    }

    /// Flips `settings.routing.cnDirect` atomically under `data_ops` against live settings,
    /// preserving any concurrent updates to rules, policy groups, and rule sets.
    /// Ignore queued tray actions if the switches have since become disabled.
    pub fn set_cn_direct(&self, on: bool) -> Result<(), UserError> {
        self.apply_settings_update(|cur, connecting| {
            if connecting || cur.routing.cn_direct == on {
                return Ok(None);
            }
            let mut routing = serde_json::to_value(&cur.routing).map_err(|e| ue(&e.to_string()))?;
            routing["cnDirect"] = json!(on);
            Ok(Some(json!({ "routing": routing })))
        })
    }

    /// Switches `settings.traffic.mode` atomically under `data_ops` against live settings.
    /// No-op while connecting or when the mode is invalid, already active, or incompatible with live `allowLan`.
    pub fn set_traffic_mode(&self, mode: &str) -> Result<(), UserError> {
        let Some(target) = ofvpn_core::traffic::Mode::parse(mode) else {
            return Ok(());
        };
        self.apply_settings_update(|cur, connecting| {
            if connecting
                || cur.traffic.mode == target
                || (target == ofvpn_core::traffic::Mode::Tun && cur.traffic.allow_lan)
            {
                return Ok(None);
            }
            Ok(Some(json!({ "traffic": { "mode": mode } })))
        })
    }

    fn apply_settings_update(
        &self,
        make_patch: impl FnOnce(&Settings, bool) -> Result<Option<Value>, UserError>,
    ) -> Result<(), UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let (old, new) = {
            let mut g = self.lock();
            let Some(patch) = make_patch(&g.settings, g.conn == "connecting")? else {
                return Ok(());
            };
            let new = g.settings.patched(&patch).map_err(|e| ue(&e))?;
            let old = g.settings.clone();
            if old.autostart != new.autostart {
                platform::set_autostart(new.autostart).map_err(|e| ue(&e))?;
            }
            if old.routing != new.routing {
                // 策略组编辑或删除后，立即清理待确认弹窗与失效计数，并移除被删/成员已变更组的运行时快照。
                g.group_pending.clear();
                g.group_fails.clear();
                g.group_dead.clear();
                let old_groups: HashMap<&str, &ofvpn_core::rules::PolicyGroup> =
                    old.routing.groups.iter().map(|gr| (gr.id.as_str(), gr)).collect();
                let keep_ids: HashSet<&str> = new
                    .routing
                    .groups
                    .iter()
                    .filter(|gr| {
                        old_groups.get(gr.id.as_str()).is_some_and(|prev| {
                            prev.kind == gr.kind
                                && prev.fail_closed == gr.fail_closed
                                && prev.manual_member == gr.manual_member
                                && prev.members == gr.members
                        })
                    })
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
            if old.allow_http_subscriptions != new.allow_http_subscriptions {
                g.invalidate_preview_cache();
            }
            g.settings = new.clone();
            (old, new)
        };
        self.save_settings();
        if old.cages != new.cages {
            // 重新钉定 / 换出口：立刻把这个笼封死并切断它的连接，别让它在最多 20 秒的探活间隔里
            // 继续用旧出口；同时叫醒探活线程。
            let reseal: Vec<String> = new
                .cages
                .iter()
                .filter_map(|c| {
                    let before = old.cages.iter().find(|o| o.id == c.id)?;
                    (before.pinned_ip != c.pinned_ip || before.egress != c.egress).then(|| c.id.clone())
                })
                .collect();
            let clash = {
                let mut g = self.lock();
                g.cage_telemetry.retain(|id, _| new.cages.iter().any(|c| c.id == *id));
                g.cage_kick = true;
                g.clash.clone()
            };
            self.cage_wake.notify_all();
            if let Some(clash) = clash {
                if !reseal.is_empty() {
                    // clash_api 调用不能在 data_ops 里做：交给一条不带任何锁的线程。
                    let me = self.clone();
                    std::thread::spawn(move || {
                        for id in reseal {
                            cages::reseal(&me, &clash, &id);
                        }
                    });
                }
            }
        }
        let reapply = old.core_version != new.core_version
            || old.cf_mode != new.cf_mode
            || old.cf_names != new.cf_names
            || old.routing != new.routing
            || old.traffic != new.traffic
            || old.dns != new.dns
            || old.cages != new.cages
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
        {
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
        }
        self.save_settings();
        self.emit();
        Ok(())
    }

    /// Switches to a profile, including its subscriptions, line, rules, takeover and DNS.
    /// Reuse the live core when its only change is the primary selector.
    pub fn apply_profile(&self, id: &str) -> Result<(), UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        {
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
            if g.settings.ai_guard.enabled && !g.settings.dns.hijack {
                g.settings.dns.hijack = true;
            }
            // the saved line may live in a subscription this profile does not enable: fall back to
            // 自动 instead of handing the generator a tag that does not exist. When nothing has been
            // fetched yet the node list is empty, and the saved choice is kept as-is.
            if let Some(sel) = g.settings.selected.clone() {
                let names: Vec<String> = Self::expanded_nodes(&g).into_iter().map(|n| n.name).collect();
                if !names.is_empty() && !names.contains(&sel) {
                    g.settings.selected = None;
                }
            }
        }
        self.save_settings();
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
                matches!(g.conn.as_str(), "on" | "down").then_some(g.gen)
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
        {
            let mut g = self.lock();
            g.settings.profile_mut(id).ok_or_else(|| code("NO_SUCH_PROFILE", "no profile"))?.name = name;
        }
        self.save_settings();
        self.emit();
        Ok(())
    }

    pub fn delete_profile(&self, id: &str) -> Result<(), UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        {
            let mut g = self.lock();
            let before = g.settings.profiles.len();
            g.settings.profiles.retain(|p| p.id != id);
            if g.settings.profiles.len() == before {
                return Err(code("NO_SUCH_PROFILE", "no profile"));
            }
        }
        self.save_settings();
        self.emit();
        Ok(())
    }

    /// 判断节点是否符合当前链式代理的前置入口约束（不与出口节点重合且属于允许的入口来源范围）。
    fn node_in_isp_entry(isp: &IspSettings, node: &Node, source_ids: &HashMap<String, String>) -> bool {
        if !isp.enabled {
            return true;
        }
        if isp.exit_kind == "node" && isp.exit_node.as_deref() == Some(node.name.as_str()) {
            return false;
        }
        match isp.scope.as_str() {
            "all" => true,
            "sources" => {
                let base = node.name.split_once("-优选").map(|(b, _)| b).unwrap_or(node.name.as_str());
                let sid = source_ids
                    .get(&node.name)
                    .or_else(|| source_ids.get(base))
                    .map(String::as_str)
                    .unwrap_or(node.source.as_str());
                isp.entry_sources.iter().any(|s| s == sid)
            }
            _ => node.is_own(),
        }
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
        isp.entry_sources =
            isp.entry_sources.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();

        if isp.enabled {
            let g = self.lock();
            if isp.exit_kind == "server" {
                if !["socks", "http"].contains(&isp.protocol.as_str()) || isp.server.trim().is_empty() || isp.port == 0
                {
                    return Err(code("ISP_INPUT", "isp input"));
                }
            } else {
                let exit_tag =
                    isp.exit_node.as_deref().ok_or_else(|| code("ISP_EXIT_NODE_MISSING", "missing exit node"))?;
                let nodes = Self::expanded_nodes(&g);
                if !nodes.iter().any(|n| n.name == exit_tag) {
                    return Err(logged(UserError {
                        code: "ISP_EXIT_NODE_UNAVAILABLE",
                        msg: format!("所选出口线路「{exit_tag}」不存在或所属订阅已停用"),
                        detail: "exit node missing".into(),
                    }));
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
                    let valid_src =
                        isp.entry_sources.iter().any(|id| g.settings.sources.iter().any(|m| m.enabled && m.id == *id));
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
                let _ = self.secrets.small.delete(keys::ISP_PASSWORD);
                Some(false)
            }
            Some(p) => {
                self.secrets.small.set(keys::ISP_PASSWORD, &Secret::new(p)).map_err(|e| ue(&e.to_string()))?;
                Some(true)
            }
            None => None,
        };
        {
            let mut g = self.lock();
            if let Some(has) = isp_has_password {
                g.isp_has_password = has;
            }
            g.settings.isp =
                IspSettings { server: isp.server.trim().into(), username: isp.username.trim().into(), ..isp };
            // 若当前手动选中的线路被新链式代理的入口范围排除（或与出口节点冲突），自动回退避免重应用报错失败。
            if g.settings.isp.enabled {
                if let Some(sel) = g.settings.selected.clone() {
                    let (_, source_ids) = Self::all_nodes_with_source(&g);
                    let nodes = Self::expanded_nodes(&g);
                    let core = CoreVersion::parse(&g.settings.core_version).unwrap_or(CoreVersion {
                        major: 1,
                        minor: 14,
                        patch: 7,
                    });
                    let still_valid = nodes.iter().find(|n| n.name == sel).is_some_and(|n| {
                        Self::node_skip_reason(&g, n, &core).is_none()
                            && Self::node_in_isp_entry(&g.settings.isp, n, &source_ids)
                    });
                    if !still_valid {
                        let has_auto = nodes.iter().any(|n| {
                            !n.is_insecure()
                                && Self::node_skip_reason(&g, n, &core).is_none()
                                && Self::node_in_isp_entry(&g.settings.isp, n, &source_ids)
                        });
                        g.settings.selected = if has_auto {
                            None
                        } else {
                            nodes
                                .iter()
                                .find(|n| {
                                    Self::node_skip_reason(&g, n, &core).is_none()
                                        && Self::node_in_isp_entry(&g.settings.isp, n, &source_ids)
                                })
                                .map(|n| n.name.clone())
                        };
                    }
                }
            }
        }
        self.save_settings();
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
        self.remove_sources(&ids.iter().map(String::as_str).collect::<Vec<_>>())
    }

    /// 重置配置: settings back to defaults, keeping sources, saved profiles and secrets.
    pub fn reset_config(&self) -> Result<(), UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let old_ai_guard = {
            let mut g = self.lock();
            let old_ai_guard = g.settings.ai_guard.clone();
            let sources = std::mem::take(&mut g.settings.sources);
            // a profile is user data, not a setting: resetting the config must not delete them
            let profiles = std::mem::take(&mut g.settings.profiles);
            let last_listen = g.settings.last_listen.clone();
            g.settings = Settings { sources, profiles, last_listen, ..Settings::default() };
            g.invalidate_preview_cache();
            g.reset_group_runtime();
            old_ai_guard
        };
        let _ = platform::set_autostart(false);
        self.save_settings();
        self.prepare_sources_changed();
        // Release `data_ops` BEFORE acquiring `connection_ops` inside `reconcile_after_settings_replace`
        // to strictly honor Ctl's lock ordering and never stall settings writes during IPC/reloads.
        drop(_data);
        let handled = aiguard::reconcile_after_settings_replace(self, &old_ai_guard);
        self.emit();
        if !handled {
            self.queue_reapply(Reload::Now);
        }
        Ok(())
    }

    // ── 备份 / 恢复 ──

    fn read_backup_secret(&self, big: bool, key: &str) -> Result<Option<Secret>, UserError> {
        let store = if big { &self.secrets.big } else { &self.secrets.small };
        store.get(key).map_err(|_| UserError {
            code: "BACKUP_WRITE",
            msg: "无法读取本机存储，未更改任何备份或设置".into(),
            detail: "backup storage read failed".into(),
        })
    }

    /// 导出备份: settings + sources + saved profiles into one JSON file under
    /// `%APPDATA%\ofVPN\backups\`, returning its path so the UI can show it.
    ///
    /// When requested, URLs, inline and manual nodes, the upload key and the ISP
    /// password travel inside a passphrase-encrypted backup.
    pub fn export_backup(
        &self,
        with_secrets: bool,
        passphrase: Option<&str>,
    ) -> Result<backup::ExportReport, UserError> {
        let passphrase = if with_secrets {
            let p = passphrase.unwrap_or("");
            if let Err(e) = backup::validate_passphrase(p) {
                return Err(code("BACKUP_PASSPHRASE_TOO_SHORT", e));
            }
            Some(p)
        } else {
            None
        };
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let (mut settings, has_upload_key, has_isp_password) = {
            let g = self.lock();
            (g.settings.clone(), g.has_upload_key, g.isp_has_password)
        };
        settings.last_listen = None;
        settings.clipboard_seen = None;
        settings.last_connected_line = None;
        settings.last_update_check_at = None;
        settings.cage_ports.clear();
        settings.cage_probe_port = None;
        let export_error =
            |msg: String| UserError { code: "BACKUP_WRITE", msg, detail: "backup export validation failed".into() };
        let mut secrets = backup::BackupSecrets::default();
        if with_secrets {
            // Bound the aggregate *before* copying bodies out of the stores. The
            // serializer also checks the actual JSON bytes, including escaping.
            let mut remaining = backup::MAX_PLAINTEXT_BYTES;
            let mut read = |big: bool, key: &str, required: bool| -> Result<Option<String>, UserError> {
                let Some(value) = self.read_backup_secret(big, key)? else {
                    return if required {
                        Err(export_error("本机数据缺失，未导出备份".into()))
                    } else {
                        Ok(None)
                    };
                };
                remaining = remaining
                    .checked_sub(value.expose().len())
                    .ok_or_else(|| export_error(backup::PLAINTEXT_TOO_LARGE.into()))?;
                Ok(Some(value.expose().to_owned()))
            };
            for m in &settings.sources {
                let required = (m.enabled && m.last_error.as_deref() != Some(RESTORED_WITHOUT_CONTENT))
                    || (m.id == crate::manual::MANUAL_SOURCE && m.node_count > 0);
                if m.origin == "inline" {
                    if let Some(body) = read(true, &key_body(&m.id), required)? {
                        secrets.bodies.insert(m.id.clone(), body);
                    }
                } else if let Some(url) = read(false, &key_url(&m.id), required)? {
                    secrets.urls.insert(m.id.clone(), url);
                }
            }
            secrets.upload_key = read(false, keys::UPLOAD_KEY, has_upload_key)?;
            secrets.isp_password = read(false, keys::ISP_PASSWORD, has_isp_password)?;
        }
        let has_secrets = !secrets.is_empty();
        let encrypted = passphrase.is_some();
        let backup_doc = backup::Backup::new(settings, secrets);
        let text = match passphrase {
            Some(p) => backup_doc.to_encrypted_json(p),
            None => backup_doc.checked_plaintext(true),
        }
        .map_err(export_error)?;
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
        log::info!(
            "backup written to {} ({} bytes, secrets: {has_secrets}, encrypted: {encrypted})",
            path.display(),
            text.len()
        );
        Ok(backup::ExportReport {
            path: path.to_string_lossy().into_owned(),
            bytes: text.len() as u64,
            sources: backup_doc.settings.sources.len(),
            profiles: backup_doc.settings.profiles.len(),
            with_secrets: has_secrets,
            encrypted,
        })
    }

    /// 恢复备份: replaces the whole setup with the file's (settings, sources, profiles).
    ///
    /// Replace, not merge: a half-merged setup is a third thing neither file describes. A source
    /// that came back without its URL is restored **disabled** with the reason on it, so a refresh
    /// does not fail on every start — the user re-enters that one link and turns it back on.
    pub fn import_backup(&self, text: &str, passphrase: Option<&str>) -> Result<backup::ImportReport, UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let backup::Restore { backup: b, mut parsed } =
            backup::Backup::prepare_restore(text, passphrase).map_err(|err| match err {
                backup::BackupParseError::PassphraseRequired => {
                    code("BACKUP_PASSPHRASE_REQUIRED", "encrypted backup requires passphrase")
                }
                backup::BackupParseError::WrongPassphrase => {
                    code("BACKUP_WRONG_PASSPHRASE", "backup AEAD decryption failed")
                }
                backup::BackupParseError::Invalid(e) => UserError { code: "BACKUP_INVALID", msg: e.clone(), detail: e },
            })?;
        let mut s = b.settings;
        s.ai_guard.sanitize();
        let mut secrets = b.secrets;
        let (ids, previous_autostart) = {
            let g = self.lock();
            s.last_listen.clone_from(&g.settings.last_listen);
            let ids: BTreeSet<_> = g.settings.sources.iter().chain(&s.sources).map(|m| m.id.clone()).collect();
            (ids, g.settings.autostart)
        };
        let has_isp_password = secrets.isp_password.is_some();
        let has_upload_key = secrets.upload_key.is_some();
        let mut report = backup::ImportReport {
            sources: s.sources.len(),
            profiles: s.profiles.len(),
            restored_secrets: secrets.urls.len()
                + secrets.bodies.len()
                + usize::from(has_upload_key)
                + usize::from(has_isp_password),
            ..Default::default()
        };
        let masked = secrets.urls.iter().map(|(id, url)| (id.clone(), mask_url(url))).collect();
        for m in s.sources.iter_mut() {
            let restored = if m.origin == "inline" {
                if let Some(nodes) = parsed.get(&m.id) {
                    m.node_count = nodes.len();
                    true
                } else {
                    false
                }
            } else {
                secrets.urls.contains_key(&m.id)
            };
            if restored {
                if m.last_error.as_deref() == Some(RESTORED_WITHOUT_CONTENT) {
                    m.last_error = None;
                }
            } else {
                m.enabled = false;
                m.last_error = Some(RESTORED_WITHOUT_CONTENT.into());
                if m.id == crate::manual::MANUAL_SOURCE {
                    // A settings-only restore deliberately deleted this body. No former alias
                    // can identify a newly created node.
                    m.node_count = 0;
                    m.tag_aliases.clear();
                }
                report.missing_urls += 1;
            }
        }
        Self::assign_cached_tags(&mut s.sources, &mut parsed);

        // Snapshot every value before touching either store. Missing entries are
        // explicit deletes, so a settings-only restore cannot reuse old data.
        let mut changes = Vec::new();
        let mut stage = |big, key: String, value: Option<String>| -> Result<(), UserError> {
            let before = self.read_backup_secret(big, &key)?;
            changes.push(SecretChange { big, key, before, after: value.map(Secret::new) });
            Ok(())
        };
        for id in ids {
            stage(false, key_url(&id), secrets.urls.remove(&id))?;
            stage(true, key_body(&id), secrets.bodies.remove(&id))?;
        }
        stage(false, keys::UPLOAD_KEY.into(), secrets.upload_key)?;
        stage(false, keys::ISP_PASSWORD.into(), secrets.isp_password)?;
        for (i, c) in changes.iter().enumerate() {
            if self.write_secret_change(c, false).is_err() {
                // A failing write may already have changed its target.
                return Err(self.backup_rollback_error(&changes[..=i], "secret write failed", None));
            }
        }
        let restore_autostart = (s.autostart != previous_autostart).then_some(previous_autostart);
        if restore_autostart.is_some() && platform::set_autostart(s.autostart).is_err() {
            return Err(self.backup_rollback_error(&changes, "autostart update failed", restore_autostart));
        }
        let old_ai_guard = {
            // Keep background settings writers out between disk commit and publication.
            let mut g = self.lock();
            if s.save(&self.paths.config_dir.join("settings.json")).is_err() {
                drop(g);
                return Err(self.backup_rollback_error(&changes, "settings write failed", restore_autostart));
            }
            let old_ai_guard = g.settings.ai_guard.clone();
            g.settings = s;
            g.parsed = parsed;
            g.masked = masked;
            g.prune_favorites();
            g.isp_has_password = has_isp_password;
            g.has_upload_key = has_upload_key;
            g.delays.clear();
            g.node_delays.clear();
            g.reset_group_runtime();
            g.link_offer = None;
            g.dns_fallback_offer = None;
            g.invalidate_preview_cache();
            g.cage_runtime.clear();
            g.cage_telemetry.clear();
            old_ai_guard
        };
        self.prepare_sources_changed();
        drop(_data);
        let handled = aiguard::reconcile_after_settings_replace(self, &old_ai_guard);
        self.emit();
        if !handled {
            self.queue_reapply(Reload::Now);
        }
        log::info!(
            "backup restored: {} sources, {} profiles, {} secrets, {} without url",
            report.sources,
            report.profiles,
            report.restored_secrets,
            report.missing_urls
        );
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
            msg: if failed == 0 {
                "备份没有恢复，已保留原来的设置和密钥"
            } else {
                "恢复失败，部分设置或密钥未能还原，请保留备份文件并重试"
            }
            .into(),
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
        let had_ai_guard = {
            let mut g = self.lock();
            let had = g.settings.ai_guard.enabled;
            g.settings = Settings::default();
            g.parsed.clear();
            g.masked.clear();
            g.pins.clear();
            g.stats = Stats::default();
            g.delays.clear();
            g.node_delays.clear();
            g.isp_has_password = false;
            g.has_upload_key = false;
            g.reset_group_runtime();
            g.ai_guard = aiguard::AiGuardRuntime::default();
            g.link_offer = None;
            g.dns_fallback_offer = None;
            g.invalidate_preview_cache();
            g.sources_rev += 1;
            had
        };
        if had_ai_guard {
            aiguard::clear_nrpt_block(self);
        }
        for f in ["settings.json", "stats.json", crate::stability::STABILITY_FILENAME] {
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
        self.build_config_with_ai_guard(listen, None)
    }

    fn build_config_with_ai_guard(
        &self,
        listen: &str,
        ai_guard_state_override: Option<ofvpn_core::aiguard::AiGuardState>,
    ) -> Result<BuiltConfig, String> {
        // Snapshot under the lock, then do the work outside it. The Credential Manager read, the
        // Cloudflare range math, `generate()` and the kill-switch audit are all slow, and this runs
        // on every connect attempt while the UI keeps calling `get_state` (which needs the same
        // lock). Holding it here stalled the whole window during a connect.
        let (settings, nodes, base_source_ids, pins, corp_vpns, ai_guard_state, ai_guard_concrete_tags) = {
            let g = self.lock();
            let (ns, sids) = Self::all_nodes_with_source(&g);
            let concrete = aiguard::usable_concrete_node_tags(&g);
            let effective_ai_state = ai_guard_state_override.unwrap_or(g.ai_guard.state);
            (g.settings.clone(), ns, sids, g.pins.clone(), g.corp_vpns.clone(), effective_ai_state, concrete)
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
                    node_sources.insert(n.name.clone(), sid.clone());
                }
                n
            })
            .collect();
        let secret = self.secrets.small.clash_secret().map_err(|e| e.to_string())?;
        let mut o = GenOptions::new(core, secret, self.paths.install_dir.join("rules").to_string_lossy().into_owned());
        o.manual_selection = settings.selected.clone();
        o.clash_listen = listen.into();
        o.hy2_bandwidth = settings.hy2_bandwidth.clone();
        o.node_sources = node_sources;
        let own_count = all.iter().filter(|n| n.is_own()).count();
        let isp_entry_has_own = settings.isp.enabled
            && settings.isp.scope == "sources"
            && settings
                .isp
                .entry_sources
                .iter()
                .any(|id| settings.sources.iter().any(|m| m.enabled && m.is_own() && m.id == *id));
        for m in settings.sources.iter().filter(|m| !m.is_own() && m.enabled) {
            // 无自建节点，或链式入口仅勾选了第三方来源时，允许对应第三方安全节点参与自动选线
            let forced_entry_auto = settings.isp.enabled
                && settings.isp.scope == "sources"
                && !isp_entry_has_own
                && settings.isp.entry_sources.iter().any(|id| id == &m.id);
            if m.in_auto || own_count == 0 || forced_entry_auto {
                o.auto_sources.insert(m.id.clone());
            }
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
                password: self.secrets.small.get(keys::ISP_PASSWORD).ok().flatten(),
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
        o.corp_vpns = corp_vpns;
        o.corp_vpn_manual = traffic.corp_vpn_manual.clone();
        o.ai_guard =
            aiguard::build_routing(&settings.ai_guard, ai_guard_state, &ai_guard_concrete_tags, o.isp_exit.is_some());
        o.ai_guard_probe_tag = settings.ai_guard.enabled.then(|| settings.ai_guard.pinned_node_id.clone()).flatten();
        let dns = &settings.dns;
        o.remote_dns = ofvpn_core::traffic::remote_spec(&dns.remote)?;
        o.cn_dns = ofvpn_core::traffic::cn_spec(&dns.cn)?;
        o.fakeip = dns.fakeip;
        o.real_ip_domains.clone_from(&dns.real_ip_domains);
        o.dns_hijack = dns.hijack;
        // Unpinned names are skipped by the generator; with nothing left, say why (no CN fallback).
        let unpinned = |n: &Node| {
            n.server.parse::<std::net::IpAddr>().is_err() && !o.pinned_ips.contains_key(&n.server.to_ascii_lowercase())
        };
        if !all.is_empty() && all.iter().all(unpinned) {
            return Err(nodepin::ALL_UNRESOLVED.into());
        }
        // 严格出口笼：端口在这里定下来并写回设置，热重载 / 重启后保持不变。
        let taken: Vec<u16> =
            listen.rsplit(':').next().and_then(|p| p.parse().ok()).into_iter().chain(o.mixed_port).collect();
        let assigned = cages::assign(&settings, &taken)?;
        if let Some(assigned) = &assigned {
            o.cages = assigned.instances.clone();
            o.cage_probe_port = Some(assigned.probe_port);
            self.remember_cage_ports(&assigned.instances, assigned.probe_port);
        }
        let mut gen = generate(&all, &o).map_err(|e| e.to_string())?;
        // Rejected rules have no selector. Remember that distinction so the watchdog
        // never reconstructs an unavailable group from the configured node names.
        for group in settings.routing.groups.iter().filter(|g| g.fail_closed) {
            gen.group_members.entry(group.id.clone()).or_default();
        }
        let v = ofvpn_core::killswitch::audit_with(&gen.config, o.allow_lan);
        if !v.is_empty() {
            return Err(format!("断网保护检查未通过：{}", v.join("; ")));
        }
        // The controller port is ephemeral and the main selector's choice can be changed
        // through Clash. Everything else still has to match the running config exactly.
        let primary_selector = gen.config["outbounds"]
            .as_array()
            .and_then(|outbounds| outbounds.iter().position(|o| o["type"] == "selector" && o["tag"] == TAG_PROXY))
            .ok_or("missing primary selector")?;
        let addr = gen.config["experimental"]["clash_api"]["external_controller"].take();
        let default = gen.config["outbounds"][primary_selector]["default"].take();
        let mut digest = Sha256::new();
        digest.update([u8::from(o.allow_lan)]);
        digest.update(serde_json::to_vec(&gen.config).map_err(|e| e.to_string())?);
        // Pinning the first fallback member can leave JSON unchanged but pauses its watchdog.
        let watchdog_pins: Vec<_> = settings
            .routing
            .groups
            .iter()
            .filter_map(|group| Some((group.id.as_str(), group.manual_member.as_deref()?)))
            .collect();
        for pin in &watchdog_pins {
            digest.update(serde_json::to_vec(pin).map_err(|e| e.to_string())?);
        }
        // 进程级绑定不在配置里（sing-box 不认未知字段），但它决定服务侧装哪种守卫：
        // 只改绑定也必须重新下发，否则笼口会停在旧的守卫上。
        let bound_cages: Vec<String> =
            settings.cages.iter().filter(|c| c.enabled && c.process_bound).map(|c| c.id.clone()).collect();
        digest.update(serde_json::to_vec(&bound_cages).map_err(|e| e.to_string())?);
        let reload_safety = reload::ReloadSafety::capture(
            &gen.config,
            &optimized,
            &cf_ranges,
            o.allow_lan,
            &watchdog_pins,
            &bound_cages,
        )
        .ok();
        gen.config["experimental"]["clash_api"]["external_controller"] = addr;
        gen.config["outbounds"][primary_selector]["default"] = default;
        let applied_ai_guard = o.ai_guard.clone();
        let ai_guard_pinned_id = settings.ai_guard.enabled.then(|| settings.ai_guard.pinned_node_id.clone()).flatten();
        Ok(BuiltConfig {
            config: gen.config,
            corp_vpns: o.corp_vpns,
            fingerprint: digest.finalize().into(),
            reload_safety,
            primary_selector,
            profile: settings.active_profile().map(|p| p.id.clone()),
            selected: settings.selected,
            warnings: gen.warnings,
            traffic,
            group_members: gen.group_members,
            bound_cages,
            applied_probe_port: o.cage_probe_port,
            applied_ai_guard,
            ai_guard_pinned_id,
        })
    }

    /// 在笼里启动浏览器 / CLI：入口指向笼的 loopback 端口，DNS 与 WebRTC 不再另走它途。
    pub fn launch_caged(&self, id: &str, spec: &Value) -> Result<cages::Launched, UserError> {
        cages::launch(self, id, spec).map_err(|e| code("CAGE_LAUNCH_FAILED", e))
    }

    /// 获取指定笼的当次会话流量情报、未知连接列表、诚实诊断与脱敏报告摘要。
    pub fn cage_telemetry(&self, id: &str) -> Result<cages::CageTelemetryReport, UserError> {
        cages::telemetry(self, id).map_err(|e| code("NO_SUCH_CAGE", e))
    }

    /// 将指定笼观测到的未知主机在本次会话中标记为「已知」。
    pub fn ack_cage_host(&self, id: &str, host: &str) -> Result<(), UserError> {
        cages::ack_host(self, id, host).map_err(|e| code("NO_SUCH_CAGE", e))
    }

    /// 清空指定笼本次会话的内存流量观测记录。
    pub fn clear_cage_telemetry(&self, id: &str) -> Result<(), UserError> {
        cages::clear_telemetry(self, id).map_err(|e| code("NO_SUCH_CAGE", e))
    }

    /// 端口分配是运行期状态：只改当前设置里的那两张表（不覆盖并发到达的用户 patch），有变化才落盘。
    fn remember_cage_ports(&self, instances: &[ofvpn_core::cage::CageInstance], probe_port: u16) {
        let changed = {
            let mut g = self.lock();
            let mut changed = g.settings.cage_probe_port != Some(probe_port);
            if changed {
                g.settings.cage_probe_port = Some(probe_port);
            }
            for inst in instances {
                if g.settings.cage_ports.get(&inst.cage.id) != Some(&inst.port) {
                    g.settings.cage_ports.insert(inst.cage.id.clone(), inst.port);
                    changed = true;
                }
            }
            changed
        };
        if changed {
            // 这里在 connection_ops 里，不能再拿 data_ops（锁序）；交给一条不带任何锁的线程去落盘。
            let me = self.clone();
            std::thread::spawn(move || me.persist_settings());
        }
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
        self.connect_inner(false, None);
    }

    /// 开机静默启动（`--tray`）时按历史记录自动连回上次连接成功的线路。
    ///
    /// 安全边界：
    /// - 仅在用户显式开启 `autostart` 与 `autoConnectOnStart` 时触发；
    /// - 仅连回上次真实连接成功的线路（`lastConnectedLine`），绝不在历史线路失效或与链式入口冲突时擅自切换；
    /// - 仅尝试一次，失败时给出非阻塞通知，并恢复原有的选线偏好（不永久篡改 `selected`）。
    pub fn auto_connect_on_startup(&self) -> Result<(), String> {
        // The scheduler may still be waiting for the service. Resolve any
        // supervised session / stale WinINet backup before selecting a new line.
        self.adopt_running_core();
        let (target, prev_selected) = {
            let mut g = self.lock();
            if !g.settings.autostart || !g.settings.auto_connect_on_start {
                return Ok(());
            }
            if g.pending_stop.is_some()
                || g.proxy_recovery == ProxyRecovery::Adopting
                || matches!(g.conn.as_str(), "connecting" | "on")
            {
                return Ok(());
            }
            let Some(last) = g.settings.last_connected_line.clone() else {
                log::info!("autostart connect skipped: no previously connected line recorded");
                return Ok(());
            };
            let core =
                CoreVersion::parse(&g.settings.core_version).unwrap_or(CoreVersion { major: 1, minor: 14, patch: 7 });
            let (_, source_ids) = Self::all_nodes_with_source(&g);
            let nodes = Self::expanded_nodes(&g);
            let usable = nodes.iter().find(|n| n.name == last).is_some_and(|n| {
                Self::node_skip_reason(&g, n, &core).is_none()
                    && Self::node_in_isp_entry(&g.settings.isp, n, &source_ids)
            });
            if !usable {
                let msg = format!("上次连接成功的线路「{last}」当前不可用，已跳过开机自动连接");
                log::warn!("autostart connect aborted: {msg}");
                drop(g);
                self.toast("开机自动连接已跳过", Some(msg.clone()), "warn");
                return Err(msg);
            }
            // 本次开机连接锁定上次成功线路，避免回退自动选线擅自切换；同时记录原偏好供失败时无痕恢复。
            let prev = g.settings.selected.clone();
            g.settings.selected = Some(last.clone());
            (last, prev)
        };
        log::info!("autostart connect: restoring last connected line '{target}'");
        self.connect_inner(true, Some((target, prev_selected)));
        Ok(())
    }

    fn connect_inner(&self, startup_attempt: bool, restore_selected_on_fail: Option<(String, Option<String>)>) {
        if !startup_attempt && (self.sysproxy.pending() || self.lock().proxy_recovery == ProxyRecovery::Adopting) {
            self.adopt_running_core();
        }
        let (retry, epoch) = {
            let mut g = self.lock();
            if g.pending_stop.is_some()
                || g.proxy_recovery == ProxyRecovery::Adopting
                || matches!(g.conn.as_str(), "connecting" | "on")
            {
                return;
            }
            // A failed retry retains existing protection unless a takeover or a
            // post-start network failure requires a confirmed shutdown.
            let retry = g.conn == "down";
            g.conn = "connecting".into();
            // A retry keeps the current generation so the running core's monitor stays up if
            // start_core fails before replacing it. A first connect invalidates any old monitor.
            if !retry {
                g.gen += 1;
                g.reset_group_runtime();
                g.network_check_failures = 0;
                g.applied = None;
                g.proxy_recovery = ProxyRecovery::None;
            }
            if g.settings.ai_guard.enabled {
                g.ai_guard.state = ofvpn_core::aiguard::AiGuardState::Checking;
                g.ai_guard.observed_egress_ip = None;
                g.ai_guard.reason = None;
                g.ai_guard.corp_vpn_conflict = None;
            }
            (retry, g.gen)
        };
        self.emit();
        let me = self.clone();
        std::thread::spawn(move || {
            let _operation = me.connection_ops.lock().unwrap_or_else(|p| p.into_inner());
            // The service may have become reachable since the startup probe.
            // Only an idle service can release a previous session's proxy.
            if !retry
                && me.sysproxy.pending()
                && confirmed_stopped(me.backend.call(&Request::Status))
                && !me.aborted(epoch)
            {
                me.restore_system_proxy();
            }
            let mut progress = StartProgress::Preflight;
            if let Err(e) = me.try_start_core(epoch, Reload::Now, true, None, &mut progress) {
                let u = user_error::classify_core(&e);
                log::warn!("start_core {}: {}", u.code, u.detail);
                let mut g = me.lock();
                if g.gen != epoch || g.conn == "off" {
                    return;
                }
                if let Some((locked, prev)) = &restore_selected_on_fail {
                    if g.settings.selected.as_deref() == Some(locked.as_str()) {
                        g.settings.selected = prev.clone();
                    }
                }
                g.conn_stage = String::new();
                let is_conflict = e.starts_with("conflict:");
                if retry && (is_conflict || progress.needs_cleanup()) {
                    drop(g);
                    aiguard::resolve_unsafe_stop(&me, epoch, &u.msg, is_conflict, progress.stop_outcome());
                    return;
                }
                if retry {
                    g.conn = "down".into();
                    drop(g);
                } else {
                    let ai_guard_enabled = g.settings.ai_guard.enabled;
                    drop(g);
                    // A preflight refusal or cancelled installation has nothing to stop.
                    // A lost Start reply still requires a confirmed Stop.
                    let stopped = match progress {
                        StartProgress::Preflight => {
                            if ai_guard_enabled {
                                aiguard::apply_nrpt_block(&me);
                            }
                            true
                        }
                        StartProgress::Unapplied | StartProgress::Sent | StartProgress::RebuildingRoutes { .. } => {
                            me.stop_core_with_dns_block()
                        }
                        StartProgress::StopAttempted { confirmed } => confirmed,
                    };
                    let mut g = me.lock();
                    if g.gen != epoch || g.conn == "off" {
                        return;
                    }
                    // A failed Start may have left persistent protection installed. Do not
                    // claim disconnected until the service acknowledges successful cleanup.
                    g.conn = if stopped { "off" } else { "down" }.into();
                    if !stopped {
                        g.pending_stop = Some((u.msg.clone(), is_conflict));
                    }
                    g.clash = None;
                    if stopped {
                        g.applied_probe_port = None;
                        g.ai_guard.applied_routing = None;
                        if g.settings.ai_guard.enabled {
                            if g.conflict.is_some() {
                                g.ai_guard.state = ofvpn_core::aiguard::AiGuardState::ConflictBlocked;
                            } else {
                                g.ai_guard.state = ofvpn_core::aiguard::AiGuardState::DisconnectedBlocked;
                            }
                        }
                    }
                    drop(g);
                    if stopped && progress != StartProgress::Preflight {
                        me.restore_system_proxy();
                    }
                }
                if startup_attempt {
                    me.toast("开机自动连接失败", Some(u.msg), "warn");
                } else {
                    me.toast(&u.msg, None, "bad");
                }
                me.emit();
            }
        });
    }

    fn aborted(&self, epoch: u64) -> bool {
        let g = self.lock();
        g.gen != epoch || g.conn == "off" || g.pending_stop.is_some()
    }

    /// Even a cancelled Start may already have installed WFP rules. Arm the DNS
    /// fallback before Stop while holding connection_ops.
    fn stop_core_with_dns_block(&self) -> bool {
        // A disconnect may have queued behind a cancelled Start, an automatic
        // shutdown, or another disconnect. Only retry an unconfirmed Stop.
        if self.lock().stop_state != StopState::Unconfirmed {
            return true;
        }
        if self.lock().settings.ai_guard.enabled {
            aiguard::apply_nrpt_block(self);
        }
        let stopped = confirmed_stopped(self.backend.call(&Request::Stop));
        if stopped {
            self.lock().stop_state = StopState::Confirmed;
        }
        stopped
    }

    fn set_stage(&self, s: &str) {
        self.lock().conn_stage = s.into();
        self.emit();
    }

    fn ensure_service(&self) -> Result<(), String> {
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
            Ok(_) | Err(_) => {}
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

    fn start_core(&self, epoch: u64) -> Result<(), String> {
        self.start_or_defer_core(epoch, Reload::Now)
    }

    fn start_or_defer_core(&self, epoch: u64, reload: Reload) -> Result<(), String> {
        self.start_or_defer_core_with_ai_guard(epoch, reload, true, None)
    }

    /// Publish one complete report from this start attempt. The probe can
    /// block, so recheck ownership of the attempt before changing either field.
    fn check_start_network(
        &self,
        epoch: u64,
        traffic: &TrafficSettings,
        check: StartCheck,
    ) -> Result<Vec<DetectedCorpVpn>, String> {
        let after_start = check == StartCheck::AfterStart;
        let mut report = self.network_report(traffic, after_start && traffic.mode.tun()).map_err(|e| {
            if after_start {
                format!("network check: after start: {e}")
            } else {
                format!("network check: {e}")
            }
        })?;
        let changed = {
            let mut g = self.lock();
            if g.gen != epoch || g.conn == "off" || g.pending_stop.is_some() {
                return Err("cancelled".into());
            }
            // Only the initial check clears old conflicts. Preserve a new conflict
            // published by another observer during DNS resolution or service startup.
            if check != StartCheck::Initial && report.conflict.is_none() {
                report.conflict.clone_from(&g.conflict);
            }
            // A partial report can prove a route conflict without resolving
            // ownership. Only the live patrol owns that failure budget.
            if g.proxy_recovery != ProxyRecovery::Adopting {
                g.network_check_failures = 0;
            }
            let changed = g.conflict != report.conflict || g.corp_vpns != report.corp_vpns;
            if changed {
                g.conflict.clone_from(&report.conflict);
                g.corp_vpns.clone_from(&report.corp_vpns);
            }
            changed
        };
        if let Some(c) = report.conflict {
            aiguard::on_netguard_conflict(self, &c.message);
            self.emit();
            let kind = if c.kind == ConflictKind::SystemProxyTakeover { "sysproxy" } else { "tun" };
            return Err(format!("conflict: {kind}: {}", c.message));
        }
        if changed {
            self.emit();
        }
        Ok(report.corp_vpns)
    }

    fn start_or_defer_core_with_ai_guard(
        &self,
        epoch: u64,
        reload: Reload,
        reverify_ai_guard: bool,
        ai_guard_target_state: Option<ofvpn_core::aiguard::AiGuardState>,
    ) -> Result<(), String> {
        let mut progress = StartProgress::Preflight;
        let result = self.try_start_core(epoch, reload, reverify_ai_guard, ai_guard_target_state, &mut progress);
        if let Err(reason) = &result {
            // All reloads (including AI Guard transitions) must account for a
            // Stop before attempting to keep the previous core. Resolving it
            // retires this epoch so callers cannot issue another Stop or
            // overwrite a pending cleanup with a routing-state change.
            // A lost promotion reply may have installed routes that allow AI traffic.
            let promotion = ai_guard_target_state == Some(ofvpn_core::aiguard::AiGuardState::Protected);
            if progress.needs_cleanup() || (promotion && progress == StartProgress::Unapplied) {
                let u = user_error::classify_core(reason);
                aiguard::resolve_unsafe_stop(
                    self,
                    epoch,
                    &u.msg,
                    reason.starts_with("conflict:"),
                    progress.stop_outcome(),
                );
            }
        }
        result
    }

    /// Status does not identify a configuration. A replacement gets a fresh
    /// authenticated controller, so require exactly one matching live endpoint
    /// as well as the expected service protection before trusting either core.
    fn reconcile_replacement(&self, listen: &str, candidate: &ClashClient, traffic: &TrafficSettings) -> Replacement {
        let (old, previous) = {
            let g = self.lock();
            let Some(previous) = g.applied.clone() else { return Replacement::Unknown };
            if g.settings.last_listen.as_deref() == Some(listen) {
                return Replacement::Unknown;
            }
            (g.clash.clone(), previous)
        };
        let Ok(Response::Status(st)) = self.backend.call(&Request::Status) else {
            return Replacement::Unknown;
        };
        if !st.wanted || !st.running {
            return Replacement::Unknown;
        }
        let old_ready = old.is_some_and(|c| self.backend.is_ready(&c));
        match (old_ready, self.backend.is_ready(candidate)) {
            (false, true) if st.protected == traffic.mode.tun() => Replacement::Applied(st),
            (true, false)
                if st.protected == previous.mode.tun()
                    && (!previous.mode.system_proxy() || self.sysproxy.is_applied(previous.proxy_port)) =>
            {
                Replacement::Previous
            }
            _ => Replacement::Unknown,
        }
    }

    fn try_start_core(
        &self,
        epoch: u64,
        reload: Reload,
        reverify_ai_guard: bool,
        ai_guard_target_state: Option<ofvpn_core::aiguard::AiGuardState>,
        progress: &mut StartProgress,
    ) -> Result<(), String> {
        if self.aborted(epoch) {
            return Err("cancelled".into());
        }
        let effective_ai_target =
            ai_guard_target_state.or_else(|| reverify_ai_guard.then_some(ofvpn_core::aiguard::AiGuardState::Checking));
        // 连接 / 切主线 / 唤醒 / 重载：若开启 AI 防泄露，先切入 Checking（fail-closed）并切断存量 AI 连接。
        if reverify_ai_guard {
            let clash_to_close = {
                let mut g = self.lock();
                if g.settings.ai_guard.enabled {
                    g.ai_guard.state = ofvpn_core::aiguard::AiGuardState::Checking;
                    g.ai_guard.observed_egress_ip = None;
                    g.ai_guard.reason = None;
                    g.ai_guard.corp_vpn_conflict = None;
                    g.clash.clone()
                } else {
                    None
                }
            };
            if let Some(clash) = clash_to_close {
                aiguard::close_ai_connections(self, &clash, &[]);
            }
        }
        let pre_traffic = self.lock().settings.traffic.clone();
        self.check_start_network(epoch, &pre_traffic, StartCheck::Initial)?;
        self.set_stage("解析节点地址");
        self.ensure_pins(epoch)?;
        // The clash_api port is picked per start. Probing by bind-then-release is a TOCTOU: any
        // process can take the port before sing-box binds it. That cannot be closed without
        // handing the socket over, so a core that never answers is retried once on a fresh port
        // instead of failing the connect.
        let secret = self.secrets.small.clash_secret().map_err(|e| e.to_string())?;
        let mut previous_port = None;
        let mut rebuilds = 0;
        let (clash, listen, built, target, protection_lost, selection_applied) = loop {
            if rebuilds > 3 {
                return Err("公司 VPN 路由持续变化，请稍后重试".into());
            }
            // ensure_pins may wait for user input for up to 120 s. All modes,
            // including Proxy, need fresh corporate DNS and conflict evidence.
            let current = self.lock().settings.traffic.clone();
            self.check_start_network(epoch, &current, StartCheck::Recheck)?;
            let first_attempt = previous_port.is_none();
            let port = Self::free_port(previous_port)?;
            let listen = format!("127.0.0.1:{port}");
            let mut built = self.build_config_with_ai_guard(&listen, effective_ai_target)?;
            let traffic = &built.traffic;
            self.note_ipv6_downgrade(traffic);
            #[cfg(test)]
            if traffic.mode.tun() {
                if let Some(other_tun) = self.tun_conflict_probe.as_ref().and_then(|probe| probe()) {
                    aiguard::on_netguard_conflict(self, &other_tun);
                    return Err(format!("conflict: tun: {other_tun}"));
                }
            }
            // A newly started core can own the listener before we publish it
            // to the UI or install WinINet. Only exempt that exact port.
            if traffic.mode.system_proxy() {
                let owned = match *progress {
                    StartProgress::RebuildingRoutes { proxy_port } => proxy_port,
                    // A pending WinINet restore does not own a listening socket.
                    _ => self.lock().applied.as_ref().filter(|a| a.mode.system_proxy()).map(|a| a.proxy_port),
                };
                if owned != Some(traffic.proxy_port)
                    && std::net::TcpListener::bind(("127.0.0.1", traffic.proxy_port)).is_err()
                {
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
            if self.reuse_running_config(epoch, &built, effective_ai_target)? {
                let (ai_enabled, clash_opt) = {
                    let g = self.lock();
                    (g.settings.ai_guard.enabled, g.clash.clone())
                };
                if ai_enabled {
                    aiguard::clear_nrpt_if_enforced(self, epoch, reverify_ai_guard);
                    if let Some(clash) = clash_opt.filter(|_| reverify_ai_guard) {
                        aiguard::spawn_monitor(self, epoch, clash, true);
                    }
                }
                return Ok(());
            }
            if reload == Reload::WhenIdle && self.defer_busy_reload(epoch, &built) {
                return Ok(());
            }
            if self.aborted(epoch) {
                return Err("cancelled".into());
            }
            self.set_stage("启动内核");
            self.ensure_service()?;
            if self.aborted(epoch) {
                return Err("cancelled".into());
            }
            let target = Self::configured_primary(&self.lock(), &built, false)?;
            if reload == Reload::WhenIdle && self.defer_busy_reload(epoch, &built) {
                return Ok(());
            }
            // A disable may publish while an AI Guard transition is building its
            // config or waiting for the service. Only the disable should reload then.
            let guard_only = !reverify_ai_guard && ai_guard_target_state.is_some();
            if self.aborted(epoch) || (guard_only && !self.lock().settings.ai_guard.enabled) {
                return Err("cancelled".into());
            }
            // Service setup may have taken long enough for a VPN to arrive
            // or leave. Compare against the actual inputs to generate().
            if self.check_start_network(epoch, traffic, StartCheck::Recheck)? != built.corp_vpns {
                rebuilds += 1;
                continue;
            }
            if self.aborted(epoch) || (guard_only && !self.lock().settings.ai_guard.enabled) {
                return Err("cancelled".into());
            }
            let clash = Arc::new(ClashClient::new(&listen, secret.clone()).map_err(|e| e.to_string())?);
            previous_port = Some(port);
            // Once an interim core has been accepted, a subsequent rejection
            // cannot release us from responsibility for that core.
            let can_keep_previous = !progress.needs_cleanup();
            if can_keep_previous {
                *progress = StartProgress::Sent;
            }
            // Invalidate the previous acknowledgement before IPC, even if the
            // new service reply never reaches us.
            self.lock().stop_state = StopState::Unconfirmed;
            let reply = self.backend.call(&Request::Start {
                config: built.config.take(),
                allow_lan: traffic.allow_lan,
                bound_cages: built.bound_cages.clone(),
                client_exe: std::env::current_exe().ok().map(|p| p.to_string_lossy().into_owned()),
            });
            let status = match reply {
                Ok(Response::Status(st)) => st,
                Ok(Response::Error { message }) => {
                    if can_keep_previous {
                        *progress = StartProgress::Unapplied;
                    }
                    if first_attempt && message.starts_with(ipc::STARTUP_NOT_READY) && !self.aborted(epoch) {
                        continue;
                    }
                    return Err(message);
                }
                other => {
                    let error = other.err().unwrap_or_else(|| "核心服务返回了意外结果".into());
                    // Never infer a successful AI Guard promotion or accept a
                    // stale route rebuild from an ambiguous response.
                    if self.aborted(epoch) {
                        progress.stop(self);
                        return Err("cancelled".into());
                    }
                    if !can_keep_previous || guard_only {
                        return Err(error);
                    }
                    match self.reconcile_replacement(&listen, &clash, traffic) {
                        Replacement::Applied(st) => st,
                        Replacement::Previous => {
                            *progress = StartProgress::Unapplied;
                            return Err(error);
                        }
                        Replacement::Unknown => return Err(error),
                    }
                }
            };
            let protection_lost = start_protection_lost(&status, traffic.mode.tun())?;
            {
                let mut g = self.lock();
                g.applied_fingerprint = None;
                g.applied_reload_safety = None;
            }
            // The service has accepted Start, so it may already have armed the kill switch. From
            // here an early exit must stop it again: the caller's failure path returns without a
            // Stop when the user pressed 断开 during this start (`conn == "off"`), and that used to
            // leave a running core under a UI that says 未连接 — with all traffic still blocked.
            let mut alive = false;
            for _ in 0..60 {
                if self.backend.is_ready(&clash) {
                    alive = true;
                    break;
                }
                if self.aborted(epoch) {
                    progress.stop(self);
                    return Err("cancelled".into());
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            if self.aborted(epoch) {
                progress.stop(self);
                return Err("cancelled".into());
            }
            if !alive {
                if !first_attempt {
                    return Err("内核没有启动（clash_api 无响应）".into());
                }
                log::warn!("clash_api did not answer on {listen}, retrying on another loopback port");
                continue;
            }
            // The core may have restored a cached selector before reading its configured default.
            let selection_applied = self.backend.select_primary_if_needed(&clash, &target).is_ok();
            if !selection_applied {
                self.toast(user_error::msg("SWITCH_FAILED"), None, "warn");
            }
            self.set_stage("接管流量");
            // A failed inspection still requires immediate cleanup. A valid
            // route change uses the service's protected Start-to-Start swap:
            // Stop would disarm WFP while the replacement is built.
            let latest = self.check_start_network(epoch, traffic, StartCheck::AfterStart).inspect_err(|_| {
                progress.stop(self);
            })?;
            if latest != built.corp_vpns {
                *progress = StartProgress::RebuildingRoutes {
                    proxy_port: traffic.mode.system_proxy().then_some(traffic.proxy_port),
                };
                rebuilds += 1;
                previous_port = None;
                continue;
            }
            break (clash, listen, built, target, protection_lost, selection_applied);
        };
        // System proxy only once the listener answers (never point apps at a dead port first).
        let BuiltConfig {
            corp_vpns,
            traffic,
            group_members,
            fingerprint,
            reload_safety,
            profile,
            selected,
            applied_probe_port,
            applied_ai_guard,
            ai_guard_pinned_id,
            ..
        } = built;
        let mut proxy_recovery = ProxyRecovery::None;
        if traffic.mode.system_proxy() {
            if let Err(e) =
                self.sysproxy.apply_if_free_with_mode(traffic.proxy_port, Some(traffic.mode), self.owned_proxy_port())
            {
                if e.starts_with("conflict:") {
                    return Err(e);
                }
                if self.aborted(epoch) {
                    progress.stop(self);
                    return Err("cancelled".into());
                }
                return Err(format!("network check: after start: system proxy: {e}"));
            }
        } else if let Some(port) = self.owned_proxy_port() {
            if let Err(e) = self.sysproxy.restore_listener(port) {
                log::warn!("system proxy restore pending: {e}");
                // A route rebuild can replace the TUN while this same
                // listener is still pending. It must not renew the budget.
                proxy_recovery = match self.lock().proxy_recovery {
                    pending @ ProxyRecovery::Restoring { .. } => pending,
                    _ => ProxyRecovery::Restoring { port, failures: 0 },
                };
            }
        } else if self.sysproxy.pending() {
            if let Err(e) = self.sysproxy.restore() {
                log::warn!("system proxy not restored: {e}");
            }
        }
        let (gen, ai_guard_enabled, added_vpns) = {
            let mut g = self.lock();
            if g.gen != epoch || g.conn == "off" {
                // disconnected while starting: undo a system proxy this attempt just set and stop core
                let ours = g.applied.is_some();
                drop(g);
                let stopped = progress.stop(self);
                if stopped && traffic.mode.system_proxy() && !ours {
                    self.restore_system_proxy();
                }
                return Err("cancelled".into());
            }
            g.clash = Some(clash.clone());
            g.conn = "on".into();
            g.conn_stage = String::new();
            g.pending_reload = false;
            g.deferred_reload_probe_errs = 0;
            g.applied = Some(traffic.clone());
            g.proxy_recovery = proxy_recovery;
            let added_vpns: Vec<_> = corp_vpns
                .iter()
                .filter(|vpn| {
                    g.applied_corp_vpns
                        .as_ref()
                        .is_some_and(|old| !old.iter().any(|v| v.name == vpn.name && v.interface == vpn.interface))
                })
                .map(DetectedCorpVpn::summary_zh)
                .collect();
            g.applied_corp_vpns = Some(corp_vpns);
            g.protection_lost = protection_lost;
            g.applied_fingerprint = Some(fingerprint);
            g.applied_reload_safety = reload_safety;
            g.running_profile = if selection_applied && g.settings.selected == selected { profile } else { None };
            g.proxy_drift = false;
            if g.since.is_none() {
                g.since = Some(now_ms());
            }
            // Remembered so a UI restart can re-attach to this core instead of showing 未连接
            // over a live tunnel (see `adopt_running_core`).
            g.settings.last_listen = Some(listen.clone());
            // 记录最近一次真实连接成功的线路，供「开机自动连回上次线路」使用。
            if selection_applied && target != TAG_AUTO {
                g.settings.last_connected_line = Some(target);
            }
            g.gen += 1;
            g.reset_group_runtime();
            g.group_available = group_members.into_iter().collect();
            g.applied_probe_port = applied_probe_port;
            g.ai_guard.applied_routing = applied_ai_guard;
            if let Some(target) = effective_ai_target {
                if g.settings.ai_guard.enabled
                    && (target != ofvpn_core::aiguard::AiGuardState::Protected
                        || g.settings.ai_guard.pinned_node_id == ai_guard_pinned_id)
                {
                    g.ai_guard.state = target;
                }
            }
            self.ai_guard_wake.notify_all();
            (g.gen, g.settings.ai_guard.enabled, added_vpns)
        };
        for summary in added_vpns {
            self.toast(&summary, None, "ok");
        }
        // CRITICAL: 仅在隧道与 fail-closed 规则确认生效之后，才清除未连接时的 NRPT 阻断规则。
        if ai_guard_enabled {
            aiguard::clear_nrpt_if_enforced(self, gen, reverify_ai_guard);
        }
        self.save_settings();
        self.emit();
        self.spawn_monitor(gen, clash.clone());
        self.spawn_group_monitor(gen, clash.clone());
        self.spawn_traffic(gen, clash.clone());
        self.spawn_exit_ip(gen);
        cages::spawn(self, gen, clash.clone());
        if ai_guard_enabled {
            aiguard::spawn_monitor(self, gen, clash, reverify_ai_guard);
        }
        self.spawn_tunnel_repin(gen);
        Ok(())
    }

    fn reuse_running_config(
        &self,
        epoch: u64,
        built: &BuiltConfig,
        ai_guard_target_state: Option<ofvpn_core::aiguard::AiGuardState>,
    ) -> Result<bool, String> {
        let clash = {
            let g = self.lock();
            if !g.same_connection(epoch, "on")
                || g.applied_fingerprint != Some(built.fingerprint)
                || (g.settings.ai_guard.enabled && (g.protection_lost || g.proxy_drift))
            {
                return Ok(false);
            }
            g.clash.clone()
        };
        let Some(clash) = clash else { return Ok(false) };
        let traffic = &built.traffic;
        // A selector-only reload can follow a long DNS lookup and skip Start completely.
        if self.check_start_network(epoch, traffic, StartCheck::Recheck)? != built.corp_vpns {
            return Err("network check: corporate routes changed during startup".into());
        }
        if !matches!(self.backend.call(&Request::Status),
            Ok(Response::Status(st)) if st.wanted && st.running && st.protected == traffic.mode.tun())
            || !self.backend.is_ready(&clash)
            || (traffic.mode.system_proxy() && !self.sysproxy.is_applied(traffic.proxy_port))
        {
            return Ok(false);
        }
        let target = {
            let g = self.lock();
            if g.gen != epoch || g.conn != "on" {
                return Ok(false);
            }
            Self::configured_primary(&g, built, true)?
        };
        let changed =
            self.backend.select_primary_if_needed(&clash, &target).map_err(|e| format!("primary selector: {e}"))?;
        let remember_line = {
            let mut g = self.lock();
            if g.gen != epoch || g.conn != "on" {
                return Err("cancelled".into());
            }
            g.applied = Some(traffic.clone());
            g.applied_corp_vpns = Some(built.corp_vpns.clone());
            g.group_available = built.group_members.clone().into_iter().collect();
            g.running_profile = if g.settings.selected == built.selected { built.profile.clone() } else { None };
            if changed {
                // 热切主线路后立即同步当前生效线路，避免随后的出口 IP 探测写入旧线路缓存。
                g.active = (target != TAG_AUTO).then(|| target.clone());
            }
            g.conn_stage.clear();
            g.pending_reload = false;
            g.deferred_reload_probe_errs = 0;
            g.applied_probe_port = built.applied_probe_port;
            g.ai_guard.applied_routing = built.applied_ai_guard.clone();
            if let Some(target) = ai_guard_target_state {
                if g.settings.ai_guard.enabled
                    && (target != ofvpn_core::aiguard::AiGuardState::Protected
                        || g.settings.ai_guard.pinned_node_id == built.ai_guard_pinned_id)
                {
                    g.ai_guard.state = target;
                }
            }
            if target != TAG_AUTO && g.settings.last_connected_line.as_deref() != Some(target.as_str()) {
                g.settings.last_connected_line = Some(target);
                true
            } else {
                false
            }
        };
        if remember_line {
            self.save_settings();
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
                (*last == default || last.strip_prefix(&optimized).is_some_and(|i| i.parse::<u8>().is_ok()))
                    && allowed(last)
            }) {
                return Ok(last.to_owned());
            }
        }
        let resolved = Self::resolve(g, default);
        Ok(if allowed(&resolved) { resolved } else { default.to_owned() })
    }

    /// Once the tunnel is up: replace domestic fallback pins (and day-old ones) through the
    /// tunnel — zero leak, fresh IPs. Reapply only if the usable pins actually changed.
    fn spawn_tunnel_repin(&self, gen: u64) {
        let need = {
            let g = self.lock();
            g.pins
                .values()
                .any(|p| p.via == nodepin::PinVia::Domestic || now_s().saturating_sub(p.at) >= nodepin::REFRESH_AFTER)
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
            if me.repin() && me.lock().gen == gen && matches!(me.lock().conn.as_str(), "on" | "down") {
                me.reapply();
            }
        });
    }

    /// Fold settings/source changes into one pending pass, including changes made during Start.
    fn reapply(&self) {
        self.queue_reapply(Reload::Now);
    }

    fn queue_reapply(&self, reload: Reload) {
        {
            let mut g = self.lock();
            if g.pending_stop.is_some()
                || g.proxy_recovery == ProxyRecovery::Adopting
                || !matches!(g.conn.as_str(), "connecting" | "on" | "down")
            {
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
                        let inner = user_error::classify_core(&error.detail);
                        log::warn!("reapply {}: {}", inner.code, inner.detail);
                        let desc = (inner.code != "UNKNOWN" && inner.msg != error.msg).then_some(inner.msg);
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
            if g.gen != epoch
                || !matches!(g.conn.as_str(), "on" | "down")
                || g.protection_lost
                || g.proxy_drift
                || g.settings.ai_guard.enabled
            {
                return false;
            }
            let compatible = g
                .applied_reload_safety
                .as_ref()
                .zip(built.reload_safety.as_ref())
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
                if g.gen != epoch || !matches!(g.conn.as_str(), "on" | "down") || !g.pending_reload || g.reapply_worker
                {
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
        let eligible = {
            let g = self.lock();
            g.gen == epoch && matches!(g.conn.as_str(), "on" | "down") && g.pending_reload && !g.reapply_worker
        };
        if eligible {
            self.queue_reapply(next_reload);
        }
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
        self.start_or_defer_core(epoch, reload).map_err(|reason| {
            if self.aborted(epoch) {
                return UserError::from_code("SETTINGS_NOT_APPLIED", reason);
            }
            let (clash, applied, ai_enabled, ai_needs_fail_closed) = {
                let g = self.lock();
                let needs = g.ai_guard.needs_fail_closed_reload(&g.settings.ai_guard);
                (g.clash.clone(), g.applied.clone(), g.settings.ai_guard.enabled, needs)
            };
            let is_conflict = reason.starts_with("conflict:");
            if is_conflict || (ai_enabled && ai_needs_fail_closed) {
                let u = user_error::classify_core(&reason);
                log::warn!("unsafe reapply ({}): {}; stopping tunnel", u.code, u.detail);
                aiguard::stop_unsafe_core(self, epoch, &u.msg, is_conflict);
                return UserError::from_code("SETTINGS_NOT_APPLIED", reason);
            }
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
                g.pending_reload = g.pending_reload
                    && old_running
                    && g.applied_reload_safety.is_some()
                    && g.reapply_pending.is_none()
                    && retry.is_some_and(|retry| retry == PendingReloadRetry::snapshot(&g));
                if !old_running {
                    g.conn = "down".into();
                    g.clash = None;
                    g.running_profile = None;
                    g.applied_fingerprint = None;
                    g.applied_reload_safety = None;
                    g.applied_probe_port = None;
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
        let epoch = {
            let mut g = self.lock();
            g.reapply_pending = None;
            g.pending_reload = false;
            g.deferred_reload_probe_errs = 0;
            g.gen += 1;
            g.reset_group_runtime();
            g.conn = "off".into();
            g.conn_stage = String::new();
            g.since = None;
            g.active = None;
            g.exit_ip = None;
            g.exit_ip_pending = None;
            self.exit_ip_wake.notify_one();
            self.ai_guard_wake.notify_all();
            g.running_profile = None;
            g.clash = None;
            // Retain the applied listener for all waiters until Stop succeeds.
            g.applied_corp_vpns = None;
            g.applied_fingerprint = None;
            g.applied_reload_safety = None;
            g.applied_probe_port = None;
            g.proxy_drift = false;
            g.gen
        };
        self.emit();
        let _operation = self.connection_ops.lock().unwrap_or_else(|p| p.into_inner());
        // Re-read current AI Guard settings AFTER acquiring `connection_ops` so a concurrent
        // `set_config(enabled = false)` cannot be undone by a stale snapshot re-arming NRPT.
        if self.lock().gen != epoch {
            return;
        }
        let stopped = self.stop_core_with_dns_block();
        if stopped {
            self.restore_system_proxy();
        }
        let mut g = self.lock();
        if g.gen != epoch {
            return;
        }
        if stopped {
            g.protection_lost = false;
            g.applied = None;
            g.proxy_recovery = ProxyRecovery::None;
            g.ai_guard.applied_routing = None;
            g.pending_stop = None;
            if g.settings.ai_guard.enabled {
                if !(g.conflict.is_some() && g.ai_guard.state == ofvpn_core::aiguard::AiGuardState::ConflictBlocked) {
                    g.ai_guard.state = ofvpn_core::aiguard::AiGuardState::DisconnectedBlocked;
                    g.ai_guard.observed_egress_ip = None;
                    g.ai_guard.reason = None;
                    g.ai_guard.corp_vpn_conflict = None;
                }
            } else {
                g.ai_guard.state = ofvpn_core::aiguard::AiGuardState::Off;
            }
            drop(g);
        } else {
            g.conn = "down".into();
            drop(g);
            self.toast(
                "没能确认连接已断开",
                Some("后台服务未确认停止，系统代理仍保留。请重试断开，或修复服务后再试。".into()),
                "bad",
            );
        }
        self.save_stats();
        self.emit();
    }

    /// Gives the user's own system proxy settings back (explicit disconnect / quit / stale
    /// leftover). Kept while connected or down: proxy-aware apps then fail closed on the dead port.
    fn restore_system_proxy(&self) {
        let (stop, recovery) = {
            let g = self.lock();
            (g.stop_state, g.proxy_recovery)
        };
        let port = match (stop, recovery) {
            (StopState::RestorePending { port }, _) => port,
            (_, ProxyRecovery::Restoring { port, .. }) => Some(port),
            _ => None,
        };
        let result = match port {
            Some(port) => self.sysproxy.restore_listener(port),
            None => match self.sysproxy.restore() {
                // A missing backup cannot resolve a previously unreadable one.
                Ok(false) if recovery == ProxyRecovery::Adopting || stop.restore_pending() => {
                    Err("system proxy backup unavailable".into())
                }
                other => other.map(|_| ()),
            },
        };
        if stop != StopState::Unconfirmed {
            self.lock().stop_state =
                if result.is_err() { StopState::RestorePending { port } } else { StopState::Confirmed };
        }
        if let Err(e) = result {
            if stop.restore_pending() {
                return;
            }
            log::warn!("system proxy not restored: {e}");
            self.toast(
                "没能还原系统代理",
                Some("请在 Windows 设置 → 网络和 Internet → 代理 里关闭「使用代理服务器」。".into()),
                "warn",
            );
        }
    }

    /// 恢复系统代理: the system proxy was changed by another program while connected — point it
    /// back at ofVPN (the user's original settings stay saved for disconnect).
    pub fn reassert_system_proxy(&self) -> Result<(), UserError> {
        let _operation = self.connection_ops.lock().unwrap_or_else(|p| p.into_inner());
        let (port, mode) = {
            let g = self.lock();
            match &g.applied {
                Some(a) if a.mode.system_proxy() && g.conn == "on" && g.pending_stop.is_none() => {
                    (a.proxy_port, a.mode)
                }
                _ => return Err(code("CANNOT_CHANGE", "system proxy not in use")),
            }
        };
        self.sysproxy
            .apply_if_free_with_mode(port, Some(mode), self.owned_proxy_port())
            .map_err(|e| ue_core(&format!("system proxy: {e}")))?;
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

    fn apply_selection(&self, clash: &ClashClient, expected_selected: &Option<String>) {
        let target = {
            let g = self.lock();
            if &g.settings.selected != expected_selected {
                return;
            }
            match &g.settings.selected {
                Some(id) => Self::resolve(&g, id),
                None => TAG_AUTO.to_string(),
            }
        };
        if self.backend.select_primary_if_needed(clash, &target).is_err() {
            let u = UserError::from_code("SWITCH_FAILED", "selector rejected the line");
            log::warn!("{}: {}", u.code, u.detail);
            self.toast(&u.msg, None, "warn");
        } else {
            let updated = {
                let mut g = self.lock();
                if &g.settings.selected != expected_selected || g.conn == "off" {
                    false
                } else {
                    // 同步当前生效线路与匹配方案，防止出口 IP 探测写入旧线路或方案徽章不同步。
                    g.active = (target != TAG_AUTO).then(|| target.clone());
                    if g.conn == "on" {
                        g.running_profile = g.settings.active_profile().map(|p| p.id.clone());
                    }
                    if target != TAG_AUTO
                        && g.conn == "on"
                        && g.settings.last_connected_line.as_deref() != Some(target.as_str())
                    {
                        g.settings.last_connected_line = Some(target);
                        true
                    } else {
                        false
                    }
                }
            };
            if updated {
                self.save_settings();
            }
        }
    }

    /// None = automatic. Already-automatic is not a switch.
    pub fn select_node(&self, id: Option<String>) -> Result<(), UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let (selected, apply_live) = {
            let mut g = self.lock();
            if g.settings.selected == id {
                return Ok(());
            }
            if id.is_none() {
                let nodes = Self::all_nodes(&g);
                let has_own = nodes.iter().any(Node::is_own);
                let core = CoreVersion::parse(&g.settings.core_version)
                    .ok_or_else(|| code("CANNOT_CHANGE", "invalid core version"))?;
                let eligible = nodes.iter().any(|n| {
                    !n.is_insecure()
                        && Self::node_skip_reason(&g, n, &core).is_none()
                        && (n.is_own() || !has_own || g.settings.source(&n.source).is_some_and(|m| m.in_auto))
                });
                if !eligible {
                    return Err(code("NO_AUTO_LINES", "no node is eligible for automatic selection"));
                }
            }
            if let Some(i) = &id {
                let core = CoreVersion::parse(&g.settings.core_version).unwrap_or(CoreVersion {
                    major: 1,
                    minor: 14,
                    patch: 4,
                });
                let nodes = Self::expanded_nodes(&g);
                let n = nodes.iter().find(|n| &n.name == i).ok_or_else(|| code("NO_SUCH_LINE", "no such line"))?;
                if let Some(r) = Self::node_skip_reason(&g, n, &core) {
                    return Err(ue(&r));
                }
            }
            g.settings.selected = id;
            (g.settings.selected.clone(), matches!(g.conn.as_str(), "connecting" | "on" | "down"))
        };
        self.save_settings();
        if apply_live {
            let ai_guard_enabled = self.lock().settings.ai_guard.enabled;
            if ai_guard_enabled {
                // 切换主线路：先将 AI 防泄露切入 Checking（fail-closed）并切断存量 AI 连接，
                // 重载内核阻断 AI 后重新核验原固定线路，确认无误再放行。
                let clash = {
                    let mut g = self.lock();
                    g.ai_guard.state = ofvpn_core::aiguard::AiGuardState::Checking;
                    g.ai_guard.observed_egress_ip = None;
                    g.ai_guard.reason = None;
                    g.ai_guard.corp_vpn_conflict = None;
                    g.clash.clone()
                };
                if let Some(c) = clash {
                    aiguard::close_ai_connections(self, &c, &[]);
                }
                self.emit();
                self.reapply();
                return Ok(());
            }
            let me = self.clone();
            std::thread::spawn(move || {
                let _operation = me.connection_ops.lock().unwrap_or_else(|p| p.into_inner());
                let clash = {
                    let g = me.lock();
                    if g.settings.selected != selected {
                        return;
                    }
                    g.clash.clone()
                };
                let Some(c) = clash else { return };
                me.apply_selection(&c, &selected);
                me.emit();
                // the exit changed with the line: refresh what websites see (FR07)
                let gen = me.lock().gen;
                if matches!(me.lock().conn.as_str(), "on" | "down") {
                    me.spawn_exit_ip(gen);
                }
            });
        }
        self.emit();
        Ok(())
    }

    fn spawn_monitor(&self, gen: u64, clash: Arc<ClashClient>) {
        let me = self.clone();
        std::thread::spawn(move || {
            let mut fails = 0;
            let mut active_fails = 0u32;
            let mut isp_fails = 0u32;
            let mut tick = 0u64;
            let mut stability_dirty = false;
            loop {
                std::thread::sleep(Duration::from_secs(3));
                if me.lock().gen != gen {
                    return;
                }
                tick += 1;
                let delay_samples = clash.last_delay_samples();
                let delays: ofvpn_core::error::Result<HashMap<String, u32>> = match &delay_samples {
                    Ok(samples) => {
                        Ok(samples.iter().map(|(k, v)| (k.clone(), v.as_ref().map_or(0, |h| h.delay))).collect())
                    }
                    Err(e) => Err(ofvpn_core::error::Error::Http(e.to_string())),
                };
                let now_proxy = clash.now(TAG_PROXY).ok().flatten();
                let active = match now_proxy.as_deref() {
                    Some(TAG_AUTO) => clash.now(TAG_AUTO).ok().flatten(),
                    other => other.map(String::from),
                };
                let mut changed = false;
                let mut active_changed = false;
                let mut down_toast = false;
                let mut up_toast = false;
                // 在锁外做实时探测：`last_delays()` 对未测过的手动节点会返回 0，不能将 0 误判为断网；
                // 同时保留实测延迟毫秒数（Ok(ms)）以供 24 小时抖动统计，而非折叠为布尔值。
                // 仅当真正发起实时 `clash.proxy_delay()` 时才标记 `active_probe_live = true`，
                // 避免每 60 秒把 `/proxies` 里的同一条陈旧缓存延迟重复写入稳定率追踪器。
                let mut active_probe_live = false;
                let active_probe: Option<Result<u32, ()>> = match (&delays, active.as_ref()) {
                    (Ok(d), Some(a)) => match d.get(a).copied() {
                        Some(ms) if ms > 0 => Some(Ok(ms)),
                        _ => {
                            active_probe_live = true;
                            let fallback = {
                                let g = me.lock();
                                crate::settings::normalize_probe_url(&g.settings.node_test_fallback)
                                    .ok()
                                    .filter(|u| !u.is_empty())
                            };
                            let probe = |url: &str| -> Option<Result<u32, ()>> {
                                match clash.proxy_delay(a, url, 2500) {
                                    Ok(ms) if ms > 0 => Some(Ok(ms)),
                                    Ok(_) => Some(Err(())),
                                    Err(ofvpn_core::error::Error::Http(ref msg))
                                        if msg == "clash api HTTP 504" && clash.alive() =>
                                    {
                                        Some(Err(()))
                                    }
                                    Err(_) => None,
                                }
                            };
                            match probe(PROBE_PRIMARY) {
                                Some(Ok(ms)) => Some(Ok(ms)),
                                Some(Err(())) => match fallback.as_deref() {
                                    Some(url) => probe(url),
                                    None => Some(Err(())),
                                },
                                None => None,
                            }
                        }
                    },
                    _ => None,
                };
                let active_alive = active_probe.map(|r| r.is_ok());
                {
                    let mut g = me.lock();
                    if g.gen != gen {
                        return;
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
                                if let Some(ms) = d
                                    .get(a)
                                    .copied()
                                    .filter(|v| *v > 0)
                                    .or_else(|| active_probe.and_then(Result::ok).filter(|v| *v > 0))
                                {
                                    g.stats.add_latency(now_s(), ms);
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
                                    }
                                }
                                Some(true) => {
                                    active_fails = 0;
                                    if g.conn == "down" && !g.settings.isp.enabled {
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
                    let mut save_last_line = false;
                    if g.active != active {
                        active_fails = 0;
                        g.active = active.clone();
                        active_changed = true;
                        changed = true;
                    }
                    if g.conn == "on" {
                        if let Some(ref cur) = active {
                            if g.settings.last_connected_line.as_deref() != Some(cur.as_str()) {
                                g.settings.last_connected_line = Some(cur.clone());
                                save_last_line = true;
                                changed = true;
                            }
                        }
                    }
                    drop(g);
                    if save_last_line {
                        me.save_settings();
                    }
                }
                // ISP exit: periodic re-probe recovers (or pauses) without a reconnect (FR06).
                if me.lock().settings.isp.enabled && tick.is_multiple_of(20) {
                    let agent = me.exit_agent();
                    match me.probe_exit_once(&agent) {
                        Some(ip) => {
                            let mut g = me.lock();
                            if g.gen == gen {
                                g.exit_ip = Some(ip);
                                isp_fails = 0;
                                if g.conn == "down" {
                                    g.conn = "on".into();
                                    up_toast = true;
                                }
                                changed = true;
                            }
                        }
                        None => {
                            let mut g = me.lock();
                            if g.gen == gen {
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
                    let pin = matches!(
                        me.backend.call(&Request::Status),
                        Ok(Response::Status(st))
                            if st.last_error.as_deref().is_some_and(user_error::is_hy2_pin_mismatch)
                    );
                    if pin {
                        let u = UserError::from_code("HY2_PIN_MISMATCH", "certificate public key sha256 mismatch");
                        log::warn!("{}: {}", u.code, u.detail);
                        me.toast(&u.msg, None, "bad");
                    } else {
                        me.toast(user_error::msg("PROTECTION_PAUSED"), None, "bad");
                    }
                    changed = true;
                }
                if up_toast {
                    me.toast("已恢复连接", None, "ok");
                    changed = true;
                }
                if let Ok(ref samples) = delay_samples {
                    let live_active_probe = active_probe_live.then_some(active_probe).flatten();
                    if aiguard::record_monitor_delays(
                        &me,
                        samples,
                        active.as_deref(),
                        live_active_probe,
                        tick.is_multiple_of(20),
                    ) {
                        stability_dirty = true;
                    }
                }
                if tick.is_multiple_of(20) {
                    if stability_dirty {
                        aiguard::save_stability(&me);
                        stability_dirty = false;
                    }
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
            if g.gen != gen || !matches!(g.conn.as_str(), "on" | "down") {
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
                    let (mut g, _) = me
                        .exit_ip_wake
                        .wait_timeout_while(g, Duration::from_secs(1), |state| state.exit_ip_pending.is_some())
                        .unwrap_or_else(|p| p.into_inner());
                    let Some(gen) = g.exit_ip_pending.take() else { continue };
                    if g.gen != gen || !matches!(g.conn.as_str(), "on" | "down") || !g.conn_stage.is_empty() {
                        continue;
                    }
                    (gen, g.active.clone(), g.settings.selected.clone())
                };
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    me.refresh_exit_ip(gen, active, selected);
                }))
                .is_err()
                {
                    log::error!("exit ip worker panicked; resetting worker state");
                    return;
                }
            }
        });
    }

    fn refresh_exit_ip(&self, gen: u64, active: Option<String>, selected: Option<String>) {
        let current = |g: &Inner| {
            g.gen == gen
                && matches!(g.conn.as_str(), "on" | "down")
                && g.conn_stage.is_empty()
                && g.exit_ip_pending.is_none()
                && g.active == active
                && g.settings.selected == selected
        };
        let agent = self.exit_agent();
        for attempt in 0..3 {
            let g = self.lock();
            let g = if attempt == 0 {
                g
            } else {
                self.exit_ip_wake
                    .wait_timeout_while(g, Duration::from_secs(4), |g| current(g))
                    .unwrap_or_else(|p| p.into_inner())
                    .0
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
                if let Some(active) = active {
                    g.node_exit_ips.insert(active, ip);
                }
                drop(g);
                self.emit();
                return;
            }
        }
        let mut g = self.lock();
        if current(&g) && g.settings.isp.enabled && g.conn == "on" {
            g.conn = "down".into();
            drop(g);
            self.toast(user_error::msg("PROTECTION_PAUSED"), None, "bad");
            self.emit();
        }
    }

    // ── speed test ──

    fn node_test_targets(g: &Inner) -> Vec<Node> {
        let core =
            CoreVersion::parse(&g.settings.core_version).unwrap_or(CoreVersion { major: 1, minor: 14, patch: 4 });
        let cf_ips: Vec<Ipv4Addr> = g.settings.cf_ips.iter().filter_map(|c| c.ip.parse().ok()).collect();
        let all = cfip::expand(&Self::all_nodes(g), &g.settings.cf_selection(), &cf_ips);
        all.into_iter().filter(|n| Self::node_skip_reason(g, n, &core).is_none()).collect()
    }

    fn node_test_current(g: &Inner, epoch: u64, clash: &Arc<ClashClient>, cancel: &Arc<AtomicBool>) -> bool {
        g.gen == epoch
            && matches!(g.conn.as_str(), "on" | "down")
            && g.clash.as_ref().is_some_and(|c| Arc::ptr_eq(c, clash))
            && g.test_cancel.as_ref().is_some_and(|c| Arc::ptr_eq(c, cancel))
    }

    fn node_still_eligible(g: &Inner, node: &Node) -> bool {
        let core =
            CoreVersion::parse(&g.settings.core_version).unwrap_or(CoreVersion { major: 1, minor: 14, patch: 4 });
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
            g.node_test = Some(NodeTestProgress {
                pending: nodes.iter().map(|n| n.name.clone()).collect(),
                done: 0,
                total: nodes.len(),
            });
            g.test_cancel = Some(cancel.clone());
            let fallback =
                crate::settings::normalize_probe_url(&g.settings.node_test_fallback).ok().filter(|u| !u.is_empty());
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
                        if cancel.load(Ordering::Relaxed)
                            || api_failed.load(Ordering::Relaxed)
                            || stale.load(Ordering::Relaxed)
                        {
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
                                // sing-box reports an outbound URL-test timeout as HTTP 504.
                                // Transport, auth, malformed JSON and other server errors say
                                // nothing about the line, even when /version still responds.
                                Err(ofvpn_core::error::Error::Http(ref message))
                                    if message == "clash api HTTP 504" && clash.alive() =>
                                {
                                    Ok(None)
                                }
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
                            let (sample_ok, sample_ms) = match &verdict {
                                DelayProbe::Ok(ms) | DelayProbe::GoogleBlocked(ms) => (true, Some(*ms)),
                                DelayProbe::Unreachable => (false, None),
                            };
                            let ts = now_s();
                            g.ai_guard.stability.record(
                                &name,
                                crate::stability::ProbeSample { ts_secs: ts, ok: sample_ok, latency_ms: sample_ms },
                            );
                            g.ai_guard.mark_direct_probe(&name, ts, sample_ms);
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
                if !g.test_cancel.as_ref().is_some_and(|c| Arc::ptr_eq(c, &cancel)) {
                    return;
                }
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
                me.toast(
                    "线路测速已停止",
                    Some(format!("连接或线路已变化，过期结果已忽略；已保留 {done} 条已完成结果")),
                    "warn",
                );
            } else if api_failed.load(Ordering::Relaxed) {
                me.toast("线路测速已停止", Some(format!("连接组件的测速接口不可达或响应异常，无法判断线路好坏；已保留 {done} 条已完成结果，其余保持原样")), "warn");
            } else {
                let failed = failed.load(Ordering::Relaxed);
                me.toast(
                    "线路测速完成",
                    Some(format!("已完成 {done} 条线路，{failed} 条未测通")),
                    if failed > 0 { "warn" } else { "ok" },
                );
            }
            me.emit();
            if done > 0 {
                aiguard::save_stability(&me);
            }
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
        ofvpn_core::ipinfo::lookup_with_agent(&agent, Some(ip)).map_err(|_| {
            logged(UserError {
                code: "IP_INFO_FAILED",
                msg: "查询归属失败，请检查网络后重试".into(),
                detail: "ipinfo lookup failed".into(),
            })
        })
    }

    /// User pins one member of a fallback group: the watchdog pauses for that group.
    pub fn select_group_member(&self, id: &str, member: &str) -> Result<(), UserError> {
        self.set_group_pin(id, Some(member))
    }

    /// Clears the pin and goes back to the first member (fallback resumes).
    pub fn resume_group_auto(&self, id: &str) -> Result<(), UserError> {
        self.set_group_pin(id, None)
    }

    fn set_group_pin(&self, id: &str, member: Option<&str>) -> Result<(), UserError> {
        let data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let (fail_closed, selected) = {
            let mut g = self.lock();
            let gr = g
                .settings
                .routing
                .groups
                .iter_mut()
                .find(|x| x.id == id)
                .ok_or_else(|| code("CANNOT_CHANGE", "策略组不存在"))?;
            if let Some(member) = member {
                if gr.kind != ofvpn_core::rules::GroupKind::Fallback {
                    return Err(code("CANNOT_CHANGE", "只有顺序回退组可以手动选线"));
                }
                if !gr.members.iter().any(|m| m == member) {
                    return Err(code("CANNOT_CHANGE", "这条线路不在策略组里"));
                }
            }
            gr.manual_member = member.map(str::to_owned);
            let fail_closed = gr.fail_closed;
            let first = gr.members.first().cloned();
            let selected = gr
                .manual_member
                .clone()
                .or_else(|| g.group_available.get(id).and_then(|v| v.first()).cloned())
                .or(first);
            g.group_pending.remove(id);
            g.group_dead.remove(id);
            g.group_fails.remove(id);
            if let Some(line) = &selected {
                g.group_current.insert(id.to_string(), line.clone());
            }
            (fail_closed, selected)
        };
        self.save_settings();
        drop(data);
        if fail_closed {
            // Strict pins change the selector's membership, or replace it with reject rules.
            self.reapply();
        } else {
            let clash = {
                let g = self.lock();
                g.clash.clone().filter(|_| matches!(g.conn.as_str(), "on" | "down"))
            };
            if let (Some(clash), Some(line)) = (clash, selected) {
                let _ = clash.select(&format!("group-{id}"), &line);
            }
        }
        self.emit();
        Ok(())
    }

    /// Answers a cross-IP failover prompt. Decline pins the current member (fallback paused)
    /// instead of retrying every few seconds.
    pub fn confirm_group_switch(&self, id: &str, accept: bool) -> Result<(), UserError> {
        let _data = self.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let (p, clash, epoch) = {
            let mut g = self.lock();
            let Some(p) = g.group_pending.get(id).cloned() else {
                return Ok(());
            };
            let group_valid =
                g.settings.routing.groups.iter().find(|x| {
                    x.id == id && x.kind == ofvpn_core::rules::GroupKind::Fallback && x.manual_member.is_none()
                });
            let Some(gr) = group_valid else {
                g.group_pending.remove(id);
                drop(g);
                self.emit();
                return Ok(());
            };
            if accept {
                let in_members = gr.members.iter().any(|m| m == &p.to);
                let in_avail = g.group_available.get(id).is_none_or(|v| v.contains(&p.to));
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
                && g.group_available.get(id).is_none_or(|v| v.contains(&p.to));
            g.group_pending.remove(id);
            if !still_valid {
                drop(g);
                self.emit();
                return Ok(());
            }
            g.group_current.insert(id.to_string(), p.to.clone());
            g.group_fails.remove(id);
            g.group_dead.remove(id);
            g.stats.add_failover(Failover {
                at: now_ms(),
                from: p.from.clone(),
                to: p.to.clone(),
                why: "策略组回退（已确认换出口 IP）".into(),
            });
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
                self.save_settings();
                if settings.routing.groups.iter().any(|gr| gr.id == id && gr.fail_closed) {
                    self.reapply();
                }
                self.toast("已保持当前出口", Some(format!("策略组回退暂停，固定使用 {}", p.from)), "ok");
            }
        }
        self.emit();
        Ok(())
    }

    fn probe_ok(clash: &ClashClient, tag: &str, url: &str, timeout: u32) -> Result<bool, ()> {
        match clash.proxy_delay(tag, url, timeout) {
            Ok(ms) => Ok(ms > 0),
            Err(ofvpn_core::error::Error::Http(ref m)) if m == "clash api HTTP 504" && clash.alive() => Ok(false),
            Err(_) => Err(()),
        }
    }

    /// Same public IP either from learned exit IPs or from an identical server address (REALITY
    /// and Hy2 on one VPS). Unknown counts as different: the UI asks before changing exit IP.
    fn same_exit_ip(g: &Inner, cur: &str, next: &str) -> bool {
        if let (Some(a), Some(b)) = (g.node_exit_ips.get(cur), g.node_exit_ips.get(next)) {
            if a == b {
                return true;
            }
        }
        if g.active.as_deref() == Some(cur) {
            if let (Some(a), Some(b)) = (g.exit_ip.as_ref(), g.node_exit_ips.get(next)) {
                if a == b {
                    return true;
                }
            }
        }
        let nodes = Self::all_nodes(g);
        let server = |name: &str| {
            nodes
                .iter()
                .find(|n| n.name == name)
                .map(|n| n.server.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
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
            let cached_avail = {
                let g = self.lock();
                if g.gen != gen || g.conn != "on" {
                    return;
                }
                let available = g.group_available.get(&gr.id);
                if g.group_pending.contains_key(&gr.id) || available.is_some_and(Vec::is_empty) {
                    continue;
                }
                // Pinned groups skip watchdog failover, except strict groups after adoption
                // where we still need to discover whether the running core compiled them to reject.
                if gr.manual_member.is_some() && !(gr.fail_closed && available.is_none()) {
                    continue;
                }
                available.cloned()
            };
            // 优先使用内核实际存在的成员列表：若尚未缓存（如接管已有内核），先从 clash_api 同步一次。
            let effective: Vec<String> = match cached_avail {
                Some(v) => v,
                None => match clash.group_members(&tag) {
                    Ok(all) => {
                        let in_core: HashSet<String> = all.into_iter().collect();
                        let filtered: Vec<String> = gr
                            .members
                            .iter()
                            .filter(|m| {
                                if gr.fail_closed && gr.manual_member.as_ref().is_some_and(|pin| pin != *m) {
                                    return false;
                                }
                                in_core.contains(*m)
                            })
                            .cloned()
                            .collect();
                        if !filtered.is_empty() {
                            let mut g = self.lock();
                            if g.gen != gen {
                                return;
                            }
                            g.group_available.insert(gr.id.clone(), filtered.clone());
                            filtered
                        } else if gr.fail_closed {
                            let mut g = self.lock();
                            if g.gen != gen {
                                return;
                            }
                            g.group_available.insert(gr.id.clone(), Vec::new());
                            g.group_current.remove(&gr.id);
                            drop(g);
                            self.emit();
                            continue;
                        } else {
                            gr.members.clone()
                        }
                    }
                    Err(ofvpn_core::error::Error::Http(ref m))
                        if gr.fail_closed && m == "clash api HTTP 404" && clash.alive() =>
                    {
                        // Strict groups with no available member are compiled to reject (no selector outbound).
                        let mut g = self.lock();
                        if g.gen != gen {
                            return;
                        }
                        g.group_available.insert(gr.id.clone(), Vec::new());
                        g.group_current.remove(&gr.id);
                        drop(g);
                        self.emit();
                        continue;
                    }
                    Err(_) if gr.fail_closed => continue,
                    Err(_) => gr.members.clone(),
                },
            };
            if gr.manual_member.is_some() {
                continue;
            }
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
            if effective.is_empty() {
                continue;
            }
            let clash_now = clash.now(&tag).ok().flatten().filter(|m| effective.contains(m));
            // Never guess a strict group's active member from its configured order.
            if gr.fail_closed && clash_now.is_none() {
                continue;
            }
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
                // A pin or a group edit may have arrived while the probes were running.
                if !g.settings.routing.groups.contains(&gr) {
                    continue;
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
                        let from_ip = if g.active.as_deref() == Some(current.as_str()) {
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
                            at: now_ms(),
                            from: current,
                            to: next.clone(),
                            why: "策略组回退（同出口 IP）".into(),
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
                            p.from,
                            p.to,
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

    /// Three fixed targets through the active line. A 504 means "this target is unreachable";
    /// any other API error means the probe itself failed and must not be read as a dead line.
    pub fn probe_health(&self) -> Result<UiHealth, UserError> {
        let (clash, tag) = {
            let g = self.lock();
            if !matches!(g.conn.as_str(), "on" | "down") || g.clash.is_none() {
                return Err(code("NOT_CONNECTED", "health requires a running Clash API"));
            }
            let tag = g.active.clone().or_else(|| g.settings.selected.clone());
            (g.clash.clone().unwrap(), tag.ok_or_else(|| code("NOT_CONNECTED", "no active line"))?)
        };
        const CF_PROBE: &str = "https://cp.cloudflare.com/generate_204";
        const GH_PROBE: &str = "https://github.com/robots.txt";
        let mut targets = Vec::new();
        for (name, url) in [("Google", PROBE_PRIMARY), ("Cloudflare", CF_PROBE), ("GitHub", GH_PROBE)] {
            let ms = match clash.proxy_delay(&tag, url, 5000) {
                Ok(ms) => (ms > 0).then_some(ms),
                Err(ofvpn_core::error::Error::Http(ref message))
                    if message == "clash api HTTP 504" && clash.alive() =>
                {
                    None
                }
                Err(_) => return Err(code("PROBE_FAILED", "health probe api failed")),
            };
            targets.push(UiProbe { name: name.into(), ms });
        }
        Ok(UiHealth { line: tag, targets })
    }

    fn scheduled_cf_path_open(g: &Inner) -> bool {
        g.settings.schedule != "off"
            && g.conn_stage.is_empty()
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
        (Self::scheduled_cf_path_open(&g)
            && g.gen == epoch
            && !status.protected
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
            if g.test == "running"
                || g.node_test.is_some()
                || g.settings.cf_tested_at.is_some_and(|t| now_s().saturating_sub(t) < interval)
            {
                return;
            }
            let sel = g.settings.cf_selection();
            let has_cf = g
                .settings
                .sources
                .iter()
                .filter(|m| m.enabled)
                .filter_map(|m| g.parsed.get(&m.id))
                .flatten()
                .any(|n| sel.is_cf(n));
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
                aiguard::record_group_delay_results(self, &d);
                let mut g = self.lock();
                g.delays.extend(d);
                g.tested = nodes.iter().map(|n| n.name.clone()).collect();
                g.test_done = g.tested.len();
            }
            aiguard::save_stability(self);
            self.emit();
        } else {
            let mut g = self.lock();
            g.tested.clear();
            g.test_done = 0;
        }
        // 2) Cloudflare optimized IPs (所有已启用源中满足 CF 条件的节点)
        let has_cf = nodes.iter().any(|n| sel.is_cf(n));
        if !has_cf {
            return Ok(Some(
                if clash.is_some() {
                    "没有能优选的线路，只更新了延迟"
                } else {
                    "未连接时仅支持优选 Cloudflare IP，请先连接后再测节点延迟"
                }
                .into(),
            ));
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
        let sync = {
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
            g.settings.sync_sub && !g.settings.upload_base.is_empty()
        };
        self.save_settings();
        // 3) optional upload to OUR subscription service only
        let mut msg = "只在官方地址段里测，保留前 5 个".to_string();
        if sync {
            match self.upload(&ips, &ranges) {
                Ok(()) => msg = "已写回订阅".into(),
                Err(e) => {
                    let u = ue_up(&e);
                    self.toast(&u.msg, None, "bad");
                    msg = "结果已保存在本机".into();
                }
            }
        }
        self.queue_reapply(if origin == SpeedtestOrigin::Scheduled { Reload::WhenIdle } else { Reload::Now });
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
        let (epoch, state, applied) = {
            let g = self.lock();
            (g.gen, g.conn.clone(), g.applied.clone())
        };
        let connected = matches!(state.as_str(), "on" | "down");
        let ok = matches!(self.backend.call(&Request::Ping), Ok(Response::Pong { .. }));
        let new = if ok { "ok" } else { "missing" };
        // System proxy only: no kill switch exists, so it cannot be "lost". Unknown (not yet
        // applied) counts as TUN: warn rather than stay silent.
        let tun_expected = applied.as_ref().is_none_or(|a| a.mode.tun());
        let lost = connected
            && tun_expected
            && match self.backend.call(&Request::Status) {
                Ok(Response::Status(st)) => !st.wanted || !st.protected,
                _ => true,
            };
        let drift = connected
            && applied.as_ref().is_some_and(|a| a.mode.system_proxy() && !self.sysproxy.is_applied(a.proxy_port));
        let (changed, became_lost, recovered, new_drift, restore_nrpt) = {
            let mut g = self.lock();
            if !g.same_connection(epoch, &state) {
                return;
            }
            if g.pending_stop.is_some() {
                return;
            }
            let changed = g.service != new || g.protection_lost != lost || g.proxy_drift != drift;
            let became = lost && !g.protection_lost;
            let recovered = connected && tun_expected && !lost && g.protection_lost;
            let new_drift = drift && !g.proxy_drift;
            let became_ok = g.service != "ok" && new == "ok";
            let restore_nrpt = became_ok && g.conn == "off" && g.settings.ai_guard.enabled && !g.ai_guard.exiting;
            g.service = new.into();
            g.protection_lost = lost;
            g.proxy_drift = drift;
            (changed, became, recovered, new_drift, restore_nrpt)
        };
        if restore_nrpt {
            aiguard::sync_disconnected_nrpt(self);
        }
        // A verified Stop remains sufficient for a failed local restore even
        // if the service subsequently stops answering Ping or Status.
        if state == "off" && (ok || self.lock().stop_state.restore_pending()) && self.sysproxy.pending() {
            self.adopt_running_core();
            // The preceding offline patrol may have reported the stale listener.
            // Re-sample so a replacement proxy remains visible after displacement.
            if !self.sysproxy.pending() && self.lock().same_connection(epoch, "off") {
                self.refresh_netguard();
            }
        }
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

    /// 主动刷新一次网络环境检测，更新 `conflict` 与 `corp_vpns` 状态并按需推送给界面。
    /// 即使处于未连接状态，也能提前展示检测到的分流模式企业 VPN 或外部接管冲突。
    pub fn refresh_netguard(&self) {
        let (epoch, state, traffic) = {
            let g = self.lock();
            (g.gen, g.conn.clone(), g.applied.as_ref().unwrap_or(&g.settings.traffic).clone())
        };
        let Ok(report) = self.network_report(&traffic, false) else {
            self.network_check_error(epoch, &state, false);
            return;
        };
        let (changed, conflict_msg) = {
            let mut g = self.lock();
            if !g.same_connection(epoch, &state) || g.pending_stop.is_some() {
                return;
            }
            // A banner refresh can prove a conflict from a partial capture.
            // It cannot clear the failure budget of a serialized live patrol.
            if state == "off" {
                g.network_check_failures = 0;
            }
            let changed = g.conflict != report.conflict || g.corp_vpns != report.corp_vpns;
            let conflict_msg = report.conflict.as_ref().map(|c| c.message.clone());
            if changed {
                g.conflict = report.conflict;
                g.corp_vpns = report.corp_vpns;
            }
            (changed, conflict_msg)
        };
        if let Some(msg) = conflict_msg {
            aiguard::on_netguard_conflict(self, &msg);
        } else {
            aiguard::on_netguard_cleared_disconnected(self);
        }
        if changed {
            self.emit();
        }
    }

    // Only serialized live patrols consume the retry budget. An offline
    // refresh may run concurrently or belong to a different generation.
    fn network_check_error(&self, epoch: u64, state: &str, live: bool) {
        let mut g = self.lock();
        if !g.same_connection(epoch, state) || g.pending_stop.is_some() {
            return;
        }
        if !live && (state != "off" || g.network_check_failures != 0) {
            return;
        }
        g.network_check_failures = g.network_check_failures.saturating_add(1);
        let failures = g.network_check_failures;
        drop(g);
        if failures == 1 {
            log::warn!("network check failed, keeping last known snapshot");
            self.toast("网络检测失败，正在重试", None, "warn");
        } else if failures >= LIVE_CHECK_FAILURE_LIMIT {
            aiguard::stop_unsafe_core(self, epoch, user_error::msg("NETWORK_CHECK_FAILED"), false);
        }
    }

    /// Serialize live decisions with Start/Stop. A pending Stop must finish even if the
    /// competing app has already gone away or the next network sample cannot be collected.
    pub fn check_live_netguard(&self) -> bool {
        let _operation = self.connection_ops.lock().unwrap_or_else(|p| p.into_inner());
        let (epoch, state, recovery) = {
            let g = self.lock();
            if !matches!(g.conn.as_str(), "on" | "down") {
                return false;
            }
            if let Some((reason, conflict)) = g.pending_stop.clone() {
                let epoch = g.gen;
                drop(g);
                aiguard::stop_unsafe_core(self, epoch, &reason, conflict);
                return true;
            }
            (g.gen, g.conn.clone(), g.proxy_recovery)
        };
        let mut restore_exhausted = false;
        match recovery {
            ProxyRecovery::Adopting => self.adopt_supervised(epoch, &state),
            ProxyRecovery::Restoring { port, failures } => {
                let restored = self.sysproxy.restore_listener(port).is_ok();
                let mut g = self.lock();
                if !g.same_connection(epoch, &state) {
                    return false;
                }
                if restored {
                    g.proxy_recovery = ProxyRecovery::None;
                } else {
                    let failures = failures.saturating_add(1);
                    g.proxy_recovery = ProxyRecovery::Restoring { port, failures };
                    restore_exhausted = failures >= LIVE_CHECK_FAILURE_LIMIT;
                }
            }
            ProxyRecovery::None => {}
        }
        let applied = {
            let g = self.lock();
            // A ready controller went through the adoption check and started
            // a new generation. A protected pause still needs a live check.
            if !g.same_connection(epoch, &state) || g.pending_stop.is_some() {
                return true;
            }
            match &g.applied {
                Some(applied) => applied.clone(),
                None if g.proxy_recovery == ProxyRecovery::Adopting => g.settings.traffic.clone(),
                None => return false,
            }
        };
        let report = self.network_report(&applied, false);
        // A confirmed takeover takes precedence, even on the last retry.
        // Otherwise retire the core through confirmed cleanup. If the write
        // still fails, the idle service probe retries from the retained backup.
        if restore_exhausted && !matches!(&report, Ok(r) if r.conflict.is_some()) {
            aiguard::stop_unsafe_core(self, epoch, user_error::msg("NETWORK_CHECK_FAILED"), false);
            return true;
        }
        let Ok(report) = report else {
            self.network_check_error(epoch, &state, true);
            return true;
        };
        let (changed, reload) = {
            let mut g = self.lock();
            if !g.same_connection(epoch, &state) {
                return false;
            }
            g.network_check_failures = 0;
            let changed = g.conflict != report.conflict || g.corp_vpns != report.corp_vpns;
            g.conflict = report.conflict.clone();
            g.corp_vpns = report.corp_vpns;
            let reload = g.conn == "on" && g.applied_corp_vpns.as_ref() != Some(&g.corp_vpns);
            (changed, reload)
        };
        if let Some(c) = report.conflict {
            aiguard::on_netguard_conflict(self, &c.message);
            aiguard::stop_unsafe_core(self, epoch, &c.message, true);
            return true;
        }
        if changed {
            self.emit();
        }
        if reload {
            self.reapply();
        }
        reload
    }

    /// A UI restart (crash, update, quit-without-disconnect) must not hide a tunnel the service
    /// still runs: the core keeps running, the kill switch stays armed and traffic keeps flowing.
    /// Showing 未连接 in that state is wrong, and the user's next click would start a second core.
    /// Re-attach to the recorded clash_api, or restore a stale proxy after a confirmed stop.
    pub fn adopt_running_core(&self) {
        let (epoch, state) = {
            let g = self.lock();
            if (g.conn != "off" && g.proxy_recovery != ProxyRecovery::Adopting)
                || g.clash.is_some()
                || g.pending_stop.is_some()
            {
                return;
            }
            (g.gen, g.conn.clone())
        };
        // Startup, manual connect and the scheduler can all arrive here. Use a
        // single status under the same lock as Start/Stop for both decisions.
        let _op_guard = self.connection_ops.lock().unwrap_or_else(|p| p.into_inner());
        self.adopt_supervised(epoch, &state);
    }

    /// Called under connection_ops, including when a live patrol resumes adoption.
    fn adopt_supervised(&self, epoch: u64, state: &str) {
        {
            let g = self.lock();
            if !g.same_connection(epoch, state) || (state == "down" && g.proxy_recovery != ProxyRecovery::Adopting) {
                return;
            }
        }
        // `running` matters: with `wanted` alone (core crashed, restart pending) `last_listen` may
        // still point at an orphaned core that the service no longer supervises — adopting it would
        // show 已连接 over a process nothing restarts.
        let st = match self.backend.call(&Request::Status) {
            Ok(Response::Status(st)) if st.wanted => st,
            reply => {
                let has_status = matches!(reply, Ok(Response::Status(_)));
                let stopped = confirmed_stopped(reply);
                let mut g = self.lock();
                if !g.same_connection(epoch, state) {
                    return;
                }
                if has_status && !stopped {
                    // New evidence of a running core or protection supersedes
                    // any acknowledgement from an earlier service lifetime.
                    g.stop_state = StopState::Unconfirmed;
                } else if state == "down" && stopped {
                    g.stop_state = StopState::Confirmed;
                    drop(g);
                    aiguard::resolve_unsafe_stop(
                        self,
                        epoch,
                        user_error::msg("NETWORK_CHECK_FAILED"),
                        false,
                        Some(true),
                    );
                } else if state == "off" && (stopped || g.stop_state.restore_pending()) {
                    drop(g);
                    if self.sysproxy.pending() {
                        self.restore_system_proxy();
                    }
                }
                return;
            }
        };
        self.lock().stop_state = StopState::Unconfirmed;
        // Settings are saved before reload. Recover the installed listener even
        // when the requested mode has already switched to TUN-only. Do this
        // before the controller check so protected pauses retain ownership too.
        let mut traffic = self.lock().settings.traffic.clone();
        match self.sysproxy.supervised_proxy() {
            Ok(Some((port, mode))) => {
                traffic.proxy_port = port;
                // Older backups don't distinguish Proxy from Both.
                traffic.mode =
                    mode.unwrap_or(if st.protected || traffic.mode == Mode::Both { Mode::Both } else { Mode::Proxy });
            }
            // During a retry the backup was previously unreadable. Its absence
            // cannot resolve ownership. The live patrol still checks for a
            // takeover and charges this attempt to the same failure budget.
            Ok(None) if state == "down" => return,
            // WFP is armed but no proxy was installed. A saved switch away
            // from TUN must not point WinINet at a merely requested listener.
            Ok(None) if st.protected => traffic.mode = Mode::Tun,
            Ok(None) => {}
            Err(_) => {
                // Requested settings are not evidence of the running mode. Hold
                // the session without publishing a listener or changing WinINet.
                // Only live patrols spend the bounded network-check budget.
                let mut g = self.lock();
                if !g.same_connection(epoch, state) || g.proxy_recovery == ProxyRecovery::Adopting {
                    return;
                }
                g.gen += 1;
                g.reset_group_runtime();
                g.conn = "down".into();
                g.applied = None;
                g.network_check_failures = 0;
                g.proxy_recovery = ProxyRecovery::Adopting;
                let ai_enabled = g.settings.ai_guard.enabled;
                drop(g);
                if ai_enabled {
                    aiguard::apply_nrpt_block(self);
                }
                self.emit();
                return;
            }
        }
        let controller = || {
            let listen = self.lock().settings.last_listen.clone()?;
            let secret = self.secrets.small.clash_secret().ok()?;
            let clash = ClashClient::new(&listen, secret).ok()?;
            self.backend.is_ready(&clash).then_some((listen, Arc::new(clash)))
        };
        let Some((listen, clash)) = st.running.then(controller).flatten() else {
            // The service can report running before the controller is ready.
            // Preserve the supervised session and its proxy during this pause.
            let mut g = self.lock();
            if !g.same_connection(epoch, state) {
                return;
            }
            if state == "off" {
                g.gen += 1;
                g.reset_group_runtime();
            }
            g.conn = "down".into();
            g.network_check_failures = 0;
            g.protection_lost = !st.protected && traffic.mode.tun();
            g.proxy_recovery = ProxyRecovery::None;
            g.applied = Some(traffic);
            drop(g);
            self.emit();
            return;
        };
        let (gen, traffic, ai_guard_enabled) = {
            let mut g = self.lock();
            if !g.same_connection(epoch, state) || g.clash.is_some() {
                return;
            }
            // `protected` = the kill switch is really armed; without it the tunnel is up but the
            // "protection paused" state is the honest one (probe_service keeps checking).
            g.protection_lost = !st.protected && traffic.mode.tun();
            g.conn = if g.protection_lost { "down" } else { "on" }.into();
            g.since = st.since.map(|s| s.saturating_mul(1000));
            g.clash = Some(clash.clone());
            g.network_check_failures = 0;
            g.proxy_recovery = ProxyRecovery::None;
            g.applied = Some(traffic.clone());
            g.applied_corp_vpns = None;
            g.gen += 1;
            g.reset_group_runtime();
            // Adopted process has unknown AI Guard rules (could be pre-enable or stale Protected).
            g.applied_probe_port = None;
            g.ai_guard.applied_routing = None;
            if g.settings.ai_guard.enabled {
                g.ai_guard.state = ofvpn_core::aiguard::AiGuardState::Checking;
            }
            (g.gen, traffic, g.settings.ai_guard.enabled)
        };
        if ai_guard_enabled {
            // CRITICAL: Do NOT clear NRPT before replacing the adopted core with a known fail-closed
            // Checking config. `start_or_defer_core_with_ai_guard` closes existing AI connections,
            // starts fail-closed sing-box, clears NRPT ONLY after `Request::Start` succeeds, and
            // spawns all monitors. On failure, stop the tunnel with NRPT armed so we never fail open.
            log::info!(
                "adopted running core at {listen} with AI Guard enabled; reloading fail-closed before clearing NRPT"
            );
            if let Err(err) = self.start_or_defer_core_with_ai_guard(
                gen,
                Reload::Now,
                true,
                Some(ofvpn_core::aiguard::AiGuardState::Checking),
            ) {
                if !self.aborted(gen) {
                    let is_conflict = err.starts_with("conflict:");
                    let u = user_error::classify_core(&err);
                    log::warn!("ai_guard: fail-closed reload on adopt_running_core failed ({}): {}", u.code, u.detail);
                    aiguard::fail_closed_stop_tunnel(self, &u.msg, is_conflict);
                }
            }
            return;
        }
        // Never reclaim WinINet from another application after a UI restart.
        let check = self.check_start_network(gen, &traffic, StartCheck::Initial).and_then(|_| {
            if self.aborted(gen) {
                return Err("cancelled".into());
            }
            if traffic.mode.system_proxy() && !self.sysproxy.is_applied(traffic.proxy_port) {
                self.sysproxy.apply_if_free_with_mode(
                    traffic.proxy_port,
                    Some(traffic.mode),
                    self.owned_proxy_port(),
                )?;
            }
            Ok(())
        });
        if let Err(e) = check {
            if !self.aborted(gen) {
                let u = user_error::classify_core(&e);
                aiguard::stop_unsafe_core(self, gen, &u.msg, e.starts_with("conflict:"));
            }
            return;
        }
        log::info!("adopted the running core at {listen}");
        self.emit();
        self.spawn_monitor(gen, clash.clone());
        self.spawn_group_monitor(gen, clash.clone());
        self.spawn_traffic(gen, clash.clone());
        self.spawn_exit_ip(gen);
        cages::spawn(self, gen, clash);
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

    pub fn spawn_scheduler(&self) {
        self.spawn_repin_if_stale();
        let probe = self.clone();
        std::thread::spawn(move || {
            probe.adopt_running_core();
            loop {
                let conn = probe.lock().conn.clone();
                if matches!(conn.as_str(), "on" | "down") {
                    probe.check_live_netguard();
                } else if conn == "off" {
                    probe.refresh_netguard();
                }
                if probe.lock().pending_stop.is_none() {
                    probe.probe_service();
                }
                // Keep retrying local restoration on the cleanup interval even
                // after Stop has been acknowledged and the tunnel is off.
                let (connected, cleanup) = {
                    let g = probe.lock();
                    (matches!(g.conn.as_str(), "on" | "down"), g.cleanup_pending())
                };
                let interval = if cleanup {
                    5
                } else if connected {
                    2
                } else {
                    30
                };
                // Don't delay the first live check by a whole offline polling interval.
                for _ in 0..interval {
                    std::thread::sleep(Duration::from_secs(1));
                    let g = probe.lock();
                    if connected != matches!(g.conn.as_str(), "on" | "down") || cleanup != g.cleanup_pending() {
                        break;
                    }
                }
            }
        });
        // 启动后延迟 15 秒检查一次是否到达 24 小时更新检查周期（静默检查 + 自动预下载，仅亮红点提示）
        {
            let me = self.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(15));
                let due = {
                    let g = me.lock();
                    g.settings.auto_check_update
                        && g.settings
                            .last_update_check_at
                            .is_none_or(|t| now_s().saturating_sub(t) >= updater::CHECK_INTERVAL_SECS)
                };
                if due {
                    let _ = me.check_update(false);
                }
            });
        }
        let me = self.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(600));
            let due_update = {
                let g = me.lock();
                g.settings.auto_check_update
                    && g.settings
                        .last_update_check_at
                        .is_none_or(|t| now_s().saturating_sub(t) >= updater::CHECK_INTERVAL_SECS)
            };
            me.refresh_background();
            me.run_scheduled_test();
            if due_update {
                let _ = me.check_update(false);
            }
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
        {
            let mut g = self.lock();
            if matches!(g.update.status.as_str(), "checking" | "downloading") {
                return Ok(g.update.clone());
            }
            g.update.status = "checking".into();
            g.update.error = None;
        }
        self.emit();

        let agent = self.update_agent();
        let manifest = match updater::fetch_manifest(
            &agent,
            &self.update_endpoints,
            &self.update_pubkey_hex,
            self.update_allow_http_loopback,
        ) {
            Ok(m) => m,
            Err(e) => {
                log::warn!("update check failed: {e}");
                let code_str = if e.ends_with(updater::MISSING_ARM64_INSTALLER) {
                    "UPDATE_ARM64_UNAVAILABLE"
                } else if e.contains("signature") {
                    "UPDATE_SIG_INVALID"
                } else {
                    "UPDATE_CHECK_FAILED"
                };
                let u = code(code_str, e);
                let mut g = self.lock();
                if g.update.latest_version.is_some() && g.update.downloaded_path.is_some() {
                    g.update.status = "ready".into();
                } else {
                    g.update.status = "error".into();
                }
                g.update.error = Some(u.msg.clone());
                drop(g);
                self.emit();
                return if manual { Err(u) } else { Ok(self.lock().update.clone()) };
            }
        };

        let checked_at = now_s();
        let current_ver = self.lock().update.current_version.clone();
        if !updater::is_newer(&manifest.version, &current_ver) {
            {
                let mut g = self.lock();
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
            }
            self.save_settings();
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

        let (already_downloading, state_now) = {
            let mut g = self.lock();
            g.settings.last_update_check_at = Some(checked_at);
            let show_badge = g.settings.skipped_update_version.as_deref() != Some(manifest.version.as_str());
            let same_downloading = g.update.status == "downloading"
                && g.update.latest_version.as_deref() == Some(manifest.version.as_str());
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
            (same_downloading, g.update.clone())
        };
        self.save_settings();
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
                        let active = {
                            let mut g = me.lock();
                            if g.update_cancel.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &cancel)) {
                                g.update.downloaded_bytes = done;
                                g.update.total_bytes = total;
                                true
                            } else {
                                false
                            }
                        };
                        if active {
                            me.emit();
                        }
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
                        if !g.update_cancel.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &cancel))
                            || g.update_manifest.as_ref().is_some_and(|m| m.version != manifest.version)
                        {
                            return;
                        }
                        g.update_cancel = None;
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
                    let updated = {
                        let mut g = me.lock();
                        if g.update_cancel.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &cancel)) {
                            g.update_cancel = None;
                            if g.update.status == "downloading" {
                                g.update.status =
                                    if g.update.latest_version.is_some() { "available" } else { "idle" }.into();
                                g.update.downloaded_bytes = 0;
                            }
                            true
                        } else {
                            false
                        }
                    };
                    if updated {
                        me.emit();
                    }
                }
                Err(e) => {
                    log::warn!("update download failed: {e}");
                    let code_str = if e.contains("sha256") || e.contains("signature") {
                        "UPDATE_SIG_INVALID"
                    } else {
                        "UPDATE_DOWNLOAD_FAILED"
                    };
                    let u = code(code_str, e);
                    let updated = {
                        let mut g = me.lock();
                        if g.update_cancel.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &cancel)) {
                            g.update_cancel = None;
                            g.update.status = "error".into();
                            g.update.downloaded_bytes = 0;
                            g.update.downloaded_path = None;
                            g.update.error = Some(u.msg.clone());
                            true
                        } else {
                            false
                        }
                    };
                    if updated {
                        me.emit();
                        if manual_feedback {
                            me.toast(&u.msg, None, "bad");
                        }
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
            let manifest =
                g.update_manifest.clone().ok_or_else(|| code("UPDATE_NOT_READY", "missing update manifest"))?;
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

        if self.lock().ai_guard.exiting {
            return Ok(false);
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

        if self.lock().ai_guard.exiting {
            drop(_locked_installer);
            return Ok(false);
        }

        let res = match &self.update_installer_launcher {
            Some(f) => f(&path),
            None => platform::launch_installer_update(&path),
        };
        drop(_locked_installer);
        res.map_err(|e| code("UPDATE_INSTALL_FAILED", e))?;
        // 安装器已成功启动且应用即将退出：在后台线程清理本应用创建的 NRPT 规则，
        // 避免滞留阻断规则，也避免退出钩子在 UI 主线程做阻塞 IPC。
        self.ai_guard_prepare_exit();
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
            let clean_summary: String =
                summary.unwrap_or("").trim().chars().filter(|c| !c.is_control()).take(100).collect();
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
        let mut u =
            url::Url::parse(&format!("{}/issues/new", updater::GITHUB_REPO_URL)).expect("static GitHub issue URL");
        u.query_pairs_mut().append_pair("title", &title).append_pair("labels", labels).append_pair("body", &body);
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
        if reason == "route" {
            // Changes to routes alone need no IPv6 or AI Guard restart.
            if self.lock().conn == "off" {
                self.refresh_netguard();
            } else {
                self.check_live_netguard();
            }
            return;
        }
        let snapshot = {
            let mut g = self.lock();
            if g.conn == "off" {
                g.net_resume_trailing = None;
                drop(g);
                self.refresh_netguard();
                return;
            }
            if !matches!(g.conn.as_str(), "on" | "down") {
                g.net_resume_trailing = None;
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
                            let pending = me.lock().net_resume_trailing.take();
                            if let Some(r) = pending {
                                me.on_network_or_power_resume(&r);
                            }
                        });
                    }
                    return;
                }
            }
            g.last_net_resume = Some(Instant::now());
            g.net_resume_trailing = None;
            let cur_v6 = g.applied.as_ref().map(|a| a.ipv6).unwrap_or(false);
            (g.gen, g.settings.traffic.ipv6, cur_v6)
        };
        let (gen, want_v6, cur_v6) = snapshot;
        if self.check_live_netguard() {
            return;
        }
        let avail_v6 = self.ipv6_available();
        let target_v6 = want_v6 && avail_v6;
        let ai_guard_enabled = self.lock().settings.ai_guard.enabled;
        if target_v6 != cur_v6 || ai_guard_enabled {
            if ai_guard_enabled {
                log::info!("resume ({reason}): AI Guard enabled, switching to fail-closed check and reapplying");
            } else {
                log::info!("resume ({reason}): ipv6 availability changed ({cur_v6} -> {target_v6}), reapplying");
            }
            self.reapply();
        } else if self.lock().gen == gen {
            log::info!("resume ({reason}): refreshing exit ip");
            self.spawn_exit_ip(gen);
        }
    }

    // ── AI Guard (AI 防泄露) ──

    pub fn ai_guard_status(&self) -> ofvpn_core::aiguard::AiGuardStatus {
        aiguard::status(self)
    }

    pub fn ai_guard_config(&self) -> ofvpn_core::aiguard::AiGuardConfig {
        aiguard::config(self)
    }

    pub fn ai_guard_set_config(
        &self,
        config: ofvpn_core::aiguard::AiGuardConfig,
    ) -> Result<ofvpn_core::aiguard::AiGuardStatus, String> {
        aiguard::set_config(self, config)
    }

    pub fn ai_guard_candidates(&self) -> Vec<crate::stability::AiLineCandidate> {
        aiguard::candidates(self)
    }

    pub fn ai_guard_retry(&self) -> Result<ofvpn_core::aiguard::AiGuardStatus, String> {
        aiguard::retry(self)
    }

    pub fn ai_guard_confirm_ip(&self) -> Result<ofvpn_core::aiguard::AiGuardStatus, String> {
        aiguard::confirm_ip(self)
    }

    pub fn ai_guard_locale_preview(&self) -> crate::locale_align::LocalePreview {
        aiguard::locale_preview(self)
    }

    pub fn ai_guard_align_locale(&self) -> Result<crate::locale_align::AlignResult, String> {
        aiguard::align_locale(self)
    }

    pub fn ai_guard_restore_locale(&self) -> Result<crate::locale_align::RestoreResult, String> {
        aiguard::restore_locale(self)
    }

    /// 干净退出应用前清理本功能创建的 `ofvpn-aiguard-*` NRPT 规则（关闭窗口到托盘不调用）。
    pub fn ai_guard_prepare_exit(&self) {
        aiguard::prepare_exit(self);
    }

    /// 退出流程异常中止且应用继续运行时恢复 AI 防泄露未连接阻断。
    pub fn ai_guard_restore_after_failed_exit(&self) {
        aiguard::restore_after_failed_exit(self);
    }

    /// Stop the core (quit). The kill switch is explicit-disconnect only.
    pub fn shutdown(&self) {
        if self.lock().conn != "off" {
            self.disconnect();
        }
        self.save_stats();
        self.ai_guard_prepare_exit();
    }
}

/// 匹配文本中的敏感键值凭据（如 `{"password": "..."}`、`password = ...`、`password is ...`、`Bearer ...`），
/// 返回需要替换为 `[REDACTED]` 的字节区间 `(val_start, val_end)`；空引号值返回 `None`。
fn match_sensitive_kv(raw: &str, i: usize) -> Option<(usize, usize)> {
    let boundary_ok = i == 0 || !raw[..i].chars().next_back().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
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
        const KEYS: &[&str] = &[
            "authorization",
            "x-api-key",
            "private_key",
            "privatekey",
            "upload_key",
            "uploadkey",
            "api_key",
            "apikey",
            "password",
            "passwd",
            "token",
            "secret",
        ];
        let key =
            KEYS.iter().find(|k| bytes.len() >= k.len() && bytes[..k.len()].eq_ignore_ascii_case(k.as_bytes()))?;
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
        cur = skip_hspace(cur);
        if *key == "authorization" {
            for scheme in [b"bearer".as_slice(), b"basic".as_slice()] {
                if bytes.len() > cur + scheme.len()
                    && bytes[cur..cur + scheme.len()].eq_ignore_ascii_case(scheme)
                    && matches!(bytes[cur + scheme.len()], b' ' | b'\t')
                {
                    cur = skip_hspace(cur + scheme.len());
                    break;
                }
            }
        }
        cur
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
        ("shadowsocks://", true),
        ("wireguard://", true),
        ("wg://", true),
        ("ssr://", true),
        ("socks5h://", true),
        ("socks5://", true),
        ("socks4a://", true),
        ("socks4://", true),
        ("socks://", true),
        ("clash://", true),
        ("ofvpn://", true),
        ("https://", false),
        ("http://", false),
    ];
    while i < b.len() {
        let rest = &raw[i..];
        let lower_prefix: String = rest.chars().take(16).collect::<String>().to_ascii_lowercase();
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
        if rest.len() >= 36 && rest.as_bytes()[..36].is_ascii() {
            let cand = &rest[..36];
            let bytes = cand.as_bytes();
            let is_uuid = bytes[8] == b'-'
                && bytes[13] == b'-'
                && bytes[18] == b'-'
                && bytes[23] == b'-'
                && bytes.iter().enumerate().all(|(idx, c)| matches!(idx, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit());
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

mod aiguard;
mod cages;
pub use cages::{CageDiagItem, CageSummary, CageTelemetryReport, Launched, UiObservedHost};
mod reload;
mod subscription_groups;
#[cfg(test)]
mod ipc_tests {
    use super::*;

    #[test]
    fn start_reports_protection_separately_from_readiness() {
        let mut st = CoreStatus { running: true, wanted: true, ..CoreStatus::default() };
        assert!(!start_protection_lost(&st, false).unwrap());
        assert!(start_protection_lost(&st, true).unwrap());
        st.protected = true;
        assert!(!start_protection_lost(&st, true).unwrap());
        st.wanted = false;
        assert!(start_protection_lost(&st, true).is_err());
    }

    #[test]
    fn unknown_or_restarting_service_cannot_confirm_proxy_cleanup() {
        assert!(!confirmed_stopped(Err("timeout".into())));
        assert!(!confirmed_stopped(Ok(Response::Error { message: "busy".into() })));
        for st in [
            CoreStatus { wanted: true, ..Default::default() },
            CoreStatus { protected: true, ..Default::default() },
            CoreStatus { running: true, ..Default::default() },
        ] {
            assert!(!confirmed_stopped(Ok(Response::Status(st))));
        }
        assert!(confirmed_stopped(Ok(Response::Status(CoreStatus::default()))));
    }

    #[test]
    fn delayed_probes_and_adoption_cannot_cross_a_disconnect() {
        let mut g = Inner { conn: "on".into(), gen: 4, ..Default::default() };
        assert!(g.same_connection(4, "on"));
        g.conn = "connecting".into();
        assert!(!g.same_connection(4, "on"));
        g.gen += 1;
        g.conn = "off".into();
        assert!(!g.same_connection(4, "off"));
        assert!(g.same_connection(5, "off"));
    }
}

#[cfg(test)]
mod tests;

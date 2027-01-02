//! AI 防泄露（AI Guard）运行期状态机、生命周期协调、连接切断、稳定率追踪与公共控制器 API。
//!
//! 安全不变量：
//! * **Fail-closed**：`GenOptions.ai_guard.pinned_outbound_tag` 仅在 `AiGuardState::Protected`
//!   且固定节点以精确 ID 存在为具体单节点或 `isp-exit` 时为 `Some(tag)`；其余任何状态
//!   （`Checking` / `LineDropped` / `IpChanged` / `ConflictBlocked` / 节点缺失）必须为 `None`。
//! * **严禁模糊替换**：订阅删除固定节点时视为故障（`LineDropped`），绝不按相似名称自动替换。
//! * **过渡顺序**：
//!   - 断开前：先下发 `Request::SetAiDnsBlock` 启用 NRPT，再停止隧道，最后进入 `DisconnectedBlocked`。
//!   - 连接 / 切主线 / 唤醒 / 重载：先切 `Checking`（fail-closed）启动或重载隧道，确认隧道已就绪后
//!     再下发 `Request::ClearAiDnsBlock`，随后核验固定节点健康、IPv4 出口与公司 VPN 排除网段，
//!     全部通过后才切入 `Protected` 并重载放行。
//! * **告警去重与静默恢复**：同一故障只发一次通知；同一固定线路以相同 IPv4 恢复时静默恢复。
//! * **干净退出**：仅在完全退出应用时调用 `prepare_exit` 清除 `ofvpn-aiguard-*` NRPT 规则；
//!   关闭窗口到托盘不清除。

use super::{now_s, cages, AiGuardAlert, Ctl, Inner, Reload, PROBE_PRIMARY};
use crate::locale_align::{self, AlignResult, LocalePreview, RestoreResult};
use crate::stability::{self, AiLineCandidate, CandidateInput, ProbeSample, StabilityTracker, STABILITY_FILENAME};
use ofvpn_core::aiguard::{
    blocked_telemetry_domains, check_corp_vpn_cidr_conflict, nrpt_block_domains, protected_domains, AiGuardConfig,
    AiGuardRouting, AiGuardState, AiGuardStatus, LineType,
};
use ofvpn_core::clash::{ClashClient, Connection, DelayHistorySample};
use ofvpn_core::ipc::{Request, Response};
use ofvpn_core::singbox::{is_reserved_node_tag, TAG_ISP};
use ofvpn_core::version::CoreVersion;
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// 已连接状态下定期复核固定线路健康与出口 IP 的间隔。
pub(super) const POLL: Duration = Duration::from_secs(20);

/// 固定线路探测结果（生产环境由 Clash API + 出口探测产出，测试可确定性注入）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AiGuardProbeResult {
    pub reachable: bool,
    pub latency_ms: Option<u32>,
    pub egress_ipv4: Option<String>,
    pub ai_resolved_ips: Vec<IpAddr>,
}

pub(crate) type AiGuardProbe = Arc<dyn Fn(&str) -> AiGuardProbeResult + Send + Sync>;

/// 显式探活（`run_test` / `test_nodes` / `verify_once` / 实时 `active_probe`）写入的最近样本记录，
/// 用于避免随后一次 `spawn_monitor` 轮询 `/proxies` 时把同一条探活历史重复记账。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DirectProbeRecord {
    pub ts_secs: u64,
    pub latency_ms: Option<u32>,
}

/// 显式探活与 `/proxies` 历史时间对齐的最大容差（秒）。
const DIRECT_PROBE_DEDUP_WINDOW_SECS: u64 = 15;

/// 保存在 `Controller`（`Inner`）中的 AI 防泄露运行期状态（非持久化）。
#[derive(Debug, Clone, Default)]
pub(super) struct AiGuardRuntime {
    pub state: AiGuardState,
    pub observed_egress_ip: Option<String>,
    pub reason: Option<String>,
    pub corp_vpn_conflict: Option<String>,
    /// 当前活跃故障的去重键；同一故障只通知一次，恢复至 `Protected` 时静默清空。
    pub notified_incident: Option<String>,
    /// 24 小时逐节点可用率与抖动本地追踪器。
    pub stability: StabilityTracker,
    /// 当前正在运行的 sing-box 实际生效的 AI 防泄露路由快照（仅在 `Request::Start` 成功后更新，Stop / 接管未知内核时清空）。
    pub applied_routing: Option<AiGuardRouting>,
    /// 最近一次已写入稳定率追踪器的 Clash `/proxies` 延迟历史时间戳，用于跨 `spawn_monitor` 轮询去重。
    pub last_seen_probe_times: HashMap<String, String>,
    /// 最近一次显式探活写入记录，防止随后 3 秒内 `/proxies` 露出同一条历史时重复计数。
    pub recent_direct_probes: HashMap<String, DirectProbeRecord>,
    /// 应用正在干净退出或退出以安装更新（仅内存态，绝不持久化）：
    /// 置位后阻止后台定时器、在途刷新或断连流程在退出清理后重新下发 NRPT 规则。
    pub exiting: bool,
    // A failed or partial Set can still leave service rules behind. Only a
    // successful Clear acknowledges their removal. Writes hold nrpt_ops.
    nrpt_pending: bool,
}

impl AiGuardRuntime {
    pub(super) fn load(config_dir: &Path, enabled: bool) -> Self {
        let stability = StabilityTracker::load_and_prune(&config_dir.join(STABILITY_FILENAME), now_s());
        Self {
            state: if enabled { AiGuardState::DisconnectedBlocked } else { AiGuardState::Off },
            observed_egress_ip: None,
            reason: None,
            corp_vpn_conflict: None,
            notified_incident: None,
            stability,
            applied_routing: None,
            last_seen_probe_times: HashMap::new(),
            recent_direct_probes: HashMap::new(),
            exiting: false,
            nrpt_pending: false,
        }
    }

    /// 返回当前正在运行的 sing-box 是否已经对 `cfg` 的全部受保护域名与遥测域名实施了 fail-closed 阻断。
    pub(super) fn enforces_fail_closed(&self, cfg: &AiGuardConfig) -> bool {
        let Some(applied) = self.applied_routing.as_ref() else {
            return false;
        };
        if applied.pinned_outbound_tag.is_some() {
            return false;
        }
        let want_protected = protected_domains(cfg);
        let want_telemetry = blocked_telemetry_domains(cfg);
        want_protected.iter().all(|d| applied.protected_domains.contains(d))
            && want_telemetry.iter().all(|d| applied.telemetry_domains.contains(d))
    }

    /// 当 AI Guard 开启且运行中的 sing-box 尚未对当前域名集合实施 fail-closed 阻断时返回 `true`。
    pub(super) fn needs_fail_closed_reload(&self, cfg: &AiGuardConfig) -> bool {
        cfg.enabled && !self.enforces_fail_closed(cfg)
    }

    /// 返回当前运行中的 sing-box 是否已按 `cfg` 与 `pinned_id` 生效 `Protected` 路由。
    pub(super) fn matches_protected(&self, cfg: &AiGuardConfig, pinned_id: &str) -> bool {
        let Some(applied) = self.applied_routing.as_ref() else {
            return false;
        };
        applied.pinned_outbound_tag.as_deref() == Some(pinned_id)
            && applied.protected_domains == protected_domains(cfg)
            && applied.telemetry_domains == blocked_telemetry_domains(cfg)
    }

    pub(super) fn mark_direct_probe(&mut self, node_id: &str, ts_secs: u64, latency_ms: Option<u32>) {
        self.recent_direct_probes.retain(|_, r| ts_secs.saturating_sub(r.ts_secs) <= DIRECT_PROBE_DEDUP_WINDOW_SECS * 2);
        self.recent_direct_probes.insert(node_id.to_owned(), DirectProbeRecord { ts_secs, latency_ms });
    }
}

/// 解析 Clash API `/proxies` 返回的 RFC3339 时间戳（支持 `Z`、小数秒与 `±HH:MM` 偏移）为 Unix 秒。
fn parse_rfc3339_unix_secs(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 20 {
        return None;
    }
    let d2 = |i: usize| -> Option<i64> {
        let a = b.get(i)?.checked_sub(b'0')?;
        let c = b.get(i + 1)?.checked_sub(b'0')?;
        if a > 9 || c > 9 {
            return None;
        }
        Some(i64::from(a * 10 + c))
    };
    let year = d2(0)? * 100 + d2(2)?;
    if b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let month = d2(5)?;
    let day = d2(8)?;
    let hour = d2(11)?;
    let min = d2(14)?;
    let sec = d2(17)?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let mut pos = 19;
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_start = pos;
        while b.get(pos).is_some_and(|c| c.is_ascii_digit()) {
            pos += 1;
        }
        if pos == frac_start {
            return None;
        }
    }
    let tz_offset_secs: i64 = match *b.get(pos)? {
        b'Z' | b'z' => {
            pos += 1;
            0
        }
        sign @ (b'+' | b'-') => {
            let tz_h = d2(pos + 1)?;
            if b.get(pos + 3) != Some(&b':') {
                return None;
            }
            let tz_m = d2(pos + 4)?;
            if tz_h > 23 || tz_m > 59 {
                return None;
            }
            pos += 6;
            let mag = tz_h * 3600 + tz_m * 60;
            if sign == b'+' { mag } else { -mag }
        }
        _ => return None,
    };
    if pos != b.len() {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let secs = days * 86400 + hour * 3600 + min * 60 + sec - tz_offset_secs;
    u64::try_from(secs).ok()
}

/// 精确校验 `id` 是否为当前配置中真实存在的具体出站（具体单节点或启用中的 `isp-exit`）。
/// 绝不匹配 `auto` / `proxy` / `direct` / `block` / 策略组，也绝不做相似名称模糊替换。
pub(crate) fn is_concrete_outbound(id: &str, concrete_node_tags: &[String], has_isp_exit: bool) -> bool {
    if id.is_empty() || id.trim() != id {
        return false;
    }
    if id == TAG_ISP {
        return has_isp_exit;
    }
    if is_reserved_node_tag(id) || id.starts_with("group-") {
        return false;
    }
    concrete_node_tags.iter().any(|t| t == id)
}

/// 校验某个节点 ID 在语法上是否为合法的具体固定出口（非保留标签、非策略组）。
fn is_valid_pinned_target(g: &Inner, id: &str, allow_existing_isp: bool) -> bool {
    if id.is_empty() || id.trim() != id || id.chars().any(char::is_control) {
        return false;
    }
    if id == TAG_ISP {
        return g.settings.isp.enabled || allow_existing_isp;
    }
    let lower = id.to_ascii_lowercase();
    if is_reserved_node_tag(id)
        || is_reserved_node_tag(&lower)
        || lower.starts_with("group-")
        || lower.starts_with("group:")
        || lower.starts_with("grp-")
    {
        return false;
    }
    if g.settings.routing.groups.iter().any(|gr| gr.id == id || gr.name == id) {
        return false;
    }
    !matches!(
        lower.as_str(),
        "auto"
            | "proxy"
            | "direct"
            | "block"
            | "reject"
            | "dns-out"
            | "selector"
            | "urltest"
            | "url-test"
            | "fallback"
            | "load-balance"
            | "loadbalance"
            | "global"
            | "match"
            | "compatible"
    )
}

/// 为 `singbox::generate` 构造 `GenOptions.ai_guard` 路由指令。
///
/// * 未启用 AI 防泄露时返回 `None`。
/// * 已启用时返回 `Some(AiGuardRouting)`；其中 `pinned_outbound_tag` 仅在
///   `state == AiGuardState::Protected` 且固定出站以精确 ID 存在时为 `Some(tag)`，
///   其他任何状态或节点缺失时必须为 `None`（fail-closed）。
pub(crate) fn build_routing(
    cfg: &AiGuardConfig,
    state: AiGuardState,
    concrete_node_tags: &[String],
    has_isp_exit: bool,
) -> Option<AiGuardRouting> {
    if !cfg.enabled {
        return None;
    }
    let protected = protected_domains(cfg);
    let telemetry = blocked_telemetry_domains(cfg);
    let pinned_outbound_tag = if state == AiGuardState::Protected {
        cfg.pinned_node_id
            .as_deref()
            .filter(|id| is_concrete_outbound(id, concrete_node_tags, has_isp_exit))
            .map(str::to_owned)
    } else {
        None
    };
    Some(AiGuardRouting {
        protected_domains: protected,
        telemetry_domains: telemetry,
        pinned_outbound_tag,
    })
}

fn domain_matches_any(host: &str, domains: &[String]) -> bool {
    domains.iter().any(|d| {
        host == d
            || (host.len() > d.len()
                && host.ends_with(d.as_str())
                && host.as_bytes()[host.len() - d.len() - 1] == b'.')
    })
}

/// 判断单条活跃连接是否命中 AI 防泄露保护或遥测域名。
pub(crate) fn is_ai_connection(conn: &Connection, domains: &[String]) -> bool {
    if domains.is_empty() {
        return false;
    }
    let host = ofvpn_core::intel::normalize_host(conn.host());
    if !host.is_empty() && domain_matches_any(&host, domains) {
        return true;
    }
    let payload = ofvpn_core::intel::normalize_host(&conn.rule_payload);
    !payload.is_empty() && domain_matches_any(&payload, domains)
}

/// 收集当前全部生效的企业 VPN 排除网段（自动检测子网、网关端点 IP 及手动补充网段）。
pub(super) fn collect_corp_excluded_cidrs(g: &Inner) -> Vec<String> {
    let mut cidrs = BTreeSet::new();
    for vpn in &g.corp_vpns {
        for subnet in &vpn.subnets {
            let trimmed = subnet.trim();
            if !trimmed.is_empty() {
                cidrs.insert(trimmed.to_owned());
            }
        }
        for ep in &vpn.endpoint_ips {
            let trimmed = ep.trim();
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                let host_cidr = if ip.is_ipv4() { format!("{ip}/32") } else { format!("{ip}/128") };
                cidrs.insert(host_cidr);
            } else if !trimmed.is_empty() {
                cidrs.insert(trimmed.to_owned());
            }
        }
    }
    let traffic = &g.settings.traffic;
    if let Some(split) = traffic.split_tunnel.as_ref().filter(|_| traffic.mode.tun()) {
        if let Ok(active) = split.normalized() {
            cidrs.extend(active.cidrs);
        }
    }
    for extra in &traffic.corp_vpn_manual.extra_cidrs {
        let trimmed = extra.trim();
        if !trimmed.is_empty() {
            cidrs.insert(trimmed.to_owned());
        }
    }
    cidrs.into_iter().collect()
}

/// 返回当前配置下所有可进入 sing-box 且可作为具体出站的节点标签（与 `singbox::generate` 同口径）。
pub(super) fn usable_concrete_node_tags(g: &Inner) -> Vec<String> {
    let core = CoreVersion::parse(&g.settings.core_version)
        .unwrap_or(CoreVersion { major: 1, minor: 14, patch: 4 });
    let (_, source_ids) = Ctl::all_nodes_with_source(g);
    let expanded = Ctl::expanded_nodes(g);
    let mut seen = BTreeSet::new();
    let mut tags = Vec::new();
    for n in &expanded {
        if matches!(n.name.as_str(), "" | "." | "..")
            || n.name.trim() != n.name
            || n.name.contains(char::is_control)
            || is_reserved_node_tag(&n.name)
            || !seen.insert(n.name.clone())
        {
            continue;
        }
        if Ctl::node_skip_reason(g, n, &core).is_some() {
            continue;
        }
        if !Ctl::node_in_isp_entry(&g.settings.isp, n, &source_ids) {
            continue;
        }
        tags.push(n.name.clone());
    }
    tags
}

/// 固定 ISP 出口的展示名称与线路类型。
/// 仅当 `exit_kind == "node"` 且配置了具体节点名时按该节点名推断类型；
/// 退回到通用占位标签「固定 ISP 出口」（如手填 SOCKS5/HTTP 服务器地址）时必须标记 `LineType::Unknown`，
/// 绝不因标签含 "ISP" 而猜成「家宽」。
fn isp_exit_display(isp: &crate::settings::IspSettings) -> (String, LineType) {
    if isp.exit_kind == "node" {
        if let Some(node_name) = isp.exit_node.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let line_type = stability::infer_line_type(node_name, None);
            return (node_name.to_owned(), line_type);
        }
    }
    ("固定 ISP 出口".into(), LineType::Unknown)
}

fn pinned_node_display(g: &Inner) -> (Option<String>, LineType) {
    let Some(id) = g.settings.ai_guard.pinned_node_id.as_deref() else {
        return (None, LineType::Unknown);
    };
    if id == TAG_ISP {
        let (name, line_type) = isp_exit_display(&g.settings.isp);
        return (Some(name), line_type);
    }
    let line_type = stability::infer_line_type(id, None);
    (Some(id.to_owned()), line_type)
}

pub(super) fn status_from_inner(g: &Inner) -> AiGuardStatus {
    let cfg = &g.settings.ai_guard;
    let state = if cfg.enabled { g.ai_guard.state } else { AiGuardState::Off };
    let (pinned_node_name, pinned_line_type) = pinned_node_display(g);
    AiGuardStatus {
        state,
        enabled: cfg.enabled,
        pinned_node_id: cfg.pinned_node_id.clone(),
        pinned_node_name,
        pinned_line_type,
        pinned_egress_ip: cfg.pinned_egress_ip.clone(),
        observed_egress_ip: g.ai_guard.observed_egress_ip.clone(),
        enabled_services: cfg.effective_services(),
        block_telemetry: cfg.block_telemetry,
        reason: g.ai_guard.reason.clone(),
        corp_vpn_conflict: g.ai_guard.corp_vpn_conflict.clone(),
    }
}

// ───────────────────────────── NRPT 规则下发 ─────────────────────────────

fn apply_nrpt_block_locked(ctl: &Ctl, cfg: &AiGuardConfig) {
    if !cfg.enabled {
        clear_nrpt_block_locked(ctl);
        return;
    }
    let domains = nrpt_block_domains(cfg);
    if domains.is_empty() {
        clear_nrpt_block_locked(ctl);
        return;
    }
    ctl.lock().ai_guard.nrpt_pending = true;
    match ctl.backend.call(&Request::SetAiDnsBlock { domains }) {
        Ok(Response::Status(_)) => {}
        Ok(Response::Error { message }) => {
            log::warn!("ai_guard: SetAiDnsBlock rejected by service: {message}");
        }
        Ok(other) => {
            log::warn!("ai_guard: SetAiDnsBlock unexpected response: {other:?}");
        }
        Err(e) => {
            log::warn!("ai_guard: SetAiDnsBlock failed: {e}");
        }
    }
}

fn clear_nrpt_block_locked(ctl: &Ctl) {
    match ctl.backend.call(&Request::ClearAiDnsBlock) {
        Ok(Response::Status(_)) => ctl.lock().ai_guard.nrpt_pending = false,
        Ok(Response::Error { message }) => {
            log::warn!("ai_guard: ClearAiDnsBlock rejected by service: {message}");
        }
        Ok(other) => {
            log::warn!("ai_guard: ClearAiDnsBlock unexpected response: {other:?}");
        }
        Err(e) => {
            log::warn!("ai_guard: ClearAiDnsBlock failed: {e}");
        }
    }
}

/// 下发未连接阻断（Windows NRPT）规则；在 `nrpt_ops` 锁内重读实时配置，若配置关闭或无域名则清除，
/// 若应用已进入干净退出流程则跳过，绝不在退出清理后重新安装规则。
pub(super) fn apply_nrpt_block(ctl: &Ctl) {
    let _nrpt = ctl.nrpt_ops.lock().unwrap_or_else(|p| p.into_inner());
    let cfg = {
        let g = ctl.lock();
        if g.ai_guard.exiting {
            return;
        }
        g.settings.ai_guard.clone()
    };
    apply_nrpt_block_locked(ctl, &cfg);
}

/// 仅在当前仍处于未连接、未进入退出流程且启用 AI Guard 时，向服务核验并按需修复 NRPT 规则与 WFP sinkhole 阻断。
/// 在 `nrpt_ops` 锁内重读 `exiting`、`conn` 与实时配置，避免与连接建立、设置变更、关闭 AI Guard 或干净退出发生乱序竞态。
pub(super) fn sync_disconnected_nrpt(ctl: &Ctl) {
    let _nrpt = ctl.nrpt_ops.lock().unwrap_or_else(|p| p.into_inner());
    let cfg = {
        let g = ctl.lock();
        if g.ai_guard.exiting || g.conn != "off" || !g.settings.ai_guard.enabled {
            return;
        }
        g.settings.ai_guard.clone()
    };
    apply_nrpt_block_locked(ctl, &cfg);
}

/// 清除本应用创建的全部 `ofvpn-aiguard-*` NRPT 规则。
pub(super) fn clear_nrpt_block(ctl: &Ctl) {
    let _nrpt = ctl.nrpt_ops.lock().unwrap_or_else(|p| p.into_inner());
    clear_nrpt_block_locked(ctl);
}

/// 应用启动时（已启用 AI 防泄露且尚未连接）：立即应用 NRPT 阻断规则。
pub(super) fn on_startup(ctl: &Ctl) {
    let should_sync = {
        let mut g = ctl.lock();
        if !g.settings.ai_guard.enabled {
            g.ai_guard.state = AiGuardState::Off;
            return;
        }
        if g.conn != "off" {
            return;
        }
        if g.ai_guard.state == AiGuardState::Off {
            g.ai_guard.state = AiGuardState::DisconnectedBlocked;
        }
        true
    };
    if should_sync {
        sync_disconnected_nrpt(ctl);
    }
}

/// 应用干净退出前调用：在 `nrpt_ops` 锁内标记退出态并移除本功能创建的 NRPT 规则（关闭到托盘不调用）。
/// 不修改持久化设置，下次启动会按已保存设置恢复保护；退出期间任何在途或后续刷新均不会重装 NRPT。
pub(super) fn prepare_exit(ctl: &Ctl) {
    let _nrpt = ctl.nrpt_ops.lock().unwrap_or_else(|p| p.into_inner());
    ctl.lock().ai_guard.exiting = true;
    clear_nrpt_block_locked(ctl);
}

fn enforced_in_tunnel(g: &Inner) -> bool {
    let cfg = &g.settings.ai_guard;
    g.conn == "on"
        && g.clash.is_some()
        && g.conflict.is_none()
        && g.ai_guard.corp_vpn_conflict.is_none()
        && !g.protection_lost
        && !g.proxy_drift
        && (g.ai_guard.enforces_fail_closed(cfg)
            || (g.ai_guard.state == AiGuardState::Protected
                && cfg.pinned_node_id.as_deref().is_some_and(|id| g.ai_guard.matches_protected(cfg, id))))
}

fn guard_active(ctl: &Ctl, epoch: u64) -> bool {
    let g = ctl.lock();
    g.gen == epoch && g.conn != "off" && g.settings.ai_guard.enabled && !g.ai_guard.exiting
}

/// Start and config reuse can finish while failed-exit recovery is waiting for
/// connection_ops. A successful service reply alone cannot rule out a takeover.
/// Normal starts also clean up rules left by a previous process. Monitor
/// checks only retry a pending fallback after verified promotion.
pub(super) fn clear_nrpt_if_enforced(ctl: &Ctl, epoch: u64, reverify: bool) {
    let _nrpt = ctl.nrpt_ops.lock().unwrap_or_else(|p| p.into_inner());
    let g = ctl.lock();
    if !(reverify || g.ai_guard.nrpt_pending && g.ai_guard.state == AiGuardState::Protected) {
        return;
    }
    if g.gen == epoch && !g.ai_guard.exiting && g.settings.ai_guard.enabled && enforced_in_tunnel(&g) {
        drop(g);
        clear_nrpt_block_locked(ctl);
    }
}

fn request_monitor_check(ctl: &Ctl, g: &mut Inner) {
    // An in-flight demotion can commit IpChanged after recovery invalidated
    // its observation. Only a real pending confirmation should pause probing.
    if g.ai_guard.state == AiGuardState::IpChanged && g.ai_guard.observed_egress_ip.is_none() {
        g.ai_guard.state = AiGuardState::Checking;
        g.ai_guard.reason = None;
    }
    // Recovery need not change the generation. Make the request visible to wait_timeout_while
    // even when the monitor is still finishing its previous check.
    g.ai_guard_kick = true;
    ctl.ai_guard_wake.notify_all();
}

/// 当退出流程异常中止且应用继续运行时调用：清除退出态标记，并按当前连接状态立即恢复 fail-closed 保护。
pub(super) fn restore_after_failed_exit(ctl: &Ctl) {
    enum PostRestoreAction {
        EmitOnly,
        ConflictAlert { message: String },
        ReconcileConnection { epoch: u64 },
    }

    let action = {
        let _nrpt = ctl.nrpt_ops.lock().unwrap_or_else(|p| p.into_inner());
        let (cfg, action) = {
            let mut g = ctl.lock();
            g.ai_guard.exiting = false;
            if !g.settings.ai_guard.enabled {
                return;
            }
            let cfg = g.settings.ai_guard.clone();
            let conflict_msg = g.conflict.as_ref().map(|c| c.message.clone());

            if g.clash.is_some() {
                if enforced_in_tunnel(&g) {
                    request_monitor_check(ctl, &mut g);
                    return;
                }
                // A takeover can bypass even a fully blocking core. Arm the OS
                // fallback before waiting for connection_ops.
                g.ai_guard.observed_egress_ip = None;
                if let Some(message) = conflict_msg.or_else(|| g.ai_guard.corp_vpn_conflict.clone()) {
                    g.ai_guard.state = AiGuardState::ConflictBlocked;
                    g.ai_guard.reason = Some(message);
                } else if g.ai_guard.state != AiGuardState::LineDropped {
                    // Re-probe against the saved pin before requesting confirmation.
                    g.ai_guard.state = AiGuardState::Checking;
                    g.ai_guard.reason = None;
                }
                (cfg, PostRestoreAction::ReconcileConnection { epoch: g.gen })
            } else {
                // `conn == "off"`、`"down"`（例如 `shutdown()` 中 `disconnect()` 停止服务失败）或
                // `"connecting"`（`Request::Start` 成功前的准备窗口）均无运行中的可控隧道，
                // 必须立即重新下发未连接 NRPT/WFP 阻断。
                g.ai_guard.applied_routing = None;
                let post = if let Some(message) = conflict_msg {
                    g.ai_guard.state = AiGuardState::ConflictBlocked;
                    g.ai_guard.reason = Some(message.clone());
                    g.ai_guard.observed_egress_ip = None;
                    PostRestoreAction::ConflictAlert { message }
                } else {
                    if g.ai_guard.corp_vpn_conflict.is_none() {
                        match g.conn.as_str() {
                            "connecting" => {
                                if g.ai_guard.state != AiGuardState::Checking {
                                    g.ai_guard.state = AiGuardState::Checking;
                                    g.ai_guard.reason = None;
                                    g.ai_guard.observed_egress_ip = None;
                                    g.ai_guard.notified_incident = None;
                                }
                            }
                            "down" => {
                                // 保留 `fail_closed_stop_tunnel` 显式设置的 `LineDropped`；
                                // 其余状态（如失败 `disconnect()` 遗留的 `Protected`/`Off`/`Checking`/`ConflictBlocked`）
                                // 一律归一为 `DisconnectedBlocked`。
                                if g.ai_guard.state != AiGuardState::LineDropped {
                                    g.ai_guard.state = AiGuardState::DisconnectedBlocked;
                                    g.ai_guard.reason = None;
                                    g.ai_guard.observed_egress_ip = None;
                                    g.ai_guard.notified_incident = None;
                                }
                            }
                            _ => {
                                // `"off"` 下将任何意外的非 `DisconnectedBlocked` 状态归一为 `DisconnectedBlocked`。
                                g.ai_guard.state = AiGuardState::DisconnectedBlocked;
                                g.ai_guard.reason = None;
                                g.ai_guard.observed_egress_ip = None;
                                g.ai_guard.notified_incident = None;
                            }
                        }
                    } else if g.ai_guard.state != AiGuardState::ConflictBlocked {
                        g.ai_guard.state = AiGuardState::ConflictBlocked;
                        g.ai_guard.observed_egress_ip = None;
                    }
                    PostRestoreAction::EmitOnly
                };
                (cfg, post)
            }
        };
        apply_nrpt_block_locked(ctl, &cfg);
        action
    };

    match action {
        PostRestoreAction::EmitOnly => ctl.emit(),
        PostRestoreAction::ConflictAlert { message } => {
            emit_incident_once(ctl, &format!("netguard_conflict:{message}"), "AI 已断开", message);
            ctl.emit();
        }
        PostRestoreAction::ReconcileConnection { epoch } => {
            let _op = ctl.connection_ops.lock().unwrap_or_else(|p| p.into_inner());
            let conflict = {
                let _nrpt = ctl.nrpt_ops.lock().unwrap_or_else(|p| p.into_inner());
                let mut g = ctl.lock();
                if g.ai_guard.exiting || !g.settings.ai_guard.enabled {
                    return;
                }
                if g.gen != epoch {
                    // A monitor reload can replace the core without clearing the fallback
                    // armed above. Only release it for a confirmed, fully covered tunnel.
                    if enforced_in_tunnel(&g) {
                        request_monitor_check(ctl, &mut g);
                        drop(g);
                        clear_nrpt_block_locked(ctl);
                    }
                    return;
                }
                let Some(clash) = g.clash.clone() else { return };
                // A queued retry from "down" retains the old core and generation.
                // Stop it on a takeover, but leave a normal connect to its owner.
                match g.conn.as_str() {
                    "on" | "down" => {}
                    "connecting" if g.conflict.is_some() => {}
                    _ => return,
                }
                g.conflict.as_ref().map(|c| (clash, c.message.clone()))
            };
            if let Some((clash, message)) = conflict {
                close_ai_connections(ctl, &clash, &[]);
                if !guard_active(ctl, epoch) {
                    return;
                }
                emit_incident_once(ctl, &format!("netguard_conflict:{message}"), "AI 已断开", message.clone());
                fail_closed_stop_tunnel(ctl, &message, true);
                return;
            }
            // A conflict may have cleared while waiting. Recheck the network and
            // start fail-closed; the normal reverify path also closes AI sessions.
            ctl.emit();
            if let Err(err) = ctl.start_core(epoch) {
                if guard_active(ctl, epoch) {
                    let is_conflict = err.starts_with("conflict:");
                    let u = ofvpn_core::user_error::classify_core(&err);
                    log::warn!("ai_guard: fail-closed reload after failed exit failed ({}): {}", u.code, u.detail);
                    fail_closed_stop_tunnel(ctl, &u.msg, is_conflict);
                }
            }
        }
    }
}

/// 当已连接状态下无法安全切换为 fail-closed 的 sing-box 配置时（例如恢复无密钥备份导致 0 可用节点、
/// 或发生外部接管冲突），严格遵循「先下发 NRPT 阻断，再停止隧道」顺序断开连接，绝不保留旧的放行/未受保护内核继续运行。
///
/// 调用方必须持有 `connection_ops` 且未持有 `inner`。
pub(super) fn fail_closed_stop_tunnel(ctl: &Ctl, reason: &str, is_conflict: bool) {
    let epoch = ctl.lock().gen;
    stop_unsafe_core(ctl, epoch, reason, is_conflict);
}

/// Caller holds connection_ops. Invalidate all running monitors before blocking on the service.
/// A failed Stop is retried by the network scheduler, even if the original conflict disappears.
pub(super) fn stop_unsafe_core(ctl: &Ctl, epoch: u64, reason: &str, is_conflict: bool) {
    resolve_unsafe_stop(ctl, epoch, reason, is_conflict, None);
}

/// Start may already have armed the DNS fallback and issued Stop. Consume that
/// reply exactly once, even when the service is no longer reachable.
pub(super) fn resolve_unsafe_stop(ctl: &Ctl, epoch: u64, reason: &str, is_conflict: bool, prior_stop: Option<bool>) {
    let (generation, retry, ai_enabled, had_tun) = {
        let mut g = ctl.lock();
        if g.gen != epoch || g.conn == "off" {
            return;
        }
        let retry = g.pending_stop.is_some();
        if !retry {
            g.gen += 1;
            g.reset_group_runtime();
            if prior_stop != Some(true) {
                g.pending_stop = Some((reason.to_owned(), is_conflict));
                g.conn = "down".into();
                g.conn_stage = "正在断开".into();
            }
            g.reapply_pending = None;
            g.pending_reload = false;
            g.deferred_reload_probe_errs = 0;
        }
        (g.gen, retry, g.settings.ai_guard.enabled, g.applied.as_ref().is_some_and(|a| a.mode.tun()))
    };
    if !retry && prior_stop.is_none() {
        ctl.emit();
    }
    let stopped = prior_stop.unwrap_or_else(|| ctl.stop_core_with_dns_block());
    if stopped {
        ctl.restore_system_proxy();
    }
    {
        let mut g = ctl.lock();
        if g.gen != generation {
            return;
        }
        if stopped {
            g.conn = "off".into();
            g.conn_stage.clear();
            g.pending_stop = None;
            g.applied = None;
            g.proxy_recovery = super::ProxyRecovery::None;
            g.applied_corp_vpns = None;
        }
        g.since = None;
        g.active = None;
        g.exit_ip = None;
        g.exit_ip_pending = None;
        ctl.exit_ip_wake.notify_one();
        ctl.ai_guard_wake.notify_all();
        g.running_profile = None;
        g.clash = None;
        g.applied_fingerprint = None;
        g.applied_reload_safety = None;
        g.applied_probe_port = None;
        g.proxy_drift = false;
        g.protection_lost = !stopped && had_tun;
        g.ai_guard.applied_routing = None;
        g.ai_guard.observed_egress_ip = None;
        g.ai_guard.corp_vpn_conflict = None;
        let conflict = is_conflict || g.conflict.is_some();
        g.ai_guard.state = if !g.settings.ai_guard.enabled {
            AiGuardState::Off
        } else if conflict {
            AiGuardState::ConflictBlocked
        } else if stopped {
            AiGuardState::DisconnectedBlocked
        } else {
            AiGuardState::LineDropped
        };
        g.ai_guard.reason = (conflict || !stopped).then(|| reason.to_owned());
    }
    if stopped {
        ctl.save_stats();
        if is_conflict {
            ctl.toast("检测到外部接管，已自动断开保护", Some(reason.to_owned()), "bad");
        } else if ai_enabled {
            ctl.toast("已断开连接以保持 AI 防泄露阻断", Some(reason.to_owned()), "warn");
        } else {
            ctl.toast(reason, None, "bad");
        }
    } else if !retry {
        ctl.toast("没能确认连接已断开", Some("后台服务尚未确认停止，将自动重试。".into()), "bad");
    }
    if stopped || !retry {
        ctl.emit();
    }
}

/// 在 `reset_config` 或 `import_backup` 整份替换 `Settings` 后，同步协调 `g.ai_guard` 运行态、
/// 存量 AI 连接与 Windows NRPT 规则，确保不留脏规则且不引入任何泄露窗口。
///
/// 调用方必须在调用前释放 `data_ops`（本函数内部获取 `connection_ops` 以严格遵守锁序）。
/// 返回 `true` 表示已同步完成已连接态的重载或 fail-closed 断连，调用方无需再异步调度 `queue_reapply`。
pub(super) fn reconcile_after_settings_replace(ctl: &Ctl, old_cfg: &AiGuardConfig) -> bool {
    let _op = ctl.connection_ops.lock().unwrap_or_else(|p| p.into_inner());
    let (new_cfg, conn, epoch, clash) = {
        let mut g = ctl.lock();
        g.settings.ai_guard.sanitize();
        let new_cfg = g.settings.ai_guard.clone();
        g.ai_guard.observed_egress_ip = None;
        g.ai_guard.reason = None;
        g.ai_guard.corp_vpn_conflict = None;
        g.ai_guard.notified_incident = None;
        g.ai_guard.last_seen_probe_times.clear();
        g.ai_guard.recent_direct_probes.clear();
        g.ai_guard.state = if !new_cfg.enabled {
            AiGuardState::Off
        } else if g.conn == "off" {
            if g.conflict.is_some() {
                AiGuardState::ConflictBlocked
            } else {
                AiGuardState::DisconnectedBlocked
            }
        } else {
            AiGuardState::Checking
        };
        (new_cfg, g.conn.clone(), g.gen, g.clash.clone())
    };

    if !new_cfg.enabled {
        if old_cfg.enabled {
            clear_nrpt_block(ctl);
        }
        return false;
    }

    if conn == "off" {
        // 直接原地更新/下发 NRPT 规则（绝不先清除再写入），消除泄露窗口。
        apply_nrpt_block(ctl);
        return false;
    }

    // 已连接状态下先切断覆盖旧/新服务域名的存量 AI 连接。
    let old_domains = nrpt_block_domains(old_cfg);
    if let Some(ref c) = clash {
        close_ai_connections(ctl, c, &old_domains);
    }

    // 若尚处于首次连接排队阶段（未启动内核），先确保未连接 NRPT 已就绪，后续排队中的 connect 会以新配置 fail-closed 启动。
    if conn == "connecting" && clash.is_none() {
        apply_nrpt_block(ctl);
        ctl.emit();
        return true;
    }

    // 仍在持有 `connection_ops` 期间同步重载 sing-box 为 fail-closed（Checking），
    // 消除异步 `queue_reapply` 的瞬态泄露窗口；若新配置无法构建或重载失败（如无密钥备份导致 0 节点），
    // 则先下发 NRPT 再停止隧道，绝不保留旧的放行内核继续运行。
    {
        let mut g = ctl.lock();
        g.reapply_pending = None;
        g.pending_reload = false;
        g.deferred_reload_probe_errs = 0;
    }
    ctl.emit();

    if let Err(err) = ctl.start_or_defer_core_with_ai_guard(epoch, Reload::Now, true, Some(AiGuardState::Checking)) {
        if !ctl.aborted(epoch) {
            let is_conflict = err.starts_with("conflict:");
            let u = ofvpn_core::user_error::classify_core(&err);
            log::warn!("ai_guard: sync fail-closed reload after settings replace failed ({}): {}", u.code, u.detail);
            fail_closed_stop_tunnel(ctl, &u.msg, is_conflict);
        }
    }
    true
}

// ───────────────────────────── 告警去重与连接切断 ─────────────────────────────

fn emit_incident_once(ctl: &Ctl, incident_key: &str, title: &str, body: String) {
    let should_notify = {
        let mut g = ctl.lock();
        if g.ai_guard.notified_incident.as_deref() == Some(incident_key) {
            false
        } else {
            g.ai_guard.notified_incident = Some(incident_key.to_owned());
            true
        }
    };
    if should_notify {
        ctl.sink.ai_guard_alert(&AiGuardAlert { title: title.to_owned(), body });
    }
}

/// 复用 `ctl/cages.rs` 的按条件精准断连机制，仅切断匹配 AI 域名的存量连接，不误伤其他隧道流量。
pub(super) fn close_ai_connections(ctl: &Ctl, clash: &ClashClient, extra_domains: &[String]) -> usize {
    let mut domain_set: BTreeSet<String> = {
        let g = ctl.lock();
        nrpt_block_domains(&g.settings.ai_guard).into_iter().collect()
    };
    for d in extra_domains {
        domain_set.insert(d.clone());
    }
    let domains: Vec<String> = domain_set.into_iter().collect();
    if domains.is_empty() {
        return 0;
    }
    cages::close_connections_where(&*ctl.backend, clash, |c| is_ai_connection(c, &domains))
}

/// 记录单条节点探活样本到 24 小时稳定率追踪器；`save == true` 时在锁外原子落盘。
pub(super) fn record_stability_sample(ctl: &Ctl, node_id: &str, ok: bool, latency_ms: Option<u32>, save: bool) {
    let ts = now_s();
    let snapshot = {
        let mut g = ctl.lock();
        g.ai_guard.stability.record(node_id, ProbeSample { ts_secs: ts, ok, latency_ms });
        g.ai_guard.mark_direct_probe(node_id, ts, latency_ms);
        save.then(|| g.ai_guard.stability.clone())
    };
    if let Some(tracker) = snapshot {
        let path = ctl.paths.config_dir.join(STABILITY_FILENAME);
        if let Err(e) = tracker.save(&path) {
            log::warn!("ai_guard: failed to persist stability tracker: {e}");
        }
    }
}

/// 将内存中的 24 小时稳定率追踪器原子落盘（锁外执行 IO）。
pub(super) fn save_stability(ctl: &Ctl) {
    let tracker = ctl.lock().ai_guard.stability.clone();
    let path = ctl.paths.config_dir.join(STABILITY_FILENAME);
    if let Err(e) = tracker.save(&path) {
        log::warn!("ai_guard: failed to persist stability tracker: {e}");
    }
}

/// 将 `GET /group/proxy/delay` 的结果写入 24 小时稳定率追踪器：
/// * 仅记录当前配置中的具体单节点（过滤 `auto`、`proxy`、`group-*` 等非具体出站）；
/// * Clash API 会省略超时/失败节点，因此不在返回映射中的具体节点必须显式记录为 `ok: false`，
///   避免将故障节点的 24h 可用率虚高到 100%。
pub(super) fn record_group_delay_results(ctl: &Ctl, results: &HashMap<String, u32>) {
    let ts = now_s();
    let mut g = ctl.lock();
    let concrete = usable_concrete_node_tags(&g);
    for tag in &concrete {
        let latency_ms = results.get(tag).copied().filter(|ms| *ms > 0);
        g.ai_guard.stability.record(
            tag,
            ProbeSample {
                ts_secs: ts,
                ok: latency_ms.is_some(),
                latency_ms,
            },
        );
        g.ai_guard.mark_direct_probe(tag, ts, latency_ms);
    }
    if g.settings.isp.enabled {
        if let Some(&ms) = results.get(TAG_ISP) {
            let latency_ms = (ms > 0).then_some(ms);
            g.ai_guard.stability.record(
                TAG_ISP,
                ProbeSample {
                    ts_secs: ts,
                    ok: latency_ms.is_some(),
                    latency_ms,
                },
            );
            g.ai_guard.mark_direct_probe(TAG_ISP, ts, latency_ms);
        }
    }
}

/// 在 `spawn_monitor` 周期巡检期间，将 `/proxies` 延迟历史（覆盖全部具体节点，而不仅限于当前活跃节点）
/// 以及当前活跃节点真正发起实时 `proxy_delay` 探测得到的延迟写入 24 小时稳定率追踪器。
///
/// 返回 `true` 表示本次至少写入了一条新样本。
pub(super) fn record_monitor_delays(
    ctl: &Ctl,
    samples: &HashMap<String, Option<DelayHistorySample>>,
    active: Option<&str>,
    live_active_probe: Option<Result<u32, ()>>,
    record_unversioned: bool,
) -> bool {
    let ts = now_s();
    let mut recorded_any = false;
    let mut recorded_this_tick = BTreeSet::new();

    let mut g = ctl.lock();
    let concrete = usable_concrete_node_tags(&g);
    let has_isp = g.settings.isp.enabled;

    let mut targets = concrete.clone();
    if has_isp {
        targets.push(TAG_ISP.to_string());
    }

    for tag in &targets {
        let Some(Some(hist)) = samples.get(tag) else {
            continue;
        };
        let latency_ms = (hist.delay > 0).then_some(hist.delay);
        let should_record = if !hist.time.is_empty() {
            if g.ai_guard.last_seen_probe_times.get(tag).map(String::as_str) != Some(hist.time.as_str()) {
                g.ai_guard.last_seen_probe_times.insert(tag.clone(), hist.time.clone());
                let is_recent_direct_dup = parse_rfc3339_unix_secs(&hist.time).is_some_and(|hist_ts| {
                    g.ai_guard.recent_direct_probes.get(tag).is_some_and(|rec| {
                        rec.latency_ms == latency_ms
                            && hist_ts.abs_diff(rec.ts_secs) <= DIRECT_PROBE_DEDUP_WINDOW_SECS
                    })
                });
                if is_recent_direct_dup {
                    g.ai_guard.recent_direct_probes.remove(tag);
                    recorded_this_tick.insert(tag.clone());
                    false
                } else {
                    true
                }
            } else {
                false
            }
        } else {
            record_unversioned
        };
        if should_record {
            g.ai_guard.stability.record(
                tag,
                ProbeSample {
                    ts_secs: ts,
                    ok: latency_ms.is_some(),
                    latency_ms,
                },
            );
            recorded_this_tick.insert(tag.clone());
            recorded_any = true;
        }
    }

    if record_unversioned {
        if let Some(cur) = active {
            let has_fresh_cached_history = samples
                .get(cur)
                .and_then(|o| o.as_ref())
                .is_some_and(|h| !h.time.is_empty() && h.delay > 0);
            if is_concrete_outbound(cur, &concrete, has_isp)
                && !recorded_this_tick.contains(cur)
                && !has_fresh_cached_history
            {
                match live_active_probe {
                    Some(Ok(ms)) if ms > 0 => {
                        g.ai_guard.stability.record(
                            cur,
                            ProbeSample { ts_secs: ts, ok: true, latency_ms: Some(ms) },
                        );
                        g.ai_guard.mark_direct_probe(cur, ts, Some(ms));
                        recorded_any = true;
                    }
                    Some(Err(())) => {
                        g.ai_guard.stability.record(
                            cur,
                            ProbeSample { ts_secs: ts, ok: false, latency_ms: None },
                        );
                        g.ai_guard.mark_direct_probe(cur, ts, None);
                        recorded_any = true;
                    }
                    _ => {}
                }
            }
        }
    }

    recorded_any
}

/// 外部网络接管冲突时：切换为 `ConflictBlocked`、切断 AI 连接（或未连接时向服务核验/修复 NRPT 与 WFP）、发单次通知。
pub(super) fn on_netguard_conflict(ctl: &Ctl, message: &str) {
    let (enabled, clash, disconnected) = {
        let mut g = ctl.lock();
        if !g.settings.ai_guard.enabled || g.ai_guard.exiting {
            return;
        }
        g.ai_guard.state = AiGuardState::ConflictBlocked;
        g.ai_guard.reason = Some(message.to_owned());
        g.ai_guard.observed_egress_ip = None;
        (g.settings.ai_guard.enabled, g.clash.clone(), g.conn == "off")
    };
    if !enabled {
        return;
    }
    if let Some(clash) = clash {
        close_ai_connections(ctl, &clash, &[]);
    }
    if disconnected {
        sync_disconnected_nrpt(ctl);
    }
    emit_incident_once(ctl, &format!("netguard_conflict:{message}"), "AI 已断开", message.to_owned());
}

/// 未连接状态下无外部接管冲突时：若曾处于 `ConflictBlocked` 则回到 `DisconnectedBlocked`，
/// 并向服务核验/按需修复 NRPT 与 WFP sinkhole 阻断（服务端只读校验无变更时不写注册表/不刷 DNS）。
pub(super) fn on_netguard_cleared_disconnected(ctl: &Ctl) {
    let should_sync = {
        let mut g = ctl.lock();
        if g.settings.ai_guard.enabled && !g.ai_guard.exiting && g.conn == "off" {
            if g.ai_guard.state == AiGuardState::ConflictBlocked
                && g.ai_guard.corp_vpn_conflict.is_none()
            {
                g.ai_guard.state = AiGuardState::DisconnectedBlocked;
                g.ai_guard.reason = None;
                g.ai_guard.notified_incident = None;
            }
            true
        } else {
            false
        }
    };
    if should_sync {
        sync_disconnected_nrpt(ctl);
    }
}

// ───────────────────────────── 固定线路探测与状态机 ─────────────────────────────

fn is_fakeip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            (segs[0] & 0xffc0) == 0xfc00
        }
    }
}

fn probe_pinned_line(ctl: &Ctl, clash: &ClashClient, pinned_id: &str, domains: &[String]) -> AiGuardProbeResult {
    if let Some(probe) = &ctl.ai_guard_probe {
        return probe(pinned_id);
    }

    let fallback = {
        let g = ctl.lock();
        crate::settings::normalize_probe_url(&g.settings.node_test_fallback).ok().filter(|u| !u.is_empty())
    };
    let probe_url = |url: &str| -> Option<u32> {
        match clash.proxy_delay(pinned_id, url, 5000) {
            Ok(ms) if ms > 0 => Some(ms),
            _ => None,
        }
    };
    let latency_ms = probe_url(PROBE_PRIMARY).or_else(|| fallback.as_deref().and_then(probe_url));
    let reachable = latency_ms.is_some();

    let mut ai_resolved_ips = Vec::new();
    if let Ok(conns) = ctl.backend.list_connections(clash) {
        for c in conns.iter().filter(|c| is_ai_connection(c, domains)) {
            if let Ok(ip) = c.metadata.destination_ip.trim().parse::<IpAddr>() {
                if !is_fakeip(ip) && !ai_resolved_ips.contains(&ip) {
                    ai_resolved_ips.push(ip);
                }
            }
        }
    }

    let egress_ipv4 = if reachable {
        let (is_active_main, cage_probe_port) = {
            let g = ctl.lock();
            let is_main =
                g.active.as_deref() == Some(pinned_id) || (pinned_id == TAG_ISP && g.settings.isp.enabled);
            (is_main, g.applied_probe_port.or(g.settings.cage_probe_port))
        };
        // Always perform a LIVE IPv4 egress probe — never fall back to stale cached `known_ip` /
        // `g.exit_ip`, because stale IPs would mask egress IP drift or a broken line.
        let raw_ip = if let Some(port) = cage_probe_port {
            let _probe_guard = ctl.cage_probe_ops.lock().unwrap_or_else(|p| p.into_inner());
            if clash.select(ofvpn_core::cage::TAG_PROBE, pinned_id).is_ok() {
                cages::probe_ip(port)
            } else {
                None
            }
        } else if is_active_main {
            let agent = ctl.exit_agent();
            ctl.probe_exit_once(&agent)
        } else {
            None
        };
        raw_ip.filter(|ip| ip.trim().parse::<Ipv4Addr>().is_ok())
    } else {
        None
    };

    AiGuardProbeResult { reachable, latency_ms, egress_ipv4, ai_resolved_ips }
}

fn reload_for_state(
    ctl: &Ctl,
    epoch: u64,
    target_state: AiGuardState,
    expected_pinned_id: Option<&str>,
    holds_connection_ops: bool,
) -> Result<(), String> {
    let _op_guard = (!holds_connection_ops).then(|| ctl.connection_ops.lock().unwrap_or_else(|p| p.into_inner()));
    let cfg_for_fallback = {
        let mut g = ctl.lock();
        if g.gen != epoch
            || g.pending_stop.is_some()
            || !matches!(g.conn.as_str(), "on" | "down")
            || !g.settings.ai_guard.enabled
        {
            return Err("cancelled".into());
        }
        // Prevent TOCTOU: if the user switched `pinned_node_id` concurrently while `verify_once`
        // was probing the previous node, refuse to promote the unverified new node to `Protected`.
        if let Some(expected) = expected_pinned_id {
            if g.settings.ai_guard.pinned_node_id.as_deref() != Some(expected) {
                return Err("cancelled: pinned node changed".into());
            }
        }
        // CRITICAL: 升级为 `Protected` 时绝不在 `Request::Start` 完成前提前暴露 `Protected` 状态；
        // 仅由 `start_or_defer_core_with_ai_guard` 在内核启动并就绪后的原子提交区写入 `Protected`。
        // 降级为阻断态（LineDropped / IpChanged / ConflictBlocked）时立即更新为阻断态以保持 fail-closed。
        if target_state != AiGuardState::Protected {
            g.ai_guard.state = target_state;
        }
        g.settings.ai_guard.clone()
    };
    if let Err(e) = ctl.start_or_defer_core_with_ai_guard(epoch, Reload::Now, false, Some(target_state)) {
        // A Stop during promotion already retired the epoch and published the
        // cleanup state. Only a failure before that point can mark the line down.
        if target_state == AiGuardState::Protected {
            let mut g = ctl.lock();
            if g.gen == epoch && g.settings.ai_guard.enabled {
                g.ai_guard.state = AiGuardState::LineDropped;
                g.ai_guard.reason = Some(format!("应用 AI 防泄露固定路由失败：{e}"));
            }
        } else if guard_active(ctl, epoch) && ctl.lock().ai_guard.needs_fail_closed_reload(&cfg_for_fallback) {
            let is_conflict = e.starts_with("conflict:");
            let u = ofvpn_core::user_error::classify_core(&e);
            log::warn!("ai_guard: fail-closed demote reload failed ({}): {}", u.code, u.detail);
            fail_closed_stop_tunnel(ctl, &u.msg, is_conflict);
        }
        return Err(e);
    }
    Ok(())
}

/// 在已连接状态下执行一次完整的 AI 防泄露固定线路核验：
/// 1. 精确 ID 存在性检查（绝不按相似名称自动替换）；
/// 2. 线路可达性探测（并写入 24h 稳定率追踪器）；
/// 3. IPv4 出口一致性检查（变化时进入 `IpChanged` 并保持 fail-closed 等待人工确认）；
/// 4. 公司 VPN 排除网段冲突检查（`check_corp_vpn_cidr_conflict`）；
/// 5. 全部通过后静默清空告警去重标志并进入 `Protected` 重载放行。
pub(super) fn verify_once(
    ctl: &Ctl,
    epoch: u64,
    clash: &ClashClient,
    holds_connection_ops: bool,
) -> AiGuardState {
    let (
        cfg,
        prev_state,
        needs_fail_closed_reload,
        applied_matches_protected,
        concrete_tags,
        has_isp,
        excluded_cidrs,
        display_name,
        has_netguard_conflict,
    ) = {
        let g = ctl.lock();
        if g.gen != epoch || !matches!(g.conn.as_str(), "on" | "down") {
            return g.ai_guard.state;
        }
        if !g.settings.ai_guard.enabled {
            return AiGuardState::Off;
        }
        let (disp, _) = pinned_node_display(&g);
        let needs_fc = g.ai_guard.state == AiGuardState::Protected
            || g.ai_guard.needs_fail_closed_reload(&g.settings.ai_guard);
        let applied_matches = g
            .settings
            .ai_guard
            .pinned_node_id
            .as_deref()
            .is_some_and(|id| g.ai_guard.matches_protected(&g.settings.ai_guard, id));
        (
            g.settings.ai_guard.clone(),
            g.ai_guard.state,
            needs_fc,
            applied_matches,
            usable_concrete_node_tags(&g),
            g.settings.isp.enabled,
            collect_corp_excluded_cidrs(&g),
            disp,
            g.conflict.clone(),
        )
    };

    if let Some(conflict) = has_netguard_conflict {
        on_netguard_conflict(ctl, &conflict.message);
        if needs_fail_closed_reload {
            let _ = reload_for_state(ctl, epoch, AiGuardState::ConflictBlocked, None, holds_connection_ops);
        }
        ctl.emit();
        return AiGuardState::ConflictBlocked;
    }

    let Some(pinned_id) = cfg.pinned_node_id.clone() else {
        close_ai_connections(ctl, clash, &[]);
        {
            let mut g = ctl.lock();
            if g.gen != epoch || !g.settings.ai_guard.enabled {
                return g.ai_guard.state;
            }
            g.ai_guard.state = AiGuardState::LineDropped;
            g.ai_guard.observed_egress_ip = None;
            g.ai_guard.corp_vpn_conflict = None;
            g.ai_guard.reason = Some("未选择 AI 固定线路".into());
        }
        if needs_fail_closed_reload {
            let _ = reload_for_state(ctl, epoch, AiGuardState::LineDropped, None, holds_connection_ops);
        }
        emit_incident_once(
            ctl,
            "line_dropped:none",
            "AI 已断开",
            "未选择 AI 固定线路。线路恢复前，AI 服务不会切换线路，也不会直连。".into(),
        );
        ctl.emit();
        return AiGuardState::LineDropped;
    };

    let line_label = display_name.unwrap_or_else(|| pinned_id.clone());

    // Step 3: 精确 ID 校验（绝不按相似名称自动替换）
    if !is_concrete_outbound(&pinned_id, &concrete_tags, has_isp) {
        close_ai_connections(ctl, clash, &[]);
        {
            let mut g = ctl.lock();
            if g.gen != epoch || !g.settings.ai_guard.enabled {
                return g.ai_guard.state;
            }
            g.ai_guard.state = AiGuardState::LineDropped;
            g.ai_guard.observed_egress_ip = None;
            g.ai_guard.corp_vpn_conflict = None;
            g.ai_guard.reason = Some(format!("固定线路「{line_label}」不存在或已从订阅移除"));
        }
        if needs_fail_closed_reload {
            let _ = reload_for_state(ctl, epoch, AiGuardState::LineDropped, None, holds_connection_ops);
        }
        emit_incident_once(
            ctl,
            &format!("line_dropped:{pinned_id}"),
            "AI 已断开",
            format!("{line_label}线路掉线。线路恢复前，AI 服务不会切换线路，也不会直连。"),
        );
        ctl.emit();
        return AiGuardState::LineDropped;
    }

    // Step 4: 锁外探测固定线路健康与出口 IPv4
    let domains = nrpt_block_domains(&cfg);
    let probe = probe_pinned_line(ctl, clash, &pinned_id, &domains);
    record_stability_sample(ctl, &pinned_id, probe.reachable, probe.latency_ms, true);

    // 探测期间若连接纪元变化或用户改动了固定线路，立即放弃本次过期结果
    {
        let g = ctl.lock();
        if g.gen != epoch
            || !matches!(g.conn.as_str(), "on" | "down")
            || !g.settings.ai_guard.enabled
            || g.settings.ai_guard.pinned_node_id.as_deref() != Some(pinned_id.as_str())
        {
            return g.ai_guard.state;
        }
    }

    if !probe.reachable {
        close_ai_connections(ctl, clash, &[]);
        {
            let mut g = ctl.lock();
            if g.gen != epoch || !g.settings.ai_guard.enabled {
                return g.ai_guard.state;
            }
            g.ai_guard.state = AiGuardState::LineDropped;
            g.ai_guard.observed_egress_ip = None;
            g.ai_guard.corp_vpn_conflict = None;
            g.ai_guard.reason = Some(format!("固定线路「{line_label}」不可达"));
        }
        if needs_fail_closed_reload {
            let _ = reload_for_state(ctl, epoch, AiGuardState::LineDropped, None, holds_connection_ops);
        }
        emit_incident_once(
            ctl,
            &format!("line_dropped:{pinned_id}"),
            "AI 已断开",
            format!("{line_label}线路掉线。线路恢复前，AI 服务不会切换线路，也不会直连。"),
        );
        ctl.emit();
        return AiGuardState::LineDropped;
    }

    // Step 5: 校验出口 IPv4（必须实测到合法 IPv4；无法验证时 fail-closed 进入 LineDropped，
    // 出口变化时进入 IpChanged + 切断 AI 连接 + 保持 fail-closed 等待确认）
    let mut learned_ip = false;
    let measured_ipv4 = probe
        .egress_ipv4
        .as_deref()
        .map(str::trim)
        .filter(|s| s.parse::<Ipv4Addr>().is_ok());
    let Some(obs_ip) = measured_ipv4 else {
        close_ai_connections(ctl, clash, &[]);
        {
            let mut g = ctl.lock();
            if g.gen != epoch || !g.settings.ai_guard.enabled {
                return g.ai_guard.state;
            }
            g.ai_guard.state = AiGuardState::LineDropped;
            g.ai_guard.observed_egress_ip = None;
            g.ai_guard.corp_vpn_conflict = None;
            g.ai_guard.reason = Some(format!("固定线路「{line_label}」无法验证 IPv4 出口地址"));
        }
        if needs_fail_closed_reload {
            let _ = reload_for_state(ctl, epoch, AiGuardState::LineDropped, None, holds_connection_ops);
        }
        emit_incident_once(
            ctl,
            &format!("egress_unverified:{pinned_id}"),
            "AI 已断开",
            format!("{line_label}线路掉线。线路恢复前，AI 服务不会切换线路，也不会直连。"),
        );
        ctl.emit();
        return AiGuardState::LineDropped;
    };

    if let Some(pinned_ip) = cfg.pinned_egress_ip.as_deref() {
        if pinned_ip != obs_ip {
            close_ai_connections(ctl, clash, &[]);
            {
                let mut g = ctl.lock();
                if g.gen != epoch || !g.settings.ai_guard.enabled {
                    return g.ai_guard.state;
                }
                g.ai_guard.state = AiGuardState::IpChanged;
                g.ai_guard.observed_egress_ip = Some(obs_ip.to_owned());
                g.ai_guard.corp_vpn_conflict = None;
                g.ai_guard.reason = Some(format!(
                    "固定线路「{line_label}」出口 IP 已变化（{pinned_ip} → {obs_ip}），请确认"
                ));
            }
            if needs_fail_closed_reload {
                let _ = reload_for_state(ctl, epoch, AiGuardState::IpChanged, None, holds_connection_ops);
            }
            ctl.emit();
            return AiGuardState::IpChanged;
        }
    } else {
        let mut g = ctl.lock();
        if g.gen == epoch
            && g.settings.ai_guard.pinned_node_id.as_deref() == Some(pinned_id.as_str())
            && g.settings.ai_guard.pinned_egress_ip.is_none()
        {
            g.settings.ai_guard.pinned_egress_ip = Some(obs_ip.to_owned());
            learned_ip = true;
        }
    }
    {
        let mut g = ctl.lock();
        if g.gen == epoch {
            g.node_exit_ips.insert(pinned_id.clone(), obs_ip.to_owned());
        }
    }
    let effective_egress_ip = Some(obs_ip.to_owned());
    if learned_ip {
        ctl.save_settings();
    }

    // Step 4b: 公司 VPN 排除网段冲突检查（共享 CDN IP 由 check_corp_vpn_cidr_conflict 自动忽略）
    if let Some(conflict_msg) =
        check_corp_vpn_cidr_conflict(effective_egress_ip.as_deref(), &probe.ai_resolved_ips, &excluded_cidrs)
    {
        close_ai_connections(ctl, clash, &[]);
        {
            let mut g = ctl.lock();
            if g.gen != epoch || !g.settings.ai_guard.enabled {
                return g.ai_guard.state;
            }
            g.ai_guard.state = AiGuardState::ConflictBlocked;
            g.ai_guard.corp_vpn_conflict = Some(conflict_msg.clone());
            g.ai_guard.reason = Some(conflict_msg.clone());
            g.ai_guard.observed_egress_ip = None;
        }
        if needs_fail_closed_reload {
            let _ = reload_for_state(ctl, epoch, AiGuardState::ConflictBlocked, None, holds_connection_ops);
        }
        emit_incident_once(ctl, &format!("corp_conflict:{conflict_msg}"), "AI 已断开", conflict_msg);
        ctl.emit();
        return AiGuardState::ConflictBlocked;
    }

    // Step 6: 健康 -> 静默清除故障去重标志，进入 Protected 并重载 sing-box 放行
    {
        let mut g = ctl.lock();
        if g.gen != epoch
            || !g.settings.ai_guard.enabled
            || g.settings.ai_guard.pinned_node_id.as_deref() != Some(pinned_id.as_str())
        {
            return g.ai_guard.state;
        }
        g.ai_guard.observed_egress_ip = None;
        g.ai_guard.reason = None;
        g.ai_guard.corp_vpn_conflict = None;
        // 同一线路以相同 IPv4 恢复时静默清空去重标志（绝不发恢复弹窗）
        g.ai_guard.notified_incident = None;
    }

    if prev_state != AiGuardState::Protected || !applied_matches_protected {
        if reload_for_state(ctl, epoch, AiGuardState::Protected, Some(pinned_id.as_str()), holds_connection_ops)
            .is_err()
        {
            ctl.emit();
            return ctl.lock().ai_guard.state;
        }
    } else {
        let mut g = ctl.lock();
        if g.gen == epoch
            && g.settings.ai_guard.enabled
            && g.settings.ai_guard.pinned_node_id.as_deref() == Some(pinned_id.as_str())
        {
            g.ai_guard.state = AiGuardState::Protected;
            if g.ai_guard.nrpt_pending {
                // Service protection can recover without another config reload.
                drop(g);
                let _op = (!holds_connection_ops).then(|| ctl.connection_ops.lock().unwrap_or_else(|p| p.into_inner()));
                clear_nrpt_if_enforced(ctl, epoch, false);
            }
        }
    }
    ctl.emit();
    ctl.lock().ai_guard.state
}

/// 已连接期间的 AI 防泄露后台巡检线程。
/// `immediate == true` 用于刚连接 / 刚重载处于 `Checking` 时立即核验并放行；
/// `immediate == false` 用于已处于 `Protected` 或 `LineDropped` 时按 `POLL` 周期巡检掉线与静默恢复。
pub(super) fn spawn_monitor(ctl: &Ctl, gen: u64, clash: Arc<ClashClient>, immediate: bool) {
    if !ctl.lock().settings.ai_guard.enabled {
        return;
    }
    let me = ctl.clone();
    std::thread::spawn(move || {
        let worker = me.clone();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            run_monitor(&worker, gen, clash, immediate)
        }));
    });
}

fn run_monitor(me: &Ctl, gen: u64, clash: Arc<ClashClient>, immediate: bool) {
    let mut first = true;
    loop {
        if !first || !immediate {
            let g = me.lock();
            let (mut g, _) = me
                .ai_guard_wake
                .wait_timeout_while(g, POLL, |s| s.gen == gen && !s.ai_guard_kick)
                .unwrap_or_else(|p| p.into_inner());
            if g.gen != gen {
                return;
            }
            g.ai_guard_kick = false;
        }
        first = false;
        let state = {
            let g = me.lock();
            if g.gen != gen || !matches!(g.conn.as_str(), "on" | "down") || !g.settings.ai_guard.enabled {
                return;
            }
            g.ai_guard.state
        };
        // IpChanged 必须等待用户显式调用 ai_guard_confirm_ip 或更换线路，巡检绝不自动放行。
        if state == AiGuardState::IpChanged {
            continue;
        }
        verify_once(me, gen, &clash, false);
    }
}

// ───────────────────────────── 公共 Controller APIs ─────────────────────────────

pub(super) fn status(ctl: &Ctl) -> AiGuardStatus {
    let g = ctl.lock();
    status_from_inner(&g)
}

pub(super) fn config(ctl: &Ctl) -> AiGuardConfig {
    ctl.lock().settings.ai_guard.clone()
}

pub(super) fn set_config(ctl: &Ctl, mut next: AiGuardConfig) -> Result<AiGuardStatus, String> {
    next.sanitize();

    let old_cfg = {
        let _data = ctl.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let mut g = ctl.lock();
        let old = g.settings.ai_guard.clone();
        if next.enabled {
            let Some(pinned_id) = next.pinned_node_id.as_deref() else {
                return Err("请选择一条固定的 AI 线路".into());
            };
            let allow_existing_isp = old.pinned_node_id.as_deref() == Some(TAG_ISP);
            if !is_valid_pinned_target(&g, pinned_id, allow_existing_isp) {
                return Err("AI 防泄露只能选择具体单节点或固定 ISP 出口，不能选择自动选择或策略组".into());
            }
        }
        // 手动更换固定线路时：清理旧线路的已钉定出口 IP（若调用方未显式传入新 IP）和告警去重状态
        let line_changed = old.pinned_node_id != next.pinned_node_id;
        if line_changed {
            if next.pinned_egress_ip == old.pinned_egress_ip {
                next.pinned_egress_ip = None;
            }
            g.ai_guard.notified_incident = None;
            g.ai_guard.observed_egress_ip = None;
            g.ai_guard.reason = None;
            g.ai_guard.corp_vpn_conflict = None;
        }
        g.settings.ai_guard = next.clone();
        if next.enabled && !g.settings.dns.hijack {
            g.settings.dns.hijack = true;
        }
        drop(g);
        ctl.save_settings();
        old
    };

    // Settings are published before waiting for connection I/O. Re-read the
    // enabled flag and current controller under connection_ops on both paths.
    let _op = ctl.connection_ops.lock().unwrap_or_else(|p| p.into_inner());
    if !next.enabled {
        let epoch_to_reload = {
            let mut g = ctl.lock();
            if g.settings.ai_guard.enabled {
                return Ok(status_from_inner(&g));
            }
            g.ai_guard.state = AiGuardState::Off;
            g.ai_guard.observed_egress_ip = None;
            g.ai_guard.reason = None;
            g.ai_guard.corp_vpn_conflict = None;
            g.ai_guard.notified_incident = None;
            matches!(g.conn.as_str(), "on" | "down").then_some(g.gen)
        };
        clear_nrpt_block(ctl);
        if let Some(epoch) = epoch_to_reload {
            let _ = ctl.start_or_defer_core_with_ai_guard(epoch, Reload::Now, false, None);
        }
        ctl.emit();
        return Ok(status(ctl));
    }

    let (epoch, clash) = {
        let mut g = ctl.lock();
        if !g.settings.ai_guard.enabled {
            return Ok(status_from_inner(&g));
        }
        g.ai_guard.observed_egress_ip = None;
        g.ai_guard.corp_vpn_conflict = None;
        if g.conn == "off" {
            g.ai_guard.state =
                if g.conflict.is_some() { AiGuardState::ConflictBlocked } else { AiGuardState::DisconnectedBlocked };
            drop(g);
            apply_nrpt_block(ctl);
            ctl.emit();
            return Ok(status(ctl));
        }
        g.ai_guard.state = AiGuardState::Checking;
        g.ai_guard.reason = None;
        (g.gen, g.clash.clone())
    };

    // Cover both old and new domains before reloading fail-closed.
    if let Some(clash) = clash {
        close_ai_connections(ctl, &clash, &nrpt_block_domains(&old_cfg));
    }
    ctl.emit();

    {
        let g = ctl.lock();
        if g.gen != epoch || !g.settings.ai_guard.enabled || !matches!(g.conn.as_str(), "on" | "down") {
            return Ok(status_from_inner(&g));
        }
    }

    if let Err(e) = ctl.start_or_defer_core_with_ai_guard(epoch, Reload::Now, false, Some(AiGuardState::Checking)) {
        if guard_active(ctl, epoch) {
            let is_conflict = e.starts_with("conflict:");
            let u = ofvpn_core::user_error::classify_core(&e);
            log::warn!("ai_guard: fail-closed reload on set_config failed ({}): {}", u.code, u.detail);
            fail_closed_stop_tunnel(ctl, &u.msg, is_conflict);
        }
        return Ok(status(ctl));
    }
    let (new_epoch, new_clash) = {
        let g = ctl.lock();
        (g.gen, g.clash.clone())
    };
    if let Some(clash) = new_clash {
        verify_once(ctl, new_epoch, &clash, true);
    }
    Ok(status(ctl))
}

pub(super) fn candidates(ctl: &Ctl) -> Vec<AiLineCandidate> {
    let g = ctl.lock();
    let core = CoreVersion::parse(&g.settings.core_version)
        .unwrap_or(CoreVersion { major: 1, minor: 14, patch: 4 });
    let (_, source_ids) = Ctl::all_nodes_with_source(&g);
    let expanded = Ctl::expanded_nodes(&g);
    let mut seen = BTreeSet::new();
    let mut inputs = Vec::new();

    for n in &expanded {
        if matches!(n.name.as_str(), "" | "." | "..")
            || n.name.trim() != n.name
            || n.name.contains(char::is_control)
            || is_reserved_node_tag(&n.name)
            || !seen.insert(n.name.clone())
        {
            continue;
        }
        if Ctl::node_skip_reason(&g, n, &core).is_some() {
            continue;
        }
        if !Ctl::node_in_isp_entry(&g.settings.isp, n, &source_ids) {
            continue;
        }
        let current_latency_ms = g
            .node_delays
            .get(&n.name)
            .filter(|(epoch, node, _)| *epoch == g.gen && node == n)
            .and_then(|(_, _, p)| p.ms())
            .filter(|v| *v > 0)
            .or_else(|| g.delays.get(&n.name).copied().filter(|v| *v > 0));
        inputs.push(CandidateInput::node(n.name.clone(), n.name.clone(), current_latency_ms));
    }

    if g.settings.isp.enabled {
        let (isp_name, isp_line_type) = isp_exit_display(&g.settings.isp);
        let isp_latency = g.delays.get(TAG_ISP).copied().filter(|v| *v > 0);
        let mut cand = CandidateInput::fixed_isp_exit(TAG_ISP, isp_name, isp_latency);
        cand.explicit_line_type = Some(isp_line_type);
        inputs.push(cand);
    }

    g.ai_guard.stability.rank_candidates(&inputs, now_s())
}

pub(super) fn retry(ctl: &Ctl) -> Result<AiGuardStatus, String> {
    let enabled = ctl.lock().settings.ai_guard.enabled;
    if !enabled {
        return Err("AI 防泄露未开启".into());
    }

    let _op = ctl.connection_ops.lock().unwrap_or_else(|p| p.into_inner());
    let (conn, epoch, clash, needs_fc) = {
        let g = ctl.lock();
        let needs_fc =
            g.ai_guard.state == AiGuardState::Protected || g.ai_guard.needs_fail_closed_reload(&g.settings.ai_guard);
        (
            g.conn.clone(),
            g.gen,
            g.clash.clone(),
            needs_fc,
        )
    };
    if conn == "off" {
        ctl.refresh_netguard();
        let next_state = {
            let mut g = ctl.lock();
            let st = if g.conflict.is_some() {
                AiGuardState::ConflictBlocked
            } else {
                AiGuardState::DisconnectedBlocked
            };
            g.ai_guard.state = st;
            st
        };
        apply_nrpt_block(ctl);
        ctl.emit();
        let _ = next_state;
        return Ok(status(ctl));
    }

    if let Some(c) = clash.as_ref() {
        close_ai_connections(ctl, c, &[]);
    }
    {
        let mut g = ctl.lock();
        g.ai_guard.state = AiGuardState::Checking;
        g.ai_guard.reason = None;
        g.ai_guard.observed_egress_ip = None;
        g.ai_guard.corp_vpn_conflict = None;
    }
    ctl.emit();

    let (verify_epoch, verify_clash) = if needs_fc {
        if let Err(e) = ctl.start_or_defer_core_with_ai_guard(epoch, Reload::Now, false, Some(AiGuardState::Checking)) {
            if guard_active(ctl, epoch) {
                let is_conflict = e.starts_with("conflict:");
                let u = ofvpn_core::user_error::classify_core(&e);
                log::warn!("ai_guard: fail-closed reload on retry failed ({}): {}", u.code, u.detail);
                fail_closed_stop_tunnel(ctl, &u.msg, is_conflict);
            }
            return Ok(status(ctl));
        }
        let g = ctl.lock();
        (g.gen, g.clash.clone())
    } else {
        (epoch, clash)
    };

    if let Some(c) = verify_clash {
        verify_once(ctl, verify_epoch, &c, true);
    }
    Ok(status(ctl))
}

pub(super) fn confirm_ip(ctl: &Ctl) -> Result<AiGuardStatus, String> {
    {
        let _data = ctl.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let mut g = ctl.lock();
        if !g.settings.ai_guard.enabled {
            return Err("AI 防泄露未开启".into());
        }
        if g.ai_guard.state != AiGuardState::IpChanged {
            return Err("当前没有待确认的出口 IP 变更".into());
        }
        let Some(new_ip) = g.ai_guard.observed_egress_ip.clone() else {
            return Err("未检测到新的出口 IP".into());
        };
        g.settings.ai_guard.pinned_egress_ip = Some(new_ip);
        g.ai_guard.observed_egress_ip = None;
        g.ai_guard.reason = None;
        g.ai_guard.notified_incident = None;
        drop(g);
        ctl.save_settings();
    }

    let _op = ctl.connection_ops.lock().unwrap_or_else(|p| p.into_inner());
    let (conn, epoch, clash) = {
        let mut g = ctl.lock();
        if matches!(g.conn.as_str(), "on" | "down") {
            g.ai_guard.state = AiGuardState::Checking;
        }
        (g.conn.clone(), g.gen, g.clash.clone())
    };
    ctl.emit();

    if matches!(conn.as_str(), "on" | "down") {
        if let Some(c) = clash {
            verify_once(ctl, epoch, &c, true);
        }
    }
    Ok(status(ctl))
}

fn target_region_hint(ctl: &Ctl) -> Option<String> {
    let g = ctl.lock();
    let (name, _) = pinned_node_display(&g);
    name
}

pub(super) fn locale_preview(ctl: &Ctl) -> LocalePreview {
    let hint = target_region_hint(ctl);
    let snapshot_path = ctl.paths.config_dir.join(locale_align::LOCALE_SNAPSHOT_FILENAME);
    locale_align::preview(&snapshot_path, ctl.locale_backend(), hint.as_deref())
}

pub(super) fn align_locale(ctl: &Ctl) -> Result<AlignResult, String> {
    let _guard = ctl.locale_ops.lock().unwrap_or_else(|p| p.into_inner());
    let hint = target_region_hint(ctl).ok_or_else(|| locale_align::ERR_UNKNOWN_REGION.to_string())?;
    let snapshot_path = ctl.paths.config_dir.join(locale_align::LOCALE_SNAPSHOT_FILENAME);
    locale_align::align(&snapshot_path, ctl.locale_backend(), &hint, now_s())
}

pub(super) fn restore_locale(ctl: &Ctl) -> Result<RestoreResult, String> {
    let _guard = ctl.locale_ops.lock().unwrap_or_else(|p| p.into_inner());
    let snapshot_path = ctl.paths.config_dir.join(locale_align::LOCALE_SNAPSHOT_FILENAME);
    locale_align::restore(&snapshot_path, ctl.locale_backend())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctl::{AppState, CoreBackend, EventSink, Paths, Secrets, ToastMsg};
    use crate::locale_align::{BrowserProfile, LocaleBackend};
    use crate::settings::Settings;
    use crate::sysproxy::{MemoryBackend, ProxyState, SysProxy, DIRECT};
    use ofvpn_core::aiguard::AiServiceId;
    use ofvpn_core::clash::{Connection, Metadata};
    use ofvpn_core::ipc::{CoreStatus, Response};
    use ofvpn_core::netguard::{AdapterInfo, ConflictKind, NetworkSnapshot, RouteEntry};
    use ofvpn_core::secrets::{FileStore, Secret};
    use ofvpn_core::traffic::Mode;
    use serde_json::{json, Value};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;

    fn tmp_dir(tag: &str) -> PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ofvpn-aiguard-ctl-{}-{tag}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn wait_for(what: &str, f: impl Fn() -> bool) {
        for _ in 0..250 {
            if f() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("timed out waiting for: {what}");
    }

    #[derive(Default)]
    struct TestSink {
        states: AtomicUsize,
        toasts: Mutex<Vec<ToastMsg>>,
        alerts: Mutex<Vec<AiGuardAlert>>,
    }

    impl EventSink for TestSink {
        fn state(&self, _: &AppState) {
            self.states.fetch_add(1, Ordering::SeqCst);
        }
        fn toast(&self, t: &ToastMsg) {
            self.toasts.lock().unwrap().push(t.clone());
        }
        fn traffic(&self, _: u64, _: u64) {}
        fn ai_guard_alert(&self, alert: &AiGuardAlert) {
            self.alerts.lock().unwrap().push(alert.clone());
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum OpEvent {
        Start { ai_protected_outbound: Option<String>, ai_rejected: bool },
        Stop,
        SetAiDnsBlock(Vec<String>),
        ClearAiDnsBlock,
    }

    fn inspect_ai_rules(config: &Value) -> (Option<String>, bool) {
        let Some(rules) = config["route"]["rules"].as_array() else {
            return (None, false);
        };
        for rule in rules {
            let has_gemini = rule["domain_suffix"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("gemini.google.com")));
            if !has_gemini {
                continue;
            }
            // Skip the IPv6 reject rule (`ip_cidr: ["::/0"]`).
            if rule.get("ip_cidr").is_some() {
                continue;
            }
            if let Some(out) = rule["outbound"].as_str() {
                return (Some(out.to_owned()), false);
            }
            if rule["action"].as_str() == Some("reject") {
                return (None, true);
            }
        }
        (None, false)
    }

    #[derive(Default)]
    struct MockNrptState {
        wfp_armed: bool,
        fail_wfp_arm: bool,
        /// domain -> sinkhole DNS server value (expected: `"127.0.0.254"`).
        keys: std::collections::BTreeMap<String, String>,
        wfp_arm_writes: usize,
        key_writes: usize,
        key_deletes: usize,
        dns_flushes: usize,
    }

    type NrptHook = Arc<dyn Fn(&Request) + Send + Sync>;

    struct RecordingBackend {
        rules: PathBuf,
        status: Mutex<CoreStatus>,
        events: Mutex<Vec<OpEvent>>,
        started_configs: Mutex<Vec<Value>>,
        live_conns: Mutex<Vec<Connection>>,
        closed_conn_ids: Mutex<Vec<String>>,
        service_up: AtomicBool,
        reject_nrpt: AtomicBool,
        unprotected_start: AtomicBool,
        fail_stop: AtomicBool,
        nrpt_state: Mutex<MockNrptState>,
        nrpt_hook: Mutex<Option<NrptHook>>,
    }

    impl RecordingBackend {
        fn new(dir: &Path) -> Self {
            Self {
                rules: dir.join("install/rules"),
                status: Mutex::new(CoreStatus::default()),
                events: Mutex::new(Vec::new()),
                started_configs: Mutex::new(Vec::new()),
                live_conns: Mutex::new(Vec::new()),
                closed_conn_ids: Mutex::new(Vec::new()),
                service_up: AtomicBool::new(true),
                reject_nrpt: AtomicBool::new(false),
                unprotected_start: AtomicBool::new(false),
                fail_stop: AtomicBool::new(false),
                nrpt_state: Mutex::new(MockNrptState::default()),
                nrpt_hook: Mutex::new(None),
            }
        }
    }

    impl CoreBackend for RecordingBackend {
        fn is_ready(&self, _: &ClashClient) -> bool {
            self.status.lock().unwrap().running
        }
        fn select_primary_if_needed(&self, _: &ClashClient, _: &str) -> Result<bool, String> {
            Ok(false)
        }
        fn list_connections(&self, _: &ClashClient) -> Result<Vec<Connection>, String> {
            Ok(self.live_conns.lock().unwrap().clone())
        }
        fn close_connection(&self, _: &ClashClient, id: &str) -> Result<(), String> {
            self.closed_conn_ids.lock().unwrap().push(id.to_owned());
            Ok(())
        }
        fn call(&self, req: &Request) -> Result<Response, String> {
            if !self.service_up.load(Ordering::SeqCst) {
                return Err("service unavailable".into());
            }
            Ok(match req {
                Request::Ping => Response::Pong { service_version: "test".into() },
                Request::Start { config, allow_lan, .. } => {
                    ofvpn_service::supervisor::validate_config(config, &self.rules, *allow_lan)?;
                    let (ai_protected_outbound, ai_rejected) = inspect_ai_rules(config);
                    self.events.lock().unwrap().push(OpEvent::Start { ai_protected_outbound, ai_rejected });
                    self.started_configs.lock().unwrap().push(config.clone());
                    let protected = !self.unprotected_start.load(Ordering::SeqCst);
                    let st = CoreStatus { running: true, wanted: true, protected, ..Default::default() };
                    *self.status.lock().unwrap() = st.clone();
                    Response::Status(st)
                }
                Request::Stop => {
                    self.events.lock().unwrap().push(OpEvent::Stop);
                    if self.fail_stop.load(Ordering::SeqCst) {
                        Response::Error { message: "stop failed".into() }
                    } else {
                        *self.status.lock().unwrap() = CoreStatus::default();
                        Response::Status(CoreStatus::default())
                    }
                }
                Request::SetAiDnsBlock { domains } => {
                    if let Some(hook) = self.nrpt_hook.lock().unwrap().clone() {
                        hook(req);
                    }
                    self.events.lock().unwrap().push(OpEvent::SetAiDnsBlock(domains.clone()));
                    if self.reject_nrpt.load(Ordering::SeqCst) {
                        Response::Error { message: "nrpt apply failed".into() }
                    } else {
                        // Mirror service-side reconcile_non_empty: read-only when intact,
                        // repair only missing/drifted keys or WFP filter, and return Error if WFP arm fails.
                        let mut st = self.nrpt_state.lock().unwrap();
                        let mut wfp_rearmed = false;
                        let mut wfp_err = None;
                        if !st.wfp_armed {
                            if st.fail_wfp_arm {
                                wfp_err = Some("wfp sinkhole arm failed".to_string());
                            } else {
                                st.wfp_armed = true;
                                st.wfp_arm_writes += 1;
                                wfp_rearmed = true;
                            }
                        }
                        let mut written = 0usize;
                        for d in domains {
                            if st.keys.get(d).map(String::as_str) != Some(ofvpn_service::nrpt::NRPT_SINKHOLE_DNS) {
                                st.keys.insert(d.clone(), ofvpn_service::nrpt::NRPT_SINKHOLE_DNS.into());
                                st.key_writes += 1;
                                written += 1;
                            }
                        }
                        let desired: BTreeSet<&str> = domains.iter().map(String::as_str).collect();
                        let stale: Vec<String> =
                            st.keys.keys().filter(|k| !desired.contains(k.as_str())).cloned().collect();
                        let removed = stale.len();
                        for k in stale {
                            st.keys.remove(&k);
                            st.key_deletes += 1;
                        }
                        if wfp_rearmed || written > 0 || removed > 0 {
                            st.dns_flushes += 1;
                        }
                        drop(st);
                        if let Some(message) = wfp_err {
                            Response::Error { message }
                        } else {
                            Response::Status(self.status.lock().unwrap().clone())
                        }
                    }
                }
                Request::ClearAiDnsBlock => {
                    if let Some(hook) = self.nrpt_hook.lock().unwrap().clone() {
                        hook(req);
                    }
                    self.events.lock().unwrap().push(OpEvent::ClearAiDnsBlock);
                    let mut st = self.nrpt_state.lock().unwrap();
                    let removed = st.keys.len();
                    st.keys.clear();
                    st.key_deletes += removed;
                    st.wfp_armed = false;
                    if removed > 0 {
                        st.dns_flushes += 1;
                    }
                    drop(st);
                    Response::Status(self.status.lock().unwrap().clone())
                }
                _ => Response::Status(self.status.lock().unwrap().clone()),
            })
        }
        fn install(&self) -> Result<(), String> {
            Ok(())
        }
    }

    fn make_ctl(dir: &Path) -> (Ctl, Arc<TestSink>, Arc<RecordingBackend>) {
        let sink = Arc::new(TestSink::default());
        let backend = Arc::new(RecordingBackend::new(dir));
        let mut ctl = Ctl::new(
            Paths {
                config_dir: dir.join("cfg"),
                install_dir: dir.join("install"),
                app_exe: dir.join("install/ofvpn.exe"),
            },
            Secrets {
                small: Box::new(FileStore::new(dir.join("small.json"))),
                big: Box::new(FileStore::new(dir.join("big.json"))),
            },
            backend.clone(),
            sink.clone(),
        );
        let clean_sys = MemoryBackend(Mutex::new(ProxyState {
            flags: DIRECT,
            server: None,
            bypass: None,
            autoconfig_url: None,
        }));
        ctl.set_sysproxy(SysProxy::new(Box::new(clean_sys), dir.join("cfg/sysproxy-backup.json")));
        (ctl, sink, backend)
    }

    fn conn_row(id: &str, host: &str, dest_ip: &str) -> Connection {
        Connection {
            id: id.into(),
            metadata: Metadata { host: host.into(), destination_ip: dest_ip.into(), ..Default::default() },
            ..Default::default()
        }
    }

    #[test]
    fn superseded_disable_returns_current_status_without_blocking_reenable() {
        let dir = tmp_dir("reenable");
        let (ctl, _, backend) = make_ctl(&dir);
        let enabled = AiGuardConfig { enabled: true, pinned_node_id: Some("sample line".into()), ..Default::default() };
        ctl.ai_guard_set_config(enabled.clone()).unwrap();
        backend.events.lock().unwrap().clear();

        // Both setters publish their settings before waiting for connection_ops.
        let op = ctl.connection_ops.lock().unwrap();
        let disable = ctl.clone();
        let first = std::thread::spawn(move || disable.ai_guard_set_config(AiGuardConfig::default()));
        wait_for("disable saved", || !ctl.ai_guard_config().enabled);
        let reenable = ctl.clone();
        let second = std::thread::spawn(move || reenable.ai_guard_set_config(enabled));
        wait_for("re-enable saved", || ctl.ai_guard_config().enabled);
        drop(op);

        wait_for("both config changes to return", || first.is_finished() && second.is_finished());
        assert!(first.join().unwrap().unwrap().enabled);
        assert!(second.join().unwrap().unwrap().enabled);
        assert!(backend.nrpt_state.lock().unwrap().wfp_armed);
        assert!(!backend.events.lock().unwrap().iter().any(|e| matches!(e, OpEvent::ClearAiDnsBlock)));
    }

    #[test]
    fn superseded_connected_enable_does_not_close_sessions_reload_or_stop() {
        let dir = tmp_dir("superseded-enable");
        let (mut ctl, _, backend) = make_ctl(&dir);
        let attempts = Arc::new(AtomicUsize::new(0));
        let count = attempts.clone();
        ctl.set_netguard_probe(move || {
            count.fetch_add(1, Ordering::SeqCst);
            NetworkSnapshot::default()
        });
        let enabled = AiGuardConfig { enabled: true, pinned_node_id: Some("sample line".into()), ..Default::default() };
        backend.live_conns.lock().unwrap().push(conn_row("existing session", &protected_domains(&enabled)[0], ""));
        {
            let mut g = ctl.lock();
            g.conn = "on".into();
            g.clash = Some(recovery_client());
        }

        let op = ctl.connection_ops.lock().unwrap();
        let enable = ctl.clone();
        let first = std::thread::spawn(move || enable.ai_guard_set_config(enabled));
        wait_for("enable saved", || ctl.ai_guard_config().enabled);
        let disable = ctl.clone();
        let second = std::thread::spawn(move || disable.ai_guard_set_config(AiGuardConfig::default()));
        wait_for("disable saved", || !ctl.ai_guard_config().enabled);
        assert_eq!(ctl.lock().ai_guard.state, AiGuardState::Off);
        drop(op);

        wait_for("both config changes to return", || first.is_finished() && second.is_finished());
        assert_eq!(first.join().unwrap().unwrap().state, AiGuardState::Off);
        assert_eq!(second.join().unwrap().unwrap().state, AiGuardState::Off);
        // No nodes are available. Only the disable may attempt a reload, and its
        // build failure must never become a stale enable's fail-closed Stop.
        // One attempt probes both before and after ensure_pins.
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(ctl.lock().conn, "on");
        assert_eq!(ctl.lock().ai_guard.state, AiGuardState::Off);
        assert!(backend.closed_conn_ids.lock().unwrap().is_empty());
        assert_eq!(*backend.events.lock().unwrap(), [OpEvent::ClearAiDnsBlock]);
    }

    #[test]
    fn disable_during_enable_preflight_cancels_the_pending_guard_start() {
        let dir = tmp_dir("disable-during-preflight");
        let (mut ctl, _, backend) = make_recovery_ctl(&dir);
        let enabled = ctl.ai_guard_config();
        ctl.ai_guard_set_config(AiGuardConfig::default()).unwrap();
        {
            let mut g = ctl.lock();
            g.conn = "on".into();
            g.clash = Some(recovery_client());
        }
        backend.events.lock().unwrap().clear();
        let preflight = Arc::new(AtomicBool::new(false));
        let entered = preflight.clone();
        let observer = ctl.clone();
        ctl.set_tun_conflict_probe(move || {
            // The config is built, but Start has not been sent to the service yet.
            entered.store(true, Ordering::SeqCst);
            wait_for("disable during preflight", || !observer.ai_guard_config().enabled);
            None
        });
        let enable = ctl.clone();
        let first = std::thread::spawn(move || enable.ai_guard_set_config(enabled));
        wait_for("enable preflight", || preflight.load(Ordering::SeqCst));
        let disable = ctl.clone();
        let second = std::thread::spawn(move || disable.ai_guard_set_config(AiGuardConfig::default()));
        wait_for("both setters after preflight", || first.is_finished() && second.is_finished());
        assert!(!first.join().unwrap().unwrap().enabled);
        assert!(!second.join().unwrap().unwrap().enabled);
        assert_eq!(
            *backend.events.lock().unwrap(),
            [OpEvent::ClearAiDnsBlock, OpEvent::Start { ai_protected_outbound: None, ai_rejected: false }]
        );
        ctl.disconnect();
    }

    #[test]
    fn settings_load_and_set_config_force_claude_off_and_ensure_five_services() {
        let dir = tmp_dir("sanitize");
        let path = dir.join("settings.json");
        std::fs::write(
            &path,
            serde_json::to_vec(&json!({
                "aiGuard": {
                    "enabled": true,
                    "pinned_node_id": "  us-la-1  ",
                    "pinned_egress_ip": "   ",
                    "services": {
                        "claude": true,
                        "cursor": true
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let loaded = Settings::load(&path);
        assert!(loaded.ai_guard.enabled);
        assert_eq!(loaded.ai_guard.pinned_node_id.as_deref(), Some("us-la-1"));
        assert_eq!(loaded.ai_guard.pinned_egress_ip, None);
        assert_eq!(loaded.ai_guard.services.len(), 5);
        assert_eq!(loaded.ai_guard.services.get(&AiServiceId::Claude), Some(&false));
        assert_eq!(loaded.ai_guard.services.get(&AiServiceId::Cursor), Some(&true));
        assert_eq!(loaded.ai_guard.services.get(&AiServiceId::Gemini), Some(&true));
        assert_eq!(loaded.ai_guard.services.get(&AiServiceId::ChatGpt), Some(&true));
        assert_eq!(loaded.ai_guard.services.get(&AiServiceId::Grok), Some(&false));

        let (ctl, _, _) = make_ctl(&dir);
        let mut bad_cfg = AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("auto".into()),
            ..Default::default()
        };
        assert!(ctl.ai_guard_set_config(bad_cfg.clone()).is_err(), "auto must be rejected");
        bad_cfg.pinned_node_id = Some("group-ai".into());
        assert!(ctl.ai_guard_set_config(bad_cfg.clone()).is_err(), "policy group must be rejected");

        let mut claude_cfg = AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("us-la-1".into()),
            ..Default::default()
        };
        claude_cfg.services.insert(AiServiceId::Claude, true);
        let st = ctl.ai_guard_set_config(claude_cfg).unwrap();
        assert!(!st.enabled_services.contains(&AiServiceId::Claude));
        assert_eq!(ctl.ai_guard_config().services.get(&AiServiceId::Claude), Some(&false));
    }

    #[test]
    fn build_routing_is_fail_closed_in_all_non_protected_states_and_never_fuzzy_matches() {
        let cfg = AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("美国-洛杉矶-01".into()),
            ..Default::default()
        };
        let nodes = vec!["美国-洛杉矶-01".into(), "美国-洛杉矶-02".into()];

        // Disabled -> None
        let off_cfg = AiGuardConfig { enabled: false, ..cfg.clone() };
        assert_eq!(build_routing(&off_cfg, AiGuardState::Protected, &nodes, false), None);

        // Non-protected states -> fail-closed (pinned_outbound_tag = None)
        for state in [
            AiGuardState::Off,
            AiGuardState::Checking,
            AiGuardState::LineDropped,
            AiGuardState::DisconnectedBlocked,
            AiGuardState::ConflictBlocked,
            AiGuardState::IpChanged,
        ] {
            let r = build_routing(&cfg, state, &nodes, false).expect("routing must be present when enabled");
            assert_eq!(r.pinned_outbound_tag, None, "state {state:?} must fail closed");
            assert!(r.protected_domains.iter().any(|d| d == "gemini.google.com"));
            assert!(r.telemetry_domains.iter().any(|d| d == "google-analytics.com"));
        }

        // Protected + exact match -> Some(tag)
        let r_ok = build_routing(&cfg, AiGuardState::Protected, &nodes, false).unwrap();
        assert_eq!(r_ok.pinned_outbound_tag.as_deref(), Some("美国-洛杉矶-01"));

        // Protected + missing exact ID (even with very similar names present) -> fail-closed!
        let similar_only = vec!["美国-洛杉矶-02".into(), "美国-洛杉矶-01-备用".into()];
        let r_missing = build_routing(&cfg, AiGuardState::Protected, &similar_only, false).unwrap();
        assert_eq!(r_missing.pinned_outbound_tag, None, "must NEVER auto-replace by similar name");

        // Protected + isp-exit
        let isp_cfg = AiGuardConfig { enabled: true, pinned_node_id: Some(TAG_ISP.into()), ..Default::default() };
        assert_eq!(
            build_routing(&isp_cfg, AiGuardState::Protected, &nodes, true).unwrap().pinned_outbound_tag.as_deref(),
            Some(TAG_ISP)
        );
        assert_eq!(
            build_routing(&isp_cfg, AiGuardState::Protected, &nodes, false).unwrap().pinned_outbound_tag,
            None
        );
    }

    #[test]
    fn startup_applies_nrpt_and_clean_exit_clears_nrpt() {
        let dir = tmp_dir("startup-exit");
        let cfg_dir = dir.join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let mut settings = Settings::default();
        settings.ai_guard.enabled = true;
        settings.ai_guard.pinned_node_id = Some("us-la-1".into());
        settings.save(&cfg_dir.join("settings.json")).unwrap();

        let (ctl, _, backend) = make_ctl(&dir);
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::DisconnectedBlocked);
        {
            let events = backend.events.lock().unwrap();
            assert!(
                matches!(events.as_slice(), [OpEvent::SetAiDnsBlock(d)] if d.iter().any(|x| x == "gemini.google.com")),
                "startup with AI Guard enabled must apply NRPT immediately: {events:?}"
            );
        }

        // Clean app exit clears our NRPT rules
        ctl.ai_guard_prepare_exit();
        let events = backend.events.lock().unwrap();
        assert_eq!(events.last(), Some(&OpEvent::ClearAiDnsBlock));
    }

    #[test]
    fn post_pin_conflict_keeps_disconnected_nrpt_armed() {
        let dir = tmp_dir("late-netguard-conflict");
        let (mut ctl, _, backend) = make_ctl(&dir);
        ctl.import("trojan://dummy@198.51.100.9:443#US-LA-01", false, None).unwrap();
        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();
        let probes = AtomicUsize::new(0);
        ctl.set_netguard_probe(move || {
            if probes.fetch_add(1, Ordering::SeqCst) == 0 {
                NetworkSnapshot::default()
            } else {
                clash_tun_snapshot()
            }
        });
        ctl.connect();
        wait_for("blocked after pins", || {
            ctl.state().conn == "off" && ctl.ai_guard_status().state == AiGuardState::ConflictBlocked
        });
        let events = backend.events.lock().unwrap();
        assert!(events.iter().any(|e| matches!(e, OpEvent::SetAiDnsBlock(_))));
        assert!(!events.iter().any(|e| matches!(e, OpEvent::ClearAiDnsBlock | OpEvent::Start { .. } | OpEvent::Stop)));
    }

    #[test]
    fn persistent_probe_failures_in_protected_pause_block_dns_before_stopping() {
        let (mut ctl, _, backend) = make_ctl(&tmp_dir("netguard-pause-outage"));
        {
            let mut g = ctl.lock();
            g.settings.ai_guard.enabled = true;
            g.conn = "down".into();
            g.applied = Some(g.settings.traffic.clone());
        }
        *backend.status.lock().unwrap() = CoreStatus { wanted: true, protected: true, ..Default::default() };
        ctl.netguard_probe = Some(Arc::new(|| Err("IP Helper unavailable".into())));
        for _ in 1..crate::ctl::LIVE_CHECK_FAILURE_LIMIT {
            assert!(ctl.check_live_netguard());
        }
        assert!(backend.status.lock().unwrap().protected);
        assert!(backend.events.lock().unwrap().is_empty());
        assert!(ctl.check_live_netguard());
        assert_eq!(ctl.state().conn, "off");
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::DisconnectedBlocked);
        assert!(matches!(backend.events.lock().unwrap().as_slice(), [OpEvent::SetAiDnsBlock(_), OpEvent::Stop]));
    }

    #[test]
    fn transition_ordering_connect_verifies_before_clearing_nrpt_and_disconnect_sets_nrpt_before_stop() {
        let dir = tmp_dir("ordering");
        let (mut ctl, sink, backend) = make_ctl(&dir);
        ctl.import("trojan://dummy@198.51.100.9:443#US-LA-01", false, None).unwrap();
        ctl.set_ai_guard_probe(|_| AiGuardProbeResult {
            reachable: true,
            latency_ms: Some(45),
            egress_ipv4: Some("203.0.113.10".into()),
            ai_resolved_ips: vec![],
        });

        let st = ctl
            .ai_guard_set_config(AiGuardConfig {
                enabled: true,
                pinned_node_id: Some("US-LA-01".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(st.state, AiGuardState::DisconnectedBlocked);
        backend.events.lock().unwrap().clear();

        // Connect:
        // 1. Start(fail-closed)
        // 2. ClearAiDnsBlock (ONLY after tunnel active!)
        // 3. Verify pinned line -> Start(protected, outbound = US-LA-01)
        ctl.connect();
        wait_for("ai guard reaches Protected", || ctl.ai_guard_status().state == AiGuardState::Protected);
        assert_eq!(ctl.ai_guard_status().pinned_egress_ip.as_deref(), Some("203.0.113.10"));
        assert!(sink.alerts.lock().unwrap().is_empty(), "healthy connect must not emit alert");

        {
            let events = backend.events.lock().unwrap();
            assert_eq!(
                events.as_slice(),
                &[
                    OpEvent::Start { ai_protected_outbound: None, ai_rejected: true },
                    OpEvent::ClearAiDnsBlock,
                    OpEvent::Start { ai_protected_outbound: Some("US-LA-01".into()), ai_rejected: false },
                ],
                "connect ordering must be: fail-closed Start -> ClearAiDnsBlock -> Protected Start"
            );
        }

        // Disconnect:
        // 1. SetAiDnsBlock FIRST
        // 2. Stop SECOND
        // 3. State -> DisconnectedBlocked
        backend.events.lock().unwrap().clear();
        ctl.disconnect();
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::DisconnectedBlocked);
        {
            let events = backend.events.lock().unwrap();
            assert_eq!(events.len(), 2, "expected SetAiDnsBlock then Stop, got {events:?}");
            assert!(matches!(&events[0], OpEvent::SetAiDnsBlock(d) if d.iter().any(|x| x == "chatgpt.com")));
            assert_eq!(events[1], OpEvent::Stop);
        }
    }

    #[test]
    fn line_drop_closes_only_ai_connections_alerts_once_and_recovers_silently() {
        let dir = tmp_dir("drop-recover");
        let (mut ctl, sink, backend) = make_ctl(&dir);
        ctl.import("trojan://dummy@198.51.100.9:443#美国-洛杉矶-家宽", false, None).unwrap();

        let reachable = Arc::new(AtomicBool::new(true));
        let reachable_probe = reachable.clone();
        ctl.set_ai_guard_probe(move |_| AiGuardProbeResult {
            reachable: reachable_probe.load(Ordering::SeqCst),
            latency_ms: reachable_probe.load(Ordering::SeqCst).then_some(60),
            egress_ipv4: reachable_probe.load(Ordering::SeqCst).then(|| "203.0.113.55".into()),
            ai_resolved_ips: vec![],
        });

        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("美国-洛杉矶-家宽".into()),
            ..Default::default()
        })
        .unwrap();
        ctl.connect();
        wait_for("initial Protected", || ctl.ai_guard_status().state == AiGuardState::Protected);

        // Seed live connections: 2 AI connections + 1 non-AI connection
        *backend.live_conns.lock().unwrap() = vec![
            conn_row("c-gemini", "gemini.google.com", "142.250.1.1"),
            conn_row("c-openai", "api.openai.com", "104.18.1.2"),
            conn_row("c-other", "example.com", "93.184.216.34"),
        ];

        // Simulate pinned line drop -> trigger retry/check
        reachable.store(false, Ordering::SeqCst);
        let st1 = ctl.ai_guard_retry().unwrap();
        assert_eq!(st1.state, AiGuardState::LineDropped);
        assert_eq!(st1.pinned_line_type, LineType::Residential);

        // Only AI connections must be closed; non-AI connection untouched!
        {
            let closed = backend.closed_conn_ids.lock().unwrap();
            assert!(closed.contains(&"c-gemini".to_string()));
            assert!(closed.contains(&"c-openai".to_string()));
            assert!(!closed.contains(&"c-other".to_string()), "non-AI connection must not be closed");
        }
        // Single notification emitted
        assert_eq!(sink.alerts.lock().unwrap().len(), 1);
        assert_eq!(sink.alerts.lock().unwrap()[0].title, "AI 已断开");
        assert!(sink.alerts.lock().unwrap()[0].body.contains("美国-洛杉矶-家宽"));

        // Second check while still dropped -> NO duplicate alert!
        let st2 = ctl.ai_guard_retry().unwrap();
        assert_eq!(st2.state, AiGuardState::LineDropped);
        assert_eq!(sink.alerts.lock().unwrap().len(), 1, "same drop incident must notify only ONCE");

        // Same line recovers with same IPv4 -> SILENT recovery!
        reachable.store(true, Ordering::SeqCst);
        let st3 = ctl.ai_guard_retry().unwrap();
        assert_eq!(st3.state, AiGuardState::Protected);
        assert_eq!(sink.alerts.lock().unwrap().len(), 1, "recovery must be silent (no new alert)");
        assert!(sink.toasts.lock().unwrap().is_empty(), "recovery must not emit a toast");

        // Subsequent new drop after recovery notifies once again
        reachable.store(false, Ordering::SeqCst);
        let st4 = ctl.ai_guard_retry().unwrap();
        assert_eq!(st4.state, AiGuardState::LineDropped);
        assert_eq!(sink.alerts.lock().unwrap().len(), 2, "new drop after recovery should notify once");

        ctl.disconnect();
    }

    #[test]
    fn ip_changed_stays_fail_closed_until_user_confirms() {
        let dir = tmp_dir("ip-changed");
        let (mut ctl, _, backend) = make_ctl(&dir);
        ctl.import("trojan://dummy@198.51.100.9:443#US-LA-01", false, None).unwrap();

        let current_ip = Arc::new(Mutex::new("203.0.113.10".to_string()));
        let ip_probe = current_ip.clone();
        ctl.set_ai_guard_probe(move |_| AiGuardProbeResult {
            reachable: true,
            latency_ms: Some(50),
            egress_ipv4: Some(ip_probe.lock().unwrap().clone()),
            ai_resolved_ips: vec![],
        });

        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();
        ctl.connect();
        wait_for("initial Protected", || ctl.ai_guard_status().state == AiGuardState::Protected);
        assert_eq!(ctl.ai_guard_status().pinned_egress_ip.as_deref(), Some("203.0.113.10"));

        // IPv4 changes -> IpChanged + close AI connections + fail-closed
        *backend.live_conns.lock().unwrap() = vec![conn_row("c-ai", "chatgpt.com", "104.18.1.2")];
        *current_ip.lock().unwrap() = "203.0.113.99".into();
        let st = ctl.ai_guard_retry().unwrap();
        assert_eq!(st.state, AiGuardState::IpChanged);
        assert_eq!(st.pinned_egress_ip.as_deref(), Some("203.0.113.10"));
        assert_eq!(st.observed_egress_ip.as_deref(), Some("203.0.113.99"));
        assert!(backend.closed_conn_ids.lock().unwrap().contains(&"c-ai".to_string()));

        // Last started config must be fail-closed
        assert!(matches!(
            backend.events.lock().unwrap().last(),
            Some(OpEvent::Start { ai_protected_outbound: None, ai_rejected: true })
        ));

        // A failed exit must re-probe before presenting a new confirmation. The
        // previous observation is stale, but the user's original pin still applies.
        ctl.ai_guard_prepare_exit();
        ctl.lock().proxy_drift = true;
        *current_ip.lock().unwrap() = "203.0.113.100".into();
        backend.events.lock().unwrap().clear();
        ctl.ai_guard_restore_after_failed_exit();
        wait_for("fresh IP confirmation after failed exit", || {
            let status = ctl.ai_guard_status();
            status.state == AiGuardState::IpChanged && status.observed_egress_ip.as_deref() == Some("203.0.113.100")
        });
        let status = ctl.ai_guard_status();
        assert_eq!(status.pinned_egress_ip.as_deref(), Some("203.0.113.10"));
        assert!(status.reason.unwrap().contains("203.0.113.100"));
        let cfg = ctl.ai_guard_config();
        assert!(ctl.lock().ai_guard.enforces_fail_closed(&cfg));
        assert!(!backend.nrpt_state.lock().unwrap().wfp_armed);
        assert!(!backend
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|event| matches!(event, OpEvent::Start { ai_protected_outbound: Some(_), .. })));

        // User confirms new IP -> Protected with updated pinned_egress_ip!
        let confirmed = ctl.ai_guard_confirm_ip().unwrap();
        assert_eq!(confirmed.state, AiGuardState::Protected);
        assert_eq!(confirmed.pinned_egress_ip.as_deref(), Some("203.0.113.100"));
        assert_eq!(confirmed.observed_egress_ip, None);
        assert!(matches!(
            backend.events.lock().unwrap().last(),
            Some(OpEvent::Start { ai_protected_outbound: Some(tag), ai_rejected: false }) if tag == "US-LA-01"
        ));

        ctl.disconnect();
    }

    #[test]
    fn manual_line_change_fails_closed_closes_ai_conns_verifies_and_allows_new_line() {
        let dir = tmp_dir("manual-switch");
        let (mut ctl, _, backend) = make_ctl(&dir);
        ctl.import(
            "trojan://dummy@198.51.100.9:443#US-LA-01\ntrojan://dummy@198.51.100.10:443#JP-TYO-01",
            false,
            None,
        )
        .unwrap();
        ctl.set_ai_guard_probe(|tag| AiGuardProbeResult {
            reachable: true,
            latency_ms: Some(40),
            egress_ipv4: Some(if tag == "US-LA-01" { "203.0.113.1".into() } else { "203.0.113.2".into() }),
            ai_resolved_ips: vec![],
        });

        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();
        ctl.connect();
        wait_for("initial Protected on US-LA-01", || ctl.ai_guard_status().state == AiGuardState::Protected);

        backend.events.lock().unwrap().clear();
        backend.closed_conn_ids.lock().unwrap().clear();
        *backend.live_conns.lock().unwrap() = vec![conn_row("c-old-ai", "gemini.google.com", "142.250.1.1")];

        let mut next_cfg = ctl.ai_guard_config();
        next_cfg.pinned_node_id = Some("JP-TYO-01".into());
        let st = ctl.ai_guard_set_config(next_cfg).unwrap();
        assert_eq!(st.state, AiGuardState::Protected);
        assert_eq!(st.pinned_node_id.as_deref(), Some("JP-TYO-01"));
        assert_eq!(st.pinned_egress_ip.as_deref(), Some("203.0.113.2"));
        assert!(backend.closed_conn_ids.lock().unwrap().contains(&"c-old-ai".to_string()));

        // Must reload fail-closed FIRST, then Protected on JP-TYO-01!
        {
            let events = backend.events.lock().unwrap();
            assert_eq!(
                events.as_slice(),
                &[
                    OpEvent::Start { ai_protected_outbound: None, ai_rejected: true },
                    OpEvent::Start { ai_protected_outbound: Some("JP-TYO-01".into()), ai_rejected: false },
                ]
            );
        }

        ctl.disconnect();
    }

    #[test]
    fn corp_vpn_cidr_conflict_and_netguard_conflict_block_ai_with_single_alert() {
        let dir = tmp_dir("conflicts");
        let (mut ctl, sink, backend) = make_ctl(&dir);
        ctl.import("trojan://dummy@198.51.100.9:443#US-LA-01", false, None).unwrap();

        let ai_ip: IpAddr = "198.51.200.88".parse().unwrap();
        let cf_ip: IpAddr = "104.18.32.7".parse().unwrap();
        let probe_ai_ips = Arc::new(Mutex::new(vec![cf_ip]));
        let probe_ai_ips_ref = probe_ai_ips.clone();
        ctl.set_ai_guard_probe(move |_| AiGuardProbeResult {
            reachable: true,
            latency_ms: Some(30),
            egress_ipv4: Some("203.0.113.20".into()),
            ai_resolved_ips: probe_ai_ips_ref.lock().unwrap().clone(),
        });

        // Inject corp VPN excluded CIDRs (via manual overrides so connect()'s netguard snapshot keeps them)
        ctl.set_settings(&json!({
            "traffic": {
                "corpVpnManual": {
                    "extraCidrs": ["198.51.200.0/24", "104.16.0.0/13"]
                }
            }
        }))
        .unwrap();

        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();
        ctl.connect();
        // Shared CDN IP (Cloudflare 104.18.32.7) must NOT trigger corp VPN conflict!
        wait_for("Protected despite shared CDN IP", || ctl.ai_guard_status().state == AiGuardState::Protected);
        assert!(ctl.ai_guard_status().corp_vpn_conflict.is_none());

        // Non-shared AI IP inside excluded CIDR -> ConflictBlocked + single alert!
        *probe_ai_ips.lock().unwrap() = vec![ai_ip];
        let st = ctl.ai_guard_retry().unwrap();
        assert_eq!(st.state, AiGuardState::ConflictBlocked);
        assert!(st.corp_vpn_conflict.as_deref().is_some_and(|m| m.contains("198.51.200.88")));
        assert_eq!(sink.alerts.lock().unwrap().len(), 1);

        // External netguard conflict while connected -> ConflictBlocked + NRPT before Stop!
        let conflict_snap = NetworkSnapshot {
            adapters: vec![AdapterInfo {
                index: 99,
                luid: 99,
                alias: "Clash".into(),
                description: "Meta TUN".into(),
                proxy_owner: None,
                tunnel: true,
                ppp: None,
                oper_up: true,
                dns_servers: vec![],
                dns_suffixes: vec![],
                unicast_addrs: vec!["198.18.0.1".parse().unwrap()],
            }],
            routes: vec![RouteEntry {
                interface_index: 99,
                interface_luid: 99,
                destination: "0.0.0.0".parse().unwrap(),
                prefix_len: 0,
                next_hop: "0.0.0.0".parse().unwrap(),
                metric: 1,
            }],
            system_proxy: None,
        };
        ctl.set_netguard_probe(move || conflict_snap.clone());
        backend.events.lock().unwrap().clear();
        assert!(ctl.check_live_netguard());
        assert_eq!(ctl.state().conn, "off");
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::ConflictBlocked);
        let events = backend.events.lock().unwrap();
        assert!(events.len() >= 2);
        let nrpt_pos = events.iter().position(|e| matches!(e, OpEvent::SetAiDnsBlock(_))).unwrap();
        let stop_pos = events.iter().position(|e| matches!(e, OpEvent::Stop)).unwrap();
        assert!(nrpt_pos < stop_pos, "NRPT block must precede Stop on conflict disconnect: {events:?}");
    }

    #[test]
    fn missing_pinned_node_is_never_auto_replaced_by_similar_name() {
        let dir = tmp_dir("missing-node");
        let (mut ctl, sink, backend) = make_ctl(&dir);
        // Only a similarly-named node exists; the exact pinned node ID is absent.
        ctl.import("trojan://dummy@198.51.100.9:443#US-LA-02", false, None).unwrap();
        ctl.set_ai_guard_probe(|_| AiGuardProbeResult {
            reachable: true,
            latency_ms: Some(30),
            egress_ipv4: Some("203.0.113.10".into()),
            ai_resolved_ips: vec![],
        });

        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();
        ctl.connect();
        wait_for("LineDropped when exact pinned node is absent", || {
            ctl.ai_guard_status().state == AiGuardState::LineDropped
        });
        assert_eq!(sink.alerts.lock().unwrap().len(), 1);
        assert_eq!(ctl.ai_guard_config().pinned_node_id.as_deref(), Some("US-LA-01"));
        // Every started sing-box config must have been fail-closed (never switched to US-LA-02!).
        for ev in backend.events.lock().unwrap().iter() {
            if let OpEvent::Start { ai_protected_outbound, ai_rejected } = ev {
                assert_eq!(*ai_protected_outbound, None);
                assert!(*ai_rejected);
            }
        }
        ctl.disconnect();
    }

    #[test]
    fn candidates_and_locale_controller_apis_work_end_to_end() {
        struct MemLocale {
            tz: Mutex<String>,
            auto_tz: Mutex<Option<u32>>,
            locale: Mutex<String>,
        }
        impl LocaleBackend for MemLocale {
            fn get_timezone(&self) -> Result<String, String> {
                Ok(self.tz.lock().unwrap().clone())
            }
            fn set_timezone(&self, id: &str) -> Result<(), String> {
                *self.tz.lock().unwrap() = id.to_owned();
                Ok(())
            }
            fn get_auto_timezone(&self) -> Result<Option<u32>, String> {
                Ok(*self.auto_tz.lock().unwrap())
            }
            fn set_auto_timezone(&self, v: u32) -> Result<(), String> {
                *self.auto_tz.lock().unwrap() = Some(v);
                Ok(())
            }
            fn get_locale(&self) -> Result<String, String> {
                Ok(self.locale.lock().unwrap().clone())
            }
            fn set_locale(&self, tag: &str) -> Result<(), String> {
                *self.locale.lock().unwrap() = tag.to_owned();
                Ok(())
            }
            fn browser_policy_managed(&self, _: &str) -> Option<String> {
                None
            }
            fn discover_browser_profiles(&self) -> Vec<BrowserProfile> {
                vec![]
            }
        }

        let dir = tmp_dir("candidates-locale");
        let (mut ctl, _, _) = make_ctl(&dir);
        let loc_backend = Arc::new(MemLocale {
            tz: Mutex::new("China Standard Time".into()),
            auto_tz: Mutex::new(Some(3)),
            locale: Mutex::new("zh-CN".into()),
        });
        ctl.set_locale_backend(loc_backend.clone());

        ctl.import(
            "trojan://dummy@198.51.100.9:443#美国-洛杉矶-家宽\ntrojan://dummy@198.51.100.10:443#日本-东京-VPS",
            false,
            None,
        )
        .unwrap();

        let cands = ctl.ai_guard_candidates();
        assert_eq!(cands.len(), 2);
        assert!(cands.iter().any(|c| c.id == "美国-洛杉矶-家宽" && c.line_type == LineType::Residential));
        assert!(cands.iter().any(|c| c.id == "日本-东京-VPS" && c.line_type == LineType::Datacenter));
        assert_eq!(cands.iter().filter(|c| c.recommended).count(), 1);

        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("美国-洛杉矶-家宽".into()),
            ..Default::default()
        })
        .unwrap();

        let prev = ctl.ai_guard_locale_preview();
        assert!(!prev.aligned);
        assert!(prev.can_align);
        assert!(!prev.can_restore);
        assert_eq!(prev.target.as_ref().unwrap().windows_tz_id, "Pacific Standard Time");

        let aligned = ctl.ai_guard_align_locale().unwrap();
        assert_eq!(aligned.target.windows_tz_id, "Pacific Standard Time");
        assert_eq!(*loc_backend.tz.lock().unwrap(), "Pacific Standard Time");
        assert_eq!(*loc_backend.locale.lock().unwrap(), "en-US");
        assert_eq!(*loc_backend.auto_tz.lock().unwrap(), Some(locale_align::AUTO_TZ_DISABLED));

        let prev2 = ctl.ai_guard_locale_preview();
        assert!(prev2.aligned);
        assert!(prev2.can_restore);

        let restored = ctl.ai_guard_restore_locale().unwrap();
        assert_eq!(restored.restored_tz_id, "China Standard Time");
        assert_eq!(restored.restored_locale, "zh-CN");
        assert_eq!(*loc_backend.tz.lock().unwrap(), "China Standard Time");
        assert_eq!(*loc_backend.auto_tz.lock().unwrap(), Some(3));
    }

    #[test]
    fn reset_config_clears_nrpt_and_resets_ai_guard_runtime_state() {
        let dir = tmp_dir("reset-config");
        let (ctl, _, backend) = make_ctl(&dir);
        ctl.import("trojan://dummy@198.51.100.9:443#US-LA-01", false, None).unwrap();

        let st = ctl
            .ai_guard_set_config(AiGuardConfig {
                enabled: true,
                pinned_node_id: Some("US-LA-01".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(st.state, AiGuardState::DisconnectedBlocked);
        assert!(matches!(backend.events.lock().unwrap().last(), Some(OpEvent::SetAiDnsBlock(_))));

        backend.events.lock().unwrap().clear();
        ctl.reset_config().unwrap();

        let after = ctl.ai_guard_status();
        assert!(!after.enabled);
        assert_eq!(after.state, AiGuardState::Off);
        assert_eq!(after.reason, None);
        assert_eq!(after.observed_egress_ip, None);
        assert_eq!(
            backend.events.lock().unwrap().as_slice(),
            &[OpEvent::ClearAiDnsBlock],
            "reset_config must clear NRPT rules when disabling AI Guard"
        );
    }

    #[test]
    fn import_backup_reconciles_nrpt_and_runtime_state_without_leak_window() {
        let dir = tmp_dir("import-backup-sync");
        let (mut ctl, _, backend) = make_ctl(&dir);
        ctl.import(
            "trojan://dummy@198.51.100.9:443#US-LA-01\ntrojan://dummy@198.51.100.10:443#JP-TYO-01",
            false,
            None,
        )
        .unwrap();

        // Prepare a backup with AI Guard OFF
        let export_off = ctl.export_backup(false, None).unwrap();
        let backup_off_json = std::fs::read_to_string(&export_off.path).unwrap();

        // Enable AI Guard (with Cursor also enabled) and export a backup with AI Guard ON
        let mut cfg_on = AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("JP-TYO-01".into()),
            ..Default::default()
        };
        cfg_on.services.insert(AiServiceId::Cursor, true);
        ctl.ai_guard_set_config(cfg_on).unwrap();
        let export_on = ctl.export_backup(false, None).unwrap();
        let mut backup_on_val: Value =
            serde_json::from_str(&std::fs::read_to_string(&export_on.path).unwrap()).unwrap();
        // Verify hand-edited backup attempting to enable Claude still keeps Claude disabled in v1.
        backup_on_val["settings"]["aiGuard"]["services"]["claude"] = json!(true);
        let backup_on_json = serde_json::to_string(&backup_on_val).unwrap();

        // 1. Disconnected: AI Guard ON -> import backup with AI Guard OFF => clears NRPT & state becomes Off
        backend.events.lock().unwrap().clear();
        ctl.import_backup(&backup_off_json, None).unwrap();
        assert!(!ctl.ai_guard_status().enabled);
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::Off);
        assert_eq!(backend.events.lock().unwrap().as_slice(), &[OpEvent::ClearAiDnsBlock]);

        // 2. Disconnected: AI Guard OFF -> import backup with AI Guard ON => arms NRPT & state becomes DisconnectedBlocked
        backend.events.lock().unwrap().clear();
        ctl.import_backup(&backup_on_json, None).unwrap();
        let st_on = ctl.ai_guard_status();
        assert!(st_on.enabled);
        assert_eq!(st_on.state, AiGuardState::DisconnectedBlocked);
        assert!(!st_on.enabled_services.contains(&AiServiceId::Claude), "Claude must stay disabled in v1");
        assert!(st_on.enabled_services.contains(&AiServiceId::Cursor));
        {
            let events = backend.events.lock().unwrap();
            assert_eq!(events.len(), 1);
            assert!(
                matches!(&events[0], OpEvent::SetAiDnsBlock(d) if d.iter().any(|x| x == "cursor.sh")),
                "import_backup with AI Guard enabled must arm NRPT immediately: {events:?}"
            );
        }

        // 3. Disconnected: AI Guard ON -> import backup with AI Guard ON => updates NRPT directly (no ClearAiDnsBlock gap)
        backend.events.lock().unwrap().clear();
        ctl.import_backup(&backup_on_json, None).unwrap();
        {
            let events = backend.events.lock().unwrap();
            assert!(
                events.iter().all(|e| !matches!(e, OpEvent::ClearAiDnsBlock)),
                "updating AI Guard while disconnected must never introduce a ClearAiDnsBlock leak window: {events:?}"
            );
            assert!(matches!(events.as_slice(), [OpEvent::SetAiDnsBlock(_)]));
        }

        // 4. Connected: AI Guard ON -> import backup with AI Guard ON (different pinned line)
        //    must close existing AI connections and reload fail-closed Checking before verifying new line.
        ctl.import(
            "trojan://dummy@198.51.100.9:443#US-LA-01\ntrojan://dummy@198.51.100.10:443#JP-TYO-01",
            false,
            None,
        )
        .unwrap();
        let backup_on_with_nodes_json = {
            let g = ctl.lock();
            let mut s = g.settings.clone();
            s.ai_guard.enabled = true;
            s.ai_guard.pinned_node_id = Some("JP-TYO-01".into());
            s.ai_guard.pinned_egress_ip = None;
            let mut sec = crate::backup::BackupSecrets::default();
            for m in &s.sources {
                if m.origin == "inline" {
                    if let Ok(Some(body)) = ctl.secrets.big.get(&super::super::key_body(&m.id)) {
                        sec.bodies.insert(m.id.clone(), body.expose().to_owned());
                    }
                }
            }
            crate::backup::Backup::new(s, sec).checked_plaintext(false).unwrap()
        };

        ctl.set_ai_guard_probe(|tag| AiGuardProbeResult {
            reachable: true,
            latency_ms: Some(35),
            egress_ipv4: Some(if tag == "US-LA-01" { "203.0.113.1".into() } else { "203.0.113.2".into() }),
            ai_resolved_ips: vec![],
        });
        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();
        ctl.connect();
        wait_for("Protected on US-LA-01", || ctl.ai_guard_status().state == AiGuardState::Protected);

        *backend.live_conns.lock().unwrap() = vec![
            conn_row("c-old-gemini", "gemini.google.com", "142.250.1.1"),
            conn_row("c-normal", "example.com", "93.184.216.34"),
        ];
        backend.closed_conn_ids.lock().unwrap().clear();
        backend.events.lock().unwrap().clear();

        ctl.import_backup(&backup_on_with_nodes_json, None).unwrap();
        // Fail-closed Start MUST have completed synchronously before import_backup returned (no transient leak window).
        {
            let events_now = backend.events.lock().unwrap();
            let first_start_now = events_now.iter().find(|e| matches!(e, OpEvent::Start { .. }));
            assert_eq!(
                first_start_now,
                Some(&OpEvent::Start { ai_protected_outbound: None, ai_rejected: true }),
                "connected backup import must synchronously install fail-closed config before returning: {events_now:?}"
            );
        }
        wait_for("Protected on JP-TYO-01 after backup restore", || {
            let st = ctl.ai_guard_status();
            st.state == AiGuardState::Protected && st.pinned_node_id.as_deref() == Some("JP-TYO-01")
        });

        {
            let closed = backend.closed_conn_ids.lock().unwrap();
            assert!(closed.contains(&"c-old-gemini".to_string()));
            assert!(!closed.contains(&"c-normal".to_string()));
            let events = backend.events.lock().unwrap();
            let first_start = events.iter().find(|e| matches!(e, OpEvent::Start { .. }));
            assert_eq!(
                first_start,
                Some(&OpEvent::Start { ai_protected_outbound: None, ai_rejected: true }),
                "first sing-box reload after connected backup import must be fail-closed: {events:?}"
            );
            assert_eq!(
                events.last(),
                Some(&OpEvent::Start { ai_protected_outbound: Some("JP-TYO-01".into()), ai_rejected: false }),
                "after verifying JP-TYO-01, sing-box must be started in Protected mode: {events:?}"
            );
        }

        ctl.disconnect();
    }

    #[test]
    fn connected_import_backup_with_zero_nodes_fails_closed_via_nrpt_before_stop() {
        let dir = tmp_dir("import-backup-zero-nodes");
        let (mut ctl, _, backend) = make_ctl(&dir);
        ctl.import(
            "trojan://dummy@198.51.100.9:443#US-LA-01\ntrojan://dummy@198.51.100.10:443#JP-TYO-01",
            false,
            None,
        )
        .unwrap();
        ctl.set_ai_guard_probe(|tag| AiGuardProbeResult {
            reachable: true,
            latency_ms: Some(35),
            egress_ipv4: Some(if tag == "US-LA-01" { "203.0.113.1".into() } else { "203.0.113.2".into() }),
            ai_resolved_ips: vec![],
        });

        // Build a settings-only backup (with_secrets: false -> 0 usable nodes upon restore) with AI Guard ON.
        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("JP-TYO-01".into()),
            ..Default::default()
        })
        .unwrap();
        let export_settings_only = ctl.export_backup(false, None).unwrap();
        let settings_only_json = std::fs::read_to_string(&export_settings_only.path).unwrap();

        // Subcase A: Connected with AI Guard OFF (normal routing) -> import settings-only backup with AI Guard ON.
        // Must close existing AI connections, arm NRPT BEFORE Stop, and disconnect fail-closed (never leave old core running).
        ctl.ai_guard_set_config(AiGuardConfig { enabled: false, ..Default::default() }).unwrap();
        ctl.connect();
        wait_for("connected with AI Guard OFF", || ctl.state().conn == "on");

        *backend.live_conns.lock().unwrap() = vec![
            conn_row("c-ai-1", "chatgpt.com", "104.18.1.2"),
            conn_row("c-non-ai-1", "example.com", "93.184.216.34"),
        ];
        backend.closed_conn_ids.lock().unwrap().clear();
        backend.events.lock().unwrap().clear();

        ctl.import_backup(&settings_only_json, None).unwrap();

        assert_eq!(ctl.state().conn, "off", "failed reload on AI Guard backup must disconnect instead of keeping old core");
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::DisconnectedBlocked);
        assert!(!backend.status.lock().unwrap().running, "old unguarded sing-box must be stopped");
        {
            let closed = backend.closed_conn_ids.lock().unwrap();
            assert!(closed.contains(&"c-ai-1".to_string()));
            assert!(!closed.contains(&"c-non-ai-1".to_string()));
            let events = backend.events.lock().unwrap();
            let nrpt_pos = events
                .iter()
                .position(|e| matches!(e, OpEvent::SetAiDnsBlock(d) if d.iter().any(|x| x == "gemini.google.com")))
                .expect("NRPT block must be armed when stopping on failed connected backup import");
            let stop_pos = events.iter().position(|e| matches!(e, OpEvent::Stop)).expect("old core must be stopped");
            assert!(nrpt_pos < stop_pos, "SetAiDnsBlock must strictly precede Stop: {events:?}");
        }

        // Subcase B: Connected with AI Guard ON (Protected on US-LA-01) -> import settings-only backup with AI Guard ON (JP-TYO-01).
        ctl.import(
            "trojan://dummy@198.51.100.9:443#US-LA-01\ntrojan://dummy@198.51.100.10:443#JP-TYO-01",
            false,
            None,
        )
        .unwrap();
        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();
        ctl.connect();
        wait_for("Protected on US-LA-01 before zero-node import", || {
            ctl.ai_guard_status().state == AiGuardState::Protected
        });

        *backend.live_conns.lock().unwrap() = vec![conn_row("c-ai-2", "gemini.google.com", "142.250.1.1")];
        backend.closed_conn_ids.lock().unwrap().clear();
        backend.events.lock().unwrap().clear();

        ctl.import_backup(&settings_only_json, None).unwrap();

        assert_eq!(ctl.state().conn, "off");
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::DisconnectedBlocked);
        assert!(!backend.status.lock().unwrap().running, "old Protected US-LA-01 core must be stopped");
        assert!(backend.closed_conn_ids.lock().unwrap().contains(&"c-ai-2".to_string()));
        {
            let events = backend.events.lock().unwrap();
            let nrpt_pos = events
                .iter()
                .position(|e| matches!(e, OpEvent::SetAiDnsBlock(d) if d.iter().any(|x| x == "chatgpt.com")))
                .expect("NRPT block must be armed before stopping old Protected core");
            let stop_pos = events.iter().position(|e| matches!(e, OpEvent::Stop)).expect("old core must be stopped");
            assert!(nrpt_pos < stop_pos, "SetAiDnsBlock must strictly precede Stop: {events:?}");
        }
    }

    #[test]
    fn verify_once_reloads_fail_closed_when_core_allows_ai_even_if_state_is_checking() {
        let dir = tmp_dir("verify-core-allows-ai");
        let (mut ctl, _, backend) = make_ctl(&dir);
        ctl.import("trojan://dummy@198.51.100.9:443#US-LA-01", false, None).unwrap();
        let reachable = Arc::new(AtomicBool::new(true));
        let reachable_probe = reachable.clone();
        ctl.set_ai_guard_probe(move |_| AiGuardProbeResult {
            reachable: reachable_probe.load(Ordering::SeqCst),
            latency_ms: reachable_probe.load(Ordering::SeqCst).then_some(30),
            egress_ipv4: reachable_probe.load(Ordering::SeqCst).then(|| "203.0.113.10".into()),
            ai_resolved_ips: vec![],
        });
        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();
        ctl.connect();
        wait_for("Protected before simulated Checking desync", || {
            ctl.ai_guard_status().state == AiGuardState::Protected
        });

        // Simulate adopted/desynced state where UI state is Checking while the running core still allows AI.
        let (epoch, clash) = {
            let mut g = ctl.lock();
            assert!(g.ai_guard.needs_fail_closed_reload(&g.settings.ai_guard));
            g.ai_guard.state = AiGuardState::Checking;
            (g.gen, g.clash.clone().unwrap())
        };
        reachable.store(false, Ordering::SeqCst);
        backend.events.lock().unwrap().clear();

        let st = verify_once(&ctl, epoch, &clash, false);
        assert_eq!(st, AiGuardState::LineDropped);
        let cfg_now = ctl.ai_guard_config();
        assert!(
            ctl.lock().ai_guard.enforces_fail_closed(&cfg_now),
            "running core must now enforce fail-closed"
        );
        assert_eq!(
            backend.events.lock().unwrap().as_slice(),
            &[OpEvent::Start { ai_protected_outbound: None, ai_rejected: true }],
            "verify_once must still reload sing-box fail-closed when applied_routing allows AI"
        );
        ctl.disconnect();
    }

    #[test]
    fn stability_monitor_does_not_rerecord_stale_active_cache_or_double_count_group_delay() {
        let dir = tmp_dir("stability-dedup");
        let (ctl, _, _) = make_ctl(&dir);
        ctl.import(
            "trojan://dummy@198.51.100.9:443#US-LA-01\ntrojan://dummy@198.51.100.10:443#JP-TYO-01",
            false,
            None,
        )
        .unwrap();

        // 1. Cached /proxies latency with unchanged timestamp T1 must NOT be re-recorded every 60s tick!
        let mut samples_t1 = HashMap::new();
        samples_t1.insert(
            "US-LA-01".into(),
            Some(DelayHistorySample { delay: 75, time: "2026-01-01T00:05:00Z".into() }),
        );
        samples_t1.insert(
            "JP-TYO-01".into(),
            Some(DelayHistorySample { delay: 90, time: "2026-01-01T00:05:00Z".into() }),
        );

        assert!(record_monitor_delays(&ctl, &samples_t1, Some("US-LA-01"), None, false));
        // Repeated 60s ticks (record_unversioned = true) with unchanged timestamp T1 must NOT fabricate duplicates,
        // neither when live_active_probe is None nor defensively even if Some(Ok(75)) is passed.
        for _ in 0..6 {
            assert!(!record_monitor_delays(&ctl, &samples_t1, Some("US-LA-01"), None, true));
            assert!(!record_monitor_delays(&ctl, &samples_t1, Some("US-LA-01"), Some(Ok(75)), true));
        }
        assert_eq!(
            ctl.lock().ai_guard.stability.samples("US-LA-01").len(),
            1,
            "stale cached active latency must not be re-recorded across 60s ticks"
        );
        assert_eq!(ctl.lock().ai_guard.stability.samples("JP-TYO-01").len(), 1);

        // 2. When timestamp genuinely advances to T2, both nodes record once.
        let mut samples_t2 = HashMap::new();
        samples_t2.insert(
            "US-LA-01".into(),
            Some(DelayHistorySample { delay: 82, time: "2026-01-01T00:10:00Z".into() }),
        );
        samples_t2.insert(
            "JP-TYO-01".into(),
            Some(DelayHistorySample { delay: 95, time: "2026-01-01T00:10:00Z".into() }),
        );
        assert!(record_monitor_delays(&ctl, &samples_t2, Some("US-LA-01"), None, true));
        assert_eq!(ctl.lock().ai_guard.stability.samples("US-LA-01").len(), 2);
        assert_eq!(ctl.lock().ai_guard.stability.samples("JP-TYO-01").len(), 2);

        // 3. `run_test` (`record_group_delay_results`) must NOT be double-counted
        //    by `spawn_monitor` 3 seconds later when `/proxies` exposes the newly stamped history
        //    (whether formatted as UTC `Z` or local timezone offset `+08:00`), without issuing any extra HTTP call.
        fn format_rfc3339_utc(unix_secs: u64) -> String {
            let days = (unix_secs / 86400) as i64;
            let sod = unix_secs % 86400;
            let z = days + 719468;
            let era = z.div_euclid(146097);
            let doe = z - era * 146097;
            let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
            let y = yoe + era * 400;
            let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
            let mp = (5 * doy + 2) / 153;
            let d = doy - (153 * mp + 2) / 5 + 1;
            let m = mp + if mp < 10 { 3 } else { -9 };
            let year = y + i64::from(m <= 2);
            format!(
                "{year:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.123Z",
                sod / 3600,
                (sod % 3600) / 60,
                sod % 60
            )
        }
        assert_eq!(parse_rfc3339_unix_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339_unix_secs("1970-01-01T08:00:00+08:00"), Some(0));

        let mut group_res = HashMap::new();
        group_res.insert("US-LA-01".into(), 68u32);
        group_res.insert("JP-TYO-01".into(), 110u32);
        record_group_delay_results(&ctl, &group_res);

        let t3_str = format_rfc3339_utc(now_s());
        let mut samples_t3 = HashMap::new();
        samples_t3.insert(
            "US-LA-01".into(),
            Some(DelayHistorySample { delay: 68, time: t3_str.clone() }),
        );
        samples_t3.insert(
            "JP-TYO-01".into(),
            Some(DelayHistorySample { delay: 110, time: t3_str }),
        );

        assert!(
            !record_monitor_delays(&ctl, &samples_t3, Some("US-LA-01"), None, true),
            "monitor must not double-count group_delay results already recorded by run_test"
        );
        assert_eq!(ctl.lock().ai_guard.stability.samples("US-LA-01").len(), 3);
        assert_eq!(ctl.lock().ai_guard.stability.samples("JP-TYO-01").len(), 3);

        // 4. A genuinely newer urltest timestamp T4 (5 minutes later) is still ingested normally.
        let t4_str = format_rfc3339_utc(now_s() + 300);
        let mut samples_t4 = HashMap::new();
        samples_t4.insert(
            "US-LA-01".into(),
            Some(DelayHistorySample { delay: 71, time: t4_str }),
        );
        assert!(record_monitor_delays(&ctl, &samples_t4, Some("US-LA-01"), None, false));
        assert_eq!(ctl.lock().ai_guard.stability.samples("US-LA-01").len(), 4);
    }

    #[test]
    fn stability_ingestion_records_group_delay_failures_non_active_nodes_and_active_probe_latency() {
        let dir = tmp_dir("stability-ingestion");
        let (ctl, _, _) = make_ctl(&dir);
        ctl.import(
            "trojan://dummy@198.51.100.9:443#US-LA-01\ntrojan://dummy@198.51.100.10:443#JP-TYO-01\ntrojan://dummy@198.51.100.11:443#SG-01",
            false,
            None,
        )
        .unwrap();

        // 1. `record_group_delay_results`:
        //    US-LA-01 responds (80ms), JP-TYO-01 is omitted (timeout), SG-01 returns 0 (failed),
        //    and non-concrete group tags ("auto", "group-ai") are present in Clash API response.
        let mut group_res = HashMap::new();
        group_res.insert("US-LA-01".into(), 80u32);
        group_res.insert("SG-01".into(), 0u32);
        group_res.insert("auto".into(), 80u32);
        group_res.insert("group-ai".into(), 80u32);
        record_group_delay_results(&ctl, &group_res);

        {
            let g = ctl.lock();
            assert_eq!(g.ai_guard.stability.samples("US-LA-01").len(), 1);
            assert!(g.ai_guard.stability.samples("US-LA-01")[0].ok);
            assert_eq!(g.ai_guard.stability.samples("US-LA-01")[0].latency_ms, Some(80));

            assert_eq!(g.ai_guard.stability.samples("JP-TYO-01").len(), 1, "omitted dead node must be recorded");
            assert!(!g.ai_guard.stability.samples("JP-TYO-01")[0].ok);
            assert_eq!(g.ai_guard.stability.samples("JP-TYO-01")[0].latency_ms, None);

            assert_eq!(g.ai_guard.stability.samples("SG-01").len(), 1);
            assert!(!g.ai_guard.stability.samples("SG-01")[0].ok);

            assert!(g.ai_guard.stability.samples("auto").is_empty(), "non-concrete tag auto must be ignored");
            assert!(g.ai_guard.stability.samples("group-ai").is_empty(), "group tag must be ignored");
        }

        // 2. `record_monitor_delays`:
        //    Non-active JP-TYO-01 & SG-01 have fresh urltest timestamps; active US-LA-01 has no urltest
        //    history (None) but live proxy_delay returned Ok(64).
        let mut samples = HashMap::new();
        samples.insert("US-LA-01".into(), None);
        samples.insert(
            "JP-TYO-01".into(),
            Some(DelayHistorySample { delay: 52, time: "2026-01-01T00:05:00Z".into() }),
        );
        samples.insert(
            "SG-01".into(),
            Some(DelayHistorySample { delay: 0, time: "2026-01-01T00:05:00Z".into() }),
        );
        samples.insert(
            "auto".into(),
            Some(DelayHistorySample { delay: 52, time: "2026-01-01T00:05:00Z".into() }),
        );
        // First call (tick 20: record_unversioned = true)
        assert!(record_monitor_delays(&ctl, &samples, Some("US-LA-01"), Some(Ok(64)), true));
        // Second call with identical timestamps and record_unversioned = false -> no duplicate samples!
        assert!(!record_monitor_delays(&ctl, &samples, Some("US-LA-01"), Some(Ok(64)), false));

        let g = ctl.lock();
        let us = g.ai_guard.stability.samples("US-LA-01");
        assert_eq!(us.len(), 2);
        assert!(us[1].ok);
        assert_eq!(us[1].latency_ms, Some(64), "live proxy_delay latency must be preserved for jitter");

        let jp = g.ai_guard.stability.samples("JP-TYO-01");
        assert_eq!(jp.len(), 2, "non-active node urltest history must be ingested");
        assert!(jp[1].ok);
        assert_eq!(jp[1].latency_ms, Some(52));

        let sg = g.ai_guard.stability.samples("SG-01");
        assert_eq!(sg.len(), 2);
        assert!(!sg[1].ok);
        assert_eq!(sg[1].latency_ms, None);

        assert!(g.ai_guard.stability.samples("auto").is_empty());
    }

    #[test]
    fn fallback_fixed_isp_exit_never_guesses_residential() {
        let dir = tmp_dir("isp-fallback-unknown");
        let (ctl, _, _) = make_ctl(&dir);
        ctl.import("trojan://dummy@198.51.100.9:443#US-LA-01", false, None).unwrap();

        // Enable fixed ISP exit in generic SOCKS5 server mode (no residential proof).
        {
            let mut g = ctl.lock();
            g.settings.isp.enabled = true;
            g.settings.isp.exit_kind = "server".into();
            g.settings.isp.server = "203.0.113.5".into();
            g.settings.isp.port = 1080;
            g.settings.isp.exit_node = None;
        }

        let cands = ctl.ai_guard_candidates();
        let isp_cand = cands.iter().find(|c| c.id == TAG_ISP).expect("fixed ISP exit should be a candidate");
        assert_eq!(isp_cand.name, "固定 ISP 出口");
        assert_eq!(
            isp_cand.line_type,
            LineType::Unknown,
            "generic fallback ISP server exit must be Unknown, never Residential"
        );

        let st = ctl
            .ai_guard_set_config(AiGuardConfig {
                enabled: true,
                pinned_node_id: Some(TAG_ISP.into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(st.pinned_node_name.as_deref(), Some("固定 ISP 出口"));
        assert_eq!(
            st.pinned_line_type,
            LineType::Unknown,
            "status must also report Unknown for fallback ISP exit"
        );

        // Contrast: when exit_kind == "node" with explicit residential exit node name, Residential is inferred.
        {
            let mut g = ctl.lock();
            g.settings.isp.exit_kind = "node".into();
            g.settings.isp.exit_node = Some("美国-洛杉矶-家宽".into());
        }
        let cands2 = ctl.ai_guard_candidates();
        let isp_cand2 = cands2.iter().find(|c| c.id == TAG_ISP).unwrap();
        assert_eq!(isp_cand2.line_type, LineType::Residential);
        assert_eq!(ctl.ai_guard_status().pinned_line_type, LineType::Residential);
    }

    #[test]
    fn install_update_clears_nrpt_only_after_installer_launches_successfully() {
        let dir = tmp_dir("install-update-nrpt");
        let (mut ctl, _, backend) = make_ctl(&dir);
        ctl.import("trojan://dummy@198.51.100.9:443#US-LA-01", false, None).unwrap();
        ctl.set_ai_guard_probe(|_| AiGuardProbeResult {
            reachable: true,
            latency_ms: Some(30),
            egress_ipv4: Some("203.0.113.10".into()),
            ai_resolved_ips: vec![],
        });
        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();

        // Build a locally signed test installer file (ephemeral test key generated in memory).
        let filename = crate::updater::installer_filename("9.9.9");
        let installer_path = dir.join(&filename);
        let payload = b"test installer payload for ai guard update cleanup";
        std::fs::write(&installer_path, payload).unwrap();
        let (manifest, pub_hex) = crate::updater::tests::test_sign(
            [23u8; 32],
            "9.9.9",
            payload,
            &format!("https://example.invalid/{filename}"),
        );
        ctl.set_update_config(vec![], pub_hex, true);
        {
            let mut g = ctl.lock();
            g.update_manifest = Some(manifest);
            g.update.status = "ready".into();
            g.update.downloaded_path = Some(installer_path.to_string_lossy().into_owned());
        }

        // Case 1: Installer launch FAILS -> NRPT must remain armed (never cleared before launch!)
        let should_succeed = Arc::new(AtomicBool::new(false));
        let should_succeed_flag = should_succeed.clone();
        ctl.set_update_installer_launcher(move |_| {
            if should_succeed_flag.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err("launch failed".into())
            }
        });
        backend.events.lock().unwrap().clear();
        assert!(ctl.install_update().is_err());
        assert!(
            backend.events.lock().unwrap().iter().all(|e| !matches!(e, OpEvent::ClearAiDnsBlock)),
            "failed installer launch must keep NRPT armed"
        );

        // Case 2: Installer launch SUCCEEDS -> disconnects (arms NRPT), launches, then clears NRPT on blocking thread!
        ctl.connect();
        wait_for("Protected before update", || ctl.ai_guard_status().state == AiGuardState::Protected);
        should_succeed.store(true, Ordering::SeqCst);
        backend.events.lock().unwrap().clear();
        assert!(ctl.install_update().unwrap());
        let events = backend.events.lock().unwrap();
        let stop_pos = events.iter().position(|e| matches!(e, OpEvent::Stop)).unwrap();
        let clear_pos = events.iter().position(|e| matches!(e, OpEvent::ClearAiDnsBlock)).unwrap();
        assert!(
            clear_pos > stop_pos,
            "install_update must clear NRPT on its blocking thread after disconnect & launch: {events:?}"
        );
    }

    #[test]
    fn adopt_running_core_reloads_fail_closed_before_clearing_nrpt_and_stops_on_failure() {
        let dir = tmp_dir("adopt-fail-closed");
        let (mut ctl, _, backend) = make_ctl(&dir);
        ctl.import("trojan://dummy@198.51.100.9:443#US-LA-01", false, None).unwrap();
        ctl.set_ai_guard_probe(|_| AiGuardProbeResult {
            reachable: true,
            latency_ms: Some(30),
            egress_ipv4: Some("203.0.113.50".into()),
            ai_resolved_ips: vec![],
        });
        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();

        // Simulate a running core left over from before UI restart/crash.
        {
            let mut g = ctl.lock();
            g.settings.last_listen = Some("127.0.0.1:19090".into());
        }
        *backend.status.lock().unwrap() = CoreStatus { running: true, wanted: true, protected: true, ..Default::default() };
        *backend.live_conns.lock().unwrap() = vec![
            conn_row("c-adopt-ai", "chatgpt.com", "104.18.1.2"),
            conn_row("c-adopt-other", "example.com", "93.184.216.34"),
        ];
        backend.closed_conn_ids.lock().unwrap().clear();
        backend.events.lock().unwrap().clear();

        ctl.adopt_running_core();

        // Fail-closed Start must precede ClearAiDnsBlock, and existing AI connections must be closed.
        wait_for("adopt transitions to Protected", || ctl.ai_guard_status().state == AiGuardState::Protected);
        {
            let closed = backend.closed_conn_ids.lock().unwrap();
            assert!(closed.contains(&"c-adopt-ai".to_string()));
            assert!(!closed.contains(&"c-adopt-other".to_string()));
            let events = backend.events.lock().unwrap();
            let fc_pos = events
                .iter()
                .position(|e| matches!(e, OpEvent::Start { ai_protected_outbound: None, ai_rejected: true }))
                .expect("adopt must reload fail-closed Start");
            let clear_pos = events
                .iter()
                .position(|e| matches!(e, OpEvent::ClearAiDnsBlock))
                .expect("adopt clears NRPT after fail-closed Start");
            assert!(
                fc_pos < clear_pos,
                "adopt_running_core must reload fail-closed BEFORE clearing NRPT: {events:?}"
            );
        }
        ctl.disconnect();

        // Case 2: adopt_running_core fails to build a config (0 nodes) -> must NEVER clear NRPT,
        // and must arm NRPT before stopping the adopted core.
        let dir2 = tmp_dir("adopt-fail-closed-stop");
        let (ctl2, _, backend2) = make_ctl(&dir2);
        ctl2.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();
        {
            let mut g = ctl2.lock();
            g.settings.last_listen = Some("127.0.0.1:19091".into());
        }
        *backend2.status.lock().unwrap() =
            CoreStatus { running: true, wanted: true, protected: true, ..Default::default() };
        backend2.events.lock().unwrap().clear();

        ctl2.adopt_running_core();

        assert_eq!(ctl2.state().conn, "off");
        assert_eq!(ctl2.ai_guard_status().state, AiGuardState::DisconnectedBlocked);
        assert!(!backend2.status.lock().unwrap().running, "adopted core must be stopped on reload failure");
        {
            let events = backend2.events.lock().unwrap();
            assert!(
                events.iter().all(|e| !matches!(e, OpEvent::ClearAiDnsBlock)),
                "failed adopt reload must never clear NRPT: {events:?}"
            );
            let nrpt_pos = events
                .iter()
                .position(|e| matches!(e, OpEvent::SetAiDnsBlock(_)))
                .expect("NRPT must be armed before stopping adopted core");
            let stop_pos = events.iter().position(|e| matches!(e, OpEvent::Stop)).expect("adopted core must stop");
            assert!(nrpt_pos < stop_pos, "SetAiDnsBlock must precede Stop: {events:?}");
        }
    }

    #[test]
    fn reapply_failure_on_live_conflict_stops_tunnel_fail_closed_instead_of_keeping_protected_core() {
        let dir = tmp_dir("reapply-conflict-stop");
        let (mut ctl, _, backend) = make_ctl(&dir);
        ctl.import("trojan://dummy@198.51.100.9:443#US-LA-01", false, None).unwrap();
        ctl.set_ai_guard_probe(|_| AiGuardProbeResult {
            reachable: true,
            latency_ms: Some(30),
            egress_ipv4: Some("203.0.113.51".into()),
            ai_resolved_ips: vec![],
        });
        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();
        ctl.connect();
        wait_for("Protected before live conflict reapply", || {
            ctl.ai_guard_status().state == AiGuardState::Protected
        });

        // Inject a live Clash TUN conflict into the network snapshot, then trigger reapply.
        let conflict_snap = NetworkSnapshot {
            adapters: vec![AdapterInfo {
                index: 99,
                luid: 99,
                alias: "Clash".into(),
                description: "Meta TUN".into(),
                proxy_owner: None,
                tunnel: true,
                ppp: None,
                oper_up: true,
                dns_servers: vec![],
                dns_suffixes: vec![],
                unicast_addrs: vec!["198.18.0.1".parse().unwrap()],
            }],
            routes: vec![RouteEntry {
                interface_index: 99,
                interface_luid: 99,
                destination: "0.0.0.0".parse().unwrap(),
                prefix_len: 0,
                next_hop: "0.0.0.0".parse().unwrap(),
                metric: 1,
            }],
            system_proxy: None,
        };
        ctl.set_netguard_probe(move || conflict_snap.clone());
        backend.events.lock().unwrap().clear();

        let epoch = ctl.lock().gen;
        let _op = ctl.connection_ops.lock().unwrap();
        let res = ctl.reapply_core(epoch);
        drop(_op);

        assert!(res.is_err());
        assert_eq!(ctl.state().conn, "off", "live conflict during reapply must disconnect fail-closed");
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::ConflictBlocked);
        assert!(!backend.status.lock().unwrap().running, "old Protected core must NOT remain running on conflict");
        let events = backend.events.lock().unwrap();
        let nrpt_pos = events.iter().position(|e| matches!(e, OpEvent::SetAiDnsBlock(_))).unwrap();
        let stop_pos = events.iter().position(|e| matches!(e, OpEvent::Stop)).unwrap();
        assert!(nrpt_pos < stop_pos, "SetAiDnsBlock must precede Stop on reapply conflict: {events:?}");
    }

    #[test]
    fn ai_guard_provisions_probe_inbound_without_cages_and_fails_closed_when_egress_ipv4_unverified() {
        let dir = tmp_dir("egress-probe-fail-closed");
        let (mut ctl, _, backend) = make_ctl(&dir);
        ctl.import(
            "trojan://dummy@198.51.100.9:443#US-LA-01\ntrojan://dummy@198.51.100.10:443#HK-MAIN-01",
            false,
            None,
        )
        .unwrap();
        // Select a DIFFERENT main line (HK-MAIN-01) than the AI pinned line (US-LA-01), with 0 strict cages.
        ctl.select_node(Some("HK-MAIN-01".into())).unwrap();
        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            pinned_egress_ip: Some("203.0.113.10".into()),
            ..Default::default()
        })
        .unwrap();

        // 1. Even in Checking state with 0 cages enabled, generated config MUST include `cage-probe-in`
        //    and `cage-probe` containing `US-LA-01` so production can measure US-LA-01's live IPv4 egress.
        let built = ctl.build_config("127.0.0.1:19092").unwrap();
        let inbounds = built.config["inbounds"].as_array().unwrap();
        assert!(
            inbounds.iter().any(|i| i["tag"] == ofvpn_core::cage::TAG_PROBE_IN),
            "AI Guard must provision cage-probe-in even when 0 cages are enabled"
        );
        let outbounds = built.config["outbounds"].as_array().unwrap();
        let probe_sel = outbounds
            .iter()
            .find(|o| o["tag"] == ofvpn_core::cage::TAG_PROBE)
            .expect("AI Guard must provision cage-probe selector");
        assert!(
            probe_sel["outbounds"].as_array().unwrap().iter().any(|m| m.as_str() == Some("US-LA-01")),
            "cage-probe must include the pinned AI outbound: {probe_sel}"
        );

        // 2. If live IPv4 egress probe returns None (or IPv6), verify_once MUST fail closed into LineDropped
        //    instead of trusting stale pinned_egress_ip and entering Protected!
        ctl.set_ai_guard_probe(|_| AiGuardProbeResult {
            reachable: true,
            latency_ms: Some(40),
            egress_ipv4: None,
            ai_resolved_ips: vec![],
        });
        ctl.connect();
        wait_for("LineDropped when egress IPv4 cannot be verified", || {
            ctl.ai_guard_status().state == AiGuardState::LineDropped
        });
        assert!(
            ctl.ai_guard_status().reason.as_deref().is_some_and(|r| r.contains("IPv4")),
            "reason should explain unverified IPv4: {:?}",
            ctl.ai_guard_status().reason
        );
        assert!(
            backend
                .events
                .lock()
                .unwrap()
                .iter()
                .all(|e| !matches!(e, OpEvent::Start { ai_protected_outbound: Some(_), .. })),
            "must NEVER start Protected config without verified live IPv4 egress"
        );
        ctl.disconnect();
    }

    #[test]
    fn reload_for_state_rejects_toctou_when_pinned_node_changes_during_probe() {
        let dir = tmp_dir("toctou-pinned-change");
        let (mut ctl, _, backend) = make_ctl(&dir);
        ctl.import(
            "trojan://dummy@198.51.100.9:443#US-LA-01\ntrojan://dummy@198.51.100.10:443#JP-TYO-01",
            false,
            None,
        )
        .unwrap();
        ctl.set_ai_guard_probe(|_| AiGuardProbeResult {
            reachable: false,
            latency_ms: None,
            egress_ipv4: None,
            ai_resolved_ips: vec![],
        });
        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();
        ctl.connect();
        wait_for("LineDropped fail-closed", || ctl.ai_guard_status().state == AiGuardState::LineDropped);

        // Simulate user concurrently changing pinned_node_id to JP-TYO-01 while a stale verify_once
        // finished probing US-LA-01 and attempts to call reload_for_state(..., Protected, Some("US-LA-01")).
        let epoch = {
            let mut g = ctl.lock();
            g.settings.ai_guard.pinned_node_id = Some("JP-TYO-01".into());
            g.gen
        };
        backend.events.lock().unwrap().clear();

        let res = reload_for_state(&ctl, epoch, AiGuardState::Protected, Some("US-LA-01"), false);
        assert!(res.is_err(), "stale Protected reload must abort when pinned_node_id changed");
        assert!(
            backend.events.lock().unwrap().is_empty(),
            "must NOT start Protected config for unprobed JP-TYO-01"
        );
        ctl.disconnect();
    }

    #[test]
    fn ai_guard_generated_configs_validate_and_dump_for_sing_box_check() {
        let dir = tmp_dir("singbox-check-dump");
        let (ctl, _, _) = make_ctl(&dir);
        let wg_priv = ofvpn_core::test_fixtures::fx("[[fake:key-1]]").replace('=', "%3D").replace('+', "%2B").replace('/', "%2F");
        let wg_pub = ofvpn_core::test_fixtures::fx("[[fake:key-2]]").replace('=', "%3D").replace('+', "%2B").replace('/', "%2F");
        let links = format!(
            "trojan://dummy@198.51.100.9:443#US-LA-01\n\
             trojan://dummy@198.51.100.10:443#HK-MAIN-01\n\
             wireguard://{wg_priv}@198.51.100.20:51820?address=10.66.0.2%2F32&publickey={wg_pub}#WG-US-01"
        );
        ctl.import(&links, false, None).unwrap();

        let rules_dir = dir.join("install/rules");
        let cases: Vec<(&str, ofvpn_core::traffic::Mode, bool, &str, &str, AiGuardState)> = vec![
            ("client-aiguard-tun-fakeip-protected.json", ofvpn_core::traffic::Mode::Tun, true, "cloudflare", "US-LA-01", AiGuardState::Protected),
            ("client-aiguard-tun-fakeip-failclosed.json", ofvpn_core::traffic::Mode::Tun, true, "cloudflare", "US-LA-01", AiGuardState::LineDropped),
            ("client-aiguard-sysproxy-protected.json", ofvpn_core::traffic::Mode::Proxy, false, "cloudflare", "US-LA-01", AiGuardState::Protected),
            ("client-aiguard-sysproxy-failclosed.json", ofvpn_core::traffic::Mode::Proxy, false, "cloudflare", "US-LA-01", AiGuardState::Checking),
            ("client-aiguard-tun-wireguard-protected.json", ofvpn_core::traffic::Mode::Tun, true, "cloudflare", "WG-US-01", AiGuardState::Protected),
            ("client-aiguard-tun-custom-doh-protected.json", ofvpn_core::traffic::Mode::Tun, true, "https://dns.quad9.net/dns-query", "US-LA-01", AiGuardState::Protected),
        ];

        for (filename, mode, fakeip, remote_dns, pinned_node, ai_state) in cases {
            {
                let mut g = ctl.lock();
                g.settings.traffic.mode = mode;
                g.settings.traffic.proxy_port = 17890;
                g.settings.dns.fakeip = fakeip;
                g.settings.dns.remote = remote_dns.to_string();
                g.settings.selected = Some("HK-MAIN-01".into());
                g.settings.ai_guard = AiGuardConfig {
                    enabled: true,
                    pinned_node_id: Some(pinned_node.into()),
                    pinned_egress_ip: Some("203.0.113.10".into()),
                    block_telemetry: true,
                    ..Default::default()
                };
                g.settings.ai_guard.sanitize();
            }
            let built = ctl.build_config_with_ai_guard("127.0.0.1:19095", Some(ai_state)).unwrap();
            ofvpn_service::supervisor::validate_config(&built.config, &rules_dir, false)
                .unwrap_or_else(|e| panic!("{filename} failed service policy/killswitch validation: {e}"));
            // Verify sing-box 1.14 compliance: zero `strategy` keys on `dns.rules`.
            if let Some(dns_rules) = built.config["dns"]["rules"].as_array() {
                assert!(
                    dns_rules.iter().all(|r| r.get("strategy").is_none()),
                    "{filename}: deprecated dns.rules[].strategy must never be emitted"
                );
            }
            assert!(
                built.config["route"]["rules"]
                    .as_array()
                    .unwrap()
                    .contains(&serde_json::json!({ "protocol": "dns", "action": "hijack-dns" })),
                "{filename}: AI Guard config must always enforce hijack-dns"
            );
            if let Ok(dump_dir) = std::env::var("OFVPN_DUMP_DIR") {
                std::fs::write(
                    Path::new(&dump_dir).join(filename),
                    serde_json::to_vec_pretty(&built.config).unwrap(),
                )
                .unwrap();
            }
        }
    }

    #[test]
    fn ai_guard_enforces_dns_hijack_across_enable_patch_profile_and_backup() {
        let dir = tmp_dir("dns-hijack-enforcement");
        let (ctl, _, _) = make_ctl(&dir);
        ctl.import("trojan://dummy@198.51.100.9:443#US-LA-01\ntrojan://dummy@198.51.100.10:443#HK-MAIN-01", false, None)
            .unwrap();

        // 1. User disables dns.hijack while AI Guard is off, saves a profile with hijack=false, then enables AI Guard.
        ctl.set_settings(&serde_json::json!({ "dns": { "hijack": false } })).unwrap();
        assert!(!ctl.lock().settings.dns.hijack);
        ctl.save_profile("NoHijackProfile", None).unwrap();
        let profile_id = ctl.lock().settings.profiles[0].id.clone();

        let cfg = AiGuardConfig { enabled: true, pinned_node_id: Some("US-LA-01".into()), ..Default::default() };
        ctl.ai_guard_set_config(cfg).unwrap();
        assert!(
            ctl.lock().settings.dns.hijack,
            "enabling AI Guard must automatically re-enable dns.hijack"
        );

        // 2. Trying to disable dns.hijack while AI Guard is enabled must fail.
        let err = ctl.set_settings(&serde_json::json!({ "dns": { "hijack": false } })).unwrap_err();
        assert!(err.msg.contains("DNS"), "unexpected error: {:?}", err);
        assert!(ctl.lock().settings.dns.hijack);

        // 3. Switching to a saved profile that had dns.hijack=false must keep dns.hijack=true while AI Guard is enabled.
        ctl.apply_profile(&profile_id).unwrap();
        assert!(
            ctl.lock().settings.dns.hijack,
            "apply_profile must keep dns.hijack=true while AI Guard is enabled"
        );
        let built = ctl.build_config_with_ai_guard("127.0.0.1:19096", Some(AiGuardState::Protected)).unwrap();
        let routes = built.config["route"]["rules"].as_array().unwrap();
        assert!(routes.contains(&serde_json::json!({ "protocol": "dns", "action": "hijack-dns" })));
        assert!(!routes.contains(&serde_json::json!({ "protocol": "dns", "outbound": "proxy" })));

        // 4. Importing a backup containing aiGuard.enabled=true and dns.hijack=false must normalize dns.hijack=true.
        let report = ctl.export_backup(false, None).unwrap();
        let mut raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&report.path).unwrap()).unwrap();
        raw["settings"]["dns"]["hijack"] = serde_json::json!(false);
        let modified = serde_json::to_string_pretty(&raw).unwrap();

        ctl.import_backup(&modified, None).unwrap();
        assert!(ctl.lock().settings.ai_guard.enabled);
        assert!(
            ctl.lock().settings.dns.hijack,
            "import_backup must normalize dns.hijack=true when AI Guard is enabled"
        );
    }

    #[test]
    fn non_reapply_settings_patch_preserves_cage_probe_port_without_cages() {
        let dir = tmp_dir("preserve-probe-port");
        let (ctl, _sink, backend) = make_ctl(&dir);
        ctl.import("trojan://dummy@198.51.100.9:443#US-LA-01\ntrojan://dummy@198.51.100.10:443#HK-MAIN-01", false, None)
            .unwrap();

        {
            let mut g = ctl.lock();
            g.settings.selected = Some("HK-MAIN-01".into());
            g.settings.ai_guard = AiGuardConfig {
                enabled: true,
                pinned_node_id: Some("US-LA-01".into()),
                pinned_egress_ip: Some("203.0.113.10".into()),
                ..Default::default()
            };
            g.settings.ai_guard.sanitize();
            assert!(g.settings.cages.is_empty());
        }

        // Start core via real start_or_defer_core_with_ai_guard so probe port is assigned and committed.
        let epoch = {
            let mut g = ctl.lock();
            g.conn = "connecting".into();
            g.gen += 1;
            g.gen
        };
        ctl.start_or_defer_core_with_ai_guard(epoch, crate::ctl::Reload::Now, false, Some(AiGuardState::Protected))
            .unwrap();

        let initial_port = {
            let g = ctl.lock();
            let port = g.settings.cage_probe_port.expect("cage_probe_port must be assigned for AI Guard");
            assert_eq!(g.applied_probe_port, Some(port), "applied_probe_port must match running core probe port");
            port
        };
        let started_probe_port = backend
            .started_configs
            .lock()
            .unwrap()
            .last()
            .unwrap()["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == ofvpn_core::cage::TAG_PROBE_IN)
            .and_then(|i| i["listen_port"].as_u64())
            .expect("sing-box config must contain cage-probe-in inbound") as u16;
        assert_eq!(started_probe_port, initial_port);

        backend.events.lock().unwrap().clear();

        // Non-reapply UI settings patches (theme, language, nodeSort, favoriteNodes) must NOT wipe
        // cage_probe_port in memory, on disk, or in applied_probe_port, and must not trigger a reload.
        for patch in [
            serde_json::json!({ "theme": "dark" }),
            serde_json::json!({ "language": "en" }),
            serde_json::json!({ "nodeSort": "latency" }),
            serde_json::json!({ "favoriteNodes": ["US-LA-01"] }),
        ] {
            ctl.set_settings(&patch).unwrap();
            let g = ctl.lock();
            assert_eq!(
                g.settings.cage_probe_port,
                Some(initial_port),
                "patch {patch} must preserve settings.cage_probe_port"
            );
            assert_eq!(
                g.applied_probe_port,
                Some(initial_port),
                "patch {patch} must preserve applied_probe_port"
            );
        }
        assert!(
            backend.events.lock().unwrap().is_empty(),
            "non-reapply patches must not reload sing-box"
        );

        // Reloading settings.json from disk also preserves cage_probe_port.
        let on_disk = crate::settings::Settings::load(&ctl.paths.config_dir.join("settings.json"));
        assert_eq!(on_disk.cage_probe_port, Some(initial_port));

        // Stopping clears applied_probe_port.
        ctl.disconnect();
        assert_eq!(ctl.lock().applied_probe_port, None);
    }

    fn clash_tun_snapshot() -> NetworkSnapshot {
        NetworkSnapshot {
            adapters: vec![AdapterInfo {
                index: 99,
                luid: 99,
                alias: "Clash".into(),
                description: "Meta TUN".into(),
                proxy_owner: None,
                tunnel: true,
                ppp: None,
                oper_up: true,
                dns_servers: vec![],
                dns_suffixes: vec![],
                unicast_addrs: vec!["198.18.0.1".parse().unwrap()],
            }],
            routes: vec![RouteEntry {
                interface_index: 99,
                interface_luid: 99,
                destination: "0.0.0.0".parse().unwrap(),
                prefix_len: 0,
                next_hop: "0.0.0.0".parse().unwrap(),
                metric: 1,
            }],
            system_proxy: None,
        }
    }

    fn clash_sysproxy_snapshot() -> NetworkSnapshot {
        NetworkSnapshot {
            adapters: vec![],
            routes: vec![],
            system_proxy: Some(ofvpn_core::netguard::SystemProxyInfo {
                enabled: true,
                server: "127.0.0.1:7890".into(),
            }),
        }
    }

    #[test]
    fn disconnected_persistent_conflict_repairs_external_drift_without_redundant_writes() {
        let dir = tmp_dir("persistent-conflict-drift-repair");
        let (mut ctl, sink, backend) = make_ctl(&dir);
        ctl.import("trojan://dummy@198.51.100.9:443#US-LA-01", false, None).unwrap();
        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();
        // Establish initial service="ok" + applied NRPT/WFP baseline.
        ctl.probe_service();
        let baseline_counts = {
            let st = backend.nrpt_state.lock().unwrap();
            assert!(st.wfp_armed);
            assert!(st.keys.contains_key("chatgpt.com"));
            assert!(st.keys.contains_key("gemini.google.com"));
            (st.wfp_arm_writes, st.key_writes, st.key_deletes, st.dns_flushes)
        };
        backend.events.lock().unwrap().clear();

        let snap = Arc::new(Mutex::new(clash_tun_snapshot()));
        let snap_ref = snap.clone();
        ctl.set_netguard_probe(move || snap_ref.lock().unwrap().clone());

        // 1. Entering ConflictBlocked verifies NRPT once, emits 1 alert, and does 0 redundant writes/flushes.
        ctl.probe_service();
        ctl.refresh_netguard();
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::ConflictBlocked);
        assert_eq!(sink.alerts.lock().unwrap().len(), 1);
        assert_eq!(
            backend.events.lock().unwrap().iter().filter(|e| matches!(e, OpEvent::SetAiDnsBlock(_))).count(),
            1,
            "30s tick must issue exactly one SetAiDnsBlock verification call"
        );
        {
            let st = backend.nrpt_state.lock().unwrap();
            assert_eq!(
                (st.wfp_arm_writes, st.key_writes, st.key_deletes, st.dns_flushes),
                baseline_counts,
                "intact NRPT/WFP state must not trigger redundant writes or DNS flushes"
            );
        }

        // 2. Subsequent 30s ticks during the same persistent conflict keep verifying live state
        //    with ZERO redundant WFP arms, registry writes/deletes, DNS flushes, or duplicate alerts.
        backend.events.lock().unwrap().clear();
        for _ in 0..3 {
            ctl.probe_service();
            ctl.refresh_netguard();
        }
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::ConflictBlocked);
        assert_eq!(
            backend.events.lock().unwrap().iter().filter(|e| matches!(e, OpEvent::SetAiDnsBlock(_))).count(),
            3,
            "each 30s tick must verify live NRPT/WFP state via the service"
        );
        {
            let st = backend.nrpt_state.lock().unwrap();
            assert_eq!((st.wfp_arm_writes, st.key_writes, st.key_deletes, st.dns_flushes), baseline_counts);
        }
        assert_eq!(sink.alerts.lock().unwrap().len(), 1, "must not duplicate conflict alert");

        // 3. M1: External NRPT key deletion during persistent disconnected conflict (client has NO knowledge)
        //    must be detected and repaired on the next 30s tick, touching ONLY the missing key.
        backend.nrpt_state.lock().unwrap().keys.remove("chatgpt.com");
        ctl.probe_service();
        ctl.refresh_netguard();
        {
            let st = backend.nrpt_state.lock().unwrap();
            assert_eq!(
                st.keys.get("chatgpt.com").map(String::as_str),
                Some(ofvpn_service::nrpt::NRPT_SINKHOLE_DNS),
                "externally deleted NRPT key must be restored on the 30s tick"
            );
            assert_eq!(st.wfp_arm_writes, baseline_counts.0);
            assert_eq!(st.key_writes, baseline_counts.1 + 1);
            assert_eq!(st.dns_flushes, baseline_counts.3 + 1);
        }

        // 4. M1: External NRPT key value tampering during persistent disconnected conflict -> repaired on next tick.
        backend.nrpt_state.lock().unwrap().keys.insert("gemini.google.com".into(), "8.8.8.8".into());
        ctl.probe_service();
        ctl.refresh_netguard();
        {
            let st = backend.nrpt_state.lock().unwrap();
            assert_eq!(
                st.keys.get("gemini.google.com").map(String::as_str),
                Some(ofvpn_service::nrpt::NRPT_SINKHOLE_DNS),
                "externally tampered NRPT key must be repaired on the 30s tick"
            );
            assert_eq!(st.key_writes, baseline_counts.1 + 2);
            assert_eq!(st.dns_flushes, baseline_counts.3 + 2);
        }

        // 5. M1: External WFP sinkhole filter removal during persistent disconnected conflict -> re-armed on next tick
        //    without rewriting intact NRPT keys.
        backend.nrpt_state.lock().unwrap().wfp_armed = false;
        ctl.probe_service();
        ctl.refresh_netguard();
        {
            let st = backend.nrpt_state.lock().unwrap();
            assert!(st.wfp_armed, "externally removed WFP sinkhole filter must be re-armed on the 30s tick");
            assert_eq!(st.wfp_arm_writes, baseline_counts.0 + 1);
            assert_eq!(st.key_writes, baseline_counts.1 + 2, "intact NRPT keys must not be rewritten");
            assert_eq!(st.dns_flushes, baseline_counts.3 + 3);
        }

        // 6. L1: Failed WFP arm returns Response::Error and is retried on subsequent 30s ticks until it succeeds,
        //    without redundant key writes or DNS flushes while failing.
        {
            let mut st = backend.nrpt_state.lock().unwrap();
            st.wfp_armed = false;
            st.fail_wfp_arm = true;
        }
        ctl.probe_service();
        ctl.refresh_netguard();
        {
            let st = backend.nrpt_state.lock().unwrap();
            assert!(!st.wfp_armed);
            assert_eq!(st.wfp_arm_writes, baseline_counts.0 + 1);
            assert_eq!(st.key_writes, baseline_counts.1 + 2);
            assert_eq!(st.dns_flushes, baseline_counts.3 + 3);
        }
        backend.nrpt_state.lock().unwrap().fail_wfp_arm = false;
        ctl.probe_service();
        ctl.refresh_netguard();
        {
            let st = backend.nrpt_state.lock().unwrap();
            assert!(st.wfp_armed, "failed WFP arm must be retried and succeed once WFP recovers");
            assert_eq!(st.wfp_arm_writes, baseline_counts.0 + 2);
            assert_eq!(st.dns_flushes, baseline_counts.3 + 4);
        }

        // 7. Service outage + external loss + recovery -> probe_service restores immediately on recovery.
        backend.service_up.store(false, Ordering::SeqCst);
        ctl.probe_service();
        assert_eq!(ctl.state().service, "missing");
        backend.nrpt_state.lock().unwrap().keys.remove("chatgpt.com");
        backend.service_up.store(true, Ordering::SeqCst);
        ctl.probe_service();
        assert_eq!(ctl.state().service, "ok");
        assert!(
            backend.nrpt_state.lock().unwrap().keys.contains_key("chatgpt.com"),
            "service recovery must immediately reconcile NRPT"
        );

        // 8. Changing protected services while disconnected in ConflictBlocked updates NRPT domains.
        let mut next_cfg = ctl.ai_guard_config();
        next_cfg.services.insert(ofvpn_core::aiguard::AiServiceId::Grok, true);
        ctl.ai_guard_set_config(next_cfg).unwrap();
        assert!(backend.nrpt_state.lock().unwrap().keys.contains_key("grok.com"));
        let after_update = {
            let st = backend.nrpt_state.lock().unwrap();
            (st.wfp_arm_writes, st.key_writes, st.key_deletes, st.dns_flushes)
        };
        ctl.probe_service();
        ctl.refresh_netguard();
        {
            let st = backend.nrpt_state.lock().unwrap();
            assert_eq!((st.wfp_arm_writes, st.key_writes, st.key_deletes, st.dns_flushes), after_update);
        }

        // 9. When conflict clears, transitions back to DisconnectedBlocked; external drift in normal
        //    disconnected state is ALSO detected and repaired on the 30s tick, with 0 writes when intact.
        *snap.lock().unwrap() = NetworkSnapshot::default();
        ctl.probe_service();
        ctl.refresh_netguard();
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::DisconnectedBlocked);
        {
            let st = backend.nrpt_state.lock().unwrap();
            assert_eq!((st.wfp_arm_writes, st.key_writes, st.key_deletes, st.dns_flushes), after_update);
        }
        backend.nrpt_state.lock().unwrap().keys.remove("grok.com");
        ctl.probe_service();
        ctl.refresh_netguard();
        {
            let st = backend.nrpt_state.lock().unwrap();
            assert!(
                st.keys.contains_key("grok.com"),
                "external NRPT drift in normal DisconnectedBlocked state must also be repaired on 30s tick"
            );
            assert_eq!(st.key_writes, after_update.1 + 1);
            assert_eq!(st.dns_flushes, after_update.3 + 1);
        }
        let after_normal_repair = {
            let st = backend.nrpt_state.lock().unwrap();
            (st.wfp_arm_writes, st.key_writes, st.key_deletes, st.dns_flushes)
        };
        ctl.probe_service();
        ctl.refresh_netguard();
        {
            let st = backend.nrpt_state.lock().unwrap();
            assert_eq!((st.wfp_arm_writes, st.key_writes, st.key_deletes, st.dns_flushes), after_normal_repair);
        }
    }

    #[test]
    fn concurrent_nrpt_requests_never_leave_stale_domains_or_rearm_after_disable() {
        let dir = tmp_dir("concurrent-nrpt-serialization");
        let (mut ctl, _, backend) = make_ctl(&dir);
        ctl.import("trojan://dummy@198.51.100.9:443#US-LA-01", false, None).unwrap();
        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();
        ctl.set_netguard_probe(clash_tun_snapshot);

        // Case 1 (L2): Slow 30s conflict tick in flight while user adds Grok concurrently.
        // `nrpt_ops` must serialize the two IPC calls so the older tick NEVER runs after the new config.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let paused_once = Arc::new(AtomicBool::new(false));
        let entered_tx_ref = Mutex::new(Some(entered_tx));
        *backend.nrpt_hook.lock().unwrap() = Some(Arc::new(move |req| {
            if matches!(req, Request::SetAiDnsBlock { .. }) && !paused_once.swap(true, Ordering::SeqCst) {
                if let Some(tx) = entered_tx_ref.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let _ = release_rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
            }
        }));

        let ctl_tick = ctl.clone();
        let t_tick = std::thread::spawn(move || ctl_tick.refresh_netguard());
        entered_rx.recv_timeout(Duration::from_secs(5)).expect("conflict tick must enter SetAiDnsBlock");

        let ctl_cfg = ctl.clone();
        let mut next_cfg = ctl.ai_guard_config();
        next_cfg.services.insert(ofvpn_core::aiguard::AiServiceId::Grok, true);
        let t_cfg = std::thread::spawn(move || ctl_cfg.ai_guard_set_config(next_cfg).unwrap());

        // Wait until settings are updated in memory while `ai_guard_set_config` waits on `nrpt_ops`.
        wait_for("settings updated with Grok while waiting on nrpt_ops", || {
            ctl.ai_guard_config().services.get(&ofvpn_core::aiguard::AiServiceId::Grok) == Some(&true)
        });
        release_tx.send(()).unwrap();
        t_tick.join().unwrap();
        t_cfg.join().unwrap();
        *backend.nrpt_hook.lock().unwrap() = None;

        assert!(
            backend.nrpt_state.lock().unwrap().keys.contains_key("grok.com"),
            "newer Grok domain must remain active after concurrent conflict tick"
        );

        // Case 2 (L2 reverse): Settings change (disable AI Guard) is in flight while a conflict tick starts.
        // Because `sync_disconnected_nrpt` re-reads live settings under `nrpt_ops`, the tick must NOT re-arm NRPT.
        let (entered2_tx, entered2_rx) = std::sync::mpsc::channel();
        let (release2_tx, release2_rx) = std::sync::mpsc::channel();
        let release2_rx = Arc::new(Mutex::new(release2_rx));
        let paused2 = Arc::new(AtomicBool::new(false));
        let entered2_ref = Mutex::new(Some(entered2_tx));
        *backend.nrpt_hook.lock().unwrap() = Some(Arc::new(move |req| {
            if matches!(req, Request::ClearAiDnsBlock) && !paused2.swap(true, Ordering::SeqCst) {
                if let Some(tx) = entered2_ref.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let _ = release2_rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
            }
        }));

        let ctl_disable = ctl.clone();
        let mut off_cfg = ctl.ai_guard_config();
        off_cfg.enabled = false;
        let t_disable = std::thread::spawn(move || ctl_disable.ai_guard_set_config(off_cfg).unwrap());
        entered2_rx.recv_timeout(Duration::from_secs(5)).expect("disable must enter ClearAiDnsBlock");

        // Simulate a stale tick that already passed `on_netguard_conflict`'s outer check before disable
        // by calling `sync_disconnected_nrpt` directly while `ClearAiDnsBlock` holds `nrpt_ops`.
        let ctl_stale = ctl.clone();
        let t_stale = std::thread::spawn(move || sync_disconnected_nrpt(&ctl_stale));
        release2_tx.send(()).unwrap();
        t_disable.join().unwrap();
        t_stale.join().unwrap();
        *backend.nrpt_hook.lock().unwrap() = None;

        {
            let st = backend.nrpt_state.lock().unwrap();
            assert!(st.keys.is_empty(), "stale tick must never re-arm NRPT after AI Guard is disabled");
            assert!(!st.wfp_armed, "WFP sinkhole must stay cleared after AI Guard is disabled");
        }
    }

    #[test]
    fn checklist_distinct_main_and_pinned_line_drop_recovery_and_disconnect_nrpt() {
        let dir = tmp_dir("checklist-s1-s2-s3");
        let (mut ctl, sink, backend) = make_ctl(&dir);
        ctl.import(
            "trojan://dummy@198.51.100.9:443#US-LA-01\ntrojan://dummy@198.51.100.10:443#JP-TYO-01",
            false,
            None,
        )
        .unwrap();

        // Scenario 1: Pinned US line + different main line (JP), Gemini & ChatGPT enabled.
        ctl.select_node(Some("JP-TYO-01".into())).unwrap();
        let us_reachable = Arc::new(AtomicBool::new(true));
        let us_flag = us_reachable.clone();
        ctl.set_ai_guard_probe(move |tag| {
            assert_eq!(tag, "US-LA-01", "AI Guard must only probe the pinned line");
            let ok = us_flag.load(Ordering::SeqCst);
            AiGuardProbeResult {
                reachable: ok,
                latency_ms: ok.then_some(45),
                egress_ipv4: ok.then(|| "203.0.113.42".into()),
                ai_resolved_ips: vec![],
            }
        });
        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();
        assert!(ctl.lock().settings.dns.hijack, "enabling AI Guard must enforce DNS hijack");

        ctl.connect();
        wait_for("Scenario 1 Protected with distinct main line", || {
            ctl.ai_guard_status().state == AiGuardState::Protected
        });

        let st = ctl.state();
        assert_eq!(st.selected.as_deref(), Some("JP-TYO-01"));
        assert_eq!(st.ai_guard.state, AiGuardState::Protected);
        assert_eq!(st.ai_guard.pinned_node_id.as_deref(), Some("US-LA-01"));

        // Verify live sing-box config routes Gemini & ChatGPT via US-LA-01 while main proxy stays JP-TYO-01.
        {
            let cfg = backend.started_configs.lock().unwrap().last().unwrap().clone();
            let routes = cfg["route"]["rules"].as_array().unwrap();
            assert!(
                routes.iter().any(|r| {
                    r["outbound"] == "US-LA-01"
                        && r["domain_suffix"].as_array().is_some_and(|d| {
                            d.iter().any(|x| x == "chatgpt.com") && d.iter().any(|x| x == "gemini.google.com")
                        })
                }),
                "AI domains must route through pinned US-LA-01"
            );
            assert_eq!(cfg["route"]["final"], ofvpn_core::singbox::TAG_PROXY);
            let proxy_sel = cfg["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|o| o["tag"] == ofvpn_core::singbox::TAG_PROXY)
                .unwrap();
            assert_eq!(proxy_sel["default"], "JP-TYO-01", "ordinary sites must stay on main line JP-TYO-01");
        }

        // Scenario 2: Only pinned US line drops while main JP line remains healthy.
        *backend.live_conns.lock().unwrap() = vec![
            conn_row("ai-gpt", "chatgpt.com", "104.18.1.2"),
            conn_row("ai-gem", "gemini.google.com", "142.250.1.1"),
            conn_row("web-main", "baidu.com", "110.242.68.66"),
        ];
        us_reachable.store(false, Ordering::SeqCst);
        let dropped = ctl.ai_guard_retry().unwrap();
        assert_eq!(dropped.state, AiGuardState::LineDropped);
        assert_eq!(
            dropped.pinned_node_id.as_deref(),
            Some("US-LA-01"),
            "pinned line must never auto-switch to main line JP-TYO-01"
        );
        {
            let closed = backend.closed_conn_ids.lock().unwrap();
            assert!(closed.contains(&"ai-gpt".to_string()));
            assert!(closed.contains(&"ai-gem".to_string()));
            assert!(!closed.contains(&"web-main".to_string()), "ordinary main-line connection must stay open");
        }
        {
            let cfg = backend.started_configs.lock().unwrap().last().unwrap().clone();
            let (out, rejected) = inspect_ai_rules(&cfg);
            assert_eq!(out, None);
            assert!(rejected, "AI traffic must be rejected during LineDropped");
            assert_eq!(cfg["route"]["final"], ofvpn_core::singbox::TAG_PROXY, "main line must remain usable");
            assert!(cfg["dns"]["rules"].as_array().unwrap().iter().any(|r| {
                r["action"] == "predefined"
                    && r["rcode"] == "NXDOMAIN"
                    && r["domain_suffix"].as_array().is_some_and(|d| d.iter().any(|x| x == "chatgpt.com"))
            }));
        }

        // Pinned US line recovers with identical IPv4 -> silent recovery back to Protected.
        let alerts_before = sink.alerts.lock().unwrap().len();
        us_reachable.store(true, Ordering::SeqCst);
        let recovered = ctl.ai_guard_retry().unwrap();
        assert_eq!(recovered.state, AiGuardState::Protected);
        assert_eq!(recovered.pinned_node_id.as_deref(), Some("US-LA-01"));
        assert_eq!(sink.alerts.lock().unwrap().len(), alerts_before, "same-IP recovery must be silent");

        // Scenario 3: Disconnect while keeping app open -> NRPT blocks AI domains only, ordinary domains untouched.
        backend.events.lock().unwrap().clear();
        ctl.disconnect();
        assert_eq!(ctl.state().conn, "off");
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::DisconnectedBlocked);
        let events = backend.events.lock().unwrap();
        assert_eq!(events.len(), 2);
        let OpEvent::SetAiDnsBlock(blocked_domains) = &events[0] else {
            panic!("expected SetAiDnsBlock before Stop, got {events:?}");
        };
        assert_eq!(events[1], OpEvent::Stop);
        assert!(blocked_domains.iter().any(|d| d == "chatgpt.com"));
        assert!(blocked_domains.iter().any(|d| d == "gemini.google.com"));
        for ordinary in ["baidu.com", "google.com", "example.com"] {
            assert!(
                !domain_matches_any(ordinary, blocked_domains),
                "ordinary domain {ordinary} must NOT be blocked by disconnected NRPT"
            );
        }
    }

    #[test]
    fn checklist_ipv6_disabled_and_clash_conflict_blocks_connect_until_cleared() {
        let dir = tmp_dir("checklist-s5-ipv6-conflict");
        let (mut ctl, _, backend) = make_ctl(&dir);
        ctl.import("trojan://dummy@198.51.100.9:443#US-LA-01", false, None).unwrap();
        ctl.set_ai_guard_probe(|_| AiGuardProbeResult {
            reachable: true,
            latency_ms: Some(35),
            egress_ipv4: Some("203.0.113.77".into()),
            ai_resolved_ips: vec![],
        });
        ctl.set_settings(&json!({ "traffic": { "ipv6": false } })).unwrap();
        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();

        // 1. Connected with IPv6 OFF: generated TUN config omits IPv6 address, rejects ip_version 6,
        //    and passes kill-switch audit (and fwplan::config_allows_ipv6 returns false).
        ctl.connect();
        wait_for("Protected with ipv6=false", || ctl.ai_guard_status().state == AiGuardState::Protected);
        {
            let cfg = backend.started_configs.lock().unwrap().last().unwrap().clone();
            assert!(ofvpn_core::killswitch::audit(&cfg).is_empty());
            assert!(!ofvpn_service::fwplan::config_allows_ipv6(&cfg), "WFP plan must enforce strict IPv6-off");
            let tun = cfg["inbounds"].as_array().unwrap().iter().find(|i| i["type"] == "tun").unwrap();
            let tun_addrs = tun["address"].as_array().unwrap();
            assert!(
                tun_addrs.iter().all(|a| !a.as_str().unwrap_or("").contains(':')),
                "TUN must not assign an IPv6 address when ipv6=false: {tun_addrs:?}"
            );
            assert!(cfg["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["ip_version"] == 6 && r["action"] == "reject" && r.get("inbound").is_none()));
        }

        // 2. Disconnect -> Clash TUN takeover -> connect() must be refused, naming Clash, keeping NRPT armed.
        ctl.disconnect();
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::DisconnectedBlocked);

        let snap = Arc::new(Mutex::new(clash_tun_snapshot()));
        let snap_ref = snap.clone();
        ctl.set_netguard_probe(move || snap_ref.lock().unwrap().clone());

        backend.events.lock().unwrap().clear();
        ctl.connect();
        wait_for("connect refused under Clash TUN conflict", || {
            ctl.state().conn == "off" && ctl.ai_guard_status().state == AiGuardState::ConflictBlocked
        });
        assert!(
            ctl.state().conflict.as_ref().is_some_and(|c| c.message.contains("Clash")),
            "conflict banner must identify Clash: {:?}",
            ctl.state().conflict
        );
        assert!(
            backend
                .events
                .lock()
                .unwrap()
                .iter()
                .all(|e| !matches!(e, OpEvent::Start { .. } | OpEvent::ClearAiDnsBlock)),
            "must never start core or clear NRPT during Clash TUN conflict: {:?}",
            backend.events.lock().unwrap()
        );

        // 3. Clash System Proxy takeover (127.0.0.1:7890) -> connect() is also refused, naming Clash.
        *snap.lock().unwrap() = clash_sysproxy_snapshot();
        ctl.refresh_netguard();
        backend.events.lock().unwrap().clear();
        ctl.connect();
        wait_for("connect refused under Clash system proxy conflict", || {
            ctl.state().conn == "off" && ctl.ai_guard_status().state == AiGuardState::ConflictBlocked
        });
        assert!(
            ctl.state().conflict.as_ref().is_some_and(|c| c.message.contains("Clash")),
            "system proxy conflict must identify Clash: {:?}",
            ctl.state().conflict
        );
        assert!(
            backend
                .events
                .lock()
                .unwrap()
                .iter()
                .all(|e| !matches!(e, OpEvent::Start { .. } | OpEvent::ClearAiDnsBlock)),
            "must never start core or clear NRPT during Clash system proxy conflict"
        );

        // 4. Close Clash -> refresh clears conflict -> connect() succeeds and recovers Protected!
        *snap.lock().unwrap() = NetworkSnapshot::default();
        ctl.refresh_netguard();
        assert_eq!(ctl.state().conflict, None);
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::DisconnectedBlocked);

        ctl.connect();
        wait_for("connect recovers Protected after Clash closes", || {
            ctl.state().conn == "on" && ctl.ai_guard_status().state == AiGuardState::Protected
        });
        assert_eq!(ctl.state().conflict, None);
        ctl.disconnect();
    }

    #[test]
    fn clean_exit_blocks_inflight_and_subsequent_ticks_and_restores_on_relaunch() {
        let dir = tmp_dir("clean-exit-nrpt-race");
        let (mut ctl, _, backend) = make_ctl(&dir);
        ctl.import("trojan://example@198.51.100.9:443#US-LA-01", false, None).unwrap();
        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();
        assert!(
            backend.nrpt_state.lock().unwrap().keys.contains_key("chatgpt.com")
                && backend.nrpt_state.lock().unwrap().wfp_armed,
            "NRPT and WFP must be armed while disconnected before exit"
        );

        // 1. Race: in-flight disconnected ticks queued behind `shutdown()` on `nrpt_ops`
        // must see `exiting == true` and NEVER re-arm NRPT after `prepare_exit` clears it.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let paused_once = Arc::new(AtomicBool::new(false));
        let entered_ref = Mutex::new(Some(entered_tx));
        *backend.nrpt_hook.lock().unwrap() = Some(Arc::new(move |req| {
            if matches!(req, Request::ClearAiDnsBlock) && !paused_once.swap(true, Ordering::SeqCst) {
                if let Some(tx) = entered_ref.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let _ = release_rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
            }
        }));

        let ctl_exit = ctl.clone();
        let t_exit = std::thread::spawn(move || ctl_exit.shutdown());
        entered_rx.recv_timeout(Duration::from_secs(5)).expect("shutdown must enter ClearAiDnsBlock");

        // Queue both an in-flight `sync_disconnected_nrpt` (30s tick) and an in-flight
        // `apply_nrpt_block` behind `prepare_exit` on `nrpt_ops`.
        let ctl_sync = ctl.clone();
        let t_sync = std::thread::spawn(move || sync_disconnected_nrpt(&ctl_sync));
        let ctl_apply = ctl.clone();
        let t_apply = std::thread::spawn(move || apply_nrpt_block(&ctl_apply));

        release_tx.send(()).unwrap();
        t_exit.join().unwrap();
        t_sync.join().unwrap();
        t_apply.join().unwrap();
        *backend.nrpt_hook.lock().unwrap() = None;

        {
            let st = backend.nrpt_state.lock().unwrap();
            assert!(st.keys.is_empty(), "in-flight ticks must not re-install NRPT after shutdown");
            assert!(!st.wfp_armed, "WFP sinkhole must remain cleared after shutdown");
        }

        // 2. Subsequent background timers / refreshes in the teardown window before process exit
        // (service recovery probe, conflict tick, clean tick, power/network resume) must not re-arm NRPT.
        backend.events.lock().unwrap().clear();
        backend.service_up.store(false, Ordering::SeqCst);
        ctl.probe_service();
        backend.service_up.store(true, Ordering::SeqCst);
        ctl.probe_service();
        ctl.set_netguard_probe(clash_tun_snapshot);
        ctl.refresh_netguard();
        ctl.set_netguard_probe(NetworkSnapshot::default);
        ctl.refresh_netguard();
        ctl.on_network_or_power_resume("network");
        apply_nrpt_block(&ctl);

        assert!(
            backend.events.lock().unwrap().iter().all(|e| !matches!(e, OpEvent::SetAiDnsBlock(_))),
            "no background refresh may send SetAiDnsBlock after shutdown: {:?}",
            backend.events.lock().unwrap()
        );
        {
            let st = backend.nrpt_state.lock().unwrap();
            assert!(st.keys.is_empty(), "NRPT must stay empty throughout teardown");
            assert!(!st.wfp_armed, "WFP must stay cleared throughout teardown");
        }
        assert!(ctl.ai_guard_config().enabled, "saved AI Guard setting must stay enabled on disk");

        // 3. Reverse race: an in-flight `SetAiDnsBlock` from `refresh_netguard()` already holds `nrpt_ops`
        // when `shutdown()` starts -> `shutdown()` waits on `nrpt_ops`, sets `exiting`, and clears it.
        let dir_rev = tmp_dir("clean-exit-nrpt-race-reverse");
        let (ctl_rev, _, backend_rev) = make_ctl(&dir_rev);
        ctl_rev.import("trojan://example@198.51.100.9:443#US-LA-01", false, None).unwrap();
        ctl_rev
            .ai_guard_set_config(AiGuardConfig {
                enabled: true,
                pinned_node_id: Some("US-LA-01".into()),
                ..Default::default()
            })
            .unwrap();

        let (entered2_tx, entered2_rx) = std::sync::mpsc::channel();
        let (release2_tx, release2_rx) = std::sync::mpsc::channel();
        let release2_rx = Arc::new(Mutex::new(release2_rx));
        let paused2 = Arc::new(AtomicBool::new(false));
        let entered2_ref = Mutex::new(Some(entered2_tx));
        *backend_rev.nrpt_hook.lock().unwrap() = Some(Arc::new(move |req| {
            if matches!(req, Request::SetAiDnsBlock { .. }) && !paused2.swap(true, Ordering::SeqCst) {
                if let Some(tx) = entered2_ref.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let _ = release2_rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
            }
        }));

        let ctl_rev_tick = ctl_rev.clone();
        let t_rev_tick = std::thread::spawn(move || ctl_rev_tick.refresh_netguard());
        entered2_rx.recv_timeout(Duration::from_secs(5)).expect("refresh_netguard must enter SetAiDnsBlock");

        let ctl_rev_exit = ctl_rev.clone();
        let t_rev_exit = std::thread::spawn(move || ctl_rev_exit.shutdown());
        release2_tx.send(()).unwrap();
        t_rev_tick.join().unwrap();
        t_rev_exit.join().unwrap();
        *backend_rev.nrpt_hook.lock().unwrap() = None;

        {
            let st = backend_rev.nrpt_state.lock().unwrap();
            assert!(st.keys.is_empty(), "shutdown waiting behind in-flight SetAiDnsBlock must clear NRPT");
            assert!(!st.wfp_armed, "WFP must be cleared after serialized shutdown");
        }

        // 4. Relaunch using the same config_dir: exiting state is NOT persisted, so the next launch
        // immediately restores NRPT protection and continues normal conflict detection + drift repair.
        let (mut ctl_next, _, backend_next) = make_ctl(&dir);
        assert!(ctl_next.ai_guard_config().enabled, "relaunch must preserve saved AI Guard setting");
        assert_eq!(ctl_next.ai_guard_status().state, AiGuardState::DisconnectedBlocked);
        {
            let st = backend_next.nrpt_state.lock().unwrap();
            assert!(st.keys.contains_key("chatgpt.com"), "relaunch must restore NRPT on startup");
            assert!(st.wfp_armed, "relaunch must restore WFP on startup");
        }

        // External drift is still repaired on normal tick after relaunch.
        backend_next.nrpt_state.lock().unwrap().keys.remove("chatgpt.com");
        ctl_next.refresh_netguard();
        assert!(
            backend_next.nrpt_state.lock().unwrap().keys.contains_key("chatgpt.com"),
            "normal tick after relaunch must still repair missing NRPT rules"
        );

        // Normal conflict detection and recovery continue to work after relaunch.
        ctl_next.set_netguard_probe(clash_tun_snapshot);
        ctl_next.refresh_netguard();
        assert_eq!(ctl_next.ai_guard_status().state, AiGuardState::ConflictBlocked);
        assert!(backend_next.nrpt_state.lock().unwrap().keys.contains_key("chatgpt.com"));
        ctl_next.set_netguard_probe(NetworkSnapshot::default);
        ctl_next.refresh_netguard();
        assert_eq!(ctl_next.ai_guard_status().state, AiGuardState::DisconnectedBlocked);
    }

    #[test]
    fn update_exit_blocks_post_launch_ticks_and_failed_update_or_exit_restores_protection() {
        let dir = tmp_dir("update-and-failed-exit-nrpt");
        let (mut ctl, _, backend) = make_ctl(&dir);
        ctl.import("trojan://example@198.51.100.9:443#US-LA-01", false, None).unwrap();
        ctl.set_ai_guard_probe(|_| AiGuardProbeResult {
            reachable: true,
            latency_ms: Some(25),
            egress_ipv4: Some("203.0.113.10".into()),
            ai_resolved_ips: vec![],
        });
        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();

        // Prepare a locally signed test installer.
        let filename = crate::updater::installer_filename("9.9.9");
        let installer_path = dir.join(&filename);
        let payload = b"test installer payload for update exit race";
        std::fs::write(&installer_path, payload).unwrap();
        let (manifest, pub_hex) = crate::updater::tests::test_sign(
            [29u8; 32],
            "9.9.9",
            payload,
            &format!("https://example.invalid/{filename}"),
        );
        ctl.set_update_config(vec![], pub_hex, true);
        {
            let mut g = ctl.lock();
            g.update_manifest = Some(manifest);
            g.update.status = "ready".into();
            g.update.downloaded_path = Some(installer_path.to_string_lossy().into_owned());
        }

        // 1. Failed update launch (e.g. user cancels UAC) -> app keeps running with full protection.
        let should_succeed = Arc::new(AtomicBool::new(false));
        let flag = should_succeed.clone();
        ctl.set_update_installer_launcher(move |_| {
            if flag.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err("installer launch cancelled".into())
            }
        });

        assert!(ctl.install_update().is_err());
        assert!(
            backend.nrpt_state.lock().unwrap().keys.contains_key("chatgpt.com")
                && backend.nrpt_state.lock().unwrap().wfp_armed,
            "failed install_update must leave NRPT and WFP armed"
        );
        // External drift after failed update must still be repaired on normal ticks.
        backend.nrpt_state.lock().unwrap().keys.remove("chatgpt.com");
        ctl.refresh_netguard();
        assert!(
            backend.nrpt_state.lock().unwrap().keys.contains_key("chatgpt.com"),
            "after failed update, normal 30s tick must still repair missing NRPT rules"
        );

        // 2. Failed exit recovery: if `ai_guard_prepare_exit()` ran before an exit failure and the app
        // continues running, `ai_guard_restore_after_failed_exit()` clears the exiting guard, restores
        // NRPT/WFP immediately, reconciles conflict state, and re-enables background repair.
        ctl.ai_guard_prepare_exit();
        assert!(backend.nrpt_state.lock().unwrap().keys.is_empty());

        // A conflict tick during the aborted exit must not re-arm NRPT while `exiting` is set,
        // but once exit fails and restores, ConflictBlocked + NRPT must both be restored cleanly.
        ctl.set_netguard_probe(clash_tun_snapshot);
        ctl.refresh_netguard();
        assert!(backend.nrpt_state.lock().unwrap().keys.is_empty(), "tick while exiting must not re-arm NRPT");

        ctl.ai_guard_restore_after_failed_exit();
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::ConflictBlocked);
        {
            let st = backend.nrpt_state.lock().unwrap();
            assert!(st.keys.contains_key("chatgpt.com"), "failed exit recovery must re-arm NRPT");
            assert!(st.wfp_armed, "failed exit recovery must re-arm WFP");
        }
        // Clear conflict and verify normal drift repair works again.
        ctl.set_netguard_probe(NetworkSnapshot::default);
        ctl.refresh_netguard();
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::DisconnectedBlocked);
        backend.nrpt_state.lock().unwrap().keys.remove("chatgpt.com");
        ctl.refresh_netguard();
        assert!(
            backend.nrpt_state.lock().unwrap().keys.contains_key("chatgpt.com"),
            "after failed exit recovery, normal ticks must continue repairing NRPT"
        );

        // 3. Successful update launch: clears NRPT and suppresses subsequent background ticks.
        should_succeed.store(true, Ordering::SeqCst);
        assert!(ctl.install_update().unwrap());
        {
            let st = backend.nrpt_state.lock().unwrap();
            assert!(st.keys.is_empty(), "successful install_update must clear NRPT");
            assert!(!st.wfp_armed, "successful install_update must clear WFP");
        }
        backend.events.lock().unwrap().clear();
        backend.service_up.store(false, Ordering::SeqCst);
        ctl.probe_service();
        backend.service_up.store(true, Ordering::SeqCst);
        ctl.probe_service();
        ctl.refresh_netguard();
        ctl.on_network_or_power_resume("power");
        assert!(
            backend.events.lock().unwrap().iter().all(|e| !matches!(e, OpEvent::SetAiDnsBlock(_))),
            "background ticks after successful install_update must never re-arm NRPT: {:?}",
            backend.events.lock().unwrap()
        );
        assert!(backend.nrpt_state.lock().unwrap().keys.is_empty());

        // Next launch after update restores protection from saved settings.
        let (ctl_after_update, _, backend_after_update) = make_ctl(&dir);
        assert!(ctl_after_update.ai_guard_config().enabled);
        assert!(backend_after_update.nrpt_state.lock().unwrap().keys.contains_key("chatgpt.com"));
        assert!(backend_after_update.nrpt_state.lock().unwrap().wfp_armed);
    }

    fn recovery_client() -> Arc<ClashClient> {
        Arc::new(ClashClient::new("127.0.0.1:9090", Secret::new("placeholder")).unwrap())
    }

    #[test]
    fn failed_exit_wakes_the_monitor_without_a_generation_change() {
        let dir = tmp_dir("recovery-wake");
        let (mut ctl, _, backend) = make_ctl(&dir);
        ctl.set_ai_guard_probe(|_| AiGuardProbeResult {
            reachable: true,
            latency_ms: Some(20),
            egress_ipv4: Some("192.0.2.1".into()),
            ai_resolved_ips: vec![],
        });
        let cfg = AiGuardConfig { enabled: true, pinned_node_id: Some(TAG_ISP.into()), ..Default::default() };
        let clash = recovery_client();
        let epoch = {
            let mut g = ctl.lock();
            g.settings.isp.enabled = true;
            g.settings.ai_guard = cfg.clone();
            g.conn = "on".into();
            g.clash = Some(clash.clone());
            g.ai_guard.state = AiGuardState::Protected;
            g.ai_guard.applied_routing = build_routing(&cfg, g.ai_guard.state, &[], true);
            g.gen
        };
        ctl.ai_guard_prepare_exit();
        ctl.ai_guard_restore_after_failed_exit();
        assert!(ctl.lock().ai_guard_kick, "the monitor's wait predicate must let it run immediately");
        // Even a monitor entering its wait just after notify_all must run before POLL.
        let worker = ctl.clone();
        let monitor = std::thread::spawn(move || run_monitor(&worker, epoch, clash, false));
        wait_for("the monitor to verify the pinned exit", || ctl.ai_guard_config().pinned_egress_ip.is_some());
        {
            let mut g = ctl.lock();
            assert_eq!(g.gen, epoch);
            assert!(!g.ai_guard_kick);
            g.gen += 1;
            ctl.ai_guard_wake.notify_all();
        }
        monitor.join().unwrap();
        assert!(!backend.nrpt_state.lock().unwrap().wfp_armed);
        std::fs::remove_dir_all(dir).unwrap();
    }

    // Caller holds connection_ops. Observe the fallback before letting any
    // controller I/O proceed, so the ordering assertions don't depend on sleeps.
    fn start_blocked_recovery(ctl: &Ctl, backend: &RecordingBackend) -> std::thread::JoinHandle<()> {
        assert!(!backend.nrpt_state.lock().unwrap().wfp_armed);
        let worker = ctl.clone();
        let recovery = std::thread::spawn(move || worker.ai_guard_restore_after_failed_exit());
        wait_for("fallback while connection_ops is held", || {
            backend.nrpt_state.lock().unwrap().wfp_armed || recovery.is_finished()
        });
        assert!(backend.nrpt_state.lock().unwrap().wfp_armed);
        assert!(!recovery.is_finished());
        assert!(backend.closed_conn_ids.lock().unwrap().is_empty());
        recovery
    }

    fn finish_recovery(op: std::sync::MutexGuard<'_, ()>, recovery: std::thread::JoinHandle<()>) {
        drop(op);
        wait_for("failed-exit recovery to complete", || recovery.is_finished());
        recovery.join().unwrap();
    }

    #[test]
    fn failed_exit_blocks_takeovers_before_waiting_and_stops_even_with_reject_rules() {
        let mut corp = clash_tun_snapshot();
        corp.adapters[0].alias = "Ethernet 2".into();
        corp.adapters[0].description = "PANGP Virtual Ethernet Adapter".into();
        for (snapshot, kind, mode) in [
            (clash_tun_snapshot(), ConflictKind::DefaultRouteTakeover, Mode::Tun),
            (corp, ConflictKind::FullTunnelCorpVpn, Mode::Tun),
            (clash_sysproxy_snapshot(), ConflictKind::SystemProxyTakeover, Mode::Proxy),
        ] {
            for (conn, state) in [
                ("on", AiGuardState::Protected),
                ("on", AiGuardState::Checking),
                ("on", AiGuardState::LineDropped),
                ("on", AiGuardState::IpChanged),
                ("on", AiGuardState::ConflictBlocked),
                ("down", AiGuardState::Checking),
                ("connecting", AiGuardState::Checking),
            ] {
                let dir = tmp_dir("recovery-takeover");
                let (mut ctl, sink, backend) = make_ctl(&dir);
                let cfg = AiGuardConfig { enabled: true, pinned_node_id: Some("sample".into()), ..Default::default() };
                let domains = nrpt_block_domains(&cfg);
                let snap = snapshot.clone();
                ctl.set_netguard_probe(move || snap.clone());
                *backend.status.lock().unwrap() =
                    CoreStatus { running: true, wanted: true, protected: mode.tun(), ..Default::default() };
                {
                    let mut g = ctl.lock();
                    g.settings.ai_guard = cfg.clone();
                    g.settings.traffic.mode = mode;
                    g.applied = Some(g.settings.traffic.clone());
                    g.proxy_drift = mode == Mode::Proxy;
                    g.conn = conn.into();
                    g.clash = Some(recovery_client());
                    g.ai_guard.state = state;
                    if state == AiGuardState::IpChanged {
                        g.ai_guard.observed_egress_ip = Some("192.0.2.2".into());
                    }
                    g.ai_guard.applied_routing = build_routing(&cfg, state, &["sample".into()], false);
                    assert_eq!(g.ai_guard.enforces_fail_closed(&cfg), state != AiGuardState::Protected);
                }
                *backend.live_conns.lock().unwrap() =
                    vec![conn_row("AI", &protected_domains(&cfg)[0], ""), conn_row("other", "example.com", "")];
                backend.fail_stop.store(conn == "down", Ordering::SeqCst);
                ctl.ai_guard_prepare_exit();
                ctl.refresh_netguard();
                let conflict = ctl.lock().conflict.clone().unwrap();
                assert_eq!(conflict.kind, kind);
                backend.events.lock().unwrap().clear();

                let op = ctl.connection_ops.lock().unwrap();
                let recovery = start_blocked_recovery(&ctl, &backend);
                assert_eq!(*backend.events.lock().unwrap(), [OpEvent::SetAiDnsBlock(domains.clone())]);
                assert!(sink.alerts.lock().unwrap().is_empty());
                finish_recovery(op, recovery);

                assert_eq!(*backend.closed_conn_ids.lock().unwrap(), ["AI"]);
                assert_eq!(backend.status.lock().unwrap().running, conn == "down");
                assert_eq!(ctl.lock().conn, if conn == "down" { "down" } else { "off" });
                assert!(ctl.lock().clash.is_none());
                let status = ctl.ai_guard_status();
                assert_eq!(status.state, AiGuardState::ConflictBlocked);
                assert_eq!(status.reason, Some(conflict.message));
                assert!(status.observed_egress_ip.is_none());
                {
                    let events = backend.events.lock().unwrap();
                    assert_eq!(events.last(), Some(&OpEvent::Stop));
                    assert!(events[..events.len() - 1].iter().all(|e| matches!(e, OpEvent::SetAiDnsBlock(_))));
                    let st = backend.nrpt_state.lock().unwrap();
                    assert!(st.wfp_armed);
                    assert_eq!(st.keys.keys().cloned().collect::<Vec<_>>(), domains);
                }
                ctl.refresh_netguard();
                assert_eq!(sink.alerts.lock().unwrap().len(), 1);
                ctl.ai_guard_prepare_exit();
                assert!(!backend.nrpt_state.lock().unwrap().wfp_armed);
                std::fs::remove_dir_all(dir).unwrap();
            }
        }
    }

    #[test]
    fn failed_exit_rechecks_replacement_tunnel_before_removing_fallback() {
        check_replacement_tunnel(false);
        check_replacement_tunnel(true);
    }

    fn check_replacement_tunnel(initial_conflict: bool) {
        for case in [
            "protected",
            "blocking",
            "pending IP",
            "missing IP",
            "lost",
            "proxy drift",
            "wrong pin",
            "missing",
            "partial",
            "no controller",
            "conflict",
            "corp conflict",
            "down",
            "disconnected",
        ] {
            let dir = tmp_dir("recovery-reload");
            let (mut ctl, sink, backend) = make_ctl(&dir);
            let cfg = AiGuardConfig { enabled: true, pinned_node_id: Some("sample".into()), ..Default::default() };
            {
                let mut g = ctl.lock();
                g.settings.ai_guard = cfg.clone();
                g.conn = "on".into();
                g.clash = Some(recovery_client());
                if initial_conflict {
                    g.ai_guard.state = AiGuardState::Protected;
                    g.ai_guard.applied_routing = build_routing(&cfg, g.ai_guard.state, &["sample".into()], false);
                }
            }
            ctl.ai_guard_prepare_exit();
            if initial_conflict {
                ctl.set_netguard_probe(clash_tun_snapshot);
                ctl.refresh_netguard();
            }
            backend.live_conns.lock().unwrap().push(conn_row("old session", &protected_domains(&cfg)[0], ""));
            let op = ctl.connection_ops.lock().unwrap();
            let recovery = start_blocked_recovery(&ctl, &backend);

            // An in-flight monitor reload publishes a new generation without clearing NRPT.
            {
                let mut g = ctl.lock();
                g.gen += 1;
                g.clash = Some(recovery_client());
                g.conflict = None;
                g.ai_guard.state = match case {
                    "blocking" | "partial" => AiGuardState::Checking,
                    "pending IP" | "missing IP" => AiGuardState::IpChanged,
                    _ => AiGuardState::Protected,
                };
                g.ai_guard.applied_routing = build_routing(&cfg, g.ai_guard.state, &["sample".into()], false);
                match case {
                    "pending IP" => g.ai_guard.observed_egress_ip = Some("192.0.2.2".into()),
                    "lost" => g.protection_lost = true,
                    "proxy drift" => g.proxy_drift = true,
                    "wrong pin" => g.settings.ai_guard.pinned_node_id = Some("other".into()),
                    "missing" => g.ai_guard.applied_routing = None,
                    "partial" => g.ai_guard.applied_routing.as_mut().unwrap().protected_domains.clear(),
                    "no controller" => g.clash = None,
                    "conflict" => {
                        let report = ofvpn_core::netguard::analyze_network(&clash_tun_snapshot(), "ofVPN", None, true);
                        g.conflict = Some(report.conflict.unwrap());
                    }
                    "corp conflict" => g.ai_guard.corp_vpn_conflict = Some("overlap".into()),
                    "down" => g.conn = "down".into(),
                    "disconnected" => {
                        g.conn = "off".into();
                        g.clash = None;
                    }
                    _ => {}
                }
            }
            backend.live_conns.lock().unwrap().push(conn_row("new session", &protected_domains(&cfg)[0], ""));
            finish_recovery(op, recovery);
            let enforced = matches!(case, "protected" | "blocking" | "pending IP" | "missing IP");
            if case == "pending IP" {
                let status = ctl.ai_guard_status();
                assert_eq!(status.state, AiGuardState::IpChanged);
                assert_eq!(status.observed_egress_ip.as_deref(), Some("192.0.2.2"));
            } else if case == "missing IP" {
                assert_eq!(ctl.ai_guard_status().state, AiGuardState::Checking);
            }
            assert!(backend.closed_conn_ids.lock().unwrap().is_empty(), "{case}");
            assert!(sink.alerts.lock().unwrap().is_empty(), "{case}");
            assert!(!backend.events.lock().unwrap().iter().any(|e| matches!(e, OpEvent::Start { .. } | OpEvent::Stop)));
            assert_eq!(ctl.lock().ai_guard_kick, enforced, "{case}");
            let st = backend.nrpt_state.lock().unwrap();
            assert_eq!(st.wfp_armed, !enforced, "{case}");
            assert_eq!(st.keys.is_empty(), enforced, "{case}");
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    fn make_recovery_ctl(dir: &Path) -> (Ctl, Arc<TestSink>, Arc<RecordingBackend>) {
        let (mut ctl, sink, backend) = make_ctl(dir);
        ctl.import("trojan://example@198.51.100.9:443#US-LA-01", false, None).unwrap();
        ctl.set_ai_guard_probe(|_| AiGuardProbeResult {
            reachable: true,
            latency_ms: Some(20),
            egress_ipv4: Some("203.0.113.20".into()),
            ai_resolved_ips: vec![],
        });
        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();

        ctl.set_netguard_probe(NetworkSnapshot::default);
        ctl.set_tun_conflict_probe(|| None);
        ctl.exit_ip_probe = Some(Arc::new(|| Some("192.0.2.1".into())));
        (ctl, sink, backend)
    }

    fn assert_promotion_stop(fail_stop: bool) {
        let (mut ctl, _, backend) = make_recovery_ctl(&tmp_dir("promotion-stop"));
        let epoch = {
            let mut g = ctl.lock();
            g.conn = "on".into();
            g.gen
        };
        reload_for_state(&ctl, epoch, AiGuardState::Checking, None, false).unwrap();
        backend.events.lock().unwrap().clear();
        backend.fail_stop.store(fail_stop, Ordering::SeqCst);
        let service = backend.clone();
        ctl.netguard_probe = Some(Arc::new(move || {
            if service.started_configs.lock().unwrap().len() == 2 {
                Err("post-start network unavailable".into())
            } else {
                Ok(Default::default())
            }
        }));
        let epoch = ctl.lock().gen;
        let result = reload_for_state(&ctl, epoch, AiGuardState::Protected, Some("US-LA-01"), false);
        assert!(result.unwrap_err().starts_with("network check: after start:"));
        assert!(matches!(
            backend.events.lock().unwrap().as_slice(),
            [OpEvent::Start { ai_protected_outbound: Some(_), .. }, OpEvent::SetAiDnsBlock(_), OpEvent::Stop]
        ));
        if fail_stop {
            assert!(backend.status.lock().unwrap().running);
            assert!(backend.nrpt_state.lock().unwrap().wfp_armed);
            assert_eq!(ctl.state().conn, "down");
            assert!(ctl.lock().pending_stop.is_some());
            assert_eq!(ctl.ai_guard_status().state, AiGuardState::LineDropped);

            backend.fail_stop.store(false, Ordering::SeqCst);
            backend.events.lock().unwrap().clear();
            ctl.set_netguard_probe(NetworkSnapshot::default);
            assert!(ctl.check_live_netguard());
            assert!(matches!(backend.events.lock().unwrap().as_slice(), [OpEvent::SetAiDnsBlock(_), OpEvent::Stop]));
        }
        assert!(!backend.status.lock().unwrap().running);
        assert!(backend.nrpt_state.lock().unwrap().wfp_armed);
        assert_eq!(ctl.state().conn, "off");
        assert!(ctl.lock().pending_stop.is_none());
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::DisconnectedBlocked);
    }

    #[test]
    fn ai_guard_promotion_retries_unconfirmed_stop() {
        assert_promotion_stop(true);
    }

    #[test]
    fn ai_guard_promotion_retains_confirmed_stop() {
        assert_promotion_stop(false);
    }

    #[test]
    fn verified_recovery_releases_only_the_pending_fallback() {
        for recover_after_promotion in [false, true] {
            let dir = tmp_dir("degraded-recovery");
            let (ctl, _, backend) = make_recovery_ctl(&dir);
            // Drive the monitor synchronously. A degraded start must retain the
            // disconnected fallback until the tunnel really provides protection.
            let epoch = {
                let mut g = ctl.lock();
                g.conn = "on".into();
                g.gen
            };
            backend.unprotected_start.store(true, Ordering::SeqCst);
            reload_for_state(&ctl, epoch, AiGuardState::Checking, None, false).unwrap();
            assert!(ctl.lock().protection_lost);
            assert!(backend.nrpt_state.lock().unwrap().wfp_armed);
            backend.events.lock().unwrap().clear();

            let verify = || {
                let (epoch, clash) = {
                    let g = ctl.lock();
                    (g.gen, g.clash.clone().unwrap())
                };
                assert_eq!(verify_once(&ctl, epoch, &clash, false), AiGuardState::Protected);
            };
            backend.unprotected_start.store(recover_after_promotion, Ordering::SeqCst);
            verify();
            if recover_after_promotion {
                assert!(backend.nrpt_state.lock().unwrap().wfp_armed);
                assert!(!backend.events.lock().unwrap().contains(&OpEvent::ClearAiDnsBlock));
                backend.status.lock().unwrap().protected = true;
                ctl.probe_service();
                verify();
            }
            assert!(enforced_in_tunnel(&ctl.lock()));
            assert!(!backend.nrpt_state.lock().unwrap().wfp_armed);
            assert!(backend.nrpt_state.lock().unwrap().keys.is_empty());
            verify();
            let events = backend.events.lock().unwrap().clone();
            assert_eq!(events.iter().filter(|e| **e == OpEvent::ClearAiDnsBlock).count(), 1);
            assert_eq!(events.last(), Some(&OpEvent::ClearAiDnsBlock));
            ctl.disconnect();
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn failed_exit_keeps_fallback_across_unprotected_start_and_conflicted_config_reuse() {
        for reuse in [false, true] {
            let dir = tmp_dir("recovery-in-flight");
            let (mut ctl, _, backend) = make_recovery_ctl(&dir);
            ctl.set_ai_guard_probe(|_| AiGuardProbeResult {
                reachable: false,
                latency_ms: None,
                egress_ipv4: None,
                ai_resolved_ips: vec![],
            });
            ctl.connect();
            wait_for("running reject rules", || ctl.ai_guard_status().state == AiGuardState::LineDropped);
            let ops = ctl.connection_ops.clone();
            let op = ops.lock().unwrap();
            let epoch = ctl.lock().gen;
            ctl.ai_guard_prepare_exit();
            ctl.set_netguard_probe(clash_tun_snapshot);
            ctl.refresh_netguard();
            ctl.set_netguard_probe(NetworkSnapshot::default);
            backend.events.lock().unwrap().clear();
            let recovery = start_blocked_recovery(&ctl, &backend);

            // Complete a real controller reload under the lock recovery is waiting for.
            if reuse {
                // Another network refresh publishes a conflict after the initial preflight.
                let inner = ctl.inner.clone();
                let report = ofvpn_core::netguard::analyze_network(&clash_sysproxy_snapshot(), "ofVPN", None, true);
                ctl.set_tun_conflict_probe(move || {
                    inner.lock().unwrap().conflict = report.conflict.clone();
                    None
                });
            } else {
                ctl.lock().applied_fingerprint = None;
                backend.unprotected_start.store(true, Ordering::SeqCst);
            }
            let result = ctl.start_core(epoch);
            if reuse {
                assert!(result.unwrap_err().starts_with("conflict: sysproxy:"));
            } else {
                result.unwrap();
            }
            assert_eq!(ctl.lock().gen == epoch, reuse);
            assert!(backend.nrpt_state.lock().unwrap().wfp_armed);
            finish_recovery(op, recovery);
            assert!(backend.nrpt_state.lock().unwrap().wfp_armed);
            assert!(!backend.events.lock().unwrap().contains(&OpEvent::ClearAiDnsBlock));
            if reuse {
                assert_eq!(ctl.lock().conn, "off");
                assert_eq!(ctl.ai_guard_status().state, AiGuardState::ConflictBlocked);
            } else {
                assert!(ctl.lock().protection_lost);
                assert!(!backend.events.lock().unwrap().contains(&OpEvent::Stop));
                ctl.disconnect();
            }
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn failed_exit_rechecks_current_conflict_and_yields_to_exit_or_disable() {
        for case in ["cleared", "new takeover", "exit", "disable"] {
            let dir = tmp_dir("recovery-race");
            let (mut ctl, sink, backend) = make_recovery_ctl(&dir);
            let cfg = ctl.ai_guard_config();
            {
                let mut g = ctl.lock();
                g.conn = "on".into();
                g.clash = Some(recovery_client());
                g.ai_guard.state = AiGuardState::Checking;
                g.ai_guard.applied_routing = build_routing(&cfg, g.ai_guard.state, &[], false);
            }
            ctl.ai_guard_prepare_exit();
            ctl.set_netguard_probe(clash_tun_snapshot);
            ctl.refresh_netguard();
            ctl.set_netguard_probe(NetworkSnapshot::default);
            if case == "new takeover" {
                ctl.set_netguard_probe(clash_sysproxy_snapshot);
            }
            backend.events.lock().unwrap().clear();
            backend.live_conns.lock().unwrap().push(conn_row("active", &protected_domains(&cfg)[0], ""));
            let op = ctl.connection_ops.lock().unwrap();
            let recovery = start_blocked_recovery(&ctl, &backend);
            let mut disable = None;
            match case {
                "exit" => ctl.ai_guard_prepare_exit(),
                "disable" => {
                    let worker = ctl.clone();
                    disable = Some(std::thread::spawn(move || worker.ai_guard_set_config(AiGuardConfig::default())));
                    wait_for("disable saved during recovery", || !ctl.ai_guard_config().enabled);
                }
                _ => ctl.lock().conflict = None,
            }
            finish_recovery(op, recovery);
            if let Some(disable) = disable {
                wait_for("disable after recovery", || disable.is_finished());
                assert!(!disable.join().unwrap().unwrap().enabled);
            }
            assert_eq!(backend.nrpt_state.lock().unwrap().wfp_armed, case == "new takeover", "{case}");
            if case == "new takeover" {
                assert_eq!(ctl.lock().conn, "off");
                assert_eq!(ctl.ai_guard_status().state, AiGuardState::ConflictBlocked);
                let conflict = ctl.lock().conflict.clone().unwrap();
                assert_eq!(conflict.kind, ConflictKind::SystemProxyTakeover);
                let alerts = sink.alerts.lock().unwrap();
                assert_eq!(alerts.len(), 1);
                assert_eq!(alerts[0].body, conflict.message);
                let events = backend.events.lock().unwrap();
                assert_eq!(events.last(), Some(&OpEvent::Stop));
                assert!(!events.contains(&OpEvent::ClearAiDnsBlock));
            } else {
                assert!(sink.alerts.lock().unwrap().is_empty());
                assert_eq!(ctl.lock().conn, "on");
                if case == "cleared" {
                    wait_for("fresh verification after conflict cleared", || {
                        ctl.ai_guard_status().state == AiGuardState::Protected
                    });
                    let events = backend.events.lock().unwrap();
                    assert!(matches!(
                        events.as_slice(),
                        [
                            OpEvent::SetAiDnsBlock(_),
                            OpEvent::Start { ai_protected_outbound: None, ai_rejected: true },
                            OpEvent::ClearAiDnsBlock,
                            ..
                        ]
                    ));
                } else {
                    assert!(backend.closed_conn_ids.lock().unwrap().is_empty());
                    assert_eq!(ctl.lock().ai_guard.exiting, case == "exit");
                    assert!(!backend.events.lock().unwrap().contains(&OpEvent::Stop));
                }
                ctl.disconnect();
            }
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn failed_exit_recovery_preserves_fail_closed_protection_in_every_state() {
        let dir = tmp_dir("failed-exit-every-state");
        let (mut ctl, sink, backend) = make_recovery_ctl(&dir);

        // 1. `conn == "down"` with `clash == None` (e.g. `shutdown()` ran `disconnect()` whose
        //    `Request::Stop` failed, then cleared NRPT in `prepare_exit()`): recovery must
        //    re-arm NRPT/WFP and normalize stale `Protected` state to `DisconnectedBlocked`.
        ctl.connect();
        wait_for("Protected before shutdown with failed stop", || {
            ctl.ai_guard_status().state == AiGuardState::Protected
        });
        backend.fail_stop.store(true, Ordering::SeqCst);
        ctl.shutdown();
        backend.fail_stop.store(false, Ordering::SeqCst);
        assert_eq!(ctl.state().conn, "down");
        assert!(ctl.lock().clash.is_none());
        assert!(backend.nrpt_state.lock().unwrap().keys.is_empty(), "shutdown must have cleared NRPT");

        ctl.ai_guard_restore_after_failed_exit();
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::DisconnectedBlocked);
        assert!(!ctl.lock().ai_guard.exiting);
        {
            let st = backend.nrpt_state.lock().unwrap();
            assert!(st.keys.contains_key("chatgpt.com"), "failed-exit recovery in down(no clash) must re-arm NRPT");
            assert!(st.wfp_armed, "failed-exit recovery in down(no clash) must re-arm WFP");
        }

        // 2. `conn == "connecting"` with `clash == None` (pre-Start setup window): recovery must
        //    re-arm NRPT/WFP while keeping `Checking`.
        ctl.disconnect();
        assert_eq!(ctl.state().conn, "off");
        ctl.ai_guard_prepare_exit();
        assert!(backend.nrpt_state.lock().unwrap().keys.is_empty());
        {
            let mut g = ctl.lock();
            g.conn = "connecting".into();
            g.clash = None;
            g.ai_guard.state = AiGuardState::Checking;
        }
        ctl.ai_guard_restore_after_failed_exit();
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::Checking);
        assert!(!ctl.lock().ai_guard.exiting);
        {
            let st = backend.nrpt_state.lock().unwrap();
            assert!(
                st.keys.contains_key("chatgpt.com"),
                "failed-exit recovery in connecting(no clash) must re-arm NRPT"
            );
            assert!(st.wfp_armed, "failed-exit recovery in connecting(no clash) must re-arm WFP");
        }

        // 3. `conn == "off"` with unexpected stale non-Off state (`Protected`): recovery must
        //    normalize it back to `DisconnectedBlocked` and re-arm NRPT/WFP.
        {
            let mut g = ctl.lock();
            g.conn = "off".into();
            g.clash = None;
            g.ai_guard.state = AiGuardState::Protected;
        }
        ctl.ai_guard_prepare_exit();
        assert!(backend.nrpt_state.lock().unwrap().keys.is_empty());
        ctl.ai_guard_restore_after_failed_exit();
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::DisconnectedBlocked);
        assert!(backend.nrpt_state.lock().unwrap().keys.contains_key("chatgpt.com"));
        assert!(backend.nrpt_state.lock().unwrap().wfp_armed);

        // 4. `conn == "on"` with intact `Protected` tunnel and no conflict: recovery clears
        //    `exiting` without arming NRPT (so tunnel-enforced `Protected` keeps working).
        ctl.connect();
        wait_for("Protected before intact connected recovery", || {
            ctl.ai_guard_status().state == AiGuardState::Protected
        });
        assert!(backend.nrpt_state.lock().unwrap().keys.is_empty());
        ctl.ai_guard_prepare_exit();
        ctl.ai_guard_restore_after_failed_exit();
        assert!(!ctl.lock().ai_guard.exiting);
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::Protected);
        assert!(
            backend.nrpt_state.lock().unwrap().keys.is_empty(),
            "intact Protected tunnel must not have NRPT armed over it"
        );

        // 5. `conn == "on"` with missing/unverified `applied_routing` (or `protection_lost`):
        //    recovery must force a fail-closed reload (rejecting AI in sing-box) and clear NRPT
        //    only after the fail-closed start succeeds.
        backend.events.lock().unwrap().clear();
        ctl.ai_guard_prepare_exit();
        {
            let mut g = ctl.lock();
            g.protection_lost = true;
            g.ai_guard.applied_routing = None;
        }
        ctl.ai_guard_restore_after_failed_exit();
        assert!(!ctl.lock().ai_guard.exiting);
        {
            let events = backend.events.lock().unwrap();
            let set_idx = events
                .iter()
                .position(|e| matches!(e, OpEvent::SetAiDnsBlock(_)))
                .expect("recovery with lost protection must immediately arm NRPT before reload");
            let start_idx = events
                .iter()
                .position(|e| matches!(e, OpEvent::Start { ai_protected_outbound: None, ai_rejected: true }))
                .expect("recovery with lost protection must reload sing-box fail-closed");
            assert!(set_idx < start_idx, "NRPT fallback must be armed before fail-closed reload: {events:?}");
        }
        wait_for("re-verified Protected after fail-closed recovery reload", || {
            ctl.ai_guard_status().state == AiGuardState::Protected
        });

        // 6. `conn == "on"` when an external takeover conflict was first detected while `exiting == true`:
        //    recovery must immediately transition to ConflictBlocked, close active AI connections,
        //    enforce fail-closed protection (stopping the tunnel with NRPT armed when reload sees conflict),
        //    and emit the deferred "AI 已断开" alert once.
        sink.alerts.lock().unwrap().clear();
        backend.closed_conn_ids.lock().unwrap().clear();
        backend.live_conns.lock().unwrap().push(Connection {
            id: "ai-conn-exit-conflict".into(),
            metadata: Metadata { host: "chatgpt.com".into(), ..Default::default() },
            ..Default::default()
        });
        ctl.ai_guard_prepare_exit();
        ctl.set_netguard_probe(clash_tun_snapshot);
        ctl.refresh_netguard();
        assert!(sink.alerts.lock().unwrap().is_empty(), "conflict alert must stay suppressed while exiting");

        ctl.ai_guard_restore_after_failed_exit();
        assert!(!ctl.lock().ai_guard.exiting);
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::ConflictBlocked);
        assert!(
            backend.closed_conn_ids.lock().unwrap().iter().any(|id| id == "ai-conn-exit-conflict"),
            "connected conflict recovery must close active AI connections"
        );
        {
            let st = backend.nrpt_state.lock().unwrap();
            assert!(
                st.keys.contains_key("chatgpt.com"),
                "conflict recovery must leave NRPT armed after fail-closed stop"
            );
            assert!(st.wfp_armed, "conflict recovery must leave WFP armed");
        }
        {
            let alerts = sink.alerts.lock().unwrap();
            assert_eq!(alerts.len(), 1, "deferred conflict alert must be emitted immediately on failed exit recovery");
            assert_eq!(alerts[0].title, "AI 已断开");
            assert!(alerts[0].body.contains("Clash"), "alert body should identify Clash: {:?}", alerts[0]);
        }
    }

    #[test]
    fn failed_exit_recovery_emits_and_deduplicates_deferred_disconnected_conflict_alert() {
        let dir = tmp_dir("failed-exit-deferred-alert");
        let (mut ctl, sink, backend) = make_ctl(&dir);
        ctl.import("trojan://example@198.51.100.9:443#US-LA-01", false, None).unwrap();
        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();

        // 1. Conflict first detected while `exiting == true` -> suppressed during exit, emitted immediately
        //    on `restore_after_failed_exit()`, and deduplicated on subsequent 30s ticks.
        ctl.ai_guard_prepare_exit();
        assert!(backend.nrpt_state.lock().unwrap().keys.is_empty());

        ctl.set_netguard_probe(clash_tun_snapshot);
        ctl.refresh_netguard();
        assert!(sink.alerts.lock().unwrap().is_empty(), "alert must stay suppressed during exit teardown");
        assert!(backend.nrpt_state.lock().unwrap().keys.is_empty(), "NRPT must stay cleared during exit teardown");

        ctl.ai_guard_restore_after_failed_exit();
        assert_eq!(ctl.ai_guard_status().state, AiGuardState::ConflictBlocked);
        assert!(backend.nrpt_state.lock().unwrap().keys.contains_key("chatgpt.com"));
        assert!(backend.nrpt_state.lock().unwrap().wfp_armed);
        {
            let alerts = sink.alerts.lock().unwrap();
            assert_eq!(alerts.len(), 1, "failed exit recovery must immediately emit deferred conflict alert");
            assert_eq!(alerts[0].title, "AI 已断开");
            assert!(alerts[0].body.contains("Clash"));
        }

        // Next 30s tick with the same conflict must NOT emit a duplicate alert.
        ctl.refresh_netguard();
        assert_eq!(sink.alerts.lock().unwrap().len(), 1, "subsequent conflict tick must stay deduplicated");

        // 2. If conflict was ALREADY notified before exit, another aborted exit must not duplicate it.
        ctl.ai_guard_prepare_exit();
        ctl.ai_guard_restore_after_failed_exit();
        assert_eq!(sink.alerts.lock().unwrap().len(), 1, "already-notified conflict must not double-notify");
    }

    #[test]
    fn exit_coordinator_and_ctl_prevent_overlapping_quit_update_and_late_nrpt_rearm() {
        use crate::exit_lifecycle::{ExitCoordinator, QuitStart, UpdateRecovery, UpdateStart};

        let dir = tmp_dir("exit-coordinator-ctl-integration");
        let (mut ctl, _, backend) = make_ctl(&dir);
        ctl.import("trojan://example@198.51.100.9:443#US-LA-01", false, None).unwrap();
        ctl.ai_guard_set_config(AiGuardConfig {
            enabled: true,
            pinned_node_id: Some("US-LA-01".into()),
            ..Default::default()
        })
        .unwrap();

        // Prepare a valid signed test installer so we can verify `Ctl::install_update` refuses to
        // launch once `exiting` is set.
        let filename = crate::updater::installer_filename("9.9.9");
        let installer_path = dir.join(&filename);
        let payload = b"test installer payload for coordinator check";
        std::fs::write(&installer_path, payload).unwrap();
        let (manifest, pub_hex) = crate::updater::tests::test_sign(
            [31u8; 32],
            "9.9.9",
            payload,
            &format!("https://example.invalid/{filename}"),
        );
        ctl.set_update_config(vec![], pub_hex, true);
        {
            let mut g = ctl.lock();
            g.update_manifest = Some(manifest);
            g.update.status = "ready".into();
            g.update.downloaded_path = Some(installer_path.to_string_lossy().into_owned());
        }
        let launched = Arc::new(AtomicUsize::new(0));
        let launched_ref = launched.clone();
        ctl.set_update_installer_launcher(move |_| {
            launched_ref.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });

        // 1. Overlapping quit and RunEvent::Exit racing against a panicked update recovery:
        //    NRPT must end up cleared with zero re-armed rules.
        let coord = Arc::new(ExitCoordinator::new());
        assert_eq!(coord.begin_update(), UpdateStart::Proceed);
        assert_eq!(coord.begin_quit(), QuitStart::DeferredUntilUpdateFinishes);

        // Simulate RunEvent::Exit winning before update's JoinError recovery runs.
        assert!(coord.on_run_event_exit(|| ctl.ai_guard_prepare_exit()));
        assert!(backend.nrpt_state.lock().unwrap().keys.is_empty());

        let rec = coord.recover_failed_update(|| ctl.ai_guard_restore_after_failed_exit());
        assert_eq!(rec, UpdateRecovery { restored: false, should_quit: false });
        assert!(
            backend.nrpt_state.lock().unwrap().keys.is_empty(),
            "late update panic recovery after RunEvent::Exit must never re-arm NRPT"
        );
        assert!(!backend.nrpt_state.lock().unwrap().wfp_armed);

        // 2. Even if `Ctl::install_update()` is invoked directly after `prepare_exit()`, it must
        //    return `Ok(false)` without launching the installer.
        assert!(!ctl.install_update().unwrap());
        assert_eq!(launched.load(Ordering::SeqCst), 0, "install_update must not launch installer after exiting");
    }
}

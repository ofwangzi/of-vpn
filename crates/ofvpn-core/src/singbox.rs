//! sing-box configuration generator (pinned core: sing-box 1.14.4; newer-only fields are version-gated and never emitted for it).
//!
//! Layout of the generated config:
//! * inbounds (P0-2, see [`crate::traffic`]): `tun-in` — TUN with `auto_route` + `strict_route`
//!   (kill switch while the core runs) — and/or `mixed-in`, an HTTP+SOCKS listener on
//!   127.0.0.1 only, which the unprivileged client sets as the user's system proxy.
//! * outbounds: one per node, `auto` (urltest over all nodes), `proxy` (selector, default `auto`),
//!   `direct`, optional `isp-exit` (detours through `proxy`). Groups NEVER contain `direct`.
//! * DNS: LAN suffixes and PTR → NXDOMAIN locally, CN (geosite-cn) → 223.5.5.5 DoH direct,
//!   other A/AAAA → fakeip, everything else → remote DoH detoured via `proxy`. Node server names
//!   are normally pinned to IPs beforehand (client `nodepin`: foreign DoH by IP on subscription
//!   update and before connecting; `GenOptions::pinned_ips`, SNI / WS Host keep the name). A node
//!   whose name is not pinned is skipped: sing-box never resolves a node name (it could only
//!   do so outside the tunnel). `default_domain_resolver` is the proxied `dns-remote`. See
//!   `killswitch::audit_dns`. User domain rules are mirrored into DNS rules (after LAN/PTR,
//!   before geosite-cn).
//! * route: sniff, hijack-dns (or, with hijack off, DNS packets → `proxy`; never direct),
//!   private → direct, app pre_rules, public DoH/DoT → proxy, user rules (`rules`, in order),
//!   geosite-cn/geoip-cn (local .srs) → direct unless 国内直连 is off (global mode),
//!   final → `proxy` (or `isp-exit`) — never `direct`.
//! * experimental: clash_api on 127.0.0.1 with a random secret; cache_file storing fakeip.

pub use crate::aiguard::AiGuardRouting;
use crate::aiguard;
use crate::cage;
use crate::error::{Error, Result};
use crate::netguard::{self, CorpVpnManualOverrides, DetectedCorpVpn};
use crate::node::{Insecure, Node, NodeKind, Tls, Transport, VlessSecurity};
use crate::rules::{self, Routing};
use crate::secrets::Secret;
use crate::split_tunnel::{self, SplitTunnelSettings};
use crate::traffic;
use crate::version::CoreVersion;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;
use std::num::NonZeroU16;

pub const TAG_PROXY: &str = "proxy";
pub const TAG_AUTO: &str = "auto";
pub const TAG_DIRECT: &str = "direct";
pub const TAG_ISP: &str = "isp-exit";
const RESERVED: &[&str] = &[
    TAG_PROXY,
    TAG_AUTO,
    TAG_DIRECT,
    TAG_ISP,
    "block",
    "dns-out",
    split_tunnel::DATA_TAG,
    cage::TAG_BLOCK,
    cage::TAG_PROBE,
    cage::TAG_PROBE_IN,
];

/// Shared by generation and the service's endpoint allowlist.
pub fn is_reserved_node_tag(tag: &str) -> bool {
    RESERVED.contains(&tag) || cage::is_reserved_name(tag)
}

pub fn valid_node_tag_syntax(tag: &str) -> bool {
    !matches!(tag, "" | "." | "..") && tag.trim() == tag && !tag.contains(char::is_control)
}

pub const DNS_REMOTE: &str = "dns-remote";
pub const DNS_CN: &str = "dns-cn";
/// Preset-IP DoH used only to resolve a custom remote provider's hostname, inside the tunnel.
pub const DNS_REMOTE_BOOT: &str = "dns-remote-boot";
/// Dedicated DoH server for protected AI domains, detoured exclusively through the pinned AI outbound.
pub const DNS_AI: &str = "dns-ai";
/// Bootstrap DoH for a custom hostname `DNS_AI`, also detoured exclusively through the pinned AI outbound.
const DNS_AI_BOOT: &str = "dns-ai-boot";
pub const DNS_FAKEIP: &str = "dns-fakeip";
/// Warning text (after "node 'x': skipped: ") for a node whose server name has no pin.
pub const UNPINNED: &str = "server name not resolved through foreign encrypted DNS";
/// LAN-only suffixes (and reverse zones) that must never be sent to a public resolver.
pub const PRIVATE_DNS_SUFFIXES: &[&str] =
    &["lan", "local", "localhost", "internal", "home.arpa", "in-addr.arpa", "ip6.arpa"];

/// 链式代理 / 固定出口配置：支持将前置入口（默认 `proxy` 或指定策略组）串联至手动 SOCKS5/HTTP 服务器或另一订阅中的节点。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct IspExit {
    pub enabled: bool,
    /// 出口方式："server"（手动 SOCKS5/HTTP 服务器）| "node"（订阅线路节点）
    pub exit_kind: String,
    /// 当 `exit_kind == "node"` 时的出口节点 tag
    pub exit_node: Option<String>,
    /// 入口作用范围："own"（仅自建）| "sources"（指定订阅来源）| "all"（全部可用线路）
    pub scope: String,
    /// 当 `scope == "sources"` 时允许作为前置入口的订阅来源 ID 列表
    pub entry_sources: Vec<String>,
    /// 可选：指定入口策略组 ID（为空时走 `proxy`）
    pub entry_group: Option<String>,
    /// "socks" or "http"（`exit_kind == "server"` 时有效）
    pub protocol: String,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    /// Loaded from the secret store, never (de)serialized with settings.
    #[serde(skip)]
    pub password: Option<Secret>,
}

impl Default for IspExit {
    fn default() -> Self {
        IspExit {
            enabled: false,
            exit_kind: "server".into(),
            exit_node: None,
            scope: "own".into(),
            entry_sources: Vec::new(),
            entry_group: None,
            protocol: "socks".into(),
            server: String::new(),
            port: 1080,
            username: None,
            password: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Hy2Bandwidth {
    pub up_mbps: NonZeroU16,
    pub down_mbps: NonZeroU16,
}

#[derive(Debug, Clone)]
pub struct GenOptions {
    pub hy2_bandwidth: BTreeMap<String, Hy2Bandwidth>,
    pub core_version: CoreVersion,
    pub clash_listen: String,
    pub clash_secret: Secret,
    /// Directory containing the bundled CN and curated binary rule sets.
    pub rules_dir: String,
    pub remote_dns: String,
    pub cn_dns: String,
    pub urltest_url: String,
    pub urltest_interval: String,
    pub urltest_tolerance: u32,
    pub preserve_connections: bool,
    pub tun_interface: String,
    pub tun_mtu: u32,
    /// None = omit `stack` (sing-box default). Valid on 1.14.4.
    pub tun_stack: Option<String>,
    pub isp_exit: Option<IspExit>,
    pub log_level: String,
    /// Path for sing-box cache_file (fakeip persistence). None disables cache_file.
    pub cache_file: Option<String>,
    /// Extra route rules inserted after private→direct and before the CN rules (e.g. letting
    /// the UI's own Cloudflare speedtest bypass the tunnel). Must not reference `direct` for
    /// anything other than app-internal traffic.
    pub pre_rules: Vec<Value>,
    /// Strict exit cages with the loopback port picked for this start (see [`crate::cage`]).
    pub cages: Vec<cage::CageInstance>,
    /// Loopback port of the shared probe inbound. Required while any cage is enabled.
    pub cage_probe_port: Option<u16>,
    /// User routing rules + the 国内直连 switch (see [`crate::rules`]).
    pub routing: Routing,
    /// Third-party sources (by id) whose secure nodes may join `auto`. Own nodes (empty source)
    /// always may. Third-party nodes not listed here are only selectable manually.
    pub auto_sources: BTreeSet<String>,
    /// Third-party sources whose insecure (skip-verify) nodes the user explicitly allowed.
    /// Insecure nodes are otherwise skipped, and they NEVER join `auto`.
    pub insecure_sources: BTreeSet<String>,
    /// 节点名 -> 真实订阅来源 ID 映射（用于多自建源或指定订阅入口筛选，未命中时回退 `node.source`）。
    pub node_sources: BTreeMap<String, String>,
    /// An explicit user choice. Required when there are no safe automatic candidates; an
    /// allowed insecure node may be used manually, but is never inserted into `auto`.
    pub manual_selection: Option<String>,
    /// Node server name → IP resolved earlier through a foreign DoH (by IP, see the client's
    /// `nodepin`). A pinned node is generated with the IP as `server`; TLS SNI / WS Host keep the
    /// name. A node whose server name is not pinned is skipped (no resolver outside the tunnel).
    pub pinned_ips: BTreeMap<String, IpAddr>,
    /// TUN inbound (default). At least one of `tun` / `mixed_port`.
    pub tun: bool,
    /// Loopback mixed (HTTP + SOCKS) inbound on 127.0.0.1:port for the system proxy.
    pub mixed_port: Option<u16>,
    /// 允许局域网连接: the mixed listener binds the wildcard address (0.0.0.0) so other devices
    /// on the LAN can point at this machine. Off = loopback only (default, and what the audit
    /// enforces unless the flag is passed through).
    pub allow_lan: bool,
    pub split_tunnel: Option<SplitTunnelSettings>,
    /// IPv6 in the tunnel. Off: the TUN gets no IPv6 address, AAAA queries are answered empty
    /// (apps fall back to IPv4 immediately) and any leftover IPv6 route is rejected.
    pub ipv6: bool,
    /// A/AAAA → fake IPs (default). Off: answered by `dns-remote` through the tunnel.
    pub fakeip: bool,
    pub real_ip_domains: Vec<String>,
    /// DNS packets are answered by sing-box (default). Off: they are routed through `proxy` as
    /// ordinary traffic — never `direct`, not even to a LAN resolver.
    pub dns_hijack: bool,
    /// 自动检测到的分流模式企业 VPN 列表（生成排除路由与内网域名 DNS 转发）。
    pub corp_vpns: Vec<DetectedCorpVpn>,
    /// 用户手动补充的企业 VPN 绕过覆盖项（额外直连网段与内网域名）。
    pub corp_vpn_manual: CorpVpnManualOverrides,
    /// AI 防泄露（AI Guard）固定出口与遥测阻断路由指令。
    pub ai_guard: Option<AiGuardRouting>,
    /// AI 防泄露用于经 `cage-probe` 实测出口 IPv4 的目标出站（即使在 Checking/fail-closed 阶段也可由本客户端探活）。
    pub ai_guard_probe_tag: Option<String>,
}

impl GenOptions {
    pub fn new(core_version: CoreVersion, clash_secret: Secret, rules_dir: impl Into<String>) -> Self {
        GenOptions {
            hy2_bandwidth: BTreeMap::new(),
            core_version,
            clash_listen: "127.0.0.1:9090".into(),
            clash_secret,
            rules_dir: rules_dir.into(),
            remote_dns: "1.1.1.1".into(),
            cn_dns: "223.5.5.5".into(),
            urltest_url: "https://www.gstatic.com/generate_204".into(),
            urltest_interval: "5m".into(),
            urltest_tolerance: 50,
            preserve_connections: false,
            tun_interface: "ofVPN".into(),
            tun_mtu: 9000,
            tun_stack: None,
            isp_exit: None,
            log_level: "warn".into(),
            cache_file: Some("cache.db".into()),
            pre_rules: Vec::new(),
            cages: Vec::new(),
            cage_probe_port: None,
            routing: Routing::default(),
            auto_sources: BTreeSet::new(),
            insecure_sources: BTreeSet::new(),
            node_sources: BTreeMap::new(),
            manual_selection: None,
            pinned_ips: BTreeMap::new(),
            tun: true,
            mixed_port: None,
            allow_lan: false,
            split_tunnel: None,
            ipv6: true,
            fakeip: true,
            real_ip_domains: Vec::new(),
            dns_hijack: true,
            corp_vpns: Vec::new(),
            corp_vpn_manual: CorpVpnManualOverrides::default(),
            ai_guard: None,
            ai_guard_probe_tag: None,
        }
    }
}

pub struct Generated {
    pub config: Value,
    pub node_tags: Vec<String>,
    /// 本轮配置中实际写入内核的策略组成员列表（按组内顺序排列）。
    pub group_members: BTreeMap<String, Vec<String>>,
    pub warnings: Vec<String>,
}

impl std::fmt::Debug for Generated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The config contains the unredacted credentials needed by sing-box.
        f.debug_struct("Generated")
            .field("node_tags", &self.node_tags)
            .field("group_members", &self.group_members)
            .field("warnings", &self.warnings)
            .finish_non_exhaustive()
    }
}

pub fn generate(nodes: &[Node], opts: &GenOptions) -> Result<Generated> {
    validate_opts(opts)?;
    let mut split = opts
        .split_tunnel
        .as_ref()
        .filter(|_| opts.tun)
        .map(SplitTunnelSettings::normalized)
        .transpose()
        .map_err(Error::Invalid)?;
    if let Some(split) = &split {
        split.validate_ipv6(opts.ipv6).map_err(Error::Invalid)?;
        if split.dns_server.is_some() && !opts.dns_hijack {
            return Err(Error::Invalid("使用企业 DNS 时需要启用 DNS 接管".into()));
        }
    }
    let (corp_dns_servers, corp_dns_rules) = collect_corp_dns(opts, split.as_mut());
    let mut warnings = Vec::new();
    let mut outbounds = Vec::new();
    let mut endpoints: Vec<Value> = Vec::new();
    let mut tags = Vec::new();
    let mut auto_tags = Vec::new();
    let mut insecure_tags = HashSet::new();
    let mut seen = HashSet::new();
    let isp = opts.isp_exit.as_ref().filter(|i| i.enabled);
    let exit_node_want = isp
        .filter(|i| i.exit_kind == "node")
        .and_then(|i| i.exit_node.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut exit_node_ob: Option<Value> = None;

    for n in nodes {
        // Group members are trimmed and Clash addresses a tag as one URL path segment.
        // Never rename a node implicitly, as that could change which pin it satisfies.
        if !valid_node_tag_syntax(&n.name) {
            warnings.push("node with invalid name skipped".into());
            continue;
        }
        if is_reserved_node_tag(&n.name) {
            warnings.push(format!("node '{}': name is reserved, skipped", n.name));
            continue;
        }
        if !seen.insert(n.name.clone()) {
            warnings.push(format!("node '{}': duplicate name, skipped", n.name));
            continue;
        }
        if let Some(why) = n.insecure_reason() {
            if n.is_own() || !opts.insecure_sources.contains(&n.source) {
                let why = match why {
                    Insecure::SkipVerify => "certificate verification disabled (insecure)",
                    Insecure::Plaintext => "not encrypted (VLESS without TLS/Reality; insecure)",
                };
                warnings.push(format!("node '{}': skipped: {why}", n.name));
                continue;
            }
        }
        if n.is_own() && is_unpinned_hy2(n) {
            warnings.push(format!(
                "node '{}': skipped: own Hysteria2 node has no pinPubSha256/pinSHA256 (self-signed; never insecure)",
                n.name
            ));
            continue;
        }
        // 链式订阅出口节点：单独构建为 `isp-exit`，严禁同时进入前置入口集合以杜绝 detour 环路。
        if exit_node_want.is_some_and(|want| want == n.name) {
            match node_outbound_or_endpoint(n, opts) {
                Ok(ob) => exit_node_ob = Some(ob),
                Err(e) => return Err(Error::Invalid(format!("exit node '{}' unusable: {e}", n.name))),
            }
            continue;
        }
        if let Some(i) = isp {
            let allowed = match i.scope.as_str() {
                "all" => true,
                "sources" => {
                    let sid = opts.node_sources.get(&n.name).map(String::as_str).unwrap_or(n.source.as_str());
                    i.entry_sources.iter().any(|s| s == sid)
                }
                _ => n.is_own(),
            };
            if !allowed {
                warnings.push(format!("node '{}': skipped: excluded by ISP/chain entry scope", n.name));
                continue;
            }
        }
        match node_outbound_or_endpoint(n, opts) {
            Ok(ob) => {
                tags.push(n.name.clone());
                if n.is_insecure() {
                    insecure_tags.insert(n.name.clone());
                } else if n.is_own() || opts.auto_sources.contains(&n.source) {
                    auto_tags.push(n.name.clone());
                }
                if is_wireguard_entry(&ob) {
                    endpoints.push(ob);
                } else {
                    outbounds.push(ob);
                }
            }
            Err(e) => warnings.push(format!("node '{}': skipped: {e}", n.name)),
        }
    }
    if exit_node_want.is_some() && exit_node_ob.is_none() {
        return Err(Error::Invalid("selected exit node is not available".into()));
    }
    if tags.is_empty() {
        return Err(Error::Invalid("no usable nodes".into()));
    }
    // 若用户此前手动选中的节点本次被设为链式第二跳出口，自动回退以免冲突卡死。
    let manual_requested = opts.manual_selection.as_ref().filter(|s| {
        if exit_node_want.is_some_and(|w| w == s.as_str()) {
            warnings.push(format!("manual selection '{}' is used as chained exit; falling back to entry pool", s));
            false
        } else {
            true
        }
    });
    let manual = manual_requested.filter(|s| tags.contains(s));
    if manual_requested.is_some() && manual.is_none() {
        return Err(Error::Invalid("selected node is not available".into()));
    }
    if auto_tags.is_empty() && manual.is_none() {
        return Err(Error::Invalid("no node is eligible for automatic selection".into()));
    }

    let mut selector_members = Vec::new();
    if !auto_tags.is_empty() {
        selector_members.push(Value::from(TAG_AUTO));
        outbounds.push(json!({
            "type": "urltest", "tag": TAG_AUTO, "outbounds": auto_tags,
            "url": opts.urltest_url, "interval": opts.urltest_interval, "tolerance": opts.urltest_tolerance,
        }));
    }
    // Named policy groups. Members are node tags (never `direct`); a fallback group is a plain
    // selector whose order the client watchdog follows, while an auto group is a normal urltest.
    // Work on a validated copy. A missing group can become available on the next build.
    let mut routing = rules::validate(&opts.routing).map_err(Error::Invalid)?;
    let entry_group = isp.and_then(|i| i.entry_group.as_deref()).map(str::trim).filter(|s| !s.is_empty());
    let mut group_members = BTreeMap::new();
    for g in &routing.groups {
        let tag = format!("group-{}", g.id);
        if tags.contains(&tag) {
            return Err(Error::Invalid(format!("policy group tag {tag} collides with a node")));
        }
        let available: Vec<String> = g
            .members
            .iter()
            .filter(|m| {
                // A strict pin is the only admissible selector member. Even a cached
                // selection from an earlier run must not override it.
                if g.fail_closed && g.manual_member.as_ref().is_some_and(|pin| pin != *m) {
                    return false;
                }
                if !tags.contains(*m) {
                    return false;
                }
                // 自动测速策略组（urltest）严禁纳入不安全节点，避免触发 killswitch::audit 整机拒连。
                if g.kind == rules::GroupKind::Auto && insecure_tags.contains(*m) {
                    warnings.push(format!("policy group '{}': skipped insecure node '{}'", g.id, m));
                    return false;
                }
                true
            })
            .cloned()
            .collect();
        if available.is_empty() {
            let mut targets =
                routing.rules.iter_mut().filter(|r| r.enabled && r.group.as_ref() == Some(&g.id)).peekable();
            let curated_hit = routing.rule_sets.iter().any(|c| c.enabled && c.group.as_ref() == Some(&g.id));
            if entry_group == Some(&g.id) || (!g.fail_closed && (targets.peek().is_some() || curated_hit)) {
                return Err(Error::Invalid(format!("policy group {} has no available member", g.id)));
            }
            // Use the normal reject compiler for both IP passes and the DNS mirror.
            let mut blocked = false;
            for rule in targets {
                rule.action = rules::RuleAction::Reject;
                rule.group = None;
                blocked = true;
            }
            for c in routing.rule_sets.iter_mut().filter(|c| c.enabled && c.group.as_ref() == Some(&g.id)) {
                c.action = rules::RuleAction::Reject;
                c.group = None;
                blocked = true;
            }
            if blocked {
                let reason =
                    if g.manual_member.is_some() { "pinned member unavailable" } else { "no available member" };
                warnings.push(format!("policy group '{}': {reason}, fail-closed: rejecting matching traffic", g.id));
            }
            continue;
        }
        group_members.insert(g.id.clone(), available.clone());
        match g.kind {
            rules::GroupKind::Auto => outbounds.push(json!({
                "type": "urltest", "tag": tag, "outbounds": available,
                "url": opts.urltest_url, "interval": opts.urltest_interval, "tolerance": opts.urltest_tolerance,
            })),
            rules::GroupKind::Fallback => outbounds.push(json!({
                "type": "selector", "tag": tag, "outbounds": available,
                "default": g.manual_member.clone().filter(|m| available.contains(m)).unwrap_or_else(|| available[0].clone()),
                "interrupt_exist_connections": false,
            })),
        }
    }
    selector_members.extend(tags.iter().cloned().map(Value::from));
    outbounds.push(json!({
        "type": "selector", "tag": TAG_PROXY, "outbounds": selector_members,
        "default": manual.map(String::as_str).unwrap_or(TAG_AUTO),
        "interrupt_exist_connections": !opts.preserve_connections,
    }));
    // A name that reaches `direct` without an earlier `resolve` (process rules, IP rules) is
    // resolved through the tunnel: a "chrome.exe → 直连" rule must not hand every name the
    // browser looks up to the CN resolver. CN-split / user direct-domain names are resolved by
    // the CN resolver explicitly (`resolve` with the same matcher, see below and `rules`).
    outbounds.push(json!({ "type": "direct", "tag": TAG_DIRECT, "domain_resolver": { "server": DNS_REMOTE } }));
    if let Some(split) = &split {
        outbounds.push(split.outbound());
    }

    let mut final_out = TAG_PROXY;
    if let Some(isp) = isp {
        let detour_target = match entry_group {
            Some(gid) => {
                if !group_members.contains_key(gid) {
                    return Err(Error::Invalid(format!("entry policy group '{gid}' has no available member")));
                }
                format!("group-{gid}")
            }
            None => TAG_PROXY.to_string(),
        };
        let ob = if isp.exit_kind == "node" {
            let mut node_ob =
                exit_node_ob.ok_or_else(|| Error::Invalid("selected exit node is not available".into()))?;
            node_ob["tag"] = json!(TAG_ISP);
            node_ob["detour"] = json!(detour_target);
            if is_wireguard_entry(&node_ob) {
                // A WireGuard exit is an endpoint; traffic reaches it through `final`.
                endpoints.push(node_ob);
                json!(null)
            } else {
                node_ob
            }
        } else {
            isp_outbound(isp, &detour_target)?
        };
        if !ob.is_null() {
            outbounds.push(ob);
        }
        final_out = TAG_ISP;
    }

    // Strict exit cages (see crate::cage) and AI Guard egress IPv4 probe. Every cage is a
    // loopback proxy whose whole port traffic can only leave through one pinned egress, and it is
    // generated *blocked*: the client measures the real egress IP through the probe inbound before
    // it opens the cage. When AI Guard is enabled with a probe port, we also provision the
    // WFP-guarded `cage-probe-in` / `cage-probe` selector including the pinned AI outbound so
    // `ofvpn.exe` can measure the pinned line's live IPv4 egress even when the main line differs
    // or AI Guard is still in `Checking`.
    let enabled_cages: Vec<&cage::CageInstance> = opts.cages.iter().filter(|c| c.cage.enabled).collect();
    let ai_probe_egress = opts
        .ai_guard_probe_tag
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|tag| {
            if tags.iter().any(|t| t == tag) || (isp.is_some() && tag == TAG_ISP) {
                Some(tag.to_string())
            } else {
                None
            }
        });
    let provision_probe = provisions_probe_inbound(opts);
    let mut cage_rules = Vec::new();
    let mut cage_inbounds = Vec::new();
    if provision_probe {
        let probe_port = opts
            .cage_probe_port
            .ok_or_else(|| Error::Invalid("cage probe port is required while a cage is enabled".into()))?;
        let mut probe_members: Vec<Value> = Vec::new();
        let mut need_block_outbound = !enabled_cages.is_empty();
        for inst in &enabled_cages {
            let in_tag = cage::inbound_tag(&inst.cage.id);
            let out_tag = cage::outbound_tag(&inst.cage.id);
            let egress = match &inst.cage.egress {
                cage::CageEgress::Node(tag) if tags.contains(tag) => Some(tag.clone()),
                cage::CageEgress::IspExit if isp.is_some() => Some(TAG_ISP.to_string()),
                _ => None,
            };
            let mut members = vec![Value::from(cage::TAG_BLOCK)];
            if let Some(tag) = &egress {
                members.insert(0, Value::from(tag.as_str()));
                if !probe_members.iter().any(|m| m.as_str() == Some(tag.as_str())) {
                    probe_members.push(Value::from(tag.as_str()));
                }
            } else {
                // Fail closed: the cage stays blocked for good instead of silently picking
                // another exit.
                warnings.push(format!("cage '{}': pinned egress is unavailable, cage stays blocked", inst.cage.id));
            }
            outbounds.push(json!({
                "type": "selector", "tag": out_tag, "outbounds": members,
                "default": cage::TAG_BLOCK, "interrupt_exist_connections": true,
            }));
            cage_inbounds
                .push(json!({ "type": "mixed", "tag": in_tag, "listen": "127.0.0.1", "listen_port": inst.port }));
            // IPv6 先拒：排在 DNS 规则之前，否则发往 IPv6 地址的 DNS 查询会绕过这条拒绝。
            cage_rules.push(json!({ "inbound": [in_tag], "ip_version": 6, "action": "reject" }));
            cage_rules.push(json!({ "inbound": [in_tag], "protocol": "quic", "action": "reject" }));
            cage_rules.push(json!({ "inbound": [in_tag], "protocol": "dns", "outbound": out_tag }));
            cage_rules.push(json!({ "inbound": [in_tag], "outbound": out_tag }));
        }
        if let Some(tag) = &ai_probe_egress {
            if !probe_members.iter().any(|m| m.as_str() == Some(tag.as_str())) {
                probe_members.push(Value::from(tag.as_str()));
            }
        }
        if probe_members.is_empty() {
            need_block_outbound = true;
            probe_members.push(Value::from(cage::TAG_BLOCK));
        }
        if need_block_outbound {
            outbounds.push(json!({ "type": "block", "tag": cage::TAG_BLOCK }));
        }
        let probe_default = probe_members[0].clone();
        outbounds.push(json!({
            "type": "selector", "tag": cage::TAG_PROBE, "outbounds": probe_members, "default": probe_default,
        }));
        cage_inbounds.push(json!({
            "type": "mixed", "tag": cage::TAG_PROBE_IN, "listen": "127.0.0.1", "listen_port": probe_port,
        }));
        cage_rules.push(json!({ "inbound": [cage::TAG_PROBE_IN], "ip_version": 6, "action": "reject" }));
        cage_rules.push(json!({ "inbound": [cage::TAG_PROBE_IN], "outbound": cage::TAG_PROBE }));
    }

    let rules_dir = std::path::Path::new(&opts.rules_dir);
    let rule_path = |f: &str| rules_dir.join(f).to_string_lossy().into_owned();
    if opts.ai_guard.is_some() && !opts.dns_hijack {
        warnings.push("ai_guard: forcing DNS interception (hijack-dns) to enforce AI DNS and ECH protection".into());
    }
    let dns_rule = if opts.dns_hijack || opts.ai_guard.is_some() {
        json!({ "protocol": "dns", "action": "hijack-dns" })
    } else {
        // Not answered locally, but never direct either (a LAN resolver would forward to the ISP).
        json!({ "protocol": "dns", "outbound": TAG_PROXY })
    };
    let fakeip_server = if opts.fakeip { DNS_FAKEIP } else { DNS_REMOTE };
    let real_ip = if opts.fakeip {
        real_ip_matcher(&traffic::normalize_real_ip_domains(&opts.real_ip_domains).map_err(Error::Invalid)?)
    } else {
        None
    };
    let exclude_cidrs = collect_corp_exclude_cidrs(opts, split.as_ref());
    let direct_exclude_cidrs: Vec<&str> = exclude_cidrs
        .iter()
        .map(String::as_str)
        .filter(|cidr| rules::check_direct_matcher("ip_cidr", cidr).is_none())
        .collect();
    let primary_outbound = final_out;
    let (ai_guard_route_rules, ai_guard_dns_rules, ai_guard_dns_servers) =
        build_ai_guard_rules(opts.ai_guard.as_ref(), &tags, isp.is_some(), opts.fakeip, &opts.remote_dns, &mut warnings);

    // Cage rules come right after `sniff` and before everything else: a cage must not be
    // reachable by the DNS hijack rule, by private→direct, by user rules or by the CN split.
    let mut route_rules = vec![json!({ "action": "sniff" })];
    route_rules.extend(cage_rules);
    route_rules.push(dns_rule);
    // AI 防泄露规则紧跟在 hijack-dns 之后、所有企业 VPN 分流/直连/用户规则之前，保证最高优先级。
    route_rules.extend(ai_guard_route_rules);
    if let Some(split) = &split {
        route_rules.push(split.raw_dns_block());
    } else {
        route_rules.push(json!({ "ip_is_private": true, "outbound": TAG_DIRECT }));
    }
    if !opts.ipv6 {
        // 关闭 IPv6: LAN IPv6 already went direct above; everything else is dropped instead of
        // being sent over a path the user switched off (a broken v6 route is the usual reason).
        route_rules.push(json!({ "ip_version": 6, "action": "reject" }));
    }
    if !direct_exclude_cidrs.is_empty() {
        // 企业 VPN 内网网段与公网网关端点直连，确保系统代理模式同样尊重企业 VPN 分流。
        route_rules.push(json!({ "ip_cidr": direct_exclude_cidrs, "outbound": TAG_DIRECT }));
    }
    route_rules.extend(opts.pre_rules.iter().cloned());
    // System rule: apps' own encrypted DNS (DoH / DoT to public resolvers, foreign or mainland)
    // always goes through the tunnel — before user rules and before the CN split, which would
    // otherwise send e.g. 223.5.5.5:443 direct.
    route_rules.push(json!({ "ip_cidr": rules::PUBLIC_DNS_NETS, "port": [443, 853], "outbound": TAG_PROXY }));
    route_rules.push(json!({ "domain_suffix": rules::PUBLIC_DOH_HOSTS, "outbound": TAG_PROXY }));
    // WebRTC / STUN UDP 防泄漏：强制 STUN 协议与常见 ICE/TURN UDP 端口走主隧道出站，
    // 排在国内直连规则之前，防止直连探测暴露真实公网 IP。
    route_rules.push(json!({ "protocol": "stun", "outbound": primary_outbound }));
    route_rules.push(json!({ "network": "udp", "port": [3478, 3479, 5349], "outbound": primary_outbound }));
    route_rules.push(json!({ "network": "udp", "port_range": ["19302:19309"], "outbound": primary_outbound }));
    // User rules, then the switchable system rule 国内直连. Off = global mode; final never changes.
    route_rules.extend(rules::route_rules(&routing.rules, final_out, TAG_DIRECT, DNS_CN));
    // Curated categories sit after the user's own rules and before 国内直连, so a specific
    // user rule still wins and a category can override the CN split.
    route_rules.extend(rules::curated_route_rules(&routing.rule_sets, final_out, TAG_DIRECT));
    if let Some(split) = &split {
        route_rules.push(split.data_rule());
    }
    if routing.cn_direct {
        // CN names are resolved where their DNS goes (dns-cn), then sent direct
        route_rules.push(json!({ "rule_set": ["geosite-cn"], "action": "resolve", "server": DNS_CN }));
        // A real answer can be used without a recoverable host (ECH, an application cache,
        // or a protocol that carries no name). Do not treat a CN IP alone as proof that
        // the destination is a CN domain; that could override a proxy-domain decision.
        let cn_sets = if real_ip.is_some() { vec!["geosite-cn"] } else { vec!["geosite-cn", "geoip-cn"] };
        route_rules.push(json!({ "rule_set": cn_sets, "outbound": TAG_DIRECT }));
    }
    // IP rules for connections made by name: only what no domain rule and no CN rule took is
    // resolved — through the tunnel — so mainland sites still open while the tunnel is down.
    route_rules.extend(rules::ip_rules_by_name(&routing.rules, final_out, TAG_DIRECT, DNS_REMOTE));
    // LAN-only names and reverse lookups stay local unless the user assigned a private DNS
    // server to a narrower suffix such as corp.local.
    let private_names = json!({ "domain_suffix": PRIVATE_DNS_SUFFIXES, "action": "predefined", "rcode": "NXDOMAIN" });
    let split_dns = split.as_ref().and_then(SplitTunnelSettings::dns_rule);
    let mut dns_rules = Vec::new();
    if split_dns.is_none() {
        dns_rules.push(private_names.clone());
    }
    dns_rules.push(json!({ "query_type": ["PTR"], "action": "predefined", "rcode": "NXDOMAIN" }));
    if !opts.ipv6 {
        // "no AAAA records": an empty NOERROR answer makes apps fall back to IPv4 immediately
        // instead of waiting on a v6 path that is switched off.
        dns_rules.push(json!({ "query_type": ["AAAA"], "action": "predefined", "rcode": "NOERROR" }));
    }
    dns_rules.extend(ai_guard_dns_rules);
    let user_dns = rules::dns_rules_with_real_ip(&routing.rules, DNS_CN, fakeip_server, DNS_REMOTE, real_ip.as_ref());
    if let Some((split, split_dns)) = split.as_ref().zip(split_dns) {
        dns_rules.extend(split.scoped_dns_rules(&routing));
        dns_rules.extend([split_dns, private_names]);
    }
    dns_rules.extend(corp_dns_rules);
    dns_rules.extend(user_dns);
    dns_rules.extend(rules::curated_dns_rules(&routing.rule_sets, fakeip_server, DNS_REMOTE, real_ip.as_ref()));
    if routing.cn_direct {
        dns_rules.push(json!({ "rule_set": ["geosite-cn"], "server": DNS_CN }));
    }
    if opts.fakeip {
        if let Some(mut real_ip) = real_ip {
            real_ip["server"] = json!(DNS_REMOTE);
            dns_rules.push(real_ip);
        }
        dns_rules.push(json!({ "query_type": ["A", "AAAA"], "server": DNS_FAKEIP }));
    }
    let mut rule_sets = Vec::new();
    if routing.cn_direct {
        rule_sets.push(
            json!({ "type": "local", "tag": "geosite-cn", "format": "binary", "path": rule_path("geosite-cn.srs") }),
        );
        rule_sets
            .push(json!({ "type": "local", "tag": "geoip-cn", "format": "binary", "path": rule_path("geoip-cn.srs") }));
    }
    // Bundled, hash-pinned local files. No remote download, so first run works offline.
    for file in rules::curated_rule_files(&routing.rule_sets) {
        let tag = file.trim_end_matches(".srs");
        rule_sets.push(json!({ "type": "local", "tag": tag, "format": "binary", "path": rule_path(file) }));
    }
    let rule_sets = Value::Array(rule_sets);
    let mut experimental = Map::new();
    experimental.insert(
        "clash_api".into(),
        json!({
            "external_controller": opts.clash_listen,
            "secret": opts.clash_secret.expose(),
            "access_control_allow_origin": ["http://tauri.localhost", "tauri://localhost"],
            "access_control_allow_private_network": false,
        }),
    );
    if let Some(cf) = &opts.cache_file {
        experimental.insert("cache_file".into(), json!({ "enabled": true, "path": cf, "store_fakeip": opts.fakeip }));
    }

    let mut tun = json!({
        "type": "tun", "tag": "tun-in", "interface_name": opts.tun_interface,
        "address": if opts.ipv6 {
            vec![Value::from("172.19.0.1/30"), Value::from("fdfe:dcba:9876::1/126")]
        } else {
            // no IPv6 address on the adapter: nothing can be routed over IPv6 (fail closed)
            vec![Value::from("172.19.0.1/30")]
        },
        "mtu": opts.tun_mtu, "auto_route": true, "strict_route": true,
    });
    if let Some(stack) = &opts.tun_stack {
        tun["stack"] = json!(stack);
    }
    if let Some(split) = &split {
        tun["route_address"] = json!(split.capture_routes(opts.ipv6));
    }
    if !exclude_cidrs.is_empty() {
        tun["route_exclude_address"] = json!(exclude_cidrs);
    }
    let mut inbounds = Vec::new();
    if opts.tun {
        inbounds.push(tun);
    }
    if let Some(port) = opts.mixed_port {
        // loopback only by default (audited); 允许局域网连接 widens it to the wildcard address
        let listen = if opts.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
        inbounds.push(json!({ "type": "mixed", "tag": "mixed-in", "listen": listen, "listen_port": port }));
    }
    inbounds.extend(cage_inbounds);
    let mut dns_servers = Vec::new();
    let mut remote = json!({ "type": "https", "tag": DNS_REMOTE, "detour": TAG_PROXY });
    let remote_needs_boot = fill_doh_server(&mut remote, &opts.remote_dns, Some(DNS_REMOTE_BOOT));
    if remote_needs_boot {
        // 仅当自定义远程 DoH 使用域名时才需要通过隧道内的引导解析器解析该域名
        dns_servers.push(json!({ "type": "https", "tag": DNS_REMOTE_BOOT, "server": "1.1.1.1", "detour": TAG_PROXY }));
    }
    dns_servers.push(remote);
    dns_servers.extend(ai_guard_dns_servers);
    // Direct by design, only for domains the CN split rule matches (they go direct anyway).
    // A custom CN provider's hostname resolves through the tunnel, never through itself.
    let mut cn = json!({ "type": "https", "tag": DNS_CN });
    fill_doh_server(&mut cn, &opts.cn_dns, Some(DNS_REMOTE));
    dns_servers.push(cn);
    if let Some(server) = split.as_ref().and_then(SplitTunnelSettings::dns_transport) {
        dns_servers.push(server);
    }
    dns_servers.extend(corp_dns_servers);
    if opts.fakeip {
        let mut fake = json!({ "type": "fakeip", "tag": DNS_FAKEIP, "inet4_range": "198.18.0.0/15" });
        if opts.ipv6 {
            fake["inet6_range"] = json!("fc00::/18");
        }
        dns_servers.push(fake);
    }

    let mut config = json!({
        "log": { "level": opts.log_level, "timestamp": true },
        "dns": {
            "servers": dns_servers,
            "rules": dns_rules,
            "final": DNS_REMOTE,
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": route_rules,
            "rule_set": rule_sets,
            "final": final_out,
            "auto_detect_interface": true,
            "find_process": true,
            // Anything not given an explicit resolver resolves through the tunnel (fail closed).
            "default_domain_resolver": { "server": DNS_REMOTE },
        },
        "experimental": experimental,
    });
    if !endpoints.is_empty() {
        config["endpoints"] = json!(endpoints);
    }
    Ok(Generated { config, node_tags: tags, group_members, warnings })
}

fn normalize_ai_guard_domains(raw: &[String]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for item in raw {
        if let Some(norm) = aiguard::normalize_domain(item) {
            set.insert(norm);
        }
    }
    set.into_iter().collect()
}

/// 生成 AI 防泄露（AI Guard）的最高优先级路由规则、专用固定出站 DoH 与仅 IPv4 DNS 规则。
///
/// * 仅当 `pinned_outbound_tag` 明确指向本次配置中存在的具体单节点或 `isp-exit` 时放行；
///   其余情况（`None`、节点缺失、或指向 `auto`/`proxy`/`direct`/策略组等非固定出站）一律 fail-closed 拒绝。
/// * 遥测屏蔽规则排在受保护放行规则之前。
/// * 放行态下：
///   - 生成专用 DoH 服务器 `dns-ai`（以及需要域名引导时的 `dns-ai-boot`），严格通过固定出站 `detour`，
///     绝不借道主 `proxy` 解析受保护 AI 域名；
///   - 在 `dns.rules` 中对 `AAAA` / `HTTPS` / `SVCB` 返回空 `NOERROR`，防止 IPv6 解析与 TLS ECH 绕过 `domain_suffix`；
///   - 在 `route.rules` 中使用 `action: "resolve"` + `server: "dns-ai"` + `strategy: "ipv4_only"`（不使用 sing-box 1.14
///     已废弃的 `dns.rules[].strategy`），在拨号前解析为 IPv4（兼顾远程代理防 IPv6 出站与 WireGuard 端点兼容），
///     紧跟 `ip_cidr: ["::/0"]` 拒绝规则与固定出站路由。
fn build_ai_guard_rules(
    ai_guard: Option<&AiGuardRouting>,
    node_tags: &[String],
    has_isp_exit: bool,
    fakeip: bool,
    remote_dns: &str,
    warnings: &mut Vec<String>,
) -> (Vec<Value>, Vec<Value>, Vec<Value>) {
    let Some(ag) = ai_guard else {
        return (Vec::new(), Vec::new(), Vec::new());
    };
    let protected = normalize_ai_guard_domains(&ag.protected_domains);
    if protected.is_empty() {
        return (Vec::new(), Vec::new(), Vec::new());
    }
    let telemetry = normalize_ai_guard_domains(&ag.telemetry_domains);

    let effective_pinned = match ag.pinned_outbound_tag.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(tag) if node_tags.iter().any(|t| t == tag) || (has_isp_exit && tag == TAG_ISP) => Some(tag.to_string()),
        Some(tag) => {
            warnings.push(format!(
                "ai_guard: pinned outbound '{tag}' is not available, fail-closed: rejecting AI traffic"
            ));
            None
        }
        None => None,
    };

    let mut route_rules = Vec::new();
    let mut dns_rules = Vec::new();
    let mut dns_servers = Vec::new();

    if !telemetry.is_empty() {
        route_rules.push(json!({ "domain_suffix": telemetry, "action": "reject" }));
        dns_rules.push(json!({ "domain_suffix": telemetry, "action": "predefined", "rcode": "NXDOMAIN" }));
    }

    match effective_pinned {
        Some(tag) => {
            let mut ai_dns = json!({ "type": "https", "tag": DNS_AI, "detour": tag });
            if fill_doh_server(&mut ai_dns, remote_dns, Some(DNS_AI_BOOT)) {
                dns_servers.push(json!({ "type": "https", "tag": DNS_AI_BOOT, "server": "1.1.1.1", "detour": tag }));
            }
            dns_servers.push(ai_dns);

            // 在拨号前强制经固定出站专用 DNS 仅做 IPv4 解析（禁止远程代理或 WireGuard 落到 IPv6）。
            route_rules.push(json!({
                "domain_suffix": protected,
                "action": "resolve",
                "server": DNS_AI,
                "strategy": "ipv4_only",
            }));
            // AI 流量严格拒绝 IPv6，且必须位于放行规则之前。
            route_rules.push(json!({
                "domain_suffix": protected,
                "ip_cidr": ["::/0"],
                "action": "reject",
            }));
            route_rules.push(json!({ "domain_suffix": protected, "outbound": tag }));

            // 屏蔽 AAAA 以及 HTTPS/SVCB（防 TLS ECH 外层 SNI 绕过 domain_suffix 阻断规则与 ipv6hint 泄露）。
            dns_rules.push(json!({
                "domain_suffix": protected,
                "query_type": ["AAAA", "HTTPS", "SVCB"],
                "action": "predefined",
                "rcode": "NOERROR",
            }));
            if fakeip {
                dns_rules.push(json!({
                    "domain_suffix": protected,
                    "query_type": ["A"],
                    "server": DNS_FAKEIP,
                }));
            }
            dns_rules.push(json!({
                "domain_suffix": protected,
                "server": DNS_AI,
            }));
        }
        None => {
            // AI 流量严格拒绝 IPv6。
            route_rules.push(json!({
                "domain_suffix": protected,
                "ip_cidr": ["::/0"],
                "action": "reject",
            }));
            // Fail-closed：严禁回退至 auto / proxy / direct。
            route_rules.push(json!({ "domain_suffix": protected, "action": "reject" }));
            dns_rules.push(json!({
                "domain_suffix": protected,
                "action": "predefined",
                "rcode": "NXDOMAIN",
            }));
        }
    }

    (route_rules, dns_rules, dns_servers)
}

fn real_ip_matcher(domains: &[String]) -> Option<Value> {
    if domains.is_empty() {
        return None;
    }
    let mut names = Vec::new();
    let mut suffixes = Vec::new();
    for domain in domains {
        if let Some(suffix) = domain.strip_prefix('*') {
            // A leading dot matches subdomains without matching the parent itself.
            suffixes.push(suffix);
        } else {
            names.push(domain.as_str());
        }
    }
    let mut matcher = json!({ "query_type": ["A", "AAAA"] });
    if !names.is_empty() {
        matcher["domain"] = json!(names);
    }
    if !suffixes.is_empty() {
        matcher["domain_suffix"] = json!(suffixes);
    }
    Some(matcher)
}

/// 收集并归一化企业 VPN 安全排除网段（来自自动检测的子网、网关端点 IP 与手动补充网段）。
fn collect_corp_exclude_cidrs(opts: &GenOptions, split: Option<&SplitTunnelSettings>) -> Vec<String> {
    let mut cidrs = BTreeSet::new();
    let mut push_cidr = |raw: &str| {
        let Some(normalized) = netguard::normalize_cidr(raw) else {
            return;
        };
        if !netguard::is_safe_exclude_cidr(&normalized) {
            return;
        }
        if !opts.ipv6 && normalized.contains(':') {
            return;
        }
        cidrs.insert(normalized);
    };

    for vpn in &opts.corp_vpns {
        for subnet in &vpn.subnets {
            // Explicit split traffic must still pass through the TUN and its
            // ordered rules. Learning the adapter must not grant a WFP bypass.
            if split.is_some_and(|s| {
                netguard::is_allowed_split_interface(&vpn.interface, Some(&s.interface))
                    && rules::Cidr::parse(subnet).is_some_and(|net| s.covers(net))
            }) {
                continue;
            }
            push_cidr(subnet);
        }
        for ep in &vpn.endpoint_ips {
            let trimmed = ep.trim();
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                let host_cidr = if ip.is_ipv4() { format!("{ip}/32") } else { format!("{ip}/128") };
                push_cidr(&host_cidr);
            } else {
                push_cidr(trimmed);
            }
        }
    }
    for extra in &opts.corp_vpn_manual.extra_cidrs {
        push_cidr(extra);
    }
    cidrs.into_iter().collect()
}

/// 归一化并校验企业 VPN 内网域名后缀，过滤空项、保留局域网裸后缀、IP、通用 TLD 与公共 DoH 域名。
fn normalize_corp_dns_suffix(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let without_star = trimmed.strip_prefix("*.").unwrap_or(trimmed);
    let normalized = without_star.trim_matches('.').to_ascii_lowercase();
    if normalized.is_empty()
        || PRIVATE_DNS_SUFFIXES.contains(&normalized.as_str())
        || normalized.parse::<IpAddr>().is_ok()
        || rules::check_direct_matcher("domain_suffix", &normalized).is_some()
    {
        return None;
    }
    Some(normalized)
}

/// The explicit split interface can only use its bound resolver. Other corporate
/// VPNs keep their suffix-scoped direct DNS outside the captured split ranges.
fn collect_corp_dns(opts: &GenOptions, mut split: Option<&mut SplitTunnelSettings>) -> (Vec<Value>, Vec<Value>) {
    let mut servers = Vec::new();
    let mut dns_rules = Vec::new();
    if !opts.dns_hijack && opts.ai_guard.is_none() {
        return (servers, dns_rules);
    }
    let mut extra_domains = opts.corp_vpn_manual.extra_domains.iter();

    for vpn in &opts.corp_vpns {
        let bound =
            split.as_deref().is_some_and(|s| netguard::is_allowed_split_interface(&vpn.interface, Some(&s.interface)));
        if bound && split.as_deref().is_some_and(|s| s.dns_server.is_some()) {
            continue;
        }
        let Some(dns_ip) = vpn.dns_servers.iter().find_map(|raw| {
            let ip = raw.trim().parse::<IpAddr>().ok()?.to_canonical();
            if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
                return None;
            }
            if !opts.ipv6 && ip.is_ipv6() {
                return None;
            }
            // A direct transport must never reach a captured DNS address,
            // even when a different VPN also advertises that address.
            if split.as_deref().is_some_and(|s| s.contains_ip(ip) != bound) {
                return None;
            }
            Some(ip.to_string())
        }) else {
            continue;
        };

        let mut seen = HashSet::new();
        let suffixes: Vec<_> = vpn
            .dns_suffixes
            .iter()
            .chain(extra_domains.by_ref())
            .filter_map(|raw| normalize_corp_dns_suffix(raw))
            .filter(|s| seen.insert(s.clone()))
            .collect();
        if let Some(split) = split.as_deref_mut().filter(|_| bound) {
            split.discover_dns(dns_ip, suffixes);
            continue;
        }
        if suffixes.is_empty() {
            continue;
        }

        let tag = format!("dns-corp-{}", servers.len());
        servers.push(json!({
            "type": "udp",
            "tag": tag,
            "server": dns_ip,
            "server_port": 53,
            "detour": TAG_DIRECT,
        }));
        dns_rules.push(json!({
            "domain_suffix": suffixes,
            "action": "route",
            "server": tag,
        }));
    }

    (servers, dns_rules)
}

/// 将 DoH 预设 IP 或自定义 `https://...` URL 填充为 sing-box 1.14.4 支持的
/// `server` / `server_port` / `path` 字段；仅当 host 为域名时附加 `domain_resolver`。
fn fill_doh_server(obj: &mut Value, spec: &str, domain_resolver: Option<&str>) -> bool {
    // Use the same URL semantics as normalize_doh_url, including scheme case,
    // bracketed IPv6 and a query immediately following the authority.
    let Ok(url) = url::Url::parse(spec.trim()) else {
        obj["server"] = json!(spec);
        return false;
    };
    let host = url.host_str().unwrap_or_default().trim_matches(['[', ']']);
    obj["server"] = json!(host);
    if let Some(p) = url.port() {
        obj["server_port"] = json!(p);
    }
    if url.path() != "/" || url.query().is_some() || spec.trim_end().ends_with('/') {
        obj["path"] = json!(&url[url::Position::BeforePath..]);
    }
    let is_ip = host.parse::<std::net::IpAddr>().is_ok();
    if !is_ip {
        if let Some(dr) = domain_resolver {
            obj["domain_resolver"] = json!({ "server": dr });
            return true;
        }
    }
    false
}

fn provisions_probe_inbound(o: &GenOptions) -> bool {
    o.cages.iter().any(|c| c.cage.enabled) || (o.ai_guard.is_some() && o.cage_probe_port.is_some())
}

fn validate_opts(o: &GenOptions) -> Result<()> {
    let addr: std::net::SocketAddr =
        o.clash_listen.parse().map_err(|_| Error::Invalid("clash_listen must be ip:port".into()))?;
    if !addr.ip().is_loopback() {
        return Err(Error::Invalid("clash_api must listen on loopback only".into()));
    }
    if addr.port() == 0 {
        return Err(Error::Invalid("clash_api requires a nonzero port".into()));
    }
    if o.mixed_port == Some(addr.port())
        && addr.is_ipv4()
        && (o.allow_lan || addr.ip() == std::net::Ipv4Addr::LOCALHOST)
    {
        return Err(Error::Invalid("system proxy and clash_api cannot share a listen address".into()));
    }
    if o.clash_secret.expose().len() < 32 {
        return Err(Error::Invalid("clash secret too short".into()));
    }
    if !o.tun && o.mixed_port.is_none() {
        return Err(Error::Invalid("no inbound (neither TUN nor the system proxy listener)".into()));
    }
    if o.mixed_port.is_some_and(|p| p < traffic::MIN_PROXY_PORT) {
        return Err(Error::Invalid("system proxy port must be >= 1024".into()));
    }
    if o.allow_lan && o.mixed_port.is_none() {
        return Err(Error::Invalid("allow_lan needs the local proxy listener".into()));
    }
    cage::validate(o.cages.iter().map(|c| &c.cage)).map_err(Error::Invalid)?;
    if provisions_probe_inbound(o) {
        let probe = o
            .cage_probe_port
            .ok_or_else(|| Error::Invalid("cage probe port is required while a cage is enabled".into()))?;
        let mut ports = vec![probe, addr.port()];
        ports.extend(o.cages.iter().filter(|c| c.cage.enabled).map(|c| c.port));
        ports.extend(o.mixed_port);
        for p in &ports {
            if *p < traffic::MIN_PROXY_PORT {
                return Err(Error::Invalid(format!("cage port {p} must be >= 1024")));
            }
        }
        let mut seen = HashSet::new();
        for p in ports {
            if !seen.insert(p) {
                return Err(Error::Invalid(format!(
                    "port {p} is used twice (cages, probe, system proxy and clash_api must differ)"
                )));
            }
        }
    }
    // Preset IPs need no resolution; custom URLs must be valid HTTPS DoH endpoints and are
    // bootstrapped through in-tunnel resolvers (see generate / audit_dns).
    if !traffic::is_remote_server(&o.remote_dns) && traffic::normalize_doh_url(&o.remote_dns).is_err() {
        return Err(Error::Invalid(format!("remote DNS {} is not a preset or a valid DoH URL", o.remote_dns)));
    }
    if !traffic::is_cn_server(&o.cn_dns) && traffic::normalize_doh_url(&o.cn_dns).is_err() {
        return Err(Error::Invalid(format!("CN DNS {} is not a preset or a valid DoH URL", o.cn_dns)));
    }
    Ok(())
}

fn isp_outbound(i: &IspExit, detour: &str) -> Result<Value> {
    let ty = match i.protocol.as_str() {
        "socks" | "socks5" => "socks",
        "http" => "http",
        p => return Err(Error::Unsupported(format!("isp exit protocol {p}"))),
    };
    let server = crate::node::parse_server(i.server.trim())?;
    if i.port == 0 {
        return Err(Error::Invalid("ISP exit requires a nonzero port".into()));
    }
    let mut ob = json!({ "type": ty, "tag": TAG_ISP, "server": server, "server_port": i.port, "detour": detour });
    if let Some(u) = &i.username {
        ob["username"] = json!(u);
    }
    if let Some(p) = &i.password {
        ob["password"] = json!(p.expose());
    }
    Ok(ob)
}

/// Our own Hy2 servers use self-signed certificates, so a node from our subscription must be
/// pinned. Third-party Hy2 without a pin uses normal CA verification instead.
fn is_unpinned_hy2(n: &Node) -> bool {
    matches!(&n.kind, NodeKind::Hysteria2 { certificate_sha256: None, public_key_sha256: None, .. })
}

fn tls_json(t: &Tls, server: &str) -> Value {
    let mut tls = json!({ "enabled": true, "server_name": t.sni.clone().unwrap_or_else(|| server.to_string()) });
    if !t.alpn.is_empty() {
        tls["alpn"] = json!(t.alpn);
    }
    if let Some(fp) = &t.fingerprint {
        tls["utls"] = json!({ "enabled": true, "fingerprint": fp });
    }
    if t.insecure {
        tls["insecure"] = json!(true);
    }
    tls
}

/// `pinned_host`: the node's server name when `server` was replaced by a pinned IP, so the WS
/// Host header still names the site (CDN fronting keeps working).
fn transport_json(ob: &mut Value, t: &Transport, pinned_host: Option<&str>) {
    match t {
        Transport::Tcp => {}
        Transport::Ws { path, host, max_early_data } => {
            let mut v = json!({ "type": "ws", "path": path });
            if let Some(h) = host.as_deref().or(pinned_host) {
                v["headers"] = json!({ "Host": h });
            }
            if let Some(ed) = max_early_data {
                v["max_early_data"] = json!(ed);
                v["early_data_header_name"] = json!("Sec-WebSocket-Protocol");
            }
            ob["transport"] = v;
        }
        Transport::Grpc { service_name } => {
            ob["transport"] = json!({ "type": "grpc", "service_name": service_name });
        }
        Transport::HttpUpgrade { path, host } => {
            let mut v = json!({ "type": "httpupgrade", "path": path });
            if let Some(h) = host.as_deref().or(pinned_host) {
                v["host"] = json!(h);
            }
            ob["transport"] = v;
        }
    }
}

fn is_wireguard_entry(v: &Value) -> bool {
    v["type"] == "wireguard" && v.get("peers").is_some()
}

/// Node outbound, or the WireGuard endpoint entry (sing-box 1.14 has no WireGuard outbound).
fn node_outbound_or_endpoint(n: &Node, opts: &GenOptions) -> Result<Value> {
    if matches!(&n.kind, NodeKind::Wireguard { .. }) {
        return wireguard_endpoint(n, opts);
    }
    node_outbound(n, opts)
}

fn pinned_peer_address(server: &str, opts: &GenOptions) -> Result<String> {
    if server.parse::<IpAddr>().is_ok() {
        return Ok(server.to_string());
    }
    opts.pinned_ips
        .get(&server.to_ascii_lowercase())
        .map(|ip| ip.to_string())
        .ok_or_else(|| Error::Unsupported(UNPINNED.into()))
}

fn wireguard_endpoint(n: &Node, opts: &GenOptions) -> Result<Value> {
    use crate::wireguard as wg;
    let NodeKind::Wireguard { private_key, local_address, mtu, peers } = &n.kind else {
        return Err(Error::Invalid("not a wireguard node".into()));
    };
    // Saved nodes can bypass share-link and Clash parsing. Reject the entire endpoint
    // before its tag enters any selector if even one peer is unusable.
    let private_key = wg::normalize_key(private_key, "private key")?;
    let local_address = wg::normalize_local_addresses(local_address)?;
    if mtu.is_some_and(|m| !wg::MTU_RANGE.contains(&m)) {
        return Err(Error::Invalid("invalid wireguard mtu".into()));
    }
    if peers.is_empty() || peers.len() > wg::MAX_PEERS {
        return Err(Error::Invalid("invalid wireguard peer count".into()));
    }
    let mut peer_json = Vec::with_capacity(peers.len());
    for p in peers {
        if p.port == 0 {
            return Err(Error::Invalid("node requires a nonzero port".into()));
        }
        let allowed: Vec<String> = if p.allowed_ips.is_empty() {
            wg::DEFAULT_ALLOWED_IPS.iter().map(|s| s.to_string()).collect()
        } else {
            p.allowed_ips.iter().map(|a| wg::normalize_cidr(a)).collect::<Result<_>>()?
        };
        let public_key = wg::normalize_key(&p.public_key, "public key")?;
        let mut pj = json!({
            "address": pinned_peer_address(&p.server, opts)?,
            "port": p.port,
            "public_key": public_key,
            "allowed_ips": allowed,
        });
        if let Some(psk) = p.pre_shared_key.as_deref().filter(|k| !k.is_empty()) {
            pj["pre_shared_key"] = json!(wg::normalize_key(psk, "pre-shared key")?);
        }
        if let Some(r) = p.reserved {
            pj["reserved"] = json!(r);
        }
        if let Some(k) = p.persistent_keepalive.filter(|&k| k != 0) {
            pj["persistent_keepalive_interval"] = json!(k);
        }
        peer_json.push(pj);
    }
    let mut ep = json!({
        "type": "wireguard",
        "tag": n.name,
        "address": local_address,
        "private_key": private_key,
        "peers": peer_json,
    });
    if let Some(m) = mtu {
        ep["mtu"] = json!(m);
    }
    Ok(ep)
}

fn node_outbound(n: &Node, opts: &GenOptions) -> Result<Value> {
    if n.port == 0 && !matches!(&n.kind, NodeKind::Hysteria2 { server_ports, .. } if !server_ports.is_empty()) {
        return Err(Error::Invalid("node requires a nonzero port".into()));
    }
    let pin =
        if n.server.parse::<IpAddr>().is_ok() { None } else { opts.pinned_ips.get(&n.server.to_ascii_lowercase()) };
    if pin.is_none() && n.server.parse::<IpAddr>().is_err() {
        // Never let sing-box resolve a node name: its only option would be a resolver outside
        // the tunnel (the tunnel does not exist yet). The client pins names via foreign DoH.
        return Err(Error::Unsupported(UNPINNED.into()));
    }
    let pinned_host = pin.map(|_| n.server.as_str());
    let server = pin.map(|ip| ip.to_string()).unwrap_or_else(|| n.server.clone());
    // an IP either way: nothing to resolve at connect time (no domain_resolver)
    let base = |ty: &str| json!({ "type": ty, "tag": n.name, "server": server, "server_port": n.port });
    match &n.kind {
        NodeKind::Vless { uuid, flow, security, transport } => {
            let mut ob = base("vless");
            ob["uuid"] = json!(uuid);
            ob["packet_encoding"] = json!("xudp");
            if let Some(f) = flow {
                ob["flow"] = json!(f);
            }
            match security {
                VlessSecurity::None => {}
                VlessSecurity::Tls { sni, fingerprint, alpn, insecure } => {
                    let t = Tls {
                        sni: sni.clone(),
                        fingerprint: fingerprint.clone(),
                        alpn: alpn.clone(),
                        insecure: *insecure,
                    };
                    ob["tls"] = tls_json(&t, &n.server);
                }
                VlessSecurity::Reality { sni, public_key, short_id, fingerprint } => {
                    ob["tls"] = json!({
                        "enabled": true, "server_name": sni,
                        "utls": { "enabled": true, "fingerprint": fingerprint },
                        "reality": { "enabled": true, "public_key": public_key, "short_id": short_id },
                    });
                }
            }
            transport_json(&mut ob, transport, pinned_host);
            Ok(ob)
        }
        NodeKind::Vmess { uuid, alter_id, cipher, tls, transport } => {
            let mut ob = base("vmess");
            ob["uuid"] = json!(uuid);
            ob["security"] = json!(cipher);
            ob["alter_id"] = json!(alter_id);
            ob["packet_encoding"] = json!("xudp");
            if let Some(t) = tls {
                ob["tls"] = tls_json(t, &n.server);
            }
            transport_json(&mut ob, transport, pinned_host);
            Ok(ob)
        }
        NodeKind::Trojan { password, tls, transport } => {
            let mut ob = base("trojan");
            ob["password"] = json!(password);
            ob["tls"] = tls_json(tls, &n.server);
            transport_json(&mut ob, transport, pinned_host);
            Ok(ob)
        }
        NodeKind::Shadowsocks { method, password } => {
            let mut ob = base("shadowsocks");
            ob["method"] = json!(method);
            ob["password"] = json!(password);
            Ok(ob)
        }
        NodeKind::Tuic { uuid, password, congestion_control, udp_relay_mode, tls } => {
            let mut ob = base("tuic");
            ob["uuid"] = json!(uuid);
            ob["password"] = json!(password);
            if let Some(c) = congestion_control {
                ob["congestion_control"] = json!(c);
            }
            if let Some(m) = udp_relay_mode {
                ob["udp_relay_mode"] = json!(m);
            }
            let mut t = tls.clone();
            if t.alpn.is_empty() {
                t.alpn = vec!["h3".into()];
            }
            t.fingerprint = None; // QUIC: uTLS not applicable
            ob["tls"] = tls_json(&t, &n.server);
            Ok(ob)
        }
        NodeKind::Anytls { password, tls, idle_session_check_interval, idle_session_timeout, min_idle_session } => {
            let mut ob = base("anytls");
            ob["password"] = json!(password);
            if let Some(v) = idle_session_check_interval {
                ob["idle_session_check_interval"] = json!(v);
            }
            if let Some(v) = idle_session_timeout {
                ob["idle_session_timeout"] = json!(v);
            }
            if let Some(v) = min_idle_session {
                ob["min_idle_session"] = json!(v);
            }
            ob["tls"] = tls_json(tls, &n.server);
            Ok(ob)
        }
        NodeKind::Hysteria2 {
            password,
            sni,
            certificate_sha256,
            public_key_sha256,
            obfs_password,
            insecure,
            default_up_mbps,
            default_down_mbps,
            server_ports,
            hop_interval,
        } => {
            let mut tls = json!({ "enabled": true, "server_name": sni.clone().unwrap_or_else(|| n.server.clone()) });
            if let Some(pin) = certificate_sha256.as_ref().filter(|_| public_key_sha256.is_none()) {
                if !opts.core_version.supports_certificate_sha256() {
                    return Err(Error::Unsupported(format!(
                        "certificate pinning needs sing-box >= {}, core is {}",
                        CoreVersion::CERT_SHA256_MIN,
                        opts.core_version
                    )));
                }
                tls["certificate_sha256"] = json!([pin]);
            }
            if let Some(pk) = public_key_sha256 {
                if !opts.core_version.supports_public_key_sha256() {
                    return Err(Error::Unsupported(format!(
                        "public-key pinning needs sing-box >= {}, core is {}",
                        CoreVersion::PUBKEY_SHA256_MIN,
                        opts.core_version
                    )));
                }
                tls["certificate_public_key_sha256"] = json!([pk]);
            }
            if *insecure && certificate_sha256.is_none() && public_key_sha256.is_none() {
                tls["insecure"] = json!(true);
            }
            let mut ob = base("hysteria2");
            // 端口跳跃时 server_ports 与 sing-box 的 server_port 字段互斥，必须移除 server_port
            if !server_ports.is_empty() {
                if let Some(map) = ob.as_object_mut() {
                    map.remove("server_port");
                }
                ob["server_ports"] = json!(server_ports);
                if let Some(interval) = hop_interval {
                    ob["hop_interval"] = json!(interval);
                }
            }
            // 用户手动配置 Brutal 带宽优先，其次回退订阅默认带宽
            let manual_bw = n.hy2_bandwidth_key().and_then(|key| opts.hy2_bandwidth.get(&key));
            let up_mbps = manual_bw.map(|b| u32::from(b.up_mbps.get())).or(*default_up_mbps);
            let down_mbps = manual_bw.map(|b| u32::from(b.down_mbps.get())).or(*default_down_mbps);
            if let Some(up) = up_mbps {
                ob["up_mbps"] = json!(up);
            }
            if let Some(down) = down_mbps {
                ob["down_mbps"] = json!(down);
            }
            ob["password"] = json!(password);
            ob["tls"] = tls;
            if let Some(op) = obfs_password {
                ob["obfs"] = json!({ "type": "salamander", "password": op });
            }
            Ok(ob)
        }
        // WireGuard is emitted as an endpoint (see `wireguard_endpoint`).
        NodeKind::Wireguard { .. } => wireguard_endpoint(n, opts),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> GenOptions {
        GenOptions::new(
            CoreVersion::parse(crate::PINNED_SING_BOX_VERSION).unwrap(),
            Secret::new("demo-pass ".repeat(4)),
            "rules",
        )
    }

    fn node(name: &str) -> Node {
        Node {
            name: name.into(),
            server: "192.0.2.1".into(),
            port: 443,
            kind: NodeKind::Trojan { password: "alpha-pass".into(), tls: Tls::default(), transport: Transport::Tcp },
            source: String::new(),
        }
    }

    fn grouped(members: &[&str]) -> GenOptions {
        let mut opts = options();
        opts.routing = serde_json::from_value(json!({
            "groups": [{
                "id": "sample", "name": "sample-group", "type": "fallback",
                "members": members, "failClosed": true
            }],
            "rules": [
                {"id": "host", "kind": "domainSuffix", "value": "*.Demo.Test.", "action": "proxy", "group": "sample"},
                {"id": "v4", "kind": "ipCidr", "value": "::ffff:192.0.2.7/120", "action": "proxy", "group": "sample"},
                {"id": "v6", "kind": "ipCidr", "value": "2001:db8::7/64", "action": "proxy", "group": "sample"}
            ]
        }))
        .unwrap();
        opts
    }

    fn assert_references(config: &Value) {
        let outbounds = config["outbounds"].as_array().unwrap();
        let endpoints: &[Value] = config["endpoints"].as_array().map(Vec::as_slice).unwrap_or(&[]);
        let tags: HashSet<_> = outbounds.iter().chain(endpoints).map(|ob| ob["tag"].as_str().unwrap()).collect();
        assert_eq!(tags.len(), outbounds.len() + endpoints.len());
        assert!(tags.contains(config["route"]["final"].as_str().unwrap()));
        for ob in outbounds {
            if let Some(members) = ob["outbounds"].as_array() {
                assert!(!members.is_empty());
                assert!(members.iter().all(|m| m != TAG_DIRECT && tags.contains(m.as_str().unwrap())));
                if let Some(default) = ob.get("default") {
                    assert!(members.contains(default));
                }
            }
            if let Some(detour) = ob["detour"].as_str() {
                assert!(tags.contains(detour));
            }
        }
        let servers = config["dns"]["servers"].as_array().unwrap();
        let dns: HashSet<_> = servers.iter().map(|s| s["tag"].as_str().unwrap()).collect();
        assert_eq!(servers.len(), dns.len());
        assert!(dns.contains(config["dns"]["final"].as_str().unwrap()));
        for server in servers {
            if let Some(detour) = server["detour"].as_str() {
                assert!(tags.contains(detour));
            }
        }
        for entry in servers.iter().chain(outbounds) {
            if let Some(resolver) = entry["domain_resolver"]["server"].as_str() {
                assert!(dns.contains(resolver));
                assert_ne!(entry["tag"], resolver);
            }
        }
        for rule in
            config["route"]["rules"].as_array().unwrap().iter().chain(config["dns"]["rules"].as_array().unwrap())
        {
            if let Some(out) = rule["outbound"].as_str() {
                assert!(tags.contains(out), "{rule}");
            }
            if let Some(server) = rule["server"].as_str() {
                assert!(dns.contains(server), "{rule}");
            }
        }
    }

    fn wg_node(name: &str, server: &str) -> Node {
        Node {
            name: name.into(),
            server: server.into(),
            port: 51820,
            kind: NodeKind::Wireguard {
                private_key: crate::test_fixtures::fx("[[fake:key-0]]").into(),
                local_address: vec!["10.0.0.2/32".into(), "fd00::2/128".into()],
                mtu: Some(1408),
                peers: vec![crate::wireguard::WireguardPeer {
                    server: server.into(),
                    port: 51820,
                    public_key: crate::test_fixtures::fx("[[fake:key-1]]").into(),
                    pre_shared_key: None,
                    allowed_ips: vec![],
                    reserved: Some([1, 2, 3]),
                    persistent_keepalive: Some(25),
                }],
            },
            source: "manual".into(),
        }
    }

    #[test]
    fn wireguard_local_checker() {
        use crate::test_fixtures::fx;
        let private = fx("[[fake:key-7]]");
        let public = fx("[[fake:key-1]]");
        let psk = fx("[[fake:key-2]]");
        let link = format!("wg://{private}@[2001:db8::1]:51820?ip=10.0.0.2&ipv6=fd00::2&pk={public}&psk={psk}&reserved=1,2,3&keepalive=25&mtu=1408#entry");
        let mut nodes = crate::subscription::parse_subscription(&link).unwrap().nodes;
        let clash = format!(
            "proxies:
  - name: exit
    type: wireguard
    ip: 10.0.0.3
    ipv6: fd00::3
    private-key: {private}
    port: 51820
    mtu: 0
    peers:
      - server: '[2001:db8::2]'
        public-key: {public}
        allowed-ips: ['::/0']
      - server: second.example.test
        public-key: {psk}
        allowed-ips: [0.0.0.0/0]"
        );
        nodes.extend(crate::clash_yaml::parse(&clash).unwrap().nodes);
        let mut opts = options();
        opts.cache_file = None;
        opts.routing.cn_direct = false;
        opts.pinned_ips.insert("second.example.test".into(), "192.0.2.2".parse().unwrap());

        let plain = generate(&nodes, &opts).unwrap();
        assert_eq!(plain.node_tags, ["entry", "exit"]);
        let eps = plain.config["endpoints"].as_array().unwrap();
        assert_eq!(eps.len(), 2);
        assert_eq!(eps[0]["peers"][0]["reserved"], json!([1, 2, 3]));
        assert_eq!(eps[1]["peers"][1]["address"], "192.0.2.2");
        assert!(eps[1].get("mtu").is_none());
        check_wireguard_config(&plain.config);

        opts.dns_hijack = false;
        for exit_kind in ["server", "node"] {
            opts.isp_exit = Some(IspExit {
                enabled: true,
                exit_kind: exit_kind.into(),
                protocol: "http".into(),
                server: "192.0.2.9".into(),
                exit_node: Some("exit".into()),
                ..IspExit::default()
            });
            let config = generate(&nodes, &opts).unwrap().config;
            let outbounds = config["outbounds"].as_array().unwrap();
            let auto = outbounds.iter().find(|o| o["tag"] == TAG_AUTO).unwrap();
            assert!(auto["outbounds"].as_array().unwrap().iter().any(|m| m == "entry"));
            assert_eq!(config["route"]["final"], TAG_ISP);
            let exits = if exit_kind == "node" { config["endpoints"].as_array().unwrap() } else { outbounds };
            let exit = exits.iter().find(|e| e["tag"] == TAG_ISP).unwrap();
            assert_eq!(exit["detour"], TAG_PROXY);
            let rules = config["route"]["rules"].as_array().unwrap();
            assert!(rules.iter().any(|r| r["protocol"] == "dns" && r["outbound"] == TAG_PROXY));
            assert!(rules.iter().any(|r| r["ip_cidr"] == json!(rules::PUBLIC_DNS_NETS) && r["outbound"] == TAG_PROXY));
            assert!(rules
                .iter()
                .any(|r| r["domain_suffix"] == json!(rules::PUBLIC_DOH_HOSTS) && r["outbound"] == TAG_PROXY));
            check_wireguard_config(&config);
        }

        let mut grouped = grouped(&["entry"]);
        grouped.cache_file = None;
        grouped.routing.cn_direct = false;
        grouped.pinned_ips = opts.pinned_ips;
        grouped.isp_exit = opts.isp_exit;
        grouped.isp_exit.as_mut().unwrap().entry_group = Some("sample".into());
        let config = generate(&nodes, &grouped).unwrap().config;
        assert_eq!(config["endpoints"][1]["detour"], "group-sample");
        assert_eq!(config["route"]["final"], TAG_ISP);
        check_wireguard_config(&config);
    }

    fn check_wireguard_config(config: &Value) {
        assert_references(config);
        assert!(crate::killswitch::audit(config).is_empty());
        // External validation is opt-in: CI runs unit tests before installing sing-box,
        // and a PATH lookup on Windows can fail in unexpected ways.
        let binary = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bin").join(if cfg!(windows) {
            "sing-box.exe"
        } else {
            "sing-box"
        });
        let Some(binary) = std::env::var_os("OFVPN_TEST_SING_BOX")
            .map(std::path::PathBuf::from)
            .or_else(|| binary.is_file().then_some(binary))
        else {
            return;
        };
        let binary = binary.canonicalize().expect("sing-box checker must be a local file path");
        let path = std::env::temp_dir().join(format!("ofvpn-wg-{}.json", rand::random::<u64>()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&path).unwrap();
        let result = serde_json::to_writer(file, config)
            .map(|_| std::process::Command::new(binary).args(["check", "-c"]).arg(&path).output());
        std::fs::remove_file(path).unwrap();
        let output = result.unwrap().expect("could not run sing-box check");
        assert!(output.status.success(), "sing-box check failed");
    }

    #[test]
    fn wireguard_bad_saved_nodes_are_skipped_before_selection() {
        let mut nodes = vec![node("demo-node")];
        for i in 0..10 {
            let mut n = wg_node(&format!("bad-{i}"), "192.0.2.1");
            let NodeKind::Wireguard { private_key, local_address, mtu, peers } = &mut n.kind else { unreachable!() };
            match i {
                0 => *private_key = "invalid".into(),
                1 => peers[0].public_key.clear(),
                2 => peers[0].pre_shared_key = Some("invalid".into()),
                3 => local_address.push("10.0.0.2/24".into()),
                4 => local_address.push("fd00::1/129".into()),
                5 => *mtu = Some(65536),
                6 => peers[0].allowed_ips.push("192.0.2.1/40".into()),
                7 => peers[0].port = 0,
                8 => local_address.clear(),
                _ => peers.clear(),
            }
            nodes.push(n);
        }
        nodes.push(wg_node("usable", "2001:db8::1"));
        let g = generate(&nodes, &options()).unwrap();
        assert_eq!(g.node_tags, ["demo-node", "usable"]);
        assert_eq!(g.warnings.len(), 10);
        assert_eq!(g.config["endpoints"].as_array().unwrap().len(), 1);
        assert_references(&g.config);
    }

    #[test]
    fn wireguard_bad_exit_is_not_bypassed_or_logged_with_keys() {
        let private = crate::test_fixtures::fx("[[fake:key-7]]");
        let psk = crate::test_fixtures::fx("[[fake:key-2]]");
        let mut bad = wg_node("bad-exit", "192.0.2.1");
        let NodeKind::Wireguard { private_key, peers, .. } = &mut bad.kind else { unreachable!() };
        *private_key = private.into();
        peers[0].pre_shared_key = Some(format!("{psk}!"));
        let nodes = [node("demo-node"), bad];
        let mut opts = options();
        let g = generate(&nodes, &opts).unwrap();
        assert_eq!(g.node_tags, ["demo-node"]);
        assert_eq!(g.warnings.len(), 1);
        opts.isp_exit = Some(IspExit {
            enabled: true,
            exit_kind: "node".into(),
            exit_node: Some("bad-exit".into()),
            ..IspExit::default()
        });
        let error = generate(&nodes, &opts).unwrap_err();
        assert!(error.to_string().contains("exit node"));
        for text in [format!("{g:?}"), error.to_string(), format!("{error:?}")] {
            assert!(!text.contains(private) && !text.contains(psk));
        }
    }

    #[test]
    fn wireguard_all_peers_must_be_pinned_and_normalized() {
        use base64::{
            engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
            Engine,
        };
        let mut n = wg_node("wg", "2001:db8::1");
        let NodeKind::Wireguard { private_key, local_address, peers, .. } = &mut n.kind else { unreachable!() };
        *private_key = URL_SAFE_NO_PAD.encode([251; 32]);
        *local_address = vec!["10.0.0.2".into(), "fd00::1".into()];
        let mut second = peers[0].clone();
        second.server = "Second.example.test".into();
        second.public_key = URL_SAFE_NO_PAD.encode([252; 32]);
        second.pre_shared_key = Some(URL_SAFE_NO_PAD.encode([253; 32]));
        second.allowed_ips = vec!["fd00::3".into()];
        second.persistent_keepalive = Some(0);
        peers.push(second);
        let nodes = [node("demo-node"), n];
        let mut opts = options();
        let g = generate(&nodes, &opts).unwrap();
        assert_eq!(g.node_tags, ["demo-node"]);
        assert!(g.config.get("endpoints").is_none());
        opts.pinned_ips.insert("second.example.test".into(), "2001:db8::2".parse().unwrap());
        let g = generate(&nodes, &opts).unwrap();
        let endpoint = &g.config["endpoints"][0];
        assert!(endpoint["private_key"] == STANDARD.encode([251; 32]));
        assert_eq!(endpoint["address"], json!(["10.0.0.2/32", "fd00::1/128"]));
        let peer = &endpoint["peers"][1];
        assert_eq!(peer["address"], "2001:db8::2");
        assert_eq!(peer["allowed_ips"], json!(["fd00::3/128"]));
        assert!(peer["public_key"] == STANDARD.encode([252; 32]));
        assert!(peer["pre_shared_key"] == STANDARD.encode([253; 32]));
        assert!(peer.get("persistent_keepalive_interval").is_none());
        assert_references(&g.config);
    }

    #[test]
    fn wireguard_secrets_stay_out_of_debug_and_warnings() {
        let private = crate::test_fixtures::fx("[[fake:key-7]]");
        let public = crate::test_fixtures::fx("[[fake:key-1]]");
        let psk = crate::test_fixtures::fx("[[fake:key-2]]");
        let link = format!("wg://{private}@192.0.2.1:51820?pk={public}&ip=10.0.0.2&psk={psk}");
        let fetched = crate::subscription::Fetched { body: format!("{link}\n{link}!"), userinfo: None };
        let report = crate::subscription::parse_subscription(&fetched.body).unwrap();
        assert_eq!(report.nodes.len(), 1);
        assert_eq!(report.skipped, ["WireGuard"]);
        let n = &report.nodes[0];
        let NodeKind::Wireguard { peers, .. } = &n.kind else { unreachable!() };
        let g = generate(&report.nodes, &options()).unwrap();
        assert!(g.config["endpoints"][0]["private_key"] == private);
        assert!(g.config["endpoints"][0]["peers"][0]["pre_shared_key"] == psk);
        for text in [
            format!("{fetched:?}"),
            format!("{report:#?}"),
            format!("{n:?}"),
            format!("{:?}", n.kind),
            format!("{peers:?}"),
            format!("{g:#?}"),
            format!("{:?}", report.warnings),
        ] {
            assert!(!text.contains(private) && !text.contains(psk));
        }
    }

    #[test]
    fn wireguard_audit_checks_peer_pins_and_shared_tag_namespace() {
        let g = generate(&[node("demo-node"), wg_node("wg", "2001:db8::1")], &options()).unwrap();
        let audit = crate::killswitch::audit_outbounds;
        assert!(audit(&g.config).is_empty());
        assert!(crate::split_tunnel::audit(&g.config).is_ok());
        for (key, value) in [
            ("tag", json!(split_tunnel::DATA_TAG)),
            ("bind_interface", json!("Ethernet")),
            ("domain_resolver", json!({"server": split_tunnel::DNS_TAG})),
        ] {
            let mut invalid = g.config.clone();
            invalid["endpoints"][0][key] = value;
            assert!(crate::split_tunnel::audit(&invalid).is_err());
        }
        let mut duplicate = g.config.clone();
        let ep = duplicate["endpoints"][0].clone();
        duplicate["endpoints"].as_array_mut().unwrap().push(ep);
        assert!(!audit(&duplicate).is_empty());
        duplicate["endpoints"][1]["tag"] = json!("demo-node");
        assert!(!audit(&duplicate).is_empty());
        let mut misplaced = g.config.clone();
        let ep = misplaced["endpoints"].as_array_mut().unwrap().pop().unwrap();
        misplaced["outbounds"].as_array_mut().unwrap().push(ep);
        assert!(!audit(&misplaced).is_empty());
        for peers in [
            json!([]),
            json!(null),
            json!([{"address": "192.0.2.2", "port": 0}]),
            json!([{"address": "192.0.2.1", "port": 51820}, {"address": "unpinned.example.test", "port": 51820}]),
        ] {
            let mut config = g.config.clone();
            config["endpoints"][0]["peers"] = peers;
            assert!(!audit(&config).is_empty());
        }
    }

    #[test]
    fn wireguard_nodes_become_endpoints_and_join_selectors() {
        let g = generate(&[node("demo-node"), wg_node("wg-node", "wg.example.test")], &options()).unwrap();
        assert!(g.config.get("endpoints").is_none(), "unpinned hostname peer is left out");
        assert!(g.warnings.iter().any(|w| w.contains("wg-node") && w.contains("not resolved")), "{:?}", g.warnings);

        let mut opts = options();
        opts.pinned_ips.insert("wg.example.test".into(), "203.0.113.9".parse().unwrap());
        let g = generate(
            &[node("demo-node"), wg_node("wg-node", "wg.example.test"), wg_node("wg-ip", "198.51.100.4")],
            &opts,
        )
        .unwrap();
        assert_references(&g.config);
        assert_eq!(g.node_tags, ["demo-node", "wg-node", "wg-ip"]);
        let eps = g.config["endpoints"].as_array().unwrap();
        assert_eq!(eps.len(), 2);
        let ep = &eps[0];
        assert_eq!(ep["type"], "wireguard");
        assert_eq!(ep["tag"], "wg-node");
        assert_eq!(ep["mtu"], 1408);
        assert_eq!(ep["peers"][0]["address"], "203.0.113.9", "hostname peer uses the pinned IP");
        assert_eq!(ep["peers"][0]["reserved"], json!([1, 2, 3]));
        assert_eq!(ep["peers"][0]["persistent_keepalive_interval"], 25);
        assert_eq!(ep["peers"][0]["allowed_ips"], json!(["0.0.0.0/0", "::/0"]));
        assert_eq!(eps[1]["peers"][0]["address"], "198.51.100.4");
        assert!(g.config["outbounds"].as_array().unwrap().iter().all(|o| o["type"] != "wireguard"));
        let proxy = g.config["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == TAG_PROXY).unwrap();
        assert!(proxy["outbounds"].as_array().unwrap().iter().any(|m| m == "wg-ip"));
        let plain = generate(&[node("demo-node")], &options()).unwrap();
        assert!(plain.config.get("endpoints").is_none());
    }

    #[test]
    fn wireguard_exit_node_is_an_endpoint_tagged_isp_exit() {
        let mut opts = options();
        opts.isp_exit = Some(IspExit {
            enabled: true,
            exit_kind: "node".into(),
            exit_node: Some("wg-exit".into()),
            scope: "all".into(),
            ..IspExit::default()
        });
        let g = generate(&[node("demo-node"), wg_node("wg-exit", "198.51.100.5")], &opts).unwrap();
        assert_references(&g.config);
        assert_eq!(g.config["route"]["final"], TAG_ISP);
        let ep = &g.config["endpoints"][0];
        assert_eq!(ep["tag"], TAG_ISP);
        assert_eq!(ep["detour"], TAG_PROXY);
        assert!(g.config["outbounds"].as_array().unwrap().iter().all(|o| o["tag"] != TAG_ISP));
        assert_eq!(g.node_tags, ["demo-node"]);
    }

    #[test]
    fn unavailable_strict_group_rejects_both_ip_passes_and_dns() {
        for pin in [None, Some("old-node")] {
            let mut opts = grouped(&["demo-node"]);
            opts.routing.groups[0].manual_member = pin.map(String::from);
            let original = opts.routing.clone();
            let available = if pin.is_some() { "demo-node" } else { "other-node" };
            let generated = generate(&[node(available)], &opts).unwrap();
            assert_eq!(opts.routing, original);
            assert!(generated.group_members.is_empty());
            assert!(generated.warnings.iter().any(|w| w.contains("fail-closed")));
            let config = generated.config;
            assert_references(&config);
            let routes = config["route"]["rules"].as_array().unwrap();
            for cidr in ["192.0.2.0/24", "2001:db8::/64"] {
                let hits: Vec<_> = routes.iter().filter(|r| r["ip_cidr"] == json!([cidr])).collect();
                assert_eq!(hits.len(), 2);
                assert!(hits.iter().all(|r| r["action"] == "reject" && r.get("outbound").is_none()));
            }
            assert!(routes.contains(&json!({"domain_suffix": ["demo.test"], "action": "reject"})));
            let dns = config["dns"]["rules"].as_array().unwrap();
            assert!(dns.contains(&json!({"domain_suffix": ["demo.test"], "action": "predefined", "rcode": "NXDOMAIN"})));
            assert_eq!(config["route"]["final"], TAG_PROXY);
        }
    }

    #[test]
    fn invalid_or_unavailable_targets_do_not_fall_back_to_proxy() {
        let nodes = [node("demo-node")];
        let mut opts = grouped(&["other-node"]);
        opts.routing.groups[0].fail_closed = false;
        assert!(generate(&nodes, &opts).is_err());
        for rule in &mut opts.routing.rules {
            rule.enabled = false;
        }
        assert!(generate(&nodes, &opts).unwrap().group_members.is_empty());
        opts.routing.groups[0].fail_closed = true;
        opts.isp_exit = Some(IspExit {
            enabled: true,
            server: "test-host".into(),
            entry_group: Some("sample".into()),
            ..IspExit::default()
        });
        assert!(generate(&nodes, &opts).is_err());
        opts.isp_exit.as_mut().unwrap().entry_group = Some("unknown".into());
        assert!(generate(&nodes, &opts).is_err());
        opts = grouped(&["demo-node"]);
        assert!(generate(&[], &opts).is_err());
        assert!(generate(&[node("group-sample")], &opts).is_err());
        opts.routing.groups.clear();
        assert!(generate(&nodes, &opts).is_err());
    }

    #[test]
    fn no_auto_candidates_requires_a_manual_choice_and_keeps_strict_auto_blocked() {
        let mut opts = grouped(&["demo-node"]);
        opts.routing.groups[0].kind = rules::GroupKind::Auto;
        let mut demo = node("demo-node");
        demo.source = "sample-source".into();
        if let NodeKind::Trojan { tls, .. } = &mut demo.kind {
            tls.insecure = true;
        }
        opts.insecure_sources.insert(demo.source.clone());
        opts.auto_sources.insert(demo.source.clone());
        assert!(generate(std::slice::from_ref(&demo), &opts).is_err());
        opts.manual_selection = Some(demo.name.clone());
        let generated = generate(&[demo], &opts).unwrap();
        assert_references(&generated.config);
        assert!(generated.group_members.is_empty());
        let outbounds = generated.config["outbounds"].as_array().unwrap();
        assert!(outbounds.iter().all(|o| o["type"] != "urltest"));
        let proxy = outbounds.iter().find(|o| o["tag"] == TAG_PROXY).unwrap();
        assert_eq!(proxy["outbounds"], json!(["demo-node"]));
        assert_eq!(proxy["default"], "demo-node");
        assert!(generated.config["route"]["rules"]
            .as_array()
            .unwrap()
            .contains(&json!({"domain_suffix": ["demo.test"], "action": "reject"})));
    }

    #[test]
    fn custom_dns_and_group_detours_reference_existing_servers_and_outbounds() {
        let mut opts = grouped(&["demo-node", "old-node"]);
        opts.remote_dns = "https://demo.test/query".into();
        opts.cn_dns = "https://[2001:db8::1]:8443/query".into();
        opts.routing.cn_direct = false;
        opts.isp_exit = Some(IspExit {
            enabled: true,
            server: "test-host".into(),
            entry_group: Some("sample".into()),
            ..IspExit::default()
        });
        let generated = generate(&[node("demo-node")], &opts).unwrap();
        assert_eq!(generated.group_members["sample"], ["demo-node"]);
        let config = generated.config;
        assert_references(&config);
        assert_eq!(config["route"]["final"], TAG_ISP);
        assert_eq!(config["route"]["rule_set"], json!([]));
        let outbounds = config["outbounds"].as_array().unwrap();
        assert!(outbounds.iter().any(|o| o["tag"] == TAG_ISP && o["detour"] == "group-sample"));
        let servers = config["dns"]["servers"].as_array().unwrap();
        let server = |tag: &str| servers.iter().find(|s| s["tag"] == tag).unwrap();
        assert_eq!(server(DNS_REMOTE)["domain_resolver"]["server"], DNS_REMOTE_BOOT);
        assert_eq!(server(DNS_REMOTE_BOOT)["detour"], TAG_PROXY);
        assert_eq!(server(DNS_REMOTE)["detour"], TAG_PROXY);
        assert_eq!(server(DNS_CN)["server"], "2001:db8::1");
        assert_eq!(server(DNS_CN)["server_port"], 8443);
        assert!(server(DNS_CN).get("domain_resolver").is_none());
    }

    #[test]
    fn strict_pin_is_the_only_member_and_special_tags_round_trip() {
        let name = "demo / 节点?#";
        let mut opts = grouped(&["other-node", name]);
        opts.routing.groups[0].manual_member = Some(name.into());
        opts.fakeip = false;
        opts.ipv6 = false;
        let generated = generate(&[node(name), node("other-node"), node(name)], &opts).unwrap();
        assert_eq!(generated.node_tags, [name, "other-node"]);
        assert_eq!(generated.group_members["sample"], [name]);
        let config = generated.config;
        assert_references(&config);
        let group = config["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == "group-sample").unwrap();
        assert_eq!(group["default"], name);
        assert_eq!(group["outbounds"], json!([name]));
        let routes = config["route"]["rules"].as_array().unwrap();
        let reject_v6 = routes.iter().position(|r| r["ip_version"] == 6 && r["action"] == "reject").unwrap();
        let first_user = routes.iter().position(|r| r["outbound"] == "group-sample").unwrap();
        assert!(reject_v6 < first_user);
        assert_eq!(routes.iter().filter(|r| r["outbound"] == "group-sample").count(), 5);
        let dns = config["dns"]["rules"].as_array().unwrap();
        assert!(dns.contains(&json!({"query_type": ["AAAA"], "action": "predefined", "rcode": "NOERROR"})));
        assert!(dns.contains(&json!({"domain_suffix": ["demo.test"], "server": DNS_REMOTE})));
    }

    #[test]
    fn reserved_and_unusable_tags_cannot_join_selectors() {
        let mut nodes = ["proxy", "auto", "direct", "isp-exit", "block", "dns-out"].map(node).to_vec();
        nodes.extend(["", " ", ".", "..", " demo-node ", "bad\nnode", "demo-node"].map(node));
        nodes.push(Node { port: 0, ..node("bad-port") });
        // Port hopping uses server_ports instead of the scalar port.
        nodes.push(Node {
            port: 0,
            source: "sample-source".into(),
            kind: serde_json::from_value(json!({
                "protocol": "hysteria2", "password": "alpha-pass", "server_ports": ["1200:1202"]
            }))
            .unwrap(),
            ..node("hop")
        });
        let generated = generate(&nodes, &options()).unwrap();
        assert_eq!(generated.node_tags, ["demo-node", "hop"]);
        let hop = &generated.config["outbounds"][1];
        assert_eq!(hop["server_ports"], json!(["1200:1202"]));
        assert!(hop.get("server_port").is_none());
        assert_references(&generated.config);
    }

    #[test]
    fn generates_anytls_and_httpupgrade_outbounds_with_pinned_host_fallback() {
        let mut opts = options();
        opts.auto_sources.insert("sample-source".into());
        opts.pinned_ips.insert("hu.example.test".into(), "198.51.100.20".parse().unwrap());
        opts.pinned_ips.insert("any.example.test".into(), "198.51.100.21".parse().unwrap());
        let nodes = vec![
            Node {
                name: "any-node".into(),
                server: "any.example.test".into(),
                port: 443,
                source: "sample-source".into(),
                kind: NodeKind::Anytls {
                    password: "demo-pass".into(),
                    tls: Tls {
                        sni: Some("sni.example.test".into()),
                        fingerprint: Some("chrome".into()),
                        alpn: vec!["h2".into()],
                        insecure: false,
                    },
                    idle_session_check_interval: Some("30s".into()),
                    idle_session_timeout: Some("45s".into()),
                    min_idle_session: Some(2),
                },
            },
            Node {
                name: "hu-node".into(),
                server: "hu.example.test".into(),
                port: 443,
                source: "sample-source".into(),
                kind: NodeKind::Vless {
                    uuid: crate::test_fixtures::fx("[[fake:uuid]]").into(),
                    flow: None,
                    security: VlessSecurity::Tls {
                        sni: None,
                        fingerprint: Some("chrome".into()),
                        alpn: vec![],
                        insecure: false,
                    },
                    transport: Transport::HttpUpgrade { path: "/up".into(), host: None },
                },
            },
        ];
        let generated = generate(&nodes, &opts).unwrap();
        assert_eq!(generated.node_tags, ["any-node", "hu-node"]);
        let any_ob = &generated.config["outbounds"][0];
        assert_eq!(any_ob["type"], "anytls");
        assert_eq!(any_ob["server"], "198.51.100.21");
        assert_eq!(any_ob["server_port"], 443);
        assert_eq!(any_ob["password"], "demo-pass");
        assert_eq!(any_ob["idle_session_check_interval"], "30s");
        assert_eq!(any_ob["idle_session_timeout"], "45s");
        assert_eq!(any_ob["min_idle_session"], 2);
        assert_eq!(any_ob["tls"]["enabled"], true);
        assert_eq!(any_ob["tls"]["server_name"], "sni.example.test");
        assert_eq!(any_ob["tls"]["utls"]["fingerprint"], "chrome");

        let hu_ob = &generated.config["outbounds"][1];
        assert_eq!(hu_ob["type"], "vless");
        assert_eq!(hu_ob["transport"]["type"], "httpupgrade");
        assert_eq!(hu_ob["transport"]["path"], "/up");
        assert_eq!(hu_ob["transport"]["host"], "hu.example.test");
        assert_references(&generated.config);
    }

    #[test]
    fn curated_catalog_preserves_user_and_cn_precedence_in_both_tables() {
        let mut opts = options();
        opts.routing.rules = serde_json::from_value(json!([
            {"id":"user", "kind":"domain", "value":"app.example", "action":"reject"}
        ]))
        .unwrap();
        opts.routing.rule_sets = rules::CURATED
            .iter()
            .rev()
            .map(|def| rules::CuratedRuleSet {
                id: def.id.into(),
                enabled: true,
                group: None,
                action: match def.id {
                    "ads" => rules::RuleAction::Direct,
                    "netflix" => rules::RuleAction::Reject,
                    _ => rules::RuleAction::Proxy,
                },
            })
            .collect();
        opts.real_ip_domains = vec!["app.example".into(), "*.example.org".into()];
        for fakeip in [true, false] {
            opts.fakeip = fakeip;
            let config = generate(&[node("entry")], &opts).unwrap().config;
            assert_references(&config);
            assert!(crate::killswitch::audit(&config).is_empty());
            for section in ["route", "dns"] {
                let table = config[section]["rules"].as_array().unwrap();
                let user = table.iter().position(|r| r["domain"] == json!(["app.example"])).unwrap();
                let mut start = user + 1;
                for def in rules::CURATED {
                    let tags = json!(rules::curated_tags(def));
                    if section == "dns" && fakeip && def.id != "netflix" {
                        assert_eq!(table[start]["rules"][0]["rule_set"], tags);
                        assert_eq!(table[start]["server"], DNS_REMOTE);
                        start += 1;
                    }
                    assert_eq!(table[start]["rule_set"], tags);
                    if section == "route" {
                        match def.id {
                            "ads" => assert_eq!(table[start]["outbound"], TAG_DIRECT),
                            "netflix" => assert_eq!(table[start]["action"], "reject"),
                            _ => assert_eq!(table[start]["outbound"], TAG_PROXY),
                        }
                    } else if def.id == "netflix" {
                        assert_eq!(table[start]["rcode"], "NXDOMAIN");
                    } else {
                        assert_eq!(table[start]["query_type"], json!(["A", "AAAA"]));
                        assert_eq!(table[start]["server"], if fakeip { DNS_FAKEIP } else { DNS_REMOTE });
                        start += 1;
                        assert_eq!(table[start], json!({"rule_set":tags, "server":DNS_REMOTE}));
                    }
                    start += 1;
                }
                assert_eq!(table[start]["rule_set"], json!(["geosite-cn"]));
                assert_eq!(table[start]["server"], DNS_CN);
            }
        }
    }

    #[test]
    fn curated_only_group_blocks_dns_even_in_a_private_namespace_and_recovers() {
        let mut opts = grouped(&["entry"]);
        opts.routing.cn_direct = false;
        opts.routing.rules.clear();
        opts.routing.rule_sets = serde_json::from_value(json!([
            {"id":"ai","action":"proxy","group":"sample","enabled":true},
            {"id":"apple","action":"direct","enabled":true}
        ]))
        .unwrap();
        opts.split_tunnel = Some(SplitTunnelSettings {
            interface: "Corp VPN".into(),
            cidrs: vec!["10.72.1.0/24".into()],
            dns_server: Some("10.72.1.53".into()),
            dns_suffixes: vec!["corp.example".into()],
        });
        let tags = json!(["geosite-openai", "geosite-anthropic", "geosite-google-gemini"]);
        for blocked in [true, false] {
            opts.routing.groups[0].manual_member = blocked.then(|| "missing".into());
            let original = opts.routing.clone();
            let generated = generate(&[node("entry")], &opts).unwrap();
            assert_eq!(opts.routing, original);
            assert_eq!(generated.group_members.is_empty(), blocked);
            let config = generated.config;
            assert_references(&config);
            assert!(crate::killswitch::audit(&config).is_empty());
            let route = config["route"]["rules"].as_array().unwrap().iter().find(|r| r["rule_set"] == tags).unwrap();
            let dns = config["dns"]["rules"].as_array().unwrap();
            let scoped = dns.iter().position(|r| r["rules"][1]["rule_set"] == tags).unwrap();
            let private = dns.iter().position(|r| r["domain_suffix"] == json!(["corp.example"])).unwrap();
            let ordinary = dns.iter().position(|r| r["rule_set"] == tags).unwrap();
            assert!(scoped < private && private < ordinary);
            if blocked {
                assert_eq!(route["action"], "reject");
                assert!(route.get("outbound").is_none());
                assert_eq!(dns[scoped]["rcode"], "NXDOMAIN");
                assert_eq!(dns[ordinary]["rcode"], "NXDOMAIN");
            } else {
                assert_eq!(route["outbound"], "group-sample");
                assert_eq!(dns[scoped]["server"], split_tunnel::DNS_TAG);
                assert_eq!(dns[ordinary]["server"], DNS_FAKEIP);
            }
        }
        opts.routing.groups[0].fail_closed = false;
        assert!(generate(&[node("other")], &opts).is_err());
        opts.routing.rule_sets[0].enabled = false;
        assert!(generate(&[node("other")], &opts).is_ok());
    }

    #[test]
    fn curated_rule_sets_are_bundled_local_files_between_user_rules_and_cn_split() {
        let mut opts = options();
        opts.routing.cn_direct = false;
        opts.routing.rule_sets = vec![
            rules::CuratedRuleSet { id: "ads".into(), enabled: true, action: rules::RuleAction::Reject, group: None },
            rules::CuratedRuleSet {
                id: "netflix".into(),
                enabled: true,
                action: rules::RuleAction::Proxy,
                group: None,
            },
            rules::CuratedRuleSet {
                id: "apple".into(),
                enabled: false,
                action: rules::RuleAction::Direct,
                group: None,
            },
        ];
        let generated = generate(&[node("demo-node")], &opts).unwrap();
        let sets = generated.config["route"]["rule_set"].as_array().unwrap();
        let tags: Vec<&str> = sets.iter().map(|s| s["tag"].as_str().unwrap()).collect();
        assert_eq!(tags, vec!["geosite-category-ads-all", "geosite-netflix"]);
        assert!(sets.iter().all(|s| s["type"] == "local"));
        let route = generated.config["route"]["rules"].as_array().unwrap();
        let ads = route.iter().position(|r| r["rule_set"] == json!(["geosite-category-ads-all"])).unwrap();
        let netflix = route.iter().position(|r| r["rule_set"] == json!(["geosite-netflix"])).unwrap();
        assert!(ads < netflix);
        assert_eq!(route[ads]["action"], "reject");
        assert_eq!(route[netflix]["outbound"], "proxy");
        if let Ok(dir) = std::env::var("OFVPN_DUMP_DIR") {
            std::fs::write(
                std::path::Path::new(&dir).join("core-curated.json"),
                serde_json::to_vec_pretty(&generated.config).unwrap(),
            )
            .unwrap();
        }
    }

    fn office_split_options(suffixes: &[&str]) -> GenOptions {
        let mut opts = options();
        opts.split_tunnel = Some(SplitTunnelSettings {
            interface: "Office".into(),
            cidrs: vec!["10.50.0.0/16".into()],
            dns_server: None,
            dns_suffixes: vec![],
        });
        opts.corp_vpns.push(DetectedCorpVpn {
            name: "Wintun".into(),
            interface: "office".into(),
            subnets: vec!["10.50.0.0/16".into()],
            dns_servers: vec!["10.50.0.53".into()],
            dns_suffixes: suffixes.iter().map(|s| s.to_string()).collect(),
            endpoint_ips: vec!["203.0.113.42".into()],
        });
        opts
    }

    fn audited_split(opts: &GenOptions) -> Value {
        let config = generate(&[node("demo-node")], opts).unwrap().config;
        split_tunnel::audit(&config).unwrap();
        let violations = crate::killswitch::audit(&config);
        assert!(violations.is_empty(), "{violations:?}");
        let tun = config["inbounds"].as_array().unwrap().iter().find(|i| i["tag"] == "tun-in").unwrap();
        assert!(tun["route_address"].as_array().unwrap().contains(&json!("10.50.0.0/16")));
        assert!(!tun["route_exclude_address"].as_array().unwrap().contains(&json!("10.50.0.0/16")));
        config
    }

    #[test]
    fn split_dns_discovery_keeps_independent_valid_suffixes() {
        for (pushed, extra, expected) in [
            (vec!["hq.corp.com", "corp.com"], vec![], json!(["corp.com"])),
            (vec!["corp.com", "HQ.Corp.com.", "notcorp.com"], vec![], json!(["corp.com", "notcorp.com"])),
            (vec!["corp", "corp.com", "home.arpa", "bad..example"], vec![], json!(["corp.com"])),
            (vec![], vec!["*.Office.Example."], json!(["office.example"])),
        ] {
            let mut opts = office_split_options(&pushed);
            opts.corp_vpn_manual.extra_domains = extra.into_iter().map(String::from).collect();
            opts.corp_vpns[0].dns_servers.insert(0, "10.0.0.53".into());
            let config = audited_split(&opts);
            let udp: Vec<_> =
                config["dns"]["servers"].as_array().unwrap().iter().filter(|s| s["type"] == "udp").collect();
            assert_eq!(udp.len(), 1);
            assert_eq!(udp[0]["tag"], split_tunnel::DNS_TAG);
            assert_eq!(udp[0]["server"], "10.50.0.53");
            assert_eq!(udp[0]["bind_interface"], "Office");
            let rules = config["dns"]["rules"].as_array().unwrap();
            assert!(rules.iter().any(|r| r["server"] == split_tunnel::DNS_TAG && r["domain_suffix"] == expected));
        }
    }

    #[test]
    fn split_dns_never_falls_back_to_direct() {
        for (ip, suffix, hijack) in [
            ("10.0.0.53", "corp.com", true),
            ("203.0.113.53", "corp.com", true),
            ("10.50.0.53", "corp", true),
            ("10.50.0.53", "corp.com", false),
        ] {
            let mut opts = office_split_options(&[suffix]);
            opts.corp_vpns[0].dns_servers = vec![ip.into()];
            opts.dns_hijack = hijack;
            let config = audited_split(&opts);
            assert!(config["dns"]["servers"].as_array().unwrap().iter().all(|s| s["type"] != "udp"));
        }
    }

    #[test]
    fn split_dns_coexists_with_independent_corporate_dns() {
        let mut opts = office_split_options(&["corp.com"]);
        opts.corp_vpns.push(DetectedCorpVpn {
            name: "GlobalProtect".into(),
            interface: "Ethernet 2".into(),
            subnets: vec!["10.60.0.0/16".into()],
            dns_servers: vec!["10.50.0.53".into(), "10.60.0.53".into()],
            dns_suffixes: vec!["other.example".into()],
            endpoint_ips: vec![],
        });
        let config = audited_split(&opts);
        let servers = config["dns"]["servers"].as_array().unwrap();
        assert!(servers.iter().any(|s| s["tag"] == split_tunnel::DNS_TAG && s["bind_interface"] == "Office"));
        let corp = servers.iter().position(|s| s["tag"] == "dns-corp-0").unwrap();
        assert_eq!(servers[corp]["server"], "10.60.0.53");
        assert_eq!(servers[corp]["detour"], TAG_DIRECT);
        assert!(config["dns"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| { r["server"] == "dns-corp-0" && r["domain_suffix"] == json!(["other.example"]) }));

        for (key, value) in [
            ("tag", json!("other-udp")),
            ("bind_interface", json!("Office")),
            ("server", json!("10.50.0.53")),
            ("server_port", json!(5353)),
            ("detour", json!(split_tunnel::DATA_TAG)),
            ("domain_resolver", json!(split_tunnel::DNS_TAG)),
        ] {
            let mut bad = config.clone();
            bad["dns"]["servers"][corp][key] = value;
            assert!(split_tunnel::audit(&bad).is_err(), "{key}");
            assert!(!crate::killswitch::audit(&bad).is_empty(), "{key}");
        }
        opts.dns_hijack = false;
        let config = audited_split(&opts);
        assert!(config["dns"]["servers"].as_array().unwrap().iter().all(|s| s["type"] != "udp"));

        // AI Guard forces interception. Without a separate direct address,
        // only the bound resolver should survive.
        opts.ai_guard = Some(AiGuardRouting {
            protected_domains: vec!["chatgpt.com".into()],
            telemetry_domains: vec![],
            pinned_outbound_tag: None,
        });
        opts.corp_vpns[1].dns_servers.truncate(1);
        let config = audited_split(&opts);
        let servers = config["dns"]["servers"].as_array().unwrap();
        assert!(servers.iter().any(|s| s["tag"] == split_tunnel::DNS_TAG));
        assert!(servers.iter().all(|s| s["tag"] != "dns-corp-0"));
    }

    #[test]
    fn corp_vpn_generates_route_exclude_dns_and_direct_route() {
        let mut opts = options();
        opts.corp_vpns = vec![DetectedCorpVpn {
            name: "GlobalProtect".into(),
            interface: "Ethernet 2".into(),
            subnets: vec!["10.50.1.99/16".into(), "fd00:50::1/48".into()],
            dns_servers: vec!["127.0.0.1".into(), "10.50.0.53".into(), "fd00:50::53".into()],
            dns_suffixes: vec!["corp.example".into()],
            endpoint_ips: vec!["203.0.113.10".into()],
        }];
        opts.corp_vpn_manual = CorpVpnManualOverrides {
            extra_cidrs: vec!["192.168.88.5/24".into()],
            extra_domains: vec!["*.Internal.Corp.Example.".into()],
        };

        let config = generate(&[node("demo-node")], &opts).unwrap().config;
        assert_references(&config);
        assert!(crate::killswitch::audit(&config).is_empty(), "{:?}", crate::killswitch::audit(&config));

        let tun = config["inbounds"].as_array().unwrap().iter().find(|i| i["tag"] == "tun-in").unwrap();
        assert_eq!(
            tun["route_exclude_address"],
            json!(["10.50.0.0/16", "192.168.88.0/24", "203.0.113.10/32", "fd00:50::/48"])
        );

        let dns_servers = config["dns"]["servers"].as_array().unwrap();
        assert!(dns_servers.contains(&json!({
            "type": "udp",
            "tag": "dns-corp-0",
            "server": "10.50.0.53",
            "server_port": 53,
            "detour": TAG_DIRECT,
        })));

        let dns_rules = config["dns"]["rules"].as_array().unwrap();
        let ptr_pos = dns_rules.iter().position(|r| r["query_type"] == json!(["PTR"])).unwrap();
        let corp_dns_pos = dns_rules
            .iter()
            .position(|r| {
                r == &json!({
                    "domain_suffix": ["corp.example", "internal.corp.example"],
                    "action": "route",
                    "server": "dns-corp-0",
                })
            })
            .unwrap();
        let cn_dns_pos = dns_rules.iter().position(|r| r["rule_set"] == json!(["geosite-cn"])).unwrap();
        assert!(ptr_pos < corp_dns_pos && corp_dns_pos < cn_dns_pos);

        let routes = config["route"]["rules"].as_array().unwrap();
        let priv_pos = routes.iter().position(|r| r["ip_is_private"] == true).unwrap();
        let corp_route_pos = routes
            .iter()
            .position(|r| {
                r == &json!({
                    "ip_cidr": ["10.50.0.0/16", "192.168.88.0/24", "203.0.113.10/32", "fd00:50::/48"],
                    "outbound": TAG_DIRECT,
                })
            })
            .unwrap();
        let stun_pos = routes.iter().position(|r| r["protocol"] == "stun").unwrap();
        let cn_route_pos = routes.iter().position(|r| r["rule_set"] == json!(["geosite-cn", "geoip-cn"])).unwrap();
        assert!(priv_pos < corp_route_pos && corp_route_pos < stun_pos && stun_pos < cn_route_pos);

        // 关闭 IPv6 时，自动过滤 IPv6 CIDR 与 IPv6 DNS 服务器
        opts.ipv6 = false;
        opts.corp_vpns[0].dns_servers = vec!["fd00:50::53".into()];
        let config_v4 = generate(&[node("demo-node")], &opts).unwrap().config;
        assert_references(&config_v4);
        assert!(crate::killswitch::audit(&config_v4).is_empty(), "{:?}", crate::killswitch::audit(&config_v4));
        let tun_v4 = config_v4["inbounds"].as_array().unwrap().iter().find(|i| i["tag"] == "tun-in").unwrap();
        assert_eq!(tun_v4["route_exclude_address"], json!(["10.50.0.0/16", "192.168.88.0/24", "203.0.113.10/32"]));
        assert!(config_v4["dns"]["servers"].as_array().unwrap().iter().all(|s| s["tag"] != "dns-corp-0"));
    }

    #[test]
    fn corp_vpn_ignores_unsafe_exclude_cidrs() {
        let mut opts = options();
        opts.corp_vpns = vec![DetectedCorpVpn {
            name: "BadVPN".into(),
            interface: "Ethernet 3".into(),
            subnets: vec![
                "0.0.0.0/0".into(),
                "0.0.0.0/1".into(),
                "128.0.0.0/1".into(),
                "::/0".into(),
                "127.0.0.0/8".into(),
                "::1/128".into(),
                "172.19.0.0/30".into(),
                "fdfe:dcba:9876::/126".into(),
                "not-a-cidr".into(),
            ],
            dns_servers: Vec::new(),
            dns_suffixes: Vec::new(),
            endpoint_ips: vec!["127.0.0.1".into()],
        }];
        opts.corp_vpn_manual.extra_cidrs = vec!["0.0.0.0/0".into(), "127.0.0.1/32".into()];

        let config = generate(&[node("demo-node")], &opts).unwrap().config;
        assert!(crate::killswitch::audit(&config).is_empty());
        let tun = config["inbounds"].as_array().unwrap().iter().find(|i| i["tag"] == "tun-in").unwrap();
        assert!(tun.get("route_exclude_address").is_none());
        assert!(config["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| !(r["outbound"] == TAG_DIRECT && r.get("ip_cidr").is_some())));

        // 混入安全网段时，仅保留安全项
        opts.corp_vpn_manual.extra_cidrs.push("10.66.0.0/16".into());
        let config2 = generate(&[node("demo-node")], &opts).unwrap().config;
        assert!(crate::killswitch::audit(&config2).is_empty());
        let tun2 = config2["inbounds"].as_array().unwrap().iter().find(|i| i["tag"] == "tun-in").unwrap();
        assert_eq!(tun2["route_exclude_address"], json!(["10.66.0.0/16"]));
    }

    #[test]
    fn stun_udp_rules_precede_geosite_cn_direct_and_follow_primary_outbound() {
        let opts = options();
        let config = generate(&[node("demo-node")], &opts).unwrap().config;
        assert_references(&config);
        assert!(crate::killswitch::audit(&config).is_empty());
        let routes = config["route"]["rules"].as_array().unwrap();
        let doh_pos = routes.iter().position(|r| r["domain_suffix"] == json!(rules::PUBLIC_DOH_HOSTS)).unwrap();
        let stun_proto = routes.iter().position(|r| r == &json!({ "protocol": "stun", "outbound": TAG_PROXY })).unwrap();
        let stun_ports = routes
            .iter()
            .position(|r| r == &json!({ "network": "udp", "port": [3478, 3479, 5349], "outbound": TAG_PROXY }))
            .unwrap();
        let stun_range = routes
            .iter()
            .position(|r| r == &json!({ "network": "udp", "port_range": ["19302:19309"], "outbound": TAG_PROXY }))
            .unwrap();
        let cn_direct = routes.iter().position(|r| r["rule_set"] == json!(["geosite-cn", "geoip-cn"])).unwrap();
        assert!(doh_pos < stun_proto && stun_proto < stun_ports && stun_ports < stun_range && stun_range < cn_direct);

        // 启用固定出口时，STUN 规则跟随 route.final（isp-exit）
        let mut isp_opts = options();
        isp_opts.isp_exit = Some(IspExit {
            enabled: true,
            protocol: "socks".into(),
            server: "203.0.113.9".into(),
            port: 1080,
            ..IspExit::default()
        });
        let isp_cfg = generate(&[node("demo-node")], &isp_opts).unwrap().config;
        assert_references(&isp_cfg);
        assert!(crate::killswitch::audit(&isp_cfg).is_empty());
        let isp_routes = isp_cfg["route"]["rules"].as_array().unwrap();
        let isp_stun = isp_routes.iter().position(|r| r == &json!({ "protocol": "stun", "outbound": TAG_ISP })).unwrap();
        let isp_ports = isp_routes
            .iter()
            .position(|r| r == &json!({ "network": "udp", "port": [3478, 3479, 5349], "outbound": TAG_ISP }))
            .unwrap();
        let isp_range = isp_routes
            .iter()
            .position(|r| r == &json!({ "network": "udp", "port_range": ["19302:19309"], "outbound": TAG_ISP }))
            .unwrap();
        let isp_cn = isp_routes.iter().position(|r| r["rule_set"] == json!(["geosite-cn", "geoip-cn"])).unwrap();
        assert!(isp_stun < isp_ports && isp_ports < isp_range && isp_range < isp_cn);
    }

    #[test]
    fn ai_guard_pinned_routing_enforces_ipv4_telemetry_block_and_highest_priority() {
        let mut opts = options();
        opts.ipv6 = true;
        opts.fakeip = true;
        opts.corp_vpns = vec![DetectedCorpVpn {
            name: "GlobalProtect".into(),
            interface: "Ethernet 2".into(),
            subnets: vec!["10.50.0.0/16".into()],
            dns_servers: vec!["10.50.0.53".into()],
            dns_suffixes: vec!["corp.example".into()],
            endpoint_ips: vec!["203.0.113.10".into()],
        }];
        opts.routing.rules = serde_json::from_value(json!([
            {"id": "user-ai", "kind": "domainSuffix", "value": "gemini.google.com", "action": "direct"},
            {"id": "user-other", "kind": "domainSuffix", "value": "example.com", "action": "proxy"}
        ]))
        .unwrap();
        opts.ai_guard = Some(AiGuardRouting {
            protected_domains: vec!["Gemini.Google.Com.".into(), "*.chatgpt.com".into(), "chatgpt.com".into()],
            telemetry_domains: vec!["browser-intake-datadoghq.com".into(), "google-analytics.com".into()],
            pinned_outbound_tag: Some("us-res-1".into()),
        });

        let generated = generate(&[node("us-res-1"), node("jp-dc-2")], &opts).unwrap();
        assert!(generated.warnings.is_empty(), "{:?}", generated.warnings);
        let cfg = generated.config;
        assert_references(&cfg);
        assert!(crate::killswitch::audit(&cfg).is_empty(), "{:?}", crate::killswitch::audit(&cfg));

        let expected_protected = json!(["chatgpt.com", "gemini.google.com"]);
        let expected_telemetry = json!(["browser-intake-datadoghq.com", "google-analytics.com"]);

        let routes = cfg["route"]["rules"].as_array().unwrap();
        let hijack_pos = routes.iter().position(|r| r["action"] == "hijack-dns").unwrap();
        let tel_pos = routes
            .iter()
            .position(|r| r == &json!({ "domain_suffix": expected_telemetry, "action": "reject" }))
            .unwrap();
        let resolve_pos = routes
            .iter()
            .position(|r| {
                r == &json!({
                    "domain_suffix": expected_protected,
                    "action": "resolve",
                    "server": DNS_AI,
                    "strategy": "ipv4_only",
                })
            })
            .unwrap();
        let v6_reject_pos = routes
            .iter()
            .position(|r| {
                r == &json!({
                    "domain_suffix": expected_protected,
                    "ip_cidr": ["::/0"],
                    "action": "reject",
                })
            })
            .unwrap();
        let allow_pos = routes
            .iter()
            .position(|r| r == &json!({ "domain_suffix": expected_protected, "outbound": "us-res-1" }))
            .unwrap();
        let priv_pos = routes.iter().position(|r| r["ip_is_private"] == true).unwrap();
        let corp_pos = routes
            .iter()
            .position(|r| r["outbound"] == TAG_DIRECT && r.get("ip_cidr").is_some())
            .unwrap();
        let user_direct_pos = routes
            .iter()
            .position(|r| r["domain_suffix"] == json!(["gemini.google.com"]) && r["outbound"] == TAG_DIRECT)
            .unwrap();
        let cn_pos = routes.iter().position(|r| r["rule_set"] == json!(["geosite-cn", "geoip-cn"])).unwrap();

        // Highest priority: right after hijack-dns, BEFORE private/corp VPN/direct/user/CN rules
        assert!(
            hijack_pos < tel_pos
                && tel_pos < resolve_pos
                && resolve_pos < v6_reject_pos
                && v6_reject_pos < allow_pos
                && allow_pos < priv_pos
                && priv_pos < corp_pos
                && corp_pos < user_direct_pos
                && user_direct_pos < cn_pos,
            "unexpected route order: hijack={hijack_pos} tel={tel_pos} resolve={resolve_pos} v6={v6_reject_pos} allow={allow_pos} priv={priv_pos} corp={corp_pos} user={user_direct_pos} cn={cn_pos}"
        );

        let dns_servers = cfg["dns"]["servers"].as_array().unwrap();
        assert!(
            dns_servers.iter().any(|s| s["tag"] == DNS_AI && s["detour"] == "us-res-1"),
            "dns-ai server must detour strictly via pinned outbound us-res-1: {dns_servers:?}"
        );

        let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
        // sing-box 1.14 rejects legacy `strategy` on dns.rules
        assert!(
            dns_rules.iter().all(|r| r.get("strategy").is_none()),
            "dns.rules must not emit deprecated strategy field: {dns_rules:?}"
        );
        let ptr_pos = dns_rules.iter().position(|r| r["query_type"] == json!(["PTR"])).unwrap();
        let dns_tel_pos = dns_rules
            .iter()
            .position(|r| {
                r == &json!({
                    "domain_suffix": expected_telemetry,
                    "action": "predefined",
                    "rcode": "NXDOMAIN",
                })
            })
            .unwrap();
        let dns_block_v6_ech_pos = dns_rules
            .iter()
            .position(|r| {
                r == &json!({
                    "domain_suffix": expected_protected,
                    "query_type": ["AAAA", "HTTPS", "SVCB"],
                    "action": "predefined",
                    "rcode": "NOERROR",
                })
            })
            .unwrap();
        let dns_v4_fakeip_pos = dns_rules
            .iter()
            .position(|r| {
                r == &json!({
                    "domain_suffix": expected_protected,
                    "query_type": ["A"],
                    "server": DNS_FAKEIP,
                })
            })
            .unwrap();
        let dns_v4_ai_pos = dns_rules
            .iter()
            .position(|r| {
                r == &json!({
                    "domain_suffix": expected_protected,
                    "server": DNS_AI,
                })
            })
            .unwrap();
        let corp_dns_pos = dns_rules.iter().position(|r| r["server"] == "dns-corp-0").unwrap();
        let user_dns_pos = dns_rules
            .iter()
            .position(|r| r["domain_suffix"] == json!(["gemini.google.com"]) && r["server"] == DNS_CN)
            .unwrap();
        assert!(
            ptr_pos < dns_tel_pos
                && dns_tel_pos < dns_block_v6_ech_pos
                && dns_block_v6_ech_pos < dns_v4_fakeip_pos
                && dns_v4_fakeip_pos < dns_v4_ai_pos
                && dns_v4_ai_pos < corp_dns_pos
                && corp_dns_pos < user_dns_pos
        );

        // With fakeip disabled, DNS rule routes directly to DNS_AI (detoured via pinned outbound) with no deprecated strategy.
        opts.fakeip = false;
        let cfg_nofake = generate(&[node("us-res-1"), node("jp-dc-2")], &opts).unwrap().config;
        assert_references(&cfg_nofake);
        assert!(crate::killswitch::audit(&cfg_nofake).is_empty());
        let dns_nofake = cfg_nofake["dns"]["rules"].as_array().unwrap();
        assert!(dns_nofake.iter().all(|r| r.get("strategy").is_none()));
        assert!(dns_nofake.iter().any(|r| {
            r == &json!({
                "domain_suffix": expected_protected,
                "server": DNS_AI,
            })
        }));
        assert!(dns_nofake.iter().all(|r| r["server"] != DNS_FAKEIP));

        // Custom hostname remote_dns must bootstrap dns-ai via dns-ai-boot detoured through pinned outbound.
        opts.remote_dns = "https://dns.quad9.net/dns-query".into();
        let cfg_custom_doh = generate(&[node("us-res-1"), node("jp-dc-2")], &opts).unwrap().config;
        assert_references(&cfg_custom_doh);
        assert!(crate::killswitch::audit(&cfg_custom_doh).is_empty());
        let servers = cfg_custom_doh["dns"]["servers"].as_array().unwrap();
        assert!(servers.iter().any(|s| s["tag"] == DNS_AI_BOOT && s["detour"] == "us-res-1"));
        assert!(servers
            .iter()
            .any(|s| s["tag"] == DNS_AI && s["detour"] == "us-res-1" && s["domain_resolver"]["server"] == DNS_AI_BOOT));
    }

    #[test]
    fn ai_guard_fails_closed_when_pinned_tag_missing_none_or_non_concrete() {
        let protected = vec!["gemini.google.com".to_string(), "chatgpt.com".to_string()];
        let expected_protected = json!(["chatgpt.com", "gemini.google.com"]);

        for (pinned, expect_warning) in [
            (None, false),
            (Some("deleted-node".to_string()), true),
            (Some(TAG_AUTO.to_string()), true),
            (Some(TAG_PROXY.to_string()), true),
            (Some(TAG_DIRECT.to_string()), true),
        ] {
            let mut opts = options();
            opts.ai_guard = Some(AiGuardRouting {
                protected_domains: protected.clone(),
                telemetry_domains: vec!["google-analytics.com".into()],
                pinned_outbound_tag: pinned.clone(),
            });
            let generated = generate(&[node("us-res-1")], &opts).unwrap();
            assert_eq!(
                generated.warnings.iter().any(|w| w.contains("ai_guard") && w.contains("fail-closed")),
                expect_warning,
                "pinned={pinned:?}, warnings={:?}",
                generated.warnings
            );
            let cfg = generated.config;
            assert_references(&cfg);
            assert!(crate::killswitch::audit(&cfg).is_empty(), "{:?}", crate::killswitch::audit(&cfg));

            let routes = cfg["route"]["rules"].as_array().unwrap();
            let v6_reject = routes
                .iter()
                .position(|r| {
                    r == &json!({
                        "domain_suffix": expected_protected,
                        "ip_cidr": ["::/0"],
                        "action": "reject",
                    })
                })
                .unwrap();
            let block_all = routes
                .iter()
                .position(|r| r == &json!({ "domain_suffix": expected_protected, "action": "reject" }))
                .unwrap();
            assert!(v6_reject < block_all);
            // Must NEVER route protected AI domains to auto, proxy, direct, or any node.
            assert!(routes
                .iter()
                .all(|r| !(r["domain_suffix"] == expected_protected && r.get("outbound").is_some())));

            let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
            assert!(dns_rules.contains(&json!({
                "domain_suffix": expected_protected,
                "action": "predefined",
                "rcode": "NXDOMAIN",
            })));
        }
    }

    #[test]
    fn ai_guard_precedes_interface_split_tunnel_and_passes_audit() {
        let mut opts = options();
        opts.split_tunnel = Some(SplitTunnelSettings {
            interface: "Corp VPN".into(),
            cidrs: vec!["10.72.1.0/24".into()],
            dns_server: Some("10.72.1.53".into()),
            dns_suffixes: vec!["corp.example".into()],
        });
        opts.ai_guard = Some(AiGuardRouting {
            protected_domains: vec!["gemini.google.com".into()],
            telemetry_domains: vec!["google-analytics.com".into()],
            pinned_outbound_tag: Some("us-res-1".into()),
        });

        let cfg = generate(&[node("us-res-1")], &opts).unwrap().config;
        assert_references(&cfg);
        assert!(crate::killswitch::audit(&cfg).is_empty(), "{:?}", crate::killswitch::audit(&cfg));

        let routes = cfg["route"]["rules"].as_array().unwrap();
        let ai_pos = routes
            .iter()
            .position(|r| r == &json!({ "domain_suffix": ["gemini.google.com"], "outbound": "us-res-1" }))
            .unwrap();
        let split_data_pos = routes.iter().position(|r| r["outbound"] == split_tunnel::DATA_TAG).unwrap();
        assert!(ai_pos < split_data_pos);

        let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
        let ai_dns_pos = dns_rules
            .iter()
            .position(|r| r["domain_suffix"] == json!(["gemini.google.com"]) && r["server"] == DNS_AI)
            .unwrap();
        let split_dns_pos = dns_rules.iter().position(|r| r["server"] == split_tunnel::DNS_TAG).unwrap();
        assert!(ai_dns_pos < split_dns_pos);
    }

    #[test]
    fn ai_guard_forces_dns_hijack_even_when_dns_hijack_opt_is_false() {
        let protected = vec!["chatgpt.com".to_string(), "openai.com".to_string()];
        let expected_protected = json!(["chatgpt.com", "openai.com"]);

        for pinned in [Some("us-res-1".to_string()), None] {
            let mut opts = options();
            opts.dns_hijack = false;
            opts.tun = true;
            opts.fakeip = true;
            opts.ai_guard = Some(AiGuardRouting {
                protected_domains: protected.clone(),
                telemetry_domains: vec!["google-analytics.com".into()],
                pinned_outbound_tag: pinned.clone(),
            });

            let generated = generate(&[node("us-res-1"), node("hk-main-1")], &opts).unwrap();
            assert!(
                generated.warnings.iter().any(|w| w.contains("ai_guard") && w.contains("hijack-dns")),
                "pinned={pinned:?}: expected warning when forcing hijack-dns, got {:?}",
                generated.warnings
            );
            let cfg = generated.config;
            assert_references(&cfg);
            assert!(crate::killswitch::audit(&cfg).is_empty(), "{:?}", crate::killswitch::audit(&cfg));

            let routes = cfg["route"]["rules"].as_array().unwrap();
            assert!(
                routes.contains(&json!({ "protocol": "dns", "action": "hijack-dns" })),
                "pinned={pinned:?}: must emit hijack-dns when AI Guard is active"
            );
            assert!(
                !routes.contains(&json!({ "protocol": "dns", "outbound": TAG_PROXY })),
                "pinned={pinned:?}: must NEVER bypass sing-box DNS router via proxy outbound when AI Guard is active"
            );

            let hijack_pos = routes.iter().position(|r| r == &json!({ "protocol": "dns", "action": "hijack-dns" })).unwrap();
            let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
            if pinned.is_some() {
                let resolve_pos = routes
                    .iter()
                    .position(|r| r["domain_suffix"] == expected_protected && r["action"] == "resolve")
                    .unwrap();
                assert!(hijack_pos < resolve_pos);
                assert!(dns_rules.contains(&json!({
                    "domain_suffix": expected_protected,
                    "query_type": ["AAAA", "HTTPS", "SVCB"],
                    "action": "predefined",
                    "rcode": "NOERROR",
                })));
            } else {
                let reject_pos = routes
                    .iter()
                    .position(|r| r == &json!({ "domain_suffix": expected_protected, "action": "reject" }))
                    .unwrap();
                assert!(hijack_pos < reject_pos);
                assert!(dns_rules.contains(&json!({
                    "domain_suffix": expected_protected,
                    "action": "predefined",
                    "rcode": "NXDOMAIN",
                })));
            }
        }
    }

    #[test]
    fn ai_guard_zero_cages_validates_cage_probe_port_range_and_uniqueness() {
        let make_opts = |probe_port: Option<u16>| {
            let mut opts = options();
            opts.clash_listen = "127.0.0.1:19090".into();
            opts.mixed_port = Some(17890);
            opts.cages.clear();
            opts.cage_probe_port = probe_port;
            opts.ai_guard = Some(AiGuardRouting {
                protected_domains: vec!["chatgpt.com".into(), "gemini.google.com".into()],
                telemetry_domains: vec![],
                pinned_outbound_tag: Some("us-res-1".into()),
            });
            opts.ai_guard_probe_tag = Some("us-res-1".into());
            opts
        };

        let nodes = [node("us-res-1"), node("jp-main-1")];

        // Privileged / zero ports (< 1024) must be rejected even with 0 cages enabled.
        for bad_port in [0u16, 80, 1023] {
            let err = generate(&nodes, &make_opts(Some(bad_port))).unwrap_err();
            assert!(
                err.to_string().contains(">= 1024"),
                "probe port {bad_port} must be rejected as < 1024, got: {err}"
            );
        }

        // Colliding with clash_api port must be rejected.
        let err_clash = generate(&nodes, &make_opts(Some(19090))).unwrap_err();
        assert!(
            err_clash.to_string().contains("used twice"),
            "probe port colliding with clash_api must be rejected, got: {err_clash}"
        );

        // Colliding with mixed_port (system proxy) must be rejected.
        let err_mixed = generate(&nodes, &make_opts(Some(17890))).unwrap_err();
        assert!(
            err_mixed.to_string().contains("used twice"),
            "probe port colliding with mixed_port must be rejected, got: {err_mixed}"
        );

        // Valid unique probe port >= 1024 succeeds, provisions cage-probe-in, and passes kill-switch audit.
        let generated = generate(&nodes, &make_opts(Some(24002))).unwrap();
        assert_references(&generated.config);
        assert!(
            crate::killswitch::audit(&generated.config).is_empty(),
            "{:?}",
            crate::killswitch::audit(&generated.config)
        );
        assert!(generated.config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["tag"] == cage::TAG_PROBE_IN && i["listen_port"] == 24002));

        // Omitting cage_probe_port with 0 cages remains allowed and does not provision cage-probe-in.
        let no_probe = generate(&nodes, &make_opts(None)).unwrap();
        assert_references(&no_probe.config);
        assert!(crate::killswitch::audit(&no_probe.config).is_empty());
        assert!(!no_probe.config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["tag"] == cage::TAG_PROBE_IN));
    }
}

//! Kill switch layer 2: the firewall rule set, computed without any OS calls so it can be unit
//! tested everywhere. [`crate::wfp`] (Windows only) turns a [`Plan`] into WFP filters.
//!
//! While the user wants to be connected, every outbound (and inbound) connection is blocked
//! except:
//! * loopback;
//! * the pinned `sing-box.exe` itself (by WFP app id) — it must reach the nodes directly;
//! * traffic whose local address is inside the TUN subnets from the config (that is traffic
//!   already inside the tunnel; matching the address instead of the interface LUID keeps working
//!   across core restarts, which recreate the adapter with a new LUID);
//! * DHCP (v4 68→67, v6 546→547) and IPv6 link-local / NDP (`fe80::/10`, `ff02::/16`, ICMPv6),
//!   so the physical link keeps its address while the core restarts;
//! * LAN ranges, only when the config itself routes private addresses direct
//!   (`ip_is_private → direct`), i.e. the same LAN policy as while the core runs — but never
//!   remote ports 53 / 5353 / 5355 (DNS, mDNS, LLMNR): a higher-weight block rule stops plain
//!   DNS to the router (forwarded to the ISP) and multicast name resolution while the core is
//!   down. Loopback, sing-box.exe and the tunnel sit above that block.
//! * STUN UDP ports ([`STUN_UDP_PORTS`]) are blocked at the same weight as DNS, so neither a
//!   LAN permit nor a corp VPN exclude permit can leak the real address through WebRTC / STUN;
//! * corp VPN excluded subnets (the tun inbound's `route_exclude_address`, filtered by
//!   `ofvpn_core::netguard::is_safe_exclude_cidr`) are permitted at the LAN weight;
//! * when the config rejects IPv6 (`ip_version: 6 → reject`) the plan is strict: no DHCPv6,
//!   NDP, LAN v6 or v6 exclude permit — only loopback, sing-box and the tunnel pass on IPv6.
//!
//! The rules stay armed through core crashes and restarts and after the restart budget is used
//! up; they are removed only by an explicit Stop (user disconnect) or when the service stops.
//!
//! Local proxy guard (security review round 3, item 2), armed whenever the config has the
//! loopback `mixed` inbound (system-proxy mode, TUN or not): connections to 127.0.0.0/8 / ::1 on
//! the proxy port are permitted only for processes running as the installing user (owner SID,
//! `FWPM_CONDITION_ALE_USER_ID`); everybody else — other accounts on the machine, RDP sessions,
//! services — is blocked. Both rules sit above the loopback permit. No password is involved, so
//! WinINet / system-proxy apps keep working without credential prompts.

use serde_json::Value;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

// WFP treats FWP_UINT8 weights as range indices, valid only from 0 through 15.
/// Cage / probe port: only a process running inside the cage's AppContainer may connect …
pub const WEIGHT_CAGE_PACKAGE: u8 = 15;
/// … and every other process — including an ordinary process of the same user — is refused.
/// Above [`WEIGHT_PROXY_OWNER`] and the loopback permit on purpose: a bound cage must not be
/// reachable through the generic loopback exception.
pub const WEIGHT_CAGE_BLOCK: u8 = 14;
/// Local proxy port: the owner's processes may connect …
pub const WEIGHT_PROXY_OWNER: u8 = 13;
/// … nobody else may (above the loopback permit).
pub const WEIGHT_PROXY_BLOCK: u8 = 12;
/// Loopback, the pinned core and the tunnel: above everything else (incl. the LAN DNS block).
pub const WEIGHT_PERMIT_CORE: u8 = 11;
/// DNS / mDNS / LLMNR ports: blocked even towards LAN while protecting (the core's own DNS goes
/// through the tunnel; a plain query to the router would be forwarded to the ISP).
pub const WEIGHT_BLOCK_DNS: u8 = 10;
/// DHCP, NDP, LAN.
pub const WEIGHT_PERMIT: u8 = 9;
pub const WEIGHT_BLOCK: u8 = 0;
/// Remote ports never permitted by the LAN / DHCP / NDP permits: DNS, mDNS, LLMNR.
pub const DNS_PORTS: &[u16] = &[53, 5353, 5355];
/// STUN / TURN UDP ports (incl. Google's 19302–19309): blocked outside the tunnel at
/// [`WEIGHT_BLOCK_DNS`] so WebRTC cannot reveal the real address via LAN / corp VPN permits.
pub const STUN_UDP_PORTS: &[u16] = &[3478, 3479, 5349, 19302, 19303, 19304, 19305, 19306, 19307, 19308, 19309];
/// 企业 VPN 排除网段放行规则的名称（按名称精确识别，供 marker 恢复）。
pub const NAME_CORP_EXCLUDE: &str = "ofVPN permit corp VPN exclude";
/// marker 中最多接受的企业排除网段数量；超出视为不可信记录，一条都不恢复。
const MAX_CORP_EXCLUDES: usize = 256;

pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

/// An address prefix, normalized to its network address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl Net {
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Net> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return None;
        }
        let addr = match addr {
            IpAddr::V4(a) => {
                let m = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
                IpAddr::V4(Ipv4Addr::from(u32::from(a) & m))
            }
            IpAddr::V6(a) => {
                let m = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
                IpAddr::V6(Ipv6Addr::from(u128::from(a) & m))
            }
        };
        Some(Net { addr, prefix })
    }

    /// `"172.19.0.1/30"` → `172.19.0.0/30`; a bare address is a host prefix.
    pub fn parse(s: &str) -> Option<Net> {
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = a.trim().parse().ok()?;
        let prefix = match p {
            Some(p) => p.trim().parse().ok()?,
            None if addr.is_ipv4() => 32,
            None => 128,
        };
        Net::new(addr, prefix)
    }

    pub fn family(&self) -> Family {
        if self.addr.is_ipv4() {
            Family::V4
        } else {
            Family::V6
        }
    }

    /// IPv4 mask in host byte order (what `FWP_V4_ADDR_AND_MASK` expects).
    pub fn v4_mask(&self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix.min(32))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cond {
    /// `FWPM_CONDITION_FLAGS` has `FWP_CONDITION_FLAG_IS_LOOPBACK`.
    Loopback,
    /// `FWPM_CONDITION_ALE_APP_ID` equals the app id of this executable.
    App(PathBuf),
    LocalAddr(Net),
    RemoteAddr(Net),
    Protocol(u8),
    LocalPort(u16),
    RemotePort(u16),
    /// `FWPM_CONDITION_ALE_USER_ID`: the connecting process runs as this user SID.
    User(String),
    /// `FWPM_CONDITION_ALE_PACKAGE_ID`: the connecting process runs inside the AppContainer with
    /// this profile name. The SID is derived from the name by [`crate::wfp`], so client and
    /// service agree on the identity without exchanging anything but the cage id.
    Package(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub name: String,
    pub family: Family,
    pub permit: bool,
    pub weight: u8,
    /// ANDed. Every rule has distinct condition kinds (no OR semantics needed).
    pub conds: Vec<Cond>,
    /// Only on the ALE connect layer (the proxy guard: it is about who connects).
    pub connect_only: bool,
}

/// Each rule is installed on both the ALE connect and ALE recv-accept layer of its family
/// (unless `connect_only`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub rules: Vec<Rule>,
}

/// LAN ranges permitted when the config routes private addresses direct.
pub const LAN_V4: &[&str] =
    &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"];
pub const LAN_V6: &[&str] = &["fc00::/7", "fe80::/10", "ff00::/8"];
/// Link-local scope that must work even with LAN blocked (NDP, router discovery, DHCPv6).
pub const LINK_LOCAL_V6: &[&str] = &["fe80::/10", "ff02::/16"];

/// TUN subnets from the config's tun inbound `address` list.
///
/// Prefixes broader than /24 (v4) or /112 (v6) are dropped: these become `permit` rules for "the
/// tunnel" at a weight above the catch-all block, so `address: ["0.0.0.0/0"]` would permit every
/// destination. `ofvpn_core::killswitch::audit` already refuses such a config, and this is the
/// second line of defence for a config that reaches the service by another route.
pub fn tun_nets(config: &Value) -> Vec<Net> {
    config["inbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|i| i["type"] == "tun")
        .flat_map(|i| i["address"].as_array().cloned().unwrap_or_default())
        .filter_map(|a| a.as_str().and_then(Net::parse))
        .filter(usable_tun_net)
        .collect()
}

fn usable_tun_net(n: &Net) -> bool {
    match n.addr {
        std::net::IpAddr::V4(ip) => (24..=32).contains(&n.prefix) && (ip.is_private() || ip.is_link_local()),
        std::net::IpAddr::V6(ip) => {
            (112..=128).contains(&n.prefix) && (ip.is_unique_local() || ip.is_unicast_link_local())
        }
    }
}

/// True when the config has a TUN inbound (the kill switch applies). A "system proxy only"
/// config has none and is never armed (see `Supervisor::start`).
pub fn has_tun(config: &Value) -> bool {
    config["inbounds"].as_array().into_iter().flatten().any(|i| i["type"] == "tun")
}

/// True when the config sends private/LAN destinations direct while the core runs.
pub fn config_allows_lan(config: &Value) -> bool {
    config["route"]["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|r| r["ip_is_private"] == true && r["outbound"] == "direct" && r.as_object().is_some_and(|o| o.len() == 2))
}

/// Local port of the mixed listener when it binds the wildcard address (允许局域网连接). Such a
/// listener is meant for other devices, which the default Windows Firewall inbound policy would
/// drop — so the service permits exactly that port from the LAN ranges.
pub fn lan_proxy_port(config: &Value) -> Option<u16> {
    config["inbounds"].as_array().into_iter().flatten().find_map(|i| {
        // 笼口（cage-in-* / cage-probe-in）只监听回环，永远不该被当成"允许局域网连接"的那个端口放行。
        if i["tag"].as_str().is_some_and(|t| t.starts_with("cage-")) {
            return None;
        }
        let wildcard = i["listen"]
            .as_str()
            .and_then(|l| l.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>().ok())
            .is_some_and(|ip| ip.is_unspecified());
        if i["type"] != "mixed" || !wildcard {
            return None;
        }
        i["listen_port"].as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0)
    })
}

/// 企业 VPN 排除网段：tun 入站的 `route_exclude_address`，逐条经
/// `is_safe_exclude_cidr` 校验（拒绝 `/0`、`/1`、环回与 ofVPN 自身 TUN 网段），按出现顺序去重。
pub fn tun_exclude_nets(config: &Value) -> Vec<Net> {
    let mut out: Vec<Net> = Vec::new();
    let candidates = config["inbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|i| i["type"] == "tun")
        .flat_map(|i| i["route_exclude_address"].as_array().cloned().unwrap_or_default())
        .filter_map(|a| a.as_str().map(str::to_string))
        .filter(|s| ofvpn_core::netguard::is_safe_exclude_cidr(s))
        .filter_map(|s| Net::parse(&s));
    for n in candidates {
        if !out.contains(&n) {
            out.push(n);
        }
    }
    out
}

/// 配置是否放行 IPv6：只要路由规则里有 `ip_version: 6 → reject`，就视为 IPv6 关闭。
pub fn config_allows_ipv6(config: &Value) -> bool {
    !config["route"]["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|r| r["ip_version"] == 6 && r["action"] == "reject")
}

pub fn plan_for(config: &Value, singbox: &Path) -> Plan {
    build_with(
        singbox,
        &tun_nets(config),
        config_allows_lan(config),
        lan_proxy_port(config),
        config_allows_ipv6(config),
        &tun_exclude_nets(config),
    )
}

/// 兼容入口：IPv6 开启、无企业排除网段。
pub fn build(singbox: &Path, tun: &[Net], allow_lan: bool, lan_proxy: Option<u16>) -> Plan {
    build_with(singbox, tun, allow_lan, lan_proxy, true, &[])
}

/// 完整的规则集。`ipv6_enabled == false` 时省略 DHCPv6、NDP、LAN v6、v6 局域网代理端口与
/// v6 企业排除放行；v6 的 loopback、sing-box、隧道、DNS/STUN 封锁与兜底封锁保持不变。
pub fn build_with(
    singbox: &Path,
    tun: &[Net],
    allow_lan: bool,
    lan_proxy: Option<u16>,
    ipv6_enabled: bool,
    corp_excludes: &[Net],
) -> Plan {
    let mut rules = Vec::new();
    let rule = |name: &str, family: Family, permit: bool, weight: u8, conds: Vec<Cond>| Rule {
        name: format!("ofVPN {} {name}", if permit { "permit" } else { "block" }),
        family,
        permit,
        weight,
        conds,
        connect_only: false,
    };
    let core = |name: &str, family: Family, conds: Vec<Cond>| rule(name, family, true, WEIGHT_PERMIT_CORE, conds);
    let permit = |name: &str, family: Family, conds: Vec<Cond>| rule(name, family, true, WEIGHT_PERMIT, conds);
    let net = |s: &str| Net::parse(s).expect("static prefix");
    for f in [Family::V4, Family::V6] {
        rules.push(core("loopback", f, vec![Cond::Loopback]));
        rules.push(core(
            "sing-box",
            f,
            vec![Cond::App(singbox.to_path_buf()), Cond::User(crate::acl::SID_SYSTEM.into())],
        ));
    }
    for n in tun {
        rules.push(core("tunnel", n.family(), vec![Cond::LocalAddr(*n)]));
    }
    for f in [Family::V4, Family::V6] {
        for p in DNS_PORTS {
            rules.push(rule(&format!("DNS port {p}"), f, false, WEIGHT_BLOCK_DNS, vec![Cond::RemotePort(*p)]));
        }
        // STUN：低于核心放行（sing-box 与隧道照常），高于 LAN / 企业排除放行（不能借道泄露）。
        for p in STUN_UDP_PORTS {
            rules.push(rule(
                &format!("STUN UDP port {p}"),
                f,
                false,
                WEIGHT_BLOCK_DNS,
                vec![Cond::Protocol(PROTO_UDP), Cond::RemotePort(*p)],
            ));
        }
    }
    rules.push(permit("DHCP", Family::V4, vec![Cond::Protocol(PROTO_UDP), Cond::LocalPort(68), Cond::RemotePort(67)]));
    if ipv6_enabled {
        rules.push(permit(
            "DHCPv6",
            Family::V6,
            vec![Cond::Protocol(PROTO_UDP), Cond::LocalPort(546), Cond::RemotePort(547)],
        ));
        for s in LINK_LOCAL_V6 {
            rules.push(permit("NDP", Family::V6, vec![Cond::Protocol(PROTO_ICMPV6), Cond::RemoteAddr(net(s))]));
        }
    }
    let lan_v6: &[&str] = if ipv6_enabled { LAN_V6 } else { &[] };
    if allow_lan {
        for s in LAN_V4.iter().chain(lan_v6) {
            let n = net(s);
            rules.push(permit("LAN", n.family(), vec![Cond::RemoteAddr(n)]));
        }
    }
    if let Some(port) = lan_proxy {
        // 允许局域网连接: accept the LAN peers' connections to the local proxy port (recv-accept
        // layer), which the Windows Firewall inbound policy would otherwise drop.
        for s in LAN_V4.iter().chain(lan_v6) {
            let n = net(s);
            rules.push(permit("LAN proxy port", n.family(), vec![Cond::RemoteAddr(n), Cond::LocalPort(port)]));
        }
    }
    // 企业 VPN 排除网段：再校验一次（纵深防御），按出现顺序去重；IPv6 关闭时跳过 v6 网段。
    let mut seen: Vec<Net> = Vec::new();
    for n in corp_excludes {
        if seen.contains(n)
            || (!ipv6_enabled && n.family() == Family::V6)
            || !ofvpn_core::netguard::is_safe_exclude_cidr(&format!("{}/{}", n.addr, n.prefix))
        {
            continue;
        }
        seen.push(*n);
        rules.push(Rule {
            name: NAME_CORP_EXCLUDE.into(),
            family: n.family(),
            permit: true,
            weight: WEIGHT_PERMIT,
            conds: vec![Cond::RemoteAddr(*n)],
            connect_only: false,
        });
    }
    for f in [Family::V4, Family::V6] {
        rules.push(Rule {
            name: BLOCK_ALL.into(),
            family: f,
            permit: false,
            weight: WEIGHT_BLOCK,
            conds: Vec::new(),
            connect_only: false,
        });
    }
    Plan { rules }
}

/// Name of the catch-all block rule: present iff the plan is a kill switch (TUN).
const BLOCK_ALL: &str = "ofVPN block everything else";

/// Rule names of the three port guards. Classified by exact name (see [`guard_kind`]) so that
/// rewording a label can never silently drop a guard from a plan or from the recovery marker.
pub const NAME_PROXY_PERMIT: &str = "ofVPN permit local proxy (owner)";
pub const NAME_PROXY_BLOCK: &str = "ofVPN block local proxy (other users)";
pub const NAME_CAGE_PERMIT: &str = "ofVPN permit cage port (bound process)";
pub const NAME_CAGE_BLOCK: &str = "ofVPN block cage port (other processes)";
pub const NAME_PROBE_PERMIT: &str = "ofVPN permit cage probe (client)";
pub const NAME_PROBE_BLOCK: &str = "ofVPN block cage probe (other processes)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardKind {
    /// Local proxy / unbound cage: the owner's processes.
    Proxy,
    /// Bound cage: processes inside the cage's AppContainer.
    Cage,
    /// Cage probe: the client executable itself.
    Probe,
}

pub fn guard_kind(r: &Rule) -> Option<GuardKind> {
    match r.name.as_str() {
        NAME_PROXY_PERMIT | NAME_PROXY_BLOCK => Some(GuardKind::Proxy),
        NAME_CAGE_PERMIT | NAME_CAGE_BLOCK => Some(GuardKind::Cage),
        NAME_PROBE_PERMIT | NAME_PROBE_BLOCK => Some(GuardKind::Probe),
        _ => None,
    }
}

impl Plan {
    /// True when the plan contains the kill switch (not just the proxy guard).
    pub fn is_kill_switch(&self) -> bool {
        self.rules.iter().any(|r| r.name == BLOCK_ALL)
    }

    /// The same plan without any port guard (system proxy, cages, probe).
    pub fn without_guard(&self) -> Plan {
        Plan { rules: self.rules.iter().filter(|r| guard_kind(r).is_none()).cloned().collect() }
    }

    /// The same plan with its *owner* guard bound to `owner_sid` instead (same ports). Used when
    /// a repair by another user changes the service owner while the guard is armed. Cage and
    /// probe guards identify a container / an image, not an account, and stay untouched.
    pub fn with_guard_owner(&self, owner_sid: &str) -> Plan {
        let ports = self.guard_ports_of(GuardKind::Proxy);
        if ports.is_empty() {
            return self.clone();
        }
        let mut plan =
            Plan { rules: self.rules.iter().filter(|r| guard_kind(r) != Some(GuardKind::Proxy)).cloned().collect() };
        for port in ports {
            plan.rules.extend(proxy_guard(port, owner_sid));
        }
        plan
    }

    /// Every guarded port of one kind.
    pub fn guard_ports_of(&self, kind: GuardKind) -> BTreeSet<u16> {
        self.rules
            .iter()
            .filter(|r| guard_kind(r) == Some(kind))
            .filter_map(|r| r.conds.iter().find_map(|c| if let Cond::RemotePort(p) = c { Some(*p) } else { None }))
            .collect()
    }

    /// Every port this plan guards, whatever the kind.
    pub fn guard_ports(&self) -> BTreeSet<u16> {
        self.rules
            .iter()
            .filter(|r| guard_kind(r).is_some())
            .filter_map(|r| r.conds.iter().find_map(|c| if let Cond::RemotePort(p) = c { Some(*p) } else { None }))
            .collect()
    }
}

/// Ports of every `mixed` inbound (system proxy, cages and the cage probe). A config may have
/// several, and each one is guarded before the core is allowed to listen.
pub fn proxy_ports(config: &Value) -> Vec<u16> {
    config["inbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|i| i["type"] == "mixed")
        .filter_map(|i| i["listen_port"].as_u64())
        .filter_map(|p| u16::try_from(p).ok())
        .filter(|p| *p > 0)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// `(cage id, port)` of every `cage-in-<id>` listener.
pub fn cage_ports(config: &Value) -> Vec<(String, u16)> {
    config["inbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|i| i["type"] == "mixed")
        .filter_map(|i| {
            let id = i["tag"]
                .as_str()?
                .strip_prefix(ofvpn_core::cage::IN_PREFIX)
                .filter(|id| ofvpn_core::cage::valid_id(id))?;
            Some((id.to_string(), i["listen_port"].as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0)?))
        })
        .collect()
}

/// Port of the `cage-probe-in` listener (the client measures a cage's exit through it).
pub fn probe_port(config: &Value) -> Option<u16> {
    config["inbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|i| i["type"] == "mixed" && i["tag"] == ofvpn_core::cage::TAG_PROBE_IN)
        .find_map(|i| i["listen_port"].as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0))
}

/// The local proxy guard (see the module docs): per family, permit the owner's connections to
/// the loopback proxy port, block everyone else's. TCP and UDP (SOCKS5 UDP associate).
pub fn proxy_guard(port: u16, owner_sid: &str) -> Vec<Rule> {
    let mut v = Vec::new();
    for (family, net) in [(Family::V4, "127.0.0.0/8"), (Family::V6, "::1/128")] {
        let n = Net::parse(net).expect("static prefix");
        v.push(Rule {
            name: NAME_PROXY_PERMIT.into(),
            family,
            permit: true,
            weight: WEIGHT_PROXY_OWNER,
            conds: vec![Cond::RemoteAddr(n), Cond::RemotePort(port), Cond::User(owner_sid.to_string())],
            connect_only: true,
        });
        v.push(Rule {
            name: NAME_PROXY_BLOCK.into(),
            family,
            permit: false,
            weight: WEIGHT_PROXY_BLOCK,
            conds: vec![Cond::RemoteAddr(n), Cond::RemotePort(port)],
            connect_only: true,
        });
    }
    v
}

/// 进程级绑定：笼口只放行本笼 AppContainer（`ofvpn.cage.<id>`）里的进程，其余一律拒绝。
/// 权重高于 loopback 放行与 owner 放行，同一用户的普通进程也连不上这个笼。
pub fn cage_guard(container: &str, port: u16) -> Vec<Rule> {
    let mut v = Vec::new();
    for (family, net) in [(Family::V4, "127.0.0.0/8"), (Family::V6, "::1/128")] {
        let n = Net::parse(net).expect("static prefix");
        v.push(Rule {
            name: NAME_CAGE_PERMIT.into(),
            family,
            permit: true,
            weight: WEIGHT_CAGE_PACKAGE,
            conds: vec![Cond::RemoteAddr(n), Cond::RemotePort(port), Cond::Package(container.to_string())],
            connect_only: true,
        });
        v.push(Rule {
            name: NAME_CAGE_BLOCK.into(),
            family,
            permit: false,
            weight: WEIGHT_CAGE_BLOCK,
            conds: vec![Cond::RemoteAddr(n), Cond::RemotePort(port)],
            connect_only: true,
        });
    }
    v
}

/// 探活口只放行客户端自己的可执行文件（按镜像路径），其余一律拒绝。
pub fn probe_guard(port: u16, client_exe: &Path) -> Vec<Rule> {
    let mut v = Vec::new();
    for (family, net) in [(Family::V4, "127.0.0.0/8"), (Family::V6, "::1/128")] {
        let n = Net::parse(net).expect("static prefix");
        v.push(Rule {
            name: NAME_PROBE_PERMIT.into(),
            family,
            permit: true,
            weight: WEIGHT_CAGE_PACKAGE,
            conds: vec![Cond::RemoteAddr(n), Cond::RemotePort(port), Cond::App(client_exe.to_path_buf())],
            connect_only: true,
        });
        v.push(Rule {
            name: NAME_PROBE_BLOCK.into(),
            family,
            permit: false,
            weight: WEIGHT_CAGE_BLOCK,
            conds: vec![Cond::RemoteAddr(n), Cond::RemotePort(port)],
            connect_only: true,
        });
    }
    v
}

/// Every port guard this config's listeners need:
/// * system proxy and cages the user left unbound: the owner SID (first-phase behaviour);
/// * bound cages: the cage's AppContainer only;
/// * the probe port: the client executable only — or, when the client did not say which image it
///   is (an older client), the owner guard it had before, never anything wider.
///
/// Every `mixed` listener ends up guarded by exactly one of the three.
pub fn guards(config: &Value, owner_sid: &str, bound: &BTreeSet<String>, client_exe: Option<&Path>) -> Vec<Rule> {
    let mut v = Vec::new();
    for inbound in config["inbounds"].as_array().into_iter().flatten() {
        if inbound["type"] != "mixed" {
            continue;
        }
        let Some(port) = inbound["listen_port"].as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0) else {
            continue;
        };
        let tag = inbound["tag"].as_str().unwrap_or("");
        if tag == ofvpn_core::cage::TAG_PROBE_IN {
            v.extend(match client_exe {
                Some(exe) => probe_guard(port, exe),
                None => proxy_guard(port, owner_sid),
            });
        } else if let Some(id) =
            tag.strip_prefix(ofvpn_core::cage::IN_PREFIX).filter(|id| ofvpn_core::cage::valid_id(id))
        {
            v.extend(if bound.contains(id) {
                cage_guard(&ofvpn_core::cage::app_container_name(id), port)
            } else {
                proxy_guard(port, owner_sid)
            });
        } else {
            v.extend(proxy_guard(port, owner_sid));
        }
    }
    v
}

/// What a restarted service needs to re-arm the same plan (persisted as JSON in the core work
/// dir while armed; contains no secrets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marker {
    pub tun: Vec<Net>,
    pub allow_lan: bool,
    /// 允许局域网连接: the local proxy port permitted for LAN peers (None = loopback only).
    pub lan_port: Option<u16>,
    /// Preserve every owner guard through a crash, before a replacement core is started: one
    /// entry per port (system proxy, unbound cages, a probe port without a known client image).
    pub guards: Vec<(u16, String)>,
    /// Process-bound cages: `(port, AppContainer name)`. Without them a restarted service would
    /// re-arm these ports with the wider owner guard.
    pub cages: Vec<(u16, String)>,
    /// The cage probe port and the client executable allowed to use it.
    pub probe: Option<(u16, String)>,
    /// IPv6 放行（DHCPv6 / NDP / LAN v6）；false 为严格 IPv6 关闭。
    pub ipv6: bool,
    /// 企业 VPN 排除网段（已经过 `is_safe_exclude_cidr` 校验）。
    pub corp_excludes: Vec<Net>,
}

/// Version written by [`Marker::to_json`]. v1 guarded exactly one port, v2 had no process
/// binding (every cage port was an owner guard).
pub const MARKER_VERSION: u64 = 3;
/// 系统代理 + 每个笼 + 探活入口：超过这个数量的守卫端口记录一律不认。
const MAX_GUARD_PORTS: usize = ofvpn_core::cage::MAX_CAGES + 2;

impl Marker {
    pub fn of(plan: &Plan) -> Marker {
        let tun = plan
            .rules
            .iter()
            .filter(|r| r.name.ends_with("permit tunnel"))
            .filter_map(|r| r.conds.iter().find_map(|c| if let Cond::LocalAddr(n) = c { Some(*n) } else { None }))
            .collect();
        let allow_lan = plan.rules.iter().any(|r| r.name.ends_with("permit LAN"));
        let lan_port = plan
            .rules
            .iter()
            .filter(|r| r.name.ends_with("permit LAN proxy port"))
            .find_map(|r| r.conds.iter().find_map(|c| if let Cond::LocalPort(p) = c { Some(*p) } else { None }));
        let port_of = |r: &Rule| r.conds.iter().find_map(|c| if let Cond::RemotePort(p) = c { Some(*p) } else { None });
        let mut guards: Vec<(u16, String)> = plan
            .rules
            .iter()
            .filter(|r| r.name == NAME_PROXY_PERMIT)
            .filter_map(|r| {
                let sid = r.conds.iter().find_map(|c| if let Cond::User(s) = c { Some(s.clone()) } else { None })?;
                Some((port_of(r)?, sid))
            })
            .collect();
        guards.sort();
        guards.dedup();
        let mut cages: Vec<(u16, String)> = plan
            .rules
            .iter()
            .filter(|r| r.name == NAME_CAGE_PERMIT)
            .filter_map(|r| {
                let name =
                    r.conds.iter().find_map(|c| if let Cond::Package(n) = c { Some(n.clone()) } else { None })?;
                Some((port_of(r)?, name))
            })
            .collect();
        cages.sort();
        cages.dedup();
        let probe = plan.rules.iter().filter(|r| r.name == NAME_PROBE_PERMIT).find_map(|r| {
            let exe = r.conds.iter().find_map(|c| {
                if let Cond::App(p) = c {
                    Some(p.to_string_lossy().into_owned())
                } else {
                    None
                }
            })?;
            Some((port_of(r)?, exe))
        });
        let ipv6 = plan.rules.iter().any(|r| r.permit && r.name.ends_with("permit DHCPv6"));
        let mut corp_excludes: Vec<Net> = Vec::new();
        for n in plan
            .rules
            .iter()
            .filter(|r| r.name == NAME_CORP_EXCLUDE)
            .filter_map(|r| r.conds.iter().find_map(|c| if let Cond::RemoteAddr(n) = c { Some(*n) } else { None }))
        {
            if !corp_excludes.contains(&n) {
                corp_excludes.push(n);
            }
        }
        Marker { tun, allow_lan, lan_port, guards, cages, probe, ipv6, corp_excludes }
    }

    pub fn plan(&self, singbox: &Path) -> Plan {
        let mut plan =
            build_with(singbox, &self.tun, self.allow_lan, self.lan_port, self.ipv6, &self.corp_excludes);
        for (port, sid) in &self.guards {
            plan.rules.extend(proxy_guard(*port, sid));
        }
        for (port, container) in &self.cages {
            plan.rules.extend(cage_guard(container, *port));
        }
        if let Some((port, exe)) = &self.probe {
            plan.rules.extend(probe_guard(*port, Path::new(exe)));
        }
        plan
    }

    pub fn to_json(&self) -> Value {
        serde_json::json!({ "v": MARKER_VERSION, "tun": self.tun.iter().map(|n| format!("{}/{}", n.addr, n.prefix)).collect::<Vec<_>>(), "allowLan": self.allow_lan, "lanPort": self.lan_port,
            "guardPorts": self.guards.iter().map(|(p, _)| *p).collect::<Vec<_>>(), "guardOwners": self.guards.iter().map(|(_, s)| s.as_str()).collect::<Vec<_>>(),
            "cagePorts": self.cages.iter().map(|(p, _)| *p).collect::<Vec<_>>(), "cageContainers": self.cages.iter().map(|(_, n)| n.as_str()).collect::<Vec<_>>(),
            "probePort": self.probe.as_ref().map(|(p, _)| *p), "probeExe": self.probe.as_ref().map(|(_, e)| e.as_str()),
            "ipv6": self.ipv6, "corpExcludes": self.corp_excludes.iter().map(|n| format!("{}/{}", n.addr, n.prefix)).collect::<Vec<_>>() })
    }

    /// Unreadable / unknown markers still mean "protect": no tunnel permit, no LAN. A v1 record
    /// (one guarded port) and a v2 record (no process binding) are still understood; anything
    /// else restores no guard at all, and the caller additionally drops the loopback permit for
    /// a record it does not recognise.
    pub fn from_json(v: &Value) -> Marker {
        let version = v["v"].as_u64();
        if !matches!(version, Some(1 | 2 | MARKER_VERSION)) {
            return Marker {
                tun: Vec::new(),
                allow_lan: false,
                lan_port: None,
                guards: Vec::new(),
                cages: Vec::new(),
                probe: None,
                ipv6: false,
                corp_excludes: Vec::new(),
            };
        }
        let tun = v["tun"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str().and_then(Net::parse))
            .filter(usable_tun_net)
            .collect();
        let port = |p: &Value| p.as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0);
        let guards = match version {
            Some(MARKER_VERSION) | Some(2) => {
                let (ports, owners) = (v["guardPorts"].as_array(), v["guardOwners"].as_array());
                match (ports, owners) {
                    // 系统代理 + 每个笼 + 探活入口；再多出来的记录不可信，按"认不出来"处理。
                    (Some(ports), Some(owners)) if ports.len() == owners.len() && ports.len() <= MAX_GUARD_PORTS => {
                        ports
                            .iter()
                            .zip(owners)
                            .filter_map(|(p, o)| Some((port(p)?, o.as_str()?.to_string())))
                            .collect()
                    }
                    _ => Vec::new(),
                }
            }
            Some(1) => v["guardPort"]
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p > 0)
                .zip(v["guardOwner"].as_str().map(String::from))
                .into_iter()
                .collect(),
            _ => Vec::new(),
        };
        // 绑定记录只认 v3：容器名必须是我们自己的命名空间，路径必须是绝对路径。
        let cages = match version {
            Some(MARKER_VERSION) => {
                let (ports, names) = (v["cagePorts"].as_array(), v["cageContainers"].as_array());
                match (ports, names) {
                    (Some(ports), Some(names))
                        if ports.len() == names.len() && ports.len() <= ofvpn_core::cage::MAX_CAGES =>
                    {
                        ports
                            .iter()
                            .zip(names)
                            .filter_map(|(p, n)| {
                                let name = n.as_str()?;
                                let id = name.strip_prefix(ofvpn_core::cage::APP_CONTAINER_PREFIX)?;
                                let port = port(p)?;
                                ofvpn_core::cage::valid_id(id).then(|| (port, name.to_string()))
                            })
                            .collect()
                    }
                    _ => Vec::new(),
                }
            }
            _ => Vec::new(),
        };
        let probe = match version {
            Some(MARKER_VERSION) => {
                let exe = v["probeExe"].as_str().filter(|e| Path::new(e).is_absolute());
                match (exe, port(&v["probePort"])) {
                    (Some(exe), Some(port)) => Some((port, exe.to_string())),
                    _ => None,
                }
            }
            _ => None,
        };
        // 旧记录（v1/v2 或没有该字段的 v3）默认 IPv6 开启，与当时的规则集一致。
        let ipv6 = v["ipv6"].as_bool().unwrap_or(true);
        let mut corp_excludes: Vec<Net> = Vec::new();
        match v["corpExcludes"].as_array() {
            Some(list) if list.len() <= MAX_CORP_EXCLUDES => {
                for n in list
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|s| ofvpn_core::netguard::is_safe_exclude_cidr(s))
                    .filter_map(Net::parse)
                {
                    if !corp_excludes.contains(&n) {
                        corp_excludes.push(n);
                    }
                }
            }
            _ => {}
        }
        Marker {
            tun,
            allow_lan: v["allowLan"] == true,
            lan_port: port(&v["lanPort"]),
            guards,
            cages,
            probe,
            ipv6,
            corp_excludes,
        }
    }
}

/// Armed/disarmed state of the layer-2 kill switch. On Windows this drives [`crate::wfp`]; on
/// other platforms (development only) it just records the plan.
#[derive(Default)]
pub struct Firewall {
    #[cfg(all(test, windows))]
    simulate: bool,
    #[cfg(windows)]
    wfp: Option<crate::wfp::Wfp>,
    armed: Option<Plan>,
    /// Every arm/disarm, for tests that must prove the filters never went away.
    #[cfg(test)]
    pub log: Vec<&'static str>,
    #[cfg(test)]
    pub(crate) fail_next_arm: bool,
}

impl Firewall {
    /// Exercise the service transaction without touching host filters. The separate, explicitly
    /// elevated Windows firewall tests still use the default WFP backend.
    #[cfg(all(test, windows))]
    pub(crate) fn simulated() -> Self {
        Self { simulate: true, ..Self::default() }
    }

    /// Installs (or atomically replaces) the block filters. Idempotent for the same plan.
    pub fn arm(&mut self, plan: Plan) -> Result<(), String> {
        #[cfg(test)]
        self.log.push("arm");
        if self.armed.as_ref() == Some(&plan) {
            return Ok(());
        }
        #[cfg(test)]
        if std::mem::take(&mut self.fail_next_arm) {
            return Err("filter replacement failed".into());
        }
        #[cfg(all(test, windows))]
        if self.simulate {
            self.armed = Some(plan);
            return Ok(());
        }
        #[cfg(windows)]
        {
            if self.wfp.is_none() {
                self.wfp = Some(crate::wfp::Wfp::open()?);
            }
            if let Some(w) = self.wfp.as_mut() {
                w.apply(&plan)?;
            }
        }
        self.armed = Some(plan);
        Ok(())
    }

    /// Removes every filter. Only for explicit disconnect / service stop.
    pub fn disarm(&mut self) -> Result<(), String> {
        #[cfg(test)]
        self.log.push("disarm");
        #[cfg(all(test, windows))]
        if self.simulate {
            self.armed = None;
            return Ok(());
        }
        #[cfg(windows)]
        {
            // A previous process may own persistent filters even when this instance has not
            // successfully armed anything yet. Explicit disconnect must clear those too.
            if self.wfp.is_none() {
                self.wfp = Some(crate::wfp::Wfp::open()?);
            }
            if let Some(w) = self.wfp.as_mut() {
                w.clear()?;
            }
        }
        #[cfg(windows)]
        {
            self.wfp = None;
        }
        self.armed = None;
        Ok(())
    }

    pub fn armed(&self) -> Option<&Plan> {
        self.armed.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cfg(private_direct: bool) -> Value {
        let mut rules = vec![json!({ "action": "sniff" }), json!({ "protocol": "dns", "action": "hijack-dns" })];
        if private_direct {
            rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));
        }
        json!({
            "inbounds": [{ "type": "tun", "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"] }],
            "route": { "rules": rules, "final": "proxy" },
        })
    }

    #[test]
    fn net_parse_normalizes() {
        assert_eq!(Net::parse("172.19.0.1/30").unwrap(), Net { addr: "172.19.0.0".parse().unwrap(), prefix: 30 });
        assert_eq!(Net::parse("fdfe:dcba:9876::1/126").unwrap().addr, "fdfe:dcba:9876::".parse::<IpAddr>().unwrap());
        assert_eq!(Net::parse("10.1.2.3").unwrap().prefix, 32);
        assert_eq!(Net::parse("10.0.0.0/8").unwrap().v4_mask(), 0xff00_0000);
        assert_eq!(Net::parse("0.0.0.0/0").unwrap().v4_mask(), 0);
        assert!(Net::parse("10.0.0.0/33").is_none());
        assert!(Net::parse("nope/8").is_none());
    }

    /// A TUN address that covers the internet must never become a permit rule for "the tunnel":
    /// it would outrank the catch-all block and quietly disable the kill switch.
    #[test]
    fn a_tun_address_that_covers_the_internet_is_never_permitted() {
        let mut c = cfg(false);
        c["inbounds"][0]["address"] = json!(["0.0.0.0/0", "::/0", "10.0.0.0/8", "172.19.0.1/30"]);
        let nets = tun_nets(&c);
        assert_eq!(nets.len(), 1, "only the interface-sized prefix survives: {nets:?}");
        assert_eq!(nets[0].prefix, 30);
        let p = plan_for(&c, Path::new("sing-box.exe"));
        assert!(
            p.rules.iter().filter(|r| r.name.ends_with("permit tunnel")).all(|r| r.conds.iter().all(|c| match c {
                Cond::LocalAddr(n) => n.prefix >= 24,
                _ => true,
            })),
            "no tunnel permit may cover a broad prefix"
        );
    }

    /// 允许局域网连接: the wildcard listener's port must be reachable from the LAN, and only that
    /// port (the Windows Firewall inbound policy would drop it otherwise).
    #[test]
    fn lan_proxy_port_permitted_only_when_wildcard() {
        let mut c = cfg(true);
        c["inbounds"] = json!([{ "type": "mixed", "listen": "0.0.0.0", "listen_port": 17890 }]);
        assert_eq!(lan_proxy_port(&c), Some(17890));
        let p = plan_for(&c, Path::new("sing-box.exe"));
        let lan: Vec<&Rule> = p.rules.iter().filter(|r| r.name.ends_with("permit LAN proxy port")).collect();
        assert_eq!(lan.len(), LAN_V4.len() + LAN_V6.len(), "one per LAN range: {lan:?}");
        assert!(lan.iter().all(|r| r.permit && r.conds.contains(&Cond::LocalPort(17890))));
        // a loopback listener needs no permit
        c["inbounds"][0]["listen"] = "127.0.0.1".into();
        assert_eq!(lan_proxy_port(&c), None);
        assert!(!plan_for(&c, Path::new("sing-box.exe"))
            .rules
            .iter()
            .any(|r| r.name.ends_with("permit LAN proxy port")));
        // a cage port is never the LAN proxy port, even if it somehow bound the wildcard address
        let mut cage = c.clone();
        cage["inbounds"][0]["tag"] = json!("cage-in-claude");
        cage["inbounds"][0]["listen"] = json!("0.0.0.0");
        assert_eq!(lan_proxy_port(&cage), None);
        assert!(!plan_for(&cage, Path::new("sing-box.exe"))
            .rules
            .iter()
            .any(|r| r.name.ends_with("permit LAN proxy port")));
    }

    #[test]
    fn blocks_everything_else_at_lowest_weight() {
        let p = plan_for(&cfg(true), Path::new(r"C:\Program Files\ofVPN\sing-box.exe"));
        let blocks: Vec<&Rule> = p.rules.iter().filter(|r| !r.permit).collect();
        assert_eq!(blocks.len(), 2 + 2 * DNS_PORTS.len() + 2 * STUN_UDP_PORTS.len());
        let catch_all: Vec<&&Rule> = blocks.iter().filter(|r| r.conds.is_empty()).collect();
        assert!(catch_all.iter().all(|r| r.weight == WEIGHT_BLOCK));
        assert_eq!(catch_all.iter().map(|r| r.family).collect::<Vec<_>>(), vec![Family::V4, Family::V6]);
        for r in p.rules.iter().filter(|r| r.permit) {
            // an unconditional permit would be a hole in the kill switch
            assert!(!r.conds.is_empty(), "{r:?}");
            assert!(r.weight > WEIGHT_BLOCK);
        }
    }

    #[test]
    fn permits_loopback_core_tunnel_dhcp() {
        let exe = Path::new(r"C:\Program Files\ofVPN\sing-box.exe");
        let p = plan_for(&cfg(false), exe);
        let has = |f: Family, c: &[Cond]| p.rules.iter().any(|r| r.permit && r.family == f && r.conds == c);
        for f in [Family::V4, Family::V6] {
            assert!(has(f, &[Cond::Loopback]));
            assert!(has(f, &[Cond::App(exe.to_path_buf()), Cond::User(crate::acl::SID_SYSTEM.into())]));
        }
        assert!(has(Family::V4, &[Cond::LocalAddr(Net::parse("172.19.0.0/30").unwrap())]));
        assert!(has(Family::V6, &[Cond::LocalAddr(Net::parse("fdfe:dcba:9876::/126").unwrap())]));
        assert!(has(Family::V4, &[Cond::Protocol(PROTO_UDP), Cond::LocalPort(68), Cond::RemotePort(67)]));
        assert!(has(Family::V6, &[Cond::Protocol(PROTO_UDP), Cond::LocalPort(546), Cond::RemotePort(547)]));
        // conditions within a rule never repeat a kind (WFP would OR them)
        for r in &p.rules {
            let kinds: Vec<_> = r.conds.iter().map(std::mem::discriminant).collect();
            let mut d = kinds.clone();
            d.dedup();
            assert_eq!(kinds.len(), d.len());
        }
    }

    #[test]
    fn lan_follows_the_config() {
        let exe = Path::new("sing-box.exe");
        let lan = |p: &Plan| p.rules.iter().filter(|r| r.name.ends_with("LAN")).count();
        assert_eq!(lan(&plan_for(&cfg(true), exe)), LAN_V4.len() + LAN_V6.len());
        assert_eq!(lan(&plan_for(&cfg(false), exe)), 0);
        // without LAN: no permit to any private v4 range at all
        let p = plan_for(&cfg(false), exe);
        assert!(!p
            .rules
            .iter()
            .any(|r| r.permit && r.conds.iter().any(|c| matches!(c, Cond::RemoteAddr(n) if n.family() == Family::V4))));
        // a conditional private rule (e.g. limited to one process) does not count
        let mut c = cfg(false);
        c["route"]["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "ip_is_private": true, "process_name": ["x.exe"], "outbound": "direct" }));
        assert!(!config_allows_lan(&c));
    }

    #[test]
    fn lan_permit_never_covers_dns_ports() {
        let exe = Path::new(r"C:\Program Files\ofVPN\sing-box.exe");
        let p = plan_for(&cfg(true), exe);
        for f in [Family::V4, Family::V6] {
            for port in DNS_PORTS {
                let b = p
                    .rules
                    .iter()
                    .find(|r| !r.permit && r.family == f && r.conds == vec![Cond::RemotePort(*port)])
                    .unwrap_or_else(|| panic!("no DNS block for {port} {f:?}"));
                // above LAN / DHCP / NDP permits, below loopback, the core and the tunnel
                assert!(b.weight > WEIGHT_PERMIT && b.weight < WEIGHT_PERMIT_CORE);
            }
        }
        for r in p.rules.iter().filter(|r| r.permit) {
            let core = r.conds == vec![Cond::Loopback]
                || r.conds == vec![Cond::App(exe.to_path_buf()), Cond::User(crate::acl::SID_SYSTEM.into())]
                || r.name.ends_with("permit tunnel");
            if core {
                assert_eq!(r.weight, WEIGHT_PERMIT_CORE, "{r:?}");
            } else {
                assert!(r.weight < WEIGHT_BLOCK_DNS, "{r:?} must not override the DNS block");
                assert!(!r.conds.iter().any(|c| matches!(c, Cond::RemotePort(p) if DNS_PORTS.contains(p))));
            }
        }
        // also without LAN: the DNS block is always there
        assert_eq!(
            plan_for(&cfg(false), exe).rules.iter().filter(|r| r.weight == WEIGHT_BLOCK_DNS).count(),
            2 * (DNS_PORTS.len() + STUN_UDP_PORTS.len())
        );
    }

    #[test]
    fn wfp_weight_ranges_fit_and_keep_the_planned_priority() {
        let priority = [
            WEIGHT_CAGE_PACKAGE,
            WEIGHT_CAGE_BLOCK,
            WEIGHT_PROXY_OWNER,
            WEIGHT_PROXY_BLOCK,
            WEIGHT_PERMIT_CORE,
            WEIGHT_BLOCK_DNS,
            WEIGHT_PERMIT,
            WEIGHT_BLOCK,
        ];
        assert!(priority.iter().all(|&weight| weight <= 15));
        assert!(priority.windows(2).all(|pair| pair[0] > pair[1]));
    }

    #[test]
    fn unknown_marker_versions_do_not_restore_partial_plans() {
        let mut record = Marker::of(&plan_for(&cfg(true), Path::new("core"))).to_json();
        record["lanPort"] = json!(17890);
        for version in [Value::Null, json!(MARKER_VERSION + 1)] {
            record["v"] = version;
            assert_eq!(Marker::from_json(&record), Marker::from_json(&Value::Null));
        }
        record["v"] = json!(MARKER_VERSION);
        record["lanPort"] = json!(0);
        assert_eq!(Marker::from_json(&record).lan_port, None);
    }

    #[test]
    fn marker_roundtrip_restores_the_same_plan() {
        let exe = Path::new("sing-box.exe");
        for lan in [true, false] {
            let p = plan_for(&cfg(lan), exe);
            let m = Marker::of(&p);
            assert_eq!(m.allow_lan, lan);
            assert_eq!(m.tun.len(), 2);
            assert_eq!(Marker::from_json(&m.to_json()).plan(exe), p);
        }
        // garbage marker: still a blocking plan (no tunnel, no LAN)
        let p = Marker::from_json(&json!("junk")).plan(exe);
        assert!(p.rules.iter().any(|r| !r.permit && r.conds.is_empty()));
        assert!(!p.rules.iter().any(|r| r.name.ends_with("LAN") || r.name.ends_with("tunnel")));
        let p = Marker::from_json(&json!({"v":1,"tun":["0.0.0.0/0","::/0","8.8.8.8/32"]})).plan(exe);
        assert!(!p.rules.iter().any(|r| r.conds.iter().any(|c| matches!(c, Cond::LocalAddr(_)))));
    }

    #[test]
    #[cfg_attr(windows, ignore = "changes the real Windows firewall; run only on an isolated elevated test host")]
    fn firewall_state() {
        let mut fw = Firewall::default();
        assert!(fw.armed().is_none());
        // WFP resolves the app condition against an executable present on this machine.
        let exe = std::env::current_exe().unwrap();
        let p = plan_for(&cfg(true), &exe);
        fw.arm(p.clone()).unwrap();
        fw.arm(p.clone()).unwrap();
        assert_eq!(fw.armed(), Some(&p));
        fw.disarm().unwrap();
        assert!(fw.armed().is_none());
    }

    #[test]
    fn missing_tun_means_no_tunnel_permit() {
        let p = plan_for(&json!({}), Path::new("sing-box.exe"));
        assert!(!p.rules.iter().any(|r| r.conds.iter().any(|c| matches!(c, Cond::LocalAddr(_)))));
        assert!(p.rules.iter().any(|r| !r.permit));
    }

    #[test]
    fn proxy_guard_lets_only_the_owner_reach_the_proxy_port() {
        let sid = "S-1-5-21-1-2-3-1001";
        let mixed = json!({ "inbounds": [{ "type": "mixed", "listen": "127.0.0.1", "listen_port": 17890 }] });
        assert_eq!(proxy_ports(&mixed), vec![17890]);
        assert!(proxy_ports(&json!({ "inbounds": [{ "type": "tun" }] })).is_empty());
        let g = proxy_guard(17890, sid);
        assert_eq!(g.len(), 4);
        for f in [Family::V4, Family::V6] {
            let permit = g.iter().find(|r| r.family == f && r.permit).unwrap();
            let block = g.iter().find(|r| r.family == f && !r.permit).unwrap();
            // evaluated first: owner permit, then the block, then (kill switch) loopback permit
            assert!(permit.weight > block.weight && block.weight > WEIGHT_PERMIT_CORE);
            assert!(permit.conds.contains(&Cond::User(sid.into())) && permit.conds.contains(&Cond::RemotePort(17890)));
            assert!(!block.conds.iter().any(|c| matches!(c, Cond::User(_))));
            assert!(block.conds.contains(&Cond::RemotePort(17890)));
            assert!(permit.connect_only && block.connect_only);
            assert!(block.conds.iter().any(|c| matches!(c, Cond::RemoteAddr(n) if n.addr.is_loopback())));
        }
        // a guard-only plan is not a kill switch; kill switch + guard is, and drops back cleanly
        assert!(!Plan { rules: g.clone() }.is_kill_switch());
        let mut both = plan_for(&cfg(true), Path::new("sing-box.exe"));
        let ks = both.clone();
        both.rules.extend(g);
        assert!(both.is_kill_switch());
        assert_eq!(both.without_guard(), ks);
        // owner change: same port, new SID, kill switch untouched
        let moved = both.with_guard_owner("S-1-5-21-9-9-9-1002");
        assert_eq!(moved.without_guard(), ks);
        assert!(moved.rules.iter().any(|r| r.conds.contains(&Cond::User("S-1-5-21-9-9-9-1002".into()))));
        assert!(!moved.rules.iter().any(|r| r.conds.contains(&Cond::User(sid.into()))));
        assert!(moved
            .rules
            .iter()
            .filter(|r| r.name.contains("local proxy"))
            .all(|r| r.conds.contains(&Cond::RemotePort(17890))));
        assert_eq!(ks.with_guard_owner("S-1-5-21-9-9-9-1002"), ks, "no guard, nothing to move");
        assert_eq!(
            Marker::from_json(&Marker::of(&both).to_json()).plan(Path::new("sing-box.exe")),
            both,
            "the crash marker restores the guard too"
        );
    }

    #[test]
    fn every_mixed_inbound_is_guarded_and_restored() {
        let sid = "S-1-5-21-1-2-3-1001";
        let cfg = json!({ "inbounds": [
            { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 17890 },
            { "type": "mixed", "tag": "cage-in-claude", "listen": "127.0.0.1", "listen_port": 24001 },
            { "type": "mixed", "tag": "cage-probe-in", "listen": "127.0.0.1", "listen_port": 24002 },
            { "type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"] },
        ]});
        assert_eq!(proxy_ports(&cfg), vec![17890, 24001, 24002]);
        let mut plan = plan_for(&cfg, Path::new("sing-box.exe"));
        for port in proxy_ports(&cfg) {
            plan.rules.extend(proxy_guard(port, sid));
        }
        assert_eq!(plan.guard_ports(), [17890u16, 24001, 24002].into_iter().collect());
        let marker = Marker::of(&plan);
        assert_eq!(marker.guards.len(), 3);
        assert_eq!(Marker::from_json(&marker.to_json()).plan(Path::new("sing-box.exe")), plan);
        let moved = plan.with_guard_owner("S-1-5-21-9-9-9-1002");
        assert_eq!(moved.guard_ports(), plan.guard_ports());
        assert!(!moved.rules.iter().any(|r| r.conds.contains(&Cond::User(sid.into()))));
        let v1 =
            json!({ "v": 1, "tun": [], "allowLan": false, "lanPort": null, "guardPort": 17890, "guardOwner": sid });
        assert_eq!(Marker::from_json(&v1).guards, vec![(17890, sid.to_string())]);
        let malformed = json!({ "v": 2, "tun": [], "guardPorts": [17890], "guardOwners": [] });
        assert!(Marker::from_json(&malformed).guards.is_empty());
    }

    fn cage_cfg() -> Value {
        json!({ "inbounds": [
            { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 17890 },
            { "type": "mixed", "tag": "cage-in-claude", "listen": "127.0.0.1", "listen_port": 24001 },
            { "type": "mixed", "tag": "cage-in-codex", "listen": "127.0.0.1", "listen_port": 24003 },
            { "type": "mixed", "tag": "cage-probe-in", "listen": "127.0.0.1", "listen_port": 24002 },
        ]})
    }

    /// 进程级绑定：绑定的笼口只放行本笼 AppContainer，探活口只放行客户端镜像；没绑定的笼
    /// 退回第一期的 owner 守卫。每个监听端口恰好落进一种守卫里。
    #[test]
    fn bound_cages_and_the_probe_port_are_guarded_by_identity() {
        let sid = "S-1-5-21-1-2-3-1001";
        let exe =
            if cfg!(windows) { Path::new(r"C:\Program Files\ofVPN\ofvpn.exe") } else { Path::new("/opt/ofvpn/ofvpn") };
        let cfg = cage_cfg();
        assert_eq!(cage_ports(&cfg), vec![("claude".to_string(), 24001), ("codex".to_string(), 24003)]);
        assert_eq!(probe_port(&cfg), Some(24002));
        let bound: BTreeSet<String> = ["claude".to_string()].into_iter().collect();
        let rules = guards(&cfg, sid, &bound, Some(exe));
        let plan = Plan { rules: rules.clone() };
        assert_eq!(plan.guard_ports(), [17890u16, 24001, 24002, 24003].into_iter().collect());
        assert_eq!(plan.guard_ports_of(GuardKind::Proxy), [17890u16, 24003].into_iter().collect());
        assert_eq!(plan.guard_ports_of(GuardKind::Cage), [24001u16].into_iter().collect());
        assert_eq!(plan.guard_ports_of(GuardKind::Probe), [24002u16].into_iter().collect());
        for f in [Family::V4, Family::V6] {
            let permit = rules.iter().find(|r| r.family == f && r.name == NAME_CAGE_PERMIT).unwrap();
            let block = rules.iter().find(|r| r.family == f && r.name == NAME_CAGE_BLOCK).unwrap();
            assert!(permit.conds.contains(&Cond::Package("ofvpn.cage.claude".into())));
            assert!(permit.conds.contains(&Cond::RemotePort(24001)));
            assert!(!permit.conds.iter().any(|c| matches!(c, Cond::User(_))), "绑定后不再按用户放行");
            assert!(!block.conds.iter().any(|c| matches!(c, Cond::Package(_) | Cond::User(_))));
            assert!(permit.weight > block.weight);
            // 高于 owner 放行（也就高于更低的 loopback 放行）：同一用户的普通进程也连不上这个笼口。
            assert!(block.weight > WEIGHT_PROXY_OWNER);
            assert!(permit.connect_only && block.connect_only);
            let probe = rules.iter().find(|r| r.family == f && r.name == NAME_PROBE_PERMIT).unwrap();
            assert!(
                probe.conds.contains(&Cond::App(exe.to_path_buf())) && probe.conds.contains(&Cond::RemotePort(24002))
            );
            assert!(rules
                .iter()
                .any(|r| r.family == f && r.name == NAME_PROBE_BLOCK && r.conds.contains(&Cond::RemotePort(24002))));
        }
        // 未绑定的笼退回 owner 守卫。
        assert!(rules.iter().any(|r| r.name == NAME_PROXY_PERMIT
            && r.conds.contains(&Cond::User(sid.into()))
            && r.conds.contains(&Cond::RemotePort(24003))));
        // 客户端没报镜像（老客户端）时探活口退回 owner 守卫：绝不比第一期更宽。
        let fallback = guards(&cfg, sid, &bound, None);
        assert!(fallback.iter().any(|r| r.name == NAME_PROXY_PERMIT && r.conds.contains(&Cond::RemotePort(24002))));
        assert!(!fallback.iter().any(|r| guard_kind(r) == Some(GuardKind::Probe)));
        // 不存在的笼 id 造不出任何规则。
        let unknown: BTreeSet<String> = ["nope".to_string(), "Bad Id".to_string()].into_iter().collect();
        assert!(guards(&cfg, sid, &unknown, Some(exe)).iter().all(|r| guard_kind(r) != Some(GuardKind::Cage)));
    }

    /// 崩溃恢复：绑定信息必须随守卫一起写进 marker，否则重启后的服务会把笼口重新放宽成
    /// 「同用户任意进程可达」。
    #[test]
    fn the_marker_keeps_process_binding_through_a_crash() {
        let sid = "S-1-5-21-1-2-3-1001";
        let exe =
            if cfg!(windows) { Path::new(r"C:\Program Files\ofVPN\ofvpn.exe") } else { Path::new("/opt/ofvpn/ofvpn") };
        let cfg = cage_cfg();
        let bound: BTreeSet<String> = ["claude".to_string()].into_iter().collect();
        let mut plan = plan_for(&cfg, Path::new("sing-box.exe"));
        plan.rules.extend(guards(&cfg, sid, &bound, Some(exe)));
        let marker = Marker::of(&plan);
        assert_eq!(marker.cages, vec![(24001, "ofvpn.cage.claude".to_string())]);
        assert_eq!(marker.probe, Some((24002, exe.to_string_lossy().into_owned())));
        let back = Marker::from_json(&marker.to_json());
        assert_eq!(back, marker);
        // 规则顺序不影响过滤结果（WFP 按权重裁决），恢复出来的规则集合必须与原计划完全一致。
        let mut want: Vec<String> = plan.rules.iter().map(|r| format!("{r:?}")).collect();
        let mut got: Vec<String> =
            back.plan(Path::new("sing-box.exe")).rules.iter().map(|r| format!("{r:?}")).collect();
        want.sort();
        got.sort();
        assert_eq!(got, want);
        // 伪造的容器名、相对路径一律不认。
        let forged = json!({ "v": 3, "tun": [], "cagePorts": [24001], "cageContainers": ["evil.container"], "probePort": 24002, "probeExe": "ofvpn.exe" });
        let m = Marker::from_json(&forged);
        assert!(m.cages.is_empty() && m.probe.is_none());
        // 上一版写的 v2 记录没有绑定信息：笼口按 owner 守卫恢复。
        let v2 = json!({ "v": 2, "tun": [], "guardPorts": [17890, 24001, 24002], "guardOwners": [sid, sid, sid] });
        let m = Marker::from_json(&v2);
        assert!(m.cages.is_empty() && m.probe.is_none());
        assert_eq!(m.guards.len(), 3);
    }

    #[test]
    fn zero_listen_ports_are_ignored_consistently_across_port_extractors() {
        let cfg = json!({
            "inbounds": [
                { "type": "mixed", "tag": "mixed-in", "listen": "0.0.0.0", "listen_port": 0 },
                { "type": "mixed", "tag": "cage-in-demo", "listen": "127.0.0.1", "listen_port": 0 },
                { "type": "mixed", "tag": "cage-probe-in", "listen": "127.0.0.1", "listen_port": 0 }
            ]
        });
        assert_eq!(lan_proxy_port(&cfg), None);
        assert!(proxy_ports(&cfg).is_empty());
        assert!(cage_ports(&cfg).is_empty());
        assert_eq!(probe_port(&cfg), None);
    }

    /// 带企业排除网段、局域网代理端口与 LAN 直连的配置。
    fn leak_cfg(ipv6_off: bool) -> Value {
        let mut c = cfg(true);
        c["inbounds"][0]["route_exclude_address"] = json!(["10.20.0.0/16", "fd00:1234::/32"]);
        c["inbounds"].as_array_mut().unwrap().push(json!({ "type": "mixed", "listen": "0.0.0.0", "listen_port": 17890 }));
        if ipv6_off {
            c["route"]["rules"].as_array_mut().unwrap().push(json!({ "ip_version": 6, "action": "reject" }));
        }
        c
    }

    #[test]
    fn ipv6_off_blocks_all_non_core_v6_including_lan_and_ndp() {
        let exe = Path::new("sing-box.exe");
        assert!(config_allows_ipv6(&leak_cfg(false)));
        let c = leak_cfg(true);
        assert!(!config_allows_ipv6(&c));
        let p = plan_for(&c, exe);
        // v6 上只剩核心放行：loopback、sing-box、隧道。
        let v6_permits: Vec<&Rule> = p.rules.iter().filter(|r| r.permit && r.family == Family::V6).collect();
        assert!(!v6_permits.is_empty());
        for r in &v6_permits {
            assert_eq!(r.weight, WEIGHT_PERMIT_CORE, "non-core v6 permit with IPv6 off: {r:?}");
        }
        assert!(v6_permits.iter().any(|r| r.conds == vec![Cond::Loopback]));
        assert!(!p.rules.iter().any(|r| r.name.ends_with("DHCPv6") || r.name.ends_with("NDP")));
        assert!(!p.rules.iter().any(|r| r.family == Family::V6 && r.name.contains("LAN")));
        assert!(!p.rules.iter().any(|r| r.family == Family::V6 && r.name == NAME_CORP_EXCLUDE));
        // v6 的 DNS / STUN 封锁与兜底封锁保留。
        let v6_blocks = |w: u8| p.rules.iter().filter(|r| !r.permit && r.family == Family::V6 && r.weight == w).count();
        assert_eq!(v6_blocks(WEIGHT_BLOCK_DNS), DNS_PORTS.len() + STUN_UDP_PORTS.len());
        assert!(p.rules.iter().any(|r| r.name == BLOCK_ALL && r.family == Family::V6));
        // v4 照常：LAN、局域网代理端口、企业排除。
        assert!(p.rules.iter().any(|r| r.family == Family::V4 && r.name.ends_with("permit LAN")));
        assert!(p.rules.iter().any(|r| r.family == Family::V4 && r.name.ends_with("permit LAN proxy port")));
        assert!(p.rules.iter().any(|r| r.family == Family::V4 && r.name == NAME_CORP_EXCLUDE));
        // marker 记住严格模式。
        let m = Marker::of(&p);
        assert!(!m.ipv6);
        assert_eq!(Marker::from_json(&m.to_json()).plan(exe), p);
        // IPv6 开启时 DHCPv6 / NDP / LAN v6 都在。
        let on = plan_for(&leak_cfg(false), exe);
        assert!(on.rules.iter().any(|r| r.name.ends_with("permit DHCPv6")));
        assert!(on.rules.iter().any(|r| r.name.ends_with("permit NDP")));
        assert!(on.rules.iter().any(|r| r.family == Family::V6 && r.name.ends_with("permit LAN")));
        assert!(Marker::of(&on).ipv6);
        // 旧记录没有 ipv6 字段：默认开启。
        assert!(Marker::from_json(&json!({ "v": 2, "tun": [] })).ipv6);
    }

    #[test]
    fn stun_udp_ports_are_blocked_outside_tunnel_above_lan_and_corp_permits() {
        let exe = Path::new("sing-box.exe");
        for ipv6_off in [false, true] {
            let p = plan_for(&leak_cfg(ipv6_off), exe);
            for f in [Family::V4, Family::V6] {
                for port in STUN_UDP_PORTS {
                    let b = p
                        .rules
                        .iter()
                        .find(|r| {
                            !r.permit
                                && r.family == f
                                && r.conds == vec![Cond::Protocol(PROTO_UDP), Cond::RemotePort(*port)]
                        })
                        .unwrap_or_else(|| panic!("no STUN block for {port} {f:?}"));
                    assert_eq!(b.name, format!("ofVPN block STUN UDP port {port}"));
                    assert_eq!(b.weight, WEIGHT_BLOCK_DNS);
                    assert!(b.weight > WEIGHT_PERMIT && b.weight < WEIGHT_PERMIT_CORE);
                }
            }
            let stun = p.rules.iter().filter(|r| r.name.contains("STUN UDP port")).count();
            assert_eq!(stun, 2 * STUN_UDP_PORTS.len());
            // LAN 与企业排除放行都低于 STUN 封锁。
            let lan_or_corp: Vec<&Rule> =
                p.rules.iter().filter(|r| r.permit && (r.name.contains("LAN") || r.name == NAME_CORP_EXCLUDE)).collect();
            assert!(!lan_or_corp.is_empty());
            assert!(lan_or_corp.iter().all(|r| r.weight < WEIGHT_BLOCK_DNS));
        }
    }

    #[test]
    fn corp_vpn_excludes_are_permitted_safely_and_roundtrip_through_marker() {
        let exe = Path::new("sing-box.exe");
        let mut c = cfg(false);
        c["inbounds"][0]["route_exclude_address"] = json!([
            "10.20.0.0/16",
            "0.0.0.0/0",
            "127.0.0.0/8",
            "10.20.0.0/16",
            "fd00:1234::/32",
            "bogus",
            42
        ]);
        let want = vec![Net::parse("10.20.0.0/16").unwrap(), Net::parse("fd00:1234::/32").unwrap()];
        assert_eq!(tun_exclude_nets(&c), want);
        let p = plan_for(&c, exe);
        let corp: Vec<&Rule> = p.rules.iter().filter(|r| r.name == NAME_CORP_EXCLUDE).collect();
        assert_eq!(corp.len(), 2);
        for (r, n) in corp.iter().zip(&want) {
            assert!(r.permit);
            assert_eq!(r.weight, WEIGHT_PERMIT);
            assert_eq!(r.family, n.family());
            assert_eq!(r.conds, vec![Cond::RemoteAddr(*n)]);
        }
        // 宽泛路由与环回网段绝不放行。
        assert!(!p.rules.iter().any(|r| r.permit
            && r.conds.iter().any(|c| matches!(c, Cond::RemoteAddr(n) if n.prefix == 0 || n.addr.is_loopback()))));
        // marker 往返。
        let m = Marker::of(&p);
        assert_eq!(m.corp_excludes, want);
        let back = Marker::from_json(&m.to_json());
        assert_eq!(back, m);
        assert_eq!(back.plan(exe), p);
        // 伪造的 marker：不安全网段一律丢弃。
        let forged = json!({ "v": MARKER_VERSION, "tun": [], "corpExcludes": ["0.0.0.0/0", "127.0.0.0/8", "10.1.0.0/16"] });
        assert_eq!(Marker::from_json(&forged).corp_excludes, vec![Net::parse("10.1.0.0/16").unwrap()]);
        // build_with 本身也拒绝不安全网段。
        let unsafe_nets = [Net::parse("0.0.0.0/0").unwrap(), Net::parse("127.0.0.0/8").unwrap()];
        let p = build_with(exe, &[], false, None, true, &unsafe_nets);
        assert!(!p.rules.iter().any(|r| r.name == NAME_CORP_EXCLUDE));
        // 未知版本：不恢复任何排除网段，IPv6 严格关闭。
        let unknown = json!({ "v": MARKER_VERSION + 1, "corpExcludes": ["10.1.0.0/16"], "ipv6": true });
        let m = Marker::from_json(&unknown);
        assert!(m.corp_excludes.is_empty() && !m.ipv6);
    }
}

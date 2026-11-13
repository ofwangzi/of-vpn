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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

/// Local proxy port: the owner's processes may connect …
pub const WEIGHT_PROXY_OWNER: u8 = 16;
/// … nobody else may (above the loopback permit).
pub const WEIGHT_PROXY_BLOCK: u8 = 15;
/// Loopback, the pinned core and the tunnel: above everything else (incl. the LAN DNS block).
pub const WEIGHT_PERMIT_CORE: u8 = 14;
/// DNS / mDNS / LLMNR ports: blocked even towards LAN while protecting (the core's own DNS goes
/// through the tunnel; a plain query to the router would be forwarded to the ISP).
pub const WEIGHT_BLOCK_DNS: u8 = 12;
/// DHCP, NDP, LAN.
pub const WEIGHT_PERMIT: u8 = 10;
pub const WEIGHT_BLOCK: u8 = 0;
/// Remote ports never permitted by the LAN / DHCP / NDP permits: DNS, mDNS, LLMNR.
pub const DNS_PORTS: &[u16] = &[53, 5353, 5355];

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
pub fn tun_nets(config: &Value) -> Vec<Net> {
    config["inbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|i| i["type"] == "tun")
        .flat_map(|i| i["address"].as_array().cloned().unwrap_or_default())
        .filter_map(|a| a.as_str().and_then(Net::parse))
        .collect()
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

pub fn plan_for(config: &Value, singbox: &Path) -> Plan {
    build(singbox, &tun_nets(config), config_allows_lan(config))
}

pub fn build(singbox: &Path, tun: &[Net], allow_lan: bool) -> Plan {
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
        rules.push(core("sing-box", f, vec![Cond::App(singbox.to_path_buf())]));
    }
    for n in tun {
        rules.push(core("tunnel", n.family(), vec![Cond::LocalAddr(*n)]));
    }
    for f in [Family::V4, Family::V6] {
        for p in DNS_PORTS {
            rules.push(rule(&format!("DNS port {p}"), f, false, WEIGHT_BLOCK_DNS, vec![Cond::RemotePort(*p)]));
        }
    }
    rules.push(permit("DHCP", Family::V4, vec![Cond::Protocol(PROTO_UDP), Cond::LocalPort(68), Cond::RemotePort(67)]));
    rules.push(permit(
        "DHCPv6",
        Family::V6,
        vec![Cond::Protocol(PROTO_UDP), Cond::LocalPort(546), Cond::RemotePort(547)],
    ));
    for s in LINK_LOCAL_V6 {
        rules.push(permit("NDP", Family::V6, vec![Cond::Protocol(PROTO_ICMPV6), Cond::RemoteAddr(net(s))]));
    }
    if allow_lan {
        for s in LAN_V4.iter().chain(LAN_V6) {
            let n = net(s);
            rules.push(permit("LAN", n.family(), vec![Cond::RemoteAddr(n)]));
        }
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

impl Plan {
    /// True when the plan contains the kill switch (not just the proxy guard).
    pub fn is_kill_switch(&self) -> bool {
        self.rules.iter().any(|r| r.name == BLOCK_ALL)
    }

    /// The same plan without proxy-guard rules.
    pub fn without_guard(&self) -> Plan {
        Plan { rules: self.rules.iter().filter(|r| !r.name.contains("local proxy")).cloned().collect() }
    }

    /// The same plan with its proxy guard (if any) bound to `owner_sid` instead (same port).
    /// Used when a repair by another user changes the service owner while the guard is armed.
    pub fn with_guard_owner(&self, owner_sid: &str) -> Plan {
        let port = self
            .rules
            .iter()
            .filter(|r| r.name.contains("local proxy"))
            .find_map(|r| r.conds.iter().find_map(|c| if let Cond::RemotePort(p) = c { Some(*p) } else { None }));
        match port {
            Some(port) => {
                let mut plan = self.without_guard();
                plan.rules.extend(proxy_guard(port, owner_sid));
                plan
            }
            None => self.clone(),
        }
    }
}

/// Port of the loopback `mixed` inbound (system-proxy mode), if any.
pub fn proxy_port(config: &Value) -> Option<u16> {
    config["inbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|i| i["type"] == "mixed")
        .and_then(|i| i["listen_port"].as_u64())
        .and_then(|p| u16::try_from(p).ok())
}

/// The local proxy guard (see the module docs): per family, permit the owner's connections to
/// the loopback proxy port, block everyone else's. TCP and UDP (SOCKS5 UDP associate).
pub fn proxy_guard(port: u16, owner_sid: &str) -> Vec<Rule> {
    let mut v = Vec::new();
    for (family, net) in [(Family::V4, "127.0.0.0/8"), (Family::V6, "::1/128")] {
        let n = Net::parse(net).expect("static prefix");
        v.push(Rule {
            name: "ofVPN permit local proxy (owner)".into(),
            family,
            permit: true,
            weight: WEIGHT_PROXY_OWNER,
            conds: vec![Cond::RemoteAddr(n), Cond::RemotePort(port), Cond::User(owner_sid.to_string())],
            connect_only: true,
        });
        v.push(Rule {
            name: "ofVPN block local proxy (other users)".into(),
            family,
            permit: false,
            weight: WEIGHT_PROXY_BLOCK,
            conds: vec![Cond::RemoteAddr(n), Cond::RemotePort(port)],
            connect_only: true,
        });
    }
    v
}

/// What a restarted service needs to re-arm the same plan (persisted as JSON in the core work
/// dir while armed; contains no secrets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marker {
    pub tun: Vec<Net>,
    pub allow_lan: bool,
}

impl Marker {
    pub fn of(plan: &Plan) -> Marker {
        let tun = plan
            .rules
            .iter()
            .filter(|r| r.name.ends_with("permit tunnel"))
            .filter_map(|r| r.conds.iter().find_map(|c| if let Cond::LocalAddr(n) = c { Some(*n) } else { None }))
            .collect();
        let allow_lan = plan.rules.iter().any(|r| r.name.ends_with("permit LAN"));
        Marker { tun, allow_lan }
    }

    pub fn plan(&self, singbox: &Path) -> Plan {
        build(singbox, &self.tun, self.allow_lan)
    }

    pub fn to_json(&self) -> Value {
        serde_json::json!({ "v": 1, "tun": self.tun.iter().map(|n| format!("{}/{}", n.addr, n.prefix)).collect::<Vec<_>>(), "allowLan": self.allow_lan })
    }

    /// Unreadable / unknown markers still mean "protect": no tunnel permit, no LAN.
    pub fn from_json(v: &Value) -> Marker {
        let tun = v["tun"].as_array().into_iter().flatten().filter_map(|s| s.as_str().and_then(Net::parse)).collect();
        Marker { tun, allow_lan: v["allowLan"] == true }
    }
}

/// Armed/disarmed state of the layer-2 kill switch. On Windows this drives [`crate::wfp`]; on
/// other platforms (development only) it just records the plan.
#[derive(Default)]
pub struct Firewall {
    #[cfg(windows)]
    wfp: Option<crate::wfp::Wfp>,
    armed: Option<Plan>,
    /// Every arm/disarm, for tests that must prove the filters never went away.
    #[cfg(test)]
    pub log: Vec<&'static str>,
}

impl Firewall {
    /// Installs (or atomically replaces) the block filters. Idempotent for the same plan.
    pub fn arm(&mut self, plan: Plan) -> Result<(), String> {
        #[cfg(test)]
        self.log.push("arm");
        if self.armed.as_ref() == Some(&plan) {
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
    pub fn disarm(&mut self) {
        #[cfg(test)]
        self.log.push("disarm");
        #[cfg(windows)]
        if let Some(mut w) = self.wfp.take() {
            if let Err(e) = w.clear() {
                log::warn!("kill switch: clearing filters: {e} (closing the dynamic session removes them)");
            }
            drop(w);
        }
        self.armed = None;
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

    #[test]
    fn blocks_everything_else_at_lowest_weight() {
        let p = plan_for(&cfg(true), Path::new(r"C:\Program Files\ofVPN\sing-box.exe"));
        let blocks: Vec<&Rule> = p.rules.iter().filter(|r| !r.permit).collect();
        assert_eq!(blocks.len(), 2 + 2 * DNS_PORTS.len());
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
            assert!(has(f, &[Cond::App(exe.to_path_buf())]));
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
                || r.conds == vec![Cond::App(exe.to_path_buf())]
                || r.name.ends_with("permit tunnel");
            if core {
                assert_eq!(r.weight, WEIGHT_PERMIT_CORE, "{r:?}");
            } else {
                assert!(r.weight < WEIGHT_BLOCK_DNS, "{r:?} must not override the DNS block");
                assert!(!r.conds.iter().any(|c| matches!(c, Cond::RemotePort(p) if DNS_PORTS.contains(p))));
            }
        }
        // also without LAN: the DNS block is always there
        assert_eq!(plan_for(&cfg(false), exe).rules.iter().filter(|r| r.weight == WEIGHT_BLOCK_DNS).count(), 6);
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
    }

    #[test]
    fn firewall_state() {
        let mut fw = Firewall::default();
        assert!(fw.armed().is_none());
        let p = plan_for(&cfg(true), Path::new("sing-box.exe"));
        fw.arm(p.clone()).unwrap();
        fw.arm(p.clone()).unwrap();
        assert_eq!(fw.armed(), Some(&p));
        fw.disarm();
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
        assert_eq!(proxy_port(&mixed), Some(17890));
        assert_eq!(proxy_port(&json!({ "inbounds": [{ "type": "tun" }] })), None);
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
        assert_eq!(Marker::of(&both), Marker::of(&ks), "the crash marker ignores the guard");
    }
}

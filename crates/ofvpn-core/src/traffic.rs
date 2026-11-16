//! P0-2: how traffic is taken over (TUN / system proxy / both) and the user-visible DNS policy.
//!
//! Everything here is a small, closed set of choices. The UI stores ids (never addresses), the
//! client maps them to [`crate::singbox::GenOptions`], the generator refuses anything outside the
//! presets, and `killswitch::audit` (run again by the service) checks the result: loopback-only
//! proxy listener, DNS hijack before any direct route in TUN mode, presets only.

use serde::{Deserialize, Serialize};

/// Traffic takeover mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Virtual adapter (TUN, `auto_route` + `strict_route`) — default, covers every app and UDP,
    /// with the WFP kill switch while connected.
    #[default]
    Tun,
    /// Only a loopback mixed (HTTP + SOCKS) listener set as the current user's system proxy.
    /// Apps that ignore the system proxy, and UDP, bypass the tunnel; no kernel-level kill switch.
    Proxy,
    /// TUN + the loopback listener (for apps configured to use a local proxy explicitly).
    Both,
}

impl Mode {
    pub fn tun(self) -> bool {
        matches!(self, Mode::Tun | Mode::Both)
    }
    pub fn system_proxy(self) -> bool {
        matches!(self, Mode::Proxy | Mode::Both)
    }
    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "tun" => Some(Mode::Tun),
            "proxy" => Some(Mode::Proxy),
            "both" => Some(Mode::Both),
            _ => None,
        }
    }
}

/// Default local port of the mixed listener (high, unlikely to collide with Clash's 7890/7897).
pub const DEFAULT_PROXY_PORT: u16 = 17890;
pub const MIN_PROXY_PORT: u16 = 1024;

/// A DNS choice: id stored in settings, label for the UI, DoH server by IP (certificates of
/// all of these carry the IP, so no name has to be resolved to reach them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsPreset {
    pub id: &'static str,
    pub label: &'static str,
    pub server: &'static str,
}

/// Resolvers used through the tunnel (`dns-remote`, final). Foreign, privacy-respecting DoH.
pub const REMOTE_DNS: &[DnsPreset] = &[
    DnsPreset { id: "cloudflare", label: "Cloudflare（1.1.1.1）", server: "1.1.1.1" },
    DnsPreset { id: "google", label: "Google（8.8.8.8）", server: "8.8.8.8" },
    DnsPreset { id: "quad9", label: "Quad9（9.9.9.9）", server: "9.9.9.9" },
];

/// Resolvers used outside the tunnel, only for names that go direct anyway (国内直连 / user
/// direct domain rules). Never for node names (client `nodepin`) or anything else. Mainland DoH.
pub const CN_DNS: &[DnsPreset] = &[
    DnsPreset { id: "alidns", label: "阿里 DNS（223.5.5.5）", server: "223.5.5.5" },
    DnsPreset { id: "dnspod", label: "腾讯 DNSPod（1.12.12.12）", server: "1.12.12.12" },
];

pub fn remote_preset(id: &str) -> Option<&'static DnsPreset> {
    REMOTE_DNS.iter().find(|p| p.id == id)
}
pub fn cn_preset(id: &str) -> Option<&'static DnsPreset> {
    CN_DNS.iter().find(|p| p.id == id)
}
pub fn is_remote_server(server: &str) -> bool {
    REMOTE_DNS.iter().any(|p| p.server == server)
}
pub fn is_cn_server(server: &str) -> bool {
    CN_DNS.iter().any(|p| p.server == server)
}

/// Persisted (settings.json `traffic`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TrafficSettings {
    pub mode: Mode,
    pub proxy_port: u16,
    /// 允许局域网连接: the loopback listener binds 0.0.0.0 so phones / consoles on the LAN can
    /// use this machine as their proxy. Off by default — this exposes the tunnel to the network.
    pub allow_lan: bool,
    /// IPv6 in the tunnel (default on). Off: no IPv6 address on the TUN, empty AAAA answers,
    /// leftover IPv6 is rejected (for networks where IPv6 is broken or leaks).
    pub ipv6: bool,
}

impl Default for TrafficSettings {
    fn default() -> Self {
        TrafficSettings { mode: Mode::Tun, proxy_port: DEFAULT_PROXY_PORT, allow_lan: false, ipv6: true }
    }
}

/// Persisted (settings.json `dns`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DnsSettings {
    /// id in [`REMOTE_DNS`]
    pub remote: String,
    /// id in [`CN_DNS`]
    pub cn: String,
    /// A/AAAA answered with fake IPs (faster, routing by name); off = real answers from the
    /// remote resolver through the tunnel.
    pub fakeip: bool,
    /// TUN: DNS packets to any server are answered by ofVPN. Off = DNS packets are routed through
    /// the tunnel as ordinary traffic (never direct, even to a LAN resolver).
    pub hijack: bool,
}

impl Default for DnsSettings {
    fn default() -> Self {
        DnsSettings { remote: "cloudflare".into(), cn: "alidns".into(), fakeip: true, hijack: true }
    }
}

pub fn validate_traffic(t: &TrafficSettings) -> Result<(), String> {
    if t.proxy_port < MIN_PROXY_PORT {
        return Err(format!("本机代理端口要在 {MIN_PROXY_PORT}–65535 之间"));
    }
    // 允许局域网连接 widens the only inbound that can carry it; TUN-only mode has no listener.
    if t.allow_lan && !t.mode.system_proxy() {
        return Err("局域网共享要用「系统代理」接管方式".into());
    }
    Ok(())
}

pub fn validate_dns(d: &DnsSettings) -> Result<(), String> {
    if remote_preset(&d.remote).is_none() {
        return Err("远端 DNS 只能从列表里选".into());
    }
    if cn_preset(&d.cn).is_none() {
        return Err("国内 DNS 只能从列表里选".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_and_parsing() {
        let t = TrafficSettings::default();
        assert_eq!(t.mode, Mode::Tun, "TUN is the default");
        assert!(t.mode.tun() && !t.mode.system_proxy());
        assert!(Mode::Both.tun() && Mode::Both.system_proxy());
        assert!(!Mode::Proxy.tun());
        let d = DnsSettings::default();
        assert!(d.hijack && d.fakeip);
        assert!(validate_dns(&d).is_ok());
        let p: TrafficSettings = serde_json::from_value(json!({"mode": "proxy"})).unwrap();
        assert_eq!(p, TrafficSettings { mode: Mode::Proxy, proxy_port: DEFAULT_PROXY_PORT, ..Default::default() });
        assert!(serde_json::from_value::<TrafficSettings>(json!({"mode": "wfp"})).is_err());
        assert!(validate_traffic(&TrafficSettings { mode: Mode::Both, proxy_port: 80, ..Default::default() }).is_err());
        // 允许局域网连接 needs a listener to widen; IPv6 is on by default
        assert!(!TrafficSettings::default().allow_lan && TrafficSettings::default().ipv6);
        assert!(validate_traffic(&TrafficSettings { allow_lan: true, ..Default::default() }).is_err(), "TUN only");
        assert!(validate_traffic(&TrafficSettings { mode: Mode::Both, allow_lan: true, ..Default::default() }).is_ok());
        assert!(validate_dns(&DnsSettings { remote: "8.8.4.4".into(), ..d.clone() }).is_err(), "ids only, no free-form servers");
        assert!(validate_dns(&DnsSettings { cn: "cloudflare".into(), ..d }).is_err(), "a remote preset is not a CN preset");
        for p in REMOTE_DNS.iter().chain(CN_DNS) {
            assert!(p.server.parse::<std::net::IpAddr>().is_ok(), "{}: DoH by IP", p.id);
        }
        assert!(REMOTE_DNS.iter().all(|r| !is_cn_server(r.server)));
    }

    /// The UI keeps the same presets (ui/src/screens/trafficModel.ts).
    #[test]
    fn ui_presets_match() {
        let ts = include_str!("../../../ui/src/screens/trafficModel.ts");
        for p in REMOTE_DNS.iter().chain(CN_DNS) {
            let line = format!("{{ id: '{}', label: '{}', server: '{}' }}", p.id, p.label, p.server);
            assert!(ts.contains(&line), "UI preset missing / different: {line}");
        }
        assert_eq!(ts.matches("{ id: '").count(), REMOTE_DNS.len() + CN_DNS.len(), "no extra UI presets");
        assert!(ts.contains(&format!("DEFAULT_PROXY_PORT = {DEFAULT_PROXY_PORT};")));
        assert!(ts.contains(&format!("MIN_PROXY_PORT = {MIN_PROXY_PORT};")));
        let d = DnsSettings::default();
        assert!(ts.contains(&format!("DEFAULT_DNS: DnsSettings = {{ remote: '{}', cn: '{}', fakeip: true, hijack: true }}", d.remote, d.cn)));
    }
}

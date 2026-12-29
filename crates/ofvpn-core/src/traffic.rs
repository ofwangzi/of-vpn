//! P0-2: how traffic is taken over (TUN / system proxy / both) and the user-visible DNS policy.
//!
//! Choices are preset ids or custom HTTPS DoH URLs. The client maps them to
//! [`crate::singbox::GenOptions`] server specs; the generator refuses anything else, and
//! `killswitch::audit` (run again by the service) checks the result: loopback-only proxy
//! listener, DNS hijack before any direct route in TUN mode, custom servers bootstrapped
//! through in-tunnel resolvers only.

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
pub const MAX_REAL_IP_DOMAINS: usize = 64;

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
    /// When TUN is on, capture only these explicit private destinations for a named adapter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub split_tunnel: Option<crate::split_tunnel::SplitTunnelSettings>,
    /// Let existing connections finish on their previous outbound after a primary line switch.
    pub preserve_connections: bool,
    /// 用户手动补充的企业 VPN 绕过覆盖项（额外直连网段与内网域名）。
    #[serde(default)]
    pub corp_vpn_manual: crate::netguard::CorpVpnManualOverrides,
}

impl Default for TrafficSettings {
    fn default() -> Self {
        TrafficSettings {
            mode: Mode::Tun,
            proxy_port: DEFAULT_PROXY_PORT,
            allow_lan: false,
            ipv6: true,
            split_tunnel: None,
            preserve_connections: false,
            corp_vpn_manual: crate::netguard::CorpVpnManualOverrides::default(),
        }
    }
}

/// Persisted (settings.json `dns`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DnsSettings {
    /// id in [`REMOTE_DNS`] or a custom HTTPS DoH URL
    pub remote: String,
    /// id in [`CN_DNS`] or a custom HTTPS DoH URL
    pub cn: String,
    /// A/AAAA answered with fake IPs (faster, routing by name); off = real answers from the
    /// remote resolver through the tunnel.
    pub fakeip: bool,
    /// Exact names and wildcard subdomains that need real A/AAAA records.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub real_ip_domains: Vec<String>,
    /// TUN: DNS packets to any server are answered by ofVPN. Off = DNS packets are routed through
    /// the tunnel as ordinary traffic (never direct, even to a LAN resolver).
    pub hijack: bool,
}

impl Default for DnsSettings {
    fn default() -> Self {
        DnsSettings {
            remote: "cloudflare".into(),
            cn: "alidns".into(),
            fakeip: true,
            real_ip_domains: Vec::new(),
            hijack: true,
        }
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
    if let Some(split) = &t.split_tunnel {
        let split = split.normalized()?;
        if t.mode.tun() {
            split.validate_ipv6(t.ipv6)?;
        }
    }
    Ok(())
}

pub fn validate_split_dns(t: &TrafficSettings, d: &DnsSettings) -> Result<(), String> {
    if t.mode.tun() && t.split_tunnel.as_ref().is_some_and(|split| split.dns_server.is_some()) && !d.hijack {
        return Err("使用企业 DNS 时需要启用 DNS 接管".into());
    }
    Ok(())
}

/// A custom DoH endpoint: HTTPS only, no credentials / fragment, host must be present.
/// Presets stay IP-based; custom URLs are resolved through an in-tunnel bootstrap server.
pub fn normalize_doh_url(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("请输入 DNS 查询地址".into());
    }
    let url = url::Url::parse(s).map_err(|_| "地址格式不完整，请核对服务商提供的 HTTPS 查询地址".to_string())?;
    if url.scheme() != "https" {
        return Err("请填写以 https:// 开头的加密 DNS 地址".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("地址中不能包含用户名或密码".into());
    }
    if url.fragment().is_some() {
        return Err("请移除地址中以 # 开头的部分".into());
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("地址缺少主机名".into());
    }
    if url.port() == Some(0) {
        return Err("地址端口不能为 0".into());
    }
    Ok(url.as_str().to_string())
}

/// The sing-box server spec for a saved choice: preset IP, or a normalized custom DoH URL.
pub fn remote_spec(choice: &str) -> Result<String, String> {
    let trimmed = choice.trim();
    if let Some(p) = remote_preset(trimmed) {
        return Ok(p.server.into());
    }
    normalize_doh_url(trimmed).map_err(|e| format!("远端 DNS：{e}"))
}
pub fn cn_spec(choice: &str) -> Result<String, String> {
    let trimmed = choice.trim();
    if let Some(p) = cn_preset(trimmed) {
        return Ok(p.server.into());
    }
    normalize_doh_url(trimmed).map_err(|e| format!("国内 DNS：{e}"))
}

pub fn validate_dns(d: &DnsSettings) -> Result<(), String> {
    remote_spec(&d.remote)?;
    cn_spec(&d.cn)?;
    normalize_real_ip_domains(&d.real_ip_domains)?;
    Ok(())
}

pub fn normalize_real_ip_domains(domains: &[String]) -> Result<Vec<String>, String> {
    if domains.len() > MAX_REAL_IP_DOMAINS {
        return Err(format!("真实 IP 域名最多 {MAX_REAL_IP_DOMAINS} 条"));
    }
    let mut normalized = Vec::with_capacity(domains.len());
    for (i, entry) in domains.iter().enumerate() {
        let entry = entry.trim().to_ascii_lowercase();
        let entry = entry.strip_suffix('.').unwrap_or(&entry);
        let name = entry.strip_prefix("*.").unwrap_or(entry);
        crate::rules::check_domain(name, false).map_err(|e| format!("第 {} 条真实 IP 域名：{e}", i + 1))?;
        if name.len() > 253
            || name.rsplit_once('.').is_none_or(|(_, tld)| !tld.bytes().any(|b| b.is_ascii_alphabetic()))
        {
            return Err(format!("第 {} 条真实 IP 域名：请输入完整域名，例如 example.com", i + 1));
        }
        if crate::singbox::PRIVATE_DNS_SUFFIXES
            .iter()
            .any(|suffix| name == *suffix || name.strip_suffix(suffix).is_some_and(|prefix| prefix.ends_with('.')))
        {
            return Err(format!("第 {} 条真实 IP 域名：局域网域名不能交给远端 DNS", i + 1));
        }
        normalized.push(entry.to_owned());
    }
    normalized.sort_unstable();
    normalized.dedup();
    Ok(normalized)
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
        assert!(
            validate_dns(&DnsSettings { remote: "8.8.4.4".into(), ..d.clone() }).is_err(),
            "bare IPs are not DoH endpoints"
        );
        assert!(
            validate_dns(&DnsSettings { cn: "cloudflare".into(), ..d.clone() }).is_err(),
            "a remote preset is not a CN preset"
        );
        assert!(
            validate_dns(&DnsSettings {
                remote: "https://dns.example/dns-query".into(),
                cn: "https://223.5.5.5/dns-query".into(),
                ..d.clone()
            })
            .is_ok(),
            "custom DoH URLs"
        );
        for bad in [
            "http://dns.example/q",
            "https://u:p@dns.example/q",
            "https://dns.example/q#f",
            "https://dns.example:0/q",
            "https://",
            "tls://dns.example",
        ] {
            assert!(validate_dns(&DnsSettings { remote: bad.into(), ..d.clone() }).is_err(), "{bad}");
        }
        assert_eq!(normalize_doh_url("  https://dns.example/q  ").unwrap(), "https://dns.example/q");
        assert_eq!(remote_spec("  cloudflare  ").unwrap(), "1.1.1.1");
        assert_eq!(cn_spec("  alidns  ").unwrap(), "223.5.5.5");
        for p in REMOTE_DNS.iter().chain(CN_DNS) {
            assert!(p.server.parse::<std::net::IpAddr>().is_ok(), "{}: DoH by IP", p.id);
        }
        assert!(REMOTE_DNS.iter().all(|r| !is_cn_server(r.server)));
    }

    #[test]
    fn real_ip_domains_are_canonical_and_bounded() {
        let names = ["  *.Hosts.Example. ", "Cam.Example.", "cam.example"].map(str::to_owned);
        assert_eq!(normalize_real_ip_domains(&names).unwrap(), ["*.hosts.example", "cam.example"]);
        for bad in [
            "*",
            "*.com",
            "https://host.example",
            "10.0.0.1",
            "192.168.1.1:443",
            "bad..example",
            "foo.*.example",
            "*.host.local",
            "device.home.arpa",
            "-host.example",
        ] {
            assert!(normalize_real_ip_domains(&[bad.into()]).is_err(), "{bad}");
        }
        assert!(normalize_real_ip_domains(&vec!["host.example".into(); MAX_REAL_IP_DOMAINS + 1]).is_err());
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
        assert!(ts.contains(&format!(
            "DEFAULT_DNS: DnsSettings = {{ remote: '{}', cn: '{}', fakeip: true, hijack: true }}",
            d.remote, d.cn
        )));
    }
}

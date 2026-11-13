//! Node server name → IP pinning (review 2026-11-14 item 4).
//!
//! Without pins, sing-box resolves every node name at each start through `dns-bootstrap`
//! (direct DoH to the CN resolver), which hands the full node list to a CN DNS operator. Instead,
//! whenever subscriptions are imported / refreshed, node names are resolved through foreign
//! DNS-over-HTTPS addressed **by IP** (1.1.1.1, then 8.8.8.8 — no plain port 53, no name lookup
//! needed to reach the resolver) and the config is generated with the IP as `server` (SNI / WS
//! Host keep the name). Only names that cannot be resolved this way fall back to the CN DoH
//! bootstrap at connect time. Pins are re-resolved on every refresh and used for at most
//! [`MAX_AGE`]. The map is node information, so it lives in the secret store, never in logs.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

/// JSON DoH endpoints by IP (both serve certificates with IP SANs).
pub const DOH_ENDPOINTS: &[&str] = &["https://1.1.1.1/dns-query", "https://8.8.8.8/resolve"];
/// A pin older than this is not used (falls back to the bootstrap resolver).
pub const MAX_AGE: u64 = 7 * 86_400;
/// Background re-pin when the newest pin is older than this.
pub const REFRESH_AFTER: u64 = 86_400;
pub const MAX_HOSTS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    pub ip: IpAddr,
    pub at: u64,
}

pub type Pins = BTreeMap<String, Pin>;

/// An answer we would never connect a node to (sinkhole / poisoning / our own fake-IP range).
fn unusable(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_unspecified()
                || a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_broadcast()
                || a.is_multicast()
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            a.is_unspecified() || a.is_loopback() || a.is_multicast() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

/// First usable address of record type `qtype` (1 = A, 28 = AAAA) in a JSON DoH answer.
pub fn parse_answer(body: &str, qtype: u64) -> Option<IpAddr> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    if v["Status"] != 0 {
        return None;
    }
    v["Answer"]
        .as_array()?
        .iter()
        .filter(|a| a["type"] == qtype)
        .filter_map(|a| a["data"].as_str()?.parse::<IpAddr>().ok())
        .find(|ip| !unusable(ip) && (qtype == 1) == ip.is_ipv4())
}

/// Resolves one name via [`DOH_ENDPOINTS`] (A first, then AAAA). `None` = keep the name.
pub fn resolve_doh(host: &str) -> Option<IpAddr> {
    if host.len() > 253 || !host.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') {
        return None;
    }
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(4)).redirects(0).build();
    for ep in DOH_ENDPOINTS {
        for qtype in [1u64, 28] {
            let r = agent
                .get(ep)
                .query("name", host)
                .query("type", if qtype == 1 { "A" } else { "AAAA" })
                .set("accept", "application/dns-json")
                .call();
            let Ok(r) = r else { break }; // endpoint unreachable: try the next one
            if let Some(ip) = r.into_string().ok().as_deref().and_then(|b| parse_answer(b, qtype)) {
                return Some(ip);
            }
        }
    }
    None
}

/// Resolves `hosts` in parallel (bounded) with `resolve`; returns only the ones that resolved.
pub fn resolve_all(hosts: &[String], resolve: &(dyn Fn(&str) -> Option<IpAddr> + Sync)) -> BTreeMap<String, IpAddr> {
    let mut out = BTreeMap::new();
    for chunk in hosts.iter().take(MAX_HOSTS).collect::<Vec<_>>().chunks(16) {
        let got: Vec<(String, Option<IpAddr>)> = std::thread::scope(|s| {
            let hs: Vec<_> = chunk.iter().map(|h| s.spawn(move || ((*h).clone(), resolve(h)))).collect();
            hs.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        out.extend(got.into_iter().filter_map(|(h, ip)| ip.map(|ip| (h, ip))));
    }
    out
}

/// Merges fresh results into `pins` for exactly `hosts`: resolved → new pin; not resolved →
/// the previous pin is kept until it ages out; names no longer in any subscription are dropped.
pub fn merge(pins: &Pins, hosts: &[String], fresh: &BTreeMap<String, IpAddr>, now: u64) -> Pins {
    hosts
        .iter()
        .filter_map(|h| match fresh.get(h) {
            Some(ip) => Some((h.clone(), Pin { ip: *ip, at: now })),
            None => pins.get(h).filter(|p| now.saturating_sub(p.at) < MAX_AGE).map(|p| (h.clone(), p.clone())),
        })
        .collect()
}

/// Pins usable for generation now.
pub fn usable(pins: &Pins, now: u64) -> BTreeMap<String, IpAddr> {
    pins.iter().filter(|(_, p)| now.saturating_sub(p.at) < MAX_AGE).map(|(h, p)| (h.clone(), p.ip)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_json_doh() {
        let cf = r#"{"Status":0,"Answer":[{"name":"n.example.com","type":5,"data":"cdn.example.net."},{"name":"cdn.example.net","type":1,"TTL":135,"data":"203.0.113.9"}]}"#;
        assert_eq!(parse_answer(cf, 1), Some("203.0.113.9".parse().unwrap()));
        assert_eq!(parse_answer(cf, 28), None);
        let v6 = r#"{"Status":0,"Answer":[{"type":28,"data":"2001:db8::5"}]}"#;
        assert_eq!(parse_answer(v6, 28), Some("2001:db8::5".parse().unwrap()));
        assert_eq!(parse_answer(r#"{"Status":3}"#, 1), None, "NXDOMAIN");
        assert_eq!(parse_answer("garbage", 1), None);
        // sinkhole / poisoned / fake-IP answers are never pinned
        for bad in ["0.0.0.0", "127.0.0.1", "10.1.2.3", "192.168.1.1", "198.18.0.5", "100.64.1.1"] {
            let b = format!(r#"{{"Status":0,"Answer":[{{"type":1,"data":"{bad}"}}]}}"#);
            assert_eq!(parse_answer(&b, 1), None, "{bad}");
        }
    }

    #[test]
    fn merge_and_age() {
        let hosts = vec!["a.example.com".to_string(), "b.example.com".to_string()];
        let mut old = Pins::new();
        old.insert("b.example.com".into(), Pin { ip: "198.51.100.2".parse().unwrap(), at: 1000 });
        old.insert("gone.example.com".into(), Pin { ip: "198.51.100.3".parse().unwrap(), at: 1000 });
        let mut fresh = BTreeMap::new();
        fresh.insert("a.example.com".to_string(), "198.51.100.1".parse().unwrap());
        let m = merge(&old, &hosts, &fresh, 2000);
        assert_eq!(m.len(), 2, "b kept (not resolved this time), gone dropped");
        assert_eq!(m["a.example.com"].at, 2000);
        assert_eq!(m["b.example.com"].at, 1000);
        assert_eq!(usable(&m, 1000 + MAX_AGE).len(), 1, "b aged out");
        assert!(merge(&old, &hosts, &BTreeMap::new(), 1000 + MAX_AGE).is_empty());
    }

    #[test]
    fn resolves_in_parallel_with_injected_resolver() {
        let hosts: Vec<String> = (0..40).map(|i| format!("n{i}.example.com")).collect();
        let r = resolve_all(&hosts, &|h: &str| if h.starts_with("n1") { None } else { Some("198.51.100.9".parse().unwrap()) });
        assert_eq!(r.len(), 40 - 11);
    }

    /// Live check of the real endpoints (network): `cargo test -p ofvpn-client live_doh -- --ignored`.
    #[test]
    #[ignore]
    fn live_doh() {
        assert!(resolve_doh("example.com").is_some());
        assert!(resolve_doh("does-not-exist.invalid").is_none());
    }
}

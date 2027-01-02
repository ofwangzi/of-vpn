//! Node server name → IP pinning (review 2026-11-14 item 4, round 2 item 3).
//!
//! sing-box must never resolve a node name itself: the only resolver it could use for that is
//! outside the tunnel, which would hand the node list to that DNS operator (formerly the CN DoH
//! `dns-bootstrap`; removed). Instead, whenever subscriptions are imported / refreshed and
//! before every connect that lacks a pin, node names are resolved through foreign
//! DNS-over-HTTPS addressed **by IP** (RFC 8484 wire format, so every provider works; no plain
//! port 53, no name lookup to reach the resolver; certificates verified against the IP). The
//! query races across all [`DOH_ENDPOINTS`] at once — first usable answer wins, so a blocked
//! provider costs nothing instead of its full timeout (an endpoint that cannot be reached is
//! skipped for the rest of the run). The config uses the IP as `server` (SNI / WS Host keep the name).
//!
//! If every endpoint fails, the previous pin is kept (an old IP is at worst unreachable — TLS
//! still verifies the name — never a leak). A node that has never been pinned is left out of the
//! config; if no node is left, connecting is refused with a clear message. There is no fallback
//! to a mainland or plain-text resolver. The map is node information: secret store, never logs.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Foreign DoH by IP (RFC 8484 POST to `/dns-query` over HTTP/1.1). All verified (2026-11-14)
/// to answer HTTP/1.1 and serve certificates with these IP SANs: Cloudflare, Google, OpenDNS
/// (Cisco), AdGuard (non-filtering), DNS.SB — two addresses each, five operators, so one blocked
/// provider does not stop pinning. (Quad9 answers DoH only over HTTP/2 → 505 here, not used.)
pub const DOH_ENDPOINTS: &[&str] = &[
    "1.1.1.1",
    "8.8.8.8",
    "208.67.222.222",
    "94.140.14.140",
    "185.222.222.222",
    "1.0.0.1",
    "8.8.4.4",
    "208.67.220.220",
    "94.140.14.141",
    "45.11.45.11",
];
/// Domestic DoH by IP — the **disclosed, user-consented fallback** for node names only, used
/// when every foreign endpoint is unreachable and the user agreed (never silent, never for
/// general DNS). AliDNS, verified 2026-11-17: HTTP/1.1, certificate IP SANs, ~0.4 s answers.
/// (DNSPod 119.29.29.29 timed out on IP access — not used.) Pins resolved this way are marked
/// [`PinVia::Domestic`] and replaced through the tunnel once connected.
pub const DOMESTIC_DOH_ENDPOINTS: &[&str] = &["223.5.5.5", "223.6.6.6"];
/// Background re-pin when the newest pin is older than this.
pub const REFRESH_AFTER: u64 = 86_400;
pub const MAX_HOSTS: usize = 1024;
/// Connect refused: no node name could be pinned (and none is an IP).
pub const ALL_UNRESOLVED: &str =
    "无法通过境外加密 DNS（1.1.1.1、8.8.8.8 等）解析节点地址，已拒绝连接，不会改用国内 DNS。请检查网络后重试。";
const TIMEOUT: Duration = Duration::from_secs(3);

/// Which resolver class produced a pin. Domestic pins are the disclosed fallback: they are
/// replaced through the tunnel after connecting, and never feed anything but node `server` fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PinVia {
    #[default]
    Foreign,
    Domestic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    pub ip: IpAddr,
    pub at: u64,
    #[serde(default)]
    pub via: PinVia,
}

pub type Pins = BTreeMap<String, Pin>;

/// An answer we would never connect a node to (sinkhole / poisoning / our own fake-IP range).
pub(crate) fn unusable(ip: &IpAddr) -> bool {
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
                || o[0] >= 240
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            a.is_unspecified()
                || a.is_loopback()
                || a.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || a.to_ipv4_mapped().is_some_and(|v4| unusable(&IpAddr::V4(v4)))
        }
    }
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .split('.')
            .all(|l| !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

/// RFC 1035 query (id 0 as RFC 8484 recommends, RD set) for `host`, `qtype` 1 = A / 28 = AAAA.
pub fn build_query(host: &str, qtype: u16) -> Option<Vec<u8>> {
    if !valid_host(host) {
        return None;
    }
    let mut q = vec![0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in host.split('.') {
        q.push(l.len() as u8);
        q.extend_from_slice(l.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&[0, 1]);
    Some(q)
}

/// Skips a (possibly compressed) name at `i`; returns the index after it.
fn skip_name(m: &[u8], mut i: usize) -> Option<usize> {
    for _ in 0..128 {
        let l = *m.get(i)? as usize;
        if l == 0 {
            return Some(i + 1);
        }
        if l & 0xc0 == 0xc0 {
            m.get(i + 1)?;
            return Some(i + 2);
        }
        if l & 0xc0 != 0 {
            return None;
        }
        i += 1 + l;
    }
    None
}

/// First usable address of type `qtype` in a DNS wire-format response (rcode 0, not truncated).
pub fn parse_answer(m: &[u8], qtype: u16) -> Option<IpAddr> {
    if m.len() < 12 || m[2] & 0x80 == 0 || m[2] & 0x02 != 0 || m[3] & 0x0f != 0 {
        return None;
    }
    let qd = u16::from_be_bytes([m[4], m[5]]) as usize;
    let an = u16::from_be_bytes([m[6], m[7]]) as usize;
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(m, i)? + 4;
    }
    for _ in 0..an {
        i = skip_name(m, i)?;
        let h = m.get(i..i + 10)?;
        let ty = u16::from_be_bytes([h[0], h[1]]);
        let cls = u16::from_be_bytes([h[2], h[3]]);
        let len = u16::from_be_bytes([h[8], h[9]]) as usize;
        let data = m.get(i + 10..i + 10 + len)?;
        i += 10 + len;
        if cls != 1 {
            continue;
        }
        let ip = match (ty, len) {
            (1, 4) if qtype == 1 => IpAddr::from(<[u8; 4]>::try_from(data).ok()?),
            (28, 16) if qtype == 28 => IpAddr::from(<[u8; 16]>::try_from(data).ok()?),
            _ => continue,
        };
        if !unusable(&ip) {
            return Some(ip);
        }
    }
    None
}

/// One resolver run: endpoints that could not be reached are skipped for the remaining names.
/// Each name races all live endpoints in parallel; the first usable answer wins.
pub struct DohResolver {
    shared: Arc<Shared>,
}

struct Shared {
    endpoints: Vec<String>,
    dead: Vec<AtomicBool>,
    agent: ureq::Agent,
}

impl Default for DohResolver {
    fn default() -> Self {
        DohResolver::new(DOH_ENDPOINTS.iter().map(|ip| format!("https://{ip}/dns-query")).collect())
    }
}

impl DohResolver {
    pub fn new(endpoints: Vec<String>) -> Self {
        let dead = endpoints.iter().map(|_| AtomicBool::new(false)).collect();
        let agent = ureq::AgentBuilder::new().timeout(TIMEOUT).redirects(0).build();
        DohResolver { shared: Arc::new(Shared { endpoints, dead, agent }) }
    }

    /// The disclosed domestic fallback (node names only, after user consent).
    pub fn domestic() -> Self {
        DohResolver::new(DOMESTIC_DOH_ENDPOINTS.iter().map(|ip| format!("https://{ip}/dns-query")).collect())
    }

    /// Foreign endpoints reached through an HTTP proxy (the local mixed inbound while
    /// connected in system-proxy mode, so the refresh itself never leaks outside the tunnel).
    pub fn proxied(proxy_url: &str) -> Result<Self, String> {
        let proxy = ureq::Proxy::new(proxy_url).map_err(|e| format!("proxy: {e}"))?;
        let endpoints: Vec<String> = DOH_ENDPOINTS.iter().map(|ip| format!("https://{ip}/dns-query")).collect();
        let dead = endpoints.iter().map(|_| AtomicBool::new(false)).collect();
        let agent = ureq::AgentBuilder::new().timeout(TIMEOUT).redirects(0).proxy(proxy).build();
        Ok(DohResolver { shared: Arc::new(Shared { endpoints, dead, agent }) })
    }

    /// A first, then AAAA, per endpoint; 以最多 4 个端点分批竞争并用早停标志减少无效请求。
    pub fn resolve(&self, host: &str) -> Option<IpAddr> {
        if !valid_host(host) {
            return None;
        }
        let live_indices: Vec<usize> =
            (0..self.shared.endpoints.len()).filter(|&i| !self.shared.dead[i].load(Ordering::Relaxed)).collect();
        if live_indices.is_empty() {
            return None;
        }
        let done = Arc::new(AtomicBool::new(false));
        for batch in live_indices.chunks(4) {
            if done.load(Ordering::Relaxed) {
                break;
            }
            let (tx, rx) = std::sync::mpsc::channel();
            for &i in batch {
                let shared = Arc::clone(&self.shared);
                let done = Arc::clone(&done);
                let host = host.to_string();
                let tx = tx.clone();
                std::thread::spawn(move || {
                    let res =
                        if done.load(Ordering::Relaxed) { None } else { resolve_endpoint(&shared, &done, i, &host) };
                    if res.is_some() {
                        done.store(true, Ordering::Relaxed);
                    }
                    let _ = tx.send(res);
                });
            }
            drop(tx);
            if let Some(ip) = rx.into_iter().flatten().next() {
                done.store(true, Ordering::Relaxed);
                return Some(ip);
            }
        }
        None
    }
}

/// One endpoint's share of a race: A first, then AAAA. Unreachable / blocked / bad cert marks
/// the endpoint dead for the whole run; reachable-but-refused just loses this race.
fn resolve_endpoint(shared: &Shared, done: &AtomicBool, i: usize, host: &str) -> Option<IpAddr> {
    let ep = &shared.endpoints[i];
    for qtype in [1u16, 28] {
        if done.load(Ordering::Relaxed) {
            return None;
        }
        let q = build_query(host, qtype)?;
        match shared
            .agent
            .post(ep)
            .set("content-type", "application/dns-message")
            .set("accept", "application/dns-message")
            .send_bytes(&q)
        {
            Ok(r) => {
                let mut body = Vec::new();
                if r.into_reader().take(4096).read_to_end(&mut body).is_ok() {
                    if let Some(ip) = parse_answer(&body, qtype) {
                        return Some(ip);
                    }
                }
            }
            Err(ureq::Error::Status(..)) => return None,
            Err(_) => {
                shared.dead[i].store(true, Ordering::Relaxed);
                return None;
            }
        }
    }
    None
}

/// Resolves one name with a fresh [`DohResolver`] over [`DOH_ENDPOINTS`].
pub fn resolve_doh(host: &str) -> Option<IpAddr> {
    DohResolver::default().resolve(host)
}

/// Resolves `hosts` in parallel (bounded to 4 concurrent hosts) with `resolve`; returns only the ones that resolved.
pub fn resolve_all(hosts: &[String], resolve: &(dyn Fn(&str) -> Option<IpAddr> + Sync)) -> BTreeMap<String, IpAddr> {
    let mut out = BTreeMap::new();
    for chunk in hosts.iter().take(MAX_HOSTS).collect::<Vec<_>>().chunks(4) {
        let got: Vec<(String, Option<IpAddr>)> = std::thread::scope(|s| {
            let hs: Vec<_> = chunk.iter().map(|h| s.spawn(move || ((*h).clone(), resolve(h)))).collect();
            hs.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        out.extend(got.into_iter().filter_map(|(h, ip)| ip.map(|ip| (h, ip))));
    }
    out
}

/// Merges fresh results into `pins` for exactly `hosts`: resolved → new pin (marked `via`);
/// not resolved → the previous pin is kept with its original `via` (stale beats leaking);
/// names no longer in any subscription are dropped.
pub fn merge(pins: &Pins, hosts: &[String], fresh: &BTreeMap<String, IpAddr>, now: u64, via: PinVia) -> Pins {
    hosts
        .iter()
        .filter_map(|h| match fresh.get(h) {
            Some(ip) => Some((h.clone(), Pin { ip: *ip, at: now, via })),
            None => pins.get(h).map(|p| (h.clone(), p.clone())),
        })
        .collect()
}

/// Pins usable for generation (every valid pin; unpinned or sinkhole names are left out of the config).
pub fn usable(pins: &Pins) -> BTreeMap<String, IpAddr> {
    pins.iter().filter(|(_, p)| !unusable(&p.ip)).map(|(h, p)| (h.clone(), p.ip)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(qtype: u16, answers: &[(u16, Vec<u8>)], rcode: u8) -> Vec<u8> {
        let mut m = build_query("n.example.com", qtype).unwrap();
        m[2] |= 0x80;
        m[3] |= rcode;
        m[7] = answers.len() as u8;
        for (ty, data) in answers {
            m.extend_from_slice(&[0xc0, 12]);
            m.extend_from_slice(&ty.to_be_bytes());
            m.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            m.extend_from_slice(&(data.len() as u16).to_be_bytes());
            m.extend_from_slice(data);
        }
        m
    }

    #[test]
    fn builds_and_parses_wire_format() {
        let q = build_query("n.example.com", 1).unwrap();
        assert_eq!(&q[12..], b"\x01n\x07example\x03com\x00\x00\x01\x00\x01");
        assert!(build_query("bad host", 1).is_none());
        assert!(build_query("a..b", 1).is_none());
        let cname = (5u16, vec![3, b'c', b'd', b'n', 0]);
        let m = response(1, &[cname.clone(), (1, vec![203, 0, 113, 9])], 0);
        assert_eq!(parse_answer(&m, 1), Some("203.0.113.9".parse().unwrap()));
        assert_eq!(parse_answer(&m, 28), None);
        let v6: Vec<u8> = "2001:db8::5".parse::<std::net::Ipv6Addr>().unwrap().octets().to_vec();
        assert_eq!(parse_answer(&response(28, &[(28, v6)], 0), 28), Some("2001:db8::5".parse().unwrap()));
        assert_eq!(parse_answer(&response(1, &[(1, vec![203, 0, 113, 9])], 3), 1), None, "NXDOMAIN");
        assert_eq!(parse_answer(b"garbage", 1), None);
        assert_eq!(parse_answer(&m[..m.len() - 2], 1), None, "truncated message");
        // sinkhole / poisoned / fake-IP answers are never pinned
        for bad in [
            [0, 0, 0, 0],
            [127, 0, 0, 1],
            [10, 1, 2, 3],
            [192, 168, 1, 1],
            [198, 18, 0, 5],
            [100, 64, 1, 1],
            [240, 0, 0, 1],
        ] {
            assert_eq!(parse_answer(&response(1, &[(1, bad.to_vec())], 0), 1), None, "{bad:?}");
        }
        // IPv4-mapped IPv6 sinkholes / fake-IPs must also be rejected
        for bad_v6 in
            ["::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:198.18.0.5", "::ffff:192.168.1.1", "::ffff:0.0.0.0"]
        {
            let octets = bad_v6.parse::<std::net::Ipv6Addr>().unwrap().octets().to_vec();
            assert_eq!(parse_answer(&response(28, &[(28, octets)], 0), 28), None, "{bad_v6}");
        }
        // Reserved DNS label bits (0x40 / 0x80) and non-IN class must be rejected
        let mut bad_label = response(1, &[(1, vec![203, 0, 113, 9])], 0);
        bad_label[12] = 0x41;
        assert_eq!(parse_answer(&bad_label, 1), None);
        let mut bad_class = response(1, &[(1, vec![203, 0, 113, 9])], 0);
        let ans_class_off = bad_class.len() - 12;
        bad_class[ans_class_off] = 0;
        bad_class[ans_class_off + 1] = 3; // CHAOS
        assert_eq!(parse_answer(&bad_class, 1), None);
        // usable() also filters out any unusable IP from persisted pins
        let mut pins = Pins::new();
        pins.insert("bad.example".into(), Pin { ip: "::ffff:127.0.0.1".parse().unwrap(), at: 1, via: PinVia::Foreign });
        pins.insert("ok.example".into(), Pin { ip: "198.51.100.7".parse().unwrap(), at: 1, via: PinVia::Foreign });
        assert_eq!(usable(&pins).len(), 1);
        assert!(usable(&pins).contains_key("ok.example"));
    }

    #[test]
    fn endpoints_are_foreign_doh_by_ip() {
        assert!(DOH_ENDPOINTS.len() >= 8);
        for ep in DOH_ENDPOINTS {
            let ip: IpAddr = ep.parse().unwrap();
            assert!(
                !["223.5.5.5", "223.6.6.6", "119.29.29.29", "1.12.12.12", "114.114.114.114"].contains(ep),
                "{ip}: no mainland resolver"
            );
        }
    }

    #[test]
    fn unreachable_endpoints_never_fall_back() {
        // nothing listens there: every endpoint is marked dead, the name stays unresolved
        let r = DohResolver::new(vec!["https://127.0.0.1:9/dns-query".into(), "https://127.0.0.1:7/dns-query".into()]);
        assert_eq!(r.resolve("n.example.com"), None);
        assert!(r.shared.dead.iter().all(|d| d.load(Ordering::Relaxed)));
    }

    #[test]
    fn merge_keeps_stale_pins() {
        let hosts = vec!["a.example.com".to_string(), "b.example.com".to_string()];
        let mut old = Pins::new();
        old.insert(
            "b.example.com".into(),
            Pin { ip: "198.51.100.2".parse().unwrap(), at: 1000, via: PinVia::Domestic },
        );
        old.insert(
            "gone.example.com".into(),
            Pin { ip: "198.51.100.3".parse().unwrap(), at: 1000, via: PinVia::Foreign },
        );
        let mut fresh = BTreeMap::new();
        fresh.insert("a.example.com".to_string(), "198.51.100.1".parse().unwrap());
        let m = merge(&old, &hosts, &fresh, 2000 + 365 * 86_400, PinVia::Foreign);
        assert_eq!(m.len(), 2, "b kept however old (not resolved this time), gone dropped");
        assert_eq!(m["b.example.com"].at, 1000);
        assert_eq!(m["b.example.com"].via, PinVia::Domestic, "a kept pin keeps its original via");
        assert_eq!(m["a.example.com"].via, PinVia::Foreign);
        assert_eq!(usable(&m).len(), 2);
        assert_eq!(merge(&old, &hosts, &BTreeMap::new(), 5000, PinVia::Foreign).len(), 1);
        // a domestic fallback run marks only what it freshly resolved
        let mut dom = BTreeMap::new();
        dom.insert("b.example.com".to_string(), "198.51.100.9".parse().unwrap());
        let m2 = merge(&m, &hosts, &dom, 6000, PinVia::Domestic);
        assert_eq!(m2["b.example.com"].via, PinVia::Domestic);
        assert_eq!(m2["a.example.com"].via, PinVia::Foreign);
    }

    #[test]
    fn old_pins_without_via_still_load() {
        let p: Pin = serde_json::from_str(r#"{"ip":"198.51.100.4","at":123}"#).unwrap();
        assert_eq!(p.via, PinVia::Foreign);
    }

    #[test]
    fn resolves_in_parallel_with_injected_resolver() {
        let hosts: Vec<String> = (0..40).map(|i| format!("n{i}.example.com")).collect();
        let r = resolve_all(&hosts, &|h: &str| {
            if h.starts_with("n1") {
                None
            } else {
                Some("198.51.100.9".parse().unwrap())
            }
        });
        assert_eq!(r.len(), 40 - 11);
    }

    /// Live check of every endpoint (network): `cargo test -p ofvpn-client live_doh -- --ignored`.
    #[test]
    #[ignore]
    fn live_doh() {
        for ep in DOH_ENDPOINTS {
            let r = DohResolver::new(vec![format!("https://{ep}/dns-query")]);
            assert!(r.resolve("example.com").is_some(), "{ep}");
            assert!(r.resolve("does-not-exist.invalid").is_none(), "{ep}");
        }
    }
}

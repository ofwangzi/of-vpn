//! Cloudflare optimized-IP ("优选 IP") speedtest and node expansion.
//!
//! * Ranges: bundled copy of <https://www.cloudflare.com/ips-v4> (`assets/cf-ips-v4.txt`),
//!   refreshable with [`fetch_ranges`]; the caller persists the refreshed list.
//! * Test: sample random IPs across ranges (weighted by size) → TCP connect latency to :443 →
//!   for the fastest candidates, a small HTTPS download pinned to that IP → top N.
//! * Expansion: for CF-fronted nodes, add `<name>-优选N` copies with `server = IP` while keeping
//!   SNI / Host on the original domain.

use crate::error::{Error, Result};
use crate::node::{Node, NodeKind, Transport, VlessSecurity};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const BUNDLED_RANGES_V4: &str = include_str!("../assets/cf-ips-v4.txt");
pub const RANGES_URL: &str = "https://www.cloudflare.com/ips-v4";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr4 {
    pub base: u32,
    pub prefix: u8,
}

impl std::fmt::Display for Cidr4 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.base), self.prefix)
    }
}

impl Cidr4 {
    pub fn parse(s: &str) -> Option<Self> {
        let (ip, p) = s.trim().split_once('/')?;
        let ip: Ipv4Addr = ip.parse().ok()?;
        if !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let range = Cidr4 { base: ip.into(), prefix: p.parse().ok()? };
        (range.size() != 0).then_some(range)
    }

    /// Invalid prefixes and non-network bases are empty, including for struct literals.
    pub fn size(&self) -> u64 {
        let Some(bits) = 32u8.checked_sub(self.prefix) else { return 0 };
        let size = 1u64 << bits;
        if u64::from(self.base) & (size - 1) == 0 {
            size
        } else {
            0
        }
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip).checked_sub(self.base).is_some_and(|offset| u64::from(offset) < self.size())
    }
}

pub fn parse_ranges(text: &str) -> Result<Vec<Cidr4>> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        out.push(Cidr4::parse(line).ok_or_else(|| Error::Parse(format!("bad CIDR {line:?}")))?);
    }
    if out.is_empty() {
        return Err(Error::Parse("no ranges".into()));
    }
    Ok(out)
}

pub fn bundled_ranges() -> Vec<Cidr4> {
    parse_ranges(BUNDLED_RANGES_V4).expect("bundled CF ranges are valid")
}

/// Downloads the current official list. Rejects obviously bad responses (non-CIDR lines,
/// fewer than 5 ranges or ranges broader than /12) so a hijacked response can't widen scope.
pub fn fetch_ranges() -> Result<(String, Vec<Cidr4>)> {
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(15)).redirects(0).build();
    let mut body = String::new();
    agent
        .get(RANGES_URL)
        .call()
        .map_err(crate::subscription::redact_ureq)?
        .into_reader()
        .take(64 * 1024)
        .read_to_string(&mut body)?;
    let ranges = parse_ranges(&body)?;
    if ranges.len() < 5 || ranges.iter().any(|r| r.prefix < 12) {
        return Err(Error::Invalid("unexpected Cloudflare range list".into()));
    }
    Ok((body, ranges))
}

pub fn in_ranges(ip: Ipv4Addr, ranges: &[Cidr4]) -> bool {
    ranges.iter().any(|r| r.contains(ip))
}

/// Samples `n` distinct host addresses, weighted by range size, avoiding .0 and .255.
pub fn sample_ips(ranges: &[Cidr4], n: usize, rng: &mut impl Rng) -> Vec<Ipv4Addr> {
    if n == 0 {
        return Vec::new();
    }
    // Count usable addresses strictly below an exclusive endpoint. The endpoint of
    // 0.0.0.0/0 needs u64, but even its host count fits in 32 bits.
    fn hosts_before(end: u64) -> usize {
        (end / 256 * 254 + (end % 256).saturating_sub(1)) as usize
    }

    // Merge overlaps in host-index space. Each span records its cumulative count
    // and how many usable addresses outside our ranges precede it.
    let mut ranges = ranges.to_vec();
    ranges.sort_unstable_by_key(|r| r.base);
    let mut spans = Vec::new();
    let (mut total, mut covered) = (0, 0);
    for r in ranges {
        let base = u64::from(r.base);
        let start = hosts_before(base).max(covered);
        let end = hosts_before(base + r.size());
        if start >= end {
            continue;
        }
        let skipped = start - total;
        total += end - start;
        spans.push((total, skipped));
        covered = end;
    }
    rand::seq::index::sample(rng, total, n.min(total))
        .iter()
        .map(|i| {
            let span = spans.partition_point(|&(end, _)| end <= i);
            let host = i + spans[span].1;
            Ipv4Addr::from((host / 254 * 256 + host % 254 + 1) as u32)
        })
        .collect()
}

/// Speed-test progress callback: (stage, done, total), stage = "latency" | "download".
pub type ProgressFn = Arc<dyn Fn(&str, usize, usize) + Send + Sync>;

#[derive(Serialize, Deserialize)]
pub struct SpeedtestOptions {
    pub samples: usize,
    pub port: u16,
    pub connect_timeout_ms: u64,
    pub tcp_attempts: u32,
    pub concurrency: usize,
    /// How many of the lowest-latency IPs get a download test.
    pub download_candidates: usize,
    /// HTTPS URL fetched with DNS pinned to the candidate IP (must be served by Cloudflare).
    pub download_url: String,
    pub download_timeout_ms: u64,
    pub top: usize,
    /// Set by the caller to abandon the test (the UI's 取消). Workers stop taking new IPs and the
    /// two stages return whatever they already have; the caller discards it.
    #[serde(skip)]
    pub cancel: Option<Arc<AtomicBool>>,
    /// Per-attempt progress for the UI: (stage, done, total), stage = "latency" | "download".
    #[serde(skip)]
    pub progress: Option<ProgressFn>,
}

impl Default for SpeedtestOptions {
    fn default() -> Self {
        SpeedtestOptions {
            samples: 200,
            port: 443,
            connect_timeout_ms: 1000,
            tcp_attempts: 2,
            concurrency: 32,
            download_candidates: 15,
            download_url: "https://speed.cloudflare.com/__down?bytes=2000000".into(),
            download_timeout_ms: 6000,
            cancel: None,
            progress: None,
            top: 5,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpResult {
    pub ip: Ipv4Addr,
    /// 最优 TLS 握手延迟（微秒），穿透 TUN 本地 SYN-ACK 代答直达远端。
    pub latency_us: u32,
    /// Bytes/second from the download test (None if not tested or failed).
    pub download_bps: Option<u64>,
}

/// Best TCP connect time over `attempts` (None if all failed).
pub fn tcp_latency(addr: SocketAddr, timeout: Duration, attempts: u32) -> Option<Duration> {
    (0..attempts.max(1))
        .filter_map(|_| {
            let t = Instant::now();
            TcpStream::connect_timeout(&addr, timeout).ok().map(|_| t.elapsed())
        })
        .min()
}

/// 构造最小合规 TLS 1.2/1.3 `ClientHello` 记录帧，用于探测远端 TLS 引擎真实往返。
fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let push_u16 = |buf: &mut Vec<u8>, v: u16| buf.extend_from_slice(&v.to_be_bytes());
    let push_u24 = |buf: &mut Vec<u8>, v: usize| {
        buf.push(((v >> 16) & 0xff) as u8);
        buf.push(((v >> 8) & 0xff) as u8);
        buf.push((v & 0xff) as u8);
    };

    let mut exts = Vec::with_capacity(128);
    let clean_sni = sni.trim();
    if !clean_sni.is_empty() && clean_sni.parse::<IpAddr>().is_err() && clean_sni.len() <= 253 {
        let host = clean_sni.as_bytes();
        // server_name extension (0x0000)
        push_u16(&mut exts, 0x0000);
        push_u16(&mut exts, (host.len() + 5) as u16);
        push_u16(&mut exts, (host.len() + 3) as u16);
        exts.push(0x00); // host_name
        push_u16(&mut exts, host.len() as u16);
        exts.extend_from_slice(host);
    }
    // ec_point_formats (0x000b)
    exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // supported_groups (0x000a): x25519, secp256r1
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);
    // signature_algorithms (0x000d): ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, rsa_pkcs1_sha256
    exts.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01,
    ]);
    // application_layer_protocol_negotiation (0x0010): h2, http/1.1
    exts.extend_from_slice(&[
        0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
    ]);
    // supported_versions (0x002b): TLS 1.3, TLS 1.2
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);

    let mut body = Vec::with_capacity(96 + exts.len());
    // Client Version TLS 1.2
    body.extend_from_slice(&[0x03, 0x03]);
    // 32 bytes random
    let mut rnd = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut rnd);
    body.extend_from_slice(&rnd);
    // Session ID (empty)
    body.push(0x00);
    // Cipher Suites (AES-128/256-GCM & ChaCha20 for TLS 1.3 + 1.2)
    let suites: [u16; 7] = [0x1301, 0x1302, 0x1303, 0xc02f, 0xc02b, 0xc030, 0xc02c];
    push_u16(&mut body, (suites.len() * 2) as u16);
    for c in suites {
        push_u16(&mut body, c);
    }
    // Compression methods: null
    body.extend_from_slice(&[0x01, 0x00]);
    // Extensions
    push_u16(&mut body, exts.len() as u16);
    body.extend_from_slice(&exts);

    // TLS Plaintext Record + Handshake Header
    let mut out = Vec::with_capacity(9 + body.len());
    out.push(0x16); // Handshake
    out.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record compat
    push_u16(&mut out, (body.len() + 4) as u16);
    out.push(0x01); // ClientHello
    push_u24(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}

/// 测量向 `addr` 发送 TLS `ClientHello` 并收到远端 `ServerHello`/`Alert` 记录头的完整耗时，
/// 能够穿透 TUN 虚拟网卡本地代答的 `SYN-ACK`，测出真实端到端 RTT（`attempts` 次取最小值）。
pub fn tls_latency(addr: SocketAddr, sni: &str, timeout: Duration, attempts: u32) -> Option<Duration> {
    let hello = build_tls_client_hello(sni);
    (0..attempts.max(1))
        .filter_map(|_| {
            let t = Instant::now();
            let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
            let _ = stream.set_nodelay(true);
            let left = timeout.checked_sub(t.elapsed()).filter(|d| !d.is_zero())?;
            stream.set_write_timeout(Some(left)).ok()?;
            stream.write_all(&hello).ok()?;
            let left = timeout.checked_sub(t.elapsed()).filter(|d| !d.is_zero())?;
            stream.set_read_timeout(Some(left)).ok()?;
            let mut hdr = [0u8; 5];
            stream.read_exact(&mut hdr).ok()?;
            // 仅认可真实 TLS 响应记录（0x16 Handshake / 0x15 Alert），过滤非 TLS 与截断流
            if !matches!(hdr[0], 0x15 | 0x16) {
                return None;
            }
            Some(t.elapsed())
        })
        .min()
}

/// Downloads `url` with the hostname resolved to `ip`; returns bytes/sec.
pub fn download_speed(url: &str, ip: Ipv4Addr, port: u16, timeout: Duration) -> Result<u64> {
    let resolver = move |_netloc: &str| -> std::io::Result<Vec<SocketAddr>> { Ok(vec![SocketAddr::from((ip, port))]) };
    let agent = ureq::AgentBuilder::new().timeout(timeout).resolver(resolver).redirects(0).build();
    // Time only the body. Starting the clock before `call()` would charge the TCP handshake and
    // the TLS handshake (1–3 RTT) to the transfer, which understates fast nodes and makes the
    // ranking depend on distance rather than throughput.
    let resp = agent.get(url).call().map_err(crate::subscription::redact_ureq)?;
    let mut reader = resp.into_reader().take(64 * 1024 * 1024);
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;
    let mut start: Option<Instant> = None;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                // first byte: the response is flowing, measure from here
                if start.is_none() {
                    start = Some(Instant::now());
                }
                total += n as u64;
            }
            Err(_) if total > 0 => break, // timeout mid-body: use what we got
            Err(e) => return Err(e.into()),
        }
    }
    let Some(start) = start else {
        return Err(crate::error::Error::Http("speed test returned no body".into()));
    };
    let secs = start.elapsed().as_secs_f64().max(0.001);
    Ok((total as f64 / secs) as u64)
}

fn parallel<T: Send + 'static, R: Send + 'static>(
    items: Vec<T>,
    workers: usize,
    f: impl Fn(T) -> Option<R> + Send + Sync + 'static,
) -> Vec<R> {
    let workers = workers.max(1).min(items.len());
    let queue = Arc::new(Mutex::new(items));
    let out = Arc::new(Mutex::new(Vec::new()));
    let f = Arc::new(f);
    let handles: Vec<_> = (0..workers)
        .map(|_| {
            let (q, o, f) = (queue.clone(), out.clone(), f.clone());
            std::thread::spawn(move || loop {
                let item = q.lock().unwrap().pop();
                let Some(item) = item else { break };
                if let Some(r) = f(item) {
                    o.lock().unwrap().push(r);
                }
            })
        })
        .collect();
    for h in handles {
        let _ = h.join();
    }
    Arc::try_unwrap(out).ok().map(|m| m.into_inner().unwrap()).unwrap_or_default()
}

/// Full speedtest. Ranking: download speed (desc) among download-tested IPs, then latency.
pub fn speedtest(ranges: &[Cidr4], opts: &SpeedtestOptions) -> Vec<IpResult> {
    let cancelled = |c: &Option<Arc<AtomicBool>>| c.as_ref().is_some_and(|f| f.load(Ordering::Relaxed));
    if cancelled(&opts.cancel) {
        return Vec::new();
    }
    let ips = sample_ips(ranges, opts.samples, &mut rand::thread_rng());
    let (port, to, att) = (opts.port, Duration::from_millis(opts.connect_timeout_ms), opts.tcp_attempts);
    let stop = opts.cancel.clone();
    let lat_total = ips.len();
    let lat_done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let lat_prog = opts.progress.clone();
    let sni = url::Url::parse(&opts.download_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "speed.cloudflare.com".into());
    let mut lat = parallel(ips, opts.concurrency, move |ip| {
        if cancelled(&stop) {
            return None;
        }
        let r = tls_latency(SocketAddr::from((ip, port)), &sni, to, att).map(|d| IpResult {
            ip,
            latency_us: d.as_micros().min(u32::MAX as u128) as u32,
            download_bps: None,
        });
        let n = lat_done.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(p) = &lat_prog {
            p("latency", n, lat_total);
        }
        r
    });
    lat.sort_by_key(|r| r.latency_us);
    let candidates: Vec<IpResult> = lat.iter().take(opts.download_candidates).cloned().collect();
    let url = opts.download_url.clone();
    let dto = Duration::from_millis(opts.download_timeout_ms);
    let stop = opts.cancel.clone();
    let dl_total = candidates.len();
    let dl_done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dl_prog = opts.progress.clone();
    // Download tests run with low concurrency so they don't compete for bandwidth.
    let mut tested = parallel(candidates, 1, move |mut r: IpResult| {
        if cancelled(&stop) {
            return None;
        }
        r.download_bps = download_speed(&url, r.ip, port, dto).ok();
        let n = dl_done.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(p) = &dl_prog {
            p("download", n, dl_total);
        }
        Some(r)
    });
    tested.sort_by(|a, b| {
        b.download_bps.unwrap_or(0).cmp(&a.download_bps.unwrap_or(0)).then(a.latency_us.cmp(&b.latency_us))
    });
    let mut ranked: Vec<IpResult> = tested.into_iter().filter(|r| r.download_bps.is_some()).collect();
    // Fall back to latency-only results if downloads were blocked.
    for r in lat {
        if ranked.len() >= opts.top {
            break;
        }
        if !ranked.iter().any(|x| x.ip == r.ip) {
            ranked.push(r);
        }
    }
    ranked.truncate(opts.top);
    ranked
}

/// Which nodes are treated as Cloudflare-fronted.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(tag = "mode", content = "names", rename_all = "lowercase")]
pub enum CfSelection {
    /// VLESS + TLS + ws/grpc with a domain server.
    #[default]
    Auto,
    /// Only nodes with these exact names (must still be CF-capable).
    Only(Vec<String>),
    None,
}

impl CfSelection {
    pub fn is_cf(&self, n: &Node) -> bool {
        match self {
            CfSelection::Auto => n.is_cf_capable() && !n.server_is_ip(),
            CfSelection::Only(names) => n.is_cf_capable() && names.iter().any(|x| x == &n.name),
            CfSelection::None => false,
        }
    }
}

/// Visit borrowed originals first, followed by the optimized copies in base-node/IP order.
/// A copy carries its one-based index and the original tag. Only the first 255
/// addresses have a representable one-based index.
fn iter_expanded_all<'a>(
    nodes: &'a [Node],
    sel: &'a CfSelection,
    ips: &'a [Ipv4Addr],
) -> impl Iterator<Item = (Cow<'a, Node>, Option<(usize, &'a str)>)> + 'a {
    let originals = nodes.iter().map(|n| (Cow::Borrowed(n), None));
    let original_names: std::collections::HashSet<_> =
        nodes.iter().filter(|_| !ips.is_empty()).map(|n| n.name.as_str()).collect();
    let copies = nodes
        .iter()
        .filter(|n| !ips.is_empty() && sel.is_cf(n))
        .flat_map(move |n| (1usize..).zip(ips).map(move |(i, ip)| (n, i, ip)))
        .map(move |(n, i, ip)| {
            let mut c = n.clone();
            c.name = format!("{}-优选{}", n.name, i);
            // Distinct bases/indices produce distinct copy tags, but a subscription
            // can already contain the generated name (including numbered variants).
            if original_names.contains(c.name.as_str()) {
                let base = c.name;
                let mut suffix = 2;
                loop {
                    c.name = format!("{base} ({suffix})");
                    if !original_names.contains(c.name.as_str()) {
                        break;
                    }
                    suffix += 1;
                }
            }
            c.server = ip.to_string();
            if let NodeKind::Vless { security, transport, .. } = &mut c.kind {
                if let VlessSecurity::Tls { sni, .. } = security {
                    sni.get_or_insert_with(|| n.server.clone());
                }
                if let Transport::Ws { host, .. } | Transport::HttpUpgrade { host, .. } = transport {
                    host.get_or_insert_with(|| n.server.clone());
                }
            }
            (Cow::Owned(c), Some((i, n.name.as_str())))
        });
    originals.chain(copies)
}

/// Yields the original and optimized nodes with their 1-based `u8` copy metadata (capped at 255 copies per node).
pub fn iter_expanded<'a>(
    nodes: &'a [Node],
    sel: &'a CfSelection,
    ips: &'a [Ipv4Addr],
) -> impl Iterator<Item = (Cow<'a, Node>, Option<(u8, &'a str)>)> + 'a {
    let capped = &ips[..ips.len().min(usize::from(u8::MAX))];
    iter_expanded_all(nodes, sel, capped).map(|(node, copy)| (node, copy.map(|(index, base)| (index as u8, base))))
}

/// Collects the original and optimized nodes with their copy metadata (capped at 255 copies per node).
pub fn expand_indexed(nodes: &[Node], sel: &CfSelection, ips: &[Ipv4Addr]) -> Vec<(Node, Option<(u8, String)>)> {
    iter_expanded(nodes, sel, ips)
        .map(|(node, copy)| (node.into_owned(), copy.map(|(index, base)| (index, base.to_owned()))))
        .collect()
}

pub fn expand(nodes: &[Node], sel: &CfSelection, ips: &[Ipv4Addr]) -> Vec<Node> {
    iter_expanded_all(nodes, sel, ips).map(|(n, _)| n.into_owned()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, SeedableRng};

    /// 取消测速: a flag that is already set makes the whole test a no-op — every worker drops its
    /// IP before connecting, so this neither touches the network nor waits for a timeout.
    #[test]
    fn a_cancelled_speedtest_does_no_work() {
        let ranges = parse_ranges("104.16.0.0/13").unwrap();
        let opts = SpeedtestOptions { samples: 16, cancel: Some(Arc::new(AtomicBool::new(true))), ..Default::default() };
        let t = std::time::Instant::now();
        assert!(speedtest(&ranges, &opts).is_empty());
        assert!(t.elapsed() < std::time::Duration::from_secs(2), "must not wait for the connect timeout");
    }

    #[test]
    fn bundled_ok() {
        let r = bundled_ranges();
        assert!(r.len() >= 10);
        assert!(in_ranges("104.16.1.1".parse().unwrap(), &r));
        assert!(!in_ranges("203.0.113.5".parse().unwrap(), &r));
    }

    #[test]
    fn cidr_rejects_host_bits() {
        assert!(Cidr4::parse("104.16.0.1/13").is_none());
        assert!(Cidr4::parse("104.16.0.0/33").is_none());
        assert_eq!(Cidr4::parse("104.16.0.0/13").unwrap().size(), 1 << 19);
    }

    #[test]
    fn v4_network_boundaries_and_invalid_public_fields() {
        let all = Cidr4::parse(" 0.0.0.0/0 ").unwrap();
        assert_eq!(all.size(), 1u64 << 32);
        assert!(all.contains(Ipv4Addr::BROADCAST));
        let host = Cidr4::parse("255.255.255.254/32").unwrap();
        assert_eq!(host.size(), 1);
        assert!(host.contains(Ipv4Addr::new(255, 255, 255, 254)));
        assert!(!host.contains(Ipv4Addr::BROADCAST));
        for bad in ["192.0.2.0/+24", "192.0.2.0/-1", "192.0.2.0/", "192.0.2.0", "::/0", "2001:db8::1/128"] {
            assert!(Cidr4::parse(bad).is_none(), "{bad}");
        }
        let invalid = [Cidr4 { base: 0, prefix: 33 }, Cidr4 { base: u32::MAX, prefix: 1 }];
        for range in invalid {
            assert_eq!(range.size(), 0);
            assert!(!range.contains(Ipv4Addr::BROADCAST));
        }
        assert!(sample_ips(&invalid, 1, &mut StdRng::seed_from_u64(1)).is_empty());
    }

    #[test]
    fn sampling_counts_only_distinct_usable_hosts() {
        let mut rng = StdRng::seed_from_u64(3);
        let mut ranges = vec![Cidr4::parse("192.0.2.0/32").unwrap(); 1000];
        ranges.extend(parse_ranges("192.0.2.255/32\n192.0.2.2/31\n192.0.2.0/30\n192.0.2.0/30").unwrap());
        assert!(sample_ips(&ranges, 0, &mut rng).is_empty());
        assert!(sample_ips(&ranges[..1001], usize::MAX, &mut rng).is_empty());
        let mut ips = sample_ips(&ranges, 3, &mut rng);
        ips.sort_unstable();
        assert_eq!(ips, [1, 2, 3].map(|n| Ipv4Addr::new(192, 0, 2, n)));
        let ranges = parse_ranges("255.255.255.254/31\n192.0.2.0/23\n192.0.2.1/32").unwrap();
        let ips = sample_ips(&ranges, usize::MAX, &mut rng);
        assert_eq!(ips.len(), 2 * 254 + 1);
        assert_eq!(ips.iter().collect::<std::collections::HashSet<_>>().len(), ips.len());
        assert!(ips.contains(&Ipv4Addr::new(255, 255, 255, 254)));
        assert!(ips.iter().all(|ip| in_ranges(*ip, &ranges) && !matches!(ip.octets()[3], 0 | 255)));
        let full = parse_ranges("0.0.0.0/0\n0.0.0.0/0").unwrap();
        assert_eq!(sample_ips(&full, 10, &mut rng).len(), 10);
    }

    #[test]
    fn sampling_matches_enumeration_for_every_subnet_of_a_slash_24() {
        let mut rng = StdRng::seed_from_u64(7);
        let start = u32::from(Ipv4Addr::new(192, 0, 2, 0));
        for prefix in 24..=32 {
            let size = 1u32 << (32 - prefix);
            for base in (start..start + 256).step_by(size as usize) {
                let expected: Vec<_> =
                    (base..base + size).map(Ipv4Addr::from).filter(|ip| !matches!(ip.octets()[3], 0 | 255)).collect();
                let mut ips = sample_ips(&[Cidr4 { base, prefix }], usize::MAX, &mut rng);
                ips.sort_unstable();
                assert_eq!(ips, expected, "{base}/{prefix}");
            }
        }
    }

    #[test]
    fn empty_work_does_not_spawn_workers() {
        let options = SpeedtestOptions { samples: 0, concurrency: usize::MAX, ..Default::default() };
        assert!(speedtest(&[], &options).is_empty());
    }

    #[test]
    fn sampling_empty_or_smaller_ranges_is_bounded() {
        let mut rng = rand::thread_rng();
        assert!(sample_ips(&[], 1, &mut rng).is_empty());
        let ranges = parse_ranges("127.0.0.1/32").unwrap();
        assert_eq!(sample_ips(&ranges, usize::MAX, &mut rng), [Ipv4Addr::LOCALHOST]);
    }

    fn cf_node() -> Node {
        let kind = NodeKind::Vless {
            uuid: "demo-id".into(),
            flow: None,
            security: VlessSecurity::Tls { sni: None, fingerprint: None, alpn: vec![], insecure: false },
            transport: Transport::Grpc { service_name: "demo".into() },
        };
        Node { name: "demo".into(), server: "test-host".into(), port: 443, kind, source: String::new() }
    }

    #[test]
    fn copy_metadata_never_wraps_to_zero() {
        let ips: Vec<_> = (1..=256u32).map(Ipv4Addr::from).collect();
        let nodes = [cf_node()];
        let indexed = expand_indexed(&nodes, &CfSelection::Auto, &ips);
        let indices: Vec<_> = indexed.iter().skip(1).map(|(_, meta)| meta.as_ref().unwrap().0).collect();
        assert_eq!(indices, (1..=u8::MAX).collect::<Vec<_>>());
        let expanded = expand(&nodes, &CfSelection::Auto, &ips);
        assert_eq!(expanded.len(), 1 + 256);
        assert_eq!(expanded.last().unwrap().name, "demo-优选256");
    }

    #[test]
    fn copy_names_avoid_existing_tags() {
        let base = cf_node();
        let mut nodes = vec![base.clone()];
        for name in ["demo-优选1", "demo-优选1 (2)"] {
            nodes.push(Node { name: name.into(), ..base.clone() });
        }
        let copies = expand_indexed(&nodes, &CfSelection::Only(vec!["demo".into()]), &[Ipv4Addr::LOCALHOST]);
        assert_eq!(copies[1].0.name, "demo-优选1");
        assert_eq!(copies[3].0.name, "demo-优选1 (3)");
        assert_eq!(copies[3].1, Some((1, "demo".into())));
    }

    #[test]
    fn sampling_stays_in_range() {
        let r = bundled_ranges();
        let ips = sample_ips(&r, 300, &mut rand::thread_rng());
        assert_eq!(ips.len(), 300);
        assert!(ips.iter().all(|ip| in_ranges(*ip, &r)));
        assert!(ips.iter().all(|ip| ip.octets()[3] != 0 && ip.octets()[3] != 255));
    }

    #[test]
    fn tls_latency_bypasses_local_syn_ack_and_rejects_non_tls() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            // 1. 先 accept 一次，给 tcp_latency 立即返回（模拟本机 TUN 代答 SYN-ACK）
            if let Ok((_s, _)) = listener.accept() {}
            // 2. 给 tls_latency 立即 accept 后延迟 80ms 再发 TLS ServerHello 头
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                assert_eq!(buf[0], 0x16, "expected TLS Handshake record");
                std::thread::sleep(Duration::from_millis(80));
                let _ = s.write_all(&[0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00]);
            }
            // 3. 立即关闭连接（EOF）
            if let Ok((s, _)) = listener.accept() {
                drop(s);
            }
            // 4. 返回非 TLS 垃圾字节
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            }
        });

        let tcp = tcp_latency(addr, Duration::from_secs(1), 1).expect("tcp connect ok");
        assert!(tcp < Duration::from_millis(50), "local SYN-ACK looks instant: {tcp:?}");

        let tls = tls_latency(addr, "edge.example.com", Duration::from_secs(1), 1).expect("tls handshake ok");
        assert!(tls >= Duration::from_millis(70), "tls_latency must include ServerHello delay: {tls:?}");

        assert!(tls_latency(addr, "edge.example.com", Duration::from_secs(1), 1).is_none(), "EOF rejected");
        assert!(tls_latency(addr, "edge.example.com", Duration::from_secs(1), 1).is_none(), "non-TLS rejected");

        server.join().unwrap();
    }
}

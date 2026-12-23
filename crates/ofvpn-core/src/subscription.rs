//! Subscription fetch + parse.
//!
//! Input: Shadowrocket-style base64 of newline-separated share links, or the same links as
//! plain text. The schemes are listed in [`parse_link`].
//! Unsupported or malformed lines are skipped with a warning. Warnings never contain the raw
//! link (it carries credentials) — only the line number and a parser-provided reason.

use crate::error::{Error, Result};
use crate::node::{Node, NodeKind, Transport, VlessSecurity};
use crate::normalize::normalize;
use crate::secrets::Secret;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use percent_encoding::percent_decode_str;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::time::Duration;
use url::Url;

const MAX_SUB_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Default, Clone)]
pub struct ParseReport {
    pub nodes: Vec<Node>,
    pub warnings: Vec<String>,
    /// Short label per skipped entry (protocol display name, e.g. "WireGuard", "SSR") for the UI.
    pub skipped: Vec<String>,
    /// Sections of a Clash document that were present and deliberately ignored
    /// ("rules", "dns", "script", "proxy-groups", "rule-providers", "proxy-providers").
    pub ignored: Vec<String>,
}

/// Display name for a protocol / scheme / Clash type.
pub fn proto_label(t: &str) -> String {
    match t.to_ascii_lowercase().as_str() {
        "vless" => "VLESS".into(),
        "vmess" => "VMess".into(),
        "trojan" => "Trojan".into(),
        "ss" | "shadowsocks" => "SS".into(),
        "hysteria2" | "hy2" => "Hysteria2".into(),
        "tuic" => "TUIC".into(),
        "anytls" => "AnyTLS".into(),
        "wireguard" | "wg" => "WireGuard".into(),
        "ssr" => "SSR".into(),
        "hysteria" => "Hysteria".into(),
        "snell" => "Snell".into(),
        "socks5" | "socks" => "SOCKS".into(),
        "http" | "https" => "HTTP".into(),
        _ => "未知".into(),
    }
}

/// `subscription-userinfo` header: `upload=…; download=…; total=…; expire=<unix>`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UserInfo {
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<u64>,
}

impl UserInfo {
    pub fn parse(h: &str) -> Option<UserInfo> {
        let mut u = UserInfo::default();
        for part in h.split(';') {
            let Some((k, v)) = part.split_once('=') else { continue };
            // some providers send floats ("1.2e9"); accept them, truncating
            let n = v
                .trim()
                .parse::<u64>()
                .ok()
                .or_else(|| v.trim().parse::<f64>().ok().filter(|f| *f >= 0.0).map(|f| f as u64));
            match k.trim().to_ascii_lowercase().as_str() {
                "upload" => u.upload = n,
                "download" => u.download = n,
                "total" => u.total = n,
                "expire" => u.expire = n.filter(|e| *e > 0),
                _ => {}
            }
        }
        (u != UserInfo::default()).then_some(u)
    }
}

#[derive(Debug, Clone)]
pub struct Fetched {
    pub body: String,
    pub userinfo: Option<UserInfo>,
}

fn resolve_https_redirect(current: &Url, location: &str) -> Result<Url> {
    let next = current
        .join(location.trim())
        .map_err(|_| Error::Invalid("redirect URL is malformed".into()))?;
    if next.scheme() != "https" {
        return Err(Error::Invalid("redirect target must use https".into()));
    }
    Ok(next)
}

/// 通过 HTTPS（可选本地代理）拉取订阅，手动跟踪有限次数的 HTTPS 重定向并拒绝协议降级。
pub fn fetch_with_proxy(url: &Secret, proxy_url: Option<&str>) -> Result<Fetched> {
    let mut current = Url::parse(url.expose()).map_err(|_| Error::Invalid("subscription URL is malformed".into()))?;
    if current.scheme() != "https" {
        return Err(Error::Invalid("subscription URL must use https".into()));
    }
    let mut builder = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(20))
        .user_agent(concat!("ofVPN/", env!("CARGO_PKG_VERSION")))
        .redirects(0);
    if let Some(p) = proxy_url {
        let proxy = ureq::Proxy::new(p).map_err(|e| Error::Invalid(format!("proxy URL is malformed: {e}")))?;
        builder = builder.proxy(proxy);
    }
    let agent = builder.build();

    let mut resp = None;
    for hop in 0..=5 {
        let r = agent.get(current.as_str()).call().map_err(redact_ureq)?;
        if matches!(r.status(), 301 | 302 | 303 | 307 | 308) {
            if hop == 5 {
                return Err(Error::Http("too many redirects".into()));
            }
            let loc = r
                .header("location")
                .ok_or_else(|| Error::Http(format!("server returned HTTP {}", r.status())))?;
            current = resolve_https_redirect(&current, loc)?;
            continue;
        }
        resp = Some(r);
        break;
    }
    let resp = resp.ok_or_else(|| Error::Http("too many redirects".into()))?;
    let userinfo = resp.header("subscription-userinfo").and_then(UserInfo::parse);
    // Read one byte past the limit: `take(MAX).read_to_string` returns EOF at the cap, so an
    // oversized subscription used to look like a complete one. A half body parses "fine" and the
    // client caches it, which permanently replaces good nodes with a truncated list.
    let mut raw = Vec::new();
    resp.into_reader().take(MAX_SUB_BYTES + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_SUB_BYTES {
        return Err(Error::Invalid(format!(
            "subscription is larger than {} KB",
            MAX_SUB_BYTES / 1024
        )));
    }
    let body = decode_text(raw).ok_or_else(|| Error::Invalid("subscription is not UTF-8 or BOM-marked UTF-16".into()))?;
    Ok(Fetched { body, userinfo })
}

/// Fetches a subscription over HTTPS. The URL is a secret (contains the device token) and is
/// never included in errors or logs.
pub fn fetch(url: &Secret) -> Result<Fetched> {
    fetch_with_proxy(url, None)
}

/// Map a ureq error to a message that never contains the request URL.
/// A 403 that carries a `cf-ray` header is marked so it can be told apart from a bad token.
pub(crate) fn redact_ureq(e: ureq::Error) -> Error {
    match e {
        ureq::Error::Status(code, resp) => {
            let cf = resp.header("cf-ray").map(|v| !v.trim().is_empty()).unwrap_or(false);
            Error::Http(http_status_detail(code, cf))
        }
        ureq::Error::Transport(t) => Error::Http(format!("transport error ({:?})", t.kind())),
    }
}

pub(crate) fn http_status_detail(code: u16, cf_ray: bool) -> String {
    if code == 403 && cf_ray {
        "server returned HTTP 403 cf-ray".into()
    } else {
        format!("server returned HTTP {code}")
    }
}

/// Decode UTF-8, or UTF-16 when its byte order is explicitly marked. Never replace invalid code
/// units: a subscription can contain credentials that must reach the core unchanged.
fn decode_text(bytes: Vec<u8>) -> Option<String> {
    let read_unit: fn([u8; 2]) -> u16 = match bytes.as_slice() {
        [0xff, 0xfe, ..] => u16::from_le_bytes,
        [0xfe, 0xff, ..] => u16::from_be_bytes,
        _ => {
            let mut text = String::from_utf8(bytes).ok()?;
            if text.starts_with('\u{feff}') {
                text.drain(..'\u{feff}'.len_utf8());
            }
            return Some(text);
        }
    };
    let payload = &bytes[2..];
    if payload.len() % 2 == 1 {
        return None;
    }
    let units: Vec<u16> = (0..payload.len())
        .step_by(2)
        .map(|offset| read_unit([payload[offset], payload[offset + 1]]))
        .collect();
    String::from_utf16(&units).ok()
}

fn link_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.trim_start_matches('\u{feff}').lines().enumerate().filter_map(|(index, line)| {
        let line = line.trim();
        (!line.is_empty() && !line.starts_with('#')).then_some((index + 1, line))
    })
}

fn decode_link_text(body: &str) -> Result<Cow<'_, str>> {
    if link_lines(body).any(|(_, line)| line.contains("://")) {
        return Ok(Cow::Borrowed(body));
    }

    let bytes = crate::links::b64_any(&link_lines(body).map(|(_, line)| line).collect::<String>())
        .ok_or_else(|| Error::Parse("subscription is neither base64 nor plain links".into()))?;
    decode_text(bytes)
        .map(Cow::Owned)
        .ok_or_else(|| Error::Parse("decoded subscription is not UTF-8 or BOM-marked UTF-16".into()))
}

/// Decodes the subscription body into individual link lines.
pub fn decode_body(body: &str) -> Result<Vec<String>> {
    Ok(link_lines(&decode_link_text(body)?).map(|(_, line)| line.to_owned()).collect())
}

/// Detected subscription format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// base64 or plain share links
    Links,
    /// Clash / mihomo YAML (`proxies:` only)
    Clash,
}

pub fn detect_format(body: &str) -> Format {
    let t = body.trim_start().trim_start_matches('\u{feff}');
    if crate::clash_yaml::looks_like_clash(t) {
        Format::Clash
    } else {
        Format::Links
    }
}

/// Parses any supported subscription body: share links (base64 or plain; our own `fmt=ofvpn`
/// output is the same link list) or Clash/mihomo YAML.
/// sing-box JSON subscriptions are intentionally NOT supported.
pub fn parse_any(body: &str) -> Result<(Format, ParseReport)> {
    if let Some(report) = parse_clash_subscription(body) {
        return report;
    }
    let text = decode_link_text(body)?;
    if let Cow::Owned(decoded) = &text {
        if let Some(report) = parse_clash_subscription(decoded) {
            return report;
        }
        if link_lines(decoded).next().is_some() && !link_lines(decoded).any(|(_, line)| line.contains("://")) {
            return Err(Error::Parse("decoded subscription is not a share-link list or Clash YAML".into()));
        }
    }
    Ok((Format::Links, parse_decoded_links(&text)))
}

fn parse_clash_subscription(body: &str) -> Option<Result<(Format, ParseReport)>> {
    let t = body.trim_start().trim_start_matches('\u{feff}');
    crate::clash_yaml::parse_if_clash(t).map(|report| {
        let mut report = report?;
        dedupe_names(&mut report.nodes);
        Ok((Format::Clash, report))
    })
}

/// Parses a share-link subscription body. Never fails for individual bad lines.
pub fn parse_subscription(body: &str) -> Result<ParseReport> {
    let text = decode_link_text(body)?;
    Ok(parse_decoded_links(&text))
}

fn parse_decoded_links(text: &str) -> ParseReport {
    let mut report = ParseReport::default();
    for (index, line) in link_lines(text) {
        match parse_link(line) {
            Ok(node) => report.nodes.push(node),
            Err(e) => {
                report.warnings.push(format!("line {index}: skipped: {e}"));
                let scheme = line.split_once("://").map(|(scheme, _)| scheme).unwrap_or_default();
                report.skipped.push(skipped_label(scheme, &e));
            }
        }
    }
    dedupe_names(&mut report.nodes);
    report
}

/// Ensures every node name is unique (sing-box tags must be unique).
pub fn dedupe_names(nodes: &mut [Node]) {
    let mut used: HashSet<String> = HashSet::new();
    // Where the next free suffix for a base name is. A subscription with N identical names used to
    // restart the probe at 2 for every one of them (O(N²): 40 000 same-named nodes — which a 2 MB
    // list can carry — meant ~800 M format/compare steps and a frozen UI).
    let mut next: HashMap<String, u32> = HashMap::new();
    for n in nodes.iter_mut() {
        if n.name.trim().is_empty() {
            n.name = format!("{}:{}", n.server, n.port);
        }
        if used.contains(&n.name) {
            // A subscription may already contain the "A (2)" form, so counting occurrences of the
            // original name is not enough: probe until the candidate is free. Two nodes with the
            // same tag made the generator drop one of them (only a warning), so the UI listed a
            // node that could never be used.
            let base = strip_counter(&n.name).to_string();
            let mut k = next.get(&base).copied().unwrap_or(2);
            let cand = loop {
                let c = format!("{base} ({k})");
                k += 1;
                if !used.contains(&c) {
                    break c;
                }
            };
            next.insert(base, k);
            n.name = cand;
        }
        used.insert(n.name.clone());
    }
}

#[cfg(test)]
mod dedupe_tests {
    use super::*;

    fn node(name: &str) -> Node {
        Node {
            name: name.into(),
            server: "a.example.com".into(),
            port: 443,
            kind: NodeKind::Trojan {
                password: "p".into(),
                tls: crate::node::Tls::default(),
                transport: crate::node::Transport::Tcp,
            },
            source: String::new(),
        }
    }

    #[test]
    fn identical_names_are_numbered_and_stay_unique() {
        // 20 000 nodes with the same tag: the old probe restarted at 2 for each of them (O(N²) —
        // seconds of frozen UI). It must also keep working when the input already has "(2)" forms.
        let mut nodes: Vec<Node> = (0..20_000).map(|_| node("东京")).collect();
        nodes.push(node("东京 (2)"));
        nodes.push(node("   "));
        let t = std::time::Instant::now();
        dedupe_names(&mut nodes);
        assert!(t.elapsed() < std::time::Duration::from_secs(2), "took {:?}", t.elapsed());
        let names: HashSet<&str> = nodes.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names.len(), nodes.len(), "every tag must be unique");
        assert!(nodes.iter().all(|n| !n.name.trim().is_empty()));
        assert_eq!(nodes[0].name, "东京", "the first one keeps its name");
        assert_eq!(nodes[1].name, "东京 (2)");
        assert_eq!(nodes[2].name, "东京 (3)", "the pre-existing (2) is respected");
    }
}

/// `A (2)` → `A`; anything else is returned unchanged (only a trailing ` (<digits>)` counts).
fn strip_counter(name: &str) -> &str {
    if let Some((head, tail)) = name.rsplit_once(" (") {
        if let Some(num) = tail.strip_suffix(')') {
            if !head.is_empty() && !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                return head;
            }
        }
    }
    name
}

pub fn parse_link(link: &str) -> Result<Node> {
    let (scheme, _) = link.split_once("://").ok_or_else(|| Error::Parse("not a link".into()))?;
    let scheme = scheme.to_ascii_lowercase();
    let mut node = match scheme.as_str() {
        "vless" => parse_vless(link),
        "hysteria2" | "hy2" => parse_hysteria2(link),
        "vmess" => crate::links::parse_vmess(link),
        "trojan" => crate::links::parse_trojan(link),
        "ss" => crate::links::parse_ss(link),
        "tuic" => crate::links::parse_tuic(link),
        "anytls" => crate::links::parse_anytls(link),
        "hysteria" => crate::links::parse_hysteria(link),
        "" => Err(Error::Parse("not a link".into())),
        _ => Err(Error::Unsupported("link scheme".into())),
    }?;
    normalize(&mut node)?;
    Ok(node)
}

pub(crate) fn alpn_of(q: &HashMap<String, String>) -> Vec<String> {
    non_empty(q, "alpn")
        .map(|a| a.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default()
}

/// `allowInsecure=1`, `insecure=1`, `allow_insecure=1` (any of the common spellings).
pub(crate) fn insecure_flag(q: &HashMap<String, String>) -> bool {
    ["allowInsecure", "insecure", "allow_insecure", "skip-cert-verify"]
        .iter()
        .any(|k| q.get(*k).map(|v| v == "1" || v.eq_ignore_ascii_case("true")).unwrap_or(false))
}

pub(crate) struct Common {
    pub user: String,
    pub password: Option<String>,
    pub server: String,
    pub port: u16,
    pub name: String,
    pub q: HashMap<String, String>,
}

pub(crate) fn decode(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

pub(crate) fn common(link: &str) -> Result<Common> {
    with_user(link_parts(link, None)?)
}

/// Like [`common`], for schemes whose port may be left out.
pub(crate) fn common_or_port(link: &str, default_port: u16) -> Result<Common> {
    with_user(link_parts(link, Some(default_port))?)
}

fn with_user(c: Common) -> Result<Common> {
    if c.user.is_empty() {
        return Err(Error::Parse("missing user id / password".into()));
    }
    Ok(c)
}

pub(crate) fn link_parts(link: &str, default_port: Option<u16>) -> Result<Common> {
    let u = Url::parse(link).map_err(|e| Error::Parse(format!("bad URL ({e})")))?;
    let host = u.host_str().ok_or_else(|| Error::Parse("missing host".into()))?;
    let server = host.trim_start_matches('[').trim_end_matches(']').to_string();
    let port = u.port().or(default_port).ok_or_else(|| Error::Parse("missing port".into()))?;
    let user = decode(u.username());
    let q = u.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    let name = u.fragment().map(decode).unwrap_or_default().trim().to_string();
    Ok(Common { user, password: u.password().map(decode), server, port, name, q })
}

/// `host:443,20000-30000` is valid Hysteria syntax but not a valid URL. Returns the link with the
/// first port only, plus the whole port list.
pub(crate) fn split_multi_port(link: &str) -> (Cow<'_, str>, Option<String>) {
    let start = link.find("://").map_or(0, |i| i + 3);
    let end = link[start..].find(['/', '?', '#']).map_or(link.len(), |i| start + i);
    let host = link[start..end].rfind('@').map_or(start, |i| start + i + 1);
    let Some(colon) = link[host..end].rfind(':').map(|i| host + i) else { return (Cow::Borrowed(link), None) };
    let ports = &link[colon + 1..end];
    let is_list = ports.contains([',', '-']) && ports.bytes().all(|b| b.is_ascii_digit() || matches!(b, b',' | b'-'));
    if !is_list {
        return (Cow::Borrowed(link), None);
    }
    let first = ports.split([',', '-']).next().unwrap_or_default();
    (Cow::Owned(format!("{}:{first}{}", &link[..colon], &link[end..])), Some(ports.to_string()))
}

/// Port hopping of a Hysteria link: `mport`, else the ports written after the host.
pub(crate) fn hop_params(q: &HashMap<String, String>, authority: Option<String>) -> Result<(Vec<String>, Option<String>)> {
    let Some(ports) = non_empty(q, "mport").or(authority) else { return Ok((Vec::new(), None)) };
    let interval = non_empty(q, "hop_interval").or_else(|| non_empty(q, "hopInterval")).or_else(|| non_empty(q, "hop-interval"));
    hop_settings(&ports, interval)
}

pub(crate) fn hop_settings(ports: &str, interval: Option<String>) -> Result<(Vec<String>, Option<String>)> {
    let interval = match interval {
        Some(v) => parse_hy2_hop_interval(&v)?,
        None => "30s".into(),
    };
    Ok((parse_hy2_server_ports(ports)?, Some(interval)))
}

pub(crate) fn non_empty(q: &HashMap<String, String>, k: &str) -> Option<String> {
    q.get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

/// Some subscription exporters write an explicit "none" for the optional flow.
pub(crate) fn vless_flow(raw: Option<String>) -> Result<Option<String>> {
    match raw.as_deref() {
        None | Some("" | "none") => Ok(None),
        Some("xtls-rprx-vision") => Ok(raw),
        Some(_) => Err(Error::Unsupported("VLESS flow".into())),
    }
}

const VLESS_ENCRYPTION_UNSUPPORTED: &str = "VLESS Encryption is not supported by this core";

pub(crate) const XHTTP_UNSUPPORTED: &str = "XHTTP transport is not supported by this core";
pub(crate) const SHADOW_TLS_UNSUPPORTED: &str = "ShadowTLS";
pub(crate) const CERT_PIN_UNSUPPORTED: &str = "certificate pinning is not supported by this core";

/// Names the feature when the protocol alone would not explain why an entry was skipped.
pub(crate) fn skipped_label(protocol: &str, error: &Error) -> String {
    let proto = proto_label(protocol);
    match error {
        Error::Unsupported(reason) => match reason.as_str() {
            VLESS_ENCRYPTION_UNSUPPORTED => "VLESS Encryption".into(),
            XHTTP_UNSUPPORTED => format!("{proto} XHTTP"),
            SHADOW_TLS_UNSUPPORTED => format!("{proto} ShadowTLS"),
            CERT_PIN_UNSUPPORTED => format!("{proto} 证书指纹"),
            _ => proto,
        },
        _ => proto,
    }
}

/// No available VLESS outbound option represents Xray VLESS Encryption. Do not
/// silently drop authentication material or put it into diagnostic warnings.
pub(crate) fn validate_vless_encryption(raw: Option<&str>) -> Result<()> {
    match raw {
        None | Some("" | "none") => Ok(()),
        Some(_) => Err(Error::Unsupported(VLESS_ENCRYPTION_UNSUPPORTED.into())),
    }
}

fn parse_vless(link: &str) -> Result<Node> {
    let c = common(link)?;
    let q = &c.q;
    validate_vless_encryption(non_empty(q, "encryption").as_deref())?;
    let flow = vless_flow(non_empty(q, "flow"))?;
    let fp = non_empty(q, "fp");
    let sni = non_empty(q, "sni").or_else(|| non_empty(q, "peer"));
    // A missing `security` means none (VLESS default). Such a node is plaintext and therefore
    // insecure (`Node::insecure_reason`): skipped by default, never in `auto`.
    let security = match non_empty(q, "security").as_deref().unwrap_or("none") {
        "reality" => VlessSecurity::Reality {
            sni: sni.ok_or_else(|| Error::Parse("reality requires sni".into()))?,
            public_key: non_empty(q, "pbk").ok_or_else(|| Error::Parse("reality requires pbk".into()))?,
            short_id: {
                let sid = non_empty(q, "sid").unwrap_or_default();
                if sid.len() > 16 || !sid.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err(Error::Parse("reality sid must be 0-16 hex chars".into()));
                }
                sid
            },
            fingerprint: fp.unwrap_or_else(|| "chrome".into()),
        },
        "tls" => {
            crate::links::reject_certificate_pin(q)?;
            VlessSecurity::Tls { sni, fingerprint: fp, alpn: alpn_of(q), insecure: insecure_flag(q) }
        }
        "none" => VlessSecurity::None,
        _ => return Err(Error::Unsupported("VLESS security".into())),
    };
    let transport = crate::links::q_transport(q)?;
    if matches!(security, VlessSecurity::Reality { .. })
        && !matches!(transport, Transport::Tcp | Transport::Grpc { .. })
    {
        return Err(Error::Unsupported("reality over this transport".into()));
    }
    if flow.is_some() && !matches!(transport, Transport::Tcp) {
        return Err(Error::Unsupported("xtls-rprx-vision requires tcp".into()));
    }
    validate_uuid(&c.user)?;
    validate_direct_port(c.port)?;
    Ok(Node {
        name: c.name,
        server: c.server,
        port: c.port,
        kind: NodeKind::Vless { uuid: c.user, flow, security, transport },
        source: String::new(),
    })
}

/// "/ws?ed=2048" → ("/ws", Some(2048))
pub(crate) fn split_early_data(path: &str) -> (String, Option<u32>) {
    if let Some((p, qs)) = path.split_once('?') {
        let mut ed = None;
        let mut rest = Vec::new();
        for kv in qs.split('&') {
            match kv.split_once('=') {
                Some(("ed", v)) => ed = v.parse().ok(),
                _ if kv.is_empty() => {}
                _ => rest.push(kv),
            }
        }
        let p = if rest.is_empty() { p.to_string() } else { format!("{p}?{}", rest.join("&")) };
        (p, ed)
    } else {
        (path.to_string(), None)
    }
}

pub(crate) fn validate_direct_port(port: u16) -> Result<()> {
    if port == 0 {
        return Err(Error::Parse("server port must be greater than zero".into()));
    }
    Ok(())
}

pub(crate) fn validate_uuid(s: &str) -> Result<()> {
    let ok = s.len() == 36
        && s.chars()
            .enumerate()
            .all(|(i, c)| if [8, 13, 18, 23].contains(&i) { c == '-' } else { c.is_ascii_hexdigit() });
    if ok {
        Ok(())
    } else {
        Err(Error::Parse("vless id is not a UUID".into()))
    }
}

fn parse_hysteria2(link: &str) -> Result<Node> {
    let (link, authority_ports) = split_multi_port(link);
    let c = common_or_port(&link, 443)?;
    let q = &c.q;
    let password = match &c.password {
        Some(p) => format!("{}:{}", c.user, p),
        None => c.user.clone(),
    };
    let obfs_password = match non_empty(q, "obfs").as_deref() {
        None => None,
        Some("salamander") => Some(
            non_empty(q, "obfs-password").ok_or_else(|| Error::Parse("salamander requires obfs-password".into()))?,
        ),
        Some(_) => return Err(Error::Unsupported("hysteria2 obfs".into())),
    };
    // Prefer pinPubSha256 (SPKI pin → certificate_public_key_sha256, sing-box 1.13+)
    // over pinSHA256 (full-cert pin → certificate_sha256, 1.15+). Never insecure when pinned.
    let public_key_sha256 = match non_empty(q, "pinPubSha256") {
        Some(pin) => Some(parse_pin_pub_sha256(&pin)?),
        None => None,
    };
    let certificate_sha256 = if public_key_sha256.is_some() {
        None
    } else {
        match non_empty(q, "pinSHA256") {
            Some(pin) => Some(pin_to_certificate_sha256(&pin)?),
            None => None,
        }
    };
    let pinned = public_key_sha256.is_some() || certificate_sha256.is_some();
    let default_up_mbps = non_empty(q, "upmbps").or_else(|| non_empty(q, "up")).and_then(|v| parse_hy2_mbps(&v));
    let default_down_mbps = non_empty(q, "downmbps").or_else(|| non_empty(q, "down")).and_then(|v| parse_hy2_mbps(&v));
    let (server_ports, hop_interval) = hop_params(q, authority_ports)?;
    if server_ports.is_empty() {
        validate_direct_port(c.port)?;
    }
    Ok(Node {
        name: c.name,
        server: c.server,
        port: c.port,
        kind: NodeKind::Hysteria2 {
            password,
            sni: non_empty(q, "sni"),
            certificate_sha256,
            public_key_sha256,
            obfs_password,
            insecure: if pinned { false } else { insecure_flag(q) },
            default_up_mbps,
            default_down_mbps,
            server_ports,
            hop_interval,
        },
        source: String::new(),
    })
}

/// 解析 Hysteria2 带宽字符串（如 `"50"`、`"50 Mbps"`、`"200mb/s"`），返回 1..=100_000 范围的 Mbps 整数。
pub(crate) fn parse_hy2_mbps(raw: &str) -> Option<u32> {
    let mut s = raw.trim().to_ascii_lowercase();
    for suffix in ["mbps", "mb/s", "m"] {
        if let Some(rest) = s.strip_suffix(suffix) {
            s = rest.trim().to_string();
            break;
        }
    }
    let n: u32 = s.parse().ok()?;
    (1..=100_000).contains(&n).then_some(n)
}

/// 解析并规范化 Hysteria2 端口跳跃列表（如 `"20000-50000"` 或 `"20000-30000,40000:50000"` → `["20000:50000"]`）。
pub(crate) fn parse_hy2_server_ports(raw: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for seg in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (a_str, b_str) = if let Some((a, b)) = seg.split_once('-').or_else(|| seg.split_once(':')) {
            (a.trim(), b.trim())
        } else {
            (seg, seg)
        };
        let a: u16 = a_str.parse().map_err(|_| Error::Parse("hysteria2 server_ports invalid".into()))?;
        let b: u16 = b_str.parse().map_err(|_| Error::Parse("hysteria2 server_ports invalid".into()))?;
        if a == 0 || b == 0 || a > b {
            return Err(Error::Parse("hysteria2 server_ports range out of bounds".into()));
        }
        out.push(format!("{a}:{b}"));
    }
    if out.is_empty() {
        return Err(Error::Parse("hysteria2 server_ports empty".into()));
    }
    Ok(out)
}

/// 解析并规范化端口跳跃间隔（纯数字按秒；`"15-30"` 这样的随机范围取下限）。
pub(crate) fn parse_hy2_hop_interval(raw: &str) -> Result<String> {
    let invalid = || Error::Parse("hysteria2 hop_interval invalid".into());
    let t = raw.trim().to_ascii_lowercase();
    let t = t.split('-').next().unwrap_or_default().trim();
    let digits = t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len());
    let (num, unit) = (t[..digits].parse::<u64>().map_err(|_| invalid())?, t[digits..].trim());
    let (unit, max) = match unit {
        "" | "s" => ("s", 86_400),
        "ms" => ("ms", 86_400_000),
        "m" => ("m", 1_440),
        "h" => ("h", 24),
        _ => return Err(invalid()),
    };
    // The core refuses the whole configuration for a duration it cannot represent.
    if num == 0 || num > max {
        return Err(invalid());
    }
    Ok(format!("{num}{unit}"))
}

/// Standard base64 SHA-256 of the server SPKI DER (exactly 44 characters, 32 decoded
/// bytes). Maps to sing-box `tls.certificate_public_key_sha256`. The error never
/// includes the pin or any link credential.
pub fn parse_pin_pub_sha256(pin: &str) -> Result<String> {
    let pin = pin.trim();
    let ok_alphabet = pin.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
    let bytes = STANDARD.decode(pin).ok();
    if pin.len() != 44 || !ok_alphabet || bytes.as_ref().map(|b| b.len()) != Some(32) {
        return Err(Error::Parse("pinPubSha256 must be 44-char standard base64 of 32 bytes".into()));
    }
    Ok(pin.to_string())
}

/// Converts a Hysteria2 `pinSHA256` (hex SHA-256 of the DER certificate, optionally
/// colon/space separated) into sing-box `tls.certificate_sha256` format (standard base64 of the
/// 32 raw bytes — see sing-box docs: `openssl dgst -sha256 -binary | openssl enc -base64`).
pub fn pin_to_certificate_sha256(pin: &str) -> Result<String> {
    let hexstr: String = pin.chars().filter(|c| !matches!(c, ':' | ' ' | '-')).collect();
    let bytes = hex::decode(&hexstr).map_err(|_| Error::Parse("pinSHA256 is not hex".into()))?;
    if bytes.len() != 32 {
        return Err(Error::Parse(format!("pinSHA256 must be 32 bytes, got {}", bytes.len())));
    }
    Ok(STANDARD.encode(bytes))
}

#[cfg(test)]
mod userinfo_tests {
    use super::UserInfo;
    #[test]
    fn parse() {
        let u = UserInfo::parse("upload=100; download=2000; total=10737418240; expire=1893456000").unwrap();
        assert_eq!(u.total, Some(10737418240));
        assert_eq!(u.expire, Some(1893456000));
        assert_eq!(UserInfo::parse("upload=1;expire=0").unwrap().expire, None);
        assert!(UserInfo::parse("garbage").is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_unicode_exports_in_base64_or_plain_text() {
        use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

        let link = "trojan://demo@192.0.2.1:443#演示🛩";
        let body = format!("# Subscription export https://example.invalid\n{link}\n");
        let mut utf8_bom = vec![0xef, 0xbb, 0xbf];
        utf8_bom.extend_from_slice(body.as_bytes());
        let mut utf16_le = vec![0xff, 0xfe];
        let mut utf16_be = vec![0xfe, 0xff];
        for unit in body.encode_utf16() {
            utf16_le.extend(unit.to_le_bytes());
            utf16_be.extend(unit.to_be_bytes());
        }

        for bytes in [body.as_bytes(), &utf8_bom, &utf16_le, &utf16_be] {
            let fetched = decode_text(bytes.to_vec()).unwrap();
            assert_eq!(decode_body(&fetched).unwrap(), [link]);
            for alphabet in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
                let encoded = format!("# Export https://example.invalid\n{}\n", alphabet.encode(bytes));
                let (_, report) = parse_any(&encoded).unwrap();
                assert_eq!(report.nodes[0].name, "演示🛩");
                assert!(report.warnings.is_empty() && report.skipped.is_empty());
            }
        }

        for invalid in [vec![0x80], vec![0xff, 0xfe, 0x61], vec![0xfe, 0xff, 0xd8, 0x00]] {
            assert!(decode_text(invalid.clone()).is_none());
            let error = decode_body(&STANDARD.encode(invalid)).unwrap_err().to_string();
            assert!(error.contains("decoded subscription is not UTF-8 or BOM-marked UTF-16"));
        }
    }

    #[test]
    fn identifies_clash_after_one_base64_decode() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let yaml = "\
\u{feff}---
'proxies':
  - {type: trojan, name: Demo, server: 192.0.2.1, port: 443, password: ' demo '}
dns: {nameserver: [https://example.invalid/dns]}
script: {code: ignored}
rules: [MATCH]
";
        for encoded in [STANDARD.encode(yaml), URL_SAFE_NO_PAD.encode(yaml)] {
            let (format, report) = parse_any(&encoded).unwrap();
            assert_eq!(format, Format::Clash);
            assert_eq!(report.nodes.len(), 1);
            assert_eq!(report.ignored, ["rules", "dns", "script"]);
            assert!(matches!(&report.nodes[0].kind, NodeKind::Trojan { password, .. } if password == " demo "));
            let double_encoded = STANDARD.encode(encoded);
            assert!(parse_any(&double_encoded).unwrap_err().to_string().contains("decoded subscription is not"));
        }
        let malformed = STANDARD.encode("proxies: [");
        assert!(parse_any(&malformed).unwrap_err().to_string().contains("invalid Clash YAML"));
    }

    #[test]
    fn rejects_zero_ports_in_share_links_without_discarding_valid_nodes() {
        let vmess = serde_json::json!({
            "add": "192.0.2.3",
            "port": 0,
            "id": "11111111-2222-4333-8444-555555555555"
        });
        let ss = STANDARD.encode("aes-128-gcm:demo");
        let body = format!(
            "trojan://demo@192.0.2.1:443#Works\n\
            trojan://demo@192.0.2.2:0#Zero\n\
            vmess://{}\n\
            ss://{ss}@192.0.2.4:0\n\
            hy2://demo@192.0.2.5:0?mport=20000-30000#Hopping",
            STANDARD.encode(vmess.to_string()),
        );
        let (_, report) = parse_any(&body).unwrap();
        assert_eq!(report.nodes.iter().map(|node| node.name.as_str()).collect::<Vec<_>>(), ["Works", "Hopping"]);
        assert_eq!(report.skipped, ["Trojan", "VMess", "SS"]);
        assert!(report.warnings.iter().all(|notice| notice.contains("port must be greater than zero")));
    }

    #[test]
    fn reports_bad_link_rows_without_using_their_contents() {
        let body = "\
# A subscription note

trojan://demo@192.0.2.1:443#Working
ssr://synthetic-private-marker
synthetic-private-marker
trojan://demo@192.0.2.2:443?security=synthetic-private-marker
";
        let report = parse_subscription(body).unwrap();
        assert_eq!(report.nodes.len(), 1);
        assert_eq!(report.skipped, ["SSR", "未知", "Trojan"]);
        assert_eq!(report.warnings.len(), 3);
        assert!(report.warnings[0].starts_with("line 4:"));
        assert!(report.warnings.iter().all(|notice| !notice.contains("synthetic-private-marker")));
    }

    #[test]
    fn early_data_split() {
        assert_eq!(split_early_data("/ws?ed=2048"), ("/ws".into(), Some(2048)));
        assert_eq!(split_early_data("/ws"), ("/ws".into(), None));
        assert_eq!(split_early_data("/a?x=1&ed=10"), ("/a?x=1".into(), Some(10)));
    }

    #[test]
    fn pin_conversion() {
        // SHA-256("") = e3b0c442...b855 ; base64 = 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=
        let hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let b64 = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
        assert_eq!(pin_to_certificate_sha256(hex).unwrap(), b64);
        let colon: Vec<String> =
            hex.as_bytes().chunks(2).map(|c| String::from_utf8(c.to_vec()).unwrap().to_uppercase()).collect();
        assert_eq!(pin_to_certificate_sha256(&colon.join(":")).unwrap(), b64);
        assert!(pin_to_certificate_sha256("abcd").is_err());
        assert!(pin_to_certificate_sha256("zz").is_err());
    }

    #[test]
    fn hy2_pin_pub_sha256_preferred_over_pin_sha256() {
        let pk = "+/8HBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
        let enc = percent_encoding::utf8_percent_encode(pk, percent_encoding::NON_ALPHANUMERIC);
        let hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let n = parse_link(&format!(
            "hysteria2://fakepw@hy2.example.com:443?sni=www.example.com&pinSHA256={hex}&pinPubSha256={enc}&insecure=1#H"
        ))
        .unwrap();
        assert_eq!(n.name, "H");
        match &n.kind {
            NodeKind::Hysteria2 { public_key_sha256, certificate_sha256, insecure, .. } => {
                assert_eq!(public_key_sha256.as_deref(), Some(pk));
                assert!(certificate_sha256.is_none(), "pinPubSha256 must win over pinSHA256");
                assert!(!*insecure, "pinned hy2 must never be insecure");
            }
            k => panic!("{k:?}"),
        }
        // Without pinPubSha256, pinSHA256 still maps to certificate_sha256.
        let n = parse_link(&format!("hysteria2://fakepw@hy2.example.com:443?pinSHA256={hex}#H")).unwrap();
        match &n.kind {
            NodeKind::Hysteria2 { public_key_sha256, certificate_sha256, .. } => {
                assert!(public_key_sha256.is_none());
                assert_eq!(certificate_sha256.as_deref(), Some("47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="));
            }
            k => panic!("{k:?}"),
        }
        // Invalid pinPubSha256 is a parse error; the message must not leak the password.
        let err = parse_link("hysteria2://fakepw@hy2.example.com:443?pinPubSha256=zz#H").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("pinPubSha256"), "{msg}");
        assert!(!msg.contains("fakepw"), "{msg}");
        assert!(parse_pin_pub_sha256(&pk.replace('+', "-").replace('/', "_")).is_err());
        assert!(parse_pin_pub_sha256(pk).is_ok());
        assert!(parse_pin_pub_sha256("AAAA").is_err());
    }

    /// A subscription can already contain the `A (2)` form. Counting occurrences of the original
    /// name used to produce two `A (2)` tags, and the generator silently dropped one of them.
    #[test]
    fn duplicate_names_probe_past_an_existing_suffix() {
        let node = |name: &str| Node {
            name: name.into(),
            server: "203.0.113.7".into(),
            port: 443,
            kind: NodeKind::Shadowsocks { method: "aes-128-gcm".into(), password: "pw".into(), plugin: None },
            source: String::new(),
        };
        let mut nodes = vec![node("A"), node("A"), node("A (2)")];
        dedupe_names(&mut nodes);
        let names: Vec<&str> = nodes.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, vec!["A", "A (2)", "A (3)"]);
    }

    #[test]
    fn counter_suffix_is_only_stripped_when_it_is_one() {
        assert_eq!(strip_counter("A (2)"), "A");
        assert_eq!(strip_counter("A (x)"), "A (x)");
        assert_eq!(strip_counter("A (2) B"), "A (2) B");
        assert_eq!(strip_counter("(2)"), "(2)");
        assert_eq!(strip_counter("A"), "A");
    }

    #[test]
    fn redirect_helper_rejects_downgrade_and_allows_https() {
        let base = Url::parse("https://sub.example.com/api/v1?token=secret").unwrap();
        let rel = resolve_https_redirect(&base, "/api/v2/sub?t=1").unwrap();
        assert_eq!(rel.as_str(), "https://sub.example.com/api/v2/sub?t=1");
        let abs = resolve_https_redirect(&base, "https://cdn.example.com/sub").unwrap();
        assert_eq!(abs.as_str(), "https://cdn.example.com/sub");
        assert!(resolve_https_redirect(&base, "http://sub.example.com/insecure").is_err());
        assert!(resolve_https_redirect(&base, "file:///etc/passwd").is_err());
    }

    #[test]
    fn hysteria2_parses_port_hopping_and_default_bandwidth() {
        let n = parse_link(
            "hysteria2://pw@hop.example.com:443?sni=hop.example.com&mport=20000-30000,40000-50000&hop_interval=45&upmbps=50&downmbps=200#Hop",
        )
        .unwrap();
        match &n.kind {
            NodeKind::Hysteria2 {
                default_up_mbps,
                default_down_mbps,
                server_ports,
                hop_interval,
                ..
            } => {
                assert_eq!(*default_up_mbps, Some(50));
                assert_eq!(*default_down_mbps, Some(200));
                assert_eq!(server_ports, &vec!["20000:30000".to_string(), "40000:50000".to_string()]);
                assert_eq!(hop_interval.as_deref(), Some("45s"));
            }
            other => panic!("{other:?}"),
        }
        assert!(parse_link("hysteria2://pw@hop.example.com:443?mport=50000-20000#Bad").is_err());
        assert_eq!(parse_hy2_mbps(" 150 Mbps "), Some(150));
    }
}

#[cfg(test)]
mod explicit_vless_flow_tests {
    use super::*;

    #[test]
    fn vless_ws_tls_explicit_none_has_no_vision_flow() {
        let root = "vless://11111111-2222-4333-8444-555555555555@proxy.example.invalid:443";
        for suffix in ["", "&flow=none", "&flow="] {
            let n = parse_link(&format!("{root}?type=ws&security=tls&encryption=none&host=proxy.example.invalid{suffix}#Demo"))
                .unwrap();
            assert!(matches!(n.kind, NodeKind::Vless { flow: None, security: VlessSecurity::Tls { .. }, transport: Transport::Ws { .. }, .. }));
        }
        assert!(parse_link(&format!("{root}?type=ws&security=tls&flow=xtls-rprx-vision")).is_err());
        let report = parse_subscription(&format!("{root}?type=tcp&flow=xtls-rprx-vision&encryption=example-private-value")).unwrap();
        assert_eq!(report.skipped, ["VLESS Encryption"]);
        assert!(report.warnings[0].contains("VLESS Encryption"));
        assert!(!report.warnings[0].contains("private-value"));
    }
}

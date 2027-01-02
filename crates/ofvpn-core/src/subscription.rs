//! Subscription fetch + parse.
//!
//! Input: Shadowrocket-style base64 of newline-separated share links, or the same links as
//! plain text. Supported: `vless://` (REALITY / TLS; tcp / ws / grpc) and `hysteria2://` / `hy2://`.
//! Unsupported or malformed lines are skipped with a warning. Warnings never contain the raw
//! link (it carries credentials) — only the line number and, when parseable, the node name.

use crate::error::{Error, Result};
use crate::node::{Node, NodeKind, Transport, VlessSecurity};
use crate::rules::{PolicyGroup, RuleAction, RuleKind};
use crate::secrets::Secret;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use percent_encoding::percent_decode_str;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::time::Duration;
use url::Url;

const MAX_SUB_BYTES: u64 = 2 * 1024 * 1024;

/// A Clash GEOSITE rule mapped onto a curated category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedGeosite {
    /// Curated category id, or "cn".
    pub id: String,
    pub action: RuleAction,
    pub target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedRule {
    pub kind: RuleKind,
    pub value: String,
    pub action: RuleAction,
    /// Original Clash target name when `action == RuleAction::Proxy` (e.g. a proxy-group name).
    /// Resolved to an imported PolicyGroup ID during import when matched, else default proxy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct ParseReport {
    pub nodes: Vec<Node>,
    /// Clash groups using the unique tags in `nodes`. The client assigns subscription ownership.
    pub groups: Vec<PolicyGroup>,
    /// Original names of Clash groups with shortened display labels, by parser ID.
    pub full_group_names: HashMap<String, String>,
    /// Migratable Clash rules parsed from `rules:`. Never auto-applied; only imported when opted in.
    pub rules: Vec<ImportedRule>,
    /// Counts of skipped/unsupported Clash rule types (e.g. `("GEOSITE", 12)`, `("MATCH", 1)`).
    pub skipped_rules: Vec<(String, usize)>,
    /// Number of migratable Clash rules dropped because the per-import cap (`MAX_RULES`) was reached.
    pub truncated_rules: usize,
    /// Clash GEOSITE rules that map onto a curated category (or cn = 国内直连).
    pub geosite_categories: Vec<ImportedGeosite>,
    pub warnings: Vec<String>,
    /// Short label per skipped entry (protocol display name, e.g. "WireGuard", "SSR") for the UI.
    pub skipped: Vec<String>,
    /// Sections of a Clash document that were present and deliberately ignored
    /// ("rules", "dns", "script", "rule-providers", "proxy-providers", "hosts", "tun").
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
        "" => "未知".into(),
        o => o.to_string(),
    }
}

/// UI-facing skip label for a failed node entry. Distinguishes unsupported Xray `xhttp`/`splithttp`
/// transport from the outer protocol so the import preview explains why the line was skipped.
pub(crate) fn skip_label(proto: &str, err: &Error) -> String {
    if let Error::Unsupported(reason) = err {
        let low = reason.to_ascii_lowercase();
        if low == "transport xhttp" || low == "transport splithttp" {
            return "xhttp 传输暂不支持".into();
        }
    }
    proto_label(proto)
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
            // some providers send floats ("1.2e9"); accept finite in-range values, truncating
            const U64_UPPER_F64: f64 = 18_446_744_073_709_551_616.0; // 2^64
            let n = v.trim().parse::<u64>().ok().or_else(|| {
                v.trim()
                    .parse::<f64>()
                    .ok()
                    .filter(|f| f.is_finite() && *f >= 0.0 && *f < U64_UPPER_F64)
                    .map(|f| f as u64)
            });
            match k.trim().to_ascii_lowercase().as_str() {
                "upload" => {
                    if let Some(val) = n {
                        u.upload = Some(val);
                    }
                }
                "download" => {
                    if let Some(val) = n {
                        u.download = Some(val);
                    }
                }
                "total" => {
                    if let Some(val) = n {
                        u.total = Some(val);
                    }
                }
                "expire" => {
                    if let Some(val) = n {
                        u.expire = Some(val);
                    }
                }
                _ => {}
            }
        }
        // A report containing only expire=0 explicitly clears a previous expiry.
        // Distinguish it from a missing or malformed report before normalizing zero.
        if u == UserInfo::default() {
            return None;
        }
        u.expire = u.expire.filter(|&val| val != 0);
        Some(u)
    }
}

#[derive(Clone)]
pub struct Fetched {
    pub body: String,
    pub userinfo: Option<UserInfo>,
}

impl std::fmt::Debug for Fetched {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fetched").field("userinfo", &self.userinfo).finish_non_exhaustive()
    }
}

/// 校验订阅 URL 的协议与基本格式。默认仅允许 `https`；仅在显式开启 `allow_http` 时允许 `http`。
/// 其他所有协议（如 `ftp`、`file`、`data`、`javascript` 等）一律拒绝。
pub fn validate_subscription_url(raw: &str, allow_http: bool) -> Result<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains(|c: char| c.is_control() || c.is_whitespace()) {
        return Err(Error::Invalid("subscription URL is malformed".into()));
    }
    let Some((raw_scheme, rest)) = trimmed.split_once("://") else {
        if let Ok(parsed) = Url::parse(trimmed) {
            return match parsed.scheme() {
                "http" | "https" => Err(Error::Invalid("subscription URL is malformed".into())),
                _ => Err(Error::Invalid("unsupported subscription URL scheme".into())),
            };
        }
        return Err(Error::Invalid("subscription URL is malformed".into()));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let parsed = Url::parse(trimmed).map_err(|_| Error::Invalid("subscription URL is malformed".into()))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(Error::Invalid("unsupported subscription URL scheme".into()));
    }
    if !(raw_scheme.eq_ignore_ascii_case("https") || raw_scheme.eq_ignore_ascii_case("http"))
        || authority.is_empty()
        || authority.ends_with(':')
        || parsed.host_str().is_none()
        || parsed.port() == Some(0)
    {
        return Err(Error::Invalid("subscription URL is malformed".into()));
    }
    if parsed.scheme() == "http" && !allow_http {
        return Err(Error::Invalid("subscription URL must use https".into()));
    }
    Ok(parsed)
}

fn resolve_redirect(current: &Url, location: &str, allow_http: bool) -> Result<Url> {
    let loc = location.trim();
    if loc.is_empty() || loc.contains(|c: char| c.is_control() || c.is_whitespace()) {
        return Err(Error::Invalid("redirect URL is malformed".into()));
    }
    let next = current.join(loc).map_err(|_| Error::Invalid("redirect URL is malformed".into()))?;
    match next.scheme() {
        "https" => {}
        "http" if current.scheme() == "https" => {
            return Err(Error::Invalid("redirect downgraded from https to http".into()));
        }
        "http" if allow_http && current.scheme() == "http" => {}
        "http" => return Err(Error::Invalid("redirect target must use https".into())),
        _ => return Err(Error::Invalid("unsupported redirect URL scheme".into())),
    }
    if next.host_str().is_none() || next.port() == Some(0) {
        return Err(Error::Invalid("redirect URL is malformed".into()));
    }
    Ok(next)
}

/// 拉取订阅（默认仅允许 HTTPS；仅在 `allow_http` 为 true 时允许明文 HTTP），
/// 手动跟踪有限次数的重定向并拒绝协议降级及其他一切非允许协议。
pub fn fetch_with_options(url: &Secret, proxy_url: Option<&str>, allow_http: bool) -> Result<Fetched> {
    let mut current = validate_subscription_url(url.expose(), allow_http)?;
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
            let loc =
                r.header("location").ok_or_else(|| Error::Http(format!("server returned HTTP {}", r.status())))?;
            current = resolve_redirect(&current, loc, allow_http)?;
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
        return Err(Error::Invalid(format!("subscription is larger than {} KB", MAX_SUB_BYTES / 1024)));
    }
    let body = String::from_utf8(raw)
        .map_err(|_| Error::Invalid("subscription is not valid UTF-8 (expected a base64 or plain link list)".into()))?;
    Ok(Fetched { body, userinfo })
}

/// 通过 HTTPS（可选本地代理）拉取订阅，手动跟踪有限次数的 HTTPS 重定向并拒绝协议降级。
pub fn fetch_with_proxy(url: &Secret, proxy_url: Option<&str>) -> Result<Fetched> {
    fetch_with_options(url, proxy_url, false)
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

pub(crate) fn strip_bom_and_ws(s: &str) -> &str {
    s.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
}

/// Decodes the subscription body into individual link lines.
pub fn decode_body(body: &str) -> Result<Vec<String>> {
    // A pasted BOM at the end can break base64 or become an invisible part of the last tag.
    let padding = |c: char| c.is_whitespace() || c == '\u{feff}';
    let trimmed = body.trim_matches(padding);
    let text = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        let bytes = [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
            .iter()
            .find_map(|e| e.decode(compact.as_bytes()).ok())
            .ok_or_else(|| Error::Parse("subscription is neither base64 nor plain links".into()))?;
        String::from_utf8(bytes).map_err(|_| Error::Parse("decoded subscription is not UTF-8".into()))?
    };
    // A provider can also base64-encode a file that starts with a UTF-8 BOM.
    let text = text.trim_matches(padding);
    Ok(text.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect())
}

/// Detected subscription format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// base64 or plain share links
    Links,
    /// Clash / mihomo YAML (`proxies:` and `proxy-groups:`)
    Clash,
}

pub fn detect_format(body: &str) -> Format {
    let t = strip_bom_and_ws(body);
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
    let f = detect_format(body);
    let r = match f {
        Format::Links => parse_subscription(body)?,
        Format::Clash => crate::clash_yaml::parse(body)?,
    };
    Ok((f, r))
}

/// Parses a share-link subscription body. Never fails for individual bad lines.
pub fn parse_subscription(body: &str) -> Result<ParseReport> {
    let lines = decode_body(body)?;
    let mut report = ParseReport::default();
    for (i, line) in lines.iter().enumerate() {
        match parse_link(line) {
            Ok(node) => report.nodes.push(node),
            Err(e) => {
                report.warnings.push(format!("line {}: skipped: {e}", i + 1));
                report.skipped.push(skip_label(link_scheme(line), &e));
            }
        }
    }
    dedupe_names(&mut report.nodes);
    Ok(report)
}

/// Ensures every node name is unique (sing-box tags must be unique).
pub fn dedupe_names(nodes: &mut [Node]) {
    dedupe_names_against(nodes, &mut HashSet::new());
}

/// Allocate unique tags and record them in the shared set of already assigned names.
pub fn dedupe_names_against<'a>(nodes: impl IntoIterator<Item = &'a mut Node>, used: &mut HashSet<String>) {
    // Where the next free suffix for a base name is. A subscription with N identical names used to
    // restart the probe at 2 for every one of them (O(N²): 40 000 same-named nodes — which a 2 MB
    // list can carry — meant ~800 M format/compare steps and a frozen UI).
    let mut next: HashMap<String, u32> = HashMap::new();
    for n in nodes {
        if n.name.trim().is_empty() {
            n.name = n.endpoint();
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
    fn url_endpoints_decode_once_and_bracket_ipv6_names() {
        let r = parse_subscription("trojan://sample-pw@[::1]:443\nhy2://sample-pw@test%2Dhost:80").unwrap();
        assert_eq!(r.nodes[0].server, "::1");
        assert_eq!(r.nodes[0].name, "[::1]:443");
        assert_eq!(r.nodes[1].server, "test-host");
        assert!(parse_link("trojan://sample-pw@test-host:0").is_err());
        assert!(parse_link("trojan://%20@test-host:443").is_err());
        assert!(parse_link("trojan://sample-pw@test%20host:443").is_err());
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

// Only a scheme belongs in a warning or the saved list of skipped protocols. A malformed
// line without a delimiter can otherwise end up there in full.
fn link_scheme(link: &str) -> &str {
    let Some((scheme, _)) = link.split_once("://") else { return "" };
    if scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        scheme
    } else {
        ""
    }
}

pub fn parse_link(link: &str) -> Result<Node> {
    match link_scheme(link).to_ascii_lowercase().as_str() {
        "vless" => parse_vless(link),
        "hysteria2" | "hy2" => parse_hysteria2(link),
        "vmess" => crate::links::parse_vmess(link),
        "trojan" => crate::links::parse_trojan(link),
        "ss" => crate::links::parse_ss(link),
        "tuic" => crate::links::parse_tuic(link),
        "anytls" => crate::links::parse_anytls(link),
        "wireguard" | "wg" => crate::wireguard::parse_link(link),
        "" => Err(Error::Parse("not a link".into())),
        other => Err(Error::Unsupported(format!("scheme {other}"))),
    }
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
    let u = Url::parse(link).map_err(|e| Error::Parse(format!("bad URL ({e})")))?;
    let host = u.host_str().ok_or_else(|| Error::Parse("missing host".into()))?;
    let server = crate::node::parse_server(&decode(host))?;
    let port = u.port().filter(|p| *p != 0).ok_or_else(|| Error::Parse("missing or zero port".into()))?;
    let user = decode(u.username());
    if user.trim().is_empty() {
        return Err(Error::Parse("missing user id / password".into()));
    }
    let q = u.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    let name = u.fragment().map(decode).unwrap_or_default().trim().to_string();
    Ok(Common { user, password: u.password().map(decode), server, port, name, q })
}

pub(crate) fn non_empty(q: &HashMap<String, String>, k: &str) -> Option<String> {
    q.get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn parse_vless(link: &str) -> Result<Node> {
    let c = common(link)?;
    let q = &c.q;
    if let Some(enc) = non_empty(q, "encryption") {
        if !enc.eq_ignore_ascii_case("none") {
            return Err(Error::Unsupported(format!("vless encryption={enc}")));
        }
    }
    let flow = non_empty(q, "flow");
    if let Some(f) = &flow {
        if f != "xtls-rprx-vision" {
            return Err(Error::Unsupported(format!("flow {f}")));
        }
    }
    let fp = non_empty(q, "fp");
    let sni = non_empty(q, "sni").or_else(|| non_empty(q, "peer"));
    // A missing `security` means none (VLESS default). Such a node is plaintext and therefore
    // insecure (`Node::insecure_reason`): skipped by default, never in `auto`.
    let security_raw = non_empty(q, "security").map(|s| s.to_ascii_lowercase());
    let security = match security_raw.as_deref().unwrap_or("none") {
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
        "tls" => VlessSecurity::Tls { sni, fingerprint: fp, alpn: alpn_of(q), insecure: insecure_flag(q) },
        "none" => VlessSecurity::None,
        other => return Err(Error::Unsupported(format!("security {other}"))),
    };
    let transport_raw = non_empty(q, "type").map(|s| s.to_ascii_lowercase());
    let transport = match transport_raw.as_deref().unwrap_or("tcp") {
        "tcp" | "raw" => {
            if let Some(h) = non_empty(q, "headerType") {
                if !h.eq_ignore_ascii_case("none") {
                    return Err(Error::Unsupported(format!("tcp headerType {h}")));
                }
            }
            Transport::Tcp
        }
        "ws" => {
            let raw_path = non_empty(q, "path").unwrap_or_else(|| "/".into());
            let (path, ed) = split_early_data(&raw_path);
            Transport::Ws { path, host: non_empty(q, "host"), max_early_data: ed }
        }
        "grpc" => Transport::Grpc { service_name: non_empty(q, "serviceName").unwrap_or_default() },
        "httpupgrade" | "http-upgrade" => Transport::HttpUpgrade {
            path: non_empty(q, "path").unwrap_or_else(|| "/".into()),
            host: non_empty(q, "host"),
        },
        "xhttp" | "splithttp" => return Err(Error::Unsupported("transport xhttp".into())),
        other => return Err(Error::Unsupported(format!("transport {other}"))),
    };
    if matches!(security, VlessSecurity::Reality { .. })
        && !matches!(transport, Transport::Tcp | Transport::Grpc { .. })
    {
        return Err(Error::Unsupported("reality over this transport".into()));
    }
    if flow.is_some() && !matches!(transport, Transport::Tcp) {
        return Err(Error::Unsupported("xtls-rprx-vision requires tcp".into()));
    }
    validate_uuid(&c.user, "vless")?;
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
                Some(("ed", v)) => {
                    ed = (!v.starts_with('+')).then(|| v.parse::<u32>().ok()).flatten().filter(|n| *n > 0);
                }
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

pub(crate) fn validate_uuid(s: &str, protocol: &str) -> Result<()> {
    let ok = s.len() == 36
        && s.chars()
            .enumerate()
            .all(|(i, c)| if [8, 13, 18, 23].contains(&i) { c == '-' } else { c.is_ascii_hexdigit() });
    if ok {
        Ok(())
    } else {
        Err(Error::Parse(format!("{protocol} id is not a UUID")))
    }
}

fn parse_hysteria2(link: &str) -> Result<Node> {
    let c = common(link)?;
    let q = &c.q;
    let password = match &c.password {
        Some(p) => format!("{}:{}", c.user, p),
        None => c.user.clone(),
    };
    let obfs_raw = non_empty(q, "obfs").map(|s| s.to_ascii_lowercase());
    let obfs_password = match obfs_raw.as_deref() {
        None | Some("none") => None,
        Some("salamander") => Some(
            non_empty(q, "obfs-password").ok_or_else(|| Error::Parse("salamander requires obfs-password".into()))?,
        ),
        Some(o) => return Err(Error::Unsupported(format!("hysteria2 obfs {o}"))),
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
    let server_ports = match non_empty(q, "mport") {
        Some(m) => parse_hy2_server_ports(&m)?,
        None => Vec::new(),
    };
    let hop_interval = if server_ports.is_empty() {
        None
    } else {
        match non_empty(q, "hop_interval")
            .or_else(|| non_empty(q, "hopInterval"))
            .or_else(|| non_empty(q, "hop-interval"))
        {
            Some(v) => Some(parse_hy2_hop_interval(&v)?),
            None => Some("30s".into()),
        }
    };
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
    if s.starts_with('+') {
        return None;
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
        let a = crate::node::parse_port(a_str).map_err(|_| Error::Parse("hysteria2 server_ports invalid".into()))?;
        let b = crate::node::parse_port(b_str).map_err(|_| Error::Parse("hysteria2 server_ports invalid".into()))?;
        if a > b {
            return Err(Error::Parse("hysteria2 server_ports range out of bounds".into()));
        }
        out.push(format!("{a}:{b}"));
    }
    if out.is_empty() {
        return Err(Error::Parse("hysteria2 server_ports empty".into()));
    }
    Ok(out)
}

/// 解析并规范化正持续时间（纯数字补 `"s"`，或保留有效 `ms`/`s`/`m`/`h` 单位）。
pub(crate) fn parse_positive_duration(raw: &str, field: &str) -> Result<String> {
    let t = raw.trim().to_ascii_lowercase();
    if t.is_empty() {
        return Err(Error::Parse(format!("{field} empty")));
    }
    if !t.starts_with('+') {
        if let Ok(sec) = t.parse::<u64>() {
            if sec == 0 {
                return Err(Error::Parse(format!("{field} must be > 0")));
            }
            return Ok(format!("{sec}s"));
        }
    }
    for unit in ["ms", "s", "m", "h"] {
        if let Some(num) = t.strip_suffix(unit) {
            let num = num.trim();
            if !num.starts_with('+') {
                if let Ok(v) = num.parse::<u64>() {
                    if v > 0 {
                        return Ok(format!("{v}{unit}"));
                    }
                }
            }
            return Err(Error::Parse(format!("{field} invalid")));
        }
    }
    Err(Error::Parse(format!("{field} invalid")))
}

/// 解析并规范化 Hysteria2 端口跳跃间隔（纯数字补 `"s"`，或保留有效持续时间单位）。
pub(crate) fn parse_hy2_hop_interval(raw: &str) -> Result<String> {
    let t = raw.trim().to_ascii_lowercase();
    if t.is_empty() {
        return Err(Error::Parse("hysteria2 hop_interval empty".into()));
    }
    if !t.starts_with('+') {
        if let Ok(sec) = t.parse::<u64>() {
            if sec == 0 {
                return Err(Error::Parse("hysteria2 hop_interval must be > 0".into()));
            }
            return Ok(format!("{sec}s"));
        }
    }
    for unit in ["ms", "s", "m", "h"] {
        if let Some(num) = t.strip_suffix(unit) {
            let num = num.trim();
            if !num.starts_with('+') {
                if let Ok(v) = num.parse::<u64>() {
                    if v > 0 {
                        return Ok(format!("{v}{unit}"));
                    }
                }
            }
            return Err(Error::Parse("hysteria2 hop_interval invalid".into()));
        }
    }
    Err(Error::Parse("hysteria2 hop_interval invalid".into()))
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
    let pin = pin.trim();
    let pin = pin.strip_prefix("sha256:").or_else(|| pin.strip_prefix("SHA256:")).unwrap_or(pin);
    let hexstr: String = pin.chars().filter(|c| !matches!(c, ':' | ' ' | '-' | '\t' | '\r' | '\n')).collect();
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
        assert_eq!(UserInfo::parse("expire=0"), Some(UserInfo::default()));
        assert!(UserInfo::parse("expire=bad").is_none());
        assert!(UserInfo::parse("garbage").is_none());
        // Non-finite or overflowing floats must never saturate into u64::MAX
        assert!(UserInfo::parse("upload=inf; download=Infinity; total=NaN; expire=1e300").is_none());
        // Trailing malformed duplicate key must not erase an earlier valid value
        let dup = UserInfo::parse("upload=123; upload=bad; download=456; download=inf").unwrap();
        assert_eq!(dup.upload, Some(123));
        assert_eq!(dup.download, Some(456));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::fx;

    #[test]
    fn malformed_lines_do_not_abort_import_or_become_protocol_labels() {
        let body = "ss\nvmess\nbad line\nbad input://x\nSSr://x\ntrojan://test@example.org:443#ok";
        let report = parse_subscription(body).unwrap();
        assert_eq!(report.nodes.len(), 1);
        assert_eq!(report.nodes[0].name, "ok");
        assert_eq!(report.skipped, ["未知", "未知", "未知", "未知", "SSR"]);
        assert!(report.warnings.iter().all(|w| !w.contains("bad line") && !w.contains("bad input")));
    }

    #[test]
    fn trailing_bom_does_not_change_the_last_tag_or_break_base64() {
        let line = fx("trojan://[[fake:random]]@192.0.2.1:443#Tokyo");
        let wrapped = format!("\u{feff}{line}\u{feff} \n");
        for body in [format!("{}\u{feff}", STANDARD.encode(line)), STANDARD.encode(&wrapped), wrapped] {
            let (_, report) = parse_any(&body).unwrap();
            assert_eq!(report.nodes[0].name, "Tokyo");
        }
    }

    #[test]
    fn bom_inside_base64_keeps_the_first_link() {
        let body = "\u{feff}trojan://test@example.org:443#first\r\ntrojan://test@example.org:443#second";
        let report = parse_subscription(&STANDARD.encode(body)).unwrap();
        assert_eq!(report.nodes.len(), 2);
        assert_eq!(report.nodes[0].name, "first");
        assert!(report.warnings.is_empty());
    }

    #[test]
    fn early_data_split() {
        assert_eq!(split_early_data("/ws?ed=2048"), ("/ws".into(), Some(2048)));
        assert_eq!(split_early_data("/ws"), ("/ws".into(), None));
        assert_eq!(split_early_data("/a?x=1&ed=10"), ("/a?x=1".into(), Some(10)));
    }

    #[test]
    fn pin_conversion() {
        // SHA-256 of the empty input, encoded as hex and base64.
        let hex = crate::test_fixtures::fx("[[fake:empty-hex]]");
        let b64 = crate::test_fixtures::fx("[[fake:empty-b64]]");
        assert_eq!(pin_to_certificate_sha256(hex).unwrap(), b64);
        let colon: Vec<String> =
            hex.as_bytes().chunks(2).map(|c| String::from_utf8(c.to_vec()).unwrap().to_uppercase()).collect();
        assert_eq!(pin_to_certificate_sha256(&colon.join(":")).unwrap(), b64);
        assert!(pin_to_certificate_sha256("abcd").is_err());
        assert!(pin_to_certificate_sha256("zz").is_err());
    }

    #[test]
    fn hy2_pin_pub_sha256_preferred_over_pin_sha256() {
        let pk = crate::test_fixtures::fx("[[fake:key-special]]");
        let enc = percent_encoding::utf8_percent_encode(pk, percent_encoding::NON_ALPHANUMERIC);
        let hex = crate::test_fixtures::fx("[[fake:empty-hex]]");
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
                assert_eq!(certificate_sha256.as_deref(), Some(crate::test_fixtures::fx("[[fake:empty-b64]]")));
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
            kind: NodeKind::Shadowsocks { method: "aes-128-gcm".into(), password: "pw".into() },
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
    fn subscription_url_validation_and_redirect_gate() {
        // Default (allow_http = false): only HTTPS is accepted.
        assert!(validate_subscription_url("https://example.com/sub?feed=main", false).is_ok());
        assert!(validate_subscription_url("HTTPS://example.com/sub", false).is_ok());
        let http_err = validate_subscription_url("http://example.com/sub?feed=main", false).unwrap_err();
        assert!(http_err.to_string().contains("must use https"), "{http_err}");
        let http_upper_err = validate_subscription_url("HTTP://example.com/sub", false).unwrap_err();
        assert!(http_upper_err.to_string().contains("must use https"), "{http_upper_err}");

        // Opt-in (allow_http = true): both HTTPS and HTTP are accepted.
        assert!(validate_subscription_url("https://example.com/sub", true).is_ok());
        assert!(validate_subscription_url("http://example.com/sub?feed=main", true).is_ok());
        assert!(validate_subscription_url("HTTP://example.com/sub", true).is_ok());

        // Non-HTTP(S) schemes remain rejected regardless of allow_http.
        for bad_scheme in [
            "ftp://example.com/sub",
            "file:///etc/passwd",
            "gopher://example.com/sub",
            "ws://example.com/sub",
            "wss://example.com/sub",
            "data:text/plain,sample",
            "javascript:void(0)",
        ] {
            for allow_http in [false, true] {
                let err = validate_subscription_url(bad_scheme, allow_http).unwrap_err();
                assert!(
                    err.to_string().contains("unsupported subscription URL scheme"),
                    "{bad_scheme} (allow_http={allow_http}): {err}"
                );
            }
        }

        // Malformed URLs remain rejected regardless of allow_http.
        for malformed in [
            "",
            "https://",
            "http://",
            "https:example.com/sub",
            "http://example.com:0/sub",
            "https://example.com/sub\r\nHeader: bad",
            "http://example.com/sub with spaces",
        ] {
            for allow_http in [false, true] {
                let err = validate_subscription_url(malformed, allow_http).unwrap_err();
                assert!(err.to_string().contains("malformed"), "{malformed:?} (allow_http={allow_http}): {err}");
            }
        }

        // Redirects from HTTPS: allow HTTPS, reject downgrade to HTTP (both off and on), reject other schemes.
        let https_base = Url::parse("https://example.com/api/v1?feed=main").unwrap();
        let rel = resolve_redirect(&https_base, "/api/v2/sub?feed=next", false).unwrap();
        assert_eq!(rel.as_str(), "https://example.com/api/v2/sub?feed=next");
        let abs = resolve_redirect(&https_base, "https://cdn.example.com/sub", false).unwrap();
        assert_eq!(abs.as_str(), "https://cdn.example.com/sub");
        for allow_http in [false, true] {
            let err = resolve_redirect(&https_base, "http://example.com/plain", allow_http).unwrap_err();
            assert!(
                err.to_string().contains("redirect downgraded from https to http"),
                "allow_http={allow_http}: {err}"
            );
            assert_eq!(
                crate::user_error::classify_subscription(&err.to_string()).code,
                "SUB_URL_HTTPS_DOWNGRADE",
                "allow_http={allow_http}: {err}"
            );
            let upper_err = resolve_redirect(&https_base, "HTTP://example.com/plain", allow_http).unwrap_err();
            assert!(
                upper_err.to_string().contains("redirect downgraded from https to http"),
                "allow_http={allow_http}: {upper_err}"
            );
            let file_err = resolve_redirect(&https_base, "file:///etc/passwd", allow_http).unwrap_err();
            assert!(file_err.to_string().contains("unsupported redirect URL scheme"), "{file_err}");
            let ftp_err = resolve_redirect(&https_base, "ftp://example.com/sub", allow_http).unwrap_err();
            assert!(ftp_err.to_string().contains("unsupported redirect URL scheme"), "{ftp_err}");
        }

        // Redirects from HTTP: rejected when off, allowed to HTTP or HTTPS upgrade when on; other schemes rejected.
        let http_base = Url::parse("http://example.com/api/v1?feed=main").unwrap();
        assert!(resolve_redirect(&http_base, "/api/v2/sub", false).unwrap_err().to_string().contains("must use https"));
        let http_rel = resolve_redirect(&http_base, "/api/v2/sub", true).unwrap();
        assert_eq!(http_rel.as_str(), "http://example.com/api/v2/sub");
        let http_abs = resolve_redirect(&http_base, "http://cdn.example.com/sub", true).unwrap();
        assert_eq!(http_abs.as_str(), "http://cdn.example.com/sub");
        let http_upgrade = resolve_redirect(&http_base, "https://cdn.example.com/sub", true).unwrap();
        assert_eq!(http_upgrade.as_str(), "https://cdn.example.com/sub");
        // After upgrading to HTTPS, a subsequent hop cannot downgrade back to HTTP.
        let re_downgrade = resolve_redirect(&http_upgrade, "http://example.com/back", true).unwrap_err();
        assert!(re_downgrade.to_string().contains("redirect downgraded from https to http"), "{re_downgrade}");
        assert_eq!(crate::user_error::classify_subscription(&re_downgrade.to_string()).code, "SUB_URL_HTTPS_DOWNGRADE");
        assert!(resolve_redirect(&http_base, "ftp://example.com/sub", true)
            .unwrap_err()
            .to_string()
            .contains("unsupported redirect URL scheme"));
        assert!(resolve_redirect(&http_base, "file:///etc/passwd", true)
            .unwrap_err()
            .to_string()
            .contains("unsupported redirect URL scheme"));
    }

    #[test]
    fn fetch_with_options_enforces_http_gate_and_redirects_over_loopback() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);

        let srv = std::thread::spawn(move || {
            for _ in 0..4 {
                let Ok((mut stream, _)) = listener.accept() else { break };
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first_line = String::new();
                let _ = reader.read_line(&mut first_line);
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let resp = match path {
                    "/direct" => concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "Content-Type: text/plain\r\n",
                        "subscription-userinfo: upload=10; download=20; total=100\r\n",
                        "Connection: close\r\n\r\n",
                        "trojan://sample@example.com:443#LineA\n"
                    ),
                    "/redir-ok" => {
                        concat!("HTTP/1.1 302 Found\r\n", "Location: /direct\r\n", "Connection: close\r\n\r\n")
                    }
                    "/redir-bad-scheme" => concat!(
                        "HTTP/1.1 302 Found\r\n",
                        "Location: ftp://example.com/sub\r\n",
                        "Connection: close\r\n\r\n"
                    ),
                    _ => "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n",
                };
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let direct_url = Secret::new(format!("http://{addr}/direct"));
        // Default / off must fail before making any network connection.
        let off_err = fetch_with_options(&direct_url, None, false).unwrap_err();
        assert!(off_err.to_string().contains("must use https"), "{off_err}");
        let proxy_off_err = fetch_with_proxy(&direct_url, None).unwrap_err();
        assert!(proxy_off_err.to_string().contains("must use https"), "{proxy_off_err}");
        assert_eq!(hits.load(Ordering::SeqCst), 0, "blocked HTTP fetch must not contact server");

        // Enabled: direct HTTP fetch succeeds.
        let fetched = fetch_with_options(&direct_url, None, true).unwrap();
        assert!(fetched.body.contains("trojan://sample@example.com:443#LineA"));
        assert_eq!(fetched.userinfo.as_ref().and_then(|u| u.total), Some(100));

        // Enabled: HTTP -> HTTP relative redirect succeeds.
        let redir_ok = Secret::new(format!("http://{addr}/redir-ok"));
        let fetched2 = fetch_with_options(&redir_ok, None, true).unwrap();
        assert!(fetched2.body.contains("trojan://sample@example.com:443#LineA"));

        // Enabled: HTTP -> ftp:// redirect is still rejected.
        let redir_bad = Secret::new(format!("http://{addr}/redir-bad-scheme"));
        let bad_err = fetch_with_options(&redir_bad, None, true).unwrap_err();
        assert!(bad_err.to_string().contains("unsupported redirect URL scheme"), "{bad_err}");

        srv.join().unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn hysteria2_parses_port_hopping_and_default_bandwidth() {
        let n = parse_link(
            "hysteria2://pw@hop.example.com:443?sni=hop.example.com&mport=20000-30000,40000-50000&hop_interval=45&upmbps=50&downmbps=200#Hop",
        )
        .unwrap();
        match &n.kind {
            NodeKind::Hysteria2 { default_up_mbps, default_down_mbps, server_ports, hop_interval, .. } => {
                assert_eq!(*default_up_mbps, Some(50));
                assert_eq!(*default_down_mbps, Some(200));
                assert_eq!(server_ports, &vec!["20000:30000".to_string(), "40000:50000".to_string()]);
                assert_eq!(hop_interval.as_deref(), Some("45s"));
            }
            other => panic!("{other:?}"),
        }
        assert!(parse_link("hysteria2://pw@hop.example.com:443?mport=50000-20000#Bad").is_err());
        assert_eq!(parse_hy2_mbps(" 150 Mbps "), Some(150));
        assert_eq!(parse_hy2_mbps("+50"), None);
        assert!(parse_hy2_server_ports("+20000:+30000").is_err());
        assert!(parse_hy2_hop_interval("+30").is_err());
        assert!(parse_hy2_hop_interval("+30s").is_err());
    }

    #[test]
    fn case_insensitive_vless_and_hy2_obfs_and_bom_whitespace() {
        let n = parse_link(
            crate::test_fixtures::fx("vless://[[fake:uuid]]@test-host:443?encryption=NONE&security=TLS&type=WS&headerType=NONE&path=%2Fws%3Fed%3D0#Upper"),
        )
        .unwrap();
        assert!(matches!(
            &n.kind,
            NodeKind::Vless {
                security: VlessSecurity::Tls { .. },
                transport: Transport::Ws { path, max_early_data: None, .. },
                ..
            } if path == "/ws"
        ));
        assert_eq!(split_early_data("/ws?ed=0"), ("/ws".into(), None));
        assert_eq!(split_early_data("/ws?ed=+2048"), ("/ws".into(), None));

        // obfs=none is accepted as no obfs; Salamander is case-insensitive
        let hy_none = parse_link("hysteria2://demo-pw@test-host:443?obfs=none#N").unwrap();
        assert!(matches!(&hy_none.kind, NodeKind::Hysteria2 { obfs_password: None, .. }));
        let hy_sal = parse_link("hysteria2://demo-pw@test-host:443?obfs=Salamander&obfs-password=demo-obfs#S").unwrap();
        assert!(matches!(&hy_sal.kind, NodeKind::Hysteria2 { obfs_password: Some(p), .. } if p == "demo-obfs"));

        // BOM followed by whitespace/newlines before Clash YAML or plain links
        let clash_bom =
            "\u{feff}  \nproxies:\n  - { name: demo, type: trojan, server: test-host, port: 443, password: demo-pw }\n";
        assert_eq!(detect_format(clash_bom), Format::Clash);
        let (fmt, rep) = parse_any(clash_bom).unwrap();
        assert_eq!(fmt, Format::Clash);
        assert_eq!(rep.nodes.len(), 1);

        // pinSHA256 with sha256: prefix
        let hex = crate::test_fixtures::fx("[[fake:empty-hex]]");
        let b64 = crate::test_fixtures::fx("[[fake:empty-b64]]");
        assert_eq!(pin_to_certificate_sha256(&format!("  sha256:{hex} \n")).unwrap(), b64);
    }

    #[test]
    fn parses_vless_httpupgrade_anytls_and_reports_skipped_xhttp() {
        let body = [
            crate::test_fixtures::fx("vless://[[fake:uuid]]@hu.example.test:443?security=tls&type=httpupgrade&host=cdn.example.test&path=/up#VL-HU"),
            "anytls://demo-pass@any.example.test:443?sni=any.example.test#Any-1",
            crate::test_fixtures::fx("vless://[[fake:uuid]]@xh.example.test:443?security=tls&type=xhttp&path=/xh#VL-XH"),
            crate::test_fixtures::fx("vless://[[fake:uuid]]@sh.example.test:443?security=tls&type=splithttp&path=/sh#VL-SH"),
            "ssr://demo-unsupported",
        ].join("\n");
        let rep = parse_subscription(&body).unwrap();
        assert_eq!(rep.nodes.len(), 2);
        assert!(rep.nodes[0].is_cf_capable());
        assert_eq!(rep.nodes[0].group(), "CF HTTPUpgrade");
        assert!(matches!(
            &rep.nodes[0].kind,
            NodeKind::Vless { transport: Transport::HttpUpgrade { path, host: Some(h) }, .. }
            if path == "/up" && h == "cdn.example.test"
        ));
        assert_eq!(proto_label(rep.nodes[1].protocol()), "AnyTLS");
        assert_eq!(rep.skipped, vec!["xhttp 传输暂不支持", "xhttp 传输暂不支持", "SSR"]);

        // Reality over httpupgrade is unsupported
        assert!(parse_link(crate::test_fixtures::fx(
            "vless://[[fake:uuid]]@hu.example.test:443?security=reality&sni=sni.test&pbk=demo-pbk&type=httpupgrade#Bad"
        ))
        .is_err());
    }
}

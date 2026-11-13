//! Subscription fetch + parse.
//!
//! Input: Shadowrocket-style base64 of newline-separated share links, or the same links as
//! plain text. Supported: `vless://` (REALITY / TLS; tcp / ws / grpc) and `hysteria2://` / `hy2://`.
//! Unsupported or malformed lines are skipped with a warning. Warnings never contain the raw
//! link (it carries credentials) — only the line number and, when parseable, the node name.

use crate::error::{Error, Result};
use crate::node::{Node, NodeKind, Transport, VlessSecurity};
use crate::secrets::Secret;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use percent_encoding::percent_decode_str;
use std::collections::HashMap;
use std::io::Read;
use std::time::Duration;
use url::Url;

const MAX_SUB_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Default, Clone)]
pub struct ParseReport {
    pub nodes: Vec<Node>,
    pub warnings: Vec<String>,
}

/// Fetches a subscription over HTTPS. The URL is a secret (contains the device token) and is
/// never included in errors or logs.
pub fn fetch(url: &Secret) -> Result<String> {
    let parsed = Url::parse(url.expose()).map_err(|_| Error::Invalid("subscription URL is malformed".into()))?;
    if parsed.scheme() != "https" {
        return Err(Error::Invalid("subscription URL must use https".into()));
    }
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(20))
        .user_agent(concat!("ofVPN/", env!("CARGO_PKG_VERSION")))
        .redirects(0)
        .build();
    let resp = agent.get(url.expose()).call().map_err(redact_ureq)?;
    let mut body = String::new();
    resp.into_reader().take(MAX_SUB_BYTES).read_to_string(&mut body)?;
    Ok(body)
}

/// Map a ureq error to a message that never contains the request URL.
pub(crate) fn redact_ureq(e: ureq::Error) -> Error {
    match e {
        ureq::Error::Status(code, _) => Error::Http(format!("server returned HTTP {code}")),
        ureq::Error::Transport(t) => Error::Http(format!("transport error ({:?})", t.kind())),
    }
}

/// Decodes the subscription body into individual link lines.
pub fn decode_body(body: &str) -> Result<Vec<String>> {
    let trimmed = body.trim().trim_start_matches('\u{feff}');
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
    Ok(text.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect())
}

/// Parses a whole subscription body. Never fails for individual bad lines.
pub fn parse_subscription(body: &str) -> Result<ParseReport> {
    let lines = decode_body(body)?;
    let mut report = ParseReport::default();
    for (i, line) in lines.iter().enumerate() {
        match parse_link(line) {
            Ok(node) => report.nodes.push(node),
            Err(e) => report.warnings.push(format!("line {}: skipped: {e}", i + 1)),
        }
    }
    dedupe_names(&mut report.nodes);
    Ok(report)
}

/// Ensures every node name is unique (sing-box tags must be unique).
pub fn dedupe_names(nodes: &mut [Node]) {
    let mut seen: HashMap<String, usize> = HashMap::new();
    for n in nodes.iter_mut() {
        if n.name.trim().is_empty() {
            n.name = format!("{}:{}", n.server, n.port);
        }
        let count = seen.entry(n.name.clone()).or_insert(0);
        *count += 1;
        if *count > 1 {
            n.name = format!("{} ({})", n.name, count);
        }
    }
}

pub fn parse_link(link: &str) -> Result<Node> {
    let scheme = link.split("://").next().unwrap_or("").to_ascii_lowercase();
    match scheme.as_str() {
        "vless" => parse_vless(link),
        "hysteria2" | "hy2" => parse_hysteria2(link),
        "" => Err(Error::Parse("not a link".into())),
        other => Err(Error::Unsupported(format!("scheme {other}"))),
    }
}

struct Common {
    user: String,
    password: Option<String>,
    server: String,
    port: u16,
    name: String,
    q: HashMap<String, String>,
}

fn decode(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

fn common(link: &str) -> Result<Common> {
    let u = Url::parse(link).map_err(|e| Error::Parse(format!("bad URL ({e})")))?;
    let host = u.host_str().ok_or_else(|| Error::Parse("missing host".into()))?;
    let server = host.trim_start_matches('[').trim_end_matches(']').to_string();
    let port = u.port().ok_or_else(|| Error::Parse("missing port".into()))?;
    let user = decode(u.username());
    if user.is_empty() {
        return Err(Error::Parse("missing user id / password".into()));
    }
    let q = u.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    let name = u.fragment().map(decode).unwrap_or_default().trim().to_string();
    Ok(Common { user, password: u.password().map(decode), server, port, name, q })
}

fn non_empty(q: &HashMap<String, String>, k: &str) -> Option<String> {
    q.get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn parse_vless(link: &str) -> Result<Node> {
    let c = common(link)?;
    let q = &c.q;
    if let Some(enc) = non_empty(q, "encryption") {
        if enc != "none" {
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
        "tls" => VlessSecurity::Tls {
            sni,
            fingerprint: fp,
            alpn: non_empty(q, "alpn")
                .map(|a| a.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
                .unwrap_or_default(),
        },
        "none" => VlessSecurity::None,
        other => return Err(Error::Unsupported(format!("security {other}"))),
    };
    if q.get("allowInsecure").map(|v| v == "1" || v == "true").unwrap_or(false) {
        // We never disable verification; the flag is ignored deliberately.
        log::warn!("vless node {}: allowInsecure ignored", c.name);
    }
    let transport = match non_empty(q, "type").as_deref().unwrap_or("tcp") {
        "tcp" | "raw" => {
            if let Some(h) = non_empty(q, "headerType") {
                if h != "none" {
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
    validate_uuid(&c.user)?;
    Ok(Node {
        name: c.name,
        server: c.server,
        port: c.port,
        kind: NodeKind::Vless { uuid: c.user, flow, security, transport },
    })
}

/// "/ws?ed=2048" → ("/ws", Some(2048))
fn split_early_data(path: &str) -> (String, Option<u32>) {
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

fn validate_uuid(s: &str) -> Result<()> {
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
    let c = common(link)?;
    let q = &c.q;
    let password = match &c.password {
        Some(p) => format!("{}:{}", c.user, p),
        None => c.user.clone(),
    };
    if q.get("insecure").map(|v| v == "1" || v == "true").unwrap_or(false) {
        log::warn!("hysteria2 node {}: insecure=1 ignored (verification stays on)", c.name);
    }
    let obfs_password = match non_empty(q, "obfs").as_deref() {
        None => None,
        Some("salamander") => Some(
            non_empty(q, "obfs-password").ok_or_else(|| Error::Parse("salamander requires obfs-password".into()))?,
        ),
        Some(o) => return Err(Error::Unsupported(format!("hysteria2 obfs {o}"))),
    };
    let certificate_sha256 = match non_empty(q, "pinSHA256") {
        Some(pin) => Some(pin_to_certificate_sha256(&pin)?),
        None => None,
    };
    Ok(Node {
        name: c.name,
        server: c.server,
        port: c.port,
        kind: NodeKind::Hysteria2 { password, sni: non_empty(q, "sni"), certificate_sha256, obfs_password },
    })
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
mod tests {
    use super::*;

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
}

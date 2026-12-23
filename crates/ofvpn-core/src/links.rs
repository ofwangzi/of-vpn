//! Third-party share links: `vmess://`, `trojan://`, `ss://` (SIP002 + legacy), `tuic://`,
//! `anytls://`, `hysteria://`.

use crate::error::{Error, Result};
use crate::node::{Node, NodeKind, Reality, SsPlugin, Tls, Transport};
use crate::subscription::{
    alpn_of, common, common_or_port, decode, hop_params, insecure_flag, link_parts, parse_hy2_mbps, split_multi_port,
    non_empty, split_early_data, validate_direct_port, validate_uuid, CERT_PIN_UNSUPPORTED, SHADOW_TLS_UNSUPPORTED, XHTTP_UNSUPPORTED,
};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::Value;
use std::collections::HashMap;

/// Ciphers sing-box supports that we accept (legacy stream ciphers are rejected).
pub const SS_METHODS: &[&str] = &[
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
];
pub const VMESS_CIPHERS: &[&str] = &["auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305"];

pub(crate) fn b64_any(s: &str) -> Option<Vec<u8>> {
    let c: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD].iter().find_map(|e| e.decode(c.as_bytes()).ok())
}

/// type / path / host / serviceName (+ `ed`) → transport. Shared by vless / vmess / trojan.
pub(crate) fn transport_from(
    net: &str,
    path: Option<String>,
    host: Option<String>,
    service: Option<String>,
) -> Result<Transport> {
    Ok(match net {
        "" | "tcp" | "raw" => Transport::Tcp,
        "ws" => {
            let (path, ed) = split_early_data(&path.unwrap_or_else(|| "/".into()));
            Transport::Ws { path, host, max_early_data: ed }
        }
        "grpc" => Transport::Grpc { service_name: service.unwrap_or_default() },
        "httpupgrade" => {
            // `ed` only tunes other clients; it is not part of the path the server matches
            let (path, _) = split_early_data(&path.unwrap_or_else(|| "/".into()));
            Transport::HttpUpgrade { path, host }
        }
        "h2" | "http" => Transport::H2 {
            path: path.unwrap_or_else(|| "/".into()),
            hosts: host.iter().flat_map(|h| h.split(',')).map(|h| h.trim().to_string()).filter(|h| !h.is_empty()).collect(),
        },
        "xhttp" | "splithttp" => return Err(Error::Unsupported(XHTTP_UNSUPPORTED.into())),
        _ => return Err(Error::Unsupported("link transport".into())),
    })
}

pub(crate) fn q_transport(q: &HashMap<String, String>) -> Result<Transport> {
    if let Some(h) = non_empty(q, "headerType") {
        if h != "none" {
            return Err(Error::Unsupported("TCP headerType".into()));
        }
    }
    transport_from(
        non_empty(q, "type").as_deref().unwrap_or("tcp"),
        non_empty(q, "path"),
        non_empty(q, "host"),
        non_empty(q, "serviceName"),
    )
}

/// Full-certificate pins need a newer core. Without the pin the line would be checked against
/// public CAs instead, which fails for the self-signed certificates such pins exist for.
pub(crate) fn reject_certificate_pin(q: &HashMap<String, String>) -> Result<()> {
    if ["pcs", "pinSHA256"].iter().any(|k| non_empty(q, k).is_some()) {
        return Err(Error::Unsupported(CERT_PIN_UNSUPPORTED.into()));
    }
    Ok(())
}

fn q_tls(q: &HashMap<String, String>) -> Result<Tls> {
    reject_certificate_pin(q)?;
    Ok(Tls {
        sni: non_empty(q, "sni").or_else(|| non_empty(q, "peer")),
        fingerprint: non_empty(q, "fp"),
        alpn: alpn_of(q),
        insecure: insecure_flag(q),
        reality: None,
    })
}

fn node(name: String, server: String, port: u16, kind: NodeKind) -> Result<Node> {
    validate_direct_port(port)?;
    Ok(Node { name, server, port, kind, source: String::new() })
}

pub fn parse_trojan(link: &str) -> Result<Node> {
    let c = common_or_port(link, 443)?;
    let tls = match non_empty(&c.q, "security").as_deref() {
        None | Some("tls") => q_tls(&c.q)?,
        Some("reality") => Tls {
            sni: Some(
                non_empty(&c.q, "sni")
                    .or_else(|| non_empty(&c.q, "peer"))
                    .ok_or_else(|| Error::Parse("reality requires sni".into()))?,
            ),
            fingerprint: non_empty(&c.q, "fp"),
            reality: Some(Reality {
                public_key: non_empty(&c.q, "pbk").ok_or_else(|| Error::Parse("reality requires pbk".into()))?,
                short_id: non_empty(&c.q, "sid").unwrap_or_default(),
            }),
            ..Tls::default()
        },
        Some(_) => return Err(Error::Unsupported("Trojan security".into())),
    };
    let password = match &c.password {
        Some(p) => format!("{}:{}", c.user, p),
        None => c.user.clone(),
    };
    let kind = NodeKind::Trojan { password, tls, transport: q_transport(&c.q)? };
    node(c.name, c.server, c.port, kind)
}

pub fn parse_tuic(link: &str) -> Result<Node> {
    let c = common(link)?;
    let password = c.password.clone().ok_or_else(|| Error::Parse("tuic requires uuid:password".into()))?;
    validate_uuid(&c.user)?;
    let kind = NodeKind::Tuic {
        uuid: c.user,
        password,
        congestion_control: non_empty(&c.q, "congestion_control"),
        udp_relay_mode: non_empty(&c.q, "udp_relay_mode"),
        tls: q_tls(&c.q)?,
    };
    node(c.name, c.server, c.port, kind)
}

pub fn parse_anytls(link: &str) -> Result<Node> {
    let c = common_or_port(link, 443)?;
    let password = match &c.password {
        Some(p) => format!("{}:{}", c.user, p),
        None => c.user.clone(),
    };
    node(c.name, c.server, c.port, NodeKind::AnyTls { password, tls: q_tls(&c.q)? })
}

/// Hysteria 1: `hysteria://host:port?auth=&peer=&upmbps=&downmbps=&obfs=xplus&obfsParam=`.
pub fn parse_hysteria(link: &str) -> Result<Node> {
    let (link, ports) = split_multi_port(link);
    let c = link_parts(&link, None)?;
    let q = &c.q;
    if non_empty(q, "protocol").is_some_and(|p| p != "udp") {
        return Err(Error::Unsupported("hysteria protocol".into()));
    }
    let obfs = match non_empty(q, "obfs").as_deref() {
        None | Some("none") => None,
        Some("xplus") => {
            Some(non_empty(q, "obfsParam").ok_or_else(|| Error::Parse("xplus requires obfsParam".into()))?)
        }
        Some(_) => return Err(Error::Unsupported("hysteria obfs".into())),
    };
    let speed = |long: &str, short: &str| {
        non_empty(q, long)
            .or_else(|| non_empty(q, short))
            .and_then(|v| parse_hy2_mbps(&v))
            .ok_or_else(|| Error::Parse("hysteria needs upload and download speeds".into()))
    };
    let (server_ports, hop_interval) = hop_params(q, ports)?;
    let kind = NodeKind::Hysteria {
        auth: non_empty(q, "auth"),
        obfs,
        up_mbps: speed("upmbps", "up")?,
        down_mbps: speed("downmbps", "down")?,
        server_ports,
        hop_interval,
        tls: q_tls(q)?,
    };
    node(c.name, c.server, c.port, kind)
}

/// SIP002 `plugin=name;key=value;…`, `\\` escaping the next character.
fn parse_plugin(raw: &str) -> Result<Option<SsPlugin>> {
    let mut parts: Vec<(String, Option<String>)> = vec![(String::new(), None)];
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        let last = parts.last_mut().expect("never empty");
        match c {
            ';' => parts.push((String::new(), None)),
            '=' if last.1.is_none() => last.1 = Some(String::new()),
            _ => {
                let c = if c == '\\' { chars.next().unwrap_or(c) } else { c };
                last.1.as_mut().unwrap_or(&mut last.0).push(c);
            }
        }
    }
    let name = parts.remove(0).0;
    let opts: HashMap<String, String> =
        parts.into_iter().map(|(k, v)| (k.trim().to_string(), v.unwrap_or_else(|| "1".into()))).collect();
    Ok(match name.trim() {
        "" => None,
        "obfs-local" | "simple-obfs" | "obfs" => {
            let tls = obfs_mode(non_empty(&opts, "obfs").as_deref())?;
            Some(SsPlugin::Obfs { tls, host: non_empty(&opts, "obfs-host") })
        }
        "v2ray-plugin" => {
            if non_empty(&opts, "mode").is_some_and(|m| m != "websocket") {
                return Err(Error::Unsupported("v2ray-plugin mode".into()));
            }
            Some(SsPlugin::V2ray {
                tls: opts.contains_key("tls"),
                host: non_empty(&opts, "host"),
                path: non_empty(&opts, "path").unwrap_or_else(|| "/".into()),
                mux: non_empty(&opts, "mux").is_none_or(|m| m != "0"),
            })
        }
        "shadow-tls" => return Err(Error::Unsupported(SHADOW_TLS_UNSUPPORTED.into())),
        _ => return Err(Error::Unsupported("shadowsocks plugin".into())),
    })
}

pub(crate) fn obfs_mode(mode: Option<&str>) -> Result<bool> {
    match mode {
        None | Some("" | "http") => Ok(false),
        Some("tls") => Ok(true),
        Some(_) => Err(Error::Unsupported("simple-obfs mode".into())),
    }
}

/// Common spelling differences of the ciphers in [`SS_METHODS`].
pub(crate) fn ss_method(raw: &str) -> Result<String> {
    let method = match raw.to_ascii_lowercase().as_str() {
        "chacha20-poly1305" => "chacha20-ietf-poly1305".to_string(),
        "xchacha20-poly1305" => "xchacha20-ietf-poly1305".to_string(),
        m => m.to_string(),
    };
    if !SS_METHODS.contains(&method.as_str()) {
        return Err(Error::Unsupported("Shadowsocks method".into()));
    }
    Ok(method)
}

pub fn parse_ss(link: &str) -> Result<Node> {
    let rest = &link[5..]; // after "ss://"
    let (rest, name) = match rest.split_once('#') {
        Some((r, n)) => (r, decode(n).trim().to_string()),
        None => (rest, String::new()),
    };
    let (rest, query) = match rest.split_once('?') {
        Some((r, q)) => (r, q),
        None => (rest, ""),
    };
    let mut plugin = None;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "plugin" => plugin = parse_plugin(&value)?,
            "shadow-tls" => return Err(Error::Unsupported(SHADOW_TLS_UNSUPPORTED.into())),
            _ => {}
        }
    }
    let rest = rest.trim_end_matches('/');
    // SIP002: base64(method:password)@host:port   or   method:password@host:port (2022 keys)
    // legacy: base64(method:password@host:port)
    let (userinfo, hostport) = match rest.rsplit_once('@') {
        Some((u, h)) => {
            let u = decode(u);
            let ui = if u.contains(':') {
                u
            } else {
                String::from_utf8(b64_any(&u).ok_or_else(|| Error::Parse("ss userinfo".into()))?)
                    .map_err(|_| Error::Parse("ss userinfo".into()))?
            };
            (ui, h.to_string())
        }
        None => {
            let full = String::from_utf8(b64_any(rest).ok_or_else(|| Error::Parse("ss body".into()))?)
                .map_err(|_| Error::Parse("ss body".into()))?;
            let (u, h) = full.rsplit_once('@').ok_or_else(|| Error::Parse("ss body".into()))?;
            (u.to_string(), h.to_string())
        }
    };
    let (method, password) = userinfo.split_once(':').ok_or_else(|| Error::Parse("ss method:password".into()))?;
    let method = ss_method(method)?;
    let (host, port) = hostport.rsplit_once(':').ok_or_else(|| Error::Parse("ss host:port".into()))?;
    let port: u16 = port.parse().map_err(|_| Error::Parse("ss port".into()))?;
    let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
    if host.is_empty() {
        return Err(Error::Parse("ss host".into()));
    }
    node(name, host, port, NodeKind::Shadowsocks { method, password: password.to_string(), plugin })
}

fn jstr(v: &Value, k: &str) -> Option<String> {
    match &v[k] {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn jbool_or_flag(v: &Value, k: &str) -> bool {
    match &v[k] {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_i64() == Some(1),
        Value::String(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
        _ => false,
    }
}

pub fn parse_vmess(link: &str) -> Result<Node> {
    // A share link is `vmess://<base64>#<name>`, and some clients append `?remarks=…` as well.
    // Neither is part of the payload: decoding the whole tail made every named link fail with
    // "vmess body is not base64" — and a name is exactly what a subscription provides, so every
    // vmess node from a subscription was skipped. `#` and `?` cannot occur in base64 (any alphabet),
    // so splitting on them first is safe.
    let rest = &link[8..];
    let (payload, frag) = match rest.split_once('#') { Some((p, f)) => (p, Some(f)), None => (rest, None) };
    let payload = payload.split('?').next().unwrap_or(payload);
    let raw = b64_any(payload).ok_or_else(|| Error::Parse("vmess body is not base64".into()))?;
    let v: Value = serde_json::from_slice(&raw).map_err(|_| Error::Parse("vmess body is not JSON".into()))?;
    let server = jstr(&v, "add").ok_or_else(|| Error::Parse("vmess add".into()))?;
    let port: u16 = jstr(&v, "port").and_then(|p| p.parse().ok()).ok_or_else(|| Error::Parse("vmess port".into()))?;
    let uuid = jstr(&v, "id").ok_or_else(|| Error::Parse("vmess id".into()))?;
    validate_uuid(&uuid)?;
    let alter_id = jstr(&v, "aid").and_then(|a| a.parse().ok()).unwrap_or(0);
    let cipher = jstr(&v, "scy").unwrap_or_else(|| "auto".into()).to_ascii_lowercase();
    if !VMESS_CIPHERS.contains(&cipher.as_str()) {
        return Err(Error::Unsupported("VMess cipher".into()));
    }
    let net = jstr(&v, "net").unwrap_or_else(|| "tcp".into()).to_ascii_lowercase();
    if net == "tcp" && jstr(&v, "type").map(|t| !t.eq_ignore_ascii_case("none")).unwrap_or(false) {
        return Err(Error::Unsupported("vmess tcp header".into()));
    }
    let (path, host) = (jstr(&v, "path"), jstr(&v, "host"));
    let transport =
        if net == "grpc" { transport_from("grpc", None, None, path)? } else { transport_from(&net, path, host.clone(), None)? };
    let insecure = jbool_or_flag(&v, "allowInsecure") || jbool_or_flag(&v, "skip-cert-verify");
    let tls_enabled = match &v["tls"] {
        Value::Bool(b) => *b,
        Value::Null => false,
        Value::String(_) | Value::Number(_) => match jstr(&v, "tls").map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("tls" | "true" | "1") => true,
            None | Some("none" | "false" | "0" | "") => false,
            Some(_) => return Err(Error::Unsupported("VMess TLS".into())),
        },
        _ => return Err(Error::Parse("VMess TLS must be a scalar".into())),
    };
    let tls = tls_enabled.then(|| Tls {
        sni: jstr(&v, "sni").or(host),
        fingerprint: jstr(&v, "fp"),
        alpn: jstr(&v, "alpn").map(|a| a.split(',').map(|s| s.trim().to_string()).collect()).unwrap_or_default(),
        insecure,
        reality: None,
    });
    // The fragment wins over the JSON `ps` field: it is what the subscription actually labels the
    // node with, and it is the one the user sees in every other client.
    let name = frag
        .map(decode)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| jstr(&v, "ps"))
        .unwrap_or_default();
    node(name, server, port, NodeKind::Vmess { uuid, alter_id, cipher, tls, transport })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subscription::parse_link;

    const U: &str = "11111111-2222-4333-8444-555555555555";

    #[test]
    fn vmess_rejects_non_scalar_tls_settings() {
        let payload = serde_json::json!({
            "add": "192.0.2.1",
            "port": 443,
            "id": U,
            "tls": { "enabled": true }
        });
        let link = format!("vmess://{}", STANDARD_NO_PAD.encode(payload.to_string()));
        assert!(parse_link(&link).unwrap_err().to_string().contains("VMess TLS must be a scalar"));
    }

    #[test]
    fn vmess_bool_tls_host_sni_and_skip_cert_verify() {
        let payload = serde_json::json!({
            "add": "203.0.113.50",
            "port": 443,
            "id": U,
            "aid": 0,
            "scy": "AUTO",
            "net": "WS",
            "host": "cdn.example.com",
            "path": "/ws",
            "tls": true,
            "skip-cert-verify": true
        })
        .to_string();
        let link = format!("vmess://{}#VM%20Bool", STANDARD_NO_PAD.encode(payload));
        let n = parse_link(&link).unwrap();
        assert_eq!(n.name, "VM Bool");
        assert!(n.is_insecure());
        match &n.kind {
            NodeKind::Vmess { cipher, tls: Some(t), transport: Transport::Ws { host, .. }, .. } => {
                assert_eq!(cipher, "auto");
                assert_eq!(t.sni.as_deref(), Some("cdn.example.com"));
                assert_eq!(host.as_deref(), Some("cdn.example.com"));
                assert!(t.insecure);
            }
            other => panic!("unexpected kind: {other:?}"),
        }
    }

    #[test]
    fn trojan() {
        let n = parse_link(
            "trojan://fakepw@trojan.example.com:443?sni=trojan.example.com&type=ws&path=%2Ft&allowInsecure=1#T%201",
        )
        .unwrap();
        assert_eq!(n.name, "T 1");
        assert!(n.is_insecure());
        assert!(matches!(n.kind, NodeKind::Trojan { transport: Transport::Ws { .. }, .. }));
    }

    #[test]
    fn ss_variants() {
        // SIP002 base64 userinfo
        let ui = STANDARD_NO_PAD.encode("aes-256-gcm:fakepw");
        let n = parse_link(&format!("ss://{ui}@203.0.113.20:8388#SS")).unwrap();
        assert!(
            matches!(&n.kind, NodeKind::Shadowsocks { method, password, .. } if method == "aes-256-gcm" && password == "fakepw")
        );
        // legacy whole-body base64
        let body = STANDARD.encode("chacha20-ietf-poly1305:pw@203.0.113.21:8388");
        assert_eq!(parse_link(&format!("ss://{body}#L")).unwrap().port, 8388);
        // 2022 plain userinfo
        let n = parse_link("ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@203.0.113.22:443#P").unwrap();
        assert_eq!(n.server, "203.0.113.22");
        assert!(parse_link(&format!("ss://{}@203.0.113.1:1#x", STANDARD.encode("rc4-md5:pw"))).is_err());
        for key in ["plugin", "plu%67in"] {
            assert!(parse_link(&format!("ss://{ui}@203.0.113.1:1/?{key}=unknown-plugin#x")).is_err());
        }
    }

    #[test]
    fn vmess() {
        let j = serde_json::json!({"v":"2","ps":"VM 美国","add":"vm.example.com","port":"443","id":U,"aid":"0","scy":"auto",
            "net":"ws","type":"none","host":"vm.example.com","path":"/vm","tls":"tls","sni":"vm.example.com"});
        let n = parse_link(&format!("vmess://{}", STANDARD.encode(j.to_string()))).unwrap();
        assert_eq!(n.name, "VM 美国");
        assert!(matches!(&n.kind, NodeKind::Vmess { tls: Some(_), transport: Transport::Ws { .. }, .. }));
        assert!(parse_link("vmess://not-base64!!").is_err());
    }

    /// Every vmess link a subscription hands out carries a `#name` fragment (that is how the node is
    /// labelled). Decoding the whole tail made all of them fail with "not base64", so a subscription
    /// silently skipped every vmess node it contained.
    #[test]
    fn vmess_with_a_name_fragment() {
        let j = serde_json::json!({"v":"2","ps":"from-json","add":"vm.example.com","port":"8443","id":U,"aid":"0",
            "scy":"auto","net":"tcp","type":"none","tls":""});
        let b64 = STANDARD.encode(j.to_string());
        // fragment only
        let n = parse_link(&format!("vmess://{b64}#VMess%20TCP")).unwrap();
        assert_eq!(n.name, "VMess TCP", "the fragment wins over the JSON ps");
        assert_eq!(n.port, 8443);
        assert!(matches!(&n.kind, NodeKind::Vmess { tls: None, transport: Transport::Tcp, .. }));
        // query before the fragment (some clients append remarks)
        let n = parse_link(&format!("vmess://{b64}?remarks=x#Q")).unwrap();
        assert_eq!(n.name, "Q");
        // an empty fragment falls back to the JSON `ps`
        let n = parse_link(&format!("vmess://{b64}#")).unwrap();
        assert_eq!(n.name, "from-json");
        // and no fragment still works
        let n = parse_link(&format!("vmess://{b64}")).unwrap();
        assert_eq!(n.name, "from-json");
        // a URL-safe payload with padding stripped must still decode
        let b64u = URL_SAFE_NO_PAD.encode(j.to_string());
        assert_eq!(parse_link(&format!("vmess://{b64u}#U")).unwrap().name, "U");
    }

    #[test]
    fn tuic() {
        let n = parse_link(&format!(
            "tuic://{U}:fakepw@203.0.113.30:443?congestion_control=bbr&alpn=h3&sni=t.example.com#TU"
        ))
        .unwrap();
        assert!(matches!(&n.kind, NodeKind::Tuic { tls, .. } if tls.alpn == vec!["h3"]));
    }
}

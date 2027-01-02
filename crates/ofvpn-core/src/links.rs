//! Third-party share links: `vmess://`, `trojan://`, `ss://` (SIP002 + legacy), `tuic://`.

use crate::error::{Error, Result};
use crate::node::{Node, NodeKind, Tls, Transport};
use crate::subscription::{
    alpn_of, common, decode, insecure_flag, non_empty, parse_positive_duration, split_early_data, validate_uuid,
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
pub const VMESS_CIPHERS: &[&str] = &["auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305", "aes-128-ctr"];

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
    Ok(match net.to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" => Transport::Tcp,
        "ws" => {
            let (path, ed) = split_early_data(&path.unwrap_or_else(|| "/".into()));
            Transport::Ws { path, host, max_early_data: ed }
        }
        "grpc" => Transport::Grpc { service_name: service.unwrap_or_default() },
        "httpupgrade" | "http-upgrade" => Transport::HttpUpgrade { path: path.unwrap_or_else(|| "/".into()), host },
        "xhttp" | "splithttp" => return Err(Error::Unsupported("transport xhttp".into())),
        other => return Err(Error::Unsupported(format!("transport {other}"))),
    })
}

fn q_transport(q: &HashMap<String, String>) -> Result<Transport> {
    if let Some(h) = non_empty(q, "headerType") {
        if !h.eq_ignore_ascii_case("none") {
            return Err(Error::Unsupported(format!("tcp headerType {h}")));
        }
    }
    transport_from(
        non_empty(q, "type").as_deref().unwrap_or("tcp"),
        non_empty(q, "path"),
        non_empty(q, "host"),
        non_empty(q, "serviceName"),
    )
}

fn q_tls(q: &HashMap<String, String>) -> Tls {
    Tls {
        sni: non_empty(q, "sni").or_else(|| non_empty(q, "peer")),
        fingerprint: non_empty(q, "fp"),
        alpn: alpn_of(q),
        insecure: insecure_flag(q),
    }
}

fn node(name: String, server: String, port: u16, kind: NodeKind) -> Node {
    Node { name, server, port, kind, source: String::new() }
}

pub fn parse_trojan(link: &str) -> Result<Node> {
    let c = common(link)?;
    let sec = non_empty(&c.q, "security").map(|s| s.to_ascii_lowercase());
    match sec.as_deref() {
        None | Some("tls") => {}
        Some(s) => return Err(Error::Unsupported(format!("trojan security {s}"))),
    }
    let password = match &c.password {
        Some(p) => format!("{}:{}", c.user, p),
        None => c.user.clone(),
    };
    let kind = NodeKind::Trojan { password, tls: q_tls(&c.q), transport: q_transport(&c.q)? };
    Ok(node(c.name, c.server, c.port, kind))
}

// Match manual node validation. An unknown congestion controller makes sing-box
// reject the entire configuration, including otherwise usable nodes.
pub(crate) fn tuic_modes(
    congestion: Option<String>,
    relay: Option<String>,
) -> Result<(Option<String>, Option<String>)> {
    let congestion = congestion.map(|s| s.to_ascii_lowercase());
    let relay = relay.map(|s| s.to_ascii_lowercase());
    if congestion.as_deref().is_some_and(|c| !matches!(c, "cubic" | "new_reno" | "bbr")) {
        return Err(Error::Unsupported("tuic congestion control".into()));
    }
    if relay.as_deref().is_some_and(|m| !matches!(m, "native" | "quic")) {
        return Err(Error::Unsupported("tuic UDP relay mode".into()));
    }
    Ok((congestion, relay))
}

pub fn parse_tuic(link: &str) -> Result<Node> {
    let c = common(link)?;
    let password = c
        .password
        .clone()
        .filter(|p| !p.trim().is_empty())
        .ok_or_else(|| Error::Parse("tuic requires uuid:password".into()))?;
    validate_uuid(&c.user, "tuic")?;
    let (congestion_control, udp_relay_mode) =
        tuic_modes(non_empty(&c.q, "congestion_control"), non_empty(&c.q, "udp_relay_mode"))?;
    let kind = NodeKind::Tuic { uuid: c.user, password, congestion_control, udp_relay_mode, tls: q_tls(&c.q) };
    Ok(node(c.name, c.server, c.port, kind))
}

pub fn parse_anytls(link: &str) -> Result<Node> {
    let u = url::Url::parse(link).map_err(|e| Error::Parse(format!("bad URL ({e})")))?;
    let host = u.host_str().ok_or_else(|| Error::Parse("missing host".into()))?;
    let server = crate::node::parse_server(&decode(host))?;
    // Per AnyTLS URI scheme, port is optional and defaults to 443; explicit :0 is rejected.
    let port = match u.port() {
        Some(0) => return Err(Error::Parse("missing or zero port".into())),
        Some(p) => p,
        None => 443,
    };
    let user = decode(u.username());
    if user.trim().is_empty() {
        return Err(Error::Parse("missing anytls password".into()));
    }
    let password = match u.password().map(decode) {
        Some(p) => format!("{user}:{p}"),
        None => user,
    };
    let q: HashMap<String, String> = u.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    let name = u.fragment().map(decode).unwrap_or_default().trim().to_string();
    // Per AnyTLS URI scheme, an IP literal in `sni` must not be sent as TLS ServerName.
    let sni = non_empty(&q, "sni").or_else(|| non_empty(&q, "peer")).filter(|v| v.parse::<std::net::IpAddr>().is_err());
    let tls = Tls {
        sni,
        fingerprint: non_empty(&q, "fp").or_else(|| non_empty(&q, "fingerprint")),
        alpn: alpn_of(&q),
        insecure: insecure_flag(&q),
    };
    let idle_session_check_interval = non_empty(&q, "idle_session_check_interval")
        .or_else(|| non_empty(&q, "idle-session-check-interval"))
        .map(|v| parse_positive_duration(&v, "anytls idle_session_check_interval"))
        .transpose()?;
    let idle_session_timeout = non_empty(&q, "idle_session_timeout")
        .or_else(|| non_empty(&q, "idle-session-timeout"))
        .map(|v| parse_positive_duration(&v, "anytls idle_session_timeout"))
        .transpose()?;
    let min_idle_session = non_empty(&q, "min_idle_session")
        .or_else(|| non_empty(&q, "min-idle-session"))
        .map(|v| {
            (!v.starts_with('+'))
                .then(|| v.parse::<u32>().ok())
                .flatten()
                .ok_or_else(|| Error::Parse("anytls min_idle_session invalid".into()))
        })
        .transpose()?;
    let kind = NodeKind::Anytls { password, tls, idle_session_check_interval, idle_session_timeout, min_idle_session };
    Ok(node(name, server, port, kind))
}

fn payload<'a>(link: &'a str, scheme: &str) -> Result<&'a str> {
    link.split_once("://")
        .filter(|(s, _)| s.eq_ignore_ascii_case(scheme))
        .map(|(_, body)| body)
        .ok_or_else(|| Error::Parse(format!("invalid {scheme} link")))
}

pub fn parse_ss(link: &str) -> Result<Node> {
    let rest = payload(link, "ss")?;
    let (rest, name) = match rest.split_once('#') {
        Some((r, n)) => (r, decode(n).trim().to_string()),
        None => (rest, String::new()),
    };
    let (rest, query) = match rest.split_once('?') {
        Some((r, q)) => (r, q),
        None => (rest, ""),
    };
    if url::form_urlencoded::parse(query.as_bytes()).any(|(k, _)| k.eq_ignore_ascii_case("plugin")) {
        return Err(Error::Unsupported("shadowsocks plugin".into()));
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
    if password.trim().is_empty() {
        return Err(Error::Parse("missing ss password".into()));
    }
    let method = method.to_ascii_lowercase();
    if !SS_METHODS.contains(&method.as_str()) {
        return Err(Error::Unsupported(format!("shadowsocks method {method}")));
    }
    let (host, port) = hostport.rsplit_once(':').ok_or_else(|| Error::Parse("ss host:port".into()))?;
    let port = crate::node::parse_port(port)?;
    let host = crate::node::parse_server(&decode(host))?;
    Ok(node(name, host, port, NodeKind::Shadowsocks { method, password: password.to_string() }))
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
    let rest = payload(link, "vmess")?;
    let (payload, frag) = match rest.split_once('#') {
        Some((p, f)) => (p, Some(f)),
        None => (rest, None),
    };
    let payload = payload.split('?').next().unwrap_or(payload);
    let raw = b64_any(payload).ok_or_else(|| Error::Parse("vmess body is not base64".into()))?;
    let v: Value = serde_json::from_slice(&raw).map_err(|_| Error::Parse("vmess body is not JSON".into()))?;
    let server = crate::node::parse_server(&jstr(&v, "add").ok_or_else(|| Error::Parse("vmess add".into()))?)?;
    let port = crate::node::parse_port(&jstr(&v, "port").ok_or_else(|| Error::Parse("vmess port".into()))?)?;
    let uuid = jstr(&v, "id").ok_or_else(|| Error::Parse("vmess id".into()))?;
    validate_uuid(&uuid, "vmess")?;
    let alter_id = jstr(&v, "aid").and_then(|a| a.parse().ok()).unwrap_or(0);
    let cipher = jstr(&v, "scy").unwrap_or_else(|| "auto".into()).to_ascii_lowercase();
    if !VMESS_CIPHERS.contains(&cipher.as_str()) {
        return Err(Error::Unsupported(format!("vmess cipher {cipher}")));
    }
    let net = jstr(&v, "net").unwrap_or_else(|| "tcp".into()).to_ascii_lowercase();
    if net == "tcp" && jstr(&v, "type").map(|t| !t.eq_ignore_ascii_case("none")).unwrap_or(false) {
        return Err(Error::Unsupported("vmess tcp header".into()));
    }
    let (path, host) = (jstr(&v, "path"), jstr(&v, "host"));
    let transport = if net == "grpc" {
        transport_from("grpc", None, None, path)?
    } else {
        transport_from(&net, path, host.clone(), None)?
    };
    let insecure =
        jbool_or_flag(&v, "allowInsecure") || jbool_or_flag(&v, "skip-cert-verify") || jbool_or_flag(&v, "insecure");
    let tls_enabled = match &v["tls"] {
        Value::Bool(b) => *b,
        Value::Null => false,
        _ => match jstr(&v, "tls").map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("tls" | "true" | "1") => true,
            None | Some("none" | "false" | "0" | "") => false,
            Some(o) => return Err(Error::Unsupported(format!("vmess tls {o}"))),
        },
    };
    let tls = tls_enabled.then(|| Tls {
        sni: jstr(&v, "sni").or(host),
        fingerprint: jstr(&v, "fp"),
        alpn: jstr(&v, "alpn")
            .map(|a| a.split(',').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect())
            .unwrap_or_default(),
        insecure,
    });
    // The fragment wins over the JSON `ps` field: it is what the subscription actually labels the
    // node with, and it is the one the user sees in every other client.
    let name = frag
        .map(decode)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| jstr(&v, "ps"))
        .unwrap_or_default();
    Ok(node(name, server, port, NodeKind::Vmess { uuid, alter_id, cipher, tls, transport }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subscription::parse_link;
    use crate::test_fixtures::fx;

    #[test]
    fn incomplete_scheme_is_a_parse_error() {
        assert!(parse_ss("ss").is_err());
        assert!(parse_vmess("vmess").is_err());
    }

    #[test]
    fn vmess_rejects_zero_port() {
        let body = STANDARD.encode(r#"{"add":"test-host","port":0,"id":"demo-id"}"#);
        let err = parse_vmess(&format!("vmess://{body}")).unwrap_err();
        assert!(err.to_string().contains("port"));
    }

    #[test]
    fn invalid_ids_report_the_right_protocol() {
        let err = parse_tuic("tuic://demo-id:sample-pw@test-host:443").unwrap_err();
        assert!(err.to_string().contains("tuic id"));
        let body = r#"proxies:
  - {type: vmess, server: test-host, port: 443, uuid: demo-id}"#;
        let r = crate::clash_yaml::parse(body).unwrap();
        assert!(r.warnings[0].contains("vmess id"));
    }

    #[test]
    fn ss_checks_host_port_and_password() {
        for endpoint in ["[::1:443", "::1]:443", "[test-host]:443", "test-host:80:443", "test-host:0", ":443"] {
            assert!(parse_ss(&format!("ss://aes-128-gcm:sample-pw@{endpoint}")).is_err(), "{endpoint}");
        }
        assert!(parse_ss("ss://aes-128-gcm:@test-host:443").is_err());
        let n = parse_ss("ss://aes-128-gcm:sample-pw@[::1]:443").unwrap();
        assert_eq!(n.server, "::1");
        assert_eq!(n.port, 443);
    }

    #[test]
    fn ss_decodes_host_and_plugin_key() {
        let link = "ss://aes-128-gcm:sample-pw@test%2Dhost:443";
        assert_eq!(parse_ss(link).unwrap().server, "test-host");
        assert!(matches!(parse_ss(&format!("{link}/?pl%75gin=demo")), Err(Error::Unsupported(_))));
    }

    #[allow(non_snake_case)]
    fn U() -> &'static str {
        crate::test_fixtures::fx("[[fake:uuid]]")
    }

    #[test]
    fn vmess_bool_tls_host_sni_and_skip_cert_verify() {
        let payload = serde_json::json!({
            "add": "[::1]",
            "alpn": "h2, ,",
            "port": 443,
            "id": U(),
            "aid": 0,
            "scy": "AUTO",
            "net": "WS",
            "host": "cdn.example.com",
            "path": "/ws",
            "tls": true,
            "skip-cert-verify": true
        })
        .to_string();
        let link = format!("vmess://{}#%20VM%20Bool%20", STANDARD_NO_PAD.encode(payload));
        let n = parse_link(&link).unwrap();
        assert_eq!(n.name, "VM Bool");
        assert_eq!(n.server, "::1");
        assert!(n.is_insecure());
        match &n.kind {
            NodeKind::Vmess { cipher, tls: Some(t), transport: Transport::Ws { host, .. }, .. } => {
                assert_eq!(cipher, "auto");
                assert_eq!(t.alpn, ["h2"]);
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
            matches!(&n.kind, NodeKind::Shadowsocks { method, password } if method == "aes-256-gcm" && password == "fakepw")
        );
        // legacy whole-body base64
        let body = STANDARD.encode("chacha20-ietf-poly1305:pw@203.0.113.21:8388");
        assert_eq!(parse_link(&format!("ss://{body}#L")).unwrap().port, 8388);
        // 2022 plain userinfo
        let n = parse_link(crate::test_fixtures::fx("ss://2022-blake3-aes-128-gcm:[[fake:ss2022]]@203.0.113.22:443#P"))
            .unwrap();
        assert_eq!(n.server, "203.0.113.22");
        assert!(parse_link(&format!("ss://{}@203.0.113.1:1#x", STANDARD.encode("rc4-md5:pw"))).is_err());
        assert!(parse_link(&format!("ss://{ui}@203.0.113.1:1/?plugin=obfs-local#x")).is_err());
    }

    #[test]
    fn vmess() {
        let j = serde_json::json!({"v":"2","ps":"VM 美国","add":"vm.example.com","port":"443","id":U(),"aid":"0","scy":"auto",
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
        let j = serde_json::json!({"v":"2","ps":"from-json","add":"vm.example.com","port":"8443","id":U(),"aid":"0",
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
    fn tuic_subscription_drops_unsupported_modes_and_normalizes_valid_ones() {
        let link = format!("tuic://{}:{}@192.0.2.1:443", U(), fx("[[fake:random]]"));
        let body = format!(
            "{link}?congestion_control=unknown\n{link}?udp_relay_mode=unknown\n{link}?congestion_control=BBR&udp_relay_mode=Quic"
        );
        let report = crate::subscription::parse_subscription(&body).unwrap();
        assert_eq!(report.skipped, ["TUIC", "TUIC"]);
        assert_eq!(report.nodes.len(), 1);
        let NodeKind::Tuic { congestion_control, udp_relay_mode, .. } = &report.nodes[0].kind else {
            panic!("expected TUIC");
        };
        assert_eq!(congestion_control.as_deref(), Some("bbr"));
        assert_eq!(udp_relay_mode.as_deref(), Some("quic"));
    }

    #[test]
    fn tuic() {
        let n = parse_link(&format!(
            "tuic://{fx_u}:fakepw@203.0.113.30:443?congestion_control=bbr&alpn=h3&sni=t.example.com#TU",
            fx_u = U()
        ))
        .unwrap();
        assert!(matches!(&n.kind, NodeKind::Tuic { tls, .. } if tls.alpn == vec!["h3"]));
        // Empty or whitespace password in tuic://uuid:@host:port must be rejected
        assert!(parse_tuic(&format!("tuic://{fx_u}:@test-host:443#Empty", fx_u = U())).is_err());
        assert!(parse_tuic(&format!("tuic://{fx_u}:%20@test-host:443#Blank", fx_u = U())).is_err());
    }

    #[test]
    fn case_insensitive_trojan_ss_plugin_and_vmess_insecure_flag() {
        let tr =
            parse_trojan("trojan://demo-pw@test-host:443?security=TLS&type=WS&headerType=NONE&path=/ws#T").unwrap();
        assert!(matches!(&tr.kind, NodeKind::Trojan { transport: Transport::Ws { path, .. }, .. } if path == "/ws"));
        assert!(matches!(parse_ss("ss://aes-128-gcm:demo-pw@test-host:443/?PLUGIN=obfs"), Err(Error::Unsupported(_))));
        let j = serde_json::json!({"add":"test-host","port":443,"id":U(),"tls":"tls","insecure":true});
        let vm = parse_vmess(&format!("vmess://{}", STANDARD.encode(j.to_string()))).unwrap();
        assert!(vm.is_insecure());
    }

    #[test]
    fn parses_anytls_links_with_defaults_and_options() {
        let n =
            parse_link("anytls://demo-pass@any.example.test/?sni=sni.example.test&alpn=h2,http/1.1&fp=chrome#Any%20HK")
                .unwrap();
        assert_eq!(n.name, "Any HK");
        assert_eq!(n.server, "any.example.test");
        assert_eq!(n.port, 443);
        assert_eq!(n.protocol(), "anytls");
        assert_eq!(n.group(), "AnyTLS");
        assert!(!n.is_insecure());
        assert!(matches!(
            &n.kind,
            NodeKind::Anytls { password, tls, idle_session_check_interval: None, idle_session_timeout: None, min_idle_session: None }
            if password == "demo-pass"
                && tls.sni.as_deref() == Some("sni.example.test")
                && tls.fingerprint.as_deref() == Some("chrome")
                && tls.alpn == vec!["h2", "http/1.1"]
        ));

        // IPv6 host, explicit port, IP literal sni stripped per spec, insecure=1, idle params
        let n2 = parse_link(
            "anytls://user:pass@[2001:db8::1]:8443/?sni=198.51.100.1&insecure=1&idle_session_check_interval=45&idle_session_timeout=60s&min_idle_session=2#IPv6"
        ).unwrap();
        assert_eq!(n2.server, "2001:db8::1");
        assert_eq!(n2.port, 8443);
        assert!(n2.is_insecure());
        assert!(matches!(
            &n2.kind,
            NodeKind::Anytls {
                password,
                tls,
                idle_session_check_interval: Some(ci),
                idle_session_timeout: Some(to),
                min_idle_session: Some(2),
            }
            if password == "user:pass" && tls.sni.is_none() && ci == "45s" && to == "60s"
        ));

        // Explicit zero port and missing password rejected
        assert!(parse_anytls("anytls://demo-pass@any.example.test:0#Zero").is_err());
        assert!(parse_anytls("anytls://any.example.test:443#NoPass").is_err());
    }

    #[test]
    fn parses_httpupgrade_and_rejects_xhttp_on_trojan_and_vmess() {
        let tr =
            parse_trojan("trojan://demo-pass@tr.example.test:443?type=httpupgrade&host=cdn.example.test&path=/hu#HU")
                .unwrap();
        assert!(matches!(
            &tr.kind,
            NodeKind::Trojan { transport: Transport::HttpUpgrade { path, host: Some(h) }, .. }
            if path == "/hu" && h == "cdn.example.test"
        ));

        let vm_hu = serde_json::json!({"add":"vm.example.test","port":443,"id":U(),"net":"httpupgrade","host":"cdn.example.test","path":"/vhu","tls":"tls"});
        let vm = parse_vmess(&format!("vmess://{}", STANDARD.encode(vm_hu.to_string()))).unwrap();
        assert!(matches!(
            &vm.kind,
            NodeKind::Vmess { transport: Transport::HttpUpgrade { path, host: Some(h) }, .. }
            if path == "/vhu" && h == "cdn.example.test"
        ));

        let err_tr = parse_trojan("trojan://demo-pass@tr.example.test:443?type=xhttp#XH").unwrap_err();
        assert!(matches!(err_tr, Error::Unsupported(ref m) if m == "transport xhttp"));
        let vm_xh =
            serde_json::json!({"add":"vm.example.test","port":443,"id":U(),"net":"splithttp","path":"/xh","tls":"tls"});
        let err_vm = parse_vmess(&format!("vmess://{}", STANDARD.encode(vm_xh.to_string()))).unwrap_err();
        assert!(matches!(err_vm, Error::Unsupported(ref m) if m == "transport xhttp"));
    }
}

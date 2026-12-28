//! Clash / mihomo YAML subscriptions: only the `proxies:` list is read. Rules, DNS, scripts,
//! proxy-groups and providers are ignored on purpose — ofVPN always uses its own routing,
//! kill switch and DNS.

use crate::error::{Error, Result};
use crate::node::{Node, NodeKind, Tls, Transport, VlessSecurity};
use crate::subscription::{pin_to_certificate_sha256, validate_uuid, ParseReport};
use serde_yaml::Value;

pub fn looks_like_clash(body: &str) -> bool {
    body.lines().any(|l| l.starts_with("proxies:"))
        || body.trim_start().starts_with("{\"proxies\"")
        || (body.trim_start().starts_with('{') && body.contains("\"proxies\""))
}

fn s(v: &Value, k: &str) -> Option<String> {
    match v.get(k)? {
        // Whitespace inside a quoted password is part of the credential.
        Value::String(x) if matches!(k, "password" | "auth" | "obfs-password") && !x.trim().is_empty() => {
            Some(x.clone())
        }
        Value::String(x) if !x.trim().is_empty() => Some(x.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}
fn b(v: &Value, k: &str) -> bool {
    matches!(v.get(k), Some(Value::Bool(true)))
}
fn list(v: &Value, k: &str) -> Vec<String> {
    match v.get(k) {
        Some(Value::Sequence(a)) => {
            a.iter().filter_map(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect()
        }
        Some(Value::String(x)) => x.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        _ => vec![],
    }
}

fn transport(p: &Value) -> Result<Transport> {
    let net = s(p, "network").unwrap_or_else(|| "tcp".into()).to_ascii_lowercase();
    Ok(match net.as_str() {
        "tcp" => Transport::Tcp,
        "ws" => {
            let o = p.get("ws-opts").cloned().unwrap_or(Value::Null);
            let host = o.get("headers").and_then(|h| s(h, "Host").or_else(|| s(h, "host")));
            let raw = s(&o, "path").unwrap_or_else(|| "/".into());
            let (path, ed) = crate::subscription::split_early_data(&raw);
            let med = o.get("max-early-data").and_then(Value::as_u64).map(|x| x as u32).or(ed);
            Transport::Ws { path, host, max_early_data: med }
        }
        "grpc" => {
            let o = p.get("grpc-opts").cloned().unwrap_or(Value::Null);
            Transport::Grpc { service_name: s(&o, "grpc-service-name").unwrap_or_default() }
        }
        other => return Err(Error::Unsupported(format!("transport {other}"))),
    })
}

fn tls(p: &Value, sni_key: &str) -> Tls {
    let alt_key = if sni_key == "servername" { "sni" } else { "servername" };
    Tls {
        sni: s(p, sni_key).or_else(|| s(p, alt_key)),
        fingerprint: s(p, "client-fingerprint"),
        alpn: list(p, "alpn"),
        insecure: b(p, "skip-cert-verify"),
    }
}

pub fn parse_proxy(p: &Value) -> Result<Node> {
    let ty = s(p, "type").ok_or_else(|| Error::Parse("proxy without type".into()))?.to_ascii_lowercase();
    let name = s(p, "name").unwrap_or_default();
    let server =
        crate::node::parse_server(&s(p, "server").ok_or_else(|| Error::Parse("proxy without server".into()))?)?;
    let port = crate::node::parse_port(&s(p, "port").ok_or_else(|| Error::Parse("proxy without port".into()))?)?;
    if p.get("plugin").is_some() {
        return Err(Error::Unsupported(format!("{ty} plugin")));
    }
    let kind = match ty.as_str() {
        "vless" => {
            let uuid = s(p, "uuid").ok_or_else(|| Error::Parse("vless uuid".into()))?;
            validate_uuid(&uuid, &ty)?;
            let security = if let Some(r) = p.get("reality-opts") {
                VlessSecurity::Reality {
                    sni: s(p, "servername").ok_or_else(|| Error::Parse("reality servername".into()))?,
                    public_key: s(r, "public-key").ok_or_else(|| Error::Parse("reality public-key".into()))?,
                    short_id: s(r, "short-id").unwrap_or_default(),
                    fingerprint: s(p, "client-fingerprint").unwrap_or_else(|| "chrome".into()),
                }
            } else if b(p, "tls") {
                let t = tls(p, "servername");
                VlessSecurity::Tls { sni: t.sni, fingerprint: t.fingerprint, alpn: t.alpn, insecure: t.insecure }
            } else {
                VlessSecurity::None
            };
            let flow = s(p, "flow");
            if flow.as_deref().is_some_and(|f| f != "xtls-rprx-vision") {
                return Err(Error::Unsupported("vless flow".into()));
            }
            let transport = transport(p)?;
            // Same rules as the share-link path (`subscription::parse_link`): a combination the
            // generator cannot express has to be skipped here too, otherwise it reaches the
            // generated config and sing-box refuses the whole file — one bad node in a Clash
            // subscription would make every node unusable.
            if matches!(security, VlessSecurity::Reality { .. })
                && !matches!(transport, Transport::Tcp | Transport::Grpc { .. })
            {
                return Err(Error::Unsupported("reality over this transport".into()));
            }
            if flow.is_some() && !matches!(transport, Transport::Tcp) {
                return Err(Error::Unsupported("xtls-rprx-vision requires tcp".into()));
            }
            NodeKind::Vless { uuid, flow, security, transport }
        }
        "vmess" => {
            let uuid = s(p, "uuid").ok_or_else(|| Error::Parse("vmess uuid".into()))?;
            validate_uuid(&uuid, &ty)?;
            let cipher = s(p, "cipher").unwrap_or_else(|| "auto".into());
            if !crate::links::VMESS_CIPHERS.contains(&cipher.as_str()) {
                return Err(Error::Unsupported(format!("vmess cipher {cipher}")));
            }
            NodeKind::Vmess {
                uuid,
                alter_id: s(p, "alterId").and_then(|a| a.parse().ok()).unwrap_or(0),
                cipher,
                tls: b(p, "tls").then(|| tls(p, "servername")),
                transport: transport(p)?,
            }
        }
        "trojan" => NodeKind::Trojan {
            password: s(p, "password").ok_or_else(|| Error::Parse("trojan password".into()))?,
            tls: tls(p, "sni"),
            transport: transport(p)?,
        },
        "ss" => {
            let method = s(p, "cipher").ok_or_else(|| Error::Parse("ss cipher".into()))?.to_ascii_lowercase();
            if !crate::links::SS_METHODS.contains(&method.as_str()) {
                return Err(Error::Unsupported(format!("shadowsocks method {method}")));
            }
            NodeKind::Shadowsocks {
                method,
                password: s(p, "password").ok_or_else(|| Error::Parse("ss password".into()))?,
            }
        }
        "hysteria2" | "hy2" => {
            let obfs_password = match s(p, "obfs").as_deref() {
                None => None,
                Some("salamander") => Some(s(p, "obfs-password").ok_or_else(|| Error::Parse("obfs-password".into()))?),
                Some(o) => return Err(Error::Unsupported(format!("hysteria2 obfs {o}"))),
            };
            // mihomo `fingerprint` = hex SHA-256 of the server certificate
            let certificate_sha256 = match s(p, "fingerprint") {
                Some(f) => Some(pin_to_certificate_sha256(&f)?),
                None => None,
            };
            let server_ports = match s(p, "ports") {
                Some(ports) => crate::subscription::parse_hy2_server_ports(&ports)?,
                None => Vec::new(),
            };
            let hop_interval = if server_ports.is_empty() {
                None
            } else {
                match s(p, "hop-interval").or_else(|| s(p, "hop_interval")) {
                    Some(v) => Some(crate::subscription::parse_hy2_hop_interval(&v)?),
                    None => Some("30s".into()),
                }
            };
            let default_up_mbps = s(p, "up").or_else(|| s(p, "upmbps")).and_then(|v| crate::subscription::parse_hy2_mbps(&v));
            let default_down_mbps =
                s(p, "down").or_else(|| s(p, "downmbps")).and_then(|v| crate::subscription::parse_hy2_mbps(&v));
            NodeKind::Hysteria2 {
                password: s(p, "password")
                    .or_else(|| s(p, "auth"))
                    .ok_or_else(|| Error::Parse("hysteria2 password".into()))?,
                sni: s(p, "sni"),
                certificate_sha256,
                public_key_sha256: None,
                obfs_password,
                insecure: b(p, "skip-cert-verify"),
                default_up_mbps,
                default_down_mbps,
                server_ports,
                hop_interval,
            }
        }
        "tuic" => {
            let uuid = s(p, "uuid").ok_or_else(|| Error::Parse("tuic uuid (v5 only)".into()))?;
            validate_uuid(&uuid, &ty)?;
            NodeKind::Tuic {
                uuid,
                password: s(p, "password").ok_or_else(|| Error::Parse("tuic password".into()))?,
                congestion_control: s(p, "congestion-controller"),
                udp_relay_mode: s(p, "udp-relay-mode"),
                tls: tls(p, "sni"),
            }
        }
        other => return Err(Error::Unsupported(format!("clash proxy type {other}"))),
    };
    Ok(Node { name, server, port, kind, source: String::new() })
}

pub fn parse(body: &str) -> Result<ParseReport> {
    let doc: Value = serde_yaml::from_str(body).map_err(|_| Error::Parse("invalid Clash YAML".into()))?;
    let proxies =
        doc.get("proxies").and_then(Value::as_sequence).ok_or_else(|| Error::Parse("no proxies list".into()))?;
    let mut r = ParseReport::default();
    for k in ["rules", "dns", "script", "proxy-groups", "rule-providers", "proxy-providers", "hosts", "tun"] {
        if doc.get(k).is_some() {
            r.ignored.push(k.to_string());
        }
    }
    for (i, p) in proxies.iter().enumerate() {
        match parse_proxy(p) {
            Ok(n) => r.nodes.push(n),
            Err(e) => {
                let name = s(p, "name").map(|n| format!(" ({n})")).unwrap_or_default();
                r.warnings.push(format!("proxy {}{name}: skipped: {e}", i + 1));
                r.skipped.push(crate::subscription::proto_label(&s(p, "type").unwrap_or_default()));
            }
        }
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    const Y: &str = r#"
mixed-port: 7890
dns: { enable: true, nameserver: [8.8.8.8] }
proxies:
  - { name: "R 美国", type: vless, server: 203.0.113.40, port: 443, uuid: 11111111-2222-4333-8444-555555555555, network: tcp, tls: true, flow: xtls-rprx-vision, servername: www.example.com, client-fingerprint: chrome, reality-opts: { public-key: KwCWMwCr2rwe2u9xZYhI_0jmfLegjD45pwJ-Zg0PgwA, short-id: 0123abcd } }
  - name: WS
    type: vmess
    server: vm.example.com
    port: 443
    uuid: 11111111-2222-4333-8444-555555555555
    alterId: 0
    cipher: auto
    tls: true
    servername: vm.example.com
    network: ws
    ws-opts: { path: /v, headers: { Host: vm.example.com } }
  - { name: TJ, type: trojan, server: tj.example.com, port: 443, password: fakepw, sni: tj.example.com, skip-cert-verify: true }
  - { name: SS, type: ss, server: 203.0.113.41, port: 8388, cipher: aes-128-gcm, password: fakepw }
  - { name: SSR, type: ssr, server: 203.0.113.42, port: 1, cipher: none, password: x }
  - { name: OB, type: ss, server: 203.0.113.43, port: 1, cipher: aes-128-gcm, password: x, plugin: obfs }
  - { name: H, type: hysteria2, server: 203.0.113.44, port: 443, password: fakepw, sni: h.example.com, fingerprint: "eda0fae9136d58b0f0e6ea1cd87973010a5b42b846b7c30d10ff97c212495d45" }
  - { name: TU, type: tuic, server: 203.0.113.45, port: 443, uuid: 11111111-2222-4333-8444-555555555555, password: fakepw, alpn: [h3], congestion-controller: bbr }
rules:
  - MATCH,DIRECT
"#;

    #[test]
    fn quoted_passwords_keep_spaces_but_blank_passwords_are_skipped() {
        let r = parse(
            "proxies:
  - {type: trojan, server: test-host, port: 443, password: ' sample-pw '}
  - {type: trojan, server: test-host, port: 443, password: '  '}",
        )
        .unwrap();
        assert_eq!(r.skipped.len(), 1);
        assert!(matches!(&r.nodes[0].kind, NodeKind::Trojan { password, .. } if password == " sample-pw "));
    }

    #[test]
    fn yaml_validates_endpoints_and_omits_empty_alpn() {
        let r = parse(
            "proxies:
  - {type: trojan, server: '[::1]', port: 443, password: sample-pw, alpn: [' h2 ', '']}
  - {type: trojan, server: test-host, port: 0, password: sample-pw}
  - {type: trojan, server: '[::1', port: 443, password: sample-pw}",
        )
        .unwrap();
        assert_eq!(r.skipped.len(), 2);
        assert_eq!(r.nodes[0].server, "::1");
        assert!(matches!(&r.nodes[0].kind, NodeKind::Trojan { tls, .. } if tls.alpn == ["h2"]));
    }

    #[test]
    fn parses_and_ignores_rest() {
        assert!(looks_like_clash(Y));
        let r = parse(Y).unwrap();
        assert_eq!(r.nodes.len(), 6, "{:?}", r.warnings);
        assert_eq!(r.warnings.len(), 2);
        assert_eq!(r.skipped, vec!["SSR", "SS"]);
        assert_eq!(r.ignored, vec!["rules", "dns"]);
        assert_eq!(r.nodes[0].group(), "REALITY");
        assert!(r.nodes[2].is_insecure());
        assert!(
            matches!(&r.nodes[4].kind, NodeKind::Hysteria2 { certificate_sha256: Some(c), .. } if c == "7aD66RNtWLDw5uoc2HlzAQpbQrhGt8MNEP+XwhJJXUU=")
        );
        // nothing from rules/dns leaks into nodes
        assert!(r.nodes.iter().all(|n| n.name != "MATCH"));
    }

    #[test]
    fn json_flow_style_like_our_mihomo_output() {
        let j = r#"{"proxies": [{"name": "A", "type": "trojan", "server": "a.example.com", "port": 443, "password": "p"}], "rules": ["MATCH,PROXY"]}"#;
        assert!(looks_like_clash(j));
        assert_eq!(parse(j).unwrap().nodes.len(), 1);
    }

    #[test]
    fn vmess_with_uppercase_ws_and_sni_fallback() {
        let y = "proxies:\n  - { name: VM2, type: vmess, server: 203.0.113.49, port: 443, uuid: 11111111-2222-4333-8444-555555555555, tls: true, sni: sni.example.com, network: WS, ws-opts: { path: /ws } }\n";
        let r = parse(y).unwrap();
        assert_eq!(r.nodes.len(), 1);
        match &r.nodes[0].kind {
            NodeKind::Vmess { tls: Some(t), transport: Transport::Ws { path, .. }, .. } => {
                assert_eq!(t.sni.as_deref(), Some("sni.example.com"));
                assert_eq!(path, "/ws");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn hysteria2_yaml_parses_ports_hop_interval_and_bandwidth() {
        let y = "proxies:\n  - { name: HHop, type: hysteria2, server: h.example.com, port: 443, ports: \"20000-50000\", hop-interval: 30, up: \"50 Mbps\", down: \"200 Mbps\", password: fakepw, sni: h.example.com }\n";
        let r = parse(y).unwrap();
        assert_eq!(r.nodes.len(), 1);
        match &r.nodes[0].kind {
            NodeKind::Hysteria2 {
                default_up_mbps,
                default_down_mbps,
                server_ports,
                hop_interval,
                ..
            } => {
                assert_eq!(*default_up_mbps, Some(50));
                assert_eq!(*default_down_mbps, Some(200));
                assert_eq!(server_ports, &vec!["20000:50000".to_string()]);
                assert_eq!(hop_interval.as_deref(), Some("30s"));
            }
            other => panic!("{other:?}"),
        }
    }
}

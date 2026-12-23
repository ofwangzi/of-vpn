//! Clash / mihomo YAML subscriptions: only the `proxies:` list is read. Rules, DNS, scripts,
//! proxy-groups and providers are ignored on purpose — ofVPN always uses its own routing,
//! kill switch and DNS.

use crate::error::{Error, Result};
use crate::node::{Node, NodeKind, Reality, SsPlugin, Tls, Transport, VlessSecurity};
use crate::subscription::{
    hop_settings, parse_hy2_mbps, pin_to_certificate_sha256, validate_uuid, ParseReport, CERT_PIN_UNSUPPORTED,
    SHADOW_TLS_UNSUPPORTED, XHTTP_UNSUPPORTED,
};
use serde_yaml::Value;

pub fn looks_like_clash(body: &str) -> bool {
    clash_document(body).is_some()
}

fn clash_document(body: &str) -> Option<Result<Value>> {
    if !body.contains("proxies") {
        return None;
    }
    match serde_yaml::from_str::<Value>(body) {
        Ok(doc) if doc.get("proxies").is_some() => Some(Ok(doc)),
        Err(_) => {
            let has_proxy_key = body.lines().any(|line| {
                line.split_once(':').is_some_and(|(key, _)| matches!(key.trim_end(), "proxies" | "'proxies'" | "\"proxies\""))
            });
            (has_proxy_key || body.trim_start().starts_with('{')).then(|| Err(Error::Parse("invalid Clash YAML".into())))
        }
        _ => None,
    }
}

fn s(v: &Value, k: &str) -> Option<String> {
    match v.get(k)? {
        Value::String(x) if !x.trim().is_empty() => Some(x.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}
fn credential(v: &Value, key: &str) -> Option<String> {
    match v.get(key)? {
        Value::String(value) if !value.is_empty() => Some(value.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn optional_text<'a>(v: &'a Value, key: &str) -> Result<Option<&'a str>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.trim())),
        _ => Err(Error::Parse(format!("{key} must be a string"))),
    }
}

fn b(v: &Value, key: &str) -> Result<bool> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(Value::String(value)) if value.trim().eq_ignore_ascii_case("true") => Ok(true),
        Some(Value::String(value)) if value.trim().eq_ignore_ascii_case("false") => Ok(false),
        _ => Err(Error::Parse(format!("{key} must be a boolean"))),
    }
}
fn list(v: &Value, k: &str) -> Vec<String> {
    match v.get(k) {
        Some(Value::Sequence(a)) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
        Some(Value::String(x)) => x.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        _ => vec![],
    }
}

fn transport(p: &Value) -> Result<Transport> {
    let net = optional_text(p, "network")?.filter(|v| !v.is_empty()).unwrap_or("tcp").to_ascii_lowercase();
    Ok(match net.as_str() {
        "tcp" => Transport::Tcp,
        "ws" => {
            let o = p.get("ws-opts").cloned().unwrap_or(Value::Null);
            let host = o.get("headers").and_then(|h| s(h, "Host").or_else(|| s(h, "host")));
            let raw = s(&o, "path").unwrap_or_else(|| "/".into());
            let (path, ed) = crate::subscription::split_early_data(&raw);
            if b(&o, "v2ray-http-upgrade")? {
                return Ok(Transport::HttpUpgrade { path, host });
            }
            let med = o.get("max-early-data").and_then(Value::as_u64).map(|x| x as u32).or(ed);
            Transport::Ws { path, host, max_early_data: med }
        }
        "grpc" => {
            let o = p.get("grpc-opts").cloned().unwrap_or(Value::Null);
            Transport::Grpc { service_name: s(&o, "grpc-service-name").unwrap_or_default() }
        }
        "h2" => {
            let o = p.get("h2-opts").cloned().unwrap_or(Value::Null);
            Transport::H2 { path: s(&o, "path").unwrap_or_else(|| "/".into()), hosts: list(&o, "host") }
        }
        "xhttp" | "splithttp" => return Err(Error::Unsupported(XHTTP_UNSUPPORTED.into())),
        _ => return Err(Error::Unsupported("Clash transport".into())),
    })
}

fn tls(p: &Value, sni_key: &str) -> Result<Tls> {
    let alt_key = if sni_key == "servername" { "sni" } else { "servername" };
    let sni = s(p, sni_key).or_else(|| s(p, alt_key));
    let fingerprint = s(p, "client-fingerprint");
    if let Some(r) = p.get("reality-opts").filter(|opts| !opts.is_null()) {
        return Ok(Tls {
            sni: Some(sni.ok_or_else(|| Error::Parse("reality servername".into()))?),
            fingerprint,
            reality: Some(Reality {
                public_key: s(r, "public-key").ok_or_else(|| Error::Parse("reality public-key".into()))?,
                short_id: s(r, "short-id").unwrap_or_default(),
            }),
            ..Tls::default()
        });
    }
    reject_unsupported_certificates(p)?;
    Ok(Tls { sni, fingerprint, alpn: list(p, "alpn"), insecure: b(p, "skip-cert-verify")?, reality: None })
}

/// Settings that decide whether the server is trusted (or trusts us) and that this core cannot
/// honour. Dropping them silently would import a line that fails for no visible reason.
fn reject_unsupported_certificates(p: &Value) -> Result<()> {
    // Some providers put a browser name in `fingerprint`; only a hash is a pin.
    if s(p, "fingerprint").is_some_and(|f| pin_to_certificate_sha256(&f).is_ok()) {
        return Err(Error::Unsupported(CERT_PIN_UNSUPPORTED.into()));
    }
    if s(p, "certificate").is_some() && s(p, "private-key").is_some() {
        return Err(Error::Unsupported("client certificate".into()));
    }
    Ok(())
}

fn enabled(p: &Value, key: &str) -> Result<bool> {
    p.get(key).map_or(Ok(false), |o| b(o, "enabled"))
}

fn ss_plugin(p: &Value) -> Result<Option<SsPlugin>> {
    let o = p.get("plugin-opts").cloned().unwrap_or(Value::Null);
    Ok(match optional_text(p, "plugin")? {
        None | Some("") => None,
        Some("obfs") => {
            Some(SsPlugin::Obfs { tls: crate::links::obfs_mode(s(&o, "mode").as_deref())?, host: s(&o, "host") })
        }
        Some("v2ray-plugin") => {
            if s(&o, "mode").is_some_and(|m| m != "websocket") || b(&o, "v2ray-http-upgrade")? {
                return Err(Error::Unsupported("v2ray-plugin mode".into()));
            }
            // The core's plugin always verifies the certificate.
            if b(&o, "skip-cert-verify")? {
                return Err(Error::Unsupported("v2ray-plugin without certificate verification".into()));
            }
            reject_unsupported_certificates(&o)?;
            Some(SsPlugin::V2ray {
                tls: b(&o, "tls")?,
                host: s(&o, "host"),
                path: s(&o, "path").unwrap_or_else(|| "/".into()),
                mux: o.get("mux").is_none_or(|m| m.is_null()) || b(&o, "mux")?,
            })
        }
        Some("shadow-tls") => return Err(Error::Unsupported(SHADOW_TLS_UNSUPPORTED.into())),
        Some(_) => return Err(Error::Unsupported("Clash plugin".into())),
    })
}

fn hopping(p: &Value) -> Result<(Vec<String>, Option<String>)> {
    match s(p, "ports") {
        Some(ports) => hop_settings(&ports, s(p, "hop-interval").or_else(|| s(p, "hop_interval"))),
        None => Ok((Vec::new(), None)),
    }
}

fn mbps(p: &Value, keys: [&str; 2]) -> Option<u32> {
    s(p, keys[0]).or_else(|| s(p, keys[1])).and_then(|v| parse_hy2_mbps(&v))
}

pub fn parse_proxy(p: &Value) -> Result<Node> {
    let ty = s(p, "type").ok_or_else(|| Error::Parse("proxy without type".into()))?.to_ascii_lowercase();
    let name = s(p, "name").unwrap_or_default();
    let server = s(p, "server").ok_or_else(|| Error::Parse("proxy without server".into()))?;
    let hops = matches!(ty.as_str(), "hysteria2" | "hy2" | "hysteria");
    let port: u16 = s(p, "port")
        // with port hopping the single port is optional
        .or_else(|| s(p, "ports").filter(|_| hops)?.split([',', '-', ':']).next().map(|x| x.trim().to_string()))
        .and_then(|x| x.parse().ok())
        .ok_or_else(|| Error::Parse("proxy without port".into()))?;
    if ty != "ss" && optional_text(p, "plugin")?.is_some_and(|v| !v.is_empty()) {
        return Err(Error::Unsupported("Clash plugin".into()));
    }
    let kind = match ty.as_str() {
        "vless" => {
            crate::subscription::validate_vless_encryption(optional_text(p, "encryption")?)?;
            let uuid = s(p, "uuid").ok_or_else(|| Error::Parse("vless uuid".into()))?;
            validate_uuid(&uuid)?;
            let security = if let Some(r) = p.get("reality-opts").filter(|opts| !opts.is_null()) {
                VlessSecurity::Reality {
                    sni: s(p, "servername")
                        .or_else(|| s(p, "sni"))
                        .ok_or_else(|| Error::Parse("reality servername".into()))?,
                    public_key: s(r, "public-key").ok_or_else(|| Error::Parse("reality public-key".into()))?,
                    short_id: s(r, "short-id").unwrap_or_default(),
                    fingerprint: s(p, "client-fingerprint").unwrap_or_else(|| "chrome".into()),
                }
            } else if b(p, "tls")? {
                let t = tls(p, "servername")?;
                VlessSecurity::Tls { sni: t.sni, fingerprint: t.fingerprint, alpn: t.alpn, insecure: t.insecure }
            } else {
                VlessSecurity::None
            };
            let flow = crate::subscription::vless_flow(optional_text(p, "flow")?.map(str::to_owned))?;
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
            validate_uuid(&uuid)?;
            let cipher = optional_text(p, "cipher")?.filter(|value| !value.is_empty()).unwrap_or("auto").to_ascii_lowercase();
            if !crate::links::VMESS_CIPHERS.contains(&cipher.as_str()) {
                return Err(Error::Unsupported("VMess cipher".into()));
            }
            NodeKind::Vmess {
                uuid,
                alter_id: s(p, "alterId").and_then(|a| a.parse().ok()).unwrap_or(0),
                cipher,
                tls: b(p, "tls")?.then(|| tls(p, "servername")).transpose()?,
                transport: transport(p)?,
            }
        }
        "trojan" => {
            if enabled(p, "ss-opts")? {
                return Err(Error::Unsupported("Trojan with Shadowsocks encryption".into()));
            }
            NodeKind::Trojan {
                password: credential(p, "password").ok_or_else(|| Error::Parse("trojan password".into()))?,
                tls: tls(p, "sni")?,
                transport: transport(p)?,
            }
        }
        "anytls" => NodeKind::AnyTls {
            password: credential(p, "password").ok_or_else(|| Error::Parse("anytls password".into()))?,
            tls: tls(p, "sni")?,
        },
        "hysteria" => {
            if optional_text(p, "protocol")?.is_some_and(|v| !matches!(v, "" | "udp")) {
                return Err(Error::Unsupported("hysteria protocol".into()));
            }
            let auth = match credential(p, "auth-str").or_else(|| credential(p, "auth_str")) {
                Some(a) => Some(a),
                // `auth` is the same secret in base64
                None => credential(p, "auth")
                    .map(|a| {
                        crate::links::b64_any(&a)
                            .and_then(|raw| String::from_utf8(raw).ok())
                            .ok_or_else(|| Error::Parse("hysteria auth".into()))
                    })
                    .transpose()?,
            };
            let speed = || Error::Parse("hysteria needs upload and download speeds".into());
            let (server_ports, hop_interval) = hopping(p)?;
            NodeKind::Hysteria {
                auth,
                obfs: credential(p, "obfs"),
                up_mbps: mbps(p, ["up", "up-speed"]).ok_or_else(speed)?,
                down_mbps: mbps(p, ["down", "down-speed"]).ok_or_else(speed)?,
                server_ports,
                hop_interval,
                tls: tls(p, "sni")?,
            }
        }
        "ss" => {
            let method = crate::links::ss_method(&s(p, "cipher").ok_or_else(|| Error::Parse("ss cipher".into()))?)?;
            NodeKind::Shadowsocks {
                method,
                plugin: ss_plugin(p)?,
                password: credential(p, "password").ok_or_else(|| Error::Parse("ss password".into()))?,
            }
        }
        "hysteria2" | "hy2" => {
            let obfs_password = match optional_text(p, "obfs")? {
                None | Some("") => None,
                Some("salamander") => Some(credential(p, "obfs-password").ok_or_else(|| Error::Parse("obfs-password".into()))?),
                Some(_) => return Err(Error::Unsupported("Hysteria2 obfs".into())),
            };
            // mihomo `fingerprint` = hex SHA-256 of the server certificate
            let certificate_sha256 = optional_text(p, "fingerprint")?
                .filter(|pin| !pin.is_empty())
                .map(pin_to_certificate_sha256)
                .transpose()?;
            let insecure = b(p, "skip-cert-verify")? && certificate_sha256.is_none();
            let (server_ports, hop_interval) = hopping(p)?;
            let default_up_mbps = mbps(p, ["up", "upmbps"]);
            let default_down_mbps = mbps(p, ["down", "downmbps"]);
            NodeKind::Hysteria2 {
                password: credential(p, "password")
                    .or_else(|| credential(p, "auth"))
                    .ok_or_else(|| Error::Parse("hysteria2 password".into()))?,
                sni: s(p, "sni"),
                certificate_sha256,
                public_key_sha256: None,
                obfs_password,
                insecure,
                default_up_mbps,
                default_down_mbps,
                server_ports,
                hop_interval,
            }
        }
        "tuic" => {
            let uuid = s(p, "uuid").ok_or_else(|| Error::Parse("tuic uuid (v5 only)".into()))?;
            validate_uuid(&uuid)?;
            NodeKind::Tuic {
                uuid,
                password: credential(p, "password").ok_or_else(|| Error::Parse("tuic password".into()))?,
                congestion_control: s(p, "congestion-controller"),
                udp_relay_mode: s(p, "udp-relay-mode"),
                tls: tls(p, "sni")?,
            }
        }
        _ => return Err(Error::Unsupported("Clash proxy type".into())),
    };
    if !matches!(&kind, NodeKind::Hysteria2 { server_ports, .. } | NodeKind::Hysteria { server_ports, .. } if !server_ports.is_empty()) {
        crate::subscription::validate_direct_port(port)?;
    }
    let mut node = Node { name, server, port, kind, source: String::new() };
    crate::normalize::normalize(&mut node)?;
    Ok(node)
}

pub(crate) fn parse_if_clash(body: &str) -> Option<Result<ParseReport>> {
    clash_document(body).map(|doc| doc.and_then(parse_document))
}

pub fn parse(body: &str) -> Result<ParseReport> {
    let doc: Value = serde_yaml::from_str(body).map_err(|_| Error::Parse("invalid Clash YAML".into()))?;
    parse_document(doc)
}

fn parse_document(mut doc: Value) -> Result<ParseReport> {
    let mut r = ParseReport::default();
    for k in ["rules", "dns", "script", "proxy-groups", "rule-providers", "proxy-providers", "hosts", "tun"] {
        if doc.get(k).is_some() {
            r.ignored.push(k.to_string());
        }
    }
    let proxies =
        doc.get_mut("proxies").and_then(Value::as_sequence_mut).ok_or_else(|| Error::Parse("no proxies list".into()))?;
    for (i, proxy) in proxies.iter_mut().enumerate() {
        // Expand inherited settings per proxy so an invalid merge does not discard the list.
        let parsed = proxy
            .apply_merge()
            .map_err(|_| Error::Parse("invalid Clash proxy merge".into()))
            .and_then(|()| parse_proxy(proxy));
        match parsed {
            Ok(n) => r.nodes.push(n),
            Err(e) => {
                r.warnings.push(format!("proxy {}: skipped: {e}", i + 1));
                r.skipped.push(crate::subscription::skipped_label(&s(proxy, "type").unwrap_or_default(), &e));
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
  - { name: OB, type: ss, server: 203.0.113.43, port: 1, cipher: aes-128-gcm, password: x, plugin: unknown }
  - { name: H, type: hysteria2, server: 203.0.113.44, port: 443, password: fakepw, sni: h.example.com, fingerprint: "eda0fae9136d58b0f0e6ea1cd87973010a5b42b846b7c30d10ff97c212495d45" }
  - { name: TU, type: tuic, server: 203.0.113.45, port: 443, uuid: 11111111-2222-4333-8444-555555555555, password: fakepw, alpn: [h3], congestion-controller: bbr }
rules:
  - MATCH,DIRECT
"#;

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
    fn recognizes_flow_and_quoted_block_exports_by_the_root_mapping() {
        use crate::subscription::{parse_any, Format};

        let proxy = "{name: Demo, type: trojan, server: 192.0.2.1, port: 443, password: demo}";
        for body in [
            format!("{{mode: rule, proxies: [{proxy}]}}"),
            format!("---\n'proxies' :\n  - {proxy}"),
            format!("---\n  mode: rule\n  \"proxies\": [{proxy}]"),
        ] {
            assert!(looks_like_clash(&body));
            let (format, report) = parse_any(&body).unwrap();
            assert_eq!(format, Format::Clash);
            assert_eq!(report.nodes.len(), 1);
        }
        assert!(!looks_like_clash("nested: {proxies: []}"));
    }

    #[test]
    fn expands_yaml_merges_without_dropping_tls_or_other_nodes() {
        const BODY: &str = r#"
tls-defaults: &secure {tls: true, servername: fallback.example.invalid}
proxies:
  - {<<: *secure, name: Works, type: vless, server: 192.0.2.1, port: 443, uuid: 11111111-2222-4333-8444-555555555555, servername: explicit.example.invalid}
  - {<<: invalid, type: vless, server: 192.0.2.2, port: 443, uuid: 11111111-2222-4333-8444-555555555555}
"#;
        let report = parse(BODY).unwrap();
        assert_eq!(report.nodes.len(), 1);
        assert!(matches!(
            &report.nodes[0].kind,
            NodeKind::Vless { security: VlessSecurity::Tls { sni: Some(sni), .. }, .. } if sni == "explicit.example.invalid"
        ));
        assert_eq!(report.skipped, ["VLESS"]);
        assert!(report.warnings[0].contains("invalid Clash proxy merge"));
    }

    #[test]
    fn rejects_unrepresentable_security_fields_without_losing_other_nodes() {
        const BODY: &str = r#"
proxies:
  - {name: Works, type: vless, server: 192.0.2.1, port: 443, uuid: 11111111-2222-4333-8444-555555555555, tls: "true", flow: none, encryption: none}
  - {name: synthetic-private-marker, type: vless, server: 192.0.2.2, port: 443, uuid: 11111111-2222-4333-8444-555555555555, tls: [true]}
  - {type: vless, server: 192.0.2.3, port: 443, uuid: 11111111-2222-4333-8444-555555555555, tls: true, encryption: [synthetic-private-marker]}
  - {type: hysteria2, server: 192.0.2.4, port: 443, password: demo, fingerprint: [synthetic-private-marker]}
  - {type: ssr, server: 192.0.2.5, port: 443, password: demo}
"#;
        let (_, report) = crate::subscription::parse_any(BODY).unwrap();
        assert_eq!(report.nodes.len(), 1);
        assert!(matches!(&report.nodes[0].kind, NodeKind::Vless { security: VlessSecurity::Tls { .. }, .. }));
        assert_eq!(report.skipped, ["VLESS", "VLESS", "Hysteria2", "SSR"]);
        assert_eq!(report.warnings.len(), report.skipped.len());
        assert!(report.warnings.iter().all(|notice| !notice.contains("synthetic-private-marker")));
    }

    #[test]
    fn rejects_zero_direct_ports_and_keeps_explicit_hopping_ports() {
        let body = r#"
proxies:
  - {name: Unusable, type: ss, server: 192.0.2.1, port: 0, password: demo, cipher: aes-128-gcm}
  - {name: Hopping, type: hy2, server: 192.0.2.2, port: 0, ports: '20000-30000', password: demo}
"#;
        let report = parse(body).unwrap();
        assert_eq!(report.nodes.len(), 1);
        assert_eq!(report.nodes[0].name, "Hopping");
        assert_eq!(report.skipped, ["SS"]);
        assert!(report.warnings[0].contains("port must be greater than zero"));
    }

    #[test]
    fn preserves_quoted_password_whitespace() {
        let proxy = "proxies:\n  - {type: trojan, server: 192.0.2.1, port: 443, password: ' demo '}";
        let report = parse(proxy).unwrap();
        assert!(matches!(&report.nodes[0].kind, NodeKind::Trojan { password, .. } if password == " demo "));
    }

    #[test]
    fn hysteria2_certificate_pin_is_not_an_spki_pin_or_insecure() {
        let proxy = "proxies:\n  - {type: hy2, server: 192.0.2.1, port: 443, password: demo, skip-cert-verify: true, fingerprint: 'eda0fae9136d58b0f0e6ea1cd87973010a5b42b846b7c30d10ff97c212495d45'}";
        let report = parse(proxy).unwrap();
        assert!(matches!(
            &report.nodes[0].kind,
            NodeKind::Hysteria2 { certificate_sha256: Some(pin), public_key_sha256: None, insecure: false, .. }
            if pin == "7aD66RNtWLDw5uoc2HlzAQpbQrhGt8MNEP+XwhJJXUU="
        ));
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

#[cfg(test)]
mod vless_flow_tests {
    use super::*;

    #[test]
    fn vless_clash_explicit_none_does_not_disable_tls_or_change_transport() {
        let body = "proxies:\n  - {type: vless, server: 198.51.100.1, port: 443, uuid: 11111111-2222-4333-8444-555555555555, network: ws, tls: true, flow: none, encryption: none}";
        let valid = parse(body).unwrap();
        assert!(matches!(valid.nodes[0].kind, NodeKind::Vless { flow: None, security: VlessSecurity::Tls { .. }, transport: Transport::Ws { .. }, .. }));
        let invalid = parse(&body.replace("encryption: none", "encryption: example-private-value")).unwrap();
        assert!(invalid.nodes.is_empty());
        assert_eq!(invalid.skipped, ["VLESS Encryption"]);
        assert!(invalid.warnings[0].contains("VLESS Encryption"));
        assert!(!invalid.warnings[0].contains("private-value"));
    }
}

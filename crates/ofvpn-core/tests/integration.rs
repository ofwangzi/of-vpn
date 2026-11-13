use ofvpn_core::cfip::{expand, CfSelection};
use ofvpn_core::killswitch::audit;
use ofvpn_core::secrets::Secret;
use ofvpn_core::singbox::{generate as generate_raw, GenOptions, Generated, IspExit};
use ofvpn_core::subscription::parse_subscription;
use ofvpn_core::version::CoreVersion;
use ofvpn_core::{NodeKind, Transport, VlessSecurity};

const PLAIN: &str = include_str!("fixtures/sub_plain.txt");
const B64: &str = include_str!("fixtures/sub_base64.txt");

/// The client pins every node name before generating (nodepin); tests do the same with a
/// documentation IP unless a test pins explicitly. `generate_raw` = no automatic pins.
fn generate(nodes: &[ofvpn_core::Node], o: &GenOptions) -> ofvpn_core::Result<Generated> {
    let mut o = o.clone();
    for n in nodes {
        if n.server.parse::<std::net::IpAddr>().is_err() {
            o.pinned_ips.entry(n.server.to_ascii_lowercase()).or_insert("198.51.100.99".parse().unwrap());
        }
    }
    generate_raw(nodes, &o)
}

fn opts(v: &str) -> GenOptions {
    GenOptions::new(CoreVersion::parse(v).unwrap(), Secret::random_hex32(), "rules")
}

#[test]
fn base64_and_plain_equal() {
    let a = parse_subscription(PLAIN).unwrap();
    let b = parse_subscription(B64).unwrap();
    assert_eq!(a.nodes, b.nodes);
    assert_eq!(a.nodes.len(), 4);
    assert_eq!(a.warnings.len(), 2, "{:?}", a.warnings);
    // warnings must not leak link contents
    for w in &a.warnings {
        assert!(!w.contains("pw@") && !w.contains("eyJ"), "{w}");
    }
}

#[test]
fn parses_fields() {
    let r = parse_subscription(PLAIN).unwrap();
    let reality = &r.nodes[0];
    assert_eq!(reality.name, "美国-REALITY");
    assert_eq!(reality.port, 443);
    match &reality.kind {
        NodeKind::Vless {
            flow,
            security: VlessSecurity::Reality { sni, short_id, fingerprint, .. },
            transport: Transport::Tcp,
            ..
        } => {
            assert_eq!(flow.as_deref(), Some("xtls-rprx-vision"));
            assert_eq!(sni, "www.example.com");
            assert_eq!(short_id, "0123abcd");
            assert_eq!(fingerprint, "chrome");
        }
        k => panic!("{k:?}"),
    }
    match &r.nodes[1].kind {
        NodeKind::Hysteria2 { password, certificate_sha256, .. } => {
            assert_eq!(password, "fake-password-123");
            assert_eq!(certificate_sha256.as_deref(), Some("7aD66RNtWLDw5uoc2HlzAQpbQrhGt8MNEP+XwhJJXUU="));
        }
        k => panic!("{k:?}"),
    }
    match &r.nodes[2].kind {
        NodeKind::Vless { transport: Transport::Ws { path, host, max_early_data }, .. } => {
            assert_eq!(path, "/ws");
            assert_eq!(host.as_deref(), Some("cdn.example.com"));
            assert_eq!(*max_early_data, Some(2048));
        }
        k => panic!("{k:?}"),
    }
    match &r.nodes[3].kind {
        NodeKind::Vless {
            transport: Transport::Grpc { service_name },
            security: VlessSecurity::Tls { alpn, .. },
            ..
        } => {
            assert_eq!(service_name, "grpc-svc");
            assert_eq!(alpn, &vec!["h2".to_string()]);
        }
        k => panic!("{k:?}"),
    }
}

#[test]
fn generates_safe_config() {
    let r = parse_subscription(PLAIN).unwrap();
    let ips = ["104.16.1.1".parse().unwrap(), "172.64.2.2".parse().unwrap()];
    let nodes = expand(&r.nodes, &CfSelection::Auto, &ips);
    assert_eq!(nodes.len(), 8);
    assert!(nodes.iter().any(|n| n.name == "CF-WS-优选1" && n.server == "104.16.1.1"));
    let g = generate(&nodes, &opts("1.14.4")).unwrap();
    // the fixture's Hy2 carries only pinSHA256 (full-cert pin): not supported by 1.14 → skipped
    assert_eq!(g.warnings.len(), 1, "{:?}", g.warnings);
    assert!(g.warnings[0].contains("美国-Hy2") && g.warnings[0].contains("1.15"));
    assert_eq!(audit(&g.config), Vec::<String>::new());
    let c = &g.config;
    let obs = c["outbounds"].as_array().unwrap();
    let cfws = obs.iter().find(|o| o["tag"] == "CF-WS-优选1").unwrap();
    assert_eq!(cfws["server"], "104.16.1.1");
    assert_eq!(cfws["tls"]["server_name"], "cdn.example.com");
    assert_eq!(cfws["transport"]["headers"]["Host"], "cdn.example.com");
    assert!(!obs.iter().any(|o| o["type"] == "hysteria2"));
    assert!(!c.to_string().contains("certificate_sha256"), "1.15-only field emitted for 1.14.4");
    let auto = obs.iter().find(|o| o["tag"] == "auto").unwrap();
    assert_eq!(auto["interval"], "5m");
    assert_eq!(auto["tolerance"], 50);
    assert_eq!(c["experimental"]["clash_api"]["external_controller"], "127.0.0.1:9090");
    assert_eq!(c["experimental"]["clash_api"]["secret"].as_str().unwrap().len(), 64);
    assert_eq!(c["route"]["final"], "proxy");
}

#[test]
fn old_core_skips_pinned_hy2() {
    let r = parse_subscription(PLAIN).unwrap();
    let g = generate(&r.nodes, &opts("1.14.4")).unwrap();
    assert_eq!(g.node_tags.len(), 3);
    assert!(g.warnings.iter().any(|w| w.contains("美国-Hy2")));
    assert!(!g.config.to_string().contains("hysteria2"));
}

#[test]
fn cf_selection_only_and_none() {
    let r = parse_subscription(PLAIN).unwrap();
    let ips = ["104.16.1.1".parse().unwrap()];
    assert_eq!(expand(&r.nodes, &CfSelection::None, &ips).len(), 4);
    let only = expand(&r.nodes, &CfSelection::Only(vec!["CF-gRPC".into(), "美国-REALITY".into()]), &ips);
    assert_eq!(only.len(), 5); // REALITY isn't CF-capable
    assert!(only.iter().any(|n| n.name == "CF-gRPC-优选1"));
}

#[test]
fn isp_exit_detours_via_proxy() {
    let r = parse_subscription(PLAIN).unwrap();
    let mut o = opts("1.14.4");
    o.isp_exit = Some(IspExit {
        enabled: true,
        protocol: "socks".into(),
        server: "198.51.100.7".into(),
        port: 1080,
        username: Some("u".into()),
        password: Some(Secret::new("fake")),
    });
    let g = generate(&r.nodes, &o).unwrap();
    let isp = g.config["outbounds"].as_array().unwrap().iter().find(|x| x["tag"] == "isp-exit").unwrap();
    assert_eq!(isp["detour"], "proxy");
    assert_eq!(g.config["route"]["final"], "isp-exit");
    assert!(audit(&g.config).is_empty());
}

#[test]
fn rejects_non_loopback_clash() {
    let r = parse_subscription(PLAIN).unwrap();
    let mut o = opts("1.14.4");
    o.clash_listen = "0.0.0.0:9090".into();
    assert!(generate(&r.nodes, &o).is_err());
}

fn tp(link: &str, src: &str) -> ofvpn_core::Node {
    let mut n = ofvpn_core::subscription::parse_link(link).unwrap();
    n.source = src.into();
    n
}

#[test]
fn own_insecure_is_never_generated() {
    let own = tp("hysteria2://pw@203.0.113.12:443?insecure=1&sni=a.example.com#x", "");
    assert!(own.is_insecure());
    assert!(generate(std::slice::from_ref(&own), &opts("1.14.4")).is_err());
    let ok = tp(&format!("hysteria2://pw@203.0.113.13:443?sni=b.example.com&pinPubSha256={PK_ENC}#y"), "");
    let g = generate(&[own, ok], &opts("1.14.4")).unwrap();
    assert!(!g.config.to_string().contains("insecure"));
    assert_eq!(g.warnings.len(), 1);
}

#[test]
fn third_party_policy() {
    let own = tp(&format!("hysteria2://pw@203.0.113.13:443?sni=b.example.com&pinPubSha256={PK_ENC}#own"), "");
    let t1 = tp("trojan://p@t.example.com:443?sni=t.example.com#t1", "src1");
    let bad = tp("trojan://p@t.example.com:443?allowInsecure=1#bad", "src1");
    let auto_of = |g: &ofvpn_core::singbox::Generated| {
        g.config["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == "auto").unwrap()["outbounds"].clone()
    };
    // default: third-party selectable manually, not in auto; insecure skipped
    let o = opts("1.14.4");
    let g = generate(&[own.clone(), t1.clone(), bad.clone()], &o).unwrap();
    assert_eq!(auto_of(&g), serde_json::json!(["own"]));
    assert_eq!(g.node_tags, vec!["own", "t1"]);
    // opt-in auto + allow insecure: insecure is manual-only, audit still passes
    let mut o = opts("1.14.4");
    o.auto_sources.insert("src1".into());
    o.insecure_sources.insert("src1".into());
    let g = generate(&[own.clone(), t1.clone(), bad.clone()], &o).unwrap();
    assert_eq!(auto_of(&g), serde_json::json!(["own", "t1"]));
    assert_eq!(g.node_tags.len(), 3);
    assert!(audit(&g.config).is_empty(), "{:?}", audit(&g.config));
    // tampering: insecure in auto must fail the audit
    let mut c = g.config.clone();
    for ob in c["outbounds"].as_array_mut().unwrap() {
        if ob["tag"] == "auto" {
            ob["outbounds"] = serde_json::json!(["own", "bad"]);
        }
    }
    assert!(!audit(&c).is_empty());
    // ISP exit: only own nodes
    let mut o = opts("1.14.4");
    o.auto_sources.insert("src1".into());
    o.isp_exit = Some(IspExit {
        enabled: true,
        protocol: "socks".into(),
        server: "203.0.113.50".into(),
        port: 1080,
        username: None,
        password: None,
    });
    let g = generate(&[own, t1], &o).unwrap();
    assert_eq!(g.node_tags, vec!["own"]);
}

const PK: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
const PK_ENC: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc%3D";
const HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn hy2_tls(g: &ofvpn_core::singbox::Generated, tag: &str) -> serde_json::Value {
    g.config["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == tag).unwrap()["tls"].clone()
}

#[test]
fn hy2_public_key_pin_on_stable() {
    use base64::Engine;
    // `?fmt=ofvpn` output: same base64 link list, hy2 links carry pinPubSha256
    let link = format!("hysteria2://pw@203.0.113.14:443?sni=h.example.com&insecure=1&pinPubSha256={PK_ENC}#h");
    let body = base64::engine::general_purpose::STANDARD.encode(link);
    let (_, r) = ofvpn_core::subscription::parse_any(&body).unwrap();
    assert!(!r.nodes[0].is_insecure(), "pinned node counts as verified");
    let g = generate(&r.nodes, &opts("1.14.4")).unwrap();
    let tls = hy2_tls(&g, "h");
    assert_eq!(tls["certificate_public_key_sha256"][0], PK);
    assert!(tls.get("insecure").is_none());
    assert!(generate(&r.nodes, &opts("1.12.0")).is_err());
}

/// Hy2 pin policy, OUR subscription: pinPubSha256 → SPKI pin; else pinSHA256 only on >= 1.15;
/// no pin → skipped (never insecure, never plain CA verification for our self-signed cert).
#[test]
fn hy2_policy_own() {
    let ok = tp("hysteria2://pw@203.0.113.1:443?sni=a.example.com#ok", "");
    let pinned = tp(&format!("hysteria2://pw@203.0.113.2:443?pinPubSha256={PK_ENC}#pub"), "");
    let certpin = tp(&format!("hysteria2://pw@203.0.113.3:443?pinSHA256={HEX}#cert"), "");
    let nopin_insecure = tp("hysteria2://pw@203.0.113.4:443?insecure=1#ins", "");
    let all = [ok, pinned, certpin, nopin_insecure];
    // 1.14.4: only the SPKI-pinned node survives
    let g = generate(&all, &opts("1.14.4")).unwrap();
    assert_eq!(g.node_tags, vec!["pub"]);
    assert_eq!(g.warnings.len(), 3, "{:?}", g.warnings);
    assert!(!g.config.to_string().contains("\"insecure\""));
    // 1.15: cert pin usable too; unpinned + insecure still skipped
    let g = generate(&all, &opts("1.15.0")).unwrap();
    assert_eq!(g.node_tags, vec!["pub", "cert"]);
    assert!(hy2_tls(&g, "cert")["certificate_sha256"].is_array());
}

/// Hy2 pin policy, THIRD-PARTY: no pin → normal CA verification (allowed); pinPubSha256 → used;
/// only pinSHA256 on < 1.15 → skipped; insecure → skipped unless the source opted in.
#[test]
fn hy2_policy_third_party() {
    let src = "src1";
    let own = tp("trojan://p@own.example.com:443#own", "");
    let ca = tp("hysteria2://pw@hy.example.com:443?sni=hy.example.com#ca", src);
    let pinned = tp(&format!("hysteria2://pw@203.0.113.2:443?pinPubSha256={PK_ENC}#pub"), src);
    let certpin = tp(&format!("hysteria2://pw@203.0.113.3:443?pinSHA256={HEX}#cert"), src);
    let ins = tp("hysteria2://pw@203.0.113.4:443?insecure=1#ins", src);
    let tj_ins = tp("trojan://p@t.example.com:443?allowInsecure=1#tjins", src);
    let all = [own, ca, pinned, certpin, ins, tj_ins];
    assert!(all[4].is_insecure() && all[5].is_insecure());

    let g = generate(&all, &opts("1.14.4")).unwrap();
    assert_eq!(g.node_tags, vec!["own", "ca", "pub"]);
    let tls = hy2_tls(&g, "ca");
    assert!(tls.get("insecure").is_none() && tls.get("certificate_public_key_sha256").is_none());
    assert_eq!(hy2_tls(&g, "pub")["certificate_public_key_sha256"][0], PK);
    assert!(g.warnings.iter().any(|w| w.contains("'cert'") && w.contains("1.15")), "{:?}", g.warnings);

    // per-source opt-in: insecure nodes generated (manual only), never in auto
    let mut o = opts("1.14.4");
    o.insecure_sources.insert(src.into());
    o.auto_sources.insert(src.into());
    let g = generate(&all, &o).unwrap();
    assert_eq!(g.node_tags, vec!["own", "ca", "pub", "ins", "tjins"]);
    assert_eq!(hy2_tls(&g, "ins")["insecure"], true);
    let auto =
        g.config["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == "auto").unwrap()["outbounds"].clone();
    assert_eq!(auto, serde_json::json!(["own", "ca", "pub"]));
    assert!(audit(&g.config).is_empty());
}

#[test]
fn all_protocols_generate() {
    use base64::Engine;
    let vm = serde_json::json!({"add":"vm.example.com","port":443,"id":"11111111-2222-4333-8444-555555555555","net":"grpc","path":"svc","tls":"tls"});
    let links = [
        format!("vmess://{}", base64::engine::general_purpose::STANDARD.encode(vm.to_string())),
        "trojan://p@t.example.com:443?type=ws&path=%2Fw#tj".into(),
        format!("ss://{}@203.0.113.20:8388#ss", base64::engine::general_purpose::STANDARD.encode("aes-256-gcm:p")),
        "tuic://11111111-2222-4333-8444-555555555555:p@203.0.113.30:443?sni=u.example.com#tu".into(),
    ];
    let nodes: Vec<_> = links.iter().map(|l| tp(l, "")).collect();
    let g = generate(&nodes, &opts("1.14.4")).unwrap();
    let types: Vec<_> =
        g.config["outbounds"].as_array().unwrap().iter().map(|o| o["type"].as_str().unwrap().to_string()).collect();
    for t in ["vmess", "trojan", "shadowsocks", "tuic"] {
        assert!(types.contains(&t.to_string()), "{t}");
    }
    assert!(audit(&g.config).is_empty());
}

#[test]
fn duplicate_names_are_suffixed() {
    let body = "vless://11111111-2222-4333-8444-555555555555@203.0.113.1:443?security=tls#A\nvless://11111111-2222-4333-8444-555555555555@203.0.113.2:443?security=tls#A";
    let r = parse_subscription(body).unwrap();
    assert_eq!(r.nodes[0].name, "A");
    assert_eq!(r.nodes[1].name, "A (2)");
}

fn dns_server<'a>(c: &'a serde_json::Value, tag: &str) -> &'a serde_json::Value {
    c["dns"]["servers"].as_array().unwrap().iter().find(|s| s["tag"] == tag).unwrap()
}

/// DNS leak fix: only CN-split names and node server names may be resolved outside the tunnel.
#[test]
fn dns_goes_through_tunnel() {
    let r = parse_subscription(PLAIN).unwrap();
    let mut o = opts("1.14.4");
    o.isp_exit = Some(IspExit {
        enabled: true,
        protocol: "socks".into(),
        server: "isp.example.net".into(),
        port: 1080,
        username: None,
        password: None,
    });
    for o in [opts("1.14.4"), o] {
        let g = generate(&r.nodes, &o).unwrap();
        let c = &g.config;
        assert_eq!(audit(c), Vec::<String>::new());
        // final + default resolver go through the proxy
        assert_eq!(c["dns"]["final"], "dns-remote");
        assert_eq!(dns_server(c, "dns-remote")["detour"], "proxy");
        assert_eq!(c["route"]["default_domain_resolver"]["server"], "dns-remote");
        // dns-cn (direct) is only used by the geosite-cn rule
        let rules = c["dns"]["rules"].as_array().unwrap();
        let to_cn: Vec<_> = rules.iter().filter(|r| r["server"] == "dns-cn").collect();
        assert_eq!(to_cn, vec![&serde_json::json!({ "rule_set": ["geosite-cn"], "server": "dns-cn" })]);
        // there is no bootstrap resolver any more
        assert!(!c.to_string().contains("dns-bootstrap"));
        // LAN suffixes and PTR are answered locally, before the CN rule
        let first_cn = rules.iter().position(|r| r["server"] == "dns-cn").unwrap();
        let lan = rules.iter().position(|r| r["domain_suffix"].as_array().is_some_and(|s| s.iter().any(|x| x == "home.arpa"))).unwrap();
        let ptr = rules.iter().position(|r| r["query_type"] == serde_json::json!(["PTR"])).unwrap();
        for i in [lan, ptr] {
            assert!(i < first_cn);
            assert_eq!(rules[i]["action"], "predefined");
            assert_eq!(rules[i]["rcode"], "NXDOMAIN");
            assert!(rules[i]["server"].is_null());
        }
        for s in ["lan", "local", "localhost", "home.arpa", "in-addr.arpa", "ip6.arpa"] {
            assert!(rules[lan]["domain_suffix"].as_array().unwrap().iter().any(|x| x == s), "{s}");
        }
        // node outbounds use pinned IPs (nothing resolved outside the tunnel); isp-exit is
        // detoured through proxy and resolved remotely
        for ob in c["outbounds"].as_array().unwrap() {
            let tag = ob["tag"].as_str().unwrap();
            match ob["type"].as_str().unwrap() {
                "urltest" | "selector" => assert!(ob["domain_resolver"].is_null()),
                "direct" => assert_eq!(ob["domain_resolver"]["server"], "dns-cn"),
                _ if tag == "isp-exit" => {
                    assert_eq!(ob["detour"], "proxy");
                    assert!(ob["domain_resolver"].is_null());
                }
                _ => {
                    assert!(ob["domain_resolver"].is_null(), "{tag}");
                    assert!(ob["server"].as_str().unwrap().parse::<std::net::IpAddr>().is_ok(), "{tag}");
                }
            }
        }
    }
}

#[test]
fn audit_reports_dns_leaks() {
    let r = parse_subscription(PLAIN).unwrap();
    let base = generate(&r.nodes, &opts("1.14.4")).unwrap().config;
    assert!(audit(&base).is_empty());
    let leaks = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut c = base.clone();
        f(&mut c);
        audit(&c)
    };
    let set_server = |c: &mut serde_json::Value, tag: &str, k: &str, v: serde_json::Value| {
        for s in c["dns"]["servers"].as_array_mut().unwrap() {
            if s["tag"] == tag {
                s[k] = v.clone();
            }
        }
    };
    // the original bug: default resolver = direct CN DoH
    assert!(!leaks(&|c| c["route"]["default_domain_resolver"] = serde_json::json!({ "server": "dns-cn" })).is_empty());
    assert!(!leaks(&|c| c["route"]["default_domain_resolver"] = serde_json::json!("dns-bootstrap")).is_empty());
    // the original bug: LAN suffixes sent to the public CN resolver
    assert!(!leaks(&|c| c["dns"]["rules"][0] = serde_json::json!({ "domain_suffix": ["lan", "local", "home.arpa"], "server": "dns-cn" })).is_empty());
    // PTR not handled locally
    assert!(!leaks(&|c| {
        c["dns"]["rules"].as_array_mut().unwrap().remove(1);
    })
    .is_empty());
    // final outside the tunnel / unknown
    assert!(!leaks(&|c| c["dns"]["final"] = serde_json::json!("dns-cn")).is_empty());
    assert!(!leaks(&|c| c["dns"]["final"] = serde_json::json!("nope")).is_empty());
    // remote server losing its detour, or detouring to direct
    assert!(!leaks(&|c| set_server(c, "dns-remote", "detour", serde_json::Value::Null)).is_empty());
    assert!(!leaks(&|c| set_server(c, "dns-remote", "detour", serde_json::json!("direct"))).is_empty());
    // a catch-all rule (or anything broader than geosite-cn) routed to a direct server
    assert!(!leaks(&|c| c["dns"]["rules"][3]["server"] = serde_json::json!("dns-cn")).is_empty());
    assert!(!leaks(&|c| c["dns"]["rules"][2] = serde_json::json!({ "rule_set": ["geosite-cn", "geosite-geolocation-!cn"], "server": "dns-cn" })).is_empty());
    assert!(!leaks(&|c| c["dns"]["rules"][2] = serde_json::json!({ "rule_set": ["geosite-cn"], "domain": ["x.com"], "server": "dns-bootstrap" })).is_empty());
    // a new local/system resolver without detour
    assert!(!leaks(&|c| {
        c["dns"]["servers"].as_array_mut().unwrap().push(serde_json::json!({ "type": "local", "tag": "sys" }));
        c["dns"]["final"] = serde_json::json!("sys");
    })
    .is_empty());
    // a non-node outbound (isp-exit style) resolving via the direct resolver
    assert!(!leaks(&|c| {
        c["outbounds"].as_array_mut().unwrap().push(serde_json::json!({
            "type": "socks", "tag": "isp-exit", "server": "isp.example.net", "server_port": 1080,
            "detour": "proxy", "domain_resolver": { "server": "dns-cn" }
        }));
    })
    .is_empty());
    // no dns section at all = system resolver
    assert!(!leaks(&|c| {
        c.as_object_mut().unwrap().remove("dns");
    })
    .is_empty());
}

/// VLESS without TLS/Reality is plaintext: treated like any insecure node (skipped unless the
/// third-party source allowed insecure nodes, never in auto, never for our own subscription).
#[test]
fn vless_without_security_is_insecure() {
    use ofvpn_core::Insecure;
    let uuid = "11111111-2222-4333-8444-555555555555";
    let one = |link: &str, source: &str| {
        let mut n = parse_subscription(link).unwrap().nodes.remove(0);
        n.source = source.into();
        n
    };
    let missing = one(&format!("vless://{uuid}@203.0.113.50:443?type=tcp#nosec"), "src1");
    let none = one(&format!("vless://{uuid}@203.0.113.51:443?security=none&encryption=none#none"), "src1");
    let tls = one(&format!("vless://{uuid}@v.example.com:443?security=tls&sni=v.example.com#tls"), "src1");
    for n in [&missing, &none] {
        assert!(matches!(n.kind, NodeKind::Vless { security: VlessSecurity::None, .. }));
        assert_eq!(n.insecure_reason(), Some(Insecure::Plaintext));
        assert!(n.is_insecure());
    }
    assert!(!tls.is_insecure());
    let own_ok = one(&format!("vless://{uuid}@203.0.113.52:443?security=tls&sni=o.example.com#own"), "");
    let own_plain = one(&format!("vless://{uuid}@203.0.113.53:443#own-plain"), "");
    let auto_of = |g: &ofvpn_core::singbox::Generated| {
        g.config["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == "auto").unwrap()["outbounds"].clone()
    };

    // default: plaintext skipped with a clear warning (own and third-party)
    let mut o = opts("1.14.4");
    o.auto_sources.insert("src1".into());
    let g = generate(&[own_ok.clone(), own_plain.clone(), missing.clone(), none.clone(), tls.clone()], &o).unwrap();
    assert_eq!(g.node_tags, vec!["own", "tls"]);
    assert_eq!(auto_of(&g), serde_json::json!(["own", "tls"]));
    for name in ["own-plain", "nosec", "none"] {
        assert!(g.warnings.iter().any(|w| w.contains(name) && w.contains("not encrypted")), "{name}: {:?}", g.warnings);
    }
    assert!(audit(&g.config).is_empty(), "{:?}", audit(&g.config));

    // third-party source allowed insecure nodes: selectable manually, still never in auto;
    // our own plaintext node stays skipped
    o.insecure_sources.insert("src1".into());
    let g = generate(&[own_ok.clone(), own_plain.clone(), missing.clone(), tls.clone()], &o).unwrap();
    assert_eq!(g.node_tags, vec!["own", "nosec", "tls"]);
    assert_eq!(auto_of(&g), serde_json::json!(["own", "tls"]));
    let nosec = g.config["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == "nosec").unwrap();
    assert!(nosec["tls"].is_null());
    assert!(audit(&g.config).is_empty(), "{:?}", audit(&g.config));

    // only plaintext nodes → nothing eligible for auto → refused
    assert!(generate(std::slice::from_ref(&missing), &o).is_err());

    // audit catches a plaintext VLESS in auto
    let mut c = g.config.clone();
    for ob in c["outbounds"].as_array_mut().unwrap() {
        if ob["tag"] == "auto" {
            ob["outbounds"] = serde_json::json!(["own", "nosec"]);
        }
    }
    assert!(audit(&c).iter().any(|v| v.contains("insecure")), "{:?}", audit(&c));
    // ... and a TLS VLESS whose tls block was disabled
    let mut c = g.config.clone();
    for ob in c["outbounds"].as_array_mut().unwrap() {
        if ob["tag"] == "tls" {
            ob["tls"]["enabled"] = serde_json::json!(false);
        }
    }
    assert!(!audit(&c).is_empty());
}

/// Review item 4: node server names pinned to IPs (resolved earlier via foreign DoH) are written
/// as IPs with SNI / WS Host kept; unpinned names still use the bootstrap resolver.
#[test]
fn pinned_node_ips() {
    use std::net::IpAddr;
    let r = parse_subscription(include_str!("fixtures/all_protocols.txt")).unwrap();
    let hosts: Vec<String> = r.nodes.iter().filter(|n| n.server.parse::<IpAddr>().is_err()).map(|n| n.server.clone()).collect();
    assert!(hosts.len() >= 2, "fixture has named servers");
    let mut o = opts("1.14.4");
    let pinned = &hosts[0];
    o.pinned_ips.insert(pinned.to_ascii_lowercase(), "198.51.100.77".parse().unwrap());
    let g = generate_raw(&r.nodes, &o).unwrap();
    assert!(audit(&g.config).is_empty(), "{:?}", audit(&g.config));
    let obs = g.config["outbounds"].as_array().unwrap();
    let mut seen_pinned = false;
    for n in &r.nodes {
        let ob = obs.iter().find(|o| o["tag"] == n.name.as_str());
        if n.server.parse::<IpAddr>().is_err() && &n.server != pinned {
            // never pinned → left out (sing-box would have to resolve it outside the tunnel)
            assert!(ob.is_none(), "{}", n.name);
            assert!(g.warnings.iter().any(|w| w.contains(&n.name) && w.contains(ofvpn_core::singbox::UNPINNED)));
            continue;
        }
        let Some(ob) = ob else { continue };
        if &n.server == pinned {
            seen_pinned = true;
            assert_eq!(ob["server"], "198.51.100.77");
            assert!(ob.get("domain_resolver").is_none());
            if ob["tls"]["enabled"] == true && ob["tls"]["reality"].is_null() {
                assert!(ob["tls"]["server_name"].as_str().is_some_and(|s| s.parse::<IpAddr>().is_err()), "SNI keeps a name: {ob}");
            }
            if ob["transport"]["type"] == "ws" {
                assert!(ob["transport"]["headers"]["Host"].is_string(), "WS Host kept: {ob}");
            }
        }
    }
    assert!(seen_pinned);
}

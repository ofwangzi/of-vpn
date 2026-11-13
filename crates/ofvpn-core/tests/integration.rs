use ofvpn_core::cfip::{expand, CfSelection};
use ofvpn_core::killswitch::audit;
use ofvpn_core::secrets::Secret;
use ofvpn_core::singbox::{generate, GenOptions, IspExit};
use ofvpn_core::subscription::parse_subscription;
use ofvpn_core::version::CoreVersion;
use ofvpn_core::{NodeKind, Transport, VlessSecurity};

const PLAIN: &str = include_str!("fixtures/sub_plain.txt");
const B64: &str = include_str!("fixtures/sub_base64.txt");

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
    let g = generate(&nodes, &opts("1.15.0")).unwrap();
    assert!(g.warnings.is_empty(), "{:?}", g.warnings);
    assert_eq!(audit(&g.config), Vec::<String>::new());
    let c = &g.config;
    let obs = c["outbounds"].as_array().unwrap();
    let cfws = obs.iter().find(|o| o["tag"] == "CF-WS-优选1").unwrap();
    assert_eq!(cfws["server"], "104.16.1.1");
    assert_eq!(cfws["tls"]["server_name"], "cdn.example.com");
    assert_eq!(cfws["transport"]["headers"]["Host"], "cdn.example.com");
    let hy = obs.iter().find(|o| o["type"] == "hysteria2").unwrap();
    assert_eq!(hy["tls"]["certificate_sha256"][0], "7aD66RNtWLDw5uoc2HlzAQpbQrhGt8MNEP+XwhJJXUU=");
    assert!(hy["tls"].get("insecure").is_none());
    assert!(hy["tls"].get("certificate_public_key_sha256").is_none());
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
    let mut o = opts("1.15.0");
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
    let mut o = opts("1.15.0");
    o.clash_listen = "0.0.0.0:9090".into();
    assert!(generate(&r.nodes, &o).is_err());
}

#[test]
fn insecure_flags_ignored() {
    let link = "hysteria2://pw@203.0.113.12:443?insecure=1&sni=a.example.com#x";
    let n = ofvpn_core::subscription::parse_link(link).unwrap();
    let g = generate(&[n], &opts("1.15.0")).unwrap();
    assert!(!g.config.to_string().contains("insecure"));
}

#[test]
fn duplicate_names_are_suffixed() {
    let body = "vless://11111111-2222-4333-8444-555555555555@203.0.113.1:443?security=tls#A\nvless://11111111-2222-4333-8444-555555555555@203.0.113.2:443?security=tls#A";
    let r = parse_subscription(body).unwrap();
    assert_eq!(r.nodes[0].name, "A");
    assert_eq!(r.nodes[1].name, "A (2)");
}

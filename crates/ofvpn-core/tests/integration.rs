use ofvpn_core::cfip::{expand, CfSelection};
use ofvpn_core::killswitch::{audit, audit_with};
use ofvpn_core::secrets::Secret;
use ofvpn_core::singbox::{generate as generate_raw, GenOptions, Generated, IspExit};
use ofvpn_core::subscription::parse_subscription;
use ofvpn_core::version::CoreVersion;
use ofvpn_core::{NodeKind, Transport, VlessSecurity};

#[allow(non_snake_case)]
fn PLAIN() -> &'static str {
    ofvpn_core::test_fixtures::sub_plain()
}
#[allow(non_snake_case)]
fn B64() -> &'static str {
    ofvpn_core::test_fixtures::sub_base64()
}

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
    let a = parse_subscription(PLAIN()).unwrap();
    let b = parse_subscription(B64()).unwrap();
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
    let r = parse_subscription(PLAIN()).unwrap();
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
            assert_eq!(certificate_sha256.as_deref(), Some(ofvpn_core::test_fixtures::fx("[[fake:cert-b64]]")));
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
    let r = parse_subscription(PLAIN()).unwrap();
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
    let r = parse_subscription(PLAIN()).unwrap();
    let g = generate(&r.nodes, &opts("1.14.4")).unwrap();
    assert_eq!(g.node_tags.len(), 3);
    assert!(g.warnings.iter().any(|w| w.contains("美国-Hy2")));
    assert!(!g.config.to_string().contains("hysteria2"));
}

#[test]
fn cf_selection_only_and_none() {
    let r = parse_subscription(PLAIN()).unwrap();
    let ips = ["104.16.1.1".parse().unwrap()];
    assert_eq!(expand(&r.nodes, &CfSelection::None, &ips).len(), 4);
    let only = expand(&r.nodes, &CfSelection::Only(vec!["CF-gRPC".into(), "美国-REALITY".into()]), &ips);
    assert_eq!(only.len(), 5); // REALITY isn't CF-capable
    assert!(only.iter().any(|n| n.name == "CF-gRPC-优选1"));
}

#[test]
fn isp_exit_detours_via_proxy() {
    let r = parse_subscription(PLAIN()).unwrap();
    let mut o = opts("1.14.4");
    o.isp_exit = Some(IspExit {
        enabled: true,
        protocol: "socks".into(),
        server: "198.51.100.7".into(),
        port: 1080,
        username: Some("u".into()),
        password: Some(Secret::new("fake")),
        ..Default::default()
    });
    let g = generate(&r.nodes, &o).unwrap();
    let isp = g.config["outbounds"].as_array().unwrap().iter().find(|x| x["tag"] == "isp-exit").unwrap();
    assert_eq!(isp["detour"], "proxy");
    assert_eq!(g.config["route"]["final"], "isp-exit");
    assert!(audit(&g.config).is_empty());
}

#[test]
fn rejects_non_loopback_clash() {
    let r = parse_subscription(PLAIN()).unwrap();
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
    let ok = tp(
        &format!("hysteria2://pw@203.0.113.13:443?sni=b.example.com&pinPubSha256={fx_pk_enc}#y", fx_pk_enc = PK_ENC()),
        "",
    );
    let g = generate(&[own, ok], &opts("1.14.4")).unwrap();
    assert!(!g.config.to_string().contains("insecure"));
    assert_eq!(g.warnings.len(), 1);
}

#[test]
fn hy2_bandwidth_overrides_only_the_configured_endpoint() {
    let one = tp(&format!("hysteria2://pw@203.0.113.12:443?pinPubSha256={fx_pk_enc}#one", fx_pk_enc = PK_ENC()), "");
    let two = tp(&format!("hysteria2://pw@203.0.113.13:443?pinPubSha256={fx_pk_enc}#two", fx_pk_enc = PK_ENC()), "");
    let mut o = opts("1.14.4");
    o.hy2_bandwidth.insert(
        one.hy2_bandwidth_key().unwrap(),
        ofvpn_core::singbox::Hy2Bandwidth { up_mbps: 5.try_into().unwrap(), down_mbps: 20.try_into().unwrap() },
    );
    let g = generate(&[one, two], &o).unwrap();
    let outbounds = g.config["outbounds"].as_array().unwrap();
    let first = outbounds.iter().find(|o| o["tag"] == "one").unwrap();
    assert_eq!(first["up_mbps"], 5);
    assert_eq!(first["down_mbps"], 20);
    let second = outbounds.iter().find(|o| o["tag"] == "two").unwrap();
    assert!(second.get("up_mbps").is_none());
    assert!(second.get("down_mbps").is_none());
}

#[test]
fn third_party_policy() {
    let own = tp(
        &format!(
            "hysteria2://pw@203.0.113.13:443?sni=b.example.com&pinPubSha256={fx_pk_enc}#own",
            fx_pk_enc = PK_ENC()
        ),
        "",
    );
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
        ..Default::default()
    });
    let g = generate(&[own.clone(), t1.clone()], &o).unwrap();
    assert_eq!(g.node_tags, vec!["own"]);

    // 作用范围 = all：第三方节点也可作为入口
    o.isp_exit = Some(IspExit {
        enabled: true,
        scope: "all".into(),
        protocol: "socks".into(),
        server: "203.0.113.50".into(),
        port: 1080,
        ..Default::default()
    });
    let g_all = generate(&[own.clone(), t1.clone()], &o).unwrap();
    assert_eq!(g_all.node_tags, vec!["own", "t1"]);
    assert!(audit(&g_all.config).is_empty());

    // 跨订阅链式代理：入口指定来源 src1，出口选另一个订阅的节点 t2（严防环路且通过审计）
    let t2 = tp("trojan://pw@203.0.113.60:443#exit-b", "src2");
    let mut o_chain = opts("1.14.4");
    o_chain.auto_sources.insert("src1".into());
    o_chain.node_sources.insert("t1".into(), "src1".into());
    o_chain.node_sources.insert("exit-b".into(), "src2".into());
    o_chain.isp_exit = Some(IspExit {
        enabled: true,
        exit_kind: "node".into(),
        exit_node: Some("exit-b".into()),
        scope: "sources".into(),
        entry_sources: vec!["src1".into()],
        ..Default::default()
    });
    let g_chain = generate(&[own, t1, t2], &o_chain).unwrap();
    assert_eq!(g_chain.node_tags, vec!["t1"], "出口节点和未选来源不进入前置入口");
    let exit_ob = g_chain.config["outbounds"].as_array().unwrap().iter().find(|x| x["tag"] == "isp-exit").unwrap();
    assert_eq!(exit_ob["type"], "trojan");
    assert_eq!(exit_ob["detour"], "proxy");
    assert_eq!(g_chain.config["route"]["final"], "isp-exit");
    assert!(audit(&g_chain.config).is_empty(), "链式订阅出口必须通过 kill-switch 审计");
}

#[allow(non_snake_case)]
fn PK() -> &'static str {
    ofvpn_core::test_fixtures::fx("[[fake:key-7]]")
}
#[allow(non_snake_case)]
fn PK_ENC() -> &'static str {
    ofvpn_core::test_fixtures::fx("[[fake:key-7-url]]")
}
#[allow(non_snake_case)]
fn HEX() -> &'static str {
    ofvpn_core::test_fixtures::fx("[[fake:empty-hex]]")
}

fn hy2_tls(g: &ofvpn_core::singbox::Generated, tag: &str) -> serde_json::Value {
    g.config["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == tag).unwrap()["tls"].clone()
}

#[test]
fn hy2_public_key_pin_on_stable() {
    use base64::Engine;
    // `?fmt=ofvpn` output: same base64 link list, hy2 links carry pinPubSha256
    let link = format!(
        "hysteria2://pw@203.0.113.14:443?sni=h.example.com&insecure=1&pinPubSha256={fx_pk_enc}#h",
        fx_pk_enc = PK_ENC()
    );
    let body = base64::engine::general_purpose::STANDARD.encode(link);
    let (_, r) = ofvpn_core::subscription::parse_any(&body).unwrap();
    assert!(!r.nodes[0].is_insecure(), "pinned node counts as verified");
    let g = generate(&r.nodes, &opts("1.14.4")).unwrap();
    let tls = hy2_tls(&g, "h");
    assert_eq!(tls["certificate_public_key_sha256"][0], PK());
    assert!(tls.get("insecure").is_none());
    assert!(generate(&r.nodes, &opts("1.12.0")).is_err());
}

/// Hy2 pin policy, OUR subscription: pinPubSha256 → SPKI pin; else pinSHA256 only on >= 1.15;
/// no pin → skipped (never insecure, never plain CA verification for our self-signed cert).
#[test]
fn hy2_policy_own() {
    let ok = tp("hysteria2://pw@203.0.113.1:443?sni=a.example.com#ok", "");
    let pinned = tp(&format!("hysteria2://pw@203.0.113.2:443?pinPubSha256={fx_pk_enc}#pub", fx_pk_enc = PK_ENC()), "");
    let certpin = tp(&format!("hysteria2://pw@203.0.113.3:443?pinSHA256={fx_hex}#cert", fx_hex = HEX()), "");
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
    let pinned = tp(&format!("hysteria2://pw@203.0.113.2:443?pinPubSha256={fx_pk_enc}#pub", fx_pk_enc = PK_ENC()), src);
    let certpin = tp(&format!("hysteria2://pw@203.0.113.3:443?pinSHA256={fx_hex}#cert", fx_hex = HEX()), src);
    let ins = tp("hysteria2://pw@203.0.113.4:443?insecure=1#ins", src);
    let tj_ins = tp("trojan://p@t.example.com:443?allowInsecure=1#tjins", src);
    let all = [own, ca, pinned, certpin, ins, tj_ins];
    assert!(all[4].is_insecure() && all[5].is_insecure());

    let g = generate(&all, &opts("1.14.4")).unwrap();
    assert_eq!(g.node_tags, vec!["own", "ca", "pub"]);
    let tls = hy2_tls(&g, "ca");
    assert!(tls.get("insecure").is_none() && tls.get("certificate_public_key_sha256").is_none());
    assert_eq!(hy2_tls(&g, "pub")["certificate_public_key_sha256"][0], PK());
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
    let vm = serde_json::json!({"ps":"VM","add":"vm.example.com","port":443,"id":ofvpn_core::test_fixtures::fx("[[fake:uuid]]"),"net":"grpc","path":"svc","tls":"tls"});
    let links = [
        format!("vmess://{}", base64::engine::general_purpose::STANDARD.encode(vm.to_string())),
        "trojan://p@t.example.com:443?type=ws&path=%2Fw#tj".into(),
        format!("ss://{}@203.0.113.20:8388#ss", base64::engine::general_purpose::STANDARD.encode("aes-256-gcm:p")),
        ofvpn_core::test_fixtures::fx("tuic://[[fake:uuid]]:p@203.0.113.30:443?sni=u.example.com#tu").into(),
    ];
    let nodes: Vec<_> = links.iter().map(|l| tp(l, "")).collect();
    let g = generate(&nodes, &opts("1.14.4")).unwrap();
    let types: Vec<_> =
        g.config["outbounds"].as_array().unwrap().iter().map(|o| o["type"].as_str().unwrap().to_string()).collect();
    for t in ["vmess", "trojan", "shadowsocks", "tuic"] {
        assert!(types.contains(&t.to_string()), "{t}");
    }
    assert!(audit(&g.config).is_empty(), "{:?}", audit(&g.config));
}

#[test]
fn audit_resolves_direct_aliases_nested_groups_cycles_and_duplicate_tags() {
    use serde_json::json;
    let base = generate(&parse_subscription(PLAIN()).unwrap().nodes, &opts("1.14.4")).unwrap().config;
    let mut alias = base.clone();
    alias["outbounds"].as_array_mut().unwrap().push(json!({"type":"direct","tag":"looks-safe"}));
    alias["route"]["final"] = json!("looks-safe");
    assert!(!audit(&alias).is_empty());
    let mut cycle = base.clone();
    cycle["outbounds"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"selector","tag":"hop","outbounds":["auto"],"default":"auto"}));
    cycle["outbounds"].as_array_mut().unwrap().iter_mut().find(|o| o["tag"] == "auto").unwrap()["outbounds"] =
        json!(["hop"]);
    assert!(!audit(&cycle).is_empty());
    let mut duplicate = base.clone();
    let node = duplicate["outbounds"][0].clone();
    duplicate["outbounds"].as_array_mut().unwrap().push(node);
    assert!(audit(&duplicate).iter().any(|e| e.contains("duplicate outbound tag")));

    let mut nested = base;
    nested["outbounds"].as_array_mut().unwrap().extend([
        json!({"type":"trojan","tag":"unsafe","server":"198.51.100.5","server_port":443,"password":"dummy","tls":{"enabled":true,"insecure":true}}),
        json!({"type":"selector","tag":"hop","outbounds":["unsafe"],"default":"unsafe"}),
    ]);
    nested["outbounds"].as_array_mut().unwrap().iter_mut().find(|o| o["tag"] == "auto").unwrap()["outbounds"] =
        json!(["hop"]);
    assert!(audit(&nested).iter().any(|e| e.contains("auto contains an insecure")));
}

#[test]
fn manual_only_insecure_source_never_creates_an_insecure_auto_group() {
    let node = tp("trojan://dummy@198.51.100.5:443?allowInsecure=1#Manual", "third");
    let mut o = opts("1.14.4");
    o.insecure_sources.insert("third".into());
    assert!(generate(std::slice::from_ref(&node), &o).is_err(), "automatic mode must remain refused");
    o.manual_selection = Some("Manual".into());
    let g = generate(std::slice::from_ref(&node), &o).unwrap();
    assert!(audit(&g.config).is_empty(), "{:?}", audit(&g.config));
    let out = g.config["outbounds"].as_array().unwrap();
    assert!(!out.iter().any(|o| o["tag"] == "auto"));
    assert_eq!(out.iter().find(|o| o["tag"] == "proxy").unwrap()["default"], "Manual");
    o.manual_selection = Some("missing".into());
    assert!(generate(&[node], &o).is_err());
}

#[test]
fn ipv6_rejection_is_independent_of_subscription_node_names() {
    let node = tp("trojan://dummy@198.51.100.5:443#reject", "");
    let mut o = opts("1.14.4");
    o.ipv6 = false;
    o.tun = false;
    o.mixed_port = Some(17890);
    let g = generate(&[node], &o).unwrap();
    let rule = g.config["route"]["rules"].as_array().unwrap().iter().find(|r| r["ip_version"] == 6).unwrap();
    assert_eq!(rule["action"], "reject");
    assert!(rule.get("outbound").is_none());
    assert!(g.config["outbounds"].as_array().unwrap().iter().any(|o| o["tag"] == "reject" && o["type"] == "trojan"));
    if let Ok(dir) = std::env::var("OFVPN_DUMP_DIR") {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            std::path::Path::new(&dir).join("client-ipv6-off.json"),
            serde_json::to_vec_pretty(&g.config).unwrap(),
        )
        .unwrap();
    }
}

#[test]
fn duplicate_names_are_suffixed() {
    let body = ofvpn_core::test_fixtures::fx(
        "vless://[[fake:uuid]]@203.0.113.1:443?security=tls#A\nvless://[[fake:uuid]]@203.0.113.2:443?security=tls#A",
    );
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
    let r = parse_subscription(PLAIN()).unwrap();
    let mut o = opts("1.14.4");
    o.isp_exit = Some(IspExit {
        enabled: true,
        protocol: "socks".into(),
        server: "isp.example.net".into(),
        port: 1080,
        username: None,
        password: None,
        ..Default::default()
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
        let lan = rules
            .iter()
            .position(|r| r["domain_suffix"].as_array().is_some_and(|s| s.iter().any(|x| x == "home.arpa")))
            .unwrap();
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
                "direct" => assert_eq!(
                    ob["domain_resolver"]["server"], "dns-remote",
                    "names reaching direct are resolved in the tunnel"
                ),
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
    let r = parse_subscription(PLAIN()).unwrap();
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
    assert!(!leaks(&|c| c["dns"]["rules"][0] =
        serde_json::json!({ "domain_suffix": ["lan", "local", "home.arpa"], "server": "dns-cn" }))
    .is_empty());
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
    assert!(!leaks(&|c| c["dns"]["rules"][2] =
        serde_json::json!({ "rule_set": ["geosite-cn", "geosite-geolocation-!cn"], "server": "dns-cn" }))
    .is_empty());
    assert!(!leaks(&|c| c["dns"]["rules"][2] =
        serde_json::json!({ "rule_set": ["geosite-cn"], "domain": ["x.com"], "server": "dns-bootstrap" }))
    .is_empty());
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
    let uuid = ofvpn_core::test_fixtures::fx("[[fake:uuid]]");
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
    let r = parse_subscription(ofvpn_core::test_fixtures::all_protocols()).unwrap();
    let hosts: Vec<String> =
        r.nodes.iter().filter(|n| n.server.parse::<IpAddr>().is_err()).map(|n| n.server.clone()).collect();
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
                assert!(
                    ob["tls"]["server_name"].as_str().is_some_and(|s| s.parse::<IpAddr>().is_err()),
                    "SNI keeps a name: {ob}"
                );
            }
            if ob["transport"]["type"] == "ws" {
                assert!(ob["transport"]["headers"]["Host"].is_string(), "WS Host kept: {ob}");
            }
        }
    }
    assert!(seen_pinned);
}

fn urule(
    id: &str,
    kind: ofvpn_core::rules::RuleKind,
    value: &str,
    action: ofvpn_core::rules::RuleAction,
) -> ofvpn_core::rules::UserRule {
    ofvpn_core::rules::UserRule {
        sync_id: None,
        id: id.into(),
        kind,
        value: value.into(),
        action,
        group: None,
        enabled: true,
        note: String::new(),
    }
}

/// P0-1: user rules are inserted after the system rules and before 国内直连, in order; domain
/// rules are mirrored into DNS; 国内直连 off = global mode; final / groups never direct.
#[test]
fn user_rules_and_global_mode() {
    use ofvpn_core::rules::{Routing, RuleAction::*, RuleKind::*};
    use serde_json::json;
    let r = parse_subscription(PLAIN()).unwrap();
    let rules = vec![
        urule("a", DomainSuffix, "*.Corp.Example", Direct),
        urule("b", Domain, "www.baidu.com", Proxy),
        urule("c", IpCidr, "10.20.0.0/16", Direct),
        urule("d", ProcessName, "game.exe", Direct),
        urule("e", DomainKeyword, "adserver", Reject),
        ofvpn_core::rules::UserRule { enabled: false, ..urule("f", Domain, "off.example", Direct) },
    ];
    let mut o = opts("1.14.4");
    o.routing = Routing { cn_direct: true, rules: rules.clone(), groups: Vec::new(), rule_sets: Vec::new() };
    let g = generate(&r.nodes, &o).unwrap();
    let c = &g.config;
    assert_eq!(audit(c), Vec::<String>::new());
    let rr = c["route"]["rules"].as_array().unwrap();
    let pos = |m: &serde_json::Value| rr.iter().position(|x| x == m).unwrap_or_else(|| panic!("{m} missing"));
    let private = pos(&json!({ "ip_is_private": true, "outbound": "direct" }));
    let a = pos(&json!({ "domain_suffix": ["corp.example"], "outbound": "direct" }));
    let b = pos(&json!({ "domain": ["www.baidu.com"], "outbound": "proxy" }));
    let cc = pos(&json!({ "ip_cidr": ["10.20.0.0/16"], "outbound": "direct" }));
    let d = pos(&json!({ "process_name": ["game.exe"], "outbound": "direct" }));
    let e = pos(&json!({ "domain_keyword": ["adserver"], "action": "reject" }));
    let cn = pos(&json!({ "rule_set": ["geosite-cn", "geoip-cn"], "outbound": "direct" }));
    assert!(private < a && a < b && b < cc && cc < d && d < e && e < cn, "order");
    assert!(!c.to_string().contains("off.example"), "disabled rule not generated");
    assert_eq!(c["route"]["final"], "proxy");
    // DNS mirror: user direct → dns-cn, user proxy (even a CN domain) → fakeip / remote, before geosite-cn
    let dr = c["dns"]["rules"].as_array().unwrap();
    let dpos = |m: &serde_json::Value| dr.iter().position(|x| x == m).unwrap_or_else(|| panic!("{m} missing"));
    let da = dpos(&json!({ "domain_suffix": ["corp.example"], "server": "dns-cn" }));
    let db = dpos(&json!({ "domain": ["www.baidu.com"], "query_type": ["A", "AAAA"], "server": "dns-fakeip" }));
    let db2 = dpos(&json!({ "domain": ["www.baidu.com"], "server": "dns-remote" }));
    let de = dpos(&json!({ "domain_keyword": ["adserver"], "action": "predefined", "rcode": "NXDOMAIN" }));
    let dcn = dpos(&json!({ "rule_set": ["geosite-cn"], "server": "dns-cn" }));
    assert!(2 <= da && da < db && db < db2 && db2 < de && de < dcn);

    // global mode: no CN split anywhere, still never direct as final or in a group
    o.routing.cn_direct = false;
    let g = generate(&r.nodes, &o).unwrap();
    let c = &g.config;
    assert_eq!(audit(c), Vec::<String>::new());
    let s = c.to_string();
    assert!(!s.contains("geosite-cn") && !s.contains("geoip-cn"));
    assert_eq!(c["route"]["rule_set"], json!([]));
    assert_eq!(c["route"]["final"], "proxy");
    for ob in c["outbounds"].as_array().unwrap() {
        if ob["type"] == "selector" || ob["type"] == "urltest" {
            assert!(!ob["outbounds"].as_array().unwrap().iter().any(|m| m == "direct"));
        }
    }
    // user rules still apply in global mode
    assert!(c["route"]["rules"]
        .as_array()
        .unwrap()
        .contains(&json!({ "domain_suffix": ["corp.example"], "outbound": "direct" })));

    // ISP exit: a 代理 rule follows the ISP exit like final does
    let mut o2 = opts("1.14.4");
    o2.routing = Routing {
        cn_direct: true,
        rules: vec![urule("b", Domain, "x.example", Proxy)],
        groups: Vec::new(),
        rule_sets: Vec::new(),
    };
    o2.isp_exit = Some(IspExit {
        enabled: true,
        protocol: "socks".into(),
        server: "203.0.113.9".into(),
        port: 1080,
        username: None,
        password: None,
        ..Default::default()
    });
    let g = generate(&r.nodes, &o2).unwrap();
    assert!(g.config["route"]["rules"]
        .as_array()
        .unwrap()
        .contains(&json!({ "domain": ["x.example"], "outbound": "isp-exit" })));
    assert_eq!(g.config["route"]["final"], "isp-exit");

    // invalid / leaking tables never produce a config
    for bad in [
        urule("x", IpCidr, "0.0.0.0/0", Direct),
        urule("x", DomainSuffix, "dns.google", Direct),
        urule("x", ProcessName, "sing-box.exe", Direct),
    ] {
        let mut o3 = opts("1.14.4");
        o3.routing.rules = vec![bad];
        assert!(generate(&r.nodes, &o3).is_err());
    }
}

/// The service-side audit refuses configs whose route rules amount to "everything direct" or
/// leak DNS, even if they did not come from the generator.
#[test]
fn audit_reports_leaking_direct_routes() {
    use serde_json::json;
    let r = parse_subscription(PLAIN()).unwrap();
    let base = generate(&r.nodes, &opts("1.14.4")).unwrap().config;
    let with_rule = |rule: serde_json::Value| {
        let mut c = base.clone();
        c["route"]["rules"].as_array_mut().unwrap().insert(3, rule);
        audit(&c)
    };
    for rule in [
        json!({ "outbound": "direct" }),
        json!({ "network": ["tcp", "udp"], "outbound": "direct" }),
        json!({ "port": [443], "outbound": "direct" }),
        json!({ "ip_cidr": ["0.0.0.0/1", "128.0.0.0/1"], "outbound": "direct" }),
        json!({ "ip_cidr": ["::/0"], "outbound": "direct" }),
        json!({ "ip_cidr": ["198.18.0.0/15"], "outbound": "direct" }),
        json!({ "ip_cidr": ["1.1.1.1/32"], "outbound": "direct" }),
        json!({ "domain_suffix": ["dns.google"], "outbound": "direct" }),
        json!({ "domain_keyword": ["e"], "outbound": "direct" }),
        json!({ "domain": ["x.example"], "invert": true, "outbound": "direct" }),
        json!({ "type": "logical", "mode": "or", "rules": [], "outbound": "direct" }),
    ] {
        assert!(!with_rule(rule.clone()).is_empty(), "{rule}");
    }
    // narrow direct rules are fine
    assert!(with_rule(json!({ "domain_suffix": ["corp.example"], "outbound": "direct" })).is_empty());
    assert!(with_rule(json!({ "ip_cidr": ["0.0.0.0/0"], "outbound": "proxy" })).is_empty());
    // a DNS rule sending a name to the direct resolver needs a matching direct route rule
    let mut c = base.clone();
    c["dns"]["rules"]
        .as_array_mut()
        .unwrap()
        .insert(2, json!({ "domain_suffix": ["corp.example"], "server": "dns-cn" }));
    assert!(!audit(&c).is_empty(), "no route rule sends corp.example direct");
    c["route"]["rules"]
        .as_array_mut()
        .unwrap()
        .insert(3, json!({ "domain_suffix": ["corp.example"], "outbound": "direct" }));
    assert!(audit(&c).is_empty(), "{:?}", audit(&c));
    c["route"]["rules"].as_array_mut().unwrap()[3] = json!({ "domain_suffix": ["corp.example"], "outbound": "proxy" });
    assert!(!audit(&c).is_empty(), "proxied names must not be resolved outside the tunnel");
}

/// Subscription rules never enter the user's routing table.
#[test]
fn subscription_rules_are_not_merged() {
    let body = format!("{fx_plain}\nDOMAIN-SUFFIX,leak.example,DIRECT\nIP-CIDR,0.0.0.0/0,DIRECT\nMATCH,DIRECT\nrules:\n  - MATCH,DIRECT\n", fx_plain = PLAIN());
    let r = parse_subscription(&body).unwrap();
    assert_eq!(r.nodes.len(), parse_subscription(PLAIN()).unwrap().nodes.len());
    let c = generate(&r.nodes, &opts("1.14.4")).unwrap().config;
    let s = c.to_string();
    assert!(!s.contains("leak.example") && !s.contains("0.0.0.0/0"));
    assert_eq!(c["route"]["final"], "proxy");
    assert!(audit(&c).is_empty());
}

#[test]
fn clash_groups_generate_safe_selectors_without_importing_network_policy() {
    let (_, r) = ofvpn_core::subscription::parse_any(
        r#"proxies:
  - {name: ' HK ', type: trojan, server: hk.test, port: 443, password: demo-pw}
  - {name: HK, type: trojan, server: hk.test, port: 8443, password: demo-pw}
proxy-groups:
  - {name: choose, type: select, proxies: [DIRECT, pool, HK]}
  - {name: pool, type: url-test, include-all: true, url: 'https://external.test/'}
rules: ['MATCH,DIRECT']
dns: {nameserver: [external.test]}
tun: {enable: false}"#,
    )
    .unwrap();
    let mut options = opts("1.14.10");
    let base = generate(&r.nodes, &options).unwrap().config;
    options.routing.groups = r.groups;
    let generated = generate(&r.nodes, &options).unwrap();
    for key in ["route", "dns", "inbounds"] {
        assert_eq!(generated.config[key], base[key]);
    }
    assert_eq!(generated.group_members.len(), 2);
    assert!(generated.group_members.values().all(|tags| tags == &["HK", "HK (2)"]));
    assert!(!generated.config.to_string().contains("external.test"));
    assert!(audit(&generated.config).is_empty());
}

// ── P0-2: takeover modes, loopback-only system proxy listener, DNS policy ──

fn gen_mode(tun: bool, port: Option<u16>) -> serde_json::Value {
    let nodes = parse_subscription(PLAIN()).unwrap().nodes;
    let mut o = opts("1.14.4");
    o.tun = tun;
    o.mixed_port = port;
    generate(&nodes, &o).unwrap().config
}

#[test]
fn takeover_modes_generate_and_pass_audit() {
    let tun = gen_mode(true, None);
    let types = |c: &serde_json::Value| {
        c["inbounds"].as_array().unwrap().iter().map(|i| i["type"].as_str().unwrap().to_string()).collect::<Vec<_>>()
    };
    assert_eq!(types(&tun), ["tun"]);
    let both = gen_mode(true, Some(17890));
    assert_eq!(types(&both), ["tun", "mixed"]);
    let proxy = gen_mode(false, Some(17890));
    assert_eq!(types(&proxy), ["mixed"]);
    let mixed = &proxy["inbounds"][0];
    assert_eq!(mixed["listen"], "127.0.0.1");
    assert_eq!(mixed["listen_port"], 17890);
    assert!(mixed.get("set_system_proxy").is_none(), "the client sets the system proxy, not the SYSTEM core");
    for c in [&tun, &both, &proxy] {
        assert!(audit(c).is_empty(), "{:?}", audit(c));
        assert_ne!(c["route"]["final"], "direct");
        assert_eq!(c["route"]["rules"][1], serde_json::json!({ "protocol": "dns", "action": "hijack-dns" }));
    }
    // neither inbound / low port refused by the generator
    let nodes = parse_subscription(PLAIN()).unwrap().nodes;
    let mut o = opts("1.14.4");
    o.tun = false;
    assert!(generate(&nodes, &o).is_err());
    o.mixed_port = Some(80);
    assert!(generate(&nodes, &o).is_err());
}

#[test]
fn audit_refuses_non_loopback_or_foreign_inbounds() {
    let base = gen_mode(true, Some(17890));
    let with = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut c = base.clone();
        f(&mut c);
        audit(&c)
    };
    for listen in ["0.0.0.0", "::", "192.168.1.5", "localhost", "", "fe80::1"] {
        let v = with(&|c| c["inbounds"][1]["listen"] = listen.into());
        assert!(v.iter().any(|x| x.contains("not loopback")), "{listen}: {v:?}");
    }
    for listen in ["127.0.0.1", "::1", "127.0.0.2", "[::1]"] {
        assert!(with(&|c| c["inbounds"][1]["listen"] = listen.into()).is_empty(), "{listen}");
    }
    assert!(
        !with(&|c| {
            c["inbounds"][1].as_object_mut().unwrap().remove("listen");
        })
        .is_empty(),
        "listen missing (sing-box default is all interfaces)"
    );
    assert!(!with(&|c| c["inbounds"][1]["set_system_proxy"] = true.into()).is_empty());
    assert!(!with(&|c| c["inbounds"][1]["listen_port"] = 0.into()).is_empty());
    for ty in ["socks", "http", "shadowsocks", "direct", "redirect"] {
        let v = with(&|c| {
            c["inbounds"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({"type": ty, "tag": "x", "listen": "127.0.0.1", "listen_port": 1081}))
        });
        assert!(v.iter().any(|x| x.contains("not allowed")), "{ty}: {v:?}");
    }
    let v = with(&|c| {
        let t = c["inbounds"][0].clone();
        c["inbounds"].as_array_mut().unwrap().push(t);
    });
    assert!(v.iter().any(|x| x.contains("more than one tun")));
    let v = with(&|c| c["inbounds"] = serde_json::json!([]));
    assert!(v.iter().any(|x| x == "no inbound"));
    // TUN, when present, keeps strict_route
    assert!(!with(&|c| c["inbounds"][0]["strict_route"] = false.into()).is_empty());
}

/// The firewall permits the TUN's own addresses as "the tunnel", so a broad prefix would permit
/// every destination and silently turn the kill switch into a no-op while it still reports
/// "protected".
#[test]
fn audit_refuses_a_tun_address_that_covers_the_internet() {
    let base = gen_mode(true, Some(17890));
    let with = |addr: serde_json::Value| {
        let mut c = base.clone();
        c["inbounds"][0]["address"] = addr;
        audit(&c)
    };
    for bad in [
        serde_json::json!(["0.0.0.0/0"]),
        serde_json::json!(["::/0"]),
        serde_json::json!(["172.16.0.0/12"]),
        serde_json::json!(["10.0.0.0/8"]),
        serde_json::json!(["fdfe:dcba:9876::1/64"]),
        serde_json::json!(["8.8.8.8/32"]),
        serde_json::json!(["not-an-address"]),
        serde_json::json!(["172.19.0.1"]),
    ] {
        let v = with(bad.clone());
        assert!(v.iter().any(|x| x.contains("tun address")), "{bad}: {v:?}");
    }
    // no address at all is fine: sing-box picks its own private default and the firewall then has
    // no tunnel permit to hand out
    assert!(with(serde_json::json!([])).is_empty());
    assert!(with(serde_json::Value::Null).is_empty());
    for good in [serde_json::json!(["172.19.0.1/30"]), serde_json::json!(["172.19.0.1/30", "fdfe:dcba:9876::1/126"])] {
        assert!(with(good.clone()).is_empty(), "{good}");
    }
}

#[test]
fn dns_policy_options_never_leak() {
    let nodes = parse_subscription(PLAIN()).unwrap().nodes;
    let dns_server_of = |c: &serde_json::Value, tag: &str| {
        c["dns"]["servers"].as_array().unwrap().iter().find(|s| s["tag"] == tag).cloned()
    };
    // every preset combination × fakeip × hijack × mode passes the audit
    for r in ofvpn_core::traffic::REMOTE_DNS {
        for cn in ofvpn_core::traffic::CN_DNS {
            for fakeip in [true, false] {
                for hijack in [true, false] {
                    for (tun, port) in [(true, None), (false, Some(17890)), (true, Some(17890))] {
                        let mut o = opts("1.14.4");
                        o.remote_dns = r.server.into();
                        o.cn_dns = cn.server.into();
                        o.fakeip = fakeip;
                        o.dns_hijack = hijack;
                        o.tun = tun;
                        o.mixed_port = port;
                        let c = generate(&nodes, &o).unwrap().config;
                        assert!(audit(&c).is_empty(), "{} {} {fakeip} {hijack}: {:?}", r.id, cn.id, audit(&c));
                        assert_eq!(dns_server_of(&c, "dns-remote").unwrap()["server"], r.server);
                        assert_eq!(dns_server_of(&c, "dns-remote").unwrap()["detour"], "proxy");
                        assert_eq!(dns_server_of(&c, "dns-cn").unwrap()["server"], cn.server);
                        assert_eq!(c["dns"]["final"], "dns-remote");
                        assert_eq!(dns_server_of(&c, "dns-fakeip").is_some(), fakeip);
                        let dns_rule = &c["route"]["rules"][1];
                        if hijack {
                            assert_eq!(dns_rule["action"], "hijack-dns");
                        } else {
                            assert_eq!(
                                *dns_rule,
                                serde_json::json!({ "protocol": "dns", "outbound": "proxy" }),
                                "hijack off: DNS packets go into the tunnel, never direct"
                            );
                        }
                        assert!(!c.to_string().contains("\"dns-fakeip\"") || fakeip);
                    }
                }
            }
        }
    }
    // free-form servers are refused (presets only)
    for (remote, cn) in
        [("8.8.4.4", "223.5.5.5"), ("1.1.1.1", "8.8.8.8"), ("223.5.5.5", "223.5.5.5"), ("dns.google", "223.5.5.5")]
    {
        let mut o = opts("1.14.4");
        o.remote_dns = remote.into();
        o.cn_dns = cn.into();
        assert!(generate(&nodes, &o).is_err(), "{remote} / {cn}");
    }
    // a direct rule ahead of the DNS rule, or a DNS rule sending to direct, is refused
    let base = gen_mode(true, None);
    let mut c = base.clone();
    c["route"]["rules"]
        .as_array_mut()
        .unwrap()
        .insert(1, serde_json::json!({ "ip_is_private": true, "outbound": "direct" }));
    assert!(audit(&c).iter().any(|x| x.contains("DNS packets can be routed direct")), "{:?}", audit(&c));
    let mut c = base.clone();
    c["route"]["rules"][1] = serde_json::json!({ "protocol": "dns", "outbound": "direct" });
    assert!(audit(&c).iter().any(|x| x.contains("DNS packets")));
    let mut c = base.clone();
    c["route"]["rules"].as_array_mut().unwrap().remove(1);
    assert!(audit(&c).iter().any(|x| x.contains("DNS packets")));
    let mut c = base;
    c["route"]["rules"].as_array_mut().unwrap().remove(0);
    assert!(audit(&c).iter().any(|x| x.contains("DNS packets") || x.contains("sniff")), "no sniff → protocol unknown");
}

// ── review round 2: process-direct DNS, IP rules for connections by name, DoH system rule ──

#[test]
fn process_direct_never_uses_the_cn_resolver_for_other_names() {
    use ofvpn_core::rules::{RuleAction::*, RuleKind::*};
    let nodes = parse_subscription(PLAIN()).unwrap().nodes;
    let mut o = opts("1.14.4");
    o.routing.rules = vec![
        urule("p1", ProcessName, "chrome.exe", Direct),
        urule("d1", DomainSuffix, "corp.example", Direct),
        urule("i1", IpCidr, "203.0.113.0/24", Proxy),
    ];
    let c = generate(&nodes, &o).unwrap().config;
    assert!(audit(&c).is_empty(), "{:?}", audit(&c));
    let direct = c["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == "direct").unwrap();
    assert_eq!(direct["domain_resolver"]["server"], "dns-remote", "process / IP direct: resolved through the tunnel");
    let rr = c["route"]["rules"].as_array().unwrap();
    let pos = |v: &serde_json::Value| rr.iter().position(|r| r == v).unwrap_or_else(|| panic!("missing {v}"));
    // dns-cn only for the names whose DNS goes there anyway: the user's direct domain + geosite-cn
    let to_cn: Vec<&serde_json::Value> = rr.iter().filter(|r| r["server"] == "dns-cn").collect();
    assert_eq!(
        to_cn,
        vec![
            &serde_json::json!({ "domain_suffix": ["corp.example"], "action": "resolve", "server": "dns-cn" }),
            &serde_json::json!({ "rule_set": ["geosite-cn"], "action": "resolve", "server": "dns-cn" }),
        ]
    );
    assert!(
        pos(&serde_json::json!({ "domain_suffix": ["corp.example"], "action": "resolve", "server": "dns-cn" }))
            < pos(&serde_json::json!({ "domain_suffix": ["corp.example"], "outbound": "direct" }))
    );
    // Review round 3 item 3: IP rules first match literal-IP destinations before the CN split
    // (user rules keep priority); connections by name are resolved — in the tunnel — only AFTER
    // the domain rules and the CN split, so CN sites never wait for the tunnel's resolver.
    let ip_rule = serde_json::json!({ "ip_cidr": ["203.0.113.0/24"], "outbound": "proxy" });
    let ips: Vec<usize> = rr.iter().enumerate().filter(|(_, r)| **r == ip_rule).map(|(i, _)| i).collect();
    assert_eq!(ips.len(), 2, "IP rule in both passes");
    let resolve = pos(&serde_json::json!({ "action": "resolve", "server": "dns-remote" }));
    let cn_resolve = pos(&serde_json::json!({ "rule_set": ["geosite-cn"], "action": "resolve", "server": "dns-cn" }));
    let cn = pos(&serde_json::json!({ "rule_set": ["geosite-cn", "geoip-cn"], "outbound": "direct" }));
    assert!(ips[0] < cn_resolve && cn_resolve < cn && cn < resolve && resolve < ips[1]);
    assert_eq!(rr.iter().filter(|r| r["action"] == "resolve" && r["server"] == "dns-remote").count(), 1);
    assert!(rr[..cn].iter().all(|r| r["server"] != "dns-remote"), "nothing resolved remotely before the CN split");
    assert_eq!(c["route"]["final"], "proxy");
    // apps' own DoH / DoT goes into the tunnel before user rules and the CN split
    let doh = rr
        .iter()
        .position(|r| {
            r["ip_cidr"].as_array().is_some_and(|a| a.iter().any(|x| x == "223.5.5.0/24")) && r["outbound"] == "proxy"
        })
        .unwrap();
    assert!(doh < pos(&serde_json::json!({ "process_name": ["chrome.exe"], "outbound": "direct" })) && doh < cn);
    assert!(rr.iter().any(|r| r["domain_suffix"].as_array().is_some_and(|a| a.iter().any(|x| x == "dns.alidns.com"))
        && r["outbound"] == "proxy"));
    // DNS: a process rule does not change anyone's DNS (no process matcher in dns rules)
    assert!(!c["dns"].to_string().contains("chrome.exe"));
}

#[test]
fn audit_catches_cn_resolver_misuse() {
    use ofvpn_core::rules::{RuleAction::*, RuleKind::*};
    let nodes = parse_subscription(PLAIN()).unwrap().nodes;
    let mut o = opts("1.14.4");
    o.routing.rules =
        vec![urule("p1", ProcessName, "chrome.exe", Direct), urule("d1", DomainSuffix, "corp.example", Direct)];
    let base = generate(&nodes, &o).unwrap().config;
    let leaks = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut c = base.clone();
        f(&mut c);
        audit(&c)
    };
    let direct_idx = base["outbounds"].as_array().unwrap().iter().position(|o| o["tag"] == "direct").unwrap();
    // the old behaviour: direct resolves via dns-cn
    let v = leaks(&|c| c["outbounds"][direct_idx]["domain_resolver"] = serde_json::json!({ "server": "dns-cn" }));
    assert!(v.iter().any(|x| x.contains("outbound direct resolves names via dns-cn")), "{v:?}");
    // a resolve via dns-cn for anything but geosite-cn / a user direct domain rule
    for bad in [
        serde_json::json!({ "action": "resolve", "server": "dns-cn" }),
        serde_json::json!({ "process_name": ["chrome.exe"], "action": "resolve", "server": "dns-cn" }),
        serde_json::json!({ "domain_suffix": ["other.example"], "action": "resolve", "server": "dns-cn" }),
        serde_json::json!({ "rule_set": ["geoip-cn"], "action": "resolve", "server": "dns-cn" }),
    ] {
        let v = leaks(&|c| c["route"]["rules"].as_array_mut().unwrap().insert(3, bad.clone()));
        assert!(v.iter().any(|x| x.contains("resolves names via dns-cn")), "{bad}: {v:?}");
    }
    // allowed: exactly the user's direct domain matcher, geosite-cn, or the tunnel's resolver
    for ok in [
        serde_json::json!({ "domain_suffix": ["corp.example"], "action": "resolve", "server": "dns-cn" }),
        serde_json::json!({ "rule_set": ["geosite-cn"], "action": "resolve", "server": "dns-cn" }),
        serde_json::json!({ "action": "resolve", "server": "dns-remote" }),
    ] {
        assert!(leaks(&|c| c["route"]["rules"].as_array_mut().unwrap().insert(3, ok.clone())).is_empty(), "{ok}");
    }
    // a direct rule for a DNS process / overlapping a public DNS range is refused by the audit too
    let v = leaks(&|c| {
        c["route"]["rules"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({ "process_name": ["svchost.exe"], "outbound": "direct" }))
    });
    assert!(v.iter().any(|x| x.contains("svchost.exe")), "{v:?}");
    let v = leaks(&|c| {
        c["route"]["rules"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({ "ip_cidr": ["104.16.0.0/12"], "outbound": "direct" }))
    });
    assert!(v.iter().any(|x| x.contains("104.16.0.0/12")), "{v:?}");
}

// ── 允许局域网连接 / IPv6 开关 ──

#[test]
fn allow_lan_widens_only_the_mixed_listener() {
    let nodes = parse_subscription(PLAIN()).unwrap().nodes;
    let mut o = opts("1.14.4");
    o.mixed_port = Some(17890);
    o.allow_lan = true;
    let c = generate(&nodes, &o).unwrap().config;
    let mixed = c["inbounds"].as_array().unwrap().iter().find(|i| i["type"] == "mixed").unwrap();
    assert_eq!(mixed["listen"], "0.0.0.0");
    // the client's audit runs with the flag; the service-side default (no flag) refuses it
    assert!(audit_with(&c, true).is_empty(), "{:?}", audit_with(&c, true));
    assert!(audit(&c).iter().any(|x| x.contains("not loopback")), "wildcard needs the explicit flag");
    // nothing else moved: clash_api and the TUN stay as they were
    assert_eq!(c["experimental"]["clash_api"]["external_controller"], "127.0.0.1:9090");
    assert_eq!(c["inbounds"][0]["type"], "tun");
    // a specific LAN address is still refused, even with the flag
    let mut c2 = c.clone();
    c2["inbounds"][1]["listen"] = "192.168.1.5".into();
    assert!(audit_with(&c2, true).iter().any(|x| x.contains("not loopback")));
    // allow_lan without a listener is a generator error (nothing could carry it)
    let mut o2 = opts("1.14.4");
    o2.allow_lan = true;
    assert!(generate(&nodes, &o2).is_err());
}

#[test]
fn ipv6_off_removes_v6_from_the_tunnel() {
    let nodes = parse_subscription(PLAIN()).unwrap().nodes;
    let mut o = opts("1.14.4");
    o.ipv6 = false;
    let c = generate(&nodes, &o).unwrap().config;
    let addr = c["inbounds"][0]["address"].as_array().unwrap();
    assert!(addr.iter().all(|a| !a.as_str().unwrap().contains(':')), "no v6 address on the adapter: {addr:?}");
    let fake = c["dns"]["servers"].as_array().unwrap().iter().find(|s| s["tag"] == "dns-fakeip").unwrap();
    assert!(fake.get("inet6_range").is_none(), "no fake v6 range");
    assert!(
        c["dns"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["query_type"] == serde_json::json!(["AAAA"]) && r["rcode"] == "NOERROR"),
        "AAAA answered empty so apps fall back to IPv4"
    );
    assert!(
        c["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["ip_version"] == 6 && r["action"] == "reject" && r.get("outbound").is_none()),
        "leftover IPv6 is dropped, never leaked"
    );
    assert!(audit(&c).is_empty(), "{:?}", audit(&c));
    // default keeps IPv6 in the tunnel
    let c6 = generate(&nodes, &opts("1.14.4")).unwrap().config;
    assert!(c6["inbounds"][0]["address"].as_array().unwrap().iter().any(|a| a.as_str().unwrap().contains(':')));
}

/// Claude-style IP/DNS leak protection, locked across every takeover / DNS combination:
/// sensitive foreign names must resolve through the tunnel (dns-remote, detour proxy) and
/// route via the proxy — never dns-cn, never direct. The disclosed domestic node-name fallback
/// can never widen this: pins only ever feed node `server` fields, even when the pin map itself
/// carries a sensitive name. (claude.ai / anthropic.com are foreign domains: the geosite-cn /
/// geoip-cn rule sets cannot match them; these assertions guarantee no *other* CN/direct path
/// exists, and fail if a future rule or default change creates one.)
#[test]
fn claude_never_leaks_to_cn_dns_or_direct() {
    use serde_json::json;
    const SENSITIVE: &[&str] = &["claude.ai", "api.anthropic.com", "anthropic.com", "console.anthropic.com"];
    let r = parse_subscription(PLAIN()).unwrap();
    let catches = |rule: &serde_json::Value, host: &str| -> bool {
        let exact = rule["domain"].as_array().is_some_and(|a| a.iter().any(|d| d.as_str() == Some(host)));
        let suffix = rule["domain_suffix"].as_array().is_some_and(|a| {
            a.iter().any(|d| {
                let d = d.as_str().unwrap_or("");
                host == d || host.ends_with(&format!(".{d}"))
            })
        });
        let keyword = rule["domain_keyword"]
            .as_array()
            .is_some_and(|a| a.iter().any(|d| host.contains(d.as_str().unwrap_or(""))));
        exact || suffix || keyword
    };
    for (tun, mixed) in [(true, None), (false, Some(17890u16)), (true, Some(17890u16))] {
        for fakeip in [true, false] {
            for hijack in [true, false] {
                for cn_direct in [true, false] {
                    let mut o = opts("1.14.4");
                    o.tun = tun;
                    o.mixed_port = mixed;
                    o.fakeip = fakeip;
                    o.dns_hijack = hijack;
                    o.routing.cn_direct = cn_direct;
                    // a sensitive name in the pin map must stay inert: pins feed node servers only
                    o.pinned_ips.insert("claude.ai".into(), "203.0.113.7".parse().unwrap());
                    let g = generate(&r.nodes, &o).unwrap();
                    let c = &g.config;
                    let ctx =
                        format!("tun={tun} mixed={mixed:?} fakeip={fakeip} hijack={hijack} cn_direct={cn_direct}");

                    // foreign DNS resolves through the tunnel; CN DNS is geosite-only
                    assert_eq!(c["dns"]["final"], "dns-remote", "{ctx}");
                    let remote =
                        c["dns"]["servers"].as_array().unwrap().iter().find(|s| s["tag"] == "dns-remote").unwrap();
                    assert_eq!(remote["detour"], "proxy", "{ctx}");
                    assert_eq!(c["route"]["default_domain_resolver"]["server"], "dns-remote", "{ctx}");
                    for rule in c["dns"]["rules"].as_array().unwrap() {
                        if rule["server"] == "dns-cn" {
                            assert_eq!(
                                rule["rule_set"],
                                json!(["geosite-cn"]),
                                "{ctx}: dns-cn reachable beyond geosite-cn"
                            );
                        }
                        for host in SENSITIVE {
                            assert!(!(catches(rule, host) && rule["server"] == "dns-cn"), "{ctx}: {host} → dns-cn");
                        }
                    }

                    // routing: proxy final; direct only for LAN or the CN rule sets
                    assert_eq!(c["route"]["final"], "proxy", "{ctx}");
                    for rule in c["route"]["rules"].as_array().unwrap() {
                        if rule["outbound"] == "direct" {
                            let lan = rule["ip_is_private"] == json!(true);
                            let cn = rule["rule_set"].as_array().is_some_and(|a| {
                                !a.is_empty() && a.iter().all(|s| s == "geosite-cn" || s == "geoip-cn")
                            });
                            assert!(lan || cn, "{ctx}: unexpected direct rule {rule}");
                        }
                        for host in SENSITIVE {
                            assert!(!(catches(rule, host) && rule["outbound"] == "direct"), "{ctx}: {host} → direct");
                        }
                    }

                    // apps' own DoH/DoT is forced into the tunnel; plain DNS never direct
                    let rs = c["route"]["rules"].as_array().unwrap();
                    assert!(
                        rs.iter().any(|x| x["ip_cidr"] == json!(ofvpn_core::rules::PUBLIC_DNS_NETS)
                            && x["port"] == json!([443, 853])
                            && x["outbound"] == "proxy"),
                        "{ctx}: public DoH/DoT not forced via proxy"
                    );
                    assert!(
                        rs.iter().any(|x| x["domain_suffix"] == json!(ofvpn_core::rules::PUBLIC_DOH_HOSTS)
                            && x["outbound"] == "proxy"),
                        "{ctx}: DoH hostnames not forced via proxy"
                    );
                    let dnsr = rs.iter().find(|x| x["protocol"] == "dns").unwrap();
                    assert!(dnsr["action"] == "hijack-dns" || dnsr["outbound"] == "proxy", "{ctx}: plain DNS escapes");

                    // pins — even a sensitive one — never reach dns / route / a node server
                    let dr = serde_json::to_string(&c["dns"]).unwrap() + &serde_json::to_string(&c["route"]).unwrap();
                    assert!(!dr.contains("203.0.113.7"), "{ctx}: pin leaked into dns/route");
                    assert!(
                        !c["outbounds"].as_array().unwrap().iter().any(|ob| ob["server"] == json!("203.0.113.7")),
                        "{ctx}: a node used the sensitive pin"
                    );
                    assert!(
                        c["outbounds"].as_array().unwrap().iter().any(|ob| ob["server"] == json!("198.51.100.99")),
                        "{ctx}: node pins must still land on node servers"
                    );
                    assert!(audit_with(c, false).is_empty(), "{ctx}: kill-switch audit");
                }
            }
        }
    }
}

#[test]
fn custom_doh_urls_stay_inside_the_leak_audit() {
    let nodes = parse_subscription(PLAIN()).unwrap().nodes;
    let mut o = opts("1.14.4");
    o.remote_dns = "https://dns.example/dns-query".into();
    o.cn_dns = "https://cn.example/dns-query".into();
    let g = generate(&nodes, &o).unwrap();
    let v = audit(&g.config);
    assert!(v.is_empty(), "{v:?}");
    let servers = g.config["dns"]["servers"].as_array().unwrap();
    let remote = servers.iter().find(|s| s["tag"] == "dns-remote").unwrap();
    assert_eq!(remote["server"], "dns.example");
    assert_eq!(remote["path"], "/dns-query");
    assert!(remote["server_url"].is_null());
    assert_eq!(remote["detour"], "proxy");
    assert_eq!(remote["domain_resolver"]["server"], "dns-remote-boot");
    let boot = servers.iter().find(|s| s["tag"] == "dns-remote-boot").unwrap();
    assert_eq!(boot["server"], "1.1.1.1");
    assert_eq!(boot["detour"], "proxy");
    let cn = servers.iter().find(|s| s["tag"] == "dns-cn").unwrap();
    assert_eq!(cn["server"], "cn.example");
    assert_eq!(cn["path"], "/dns-query");
    assert!(cn["server_url"].is_null());
    assert!(cn["detour"].is_null(), "CN resolver stays direct by design");
    assert_eq!(cn["domain_resolver"]["server"], "dns-remote");
    // global mode: the unused custom CN resolver must not break the audit either
    o.routing.cn_direct = false;
    let g = generate(&nodes, &o).unwrap();
    assert!(audit(&g.config).is_empty(), "{:?}", audit(&g.config));
    // IP 字面量与自定义端口的 DoH 不再添加冗余的 bootstrap 解析器
    let mut ip_doh = opts("1.14.4");
    ip_doh.remote_dns = "https://9.9.9.9:8443/custom-q".into();
    ip_doh.cn_dns = "https://223.5.5.5/dns-query".into();
    let ig = generate(&nodes, &ip_doh).unwrap();
    assert!(audit(&ig.config).is_empty(), "{:?}", audit(&ig.config));
    let isrv = ig.config["dns"]["servers"].as_array().unwrap();
    assert!(isrv.iter().all(|s| s["tag"] != "dns-remote-boot"));
    let irem = isrv.iter().find(|s| s["tag"] == "dns-remote").unwrap();
    assert_eq!(irem["server"], "9.9.9.9");
    assert_eq!(irem["server_port"], 8443);
    assert_eq!(irem["path"], "/custom-q");
    assert!(irem["domain_resolver"].is_null());
    // IPv6 字面量 DoH 同样识别为 IP，不附带 domain_resolver
    let mut ipv6_doh = opts("1.14.4");
    ipv6_doh.remote_dns = "https://[2400:3200::1]/dns-query".into();
    let iv6 = generate(&nodes, &ipv6_doh).unwrap();
    assert!(audit(&iv6.config).is_empty(), "{:?}", audit(&iv6.config));
    let v6_srv = iv6.config["dns"]["servers"].as_array().unwrap();
    assert!(v6_srv.iter().all(|s| s["tag"] != "dns-remote-boot"));
    let v6_rem = v6_srv.iter().find(|s| s["tag"] == "dns-remote").unwrap();
    assert_eq!(v6_rem["server"], "2400:3200::1");
    assert!(v6_rem["domain_resolver"].is_null());
    // presets keep the old shape: no bootstrap server, IP servers
    let p = generate(&nodes, &opts("1.14.4")).unwrap();
    let ps = p.config["dns"]["servers"].as_array().unwrap();
    assert!(ps.iter().all(|s| s["tag"] != "dns-remote-boot"));
    assert!(ps.iter().all(|s| s["server_url"].is_null()));
    // the generator still refuses non-HTTPS / credential-bearing endpoints
    let mut bad = opts("1.14.4");
    bad.remote_dns = "http://dns.example/q".into();
    assert!(generate(&nodes, &bad).is_err());
    bad.remote_dns = "https://u:p@dns.example/q".into();
    assert!(generate(&nodes, &bad).is_err());
}

#[test]
fn third_party_cf_copies_are_generated_and_audited() {
    use ofvpn_core::cfip::{expand, CfSelection};
    let mut nodes = parse_subscription(PLAIN()).unwrap().nodes;
    // Pretend the WS/TLS lines came from a third-party source.
    for n in &mut nodes {
        if n.is_cf_capable() {
            n.source = "third".into();
        }
    }
    let ips = vec!["104.16.0.1".parse().unwrap()];
    let all = expand(&nodes, &CfSelection::Auto, &ips);
    let copies: Vec<_> = all.iter().filter(|n| n.name.ends_with("-优选1")).collect();
    assert!(!copies.is_empty(), "third-party shaped lines get local copies");
    assert!(copies.iter().all(|n| n.source == "third"));
    // Not in auto unless the source opted in; copies inherit the source id.
    let mut o = opts("1.14.4");
    let g = generate(&all, &o).unwrap();
    let auto = g.config["outbounds"].as_array().unwrap().iter().find(|x| x["tag"] == "auto").unwrap();
    assert!(auto["outbounds"].as_array().unwrap().iter().all(|t| !t.as_str().unwrap_or("").ends_with("-优选1")));
    o.auto_sources.insert("third".into());
    let g = generate(&all, &o).unwrap();
    assert!(audit(&g.config).is_empty(), "{:?}", audit(&g.config));
    let auto = g.config["outbounds"].as_array().unwrap().iter().find(|x| x["tag"] == "auto").unwrap();
    assert!(auto["outbounds"].as_array().unwrap().iter().any(|t| t.as_str().unwrap_or("").ends_with("-优选1")));
}

#[test]
fn policy_groups_generate_tunnel_outbounds_and_pass_audit() {
    use ofvpn_core::rules::{GroupKind, PolicyGroup, RuleAction, RuleKind, UserRule};
    let nodes = parse_subscription(PLAIN()).unwrap().nodes;
    let member = nodes[0].name.clone();
    let mut o = opts("1.14.4");
    o.routing.groups.push(PolicyGroup {
        sync_id: None,
        id: "ai".into(),
        name: "AI 出口".into(),
        kind: GroupKind::Fallback,
        source_subscription: None,
        members: vec![member.clone()],
        manual_member: None,
        fail_closed: false,
    });
    let g = generate(&nodes, &o).unwrap();
    let outbounds = g.config["outbounds"].as_array().unwrap();
    let group = outbounds.iter().find(|x| x["tag"] == "group-ai").unwrap();
    assert_eq!(group["type"], "selector");
    assert_eq!(group["default"], member);
    assert_eq!(group["interrupt_exist_connections"], false);
    let proxy = outbounds.iter().find(|x| x["tag"] == "proxy").unwrap();
    assert!(
        !proxy["outbounds"].as_array().unwrap().iter().any(|t| t == "group-ai"),
        "a group is a rule target, not a selectable global line"
    );
    assert!(audit(&g.config).is_empty(), "{:?}", audit(&g.config));

    // A member that was skipped this round (renamed, filtered) drops out instead of bricking
    // the whole connect.
    o.routing.groups[0].members.push("missing-node".into());
    let g = generate(&nodes, &o).unwrap();
    let group = g.config["outbounds"].as_array().unwrap().iter().find(|x| x["tag"] == "group-ai").unwrap();
    assert_eq!(group["outbounds"].as_array().unwrap().len(), 1);
    assert_eq!(group["outbounds"][0], member);
    assert!(audit(&g.config).is_empty());

    // The default policy still falls back to the first available member if the pin is missing.
    o.routing.groups[0].manual_member = Some("missing-node".into());
    let g = generate(&nodes, &o).unwrap();
    assert_eq!(outbound_of(&g.config, "group-ai")["default"], member);
    assert!(audit(&g.config).is_empty());

    // A group left with no available member is dropped; it only fails the build while a rule
    // still targets it (a hand-edited settings file must not panic or ship a dangling route).
    o.routing.groups[0].members = vec!["missing-node".into()];
    let g = generate(&nodes, &o).unwrap();
    assert!(g.config["outbounds"].as_array().unwrap().iter().all(|x| x["tag"] != "group-ai"));
    o.routing.rules.push(UserRule {
        sync_id: None,
        id: "r1".into(),
        kind: RuleKind::DomainSuffix,
        value: "anthropic.com".into(),
        action: RuleAction::Proxy,
        group: Some("ai".into()),
        enabled: true,
        note: String::new(),
    });
    assert!(generate(&nodes, &o).is_err(), "a rule targeting a group with no available member is rejected");
}

#[test]
fn fail_closed_groups_reject_only_their_rules_and_recover_when_available() {
    use ofvpn_core::rules::{GroupKind, PolicyGroup, RuleAction::Proxy, RuleKind::*, UserRule};
    use serde_json::json;

    let nodes = parse_subscription(PLAIN()).unwrap().nodes;
    let pin = nodes[0].name.clone();
    let other = nodes[2].name.clone();
    let mut o = opts("1.14.10");
    o.routing.groups = vec![PolicyGroup {
        sync_id: None,
        id: "work".into(),
        name: "Work".into(),
        kind: GroupKind::Fallback,
        source_subscription: None,
        members: vec![other.clone(), pin.clone()],
        manual_member: Some(pin.clone()),
        fail_closed: true,
    }];
    let work = |id, kind, value| UserRule { group: Some("work".into()), ..urule(id, kind, value, Proxy) };
    o.routing.rules = vec![
        work("app", ProcessName, "work.exe"),
        urule("personal", ProcessName, "personal.exe", Proxy),
        work("path", ProcessPath, r"C:\Apps\work.exe"),
        work("site", DomainSuffix, "Corp.Example"),
        work("net", IpCidr, "192.0.2.0/24"),
        UserRule { enabled: false, ..work("off", Domain, "off.example") },
    ];

    // Missing pin with another usable member, removed pin, and no eligible members at all.
    for (kind, members, manual_member) in [
        (GroupKind::Fallback, vec![other.clone(), pin.clone()], Some(pin.clone())),
        (GroupKind::Fallback, vec![other.clone()], Some(pin.clone())),
        (GroupKind::Fallback, vec![pin.clone()], None),
        (GroupKind::Auto, vec![pin.clone()], None),
    ] {
        let mut missing = o.clone();
        let group = &mut missing.routing.groups[0];
        group.kind = kind;
        group.members = members;
        group.manual_member = manual_member;
        let g = generate(&nodes[2..], &missing).unwrap();
        let mut warnings = g.warnings.iter().filter(|w| w.contains("work") && w.contains("fail-closed"));
        assert_eq!(
            ofvpn_core::user_error::warning_bucket(warnings.next().unwrap()),
            "策略组出口不可用，将阻断匹配流量"
        );
        assert!(warnings.next().is_none(), "one warning per group");
        assert!(!g.group_members.contains_key("work"));
        assert!(g.config["outbounds"].as_array().unwrap().iter().all(|ob| ob["tag"] != "group-work"));
        assert_eq!(g.config["route"]["final"], "proxy");
        let routes = g.config["route"]["rules"].as_array().unwrap();
        assert!(routes.windows(4).any(|rules| rules
            == [
                json!({ "process_name": ["work.exe"], "action": "reject" }),
                json!({ "process_name": ["personal.exe"], "outbound": "proxy" }),
                json!({ "process_path": [r"C:\Apps\work.exe"], "action": "reject" }),
                json!({ "domain_suffix": ["corp.example"], "action": "reject" }),
            ]));
        let ip = json!({ "ip_cidr": ["192.0.2.0/24"], "action": "reject" });
        assert_eq!(routes.iter().filter(|r| **r == ip).count(), 2);
        assert!(routes.iter().all(|r| r["outbound"] != "group-work" && r["domain"][0] != "off.example"));
        assert!(g.config["dns"]["rules"]
            .as_array()
            .unwrap()
            .contains(&json!({ "domain_suffix": ["corp.example"], "action": "predefined", "rcode": "NXDOMAIN" })));
        assert_eq!(audit(&g.config), Vec::<String>::new());
    }

    let g = generate(&nodes, &o).unwrap();
    let group = outbound_of(&g.config, "group-work");
    assert_eq!(group["default"], pin);
    assert_eq!(group["outbounds"], json!([pin]));
    assert!(g.config["route"]["rules"]
        .as_array()
        .unwrap()
        .contains(&json!({ "process_name": ["work.exe"], "outbound": "group-work" })));
    assert_eq!(audit(&g.config), Vec::<String>::new());

    let mut unpinned = o.clone();
    unpinned.routing.groups[0].manual_member = None;
    let g = generate(&nodes[2..], &unpinned).unwrap();
    assert_eq!(outbound_of(&g.config, "group-work")["default"], other);
    assert!(g.config["route"]["rules"]
        .as_array()
        .unwrap()
        .contains(&json!({ "domain_suffix": ["corp.example"], "outbound": "group-work" })));
    assert!(g.warnings.iter().all(|w| !w.contains("fail-closed")));
    assert_eq!(audit(&g.config), Vec::<String>::new());

    // An ISP entry is a required detour, even if the same group also has ordinary route rules.
    o.isp_exit = Some(IspExit {
        enabled: true,
        server: "203.0.113.9".into(),
        entry_group: Some("work".into()),
        ..Default::default()
    });
    assert!(generate(&nodes[2..], &o).unwrap_err().to_string().contains("no available member"));
    o.routing.rules.clear();
    assert!(generate(&nodes[2..], &o).unwrap_err().to_string().contains("no available member"));
}

/// Manual smoke test against a **real** installed service (a pipe whose server is verified as the
/// SYSTEM ofVPN service). Not part of the normal run: it needs `ofVPNCore` installed and running.
///
/// `cargo test -p ofvpn-core --test integration -- --ignored the_real_service_is_accepted`
#[cfg(windows)]
#[test]
#[ignore]
fn the_real_service_is_accepted() {
    use ofvpn_core::ipc::{call, Request, Response};
    match call(&Request::Ping).expect("the installed service must answer through the verified pipe") {
        Response::Pong { .. } => {}
        other => panic!("unexpected answer: {other:?}"),
    }
}

#[test]
fn hy2_subscription_defaults_bandwidth_and_port_hopping_generate_clean_config() {
    let sub = format!(
        "hysteria2://fakepw@203.0.113.88:443?sni=hop.example.com&pinPubSha256={fx_pk_enc}&mport=20000-50000&hop_interval=30&upmbps=50&downmbps=200#RAK-Hy2", fx_pk_enc = PK_ENC()
    );
    let r = parse_subscription(&sub).unwrap();
    assert_eq!(r.nodes.len(), 1);
    let mut o = opts("1.14.4");

    // 1. 未手动覆盖时自动输出订阅默认带宽与互斥的 server_ports + hop_interval
    let g1 = generate(&r.nodes, &o).unwrap();
    assert_eq!(audit(&g1.config), Vec::<String>::new());
    let ob1 = g1.config["outbounds"].as_array().unwrap().iter().find(|x| x["tag"] == "RAK-Hy2").unwrap();
    assert!(ob1.get("server_port").is_none(), "server_port must be omitted when server_ports is set");
    assert_eq!(ob1["server_ports"], serde_json::json!(["20000:50000"]));
    assert_eq!(ob1["hop_interval"], "30s");
    assert_eq!(ob1["up_mbps"], 50);
    assert_eq!(ob1["down_mbps"], 200);

    // 2. 手动设置带宽后优先级高于订阅默认值
    let bw_key = r.nodes[0].hy2_bandwidth_key().unwrap();
    o.hy2_bandwidth.insert(
        bw_key,
        ofvpn_core::singbox::Hy2Bandwidth {
            up_mbps: std::num::NonZeroU16::new(120).unwrap(),
            down_mbps: std::num::NonZeroU16::new(500).unwrap(),
        },
    );
    let g2 = generate(&r.nodes, &o).unwrap();
    assert_eq!(audit(&g2.config), Vec::<String>::new());
    let ob2 = g2.config["outbounds"].as_array().unwrap().iter().find(|x| x["tag"] == "RAK-Hy2").unwrap();
    assert_eq!(ob2["up_mbps"], 120);
    assert_eq!(ob2["down_mbps"], 500);
    assert_eq!(ob2["server_ports"], serde_json::json!(["20000:50000"]));
}

#[test]
fn auto_policy_group_excludes_insecure_nodes_and_passes_audit() {
    let mut nodes = parse_subscription(
        "trojan://pw@203.0.113.10:443?sni=safe.example#Safe-Node\n\
         trojan://pw@203.0.113.11:443?sni=bad.example&allowInsecure=1#Insecure-Node",
    )
    .unwrap()
    .nodes;
    for n in &mut nodes {
        n.source = "third1".into();
    }
    let mut o = opts("1.14.7");
    o.auto_sources.insert("third1".into());
    o.insecure_sources.insert("third1".into());
    o.routing.groups.push(ofvpn_core::rules::PolicyGroup {
        sync_id: None,
        id: "ai".into(),
        source_subscription: None,
        name: "AI Auto".into(),
        kind: ofvpn_core::rules::GroupKind::Auto,
        members: vec!["Safe-Node".into(), "Insecure-Node".into()],
        manual_member: None,
        fail_closed: false,
    });
    let g = generate(&nodes, &o).unwrap();
    assert!(audit(&g.config).is_empty(), "自动策略组剔除不安全节点后必须通过断网保护审计: {:?}", audit(&g.config));
    let grp = g.config["outbounds"].as_array().unwrap().iter().find(|x| x["tag"] == "group-ai").unwrap();
    let members: Vec<&str> = grp["outbounds"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
    assert_eq!(members, vec!["Safe-Node"]);
    assert!(g.warnings.iter().any(|w| w.contains("Insecure-Node")));
}

// ---------- strict exit cages (see ofvpn_core::cage) ----------

fn cage_instance(id: &str, egress: ofvpn_core::cage::CageEgress, port: u16) -> ofvpn_core::cage::CageInstance {
    ofvpn_core::cage::CageInstance {
        cage: ofvpn_core::cage::Cage {
            sync_id: None,
            id: id.into(),
            preset: Some(id.into()),
            enabled: true,
            egress,
            pinned_ip: None,
            process_bound: true,
        },
        port,
    }
}

fn outbound_of(c: &serde_json::Value, tag: &str) -> serde_json::Value {
    c["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == tag).unwrap().clone()
}

fn mutate_outbound(c: &serde_json::Value, tag: &str, f: impl FnOnce(&mut serde_json::Value)) -> serde_json::Value {
    let mut c = c.clone();
    for o in c["outbounds"].as_array_mut().unwrap() {
        if o["tag"] == tag {
            f(o);
            break;
        }
    }
    c
}

fn mutate_route_rule(c: &serde_json::Value, idx: usize, f: impl FnOnce(&mut serde_json::Value)) -> serde_json::Value {
    let mut c = c.clone();
    f(&mut c["route"]["rules"][idx]);
    c
}

#[test]
fn cage_starts_blocked_and_owns_its_traffic_end_to_end() {
    use ofvpn_core::cage::{CageEgress, TAG_BLOCK, TAG_PROBE, TAG_PROBE_IN};
    use serde_json::json;
    let r = parse_subscription(PLAIN()).unwrap();
    let egress = r.nodes[0].name.clone();
    let mut o = opts("1.14.7");
    o.cages = vec![cage_instance("claude", CageEgress::Node(egress.clone()), 24001)];
    o.cage_probe_port = Some(24002);
    let g = generate(&r.nodes, &o).unwrap();
    let c = &g.config;
    assert!(audit(c).is_empty(), "{:?}", audit(c));

    let inbounds = c["inbounds"].as_array().unwrap();
    let cage_in = inbounds.iter().find(|i| i["tag"] == "cage-in-claude").unwrap();
    assert_eq!(cage_in["type"], "mixed");
    assert_eq!(cage_in["listen"], "127.0.0.1");
    assert_eq!(cage_in["listen_port"], 24001);
    assert_eq!(inbounds.iter().find(|i| i["tag"] == TAG_PROBE_IN).unwrap()["listen_port"], 24002);

    assert_eq!(outbound_of(c, TAG_BLOCK)["type"], "block");
    let sel = outbound_of(c, "cage-out-claude");
    assert_eq!(sel["type"], "selector");
    assert_eq!(sel["outbounds"], json!([egress, TAG_BLOCK]));
    assert_eq!(sel["default"], TAG_BLOCK, "a cage must start blocked");
    assert_eq!(sel["interrupt_exist_connections"], true);
    assert_eq!(outbound_of(c, TAG_PROBE)["outbounds"], json!([egress]));

    let rules = c["route"]["rules"].as_array().unwrap();
    assert_eq!(rules[0]["action"], "sniff");
    // IPv6 与 QUIC 先拒，DNS 再进笼：否则发往 IPv6 的 DNS 查询会绕过 IPv6 拒绝。
    assert_eq!(rules[1], json!({ "inbound": ["cage-in-claude"], "ip_version": 6, "action": "reject" }));
    assert_eq!(rules[2], json!({ "inbound": ["cage-in-claude"], "protocol": "quic", "action": "reject" }));
    assert_eq!(rules[3], json!({ "inbound": ["cage-in-claude"], "protocol": "dns", "outbound": "cage-out-claude" }));
    assert_eq!(rules[4], json!({ "inbound": ["cage-in-claude"], "outbound": "cage-out-claude" }));
    assert_eq!(rules[5], json!({ "inbound": [TAG_PROBE_IN], "ip_version": 6, "action": "reject" }));
    assert_eq!(rules[6], json!({ "inbound": [TAG_PROBE_IN], "outbound": TAG_PROBE }));
    for rule in rules.iter().skip(1).take(6) {
        assert_ne!(rule["outbound"], "direct", "{rule}");
    }
    if let Ok(dir) = std::env::var("OFVPN_DUMP_DIR") {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(std::path::Path::new(&dir).join("cage-blocked.json"), serde_json::to_vec_pretty(c).unwrap())
            .unwrap();
    }
}

#[test]
fn cage_with_unavailable_egress_stays_blocked() {
    use ofvpn_core::cage::{CageEgress, TAG_BLOCK};
    use serde_json::json;
    let r = parse_subscription(PLAIN()).unwrap();
    let mut o = opts("1.14.7");
    o.cages = vec![cage_instance("claude", CageEgress::Node("no-such-node".into()), 24001)];
    o.cage_probe_port = Some(24002);
    let g = generate(&r.nodes, &o).unwrap();
    assert!(audit(&g.config).is_empty(), "{:?}", audit(&g.config));
    assert!(g.warnings.iter().any(|w| w.contains("stays blocked")), "{:?}", g.warnings);
    let sel = outbound_of(&g.config, "cage-out-claude");
    assert_eq!(sel["outbounds"], json!([TAG_BLOCK]));
    assert_eq!(sel["default"], TAG_BLOCK);
}

#[test]
fn cage_can_pin_the_global_fixed_exit() {
    use ofvpn_core::cage::{CageEgress, TAG_BLOCK};
    use serde_json::json;
    let r = parse_subscription(PLAIN()).unwrap();
    let mut o = opts("1.14.7");
    o.isp_exit = Some(IspExit {
        enabled: true,
        scope: "all".into(),
        protocol: "socks".into(),
        server: "203.0.113.50".into(),
        port: 1080,
        ..Default::default()
    });
    o.cages = vec![cage_instance("claude", CageEgress::IspExit, 24001)];
    o.cage_probe_port = Some(24002);
    let g = generate(&r.nodes, &o).unwrap();
    assert!(audit(&g.config).is_empty(), "{:?}", audit(&g.config));
    assert_eq!(outbound_of(&g.config, "cage-out-claude")["outbounds"], json!(["isp-exit", TAG_BLOCK]));
}

#[test]
fn cage_tampering_is_rejected_by_the_audit() {
    use ofvpn_core::cage::{CageEgress, TAG_BLOCK};
    use serde_json::json;
    let r = parse_subscription(PLAIN()).unwrap();
    let egress = r.nodes[0].name.clone();
    let mut o = opts("1.14.7");
    o.cages = vec![cage_instance("claude", CageEgress::Node(egress.clone()), 24001)];
    o.cage_probe_port = Some(24002);
    let base = generate(&r.nodes, &o).unwrap().config;
    assert!(audit(&base).is_empty(), "{:?}", audit(&base));

    let opened = mutate_outbound(&base, "cage-out-claude", |ob| ob["default"] = json!(egress));
    assert!(audit(&opened).iter().any(|e| e.contains("must start blocked")), "{:?}", audit(&opened));

    let sticky = mutate_outbound(&base, "cage-out-claude", |ob| ob["interrupt_exist_connections"] = json!(false));
    assert!(audit(&sticky).iter().any(|e| e.contains("must interrupt")), "{:?}", audit(&sticky));

    let leaky = mutate_outbound(&base, "cage-out-claude", |ob| ob["outbounds"] = json!(["direct", TAG_BLOCK]));
    assert!(audit(&leaky).iter().any(|e| e.contains("is not a tunnel outbound")), "{:?}", audit(&leaky));

    let detoured = mutate_outbound(&base, "cage-out-claude", |ob| ob["detour"] = json!("proxy"));
    assert!(audit(&detoured).iter().any(|e| e.contains("must not have a detour")), "{:?}", audit(&detoured));

    let to_direct = mutate_route_rule(&base, 4, |rule| rule["outbound"] = json!("direct"));
    assert!(audit(&to_direct).iter().any(|e| e.contains("may only reject or route to")), "{:?}", audit(&to_direct));

    let hijacked = mutate_route_rule(&base, 1, |rule| rule["outbound"] = json!("proxy"));
    assert!(audit(&hijacked).iter().any(|e| e.contains("may only reject or route to")), "{:?}", audit(&hijacked));

    let foreign = base["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .position(|r| r.get("inbound").is_none() && r["action"] != "sniff")
        .unwrap();
    let stolen = mutate_route_rule(&base, foreign, |rule| rule["outbound"] = json!("cage-out-claude"));
    assert!(audit(&stolen).iter().any(|e| e.contains("only reachable through a cage inbound")), "{:?}", audit(&stolen));

    let mut late = base.clone();
    {
        let rules = late["route"]["rules"].as_array_mut().unwrap();
        let cage_rules: Vec<serde_json::Value> = rules.drain(1..7).collect();
        rules.extend(cage_rules);
    }
    assert!(audit(&late).iter().any(|e| e.contains("must precede every non-cage rule")), "{:?}", audit(&late));

    let mut dns_by_inbound = base.clone();
    dns_by_inbound["dns"]["rules"][0]["inbound"] = json!(["cage-in-claude"]);
    assert!(
        audit(&dns_by_inbound).iter().any(|e| e.contains("must not match by inbound")),
        "{:?}",
        audit(&dns_by_inbound)
    );
}

/// 笼的形状缺口：少了无条件兜底规则、笼口不只在回环上、端口撞车、笼太多、探活入口没有出站——
/// 任何一种都会让「看起来像笼」的入站把流量交给别的出口，必须在审计里被点名。
#[test]
fn cage_shape_gaps_are_rejected_by_the_audit() {
    use ofvpn_core::cage::{CageEgress, TAG_PROBE, TAG_PROBE_IN};
    use serde_json::json;
    let r = parse_subscription(PLAIN()).unwrap();
    let egress = r.nodes[0].name.clone();
    let mut o = opts("1.14.7");
    o.cages = vec![cage_instance("claude", CageEgress::Node(egress.clone()), 24001)];
    o.cage_probe_port = Some(24002);
    let base = generate(&r.nodes, &o).unwrap().config;
    assert!(audit(&base).is_empty(), "{:?}", audit(&base));

    // 没有兜底规则：笼口流量会跌进后面的私网直连 / 国内分流 / 主代理。
    let mut no_fallback = base.clone();
    {
        let rules = no_fallback["route"]["rules"].as_array_mut().unwrap();
        rules.retain(|r| r != &json!({ "inbound": ["cage-in-claude"], "outbound": "cage-out-claude" }));
    }
    assert!(
        audit(&no_fallback).iter().any(|e| e.contains("no unconditional fallback rule to cage-out-claude")),
        "{:?}",
        audit(&no_fallback)
    );

    let mut no_probe_fallback = base.clone();
    {
        let rules = no_probe_fallback["route"]["rules"].as_array_mut().unwrap();
        rules.retain(|r| r != &json!({ "inbound": [TAG_PROBE_IN], "outbound": TAG_PROBE }));
    }
    assert!(
        audit(&no_probe_fallback).iter().any(|e| e.contains("cage-probe-in has no unconditional fallback rule")),
        "{:?}",
        audit(&no_probe_fallback)
    );

    // 允许局域网连接只放行用户自己的系统代理监听：笼口绑定通配地址依然被点名。
    let mut exposed = base.clone();
    for i in exposed["inbounds"].as_array_mut().unwrap() {
        if i["tag"] == "cage-in-claude" || i["tag"] == TAG_PROBE_IN {
            i["listen"] = json!("0.0.0.0");
        }
    }
    assert!(
        audit_with(&exposed, true)
            .iter()
            .any(|e| e.contains("cage inbound cage-in-claude must listen on a loopback address")),
        "{:?}",
        audit_with(&exposed, true)
    );

    let mut clash = base.clone();
    for i in clash["inbounds"].as_array_mut().unwrap() {
        if i["tag"] == TAG_PROBE_IN {
            i["listen_port"] = json!(24001);
        }
    }
    assert!(audit(&clash).iter().any(|e| e.contains("reuses port 24001")), "{:?}", audit(&clash));

    let mut too_many = base.clone();
    for n in 2..=ofvpn_core::cage::MAX_CAGES + 1 {
        let id = format!("c{n}");
        too_many["outbounds"].as_array_mut().unwrap().push(json!({
            "type": "selector", "tag": ofvpn_core::cage::outbound_tag(&id),
            "outbounds": [egress, ofvpn_core::cage::TAG_BLOCK],
            "default": ofvpn_core::cage::TAG_BLOCK, "interrupt_exist_connections": true,
        }));
        too_many["inbounds"].as_array_mut().unwrap().push(json!({
            "type": "mixed", "tag": ofvpn_core::cage::inbound_tag(&id), "listen": "127.0.0.1", "listen_port": 24010 + n as u64,
        }));
        too_many["route"]["rules"].as_array_mut().unwrap().insert(
            1,
            json!({
                "inbound": [ofvpn_core::cage::inbound_tag(&id)], "outbound": ofvpn_core::cage::outbound_tag(&id),
            }),
        );
    }
    assert!(audit(&too_many).iter().any(|e| e.contains("at most 8 cages")), "{:?}", audit(&too_many));

    let mut orphan_probe = base.clone();
    orphan_probe["outbounds"].as_array_mut().unwrap().retain(|o| o["tag"] != TAG_PROBE);
    assert!(
        audit(&orphan_probe).iter().any(|e| e.contains("cage-probe-in has no cage-probe outbound")),
        "{:?}",
        audit(&orphan_probe)
    );
}

#[test]
fn disabled_rule_does_not_require_an_available_group() {
    use ofvpn_core::rules::{GroupKind, PolicyGroup, RuleAction, RuleKind};
    let nodes = [tp("trojan://sample-pw@test-host:443#demo", "")];
    let mut o = opts("1.14.4");
    o.routing.groups.push(PolicyGroup {
        sync_id: None,
        id: "work".into(),
        source_subscription: None,
        name: "Work".into(),
        kind: GroupKind::Fallback,
        members: vec!["missing".into()],
        manual_member: None,
        fail_closed: false,
    });
    let mut rule = urule("demo", RuleKind::Domain, "test.example", RuleAction::Proxy);
    rule.enabled = false;
    rule.group = Some("work".into());
    o.routing.rules.push(rule);
    let g = generate(&nodes, &o).unwrap();
    assert!(!g.config.to_string().contains("group-work"));
    o.routing.rules[0].enabled = true;
    assert!(generate(&nodes, &o).is_err());
}

#[test]
fn doh_uses_validated_url_boundaries() {
    let nodes = [tp("trojan://sample-pw@test-host:443#demo", "")];
    let mut o = opts("1.14.4");
    o.remote_dns = "HTTPS://[::1]:8443?key=a%2Bb".into();
    o.cn_dns = "https://test-host?flag".into();
    let g = generate(&nodes, &o).unwrap();
    let remote = dns_server(&g.config, "dns-remote");
    assert_eq!(remote["server"], "::1");
    assert_eq!(remote["server_port"], 8443);
    assert_eq!(remote["path"], "/?key=a%2Bb");
    assert!(remote["domain_resolver"].is_null());
    let cn = dns_server(&g.config, "dns-cn");
    assert_eq!(cn["server"], "test-host");
    assert_eq!(cn["path"], "/?flag");
}

#[test]
fn invalid_listener_ports_are_rejected_without_cages() {
    let nodes = [tp("trojan://sample-pw@test-host:443#demo", "")];
    let mut o = opts("1.14.4");
    o.mixed_port = Some(9090);
    assert!(generate(&nodes, &o).is_err());
    o.clash_listen = "127.0.0.1:0".into();
    assert!(generate(&nodes, &o).is_err());
    o.clash_listen = "127.0.0.1:9091".into();
    assert!(generate(&nodes, &o).is_ok());
}

#[test]
fn isp_exit_uses_a_bare_host_and_a_real_port() {
    let nodes = [tp("trojan://sample-pw@test-host:443#demo", "")];
    let mut o = opts("1.14.4");
    o.isp_exit = Some(IspExit { enabled: true, server: "[::1]".into(), ..Default::default() });
    let g = generate(&nodes, &o).unwrap();
    assert_eq!(outbound_of(&g.config, "isp-exit")["server"], "::1");
    o.isp_exit.as_mut().unwrap().port = 0;
    assert!(generate(&nodes, &o).is_err());
    o.isp_exit = Some(IspExit { enabled: true, ..Default::default() });
    assert!(generate(&nodes, &o).is_err());
}

#[test]
fn public_key_pin_wins_when_node_has_both_pins() {
    let mut node = tp("hy2://sample-pw@test-host:443#demo", "");
    if let NodeKind::Hysteria2 { certificate_sha256, public_key_sha256, .. } = &mut node.kind {
        *certificate_sha256 = Some("cert".into());
        *public_key_sha256 = Some("pub".into());
    }
    for version in ["1.14.4", "1.15.0"] {
        let g = generate(std::slice::from_ref(&node), &opts(version)).unwrap();
        let tls = hy2_tls(&g, "demo");
        assert_eq!(tls["certificate_public_key_sha256"][0], "pub");
        assert!(tls.get("certificate_sha256").is_none());
    }
}

#[test]
fn export_subscription_fixtures() {
    let fixtures = [
        ("sub_plain", ofvpn_core::test_fixtures::sub_plain()),
        ("sub_base64", ofvpn_core::test_fixtures::sub_base64()),
        ("all_protocols", ofvpn_core::test_fixtures::all_protocols()),
    ];
    for (name, data) in fixtures {
        assert!(!data.contains("[[fake:"));
        if let Some(dir) = std::env::var_os("OFVPN_EXPORT_FIXTURES") {
            std::fs::write(std::path::Path::new(&dir).join(format!("{name}.txt")), data).unwrap();
        }
    }
}

use super::*;
use ofvpn_core::ipc::{encode, read_message, Request, Response};
use ofvpn_core::rules::{self, GroupKind, Routing, RuleAction, RuleKind, UserRule};
use ofvpn_service::fwplan;
use ofvpn_service::server;
use ofvpn_service::supervisor::{validate_config, Supervisor, SupervisorConfig};
use std::io::Cursor;

fn serve_sub(ctl: &mut Ctl, body: &str) {
    let body = body.to_string();
    ctl.set_sub_fetcher(Arc::new(move |_, _| Ok(subscription::Fetched { body: body.clone(), userinfo: None })));
}

fn validated_routing(ctl: &Ctl) -> Routing {
    let r = ctl.lock().settings.routing.clone();
    assert_eq!(rules::validate(&r).unwrap(), r);
    r
}

fn outbound_by_tag<'a>(cfg: &'a Value, tag: &str) -> Option<&'a Value> {
    cfg["outbounds"].as_array()?.iter().find(|o| o["tag"].as_str() == Some(tag))
}

fn group_outbound_tag(group_id: &str) -> String {
    format!("group-{group_id}")
}

/// Full 0.6.0 pipeline E2E:
/// Clash YAML (nested proxy-groups + cycle guard + include-all + filter/exclude-filter + DIRECT/REJECT)
/// -> Ctl::import -> fail_closed + manual_member pin -> sing-box config generation + service validate_config
/// -> upstream refresh drops pinned member -> route reject + DNS NXDOMAIN + manual group intact
/// -> upstream refresh restores pinned member -> selector restored
/// -> subscription deletion -> owned groups removed + fail_closed rule repaired to Reject + manual group intact.
#[test]
fn e2e_060_clash_nested_groups_fail_closed_singbox_refresh_and_delete() {
    let dir = tmp("e2e-060-clash-pipeline");
    let rules_dir = dir.join("install").join("rules");
    let (mut ctl, _, _) = mk(&dir);

    // 1. Pre-create a manual policy group that must never be touched by subscription refresh/delete.
    ctl.set_settings(&json!({
        "routing": {
            "cnDirect": false,
            "rules": [],
            "groups": [{
                "id": "user-manual",
                "name": "My Manual Exit",
                "type": "fallback",
                "members": ["manual-node"]
            }]
        }
    }))
    .unwrap();
    ctl.import("trojan://demo-pw@192.0.2.99:443#manual-node", false, None).unwrap();

    // 2. Import Clash YAML with nested groups, cycle, include-all, filter, exclude-filter, DIRECT/REJECT.
    let clash_v1 = r#"proxies:
  - {name: hk-edge-1, type: trojan, server: 192.0.2.10, port: 443, password: demo-pw}
  - {name: hk-edge-2, type: trojan, server: 192.0.2.11, port: 443, password: demo-pw}
  - {name: jp-edge-1, type: trojan, server: 192.0.2.12, port: 443, password: demo-pw}
  - {name: us-beta-1, type: trojan, server: 192.0.2.13, port: 443, password: demo-pw}
proxy-groups:
  - name: hk-pool
    type: select
    include-all: true
    filter: "^hk-"
    proxies: [DIRECT, REJECT, cycle-b]
  - name: cycle-b
    type: fallback
    proxies: [hk-pool, jp-edge-1]
  - name: auto-prod
    type: url-test
    include-all: true
    exclude-filter: "beta"
rules:
  - MATCH,DIRECT
dns:
  enable: true
tun:
  enable: true
"#;
    serve_sub(&mut ctl, clash_v1);
    let preview = ctl.preview(clash_v1, false);
    assert_eq!(preview.ignored, ["DNS", "tun", "分流规则"]);
    ctl.import("https://sub.e2e.test/clash.yaml", false, Some("E2E Airport".into())).unwrap();

    let sub_id = ctl
        .state()
        .sources
        .iter()
        .find(|s| s.name == "E2E Airport")
        .expect("imported Clash subscription source")
        .id
        .clone();

    let mut r = validated_routing(&ctl);
    assert_eq!(r.groups.len(), 4, "1 manual + 3 imported Clash groups");
    let hk_idx = r.groups.iter().position(|g| g.name == "hk-pool").unwrap();
    let auto_idx = r.groups.iter().position(|g| g.name == "auto-prod").unwrap();
    assert_eq!(r.groups[hk_idx].source_subscription.as_deref(), Some(sub_id.as_str()));
    assert_eq!(r.groups[hk_idx].kind, GroupKind::Fallback);
    // hk-pool applies filter "^hk-" and strips DIRECT/REJECT while breaking the cycle with cycle-b.
    assert_eq!(r.groups[hk_idx].members, ["hk-edge-1", "hk-edge-2"]);
    let cycle_idx = r.groups.iter().position(|g| g.name == "cycle-b").unwrap();
    assert!(r.groups[cycle_idx].members.contains(&"jp-edge-1".to_string()));
    assert!(r.groups[cycle_idx].members.contains(&"hk-edge-1".to_string()));

    assert_eq!(r.groups[auto_idx].kind, GroupKind::Auto);
    assert!(!r.groups[auto_idx].members.iter().any(|m| m.contains("beta")));
    assert_eq!(r.groups[auto_idx].members.len(), 3);

    // 3. Enable fail_closed on hk-pool, pin hk-edge-2, and attach domain rules to both hk-pool and user-manual.
    let hk_id = r.groups[hk_idx].id.clone();
    r.groups[hk_idx].fail_closed = true;
    r.rules = vec![
        UserRule {
            sync_id: None,
            id: "r-strict".into(),
            kind: RuleKind::Domain,
            action: RuleAction::Proxy,
            value: "strict.e2e.test".into(),
            enabled: true,
            group: Some(hk_id.clone()),
            note: String::new(),
        },
        UserRule {
            sync_id: None,
            id: "r-manual".into(),
            kind: RuleKind::Domain,
            action: RuleAction::Proxy,
            value: "manual.e2e.test".into(),
            enabled: true,
            group: Some("user-manual".into()),
            note: String::new(),
        },
    ];
    ctl.set_settings(&json!({ "routing": r })).unwrap();
    ctl.select_group_member(&hk_id, "hk-edge-2").unwrap();

    // 4. Build sing-box config and validate with both killswitch::audit and ofvpn-service::validate_config.
    let built_v1 = ctl.build_config("127.0.0.1:19090").unwrap();
    assert!(ofvpn_core::killswitch::audit(&built_v1.config).is_empty());
    validate_config(&built_v1.config, &rules_dir, false).unwrap();
    let hk_out = outbound_by_tag(&built_v1.config, &group_outbound_tag(&hk_id)).expect("hk selector outbound");
    assert_eq!(hk_out["type"], "selector");
    assert_eq!(hk_out["outbounds"], json!(["hk-edge-2"]), "fail_closed + pin admits only pinned member");
    assert!(built_v1.warnings.iter().all(|w| !w.contains("fail-closed")));

    // 5. Refresh subscription where pinned member hk-edge-2 disappears upstream.
    let clash_v2_missing_pin = r#"proxies:
  - {name: hk-edge-1, type: trojan, server: 192.0.2.10, port: 443, password: demo-pw}
  - {name: jp-edge-1, type: trojan, server: 192.0.2.12, port: 443, password: demo-pw}
proxy-groups:
  - name: hk-pool
    type: select
    include-all: true
    filter: "^hk-"
  - name: auto-prod
    type: url-test
    include-all: true
"#;
    serve_sub(&mut ctl, clash_v2_missing_pin);
    ctl.refresh(Some(sub_id.clone())).unwrap();

    let after_v2 = validated_routing(&ctl);
    let hk_v2 = after_v2.groups.iter().find(|g| g.id == hk_id).unwrap();
    assert!(hk_v2.fail_closed, "fail_closed must survive refresh");
    assert_eq!(hk_v2.manual_member.as_deref(), Some("hk-edge-2"), "strict pin must survive refresh even when missing");
    assert!(after_v2.groups.iter().any(|g| g.id == "user-manual" && g.source_subscription.is_none()));

    // Build sing-box config: strict.e2e.test must compile to route reject + DNS NXDOMAIN, with warning.
    let built_v2 = ctl.build_config("127.0.0.1:19090").unwrap();
    assert!(ofvpn_core::killswitch::audit(&built_v2.config).is_empty());
    validate_config(&built_v2.config, &rules_dir, false).unwrap();
    assert!(
        built_v2.warnings.iter().any(|w| w.contains(&hk_id) && w.contains("fail-closed")),
        "expected fail-closed warning, got: {:?}",
        built_v2.warnings
    );
    assert!(outbound_by_tag(&built_v2.config, &group_outbound_tag(&hk_id)).is_none());

    let route_rules = built_v2.config["route"]["rules"].as_array().unwrap();
    let strict_route = route_rules
        .iter()
        .find(|rule| rule["domain"].as_array().is_some_and(|d| d.iter().any(|v| v == "strict.e2e.test")))
        .expect("route rule for strict.e2e.test");
    assert_eq!(strict_route["action"], "reject", "fail-closed unavailable group must reject matching route");

    let dns_rules = built_v2.config["dns"]["rules"].as_array().unwrap();
    let strict_dns = dns_rules
        .iter()
        .find(|rule| rule["domain"].as_array().is_some_and(|d| d.iter().any(|v| v == "strict.e2e.test")))
        .expect("DNS rule for strict.e2e.test");
    assert_eq!(strict_dns["action"], "predefined");
    assert_eq!(strict_dns["rcode"], "NXDOMAIN");

    // 6. Refresh subscription again where hk-edge-2 returns -> outbound recovers automatically.
    serve_sub(&mut ctl, clash_v1);
    ctl.refresh(Some(sub_id.clone())).unwrap();
    let built_v3 = ctl.build_config("127.0.0.1:19090").unwrap();
    validate_config(&built_v3.config, &rules_dir, false).unwrap();
    let hk_out_v3 = outbound_by_tag(&built_v3.config, &group_outbound_tag(&hk_id)).expect("hk selector restored");
    assert_eq!(hk_out_v3["outbounds"], json!(["hk-edge-2"]));

    // 7. Delete the Clash subscription -> owned groups cleaned up, fail_closed rule becomes Reject, manual group survives.
    ctl.remove_source(&sub_id).unwrap();
    let final_r = validated_routing(&ctl);
    assert_eq!(final_r.groups.len(), 1);
    assert_eq!(final_r.groups[0].id, "user-manual");
    let r_strict = final_r.rules.iter().find(|rule| rule.id == "r-strict").unwrap();
    assert_eq!(r_strict.group, None);
    assert_eq!(r_strict.action, RuleAction::Reject);
    let r_manual = final_r.rules.iter().find(|rule| rule.id == "r-manual").unwrap();
    assert_eq!(r_manual.group.as_deref(), Some("user-manual"));
    assert_eq!(r_manual.action, RuleAction::Proxy);
}

/// Backward-compatible migration of pre-0.6.0 settings.json (no failClosed, no sourceSubscription).
#[test]
fn e2e_060_pre_060_settings_and_routing_migration() {
    let dir = tmp("e2e-060-legacy-migration");
    let cfg_dir = dir.join("cfg");
    let rules_dir = dir.join("install").join("rules");
    std::fs::create_dir_all(&cfg_dir).unwrap();

    // Realistic v0.5.x settings.json lacking 0.6.0 fields (failClosed, sourceSubscription).
    let legacy_settings = json!({
        "mode": "tun",
        "theme": "dark",
        "routing": {
            "cnDirect": true,
            "groups": [
                {
                    "id": "legacy-ai",
                    "name": "AI Exit",
                    "type": "fallback",
                    "members": ["legacy-hk", "legacy-us"],
                    "manualMember": "legacy-us"
                },
                {
                    "id": "legacy-auto",
                    "name": "Fast Pool",
                    "type": "auto",
                    "members": ["legacy-hk", "legacy-us"]
                }
            ],
            "rules": [
                {
                    "id": "legacy-r1",
                    "kind": "domainSuffix",
                    "action": "proxy",
                    "value": "openai.com",
                    "enabled": true,
                    "group": "legacy-ai"
                }
            ]
        }
    });
    std::fs::write(cfg_dir.join("settings.json"), serde_json::to_string_pretty(&legacy_settings).unwrap()).unwrap();

    let (ctl, _, _) = mk(&dir);
    ctl.import("trojan://demo-pw@192.0.2.21:443#legacy-hk\ntrojan://demo-pw@192.0.2.22:443#legacy-us", false, None)
        .unwrap();

    let r = validated_routing(&ctl);
    assert!(r.cn_direct);
    assert_eq!(r.groups.len(), 2);
    assert!(!r.groups[0].fail_closed, "legacy group defaults fail_closed to false");
    assert!(r.groups[0].source_subscription.is_none(), "legacy group defaults source_subscription to None");
    assert_eq!(r.groups[0].manual_member.as_deref(), Some("legacy-us"));
    assert_eq!(r.rules.len(), 1);
    assert_eq!(r.rules[0].group.as_deref(), Some("legacy-ai"));

    let built = ctl.build_config("127.0.0.1:19091").unwrap();
    assert!(ofvpn_core::killswitch::audit(&built.config).is_empty());
    validate_config(&built.config, &rules_dir, false).unwrap();

    // Persist a mutation and reload from disk to verify clean round-trip.
    ctl.set_settings(&json!({ "theme": "light" })).unwrap();
    let (reloaded, _, _) = mk(&dir);
    assert_eq!(validated_routing(&reloaded), r);
}

/// Cross-crate ofvpn-service IPC framing E2E using real server::serve + Supervisor.
#[test]
fn e2e_060_ofvpn_service_ipc_framing_and_start_validation() {
    let dir = tmp("e2e-060-service-ipc");
    let rules_dir = dir.join("install").join("rules");
    std::fs::create_dir_all(&rules_dir).unwrap();
    let work_dir = dir.join("work");
    std::fs::create_dir_all(&work_dir).unwrap();

    let (ctl, _, _) = mk(&dir);
    ctl.import("trojan://demo-pw@192.0.2.30:443#ipc-node", false, None).unwrap();
    let built = ctl.build_config("127.0.0.1:19092").unwrap();
    validate_config(&built.config, &rules_dir, false).unwrap();

    let sup = Supervisor::new(SupervisorConfig {
        singbox: dir.join("missing-sing-box.exe"),
        expected_sha256: "0".repeat(64),
        work_dir,
        max_restarts: 1,
        rules_dir,
        rule_sha256: vec![],
        protected_dir: None,
        owner_sid: None,
    });

    // Connection 1: Ping -> Status -> Start (with real generated config; fails cleanly because dummy sing-box missing) -> Stop
    let mut req_bytes = Vec::new();
    req_bytes.extend_from_slice(&encode(&Request::Ping).unwrap());
    req_bytes.extend_from_slice(&encode(&Request::Status).unwrap());
    req_bytes.extend_from_slice(
        &encode(&Request::Start { config: built.config, allow_lan: false, bound_cages: vec![], client_exe: None })
            .unwrap(),
    );
    req_bytes.extend_from_slice(&encode(&Request::Stop).unwrap());

    let mut out = Vec::new();
    server::serve(&sup, &mut Cursor::new(req_bytes), &mut out);

    let mut reader = Cursor::new(out);
    match read_message::<Response>(&mut reader).unwrap().unwrap() {
        Response::Pong { service_version } => assert!(!service_version.is_empty()),
        other => panic!("expected Pong, got {other:?}"),
    }
    match read_message::<Response>(&mut reader).unwrap().unwrap() {
        Response::Status(st) => assert!(!st.running),
        other => panic!("expected Status, got {other:?}"),
    }
    match read_message::<Response>(&mut reader).unwrap().unwrap() {
        Response::Error { message } => assert!(!message.is_empty()),
        other => panic!("expected Start Error for missing sing-box binary, got {other:?}"),
    }
    match read_message::<Response>(&mut reader).unwrap().unwrap() {
        Response::Status(st) => assert!(!st.running),
        other => panic!("expected Stop Status, got {other:?}"),
    }
    assert!(read_message::<Response>(&mut reader).unwrap().is_none());

    // Connection 2: Malformed JSON returns Error and closes cleanly without affecting subsequent connections.
    let mut bad_out = Vec::new();
    server::serve(&sup, &mut Cursor::new(b"{not-valid-json}\n".to_vec()), &mut bad_out);
    match read_message::<Response>(&mut Cursor::new(bad_out)).unwrap().unwrap() {
        Response::Error { message } => assert_eq!(message, "bad request"),
        other => panic!("expected bad request Error, got {other:?}"),
    }
    assert!(matches!(server::handle(&sup, Request::Ping), Response::Pong { .. }));
}

/// Large subscription + high rule count + Unicode tags stress test:
/// verifies zero panics, deterministic config output, clean killswitch audit, service validation, and fwplan build.
#[test]
fn e2e_060_large_subscription_unicode_and_high_rule_count_stress() {
    let dir = tmp("e2e-060-stress");
    let rules_dir = dir.join("install").join("rules");
    let (ctl, _, _) = mk(&dir);

    let regions = [
        ("🇭🇰 香港-IPLC", "hk"),
        ("🇯🇵 東京・ノード", "jp"),
        ("🇸🇬 新加坡_高防", "sg"),
        ("🇺🇸 洛杉矶-CN2", "us"),
        ("🇩🇪 法兰克福/EU", "de"),
    ];
    let mut yaml = String::from("proxies:\n");
    for i in 0..150usize {
        let (prefix, _) = regions[i % regions.len()];
        let oct3 = (i / 200) + 1;
        let oct4 = (i % 200) + 1;
        yaml.push_str(&format!(
            "  - {{name: \"{prefix} #{i:03} | 倍速\", type: trojan, server: 198.51.{oct3}.{oct4}, port: 443, password: demo-pw}}\n"
        ));
    }
    yaml.push_str("proxy-groups:\n");
    yaml.push_str("  - {name: \"🌏 全部节点\", type: select, include-all: true}\n");
    yaml.push_str("  - {name: \"⚡ 自动优选\", type: url-test, include-all: true, exclude-filter: \"法兰克福\"}\n");
    for (prefix, code) in regions {
        yaml.push_str(&format!(
            "  - {{name: \"分组-{code}\", type: fallback, include-all: true, filter: \"{prefix}\"}} \n"
        ));
    }
    yaml.push_str(
        "  - {name: \"嵌套汇总\", type: select, proxies: [\"分组-hk\", \"分组-jp\", \"分组-sg\", DIRECT, REJECT]}\n",
    );

    ctl.import(&yaml, false, Some("Stress Sub".into())).unwrap();
    let mut r = validated_routing(&ctl);
    assert_eq!(ctl.state().nodes.len(), 150);
    assert_eq!(r.groups.len(), 8);

    // Mark two groups fail_closed and generate 100 mixed routing rules.
    r.groups[0].fail_closed = true;
    r.groups[2].fail_closed = true;
    let group_ids: Vec<String> = r.groups.iter().map(|g| g.id.clone()).collect();
    for i in 0..100usize {
        let (kind, value, action, group) = match i % 4 {
            0 => (
                RuleKind::Domain,
                format!("svc-{i:03}.stress.test"),
                RuleAction::Proxy,
                Some(group_ids[i % group_ids.len()].clone()),
            ),
            1 => (
                RuleKind::DomainSuffix,
                format!("zone-{i:03}.example"),
                RuleAction::Proxy,
                Some(group_ids[(i + 1) % group_ids.len()].clone()),
            ),
            2 => (RuleKind::IpCidr, format!("203.0.113.{}/32", (i % 250) + 1), RuleAction::Direct, None),
            _ => (RuleKind::Domain, format!("ads-{i:03}.blocked.test"), RuleAction::Reject, None),
        };
        r.rules.push(UserRule {
            sync_id: None,
            id: format!("stress-rule-{i:03}"),
            kind,
            action,
            value,
            enabled: true,
            group,
            note: String::new(),
        });
    }
    ctl.set_settings(&json!({ "routing": r })).unwrap();

    // Build twice and assert byte-for-byte determinism.
    let first = ctl.build_config("127.0.0.1:19093").unwrap();
    let second = ctl.build_config("127.0.0.1:19093").unwrap();
    assert_eq!(first.config, second.config, "sing-box config generation must be deterministic");
    assert_eq!(first.group_members, second.group_members);
    assert!(ofvpn_core::killswitch::audit(&first.config).is_empty());
    validate_config(&first.config, &rules_dir, false).unwrap();

    // Verify fwplan::build handles the generated config cleanly.
    let plan = fwplan::plan_for(&first.config, std::path::Path::new("C:\\Program Files\\ofVPN\\sing-box.exe"));
    assert!(!plan.rules.is_empty());
}

/// Full 0.6.0 cross-crate E2E matrix:
/// Clash imported proxy-groups + manual PolicyGroup + per-site fixed exit (failClosed true/false)
/// + per-app cages (process-bound + unbound + probe) + DoH DNS + IPv4/IPv6 TUN routes
///   -> sing-box config -> ofvpn-service validate_config (killswitch + policy) + fwplan + Marker round-trip.
#[test]
fn e2e_060_full_matrix_clash_groups_cages_doh_ipv6_service_and_fwplan() {
    let dir = tmp("e2e-060-full-matrix");
    let rules_dir = dir.join("install").join("rules");
    let (mut ctl, _, _) = mk(&dir);

    ctl.import("trojan://demo-pw@192.0.2.88:443#manual-sg", false, None).unwrap();
    let clash_yaml = r#"proxies:
  - {name: hk-strict-1, type: trojan, server: 192.0.2.41, port: 443, password: demo-pw}
  - {name: jp-fast-1, type: trojan, server: 192.0.2.42, port: 443, password: demo-pw}
  - {name: us-work-1, type: trojan, server: 192.0.2.43, port: 443, password: demo-pw}
proxy-groups:
  - name: hk-fixed
    type: select
    include-all: true
    filter: "^hk-"
  - name: jp-auto
    type: url-test
    include-all: true
    filter: "^jp-"
"#;
    serve_sub(&mut ctl, clash_yaml);
    ctl.import("https://sub.e2e.test/matrix.yaml", false, Some("Matrix Sub".into())).unwrap();

    let mut r = validated_routing(&ctl);
    let hk_id = r.groups.iter().find(|g| g.name == "hk-fixed").unwrap().id.clone();
    r.groups.iter_mut().find(|g| g.id == hk_id).unwrap().fail_closed = true;
    r.groups.push(rules::PolicyGroup {
        sync_id: None,
        id: "manual-flex".into(),
        name: "Manual Flex".into(),
        kind: GroupKind::Fallback,
        members: vec!["manual-sg".into()],
        manual_member: None,
        source_subscription: None,
        fail_closed: false,
    });
    r.rules = vec![
        UserRule {
            sync_id: None,
            id: "site-strict".into(),
            kind: RuleKind::Domain,
            action: RuleAction::Proxy,
            value: "bank.e2e.test".into(),
            enabled: true,
            group: Some(hk_id.clone()),
            note: String::new(),
        },
        UserRule {
            sync_id: None,
            id: "site-flex".into(),
            kind: RuleKind::DomainSuffix,
            action: RuleAction::Proxy,
            value: "flex.e2e.test".into(),
            enabled: true,
            group: Some("manual-flex".into()),
            note: String::new(),
        },
        UserRule {
            sync_id: None,
            id: "direct-v4".into(),
            kind: RuleKind::IpCidr,
            action: RuleAction::Direct,
            value: "198.51.100.0/24".into(),
            enabled: true,
            group: None,
            note: String::new(),
        },
        UserRule {
            sync_id: None,
            id: "direct-v6".into(),
            kind: RuleKind::IpCidr,
            action: RuleAction::Direct,
            value: "2001:db8:cafe::/48".into(),
            enabled: true,
            group: None,
            note: String::new(),
        },
    ];

    ctl.set_settings(&json!({
        "routing": r,
        "dns": {
            "remote": "https://1.1.1.1/dns-query",
            "cn": "https://223.5.5.5/dns-query"
        },
        "traffic": {
            "ipv6": true,
            "allowLan": false
        },
        "cages": [
            {
                "id": "claude",
                "preset": "claude",
                "enabled": true,
                "egress": { "node": "us-work-1" },
                "processBound": true
            },
            {
                "id": "cursor",
                "preset": "custom",
                "enabled": true,
                "egress": { "node": "jp-fast-1" },
                "processBound": false
            }
        ]
    }))
    .unwrap();
    ctl.select_group_member(&hk_id, "hk-strict-1").unwrap();

    let built = ctl.build_config("127.0.0.1:19094").unwrap();
    assert!(ofvpn_core::killswitch::audit_with(&built.config, false).is_empty());
    validate_config(&built.config, &rules_dir, false).unwrap();

    // Verify TUN has both IPv4 and IPv6 subnets and fwplan + guards cover every listener cleanly.
    assert!(fwplan::has_tun(&built.config));
    let tun_nets = fwplan::tun_nets(&built.config);
    assert!(tun_nets.iter().any(|n| n.family() == fwplan::Family::V4), "expected IPv4 TUN net");
    assert!(tun_nets.iter().any(|n| n.family() == fwplan::Family::V6), "expected IPv6 TUN net");

    let singbox = dir.join("sing-box.exe");
    let client_exe = dir.join("ofvpn.exe");
    let owner_sid = "S-1-5-21-1000-2000-3000-1001";
    let bound: std::collections::BTreeSet<String> = ["claude".to_string()].into_iter().collect();

    let mut plan = fwplan::plan_for(&built.config, &singbox);
    let guards = fwplan::guards(&built.config, owner_sid, &bound, Some(&client_exe));
    plan.rules.extend(guards);
    assert!(plan.is_kill_switch());

    let cage_ports = fwplan::cage_ports(&built.config);
    let claude_port = cage_ports.iter().find(|(id, _)| id == "claude").expect("claude cage port").1;
    let cursor_port = cage_ports.iter().find(|(id, _)| id == "cursor").expect("cursor cage port").1;
    let probe_port = fwplan::probe_port(&built.config).expect("probe port");

    assert!(plan.guard_ports_of(fwplan::GuardKind::Cage).contains(&claude_port));
    assert!(plan.guard_ports_of(fwplan::GuardKind::Proxy).contains(&cursor_port));
    assert!(plan.guard_ports_of(fwplan::GuardKind::Probe).contains(&probe_port));
    assert!(
        plan.rules.iter().any(|rule| {
            rule.permit
                && rule.weight == fwplan::WEIGHT_CAGE_PACKAGE
                && rule.conds.contains(&fwplan::Cond::Package("ofvpn.cage.claude".into()))
                && rule.conds.contains(&fwplan::Cond::RemotePort(claude_port))
        }),
        "bound cage must emit AppContainer package permit rule"
    );

    // Every rule in the combined plan must satisfy WFP weight and address-family invariants.
    for rule in &plan.rules {
        assert!(rule.weight <= 15, "rule '{}' weight {} exceeds WFP max 15", rule.name, rule.weight);
        for c in &rule.conds {
            if let fwplan::Cond::LocalAddr(n) | fwplan::Cond::RemoteAddr(n) = c {
                assert_eq!(n.family(), rule.family, "rule '{}' has mismatched addr family", rule.name);
            }
        }
    }

    // Recovery marker JSON round-trip preserves guarded ports and kill-switch state.
    let marker_json = fwplan::Marker::of(&plan).to_json();
    let recovered = fwplan::Marker::from_json(&marker_json).plan(&singbox);
    assert!(recovered.is_kill_switch());
    assert_eq!(recovered.guard_ports(), plan.guard_ports());
}

/// Contrasts failClosed: true vs failClosed: false when a fixed-exit group loses its members on refresh:
/// both generated sing-box configs must pass service policy + kill-switch validation.
#[test]
fn e2e_060_fail_closed_vs_fallback_groups_both_pass_service_validation() {
    let dir = tmp("e2e-060-fail-closed-vs-fallback");
    let rules_dir = dir.join("install").join("rules");
    let (mut ctl, _, _) = mk(&dir);

    let clash_v1 = r#"proxies:
  - {name: hk-only, type: trojan, server: 192.0.2.51, port: 443, password: demo-pw}
  - {name: sg-only, type: trojan, server: 192.0.2.52, port: 443, password: demo-pw}
  - {name: us-main, type: trojan, server: 192.0.2.53, port: 443, password: demo-pw}
proxy-groups:
  - name: strict-hk
    type: select
    include-all: true
    filter: "^hk-"
  - name: soft-sg
    type: select
    include-all: true
    filter: "^sg-"
"#;
    serve_sub(&mut ctl, clash_v1);
    ctl.import("https://sub.e2e.test/contrast.yaml", false, Some("Contrast Sub".into())).unwrap();
    let sub_id = ctl.state().sources.iter().find(|s| s.name == "Contrast Sub").unwrap().id.clone();

    let mut r = validated_routing(&ctl);
    let strict_id = r.groups.iter().find(|g| g.name == "strict-hk").unwrap().id.clone();
    let soft_id = r.groups.iter().find(|g| g.name == "soft-sg").unwrap().id.clone();
    r.groups.iter_mut().find(|g| g.id == strict_id).unwrap().fail_closed = true;
    r.groups.iter_mut().find(|g| g.id == soft_id).unwrap().fail_closed = false;
    r.rules = vec![
        UserRule {
            sync_id: None,
            id: "r-strict-hk".into(),
            kind: RuleKind::Domain,
            action: RuleAction::Proxy,
            value: "strict-hk.e2e.test".into(),
            enabled: true,
            group: Some(strict_id.clone()),
            note: String::new(),
        },
        UserRule {
            sync_id: None,
            id: "r-soft-sg".into(),
            kind: RuleKind::Domain,
            action: RuleAction::Proxy,
            value: "soft-sg.e2e.test".into(),
            enabled: true,
            group: Some(soft_id.clone()),
            note: String::new(),
        },
    ];
    ctl.set_settings(&json!({ "routing": r })).unwrap();
    ctl.select_group_member(&strict_id, "hk-only").unwrap();
    ctl.select_group_member(&soft_id, "sg-only").unwrap();

    // Refresh drops both hk-only and sg-only, leaving only us-main.
    let clash_v2 = r#"proxies:
  - {name: us-main, type: trojan, server: 192.0.2.53, port: 443, password: demo-pw}
proxy-groups:
  - name: strict-hk
    type: select
    include-all: true
    filter: "^hk-"
  - name: soft-sg
    type: select
    include-all: true
    filter: "^sg-"
"#;
    serve_sub(&mut ctl, clash_v2);
    ctl.refresh(Some(sub_id)).unwrap();

    let built = ctl.build_config("127.0.0.1:19095").unwrap();
    validate_config(&built.config, &rules_dir, false).unwrap();

    let route_rules = built.config["route"]["rules"].as_array().unwrap();
    let strict_rule = route_rules
        .iter()
        .find(|rule| rule["domain"].as_array().is_some_and(|d| d.iter().any(|v| v == "strict-hk.e2e.test")))
        .expect("strict route rule");
    assert_eq!(strict_rule["action"], "reject", "failClosed=true must reject when pinned member vanishes");

    let soft_rule = route_rules
        .iter()
        .find(|rule| rule["domain"].as_array().is_some_and(|d| d.iter().any(|v| v == "soft-sg.e2e.test")))
        .expect("soft route rule");
    assert_ne!(soft_rule["action"], "reject", "failClosed=false must fall back instead of rejecting");
    assert_eq!(soft_rule["outbound"], "proxy");
}

/// allowLan: true with TUN + cages: service validate_config enforces allow_lan flag and fwplan
/// exposes only the main mixed listener as LAN proxy port (never a cage loopback listener).
#[test]
fn e2e_060_allow_lan_with_cages_service_validation_and_fwplan() {
    let dir = tmp("e2e-060-allow-lan-cages");
    let rules_dir = dir.join("install").join("rules");
    let (ctl, _, _) = mk(&dir);

    ctl.import("trojan://demo-pw@192.0.2.61:443#lan-node", false, None).unwrap();
    ctl.set_settings(&json!({
        "traffic": {
            "mode": "both",
            "allowLan": true,
            "proxyPort": 17891
        },
        "cages": [{
            "id": "work",
            "preset": "custom",
            "enabled": true,
            "egress": { "node": "lan-node" },
            "processBound": true
        }]
    }))
    .unwrap();

    let built = ctl.build_config("127.0.0.1:19096").unwrap();
    validate_config(&built.config, &rules_dir, true).unwrap();
    assert!(
        validate_config(&built.config, &rules_dir, false).is_err(),
        "wildcard mixed inbound must be rejected when allow_lan is false"
    );

    let lan_port = fwplan::lan_proxy_port(&built.config).expect("main mixed listener must be LAN proxy port");
    assert_eq!(lan_port, 17891);
    let work_port = fwplan::cage_ports(&built.config).into_iter().find(|(id, _)| id == "work").unwrap().1;
    assert_ne!(lan_port, work_port, "cage loopback port must never be exposed as LAN proxy port");

    let plan = fwplan::plan_for(&built.config, std::path::Path::new("C:\\Program Files\\ofVPN\\sing-box.exe"));
    assert!(plan.rules.iter().any(|r| r.permit && r.conds.contains(&fwplan::Cond::LocalPort(17891))));
}

/// Negative security invariants: mutating a valid 0.6.0 config to smuggle cage or local-split
/// routing, port-0 listeners, or non-loopback clash_api must be rejected by service validate_config.
#[test]
fn e2e_060_service_policy_rejects_smuggled_cage_local_split_and_port_mutations() {
    let dir = tmp("e2e-060-policy-negative");
    let rules_dir = dir.join("install").join("rules");
    let (ctl, _, _) = mk(&dir);

    ctl.import("trojan://demo-pw@192.0.2.71:443#sec-node", false, None).unwrap();
    ctl.set_settings(&json!({
        "cages": [{
            "id": "vault",
            "preset": "custom",
            "enabled": true,
            "egress": { "node": "sec-node" },
            "processBound": true
        }]
    }))
    .unwrap();

    let base = ctl.build_config("127.0.0.1:19097").unwrap().config;
    validate_config(&base, &rules_dir, false).unwrap();

    // 1. Smuggling a cage inbound rule to route to "direct" instead of its paired "cage-out-vault".
    let mut smuggled_cage = base.clone();
    let rules = smuggled_cage["route"]["rules"].as_array_mut().unwrap();
    let cage_rule =
        rules.iter_mut().find(|r| r["inbound"] == json!(["cage-in-vault"])).expect("cage-in-vault route rule");
    cage_rule["outbound"] = json!("direct");
    assert!(
        validate_config(&smuggled_cage, &rules_dir, false).is_err(),
        "cage inbound routed to direct must be rejected by service policy"
    );

    // 2. Smuggling an inbound-scoped local-split rule with an action instead of outbound.
    let mut smuggled_split = base.clone();
    smuggled_split["route"]["rules"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "inbound": ["local-split"], "action": "hijack-dns" }));
    assert!(
        validate_config(&smuggled_split, &rules_dir, false).is_err(),
        "inbound-scoped local-split action smuggling must be rejected"
    );

    // 3. Port 0 on a mixed inbound must be rejected.
    let mut zero_port = base.clone();
    let mixed = zero_port["inbounds"].as_array_mut().unwrap().iter_mut().find(|i| i["type"] == "mixed").unwrap();
    mixed["listen_port"] = json!(0);
    assert!(validate_config(&zero_port, &rules_dir, false).is_err(), "port 0 mixed inbound must be rejected");

    // 4. Non-loopback clash_api controller must be rejected.
    let mut bad_clash = base.clone();
    bad_clash["experimental"]["clash_api"]["external_controller"] = json!("0.0.0.0:19097");
    assert!(
        validate_config(&bad_clash, &rules_dir, false).is_err(),
        "non-loopback clash_api controller must be rejected"
    );
}

// Exercise the shell's real, Tauri-free menu model in the default Cargo test suite.
#[path = "../../../../../src-tauri/src/tray_menu.rs"]
mod tray_menu;

use super::*;
use base64::Engine as _;
use ofvpn_core::rules::{self, Routing, RuleAction, RuleKind};
use ofvpn_service::supervisor::validate_config;
use tray_menu::{
    Action, TraySnapshot, ID_MODE_BOTH, ID_MODE_PROXY, ID_MODE_TUN, ID_ROUTE_CN, ID_ROUTE_GLOBAL, ID_TOGGLE,
};

const LOCAL_CLASH_YAML: &str = concat!(
    "\u{feff}proxies:\r\n",
    "  - {name: hk-alpha, type: trojan, server: 192.0.2.10, port: 443, password: example}\r\n",
    "  - {name: sg-beta, type: trojan, server: 192.0.2.11, port: 443, password: example}\r\n",
    "  - {name: unsupported-ssr, type: ssr, server: 192.0.2.12, port: 443, password: example}\r\n",
    "proxy-groups:\r\n",
    "  - name: Streaming\r\n",
    "    type: select\r\n",
    "    proxies: [hk-alpha, sg-beta, DIRECT]\r\n",
    "  - name: AutoPool\r\n",
    "    type: url-test\r\n",
    "    proxies: [Streaming, sg-beta]\r\n",
    "rules:\r\n",
    "  - DOMAIN,video.example.com,Streaming\r\n",
    "  - DOMAIN-SUFFIX,direct.example.com,DIRECT\r\n",
    "  - DOMAIN-KEYWORD,ads-demo,REJECT\r\n",
    "  - IP-CIDR,203.0.113.0/24,Streaming,no-resolve\r\n",
    "  - IP-CIDR6,2001:db8::/32,DIRECT,no-resolve\r\n",
    "  - PROCESS-NAME,MediaApp.exe,UnknownGroup\r\n",
    "  - GEOSITE,netflix,Streaming\r\n",
    "  - GEOSITE,category-ads-all,REJECT\r\n",
    "  - GEOSITE,cn,PROXY\r\n",
    "  - GEOSITE,cn,REJECT\r\n",
    "  - GEOIP,CN,DIRECT\r\n",
    "  - RULE-SET,ads,REJECT\r\n",
    "  - MATCH,Streaming\r\n",
    "dns:\r\n",
    "  enable: true\r\n",
);

fn local_client(dir: &std::path::Path) -> Ctl {
    let (mut ctl, _, _) = mk(dir);
    ctl.set_sub_fetcher(Arc::new(|_, _| panic!("local file must not fetch a subscription")));
    ctl
}

fn validated_routing(ctl: &Ctl) -> Routing {
    let r = ctl.lock().settings.routing.clone();
    assert_eq!(rules::validate(&r).unwrap(), r);
    r
}

fn ensure_rule_files(dir: &std::path::Path) -> PathBuf {
    let rules_dir = dir.join("install").join("rules");
    std::fs::create_dir_all(&rules_dir).unwrap();
    for name in ["geosite-cn.srs", "geoip-cn.srs", "geosite-netflix.srs", "geosite-category-ads-all.srs"] {
        std::fs::write(rules_dir.join(name), b"stub-srs").unwrap();
    }
    rules_dir
}

#[test]
fn local_yaml_file_preview_cancel_default_import_and_restart_persistence() {
    let dir = tmp("reg-local-yaml-default");
    let rules_dir = ensure_rule_files(&dir);
    let yaml_path = dir.join("airport-config.yaml");
    std::fs::write(&yaml_path, LOCAL_CLASH_YAML).unwrap();
    let content = std::fs::read_to_string(&yaml_path).unwrap();

    let ctl = local_client(&dir);
    // 1. Preview only (simulating user loading file then cancelling the dialog):
    // must report counts accurately and leave all persisted state untouched.
    let pv = ctl.preview_with_options(&content, false, true);
    assert!(pv.error.is_none(), "{pv:?}");
    assert_eq!(pv.format, "Clash YAML");
    assert_eq!(pv.ok, 2);
    assert_eq!(pv.skipped, vec!["SSR"]);
    assert_eq!(pv.migratable_rules, 9, "6 custom rules + 3 valid GEOSITE categories (netflix, ads, cn->PROXY)");
    assert!(pv.skipped_rule_types.iter().any(|(k, c)| k == "GEOIP" && *c == 1));
    assert!(pv.skipped_rule_types.iter().any(|(k, c)| k == "RULE-SET" && *c == 1));
    assert!(pv.skipped_rule_types.iter().any(|(k, c)| k == "MATCH" && *c == 1));
    assert!(pv.skipped_rule_types.iter().any(|(k, c)| k == "GEOSITE" && *c == 1), "GEOSITE,cn,REJECT skipped");

    // Cancelled import leaves state and disk completely clean even after restart.
    assert!(ctl.state().sources.is_empty());
    assert!(ctl.state().nodes.is_empty());
    assert!(validated_routing(&ctl).groups.is_empty());
    assert!(validated_routing(&ctl).rules.is_empty());
    assert!(validated_routing(&ctl).rule_sets.is_empty());
    let restarted_empty = local_client(&dir);
    assert!(restarted_empty.state().sources.is_empty());
    assert!(restarted_empty.state().nodes.is_empty());
    assert_eq!(validated_routing(&restarted_empty), Routing::default());

    // 2. Default import (migrate_rules = false): imports nodes + Clash proxy groups,
    // does NOT migrate rules or curated rule sets, keeps cn_direct = true.
    let imp = ctl
        .import_with_locale_and_options(&content, false, Some("airport-config".into()), false, Some("zh-CN"), true)
        .unwrap();
    assert_eq!(imp.ok, 2);
    assert_eq!(imp.migrated_rules, 0);

    let src = ctl.state().sources[0].clone();
    assert_eq!(src.name, "airport-config");
    assert_eq!(src.origin, "inline");
    assert_eq!(src.kind, "third");
    assert!(src.masked.is_none());
    assert!(ctl.secrets.small.get(&key_url(&src.id)).unwrap().is_none());
    assert!(ctl.lock().preview_cache.is_none());
    assert!(!src.auto, "third-party local import stays excluded from Auto by default");
    assert_eq!(ctl.state().nodes.len(), 2);

    let r = validated_routing(&ctl);
    assert!(r.cn_direct, "cnDirect stays true when rule migration is unchecked");
    assert!(r.rules.is_empty(), "custom rules stay empty when migration is unchecked");
    assert!(r.rule_sets.is_empty(), "curated rule sets stay empty when migration is unchecked");
    assert_eq!(r.groups.len(), 2, "Clash proxy groups still import");
    assert!(r.groups.iter().all(|g| g.source_subscription.as_deref() == Some(src.id.as_str())));

    let built = ctl.build_config("127.0.0.1:19100").unwrap();
    assert!(ofvpn_core::killswitch::audit(&built.config).is_empty());
    validate_config(&built.config, &rules_dir, false).unwrap();

    // Refresh (manual and background) must cleanly skip local/inline sources with zero fetches.
    ctl.refresh(Some(src.id.clone())).unwrap();
    ctl.refresh(None).unwrap();
    ctl.lock().settings.source_mut(&src.id).unwrap().updated_at = Some(1);
    ctl.refresh_background();
    assert_eq!(ctl.lock().settings.source(&src.id).unwrap().updated_at, Some(1));

    // 3. Persistence across restart: fresh Ctl reloads sources, cached nodes, and proxy groups.
    let restarted = local_client(&dir);
    assert_eq!(restarted.state().sources.len(), 1);
    assert_eq!(restarted.state().sources[0].id, src.id);
    assert_eq!(restarted.state().sources[0].origin, "inline");
    assert_eq!(restarted.state().nodes.len(), 2);
    assert_eq!(validated_routing(&restarted), r);
    let built_after = restarted.build_config("127.0.0.1:19100").unwrap();
    assert!(ofvpn_core::killswitch::audit(&built_after.config).is_empty());
    validate_config(&built_after.config, &rules_dir, false).unwrap();

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn local_yaml_file_rule_and_group_migration_dedupe_delete_and_restart() {
    let dir = tmp("reg-local-yaml-migrate");
    let rules_dir = ensure_rule_files(&dir);
    let yaml_path = dir.join("my-local-yaml.yml");
    std::fs::write(&yaml_path, LOCAL_CLASH_YAML).unwrap();
    let content = std::fs::read_to_string(&yaml_path).unwrap();

    let ctl = local_client(&dir);

    // 1. Import with optional Clash rule migration enabled (English UI locale).
    let res = ctl
        .import_with_locale_and_options(&content, false, Some("my-local-yaml".into()), true, Some("en"), true)
        .unwrap();
    assert_eq!(res.ok, 2);
    assert_eq!(res.migrated_rules, 9, "6 custom rules + netflix + ads + cnDirect flip");
    assert_eq!(res.deduped_rules, 0);

    let first_src_id = ctl.state().sources[0].id.clone();
    let r1 = validated_routing(&ctl);
    assert!(!r1.cn_direct, "GEOSITE,cn,PROXY must flip cnDirect to false");
    assert_eq!(r1.groups.len(), 2);
    let streaming_id = r1.groups.iter().find(|g| g.name == "Streaming").unwrap().id.clone();

    assert_eq!(r1.rules.len(), 6);
    assert!(r1.rules.iter().all(|rule| rule.note == "Imported from my-local-yaml"));
    let video_rule = r1.rules.iter().find(|x| x.value == "video.example.com").unwrap();
    assert_eq!(video_rule.kind, RuleKind::Domain);
    assert_eq!(video_rule.action, RuleAction::Proxy);
    assert_eq!(video_rule.group.as_deref(), Some(streaming_id.as_str()));

    let proc_rule = r1.rules.iter().find(|x| x.value == "MediaApp.exe").unwrap();
    assert_eq!(proc_rule.kind, RuleKind::ProcessName);
    assert_eq!(proc_rule.action, RuleAction::Proxy);
    assert_eq!(proc_rule.group, None, "unknown group falls back to default proxy");

    assert_eq!(r1.rule_sets.len(), 2);
    let netflix_set = r1.rule_sets.iter().find(|c| c.id == "netflix").expect("netflix curated set");
    assert_eq!(netflix_set.action, RuleAction::Proxy);
    assert_eq!(netflix_set.group.as_deref(), Some(streaming_id.as_str()));
    let ads_set = r1.rule_sets.iter().find(|c| c.id == "ads").expect("ads curated set");
    assert_eq!(ads_set.action, RuleAction::Reject);
    assert!(ads_set.group.is_none());

    let built = ctl.build_config("127.0.0.1:19101").unwrap();
    assert!(ofvpn_core::killswitch::audit(&built.config).is_empty());
    validate_config(&built.config, &rules_dir, false).unwrap();

    // 2. Restart and verify migrated rules, ruleSets, cnDirect, and groups persist verbatim.
    let ctl = local_client(&dir);
    assert_eq!(validated_routing(&ctl), r1);
    assert_eq!(ctl.state().nodes.len(), 2);

    // 3. Repeated import of the same local file with migration checked: dedupes all rules/sets,
    // adds a second source with independent disambiguated proxy groups.
    let res2 = ctl
        .import_with_locale_and_options(&content, false, Some("my-local-yaml-copy".into()), true, Some("en"), true)
        .unwrap();
    assert_eq!(res2.ok, 2);
    assert_eq!(res2.migrated_rules, 0);
    assert_eq!(res2.deduped_rules, 9);

    let r2 = validated_routing(&ctl);
    assert_eq!(r2.rules, r1.rules, "repeated import must keep the original rules and group references");
    assert_eq!(r2.rule_sets, r1.rule_sets, "repeated import must preserve curated rule sets");
    assert_eq!(r2.groups.len(), 4, "second source gets its own proxy groups");
    let second_src_id = ctl.state().sources[1].id.clone();
    let second_streaming = r2
        .groups
        .iter()
        .find(|g| g.source_subscription.as_deref() == Some(second_src_id.as_str()) && g.name == "Streaming")
        .unwrap();
    assert_eq!(second_streaming.members, ["hk-alpha (2)", "sg-beta (2)"]);

    // 4. Deleting the first source cleans up only its owned proxy groups and repairs group refs on
    // migrated rules / curated sets cleanly across restart.
    ctl.remove_source(&first_src_id).unwrap();
    let r3 = validated_routing(&ctl);
    assert_eq!(r3.groups.len(), 2);
    assert!(r3.groups.iter().all(|g| g.source_subscription.as_deref() == Some(second_src_id.as_str())));
    assert_eq!(r3.rules.iter().find(|x| x.value == "video.example.com").unwrap().group, None);
    assert_eq!(r3.rule_sets.iter().find(|c| c.id == "netflix").unwrap().group, None);

    let restarted = local_client(&dir);
    assert_eq!(restarted.state().sources.len(), 1);
    assert_eq!(restarted.state().sources[0].id, second_src_id);
    assert_eq!(validated_routing(&restarted), r3);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn local_txt_plain_base64_import_invalid_inputs_and_restart() {
    let dir = tmp("reg-local-txt-invalid");
    let ctl = local_client(&dir);

    // 1. Plain share-link .txt file with UTF-8 BOM, blank lines, and an unsupported line.
    let plain_txt = "\u{feff}\n\
        trojan://example@192.0.2.20:443#TxtTrojan\n\
        anytls://example@192.0.2.21:443#TxtAnyTls\n\
        ssr://unsupported";
    let plain_path = dir.join("share-links.txt");
    std::fs::write(&plain_path, plain_txt).unwrap();
    let plain_body = std::fs::read_to_string(&plain_path).unwrap();

    let pv_plain = ctl.preview_with_options(&plain_body, false, true);
    assert!(pv_plain.error.is_none(), "{pv_plain:?}");
    assert_eq!(pv_plain.format, "分享链接");
    assert_eq!(pv_plain.ok, 2);
    assert_eq!(pv_plain.skipped, vec!["SSR"]);
    assert_eq!(pv_plain.migratable_rules, 0);

    let imp_plain =
        ctl.import_with_locale_and_options(&plain_body, false, Some("share-links".into()), false, None, true).unwrap();
    assert_eq!(imp_plain.ok, 2);
    assert_eq!(ctl.state().sources[0].origin, "inline");

    // 2. Base64-encoded .txt file (generated at runtime to avoid static base64 literals).
    let b64_raw = "trojan://example@192.0.2.22:443#Base64Trojan\nanytls://example@192.0.2.23:443#Base64AnyTls";
    let b64_encoded = base64::engine::general_purpose::STANDARD.encode(b64_raw);
    let b64_path = dir.join("encoded-links.txt");
    std::fs::write(&b64_path, &b64_encoded).unwrap();
    let b64_body = std::fs::read_to_string(&b64_path).unwrap();

    let pv_b64 = ctl.preview_with_options(&b64_body, false, true);
    assert!(pv_b64.error.is_none(), "{pv_b64:?}");
    assert_eq!(pv_b64.ok, 2);
    assert_eq!(pv_b64.migratable_rules, 0);
    let imp_b64 =
        ctl.import_with_locale_and_options(&b64_body, false, Some("encoded-links".into()), false, None, true).unwrap();
    assert_eq!(imp_b64.ok, 2);

    let sources_before = ctl.state().sources;
    let nodes_before = ctl.state().nodes;
    let routing_before = validated_routing(&ctl);

    // 3. Invalid inputs must fail cleanly without mutating sources, nodes, or routing.
    assert_eq!(
        ctl.import_with_locale_and_options("   \r\n\t  ", false, None, false, None, true).unwrap_err().code,
        "EMPTY_INPUT"
    );
    let huge = "a".repeat(MAX_IMPORT + 1);
    assert_eq!(ctl.preview_with_options(&huge, false, true).error_code.as_deref(), Some("IMPORT_TOO_LARGE"));
    assert_eq!(
        ctl.import_with_locale_and_options(&huge, false, None, false, None, true).unwrap_err().code,
        "IMPORT_TOO_LARGE"
    );
    assert_eq!(
        ctl.preview_with_options("not a valid config at all", false, true).error_code.as_deref(),
        Some("SUB_UNRECOGNIZED")
    );
    assert_eq!(
        ctl.import_with_locale_and_options("not a valid config at all", false, None, false, None, true)
            .unwrap_err()
            .code,
        "SUB_UNRECOGNIZED"
    );
    let unsupported_only = "proxies:\n  - {name: only-ssr, type: ssr, server: 192.0.2.99, port: 443}\n";
    assert_eq!(
        ctl.import_with_locale_and_options(unsupported_only, false, None, false, None, true).unwrap_err().code,
        "NO_USABLE_LINES"
    );
    // Self-hosted kind rejects local inline content (requires a URL).
    assert_eq!(ctl.preview_with_options(&plain_body, true, true).error_code.as_deref(), Some("OWN_NEEDS_URL"));
    assert_eq!(
        ctl.import_with_locale_and_options(&plain_body, true, None, false, None, true).unwrap_err().code,
        "OWN_NEEDS_URL"
    );

    assert_eq!(serde_json::to_value(ctl.state().sources).unwrap(), serde_json::to_value(sources_before).unwrap());
    assert_eq!(serde_json::to_value(ctl.state().nodes).unwrap(), serde_json::to_value(nodes_before).unwrap());
    assert_eq!(validated_routing(&ctl), routing_before);

    // 4. Both .txt local imports persist cleanly across restart.
    let restarted = local_client(&dir);
    assert_eq!(restarted.state().sources.len(), 2);
    assert!(restarted.state().sources.iter().all(|s| s.origin == "inline"));
    assert_eq!(restarted.state().nodes.len(), 4);
    assert!(restarted.state().nodes.iter().any(|n| n.name == "TxtTrojan"));
    assert!(restarted.state().nodes.iter().any(|n| n.name == "Base64Trojan"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tray_queued_switches_are_ignored_while_connecting() {
    let dir = tmp("reg-tray-connecting");
    ensure_rule_files(&dir);
    let mut ctl = local_client(&dir);
    ctl.backend = Arc::new(RunningSvc::new(&dir));
    ctl.import_with_locale_and_options(LOCAL_CLASH_YAML, false, None, false, None, true).unwrap();

    let ready = TraySnapshot::from_state(&ctl.state());
    assert_eq!((ready.mode.as_str(), ready.cn_direct), ("tun", true));
    let menu = tray_menu::model(&ready, "en");
    assert_eq!(tray_menu::action_for(tray_menu::ID_TAKEOVER, &ready.conn), None);
    assert_eq!(tray_menu::action_for(tray_menu::ID_ROUTING, &ready.conn), None);
    assert_eq!(tray_menu::EV_CONFIRM_PROXY_ONLY, "tray-confirm-proxy-only");
    assert!(menu.modes[2].enabled && menu.routes[1].enabled && menu.modes[1].enabled);
    let Some(Action::SetMode(mode)) = tray_menu::action_for(menu.modes[2].id, &ready.conn) else { panic!() };
    let Some(Action::SetCnDirect(cn)) = tray_menu::action_for(menu.routes[1].id, &ready.conn) else { panic!() };
    assert_eq!((mode, cn), ("both", false));

    // Connect publishes "connecting" synchronously. Hold its worker at the operation
    // lock while the shell processes clicks queued when these items were enabled.
    let pending = ctl.connection_ops.lock().unwrap();
    ctl.connect();
    let snap = TraySnapshot::from_state(&ctl.state());
    let disabled = tray_menu::model(&snap, "en");
    assert_eq!((disabled.toggle.label, disabled.toggle.enabled), ("Connecting…", false));
    assert!(disabled.modes.iter().all(|i| !i.enabled));
    assert!(disabled.routes.iter().all(|i| !i.enabled));
    assert_eq!(tray_menu::action_for(menu.modes[1].id, &snap.conn), Some(Action::ConfirmProxyOnly));

    ctl.set_traffic_mode(mode).unwrap();
    ctl.set_cn_direct(cn).unwrap();
    let after = TraySnapshot::from_state(&ctl.state());
    let would_prompt = tray_menu::proxy_only_needs_confirm(&snap);
    drop(pending);
    wait_for("simulated connection finished", || ctl.state().conn == "on" && !ctl.lock().reapply_worker);
    ctl.disconnect();
    assert_eq!((after.mode, after.cn_direct, would_prompt), (ready.mode, ready.cn_direct, false));

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn tray_quick_switches_connect_takeover_routing_and_restart_persistence() {
    let dir = tmp("reg-tray-switches");
    ensure_rule_files(&dir);
    let mut ctl = local_client(&dir);
    let svc = Arc::new(RunningSvc::new(&dir));
    ctl.backend = svc.clone();

    // 1. Fresh state with no usable nodes: connect disabled, default TUN + cnDirect.
    let snap0 = TraySnapshot::from_state(&ctl.state());
    let m0 = tray_menu::model(&snap0, "zh-CN");
    assert_eq!((m0.toggle.label, m0.toggle.enabled), ("连接", false));
    assert_eq!(m0.modes.map(|i| i.checked), [Some(true), Some(false), Some(false)]);
    assert_eq!(m0.routes.map(|i| i.checked), [Some(true), Some(false)]);
    assert_eq!(tray_menu::action_for(m0.toggle.id, &snap0.conn), Some(Action::Connect));
    // A stale Connect action with no usable lines returns to off without starting the core.
    ctl.connect();
    wait_for("no-usable-lines connect settles back to off", || ctl.state().conn == "off");

    assert!(svc.started.lock().unwrap().is_empty());

    // 2. Import local Clash YAML with groups + rules, then connect / disconnect via tray toggle.
    ctl.import_with_locale_and_options(LOCAL_CLASH_YAML, false, Some("tray-sub".into()), true, Some("zh-CN"), true)
        .unwrap();
    let snap_ready = TraySnapshot::from_state(&ctl.state());
    assert!(tray_menu::model(&snap_ready, "zh-CN").toggle.enabled);

    let connect_act = tray_menu::action_for(ID_TOGGLE, &snap_ready.conn).unwrap();
    assert_eq!(connect_act, Action::Connect);
    ctl.connect();
    wait_for("tray connect reaches on", || ctl.state().conn == "on");

    let snap_on = TraySnapshot::from_state(&ctl.state());
    let m_on = tray_menu::model(&snap_on, "zh-CN");
    assert_eq!((m_on.toggle.label, m_on.toggle.enabled), ("断开", true));
    assert_eq!(tray_menu::model(&snap_on, "en").toggle.label, "Disconnect");

    // Repeated connect while already on is safe and idempotent.
    let starts_before = svc.started.lock().unwrap().len();
    ctl.connect();
    assert_eq!(ctl.state().conn, "on");
    assert_eq!(svc.started.lock().unwrap().len(), starts_before);

    // 3. Takeover mode quick switch while connected: TUN -> Both, preserving custom traffic fields.
    ctl.set_settings(&json!({
        "traffic": { "proxyPort": 18765, "ipv6": false, "preserveConnections": true }
    }))
    .unwrap();
    wait_for("custom traffic reapply finished", || !ctl.lock().reapply_worker);

    let Some(Action::SetMode(mode)) = tray_menu::action_for(ID_MODE_BOTH, &ctl.state().conn) else {
        panic!("Both must switch modes directly");
    };
    assert_eq!(mode, "both");
    ctl.set_traffic_mode(mode).unwrap();
    wait_for("tray both mode reapply finished", || {
        !ctl.lock().reapply_worker && ctl.state().applied_mode.as_deref() == Some("both")
    });

    let st_both = ctl.state();
    assert_eq!(st_both.settings["traffic"]["mode"], json!("both"));
    assert_eq!(st_both.settings["traffic"]["proxyPort"], json!(18765));
    assert_eq!(st_both.settings["traffic"]["ipv6"], json!(false));
    assert_eq!(st_both.settings["traffic"]["preserveConnections"], json!(true));
    let m_both = tray_menu::model(&TraySnapshot::from_state(&st_both), "zh-CN");
    assert_eq!(m_both.modes.map(|i| i.checked), [Some(false), Some(false), Some(true)]);

    // Repeated click on already-active Both is a no-op (no extra reload).
    let starts_after_both = svc.started.lock().unwrap().len();
    ctl.set_traffic_mode("both").unwrap();
    assert!(!ctl.lock().reapply_worker);
    assert_eq!(svc.started.lock().unwrap().len(), starts_after_both);

    // With allowLan enabled, TUN is disabled in tray model and blocked as a no-op.
    ctl.set_settings(&json!({ "traffic": { "allowLan": true } })).unwrap();
    wait_for("allowLan reapply finished", || !ctl.lock().reapply_worker);
    let snap_lan = TraySnapshot::from_state(&ctl.state());
    let m_lan = tray_menu::model(&snap_lan, "zh-CN");
    assert!(!m_lan.modes[0].enabled, "TUN must be disabled when allowLan is on");
    assert!(m_lan.modes[1].enabled && m_lan.modes[2].enabled);
    ctl.set_traffic_mode("tun").unwrap();
    assert_eq!(ctl.state().settings["traffic"]["mode"], json!("both"));

    // 4. Routing quick switches (Global <-> China Direct) preserve rules, groups, and ruleSets.
    let routing_before = validated_routing(&ctl);
    assert!(!routing_before.rules.is_empty());
    assert!(!routing_before.groups.is_empty());
    assert!(!routing_before.rule_sets.is_empty());
    // LOCAL_CLASH_YAML had GEOSITE,cn,PROXY so cn_direct started false; switch to CN Direct then back to Global.
    assert!(!routing_before.cn_direct);

    let Some(Action::SetCnDirect(on)) = tray_menu::action_for(ID_ROUTE_CN, &ctl.state().conn) else {
        panic!("expected routing switch");
    };
    ctl.set_cn_direct(on).unwrap();
    wait_for("tray cnDirect=true reapply", || !ctl.lock().reapply_worker);
    let r_cn = validated_routing(&ctl);
    assert!(r_cn.cn_direct);
    assert_eq!(r_cn.rules, routing_before.rules);
    assert_eq!(r_cn.groups, routing_before.groups);
    assert_eq!(r_cn.rule_sets, routing_before.rule_sets);
    assert_eq!(
        tray_menu::model(&TraySnapshot::from_state(&ctl.state()), "zh-CN").routes.map(|i| i.checked),
        [Some(true), Some(false)]
    );

    // Repeated click on CN Direct is a no-op.
    let starts_after_cn = svc.started.lock().unwrap().len();
    ctl.set_cn_direct(true).unwrap();
    assert!(!ctl.lock().reapply_worker);
    assert_eq!(svc.started.lock().unwrap().len(), starts_after_cn);

    // Switch back to Global Mode.
    let Some(Action::SetCnDirect(on)) = tray_menu::action_for(ID_ROUTE_GLOBAL, &ctl.state().conn) else {
        panic!("expected routing switch");
    };
    ctl.set_cn_direct(on).unwrap();
    wait_for("tray cnDirect=false reapply", || !ctl.lock().reapply_worker);
    let r_global = validated_routing(&ctl);
    assert!(!r_global.cn_direct);
    assert_eq!(r_global.rules, routing_before.rules);
    assert_eq!(r_global.groups, routing_before.groups);
    assert_eq!(r_global.rule_sets, routing_before.rule_sets);

    // 5. Disconnect via tray toggle (including from `down` state).
    ctl.lock().conn = "down".into();
    let m_down = tray_menu::model(&TraySnapshot::from_state(&ctl.state()), "zh-CN");
    assert_eq!((m_down.toggle.label, m_down.toggle.enabled), ("断开", true));
    let disc_act = tray_menu::action_for(ID_TOGGLE, "down").unwrap();
    assert_eq!(disc_act, Action::Disconnect);
    ctl.disconnect();
    assert_eq!(ctl.state().conn, "off");

    ctl.set_settings(&json!({ "language": "en" })).unwrap();

    // 6. Persistence across restart: mode=both, allowLan=true, proxyPort=18765, cnDirect=false,
    // language=en, rules/groups/ruleSets all survive restart.
    let restarted = local_client(&dir);
    let st_re = restarted.state();
    assert_eq!(st_re.settings["traffic"]["mode"], json!("both"));
    assert_eq!(st_re.settings["traffic"]["allowLan"], json!(true));
    assert_eq!(st_re.settings["traffic"]["proxyPort"], json!(18765));
    assert_eq!(st_re.settings["language"], json!("en"));
    assert_eq!(validated_routing(&restarted), r_global);
    let m_re = tray_menu::model(&TraySnapshot::from_state(&st_re), "en");
    assert_eq!(
        m_re.modes.map(|i| (i.label, i.checked)),
        [("TUN", Some(false)), ("Proxy Only", Some(false)), ("Both", Some(true)),]
    );
    assert_eq!(
        m_re.routes.map(|i| (i.label, i.checked)),
        [("Bypass China Mainland", Some(false)), ("Global Mode", Some(true)),]
    );

    // Turn allowLan off and switch back to TUN via tray; verify persistence across restart.
    restarted.set_settings(&json!({ "traffic": { "allowLan": false } })).unwrap();
    let Some(Action::SetMode(mode)) = tray_menu::action_for(ID_MODE_TUN, &st_re.conn) else {
        panic!("TUN must switch modes directly");
    };
    assert_eq!(mode, "tun");
    restarted.set_traffic_mode(mode).unwrap();
    let restarted2 = local_client(&dir);
    assert_eq!(restarted2.state().settings["traffic"]["mode"], json!("tun"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tray_proxy_only_confirmation_gate_cancel_confirm_repeated_and_restart() {
    let dir = tmp("reg-tray-proxy-confirm");
    ensure_rule_files(&dir);
    let mut ctl = local_client(&dir);
    ctl.backend = Arc::new(RunningSvc::new(&dir));
    ctl.import_with_locale_and_options(LOCAL_CLASH_YAML, false, Some("demo".into()), false, None, true).unwrap();

    // Configure Both + allowLan + custom proxyPort so we verify confirmation preserves sibling fields.
    ctl.set_settings(&json!({
        "traffic": { "mode": "both", "allowLan": true, "proxyPort": 19123 }
    }))
    .unwrap();

    // 1. Clicking 仅系统代理 in tray ALWAYS returns ConfirmProxyOnly and NEVER switches directly.
    let snap_before = TraySnapshot::from_state(&ctl.state());
    assert_eq!(tray_menu::action_for(ID_MODE_PROXY, &snap_before.conn), Some(Action::ConfirmProxyOnly));
    assert!(tray_menu::proxy_only_needs_confirm(&snap_before));
    // No tray mode entry can produce the direct switch that would bypass the warning.
    for item in tray_menu::model(&snap_before, "en").modes {
        assert_ne!(tray_menu::action_for(item.id, &snap_before.conn), Some(Action::SetMode("proxy")));
    }
    assert_eq!(ctl.state().settings["traffic"]["mode"], json!("both"), "tray must never bypass confirmation");

    // 2. User cancels the confirmation dialog: mode remains "both" before and after restart.
    let restarted_cancel = local_client(&dir);
    assert_eq!(restarted_cancel.state().settings["traffic"]["mode"], json!("both"));
    assert_eq!(restarted_cancel.state().settings["traffic"]["proxyPort"], json!(19123));
    assert_eq!(restarted_cancel.state().settings["traffic"]["allowLan"], json!(true));

    // 3. Connect in "both" mode, then user confirms the 「保护不完整」 dialog in main window:
    // main window calls saveTraffic({ ...latest, mode: "proxy" }) -> Ctl::set_settings.
    ctl.connect();
    wait_for("connected before proxy confirm", || ctl.state().conn == "on");

    let mut confirmed_traffic = ctl.state().settings["traffic"].clone();
    confirmed_traffic["mode"] = json!("proxy");
    ctl.set_settings(&json!({ "traffic": confirmed_traffic })).unwrap();
    wait_for("confirmed proxy mode applied", || {
        !ctl.lock().reapply_worker && ctl.state().applied_mode.as_deref() == Some("proxy")
    });

    let snap_proxy = TraySnapshot::from_state(&ctl.state());
    assert_eq!(snap_proxy.mode, "proxy");
    assert_eq!(ctl.state().settings["traffic"]["allowLan"], json!(true));
    assert_eq!(ctl.state().settings["traffic"]["proxyPort"], json!(19123));
    let m_proxy = tray_menu::model(&snap_proxy, "zh-CN");
    assert_eq!(m_proxy.modes.map(|i| i.checked), [Some(false), Some(true), Some(false)]);

    // 4. Repeated click on 仅系统代理 while already in proxy mode needs NO confirmation.
    assert_eq!(tray_menu::action_for(ID_MODE_PROXY, &snap_proxy.conn), Some(Action::ConfirmProxyOnly));
    assert!(!tray_menu::proxy_only_needs_confirm(&snap_proxy));

    // 5. Disconnect and restart: confirmed proxy-only mode and sibling fields persist across restart.
    ctl.disconnect();
    let restarted_ok = local_client(&dir);
    let snap_re = TraySnapshot::from_state(&restarted_ok.state());
    assert_eq!(snap_re.mode, "proxy");
    assert!(snap_re.allow_lan);
    assert_eq!(restarted_ok.state().settings["traffic"]["proxyPort"], json!(19123));
    assert!(!tray_menu::proxy_only_needs_confirm(&snap_re));

    let _ = std::fs::remove_dir_all(&dir);
}

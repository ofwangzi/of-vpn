// Exercise the shell's real, Tauri-free menu model in the default Cargo test suite.
#[path = "../../../../../src-tauri/src/tray_menu.rs"]
mod tray_menu;

use super::*;
use base64::Engine as _;
use ofvpn_core::rules::{self, Routing, RuleAction, RuleKind};
use ofvpn_service::supervisor::validate_config;
use tray_menu::{Action, TraySnapshot};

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
    ctl.refresh_background();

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

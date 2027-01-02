use super::*;
use ofvpn_core::rules::{self, GroupKind, Routing, RuleAction};

pub(super) fn clash_fixture() -> &'static str {
    fx(r#"proxies:
  - {name: hk-node-1, type: trojan, server: 192.0.2.1, port: 443, password: [[fake:shared]]}
  - {name: hk-node-2, type: trojan, server: 192.0.2.2, port: 443, password: [[fake:shared]]}
  - {name: sg-node, type: trojan, server: 192.0.2.3, port: 443, password: [[fake:shared]]}
proxy-groups:
  - {name: choice, type: select, proxies: [hk-node-1, hk-node-2, DIRECT]}
  - {name: fastest, type: url-test, proxies: [choice, sg-node]}
rules: [MATCH,DIRECT]
dns: {enable: false}
tun: {enable: false}
"#)
}

fn serve(ctl: &mut Ctl, body: &str) {
    let body = body.to_string();
    ctl.set_sub_fetcher(Arc::new(move |_, _| Ok(subscription::Fetched { body: body.clone(), userinfo: None })));
}

fn table_cn(ctl: &Ctl) -> bool {
    routing(ctl).cn_direct
}

fn routing(ctl: &Ctl) -> Routing {
    let routing = ctl.lock().settings.routing.clone();
    assert_eq!(rules::validate(&routing).unwrap(), routing);
    routing
}

fn add_manual_group(ctl: &Ctl) {
    ctl.set_settings(&json!({"routing": {
        "cnDirect": false, "rules": [],
        "groups": [{"id":"manual", "name":"choice", "type":"fallback", "members":["hk-node-1"]}]
    }}))
    .unwrap();
}

#[test]
fn refresh_keeps_only_this_sources_valid_pins_and_strict_settings() {
    let dir = tmp("group-refresh");
    let (mut ctl, _, _) = mk(&dir);
    add_manual_group(&ctl);
    let preview = ctl.preview(clash_fixture(), false);
    assert_eq!(preview.ignored, ["DNS", "tun", "分流规则"]);
    assert_eq!(routing(&ctl).groups.len(), 1);
    ctl.import(clash_fixture(), false, None).unwrap();
    let untouched = routing(&ctl);
    assert_eq!(untouched.groups.len(), 3);
    assert!(!untouched.cn_direct && untouched.rules.is_empty());
    serve(&mut ctl, clash_fixture());
    ctl.import("https://sub.test/feed", false, None).unwrap();
    let id = ctl.state().sources[1].id.clone();
    let mut before = routing(&ctl);
    assert_eq!(before.groups.len(), 5);
    assert_ne!(before.groups[1].id, before.groups[3].id);
    let choice = before.groups[3].id.clone();
    assert_eq!(before.groups[3].source_subscription.as_ref(), Some(&id));
    assert_eq!(before.groups[3].members, ["hk-node-1 (2)", "hk-node-2 (2)"]);
    assert_eq!(ctl.state().settings["routing"]["groups"][3]["sourceSubscription"], id);
    let built = ctl.build_config("127.0.0.1:9090").unwrap();
    assert_eq!(built.group_members[&choice], before.groups[3].members);
    assert!(ofvpn_core::killswitch::audit(&built.config).is_empty());
    before.groups[3].fail_closed = true;
    ctl.set_settings(&json!({"routing": before})).unwrap();
    ctl.select_group_member(&choice, "hk-node-2 (2)").unwrap();

    let updated = clash_fixture()
        .replace("fastest", "new pool")
        .replace("hk-node-1, hk-node-2, DIRECT", "sg-node, hk-node-2")
        .replace("type: select", "type: fallback");
    serve(&mut ctl, &updated);
    ctl.refresh(Some(id.clone())).unwrap();
    let after = routing(&ctl);
    assert_eq!(&after.groups[..3], untouched.groups);
    assert_eq!(after.groups.len(), 5);
    assert_eq!(after.groups[3].id, choice);
    assert_eq!(after.groups[3].members, ["sg-node (2)", "hk-node-2 (2)"]);
    assert_eq!(after.groups[3].manual_member.as_deref(), Some("hk-node-2 (2)"));
    assert!(after.groups[3].fail_closed);
    assert_eq!(after.groups[4].name, "new pool");
    assert_ne!(after.groups[4].id, before.groups[4].id);
    assert_eq!(routing(&mk(&dir).0), after);
    let persisted = std::fs::read_to_string(dir.join("cfg/settings.json")).unwrap();
    assert!(!persisted.contains(fx("[[fake:shared]]")) && !persisted.contains("https://sub.test"));

    serve(&mut ctl, "proxies: []");
    assert!(ctl.refresh(Some(id.clone())).is_err());
    assert_eq!(routing(&ctl), after);
    let mut edited = after;
    edited.groups[3].fail_closed = false;
    ctl.set_settings(&json!({"routing": edited})).unwrap();
    serve(&mut ctl, &updated.replace("sg-node, hk-node-2", "sg-node"));
    ctl.lock().settings.source_mut(&id).unwrap().updated_at = None; // Make the scheduled refresh due.
    ctl.refresh_background();
    let refreshed = routing(&ctl);
    assert_eq!(refreshed.groups[3].members, ["sg-node (2)"]);
    assert_eq!(refreshed.groups[3].manual_member, None);
    assert_eq!(&refreshed.groups[..3], untouched.groups);
    ctl.remove_source(&id).unwrap();
    assert_eq!(routing(&ctl), untouched);
}

#[test]
fn duplicate_tags_survive_disable_delete_restart_and_inline_edits() {
    let dir = tmp("group-duplicate-tags");
    let (ctl, _, _) = mk(&dir);
    ctl.import(clash_fixture(), false, None).unwrap();
    ctl.import(clash_fixture(), false, None).unwrap();
    let sources = ctl.state().sources;
    let (first, second) = (&sources[0].id, &sources[1].id);
    let kept = routing(&ctl).groups[2..].to_vec();
    ctl.set_source(first, &json!({"enabled": false})).unwrap();
    let cfg = ctl.build_config("127.0.0.1:9090").unwrap();
    assert_eq!(cfg.group_members.len(), 2);
    assert_eq!(cfg.group_members[&kept[0].id], kept[0].members);
    ctl.remove_source(first).unwrap();
    let (ctl, _, _) = mk(&dir);
    assert_eq!(routing(&ctl).groups, kept);
    assert!(ctl.state().nodes.iter().all(|node| node.source_id == *second && node.id.ends_with(" (2)")));
    ctl.select_group_member(&kept[0].id, "hk-node-1 (2)").unwrap();
    let replacement = clash_fixture().replace("type: select", "type: load-balance");
    ctl.set_source(second, &json!({"body": replacement})).unwrap();
    let updated = routing(&ctl);
    assert_eq!(updated.groups[0].kind, GroupKind::Auto);
    assert_eq!(updated.groups[0].manual_member, None);
    assert_eq!(updated.groups[0].members, kept[0].members);
    assert!(ctl.set_source(second, &json!({"body":"proxies: []"})).is_err());
    assert_eq!(routing(&ctl), updated);
    ctl.set_source(second, &json!({"body":"trojan://demo-pw@demo.test:443#new"})).unwrap();
    assert!(routing(&ctl).groups.is_empty());
}

#[test]
fn clearing_self_sources_removes_only_owned_groups_and_repairs_references() {
    let dir = tmp("group-clear");
    let (mut ctl, _, _) = mk(&dir);
    add_manual_group(&ctl);
    ctl.import(clash_fixture(), false, None).unwrap();
    let remaining = routing(&ctl).groups;
    serve(&mut ctl, clash_fixture());
    ctl.import("https://alpha.test/feed", true, None).unwrap();
    ctl.import("https://beta.test/feed", true, None).unwrap();
    let mut table = routing(&ctl);
    assert_eq!(table.groups.len(), 7);
    let normal = table.groups[3].id.clone();
    let strict = table.groups[5].id.clone();
    table.groups[5].fail_closed = true;
    table.rules = serde_json::from_value(json!([
        {"id":"normal", "kind":"domain", "action":"proxy", "value":"app.test", "group":normal},
        {"id":"strict", "kind":"domain", "action":"proxy", "value":"strict.test", "group":strict},
        {"id":"other", "kind":"domain", "action":"proxy", "value":"other.test", "group":"manual"}
    ]))
    .unwrap();
    ctl.set_settings(&json!({"routing":table})).unwrap();
    ctl.lock().settings.isp.entry_group = Some(normal);
    ctl.save_profile("demo", None).unwrap();
    ctl.clear_subscription().unwrap();
    let after = routing(&ctl);
    assert_eq!(after.groups, remaining);
    assert_eq!(after.rules[0].group, None);
    assert_eq!(after.rules[0].action, RuleAction::Proxy);
    assert_eq!(after.rules[1].group, None);
    assert_eq!(after.rules[1].action, RuleAction::Reject);
    assert_eq!(after.rules[2], table.rules[2]);
    assert!(ctl.state().isp.entry_group.is_none());
    assert_eq!(ctl.state().profiles[0].routing, after);
    assert_eq!(routing(&mk(&dir).0), after);
}

#[test]
fn manual_group_with_the_generated_id_is_never_overwritten() {
    let dir = tmp("group-collision");
    let (ctl, _, _) = mk(&dir);
    ctl.import(clash_fixture(), false, None).unwrap();
    let id = ctl.state().sources[0].id.clone();
    let mut table = routing(&ctl);
    table.groups[0].source_subscription = None;
    table.groups[0].name = "manual".into();
    ctl.set_settings(&json!({"routing": table})).unwrap();
    ctl.set_source(&id, &json!({"body":clash_fixture()})).unwrap();
    let merged = routing(&ctl);
    assert_eq!(merged.groups[0], table.groups[0]);
    assert_eq!(merged.groups.len(), 3);
    assert_ne!(merged.groups[0].id, merged.groups[2].id);
    ctl.set_source(&id, &json!({"body":clash_fixture()})).unwrap();
    assert_eq!(routing(&ctl), merged);
    ctl.remove_source(&id).unwrap();
    assert_eq!(routing(&ctl).groups, [table.groups[0].clone()]);
}

#[test]
fn legacy_cache_aliases_and_new_literal_suffixes_cannot_steal_a_pinned_tag() {
    let dir = tmp("group-legacy-cache");
    let (ctl, _, _) = mk(&dir);
    for id in ["sub-alpha", "sub-beta"] {
        ctl.secrets.big.set(&key_body(id), &Secret::new("trojan://demo-pw@hk.test:443#hk-node-1")).unwrap();
        ctl.lock().settings.upsert_source(SourceMeta { id: id.into(), origin: "inline".into(), ..Default::default() });
    }
    ctl.load_cached();
    ctl.import(clash_fixture(), false, None).unwrap();
    let group = routing(&ctl).groups.remove(0);
    let owner = group.source_subscription.as_deref().unwrap();
    assert_eq!(group.members[0], "hk-node-1 (3)");
    ctl.select_group_member(&group.id, &group.members[0]).unwrap();
    let new_body = clash_fixture().replacen(
        "proxies:\n",
        "proxies:\n  - {name: 'hk-node-1 (3)', type: trojan, server: hk.test, port: 8443, password: demo-pw}\n",
        1,
    );
    ctl.set_source(owner, &json!({"body": new_body})).unwrap();
    let (ctl, _, _) = mk(&dir);
    let refreshed = routing(&ctl).groups.remove(0);
    assert_eq!(refreshed.members, group.members);
    let pin = refreshed.manual_member.unwrap();
    let g = ctl.lock();
    let pinned = g.parsed[owner].iter().find(|n| n.name == pin).unwrap();
    assert_eq!(pinned.server, "192.0.2.1");
}

#[test]
fn backup_restore_reserves_missing_url_group_tags_until_url_replacement() {
    let dir = tmp("group-backup");
    let (mut ctl, _, _) = mk(&dir);
    serve(&mut ctl, clash_fixture());
    ctl.import("https://sub.test/feed", false, None).unwrap();
    let id = ctl.state().sources[0].id.clone();
    let before = routing(&ctl);
    let path = ctl.export_backup(true, Some("demo-pass-1")).unwrap().path;
    let (mut restored, _, _) = mk(&tmp("group-restored"));
    restored.import_backup(&std::fs::read_to_string(path).unwrap(), Some("demo-pass-1")).unwrap();
    assert_eq!(routing(&restored), before);
    assert!(restored.state().nodes.is_empty());
    restored.import(clash_fixture(), false, None).unwrap();
    assert_eq!(routing(&restored).groups[2].members[0], "hk-node-1 (2)");
    serve(&mut restored, &clash_fixture().replace("hk-node-1, hk-node-2, DIRECT", "sg-node"));
    restored.set_source(&id, &json!({"url":"https://sub.test/new"})).unwrap();
    let after = routing(&restored);
    assert_eq!(after.groups[0].id, before.groups[0].id);
    assert_eq!(after.groups[0].members, ["sg-node"]);
    assert_eq!(after.groups[2].members[0], "hk-node-1 (2)");
}

#[test]
fn existing_groups_keep_their_slots_when_a_subscription_fills_the_table() {
    let (ctl, _, _) = mk(&tmp("group-capacity"));
    let manual: Vec<_> = (1..rules::MAX_GROUPS)
        .map(|i| {
            json!({
                "id": format!("manual-{i}"), "name":"manual", "type":"fallback", "members":["hk-node-1"]
            })
        })
        .collect();
    ctl.set_settings(&json!({"routing":{"groups":manual}})).unwrap();
    let before = routing(&ctl);
    ctl.import(clash_fixture(), false, None).unwrap();
    let table = routing(&ctl);
    assert_eq!(table.groups.len(), rules::MAX_GROUPS);
    assert_eq!(&table.groups[..manual.len()], before.groups);
    let saved = table.groups.last().unwrap();
    let reordered = clash_fixture().replace("choice", "temp").replace("fastest", "choice").replace("temp", "fastest");
    ctl.set_source(saved.source_subscription.as_deref().unwrap(), &json!({"body":reordered})).unwrap();
    let refreshed = routing(&ctl);
    assert_eq!(refreshed.groups.last().unwrap().id, saved.id);
    assert_eq!(refreshed.groups.last().unwrap().kind, GroupKind::Auto);
    assert_eq!(&refreshed.groups[..manual.len()], before.groups);
}

#[test]
fn saved_profile_manual_group_collision_is_avoided_for_subscription_groups() {
    let (ctl, _, _) = mk(&tmp("group-profile-collision"));
    ctl.import(clash_fixture(), false, None).unwrap();
    let generated_id = routing(&ctl).groups[0].id.clone();
    let sub_id = routing(&ctl).groups[0].source_subscription.clone().unwrap();
    ctl.remove_source(&sub_id).unwrap();

    // Put a manual group with the exact generated_id inside a saved profile, then clear active routing.
    ctl.set_settings(&json!({
        "routing": { "groups": [{ "id": generated_id, "name": "saved-manual", "type": "fallback", "members": ["hk-node-1"] }] }
    }))
    .unwrap();
    ctl.save_profile("work", None).unwrap();
    ctl.set_settings(&json!({ "routing": { "groups": [] } })).unwrap();

    // Re-importing the same source ID must avoid the saved profile's manual group ID.
    let mut ctl2 = ctl;
    serve(&mut ctl2, clash_fixture());
    ctl2.import("https://sub.test/collide", false, None).unwrap();
    let imported = routing(&ctl2).groups;
    assert_eq!(imported.len(), 2);
    assert!(
        imported.iter().all(|g| g.id != generated_id),
        "subscription group ID must not collide with a manual group stored in a saved profile"
    );
}

const CLASH_WITH_RULES: &str = r#"
proxies:
  - {name: hk-node-1, type: trojan, server: 192.0.2.1, port: 443, password: demo-pw}
  - {name: sg-node, type: trojan, server: 192.0.2.3, port: 443, password: demo-pw}
proxy-groups:
  - {name: Streaming, type: select, proxies: [hk-node-1, sg-node]}
rules:
  - DOMAIN,video.example.com,Streaming
  - DOMAIN-SUFFIX,direct.example.org,DIRECT
  - DOMAIN-KEYWORD,ads-demo,REJECT
  - IP-CIDR,203.0.113.0/24,Streaming,no-resolve
  - IP-CIDR6,2001:db8::/32,DIRECT,no-resolve
  - PROCESS-NAME,MediaPlayer.exe,UnknownGroup
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT
  - RULE-SET,ads,REJECT
  - MATCH,Streaming
"#;

#[test]
fn local_inline_import_skips_refresh_and_survives_backup_roundtrip() {
    let dir = tmp("local-inline-backup");
    let (ctl, _, _) = mk(&dir);
    let pv = ctl.import(CLASH_WITH_RULES, false, Some("local-file".into())).unwrap();
    assert_eq!(pv.ok, 2);
    assert_eq!(pv.migratable_rules, 7);
    assert_eq!(pv.migrated_rules, 0, "rule migration must stay off by default");
    assert!(routing(&ctl).rules.is_empty());

    let src = &ctl.state().sources[0];
    assert_eq!(src.origin, "inline");
    assert_eq!(src.name, "local-file");
    assert!(src.masked.is_none());

    // Refresh must cleanly skip local/inline subscriptions with no URL.
    ctl.refresh(Some(src.id.clone())).unwrap();
    ctl.refresh(None).unwrap();

    // Backup export + import must preserve the local subscription and its nodes.
    let path = ctl.export_backup(true, Some("demo-pass-1")).unwrap().path;
    let (restored, _, _) = mk(&tmp("local-inline-restored"));
    let report = restored.import_backup(&std::fs::read_to_string(path).unwrap(), Some("demo-pass-1")).unwrap();
    assert_eq!(report.sources, 1);
    assert_eq!(report.missing_urls, 0);
    assert_eq!(restored.state().sources[0].origin, "inline");
    assert_eq!(restored.state().nodes.len(), 2);
}

#[test]
fn optional_clash_rule_migration_maps_targets_dedupes_and_caps() {
    let dir = tmp("clash-rule-migration");
    let (ctl, _, _) = mk(&dir);
    // Pre-populate one existing rule that overlaps with CLASH_WITH_RULES.
    ctl.set_settings(&json!({
        "routing": {
            "rules": [
                { "id": "existing-1", "kind": "domainSuffix", "value": "direct.example.org", "action": "direct", "enabled": true, "note": "mine" }
            ]
        }
    }))
    .unwrap();

    let preview = ctl.preview(CLASH_WITH_RULES, false);
    assert_eq!(preview.migratable_rules, 7);
    assert_eq!(preview.truncated_rules, 0);
    assert!(!preview.skipped_rule_types.iter().any(|(k, _)| k == "GEOSITE"));
    assert!(preview.skipped_rule_types.iter().any(|(k, c)| k == "GEOIP" && *c == 1));
    assert!(preview.skipped_rule_types.iter().any(|(k, c)| k == "RULE-SET" && *c == 1));
    assert!(preview.skipped_rule_types.iter().any(|(k, c)| k == "MATCH" && *c == 1));

    let res = ctl.import_with_options(CLASH_WITH_RULES, false, Some("airport".into()), true).unwrap();
    assert_eq!(res.migrated_rules, 5);
    assert_eq!(res.deduped_rules, 2, "existing rule plus GEOSITE,cn which already matches 国内直连");
    assert!(table_cn(&ctl));
    assert_eq!(res.truncated_rules, 0);

    let table = routing(&ctl);
    assert_eq!(table.rules.len(), 6);
    let streaming_id = table.groups.iter().find(|g| g.name == "Streaming").unwrap().id.clone();

    let domain = table.rules.iter().find(|r| r.value == "video.example.com").unwrap();
    assert_eq!(domain.kind, rules::RuleKind::Domain);
    assert_eq!(domain.action, rules::RuleAction::Proxy);
    assert_eq!(domain.group.as_deref(), Some(streaming_id.as_str()));

    let reject = table.rules.iter().find(|r| r.value == "ads-demo").unwrap();
    assert_eq!(reject.kind, rules::RuleKind::DomainKeyword);
    assert_eq!(reject.action, rules::RuleAction::Reject);
    assert!(reject.group.is_none());

    let cidr4 = table.rules.iter().find(|r| r.value == "203.0.113.0/24").unwrap();
    assert_eq!(cidr4.kind, rules::RuleKind::IpCidr);
    assert_eq!(cidr4.group.as_deref(), Some(streaming_id.as_str()));

    let cidr6 = table.rules.iter().find(|r| r.value == "2001:db8::/32").unwrap();
    assert_eq!(cidr6.kind, rules::RuleKind::IpCidr);
    assert_eq!(cidr6.action, rules::RuleAction::Direct);

    let proc_rule = table.rules.iter().find(|r| r.value == "MediaPlayer.exe").unwrap();
    assert_eq!(proc_rule.kind, rules::RuleKind::ProcessName);
    assert_eq!(proc_rule.action, rules::RuleAction::Proxy);
    assert!(proc_rule.group.is_none(), "unknown group target must fall back to default proxy");

    // Re-importing with rule migration enabled must dedupe all 6 rules cleanly.
    let res2 = ctl.import_with_options(CLASH_WITH_RULES, false, Some("airport-2".into()), true).unwrap();
    assert_eq!(res2.migrated_rules, 0);
    assert_eq!(res2.deduped_rules, 7);
    assert_eq!(routing(&ctl).rules.len(), 6);
}

#[test]
fn migrated_clash_rule_notes_use_the_language_at_import_time() {
    let dir = tmp("clash-rule-note-language");
    let (ctl, _, _) = mk(&dir);
    let first = ctl.import_with_locale(CLASH_WITH_RULES, false, Some("airport".into()), true, Some("zh-CN")).unwrap();
    assert_eq!(first.migrated_rules, 6);
    assert!(routing(&ctl).rules.iter().all(|r| r.note == "导入自 airport"));

    ctl.set_settings(&json!({"language": "en"})).unwrap();
    let extra = CLASH_WITH_RULES.replace("video.example.com", "english.example.com");
    let second = ctl.import_with_locale(&extra, false, Some("second".into()), true, Some("en")).unwrap();
    assert_eq!(second.migrated_rules, 1);
    let table = routing(&ctl);
    assert_eq!(table.rules.iter().find(|r| r.value == "english.example.com").unwrap().note, "Imported from second");
    assert!(table.rules.iter().filter(|r| r.value != "english.example.com").all(|r| r.note == "导入自 airport"));

    // Without an explicit UI locale, the saved language setting applies; an explicit locale wins.
    let third = extra.replace("english.example.com", "fallback.example.com");
    ctl.import_with_options(&third, false, Some("third".into()), true).unwrap();
    let fourth = extra.replace("english.example.com", "chinese.example.com");
    ctl.import_with_locale(&fourth, false, Some("fourth".into()), true, Some("zh-CN")).unwrap();
    let table = routing(&ctl);
    assert_eq!(table.rules.iter().find(|r| r.value == "fallback.example.com").unwrap().note, "Imported from third");
    assert_eq!(table.rules.iter().find(|r| r.value == "chinese.example.com").unwrap().note, "导入自 fourth");
}

#[test]
fn new_cross_source_collision_does_not_retarget_a_literal_numbered_pin() {
    let dir = tmp("literal-tag-pin");
    let (mut ctl, _, _) = mk(&dir);
    ctl.import(fx("trojan://[[fake:random]]@192.0.2.9:443#hk-node-1"), false, None).unwrap();
    let numbered = clash_fixture().replace("hk-node-1", "hk-node-1 (2)");
    serve(&mut ctl, &numbered);
    ctl.import("https://sub.test/feed", false, None).unwrap();
    let group = routing(&ctl).groups.remove(0);
    let id = group.source_subscription.unwrap();
    ctl.select_group_member(&group.id, "hk-node-1 (2)").unwrap();
    let updated = numbered
        .replacen(
            "proxies:\n",
            fx("proxies:\n  - {name: hk-node-1, type: trojan, server: 192.0.2.8, port: 443, password: [[fake:random]]}\n"),
            1,
        )
        .replace("proxies: [hk-node-1 (2)", "proxies: [hk-node-1, hk-node-1 (2)");
    serve(&mut ctl, &updated);
    ctl.refresh(Some(id.clone())).unwrap();
    let check_pin = |ctl: &Ctl| {
        let group = routing(ctl).groups.remove(0);
        let pin = group.manual_member.unwrap();
        let g = ctl.lock();
        let node = g.parsed[&id].iter().find(|n| n.name == pin).unwrap();
        assert_eq!(node.server, "192.0.2.1");
        assert_eq!(group.members, ["hk-node-1 (3)", "hk-node-1 (2)", "hk-node-2"]);
    };
    check_pin(&ctl);
    check_pin(&mk(&dir).0);
    let _ = std::fs::remove_dir_all(dir);
}

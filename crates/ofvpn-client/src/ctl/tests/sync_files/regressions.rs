use super::*;
use crate::{
    manual::MANUAL_SOURCE,
    settings::{Profile, MAX_PROFILES},
};

fn write_payload(path: &Path, data: &SyncPayload) {
    let state = SyncLocalState::new().unwrap();
    let key = create_vault_key().unwrap();
    let wrapped = wrap_vault_key(&key, PASS, &state.vault_id, 1).unwrap();
    let bytes = encrypt_envelope(data, &key, wrapped, &state).unwrap().to_bytes().unwrap();
    std::fs::write(path, bytes).unwrap();
}

fn apply(ctl: &Ctl, path: &Path) -> SyncApplyReport {
    let preview = ctl.preview_sync_file(path, PASS).unwrap();
    ctl.apply_sync_file(path, PASS, preview.apply_options()).unwrap()
}

fn protected(ctl: &Ctl, path: &Path) {
    let before = ctl.lock().settings.clone();
    let initial = ctl.preview_sync_file(path, PASS).unwrap();
    let options = all_remote(&initial);
    assert!(!options.resolutions.is_empty());
    assert_eq!(ctl.preview_sync_file_with_options(path, PASS, options.clone()).unwrap_err(), PROTECTED_REFERENCE);
    assert_eq!(ctl.apply_sync_file(path, PASS, options).unwrap_err(), PROTECTED_REFERENCE);
    assert!(before == ctl.lock().settings);
    assert!(!ctl.paths.config_dir.join("backups").exists());
}

fn optimized_node() -> Value {
    let id = new_sync_id().unwrap();
    let uuid = format!("{}-{}-{}-{}-{}", &id[..8], &id[8..12], &id[12..16], &id[16..20], &id[20..]);
    json!({"name":"edge","server":"edge.invalid","port":443,
        "kind":{"protocol":"vless","uuid":uuid,
            "security":{"type":"tls","sni":"fixed.invalid","alpn":[]},
            "transport":{"type":"ws","path":"/","host":"fixed.invalid"}}})
}

#[test]
fn optimized_copy_and_saved_profile_pin_preserve_their_underlying_endpoint() {
    let dir = tmp("sync-optimized");
    let (to, _, _) = mk(&dir);
    to.add_manual_node(None, Some(optimized_node())).unwrap();
    let file = dir.join("file.json");
    to.export_sync_file(&file, PASS, Default::default()).unwrap();
    let mut changed = sync_payload(&file);
    changed.manual_nodes[0].host = "changed.invalid".into();
    write_payload(&file, &changed);
    {
        let mut g = to.lock();
        g.settings.cf_ips = vec![CfIp { ip: "192.0.2.8".into(), ms: 4.0, mbps: None }];
        let copy = Ctl::expanded_nodes(&g).pop().unwrap();
        assert_ne!(copy.name, "edge");
        g.settings.ai_guard.enabled = true;
        g.settings.ai_guard.pinned_node_id = Some(copy.name.clone());
        g.settings.cages.push(Cage {
            id: "local".into(),
            enabled: true,
            egress: CageEgress::Node(copy.name),
            ..Default::default()
        });
    }
    protected(&to, &file);
    {
        let mut g = to.lock();
        g.settings.ai_guard = Default::default();
        g.settings.cages.clear();
        g.settings.routing = serde_json::from_value(json!({
            "groups":[{"id":"g","name":"fixed","type":"fallback","members":["edge"],"manualMember":"edge","failClosed":true}]
        })).unwrap();
    }
    to.save_profile("Pinned", None).unwrap();
    to.lock().settings.routing = Routing::default();
    // Only this profile enables the source. Its saved pin is still protected.
    to.lock().settings.source_mut(MANUAL_SOURCE).unwrap().enabled = false;
    changed.sources[0].enabled = false;
    write_payload(&file, &changed);
    protected(&to, &file);
}

#[test]
fn isp_source_eligibility_and_entry_group_are_local_constraints() {
    let dir = tmp("sync-isp");
    let (ctl, _, _) = mk(&dir);
    ctl.add_manual_node(None, Some(manual_fixture("entry"))).unwrap();
    {
        let mut g = ctl.lock();
        g.settings.routing = serde_json::from_value(json!({
            "groups":[{"id":"g","name":"entry","type":"fallback","members":["entry"]}]
        }))
        .unwrap();
        g.settings.isp.enabled = true;
        g.settings.isp.scope = "sources".into();
        g.settings.isp.server = "example.invalid".into();
        g.settings.isp.entry_sources = vec![MANUAL_SOURCE.into()];
    }
    let path = dir.join("file.json");
    ctl.export_sync_file(&path, PASS, Default::default()).unwrap();
    let mut data = sync_payload(&path);
    data.sources[0].enabled = false;
    write_payload(&path, &data);
    protected(&ctl, &path);
    ctl.lock().settings.isp.entry_group = Some("g".into());
    data.sources[0].enabled = true;
    data.routing.groups[0].kind = ofvpn_core::rules::GroupKind::Auto;
    write_payload(&path, &data);
    protected(&ctl, &path);
}

#[test]
fn opt_out_covers_display_fields_preview_republication_and_url_mask() {
    let dir = tmp("sync-exclusion");
    let (from, _, _) = mk(&dir.join("from"));
    let (to, _, _) = mk(&dir.join("to"));
    let url = "https://example.invalid/private/path";
    add_url(&from, "sub", url);
    from.add_manual_node(None, Some(manual_fixture("work"))).unwrap();
    from.lock().settings.source_mut("sub").unwrap().name = url.into();
    let opts: SyncExportOptions = serde_json::from_value(json!({"includeSecrets":false})).unwrap();
    assert!(!opts.include_secrets);
    assert!(serde_json::from_value::<SyncExportOptions>(json!({"includeSecret":false})).is_err());
    let path = dir.join("file.json");
    from.export_sync_file(&path, PASS, opts).unwrap();
    let redacted = sync_payload(&path);
    let safe = |data: &SyncPayload| {
        let text = zeroize::Zeroizing::new(serde_json::to_string(data).unwrap());
        assert!(!text.contains("private") && !text.contains("password") && !text.contains("credentials"));
    };
    safe(&redacted);
    from.export_sync_file(&path, PASS, Default::default()).unwrap();
    let mut full = sync_payload(&path);
    full.sources.iter_mut().find(|s| s.origin == "url").unwrap().name = url.into();
    let mut merged = merge(&redacted, &full, None, false, &Default::default()).unwrap();
    assert!(merged.payload.manual_nodes.iter().all(|m| m.credentials.is_none()));
    assert!(merged.payload.sources.iter().all(|s| s.url.is_none() && s.body.is_none()));
    safe(&merged.payload);
    merged.payload.sources = full.sources.clone();
    merged.payload.manual_nodes = full.manual_nodes.clone();
    safe(&merged.payload);
    write_payload(&path, &merged.payload);
    safe(&sync_payload(&path));
    write_payload(&path, &full);
    let preview = apply(&to, &path).preview;
    assert!(!serde_json::to_string(&preview).unwrap().contains("private"));
    let g = to.lock();
    assert!(g.masked.values().all(|v| !v.contains("private")) && !g.masked.is_empty());
    assert!(g.settings.sources.iter().all(|s| !s.name.contains("private")));
}

#[test]
fn opt_out_scrubs_labels_that_repeat_a_parsed_subscription_credential() {
    let dir = tmp("sync-labels");
    let (ctl, _, _) = mk(&dir);
    let marker = "x".repeat(8);
    let mut g = ctl.lock();
    g.settings.upsert_source(SourceMeta {
        id: "download".into(),
        name: format!("Work {marker}"),
        ..Default::default()
    });
    let node = serde_json::from_value(manual_fixture(&marker)).unwrap();
    g.parsed.insert("download".into(), vec![node]);
    g.settings.favorite_nodes.push(marker.clone());
    ensure_sync_ids(&mut g.settings, &mut []).unwrap();
    let payload = project_payload(
        &g.settings,
        &g.parsed,
        &[],
        SyncExportOptions { include_secrets: false, ..Default::default() },
        |_| panic!("read URL"),
        |_| panic!("read cache"),
    )
    .unwrap();
    let text = zeroize::Zeroizing::new(serde_json::to_string(&payload).unwrap());
    assert!(!text.contains(&marker));
    let preview = preview_merge(&SyncPayload::default(), &payload, None, false).unwrap();
    assert!(!serde_json::to_string(&preview).unwrap().contains(&marker));
}

#[test]
fn redaction_does_not_rename_local_nodes_or_detach_their_bindings() {
    let dir = tmp("sync-local-labels");
    let (to, _, _) = mk(&dir);
    let name = "x".repeat(8);
    to.add_manual_node(None, Some(manual_fixture(&name))).unwrap();
    {
        let mut g = to.lock();
        g.settings.favorite_nodes.push(name.clone());
        g.settings.routing = serde_json::from_value(json!({
            "groups":[{"id":"g","name":"Work","type":"fallback","members":[name]}],
            "rules":[{"id":"r","kind":"domain","value":"work.invalid","action":"proxy","group":"g"}]
        }))
        .unwrap();
    }
    let file = dir.join("empty.json");
    write_payload(&file, &SyncPayload::default());
    let report = apply(&to, &file);
    assert!(report.preview.missing_refs.is_empty());
    assert!(!serde_json::to_string(&report.preview).unwrap().contains(&name));
    drop(to);
    let (to, _, _) = mk(&dir);
    let g = to.lock();
    assert!(g.parsed[MANUAL_SOURCE][0].name == name);
    assert!(g.settings.favorite_nodes == [name]);
    assert_eq!(g.settings.routing.rules[0].group.as_deref(), Some("g"));
    assert_eq!(g.settings.routing.rules[0].action, RuleAction::Proxy);
}

#[test]
fn durable_manual_mapping_survives_rename_name_reuse_nested_references_and_delete() {
    let dir = tmp("sync-durable");
    let (sender, _, _) = mk(&dir.join("sender"));
    let receiver = dir.join("receiver");
    let (to, _, _) = mk(&receiver);
    for ctl in [&sender, &to] {
        ctl.add_manual_node(None, Some(manual_fixture("original"))).unwrap();
    }
    let file = dir.join("file.json");
    sender.export_sync_file(&file, PASS, Default::default()).unwrap();
    apply(&to, &file);
    assert_eq!(to.lock().parsed[MANUAL_SOURCE].len(), 1);
    drop(to);
    let (to, _, _) = mk(&receiver);
    sender.update_manual_node("original", manual_fixture("renamed")).unwrap();
    sender.add_manual_node(None, Some(manual_fixture("original"))).unwrap();
    sender.lock().settings.favorite_nodes.push("renamed".into());
    sender.lock().settings.selected = Some("renamed".into());
    sender.save_profile("work", None).unwrap();
    sender.export_sync_file(&file, PASS, Default::default()).unwrap();
    let preview = to.preview_sync_file(&file, PASS).unwrap();
    assert!(preview.conflicts.iter().any(|c| c.kind == SyncKind::ManualNode));
    let opts = all_remote(&preview);
    let chosen = to.preview_sync_file_with_options(&file, PASS, opts).unwrap();
    assert!(chosen.added.iter().any(|c| c.kind == SyncKind::ManualNode));
    to.apply_sync_file(&file, PASS, chosen.apply_options()).unwrap();
    {
        let g = to.lock();
        assert_eq!(g.parsed[MANUAL_SOURCE].len(), 2);
        assert_eq!(g.settings.favorite_nodes, ["renamed"]);
        assert_eq!(g.settings.profiles[0].selected.as_deref(), Some("renamed"));
    }
    drop(to);
    let (to, _, _) = mk(&receiver);
    let previous = sync_payload(&file);
    let mut deleted = previous.clone();
    deleted.manual_nodes.retain(|n| n.name != "renamed");
    deleted.favorites.clear();
    deleted.profiles.clear();
    deleted.record_deletions(&previous, now_s(), 2, "test");
    write_payload(&file, &deleted);
    let result = apply(&to, &file);
    assert!(result.preview.deleted.iter().any(|c| c.kind == SyncKind::ManualNode));
    assert!(result.preview.deleted.iter().any(|c| c.kind == SyncKind::Favorite));
    drop(to);
    let (to, _, _) = mk(&receiver);
    let g = to.lock();
    assert_eq!(g.parsed[MANUAL_SOURCE].len(), 1);
    assert_eq!(g.parsed[MANUAL_SOURCE][0].name, "original");
}

#[test]
fn apply_is_bound_to_file_local_state_store_and_choices() {
    let dir = tmp("sync-binding");
    let (sender, _, _) = mk(&dir.join("sender"));
    let (to, _, _) = mk(&dir.join("receiver"));
    let file = dir.join("test.json");
    sender.add_manual_node(None, Some(manual_fixture("work"))).unwrap();
    let mut edited = manual_fixture("work");
    edited["server"] = "192.0.2.12".into();
    to.add_manual_node(None, Some(edited)).unwrap();
    add_url(&to, "local", "https://local.invalid/before");
    sender.export_sync_file(&file, PASS, Default::default()).unwrap();
    let preview = to.preview_sync_file(&file, PASS).unwrap();
    let stale = |options| {
        assert_eq!(to.apply_sync_file(&file, PASS, options).unwrap_err().code, "SYNC_LOCAL_CHANGED");
    };
    stale(Default::default());
    stale(all_remote(&preview));
    sender.add_manual_node(None, Some(manual_fixture("unreviewed"))).unwrap();
    sender.export_sync_file(&file, PASS, Default::default()).unwrap();
    stale(preview.apply_options());
    let current = to.preview_sync_file(&file, PASS).unwrap();
    to.lock().settings.theme = "light".into();
    stale(current.apply_options());
    let current = to.preview_sync_file(&file, PASS).unwrap();
    to.secrets.small.set(&key_url("local"), &Secret::new("https://local.invalid/after")).unwrap();
    stale(current.apply_options());
    assert_eq!(to.lock().parsed[MANUAL_SOURCE].len(), 1);
    assert!(!to.paths.config_dir.join("backups").exists());
}

#[test]
fn preview_rejects_unmaterializable_profile_count() {
    let dir = tmp("sync-limit");
    let (sender, _, _) = mk(&dir.join("sender"));
    let (to, _, _) = mk(&dir.join("receiver"));
    let file = dir.join("test.json");
    sender.save_profile("one more", None).unwrap();
    sender.export_sync_file(&file, PASS, Default::default()).unwrap();
    to.lock().settings.profiles = (0..MAX_PROFILES)
        .map(|i| Profile { id: format!("p{i}"), name: format!("profile {i}"), ..Default::default() })
        .collect();
    assert_eq!(to.preview_sync_file(&file, PASS).unwrap_err(), INVALID_PAYLOAD);
    assert!(!to.paths.config_dir.join("backups").exists());
}

#[test]
fn escaped_aggregate_size_is_checked_before_publication() {
    let dir = tmp("sync-size");
    let (a, _, _) = mk(&dir.join("a"));
    let (b, _, _) = mk(&dir.join("b"));
    // Individually below 4 MiB of raw input. Escaped JSON exceeds 8 MiB
    // after merging, even before the remaining metadata is added.
    let padding = "\\".repeat(MAX_PLAINTEXT_BYTES / 4);
    for (ctl, name) in [(&a, "first"), (&b, "second")] {
        let body = format!("proxies:\n - {{ name: {name}, type: trojan, server: test.invalid, port: 443, password: dummy }}\n# {padding}");
        ctl.import(&body, false, Some(name.into())).unwrap();
    }
    let path = dir.join("a.json");
    a.export_sync_file(&path, PASS, Default::default()).unwrap();
    let backup = dir.join("b.json");
    b.export_sync_file(&backup, PASS, Default::default()).unwrap();
    assert_eq!(b.preview_sync_file(&path, PASS).unwrap_err(), PAYLOAD_TOO_LARGE);
    assert_eq!(b.lock().settings.sources.len(), 1);
    assert!(!b.paths.config_dir.join("backups").exists());
    drop(b);
    let (reopened, _, _) = mk(&dir.join("b"));
    reopened.export_sync_file(&backup, PASS, Default::default()).unwrap();
}

const INLINE: &str = "proxies:
  - {name: shared, type: trojan, server: example.invalid, port: 443, password: dummy}
proxy-groups:
  - {name: provider, type: select, proxies: [shared]}
rules:
  - DOMAIN,site.invalid,provider
";

#[test]
fn inline_labels_are_scrubbed_before_preview_and_opted_out_serialization() {
    let mut payload = SyncPayload::default();
    // Simulate a payload from an older exporter that copied a credential
    // from an inline subscription into a display name.
    let (_, report) = ofvpn_core::subscription::parse_any(INLINE).unwrap();
    let ofvpn_core::node::NodeKind::Trojan { password: marker, .. } = &report.nodes[0].kind else { unreachable!() };
    payload.sources.push(SyncSource {
        sync_id: new_sync_id().unwrap(),
        name: marker.clone(),
        kind: "third".into(),
        origin: "inline".into(),
        format: "clash".into(),
        enabled: true,
        in_auto: false,
        body: Some(INLINE.into()),
        url: None,
        allow_insecure: false,
    });
    let preview = preview_merge(&SyncPayload::default(), &payload, None, false).unwrap();
    assert!(preview.skipped_unsafe.is_empty());
    assert!(preview.added[0].label.starts_with("Redacted"));
    payload.secrets_excluded = true;
    let text = zeroize::Zeroizing::new(serde_json::to_string(&payload).unwrap());
    assert!(!text.contains(marker));
}

#[test]
fn inline_clash_provider_binds_aliased_members_rules_and_profiles_across_reopen() {
    let dir = tmp("sync-clash");
    let (from, _, _) = mk(&dir.join("from"));
    from.import_with_options(INLINE, false, Some("paste".into()), true).unwrap();
    assert_eq!(from.lock().settings.routing.rules.len(), 1);
    from.save_profile("Work", None).unwrap();
    let path = dir.join("test.json");
    from.export_sync_file(&path, PASS, Default::default()).unwrap();
    let (to, _, _) = mk(&dir.join("to"));
    to.add_manual_node(None, Some(manual_fixture("shared"))).unwrap();
    let report = apply(&to, &path);
    assert!(!report.preview.missing_refs.iter().any(|r| r.kind == SyncKind::Rule));
    let verify = |to: &Ctl| {
        let g = to.lock();
        let s = &g.settings;
        assert_eq!(s.profiles.len(), 1);
        for r in [&s.routing, &s.profiles[0].routing] {
            assert_eq!(r.groups.len(), 1);
            let group = &r.groups[0];
            let owner = group.source_subscription.as_ref().unwrap();
            assert_eq!(group.members[0], g.parsed[owner][0].name);
            assert_ne!(group.members[0], "shared");
            assert_eq!(r.rules[0].action, RuleAction::Proxy);
            assert!(r.rules[0].group.as_deref() == Some(&group.id));
        }
        assert!(s.pending_sync_refs.is_empty());
    };
    verify(&to);
    drop(to);
    let (to, _, _) = mk(&dir.join("to"));
    verify(&to);
    let repeated = apply(&to, &path);
    assert!(repeated.preview.conflicts.is_empty() && repeated.preview.added.is_empty());
    verify(&to);
    // A pre-fix receiver may already have the same inline body but lack
    // its provider groups and have an unconditional rejection in their place.
    {
        let mut g = to.lock();
        g.settings.routing.groups.clear();
        g.settings.routing.rules[0].group = None;
        g.settings.routing.rules[0].action = RuleAction::Reject;
    }
    let preview = to.preview_sync_file(&path, PASS).unwrap();
    let chosen = to.preview_sync_file_with_options(&path, PASS, all_remote(&preview)).unwrap();
    to.apply_sync_file(&path, PASS, chosen.apply_options()).unwrap();
    verify(&to);
}

#[test]
fn unrelated_import_keeps_unavailable_local_strict_bindings_and_order() {
    let dir = tmp("sync-unrelated");
    let (from, _, _) = mk(&dir.join("from"));
    from.import(INLINE, false, Some("paste".into())).unwrap();
    let file = dir.join("file.json");
    from.export_sync_file(&file, PASS, Default::default()).unwrap();
    let (to, _, _) = mk(&dir.join("to"));
    to.lock().settings.routing = serde_json::from_value(json!({
        "groups":[{"id":"g","name":"fixed","type":"fallback","members":["offline"],"manualMember":"offline","failClosed":true}],
        "rules":[{"id":"rule","kind":"domain","value":"work.invalid","action":"proxy","group":"g"}],
        "ruleSets":[{"id":"ai","enabled":true,"action":"proxy","group":"g"}]
    })).unwrap();
    to.save_profile("local", None).unwrap();
    to.export_sync_file(dir.join("local.json"), PASS, Default::default()).unwrap();
    let before = to.lock().settings.clone();
    let report = apply(&to, &file);
    assert!(report.preview.unchanged.iter().any(|c| c.kind == SyncKind::Rule));
    assert!(!report.preview.missing_refs.iter().any(|c| c.kind == SyncKind::Rule));
    drop(to);
    let (to, _, _) = mk(&dir.join("to"));
    let g = to.lock();
    let s = &g.settings;
    assert!(s.routing.groups[0] == before.routing.groups[0]);
    assert!(s.routing.rules == before.routing.rules);
    assert!(s.routing.rule_sets == before.routing.rule_sets);
    assert!(s.profiles == before.profiles);
    assert!(s.pending_sync_refs.is_empty());
}

#[test]
fn preview_reports_unavailable_group_and_favorite_when_their_node_is_deleted() {
    let dir = tmp("sync-group-pending");
    let (ctl, _, _) = mk(&dir);
    ctl.add_manual_node(None, Some(manual_fixture("temporary"))).unwrap();
    {
        let mut g = ctl.lock();
        g.settings.favorite_nodes.push("temporary".into());
        g.settings.routing = serde_json::from_value(json!({
            "groups":[{"id":"g","name":"Work","type":"fallback","members":["temporary"]}],
            "rules":[{"id":"r","kind":"domain","value":"work.invalid","action":"proxy","group":"g"}]
        }))
        .unwrap();
    }
    let file = dir.join("test.json");
    ctl.export_sync_file(&file, PASS, Default::default()).unwrap();
    let previous = sync_payload(&file);
    let mut data = previous.clone();
    data.manual_nodes.clear();
    data.record_deletions(&previous, now_s(), 1, "test");
    write_payload(&file, &data);
    let preview = ctl.preview_sync_file(&file, PASS).unwrap();
    for kind in [SyncKind::Group, SyncKind::Favorite, SyncKind::Rule] {
        assert!(!preview.unchanged.iter().any(|v| v.kind == kind));
        assert!(preview.updated.iter().any(|v| v.kind == kind));
        assert!(preview.missing_refs.iter().any(|v| v.kind == kind));
    }
    let report = ctl.apply_sync_file(&file, PASS, preview.apply_options()).unwrap();
    assert!(report.preview == preview);
    let g = ctl.lock();
    assert!(g.settings.routing.groups.is_empty() && g.settings.favorite_nodes.is_empty());
    assert_eq!(g.settings.routing.rules[0].action, RuleAction::Reject);
    assert_eq!(g.settings.pending_sync_refs.routing.groups.len(), 1);
    assert_eq!(g.settings.pending_sync_refs.favorites.len(), 1);
}

#[test]
fn lost_provider_changes_preview_and_persists_fail_closed_rules() {
    let dir = tmp("sync-provider-lost");
    let (ctl, _, _) = mk(&dir);
    ctl.import_with_options(INLINE, false, Some("paste".into()), true).unwrap();
    ctl.save_profile("uses provider", None).unwrap();
    let file = dir.join("file.json");
    ctl.export_sync_file(&file, PASS, Default::default()).unwrap();
    let mut data = sync_payload(&file);
    data.sources[0].body = Some(INLINE.split_once("proxy-groups:").unwrap().0.to_owned());
    write_payload(&file, &data);
    let initial = ctl.preview_sync_file(&file, PASS).unwrap();
    let chosen = ctl.preview_sync_file_with_options(&file, PASS, all_remote(&initial)).unwrap();
    assert!(!chosen.unchanged.iter().any(|c| c.kind == SyncKind::Rule));
    assert!(chosen.updated.iter().any(|c| c.kind == SyncKind::Rule && c.label.contains("Reject")));
    assert!(chosen.missing_refs.iter().any(|c| c.kind == SyncKind::Rule));
    assert!(chosen.updated.iter().any(|c| c.kind == SyncKind::Profile));
    let report = ctl.apply_sync_file(&file, PASS, chosen.apply_options()).unwrap();
    assert!(report.preview == chosen);
    drop(ctl);
    let (ctl, _, _) = mk(&dir);
    let g = ctl.lock();
    assert_eq!(g.settings.profiles[0].routing.rules[0].action, RuleAction::Reject);
    assert_eq!(g.settings.routing.rules[0].action, RuleAction::Reject);
    assert!(g.settings.routing.rules[0].group.is_none());
    assert!(g.settings.pending_sync_refs.routing.rules[0].group.is_some());
}

#[test]
fn selecting_remote_cannot_replace_pinned_credentials_at_the_same_address() {
    let dir = tmp("sync-same-address");
    let (ctl, _, _) = mk(&dir);
    ctl.add_manual_node(None, Some(manual_fixture("pinned"))).unwrap();
    let file = dir.join("file.json");
    ctl.export_sync_file(&file, PASS, Default::default()).unwrap();
    let mut data = sync_payload(&file);
    let Some(ofvpn_core::node::NodeKind::Shadowsocks { password, .. }) = &mut data.manual_nodes[0].credentials else {
        unreachable!()
    };
    password.push('x');
    write_payload(&file, &data);
    ctl.lock().settings.ai_guard.pinned_node_id = Some("pinned".into());
    protected(&ctl, &file);
}

#[test]
fn stale_cache_removal_cannot_use_the_previous_approval() {
    let dir = tmp("sync-bound-cache");
    let (ctl, _, _) = mk(&dir);
    add_url(&ctl, "local", "https://example.invalid/sub");
    let file = dir.join("test.json");
    ctl.export_sync_file(&file, PASS, Default::default()).unwrap();
    let previous = sync_payload(&file);
    let mut deletion = SyncPayload::default();
    deletion.record_deletions(&previous, now_s(), 1, "test");
    write_payload(&file, &deletion);
    let preview = ctl.preview_sync_file(&file, PASS).unwrap();
    let body = key_body("local");
    ctl.secrets.big.set(&body, &Secret::new("refreshed")).unwrap();
    let err = ctl.apply_sync_file(&file, PASS, preview.apply_options()).unwrap_err();
    assert_eq!(err.code, "SYNC_LOCAL_CHANGED");
    assert!(ctl.secrets.big.get(&body).unwrap().is_some());
    assert!(!dir.join("cfg/backups").exists());
}

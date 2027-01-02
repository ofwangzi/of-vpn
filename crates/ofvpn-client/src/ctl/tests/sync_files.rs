use super::*;
use crate::sync::{crypto::*, *};
use ofvpn_core::{
    cage::{Cage, CageEgress},
    rules::{Routing, RuleAction},
};
use std::path::Path;

const PASS: &str = "test-sync-passphrase-1234";

fn add_url(ctl: &Ctl, id: &str, url: &str) {
    ctl.lock().settings.upsert_source(SourceMeta {
        id: id.into(),
        name: id.into(),
        kind: "third".into(),
        ..Default::default()
    });
    ctl.secrets.small.set(&key_url(id), &Secret::new(url)).unwrap();
}

fn sync_payload(path: &Path) -> SyncPayload {
    let env = SyncEnvelope::parse(&std::fs::read(path).unwrap()).unwrap();
    decrypt_envelope_with_passphrase(&env, PASS).unwrap()
}

fn all_remote(preview: &SyncMergePreview) -> SyncApplyOptions {
    SyncApplyOptions {
        preview_id: preview.preview_id.clone(),
        resolutions: preview.conflicts.iter().map(|c| (c.conflict_id.clone(), Resolution::UseRemote)).collect(),
    }
}

#[test]
fn encrypted_transfer_quarantines_http_and_only_stages_protection_templates() {
    let dir = tmp("sync-apply");
    let (from, _, _) = mk(&dir.join("from"));
    from.add_manual_node(None, Some(manual_fixture("Work"))).unwrap();
    add_url(&from, "https", "https://example.invalid/sub");
    add_url(&from, "http", "http://example.invalid/sub");
    from.secrets.big.set(&key_body("https"), &Secret::new("test-downloaded-cache")).unwrap();
    from.secrets.small.set(keys::UPLOAD_KEY, &Secret::new("test-upload-only")).unwrap();
    from.secrets.small.set(keys::ISP_PASSWORD, &Secret::new("test-isp-only")).unwrap();
    {
        let mut g = from.lock();
        let s = &mut g.settings;
        s.source_mut("https").unwrap().allow_insecure = true;
        s.allow_http_subscriptions = true;
        s.autostart = true;
        s.auto_connect_on_start = true;
        s.language = "en".into();
        s.ai_guard.enabled = true;
        s.ai_guard.block_telemetry = false;
        s.ai_guard.pinned_node_id = Some("Work".into());
        s.ai_guard.pinned_egress_ip = Some("192.0.2.10".into());
        s.cages.push(Cage {
            id: "sender".into(),
            enabled: true,
            preset: Some("custom".into()),
            egress: CageEgress::Node("Work".into()),
            pinned_ip: Some("192.0.2.10".parse().unwrap()),
            ..Default::default()
        });
        s.favorite_nodes.push("Work".into());
        s.routing=serde_json::from_value(json!({
            "groups":[{"id":"group","name":"fixed","type":"fallback","members":["Work"],"manualMember":"Work","failClosed":true}],
            "rules":[{"id":"rule","kind":"domain","value":"work.invalid","group":"group","action":"proxy"}],
            "ruleSets":[{"id":"ai","enabled":true,"action":"proxy","group":"group"}]
        })).unwrap();
    }
    from.save_profile("Needs HTTP", None).unwrap();
    from.lock().settings.source_mut("http").unwrap().enabled = false;
    from.save_profile("Portable", None).unwrap();
    let path = dir.join("transfer.json");
    from.export_sync_file(&path, PASS, Default::default()).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("example.invalid"));
    let portable = sync_payload(&path);
    let serialized = serde_json::to_string(&portable).unwrap();
    for value in
        ["test-downloaded-cache", "test-upload-only", "test-isp-only", "192.0.2.10", "allow_insecure", "traffic"]
    {
        assert!(!serialized.contains(value));
    }
    assert_eq!(portable.manual_nodes.len(), 1);
    assert!(portable.manual_nodes[0].credentials.is_some());
    let (to, _, svc) = mk(&dir.join("to"));
    {
        let mut g = to.lock();
        g.conn = "on".into();
        g.active = Some("local".into());
        g.settings.dns.hijack = true;
        g.settings.ai_guard.enabled = true;
        g.settings.ai_guard.block_telemetry = true;
        g.settings.ai_guard.pinned_node_id = Some("local".into());
        g.settings.ai_guard.pinned_egress_ip = Some("192.0.2.20".into());
        g.settings.cages.push(Cage { id: "local".into(), enabled: true, ..Default::default() });
        g.settings.cage_ports.insert("local".into(), 1234);
    }
    to.save_settings();
    let before = to.lock().settings.clone();
    let file = dir.join("to/cfg/settings.json");
    let disk = std::fs::read(&file).unwrap();
    let preview = to.preview_sync_file(&path, PASS).unwrap();
    assert_eq!(preview.skipped_unsafe.len(), 1);
    assert_eq!(preview.pending_templates.isolation.len(), 1);
    assert!(preview.pending_templates.ai_guard.is_some());
    assert_eq!(before, to.lock().settings);
    assert_eq!(disk, std::fs::read(&file).unwrap());
    assert!(!dir.join("to/cfg/backups").exists());
    let report = to.apply_sync_file(&path, PASS, preview.apply_options()).unwrap();
    assert!(report.routing_changed_while_connected);
    assert_eq!(report.preview, preview);
    let recovery = std::fs::read_to_string(&report.recovery_path).unwrap();
    assert!(backup::Backup::is_encrypted(&recovery));
    let recovered = backup::Backup::parse_with_passphrase(&recovery, Some(PASS)).unwrap();
    assert!(recovered.settings.sources.is_empty());
    assert!(recovered.settings.ai_guard.enabled);
    let g = to.lock();
    let s = &g.settings;
    assert_eq!(s.sources.len(), 2);
    assert!(s.sources.iter().all(|m| !m.allow_insecure));
    assert_eq!(s.favorite_nodes, ["Work"]);
    assert_eq!(s.routing.groups[0].manual_member.as_deref(), Some("Work"));
    assert!(s.routing.groups[0].fail_closed);
    assert_eq!(s.routing.rules[0].group.as_ref(), Some(&s.routing.groups[0].id));
    assert_eq!(s.routing.rule_sets[0].group, s.routing.rules[0].group);
    assert_eq!(s.pending_sync_refs.profiles[0].name, "Needs HTTP");
    assert_eq!(s.profiles[0].name, "Portable");
    assert_eq!(s.profiles[0].traffic, before.traffic);
    assert_eq!(s.profiles[0].dns, before.dns);
    assert_eq!(s.profiles[0].routing, s.routing);
    assert_eq!(s.pending_sync_templates, preview.pending_templates);
    assert_eq!(s.ai_guard, before.ai_guard);
    assert_eq!(s.cages[0].id, before.cages[0].id);
    assert_eq!(s.cages[0].egress, before.cages[0].egress);
    assert_eq!(s.cage_ports, before.cage_ports);
    assert_eq!(s.traffic, before.traffic);
    assert_eq!(s.dns, before.dns);
    assert_eq!(s.hotkeys, before.hotkeys);
    assert_eq!(s.language, before.language);
    assert_eq!(s.allow_http_subscriptions, before.allow_http_subscriptions);
    assert_eq!(s.autostart, before.autostart);
    assert_eq!(s.auto_connect_on_start, before.auto_connect_on_start);
    assert_eq!(g.conn, "on");
    assert_eq!(g.active.as_deref(), Some("local"));
    assert!(svc.started.lock().unwrap().is_empty());
    assert_eq!(svc.stops.load(Ordering::SeqCst), 0);
    let https = s.sources.iter().find(|s| s.name == "https").unwrap();
    assert_eq!(to.secrets.small.get(&key_url(&https.id)).unwrap().unwrap().expose(), "https://example.invalid/sub");
    assert!(to.secrets.big.get(&key_body(&https.id)).unwrap().is_none());
    assert!(to.secrets.small.get(keys::ISP_PASSWORD).unwrap().is_none());
    assert!(to.secrets.small.get(keys::UPLOAD_KEY).unwrap().is_none());
    let persisted = Settings::load(&file);
    assert_eq!(persisted.pending_sync_templates, s.pending_sync_templates);
    drop(g);
    assert_eq!(to.get_manual_node("Work").unwrap()["kind"], manual_fixture("Work")["kind"]);
}

#[test]
fn manual_identity_survives_edit_duplicate_reopen_and_credentials_opt_out() {
    let dir = tmp("sync-stable");
    let (ctl, _, _) = mk(&dir);
    ctl.add_manual_node(None, Some(manual_fixture("before"))).unwrap();
    let path = dir.join("export.json");
    ctl.export_sync_file(&path, PASS, Default::default()).unwrap();
    let first = sync_payload(&path);
    ctl.update_manual_node("before", manual_fixture("after")).unwrap();
    ctl.duplicate_manual_node("after").unwrap();
    ctl.export_sync_file(&path, PASS, SyncExportOptions { include_secrets: false, include_ui_prefs: true }).unwrap();
    let second = sync_payload(&path);
    assert_eq!(first.sources[0].sync_id, second.sources[0].sync_id);
    assert_eq!(first.manual_nodes[0].sync_id, second.manual_nodes[0].sync_id);
    assert_ne!(second.manual_nodes[0].sync_id, second.manual_nodes[1].sync_id);
    assert_eq!(second.manual_nodes[0].name, "after");
    assert!(second.manual_nodes.iter().all(|n| n.credentials.is_none()));
    assert!(second.ui_prefs.is_some());
    let (reopened, _, _) = mk(&dir);
    assert_eq!(reopened.lock().settings.sources[0].sync_id.as_ref(), Some(&first.sources[0].sync_id));
    let records =
        crate::manual::decode_records(reopened.secrets.big.get(&key_body("manual")).unwrap().unwrap().expose())
            .unwrap();
    assert_eq!(records[0].sync_id.as_ref(), Some(&first.manual_nodes[0].sync_id));
    assert_eq!(records[1].sync_id.as_ref(), Some(&second.manual_nodes[1].sync_id));
}

#[test]
fn failed_secret_flush_settings_replace_and_recovery_leave_everything_unchanged() {
    let dir = tmp("sync-rollback");
    let (from, _, _) = mk(&dir.join("from"));
    from.add_manual_node(None, Some(manual_fixture("second"))).unwrap();
    add_url(&from, "incoming", "https://example.invalid/sub");
    let path = dir.join("test.json");
    from.export_sync_file(&path, PASS, Default::default()).unwrap();
    let (mut to, _, _) = mk(&dir.join("to"));
    let (small, big) = (FaultStore::default(), FaultStore::default());
    to.secrets = Arc::new(Secrets { small: Box::new(small.clone()), big: Box::new(big.clone()) });
    to.add_manual_node(None, Some(manual_fixture("first"))).unwrap();
    let settings = to.lock().settings.clone();
    let old_small = small.0.lock().unwrap().values.clone();
    let old_big = big.0.lock().unwrap().values.clone();
    let file = dir.join("to/cfg/settings.json");
    let disk = std::fs::read(&file).unwrap();
    let unchanged = || {
        assert!(small.0.lock().unwrap().values == old_small);
        assert!(big.0.lock().unwrap().values == old_big);
        let g = to.lock();
        assert_eq!(g.settings, settings);
        assert_eq!(g.parsed["manual"].len(), 1);
        assert_eq!(g.parsed["manual"][0].name, "first");
    };
    let preview = to.preview_sync_file(&path, PASS).unwrap();
    let apply = || to.apply_sync_file(&path, PASS, preview.apply_options());
    assert_eq!(to.apply_sync_file(&path, "test-wrong-passphrase", Default::default()).unwrap_err(), WRONG_PASSPHRASE);
    let backups = dir.join("to/cfg/backups");
    assert!(!backups.exists());
    std::fs::write(&backups, b"test-block-write").unwrap();
    assert_eq!(apply().unwrap_err().code, "SYNC_STORAGE_ERROR");
    unchanged();
    assert_eq!(small.0.lock().unwrap().writes, 0);
    std::fs::remove_file(&backups).unwrap();
    {
        let mut data = big.0.lock().unwrap();
        data.fail_write = data.writes + 1;
    }
    assert_eq!(apply().unwrap_err().code, "SYNC_STORAGE_ERROR");
    assert!(small.0.lock().unwrap().writes >= 2);
    assert_eq!(std::fs::read(&file).unwrap(), disk);
    unchanged();
    let recovery = std::fs::read_dir(&backups).unwrap().next().unwrap().unwrap().path();
    let doc = backup::Backup::parse_with_passphrase(&std::fs::read_to_string(recovery).unwrap(), Some(PASS)).unwrap();
    assert_eq!(doc.secrets.bodies["manual"], old_big[&key_body("manual")].expose());
    // Force the final atomic settings rename to fail, after both stores wrote.
    std::fs::rename(&file, file.with_extension("original")).unwrap();
    std::fs::create_dir(&file).unwrap();
    assert_eq!(apply().unwrap_err().code, "SYNC_STORAGE_ERROR");
    unchanged();
    assert_eq!(std::fs::read(file.with_extension("original")).unwrap(), disk);
}

#[test]
fn missing_strict_pin_and_group_stay_pending_and_compile_as_reject() {
    let dir = tmp("sync-fail-closed");
    let (from, _, _) = mk(&dir.join("from"));
    add_url(&from, "sub", "http://example.invalid/sub");
    let mut endpoint: Node = serde_json::from_value(manual_fixture("Work")).unwrap();
    endpoint.source = "sub".into();
    {
        let mut g = from.lock();
        g.parsed.insert("sub".into(), vec![endpoint]);
        g.settings.favorite_nodes.push("Work".into());
        g.settings.routing=serde_json::from_value::<Routing>(json!({
            "groups":[{"id":"strict","name":"strict","type":"fallback","members":["Work"],"manualMember":"Work","failClosed":true}],
            "rules":[{"id":"a","kind":"domain","value":"strict.invalid","action":"proxy","group":"strict"},
                {"id":"b","kind":"processPath","value":r"C:\test.exe","action":"direct"}],
            "ruleSets":[{"id":"ai","enabled":true,"action":"proxy","group":"strict"}]
        })).unwrap();
    }
    from.save_profile("requires Work", None).unwrap();
    let path = dir.join("file.json");
    from.export_sync_file(&path, PASS, Default::default()).unwrap();
    let (to, _, _) = mk(&dir.join("to"));
    to.lock().settings.allow_http_subscriptions = true;
    // Same tag and endpoint in a different source must not satisfy the pin.
    to.add_manual_node(None, Some(manual_fixture("Work"))).unwrap();
    let preview = to.preview_sync_file(&path, PASS).unwrap();
    let report = to.apply_sync_file(&path, PASS, preview.apply_options()).unwrap();
    assert!(!report.routing_changed_while_connected);
    assert!(report.preview.skipped_unsafe.is_empty());
    assert!(report.preview.missing_refs.iter().any(|r| r.kind == SyncKind::Group));
    let settings = Settings::load(&dir.join("to/cfg/settings.json"));
    assert!(settings.allow_http_subscriptions);
    assert!(settings.favorite_nodes.is_empty());
    assert_eq!(settings.pending_sync_refs.favorites.len(), 1);
    assert_eq!(settings.pending_sync_refs.profiles.len(), 1);
    assert_eq!(settings.pending_sync_refs.routing.rules.len(), 2);
    assert!(settings.pending_sync_refs.routing.groups[0].fail_closed);
    assert!(settings.pending_sync_refs.routing.groups[0].manual_member.is_some());
    assert_eq!(settings.routing.rules.len(), 1);
    assert_eq!(settings.routing.rules[0].action, RuleAction::Reject);
    assert_eq!(settings.routing.rule_sets[0].action, RuleAction::Reject);
    assert!(settings.routing.groups.is_empty());
}

#[test]
fn explicitly_choosing_remote_cannot_replace_a_protected_endpoint() {
    let dir = tmp("sync-guard-pin");
    let (from, _, _) = mk(&dir.join("from"));
    let mut changed = manual_fixture("exit");
    changed["server"] = "192.0.2.11".into();
    from.add_manual_node(None, Some(changed)).unwrap();
    let path = dir.join("file.json");
    from.export_sync_file(&path, PASS, Default::default()).unwrap();
    let (to, _, _) = mk(&dir.join("to"));
    to.add_manual_node(None, Some(manual_fixture("exit"))).unwrap();
    {
        let mut g = to.lock();
        g.settings.ai_guard.enabled = true;
        g.settings.ai_guard.pinned_node_id = Some("exit".into());
    }
    let preview = to.preview_sync_file(&path, PASS).unwrap();
    assert!(preview.conflicts.iter().any(|c| c.kind == SyncKind::ManualNode));
    let before = to.lock().settings.clone();
    assert_eq!(to.apply_sync_file(&path, PASS, all_remote(&preview)).unwrap_err(), PROTECTED_REFERENCE);
    assert_eq!(before, to.lock().settings);
    assert_eq!(to.get_manual_node("exit").unwrap()["server"], "192.0.2.4");
}

#[test]
fn remote_choices_preserve_existing_cache_and_import_inline_nodes_idempotently() {
    let dir = tmp("sync-repeated");
    let (from, _, _) = mk(&dir.join("from"));
    let (to, _, _) = mk(&dir.join("to"));
    add_url(&from, "sender", "https://EXAMPLE.invalid:443/sub#test");
    add_url(&to, "receiver", "https://example.invalid/sub");
    to.secrets.big.set(&key_body("receiver"), &Secret::new("test-preserved-cache")).unwrap();
    let inline = "proxies:\n - {name: Tokyo, type: trojan, server: example.invalid, port: 443, password: test-only}";
    from.import(inline, false, Some("Pasted".into())).unwrap();
    {
        let mut g = from.lock();
        g.settings.theme = "light".into();
        g.settings.favorite_nodes.push("Tokyo".into());
    }
    to.lock().settings.theme = "dark".into();
    let path = dir.join("file.json");
    from.export_sync_file(&path, PASS, SyncExportOptions { include_ui_prefs: true, ..Default::default() }).unwrap();
    let preview = to.preview_sync_file(&path, PASS).unwrap();
    assert!(preview.conflicts.iter().any(|c| c.kind == SyncKind::Source));
    assert!(preview.conflicts.iter().any(|c| c.kind == SyncKind::UiPrefs));
    let chosen = to.preview_sync_file_with_options(&path, PASS, all_remote(&preview)).unwrap();
    let report = to.apply_sync_file(&path, PASS, chosen.apply_options()).unwrap();
    assert!(!report.routing_changed_while_connected);
    let after = to.lock().settings.clone();
    assert_eq!(after.theme, "light");
    assert_eq!(after.sources.len(), 2);
    assert_eq!(after.source("receiver").unwrap().name, "sender");
    assert_eq!(to.secrets.small.get(&key_url("receiver")).unwrap().unwrap().expose(), "https://example.invalid/sub");
    assert_eq!(to.secrets.big.get(&key_body("receiver")).unwrap().unwrap().expose(), "test-preserved-cache");
    let pasted = after.sources.iter().find(|m| m.origin == "inline").unwrap();
    assert_eq!(to.secrets.big.get(&key_body(&pasted.id)).unwrap().unwrap().expose(), inline);
    assert_eq!(after.favorite_nodes, ["Tokyo"]);
    assert_eq!(to.lock().parsed[&pasted.id][0].name, "Tokyo");
    let again = to.preview_sync_file(&path, PASS).unwrap();
    let repeated = to.apply_sync_file(&path, PASS, again.apply_options()).unwrap();
    assert!(repeated.preview.added.is_empty() && repeated.preview.conflicts.is_empty());
    assert_eq!(after, to.lock().settings);
}

#[test]
fn mass_delete_requires_explicit_choice_and_restorable_local_copy() {
    let dir = tmp("sync-mass-delete");
    let (ctl, _, _) = mk(&dir);
    for i in 0..5 {
        add_url(&ctl, &format!("s{i}"), &format!("https://example.invalid/{i}"));
    }
    let mut deletion = SyncPayload::default();
    {
        let mut g = ctl.lock();
        ensure_sync_ids(&mut g.settings, &mut []).unwrap();
        for source in &g.settings.sources {
            deletion.tombstones.push(SyncTombstone {
                kind: SyncKind::Source,
                sync_id: source.sync_id.clone().unwrap(),
                deleted_at: now_s(),
                deleted_revision: 1,
                deleted_by_device: "test-device".into(),
            });
        }
    }
    let state = SyncLocalState::new().unwrap();
    let key = create_vault_key().unwrap();
    let wrapped = wrap_vault_key(&key, PASS, &state.vault_id, 1).unwrap();
    let env = encrypt_envelope(&deletion, &key, wrapped, &state).unwrap();
    let path = dir.join("delete.json");
    std::fs::write(&path, env.to_bytes().unwrap()).unwrap();
    let p = ctl.preview_sync_file(&path, PASS).unwrap();
    assert_eq!(p.deleted.len(), 5);
    assert!(p.mass_delete_warning);
    assert_eq!(ctl.apply_sync_file(&path, PASS, p.apply_options()).unwrap_err().code, "SYNC_CONFIRM_MASS_DELETE");
    assert_eq!(ctl.lock().settings.sources.len(), 5);
    let mut options = p.apply_options();
    options.resolutions.insert("mass_delete".into(), Resolution::UseRemote);
    let result = ctl.apply_sync_file(&path, PASS, options).unwrap();
    assert!(ctl.lock().settings.sources.is_empty());
    assert!(ctl.secrets.small.get(&key_url("s0")).unwrap().is_none());
    let recovery = std::fs::read_to_string(result.recovery_path).unwrap();
    let doc = backup::Backup::parse_with_passphrase(&recovery, Some(PASS)).unwrap();
    assert_eq!(doc.secrets.urls.len(), 5);
    assert_eq!(doc.settings.sources.len(), 5);
}

#[test]
fn sync_rejects_plaintext_old_backup_oversized_files_and_overwrite_of_settings() {
    let dir = tmp("sync-invalid");
    let (ctl, _, _) = mk(&dir);
    ctl.save_settings();
    let settings = dir.join("cfg/settings.json");
    let before = std::fs::read(&settings).unwrap();
    assert_eq!(ctl.export_sync_file(&settings, PASS, Default::default()).unwrap_err().code, "SYNC_STORAGE_ERROR");
    assert_eq!(before, std::fs::read(&settings).unwrap());
    let path = dir.join("file.json");
    let backup = backup::Backup::new(Settings::default(), Default::default());
    std::fs::write(&path, backup.to_json()).unwrap();
    assert_eq!(ctl.preview_sync_file(&path, PASS).unwrap_err(), CORRUPT_ENVELOPE);
    std::fs::write(&path, serde_json::to_vec(&SyncPayload::default()).unwrap()).unwrap();
    assert_eq!(ctl.apply_sync_file(&path, PASS, Default::default()).unwrap_err(), CORRUPT_ENVELOPE);
    let file = std::fs::File::create(&path).unwrap();
    file.set_len(MAX_ENVELOPE_BYTES as u64 + 1).unwrap();
    assert_eq!(ctl.preview_sync_file(&path, PASS).unwrap_err(), PAYLOAD_TOO_LARGE);
    assert_eq!(before, std::fs::read(&settings).unwrap());
}

mod regressions;

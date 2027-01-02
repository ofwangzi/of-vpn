use super::*;
use crate::{
    manual::MANUAL_SOURCE,
    settings::{Profile, MAX_PROFILES},
};

fn write_payload(path: &Path, data: &SyncPayload) {
    write_with_pass(path, data, PASS);
}

fn write_with_pass(path: &Path, data: &SyncPayload, pass: &str) {
    let state = SyncLocalState::new().unwrap();
    let key = create_vault_key().unwrap();
    let wrapped = wrap_vault_key(&key, pass, &state.vault_id, 1).unwrap();
    let bytes = encrypt_envelope(data, &key, wrapped, &state).unwrap().to_bytes().unwrap();
    std::fs::write(path, bytes).unwrap();
}

fn apply(ctl: &Ctl, path: &Path) -> SyncApplyReport {
    let preview = ctl.preview_sync_file(path, PASS).unwrap();
    ctl.apply_sync_file(path, PASS, preview.apply_options()).unwrap()
}

fn protected(ctl: &Ctl, path: &Path) {
    check_protected(ctl, path, PASS);
}

fn check_protected(ctl: &Ctl, path: &Path, pass: &str) {
    let before = ctl.lock().settings.clone();
    let initial = ctl.preview_sync_file(path, pass).unwrap();
    let options = all_remote(&initial);
    assert!(!options.resolutions.is_empty());
    assert!(matches!(ctl.preview_sync_file_with_options(path, pass, options.clone()), Err(PROTECTED_REFERENCE)));
    assert!(matches!(ctl.apply_sync_file(path, pass, options), Err(PROTECTED_REFERENCE)));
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

struct Transfer {
    path: PathBuf,
    pass: zeroize::Zeroizing<String>,
}

impl Transfer {
    fn new(dir: &Path) -> Self {
        Self { path: dir.join("transfer"), pass: zeroize::Zeroizing::new(new_sync_id().unwrap()) }
    }

    fn export(&self, ctl: &Ctl, include_secrets: bool) {
        let options = SyncExportOptions { include_secrets, ..Default::default() };
        ctl.export_sync_file(&self.path, &self.pass, options).unwrap();
    }

    fn payload(&self) -> SyncPayload {
        let envelope = SyncEnvelope::parse(&std::fs::read(&self.path).unwrap()).unwrap();
        decrypt_envelope_with_passphrase(&envelope, &self.pass).unwrap()
    }

    fn preview(&self, ctl: &Ctl) -> SyncMergePreview {
        ctl.preview_sync_file(&self.path, &self.pass).unwrap()
    }

    fn apply(&self, ctl: &Ctl, preview: &SyncMergePreview) {
        let report = ctl.apply_sync_file(&self.path, &self.pass, preview.apply_options()).unwrap();
        assert!(report.preview == *preview);
    }

    fn accept_rename(&self, ctl: &Ctl) {
        let initial = self.preview(ctl);
        assert!(initial.conflicts.iter().any(|c| c.kind == SyncKind::ManualNode));
        let approved = ctl.preview_sync_file_with_options(&self.path, &self.pass, all_remote(&initial)).unwrap();
        assert!(approved.missing_refs.is_empty());
        self.apply(ctl, &approved);
    }
}

fn add_node(ctl: &Ctl, name: &str) {
    let mut node = optimized_node();
    node["name"] = json!(name);
    ctl.add_manual_node(None, Some(node)).unwrap();
}

fn ordinary_routing(names: &[&str]) -> Routing {
    serde_json::from_value(json!({
        "groups":[{"id":"route","name":"Route","type":"fallback","members":names,"manualMember":names[0]}],
        "rules":[{"id":"site","kind":"domain","value":"site.invalid","action":"proxy","group":"route"}]
    }))
    .unwrap()
}

#[test]
fn distinct_redacted_manual_labels_export_in_both_modes() {
    let dir = tmp("sync-redacted-modes");
    let (ctl, _, _) = mk(&dir);
    let file = Transfer::new(&dir);
    add_node(&ctl, "// North");
    let marker = zeroize::Zeroizing::new(new_sync_id().unwrap());
    let link = format!("trojan://{0}@edge.invalid:443#{0}", marker.as_str());
    ctl.add_manual_node(Some(link), None).unwrap();
    file.export(&ctl, true);
    let full = file.payload();
    assert_eq!(full.manual_nodes.len(), 2);
    assert!(full.manual_nodes[0].name != full.manual_nodes[1].name);
    assert!(full.manual_nodes.iter().all(|n| n.credentials.is_some() && !n.name.contains("//")));
    assert!(full.manual_nodes.iter().all(|n| !n.name.contains(marker.as_str())));
    file.export(&ctl, false);
    let excluded = file.payload();
    assert!(excluded.secrets_excluded);
    assert_eq!(excluded.manual_nodes.len(), 2);
    for (a, b) in full.manual_nodes.iter().zip(&excluded.manual_nodes) {
        assert!(a.sync_id == b.sync_id && a.name == b.name && b.credentials.is_none());
    }
    let mut merged = merge(&excluded, &full, None, false, &Default::default()).unwrap().payload;
    assert!(merged.manual_nodes.iter().all(|n| n.credentials.is_none()));
    merged.manual_nodes = full.manual_nodes;
    let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&merged).unwrap());
    assert!(!bytes.windows(marker.len()).any(|w| w == marker.as_bytes()));
    let published: SyncPayload = serde_json::from_slice(&bytes).unwrap();
    assert!(published.manual_nodes == excluded.manual_nodes);
    let mut duplicate = published;
    duplicate.manual_nodes[1].sync_id = duplicate.manual_nodes[0].sync_id.clone();
    assert!(matches!(duplicate.validate(), Err(INVALID_PAYLOAD)));
}

fn short_marker() -> zeroize::Zeroizing<String> {
    zeroize::Zeroizing::new(format!("Q{}", &new_sync_id().unwrap()[..2]))
}

fn generated_link(marker: &str, name: &str) -> String {
    format!("trojan://{marker}@example.invalid:443#{name}")
}

#[test]
fn redacted_subscription_favorites_keep_distinct_bindings_in_both_modes() {
    let dir = tmp("sync-subscription-labels");
    let (sender, _, _) = mk(&dir.join("sender"));
    let file = Transfer::new(&dir);
    let marker = short_marker();
    let first = format!("North-{}", marker.as_str());
    let second = format!("South-{}", marker.as_str());
    let links = [generated_link(&marker, &first), generated_link(&marker, &second)].join("\n");
    sender.import(&links, false, None).unwrap();
    {
        let mut g = sender.lock();
        g.settings.favorite_nodes = vec![second.clone(), first.clone()];
        g.settings.selected = Some(first.clone());
        g.settings.routing = ordinary_routing(&[&second, &first]);
        g.settings.ai_guard.pinned_node_id = Some(second.clone());
    }
    sender.save_profile("Both", None).unwrap();
    let mut references = Vec::new();
    for include in [false, true] {
        file.export(&sender, include);
        let mut data = file.payload();
        data.validate().unwrap();
        assert_eq!(data.favorites.len(), 2);
        assert!(data.favorites[0] != data.favorites[1]);
        assert!(data.favorites.iter().all(|n| n.manual_sync_id.is_none() && !n.name.contains(marker.as_str())));
        if include {
            assert!(data.favorites == references);
            let preview = preview_merge(&SyncPayload::default(), &data, None, false).unwrap();
            assert!(preview.missing_refs.is_empty());
            // An older producer may leave these labels visible. The receiver
            // must assign the same identities before validating the merge.
            // The provider can also reorder its rows between snapshots.
            // Restore the original references against the reversed source.
            let mut incoming = data.clone();
            incoming.sources[0].body = Some(links.lines().rev().collect::<Vec<_>>().join("\n"));
            write_with_pass(&file.path, &incoming, &file.pass);
            incoming.favorites[0].name.clone_from(&second);
            incoming.favorites[1].name.clone_from(&first);
            let merged = merge(&SyncPayload::default(), &incoming, None, false, &Default::default()).unwrap();
            assert!(merged.payload.favorites == references);
            assert!(merged.preview.missing_refs.is_empty());
        } else {
            assert!(!serde_json::to_string(&data).unwrap().contains(marker.as_str()));
            references.clone_from(&data.favorites);
        }
        assert!(data.profiles[0].selected.as_ref() == Some(&data.favorites[1]));
        for table in [&data.routing, &data.profiles[0].routing] {
            assert!(table.groups[0].members == data.favorites);
            assert!(table.groups[0].manual_member.as_ref() == Some(&data.favorites[0]));
        }
        assert!(
            data.pending_templates.ai_guard.as_ref().unwrap().egress
                == Some(EgressIntent::Node(data.favorites[0].clone()))
        );
        data.favorites[1] = data.favorites[0].clone();
        assert!(matches!(data.validate(), Err(INVALID_PAYLOAD)));
    }

    let receiver = dir.join("receiver");
    let (to, _, _) = mk(&receiver);
    add_node(&to, &first); // Force a receiver-specific alias for the first subscription node.
    let preview = file.preview(&to);
    assert!(preview.missing_refs.is_empty());
    assert!(!serde_json::to_string(&preview).unwrap().contains(marker.as_str()));
    file.apply(&to, &preview);
    drop(to);
    let (to, _, _) = mk(&receiver);
    {
        let g = to.lock();
        let source = g.settings.sources.iter().find(|s| s.id != MANUAL_SOURCE).unwrap();
        let alias = &source.tag_aliases[&first];
        assert!(alias != &first);
        assert!(g.settings.favorite_nodes == [second.clone(), alias.clone()]);
        assert!(g.settings.profiles[0].selected.as_ref() == Some(alias));
        check_route(&g.settings.routing, &[&second, alias]);
        check_route(&g.settings.profiles[0].routing, &[&second, alias]);
        assert!(g.settings.pending_sync_refs.is_empty());
    }
    file.export(&to, false);
    assert!(file.payload().favorites == references);
}

#[test]
fn receiver_masking_preserves_bodyless_favorites() {
    let dir = tmp("sync-bodyless-favorites");
    let (sender, _, _) = mk(&dir.join("from"));
    let (uncached, _, _) = mk(&dir.join("uncached"));
    let file = Transfer::new(&dir);
    let marker = short_marker();
    let names = [format!("Z-{}", marker.as_str()), format!("B-{}", marker.as_str())];
    let links = ["A", &names[0], &names[1]].map(|name| generated_link(&new_sync_id().unwrap(), name)).join("\n");
    let (_, report) = ofvpn_core::subscription::parse_any(&links).unwrap();
    let url = format!("https://example.invalid/{}", new_sync_id().unwrap());
    add_url(&sender, "feed", &url);
    {
        let mut g = sender.lock();
        g.parsed.insert("feed".into(), report.nodes.clone());
        g.settings.favorite_nodes = names.to_vec();
        g.settings.routing = ordinary_routing(&[&names[0], &names[1]]);
    }
    uncached.add_manual_node(Some(generated_link(&marker, "Local")), None).unwrap();
    file.export(&sender, true);
    // A cold receiver must keep both references pending without exposing either name.
    let cold = file.preview(&uncached);
    assert_eq!(cold.missing_refs.iter().filter(|c| c.kind == SyncKind::Favorite).count(), 2);
    assert!(!serde_json::to_string(&cold).unwrap().contains(marker.as_str()));
    file.apply(&uncached, &cold);
    {
        let g = uncached.lock();
        let pending = &g.settings.pending_sync_refs;
        assert!(pending.favorites.len() == 2 && pending.favorites[0] != pending.favorites[1]);
        assert!(pending.routing.groups[0].members == pending.favorites);
        assert!(!serde_json::to_string(pending).unwrap().contains(marker.as_str()));
    }

    // The warm receiver has a different ID and order, and an unfavorited
    // row sorts first. Ranking just the favorites would select the wrong row.
    let (to, _, _) = mk(&dir.join("to"));
    to.add_manual_node(Some(generated_link(&marker, "Local")), None).unwrap();
    add_url(&to, "feed", &url);
    to.lock().parsed.insert("feed".into(), report.nodes.into_iter().rev().collect());
    for include in [true, false] {
        file.export(&sender, include);
        let preview = file.preview(&to);
        assert!(preview.missing_refs.is_empty() && preview.conflicts.is_empty());
        assert!(!serde_json::to_string(&preview).unwrap().contains(marker.as_str()));
        file.apply(&to, &preview);
        let g = to.lock();
        assert!(g.settings.favorite_nodes == names);
        check_route(&g.settings.routing, &[&names[0], &names[1]]);
        assert!(g.settings.pending_sync_refs.is_empty());
    }
}

fn same_endpoint_rows(marker: &str) -> Vec<Node> {
    let second = format!("second-{marker}");
    let links = ["Redacted [node 1]", &second].map(|name| generated_link(&new_sync_id().unwrap(), name)).join("\n");
    ofvpn_core::subscription::parse_any(&links).unwrap().1.nodes
}

fn masked_cache_row() -> Node {
    let marker = short_marker();
    let name = format!("cached-{}", marker.as_str());
    ofvpn_core::subscription::parse_link(&generated_link(&marker, &name)).unwrap()
}

fn masked_url_favorite() -> (SyncPayload, SyncPayload) {
    let row = masked_cache_row();
    let mut settings = Settings::default();
    settings.upsert_source(SourceMeta { id: "feed".into(), kind: "third".into(), ..Default::default() });
    settings.favorite_nodes = vec![row.name.clone()];
    ensure_sync_ids(&mut settings, &mut []).unwrap();
    let local = project_payload(
        &settings,
        &BTreeMap::from([("feed".into(), vec![row])]),
        &[],
        Default::default(),
        |_| Ok(Some("https://example.org/feed".into())),
        |_| unreachable!(),
    )
    .unwrap();
    assert!(local.favorites[0].name != settings.favorite_nodes[0]);
    assert!(local.local_nodes == local.favorites);
    let wire = serde_json::from_slice(&serde_json::to_vec(&local).unwrap()).unwrap();
    (local, wire)
}

#[test]
fn unchanged_masked_url_favorite_survives_two_and_three_way_merge() {
    let (local, remote) = masked_url_favorite();
    for base in [None, Some(&remote)] {
        let preview = preview_merge(&local, &remote, base, false).unwrap();
        let merged = merge(&local, &remote, base, false, &Default::default()).unwrap();
        assert!(merged.preview == preview);
        assert!(merged.payload.favorites == local.favorites);
        assert!(preview.missing_refs.is_empty() && preview.added.is_empty() && preview.deleted.is_empty());
        assert_eq!(preview.unchanged.iter().filter(|c| c.kind == SyncKind::Favorite).count(), 1);
    }
}

#[test]
fn locally_deleted_masked_url_favorite_stays_deleted() {
    let (mut local, remote) = masked_url_favorite();
    local.favorites.clear();
    // Before publication the omission is recorded only by the common base.
    let unpublished = merge(&local, &remote, Some(&remote), false, &Default::default()).unwrap();
    assert!(unpublished.payload.favorites.is_empty() && unpublished.preview.missing_refs.is_empty());

    local.record_deletions(&remote, now_s(), 2, "receiver");
    for base in [None, Some(&remote)] {
        let merged = merge(&local, &remote, base, false, &Default::default()).unwrap();
        assert!(merged.payload.favorites.is_empty());
        assert!(merged.payload.tombstones == local.tombstones);
        assert!(merged.preview.added.is_empty() && merged.preview.missing_refs.is_empty());
    }
}

#[test]
fn unchanged_masked_url_favorite_does_not_queue_a_duplicate_on_file_apply() {
    let dir = tmp("masked-url-favorite");
    let (to, _, _) = mk(&dir);
    let file = Transfer::new(&dir);
    let row = masked_cache_row();
    add_url(&to, "feed", "https://example.org/feed");
    to.lock().settings.favorite_nodes = vec![row.name.clone()];
    to.lock().parsed.insert("feed".into(), vec![row.clone()]);
    file.export(&to, true);
    let preview = file.preview(&to);
    assert!(preview.missing_refs.is_empty());
    file.apply(&to, &preview);
    let g = to.lock();
    assert!(g.settings.favorite_nodes == [row.name]);
    assert!(g.settings.pending_sync_refs.favorites.is_empty());
}

#[test]
fn partial_cache_does_not_merge_a_missing_favorite_with_an_already_masked_row() {
    let dir = tmp("partial-same-source");
    let (to, _, _) = mk(&dir);
    let file = Transfer::new(&dir);
    let marker = short_marker();
    let rows = same_endpoint_rows(&marker);
    add_url(&to, "provider", "https://example.com/sub");
    to.lock().parsed.insert("provider".into(), rows.clone());
    to.lock().settings.favorite_nodes = vec![rows[0].name.clone()];
    file.export(&to, true);

    // Reimport on the same device, so even the source IDs match. B has
    // taken A's rank and is already masked before the transfer starts.
    to.add_manual_node(Some(generated_link(&marker, "local")), None).unwrap();
    to.lock().parsed.get_mut("provider").unwrap().remove(0);
    to.lock().settings.favorite_nodes = vec![rows[1].name.clone()];
    let preview = file.preview(&to);
    assert_eq!(preview.missing_refs.iter().filter(|c| c.kind == SyncKind::Favorite).count(), 1);
    file.apply(&to, &preview);
    let g = to.lock();
    assert!(g.settings.favorite_nodes == [rows[1].name.clone()]);
    assert_eq!(g.settings.pending_sync_refs.favorites.len(), 1);
    assert!(!serde_json::to_string(&g.settings.pending_sync_refs).unwrap().contains(marker.as_str()));
}

fn cache_favorites(missing: usize, mask_first: bool) -> (SyncPayload, SyncPayload, SyncPayload) {
    let marker = short_marker();
    let mut rows = same_endpoint_rows(&marker);
    if mask_first {
        // Both A and B can be genuine masks, even without a literal collision.
        let first = new_sync_id().unwrap();
        rows[0] = ofvpn_core::subscription::parse_link(&generated_link(&first, &format!("A-{first}"))).unwrap();
    }
    assert!(rows[0].name < rows[1].name);
    let mut settings = Settings::default();
    settings.upsert_source(SourceMeta { id: "provider".into(), kind: "third".into(), ..Default::default() });
    let mut records = Vec::new();
    ensure_sync_ids(&mut settings, &mut records).unwrap();
    let project = |s: &Settings, cached: &[Node], records: &[crate::manual::ManualRecord]| {
        project_payload(
            s,
            &BTreeMap::from([("provider".into(), cached.to_vec())]),
            records,
            Default::default(),
            |_| Ok(Some("https://example.com/sub".into())),
            |_| unreachable!(),
        )
        .unwrap()
    };
    let wire = |s: &Settings| -> SyncPayload {
        serde_json::from_slice(&serde_json::to_vec(&project(s, &rows, &[])).unwrap()).unwrap()
    };
    settings.favorite_nodes = vec![rows[0].name.clone()];
    let a = wire(&settings);
    assert_eq!(a.favorites[0].name != rows[0].name, mask_first);
    settings.favorite_nodes.push(rows[1].name.clone());
    let both = wire(&settings);

    settings.upsert_source(SourceMeta { id: MANUAL_SOURCE.into(), kind: "third".into(), ..Default::default() });
    let node = ofvpn_core::subscription::parse_link(&generated_link(&marker, "local")).unwrap();
    records.push(crate::manual::ManualRecord { sync_id: None, node });
    ensure_sync_ids(&mut settings, &mut records).unwrap();
    settings.favorite_nodes = vec![rows[1].name.clone()];
    let local = project(&settings, &rows[missing..], &records);
    assert!(local.favorites[0].name != rows[1].name && both.favorites[1].name == rows[1].name);
    (local, a, both)
}

#[test]
fn partial_cache_keeps_distinct_favorites_at_the_same_rank() {
    for (missing, mask_first) in [(0, false), (1, false), (1, true)] {
        let (local, a, _) = cache_favorites(missing, mask_first);
        let mut empty = a.clone();
        empty.favorites.clear();
        for base in [None, Some(&empty)] {
            let preview = preview_merge(&local, &a, base, false).unwrap();
            let merged = merge(&local, &a, base, false, &Default::default()).unwrap();
            assert!(merged.preview == preview);
            assert_eq!(merged.payload.favorites.len(), 2);
            assert!(merged.payload.favorites.contains(&local.favorites[0]));
            assert_eq!(preview.missing_refs.iter().filter(|c| c.kind == SyncKind::Favorite).count(), missing);
            let again = merge(&merged.payload, &a, base, false, &Default::default()).unwrap();
            assert!(again.payload.favorites == merged.payload.favorites);
            assert!(again.preview.missing_refs == preview.missing_refs);
        }
    }
}

#[test]
fn partial_cache_tombstone_only_suppresses_the_deleted_favorite() {
    for (missing, mask_first) in [(0, false), (1, false), (1, true)] {
        let (mut local, a, both) = cache_favorites(missing, mask_first);
        // A was deleted locally. The sender kept A and added B by its
        // visible name. Only B should survive, bound to the cached row.
        let b = std::mem::take(&mut local.favorites);
        let unpublished = merge(&local, &both, Some(&a), false, &Default::default()).unwrap();
        assert!(unpublished.payload.favorites == b && unpublished.preview.missing_refs.is_empty());
        local.record_deletions(&a, now_s(), 2, "receiver");
        for base in [None, Some(&a)] {
            let preview = preview_merge(&local, &both, base, false).unwrap();
            let merged = merge(&local, &both, base, false, &Default::default()).unwrap();
            assert!(merged.preview == preview);
            assert!(merged.payload.favorites == b);
            assert!(merged.payload.tombstones == local.tombstones);
            assert!(preview.missing_refs.is_empty());
            assert!(!serde_json::to_string(&merged.payload).unwrap().contains(&both.favorites[1].name));
        }
    }
}

#[test]
fn partial_cache_does_not_redirect_a_published_slot() {
    let dir = tmp("partial-cache-slot");
    let (sender, _, _) = mk(&dir.join("sender"));
    let (to, _, _) = mk(&dir.join("receiver"));
    let file = Transfer::new(&dir);
    let marker = short_marker();
    let rows = same_endpoint_rows(&marker);
    let literal = rows[0].name.as_str();
    let second = rows[1].name.clone();
    let url = format!("https://example.org/{}", new_sync_id().unwrap());
    add_url(&sender, "provider", &url);
    add_url(&to, "provider", &url);
    to.add_manual_node(Some(generated_link(&marker, "local")), None).unwrap();
    // The receiver's only row has the same endpoint and its name needs
    // masking only on this device. It must not inherit the missing row's slot.
    sender.lock().parsed.insert("provider".into(), rows.clone());
    sender.lock().settings.favorite_nodes = vec![literal.into()];
    file.export(&sender, true);
    let missing = |p: &SyncMergePreview| p.missing_refs.iter().filter(|c| c.kind == SyncKind::Favorite).count();
    to.lock().parsed.insert("provider".into(), rows.clone());
    assert_eq!(missing(&file.preview(&to)), 0);
    to.lock().parsed.get_mut("provider").unwrap().remove(0);
    assert_eq!(missing(&file.preview(&to)), 1);

    {
        let mut g = sender.lock();
        g.settings.favorite_nodes.push(second.clone());
        g.settings.routing = ordinary_routing(&[literal, &second]);
    }
    file.export(&sender, true);
    let preview = file.preview(&to);
    assert_eq!(missing(&preview), 1);
    assert!(!serde_json::to_string(&preview).unwrap().contains(marker.as_str()));
    file.apply(&to, &preview);
    let g = to.lock();
    assert!(g.settings.favorite_nodes == [second]);
    let pending = &g.settings.pending_sync_refs;
    assert_eq!(pending.favorites.len(), 1);
    let group = &pending.routing.groups[0];
    assert!(group.members[0] == pending.favorites[0] && group.members[0] != group.members[1]);
    assert!(!serde_json::to_string(pending).unwrap().contains(marker.as_str()));
}

#[test]
fn partial_cache_cannot_bind_a_slot_using_an_incoming_credential() {
    let dir = tmp("partial-cache-incoming");
    let (sender, _, _) = mk(&dir.join("sender"));
    let (to, _, _) = mk(&dir.join("receiver"));
    let file = Transfer::new(&dir);
    let marker = short_marker();
    let rows = same_endpoint_rows(&marker);
    let url = format!("https://example.invalid/{}", new_sync_id().unwrap());
    add_url(&sender, "provider", &url);
    add_url(&to, "provider", &url);
    sender.add_manual_node(Some(generated_link(&marker, "incoming")), None).unwrap();
    sender.lock().settings.favorite_nodes = vec![rows[0].name.clone()];
    sender.lock().parsed.insert("provider".into(), rows.clone());
    file.export(&sender, true);

    let missing = |p: &SyncMergePreview| p.missing_refs.iter().filter(|c| c.kind == SyncKind::Favorite).count();
    to.lock().parsed.insert("provider".into(), rows.clone());
    assert_eq!(missing(&file.preview(&to)), 0);
    to.lock().parsed.get_mut("provider").unwrap().remove(0);
    assert_eq!(missing(&file.preview(&to)), 1);
    // An existing local favorite must not coalesce with the missing literal.
    to.lock().settings.favorite_nodes = vec![rows[1].name.clone()];
    let preview = file.preview(&to);
    assert_eq!(missing(&preview), 1);
    assert!(!serde_json::to_string(&preview).unwrap().contains(marker.as_str()));
    file.apply(&to, &preview);
    let g = to.lock();
    assert!(g.settings.favorite_nodes == [rows[1].name.clone()]);
    let pending = &g.settings.pending_sync_refs.favorites;
    assert_eq!(pending.len(), 1);
    assert!(pending[0].name != rows[0].name && !pending[0].name.contains(marker.as_str()));
}

#[test]
fn projected_cache_matches_visible_names_before_published_slots() {
    let marker = short_marker();
    let rows = same_endpoint_rows(&marker);
    let project = |cached: &[Node], receiver: bool| {
        let mut settings = Settings::default();
        settings.upsert_source(SourceMeta { id: "provider".into(), kind: "third".into(), ..Default::default() });
        let mut records = Vec::new();
        if receiver {
            settings.upsert_source(SourceMeta { id: MANUAL_SOURCE.into(), kind: "third".into(), ..Default::default() });
            let node = ofvpn_core::subscription::parse_link(&generated_link(&marker, "local")).unwrap();
            records.push(crate::manual::ManualRecord { sync_id: None, node });
        } else {
            settings.favorite_nodes = rows.iter().map(|n| n.name.clone()).collect();
            settings.routing = ordinary_routing(&[&rows[0].name, &rows[1].name]);
        }
        ensure_sync_ids(&mut settings, &mut records).unwrap();
        project_payload(
            &settings,
            &BTreeMap::from([("provider".into(), cached.to_vec())]),
            &records,
            Default::default(),
            |_| Ok(Some("https://example.invalid/list".into())),
            |_| unreachable!(),
        )
        .unwrap()
    };
    let remote: SyncPayload = serde_json::from_slice(&serde_json::to_vec(&project(&rows, false)).unwrap()).unwrap();
    for missing in [0, 1] {
        let local = project(&rows[missing..], true);
        assert!(local.local_nodes.iter().all(|n| !n.name.contains(marker.as_str())));
        let preview = preview_merge(&local, &remote, None, false).unwrap();
        let merged = merge(&local, &remote, None, false, &Default::default()).unwrap();
        assert!(merged.preview == preview);
        assert_eq!(preview.missing_refs.iter().filter(|c| c.kind == SyncKind::Favorite).count(), missing);
        let favorites = &merged.payload.favorites;
        assert_eq!(favorites.len(), 2);
        assert_eq!(local.local_nodes.contains(&favorites[0]), missing == 0);
        assert!(local.local_nodes.contains(&favorites[1]));
        assert!(merged.payload.routing.groups[0].members == *favorites);
        assert!(!serde_json::to_string(&preview).unwrap().contains(marker.as_str()));
        let again = merge(&merged.payload, &remote, None, false, &Default::default()).unwrap();
        assert!(again.payload.favorites == *favorites);
        assert!(again.preview.missing_refs == preview.missing_refs);
    }
}

#[test]
fn receiver_masking_keeps_literal_subscription_placeholders_distinct() {
    let dir = tmp("sync-literal-slot");
    let (sender, _, _) = mk(&dir.join("from"));
    let (to, _, _) = mk(&dir.join("to"));
    let file = Transfer::new(&dir);
    let marker = short_marker();
    let names = [format!("A-{}", marker.as_str()), "Redacted [node 1]".to_owned()];
    let links = names.each_ref().map(|name| generated_link(&marker, name)).join("\n");
    sender.import(&links, false, None).unwrap();
    {
        let mut g = sender.lock();
        g.settings.favorite_nodes = names.to_vec();
        g.settings.routing = ordinary_routing(&[&names[0], &names[1]]);
    }
    file.export(&sender, true);
    let mut data = file.payload();
    assert!(data.favorites[0] != data.favorites[1]);
    data.sources[0].body = Some(links.lines().rev().collect::<Vec<_>>().join("\n"));
    write_with_pass(&file.path, &data, &file.pass);
    let preview = file.preview(&to);
    assert!(preview.missing_refs.is_empty());
    file.apply(&to, &preview);
    {
        let g = to.lock();
        assert!(g.settings.favorite_nodes == names);
        check_route(&g.settings.routing, &[&names[0], &names[1]]);
    }
    file.export(&to, false);
    assert!(file.payload().favorites == data.favorites);

    // Reusing the endpoint in a replacement body must not make its new
    // first row inherit the receiver's previous redacted slot.
    data.sources[0].body = Some(generated_link(&new_sync_id().unwrap(), "Replacement"));
    data.favorites.clear();
    data.routing = SyncRouting::default();
    write_with_pass(&file.path, &data, &file.pass);
    let preview = file.preview(&to);
    let remote = to.preview_sync_file_with_options(&file.path, &file.pass, all_remote(&preview)).unwrap();
    assert_eq!(remote.missing_refs.iter().filter(|c| c.kind == SyncKind::Favorite).count(), 2);
}

#[test]
fn receiver_masking_keeps_copy_and_base_when_remote_credential_loses() {
    let dir = tmp("sync-rejected-mask");
    let (sender, _, _) = mk(&dir.join("from"));
    let (to, _, _) = mk(&dir.join("to"));
    let file = Transfer::new(&dir);
    let marker = short_marker();
    let base = format!("Base-{}", marker.as_str());
    sender.add_manual_node(Some(generated_link(&marker, "Shared")), None).unwrap();
    to.add_manual_node(Some(generated_link(&new_sync_id().unwrap(), "Shared")), None).unwrap();
    add_url(&to, "feed", &format!("https://example.invalid/{}", new_sync_id().unwrap()));
    let copy = {
        let mut node: Node = serde_json::from_value(optimized_node()).unwrap();
        node.name.clone_from(&base);
        node.source = "feed".into();
        let mut g = to.lock();
        g.parsed.insert("feed".into(), vec![node]);
        g.settings.cf_ips = vec![CfIp { ip: "192.0.2.1".into(), ms: 4.0, mbps: None }];
        let copy = Ctl::expanded_nodes(&g).pop().unwrap().name;
        assert!(copy != base && copy.contains(&base));
        g.settings.selected = Some(copy.clone());
        g.settings.favorite_nodes = vec![base.clone()];
        g.settings.routing = ordinary_routing(&[&copy, &base]);
        copy
    };
    to.save_profile("Saved", None).unwrap();
    file.export(&sender, true);
    let preview = file.preview(&to);
    assert!(preview.conflicts.iter().any(|c| c.kind == SyncKind::ManualNode));
    assert!(!serde_json::to_string(&preview).unwrap().contains(marker.as_str()));
    assert!(preview.missing_refs.is_empty());
    file.apply(&to, &preview);
    let g = to.lock();
    assert!(g.settings.favorite_nodes == [base.clone()]);
    assert!(g.settings.selected.as_ref() == Some(&copy));
    assert!(g.settings.profiles[0].selected.as_ref() == Some(&copy));
    check_route(&g.settings.routing, &[&copy, &base]);
    check_route(&g.settings.profiles[0].routing, &[&copy, &base]);
    assert!(g.settings.pending_sync_refs.is_empty());
}

#[test]
fn reordered_inline_keeps_copy_bindings_when_remote_credential_loses() {
    let dir = tmp("reordered-copy-bindings");
    let (to, _, _) = mk(&dir.join("receiver"));
    let file = Transfer::new(&dir);
    let marker = short_marker();
    let base = format!("base-{}", marker.as_str());
    let node = optimized_node();
    let uuid = node["kind"]["uuid"].as_str().unwrap();
    let link = format!("vless://{uuid}@example.org:443?security=tls&type=ws&path=%2F#{}", base);
    let other = generated_link(&new_sync_id().unwrap(), "other");
    to.import(&format!("{link}\n{other}"), false, None).unwrap();
    to.add_manual_node(Some(generated_link(&new_sync_id().unwrap(), "local")), None).unwrap();
    file.export(&to, true);
    let mut incoming = file.payload();
    let source = incoming.sources.iter_mut().find(|s| s.body.is_some()).unwrap();
    source.body = Some(format!("{other}\n{link}"));
    let remote = ofvpn_core::subscription::parse_link(&generated_link(&marker, "local")).unwrap();
    incoming.manual_nodes[0].credentials = Some(remote.kind);
    write_with_pass(&file.path, &incoming, &file.pass);
    let copy = {
        let mut g = to.lock();
        g.settings.cf_ips = vec![CfIp { ip: "192.0.2.1".into(), ms: 4.0, mbps: None }];
        let copy = Ctl::expanded_nodes(&g).pop().unwrap().name;
        assert!(copy != base && copy.contains(&base));
        g.settings.selected = Some(copy.clone());
        g.settings.favorite_nodes = vec![base.clone()];
        g.settings.routing = ordinary_routing(&[&copy, &base]);
        copy
    };
    to.save_profile("local profile", None).unwrap();
    let preview = file.preview(&to);
    assert!(preview.conflicts.iter().any(|c| c.kind == SyncKind::ManualNode));
    let source = preview.conflicts.iter().find(|c| c.kind == SyncKind::Source).unwrap();
    let mut options = preview.apply_options();
    options.resolutions.insert(source.conflict_id.clone(), Resolution::UseRemote);
    let approved = to.preview_sync_file_with_options(&file.path, &file.pass, options).unwrap();
    assert!(approved.missing_refs.is_empty());
    assert!(!serde_json::to_string(&approved).unwrap().contains(marker.as_str()));
    file.apply(&to, &approved);
    let g = to.lock();
    let provider = g.settings.sources.iter().find(|s| s.id != MANUAL_SOURCE).unwrap();
    assert!(g.parsed[&provider.id][0].name == "other");
    assert!(g.settings.favorite_nodes == [base.clone()]);
    assert!(g.settings.selected.as_ref() == Some(&copy));
    assert!(g.settings.profiles[0].selected.as_ref() == Some(&copy));
    check_route(&g.settings.routing, &[&copy, &base]);
    check_route(&g.settings.profiles[0].routing, &[&copy, &base]);
    assert!(g.settings.pending_sync_refs.is_empty());
}

#[test]
fn sender_only_masking_preserves_name_on_profile_edit() {
    let dir = tmp("sender-only-profile");
    let (sender, _, _) = mk(&dir.join("sender"));
    let receiver = dir.join("receiver");
    let (to, _, _) = mk(&receiver);
    let file = Transfer::new(&dir);
    let marker = short_marker();
    let name = format!("profile-{}", marker.as_str());
    add_url(&sender, "provider", &format!("https://example.org/{}", new_sync_id().unwrap()));
    sender.save_profile(&name, None).unwrap();
    file.export(&sender, true);
    file.apply(&to, &file.preview(&to));
    let desired = !to.lock().settings.profiles[0].routing.cn_direct;
    {
        let mut g = sender.lock();
        let node = ofvpn_core::subscription::parse_link(&generated_link(&marker, "cached")).unwrap();
        g.parsed.insert("provider".into(), vec![node]);
        g.settings.profiles[0].routing.cn_direct = desired;
    }
    file.export(&sender, true);
    assert!(file.payload().profiles[0].name == "Redacted");
    let preview = file.preview(&to);
    let approved = to.preview_sync_file_with_options(&file.path, &file.pass, all_remote(&preview)).unwrap();
    file.apply(&to, &approved);
    drop(to);
    let (to, _, _) = mk(&receiver);
    let g = to.lock();
    assert_eq!(g.settings.profiles[0].routing.cn_direct, desired);
    assert!(g.settings.profiles[0].name == name);
}

#[test]
fn receiver_masking_preserves_private_name_on_remote_profile_edit() {
    let dir = tmp("sync-private-profile");
    let receiver = dir.join("to");
    let (to, _, _) = mk(&receiver);
    let file = Transfer::new(&dir);
    let marker = short_marker();
    let name = format!("Profile-{}", marker.as_str());
    to.add_manual_node(Some(generated_link(&marker, "Local")), None).unwrap();
    to.save_profile(&name, None).unwrap();
    file.export(&to, true);
    let mut data = file.payload();
    assert!(!data.profiles[0].name.contains(marker.as_str()));
    let desired = !data.profiles[0].cn_direct;
    data.profiles[0].cn_direct = desired;
    write_with_pass(&file.path, &data, &file.pass);
    let preview = file.preview(&to);
    assert!(preview.conflicts.iter().any(|c| c.kind == SyncKind::Profile));
    let approved = to.preview_sync_file_with_options(&file.path, &file.pass, all_remote(&preview)).unwrap();
    file.apply(&to, &approved);
    drop(to);
    let (to, _, _) = mk(&receiver);
    let g = to.lock();
    assert_eq!(g.settings.profiles[0].routing.cn_direct, desired);
    assert!(g.settings.profiles[0].name == name);
}

#[test]
fn newly_masked_subscription_favorites_merge_with_the_previous_transfer() {
    let dir = tmp("sync-subscription-repeat");
    let (sender, _, _) = mk(&dir.join("sender"));
    let (to, _, _) = mk(&dir.join("receiver"));
    let file = Transfer::new(&dir);
    let marker = short_marker();
    let names = [format!("First-{}", marker.as_str()), format!("Second-{}", marker.as_str())];
    let links = names.each_ref().map(|name| generated_link(&new_sync_id().unwrap(), name)).join("\n");
    sender.import(&links, false, None).unwrap();
    sender.lock().settings.favorite_nodes = names.to_vec();
    file.export(&sender, true);
    file.apply(&to, &file.preview(&to));
    sender.add_manual_node(Some(generated_link(&marker, "Incoming")), None).unwrap();
    file.export(&sender, true);
    let preview = file.preview(&to);
    assert!(preview.missing_refs.is_empty() && preview.conflicts.is_empty());
    assert_eq!(preview.unchanged.iter().filter(|c| c.kind == SyncKind::Favorite).count(), 2);
    assert!(!serde_json::to_string(&preview).unwrap().contains(marker.as_str()));
    file.apply(&to, &preview);
    assert!(to.lock().settings.favorite_nodes == names);
}

#[test]
fn redaction_preserves_optimized_copies_in_each_profile_scope() {
    let dir = tmp("sync-copy-labels");
    let marker = short_marker();
    let base = format!("Local-{}", marker.as_str());
    let (sender, to, file) = rename_pair(&dir, &[&base]);
    let old = {
        let mut g = to.lock();
        g.settings.cf_ips = vec![CfIp { ip: "192.0.2.1".into(), ms: 4.0, mbps: None }];
        let copy = Ctl::expanded_nodes(&g).pop().unwrap().name;
        g.settings.selected = Some(copy.clone());
        g.settings.last_connected_line = Some(copy.clone());
        g.settings.routing = ordinary_routing(&[&copy, &base]);
        copy
    };
    to.save_profile("Local", None).unwrap();
    // Only the active configuration gains this literal, so its generated
    // tag will differ from the one in the saved profile.
    let renamed = "South";
    let literal = old.replacen(&base, renamed, 1);
    rename_node(&sender, &base, renamed);
    sender.import(&generated_link(&new_sync_id().unwrap(), &literal), false, None).unwrap();
    sender.add_manual_node(Some(generated_link(&marker, "Incoming")), None).unwrap();
    file.export(&sender, true);
    let initial = file.preview(&to);
    assert!(initial.missing_refs.is_empty());
    assert!(!serde_json::to_string(&initial).unwrap().contains(marker.as_str()));
    file.accept_rename(&to);
    drop(to);
    let (to, _, _) = mk(&dir.join("receiver"));
    let g = to.lock();
    let active = Ctl::expanded_nodes(&g).pop().unwrap().name;
    assert!(active != old && active != literal);
    assert!(g.settings.selected.as_ref() == Some(&active));
    assert!(g.settings.last_connected_line.as_ref() == Some(&active));
    assert!(g.settings.profiles[0].selected.as_ref() == Some(&literal));
    check_route(&g.settings.routing, &[&active, renamed]);
    check_route(&g.settings.profiles[0].routing, &[&literal, renamed]);
    assert!(g.settings.pending_sync_refs.is_empty());
}

#[test]
fn redaction_preserves_unchanged_local_names_after_reopen() {
    let dir = tmp("sync-local-names");
    let (sender, _, _) = mk(&dir.join("sender"));
    let file = Transfer::new(&dir);
    let marker = short_marker();
    sender.add_manual_node(Some(generated_link(&marker, "Incoming")), None).unwrap();
    file.export(&sender, true);
    let receiver = dir.join("receiver");
    let (to, _, _) = mk(&receiver);
    let name = format!("Local-{}", marker.as_str());
    add_url(&to, "local", &format!("https://example.invalid/{}", new_sync_id().unwrap()));
    add_node(&to, &name);
    let copy = {
        let mut g = to.lock();
        g.settings.source_mut("local").unwrap().name.clone_from(&name);
        g.settings.cf_ips = vec![CfIp { ip: "192.0.2.1".into(), ms: 4.0, mbps: None }];
        let copy = Ctl::expanded_nodes(&g).pop().unwrap().name;
        g.settings.selected = Some(copy.clone());
        g.settings.routing = ordinary_routing(&[&copy]);
        g.settings.routing.groups[0].name.clone_from(&name);
        g.settings.routing.rules[0].note.clone_from(&name);
        copy
    };
    to.save_profile(&name, None).unwrap();
    let preview = file.preview(&to);
    assert!(preview.missing_refs.is_empty());
    for kind in [SyncKind::Profile, SyncKind::Source, SyncKind::Group, SyncKind::Rule] {
        assert!(preview.unchanged.iter().any(|c| c.kind == kind));
    }
    assert!(!serde_json::to_string(&preview).unwrap().contains(marker.as_str()));
    file.apply(&to, &preview);
    drop(to);
    let (to, _, _) = mk(&receiver);
    {
        let g = to.lock();
        let s = &g.settings;
        assert!(s.source("local").unwrap().name == name);
        assert!(s.profiles[0].name == name);
        assert!(s.profiles[0].selected.as_ref() == Some(&copy));
        for table in [&s.routing, &s.profiles[0].routing] {
            check_route(table, &[&copy]);
            assert!(table.groups[0].name == name && table.rules[0].note == name);
        }
        assert!(s.pending_sync_refs.is_empty());
    }
    for include in [false, true] {
        file.export(&to, include);
        let data = file.payload();
        assert!(data.sources.iter().all(|s| !s.name.contains(marker.as_str())));
        assert!(!serde_json::to_string(&data.profiles).unwrap().contains(marker.as_str()));
        assert!(!serde_json::to_string(&data.routing).unwrap().contains(marker.as_str()));
    }
}

#[test]
fn redaction_hides_embedded_short_credentials_in_both_modes() {
    let dir = tmp("sync-short-display");
    let (ctl, _, _) = mk(&dir);
    let file = Transfer::new(&dir);
    let marker = short_marker();
    let label = format!("West-{}-Edge", marker.as_str());
    let link = generated_link(&marker, &label);
    ctl.add_manual_node(Some(link), None).unwrap();
    ctl.lock().settings.favorite_nodes.push(label);
    for include in [false, true] {
        file.export(&ctl, include);
        let data = file.payload();
        let name = &data.manual_nodes[0].name;
        assert!(name.starts_with("Redacted #"));
        assert!(!name.contains(marker.as_str()) && !name.contains("West") && !name.contains("Edge"));
        assert!(data.favorites[0].name == *name);
    }
    // Learning a new value to redact on import must not rename a local
    // record whose otherwise ordinary label happens to contain it.
    let receiver = dir.join("receiver");
    let (to, _, _) = mk(&receiver);
    let original = format!("Local-{}", marker.as_str());
    add_node(&to, &original);
    to.select_node(Some(original.clone())).unwrap();
    let preview = file.preview(&to);
    assert!(!serde_json::to_string(&preview).unwrap().contains(marker.as_str()));
    file.apply(&to, &preview);
    drop(to);
    let (to, _, _) = mk(&receiver);
    assert!(to.lock().settings.selected.as_ref() == Some(&original));
    assert!(to.get_manual_node(&original).is_ok());
    file.export(&to, false);
    let data = file.payload();
    assert!(data.manual_nodes.iter().all(|n| !n.name.contains(marker.as_str())));
}

#[test]
fn redacted_manual_label_does_not_collide_with_literal_redacted_name() {
    let dir = tmp("sync-redacted-literal");
    let (sender, _, _) = mk(&dir.join("sender"));
    let file = Transfer::new(&dir);
    add_node(&sender, "// North");
    add_node(&sender, "Redacted");
    sender.lock().settings.favorite_nodes.push("// North".into());
    sender.lock().settings.routing = ordinary_routing(&["// North"]);
    sender.lock().settings.ai_guard.pinned_node_id = Some("// North".into());
    file.export(&sender, true);
    let data = file.payload();
    let replacement = &data.manual_nodes[0].name;
    assert!(replacement != "Redacted" && data.manual_nodes[1].name == "Redacted");
    // Even a literal copy of the generated label must not reserve its identity.
    let (to, _, _) = mk(&dir.join("receiver"));
    add_node(&to, replacement);
    let preview = file.preview(&to);
    assert!(preview.conflicts.is_empty() && preview.missing_refs.is_empty());
    file.apply(&to, &preview);
    let records = to.manual_nodes().unwrap();
    assert_eq!(records.nodes.len(), 3);
    assert!(records.nodes[0].name == *replacement && records.nodes[1].name != *replacement);
    assert!(to.lock().settings.favorite_nodes == [records.tags[1].clone()]);
    assert!(preview.added.iter().any(|c| c.kind == SyncKind::ManualNode && c.label == records.tags[1]));
    assert!(
        matches!(preview.pending_templates.ai_guard.unwrap().egress, Some(EgressIntent::Node(n)) if n.name == records.tags[1])
    );
    assert!(file.preview(&to).conflicts.is_empty());
    file.export(&to, true);
    let reverse = file.preview(&sender);
    assert!(reverse.conflicts.is_empty() && reverse.missing_refs.is_empty());
    file.apply(&sender, &reverse);
    assert!(sender.get_manual_node("// North").is_ok());
    assert_eq!(sender.lock().settings.favorite_nodes, ["// North"]);
    check_route(&sender.lock().settings.routing, &["// North"]);
}

#[test]
fn redacted_manual_names_do_not_create_first_contact_aliases() {
    let dir = tmp("sync-redacted-aliases");
    let (sender, _, _) = mk(&dir.join("sender"));
    let (to, _, _) = mk(&dir.join("receiver"));
    let file = Transfer::new(&dir);
    add_node(&sender, "// North");
    let mut other = sender.get_manual_node("// North").unwrap();
    other["name"] = json!("// South");
    to.add_manual_node(None, Some(other)).unwrap();
    file.export(&to, true);
    let local = to.manual_nodes().unwrap().sync_ids;
    file.export(&sender, true);
    let incoming = sender.manual_nodes().unwrap().sync_ids;
    let preview = file.preview(&to);
    assert!(preview.conflicts.is_empty());
    assert_eq!(preview.added.iter().filter(|c| c.kind == SyncKind::ManualNode).count(), 1);
    file.apply(&to, &preview);
    assert!(to.lock().settings.sync_aliases.manual.is_empty());
    assert!(to.manual_nodes().unwrap().sync_ids == [local, incoming].concat());
}

#[test]
fn redacted_manual_labels_survive_repeated_transfer_and_reopen() {
    let dir = tmp("sync-redacted-repeat");
    let (sender, _, _) = mk(&dir.join("sender"));
    let file = Transfer::new(&dir);
    add_node(&sender, "// North");
    add_node(&sender, "// South");
    let mut expected = None;
    for first in [true, false] {
        file.export(&sender, true);
        let labels = |data: &SyncPayload| {
            data.manual_nodes.iter().map(|n| (n.sync_id.clone(), n.name.clone())).collect::<Vec<_>>()
        };
        let published = labels(&file.payload());
        assert!(published
            .iter()
            .all(|(_, name)| { name.starts_with("Redacted #") && !name.contains("North") && !name.contains("South") }));
        let original = expected.get_or_insert(published.clone());
        assert!(published == *original);
        let (to, _, _) = mk(&dir.join("receiver"));
        let preview = file.preview(&to);
        assert!(preview.conflicts.is_empty() && preview.missing_refs.is_empty());
        assert_eq!(preview.added.is_empty(), !first);
        file.apply(&to, &preview);
        assert!(to.manual_nodes().unwrap().sync_ids == sender.manual_nodes().unwrap().sync_ids);
        file.export(&to, true);
        assert!(labels(&file.payload()) == *original);
        let reverse = file.preview(&sender);
        assert!(reverse.added.is_empty() && reverse.conflicts.is_empty());
        file.apply(&sender, &reverse);
        assert!(sender.get_manual_node("// North").is_ok() && sender.get_manual_node("// South").is_ok());
    }
}

#[test]
fn redacted_manual_labels_preserve_nested_reference_identity() {
    let dir = tmp("sync-redacted-bindings");
    let (sender, _, _) = mk(&dir.join("sender"));
    let file = Transfer::new(&dir);
    add_node(&sender, "// North");
    add_node(&sender, "// South");
    {
        let mut g = sender.lock();
        g.settings.favorite_nodes = vec!["// South".into(), "// North".into()];
        g.settings.selected = Some("// North".into());
        g.settings.routing = ordinary_routing(&["// South", "// North"]);
        g.settings.ai_guard.pinned_node_id = Some("// South".into());
    }
    sender.save_profile("Both", None).unwrap();
    for include in [false, true] {
        file.export(&sender, include);
        let data = file.payload();
        for (reference, node) in data.favorites.iter().zip(data.manual_nodes.iter().rev()) {
            assert!(reference.manual_sync_id.as_ref() == Some(&node.sync_id) && reference.name == node.name);
        }
        assert!(data.profiles[0].selected.as_ref() == Some(&data.favorites[1]));
        for table in [&data.routing, &data.profiles[0].routing] {
            assert!(table.groups[0].members == data.favorites);
            assert!(table.groups[0].manual_member.as_ref() == Some(&data.favorites[0]));
        }
        assert!(data.pending_templates.ai_guard.unwrap().egress == Some(EgressIntent::Node(data.favorites[0].clone())));
    }
    let (to, _, _) = mk(&dir.join("receiver"));
    let preview = file.preview(&to);
    assert!(preview.missing_refs.is_empty());
    file.apply(&to, &preview);
    let tags = to.manual_nodes().unwrap().tags;
    let g = to.lock();
    assert!(g.settings.pending_sync_refs.is_empty());
    assert!(g.settings.favorite_nodes.iter().eq(tags.iter().rev()));
    assert!(g.settings.routing.groups[0].members == g.settings.favorite_nodes);
    assert!(g.settings.profiles[0].selected.as_ref() == Some(&tags[0]));
}

fn rename_node(ctl: &Ctl, old: &str, new: &str) {
    let mut node = ctl.get_manual_node(old).unwrap();
    node["name"] = json!(new);
    ctl.update_manual_node(old, node).unwrap();
}

fn rename_pair(dir: &Path, names: &[&str]) -> (Ctl, Ctl, Transfer) {
    let (sender, _, _) = mk(&dir.join("sender"));
    let (to, _, _) = mk(&dir.join("receiver"));
    let file = Transfer::new(dir);
    for name in names {
        add_node(&sender, name);
    }
    file.export(&sender, true);
    file.apply(&to, &file.preview(&to));
    to.select_node(Some(names[0].into())).unwrap();
    to.lock().settings.favorite_nodes = names.iter().map(|s| (*s).into()).collect();
    (sender, to, file)
}

fn check_preferences(ctl: &Ctl, names: &[&str]) {
    let g = ctl.lock();
    assert_eq!(g.settings.selected.as_deref(), Some(names[0]));
    assert_eq!(g.settings.favorite_nodes, names);
    assert_eq!(g.settings.profiles[0].selected.as_deref(), Some(names[0]));
    assert!(g.settings.pending_sync_refs.is_empty());
}

fn check_route(routing: &Routing, names: &[&str]) {
    assert_eq!(routing.groups[0].members, names);
    assert_eq!(routing.groups[0].manual_member.as_deref(), Some(names[0]));
    assert_eq!(routing.rules[0].action, RuleAction::Proxy);
    assert_eq!(routing.rules[0].group.as_ref(), Some(&routing.groups[0].id));
}

#[test]
fn accepted_rename_preserves_receiver_only_favorite_and_profile_after_reopen() {
    let dir = tmp("sync-rename-profile");
    let (sender, to, file) = rename_pair(&dir, &["North"]);
    to.save_profile("Local", None).unwrap();
    rename_node(&sender, "North", "South");
    file.export(&sender, true);
    file.accept_rename(&to);
    check_preferences(&to, &["South"]);
    drop(to);
    let (to, _, _) = mk(&dir.join("receiver"));
    check_preferences(&to, &["South"]);
    let again = file.preview(&to);
    assert!(again.conflicts.is_empty() && again.missing_refs.is_empty());
}

#[test]
fn accepted_rename_with_name_reuse_follows_the_original_manual_id() {
    let dir = tmp("sync-rename-reuse");
    let (sender, to, file) = rename_pair(&dir, &["North"]);
    to.save_profile("Local", None).unwrap();
    let original = to.manual_nodes().unwrap().sync_ids.remove(0).unwrap();
    to.lock().node_exit_ips.insert("North".into(), "192.0.2.1".into());
    rename_node(&sender, "North", "South");
    add_node(&sender, "North");
    file.export(&sender, true);
    file.accept_rename(&to);
    assert!(!to.lock().node_exit_ips.contains_key("North"));
    drop(to);
    let (to, _, _) = mk(&dir.join("receiver"));
    check_preferences(&to, &["South"]);
    let records = to.manual_nodes().unwrap();
    assert_eq!(records.tags.len(), 2);
    for (id, tag) in records.sync_ids.iter().zip(records.tags) {
        assert_eq!(id.as_ref() == Some(&original), tag == "South");
    }
}

#[test]
fn accepted_rename_preserves_receiver_only_group_and_rule() {
    let dir = tmp("sync-rename-group");
    let (sender, to, file) = rename_pair(&dir, &["North"]);
    to.lock().settings.routing = ordinary_routing(&["North"]);
    to.save_profile("Local", None).unwrap();
    file.export(&to, true);
    let local = file.payload();
    // Previously pending copies must be retired under the same identities.
    to.lock().settings.pending_sync_refs = PendingSyncRefs {
        favorites: local.favorites.clone(),
        routing: local.routing.clone(),
        profiles: local.profiles.clone(),
    };
    rename_node(&sender, "North", "South");
    file.export(&sender, true);
    let remote = file.payload();
    let choices = all_remote(&preview_merge(&local, &remote, None, false).unwrap());
    let merged = merge(&local, &remote, None, false, &choices).unwrap();
    assert!(merged.preview.missing_refs.is_empty());
    assert_eq!(merged.payload.favorites[0].name, "South");
    assert!(merged.payload.routing.groups[0].members == merged.payload.favorites);
    assert!(merged.payload.profiles[0].selected.as_ref() == Some(&merged.payload.favorites[0]));
    file.accept_rename(&to);
    drop(to);
    let (to, _, _) = mk(&dir.join("receiver"));
    check_preferences(&to, &["South"]);
    let g = to.lock();
    check_route(&g.settings.routing, &["South"]);
    check_route(&g.settings.profiles[0].routing, &["South"]);
}

#[test]
fn accepted_rename_uses_the_final_tag_after_subscription_collision() {
    let dir = tmp("sync-rename-collision");
    let (sender, to, file) = rename_pair(&dir, &["North"]);
    let link = zeroize::Zeroizing::new(format!("trojan://{}@edge.invalid:443#South", new_sync_id().unwrap()));
    to.import(&link, false, None).unwrap();
    to.lock().settings.routing = ordinary_routing(&["North"]);
    to.save_profile("Local", None).unwrap();
    rename_node(&sender, "North", "South");
    file.export(&sender, true);
    file.accept_rename(&to);
    let tag = to.manual_nodes().unwrap().tags.remove(0);
    assert_ne!(tag, "South");
    drop(to);
    let (to, _, _) = mk(&dir.join("receiver"));
    check_preferences(&to, &[&tag]);
    let g = to.lock();
    check_route(&g.settings.routing, &[&tag]);
    check_route(&g.settings.profiles[0].routing, &[&tag]);
    assert_eq!(g.parsed[MANUAL_SOURCE][0].name, tag);
}

#[test]
fn accepted_rename_preserves_receiver_optimized_copy_bindings() {
    let dir = tmp("sync-rename-optimized");
    let (sender, to, file) = rename_pair(&dir, &["North"]);
    let old_copy = {
        let mut g = to.lock();
        g.settings.cf_mode = "only".into();
        g.settings.cf_names = vec!["North".into()];
        g.settings.cf_ips = vec![CfIp { ip: "192.0.2.1".into(), ms: 4.0, mbps: None }];
        let copy = Ctl::expanded_nodes(&g).pop().unwrap().name;
        assert_ne!(copy, "North");
        g.settings.selected = Some(copy.clone());
        // Favorites use the base node, even when the selected line is a copy.
        g.settings.favorite_nodes = vec!["North".into()];
        g.settings.last_connected_line = Some(copy.clone());
        g.settings.routing = ordinary_routing(&[&copy, "North"]);
        copy
    };
    to.save_profile("Local", None).unwrap();
    rename_node(&sender, "North", "South");
    add_node(&sender, "North");
    // A literal tag can occupy the usual generated name on the receiver.
    let literal = old_copy.replacen("North", "South", 1);
    add_node(&sender, &literal);
    file.export(&sender, true);
    file.accept_rename(&to);
    drop(to);
    let (to, _, _) = mk(&dir.join("receiver"));
    let g = to.lock();
    assert_eq!(g.settings.cf_names, ["South"]);
    let copy = Ctl::expanded_nodes(&g).pop().unwrap().name;
    assert_ne!(copy, literal);
    assert_ne!(copy, old_copy);
    assert_eq!(g.settings.selected.as_ref(), Some(&copy));
    assert_eq!(g.settings.last_connected_line.as_ref(), Some(&copy));
    assert_eq!(g.settings.profiles[0].selected.as_ref(), Some(&copy));
    assert_eq!(g.settings.favorite_nodes, ["South"]);
    check_route(&g.settings.routing, &[&copy, "South"]);
    check_route(&g.settings.profiles[0].routing, &[&copy, "South"]);
    assert!(g.settings.pending_sync_refs.is_empty());
}

#[test]
fn accepted_rename_uses_saved_profile_sources_for_optimized_copies() {
    let dir = tmp("sync-rename-profile-copy");
    let (sender, to, file) = rename_pair(&dir, &["North"]);
    {
        let mut g = to.lock();
        g.settings.cf_ips = vec![CfIp { ip: "192.0.2.1".into(), ms: 4.0, mbps: None }];
        let copy = Ctl::expanded_nodes(&g).pop().unwrap().name;
        assert_ne!(copy, "North");
        g.settings.selected = Some(copy.clone());
        g.settings.routing = ordinary_routing(&[&copy]);
    }
    to.save_profile("Local", None).unwrap();
    {
        let mut g = to.lock();
        g.settings.source_mut(MANUAL_SOURCE).unwrap().enabled = false;
        g.settings.selected = None;
        g.settings.routing = Routing::default();
    }
    rename_node(&sender, "North", "South");
    sender.lock().settings.source_mut(MANUAL_SOURCE).unwrap().enabled = false;
    file.export(&sender, true);
    file.accept_rename(&to);
    drop(to);
    let (to, _, _) = mk(&dir.join("receiver"));
    let g = to.lock();
    assert!(!g.settings.source(MANUAL_SOURCE).unwrap().enabled);
    assert!(g.settings.pending_sync_refs.is_empty());
    let profile = &g.settings.profiles[0];
    assert_eq!(profile.selected.as_deref(), Some("South-优选1"));
    check_route(&profile.routing, &["South-优选1"]);
}

#[test]
fn keeping_local_rename_preserves_receiver_only_bindings() {
    let dir = tmp("sync-rename-keep");
    let (sender, to, file) = rename_pair(&dir, &["North"]);
    to.lock().settings.routing = ordinary_routing(&["North"]);
    to.save_profile("Local", None).unwrap();
    rename_node(&sender, "North", "South");
    file.export(&sender, true);
    let keep = file.preview(&to);
    assert!(keep.conflicts.iter().any(|c| c.kind == SyncKind::ManualNode));
    assert!(keep.missing_refs.is_empty());
    file.apply(&to, &keep);
    drop(to);
    let (to, _, _) = mk(&dir.join("receiver"));
    check_preferences(&to, &["North"]);
    check_route(&to.lock().settings.routing, &["North"]);
}

#[test]
fn simultaneous_manual_renames_preserve_receiver_reference_identity() {
    let dir = tmp("sync-rename-swap");
    let (sender, to, file) = rename_pair(&dir, &["North", "South"]);
    let ids = to.manual_nodes().unwrap().sync_ids;
    to.lock().settings.routing = ordinary_routing(&["North", "South"]);
    to.save_profile("Local", None).unwrap();
    rename_node(&sender, "North", "Temporary");
    rename_node(&sender, "South", "North");
    rename_node(&sender, "Temporary", "South");
    file.export(&sender, true);
    file.accept_rename(&to);
    drop(to);
    let (to, _, _) = mk(&dir.join("receiver"));
    let records = to.manual_nodes().unwrap();
    assert!(records.sync_ids == ids);
    assert_eq!(records.tags, ["South", "North"]);
    check_preferences(&to, &["South", "North"]);
    let g = to.lock();
    check_route(&g.settings.routing, &["South", "North"]);
    check_route(&g.settings.profiles[0].routing, &["South", "North"]);
}

#[test]
fn renamed_manual_favorite_tombstone_removes_the_intended_reference() {
    let dir = tmp("sync-rename-tombstone");
    let file = Transfer::new(&dir);
    let (sender, _, _) = mk(&dir.join("sender"));
    let (to, _, _) = mk(&dir.join("receiver"));
    add_node(&sender, "North");
    // Create independent IDs to exercise both manual and favorite aliases.
    to.add_manual_node(None, Some(sender.get_manual_node("North").unwrap())).unwrap();
    sender.lock().settings.favorite_nodes.push("North".into());
    file.export(&sender, true);
    let original = file.payload();
    file.apply(&to, &file.preview(&to));
    rename_node(&sender, "North", "South");
    add_node(&sender, "North");
    file.export(&sender, true);
    let mut renamed = file.payload();
    renamed.record_deletions(&original, now_s(), 2, "sender");
    assert!(!renamed.tombstones.iter().any(|t| t.kind == SyncKind::Favorite));
    file.accept_rename(&to);
    assert_eq!(to.lock().settings.favorite_nodes, ["South"]);
    to.lock().settings.favorite_nodes.push("North".into());
    let mut deleted = renamed.clone();
    deleted.favorites.clear();
    deleted.record_deletions(&renamed, now_s(), 3, "sender");
    write_with_pass(&file.path, &deleted, &file.pass);
    let preview = file.preview(&to);
    assert!(preview.deleted.iter().any(|c| c.kind == SyncKind::Favorite));
    file.apply(&to, &preview);
    drop(to);
    let (to, _, _) = mk(&dir.join("receiver"));
    assert_eq!(to.lock().settings.favorite_nodes, ["North"]);
    assert!(to.lock().settings.pending_sync_refs.is_empty());
}

#[test]
fn renamed_favorite_tombstone_does_not_require_an_intermediate_transfer() {
    let dir = tmp("sync-rename-offline-favorite");
    let (sender, _, _) = mk(&dir.join("sender"));
    let (to, _, _) = mk(&dir.join("receiver"));
    let file = Transfer::new(&dir);
    add_node(&sender, "North");
    to.add_manual_node(None, Some(sender.get_manual_node("North").unwrap())).unwrap();
    file.export(&sender, true);
    file.apply(&to, &file.preview(&to));
    // Both devices favorite the same logical node while offline. Only the
    // source and manual aliases have been established on the receiver.
    to.lock().settings.favorite_nodes.push("North".into());
    sender.lock().settings.favorite_nodes.push("North".into());
    file.export(&sender, true);
    let old = file.payload();
    rename_node(&sender, "North", "South");
    add_node(&sender, "North");
    sender.lock().settings.favorite_nodes = vec!["North".into()];
    file.export(&sender, true);
    let mut deleted = file.payload();
    deleted.record_deletions(&old, now_s(), 2, "sender");
    write_with_pass(&file.path, &deleted, &file.pass);
    file.accept_rename(&to);
    drop(to);
    let (to, _, _) = mk(&dir.join("receiver"));
    assert_eq!(to.lock().settings.favorite_nodes, ["North"]);
    assert!(to.lock().settings.pending_sync_refs.is_empty());
}

fn protected_rename(dir: &Path, reuse: bool) -> (Ctl, Transfer) {
    let (ctl, _, _) = mk(dir);
    add_node(&ctl, "North");
    let file = Transfer::new(dir);
    file.export(&ctl, true);
    let mut incoming = file.payload();
    if reuse {
        let mut copy = incoming.manual_nodes[0].clone();
        copy.sync_id = new_sync_id().unwrap();
        incoming.manual_nodes.push(copy);
    }
    incoming.manual_nodes[0].name = "South".into();
    write_with_pass(&file.path, &incoming, &file.pass);
    (ctl, file)
}

#[test]
fn manual_rename_preserves_existing_protection_invariants() {
    let dir = tmp("sync-rename-protected");
    let (ctl, file) = protected_rename(&dir, false);
    let original = ctl.lock().settings.clone();
    for binding in ["strict", "cage", "guard", "optimized", "exit", "entry"] {
        {
            let mut g = ctl.lock();
            g.settings = original.clone();
            match binding {
                "strict" => {
                    g.settings.routing = ordinary_routing(&["North"]);
                    g.settings.routing.groups[0].fail_closed = true;
                }
                "cage" => g.settings.cages.push(Cage {
                    id: "local".into(),
                    enabled: true,
                    egress: CageEgress::Node("North".into()),
                    ..Default::default()
                }),
                "guard" | "optimized" => {
                    let tag = if binding == "optimized" {
                        g.settings.cf_ips = vec![CfIp { ip: "192.0.2.1".into(), ms: 4.0, mbps: None }];
                        let copy = Ctl::expanded_nodes(&g).pop().unwrap();
                        assert_ne!(copy.name, "North");
                        copy.name
                    } else {
                        "North".into()
                    };
                    g.settings.ai_guard.enabled = true;
                    g.settings.ai_guard.pinned_node_id = Some(tag);
                }
                "exit" => g.settings.isp.exit_node = Some("North".into()),
                "entry" => {
                    g.settings.routing = ordinary_routing(&["North"]);
                    g.settings.isp.enabled = true;
                    g.settings.isp.scope = "sources".into();
                    g.settings.isp.entry_sources = vec![MANUAL_SOURCE.into()];
                    g.settings.isp.entry_group = Some("route".into());
                }
                _ => unreachable!(),
            }
        }
        check_protected(&ctl, &file.path, &file.pass);
    }
}

#[test]
fn protected_manual_rename_to_its_current_runtime_alias_is_rejected() {
    let dir = tmp("sync-rename-protected-alias");
    let (ctl, _, _) = mk(&dir);
    let link = zeroize::Zeroizing::new(format!("trojan://{}@example.invalid:443#North", new_sync_id().unwrap()));
    ctl.import(&link, false, None).unwrap();
    add_node(&ctl, "North");
    let alias = ctl.manual_nodes().unwrap().tags.remove(0);
    assert_ne!(alias, "North");
    ctl.lock().settings.ai_guard.pinned_node_id = Some(alias.clone());
    let file = Transfer::new(&dir);
    file.export(&ctl, true);
    let mut renamed = file.payload();
    renamed.manual_nodes[0].name = alias;
    write_with_pass(&file.path, &renamed, &file.pass);
    check_protected(&ctl, &file.path, &file.pass);
}

#[test]
fn manual_rename_preserves_saved_profile_strict_bindings() {
    let dir = tmp("sync-rename-saved-pin");
    let (ctl, file) = protected_rename(&dir, false);
    {
        let mut g = ctl.lock();
        g.settings.routing = ordinary_routing(&["North"]);
        g.settings.routing.groups[0].fail_closed = true;
    }
    ctl.save_profile("Strict", None).unwrap();
    ctl.lock().settings.routing = Routing::default();
    check_protected(&ctl, &file.path, &file.pass);
}

#[test]
fn manual_rename_rejection_leaves_local_state_unchanged() {
    let dir = tmp("sync-rename-rejection");
    let (ctl, file) = protected_rename(&dir, true);
    {
        let mut g = ctl.lock();
        g.settings.ai_guard.enabled = true;
        g.settings.ai_guard.pinned_node_id = Some("North".into());
        g.settings.selected = Some("North".into());
        g.settings.favorite_nodes.push("North".into());
    }
    ctl.save_profile("Local", None).unwrap();
    let before = ctl.lock().settings.clone();
    let records = ctl.manual_nodes().unwrap();
    check_protected(&ctl, &file.path, &file.pass);
    drop(ctl);
    let (ctl, _, _) = mk(&dir);
    let after = ctl.manual_nodes().unwrap();
    assert!(records.sync_ids == after.sync_ids && records.nodes == after.nodes);
    assert!(before == ctl.lock().settings);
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

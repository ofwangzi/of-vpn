use super::*;
use ofvpn_core::rules::{GroupKind, RuleAction, RuleKind};

fn source(id: &str, url: &str) -> SyncSource {
    SyncSource {
        sync_id: id.into(),
        name: id.into(),
        kind: "third".into(),
        origin: "url".into(),
        format: "links".into(),
        enabled: true,
        in_auto: false,
        url: Some(url.into()),
        body: None,
        allow_insecure: false,
    }
}

fn sample() -> SyncPayload {
    SyncPayload {
        sources: vec![source("a", "https://example.invalid/sub"), source("b", "https://example.invalid/sub2")],
        ..Default::default()
    }
}

fn remote_options(preview: &SyncMergePreview) -> SyncApplyOptions {
    SyncApplyOptions {
        resolutions: preview.conflicts.iter().map(|c| (c.conflict_id.clone(), Resolution::UseRemote)).collect(),
    }
}

fn rule(id: &str) -> SyncRule {
    SyncRule {
        sync_id: id.into(),
        kind: RuleKind::Domain,
        value: format!("{id}.invalid"),
        action: RuleAction::Proxy,
        group: None,
        enabled: true,
        note: String::new(),
        os_specific: false,
    }
}

fn node() -> NodeRef {
    NodeRef {
        source_sync_id: "incoming".into(),
        name: "test".into(),
        protocol: "trojan".into(),
        host: "example.invalid".into(),
        port: 443,
        manual_sync_id: None,
    }
}

#[test]
fn first_union_dedupes_only_normalized_url_and_kind_and_remaps_nested_references() {
    let local = sample();
    let mut remote = SyncPayload::default();
    remote.sources.push(source("incoming", "https://EXAMPLE.invalid:443/sub#label"));
    let mut own = source("own", "https://example.invalid/sub");
    own.kind = "self".into();
    remote.sources.push(own);
    remote.sources.push(source("different", "https://example.invalid/sub?test=1"));
    remote.favorites.push(node());
    remote.routing.groups.push(SyncGroup {
        sync_id: "g".into(),
        name: "strict".into(),
        kind: GroupKind::Fallback,
        members: vec![node()],
        manual_member: Some(node()),
        fail_closed: true,
    });
    let mut r = rule("r");
    r.group = Some(GroupRef::Custom("g".into()));
    remote.routing.rules.push(r);
    remote.profiles.push(SyncProfile {
        sync_id: "p".into(),
        name: "Work".into(),
        sources: vec!["incoming".into()],
        selected: Some(node()),
        cn_direct: true,
        routing: remote.routing.clone(),
    });
    remote.pending_templates.ai_guard = Some(PendingAiGuardTemplate {
        protected_services: vec![],
        block_telemetry: true,
        egress: Some(EgressIntent::Node(node())),
    });
    let result = merge(&local, &remote, None, false, &Default::default());
    let p = &result.payload;
    assert_eq!(p.sources.len(), 4);
    assert_eq!(p.sources[0].name, "a");
    assert_eq!(result.preview.conflicts.len(), 1);
    assert_eq!(result.preview.conflicts[0].default, Resolution::KeepLocal);
    assert!(result.preview.deleted.is_empty());
    assert_eq!(p.favorites[0].source_sync_id, "a");
    assert_eq!(p.profiles[0].sources, ["a"]);
    assert_eq!(p.profiles[0].selected.as_ref(), Some(&p.favorites[0]));
    assert_eq!(p.profiles[0].routing.groups[0].manual_member.as_ref(), Some(&p.favorites[0]));
    assert_eq!(p.pending_templates.ai_guard.as_ref().unwrap().egress, Some(EgressIntent::Node(p.favorites[0].clone())));
    assert!(p.routing.groups[0].fail_closed);
    assert!(result.preview.missing_refs.iter().any(|v| v.kind == SyncKind::Rule));
    assert!(!serde_json::to_string(&result.preview).unwrap().contains("/sub"));
    let opts = remote_options(&result.preview);
    let mut migrated = local.clone();
    migrated.sources[0].sync_id = "assigned-later".into();
    let chosen = merge(&migrated, &remote, None, false, &opts);
    assert_eq!(chosen.payload.sources[0].name, "incoming");
    assert_eq!(chosen.payload.sources[0].sync_id, "assigned-later");
}

#[test]
fn three_way_disjoint_same_item_and_edit_delete_in_both_directions() {
    let b = sample();
    let mut l = b.clone();
    let mut r = b.clone();
    l.sources[0].name = "local".into();
    r.sources[1].name = "remote".into();
    let m = merge(&l, &r, Some(&b), false, &Default::default());
    assert!(m.preview.conflicts.is_empty());
    assert_eq!(m.payload.sources[0].name, "local");
    assert_eq!(m.payload.sources[1].name, "remote");
    r.sources[0].name = "also remote".into();
    let m = merge(&l, &r, Some(&b), false, &Default::default());
    assert_eq!(m.preview.conflicts.len(), 1);
    assert_eq!(m.payload.sources[0].name, "local");
    r.sources.remove(0);
    let m = merge(&l, &r, Some(&b), false, &Default::default());
    assert_eq!(m.preview.conflicts[0].remote_summary, "Deleted");
    assert_eq!(m.payload.sources.len(), 2);
    assert_eq!(merge(&l, &r, Some(&b), false, &remote_options(&m.preview)).payload.sources.len(), 1);
    let m = merge(&r, &l, Some(&b), false, &Default::default());
    assert_eq!(m.preview.conflicts[0].local_summary, "Deleted");
    assert_eq!(m.payload.sources.len(), 1);
    assert_eq!(merge(&r, &l, Some(&b), false, &remote_options(&m.preview)).payload.sources.len(), 2);
}

#[test]
fn omissions_tombstones_and_mass_deletes() {
    let mut b = sample();
    for i in 0..5 {
        b.sources.push(source(&format!("s{i}"), &format!("https://example.invalid/{i}")));
    }
    let mut gone = SyncPayload::default();
    let first = preview_merge(&b, &gone, None, false);
    assert!(first.deleted.is_empty() && !first.mass_delete_warning);
    let subsequent = preview_merge(&b, &gone, Some(&b), false);
    assert_eq!(subsequent.deleted.len(), 7);
    assert!(subsequent.mass_delete_warning);
    gone.record_deletions(&b, 10, 3, "test-device");
    gone.record_deletions(&b, 10, 3, "test-device");
    assert_eq!(gone.tombstones.len(), 7);
    for (local, remote) in [(&b, &gone), (&gone, &b)] {
        let merged = merge(local, remote, None, false, &Default::default());
        assert!(merged.payload.sources.is_empty());
        assert_eq!(merged.payload.tombstones.len(), 7);
    }
    let mut edited = b.clone();
    edited.sources[0].name = "changed".into();
    let result = merge(&edited, &gone, Some(&b), false, &Default::default());
    assert_eq!(result.preview.conflicts.len(), 1);
    assert_eq!(result.payload.tombstones.len(), 6);
    gone.prune_tombstones(9 + TOMBSTONE_RETENTION_SECS);
    assert_eq!(gone.tombstones.len(), 7);
    gone.prune_tombstones(10 + TOMBSTONE_RETENTION_SECS);
    assert!(gone.tombstones.is_empty());
}

#[test]
fn simultaneous_rule_edits_expose_a_single_order_choice() {
    let mut b = sample();
    b.routing.rules = vec![rule("a"), rule("b"), rule("c")];
    let mut l = b.clone();
    l.routing.rules.swap(0, 1);
    let mut r = b.clone();
    r.routing.rules.swap(1, 2);
    let m = merge(&l, &r, Some(&b), false, &Default::default());
    assert_eq!(m.preview.conflicts.len(), 1);
    assert_eq!(m.preview.conflicts[0].kind, SyncKind::RuleOrder);
    assert_eq!(m.payload.routing, l.routing);
    assert_eq!(merge(&l, &r, Some(&b), false, &remote_options(&m.preview)).payload.routing, r.routing);
    let one = merge(&b, &r, Some(&b), false, &Default::default());
    assert!(one.preview.conflicts.is_empty());
    assert_eq!(one.payload.routing, r.routing);
}

#[test]
fn quarantine_and_redaction_do_not_delete_or_clear_existing_content() {
    let b = sample();
    let mut remote = b.clone();
    remote.sources[0].url = Some("http://example.invalid/sub".into());
    remote.sources[1].url = None;
    let mut insecure = source("bad", "https://example.invalid/unsafe");
    insecure.allow_insecure = true;
    remote.sources.push(insecure);
    remote.manual_nodes.push(SyncManualNode {
        sync_id: "m".into(),
        name: "m".into(),
        host: "example.invalid".into(),
        port: 443,
        protocol: "trojan".into(),
        credentials: None,
        allow_insecure: true,
    });
    let skipped = merge(&b, &remote, Some(&b), false, &Default::default());
    assert_eq!(skipped.preview.skipped_unsafe.len(), 3);
    assert!(skipped.payload.sources == b.sources && skipped.payload.manual_nodes.is_empty());
    let allowed = merge(&b, &remote, Some(&b), true, &Default::default());
    assert_eq!(allowed.preview.skipped_unsafe.len(), 2);
    assert!(allowed.payload.sources[0].url.as_ref().unwrap().starts_with("http:"));
    let mut raw = serde_json::to_value(&remote).unwrap();
    raw["sources"][0]["allowInsecure"] = true.into();
    let malicious: SyncPayload = serde_json::from_value(raw).unwrap();
    assert!(malicious.sources[0].allow_insecure);
    assert!(!serde_json::to_string(&malicious).unwrap().contains("allow_insecure"));
}

#[test]
fn normalized_duplicates_keep_the_local_url_and_three_way_keeps_distinct_ids() {
    let mut first = sample();
    let mut remote = first.clone();
    remote.sources[0].url = Some("https://EXAMPLE.invalid:443/sub#test".into());
    remote.sources[0].sync_id = "other".into();
    let m = merge(&first, &remote, None, false, &Default::default());
    assert!(m.preview.conflicts.is_empty());
    assert!(m.payload.sources == first.sources);
    first.sources[1].url = first.sources[0].url.clone();
    let m = merge(&first, &first, Some(&first), false, &Default::default());
    assert!(m.preview.deleted.is_empty());
    assert!(m.payload.sources == first.sources);
}

#[test]
fn insecure_tls_and_inline_contents_are_quarantined() {
    use ofvpn_core::node::{NodeKind, Tls, Transport};
    let mut remote = SyncPayload::default();
    let mut inline = source("unsafe", "https://example.invalid/test");
    inline.origin = "inline".into();
    inline.url = None;
    inline.body=Some("proxies:\n - {name: test, type: trojan, server: example.invalid, port: 443, password: test-only, skip-cert-verify: true}".into());
    let report = ofvpn_core::subscription::parse_any(inline.body.as_deref().unwrap()).unwrap().1;
    assert!(report.nodes[0].is_insecure());
    remote.sources.push(inline);
    remote.manual_nodes.push(SyncManualNode {
        sync_id: "test".into(),
        name: "test".into(),
        host: "example.invalid".into(),
        port: 443,
        protocol: "trojan".into(),
        allow_insecure: false,
        credentials: Some(NodeKind::Trojan {
            password: "test-only".into(),
            tls: Tls { insecure: true, ..Default::default() },
            transport: Transport::Tcp,
        }),
    });
    let m = merge(&SyncPayload::default(), &remote, None, true, &Default::default());
    assert_eq!(m.preview.skipped_unsafe.len(), 2);
    assert!(m.payload.sources.is_empty() && m.payload.manual_nodes.is_empty());
}

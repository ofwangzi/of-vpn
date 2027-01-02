use super::{
    model::*,
    publication::{Redactions, ReferenceNames},
    SyncResult, INVALID_PAYLOAD,
};
use crate::{
    manual::{ManualRecord, MANUAL_SOURCE},
    settings::{Settings, SourceMeta},
};
use ofvpn_core::{
    cage::CageEgress,
    node::Node,
    rules::{PolicyGroup, Routing, RuleKind},
    singbox::TAG_ISP,
};
use std::collections::{BTreeMap, HashMap, HashSet};

fn identity(id: &Option<String>) -> SyncResult<String> {
    id.clone().ok_or(INVALID_PAYLOAD)
}

pub(crate) fn group_ref(g: &PolicyGroup, settings: &Settings) -> Option<GroupRef> {
    match &g.source_subscription {
        Some(owner) => Some(GroupRef::Subscription {
            source_sync_id: settings.source(owner)?.sync_id.clone()?,
            name_hash: g.id.strip_prefix("clash-")?.split('-').next()?.into(),
        }),
        None => Some(GroupRef::Custom(g.sync_id.clone()?)),
    }
}

impl NodeRef {
    pub(crate) fn new(source_sync_id: &str, name: &str, node: &Node, manual_sync_id: Option<String>) -> Self {
        Self {
            source_sync_id: source_sync_id.into(),
            name: name.into(),
            protocol: node.protocol().into(),
            host: node.server.clone(),
            port: node.port,
            manual_sync_id,
        }
    }
}

/// A runtime tag must identify exactly one endpoint. Never use just a name
/// (including an alias, CF-derived name or a tag from another source).
pub(crate) fn node_index(
    settings: &Settings,
    parsed: &BTreeMap<String, Vec<Node>>,
    manual: &[ManualRecord],
) -> Vec<(String, NodeRef)> {
    let mut index = Vec::new();
    let mut seen = HashSet::new();
    let mut ambiguous = HashSet::new();
    for source in &settings.sources {
        let Some(id) = source.sync_id.as_deref() else { continue };
        let aliases: HashMap<_, _> = source.tag_aliases.iter().map(|(raw, tag)| (tag, raw)).collect();
        for n in parsed.get(&source.id).into_iter().flatten() {
            let name = aliases.get(&n.name).copied().unwrap_or(&n.name);
            let manual_id = if source.id == MANUAL_SOURCE {
                manual.iter().find(|r| r.node.name == *name).and_then(|r| r.sync_id.clone())
            } else {
                None
            };
            if !seen.insert(&n.name) {
                ambiguous.insert(&n.name);
            }
            index.push((n.name.clone(), NodeRef::new(id, name, n, manual_id)));
        }
    }
    index.retain(|(tag, _)| !ambiguous.contains(tag));
    // Rank before masking, by the source-local name, just as inline_refs does.
    // Keep this order even when the labels themselves change during merge.
    index.sort_unstable_by(|(_, a), (_, b)| a.name.cmp(&b.name));
    index
}

struct Projection<'a> {
    settings: &'a Settings,
    nodes: HashMap<&'a str, &'a NodeRef>,
}

impl Projection<'_> {
    fn node(&self, tag: &str) -> NodeRef {
        self.nodes.get(tag).copied().cloned().unwrap_or_else(|| NodeRef {
            name: tag.into(),
            source_sync_id: String::new(),
            protocol: String::new(),
            host: String::new(),
            port: 0,
            manual_sync_id: None,
        })
    }

    fn routing(&self, routing: &Routing) -> SyncResult<SyncRouting> {
        let mut out = SyncRouting::default();
        let group = |id: &String| {
            routing
                .groups
                .iter()
                .find(|g| &g.id == id)
                .and_then(|g| group_ref(g, self.settings))
                .unwrap_or_else(|| GroupRef::Custom(String::new()))
        };
        for g in routing.groups.iter().filter(|g| g.source_subscription.is_none()) {
            out.groups.push(SyncGroup {
                sync_id: identity(&g.sync_id)?,
                name: g.name.clone(),
                kind: g.kind,
                members: g.members.iter().map(|n| self.node(n)).collect(),
                manual_member: g.manual_member.as_deref().map(|n| self.node(n)),
                fail_closed: g.fail_closed,
            });
        }
        for r in &routing.rules {
            out.rules.push(SyncRule {
                sync_id: identity(&r.sync_id)?,
                kind: r.kind,
                value: r.value.clone(),
                action: r.action,
                group: r.group.as_ref().map(group),
                enabled: r.enabled,
                note: r.note.clone(),
                os_specific: r.kind == RuleKind::ProcessPath,
            });
        }
        for r in &routing.rule_sets {
            out.rule_sets.push(SyncRuleSet {
                id: r.id.clone(),
                enabled: r.enabled,
                action: r.action,
                group: r.group.as_ref().map(group),
            });
        }
        Ok(out)
    }
}

/// Project a snapshot after ensure_sync_ids. The two accessors are separated
/// so even a warm URL cache cannot be mistaken for portable source material.
pub fn project_payload(
    settings: &Settings,
    parsed: &BTreeMap<String, Vec<Node>>,
    manual: &[ManualRecord],
    options: SyncExportOptions,
    mut url: impl FnMut(&SourceMeta) -> SyncResult<Option<String>>,
    mut inline: impl FnMut(&SourceMeta) -> SyncResult<Option<String>>,
) -> SyncResult<SyncPayload> {
    let index = node_index(settings, parsed, manual);
    let view = Projection { settings, nodes: index.iter().map(|(tag, n)| (tag.as_str(), n)).collect() };
    let mut out = SyncPayload {
        secrets_excluded: !options.include_secrets,
        local_aliases: settings.sync_aliases.clone(),
        ..Default::default()
    };
    for s in &settings.sources {
        let sync_id = identity(&s.sync_id)?;
        let origin = if s.id == MANUAL_SOURCE { "manual" } else { s.origin.as_str() };
        let (url, body) = match origin {
            "url" if options.include_secrets => (url(s)?, None),
            "inline" if options.include_secrets => (None, inline(s)?),
            "url" | "inline" | "manual" => (None, None),
            _ => return Err(INVALID_PAYLOAD),
        };
        out.sources.push(SyncSource {
            sync_id,
            name: s.name.clone(),
            kind: if s.is_own() { "self" } else { "third" }.into(),
            origin: origin.into(),
            format: s.format.clone(),
            enabled: s.enabled,
            in_auto: s.in_auto,
            url,
            body,
            allow_insecure: false,
        });
    }
    for r in manual {
        let n = &r.node;
        out.manual_nodes.push(SyncManualNode {
            sync_id: identity(&r.sync_id)?,
            name: n.name.clone(),
            host: n.server.clone(),
            port: n.port,
            protocol: n.protocol().into(),
            credentials: options.include_secrets.then(|| n.kind.clone()),
            allow_insecure: false,
        });
    }
    out.favorites = settings.favorite_nodes.iter().map(|tag| view.node(tag)).collect();
    out.routing = view.routing(&settings.routing)?;
    for p in &settings.profiles {
        out.profiles.push(SyncProfile {
            sync_id: identity(&p.sync_id)?,
            name: p.name.clone(),
            cn_direct: p.routing.cn_direct,
            sources: p.sources.iter().filter_map(|s| settings.source(s)?.sync_id.clone()).collect(),
            selected: p.selected.as_deref().map(|t| view.node(t)),
            routing: view.routing(&p.routing)?,
        });
    }
    if options.include_ui_prefs {
        out.ui_prefs = Some(UiPrefs {
            language: settings.language.clone(),
            theme: settings.theme.clone(),
            ui_style: settings.ui_style.clone(),
            node_sort: settings.node_sort.clone(),
            sub_refresh_interval: settings.sub_refresh_interval.clone(),
        });
    }
    for cage in &settings.cages {
        let egress = match &cage.egress {
            CageEgress::IspExit => EgressIntent::IspExit,
            CageEgress::Node(tag) => EgressIntent::Node(view.node(tag)),
        };
        out.pending_templates.isolation.push(PendingIsolationTemplate {
            sync_id: identity(&cage.sync_id)?,
            preset: cage.preset.clone(),
            egress,
            process_bound: cage.process_bound,
        });
    }
    let ai = &settings.ai_guard;
    if ai != &Default::default() {
        out.pending_templates.ai_guard = Some(PendingAiGuardTemplate {
            protected_services: ai.services.iter().filter_map(|(id, on)| on.then_some(*id)).collect(),
            block_telemetry: ai.block_telemetry,
            egress: ai.pinned_node_id.as_deref().map(|t| {
                if t == TAG_ISP {
                    EgressIntent::IspExit
                } else {
                    EgressIntent::Node(view.node(t))
                }
            }),
        });
    }
    out.local_nodes = index.into_iter().map(|(_, n)| n).collect();
    out.local_provider_groups = settings
        .routing
        .groups
        .iter()
        .filter(|g| g.source_subscription.is_some())
        .filter_map(|g| group_ref(g, settings))
        .collect();
    // Cached and inline nodes can supply credentials pasted into a label
    // even when the export has no permission to fetch a URL or body.
    let mut labels = Redactions::default();
    labels.include_nodes(parsed.values().flatten().map(|n| &n.kind));
    labels.include_nodes(manual.iter().map(|r| &r.node.kind));
    out.sanitize(labels, ReferenceNames::Raw, None);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::ensure_sync_ids;
    use ofvpn_core::node::NodeKind;
    use serde_json::json;

    #[test]
    fn allowlist_applies_recursively_and_without_credentials() {
        let mut settings: Settings = serde_json::from_value(json!({
            "sources":[{"id":"local","name":"Work","allowInsecure":true,"lastError":"local-only",
                "tagAliases":{"Tokyo":"Tokyo (2)"}}, {"id":"paste","origin":"inline"},
                {"id":"manual","origin":"inline"}],
            "allowHttpSubscriptions":true,"autostart":true,"autoConnectOnStart":true,
            "clipboardSeen":"local-only","lastListen":"local-only","lastConnectedLine":"local-only",
            "favoriteNodes":["Tokyo (2)"],"language":"en","nodeSort":"latency",
            "profiles":[{"id":"p","name":"work","sources":["local"],"selected":"Tokyo (2)",
                "dns":{"hijack":true,"realIpDomains":["local-only.invalid"]}}],
            "routing":{"groups":[{"id":"g","name":"fixed","type":"fallback","members":["Tokyo (2)"],
                "manualMember":"Tokyo (2)","failClosed":true},
                {"id":"imported","sourceSubscription":"local","name":"local-only","type":"auto","members":["x"]}],
                "rules":[{"id":"r","kind":"processPath","value":r"C:\test.exe","action":"proxy","group":"g"}],
                "ruleSets":[{"id":"test","enabled":true,"action":"reject"}]},
            "aiGuard":{"enabled":true,"pinned_node_id":"Tokyo (2)","pinned_egress_ip":"192.0.2.1"},
            "cages":[{"id":"c","enabled":true,"egress":"ispExit","preset":"custom","pinnedIp":"192.0.2.1"}]
        }))
        .unwrap();
        let node: Node = serde_json::from_value(json!({"name":"Tokyo (2)","server":"example.invalid","port":443,
            "kind":{"protocol":"shadowsocks","method":"aes-128-gcm","password":"test-downloaded-only"}}))
        .unwrap();
        let mut manual_node = node.clone();
        manual_node.name = "manual test".into();
        manual_node.kind = NodeKind::Shadowsocks { method: "aes-128-gcm".into(), password: "test-manual-only".into() };
        let mut records = [ManualRecord { sync_id: None, node: manual_node }];
        ensure_sync_ids(&mut settings, &mut records).unwrap();
        let parsed = BTreeMap::from([("local".into(), vec![node])]);
        let payload = project_payload(
            &settings,
            &parsed,
            &records,
            SyncExportOptions::default(),
            |s| {
                assert_eq!(s.id, "local");
                Ok(Some("https://example.invalid/sub".into()))
            },
            |s| {
                assert_eq!(s.id, "paste");
                Ok(Some("test-inline-only".into()))
            },
        )
        .unwrap();
        let serialized = serde_json::to_string(&payload).unwrap();
        for banned in [
            "local-only",
            "test-downloaded-only",
            "Tokyo (2)",
            "192.0.2.1",
            "allowInsecure",
            "allow_insecure",
            "http_subscriptions",
            "tagAliases",
            "traffic",
            "dns",
            "hijack",
            "hotkeys",
            "cf_",
            "autostart",
            "auto_connect",
            "verified",
            "pinned_ip",
            "cage_ports",
            "clash_secret",
            "upload_key",
            "isp_password",
            "node_ips",
            "node_dns",
            "clipboard",
            "local_nodes",
            "last_listen",
            "webdav",
            "vault_key",
        ] {
            assert!(!serialized.contains(banned), "{banned}");
        }
        for expected in ["https://example.invalid/sub", "test-inline-only", "test-manual-only"] {
            assert!(serialized.contains(expected));
        }
        assert_eq!(payload.favorites[0].name, "Tokyo");
        assert_eq!(payload.favorites[0].source_sync_id, payload.sources[0].sync_id);
        assert_eq!(payload.profiles[0].selected.as_ref(), Some(&payload.favorites[0]));
        assert_eq!(payload.profiles[0].sources, [payload.sources[0].sync_id.clone()]);
        assert_eq!(payload.routing.groups.len(), 1);
        assert_eq!(payload.routing.groups[0].manual_member.as_ref(), Some(&payload.favorites[0]));
        assert!(payload.routing.groups[0].fail_closed && payload.routing.rules[0].os_specific);
        assert_eq!(payload.routing.rule_sets.len(), 1);
        assert!(payload.ui_prefs.is_none());
        let templates = serde_json::to_string(&payload.pending_templates).unwrap();
        assert!(!templates.contains("enabled"));
        assert_eq!(payload.pending_templates.isolation.len(), 1);
        assert!(payload.pending_templates.ai_guard.is_some());
        let redacted = project_payload(
            &settings,
            &parsed,
            &records,
            SyncExportOptions { include_ui_prefs: true, include_secrets: false },
            |_| panic!("read URL"),
            |_| panic!("read body"),
        )
        .unwrap();
        assert_eq!(redacted.ui_prefs.as_ref().unwrap().language, "en");
        let text = serde_json::to_string(&redacted).unwrap();
        for banned in ["test-manual-only", "credentials", "/sub", "test-inline-only", "password"] {
            assert!(!text.contains(banned), "{banned}");
        }
    }
}

//! Normalize only decrypted values. Identity remapping must cover nested
//! profiles and security intents as well as top-level favorites and pins.
use super::{
    merge::{Aliases, SyncChange, SyncMergePreview},
    model::*,
};
use crate::manual;
use ofvpn_core::{
    rules::RuleKind,
    subscription::{parse_any, validate_subscription_url},
};
use std::collections::{HashMap, HashSet};

fn change(kind: SyncKind, id: &str, label: &str) -> SyncChange {
    SyncChange { kind, sync_id: id.into(), label: label.into() }
}

fn identity(s: &SyncSource) -> Option<(String, String, String)> {
    let endpoint = match s.origin.as_str() {
        "url" => {
            let mut url = validate_subscription_url(s.url.as_deref()?, true).ok()?;
            url.set_fragment(None);
            url.to_string()
        }
        "manual" => String::new(),
        _ => return None,
    };
    Some((s.kind.clone(), s.origin.clone(), endpoint))
}

fn unsafe_source(s: &SyncSource, http: bool) -> bool {
    if s.allow_insecure {
        return true;
    }
    match s.origin.as_str() {
        "url" => {
            s.body.is_some()
                || s.url
                    .as_ref()
                    .is_some_and(|v| v.len() > 2560 || v.trim() != v || validate_subscription_url(v, http).is_err())
        }
        "inline" => {
            s.url.is_some()
                || s.body.as_ref().is_some_and(|body| {
                    body.len() > crate::ctl::MAX_IMPORT
                        || manual::is_manual_body(body)
                        || parse_any(body).map_or(true, |(_, report)| {
                            report.nodes.is_empty() || report.nodes.iter().any(|n| n.is_insecure())
                        })
                })
        }
        "manual" => s.url.is_some() || s.body.is_some() || s.kind != "third",
        _ => true,
    }
}

fn remap(payload: &mut SyncPayload, sources: &HashMap<String, String>, manual: &HashMap<String, String>) {
    let source = |id: &mut String| {
        if let Some(local) = sources.get(id) {
            id.clone_from(local)
        }
    };
    let node = |n: &mut NodeRef| {
        source(&mut n.source_sync_id);
        if let Some(id) = &mut n.manual_sync_id {
            if let Some(local) = manual.get(id) {
                id.clone_from(local);
            }
        }
    };
    for n in &mut payload.favorites {
        node(n);
    }
    for p in &mut payload.profiles {
        for id in &mut p.sources {
            source(id);
        }
        if let Some(n) = &mut p.selected {
            node(n);
        }
    }
    for routing in std::iter::once(&mut payload.routing).chain(payload.profiles.iter_mut().map(|p| &mut p.routing)) {
        for g in &mut routing.groups {
            for n in g.members.iter_mut().chain(g.manual_member.iter_mut()) {
                node(n);
            }
        }
        for target in
            routing.rules.iter_mut().map(|r| &mut r.group).chain(routing.rule_sets.iter_mut().map(|r| &mut r.group))
        {
            if let Some(GroupRef::Subscription { source_sync_id, .. }) = target {
                source(source_sync_id);
            }
        }
    }
    let templates = &mut payload.pending_templates;
    for target in templates
        .isolation
        .iter_mut()
        .map(|c| &mut c.egress)
        .chain(templates.ai_guard.iter_mut().filter_map(|a| a.egress.as_mut()))
    {
        if let EgressIntent::Node(n) = target {
            node(n);
        }
    }
}

pub(super) fn prepare(
    local: &SyncPayload,
    remote: &mut SyncPayload,
    first: bool,
    http: bool,
    preview: &mut SyncMergePreview,
) -> Aliases {
    let mut aliases = Aliases::new();
    let mut sources = HashMap::new();
    let mut manual = HashMap::new();
    let mut known = HashMap::new();
    let mut seen = HashSet::new();
    for s in &local.sources {
        if let Some(k) = identity(s) {
            known.entry(k).or_insert(&s.sync_id);
        }
    }
    let mut incoming = HashMap::new();
    remote.sources.retain_mut(|s| {
        let existing = local.sources.iter().find(|old| old.sync_id == s.sync_id);
        if unsafe_source(s, http) || existing.is_some_and(|old| old.origin != s.origin || old.kind != s.kind) {
            preview.skipped_unsafe.push(change(SyncKind::Source, &s.sync_id, &s.name));
            // Quarantine is an absence of change even with a merge base.
            if let Some(old) = existing {
                *s = old.clone();
                return true;
            }
            return false;
        }
        if let Some(k) = identity(s) {
            if (first || s.origin == "manual") && existing.is_none() {
                if let Some(&id) = known.get(&k) {
                    aliases.insert((SyncKind::Source, id.clone()), s.sync_id.clone());
                    sources.insert(s.sync_id.clone(), id.clone());
                    s.sync_id.clone_from(id);
                }
            }
            // With a common ancestor, independent IDs may legitimately
            // share an endpoint. Collapsing them would fabricate a deletion.
            if first {
                match incoming.entry(k) {
                    std::collections::hash_map::Entry::Occupied(prior) => {
                        sources.insert(s.sync_id.clone(), String::clone(prior.get()));
                        return false;
                    }
                    std::collections::hash_map::Entry::Vacant(slot) => {
                        slot.insert(s.sync_id.clone());
                    }
                }
            }
        }
        if !seen.insert(s.sync_id.clone()) {
            return false;
        }
        if let Some(old) = local.sources.iter().find(|old| old.sync_id == s.sync_id) {
            if s.url.is_none() || (first && identity(s) == identity(old)) {
                // Equivalent spelling/fragment differences must not evict
                // the device's downloaded cache or prompt for a conflict.
                s.url.clone_from(&old.url);
            }
            if s.body.is_none() {
                s.body.clone_from(&old.body);
            }
        }
        if s.origin != "manual" && s.url.is_none() && s.body.is_none() {
            s.enabled = false;
            preview.missing_refs.push(change(SyncKind::Source, &s.sync_id, "Missing source content"));
        }
        true
    });
    remote.manual_nodes.retain_mut(|n| {
        let mut existing = local.manual_nodes.iter().find(|old| old.sync_id == n.sync_id);
        if first && existing.is_none() {
            existing = local.manual_nodes.iter().find(|old| old.name == n.name);
            if let Some(old) = existing {
                aliases.insert((SyncKind::ManualNode, old.sync_id.clone()), n.sync_id.clone());
                manual.insert(n.sync_id.clone(), old.sync_id.clone());
                n.sync_id.clone_from(&old.sync_id);
            }
        }
        let unsafe_node = n.allow_insecure
            || n.node().is_some_and(|node| {
                node.protocol() != n.protocol || node.is_insecure() || manual::normalize_node(node).is_err()
            });
        if unsafe_node || n.credentials.is_none() {
            if unsafe_node {
                preview.skipped_unsafe.push(change(SyncKind::ManualNode, &n.sync_id, &n.name));
            } else {
                preview.missing_refs.push(change(SyncKind::ManualNode, &n.sync_id, "Missing credentials"));
            }
            if let Some(old) = existing {
                *n = old.clone();
                return true;
            }
            return false;
        }
        true
    });
    for r in &mut remote.routing.rules {
        r.os_specific = r.kind == RuleKind::ProcessPath;
        if first && !local.routing.rules.iter().any(|v| v.sync_id == r.sync_id) {
            if let Some(old) =
                local.routing.rules.iter().find(|v| v.kind == r.kind && v.value.eq_ignore_ascii_case(&r.value))
            {
                aliases.insert((SyncKind::Rule, old.sync_id.clone()), r.sync_id.clone());
                r.sync_id.clone_from(&old.sync_id);
            }
        }
    }
    remap(remote, &sources, &manual);
    aliases
}

fn available_nodes(local: &SyncPayload, payload: &SyncPayload) -> HashSet<NodeRef> {
    let mut known = HashSet::new();
    for s in &payload.sources {
        match s.origin.as_str() {
            "manual" => {
                for n in &payload.manual_nodes {
                    if let Some(node) = n.node() {
                        known.insert(NodeRef::new(&s.sync_id, &n.name, &node, Some(n.sync_id.clone())));
                    }
                }
            }
            "inline" => {
                if let Some((_, report)) = s.body.as_deref().and_then(|v| parse_any(v).ok()) {
                    for n in report.nodes {
                        known.insert(NodeRef::new(&s.sync_id, &n.name, &n, None));
                    }
                }
            }
            "url" if local.sources.iter().any(|old| old.sync_id == s.sync_id && old.url == s.url) => {
                known.extend(local.local_nodes.iter().filter(|n| n.source_sync_id == s.sync_id).cloned());
            }
            _ => {}
        }
    }
    known
}

pub(super) fn missing(local: &SyncPayload, payload: &SyncPayload, preview: &mut SyncMergePreview) {
    let nodes = available_nodes(local, payload);
    let missing = |n: &NodeRef| !nodes.contains(n);
    let refs = &mut preview.missing_refs;
    for n in payload.favorites.iter().filter(|n| missing(n)) {
        refs.push(change(SyncKind::Favorite, &n.source_sync_id, &n.name));
    }
    for p in &payload.profiles {
        if p.sources.iter().any(|id| !payload.sources.iter().any(|s| s.sync_id == *id))
            || p.selected.as_ref().is_some_and(missing)
        {
            refs.push(change(SyncKind::Profile, &p.sync_id, &p.name));
        }
    }
    for table in std::iter::once(&payload.routing).chain(payload.profiles.iter().map(|p| &p.routing)) {
        let mut resolved = HashSet::new();
        for g in &table.groups {
            if g.members.iter().chain(&g.manual_member).any(missing) {
                refs.push(change(SyncKind::Group, &g.sync_id, &g.name));
            } else {
                resolved.insert(&g.sync_id);
            }
        }
        let absent = |g: &GroupRef| match g {
            GroupRef::Custom(id) => !resolved.contains(id),
            GroupRef::Subscription { source_sync_id, .. } => {
                local.local_provider_groups.iter().filter(|known| *known == g).count() != 1
                    || !payload.sources.iter().any(|s| {
                        &s.sync_id == source_sync_id
                            && local
                                .sources
                                .iter()
                                .any(|old| old.sync_id == s.sync_id && old.url == s.url && old.body == s.body)
                    })
            }
        };
        for r in &table.rules {
            if r.kind == RuleKind::ProcessPath {
                refs.push(change(SyncKind::Rule, &r.sync_id, "OS-specific process path"));
            }
            if r.group.as_ref().is_some_and(absent) {
                refs.push(change(SyncKind::Rule, &r.sync_id, "Unresolved group"));
            }
        }
        for r in &table.rule_sets {
            if r.group.as_ref().is_some_and(absent) {
                refs.push(change(SyncKind::RuleSet, &r.id, "Unresolved group"));
            }
        }
    }
    for c in &preview.pending_templates.isolation {
        if matches!(&c.egress,EgressIntent::Node(n) if missing(n)) {
            refs.push(change(SyncKind::Isolation, &c.sync_id, "Missing egress"));
        }
    }
    if matches!(preview.pending_templates.ai_guard.as_ref().and_then(|ai|ai.egress.as_ref()),Some(EgressIntent::Node(n)) if missing(n))
    {
        refs.push(change(SyncKind::AiGuard, "ai_guard", "Missing egress"));
    }
}

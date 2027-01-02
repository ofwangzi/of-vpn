//! Normalize only decrypted values. Identity remapping must cover nested
//! profiles and security intents as well as top-level favorites and pins.
use super::{
    merge::{favorite_id, manual_favorite_id, Aliases, SyncChange, SyncMergePreview},
    model::*,
    SyncResult, INVALID_PAYLOAD,
};
use crate::manual;
use ofvpn_core::{
    node::Node,
    rules::RuleKind,
    subscription::{parse_any, validate_subscription_url},
};
use std::collections::{BTreeMap, HashMap, HashSet};
use zeroize::{Zeroize, Zeroizing};

fn change(kind: SyncKind, id: &str, label: &str) -> SyncChange {
    SyncChange { kind, sync_id: id.into(), label: label.into() }
}

// Consume the parser's allocation so there is no ordinary String copy of a
// normalized subscription URL, including when reconciliation exits early.
fn endpoint(s: &SyncSource) -> Option<Zeroizing<String>> {
    match s.origin.as_str() {
        "url" => {
            let mut url = validate_subscription_url(s.url.as_deref()?, true).ok()?;
            url.set_fragment(None);
            Some(Zeroizing::new(url.into()))
        }
        "manual" => Some(Zeroizing::new(String::new())),
        _ => None,
    }
}

type IdMap = BTreeMap<String, String>;

/// Reserve exact and durable matches (including deletes) before consulting
/// mutable attributes. No two rows may ever acquire the same identity.
fn match_ids<'a>(
    local: impl Iterator<Item = (&'a str, usize)>,
    remote: impl Iterator<Item = (&'a str, Option<usize>)>,
    known: &mut IdMap,
    equivalent: impl Fn(usize, usize) -> bool,
) -> SyncResult<()> {
    let local: HashMap<_, _> = local.collect();
    let mut reserved = HashSet::new();
    let mut unmatched = Vec::new();
    for (id, index) in remote {
        if let Some(target) = known.get(id) {
            if local.contains_key(id) || !reserved.insert(target.clone()) {
                return Err(INVALID_PAYLOAD);
            }
        } else if index.is_none() || local.contains_key(id) {
            if !reserved.insert(id.to_owned()) {
                return Err(INVALID_PAYLOAD);
            }
        } else if let Some(index) = index {
            unmatched.push((id, index));
        }
    }
    let mut matched = HashSet::new();
    for (id, index) in unmatched {
        let mut candidates = local.iter().filter(|&(&key, &i)| !reserved.contains(key) && equivalent(i, index));
        if let Some((&target, _)) = candidates.next() {
            if candidates.next().is_some() || !matched.insert(target) || known.contains_key(target) {
                return Err(INVALID_PAYLOAD);
            }
            known.insert(id.to_owned(), target.to_owned());
        }
    }
    Ok(())
}

// Inspect each incoming inline source once. The same nodes supply both the
// security checks and the credentials that must be scrubbed from labels.
impl SyncPayload {
    pub(super) fn inline_nodes(&self) -> HashMap<String, Vec<Node>> {
        self.sources
            .iter()
            .filter(|s| s.origin == "inline")
            .filter_map(|s| {
                let body = s.body.as_deref()?;
                if body.len() > crate::ctl::MAX_IMPORT || manual::is_manual_body(body) {
                    return None;
                }
                let (_, report) = parse_any(body).ok()?;
                Some((s.sync_id.clone(), report.nodes))
            })
            .collect()
    }
}

pub(super) fn inline_refs(inline: &HashMap<String, Vec<Node>>) -> Vec<NodeRef> {
    let mut refs: Vec<_> = inline
        .iter()
        .flat_map(|(source, nodes)| nodes.iter().map(|n| NodeRef::new(source, &n.name, n, None)))
        .collect();
    refs.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    refs
}

// The wire never carries a downloaded cache. Rank a bodyless source against
// its available receiver-side index when the source can already be identified.
// Use the incoming ID until prepare applies the durable aliases.
pub(super) fn include_cached_refs(
    local: &SyncPayload,
    remote: &mut SyncPayload,
    first: bool,
    cached: impl FnOnce() -> Vec<NodeRef>,
) {
    let mut sources = HashMap::new();
    for s in remote.sources.iter().filter(|s| s.origin != "manual" && s.body.is_none()) {
        let id = local.local_aliases.sources.get(&s.sync_id).unwrap_or(&s.sync_id);
        let matching = |old: &&SyncSource| old.origin == s.origin && old.kind == s.kind;
        let mut candidates = local.sources.iter().filter(matching);
        let existing = candidates.clone().find(|old| &old.sync_id == id).or_else(|| {
            let url = endpoint(s).filter(|_| first)?;
            candidates.find(|old| endpoint(old).as_ref() == Some(&url))
        });
        if let Some(old) = existing {
            sources.insert(&old.sync_id, &s.sync_id);
        }
    }
    if !sources.is_empty() {
        for mut n in cached() {
            if let Some(id) = sources.get(&n.source_sync_id) {
                let original = local.local_cached_names.by_slot.get(&n);
                n.source_sync_id.clone_from(id);
                if let Some(digest) = original {
                    remote.local_cached_names.by_slot.insert(n.clone(), *digest);
                }
                remote.local_nodes.push(n);
            }
        }
    }
}

fn unsafe_source(s: &SyncSource, http: bool, inline: &HashMap<String, Vec<Node>>) -> bool {
    if s.allow_insecure {
        return true;
    }
    match s.origin.as_str() {
        "url" => {
            s.body.is_some()
                || s.url.as_ref().is_some_and(|v| {
                    v.len() > 2560
                        || v.trim() != v
                        || validate_subscription_url(v, http).map(|url| Zeroizing::new(String::from(url))).is_err()
                })
        }
        "inline" => {
            s.url.is_some()
                || (s.body.is_some()
                    && inline
                        .get(&s.sync_id)
                        .is_none_or(|nodes| nodes.is_empty() || nodes.iter().any(Node::is_insecure)))
        }
        "manual" => s.url.is_some() || s.body.is_some() || s.kind != "third",
        _ => true,
    }
}

pub(super) fn remap(payload: &mut SyncPayload, ids: &mut SyncAliases, local: &SyncPayload) -> SyncResult<()> {
    let SyncAliases { sources, manual, rules, favorites } = ids;
    let mut alias_favorite = |incoming: String, target: String| {
        if incoming != target {
            if favorites.get(&incoming).is_some_and(|id| id != &target) {
                return Err(INVALID_PAYLOAD);
            }
            favorites.insert(incoming, target);
        }
        Ok(())
    };
    // A receiver can miss every revision in which a favorite was live.
    // Establish its alias together with the node, before rewriting either ID.
    if let Some(container) = payload.sources.iter().find(|s| s.origin == "manual") {
        let source = &container.sync_id;
        let mapped_source = sources.get(source).unwrap_or(source);
        for node in &payload.manual_nodes {
            let id = &node.sync_id;
            let mapped_id = manual.get(id).unwrap_or(id);
            if source != mapped_source || id != mapped_id {
                alias_favorite(manual_favorite_id(source, id), manual_favorite_id(mapped_source, mapped_id))?;
            }
        }
    }
    let source = |id: &mut String| {
        if let Some(local) = sources.get(id) {
            id.clone_from(local)
        }
    };
    for s in &mut payload.sources {
        source(&mut s.sync_id);
    }
    // Aliasing changes the ID used to generate a label, and the receiver
    // may already need a collision suffix. Compare all references using
    // the same spelling, including those in the common ancestor.
    let mut labels = HashMap::new();
    for n in &mut payload.manual_nodes {
        let hidden = n.has_replacement_label();
        if let Some(id) = manual.get(&n.sync_id) {
            n.sync_id.clone_from(id);
        }
        let legacy_collision =
            n.name == "Redacted" && local.manual_nodes.iter().any(|old| old.name == n.name && old.sync_id != n.sync_id);
        if hidden || legacy_collision {
            let existing =
                local.manual_nodes.iter().find(|old| old.sync_id == n.sync_id && old.has_replacement_label());
            n.name = existing.map_or_else(|| super::publication::manual_label(&n.sync_id), |old| old.name.clone());
            labels.insert(&n.sync_id, &n.name);
        }
    }
    let node = |n: &mut NodeRef| {
        source(&mut n.source_sync_id);
        if let Some(id) = &mut n.manual_sync_id {
            if let Some(local) = manual.get(id) {
                id.clone_from(local);
            }
            if let Some(label) = labels.get(id) {
                n.name.clone_from(label);
            }
        }
    };
    for n in &mut payload.favorites {
        let incoming = favorite_id(n);
        node(n);
        alias_favorite(incoming, favorite_id(n))?;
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
        for r in &mut routing.rules {
            if let Some(id) = rules.get(&r.sync_id) {
                r.sync_id.clone_from(id);
            }
            r.os_specific = r.kind == RuleKind::ProcessPath;
        }
        routing.node_refs_mut().for_each(node);
        for target in
            routing.rules.iter_mut().map(|r| &mut r.group).chain(routing.rule_sets.iter_mut().map(|r| &mut r.group))
        {
            if let Some(GroupRef::Subscription { source_sync_id, .. }) = target {
                source(source_sync_id);
            }
        }
    }
    payload.pending_templates.node_refs_mut().for_each(node);
    for deletion in &mut payload.tombstones {
        let map = match deletion.kind {
            SyncKind::ManualNode => &*manual,
            SyncKind::Source => &*sources,
            SyncKind::Rule => &*rules,
            SyncKind::Favorite => &*favorites,
            _ => continue,
        };
        if let Some(local) = map.get(&deletion.sync_id) {
            deletion.sync_id.clone_from(local);
        }
    }
    payload.check_identities()
}

pub(super) fn prepare(
    local: &SyncPayload,
    remote: &mut SyncPayload,
    inline: &HashMap<String, Vec<Node>>,
    first: bool,
    http: bool,
    preview: &mut SyncMergePreview,
) -> SyncResult<Aliases> {
    let mut ids = local.local_aliases.clone();
    // Quarantine before looking for new logical matches. An unsafe row
    // cannot establish an alias, even if its display name matches a local
    // item. Restore existing rows so a three-way merge sees no deletion.
    remote.sources.retain_mut(|s| {
        let target = ids.sources.get(&s.sync_id).unwrap_or(&s.sync_id);
        let existing = local.sources.iter().find(|old| &old.sync_id == target);
        if !unsafe_source(s, http, inline) && !existing.is_some_and(|old| old.origin != s.origin || old.kind != s.kind)
        {
            return true;
        }
        preview.skipped_unsafe.push(change(SyncKind::Source, &s.sync_id, &s.name));
        let Some(old) = existing else { return false };
        let incoming = std::mem::take(&mut s.sync_id);
        *s = old.clone();
        s.sync_id = incoming;
        true
    });
    remote.manual_nodes.retain_mut(|n| {
        let unsafe_node = n.allow_insecure
            || n.node().is_some_and(|node| {
                node.protocol() != n.protocol || node.is_insecure() || manual::normalize_node(node).is_err()
            });
        if !unsafe_node {
            return true;
        }
        preview.skipped_unsafe.push(change(SyncKind::ManualNode, &n.sync_id, &n.name));
        let target = ids.manual.get(&n.sync_id).unwrap_or(&n.sync_id);
        let Some(old) = local.manual_nodes.iter().find(|old| &old.sync_id == target) else { return false };
        let incoming = std::mem::take(&mut n.sync_id);
        *n = old.clone();
        n.sync_id = incoming;
        true
    });
    let tombstones =
        |kind| remote.tombstones.iter().filter(move |t| t.kind == kind).map(|t| (t.sync_id.as_str(), None));
    let left: Vec<_> = local.sources.iter().map(endpoint).collect();
    let right: Vec<_> = remote.sources.iter().map(endpoint).collect();
    match_ids(
        local.sources.iter().enumerate().map(|(i, s)| (s.sync_id.as_str(), i)),
        remote
            .sources
            .iter()
            .enumerate()
            .map(|(i, s)| (s.sync_id.as_str(), Some(i)))
            .chain(tombstones(SyncKind::Source)),
        &mut ids.sources,
        |i, j| {
            let (a, b) = (&local.sources[i], &remote.sources[j]);
            (first || b.origin == "manual")
                && a.kind == b.kind
                && a.origin == b.origin
                && left[i].is_some()
                && left[i] == right[j]
        },
    )?;
    match_ids(
        local.manual_nodes.iter().enumerate().map(|(i, n)| (n.sync_id.as_str(), i)),
        remote
            .manual_nodes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.sync_id.as_str(), Some(i)))
            .chain(tombstones(SyncKind::ManualNode)),
        &mut ids.manual,
        |i, j| {
            let (a, b) = (&local.manual_nodes[i], &remote.manual_nodes[j]);
            // Earlier v1 writers used a bare "Redacted". It, too, is
            // insufficient evidence for a durable first-contact alias.
            first
                && a.name == b.name
                && a.name != "Redacted"
                && !a.has_replacement_label()
                && !b.has_replacement_label()
        },
    )?;
    match_ids(
        local.routing.rules.iter().enumerate().map(|(i, r)| (r.sync_id.as_str(), i)),
        remote
            .routing
            .rules
            .iter()
            .enumerate()
            .map(|(i, r)| (r.sync_id.as_str(), Some(i)))
            .chain(tombstones(SyncKind::Rule)),
        &mut ids.rules,
        |i, j| {
            let (a, b) = (&local.routing.rules[i], &remote.routing.rules[j]);
            first && a.kind == b.kind && a.value.eq_ignore_ascii_case(&b.value)
        },
    )?;
    let mut aliases = Aliases::new();
    for (kind, map, rows) in [
        (SyncKind::Source, &ids.sources, remote.sources.iter().map(|s| &s.sync_id).collect::<Vec<_>>()),
        (SyncKind::Rule, &ids.rules, remote.routing.rules.iter().map(|r| &r.sync_id).collect()),
        (SyncKind::ManualNode, &ids.manual, remote.manual_nodes.iter().map(|n| &n.sync_id).collect()),
    ] {
        for id in rows {
            if let Some(target) = map.get(id) {
                aliases.insert((kind, target.clone()), id.clone());
            }
        }
    }
    remap(remote, &mut ids, local)?;
    for s in &mut remote.sources {
        let existing = local.sources.iter().find(|old| old.sync_id == s.sync_id);
        if let Some(old) = existing {
            if s.url.is_none() || (first && endpoint(s) == endpoint(old)) {
                s.url.zeroize();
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
    }
    remote.manual_nodes.retain_mut(|n| {
        if n.credentials.is_some() {
            return true;
        }
        preview.missing_refs.push(change(SyncKind::ManualNode, &n.sync_id, "Missing credentials"));
        let Some(old) = local.manual_nodes.iter().find(|old| old.sync_id == n.sync_id) else { return false };
        *n = old.clone();
        true
    });
    remote.local_aliases = ids;
    Ok(aliases)
}

fn available_nodes(local: &SyncPayload, payload: &SyncPayload) -> HashSet<NodeRef> {
    let mut known = HashSet::new();
    let inline = payload.inline_nodes();
    let mut labels = super::publication::Redactions::default();
    labels.include_payload(payload);
    labels.include_nodes(inline.values().flatten().map(|n| &n.kind));
    let nodes = inline_refs(&inline);
    let slots = labels.binding_labels(nodes.iter(), &payload.local_nodes);
    for (mut n, slot) in nodes.into_iter().zip(slots) {
        if let Some(name) = slot {
            n.name.zeroize();
            n.name = name;
        }
        known.insert(n);
    }
    for s in &payload.sources {
        match s.origin.as_str() {
            "manual" => {
                for n in &payload.manual_nodes {
                    if n.credentials.is_some() {
                        known.insert(n.reference(&s.sync_id));
                    }
                }
            }
            "url" if local.sources.iter().any(|old| old.sync_id == s.sync_id && old.url == s.url) => {
                known.extend(payload.local_nodes.iter().filter(|n| n.source_sync_id == s.sync_id).cloned());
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

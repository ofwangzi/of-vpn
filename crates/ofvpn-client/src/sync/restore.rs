//! Materialize only portable fields into a private copy of local settings.
//! No runtime hooks, network, OS operations, or storage writes here.
use super::{
    project::{group_ref, node_index},
    *,
};
use crate::{
    manual::{self, ManualRecord, MANUAL_SOURCE},
    settings::{Profile, Settings, SourceMeta},
};
use ofvpn_core::{
    cage::CageEgress,
    node::Node,
    rules::{self, CuratedRuleSet, PolicyGroup, Routing, RuleAction, RuleKind, UserRule},
    subscription::parse_any,
};
use std::collections::{BTreeMap, HashMap, HashSet};

pub(crate) type Parsed = BTreeMap<String, Vec<Node>>;

pub(crate) struct Candidate {
    pub settings: Settings,
    pub parsed: Parsed,
    pub manual: Vec<ManualRecord>,
    /// Source IDs whose URL cache or generated groups are no longer valid.
    pub invalidated: HashSet<String>,
}

fn protected_tags(settings: &Settings) -> HashSet<&String> {
    let mut tags: HashSet<_> = settings.ai_guard.pinned_node_id.iter().chain(&settings.isp.exit_node).collect();
    for cage in &settings.cages {
        if let CageEgress::Node(tag) = &cage.egress {
            tags.insert(tag);
        }
    }
    for group in settings.routing.groups.iter().filter(|g| g.fail_closed) {
        tags.extend(&group.manual_member);
    }
    tags
}

fn check_protection(before: &Settings, parsed: &Parsed, next: &Candidate) -> SyncResult<()> {
    fn pinned<'a>(parsed: &'a Parsed, tag: &str) -> Option<(&'a String, &'a Node)> {
        parsed.iter().find_map(|(id, nodes)| nodes.iter().find(|n| n.name == tag).map(|n| (id, n)))
    }
    for tag in protected_tags(before) {
        let old = pinned(parsed, tag);
        if old != pinned(&next.parsed, tag)
            || old.is_some_and(|(id, _)| {
                before.source(id).is_some_and(|s| s.enabled) && !next.settings.source(id).is_some_and(|s| s.enabled)
            })
        {
            return Err(PROTECTED_REFERENCE);
        }
    }
    protect_strict_routes(&before.routing, &next.settings.routing)?;
    for p in &before.profiles {
        if let Some(profile) = next.settings.profiles.iter().find(|v| v.id == p.id) {
            protect_strict_routes(&p.routing, &profile.routing)?;
        }
    }
    Ok(())
}

// A selected conflict resolution is never permission to downgrade an existing
// strict binding. Reject is safe when the intended target cannot yet be bound.
fn protect_strict_routes(old: &Routing, next: &Routing) -> SyncResult<()> {
    for group in old.groups.iter().filter(|g| g.fail_closed) {
        let targets = |id: &Option<String>| id.as_ref() == Some(&group.id);
        let safe = |enabled: bool, action: RuleAction, id: &Option<String>| {
            enabled && (action == RuleAction::Reject || (action == RuleAction::Proxy && targets(id)))
        };
        if !next.groups.iter().any(|g| g.id == group.id && g.fail_closed && g.manual_member == group.manual_member)
            || old.rules.iter().filter(|r| r.enabled && targets(&r.group)).any(|old| {
                !next.rules.iter().any(|r| {
                    r.id == old.id && r.kind == old.kind && r.value == old.value && safe(r.enabled, r.action, &r.group)
                })
            })
            || old
                .rule_sets
                .iter()
                .filter(|r| r.enabled && targets(&r.group))
                .any(|old| !next.rule_sets.iter().any(|r| r.id == old.id && safe(r.enabled, r.action, &r.group)))
        {
            return Err(PROTECTED_REFERENCE);
        }
    }
    Ok(())
}

impl Candidate {
    fn sources(&mut self, local: &SyncPayload, merged: &SyncPayload) -> SyncResult<()> {
        let old = &self.settings;
        let mut used: HashSet<String> = self.parsed.values().flatten().map(|n| n.name.clone()).collect();
        used.extend(protected_tags(old).into_iter().cloned());
        used.extend(old.routing.groups.iter().map(|g| format!("group-{}", g.id)));
        let mut next = Vec::new();
        for s in &merged.sources {
            let prior = local.sources.iter().find(|v| v.sync_id == s.sync_id);
            let mut meta = match old.sources.iter().find(|v| v.sync_id.as_ref() == Some(&s.sync_id)) {
                Some(value) => value.clone(),
                None => {
                    let id = if s.origin == "manual" { MANUAL_SOURCE.into() } else { format!("s{}", new_sync_id()?) };
                    if old.source(&id).is_some() {
                        return Err(INVALID_PAYLOAD);
                    }
                    SourceMeta {
                        id,
                        sync_id: Some(s.sync_id.clone()),
                        kind: s.kind.clone(),
                        origin: if s.origin == "manual" { "inline".into() } else { s.origin.clone() },
                        ..Default::default()
                    }
                }
            };
            meta.name.clone_from(&s.name);
            meta.enabled = s.enabled;
            meta.in_auto = s.in_auto;
            let changed = prior.is_none_or(|p| p.url != s.url || p.body != s.body)
                || (s.origin == "manual" && local.manual_nodes != merged.manual_nodes);
            if changed {
                if let Some(nodes) = self.parsed.remove(&meta.id) {
                    for n in nodes {
                        used.remove(&n.name);
                    }
                }
                self.invalidated.insert(meta.id.clone());
                meta.allow_insecure = false;
                meta.format.clone_from(&s.format);
                meta.updated_at = None;
                meta.userinfo = None;
                meta.last_error = None;
                meta.skipped = 0;
                meta.skipped_labels.clear();
                let mut nodes = if s.origin == "manual" {
                    self.manual.iter().map(|m| m.node.clone()).collect()
                } else if let Some(body) = s.body.as_deref() {
                    parse_any(body).map_err(|_| INVALID_PAYLOAD)?.1.nodes
                } else {
                    vec![]
                };
                meta.node_count = nodes.len();
                if !nodes.is_empty() {
                    meta.assign_tags(&mut nodes, &mut used);
                    self.parsed.insert(meta.id.clone(), nodes);
                } else if s.url.is_none() {
                    meta.enabled = false;
                    meta.last_error = Some(crate::ctl::RESTORED_WITHOUT_CONTENT.into());
                }
            }
            next.push(meta);
        }
        for previous in &old.sources {
            if !next.iter().any(|s| s.id == previous.id) {
                self.invalidated.insert(previous.id.clone());
                self.parsed.remove(&previous.id);
            }
        }
        self.settings.sources = next;
        Ok(())
    }
}

struct Bindings<'a> {
    settings: &'a Settings,
    nodes: HashMap<NodeRef, Option<String>>,
    invalidated: &'a HashSet<String>,
}

fn retain_or_replace<T>(items: &mut Vec<T>, item: T, key: impl Fn(&T) -> &str) {
    if let Some(existing) = items.iter_mut().find(|v| key(v) == key(&item)) {
        *existing = item;
    } else {
        items.push(item);
    }
}

impl Bindings<'_> {
    fn resolve(&self, node: &NodeRef) -> Option<String> {
        self.nodes.get(node).cloned().flatten()
    }

    fn routing(&self, old: &Routing, desired: &SyncRouting, pending: &mut SyncRouting) -> SyncResult<Routing> {
        let mut next = Routing { cn_direct: old.cn_direct, ..Default::default() };
        // Generated groups cannot cross devices. Keep the receiver's own
        // definitions only while the original provider is still present.
        next.groups.extend(
            old.groups
                .iter()
                .filter(|g| g.source_subscription.as_ref().is_some_and(|id| !self.invalidated.contains(id)))
                .cloned(),
        );
        for g in &desired.groups {
            let previous = old.groups.iter().find(|v| v.sync_id.as_ref() == Some(&g.sync_id));
            let members: Option<Vec<_>> = g.members.iter().map(|n| self.resolve(n)).collect();
            let pin = g.manual_member.as_ref().and_then(|n| self.resolve(n));
            let Some(members) = members.filter(|_| pin.is_some() == g.manual_member.is_some()) else {
                retain_or_replace(&mut pending.groups, g.clone(), |v| &v.sync_id);
                // A strict local group with a missing pin already blocks. Do
                // not detach it, change its mode, or clear the missing pin.
                if let Some(previous) = previous.filter(|v| v.fail_closed) {
                    next.groups.push(previous.clone());
                }
                continue;
            };
            pending.groups.retain(|v| v.sync_id != g.sync_id);
            next.groups.push(PolicyGroup {
                sync_id: Some(g.sync_id.clone()),
                id: previous.map_or_else(|| format!("g{}", g.sync_id), |v| v.id.clone()),
                name: g.name.clone(),
                kind: g.kind,
                source_subscription: None,
                members,
                manual_member: pin,
                fail_closed: g.fail_closed,
            });
        }
        let group = |target: &GroupRef| {
            if matches!(target, GroupRef::Custom(id) if pending.groups.iter().any(|g|g.sync_id==*id)) {
                return None;
            }
            let mut matching = next.groups.iter().filter(|g| group_ref(g, self.settings).as_ref() == Some(target));
            let candidate = matching.next()?;
            matching.next().is_none().then(|| candidate.id.clone())
        };
        for r in &desired.rules {
            let previous = old.rules.iter().find(|v| v.sync_id.as_ref() == Some(&r.sync_id));
            if r.kind == RuleKind::ProcessPath && previous.is_none_or(|p| p.kind != r.kind || p.value != r.value) {
                retain_or_replace(&mut pending.rules, r.clone(), |v| &v.sync_id);
                if let Some(previous) = previous {
                    next.rules.push(previous.clone());
                }
                continue;
            }
            let target = r.group.as_ref().and_then(group);
            let blocked = r.group.is_some() && target.is_none();
            if blocked {
                retain_or_replace(&mut pending.rules, r.clone(), |v| &v.sync_id);
            } else if r.action != RuleAction::Reject {
                pending.rules.retain(|v| v.sync_id != r.sync_id);
            }
            next.rules.push(UserRule {
                sync_id: Some(r.sync_id.clone()),
                id: previous.map_or_else(|| format!("r{}", r.sync_id), |v| v.id.clone()),
                kind: r.kind,
                value: r.value.clone(),
                enabled: r.enabled,
                note: r.note.clone(),
                group: target,
                action: if blocked { RuleAction::Reject } else { r.action },
            });
        }
        for s in &desired.rule_sets {
            let target = s.group.as_ref().and_then(group);
            let blocked = s.group.is_some() && target.is_none();
            if blocked {
                retain_or_replace(&mut pending.rule_sets, s.clone(), |v| &v.id);
            } else if s.action != RuleAction::Reject {
                pending.rule_sets.retain(|v| v.id != s.id);
            }
            next.rule_sets.push(CuratedRuleSet {
                id: s.id.clone(),
                enabled: s.enabled,
                group: target,
                action: if blocked { RuleAction::Reject } else { s.action },
            });
        }
        rules::validate(&next).map_err(|_| INVALID_PAYLOAD)
    }

    fn profile(&self, p: &SyncProfile, previous: Option<&Profile>) -> SyncResult<Option<Profile>> {
        let mut profile = previous.cloned().unwrap_or_else(|| Profile {
            sync_id: Some(p.sync_id.clone()),
            id: format!("p{}", p.sync_id),
            traffic: self.settings.traffic.clone(),
            dns: self.settings.dns.clone(),
            ..Default::default()
        });
        let Some(sources) = p
            .sources
            .iter()
            .map(|id| self.settings.sources.iter().find(|s| s.sync_id.as_ref() == Some(id)).map(|s| s.id.clone()))
            .collect::<Option<Vec<_>>>()
        else {
            return Ok(None);
        };
        profile.selected = p.selected.as_ref().and_then(|n| self.resolve(n));
        if profile.selected.is_none() && p.selected.is_some() {
            return Ok(None);
        }
        profile.sources = sources;
        profile.name.clone_from(&p.name);
        let mut missing = SyncRouting::default();
        profile.routing = self.routing(&profile.routing, &p.routing, &mut missing)?;
        if missing != SyncRouting::default() {
            return Ok(None);
        }
        profile.routing.cn_direct = p.cn_direct;
        Ok(Some(profile))
    }
}

pub(crate) fn materialize(
    settings: &Settings,
    parsed: &Parsed,
    local: &SyncPayload,
    merged: &SyncMerge,
) -> SyncResult<Candidate> {
    let p = &merged.payload;
    p.validate()?;
    let manual = p
        .manual_nodes
        .iter()
        .map(|n| {
            let node = manual::normalize_node(n.node().ok_or(INVALID_PAYLOAD)?).map_err(|_| INVALID_PAYLOAD)?;
            Ok(ManualRecord { sync_id: Some(n.sync_id.clone()), node })
        })
        .collect::<SyncResult<Vec<_>>>()?;
    let mut next =
        Candidate { settings: settings.clone(), parsed: parsed.clone(), manual, invalidated: HashSet::new() };
    next.sources(local, p)?;
    let mut nodes = HashMap::new();
    for (tag, n) in node_index(&next.settings, &next.parsed, &next.manual) {
        nodes.entry(n).and_modify(|v| *v = None).or_insert(Some(tag));
    }
    let bindings = Bindings { settings: &next.settings, nodes, invalidated: &next.invalidated };
    let mut pending = settings.pending_sync_refs.clone();
    let mut favorites = Vec::new();
    for n in &p.favorites {
        if let Some(tag) = bindings.resolve(n) {
            favorites.push(tag);
            pending.favorites.retain(|v| v != n);
        } else if n.source_sync_id.is_empty() && settings.favorite_nodes.contains(&n.name) {
            favorites.push(n.name.clone());
        } else if !pending.favorites.contains(n) {
            pending.favorites.push(n.clone());
        }
    }
    let routing = if local.routing == p.routing && next.invalidated.is_empty() {
        settings.routing.clone()
    } else {
        bindings.routing(&settings.routing, &p.routing, &mut pending.routing)?
    };
    let mut profiles = Vec::new();
    for profile in &p.profiles {
        let previous = settings.profiles.iter().find(|v| v.sync_id.as_ref() == Some(&profile.sync_id));
        if let Some(restored) = bindings.profile(profile, previous)? {
            profiles.push(restored);
            pending.profiles.retain(|v| v.sync_id != profile.sync_id);
        } else {
            retain_or_replace(&mut pending.profiles, profile.clone(), |v| &v.sync_id);
            if let Some(previous) = previous {
                profiles.push(previous.clone());
            }
        }
    }
    let s = &mut next.settings;
    s.routing = routing;
    s.profiles = profiles;
    s.favorite_nodes = favorites;
    s.pending_sync_refs = pending;
    for t in &merged.preview.pending_templates.isolation {
        retain_or_replace(&mut s.pending_sync_templates.isolation, t.clone(), |v| &v.sync_id);
    }
    if let Some(ai) = &merged.preview.pending_templates.ai_guard {
        s.pending_sync_templates.ai_guard = Some(ai.clone());
    }
    if let Some(ui) = &p.ui_prefs {
        s.language.clone_from(&ui.language);
        s.theme.clone_from(&ui.theme);
        s.ui_style.clone_from(&ui.ui_style);
        s.node_sort.clone_from(&ui.node_sort);
        s.sub_refresh_interval.clone_from(&ui.sub_refresh_interval);
    }
    check_protection(settings, parsed, &next)?;
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sync_never_converts_a_strict_route_to_auto_direct_or_disabled() {
        let old:Routing=serde_json::from_value(json!({
            "groups":[{"id":"strict","name":"strict","type":"fallback","members":["Work"],"manualMember":"Work","failClosed":true}],
            "rules":[{"id":"r","kind":"domain","value":"strict.invalid","action":"proxy","group":"strict"}],
            "ruleSets":[{"id":"ai","enabled":true,"action":"proxy","group":"strict"}]
        })).unwrap();
        for edit in [
            |v: &mut Routing| v.groups[0].fail_closed = false,
            |v: &mut Routing| v.groups[0].manual_member = None,
            |v: &mut Routing| v.rules[0].group = None,
            |v: &mut Routing| v.rules[0].enabled = false,
            |v: &mut Routing| v.rules.clear(),
            |v: &mut Routing| v.rule_sets[0].group = None,
            |v: &mut Routing| {
                v.rules[0].action = RuleAction::Direct;
                v.rules[0].group = None;
            },
        ] {
            let mut next = old.clone();
            edit(&mut next);
            assert_eq!(protect_strict_routes(&old, &next), Err(PROTECTED_REFERENCE));
        }
        let mut reject = old.clone();
        reject.rules[0].action = RuleAction::Reject;
        reject.rules[0].group = None;
        protect_strict_routes(&old, &reject).unwrap();
    }
}

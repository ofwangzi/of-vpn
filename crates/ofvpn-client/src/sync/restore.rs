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
    cfip,
    node::Node,
    rules::{self, CuratedRuleSet, PolicyGroup, Routing, RuleAction, RuleKind},
    subscription::{parse_any, ParseReport},
};
use std::collections::{BTreeMap, HashMap, HashSet};
use zeroize::Zeroize;

pub(crate) type Parsed = BTreeMap<String, Vec<Node>>;
type TagChanges = HashMap<String, Option<String>>;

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
    for table in std::iter::once(&settings.routing).chain(settings.profiles.iter().map(|p| &p.routing)) {
        for group in table.groups.iter().filter(|g| g.fail_closed || Some(&g.id) == settings.isp.entry_group.as_ref()) {
            tags.extend(&group.manual_member);
            if group.manual_member.is_none() || Some(&group.id) == settings.isp.entry_group.as_ref() {
                tags.extend(&group.members);
            }
        }
    }
    tags
}

#[derive(PartialEq)]
struct ProtectedEndpoint {
    source: String,
    node: Node,
    // A CF copy can override the server and inherit explicit host/SNI.
    // Preserve the underlying endpoint even if its expanded form is identical.
    original: Option<Node>,
}

fn protected_endpoints(
    settings: &Settings,
    parsed: &Parsed,
    tags: &HashSet<&String>,
    profile: Option<&Profile>,
) -> HashMap<String, ProtectedEndpoint> {
    let (nodes, sources) = crate::ctl::Ctl::nodes_with_sources(settings, parsed, profile.map(|p| p.sources.as_slice()));
    let selection = settings.cf_selection();
    let ips: Vec<_> = settings.cf_ips.iter().filter_map(|c| c.ip.parse().ok()).collect();
    let mut result = HashMap::new();
    for (node, copy) in cfip::iter_expanded(&nodes, &selection, &ips) {
        if !tags.contains(&node.name) {
            continue;
        }
        let base = copy.map_or(node.name.as_str(), |(_, base)| base);
        let source = sources[base].clone();
        let original = copy.and_then(|(_, name)| nodes.iter().find(|n| n.name == name).cloned());
        result.insert(node.name.clone(), ProtectedEndpoint { source, node: node.into_owned(), original });
    }
    result
}

// A disabled source can still hold the only copy of a local pin. Its
// credentials must remain intact even before it is enabled again.
fn dormant<'a>(
    settings: &Settings,
    parsed: &'a Parsed,
    tags: &HashSet<&String>,
) -> BTreeMap<(&'a str, &'a str), &'a Node> {
    parsed
        .iter()
        .filter(|(id, _)| settings.source(id).is_some_and(|s| !s.enabled))
        .flat_map(|(id, nodes)| {
            nodes.iter().filter(|n| tags.contains(&n.name)).map(|n| ((id.as_str(), n.name.as_str()), n))
        })
        .collect()
}

fn check_protection(before: &Settings, parsed: &Parsed, next: &Candidate, changed_tags: &TagChanges) -> SyncResult<()> {
    let after = &next.settings;
    let tags = protected_tags(before);
    // An identical copy under the old tag must not take over a binding,
    // including a pin on a generated copy of the original manual node.
    let endpoints_changed = |old, new| {
        let endpoints = protected_endpoints(before, parsed, &tags, old);
        endpoints.values().any(|e| e.original.as_ref().is_some_and(|n| changed_tags.contains_key(&n.name)))
            || endpoints != protected_endpoints(after, &next.parsed, &tags, new)
    };
    if !tags.is_empty()
        && (tags.iter().any(|t| changed_tags.contains_key(*t))
            || endpoints_changed(None, None)
            || dormant(before, parsed, &tags) != dormant(after, &next.parsed, &tags))
    {
        return Err(PROTECTED_REFERENCE);
    }
    protect_strict_routes(&before.routing, &after.routing)?;
    for p in &before.profiles {
        if !p.routing.groups.iter().any(|g| g.fail_closed) {
            continue;
        }
        let profile = after.profile(&p.id).ok_or(PROTECTED_REFERENCE)?;
        protect_strict_routes(&p.routing, &profile.routing)?;
        if endpoints_changed(Some(p), Some(profile)) {
            return Err(PROTECTED_REFERENCE);
        }
    }
    let isp = &before.isp;
    if isp.enabled {
        if let Some(id) = &isp.entry_group {
            let group = |s: &Settings| s.routing.groups.iter().find(|g| &g.id == id).cloned();
            if group(before).is_none() || group(before) != group(after) {
                return Err(PROTECTED_REFERENCE);
            }
        }
        // Preserve the effective scope, including own/all and the local
        // automatic-selection policy, even if another eligible source remains.
        let entries = |s: &Settings| {
            s.sources
                .iter()
                .filter(|m| isp.eligible_entry_source(m))
                .map(|m| (m.id.clone(), m.in_auto))
                .collect::<BTreeMap<_, _>>()
        };
        let allowed = entries(before);
        if allowed.is_empty() || allowed != entries(after) || allowed.keys().any(|id| next.invalidated.contains(id)) {
            return Err(PROTECTED_REFERENCE);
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
        if !next.groups.iter().any(|g| {
            g.id == group.id
                && g.fail_closed
                && g.manual_member == group.manual_member
                && g.kind == group.kind
                && g.members == group.members
        }) || old.rules.iter().filter(|r| r.enabled && targets(&r.group)).any(|old| {
            !next.rules.iter().any(|r| {
                r.id == old.id && r.kind == old.kind && r.value == old.value && safe(r.enabled, r.action, &r.group)
            })
        }) || old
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

impl SyncMergePreview {
    // A dependency can disappear even when the record itself was unchanged
    // in the merge. Describe its effective state after resolving bindings.
    fn binding_changed(&mut self, kind: SyncKind, id: &str, label: &str) {
        let matches = |c: &SyncChange| c.kind == kind && c.sync_id == id;
        if let Some(i) = self.unchanged.iter().position(matches) {
            self.updated.push(self.unchanged.remove(i));
        }
        for change in self.updated.iter_mut().chain(&mut self.added).filter(|c| matches(c)) {
            change.label = label.into();
        }
    }
}

impl Candidate {
    /// Report the bindings that survived materialization. An inline provider
    /// may have become available, or a previously bound rule may now block.
    pub(crate) fn describe_changes(
        &self,
        before: &Settings,
        desired: &SyncPayload,
        actual: &SyncPayload,
        preview: &mut SyncMergePreview,
    ) {
        let pending = &self.settings.pending_sync_refs;
        let missing = |kind, id: &str, label: &str| SyncChange { kind, sync_id: id.into(), label: label.into() };
        for n in &desired.favorites {
            if pending.favorites.contains(n) {
                let id = merge::favorite_id(n);
                preview.missing_refs.push(missing(SyncKind::Favorite, &id, "Unresolved favorite"));
                if !actual.favorites.contains(n) {
                    preview.binding_changed(SyncKind::Favorite, &id, "Pending favorite");
                }
            }
        }
        for p in &desired.profiles {
            if pending.profiles.contains(p) {
                preview.missing_refs.push(missing(SyncKind::Profile, &p.sync_id, "Unresolved profile"));
            }
            if actual.profiles.iter().find(|v| v.sync_id == p.sync_id) != Some(p) {
                preview.binding_changed(SyncKind::Profile, &p.sync_id, "Profile bindings changed");
            }
        }
        for g in &desired.routing.groups {
            if pending.routing.groups.contains(g) {
                preview.missing_refs.push(missing(SyncKind::Group, &g.sync_id, "Unresolved members"));
                if !actual.routing.groups.contains(g) {
                    preview.binding_changed(SyncKind::Group, &g.sync_id, "Pending group");
                }
            }
        }
        let mut blocked = |kind, id: &str| {
            preview.missing_refs.push(missing(kind, id, "Unresolved group → Reject"));
            preview.binding_changed(kind, id, "Unresolved group → Reject");
        };
        for r in &desired.routing.rules {
            if pending.routing.rules.contains(r)
                && r.group.is_some()
                && actual.routing.rules.iter().any(|v| v.sync_id == r.sync_id && v.action == RuleAction::Reject)
            {
                blocked(SyncKind::Rule, &r.sync_id);
            }
        }
        for s in &desired.routing.rule_sets {
            if pending.routing.rule_sets.contains(s) && s.group.is_some() {
                blocked(SyncKind::RuleSet, &s.id);
            }
        }
        for r in &desired.routing.rules {
            if pending.routing.rules.contains(r) && r.kind == RuleKind::ProcessPath {
                preview.missing_refs.push(missing(SyncKind::Rule, &r.sync_id, "OS-specific process path"));
            }
        }
        let absent = |e: &EgressIntent| matches!(e, EgressIntent::Node(n) if !actual.local_nodes.contains(n));
        for c in &preview.pending_templates.isolation {
            if absent(&c.egress) {
                preview.missing_refs.push(missing(SyncKind::Isolation, &c.sync_id, "Missing egress"));
            }
        }
        if preview.pending_templates.ai_guard.as_ref().and_then(|a| a.egress.as_ref()).is_some_and(absent) {
            preview.missing_refs.push(missing(SyncKind::AiGuard, "ai_guard", "Missing egress"));
        }
        for (from, to, removing) in [(before, &self.settings, true), (&self.settings, before, false)] {
            for g in from.routing.groups.iter().filter(|g| g.source_subscription.is_some()) {
                let old = to.routing.groups.iter().find(|v| v.id == g.id);
                let changes = match (old, removing) {
                    (None, true) => &mut preview.deleted,
                    (None, false) => &mut preview.added,
                    (Some(v), false) if v != g => &mut preview.updated,
                    _ => continue,
                };
                changes.push(SyncChange {
                    kind: SyncKind::Group,
                    sync_id: g.id.clone(),
                    label: "Subscription group".into(),
                });
            }
        }
    }

    fn sources(
        &mut self,
        local: &SyncPayload,
        plan: &merge::MergePlan,
        generate: &mut dyn FnMut() -> SyncResult<String>,
    ) -> SyncResult<()> {
        let merged = &plan.merged.payload;
        let old = &self.settings;
        let mut used: HashSet<String> = self.parsed.values().flatten().map(|n| n.name.clone()).collect();
        used.extend(protected_tags(old).into_iter().cloned());
        for group in old.routing.groups.iter().chain(old.profiles.iter().flat_map(|p| &p.routing.groups)) {
            used.insert(format!("group-{}", group.id));
            used.extend(group.members.iter().cloned());
        }
        let required_providers: HashSet<_> = std::iter::once(&merged.routing)
            .chain(merged.profiles.iter().map(|p| &p.routing))
            .flat_map(|r| {
                r.rules
                    .iter()
                    .filter_map(|v| v.group.as_ref())
                    .chain(r.rule_sets.iter().filter_map(|v| v.group.as_ref()))
            })
            .filter(|target| !local.local_provider_groups.contains(target))
            .filter_map(|target| match target {
                GroupRef::Subscription { source_sync_id, .. } => Some(source_sync_id),
                _ => None,
            })
            .collect();
        let mut providers = Vec::new();
        let mut next = Vec::new();
        for s in &merged.sources {
            let prior = local.sources.iter().find(|v| v.sync_id == s.sync_id);
            let mut meta = match old.sources.iter().find(|v| v.sync_id.as_ref() == Some(&s.sync_id)) {
                Some(value) => value.clone(),
                None => {
                    let id = if s.origin == "manual" { MANUAL_SOURCE.into() } else { format!("s{}", generate()?) };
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
            if !plan.local.contains(SyncKind::Source, &s.sync_id) && prior.is_none_or(|old| old.name != s.name) {
                meta.name.clone_from(&s.name);
            }
            meta.enabled = s.enabled;
            meta.in_auto = s.in_auto;
            let changed = prior.is_none_or(|p| p.url != s.url || p.body != s.body)
                || (s.origin == "manual" && local.manual_nodes != merged.manual_nodes);
            let rebuild = s.body.is_some() && required_providers.contains(&s.sync_id);
            if changed || rebuild {
                if let Some(nodes) = self.parsed.remove(&meta.id) {
                    for n in nodes {
                        used.remove(&n.name);
                    }
                }
                if changed {
                    self.invalidated.insert(meta.id.clone());
                    meta.allow_insecure = false;
                    meta.format.clone_from(&s.format);
                    meta.updated_at = None;
                    meta.userinfo = None;
                    meta.last_error = None;
                    meta.skipped = 0;
                    meta.skipped_labels.clear();
                }
                let mut report = if s.origin == "manual" {
                    ParseReport { nodes: self.manual.iter().map(|m| m.node.clone()).collect(), ..Default::default() }
                } else if let Some(body) = s.body.as_deref() {
                    parse_any(body).map_err(|_| INVALID_PAYLOAD)?.1
                } else {
                    ParseReport::default()
                };
                meta.node_count = report.nodes.len();
                if !report.nodes.is_empty() {
                    meta.assign_report_tags(&mut report, &mut used);
                    providers.push((meta.id.clone(), report.groups));
                    self.parsed.insert(meta.id.clone(), report.nodes);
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
        // Release stale groups first, then assign provider-scoped IDs using
        // the final alias table, before attempting any rule or profile binding.
        for id in &self.invalidated {
            if !providers.iter().any(|(owner, _)| owner == id) {
                self.settings.install_provider_groups(&self.parsed, id, &mut [], true);
            }
        }
        for (id, mut groups) in providers {
            self.settings.install_provider_groups(&self.parsed, &id, &mut groups, true);
            if groups.iter().any(|g| !self.settings.routing.groups.iter().any(|v| v.id == g.id)) {
                return Err(INVALID_PAYLOAD);
            }
        }
        Ok(())
    }
}

// A runtime tag can be masked or claimed by a literal on the other side
// of a merge. Match copies privately by the original base and IP index.
// Manual identities survive renames. Subscription references include their
// source-local (pre-alias, pre-redaction) name and endpoint.
#[derive(PartialEq, Eq, Hash)]
enum CopyBase<'a> {
    Manual(&'a str, &'a str),
    Subscription(&'a NodeRef),
}

struct CopyIndex<'a> {
    settings: &'a Settings,
    parsed: &'a Parsed,
    bases: HashMap<String, NodeRef>,
}

impl<'a> CopyIndex<'a> {
    fn new(settings: &'a Settings, parsed: &'a Parsed, manual: &[ManualRecord]) -> Self {
        let bases = if settings.cf_ips.is_empty() {
            HashMap::new()
        } else {
            node_index(settings, parsed, manual).into_iter().collect()
        };
        Self { settings, parsed, bases }
    }

    fn tags(&self, profile: Option<&[String]>) -> HashMap<(CopyBase<'_>, u8), String> {
        if self.bases.is_empty() {
            return HashMap::new();
        }
        let (nodes, _) = crate::ctl::Ctl::nodes_with_sources(self.settings, self.parsed, profile);
        let selection = self.settings.cf_selection();
        let ips: Vec<_> = self.settings.cf_ips.iter().filter_map(|c| c.ip.parse().ok()).collect();
        cfip::iter_expanded(&nodes, &selection, &ips)
            .filter_map(|(node, copy)| {
                let (index, tag) = copy?;
                let base = self.bases.get(tag)?;
                let id = match &base.manual_sync_id {
                    Some(id) => CopyBase::Manual(&base.source_sync_id, id),
                    None => CopyBase::Subscription(base),
                };
                Some(((id, index), node.name.clone()))
            })
            .collect()
    }

    fn changes(&self, next: &Self, old: Option<&[String]>, new: Option<&[String]>) -> TagChanges {
        let mut available = next.tags(new);
        self.tags(old).into_iter().map(|(id, tag)| (tag, available.remove(&id))).collect()
    }
}

fn update_tag(tag: &mut String, changes: &TagChanges) -> bool {
    match changes.get(tag) {
        Some(Some(new)) => {
            tag.clone_from(new);
            true
        }
        Some(None) => false,
        None => true,
    }
}

struct Bindings<'a> {
    settings: &'a Settings,
    nodes: &'a HashMap<NodeRef, Option<String>>,
    copies: TagChanges,
    plan: &'a merge::MergePlan,
}

fn retain_or_replace<T>(items: &mut Vec<T>, item: T, key: impl Fn(&T) -> &str) {
    if let Some(existing) = items.iter_mut().find(|v| key(v) == key(&item)) {
        *existing = item;
    } else {
        items.push(item);
    }
}

impl Bindings<'_> {
    // Only a retained local row supplies an original tag. A wire label
    // (possibly masked) is never authority to select a receiver-owned copy.
    fn resolve(&self, node: &NodeRef, original: Option<&String>) -> Option<String> {
        if let Some(next) = original.and_then(|tag| self.copies.get(tag)) {
            return next.clone();
        }
        self.nodes.get(node).cloned().flatten()
    }

    // A missing local tag can be temporarily unavailable. Preserve it
    // unless a known endpoint or optimized copy has moved or disappeared.
    fn members_unchanged(&self, g: &SyncGroup, old: &PolicyGroup) -> bool {
        let same = |(n, tag): (&NodeRef, &String)| {
            if let Some(next) = self.copies.get(tag) {
                return next.as_ref() == Some(tag);
            }
            n.source_sync_id.is_empty() || self.nodes.get(n).and_then(Option::as_ref) == Some(tag)
        };
        g.members.iter().zip(&old.members).all(same) && g.manual_member.iter().zip(&old.manual_member).all(same)
    }

    fn routing(
        &self,
        old: &Routing,
        kept: impl Fn(SyncKind, &str) -> bool,
        desired: &SyncRouting,
        pending: &mut SyncRouting,
    ) -> SyncResult<Routing> {
        let mut next = Routing { cn_direct: old.cn_direct, ..Default::default() };
        // Generated groups cannot cross devices. Keep the receiver's own
        // definitions only while the original provider is still present.
        next.groups.extend(old.groups.iter().filter(|g| g.source_subscription.is_some()).cloned());
        // New profiles can also target generated subscription groups.
        for provider in self.settings.routing.groups.iter().filter(|g| g.source_subscription.is_some()) {
            if next.groups.iter().any(|g| g.id == provider.id) {
                continue;
            }
            let Some(target) = group_ref(provider, self.settings) else { continue };
            if desired.rules.iter().any(|r| r.group.as_ref() == Some(&target))
                || desired.rule_sets.iter().any(|s| s.group.as_ref() == Some(&target))
            {
                next.groups.push(provider.clone());
            }
        }
        for g in &desired.groups {
            let previous = old.groups.iter().find(|v| v.sync_id.as_ref() == Some(&g.sync_id));
            let retained = previous.filter(|_| kept(SyncKind::Group, &g.sync_id));
            if let Some(old_group) = retained.filter(|old| self.members_unchanged(g, old)) {
                next.groups.push(old_group.clone());
                continue;
            }
            // Merging preserves member order within a chosen group. Follow
            // the original slots even if several copy tags now look alike.
            let members: Option<Vec<_>> = g
                .members
                .iter()
                .enumerate()
                .map(|(i, n)| self.resolve(n, retained.and_then(|v| v.members.get(i))))
                .collect();
            let pin =
                g.manual_member.as_ref().and_then(|n| self.resolve(n, retained.and_then(|v| v.manual_member.as_ref())));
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
                name: retained.map_or(&g.name, |v| &v.name).clone(),
                kind: g.kind,
                source_subscription: None,
                members,
                manual_member: pin,
                fail_closed: g.fail_closed,
            });
        }
        // Rebuilding a table must not change the primary group by moving
        // every generated group ahead of existing custom groups.
        next.groups.sort_by_key(|g| old.groups.iter().position(|v| v.id == g.id).unwrap_or(usize::MAX));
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
            if let Some(existing) = previous {
                if kept(SyncKind::Rule, &r.sync_id)
                    && (existing.group.is_none() && r.group.is_none()
                        || old.groups.iter().any(|g| Some(&g.id) == existing.group.as_ref() && next.groups.contains(g)))
                {
                    next.rules.push(existing.clone());
                    continue;
                }
            }
            let target = r.group.as_ref().and_then(group);
            let blocked = r.group.is_some() && target.is_none();
            if blocked {
                retain_or_replace(&mut pending.rules, r.clone(), |v| &v.sync_id);
            } else if r.action != RuleAction::Reject {
                pending.rules.retain(|v| v.sync_id != r.sync_id);
            }
            let id = previous.map_or_else(|| format!("r{}", r.sync_id), |v| v.id.clone());
            let mut rule = r.to_rule(id, target);
            if let Some(old) = previous.filter(|_| kept(SyncKind::Rule, &r.sync_id)) {
                rule.note.clone_from(&old.note);
            }
            if blocked {
                rule.action = RuleAction::Reject;
            }
            next.rules.push(rule);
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

    fn profile(
        &self,
        p: &SyncProfile,
        previous: Option<&Profile>,
        local: Option<&SyncProfile>,
        copies_for: impl FnOnce(&[String], &[String]) -> TagChanges,
    ) -> SyncResult<Option<Profile>> {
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
        // A profile can enable a dormant source or omit a literal that
        // occupies a generated tag in the active configuration.
        let retained = self.plan.local.contains(SyncKind::Profile, &p.sync_id);
        let scoped = retained.then(|| Self { copies: copies_for(&profile.sources, &sources), ..*self });
        let bindings = scoped.as_ref().unwrap_or(self);
        let original = previous.filter(|_| retained).and_then(|p| p.selected.as_ref());
        profile.selected = p.selected.as_ref().and_then(|n| bindings.resolve(n, original));
        if profile.selected.is_none() && p.selected.is_some() {
            return Ok(None);
        }
        profile.sources = sources;
        // A remote edit to another field can leave the public name unchanged.
        if !retained && local.is_none_or(|old| old.name != p.name) {
            profile.name.clone_from(&p.name);
        }
        let mut missing = SyncRouting::default();
        profile.routing = bindings.routing(&profile.routing, |_, _| retained, &p.routing, &mut missing)?;
        if missing != SyncRouting::default() {
            return Ok(None);
        }
        profile.routing.cn_direct = p.cn_direct;
        Ok(Some(profile))
    }
}

fn restore_manual(
    mut records: Vec<ManualRecord>,
    local: &SyncPayload,
    plan: &merge::MergePlan,
) -> SyncResult<Vec<ManualRecord>> {
    let merged = &plan.merged.payload;
    let mut restored = Vec::with_capacity(merged.manual_nodes.len());
    for n in &merged.manual_nodes {
        let old = local.manual_nodes.iter().find(|m| m.sync_id == n.sync_id);
        let raw = records.iter().position(|r| r.sync_id.as_ref() == Some(&n.sync_id)).map(|i| records.swap_remove(i));
        // The portable name can be a redaction. Keep unchanged local
        // records, including their original names and credentials, on disk.
        if old == Some(n) {
            restored.push(raw.ok_or(INVALID_PAYLOAD)?);
            continue;
        }
        let mut node = n.node().ok_or(INVALID_PAYLOAD)?;
        if let (Some(old), Some(raw)) = (old, raw) {
            // Keep private local names when publication adds a redaction
            // or changes a suffix. An imported placeholder still needs to
            // move out of the way of a newly added literal.
            if n.has_replacement_label()
                && (plan.retained_manual_names.contains(&n.sync_id)
                    || old.has_replacement_label() && raw.node.name != old.name)
            {
                node.name.clone_from(&raw.node.name);
            }
        }
        let node = manual::normalize_node(node).map_err(|_| INVALID_PAYLOAD)?;
        restored.push(ManualRecord { sync_id: Some(n.sync_id.clone()), node });
    }
    Ok(restored)
}

pub(crate) fn materialize(
    settings: &Settings,
    parsed: &Parsed,
    records: Vec<ManualRecord>,
    local: &SyncPayload,
    plan: &merge::MergePlan,
    generate: &mut dyn FnMut() -> SyncResult<String>,
) -> SyncResult<Candidate> {
    let merged = &plan.merged;
    let p = &merged.payload;
    p.validate()?;
    // Capture the receiver's runtime tags before consuming the original
    // records. They can differ from both the stored names and the wire labels.
    let mut previous_tags = HashMap::new();
    if let Some(source) = settings.source(MANUAL_SOURCE) {
        for record in &records {
            let alias = source.tag_aliases.get_key_value(&record.node.name);
            let tag = alias.map_or(&record.node.name, |(_, tag)| tag);
            let id = record.sync_id.clone().ok_or(INVALID_PAYLOAD)?;
            let identity = (source.sync_id.clone().ok_or(INVALID_PAYLOAD)?, id);
            previous_tags.insert(identity, (tag.clone(), alias.map(|(name, _)| name)));
        }
    }
    let before = CopyIndex::new(settings, parsed, &records);
    let manual = restore_manual(records, local, plan)?;
    let mut next =
        Candidate { settings: settings.clone(), parsed: parsed.clone(), manual, invalidated: HashSet::new() };
    next.sources(local, plan, generate)?;
    let mut nodes = HashMap::new();
    let mut changed_tags = HashMap::new();
    let mut labels = publication::Redactions::default();
    labels.include_payload(p);
    labels.include_nodes(next.parsed.values().flatten().map(|n| &n.kind));
    let index = node_index(&next.settings, &next.parsed, &next.manual);
    let slots = labels.binding_labels(index.iter().map(|(_, n)| n), &p.local_nodes);
    for ((tag, mut n), slot) in index.into_iter().zip(slots) {
        // Match the published reference, but bind it to the raw local tag.
        if let Some(manual) = n.manual_sync_id.as_ref().and_then(|id| p.manual_nodes.iter().find(|m| &m.sync_id == id))
        {
            // Renaming a stored node to its existing alias leaves the effective
            // tag untouched. It is still a rename for protection purposes.
            let identity = (n.source_sync_id.clone(), manual.sync_id.clone());
            if let Some((old, original)) = previous_tags.remove(&identity) {
                if old != tag || original.unwrap_or(&old) != &n.name {
                    changed_tags.insert(old, Some(tag.clone()));
                }
            }
            n.name.zeroize();
            n.name.clone_from(&manual.name);
        } else if let Some(name) = slot {
            n.name.zeroize();
            n.name = name;
        }
        nodes.entry(n).and_modify(|v| *v = None).or_insert(Some(tag));
    }
    changed_tags.extend(previous_tags.into_values().map(|(old, _)| (old, None)));
    next.settings.cf_names.retain_mut(|tag| update_tag(tag, &changed_tags));
    next.settings.cf_lines.retain_mut(|line| update_tag(&mut line.node, &changed_tags));
    let after = CopyIndex::new(&next.settings, &next.parsed, &next.manual);
    let copies = before.changes(&after, None, None);
    let bindings = Bindings { settings: &next.settings, nodes: &nodes, copies, plan };
    let mut pending = settings.pending_sync_refs.clone();
    if !pending.favorites.is_empty() {
        // Replace a previous unresolved spelling once by identity. Deleted
        // favorites must not remain queued for a later refresh either.
        let handled: HashSet<_> = p
            .favorites
            .iter()
            .map(merge::favorite_id)
            .chain(p.tombstones.iter().filter(|t| t.kind == SyncKind::Favorite).map(|t| t.sync_id.clone()))
            .collect();
        pending.favorites.retain(|n| !handled.contains(&merge::favorite_id(n)));
    }
    let mut favorites = Vec::new();
    for n in &p.favorites {
        let original = (n.source_sync_id.is_empty() && settings.favorite_nodes.contains(&n.name)).then_some(&n.name);
        if let Some(tag) = bindings.resolve(n, original) {
            favorites.push(tag);
        } else if original.is_some() && !bindings.copies.contains_key(&n.name) {
            favorites.push(n.name.clone());
        } else {
            pending.favorites.push(n.clone());
        }
    }
    let routing = if local.routing == p.routing
        && next.settings.routing == settings.routing
        && p.routing.groups.iter().all(|g| {
            settings
                .routing
                .groups
                .iter()
                .any(|old| old.sync_id.as_ref() == Some(&g.sync_id) && bindings.members_unchanged(g, old))
        }) {
        settings.routing.clone()
    } else {
        bindings.routing(
            &next.settings.routing,
            |kind, id| plan.local.contains(kind, id),
            &p.routing,
            &mut pending.routing,
        )?
    };
    let mut profiles = Vec::new();
    for profile in &p.profiles {
        let previous = next.settings.profiles.iter().find(|v| v.sync_id.as_ref() == Some(&profile.sync_id));
        let original = local.profiles.iter().find(|v| v.sync_id == profile.sync_id);
        if let Some(restored) =
            bindings.profile(profile, previous, original, |old, new| before.changes(&after, Some(old), Some(new)))?
        {
            profiles.push(restored);
            pending.profiles.retain(|v| v.sync_id != profile.sync_id);
        } else {
            retain_or_replace(&mut pending.profiles, profile.clone(), |v| &v.sync_id);
            if let Some(previous) = previous {
                profiles.push(previous.clone());
            }
        }
    }
    let copies = bindings.copies;
    let s = &mut next.settings;
    for tag in [&mut s.selected, &mut s.last_connected_line] {
        if let Some(new) = tag.as_ref().and_then(|t| copies.get(t).or_else(|| changed_tags.get(t))) {
            tag.clone_from(new);
        }
    }
    s.sync_aliases.clone_from(&p.local_aliases);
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
    check_protection(settings, parsed, &next, &changed_tags)?;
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

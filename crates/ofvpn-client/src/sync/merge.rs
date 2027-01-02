//! Pure, deterministic merge. Both preview and apply run this code, and only
//! the redacted decision record (never the merged payload) is UI-facing.
use super::{
    model::*,
    publication::{Redactions, ReferenceNames},
    reconcile, SyncResult, INVALID_PAYLOAD,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, HashSet},
};
use zeroize::Zeroize;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resolution {
    #[default]
    KeepLocal,
    UseRemote,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SyncApplyOptions {
    /// Required for file apply. A pure merge has no file or device to bind.
    pub preview_id: String,
    /// Keys come from preview.conflicts. The reserved "mass_delete" key
    /// requires UseRemote when preview.mass_delete_warning is set.
    pub resolutions: BTreeMap<String, Resolution>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SyncChange {
    pub kind: SyncKind,
    pub sync_id: String,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SyncConflict {
    pub conflict_id: String,
    pub kind: SyncKind,
    pub sync_id: String,
    pub label: String,
    pub local_summary: String,
    pub remote_summary: String,
    pub default: Resolution,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SyncMergePreview {
    pub preview_id: String,
    pub resolutions: BTreeMap<String, Resolution>,
    pub added: Vec<SyncChange>,
    pub updated: Vec<SyncChange>,
    pub deleted: Vec<SyncChange>,
    pub unchanged: Vec<SyncChange>,
    pub conflicts: Vec<SyncConflict>,
    pub missing_refs: Vec<SyncChange>,
    pub pending_templates: PendingSyncTemplates,
    pub skipped_unsafe: Vec<SyncChange>,
    pub mass_delete_warning: bool,
}

impl SyncMergePreview {
    pub(crate) fn update_delete_warning(&mut self) {
        let count = self.deleted.len();
        let prior = count + self.updated.len() + self.unchanged.len();
        self.mass_delete_warning = count >= 20 || (count >= 5 && count * 2 >= prior);
    }

    pub fn apply_options(&self) -> SyncApplyOptions {
        SyncApplyOptions { preview_id: self.preview_id.clone(), resolutions: self.resolutions.clone() }
    }
}

pub struct SyncMerge {
    pub payload: SyncPayload,
    pub preview: SyncMergePreview,
}

// Keep the receiver's choices outside both the portable payload and preview.
// Sanitizing a label after merging must not turn a local choice into an edit.
#[derive(Default)]
pub(super) struct LocalChoices(HashMap<SyncKind, HashSet<String>>);

impl LocalChoices {
    pub(super) fn contains(&self, kind: SyncKind, id: &str) -> bool {
        self.0.get(&kind).is_some_and(|ids| ids.contains(id))
    }
}

pub(crate) struct MergePlan {
    pub(super) local: LocalChoices,
    pub merged: SyncMerge,
    // A newly imported credential may require hiding a previously public
    // local name. Remember the choice before sanitizing the combined data.
    pub(super) retained_manual_names: HashSet<String>,
}

type ItemKey = (SyncKind, String);
pub(crate) type Aliases = HashMap<ItemKey, String>;

struct Merge<'a> {
    local: LocalChoices,
    three_way: bool,
    options: &'a SyncApplyOptions,
    aliases: Aliases,
    local_deleted: HashSet<ItemKey>,
    remote_deleted: HashSet<ItemKey>,
    preview: SyncMergePreview,
    tombstones: HashMap<ItemKey, SyncTombstone>,
}

impl Merge<'_> {
    fn conflict(&mut self, item: SyncChange, local_summary: String, remote_summary: String) -> Resolution {
        // A read-only preview of a legacy item may have an ephemeral local
        // identity. Bind the user's choice to the durable incoming identity.
        let incoming = self.aliases.get(&(item.kind, item.sync_id.clone())).unwrap_or(&item.sync_id);
        let conflict_id = format!("{:?}/{}", item.kind, incoming);
        let choice = self.options.resolutions.get(&conflict_id).copied().unwrap_or_default();
        self.preview.conflicts.push(SyncConflict {
            conflict_id,
            kind: item.kind,
            sync_id: item.sync_id,
            label: item.label,
            local_summary,
            remote_summary,
            default: Resolution::KeepLocal,
        });
        choice
    }

    fn table<T: Clone + Eq>(
        &mut self,
        kind: SyncKind,
        local: &[T],
        remote: &[T],
        base: &[T],
        id: impl Fn(&T) -> String,
        label: impl Fn(&T) -> String,
    ) -> Vec<T> {
        let by_id = |items: &[T]| items.iter().enumerate().map(|(i, t)| (id(t), i)).collect::<HashMap<_, _>>();
        let l = by_id(local);
        let r = by_id(remote);
        let b = by_id(base);
        let mut output = Vec::new();
        let mut seen = HashSet::new();
        for entry in local.iter().chain(remote).chain(base) {
            let key = id(entry);
            if !seen.insert(key.clone()) {
                continue;
            }
            let pair = (kind, key.clone());
            let left = l.get(&key).map(|i| &local[*i]);
            let right = r.get(&key).map(|i| &remote[*i]);
            let ancestor = b.get(&key).map(|i| &base[*i]);
            let local_deleted = self.local_deleted.contains(&pair);
            let remote_deleted = self.remote_deleted.contains(&pair);
            let a = left.filter(|_| !local_deleted);
            let z = right.filter(|_| !remote_deleted);
            let item = SyncChange { kind, sync_id: key, label: label(entry) };
            let mut conflict = false;
            let chosen = if a == z {
                a
            } else if self.three_way && ancestor.is_some() && a == ancestor {
                z
            } else if self.three_way && ancestor.is_some() && z == ancestor {
                a
            } else if ancestor.is_none() && (local_deleted || remote_deleted) {
                // No common copy to establish a later edit. Never revive
                // an offline copy just because the base is unavailable.
                None
            } else if ancestor.is_none() && (a.is_none() || z.is_none()) {
                a.or(z)
            } else {
                conflict = true;
                let summary = |v: Option<&T>| v.map(&label).unwrap_or_else(|| "Deleted".into());
                let (mut local_summary, mut remote_summary) = (summary(a), summary(z));
                if local_summary == remote_summary {
                    // Credentials and raw source contents must never appear in
                    // a preview even when they are the only differences.
                    local_summary.push_str(" (local content)");
                    remote_summary.push_str(" (remote content)");
                }
                match self.conflict(item.clone(), local_summary, remote_summary) {
                    Resolution::KeepLocal => a,
                    Resolution::UseRemote => z,
                }
            };
            if !conflict {
                match (left, chosen) {
                    (None, Some(_)) => self.preview.added.push(item),
                    (Some(_), None) => self.preview.deleted.push(item),
                    (Some(old), Some(new)) if old != new => self.preview.updated.push(item),
                    (Some(_), Some(_)) => self.preview.unchanged.push(item),
                    (None, None) => {}
                }
            }
            if let Some(value) = chosen {
                if left == Some(value)
                    && matches!(kind, SyncKind::Source | SyncKind::Profile | SyncKind::Group | SyncKind::Rule)
                {
                    self.local.0.entry(kind).or_default().insert(pair.1.clone());
                }
                self.tombstones.remove(&pair);
                output.push(value.clone());
            }
        }
        output
    }
}

fn favorite_digest(value: &impl Serialize) -> String {
    let bytes = zeroize::Zeroizing::new(serde_json::to_vec(value).expect("node reference"));
    hex::encode(Sha256::digest(&*bytes))
}

pub(super) fn manual_favorite_id(source: &str, manual: &str) -> String {
    favorite_digest(&(source, manual))
}

pub(super) fn favorite_id(node: &NodeRef) -> String {
    // Manual favorites and their tombstones follow the durable record.
    match &node.manual_sync_id {
        Some(id) => manual_favorite_id(&node.source_sync_id, id),
        None => favorite_digest(node),
    }
}

// Check identities before applying this transfer's URL aliases or masks.
// Either could make a different cached row look like an existing favorite.
fn known_favorites(local: &SyncPayload, base: Option<&SyncPayload>) -> HashSet<String> {
    let mut ids: HashSet<_> = local
        .favorites
        .iter()
        .chain(base.into_iter().flat_map(|p| &p.favorites))
        .map(favorite_id)
        .chain(local.tombstones.iter().filter(|t| t.kind == SyncKind::Favorite).map(|t| t.sync_id.clone()))
        .collect();
    for (incoming, target) in &local.local_aliases.favorites {
        if ids.contains(target) {
            ids.insert(incoming.clone());
        }
    }
    ids
}

// Compare dependent records after resolving the manual-node choices. Only
// rewrite an exact reference to a surviving row with the same endpoint.
// Looking up the original reference once also handles swaps and name reuse.
fn align_manual_refs(payload: &mut Cow<'_, SyncPayload>, source: &str, chosen: &HashMap<&str, &SyncManualNode>) {
    let mut changes = HashMap::new();
    for old in &payload.manual_nodes {
        let Some(new) = chosen.get(old.sync_id.as_str()) else { continue };
        if old.name != new.name && old.host == new.host && old.protocol == new.protocol && old.port == new.port {
            changes.insert(old.reference(source), &new.name);
        }
    }
    if !changes.is_empty() {
        align_refs(payload.to_mut(), |n| changes.get(n).copied());
    }
}

fn align_refs<'a>(data: &mut SyncPayload, replacement: impl Fn(&NodeRef) -> Option<&'a String>) {
    let profiles = data.profiles.iter_mut().flat_map(|p| p.selected.iter_mut().chain(p.routing.node_refs_mut()));
    for n in data
        .favorites
        .iter_mut()
        .chain(data.routing.node_refs_mut())
        .chain(profiles)
        .chain(data.pending_templates.node_refs_mut())
        // Leave subscription names intact until sanitize records their
        // correspondence to slots. Manual renames still update the index.
        .chain(data.local_nodes.iter_mut().filter(|n| n.manual_sync_id.is_some()))
    {
        if let Some(name) = replacement(n) {
            n.name.zeroize();
            n.name.push_str(name);
        }
    }
}

fn order_by<T>(values: &mut [T], preferred: &[T], id: impl Fn(&T) -> &str) {
    let positions: HashMap<_, _> = preferred.iter().enumerate().map(|(i, v)| (id(v), i)).collect();
    values.sort_by_key(|v| positions.get(id(v)).copied().unwrap_or(usize::MAX));
}

pub fn preview_merge(
    local: &SyncPayload,
    remote: &SyncPayload,
    base: Option<&SyncPayload>,
    local_allow_http: bool,
) -> SyncResult<SyncMergePreview> {
    Ok(merge(local, remote, base, local_allow_http, &SyncApplyOptions::default())?.preview)
}

pub fn merge(
    local: &SyncPayload,
    remote: &SyncPayload,
    base: Option<&SyncPayload>,
    local_allow_http: bool,
    options: &SyncApplyOptions,
) -> SyncResult<SyncMerge> {
    let inline = local.inline_nodes();
    let cached = || {
        let mut nodes = reconcile::inline_refs(&inline);
        nodes.extend(local.local_nodes.iter().filter(|n| !inline.contains_key(&n.source_sync_id)).cloned());
        nodes
    };
    let mut result = merge_records(
        local,
        remote.clone(),
        base,
        local_allow_http,
        options,
        cached,
        inline.values().flatten().map(|n| &n.kind),
    )?
    .merged;
    reconcile::missing(local, &result.payload, &mut result.preview);
    Ok(result)
}

pub(crate) fn merge_records<'a>(
    local: &SyncPayload,
    mut remote: SyncPayload,
    base: Option<&SyncPayload>,
    local_allow_http: bool,
    options: &SyncApplyOptions,
    cached: impl FnOnce() -> Vec<NodeRef>,
    local_kinds: impl Iterator<Item = &'a ofvpn_core::node::NodeKind> + Clone,
) -> SyncResult<MergePlan> {
    for data in [Some(local), Some(&remote), base].into_iter().flatten() {
        data.check_identities()?;
    }
    let inline = remote.inline_nodes();
    let redactions = || {
        let mut labels = Redactions::default();
        labels.include_nodes(inline.values().flatten().map(|n| &n.kind));
        labels.include_nodes(local_kinds.clone());
        labels.include_payload(local);
        if let Some(base) = base {
            labels.include_payload(base);
        }
        labels
    };
    // A receiving device can know additional credentials. Rebuild the
    // canonical order before masking a previously visible reference.
    remote.local_nodes = reconcile::inline_refs(&inline);
    remote.local_cached_names = CachedNames::default();
    let inline_count = remote.local_nodes.len();
    reconcile::include_cached_refs(local, &mut remote, base.is_none(), cached);
    let known_favorites = if remote.local_nodes.len() > inline_count && !remote.favorites.is_empty() {
        known_favorites(local, base)
    } else {
        HashSet::new()
    };
    remote.sanitize(redactions(), ReferenceNames::Incoming { inline_count, known_favorites }, None);
    let mut preview = SyncMergePreview::default();
    let aliases = reconcile::prepare(local, &mut remote, &inline, base.is_none(), local_allow_http, &mut preview)?;
    let deleted = |p: &SyncPayload| p.tombstones.iter().map(|t| (t.kind, t.sync_id.clone())).collect();
    let mut m = Merge {
        local: LocalChoices::default(),
        three_way: base.is_some(),
        options,
        aliases,
        local_deleted: deleted(local),
        remote_deleted: deleted(&remote),
        preview,
        tombstones: HashMap::new(),
    };
    for t in local.tombstones.iter().chain(&remote.tombstones) {
        let slot = m.tombstones.entry((t.kind, t.sync_id.clone())).or_insert_with(|| t.clone());
        if t.deleted_revision > slot.deleted_revision {
            *slot = t.clone();
        }
    }
    let mut ancestor = base.cloned().unwrap_or_default();
    if base.is_some() {
        reconcile::remap(&mut ancestor, &mut remote.local_aliases, local)?;
    }
    let b = &ancestor;
    let mut sources = m.table(
        SyncKind::Source,
        &local.sources,
        &remote.sources,
        &b.sources,
        |s| s.sync_id.clone(),
        |s| format!("{} ({}, {}, enabled = {}, auto = {})", s.name, s.kind, s.origin, s.enabled, s.in_auto),
    );
    if m.three_way && local.sources == b.sources {
        order_by(&mut sources, &remote.sources, |s| &s.sync_id);
    }
    let nodes = m.table(
        SyncKind::ManualNode,
        &local.manual_nodes,
        &remote.manual_nodes,
        &b.manual_nodes,
        |n| n.sync_id.clone(),
        |n| format!("{} ({})", n.name, n.protocol),
    );
    // A sender can rename a node and reuse its old name in the same
    // snapshot. Keeping the local name defers the addition until the user
    // takes the rename. Never coalesce the two identities.
    let mut names = HashSet::new();
    let mut manual_nodes = Vec::with_capacity(nodes.len());
    for node in nodes {
        // Publication allocates replacement labels against the final union
        // of literal names. Only literal duplicates block the merge here.
        if node.has_replacement_label() || names.insert(node.name.trim().to_owned()) {
            manual_nodes.push(node);
            continue;
        }
        // A resolution that would discard an existing local identity is
        // ambiguous. Only an addition blocked by an unresolved rename can wait.
        let added = m.preview.added.iter().position(|c| c.kind == SyncKind::ManualNode && c.sync_id == node.sync_id);
        let blocked = m.preview.conflicts.iter().any(|c| {
            c.kind == SyncKind::ManualNode
                && local.manual_nodes.iter().any(|old| old.sync_id == c.sync_id && old.name == node.name)
        });
        let Some(index) = added.filter(|_| blocked) else { return Err(INVALID_PAYLOAD) };
        m.preview.added.remove(index);
        m.preview.missing_refs.push(SyncChange {
            kind: SyncKind::ManualNode,
            sync_id: node.sync_id.clone(),
            label: "Name still in use by another manual node".into(),
        });
    }
    let mut left = Cow::Borrowed(local);
    // A later transfer can hide names that were visible on first contact.
    // Compare those references under the same labels before computing
    // favorite identities, so an existing favorite isn't added a second time.
    {
        let mut labels = redactions();
        labels.include_payload(&remote);
        let url_sources = local.sources.iter().filter(|s| s.origin == "url").map(|s| s.sync_id.as_str()).collect();
        let slots = labels.subscription_labels(&local.local_nodes, &url_sources, &local.local_cached_names);
        let changes: HashMap<_, _> = local
            .local_nodes
            .iter()
            .zip(&slots)
            .filter_map(|(n, slot)| Some((n, slot.as_ref().filter(|s| **s != n.name)?)))
            .collect();
        if !changes.is_empty() {
            align_refs(left.to_mut(), |n| changes.get(n).copied());
        }
    }
    let mut right = Cow::Owned(remote);
    let mut base_records = Cow::Owned(ancestor);
    if let Some(source) = sources.iter().find(|s| s.origin == "manual") {
        let chosen = manual_nodes.iter().map(|n| (n.sync_id.as_str(), n)).collect();
        for data in [&mut left, &mut right, &mut base_records] {
            align_manual_refs(data, &source.sync_id, &chosen);
        }
    }
    let (local, mut remote, b) = (&*left, right.into_owned(), &*base_records);
    let favorites =
        m.table(SyncKind::Favorite, &local.favorites, &remote.favorites, &b.favorites, favorite_id, |n| n.name.clone());
    let (l, r, old) = (&local.routing, &remote.routing, &b.routing);
    let groups = m.table(
        SyncKind::Group,
        &l.groups,
        &r.groups,
        &old.groups,
        |g| g.sync_id.clone(),
        |g| format!("{} ({}, fail closed = {})", g.name, g.members.len(), g.fail_closed),
    );
    let mut rules = m.table(
        SyncKind::Rule,
        &l.rules,
        &r.rules,
        &old.rules,
        |v| v.sync_id.clone(),
        |v| format!("{:?} {} → {:?}", v.kind, v.value, v.action),
    );
    let same_order =
        |a: &SyncRouting, b: &SyncRouting| a.rules.iter().map(|r| &r.sync_id).eq(b.rules.iter().map(|r| &r.sync_id));
    if m.three_way && !same_order(r, old) && !same_order(l, r) {
        let prefer_remote = same_order(l, old)
            || m.conflict(
                SyncChange { kind: SyncKind::RuleOrder, sync_id: "order".into(), label: "Rule order".into() },
                format!("Local order ({} rules)", l.rules.len()),
                format!("Remote order ({} rules)", r.rules.len()),
            ) == Resolution::UseRemote;
        if prefer_remote {
            let prior: Vec<_> = rules.iter().map(|v| v.sync_id.clone()).collect();
            order_by(&mut rules, &r.rules, |v| &v.sync_id);
            if same_order(l, old) && prior.iter().ne(rules.iter().map(|v| &v.sync_id)) {
                m.preview.updated.push(SyncChange {
                    kind: SyncKind::RuleOrder,
                    sync_id: "order".into(),
                    label: "Rule order".into(),
                });
            }
        }
    }
    let rule_sets = m.table(
        SyncKind::RuleSet,
        &l.rule_sets,
        &r.rule_sets,
        &old.rule_sets,
        |s| s.id.clone(),
        |s| format!("{} → {:?}", s.id, s.action),
    );
    let profiles = m.table(
        SyncKind::Profile,
        &local.profiles,
        &remote.profiles,
        &b.profiles,
        |p| p.sync_id.clone(),
        |p| p.name.clone(),
    );
    // Opting out of preferences on either side is never a deletion.
    let ui_prefs = if remote.ui_prefs.is_none() {
        local.ui_prefs.clone()
    } else {
        m.table(
            SyncKind::UiPrefs,
            local.ui_prefs.as_slice(),
            remote.ui_prefs.as_slice(),
            b.ui_prefs.as_slice(),
            |_| "preferences".into(),
            |p| format!("{} / {} / {}", p.language, p.theme, p.node_sort),
        )
        .pop()
    };
    m.preview.pending_templates = remote.pending_templates.clone();
    // Pending offers are independent of the receiver's active policies.
    // Keep both sets of offers for a subsequent upload without offering
    // the local device its own templates for confirmation.
    let mut templates = std::mem::take(&mut remote.pending_templates);
    for template in &local.pending_templates.isolation {
        if !templates.isolation.iter().any(|t| t.sync_id == template.sync_id) {
            templates.isolation.push(template.clone());
        }
    }
    if templates.ai_guard.is_none() {
        templates.ai_guard.clone_from(&local.pending_templates.ai_guard);
    }
    let mut tombstones: Vec<_> = m.tombstones.into_values().collect();
    tombstones.sort_by_key(|t| (t.kind as u8, t.sync_id.clone()));
    // Use the index built from the chosen body. A reordered body still
    // needs its masks from before credential resolution, but a replacement
    // must never inherit the old node's mask by endpoint and rank alone.
    let retained: HashSet<_> = sources
        .iter()
        .filter(|s| local.sources.iter().any(|old| old.sync_id == s.sync_id && old.url == s.url && old.body == s.body))
        .map(|s| &s.sync_id)
        .collect();
    let replaced: HashSet<_> =
        sources.iter().filter(|s| s.body.is_some() && !retained.contains(&s.sync_id)).map(|s| &s.sync_id).collect();
    let mut local_cached_names = local.local_cached_names.clone();
    local_cached_names.by_slot.retain(|n, _| retained.contains(&n.source_sync_id));
    let local_nodes = local
        .local_nodes
        .iter()
        .filter(|n| retained.contains(&n.source_sync_id))
        .cloned()
        .chain(remote.local_nodes.drain(..inline_count).filter(|n| replaced.contains(&n.source_sync_id)))
        .collect();
    let mut payload = SyncPayload {
        secrets_excluded: local.secrets_excluded,
        local_aliases: std::mem::take(&mut remote.local_aliases),
        sources,
        manual_nodes,
        favorites,
        routing: SyncRouting { rules, groups, rule_sets },
        profiles,
        ui_prefs,
        pending_templates: templates,
        tombstones,
        local_nodes,
        local_cached_names,
        local_provider_groups: local.local_provider_groups.clone(),
        schema_version: SCHEMA_VERSION,
    };
    for (id, choice) in &options.resolutions {
        if !m.preview.conflicts.iter().any(|c| &c.conflict_id == id) && id != "mass_delete" {
            return Err(INVALID_PAYLOAD);
        }
        m.preview.resolutions.insert(id.clone(), *choice);
    }
    m.preview.update_delete_warning();
    let retained_manual_names = local
        .manual_nodes
        .iter()
        .filter(|old| {
            !old.has_replacement_label()
                && payload.manual_nodes.iter().any(|n| old.sync_id == n.sync_id && old.name == n.name)
        })
        .map(|n| n.sync_id.clone())
        .collect();
    let mut labels = redactions();
    labels.include_payload(&remote);
    payload.sanitize(labels, ReferenceNames::Published, Some(&mut m.preview));
    payload.check_identities()?;
    Ok(MergePlan { local: m.local, merged: SyncMerge { payload, preview: m.preview }, retained_manual_names })
}

impl SyncPayload {
    pub(super) fn check_identities(&self) -> SyncResult<()> {
        let mut seen = HashSet::new();
        if self
            .item_keys()
            .into_iter()
            .chain(self.tombstones.iter().map(|t| (t.kind, t.sync_id.clone())))
            .any(|key| !seen.insert(key))
        {
            return Err(INVALID_PAYLOAD);
        }
        for p in &self.profiles {
            // Aliases may coalesce distinct source or rule IDs inside a
            // profile even when neither row is present in the global table.
            let mut sources = HashSet::new();
            let mut rules = HashSet::new();
            if p.sources.iter().any(|id| !sources.insert(id))
                || p.routing.rules.iter().any(|r| !rules.insert(&r.sync_id))
            {
                return Err(INVALID_PAYLOAD);
            }
        }
        Ok(())
    }

    fn item_keys(&self) -> Vec<ItemKey> {
        let mut keys = Vec::new();
        keys.extend(self.sources.iter().map(|s| (SyncKind::Source, s.sync_id.clone())));
        keys.extend(self.manual_nodes.iter().map(|n| (SyncKind::ManualNode, n.sync_id.clone())));
        keys.extend(self.favorites.iter().map(|n| (SyncKind::Favorite, favorite_id(n))));
        keys.extend(self.routing.rules.iter().map(|r| (SyncKind::Rule, r.sync_id.clone())));
        keys.extend(self.routing.groups.iter().map(|g| (SyncKind::Group, g.sync_id.clone())));
        keys.extend(self.routing.rule_sets.iter().map(|r| (SyncKind::RuleSet, r.id.clone())));
        keys.extend(self.profiles.iter().map(|p| (SyncKind::Profile, p.sync_id.clone())));
        keys
    }

    /// Stamp deletions at publication time, when the writer knows its next
    /// revision. An omitted option or a device-local template isn't a delete.
    pub fn record_deletions(&mut self, previous: &Self, now: u64, revision: u64, device_id: &str) {
        let mut known: HashSet<_> = self.item_keys().into_iter().collect();
        known.extend(self.tombstones.iter().map(|t| (t.kind, t.sync_id.clone())));
        for (kind, sync_id) in previous.item_keys().into_iter().filter(|item| !known.contains(item)) {
            self.tombstones.push(SyncTombstone {
                kind,
                sync_id,
                deleted_at: now,
                deleted_revision: revision,
                deleted_by_device: device_id.into(),
            });
        }
    }
}

#[cfg(test)]
mod tests;

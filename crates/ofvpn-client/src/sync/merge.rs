//! Pure, deterministic merge. Both preview and apply run this code, and only
//! the redacted decision record (never the merged payload) is UI-facing.
use super::{model::*, reconcile};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};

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

pub struct SyncMerge {
    pub payload: SyncPayload,
    pub preview: SyncMergePreview,
}

type ItemKey = (SyncKind, String);
pub(crate) type Aliases = HashMap<ItemKey, String>;

struct Merge<'a> {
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
                self.tombstones.remove(&pair);
                output.push(value.clone());
            }
        }
        output
    }
}

fn favorite_id(node: &NodeRef) -> String {
    hex::encode(Sha256::digest(serde_json::to_vec(node).expect("node reference")))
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
) -> SyncMergePreview {
    merge(local, remote, base, local_allow_http, &SyncApplyOptions::default()).preview
}

pub fn merge(
    local: &SyncPayload,
    remote: &SyncPayload,
    base: Option<&SyncPayload>,
    local_allow_http: bool,
    options: &SyncApplyOptions,
) -> SyncMerge {
    let mut remote = remote.clone();
    let mut preview = SyncMergePreview::default();
    let aliases = reconcile::prepare(local, &mut remote, base.is_none(), local_allow_http, &mut preview);
    let deleted = |p: &SyncPayload| p.tombstones.iter().map(|t| (t.kind, t.sync_id.clone())).collect();
    let mut m = Merge {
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
    let empty = SyncPayload::default();
    let b = base.unwrap_or(&empty);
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
    let manual_nodes = m.table(
        SyncKind::ManualNode,
        &local.manual_nodes,
        &remote.manual_nodes,
        &b.manual_nodes,
        |n| n.sync_id.clone(),
        |n| format!("{} ({})", n.name, n.protocol),
    );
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
    if m.three_way && r.rules != old.rules && l.rules != r.rules {
        let prefer_remote = l.rules == old.rules
            || m.conflict(
                SyncChange { kind: SyncKind::RuleOrder, sync_id: "order".into(), label: "Rule order".into() },
                format!("Local order ({} rules)", l.rules.len()),
                format!("Remote order ({} rules)", r.rules.len()),
            ) == Resolution::UseRemote;
        if prefer_remote {
            let prior: Vec<_> = rules.iter().map(|v| v.sync_id.clone()).collect();
            order_by(&mut rules, &r.rules, |v| &v.sync_id);
            if l.rules == old.rules && prior.iter().ne(rules.iter().map(|v| &v.sync_id)) {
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
    let mut templates = remote.pending_templates;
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
    let payload = SyncPayload {
        sources,
        manual_nodes,
        favorites,
        routing: SyncRouting { rules, groups, rule_sets },
        profiles,
        ui_prefs,
        pending_templates: templates,
        tombstones,
        local_nodes: local.local_nodes.clone(),
        local_provider_groups: local.local_provider_groups.clone(),
        schema_version: SCHEMA_VERSION,
    };
    reconcile::missing(local, &payload, &mut m.preview);
    let count = m.preview.deleted.len();
    let prior = count + m.preview.updated.len() + m.preview.unchanged.len();
    m.preview.mass_delete_warning = count >= 20 || (count >= 5 && count * 2 >= prior);
    SyncMerge { payload, preview: m.preview }
}

impl SyncPayload {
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

//! Publication policy belongs to the exporting device. A remote payload can
//! neither grant permission to republish credentials nor remove local secrets.
use super::{model::*, SyncMergePreview};
use ofvpn_core::node::NodeKind;
use serde::{ser::SerializeStruct, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use zeroize::Zeroize;

fn credentials<'a>(kind: &'a NodeKind, values: &mut Redactions<'a>) {
    match kind {
        NodeKind::Vless { uuid, .. } | NodeKind::Vmess { uuid, .. } => values.push(uuid),
        NodeKind::Tuic { uuid, password, .. } => {
            values.push(uuid);
            values.push(password);
        }
        NodeKind::Hysteria2 { password, obfs_password, .. } => {
            values.push(password);
            if let Some(value) = obfs_password {
                values.push(value);
            }
        }
        NodeKind::Trojan { password, .. }
        | NodeKind::Shadowsocks { password, .. }
        | NodeKind::Anytls { password, .. } => {
            values.push(password);
        }
        NodeKind::Wireguard { private_key, peers, .. } => {
            values.push(private_key);
            for value in peers.iter().filter_map(|p| p.pre_shared_key.as_deref()) {
                values.push(value);
            }
        }
    }
}

pub(super) fn looks_sensitive(text: &str) -> bool {
    text.contains("://")
        || text.starts_with("//")
        || ["%3A%2F%2F", "password=", "token=", "password:"]
            .iter()
            .any(|needle| text.as_bytes().windows(needle.len()).any(|s| s.eq_ignore_ascii_case(needle.as_bytes())))
}

// Borrow credential bytes for the duration of the comparison. Labels can
// refer to another record, including one that loses a merge conflict.
#[derive(Default)]
pub(super) struct Redactions<'a>(BTreeMap<usize, HashSet<&'a [u8]>>);

// Use only the random, already public record ID. Never derive even a short
// fingerprint from the hidden name or the endpoint. A receiver can recognize
// the placeholder after reopening without adding a field to the v1 format.
pub(super) fn manual_label(id: &str) -> String {
    format!("Redacted #{}", hex::encode(&Sha256::digest(id.as_bytes())[..6]))
}

fn is_manual_label(id: &str, name: &str) -> bool {
    name.starts_with("Redacted #")
        && name
            .strip_prefix(&manual_label(id))
            .is_some_and(|tail| tail.is_empty() || tail.strip_prefix('-').is_some_and(|n| n.parse::<usize>().is_ok()))
}

impl NodeRef {
    fn is_subscription_label(&self) -> bool {
        self.manual_sync_id.is_none()
            && !self.source_sync_id.is_empty()
            && self
                .name
                .strip_prefix("Redacted [node ")
                .and_then(|s| s.strip_suffix(']'))
                .is_some_and(|n| n.parse::<usize>().is_ok())
    }
}

impl SyncManualNode {
    pub(super) fn has_replacement_label(&self) -> bool {
        is_manual_label(&self.sync_id, &self.name)
    }
}

impl<'a> Redactions<'a> {
    // Index by length so a large subscription doesn't compare every node
    // name with every other node's credentials.
    fn push(&mut self, value: &'a str) {
        if !value.is_empty() {
            self.0.entry(value.len()).or_default().insert(value.as_bytes());
        }
    }

    fn include_source(&mut self, url: Option<&'a str>, body: Option<&'a str>) {
        for value in url.into_iter().chain(body) {
            self.push(value);
        }
    }

    pub(super) fn include_nodes(&mut self, kinds: impl Iterator<Item = &'a NodeKind>) {
        for kind in kinds {
            credentials(kind, self);
        }
    }

    pub(super) fn include_payload(&mut self, payload: &'a SyncPayload) {
        for source in &payload.sources {
            self.include_source(source.url.as_deref(), source.body.as_deref());
        }
        self.include_nodes(payload.manual_nodes.iter().filter_map(|n| n.credentials.as_ref()));
    }

    fn sensitive(&self, label: &str) -> bool {
        looks_sensitive(label)
            || self
                .0
                .range(..=label.len())
                .any(|(&len, values)| label.as_bytes().windows(len).any(|s| values.contains(s)))
    }

    pub(super) fn label(&self, label: &mut String) {
        if self.sensitive(label) {
            label.zeroize();
            label.push_str("Redacted");
        }
    }

    // Both raw indexes are sorted by source-local name before redaction.
    // Count only equal endpoints, so provider reordering, receiver aliases
    // and unrelated insertions leave the ranks intact. Publish only the
    // rank, reserving the same spelling for literal collisions.
    pub(super) fn subscription_labels<'n>(&self, nodes: impl Iterator<Item = &'n NodeRef>) -> Vec<Option<String>> {
        let mut counts = HashMap::new();
        nodes
            .map(|n| {
                if n.manual_sync_id.is_some() || n.source_sync_id.is_empty() {
                    return None;
                }
                let ordinal = counts.entry((&n.source_sync_id, &n.protocol, &n.host, n.port)).or_insert(0usize);
                *ordinal += 1;
                (self.sensitive(&n.name) || n.is_subscription_label()).then(|| format!("Redacted [node {ordinal}]"))
            })
            .collect()
    }

    fn manual_labels<'b>(&self, names: Vec<(&'b str, &mut String)>) -> BTreeMap<&'b str, String> {
        // Reserve literals first, then allocate in ID order so even a shared
        // prefix or a user-entered copy of a placeholder is unambiguous.
        let mut used = HashSet::new();
        let mut hidden = Vec::new();
        for (id, name) in names {
            if self.sensitive(name) || is_manual_label(id, name) {
                hidden.push((id, name));
            } else {
                used.insert(name.trim().to_owned());
            }
        }
        hidden.sort_by_key(|(id, _)| *id);
        let mut labels = BTreeMap::new();
        for (id, name) in hidden {
            let base = manual_label(id);
            let mut candidate = base.clone();
            let mut suffix = 1;
            while !used.insert(candidate.clone()) {
                suffix += 1;
                candidate = format!("{base}-{suffix}");
            }
            name.zeroize();
            name.push_str(&candidate);
            labels.insert(id, candidate);
        }
        labels
    }

    fn preview(&self, preview: &mut SyncMergePreview, replacements: &BTreeMap<&str, String>) {
        for changes in [
            &mut preview.added,
            &mut preview.updated,
            &mut preview.deleted,
            &mut preview.unchanged,
            &mut preview.missing_refs,
            &mut preview.skipped_unsafe,
        ] {
            for change in changes {
                if let Some(name) =
                    replacements.get(change.sync_id.as_str()).filter(|_| change.kind == SyncKind::ManualNode)
                {
                    // The merge may have introduced a literal collision that
                    // wasn't present when this change was first described.
                    change.label.zeroize();
                    change.label.clone_from(name);
                } else {
                    self.label(&mut change.label);
                }
            }
        }
        for conflict in &mut preview.conflicts {
            self.label(&mut conflict.label);
            self.label(&mut conflict.local_summary);
            self.label(&mut conflict.remote_summary);
        }
    }
}

impl SyncPayload {
    // Inspect display strings separately from their backing fields. In
    // particular the UI permits a paste of the URL as the subscription name.
    pub(super) fn sanitize(&mut self, extra: Redactions<'_>) {
        self.sanitize_with_preview(extra, None);
    }

    pub(super) fn sanitize_with_preview(&mut self, extra: Redactions<'_>, preview: Option<&mut SyncMergePreview>) {
        let mut secrets = Redactions(extra.0);
        let mut labels = Vec::new();
        for source in &mut self.sources {
            labels.push(&mut source.name);
            secrets.include_source(source.url.as_deref(), source.body.as_deref());
        }
        let mut names = Vec::new();
        for manual in &mut self.manual_nodes {
            names.push((manual.sync_id.as_str(), &mut manual.name));
            secrets.include_nodes(manual.credentials.iter());
        }
        let replacements = secrets.manual_labels(names);
        let slots = secrets.subscription_labels(self.local_nodes.iter());
        let subscriptions: HashMap<_, _> =
            self.local_nodes.iter().zip(&slots).filter_map(|(n, label)| Some((n, label.as_ref()?))).collect();
        let redact = |n: &mut NodeRef, subscription: Option<&String>| {
            if let Some(name) = n.manual_sync_id.as_deref().and_then(|id| replacements.get(id)).or(subscription) {
                n.name.zeroize();
                n.name.push_str(name);
            } else if !n.is_subscription_label() {
                secrets.label(&mut n.name);
            }
        };
        let node = |n: &mut NodeRef| redact(n, subscriptions.get(n).copied());
        let mut tables = vec![&mut self.routing];
        for profile in &mut self.profiles {
            tables.push(&mut profile.routing);
            labels.push(&mut profile.name);
            if let Some(n) = &mut profile.selected {
                node(n);
            }
        }
        for table in tables {
            for g in &mut table.groups {
                labels.push(&mut g.name);
                for n in g.members.iter_mut().chain(&mut g.manual_member) {
                    node(n);
                }
            }
            for r in &mut table.rules {
                labels.push(&mut r.note);
            }
        }
        for n in &mut self.favorites {
            node(n);
        }
        self.pending_templates.node_refs_mut().for_each(node);
        if let Some(preview) = preview {
            secrets.preview(preview, &replacements);
            preview.pending_templates.node_refs_mut().for_each(node);
        }
        for (n, slot) in self.local_nodes.iter_mut().zip(&slots) {
            redact(n, slot.as_ref());
        }
        for label in labels {
            secrets.label(label);
        }
        drop(secrets);
        if self.secrets_excluded {
            for source in &mut self.sources {
                source.url.zeroize();
                source.body.zeroize();
            }
            for node in &mut self.manual_nodes {
                node.credentials = None;
            }
        }
    }
}

// Explicit wire allowlist. Repeat redaction here even for a payload modified
// after projection or merge. Neither a direct serializer nor an envelope can
// accidentally publish a newly populated field on an opted-out document.
impl Serialize for SyncPayload {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut safe;
        let p = if self.secrets_excluded {
            safe = self.clone();
            let inline = self.inline_nodes();
            if safe.local_nodes.is_empty() {
                safe.local_nodes = super::reconcile::inline_refs(&inline);
            }
            let mut labels = Redactions::default();
            labels.include_nodes(inline.values().flatten().map(|n| &n.kind));
            safe.sanitize(labels);
            &safe
        } else {
            self
        };
        let count = 8 + usize::from(p.secrets_excluded) + usize::from(p.ui_prefs.is_some());
        let mut out = serializer.serialize_struct("SyncPayload", count)?;
        out.serialize_field("schema_version", &p.schema_version)?;
        if p.secrets_excluded {
            out.serialize_field("secrets_excluded", &true)?;
        }
        out.serialize_field("sources", &p.sources)?;
        out.serialize_field("manual_nodes", &p.manual_nodes)?;
        out.serialize_field("favorites", &p.favorites)?;
        out.serialize_field("routing", &p.routing)?;
        out.serialize_field("profiles", &p.profiles)?;
        if let Some(ui) = &p.ui_prefs {
            out.serialize_field("ui_prefs", ui)?;
        }
        out.serialize_field("pending_templates", &p.pending_templates)?;
        out.serialize_field("tombstones", &p.tombstones)?;
        out.end()
    }
}

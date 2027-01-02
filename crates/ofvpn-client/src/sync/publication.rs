//! Publication policy belongs to the exporting device. A remote payload can
//! neither grant permission to republish credentials nor remove local secrets.
use super::{model::*, SyncMergePreview};
use ofvpn_core::node::NodeKind;
use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::collections::{BTreeMap, HashSet};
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

    pub(super) fn label(&self, label: &mut String) {
        if looks_sensitive(label)
            || self.0.range(..=label.len()).any(|(&len, values)| {
                (len == label.len() || len >= 4) && label.as_bytes().windows(len).any(|s| values.contains(s))
            })
        {
            label.zeroize();
            label.push_str("Redacted");
        }
    }

    fn templates(&self, templates: &mut PendingSyncTemplates) {
        for egress in templates
            .isolation
            .iter_mut()
            .map(|c| &mut c.egress)
            .chain(templates.ai_guard.iter_mut().filter_map(|a| a.egress.as_mut()))
        {
            if let EgressIntent::Node(n) = egress {
                self.label(&mut n.name);
            }
        }
    }

    pub(super) fn preview(&self, preview: &mut SyncMergePreview) {
        for changes in [
            &mut preview.added,
            &mut preview.updated,
            &mut preview.deleted,
            &mut preview.unchanged,
            &mut preview.missing_refs,
            &mut preview.skipped_unsafe,
        ] {
            for change in changes {
                self.label(&mut change.label);
            }
        }
        for conflict in &mut preview.conflicts {
            self.label(&mut conflict.label);
            self.label(&mut conflict.local_summary);
            self.label(&mut conflict.remote_summary);
        }
        self.templates(&mut preview.pending_templates);
    }
}

impl SyncPayload {
    // Inspect display strings separately from their backing fields. In
    // particular the UI permits a paste of the URL as the subscription name.
    pub(super) fn sanitize(&mut self, extra: Redactions<'_>) {
        let mut secrets = Redactions(extra.0);
        let mut labels = Vec::new();
        for source in &mut self.sources {
            labels.push(&mut source.name);
            secrets.include_source(source.url.as_deref(), source.body.as_deref());
        }
        for manual in &mut self.manual_nodes {
            labels.push(&mut manual.name);
            secrets.include_nodes(manual.credentials.iter());
        }
        let mut tables = vec![&mut self.routing];
        for profile in &mut self.profiles {
            tables.push(&mut profile.routing);
            labels.push(&mut profile.name);
            if let Some(n) = &mut profile.selected {
                labels.push(&mut n.name);
            }
        }
        for table in tables {
            for g in &mut table.groups {
                labels.push(&mut g.name);
                for n in g.members.iter_mut().chain(&mut g.manual_member) {
                    labels.push(&mut n.name);
                }
            }
            for r in &mut table.rules {
                labels.push(&mut r.note);
            }
        }
        for n in self.favorites.iter_mut().chain(&mut self.local_nodes) {
            labels.push(&mut n.name);
        }
        secrets.templates(&mut self.pending_templates);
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

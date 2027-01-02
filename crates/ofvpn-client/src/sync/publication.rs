//! Publication policy belongs to the exporting device. A remote payload can
//! neither grant permission to republish credentials nor remove local secrets.
use super::{model::*, SyncMergePreview};
use ofvpn_core::node::NodeKind;
use serde::{ser::SerializeStruct, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use zeroize::Zeroize;

pub(super) const REDACTED_LABEL: &str = "Redacted";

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

#[derive(Clone, Copy)]
enum SubscriptionMask {
    Node,
    Cache,
}

impl SubscriptionMask {
    fn parse(label: &str) -> Option<(usize, Self)> {
        if let Some(rank) = label.strip_prefix("Redacted [node ") {
            return Some((rank.strip_suffix(']')?.parse().ok()?, Self::Node));
        }
        let (rank, count) = label.strip_prefix("Redacted [cache ")?.strip_suffix(']')?.split_once('/')?;
        let rank = rank.parse().ok()?;
        (rank > 0 && rank <= count.parse::<usize>().ok()?).then_some((rank, Self::Cache))
    }

    fn label(self, rank: usize, size: usize) -> String {
        match self {
            Self::Node => format!("Redacted [node {rank}]"),
            Self::Cache => format!("Redacted [cache {rank}/{size}]"),
        }
    }
}

impl NodeRef {
    fn subscription_endpoint(&self) -> Option<(&str, &str, &str, u16)> {
        (self.manual_sync_id.is_none() && !self.source_sync_id.is_empty()).then_some((
            &self.source_sync_id,
            &self.protocol,
            &self.host,
            self.port,
        ))
    }

    fn pending_slot(&self) -> Option<usize> {
        self.name.strip_prefix("Redacted [pending ")?.strip_suffix(']')?.parse().ok()
    }

    fn is_subscription_label(&self) -> bool {
        self.subscription_endpoint().is_some()
            && (SubscriptionMask::parse(&self.name).is_some() || self.pending_slot().is_some())
    }
}

pub(super) enum ReferenceNames {
    Raw,
    Published,
    Incoming { inline_count: usize, known_favorites: HashSet<String> },
}

fn name_digest(name: &str) -> [u8; 32] {
    Sha256::digest(name.as_bytes()).into()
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

    pub(super) fn include_nodes<'n: 'a>(&mut self, kinds: impl Iterator<Item = &'n NodeKind>) {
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
            label.push_str(REDACTED_LABEL);
        }
    }

    // Both raw indexes are sorted by source-local name before redaction.
    // Count only equal endpoints, so provider reordering, receiver aliases
    // and unrelated insertions leave the ranks intact.
    fn ranked_labels<'n>(
        nodes: impl Iterator<Item = &'n NodeRef> + Clone,
        mask: impl Fn(&'n NodeRef, usize) -> Option<SubscriptionMask>,
    ) -> Vec<Option<String>> {
        let mut counts = HashMap::new();
        for endpoint in nodes.clone().filter_map(NodeRef::subscription_endpoint) {
            counts.entry(endpoint).or_insert((0usize, 0usize)).1 += 1;
        }
        nodes
            .map(|n| {
                let (rank, size) = counts.get_mut(&n.subscription_endpoint()?)?;
                *rank += 1;
                Some(mask(n, *rank)?.label(*rank, *size))
            })
            .collect()
    }

    // A URL cache can be incomplete. Scope its masks to the size of that
    // endpoint's row set so a shifted rank cannot inherit another row's
    // favorite or tombstone. Never publish a digest of the hidden name.
    pub(super) fn subscription_labels(
        &self,
        nodes: &[NodeRef],
        url_sources: &HashSet<&str>,
        cached: &CachedNames,
    ) -> Vec<Option<String>> {
        Self::ranked_labels(nodes.iter(), |n, _| {
            let placeholder = n.is_subscription_label();
            if !placeholder && !self.sensitive(&n.name) {
                return None;
            }
            // Keep literal placeholders in the original namespace, including
            // a provider name that happens to spell a cache mask. Only a
            // previously projected cache mask has local evidence of its origin.
            let projected = matches!(SubscriptionMask::parse(&n.name), Some((_, SubscriptionMask::Cache)))
                && cached.by_slot.contains_key(n);
            if url_sources.contains(n.source_sync_id.as_str()) && (!placeholder || projected) {
                Some(SubscriptionMask::Cache)
            } else {
                Some(SubscriptionMask::Node)
            }
        })
    }

    // A losing credential can still have masked a retained local reference.
    // Carry only the kind of mask. Recalculate its size from the rows
    // actually available for binding, just as we do during projection.
    pub(super) fn binding_labels<'n>(
        &self,
        nodes: impl Iterator<Item = &'n NodeRef> + Clone,
        published: &[NodeRef],
    ) -> Vec<Option<String>> {
        let masked: HashMap<_, _> = published
            .iter()
            .filter_map(|n| {
                let (rank, mask) = SubscriptionMask::parse(&n.name)?;
                Some(((n.subscription_endpoint()?, rank), mask))
            })
            .collect();
        Self::ranked_labels(nodes, |n, rank| {
            if let Some(mask) = masked.get(&(n.subscription_endpoint()?, rank)) {
                return Some(*mask);
            }
            (self.sensitive(&n.name) || n.is_subscription_label()).then_some(SubscriptionMask::Node)
        })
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
    pub(super) fn sanitize(
        &mut self,
        extra: Redactions<'_>,
        names: ReferenceNames,
        preview: Option<&mut SyncMergePreview>,
    ) {
        let mut secrets = Redactions(extra.0);
        let mut labels = Vec::new();
        let mut url_sources = HashSet::new();
        for source in &mut self.sources {
            if source.origin == "url" {
                url_sources.insert(source.sync_id.as_str());
            }
            labels.push(&mut source.name);
            secrets.include_source(source.url.as_deref(), source.body.as_deref());
        }
        let mut manual_names = Vec::new();
        for manual in &mut self.manual_nodes {
            manual_names.push((manual.sync_id.as_str(), &mut manual.name));
            secrets.include_nodes(manual.credentials.iter());
        }
        let replacements = secrets.manual_labels(manual_names);
        let slots = secrets.subscription_labels(&self.local_nodes, &url_sources, &self.local_cached_names);
        let subscriptions: HashMap<_, _> =
            self.local_nodes.iter().zip(&slots).filter_map(|(n, label)| Some((n, label.as_ref()?))).collect();
        // A partial cache can assign a missing row's rank to a different
        // name. Use the same masks as publication, including incoming
        // credentials, and only trust a literal that already spells its slot.
        let mut uncertain = HashSet::new();
        let mut projected = HashMap::new();
        if let ReferenceNames::Incoming { inline_count, .. } = names {
            for (n, slot) in self.local_nodes.iter().zip(&slots).skip(inline_count) {
                let (Some(slot), Some(endpoint)) = (slot, n.subscription_endpoint()) else { continue };
                if let Some(digest) = self.local_cached_names.by_slot.get(n) {
                    projected.insert((endpoint, *digest), slot);
                } else if n.name == *slot {
                    continue;
                }
                // A bare rank from an older writer or a different cache size
                // is just as ambiguous as an unknown current cache mask.
                if let Some((rank, _)) = SubscriptionMask::parse(slot) {
                    uncertain.insert((endpoint, rank));
                }
            }
        }
        let uncertain_slot = |n: &NodeRef| {
            n.subscription_endpoint()
                .zip(SubscriptionMask::parse(&n.name))
                .is_some_and(|(endpoint, (rank, _))| uncertain.contains(&(endpoint, rank)))
        };
        let redact = |n: &mut NodeRef, subscription: Option<&String>| {
            if let Some(name) = n.manual_sync_id.as_deref().and_then(|id| replacements.get(id)).or(subscription) {
                n.name.zeroize();
                n.name.push_str(name);
            } else if !n.is_subscription_label() {
                secrets.label(&mut n.name);
            }
        };
        let mut refs = Vec::new();
        let mut tables = vec![&mut self.routing];
        for profile in &mut self.profiles {
            tables.push(&mut profile.routing);
            labels.push(&mut profile.name);
            refs.extend(&mut profile.selected);
        }
        for table in tables {
            for g in &mut table.groups {
                labels.push(&mut g.name);
                refs.extend(g.members.iter_mut().chain(&mut g.manual_member));
            }
            for r in &mut table.rules {
                labels.push(&mut r.note);
            }
        }
        // Preserve a previously published favorite's identity for comparison
        // with the local record, common ancestor or deletion. This evidence
        // applies only to favorites, never to unrelated routing decisions.
        let mut retained = HashMap::new();
        for n in &mut self.favorites {
            if let ReferenceNames::Incoming { known_favorites, .. } = &names {
                if uncertain_slot(n) && known_favorites.contains(&super::merge::favorite_id(n)) {
                    retained.insert(n.clone(), n);
                    continue;
                }
            }
            refs.push(n);
        }
        refs.extend(self.pending_templates.node_refs_mut());
        if let Some(preview) = preview {
            secrets.preview(preview, &replacements);
            refs.extend(preview.pending_templates.node_refs_mut());
        }
        // A wire slot is already canonical. Looking it up as a raw provider
        // name can redirect it to a literal that happens to spell that slot.
        let mut pending = Vec::new();
        let mut reserved = HashSet::new();
        for n in refs {
            if !matches!(names, ReferenceNames::Raw) && n.is_subscription_label() {
                if let Some(i) = n.pending_slot() {
                    reserved.insert(i);
                } else if uncertain_slot(n) {
                    pending.push(n);
                }
                continue;
            }
            let slot = subscriptions.get(n).copied().or_else(|| {
                if projected.is_empty() {
                    return None;
                }
                projected.get(&(n.subscription_endpoint()?, name_digest(&n.name))).copied()
            });
            if slot.is_none() && n.subscription_endpoint().is_some() {
                if secrets.sensitive(&n.name) {
                    pending.push(n);
                }
            } else {
                redact(n, slot);
                // An exact visible name takes precedence over the old rank
                // when a partial cache has shifted a different row into it.
                if let Some(previous) = retained.remove(n) {
                    pending.push(previous);
                }
            }
        }
        // Without the full source, a rank among just the visible references
        // cannot safely select a node. Give equal references the same pending
        // label across favorites, profiles, groups and templates.
        pending.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        let mut i = 0;
        for group in pending.chunk_by_mut(|a, b| a.name == b.name) {
            i += 1;
            while reserved.contains(&i) {
                i += 1;
            }
            let label = format!("Redacted [pending {i}]");
            for n in group {
                n.name.zeroize();
                n.name.push_str(&label);
            }
        }
        for (n, slot) in self.local_nodes.iter_mut().zip(&slots) {
            // Keep only a local equality check for a masked name. Public
            // merge has no raw cache to consult after projection.
            let remember =
                !matches!(names, ReferenceNames::Incoming { .. }) && slot.as_ref().is_some_and(|s| *s != n.name);
            let original = remember.then(|| name_digest(&n.name));
            redact(n, slot.as_ref());
            if let Some(digest) = original {
                self.local_cached_names.by_slot.insert(n.clone(), digest);
            }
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
            safe.sanitize(labels, ReferenceNames::Published, None);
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

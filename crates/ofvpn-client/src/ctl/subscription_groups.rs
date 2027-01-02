//! Keep subscription-local node names and group IDs stable in the shared routing table.

use super::{hash_hex, Inner, Node, ParseReport, SourceMeta};
use ofvpn_core::rules::{GroupKind, PolicyGroup, Routing, RuleAction, MAX_GROUPS, MAX_MEMBER_TAG};
use ofvpn_core::subscription::dedupe_names_against;
use std::collections::{HashMap, HashSet};

impl SourceMeta {
    /// A Clash name is already unique within its subscription. Reserve previously assigned
    /// aliases first, so a newly added literal "A (2)" cannot take a pinned node's tag.
    pub(super) fn assign_tags(&mut self, nodes: &mut [Node], used: &mut HashSet<String>) {
        let local_names: Vec<_> = nodes.iter().map(|node| node.name.clone()).collect();
        let mut pending = Vec::new();
        for node in nodes.iter_mut() {
            if !self.is_own() {
                node.source.clone_from(&self.id);
            }
            if let Some(tag) = self.tag_aliases.get(&node.name) {
                if used.insert(tag.clone()) {
                    node.name.clone_from(tag);
                    continue;
                }
            }
            pending.push(node);
        }
        // Keep literal tags before generating any suffixes. Otherwise a newly conflicting
        // "A" earlier in the feed can take the tag of an existing, pinned "A (2)".
        pending.retain(|node| node.name.trim().is_empty() || !used.insert(node.name.clone()));
        dedupe_names_against(pending, used);
        let mut aliases = std::collections::BTreeMap::new();
        for (name, node) in local_names.into_iter().zip(nodes) {
            if name != node.name {
                aliases.entry(name).or_insert_with(|| node.name.clone());
            }
        }
        self.tag_aliases = aliases;
    }
}

impl Inner {
    pub(super) fn reserved_node_tags(&self, id: &str) -> HashSet<String> {
        // Reserve disabled sources' names too. Otherwise a group left behind by a disabled
        // subscription could silently select a different source's identically named node.
        let mut used: HashSet<_> = self
            .parsed
            .iter()
            .filter(|(other, _)| other.as_str() != id)
            .flat_map(|(_, nodes)| nodes.iter().map(|n| n.name.clone()))
            .collect();
        // A restored URL has no cached tags yet. An earlier refresh of another source
        // must not claim the selected tag before its owner has a chance to validate it.
        let pending = &self.settings.pending_selection_sources;
        if !pending.is_empty() && !pending.iter().any(|owner| owner == id) {
            used.extend(self.settings.selected.iter().cloned());
            if let Some(copy) = &self.settings.pending_optimized_selection {
                used.insert(copy.base.clone());
            }
        }
        for group in self
            .settings
            .routing
            .groups
            .iter()
            .chain(self.settings.profiles.iter().flat_map(|p| p.routing.groups.iter()))
        {
            used.insert(format!("group-{}", group.id));
            // URL sources restored from a backup may not have cached nodes until the next refresh.
            if group.source_subscription.as_deref().is_some_and(|owner| owner != id && !self.parsed.contains_key(owner))
            {
                used.extend(group.members.iter().cloned());
            }
        }
        used
    }

    /// Commit nodes and groups together, only after a successful parse and cache write.
    /// Return unabridged Clash target names under their final, subscription-scoped IDs.
    pub(super) fn install_subscription(&mut self, id: &str, mut report: ParseReport) -> HashMap<String, String> {
        let mut used = self.reserved_node_tags(id);
        let Some(source) = self.settings.source_mut(id) else { return HashMap::new() };
        source.assign_tags(&mut report.nodes, &mut used);
        for group in &mut report.groups {
            let mut seen = HashSet::with_capacity(group.members.len());
            for tag in &mut group.members {
                if let Some(alias) = source.tag_aliases.get(tag) {
                    tag.clone_from(alias);
                }
            }
            group.members.retain(|tag| {
                let t = tag.trim();
                !t.is_empty() && t.chars().count() <= MAX_MEMBER_TAG && seen.insert(t.to_owned())
            });
        }
        report.groups.retain(|g| !g.members.is_empty());
        self.parsed.insert(id.to_owned(), report.nodes);
        // ID assignment mutates groups in place. Keep names paired across collision suffixes.
        let names: Vec<_> = report.groups.iter().map(|g| report.full_group_names.remove(&g.id)).collect();
        self.replace_subscription_groups(id, &mut report.groups);
        self.prune_favorites();
        report.groups.into_iter().zip(names).filter_map(|(g, name)| Some((g.id, name?))).collect()
    }

    /// Favorites follow the node tag, which stays stable across subscription refreshes (tag aliases).
    /// Once every source has been parsed, favorites whose tag no longer exists are dropped quietly.
    /// A source whose cache is missing (e.g. restored from a backup before its first refresh) keeps
    /// its favorites until it is parsed.
    pub(super) fn prune_favorites(&mut self) -> bool {
        if self.settings.favorite_nodes.is_empty()
            || !self.settings.sources.iter().all(|m| self.parsed.contains_key(&m.id))
        {
            return false;
        }
        let live: HashSet<String> = self.parsed.values().flatten().map(|n| n.name.clone()).collect();
        self.settings.prune_favorite_nodes(&live)
    }

    pub(super) fn forget_subscription(&mut self, id: &str) {
        self.settings.sources.retain(|s| s.id != id);
        self.parsed.remove(id);
        self.masked.remove(id);
        for profile in &mut self.settings.profiles {
            profile.sources.retain(|s| s != id);
        }
        self.replace_subscription_groups(id, &mut []);
    }

    fn replace_subscription_groups(&mut self, id: &str, groups: &mut [PolicyGroup]) {
        let routing = &mut self.settings.routing;
        let mut taken: HashSet<_> = routing
            .groups
            .iter()
            .chain(self.settings.profiles.iter().flat_map(|p| p.routing.groups.iter()))
            .filter(|g| g.source_subscription.as_deref() != Some(id))
            .map(|g| g.id.clone())
            .collect();
        taken.extend(self.parsed.values().flatten().filter_map(|n| n.name.strip_prefix("group-").map(str::to_owned)));
        // Both components are bounded and independent of display names, order and membership.
        let scope = hash_hex(id);
        for group in groups.iter_mut() {
            let base = format!("{}-{}", group.id, &scope[..16]);
            group.source_subscription = Some(id.to_owned());
            // Keep a collision suffix even if the conflicting manual group was since deleted.
            let previous = routing.groups.iter().find(|g| {
                g.source_subscription.as_deref() == Some(id)
                    && !taken.contains(&g.id)
                    && matches_base_or_collision_suffix(&g.id, &base)
            });
            group.id = previous.map_or_else(|| base.clone(), |g| g.id.clone());
            let mut suffix = 2;
            while !taken.insert(group.id.clone()) {
                group.id = format!("{base}-{suffix}");
                suffix += 1;
            }
        }
        for old in routing.groups.iter().filter(|g| g.source_subscription.as_deref() == Some(id)) {
            self.group_current.remove(&old.id);
            self.group_available.remove(&old.id);
        }
        let removed = merge_groups(routing, id, groups);
        if self.settings.isp.entry_group.as_ref().is_some_and(|gid| removed.contains_key(gid)) {
            self.settings.isp.entry_group = None;
        }
        // A saved profile must not resurrect a deleted group or its stale member list.
        for profile in &mut self.settings.profiles {
            if profile.routing.groups.iter().any(|g| g.source_subscription.as_deref() == Some(id)) {
                merge_groups(&mut profile.routing, id, groups);
            }
        }
    }
}

/// Refresh in place so a renamed or reordered list does not move the user's primary group.
/// Return removed IDs and their strict mode for callers with additional references.
fn merge_groups(routing: &mut Routing, id: &str, incoming: &[PolicyGroup]) -> HashMap<String, bool> {
    let mut removed = HashMap::new();
    routing.groups.retain_mut(|old| {
        if old.source_subscription.as_deref() != Some(id) {
            return true;
        }
        let Some(new) = incoming.iter().find(|g| g.id == old.id) else {
            removed.insert(old.id.clone(), old.fail_closed);
            return false;
        };
        // A provider switching to url-test must not release a user's strict pin.
        // Only fallback selectors support pins. Keep that mode until explicitly unpinned.
        let strict_pin = old.fail_closed && old.manual_member.is_some();
        let kind = if strict_pin { GroupKind::Fallback } else { new.kind };
        let pin =
            old.manual_member.take().filter(|m| strict_pin || (kind == GroupKind::Fallback && new.members.contains(m)));
        *old = PolicyGroup { kind, manual_member: pin, fail_closed: old.fail_closed, ..new.clone() };
        true
    });
    for group in incoming {
        if routing.groups.len() >= MAX_GROUPS {
            break;
        }
        if !routing.groups.iter().any(|g| g.id == group.id) {
            routing.groups.push(group.clone());
        }
    }
    for rule in &mut routing.rules {
        if let Some(&strict) = rule.group.as_ref().and_then(|gid| removed.get(gid)) {
            rule.group = None;
            // Ordinary proxy rules use the built-in selector. Never silently open a strict route.
            if strict {
                rule.action = RuleAction::Reject;
            }
        }
    }
    for set in &mut routing.rule_sets {
        if let Some(&strict) = set.group.as_ref().and_then(|gid| removed.get(gid)) {
            set.group = None;
            if strict {
                set.action = RuleAction::Reject;
            }
        }
    }
    removed
}

/// Only match `base` itself or `base-<n>` where `n >= 2` is a pure decimal collision suffix,
/// so an unrelated group ID that happens to start with `{base}-` can never be stolen.
fn matches_base_or_collision_suffix(candidate: &str, base: &str) -> bool {
    if candidate == base {
        return true;
    }
    candidate.strip_prefix(base).and_then(|rest| rest.strip_prefix('-')).is_some_and(|n| {
        !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && n.parse::<usize>().is_ok_and(|k| k >= 2)
    })
}

#[cfg(test)]
mod tests {
    use super::matches_base_or_collision_suffix;

    #[test]
    fn curated_group_removal_detaches_both_kinds_of_rules_consistently() {
        for strict in [false, true] {
            let mut routing: super::Routing = serde_json::from_value(serde_json::json!({
                "groups": [{"id":"g","name":"g","sourceSubscription":"s","type":"fallback",
                    "members":["old"],"failClosed":strict}],
                "rules":[{"id":"r","kind":"domain","value":"app.example","action":"proxy","group":"g"}],
                "ruleSets":[{"id":"ai","action":"proxy","group":"g","enabled":false}]
            }))
            .unwrap();
            super::merge_groups(&mut routing, "s", &[]);
            let expected = if strict { super::RuleAction::Reject } else { super::RuleAction::Proxy };
            assert_eq!(routing.rules[0].action, expected);
            assert_eq!(routing.rule_sets[0].action, expected);
            assert!(routing.rules[0].group.is_none() && routing.rule_sets[0].group.is_none());
            assert!(!routing.rule_sets[0].enabled);
            assert!(ofvpn_core::rules::validate(&routing).is_ok());
        }
    }

    #[test]
    fn curated_import_targets_survive_identical_shortened_labels() {
        let prefix = "组".repeat(ofvpn_core::rules::MAX_GROUP_NAME);
        let yaml = format!(
            r#"proxies:
  - {{ name: first, type: trojan, server: 192.0.2.1, port: 443, password: "{pw}" }}
  - {{ name: second, type: trojan, server: 192.0.2.2, port: 443, password: "{pw}" }}
proxy-groups:
  - {{ name: {prefix}A, type: select, proxies: [first] }}
  - {{ name: {prefix}B, type: select, proxies: [second] }}
rules:
  - GEOSITE,openai,{prefix}B
"#,
            pw = "x".repeat(8)
        );
        let mut report = ofvpn_core::subscription::parse_any(&yaml).unwrap().1;
        let target = report.geosite_categories.remove(0).target.unwrap();
        let mut inner = super::Inner::default();
        inner.settings.upsert_source(super::SourceMeta { id: "source".into(), ..Default::default() });
        let names = inner.install_subscription("source", report);
        let groups = &inner.settings.routing.groups;
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].name, groups[1].name);
        let selected = groups.iter().find(|g| names.get(&g.id) == Some(&target)).unwrap();
        assert_eq!(selected.members, ["second"]);
    }

    #[test]
    fn curated_strict_pin_survives_provider_mode_change_then_group_removal() {
        let mut routing: super::Routing = serde_json::from_value(serde_json::json!({
            "groups": [{"id":"g","name":"g","sourceSubscription":"s","type":"fallback",
                "members":["old"],"manualMember":"old","failClosed":true}],
            "ruleSets":[{"id":"ai","action":"proxy","group":"g","enabled":true}]
        }))
        .unwrap();
        let mut new = routing.groups[0].clone();
        new.kind = super::GroupKind::Auto;
        new.manual_member = None;
        new.members = vec!["other".into()];
        super::merge_groups(&mut routing, "s", &[new]);
        let validated = ofvpn_core::rules::validate(&routing).unwrap();
        assert_eq!(validated.groups[0].manual_member.as_deref(), Some("old"));
        assert_eq!(validated.groups[0].members, ["other"]);
        assert_eq!(validated.rule_sets[0].group.as_deref(), Some("g"));
        super::merge_groups(&mut routing, "s", &[]);
        let blocked = &routing.rule_sets[0];
        assert!(blocked.enabled && blocked.group.is_none() && blocked.action == super::RuleAction::Reject);
    }

    #[test]
    fn collision_suffix_matcher_only_accepts_base_or_numeric_suffix_ge_2() {
        let base = "sub-0123456789abcdef-fedcba9876543210";
        assert!(matches_base_or_collision_suffix(base, base));
        assert!(matches_base_or_collision_suffix(&format!("{base}-2"), base));
        assert!(matches_base_or_collision_suffix(&format!("{base}-12"), base));
        assert!(!matches_base_or_collision_suffix(&format!("{base}-0"), base));
        assert!(!matches_base_or_collision_suffix(&format!("{base}-1"), base));
        assert!(!matches_base_or_collision_suffix(&format!("{base}-extra-fedcba9876543210"), base));
        assert!(!matches_base_or_collision_suffix(&format!("{base}-2a"), base));
        assert!(!matches_base_or_collision_suffix(&format!("{base}-"), base));
    }
}

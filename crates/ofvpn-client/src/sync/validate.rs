//! Validate the shape of untrusted decrypted documents before deduplication.
//! Content gates (including local HTTP consent) live in reconcile.
use super::*;
use crate::{
    manual::MAX_MANUAL,
    settings::{MAX_FAVORITE_NODES, MAX_PROFILES, MAX_PROFILE_NAME, SUB_REFRESH_INTERVALS},
};
use ofvpn_core::{
    cage,
    rules::{self, GroupKind, RuleAction},
};
use std::collections::HashSet;

fn unique<'a>(ids: impl Iterator<Item = &'a String>) -> bool {
    let mut seen = HashSet::new();
    ids.into_iter().all(|id| valid_id(id) && seen.insert(id))
}

fn valid_id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|c| c.is_ascii_hexdigit())
}

fn protocol(value: &str) -> bool {
    matches!(value, "vless" | "vmess" | "hysteria2" | "trojan" | "tuic" | "anytls" | "shadowsocks" | "wireguard")
}

fn text(value: &str, limit: usize) -> bool {
    !value.trim().is_empty() && value.chars().count() <= limit && !value.chars().any(char::is_control)
}

impl NodeRef {
    fn valid(&self) -> bool {
        if !text(&self.name, rules::MAX_MEMBER_TAG) {
            return false;
        }
        if self.source_sync_id.is_empty() {
            return self.protocol.is_empty() && self.host.is_empty() && self.port == 0 && self.manual_sync_id.is_none();
        }
        valid_id(&self.source_sync_id)
            && self.manual_sync_id.as_deref().is_none_or(valid_id)
            && protocol(&self.protocol)
            && text(&self.host, 253)
            && !super::publication::looks_sensitive(&self.host)
            && self.port != 0
    }
}

impl EgressIntent {
    fn valid(&self) -> bool {
        match self {
            Self::Node(n) => n.valid(),
            Self::IspExit => true,
        }
    }
}

impl GroupRef {
    fn valid(&self) -> bool {
        match self {
            Self::Custom(id) => id.is_empty() || valid_id(id),
            Self::Subscription { source_sync_id, name_hash } => {
                valid_id(source_sync_id) && name_hash.len() == 16 && name_hash.bytes().all(|b| b.is_ascii_hexdigit())
            }
        }
    }
}

impl SyncRule {
    pub(super) fn to_rule(&self, id: String, group: Option<String>) -> rules::UserRule {
        rules::UserRule {
            sync_id: Some(self.sync_id.clone()),
            id,
            kind: self.kind,
            value: self.value.clone(),
            enabled: self.enabled,
            note: self.note.clone(),
            group,
            action: self.action,
        }
    }
}

impl UiPrefs {
    pub(crate) fn valid(&self) -> bool {
        matches!(self.language.as_str(), "system" | "en" | "zh-CN")
            && matches!(self.theme.as_str(), "light" | "dark" | "system" | "auto")
            && matches!(self.ui_style.as_str(), "win11" | "classic")
            && matches!(self.node_sort.as_str(), "default" | "latency")
            && SUB_REFRESH_INTERVALS.contains(&self.sub_refresh_interval.as_str())
    }
}

impl SyncRouting {
    fn valid(&self) -> bool {
        let mut sets = HashSet::new();
        self.groups.len() <= rules::MAX_GROUPS
            && self.rules.len() <= rules::MAX_RULES
            && unique(self.rules.iter().map(|r| &r.sync_id))
            && unique(self.groups.iter().map(|g| &g.sync_id))
            && self.groups.iter().all(|g| {
                text(&g.name, rules::MAX_GROUP_NAME)
                    && !g.members.is_empty()
                    && g.members.len() <= rules::MAX_GROUP_MEMBERS
                    && g.members.iter().chain(&g.manual_member).all(NodeRef::valid)
                    && !(g.kind == GroupKind::Auto && g.manual_member.is_some())
            })
            && self.rules.iter().all(|r| {
                r.group.as_ref().is_none_or(|g| r.action == RuleAction::Proxy && g.valid())
                    && rules::normalize(&r.to_rule(r.sync_id.clone(), None)).is_ok()
            })
            && self.rule_sets.iter().all(|r| {
                rules::curated_def(&r.id).is_some()
                    && sets.insert(&r.id)
                    && r.group.as_ref().is_none_or(|g| r.action == RuleAction::Proxy && g.valid())
            })
    }
}

impl SyncPayload {
    pub fn validate(&self) -> SyncResult<()> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(crypto::UNSUPPORTED_VERSION);
        }
        let mut manual_names = HashSet::new();
        let containers = self.sources.iter().filter(|s| s.origin == "manual").count();
        if self.sources.len() > 200
            || self.profiles.len() > MAX_PROFILES
            || self.favorites.len() > MAX_FAVORITE_NODES
            || self.manual_nodes.len() > MAX_MANUAL
            || self.favorites.iter().any(|n| !n.valid())
            || containers > 1
            || (!self.manual_nodes.is_empty() && containers == 0)
            || !unique(self.sources.iter().map(|s| &s.sync_id))
            || !unique(self.manual_nodes.iter().map(|n| &n.sync_id))
            || !unique(self.profiles.iter().map(|p| &p.sync_id))
            || !unique(self.pending_templates.isolation.iter().map(|c| &c.sync_id))
            || self.sources.iter().any(|s| {
                !matches!(s.kind.as_str(), "self" | "third")
                    || !matches!(s.format.as_str(), "links" | "clash" | "ofvpn")
                    || !matches!(s.origin.as_str(), "inline" | "url" | "manual")
                    || (s.origin == "manual" && s.kind != "third")
                    || (s.url.is_some() && s.origin != "url")
                    || (s.body.is_some() && s.origin != "inline")
                    || s.name.chars().count() > 256
                    || s.name.chars().any(char::is_control)
            })
            || self.manual_nodes.iter().any(|n| {
                !manual_names.insert(n.name.trim())
                    || !text(&n.name, 64)
                    || !protocol(&n.protocol)
                    || !text(&n.host, 253)
                    || super::publication::looks_sensitive(&n.host)
                    || n.port == 0
                    || matches!(n.name.trim(), "." | "..")
                    || ofvpn_core::singbox::is_reserved_node_tag(n.name.trim())
            })
            || self.profiles.iter().any(|p| {
                !text(&p.name, MAX_PROFILE_NAME)
                    || p.sources.len() > 200
                    || !unique(p.sources.iter())
                    || p.selected.as_ref().is_some_and(|n| !n.valid())
                    || !p.routing.valid()
            })
            || !self.routing.valid()
            || self.ui_prefs.as_ref().is_some_and(|p| !p.valid())
            || self.pending_templates.isolation.len() > 200
            || self
                .pending_templates
                .isolation
                .iter()
                .any(|c| !c.egress.valid() || c.preset.as_ref().is_some_and(|s| !cage::PRESETS.contains(&s.as_str())))
            || self.pending_templates.ai_guard.as_ref().is_some_and(|t| {
                t.egress.as_ref().is_some_and(|e| !e.valid())
                    || t.protected_services.len() > ofvpn_core::aiguard::AiServiceId::all().len()
            })
            || self.tombstones.iter().any(|t| !text(&t.sync_id, 128) || !text(&t.deleted_by_device, 128))
        {
            return Err(INVALID_PAYLOAD);
        }
        self.check_identities()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn invalid_sources_duplicate_ids_and_device_only_fields_are_rejected() {
        let id = new_sync_id().unwrap();
        let mut payload = SyncPayload::default();
        let mut source = SyncSource {
            sync_id: id.clone(),
            kind: "third".into(),
            name: "test".into(),
            origin: "url".into(),
            format: "links".into(),
            in_auto: false,
            enabled: true,
            url: Some("https://example.invalid/sub".into()),
            body: Some("test-downloaded-only".into()),
            allow_insecure: false,
        };
        assert!(serde_json::to_vec(&source).is_err());
        source.body = None;
        payload.sources.push(source.clone());
        payload.validate().unwrap();
        payload.sources.push(source);
        assert_eq!(payload.validate(), Err(INVALID_PAYLOAD));
        let mut raw = serde_json::to_value(SyncPayload::default()).unwrap();
        raw["traffic"] = json!({});
        assert!(serde_json::from_value::<SyncPayload>(raw).is_err());
        let active = json!({"sync_id":id,"preset":"custom","egress":"isp_exit","process_bound":true,"enabled":true});
        assert!(serde_json::from_value::<PendingIsolationTemplate>(active).is_err());
        let ai = json!({"protected_services":[],"block_telemetry":true,"pinned_egress_ip":"192.0.2.20"});
        assert!(serde_json::from_value::<PendingAiGuardTemplate>(ai).is_err());
    }
}

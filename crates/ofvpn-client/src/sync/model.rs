//! Version 1 wire allowlist. No Settings, raw Profile, runtime node, source
//! metadata, or active security configuration is serializable through this API.
use ofvpn_core::{
    aiguard::AiServiceId,
    node::{Node, NodeKind},
    rules::{GroupKind, RuleAction, RuleKind},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub const SCHEMA_VERSION: u32 = 1;
pub const TOMBSTONE_RETENTION_SECS: u64 = 90 * 24 * 60 * 60;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "snake_case")]
pub struct SyncExportOptions {
    #[serde(alias = "includeSecrets")]
    pub include_secrets: bool,
    #[serde(alias = "includeUiPrefs")]
    pub include_ui_prefs: bool,
}

impl Default for SyncExportOptions {
    fn default() -> Self {
        Self { include_secrets: true, include_ui_prefs: false }
    }
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncSource {
    pub sync_id: String,
    pub name: String,
    pub kind: String,
    /// "url", "inline" or the singleton "manual" container.
    pub origin: String,
    pub format: String,
    pub enabled: bool,
    pub in_auto: bool,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    /// Input-only tripwire. A sender can never grant a certificate exception.
    #[serde(default, alias = "allowInsecure")]
    pub allow_insecure: bool,
}

// The wire format cannot represent a downloaded cache, even if another
// transport constructs a source directly instead of using project_payload.
impl Serialize for SyncSource {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut out =
            serializer.serialize_struct("SyncSource", 7 + usize::from(self.url.is_some() || self.body.is_some()))?;
        out.serialize_field("sync_id", &self.sync_id)?;
        out.serialize_field("name", &self.name)?;
        out.serialize_field("kind", &self.kind)?;
        out.serialize_field("origin", &self.origin)?;
        out.serialize_field("format", &self.format)?;
        out.serialize_field("enabled", &self.enabled)?;
        out.serialize_field("in_auto", &self.in_auto)?;
        match (self.origin.as_str(), &self.url, &self.body) {
            ("url", Some(url), None) => out.serialize_field("url", url)?,
            ("inline", None, Some(body)) => out.serialize_field("body", body)?,
            ("url" | "inline" | "manual", None, None) => {}
            _ => return Err(serde::ser::Error::custom("invalid sync source content")),
        }
        out.end()
    }
}

impl Drop for SyncSource {
    fn drop(&mut self) {
        self.name.zeroize();
        self.url.zeroize();
        self.body.zeroize();
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncManualNode {
    pub sync_id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<NodeKind>,
    #[serde(default, alias = "allowInsecure", skip_serializing)]
    pub allow_insecure: bool,
}

impl SyncManualNode {
    pub fn node(&self) -> Option<Node> {
        Some(Node {
            name: self.name.clone(),
            server: self.host.clone(),
            port: self.port,
            kind: self.credentials.clone()?,
            source: crate::manual::MANUAL_SOURCE.into(),
        })
    }
}

impl Drop for SyncManualNode {
    fn drop(&mut self) {
        self.name.zeroize();
        // NodeKind owns and wipes its credentials, including runtime clones.
    }
}

/// Source-local names are used before the device assigns collision suffixes.
/// Empty source or endpoint hints are unresolved, never a wildcard.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeRef {
    pub source_sync_id: String,
    pub name: String,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manual_sync_id: Option<String>,
}

impl SyncManualNode {
    pub(super) fn reference(&self, source: &str) -> NodeRef {
        NodeRef {
            source_sync_id: source.into(),
            manual_sync_id: Some(self.sync_id.clone()),
            name: self.name.clone(),
            host: self.host.clone(),
            protocol: self.protocol.clone(),
            port: self.port,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncGroup {
    pub sync_id: String,
    pub name: String,
    pub kind: GroupKind,
    pub members: Vec<NodeRef>,
    pub manual_member: Option<NodeRef>,
    pub fail_closed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupRef {
    Custom(String),
    /// Provider group definitions are never exported. Match the hash of
    /// the full provider group name within the logical subscription.
    Subscription {
        source_sync_id: String,
        name_hash: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncRule {
    pub sync_id: String,
    pub kind: RuleKind,
    pub value: String,
    pub action: RuleAction,
    pub group: Option<GroupRef>,
    pub enabled: bool,
    pub note: String,
    pub os_specific: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncRuleSet {
    pub id: String,
    pub enabled: bool,
    pub action: RuleAction,
    pub group: Option<GroupRef>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncRouting {
    pub groups: Vec<SyncGroup>,
    pub rules: Vec<SyncRule>,
    pub rule_sets: Vec<SyncRuleSet>,
}

impl SyncRouting {
    pub(super) fn node_refs_mut(&mut self) -> impl Iterator<Item = &mut NodeRef> {
        self.groups.iter_mut().flat_map(|g| g.members.iter_mut().chain(&mut g.manual_member))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncProfile {
    pub sync_id: String,
    pub name: String,
    pub sources: Vec<String>,
    pub selected: Option<NodeRef>,
    pub cn_direct: bool,
    pub routing: SyncRouting,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiPrefs {
    pub language: String,
    pub theme: String,
    pub ui_style: String,
    pub node_sort: String,
    pub sub_refresh_interval: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressIntent {
    IspExit,
    Node(NodeRef),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingIsolationTemplate {
    pub sync_id: String,
    pub preset: Option<String>,
    pub egress: EgressIntent,
    pub process_bound: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingAiGuardTemplate {
    pub protected_services: Vec<AiServiceId>,
    pub block_telemetry: bool,
    pub egress: Option<EgressIntent>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PendingSyncTemplates {
    pub isolation: Vec<PendingIsolationTemplate>,
    pub ai_guard: Option<PendingAiGuardTemplate>,
}

impl PendingSyncTemplates {
    pub(super) fn node_refs_mut(&mut self) -> impl Iterator<Item = &mut NodeRef> {
        self.isolation
            .iter_mut()
            .map(|c| &mut c.egress)
            .chain(self.ai_guard.iter_mut().filter_map(|a| a.egress.as_mut()))
            .filter_map(|e| match e {
                EgressIntent::Node(n) => Some(n),
                EgressIntent::IspExit => None,
            })
    }

    pub fn is_empty(&self) -> bool {
        self.isolation.is_empty() && self.ai_guard.is_none()
    }
}

/// Kept locally for explicit resolution after the corresponding subscription
/// has refreshed. Never contains a URL, inline body or manual credential.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PendingSyncRefs {
    pub favorites: Vec<NodeRef>,
    pub routing: SyncRouting,
    pub profiles: Vec<SyncProfile>,
}

impl PendingSyncRefs {
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncKind {
    Source,
    ManualNode,
    Favorite,
    Group,
    Rule,
    RuleOrder,
    RuleSet,
    Profile,
    UiPrefs,
    Isolation,
    AiGuard,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncTombstone {
    pub kind: SyncKind,
    pub sync_id: String,
    /// Unix seconds, used only for retention, never as a conflict tie-breaker.
    pub deleted_at: u64,
    pub deleted_revision: u64,
    pub deleted_by_device: String,
}

/// Local aliases are committed with settings, never trusted from a sender.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SyncAliases {
    pub sources: std::collections::BTreeMap<String, String>,
    pub manual: std::collections::BTreeMap<String, String>,
    pub rules: std::collections::BTreeMap<String, String>,
    pub favorites: std::collections::BTreeMap<String, String>,
}

impl SyncAliases {
    pub fn is_empty(&self) -> bool {
        self.sources.is_empty() && self.manual.is_empty() && self.rules.is_empty() && self.favorites.is_empty()
    }
}

/// Receiver-only evidence for matching a visible name to a projected cache
/// row. Opaque to callers and excluded from both the wire and diagnostics.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CachedNames {
    pub(super) by_slot: std::collections::HashMap<NodeRef, [u8; 32]>,
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncPayload {
    pub schema_version: u32,
    /// A publishing constraint. Its absence in earlier v1 files means the
    /// writer used the original default (include credentials).
    #[serde(default)]
    pub secrets_excluded: bool,
    pub sources: Vec<SyncSource>,
    pub manual_nodes: Vec<SyncManualNode>,
    pub favorites: Vec<NodeRef>,
    pub routing: SyncRouting,
    pub profiles: Vec<SyncProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_prefs: Option<UiPrefs>,
    pub pending_templates: PendingSyncTemplates,
    pub tombstones: Vec<SyncTombstone>,
    /// Receiver-only lookup for downloaded nodes. Never sent, even with secrets enabled.
    #[serde(skip)]
    pub local_nodes: Vec<NodeRef>,
    #[serde(skip)]
    pub local_cached_names: CachedNames,
    #[serde(skip)]
    pub local_provider_groups: Vec<GroupRef>,
    #[serde(skip)]
    pub local_aliases: SyncAliases,
}

impl Default for SyncPayload {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            secrets_excluded: false,
            sources: vec![],
            manual_nodes: vec![],
            favorites: vec![],
            routing: SyncRouting::default(),
            profiles: vec![],
            ui_prefs: None,
            pending_templates: PendingSyncTemplates::default(),
            tombstones: vec![],
            local_nodes: vec![],
            local_cached_names: CachedNames::default(),
            local_provider_groups: vec![],
            local_aliases: SyncAliases::default(),
        }
    }
}

impl SyncPayload {
    pub fn prune_tombstones(&mut self, now: u64) {
        self.tombstones.retain(|t| now.saturating_sub(t.deleted_at) < TOMBSTONE_RETENTION_SECS);
    }
}

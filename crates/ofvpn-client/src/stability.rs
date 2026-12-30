//! 24-hour local per-node stability tracking, line-type classification, and candidate ranking
//! for AI Guard (AI 防泄露).
//!
//! Design invariants:
//! * Probe history is persisted atomically to `ai_guard_stability.json` in the app data dir and
//!   pruned to a rolling 24-hour window (`WINDOW_SECS`).
//! * Line type is inferred conservatively from node names / ISP metadata; whenever uncertain it
//!   MUST return [`LineType::Unknown`] and NEVER guess [`LineType::Residential`].
//! * Only concrete single nodes or fixed ISP exits are eligible candidates — `auto`, policy
//!   groups, selectors, and `direct` / `block` tags are always excluded.
//! * When sufficient 24h history exists (`>= 6` samples, or `>= 3` samples spanning `>= 1h`),
//!   candidates are ranked by `uptime_24h_pct` descending, tie-broken by `jitter_ms` ascending,
//!   then `current_latency_ms` ascending. Otherwise `insufficient_data = true` and ranking falls
//!   back to current probe reachability and latency.

use crate::settings::{read_json_object, write_atomic};
use ofvpn_core::aiguard::LineType;
use ofvpn_core::singbox::{is_reserved_node_tag, TAG_ISP};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// Persisted filename under the application data directory.
pub const STABILITY_FILENAME: &str = "ai_guard_stability.json";

/// Rolling retention window: 24 hours in seconds.
pub const WINDOW_SECS: u64 = 24 * 3600;

/// Minimum sample count when samples span at least [`MIN_SUFFICIENT_SPAN_SECS`].
pub const MIN_SUFFICIENT_SAMPLES_WITH_SPAN: usize = 3;

/// Minimum time span (1 hour) for [`MIN_SUFFICIENT_SAMPLES_WITH_SPAN`] to qualify as sufficient.
pub const MIN_SUFFICIENT_SPAN_SECS: u64 = 3600;

/// Minimum sample count to qualify as sufficient regardless of time span.
pub const MIN_SUFFICIENT_SAMPLES_ANY_SPAN: usize = 6;

/// Upper bound of retained probe samples per node to bound file size under frequent probing.
const MAX_SAMPLES_PER_NODE: usize = 2880;

/// A single probe observation for a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeSample {
    /// Unix timestamp in seconds.
    pub ts_secs: u64,
    /// Whether the probe succeeded.
    pub ok: bool,
    /// Measured round-trip latency in milliseconds when `ok == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u32>,
}

/// Aggregated 24-hour stability statistics for a single node.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeStabilityStats {
    pub sample_count: usize,
    pub ok_count: usize,
    pub uptime_24h_pct: Option<f64>,
    pub jitter_ms: Option<u32>,
    pub latest_latency_ms: Option<u32>,
    pub latest_ok: Option<bool>,
    pub insufficient_data: bool,
}

/// Ranked AI Guard fixed-line candidate returned to the UI / controller.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiLineCandidate {
    pub id: String,
    pub name: String,
    pub line_type: LineType,
    pub uptime_24h_pct: Option<f64>,
    pub jitter_ms: Option<u32>,
    pub current_latency_ms: Option<u32>,
    pub insufficient_data: bool,
    pub recommended: bool,
    pub region_hint: Option<String>,
}

/// Input descriptor for evaluating and ranking an AI Guard line candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateInput {
    /// Concrete node tag / ID, or fixed ISP exit tag (`isp-exit`).
    pub id: String,
    /// Display name shown to the user.
    pub name: String,
    /// Optional ISP / provider / remarks metadata for line-type and region inference.
    pub metadata: Option<String>,
    /// True when this candidate is a fixed ISP exit rather than a normal subscription node.
    pub is_fixed_isp_exit: bool,
    /// Optional explicitly known line type (skips heuristic inference when set).
    pub explicit_line_type: Option<LineType>,
    /// True when this entry represents a policy group / selector / urltest group (always excluded).
    pub is_group: bool,
    /// Current live probe latency in ms (`None` if unreachable or not probed).
    pub current_latency_ms: Option<u32>,
    /// Optional explicit region hint; if `None`, inferred from `name` / `metadata`.
    pub region_hint: Option<String>,
}

impl CandidateInput {
    /// Construct a candidate descriptor for a concrete single node.
    pub fn node(id: impl Into<String>, name: impl Into<String>, current_latency_ms: Option<u32>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            metadata: None,
            is_fixed_isp_exit: false,
            explicit_line_type: None,
            is_group: false,
            current_latency_ms,
            region_hint: None,
        }
    }

    /// Construct a candidate descriptor for a fixed ISP exit.
    pub fn fixed_isp_exit(id: impl Into<String>, name: impl Into<String>, current_latency_ms: Option<u32>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            metadata: None,
            is_fixed_isp_exit: true,
            explicit_line_type: None,
            is_group: false,
            current_latency_ms,
            region_hint: None,
        }
    }
}

/// Persistent 24-hour probe history tracker indexed by `node_id`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct StabilityTracker {
    /// Map of `node_id -> chronologically sorted probe samples`.
    pub nodes: BTreeMap<String, Vec<ProbeSample>>,
}

impl StabilityTracker {
    /// Create an empty tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Load tracker state from `path`. Missing or corrupt files gracefully yield an empty tracker,
    /// salvaging any valid per-node sample rows from partially intact JSON.
    pub fn load(path: &Path) -> Self {
        let raw = read_json_object(path);
        let mut tracker = Self::default();
        if let Some(nodes) = raw["nodes"].as_object() {
            for (node_id, value) in nodes {
                let id = node_id.trim();
                if id.is_empty() {
                    continue;
                }
                let Some(arr) = value.as_array() else { continue };
                let mut samples: Vec<ProbeSample> = arr
                    .iter()
                    .filter(|row| row.is_object())
                    .filter_map(|row| ProbeSample::deserialize(row).ok())
                    .collect();
                if samples.is_empty() {
                    continue;
                }
                samples.sort_by_key(|s| s.ts_secs);
                if let Some(newest) = samples.last().map(|s| s.ts_secs) {
                    prune_samples(&mut samples, newest);
                }
                if !samples.is_empty() {
                    tracker.nodes.insert(id.to_string(), samples);
                }
            }
        }
        tracker
    }

    /// Load tracker state from `path` and prune samples older than 24 hours relative to `now_secs`.
    pub fn load_and_prune(path: &Path, now_secs: u64) -> Self {
        let mut tracker = Self::load(path);
        tracker.prune(now_secs);
        tracker
    }

    /// Persist tracker state atomically via temp file + rename.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        write_atomic(path, &serde_json::to_vec(self)?)
    }

    /// Record a probe outcome for `node_id` and prune samples older than 24 hours for that node.
    pub fn record(&mut self, node_id: &str, sample: ProbeSample) {
        let id = node_id.trim();
        if id.is_empty() {
            return;
        }
        let sample = ProbeSample {
            ts_secs: sample.ts_secs,
            ok: sample.ok,
            latency_ms: if sample.ok { sample.latency_ms } else { None },
        };
        let list = self.nodes.entry(id.to_string()).or_default();
        let insert_pos = list.partition_point(|s| s.ts_secs <= sample.ts_secs);
        list.insert(insert_pos, sample);
        let newest = list.last().map_or(sample.ts_secs, |s| s.ts_secs);
        prune_samples(list, newest);
    }

    /// Prune all samples older than 24 hours relative to `now_secs` and drop empty node entries.
    pub fn prune(&mut self, now_secs: u64) {
        let cutoff = now_secs.saturating_sub(WINDOW_SECS);
        self.nodes.retain(|_, list| {
            list.retain(|s| s.ts_secs >= cutoff);
            if list.len() > MAX_SAMPLES_PER_NODE {
                let excess = list.len() - MAX_SAMPLES_PER_NODE;
                list.drain(..excess);
            }
            !list.is_empty()
        });
    }

    /// Return the retained samples for `node_id` (chronologically ordered).
    pub fn samples(&self, node_id: &str) -> &[ProbeSample] {
        self.nodes.get(node_id).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Compute 24-hour stability statistics for `node_id` as of `now_secs`.
    pub fn stats_24h(&self, node_id: &str, now_secs: u64) -> NodeStabilityStats {
        let cutoff = now_secs.saturating_sub(WINDOW_SECS);
        let window: Vec<&ProbeSample> =
            self.samples(node_id).iter().filter(|s| s.ts_secs >= cutoff && s.ts_secs <= now_secs).collect();

        let sample_count = window.len();
        if sample_count == 0 {
            return NodeStabilityStats {
                sample_count: 0,
                ok_count: 0,
                uptime_24h_pct: None,
                jitter_ms: None,
                latest_latency_ms: None,
                latest_ok: None,
                insufficient_data: true,
            };
        }

        let ok_count = window.iter().filter(|s| s.ok).count();
        let min_ts = window.first().map_or(0, |s| s.ts_secs);
        let max_ts = window.last().map_or(0, |s| s.ts_secs);
        let span_secs = max_ts.saturating_sub(min_ts);

        let sufficient = sample_count >= MIN_SUFFICIENT_SAMPLES_ANY_SPAN
            || (sample_count >= MIN_SUFFICIENT_SAMPLES_WITH_SPAN && span_secs >= MIN_SUFFICIENT_SPAN_SECS);

        let uptime_24h_pct = if sufficient {
            Some(((ok_count as f64 / sample_count as f64) * 100.0).clamp(0.0, 100.0))
        } else {
            None
        };

        let ok_latencies: Vec<u32> = window.iter().filter(|s| s.ok).filter_map(|s| s.latency_ms).collect();
        let jitter_ms = compute_jitter_ms(&ok_latencies);

        let latest = window.last().copied();
        let latest_ok = latest.map(|s| s.ok);
        let latest_latency_ms = latest.and_then(|s| if s.ok { s.latency_ms } else { None });

        NodeStabilityStats {
            sample_count,
            ok_count,
            uptime_24h_pct,
            jitter_ms,
            latest_latency_ms,
            latest_ok,
            insufficient_data: !sufficient,
        }
    }

    /// Filter eligible concrete nodes / fixed ISP exits and rank them for AI Guard selection.
    ///
    /// * Excludes `auto`, policy groups, selectors, and `direct` / `block` tags.
    /// * Ranks nodes with sufficient 24h data by `uptime_24h_pct` descending, then `jitter_ms`
    ///   ascending, then `current_latency_ms` ascending.
    /// * Falls back to current probe reachability and latency when 24h data is insufficient.
    /// * Marks the #1 ranked candidate with `recommended = true`.
    pub fn rank_candidates(&self, inputs: &[CandidateInput], now_secs: u64) -> Vec<AiLineCandidate> {
        let mut candidates: Vec<AiLineCandidate> = inputs
            .iter()
            .filter(|input| is_eligible_candidate(input))
            .map(|input| {
                let stats = self.stats_24h(&input.id, now_secs);
                let line_type = input
                    .explicit_line_type
                    .unwrap_or_else(|| infer_line_type(&input.name, input.metadata.as_deref()));
                let region_hint = input
                    .region_hint
                    .clone()
                    .or_else(|| infer_region_hint(&input.name, input.metadata.as_deref()));

                AiLineCandidate {
                    id: input.id.trim().to_string(),
                    name: input.name.trim().to_string(),
                    line_type,
                    uptime_24h_pct: stats.uptime_24h_pct,
                    jitter_ms: stats.jitter_ms,
                    current_latency_ms: input.current_latency_ms,
                    insufficient_data: stats.insufficient_data,
                    recommended: false,
                    region_hint,
                }
            })
            .collect();

        candidates.sort_by(compare_candidates);

        if let Some(best) = candidates.first_mut() {
            best.recommended = true;
        }

        candidates
    }
}

fn prune_samples(list: &mut Vec<ProbeSample>, newest_ts: u64) {
    let cutoff = newest_ts.saturating_sub(WINDOW_SECS);
    list.retain(|s| s.ts_secs >= cutoff);
    if list.len() > MAX_SAMPLES_PER_NODE {
        let excess = list.len() - MAX_SAMPLES_PER_NODE;
        list.drain(..excess);
    }
}

/// Mean absolute consecutive latency difference in milliseconds (`None` when `< 2` samples).
pub fn compute_jitter_ms(latencies: &[u32]) -> Option<u32> {
    if latencies.len() < 2 {
        return None;
    }
    let total_diff: u64 = latencies.windows(2).map(|w| u64::from(w[0].abs_diff(w[1]))).sum();
    let pairs = (latencies.len() - 1) as u64;
    // Rounded integer division.
    Some(((total_diff + pairs / 2) / pairs).min(u64::from(u32::MAX)) as u32)
}

/// Check whether a candidate represents a concrete single node or fixed ISP exit.
/// Excludes `auto`, policy groups, selectors, and `direct` / `block` tags.
pub fn is_eligible_candidate(input: &CandidateInput) -> bool {
    if input.is_group {
        return false;
    }
    let id = input.id.trim();
    if id.is_empty() {
        return false;
    }

    let id_lower = id.to_ascii_lowercase();
    let name_lower = input.name.trim().to_ascii_lowercase();

    // Fixed ISP exits (e.g. `isp-exit`) are explicitly permitted.
    if input.is_fixed_isp_exit {
        return !matches!(id_lower.as_str(), "auto" | "proxy" | "direct" | "block" | "reject" | "dns-out");
    }

    if is_reserved_node_tag(id) || is_reserved_node_tag(&id_lower) {
        return false;
    }
    if id == TAG_ISP || id_lower == TAG_ISP {
        return false;
    }
    if id_lower.starts_with("group-") || id_lower.starts_with("group:") || id_lower.starts_with("grp-") {
        return false;
    }

    const EXCLUDED_EXACT: &[&str] = &[
        "auto",
        "proxy",
        "direct",
        "block",
        "reject",
        "dns-out",
        "selector",
        "urltest",
        "url-test",
        "fallback",
        "load-balance",
        "loadbalance",
        "global",
        "match",
        "compatible",
        "自动",
        "自动选择",
        "节点选择",
        "手动选择",
        "故障转移",
        "负载均衡",
        "策略组",
        "直连",
        "全球直连",
        "拦截",
    ];
    !(EXCLUDED_EXACT.contains(&id_lower.as_str()) || EXCLUDED_EXACT.contains(&name_lower.as_str()))
}

/// Conservatively infer [`LineType`] from a node name and optional ISP / provider metadata.
///
/// * Returns [`LineType::Residential`] ONLY on clear residential / ISP indicators.
/// * Returns [`LineType::Datacenter`] on clear datacenter / VPS / cloud / hosting indicators.
/// * Returns [`LineType::Unknown`] whenever signals are missing OR contradictory.
///   **NEVER guesses [`LineType::Residential`] when uncertain.**
pub fn infer_line_type(name: &str, metadata: Option<&str>) -> LineType {
    let combined = match metadata {
        Some(meta) if !meta.trim().is_empty() => format!("{name} {meta}"),
        _ => name.to_string(),
    };
    let lower = combined.to_lowercase();
    let tokens = tokenize_ascii(&lower);

    let has_residential = matches_keywords(&lower, &tokens, RESIDENTIAL_PHRASES, RESIDENTIAL_TOKENS);
    let has_datacenter = matches_keywords(&lower, &tokens, DATACENTER_PHRASES, DATACENTER_TOKENS);

    match (has_residential, has_datacenter) {
        (true, false) => LineType::Residential,
        (false, true) => LineType::Datacenter,
        // Missing OR contradictory signals -> always Unknown, never guess Residential.
        (false, false) | (true, true) => LineType::Unknown,
    }
}

/// Infer a canonical region label (e.g. `"美国 · 洛杉矶"`) from a node name / metadata
/// using the shared region profile table in [`crate::locale_align`].
pub fn infer_region_hint(name: &str, metadata: Option<&str>) -> Option<String> {
    crate::locale_align::resolve_region(name)
        .or_else(|| metadata.and_then(crate::locale_align::resolve_region))
        .map(|target| target.region_label)
}

const RESIDENTIAL_PHRASES: &[&str] = &[
    "家宽",
    "住宅",
    "家庭宽带",
    "原生家宽",
    "静态住宅",
    "动态住宅",
    "双isp",
    "双 isp",
    "residential",
    "home broadband",
    "home-broadband",
    "static isp",
    "comcast",
    "xfinity",
    "verizon fios",
    "att fiber",
    "at&t fiber",
    "spectrum",
    "cox communications",
];

const RESIDENTIAL_TOKENS: &[&str] = &["isp", "resi", "2isp"];

const DATACENTER_PHRASES: &[&str] = &[
    "机房",
    "数据中心",
    "云服务器",
    "云主机",
    "datacenter",
    "data center",
    "data-center",
    "hosting",
    "colocation",
    "digitalocean",
    "vultr",
    "linode",
    "hetzner",
    "amazon",
    "alibaba cloud",
    "aliyun",
    "tencent cloud",
    "oracle cloud",
    "google cloud",
    "racknerd",
    "bandwagon",
    "cloudcone",
    "contabo",
    "kamatera",
    "scaleway",
    "akamai",
    "cloudflare",
];

const DATACENTER_TOKENS: &[&str] = &["dc", "vps", "vds", "idc", "cloud", "ecs", "ec2", "ovh", "aws", "gcp", "azure", "colo", "dmit", "bwh"];

fn tokenize_ascii(lower: &str) -> Vec<&str> {
    lower.split(|c: char| !c.is_ascii_alphanumeric()).filter(|t| !t.is_empty()).collect()
}

fn matches_keywords(lower: &str, tokens: &[&str], phrases: &[&str], short_tokens: &[&str]) -> bool {
    if phrases.iter().any(|p| lower.contains(p)) {
        return true;
    }
    short_tokens.iter().any(|kw| {
        tokens.iter().any(|tok| {
            *tok == *kw
                || (tok.starts_with(kw)
                    && tok.len() > kw.len()
                    && tok[kw.len()..].chars().all(|c| c.is_ascii_digit()))
        })
    })
}

/// Candidate ordering:
/// - Tier 0: Sufficient 24h data with positive uptime AND currently reachable (`current_latency_ms.is_some()`)
///   -> `uptime_24h_pct` DESC, `jitter_ms` ASC, `current_latency_ms` ASC.
/// - Tier 1: Insufficient 24h data AND currently reachable -> `current_latency_ms` ASC, `jitter_ms` ASC.
/// - Tier 2: Sufficient 24h data with 0% uptime AND currently reachable -> `current_latency_ms` ASC.
/// - Tier 3: Sufficient 24h data with positive uptime, currently unprobed/unreachable (`current_latency_ms.is_none()`)
///   -> `uptime_24h_pct` DESC, `jitter_ms` ASC (also preserves 24h ranking when disconnected).
/// - Tier 4: Unreachable / unprobed with insufficient data or 0% uptime -> `uptime_24h_pct` DESC.
fn candidate_tier(c: &AiLineCandidate) -> u8 {
    match (c.insufficient_data, c.uptime_24h_pct, c.current_latency_ms) {
        (false, Some(u), Some(_)) if u > 0.0 => 0,
        (true, _, Some(_)) => 1,
        (false, Some(_), Some(_)) => 2,
        (false, Some(u), None) if u > 0.0 => 3,
        _ => 4,
    }
}

fn compare_candidates(a: &AiLineCandidate, b: &AiLineCandidate) -> std::cmp::Ordering {
    use std::cmp::Ordering;

    let tier_ord = candidate_tier(a).cmp(&candidate_tier(b));
    if tier_ord != Ordering::Equal {
        return tier_ord;
    }

    match candidate_tier(a) {
        0 | 3 => {
            let ua = a.uptime_24h_pct.unwrap_or(0.0);
            let ub = b.uptime_24h_pct.unwrap_or(0.0);
            let uptime_ord = if (ua - ub).abs() < 1e-9 { Ordering::Equal } else { ub.total_cmp(&ua) };
            uptime_ord
                .then_with(|| a.jitter_ms.unwrap_or(u32::MAX).cmp(&b.jitter_ms.unwrap_or(u32::MAX)))
                .then_with(|| a.current_latency_ms.unwrap_or(u32::MAX).cmp(&b.current_latency_ms.unwrap_or(u32::MAX)))
                .then_with(|| a.id.cmp(&b.id))
        }
        1 | 2 => a
            .current_latency_ms
            .unwrap_or(u32::MAX)
            .cmp(&b.current_latency_ms.unwrap_or(u32::MAX))
            .then_with(|| a.jitter_ms.unwrap_or(u32::MAX).cmp(&b.jitter_ms.unwrap_or(u32::MAX)))
            .then_with(|| a.id.cmp(&b.id)),
        _ => {
            let ua = a.uptime_24h_pct.unwrap_or(-1.0);
            let ub = b.uptime_24h_pct.unwrap_or(-1.0);
            let uptime_ord = if (ua - ub).abs() < 1e-9 { Ordering::Equal } else { ub.total_cmp(&ua) };
            uptime_ord.then_with(|| a.id.cmp(&b.id))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("ofvpn-stability-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join(STABILITY_FILENAME)
    }

    #[test]
    fn prunes_samples_older_than_24_hours() {
        let mut tracker = StabilityTracker::new();
        let base = 1_700_000_000u64;

        tracker.record("us-la", ProbeSample { ts_secs: base, ok: true, latency_ms: Some(120) });
        tracker.record("us-la", ProbeSample { ts_secs: base + 1000, ok: true, latency_ms: Some(125) });
        // Recording a sample > 24h after `base` automatically prunes `base` for this node.
        tracker.record("us-la", ProbeSample { ts_secs: base + WINDOW_SECS + 500, ok: true, latency_ms: Some(130) });

        let remaining = tracker.samples("us-la");
        assert_eq!(remaining.len(), 2);
        assert_eq!(remaining[0].ts_secs, base + 1000);
        assert_eq!(remaining[1].ts_secs, base + WINDOW_SECS + 500);

        // Explicit prune removes expired nodes completely.
        tracker.record("old-node", ProbeSample { ts_secs: base, ok: true, latency_ms: Some(90) });
        tracker.prune(base + WINDOW_SECS + 2000);
        assert!(tracker.samples("old-node").is_empty());
        assert!(!tracker.nodes.contains_key("old-node"));
        assert_eq!(tracker.samples("us-la").len(), 1);
    }

    #[test]
    fn calculates_uptime_and_jitter_accurately() {
        let mut tracker = StabilityTracker::new();
        let now = 1_700_100_000u64;

        // 3 samples spanning 1 hour -> sufficient
        tracker.record("node-a", ProbeSample { ts_secs: now - 3600, ok: true, latency_ms: Some(100) });
        tracker.record("node-a", ProbeSample { ts_secs: now - 1800, ok: false, latency_ms: Some(999) });
        tracker.record("node-a", ProbeSample { ts_secs: now, ok: true, latency_ms: Some(120) });

        let st = tracker.stats_24h("node-a", now);
        assert!(!st.insufficient_data);
        assert_eq!(st.sample_count, 3);
        assert_eq!(st.ok_count, 2);
        let pct = st.uptime_24h_pct.unwrap();
        assert!((pct - 66.666_666_666).abs() < 1e-4, "got {pct}");
        // Failed sample's latency must be discarded; jitter between 100 and 120 is 20 ms.
        assert_eq!(st.jitter_ms, Some(20));

        // 3 samples spanning only 5 minutes -> insufficient
        tracker.record("node-short", ProbeSample { ts_secs: now - 300, ok: true, latency_ms: Some(50) });
        tracker.record("node-short", ProbeSample { ts_secs: now - 150, ok: true, latency_ms: Some(55) });
        tracker.record("node-short", ProbeSample { ts_secs: now, ok: true, latency_ms: Some(50) });
        let st_short = tracker.stats_24h("node-short", now);
        assert!(st_short.insufficient_data);
        assert_eq!(st_short.uptime_24h_pct, None);
        assert_eq!(st_short.jitter_ms, Some(5));

        // 6 samples within 5 minutes -> sufficient regardless of span
        for i in 0..6u64 {
            tracker.record(
                "node-6",
                ProbeSample { ts_secs: now - (5 - i) * 30, ok: true, latency_ms: Some(80 + (i as u32 % 2) * 10) },
            );
        }
        let st6 = tracker.stats_24h("node-6", now);
        assert!(!st6.insufficient_data);
        assert_eq!(st6.uptime_24h_pct, Some(100.0));
        assert_eq!(st6.jitter_ms, Some(10));
    }

    #[test]
    fn ranks_by_uptime_then_jitter_then_latency_with_sufficient_data() {
        let mut tracker = StabilityTracker::new();
        let now = 1_700_200_000u64;

        // node-high-jitter: 100% uptime, jitter 40ms, current latency 80ms
        for (i, lat) in [100u32, 140, 100, 140, 100, 140].into_iter().enumerate() {
            tracker.record(
                "node-high-jitter",
                ProbeSample { ts_secs: now - (5 - i as u64) * 600, ok: true, latency_ms: Some(lat) },
            );
        }
        // node-low-jitter: 100% uptime, jitter 2ms, current latency 150ms -> MUST win over high jitter!
        for (i, lat) in [150u32, 152, 150, 152, 150, 152].into_iter().enumerate() {
            tracker.record(
                "node-low-jitter",
                ProbeSample { ts_secs: now - (5 - i as u64) * 600, ok: true, latency_ms: Some(lat) },
            );
        }
        // node-lower-uptime: 83.3% uptime, jitter 1ms, current latency 40ms -> loses to 100% uptime
        for (i, ok) in [true, true, true, true, true, false].into_iter().enumerate() {
            tracker.record(
                "node-lower-uptime",
                ProbeSample { ts_secs: now - (5 - i as u64) * 600, ok, latency_ms: Some(40 + (i as u32 % 2)) },
            );
        }

        let inputs = vec![
            CandidateInput::node("node-lower-uptime", "美国-洛杉矶-家宽", Some(40)),
            CandidateInput::node("node-high-jitter", "美国-纽约-机房", Some(80)),
            CandidateInput::node("node-low-jitter", "日本-东京-机房", Some(150)),
        ];

        let ranked = tracker.rank_candidates(&inputs, now);
        assert_eq!(ranked.len(), 3);
        assert_eq!(ranked[0].id, "node-low-jitter");
        assert!(ranked[0].recommended);
        assert_eq!(ranked[0].line_type, LineType::Datacenter);
        assert_eq!(ranked[0].region_hint.as_deref(), Some("日本 · 东京"));

        assert_eq!(ranked[1].id, "node-high-jitter");
        assert!(!ranked[1].recommended);

        assert_eq!(ranked[2].id, "node-lower-uptime");
        assert!(!ranked[2].recommended);
        assert_eq!(ranked[2].line_type, LineType::Residential);
    }

    #[test]
    fn falls_back_to_current_probe_when_24h_data_is_insufficient() {
        let tracker = StabilityTracker::new();
        let now = 1_700_300_000u64;

        let inputs = vec![
            CandidateInput::node("dead", "美国-洛杉矶-VPS", None),
            CandidateInput::node("slow", "新加坡-01", Some(190)),
            CandidateInput::node("fast", "日本-东京-DC1", Some(65)),
        ];

        let ranked = tracker.rank_candidates(&inputs, now);
        assert_eq!(ranked.len(), 3);
        assert!(ranked.iter().all(|c| c.insufficient_data));
        assert!(ranked.iter().all(|c| c.uptime_24h_pct.is_none()));
        assert_eq!(ranked[0].id, "fast");
        assert!(ranked[0].recommended);
        assert_eq!(ranked[0].line_type, LineType::Datacenter);
        assert_eq!(ranked[1].id, "slow");
        assert_eq!(ranked[1].line_type, LineType::Unknown);
        assert_eq!(ranked[2].id, "dead");
        assert_eq!(ranked[2].current_latency_ms, None);
    }

    #[test]
    fn never_guesses_residential_when_line_type_is_unknown_or_ambiguous() {
        // Clear residential
        assert_eq!(infer_line_type("美国-洛杉矶-家宽", None), LineType::Residential);
        assert_eq!(infer_line_type("US-LAX-Residential-01", None), LineType::Residential);
        assert_eq!(infer_line_type("日本-双ISP-原生", None), LineType::Residential);
        assert_eq!(infer_line_type("美国-静态住宅", None), LineType::Residential);
        assert_eq!(infer_line_type("US-LA-01", Some("AT&T Fiber ISP")), LineType::Residential);

        // Clear datacenter
        assert_eq!(infer_line_type("美国-洛杉矶-机房", None), LineType::Datacenter);
        assert_eq!(infer_line_type("US-DC01-REALITY", None), LineType::Datacenter);
        assert_eq!(infer_line_type("SG-VPS-Hy2", None), LineType::Datacenter);
        assert_eq!(infer_line_type("Tokyo Cloud Node", None), LineType::Datacenter);
        assert_eq!(infer_line_type("DE-FRA-01", Some("Hetzner Online GmbH")), LineType::Datacenter);

        // Uncertain -> MUST be Unknown, NEVER Residential
        assert_eq!(infer_line_type("美国-洛杉矶-REALITY", None), LineType::Unknown);
        assert_eq!(infer_line_type("US-LAX-01", None), LineType::Unknown);
        assert_eq!(infer_line_type("日本东京-优质线路", None), LineType::Unknown);
        assert_eq!(infer_line_type("Display-Broadcast-01", None), LineType::Unknown);
        // Contradictory signals (both residential and datacenter) -> Unknown
        assert_eq!(infer_line_type("美国-家宽-VPS中转", None), LineType::Unknown);
        assert_eq!(infer_line_type("Residential Cloud Server", None), LineType::Unknown);
    }

    #[test]
    fn excludes_auto_policy_groups_selectors_and_direct_block_tags() {
        let tracker = StabilityTracker::new();
        let now = 1_700_400_000u64;

        let mut group = CandidateInput::node("work-group", "办公策略组", Some(20));
        group.is_group = true;

        let inputs = vec![
            CandidateInput::node("auto", "自动选择", Some(10)),
            CandidateInput::node("proxy", "proxy", Some(10)),
            CandidateInput::node("direct", "DIRECT", Some(1)),
            CandidateInput::node("block", "block", Some(1)),
            CandidateInput::node("reject", "REJECT", Some(1)),
            CandidateInput::node("group-ai", "AI 策略组", Some(15)),
            CandidateInput::node("urltest", "UrlTest", Some(12)),
            CandidateInput::node("selector", "手动选择", Some(12)),
            group,
            CandidateInput::node("us-la-1", "美国-洛杉矶-01", Some(140)),
            CandidateInput::fixed_isp_exit(TAG_ISP, "美国-洛杉矶-固定ISP", Some(160)),
        ];

        let ranked = tracker.rank_candidates(&inputs, now);
        let ids: Vec<&str> = ranked.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, vec!["us-la-1", TAG_ISP]);
        assert!(ranked[0].recommended);
        assert_eq!(ranked[1].line_type, LineType::Residential);
    }

    #[test]
    fn persists_and_reloads_json_atomically() {
        let path = temp_path("roundtrip");
        let now = 1_700_500_000u64;

        let mut tracker = StabilityTracker::new();
        tracker.record("us-la", ProbeSample { ts_secs: now - 7200, ok: true, latency_ms: Some(110) });
        tracker.record("us-la", ProbeSample { ts_secs: now - 3600, ok: true, latency_ms: Some(115) });
        tracker.record("us-la", ProbeSample { ts_secs: now, ok: false, latency_ms: None });
        tracker.record("jp-tyo", ProbeSample { ts_secs: now - 100, ok: true, latency_ms: Some(55) });

        tracker.save(&path).unwrap();
        let loaded = StabilityTracker::load(&path);
        assert_eq!(loaded, tracker);

        // Corrupt JSON is handled gracefully without panicking.
        std::fs::write(&path, "{not valid json").unwrap();
        let recovered = StabilityTracker::load(&path);
        assert!(recovered.nodes.is_empty());

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn live_newly_added_node_outranks_dead_low_uptime_24h_node_while_disconnected_keeps_24h_order() {
        let mut tracker = StabilityTracker::new();
        let now = 1_700_600_000u64;

        // dead-24h: 16.7% uptime (1 ok, 5 fail) and currently unreachable (`current_latency_ms: None`)
        for (i, ok) in [true, false, false, false, false, false].into_iter().enumerate() {
            tracker.record(
                "dead-24h",
                ProbeSample { ts_secs: now - (5 - i as u64) * 600, ok, latency_ms: ok.then_some(60) },
            );
        }
        // live-24h: 90% uptime and currently reachable
        for i in 0..6u64 {
            tracker.record(
                "live-24h",
                ProbeSample { ts_secs: now - (5 - i) * 600, ok: i != 0, latency_ms: (i != 0).then_some(90) },
            );
        }

        // Connected scenario: dead 24h node vs live newly-added node (insufficient data) -> live node MUST win!
        let connected = tracker.rank_candidates(
            &[
                CandidateInput::node("dead-24h", "美国-洛杉矶-01", None),
                CandidateInput::node("new-live", "日本-东京-01", Some(45)),
            ],
            now,
        );
        assert_eq!(connected[0].id, "new-live");
        assert!(connected[0].recommended);
        assert_eq!(connected[1].id, "dead-24h");

        // Connected scenario with a live 24h node -> live 24h node beats live new node, which beats dead 24h node.
        let mixed = tracker.rank_candidates(
            &[
                CandidateInput::node("dead-24h", "美国-洛杉矶-01", None),
                CandidateInput::node("new-live", "日本-东京-01", Some(45)),
                CandidateInput::node("live-24h", "新加坡-01", Some(90)),
            ],
            now,
        );
        let mixed_ids: Vec<&str> = mixed.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(mixed_ids, vec!["live-24h", "new-live", "dead-24h"]);

        // Disconnected scenario (all nodes have current_latency_ms == None):
        // 24h-history nodes still outrank no-history nodes and sort by uptime DESC!
        let disconnected = tracker.rank_candidates(
            &[
                CandidateInput::node("new-unprobed", "日本-东京-01", None),
                CandidateInput::node("dead-24h", "美国-洛杉矶-01", None),
                CandidateInput::node("live-24h", "新加坡-01", None),
            ],
            now,
        );
        let disc_ids: Vec<&str> = disconnected.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(disc_ids, vec!["live-24h", "dead-24h", "new-unprobed"]);
    }
}

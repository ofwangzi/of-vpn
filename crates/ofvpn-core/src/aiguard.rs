//! AI 防泄露（AI Guard）核心数据模型、域名/遥测规则提取与公司 VPN 排除路由冲突检测。
//!
//! 设计边界：
//! * 只保护 AI 专属域名，不拦截 `accounts.google.com` 或通用 `google.com` 等通用登录与基础服务域名。
//! * 遥测屏蔽严格复用 [`crate::intel`] 的可信度与混合用途标注：仅屏蔽 `Confirmed` 且 `!mixed_use` 的
//!   `Telemetry` / `ErrorReporting` 域名，绝不屏蔽混合用途域名（如 `statsig.anthropic.com`、`ab.chatgpt.com`），
//!   避免破坏登录与正常功能。
//! * v1 首版中 `Claude` 处于「稍后开放」状态，[`AiServiceId::available_in_v1`] 返回 `false`，
//!   [`AiGuardConfig::effective_services`] 与 [`AiGuardConfig::sanitize`] 会始终排除 Claude。
//! * 线路类型无法识别时始终使用 [`LineType::Unknown`]，绝不猜测为家宽。

use crate::intel::{self, Confidence, Purpose};
use crate::rules::Cidr;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// 支持的 AI 服务标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiServiceId {
    Gemini,
    ChatGpt,
    Claude,
    Cursor,
    Grok,
}

impl AiServiceId {
    const ALL: [AiServiceId; 5] = [
        AiServiceId::Gemini,
        AiServiceId::ChatGpt,
        AiServiceId::Claude,
        AiServiceId::Cursor,
        AiServiceId::Grok,
    ];

    /// 返回固定顺序的全部 AI 服务列表。
    pub const fn all() -> &'static [AiServiceId] {
        &Self::ALL
    }

    /// 面向界面展示的服务名称。
    pub const fn display_name(&self) -> &'static str {
        match self {
            AiServiceId::Gemini => "Gemini",
            AiServiceId::ChatGpt => "ChatGPT",
            AiServiceId::Claude => "Claude",
            AiServiceId::Cursor => "Cursor",
            AiServiceId::Grok => "Grok",
        }
    }

    /// v1 首版是否开放启用。Claude 首版显示「稍后开放」，始终不可启用。
    pub const fn available_in_v1(&self) -> bool {
        match self {
            AiServiceId::Gemini | AiServiceId::ChatGpt | AiServiceId::Cursor | AiServiceId::Grok => true,
            AiServiceId::Claude => false,
        }
    }

    /// 首次开启 AI 防泄露时的默认勾选状态。
    pub const fn default_enabled(&self) -> bool {
        match self {
            AiServiceId::Gemini | AiServiceId::ChatGpt => true,
            AiServiceId::Claude | AiServiceId::Cursor | AiServiceId::Grok => false,
        }
    }

    /// 对应 [`crate::intel`] 中的核心厂商标识。
    const fn intel_vendor(&self) -> &'static str {
        match self {
            AiServiceId::Gemini => "Google AI",
            AiServiceId::ChatGpt => "OpenAI",
            AiServiceId::Claude => "Anthropic",
            AiServiceId::Cursor => "Cursor",
            AiServiceId::Grok => "xAI",
        }
    }
}

/// 出口线路类型。无法识别时必须保持 [`LineType::Unknown`]，绝不猜测为家宽。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineType {
    Residential,
    Datacenter,
    #[default]
    Unknown,
}

/// AI 防泄露持久化配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AiGuardConfig {
    pub enabled: bool,
    pub pinned_node_id: Option<String>,
    /// 最近一次确认的固定线路 IPv4 出口地址。
    pub pinned_egress_ip: Option<String>,
    pub block_telemetry: bool,
    pub services: BTreeMap<AiServiceId, bool>,
}

impl Default for AiGuardConfig {
    fn default() -> Self {
        let services = AiServiceId::all().iter().map(|&svc| (svc, svc.default_enabled())).collect();
        Self {
            enabled: false,
            pinned_node_id: None,
            pinned_egress_ip: None,
            block_telemetry: true,
            services,
        }
    }
}

impl AiGuardConfig {
    /// 返回当前实际生效的已保护服务列表：仅包含已启用且 [`AiServiceId::available_in_v1`] 为真的服务。
    /// 即使配置文件被手动篡改开启 Claude，v1 中仍会强制排除。
    pub fn effective_services(&self) -> Vec<AiServiceId> {
        AiServiceId::all()
            .iter()
            .copied()
            .filter(|svc| svc.available_in_v1() && self.services.get(svc).copied().unwrap_or(false))
            .collect()
    }

    /// 规范化配置：强制关闭首版未开放的服务（Claude），补齐全部 5 个服务键，并清理空白字符串。
    pub fn sanitize(&mut self) {
        for &svc in AiServiceId::all() {
            if !svc.available_in_v1() {
                self.services.insert(svc, false);
            } else {
                self.services.entry(svc).or_insert_with(|| svc.default_enabled());
            }
        }
        trim_opt_in_place(&mut self.pinned_node_id);
        trim_opt_in_place(&mut self.pinned_egress_ip);
    }
}

fn trim_opt_in_place(slot: &mut Option<String>) {
    if let Some(val) = slot.as_mut() {
        let trimmed = val.trim();
        if trimmed.is_empty() {
            *slot = None;
        } else if trimmed.len() != val.len() {
            *val = trimmed.to_string();
        }
    }
}

/// AI 防泄露运行状态。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiGuardState {
    #[default]
    Off,
    Checking,
    Protected,
    LineDropped,
    DisconnectedBlocked,
    ConflictBlocked,
    IpChanged,
}

/// 供客户端与界面展示的 AI 防泄露实时状态快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiGuardStatus {
    pub state: AiGuardState,
    pub enabled: bool,
    pub pinned_node_id: Option<String>,
    pub pinned_node_name: Option<String>,
    pub pinned_line_type: LineType,
    pub pinned_egress_ip: Option<String>,
    /// 当 `state == AiGuardState::IpChanged` 时记录检测到的新出口 IP。
    pub observed_egress_ip: Option<String>,
    pub enabled_services: Vec<AiServiceId>,
    pub block_telemetry: bool,
    pub reason: Option<String>,
    pub corp_vpn_conflict: Option<String>,
}

impl Default for AiGuardStatus {
    fn default() -> Self {
        Self {
            state: AiGuardState::Off,
            enabled: false,
            pinned_node_id: None,
            pinned_node_name: None,
            pinned_line_type: LineType::Unknown,
            pinned_egress_ip: None,
            observed_egress_ip: None,
            enabled_services: Vec::new(),
            block_telemetry: true,
            reason: None,
            corp_vpn_conflict: None,
        }
    }
}

/// 传递给 sing-box 配置生成器的 AI 防泄露路由指令。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiGuardRouting {
    pub protected_domains: Vec<String>,
    pub telemetry_domains: Vec<String>,
    /// 仅在状态为 `Protected` 且固定出站真实存在于配置中时为 `Some(tag)`；
    /// `None` 表示 fail-closed，所有受保护 AI 域名一律拒绝（绝不回退到 auto/proxy/direct）。
    pub pinned_outbound_tag: Option<String>,
}

/// 规范化域名后缀：去空白、剥离前导 `*.`/`.` 与末尾 `.` 并转小写。
pub(crate) fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let without_wild = trimmed.strip_prefix("*.").unwrap_or(trimmed);
    let normalized = without_wild.trim_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

/// 额外补充的 AI 专属子域（仅包含确认为对应 AI 服务独占的域名，绝不包含通用登录域或宽泛父域）。
fn extra_service_domains(service: AiServiceId) -> &'static [&'static str] {
    match service {
        AiServiceId::Gemini => &[
            "gemini.google.com",
            "generativelanguage.googleapis.com",
            "aistudio.google.com",
            "ai.google.dev",
            "alkalimakersuite-pa.clients6.google.com",
            "makersuite.google.com",
            "bard.google.com",
        ],
        AiServiceId::ChatGpt => &[
            "chatgpt.com",
            "openai.com",
            "chat.openai.com",
            "oaistatic.com",
            "oaiusercontent.com",
        ],
        AiServiceId::Claude => &["claude.ai", "claude.com", "clau.de", "anthropic.com"],
        AiServiceId::Cursor => &["cursor.sh", "cursor.com", "cursor-cdn.com", "api2.cursor.sh"],
        AiServiceId::Grok => &["grok.com", "x.ai", "api.x.ai"],
    }
}

/// 各 AI 服务关联的候选遥测/崩溃上报域名；最终输出必须经过 [`intel::classify`] 严格过滤，
/// 仅放行 `Confirmed` 且 `!mixed_use` 的 `Telemetry` / `ErrorReporting` 域名。
fn candidate_telemetry_domains(service: AiServiceId) -> &'static [&'static str] {
    match service {
        AiServiceId::Gemini => &["google-analytics.com"],
        AiServiceId::ChatGpt => &[
            "ab.chatgpt.com",
            "browser-intake-datadoghq.com",
            "o33249.ingest.sentry.io",
            "statsigapi.net",
            "featuregates.org",
            "intercom.io",
        ],
        AiServiceId::Claude => &[
            "statsig.anthropic.com",
            "statsig.com",
            "statsigapi.net",
            "featuregates.org",
            "browser-intake-datadoghq.com",
            "honeycomb.io",
            "segment.io",
            "segmentapis.com",
            "sentry.io",
        ],
        AiServiceId::Cursor => &[
            "statsig.com",
            "statsigapi.net",
            "featuregates.org",
            "browser-intake-datadoghq.com",
            "amplitude.com",
            "posthog.com",
            "segment.io",
            "segmentapis.com",
            "sentry.io",
        ],
        AiServiceId::Grok => &[
            "challenges.cloudflare.com",
            "cloudflareinsights.com",
            "sentry.io",
        ],
    }
}

fn is_confirmed_non_mixed_telemetry(domain: &str) -> bool {
    let info = intel::classify(domain);
    matches!(info.purpose, Purpose::Telemetry | Purpose::ErrorReporting)
        && info.confidence == Confidence::Confirmed
        && !info.mixed_use
}

/// 返回指定 AI 服务的专属受保护域名列表（去重、小写、规范化）。
///
/// 结合 [`crate::intel`] 中对应服务商的非混合核心/专属静态资产域名与内置专属清单；
/// 绝不包含通用登录域（如 `accounts.google.com`）或宽泛公共域（如 `google.com`）。
pub fn service_domains(service: AiServiceId) -> Vec<String> {
    let vendor = service.intel_vendor();
    let mut domains = BTreeSet::new();

    for (domain, info) in intel::iter_rules() {
        if info.vendor == vendor
            && matches!(info.purpose, Purpose::Core | Purpose::Infrastructure)
            && info.confidence == Confidence::Confirmed
            && !info.mixed_use
        {
            if let Some(norm) = normalize_domain(domain) {
                domains.insert(norm);
            }
        }
    }

    for &domain in extra_service_domains(service) {
        if let Some(norm) = normalize_domain(domain) {
            domains.insert(norm);
        }
    }

    domains.into_iter().collect()
}

/// 返回指定 AI 服务允许屏蔽的遥测/错误上报域名列表（去重、小写、规范化）。
///
/// 仅包含在 [`crate::intel`] 中标记为 `Confirmed` 且 `!mixed_use` 的 `Telemetry` 或
/// `ErrorReporting` 域名，绝不包含任何混合用途域名，避免破坏登录与正常功能。
pub fn telemetry_domains(service: AiServiceId) -> Vec<String> {
    let vendor = service.intel_vendor();
    let mut domains = BTreeSet::new();

    // 吸收 intel.rs 中归属该服务商、且已确认非混合用途的遥测/报错域。
    for (domain, info) in intel::iter_rules() {
        if info.vendor == vendor
            && matches!(info.purpose, Purpose::Telemetry | Purpose::ErrorReporting)
            && info.confidence == Confidence::Confirmed
            && !info.mixed_use
        {
            if let Some(norm) = normalize_domain(domain) {
                domains.insert(norm);
            }
        }
    }

    // 对服务关联的候选遥测域名逐一以 intel::classify 核验。
    for &candidate in candidate_telemetry_domains(service) {
        if let Some(norm) = normalize_domain(candidate) {
            if is_confirmed_non_mixed_telemetry(&norm) {
                domains.insert(norm);
            }
        }
    }

    domains.into_iter().collect()
}

/// 根据当前配置返回需要走固定线路保护的全部 AI 专属域名（去重、小写、规范化）。
/// 未开启 AI 防泄露时返回空列表。
pub fn protected_domains(config: &AiGuardConfig) -> Vec<String> {
    if !config.enabled {
        return Vec::new();
    }
    let mut domains = BTreeSet::new();
    for service in config.effective_services() {
        for domain in service_domains(service) {
            domains.insert(domain);
        }
    }
    domains.into_iter().collect()
}

/// 根据当前配置返回需要屏蔽的全部遥测域名（去重、小写、规范化）。
/// 未开启 AI 防泄露或关闭「屏蔽遥测」时返回空列表。
pub fn blocked_telemetry_domains(config: &AiGuardConfig) -> Vec<String> {
    if !config.enabled || !config.block_telemetry {
        return Vec::new();
    }
    let mut domains = BTreeSet::new();
    for service in config.effective_services() {
        for domain in telemetry_domains(service) {
            domains.insert(domain);
        }
    }
    domains.into_iter().collect()
}

/// 根据当前配置返回未连接时应由 Windows NRPT 阻断解析的域名列表（去重、小写、规范化）。
/// 包含所有受保护 AI 域名以及（若已开启屏蔽遥测）对应的遥测域名。
pub fn nrpt_block_domains(config: &AiGuardConfig) -> Vec<String> {
    if !config.enabled {
        return Vec::new();
    }
    let mut domains = BTreeSet::new();
    for domain in protected_domains(config) {
        domains.insert(domain);
    }
    for domain in blocked_telemetry_domains(config) {
        domains.insert(domain);
    }
    domains.into_iter().collect()
}

/// 常见公共共享 CDN IP 段（Cloudflare / Fastly 等）。
/// 这些地址由大量无关网站共享，绝不能按 IP 全局封禁或误判为专属 AI 地址冲突。
const SHARED_CDN_CIDRS: &[&str] = &[
    // Cloudflare IPv4
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    // Cloudflare IPv6
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
    // Fastly IPv4
    "23.235.32.0/20",
    "43.249.72.0/22",
    "103.244.50.0/24",
    "103.245.222.0/23",
    "103.245.224.0/24",
    "104.156.80.0/20",
    "140.248.64.0/18",
    "140.248.128.0/17",
    "146.75.0.0/17",
    "151.101.0.0/16",
    "157.52.64.0/18",
    "167.82.0.0/17",
    "167.82.128.0/20",
    "167.82.160.0/20",
    "167.82.224.0/20",
    "172.111.64.0/18",
    "185.31.16.0/22",
    "199.27.72.0/21",
    "199.232.0.0/16",
    // Fastly IPv6
    "2a04:4e40::/32",
    "2a04:4e42::/32",
];

/// 判断 IP 是否属于公共共享 CDN 网段。
pub fn is_shared_cdn_ip(ip: IpAddr) -> bool {
    SHARED_CDN_CIDRS.iter().filter_map(|raw| Cidr::parse(raw)).any(|cidr| cidr.contains(ip))
}

/// 检测固定线路出口 IP 或已知非共享 AI 服务 IP 是否落入公司 VPN 的排除网段。
///
/// 系统层的排除路由优先级高于 sing-box 规则，一旦命中将导致对应流量绕开固定出口；
/// 对于公共共享 CDN IP（如 Cloudflare / Fastly）不按 IP 全局判冲突/封禁，以免误伤其他正常网站。
pub fn check_corp_vpn_cidr_conflict(
    pinned_egress_ip: Option<&str>,
    ai_ips: &[IpAddr],
    excluded_cidrs: &[String],
) -> Option<String> {
    let parsed_cidrs: Vec<Cidr> = excluded_cidrs.iter().filter_map(|raw| Cidr::parse(raw)).collect();
    if parsed_cidrs.is_empty() {
        return None;
    }

    if let Some(ip) = pinned_egress_ip.and_then(|s| s.trim().parse::<IpAddr>().ok()) {
        if let Some(cidr) = parsed_cidrs.iter().find(|c| c.contains(ip)) {
            return Some(format!(
                "固定线路出口 IP {ip} 落入公司 VPN 排除网段 {cidr}，AI 流量可能绕过固定线路"
            ));
        }
    }

    for &ip in ai_ips {
        if is_shared_cdn_ip(ip) {
            continue;
        }
        if let Some(cidr) = parsed_cidrs.iter().find(|c| c.contains(ip)) {
            return Some(format!(
                "AI 服务地址 {ip} 落入公司 VPN 排除网段 {cidr}，可能导致 AI 流量经公司网络或直连发出"
            ));
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_metadata_and_v1_availability_match_spec() {
        assert_eq!(
            AiServiceId::all(),
            &[
                AiServiceId::Gemini,
                AiServiceId::ChatGpt,
                AiServiceId::Claude,
                AiServiceId::Cursor,
                AiServiceId::Grok,
            ]
        );
        assert_eq!(AiServiceId::Gemini.display_name(), "Gemini");
        assert_eq!(AiServiceId::ChatGpt.display_name(), "ChatGPT");
        assert_eq!(AiServiceId::Claude.display_name(), "Claude");
        assert_eq!(AiServiceId::Cursor.display_name(), "Cursor");
        assert_eq!(AiServiceId::Grok.display_name(), "Grok");

        assert!(AiServiceId::Gemini.available_in_v1());
        assert!(AiServiceId::ChatGpt.available_in_v1());
        assert!(!AiServiceId::Claude.available_in_v1());
        assert!(AiServiceId::Cursor.available_in_v1());
        assert!(AiServiceId::Grok.available_in_v1());

        assert!(AiServiceId::Gemini.default_enabled());
        assert!(AiServiceId::ChatGpt.default_enabled());
        assert!(!AiServiceId::Claude.default_enabled());
        assert!(!AiServiceId::Cursor.default_enabled());
        assert!(!AiServiceId::Grok.default_enabled());
    }

    #[test]
    fn default_config_and_claude_forced_off_in_v1() {
        let cfg = AiGuardConfig::default();
        assert!(!cfg.enabled);
        assert_eq!(cfg.pinned_node_id, None);
        assert_eq!(cfg.pinned_egress_ip, None);
        assert!(cfg.block_telemetry);
        assert_eq!(cfg.services.len(), 5);
        assert_eq!(cfg.services.get(&AiServiceId::Gemini), Some(&true));
        assert_eq!(cfg.services.get(&AiServiceId::ChatGpt), Some(&true));
        assert_eq!(cfg.services.get(&AiServiceId::Claude), Some(&false));
        assert_eq!(cfg.services.get(&AiServiceId::Cursor), Some(&false));
        assert_eq!(cfg.services.get(&AiServiceId::Grok), Some(&false));
        assert_eq!(cfg.effective_services(), vec![AiServiceId::Gemini, AiServiceId::ChatGpt]);

        // Even if config JSON tampers with Claude=true and omits other keys, v1 excludes Claude.
        let mut tampered: AiGuardConfig = serde_json::from_str(
            r#"{
                "enabled": true,
                "pinned_node_id": "  us-la-1  ",
                "pinned_egress_ip": "   ",
                "services": { "claude": true, "cursor": true }
            }"#,
        )
        .unwrap();
        assert_eq!(tampered.effective_services(), vec![AiServiceId::Cursor]);
        assert!(!tampered.effective_services().contains(&AiServiceId::Claude));

        tampered.sanitize();
        assert_eq!(tampered.services.len(), 5);
        assert_eq!(tampered.services.get(&AiServiceId::Claude), Some(&false));
        assert_eq!(tampered.services.get(&AiServiceId::Cursor), Some(&true));
        assert_eq!(tampered.services.get(&AiServiceId::Gemini), Some(&true));
        assert_eq!(tampered.services.get(&AiServiceId::ChatGpt), Some(&true));
        assert_eq!(tampered.services.get(&AiServiceId::Grok), Some(&false));
        assert_eq!(tampered.pinned_node_id.as_deref(), Some("us-la-1"));
        assert_eq!(tampered.pinned_egress_ip, None);
        assert!(!protected_domains(&tampered).iter().any(|d| d == "claude.ai" || d == "anthropic.com"));
    }

    #[test]
    fn line_type_and_state_serialize_as_snake_case() {
        assert_eq!(LineType::default(), LineType::Unknown);
        assert_eq!(serde_json::to_string(&LineType::Residential).unwrap(), "\"residential\"");
        assert_eq!(serde_json::to_string(&LineType::Datacenter).unwrap(), "\"datacenter\"");
        assert_eq!(serde_json::to_string(&LineType::Unknown).unwrap(), "\"unknown\"");

        assert_eq!(serde_json::to_string(&AiGuardState::Off).unwrap(), "\"off\"");
        assert_eq!(serde_json::to_string(&AiGuardState::Checking).unwrap(), "\"checking\"");
        assert_eq!(serde_json::to_string(&AiGuardState::Protected).unwrap(), "\"protected\"");
        assert_eq!(serde_json::to_string(&AiGuardState::LineDropped).unwrap(), "\"line_dropped\"");
        assert_eq!(
            serde_json::to_string(&AiGuardState::DisconnectedBlocked).unwrap(),
            "\"disconnected_blocked\""
        );
        assert_eq!(serde_json::to_string(&AiGuardState::ConflictBlocked).unwrap(), "\"conflict_blocked\"");
        assert_eq!(serde_json::to_string(&AiGuardState::IpChanged).unwrap(), "\"ip_changed\"");

        assert_eq!(serde_json::to_string(&AiServiceId::ChatGpt).unwrap(), "\"chat_gpt\"");
    }

    #[test]
    fn protected_domains_cover_ai_services_and_exclude_generic_google_domains() {
        let gemini = service_domains(AiServiceId::Gemini);
        for expected in [
            "gemini.google.com",
            "generativelanguage.googleapis.com",
            "aistudio.google.com",
            "ai.google.dev",
            "alkalimakersuite-pa.clients6.google.com",
        ] {
            assert!(gemini.iter().any(|d| d == expected), "missing Gemini domain {expected}: {gemini:?}");
        }
        for forbidden in ["accounts.google.com", "google.com", "googleapis.com", "gstatic.com", "mail.google.com"] {
            assert!(
                !gemini.iter().any(|d| d == forbidden),
                "generic Google domain {forbidden} must not be in Gemini protected domains"
            );
        }

        let chatgpt = service_domains(AiServiceId::ChatGpt);
        for expected in ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com", "chat.openai.com"] {
            assert!(chatgpt.iter().any(|d| d == expected), "missing ChatGPT domain {expected}: {chatgpt:?}");
        }

        let cursor = service_domains(AiServiceId::Cursor);
        for expected in ["cursor.sh", "cursor.com", "api2.cursor.sh"] {
            assert!(cursor.iter().any(|d| d == expected), "missing Cursor domain {expected}: {cursor:?}");
        }

        let grok = service_domains(AiServiceId::Grok);
        for expected in ["grok.com", "x.ai", "api.x.ai"] {
            assert!(grok.iter().any(|d| d == expected), "missing Grok domain {expected}: {grok:?}");
        }

        let claude = service_domains(AiServiceId::Claude);
        for expected in ["claude.ai", "anthropic.com"] {
            assert!(claude.iter().any(|d| d == expected), "missing Claude domain {expected}: {claude:?}");
        }
    }

    #[test]
    fn telemetry_extraction_excludes_mixed_purpose_and_non_confirmed_domains() {
        let mixed_or_infra = [
            "statsig.anthropic.com",
            "ab.chatgpt.com",
            "statsig.com",
            "statsigapi.net",
            "featuregates.org",
            "launchdarkly.com",
            "intercom.io",
            "intercomcdn.com",
            "challenges.cloudflare.com",
            "accounts.google.com",
        ];

        for &svc in AiServiceId::all() {
            let tel = telemetry_domains(svc);
            assert!(!tel.is_empty(), "service {svc:?} should have confirmed non-mixed telemetry domains");
            for domain in &tel {
                let info = intel::classify(domain);
                assert!(
                    matches!(info.purpose, Purpose::Telemetry | Purpose::ErrorReporting),
                    "{domain} must be Telemetry or ErrorReporting"
                );
                assert_eq!(info.confidence, Confidence::Confirmed, "{domain} must be Confirmed");
                assert!(!info.mixed_use, "{domain} must not be mixed_use");
                assert_eq!(domain, &domain.to_ascii_lowercase());
            }
            for forbidden in mixed_or_infra {
                assert!(
                    !tel.iter().any(|d| d == forbidden),
                    "mixed/non-telemetry domain {forbidden} leaked into {svc:?}: {tel:?}"
                );
            }
        }
    }

    #[test]
    fn config_domain_helpers_respect_enabled_and_block_telemetry_flags() {
        let mut cfg = AiGuardConfig::default();
        assert!(protected_domains(&cfg).is_empty());
        assert!(blocked_telemetry_domains(&cfg).is_empty());
        assert!(nrpt_block_domains(&cfg).is_empty());

        cfg.enabled = true;
        let prot = protected_domains(&cfg);
        let tel = blocked_telemetry_domains(&cfg);
        let nrpt = nrpt_block_domains(&cfg);

        assert!(prot.contains(&"gemini.google.com".to_string()));
        assert!(prot.contains(&"chatgpt.com".to_string()));
        assert!(!prot.contains(&"claude.ai".to_string()));
        assert!(!prot.contains(&"cursor.sh".to_string()));
        assert!(!prot.contains(&"grok.com".to_string()));

        assert!(tel.contains(&"google-analytics.com".to_string()));
        assert!(tel.contains(&"browser-intake-datadoghq.com".to_string()));
        assert!(!tel.contains(&"ab.chatgpt.com".to_string()));

        for d in prot.iter().chain(tel.iter()) {
            assert!(nrpt.contains(d), "nrpt_block_domains missing {d}");
        }
        // Deduplicated and normalized
        let unique: BTreeSet<_> = nrpt.iter().collect();
        assert_eq!(unique.len(), nrpt.len());

        cfg.block_telemetry = false;
        assert!(blocked_telemetry_domains(&cfg).is_empty());
        assert_eq!(nrpt_block_domains(&cfg), prot);
    }

    #[test]
    fn corp_vpn_cidr_conflict_detects_egress_and_non_shared_ai_ips_but_skips_shared_cdns() {
        let excluded = vec!["198.51.100.0/24".to_string(), "104.16.0.0/13".to_string(), "10.50.0.0/16".to_string()];

        // 1. Pinned egress IP inside excluded CIDR -> conflict
        let conflict = check_corp_vpn_cidr_conflict(Some("198.51.100.42"), &[], &excluded);
        assert!(conflict.is_some());
        assert!(conflict.unwrap().contains("198.51.100.42"));

        // 2. Non-shared AI IP inside excluded CIDR -> conflict
        let ai_dedicated: IpAddr = "198.51.100.88".parse().unwrap();
        let conflict = check_corp_vpn_cidr_conflict(Some("203.0.113.5"), &[ai_dedicated], &excluded);
        assert!(conflict.is_some());
        assert!(conflict.unwrap().contains("198.51.100.88"));

        // 3. Shared CDN IP (Cloudflare 104.18.32.7) inside excluded CIDR -> NOT flagged
        let cf_ip: IpAddr = "104.18.32.7".parse().unwrap();
        assert!(is_shared_cdn_ip(cf_ip));
        assert_eq!(check_corp_vpn_cidr_conflict(Some("203.0.113.5"), &[cf_ip], &excluded), None);

        // 4. Shared CDN IP (Fastly 151.101.1.69) -> NOT flagged
        let fastly_ip: IpAddr = "151.101.1.69".parse().unwrap();
        assert!(is_shared_cdn_ip(fastly_ip));
        assert_eq!(
            check_corp_vpn_cidr_conflict(Some("203.0.113.5"), &[fastly_ip], &["151.101.0.0/16".into()]),
            None
        );

        // 5. No overlap -> None
        let other_ai: IpAddr = "203.0.113.99".parse().unwrap();
        assert_eq!(check_corp_vpn_cidr_conflict(Some("203.0.113.5"), &[other_ai], &excluded), None);
    }
}

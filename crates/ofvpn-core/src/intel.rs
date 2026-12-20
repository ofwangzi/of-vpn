//! 内置静态流量情报引擎：用于隔离笼连接归因、用途分类、可信度标注与未知连接发现。
//!
//! 设计边界：
//! * 纯本地只读知识库，不发起任何外部网络请求，也不引入未签名的情报热更新通道。
//! * 严格区分「核心业务」「可选遥测」「错误报告」「共享基础设施」与「未知连接」，
//!   对共享 CDN、云存储与安全校验显式标注 `mixed_use` / 依据码，绝不将未知或共享服务武断标成遥测。
//! * 官方隐私指引仅作只读参考与环境变量说明，绝不读取或修改外部应用的本地配置文件。

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// 内置情报规则的最近核验日期（YYYY-MM）。
pub const INTEL_VERIFIED_AT: &str = "2026-12";

/// 连接用途分类。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Purpose {
    /// 目标 AI 或应用的核心业务、模型推理与官方登录鉴权。
    Core,
    /// 已知可选遥测、产品分析或特性开关（Feature Flag）上报。
    Telemetry,
    /// 崩溃日志与错误报告平台。
    ErrorReporting,
    /// 共享 CDN、云存储、安全人机校验、支付或通用身份认证基础设施。
    Infrastructure,
    /// 未归档或无法根据主机名判断用途的连接（未知连接发现）。
    #[default]
    Unknown,
}

/// 分类判断的可信度级别。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Confidence {
    /// 官方服务域或专职遥测/报错服务商，归属明确。
    Confirmed,
    /// 常见共享基础设施或复合子域模式，可能同时承载正常业务与统计。
    Likely,
    /// 缺少足够证据，无法可靠判断用途。
    #[default]
    Unknown,
}

/// 针对单个目标主机（域名或 IP）的结构化流量情报结果。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficIntel {
    /// 归属服务商名称；未知时为空字符串。
    pub vendor: String,
    /// 推断的连接用途。
    pub purpose: Purpose,
    /// 判断可信度。
    pub confidence: Confidence,
    /// 是否属于混合用途（正常业务与统计/第三方能力共用同一域名或基础设施）。
    pub mixed_use: bool,
    /// 结构化判断依据码（由前端 i18n 渲染，避免后端硬编码本地化文案）。
    pub basis_code: String,
    /// 内置情报条目的最近核验日期；未知时为空字符串。
    pub verified_at: String,
}

/// 只读官方隐私/遥测设置参考项（供 UI 展示，不代改外部文件）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivacyGuideItem {
    /// 稳定标识码。
    pub id: String,
    /// 官方环境变量或设置入口名（如 `DISABLE_TELEMETRY=1`）。
    pub setting: String,
    /// 对应覆盖的用途。
    pub purpose: Purpose,
    /// 说明文案码。
    pub desc_code: String,
    /// 可能影响的副作用说明码（如更新检查、体验反馈等）。
    pub impact_code: String,
    /// 若为 CLI 环境变量，给出可直接粘贴的示例片段；否则为 `None`。
    pub env_snippet: Option<String>,
}

struct Rule {
    domain: &'static str,
    vendor: &'static str,
    purpose: Purpose,
    confidence: Confidence,
    mixed_use: bool,
    basis_code: &'static str,
}

/// 内置域名情报规则表。
///
/// 匹配顺序敏感：更具体的子域规则必须排在对应父域规则之前。
const RULES: &[Rule] = &[
    // ── 具体子域覆盖（优先级最高） ──
    Rule {
        domain: "statsig.anthropic.com",
        vendor: "Anthropic / Statsig",
        purpose: Purpose::Telemetry,
        confidence: Confidence::Confirmed,
        mixed_use: true,
        basis_code: "officialTelemetryEndpoint",
    },
    Rule {
        domain: "ab.chatgpt.com",
        vendor: "OpenAI",
        purpose: Purpose::Telemetry,
        confidence: Confidence::Likely,
        mixed_use: true,
        basis_code: "experimentAndFeatureFlags",
    },
    Rule {
        domain: "challenges.cloudflare.com",
        vendor: "Cloudflare",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "securityChallenge",
    },
    Rule {
        domain: "cloudflareinsights.com",
        vendor: "Cloudflare",
        purpose: Purpose::Telemetry,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "knownTelemetryVendor",
    },
    Rule {
        domain: "storage.googleapis.com",
        vendor: "Google Cloud",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Likely,
        mixed_use: true,
        basis_code: "sharedInfrastructure",
    },
    Rule {
        domain: "generativelanguage.googleapis.com",
        vendor: "Google AI",
        purpose: Purpose::Core,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "officialAiService",
    },
    Rule {
        domain: "gemini.google.com",
        vendor: "Google AI",
        purpose: Purpose::Core,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "officialAiService",
    },
    Rule {
        domain: "aistudio.google.com",
        vendor: "Google AI",
        purpose: Purpose::Core,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "officialAiService",
    },
    Rule {
        domain: "bard.google.com",
        vendor: "Google AI",
        purpose: Purpose::Core,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "officialAiService",
    },
    Rule {
        domain: "ai.google.dev",
        vendor: "Google AI",
        purpose: Purpose::Core,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "officialAiService",
    },
    Rule {
        domain: "googleusercontent.com",
        vendor: "Google",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Likely,
        mixed_use: true,
        basis_code: "sharedInfrastructure",
    },
    Rule {
        domain: "marketplace.visualstudio.com",
        vendor: "Microsoft",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "codeAndUpdates",
    },
    Rule {
        domain: "open-vsx.org",
        vendor: "Eclipse Open VSX",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "codeAndUpdates",
    },
    // ── AI 平台核心业务与身份认证 ──
    Rule {
        domain: "anthropic.com",
        vendor: "Anthropic",
        purpose: Purpose::Core,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "officialAiService",
    },
    Rule {
        domain: "claude.ai",
        vendor: "Anthropic",
        purpose: Purpose::Core,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "officialAiService",
    },
    Rule {
        domain: "claude.com",
        vendor: "Anthropic",
        purpose: Purpose::Core,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "officialAiService",
    },
    Rule {
        domain: "clau.de",
        vendor: "Anthropic",
        purpose: Purpose::Core,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "officialAiService",
    },
    Rule {
        domain: "claudeusercontent.com",
        vendor: "Anthropic",
        purpose: Purpose::Core,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "officialAiService",
    },
    Rule {
        domain: "openai.com",
        vendor: "OpenAI",
        purpose: Purpose::Core,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "officialAiService",
    },
    Rule {
        domain: "chatgpt.com",
        vendor: "OpenAI",
        purpose: Purpose::Core,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "officialAiService",
    },
    Rule {
        domain: "oaiusercontent.com",
        vendor: "OpenAI",
        purpose: Purpose::Core,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "officialAiService",
    },
    Rule {
        domain: "oaistatic.com",
        vendor: "OpenAI",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "staticAssetsCdn",
    },
    Rule {
        domain: "arkoselabs.com",
        vendor: "Arkose Labs",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "securityChallenge",
    },
    Rule {
        domain: "funcaptcha.com",
        vendor: "Arkose Labs",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "securityChallenge",
    },
    Rule {
        domain: "cursor.com",
        vendor: "Cursor",
        purpose: Purpose::Core,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "officialAiService",
    },
    Rule {
        domain: "cursor.sh",
        vendor: "Cursor",
        purpose: Purpose::Core,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "officialAiService",
    },
    Rule {
        domain: "cursor-cdn.com",
        vendor: "Cursor",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "staticAssetsCdn",
    },
    Rule {
        domain: "x.ai",
        vendor: "xAI",
        purpose: Purpose::Core,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "officialAiService",
    },
    Rule {
        domain: "grok.com",
        vendor: "xAI",
        purpose: Purpose::Core,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "officialAiService",
    },
    Rule {
        domain: "twimg.com",
        vendor: "X / xAI",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Likely,
        mixed_use: true,
        basis_code: "staticAssetsCdn",
    },
    // ── 已知可选遥测 / 统计分析 / 特性开关 ──
    Rule {
        domain: "datadoghq.com",
        vendor: "Datadog",
        purpose: Purpose::Telemetry,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "knownTelemetryVendor",
    },
    Rule {
        domain: "datadoghq.eu",
        vendor: "Datadog",
        purpose: Purpose::Telemetry,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "knownTelemetryVendor",
    },
    Rule {
        domain: "browser-intake-datadoghq.com",
        vendor: "Datadog",
        purpose: Purpose::Telemetry,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "knownTelemetryVendor",
    },
    Rule {
        domain: "ddog-gov.com",
        vendor: "Datadog",
        purpose: Purpose::Telemetry,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "knownTelemetryVendor",
    },
    Rule {
        domain: "statsig.com",
        vendor: "Statsig",
        purpose: Purpose::Telemetry,
        confidence: Confidence::Confirmed,
        mixed_use: true,
        basis_code: "experimentAndFeatureFlags",
    },
    Rule {
        domain: "statsigapi.net",
        vendor: "Statsig",
        purpose: Purpose::Telemetry,
        confidence: Confidence::Confirmed,
        mixed_use: true,
        basis_code: "experimentAndFeatureFlags",
    },
    Rule {
        domain: "featuregates.org",
        vendor: "Statsig",
        purpose: Purpose::Telemetry,
        confidence: Confidence::Confirmed,
        mixed_use: true,
        basis_code: "experimentAndFeatureFlags",
    },
    Rule {
        domain: "segment.io",
        vendor: "Segment",
        purpose: Purpose::Telemetry,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "knownTelemetryVendor",
    },
    Rule {
        domain: "segment.com",
        vendor: "Segment",
        purpose: Purpose::Telemetry,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "knownTelemetryVendor",
    },
    Rule {
        domain: "segmentapis.com",
        vendor: "Segment",
        purpose: Purpose::Telemetry,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "knownTelemetryVendor",
    },
    Rule {
        domain: "posthog.com",
        vendor: "PostHog",
        purpose: Purpose::Telemetry,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "knownTelemetryVendor",
    },
    Rule {
        domain: "launchdarkly.com",
        vendor: "LaunchDarkly",
        purpose: Purpose::Telemetry,
        confidence: Confidence::Confirmed,
        mixed_use: true,
        basis_code: "experimentAndFeatureFlags",
    },
    Rule {
        domain: "amplitude.com",
        vendor: "Amplitude",
        purpose: Purpose::Telemetry,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "knownTelemetryVendor",
    },
    Rule {
        domain: "mixpanel.com",
        vendor: "Mixpanel",
        purpose: Purpose::Telemetry,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "knownTelemetryVendor",
    },
    Rule {
        domain: "honeycomb.io",
        vendor: "Honeycomb",
        purpose: Purpose::Telemetry,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "knownTelemetryVendor",
    },
    Rule {
        domain: "google-analytics.com",
        vendor: "Google Analytics",
        purpose: Purpose::Telemetry,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "knownTelemetryVendor",
    },
    Rule {
        domain: "intercom.io",
        vendor: "Intercom",
        purpose: Purpose::Telemetry,
        confidence: Confidence::Likely,
        mixed_use: true,
        basis_code: "supportAndTelemetry",
    },
    Rule {
        domain: "intercomcdn.com",
        vendor: "Intercom",
        purpose: Purpose::Telemetry,
        confidence: Confidence::Likely,
        mixed_use: true,
        basis_code: "supportAndTelemetry",
    },
    // ── 错误与崩溃报告 ──
    Rule {
        domain: "sentry.io",
        vendor: "Sentry",
        purpose: Purpose::ErrorReporting,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "knownErrorReporting",
    },
    Rule {
        domain: "bugsnag.com",
        vendor: "Bugsnag",
        purpose: Purpose::ErrorReporting,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "knownErrorReporting",
    },
    Rule {
        domain: "rollbar.com",
        vendor: "Rollbar",
        purpose: Purpose::ErrorReporting,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "knownErrorReporting",
    },
    // ── 共享基础设施 / 认证 / 支付 / CDN / 文件服务 ──
    Rule {
        domain: "cloudflare.com",
        vendor: "Cloudflare",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Likely,
        mixed_use: true,
        basis_code: "sharedInfrastructure",
    },
    Rule {
        domain: "r2.cloudflarestorage.com",
        vendor: "Cloudflare R2",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Likely,
        mixed_use: true,
        basis_code: "sharedInfrastructure",
    },
    Rule {
        domain: "amazonaws.com",
        vendor: "AWS",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Likely,
        mixed_use: true,
        basis_code: "sharedInfrastructure",
    },
    Rule {
        domain: "cloudfront.net",
        vendor: "AWS CloudFront",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Likely,
        mixed_use: true,
        basis_code: "staticAssetsCdn",
    },
    Rule {
        domain: "fastly.net",
        vendor: "Fastly",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Likely,
        mixed_use: true,
        basis_code: "staticAssetsCdn",
    },
    Rule {
        domain: "fastlylb.net",
        vendor: "Fastly",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Likely,
        mixed_use: true,
        basis_code: "staticAssetsCdn",
    },
    Rule {
        domain: "gstatic.com",
        vendor: "Google",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Likely,
        mixed_use: true,
        basis_code: "staticAssetsCdn",
    },
    Rule {
        domain: "googleapis.com",
        vendor: "Google",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Likely,
        mixed_use: true,
        basis_code: "sharedInfrastructure",
    },
    Rule {
        domain: "accounts.google.com",
        vendor: "Google",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "identityProvider",
    },
    Rule {
        domain: "auth0.com",
        vendor: "Auth0",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "identityProvider",
    },
    Rule {
        domain: "workos.com",
        vendor: "WorkOS",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "identityProvider",
    },
    Rule {
        domain: "clerk.com",
        vendor: "Clerk",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "identityProvider",
    },
    Rule {
        domain: "clerk.accounts.dev",
        vendor: "Clerk",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "identityProvider",
    },
    Rule {
        domain: "stytch.com",
        vendor: "Stytch",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "identityProvider",
    },
    Rule {
        domain: "stripe.com",
        vendor: "Stripe",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "billingAndPayment",
    },
    Rule {
        domain: "stripe.network",
        vendor: "Stripe",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Confirmed,
        mixed_use: false,
        basis_code: "billingAndPayment",
    },
    Rule {
        domain: "github.com",
        vendor: "GitHub",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Likely,
        mixed_use: true,
        basis_code: "codeAndUpdates",
    },
    Rule {
        domain: "githubusercontent.com",
        vendor: "GitHub",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Likely,
        mixed_use: true,
        basis_code: "codeAndUpdates",
    },
    Rule {
        domain: "npmjs.org",
        vendor: "npm",
        purpose: Purpose::Infrastructure,
        confidence: Confidence::Likely,
        mixed_use: true,
        basis_code: "codeAndUpdates",
    },
];

/// 规范化连接目标主机：去空白、剥端口与 IPv6 方括号、去末尾点并转小写。
pub fn normalize_host(raw: &str) -> String {
    let mut s = raw.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((ip, _)) = rest.split_once(']') {
            s = ip;
        }
    } else if s.matches(':').count() == 1 {
        if let Some((host, port)) = s.rsplit_once(':') {
            if port.chars().all(|c| c.is_ascii_digit()) {
                s = host;
            }
        }
    }
    s.trim_end_matches('.').to_ascii_lowercase()
}

fn domain_matches(host: &str, suffix: &str) -> bool {
    if host == suffix {
        return true;
    }
    host.len() > suffix.len()
        && host.ends_with(suffix)
        && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
}

/// 对目标主机做本地只读流量情报分类。
pub fn classify(raw_host: &str) -> TrafficIntel {
    let host = normalize_host(raw_host);
    if host.is_empty() {
        return TrafficIntel {
            vendor: String::new(),
            purpose: Purpose::Unknown,
            confidence: Confidence::Unknown,
            mixed_use: false,
            basis_code: "unclassifiedHost".into(),
            verified_at: String::new(),
        };
    }
    if host.parse::<IpAddr>().is_ok() {
        return TrafficIntel {
            vendor: String::new(),
            purpose: Purpose::Unknown,
            confidence: Confidence::Unknown,
            mixed_use: false,
            basis_code: "ipLiteral".into(),
            verified_at: String::new(),
        };
    }
    for rule in RULES {
        if domain_matches(&host, rule.domain) {
            return TrafficIntel {
                vendor: rule.vendor.into(),
                purpose: rule.purpose,
                confidence: rule.confidence,
                mixed_use: rule.mixed_use,
                basis_code: rule.basis_code.into(),
                verified_at: INTEL_VERIFIED_AT.into(),
            };
        }
    }
    TrafficIntel {
        vendor: String::new(),
        purpose: Purpose::Unknown,
        confidence: Confidence::Unknown,
        mixed_use: false,
        basis_code: "unclassifiedHost".into(),
        verified_at: String::new(),
    }
}

/// 从 Clash API 连接的 `chains` 数组中识别该连接归属的隔离笼 ID。
///
/// `chains` 中通常包含 `cage-out-<id>`（或 `cage-in-<id>`）；仅当提取出的 ID 合法时返回。
pub fn cage_from_chains(chains: &[String]) -> Option<String> {
    for tag in chains {
        if let Some(id) = tag.strip_prefix(crate::cage::OUT_PREFIX) {
            if crate::cage::valid_id(id) {
                return Some(id.to_owned());
            }
        }
        if let Some(id) = tag.strip_prefix(crate::cage::IN_PREFIX) {
            if crate::cage::valid_id(id) {
                return Some(id.to_owned());
            }
        }
    }
    None
}

/// 返回指定预设的官方隐私与遥测参考项（仅只读展示，绝不代改外部配置）。
pub fn preset_privacy_guide(preset: Option<&str>) -> Vec<PrivacyGuideItem> {
    match preset.unwrap_or("custom") {
        "claude" => vec![
            PrivacyGuideItem {
                id: "claude-disable-telemetry".into(),
                setting: "DISABLE_TELEMETRY=1".into(),
                purpose: Purpose::Telemetry,
                desc_code: "privacy.claude.telemetryDesc".into(),
                impact_code: "privacy.claude.telemetryImpact".into(),
                env_snippet: Some("$env:DISABLE_TELEMETRY='1'".into()),
            },
            PrivacyGuideItem {
                id: "claude-disable-error-reporting".into(),
                setting: "DISABLE_ERROR_REPORTING=1".into(),
                purpose: Purpose::ErrorReporting,
                desc_code: "privacy.claude.errorDesc".into(),
                impact_code: "privacy.claude.errorImpact".into(),
                env_snippet: Some("$env:DISABLE_ERROR_REPORTING='1'".into()),
            },
            PrivacyGuideItem {
                id: "claude-disable-nonessential".into(),
                setting: "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1".into(),
                purpose: Purpose::Telemetry,
                desc_code: "privacy.claude.nonessentialDesc".into(),
                impact_code: "privacy.claude.nonessentialImpact".into(),
                env_snippet: Some("$env:CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC='1'".into()),
            },
            PrivacyGuideItem {
                id: "claude-web-privacy".into(),
                setting: "claude.ai → Settings → Privacy".into(),
                purpose: Purpose::Core,
                desc_code: "privacy.claude.webDesc".into(),
                impact_code: "privacy.claude.webImpact".into(),
                env_snippet: None,
            },
        ],
        "openai" => vec![
            PrivacyGuideItem {
                id: "openai-data-controls".into(),
                setting: "chatgpt.com → Settings → Data Controls".into(),
                purpose: Purpose::Core,
                desc_code: "privacy.openai.dataControlsDesc".into(),
                impact_code: "privacy.openai.dataControlsImpact".into(),
                env_snippet: None,
            },
            PrivacyGuideItem {
                id: "codex-otel".into(),
                setting: "Codex CLI → ~/.codex/config.toml [analytics]".into(),
                purpose: Purpose::Telemetry,
                desc_code: "privacy.openai.codexDesc".into(),
                impact_code: "privacy.openai.codexImpact".into(),
                env_snippet: None,
            },
        ],
        "gemini" => vec![
            PrivacyGuideItem {
                id: "gemini-apps-activity".into(),
                setting: "myactivity.google.com → Gemini Apps Activity".into(),
                purpose: Purpose::Core,
                desc_code: "privacy.gemini.activityDesc".into(),
                impact_code: "privacy.gemini.activityImpact".into(),
                env_snippet: None,
            },
            PrivacyGuideItem {
                id: "gemini-cli-telemetry".into(),
                setting: "GEMINI_TELEMETRY_ENABLED=false".into(),
                purpose: Purpose::Telemetry,
                desc_code: "privacy.gemini.cliDesc".into(),
                impact_code: "privacy.gemini.cliImpact".into(),
                env_snippet: Some("$env:GEMINI_TELEMETRY_ENABLED='false'".into()),
            },
        ],
        "cursor" => vec![PrivacyGuideItem {
            id: "cursor-privacy-mode".into(),
            setting: "Cursor → Settings → Privacy Mode".into(),
            purpose: Purpose::Core,
            desc_code: "privacy.cursor.privacyModeDesc".into(),
            impact_code: "privacy.cursor.privacyModeImpact".into(),
            env_snippet: None,
        }],
        "grok" => vec![PrivacyGuideItem {
            id: "grok-data-controls".into(),
            setting: "grok.com → Settings → Data Controls".into(),
            purpose: Purpose::Core,
            desc_code: "privacy.grok.dataControlsDesc".into(),
            impact_code: "privacy.grok.dataControlsImpact".into(),
            env_snippet: None,
        }],
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_ai_core_telemetry_error_infra_and_unknown_accurately() {
        let core = classify("api.anthropic.com");
        assert_eq!(core.vendor, "Anthropic");
        assert_eq!(core.purpose, Purpose::Core);
        assert_eq!(core.confidence, Confidence::Confirmed);
        assert!(!core.mixed_use);

        // 更具体的子域必须优先于父域 anthropic.com
        let statsig = classify("statsig.anthropic.com");
        assert_eq!(statsig.purpose, Purpose::Telemetry);
        assert_eq!(statsig.confidence, Confidence::Confirmed);
        assert!(statsig.mixed_use);

        let sentry = classify("o12345.ingest.us.sentry.io:443");
        assert_eq!(sentry.vendor, "Sentry");
        assert_eq!(sentry.purpose, Purpose::ErrorReporting);
        assert_eq!(sentry.confidence, Confidence::Confirmed);

        // Cloudflare 人机校验不得被误标为遥测
        let challenge = classify("challenges.cloudflare.com.");
        assert_eq!(challenge.purpose, Purpose::Infrastructure);
        assert_eq!(challenge.basis_code, "securityChallenge");

        let cf_insights = classify("static.cloudflareinsights.com");
        assert_eq!(cf_insights.purpose, Purpose::Telemetry);

        // 严格标签边界：相似前缀绝不误命中
        let spoof = classify("evil-anthropic.com");
        assert_eq!(spoof.purpose, Purpose::Unknown);
        assert_eq!(spoof.confidence, Confidence::Unknown);
        assert_eq!(spoof.basis_code, "unclassifiedHost");

        // 纯 IP 字面量必须诚实标为未知（ipLiteral）
        let ip = classify("[2001:db8::1]:443");
        assert_eq!(ip.purpose, Purpose::Unknown);
        assert_eq!(ip.basis_code, "ipLiteral");
        assert!(ip.verified_at.is_empty());

        // 五大 AI 平台常见资源、扩展市场与人机校验域名覆盖核验
        assert_eq!(classify("www.claudeusercontent.com").purpose, Purpose::Core);
        assert_eq!(classify("bard.google.com").purpose, Purpose::Core);
        let arkose = classify("tcr9i.chat.openai.com.arkoselabs.com");
        assert_eq!(arkose.purpose, Purpose::Infrastructure);
        assert_eq!(arkose.basis_code, "securityChallenge");
        assert_eq!(classify("cdn.funcaptcha.com").basis_code, "securityChallenge");
        let guc = classify("lh3.googleusercontent.com");
        assert_eq!(guc.purpose, Purpose::Infrastructure);
        assert!(guc.mixed_use);
        assert_eq!(classify("marketplace.visualstudio.com").basis_code, "codeAndUpdates");
        assert_eq!(classify("open-vsx.org").basis_code, "codeAndUpdates");
        assert_eq!(classify("abs.twimg.com").basis_code, "staticAssetsCdn");
    }

    #[test]
    fn extracts_only_valid_cage_ids_from_connection_chains() {
        assert_eq!(
            cage_from_chains(&["LosAngeles-REALITY".into(), "cage-out-claude".into()]),
            Some("claude".into())
        );
        assert_eq!(cage_from_chains(&["cage-in-codex-2".into()]), Some("codex-2".into()));
        assert_eq!(cage_from_chains(&["cage-probe".into(), "direct".into()]), None);
        assert_eq!(cage_from_chains(&["cage-out-Invalid_ID".into()]), None);
        assert_eq!(cage_from_chains(&["proxy".into(), "auto".into()]), None);
    }

    #[test]
    fn privacy_guides_exist_for_builtin_presets_and_empty_for_custom() {
        assert!(!preset_privacy_guide(Some("claude")).is_empty());
        assert!(!preset_privacy_guide(Some("openai")).is_empty());
        assert!(!preset_privacy_guide(Some("gemini")).is_empty());
        assert!(!preset_privacy_guide(Some("cursor")).is_empty());
        assert!(!preset_privacy_guide(Some("grok")).is_empty());
        assert!(preset_privacy_guide(Some("custom")).is_empty());
        assert!(preset_privacy_guide(None).is_empty());
    }
}

//! 点击后测量出口和公开端点，不根据地理位置推断账号或平台资格。
use crate::cage::{Cage, CageMode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// 常见云厂商与数据中心关键字（小写匹配，用于启发式区分机房 IP 与常规 ISP）。
const HOSTING_KEYWORDS: &[&str] = &[
    "amazon",
    "aws",
    "google cloud",
    "microsoft azure",
    "digitalocean",
    "vultr",
    "choopa",
    "linode",
    "akamai connected cloud",
    "hetzner",
    "ovh",
    "oracle",
    "alibaba",
    "aliyun",
    "tencent",
    "huawei cloud",
    "datacamp",
    "m247",
    "leaseweb",
    "contabo",
    "racknerd",
    "bandwagon",
    "it7",
    "dmit",
    "cloudflare",
    "hosting",
    "datacenter",
    "data center",
    "server",
    "vps",
    "cloud ",
];

/// 出口 IP 地理与运营商画像。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExitProfile {
    pub ip: String,
    pub country_code: String,
    pub country_name: String,
    pub city: String,
    pub timezone: String,
    pub asn: String,
    pub org: String,
    /// 仅区分云服务商关键词命中和未知。
    pub ip_type: String,
    /// 本次查询命中的公开数据源（如 `ipwho.is` / `ipinfo.io` / `cloudflare-trace`）。
    pub source: String,
}

/// 单个 AI 平台可达性与反滥用拦截探针结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformProbe {
    pub id: String,
    pub name: String,
    pub url: String,
    /// `"ok"` | `"challenge"` | `"blocked"` | `"error"`
    pub status: String,
    pub http_status: Option<u16>,
    pub latency_ms: Option<u32>,
    /// 前端 i18n 文案码（`envCheck.platform.*`）。
    pub detail_code: String,
}

/// 单项环境健康诊断项。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvCheckItem {
    pub id: String,
    /// `"ok"` | `"warn"` | `"bad"` | `"unknown"`
    pub status: String,
    pub detail_code: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
}

/// 当前出口与公开站点的 HTTP 检查结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvCheckReport {
    /// `"main"` 或具体隔离环境 ID。
    pub target: String,
    pub checked_at: u64,
    /// `"good"` | `"warn"` | `"risk"`
    pub overall: String,
    /// HTTP 2xx/3xx 响应比例，不用于计算网络或账号安全分。
    #[serde(rename = "httpCoverage")]
    pub score: u8,
    pub exit: Option<ExitProfile>,
    pub platforms: Vec<PlatformProbe>,
    pub items: Vec<EnvCheckItem>,
}

/// 本机扫描到的可保护桌面 Agent / AI IDE / 浏览器信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedDesktopApp {
    pub id: String,
    pub name: String,
    pub preset: String,
    pub recommended_mode: CageMode,
    pub path: String,
}

/// 待探测的 5 大 AI 平台只读端点（仅发轻量化 GET/HEAD，不携带任何用户凭据）。
pub const AI_PROBE_TARGETS: &[(&str, &str, &str)] = &[
    ("claude", "Claude", "https://claude.ai/"),
    ("openai", "OpenAI / ChatGPT", "https://chatgpt.com/"),
    ("gemini", "Google Gemini", "https://generativelanguage.googleapis.com/"),
    ("cursor", "Cursor", "https://api2.cursor.sh/"),
    ("grok", "xAI / Grok", "https://grok.com/"),
];

/// 按 ASN 组织名启发式判断出口 IP 是否属于常见机房/云主机。
pub fn classify_ip_type(org: &str) -> &'static str {
    let lower = org.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return "unknown";
    }
    if HOSTING_KEYWORDS.iter().any(|k| lower.contains(k)) {
        "hosting"
    } else {
        "unknown"
    }
}

/// 解析 `https://ipwho.is/` 免密钥公开 JSON 响应。
pub fn parse_ipwho(raw: &str) -> Option<ExitProfile> {
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    if v["success"] == false {
        return None;
    }
    let ip = v["ip"].as_str()?.trim();
    ip.parse::<IpAddr>().ok()?;
    let cc = v["country_code"].as_str().unwrap_or_default().trim().to_ascii_uppercase();
    let country = v["country"].as_str().unwrap_or_default().trim().to_string();
    let city = v["city"].as_str().unwrap_or_default().trim().to_string();
    let tz = v["timezone"]["id"].as_str().unwrap_or_default().trim().to_string();
    let asn = v["connection"]["asn"]
        .as_u64()
        .map(|n| format!("AS{n}"))
        .or_else(|| v["connection"]["asn"].as_str().map(str::to_string))
        .unwrap_or_default();
    let org = v["connection"]["org"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| v["connection"]["isp"].as_str())
        .unwrap_or_default()
        .trim()
        .to_string();
    Some(ExitProfile {
        ip: ip.to_string(),
        country_code: cc,
        country_name: country,
        city,
        timezone: tz,
        asn,
        ip_type: classify_ip_type(&org).to_string(),
        org,
        source: "ipwho.is".into(),
    })
}

/// 解析 `https://ipinfo.io/json` 免密钥公开 JSON 响应。
pub fn parse_ipinfo(raw: &str) -> Option<ExitProfile> {
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    let ip = v["ip"].as_str()?.trim();
    ip.parse::<IpAddr>().ok()?;
    let cc = v["country"].as_str().unwrap_or_default().trim().to_ascii_uppercase();
    let city = v["city"].as_str().unwrap_or_default().trim().to_string();
    let tz = v["timezone"].as_str().unwrap_or_default().trim().to_string();
    let raw_org = v["org"].as_str().unwrap_or_default().trim();
    let (asn, org) = match raw_org.split_once(' ') {
        Some((a, rest)) if a.starts_with("AS") => (a.to_string(), rest.trim().to_string()),
        _ => (String::new(), raw_org.to_string()),
    };
    Some(ExitProfile {
        ip: ip.to_string(),
        country_code: cc.clone(),
        country_name: cc,
        city,
        timezone: tz,
        asn,
        ip_type: classify_ip_type(&org).to_string(),
        org,
        source: "ipinfo.io".into(),
    })
}

/// 解析 `https://www.cloudflare.com/cdn-cgi/trace` 文本响应（作为最终兜底）。
pub fn parse_cf_trace(raw: &str) -> Option<ExitProfile> {
    let mut ip = String::new();
    let mut cc = String::new();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "ip" => ip = v.trim().to_string(),
                "loc" => cc = v.trim().to_ascii_uppercase(),
                _ => {}
            }
        }
    }
    ip.parse::<IpAddr>().ok()?;
    Some(ExitProfile {
        ip,
        country_code: cc.clone(),
        country_name: cc,
        city: String::new(),
        timezone: String::new(),
        asn: String::new(),
        org: String::new(),
        ip_type: "unknown".into(),
        source: "cloudflare-trace".into(),
    })
}

/// 判定单个 AI 平台 HTTP 探测结果。
pub fn classify_http_probe(
    status: Option<u16>,
    body_snippet: &str,
    cf_mitigated: bool,
) -> (&'static str, &'static str) {
    let lower = body_snippet.to_ascii_lowercase();
    let Some(code) = status else {
        return ("error", "envCheck.platform.unreachable");
    };
    if cf_mitigated
        || lower.contains("just a moment")
        || lower.contains("cf-challenge")
        || lower.contains("attention required")
    {
        return ("challenge", "envCheck.platform.challenge");
    }
    if lower.contains("unsupported_country")
        || lower.contains("not available in your country")
        || lower.contains("region is not supported")
    {
        return ("blocked", "envCheck.platform.regionBlocked");
    }
    match code {
        200..=399 | 401 | 404 | 405 => ("ok", "envCheck.platform.reachable"),
        403 => ("blocked", "envCheck.platform.forbidden"),
        429 => ("challenge", "envCheck.platform.rateLimited"),
        500..=599 => ("error", "envCheck.platform.serverError"),
        _ => ("error", "envCheck.platform.unreachable"),
    }
}

/// 综合评估上下文，由客户端组装后交给纯函数生成体检报告。
pub struct EvalContext<'a> {
    pub target: &'a str,
    pub checked_at: u64,
    pub exit: Option<ExitProfile>,
    pub platforms: Vec<PlatformProbe>,
    pub cage: Option<&'a Cage>,
    pub tun_active: bool,
    pub dns_hijack: bool,
    pub ipv6_blocked: bool,
    pub cage_open: bool,
}

/// score 只表示固定 HTTP 探针的成功比例，不能推断账户或网络安全。
pub fn evaluate_report(ctx: EvalContext<'_>) -> EnvCheckReport {
    let mut items = Vec::new();
    let mut item = |id: &str, status: &str, detail: &str| {
        items.push(EnvCheckItem {
            id: id.into(),
            status: status.into(),
            detail_code: format!("envCheck.item.{detail}"),
            params: BTreeMap::new(),
        })
    };
    let measured = ctx.exit.as_ref().and_then(|e| e.ip.parse::<std::net::IpAddr>().ok());
    let pin = ctx.cage.and_then(|c| c.pinned_ip);
    let mismatch = matches!((pin, measured), (Some(a),Some(b)) if a != b);
    let verified = measured.is_some() && ctx.cage.is_none_or(|c| c.enabled && ctx.cage_open && pin == measured);
    if mismatch {
        item("regionSupport", "bad", "ipMismatch");
    } else if verified {
        item("regionSupport", "ok", if pin.is_some() { "ipMatched" } else { "ipMeasured" });
    } else {
        item("regionSupport", "unknown", "exitUnavailable");
    }
    item(
        "ipPurity",
        "unknown",
        if ctx.exit.as_ref().is_some_and(|e| e.ip_type == "hosting") { "ipHosting" } else { "ipUnknown" },
    );
    item("dnsConsistency", "unknown", "dnsNotMeasured");
    item("ipv6Guard", "unknown", "ipv6NotMeasured");
    item("envAlignment", "unknown", "envNotMeasured");
    item("isolationGuard", "unknown", if ctx.tun_active { "guardNotMeasured" } else { "guardMainProxy" });
    let passed = AI_PROBE_TARGETS
        .iter()
        .filter(|(id, _, _)| {
            ctx.platforms.iter().any(|p| p.id == *id && p.status == "ok" && matches!(p.http_status, Some(200..=399)))
        })
        .count();
    let overall = if mismatch || ctx.platforms.iter().any(|p| p.status == "blocked") {
        "risk"
    } else if !verified
        || !ctx.tun_active
        || passed != AI_PROBE_TARGETS.len()
        || ctx.platforms.len() != AI_PROBE_TARGETS.len()
    {
        "warn"
    } else {
        "good"
    };
    EnvCheckReport {
        target: ctx.target.into(),
        checked_at: ctx.checked_at,
        overall: overall.into(),
        score: (100 * passed / AI_PROBE_TARGETS.len()) as u8,
        exit: ctx.exit,
        platforms: ctx.platforms,
        items,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipwho_ipinfo_and_cf_trace_accurately() {
        let ipwho = parse_ipwho(
            r#"{
                "success": true,
                "ip": "203.0.113.42",
                "country": "United States",
                "country_code": "US",
                "city": "Los Angeles",
                "connection": { "asn": 7922, "org": "Comcast Cable Communications", "isp": "Comcast" },
                "timezone": { "id": "America/Los_Angeles" }
            }"#,
        )
        .unwrap();
        assert_eq!(ipwho.country_code, "US");
        assert_eq!(ipwho.timezone, "America/Los_Angeles");
        assert_eq!(ipwho.asn, "AS7922");
        assert_eq!(ipwho.ip_type, "unknown");

        let ipinfo = parse_ipinfo(
            r#"{
                "ip": "198.51.100.7",
                "city": "Hong Kong",
                "country": "HK",
                "org": "AS16509 Amazon.com, Inc.",
                "timezone": "Asia/Hong_Kong"
            }"#,
        )
        .unwrap();
        assert_eq!(ipinfo.country_code, "HK");
        assert_eq!(ipinfo.ip_type, "hosting");

        let trace = parse_cf_trace("fl=123\nip=203.0.113.9\nloc=JP\n").unwrap();
        assert_eq!(trace.ip, "203.0.113.9");
        assert_eq!(trace.country_code, "JP");
        assert_eq!(trace.ip_type, "unknown");
    }

    #[test]
    fn all_probes_and_matching_pin_are_required_for_positive_result() {
        let mut cage = Cage {
            id: "test".into(),
            enabled: true,
            pinned_ip: Some("203.0.113.42".parse().unwrap()),
            ..Default::default()
        };
        let evaluate = |c: &Cage, tun_active: bool| {
            let platforms = AI_PROBE_TARGETS
                .iter()
                .map(|(id, name, url)| PlatformProbe {
                    id: (*id).into(),
                    name: (*name).into(),
                    url: (*url).into(),
                    status: "ok".into(),
                    http_status: Some(200),
                    latency_ms: None,
                    detail_code: String::new(),
                })
                .collect();
            evaluate_report(EvalContext {
                target: "cage:test",
                checked_at: 1,
                exit: parse_cf_trace("ip=203.0.113.42\nloc=US\n"),
                platforms,
                cage: Some(c),
                tun_active,
                dns_hijack: true,
                ipv6_blocked: true,
                cage_open: true,
            })
        };
        let report = evaluate(&cage, true);
        assert_eq!(report.overall, "good");
        assert!(report.items.iter().filter(|i| i.id != "regionSupport").all(|i| i.status == "unknown"));
        assert_eq!(evaluate(&cage, false).overall, "warn");
        cage.pinned_ip = Some("203.0.113.41".parse().unwrap());
        assert_eq!(evaluate(&cage, true).overall, "risk");
        cage.pinned_ip = None;
        assert_eq!(evaluate(&cage, true).overall, "warn");
    }

    #[test]
    fn classifies_http_probes_and_scores_clean_vs_risky_exits() {
        assert_eq!(classify_http_probe(Some(200), "<html>ok</html>", false).0, "ok");
        assert_eq!(classify_http_probe(Some(403), "Just a moment...", true).0, "challenge");
        assert_eq!(classify_http_probe(Some(403), "unsupported_country", false).0, "blocked");
        assert_eq!(classify_http_probe(None, "", false).0, "error");

        let cage = Cage { id: "claude".into(), enabled: true, align_env: true, process_bound: true, ..Cage::default() };
        let clean = evaluate_report(EvalContext {
            target: "claude",
            checked_at: 100,
            exit: Some(ExitProfile {
                ip: "203.0.113.42".into(),
                country_code: "US".into(),
                country_name: "United States".into(),
                city: "Los Angeles".into(),
                timezone: "America/Los_Angeles".into(),
                asn: "AS7922".into(),
                org: "Comcast".into(),
                ip_type: "unknown".into(),
                source: "ipwho.is".into(),
            }),
            platforms: vec![PlatformProbe {
                id: "claude".into(),
                name: "Claude".into(),
                url: "https://claude.ai/".into(),
                status: "ok".into(),
                http_status: Some(200),
                latency_ms: Some(120),
                detail_code: "envCheck.platform.reachable".into(),
            }],
            cage: Some(&cage),
            tun_active: true,
            dns_hijack: true,
            ipv6_blocked: true,
            cage_open: true,
        });
        assert_eq!(clean.overall, "warn");
        assert_eq!(clean.score, 20);

        let risky = evaluate_report(EvalContext {
            target: "claude",
            checked_at: 100,
            exit: Some(ExitProfile {
                ip: "198.51.100.7".into(),
                country_code: "HK".into(),
                country_name: "Hong Kong".into(),
                city: "Hong Kong".into(),
                timezone: "Asia/Hong_Kong".into(),
                asn: "AS16509".into(),
                org: "Amazon AWS".into(),
                ip_type: "hosting".into(),
                source: "ipinfo.io".into(),
            }),
            platforms: vec![PlatformProbe {
                id: "claude".into(),
                name: "Claude".into(),
                url: "https://claude.ai/".into(),
                status: "blocked".into(),
                http_status: Some(403),
                latency_ms: Some(90),
                detail_code: "envCheck.platform.regionBlocked".into(),
            }],
            cage: Some(&cage),
            tun_active: true,
            dns_hijack: true,
            ipv6_blocked: true,
            cage_open: true,
        });
        assert_eq!(risky.overall, "risk");
        assert!(risky.score < 50);
    }
}

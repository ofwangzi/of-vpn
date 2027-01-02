//! Clash / mihomo subscriptions supply nodes and named groups of those nodes.
//! Rules, DNS, scripts and providers never configure ofVPN's routing or network stack.

use crate::error::{Error, Result};
use crate::node::{Node, NodeKind, Tls, Transport, VlessSecurity};
use crate::rules::{
    normalize as normalize_rule, GroupKind, PolicyGroup, RuleAction, RuleKind, UserRule, MAX_GROUPS, MAX_GROUP_MEMBERS,
    MAX_GROUP_NAME, MAX_MEMBER_TAG, MAX_RULES,
};
use crate::subscription::{dedupe_names, pin_to_certificate_sha256, validate_uuid, ImportedRule, ParseReport};
use regex::Regex;
use serde_yaml::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

pub fn looks_like_clash(body: &str) -> bool {
    // A YAML mapping key can be quoted and separated from the colon by whitespace.
    // Keep this cheap for clipboard checks, including flow mappings and JSON.
    let proxies_key = |s: &str| {
        s.split_once(':').is_some_and(|(key, _)| matches!(key.trim(), "proxies" | "'proxies'" | "\"proxies\""))
    };
    // YAML comments and directives can precede the root flow mapping. The
    // document marker can also share a line with its opening brace.
    let mut doc = body.trim_start();
    loop {
        doc = match doc.strip_prefix("---").filter(|rest| rest.starts_with(char::is_whitespace)) {
            Some(rest) => rest.trim_start(),
            None if doc.starts_with(['#', '%']) => doc.split_once('\n').map_or("", |(_, rest)| rest.trim_start()),
            None => break,
        };
    }
    doc.lines().any(proxies_key) || doc.strip_prefix('{').is_some_and(|flow| flow.split(',').any(proxies_key))
}

fn s(v: &Value, k: &str) -> Option<String> {
    match v.get(k)? {
        // Whitespace inside a quoted password is part of the credential.
        Value::String(x) if matches!(k, "password" | "auth" | "obfs-password") && !x.trim().is_empty() => {
            Some(x.clone())
        }
        Value::String(x) if !x.trim().is_empty() => Some(x.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}
fn b(v: &Value, k: &str) -> bool {
    matches!(v.get(k), Some(Value::Bool(true)))
}
fn list(v: &Value, k: &str) -> Vec<String> {
    match v.get(k) {
        Some(Value::Sequence(a)) => a
            .iter()
            .filter_map(|item| match item {
                Value::String(x) if !x.trim().is_empty() => Some(x.trim().to_string()),
                // The proxy name reader accepts unquoted numeric names too.
                Value::Number(n) if k == "proxies" => Some(n.to_string()),
                _ => None,
            })
            .collect(),
        Some(Value::String(x)) => x.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        _ => vec![],
    }
}

fn transport(p: &Value) -> Result<Transport> {
    let net = s(p, "network").unwrap_or_else(|| "tcp".into()).to_ascii_lowercase();
    Ok(match net.as_str() {
        "tcp" => Transport::Tcp,
        "ws" => {
            let o = p.get("ws-opts").cloned().unwrap_or(Value::Null);
            let host = o.get("headers").and_then(|h| s(h, "Host").or_else(|| s(h, "host")));
            if b(&o, "v2ray-http-upgrade") {
                Transport::HttpUpgrade {
                    path: s(&o, "path").unwrap_or_else(|| "/".into()),
                    host: s(&o, "host").or(host),
                }
            } else {
                let raw = s(&o, "path").unwrap_or_else(|| "/".into());
                let (path, ed) = crate::subscription::split_early_data(&raw);
                let med = o
                    .get("max-early-data")
                    .and_then(Value::as_u64)
                    .and_then(|x| u32::try_from(x).ok())
                    .filter(|n| *n > 0)
                    .or(ed);
                Transport::Ws { path, host, max_early_data: med }
            }
        }
        "httpupgrade" | "http-upgrade" => {
            let o = p
                .get("http-upgrade-opts")
                .or_else(|| p.get("httpupgrade-opts"))
                .or_else(|| p.get("ws-opts"))
                .cloned()
                .unwrap_or(Value::Null);
            let host = s(&o, "host").or_else(|| o.get("headers").and_then(|h| s(h, "Host").or_else(|| s(h, "host"))));
            Transport::HttpUpgrade { path: s(&o, "path").unwrap_or_else(|| "/".into()), host }
        }
        "grpc" => {
            let o = p.get("grpc-opts").cloned().unwrap_or(Value::Null);
            Transport::Grpc { service_name: s(&o, "grpc-service-name").unwrap_or_default() }
        }
        "xhttp" | "splithttp" => return Err(Error::Unsupported("transport xhttp".into())),
        other => return Err(Error::Unsupported(format!("transport {other}"))),
    })
}

fn tls(p: &Value, sni_key: &str) -> Tls {
    let alt_key = if sni_key == "servername" { "sni" } else { "servername" };
    Tls {
        sni: s(p, sni_key).or_else(|| s(p, alt_key)),
        fingerprint: s(p, "client-fingerprint"),
        alpn: list(p, "alpn"),
        insecure: b(p, "skip-cert-verify"),
    }
}

pub fn parse_proxy(p: &Value) -> Result<Node> {
    let ty = s(p, "type").ok_or_else(|| Error::Parse("proxy without type".into()))?.to_ascii_lowercase();
    let name = s(p, "name").unwrap_or_default();
    if ty == "wireguard" || ty == "wg" {
        // WireGuard may carry server/port only inside `peers:`.
        if s(p, "plugin").is_some() {
            return Err(Error::Unsupported("wireguard plugin".into()));
        }
        return crate::wireguard::parse_clash(p);
    }
    let server =
        crate::node::parse_server(&s(p, "server").ok_or_else(|| Error::Parse("proxy without server".into()))?)?;
    let port = crate::node::parse_port(&s(p, "port").ok_or_else(|| Error::Parse("proxy without port".into()))?)?;
    if s(p, "plugin").is_some() {
        return Err(Error::Unsupported(format!("{ty} plugin")));
    }
    let kind = match ty.as_str() {
        "vless" => {
            let uuid = s(p, "uuid").ok_or_else(|| Error::Parse("vless uuid".into()))?;
            validate_uuid(&uuid, &ty)?;
            let security = if let Some(r) = p.get("reality-opts").filter(|v| !v.is_null()) {
                let sid = s(r, "short-id").unwrap_or_default();
                if sid.len() > 16 || !sid.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err(Error::Parse("reality short-id must be 0-16 hex chars".into()));
                }
                VlessSecurity::Reality {
                    sni: s(p, "servername").ok_or_else(|| Error::Parse("reality servername".into()))?,
                    public_key: s(r, "public-key").ok_or_else(|| Error::Parse("reality public-key".into()))?,
                    short_id: sid,
                    fingerprint: s(p, "client-fingerprint").unwrap_or_else(|| "chrome".into()),
                }
            } else if b(p, "tls") {
                let t = tls(p, "servername");
                VlessSecurity::Tls { sni: t.sni, fingerprint: t.fingerprint, alpn: t.alpn, insecure: t.insecure }
            } else {
                VlessSecurity::None
            };
            let flow = s(p, "flow");
            if flow.as_deref().is_some_and(|f| f != "xtls-rprx-vision") {
                return Err(Error::Unsupported("vless flow".into()));
            }
            let transport = transport(p)?;
            // Same rules as the share-link path (`subscription::parse_link`): a combination the
            // generator cannot express has to be skipped here too, otherwise it reaches the
            // generated config and sing-box refuses the whole file — one bad node in a Clash
            // subscription would make every node unusable.
            if matches!(security, VlessSecurity::Reality { .. })
                && !matches!(transport, Transport::Tcp | Transport::Grpc { .. })
            {
                return Err(Error::Unsupported("reality over this transport".into()));
            }
            if flow.is_some() && !matches!(transport, Transport::Tcp) {
                return Err(Error::Unsupported("xtls-rprx-vision requires tcp".into()));
            }
            NodeKind::Vless { uuid, flow, security, transport }
        }
        "vmess" => {
            let uuid = s(p, "uuid").ok_or_else(|| Error::Parse("vmess uuid".into()))?;
            validate_uuid(&uuid, &ty)?;
            let cipher = s(p, "cipher").unwrap_or_else(|| "auto".into()).to_ascii_lowercase();
            if !crate::links::VMESS_CIPHERS.contains(&cipher.as_str()) {
                return Err(Error::Unsupported(format!("vmess cipher {cipher}")));
            }
            NodeKind::Vmess {
                uuid,
                alter_id: s(p, "alterId").and_then(|a| a.parse().ok()).unwrap_or(0),
                cipher,
                tls: b(p, "tls").then(|| tls(p, "servername")),
                transport: transport(p)?,
            }
        }
        "trojan" => NodeKind::Trojan {
            password: s(p, "password").ok_or_else(|| Error::Parse("trojan password".into()))?,
            tls: tls(p, "sni"),
            transport: transport(p)?,
        },
        "ss" => {
            let method = s(p, "cipher").ok_or_else(|| Error::Parse("ss cipher".into()))?.to_ascii_lowercase();
            if !crate::links::SS_METHODS.contains(&method.as_str()) {
                return Err(Error::Unsupported(format!("shadowsocks method {method}")));
            }
            NodeKind::Shadowsocks {
                method,
                password: s(p, "password").ok_or_else(|| Error::Parse("ss password".into()))?,
            }
        }
        "hysteria2" | "hy2" => {
            let obfs_raw = s(p, "obfs").map(|v| v.to_ascii_lowercase());
            let obfs_password = match obfs_raw.as_deref() {
                None | Some("none") => None,
                Some("salamander") => Some(s(p, "obfs-password").ok_or_else(|| Error::Parse("obfs-password".into()))?),
                Some(o) => return Err(Error::Unsupported(format!("hysteria2 obfs {o}"))),
            };
            // mihomo `fingerprint` = hex SHA-256 of the server certificate
            let certificate_sha256 = match s(p, "fingerprint") {
                Some(f) => Some(pin_to_certificate_sha256(&f)?),
                None => None,
            };
            let server_ports = match s(p, "ports") {
                Some(ports) => crate::subscription::parse_hy2_server_ports(&ports)?,
                None => Vec::new(),
            };
            let hop_interval = if server_ports.is_empty() {
                None
            } else {
                match s(p, "hop-interval").or_else(|| s(p, "hop_interval")) {
                    Some(v) => Some(crate::subscription::parse_hy2_hop_interval(&v)?),
                    None => Some("30s".into()),
                }
            };
            let default_up_mbps =
                s(p, "up").or_else(|| s(p, "upmbps")).and_then(|v| crate::subscription::parse_hy2_mbps(&v));
            let default_down_mbps =
                s(p, "down").or_else(|| s(p, "downmbps")).and_then(|v| crate::subscription::parse_hy2_mbps(&v));
            NodeKind::Hysteria2 {
                password: s(p, "password")
                    .or_else(|| s(p, "auth"))
                    .ok_or_else(|| Error::Parse("hysteria2 password".into()))?,
                sni: s(p, "sni").or_else(|| s(p, "servername")),
                certificate_sha256: certificate_sha256.clone(),
                public_key_sha256: None,
                obfs_password,
                insecure: if certificate_sha256.is_some() { false } else { b(p, "skip-cert-verify") },
                default_up_mbps,
                default_down_mbps,
                server_ports,
                hop_interval,
            }
        }
        "tuic" => {
            let uuid = s(p, "uuid").ok_or_else(|| Error::Parse("tuic uuid (v5 only)".into()))?;
            validate_uuid(&uuid, &ty)?;
            let (congestion_control, udp_relay_mode) =
                crate::links::tuic_modes(s(p, "congestion-controller"), s(p, "udp-relay-mode"))?;
            NodeKind::Tuic {
                uuid,
                password: s(p, "password").ok_or_else(|| Error::Parse("tuic password".into()))?,
                congestion_control,
                udp_relay_mode,
                tls: tls(p, "sni"),
            }
        }
        "anytls" => {
            if p.get("shadow-tls-opts").is_some_and(|v| !v.is_null())
                || p.get("restls-opts").is_some_and(|v| !v.is_null())
                || p.get("jls-opts").is_some_and(|v| !v.is_null())
            {
                return Err(Error::Unsupported("anytls wrapper opts".into()));
            }
            let password = s(p, "password").ok_or_else(|| Error::Parse("anytls password".into()))?;
            let idle_session_check_interval = s(p, "idle-session-check-interval")
                .or_else(|| s(p, "idle_session_check_interval"))
                .map(|v| crate::subscription::parse_positive_duration(&v, "anytls idle-session-check-interval"))
                .transpose()?;
            let idle_session_timeout = s(p, "idle-session-timeout")
                .or_else(|| s(p, "idle_session_timeout"))
                .map(|v| crate::subscription::parse_positive_duration(&v, "anytls idle-session-timeout"))
                .transpose()?;
            let min_idle_session = p
                .get("min-idle-session")
                .or_else(|| p.get("min_idle_session"))
                .filter(|v| !v.is_null())
                .map(|v| {
                    v.as_u64()
                        .and_then(|n| u32::try_from(n).ok())
                        .ok_or_else(|| Error::Parse("anytls min-idle-session invalid".into()))
                })
                .transpose()?;
            NodeKind::Anytls {
                password,
                tls: tls(p, "sni"),
                idle_session_check_interval,
                idle_session_timeout,
                min_idle_session,
            }
        }
        other => return Err(Error::Unsupported(format!("clash proxy type {other}"))),
    };
    Ok(Node { name, server, port, kind, source: String::new() })
}

struct ClashGroup {
    name: String,
    kind: GroupKind,
    proxies: Vec<String>,
    include_all: bool,
    filter: Option<Regex>,
    exclude: Option<Regex>,
}

impl ClashGroup {
    fn parse(value: &Value) -> std::result::Result<Self, &'static str> {
        let name = s(value, "name").ok_or("missing name")?;
        let kind = match s(value, "type").unwrap_or_default().to_ascii_lowercase().as_str() {
            "url-test" | "load-balance" => GroupKind::Auto,
            "select" | "fallback" => GroupKind::Fallback,
            _ => return Err("unsupported group type"),
        };
        // Never include a provider's pattern (or a regex diagnostic containing it) in a warning.
        // An invalid filter must not accidentally admit the whole subscription.
        let pattern = |key: &str| match value.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(p)) if p.is_empty() => Ok(None),
            Some(Value::String(p)) => Regex::new(p).map(Some).map_err(|_| ()),
            _ => Err(()),
        };
        Ok(Self {
            name,
            kind,
            proxies: list(value, "proxies"),
            include_all: b(value, "include-all") || b(value, "include-all-proxies"),
            filter: pattern("filter").map_err(|_| "invalid filter regex")?,
            exclude: pattern("exclude-filter").map_err(|_| "invalid exclude-filter regex")?,
        })
    }

    fn matches(&self, name: &str) -> bool {
        self.filter.as_ref().is_none_or(|r| r.is_match(name))
            && !self.exclude.as_ref().is_some_and(|r| r.is_match(name))
    }
}

fn special(name: &str) -> bool {
    ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"].iter().any(|s| name.eq_ignore_ascii_case(s))
}

/// Resolve in postorder, using a heap stack even for deeply nested subscriptions. A reference
/// to a group still on the stack contributes nothing. Start afresh for each root so either end
/// of a cycle can still reach the other end's concrete nodes.
fn flatten(
    root: &ClashGroup,
    groups: &HashMap<&str, &ClashGroup>,
    proxies: &HashMap<&str, Vec<usize>>,
    names: &[String],
    eligible: &[usize],
    budget: &mut usize,
) -> Option<Vec<usize>> {
    let mut stack = vec![(root, false)];
    let mut visited = HashSet::new();
    let mut resolved: HashMap<&str, Vec<usize>> = HashMap::new();
    while let Some((group, expanded)) = stack.pop() {
        if !expanded {
            if visited.insert(group.name.as_str()) {
                *budget = budget.checked_sub(1 + group.proxies.len())?;
                stack.push((group, true));
                for name in group.proxies.iter().rev() {
                    if let Some(child) = groups.get(name.as_str()) {
                        stack.push((child, false));
                    }
                }
            }
            continue;
        }
        let explicit =
            group.proxies.iter().filter_map(|name| proxies.get(name.as_str()).or_else(|| resolved.get(name.as_str())));
        let all = if group.include_all { eligible } else { &[] };
        let mut seen = HashSet::new();
        let mut members = Vec::new();
        for &i in explicit.flatten().chain(all) {
            *budget = budget.checked_sub(1)?;
            if seen.insert(i) && group.matches(&names[i]) {
                members.push(i);
                // A parent may filter for a node beyond the child's display limit.
                if group.name == root.name && members.len() > MAX_GROUP_MEMBERS {
                    break;
                }
            }
        }
        resolved.insert(&group.name, members);
    }
    resolved.remove(root.name.as_str())
}

fn parse_groups(value: &Value, names: &[String], report: &mut ParseReport) {
    let Some(entries) = value.as_sequence() else {
        report.warnings.push("proxy-groups: expected a list".into());
        return;
    };
    let mut proxies: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut eligible = Vec::new();
    for (i, name) in names.iter().enumerate() {
        if !special(name) && report.nodes[i].name.chars().count() <= MAX_MEMBER_TAG {
            proxies.entry(name).or_default().push(i);
            eligible.push(i);
        }
    }
    let mut groups = Vec::new();
    let mut seen = HashSet::new();
    for (i, entry) in entries.iter().enumerate() {
        match ClashGroup::parse(entry) {
            Ok(group) if !special(&group.name) && seen.insert(group.name.clone()) => groups.push(group),
            Ok(_) => report.warnings.push(format!("proxy-group {}: skipped duplicate or reserved name", i + 1)),
            Err(reason) => report.warnings.push(format!("proxy-group {}: skipped: {reason}", i + 1)),
        }
    }
    let by_name = groups.iter().map(|g| (g.name.as_str(), g)).collect();
    // A small document can reference a large pool thousands of times. Bound the total
    // expansion work and memory for intermediate node indices independently of YAML size.
    let mut budget = 4 * 1024 * 1024;
    for group in &groups {
        if report.groups.len() == MAX_GROUPS {
            report.warnings.push("proxy-groups: group limit reached".into());
            break;
        }
        let Some(mut indices) = flatten(group, &by_name, &proxies, names, &eligible, &mut budget) else {
            report.warnings.push("proxy-groups: expansion limit reached".into());
            break;
        };
        if indices.is_empty() {
            continue;
        }
        if indices.len() > MAX_GROUP_MEMBERS {
            report.warnings.push("proxy-group: member limit reached".into());
            indices.truncate(MAX_GROUP_MEMBERS);
        }
        // Identity uses the full original name, independent of order, membership and display limits.
        let digest = Sha256::digest(group.name.as_bytes());
        let id = format!("clash-{}", hex::encode(&digest[..8]));
        let name = group.name.chars().take(MAX_GROUP_NAME).collect::<String>().trim_end().to_owned();
        if name != group.name {
            report.full_group_names.insert(id.clone(), group.name.clone());
        }
        report.groups.push(PolicyGroup {
            id,
            source_subscription: None,
            name,
            kind: group.kind,
            members: indices.into_iter().map(|i| report.nodes[i].name.clone()).collect(),
            manual_member: None,
            fail_closed: false,
        });
    }
}

pub fn parse(body: &str) -> Result<ParseReport> {
    let body = crate::subscription::strip_bom_and_ws(body);
    let doc: Value = serde_yaml::from_str(body).map_err(|_| Error::Parse("invalid Clash YAML".into()))?;
    let proxies =
        doc.get("proxies").and_then(Value::as_sequence).ok_or_else(|| Error::Parse("no proxies list".into()))?;
    let mut r = ParseReport::default();
    for k in ["rules", "dns", "script", "rule-providers", "proxy-providers", "hosts", "tun"] {
        if doc.get(k).is_some() {
            r.ignored.push(k.to_string());
        }
    }
    for (i, p) in proxies.iter().enumerate() {
        match parse_proxy(p) {
            Ok(n) => r.nodes.push(n),
            Err(e) => {
                let name = s(p, "name").map(|n| format!(" ({n})")).unwrap_or_default();
                r.warnings.push(format!("proxy {}{name}: skipped: {e}", i + 1));
                r.skipped.push(crate::subscription::skip_label(&s(p, "type").unwrap_or_default(), &e));
            }
        }
    }
    // YAML references and filters use the original proxy names. Keep their positions through
    // deduplication, including literal names that already have a numeric suffix.
    let groups = doc.get("proxy-groups").map(|value| {
        let names: Vec<_> = r.nodes.iter().map(|n| n.name.clone()).collect();
        (value, names)
    });
    dedupe_names(&mut r.nodes);
    if let Some((value, names)) = groups {
        parse_groups(value, &names, &mut r);
    }
    if let Some(rules_val) = doc.get("rules") {
        parse_rules(rules_val, &mut r);
    }
    Ok(r)
}

fn parse_rules(value: &Value, report: &mut ParseReport) {
    let Some(entries) = value.as_sequence() else {
        report.warnings.push("rules: expected a list".into());
        return;
    };
    let mut skipped_counts: HashMap<String, usize> = HashMap::new();
    let mut seen: HashSet<(u8, String)> = HashSet::new();

    for entry in entries {
        let Some(raw_line) = entry.as_str() else {
            *skipped_counts.entry("INVALID".into()).or_default() += 1;
            continue;
        };
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split(',').map(str::trim).collect();
        if parts.len() < 2 {
            *skipped_counts.entry("INVALID".into()).or_default() += 1;
            continue;
        }
        let rule_type = parts[0].to_ascii_uppercase();
        let kind = match rule_type.as_str() {
            "DOMAIN" => RuleKind::Domain,
            "DOMAIN-SUFFIX" => RuleKind::DomainSuffix,
            "DOMAIN-KEYWORD" => RuleKind::DomainKeyword,
            "IP-CIDR" | "IP-CIDR6" => RuleKind::IpCidr,
            "PROCESS-NAME" => RuleKind::ProcessName,
            "GEOSITE" => {
                if parts.len() < 3 || parts[1].is_empty() || parts[2].is_empty() {
                    *skipped_counts.entry(rule_type).or_default() += 1;
                    continue;
                }
                let Some(cat) = crate::rules::clash_geosite_category(parts[1]) else {
                    *skipped_counts.entry(rule_type).or_default() += 1;
                    continue;
                };
                let raw_target = parts[2];
                let (action, target) = if raw_target.eq_ignore_ascii_case("DIRECT") {
                    (RuleAction::Direct, None)
                } else if raw_target.eq_ignore_ascii_case("REJECT") || raw_target.eq_ignore_ascii_case("REJECT-DROP") {
                    (RuleAction::Reject, None)
                } else if raw_target.eq_ignore_ascii_case("PASS") || raw_target.eq_ignore_ascii_case("COMPATIBLE") {
                    *skipped_counts.entry(rule_type).or_default() += 1;
                    continue;
                } else {
                    (RuleAction::Proxy, Some(raw_target.to_string()))
                };
                // 国内直连 is a switch. Blocking CN cannot be represented, so don't
                // advertise it as migratable or consume a later supported CN rule.
                if cat == "cn" && action == RuleAction::Reject {
                    *skipped_counts.entry(rule_type).or_default() += 1;
                    continue;
                }
                if report.geosite_categories.iter().any(|g| g.id == cat) {
                    continue;
                }
                report.geosite_categories.push(crate::subscription::ImportedGeosite {
                    id: cat.to_string(),
                    action,
                    target,
                });
                continue;
            }
            other => {
                let label = if other.is_empty() { "INVALID" } else { other };
                *skipped_counts.entry(label.to_string()).or_default() += 1;
                continue;
            }
        };
        if parts.len() < 3 || parts[1].is_empty() || parts[2].is_empty() {
            *skipped_counts.entry(rule_type).or_default() += 1;
            continue;
        }
        // Mihomo's src modifier switches the match to the source address. Our
        // IP rules match destinations only, so skip before deduplicating them.
        if kind == RuleKind::IpCidr && parts[3..].iter().any(|p| p.eq_ignore_ascii_case("src")) {
            *skipped_counts.entry(rule_type).or_default() += 1;
            continue;
        }
        let raw_value = parts[1];
        let raw_target = parts[2];
        let (action, target) = if raw_target.eq_ignore_ascii_case("DIRECT") {
            (RuleAction::Direct, None)
        } else if raw_target.eq_ignore_ascii_case("REJECT") || raw_target.eq_ignore_ascii_case("REJECT-DROP") {
            (RuleAction::Reject, None)
        } else if raw_target.eq_ignore_ascii_case("PASS") || raw_target.eq_ignore_ascii_case("COMPATIBLE") {
            *skipped_counts.entry(rule_type).or_default() += 1;
            continue;
        } else {
            (RuleAction::Proxy, Some(raw_target.to_string()))
        };

        let candidate = UserRule {
            id: "probe".into(),
            kind,
            value: raw_value.to_string(),
            action,
            group: None,
            enabled: true,
            note: String::new(),
        };
        let Ok(norm) = normalize_rule(&candidate) else {
            *skipped_counts.entry("INVALID".into()).or_default() += 1;
            continue;
        };
        let kind_disc = match norm.kind {
            RuleKind::Domain => 0,
            RuleKind::DomainSuffix => 1,
            RuleKind::DomainKeyword => 2,
            RuleKind::IpCidr => 3,
            RuleKind::ProcessName => 4,
            RuleKind::ProcessPath => 5,
        };
        let dedupe_val =
            if norm.kind == RuleKind::ProcessName { norm.value.to_ascii_lowercase() } else { norm.value.clone() };
        if !seen.insert((kind_disc, dedupe_val)) {
            continue;
        }
        if report.rules.len() >= MAX_RULES {
            report.truncated_rules += 1;
            continue;
        }
        report.rules.push(ImportedRule { kind: norm.kind, value: norm.value, action: norm.action, target });
    }

    let mut skipped_rules: Vec<(String, usize)> = skipped_counts.into_iter().collect();
    skipped_rules.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    report.skipped_rules = skipped_rules;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::fx;

    fn grouped(groups: &str) -> ParseReport {
        let body = format!(
            r#"proxies:
  - {{ name: hk-node-1, type: trojan, server: hk.test, port: 443, password: demo-pw }}
  - {{ name: hk-node-2, type: trojan, server: hk.test, port: 8443, password: demo-pw }}
  - {{ name: sg-node, type: trojan, server: sg.test, port: 443, password: demo-pw }}
proxy-groups:
{groups}
"#
        );
        crate::subscription::parse_any(&body).unwrap().1
    }

    #[test]
    fn curated_geosite_skip_unsupported_cn_blocks_before_deduplication() {
        let report = parse(
            r#"proxies: []
rules:
  - GEOSITE,CN,REJECT
  - GEOSITE,cn,REJECT-DROP
  - GEOSITE,CN,DIRECT
  - GEOSITE,unknown,DIRECT
  - GEOSITE,netflix,PASS
  - GEOSITE,OpenAI@cn,Stream
  - GEOSITE,anthropic,DIRECT
  - GEOSITE,category-ads,REJECT-DROP
"#,
        )
        .unwrap();
        assert_eq!(report.skipped_rules, [("GEOSITE".into(), 4)]);
        let mapped: Vec<_> =
            report.geosite_categories.iter().map(|g| (g.id.as_str(), g.action, g.target.as_deref())).collect();
        assert_eq!(
            mapped,
            [
                ("cn", RuleAction::Direct, None),
                ("ai", RuleAction::Proxy, Some("Stream")),
                ("ads", RuleAction::Reject, None),
            ]
        );
    }

    #[test]
    fn maps_supported_groups_and_ignores_external_configuration() {
        let r = grouped(
            r#"  - { name: pick, type: select, proxies: [hk-node-1] }
  - { name: backup, type: fallback, proxies: [hk-node-2] }
  - { name: test, type: url-test, proxies: [sg-node] }
  - { name: spread, type: load-balance, proxies: [sg-node] }
  - { name: unsupported, type: relay, proxies: [sg-node] }
rules: [MATCH,DIRECT]
dns: {}
script: {}
rule-providers: {}
proxy-providers: {}
hosts: {}
tun: {}"#,
        );
        assert_eq!(r.nodes.len(), 3);
        assert!(r.skipped.is_empty());
        assert_eq!(r.ignored, ["rules", "dns", "script", "rule-providers", "proxy-providers", "hosts", "tun"]);
        assert_eq!(r.warnings.len(), 1);
        assert!(r.warnings[0].contains("unsupported group type"));
        assert_eq!(
            r.groups.iter().map(|g| (g.name.as_str(), g.kind)).collect::<Vec<_>>(),
            [
                ("pick", GroupKind::Fallback),
                ("backup", GroupKind::Fallback),
                ("test", GroupKind::Auto),
                ("spread", GroupKind::Auto)
            ]
        );
        assert!(r
            .groups
            .iter()
            .all(|g| g.source_subscription.is_none() && !g.fail_closed && g.manual_member.is_none()));
    }

    #[test]
    fn flattens_forward_references_cycles_and_special_targets_in_order() {
        let r = grouped(
            r#"  - {name: root, type: select, proxies: [sg-node, HK Group, hk-node-1, absent, empty]}
  - {name: HK Group, type: fallback, proxies: [loop, hk-node-1, hk-node-2]}
  - {name: loop, type: select, proxies: [HK Group, hk-node-2, loop]}
  - {name: empty, type: select, proxies: [direct, Reject, REJECT-drop, pass, Compatible, missing, empty]}
  - {name: special, type: select, include-all: true, filter: '^nothing$'}"#,
        );
        assert_eq!(r.groups.len(), 3);
        assert_eq!(r.groups[0].members, ["sg-node", "hk-node-2", "hk-node-1"]);
        assert_eq!(r.groups[1].members, ["hk-node-2", "hk-node-1"]);
        assert_eq!(r.groups[2].members, ["hk-node-1", "hk-node-2"]);
    }

    #[test]
    fn reserved_targets_are_excluded_even_when_used_as_proxy_names() {
        let mut body = String::from("proxies:\n");
        for name in ["direct", "REJECT", "Reject-drop", "Pass", "COMPATIBLE", "42"] {
            body.push_str(&format!(
                "  - {{name: {name}, type: trojan, server: hk.test, port: 443, password: demo-pw}}\n"
            ));
        }
        body.push_str(
            "proxy-groups:\n  - {name: pool, type: select, include-all: true}\n  - {name: pick, type: select, proxies: [42, direct, Pass]}",
        );
        let report = parse(&body).unwrap();
        assert_eq!(report.groups.len(), 2);
        assert!(report.groups.iter().all(|g| g.members == ["42"]));
    }

    #[test]
    fn includes_filtered_nodes_and_skips_invalid_patterns_without_disclosing_them() {
        let r = grouped(
            r#"  - {name: pool, type: url-test, include-all: true, filter: '(?i)^HK', exclude-filter: '2$'}
  - {name: ordered, type: select, proxies: [sg-node], include-all-proxies: true, exclude-filter: '1$'}
  - {name: subset, type: select, proxies: [ordered, pool], filter: '^hk'}
  - {name: bad, type: select, include-all: true, filter: '[demo'}
  - {name: bad-exclude, type: select, include-all: true, exclude-filter: '(demo'}"#,
        );
        assert_eq!(r.groups.len(), 3);
        assert_eq!(r.groups[0].members, ["hk-node-1"]);
        assert_eq!(r.groups[1].members, ["sg-node", "hk-node-2"]);
        assert_eq!(r.groups[2].members, ["hk-node-2", "hk-node-1"]);
        assert_eq!(r.warnings.len(), 2);
        assert!(r.warnings.iter().all(|w| w.contains("regex") && !w.contains("demo")));
    }

    #[test]
    fn group_members_follow_imported_tags_even_when_names_already_have_suffixes() {
        let r = parse(
            r#"proxies:
  - {name: ' HK ', type: trojan, server: hk.test, port: 443, password: demo-pw}
  - {name: HK, type: trojan, server: hk.test, port: 444, password: demo-pw}
  - {name: 'HK (2)', type: trojan, server: hk.test, port: 445, password: demo-pw}
  - {name: not-imported, type: trojan, server: hk.test, port: 0, password: demo-pw}
  - {name: DIRECT, type: trojan, server: hk.test, port: 446, password: demo-pw}
  - {type: trojan, server: other.test, port: 443, password: demo-pw}
proxy-groups:
  - {name: explicit, type: select, proxies: ['HK (2)', ' HK ', HK, not-imported, DIRECT]}
  - {name: filtered, type: url-test, include-all: true, filter: '^HK$'}
  - {name: all, type: fallback, include-all-proxies: true}"#,
        )
        .unwrap();
        assert_eq!(r.groups[0].members, ["HK (3)", "HK", "HK (2)"]);
        assert_eq!(r.groups[1].members, ["HK", "HK (2)"]);
        assert_eq!(r.groups[2].members, ["HK", "HK (2)", "HK (3)", "other.test:443"]);
        assert!(r.groups.iter().flat_map(|g| &g.members).all(|tag| r.nodes.iter().any(|n| n.name == *tag)));
    }

    #[test]
    fn deeply_nested_groups_do_not_use_the_call_stack_or_exceed_routing_limits() {
        let mut groups = String::new();
        for i in 0..1000 {
            groups.push_str(&format!("  - {{name: g{i}, type: select, proxies: [g{}]}}\n", i + 1));
        }
        groups.push_str("  - {name: g1000, type: select, proxies: [g0, hk-node-1]}");
        let r = grouped(&groups);
        assert_eq!(r.groups.len(), MAX_GROUPS);
        assert!(r.groups.iter().all(|g| g.members == ["hk-node-1"]));
        crate::rules::validate(&crate::rules::Routing { groups: r.groups, ..Default::default() }).unwrap();
    }

    #[test]
    fn filters_nested_pools_before_applying_member_and_display_limits() {
        let mut body = String::from("proxies:\n");
        for i in 1..=110 {
            body.push_str(&format!(
                "  - {{name: hk-{i}, type: trojan, server: hk.test, port: 443, password: demo-pw}}\n"
            ));
        }
        let prefix = "分组".repeat(MAX_GROUP_NAME / 2);
        body.push_str(&format!(
            r#"proxy-groups:
  - {{name: {prefix}A, type: select, proxies: [all], filter: '^hk-110$'}}
  - {{name: {prefix}B, type: fallback, proxies: [hk-1]}}
  - {{name: all, type: url-test, include-all: true}}"#
        ));
        let r = parse(&body).unwrap();
        assert_eq!(r.groups[0].members, ["hk-110"]);
        assert_eq!(r.groups[0].name, prefix);
        assert_ne!(r.groups[0].id, r.groups[1].id);
        assert_eq!(r.groups[2].members.len(), MAX_GROUP_MEMBERS);
        assert!(r.warnings.iter().any(|w| w.contains("member limit")));
        crate::rules::validate(&crate::rules::Routing { groups: r.groups, ..Default::default() }).unwrap();
    }

    #[allow(non_snake_case)]
    fn Y() -> &'static str {
        crate::test_fixtures::fx(
            r#"
mixed-port: 7890
dns: { enable: true, nameserver: [8.8.8.8] }
proxies:
  - { name: "R 美国", type: vless, server: 203.0.113.40, port: 443, uuid: [[fake:uuid]], network: tcp, tls: true, flow: xtls-rprx-vision, servername: www.example.com, client-fingerprint: chrome, reality-opts: { public-key: [[fake:reality]], short-id: 0123abcd } }
  - name: WS
    type: vmess
    server: vm.example.com
    port: 443
    uuid: [[fake:uuid]]
    alterId: 0
    cipher: auto
    tls: true
    servername: vm.example.com
    network: ws
    ws-opts: { path: /v, headers: { Host: vm.example.com } }
  - { name: TJ, type: trojan, server: tj.example.com, port: 443, password: fakepw, sni: tj.example.com, skip-cert-verify: true }
  - { name: SS, type: ss, server: 203.0.113.41, port: 8388, cipher: aes-128-gcm, password: fakepw }
  - { name: SSR, type: ssr, server: 203.0.113.42, port: 1, cipher: none, password: x }
  - { name: OB, type: ss, server: 203.0.113.43, port: 1, cipher: aes-128-gcm, password: x, plugin: obfs }
  - { name: H, type: hysteria2, server: 203.0.113.44, port: 443, password: fakepw, sni: h.example.com, fingerprint: "[[fake:cert-hex]]" }
  - { name: TU, type: tuic, server: 203.0.113.45, port: 443, uuid: [[fake:uuid]], password: fakepw, alpn: [h3], congestion-controller: bbr }
rules:
  - MATCH,DIRECT
"#,
        )
    }

    #[test]
    fn quoted_passwords_keep_spaces_but_blank_passwords_are_skipped() {
        let r = parse(
            "proxies:
  - {type: trojan, server: test-host, port: 443, password: ' sample-pw '}
  - {type: trojan, server: test-host, port: 443, password: '  '}",
        )
        .unwrap();
        assert_eq!(r.skipped.len(), 1);
        assert!(matches!(&r.nodes[0].kind, NodeKind::Trojan { password, .. } if password == " sample-pw "));
    }

    #[test]
    fn yaml_validates_endpoints_and_omits_empty_alpn() {
        let r = parse(
            "proxies:
  - {type: trojan, server: '[::1]', port: 443, password: sample-pw, alpn: [' h2 ', '']}
  - {type: trojan, server: test-host, port: 0, password: sample-pw}
  - {type: trojan, server: '[::1', port: 443, password: sample-pw}",
        )
        .unwrap();
        assert_eq!(r.skipped.len(), 2);
        assert_eq!(r.nodes[0].server, "::1");
        assert!(matches!(&r.nodes[0].kind, NodeKind::Trojan { tls, .. } if tls.alpn == ["h2"]));
    }

    #[test]
    fn parses_and_ignores_rest() {
        assert!(looks_like_clash(Y()));
        let r = parse(Y()).unwrap();
        assert_eq!(r.nodes.len(), 6, "{:?}", r.warnings);
        assert_eq!(r.warnings.len(), 2);
        assert_eq!(r.skipped, vec!["SSR", "SS"]);
        assert_eq!(r.ignored, vec!["rules", "dns"]);
        assert_eq!(r.nodes[0].group(), "REALITY");
        assert!(r.nodes[2].is_insecure());
        assert!(
            matches!(&r.nodes[4].kind, NodeKind::Hysteria2 { certificate_sha256: Some(c), .. } if c == crate::test_fixtures::fx("[[fake:cert-b64]]"))
        );
        // nothing from rules/dns leaks into nodes
        assert!(r.nodes.iter().all(|n| n.name != "MATCH"));
    }

    #[test]
    fn detect_clash_with_quoted_keys_and_flow_mappings() {
        use crate::subscription::{parse_any, Format};

        let nodes = fx("[{type: trojan, name: 東京, server: test.example, port: 443, password: [[fake:random]]}]");
        for body in [
            format!("---\n'proxies': {nodes}"),
            format!("\"proxies\" : {nodes}"),
            format!("proxies : {nodes}"),
            format!("{{mode: rule, proxies: {nodes}}}"),
        ] {
            let (format, report) = parse_any(&body).unwrap();
            assert_eq!(format, Format::Clash);
            assert_eq!(report.nodes[0].name, "東京");
        }
        assert!(!looks_like_clash(fx("trojan://[[fake:random]]@test.example:443#proxies:")));
    }

    #[test]
    fn detect_flow_subscription_after_yaml_document_header() {
        let flow =
            fx("{mode: rule, proxies: [{type: trojan, server: 192.0.2.1, port: 443, password: [[fake:random]]}]}");
        for header in ["# provider export\n", "--- ", "--- # subscription\n", "%YAML 1.2\n---\n"] {
            let body = format!("{header}{flow}");
            assert_eq!(parse(&body).unwrap().nodes.len(), 1);
            assert_eq!(crate::subscription::parse_any(&body).unwrap().1.nodes.len(), 1);
        }
    }

    #[test]
    fn json_flow_style_like_our_mihomo_output() {
        let j = r#"{"proxies": [{"name": "A", "type": "trojan", "server": "a.example.com", "port": 443, "password": "p"}], "rules": ["MATCH,PROXY"]}"#;
        assert!(looks_like_clash(j));
        assert_eq!(parse(j).unwrap().nodes.len(), 1);
    }

    #[test]
    fn tuic_clash_drops_unsupported_modes_and_normalizes_valid_ones() {
        let proxy = crate::test_fixtures::fx(
            "type: tuic, server: 192.0.2.1, port: 443, uuid: [[fake:uuid]], password: [[fake:random]]",
        );
        let report = parse(&format!(
            "proxies:\n  - {{{proxy}, congestion-controller: unknown}}\n  - {{{proxy}, udp-relay-mode: unknown}}\n  - {{{proxy}, congestion-controller: NEW_RENO, udp-relay-mode: Native}}"
        ))
        .unwrap();
        assert_eq!(report.skipped, ["TUIC", "TUIC"]);
        assert_eq!(report.nodes.len(), 1);
        let NodeKind::Tuic { congestion_control, udp_relay_mode, .. } = &report.nodes[0].kind else {
            panic!("expected TUIC");
        };
        assert_eq!(congestion_control.as_deref(), Some("new_reno"));
        assert_eq!(udp_relay_mode.as_deref(), Some("native"));
    }

    #[test]
    fn vmess_with_uppercase_ws_and_sni_fallback() {
        let y = crate::test_fixtures::fx("proxies:\n  - { name: VM2, type: vmess, server: 203.0.113.49, port: 443, uuid: [[fake:uuid]], tls: true, sni: sni.example.com, network: WS, ws-opts: { path: /ws } }\n");
        let r = parse(y).unwrap();
        assert_eq!(r.nodes.len(), 1);
        match &r.nodes[0].kind {
            NodeKind::Vmess { tls: Some(t), transport: Transport::Ws { path, .. }, .. } => {
                assert_eq!(t.sni.as_deref(), Some("sni.example.com"));
                assert_eq!(path, "/ws");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn hysteria2_yaml_parses_ports_hop_interval_and_bandwidth() {
        let y = "proxies:\n  - { name: HHop, type: hysteria2, server: h.example.com, port: 443, ports: \"20000-50000\", hop-interval: 30, up: \"50 Mbps\", down: \"200 Mbps\", password: fakepw, sni: h.example.com }\n";
        let r = parse(y).unwrap();
        assert_eq!(r.nodes.len(), 1);
        match &r.nodes[0].kind {
            NodeKind::Hysteria2 { default_up_mbps, default_down_mbps, server_ports, hop_interval, .. } => {
                assert_eq!(*default_up_mbps, Some(50));
                assert_eq!(*default_down_mbps, Some(200));
                assert_eq!(server_ports, &vec!["20000:50000".to_string()]);
                assert_eq!(hop_interval.as_deref(), Some("30s"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn handles_null_fields_case_folding_short_id_overflow_and_pinned_hy2() {
        let body = crate::test_fixtures::fx("\u{feff}proxies:\n  - { name: vm-upper, type: vmess, server: test-host, port: 443, uuid: [[fake:uuid]], cipher: AUTO, plugin: null, network: ws, ws-opts: { path: /ws, max-early-data: 4294967296 } }\n  - { name: vl-null-reality, type: vless, server: test-host, port: 443, uuid: [[fake:uuid]], tls: true, reality-opts: null, plugin: '' }\n  - { name: vl-bad-sid, type: vless, server: test-host, port: 443, uuid: [[fake:uuid]], servername: sni.test, reality-opts: { public-key: demo-pbk, short-id: not-hex-zz } }\n  - { name: hy-pinned, type: hysteria2, server: test-host, port: 443, password: demo-pw, servername: hy.test, obfs: none, skip-cert-verify: true, fingerprint: 'sha256:[[fake:empty-hex]]' }\n");
        let r = parse(body).unwrap();
        assert_eq!(r.nodes.len(), 3, "warnings: {:?}", r.warnings);
        assert_eq!(r.warnings.len(), 1);
        assert!(r.warnings[0].contains("short-id"));
        assert!(matches!(
            &r.nodes[0].kind,
            NodeKind::Vmess { cipher, transport: Transport::Ws { max_early_data: None, .. }, .. } if cipher == "auto"
        ));
        assert!(matches!(&r.nodes[1].kind, NodeKind::Vless { security: VlessSecurity::Tls { .. }, .. }));
        assert!(matches!(
            &r.nodes[2].kind,
            NodeKind::Hysteria2 { sni: Some(s), certificate_sha256: Some(_), obfs_password: None, insecure: false, .. } if s == "hy.test"
        ));
    }

    #[test]
    fn source_ip_rules_do_not_become_destination_rules_or_shadow_them() {
        let r = parse(
            r#"proxies: []
rules:
  - IP-CIDR,192.0.2.0/24,REJECT,src
  - IP-CIDR6,2001:db8::/32,REJECT,no-resolve,src
  - IP-CIDR,192.0.2.0/24,Streaming,no-resolve
"#,
        )
        .unwrap();
        assert_eq!(r.rules.len(), 1);
        assert_eq!(r.rules[0].value, "192.0.2.0/24");
        assert_eq!(r.rules[0].action, RuleAction::Proxy);
        assert_eq!(r.rules[0].target.as_deref(), Some("Streaming"));
        assert_eq!(r.skipped_rules, [("IP-CIDR".into(), 1), ("IP-CIDR6".into(), 1)]);
    }

    #[test]
    fn parses_migratable_clash_rules_and_counts_skipped_types() {
        let yaml = r#"proxies:
  - { name: hk-1, type: trojan, server: hk.test, port: 443, password: demo-pw }
proxy-groups:
  - { name: Streaming, type: select, proxies: [hk-1] }
rules:
  - DOMAIN,api.example.com,Streaming
  - DOMAIN-SUFFIX,example.org,DIRECT
  - DOMAIN-KEYWORD,adtrack,REJECT
  - IP-CIDR,203.0.113.0/24,Streaming,no-resolve
  - IP-CIDR6,2001:db8::/32,DIRECT,no-resolve
  - PROCESS-NAME,Telegram.exe,Streaming
  - DOMAIN,api.example.com,DIRECT
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT
  - RULE-SET,ads,REJECT
  - MATCH,Streaming
  - IP-CIDR,0.0.0.0/0,DIRECT
"#;
        let (_, r) = crate::subscription::parse_any(yaml).unwrap();
        assert_eq!(r.rules.len(), 6);
        assert_eq!(r.truncated_rules, 0);
        assert_eq!(
            r.rules[0],
            ImportedRule {
                kind: RuleKind::Domain,
                value: "api.example.com".into(),
                action: RuleAction::Proxy,
                target: Some("Streaming".into())
            }
        );
        assert_eq!(
            r.rules[1],
            ImportedRule {
                kind: RuleKind::DomainSuffix,
                value: "example.org".into(),
                action: RuleAction::Direct,
                target: None
            }
        );
        assert_eq!(
            r.rules[2],
            ImportedRule {
                kind: RuleKind::DomainKeyword,
                value: "adtrack".into(),
                action: RuleAction::Reject,
                target: None
            }
        );
        assert_eq!(
            r.rules[3],
            ImportedRule {
                kind: RuleKind::IpCidr,
                value: "203.0.113.0/24".into(),
                action: RuleAction::Proxy,
                target: Some("Streaming".into())
            }
        );
        assert_eq!(
            r.rules[4],
            ImportedRule {
                kind: RuleKind::IpCidr,
                value: "2001:db8::/32".into(),
                action: RuleAction::Direct,
                target: None
            }
        );
        assert_eq!(
            r.rules[5],
            ImportedRule {
                kind: RuleKind::ProcessName,
                value: "Telegram.exe".into(),
                action: RuleAction::Proxy,
                target: Some("Streaming".into())
            }
        );
        let skipped: HashMap<String, usize> = r.skipped_rules.into_iter().collect();
        assert_eq!(skipped.get("GEOSITE"), None);
        assert_eq!(r.geosite_categories.len(), 1);
        assert_eq!(r.geosite_categories[0].id, "cn");
        assert_eq!(skipped.get("GEOIP"), Some(&1));
        assert_eq!(skipped.get("RULE-SET"), Some(&1));
        assert_eq!(skipped.get("MATCH"), Some(&1));
        // 0.0.0.0/0 DIRECT is rejected by the leak guard and counted as INVALID
        assert_eq!(skipped.get("INVALID"), Some(&1));
    }

    #[test]
    fn caps_migratable_clash_rules_and_reports_truncation() {
        let mut yaml = String::from(
            "proxies:
  - { name: hk-1, type: trojan, server: hk.test, port: 443, password: demo-pw }
rules:
",
        );
        for i in 0..(MAX_RULES + 7) {
            yaml.push_str(&format!(
                "  - DOMAIN,host-{i}.example.test,Proxy
"
            ));
        }
        let (_, r) = crate::subscription::parse_any(&yaml).unwrap();
        assert_eq!(r.rules.len(), MAX_RULES);
        assert_eq!(r.truncated_rules, 7);
    }

    #[test]
    fn parses_clash_anytls_httpupgrade_and_reports_skipped_xhttp() {
        let body = crate::test_fixtures::fx(
            r#"proxies:
  - name: any-1
    type: anytls
    server: any.example.test
    port: 443
    password: demo-pass
    sni: sni.example.test
    client-fingerprint: chrome
    alpn: [h2, http/1.1]
    idle-session-check-interval: 30
    idle-session-timeout: 45s
    min-idle-session: 2
  - name: any-wrapped
    type: anytls
    server: any.example.test
    port: 443
    password: demo-pass
    shadow-tls-opts:
      version: 3
      password: wrap-pass
  - name: vl-hu-mihomo
    type: vless
    server: hu.example.test
    port: 443
    uuid: [[fake:uuid]]
    tls: true
    network: ws
    ws-opts:
      path: /mihomo-hu
      headers:
        Host: cdn.example.test
      v2ray-http-upgrade: true
  - name: tr-hu-direct
    type: trojan
    server: hu2.example.test
    port: 443
    password: demo-pass
    network: httpupgrade
    http-upgrade-opts:
      host: cdn2.example.test
      path: /direct-hu
  - name: vl-xhttp
    type: vless
    server: xh.example.test
    port: 443
    uuid: [[fake:uuid]]
    tls: true
    network: xhttp
  - name: wg-node
    type: wireguard
    server: wg.example.test
    port: 51820
"#,
        );
        let r = parse(body).unwrap();
        assert_eq!(r.nodes.len(), 3, "warnings: {:?}", r.warnings);
        assert!(matches!(
            &r.nodes[0].kind,
            NodeKind::Anytls {
                password,
                tls,
                idle_session_check_interval: Some(ci),
                idle_session_timeout: Some(to),
                min_idle_session: Some(2),
            }
            if password == "demo-pass"
                && tls.sni.as_deref() == Some("sni.example.test")
                && tls.fingerprint.as_deref() == Some("chrome")
                && ci == "30s"
                && to == "45s"
        ));
        assert!(matches!(
            &r.nodes[1].kind,
            NodeKind::Vless { transport: Transport::HttpUpgrade { path, host: Some(h) }, .. }
            if path == "/mihomo-hu" && h == "cdn.example.test"
        ));
        assert!(matches!(
            &r.nodes[2].kind,
            NodeKind::Trojan { transport: Transport::HttpUpgrade { path, host: Some(h) }, .. }
            if path == "/direct-hu" && h == "cdn2.example.test"
        ));
        assert_eq!(r.skipped, vec!["AnyTLS", "xhttp 传输暂不支持", "WireGuard"]);
    }
}

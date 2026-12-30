//! The SYSTEM process only accepts the configuration dialect produced by this application.
//! sing-box's own `check` accepts additional privileged features; it is not our policy boundary.

use ofvpn_core::{netguard, singbox, wireguard};
use serde_json::Value;
use std::net::IpAddr;
use std::ops::RangeInclusive;

/// 企业 VPN 内网 DNS 服务器标签前缀（生成器只会产生 `dns-corp-<数字>`）。
const CORP_DNS_PREFIX: &str = "dns-corp-";
/// WebRTC / STUN / TURN 常用 UDP 端口（与 sing-box 生成器保持一致）。
const STUN_PORTS: &[u64] = &[3478, 3479, 5349];
/// Google STUN 端口段 `19302:19309`。
const STUN_PORT_RANGE: RangeInclusive<u64> = 19302..=19309;

fn keys(value: &Value, allowed: &[&str], at: &str) -> Result<(), String> {
    let object = value.as_object().ok_or_else(|| format!("{at} must be an object"))?;
    if let Some(k) = object.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(format!("unsupported configuration field {at}.{k}"));
    }
    Ok(())
}

fn optional(parent: &Value, key: &str, allowed: &[&str], at: &str) -> Result<(), String> {
    if let Some(value) = parent.get(key) {
        keys(value, allowed, &format!("{at}.{key}"))?;
    }
    Ok(())
}

fn array<'a>(parent: &'a Value, key: &str) -> Result<&'a [Value], String> {
    match parent.get(key) {
        None => Ok(&[]),
        Some(v) => v.as_array().map(Vec::as_slice).ok_or_else(|| format!("{key} must be an array")),
    }
}

fn resolver(parent: &Value, key: &str) -> Result<(), String> {
    if let Some(v) = parent.get(key) {
        if !v.is_string() {
            keys(v, &["server", "strategy"], key)?;
        }
        // 企业 VPN 内网 DNS 只服务于明确的内网域名后缀，永远不能充当默认 / 节点解析器。
        if names_corp_dns(v) {
            return Err(format!("{key} must not use a corporate DNS server"));
        }
    }
    Ok(())
}

/// 合法的企业 VPN DNS 标签：`dns-corp-` 后跟至少一位数字。
fn is_corp_dns_tag(tag: &str) -> bool {
    tag.strip_prefix(CORP_DNS_PREFIX).is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

/// 值（字符串，或带 `server` 字段的解析器对象）是否引用了某个 `dns-corp-*` 服务器。
fn names_corp_dns(v: &Value) -> bool {
    v.as_str().or_else(|| v["server"].as_str()).is_some_and(|tag| tag.starts_with(CORP_DNS_PREFIX))
}

/// 校验 TUN 入站的 `route_exclude_address`：字符串数组，每一项都必须是规范化形式且通过
/// [`netguard::is_safe_exclude_cidr`]（拒绝 `/0`、`/1`、环回、与 TUN 重叠及非法 CIDR）。
/// TUN 没有 IPv6 地址时不允许排除 IPv6 网段（那会让 IPv6 流量走原生路由）。
fn route_exclude(value: &Value, tun_v6: bool) -> Result<Vec<String>, String> {
    let list = value.as_array().ok_or("tun route_exclude_address must be an array")?;
    let mut out = Vec::with_capacity(list.len());
    for entry in list {
        let cidr = entry.as_str().ok_or("tun route_exclude_address must contain only strings")?;
        if !netguard::is_safe_exclude_cidr(cidr) || netguard::normalize_cidr(cidr).as_deref() != Some(cidr) {
            return Err("tun route_exclude_address contains an unsafe or non-canonical CIDR".into());
        }
        if !tun_v6 && cidr.contains(':') {
            return Err("IPv6 route_exclude_address requires an IPv6 tun address".into());
        }
        out.push(cidr.to_string());
    }
    Ok(out)
}

/// 企业 VPN 内网 DNS 服务器：`udp` 类型、非环回 / 非未指定 / 非多播的 IP 字面量、端口 53、
/// 经 `direct` 直连，且不允许任何额外字段（如 `bind_interface`、`domain_resolver`）。
fn corp_dns_server(s: &Value) -> Result<(), String> {
    keys(s, &["type", "tag", "server", "server_port", "detour"], "dns.server.corp")?;
    let ip_ok = s["server"]
        .as_str()
        .and_then(|v| v.parse::<IpAddr>().ok())
        .is_some_and(|ip| !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast());
    if !s["tag"].as_str().is_some_and(is_corp_dns_tag)
        || s["type"] != "udp"
        || !ip_ok
        || s["server_port"].as_u64() != Some(53)
        || s["detour"] != singbox::TAG_DIRECT
    {
        return Err("corporate DNS server must be a direct UDP IP literal on port 53".into());
    }
    Ok(())
}

/// 企业 VPN DNS 规则里的域名后缀：规范化小写、非局域网保留后缀、非 IP、非通用 TLD / 公共 DoH。
fn corp_dns_suffix(raw: &str) -> bool {
    let normalized = raw.trim().trim_matches('.').to_ascii_lowercase();
    !normalized.is_empty()
        && normalized == raw
        && !singbox::PRIVATE_DNS_SUFFIXES.contains(&normalized.as_str())
        && normalized.parse::<IpAddr>().is_err()
        && ofvpn_core::rules::check_direct_matcher("domain_suffix", &normalized).is_none()
}

/// 指向 `dns-corp-*` 的 DNS 规则只能是 `{ domain_suffix: [...], action: "route", server }`，
/// 且 `server` 必须是本配置里已校验过的企业 DNS 服务器。
fn corp_dns_rule(r: &Value, corp_tags: &[&str]) -> Result<(), String> {
    keys(r, &["domain_suffix", "action", "server"], "dns.rule.corp")?;
    let suffixes =
        r["domain_suffix"].as_array().filter(|a| !a.is_empty()).ok_or("corporate DNS rule needs a domain_suffix list")?;
    if r["action"] != "route"
        || !r["server"].as_str().is_some_and(|tag| corp_tags.contains(&tag))
        || !suffixes.iter().all(|s| s.as_str().is_some_and(corp_dns_suffix))
    {
        return Err("unsupported corporate DNS rule".into());
    }
    Ok(())
}

fn is_stun_protocol(v: &Value) -> bool {
    v.as_str() == Some("stun") || v.as_array().is_some_and(|a| a.iter().any(|p| p.as_str() == Some("stun")))
}

/// STUN 形状的路由规则：`protocol: stun`，或带 `network` / `port_range`（这两个字段只为
/// STUN UDP 端口规则保留）。
fn is_stun_rule(r: &Value) -> bool {
    is_stun_protocol(&r["protocol"]) || r.get("network").is_some() || r.get("port_range").is_some()
}

fn is_stun_port(n: u64) -> bool {
    STUN_PORTS.contains(&n) || STUN_PORT_RANGE.contains(&n)
}

/// `"lo:hi"` 端口段：必须完全落在 `19302:19309` 内，或恰好是单个 STUN 端口（如 `"3478:3478"`）。
fn is_stun_port_range(v: &Value) -> bool {
    let Some((lo, hi)) = v.as_str().and_then(|s| s.split_once(':')) else {
        return false;
    };
    match (lo.parse::<u64>(), hi.parse::<u64>()) {
        (Ok(lo), Ok(hi)) => {
            lo <= hi
                && ((STUN_PORT_RANGE.contains(&lo) && STUN_PORT_RANGE.contains(&hi))
                    || (lo == hi && STUN_PORTS.contains(&lo)))
        }
        _ => false,
    }
}

/// WebRTC / STUN 防泄漏规则只能把流量送进隧道（`proxy` / `isp-exit`）或直接拒绝，绝不能 `direct`。
fn stun_rule(r: &Value) -> Result<(), String> {
    if is_stun_protocol(&r["protocol"]) {
        keys(r, &["protocol", "action", "outbound"], "route.rule.stun")?;
        let only_stun = r["protocol"].as_str() == Some("stun") || r["protocol"].as_array().is_some_and(|a| a.len() == 1);
        if !only_stun {
            return Err("a STUN rule must match only the stun protocol".into());
        }
    } else {
        keys(r, &["network", "port", "port_range", "action", "outbound"], "route.rule.stun")?;
        let port_ok = |p: &Value| p.as_u64().is_some_and(is_stun_port);
        let ports = match r.get("port") {
            None => true,
            Some(Value::Array(a)) => !a.is_empty() && a.iter().all(port_ok),
            Some(p) => port_ok(p),
        };
        let ranges = match r.get("port_range") {
            None => true,
            Some(Value::Array(a)) => !a.is_empty() && a.iter().all(is_stun_port_range),
            Some(_) => false,
        };
        let has_port = r.get("port").is_some() || r.get("port_range").is_some();
        if r["network"].as_str() != Some("udp") || !ports || !ranges || !has_port {
            return Err("network / port_range are reserved for STUN UDP port rules".into());
        }
    }
    let action = r.get("action").map(Value::as_str);
    let outbound = r.get("outbound").map(Value::as_str);
    let ok = match (action, outbound) {
        (None | Some(Some("route")), Some(Some(o))) => o == singbox::TAG_PROXY || o == singbox::TAG_ISP,
        (Some(Some("reject")), None) => true,
        _ => false,
    };
    if !ok {
        return Err("STUN route rules may only reach a tunnel outbound or reject, never direct".into());
    }
    Ok(())
}

/// 企业 VPN 直连规则：恰好 `{ ip_cidr: [...], outbound: "direct" }`，且每个网段都是本配置
/// TUN 入站里已校验过的 `route_exclude_address` 之一。
fn is_corp_direct_rule(r: &Value, excludes: &[String]) -> bool {
    r.as_object().is_some_and(|o| o.len() == 2)
        && r["outbound"] == singbox::TAG_DIRECT
        && r["ip_cidr"].as_array().is_some_and(|a| {
            !a.is_empty() && a.iter().all(|c| c.as_str().is_some_and(|c| excludes.iter().any(|e| e == c)))
        })
}

/// Restrict the two generated intersections. Child matchers carry no actions or nesting.
fn logical_dns_rule(rule: &Value, split_dns: bool) -> Result<(), String> {
    keys(rule, &["type", "mode", "rules", "action", "server", "rcode"], "dns.rule")?;
    let [first, second] = array(rule, "rules")? else { return Err("expected two logical DNS matchers".into()) };
    if rule["type"] != "logical" || rule["mode"] != "and" {
        return Err("unsupported logical DNS rule".into());
    }
    let domain_or_category = |matcher: &Value| {
        if let Some(tags) = matcher.get("rule_set") {
            keys(matcher, &["rule_set"], "dns.rule.category")?;
            if !ofvpn_core::rules::is_curated_matcher(tags) {
                return Err("unsupported DNS category".into());
            }
            Ok(())
        } else {
            keys(matcher, &["domain", "domain_suffix", "domain_keyword"], "dns.rule.domain")
        }
    };
    if rule["server"] == ofvpn_core::singbox::DNS_REMOTE {
        domain_or_category(first)?;
        keys(second, &["domain", "domain_suffix", "query_type"], "dns.rule.real_ip")?;
        if rule["action"] == "route"
            && rule.get("rcode").is_none()
            && first.as_object().is_some_and(|obj| obj.len() == 1)
            && (second["domain"].is_array() || second["domain_suffix"].is_array())
            && second["query_type"].as_array().is_some_and(|q| q.len() == 2 && q[0] == "A" && q[1] == "AAAA")
        {
            return Ok(());
        }
    } else if split_dns {
        keys(first, &["domain_suffix"], "dns.rule.split_scope")?;
        domain_or_category(second)?;
        let route = rule["action"] == "route"
            && rule["server"] == ofvpn_core::split_tunnel::DNS_TAG
            && rule.get("rcode").is_none();
        let reject = rule["action"] == "predefined" && rule["rcode"] == "NXDOMAIN" && rule.get("server").is_none();
        if (route || reject)
            && first["domain_suffix"].is_array()
            && second.as_object().is_some_and(|obj| obj.len() == 1)
        {
            return Ok(());
        }
    }
    Err("unsupported logical DNS rule".into())
}

/// `inbound`-scoped routing is reserved: the private split may reach `local-split`, a cage may
/// only reach its own paired cage outbound (or reject), and nothing else may be selected at all.
fn inbound_scoped_rule(rule: &Value) -> Result<(), String> {
    let inbound = &rule["inbound"];
    let tags: Vec<&str> = match inbound {
        Value::Array(a) if a.iter().all(Value::is_string) => a.iter().filter_map(Value::as_str).collect(),
        Value::Array(_) => return Err("inbound array must contain only strings".into()),
        Value::String(s) => vec![s.as_str()],
        _ => return Err("inbound must be a string or an array".into()),
    };
    if tags.is_empty() {
        return Err("inbound must not be empty".into());
    }
    let out = rule["outbound"].as_str();
    let action = rule["action"].as_str();
    for tag in tags {
        if let Some(id) = tag.strip_prefix(ofvpn_core::cage::IN_PREFIX).filter(|id| ofvpn_core::cage::valid_id(id)) {
            let want = ofvpn_core::cage::outbound_tag(id);
            let ok = match (action, out) {
                (Some("reject"), None) => true,
                (None, Some(o)) => o == want,
                _ => false,
            };
            if !ok {
                return Err(format!("cage inbound {tag} may only reject or route to {want}"));
            }
        } else if tag == ofvpn_core::cage::TAG_PROBE_IN {
            let ok = match (action, out) {
                (Some("reject"), None) => true,
                (None, Some(o)) => o == ofvpn_core::cage::TAG_PROBE,
                _ => false,
            };
            if !ok {
                return Err("cage-probe-in may only reject or route to cage-probe".into());
            }
        } else if action.is_some() || out != Some(ofvpn_core::split_tunnel::DATA_TAG) {
            return Err("inbound-specific routing is reserved for the private split".into());
        }
    }
    Ok(())
}

// Require the canonical inline form emitted by sing-box generation. Never include
// a submitted key or serialized peer in a diagnostic.
fn inline_key(v: &Value) -> bool {
    v.as_str().is_some_and(|s| s.len() == 44 && wireguard::normalize_key(s, "key").is_ok_and(|k| k == s))
}

fn wireguard_peer(peer: &Value) -> Result<(), String> {
    keys(
        peer,
        &[
            "address",
            "port",
            "public_key",
            "pre_shared_key",
            "allowed_ips",
            "reserved",
            "persistent_keepalive_interval",
        ],
        "wireguard.peer",
    )?;
    let positive_u16 = |v: &Value| v.as_u64().is_some_and(|n| (1..=65535).contains(&n));
    if !peer["address"].as_str().is_some_and(|s| s.parse::<IpAddr>().is_ok())
        || !positive_u16(&peer["port"])
        || !inline_key(&peer["public_key"])
        || peer.get("pre_shared_key").is_some_and(|k| !inline_key(k))
        || peer.get("persistent_keepalive_interval").is_some_and(|k| !positive_u16(k))
    {
        return Err("invalid WireGuard peer".into());
    }
    let allowed = array(peer, "allowed_ips")?;
    if allowed.is_empty()
        || !allowed
            .iter()
            .all(|ip| ip.as_str().is_some_and(|s| wireguard::normalize_cidr(s).is_ok_and(|cidr| cidr == s)))
    {
        return Err("invalid WireGuard allowed IPs".into());
    }
    if peer.get("reserved").is_some() {
        let bytes = array(peer, "reserved")?;
        if bytes.len() != 3 || !bytes.iter().all(|b| b.as_u64().is_some_and(|v| v <= 255)) {
            return Err("invalid WireGuard reserved bytes".into());
        }
    }
    Ok(())
}

/// Only the app's userspace endpoints may run under SYSTEM. In particular no system
/// device, listener, interface binding, path, resolver or arbitrary dial options.
fn wireguard_endpoints(config: &Value) -> Result<(), String> {
    let endpoints = array(config, "endpoints")?;
    if endpoints.is_empty() {
        return Err("expected a nonempty endpoints list".into());
    }
    for ep in endpoints {
        keys(ep, &["type", "tag", "address", "private_key", "mtu", "peers", "detour"], "endpoint")?;
        let tag = ep["tag"].as_str().ok_or("missing endpoint tag")?;
        if ep["type"] != "wireguard"
            || matches!(tag, "" | "." | "..")
            || tag.trim() != tag
            || tag.contains(char::is_control)
            || !inline_key(&ep["private_key"])
        {
            return Err("invalid WireGuard endpoint".into());
        }
        if tag == singbox::TAG_ISP {
            // Only the configured exit can dial through the main or a named entry group.
            let detour = ep["detour"].as_str().ok_or("missing WireGuard exit detour")?;
            if config["route"]["final"] != singbox::TAG_ISP
                || !(detour == singbox::TAG_PROXY || detour.strip_prefix("group-").is_some_and(|id| !id.is_empty()))
                || !array(config, "outbounds")?
                    .iter()
                    .any(|o| o["tag"] == detour && matches!(o["type"].as_str(), Some("selector" | "urltest")))
            {
                return Err("invalid WireGuard exit detour".into());
            }
        } else if singbox::is_reserved_node_tag(tag) || ep.get("detour").is_some() {
            return Err("invalid WireGuard entry tag or detour".into());
        }
        if let Some(mtu) = ep.get("mtu") {
            if !mtu.as_u64().and_then(|n| u32::try_from(n).ok()).is_some_and(|n| wireguard::MTU_RANGE.contains(&n)) {
                return Err("invalid WireGuard MTU".into());
            }
        }
        let addresses = array(ep, "address")?
            .iter()
            .map(|a| a.as_str().map(str::to_owned).ok_or("invalid WireGuard address"))
            .collect::<Result<Vec<_>, _>>()?;
        if !wireguard::normalize_local_addresses(&addresses).is_ok_and(|list| list == addresses) {
            return Err("invalid WireGuard local addresses".into());
        }
        let peers = array(ep, "peers")?;
        if !(1..=wireguard::MAX_PEERS).contains(&peers.len()) {
            return Err("invalid WireGuard peer count".into());
        }
        for peer in peers {
            wireguard_peer(peer)?;
        }
    }
    Ok(())
}

pub fn validate(config: &Value) -> Result<(), String> {
    keys(config, &["log", "dns", "inbounds", "outbounds", "endpoints", "route", "experimental"], "$")?;
    if config.get("endpoints").is_some() {
        wireguard_endpoints(config)?;
    }
    optional(config, "log", &["level", "timestamp", "disabled"], "$")?;
    optional(config, "experimental", &["cache_file", "clash_api"], "$")?;
    let exp = &config["experimental"];
    optional(exp, "cache_file", &["enabled", "path", "store_fakeip"], "$.experimental")?;
    if exp["cache_file"].get("path").is_some_and(|p| p != "cache.db") {
        return Err("cache_file.path must be cache.db".into());
    }
    optional(
        exp,
        "clash_api",
        &["external_controller", "secret", "access_control_allow_origin", "access_control_allow_private_network"],
        "$.experimental",
    )?;

    let mut corp_excludes: Vec<String> = Vec::new();
    for i in array(config, "inbounds")? {
        keys(
            i,
            &[
                "type",
                "tag",
                "interface_name",
                "address",
                "mtu",
                "auto_route",
                "strict_route",
                "stack",
                "listen",
                "listen_port",
                "route_address",
                "route_exclude_address",
            ],
            "inbound",
        )?;
        if i["type"] == "tun" && i.get("interface_name").is_some_and(|n| n != "ofVPN") {
            return Err("tun interface_name must be ofVPN".into());
        }
        if let Some(excludes) = i.get("route_exclude_address") {
            if i["type"] != "tun" {
                return Err("route_exclude_address is only allowed on the tun inbound".into());
            }
            let tun_v6 = i["address"]
                .as_array()
                .is_some_and(|a| a.iter().any(|x| x.as_str().is_some_and(|s| s.contains(':'))));
            corp_excludes.extend(route_exclude(excludes, tun_v6)?);
        }
    }
    for o in array(config, "outbounds")? {
        keys(
            o,
            &[
                "type",
                "tag",
                "server",
                "server_port",
                "uuid",
                "flow",
                "packet_encoding",
                "tls",
                "transport",
                "password",
                "username",
                "security",
                "alter_id",
                "method",
                "congestion_control",
                "udp_relay_mode",
                "obfs",
                "up_mbps",
                "down_mbps",
                "server_ports",
                "hop_interval",
                "idle_session_check_interval",
                "idle_session_timeout",
                "min_idle_session",
                "outbounds",
                "default",
                "interrupt_exist_connections",
                "url",
                "interval",
                "tolerance",
                "detour",
                "domain_resolver",
                "bind_interface",
            ],
            "outbound",
        )?;
        resolver(o, "domain_resolver")?;
        optional(
            o,
            "tls",
            &[
                "enabled",
                "server_name",
                "alpn",
                "insecure",
                "utls",
                "reality",
                "certificate_public_key_sha256",
                "certificate_sha256",
            ],
            "outbound",
        )?;
        let tls = &o["tls"];
        optional(tls, "utls", &["enabled", "fingerprint"], "outbound.tls")?;
        optional(tls, "reality", &["enabled", "public_key", "short_id"], "outbound.tls")?;
        optional(o, "obfs", &["type", "password"], "outbound")?;
        optional(
            o,
            "transport",
            &["type", "host", "path", "headers", "max_early_data", "early_data_header_name", "service_name"],
            "outbound",
        )?;
        optional(&o["transport"], "headers", &["Host"], "outbound.transport")?;
    }

    optional(config, "dns", &["servers", "rules", "final"], "$")?;
    let dns_servers = array(&config["dns"], "servers")?;
    let mut corp_tags: Vec<&str> = Vec::new();
    for s in dns_servers {
        if let Some(tag) = s["tag"].as_str().filter(|t| t.starts_with(CORP_DNS_PREFIX)) {
            corp_dns_server(s)?;
            if corp_tags.contains(&tag) {
                return Err(format!("duplicate corporate DNS server {tag}"));
            }
            corp_tags.push(tag);
            continue;
        }
        keys(
            s,
            &[
                "type",
                "tag",
                "server",
                "server_port",
                "path",
                "detour",
                "inet4_range",
                "inet6_range",
                "domain_resolver",
                "bind_interface",
            ],
            "dns.server",
        )?;
        resolver(s, "domain_resolver")?;
    }
    if names_corp_dns(&config["dns"]["final"]) {
        return Err("a corporate DNS server must never be the default resolver".into());
    }
    let split_dns = dns_servers.iter().any(|server| server["tag"] == ofvpn_core::split_tunnel::DNS_TAG);
    for r in array(&config["dns"], "rules")? {
        if r.get("type").is_some() {
            logical_dns_rule(r, split_dns)?;
            continue;
        }
        if names_corp_dns(&r["server"]) {
            corp_dns_rule(r, &corp_tags)?;
            continue;
        }
        keys(
            r,
            &[
                "domain",
                "domain_suffix",
                "domain_keyword",
                "query_type",
                "rule_set",
                "action",
                "server",
                "rcode",
            ],
            "dns.rule",
        )?;
        if r.get("action").is_some_and(|a| !matches!(a.as_str(), Some("route" | "predefined"))) {
            return Err("unsupported DNS action".into());
        }
    }
    optional(
        config,
        "route",
        &["rules", "rule_set", "final", "auto_detect_interface", "default_domain_resolver", "find_process"],
        "$",
    )?;
    resolver(&config["route"], "default_domain_resolver")?;
    for r in array(&config["route"], "rules")? {
        keys(
            r,
            &[
                "inbound",
                "domain",
                "domain_suffix",
                "domain_keyword",
                "ip_cidr",
                "ip_is_private",
                "ip_version",
                "process_name",
                "process_path",
                "port",
                "port_range",
                "network",
                "protocol",
                "rule_set",
                "action",
                "outbound",
                "server",
                "strategy",
            ],
            "route.rule",
        )?;
        if is_stun_rule(r) {
            stun_rule(r)?;
            continue;
        }
        if is_corp_direct_rule(r, &corp_excludes) {
            continue;
        }
        if names_corp_dns(&r["server"]) {
            return Err("route rules must not resolve through a corporate DNS server".into());
        }
        if r.get("inbound").is_some() {
            inbound_scoped_rule(r)?;
        }
        if r.get("action")
            .is_some_and(|a| !matches!(a.as_str(), Some("route" | "reject" | "sniff" | "hijack-dns" | "resolve")))
        {
            return Err("unsupported route action".into());
        }
        if let Some(strategy) = r.get("strategy") {
            if strategy.as_str() != Some("ipv4_only") || r["action"].as_str() != Some("resolve") {
                return Err("route.rule strategy must be ipv4_only on a resolve action".into());
            }
        }
    }
    for r in array(&config["route"], "rule_set")? {
        keys(r, &["type", "tag", "format", "path"], "route.rule_set")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn real_ip_rule_does_not_allow_hidden_dns_forwarding() {
        let real = json!({
            "type":"logical", "mode":"and", "action":"route", "server":"dns-remote",
            "rules":[{"domain":["app.example"]},{"domain":["app.example"],"query_type":["A","AAAA"]}]
        });
        assert!(validate(&json!({"dns":{"rules":[real.clone()]}})).is_ok());
        let mut outside = real.clone();
        outside["server"] = json!("dns-cn");
        assert!(validate(&json!({"dns":{"rules":[outside]}})).is_err());
        let mut nested = real;
        nested["rules"][0]["server"] = json!("dns-cn");
        assert!(validate(&json!({"dns":{"rules":[nested]}})).is_err());
    }

    #[test]
    fn cage_rules_may_only_reach_their_own_outbound() {
        let ok = json!({"route":{"rules":[
            {"inbound":["cage-in-claude"],"protocol":"dns","outbound":"cage-out-claude"},
            {"inbound":["cage-in-claude"],"protocol":"quic","action":"reject"},
            {"inbound":["cage-in-claude"],"ip_version":6,"action":"reject"},
            {"inbound":["cage-in-claude"],"outbound":"cage-out-claude"},
            {"inbound":["cage-probe-in"],"outbound":"cage-probe"},
        ]}});
        assert!(validate(&ok).is_ok(), "{:?}", validate(&ok));
        for bad in [
            json!({"route":{"rules":[{"inbound":["cage-in-claude"],"outbound":"direct"}]}}),
            json!({"route":{"rules":[{"inbound":["cage-in-claude"],"outbound":"proxy"}]}}),
            json!({"route":{"rules":[{"inbound":["cage-in-claude"],"outbound":"cage-out-other"}]}}),
            json!({"route":{"rules":[{"inbound":["cage-in-claude"],"action":"route","outbound":"cage-out-claude"}]}}),
            json!({"route":{"rules":[{"inbound":["cage-in-claude"],"action":"sniff"}]}}),
            json!({"route":{"rules":[{"inbound":["cage-probe-in"],"outbound":"proxy"}]}}),
            json!({"route":{"rules":[{"inbound":["tun-in"],"outbound":"cage-out-claude"}]}}),
            json!({"route":{"rules":[{"inbound":["cage-in-Bad"],"outbound":"cage-out-Bad"}]}}),
            json!({"route":{"rules":[{"inbound":[],"outbound":"cage-out-claude"}]}}),
        ] {
            assert!(validate(&bad).is_err(), "{bad}");
        }
        // the private split keeps its own reservation (and may not smuggle actions)
        assert!(validate(&json!({"route":{"rules":[{"inbound":["tun-in"],"outbound":"local-split"}]}})).is_ok());
        assert!(validate(&json!({"route":{"rules":[{"inbound":["tun-in"],"outbound":"direct"}]}})).is_err());
        for bad_split in [
            json!({"route":{"rules":[{"inbound":["tun-in"],"outbound":"local-split","action":"hijack-dns"}]}}),
            json!({"route":{"rules":[{"inbound":["tun-in"],"outbound":"local-split","action":"sniff"}]}}),
            json!({"route":{"rules":[{"inbound":["tun-in"],"outbound":"local-split","action":"resolve"}]}}),
            json!({"route":{"rules":[{"inbound":["tun-in"],"outbound":"local-split","action":"reject"}]}}),
        ] {
            assert!(validate(&bad_split).is_err(), "{bad_split}");
        }
    }

    #[test]
    fn privileged_and_future_fields_are_rejected_at_every_boundary() {
        for c in [
            json!({"ntp":{"enabled":true,"write_to_system":true}}),
            json!({"certificate":{}}),
            json!({"experimental":{"debug":{"listen":"0.0.0.0:6060"}}}),
            json!({"experimental":{"v2ray_api":{}}}),
            json!({"outbounds":[{"type":"trojan","tls":{"key_path":"x"}}]}),
            json!({"outbounds":[{"type":"trojan","netns":"x"}]}),
            json!({"inbounds":[{"type":"tun","exclude_interface":["Ethernet"]}]}),
            json!({"route":{"rules":[{"action":"bypass"}]}}),
            json!({"dns":{"rules":[{"domain_suffix":["chatgpt.com"],"server":"dns-remote","strategy":"ipv4_only"}]}}),
            json!({"route":{"rules":[{"domain_suffix":["chatgpt.com"],"outbound":"us-1","strategy":"ipv4_only"}]}}),
            json!({"experimental":{"cache_file":{"path":"protect.json"}}}),
        ] {
            assert!(validate(&c).is_err(), "{c}");
        }
    }

    #[test]
    fn allows_anytls_idle_fields_and_httpupgrade_transport_host() {
        let cfg = json!({
            "outbounds": [
                {
                    "type": "anytls",
                    "tag": "any-1",
                    "server": "198.51.100.21",
                    "server_port": 443,
                    "password": "demo-pass",
                    "idle_session_check_interval": "30s",
                    "idle_session_timeout": "45s",
                    "min_idle_session": 2,
                    "tls": { "enabled": true, "server_name": "any.example.test" }
                },
                {
                    "type": "vless",
                    "tag": "hu-1",
                    "server": "198.51.100.20",
                    "server_port": 443,
                    "uuid": ofvpn_core::test_fixtures::fx("[[fake:uuid]]"),
                    "tls": { "enabled": true, "server_name": "hu.example.test" },
                    "transport": { "type": "httpupgrade", "host": "cdn.example.test", "path": "/up" }
                }
            ]
        });
        assert!(validate(&cfg).is_ok(), "{:?}", validate(&cfg));
    }

    /// 生成器为分流模式企业 VPN 产出的配置片段：排除路由 + 内网 DNS + 直连规则 + STUN 规则。
    fn corp_cfg() -> Value {
        json!({
            "inbounds": [{
                "type": "tun", "tag": "tun-in", "interface_name": "ofVPN",
                "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                "auto_route": true, "strict_route": true,
                "route_exclude_address": ["10.20.0.0/16", "203.0.113.7/32", "fd12:3456::/48"]
            }],
            "dns": {
                "servers": [
                    { "type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": "proxy" },
                    { "type": "udp", "tag": "dns-corp-0", "server": "10.20.0.53", "server_port": 53, "detour": "direct" }
                ],
                "rules": [
                    { "domain_suffix": ["corp.example.com", "intra.example.net"], "action": "route", "server": "dns-corp-0" }
                ],
                "final": "dns-remote"
            },
            "route": {
                "rules": [
                    { "action": "sniff" },
                    { "ip_cidr": ["10.20.0.0/16"], "outbound": "direct" },
                    { "protocol": "stun", "outbound": "proxy" },
                    { "network": "udp", "port": [3478, 3479, 5349], "outbound": "proxy" },
                    { "network": "udp", "port_range": ["19302:19309"], "outbound": "proxy" }
                ],
                "final": "proxy"
            }
        })
    }

    #[test]
    fn accepts_generated_corp_vpn_and_stun_rules() {
        let cfg = corp_cfg();
        assert!(validate(&cfg).is_ok(), "{:?}", validate(&cfg));
        // isp-exit 也是隧道出站；拒绝同样安全
        for ok in [
            json!({ "protocol": "stun", "outbound": "isp-exit" }),
            json!({ "protocol": ["stun"], "action": "route", "outbound": "proxy" }),
            json!({ "protocol": "stun", "action": "reject" }),
            json!({ "network": "udp", "port": [3478, 3479, 5349], "outbound": "isp-exit" }),
            json!({ "network": "udp", "port": 3478, "action": "reject" }),
            json!({ "network": "udp", "port_range": ["19302:19309", "3478:3478"], "outbound": "isp-exit" }),
        ] {
            let mut c = corp_cfg();
            c["route"]["rules"].as_array_mut().unwrap().push(ok.clone());
            assert!(validate(&c).is_ok(), "{ok}: {:?}", validate(&c));
        }
        // 没有企业 VPN 时不带任何新字段，照样通过
        let mut plain = corp_cfg();
        plain["inbounds"][0].as_object_mut().unwrap().remove("route_exclude_address");
        plain["dns"]["servers"].as_array_mut().unwrap().pop();
        plain["dns"]["rules"] = json!([]);
        plain["route"]["rules"].as_array_mut().unwrap().remove(1);
        assert!(validate(&plain).is_ok(), "{:?}", validate(&plain));
    }

    #[test]
    fn route_exclude_address_must_be_safe_canonical_cidrs_on_the_tun() {
        for bad in [
            json!("10.20.0.0/16"),
            json!(["0.0.0.0/0"]),
            json!(["128.0.0.0/1"]),
            json!(["::/0"]),
            json!(["127.0.0.0/8"]),
            json!(["127.0.0.1/32"]),
            json!(["::1/128"]),
            json!(["172.19.0.0/30"]),
            json!(["172.19.0.0/16"]),
            json!(["fdfe:dcba:9876::/48"]),
            json!(["not-a-cidr"]),
            json!(["10.20.0.1/16"]),
            json!(["10.0.0.0/33"]),
            json!([42]),
            json!([["10.20.0.0/16"]]),
        ] {
            let mut c = corp_cfg();
            c["inbounds"][0]["route_exclude_address"] = bad.clone();
            c["route"]["rules"].as_array_mut().unwrap().remove(1);
            assert!(validate(&c).is_err(), "{bad}");
        }
        // 只允许出现在 TUN 入站上
        let mixed = json!({ "inbounds": [{
            "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 17890,
            "route_exclude_address": ["10.20.0.0/16"]
        }]});
        assert!(validate(&mixed).is_err());
        // IPv6 关闭（TUN 没有 IPv6 地址）时不能排除 IPv6 网段
        let mut v4_only = corp_cfg();
        v4_only["inbounds"][0]["address"] = json!(["172.19.0.1/30"]);
        assert!(validate(&v4_only).is_err());
        v4_only["inbounds"][0]["route_exclude_address"] = json!(["10.20.0.0/16", "203.0.113.7/32"]);
        assert!(validate(&v4_only).is_ok(), "{:?}", validate(&v4_only));
    }

    #[test]
    fn corp_dns_servers_are_strict_direct_udp_ip_literals() {
        let server = |patch: Value| {
            let mut c = corp_cfg();
            for (k, v) in patch.as_object().unwrap() {
                if v.is_null() {
                    c["dns"]["servers"][1].as_object_mut().unwrap().remove(k);
                } else {
                    c["dns"]["servers"][1][k] = v.clone();
                }
            }
            c
        };
        assert!(validate(&server(json!({}))).is_ok());
        assert!(validate(&server(json!({ "server": "fd12:3456::53" }))).is_ok());
        for bad in [
            json!({ "type": "https" }),
            json!({ "type": "tcp" }),
            json!({ "server": "corp-dns.example.com" }),
            json!({ "server": "127.0.0.1" }),
            json!({ "server": "::1" }),
            json!({ "server": "0.0.0.0" }),
            json!({ "server": "224.0.0.251" }),
            json!({ "server_port": 5353 }),
            json!({ "server_port": null }),
            json!({ "detour": "proxy" }),
            json!({ "detour": null }),
            json!({ "bind_interface": "Ethernet" }),
            json!({ "domain_resolver": "dns-remote" }),
            json!({ "path": "/dns-query" }),
            json!({ "tag": "dns-corp-x" }),
            json!({ "tag": "dns-corp-" }),
        ] {
            assert!(validate(&server(bad.clone())).is_err(), "{bad}");
        }
        // 同名服务器不允许重复定义
        let mut dup = corp_cfg();
        let again = dup["dns"]["servers"][1].clone();
        dup["dns"]["servers"].as_array_mut().unwrap().push(again);
        assert!(validate(&dup).is_err());
    }

    #[test]
    fn corp_dns_is_only_reachable_through_explicit_suffix_rules() {
        for bad in [
            json!({ "domain_suffix": ["corp.example.com"], "action": "predefined", "server": "dns-corp-0" }),
            json!({ "domain_suffix": ["corp.example.com"], "server": "dns-corp-0" }),
            json!({ "domain_suffix": ["corp.example.com"], "action": "route", "server": "dns-corp-9" }),
            json!({ "domain_suffix": [], "action": "route", "server": "dns-corp-0" }),
            json!({ "domain": ["corp.example.com"], "action": "route", "server": "dns-corp-0" }),
            json!({ "domain_suffix": ["corp.example.com"], "query_type": ["A"], "action": "route", "server": "dns-corp-0" }),
            json!({ "query_type": ["A", "AAAA"], "action": "route", "server": "dns-corp-0" }),
            json!({ "rule_set": ["geosite-cn"], "action": "route", "server": "dns-corp-0" }),
            json!({ "domain_suffix": ["local"], "action": "route", "server": "dns-corp-0" }),
            json!({ "domain_suffix": [""], "action": "route", "server": "dns-corp-0" }),
            json!({ "domain_suffix": ["Corp.Example.com"], "action": "route", "server": "dns-corp-0" }),
            json!({ "domain_suffix": ["10.20.0.1"], "action": "route", "server": "dns-corp-0" }),
            json!({ "domain_suffix": "corp.example.com", "action": "route", "server": "dns-corp-0" }),
            json!({
                "type":"logical", "mode":"and", "action":"route", "server":"dns-corp-0",
                "rules":[{"domain_suffix":["corp.example.com"]},{"domain":["a.corp.example.com"]}]
            }),
        ] {
            let mut c = corp_cfg();
            c["dns"]["rules"] = json!([bad.clone()]);
            assert!(validate(&c).is_err(), "{bad}");
        }
        // 永远不能充当默认解析器
        let mut c = corp_cfg();
        c["dns"]["final"] = json!("dns-corp-0");
        assert!(validate(&c).is_err());
        let mut c = corp_cfg();
        c["route"]["default_domain_resolver"] = json!({ "server": "dns-corp-0" });
        assert!(validate(&c).is_err());
        let mut c = corp_cfg();
        c["route"]["default_domain_resolver"] = json!("dns-corp-0");
        assert!(validate(&c).is_err());
        let mut c = corp_cfg();
        c["outbounds"] = json!([{ "type": "trojan", "tag": "n1", "server": "node.example", "server_port": 443,
            "password": "x", "domain_resolver": { "server": "dns-corp-0" } }]);
        assert!(validate(&c).is_err());
        let mut c = corp_cfg();
        c["route"]["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "domain_suffix": ["corp.example.com"], "action": "resolve", "server": "dns-corp-0" }));
        assert!(validate(&c).is_err());
    }

    #[test]
    fn stun_rules_never_go_direct() {
        for bad in [
            json!({ "protocol": "stun", "outbound": "direct" }),
            json!({ "protocol": ["stun"], "outbound": "direct" }),
            json!({ "protocol": "stun", "action": "route", "outbound": "direct" }),
            json!({ "protocol": "stun", "outbound": "local-split" }),
            json!({ "protocol": "stun", "outbound": "cage-out-claude" }),
            json!({ "protocol": "stun" }),
            json!({ "protocol": "stun", "action": "sniff" }),
            json!({ "protocol": "stun", "action": "reject", "outbound": "proxy" }),
            json!({ "protocol": ["stun", "quic"], "outbound": "proxy" }),
            json!({ "protocol": "stun", "ip_cidr": ["10.0.0.0/8"], "outbound": "proxy" }),
            json!({ "inbound": ["tun-in"], "protocol": "stun", "outbound": "local-split" }),
            json!({ "network": "udp", "port": [3478, 3479, 5349], "outbound": "direct" }),
            json!({ "network": "udp", "port_range": ["19302:19309"], "outbound": "direct" }),
            json!({ "network": "udp", "port": [53], "outbound": "proxy" }),
            json!({ "network": "udp", "port": [3478, 443], "outbound": "proxy" }),
            json!({ "network": "udp", "port": [], "outbound": "proxy" }),
            json!({ "network": "udp", "outbound": "proxy" }),
            json!({ "network": "udp", "port_range": ["1:65535"], "outbound": "proxy" }),
            json!({ "network": "udp", "port_range": ["19300:19309"], "outbound": "proxy" }),
            json!({ "network": "udp", "port_range": [":19309"], "outbound": "proxy" }),
            json!({ "network": "udp", "port_range": ["19309:19302"], "outbound": "proxy" }),
            json!({ "network": "udp", "port_range": "19302:19309", "outbound": "proxy" }),
            json!({ "network": "tcp", "port": [3478], "outbound": "proxy" }),
            json!({ "network": "udp", "port": [3478], "ip_cidr": ["203.0.113.0/24"], "outbound": "proxy" }),
            json!({ "port_range": ["19302:19309"], "outbound": "proxy" }),
        ] {
            let mut c = corp_cfg();
            c["route"]["rules"].as_array_mut().unwrap().push(bad.clone());
            assert!(validate(&c).is_err(), "{bad}");
        }
    }

    #[test]
    fn corp_direct_rule_matches_validated_excludes() {
        let cfg = corp_cfg();
        assert!(is_corp_direct_rule(&cfg["route"]["rules"][1], &["10.20.0.0/16".to_string()]));
        let excludes = vec!["10.20.0.0/16".to_string(), "203.0.113.7/32".to_string()];
        let both = json!({ "ip_cidr": ["10.20.0.0/16", "203.0.113.7/32"], "outbound": "direct" });
        assert!(is_corp_direct_rule(&both, &excludes));
        // 不在排除列表里的网段、额外匹配条件或其他出站都不算企业 VPN 直连规则
        for not_corp in [
            json!({ "ip_cidr": ["10.30.0.0/16"], "outbound": "direct" }),
            json!({ "ip_cidr": ["10.20.0.0/16", "10.30.0.0/16"], "outbound": "direct" }),
            json!({ "ip_cidr": [], "outbound": "direct" }),
            json!({ "ip_cidr": ["10.20.0.0/16"], "port": [443], "outbound": "direct" }),
            json!({ "ip_cidr": ["10.20.0.0/16"], "outbound": "proxy" }),
        ] {
            assert!(!is_corp_direct_rule(&not_corp, &excludes), "{not_corp}");
        }
        assert!(!is_corp_direct_rule(&cfg["route"]["rules"][1], &[]));
    }
}

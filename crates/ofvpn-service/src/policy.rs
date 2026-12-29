//! The SYSTEM process only accepts the configuration dialect produced by this application.
//! sing-box's own `check` accepts additional privileged features; it is not our policy boundary.

use ofvpn_core::{singbox, wireguard};
use serde_json::Value;
use std::net::IpAddr;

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
    }
    Ok(())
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
            ],
            "inbound",
        )?;
        if i["type"] == "tun" && i.get("interface_name").is_some_and(|n| n != "ofVPN") {
            return Err("tun interface_name must be ofVPN".into());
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
    for s in dns_servers {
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
    let split_dns = dns_servers.iter().any(|server| server["tag"] == ofvpn_core::split_tunnel::DNS_TAG);
    for r in array(&config["dns"], "rules")? {
        if r.get("type").is_some() {
            logical_dns_rule(r, split_dns)?;
            continue;
        }
        keys(
            r,
            &["domain", "domain_suffix", "domain_keyword", "query_type", "rule_set", "action", "server", "rcode"],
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
                "protocol",
                "rule_set",
                "action",
                "outbound",
                "server",
                "strategy",
            ],
            "route.rule",
        )?;
        if r.get("inbound").is_some() {
            inbound_scoped_rule(r)?;
        }
        if r.get("action")
            .is_some_and(|a| !matches!(a.as_str(), Some("route" | "reject" | "sniff" | "hijack-dns" | "resolve")))
        {
            return Err("unsupported route action".into());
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
}

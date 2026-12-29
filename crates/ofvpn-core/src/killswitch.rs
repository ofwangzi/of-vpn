//! Kill switch.
//!
//! Layer 1 (implemented): sing-box TUN with `auto_route` + `strict_route`, and proxy groups
//! with no `direct` member. While the core runs, nothing bypasses the tunnel except
//! private/LAN and CN-direct traffic decided by route rules, and if every node is down traffic
//! fails closed instead of going direct.
//!
//! Layer 2 (implemented in `ofvpn-service` — `fwplan` + `wfp`; needs Windows testing): if the
//! core process dies, Windows removes the TUN routes and traffic would flow normally. The
//! elevated service therefore (a) restarts the core with backoff and (b) keeps WFP block filters
//! armed while "connected" state is desired, removed only on explicit user disconnect or service
//! stop. See docs/DESIGN.md.
//!
//! System proxy only (P0-2, no TUN inbound): neither layer applies. Apps that ignore the system
//! proxy (and UDP) never enter the core, so the service does not arm WFP for such a config;
//! proxy-aware apps fail closed on their own (the system proxy keeps pointing at the dead
//! loopback port until the user disconnects). The UI says so before the mode can be chosen.
//!
//! [`audit`] checks a generated config for kill-switch invariants (used in tests and before
//! handing a config to the core), including the DNS invariants of [`audit_dns`].

use crate::cage;
use crate::netguard;
use crate::rules;
use crate::singbox::{PRIVATE_DNS_SUFFIXES, TAG_AUTO, TAG_DIRECT, TAG_PROXY};
use crate::split_tunnel;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

/// DNS server types that never send a query anywhere.
const OFFLINE_DNS_TYPES: &[&str] = &["fakeip", "hosts"];
/// Rule sets whose matches may be resolved outside the tunnel (the CN split; that traffic is
/// routed direct anyway).
const DIRECT_DNS_RULE_SETS: &[&str] = &["geosite-cn"];
/// Keys of a DNS rule that belong to its action, not its matcher.
const DNS_ACTION_KEYS: &[&str] = &[
    "action",
    "server",
    "strategy",
    "disable_cache",
    "rewrite_ttl",
    "client_subnet",
    "method",
    "no_drop",
    "rcode",
    "answer",
    "ns",
    "extra",
];

/// Returns a list of violated invariants (empty = OK).
pub fn audit(config: &Value) -> Vec<String> {
    audit_with(config, false)
}

/// [`audit`] with the user's explicit 允许局域网连接 choice. `allow_lan` only relaxes one thing:
/// the mixed (system-proxy) listener may bind the wildcard address so phones / consoles on the
/// LAN can use it. The TUN inbound and the clash_api stay loopback-only, and a specific LAN
/// address is still refused (that would silently expose the proxy to one network only).
pub fn audit_with(config: &Value, allow_lan: bool) -> Vec<String> {
    let mut v = audit_inbounds(config, allow_lan);
    let split_result = match strip_valid_corp_dns_for_split_audit(config) {
        Some(filtered) => split_tunnel::audit(&filtered),
        None => split_tunnel::audit(config),
    };
    if let Err(e) = split_result {
        v.push(e);
    }
    v.extend(audit_outbounds(config));
    let fin = config["route"]["final"].as_str().unwrap_or("");
    if !OutboundGraph::new(config).tunnel(fin, false) {
        v.push("route.final does not resolve exclusively to tunnel outbounds".into());
    }
    if let Err(e) = audit_rule_sets(config) {
        v.push(e);
    }
    v.extend(audit_routes(config));
    v.extend(audit_groups(config));
    v.extend(audit_cages(config));
    v.extend(audit_dns_routing(config));
    v.extend(audit_dns(config));
    v
}

/// The direct-DNS exception depends on the identity of geosite-cn. Pinning file contents
/// alone doesn't bind them to the tag used in a matcher. Check that binding here, before
/// the service checks the install directory and opens the files.
fn audit_rule_sets(config: &Value) -> Result<(), String> {
    let mut declared = HashSet::new();
    if let Some(sets) = config["route"].get("rule_set") {
        for set in sets.as_array().ok_or("invalid rule set list")? {
            let tag = set["tag"].as_str().ok_or("missing rule set tag")?;
            let path = set["path"].as_str().ok_or("missing rule set path")?;
            let name =
                std::path::Path::new(path).file_name().and_then(|s| s.to_str()).ok_or("invalid rule set path")?;
            let bundled = matches!(name, "geosite-cn.srs" | "geoip-cn.srs")
                || rules::CURATED.iter().any(|def| def.files.contains(&name));
            if !bundled {
                return Err("not a pinned rule set".into());
            }
            if set["type"] != "local"
                || set["format"] != "binary"
                || name.strip_suffix(".srs") != Some(tag)
                || !declared.insert(tag)
            {
                return Err("invalid or duplicate bundled rule set binding".into());
            }
        }
    }
    let route = config["route"]["rules"].as_array().into_iter().flatten();
    let dns = config["dns"]["rules"].as_array().into_iter().flatten();
    for rule in route.chain(dns) {
        // The only nested matchers in our dialect are the children of logical DNS rules.
        for matcher in std::iter::once(rule).chain(rule["rules"].as_array().into_iter().flatten()) {
            if let Some(tags) = matcher.get("rule_set") {
                if !tags.as_array().is_some_and(|a| {
                    !a.is_empty() && a.iter().all(|t| t.as_str().is_some_and(|s| declared.contains(s)))
                }) {
                    return Err("empty or undeclared rule set matcher".into());
                }
            }
        }
    }
    Ok(())
}

/// Resolve identities, rather than trusting names such as `direct` or `auto`. The depth bound
/// also rejects cycles / attacker-controlled deep chains without risking a stack overflow.
struct OutboundGraph<'a> {
    nodes: HashMap<&'a str, &'a Value>,
}

impl<'a> OutboundGraph<'a> {
    fn new(config: &'a Value) -> Self {
        Self {
            nodes: config["outbounds"]
                .as_array()
                .into_iter()
                .flatten()
                // WireGuard nodes are sing-box endpoints; their tags are referenced like outbounds.
                .chain(config["endpoints"].as_array().into_iter().flatten())
                .filter_map(|o| o["tag"].as_str().map(|tag| (tag, o)))
                .collect(),
        }
    }

    fn tunnel(&self, tag: &str, secure_only: bool) -> bool {
        self.walk(tag, secure_only, &mut HashSet::new(), 0)
    }

    fn walk(&self, tag: &str, secure_only: bool, seen: &mut HashSet<String>, depth: usize) -> bool {
        if depth >= 32 || !seen.insert(tag.to_string()) {
            return false;
        }
        let result = self.nodes.get(tag).is_some_and(|o| {
            let ty = o["type"].as_str().unwrap_or("");
            let secure = o["tls"]["insecure"] != true && (ty != "vless" || o["tls"]["enabled"] == true);
            if secure_only && !secure {
                return false;
            }
            let members_ok = if matches!(ty, "selector" | "urltest") {
                o["outbounds"].as_array().is_some_and(|members| {
                    !members.is_empty()
                        && members
                            .iter()
                            .all(|m| m.as_str().is_some_and(|t| self.walk(t, secure_only, seen, depth + 1)))
                })
            } else {
                matches!(ty, "vless" | "hysteria2" | "vmess" | "trojan" | "shadowsocks" | "tuic" | "anytls")
                    || (matches!(ty, "socks" | "http") && o["detour"].is_string())
                    || (ty == "wireguard" && wireguard_peers_pinned(o))
            };
            members_ok
                && match o.get("detour") {
                    None => true,
                    Some(d) => d.as_str().is_some_and(|t| self.walk(t, secure_only, seen, depth + 1)),
                }
        });
        seen.remove(tag);
        result
    }
}

// The client must pin every endpoint address before handing the config to sing-box.
fn wireguard_peers_pinned(endpoint: &Value) -> bool {
    endpoint["peers"].as_array().is_some_and(|peers| {
        !peers.is_empty()
            && peers.iter().all(|p| {
                p["address"].as_str().is_some_and(|s| s.parse::<IpAddr>().is_ok())
                    && p["port"].as_u64().is_some_and(|port| (1..=65535).contains(&port))
            })
    })
}

pub fn audit_outbounds(config: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    let mut tags = HashSet::new();
    let graph = OutboundGraph::new(config);
    // Endpoint and outbound tags occupy the same namespace in selectors and detours.
    let outbounds = config["outbounds"].as_array().into_iter().flatten().map(|o| (o, false));
    let endpoints = config["endpoints"].as_array().into_iter().flatten().map(|o| (o, true));
    for (o, is_endpoint) in outbounds.chain(endpoints) {
        let Some(tag) = o["tag"].as_str().filter(|t| !t.is_empty()) else {
            errors.push("outbound has no nonempty tag".into());
            continue;
        };
        if !tags.insert(tag) {
            errors.push(format!("duplicate outbound tag {tag}"));
        }
        let ty = o["type"].as_str().unwrap_or("");
        if ty == "wireguard" {
            if !is_endpoint {
                errors.push(format!("wireguard {tag} must be an endpoint"));
            }
            if !wireguard_peers_pinned(o) {
                errors.push(format!("wireguard endpoint {tag} requires pinned peers with valid ports"));
            }
        }
        let direct_tag = tag == TAG_DIRECT || tag == split_tunnel::DATA_TAG;
        if (ty == "direct") != direct_tag || (ty == "direct" && o.get("detour").is_some()) {
            errors.push("direct outbound must have its sole canonical tag and no detour".into());
        }
        // Cage selectors deliberately contain `cage-block`; audit_cages checks their shape.
        let is_cage = cage::is_outbound_tag(tag) || tag == cage::TAG_PROBE;
        if matches!(ty, "selector" | "urltest") && !is_cage && !graph.tunnel(tag, false) {
            errors.push(format!("group {tag} has a direct, unknown or cyclic outbound"));
        }
        if tag == TAG_AUTO && (ty != "urltest" || !graph.tunnel(tag, true)) {
            errors.push("group auto contains an insecure, direct, unknown or cyclic outbound".into());
        }
        // An auto policy group is an urltest too: its members must stay secure or it would
        // silently select a skip-verify line.
        if tag.starts_with("group-") && ty == "urltest" && !graph.tunnel(tag, true) {
            errors.push(format!("group {tag} contains an insecure, direct, unknown or cyclic outbound"));
        }
        if ty == "selector" {
            let default = o["default"].as_str();
            if !default.is_some_and(|d| o["outbounds"].as_array().is_some_and(|m| m.iter().any(|x| x == d))) {
                errors.push(format!("selector {tag} has no valid explicit default"));
            }
        }
        if o.get("detour").is_some() && !graph.tunnel(tag, false) {
            errors.push(format!("outbound {tag} has an unsafe detour"));
        }
    }
    if !graph.nodes.get(TAG_PROXY).is_some_and(|o| o["type"] == "selector") {
        errors.push("selector proxy missing".into());
    }
    errors
}

/// Inbound types a config may have (P0-2): TUN and the system-proxy listener.
const ALLOWED_INBOUNDS: &[&str] = &["tun", "mixed"];

/// Inbounds: at least one; at most one TUN, which must keep `auto_route` + `strict_route`; any
/// listening inbound binds a loopback IP literal (127.0.0.0/8 or ::1) — never 0.0.0.0, ::, a
/// LAN address or a host name — unless `allow_lan` is set (then only the mixed listener may bind
/// the wildcard address) — and never asks the SYSTEM-privileged core to set a system proxy.
/// No TUN at all = "system proxy only": allowed, but without the kernel-level kill switch (the
/// service does not arm WFP for it; see `ofvpn-service` supervisor).
pub fn audit_inbounds(config: &Value, allow_lan: bool) -> Vec<String> {
    let mut v = Vec::new();
    let inbounds: Vec<&Value> = config["inbounds"].as_array().into_iter().flatten().collect();
    if inbounds.is_empty() {
        v.push("no inbound".to_string());
    }
    let tuns: Vec<&&Value> = inbounds.iter().filter(|i| i["type"] == "tun").collect();
    if tuns.len() > 1 {
        v.push("more than one tun inbound".into());
    }
    for t in &tuns {
        if t["auto_route"] != true {
            v.push("tun.auto_route is not true".into());
        }
        if t["strict_route"] != true {
            v.push("tun.strict_route is not true".into());
        }
    }
    for i in &inbounds {
        let ty = i["type"].as_str().unwrap_or("");
        let tag = i["tag"].as_str().unwrap_or("");
        if !ALLOWED_INBOUNDS.contains(&ty) {
            v.push(format!("inbound {tag} of type {ty:?} is not allowed"));
            continue;
        }
        if ty == "tun" {
            // The kill switch permits the TUN's own addresses as "the tunnel" (fwplan `tun_nets` →
            // `Cond::LocalAddr`). A broad prefix here would permit every destination and turn the
            // catch-all block into a no-op: a config with `address: ["0.0.0.0/0"]` would report
            // "protected" while allowing everything. Only interface-sized prefixes on private /
            // unique-local ranges are accepted.
            // A missing/empty list is not an escalation: sing-box falls back to its own private
            // default (172.18.0.1/30) and `fwplan::tun_nets` then emits no permit rule at all
            // (fail closed). Only explicit values are checked.
            let addrs = i["address"].as_array().cloned().unwrap_or_default();
            for a in &addrs {
                let parsed = a.as_str().and_then(|s| {
                    let (ip, prefix) = s.split_once('/')?;
                    Some((ip.trim().parse::<IpAddr>().ok()?, prefix.trim().parse::<u8>().ok()?))
                });
                match parsed {
                    Some((ip, prefix)) if tun_addr_ok(ip, prefix) => {}
                    _ => v.push(format!("tun address {a} is not a usable interface address")),
                }
            }
            if let Some(excludes) = i.get("route_exclude_address") {
                match excludes.as_array() {
                    Some(arr) => {
                        for entry in arr {
                            match entry.as_str() {
                                Some(cidr) if netguard::is_safe_exclude_cidr(cidr) => {}
                                _ => v.push(format!("tun route_exclude_address {entry} is not a safe exclude CIDR")),
                            }
                        }
                    }
                    None => v.push("tun route_exclude_address must be an array of safe CIDRs".into()),
                }
            }
            continue;
        }
        if i.get("route_exclude_address").is_some() {
            v.push(format!("inbound {tag} must not set route_exclude_address"));
        }
        match i["listen"].as_str().map(|l| l.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>())
        {
            Some(Ok(ip)) if ip.is_loopback() => {}
            // 允许局域网连接: wildcard only, only for the mixed listener, only when asked for.
            Some(Ok(ip)) if allow_lan && ty == "mixed" && ip.is_unspecified() => {}
            Some(_) => v.push(format!("inbound {tag} listens on {}, not loopback", i["listen"])),
            None => v.push(format!("inbound {tag} has no explicit loopback listen address")),
        }
        if !i["listen_port"].as_u64().is_some_and(|p| (1..=65535).contains(&p)) {
            v.push(format!("inbound {tag} has no valid listen_port"));
        }
        if i["set_system_proxy"] == true {
            v.push(format!("inbound {tag} asks the core to set the system proxy"));
        }
    }
    v
}

/// Is this a plausible TUN interface address? Private / unique-local, and a prefix narrow enough
/// that permitting it cannot stand in for "everything" (a /24 or /112 and up, i.e. at most 256
/// addresses on the interface itself).
fn tun_addr_ok(ip: IpAddr, prefix: u8) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            (24..=32).contains(&prefix)
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && (v4.is_private() || v4.is_link_local())
        }
        IpAddr::V6(v6) => {
            (112..=128).contains(&prefix)
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && (v6.is_unique_local() || v6.is_unicast_link_local())
        }
    }
}

/// DNS packets must never leave `direct`: the first rule that can send traffic direct has to
/// come after a `protocol: dns` rule that either hijacks DNS (answered by sing-box's own DNS,
/// see [`audit_dns`]) or routes it into a tunnel outbound (hijack switched off). Sniffing must
/// come first so the protocol is known.
pub fn audit_dns_routing(config: &Value) -> Vec<String> {
    let graph = OutboundGraph::new(config);
    let tunnel = |tag: &str| graph.tunnel(tag, false);
    let mut sniffed = false;
    for r in config["route"]["rules"].as_array().into_iter().flatten() {
        if r["action"] == "sniff" && r.as_object().is_some_and(|o| o.len() == 1) {
            sniffed = true;
            continue;
        }
        let only_dns = r["protocol"] == "dns" && matcher_of(r, ROUTE_ACTION_KEYS).len() == 1;
        if only_dns && sniffed && (r["action"] == "hijack-dns" || r["outbound"].as_str().is_some_and(tunnel)) {
            return Vec::new();
        }
        if r["outbound"] == TAG_DIRECT || r["outbound"] == split_tunnel::DATA_TAG {
            return vec!["DNS packets can be routed direct before they are hijacked or sent into the tunnel".into()];
        }
    }
    vec!["no sniff + protocol:dns rule (hijack-dns or a tunnel outbound) in route.rules".into()]
}

const DOMAIN_MATCHERS: &[&str] = &["domain", "domain_suffix", "domain_keyword"];
/// Keys of a route rule that belong to its action, not its matcher.
const ROUTE_ACTION_KEYS: &[&str] = &[
    "action",
    "outbound",
    "server",
    "strategy",
    "disable_cache",
    "rewrite_ttl",
    "client_subnet",
    "override_address",
    "override_port",
    "network_strategy",
    "udp_disable_domain_unmapping",
    "udp_connect",
    "udp_timeout",
    "tls_fragment",
    "tls_record_fragment",
];
/// A rule routed `direct` must be narrowed by at least one of these (otherwise it is "everything
/// direct", e.g. `{ "outbound": "direct" }` or `{ "network": "tcp", "outbound": "direct" }`).
const NARROW_MATCHERS: &[&str] = &[
    "domain",
    "domain_suffix",
    "domain_keyword",
    "ip_cidr",
    "ip_is_private",
    "process_name",
    "process_path",
    "rule_set",
];

fn matcher_of(r: &Value, action_keys: &[&str]) -> serde_json::Map<String, Value> {
    r.as_object()
        .map(|o| {
            o.iter().filter(|(k, _)| !action_keys.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect()
        })
        .unwrap_or_default()
}

/// Route rules may send specific traffic `direct` (LAN, CN split, user rules), but never in a
/// way that amounts to "everything direct" or bypasses the tunnel's own DNS / fake-IP space:
/// no catch-all, inverted or logical direct rules; CIDRs not broader than /8 (v4) or /16 (v6)
/// and not overlapping fake-IP/TUN; no public DoH resolvers; keywords ≥ 3 characters.
pub fn audit_routes(config: &Value) -> Vec<String> {
    let mut v = Vec::new();
    let graph = OutboundGraph::new(config);
    for r in config["route"]["rules"].as_array().into_iter().flatten() {
        if is_stun_route_rule(r) {
            let rejected = r["action"].as_str() == Some("reject") && r.get("outbound").is_none();
            let tunneled = (r.get("action").is_none() || r["action"].as_str() == Some("route"))
                && r["outbound"].as_str().is_some_and(|tag| graph.tunnel(tag, false));
            if !rejected && !tunneled {
                v.push(format!("STUN route rule {r} must route to a tunnel outbound, never direct"));
            }
            continue;
        }
        if r["outbound"] != TAG_DIRECT {
            continue;
        }
        let m = matcher_of(r, ROUTE_ACTION_KEYS);
        if r["invert"] == true || r["type"] == "logical" {
            v.push(format!("direct route rule {r} is inverted/logical"));
            continue;
        }
        if !m.keys().any(|k| NARROW_MATCHERS.contains(&k.as_str())) {
            v.push(format!("direct route rule {r} matches too broadly (everything direct)"));
            continue;
        }
        for (k, vals) in &m {
            let vals: Vec<&str> = match vals {
                Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
                Value::String(s) => vec![s.as_str()],
                _ => Vec::new(),
            };
            for val in vals {
                if k == "ip_cidr" && rules::Cidr::parse(val).is_none() {
                    v.push(format!("direct route rule has invalid ip_cidr {val}"));
                } else if let Some(e) = rules::check_direct_matcher(k, val) {
                    v.push(format!("direct route rule {k}={val}: {e}"));
                }
            }
        }
    }
    v
}

/// Policy groups may only contain tunnel outbounds, never `direct`/`block`, and every rule that
/// targets a group must reference one that exists. This keeps a group from becoming a bypass.
/// Unavailable fail-closed groups compile to `reject` without an outbound. Any remaining
/// reference to a missing group is still an error.
pub fn audit_groups(config: &Value) -> Vec<String> {
    let mut v = Vec::new();
    let outbounds: Vec<&Value> = config["outbounds"].as_array().into_iter().flatten().collect();
    let graph = OutboundGraph::new(config);
    let mut groups = std::collections::HashSet::new();
    for o in &outbounds {
        let tag = o["tag"].as_str().unwrap_or("");
        // A node may legitimately be *named* "group-…"; only selector/urltest outbounds are
        // policy groups (node outbounds are tunnels, not groups).
        if !tag.starts_with("group-") || !matches!(o["type"].as_str(), Some("selector" | "urltest")) {
            continue;
        }
        groups.insert(tag.to_string());
        let members: Vec<&str> = o["outbounds"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        if members.is_empty() || members.len() > 100 {
            v.push(format!("policy group {tag} has invalid member count"));
        }
        let mut seen = std::collections::HashSet::new();
        for m in &members {
            if !seen.insert(*m) {
                v.push(format!("policy group {tag} repeats member {m}"));
            }
            if !graph.tunnel(m, false) {
                v.push(format!("policy group {tag} member {m} is not a tunnel outbound"));
            }
        }
        if let Some(d) = o["default"].as_str() {
            if !members.contains(&d) {
                v.push(format!("policy group {tag} default {d} is not a member"));
            }
        }
    }
    for r in config["route"]["rules"].as_array().into_iter().flatten() {
        if let Some(t) = r["outbound"].as_str() {
            if t.starts_with("group-") && !groups.contains(t) {
                v.push(format!("route rule targets missing policy group {t}"));
            }
        }
    }
    v
}

/// Strict exit cages (see [`crate::cage`]). A cage is the only path to a pinned egress, so its
/// shape is verified here instead of trusted: blocked by default, no detour, at most one real
/// egress, reachable only through its own loopback inbound, and its rules placed ahead of every
/// rule that could take the traffic elsewhere (DNS hijack, private→direct, user rules, CN split).
pub fn audit_cages(config: &Value) -> Vec<String> {
    let mut v = Vec::new();
    let graph = OutboundGraph::new(config);
    let outbounds: Vec<&Value> = config["outbounds"].as_array().into_iter().flatten().collect();
    let inbounds: Vec<&Value> = config["inbounds"].as_array().into_iter().flatten().collect();
    let rules: Vec<&Value> = config["route"]["rules"].as_array().into_iter().flatten().collect();
    fn members_of(o: &Value) -> Vec<&str> {
        o["outbounds"].as_array().into_iter().flatten().filter_map(Value::as_str).collect()
    }

    let mut cage_ids: HashSet<String> = HashSet::new();
    for o in &outbounds {
        let tag = o["tag"].as_str().unwrap_or("");
        if !tag.starts_with("cage-") {
            continue;
        }
        if tag == cage::TAG_BLOCK {
            if o["type"] != "block" {
                v.push("cage-block must be a block outbound".into());
            }
            continue;
        }
        if tag == cage::TAG_PROBE {
            if o["type"] != "selector" {
                v.push("cage-probe must be a selector".into());
                continue;
            }
            let members = members_of(o);
            let blocked_only = members.len() == 1 && members[0] == cage::TAG_BLOCK;
            if members.is_empty() {
                v.push("cage-probe has no member".into());
            } else if !blocked_only && members.iter().any(|m| !graph.tunnel(m, false)) {
                v.push("cage-probe may only contain tunnel outbounds".into());
            }
            if blocked_only && o["default"].as_str() != Some(cage::TAG_BLOCK) {
                v.push("a blocked cage-probe must default to cage-block".into());
            }
            continue;
        }
        if !cage::is_outbound_tag(tag) {
            v.push(format!("outbound {tag} squats the cage namespace"));
            continue;
        }
        let id = &tag[cage::OUT_PREFIX.len()..];
        cage_ids.insert(id.to_string());
        if o["type"] != "selector" {
            v.push(format!("cage {tag} must be a selector"));
            continue;
        }
        if o.get("detour").is_some() {
            v.push(format!("cage {tag} must not have a detour"));
        }
        if o["interrupt_exist_connections"] != true {
            v.push(format!("cage {tag} must interrupt existing connections when it is switched"));
        }
        if o["default"].as_str() != Some(cage::TAG_BLOCK) {
            v.push(format!("cage {tag} must start blocked (default cage-block)"));
        }
        let members = members_of(o);
        let blocks = members.iter().filter(|m| **m == cage::TAG_BLOCK).count();
        if blocks != 1 {
            v.push(format!("cage {tag} must contain cage-block exactly once"));
        }
        let real: Vec<&&str> = members.iter().filter(|m| **m != cage::TAG_BLOCK).collect();
        if real.len() > 1 {
            v.push(format!("cage {tag} must pin at most one egress"));
        }
        for m in &real {
            if !graph.tunnel(m, false) {
                v.push(format!("cage {tag} egress {m} is not a tunnel outbound"));
            }
        }
        let in_tag = cage::inbound_tag(id);
        if !inbounds.iter().any(|i| i["tag"].as_str() == Some(in_tag.as_str())) {
            v.push(format!("cage {tag} has no {in_tag} inbound"));
        }
    }
    if !cage_ids.is_empty() && !outbounds.iter().any(|o| o["tag"].as_str() == Some(cage::TAG_BLOCK)) {
        v.push("cage-block outbound is missing".into());
    }

    let mut probe_inbound = false;
    let mut cage_ports: HashSet<u64> = HashSet::new();
    for i in &inbounds {
        let tag = i["tag"].as_str().unwrap_or("");
        if tag == cage::TAG_PROBE_IN || cage::is_inbound_tag(tag) {
            // 笼口必须只在本机回环上：allow_lan 只放行用户自己的系统代理监听，笼端口绝不暴露给局域网。
            let loopback = i["listen"]
                .as_str()
                .and_then(|l| l.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().ok())
                .is_some_and(|ip| ip.is_loopback());
            if !loopback {
                v.push(format!("cage inbound {tag} must listen on a loopback address"));
            }
            match i["listen_port"].as_u64() {
                Some(port) if !cage_ports.insert(port) => v.push(format!("cage inbound {tag} reuses port {port}")),
                None => v.push(format!("cage inbound {tag} has no valid listen_port")),
                _ => {}
            }
        }
        if tag == cage::TAG_PROBE_IN {
            probe_inbound = true;
            if i["type"] != "mixed" {
                v.push("cage-probe-in must be a mixed listener".into());
            }
            continue;
        }
        if cage::is_inbound_tag(tag) {
            if i["type"] != "mixed" {
                v.push(format!("cage inbound {tag} must be a mixed listener"));
            }
            let id = &tag[cage::IN_PREFIX.len()..];
            if !cage_ids.contains(id) {
                v.push(format!("cage inbound {tag} has no matching {}", cage::outbound_tag(id)));
            }
            continue;
        }
        if tag.starts_with("cage-") {
            v.push(format!("inbound {tag} squats the cage namespace"));
        }
    }
    if !cage_ids.is_empty() && !probe_inbound {
        v.push("cages need the cage-probe-in inbound".into());
    }
    if probe_inbound && !outbounds.iter().any(|o| o["tag"].as_str() == Some(cage::TAG_PROBE)) {
        v.push("cage-probe-in has no cage-probe outbound".into());
    }
    if cage_ids.len() > cage::MAX_CAGES {
        v.push(format!("at most {} cages are allowed", cage::MAX_CAGES));
    }
    // 每个笼口必须有一条无条件兜底规则（只按 inbound 匹配、直达本笼出站）。少了它，笼口流量会跌进
    // 后面的私网直连 / 用户规则 / 国内分流，从别的出口出去——这正是「看起来像笼却不受看护」的样子。
    let fallback = |tag: &str, want: &str| {
        rules.iter().any(|r| {
            r["outbound"].as_str() == Some(want)
                && r.get("action").is_none()
                && r["inbound"].as_array().is_some_and(|a| a.len() == 1 && a[0].as_str() == Some(tag))
                && r.as_object().is_some_and(|o| o.len() == 2)
        })
    };
    for id in &cage_ids {
        let (in_tag, out_tag) = (cage::inbound_tag(id), cage::outbound_tag(id));
        if !fallback(&in_tag, &out_tag) {
            v.push(format!("cage inbound {in_tag} has no unconditional fallback rule to {out_tag}"));
        }
    }
    if probe_inbound && !fallback(cage::TAG_PROBE_IN, cage::TAG_PROBE) {
        v.push("cage-probe-in has no unconditional fallback rule to cage-probe".into());
    }

    let sniff_at = rules.iter().position(|r| r["action"].as_str() == Some("sniff"));
    let first_other = rules.iter().position(|r| {
        let cage_rule = r["inbound"]
            .as_array()
            .is_some_and(|a| a.iter().any(|t| t.as_str().is_some_and(|t| t.starts_with("cage-"))));
        !cage_rule && r["action"].as_str() != Some("sniff")
    });
    for (idx, r) in rules.iter().enumerate() {
        let inbound_tags: Vec<&str> = r["inbound"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let cage_tags: Vec<&str> = inbound_tags.iter().copied().filter(|t| t.starts_with("cage-")).collect();
        if !cage_tags.is_empty() {
            if cage_tags.len() != inbound_tags.len() {
                v.push(format!("route rule mixes cage and other inbounds: {r}"));
            }
            for t in &cage_tags {
                if *t == cage::TAG_PROBE_IN {
                    let ok = match (r["action"].as_str(), r["outbound"].as_str()) {
                        (Some("reject"), None) => true,
                        (None, Some(o)) => o == cage::TAG_PROBE,
                        _ => false,
                    };
                    if !ok {
                        v.push(format!("cage-probe-in may only reject or route to cage-probe: {r}"));
                    }
                    continue;
                }
                if !cage::is_inbound_tag(t) {
                    v.push(format!("route rule references unknown cage inbound {t}"));
                    continue;
                }
                let id = &t[cage::IN_PREFIX.len()..];
                let out = r["outbound"].as_str();
                let ok = match (r["action"].as_str(), out) {
                    (Some("reject"), None) => true,
                    (None, Some(o)) => o == cage::outbound_tag(id),
                    _ => false,
                };
                if !ok {
                    v.push(format!("cage rule for {t} may only reject or route to {}: {r}", cage::outbound_tag(id)));
                }
            }
            if let Some(first) = first_other {
                if idx > first {
                    v.push(format!("cage rule must precede every non-cage rule: {r}"));
                }
            }
            match sniff_at {
                Some(at) if idx > at => {}
                _ => v.push(format!("cage rule must come after the sniff rule: {r}")),
            }
        }
        if let Some(o) = r["outbound"].as_str() {
            if (cage::is_outbound_tag(o) || o == cage::TAG_PROBE) && cage_tags.is_empty() {
                v.push(format!("cage outbound {o} is only reachable through a cage inbound: {r}"));
            }
        }
    }
    for r in config["dns"]["rules"].as_array().into_iter().flatten() {
        if r.get("inbound").is_some() {
            v.push(format!("DNS rules must not match by inbound: {r}"));
        }
    }
    v
}

/// DNS leak invariants: every query goes through the proxy unless the CN split rule explicitly
/// matched it, or it is a node's own server name (which cannot use the tunnel it builds).
///
/// A DNS server is "proxied" when its `detour` names an outbound that is not `direct`/`block`,
/// or it never sends queries (fakeip, hosts). Any other server (no detour, detour to `direct`,
/// `local`, `dhcp`, legacy `address` without detour, ...) is "outside" and may only be used by
/// * DNS rules whose sole matcher is `rule_set` ⊆ [`DIRECT_DNS_RULE_SETS`], or
/// * DNS rules whose domain matcher is identical to a route rule that sends those names
///   `direct` (user direct rules, see `rules`), or
/// * route `resolve` actions with one of those two matchers, or
/// * the `domain_resolver` of node outbounds (never of `direct`: process / IP rules send
///   arbitrary names there; see review round 2 item 1).
///
/// It must never be `dns.final`, `route.default_domain_resolver`, the target of any other DNS
/// rule, or the resolver of another DNS server / non-node outbound. LAN suffixes and PTR queries
/// must be answered locally (predefined/reject) before any rule that sends them upstream.
pub fn audit_dns(config: &Value) -> Vec<String> {
    let mut v = Vec::new();
    let dns = &config["dns"];
    let outbounds: Vec<&Value> = config["outbounds"].as_array().into_iter().flatten().collect();
    let graph = OutboundGraph::new(config);
    let tunnel_outbound = |tag: &str| graph.tunnel(tag, false);
    let mut outside: HashSet<String> = HashSet::new();
    let mut corp_dns_tags: HashSet<String> = HashSet::new();
    let mut known: HashSet<String> = HashSet::new();
    for s in dns["servers"].as_array().into_iter().flatten() {
        let tag = s["tag"].as_str().unwrap_or("").to_string();
        known.insert(tag.clone());
        let ty = s["type"].as_str().unwrap_or("");
        if OFFLINE_DNS_TYPES.contains(&ty) {
            continue;
        }
        if tag.starts_with("dns-corp-") {
            if is_valid_corp_dns_server(s) {
                corp_dns_tags.insert(tag.clone());
            } else {
                v.push(format!("corp dns server {tag} must be a direct UDP server with IP literal on port 53"));
            }
            outside.insert(tag.clone());
            continue;
        }
        match s["detour"].as_str() {
            Some(d) if tunnel_outbound(d) => {}
            Some(d) => {
                v.push(format!("dns server {tag} detours to {d}, which is not a tunnel outbound"));
                outside.insert(tag.clone());
            }
            None => {
                outside.insert(tag.clone());
            }
        }
        if let Some(r) = s["domain_resolver"].as_str().or(s["domain_resolver"]["server"].as_str()) {
            if outside.contains(r) || is_outside_later(dns, r, &tunnel_outbound) {
                v.push(format!("dns server {tag} resolves its own address via {r}, outside the tunnel"));
            }
        }
    }
    let is_outside = |t: &str| outside.contains(t) || !known.contains(t);

    match dns["final"].as_str() {
        None => v.push("dns.final is not set (first server would be used)".into()),
        Some(f) if is_outside(f) => v.push(format!("dns.final {f} is outside the tunnel")),
        _ => {}
    }

    let direct_route_matchers: Vec<serde_json::Map<String, Value>> = config["route"]["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| r["outbound"] == TAG_DIRECT)
        .map(|r| matcher_of(r, ROUTE_ACTION_KEYS))
        .collect();

    // rules: private suffix / PTR must be answered locally before anything sends them upstream
    let mut private_handled = false;
    let mut ptr_handled = false;
    for r in dns["rules"].as_array().into_iter().flatten() {
        let action = r["action"].as_str().unwrap_or("route");
        let local_answer = matches!(action, "predefined" | "reject");
        let suffixes: Vec<&str> =
            r["domain_suffix"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let is_ptr = r["query_type"].as_array().is_some_and(|q| q.iter().any(|t| t == "PTR"));
        // the rule's matchers are exactly `k` (action fields don't count)
        let only =
            |k: &str| r.as_object().is_some_and(|o| o.keys().all(|x| x == k || DNS_ACTION_KEYS.contains(&x.as_str())));
        if local_answer && only("domain_suffix") && PRIVATE_DNS_SUFFIXES.iter().all(|p| suffixes.contains(p)) {
            private_handled = true;
        }
        if local_answer && only("query_type") && is_ptr {
            ptr_handled = true;
        }
        if action != "route" && action != "route-options" {
            continue;
        }
        let Some(server) = r["server"].as_str() else { continue };
        if server == split_tunnel::DNS_TAG {
            // The complete transport, scope and rule order are checked by split_tunnel::audit.
            continue;
        }
        if !is_outside(server) {
            continue;
        }
        if corp_dns_tags.contains(server) {
            let valid_corp_rule = action == "route"
                && only("domain_suffix")
                && !suffixes.is_empty()
                && suffixes.iter().all(|s| is_valid_corp_dns_suffix(s));
            if !valid_corp_rule {
                v.push(format!("dns rule {r} sends queries to corp dns {server} without explicit domain_suffix"));
            } else if !(private_handled && ptr_handled) {
                v.push("LAN suffixes / PTR can reach an outside resolver before being answered locally".into());
            }
            continue;
        }
        let sets: Vec<&str> = r["rule_set"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let cn_only = only("rule_set") && !sets.is_empty() && sets.iter().all(|s| DIRECT_DNS_RULE_SETS.contains(s));
        // A user's direct domain rule: the DNS rule must have exactly the matcher of a route
        // rule that sends those names `direct` (the traffic leaves outside the tunnel anyway).
        let m = matcher_of(r, DNS_ACTION_KEYS);
        let user_direct = !m.is_empty()
            && m.keys().all(|k| DOMAIN_MATCHERS.contains(&k.as_str()))
            && direct_route_matchers.contains(&m);
        if !cn_only && !user_direct {
            v.push(format!("dns rule {r} sends queries to {server}, outside the tunnel"));
        } else if !(private_handled && ptr_handled) {
            v.push("LAN suffixes / PTR can reach an outside resolver before being answered locally".into());
        }
    }
    if !private_handled {
        v.push("LAN suffixes (lan, local, home.arpa, ...) are not answered locally".into());
    }
    if !ptr_handled {
        v.push("PTR queries are not answered locally".into());
    }

    let resolver =
        |o: &Value| o["domain_resolver"].as_str().or(o["domain_resolver"]["server"].as_str()).map(str::to_string);
    match config["route"]["default_domain_resolver"]
        .as_str()
        .or(config["route"]["default_domain_resolver"]["server"].as_str())
    {
        Some(r) if is_outside(r) => v.push(format!("route.default_domain_resolver {r} is outside the tunnel")),
        None if !outside.is_empty() => {
            v.push("route.default_domain_resolver not set (sing-box may pick an outside server)".into())
        }
        _ => {}
    }
    let group_types = ["urltest", "selector"];
    let node_tags: HashSet<&str> = outbounds
        .iter()
        .filter(|o| {
            o["server"].is_string() && o["detour"].is_null() && !group_types.contains(&o["type"].as_str().unwrap_or(""))
        })
        .filter_map(|o| o["tag"].as_str())
        .collect();
    for o in &outbounds {
        let tag = o["tag"].as_str().unwrap_or("");
        if let Some(r) = resolver(o) {
            // `direct` included: names reaching it via process / IP rules are arbitrary
            if is_outside(&r) && !node_tags.contains(tag) {
                v.push(format!("outbound {tag} resolves names via {r}, outside the tunnel"));
            }
        }
    }
    // route `resolve` actions: an outside resolver only for exactly the names whose DNS goes
    // there anyway (geosite-cn, or the matcher of a user direct domain rule)
    for r in config["route"]["rules"].as_array().into_iter().flatten().filter(|r| r["action"] == "resolve") {
        let server =
            r["server"].as_str().or(config["route"]["default_domain_resolver"]["server"].as_str()).unwrap_or("");
        if !is_outside(server) {
            continue;
        }
        if corp_dns_tags.contains(server) {
            v.push(format!("route rule {r} resolves names via corp dns {server}"));
            continue;
        }
        let m = matcher_of(r, ROUTE_ACTION_KEYS);
        let sets: Vec<&str> = r["rule_set"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let cn_only = m.len() == 1 && !sets.is_empty() && sets.iter().all(|s| DIRECT_DNS_RULE_SETS.contains(s));
        let user_direct = !m.is_empty()
            && m.keys().all(|k| DOMAIN_MATCHERS.contains(&k.as_str()))
            && direct_route_matchers.contains(&m);
        if !cn_only && !user_direct {
            v.push(format!("route rule {r} resolves names via {server}, outside the tunnel"));
        }
    }
    v
}

/// A server referenced before its own definition: decide from the raw config.
fn is_outside_later(dns: &Value, tag: &str, tunnel: &dyn Fn(&str) -> bool) -> bool {
    dns["servers"].as_array().into_iter().flatten().filter(|s| s["tag"] == tag).any(|s| {
        !OFFLINE_DNS_TYPES.contains(&s["type"].as_str().unwrap_or("")) && !s["detour"].as_str().is_some_and(tunnel)
    })
}

/// 判断标签是否为合法的企业 VPN DNS 服务器命名（`dns-corp-<数字>`）。
fn is_corp_dns_tag(tag: &str) -> bool {
    tag.strip_prefix("dns-corp-")
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

/// 校验企业 VPN UDP DNS 服务器定义：IP 字面量（非环回/未指定/多播）、端口 53、经 `direct` 直连、无 `bind_interface` 或 `domain_resolver`。
fn is_valid_corp_dns_server(s: &Value) -> bool {
    let Some(tag) = s["tag"].as_str() else {
        return false;
    };
    if !is_corp_dns_tag(tag)
        || s["type"].as_str() != Some("udp")
        || s["server_port"].as_u64() != Some(53)
        || s["detour"].as_str() != Some(TAG_DIRECT)
        || s.get("bind_interface").is_some()
        || s.get("domain_resolver").is_some()
    {
        return false;
    }
    s["server"]
        .as_str()
        .and_then(|raw| raw.parse::<IpAddr>().ok())
        .is_some_and(|ip| !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast())
}

/// 校验企业 VPN DNS 路由规则中的域名后缀：必须为明确的合法后缀，非保留局域网裸后缀、非通用 TLD、非公共 DoH 域名。
fn is_valid_corp_dns_suffix(raw: &str) -> bool {
    let normalized = raw.trim().trim_matches('.').to_ascii_lowercase();
    !normalized.is_empty()
        && normalized == raw
        && !PRIVATE_DNS_SUFFIXES.contains(&normalized.as_str())
        && normalized.parse::<IpAddr>().is_err()
        && rules::check_direct_matcher("domain_suffix", &normalized).is_none()
}

/// 判断路由规则是否匹配 STUN 协议。
fn is_stun_route_rule(r: &Value) -> bool {
    r["protocol"].as_str() == Some("stun")
        || r["protocol"].as_array().is_some_and(|a| a.iter().any(|p| p.as_str() == Some("stun")))
}

/// `split_tunnel::audit` 将所有 `type == "udp"` 的 DNS 服务器视为 `split_tunnel` 专属服务器；
/// 在调用前仅剔除已通过严格校验的企业 VPN `dns-corp-*` 服务器，避免误报，同时保留对非法 UDP 服务器的拦截。
fn strip_valid_corp_dns_for_split_audit(config: &Value) -> Option<Value> {
    let has_corp = config["dns"]["servers"]
        .as_array()
        .is_some_and(|servers| servers.iter().any(is_valid_corp_dns_server));
    if !has_corp {
        return None;
    }
    let mut cloned = config.clone();
    if let Some(servers) = cloned["dns"]["servers"].as_array_mut() {
        servers.retain(|s| !is_valid_corp_dns_server(s));
    }
    Some(cloned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netguard::{CorpVpnManualOverrides, DetectedCorpVpn};
    use crate::node::{Node, NodeKind, Tls, Transport};
    use crate::secrets::Secret;
    use crate::singbox::{generate, GenOptions};
    use crate::version::CoreVersion;
    use serde_json::json;

    fn sample_node() -> Node {
        Node {
            name: "demo-node".into(),
            server: "192.0.2.1".into(),
            port: 443,
            kind: NodeKind::Trojan { password: "secret".into(), tls: Tls::default(), transport: Transport::Tcp },
            source: String::new(),
        }
    }

    fn corp_config() -> Value {
        let mut opts = GenOptions::new(
            CoreVersion::parse(crate::PINNED_SING_BOX_VERSION).unwrap(),
            Secret::new("a".repeat(64)),
            "rules",
        );
        opts.corp_vpns = vec![DetectedCorpVpn {
            name: "GlobalProtect".into(),
            interface: "Ethernet 2".into(),
            subnets: vec!["10.50.0.0/16".into(), "172.22.3.0/24".into()],
            dns_servers: vec!["10.50.0.53".into()],
            dns_suffixes: vec!["corp.example".into()],
            endpoint_ips: vec!["203.0.113.10".into()],
        }];
        opts.corp_vpn_manual = CorpVpnManualOverrides {
            extra_cidrs: vec!["192.168.90.0/24".into()],
            extra_domains: vec!["internal.corp.example".into()],
        };
        generate(&[sample_node()], &opts).unwrap().config
    }

    #[test]
    fn valid_corp_vpn_config_passes_audit() {
        let cfg = corp_config();
        assert!(audit(&cfg).is_empty(), "{:?}", audit(&cfg));
    }

    #[test]
    fn unsafe_route_exclude_address_fails_audit() {
        let base = corp_config();
        for bad in [
            json!(["0.0.0.0/0"]),
            json!(["0.0.0.0/1"]),
            json!(["128.0.0.0/1"]),
            json!(["::/0"]),
            json!(["127.0.0.0/8"]),
            json!(["172.19.0.0/30"]),
            json!("10.50.0.0/16"),
        ] {
            let mut cfg = base.clone();
            cfg["inbounds"][0]["route_exclude_address"] = bad.clone();
            let errs = audit(&cfg);
            assert!(
                errs.iter().any(|e| e.contains("route_exclude_address")),
                "expected route_exclude_address rejection for {bad}, got {errs:?}"
            );
        }
    }

    #[test]
    fn invalid_corp_dns_and_direct_stun_fail_audit() {
        let base = corp_config();

        // dns-corp-* 不能作为默认 DNS
        let mut bad_final = base.clone();
        bad_final["dns"]["final"] = json!("dns-corp-0");
        assert!(!audit(&bad_final).is_empty());

        let mut bad_default = base.clone();
        bad_default["route"]["default_domain_resolver"] = json!({ "server": "dns-corp-0" });
        assert!(!audit(&bad_default).is_empty());

        // dns-corp-* 必须使用 IP 字面量且端口为 53
        let mut bad_host = base.clone();
        let corp_idx = bad_host["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .position(|s| s["tag"] == "dns-corp-0")
            .unwrap();
        bad_host["dns"]["servers"][corp_idx]["server"] = json!("dns.corp.example");
        assert!(!audit(&bad_host).is_empty());

        let mut bad_port = base.clone();
        bad_port["dns"]["servers"][corp_idx]["server_port"] = json!(5353);
        assert!(!audit(&bad_port).is_empty());

        // dns-corp-* 规则必须限定明确 domain_suffix
        let mut bad_dns_rule = base.clone();
        bad_dns_rule["dns"]["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "query_type": ["A"], "action": "route", "server": "dns-corp-0" }));
        assert!(!audit(&bad_dns_rule).is_empty());

        // STUN 规则绝不允许直连
        let mut bad_stun = base.clone();
        let stun_idx = bad_stun["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .position(|r| r["protocol"] == "stun")
            .unwrap();
        bad_stun["route"]["rules"][stun_idx]["outbound"] = json!(TAG_DIRECT);
        let stun_errs = audit(&bad_stun);
        assert!(stun_errs.iter().any(|e| e.contains("STUN")), "{stun_errs:?}");
    }
}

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
    "action", "server", "strategy", "disable_cache", "rewrite_ttl", "client_subnet", "method", "no_drop", "rcode",
    "answer", "ns", "extra",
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
    if let Err(e) = split_tunnel::audit(config) {
        v.push(e);
    }
    v.extend(audit_outbounds(config));
    let fin = config["route"]["final"].as_str().unwrap_or("");
    if !OutboundGraph::new(config).tunnel(fin, false) {
        v.push("route.final does not resolve exclusively to tunnel outbounds".into());
    }
    v.extend(audit_routes(config));
    v.extend(audit_groups(config));
    v.extend(audit_dns_routing(config));
    v.extend(audit_dns(config));
    v
}

/// Resolve identities, rather than trusting names such as `direct` or `auto`. The depth bound
/// also rejects cycles / attacker-controlled deep chains without risking a stack overflow.
struct OutboundGraph<'a> {
    nodes: HashMap<&'a str, &'a Value>,
}

impl<'a> OutboundGraph<'a> {
    fn new(config: &'a Value) -> Self {
        Self { nodes: config["outbounds"].as_array().into_iter().flatten()
            .filter_map(|o| o["tag"].as_str().map(|tag| (tag, o))).collect() }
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
                o["outbounds"].as_array().is_some_and(|members| !members.is_empty()
                    && members.iter().all(|m| m.as_str().is_some_and(|t| self.walk(t, secure_only, seen, depth + 1))))
            } else {
                matches!(ty, "vless" | "hysteria2" | "vmess" | "trojan" | "shadowsocks" | "tuic" | "anytls" | "hysteria")
                    || (matches!(ty, "socks" | "http") && o["detour"].is_string())
            };
            members_ok && match o.get("detour") {
                None => true,
                Some(d) => d.as_str().is_some_and(|t| self.walk(t, secure_only, seen, depth + 1)),
            }
        });
        seen.remove(tag);
        result
    }
}

pub fn audit_outbounds(config: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    let mut tags = HashSet::new();
    let graph = OutboundGraph::new(config);
    for o in config["outbounds"].as_array().into_iter().flatten() {
        let Some(tag) = o["tag"].as_str().filter(|t| !t.is_empty()) else {
            errors.push("outbound has no nonempty tag".into());
            continue;
        };
        if !tags.insert(tag) {
            errors.push(format!("duplicate outbound tag {tag}"));
        }
        let ty = o["type"].as_str().unwrap_or("");
        let direct_tag = tag == TAG_DIRECT || tag == split_tunnel::DATA_TAG;
        if (ty == "direct") != direct_tag || (ty == "direct" && o.get("detour").is_some()) {
            errors.push("direct outbound must have its sole canonical tag and no detour".into());
        }
        if matches!(ty, "selector" | "urltest") && !graph.tunnel(tag, false) {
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
            continue;
        }
        match i["listen"].as_str().map(|l| l.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>()) {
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
            (24..=32).contains(&prefix) && !v4.is_unspecified() && !v4.is_multicast() && (v4.is_private() || v4.is_link_local())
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
const ROUTE_ACTION_KEYS: &[&str] = &["action", "outbound", "server", "strategy", "disable_cache", "rewrite_ttl", "client_subnet", "override_address", "override_port", "network_strategy", "udp_disable_domain_unmapping", "udp_connect", "udp_timeout", "tls_fragment", "tls_record_fragment"];
/// A rule routed `direct` must be narrowed by at least one of these (otherwise it is "everything
/// direct", e.g. `{ "outbound": "direct" }` or `{ "network": "tcp", "outbound": "direct" }`).
const NARROW_MATCHERS: &[&str] =
    &["domain", "domain_suffix", "domain_keyword", "ip_cidr", "ip_is_private", "process_name", "process_path", "rule_set"];

fn matcher_of(r: &Value, action_keys: &[&str]) -> serde_json::Map<String, Value> {
    r.as_object()
        .map(|o| o.iter().filter(|(k, _)| !action_keys.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default()
}

/// Route rules may send specific traffic `direct` (LAN, CN split, user rules), but never in a
/// way that amounts to "everything direct" or bypasses the tunnel's own DNS / fake-IP space:
/// no catch-all, inverted or logical direct rules; CIDRs not broader than /8 (v4) or /16 (v6)
/// and not overlapping fake-IP/TUN; no public DoH resolvers; keywords ≥ 3 characters.
pub fn audit_routes(config: &Value) -> Vec<String> {
    let mut v = Vec::new();
    for r in config["route"]["rules"].as_array().into_iter().flatten() {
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
    let mut known: HashSet<String> = HashSet::new();
    for s in dns["servers"].as_array().into_iter().flatten() {
        let tag = s["tag"].as_str().unwrap_or("").to_string();
        known.insert(tag.clone());
        let ty = s["type"].as_str().unwrap_or("");
        if OFFLINE_DNS_TYPES.contains(&ty) {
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
        let suffixes: Vec<&str> = r["domain_suffix"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let is_ptr = r["query_type"].as_array().is_some_and(|q| q.iter().any(|t| t == "PTR"));
        // the rule's matchers are exactly `k` (action fields don't count)
        let only = |k: &str| r.as_object().is_some_and(|o| o.keys().all(|x| x == k || DNS_ACTION_KEYS.contains(&x.as_str())));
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

    let resolver = |o: &Value| o["domain_resolver"].as_str().or(o["domain_resolver"]["server"].as_str()).map(str::to_string);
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
        .filter(|o| o["server"].is_string() && o["detour"].is_null() && !group_types.contains(&o["type"].as_str().unwrap_or("")))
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
        let server = r["server"].as_str().or(config["route"]["default_domain_resolver"]["server"].as_str()).unwrap_or("");
        if !is_outside(server) {
            continue;
        }
        let m = matcher_of(r, ROUTE_ACTION_KEYS);
        let sets: Vec<&str> = r["rule_set"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let cn_only = m.len() == 1 && !sets.is_empty() && sets.iter().all(|s| DIRECT_DNS_RULE_SETS.contains(s));
        let user_direct =
            !m.is_empty() && m.keys().all(|k| DOMAIN_MATCHERS.contains(&k.as_str())) && direct_route_matchers.contains(&m);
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

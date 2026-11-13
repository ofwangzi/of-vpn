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
//! [`audit`] checks a generated config for kill-switch invariants (used in tests and before
//! handing a config to the core), including the DNS invariants of [`audit_dns`].

use crate::singbox::{PRIVATE_DNS_SUFFIXES, TAG_AUTO, TAG_DIRECT, TAG_PROXY};
use serde_json::Value;
use std::collections::HashSet;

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
    let mut v = Vec::new();
    let tun = config["inbounds"].as_array().and_then(|a| a.iter().find(|i| i["type"] == "tun"));
    match tun {
        None => v.push("no tun inbound".to_string()),
        Some(t) => {
            if t["auto_route"] != true {
                v.push("tun.auto_route is not true".into());
            }
            if t["strict_route"] != true {
                v.push("tun.strict_route is not true".into());
            }
        }
    }
    // Insecure = certificate verification off, or a protocol without its own encryption
    // (VLESS) running without TLS/Reality.
    let insecure: Vec<&Value> = config["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|o| o["tls"]["insecure"] == true || (o["type"] == "vless" && o["tls"]["enabled"] != true))
        .map(|o| &o["tag"])
        .collect();
    for ob in config["outbounds"].as_array().into_iter().flatten() {
        let ty = ob["type"].as_str().unwrap_or("");
        if ty == "urltest" || ty == "selector" {
            let members = ob["outbounds"].as_array().cloned().unwrap_or_default();
            if members.iter().any(|m| m == TAG_DIRECT || m == "block") {
                v.push(format!("group {} contains direct/block", ob["tag"]));
            }
        }
        // Insecure (skip-verify or plaintext) nodes may exist only when the user allowed them for
        // a third-party source, and must never be picked automatically.
        if ob["tag"] == TAG_AUTO {
            let members = ob["outbounds"].as_array().cloned().unwrap_or_default();
            if members.iter().any(|m| insecure.contains(&m)) {
                v.push("group auto contains an insecure outbound".into());
            }
        }
    }
    let fin = config["route"]["final"].as_str().unwrap_or("");
    if fin == TAG_DIRECT || fin.is_empty() {
        v.push("route.final is direct/empty".into());
    }
    let proxy = config["outbounds"].as_array().and_then(|a| a.iter().find(|o| o["tag"] == TAG_PROXY));
    if proxy.map(|p| p["default"] != TAG_AUTO).unwrap_or(true) {
        v.push("selector proxy missing or not defaulting to auto".into());
    }
    v.extend(audit_dns(config));
    v
}

/// DNS leak invariants: every query goes through the proxy unless the CN split rule explicitly
/// matched it, or it is a node's own server name (which cannot use the tunnel it builds).
///
/// A DNS server is "proxied" when its `detour` names an outbound that is not `direct`/`block`,
/// or it never sends queries (fakeip, hosts). Any other server (no detour, detour to `direct`,
/// `local`, `dhcp`, legacy `address` without detour, ...) is "outside" and may only be used by
/// * DNS rules whose sole matcher is `rule_set` ⊆ [`DIRECT_DNS_RULE_SETS`], or
/// * the `domain_resolver` of node outbounds or of `direct`.
///
/// It must never be `dns.final`, `route.default_domain_resolver`, the target of any other DNS
/// rule, or the resolver of another DNS server / non-node outbound. LAN suffixes and PTR queries
/// must be answered locally (predefined/reject) before any rule that sends them upstream.
pub fn audit_dns(config: &Value) -> Vec<String> {
    let mut v = Vec::new();
    let dns = &config["dns"];
    let outbounds: Vec<&Value> = config["outbounds"].as_array().into_iter().flatten().collect();
    let tunnel_outbound = |tag: &str| {
        outbounds.iter().any(|o| o["tag"] == tag && !matches!(o["type"].as_str(), Some("direct" | "block" | "dns")))
    };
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
        if !is_outside(server) {
            continue;
        }
        let sets: Vec<&str> = r["rule_set"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let cn_only = only("rule_set") && !sets.is_empty() && sets.iter().all(|s| DIRECT_DNS_RULE_SETS.contains(s));
        if !cn_only {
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
            if is_outside(&r) && !node_tags.contains(tag) && o["type"] != "direct" {
                v.push(format!("outbound {tag} resolves names via {r}, outside the tunnel"));
            }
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

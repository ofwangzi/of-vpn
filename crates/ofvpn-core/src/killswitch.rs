//! Kill switch.
//!
//! Layer 1 (implemented): sing-box TUN with `auto_route` + `strict_route`, and proxy groups
//! with no `direct` member. While the core runs, nothing bypasses the tunnel except
//! private/LAN and CN-direct traffic decided by route rules, and if every node is down traffic
//! fails closed instead of going direct.
//!
//! Layer 2 (design, needs Windows testing): if the core process dies, Windows removes the TUN
//! routes and traffic would flow normally. The elevated service therefore (a) restarts the
//! core with backoff and (b) optionally installs WFP block filters while "connected" state is
//! desired, removed only on explicit user disconnect. See docs/DESIGN.md.
//!
//! [`audit`] checks a generated config for kill-switch invariants (used in tests and before
//! handing a config to the core).

use crate::singbox::{TAG_AUTO, TAG_DIRECT, TAG_PROXY};
use serde_json::Value;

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
    v
}

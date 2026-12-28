//! Mobile core bridge over `ofvpn-core`.
//!
//! Keeps Android (and future mobile targets) 100% aligned with desktop `ofvpn-core` for:
//! - Subscription parsing (Shadowrocket base64/plain links, `?fmt=ofvpn`, Clash YAML)
//! - Node geolocation metadata (for the dot-matrix WorldMap)
//! - Pinned `sing-box 1.14.10` JSON config generation adapted for Android `libbox` + `VpnService`
//!   (including per-app split tunneling via `exclude_package` / `include_package`).

use ofvpn_core::geo;
use ofvpn_core::node::Node;
use ofvpn_core::rules::{PolicyGroup, Routing};
use ofvpn_core::secrets::Secret;
use ofvpn_core::singbox::{self, GenOptions};
use ofvpn_core::subscription::{self, Format};
use ofvpn_core::version::CoreVersion;
use ofvpn_core::PINNED_SING_BOX_VERSION;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString};
use std::net::IpAddr;
use std::os::raw::c_char;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileNodeSummary {
    pub name: String,
    pub protocol: String,
    pub server: String,
    pub port: u16,
    pub city: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub insecure: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileSubscriptionResult {
    pub format: String,
    pub nodes: Vec<Node>,
    pub summaries: Vec<MobileNodeSummary>,
    pub warnings: Vec<String>,
    pub skipped: Vec<String>,
    /// Clash `proxy-groups` parsed by `ofvpn-core` into policy groups (empty for link subscriptions).
    #[serde(default)]
    pub policy_groups: Vec<PolicyGroup>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MobileRoutingMode {
    Rule,
    Global,
    Direct,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MobilePerAppRule {
    pub package_name: String,
    /// Target outbound tag ("direct", "proxy", or a specific node tag).
    pub outbound: String,
    /// When true and `outbound` is unavailable, emit a sing-box `reject` rule
    /// instead of falling back to the default proxy/direct route.
    #[serde(default)]
    pub fail_closed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidConfigRequest {
    pub nodes: Vec<Node>,
    pub rules_dir: String,
    pub cache_file: Option<String>,
    pub clash_listen: Option<String>,
    pub clash_secret: String,
    pub routing_mode: MobileRoutingMode,
    pub selected_node: Option<String>,
    #[serde(default)]
    pub pinned_ips: BTreeMap<String, IpAddr>,
    #[serde(default)]
    pub exclude_packages: Vec<String>,
    #[serde(default)]
    pub include_packages: Vec<String>,
    #[serde(default)]
    pub per_app_rules: Vec<MobilePerAppRule>,
    #[serde(default = "default_true")]
    pub ipv6: bool,
    #[serde(default = "default_true")]
    pub fakeip: bool,
    #[serde(default = "default_mtu")]
    pub tun_mtu: u32,
    /// Imported Clash policy groups, compiled into sing-box outbounds by `ofvpn-core`.
    #[serde(default)]
    pub policy_groups: Vec<PolicyGroup>,
}

fn default_true() -> bool {
    true
}

fn default_mtu() -> u32 {
    9000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidConfigOutput {
    pub core_version: String,
    pub config: Value,
    pub node_tags: Vec<String>,
    pub warnings: Vec<String>,
}

/// Parse any supported subscription payload into `ofvpn-core` nodes plus mobile UI summaries.
pub fn parse_subscription_body(body: &str) -> Result<MobileSubscriptionResult, String> {
    if body.trim().is_empty() {
        return Err("subscription body is empty".to_string());
    }
    let (format, report) = subscription::parse_any(body).map_err(|e| e.to_string())?;
    if report.nodes.is_empty() {
        return Err("no valid proxy nodes found".to_string());
    }
    let summaries = report
        .nodes
        .iter()
        .map(|n| {
            let loc = geo::lookup(&n.name);
            MobileNodeSummary {
                name: n.name.clone(),
                protocol: n.protocol().to_string(),
                server: n.server.clone(),
                port: n.port,
                city: Some(loc.city),
                lat: Some(loc.lat),
                lon: Some(loc.lon),
                insecure: n.is_insecure(),
            }
        })
        .collect();

    Ok(MobileSubscriptionResult {
        format: match format {
            Format::Links => "links".into(),
            Format::Clash => "clash".into(),
        },
        nodes: report.nodes,
        summaries,
        warnings: report.warnings,
        skipped: report.skipped,
        policy_groups: report.groups,
    })
}

/// Generate a `sing-box 1.14.10` config via `ofvpn-core` and adapt TUN/routing for Android `libbox`.
pub fn generate_android_config(req: &AndroidConfigRequest) -> Result<AndroidConfigOutput, String> {
    let core_version = CoreVersion::parse(PINNED_SING_BOX_VERSION)
        .ok_or_else(|| "invalid pinned sing-box version".to_string())?;
    let mut opts = GenOptions::new(
        core_version,
        Secret::new(req.clash_secret.clone()),
        req.rules_dir.clone(),
    );
    opts.clash_listen = req
        .clash_listen
        .clone()
        .unwrap_or_else(|| "127.0.0.1:9090".into());
    opts.cache_file = req.cache_file.clone();
    opts.tun = true;
    opts.tun_mtu = req.tun_mtu.clamp(1280, 9000);
    opts.mixed_port = None;
    opts.ipv6 = req.ipv6;
    opts.fakeip = req.fakeip;
    opts.dns_hijack = true;
    opts.manual_selection = req.selected_node.clone();
    opts.pinned_ips = req.pinned_ips.clone();
    opts.auto_sources = BTreeSet::new();

    // Align routing mode with desktop semantics.
    opts.routing = Routing {
        cn_direct: matches!(req.routing_mode, MobileRoutingMode::Rule),
        groups: req.policy_groups.clone(),
        ..Default::default()
    };

    let generated = singbox::generate(&req.nodes, &opts).map_err(|e| e.to_string())?;
    let mut config = generated.config;
    let mut warnings = generated.warnings;

    let available_tags: BTreeSet<String> = config
        .get("outbounds")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|o| o.get("tag").and_then(Value::as_str).map(String::from))
                .collect()
        })
        .unwrap_or_default();

    // Adapt TUN inbound for Android VpnService / libbox.
    if let Some(inbounds) = config.get_mut("inbounds").and_then(Value::as_array_mut) {
        for inbound in inbounds.iter_mut() {
            if inbound.get("type").and_then(Value::as_str) == Some("tun") {
                if let Some(obj) = inbound.as_object_mut() {
                    // Android VpnService manages interface naming itself.
                    obj.remove("interface_name");
                    let mut seen_ex = BTreeSet::new();
                    let excludes: Vec<String> = req
                        .exclude_packages
                        .iter()
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty() && seen_ex.insert(*s))
                        .map(str::to_string)
                        .collect();
                    if !excludes.is_empty() {
                        obj.insert("exclude_package".into(), json!(excludes));
                    }
                    let mut seen_in = BTreeSet::new();
                    let includes: Vec<String> = req
                        .include_packages
                        .iter()
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty() && seen_in.insert(*s))
                        .map(str::to_string)
                        .collect();
                    if !includes.is_empty() {
                        obj.insert("include_package".into(), json!(includes));
                    }
                }
            }
        }
    }

    // Direct mode routes final traffic to `direct` while keeping nodes/clash_api ready.
    if matches!(req.routing_mode, MobileRoutingMode::Direct) {
        if let Some(route) = config.get_mut("route").and_then(Value::as_object_mut) {
            route.insert("final".into(), json!(singbox::TAG_DIRECT));
        }
    }

    if !req.per_app_rules.is_empty() {
        let mut injected = Vec::new();
        for rule in &req.per_app_rules {
            let pkg = rule.package_name.trim();
            if pkg.is_empty() {
                continue;
            }
            if available_tags.contains(&rule.outbound) {
                injected.push(json!({
                    "package_name": [pkg],
                    "outbound": rule.outbound,
                }));
            } else if rule.fail_closed {
                warnings.push(format!(
                    "per-app outbound '{}' unavailable for {}; blocking via fail-closed reject",
                    rule.outbound, pkg
                ));
                injected.push(json!({
                    "package_name": [pkg],
                    "action": "reject",
                }));
            } else {
                warnings.push(format!(
                    "per-app outbound '{}' unavailable for {}; falling back to default route",
                    rule.outbound, pkg
                ));
            }
        }
        if !injected.is_empty() {
            if let Some(rules) = config
                .get_mut("route")
                .and_then(|r| r.get_mut("rules"))
                .and_then(Value::as_array_mut)
            {
                let insert_at = rules
                    .iter()
                    .position(|r| {
                        !matches!(
                            r.get("action").and_then(Value::as_str),
                            Some("sniff") | Some("hijack-dns")
                        )
                    })
                    .unwrap_or(rules.len());
                for (idx, item) in injected.into_iter().enumerate() {
                    rules.insert(insert_at + idx, item);
                }
            }
        }
    }

    Ok(AndroidConfigOutput {
        core_version: PINNED_SING_BOX_VERSION.into(),
        config,
        node_tags: generated.node_tags,
        warnings,
    })
}

/// JSON-over-C-ABI entrypoint for Android JNI / UniFFI thin bindings.
///
/// # Safety
/// `input` must be either null or a valid, NUL-terminated UTF-8 C string.
/// The returned pointer must be freed once via `ofvpn_mobile_free_string`.
#[no_mangle]
pub unsafe extern "C" fn ofvpn_mobile_parse_subscription_json(input: *const c_char) -> *mut c_char {
    let result = if input.is_null() {
        Err("null input".to_string())
    } else {
        match CStr::from_ptr(input).to_str() {
            Ok(s) => parse_subscription_body(s).and_then(|r| serde_json::to_string(&r).map_err(|e| e.to_string())),
            Err(e) => Err(format!("invalid utf-8: {e}")),
        }
    };
    into_c_response(result)
}

/// JSON-over-C-ABI entrypoint for Android config generation.
///
/// # Safety
/// `input` must be either null or a valid, NUL-terminated UTF-8 C string.
/// The returned pointer must be freed once via `ofvpn_mobile_free_string`.
#[no_mangle]
pub unsafe extern "C" fn ofvpn_mobile_generate_config_json(input: *const c_char) -> *mut c_char {
    let result = if input.is_null() {
        Err("null input".to_string())
    } else {
        match CStr::from_ptr(input).to_str() {
            Ok(s) => serde_json::from_str::<AndroidConfigRequest>(s)
                .map_err(|e| format!("invalid request json: {e}"))
                .and_then(|req| generate_android_config(&req))
                .and_then(|out| serde_json::to_string(&out).map_err(|e| e.to_string())),
            Err(e) => Err(format!("invalid utf-8: {e}")),
        }
    };
    into_c_response(result)
}

/// Frees a C string previously returned by an `ofvpn_mobile_*` function.
///
/// # Safety
/// `ptr` must be null or a pointer returned by this library that has not been freed yet.
#[no_mangle]
pub unsafe extern "C" fn ofvpn_mobile_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(CString::from_raw(ptr));
    }
}

fn into_c_response(res: Result<String, String>) -> *mut c_char {
    let payload = match res {
        Ok(ok_json) => format!("{{\"ok\":true,\"data\":{ok_json}}}"),
        Err(err) => json!({ "ok": false, "error": err }).to_string(),
    };
    CString::new(payload)
        .unwrap_or_else(|_| CString::new("{\"ok\":false,\"error\":\"interior nul\"}").unwrap())
        .into_raw()
}

fn format_json_response(res: Result<String, String>) -> String {
    match res {
        Ok(ok_json) => format!("{{\"ok\":true,\"data\":{ok_json}}}"),
        Err(err) => json!({ "ok": false, "error": err }).to_string(),
    }
}

/// Pure-Rust JSON envelope helper for subscription parsing (shared by JNI and tests).
pub fn parse_subscription_json(body: &str) -> String {
    let res = parse_subscription_body(body)
        .and_then(|r| serde_json::to_string(&r).map_err(|e| e.to_string()));
    format_json_response(res)
}

/// Pure-Rust JSON envelope helper for Android sing-box config generation (shared by JNI and tests).
pub fn build_android_config_json(request_json: &str) -> String {
    let res = serde_json::from_str::<AndroidConfigRequest>(request_json)
        .map_err(|e| format!("invalid request json: {e}"))
        .and_then(|req| generate_android_config(&req))
        .and_then(|out| serde_json::to_string(&out).map_err(|e| e.to_string()));
    format_json_response(res)
}

/// Returns core and crate version metadata as a JSON envelope.
pub fn mobile_version_json() -> String {
    let data = json!({
        "crateVersion": env!("CARGO_PKG_VERSION"),
        "coreVersion": PINNED_SING_BOX_VERSION,
        "singBoxVersion": PINNED_SING_BOX_VERSION,
    })
    .to_string();
    format_json_response(Ok(data))
}

#[cfg(target_os = "android")]
mod android_jni {
    use super::*;
    use jni::objects::{JClass, JString};
    use jni::sys::jstring;
    use jni::JNIEnv;

    fn into_jstring(env: &JNIEnv, value: &str) -> jstring {
        match env.new_string(value) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }

    fn catch_json<F>(f: F) -> String
    where
        F: FnOnce() -> String + std::panic::UnwindSafe,
    {
        match std::panic::catch_unwind(f) {
            Ok(s) => s,
            Err(_) => {
                json!({ "ok": false, "error": "panic inside ofvpn-mobile JNI bridge" }).to_string()
            }
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_io_ofvpn_android_core_OfVpnMobileBridge_parseSubscriptionNative(
        mut env: JNIEnv,
        _class: JClass,
        body: JString,
    ) -> jstring {
        let input = env
            .get_string(&body)
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let out = catch_json(|| parse_subscription_json(&input));
        into_jstring(&env, &out)
    }

    #[no_mangle]
    pub extern "system" fn Java_io_ofvpn_android_core_OfVpnMobileBridge_buildAndroidConfigNative(
        mut env: JNIEnv,
        _class: JClass,
        request_json: JString,
    ) -> jstring {
        let input = env
            .get_string(&request_json)
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let out = catch_json(|| build_android_config_json(&input));
        into_jstring(&env, &out)
    }

    #[no_mangle]
    pub extern "system" fn Java_io_ofvpn_android_core_OfVpnMobileBridge_mobileVersionNative(
        env: JNIEnv,
        _class: JClass,
    ) -> jstring {
        let out = catch_json(mobile_version_json);
        into_jstring(&env, &out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    pub(super) const SAMPLE_VLESS: &str = "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?encryption=none&security=tls&sni=example.com&type=tcp#%E6%97%A5%E6%9C%AC%20%E4%B8%9C%E4%BA%AC%2001";

    #[test]
    fn parses_subscription_and_attaches_geo() {
        let parsed = parse_subscription_body(SAMPLE_VLESS).expect("parse sample vless");
        assert_eq!(parsed.format, "links");
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(parsed.summaries.len(), 1);
        assert_eq!(parsed.summaries[0].protocol, "vless");
        assert_eq!(parsed.summaries[0].city.as_deref(), Some("东京"));
    }

    #[test]
    fn generates_android_config_with_per_app_split_tunnel() {
        let parsed = parse_subscription_body(SAMPLE_VLESS).unwrap();
        let mut pinned = BTreeMap::new();
        pinned.insert(
            "198.51.100.10".to_string(),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        );
        let req = AndroidConfigRequest {
            nodes: parsed.nodes,
            rules_dir: "/data/user/0/io.ofvpn.android/files/rules".into(),
            cache_file: Some("/data/user/0/io.ofvpn.android/cache/cache.db".into()),
            clash_listen: Some("127.0.0.1:9090".into()),
            clash_secret: "0123456789abcdef0123456789abcdef".into(),
            routing_mode: MobileRoutingMode::Rule,
            selected_node: None,
            pinned_ips: pinned,
            exclude_packages: vec!["com.tencent.mm".into(), "com.eg.android.AlipayGphone".into()],
            include_packages: vec![],
            per_app_rules: vec![],
            ipv6: true,
            fakeip: true,
            policy_groups: Vec::new(),
            tun_mtu: 9000,
        };

        let out = generate_android_config(&req).expect("generate android config");
        assert_eq!(out.core_version, PINNED_SING_BOX_VERSION);
        assert_eq!(out.node_tags.len(), 1);

        let tun = out.config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["type"] == "tun")
            .expect("tun inbound");
        assert!(tun.get("interface_name").is_none());
        assert_eq!(
            tun["exclude_package"],
            json!(["com.tencent.mm", "com.eg.android.AlipayGphone"])
        );
    }

    #[test]
    fn per_app_fail_closed_emits_reject_rule_when_outbound_missing() {
        let parsed = parse_subscription_body(SAMPLE_VLESS).expect("parse");
        let selected = parsed.nodes[0].name.clone();
        let req = AndroidConfigRequest {
            nodes: parsed.nodes,
            selected_node: Some(selected),
            routing_mode: MobileRoutingMode::Rule,
            clash_secret: "0123456789abcdef0123456789abcdef".into(),
            clash_listen: None,
            rules_dir: "/tmp/ofvpn-rules".into(),
            cache_file: None,
            policy_groups: Vec::new(),
            tun_mtu: 9000,
            ipv6: false,
            fakeip: true,
            exclude_packages: vec!["io.ofvpn.android".into()],
            include_packages: vec![],
            per_app_rules: vec![
                MobilePerAppRule {
                    package_name: "com.twitter.android".into(),
                    outbound: "Missing-US-Node".into(),
                    fail_closed: true,
                },
                MobilePerAppRule {
                    package_name: "com.eg.android.AlipayGphone".into(),
                    outbound: "direct".into(),
                    fail_closed: false,
                },
            ],
            pinned_ips: BTreeMap::new(),
        };
        let out = generate_android_config(&req).expect("generate fail-closed config");
        assert!(out.warnings.iter().any(|w| w.contains("fail-closed reject")));
        let rules = out.config["route"]["rules"].as_array().expect("route rules");
        assert!(rules.iter().any(|r| {
            r.get("package_name") == Some(&json!(["com.twitter.android"]))
                && r.get("action") == Some(&json!("reject"))
        }));
        assert!(rules.iter().any(|r| {
            r.get("package_name") == Some(&json!(["com.eg.android.AlipayGphone"]))
                && r.get("outbound") == Some(&json!("direct"))
        }));
    }

    #[test]
    fn direct_mode_sets_final_to_direct() {
        let parsed = parse_subscription_body(SAMPLE_VLESS).unwrap();
        let req = AndroidConfigRequest {
            nodes: parsed.nodes,
            rules_dir: "/tmp/rules".into(),
            cache_file: None,
            clash_listen: None,
            clash_secret: "0123456789abcdef0123456789abcdef".into(),
            routing_mode: MobileRoutingMode::Direct,
            selected_node: None,
            pinned_ips: BTreeMap::new(),
            exclude_packages: vec![],
            include_packages: vec![],
            per_app_rules: vec![],
            ipv6: false,
            fakeip: true,
            policy_groups: Vec::new(),
            tun_mtu: 1500,
        };
        let out = generate_android_config(&req).expect("generate direct config");
        assert_eq!(out.config["route"]["final"], json!("direct"));
    }

    #[test]
    fn json_envelope_helpers_return_valid_json() {
        let ver: Value = serde_json::from_str(&mobile_version_json()).unwrap();
        assert_eq!(ver["ok"], json!(true));
        assert_eq!(ver["data"]["singBoxVersion"], json!(PINNED_SING_BOX_VERSION));

        let sub: Value = serde_json::from_str(&parse_subscription_json(SAMPLE_VLESS)).unwrap();
        assert_eq!(sub["ok"], json!(true));
        assert_eq!(sub["data"]["nodes"].as_array().unwrap().len(), 1);

        let bad: Value = serde_json::from_str(&build_android_config_json("{invalid")).unwrap();
        assert_eq!(bad["ok"], json!(false));
        assert!(bad["error"].as_str().unwrap().contains("invalid request json"));
    }

    #[test]
    fn rejects_empty_and_malformed_subscription() {
        let empty: Value = serde_json::from_str(&parse_subscription_json("   \n\t  ")).unwrap();
        assert_eq!(empty["ok"], json!(false));

        let garbage: Value = serde_json::from_str(&parse_subscription_json("not-a-valid-proxy-uri")).unwrap();
        assert_eq!(garbage["ok"], json!(false));
    }

    #[test]
    fn clamps_extreme_tun_mtu_and_deduplicates_packages() {
        let parsed = parse_subscription_body(SAMPLE_VLESS).expect("parse vless");
        let req = AndroidConfigRequest {
            nodes: parsed.nodes,
            rules_dir: "/data/user/0/io.ofvpn.android/files/rules".into(),
            cache_file: None,
            clash_listen: None,
            clash_secret: "ofvpn-mobile-test-clash-secret01".into(),
            routing_mode: MobileRoutingMode::Rule,
            selected_node: None,
            pinned_ips: BTreeMap::new(),
            exclude_packages: vec![
                "com.tencent.mm".into(),
                "com.tencent.mm".into(),
                "  ".into(),
                "com.eg.android.AlipayGphone".into(),
            ],
            include_packages: vec![],
            per_app_rules: vec![],
            ipv6: false,
            fakeip: true,
            policy_groups: Vec::new(),
            tun_mtu: 99999,
        };
        let out = generate_android_config(&req).expect("generate config");
        let tun = out.config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["type"] == "tun")
            .unwrap();
        assert_eq!(tun["mtu"], json!(9000));
        let excludes = tun["exclude_package"].as_array().unwrap();
        assert_eq!(excludes.len(), 2);
    }

    #[test]
    fn fail_closed_false_does_not_emit_reject_when_outbound_missing() {
        let parsed = parse_subscription_body(SAMPLE_VLESS).expect("parse vless");
        let req = AndroidConfigRequest {
            nodes: parsed.nodes,
            rules_dir: "/data/user/0/io.ofvpn.android/files/rules".into(),
            cache_file: None,
            clash_listen: None,
            clash_secret: "ofvpn-mobile-test-clash-secret01".into(),
            routing_mode: MobileRoutingMode::Rule,
            selected_node: None,
            pinned_ips: BTreeMap::new(),
            exclude_packages: vec![],
            include_packages: vec![],
            per_app_rules: vec![MobilePerAppRule {
                package_name: "com.example.soft".into(),
                outbound: "deleted-line".into(),
                fail_closed: false,
            }],
            ipv6: false,
            fakeip: true,
            policy_groups: Vec::new(),
            tun_mtu: 1200,
        };
        let out = generate_android_config(&req).expect("generate config");
        let tun = out.config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["type"] == "tun")
            .unwrap();
        assert_eq!(tun["mtu"], json!(1280));
        let rules = out.config["route"]["rules"].as_array().unwrap();
        assert!(!rules.iter().any(|r| {
            r.get("action") == Some(&json!("reject"))
                && r.get("package_name") == Some(&json!(["com.example.soft"]))
        }));
    }
}

#[cfg(test)]
mod clash_group_tests {
    use super::*;

    const SAMPLE_CLASH_GROUPS: &str = r#"proxies:
  - { name: hk-node-1, type: trojan, server: 198.51.100.21, port: 443, password: demo-pw }
  - { name: hk-node-2, type: trojan, server: 198.51.100.22, port: 443, password: demo-pw }
  - { name: sg-node, type: trojan, server: 198.51.100.23, port: 443, password: demo-pw }
proxy-groups:
  - { name: HK Fallback, type: fallback, proxies: [hk-node-1, hk-node-2] }
  - { name: Auto Pick, type: url-test, proxies: [sg-node, hk-node-1] }
"#;

    fn request(nodes: Vec<Node>, groups: Vec<PolicyGroup>) -> AndroidConfigRequest {
        AndroidConfigRequest {
            nodes,
            rules_dir: "/data/user/0/io.ofvpn.android/files/rules".into(),
            cache_file: None,
            clash_listen: None,
            clash_secret: "ofvpn-mobile-test-clash-secret01".into(),
            routing_mode: MobileRoutingMode::Rule,
            selected_node: None,
            pinned_ips: BTreeMap::new(),
            exclude_packages: vec![],
            include_packages: vec![],
            per_app_rules: vec![],
            ipv6: false,
            fakeip: true,
            policy_groups: groups,
            tun_mtu: 9000,
        }
    }

    #[test]
    fn clash_proxy_groups_are_exposed_in_subscription_result() {
        let parsed = parse_subscription_body(SAMPLE_CLASH_GROUPS).expect("parse clash");
        assert_eq!(parsed.format, "clash");
        assert_eq!(parsed.nodes.len(), 3);
        let names: Vec<_> = parsed.policy_groups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(names, ["HK Fallback", "Auto Pick"]);
        assert_eq!(parsed.policy_groups[0].members, ["hk-node-1", "hk-node-2"]);
        assert_eq!(parsed.policy_groups[0].kind, ofvpn_core::rules::GroupKind::Fallback);
        assert_eq!(parsed.policy_groups[1].kind, ofvpn_core::rules::GroupKind::Auto);

        let envelope: Value = serde_json::from_str(&parse_subscription_json(SAMPLE_CLASH_GROUPS)).unwrap();
        let groups = envelope["data"]["policyGroups"].as_array().expect("policyGroups array");
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0]["type"], json!("fallback"));
        assert_eq!(groups[0]["failClosed"], json!(false));
        assert!(groups[0]["id"].as_str().unwrap().starts_with("clash-"));
    }

    #[test]
    fn link_subscription_has_no_policy_groups() {
        let parsed = parse_subscription_body(super::tests::SAMPLE_VLESS).expect("parse vless");
        assert!(parsed.policy_groups.is_empty());
    }

    #[test]
    fn imported_policy_groups_compile_into_android_outbounds() {
        let parsed = parse_subscription_body(SAMPLE_CLASH_GROUPS).expect("parse clash");
        let groups = parsed.policy_groups.clone();
        let out = generate_android_config(&request(parsed.nodes, groups.clone())).expect("generate");
        let outbounds = out.config["outbounds"].as_array().unwrap();
        let fallback_tag = format!("group-{}", groups[0].id);
        let auto_tag = format!("group-{}", groups[1].id);
        let fb = outbounds.iter().find(|o| o["tag"] == json!(fallback_tag)).expect("fallback group outbound");
        assert_eq!(fb["type"], json!("selector"));
        assert_eq!(fb["outbounds"], json!(["hk-node-1", "hk-node-2"]));
        let auto = outbounds.iter().find(|o| o["tag"] == json!(auto_tag)).expect("auto group outbound");
        assert_eq!(auto["type"], json!("urltest"));
    }

    #[test]
    fn fail_closed_group_with_missing_pinned_member_keeps_only_pin_semantics() {
        let parsed = parse_subscription_body(SAMPLE_CLASH_GROUPS).expect("parse clash");
        let mut groups = parsed.policy_groups.clone();
        // Simulate a refresh that dropped the pinned node while the user kept a strict pin.
        groups[0].fail_closed = true;
        groups[0].manual_member = Some("hk-node-2".into());
        groups[0].members = vec!["hk-node-1".into()];
        let nodes: Vec<Node> = parsed.nodes.into_iter().filter(|n| n.name != "hk-node-2").collect();
        let out = generate_android_config(&request(nodes, groups.clone())).expect("generate");
        let tag = format!("group-{}", groups[0].id);
        let outbounds = out.config["outbounds"].as_array().unwrap();
        let fb = outbounds.iter().find(|o| o["tag"] == json!(tag));
        // A strict pin must never silently fall back to another member.
        if let Some(fb) = fb {
            let members = fb["outbounds"].as_array().cloned().unwrap_or_default();
            assert!(!members.contains(&json!("hk-node-1")), "strict pin fell back: {fb}");
        }
    }

    #[test]
    fn request_json_without_policy_groups_still_deserializes() {
        let parsed = parse_subscription_body(super::tests::SAMPLE_VLESS).unwrap();
        let mut v = serde_json::to_value(request(parsed.nodes, vec![])).unwrap();
        v.as_object_mut().unwrap().remove("policyGroups");
        let env: Value = serde_json::from_str(&build_android_config_json(&v.to_string())).unwrap();
        assert_eq!(env["ok"], json!(true), "{env}");
    }
}

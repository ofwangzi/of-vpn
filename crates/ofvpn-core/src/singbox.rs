//! sing-box (>= 1.15) configuration generator.
//!
//! Layout of the generated config:
//! * inbound `tun-in`: TUN with `auto_route` + `strict_route` (kill switch while the core runs).
//! * outbounds: one per node, `auto` (urltest over all nodes), `proxy` (selector, default `auto`),
//!   `direct`, optional `isp-exit` (detours through `proxy`). Groups NEVER contain `direct`.
//! * DNS: fakeip for proxied A/AAAA, CN (geosite-cn) → 223.5.5.5 DoH direct, everything else →
//!   remote DoH detoured via `proxy`.
//! * route: sniff, hijack-dns, private → direct, geosite-cn/geoip-cn (local .srs) → direct,
//!   final → `proxy` (or `isp-exit`).
//! * experimental: clash_api on 127.0.0.1 with a random secret; cache_file storing fakeip.

use crate::error::{Error, Result};
use crate::node::{Node, NodeKind, Transport, VlessSecurity};
use crate::secrets::Secret;
use crate::version::CoreVersion;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::HashSet;

pub const TAG_PROXY: &str = "proxy";
pub const TAG_AUTO: &str = "auto";
pub const TAG_DIRECT: &str = "direct";
pub const TAG_ISP: &str = "isp-exit";
const RESERVED: &[&str] = &[TAG_PROXY, TAG_AUTO, TAG_DIRECT, TAG_ISP];

/// Optional chained "ISP" exit (e.g. a residential US proxy) reached *through* the proxy group.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IspExit {
    pub enabled: bool,
    /// "socks" or "http"
    pub protocol: String,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    /// Loaded from the secret store, never (de)serialized with settings.
    #[serde(skip)]
    pub password: Option<Secret>,
}

#[derive(Debug, Clone)]
pub struct GenOptions {
    pub core_version: CoreVersion,
    pub clash_listen: String,
    pub clash_secret: Secret,
    /// Directory containing geosite-cn.srs and geoip-cn.srs (bundled with the app).
    pub rules_dir: String,
    pub remote_dns: String,
    pub cn_dns: String,
    pub urltest_url: String,
    pub urltest_interval: String,
    pub urltest_tolerance: u32,
    pub tun_interface: String,
    pub tun_mtu: u32,
    /// None = sing-box 1.15 built-in stack (the `stack` option is deprecated since 1.15).
    pub tun_stack: Option<String>,
    pub isp_exit: Option<IspExit>,
    pub log_level: String,
    /// Path for sing-box cache_file (fakeip persistence). None disables cache_file.
    pub cache_file: Option<String>,
}

impl GenOptions {
    pub fn new(core_version: CoreVersion, clash_secret: Secret, rules_dir: impl Into<String>) -> Self {
        GenOptions {
            core_version,
            clash_listen: "127.0.0.1:9090".into(),
            clash_secret,
            rules_dir: rules_dir.into(),
            remote_dns: "1.1.1.1".into(),
            cn_dns: "223.5.5.5".into(),
            urltest_url: "https://www.gstatic.com/generate_204".into(),
            urltest_interval: "5m".into(),
            urltest_tolerance: 50,
            tun_interface: "ofVPN".into(),
            tun_mtu: 9000,
            tun_stack: None,
            isp_exit: None,
            log_level: "warn".into(),
            cache_file: Some("cache.db".into()),
        }
    }
}

#[derive(Debug)]
pub struct Generated {
    pub config: Value,
    pub node_tags: Vec<String>,
    pub warnings: Vec<String>,
}

pub fn generate(nodes: &[Node], opts: &GenOptions) -> Result<Generated> {
    validate_opts(opts)?;
    let mut warnings = Vec::new();
    let mut outbounds = Vec::new();
    let mut tags = Vec::new();
    let mut seen = HashSet::new();
    for n in nodes {
        if RESERVED.contains(&n.name.as_str()) {
            warnings.push(format!("node '{}': name is reserved, skipped", n.name));
            continue;
        }
        if !seen.insert(n.name.clone()) {
            warnings.push(format!("node '{}': duplicate name, skipped", n.name));
            continue;
        }
        match node_outbound(n, opts) {
            Ok(ob) => {
                tags.push(n.name.clone());
                outbounds.push(ob);
            }
            Err(e) => warnings.push(format!("node '{}': skipped: {e}", n.name)),
        }
    }
    if tags.is_empty() {
        return Err(Error::Invalid("no usable nodes".into()));
    }

    let mut selector_members = vec![Value::from(TAG_AUTO)];
    selector_members.extend(tags.iter().cloned().map(Value::from));
    outbounds.push(json!({
        "type": "urltest", "tag": TAG_AUTO, "outbounds": tags,
        "url": opts.urltest_url, "interval": opts.urltest_interval, "tolerance": opts.urltest_tolerance,
    }));
    outbounds.push(json!({
        "type": "selector", "tag": TAG_PROXY, "outbounds": selector_members, "default": TAG_AUTO,
        "interrupt_exist_connections": true,
    }));
    outbounds.push(json!({ "type": "direct", "tag": TAG_DIRECT }));

    let mut final_out = TAG_PROXY;
    if let Some(isp) = opts.isp_exit.as_ref().filter(|i| i.enabled) {
        outbounds.push(isp_outbound(isp)?);
        final_out = TAG_ISP;
    }

    let rules_dir = opts.rules_dir.trim_end_matches(['/', '\\']);
    let mut experimental = Map::new();
    experimental.insert(
        "clash_api".into(),
        json!({
            "external_controller": opts.clash_listen,
            "secret": opts.clash_secret.expose(),
            "access_control_allow_origin": ["http://tauri.localhost", "tauri://localhost"],
            "access_control_allow_private_network": false,
        }),
    );
    if let Some(cf) = &opts.cache_file {
        experimental.insert("cache_file".into(), json!({ "enabled": true, "path": cf, "store_fakeip": true }));
    }

    let mut tun = json!({
        "type": "tun", "tag": "tun-in", "interface_name": opts.tun_interface,
        "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
        "mtu": opts.tun_mtu, "auto_route": true, "strict_route": true,
    });
    if let Some(stack) = &opts.tun_stack {
        tun["stack"] = json!(stack);
    }

    let config = json!({
        "log": { "level": opts.log_level, "timestamp": true },
        "dns": {
            "servers": [
                { "type": "https", "tag": "dns-remote", "server": opts.remote_dns, "detour": TAG_PROXY },
                { "type": "https", "tag": "dns-cn", "server": opts.cn_dns },
                { "type": "fakeip", "tag": "dns-fakeip", "inet4_range": "198.18.0.0/15", "inet6_range": "fc00::/18" }
            ],
            "rules": [
                { "domain_suffix": ["lan", "local", "localhost", "home.arpa", "in-addr.arpa", "ip6.arpa"], "server": "dns-cn" },
                { "rule_set": ["geosite-cn"], "server": "dns-cn" },
                { "query_type": ["A", "AAAA"], "server": "dns-fakeip" }
            ],
            "final": "dns-remote",
        },
        "inbounds": [tun],
        "outbounds": outbounds,
        "route": {
            "rules": [
                { "action": "sniff" },
                { "protocol": "dns", "action": "hijack-dns" },
                { "ip_is_private": true, "outbound": TAG_DIRECT },
                { "rule_set": ["geosite-cn", "geoip-cn"], "outbound": TAG_DIRECT }
            ],
            "rule_set": [
                { "type": "local", "tag": "geosite-cn", "format": "binary", "path": format!("{rules_dir}/geosite-cn.srs") },
                { "type": "local", "tag": "geoip-cn", "format": "binary", "path": format!("{rules_dir}/geoip-cn.srs") }
            ],
            "final": final_out,
            "auto_detect_interface": true,
            "default_domain_resolver": { "server": "dns-cn" },
        },
        "experimental": experimental,
    });
    Ok(Generated { config, node_tags: tags, warnings })
}

fn validate_opts(o: &GenOptions) -> Result<()> {
    let addr: std::net::SocketAddr =
        o.clash_listen.parse().map_err(|_| Error::Invalid("clash_listen must be ip:port".into()))?;
    if !addr.ip().is_loopback() {
        return Err(Error::Invalid("clash_api must listen on loopback only".into()));
    }
    if o.clash_secret.expose().len() < 32 {
        return Err(Error::Invalid("clash secret too short".into()));
    }
    Ok(())
}

fn isp_outbound(i: &IspExit) -> Result<Value> {
    let ty = match i.protocol.as_str() {
        "socks" | "socks5" => "socks",
        "http" => "http",
        p => return Err(Error::Unsupported(format!("isp exit protocol {p}"))),
    };
    let mut ob = json!({ "type": ty, "tag": TAG_ISP, "server": i.server, "server_port": i.port, "detour": TAG_PROXY });
    if let Some(u) = &i.username {
        ob["username"] = json!(u);
    }
    if let Some(p) = &i.password {
        ob["password"] = json!(p.expose());
    }
    Ok(ob)
}

fn node_outbound(n: &Node, opts: &GenOptions) -> Result<Value> {
    match &n.kind {
        NodeKind::Vless { uuid, flow, security, transport } => {
            let mut ob = json!({
                "type": "vless", "tag": n.name, "server": n.server, "server_port": n.port,
                "uuid": uuid, "packet_encoding": "xudp",
            });
            if let Some(f) = flow {
                ob["flow"] = json!(f);
            }
            match security {
                VlessSecurity::None => {}
                VlessSecurity::Tls { sni, fingerprint, alpn } => {
                    let mut tls =
                        json!({ "enabled": true, "server_name": sni.clone().unwrap_or_else(|| n.server.clone()) });
                    if !alpn.is_empty() {
                        tls["alpn"] = json!(alpn);
                    }
                    if let Some(fp) = fingerprint {
                        tls["utls"] = json!({ "enabled": true, "fingerprint": fp });
                    }
                    ob["tls"] = tls;
                }
                VlessSecurity::Reality { sni, public_key, short_id, fingerprint } => {
                    ob["tls"] = json!({
                        "enabled": true, "server_name": sni,
                        "utls": { "enabled": true, "fingerprint": fingerprint },
                        "reality": { "enabled": true, "public_key": public_key, "short_id": short_id },
                    });
                }
            }
            match transport {
                Transport::Tcp => {}
                Transport::Ws { path, host, max_early_data } => {
                    let mut t = json!({ "type": "ws", "path": path });
                    if let Some(h) = host {
                        t["headers"] = json!({ "Host": h });
                    }
                    if let Some(ed) = max_early_data {
                        t["max_early_data"] = json!(ed);
                        t["early_data_header_name"] = json!("Sec-WebSocket-Protocol");
                    }
                    ob["transport"] = t;
                }
                Transport::Grpc { service_name } => {
                    ob["transport"] = json!({ "type": "grpc", "service_name": service_name });
                }
            }
            Ok(ob)
        }
        NodeKind::Hysteria2 { password, sni, certificate_sha256, obfs_password } => {
            let mut tls = json!({ "enabled": true, "server_name": sni.clone().unwrap_or_else(|| n.server.clone()) });
            if let Some(pin) = certificate_sha256 {
                if !opts.core_version.supports_certificate_sha256() {
                    return Err(Error::Unsupported(format!(
                        "certificate pinning needs sing-box >= {}, core is {}",
                        CoreVersion::CERT_SHA256_MIN,
                        opts.core_version
                    )));
                }
                tls["certificate_sha256"] = json!([pin]);
            }
            let mut ob = json!({
                "type": "hysteria2", "tag": n.name, "server": n.server, "server_port": n.port,
                "password": password, "tls": tls,
            });
            if let Some(op) = obfs_password {
                ob["obfs"] = json!({ "type": "salamander", "password": op });
            }
            Ok(ob)
        }
    }
}

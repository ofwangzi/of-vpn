//! Explicit private routes on a single existing interface while ofVPN owns the TUN.
//!
//! Capture the subnets at the TUN so the application's rules can still reject a flow.
//! Only the core dials the selected interface. Ordinary applications get no new WFP permit.

use crate::rules::{self, Cidr, Routing, RuleAction, RuleKind};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::IpAddr;

pub const DATA_TAG: &str = "local-split";
pub const DNS_TAG: &str = "dns-local-split";
const TUN_TAG: &str = "tun-in";
const DNS_PORTS: &[u16] = &[53, 853, 5353, 5355];
const LIMIT: usize = 32;
const PRIVATE: &[&str] = &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"];
const RESERVED: &[&str] = &["172.19.0.0/30", "fdfe:dcba:9876::/126", "198.18.0.0/15", "fc00::/18"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SplitTunnelSettings {
    pub interface: String,
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub dns_server: Option<String>,
    #[serde(default)]
    pub dns_suffixes: Vec<String>,
}

impl SplitTunnelSettings {
    /// Used both by configuration generation and when auditing a raw privileged request.
    pub fn normalized(&self) -> Result<Self, String> {
        let alias = self.interface.trim();
        if alias.is_empty()
            || alias.encode_utf16().count() > 256
            || alias.eq_ignore_ascii_case("ofvpn")
            || alias.to_ascii_lowercase().contains("loopback")
            || alias
                .chars()
                .any(|c| c.is_control() || matches!(c, '\\' | '/' | '<' | '>' | '"' | ':' | '|' | '?' | '*'))
        {
            return Err("共存配置需要有效的 Windows 网卡名称，且不能使用 ofVPN 或环回网卡".into());
        }
        if !(1..=LIMIT).contains(&self.cidrs.len()) {
            return Err(format!("共存配置需要 1–{LIMIT} 个私有网段"));
        }
        let allowed: Vec<_> = PRIVATE.iter().filter_map(|s| Cidr::parse(s)).collect();
        let reserved: Vec<_> = RESERVED.iter().filter_map(|s| Cidr::parse(s)).collect();
        let mut nets = Vec::new();
        for cidr in &self.cidrs {
            let net = Cidr::parse(cidr).ok_or("共存配置的网段格式无效")?;
            let min_prefix = if net.addr.is_ipv4() { 16 } else { 48 };
            if net.prefix < min_prefix || !allowed.iter().any(|p| p.contains(net.addr)) {
                return Err("共存配置只接受 /16–/32 的私有 IPv4 网段或 /48–/128 的 IPv6 ULA 网段".into());
            }
            if reserved.iter().any(|old| net.overlaps(old)) || nets.iter().any(|old| net.overlaps(old)) {
                return Err("共存网段不能相互重叠，也不能覆盖 ofVPN 网卡或 FakeIP 地址池".into());
            }
            nets.push(net);
        }
        let dns_server = match &self.dns_server {
            Some(value) => {
                let ip = value.trim().parse::<IpAddr>().map_err(|_| "企业 DNS 需要填写私有 IP 地址")?;
                if !nets.iter().any(|net| net.contains(ip)) {
                    return Err("企业 DNS 地址必须位于已配置的共存网段内".into());
                }
                if !(1..=LIMIT).contains(&self.dns_suffixes.len()) {
                    return Err(format!("企业 DNS 需要 1–{LIMIT} 个明确的域名后缀"));
                }
                Some(ip.to_string())
            }
            None if self.dns_suffixes.is_empty() => None,
            None => return Err("企业 DNS 域名后缀需要配对指定解析器".into()),
        };
        let mut suffixes = Vec::<String>::new();
        for suffix in &self.dns_suffixes {
            let suffix = suffix.trim().trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase();
            if !valid_suffix(&suffix)
                || suffixes.iter().any(|old| contains_suffix(old, &suffix) || contains_suffix(&suffix, old))
            {
                return Err("企业 DNS 后缀必须是独立、互不重叠的多段域名".into());
            }
            suffixes.push(suffix);
        }
        Ok(Self {
            interface: alias.into(),
            cidrs: nets.iter().map(ToString::to_string).collect(),
            dns_server,
            dns_suffixes: suffixes,
        })
    }

    pub(crate) fn covers(&self, route: Cidr) -> bool {
        self.cidrs.iter().filter_map(|s| Cidr::parse(s)).any(|scope| {
            scope.addr.is_ipv4() == route.addr.is_ipv4() && scope.prefix <= route.prefix && scope.contains(route.addr)
        })
    }

    pub(crate) fn contains_ip(&self, ip: IpAddr) -> bool {
        self.cidrs.iter().filter_map(|cidr| Cidr::parse(cidr)).any(|net| net.contains(ip))
    }

    /// Windows search lists can include single labels and both a parent and its
    /// children. Reduce only discovered scopes, then apply the full settings check.
    pub(crate) fn discover_dns(&mut self, server: String, suffixes: Vec<String>) {
        let mut scopes = Vec::<String>::new();
        for suffix in suffixes {
            if !valid_suffix(&suffix) || scopes.iter().any(|old| contains_suffix(&suffix, old)) {
                continue;
            }
            scopes.retain(|old| !contains_suffix(old, &suffix));
            scopes.push(suffix);
        }
        let candidate = Self { dns_server: Some(server), dns_suffixes: scopes, ..self.clone() };
        if let Ok(valid) = candidate.normalized() {
            *self = valid;
        }
    }

    pub(crate) fn validate_ipv6(&self, ipv6: bool) -> Result<(), String> {
        if !ipv6 && self.cidrs.iter().any(|cidr| cidr.contains(':')) {
            return Err("包含 IPv6 的共存配置需要启用 IPv6".into());
        }
        Ok(())
    }

    pub(crate) fn outbound(&self) -> Value {
        json!({ "type": "direct", "tag": DATA_TAG, "bind_interface": self.interface })
    }

    pub(crate) fn data_rule(&self) -> Value {
        // TUN packets have a literal destination, unlike mixed proxy CONNECT requests.
        json!({ "inbound": [TUN_TAG], "ip_cidr": self.cidrs, "outbound": DATA_TAG })
    }

    pub(crate) fn raw_dns_block(&self) -> Value {
        json!({ "ip_cidr": self.cidrs, "port": DNS_PORTS, "action": "reject" })
    }

    pub(crate) fn capture_routes(&self, ipv6: bool) -> Vec<String> {
        let mut routes = vec!["0.0.0.0/0".to_owned()];
        if ipv6 {
            routes.push("::/0".to_owned());
        }
        // Keep the defaults and capture private subnets explicitly so the route table
        // can prefer the TUN ahead of an equally specific Windows route for the subnet.
        routes.extend(self.cidrs.iter().cloned());
        routes
    }

    pub(crate) fn dns_transport(&self) -> Option<Value> {
        let server = self.dns_server.as_deref()?;
        Some(
            json!({ "type": "udp", "tag": DNS_TAG, "server": server, "server_port": 53, "bind_interface": self.interface }),
        )
    }

    pub(crate) fn dns_rule(&self) -> Option<Value> {
        self.dns_server.as_ref()?;
        Some(json!({ "domain_suffix": self.dns_suffixes, "action": "route", "server": DNS_TAG }))
    }

    /// Preserve first-match policy inside the enterprise namespace. An allowed query uses the
    /// enterprise transport even when an explicit rule sends the resulting data through a proxy.
    pub(crate) fn scoped_dns_rules<'a>(&'a self, routing: &'a Routing) -> impl Iterator<Item = Value> + 'a {
        let user = routing.rules.iter().filter(|r| r.enabled).filter_map(|r| {
            let key = match r.kind {
                RuleKind::Domain => "domain",
                RuleKind::DomainSuffix => "domain_suffix",
                RuleKind::DomainKeyword => "domain_keyword",
                _ => return None,
            };
            Some((json!({key: [r.value]}), r.action))
        });
        // Mirror catalog order before the suffix-wide allowance, including categories
        // blocked because their strict group is unavailable.
        let categories = rules::enabled_curated(&routing.rule_sets)
            .map(|(def, c)| (json!({"rule_set": rules::curated_tags(def)}), c.action));
        user.chain(categories).map(|(matcher, action)| {
            let mut rule = json!({
                "type": "logical",
                "mode": "and",
                "rules": [self.dns_scope(), matcher],
            });
            if action == RuleAction::Reject {
                rule["action"] = json!("predefined");
                rule["rcode"] = json!("NXDOMAIN");
            } else {
                rule["action"] = json!("route");
                rule["server"] = json!(DNS_TAG);
            }
            rule
        })
    }

    fn dns_scope(&self) -> Value {
        json!({ "domain_suffix": self.dns_suffixes })
    }
}

fn valid_suffix(suffix: &str) -> bool {
    suffix.len() <= 253
        && suffix.contains('.')
        && suffix.parse::<IpAddr>().is_err()
        && suffix.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
        && !["localhost", "home.arpa", "in-addr.arpa", "ip6.arpa"]
            .iter()
            .any(|reserved| contains_suffix(suffix, reserved))
}

fn contains_suffix(name: &str, suffix: &str) -> bool {
    name == suffix || name.strip_suffix(suffix).is_some_and(|prefix| prefix.ends_with('.'))
}

/// Audit the optional extensions as one whole. No reference to a reserved route/transport
/// may operate outside the generated shape, even if a caller bypasses settings validation.
pub(crate) fn audit(config: &Value) -> Result<(), String> {
    // Only the dedicated direct outbound may be bound to a split interface.
    // A userspace endpoint must never claim the split tag or its private resolver.
    if config["endpoints"].as_array().into_iter().flatten().any(|e| {
        e["tag"] == DATA_TAG
            || e.get("bind_interface").is_some()
            || e["domain_resolver"] == DNS_TAG
            || e["domain_resolver"]["server"] == DNS_TAG
    }) {
        return Err("unsafe interface-bound split tunnel policy".into());
    }
    let outbounds = config["outbounds"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let inbounds = config["inbounds"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let servers = config["dns"]["servers"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let routes = config["route"]["rules"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let dns_rules = config["dns"]["rules"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let bound_outbounds: Vec<_> =
        outbounds.iter().filter(|o| o["tag"] == DATA_TAG || o.get("bind_interface").is_some()).collect();
    // Only validated corporate transports may coexist with the private
    // resolver. Their suffix rules and defaults are checked by audit_dns.
    let mut bound_dns = Vec::new();
    let mut corp_dns = Vec::new();
    for server in servers {
        if let Some(ip) = crate::killswitch::corp_dns_ip(server) {
            corp_dns.push(ip);
        } else if server["tag"] == DNS_TAG || server.get("bind_interface").is_some() || server["type"] == "udp" {
            bound_dns.push(server);
        }
    }
    let data_routes: Vec<_> = routes.iter().enumerate().filter(|(_, r)| r["outbound"] == DATA_TAG).collect();
    let private_dns_rules: Vec<_> = dns_rules.iter().enumerate().filter(|(_, r)| r["server"] == DNS_TAG).collect();
    if bound_outbounds.is_empty()
        && bound_dns.is_empty()
        && data_routes.is_empty()
        && private_dns_rules.is_empty()
        && inbounds.iter().all(|i| i.get("route_address").is_none())
    {
        return Ok(());
    }
    let invalid = || "unsafe interface-bound split tunnel policy".to_owned();
    let [outbound] = bound_outbounds.as_slice() else { return Err(invalid()) };
    let [(data_index, data_rule)] = data_routes.as_slice() else { return Err(invalid()) };
    let tun = inbounds.iter().find(|i| i["type"] == "tun" && i["tag"] == TUN_TAG).ok_or_else(invalid)?;
    if tun["auto_route"] != true
        || tun["strict_route"] != true
        || routes.iter().any(|r| r["outbound"] == "direct" && r.get("ip_is_private").is_some())
    {
        return Err(invalid());
    }
    if outbounds.iter().any(|o| o["domain_resolver"] == DNS_TAG || o["domain_resolver"]["server"] == DNS_TAG)
        || routes.iter().any(|r| r["server"] == DNS_TAG)
    {
        return Err(invalid());
    }
    let parse_strings = |v: &Value| serde_json::from_value::<Vec<String>>(v.clone()).map_err(|_| invalid());
    let primary_dns_rule = private_dns_rules.iter().find(|(_, r)| r["domain_suffix"].is_array());
    let (dns_server, dns_suffixes) = match (bound_dns.as_slice(), primary_dns_rule) {
        ([], None) if private_dns_rules.is_empty() => (None, Vec::new()),
        ([dns], Some((_, rule))) => {
            (Some(dns["server"].as_str().ok_or_else(invalid)?.into()), parse_strings(&rule["domain_suffix"])?)
        }
        _ => return Err(invalid()),
    };
    let normalized = SplitTunnelSettings {
        interface: outbound["bind_interface"].as_str().ok_or_else(invalid)?.into(),
        cidrs: parse_strings(&data_rule["ip_cidr"])?,
        dns_server,
        dns_suffixes,
    }
    .normalized()?;
    let ipv6 = tun["address"]
        .as_array()
        .is_some_and(|addresses| addresses.iter().any(|address| address.as_str().is_some_and(|s| s.contains(':'))));
    normalized.validate_ipv6(ipv6)?;
    let nets = normalized.cidrs.iter().filter_map(|cidr| Cidr::parse(cidr)).collect::<Vec<_>>();
    let forbidden = tun["address"].as_array().into_iter().flatten().filter_map(Value::as_str).chain(
        servers
            .iter()
            .filter(|server| server["type"] == "fakeip")
            .flat_map(|server| [server["inet4_range"].as_str(), server["inet6_range"].as_str()].into_iter().flatten()),
    );
    if **outbound != normalized.outbound()
        || **data_rule != normalized.data_rule()
        || corp_dns.iter().any(|ip| nets.iter().any(|net| net.contains(*ip)))
        || tun["interface_name"].as_str().is_some_and(|name| name.eq_ignore_ascii_case(&normalized.interface))
        || forbidden.filter_map(Cidr::parse).any(|reserved| nets.iter().any(|net| net.overlaps(&reserved)))
        || tun["route_address"] != json!(normalized.capture_routes(ipv6))
        || inbounds.iter().any(|i| i["type"] != "tun" && i.get("route_address").is_some())
        || !routes[..*data_index].iter().any(|rule| *rule == normalized.raw_dns_block())
    {
        return Err(invalid());
    }
    if let ([dns], Some((index, rule))) = (bound_dns.as_slice(), primary_dns_rule) {
        let ptr = json!({ "query_type": ["PTR"], "action": "predefined", "rcode": "NXDOMAIN" });
        let scope = normalized.dns_scope();
        if Some(*dns) != normalized.dns_transport().as_ref()
            || Some(*rule) != normalized.dns_rule().as_ref()
            || private_dns_rules.iter().any(|(at, r)| {
                *at > *index || !dns_rules[..*at].contains(&ptr) || (*at < *index && !scoped_dns_route(r, &scope))
            })
            || !routes.iter().any(|r| *r == json!({ "protocol": "dns", "action": "hijack-dns" }))
        {
            return Err(invalid());
        }
    }
    Ok(())
}

fn scoped_dns_route(rule: &Value, scope: &Value) -> bool {
    let Some([scope_matcher, app_matcher]) = rule["rules"].as_array().map(Vec::as_slice) else {
        return false;
    };
    scope_matcher == scope
        && app_matcher.as_object().is_some_and(|m| {
            m.len() == 1
                && m.iter().all(|(key, value)| match key.as_str() {
                    "rule_set" => rules::is_curated_matcher(value),
                    "domain" | "domain_suffix" | "domain_keyword" => {
                        value.as_array().is_some_and(|items| !items.is_empty() && items.iter().all(Value::is_string))
                    }
                    _ => false,
                })
        })
        && *rule
            == json!({
                "type": "logical",
                "mode": "and",
                "rules": [scope_matcher, app_matcher],
                "action": "route",
                "server": DNS_TAG,
            })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        links,
        secrets::Secret,
        singbox::{generate, GenOptions},
        version::CoreVersion,
    };

    fn valid() -> SplitTunnelSettings {
        SplitTunnelSettings {
            interface: "Corp VPN".into(),
            cidrs: vec!["10.72.1.9/24".into(), "fd25:72::/64".into()],
            dns_server: Some("10.72.1.53".into()),
            dns_suffixes: vec![".Corp.Local.".into()],
        }
    }

    fn generated() -> Value {
        let node = links::parse_trojan("trojan://test@198.51.100.5:443#Fixture").unwrap();
        let mut opts =
            GenOptions::new(CoreVersion { major: 1, minor: 14, patch: 7 }, Secret::new("a".repeat(64)), "/rules");
        opts.routing.cn_direct = false;
        opts.split_tunnel = Some(SplitTunnelSettings { dns_suffixes: vec!["corp.example".into()], ..valid() });
        opts.routing.rules = serde_json::from_value(json!([
            {"id": "p", "kind": "domain", "value": "api.corp.example", "action": "proxy"},
            {"id": "b", "kind": "domainKeyword", "value": "api", "action": "reject"}
        ]))
        .unwrap();
        generate(&[node], &opts).unwrap().config
    }

    #[test]
    fn split_tunnel_rejects_public_and_overlapping_inputs() {
        let normalized = valid().normalized().unwrap();
        assert_eq!(normalized.cidrs, ["10.72.1.0/24", "fd25:72::/64"]);
        assert_eq!(normalized.dns_suffixes, ["corp.local"]);
        for cidrs in [
            vec!["0.0.0.0/0"],
            vec!["8.8.8.0/24"],
            vec!["198.18.255.0/24"],
            vec!["172.19.0.0/24"],
            vec!["fc00:0:3::/64"],
            vec!["10.72.1.0/24", "10.72.1.53/32"],
        ] {
            let split = SplitTunnelSettings { cidrs: cidrs.into_iter().map(str::to_owned).collect(), ..valid() };
            assert!(split.normalized().is_err(), "{:?}", split.cidrs);
        }
        for interface in ["ofVPN", "Loopback Pseudo-Interface 1", ""] {
            assert!(SplitTunnelSettings { interface: interface.into(), ..valid() }.normalized().is_err());
        }
        assert!(SplitTunnelSettings { dns_server: Some("10.72.2.53".into()), ..valid() }.normalized().is_err());
        assert!(SplitTunnelSettings { dns_suffixes: vec!["local".into()], ..valid() }.normalized().is_err());
        let overlapping =
            SplitTunnelSettings { dns_suffixes: vec!["hq.corp.com".into(), "corp.com".into()], ..valid() };
        assert!(overlapping.normalized().is_err());
    }

    #[test]
    fn split_tunnel_retains_ordered_policy_for_overlapping_dns_rules() {
        let cfg = generated();
        assert!(crate::killswitch::audit(&cfg).is_empty(), "{:?}", crate::killswitch::audit(&cfg));
        let dns = cfg["dns"]["rules"].as_array().unwrap();
        let prefix = dns.iter().position(|r| r["server"] == DNS_TAG).unwrap();
        let scope = json!({"domain_suffix":["corp.example"]});
        assert_eq!(dns[prefix]["rules"], json!([scope, {"domain":["api.corp.example"]}]));
        assert_eq!(dns[prefix + 1]["rules"], json!([scope, {"domain_keyword":["api"]}]));
        assert_eq!(dns[prefix + 1]["rcode"], "NXDOMAIN");
        let ordinary = dns.iter().position(|r| r["domain"] == json!(["api.corp.example"])).unwrap();
        assert!(ordinary > prefix && dns[ordinary + 2]["rcode"] == "NXDOMAIN");
        let routes = cfg["route"]["rules"].as_array().unwrap();
        let block = routes.iter().position(|r| r["domain_keyword"] == json!(["api"])).unwrap();
        let data = routes.iter().position(|r| r["outbound"] == DATA_TAG).unwrap();
        assert!(block < data);
    }

    #[test]
    fn split_tunnel_raw_policy_requires_the_same_interface_and_safe_capture() {
        let cfg = generated();
        let dns_idx = cfg["dns"]["servers"].as_array().unwrap().iter().position(|s| s["tag"] == DNS_TAG).unwrap();
        let data_idx =
            cfg["route"]["rules"].as_array().unwrap().iter().position(|s| s["outbound"] == DATA_TAG).unwrap();
        let mut bypass = cfg.clone();
        bypass["dns"]["servers"][dns_idx]["bind_interface"] = json!("Wi-Fi");
        assert!(audit(&bypass).is_err());
        let mut broad = cfg.clone();
        broad["route"]["rules"][data_idx]["inbound"] = json!(["mixed-in"]);
        assert!(audit(&broad).is_err());
        let mut weakened = cfg.clone();
        weakened["inbounds"][0]["route_address"] = json!(["10.72.1.0/24"]);
        assert!(audit(&weakened).is_err());
        let mut leak = cfg.clone();
        leak["route"]["rules"].as_array_mut().unwrap().insert(2, json!({"ip_is_private":true,"outbound":"direct"}));
        assert!(audit(&leak).is_err());
        let mut other_dns = cfg;
        other_dns["dns"]["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({"domain_suffix":["other.test"],"server":DNS_TAG}));
        assert!(audit(&other_dns).is_err());
    }
}

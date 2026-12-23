//! The SYSTEM process only accepts the configuration dialect produced by this application.
//! sing-box's own `check` accepts additional privileged features; it is not our policy boundary.

use serde_json::Value;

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

/// Only the two plugins built into the core, with the options we generate. Others matter here:
/// v2ray-plugin's `cert` would make the SYSTEM core read a file chosen by the caller.
fn ss_plugin(outbound: &Value) -> Result<(), String> {
    if outbound.get("plugin").is_none() && outbound.get("plugin_opts").is_none() {
        return Ok(());
    }
    let allowed: &[&str] = match outbound["plugin"].as_str() {
        Some("obfs-local") => &["obfs", "obfs-host"],
        Some("v2ray-plugin") => &["mode", "tls", "host", "path", "mux"],
        _ => return Err("unsupported shadowsocks plugin".into()),
    };
    let options = outbound["plugin_opts"].as_str().ok_or("plugin_opts must be a string")?;
    // Same splitting as the core: `\\` escapes the next character. An escaped key never matches.
    let (mut key, mut in_value, mut chars) = (String::new(), false, options.chars());
    loop {
        match chars.next() {
            None | Some(';') => {
                if !allowed.contains(&key.as_str()) {
                    return Err("unsupported shadowsocks plugin option".into());
                }
                if chars.as_str().is_empty() {
                    return Ok(());
                }
                key.clear();
                in_value = false;
            }
            Some('\\') => {
                if !in_value {
                    key.push('\\');
                }
                chars.next();
            }
            Some('=') if !in_value => in_value = true,
            Some(c) if !in_value => key.push(c),
            Some(_) => {}
        }
    }
}

/// Restrict the two generated intersections. Child matchers carry no actions or nesting.
fn logical_dns_rule(rule: &Value, split_dns: bool) -> Result<(), String> {
    keys(rule, &["type", "mode", "rules", "action", "server", "rcode"], "dns.rule")?;
    let [first, second] = array(rule, "rules")? else { return Err("expected two logical DNS matchers".into()) };
    if rule["type"] != "logical" || rule["mode"] != "and" {
        return Err("unsupported logical DNS rule".into());
    }
    let domain = &["domain", "domain_suffix", "domain_keyword"];
    if rule["server"] == ofvpn_core::singbox::DNS_REMOTE {
        keys(first, domain, "dns.rule.proxy")?;
        keys(second, &["domain", "domain_suffix", "query_type"], "dns.rule.real_ip")?;
        if rule["action"] == "route" && rule.get("rcode").is_none()
            && first.as_object().is_some_and(|obj| obj.len() == 1)
            && (second["domain"].is_array() || second["domain_suffix"].is_array())
            && second["query_type"].as_array().is_some_and(|q| q.len() == 2 && q[0] == "A" && q[1] == "AAAA")
        {
            return Ok(());
        }
    } else if split_dns {
        keys(first, &["domain_suffix"], "dns.rule.split_scope")?;
        keys(second, domain, "dns.rule.split_match")?;
        let route = rule["action"] == "route"
            && rule["server"] == ofvpn_core::split_tunnel::DNS_TAG && rule.get("rcode").is_none();
        let reject = rule["action"] == "predefined" && rule["rcode"] == "NXDOMAIN" && rule.get("server").is_none();
        if (route || reject) && first["domain_suffix"].is_array()
            && second.as_object().is_some_and(|obj| obj.len() == 1)
        {
            return Ok(());
        }
    }
    Err("unsupported logical DNS rule".into())
}

pub fn validate(config: &Value) -> Result<(), String> {
    keys(config, &["log", "dns", "inbounds", "outbounds", "route", "experimental"], "$")?;
    optional(config, "log", &["level", "timestamp", "disabled"], "$")?;
    optional(config, "experimental", &["cache_file", "clash_api"], "$")?;
    let exp = &config["experimental"];
    optional(exp, "cache_file", &["enabled", "path", "store_fakeip"], "$.experimental")?;
    if exp["cache_file"].get("path").is_some_and(|p| p != "cache.db") {
        return Err("cache_file.path must be cache.db".into());
    }
    optional(exp, "clash_api", &["external_controller", "secret", "access_control_allow_origin", "access_control_allow_private_network"], "$.experimental")?;

    for i in array(config, "inbounds")? {
        keys(i, &["type", "tag", "interface_name", "address", "mtu", "auto_route", "strict_route", "stack", "listen", "listen_port", "route_address"], "inbound")?;
        if i["type"] == "tun" && i.get("interface_name").is_some_and(|n| n != "ofVPN") {
            return Err("tun interface_name must be ofVPN".into());
        }
    }
    for o in array(config, "outbounds")? {
        keys(o, &["type", "tag", "server", "server_port", "uuid", "flow", "packet_encoding", "tls", "transport",
            "password", "username", "security", "alter_id", "method", "congestion_control", "udp_relay_mode", "obfs",
            "up_mbps", "down_mbps", "server_ports", "hop_interval", "auth_str", "plugin", "plugin_opts",
            "outbounds", "default", "interrupt_exist_connections", "url", "interval", "tolerance", "detour", "domain_resolver", "bind_interface"], "outbound")?;
        resolver(o, "domain_resolver")?;
        optional(o, "tls", &["enabled", "server_name", "alpn", "insecure", "utls", "reality", "certificate_public_key_sha256", "certificate_sha256"], "outbound")?;
        let tls = &o["tls"];
        optional(tls, "utls", &["enabled", "fingerprint"], "outbound.tls")?;
        optional(tls, "reality", &["enabled", "public_key", "short_id"], "outbound.tls")?;
        // Hysteria 1 takes a plain password here, Hysteria2 an object.
        if !(o["type"] == "hysteria" && o["obfs"].is_string()) {
            optional(o, "obfs", &["type", "password"], "outbound")?;
        }
        ss_plugin(o)?;
        optional(o, "transport", &["type", "path", "headers", "max_early_data", "early_data_header_name", "service_name", "host"], "outbound")?;
        optional(&o["transport"], "headers", &["Host"], "outbound.transport")?;
    }

    optional(config, "dns", &["servers", "rules", "final"], "$")?;
    let dns_servers = array(&config["dns"], "servers")?;
    for s in dns_servers {
        keys(s, &["type", "tag", "server", "server_port", "path", "detour", "inet4_range", "inet6_range", "domain_resolver", "bind_interface"], "dns.server")?;
        resolver(s, "domain_resolver")?;
    }
    let split_dns = dns_servers.iter().any(|server| server["tag"] == ofvpn_core::split_tunnel::DNS_TAG);
    for r in array(&config["dns"], "rules")? {
        if r.get("type").is_some() {
            logical_dns_rule(r, split_dns)?;
            continue;
        }
        keys(r, &["domain", "domain_suffix", "domain_keyword", "query_type", "rule_set", "action", "server", "rcode"], "dns.rule")?;
        if r.get("action").is_some_and(|a| !matches!(a.as_str(), Some("route" | "predefined"))) {
            return Err("unsupported DNS action".into());
        }
    }
    optional(config, "route", &["rules", "rule_set", "final", "auto_detect_interface", "default_domain_resolver", "find_process"], "$")?;
    resolver(&config["route"], "default_domain_resolver")?;
    for r in array(&config["route"], "rules")? {
        keys(r, &["inbound", "domain", "domain_suffix", "domain_keyword", "ip_cidr", "ip_is_private", "ip_version", "process_name", "process_path",
            "port", "protocol", "rule_set", "action", "outbound", "server", "strategy"], "route.rule")?;
        if r.get("inbound").is_some() && r["outbound"] != ofvpn_core::split_tunnel::DATA_TAG {
            return Err("inbound-specific routing is reserved for the private split".into());
        }
        if r.get("action").is_some_and(|a| !matches!(a.as_str(), Some("route" | "reject" | "sniff" | "hijack-dns" | "resolve"))) {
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
    fn shadowsocks_plugins_cannot_reach_local_files() {
        let check = |plugin: &str, options: &str| {
            validate(&json!({"outbounds":[{"type":"shadowsocks","plugin":plugin,"plugin_opts":options}]}))
        };
        assert!(check("obfs-local", "obfs=tls;obfs-host=a.example.com").is_ok());
        assert!(check("v2ray-plugin", "mode=websocket;host=a;path=/a\\;cert\\=x;mux=1;tls").is_ok());
        for options in ["tls;cert=C:/secret", "ce\\rt=C:/secret", "host=a\\\\;cert=x", "certRaw=x", ""] {
            assert!(check("v2ray-plugin", options).is_err(), "{options}");
        }
        assert!(check("other", "tls").is_err());
        assert!(validate(&json!({"outbounds":[{"type":"shadowsocks","plugin_opts":"cert=x"}]})).is_err());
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
}

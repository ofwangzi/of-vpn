use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

/// Credential-free description of the running config used to decide whether the old one may
/// remain in use. Matching includes endpoint, TLS/auth, DNS, firewall and route semantics.
pub(super) struct ReloadSafety {
    policy: [u8; 32],
    outbounds: HashMap<String, Outbound>,
}

struct Outbound {
    fixed: [u8; 32],
    members: HashSet<String>,
}

impl ReloadSafety {
    /// The caller normalizes its ephemeral controller address and main selector default first.
    /// Only genuine CF copies identified by the generator may change their verified CDN IP, and
    /// only nodes configured by name (`pinned_hosts`, tag to name) may change the address that
    /// name resolved to: same server name and credentials, so the old address may keep serving.
    pub(super) fn capture(
        config: &Value,
        optimized: &HashSet<String>,
        pinned_hosts: &HashMap<&str, String>,
        cf_ranges: &[ofvpn_core::cfip::Cidr4],
        allow_lan: bool,
        watchdog_pins: &[(&str, &str)],
    ) -> Result<Self, String> {
        let mut policy = Sha256::new();
        policy.update([u8::from(allow_lan)]);
        let object = config.as_object().ok_or("invalid core config")?;
        for (key, value) in object.iter().filter(|(key, _)| key.as_str() != "outbounds") {
            policy.update(serde_json::to_vec(&(key, value)).map_err(|e| e.to_string())?);
        }
        policy.update(serde_json::to_vec(watchdog_pins).map_err(|e| e.to_string())?);

        let list = config["outbounds"].as_array().ok_or("missing outbounds")?;
        let mut outbounds = HashMap::with_capacity(list.len());
        for outbound in list {
            let tag = outbound["tag"].as_str().ok_or("missing outbound tag")?;
            let group = matches!(outbound["type"].as_str(), Some("selector" | "urltest"));
            let retunable = optimized.contains(tag)
                && outbound["server"].as_str().and_then(|ip| ip.parse().ok())
                    .is_some_and(|ip| ofvpn_core::cfip::in_ranges(ip, cf_ranges));
            let options = outbound.as_object().ok_or("invalid outbound")?;
            let mut fixed = Sha256::new();
            // A real CF copy must stay a real CF copy. A subscription node with a look-alike
            // name cannot inherit the exception for changing its endpoint.
            fixed.update([u8::from(retunable)]);
            for (key, value) in options {
                if (group && key == "outbounds") || (retunable && key == "server") {
                    continue;
                }
                if let Some(host) = pinned_hosts.get(tag).filter(|_| key == "server") {
                    fixed.update(serde_json::to_vec(&("server name", host)).map_err(|e| e.to_string())?);
                    continue;
                }
                fixed.update(serde_json::to_vec(&(key, value)).map_err(|e| e.to_string())?);
            }
            let mut members = HashSet::new();
            if group {
                for member in outbound["outbounds"].as_array().ok_or("missing outbound group members")? {
                    members.insert(member.as_str().ok_or("invalid outbound member")?.to_owned());
                }
            }
            if outbounds.insert(tag.to_owned(), Outbound { fixed: fixed.finalize().into(), members }).is_some() {
                return Err("duplicate outbound tag".into());
            }
        }
        Ok(Self { policy: policy.finalize().into(), outbounds })
    }

    pub(super) fn may_wait_for_idle(&self, next: &Self) -> bool {
        self.policy == next.policy && self.outbounds.iter().all(|(tag, old)| {
            next.outbounds.get(tag).is_some_and(|new| {
                old.fixed == new.fixed && old.members.is_subset(&new.members)
            })
        })
    }
}

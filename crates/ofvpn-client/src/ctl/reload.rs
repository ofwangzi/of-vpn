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
    /// Only genuine CF copies identified by the generator may change their verified CDN IP.
    pub(super) fn capture(
        config: &Value,
        optimized: &HashSet<String>,
        cf_ranges: &[ofvpn_core::cfip::Cidr4],
        allow_lan: bool,
        watchdog_pins: &[(&str, &str)],
        bound_cages: &[String],
    ) -> Result<Self, String> {
        let mut policy = Sha256::new();
        policy.update([u8::from(allow_lan)]);
        let object = config.as_object().ok_or("invalid core config")?;
        for (key, value) in object.iter().filter(|(key, _)| !matches!(key.as_str(), "outbounds" | "endpoints")) {
            policy.update(serde_json::to_vec(&(key, value)).map_err(|e| e.to_string())?);
        }
        policy.update(serde_json::to_vec(watchdog_pins).map_err(|e| e.to_string())?);
        policy.update(serde_json::to_vec(bound_cages).map_err(|e| e.to_string())?);

        let list = config["outbounds"].as_array().ok_or("missing outbounds")?;
        let endpoints = match config.get("endpoints") {
            None => &[][..],
            Some(Value::Array(entries)) if entries.iter().all(|e| e["type"] == "wireguard") => entries.as_slice(),
            Some(_) => return Err("invalid endpoints".into()),
        };
        // Growth alone can wait. Include every peer and credential in the fixed
        // fingerprint so changing an existing endpoint forces an immediate reload.
        let mut outbounds = HashMap::with_capacity(list.len() + endpoints.len());
        for outbound in list.iter().chain(endpoints) {
            let tag = outbound["tag"].as_str().filter(|t| !t.is_empty()).ok_or("missing outbound tag")?;
            let group = matches!(outbound["type"].as_str(), Some("selector" | "urltest"));
            let retunable = outbound["type"] != "wireguard"
                && optimized.contains(tag)
                && outbound["server"]
                    .as_str()
                    .and_then(|ip| ip.parse().ok())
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
        self.policy == next.policy
            && self.outbounds.iter().all(|(tag, old)| {
                next.outbounds.get(tag).is_some_and(|new| old.fixed == new.fixed && old.members.is_subset(&new.members))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ofvpn_core::cfip::Cidr4;
    use serde_json::json;

    fn sample_config(members: &[&str], cf_ip: &str) -> Value {
        json!({
            "route": { "final": "proxy" },
            "outbounds": [
                { "type": "selector", "tag": "proxy", "outbounds": members },
                { "type": "vless", "tag": "cf-node", "server": cf_ip, "server_port": 443 },
                { "type": "vless", "tag": "plain-node", "server": "198.51.100.10", "server_port": 443 }
            ]
        })
    }

    fn cf_ranges() -> Vec<Cidr4> {
        vec![Cidr4::parse("104.16.0.0/12").unwrap()]
    }

    #[test]
    fn bound_cages_change_forces_immediate_reload() {
        let cfg = sample_config(&["cf-node", "plain-node"], "104.16.1.1");
        let opt = HashSet::from(["cf-node".to_owned()]);
        let ranges = cf_ranges();
        let before = ReloadSafety::capture(&cfg, &opt, &ranges, false, &[], &[]).unwrap();
        let after_enable = ReloadSafety::capture(&cfg, &opt, &ranges, false, &[], &["claude".to_owned()]).unwrap();
        let after_same = ReloadSafety::capture(&cfg, &opt, &ranges, false, &[], &["claude".to_owned()]).unwrap();
        assert!(!before.may_wait_for_idle(&after_enable), "enabling WFP process binding must not defer reload");
        assert!(!after_enable.may_wait_for_idle(&before), "disabling WFP process binding must not defer reload");
        assert!(after_enable.may_wait_for_idle(&after_same));
    }

    #[test]
    fn group_growth_and_verified_cf_retune_may_defer_while_removal_or_non_cf_change_cannot() {
        let opt = HashSet::from(["cf-node".to_owned()]);
        let ranges = cf_ranges();
        let base =
            ReloadSafety::capture(&sample_config(&["cf-node"], "104.16.1.1"), &opt, &ranges, false, &[], &[]).unwrap();
        let added_and_retuned = ReloadSafety::capture(
            &sample_config(&["cf-node", "plain-node"], "104.17.2.2"),
            &opt,
            &ranges,
            false,
            &[],
            &[],
        )
        .unwrap();
        assert!(base.may_wait_for_idle(&added_and_retuned));
        assert!(!added_and_retuned.may_wait_for_idle(&base), "removing a group member must force immediate reload");

        let bad_cf_ip =
            ReloadSafety::capture(&sample_config(&["cf-node"], "203.0.113.5"), &opt, &ranges, false, &[], &[]).unwrap();
        assert!(!base.may_wait_for_idle(&bad_cf_ip), "switching to non-CF IP must force immediate reload");

        let pin_changed = ReloadSafety::capture(
            &sample_config(&["cf-node"], "104.16.1.1"),
            &opt,
            &ranges,
            false,
            &[("g1", "cf-node")],
            &[],
        )
        .unwrap();
        assert!(!base.may_wait_for_idle(&pin_changed));
    }

    #[test]
    fn wireguard_additions_can_wait_but_removals_and_peer_changes_cannot() {
        let capture = |cfg: &Value| ReloadSafety::capture(cfg, &HashSet::new(), &[], false, &[], &[]);
        let mut cfg = sample_config(&["plain-node"], "104.16.1.1");
        let old = capture(&cfg).unwrap();
        cfg["endpoints"] = json!([{"type":"wireguard","tag":"wg","peers":[
            {"address":"192.0.2.1"}, {"address":"2001:db8::1"}]}]);
        cfg["outbounds"][0]["outbounds"] = json!(["plain-node", "wg"]);
        let added = capture(&cfg).unwrap();
        assert!(old.may_wait_for_idle(&added));
        assert!(!added.may_wait_for_idle(&old));
        let mut changed = cfg.clone();
        changed["endpoints"][0]["peers"][1]["address"] = json!("2001:db8::2");
        assert!(!added.may_wait_for_idle(&capture(&changed).unwrap()));
        cfg["endpoints"][0]["tag"] = json!("plain-node");
        assert!(capture(&cfg).is_err());
    }

    #[test]
    fn capture_rejects_empty_and_duplicate_outbound_tags() {
        let ranges = cf_ranges();
        let empty = json!({ "outbounds": [{ "type": "direct", "tag": "" }] });
        assert!(ReloadSafety::capture(&empty, &HashSet::new(), &ranges, false, &[], &[]).is_err());

        let dup = json!({
            "outbounds": [
                { "type": "direct", "tag": "same" },
                { "type": "direct", "tag": "same" }
            ]
        });
        assert!(ReloadSafety::capture(&dup, &HashSet::new(), &ranges, false, &[], &[]).is_err());
    }
}

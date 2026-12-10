//! Strict exit cage: a loopback-only proxy that pins one application to exactly one egress.
//!
//! A cage is not a rule set — it is a *port*. The application is pointed at that port (browser
//! `--proxy-server` / CLI `HTTPS_PROXY`), and every byte that arrives there can only leave
//! through one pinned egress. A cage is generated **blocked** (`default: "cage-block"`) and is
//! opened by the client only after it has measured the egress IP through the probe inbound, so
//! a restart, a reload or a crash can never leak on a drifted exit.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;

pub const MAX_CAGES: usize = 8;
pub const MAX_ID_LEN: usize = 16;

/// The single shared sink every cage can be switched to (kill switch for cage traffic).
pub const TAG_BLOCK: &str = "cage-block";
/// Selector over the cages' real egresses, reached only through [`TAG_PROBE_IN`].
pub const TAG_PROBE: &str = "cage-probe";
/// Loopback inbound used to measure a cage's real public IP while that cage stays blocked.
pub const TAG_PROBE_IN: &str = "cage-probe-in";
pub const IN_PREFIX: &str = "cage-in-";
pub const OUT_PREFIX: &str = "cage-out-";

/// Built-in application presets. A preset is only a label for the UI and the launcher; the
/// mechanism itself is generic, so a new AI tool needs no code change.
pub const PRESETS: &[&str] = &["claude", "openai", "gemini", "cursor", "grok", "custom"];

/// Which single egress a cage may use. Both variants reuse an outbound tag that the generator
/// already builds and the audits already cover; neither creates a new kind of route.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CageEgress {
    /// One concrete node tag from the current pool. Never `auto`, `proxy` or any urltest group.
    Node(String),
    /// The user's global fixed exit (`isp-exit`), when it is enabled.
    #[default]
    IspExit,
}

/// A configured cage (persisted with the user's settings).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Cage {
    pub id: String,
    pub preset: Option<String>,
    pub enabled: bool,
    pub egress: CageEgress,
    /// The egress IP measured the first time the cage was opened. A different measurement
    /// trips the cage instead of letting the application see a new exit.
    pub pinned_ip: Option<IpAddr>,
}

/// A cage plus the loopback port picked for this start (never persisted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CageInstance {
    pub cage: Cage,
    pub port: u16,
}

pub fn inbound_tag(id: &str) -> String {
    format!("{IN_PREFIX}{id}")
}

pub fn outbound_tag(id: &str) -> String {
    format!("{OUT_PREFIX}{id}")
}

pub fn is_inbound_tag(tag: &str) -> bool {
    tag.strip_prefix(IN_PREFIX).is_some_and(valid_id)
}

pub fn is_outbound_tag(tag: &str) -> bool {
    tag.strip_prefix(OUT_PREFIX).is_some_and(valid_id)
}

/// Names an outbound may never take: the cage tags themselves, and anything in their namespace.
pub fn is_reserved_name(name: &str) -> bool {
    name == TAG_BLOCK
        || name == TAG_PROBE
        || name == TAG_PROBE_IN
        || name.starts_with(IN_PREFIX)
        || name.starts_with(OUT_PREFIX)
        || name.starts_with("cage-")
}

pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && id != "probe"
        && !id.starts_with('-')
        && !id.ends_with('-')
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn validate<'a>(cages: impl IntoIterator<Item = &'a Cage>) -> Result<(), String> {
    let cages: Vec<&Cage> = cages.into_iter().collect();
    if cages.len() > MAX_CAGES {
        return Err(format!("at most {MAX_CAGES} cages are supported"));
    }
    let mut seen = HashSet::new();
    for c in cages {
        if !valid_id(&c.id) {
            return Err(format!("cage id '{}' is invalid", c.id));
        }
        if !seen.insert(c.id.as_str()) {
            return Err(format!("duplicate cage id '{}'", c.id));
        }
        if let CageEgress::Node(tag) = &c.egress {
            if tag.trim().is_empty() {
                return Err(format!("cage '{}' has no egress node", c.id));
            }
            if is_reserved_name(tag) || tag == crate::singbox::TAG_AUTO || tag == crate::singbox::TAG_PROXY {
                return Err(format!("cage '{}' egress '{}' is not a concrete node", c.id, tag));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cage(id: &str) -> Cage {
        Cage { id: id.into(), enabled: true, ..Cage::default() }
    }

    #[test]
    fn ids_are_narrow_and_tag_helpers_agree() {
        for ok in ["claude", "codex-1", "a", "x9"] {
            assert!(valid_id(ok), "{ok}");
            assert!(is_inbound_tag(&inbound_tag(ok)));
            assert!(is_outbound_tag(&outbound_tag(ok)));
        }
        for bad in ["", "Claude", "a b", "-x", "x-", "probe", "0123456789abcdefg"] {
            assert!(!valid_id(bad), "{bad}");
        }
        assert!(!is_inbound_tag("cage-in-"));
        assert!(!is_outbound_tag("cage-out-Bad"));
    }

    #[test]
    fn cage_namespace_is_reserved() {
        for name in [TAG_BLOCK, TAG_PROBE, TAG_PROBE_IN, "cage-in-x", "cage-out-x", "cage-anything"] {
            assert!(is_reserved_name(name), "{name}");
        }
        assert!(!is_reserved_name("node-1"));
    }

    #[test]
    fn validate_rejects_limits_duplicates_and_fake_egresses() {
        let one = cage("a");
        assert!(validate([&one]).is_ok());
        assert!(validate([&one, &cage("a")]).is_err());
        assert!(validate([&cage("Bad")]).is_err());
        let many: Vec<Cage> = (0..=MAX_CAGES).map(|i| cage(&format!("c{i}"))).collect();
        assert!(validate(many.iter()).is_err());
        for fake in ["auto", "proxy", "cage-block", "  "] {
            let c = Cage { egress: CageEgress::Node(fake.into()), ..cage("a") };
            assert!(validate([&c]).is_err(), "{fake}");
        }
    }
}

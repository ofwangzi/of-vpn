//! ofVPN core service — the ONLY elevated component.
//!
//! * [`supervisor`] — verifies the pinned official sing-box binary (sha256), validates configs
//!   (kill-switch audit + `sing-box check`), runs and restarts the core, and arms the layer-2
//!   kill switch ([`fwplan`] rule set, [`wfp`] Windows Filtering Platform backend) while the
//!   user wants to be connected.
//! * [`server`] — handles [`ofvpn_core::ipc`] requests; transport is a named pipe on Windows
//!   ([`pipe`]) and a 0600 Unix socket for development on Linux.
//! * [`winsvc`] — Windows service entry, install/migrate/uninstall (needs real-Windows testing).
//! * [`acl`] — install-directory protection: Program Files only, hardened + verified ACLs.
//! * [`logging`] — the service's log file (`core-data\service.log`); without it every `log::`
//!   call in this crate went nowhere.
//! * [`nrpt`] — Windows NRPT disconnected AI domain blocking and owned-prefix cleanup.

pub mod acl;
pub mod conns;
pub mod fwplan;
pub mod logging;
pub mod nrpt;
mod policy;
pub mod proxy_cleanup;
pub mod server;
pub mod supervisor;

#[cfg(windows)]
pub mod pipe;
#[cfg(windows)]
pub mod wfp;
#[cfg(windows)]
pub mod winsvc;

/// sha256 of the pinned sing-box executable for this target OS+arch (from scripts/assets.lock,
/// selected in build.rs via CARGO_CFG_TARGET_OS/ARCH).
pub const PINNED_EXE_SHA256: &str = env!("OFVPN_CORE_EXE_SHA256");
pub const PINNED_CORE_VERSION: &str = env!("OFVPN_CORE_PINNED_VERSION");
pub const SERVICE_NAME: &str = "ofVPNCore";

/// (file name, sha256) of every pinned rule set (from scripts/assets.lock).
pub fn pinned_rule_sha256() -> Vec<(String, String)> {
    env!("OFVPN_RULE_SHA256")
        .split(';')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

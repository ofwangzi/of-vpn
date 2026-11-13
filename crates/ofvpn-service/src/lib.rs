//! ofVPN core service — the ONLY elevated component.
//!
//! * [`supervisor`] — verifies the pinned official sing-box binary (sha256), validates configs
//!   (kill-switch audit + `sing-box check`), runs and restarts the core, and arms the layer-2
//!   kill switch ([`fwplan`] rule set, [`wfp`] Windows Filtering Platform backend) while the
//!   user wants to be connected.
//! * [`server`] — handles [`ofvpn_core::ipc`] requests; transport is a named pipe on Windows
//!   ([`pipe`]) and a 0600 Unix socket for development on Linux.
//! * [`winsvc`] — Windows service entry, install/uninstall (needs real-Windows testing).

pub mod fwplan;
pub mod server;
pub mod supervisor;

#[cfg(windows)]
pub mod pipe;
#[cfg(windows)]
pub mod wfp;
#[cfg(windows)]
pub mod winsvc;

/// sha256 of the pinned sing-box executable for this platform (from scripts/assets.lock).
pub const PINNED_EXE_SHA256: &str =
    if cfg!(windows) { env!("OFVPN_CORE_EXE_SHA256_WINDOWS") } else { env!("OFVPN_CORE_EXE_SHA256_LINUX") };
pub const PINNED_CORE_VERSION: &str = env!("OFVPN_CORE_PINNED_VERSION");
pub const SERVICE_NAME: &str = "ofVPNCore";

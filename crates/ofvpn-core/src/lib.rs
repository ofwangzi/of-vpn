//! ofVPN core: UI-independent logic for the ofVPN Windows client.
//!
//! * [`subscription`] — fetch + parse Shadowrocket-style subscriptions (`vless://`, `hysteria2://`).
//! * [`singbox`] — generate an official sing-box (1.15+) JSON config from parsed nodes.
//! * [`cfip`] — Cloudflare optimized-IP speedtest and node expansion.
//! * [`upload`] — optional HMAC-signed upload of optimized IPs to the subscription service.
//! * [`secrets`] — secret storage abstraction (DPAPI on Windows, file-backed for tests).
//! * [`killswitch`] — kill-switch policy description (TUN strict_route + firewall plan).
//!
//! Secrets (subscription URL/token, upload key, clash secret) are wrapped in [`secrets::Secret`],
//! whose `Debug`/`Display` never print the value.

pub mod cfip;
pub mod error;
pub mod killswitch;
pub mod node;
pub mod secrets;
pub mod singbox;
pub mod subscription;
pub mod upload;
pub mod version;

pub use error::{Error, Result};
pub use node::{Node, NodeKind, Transport, VlessSecurity};

/// The sing-box release this client is built and tested against.
/// `tls.certificate_sha256` (used for Hysteria2 pinning) requires >= 1.15.0.
pub const PINNED_SING_BOX_VERSION: &str = "1.15.0-alpha.13";

//! ofVPN core: UI-independent logic for the ofVPN Windows client.
//!
//! * [`subscription`] — fetch + parse Shadowrocket-style subscriptions (`vless://`, `hysteria2://`).
//! * [`singbox`] — generate an official sing-box (1.14+; feature-gated by core version) JSON config.
//! * [`clash_yaml`] / [`links`] — third-party Clash/mihomo YAML and vmess/trojan/ss/tuic links.
//! * [`ofvpn_format`] — our own `?fmt=ofvpn` subscription (Hy2 `pinPubSha256`).
//! * [`cfip`] — Cloudflare optimized-IP speedtest and node expansion.
//! * [`upload`] — optional HMAC-signed upload of optimized IPs to the subscription service.
//! * [`secrets`] — secret storage abstraction (DPAPI on Windows, file-backed for tests).
//! * [`ipc`] — UI ⇄ elevated service protocol (named pipe on Windows).
//! * [`clash`] — clash_api client (status, delay tests, node selection, traffic).
//! * [`geo`] — node name → exit city/coordinates for the map.
//! * [`killswitch`] — kill-switch policy description (TUN strict_route + firewall plan).
//!
//! Secrets (subscription URL/token, upload key, clash secret) are wrapped in [`secrets::Secret`],
//! whose `Debug`/`Display` never print the value.

pub mod cfip;
pub mod clash;
pub mod clash_yaml;
pub mod error;
pub mod geo;
pub mod ipc;
pub mod killswitch;
pub mod links;
pub mod node;
pub mod ofvpn_format;
pub mod secrets;
pub mod singbox;
pub mod subscription;
pub mod upload;
pub mod version;

pub use error::{Error, Result};
pub use node::{Node, NodeKind, Transport, VlessSecurity};

/// The sing-box release this client is built and tested against (must match the active
/// `scripts/assets.lock`; switch with `scripts/use-core.sh`). 1.14.4 stable is the default
/// candidate: Hysteria2 is pinned via `tls.certificate_public_key_sha256` (1.13+). The alternative
/// 1.15.0-alpha.13 additionally supports `tls.certificate_sha256`. Final choice pending (Simon).
pub const PINNED_SING_BOX_VERSION: &str = "1.14.4";

#[cfg(test)]
mod pin_tests {
    #[test]
    fn pinned_version_matches_assets_lock() {
        let lock = include_str!("../../../scripts/assets.lock");
        let needle = format!("/download/v{}/", super::PINNED_SING_BOX_VERSION);
        assert!(lock.contains(&needle), "PINNED_SING_BOX_VERSION does not match scripts/assets.lock");
    }
}

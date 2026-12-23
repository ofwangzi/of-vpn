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
//! * [`ipinfo`] — optional, explicitly triggered IP registration lookup (api.ip.sb).
//! * [`killswitch`] — kill-switch policy description (TUN strict_route + firewall plan).
//! * [`traffic`] — takeover mode (TUN / system proxy / both) and the DNS presets (P0-2).
//!
//! Secrets (subscription URL/token, upload key, clash secret) are wrapped in [`secrets::Secret`],
//! whose `Debug`/`Display` never print the value.

pub mod cfip;
pub mod clash;
pub mod clash_yaml;
pub mod error;
pub mod geo;
pub mod ipinfo;
pub mod ipc;
pub mod killswitch;
pub mod links;
pub mod node;
mod normalize;
pub mod ofvpn_format;
pub mod rules;
pub mod secrets;
pub mod singbox;
pub mod split_tunnel;
pub mod subscription;
pub mod traffic;
pub mod upload;
pub mod user_error;
pub mod version;

pub use error::{Error, Result};
pub use node::{Insecure, Node, NodeKind, Transport, VlessSecurity};
pub use user_error::UserError;

/// The sing-box release this client is built and tested against (must match
/// `scripts/assets.lock`).
/// Hysteria2 is pinned via `tls.certificate_public_key_sha256` (1.13+). `tls.certificate_sha256`
/// (full-cert pin) does not exist in 1.14, so nodes carrying only pinSHA256 are skipped with a notice
/// (the generator keeps the version gate so a future core upgrade is a one-line change plus re-testing).
pub const PINNED_SING_BOX_VERSION: &str = "1.14.10";

#[cfg(test)]
mod pin_tests {
    #[test]
    fn pinned_version_matches_assets_lock() {
        let lock = include_str!("../../../scripts/assets.lock");
        let needle = format!("/download/v{}/", super::PINNED_SING_BOX_VERSION);
        for asset in ["sing-box-linux-amd64", "sing-box-windows-amd64"] {
            let matches = lock.lines().any(|line| {
                let mut fields = line.split_whitespace();
                fields.next() == Some(asset) && fields.next().is_some_and(|url| url.contains(&needle))
            });
            assert!(matches, "{asset} does not match PINNED_SING_BOX_VERSION");
        }
    }
}

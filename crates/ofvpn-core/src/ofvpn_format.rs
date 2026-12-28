//! ofVPN's own subscription output (`?fmt=ofvpn`, implemented in the subscription service).
//!
//! The body is the SAME base64 share-link list as the default (Shadowrocket) output, except
//! that `hysteria2://` links additionally carry `pinPubSha256=<urlencoded standard base64 of
//! SHA-256 over the server SPKI DER>`. The client maps it to sing-box
//! `tls.certificate_public_key_sha256` (1.13+), preferred over `pinSHA256` and never combined
//! with `insecure` — see `subscription::parse_pin_pub_sha256`. This is what lets Hysteria2 run on
//! the stable 1.14 core with the server's existing CN-only self-signed certificate.
//!
//! Shadowrocket / mihomo outputs are unchanged; only our own source is fetched with
//! `fmt=ofvpn`. Third-party sources are fetched exactly as given.

use crate::node::NodeKind;
use crate::subscription::{self, Format};
use url::Url;

/// Our own `?fmt=ofvpn` body is a share-link list (not Clash YAML) and its Hysteria2 links
/// carry `pinPubSha256`. Anything else is not an ofVPN subscription.
/// The check never includes the body in an error string.
pub fn is_ofvpn_subscription_body(body: &str) -> bool {
    let Ok((fmt, report)) = subscription::parse_any(body) else { return false };
    if fmt != Format::Links {
        return false;
    }
    report.nodes.iter().any(|n| matches!(&n.kind, NodeKind::Hysteria2 { public_key_sha256: Some(_), .. }))
}

/// Returns the URL with `fmt=ofvpn` (replacing any existing `fmt`). Other query parameters are
/// kept in order. Used only for the own subscription.
pub fn own_fetch_url(raw: &str) -> Option<String> {
    let mut u = Url::parse(raw).ok()?;
    // Only inspect keys. Re-encoding the entire query changes signed bytes
    // (e.g. %20 to +) and adds '=' to bare flags.
    let mut parts: Vec<_> = u
        .query()
        .unwrap_or_default()
        .split('&')
        .filter(|part| {
            let key = part.split('=').next().unwrap_or_default();
            !part.is_empty() && subscription::decode(key) != "fmt"
        })
        .collect();
    parts.push("fmt=ofvpn");
    u.set_query(Some(&parts.join("&")));
    Some(u.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacing_fmt_preserves_other_query_bytes() {
        assert_eq!(
            own_fetch_url("https://test-host/?flag&f%6dt=old&name=user%201&fmt=old&key=a%2bb#demo").unwrap(),
            "https://test-host/?flag&name=user%201&key=a%2bb&fmt=ofvpn#demo"
        );
    }

    #[test]
    fn sets_fmt() {
        assert_eq!(own_fetch_url("https://sub.example.com/sub/T").unwrap(), "https://sub.example.com/sub/T?fmt=ofvpn");
        assert_eq!(
            own_fetch_url("https://sub.example.com/sub/T?a=1&fmt=mihomo").unwrap(),
            "https://sub.example.com/sub/T?a=1&fmt=ofvpn"
        );
        assert!(own_fetch_url("not a url").is_none());
    }

    #[test]
    fn own_body_needs_pin_pub_sha256() {
        let pk = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
        let ok = format!("hysteria2://fakepw@203.0.113.2:443?pinPubSha256={pk}#demo");
        assert!(is_ofvpn_subscription_body(&ok));
        assert!(!is_ofvpn_subscription_body("hysteria2://fakepw@203.0.113.2:443#demo"));
        assert!(!is_ofvpn_subscription_body(
            "proxies:\n  - { name: demo, type: ss, server: 203.0.113.1, port: 8388, cipher: aes-256-gcm, password: fakepw }\n"
        ));
        assert!(!is_ofvpn_subscription_body("not a subscription"));
    }
}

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

use url::Url;

/// Returns the URL with `fmt=ofvpn` (replacing any existing `fmt`). Other query parameters are
/// kept in order. Used only for the own subscription.
pub fn own_fetch_url(raw: &str) -> Option<String> {
    let mut u = Url::parse(raw).ok()?;
    let kept: Vec<(String, String)> =
        u.query_pairs().filter(|(k, _)| k != "fmt").map(|(k, v)| (k.into(), v.into())).collect();
    {
        let mut q = u.query_pairs_mut();
        q.clear();
        for (k, v) in &kept {
            q.append_pair(k, v);
        }
        q.append_pair("fmt", "ofvpn");
    }
    Some(u.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sets_fmt() {
        assert_eq!(own_fetch_url("https://sub.example.com/sub/T").unwrap(), "https://sub.example.com/sub/T?fmt=ofvpn");
        assert_eq!(
            own_fetch_url("https://sub.example.com/sub/T?a=1&fmt=mihomo").unwrap(),
            "https://sub.example.com/sub/T?a=1&fmt=ofvpn"
        );
        assert!(own_fetch_url("not a url").is_none());
    }
}

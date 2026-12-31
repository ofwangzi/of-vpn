//! Optional (off by default) HMAC-signed upload of optimized IPs to the subscription service.
//!
//! Wire format (matches the server):
//! * `POST {base}/upload`, body `{"ips":["104.16.1.1", ...]}` (1-5 IPv4, inside CF ranges)
//! * `X-Ts`: unix seconds, `X-Nonce`: 32 lowercase hex, `X-Sig`: lowercase hex
//!   HMAC-SHA256(key, ts + "\n" + nonce + "\n" + body), where `key` is the hex-decoded upload key.

use crate::cfip::{in_ranges, Cidr4};
use crate::error::{Error, Result};
use crate::secrets::Secret;
use hmac::{Hmac, KeyInit, Mac};
use rand::TryRng;
use sha2::Sha256;
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const MAX_IPS: usize = 5;

pub fn body(ips: &[Ipv4Addr]) -> Vec<u8> {
    let list: Vec<String> = ips.iter().map(|i| i.to_string()).collect();
    serde_json::to_vec(&serde_json::json!({ "ips": list })).expect("serializable")
}

pub fn sign(key_hex: &Secret, ts: u64, nonce: &str, body: &[u8]) -> Result<String> {
    let key = hex::decode(key_hex.expose().trim()).map_err(|_| Error::Invalid("upload key must be hex".into()))?;
    // HMAC accepts an empty (or any length) key, so an unset key produced a perfectly "valid"
    // signature that the server could only reject as 403 — the user saw "server returned HTTP 403"
    // instead of "the upload key is not set". The key is 32 bytes (64 hex characters).
    if key.len() != 32 {
        return Err(Error::Invalid("upload key must be 32 bytes of hex (64 characters)".into()));
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).map_err(|_| Error::Invalid("bad upload key".into()))?;
    mac.update(format!("{ts}\n{nonce}\n").as_bytes());
    mac.update(body);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

pub fn new_nonce() -> String {
    let mut b = [0u8; 16];
    rand::rngs::SysRng.try_fill_bytes(&mut b).expect("OS randomness unavailable");
    hex::encode(b)
}

pub struct SignedRequest {
    pub url: String,
    pub ts: u64,
    pub nonce: String,
    pub sig: String,
    pub body: Vec<u8>,
}

pub fn prepare(base: &str, key: &Secret, ips: &[Ipv4Addr], ranges: &[Cidr4]) -> Result<SignedRequest> {
    if ips.is_empty() || ips.len() > MAX_IPS {
        return Err(Error::Invalid("1-5 ips required".into()));
    }
    if let Some(bad) = ips.iter().find(|ip| !in_ranges(**ip, ranges)) {
        return Err(Error::Invalid(format!("{bad} is not a Cloudflare IP")));
    }
    let base_url = url::Url::parse(base.trim()).map_err(|_| Error::Invalid("bad base URL".into()))?;
    if base_url.scheme() != "https" {
        return Err(Error::Invalid("upload base must be https".into()));
    }
    if base_url.host_str().is_none_or(str::is_empty)
        || base_url.port() == Some(0)
        || base_url.query().is_some()
        || base_url.fragment().is_some()
    {
        return Err(Error::Invalid("bad base URL".into()));
    }
    let ts = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let nonce = new_nonce();
    let body = body(ips);
    let sig = sign(key, ts, &nonce, &body)?;
    Ok(SignedRequest { url: format!("{}/upload", base_url.as_str().trim_end_matches('/')), ts, nonce, sig, body })
}

/// Sends the upload. Errors never include the key or signature.
pub fn upload(base: &str, key: &Secret, ips: &[Ipv4Addr], ranges: &[Cidr4]) -> Result<()> {
    let r = prepare(base, key, ips, ranges)?;
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(15)).redirects(0).build();
    agent
        .post(&r.url)
        .set("Content-Type", "application/json")
        .set("X-Ts", &r.ts.to_string())
        .set("X-Nonce", &r.nonce)
        .set("X-Sig", &r.sig)
        .send_bytes(&r.body)
        .map_err(crate::subscription::redact_ureq)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_format() {
        let b = body(&["104.16.1.1".parse().unwrap(), "172.64.2.3".parse().unwrap()]);
        assert_eq!(std::str::from_utf8(&b).unwrap(), r#"{"ips":["104.16.1.1","172.64.2.3"]}"#);
    }

    #[test]
    fn signature_known_vector() {
        // Computed independently with Python:
        // hmac.new(bytes.fromhex("00"*32), b"1700000000\n" + b"0"*32 + b"\n" + body, sha256).hexdigest()
        let key = Secret::new("00".repeat(32));
        let body = br#"{"ips":["104.16.1.1"]}"#;
        let sig = sign(&key, 1_700_000_000, &"0".repeat(32), body).unwrap();
        // Independent expected signature bytes, computed with Python.
        let expected: [u8; 32] = [
            206, 23, 195, 209, 112, 169, 252, 83, 165, 254, 28, 104, 42, 90, 245, 220, 75, 166, 253, 156, 249, 215,
            167, 102, 120, 230, 201, 69, 105, 234, 196, 195,
        ];
        assert_eq!(sig, hex::encode(expected));
    }

    #[test]
    fn nonce_format() {
        let n = new_nonce();
        assert_eq!(n.len(), 32);
        assert!(n.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    /// An unset key used to sign with an empty HMAC key and fail as "HTTP 403" at the server.
    #[test]
    fn rejects_a_key_of_the_wrong_length() {
        let body = br#"{"ips":["104.16.1.1"]}"#;
        assert!(sign(&Secret::new(String::new()), 1, &"0".repeat(32), body).is_err());
        assert!(sign(&Secret::new("ab".repeat(16)), 1, &"0".repeat(32), body).is_err());
        assert!(sign(&Secret::new("ab".repeat(32)), 1, &"0".repeat(32), body).is_ok());
    }

    #[test]
    fn prepare_rejects() {
        let r = crate::cfip::bundled_ranges();
        let k = Secret::new("ab".repeat(32));
        assert!(prepare("https://sub.example.com", &k, &[], &r).is_err());
        assert!(prepare("https://sub.example.com", &k, &["203.0.113.1".parse().unwrap()], &r).is_err());
        assert!(prepare("http://sub.example.com", &k, &["104.16.1.1".parse().unwrap()], &r).is_err());
        assert!(prepare("https://sub.example.com?a=1", &k, &["104.16.1.1".parse().unwrap()], &r).is_err());
        assert!(prepare("https://sub.example.com#frag", &k, &["104.16.1.1".parse().unwrap()], &r).is_err());
        assert!(prepare("https://sub.example.com:0", &k, &["104.16.1.1".parse().unwrap()], &r).is_err());
        let ok = prepare("  https://sub.example.com/  ", &k, &["104.16.1.1".parse().unwrap()], &r).unwrap();
        assert_eq!(ok.url, "https://sub.example.com/upload");
    }
}

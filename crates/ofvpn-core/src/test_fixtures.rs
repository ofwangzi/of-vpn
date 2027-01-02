//! Don't put key-like literals in tests; generate them.
//!
//! Write fixtures with [[fake:name]] placeholders and expand them with fx at runtime.
//! Random values are generated when a template is first used. Shared values
//! also match across templates, so redaction tests can check for leaks.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

// Arbitrary fictitious values inherited from earlier fixtures; stored as bytes
// to preserve the exact runtime test data.
const FAKE_CERT: [u8; 32] = [
    237, 160, 250, 233, 19, 109, 88, 176, 240, 230, 234, 28, 216, 121, 115, 1, 10, 91, 66, 184, 70, 183, 195, 13, 16,
    255, 151, 194, 18, 73, 93, 69,
];

const FAKE_REALITY: [u8; 32] = [
    43, 0, 150, 51, 0, 171, 218, 188, 30, 218, 239, 113, 101, 136, 72, 255, 72, 230, 124, 183, 160, 140, 62, 57, 167,
    2, 126, 102, 13, 15, 131, 0,
];
const FAKE_CLIENT_CERT: [u8; 32] = [
    236, 32, 250, 233, 19, 109, 88, 176, 240, 230, 234, 28, 217, 121, 115, 1, 3, 165, 180, 43, 132, 107, 124, 48, 209,
    15, 249, 124, 18, 68, 149, 212,
];

fn sha(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

fn random_value() -> String {
    // An unquoted YAML scalar must stay a string even if all random digits are decimal.
    format!("t{}", hex::encode(rand::random::<[u8; 16]>()))
}

fn value(name: &str) -> String {
    match name {
        "random" => random_value(),
        "shared" => {
            static VALUE: LazyLock<String> = LazyLock::new(random_value);
            VALUE.clone()
        }
        "uuid" => ["11111111", "2222", "4333", "8444", "555555555555"].join("-"),
        "uuid-one" => ["11111111", "1111", "1111", "1111", "111111111111"].join("-"),
        "uuid-two" => ["22222222", "2222", "2222", "2222", "222222222222"].join("-"),
        "uuid-redact" => ["11111111", "2222", "3333", "4444", "555555555555"].join("-"),
        "uuid-nil" => ["00000000", "0000", "0000", "0000", "000000000000"].join("-"),
        "uuid-demo-one" => ["00000000", "0000", "4000", "8000", "000000000001"].join("-"),
        "uuid-demo-two" => ["00000000", "0000", "4000", "8000", "000000000002"].join("-"),
        "uuid-cf" => ["66666666", "7777", "4888", "9999", "aaaaaaaaaaaa"].join("-"),
        "empty-hex" => hex::encode(sha(b"")),
        "empty-b64" => STANDARD.encode(sha(b"")),
        "key-0" => STANDARD.encode([0u8; 32]),
        "key-1" => STANDARD.encode([1u8; 32]),
        "key-2" => STANDARD.encode([2u8; 32]),
        "key-7" => STANDARD.encode([7u8; 32]),
        "key-7-url" => STANDARD.encode([7u8; 32]).replace('=', "%3D"),
        "key-special" => {
                let mut key = [7u8; 32];
                key[0] = 251;
                key[1] = 255;
                STANDARD.encode(key)
            },
        "reality" => URL_SAFE_NO_PAD.encode(FAKE_REALITY),
        "cert-hex" => hex::encode(FAKE_CERT),
        "cert-b64" => STANDARD.encode(FAKE_CERT),
        "cert-colon" => FAKE_CERT.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"),
        "cert-client" => format!("{}5", hex::encode(FAKE_CLIENT_CERT)),
        "upload-hex" => ((0u8..16).map(|n| format!("{n:x}")).collect::<String>()).repeat(2),
        "vmess" => STANDARD_NO_PAD.encode(render("{\"add\": \"vm.example.com\", \"port\": \"443\", \"id\": \"[[fake:uuid]]\", \"net\": \"ws\", \"path\": \"/v\", \"host\": \"vm.example.com\", \"tls\": \"tls\", \"ps\": \"VM\"}")),
        "ss-fake" => STANDARD_NO_PAD.encode("aes-256-gcm:fakepw"),
        "ss-demo" => STANDARD_NO_PAD.encode("aes-256-gcm:demo-pass"),
        "ss2022" => STANDARD.encode([0u8; 16]).replace('=', "%3D"),
        other => panic!("unknown test fixture placeholder: {other}"),
    }
}

fn render(template: &str) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("[[fake:") {
        out.push_str(&rest[..start]);
        let tail = &rest[start + "[[fake:".len()..];
        let end = tail.find("]]").expect("unterminated test fixture placeholder");
        out.push_str(&value(&tail[..end]));
        rest = &tail[end + 2..];
    }
    out.push_str(rest);
    out
}

/// Expand generated fake credentials in a test fixture.
pub fn fx(template: &str) -> &'static str {
    static CACHE: LazyLock<Mutex<HashMap<String, &'static str>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(value) = cache.get(template) {
        return value;
    }
    let value: &'static str = Box::leak(render(template).into_boxed_str());
    cache.insert(template.to_owned(), value);
    value
}

/// Plain subscription fixture.
pub fn sub_plain() -> &'static str {
    fx(include_str!("../tests/fixtures/sub_plain.txt"))
}

/// Base64-encoded subscription fixture.
pub fn sub_base64() -> &'static str {
    static VALUE: LazyLock<String> = LazyLock::new(|| STANDARD.encode(sub_plain()));
    VALUE.as_str()
}

/// Subscription fixture covering every supported protocol.
pub fn all_protocols() -> &'static str {
    fx(include_str!("../tests/fixtures/all_protocols.txt"))
}

//! Prints a signed upload request for a FAKE key, for cross-checking against the server's
//! verifier: `cargo run -q --example sign_request -- <hex-key> <ip,ip>` → JSON on stdout.
use ofvpn_core::secrets::Secret;

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let key = Secret::new(a.first().cloned().unwrap_or_else(|| "00".repeat(32)));
    let ips: Vec<_> =
        a.get(1).map(String::as_str).unwrap_or("104.16.1.1").split(',').map(|s| s.parse().unwrap()).collect();
    let r = ofvpn_core::upload::prepare("https://sub.example.com", &key, &ips, &ofvpn_core::cfip::bundled_ranges())
        .unwrap();
    println!(
        "{}",
        serde_json::json!({ "ts": r.ts.to_string(), "nonce": r.nonce, "sig": r.sig, "body": String::from_utf8(r.body).unwrap() })
    );
}

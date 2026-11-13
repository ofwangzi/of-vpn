# ofVPN

Windows VPN client: a Tauri UI (later, `src-tauri/`) on top of the **official sing-box** core.
This repository currently contains the UI-independent core.

```
crates/ofvpn-core   library: subscription parsing, sing-box config generation, CF optimized-IP
                    speedtest + node expansion, optional HMAC upload, secret storage, kill-switch audit
crates/ofvpn-cli    `ofvpn` CLI for manual testing (not shipped)
design/             UI prototype / assets (UI designer)
docs/DESIGN.md      architecture + security requirements
scripts/            pinned asset download (sha256-verified) and config check
```

## Pinned core

sing-box **1.15.0-alpha.13** (official SagerNet release, sha256 pinned in `scripts/assets.lock`).
1.15 is required for `tls.certificate_sha256` (Hysteria2 certificate pinning). As of 2026-11-13 the
latest *stable* release is 1.14.4; bump the pin to 1.15.0 stable once it is released.

## Build & test

```bash
cargo test
cargo clippy --all-targets -- -D warnings
scripts/fetch-assets.sh          # sing-box binaries + geosite/geoip .srs, sha256-verified
scripts/check-config.sh          # generate config from the FAKE fixture and run `sing-box check`
```

## CLI (manual testing)

```bash
ofvpn parse sub.txt                                   # list nodes (no credentials printed)
ofvpn gen sub.txt --rules ./assets/rules --cf-ips 104.16.1.1,172.64.2.2 -o out/config.json
ofvpn speedtest --samples 200 --top 5                 # CF optimized IPs
echo 'https://…/sub/<token>' | ofvpn set-secret --store local/secrets.json subscription_url
ofvpn fetch --store local/secrets.json -o local/sub.txt
ofvpn upload --base https://sub.example.com --ips a,b --store local/secrets.json
```

`--store` uses the plaintext test `FileStore`; keep it under the git-ignored `local/` directory.
Real subscriptions, tokens, keys and generated configs must never be committed (see `.gitignore`).

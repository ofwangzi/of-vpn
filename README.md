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

sing-box **1.14.4 stable** (official SagerNet release; decided by Simon 2026-11-13).
`scripts/assets.lock` pins the linux-amd64 / windows-amd64 archives and the extracted executables
by sha256. The release has no SHA256SUMS file, so the archive hashes are the GitHub Releases API
asset `digest` values (`api.github.com/repos/SagerNet/sing-box/releases/tags/v1.14.4`,
`prerelease: false`), cross-checked against the downloaded files. `ofvpn_core::PINNED_SING_BOX_VERSION`
must equal the lock (unit test `pinned_version_matches_assets_lock`); the app always generates
configs for exactly this version (the `coreVersion` setting is forced on load, not user-editable).

Hysteria2 on 1.14.4 is pinned with `tls.certificate_public_key_sha256` (SPKI, 1.13+), taken from
`pinPubSha256` in our own `?fmt=ofvpn` subscription. `tls.certificate_sha256` (full-certificate
pin) only exists from 1.15, so links carrying only `pinSHA256` are skipped with a notice; nothing
ever falls back to `insecure`. Upgrading the core later = new lock + constant + re-run
`scripts/check-config.sh` (the generator keeps the version gates).

## Build & test

```bash
cargo test
cargo clippy --all-targets -- -D warnings
scripts/fetch-assets.sh          # sing-box binaries + geosite/geoip .srs, sha256-verified
scripts/check-config.sh          # generate configs from FAKE fixtures (CLI + full client path,
                                 # all protocols, CF, ISP exit) and run `sing-box check` 1.14.4 on each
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

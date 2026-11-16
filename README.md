# ofVPN

Windows VPN client: Tauri v2 UI (unprivileged) + a Windows service that runs the **official
sing-box** core. Local repository only (no remote configured; pushing needs Simon's approval).

> **接手 / 评审先读 [`docs/HANDOVER.md`](docs/HANDOVER.md)**：现状、已知风险、未验证项、
> 审查建议与构建操作手册。架构与安全设计的权威文档仍是 [`docs/DESIGN.md`](docs/DESIGN.md)。

```
crates/ofvpn-core     subscription parsing (share links base64/plain, Clash/mihomo YAML), sing-box
                      config generation, CF optimized IPs, HMAC upload, secrets, kill-switch audit
crates/ofvpn-client   UI-side controller (no Tauri dependency): sources, import/preview, clipboard
                      prompt, connect via service IPC, monitor/failover stats, CF test, scheduler
crates/ofvpn-service  Windows service (LocalSystem) supervising sing-box.exe; named-pipe IPC
crates/ofvpn-cli      `ofvpn` CLI for manual testing (not shipped)
src-tauri/            Tauri shell: commands/events, main window + tray card, capabilities, CSP
ui/                   React UI (UI设计's prototype v5, wired to the backend; mock backend for dev)
docs/DESIGN.md        architecture, security, policies, Windows test list
scripts/              pinned asset download (sha256-verified) and `sing-box check` of sample configs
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
export PATH=$HOME/.cargo/bin:$PATH
cargo test                        # default members (src-tauri excluded: needs webkit on Linux)
cargo clippy --all-targets -- -D warnings
(cd ui && npm ci && npm run build)                  # tsc -b + vite → ui/dist (Tauri backend)
(cd ui && VITE_BACKEND=mock npx vite build)          # → ui/dist-mock (fake fixtures, demo hooks)
(cd ui && npx vite preview --outDir dist-mock --port 4174 & python3 scripts-shots.py)  # screenshots
# Windows cross-check from Linux (check/clippy only; the installer must be built on Windows):
#   cargo clippy --target x86_64-pc-windows-gnu --workspace --all-targets -- -D warnings
# On Windows: cd src-tauri && npx tauri build   (→ per-machine NSIS installer, Program Files)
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

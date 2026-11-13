# ofVPN design

## Components

```
+------------------------- user session (unprivileged) --------------------------+
|  Tauri UI (webview, CSP, no remote content)                                     |
|    └─ Rust backend (ofvpn-core): fetch/parse subscription, CF speedtest,        |
|       config generation, DPAPI secret store, clash_api client (127.0.0.1)       |
+--------------------------------------│------------------------------------------+
                                       │ named pipe \\.\pipe\ofvpn (ACL: SYSTEM + the
                                       │ installing user's SID), messages: start(config) / stop / status
+--------------------------------------▼------------------------------------------+
|  ofVPN service (Windows service, LocalSystem) — the ONLY elevated component     |
|    └─ supervises official sing-box.exe (TUN needs admin), restart w/ backoff     |
|       config written to %ProgramData%\ofVPN (ACL: SYSTEM + Administrators)      |
+---------------------------------------------------------------------------------+
```

## Security requirements (from security review — mandatory)

1. **clash_api** listens on `127.0.0.1:9090` only (generator rejects non-loopback) and uses a
   **random 32-byte secret** (64 hex chars) generated once per install (`SecretStore::clash_secret`)
   and stored with DPAPI. `access_control_allow_origin` is restricted to the Tauri origins; the UI
   should call the API from the Rust backend, not from the webview.
2. **Official sing-box release only**, pinned version (`scripts/assets.lock`, currently
   **sing-box 1.14.4 stable**, decided 2026-11-13; archive sha256 = GitHub Releases API asset digest,
   since the release ships no SHA256SUMS), **sha256 verified** before use, both at build/bundle time
   (`scripts/fetch-assets.sh` fails closed) and by the service before launching the binary.
   No forks (e.g. no XHTTP builds).
3. **Only the core is elevated**: sing-box runs under the Windows service; the UI runs as the
   normal user and never requests elevation. The pipe accepts only start/stop/status with a
   config produced by `ofvpn-core`; the service re-runs `killswitch::audit` and `sing-box check`
   on the config before starting it and refuses anything else (no arbitrary paths/commands).
4. **Tauri minimal permissions**: only the custom commands the UI needs; no shell/fs/http
   plugins exposed to the webview; **CSP enabled** (`default-src 'self'`, no `unsafe-eval`);
   **no remote content** — no CDN, no online fonts, all assets bundled.

Additional rules: never set `tls.insecure` (links with `insecure=1` / `allowInsecure=1` are
honoured as *verification on*); secrets are wrapped in `Secret` whose `Debug`/`Display` print
`***`; HTTP errors are mapped so they never contain the subscription URL; parse warnings never
include raw links.

## Subscription parsing (`subscription`)

* Body: Shadowrocket base64 (standard/URL-safe, padded or not) or plain links, one per line.
* `vless://uuid@host:port?…#name` — `security=reality` (`pbk`, `sid`, `sni`, `fp`, `flow=xtls-rprx-vision`)
  or `tls` (`sni`, `fp`, `alpn`); `type=tcp|ws(path,host,?ed=)|grpc(serviceName)`.
* `hysteria2://` / `hy2://` — password, `sni`, `obfs=salamander`, `pinSHA256`.
* Node name = percent-decoded fragment (UTF-8, Chinese OK); duplicates get ` (2)`.
* Unsupported/malformed lines are skipped with a warning.

### Hysteria2 pinning (core 1.14.4)

* `pinPubSha256` = standard base64 (URL-encoded in the link) of SHA-256 over the server
  certificate's **SubjectPublicKeyInfo**; must decode to 32 bytes (44 chars) or the node is
  skipped. Emitted as `tls.certificate_public_key_sha256` (sing-box 1.13+). This pin replaces
  chain, SAN/hostname and expiry checks, so our self-signed CN-only certificate works with
  verification ON (experiment: `/workspace/hy2-pin-test/RESULTS.md`, wrong key/hash rejected).
  Our server emits it only in the ofVPN format (`?fmt=ofvpn`, otherwise identical base64 link list).
* `pinSHA256` = hex SHA-256 of the whole DER certificate → `tls.certificate_sha256`, which exists
  only from sing-box 1.15. **On the pinned 1.14.4 a node with only `pinSHA256` is skipped with a
  notice** ("证书指纹需要内核 1.15，已跳过"). The gate stays in the generator so a 1.14 config
  never contains the field.
* Policy, OUR subscription: Hy2 without a valid `pinPubSha256` → skipped (never insecure).
* Policy, THIRD-PARTY subscriptions: no pin → normal CA verification (allowed);
  `pinPubSha256` → used; only `pinSHA256` → skipped with notice; `insecure`/`skip-cert-verify`
  → flagged red, skipped unless that subscription opted in, and never part of `auto`.
* Tests: `crates/ofvpn-core/tests/integration.rs` (`hy2_policy_own`, `hy2_policy_third_party`,
  `hy2_public_key_pin_on_stable`), `ofvpn-client` `full_client_configs_validate`.

## Generated sing-box config (`singbox`)

* Inbound: TUN `tun-in`, `auto_route` + `strict_route`, MTU 9000, default stack (no `stack`
  key). Only options valid in 1.14.4 are emitted; `scripts/check-config.sh` runs `sing-box check`
  (1.14.4) on every sample config: CLI output for each fixture with/without CF IPs, and the full
  client path (own source with vless-reality/ws/grpc, hysteria2, vmess, trojan, ss, tuic + CF
  copies + an opted-in third-party source with an allowed insecure node; and the ISP-exit variant).
* Outbounds: one per node; `auto` = urltest (gstatic generate_204, 5m, tolerance 50);
  `proxy` = selector [auto, nodes…] default auto; `direct`; optional `isp-exit`
  (socks/http, `detour: proxy`, off by default — when on, route.final = isp-exit).
  **Groups never contain `direct`** → if all nodes fail, traffic fails closed.
* DNS: `dns-fakeip` (198.18.0.0/15, fc00::/18) for A/AAAA not matched earlier;
  `dns-cn` = DoH 223.5.5.5 direct for geosite-cn and local suffixes (lan, local, home.arpa…);
  final `dns-remote` = DoH 1.1.1.1 detoured via `proxy`. `route.default_domain_resolver = dns-cn`
  resolves proxy server domains. (8.8.8.8 can be configured via `GenOptions::remote_dns`.)
* Route: sniff → hijack-dns → `ip_is_private` direct → rule_set geosite-cn/geoip-cn direct →
  final proxy. `auto_detect_interface: true`.
* Rule sets are **local binary .srs**, bundled with the app; no runtime download. Source:
  `SagerNet/sing-geosite` and `SagerNet/sing-geoip`, branch `rule-set`, pinned commits + sha256 in
  `scripts/assets.lock`. Updating = bump commit + hash in the lock file and rebuild.
* experimental: `clash_api` (see security §1), `cache_file` with `store_fakeip`.

## Kill switch (`killswitch`)

* Layer 1 (implemented, verified by `killswitch::audit`): TUN strict_route, no direct in groups,
  final never direct, no insecure TLS.
* Layer 2 (to implement in the service, **needs Windows testing**): when sing-box exits
  unexpectedly the TUN routes disappear. The service restarts it with backoff and — when the user
  enabled "block traffic when disconnected unexpectedly" — installs WFP filters (block all
  outbound except loopback, LAN, the sing-box binary) until reconnect or explicit Disconnect.

## Cloudflare optimized IPs (`cfip`)

* Ranges: bundled `crates/ofvpn-core/assets/cf-ips-v4.txt` (copy of https://www.cloudflare.com/ips-v4,
  2026-11-13); `fetch_ranges()` refreshes it (rejects < 5 ranges or prefixes broader than /12).
* Test: sample 200 IPs weighted by range size → TCP connect to :443 (2 attempts, 1 s timeout,
  32 workers) → 15 fastest get an HTTPS download (speed.cloudflare.com, DNS pinned to the IP, TLS
  verified normally) → ranked by throughput then latency → top 5.
* Expansion: nodes selected by `CfSelection` (`auto` = VLESS+TLS over ws/grpc with a domain server;
  or an explicit name list; or none) get `<name>-优选N` copies with `server = IP`, SNI and WS Host
  kept on the original domain. Originals are kept.

## Optional upload (`upload`, off by default)

`POST {base}/upload`, body `{"ips":[…]}` (1–5 IPv4 inside CF ranges), headers `X-Ts` (unix s),
`X-Nonce` (32 lowercase hex), `X-Sig` = hex HMAC-SHA256(hex-decoded key, `ts\nnonce\n` + body).
Cross-checked against the server's verifier. https only, no redirects.

## Secrets (`secrets`)

`SecretStore` trait: `FileStore` (plaintext, tests only) and `DpapiStore` (Windows,
`CryptProtectData`, CurrentUser scope + app entropy, `%APPDATA%\ofVPN\secrets.dpapi.json`).
Keys: `subscription_url`, `upload_key`, `clash_secret`. Because DPAPI CurrentUser blobs are not
readable by the LocalSystem service, the UI process decrypts and sends the generated config over
the ACL'd pipe; the service stores it in its ACL'd ProgramData directory only while running.

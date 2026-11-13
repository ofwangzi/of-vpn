# ofVPN design

## Components

```
+------------------------- user session (unprivileged) --------------------------+
|  Tauri UI (webview, CSP, no remote content) ── invoke/events only ──┐          |
|    └─ Rust backend (ofvpn-client::Ctl over ofvpn-core): sources, fetch/parse,   |
|       CF speedtest, config generation, Credential Manager + DPAPI secrets,      |
|       clash_api client (127.0.0.1, random port + secret), monitor, scheduler    |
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

Additional rules: **never insecure automatically** — our own nodes are never generated insecure,
and nothing insecure is ever in `auto`. "Insecure" = TLS verification off (`insecure=1` /
`allowInsecure=1` / `skip-cert-verify`) or no encryption at all (VLESS without TLS/Reality,
including links with no `security`). Third-party insecure nodes are skipped unless the user opts
in for that source, then manual-only (see Sources below); `killswitch::audit` enforces "no
insecure outbound in `auto`" and the generator enforces the rest. Secrets are wrapped in
`Secret` whose `Debug`/`Display` print `***`; HTTP errors are mapped so they never contain the subscription URL; parse warnings never
include raw links.

## Subscriptions (`subscription`, `links`, `clash_yaml`)

* Formats (Simon, final): **share-link lists** (Shadowrocket base64 std/URL-safe, padded or not, or
  plain lines) and **Clash/mihomo YAML**. sing-box JSON subscriptions are NOT supported.
* Protocols: vless (reality / tls; tcp / ws / grpc), hysteria2/hy2, vmess, trojan, ss (AEAD +
  2022; plugins rejected), tuic. Anything else (WireGuard, SSR, …) is skipped and reported
  ("跳过 N 个").
* Nodes only: Clash `rules`, `dns`, `script`, `proxy-groups`, `rule-providers`, `proxy-providers`,
  `hosts`, `tun` are ignored (shown in the import preview as 忽略).
* Our own subscription is fetched with `?fmt=ofvpn` (`ofvpn_format::own_fetch_url`): the same
  base64 link list, hysteria2 links additionally carry `pinPubSha256`. Shadowrocket / mihomo
  output on the server is byte-for-byte unchanged (deployed 2026-11-13 by VPN运维工程师).
* `subscription-userinfo` (upload/download/total/expire) is parsed and shown on the source card.
* Unsupported/malformed entries are skipped with a warning that never contains the raw link.

### Sources and third-party policy (`ofvpn-client::settings::SourceMeta`)

* Every source is its own group; ours (`id = "own"`, https URL only) is always first.
* `auto` / one-click use our nodes only; a third-party source joins `auto` only when the user
  enables 参与自动选择 for it (exception: with no own source, enabled third-party sources drive auto).
* Insecure nodes (`insecure` / `allowInsecure` / `skip-cert-verify`, and plaintext VLESS without
  TLS/Reality) are flagged red and skipped;
  per source 允许不校验证书的节点 (default off, red risk text) makes them selectable manually, but
  they are **never** in `auto` (`killswitch::audit` enforces it). Our own nodes are never insecure.
* ISP exit, CF optimized IPs, 同步到订阅 (upload) and auto-switch apply to our nodes only. With ISP
  exit on, third-party nodes are not generated at all.
* Secrets: each source's URL lives in the secret store (`source.<id>.url`), the cached body in the
  DPAPI cache (`source.<id>.body`); settings.json has metadata only. UI shows masked URLs; our
  own token can be revealed (DecryptedText); third-party URLs can only be copied (clipboard is
  cleared 30 s later, copy marked ExcludeClipboardContentFromMonitorProcessing), never shown.
* Clipboard prompt: on window focus the backend reads the clipboard once (CF_UNICODETEXT); if it
  is an https URL, share links or Clash YAML not offered before (content hash, not content, is
  remembered) the UI shows 忽略 / 导入. 导入 only opens the add dialog with the text; nothing is
  imported automatically and the content is never logged.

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
* DNS (leak rule: a query leaves outside the tunnel only if the CN split rule matched it, or it
  is a node's own server name):
  * LAN suffixes (lan, local, localhost, internal, home.arpa, in-addr.arpa, ip6.arpa) and every
    PTR query → `predefined` NXDOMAIN, answered locally, never sent to any resolver.
  * rule_set geosite-cn → `dns-cn` = DoH 223.5.5.5, direct (that traffic is routed direct too).
  * other A/AAAA → `dns-fakeip` (198.18.0.0/15, fc00::/18); everything else → final `dns-remote`
    = DoH 1.1.1.1 detoured via `proxy` (8.8.8.8 can be configured via `GenOptions::remote_dns`).
  * Node server names are pinned to IPs ahead of time (client `nodepin`): on every subscription
    import / refresh (and at start-up when pins are missing or older than a day) the client
    resolves them through foreign DoH addressed by IP (RFC 8484 wire format, ten endpoints of
    Cloudflare, Google, OpenDNS, AdGuard and DNS.SB tried in order, unreachable ones skipped for
    the run; never plain port 53, never a mainland resolver; sinkhole/private/fake-IP answers
    rejected). Before every connect, names still without a pin are tried again. Pinned nodes are
    generated with `server` = IP and no resolver; TLS SNI and the WS Host header keep the name.
    Pins are stored in the secret store (node information); a pin is kept when re-resolution
    fails (an old IP is at worst unreachable, TLS still checks the name). A node that was never
    pinned is skipped; if none is left, connecting is refused with a clear message — there is no
    `dns-bootstrap` / CN fallback any more. `direct` resolves via `dns-cn`;
    `route.default_domain_resolver = dns-remote`, so anything else fails closed into the tunnel.
  * `killswitch::audit_dns` enforces this on every config (direct servers only behind a
    geosite-cn-only rule or as node/`direct` resolvers; final/default resolver proxied; LAN/PTR
    answered locally; no DNS section = system resolver = violation).
* Route: sniff → hijack-dns → `ip_is_private` direct → app pre-rules (own CF speed test, minus
  public DNS ranges) → public DoH/DoT (`rules::PUBLIC_DNS_NETS` ports 443/853 and
  `PUBLIC_DOH_HOSTS`) → proxy → **user rules** → rule_set geosite-cn/geoip-cn direct (system rule 国内直连, switchable) →
  (only with IP rules) resolve via dns-remote + IP rules again → final proxy / isp-exit. `auto_detect_interface: true`.
* User routing rules (P0-1, `rules`, `settings.routing` = `{ cnDirect, rules[] }`):
  * kinds: domain, domain suffix, domain keyword, IP/CIDR, process name, process path; actions
    直连 / 走代理 (= the same outbound as final, so it follows the ISP exit) / 拦截; enable flag;
    order = priority (first match wins); edited in 设置 → 分流规则 (add / edit / delete / move).
  * 国内直连 off = global mode: the CN route and DNS rules and the rule-set declarations are
    omitted; final stays proxy / isp-exit; groups never contain `direct` (audit unchanged).
  * domain rules are mirrored into DNS rules (after LAN/PTR NXDOMAIN, before geosite-cn):
    直连 → `dns-cn`, 走代理 → fakeip / `dns-remote` (a proxied CN domain is never resolved
    outside), 拦截 → NXDOMAIN.
  * Which resolver a name that goes `direct` uses (review round 2): the `direct` outbound
    resolves through `dns-remote` (the tunnel). Only names whose DNS goes to `dns-cn` anyway get
    a route `resolve` via `dns-cn` with the identical matcher right before their direct rule
    (geosite-cn, user direct domain rules). So a process rule (`chrome.exe → 直连`) only changes
    that process's traffic: its lookups still come back as fake IPs / through the tunnel, other
    apps' DNS is untouched, and nothing extra reaches 223.5.5.5. Apps' plain DNS is hijacked
    before any user rule; their DoH/DoT is forced into the tunnel by the system rule above.
  * IP/CIDR rules, two passes (review round 3, item 3): in the user-rule pass (before the CN
    split) they match only connections to a literal IP, in order with the other user rules. A
    connection made by name (fake-IP or proxy request) that matched no domain rule and not the
    CN split is then, after the CN rules, resolved with `{ "action": "resolve", "server":
    "dns-remote" }` (the tunnel — never `dns-cn` / 223.5.5.5) and the enabled IP rules are checked
    again against the real addresses, before `final`. So mainland sites (geosite-cn, resolved by
    `dns-cn`) never wait for the tunnel's resolver and still open while the tunnel is down.
    Consequence, also shown in the rule editor: an IP rule cannot take a name away from a domain
    rule or from 国内直连 — to send a mainland site through the proxy, add a domain rule.
  * LAN-only names (`.lan`, `.local`, `home.arpa`, …) are answered NXDOMAIN locally before any
    user rule, so domain rules for them are refused with an explanation (use the IP).
  * Rules shipped with subscriptions are never imported (only nodes).
  * Validation (settings `patched`, again in `generate`, Chinese errors "第 N 条规则：…"):
    normalized values, no duplicates, ≤ 500 rules. Leak guards for 直连 rules: no CIDR broader
    than /8 (v4) or /16 (v6), nothing overlapping fake-IP / TUN ranges or any public DNS
    provider range (`PUBLIC_DNS_NETS`: Cloudflare incl. its DoH addresses inside 104.16.0.0/12,
    Google, Quad9, OpenDNS, AdGuard, DNS.SB, NextDNS, …, AliDNS, DNSPod, 114, Baidu), no suffix /
    domain / keyword matching public DoH hosts, no generic one-label suffixes (com, net, …),
    keywords ≥ 3 chars, no processes that resolve for others (svchost.exe, dnscrypt-proxy.exe,
    cloudflared.exe, …); rules naming ofVPN's own processes (sing-box.exe, ofvpn*.exe) are
    refused. The UI keeps the same lists (a Rust test checks they match). Node servers and internal DNS servers are dialed by
    sing-box itself and never pass route rules; app DNS is hijacked before any user rule.
  * `killswitch::audit_routes` re-checks every config in the service: no catch-all / inverted /
    logical direct rule, the same CIDR / DoH / keyword / process guards; `audit_dns` allows the
    direct resolver only for names with an identical direct route rule (DNS rules and route
    `resolve` actions), never as the `direct` outbound's resolver.
* Rule sets are **local binary .srs**, bundled with the app; no runtime download. Source:
  `SagerNet/sing-geosite` and `SagerNet/sing-geoip`, branch `rule-set`, pinned commits + sha256 in
  `scripts/assets.lock`. Updating = bump commit + hash in the lock file and rebuild.
* experimental: `clash_api` (see security §1), `cache_file` with `store_fakeip`.

## Kill switch (`killswitch`)

* Layer 1 (implemented, verified by `killswitch::audit`): TUN strict_route, no direct in groups,
  final never direct, no insecure (skip-verify or plaintext VLESS) outbound in `auto`, DNS only
  through the tunnel (see DNS above).
* Layer 2 (implemented in `ofvpn-service`: `fwplan` rule set + `wfp` backend, **needs Windows
  testing**): when sing-box exits unexpectedly the TUN routes disappear. The service restarts it
  with backoff, and from a successful Start until Stop it keeps WFP filters armed:
  * permit loopback, the pinned `sing-box.exe` (WFP app id), local addresses inside the TUN
    subnets from the config (stable across core restarts, unlike the adapter LUID), DHCP
    (v4 68→67, v6 546→547) and IPv6 link-local/NDP; LAN ranges only when the config routes
    `ip_is_private` direct (same LAN policy as while the core runs), but remote ports 53 / 5353 /
    5355 (DNS, mDNS, LLMNR) are blocked by a higher-weight rule — only loopback, `sing-box.exe`
    and the tunnel rank above it — so plain DNS to the router never leaks while the core is down;
  * block everything else, outbound and inbound (ALE connect + recv-accept, v4 + v6), with a hard
    block in our own sublayer (weight 0xFFFF);
  * armed before the core is spawned; kept through crashes, restarts and an exhausted restart
    budget; a new config is checked (`sing-box check`) before the running core is touched, then
    filters are swapped atomically and only the core is replaced (`stop_core`; `stop` = user
    disconnect / service stop is the only path that disarms); if the new core fails to start
    while the user was connected, the filters stay armed (UI: down);
  * dynamic WFP session: if the service process itself dies, Windows removes the filters.
    Mitigation: SCM recovery restarts the service (1 s, 1 s, 5 s; also on non-crash failures),
    the armed plan is persisted as `core-data\protect.json` (removed only by an orderly Stop) and
    the restarted service re-arms it first thing, then restarts the core from the last config.
    The window is the service restart time (~1 s). While connected the UI polls the service
    every 5 s and shows 「断网保护已失效」 when it is unreachable or reports the filters unarmed;
  * fail closed: if the filters cannot be installed, Start fails and the core is not started.
  It is always on (no separate setting yet).

## Traffic takeover and DNS policy (P0-2, `traffic`, client `sysproxy`)

* Settings `traffic = { mode: tun | proxy | both, proxyPort }` (default **tun**, port 17890,
  ≥ 1024) and `dns = { remote, cn, fakeip, hijack }` (preset ids only; defaults cloudflare /
  alidns / on / on). Invalid sections on disk fall back to these defaults; `set_settings`
  refuses anything else. Changing either while connected reapplies the config.
* Generator: `tun` → TUN inbound as before; `proxy` / `both` → a `mixed` inbound on
  `127.0.0.1:<port>` (HTTP + SOCKS). `killswitch::audit_inbounds` (also run by the service)
  allows only `tun` + at most one `mixed`, ≤ 1 TUN which keeps `auto_route` + `strict_route`, an
  explicit loopback IP literal as `listen` (127.0.0.0/8 or ::1; not `0.0.0.0`, `::`, a LAN
  address, a host name or a missing key), a valid port, and never `set_system_proxy` (the
  SYSTEM core must not touch per-user settings). Verified with sing-box 1.14.4: the proxy-only
  sample listens on 127.0.0.1:17890 only.
* System proxy (client, per user, WinINet per-connection options of the default/LAN
  connection): set to `127.0.0.1:<port>` only after the clash API answers; auto-detect (WPAD) and
  PAC are switched off (both take precedence over a manual proxy); bypass = localhost, 127.*,
  10.*, 172.16–31.*, 192.168.*, 169.254.*, [::1], *.local, <local> (LAN is direct in the core
  too). The previous settings are written to `%APPDATA%\ofVPN\sysproxy-backup.json` **before**
  the change and never overwritten while it exists. Restored on explicit disconnect / quit, when
  switching to TUN only, and at the next start if a crash left it set (unless the service still
  runs a wanted core); restore only writes back while the current settings are still ours, so
  another program's proxy is left alone. A failure to set it fails the connect
  (SYSPROXY_FAILED). The port is checked free before connecting (PROXY_PORT_IN_USE) unless our
  running core holds it. Drift guard: while connected the 5 s probe compares the settings; a
  change shows a toast and a 「系统代理被其他程序改掉了 · 恢复」 banner (`restore_system_proxy`).
* Local proxy guard (review round 3, item 2): the mixed port has no password; instead the
  service arms WFP filters (ALE connect, v4 127.0.0.0/8 + v6 ::1, remote port = proxy port) in
  every mode with a mixed inbound, BEFORE the core listens: permit when `ALE_USER_ID` matches the
  owner SID from the install (SD `O:SYG:SYD:(A;;CC;;;<owner>)(A;;CC;;;AC)(A;;CC;;;S-1-15-2-2)
  (A;;CC;;;RC)` — the last three only satisfy the second access check of AppContainer / LPAC /
  restricted tokens of the same user), weight 16; block everyone else, weight 15 (above the
  kill switch's loopback permit, 14). No owner SID or filters cannot be added → Start fails
  (fail closed). The core runs in a kill-on-close job object, so it can never outlive the
  service's dynamic WFP session (an orphaned core would leave the port unguarded).
  Trade-offs: (a) random user/password on the mixed inbound was rejected for system-proxy mode:
  WinINet has no field for proxy credentials, so every browser / app would show a 407 login
  prompt (Chrome/Edge per session), WinHTTP services would just fail, and the password would
  have to be shown to the user anyway; (b) per-process (app id) limits would break every
  proxy-aware app. The user-SID guard is transparent to WinINet and keeps other Windows
  accounts / RDP sessions / services (incl. SYSTEM) off the port; it does NOT separate processes
  of the same user (any program of the owner can use the proxy, as with any local proxy).
* WFP kill switch in proxy-only mode: **not armed** (the service arms the kill switch only for
  configs with a TUN inbound and, when switching TUN → proxy-only, swaps it for the guard only
  after the new core runs; the persisted marker is removed). Reason: apps that ignore the system proxy (and all UDP) never enter the core, so a
  kill switch that blocks them only while the core restarts would protect nothing and suggest
  protection that does not exist. Proxy-aware apps still fail closed: the system proxy keeps
  pointing at the dead loopback port until the user disconnects. `protection_lost` is not
  reported for proxy-only. The UI says all this before the mode can be chosen (confirm dialog)
  and while it is in use (red note in settings, banner on home / tray).
* DNS: `remote` ∈ Cloudflare 1.1.1.1 / Google 8.8.8.8 / Quad9 9.9.9.9 (DoH by IP, via `proxy`);
  `cn` ∈ AliDNS 223.5.5.5 / DNSPod 1.12.12.12 (DoH by IP, direct, only for geosite-cn and user
  direct domain rules — see P0-1). `fakeip` off → A/AAAA answered by `dns-remote` through the
  tunnel (no fakeip server emitted). `hijack` off → route rule 2 is `{protocol: dns, outbound:
  proxy}`: DNS packets travel through the tunnel as ordinary traffic, never direct.
  `audit_dns_routing` requires `sniff` first and the DNS rule (hijack-dns or a tunnel outbound)
  before any rule that can send traffic direct; `audit_dns` keeps the resolver invariants. The
  generator refuses servers outside the presets; every preset × fakeip × hijack × mode
  combination passes the audit (integration test). In proxy-only mode apps that ignore the
  proxy resolve on their own; the UI says so.
* 安装/修复核心服务 (Settings → 核心服务): UAC-elevated `ofvpn-service.exe install --user-sid`,
  now idempotent — creates the service or repairs an existing one (binary path, auto start,
  LocalSystem, recovery actions, owner SID) and starts it if it is not running (a running
  service, and so a connection, is not interrupted). Errors: UAC declined (ERROR_CANCELLED →
  SERVICE_INSTALL_DENIED, "nothing was changed"), installer missing / could not start / exit code
  / timeout (SERVICE_INSTALL_FAILED), each a red toast.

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

## UI (`ui/`, Tauri v2)

* Prototype v5 (UI设计) kept 1:1 visually; data comes from `ofvpn-client::Ctl` through Tauri
  commands (`src-tauri/build.rs` COMMANDS) and events `state` / `toast` / `traffic` / `visibility`.
* `ui/src/backend/`: `tauri.ts` (production) and `mock.ts` (fake fixtures + demo hooks). Vite
  aliases `@backend` by `VITE_BACKEND`; production `dist` contains no mock data, no DemoPanel and
  no `window.__app` (checked by grep). Mock builds go to `dist-mock` (screenshots, design review).
* Windows: `main` (undecorated, Mica on Windows 11 with a solid fallback on Windows 10, close →
  hide to tray, 32 px drag region + 46×32 caption buttons, Snap Layouts overlay on maximize) and
  `tray` (transparent card near the tray icon, hides on blur; quick switch = fastest usable own
  node per group). `--tray` starts hidden in the tray. See **Windows 11 适配**.
* One WebGL Orb (home header) paused when the window is hidden (`visibility` event and
  `document.hidden`); `prefers-reduced-motion` → static snapshot.
* Capabilities: `main` = event listen/unlisten, window minimize/toggle-maximize/start-dragging and
  the app commands; `tray` = event listen + get_state/select_node/connect/disconnect/open_main/
  hide_window. No shell/fs/http/clipboard plugins. CSP (tauri.conf.json and index.html):
  `default-src 'self'`, `connect-src ipc: http://ipc.localhost`, no unsafe-eval, no remote origins.
  `dist` contains no fetched URLs (only XML namespaces and library error-message strings).
* The speed test of CF IPs runs in the app process; a route rule `{process_path: [ofvpn.exe],
  ip_cidr: CF ranges, port: 443} → direct` lets it bypass TUN (nothing else may use `direct`).


## Windows 11 适配

The UI keeps ofVPN's existing layout, warm palette and brand, but the window chrome and
controls follow Windows 11 / Fluent so the app no longer feels like a foreign (mac/iOS-like)
surface on the desktop. This is the default **Windows 11** style; the previous v5 look is still available as **经典（v5）** — see **界面风格**.

* **Backdrop.** On Windows 11 (NT build ≥ 22000) the main window is transparent and uses
  Tauri's window effects (`Effect::Mica` / `MicaDark` / `MicaLight`, which call
  `window_vibrancy::apply_mica`). The page background is a semi-transparent tint of the
  existing dark/light tokens so Mica shows through. Theme follows the user's setting
  (`system` / `light` / `dark`) via `window.set_theme`. On Windows 10 the same window stays
  visually **solid** (`backdrop: "solid"`); we do not fall back to Acrylic/Blur. Corner
  preference is `DWMWCP_ROUND` (8 px). The tray card stays a compact flyout (not Mica).
* **Title bar.** Custom caption buttons on the right, **46×32** logical pixels, close hover
  `#C42B1C`. A `data-tauri-drag-region` spans the top 32 px minus the buttons and the sidebar.
  No macOS traffic lights. The restore glyph is shown when the window is maximized.
* **Snap Layouts.** Frameless WebView2 windows do not receive `WM_NCHITTEST` for HTML
  buttons (the Chromium child HWND eats the hit-test), so a 46×32 transparent native child
  HWND is placed over the maximize button and always returns `HTMAXBUTTON`. Hover is
  forwarded as the `snap-hover` event; a click still toggles maximize. The overlay is
  repositioned on resize and DPI change. **This has not been verified on a real Windows 11
  machine** (see testing list). If the OS flyout does not appear, the overlay is the first
  thing to re-check. There is no supported CSS/Tauri API that can produce `HTMAXBUTTON`.
* **Typography.** Font stack `"Segoe UI Variable", "Segoe UI", "Microsoft YaHei UI", system-ui`
  (no CDN / no bundled web fonts). Type ramp: caption 12 / body 14 / subtitle 20 / title 28.
* **Radius and depth.** Controls 4 px, cards and the window 8 px. Shadows are the short
  Fluent pair (2 px + 8 px), not heavy drop shadows. Liquid-glass distortion and map/sidebar
  glows are reduced; the sidebar selection is a flat 4 px fill like NavigationView, not a
  glass pill. Status semantics stay green (`--ok`) / red (`--bad`).
* **Accent.** The backend reads the Windows accent from the registry
  (`HKCU\...\Explorer\Accent\AccentPalette` indices 3 and 5, falling back to DWM
  `AccentColor` ABGR, then `#0067C0` / `#4CC2FF`). `get_chrome` exposes `{ backdrop,
  accentLight, accentDark }`; the UI sets `--accent-light` / `--accent-dark` and `--accent`
  follows the theme. Registry / `WM_SETTINGCHANGE` / `WM_DWMCOLORIZATIONCOLORCHANGED` refresh
  the values. Mock builds use the same defaults and simulate Mica against the desk background.
  The real Windows device subscription token is still used only on Simon's machine (see below).
* **Controls.** Fluent toggles (accent track when on), 4 px buttons, inputs with a 2 px
  accent underline on focus, 2 px `:focus-visible` rings, overlay scrollbars, Fluent
  tooltips, and a native-looking right-click menu. The browser context menu and text
  selection are disabled on chrome (nav, bars, labels); inputs, `[data-selectable]` and
  `[data-copy]` stay selectable / offer 复制.
* **Accessibility.** `prefers-reduced-motion` disables decorative animation. `forced-colors`
  (Windows high contrast) maps tokens to system keywords and drops backdrop-filter and
  shadows. Caption buttons and the snap overlay use logical CSS pixels × `scale_factor`
  (DPI-safe).


## 界面风格（经典 v5 / Windows 11）

Until Simon confirms a style on a real Windows machine, both looks are kept and can be
switched live:

* **Setting.** 设置 → 外观 → 界面风格, options「经典（v5）」and「Windows 11」. Default is
  **Windows 11**. Stored as `settings.uiStyle` (`"win11"` | `"classic"`, camelCase). A
  missing or unknown value loads as `win11`. Changing the setting applies immediately:
  the store sets `html.dataset.style` (and keeps `theme-*` on the root), CSS token sets
  swap typography / radius / shadow / scrollbars / accent-underline / primary button,
  and the native chrome is updated without a process restart.
* **Classic (v5), as of `b4b1285`.** Heavier glass (higher displace / saturation), glass
  nav pill, 12 px window corners and 16 px status capsule, v5 font stack and slightly
  smaller type (page title 15 / tiles 19), SquishSwitch (52×28 connect, 38×22 compact),
  44×32 caption buttons without a Snap Layouts overlay, solid window background (no
  Mica). Browser text selection and the default context menu are left alone, as in v5.
* **Windows 11, as of `5ad8598`.** The Fluent treatment described in **Windows 11 适配**:
  Mica on Windows 11, 46×32 caption buttons and Snap Layouts overlay, Segoe ramp,
  4/8 px radii, Fluent switches, overlay scrollbars, accent underline, no chrome
  text-selection, custom context menu.
* **Window chrome.** `apply_for_theme` / `install` take both theme and style.
  Win11 style on Windows 11 applies a transparent webview + `Effect::Mica` (or
  MicaLight / MicaDark). Classic (and Windows 10) calls `set_effects(None)` and sets an
  opaque webview color (`#16171C` / `#F5F2E8`) so the desktop does not show through.
  The snap overlay HWND is shown only in Win11 style (`ShowWindow` SW_SHOW / SW_HIDE).
  `get_chrome` reports `backdrop: "solid"` when the style is classic, even on Windows 11.
  Light / dark / system keep working in both styles.
* **Restart hint.** Applying or clearing Mica is attempted live via `set_effects`. If a
  particular WebView2 build does not update the backdrop until the window is reopened,
  the 界面风格 row shows a short hint: 「切换后立即生效。若窗口背景材质看起来不对，关掉窗口再打开一次即可。」
* **Mock.** `?style=classic` or `?style=win11` (default `win11`), same pattern as
  `?theme=`. `getChrome` / the `chrome` event follow the current style so Mica tint is
  not used in classic screenshots.

## Real subscription token (security advisor, mandatory)

* The real Windows device subscription link/token is entered **only in the client on Simon's own
  Windows machine** (stored there in Credential Manager). It must never be put in this repo, in
  CI secrets/variables, or in any cloud build environment.
* Cloud/CI builds only produce installers and run tests with fake fixtures; they never connect to
  real nodes or the real subscription service.
* When verifying a token on the server, don't leave the full link in shell history or logs.

## Service / IPC hardening

* Named pipe `\\.\pipe\ofvpn`, DACL `D:P(A;;GA;;;SY)(A;;GRGW;;;<installing user SID>)`; the SID is
  validated (`S-1-5-21-…` digits only) and stored in the service's admin-only registry key.
* Requests: Ping / Start{config} / Stop / Status. Start re-validates the config (allowed outbound
  types, loopback clash_api, rule-set paths inside the install dir, audit) **before** stopping the
  running core, so a bad config never leaves the user unprotected. Exe sha256 is checked before
  every launch (hash compiled in from `scripts/assets.lock`).
* **Install location and file protection** (security review round 3, item 1 — the service runs as
  LocalSystem, so a user-writable service exe / sing-box / rule set = local privilege escalation):
  * Installer: NSIS only, `installMode: perMachine` → `%ProgramFiles%\ofVPN` (elevated). The MSI
    target was dropped: it has no hooks for the migration / ACL / service steps below.
  * **No custom install directory** (product decision): the installer uses a copy of Tauri's NSIS
    template (`src-tauri/windows/installer.nsi`, from tauri-cli 2.12.4, `nsis > template`) with
    three marked "ofVPN PATCH" changes — re-apply them on every Tauri upgrade:
    1. no directory page; `$INSTDIR` is always `$PROGRAMFILES64\ofVPN` (64-bit Windows only);
    2. `/D=<dir>` is refused (message, exit code 2) and the previous location from the registry
       is not restored — only remembered for the notice below;
    3. a previous install whose uninstall entry / location is not exactly that Program Files path
       is migrated, not uninstalled: the reinstall page is skipped, so its uninstaller is never
       run, and nothing else from its folder (exe, DLL) is run or deleted by the elevated
       installer either (the folder may be user-writable). The new copy overwrites its uninstall
       entry, product key and shortcuts; `migrate` re-points the service; POSTINSTALL tells the
       user the old folder is unused and can be deleted by hand (not when silent). An install
       already at the Program Files path is upgraded the normal way (its uninstaller lives in the
       admin-only, hardened directory).
  * `ofvpn-service install` (UI, via UAC) and `migrate` (installer POSTINSTALL hook,
    `src-tauri/windows/hooks.nsh`) refuse unless their own exe is under Program Files (read from
    HKLM `ProgramFilesDir`, not from the environment; exit code 3 →
    `SERVICE_LOCATION_UNSAFE`). The service is always (re)pointed at that Program Files exe —
    never at the copy that happens to run — so the service path cannot drift; `migrate` re-points
    a service an older per-user install registered under `%LOCALAPPDATA%`, keeping its owner SID.
  * Old per-user installs (round 4): their `ofvpn-service.exe` has no Program Files check, so its
    "repair" could point the service back to a user-writable dir. After re-pointing, `migrate`
    deletes `ofvpn-service.exe` from the previously registered path and from every
    `<ProfilesDirectory>\*\AppData\Local\ofVPN\`. Decided and deleted on one handle (round 5):
    opened with `FILE_FLAG_OPEN_REPARSE_POINT`, sharing read only; must be a plain file (no
    directory / reparse point), final path == path as written (no link / junction / short name),
    inside a user profile, not under Program Files; deleted with `FileDispositionInfo` on that
    handle. The installer never runs anything from a user-writable folder (that would run
    user-controlled code as administrator): POSTINSTALL only tells the user to uninstall the old
    per-user copy themselves in 「设置 → 应用」 (no prompt when silent).
  * Both reset the install dir tree (except `core-data`) to owner Administrators + protected DACL
    `D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)`, reset the whole `core-data`
    tree to `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` (`TreeSetNamedSecurityInfoW`, reset children),
    and then verify (exit code 4 → `SERVICE_DIR_UNSAFE`).
  * Verification (`ofvpn_service::acl`, also before every core Start) walks the WHOLE install tree
    (service exe, sing-box, rules, the app exe, DLLs, resources, uninstaller …; links / junctions
    anywhere → refused): owner SYSTEM / Administrators / TrustedInstaller, and no other SID holds
    write / append / delete / delete-child / WRITE_DAC / WRITE_OWNER / GENERIC_WRITE / GENERIC_ALL
    (inherit-only ACEs ignored, NULL DACL fails). `core-data` and everything in it (node config with
    credentials, core cache): owner SYSTEM / Administrators, and no other SID with ANY access —
    reading included, inherit-only ACEs included (not even TrustedInstaller); the reset writes
    exactly `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`. Nothing outside the service reads it: the client
    gets status / errors over the pipe only, sing-box runs as the service's child (LocalSystem). Every parent dir: trusted
    owner and no other SID with delete / delete-child / WRITE_DAC / WRITE_OWNER / GENERIC_ALL. A
    failing Start returns `install dir not protected: …` → `SERVICE_DIR_UNSAFE`.
  * No check-then-use race: Start opens `sing-box.exe` and every referenced rule set with share mode
    FILE_SHARE_READ (no writer, no rename/delete), hashes them **through that handle** (rule sets
    are pinned too: `assets.lock` → `OFVPN_RULE_SHA256`; unlisted or changed `.srs` is refused),
    and holds the handles through `version`, `check`, `run` and the life of the core (restarts
    re-hash the held handle). They are released when the core is stopped.
  * The core is created `CREATE_SUSPENDED`, assigned to a job object with
    `KILL_ON_JOB_CLOSE` (it dies with the service process, also on a crash, so it can never run
    outside the service's dynamic WFP session), and only then resumed; on any failure the
    still-suspended process is killed. The pinned handles are held throughout.
* **Owner changes** (repair by another Windows user): `install` writes the new owner SID and, if
  the service is running, sends user control 129. The service re-reads the owner and, because a
  named pipe's DACL belongs to the pipe name and is fixed by its first instance, replaces the
  whole pipe (`pipe::serve_pipe`, `conns`): every open connection is cut (cut flag checked
  before each read / write + `CancelSynchronousIo` on its serving thread, which then closes its
  handles), it waits until no instance is left, then creates a new FIRST instance with the new
  DACL (retried, never joined with the old one, while an old instance is still open). Old owner:
  disconnected and refused; new owner: can connect. An armed local proxy guard is re-bound to
  the new owner (`Supervisor::set_owner`: same port, one atomic filter replacement, kill switch
  and core untouched). No restart, so no gap in the kill switch. If an older service does not
  understand the control, it is restarted only
  when idle (no `protect.json`, no `sing-box.exe` process); otherwise `install` exits 5 →
  `SERVICE_OWNER_BUSY` (「请先在那个账户里断开…」).
* **Installer and the running core** (`hooks.nsh`): before files are replaced or removed
  (install, upgrade, uninstall) the hooks refuse to continue while ofVPN is connected or the kill
  switch is armed (`core-data\protect.json`, or `sing-box.exe` cannot be opened for writing):
  the user disconnects first and retries, or cancels (upgrade: nothing changed; silent upgrade:
  cancelled; uninstall: may ignore, silent uninstall proceeds). Then `sc stop ofVPNCore` and poll
  every 0.5 s for up to 30 s until the service is STOPPED, no `ofvpn-service.exe` process is left
  and `ofvpn-service.exe`, `sing-box.exe` and the rule sets can be opened for writing; on timeout
  a retry / cancel prompt.
  * **Uninstall removes the kill switch — by design.** A silent uninstall while connected, or
    「忽略」 in the interactive prompt, stops the service and its WFP filters go with it: from then
    on traffic goes out directly, unprotected. Uninstalling means removing ofVPN, so no
    protection is kept behind; the interactive prompt says so explicitly. Upgrades never do this
    (they require disconnecting first).
* Config dir `%ProgramData%\ofVPN` with protected DACL SYSTEM + Administrators.
* The UI shows `0.1.0 · 内核 1.14.4 ● 服务正常` / red `服务未运行` from a pipe Ping at start and every
  30 s (`Ctl::probe_service`).
* "Down" state keeps the core running (traffic blocked, no direct fallback) until a node recovers
  or the user disconnects.

## Needs real Windows / WebView2 testing

1. Service install via UAC (`ofvpn-service.exe install --user-sid`), start/stop, upgrade, uninstall
   (connected → disconnect prompt; stop polling / timeout prompt; old per-user copy cleanup), repair
   by a second Windows user (control 129, no restart: the old user's open pipe connections are
   cut and it is refused afterwards, the new user can connect), suspended core + job object;
   old per-user copy: installer only shows a notice (never runs its uninstaller), migrate deletes
   its `ofvpn-service.exe` via one handle; core-data readable by SYSTEM / Administrators only;
   per-machine NSIS install + `migrate` hook (ACL reset, re-pointing an old per-user service), the
   ACL check refusing a loosened install dir, and the pinned sing-box / .srs handles (replacing
   them while connected must fail with a sharing violation).
2. Pipe ACL: another local user / non-elevated other session must be denied.
3. TUN with sing-box 1.14.4: strict_route, DNS hijack, IPv6, sleep/resume, Wi-Fi switch; kill
   switch when sing-box crashes (layer 2 / WFP: kill sing-box.exe → blocked; Disconnect → restored).
4. Hysteria2 against the real server with `?fmt=ofvpn` + `pinPubSha256` (the server side is
   deployed; the client was tested only with fake certs on Linux).
5. Credential Manager + DPAPI stores (read/write/delete, roaming profiles), clipboard read on
   focus, clipboard clear after 30 s, ExcludeClipboardContentFromMonitorProcessing.
6. Tray: icon click positioning on multi-monitor / taskbar top/left / 125–200 % DPI; blur-hide;
   `--tray` autostart (registry Run key).
7. WebView2: transparent tray window, Mica on the main window (Win11) vs solid (Win10), system
   accent (light/dark and live change), 8 px rounded corners, backdrop-filter/SVG glass
   rendering, WebGL Orb pause on hide/minimize, reduced motion, forced-colors / high contrast,
   light/dark following the system theme.
8. Caption buttons and Snap Layouts: 46×32 hit targets at 100/125/150/200 % DPI, multi-monitor;
   hovering maximize shows the OS snap flyout; click still maximizes/restores; close hover is
   `#C42B1C`; dragging the 32 px caption (except the buttons) moves the window.
9. CF speed test bypass rule (process_path match of the installed exe path), real upload to the
   subscription server only with 同步到订阅 on + upload key.
10. `npx tauri build` → nsis (perMachine, custom template + hooks), WebView2 bootstrapper, code
    signing; no directory page; `/D=` refused; migration from an install outside Program Files
    runs nothing from the old folder (Process Monitor).
11. P0-2 takeover modes: 仅系统代理 — WinINet settings set / restored (Edge, Chrome, a WinHTTP
    app), WPAD/PAC switched off and given back, bypass list, drift banner when another proxy
    tool changes the settings, crash → restored at next start; port in use; 两者都开; switching
    modes while connected (WFP disarmed only after the proxy-only core runs).
12. `netstat -ano | findstr 17890` shows only 127.0.0.1; another LAN host cannot connect; another
    local account / RDP session (and `PsExec -s` as SYSTEM) cannot use 127.0.0.1:17890, the
    owner's browsers (Edge, Chrome incl. its sandboxed network service) and an elevated process
    of the owner can; `netsh wfp show filters` lists the two guard filters per family.
13. DNS presets (Quad9 / DNSPod), fake IP off, hijack off (DNS packets through the tunnel, no
    plain DNS to the router in a capture).
14. 安装/修复核心服务: fresh install, repair of a stopped / misconfigured service, UAC 「否」 →
    SERVICE_INSTALL_DENIED message, repair while connected (no disconnect).

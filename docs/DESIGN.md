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

### Versioning and logging

* **One version.** `[workspace.package] version` in `Cargo.toml` is the single source of truth.
  `scripts/version.sh` reads it (`show`), verifies that `src-tauri/tauri.conf.json`,
  `ui/package.json` and `ui/package-lock.json` agree (`check`, run by CI as the first step), and
  writes a new version everywhere plus a `CHANGELOG.md` heading (`set x.y.z`). This matters because
  the three values are consumed by different things — the UI shows `CARGO_PKG_VERSION`, the
  installer/NSIS upgrade logic reads `tauri.conf.json` — and they had already drifted
  (`ui/package.json` was still `0.0.0` while everything else said `0.1.0`).
* **Service log.** `crates/ofvpn-service/src/logging.rs` installs a `log::Log` implementation
  writing `core-data\service.log` (that directory is SYSTEM + Administrators only), rotating to
  `service.log.1` at 4 MiB. Level comes from `OFVPN_LOG` (`off|error|warn|info|debug|trace`,
  default `info`). Before this **no logger was ever installed**, so every `log::warn!` /
  `log::error!` in the service (pipe owner changes, firewall failures, refused core starts) was
  discarded and a machine that lost connectivity had no trace to look at.
* **The core's own output goes there too.** sing-box is spawned with `stdout` discarded and its
  `stderr` consumed by a thread that previously kept only a 4 KiB window to detect a Hysteria2
  pin mismatch — so a rejected config, a dead node or a TLS failure vanished with the process. It
  now forwards every complete line to the log (`ofvpn_service::core`) and keeps the window for the
  pin check. (The window's trim moves to a char boundary: the byte count could split a multi-byte
  character and panic the thread, which would have killed the pin detection as well.)
* **Log viewer (日志 page).** The client is unprivileged and cannot open `core-data\service.log`,
  so `Request::Logs { lines }` → `Response::Logs { lines, path, truncated }` hands over the tail
  (`logging::tail`: reads ≤512 KiB from the end, drops the first line of a partial read, clamps to
  2000 lines). The page polls every 3 s while open (自动刷新 off = frozen for reading), colours
  `WARN`/`ERROR`, filters by substring and follows the tail only while the user is already at the
  bottom. Works whether or not the tunnel is up — the interesting part is usually why it is down.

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

* Formats (final): **share-link lists** (Shadowrocket base64 std/URL-safe, padded or not, or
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
* **Fetches never follow redirects.** The agent is built with `.redirects(0)` and https is
  enforced (see above). This is deliberate, not a missing option: a subscription URL is a
  credential, and silently following a 302 would hand that request to whatever the first hop
  names — an open-redirect/SSRF surface for zero benefit. Airports that redirect to a CDN fail
  with an explicit fetch error instead; the user can paste the final URL. The same policy applies
  to the upload call above.
* **Editing a source replaces its content in place** (`set_source` with `url` / `body`). The id
  stays, so the switches (enabled / 参与自动选择 / 允许不安全) and every 配置方案 that references it
  keep working — that is the whole point, re-adding would have produced a new id. The new content
  is fetched and parsed *before* anything is written: a typo'd link leaves the working subscription
  untouched, and only a parse with at least one usable node is committed. The dialog never shows the
  current URL/body (it is a secret), so the only operation is a full replacement. `url` is accepted
  only for `origin == "url"` sources and `body` only for `origin == "inline"`.
* **IPv6 is only put in the tunnel when the host can route it.** With 使用 IPv6 on and the CN split
  enabled, mainland IPv6 destinations are routed `direct` out the physical NIC; on a machine with no
  IPv6 route (no global address, no `::/0`) every such dial fails with WSAENETUNREACH — browsers fall
  back to IPv4 but the log fills with errors and some clients stall. `build_config` therefore probes
  once per connect (`platform::has_global_ipv6`, a UDP `connect` that only performs a route lookup and
  sends nothing) and, when there is no route, generates the IPv4-only variant (no v6 address on the
  TUN, AAAA answered empty, `ip_version 6` rejected) and tells the user once. The setting is left
  untouched, so a network that gains IPv6 later picks it up on the next connect. The probe is
  injectable (`Ctl::set_ipv6_probe`) so tests get a deterministic answer.
* **取消测速**: `SpeedtestOptions.cancel` is an `AtomicBool` checked by every worker before it
  connects, so a cancelled test stops within one connect timeout instead of running the full
  200-sample sweep; `Ctl::test_inner` also checks it between stages and between the TCP latency
  chunks, and the partial result is discarded (nothing is written to settings).
* Unsupported/malformed entries are skipped with a warning that never contains the raw link.

### Sources and third-party policy (`ofvpn-client::settings::SourceMeta`)

* Every source carries an explicit type (`kind: "self" | "third"`, chosen at import; the legacy
  `own` id migrates to self). Self sources sort first, default to `auto`, and may reveal their
  URL; third-party stay masked and manual unless 参与自动选择 is enabled per source.
  There is no single "own" source any more: several self VPS sources are normal.
* Insecure nodes (`insecure` / `allowInsecure` / `skip-cert-verify`, and plaintext VLESS without
  TLS/Reality) are flagged red and skipped; per source 允许不校验证书的节点 (default off, red risk
  text) makes them selectable manually, but they are **never** in `auto`
  (`killswitch::audit` enforces it). Self-hosted nodes are never insecure.
* CF optimized IPs are **shape-based**, not source-based: any line whose server is a domain and
  whose shape is VLESS + TLS + WS/gRPC gets local `-优选N` copies (the subscription itself is
  never modified). Copies inherit their source, so a third-party copy joins `auto` only when that
  source opted in. Write-back is a separate, explicit target: the user types an HTTPS base URL
  (`{base}/upload`, HMAC-signed with the upload key); nothing is derived from a subscription URL.
  ISP exit still applies to self-hosted nodes only, and with it on third-party nodes are not
  generated at all.
* Secrets: each source's URL lives in the secret store (`source.<id>.url`), the cached body in the
  DPAPI cache (`source.<id>.body`); settings.json has metadata only. UI shows masked URLs; our
  own token can be revealed (DecryptedText); third-party URLs can only be copied (clipboard is
  cleared 30 s later, copy marked ExcludeClipboardContentFromMonitorProcessing), never shown.
  Self sources (any of them) may reveal; the reveal command refuses non-self sources.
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

## 配置方案 (profiles, `settings.profiles`)

A profile is a named snapshot of *what is in effect*: which subscriptions are enabled, which line
(`selected`), the routing table, the takeover mode and the DNS policy. Two things are deliberate:

* **Sources are referenced, never copied.** `Profile.sources` is a list of ids; the subscription
  itself (URL in the keyring, cached nodes, refresh schedule) stays global. Copying them would mean
  fetching one subscription twice and keeping two keyring entries for the same secret, and deleting
  a source would have to hunt through every profile. A source a profile lists but that has since
  been deleted is simply skipped on apply.
* **"Which profile is current" is derived, not stored.** `Settings::active_profile()` compares each
  profile with the live settings (`matches_profile`). A stored `active_profile` id would go stale on
  the first rule edit or subscription toggle, and the UI would keep claiming 当前方案 while nothing
  of it is left. `AppState.active_profile` is therefore computed per state emission, and the panel
  shows 当前：已修改 when nothing matches.
* **Applying** sets the enabled flags from `Profile.sources`, restores `selected` / `routing` /
  `traffic` / `dns`, saves, and calls `after_sources_changed()` — which restarts the core when
  connected, because the node set itself changed. A saved line that the profile no longer carries
  (it belonged to a disabled subscription) falls back to 自动; when nothing has been fetched yet the
  node list is empty and the saved choice is kept as-is.
* Limits: 20 profiles, names 1–40 characters, both refused with a readable error instead of being
  silently truncated. `reset_config` keeps profiles (user data, not a setting); `clear_local_data`
  deletes them.

## 配置备份 / 恢复 (`backup`, `%APPDATA%\ofVPN\backups\ofvpn-backup-<stamp>.json`)

One JSON file that carries the whole setup — settings, source metadata, saved profiles — so a
reinstall or a second machine does not start from zero. `settings.json` is *not* a backup: it is
per-machine (paths, `last_listen`) and has no secrets in it.

* **Secrets are opt-in** (`export_backup(with_secrets)`). With the box unticked the file contains no
  subscription URL, no upload key, no ISP password, and is safe to keep in a synced folder. Ticked,
  those are written **in clear text**: DPAPI would tie the file to one Windows account on one
  machine, which defeats the point of a backup. A source restored without its link is set
  `enabled = false` with `last_error = "这个备份里没有它的订阅链接…"` so it does not fail on every
  refresh, and the restore report counts it (`ImportReport.missing_urls`).
* **Strict where `Settings::load` is forgiving.** A file on disk that has a broken `traffic` /
  `dns` section keeps whatever still works; a restore the user explicitly picked must not
  half-apply, so `Backup::parse` validates each section and names the bad one ("接管方式无效：…",
  "分流规则无效：第 3 条…"). Unknown/absent fields still default, so a backup from an older build
  restores.
* **Replace, not merge.** A merged setup is a third state that neither file describes. `last_listen`
  and `clipboard_seen` are runtime state and are dropped on both sides; `core_version` is forced to
  the pinned build. After applying, `load_cached()` re-parses whatever bodies did arrive (no
  network) and `after_sources_changed()` restarts the core when connected.
* **Versioned**: `format: "ofvpn-backup"` + `version`, checked before anything else; a file from a
  newer build is refused by name instead of being partially understood. `ExportReport` /
  `ImportReport` carry the counts the UI reports.
* The backend writes the file (there is no file-dialog plugin, by design) and returns the path; the
  UI reads the picked file with the File API and hands the text to `import_backup`. Two exports in
  the same minute get `-1`, `-2` suffixes instead of overwriting each other.

## 深链 `clash://` / `ofvpn://` + single instance (`deeplink`, `src-tauri/src/instance.rs`)

A provider's 「一键订阅」 button opens `clash://install-config?url=…&name=…`. `deeplink::parse`
accepts `clash`, `clash-verge` and `ofvpn`, reads only `url` / `name` / `own` (the action segment is
not interpreted), requires `url` to decode to `http(s)://…` and clamps the name. `+` is not decoded
to a space (tokens contain it); only `%XX` is.

* **Never auto-imports.** The link comes from a web page, so `Ctl::offer_link` only stores it and
  emits `AppState.link_offer` (`host` + masked URL + suggested name + `own`); the UI shows a prompt
  and `accept_link` runs the same `import()` as 添加订阅. The raw link never leaves the controller.
* **Registration**: the NSIS hooks write `HKLM\Software\Classes\{clash,ofvpn}` →
  `"$INSTDIR\ofvpn.exe" "%1"`. HKLM (not HKCU) so a per-user entry from Clash Verge / Clash for
  Windows still wins and installing ofVPN never steals the scheme. Uninstall deletes the key only
  when it still points at this install.
* **Single instance**: only one process may own the service pipe, and the app lives in the tray, so
  a second launch (a link, or another double click) must not start a second controller. A named
  mutex (`Local\ofVPN-ui`) decides; the loser writes `pending-link.json` into the config dir and
  exits, and the running app polls it every 2 s (`spawn_handoff`) to show its window or offer the
  link. The file is written atomically and consumed by delete-then-parse, so a crash cannot replay
  it. `--tray` (autostart) does not forward anything — it exits quietly if we are already up.
* `instance::APP_ID` duplicates the `tauri.conf.json` identifier because the second process has to
  find the directory before Tauri exists; `instance::check_dir` compares it with
  `app_config_dir()` at startup and logs an error if they ever drift.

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
    = DoH 1.1.1.1 detoured via `proxy`. Both resolvers accept a preset id or a custom HTTPS DoH
    URL (`traffic::normalize_doh_url`: https only, no credentials/fragment, host required).
    A custom remote URL is emitted as `server_url` with `domain_resolver = dns-remote-boot`
    (preset 1.1.1.1 DoH, detoured via `proxy`); a custom CN URL resolves its hostname through
    `dns-remote` (inside the tunnel), never through itself. Presets stay IP-based (no bootstrap).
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
* User routing rules (P0-1, `rules`, `settings.routing` = `{ cnDirect, rules[], groups[] }`):
  * kinds: domain, domain suffix, domain keyword, IP/CIDR, process name, process path; actions
    直连 / 走代理 (= the same outbound as final, so it follows the ISP exit) / 拦截; enable flag;
    order = priority (first match wins); edited in 设置 → 分流规则 (add / edit / delete / move).
  * 国内直连 off = global mode: the CN route and DNS rules and the rule-set declarations are
    omitted; final stays proxy / isp-exit; groups never contain `direct` (audit unchanged).
  * Policy groups (0.4.0, `groups[]`): named `{ id, name, type, members[], manualMember }`,
    `type` = `fallback` (selector, client watchdog follows member order) or `auto` (urltest by
    latency). A 走代理 rule may target a group (`group: <id>`); the emitted route outbound is
    `group-<id>`, and DNS treats it like `proxy`. Groups are rule targets only — they are not
    members of the global `proxy` selector. Members that were skipped this round (insecure,
    ISP mode, renamed) drop out at generation; a group left with no available member is dropped
    unless a rule still targets it, which fails the build. Group outbounds are audited
    (`killswitch::audit_groups`): selector/urltest only, tunnel members, explicit default;
    an `auto` group is urltest, so its members must stay secure.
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
  * persistent WFP filters in a non-dynamic session remain active when the service crashes.
    The provider is bound to auto-start service `ofVPNCore`; SCM recovery restarts the service
    (1 s, 1 s, 5 s; also on non-crash failures). Recovery intent is flushed to
    `core-data\protect.json` before filter installation. A new service enumerates its provider
    AND sublayer and atomically replaces the previous filters inside one transaction.
    Explicit Stop clears them; uninstall waits for the service to stop, clears persistent
    policy, and retains recovery binaries if cleanup fails. Boot/BFE restart, standard-user
    access and actual packet blocking still require isolated Windows integration testing.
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
* 允许局域网连接 (`traffic.allowLan`, default **off**): the mixed listener binds `0.0.0.0` instead
  of `127.0.0.1`, so phones / consoles on the same network can use this machine as their proxy.
  It is the only exception to the loopback rule, and it has to be asked for twice: the client
  passes `allow_lan` in `Request::Start`, the generator emits the wildcard address only with
  `GenOptions::allow_lan`, and `killswitch::audit_with(config, allow_lan)` accepts a wildcard
  `mixed` listener only when the flag is set (the service receives the flag in the same message;
  `audit(config)` = `audit_with(config, false)`). A specific LAN address is still refused, and the
  TUN inbound / clash_api stay as they were. `validate_traffic` requires a mode with the listener
  (`both` / `proxy`) — the UI switches to `both` when the user turns it on from TUN. Exposure is
  explicit in the UI (confirm dialog; the row then shows `这台电脑的 IP:端口`), because the port has
  no password: anyone on that network can use the subscription. A restarted service re-validates
  the persisted config by reading the wildcard listen address out of it (`fwplan::lan_proxy_port`),
  so no extra state is stored. **Firewall:** the default Windows Firewall inbound policy would drop
  LAN peers, so the service adds a permit (weight = LAN permit) on the recv-accept layer for the
  proxy port from the LAN ranges only — `fwplan::build(..., lan_proxy)`; the marker persists the
  port (`lanPort`) so a restarted service re-arms it before it reads the config back.
* IPv6 (`traffic.ipv6`, default **on**): off → the TUN gets only `172.19.0.1/30`, the fakeip server
  has no `inet6_range`, DNS answers AAAA with an empty NOERROR (apps fall back to IPv4 at once
  instead of waiting on a broken v6 path) and any remaining IPv6 is rejected by
  `{ip_version: 6, outbound: reject}` — placed after `ip_is_private → direct`, so LAN IPv6 keeps
  working. It never falls back to sending v6 around the tunnel.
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
  service's persistent WFP protection (an orphaned core would leave the port unguarded).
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

### 优选 IP 页面与逐线路实测 (`ctl::cf_rows`, `ctl::measure_cf_lines`)

The page has to answer four questions, so the data model is built per line, not per test:

* **哪个地址** — `AppState.cfIps` (rank, IP, latency, Mbps, delta against the previous test) is the
  ranked list; rank 1 is what every `-优选1` copy uses.
* **哪些线路会用到** — `UiCfLine` is emitted for **every** own line, never filtered away:
  `capable = is_cf_capable() && !server_is_ip()`, `active = capable && sel.is_cf(node)`. A line that
  cannot be re-fronted carries a Chinese `reason` instead of vanishing ("服务端写的是 IP，没有域名可以
  换" / "X 换不了 IP（需要 VLESS + TLS + WS/gRPC）" / "优选已关闭" / "不在指定的线路里").
* **哪条线路需要** — the same row: `active` = 已优选 badge, `capable` = 会/不会多出副本.
* **提升多少** — `CfLineMeas { node, server, base_ms, ip, ip_ms, at }` stored in
  `settings.cf_lines` (a measurement, so it carries its own timestamp and is not part of a profile).

`measure_cf_lines` compares the address the line uses **today** (the `nodepin` pinned IP when there
is one — that is what sing-box actually dials) against rank 1, both as a direct TCP connect to
:443, 2 attempts, 1.5 s timeout, 8 threads per chunk. Same leg on both sides, so the difference is
what 优选 really buys. Ports other than 443 are skipped on purpose: the app's `direct` rule that
keeps the test out of the tunnel only covers :443, so a non-443 measurement would run through the
tunnel and the two numbers would not be comparable. Third-party lines are counted
(`cf_third_party`) rather than optimized — the subscription belongs to someone else.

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
  `#C42B1C`. A `data-tauri-drag-region` spans the top 32 px minus the caption buttons,
  **including the sidebar's top 32 px strip** (Fluent: every non-interactive title-bar space
  drags). No macOS traffic lights. The restore glyph is shown when the window is maximized.
  See **布局边界与间距** for the normative boundary map.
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
  The real Windows device subscription token is still used only on the maintainer's machine (see below).
* **Controls.** Fluent toggles (accent track when on), 4 px buttons, inputs with a 2 px
  accent underline on focus, 2 px `:focus-visible` rings, overlay scrollbars, Fluent
  tooltips, and a native-looking right-click menu. The browser context menu and text
  selection are disabled on chrome (nav, bars, labels); inputs, `[data-selectable]` and
  `[data-copy]` stay selectable / offer 复制.
* **Accessibility.** `prefers-reduced-motion` disables decorative animation. `forced-colors`
  (Windows high contrast) maps tokens to system keywords and drops backdrop-filter and
  shadows. Caption buttons and the snap overlay use logical CSS pixels × `scale_factor`
  (DPI-safe).


## 布局边界与间距（normative，2026-11-17 修订）

修订动机：旧版没有成文的边界规范，侧栏品牌标志侵入标题栏带、主区顶距小于控制按钮条高度
（每页右上操作按钮垫在最小化/关闭下面）、左右/底部边距不在间距阶上、矮窗口侧栏被裁切。
本节以大厂官方规范为准绳重排边界；代码与本文冲突时以本文为准并修代码。

**规范源（官方）**

* Microsoft《Windows app title bar》：标题栏带 32px；窗口图标 16×16、距左边界 16px、带内垂直居中；
  标题距图标 16px；caption 按钮始终完整可见；**标题栏带内所有非交互空白必须可拖拽**。
  <https://learn.microsoft.com/en-us/windows/apps/design/basics/titlebar-design>
* Microsoft《布局的对齐、边距和填充》：**所有尺寸/边距/填充以 4 epx 为增量**；页 gutter
  **窗宽 <640px 用 12 epx，≥640px 用 24 epx**。
  <https://learn.microsoft.com/zh-cn/windows/apps/design/layout/alignment-margin-padding>
* Microsoft《内容布局和间距》：语义间距——按钮之间 8、控件与标题 8、内容区之间/控件与标签 12、
  表面与边缘文本 16。<https://learn.microsoft.com/zh-cn/windows/apps/design/style/spacing>
* Fluent 2 / WinUI：4px 网格、控件高 32、控件圆角 4 / 卡片与窗口圆角 8（与本文 Win11 节一致）。
* Apple HIG《Sidebars》：**不要把关键信息或动作放在侧栏底部**（用户常把窗口底边移出屏幕）；
  侧栏层级 ≤2、标签简短；侧栏图标默认跟随强调色。<https://developer.apple.com/design/human-interface-guidelines/sidebars>

**边界分区（逻辑像素，两种界面风格共用）**

| 区域 | 边界 | 依据 |
|---|---|---|
| 标题栏带 | 顶 0–32；右侧 caption 46×32（经典 44×32）贴边；其余空白（含侧栏顶 32px 条）为拖拽区，不放任何内容/交互 | MS title bar |
| 侧栏 | 宽 200；左右 padding 16；品牌标志在标题栏带下 +12；底部 padding 24；矮窗口出 overlay 滚动，**永不裁切** | MS 4epx/16 边缘文本；Apple 底部警告 |
| 侧栏底部 | 只放非关键信息（版本、mock 标注）。服务/保护状态的关键告警必须同时出现在首页横幅与托盘（已有），底部丢失不致盲 | Apple sidebars |
| 主内容 | gutter 24（窗 ≥640）/12（<640）；顶 40（=32 带+8）；底 24。真实窗口最小 980×640（tauri.conf），故生产恒 24；12 档仅 mock 窄窗可见 | MS alignment-margin-padding |
| 间距阶 | 4 基数；语义档 8/12/16/24/32/40；禁止阶外值（如 28） | MS 4epx + spacing |

**规则**

1. 交互元素不得进入标题栏带（0–32px）；页面右上操作簇顶边 ≥40。
2. 标题栏带内非交互空白一律 `data-tauri-drag-region`。
3. 侧栏与主区底部边距一致（24）；任何窗口尺寸下内容不被窗口边界裁切（overflow 滚动兜底）。
4. 圆角/字体阶/状态色沿用 Win11 节，不在本节重复。
5. **边界间距用显式 px _literal_**（`h-[32px]`、`px-[24px]` 等）：root 字号为 14px（品牌字体阶），
   Tailwind rem 档距实际步长 3.5px，不在 4epx 阶上。组件级 rem 间距的全面迁移记为候选，不在本次范围。

**偏差登记（有意保留，需理由）**

* 暖色品牌 palette 与光球：品牌识别，不跟 Fluent 中性色。
* 侧栏固定 200px、不随窗宽自动隐藏：桌面工具型导航，项数少（6）；Apple 的自动隐藏建议记为候选。
* 侧栏图标用 muted 而非强调色：导航非动作入口；Apple 默认跟随强调色记为候选。
* 侧栏底部仍含服务状态点：关键告警已有首页/托盘双通道兜底（见上表），若真机出现"底边被遮"反馈再迁。
* 经典（v5）玻璃风格：用户可切换的遗留外观，边界分区仍遵守本节。

## 界面风格（经典 v5 / Windows 11）

Until the maintainer confirms a style on a real Windows machine, both looks are kept and can be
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

* The real Windows device subscription link/token is entered **only in the client on the maintainer's own
  Windows machine** (stored there in Credential Manager). It must never be put in this repo, in
  CI secrets/variables, or in any cloud build environment.
* Cloud/CI builds only produce installers and run tests with fake fixtures; they never connect to
  real nodes or the real subscription service.
* When verifying a token on the server, don't leave the full link in shell history or logs.

## Service / IPC hardening

* Named pipe `\\.\pipe\ofvpn`, DACL `D:P(A;;GA;;;SY)(A;;0x00120083;;;<installing user SID>)`; the SID is
  validated — syntactically *and* with `LookupAccountSidW`, which must answer `SidTypeUser`, so
  `S-1-1-0` (Everyone) or `S-1-5-32-545` (Users) cannot be smuggled in through `--user-sid` — and
  stored in the service's admin-only registry key.
* **The client verifies the server before writing a byte** (`ipc::verify_server`). The pipe name is
  machine-wide, so any local user can create `\.\pipe\ofvpn-core` first and receive everything the
  app sends — `Start` carries every node's password and UUID. `GetSecurityInfo` on the connected
  handle must report the pipe's owner as `S-1-5-18` (LocalSystem) or `S-1-5-32-544`
  (BUILTIN\Administrators): neither owner can be produced without `SeRestorePrivilege`. The service
  really does create its pipe owned by Administrators (the token's default owner for object
  creation), which is why both are accepted; opening the server *process* instead does not work,
  because a standard user is denied `PROCESS_QUERY_LIMITED_INFORMATION` on a SYSTEM process. A
  refusal surfaces as "另一个程序占用了 ofVPN 的通信管道" and does **not** trigger a service reinstall
  (`ipc::ERR_UNVERIFIED`).
* **The TUN address is part of the kill-switch contract.** `fwplan` turns the TUN's `address` list
  into `permit` rules for "the tunnel" at `WEIGHT_PERMIT_CORE`, above the catch-all block — so
  `address: ["0.0.0.0/0"]` would have permitted every destination while `protected` still said
  true. `killswitch::audit_inbounds` now requires each address to be a private / unique-local
  interface prefix (/24…/32, /112…/128), and `fwplan::tun_nets` drops broader ones as a second line
  of defence.
* Requests: Ping / Start{config, allow_lan} / Stop / Status. Start re-validates the config (allowed outbound
  types, loopback clash_api, rule-set paths inside the install dir, audit) **before** stopping the
  running core, so a bad config never leaves the user unprotected. Exe sha256 is checked before
  every launch (hash compiled in from `scripts/assets.lock`).
* **Every request has a deadline.** A byte-mode pipe has no timeouts of its own: a service that
  stops reading (or a `sing-box check` that never returns) used to block the calling UI thread
  forever — "点了按钮没反应". `ipc::call` now runs with `DEFAULT_TIMEOUT` (30 s; `PING_TIMEOUT`
  3 s for the polled `Ping`) and arms a watchdog on the calling thread that calls
  `CancelSynchronousIo` at the deadline, so the blocked `ReadFile`/`WriteFile` returns and the
  caller gets a normal error. On Unix (dev) the socket carries read/write timeouts instead.
  Connecting also waits on `WaitNamedPipeW` with the remaining budget (a busy server is reported,
  not waited on).
* **A restarted UI re-attaches to a running core.** The service keeps the tunnel (and the kill
  switch) up when the app crashes or is restarted; the client used to start at `conn = off` and
  show 未连接 over live traffic, and its next 连接 click would have started a second core.
  `Ctl::adopt_running_core` (first thing the scheduler does) asks for `Status`, and if `wanted`
  it connects to the clash_api recorded in `settings.last_listen`, adopts `on`/`down` from
  `protected`, re-applies the system proxy if Windows dropped it, and resumes the monitor /
  traffic / exit-IP threads. The listen port is picked per start (random loopback port; a failed
  start is retried once on a fresh port instead of silently falling back to 9090, which collides
  with Clash/mihomo).
* **Live connections** (`GET /connections` on the clash_api, `ofvpn-core::clash`): the 连接 page
  lists what the core is carrying (host, process, chain, rule, up/down, age) and can close one
  (`DELETE /connections/{id}`) or all. Read-only with respect to the tunnel: closing a row only
  drops that socket. Polled every 2 s only while the page is open and connected. Ports and
  `start` are parsed defensively (sing-box sends ports as strings, timestamps as RFC3339 with
  nanoseconds) so a core upgrade cannot break the page.
* **Install location and file protection** (security review round 3, item 1 — the service runs as
  LocalSystem, so a user-writable service exe / sing-box / rule set = local privilege escalation):
  * Installer: NSIS only, `installMode: perMachine` → `%ProgramFiles%\ofVPN` (elevated). The MSI
    target was dropped: it has no hooks for the migration / ACL / service steps below.
    `release.yml` therefore collects `*-setup.exe` only and requires exactly one of them (it used
    to require an `.msi`, which would fail every run now that the MSI is gone). The bundled file
    names can no longer be checked inside the installer — NSIS compresses its payload — so that
    check stays where it is possible: "Stage bundle resources" verifies every resource is
    non-empty and `sing-box.exe` against the pinned sha256 before bundling, and the collect step
    only adds a size floor.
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
    outside the service's persistent WFP protection), and only then resumed; on any failure the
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
  * **Bounded** (review round 6): the serving side cannot close a handle it does not own, so an
    old client that keeps its pipe handle open keeps the NAME alive and the new first instance
    fails with `ACCESS_DENIED`. That wait is now limited to 120 s with a backoff (100 ms → 5 s)
    instead of retrying for ever with no diagnostic: when it ends the service exits (SCM recovery
    restarts it, and a client that has gone meanwhile lets the retry succeed) — **unless** the
    kill switch / proxy guard is armed, because exiting would drop the WFP filters; then it keeps
    protecting and retries every 30 s, logging the reason once. A Stop/Shutdown is honoured inside
    the wait (100 ms slices).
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
   repair while the old client keeps its pipe handle open (the bounded wait: after 120 s the
   service exits when nothing protects, or keeps protecting and retries every 30 s when the kill
   switch / proxy guard is armed);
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


## Security repair 0.2.1 (2026-11-15)

- The service enforces a positive configuration schema, including nested objects and action
  types. Official core validation does not grant permission to use privileged core features.
- The outbound audit follows selector/urltest members and detours, rejects cycles, aliases of
  direct egress and unsafe automatic members. A manual-only selector may omit urltest.
- The pipe client requests `0x00120083` and identification-only SQOS, never generic write
  (which includes `FILE_CREATE_PIPE_INSTANCE`).
- A client operation gate covers Start, cancellation cleanup and Stop. Backup mutation uses
  a separate data gate, validates before writing and rolls back runtime write failures.
- File-backed secret transactions hold a stable cross-process lock around read/modify/replace.
  Settings replacement is serialized within the single-instance client on Windows.
- Backup rollback is not a crash-atomic transaction spanning Credential Manager, DPAPI,
  settings.json and registry. A process or power failure during restore remains a limitation.

See `docs/REPAIR_2026-11-15.md` for evidence and remaining integration checks.

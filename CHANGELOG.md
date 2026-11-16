# Changelog

All notable changes to ofVPN. The version in `Cargo.toml` (`[workspace.package]`) is the single
source of truth; `scripts/version.sh` keeps `src-tauri/tauri.conf.json`, `ui/package.json` and
`ui/package-lock.json` in sync and `scripts/version.sh check` fails the build when they drift.

## [0.2.5] - 2026-11-16

### Fixed

- **订阅里的 vmess 线路全部被跳过。** vmess 分享链接的标准形式是 `vmess://<base64>#<名字>`，
  解析时把整段（含 `#名字`）当成 base64 解码，于是每一条带名字的 vmess 都报
  `vmess body is not base64` —— 而订阅里的节点**必然**带名字，等于 vmess 在订阅里完全不可用。
  现在先剥掉 `#片段`（以及部分客户端附加的 `?query`）再解码，并优先用片段作为节点名
  （片段为空时回落到 JSON 里的 `ps`）。新增 `vmess_with_a_name_fragment` 覆盖五种形态。

### Changed

- 

## [0.2.4] - 2026-11-16

### Added

- 自己的订阅可以**一键复制**了。之前那张卡片只有「显示」，要复制得手动选中；第三方订阅反倒有
  「复制」。现在两者一致：从 Windows 凭据管理器取出真链接放进剪贴板，30 秒后自动清空，并且
  剪贴板提示不会再把自己刚复制的链接当成"检测到订阅"弹一次。

### Changed

- 

## [0.2.3] - 2026-11-16

### Fixed

- **没有 IPv6 的网络不再刷一屏错误。** 「使用 IPv6」默认开启，而国内分流会把大陆 IPv6 目标直接
  发到物理网卡；如果这台电脑根本没有 IPv6 路由（实测：无全局 IPv6 地址、无 `::/0` 默认路由），
  每一个 AAAA 目标都会以 `connectex: A socket operation was attempted to an unreachable network`
  失败——浏览器靠 Happy Eyeballs 退回 IPv4 看不出来，但日志里是一片 ERROR，部分客户端还会卡一下。
  现在连接前会做一次**路由探测**（UDP `connect` 只做路由查找，不发包），没有 IPv6 路由时本次
  连接按 IPv4 生成配置（TUN 不给 v6 地址、AAAA 回空、v6 目标 reject），并提示一次「这台电脑没有
  可用的 IPv6」。**设置本身不动**，网络恢复 IPv6 后下次连接自动生效。

### Changed

- 

## [0.2.2] - 2026-11-15

### Added

- **编辑订阅**: 换订阅链接或换粘贴的线路正文，不用再删了重加。id 保持不变，所以开关（启用 /
  参与自动选择 / 允许不安全）和配置方案里的引用都还在。新内容先抓取并解析成功才写入，链接打错
  不会毁掉正在用的订阅；为了安全，对话框不显示当前内容，只能整段替换。
- **线路搜索**: 线路页按名字、协议或分组过滤，右侧显示「匹配 / 总数」。
- **取消测速**: 优选页与设置页的测速按钮在测速中变成「取消测速」。内核测速（32 并发）与下载
  测速逐项检查取消标志，已经测到的结果不保存；界面回到 idle 并给一条提示。

### Changed

- `Btn` 的禁用态现在可见（之前禁用和可用的外观完全一样，编辑对话框的空输入很容易被误点）。

### Changed

- 

## [0.2.1] - 2026-11-15

### Security

- Accept only the application's supported sing-box configuration dialect in the SYSTEM service.
- Audit outbound group members and detours by their actual semantics, with cycle detection.
- Keep WFP filters through service crashes; bind persistent policy to the auto-start service,
  recover and replace filters transactionally, and refuse uninstall when cleanup fails.
- Restrict named-pipe clients to data/read-control rights, excluding server-instance creation.
- Limit the core's firewall exemption to the pinned executable running as LocalSystem.

### Fixed

- Serialize client Start/Stop and cancellation cleanup, preventing an old Start from stopping
  a newer connection.
- Lock file-backed secret-store read/modify/replace transactions across threads and processes.
- Validate backup secrets and profiles before mutation; restore previous secrets and autostart
  settings when a restore fails, and remove stale credentials from secret-less restores.
- Emit an IPv6 reject action independent of subscription node names.
- Allow an explicitly selected manual-only line without unsafe automatic group membership.
- Serialize Windows settings-file replacement to prevent intermittent access-denied saves.
- Derive release tags from the checked application version and require CI before packaging.
- Check ten generated configurations against the pinned official core in Windows CI.

## [0.2.0] - 2026-11-15

### Added

- **连接 page** (`GET /connections` on the clash_api): what the core is carrying right now — host,
  process, outbound chain, matched rule, up/down bytes, duration — refreshed every 2 s while the
  page is open. One row can be closed (`DELETE /connections/{id}`) or all at once. Read-only with
  respect to the tunnel.
- **允许局域网连接** (`traffic.allowLan`, off by default): the mixed listener can bind `0.0.0.0` so
  phones / consoles on the LAN can use this machine as their proxy. The choice travels with the
  request (`Request::Start { allow_lan }`) and is the only exception the inbound audit accepts —
  wildcard only, mixed listener only, and a specific LAN address is still refused. The service also
  permits that port from the LAN ranges on the WFP recv-accept layer, because the default Windows
  Firewall inbound policy would drop the peers.
- **IPv6 开关** (`traffic.ipv6`, on by default): off removes the v6 address from the TUN, drops
  `inet6_range` from fakeip, answers AAAA empty (apps fall back to IPv4 at once) and rejects any
  leftover IPv6 instead of leaking it.
- **配置方案**: save the whole setup — which subscriptions are enabled, which line, the routing
  table, the takeover mode and the DNS policy — under a name, and switch between them (设置 →
  配置方案). Sources are referenced by id instead of copied, so two profiles can share one
  subscription without fetching or storing it twice. Which profile is 当前 is derived by comparing
  it with the live settings, so the badge disappears (当前：已修改) the moment anything it covers
  changes. Switching restarts the core when connected; a saved line the profile no longer carries
  falls back to 自动.
- **优选 IP page**: the ranked address list (latency, throughput, delta against the last test) and,
  for every own line, whether 优选 touches it and why not when it does not (server written as an
  IP, REALITY / Hysteria2, 优选 off, not in the selected list). `ctl::cf_rows` emits a row per line
  instead of filtering, and third-party CF-shaped lines are reported as a count rather than
  optimized. `ctl::measure_cf_lines` stores `CfLineMeas` per line in `settings.cf_lines`: the pinned
  address the line dials today vs rank 1, both a direct TCP connect to :443, so the delta is what
  优选 actually buys. Non-443 ports are skipped (that leg would run through the tunnel).
- **备份 / 恢复** (设置 → 备份): one JSON file with the whole setup — settings, sources and saved
  profiles — under `%APPDATA%\ofVPN\backups\`. Secrets (subscription URLs, pasted link lists, upload
  key, ISP password) are only included when the box is ticked, and are then in clear text (DPAPI
  would tie the file to this Windows account on this machine). A source restored without its link
  comes back **disabled** with the reason on it, and the report says how many; a restore replaces the
  setup instead of merging, and a bad `traffic` / `dns` / routing section fails the whole restore by
  name instead of half-applying.
- **深链 `clash://` / `ofvpn://`**: a provider's 一键订阅 link now lands in ofVPN. The installer
  registers both schemes (HKLM, so an existing per-user Clash client keeps winning) and removes them
  on uninstall only if they still point at this install. A link never imports by itself — it becomes
  a prompt (host + masked URL + suggested name), because the link comes from a web page.
- **Single instance**: a second launch — a deep link, or another double click while the app sits in
  the tray — hands its intent to the running app through a small handoff file and exits, instead of
  starting a second controller that would lose the service pipe.
- Version management: `scripts/version.sh` (`show` / `check` / `set`), `CHANGELOG.md`, and a
  `check` step in CI. `Cargo.toml` is the single source of truth.
- Service log: `core-data\service.log` (4 MiB rotation, `OFVPN_LOG` level). No logger was ever
  installed before, so every `log::warn!` / `log::error!` in the service was discarded.
- **日志 page**: the tail of the service log, colour-coded (`WARN` / `ERROR`), filterable and
  refreshed every 3 s (自动刷新 can be turned off to read in peace). The client cannot open
  `core-data` itself, so the service answers `Request::Logs` with the tail
  (`logging::tail`: ≤512 KiB read from the end, first partial line dropped, ≤2000 lines).
- sing-box's own output is forwarded into the service log. It writes to `stderr` with `stdout`
  discarded, and the service used to keep only a 4 KiB window to detect a Hysteria2 pin mismatch,
  so a rejected config or a dead node left no trace anywhere.

### Changed

- `ipc::call` has a deadline (30 s, 3 s for `Ping`) enforced by a watchdog that cancels the
  pending pipe IO. A hung service used to block the UI thread forever.
- The client adopts a core the service still runs after a UI restart (crash / update): it
  re-attaches to the recorded clash_api, shows the real 连接 state and resumes monitoring,
  instead of claiming 未连接 over a live tunnel.
- The clash_api port is picked per start and a failed start is retried once on a fresh port;
  it no longer falls back to 9090 (Clash / mihomo) on failure.
- The exit-IP probe goes through the loopback proxy in system-proxy mode; a direct probe reported
  the real local IP as the "exit" because this process does not honour the system proxy.
- Cloudflare speed test measures from the first body byte; the TCP + TLS handshake used to be
  charged to the transfer, which understated fast nodes.

### Security

- **The client now verifies who is on the other end of the pipe.** `\\.\pipe\ofvpn-core` is a
  machine-wide name: any local user can create it first and then receive every request the app
  sends — including `Start`, whose config carries each node's password and UUID. `ipc::connect`
  reads the pipe object's owner and accepts only `LocalSystem` or `BUILTIN\Administrators`
  (neither is forgeable without admin rights). When it refuses, the UI says the pipe is taken by
  another program instead of triggering a pointless service reinstall (UAC prompt).
- **A TUN address can no longer disable the kill switch.** The firewall permits the TUN's own
  addresses as "the tunnel"; a config with `address: ["0.0.0.0/0"]` would have permitted every
  destination while `protected` still reported true. `killswitch::audit` now requires an
  interface-sized prefix (/24…/32, /112…/128) on a private / unique-local range, and
  `fwplan::tun_nets` drops broad prefixes as a second line of defence.
- **`--user-sid` must be a user account.** The old check only validated the SID's syntax, so
  `S-1-1-0` (Everyone) or `S-1-5-32-545` (Users) would have opened the pipe DACL to the whole
  machine. `LookupAccountSidW` now requires `SidTypeUser`.

### Fixed

- 断开 during a connect left a running core under a UI that said 未连接 (and, with TUN, all
  traffic blocked): `Start` was sent after the last cancellation check, and the failure path
  returns without a `Stop` once `conn` is back to `off`. Every post-`Start` cancellation now stops
  the core first.
- `rfc3339_secs` could panic on a multi-byte character in the timezone offset (`+€a`): the offset
  was sliced by byte index. Parsing is boundary-safe now.
- A subscription with many identical node names was O(N²) in `dedupe_names` (40 000 same-named
  nodes ≈ 800 M steps, UI frozen). The suffix probe continues from the last free number.
- A pasted subscription body had no size limit (the URL path caps the fetch at 2 MB): `import` and
  `preview` now refuse anything over 4 MB with a readable error.
- The controller held its lock during slow work: `state()` did two Credential Manager reads per
  call (every 3 s and on every UI request), `build_config()` held it through `generate()` and the
  kill-switch audit, and `clipboard_check()` did one credential read per URL source on every window
  focus. All three now do that work outside the lock.
- Latency samples (`delays`) were never pruned, so every subscription refresh that renamed nodes
  leaked one entry per node for the life of the process.
- `adopt_running_core` adopted a core the service reported as `wanted` but not `running` (crashed,
  restart pending), showing 已连接 over a process nothing restarts.
- 剪贴板 / 深链浮层提示上的「忽略」按钮在深色主题下是浅底白字，几乎看不见：卡片里的
  `backdrop-filter` 子树在切换主题时不会重新解析 `var(--surface)`（Chromium 的老问题），
  按钮颜色改用主题对象的内联值，不再依赖那条路径。
- Subscription fetch: a body over 2 MB was silently truncated by `take()`, so a cut-off list
  parsed "successfully" and was cached over the previous (complete) one. It is now an explicit
  error, and a non-UTF-8 body reports that instead of a generic IO error.
- `settings.json` / stats: saving used a fixed `*.tmp` name, so two concurrent savers (UI thread
  and the background refresh) interleaved into the real file; `Settings::load` then fell back to
  the defaults and dropped every source. Writes are now atomic with a unique temp file.
- Service: `Supervisor::start` / `stop` are serialized. Overlapping starts orphaned the previous
  sing-box (nothing held its `Child`), and a `stop` landing between `arm` and `launch` left a core
  running with the filters removed.
- Service: the restart budget is reset after the core has been healthy for 5 minutes. Five
  unrelated crashes used to disable restarts permanently while `wanted` stayed true.
- Clash YAML: REALITY / `xtls-rprx-vision` are now checked against the transport, like the share
  link path. One such node made sing-box reject the whole generated config.
- Node names: deduplication probes past an existing `A (2)`, so a subscription that already
  contains that name no longer yields duplicate tags (sing-box silently dropped one node).
- Upload: an unset or wrong-length key is rejected up front instead of producing a signature the
  server could only answer with `HTTP 403`.
- `release.yml`: collects the NSIS `*-setup.exe` and requires exactly one. It still required an
  `.msi`, which no longer exists (`bundle.targets` is `["nsis"]`), so every release failed.
- Pipe: the wait for a stale instance after an owner change is bounded (120 s, 100 ms → 5 s
  backoff). It used to retry for ever, leaving the service without a pipe and without a
  diagnostic; with the kill switch armed it keeps protecting and retries every 30 s.
- Service: the `stderr` tail kept for the Hysteria2 pin check was trimmed by a byte count, which
  can land inside a multi-byte character and panic the reading thread — the pin check then stopped
  working for the rest of the core's life. It now trims to a char boundary.
- Service tests: the Unix-only kill-switch test still called `Supervisor::start` with one argument,
  so the Linux CI job (`cargo test --all-targets`) did not compile.

## [0.1.0] - 2026-11-14

First test build (unsigned), core sing-box 1.14.4.

### Added

- Subscriptions: own source plus third-party sources, share-link (base64/plain) and Clash/mihomo
  YAML import, preview before import, scheduled refresh, per-source insecure policy.
- Connection through the LocalSystem service over `\\.\pipe\ofvpn`, TUN takeover, system proxy,
  DNS policy, routing rules, ISP exit, Cloudflare optimized IPs, kill switch (WFP), traffic stats.
- Per-machine NSIS installer that stops the running core, migrates an older install and hardens
  the install directory ACL.

<div align="center">

# ofVPN

**A security-first Windows VPN client powered by Tauri v2, Rust, and the official `sing-box` core.**

English | [简体中文](README.zh-CN.md)

[![CI](https://github.com/ofwangzi/of-vpn/actions/workflows/ci.yml/badge.svg)](https://github.com/ofwangzi/of-vpn/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ofwangzi/of-vpn?sort=semver)](https://github.com/ofwangzi/of-vpn/releases)
[![Live UI Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-0F766E.svg)](https://ofwangzi.github.io/of-vpn/demo/)
[![Website](https://img.shields.io/badge/Website-ofwangzi.github.io%2Fof--vpn-1150F0.svg)](https://ofwangzi.github.io/of-vpn/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: Windows 10/11 x64 and ARM64](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64%20%2F%20ARM64-0078D6.svg)](#installation)

**[Try the interactive UI demo in your browser](https://ofwangzi.github.io/of-vpn/demo/)** *(mock data, no installation required — switch Apple Liquid Glass / Windows 11 Fluent 2, Light / Dark themes, English / Chinese, and Main / Tray / Onboarding views live)*

</div>

---

## Overview

**ofVPN** is a lightweight desktop proxy client built for Windows 10/11. It separates the unprivileged UI from an isolated Windows system service (`ofvpn-service`) that supervises a pinned, SHA-256-verified official `sing-box` binary. Every subscription, secret, and configuration stays strictly local on your machine.

### Why ofVPN?

| Security & Engineering Pillar | How ofVPN Implements It |
| --- | --- |
| **Strict privilege separation** | Standard-user Tauri v2 UI (no UAC prompts on launch) + isolated `LocalSystem` Windows service over an ACL-hardened named pipe (`\\.\pipe\ofvpn-core`) |
| **Dual native appearance & full i18n** | Switch seamlessly between **Apple Liquid Glass** (default) and **Windows 11 Fluent 2** with offline NOAA sunrise/sunset auto-theme and full English / Simplified Chinese localization |
| **Tamper-resistant official core** | Unmodified official `SagerNet/sing-box` pinned in `scripts/assets.lock` and SHA-256 verified before every launch |
| **Hardware-grade leak protection** | Windows Filtering Platform (WFP) firewall kill switch + pre-flight TUN/system-proxy conflict checks |
| **Safer failover & startup reconnect** | Dual-target policy-group failover with cross-IP confirmation, flexible fixed-exit chaining, and history-locked startup auto-connect that never switches lines silently |
| **Built-in Cloudflare IP optimization** | TLS-handshake latency testing generating local optimized copies without mutating your subscriptions |
| **Verifiable supply chain** | Ed25519-signed in-app updates with TOCTOU-locked installer verification, published `SHA256SUMS.txt`, and GitHub Build Provenance Attestations |

## Key Features

- **Dual Appearance Systems & Full Bilingual UI (v0.5.0)**
  - Switch instantaneously between **Apple Liquid Glass** (shared WebGL2 refraction glass + grouped inset surfaces, default) and **Windows 11 Fluent 2** (native Mica backdrop + Snap Layouts), with custom schedule or offline NOAA sunrise/sunset auto-theme switching.
  - Full **English / Simplified Chinese** localization across the main window, tray popup, native Windows tray menu, and structured backend error/warning channels.
- **Privilege-Separated Architecture**
  - The desktop UI runs with standard user privileges under strict Tauri v2 CSP & ACL capabilities (purely local bundled assets & self-hosted variable fonts, no remote CDN requests, no arbitrary shell/fs access).
  - Only `ofvpn-service` runs as a Windows service (`LocalSystem`) to manage the TUN interface and Windows Filtering Platform (WFP) kill-switch rules, communicating over an ACL-hardened, owner-verified named pipe (`\\.\pipe\ofvpn-core`).
- **Pinned & Verified Official Core**
  - Bundles the official [`SagerNet/sing-box`](https://github.com/SagerNet/sing-box) `1.14.10` release and official `geosite-cn` / `geoip-cn` rule sets locked in [`scripts/assets.lock`](scripts/assets.lock).
  - Both the build pipeline and `ofvpn-service` verify the binary's SHA-256 hash before launching.
- **Broad Protocol & Subscription Support**
  - Imports share-link lists (Base64 or plain text) and Clash / mihomo YAML subscriptions. Clash <code>proxy-groups</code> are imported automatically as policy groups, refresh with their subscription, and retain strict mode and valid member selections.
  - Supports **VLESS** (REALITY / TLS, TCP / WS / HTTPUpgrade / gRPC), **Hysteria2** (with SPKI certificate pinning, port hopping & Brutal bandwidth), **VMess** / **Trojan** (TCP / WS / HTTPUpgrade / gRPC), **Shadowsocks** (AEAD & 2022), **TUIC**, and **AnyTLS**.
  - Never imports remote routing rules or scripts from subscriptions; never silently enables insecure TLS.
- **Flexible Routing & Traffic Takeover**
  - Supports **TUN**, **System Proxy**, or **Both**, with pre-flight conflict checks for other active TUN adapters or external system proxies.
  - Built-in mainland China split routing, custom domain / IP CIDR / process rules, **Named Policy Groups** (sequential failover with cross-IP confirmation, or latency-based auto-select; a per-app or per-site rule can pin a fixed exit, and optional **fail-closed** strict mode blocks matching traffic instead of falling back to the main line when the pinned line or the whole group is unavailable), **Fixed Exit Chaining** (supports custom SOCKS5/HTTP or selecting an existing imported node as the second hop with entry-source filtering), and opt-in **History-Locked Auto-Connect on Startup** (reconnects strictly to the last successfully connected line and aborts instead of switching lines if unavailable).
- **Cloudflare Optimized IPs**
  - Built-in TLS-handshake latency testing for Cloudflare edge IPs, generating local optimized copies without mutating your original subscriptions.
- **Local-First Privacy & Signed Auto-Updates**
  - Subscriptions, tokens, and proxy credentials are stored exclusively in Windows Credential Manager / DPAPI — never written in plaintext to configs or logs. Exported backups that include secrets are encrypted with a user passphrase (Argon2id + XChaCha20-Poly1305).
  - Diagnostic exports and issue feedback templates automatically redact URLs, tokens, UUIDs, and credentials.
  - In-app updates verify **Ed25519 signatures** and **SHA-256 checksums** before prompting to disconnect and install.

## Architecture

```text
┌──────────────────── User Session (Unprivileged) ────────────────────┐
│  Tauri v2 WebView2 UI (React + TypeScript, local assets only)       │
│    └─ ofvpn-client (Rust): subscriptions, speedtest, config gen,    │
│       Windows Credential Manager / DPAPI secrets, clash_api client  │
└─────────────────────────────────┬───────────────────────────────────┘
                                  │ Named Pipe (\\.\pipe\ofvpn-core)
                                  │ ACL: SYSTEM + Installing User SID
┌─────────────────────────────────▼───────────────────────────────────┐
│  ofvpn-service (Windows Service, LocalSystem)                       │
│    ├─ Validates config via kill-switch audit + `sing-box check`     │
│    ├─ Enforces WFP firewall kill-switch rules                       │
│    └─ Verifies SHA-256 & supervises official `sing-box.exe`         │
└─────────────────────────────────────────────────────────────────────┘
```

## Installation

1. Check **Settings → System → About → System type** and download the matching installer from [GitHub Releases](https://github.com/ofwangzi/of-vpn/releases/latest).
   - **x64-based processor (Intel or AMD)** — `ofVPN_<version>_x64-setup.exe`
   - **ARM64 (Windows on ARM)** — `ofVPN_<version>_arm64-setup.exe`
2. Run the NSIS installer (installs per-machine into `Program Files\ofVPN` and registers `ofvpn-service`).
3. Launch **ofVPN**, import your subscription URL or share links, and connect.

> **Windows on ARM** — Download the **ARM64 installer**. The x64 installer refuses to install on ARM64 devices. If you already run the x64 client under emulation, install the ARM64 build manually. In-app updates follow the architecture of the installed client.

> **Note:** Releases are signed for in-app auto-updates via Ed25519 and include GitHub Build Provenance Attestations, while the Windows `.exe` installer does not yet carry a commercial Authenticode certificate — Windows SmartScreen may show a warning on first install. You can verify either installer with `SHA256SUMS.txt` or run `gh attestation verify <installer.exe> -R ofwangzi/of-vpn` with the downloaded filename.

### System Requirements & Compatibility Notes

- **OS / arch:** Windows 10/11 **x64 or ARM64**. Both installers reject 32-bit Windows. The installer does not hard-block older Windows 10 builds, but builds earlier than **Windows 10 21H2** have not been formally tested for AppContainer/WFP edge cases and 21H2 or newer is recommended.
- **Windows 10 visual degradation:** native Mica backdrop and DWM rounded corners are applied only on Windows 11 (build ≥ 22000). On Windows 10 (build < 22000), the Windows 11 Fluent 2 style automatically falls back to a solid opaque window backdrop (`backdrop: "solid"`) so the UI never turns translucent over the desktop, while the default Apple Liquid Glass appearance renders normally.
- **Administrator rights & `perMachine` constraints:** the NSIS installer runs per-machine (`RequestExecutionLevel admin`) and installs exclusively into `Program Files\ofVPN`. Custom install directories via `/D=` are explicitly rejected (exit code 2) because the `LocalSystem` service must run from a directory writable only by administrators. Machines without admin rights (such as locked-down corporate or school PCs) cannot install or upgrade ofVPN; once installed, day-to-day usage runs as a standard user with no UAC prompt.
- **WebView2 & offline installs:** the installer uses `downloadBootstrapper`. If WebView2 Runtime is already installed (pre-installed on Windows 11 and present on most Windows 10 installs via Edge) or during in-app upgrades (`/UPDATE`), the download is skipped and installation completes offline. On a fresh machine without WebView2, the installer fetches `MicrosoftEdgeWebview2Setup.exe` from Microsoft, which requires network access and may stall in offline or restricted networks — for fully offline machines, pre-install Microsoft's WebView2 Evergreen Standalone Installer for your architecture (x64 or ARM64) before running the ofVPN installer.
- **Window size:** default window is `1100×720` with a responsive minimum size of `360×560`, so small laptop screens and 150% display scaling fit cleanly without overflow. The desktop UI uses a 3-tier responsive layout by window width: mini (under 680 px, no sidebar), standard (680–1039 px, compact sidebar) and wide (1040 px and up, full sidebar with master-detail views).

## Repository Layout

```text
crates/
  ofvpn-core/      Subscription parser, sing-box config generator, CF speedtest, kill-switch audit, secrets
  ofvpn-client/    Headless client controller: sources, failover monitor, updater, scheduler, IPC client
  ofvpn-service/   Windows LocalSystem service supervising sing-box.exe and WFP firewall rules
  ofvpn-cli/       Developer CLI for parsing, config generation, and local testing (not shipped)
src-tauri/         Tauri v2 desktop shell: IPC commands, tray, native chrome, capabilities, NSIS hooks
ui/                React 19 + TypeScript + Tailwind CSS v4 frontend (production Tauri + mock backend)
scripts/           Pinned asset fetcher (SHA-256 verified), config validator, version sync, update signer
```

## Building from Source

### Prerequisites

- **Windows 10/11 x64 or ARM64** (full desktop app & service build; `ofvpn-core` and `ofvpn-client` also build and test on Linux)
- **Rust** (stable toolchain with `clippy`)
- **Node.js 22+** and npm
- **WebView2 Runtime** (pre-installed on Windows 11)

### Verify & Test

```bash
# Check workspace version consistency across Cargo.toml, tauri.conf.json, and ui/package.json
bash scripts/version.sh check

# Run Rust tests and clippy
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings

# Run the script regression tests
node --test scripts/regression.test.mjs

# Lint, test, type-check, and build the frontend
cd ui
npm ci
npm run lint
npm test
npm run build
cd ..
```

### Validate Generated Configurations

Run `bash scripts/fetch-assets.sh rules`, then run both commands in the row for your processor.

| Platform | Fetch the pinned core | Check generated configurations |
| --- | --- | --- |
| Windows x64 | `bash scripts/fetch-assets.sh windows` | `node scripts/check-configs.mjs windows` |
| Windows ARM64 | `bash scripts/fetch-assets.sh windows-arm64` | `node scripts/check-configs.mjs windows-arm64` |

Both targets write to `bin/sing-box.exe`. On Windows, both scripts default to x64 if you omit the target. `fetch-assets.sh all` also selects x64.

### UI Preview Mode & GitHub Pages Demo (Mock Backend)

You can develop and preview the UI in any browser without running the Windows service (the same mock build powers the live [GitHub Pages demo](https://ofwangzi.github.io/of-vpn/demo/), automatically deployed from `main` via `.github/workflows/pages.yml`):

```bash
cd ui
VITE_BACKEND=mock npm run dev
```

Supported preview query parameters include `?style=classic|win11`, `?theme=light|dark`, `?lang=en|zh`, `?view=main|tray|onboard`, and `?demo=0` (hide preview control bar).

### Build Windows Installer

From the repository root, set `$target` to match the core you fetched above. Use `x86_64-pc-windows-msvc` for x64 or `aarch64-pc-windows-msvc` for ARM64.

```powershell
$target = 'x86_64-pc-windows-msvc'
# 1. Stage the verified core and rule sets
New-Item -ItemType Directory -Force src-tauri/bundle-resources/rules | Out-Null
Copy-Item bin/sing-box.exe src-tauri/bundle-resources/ -ErrorAction Stop
Copy-Item assets/rules/*.srs src-tauri/bundle-resources/rules/ -ErrorAction Stop
# 2. Build the service with a static CRT and verify the staged executable
cargo build --release --locked -p ofvpn-service --target $target --config "target.$target.rustflags=['-C','target-feature=+crt-static']"
if ($LASTEXITCODE) { throw 'Service build failed' }
Copy-Item "target/$target/release/ofvpn-service.exe" src-tauri/bundle-resources/ -ErrorAction Stop
./scripts/check-service-runtime.ps1 ./src-tauri/bundle-resources/ofvpn-service.exe
# 3. Build the frontend and NSIS installer for the same target
cd src-tauri
..\ui\node_modules\.bin\tauri.cmd build --target $target --bundles nsis
```

## Security

Please read [SECURITY.md](SECURITY.md) for our security model, supported versions, and instructions on reporting vulnerabilities privately.

## License & Third-Party Notices

- ofVPN's own source code is released under the [MIT License](LICENSE).
- Bundled official [`SagerNet/sing-box`](https://github.com/SagerNet/sing-box) and [`sing-geosite`](https://github.com/SagerNet/sing-geosite) / [`sing-geoip`](https://github.com/SagerNet/sing-geoip) binaries & rule sets are distributed unmodified as an aggregate under **GPL-3.0-or-later** (see [`licenses/GPL-3.0-sing-box.txt`](licenses/GPL-3.0-sing-box.txt) and [`licenses/GPL-3.0.txt`](licenses/GPL-3.0.txt)).
- Adapted visual components in `ui/src/components/rb/` are sourced from [React Bits](https://github.com/DavidHDev/react-bits) under **MIT + Commons Clause v1.0** (see [`licenses/REACT-BITS-LICENSE.md`](licenses/REACT-BITS-LICENSE.md)).
- WebGL2 Liquid Glass primitives in `ui/src/components/liquid-glass/` and `ui/src/ui/gl/` are adapted from [`bilalgursen/liquid-glass`](https://github.com/bilalgursen/liquid-glass) under the **MIT License**.
- Self-hosted variable fonts (`@fontsource-variable/noto-sans-sc` and `@fontsource-variable/plus-jakarta-sans`) are distributed under **SIL Open Font License 1.1** (see [`licenses/OFL-1.1.txt`](licenses/OFL-1.1.txt)).
- Full attribution and license details are documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

> **Disclaimer:** ofVPN is an independent third-party client and is not affiliated with, endorsed by, or officially associated with SagerNet or `sing-box`.

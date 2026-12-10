# Security Policy

## Supported Versions

Security fixes are provided for the latest stable release series:

| Version | Supported |
| ------- | --------- |
| `0.5.x` (latest) | Yes |
| `< 0.5.0` | No |

## Security Architecture

ofVPN is designed around least-privilege boundaries:

1. **Privilege Separation**: The Tauri v2 UI runs unprivileged under a strict Content Security Policy (`default-src 'self'`, no remote scripts/fonts) and explicit command ACLs. Only `ofvpn-service` runs elevated as a Windows `LocalSystem` service, accepting structured requests over an ACL-restricted named pipe (`\\.\pipe\ofvpn-core`) limited to `SYSTEM` and the installing user's SID, and further verifies that the connecting client process is the installed `ofvpn.exe` at Medium Integrity or higher (rejecting AppContainer and low-integrity processes).
2. **Pinned & Verified Core**: `ofvpn-service` executes only the official `SagerNet/sing-box` binary whose version and SHA-256 digest are locked at build time in `scripts/assets.lock` and re-verified before every launch.
3. **Config Audit & Kill Switch**: Every generated configuration is audited by `ofvpn-core::killswitch::audit` and validated with `sing-box check` inside the service before activation. Loopback-only `clash_api` binds to `127.0.0.1` with a per-install random 32-byte secret stored via DPAPI.
4. **Local-Only Secrets**: Subscription URLs, upload tokens, and proxy credentials are stored exclusively in Windows Credential Manager / DPAPI. Subscription fetches enforce HTTPS, follow at most 5 HTTPS redirects while rejecting protocol downgrades, and redact secrets automatically in diagnostic exports and issue templates.
5. **Signed Auto-Updates**: In-app updates verify an Ed25519 signature over release metadata and validate the downloaded installer's SHA-256 checksum and file size before installation.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please report them privately via [GitHub Private Vulnerability Reporting](https://github.com/ofwangzi/of-vpn/security/advisories/new).

When submitting a report, please include:

- Affected version and Windows edition/build
- Description of the vulnerability and potential impact
- Minimal reproduction steps or proof of concept
- Any suggested mitigation, if known

We will acknowledge receipt within 72 hours and coordinate a fix and disclosure timeline with you.

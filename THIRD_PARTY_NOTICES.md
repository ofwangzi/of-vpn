# Third-Party Notices & Licenses

ofVPN itself is licensed under the [MIT License](LICENSE), except for the third-party components, bundled binaries, and data assets listed below, which remain subject to their respective licenses and copyright notices.

> **Disclaimer:** ofVPN is an independent third-party desktop client. It is **not** affiliated with, endorsed by, or officially associated with SagerNet, `sing-box`, Cloudflare, or any other upstream project listed below.

---

## 1. Bundled Official Binaries & Rule Sets (Aggregate Distribution)

ofVPN invokes the unmodified official `sing-box` executable as a separate OS process (verified by SHA-256 at build time and before every launch) and communicates with it strictly via configuration files and the loopback HTTP API (`127.0.0.1`). These files are distributed alongside ofVPN as an aggregate under their original licenses:

### `SagerNet/sing-box`
- **Pinned Version:** `v1.14.7` (SHA-256 locked in [`scripts/assets.lock`](scripts/assets.lock))
- **License:** GNU General Public License v3.0 or later (`GPL-3.0-or-later`) with additional name/association term (GPLv3 §7)
- **Upstream Source Code:** https://github.com/SagerNet/sing-box/tree/v1.14.7
- **License Texts:** [`licenses/GPL-3.0-sing-box.txt`](licenses/GPL-3.0-sing-box.txt) and [`licenses/GPL-3.0.txt`](licenses/GPL-3.0.txt)

### `SagerNet/sing-geosite` & `SagerNet/sing-geoip`
- **Pinned Assets:** `geosite-cn.srs`, `geoip-cn.srs` (commits & SHA-256 locked in [`scripts/assets.lock`](scripts/assets.lock))
- **License:** GNU General Public License v3.0 or later (`GPL-3.0-or-later`)
- **Upstream Source Code:**
  - https://github.com/SagerNet/sing-geosite
  - https://github.com/SagerNet/sing-geoip
- **License Text:** [`licenses/GPL-3.0.txt`](licenses/GPL-3.0.txt)

---

## 2. Adapted UI Components (Source-Available)

### React Bits (`DavidHDev/react-bits`)
- **Copyright:** Copyright (c) 2026 David Haz
- **License:** MIT + Commons Clause License Condition v1.0 (Source-Available — permitted for use as part of this application; standalone resale or redistribution as a component library is prohibited)
- **Upstream:** https://github.com/DavidHDev/react-bits
- **License Text:** [`licenses/REACT-BITS-LICENSE.md`](licenses/REACT-BITS-LICENSE.md)
- **Adapted Files:**
  - `ui/src/components/rb/Counter/Counter.tsx`
  - `ui/src/components/rb/Orb/Orb.tsx`
  - `ui/src/components/rb/ShinyText/ShinyText.tsx`
  - `ui/src/components/rb/Stepper/Stepper.tsx`

### Liquid Glass UI (`bilalgursen/liquid-glass`)
- **License:** MIT License (`MIT`)
- **Upstream:** https://github.com/bilalgursen/liquid-glass
- **Vendored & Adapted Files:**
  - `ui/src/components/liquid-glass/dom-snapshot.ts`
  - `ui/src/components/liquid-glass/engine.ts`
  - `ui/src/components/liquid-glass/glass-layer.tsx`
  - `ui/src/components/liquid-glass/glass-card.tsx`
  - `ui/src/components/liquid-glass/glass-button.tsx`
  - `ui/src/ui/gl/NativeGlass.tsx`
  - `ui/src/ui/gl/physics.ts`
  - `ui/src/ui/gl/runtime.ts`
  - `ui/src/ui/gl/LiquidSwitch.tsx`
  - `ui/src/ui/gl/LiquidSegmented.tsx`
  - `ui/src/ui/gl/LiquidGlassSurface.tsx`
  - `ui/src/ui/gl/LiquidNavIndicator.tsx`
  - `ui/src/ui/gl/LiquidButtonBridge.tsx`
  - `ui/src/ui/gl/LiquidActionButton.tsx`

---

## 3. Installer Template & Framework Dependencies

### Tauri (`tauri-apps/tauri`)
- **License:** MIT OR Apache-2.0
- **Upstream:** https://github.com/tauri-apps/tauri
- **Notes:** [`src-tauri/windows/installer.nsi`](src-tauri/windows/installer.nsi) is adapted from `tauri-bundler`'s NSIS installer template with clearly marked `ofVPN PATCH` security modifications.

### Rust & JavaScript Dependencies
- Direct frontend dependencies (`react`, `react-dom`, `motion`, `@hugeicons/react`, `@hugeicons/core-free-icons`, `@tauri-apps/api`, `tailwindcss`, `vite`, `typescript`, `oxlint`) are licensed under **MIT** or **Apache-2.0**.
- Most Rust crate dependencies are licensed under **MIT**, **Apache-2.0**, **BSD**, **ISC**, or **Zlib**.
- A small set of unmodified transitive Rust crates pulled in by Tauri (`cssparser`, `cssparser-macros`, `dtoa-short`, `option-ext`, `selectors`) are licensed under **MPL-2.0** (https://www.mozilla.org/en-US/MPL/2.0/). No MPL-2.0 source files have been modified by ofVPN.

---

## 4. Bundled Fonts & Data Assets

### Variable Fonts (`@fontsource-variable/noto-sans-sc`, `@fontsource-variable/plus-jakarta-sans`)
- **Copyright:** Google Inc. (Noto Sans SC); Copyright 2020 The Plus Jakarta Sans Project Authors (Plus Jakarta Sans)
- **License:** SIL Open Font License 1.1 (`OFL-1.1`)
- **Upstream:**
  - https://github.com/fontsource/font-files (Noto Sans SC & Plus Jakarta Sans variable font subsets)
  - https://github.com/tokotype/PlusJakartaSans
- **License Text:** [`licenses/OFL-1.1.txt`](licenses/OFL-1.1.txt)

### Data Assets
- **Natural Earth 110m Land Data** (`ui/src/worldDots.ts`): Public Domain — https://www.naturalearthdata.com/
- **Cloudflare Public IPv4 Ranges** (`crates/ofvpn-core/assets/cf-ips-v4.txt`): Publicly published ranges from https://www.cloudflare.com/ips-v4

---

## 5. Project Website (`site/`, not shipped in the app)

### three.js (`mrdoob/three.js`)
- **Version:** `r149` (`site/assets/vendor/three.min.js`, unmodified build from the `three@0.149.0` npm package)
- **Copyright:** Copyright 2010-2023 Three.js Authors
- **License:** MIT License
- **Upstream:** https://github.com/mrdoob/three.js
- Used only on the home page, to draw the particle light (`site/assets/thread.js`).
- The website loads the Plus Jakarta Sans and Noto Sans SC web fonts from Google Fonts (SIL Open Font License 1.1); they are not bundled in this repository.

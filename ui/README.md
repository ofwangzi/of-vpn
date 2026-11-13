# ofVPN UI

UI设计's prototype v5 (Vite + React + TypeScript + Tailwind v4, React Bits components in
`src/components/rb/`), wired to the Rust backend. Everything is bundled locally (no CDN, no
online fonts; system font stack).

```bash
npm ci
npm run build                       # production (Tauri IPC backend) → dist/
VITE_BACKEND=mock npx vite build    # mock backend with FAKE fixtures → dist-mock/
npx vite preview --outDir dist-mock --port 4174 --host 127.0.0.1
python3 scripts-shots.py            # headless-Chrome screenshots → /workspace/ofVPN-shots/
```

* `src/backend/types.ts` mirrors `crates/ofvpn-client/src/ctl.rs`; `tauri.ts` = invoke/listen,
  `mock.ts` = in-memory fake state (RFC 5737 IPs, `*.example.invalid`, fake tokens).
* `src/store.tsx` maps `AppState` into the prototype's view models (`useApp()` keeps the same names).
* Mock-only URL params (as in the prototype): `view=main|tray|onboard`, `page=…`, `theme=…`,
  `conn=off|connecting|on|down`, `test=running|done`, `isp=1`, `insecure=1`, `clip=1`, `clipdemo=1`,
  `add=yaml|links|url`, `filter=src`, `group=src`, `reveal=1`, `demo=0|open`, `freeze=1`.
* `docs/` is the prototype's design documentation (动效方案.md etc.), kept for reference.

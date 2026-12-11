# Browser extension

Built in **Phase 8** (passwords) and **Phase 9** (passkeys and FIDO CXF):
Manifest V3, TypeScript, Vite, using `studge-core` compiled to WebAssembly via
`core-wasm`.

Full briefs:
[docs/planning/prompts/08-extension-passwords.md](../docs/planning/prompts/08-extension-passwords.md),
[docs/planning/prompts/09-passkeys-cxf.md](../docs/planning/prompts/09-passkeys-cxf.md).

## Build

```
pnpm --filter studge-extension build:chrome    # -> extension/dist/chrome
pnpm --filter studge-extension build:firefox   # -> extension/dist/firefox
```

`build:wasm` runs `cargo build -p studge-core-wasm --target wasm32-unknown-unknown`
plus `wasm-bindgen` (0.2.130, matching the pinned crate) into `src/wasm/`.

## Load unpacked

- Chrome/Edge/Brave: `chrome://extensions` → enable Developer mode →
  "Load unpacked" → pick `extension/dist/chrome`.
- Firefox: `about:debugging#/runtime/this-firefox` → "Load Temporary Add-on" →
  pick `extension/dist/firefox/manifest.json`.

## Local fixture site (for manual testing)

```
pnpm --filter studge-extension fixtures   # http://127.0.0.1:8901 (+ :8902)
```

Pages: `login.html`, `signup.html`, `multistep.html`, `change.html`,
`clickjack.html` (DEF CON 33 fixture), `iframe-host.html` (cross-origin iframe).

## Tests

```
pnpm --filter studge-extension lint && pnpm --filter studge-extension test
pnpm --filter studge-extension build:chrome
pnpm --filter studge-extension exec playwright test   # E2E + screenshots
```

## Security notes (see docs/THREAT_MODEL.md R-0801..R-0806)

- Minimal permissions; no host_permissions, no remote code, no
  `externally_connectable`. CSP: `script-src 'self' 'wasm-unsafe-eval'; object-src 'none'`.
- The background service worker holds the unlocked vault (wasm); content scripts
  and the popup are secret-less except one-shot, origin-validated fill/reveal.
- No UI is ever rendered into page DOM (no inline fill/save menu in Phase 8).
- Origin matching runs in Rust core with the embedded public suffix list;
  the default rule is exact host.

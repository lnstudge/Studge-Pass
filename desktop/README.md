# Desktop app

Phase 7 shell: Tauri 2 + React + TypeScript + Vite. The Rust side
(`src-tauri`) calls `studge-core` through testable commands (`init_account`,
`unlock`, `lock`, `status`, `list_items`, `reveal_item`, `copy_item`); secrets
reach JavaScript only on explicit reveal/copy and are wiped from React state
on lock. Strict CSP in `src-tauri/tauri.conf.json` (`connect-src 'self'` — the
app talks to nothing but itself; `script-src 'self'`, no unsafe-inline/eval),
capability allowlist in `src-tauri/capabilities/default.json`, and the Tauri 2
isolation pattern (`app.pattern` + `isolation/`): the frontend runs in a
sandboxed iframe and can only invoke the seven commands above through
`isolation/isolation.js` (`window.__TAURI_ISOLATION_HOOK__`). DevTools are
disabled in release builds (Tauri 2 default; nothing in `tauri.conf.json`
enables them — verified by absence of any `devtools` setting, they only exist
in debug builds).

Run the frontend dev server (no GUI needed for the web build):

    pnpm install
    pnpm --filter studge-desktop dev     # http://127.0.0.1:5173
    pnpm --filter studge-desktop test    # vitest state-machine tests
    pnpm --filter studge-desktop build   # production web bundle

Rust API tests (file keystore under a temp STUDGE_HOME):

    cargo test -p studge-desktop --features test-keystore

Full app window (`tauri dev`) needs a desktop session with GUI libraries —
on the founder's PC that runs in WSL (see AGENTS.md); the Windows installer
is built by the `Desktop installer` GitHub Actions workflow on tags.

Full brief: [docs/planning/prompts/07-desktop.md](../docs/planning/prompts/07-desktop.md).

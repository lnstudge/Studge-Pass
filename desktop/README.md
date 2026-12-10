# Desktop app

Phase 7 shell: Tauri 2 + React + TypeScript + Vite. The Rust side
(`src-tauri`) calls `studge-core` through testable commands (`init_account`,
`unlock`, `lock`, `status`, `list_items`, `reveal_item`, `copy_item`); secrets
reach JavaScript only on explicit reveal/copy and are wiped from React state
on lock. Strict CSP in `src-tauri/tauri.conf.json`, capability allowlist in
`src-tauri/capabilities/default.json`.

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

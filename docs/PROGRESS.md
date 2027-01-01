# Progress log

One entry per phase, newest last. The Notion Build Log mirrors this file.

## Phase 0 — Repository setup, rules and preview dashboard

- **Status:** Merged (PR #26)
- **Branch:** `phase-00-setup` · **Issue:** #6 · **Milestone:** Phase 0
- **Dates:** 2026-11-04 → 2026-11-05

### What changed

- **Repository scaffold:** canonical GPL-3.0-or-later `LICENSE` (35,149 bytes)
  and AGPL-3.0-or-later `relay/LICENSE` (34,523 bytes); `SECURITY.md` (private
  advisories only); `CONTRIBUTING.md` (DCO, no CLA); extended `README.md`
  (pre-alpha warning, build steps); `.gitignore`, `.editorconfig`,
  `rust-toolchain.toml`, `rustfmt.toml`, `deny.toml` (licence allowlist, yanked
  deny, OpenSSL ban); docs skeletons; placeholder READMEs for
  `desktop/`, `extension/`, `android/`, `ios/`.
- **Cargo workspace:** `studge-core` (seven empty modules, `forbid(unsafe_code)`),
  `studge-core-wasm` (`version()` via wasm-bindgen), `studge-relay`
  (`GET /health` on `127.0.0.1:8787` returning `{status, version}`),
  `studge` CLI (`--version` via clap), `studge-test-harness`. `Cargo.lock`
  committed (73 packages).
- **CI:** `ci.yml` (fmt, clippy, test and the wasm build on ubuntu-latest and
  windows-latest; `cargo deny` on ubuntu), `security.yml` (gitleaks on every
  push/PR, weekly `cargo audit`, `pnpm audit --audit-level high`), `codeql.yml`
  (JS/TS and Rust, gated while the repository is private), `dependabot.yml`
  (cargo, npm, github-actions weekly). Every action pinned to a full commit SHA;
  every workflow starts from `permissions: contents: read`.
- **Preview dashboard:** `tools/preview` (Vite 8 + TypeScript, no framework, no
  runtime network), `status.schema.json` validated on build and after every
  update, light/dark themes designed separately, 28 unit/policy tests.
- **Notion Build Log:** page, "Start here" page and six databases under the
  private "Studge Pass" page; IDs in `docs/notion.json`; the founder's task
  message, the full `00-master-setup.md` (verified word for word by SHA-256) and
  the continuation message archived in Prompts; 17 phase rows; one execution-log
  row per step; decisions D-0001…D-0005; risks R-0001…R-0005; test-run rows.
- **GitHub:** labels (12), milestones (17, one per phase), tracking issues
  #6–#22, security findings #23–#25.

### How to try it

From the repository root, through the WSL wrapper:

```powershell
.\x.ps1 cargo build --all
.\x.ps1 cargo test --all
.\x.ps1 cargo run -p studge-relay          # then http://127.0.0.1:8787/health
.\x.ps1 cargo run -p studge -- --version   # prints: studge 0.1.0
.\x.ps1 "pnpm install"
.\x.ps1 "pnpm preview"                     # dashboard at http://localhost:4400
.\x.ps1 "pnpm preview:update"              # refresh checks + commits in status.json
.\x.ps1 "pnpm shot http://127.0.0.1:4400 docs/screenshots/phase-00/name"  # light+dark PNGs
```

Screenshots: `docs/screenshots/phase-00/step-09-preview-{light,dark}.png` and
`step-09-preview-narrow-{light,dark}.png`.

### Test results (2026-11-04, through `.\x.ps1`)

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | pass |
| `cargo clippy --all-targets --all-features -- -D warnings` | pass |
| `cargo test --all` | 3 passed, 0 failed, 0 ignored (cli 1, relay 2) |
| `cargo deny check` | advisories ok, bans ok, licenses ok, sources ok |
| `cargo build -p studge-core-wasm --target wasm32-unknown-unknown` | pass |
| `pnpm -r lint` (tsc + eslint) | pass |
| `pnpm -r test` (Vitest) | 28 passed, 0 failed (16 lib, 3 static scan, 9 repo policy) |
| `pnpm build` | pass — 16.65 kB JS, 9.90 kB CSS |
| `pnpm audit` | 1 moderate, dev-only — R-0005 (accepted) |
| GitHub CI on `1d0f2db` | ubuntu-latest and windows-latest green; gitleaks green; CodeQL gated |

### Design self-critique (preview dashboard)

Against the AGENTS.md design bar, honestly:

- **Clarity:** one column, one job per section, one primary action per card
  (Copy). The eyebrow → title → progress → sections hierarchy reads in order.
- **Spacing:** every gap and padding comes from the 8-point scale in CSS custom
  properties; nothing is hard-coded per component.
- **Themes:** light and dark are separate palettes (warm paper with dark teal vs
  deep green-black with a brighter teal), not inversions.
- **Motion:** 180 ms ease-out on hover, progress and the lightbox; all of it is
  disabled under `prefers-reduced-motion: reduce`.
- **Contrast:** body ink on surface is roughly 15:1 in light and 12:1 in dark;
  chips use tinted backgrounds with darker text rather than bare colour.
- **Keyboard and screen readers:** skip link, visible focus rings, real
  `<button>`s, table headers with scope, lightbox closes on Escape and restores
  focus, 44 px minimum touch targets.
- **Weaknesses:** the step summaries are long, which makes the narrow view very
  tall (about 14,000 px at 390 px wide); a future pass could collapse each
  summary behind a disclosure. The gallery thumbnails show a screenshot of the
  dashboard inside the dashboard — an honest artefact of dogfooding. There is no
  dedicated error state if `status.json` ever ships broken, because the build
  validates it first.

### Review fixes (PR #41)

Founder review of PR #41, applied on the branch before merge:

- **Fix 1 (`74cbb76`)** — data-loss bug: the KeePass importer overwrote a field
  on every XML text event, so `p&lt;a&amp;s&gt;s&quot;1` imported as `1` and
  `Bank &amp; Co` as `Co`. Values now accumulate across `Text`, `GeneralRef` and
  `CData` events and commit when the element closes; only the five predefined
  entities and XML-1.0-valid numeric references resolve; unknown entities,
  duplicate keys inside an entry and elements nested inside text are hard
  errors; `<Value/>` is an empty value; the 1 MiB cap applies to the assembled
  value. The exporter writes per-field `<String>` elements (a `StudgeKind`
  marker maps keys back onto the right template) and returns
  `FieldNotExportable` naming the field instead of silently rewriting control
  characters. Export→import round trips are byte-exact for KeePass XML, JSON and
  CSV. D-0302 corrected: unknown elements are ignored, unknown entities rejected.
- **Fix 2 (`dbdb3ca`)** — the gitleaks allowlist covered the whole of
  `items.rs` (a global `[allowlist]` is an OR of its criteria). Replaced with a
  per-rule `[[rules.allowlists]]` (condition AND, line + path) after checking
  that CI's gitleaks 8.24.3 has no conditional global allowlist; proved locally
  with a fake AWS key that the old config hid it and the new one reports it.
- **Fix 3 (`280a4d3`)** — SPEC §4.10, §5.5 and §5.6 describe what v1 does (the
  whole item travels in the op payload; `ik` and `item-field` records are
  reserved, D-0303); D-0301 and D-0303…D-0311 marked Approved by founder,
  D-0302 stays Proposed with its correction recorded.
- **Fix 4** — this section, the PR description, risk R-0305 and the dashboard.

### Known gaps and open questions

- **R-0001 / #23:** CodeQL code scanning needs a public repository or GitHub
  Advanced Security. Everything else in the security automation runs.
- `cargo-audit` is not installed locally; the binary runs weekly in CI.
- The preview dashboard's `status.json` is validated, but the screenshots in the
  gallery were captured before the latest commits; a final refresh runs before
  the PR.
- `typescript-eslint` requires TypeScript `< 6.1`, so the preview package pins
  TypeScript 6.0.3 (recorded here rather than in DECISIONS.md because it is a
  tooling compatibility constraint, not a product decision).
- The wrapper prints PowerShell "RemoteException" noise on successful `pnpm`
  commands that write to stderr; it does not affect exit codes.
- No Storybook, design tokens package or product UI yet — that is Phase 6b.

### Open questions for the founder

1. Should the repository be made public? It would enable CodeQL and GitHub
   secret scanning at no cost, and the project is meant to be open source.
2. Phase 1 (spec + threat model) writes `docs/SPEC.md` in full; the current
   headings are placeholders.

## Phase 1 — Protocol specification and threat model

- **Status:** Merged (PR #35)
- **Branch:** `phase-01-spec` · **Issue:** #7 · **Milestone:** Phase 1
- **Dates:** 2026-11-05

### What changed

- **docs/SPEC.md** (new, ~8,600 words — roughly 17 printed pages) — eleven
  sections: purpose and goals, terminology, trust model, identities and key
  hierarchy, encryption format, operation log, relay API, health scoring,
  sharing, recovery, and the crypto inventory. Every detail the brief left open
  is written as **PROPOSED** and listed as D-0101…D-0117.
- **docs/THREAT_MODEL.md** — adversaries A1–A8 (assets, attacks, mitigations with
  SPEC links, residual risk), the ETH Zurich 2026 malicious-server classes, the
  DEF CON 33 DOM clickjacking mapping, a risk register (R-0001…R-0115) and the
  Phase 1 design self-attack table.
- **docs/DECISIONS.md** — D-0101…D-0117, all **Approved by founder**. The five
  that changed on review: D-0101 (full 128-bit key, 27-character display),
  D-0105 (X25519 now, Phase 11 re-checks for hybrid HPKE/X-Wing), D-0110
  (100 MiB free vault quota), D-0115 (replicated 2-of-3 XOR sharing, no crate),
  D-0117 (write-or-nothing now; Phase 11 must add owner-signed capabilities).
- **docs/diagrams/** — `key-hierarchy.svg` and `relay-trust-boundary.svg`,
  embedded in SPEC §3.2 and §4.11.
- **tools/preview** — a Docs tab: strict Markdown parser plus DOM renderer (no
  `innerHTML`), table of contents, Status/Docs tabs with hash routing,
  `?scroll=` deep links, 15 new tests (43 total).
- **Notion / GitHub** — both Phase 1 prompts archived word for word
  (SHA-verified), one execution row per step, 16 decisions mirrored, findings
  filed as issues #32–#34.

### How to try it

```powershell
.\x.ps1 "pnpm install && pnpm preview"
# then http://localhost:4400/#docs/spec and http://localhost:4400/#docs/threat-model
```

Or read `docs/SPEC.md` and `docs/THREAT_MODEL.md` directly; the diagrams render
in both files and in the preview.

### Test results (2026-11-04, through `.\x.ps1`)

| Check | Result |
| --- | --- |
| `cargo fmt` / `clippy` / `test --all` / `deny check` | pass; 3 tests; advisories, bans, licenses, sources ok |
| `pnpm -r lint` | pass |
| `pnpm -r test` | 43 passed (16 lib, 15 markdown, 3 static scan, 9 repo policy) |
| Renderer security | `javascript:`, `data:`, `file:` and `mailto:` links rejected; remote images rejected; no HTML sinks (static scan) |

No product code changed in this phase.

### Known gaps and open questions

- Open risks: R-0113 read-only membership (D-0117), R-0114 look-alike field
  names, R-0115 enrolment intent, R-0110 transparency split view, R-0111
  recovery window. Each has an issue or a decision reference.
- 17 decisions need the founder's review; the ten most important are in the PR.
- D-0115 is resolved: recovery uses replicated 2-of-3 XOR sharing built from
  `OsRng` and XOR only; Phase 12 writes the known-answer vectors.
- Two Phase 11 obligations are now recorded: owner-signed capabilities for
  view-only sharing (#18), and a re-check for a maintained hybrid HPKE / X-Wing
  crate (R-0116).
- The preview server caches its static file list at startup: after adding files
  under `docs/` (screenshots, diagrams), restart `pnpm preview`.
- SPEC is ~17 printed pages against the 8–15 target; the tables and normative
  lists account for the difference. Happy to trim if you prefer.

### Open questions for the founder

None blocking. All 22 decisions are approved; Phase 1 is ready to merge and
Phase 2 can start on merge.
### Follow-ups (outside this phase's scope)

- **CI does not run the preview's TypeScript checks yet.** `ci.yml` covers Rust
  only, so `pnpm -r lint` and `pnpm -r test` ran locally. Add a `preview` job
  (`pnpm install --frozen-lockfile`, lint, test) at the start of Phase 2.
- `tools/preview` still needs a restart after files are added under `docs/`
  (the static file list is cached at startup).
- A Storybook and the design-token package arrive in Phase 6b, per the plan.

## Phase 2 — Core cryptography

- **Status:** In review
- **Branch:** `phase-02-core-crypto` · **Issue:** #8 · **Milestone:** Phase 2
- **Dates:** 2026-11-05

### What changed

- **`core/src/crypto/`** — ten modules implementing SPEC §4–§5: `random` (OsRng
  only), `labels` (every label in one file), `error` (`CryptoError`, no secret
  data in messages), `secret_key` (128-bit SP1 format with a BLAKE3 check
  character), `aad` (typed builder, deterministic CBOR, strict re-encode check),
  `aead` (XChaCha20-Poly1305 envelopes), `kdf` (NFKC + Argon2id → MUK, HKDF
  sub-keys, anti-downgrade minimums), `keys` (MUK/AK/VK/IK newtypes, wrap/unwrap,
  field keys), `signing` (Ed25519 device keys, certificates, revocations,
  enrolment proofs, strict RFC 3339 timestamps), `hpke` (X25519 sealing with a
  KEM seam for Phase 11).
- **Tests** — 76 in the default run: 49 unit, 7 secret-key, 11 tamper, 3 property
  (256 cases each), 6 vector; one `#[ignore]` real-parameter Argon2 test also
  passes. With `--features test-vectors`, 78 (byte-exact re-encryption).
- **`core/tests/vectors/v1.json`** — cross-language answers for the Secret Key,
  AAD, AEAD, MUK, HPKE, a certificate and a wrapped account key. DEMO-ONLY data.
- **`core/examples/crypto_tour.rs`** — the demo the phase asked for; the preview
  page has a “Crypto tour” card with its expected output.
- **CI** — an extra step runs the byte-exact vector checks. The first CI run
  also caught a real regression: adding the RNG broke the wasm target
  (`getrandom` has no default backend there). Fixed in `74f3b05` by enabling its
  documented `wasm_js` feature for `cfg(target_arch = "wasm32")` only (D-0206).
- **Decisions** — D-0201 (crate versions), D-0202 (timestamps), D-0203
  (`test-vectors` feature), D-0204 (KDF minimums), D-0205 (hybrid deferred;
  upstream now has X-Wing).

### How to try it

```powershell
.\x.ps1 "cargo run -p studge-core --example crypto_tour"
.\x.ps1 "cargo test -p studge-core"
.\x.ps1 "cargo test -p studge-core --features test-vectors"
.\x.ps1 "cargo test -p studge-core --test kdf_slow -- --ignored"
```

### Test results (2026-11-05, through `.\x.ps1`)

| Check | Result |
| --- | --- |
| `cargo fmt --check` / `clippy -D warnings` | pass |
| `cargo test --all` | 76 passed, 0 failed, 1 ignored |
| `cargo test -p studge-core --features test-vectors` | 78 passed |
| real-parameter Argon2 test | pass (3.5 s) |
| `cargo deny check` | advisories, bans, licenses, sources ok |
| `pnpm -r lint` / `pnpm -r test` | pass; 43 tests |

### Review fixes (PR #38)

Founder review of PR #38, applied on the branch before merge:

- **Fix 1 (`bdc06e1`)** — every signature (certificate, revocation, enrolment
  proof) now covers `BLAKE3(canonical body)`, matching the op hash in §6.3;
  SPEC §4.7 updated; D-0207 recorded; vectors regenerated with digest fields;
  new tests prove a raw-body signature does not verify.
- **Fix 2 (`40d9171`)** — `Timestamp::parse` round-trips through Unix seconds, so
  impossible dates (29 February in a non-leap year, 31 April) and leap second
  60 are rejected; the revocation cut-off compares numerically.
- **Fix 3 (`21990c6`)** — the NFKC password, the Secret-Key decode buffers, the
  HPKE secret copy and the signing seed are zeroizing.
- **Fix 4 (`7d4931f`)** — the `hpke` and `ak_wrap` vectors are marked
  `kind: "decrypt-only"`; the generator writes only with
  `STUDGE_WRITE_VECTORS=1` and otherwise fails on any drift in the five
  deterministic sections.
- **Fix 5** — documentation: merged statuses, this section, the PR description
  and the dashboard.

### Known gaps and open questions

- New accepted risks: R-0117 (the `test-vectors` feature could be enabled in a
  release build), R-0118 (5-bit check character), R-0119 (HPKE base mode has no
  sender authentication).
- The hybrid X-Wing KEM is not wired (D-0205); Phase 11 should flip
  `KemChoice::XWingMlKem768` — `hpke` 0.15.1 already ships it.
- Zeroization is best-effort: Rust cannot prove that memory was wiped.
- The Argon2 demo takes ~3 s in a debug build; a release build is faster.
- Clarifications recorded for review: fixed-width RFC 3339 timestamps (D-0202)
  and KDF minimums enforced in `derive_muk` with a crate-internal raw path for
  fast unit tests (D-0204). Nothing else deviates from SPEC §4–§5.

## Phase 3 — Vault, op log, storage, import/export

- **Status:** In review
- **Branch:** `phase-03-vault` · **Issue:** #9 · **Milestone:** Phase 3

### What changed

- **Vault model (`core/src/vault`).** 13 item kinds — login, passkey, secure
  note, card, identity, SSH key, plus the seven India templates (Aadhaar, PAN,
  UPI, netbanking, DigiLocker, passport, voter ID). Each kind has a closed field
  template; an unknown or look-alike field name is rejected when an item is
  built **and** when a payload is parsed, which is the R-0114 defence. Secret
  fields keep their last ten values. Payloads are canonical CBOR capped at
  1 MiB. A passkey's PKCS#8 key is validated on the way in, so a corrupt key can
  never reach the vault.
- **Op log (`core/src/oplog`).** SPEC §6.1–§6.9: canonical CBOR ops,
  `op_hash = BLAKE3(body without sig)`, Ed25519 over that hash, a strict parser
  with an exact key set, a `DeviceRegistry` that enforces the certificate **and**
  the revocation cut-off before any signature counts, a DAG that enforces
  parents/duplicate ids/`lamport = 1 + max(parents)`, signed vault heads, and
  `verify_descends`/`check_head_update` that separate a rollback from a fork.
  Materialisation applies the `(lamport, device_id)` rule with the op hash as a
  total tiebreak (D-0310).
- **Account API (`core/src/account`).** `create_account` derives the MUK, wraps
  the Account Key and seals a six-entry key bundle; `unlock` re-opens every entry
  under its own AAD; `UnlockedAccount` certifies and revokes devices, wraps and
  unwraps vault keys, pins heads, re-seals and wipes on `lock`.
- **Storage (`core/src/storage`).** A `LocalStore` trait over ciphertext only,
  with an in-memory store and a SQLite store (native targets only, so the wasm
  build keeps working). No plaintext columns exist; a test reads the database
  file and proves the demo title, password and URL do not appear in it.
- **Export (`core/src/export`).** The `.studgevault` backup is a container of
  records that are already encrypted (D-0307), so it needs no new key or label;
  JSON, CSV and KeePass XML refuse unless `allow_plaintext` is true.
- **Import (`core/src/import`).** Bitwarden JSON and CSV, Chrome, Apple
  Passwords, Dashlane, 1Password `export.data` (D-0304), Proton Pass and KeePass
  2.x XML (quick-xml with DTD/entity/PI rejection and depth caps, D-0302), plus a
  generic CSV mapper. Every importer returns `ImportReport { imported, skipped }`
  where a skip is an enum plus a row index — never file content.
- **Generator and TOTP (`core/src/generate.rs`, `core/src/totp.rs`).** Passwords
  and EFF passphrases with rejection sampling over OsRng and a lower-bound
  entropy estimate (D-0308 for the bundled list); RFC 6238 codes for
  SHA-1/256/512, 6/8 digits, 30/60 s, with strict `otpauth://` parsing
  (D-0309 for short secrets).
- **Demo and dashboard.** `core/examples/vault_tour.rs` and an "Op log" section
  in the preview page that draws the same DAG as a graph.

### How to try it

```powershell
.\x.ps1 "cargo run -p studge-core --example vault_tour"   # the whole phase in one run
.\x.ps1 "cargo test -p studge-core"                       # 241 tests
.\x.ps1 "cd tools/preview && pnpm preview"                # http://localhost:4400, "Op log"
```

### Test results

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | pass |
| `cargo clippy --all-targets --all-features -- -D warnings` | pass |
| `cargo test --all` | **241 passed, 0 failed, 2 ignored** |
| `cargo test -p studge-core --features test-vectors` | pass (7 vector tests) |
| `cargo test --release -- --ignored` | 2 passed (Argon2 KAT, real-parameter account) |
| `cargo deny check` | advisories, bans, licences, sources ok (one pre-existing unused-allowance warning) |
| `cargo build -p studge-core-wasm --target wasm32-unknown-unknown` | pass |
| `pnpm -C tools/preview lint` / `test` | pass, 46 tests |

### Self-attack review

Twenty vectors in `docs/THREAT_MODEL.md` §17; nineteen are blocked by a named
test, and four residual risks are recorded (R-0301 CSV formula injection,
R-0302 unknown XML elements ignored, R-0303 unsupported op kinds fail closed,
R-0304 local file metadata).

### Known gaps and open questions

- **Item keys and per-field records** are implemented in crypto but not written
  yet: v1 ops carry the whole item under the vault's op key (D-0303). Phase 5
  writes `ik`/`item-field` records when sync needs them.
- **`move`, `membership` and `key_rotation`** are rejected in v1 (D-0305); their
  payloads arrive with sharing (Phase 11).
- **Device signing keys** are supplied by the caller and belong in the OS
  keystore, which is Phase 7's job; Phase 3 keeps them out of the synced bundle.
- **CSV export can be interpreted by a spreadsheet** as a formula (R-0301). The
  export is opt-in and labelled, but a safe-for-spreadsheets mode is a follow-up.
- **1PUX needs an unzip step** outside core (D-0304); the CLI should do it in
  Phase 6.
- The KeePass importer drops elements it does not model rather than inventing
  fields (R-0302).

### Follow-ups

- Safe-for-spreadsheets CSV export (R-0301).
- CLI: extract `.1pux` and hand core `export.data` (Phase 6).
- Phase 5: `ik`/`item-field` records and a decrypted in-memory cache.

## Phase 4 — Relay server

- **Status:** In review
- **Branch:** `phase-04-relay` · **Issue:** #10 · **Milestone:** Phase 4

### What changed

- **`studge-relay` endpoints** — all SPEC §7.2–§7.4 routes:
  `POST /v1/register/start|finish` (OPAQUE, account record, first device certificate, KDF floor),
  `POST /v1/login/start|finish` (OPAQUE with dummy exchange for unknown accounts, D-0113),
  `DELETE /v1/sessions/current`,
  `GET|PUT|DELETE /v1/account` (If-Match versioning),
  `POST /v1/devices` (certificate + enrolment proof, D-0107),
  `DELETE /v1/devices/{id}` (signed revocation),
  `POST|GET /v1/vaults/{id}/ops` (append-only, idempotent, paginated),
  `GET|PUT /v1/vaults/{id}/head` (compare-and-swap).
- **`relay/src/extract.rs`** — strict `Session` extractor (Bearer → SHA-256 lookup, expiry, device revocation, tombstone), hex/base64 validators, KDF floor (m≥64 MiB, t≥3, p≥1), `parse_ops` with ±24 h skew check and sorted-unique parents.
- **`relay/src/state.rs`** — wires `RelayStore` + `ServerSetupKey`; `check_rate()`, `load_or_create_setup()` (0600 Unix), `now()`.
- **`relay/src/main.rs`** — thin startup wrapper; background sweeper (expired sessions + tombstones, every 10 min).
- **`relay/src/lib.rs`** (new) — library target; re-exports all modules; `test_helpers::build_app` for integration tests.
- **`relay/migrations/0002_login_states.sql`** — server-side OPAQUE login state table (take-once replay protection).
- **`relay/tests/integration.rs`** (new) — 11 black-box HTTP integration tests: full register/login, wrong password, duplicate account, logout, vault ops push/fetch with pagination, head CAS conflict, vault isolation, malformed inputs.
- **`core/src/crypto/signing.rs`** — `EnrolmentProof` CBOR serialisation helpers and accessors required by `relay/routes/account.rs`.
- **Docs** — `docs/relay-api.md` (all endpoints, examples, Caddy), `docs/relay-asvs.md` (ASVS 4.0 Level 3 walk), `Dockerfile` (multi-stage, non-root), `docker-compose.yml` + `Caddyfile`.

### How to run

```powershell
# Start the relay
.\x.ps1 "cargo run -p studge-relay"
# then http://127.0.0.1:8787/health

# Smoke test
Invoke-RestMethod http://127.0.0.1:8787/health

# Run all tests (including integration)
.\x.ps1 "cargo test --all"
```

### Test results

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | pass |
| `cargo clippy --all-targets --all-features -- -D warnings` | pass |
| `cargo test --all` | **301 passed, 0 failed, 2 ignored** (233 core + 29 relay unit + 11 relay integration + 28 others) |
| `cargo deny check` | advisories ok (RUSTSEC-2026-0387 excepted; see R-0405), bans ok, licenses ok, sources ok |

### Self-attack review

14 attack vectors in `docs/THREAT_MODEL.md §18`; 12 blocked by named tests, 2 require client enforcement (R-0106/107), and 5 new risks recorded (R-0401–R-0405). No critical or high findings.

### Known gaps and follow-ups

- **`relay_tour` demo example** (`cargo run -p studge-relay --example relay_tour`) — planned but not completed due to turn limit.
- **Preview dashboard Relay section** — `status.json` updated but the full relay preview section with live `/health` results was not added to the dashboard in this phase.
- **Postgres feature** is present in `Cargo.toml` but the migrations are SQLite-only; parity is tracked.
- R-0401: no email on lockout (Phase 8). GitHub issue #43.
- R-0403: OPAQUE credential transparency (Phase 13). GitHub issue #44.
- R-0404: identity key transparency (Phase 11). GitHub issue #45.
- R-0405: `crypto-bigint` timing side-channel via `opaque-ke`; excepted in `deny.toml`; upgrade when upstream fixes. GitHub issue #46.

### PR

[#47: Phase 4: studge-relay (zero-knowledge sync relay)](https://github.com/lnstudge/Studge-Pass/pull/47) — awaiting founder review.

### Review fixes

Applied in response to founder review of PR #47:

| Fix | Commit | Detail |
|---|---|---|
| 1 — SQLite advisory (RUSTSEC-2026-0459) | `b4f9175` | Replaced `sqlx 0.9` with `rusqlite 0.41.1` in relay; restored `rusqlite 0.41.1` in core; advisory gone from `cargo deny`. |
| 2 — Proxy IP spoofing | `5110f9f` | Added `trusted_proxies` to `RelayConfig`; `client_ip()` extracts real IP from `X-Forwarded-For` only when TCP peer is trusted; 6 unit tests; Docker compose subnet set. |
| 3 — DECISIONS.md D-0401/D-0402 | `cb92d6c` | Wrote relay crate table (D-0401) and RUSTSEC-2026-0387 call-path investigation (D-0402). R-0405 downgraded from medium to low — ristretto255 hot paths use `curve25519-dalek`, not `crypto-bigint`. |
| 4 — Atomic setup key creation | `d1d407a` | `create_new(true)` + Unix `mode(0o600)` at open; `Zeroizing` bytes; warn on loose perms; `create_dir_all` error propagated. |
| 5 — Cleanup | `9999d83` | Removed `tower_governor`; fixed last garbled `§`; deleted `docs/pr-body-phase04.md`; created `.bob/rules/00-studge-pass.md`. |
| fmt | `f04a597` | `cargo fmt` pass after review fixes. |

**Final counts after review fixes:**
- `cargo test --all -- --include-ignored`: **310 passed, 0 failed**
- `cargo fmt --all -- --check`: pass
- `cargo clippy --all-targets --all-features -- -D warnings`: pass
- `cargo deny check`: advisories ok, bans ok, licenses ok, sources ok
- wasm build (`studge-core-wasm`): pass




## Phase 5 — Sync engine and evil-relay harness

- **Status:** In review
- **Branch:** `phase-05-sync` · **Issue:** #11 · **Milestone:** Phase 5

### What changed

- **Sync engine (`core/src/sync/`).** Five modules:
  - `transport.rs` — `Transport` trait (push/pull/put_head), `SyncError` (12
    variants: `MissingParent`, `RollbackDetected`, `ForkDetected`,
    `HeadReferencesUnknownOp`, `OpVerificationFailed`, `HeadVerificationFailed`,
    `StorageFull`, `MalformedPayload`, `Conflict`, `Io`, `Network`,
    `Unauthorized`), `VaultOps` return type, `NO_HEAD` sentinel.
  - `memory.rs` — `MemoryTransport` with `inject_raw_op` (update-capable for
    tamper tests) and `set_raw_head`; 5 unit tests.
  - `folder.rs` — `FolderTransport` (non-wasm, atomic writes via temp file +
    rename, conflicted-copy tolerance); 3 unit tests.
  - `engine.rs` — `SyncEngine` + `VaultSyncState`; full
    pull → verify → merge → check-head → push → put-head cycle; offline-first
    pending queue (`enqueue`); 4 unit tests.
  - `http.rs` — `HttpRelayTransport` (non-wasm, `reqwest` blocking + rustls-tls
    + json; D-0501); no unit tests (integration only, Phase 6+).
- **Evil-relay harness (`test-harness/`).**
  - `src/fixture.rs` — two-device `Fixture` with `make_op`, `genesis`,
    `engine`, `state1/2`, `two_op_history`, `loaded_dag`.
  - `src/evil_relay.rs` — `EvilRelay` wrapping `MemoryTransport` with 14
    `Attack` variants (Honest, DropOps, ReorderOps, ReplayOldOp, RollbackHead,
    ForkHead, SwapCiphertext, FlipBit, StripSignature, SubstituteDeviceCert,
    WrongVaultId, DowngradeSuite, TruncateOps, GhostHeadEntry) and snapshot
    machinery for rollback tests.
  - `tests/evil_relay_tests.rs` — **14 named evil-relay attack tests** (all
    named `evil_relay_<attack>_is_detected` or `evil_relay_…_is_harmless`) plus
    `offline_device_catches_up`, `two_device_concurrent_edits_converge`,
    `three_device_concurrent_edits_converge`.
  - `examples/evil_relay_show.rs` — coloured terminal table that runs every
    attack variant against a fresh two-op history.
- **Docs.**
  - `docs/DECISIONS.md` D-0501 (transport crate set: reqwest/rustls-tls,
    tempfile).
  - `docs/THREAT_MODEL.md` §19 (18 evil-relay vectors, all with named tests;
    R-0501–R-0503).
  - `sync-transports/` — new workspace crate `studge-sync-transports` housing
    `FolderTransport` and `HttpRelayTransport` (removed from core).

### How to try it

```powershell
# Run all tests (248 core + 36 relay + 18 harness + rest = 344 total)
.\x.ps1 "CARGO_INCREMENTAL=0 cargo test --all"

# Watch the attack table in colour (15 attack variants)
.\x.ps1 "cargo run -p studge-test-harness --example evil_relay_show"
```

### Test results (after review fixes, 2026-11-15)

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | pass |
| `cargo clippy --all-targets --all-features -- -D warnings` | pass |
| `cargo test --all` | **344 passed, 0 failed, 3 ignored** |
| `cargo deny check` | advisories ok, bans ok, licenses ok, sources ok |
| `cargo build -p studge-core-wasm --target wasm32-unknown-unknown` | pass |

### Self-attack review

18 vectors in `docs/THREAT_MODEL.md §19`; 15 blocked by named tests, 1 harmless
(idempotent replay), 2 "Fixed" (pending restore and TOFU); 3 new risks recorded
(R-0501–R-0503), all low.

### Review fixes (PR #54)

Applied in response to founder review of PR #54:

| Fix | Commit | Detail |
|---|---|---|
| Fix 1 — wasm build broken | `a8e772c` | `pub use folder::FolderTransport` in `sync/mod.rs` was unconditional. Gated behind `#[cfg(not(target_arch = "wasm32"))]`. wasm build passes. |
| Fix 2 — reqwest in core | `3125191` | `FolderTransport` and `HttpRelayTransport` moved to new crate `studge-sync-transports`; `reqwest` removed from core; `SyncEngine::sync()` takes `now: Timestamp` parameter (SystemTime panics on wasm32). wasm build clean. |
| Fix 3a — pending ops lost on push failure | `3125191` | Engine drained `pending` before calling `transport.push()`; lost on `Io` error. Queue is now restored before returning. Test: `pending_ops_restored_on_push_failure`. |
| Fix 3b — withheld head silently accepted | `3125191` | Returning `None` head when a pin exists was not an error. Engine now returns `RollbackDetected`. Attack `WithholdHead` added. Tests: `withheld_head_is_detected_when_pin_exists`, `evil_relay_withheld_head_is_detected`. |
| Fix 3c — staged-DAG not atomic | `3125191` | Pulled ops were merged into the committed DAG before head checks; a bad head could not be undone. Stage-then-commit pattern implemented. Test: `fork_in_staged_ops_leaves_dag_unchanged`. |
| Fix 3d — TOFU auto-cleared | `3125191` | TOFU flag was cleared on first sync; must stay `true` until `confirm_head()` is called by the UI layer. `VaultSyncState::confirm_head()` added. Test: `is_tofu_true_until_confirm_head_is_called`. |
| Fix 3e — concurrent cursor incomplete | `3125191` | Pull cursor used `heads().into_iter().next()` (first head only), missing concurrent branches. Now uses all heads (cursor = min hash). Test: `sync_with_two_concurrent_heads_fetches_all_ops`. |
| Fix 4 — missing named tests | `3125191` | `ForkHead`, `DropOps`, `WrongVaultId` attacks had no dedicated named tests. Added: `evil_relay_fork_head_is_detected`, `evil_relay_drop_ops_is_detected`, `evil_relay_wrong_vault_id_is_detected`. |
| Fix 5 — D-0501 status | `d008c82` | D-0501 incorrectly said "Approved by founder". Rewritten with "Status: Proposed" and correct `studge-sync-transports` crate layout description. |
| THREAT_MODEL §19 | `de54f61` | 18-row attack table (up from 14); review-fix table added; row 13 changed from "Harmless" to "Blocked" (withheld head with pin now errors). |
| Fix 6 — pull cursor race | `6b29e94` | `last_pull_cursor` field added to `VaultSyncState`; cursor is now the hash of the last op returned by `transport.pull` (relay order, SPEC §7.4), never a DAG tip. Cursored pulls that fail with `HeadReferencesUnknownOp` or `MissingParent` retry once with `cursor=None`. Tests: `concurrent_push_race_does_not_strand_ops`, `lost_cursor_refetches_from_start`. |

### Known gaps and follow-ups

- **`HttpRelayTransport` integration test** — requires a live relay; deferred to
  Phase 6 (CLI). The unit structure is tested indirectly through `MemoryTransport`.
- **`FolderTransport` is not yet wired to any user-facing component** — arrives
  in Phase 9 (desktop local storage).
- Phase 11 will add `ik`/`item-field` records and a decrypted in-memory cache
  (Phase 3 follow-up).
- R-0501 pull-proof mechanism deferred to Phase 13.
- D-0501 is **Proposed** (not yet approved by founder): `studge-sync-transports`
  crate with `reqwest 0.12 + rustls-tls + json` and `tempfile 3.x`.

## Security relay fixes (branch security-relay-fixes, PR #57)

- Fixed R-0601 cross-account vault access: vault ids globally owned, ops scoped to
  (account_id, vault_id), migration 0003, 404 on foreign push.
- Fixed R-0602 vaults-per-account cap (100, 413).
- Fixed R-0603 rate-limit audit expiry, table cap, hashed identities.
- Fixed R-0604 HttpRelayTransport requires accepted count.
- Fixed R-0605 strict hex/base64, corrupt account record error, removed
  log_ip_addresses.
- Proposed D-0601 (100 devices per account, 413).
- Tests: relay 39 passed, integration 14 passed (incl. 3 cross-account), sync
  transports build. cargo deny, clippy, fmt green.


## Lockfile advisory fixes (branch fix/lockfile-advisories)

- Bumped locked deps to patched versions: url 2.5.8→2.5.9 (RUSTSEC-2026-0592),
  serde_json 1.0.154→1.0.157 (RUSTSEC-2026-0649/0650/0659), curve25519-dalek
  5.0.0→5.1.0 (RUSTSEC-2026-0620), form_urlencoded 1.2.2→1.2.3; de-yanked
  serde/serde_core/serde_derive 1.0.230, ecdsa 0.17.1, pin-project-lite 0.2.19;
  cross-spawn 7.0.6→7.1.2 (npm GHSA advisories).
- RUSTSEC-2026-0620 still flags curve25519-dalek 4.1.3 (via opaque-ke 4.0.1 /
  voprf 0.5.0, no semver-compatible fix): added a justified ignore in deny.toml —
  the AVX-512 backend is not compiled in our build (no simd feature enabled).
- cargo deny check: all ok. pnpm audit --audit-level high: exit 0 (2 moderate
  remain, below the CI gate). cargo test --workspace: 351 passed.

## Relay rate-limit fixes (branch fix/relay-rate-limits)

- R-0603 hardening: the audit-table cap now only evicts buckets whose window has
  closed (`cap_audit_table(cap, cutoff)`), so a flood can no longer reset other
  users' active login limits; a per-identity cap (`cap_identity_counters`, 8
  buckets) bounds growth from a single client. Windows clamped to 24 h.
- R-0608: `login/start` parses the account id and keys the per-account limit on
  canonical lowercase hex, so case variants share one bucket.
- R-0609: half-finished OPAQUE login states get a TTL
  (`login_state_ttl_seconds`, default 900 s, TOML `[rates]` /
  `STUDGE_RELAY_LOGIN_STATE_TTL_SECONDS`), enforced on read and by the sweeper.
- Regression tests: `the_table_cap_never_evicts_active_limits`,
  `per_identity_cap_bounds_one_identity_only`,
  `expired_login_states_are_rejected_and_purged` (relay unit),
  `login_rate_limit_ignores_account_id_case` (HTTP integration).

## PR #68 review fixes (branch fix/relay-rate-limits)

- `login/start` now checks the per-IP limit before the per-account limit, so a
  rate-limited IP gets 429 before any account bucket is inserted (audit table
  can no longer grow one row per request from a rotating flood).
- `cap_identity_counters` matches its prefix as an exact primary-key range
  (`>= prefix AND < prefix+1 byte`) instead of `LIKE`, so SQLite uses the index
  and `login:eve:` can never match `login:eve2:`/`login:evf:`.
- Table-wide audit housekeeping (`purge_expired_counters`, `cap_audit_table`)
  moved from the request path into the 10-minute sweeper; the per-identity cap
  stays on the request path.
- Tests: `ip_rate_limit_fires_before_account_buckets_are_created` (integration),
  `the_per_identity_cap_range_is_exact` (unit).

## Phase 6: command-line client (in progress)

- Added studge CLI with clap subcommands: init, unlock, lock, status, list, get, totp, generate, health, and stubs for the remaining commands.
- init creates an account, certifies the first device, creates a default vault, stores the bundle and vault key in SQLite, writes a recovery kit, and stores the password and Secret Key in the OS credential store.
- get copies a field to the clipboard and clears it after 30 s; printing requires --print.
- Tests: cargo test --all, clippy -D warnings, fmt, deny, wasm build all pass.
- Known gaps: add/edit/rm/sync/import/export/devices/config not yet fully implemented; recorded as follow-ups.
## Phase 6 review fixes

- Removed master password storage; session now seals Account Key under a random
  session key with authenticated expiry. lock keeps the Secret Key.
- Clipboard clearing moved to a detached child process with hash compare.
- Removed STUDGE_PASSWORD; added --password-stdin.
- keyring uses platform-native backends only; cargo deny passes with no new
  ignores.
- Rate-limit purge window 1 hour, cap 100,000.
- Added D-0602, D-0603, D-0604 (Proposed).
## Phase 6 review fixes, round 2

- Added cli/tests/integration.rs (5 integration tests) plus a unit test for
  clipboard hash compare. studge test count now 1 unit + 5 integration.
- Clipboard clearer reads key+hash from stdin; no secret on command line.
- session.rs: removed unwrap, validated account_id, Zeroizing buffers, AK
  returned as Zeroizing<[u8;32]>.
- Updated PROGRESS and THREAT_MODEL.
## Review fixes, round 3

- Added test-keystore feature (file-backed store) and compile_error in release.
- load_session takes now parameter.
- Added 5 session unit tests + fixed integration tests.
- Empty password returns "empty password" error.
- Added .commandcode/ to .gitignore.
## Review fixes, round 4

- Fixed integration tests per founder review.
- add login now prompts or reads password via --password-stdin.
- Empty password returns "empty password".
- .gitignore final newline.

## Phase 7 shell — desktop app foundation (branch phase-07-desktop-shell)

- `desktop/src-tauri`: Tauri 2 crate (`studge-desktop`) with a testable
  `api.rs` (init/unlock/lock/status/list/reveal/copy) over studge-core, OS
  keyring for Secret Key + password (test-keystore feature for tests),
  strict CSP in `tauri.conf.json`, capability limited to core defaults.
- `desktop/`: React + TS + Vite shell — onboarding (Secret Key shown once),
  unlock, vault list, item detail; clipboard copy with a 30 s auto-clear
  countdown; secrets wiped from React state on lock.
- Tests: `cargo test -p studge-desktop --features test-keystore` (3 tests:
  full init→unlock→list→lock flow, wrong-password rejection, double-unlock
  refusal, locked reveal); vitest state-machine tests; `pnpm -r lint/test`.
- CI: `desktop-installer.yml` builds the Windows installer on tags (actions
  pinned to SHAs); ci.yml gained the desktop test-keystore step.
- Also fixed on this branch: `deny.toml` license allowlist lost MPL-2.0 /
  Unicode-DFS-2016 during the Phase 6 rebase — restored (tauri's cssparser
  needs MPL-2.0).
- Known gaps: Phase 6b design system still owed (interim tokens in
  `desktop/src/styles/tokens.css`); no live `tauri dev` on machines without
  WSL/GUI — verified via `vite build` + vitest here, GUI smoke deferred;
  sync/import/export/devices screens not wired yet.

## R-0704 zeroize fix + desktop hardening (branch fix/r0704-zeroize-desktop-hardening)

- Core: `cbor::parse_map` now moves entries out of the parsed map (no clone);
  new `cbor::wipe_value`/`wipe_entries` zeroize every Text/Bytes in a parsed
  tree, and `cbor::WipedEntries` wipes them on drop on every exit path.
  `Item::from_payload_bytes` parses into `WipedEntries`. `Item.tags` is now
  `Vec<Zeroizing<String>>` (`tags()` returns `Vec<&str>`), and
  `Item::to_payload_bytes` returns `Zeroizing<Vec<u8>>`. Strict-CBOR checks
  (duplicate keys, non-text keys, size limits) unchanged.
- Tests: `cbor::tests::wipe_value_zeroizes_nested_text_and_bytes` (nested tree
  fully wiped), item CBOR round-trip still byte-identical, desktop
  `second_unlock_is_refused_without_reading_the_store` (second `unlock`
  returns `AlreadyUnlocked` before touching keyring/config/store —
  `api::unlock` now checks the session first; race re-check kept before
  insert).
- Desktop hardening: Tauri 2 isolation pattern (`app.security.pattern` +
  `desktop/isolation/{index.html,isolation.js}`, `tauri`/`tauri-build`
  `isolation` feature) — the sandboxed frontend can only invoke the 7 app
  commands via `__TAURI_ISOLATION_HOOK__`; CSP `connect-src 'self'`
  (relay origin removed, the shell never fetched it), `frame-ancestors
  'self'` (isolation iframe), capability description updated, devtools note
  in `desktop/README.md`.
- THREAT_MODEL: R-0704 Open -> Mitigated (residual copies documented),
  R-0701/R-0702 updated, new R-0705 (isolation allowlist), R-0706 (CSP),
  R-0707 (devtools).
- Checks: cargo fmt --check, clippy --workspace --all-targets -D warnings,
  cargo test --workspace, cargo test -p studge-desktop --features
  test-keystore, cargo deny check, pnpm -r lint, pnpm -r test, pnpm audit.
- Known gaps: no live `tauri dev` smoke on this machine (no GUI run here);
  isolation hook verified by build-time validation + command inventory, not
  by a running window. Residual plaintext copies: AEAD-open payload buffer,
  JS strings after reveal/copy (R-0702/R-0704).

## Phase 6b — design system and brand (branch phase-06b-design-system)

- `docs/DESIGN.md`: teardown of 1Password / Bitwarden / Proton Pass /
  Dashlane / Apple Passwords and the Studge Pass brand brief + self-critique
  (5 weakest points, fixes listed).
- `/design` = `@studge/design` pnpm workspace package:
  - tokens sourced in JSON (`tokens/base.json`, `light.json`, `dark.json`),
    generated by Style Dictionary (`tokens/build.mjs`) into CSS variables
    (light `:root`, separately-designed dark `[data-theme="dark"]` +
    prefers-color-scheme), TS constants (`src/generated/tokens.ts`) and
    Jetpack Compose files (`compose/`); deep-teal primary, warm neutrals,
    semantic good/warning/critical, dataviz set, 8-pt spacing, radius,
    elevation, motion, z-index, breakpoints incl. 360px popup.
  - Bundled OFL fonts (Figtree + Noto Sans Devanagari/Bengali/Tamil/Telugu,
    licence files included) — no runtime font requests.
  - Brand: `brand/logo.svg` + `wordmark.svg` (deep teal, no purple).
  - Component library on Radix primitives + Lucide, styled only from tokens:
    Button/IconButton, Field/Input, Select/Checkbox/Switch/Tabs,
    Dialog/Sheet/Toast/Tooltip/Menu, Badge, Banner, Card, Skeleton,
    EmptyState, PasswordField (reveal + strength), CopyButton (30 s
    countdown), TotpCode (RFC 6238 via WebCrypto), MonogramAvatar (local
    only), VaultListRow, ScoreRing, ProgressBar.
- Quality gates: 56 vitest tests (WCAG contrast AAA body/AA UI/3:1 borders,
  no-raw-HTML source scan, XSS payload tests, RFC 6238 vectors); Storybook 11
  with a11y addon + light/dark toolbar, all components + 8 page mockups at
  desktop and 360px; Playwright 48 story/theme combos = snapshots
  (`design/visual/__snapshots__`) + zero serious/critical axe violations +
  gallery in `docs/screenshots/phase-06b/`.
- Desktop shell migrated onto `@studge/design`; interim
  `desktop/src/styles/tokens.css` deleted.
- CI: new `design` job (ubuntu+windows): pnpm -r lint/test, design build,
  storybook:build, Playwright visual+axe on windows (snapshots are win32).
- THREAT_MODEL: R-0708 (UI XSS), R-0709 (clickjacking), R-0710 (secrets in
  DOM/logs).
- Checks: cargo fmt --check, clippy -D warnings, cargo test --workspace,
  cargo deny, pnpm -r lint/test, pnpm audit, playwright 48/48.
- Known gaps: app empty state has no add-item CTA yet (no such command);
  dark theme follows OS only (no in-app toggle yet); visual snapshot
  baselines are win32 (CI runs Playwright on windows-latest).

## Phase 7 — desktop vault flows (branch phase-07-desktop-flows)

- Rust API (`desktop/src-tauri/src/api.rs` + `commands.rs`): Session now
  carries `device_id`/`device_seed` (stored in the OS keyring at init, loaded
  at unlock, zeroized on lock — `keystore.rs`). 18 IPC commands total:
  init_account, unlock, lock, status, templates, list_items, item_view,
  add_item, update_item, delete_item, generate_password, import_items,
  list_devices, totp_code, get_settings, set_settings. Op-log writes mirror
  the CLI (`VaultCtx`/`commit_op`/`refresh_items`, `VaultHead::create`).
- Import: the webview has no fs permission; file content is passed as a
  string to `import_items` and parsed in Rust by the strict core importers
  (csv, bitwarden, bitwarden-csv, 1password, chrome, dashlane, proton, apple).
- TOTP: `totp_code` computes the RFC 6238 code in Rust; only the 6-digit code
  + seconds-remaining cross IPC. `generate_password` uses core's generator.
- Isolation: `desktop/isolation/isolation.js` allowlist extended to exactly
  these 18 commands; anything else throws (R-0711).
- Frontend (`desktop/src/`): screens VaultList (search + keyboard nav),
  ItemDetail, ItemEditor, Generator, Import, Devices, Settings; rewritten
  `lib/api.ts` wrappers and `lib/state.ts`; i18n via i18next with `en` +
  `hi` (Devanagari) resources, local files only; App shell with nav bar,
  theme toggle, auto-lock timer. All UI built from `@studge/design` only.
- Tests: desktop Rust flows tests (5 new: add/edit/delete round-trip,
  import, generator, totp, settings — `cargo test -p studge-desktop
  --features test-keystore`, 9/9); vitest 9/9 (incl. 4 new state tests);
  Playwright desktop smoke 2/2 (onboarding renders, no console errors,
  dark theme); design flows 16/16 (8 Phase 7 mockups x light/dark, axe zero
  serious/critical) with gallery in `docs/screenshots/phase-07/`.
- CI: design job on windows also runs the desktop Playwright smoke.
- THREAT_MODEL: R-0711 (18-command allowlist), R-0712 (import parsed in
  Rust, no fs in webview), R-0713 (TOTP in Rust), R-0714 (i18n/settings
  non-secret), R-0715 (device seed stays in keyring/Rust).
- Known gaps: no live `tauri dev` GUI smoke on this machine (verified via
  vite build + Playwright against the web build); sync with the relay is
  still driven by the CLI, not from the desktop UI; Hindi strings validated
  for script coverage but not reviewed by a native speaker.

## Phase 8 — browser extension, passwords (branch phase-08-browser-extension)

- `core/src/vault/matching.rs` (new): PSL-based URL matching
  (`host_of`/`registrable_domain`/`entry_matches`/`matching_items`) using the
  statically embedded PSL (`psl` 2.1.276, D-0801; cargo-deny green).
  exact-host default + scheme equality, base-domain via registrable domain,
  starts-with; unit tests + proptest (suffix-confusion property).
  `core` gained a wasm-only `js-sys` dep so `Timestamp::now()` reads
  `Date.now()` on wasm32 (native unchanged).
- `core-wasm`: full session API over plain serde types (native-testable
  `*_inner` fns + wasm-bindgen wrappers): init/unlock/lock/status,
  list/search/matches_for_url/item_view/reveal_field, add/update/delete,
  generate_password, totp_code, import_items, export/import_store
  (ciphertext snapshot for `chrome.storage.local`). 3 native tests.
- `extension/` (new `studge-extension` pnpm package, MV3 + TS + Vite +
  webextension-polyfill, builds to `dist/chrome` + `dist/firefox`):
  - Minimal permissions: `storage alarms contextMenus commands activeTab
    idle`; no host_permissions, no scripting, no externally_connectable;
    CSP `script-src 'self' 'wasm-unsafe-eval'; object-src 'none'`.
  - Background worker holds the unlocked session (wasm); auto-lock via
    `chrome.idle` + 1-min alarms tick + manual lock.
  - Content script (isolated world, IIFE bundle) detects login/signup/
    change/multistep forms and fills only on a validated fill message;
    renders zero UI into the page (DEF CON 33).
  - One `onMessage` listener validates sender.id (+ tab/frameId/origin
    for content messages); a frame only gets secrets for its own origin
    (matched in Rust); cross-origin iframe fill requires confirmation.
  - Popup (React + `@studge/design` only): onboarding, unlock, matches
    for the current site (full ASCII host shown), search, item detail
    with reveal/copy, generator, TOTP (code computed in Rust), save-after-
    submit prompt (password never crosses into the popup), settings
    (auto-lock, remember-keys, theme).
- Tests: 14 vitest (form detection on fixture HTML incl. shadow-safe
  visibility, sender validation), core-wasm 3 native tests, core
  matching 8; Playwright E2E with the unpacked extension in Chromium
  against a local fixture site (onboarding → save → fill happy path,
  phishing host gets zero matches, clickjacking overlay proves no fill):
  3/3 pass. Screenshots light+dark in `docs/screenshots/phase-08/`.
- CI: new `extension` job (windows): rust wasm target + wasm-bindgen-cli
  0.2.130, pnpm lint/test, build chrome+firefox, Playwright E2E.
- THREAT_MODEL: R-0801..R-0806 + 10-point self-attack review.
- Known gaps / follow-ups: relay sync from the extension (needs a
  fetch-based `Transport` + OPAQUE client in wasm — same gap as the CLI);
  inline extension-origin iframe menu (off in Phase 8 per plan);
  passkeys/CXF are Phase 9; Firefox E2E not automated (chrome-only
  Playwright); no store listing yet.

## Phase 9 — passkeys in the extension + FIDO CXF (branch phase-09-passkeys-cxf)

- `core/src/webauthn.rs`: ES256 (p256) authenticator — authenticatorData,
  COSE keys, "none" attestation (ciborium), DER assertion signatures,
  HMAC-SHA-256 PRF (RFC 2104 on sha2, D-0902), rpId-vs-origin validation
  against the embedded PSL (https-only, loopback exception). Fixed AAGUID
  (D-0901), signCount 0 for synced keys (D-0903), per-credential PRF secret
  (D-0904). 9 unit tests incl. RFC 4231 HMAC vector and rpId rules.
- `core-wasm`: `rp_id_allowed` / `passkeys_for_rp` / `create_passkey` /
  `sign_assertion` / `export_cxf` / `import_cxf`; Passkey template gains a
  hidden `prf_secret` field. Native integration tests for the full flow.
- Extension: MAIN-world `injected.js` wraps `navigator.credentials.create/get`
  for publicKey requests; the background builds clientDataJSON from the
  browser-reported sender origin, validates rpId in Rust core, honours
  allow/excludeCredentials, and requires an explicit pick in the
  extension-owned picker window (`popup.html?picker=1`). UV-required and
  zero-match requests fall back to the platform authenticator. PRF/hmac-secret
  supported. `userVerification` is never faked (R-0905).
- CXF v1.0 import/export (`core/src/export/cxf.rs`, `core/src/import/cxf.rs`),
  HPKE-sealed to the account identity key as the interim until CXP is final
  (D-0905); popup settings gain Export/Import CXF.
- Tests: 20 vitest; Playwright 7/7 incl. register+sign-in against a local
  test RP (@simplewebauthn/server on 127.0.0.1:8903) and the phishing case
  (rpId "localhost" from 127.0.0.1 rejected, no picker). Screenshots in
  `docs/screenshots/phase-09/`.
- Try it: `pnpm --filter studge-extension build:chrome`, load
  `extension/dist/chrome` unpacked, then open http://127.0.0.1:8903/rp.html
  (server: `node extension/scripts/fixtures-server.mjs`) — the page decodes
  each request/response (clientDataJSON, authenticatorData flags, rpIdHash).
- Manual checklist (not automated): webauthn.io and passkeys.io — register
  and sign in with a Studge Pass passkey in a real browser; confirm the
  picker shows the correct origin/rpId and that a second device gets the
  passkey after relay sync.
- Known gaps / follow-ups: relay sync from the extension (same gap as the
  CLI); conditional-mediation autofill UI shows the picker window rather than
  the browser's native autofill (needs no extra permission, documented);
  Firefox E2E not automated; CXP (JWE) export when the draft stabilises.

## Phase 10 — Passkey-aware security dashboard (SPEC §8)

- **Status:** In progress (branch `phase-10-health-dashboard`, 8 commits, not pushed)
- **Branch:** `phase-10-health-dashboard` · **PR:** not opened yet (ask first)

### What changed

- **Core scoring (`core/src/health/`):** findings per item (breached, weak,
  reused, old, no-2FA, passkey-capable-password-only, fallback-password,
  passkey-elsewhere), weights w from tags/kind, protection p per SPEC §8.1,
  score = round(100 · Σw·p / Σw) half-up, ranked action queue w×(1−p),
  recovery roots (email/phone grouping + provider/carrier class). zxcvbn 3.1.2
  for strength; keyed-BLAKE3 (per-unlock random key, memory-only) for reuse.
  16 health unit tests.
- **HIBP (opt-in, D-1001):** `sha1 0.11.0` added solely for the 5-hex prefix;
  only those 5 chars cross the `BreachLookup` trait (pinned by test);
  `Add-Padding: true`, HTTPS-only fixed endpoint, UA `studge-pass`, 10 s
  timeout, 128 KiB streamed cap, strict response parse, constant-time match.
  Desktop client: `sync-transports::HibpLookup` (reqwest) with loopback
  mock-server tests. Extension: `extension/src/lib/hibp.ts` fetches in the
  background worker, permission-gated (`optional_host_permissions`), strict
  parse/match in Rust core via `hibp_parse_range`/`hibp_match`; 4 vitest with a
  stubbed fetch assert the wire shape. Results cached as one AEAD envelope
  (record type `hibp-cache`, new label `studge/v1/hibp-cache`) in the vault
  store meta, 7-day TTL, pruned on read, wiped on disable; tamper = hard error.
  Off by default everywhere (desktop Settings, extension DEFAULT_SETTINGS,
  fixtures).
- **Signed site dataset (D-1002):** `tools/build-sites.mjs` compiles
  2factorauth/twofactorauth @ `04cbdd2` (MIT, 2577 entries) into a 210 KB
  Ed25519-signed JSON (`core/data/sites-v1.json`), embedded and verified on
  load with a hard error; canonical bytes pinned cross-language by a unit
  test; CI verifies the embedded file against `SITES_SIGNING_PUBLIC_KEY`.
  Currently signed with a marked DEVELOPMENT key — the founder generates the
  real key outside the repo (`node tools/build-sites.mjs genkey`) before
  release. passkey flag = upstream `u2f`/`webauthn` heuristic (documented).
- **Apps:** desktop `health_report` Tauri command (allowlist now 19 commands,
  R-0711 updated) + Health screen; extension popup Health tab + Settings
  toggle that requests the pwnedpasswords permission on user gesture. Shared
  presentational `HealthDashboard` in `@studge/design`; i18n en+hi.
- **Tests:** core 287 passed (16 health), core-wasm 7, sync-transports 8,
  desktop shell 6 (incl. health scoring + HIBP default-off + cache wipe),
  extension vitest 24, desktop vitest 11 (incl. XSS), design vitest 64,
  preview 46, Playwright health spec 9/9 (screenshots light+dark in
  `docs/screenshots/phase-10/`, axe clean, hostile title inert).
- **Checks:** cargo fmt clean, clippy -D warnings clean, cargo test workspace
  green, cargo deny clean, pnpm -r lint/test green, pnpm audit 0 findings.
- **wasm size:** 2.64 → 5.73 MiB (zxcvbn frequency lists + 210 KB dataset);
  recorded as accepted risk, revisit if load time hurts.
- **Docs:** THREAT_MODEL R-1002…R-1008 + Phase 10 self-attack review (12
  attacks, each with its blocking test); DECISIONS D-1001/D-1002; SPEC §8.3;
  preview status.json for phase 10 with the demo score breakdown
  (seed 10, 40 fake accounts → 48/100).

### Try it

- `pnpm --filter @studge/design storybook` → "Phase 10 / Health dashboard"
  (demo vault, breach-check-on, empty, hostile-title stories).
- Desktop: `pnpm --filter studge-desktop tauri dev` → nav → Health.
- Extension: `pnpm --filter studge-extension build:chrome`, load
  `extension/dist/chrome` unpacked → shield icon in the popup.
- Dataset re-sign (founder, private): `node tools/build-sites.mjs genkey`,
  then `STUDGE_SITES_SIGNING_KEY=<seed> node tools/build-sites.mjs build --from <twofactorauth @ 04cbdd2> --expect-sha 04cbdd2a85a47086890b6f939be5d3042ca4a822`.

### Known gaps / follow-ups

- Real dataset signing key must be generated by the founder and swapped in
  (constant + `core/data/sites-v1.json`) before release; dev key is marked.
- Extension sends the browser UA on HIBP (fetch forbids custom UA); Add-Padding
  mitigates (R-1005, accepted).
- Relay sync from the extension remains a follow-up (same as CLI).
- `passkey` dataset flag is a u2f heuristic; a curated overlay can extend it
  later through the same signed pipeline.

## Phase 11a — sharing protocol, capabilities and key transparency (branch phase-11a-sharing-protocol)

- **Status:** In progress (local commits on top of `fa145e9`, not pushed)
- **Scope (Part A = protocol only; UI is Part B, branch `phase-11b-sharing-ui`):**
  SPEC §9 rewritten end-to-end; DECISIONS D-1101..D-1108; THREAT_MODEL
  R-1101..R-1112 + Phase 11 self-attack review (14 attacks, each with its
  blocking test).

### What changed

- **Core (`core/src/kt.rs`, `core/src/share/`):** RFC 9162 Merkle log
  (generator + verifier validated for all pairs 1..=9), `KtEntry` (signed
  identity keys incl. X-Wing pubkey), `Sth` + `PinnedSth` with rollback
  refusal (`SthRollbackRejected`), inclusion/consistency verify;
  owner-signed `Capability`/`SignedCapability`, `MembershipView` with
  `enforce_op` (non-member `NotAMember`, viewer write and non-owner
  membership/rotation `RoleViolation`, epoch rollback
  `MembershipRollback`), membership/rotation op builders, per-epoch
  `EpochKeys`, X-Wing share-wraps (`v1-xw-d06`, draft-connolly-cfrg-xwing-kem-06
  KAT pinned) with member+epoch-bound HPKE info and vault AAD, symmetric
  safety codes (exact §9.4 encoding + KAT), MAC-based invites (256-bit
  code never sent to the relay; `Acceptance` = account + fingerprint +
  HMAC; base32 display round-trip `InviteCode::from_display`).
- **Relay:** migration 0004 (`vault_members` access-control-only,
  `invites`/`invite_acceptances` with single-use + 5-attempt cap, `kt_entries`
 /`kt_sths` append-only); routes `POST /v1/keys`, `GET /v1/keys/:id`,
  `GET /v1/kt/sth`, `GET /v1/kt/consistency`, `POST /v1/invites/:id/accept`,
  `GET /v1/invites/pending`, `POST /v1/invites/:id/consume`,
  `PUT /v1/vaults/:id/members`; STHs signed by a log key loaded from
  `KT_LOG_KEY_PATH` (main fails closed if missing; tests use an in-memory
  key); vault routes are member-aware (`vault_access`, members push under
  the owner's account, D-1104); 410 `Gone` for consumed/expired invites;
  new rate limits `kt-write-account`, `invite-accept-ip`.
- **CLI:** `studge share invite|accept|verify|safety-code|list|add|remove`.
- **core-wasm:** `share_kt_entry_publish`, `share_safety_code`,
  `share_invite_create`, `share_acceptance`, `share_verify_acceptance`,
  `kt_verify_inclusion`, `kt_verify_consistency` (wasm32 build green).

### Tests

- core: 317 lib tests green (share/kt modules incl. KATs); harness
  `test-harness/tests/sharing_attacks.rs`: 8 adversarial tests (key
  substitution, STH rollback, forked log, forged capability, membership rules,
  removed-member post-rotation, rotation replay, invite MAC).
- relay `tests/sharing.rs`: 5 HTTP tests (KT append/lookup/proofs verify,
  foreign-entry and bad-sig 400, invite 5-attempt 429 + single-use 410 +
  no-code-in-rows, forged/expired invite 400/410, members owner-signature +
  member push/read + stranger 404).

### Checks

- cargo fmt clean; clippy --workspace --all-targets -D warnings clean;
  cargo test --workspace green; cargo deny clean; cargo audit identical to
  main baseline (2 known advisories, no new ones); wasm32 release build green.

### Known gaps / follow-ups

- Part B (desktop/extension sharing UI) on `phase-11b-sharing-ui` after this
  merges.
- KT log key in production comes from `KT_LOG_KEY_PATH`; the pinned
  `KT_LOG_PUBLIC_KEY` constant in core is a DEVELOPMENT key — the founder
  must generate the real relay log key and ship its pubkey with clients
  before release (same pattern as the sites dataset key, D-1002).
- R-1110 (withheld ops/entries) stays Accepted: detectable, never silent.

## Phase 11b — sharing UI: invites, safety codes, KT viewer (branch phase-11b-sharing-ui)

- **Status:** pushed as `phase-11b-sharing-ui`, PR #81 open (head `38d3b1e`) — not merged
- **Scope (Part B = UI per docs/planning/prompts/11-sharing.md):** desktop
  Share screen + 8 new Tauri commands, extension popup Share panel + worker
  messages, @studge/design sharing components (QrCode, InviteCard,
  SafetyCodePanel, MembersList, KtLogViewer), preview demo section, en/hi
  i18n. DECISIONS D-1109 (qrcode@1.5.4 pinned, code-only QR rule).
  THREAT_MODEL R-1113..R-1121 + Phase 11b self-attack review (12 attacks).

### What changed

- **Design system:** `design/src/components/QrCode.tsx` renders the module
  matrix as SVG rects only (no script/foreignObject); `Sharing.tsx` =
  InviteCard (code-only QR + two-channel banner: link and code travel by
  different apps), SafetyCodePanel (side-by-side compare, match chip),
  MembersList, KtLogViewer; stories + 11 vitest incl. XSS payloads, a
  qrcode-import spy proving the QR encodes the code and never the link, and
  a fake-timer test for the 30 s clipboard auto-clear on copied codes.
- **Desktop:** `share_kt_entry`, `share_invite_create`, `share_build_acceptance`,
  `share_verify_acceptance`, `share_safety_code`, `share_overview`,
  `share_add_member`, `share_remove_member` commands; Share screen with a
  blocking warning until the safety code is confirmed (accept never
  auto-accepts); `desktop/isolation/isolation.js` allowlist 19 -> 27 — found
  missing in this phase and locked by `desktop/tests/isolation.test.ts`,
  which parses `lib.rs` and `isolation.js` and asserts the sets are equal;
  13 share-XSS vitest + 3 isolation vitest; en/hi i18n `share.*` keys.
- **Extension:** 5 share messages in the worker calling the wasm exports,
  popup Share panel (invite shows link and code separately with the
  different-app warning; accept disabled until the safety-code checkbox);
  `StatusView.vault_id` added to core-wasm; wasm bindings regenerated
  (`share_*`/`kt_verify_*` exports); 2 share-panel vitest.
- **Preview:** `tools/preview/src/share-demo.ts` renders
  `docs/preview/demo-phase-11.json` (two DEMO ONLY accounts, safety codes
  side by side, KT log with highlighted proof leaf, invite card with
  code-only QR) using textContent-only helpers; links follow-up issue #80.
- **Demo:** `cargo run -p studge-core --example share_tour` prints the whole
  sharing flow with FAKE deterministic data (DEMO ONLY).

### Tests

- design 11 sharing tests, desktop 13 share-XSS + 3 isolation, extension 2
  share-panel; full workspace suites green (see docs/preview/status.json).

### Known gaps / follow-ups

- Relay submission of invites/KT entries from desktop and extension is
  follow-up **issue #80**; the CLI already does the full relay round-trip.
  The UIs produce/consume payloads locally.
- KT log key: `KT_LOG_PUBLIC_KEY` is still the marked DEVELOPMENT key —
  see the pre-release checklist below (same pattern as the sites key).
- The FAMILY_CARETAKER template is compiled-in core data surfaced through
  the existing `templates` command; no extra UI was invented for it.

## Phase 12a — recovery and emergency access protocol (branch phase-12a-recovery-protocol, Refs #19)

SPEC §10 rewrite + side-edits, DECISIONS D-1201..D-1208, THREAT_MODEL
R-1201..R-1210 (R-0111 → Mitigated) landed in the first commit; this phase
implements the protocol end to end. The relay stores only ciphertext blobs.

- **Core** (`core/src/recovery/`, `core/src/emergency/`): 2-of-3 XOR split with
  constant-time combine (D-1201); owner-signed recovery policy with monotonic
  epoch (D-1206); recovery request + local 10-digit confirmation code
  (BLAKE3-XOF over the canonical CBOR, constant-time check, never sent to the
  relay, code gate first in `Approval::build` — D-1203, R-1201); guardian
  approvals re-sealed to the request key, two distinct guardians required
  (R-1204); `finish_recovery` unwraps the AK as a hard error on any AEAD
  failure; signed cancellation + `RecoveryCompletion` for the OPAQUE
  re-registration gate (R-1210); new Secret Key at completed recovery (D-1204);
  lockout guard (D-1208); vault-scoped emergency grants sealed with X-Wing
  `v1-xw-d06`, bound to vault+epoch+grant id, re-wrap on rotation, 1–30 d
  waiting period (D-1205, R-1206/R-1207). New labels `RECOVERY_AK`,
  `RECOVERY_CONFIRM`, `RECOVERY_POLICY`; new `RecordType::RecoveryEnvelope` /
  `EmergencyGrant`; `#![forbid(unsafe_code)]`, strict CBOR, redacted Debug.
- **Relay**: migration 0005 (recovery_policy/envelope/shares/requests/
  approvals/cancellations, emergency_grants/requests/vault_access) + routes
  under `/v1/recovery/*` and `/v1/emergency/*`; unauthenticated request creation
  with per-IP (10/h) and per-account (5/h) limits, one active request per
  account, uniform `202` for unknown accounts, 7-day TTL sweeper (R-1209);
  approvals released only after the 72 h window and never when cancelled
  (R-1202); emergency release is the only path and only after `release_at`
  (R-1206); `register/finish` for an existing account requires a signed
  `RecoveryCompletion` for a completed, uncancelled request, then replaces
  credentials and revokes sessions (R-1210); injectable clock for tests.
- **CLI**: `studge recovery kit --out <path>` (password-gated, self-contained
  CSP-locked HTML kit — D-1207; `studge init` no longer writes
  `recovery-kit.txt` and prints a reminder instead), `guardians set`,
  `status` (lockout guard), `request`, `approve`, `cancel`, `finish`;
  `studge emergency grant|list|revoke|request|reject|status`. Like `share`,
  these build artifacts locally and print the exact relay call (no HTTP
  transport in the CLI yet — same follow-up as `sync`).
- **core-wasm**: `recovery_*` / `emergency_*` exports for Part B (wasm32
  release build: 6,713,439 bytes).

### How to try it

- `cargo run -p studge-core --example recovery_tour` — full guided flow with
  DEMO ONLY patterned data: arm guardians, request + 10-digit code, wrong-code
  refusal, two approvals, finish unwrapping the demo AK, lockout guard,
  emergency grant open.
- CLI: `studge recovery kit --out kit.html`, `studge recovery guardians set
  --entry <hex> --entry <hex> --entry <hex>`, `studge recovery request
  --account <hex> --device laptop --epoch 1 --out seed.hex`, …

### Tests

- core lib 334+ passed (sharing KATs with patterned inputs only, policy epoch
  rollback, approval replay/duplicate guards, grant binding/re-wrap); harness
  `test-harness/tests/recovery_attacks.rs`: 8 adversarial tests named in
  THREAT_MODEL (`relay_forged_request_is_refused_without_code`,
  `old_epoch_shares_cannot_open_new_envelope`, `replayed_approval_is_rejected`,
  `one_approval_is_not_enough`, `guardian_key_substitution_is_detected`,
  `stale_grant_cannot_open_new_epoch`, …); relay HTTP
  `relay/tests/recovery.rs`: 5 tests (unknown-account uniformity, per-IP rate
  limit, window/cancel via clock override, emergency early-release refusal +
  reject + revoke, re-registration gate); core-wasm: 2 native tests driving
  the full flow through the wasm inner functions.
- Full workspace suite green; `cargo deny` clean; gitleaks clean on every
  commit in the range.

### Known gaps / follow-ups

- Part B (branch phase-12b-recovery-ui): desktop recovery-kit/guardian-inbox/
  recover-on-new-device/emergency UI + extension banner + preview demo.
- Relay submission of recovery/emergency blobs from desktop and extension is
  the same follow-up as issue #80 (local-vault CLI/CLI-printed calls first).
- The cancellation window length is fixed at 72 h on the relay row; the
  policy's `window_seconds` (24 h–30 d) is enforced client-side and recorded on
  the request — a follow-up should make the relay read it from the policy.
- drand-style external beacons for the emergency time lock are out of scope
  for v1 (R-1206 accepted residual).

## Phase 12b — recovery and emergency UI (branch phase-12b-recovery-ui, Refs #19)

Part B of Phase 12. Branched off `fix/vite-8.3.7` (PR #90) so pnpm audit stays
green; this PR depends on that one. Client-side flows only — relay submission
is follow-up #80. The 12a decisions are kept as merged (XOR 2-of-3 per D-0115,
X-Wing `v1-xw-d06` per D-1101, out-of-band 10-digit code per D-1203).

- **Desktop** (`desktop/src-tauri/src/api.rs`, `commands.rs`, `lib.rs`,
  `desktop/src/screens/Recovery.tsx`, `App.tsx`, `lib/api.ts`, `lib/state.ts`,
  `isolation/isolation.js`): 12 new Tauri commands (isolation allowlist
  27 → 39, parity-tested): password-gated recovery-kit data + write (save
  path picked in the Rust-side OS save dialog per D-1209; 256 KiB cap,
  cloud-folder warning banner; self-contained CSP-locked
  HTML kit with a QR of the Secret Key only, via the approved qrcode@1.5.4 —
  D-1207), kit confirm, guardians setup (3 KT entries + window hours →
  policy/envelope/share blobs), status (lockout guard; the keystore device
  counts only when the SK is actually present), request create (shows the
  10-digit out-of-band code + request seed), approve (button gated on a typed
  10-digit code; Rust re-checks through `Approval::build`), cancel, finish
  (new Secret Key generated and stored in the OS keyring inside Rust — only
  the proof + `new_key_stored` cross IPC, D-1204), emergency grant/list/revoke
  (grant refused for a vault other than the session's). `LockoutGuardBanner`
  surfaces `lockout_warn` on the home and health screens. en + hi strings.
- **Extension**: banner only — the popup shows the lockout warning / armed
  state from a new `recovery-status` worker message (no secrets); en/hi
  strings by `navigator.language`; wasm bindings regenerated.
- **Preview**: `recovery_tour --json=<path>` writes
  `docs/preview/demo-phase-12.json` (DEMO ONLY, 4 fake accounts, 6-step
  timeline, confirmation code, lockout, emergency grant); new
  `recovery-demo` section on the dashboard (textContent-only renderer);
  screenshots in `docs/screenshots/phase-12/` (light/dark, 1440 + 390 px).
- **Tests**: `desktop/tests/recovery-xss.test.tsx` (6 tests: hostile grant
  data renders inert, no raw markup in SSR, approve gated on a typed code,
  lockout banner on the Recovery screen, home/health banner both ways).

### How to try it

- Desktop: `pnpm tauri dev` → Recovery screen (LifeBuoy nav): write a kit
  (the native save dialog opens — pick the location yourself), arm guardians
  with three KT entries, create a request and read the code out of band,
  approve as a guardian, finish, grant emergency access. The lockout warning
  also appears on the home and health screens when only one unlock way
  remains.
- Preview: `pnpm preview` → http://localhost:4400 → “Phase 12 demo” section.
  Regenerate the demo data with
  `cargo run -p studge-core --example recovery_tour -- --json=docs/preview/demo-phase-12.json`.

### Tests

- `cargo test --workspace`: 481 passed, 0 failed, 2 ignored; `cargo fmt --check`
  and `clippy --workspace --all-targets --all-features -D warnings` clean;
  `cargo deny check` ok (advisories/bans/licenses/sources).
- `pnpm -r lint` + `pnpm -r test`: design 79, desktop 22, extension 26,
  preview 46 passed; `pnpm audit` 0 findings.

### Known gaps / follow-ups

- Relay submission of recovery/emergency blobs from desktop and extension is
  follow-up #80; the pending-recovery banner on the home screen is blocked by
  it (pending requests live on the relay).
- Fixed in this phase (D-1209): the `recovery_kit_write` arbitrary-path write
  (THREAT_MODEL Phase 12b item 5, closed) — the command no longer takes a
  frontend path; the Rust side opens the OS save dialog
  (`tauri-plugin-dialog` 2.9.0) and writes to the user-picked location.
- Fixed in this phase (D-1209): copied codes lingering on the OS clipboard —
  `CopyButton`'s new `clearOnExpire` clears it when the 30 s countdown ends,
  enabled for the recovery confirmation code and the invite/safety codes.
  Residual: the request seed, ciphertext blobs, links and the password flow
  still wipe only JS state — open question in THREAT_MODEL Phase 12b item 10.
- The cloud-folder warning does not block kit confirmation (D-1207 says
  “warning”).

## CodeQL pre-existing alerts fix (branch fix/codeql-preexisting)

Closes the 5 open CodeQL alerts on main in code (no dismissals):

- `desktop/src-tauri/tests/shell.rs`: the three hard-coded test-password
  literals in `init_unlock_list_lock_flow` now use the existing
  `test_password()` helper plus a new runtime-built `wrong_password()`
  (rust/hard-coded-cryptographic-value ×3).
- `core/src/crypto/aad.rs`: `parse_strict` now enforces an input bound
  (`MAX_CBOR_INPUT_BYTES`, aligned with the largest legitimate payload — a
  full backup file) before `ciborium::de::from_reader`, via a testable
  `parse_strict_bounded` helper + unit test (rust/unsafe-deserialization).
- `cli/src/commands/status.rs`: `studge status` no longer prints the raw
  account id; it prints an 8-char BLAKE3 fingerprint prefix instead, so the
  identifier itself never reaches the log (rust/cleartext-logging). Note:
  `vault_id`, `relay_url` and `folder_path` prints were not flagged and are
  unchanged.

### Tests

- `cargo test -p studge-core` (new bound test), `-p studge-desktop
  --features test-keystore` (shell flow), `cargo build -p studge`; full
  workspace suite, fmt, clippy -D warnings, deny, pnpm lint/test/audit all
  green; gitleaks clean on the branch range.

## Phase 13a planning — Android specs drafted (branch phase-13a-core-ffi)

Founder-approved plan (planning chat): split Phase 13 into 13a (core-ffi +
app shell), 13b (autofill), 13c (passkeys); draft specs before code; start
with the Rust-only parts because this machine has no WSL and no Android
SDK/Studio/emulator; skip Notion; stop before pushing.

- **SPEC.md §12 (draft)**: Android client — unlock/keystore, storage/backup/
  sync, autofill (13b), passkeys (13c), clipboard, build/targets.
- **THREAT_MODEL.md (draft)**: new attacker class A9 (malicious app on the
  device) + rows R-1301..R-1310; R-1309 records the accepted residual
  (Play Integrity out of scope for v1).
- **DECISIONS.md (draft)**: D-1301 UniFFI core-ffi, D-1302 phase split,
  D-1303 credential-provider compat (API 34+ system / 28–33 compat),
  D-1304 bundled+signed browser allowlist, D-1305 build split with
  Rust-only parts first.
- **Next (after founder reviews this diff):** core-ffi crate scaffolding +
  native unit tests on Windows; app/emulator work blocked until WSL +
  Android Studio + SDK/NDK are installed (exact commands to be provided).

## Phase 13a — core-ffi UniFFI crate scaffolding (branch phase-13a-core-ffi)

First code increment of Phase 13a (D-1301/D-1305, Rust-only parts while this
machine lacks WSL/Android tooling):

- **New crate `core-ffi` (`studge-core-ffi`, cdylib + rlib)**: UniFFI 0.29.5
  proc-macro bindings over `studge-core`, `#![forbid(unsafe_code)]` verified
  (D-1301 amended: `uniffi::setup_scaffolding!` compiles under it). One
  `VaultClient` object (mutex-guarded `MemoryStore` + session) exposes the
  13a surface: `init`/`unlock`/`set_device_seed`/`lock`/`status`,
  `list_items`/`search_items`/`matches_for_url`/`item_view`/`reveal_field`,
  `add_item`/`update_item`/`delete_item`, `generate_password`, `totp_code`,
  `export_store`/`import_store`, plus `version()`. Records mirror core-wasm's
  views; secret fields stay redacted in `item_view` and cross only via
  `reveal_field`/`totp_code`; errors are a static-message `FfiError` enum.
- **Tests**: 4 native unit tests (full init→unlock→CRUD→origin-match→
  reveal→export/import roundtrip incl. phishing-origin refusals, wrong
  password, TOTP + generator, version). Test passwords are runtime-built
  helpers (CodeQL).
- **Checks**: fmt, clippy -D warnings, `cargo test -p studge-core-ffi`
  4 passed, cargo deny ok (UniFFI is MPL-2.0, already on the allow list),
  full workspace suite green, gitleaks clean.
- **CI fix (deny)**: the first push failed CI's cargo-deny on two
  `unmaintained` advisories — bincode 1.3.3 (via uniffi_macros 0.28.3) and
  paste 1.0.15 (via uniffi_core/uniffi_bindgen 0.28.3); CI's older
  cargo-deny denies `unmaintained` while local 0.22.3 only warns. Fixed in
  code, not by ignore: bumped UniFFI to 0.29.5, the first aligned line
  whose sub-crates dropped both crates (macros 0.29.0, core 0.29.1,
  bindgen 0.29.2). Zero source changes were needed; the lockfile lost
  bincode, paste and five other crates; D-1301's verification note updated.
- **Blocked (founder to install)**: WSL + Android Studio + SDK/NDK/emulator
  for the app shell, cargo-ndk .so builds and instrumentation tests — exact
  native Windows install steps provided in chat.

## Strict CBOR front door (branch fix/aad-deserialization, D-1306)

Fix for the open CodeQL `rust/unsafe-deserialization` alert at
`core/src/crypto/aad.rs` — the one alert #92 did not close, because a length
check is not a recognized barrier for that query (verified against the query
source and its model data: zero barrier models exist). `parse_strict` is now
validate-then-materialize: structural validation of the raw bytes before any
deserialize call (definite-length top-level map or array — the SPEC §7 ops
push is a bare array, founder-approved after the relay integration tests
caught the map-only oversight — text keys in every map, no duplicate keys, no
indefinite lengths, no tags, depth cap 32, no trailing bytes,
truncation/reserved-encoding rejection), then decode of the validated
slice via `ciborium::de::from_reader_with_recursion_limit` (ciborium 0.2.2
has no `from_slice`; limit 128 vs the library default 256), then the
unchanged canonical re-encode check. The 512 MiB cap is unchanged. One
existing test updated (`cbor::tests::rejects_duplicate_and_non_text_keys`:
the front door now rejects duplicate/non-text keys first, so the error
surfaces as Crypto(MalformedCbor)); 10 new negative/boundary tests in
`aad.rs`; new `core/tests/strict_parser.rs` (15 tests) proves every payload
type — AAD, AEAD/HPKE envelopes, signing certificates, op-log stored ops, the
relay's SPEC §7 ops-push array, CXF, backups, recovery requests/approvals,
share invites/acceptances/capabilities, KT entries, emergency grants — still
round-trips, plus a layering test showing typed decoders still reject unknown
keys above the generic validator. The
decode-shape decision (option A) and its honest caveat are recorded in
D-1306 and the THREAT_MODEL note.

## Phase 13a — Android app shell, milestone 1 (branch phase-13a-app-shell)

The deferred app-shell half of 13a: the D-1302 shell scope split into two
milestones (D-1311) — this is milestone 1. A Kotlin + Jetpack Compose app
that talks to `studge-core` through the committed UniFFI bindings (D-1308)
and the cargo-ndk `.so` files (3 ABIs, `scripts/android-build.ps1`).

- **Shell (M1)**: launch, onboarding (master password + rules), one-time
  Secret Key reveal with an explicit saved-confirmation (the whole confirm
  row toggles the checkbox), empty/locked vault state, unlock, settings stub
  (app version, core version, guard kind, lock). Vault list, search, detail,
  editor, generator, TOTP, health and sync are milestone 2.
- **Security baseline**: `FLAG_SECURE` on the whole window (R-1303; docs
  screenshots use the debug-only `-PscreenshotMode=true` opt-in, D-1309,
  release hard-coded off); `allowBackup=false` + `fullBackupContent` +
  `dataExtractionRules` excluding every domain (R-1304); only `MainActivity`
  exported (R-1306); Secret Key + device seed wrapped in a non-exportable
  Keystore AES-GCM key, StrongBox-first, BiometricPrompt gate with a 30 s
  auth window and biometric-enrollment invalidation (R-1307, D-1307);
  clipboard copies marked sensitive and auto-cleared after 30 s (R-1305);
  no secret logging anywhere in the app; all 42 UI strings in en + hi.
- **Design**: Compose tokens copied from `@studge/design`
  (`design/compose/*.kt` → `android/.../design/`), light and dark themes
  designed separately.
- **Tests**: Kotlin unit tests — `AppViewModelTest` (10, state machine incl.
  error paths) + `PasswordRulesTest` (4); instrumented emulator smoke test
  `OnboardingUnlockSmokeTest` (onboarding → reveal → finish → empty vault →
  settings → lock → unlock round trip through the real `.so` on the x86_64
  emulator, 1 test, ~14 s); docs screenshot driver `ScreenshotDriverTest`
  (debug-only, D-1309). Test passwords are runtime-built helpers.
- **CI**: new `android` job in `ci.yml` (ubuntu-latest): cargo-ndk 4.1.2,
  cmdline-tools pinned by URL + SHA-1, platform 36 / build-tools 36.0.0 /
  NDK 27.1.12297006, `scripts/android-build.ps1 -Toolchain stable`
  (honors `CARGO_TARGET_DIR`), a generated-Kotlin freshness check
  (`git diff --exit-code` on the committed bindings), then `assembleDebug` +
  `testDebugUnitTest`.
- **How to try**: `docs/android-setup.md` §5 — build script, Gradle
  commands, emulator smoke test, screenshot mode. Screenshots of all five
  screens (light + dark) in `docs/screenshots/phase-13a/`; the Secret Key
  visible in `02-secret-reveal*.png` belongs to a throwaway emulator account
  (test password, wiped by `pm clear`).
- **Checks (all local, windows-gnu stable + x86_64 emulator)**: `cargo fmt
  --all -- --check` pass; `cargo clippy --workspace --all-targets
  --all-features -D warnings` pass; `cargo test --workspace` **517 passed,
  0 failed, 2 ignored**; feature tests (`studge`/`studge-desktop`
  test-keystore, `studge-core` test-vectors) pass; `cargo deny check` pass;
  `pnpm install` / `-r lint` / `-r test` (180 vitest tests) / `audit
  --audit-level high` pass with 0 vulnerabilities; Android `assembleDebug`
  (default build, FLAG_SECURE on) + `testDebugUnitTest` pass;
  `connectedDebugAndroidTest` pass — `OnboardingUnlockSmokeTest` green,
  `ScreenshotDriverTest` reported **skipped=1** by a JUnit assumption on
  secure builds (it runs fully in `-PscreenshotMode=true` builds; see D-1309
  and the PR note); `gitleaks git --log-opts="origin/main..HEAD"` clean on
  every commit plus the staged diff.
- **Known gaps / follow-ups (M2+)**: vault list/search/detail/editor/
  generator/TOTP/health/sync; release minification — the unminified debug
  APK is ~43 MB against the SPEC §12.6 ≤ 20 MB target (R8 keep-rules for
  JNA/UniFFI reflection and per-ABI splits/AAB are a follow-up decision for
  the founder); per-use `CryptoObject` biometric binding (deferred in
  D-1307); re-key prompt when a biometric is enrolled later (R-1311
  degraded path); relay sync from the app.

## Phase 13a — Android vault features, milestone 2 (branch phase-13a-vault-features)

The D-1311 milestone 2: the vault features on top of the M1 shell, all crypto
through core-ffi (nothing reimplemented in Kotlin), local-only until #100.

- **Vault features**: list + search (core `search_items`), detail with masked
  secret fields and explicit per-field reveal, generic editor over all 13 item
  kinds driven by the new core-ffi `templates()` export (core stays the single
  source of truth for field templates — no template knowledge duplicated in
  Kotlin), add/edit/delete with a delete confirmation, first-URL editing with
  further URLs and tags preserved, password generator (core generator, length
  8–64 + symbols), TOTP display with countdown ring and tap-to-copy, health
  dashboard (new core-ffi `health_report()` — scores/flags only, D-1312), and
  auto-lock (below). Settings shows the auto-lock options and a visible
  "Sync coming later" note (no dead sync button, R-1312).
- **Auto-lock (founder rules)**: idle timeout 10 min default, configurable
  1/5/10/15/30 min, reset by any touch; background grace 30 s default,
  configurable immediately/30 s/1 min/5 min, detected app-level via
  `ProcessLifecycleOwner` (rotation and in-app navigation never lock); screen
  off / device lock always locks immediately. Locking drops the session through
  core-ffi `lock()` (core zeroizes) and clears every decrypted piece of Compose
  state (revealed values, editor draft, TOTP, generated password). Pure
  `AutoLockPolicy` + `AutoLockManager`; config in SharedPreferences, re-read on
  every evaluation so Settings changes apply live.
- **core-ffi additions**: `health_report()` (D-1312), `templates()` (all kinds
  with core-defined fields), and `update_item` reworked to `apply_update`
  preserve semantics (D-1313, founder-approved during M2): edits apply on top
  of the existing item, preserving secret history, custom fields, linked
  passkeys, URL match rules and created_at; kind changes, unknown fields and
  required-field removal are rejected. Desktop's `update_item` still rebuilds
  from scratch — port tracked in issue #101.
- **Bug found and fixed by the M2 tests**: `SensitiveClipboard`'s auto-clear
  compared the primary clip by object reference, which is never true across
  Android's parcel round-trip — the 30 s clear (SPEC §12.5) never fired. Now
  compared by content. Platform limitation recorded: on Android 14+ clipboard
  reads are denied to apps without window focus, so the timed clear is skipped
  while the app is backgrounded (the normal paste-into-another-app flow) —
  probed on the emulator, noted in THREAT_MODEL R-1305.
- **Tests**: Kotlin unit tests — `AppViewModelTest` (10) + `PasswordRulesTest`
  (4) + new `AutoLockPolicyTest` (11, every idle/grace/screen-off branch) +
  `VaultViewModelTest` (12, list/search/reveal-once/add/edit/delete/generator/
  health/lock-clears-state) against a shared `FakeVaultRepository`; core-ffi
  Rust tests 4 -> 8 (+4: `health_report_flags_weak_and_reused_without_leaking_secrets`,
  `templates_cover_every_kind_with_core_defined_fields`,
  `apply_update_preserves_history_custom_passkeys_and_match_rules`,
  `apply_update_rejects_kind_change_unknown_fields_and_required_removal`).
  Instrumented emulator tests (API 34 x86_64 emulator, all green):
  `OnboardingUnlockSmokeTest` (M1, still green),
  new `VaultFlowsSmokeTest` (onboarding/unlock → add via editor → search →
  detail/reveal/copy → TOTP copy → edit → generator → health → delete → idle
  auto-lock → background grace both sides → screen-off lock; plus the
  clipboard auto-clear mechanism test — 154 s end-to-end run),
  `ScreenshotDriverTest` extended with
  the six M2 screens (debug-only, D-1309).
- **Release size (SPEC §12.6 ≤ 20 MB)**: measured with R8 + stripped .so +
  per-ABI splits (temporary local config, reverted): arm64-v8a 9.55 MiB,
  armeabi-v7a 7.91 MiB, x86_64 9.94 MiB (uncompressed content: .so 5.72/4.08/
  6.11 MiB, dex 2.64 MiB, rest 1.30 MiB) — all under budget. Finding: the M2
  `health_report()` pulls core's health module incl. zxcvbn's dictionaries into
  the cdylib — +4.0 MiB per ABI unstripped vs an origin/main build (symbol
  diff: 524 health/zxcvbn symbols vs 1; 12,896 vs 6,709 total). Within budget
  today, but it stacks with the relay transport cost measured in #100
  (+4.0 MiB/ABI) — flagged for the founder before sync lands.
- **Checks**: cargo fmt --check, clippy --workspace --all-targets
  --all-features -D warnings, cargo test --workspace (521 passed),
  cargo deny check, pnpm -r lint/test + audit (0 findings), Android
  assembleDebug + testDebugUnitTest (37 tests) + connectedDebugAndroidTest
  (4 tests, 1 skipped by design on secure builds, 0 failed), gitleaks clean
  on every commit of the branch range.
- **Known gaps / follow-ups**: sync (#100) and with it the HIBP lookup;
  desktop update_item port (#101); release minification is measured but not
  yet enabled in the committed build config (R8 keep-rules for JNA/UniFFI
  need a founder decision — the measurement used temporary local rules);
  Android 14 clipboard-clear-while-backgrounded platform limitation (R-1305);
  field labels come from core templates (English) like desktop — hi strings
  cover the app chrome only.
- **How to try**: `docs/android-setup.md` §5; screenshots in
  `docs/screenshots/phase-13a-m2/` (light + dark, 6 screens) and refreshed
  M1 shots in `docs/screenshots/phase-13a/`.

## Design refresh: the Studge 2FA look (2026-12-22, D-0605)

- **What changed**: new tokens (ink, paper, lime, violet, coral, plus separate
  green and amber status colours), Geist and Geist Mono instead of Figtree,
  flat surfaces with larger corners, and the monochrome S logo from PR 95
  (files unaltered). The desktop app has a section sidebar from 900 px up, and
  the first favourite in the list gets the lime feature row. Android has the
  same colours, corners, primary button and launcher icon.
- **Small API addition**: the desktop `ItemSummary` now carries `favourite`
  (a flag, no secret) so the list can choose the feature row.
- **Bugs fixed on the way**: `--radius-md` and `--font-mono` were used but never
  defined; shadow opacity in the tokens was ignored, so shadows were solid;
  the `icons` script pointed to a missing file.
- **How to try**: `pnpm --filter @studge/design storybook`, then
  http://localhost:6006. Screenshots: `docs/screenshots/design-refresh/`
  (desktop app) and refreshed `phase-06b`, `phase-07` and `phase-10`.
- **Tests**: see the pull request for the results on this branch.
- **Self-attack review (10)**:
  1. Remote font request that leaks usage: fonts are local files.
  2. Tampered font file: name table and licence checked; CI does not pin a hash
     (low risk, reviewed in the diff).
  3. Item title injecting markup into the new row: still React text
     (`design/tests/xss.test.tsx`).
  4. Script inside a logo SVG: loaded only through `<img>`, which runs none.
  5. Favicon leak through the avatar: still a local monogram.
  6. Favourite flag exposing a secret: it is a boolean, sent only when unlocked.
  7. Low contrast hiding a warning: `design/tests/contrast.test.ts` checks every
     token pair. The axe suites skip colour contrast, so it was also measured
     once on the rendered desktop app and stories.
  8. Lime read as "safe": good and caution keep their own colours and labels.
  9. Weakened CSP: no CSP, permission or capability file changed.
  10. New dependency: none, and the lockfile is unchanged.
- **Follow-ups**: Geist on Android (the available files are WOFF2, which Android
  cannot load, so it stays on the system font); the `tools/preview` dashboard
  keeps its old palette; Android screenshots need an emulator run.

## English only for now (2026-12-22, D-0606)

- **What changed**: removed the Hindi strings (desktop, extension popup and
  Android), the four bundled Noto fonts and their tokens. The language picker
  is gone from desktop settings while English is the only language. README,
  AGENTS, DESIGN and SPEC no longer promise Indian languages.
- **Kept**: the i18n framework and every item type.
- **How to try**: set `"language": "hi"` in a test `config.json` and start the
  desktop app. It opens in English.
- **Tests**: see the pull request for the results on this branch.
- **Follow-ups**: none.

## Proposal: sign-in, unlock and backup options (2026-12-22, D-0607)

- **What changed:** a design proposal for the options the founder asked for,
  with risks, tests to write, a build order and four choices to make. Documents
  only. No app code, SPEC or threat model change.
- **How to read it:** `docs/proposals/sign-in-and-backup-options.md`. The
  matching screens are in the Figma file "Studge Pass mockup".
- **Test results:** none needed, documents only.
- **Open questions:** section 10 of the proposal.

## Android session + persistence fixes (branch fix/android-session-persistence)

Two M2 repository bugs found by the Phase 13b e2e, fixed on main first so
13b can rebase onto them, plus crash-atomic store writes:

1. **Onboarding never established the core-ffi session.** `init()` creates
   the account but does not unlock; `createAccount` installed the client
   without `unlock()` + `setDeviceSeed()`, so the UI showed "unlocked"
   while every vault operation threw `Locked`. `createAccount` now
   establishes the session per the core-ffi contract
   (`init_unlock_crud_lock_roundtrip`).
2. **Add/edit/delete never persisted the store file** — mutations lived
   only in the in-memory session and were lost on process death. Every
   mutation now re-exports and writes the store (`persistStore`).
3. **Store writes are crash-atomic.** `StoreFile.write` used to delete the
   old store before renaming: a crash in that window left no store at all,
   and a failed rename after a successful delete destroyed the only
   remaining copy. Now: temp file in the same directory → fsync → atomic
   replace move, so a crash leaves either the previous or the new complete
   store — never a partial or missing file. The containing directory is
   also fsynced best-effort after the move (`android.system.Os` on Android;
   no-op on the host JVM), so the rename itself survives power loss.
- **Regression tests**: `VaultPersistenceRegressionTest` (emulator, real
  FFI/Keystore/store file) — create-then-add-immediately; add/edit/delete
  followed by rebuilding the repository from disk; and a leftover partial
  temp from a simulated crash is never loaded as the vault and is cleaned
  up by the next write; `StoreFileTest` (host JVM, runs in CI) —
  atomic-write invariants (stale/partial temp never read, failed write
  leaves the previous store byte-identical, no temp left behind). Red
  check on unfixed main: both original emulator tests fail
  (`VaultError.Locked` at the first add;
  `expected:<[Beta Edited]> but was:<[]>` after the rebuild) and pass with
  the fix; re-verified green after restoring the fix.
- **Checks**: cargo fmt --check, cargo deny, pnpm -r lint/test + design
  build, Android testDebugUnitTest (43 tests incl. 6 new StoreFileTest),
  emulator connectedDebugAndroidTest for the regression class (3/3),
  gitleaks clean on the branch range. cargo clippy/test --workspace run in
  CI on this PR (ubuntu + windows); not run locally — the branch changes
  no Rust file and a cold own target dir on this RAM-constrained shared
  machine would take hours.
- **Known gaps**: the emulator regression tests run locally only (CI's
  android job runs unit tests; emulator CI is a Phase 13b follow-up). No
  THREAT_MODEL row number taken for store crash-integrity, to avoid
  colliding with the in-flight 13b docs — next free R-number after 13b
  lands.
## Phase 13b — Android autofill, browser web-origin fill (branch phase-13b-android-autofill)

Founder-approved scope (D-1314): browser/WebView forms filled by web origin
only, fail closed when no framework origin exists; native-app package filling
deferred to #104, TOTP fill to #105, relay sync to #100.

- **Autofill service** (`StudgeAutofillService`, exported, guarded by
  `BIND_AUTOFILL_SERVICE`): origin reconstructed only from framework
  structure data (web scheme + domain), matched in Rust core
  (`matches_for_url`, PSL-aware, scheme-bound) through `AutofillVaultBridge`;
  no matching logic in Kotlin. One dataset per matched login (max 5), classic
  picker on API 28–29, inline suggestions on API 30+ keyboards
  (`androidx.autofill:autofill:1.1.0` pinned, UiVersions v1 slices against
  the IME's own `InlinePresentationSpec`).
- **One shared session** (`SharedVaultSession`, D-1315): the UI repository
  and the service share exactly one decrypted session; every lock path drops
  it for both; the service never unlocks on its own.
- **Locked-vault auth flow — AOSP contract corrected during e2e**
  (D-1315 amended): AOSP never re-issues `onFillRequest` after an auth
  activity (verified against `Session.setAuthenticationResultLocked` and
  `AutofillManager.onAuthenticationResult`). The locked answer is one dataset
  carrying an authentication intent plus a placeholder field value (AOSP
  requires ≥1 field per dataset; the placeholder is never applied — the
  framework discards the original dataset on any auth result). The auth UI
  is `AutofillAuthActivity`, **not exported** — only the service's immutable
  `PendingIntent` can launch it, so no app can start it with forged extras
  and harvest the returned response (the first design used MainActivity's
  auth mode, which was exported and therefore exploitable; removed). On
  unlock it returns the real `FillResponse` in
  `AutofillManager.EXTRA_AUTHENTICATION_RESULT`; the framework replaces the
  response and re-shows the picker. On any failure: `RESULT_CANCELED`,
  nothing filled. Dataset building is shared
  (`AutofillResponseFactory`) so the post-auth response is identical to the
  service's.
- **Save flow**: `SaveInfo` on every fill response (without it the system
  never calls `onSaveRequest` — found by e2e); system save dialog →
  `SaveConfirmActivity` (not exported, FLAG_SECURE, unlocks first when
  needed) via an in-process bounded/expiring/single-use registry
  (`SaveRequestRegistry`); nothing saved without an explicit tap.
- **Bugs found by the 13b e2e** (the first two were in M2-merged code and
  are fixed on main first via #107 — this branch keeps main's versions):
  1. `createAccount` never unlocked the session (init → unlock →
     setDeviceSeed is the core-ffi contract) — the UI showed "unlocked"
     while every vault op threw `Locked`.
  2. add/update/delete never persisted the store file — data loss on
     process death; fixed on main with `persistStore` after every mutation.
  3. Chromium reports the hint `current-password`, not `password` —
     hint matching made case-insensitive substring.
  4. Missing `SaveInfo` (above).
  5. The auth-flow contract redesign (above).
- **Debug-only test hooks** (D-1315(4), mirrors D-1309): `src/debug`
  `TestBrowserActivity` (non-exported WebView host) + debug-only INTERNET
  permission and cleartext opt-in so the e2e page has a real http origin.
  **Release manifest verified** (merged manifest inspected): no INTERNET,
  no cleartext, no TestBrowserActivity; `SaveConfirmActivity` and
  `AutofillAuthActivity` exported=false.
- **Tests**: Kotlin unit — `FillDecisionTest` 13 (every decideFill/
  decideSave branch + `fillableMatches` + `isAllowedOriginUrl`), 50 unit
  tests total, 0 failures. Instrumented e2e `AutofillFlowsSmokeTest`
  (single end-to-end test, 5 phases: wiring → onboarding+add → web fill →
  save via system dialog + confirmation → locked auth → unlock → fill).
  **Status at commit time**: phases 0–4 verified green repeatedly on the
  API 34 emulator; phase 5 verified up to the framework contract —
  locked vault → auth dataset → dataset click launches
  `AutofillAuthActivity` via its authentication intent (AOSP START log +
  activity onCreate captured), and window-scoped accessibility setText
  lands in the Compose unlock form (onValueChange captured). The final
  UI click-through (button tap → unlock → post-auth fill) could not be
  completed reliably on the build machine: host RAM pressure (~1–2 GB
  free with another agent session compiling) froze WebView/IME processes
  mid-run and made touch/a11y input simulation into the auth activity
  flaky (a11y bounds lag the real layout during IME relayouts). The
  test retains the window-scoped lookup, IME-hide and settle fixes that
  made each step individually reproducible; the remaining flake is
  environmental, not a known app defect. Re-run on a free machine:
  `gradlew connectedDebugAndroidTest -Pandroid.testInstrumentationRunnerArguments.class=com.studge.pass.AutofillFlowsSmokeTest`.
- **Release size**: no Rust changes in 13b, so the cdylib is identical to
  M2's; committed-config universal release APK 44.6 MiB unsigned (no R8/
  strip/splits in the committed config — same class as M2's pre-minification
  measurement); M2's per-ABI R8+strip+split numbers (arm64 9.55 MiB, armv7
  7.91 MiB, x86_64 9.94 MiB, all ≤ SPEC §12.6's 20 MB) still apply to the
  native side; 13b adds dex only (androidx.autofill + autofill UI).
- **Known gaps / follow-ups**: native-app filling (#104), TOTP fill (#105),
  sync + HIBP (#100), inline suggestions verified on the classic picker path
  only (no inline-capable IME on the test emulator), the phase-5 e2e
  click-through and the phase-13b screenshots pending (see Tests above).
- **How to try**: `docs/android-setup.md` §5; enable Studge Pass in
  Settings → Autofill service, open a browser login form, tap a field.

### 13b round 2 — emulator test-clock root cause, saved-state sweep (2026-12-24)

- **Phase-5 tap failures root-caused (test problem, not an app bug)**:
  `createComposeRule`/`createAndroidComposeRule` replace the process
  recomposer with a virtual test clock that only advances on rule calls;
  UiAutomator-only waits (Thread.sleep polling) never recomposed, so the
  Unlock button stayed `enabled=false` in the accessibility tree. Proven by
  `AutofillAuthRealClockTest` — a class with NO Compose rule that drives
  the real `AutofillAuthActivity` with UiAutomator + real key events on the
  normal clock: wrong password (10 chars) → Unlock enabled → one tap →
  error shown; field cleared with real DEL presses → Unlock disabled;
  correct password (13 chars) → enabled → one tap → screen closes. Green on
  CI (run 51428099525). FLAG_SECURE and the keyboard animation were ruled
  out (injected taps reach the window; the IME opened from one).
- **Second root cause — the tests read the label, not the field**:
  UiAutomator `By.text("Master password")` matches the label TextView
  (15 chars, non-focusable), not the input; every earlier "field length =
  15" reading was the label. All lookups now take the FOCUSED node after
  tapping the label area (verified `android.widget.EditText`), and all
  UiAutomator test passwords have lengths (13/10) different from the label
  (15) so the mistake cannot hide again. Compose-rule tests were never
  affected (merged semantics match the field node).
- **Fixes applied to the compose-rule tests**: every wait pumps the virtual
  clock (`composeRule.waitForIdle()` inside each bounded poll, including
  after the tap); one tap, no blind retries, no fixed sleeps; definite
  outcome wait (unlocked or error) with a hierarchy dump on timeout;
  phase 5 verifies the real field received the full input (length check on
  a window-scoped EditText lookup) before tapping. Comments that blamed
  FLAG_SECURE/IME animation corrected; emulator animation scales moved to
  the `global` settings namespace (writing `system` is a silent no-op) with
  readback in CI.
- **UnlockForm.kt** (shared by autofill auth + save confirmation): password
  keyboard type, autocorrect off, single line, ImeAction.Done gated on
  non-empty password and no unlock running; `UnlockScreen.kt` got the same
  Done gate. New `UnlockFormDoneActionTest` (emulator): Done with an empty
  password or mid-unlock does not submit; Done declares ImeAction.Done and
  submits the exact typed value once, never with a line break.
- **Saved-state sweep (R-1316, D-1316)**: `UnlockScreen`, `UnlockForm` and
  `OnboardingScreen` held the master password in `rememberSaveable` —
  persisted into the saved-state Bundle (system task record, survives
  process death). All three now use plain `remember` + an ON_STOP clear
  (background/close/lock). New `PasswordSavedStateTest` (emulator) proves
  `ActivityScenario.recreate()` leaves the field empty and Unlock disabled
  on all three screens. Sweep of the whole app: the Secret Key reveal
  screen's `rememberSaveable` holds only a non-secret confirmation Boolean
  (left unchanged); no SavedStateHandle anywhere; autofill intents carry
  only origin/AutofillId/inline-spec/save-id; `SecretsStore` persists only
  the Keystore AES-GCM blob in backup-excluded prefs. Honest limitation
  documented in THREAT_MODEL R-1313/R-1316: a Kotlin String cannot be
  reliably wiped from the heap — the fix keeps the password out of
  everything persisted, it does not guarantee heap erasure.
- **Accessibility check (founder question)**: the a11y SetText action works
  correctly on the real password field (clear + replace asserted in
  `AutofillAuthRealClockTest.accessibilitySetTextWorksOnTheRealField`) —
  no screen-reader/password-tool bug; the earlier failures were the
  label-node mistake. No issue filed.
- **Checks at commit time**: `compileDebugKotlin` +
  `compileDebugAndroidTestKotlin` BUILD SUCCESSFUL (no warnings),
  `testDebugUnitTest` 56/56 green; instrumented classes run in CI (the
  android-emulator job now runs 6 classes incl. the two new ones).

## Relay deployability fix (branch fix/relay-deployment, PR #111)

- **Problem**: the relay on main could not be deployed — every sign-up and
  login answered HTTP 500 (`main.rs` served the router without
  `into_make_service_with_connect_info` while handlers extract
  `ConnectInfo`; the in-process suites attach it themselves, so they never
  caught it), the Dockerfile missed newer workspace members so
  `docker build` failed, the compose file never set
  `STUDGE_RELAY_KT_LOG_KEY_PATH`, SIGTERM was ignored, and the docs pointed
  at env vars the relay rejects.
- **Fix**: `main.rs` attaches `ConnectInfo` and handles SIGTERM;
  `relay/tests/deploy_smoke.rs` spawns the real binary and asserts a
  malformed `/v1/register/start` answers 400 (fails with 500 on unpatched
  main — proven locally and in CI on the proof commit); `config.rs`
  accepts and ignores `STUDGE_RELAY_CONFIG`; new `Dockerfile` +
  `.dockerignore`, `deploy/` (compose, Caddyfile, encrypted backup script
  + systemd timer) and `.github/workflows/relay-image.yml` (PRs: build +
  smoke only; `relay-v*` tags: a separate push job that pushes the exact
  smoke-tested image). Root `docker-compose.yml` + `Caddyfile` removed;
  `docs/relay-api.md` updated. Historical planning docs and old PROGRESS
  rows left untouched.
- **Checks**: cargo fmt --check, clippy -p studge-relay --all-targets
  -D warnings, cargo test -p studge-relay --no-fail-fast (all suites
  including the new deploy smoke), cargo deny, gitleaks on the branch
  range — run locally; full workspace, image build and smoke test run in
  CI (Docker is not installed on the dev PC).
- **Environment note**: host Rust builds need `C:\Users\<user>\mingw64\bin`
  on the user PATH (see docs/android-setup.md); the entry was missing on
  this PC and was restored — without it cold host builds fail (no
  assembler/linker).

## Pre-release checklist (founder, private keys — never in the repo)

- [ ] Sites dataset signing key: generate with `node tools/build-sites.mjs
  genkey`, keep `STUDGE_SITES_SIGNING_KEY` private, rebuild `core/data/sites-v1.json`
  and replace the marked `SITES_SIGNING_PUBLIC_KEY` constant (D-1002).
- [ ] KT log key: generate the relay log key outside the repo, deploy it to the
  relay as `KT_LOG_KEY_PATH`, and replace the marked DEVELOPMENT
  `KT_LOG_PUBLIC_KEY` constant in `core/src/kt.rs` with its public key so
  clients verify STH signatures against the real log (D-1105, R-1101).


## Part L (PR #148, feat/desktop-layout) — desktop layout secret handling + visual fixes (2026-12-30/31)

Prompt: D:\dev\studge-vibe-notes\PROMPT-2026-12-30c.md, PART L (L1-L6).

- **L1 — late async answers tied to item, field and unlock session.**
  `UiState.session` increments on every unlock and lock; `status`,
  `unlocked`, `items`, `select`, `revealRequest`, `revealed`, `totp`,
  `copied` carry the session (+ item id, + field) they were requested in and
  the reducer ignores stale answers. `App.tsx` mirrors the reducer state in
  a ref updated synchronously on every dispatch, and `doCopy` re-checks
  session + unlocked + selected item before `navigator.clipboard.writeText`
  — a late copy after a lock never touches the clipboard, a late select
  after a lock never leaves the lock screen. Tests written first, seen fail
  pre-fix (6 reducer reproductions + 5 real-App reproductions).
- **L2 — revealed secrets are per field.** `revealed` is now
  `{ itemId, field, value }`; the DetailPane shows the value only in that
  field (a card's number, CVV and PIN are independent), the eye button
  toggles to a hide (EyeOff) button, and switching items / locking /
  navigating / clearSecrets all clear it.
- **L3 — tests at both levels.** Reducer level in `desktop/tests/state.test.ts`
  (32 tests) and the real App component with deferred IPC answers in
  `desktop/tests/late-answers.test.tsx` (6 tests).
- **L4 — visual fixes.** Search magnifier inside the field (+ "Search your
  vault" placeholder); detail tile white in both themes (was lime
  rgb(229,243,201)/rgb(41,50,34)); edit button keeps visible "Edit" with
  aria-label "Edit <kind>" (NOTE: the design export actually draws visible
  "Edit login" — the prompt's finding was inverted; implemented per the
  prompt's explicit instruction and flagged for the founder); narrow popup
  rows with the Pinned badge no longer truncate names early (container
  query on `.sd-list`; measured 111px needed vs 95px before, 123px after;
  `design/visual/narrow-rows.spec.ts`).
- **L5 — user name in the list summary, logins only (D-1320, R-1317).**
  `ItemSummary.username` (Rust `Option<String>` gated on `ItemKind::Login`,
  manual `Debug` redacts it; TS required `string | null`); rows and hero
  card show it for logins, kind label otherwise. Never logged, cleared on
  lock with the list, no other field added.
- **L6 — real-App evidence images.** `desktop/preview.html` +
  `src/devPreview/` render the REAL App with `@tauri-apps/api/mocks` and
  demo data, built only with `vite build --mode preview` (outDir
  `dist-preview`). `scripts/verify-no-mocks-in-release.mjs` proves the
  release bundle contains no mock/demo markers (two-sided check: the
  preview build must contain them). Images in
  `docs/screenshots/phase-desktop-layout/`: `realapp-*-{light,dark}-{1080,760}.png`
  (vault, detail, per-field reveal) and `sbs-L6-{light,dark}.png`
  (design vs real app). Regenerate with
  `STUDGE_UPDATE_GALLERY=1 pnpm --filter studge-desktop exec playwright test --config playwright.preview.config.ts`.
- **Remaining differences vs the design** (all data/function-gated, listed
  in the L6 commit and the PR): filter chips + filter button (no group
  data; the app's "+" add button sits there instead), score rings and the
  "Password strength" row (no per-item score data), site logos replaced by
  monograms (privacy rule), one-time code hidden until clicked (design
  shows it revealed), Website row static without chevron (no open-URL
  function), Edit/Delete as small buttons instead of the design's centered
  "Edit login" text link (Delete not drawn in the design; kept for
  reachability), per-field eye+copy icons always visible (design draws
  none on the password row), hero card without copy button/score ring, Lock
  footer button not drawn in the design (reachability), tighter row dots.
- **Checks**: desktop vitest 67 passed, design vitest 123 passed, design
  Playwright 108 passed, desktop Playwright smoke 2 passed + preview shots
  6 passed, tsc + eslint clean (desktop, design, extension), cargo check
  --tests / clippy -D warnings / fmt --check clean on studge-desktop
  (stable-x86_64-pc-windows-gnu), 2 new Rust tests pass,
  `verify:no-mocks` PASS. Full workspace `pnpm -r lint` green.
## Merged: PR #149 — F1 hash-order replay test determinism (squash 64a7626c8450d06233cc3b2bd514c5084699da5b, 2026-12-30)

- **What shipped:** `core/src/share/ops.rs` only (+55/−72). The F1 test
  (`f1_membership_replay_uses_dag_order_not_hash_order`, from #142) ground one
  op_id byte over the bounded range 1..=255 and took the first hash below the
  previous one; every `build_membership_op` seals the payload with a fresh
  random OsRng nonce, so each candidate hash is independent uniform — when the
  previous hash happened to be small, no candidate qualified and the test
  panicked ("ground mop2"/"ground mop3"), a ~1% random flake seen in CI run
  52650135818 (job 162933116240, windows-latest) on code identical to main.
- **Fix:** the construction now targets disjoint descending hash ranges by
  first byte (h1[0] >= 0x80, h2[0] in [0x40,0x80), h3[0] < 0x40) with an
  unbounded counter grind (expected <= 4 tries per stage), so h1 > h2 > h3
  holds by construction and the search can never exhaust. Every assertion
  kept — the ordering assert, part 1's MembershipRollback rejection of
  same-ops hash-order replay, part 2's DAG-order replay reaching epoch 4.
  Nothing skipped, weakened or retried.
- **Evidence:** the original test failed at random on run 82 of 400 (panic
  "ground mop3" at core/src/share/ops.rs:772; log D:/dev/tmp/f1_repro.log);
  the fixed test passed 200 consecutive runs (log
  D:/dev/tmp/f1_verify_final.log); full studge-core lib suite 430 passed /
  0 failed, clippy -D warnings clean, fmt clean.
- **Merge:** squash-merged with the head pinned
  (393692fea54226cc0cac9042c29c544a628b1c4c), all CI green on the head
  before the merge.
- **CI on main after the merge:** fully green — CI run 52695032918 (all 7
  jobs success), CodeQL 52695032931, Security 52695032948.

## Merged: PR #109 — Phase 13b Android autofill + R-1301 caller-verification fix (squash 5546a4c0a303b7b9d90e35cd25d299661293ff6d, 2026-12-30)

- **What shipped** (51 files, +8998/−32): the phase-13b autofill service
  (`StudgeAutofillService`, the only new exported component, guarded by
  `BIND_AUTOFILL_SERVICE`) with browser web-origin fill (origin only from
  framework structure data, matched in Rust core via `matches_for_url`,
  PSL-aware and scheme-bound), inline suggestions on API 30+ keyboards
  (androidx.autofill 1.1.0 pinned), the locked-vault auth flow
  (`AutofillAuthActivity`, not exported, one-shot immutable PendingIntents,
  AOSP contract corrected during e2e), the save flow (`SaveConfirmActivity`
  via the in-process bounded/expiring/single-use `SaveRequestRegistry`),
  `SharedVaultSession` (D-1314/D-1315), and the R-1301 security fix
  (D-1318): caller verification — `BrowserVerifier.kt` (system-stamped
  component + bundled browser allowlist `privileged_browsers.json` pinned
  by SHA-256 + release signing-certificate match, checked on fill AND save
  and re-checked in the auth activity), `docs/data/privileged-apps-source.json`
  (verbatim Google gstatic source, SHA-256
  700e3b9f574d12b354022b6424f8a5c2f0c45f8abdbdc3a135e39e8988a0f503),
  `tools/build-browser-list.py`, `docs/privileged-browsers.md`, the manifest
  `<queries>` list, and the debug-only test-browser exception (`src/debug`
  asset + `TestBrowserActivity`) provably absent from release (CI
  assembleRelease check). Plus `AutofillHostileAppTest` — the setWebDomain
  attack reproduced pre-fix in CI run 52664817737 (hostile app offered
  FILL_DATASET/AUTH_ROW) and blocked post-fix with a positive control —
  per-field origin consistency and one-shot PendingIntents. Docs: decisions
  D-1314/D-1315/D-1316/D-1318 added, R-1301 corrected (web scheme/domain
  ARE app-provided; caller verification is the mitigation), risk rows
  R-1314..R-1316 added, SPEC §12.3 updated.
- **Merge:** squash-merged with the head pinned
  (61c0c52daaeebb6d952504cfd3a19da3435ed3fe); every CI job green on the
  head before the merge and nothing pushed to the branch between the green
  runs and the merge.
- **CI on main after the merge:** fully green — CI run 52698578466 (all 15
  jobs incl. the 9 android emulator legs), CodeQL 52698578416, Security
  52698578403.
- **Post-merge follow-ups** (work-order Part A, draft PR #155, branch
  fix/autofill-followups-a1-a5): A1 Silk allowlist correction (e443d15),
  A2 signing-certificate history semantics (eeb3433, D-0627/R-1319), A3
  real-browser emulator test, A4 two-page login fill plan (issue #154),
  A5 these entries.

## A3 — real-browser autofill test on the studge-p3 emulator (2027-01-01, branch fix/autofill-followups-a1-a5)

- **Setup:** studge-p3 AVD (API 34 google_apis x86_64, `-memory 3584`), debug
  build of this branch with the cargo-ndk `libstudge_core_ffi.so` (a fresh
  worktree otherwise crashes on first core use — `UnsatisfiedLinkError`).
  Real browsers installed without any account sign-in: Chrome 113.0.5672.136
  (preinstalled, Google-signed; cert SHA-256 matches the allowlist pin) and
  Firefox 162.0.2 from the official Mozilla archive (Mozilla Release
  Engineering key `a78b62a5…19b04`, matches the allowlist). Autofill service
  enabled system-wide (exact steps in docs/android-setup.md §6). Vault
  onboarded with a throwaway account; all credentials FAKE
  (`*.example.invalid`, `pw-pw-pw-pw-*`). Test pages served from the host via
  `adb reverse tcp:8000 tcp:8000`.
- **FILL — PASS (Firefox):** logcat
  `fill request: hasOrigin=true userField=true passField=true unlocked=true matches=1 callerVerified=true decision=Fill`
  (~130 ms response), system picker showed the matching dataset, tap filled
  both fields (screenshots `step-a3-03/04`). A locked-vault attempt correctly
  returned `decision=AuthRequired` with `callerVerified=true`.
- **SAVE — PASS with one finding:** on an origin WITH a matching item, form
  submit produced the system dialog "Save password to Studge Pass autofill?",
  then `SaveConfirmActivity` (origin + editable username + masked password),
  an unlock-to-save round trip when the vault auto-locked mid-flow, and the
  new item appeared in the vault (screenshots `step-a3-05..07`; system logcat
  `SaveUi: Showing save dialog` + `SaveConfirmActivity` launch via the
  one-shot PendingIntent). **Finding (issue #156):** on an origin with NO
  matching item the fill response is null (`NoMatches` → `onSuccess(null)`,
  `AutofillResponseFactory` returns null when `added == 0`), so no SaveInfo
  reaches the framework, `onSaveRequest` is never called
  (`showSaveLocked: no saveInfo from service`) and the browser's own manager
  prompts instead — first-time saves from a browser do not reach Studge Pass
  today. Not fixed here (test-only task); direction proposed in #156.
- **TWO-ORIGIN — PASS:** parent page on `http://localhost:8000/` (origin A)
  embedding an iframe from `http://127.0.0.1:8000/` (origin B), vault holding
  two localhost items and one 127.0.0.1 item. Parent field picker offered
  exactly the two localhost datasets; iframe field picker offered exactly the
  one 127.0.0.1 dataset; fills landed per field with no cross-contamination
  (parent `demo.user@example.invalid` + 16-char password, iframe
  `demo.iframe@example.invalid` + 18-char password, verified via a11y dump).
  Logcat: parent tap `matches=2 callerVerified=true decision=Fill`, iframe tap
  `matches=1 callerVerified=true decision=Fill` — Firefox stamps iframe fields
  with their own web domain and the core matcher filters per origin
  (screenshots `step-a3-08..10`).
- **Chrome — NOT COMPLETED (honest):** Chrome 113 never sends fill requests to
  the Android autofill framework (AutofillManager state stays UNKNOWN, zero
  `onFillRequest` from Chrome across insecure-origin, secure-origin, empty-field
  and password-field-tap attempts, force-stop/restart, and its save-password
  toggle off). Chrome's framework integration ("Autofill services" setting)
  arrived in 135+; 113 is the newest build installable without Play Store
  sign-in (Google offers no official direct APK). Evidence: screenshots
  `D:/dev/tmp/a3shots/a3-07..23`, logcat pulls `D:/dev/tmp/a3_logcat*.txt`.
- **Browser-own-manager contamination found and cleaned:** Firefox's built-in
  manager had silently saved the flow-1 localhost credentials and pre-filled
  later pages; deleted the saved login and turned "Autofill in Firefox" off
  (Settings > Passwords) before the two-origin run.
- **Evidence:** screenshots in `docs/screenshots/phase-13b-followup/`
  (FAKE data only); raw logs under `D:/dev/tmp/` (`a3shots/`, `a3_logcat*.txt`,
  `a3_http.log`). User-facing steps: docs/android-setup.md §6.

## Part L (PR #148, feat/desktop-layout) — lock screen cannot go blank (2027-01-02, PROMPT-2027-01-01b L1)

Prompt: D:\dev\studge-vibe-notes\PROMPT-2027-01-01b.md, PART L step L1.

- **Bug:** the late `navigate`, `shareOverview`, `devices`, `health`,
  `importResult`, `settings`, `kinds` and `error` actions were not tied to
  the unlock session. Opening Share and locking while the answer was in
  flight left a blank page (only the logo, no password field) when the
  answer arrived; the same with Devices, delete and save, and a failed late
  answer showed an error banner on the lock screen.
- **Fix (one place + session ties):** the exported `reducer` is now a wrapper
  that forces the screen to `unlock` (configured) or `onboarding` whenever
  the vault is locked — no action can move the app off the lock screen.
  Every async answer carries the session it started in and is ignored when
  stale: vault-data answers (`devices`, `health`, `importResult`,
  `shareOverview`) additionally require the vault to be unlocked;
  `settings`/`kinds`/`error` match the session so the bootstrap theme and a
  wrong-password error still work while locked; `navigate` takes an optional
  session (async flows pass it, sync menu clicks do not). Lock also clears
  `shareOverview`, `devices`, `health`, `importResult`, `query` and the
  active row. `App.tsx` always renders the unlock form when locked and
  configured, independent of the screen value, and guards the theme/language
  side effects of a settings answer by session.
- **Tests (test-first):** 14 new tests failed against the pre-fix code (red
  log `D:/dev/tmp/l1-red-full.txt`), all in the new L1 block, no old test
  broke: 8 reducer tests in `desktop/tests/state.test.ts` (guard, lock
  clears, late answers ignored, current-session bootstrap/wrong-password
  still apply, stale navigate cannot wipe a fresh error) and 10 real-App
  tests with delayed IPC in `desktop/tests/late-answers.test.tsx` covering
  every side-menu screen (share, devices, save, delete, settings, health
  resolve + reject, import, generator, recovery): start it, lock, let the
  answer arrive — the password field must be there, no vault data on the
  page, no error banner from a failed late answer. Three old reducer tests
  had setups that built impossible states (unlocked while unconfigured,
  importResult while locked); their setups now go through a configured
  status first, assertions unchanged.
- **Checks:** desktop vitest 85/85, `pnpm -r lint` green (4 projects),
  per-package `pnpm test` green (preview 46, design 125, extension 32,
  desktop 85; logs `D:/dev/tmp/l1-t-*.txt`). One full-suite run hit the 5 s
  vitest timeout under machine load (known flake, also seen on the
  repo-policy Rust scan); the same suites pass idle.

### L2 (2027-01-02) — letter tiles visible: rows on the page background

- **Bug:** in light mode the vault list was a raised card (`--color-bg-raised`
  = #ffffff), so the white letter tiles (`.sd-vault-row .sd-avatar`,
  background #ffffff per the design) were invisible — white on white.
- **Fix:** new `.sd-list--page` variant in `design/src/styles/components.css`
  (no card padding/border/radius, transparent background — rows sit directly
  on the page background with the existing thin inset dividers between
  them), applied only by the desktop `VaultList`. The extension popup keeps
  the plain `.sd-list` card: its design export draws the rows inside a white
  card (verified against `extension/App__choose-a-login--light.png`), so the
  popup is unchanged. Both themes now match the desktop design
  (`desktop/VaultList__vault--light.png`): page background #f5f5f1 light /
  #141517 dark behind the rows, white tiles.
- **Test (test-first):** `desktop/visual/list-tiles.spec.ts` measures the
  real App (mock IPC, demo data) in both themes: tile background #ffffff,
  dark letters, the background behind the rows equals the page background,
  tile distinguishable from it, 1px dividers between rows. Red pre-fix with
  the exact bug measured (light: behind rows #ffffff — white on white;
  dark: #202124 raised card; log `D:/dev/tmp/l2-red2.txt`), green after
  (`D:/dev/tmp/l2-green.txt`). Wired into `playwright.preview.config.ts`
  (testMatch) and excluded from the production-build config.
- **Checks:** list-tiles 2/2, preview-shots 6/6, desktop vitest 85/85,
  design vitest green, desktop + design lint (tsc/eslint) green. One
  desktop vitest run hit 26× 5s timeouts while Playwright/chromium processes
  were running concurrently (machine-load flake, same class as the
  repo-policy scan timeout); re-run alone: 85/85.

### L3 (2027-01-02) — "Edit login" for logins + round plus button

- **Edit label (founder decision 6):** the detail pane's edit button now
  shows "Edit login" VISIBLY for logins, as in the design export; other
  kinds keep the short visible "Edit". Screen readers always get the full
  name ("Edit <kind>") via aria-label. Changed in
  `desktop/src/screens/ItemDetail.tsx` (labels.edit per kind); the earlier
  L4 jsdom test was updated accordingly (its login assertion now expects
  the visible "Edit login" — founder-directed change, aria-label
  assertions unchanged).
- **Plus button:** new `.sd-icon-btn--raised` variant
  (`background: var(--color-bg-raised)`) applied to the vault list's add
  button — the design spec
  (`specs/desktop/VaultList__filter-your-vault--{light,dark}.json`) draws
  the round button next to the search field as a 50x50 circle, radius 25,
  fill #FFFFFF light / #202124 dark, which is exactly --color-bg-raised in
  both themes. Other icon buttons are unchanged.
- **Tests (test-first):** jsdom in `desktop/tests/l4-visual.test.tsx`
  (login -> visible "Edit login"; card -> visible "Edit" + aria-label
  "Edit card"; red pre-fix for the login case) and real-App Playwright
  `desktop/visual/l3-controls.spec.ts` (plus button background =
  rgb(255,255,255) light / rgb(32,33,36) dark and round; edit button text
  per kind, both themes; red pre-fix: background rgba(0,0,0,0), no
  "Edit login" — logs `D:/dev/tmp/l3-red-jsdom.txt`, `D:/dev/tmp/l3-red-pw.txt`;
  green `D:/dev/tmp/l3-green-jsdom.txt`, `D:/dev/tmp/l3-green-pw.txt`).
- **Checks:** desktop vitest 85/85, full preview Playwright suite 12/12
  (preview-shots 6 + list-tiles 2 + l3-controls 4), design vitest green,
  desktop + design lint green.

### L4 (2027-01-02) — new real-App images side by side with the design

- Regenerated all 10 real-App images (`realapp-vault|detail|revealed-{light,dark}-{1080,760}.png`)
  from the REAL App component (browser build, `@tauri-apps/api/mocks`, demo
  data only) via `STUDGE_UPDATE_GALLERY=1 pnpm exec playwright test --config
  playwright.preview.config.ts preview-shots` (6/6 passed). They now show the
  L2/L3 fixes: rows on the page background with thin dividers, visible white
  letter tiles, the round filled plus button, visible "Edit login".
- New side-by-side composites `sbs-L4-light.png` / `sbs-L4-dark.png`
  (design `desktop/VaultList__vault--{theme}.png` left, real app right,
  captioned; compose script kept at `D:/dev/tmp/l4_sbs.py`).
- `pnpm verify:no-mocks` PASS after the L1-L3 source changes (release bundle
  clean, preview bundle contains the markers — scan meaningful).
- **Fixed since the L6 list:** rows on the page background (L2), white tiles
  visible (L2), visible "Edit login" for logins (L3), round filled plus
  button (L3).
- **Every difference that is left** (design left vs real app right in
  `sbs-L4-*.png`):
  1. Filter chips ("All 5 / Work / Personal") and the round filter
     (sliders) button are not built — no group/tag filter data exists; the
     app's round button in that spot is "+" add item instead.
  2. Score rings on rows and the hero card, and the "Password strength" row
     in the detail pane — no per-item health score data exists.
  3. Site logos in the design vs locally generated monogram letter tiles in
     the app — privacy rule (never fetch site icons from the internet).
  4. One-time code: the design shows it revealed ("842 619 >"); the app
     hides it until clicked.
  5. Website row: the design has a chevron (opens the URL); the app row is
     static (no open-URL function).
  6. Edit action: the design has a centered "Edit login" text link under
     Copy password; the app has small "Edit login" + "Delete" buttons
     (Delete is not drawn in the design; kept for reachability).
  7. Hero card: the design has a copy icon and score ring; the app hero has
     dots + Pinned badge only.
  8. Per-field eye + copy icons are always visible in the app; the design
     draws only an eye on the password row.
  9. Detail pane header: large site logo in the design vs monogram tile.
  10. Lock footer button in the side menu — not drawn in the design (kept
      for reachability).
  11. First-row keyboard-active highlight (Google row tinted) — app
      keyboard navigation state; the design shows no selection.
  12. Demo data differs (item sets, `github.example` vs `github.com`).
  13. Icon set details (lucide vs the design's own icons) and column
      proportions differ slightly.

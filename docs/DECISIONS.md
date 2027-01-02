# Decisions

One entry per decision with the options considered, the choice and the reason.
Status: **Proposed** → **Approved by founder** (by merging the phase pull
request) or **Rejected**. Mirrored in the Notion Decisions database.

## D-0001 — Pin dependency versions via committed lockfiles

- **Options:** exact `=` pins in `Cargo.toml`; caret ranges plus a committed
  `Cargo.lock`; no pinning at all.
- **Choice:** caret ranges in `Cargo.toml`, with `Cargo.lock` and
  `pnpm-lock.yaml` committed; Dependabot opens weekly, reviewable updates.
- **Reason:** the committed lockfile is the exact pin that CI and the founder's
  machine build against, and it keeps security updates small and reviewable.
  AGENTS.md requires committed lockfiles. Exact `=` pins would make every
  transitive update a manual edit.
- **Status:** Approved by founder

## D-0002 — Phase 0 relay scope: axum + tokio only

- **Options:** scaffold the relay with the full Phase 4 stack (axum, tokio,
  sqlx, tracing) immediately; or only what the Phase 0 acceptance criteria need.
- **Choice:** axum + tokio with a single `GET /health` endpoint; sqlx, tracing
  and SQLite arrive in Phase 4 where they have behaviour to justify them.
- **Reason:** Phase 0 must stay minimal. Pulling a database layer and its
  dependency tree in early adds supply-chain surface with zero behaviour behind
  it.
- **Status:** Approved by founder

## D-0003 — Preview dashboard: Vite + TypeScript, no framework, no runtime network

- **Options:** a React (or similar) app; or a single no-framework Vite page.
- **Choice:** one page built from plain TypeScript modules and CSS custom
  properties; data comes only from `docs/preview/status.json` via a Vite JSON
  import; no external fonts and no third-party requests at runtime; the file is
  validated against `tools/preview/status.schema.json` at build time.
- **Reason:** the dashboard is a status page. The smallest dependency surface is
  the easiest to keep secure and fast, and the schema keeps the page honest.
- **Status:** Approved by founder

## D-0004 — CI: pinned actions, read-only permissions, both operating systems

- **Options:** floating action tags (`@v4`); full commit-SHA pins.
- **Choice:** pin `actions/checkout`, `dtolnay/rust-toolchain`,
  `Swatinem/rust-cache`, `EmbarkStudios/cargo-deny-action`, gitleaks and CodeQL
  to full commit SHAs; `permissions: contents: read` on every workflow;
  ubuntu-latest + windows-latest test matrix.
- **Reason:** AGENTS.md supply-chain bar — least privilege, and no mutable
  references in CI that a compromised upstream tag could redirect.
- **Status:** Approved by founder

## D-0005 — CodeQL is gated on public repositories

- **Options:** run CodeQL and let it fail on the private repository; drop CodeQL
  entirely; keep the workflow but skip the job while the repository is private.
- **Choice:** keep `codeql.yml` in the repository, but gate the `analyze` job on
  `!github.event.repository.private`. It starts running automatically if the
  repository becomes public or GitHub Advanced Security is enabled.
- **Reason:** on a private repository without GHAS the SARIF upload is rejected
  ("Resource not accessible by integration"), so the check is permanently red
  and trains reviewers to ignore failures. The analysis itself worked (12 Rust
  files extracted, 0 extraction errors) — only the upload is unavailable. The
  gap is recorded as R-0001 in docs/THREAT_MODEL.md.
- **Status:** Approved by founder

## Phase 1 proposals (D-0101 … D-0116)

These fill details the Phase 1 brief left open. Each one is **PROPOSED**: the
SPEC is written as if it were adopted, and the founder can change any of them
before Phase 2 starts. The ten that matter most are listed at the end of the
Phase 1 PR description.

## D-0101 — The Secret Key is 128 bits with a 27-character display

- **Options:** (a) 128 bits in 26 characters (130 bits, 2 pad bits) with no
  checksum; (b) 128 bits in a 27-character display (26 data + 1 check); (c) 125
  bits in the brief's exact 26-character format (25 data + 1 check).
- **Choice:** **(b)** — a full 128-bit key printed as
  `SP1-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XX`: 26 key characters (130 bits, the top
  two fixed to zero) followed by a 5-bit check character.
- **Reason:** the founder chose the full 128 bits. The extra character buys back
  the missing three bits and keeps a real typo check. 125 bits would also have
  been safe, but 128 is what the brief asked for.
- **Affects:** SPEC §4.2, §4.3, `docs/diagrams/key-hierarchy.svg`. **Status:** Approved by founder.

## D-0102 — OPAQUE uses the identity KSF

- **Options:** Argon2id KSF inside OPAQUE with the §4.3 parameters; identity KSF.
- **Choice:** identity KSF.
- **Reason:** the OPAQUE password input is already a uniform 256-bit HKDF output
  (`auth_secret`); stretching it again costs unlock time without adding entropy.
  The one place stretching matters — a human password — is §4.3.
- **Affects:** SPEC §4.4. **Status:** Approved by founder.

## D-0103 — The Account Key is wrapped under a derived key, not the MUK itself

- **Options:** `AEAD(MUK, AK)` literally as the brief writes it; derive
  `k_ak = HKDF(MUK, "studge/v1/ak-wrap")` first.
- **Choice:** derived key.
- **Reason:** AGENTS.md rule 3 requires purpose-specific sub-keys, and using one
  key for both OPAQUE derivation and AEAD is key reuse. The brief's notation
  reads as shorthand.
- **Affects:** SPEC §4.5. **Status:** Approved by founder.

## D-0104 — Head pins are stored in the encrypted key bundle as a hint

- **Options:** pins only on the device that verified them; also in the bundle.
- **Choice:** both; the bundle copy is a hint, never the sole anchor.
- **Reason:** a brand-new device otherwise has no anchor at all. The bundle copy
  narrows the rollback window to the first fetch. It does not remove trust on
  first use (R-0102).
- **Affects:** SPEC §4.5, §6.9. **Status:** Approved by founder.

## D-0105 — Sharing uses X25519-only HPKE in v1; the ML-KEM key is stored now

- **Options:** wait for a maintained hybrid X25519+ML-KEM-768 HPKE crate; ship
  X25519 now with the post-quantum identity key already in the account.
- **Choice:** X25519 now; generate and store the ML-KEM-768 identity key;
  **Phase 11 must re-check for a maintained hybrid HPKE / X-Wing crate and
  switch if one exists.**
- **Reason:** no maintained crate offers the hybrid KEM cleanly today, and
  composing it by hand is forbidden. Storing the PQ key now avoids a key
  directory migration for every account later. The founder approved the X25519
  v1 on the Phase 11 re-check condition.
- **Affects:** SPEC §4.6, §9.2; THREAT_MODEL R-0116. **Status:** Approved by founder.

## D-0106 — Certificates and revocations carry `suite` and `type`

- **Options:** sign exactly the brief's field list; add `suite` and `type`.
- **Choice:** add both fields before signing.
- **Reason:** the same identity key signs certificates, revocations and
  transparency entries; without a type field a signature could be replayed in
  another role.
- **Affects:** SPEC §4.7, §4.8. **Status:** Approved by founder.

## D-0107 — Device enrolment requires a possession proof

- **Options:** certify whatever public key the approving device is shown;
  require the new device to sign a single-use nonce.
- **Choice:** signed nonce proof.
- **Reason:** a swapped QR code or a typo must not be enough to enrol a key the
  new device does not hold — that would create either a dead device or one an
  attacker controls.
- **Affects:** SPEC §4.7. **Status:** Approved by founder.

## D-0108 — Wrapping keys are salted with the object id

- **Options:** one `vk-wrap`/`ik-wrap` key for every object; salt with `vault_id`
  and `item_id`.
- **Choice:** per-object salt.
- **Reason:** every vault and item gets an independent wrapping key, so a nonce
  collision or a leaked key in one object cannot spread. It costs nothing.
- **Affects:** SPEC §4.9, §4.10. **Status:** Approved by founder.

## D-0109 — Vaults and items use random UUIDv4 identifiers

- **Options:** derive ids from content; random UUIDv4.
- **Choice:** random UUIDv4 (`vault_id`, `item_id`, `op_id`).
- **Reason:** the brief fixes account and device ids only. Random ids avoid
  leaking structure (a content hash would reveal equality across vaults) and
  avoid collisions between devices creating items offline.
- **Affects:** SPEC §4.1. **Status:** Approved by founder.

## D-0110 — Concrete size limits and quotas

- **Options:** leave them to each implementation; fix numbers in the spec.
- **Choice:** the table in SPEC §7.7 (1 MiB payload, 100 vaults, 250k ops per
  vault, **100 MiB of vault data per account on the free hosted relay**, 1 GiB
  once attachments ship, self-hosters may raise it, 8 MiB request, rate limits).
- **Reason:** every limit is a DoS and cost control; concrete numbers make Phase
  4 testable and can be raised later without a protocol change, because they are
  server policy, not cryptography.
- **Affects:** SPEC §5.6, §7.7. **Status:** Approved by founder.

## D-0111 — No snapshots or compaction in v1

- **Options:** add a snapshot op kind now; keep every op forever.
- **Choice:** full history; compaction deferred to a later schema version.
- **Reason:** snapshots add a second way to reconstruct state and a second way
  to get it wrong. Quotas bound growth, and clients may cache materialised
  state locally.
- **Affects:** SPEC §6.10. **Status:** Approved by founder.

## D-0112 — Add `DELETE /v1/sessions/current`

- **Options:** rely on 24-hour expiry; add an explicit logout endpoint.
- **Choice:** add the endpoint.
- **Reason:** “log out this device” is a user expectation, and a bearer token is
  otherwise valid until it expires.
- **Affects:** SPEC §7.3, §7.4. **Status:** Approved by founder.

## D-0113 — Dummy OPAQUE flow for unknown accounts

- **Options:** answer early for an unknown `account_id`; run a dummy exchange.
- **Choice:** dummy exchange with a random secret.
- **Reason:** it removes an account-enumeration timing oracle, and it is cheap
  because the KSF is the identity function (D-0102).
- **Affects:** SPEC §7.3. **Status:** Approved by founder.

## D-0114 — Folder transport layout

- **Options:** one file per vault; one file per op.
- **Choice:** one file per op named by hash, plus `account.cbor`, `devices.cbor`,
  `head.cbor` and a lock file; atomic rename on write.
- **Reason:** append-only even on a synced folder, and a truncated write is
  detectable by hash. One file per op avoids whole-vault rewrites and sync
  conflicts between devices.
- **Affects:** SPEC §7.10. **Status:** Approved by founder.

## D-0115 — Recovery uses replicated 2-of-3 XOR sharing, no new crate

- **Options:** `sharks`; `vsss-rs`; a 2-of-3 XOR construction from approved
  primitives.
- **Choice:** **(c)** — replicated XOR sharing. Two random 32-byte pads `R1` and
  `R2`; `R3 = R1 ⊕ R2 ⊕ S`; guardian *i* holds pads *i* and *i+1*; any two
  guardians therefore hold all three pads. Each 64-byte share is HPKE-sealed
  with AAD binding `account_id`, `guardian_id` and `share_index`.
- **Reason:** the founder chose a textbook construction from `OsRng` and XOR. It
  is information-theoretically 2-of-3, needs no third-party crate, and is fully
  specified in SPEC §10.2. Phase 12 writes the test vectors (fixed `S`, `R1`,
  `R2`, the expected shares and all three reconstruction pairs).
- **Affects:** SPEC §10.2. **Status:** Approved by founder.

## D-0116 — Scoring: one class per item, explicit empty-vault state

- **Options:** let an item count in several classes; decide what an empty vault
  scores.
- **Choice:** highest weight wins; an empty vault shows “nothing to score yet”
  with value 100 rather than a bare perfect score.
- **Reason:** deterministic and explainable to a non-expert; a 0 for an empty
  vault would look like a failure and a bare 100 like a claim.
- **Affects:** SPEC §8. **Status:** Approved by founder.

## D-0117 — v1 membership is write-or-nothing

- **Options:** add signed capabilities now so a member can hold read-only
  access; ship sharing where every member can write, and say so; postpone
  sharing entirely.
- **Choice:** write-or-nothing in v1, **and Phase 11 must add owner-signed
  capabilities so view-only sharing can be enforced** (issue #18). The UI must
  not offer “view only” until then.
- **Reason:** the relay cannot enforce roles, and peers accept any op signed by a
  certified member device. Without a capability the owner signs, “read-only” is
  a promise the protocol cannot keep — exactly the kind of unbacked security
  claim AGENTS.md forbids. Approved on the condition that Phase 11 adds the
  capabilities. Recorded as R-0113.
- **Affects:** SPEC §9.1; THREAT_MODEL R-0113; issue #18. **Status:** Approved by founder.

## Phase 2 decisions (D-0201 … D-0207)

Implementation choices made while building `core/src/crypto`. Each is consistent
with the approved SPEC; the founder approved all seven when PR #38 was merged.

## D-0201 — Crate versions for Phase 2

- **Choice:** the pinned set below, with `Cargo.lock` committed. All are on the
  AGENTS.md approved list except `thiserror` (error derive), `proptest` and
  `serde_json` (dev-only); none of those does cryptography.

| Crate | Version | Used for (SPEC) | Why this one |
| --- | --- | --- | --- |
| `argon2` | 0.6.0 | Argon2id for the MUK (§4.3) | RustCrypto, RFC 9106, no `unsafe` in our paths |
| `blake3` | 1.8.7 | op hashes, checksum, safety codes (§5.7) | the reference BLAKE3 implementation |
| `chacha20poly1305` | 0.11.0 | XChaCha20-Poly1305 envelopes (§5.1) | RustCrypto AEAD, 24-byte nonce support |
| `ciborium` | 0.2.2 | canonical CBOR (§5.3) | small serde CBOR; we add a strict re-encode check |
| `ed25519-dalek` | 3.0.0 | device/identity signatures (§4.7) | dalek-cryptography, RFC 8032 |
| `getrandom` | 0.4.3 | the only RNG (§4, rule 3) | OS source, no userspace fallback |
| `hkdf` | 0.13.0 | every sub-key (§5.4) | RustCrypto, RFC 5869 |
| `hpke` | 0.15.1 | sealing vault keys (§9.2) | RFC 9180; X25519 KEM; features pinned to `x25519,chacha,alloc,getrandom` |
| `sha2` | 0.11.1 | HKDF/OPAQUE internals (§5.7) | RustCrypto |
| `subtle` | 2.6.1 | constant-time compares (rule 5) | the standard constant-time primitives |
| `thiserror` | 2.0.21 | `CryptoError` derive | no runtime behaviour of its own |
| `unicode-normalization` | 0.1.26 | NFKC passwords (§4.3) | Unicode reference tables |
| `x25519-dalek` | 3.0.0 | HPKE recipient keys (§4.6) | dalek-cryptography |
| `zeroize` | 1.9.1 | secret wiping (rule 4) | the standard zeroization crate |
| `proptest` | 1.12.0 (dev) | property tests | shrinking + reproducibility |
| `serde_json` | 1.0.154 (dev) | the vector file | test-only |

- **Reason:** pinning plus a committed lockfile gives reproducible builds; every
  entry is either on the approved list or does no crypto at all.
- **Affects:** `core/Cargo.toml`, `Cargo.lock`. **Status:** Approved by founder.

## D-0202 — Timestamps are fixed-width RFC 3339 UTC

- **Options:** Unix seconds as an integer; RFC 3339 text; a date-time crate.
- **Choice:** `YYYY-MM-DDTHH:MM:SSZ`, exactly 20 characters, parsed strictly.
  Comparison is numeric through a small civil-date conversion, so no date crate
  is added.
- **Reason:** §6.1 already uses RFC 3339 for ops, and §4.7–4.8 leave the encoding
  open. Fixed width makes the text sort correctly and keeps the wire readable.
- **Affects:** SPEC §4.7, §4.8 (clarification). **Status:** Approved by founder.

## D-0203 — The `test-vectors` feature exposes fixed-nonce sealing

- **Options:** a deterministic RNG behind a feature; a `seal_with_nonce` helper
  behind a feature; no vectors generated in-tree.
- **Choice:** `test-vectors` exposes `aead::seal_with_nonce`, and only that.
  Nonces stay random everywhere else, and `seal` cannot be talked into taking a
  caller nonce in a normal build.
- **Reason:** the vectors need byte-exact ciphertext; a deterministic RNG would
  be a much larger foot-gun than one fixed-nonce function. The feature is
  documented as test-only and CI runs it as a separate step.
- **Affects:** `core/Cargo.toml`, `core/tests/vectors.rs`. **Status:** Approved by founder.

## D-0204 — KDF minimums live in `derive_muk`; tests use a crate-internal raw path

- **Options:** accept any parameters in the primitive and enforce minimums in the
  account layer; enforce in `derive_muk`; make tests slow.
- **Choice:** `derive_muk` rejects anything below 64 MiB / t=3 / p=1 or an
  unknown version. The unit tests that need speed call `derive_muk_raw`, which is
  `pub(crate)` and unreachable from outside the crate.
- **Reason:** defense in depth — a caller cannot accidentally accept a downgraded
  account — while keeping the suite fast. The real parameters are exercised by
  one `#[ignore]` test that verifies the published MUK vector.
- **Affects:** SPEC §4.3. **Status:** Approved by founder.

## D-0205 — The hybrid KEM is available upstream, but v1 stays X25519

- **Options:** wire X-Wing now because `hpke` 0.15 ships it; keep v1 on X25519
  per D-0105 and leave a typed seam.
- **Choice:** keep X25519. `hpke::KemChoice::XWingMlKem768` exists and returns
  `UnsupportedKem`, with a `TODO(security)` that points at Phase 11.
- **Reason:** D-0105 was approved with exactly this condition, and SPEC §9.2
  says v1 wraps with X25519. The finding that the crate now supports X-Wing
  means the Phase 11 re-check can almost certainly flip it on; that is a
  Phase 11 change, not a Phase 2 surprise.
- **Affects:** SPEC §9.2, R-0116. **Status:** Approved by founder.

## D-0206 — The wasm build uses the browser RNG backend for getrandom

- **Options:** leave wasm builds unsupported; enable getrandom's `wasm_js`
  feature for wasm32 only; implement a custom backend.
- **Choice:** enable `wasm_js` in `core-wasm` under
  `cfg(target_arch = "wasm32")` only.
- **Reason:** getrandom 0.4 has no default backend on `wasm32-unknown-unknown`,
  so after Phase 2 added core's RNG the workspace stopped building for the
  extension target and CI caught it. The documented feature uses the browser's
  `Crypto.getRandomValues` through wasm-bindgen and does not affect native
  builds, which keep the OS backend.
- **Affects:** `core-wasm/Cargo.toml`, `Cargo.lock`. **Status:** Approved by founder.

## D-0207 — Every signature covers a BLAKE3 digest, not the raw body

- **Options:** sign the canonical CBOR directly (as §4.7 read for the enrolment
  proof); sign `BLAKE3(canonical CBOR)` for every signed object.
- **Choice:** the digest, for certificates, revocations and enrolment proofs,
  matching the op hash rule in §6.3. SPEC §4.7 was updated.
- **Reason:** one rule across the whole protocol, a fixed 32-byte signed message,
  and domain separation already lives in the body's `suite`/`type` fields.
  **Note:** the Phase 2 code first signed raw bodies and was corrected during the
  PR #38 review; the vectors were regenerated.
- **Affects:** SPEC §4.7, §4.8, §6.3; `core/src/crypto/signing.rs`; vectors.
  **Status:** Approved by founder.

## Phase 3 decisions (D-0301 … D-0306)

Implementation choices made while building the vault model, op log, storage,
import/export, generator and TOTP. Each is consistent with the approved SPEC;
the founder approves them by merging the Phase 3 pull request.

## D-0301 — Crates added in Phase 3, and why each one earns its place

- **Options:** hand-write everything (CSV, XML, TOTP, SQLite); add the smallest
  set of maintained crates; add a general "password manager utilities" bundle.
- **Choice:** the six below, pinned in `core/Cargo.toml` and locked in
  `Cargo.lock`.

| Crate | Version | Used for | Why this one |
| --- | --- | --- | --- |
| `rusqlite` | 0.41.1 | local `LocalStore` (SPEC §6, task item 3) | The brief names it. `bundled` compiles SQLite from source, so there is no system library to trust or version-match. Native targets only (see below). |
| `quick-xml` | 0.42.0 | KeePass XML import/export | Founder's choice (Q1 of the Phase 3 kickoff). No DTD, no entity expansion, no XInclude; `default-features = false` keeps the encoding layer out. |
| `totp-rs` | 6.0.0 | RFC 6238 TOTP (approved crate) | Already on the AGENTS.md list. `otpauth`, `zeroize` and `std` only. |
| `p256` | 0.14.0 | validating a stored passkey private key | Approved crate. Used once, to reject a corrupt PKCS#8 key at import instead of storing a passkey that can never sign. |
| `ml-kem` | 0.3.4 | ML-KEM-768 identity key in the bundle (SPEC §4.6, D-0105) | Approved crate. Generation and 64-byte seed storage only; nothing encapsulates with it in v1. |
| `serde_json` | 1.0.154 | import/export of the JSON formats | Was already a dev-dependency for the vectors. No `serde` derive: the importers read `serde_json::Value` directly, so no proc-macro crate enters the build. |

- **Not added:** a ZIP crate (`zip`, `flate2`) — see D-0304; an XML or CSV
  framework beyond `quick-xml` and the hand-written RFC 4180 reader; a date
  crate (`Timestamp` already exists); `base32` (the Secret Key already has a
  Crockford codec, and TOTP secrets use the standard alphabet through
  `totp-rs`).
- **SQLite is a native-only dependency.** `core-wasm` builds `core` for
  `wasm32-unknown-unknown`, where a C SQLite cannot go, so `rusqlite` lives
  under `[target.'cfg(not(target_arch = "wasm32"))'.dependencies]` and the
  SQLite module behind `#[cfg(not(target_arch = "wasm32"))]`. The browser
  extension keeps its vault in the extension's own storage (Phase 8).
- **Cost accepted:** `totp-rs` with `otpauth` pulls in `url` → `idna` → `icu_*`,
  which is a large data payload for a small feature. Kept anyway because
  hand-rolling percent-decoding and query parsing is a worse trade for a
  password manager; trimming it is a Phase 8 size decision, not a v1 one.
- **Affects:** `core/Cargo.toml`, `Cargo.lock`. **Status:** Approved by founder.

## D-0302 — KeePass XML: quick-xml with every dangerous feature switched off

- **Options:** a hand-written subset parser; `quick-xml`; defer the format.
- **Choice:** `quick-xml` 0.42.0 — the founder's answer at the Phase 3 kickoff.
  The importer rejects any `<!DOCTYPE>`, `<!ENTITY>`, processing instruction,
  unknown **entity reference** (only the five predefined entities and numeric
  character references are resolved), a duplicate key inside one entry and an
  element nested inside an element's text, and caps input at 64 MiB, nesting at
  64 and one element's text at 1 MiB.
- **Correction (PR #41 review):** this decision used to say the importer also
  rejects *unknown elements*. It does not, and should not: every real KeePass
  export carries elements this importer does not model (`Times`, `AutoType`,
  `Binaries`, `CustomData`, …), so rejecting unknown elements would reject every
  real file. Elements outside the modelled set are **ignored**, which is recorded
  as R-0302; unknown entities and malformed values are rejected. The review
  offered either option; the implementer chose to correct this decision rather
  than reject unknown elements, and the founder approved that at merge.
- **Reason:** `quick-xml` is a tokenizer, not a document engine: it does not
  fetch external entities, expand internal ones, or honour DTDs unless asked.
  Refusing those constructs at the token level, plus size and depth caps, closes
  the XXE and billion-laughs classes without inventing a parser. Values are
  assembled byte-exactly (text pieces plus resolved entity references, committed
  when the element closes) and proven by export→import round-trip tests (R-0305).
- **Affects:** `core/src/import/keepass.rs`, `core/src/export/keepass.rs`;
  THREAT_MODEL R-0302, R-0305. **Status:** Approved by founder
  (with the correction, at the merge of PR #41).

## D-0303 — In v1 an op carries the whole item; item keys wait for Phase 5

- **Options:** op payload = the full item state under the vault's `op-payload`
  key; or op payload = a diff, with per-field `item-field` envelopes under each
  item's key.
- **Choice:** the full state, sealed under `op-payload` with AAD
  `op/item`. The `ik` and `item-field` record types stay in the crypto layer
  (they are implemented and tested since Phase 2) and are written by the sync
  engine in Phase 5, where per-item records actually travel.
- **Reason:** SPEC §6.10 already says a client may cache materialised state and
  that v1 has no compaction, so a self-contained op is the simplest correct
  history: materialising is "take the winning op per item", with no replay of
  diffs and no second way to reconstruct state. Encrypting the same fields
  twice (once under the item key, once under the op key) would add 40 bytes per
  field and a second failure mode for no confidentiality gain, because the vault
  key protects both.
- **Consequence to revisit:** sharing a single item across vaults (Phase 11)
  re-encrypts it under the destination vault rather than re-wrapping an item
  key. Recorded as a follow-up.
- **Affects:** SPEC §5.5, §6.1; `core/src/vault`, `core/src/oplog`.
  **Status:** Approved by founder.

## D-0304 — 1PUX import takes the extracted `export.data` JSON

- **Options:** add a ZIP crate and read `.1pux` directly; require the caller to
  extract `export.data`; defer 1Password import.
- **Choice:** the extracted JSON — the founder's answer at the Phase 3 kickoff.
- **Reason:** a `.1pux` is a ZIP whose only interesting member is
  `export.data` (JSON). Reading ZIP means a decompressor in the most
  security-sensitive crate in the project, and core is deliberately I/O-free.
  The CLI and desktop clients (Phases 6–7) open the archive with platform
  tooling and hand core the bytes; the importer documents exactly that contract
  and rejects anything that is not the 1PUX JSON shape.
- **Affects:** `core/src/import/onepassword.rs`. **Status:** Approved by founder.

## D-0305 — `move` ops are rejected in v1

- **Options:** define `move` as a folder move inside one vault; define it as a
  move between vaults; reject the kind until a later phase defines it.
- **Choice:** reject it — the founder's answer at the Phase 3 kickoff. An op
  whose `kind` is `move` is a hard `UnsupportedOpKind` error, never silently
  ignored, and the item is not materialised from it.
- **Reason:** SPEC §6.1 lists the kind but defines no payload, no folder concept
  and no cross-vault semantics. Guessing would put an invented meaning into the
  signed history that cannot be changed without a schema version bump. Rejecting
  is fail-closed: a vault that contains such an op refuses to materialise rather
  than showing a state nobody agreed on. Phase 5/6 defines folders if the
  design needs them.
- **Affects:** SPEC §6.1 (note), `core/src/oplog/materialise.rs`, THREAT_MODEL
  R-0303. **Status:** Approved by founder.

## D-0306 — The local SQLite store keeps only ciphertext and public metadata

- **Options:** store plaintext item rows for speed; store ops and let the client
  materialise; store a plaintext cache alongside.
- **Choice:** the store holds exactly three things: op ciphertext (canonical
  bytes, hash-addressed), wrapped key envelopes, and non-secret metadata
  (`vault_id`, `lamport`, `kind`, `device_id`, `received_at`, schema version).
  There is no plaintext table. A test dumps the whole database file and greps it
  for the demo plaintext, the item titles and the passwords.
- **Reason:** AGENTS.md rule 4 and the A5 threat ("stolen locked device"): a
  local database is the most likely thing an attacker images first. Keeping the
  disk copy ciphertext-only means the same reasoning as the relay applies
  locally, and the query path already has to decrypt to show anything.
- **Cost:** materialising a vault decrypts every op it needs; SQLite indexes on
  `vault_id` and `lamport` keep the scan bounded, and Phase 5 adds a decrypted
  in-memory cache that is dropped on lock.
- **Affects:** `core/src/storage`, THREAT_MODEL R-0304. **Status:** Approved by founder.

## Phase 3 decisions, continued (D-0307 … D-0311)

## D-0307 — `.studgevault` is a container of already-encrypted records

- **Options:** encrypt the backup under a new passphrase-derived key; wrap the
  vault key for the file; ship a container of the records that are already
  ciphertext.
- **Choice:** the container. A backup holds the account record (AK envelope and
  key bundle), each vault's wrapped key, its head and its ops — every one of them
  already sealed by the code that owns it.
- **Reason:** a new file key would need a new HKDF label and a new record type,
  which this phase is not allowed to invent, and it would add a second place
  where a wrong passphrase could produce a silently different file. Because the
  records are individually authenticated, the container needs no MAC of its own:
  a flipped byte inside a record is caught when that record is verified or
  decrypted (tested), and a flipped structural byte is caught by the strict CBOR
  parser. Opening a backup therefore needs exactly what opening the account
  needs: the password and the Secret Key (SPEC §10.1).
- **Consequence:** the header (account id, vault ids, counts, creation time) is
  visible, the same metadata class as R-0101.
- **Affects:** `core/src/export/backup.rs`. **Status:** Approved by founder.

## D-0308 — The EFF large wordlist is bundled, with attribution

- **Options:** fetch a wordlist at runtime; generate one; bundle the EFF list.
- **Choice:** bundle `core/data/eff_large_wordlist.txt` (7776 words, fetched
  unmodified from eff.org on 2026-11-04) with `include_str!`, and record its
  CC BY 3.0 US licence and attribution in `core/data/README.md`.
- **Reason:** a passphrase generator that needs the network is not a passphrase
  generator. The list is a data file, not code, and its licence permits
  redistribution with attribution. Four of its words contain a hyphen
  (`drop-down`, `felt-tip`, `t-shirt`, `yo-yo`), which is why the default `-`
  separator is documented as ambiguous for splitting (not for security).
- **Affects:** `core/data/`, `core/src/generate.rs`. **Status:** Approved by founder.

## D-0309 — TOTP secrets shorter than 128 bits are accepted, and flagged

- **Options:** refuse a secret under 128 bits; accept it silently; accept it and
  surface the weakness.
- **Choice:** accept it through `totp-rs`'s non-compliant builder path, after our
  own parameter checks, and expose `TotpConfig::is_legacy_strength()` so the UI
  can say that the *service* chose a short secret.
- **Reason:** RFC 4226 recommends 160 bits and `totp-rs` refuses under 128, but
  real services still issue 80-bit secrets. Refusing one means refusing the
  user's account, and silently accepting one would hide a weakness the user
  cannot fix. The flag is the honest middle: the code still yields unguessable
  values (2^80), and the UI can explain where it came from.
- **Affects:** `core/src/totp.rs`. **Status:** Approved by founder.

## D-0310 — The conflict order is total: hash breaks a (lamport, device) tie

- **Options:** define the winner as SPEC §6.6 does and leave a tie undefined;
  add a final deterministic tiebreak.
- **Choice:** compare `(lamport, device_id)` as SPEC says, then `op_hash` if both
  are equal. Two different ops from one device with the same clock and the same
  parents (a device that forked itself, e.g. a restored backup) are therefore
  still resolved identically on every client.
- **Reason:** SPEC's rule is total between honest devices but not against one
  device that produced two ops for the same item at the same clock. A tie left
  undefined would make two clients disagree about the same history — exactly the
  failure the hash-chained log exists to prevent. The hash is random-looking and
  cannot be steered to pick a winner in advance.
- **Affects:** SPEC §6.6 (clarification), `core/src/oplog/materialise.rs`.
  **Status:** Approved by founder.

## D-0311 — KDF policy is enforced where the key is derived, not where the file is parsed

- **Options:** reject weak KDF parameters while parsing an account record; reject
  them when deriving the MUK; both.
- **Choice:** at derivation. `AccountBundle::from_cbor` parses any recorded
  parameters, and `derive_muk` refuses anything under the §4.3 floor before it
  runs Argon2.
- **Reason:** a client that cannot even parse the record can only say "corrupt
  file"; one that parses and then refuses says "this account was downgraded",
  which is the message a user needs. The security property is unchanged because
  there is no path to a key without `derive_muk`; the tests use a crate-internal
  raw derivation that is unreachable from outside the crate (D-0204).
- **Affects:** `core/src/account.rs`, `core/src/crypto/kdf.rs`. **Status:** Approved by founder.

## Phase 4 decisions (D-0401 … D-0402)

Implementation choices made while building `studge-relay`. Each is consistent
with the approved SPEC; the founder approves them by merging PR #47.

## D-0401 — Relay crate set: rusqlite over sqlx; no Postgres in v1

- **Options:**
  - (a) `sqlx` 0.9 + SQLite driver (async, macro-checked queries, `sqlx::migrate!`);
  - (b) `rusqlite` (sync, bundled SQLite, `spawn_blocking` wrapper);
  - (c) `sqlx` with the Postgres feature for future parity.

- **Choice:** **(b)** — `rusqlite 0.41.1` with `features = ["bundled"]`, wrapped
  in `tokio::task::spawn_blocking`. The Postgres feature is deferred (PROGRESS.md).

- **Reason for dropping sqlx:** `sqlx 0.9.0` requires `libsqlite3-sys ^0.37`,
  which resolves to `libsqlite3-sys 0.37.0`; that version carries
  **RUSTSEC-2026-0459** (use-after-free in bundled SQLite). Using `rusqlite 0.41.1`
  (the same version as `studge-core`) keeps only one copy of `libsqlite3-sys` (0.39.1)
  in the binary and eliminates the advisory without an ignore entry.

- **Remaining relay crates and why:**

  | Crate | Version | Used for | Why |
  |---|---|---|---|
  | `opaque-ke` | 4.0.1 | OPAQUE registration and login (SPEC §4.4) | Already approved for core; ristretto255 + identity KSF (D-0102) |
  | `rand` | 0.8.5 | `OsRng` handle for opaque-ke | OS source only; same version as core |
  | `sha2` (0.10.x alias `sha2_kex`) | 0.10.9 | TripleDh key-exchange hash | opaque-ke's canonical KE digest |
  | `tower-http` | 0.7.1 | Security headers, CORS, body limit | Single HTTP framework middleware tower |
  | `tower` | 0.5.2 | `ServiceExt` for unit tests | HTTP service abstraction |
  | `toml` | 0.9.11 | Relay config file | Minimal TOML parser; no proc-macro path |
  | `ciborium` | 0.2.2 | CBOR op-list parsing | Already in core (D-0201) |
  | `serde_json` | 1.0.154 | Account record serialisation | Already in core |
  | `rusqlite` | 0.41.1 | SQLite storage (SPEC §7.9) | See above |
  | `zeroize` | 1.9.1 | Zeroizing server-setup key bytes | Already in core; same version |
  | `tracing` / `tracing-subscriber` | 0.1.44 / 0.3.20 | Structured logging | Standard Rust async logging |
  | `reqwest` (dev) | 0.12.24 | Integration tests | rustls-tls; no native TLS |
  | `tempfile` (dev) | 3.23.0 | Temp dirs for setup-key tests | Standard |

- **Affects:** `relay/Cargo.toml`, `core/Cargo.toml`, `Cargo.lock`.
  **Status:** Approved by founder (at the merge of PR #47).

## D-0402 — RUSTSEC-2026-0387: crypto-bigint 0.5.5 timing side-channel via opaque-ke

- **Advisory:** RUSTSEC-2026-0387 — timing side-channel in big-integer arithmetic
  in `crypto-bigint < 0.7.6`. Fixed in `crypto-bigint 0.7.6`.

- **Call path investigation (cargo tree):**
  `opaque-ke v4.0.1` → `voprf v0.5.0` → `elliptic-curve v0.13.8` → `crypto-bigint v0.5.5`

  The `elliptic-curve v0.13` crate is used for the `hash2curve` abstraction
  (mapping OPAQUE messages to group elements). However, the actual ristretto255
  group arithmetic — the OPRF blind/unblind, scalar multiplication for the key
  exchange — is implemented entirely by **`curve25519-dalek v4.1.3`**, which uses
  its own constant-time limb arithmetic over GF(2²⁵⁵−19) and does **not** delegate
  to `crypto-bigint`. The `crypto-bigint 0.5.5` code is compiled into the binary
  but the hot cryptographic paths do not go through its big-integer routines.

  Evidence: `cargo tree -p studge-relay` shows `elliptic-curve v0.13.8` listed
  under `voprf` with the `hash2curve` feature; `curve25519-dalek` is the separate
  subtree used for scalar/field operations.

- **Revised severity:** **low** (not medium). The advisory's description of
  "OPAQUE server-side key-exchange arithmetic" is technically accurate for
  non-ristretto suites; for our ristretto255 suite the crypto-bigint code is not
  exercised on the critical path.

- **Exit condition:** upgrade when `opaque-ke` releases a version that pins
  `crypto-bigint ≥ 0.7.6`. The advisory is ignored in `deny.toml` with an
  inline justification and tracked as R-0405 in `THREAT_MODEL.md`.

- **Affects:** `deny.toml`, `THREAT_MODEL.md` R-0405.
  **Status:** Approved by founder (at the merge of PR #47).

## D-0501 — Sync transport crate layout and dependency set (Phase 5)

- **Decision:** Create a new workspace crate `studge-sync-transports` for
  `FolderTransport` and `HttpRelayTransport`.  `studge-core` retains only
  `MemoryTransport` (no I/O, no network).  `reqwest 0.12` (blocking, rustls-tls,
  json) lives in `studge-sync-transports`, not in `core`.  `tempfile 3.23`
  stays as a dev-dep in `test-harness` and `sync-transports`.

- **Context:** Phase 5 originally placed all transports inside `studge-core`,
  which pulled `reqwest` into core and caused the wasm build to fail (Fix 1
  gated the re-exports; review Fix 2 moved the crates out entirely).  `studge-core`
  must compile for `wasm32-unknown-unknown` without any I/O or network crates.
  `SyncEngine::sync()` received a `now: Timestamp` parameter so that core
  makes no `SystemTime` calls (which panic on wasm).

- **Options considered:**
  - Keep everything in core behind `cfg(not(target_arch = "wasm32"))`: works
    but pollutes core's dependency tree and makes wasm builds fragile.
  - Separate crate `studge-sync-transports` (chosen): clean split, core stays
    I/O-free, easy to evolve independently.
  - Feature flag in core: adds feature-flag complexity without real benefit.

- **Choice:** `studge-sync-transports` crate (native-only, never compiled for
  wasm32) with `reqwest 0.12` (blocking + rustls-tls) for `HttpRelayTransport`
  and `std::fs` only for `FolderTransport`.  `tempfile` is test-only.

- **Security note:** `HttpRelayTransport` uses `rustls-tls` only (no OpenSSL),
  satisfying the `deny.toml` OpenSSL ban.  Certificate validation is on by
  default.  `CDLA-Permissive-2.0` (webpki-roots, transitive via reqwest) was
  added to the `deny.toml` allow-list.

- **Affects:** `Cargo.toml` (workspace), `core/Cargo.toml`,
  `sync-transports/Cargo.toml`, `test-harness/Cargo.toml`.
  **Status:** Approved by founder (at the merge of PR #54).

## D-0601 — Maximum 100 devices per account

- **Decision:** An account may have at most 100 enrolled (non-revoked) devices.
  Enrolling the 101st device is refused with `413`/`quota_exceeded`.

- **Context:** Device enrolment is the only path that grows per-account state
  without a vault; an unbounded count lets an attacker exhaust storage and
  session capacity.  The relay already caps vaults (SPEC §7.7); devices need
  the same bound.

- **Options considered:**
  - No limit: simplest, but leaves a resource-exhaustion vector.
  - 100 devices per account (proposed): matches the vault cap and is far above
    any realistic household or small-team size.

- **Choice:** Cap at 100 devices per account, enforced before any write, with
  `413`/`quota_exceeded` when exceeded.

- **Affects:** `relay/src/routes/account.rs` (`enrol_device`), `relay/src/store.rs`
  (`add_device`, new `device_count`).
  **Status:** Approved by founder (at the merge of PR #57).

## D-0602 - CLI crates

- **Decision:** The `studge` CLI uses `clap 4` (derive), `rpassword 7`,
  `arboard 3`, `keyring 4` (platform-native backends only), `anyhow 1`,
  `blake3 1`, `zeroize 1`, `thiserror 2`, `serde`/`serde_json`. Dev-only:
  `assert_cmd`, `predicates`, `tempfile`.

- **Context:** Phase 6 command-line client.

- **Choice:** Platform-native keyring backends only; no OpenSSL.

- **Affects:** `cli/Cargo.toml`.
  **Status:** Proposed.

## D-0603 - CLI session design

- **Decision:** A session stores only a random 32-byte session key in the OS
  credential store, plus a session file holding the Account Key sealed under
  that session key (record type `session/ak`, account-scoped) with an expiry
  timestamp and device id inside the sealed plaintext. Default expiry 10
  minutes, configurable. The master password is never stored. The Secret Key
  may stay in the OS store and `lock` does not delete it.

- **Context:** Review fix for PR #58.

- **Choice:** Session key used only for this one record.

- **Affects:** `cli/src/session.rs`, `core/src/crypto/aad.rs`.
  **Status:** Proposed.

## D-0604 - --password-stdin replaces STUDGE_PASSWORD

- **Decision:** Remove the `STUDGE_PASSWORD` environment variable. Add
  `--password-stdin` to password-reading commands.

- **Context:** Review fix for PR #58.

- **Choice:** `--password-stdin` flag.

- **Affects:** `cli/src/commands/*.rs`.
  **Status:** Proposed.
## D-0801 — `psl` crate for autofill origin matching (Phase 8)

- **Decision:** use `psl` 2.1.276 (with `psl-types` 2.0.11) in `studge-core`
  for public-suffix-list lookups in `core/src/vault/matching.rs`.
- **Options considered:** `publicsuffix` 2.x (needs the list supplied at
  runtime — not acceptable, no network in core), `publicsuffix2` (static
  embed but a fork with a less active maintenance record), vendoring a
  hand-cut list (drifts from the real PSL; wrong suffix rules are a phishing
  hole). `psl` embeds the full Mozilla PSL statically in the binary, is pure
  Rust (compiles to wasm32), has no crypto surface, and is the crate the
  `publicsuffix` docs themselves recommend for static embedding.
- **Why:** base-domain URL matching must use the real PSL or
  `example.com.evil.io` matches an `example.com` entry. The list is compiled
  in, so there is no runtime fetch and no update channel to attack.
- **Affects:** `core/Cargo.toml`, `Cargo.lock`, `core/src/vault/matching.rs`.
  **Status:** Approved by founder (Phase 8 plan, 2026-12-11).
## D-0901 — Fixed AAGUID for Studge Pass passkeys (Phase 9)

- **Decision:** all passkeys created by Studge Pass report the same AAGUID, the first 16 bytes of SHA-256("studge/v1/aaguid") = `dfab8396ebf8b917b72a2ce3b2979401`, in attested credential data.
- **Options considered:** all-zero AAGUID (means "no attestation" per WebAuthn; hides that the authenticator is Studge Pass), a random per-credential AAGUID (meaningless, breaks filtering), per-device AAGUID (leaks device count to RPs).
- **Why:** we always use attestation format "none" with an empty attStmt, so the AAGUID carries no attestation claim; a single constant identifies the software authenticator without per-device leakage. Documented here per the Phase 9 plan.
- **Affects:** `core/src/webauthn.rs` (`AAGUID`), unit test pins the value.
  **Status:** Approved by founder (Phase 9 plan, 2026-12-11).

## D-0902 — HMAC-SHA-256 built on `sha2` for the PRF extension (Phase 9)

- **Decision:** implement RFC 2104 HMAC-SHA-256 directly on the approved `sha2` crate instead of adding the `hmac` crate.
- **Options considered:** `hmac` crate (well-known, maintained, but not on the AGENTS.md approved list — adding it needs founder approval), `hkdf` crate (wrong primitive: HKDF is extract-then-expand, not HMAC).
- **Why:** AGENTS.md rule 1 allows only listed crypto crates; HMAC is a two-line standard construction over an approved hash, pinned by the RFC 4231 test vector in `core/src/webauthn.rs` tests.
- **Affects:** `core/src/webauthn.rs` (`hmac_sha256`, `prf_eval`). **Status:** Approved by founder (Phase 9 plan, 2026-12-11).

## D-0903 — Signature counter stays 0 for synced passkeys (Phase 9)

- **Decision:** passkeys stored in the synced vault always use signCount 0 in authenticatorData; the vault field `sign_count` records 0.
- **Options considered:** incrementing a real counter (breaks under multi-device sync — two devices signing with the same counter value is exactly the clone-detection false positive the WebAuthn counter is meant to catch; the vault is the source of truth for the key, not the device).
- **Why:** the credential is backed up and synced by design (BE|BS flags set), so a per-device counter cannot be monotonic across devices. RPs that require counter > 0 will reject these credentials; that is the RP's policy choice, and we do not fake counters.
- **Affects:** `core/src/webauthn.rs` (`create_passkey`, `sign_assertion`). **Status:** Approved by founder (Phase 9 plan, 2026-12-11).

## D-0904 — PRF / hmac-secret design (Phase 9)

- **Decision:** each passkey item carries a hidden 32-byte random `prf_secret` field. When an RP requests the PRF extension, the extension returns `prf = HMAC-SHA-256(prf_secret, SHA-256(clientDataJSON))` (WebAuthn L3 hmac-secret evaluation), computed in Rust core; the secret never leaves the vault.
- **Options considered:** deriving the PRF secret from the credential private key (ties PRF output to the signing key — a PRF output leak would then be an oracle against the key; separate random secret avoids that), storing no secret and not supporting PRF (breaks sites that require it).
- **Why:** a per-credential random secret is the design the hmac-secret extension was built for; keeping it separate from the ES256 key means PRF outputs reveal nothing about the signing key.
- **Affects:** `core/src/webauthn.rs` (`prf_eval`), `core-wasm` passkey API, `core/src/vault/templates.rs` (hidden field). **Status:** Approved by founder (Phase 9 plan, 2026-12-11).

## D-0905 — CXF export sealed with HPKE until CXP is final (Phase 9)

- **Decision:** FIDO CXF v1.0 import/export uses the CXF JSON document structure (header → accounts → items → typed credentials: `passkey`, `basic-auth`, `note`, `totp`). Because the CXP encryption profile (JWE-in-zip) is still a working draft, the exported file is instead a single HPKE-sealed envelope (existing `core/src/crypto/hpke.rs`, X25519 + HKDF-SHA-256 + ChaCha20-Poly1305) to the account's HPKE recipient public key from the key bundle, CBOR-encoded. Import opens it with the unlocked account's recipient key.
- **Options considered:** plaintext CXF JSON (unacceptable — it contains private keys and passwords), waiting for CXP (draft, no stable interop target), password-based encryption (reuses the master password — rejected: export files should be openable with the account key alone and never touch the password path).
- **Why:** HPKE to the account key is already built, audited and wire-stable in v1; the envelope binds suite + account id in the AAD. When CXP stabilises, a CXP export can be added alongside without changing this one.
- **Affects:** `core/src/export/cxf.rs`, `core/src/import/cxf.rs`, `core-wasm` export/import API. **Status:** Approved by founder (Phase 9 plan, 2026-12-11).

## D-1001 — Opt-in HIBP Pwned Passwords range lookup via an injected BreachLookup (Phase 10)

- **Decision:** breach checks are offline-only by default (zxcvbn dictionaries +
  keyed in-memory reuse scan). A user setting, OFF by default, enables
  k-anonymity range queries to `https://api.pwnedpasswords.com/range/{prefix5}`
  through a `BreachLookup` trait injected into core (same pattern as `Transport`),
  so core still makes no network calls. Only the first 5 hex chars of the
  password's SHA-1 leave the device (computed with the `sha1` crate, approved by
  the founder for this single non-security format-matching use); `Add-Padding: true`;
  fixed `User-Agent: studge-pass`; 10 s timeout; one request per unique prefix,
  at most one in flight; encrypted 7-day cache in the vault store (AAD record
  type `hibp-cache`, keyed by item id + password-version hash, never the
  password). The full SHA-1 and the password are never logged, persisted or sent;
  a unit test pins that only 5 hex chars cross the BreachLookup boundary. On
  wasm32 the Rust trait cannot be implemented from JS, so the extension computes
  the prefix via a pure core function and does the `fetch` in the background
  worker, feeding the parsed suffixes back into core's matcher.
- **Options considered:** always-on HIBP (rejected: network by default), offline
  bundled hash list only (kept as the default; a static list drifts), full-hash
  upload (never: defeats k-anonymity).
- **Why:** SPEC §8.3 v1 said "no range queries in v1"; this amends it to opt-in per
  product decision, with the trait keeping core network-free and the extension
  using `optional_host_permissions` requested only while the setting is on.
- **Affects:** `core/src/health/` (`BreachLookup`, prefix/match functions),
  `sync-transports` (desktop reqwest impl), `extension/src/background.ts`
  (fetch impl), `docs/SPEC.md` §8.3, THREAT_MODEL R-1001.
  **Status:** Approved by founder (2026-12-13, with the SPEC diff shown first).

## D-1002 — Signed site-capability dataset built from 2factorauth/twofactorauth (Phase 10)

- **Decision:** ship a compact, signed site-capability dataset compiled by
  `tools/build-sites.mjs` from a pinned checkout of
  `2factorauth/twofactorauth` @ `04cbdd2a85a47086890b6f939be5d3042ca4a822`
  (2577 entries at that SHA). Source licence: **MIT** (LICENSE.md, © 2021-
  2factorauth and Contributors) — permissive, compatible with GPL/AGPL
  distribution; the licence text stays in the source repo and is cited here.
  Upstream schema: `entries/<letter>/<domain>.json`, each
  `{ "<Name>": { "domain": ..., "tfa": ["totp", ...], ... } }`; `tfa` is
  absent for sites with no known 2FA (treated as `[]`).
- **Mapping (v1):** `domain` (lowercased, ASCII-only enforced so JS sort ==
  UTF-8 byte order == Rust `BTreeMap`) → `{ passkey, twofa, change_password_url }`.
  Upstream has **no passkey field**, so `passkey = tfa includes "u2f" or
  "webauthn"` — a documented heuristic (security-key support implies WebAuthn
  on the major sites); upstream has **no change-password URL field**, so
  `change_password_url` is omitted (null) in v1. `twofa` is the normalised
  upstream `tfa` list.
- **Signing:** the canonical JSON `{"version":1,"sites":{...}}` (compact,
  sorted domains, site fields in declaration order) is signed with the
  project Ed25519 key (context `studge/v1/sites-dataset` handled by the
  signing key usage; the signed bytes are the canonical JSON itself). The
  private key lives only in `STUDGE_SITES_SIGNING_KEY` outside the repo; the
  public key is the constant `SITES_SIGNING_PUBLIC_KEY` in
  `core/src/health/sites.rs`. The signed dataset is embedded at
  `core/data/sites-v1.json` and verified on load with a hard error on any
  failure — the UI shows "capability data unavailable", never unsigned data.
  A unit test pins the exact canonical bytes so the Node tool and Rust stay
  byte-compatible; `cargo test` verifies the embedded file against the
  constant, which is the CI tamper check (CI has no private key and cannot
  re-sign).
- **Options considered:** per-site network lookups (rejected by SPEC §8:
  no per-site lookups, device-side only), bundling upstream raw files
  (rejected: 2577 files vs one 210 KB signed file), trusting unsigned data
  (never).
- **Affects:** `tools/build-sites.mjs`, `core/src/health/sites.rs`,
  `core/data/sites-v1.json`, extension/desktop dataset loading.
  **Status:** Proposed (Phase 10).

## D-1101 — X-Wing (draft-connolly-cfrg-xwing-kem-06) for share-wraps (Phase 11)

- **Decision:** vault-key shares (§9.2) use HPKE base mode with the X-Wing
  hybrid KEM (X25519 + ML-KEM-768) via `hpke` 0.15.1 `Kem::XWing`, which pulls
  the `x-wing` crate. Cargo.lock resolves **x-wing 0.1.1** (+ turboshake 0.7.1),
  which implements **draft-connolly-cfrg-xwing-kem-06** (HPKE KEM id 0x647a,
  Npk 1216, Nsk 32, Nenc 1120, Nss 32); licence Apache-2.0 OR MIT, `cargo deny`
  licenses/bans/advisories clean, wasm32-unknown-unknown build of
  `studge-core-wasm` green. The share-wrap suite id is **`v1-xw-d06`**, bound to
  draft 06: a later draft change is a new suite id, never a silent change. The
  account's X-Wing seed is derived, not stored:
  `xwing_seed = HKDF-SHA256(ikm = kem_seed(64B), salt = account_id, info = "studge/v1/xwing-seed", L = 32)`;
  the X-Wing public key (1216 B) is published as the `xwing` field of the KT
  entry (§9.3). The draft-06 published test vectors are pinned in a core KAT
  (dev-dependency on x-wing 0.1.1, test-only). Account-bundle and CXF envelopes
  keep suite `v1` (X25519); their wire format is unchanged. This satisfies the
  D-0105 condition for share-wraps; R-0116 closes.
- **Options considered:** keep X25519 (rejected: D-0105 required the switch if
  a maintained crate exists; it does), ML-KEM-768 alone (rejected: not
  hybrid, no classical fallback), X25519MLKEM768 draft codepoints (superseded
  by X-Wing draft-06), hand-rolling a hybrid (never).
- **Why:** hybrid PQ share-wraps with a maintained, audited crate; suite id
  bound to the draft version so upgrades are explicit.
- **Affects:** `core/Cargo.toml` (hpke `mlkem` feature), `Cargo.lock`,
  `core/src/crypto/hpke.rs`, `core/src/crypto/keys.rs`, `core/src/account.rs`,
  `core/src/crypto/labels.rs`, SPEC §4.6/§9.2, THREAT_MODEL R-0116.
  **Status:** Approved by founder (Phase 11 plan, with the draft-binding
  condition; x-wing 0.1.1 explicitly approved).

## D-1102 — Owner-signed capabilities for roles (Phase 11)

- **Decision:** membership is a `membership` op whose sealed payload carries a
  list of capabilities; each capability is
  `CBOR{suite:"v1", type:"capability", vault_id, member_account_id,
  member_key_fingerprint = BLAKE3(member identity ed25519 pubkey), role ∈
  owner|editor|viewer, key_epoch, issued_at}` signed by the owner's identity
  signing key over the BLAKE3 digest (D-0207). Clients reject ops from
  non-members, content ops from viewers, and membership/rotation ops whose
  capabilities are not owner-signed; a membership view with a lower key_epoch
  than one already applied is rejected. A viewer still holds the VK and can
  read everything — "view-only" means honest clients refuse viewer writes
  (stated plainly in SPEC §9.1 and the UI). Closes R-0113; implements D-0117.
- **Options considered:** relay-enforced roles (rejected: relay is an attacker,
  R-0601), ACL inside the VK (rejected: no per-op binding), capability in
  every op (rejected: membership ops are enough, epoch monotonicity guards
  rollback).
- **Why:** roles become as verifiable as any other vault change, anchored to
  the KT-pinned identity key.
- **Affects:** `core/src/share/capability.rs`, `core/src/share/state.rs`,
  `core/src/oplog/*`, SPEC §9.1, THREAT_MODEL R-0113, issue #18.
  **Status:** Approved by founder (Phase 11 plan).

## D-1103 — Rotation = new epoch, new ops under the new key (Phase 11)

- **Decision:** a `key_rotation` op carries the new VK at `key_epoch + 1`
  wrapped to each remaining member (X-Wing share-wrap, `info` binds vault,
  member, epoch). New ops are sealed under the new epoch's op-payload key;
  old ops stay readable with the old epoch's key (option (a)). There are no
  `ik` records in v1 (D-0303), so nothing else is re-wrapped. A rotation to an
  epoch ≤ the current one is rejected. R-0105 wording kept verbatim: the removed
  member keeps whatever they already had but cannot read anything written
  after the rotation.
- **Options considered:** re-wrap every item key under the new VK (rejected:
  O(items) and pointless while `ik` records don't exist), single-key forever
  (rejected: removed member could read forever).
- **Why:** removal actually cuts off future reads with O(members) work.
- **Affects:** `core/src/share/rotate.rs`, `core/src/oplog/*`, SPEC §9.5.
  **Status:** Approved by founder (Phase 11 plan, option (a)).

## D-1104 — Relay `vault_members` table is access control only (Phase 11)

- **Decision:** migration 0004 adds `vault_members(account_id, vault_id,
  member_account_id, role, added_at)`; `POST/GET /v1/vaults/:id/ops` require
  the caller to be the vault owner (migration 0003) or a listed member. The
  table is written only when an owner's membership op is accepted, and is used
  for access control and quotas — never trusted for membership truth (SPEC
  §9.1). R-0601 preserved.
- **Options considered:** no table, any authenticated account can touch any
  vault id (rejected: quota abuse, R-0601), relay verifies membership ops
  cryptographically (rejected: relay must stay ciphertext-only).
- **Why:** least privilege at the relay without giving it any say over who
  is really in a vault.
- **Affects:** `relay/migrations/0004_vault_members_kt_invites.sql`,
  `relay/src/routes/vault.rs`, `relay/src/store.rs`, SPEC §7.4/§9.1.
  **Status:** Approved by founder (Phase 11 plan).

## D-1105 — Key-transparency log: hand-rolled RFC 6962, relay key from a file (Phase 11)

- **Decision:** the KT log is a hand-rolled RFC 6962 Merkle tree (SHA-256,
  0x00 leaf / 0x01 node prefixes; `sha2` is on the approved list — no new
  crate). Append-only `kt_log` table, no UPDATE/DELETE path. Entries
  `{account_id, ed25519, x25519, mlkem768, xwing, epoch}` are signed by the
  account identity key (`kt-entry`). STHs are signed by a relay log key read
  from a **file path in the relay config** (env `STUDGE_KT_LOG_KEY_FILE`,
  never committed; missing file = fail to start outside tests); the log
  public key is pinned as a constant in clients (dev key marked, founder swaps
  before release, same pattern as the sites dataset). Endpoints:
  `POST /v1/keys`, `GET /v1/keys/:account_id` (entry + inclusion proof vs
  latest STH), `GET /v1/kt/sth`, `GET /v1/kt/consistency?from&to`. Clients
  pin the last verified STH in the encrypted account bundle, verify inclusion
  + consistency on every lookup, fail closed, and **refuse a pinned STH whose
  tree size is smaller than the one already pinned** (stale-bundle rollback,
  evil-relay tested). Devices cross-check STHs via the bundle. The entry's
  `ed25519` must equal the account-record identity key (TOFU anchor, R-0404).
  The account_record wire format is unchanged. RFC 6962/9162 test vectors
  (sizes 0/1/powers of two/off-by-one) pin the tree.
- **Options considered:** a new Merkle crate (rejected: AGENTS.md rule — sha2
  suffices), relay-signed-only log (rejected: no proof of append-only), Trillian
  or similar (rejected: overkill for one operator, new deps).
- **Why:** key substitution by the relay becomes detectable; residual
  withholding/split-view risk stays R-0110 with consistency + gossip
  mitigations.
- **Affects:** `core/src/kt.rs`, `relay/migrations/0004_*.sql`,
  `relay/src/routes/kt.rs`, `relay/src/store.rs`, `relay/src/config.rs`,
  `core-wasm`, SPEC §9.3/§7.4, THREAT_MODEL R-0110/R-0404/R-1101+.
  **Status:** Approved by founder (Phase 11 plan, with the rollback check).

## D-1106 — Safety code: symmetric, XOF 12×5 bytes, decimal groups (Phase 11)

- **Decision:** `pair(X) = account_id ‖ ed25519 ‖ x25519 ‖ mlkem768 ‖ xwing`
  (fixed lengths 16/32/32/1184/1216 — no prefixes needed); sort the two pairs
  by account_id bytes; `digest = BLAKE3-XOF("studge/v1/safety-code" ‖ first ‖
  second, 60)`; each 5-byte chunk is a big-endian uint reduced mod 100000,
  zero-padded to 5 digits → 12 groups of 5 (60 digits). Symmetric, so both
  parties see the same code; pinned by a known-answer vector in SPEC §9.4 and
  `core/src/share/safety.rs`. Verification state is sealed in the vault
  under AAD record type `contact-verify`; key change on a verified contact =
  blocking warning. (Fixes the order-dependent formula of the old §9.4.)
- **Options considered:** Crockford base32 groups (old §9.4; rejected: not
  symmetric as written and harder to compare aloud), 12 words from a wordlist
  (rejected: no wordlist dependency; digits are language-neutral and render
  in every script incl. Devanagari).
- **Why:** exact, testable, symmetric encoding over the published KT keys.
- **Affects:** `core/src/share/safety.rs`, `core/src/crypto/aad.rs`,
  SPEC §9.4, THREAT_MODEL R-1103.
  **Status:** Approved by founder (Phase 11 plan, encoding exactly as amended).

## D-1107 — Invites: signed link + out-of-band code, MAC acceptance, no PAKE (Phase 11)

- **Decision:** the link carries only the signed invite (never the code). The
  code is 256 bits from OsRng, shown as grouped base32 + QR, sent by a
  different channel, expiry **24 h**. The invitee sends the relay only
  `acceptance = {invite_id, invitee_account_id, invitee_key_fingerprint, mac}`
  with `mac = HMAC-SHA256(HKDF(code, salt = invite_id, info = "studge/v1/invite-accept"), canonical(acceptance minus mac))`.
  **The relay never sees the code, not even inside TLS, and stores nothing
  derived from it**; it enforces single use and a 5-attempt limit per invite
  (attempts tied to the session; burning an invite is DoS on that invite only,
  R-1107). Only the owner's client verifies the MAC (constant time), then
  checks the invitee's keys via KT before wrapping the VK. The code
  authenticates the invitee to the owner; key substitution is caught by KT +
  safety codes, not by the code. No PAKE crate (none on the approved list;
  not needed with the MAC design).
- **Options considered:** PAKE (rejected: no approved crate, and the MAC
  design already keeps the code off the relay), relay-stored Argon2id(code)
  (rejected by founder: relay must not store code-derived data), short
  human-typed code (rejected: 256-bit code via QR/copy, no typing needed).
- **Why:** the relay learns nothing about the code and cannot verify or
  brute-force it; the owner authenticates the invitee.
- **Affects:** `core/src/share/invite.rs`, `relay/src/routes/invites.rs`,
  `relay/migrations/0004_*.sql`, SPEC §9.6/§7.4, THREAT_MODEL R-1107.
  **Status:** Approved by founder (Phase 11 plan, MAC design as amended).

## D-1108 — "Family caretaker" vault template as core data (Phase 11)

- **Decision:** one template defined in `core/src/vault/templates.rs`: fixed
  name, suggested item types (login, secure note, identity, card) and a short
  guidance string. Templates are signed core data, never fetched from the
  network; the UI (Part B) offers it in the new-vault dialog.
- **Options considered:** remote template gallery (rejected: network + trust),
  user-defined templates in v1 (deferred to a later phase).
- **Why:** families get a sane starting vault with guidance, offline.
- **Affects:** `core/src/vault/templates.rs`, desktop/extension UI (Part B),
  SPEC §9.7. **Status:** Approved by founder (Phase 11 plan).

## D-1109 — `qrcode` npm package for invite-code/safety-code QRs (Phase 11b)

- **Decision:** pin `qrcode@1.5.4` (MIT, no install scripts) as a dependency of
  `@studge/design`, with `@types/qrcode@1.5.3` (dev). It renders QR codes as SVG
  strings (`toString(text, { type: "svg" })`), so it works in the desktop webview,
  the extension popup and the preview page with no canvas dependency.
- **Options considered:** hand-rolled QR encoder (rejected: error-prone, and QR
  is exactly the kind of code not to hand-roll); canvas-based libs (rejected:
  no canvas in the extension popup CSP); server-side QR (rejected: the code is
  secret-adjacent and must never leave the device).
- **Rule kept:** a QR never encodes the invite link and the code together —
  they travel by different channels (SPEC §9.6). The UI renders a QR for the
  code only, and tells the user to send the code by a different app than the link.
- **Why:** invites and safety-code comparison need scannable codes on phones;
  typing 52 base32 chars is a phishing/error hazard.
- **Affects:** `design/package.json`, `pnpm-lock.yaml`. **Status:** Approved by
  founder (Phase 11b plan, 2026-12-15).

## D-1201 — Recovery sharing primitive stays replicated 2-of-3 XOR (Phase 12)

- **Decision:** keep D-0115. The phase-12 brief suggested Shamir via
  `vsss-rs`; that suggestion is **superseded by D-0115**. `S`, the pads and the
  shares live in `Zeroizing` buffers; XOR and comparisons are constant-time
  where they touch secrets.
- **Options considered:** `sharks`; `vsss-rs`; replicated XOR (chosen, D-0115).
- **Why:** information-theoretically 2-of-3, zero new crates, fully specified
  in SPEC §10.2 with patterned KATs.
- **Affects:** SPEC §10.2, `core/src/recovery/`. **Status:** Approved by founder (Phase 12 plan).

## D-1202 — Recovery shares, approvals and emergency grants use X-Wing `v1-xw-d06` (Phase 12)

- **Decision:** extend D-1101 from share-wraps to all Phase 12 sealing: guardian
  shares (§10.2), guardian approvals re-sealed to the request key (§10.8) and
  emergency grants (§10.4) use HPKE base mode with the X-Wing hybrid KEM, suite
  id `v1-xw-d06`, `info`/AAD bound to `{suite, account_id, guardian_id or
  contact_id, key fingerprint, share_index, recovery_epoch / vault_id,
  key_epoch, grant_id, record_type}`. Every guardian/contact public key is
  resolved through KT (§9.3) and any proof failure is a hard error.
- **Why:** SPEC §10.2's X25519 was written before D-1101 moved share-wraps to
  X-Wing; one sealing suite for all cross-account wraps in v1. The account
  identity encryption key stays X25519; X-Wing keys come from the KT entry.
- **Affects:** SPEC §10.2/§10.4/§10.8, `core/src/recovery/`, `core/src/emergency/`.
  **Status:** Approved by founder (Phase 12 plan).

## D-1203 — Recovery confirmation code: 10 digits, local-only, never auto-approve (Phase 12)

- **Decision:** the defense against a relay-forged recovery request (or a swapped
  `request_pubkey`) is a 10-digit code derived as
  `BE_uint64(BLAKE3-XOF("studge/v1/recovery-confirm" || canonical_cbor(request))[0..8]) mod 10^10`,
  rendered zero-padded. The owner reads it to each guardian out of band; the
  guardian's client refuses to approve until the guardian has typed the matching
  code (constant-time compare). The code is computed locally on both sides and
  is never sent to the relay. 10 digits ≈ 2^33.2 is enough for a one-shot
  binding: each request is displayed once and approved at most once per
  guardian.
- **Options considered:** 6 digits (too weak for a displayed-once code);
  sending the code to the relay for verification (rejected: the relay must never
  see it); PAKE (rejected for invites in D-1107, same reasoning).
- **Affects:** SPEC §10.7, `core/src/recovery/`, THREAT_MODEL R-1201.
  **Status:** Approved by founder (Phase 12 plan).

## D-1204 — The Secret Key rotates at a completed recovery (Phase 12)

- **Decision:** SPEC §4.2's "never changed for the life of the account" gains one
  exception: at a **completed** recovery (§10.9) the client generates a new
  Secret Key and prints a new kit. §4.2 and §4.12 say “never changes except at a
  completed recovery”. The AK does not depend on the Secret Key (it enters only
  the MUK KDF, §4.3), so this is safe, and the old kit is presumed lost or
  compromised — which is why recovery happened.
- **Options considered:** keeping the old Secret Key (rejected: the brief said
  new, and a stolen kit would then stay valid forever).
- **Affects:** SPEC §4.2/§4.12/§10.9, `core/src/recovery/`. **Status:** Approved
  by founder (Phase 12 plan).

## D-1205 — Emergency access is vault-scoped pre-wrapped grants, not the account key (Phase 12)

- **Decision:** the owner picks vaults; the client pre-wraps each chosen vault's
  current VK to the contact's X-Wing key (suite `v1-xw-d06`, `emergency-grant`,
  info bound to `{account_id, contact_id, vault_id, key_epoch, grant_id}`),
  owner-signed. The contact never gets identity keys, other vaults or signing
  ability. The relay time-locks release (waiting period 1–30 days in the signed
  grant) via an `emergency` role in the access table (migration 0005). VK
  rotation re-wraps all active grants for that vault; revoking a contact deletes
  their grants and offers a VK rotation if a request was ever open. Residual
  accepted: a relay colluding with the contact can release early (R-1206); no
  drand-style beacon in v1.
- **Options considered:** wrapping the whole AK (rejected: hands over the
  identity signing key → impersonation).
- **Affects:** SPEC §10.4, `core/src/emergency/`, relay migration 0005.
  **Status:** Approved by founder (Phase 12 plan).

## D-1206 — Owner-signed recovery policy; relay stores but cannot change it (Phase 12)

- **Decision:** guardian set, `recovery_epoch`, cancellation window and the
  `k_rec` envelope pointer live in an owner-signed CBOR policy (§10.6) signed
  with domain `studge/v1/recovery-policy`; the relay verifies the signature
  against the account record. Guardian changes bump `recovery_epoch` by exactly
  1, generate a new `S`/envelope/shares and delete the old shares; clients refuse
  a lower epoch. Residual recorded: the AK is not rotated on guardian change, so
  two **old** guardians plus a relay-kept old envelope could still recover
  (R-1203); §10.9 re-arms after every completed recovery.
- **Affects:** SPEC §10.6, relay migration 0005, `core/src/recovery/`.
  **Status:** Approved by founder (Phase 12 plan).

## D-1207 — Recovery kit is an explicit, self-contained HTML file; `studge init` no longer writes `recovery-kit.txt` (Phase 12)

- **Decision:** the kit is generated locally as one self-contained HTML file
  (inline CSS, strict CSP meta, QR of the kit payload via the approved
  `qrcode@1.5.4` in desktop/extension/preview, no QR in the CLI — no new Rust
  crate), saved only to a user-picked path with a cloud-synced-folder warning.
  `studge init` stops writing `recovery-kit.txt` into the app home and instead
  prints a reminder to run `studge recovery kit --out <path>`. “PDF” = OS
  print-to-PDF of that page.
- **Why:** silently writing a plaintext Secret Key file into the app home was a
  risk (found in Phase 12 planning).
- **Affects:** SPEC §10.1, `cli/src/commands/init.rs`, `cli/src/commands/recovery.rs`,
  desktop onboarding. **Status:** Approved by founder (Phase 12 plan).

## D-1208 — Lockout guard lives in core (Phase 12)

- **Decision:** `core::recovery::lockout_guard` computes the account's “ways to
  unlock” (keystore device, confirmed printed kit, armed guardian set, active
  emergency grants) and flags accounts with only one; used by the health
  dashboard (§8) and the desktop home screen.
- **Affects:** SPEC §10.10, `core/src/recovery/`, desktop, extension banner.
  **Status:** Approved by founder (Phase 12 plan).

## D-1209 — Kit save path is chosen in the Rust-side OS save dialog; code copies clear the OS clipboard (Phase 12b fix)

- **Decision:** `recovery_kit_write` no longer accepts a path from the
  frontend. The Rust command opens the native OS save dialog
  (`tauri-plugin-dialog` 2.9.0, registered in `lib.rs`; invoked from Rust
  only, so no frontend capability is granted) and writes to the user-picked
  path via `api::write_kit_file` (256 KiB cap, `<!DOCTYPE html>` check,
  absolute path, cloud-folder warning kept). Cancelling the dialog returns
  `None`, not an error. This closes the arbitrary-path write found in the
  Phase 12b self-attack review (THREAT_MODEL item 5); the JS-side QR is
  unchanged (D-1207). Separately, `CopyButton` gained `clearOnExpire`: the
  OS clipboard is cleared when the 30 s countdown ends, enabled for the
  recovery confirmation code and the invite/safety codes (previously no copy
  flow in the app cleared the OS clipboard — only DOM state was wiped).
- **Why:** a compromised frontend could otherwise write attacker-chosen HTML
  to an arbitrary absolute path (R-0711 class: the command is allowlisted, so
  the allowlist alone does not constrain its arguments); and copied secrets
  lingered on the OS clipboard indefinitely.
- **Affects:** `desktop/src-tauri/src/{api,commands,lib}.rs`,
  `desktop/src/{lib/api.ts,screens/Recovery.tsx}`, `design/src/components/
  {CopyButton,Sharing}.tsx`, i18n, tests. **Status:** Approved by founder
  (Phase 12b fix instruction).

## D-1301 — Android binds core through a UniFFI `core-ffi` crate (Phase 13, draft)

- **Decision:** the Android app calls `studge-core` through a new `core-ffi`
  crate using UniFFI (proc-macro scaffolding, generated foreign-language
  bindings). Options considered: hand-written JNI (rejected: unsafe,
  error-prone, large surface), Flutter (rejected: second UI stack against the
  design system), UniFFI (chosen: maintained by Mozilla, safe generated
  bindings, small surface). `core-ffi` keeps `#![forbid(unsafe_code)]` —
  verified in 13a: UniFFI proc-macro scaffolding
  (`uniffi::setup_scaffolding!`) compiles under it with no unsafe blocks
  (re-verified on 0.29.5 after the 0.28.3 line was abandoned: its
  sub-crates depend on the unmaintained bincode 1.x and paste crates,
  which CI's cargo-deny treats as hard errors; uniffi_macros dropped
  bincode in 0.29.0, uniffi_core dropped paste in 0.29.1 and
  uniffi_bindgen in 0.29.2, so 0.29.5 is the first aligned line with
  neither). A panic across the boundary aborts the call.
- **Affects:** new `/core-ffi` crate, `/android`. **Status:** Approved by
  founder (Phase 13 planning).

## D-1302 — Phase 13 splits into 13a/13b/13c (Phase 13, draft)

- **Decision:** 13a = `core-ffi` + app shell (onboarding/unlock, vault list,
  search, detail, editor, generator, TOTP, health, sync); 13b = autofill
  service; 13c = passkey credential provider. Each sub-phase gets its own
  branch and PR.
- **Why:** the full prompt is several weeks of work; smaller reviewable
  increments match how Phases 11/12 were split (11a/11b, 12a/12b).
- **Status:** Approved by founder (Phase 13 planning).

## D-1303 — Credential provider: system API 34+, compat provider on API 28–33 (Phase 13, draft)

- **Decision:** minSdk stays 28. The system `CredentialProviderService` exists
  on Android 14+ (API 34); API 28–33 devices use the androidx.credentials
  compat provider through Google Play services. Passkey features degrade
  gracefully where no provider exists.
- **Status:** Approved by founder (Phase 13 planning).

## D-1304 — Privileged-browser allowlist is bundled and signed, never fetched (Phase 13, draft)

- **Decision:** the Google privileged-browser allowlist used to verify
  `callingAppInfo` origins is bundled in the repo and signed like the sites
  dataset (D-1002); refreshes are reviewed repo changes. No runtime fetch —
  core makes no network calls and the UI fetches nothing from third parties
  by default.
- **Status:** Approved by founder (Phase 13 planning).

## D-1305 — Build split: cargo-ndk on native Windows first, WSL deferred (Phase 13)

- **Decision:** the Android native libraries are built with cargo-ndk and
  copied into `jniLibs` by a script; Android Studio/Gradle/emulator run on
  Windows. This machine has no WSL and no Android SDK, so the original
  WSL-based split is deferred: 13a started with the Rust-only parts
  (core-ffi crate, UniFFI scaffolding, native unit tests, specs) on native
  Windows, and the Android toolchain is installed natively on Windows per
  `docs/android-setup.md` (host Rust builds keep the MinGW gnu toolchain;
  Smart App Control may block the self-built `cargo-ndk.exe` — approve it in
  Windows Security if prompted). If native cargo-ndk proves blocked by Smart
  App Control, fall back to the WSL split (NDK under the user home, no sudo).
- **Status:** Approved by founder (Phase 13 planning); native-Windows steps
  requested by founder.

## D-1306 — Strict CBOR front door: validate-then-materialize (fix branch)

- **Decision:** `crypto::aad::parse_strict` — the single parse path every
  payload type shares (AAD values, envelopes, op-log records, CXF, backups,
  recovery/sharing/KT/emergency blobs) — now validates the raw bytes
  structurally before any deserialize call, then decodes the validated slice
  through the library with an explicit recursion limit, then keeps the
  canonical re-encode equality check. The structural validator
  (`validate_cbor_structure`, a hand-rolled byte walk that builds no values)
  enforces the generic invariants every payload satisfies: definite-length
  top-level map or array (the SPEC §7 ops push is a bare array of stored ops
  — the founder approved widening the top-level rule from map-only to map or
  array after the relay integration tests caught the oversight), text-string
  keys in every map, no duplicate keys
  (content-compared, so the same key written with a different length encoding
  is caught too), no indefinite-length items, no tags, no trailing bytes,
  nesting capped at 32 containers, and no truncated or reserved encodings.
  Per-payload key sets and value types stay in each caller's typed decoder
  (defense in depth). The 512 MiB input cap is unchanged (no SPEC limit
  exists; it aligns with `export::backup::MAX_BACKUP_BYTES`). The decode uses
  `ciborium::de::from_reader_with_recursion_limit` over the validated `&[u8]`
  (the library's slice-backed reader) with a recursion limit of 128 — half
  the library default of 256 — because ciborium 0.2.2 (latest) has no
  `from_slice`: its only public decode entry points are `from_reader`
  wrappers around one private `Read`-generic deserializer.
- **Why:** CodeQL `rust/unsafe-deserialization` flagged the
  `ciborium::de::from_reader` call on user-provided bytes. Research against
  the query source and its model data showed the query recognizes no
  guard/sanitizer shape at all (zero barrier models exist; the query's own
  test marks a length check SPURIOUS) — the only modeled ciborium sink is the
  exact free function `ciborium::de::from_reader`. The fix therefore pairs
  real structural validation (which the query cannot see) with no longer
  invoking that modeled free function; the founder approved this shape with
  the mechanism documented here rather than hidden. The depth cap and
  recursion limit also close the stack-exhaustion DoS the query warns about.
- **Status:** Approved by founder (fix/aad-deserialization).

## D-1307 — Android Keystore guard for the Secret Key blob: StrongBox-first, 30 s auth window, recorded guard kind (13a app shell M1)

- **Decision:** `SecretsStore` (android) wraps the Secret Key and device seed
  in an AES-256-GCM blob whose key lives in the Android Keystore
  (`studge_unlock_key`, non-exportable). Key creation requests StrongBox
  first and falls back to the TEE-backed Keystore when StrongBox is
  unavailable or rejected. When a strong biometric or a device credential is
  enrolled, the key is created with `setUserAuthenticationRequired(true)` and
  `setUserAuthenticationParameters(30 s, AUTH_BIOMETRIC_STRONG)` (or
  `AUTH_DEVICE_CREDENTIAL or AUTH_BIOMETRIC_STRONG`) on API 30+ /
  `setUserAuthenticationValidityDurationSeconds(30)` on API 28–29, plus
  `setInvalidatedByBiometricEnrollment(true)` for the biometric kind. Every
  save/unlock in the app is preceded by a fresh `BiometricPrompt`
  (`BiometricGate`), so each key use falls inside a fresh 30 s window;
  per-use `CryptoObject` binding (timeout 0) is deferred because it needs
  prompt orchestration across the suspend boundary. The guard kind is
  recorded in app-private SharedPreferences (`auth_kind`) at key creation and
  read back by `authKind()` — `KeyFactory.getKeyInfo` is not available on
  every compile SDK — falling back to device detection when the record is
  missing or corrupt. On a device with no biometric and no credential the
  blob is still Keystore-wrapped but no prompt is possible (R-1311 degraded
  path; settings shows a warning).
- **Why:** SPEC §12.1 / R-1307 require user-auth-gated secret release and
  invalidation on biometric enrollment change; the timed window is the
  strongest binding the platform offers without CryptoObject orchestration,
  and recording the kind avoids a hidden dependency on `KeyInfo` APIs that
  vary by compile SDK.
- **Status:** Implemented in 13a app shell M1; pending founder ratification.

## D-1308 — UniFFI Kotlin bindings are generated, committed, and loaded through JNA (13a app shell M1)

- **Decision:** the Kotlin bindings for `studge-core-ffi` are generated with
  `uniffi_bindgen =0.29.5` (pinned to the `uniffi` runtime version) via the
  `core-ffi/examples/generate_bindings.rs` example and committed at
  `android/app/src/main/kotlin/com/studge/pass/core/studge_core_ffi.kt`; the
  app loads the native library through JNA 5.19.1 using the `@aar` artifact
  (Android cannot use the plain JAR). The `.so` files for the three required
  ABIs (arm64-v8a, armeabi-v7a, x86_64) are built by
  `scripts/android-build.ps1` (cargo-ndk, release profile) into
  `android/app/src/main/jniLibs/`.
- **Why:** committed bindings keep the app build reproducible without a
  code-gen step in CI, and pinning the generator to the runtime version
  avoids scaffold mismatches; JNA is the runtime the generated bindings
  target.
- **Status:** Implemented in 13a app shell M1; pending founder ratification.

## D-1309 — Docs screenshots use a debug-only opt-in; release can never capture (13a app shell M1)

- **Decision:** `FLAG_SECURE` is set on the whole activity window by default
  (R-1303). A debug build started with `-PscreenshotMode=true` sets
  `BuildConfig.ALLOW_SCREENSHOTS=true`, which skips the flag so
  `docs/screenshots/phase-13a/` can be captured on the emulator
  (`ScreenshotDriverTest`); the release build type hard-codes
  `ALLOW_SCREENSHOTS=false` and cannot opt in.
- **Why:** the repo requires UI-phase screenshots, but the security default
  must stay capture-proof; gating the opt-in on the debug build type keeps
  the release artifact safe by construction.
- **Status:** Implemented in 13a app shell M1; pending founder ratification.

## D-1310 — Android SDK levels: compileSdk/targetSdk 36, minSdk 28 (13a app shell M1)

- **Decision:** `compileSdk = 36` (latest stable platform in the SDK
  repository as of Dec 2026; the scaffold template's 37 is not published in
  the stable repo), `targetSdk = 36` (SPEC §12.6 "latest stable"; Play
  requires 36+ for new apps), `minSdk = 28` (SPEC §12.6 floor; also the level
  the 13c compat credential provider supports per D-1303).
- **Status:** Implemented in 13a app shell M1; pending founder ratification.

## D-1311 — The D-1302 app-shell scope ships as two milestones (13a app shell M1)

- **Decision:** the D-1302 shell list (onboarding/unlock, vault list, search,
  detail, editor, generator, TOTP, health, sync) ships as two PRs: milestone 1
  = launch, onboarding/unlock wired to core-ffi, empty/locked vault state,
  settings stub, the security baseline (FLAG_SECURE, backup exclusion,
  exported components minimal, Keystore guard, no secrets in logs),
  @studge/design tokens, Kotlin unit tests, the emulator smoke test and the
  Android CI job; milestone 2 = vault list, search, detail, editor,
  generator, TOTP, health and sync. 13b (autofill) and 13c (passkeys) are
  unchanged. The branch is `phase-13a-app-shell`; commits, PROGRESS.md and
  the PR title say "13a app shell".
- **Amendment (13a M2 planning, founder-approved):** sync moves out of M2 to
  issue #100 — `core-ffi` has no sync surface and linking `HttpRelayTransport`
  costs a measured +4.0 MiB per ABI (unstripped release) against the SPEC §12.6
  APK budget. M2 = vault list, search, detail, editor, generator, TOTP, health
  and auto-lock (idle timeout + background grace + screen-off, founder rules).
  The Android vault is local-only until #100, with a visible "Sync coming
  later" note in Settings (no dead sync button). SPEC §12.2 and THREAT_MODEL
  R-1312 updated to match.
- **Why:** founder-approved scope cut to keep each PR reviewable.
- **Status:** Approved by founder (13a app shell planning).

## D-1312 — M2 health over FFI carries scores and flags only (13a M2)

- **Decision:** `core-ffi`'s `health_report()` wraps core's health scoring
  (SPEC §8) and returns `HealthView` — score, empty flag, per-finding counts,
  per-item weights/protection/findings and suggested actions — with item ids
  and machine names only. No titles, URLs, roots or any secret material cross
  the FFI; the UI maps item ids to titles through `list_items`. HIBP stays
  opt-in and off (the offline dictionary still applies inside core); the
  signed sites dataset is embedded and verified exactly like desktop (dev key
  until the Phase 15 swap, D-1002). The network lookup itself is not linked
  into the cdylib, so HIBP is out of M2 and noted on issue #100.
- **Why:** founder rule for M2 — "scores/flags only, never plaintext
  passwords across the FFI".
- **Status:** Approved by founder (13a M2 planning).

## D-1313 — core-ffi update preserves history, custom fields and passkeys (13a M2)

- **Decision:** `update_item` applies the editor input on top of the existing
  item (`apply_update`): every template field is replaced by the input value
  (empty or absent removes it; required fields may not be removed), unknown
  field names and kind changes are rejected, URL match rules are kept for
  unchanged URLs, and what the input does not mention — per-field secret
  history, custom fields, linked passkeys, `created_at` — is preserved.
  `templates()` exposes every kind's core-defined field template so editors
  render exactly what core defines (no template knowledge duplicated in
  clients). Desktop's `update_item` still rebuilds from scratch and drops
  history/custom fields/passkeys on edit (which also resets the health
  "old password" signal to `created_at`) — porting this fix to desktop is
  tracked in a follow-up issue.
- **Why:** founder-approved fix (option A) after the M2 self-review found the
  rebuild-from-scratch semantics silently dropped data on every edit.
- **Status:** Approved by founder (13a M2, during implementation).

## D-1314 — Phase 13b scope: browser web-origin autofill only, fail closed (13b)

- **Decision:** the 13b `AutofillService` fills browser/WebView forms by web
  origin only. The origin is reconstructed from the framework-reported web
  scheme + web domain (`scheme://domain/`) and matched in Rust core through
  the existing `matches_for_url` (PSL-aware, scheme-bound, D-0801). When
  either is missing or the scheme is not `http`/`https`, the service offers
  nothing (fail closed) — compat-mode browsers get no fill rather than a
  package-name fallback. Native-app package filling is deferred to issue
  #104 (Digital Asset Links / app↔domain association design); TOTP fill to
  issue #105.
- **Why:** founder-approved scope decision (2026-12-22). SPEC §12.3 as
  written specifies web-URL matching only; app-package matching would need
  a new trust mechanism (DAL verification fetches `assetlinks.json` at
  runtime, which conflicts with "core makes no network calls", or a
  bundled signed app-links dataset that does not exist). Exact package-name
  matching alone cannot catch pre-install squatting. Fail-closed compat
  mode avoids weakening the origin guarantee for convenience.
- **Affects:** `android/app/src/main/kotlin/com/studge/pass/autofill/`,
  SPEC §12.3, THREAT_MODEL R-1301.
- **Status:** Approved by founder (13b planning, 2026-12-22).
- **Correction (2026-12-30, R-1301 / D-1318):** the phrase
  "framework-reported web scheme + web domain" in the decision above was
  wrong — the framework relays those strings but the calling app supplies
  them (`ViewStructure.setWebDomain` sets both the scheme and the domain
  from app-supplied text). Origin strings alone never authorized a fill;
  the caller verification added in D-1318 is what makes browser-only
  filling hold.

## D-1315 — 13b architecture: one shared session, in-process save hand-off, debug-only test web view (13b)

- **Decision:** (1) The unlocked vault session lives in a process-wide
  `SharedVaultSession` singleton; the UI repository and the autofill
  service share exactly one decrypted session, and every lock path (incl.
  auto-lock) drops it for both. The service never unlocks on its own — a
  locked vault answers fill requests with one dataset carrying an
  authentication intent (`Dataset.Builder.setAuthentication`, API 26+)
  plus a placeholder field value (AOSP requires at least one field per
  dataset; the placeholder is never applied — on any auth result the
  framework discards the original dataset). The auth UI is
  `AutofillAuthActivity`, **not exported**: only the service's immutable
  `PendingIntent` can launch it, so no other app can start it with forged
  extras and harvest the returned response (MainActivity stays
  launcher-only). On unlock the activity returns the real `FillResponse`
  in `AutofillManager.EXTRA_AUTHENTICATION_RESULT`; the framework
  replaces the original response and re-shows the picker — AOSP never
  re-issues `onFillRequest` after an auth activity (verified against
  `Session.setAuthenticationResultLocked` and
  `AutofillManager.onAuthenticationResult`, 2026-12-22). On any failure
  it returns `RESULT_CANCELED` and nothing is filled (fail closed). (2) Save requests hand the draft to
  `SaveConfirmActivity` through an in-process, bounded (4 entries),
  expiring (5 min), single-use registry keyed by an opaque id — never via
  Intent extras, never persisted; the activity unlocks first when needed
  and saves only on an explicit tap (`SaveCallback.onSuccess(IntentSender)`
  contract: the activity performs the save and returns `RESULT_OK`).
  (3) Inline suggestions (API 30+) use `androidx.autofill:autofill:1.1.0`
  (pinned exact) `InlineSuggestionUi` v1 slices built against the IME's own
  `InlinePresentationSpec`, verified to support UiVersions v1; the IME's
  max suggestion count is respected; API 28–29 keep the classic picker.
  (4) The instrumented e2e test uses a debug-source-set-only
  `TestBrowserActivity` (non-exported, absent from release APKs) with a
  debug-only `INTERNET` permission and cleartext opt-in so its WebView can
  load a loopback test page — a real web origin requires an http(s) load,
  and `ViewStructure` cannot fake a web scheme. Release builds keep the
  permission-less, cleartext-disabled manifest; the app makes no network
  calls in any build type.
- **Why:** one session avoids divergent lock state between components and
  double decryption; the registry keeps user-typed credentials out of
  Intent extras (visible to the system and other apps) and out of storage;
  the androidx library is the official inline-suggestions API (framework
  slice building is not a supported path); the debug-only test hooks mirror
  the existing debug-only screenshot mode (D-1309) — release is guarded by
  source-set exclusion, not by a runtime flag.
- **Affects:** `android/app/src/main/kotlin/com/studge/pass/vault/SharedVaultSession.kt`,
  `autofill/`, `android/app/src/debug/`, `android/gradle/libs.versions.toml`.
- **Status:** Approved by founder (13b planning, 2026-12-22); debug-only
  INTERNET permission flagged in the PR description.

## D-1316 — Master passwords never enter Android saved screen state (13b)

- **Decision:** the master password (and the onboarding password +
  confirmation) are held in plain `remember`, never `rememberSaveable`,
  in `UnlockScreen`, `UnlockForm` (autofill auth + save confirmation) and
  `OnboardingScreen`. The field is additionally cleared on `ON_STOP`
  (background, close, lock) via a `LifecycleEventObserver` on the host
  activity, and the IME Done action submits only when the password is
  non-empty and no unlock is running. Honest limitation, stated in
  THREAT_MODEL R-1313/R-1316: a Kotlin `String` is GC-managed and
  immutable — clearing the reference does not wipe the characters from
  the heap; the fix keeps the password out of everything persisted
  (saved-state Bundle, system task record, disk, logs), it does not
  guarantee heap erasure. The Rust side zeroizes its own copies.
- **Why:** `rememberSaveable` writes the value into the saved-state
  Bundle, which lives in the system task record, survives process death
  and is readable from recents/root — a plaintext master password
  persisted outside the app's own encrypted store. Founder-approved fix
  (13b review, 2026-12-24) after the saved-state sweep found
  `OnboardingScreen` had the same pattern; the Secret Key reveal
  screen's `rememberSaveable` holds only a non-secret confirmation
  Boolean and stays unchanged.
- **Affects:** `android/app/src/main/kotlin/com/studge/pass/ui/UnlockScreen.kt`,
  `ui/OnboardingScreen.kt`, `autofill/UnlockForm.kt`;
  tests `PasswordSavedStateTest`, `UnlockFormDoneActionTest`;
  THREAT_MODEL R-1313/R-1316.
- **Status:** Approved by founder (13b review, 2026-12-24).
## D-1317 — Mockup gap-closure tokens: scrim replaces the hard-coded overlay; additive type sizes and radii; coal/olive mapped to ink/green (design tokens PR)

- **Decision:** (1) The dialog overlay scrim is the token `color.scrim`
  (`brand.scrim` = `#0A0A0D` at 55% alpha, the value the approved mockup
  uses in both themes) instead of the hard-coded `rgb(0 0 0 / 0.45)` that
  `.sd-overlay` carried — components must not hold literal colours.
  (2) Additive type sizes the 109 ready designs really use, named by use:
  `overline` 11px, `meta` 13px, `body` 15px, `bodyLarge` 17px, `input`
  18px, `title` 22px, `screenTitle` 27px, `code` 48px. Existing steps
  (12/14/16/20/25/31/39/49) are unchanged. Merged values (founder rule:
  values 1px apart become one unless the difference is visible): 21→22
  (`title`), 26 and 28→27 (`screenTitle`), 15.96→16 (existing `md`, float
  artifact), 23.56→24→25 (existing `xl`), 30→31 (existing `2xl`),
  32→27 (`screenTitle`, same role), 36→39 (existing `3xl`, same role:
  secret display). Not added: 34px (2 uses, one-off onboarding headline —
  propose a token when that screen is built). (3) Additive corner radii:
  `field` 16px (merges 15/16.6/17/17.2→16), `button` 18px, `sheet` 40px;
  existing 8/14/20/26/pill unchanged. Mapped, not added: 21→`l` 20 (1px
  apart), 22/23/29→`pill` (badges and FABs are circles), 3/4 = the
  Android home indicator drawn in the mockups (system UI, not app UI),
  and the third-party brand-icon tile / spot-illustration radii (11.3–15,
  19.x, 21.9, 24, 25, 32, 39, 41, 42) — the app renders locally generated
  monogram avatars and one icon set, so those mockup radii have no
  counterpart. (4) `coal` `#111111` and `olive` `#49640F` are NOT added
  (founder decision): they map to the existing `ink` `#101112` and
  `green` `#465D0F`. Contrast re-checked in both themes: ink on paper
  17.29:1 (coal was 17.28:1), green on paper 6.78:1 (olive 6.17:1), green
  on mint 6.35:1 (olive 5.78:1), white on green 7.09:1 (olive 6.45:1) —
  the mapping is equal or better in every pairing; as text on dark
  backgrounds both fail (2.55–2.8:1) and the dark theme uses `lime`
  `#D0FA68` (15.8:1) as the accent instead. `graphite`, `dusk`, `lilac`
  and `scrim` remain additive; no existing token value changed.
- **Why:** the design bar forbids hard-coded colours in components and
  requires proposing a token when a mockup value is missing; the mockup is
  the approved design source (D-0605 line). Numbering note: D-1314..D-1316
  are reserved for the unmerged autofill PR (#109), so this entry takes
  D-1317 to avoid duplicate decision numbers at merge time.
- **Flagged for the founder (not applied):** `graphite` `#161614` is
  within rounding of the existing `base` `#141517`, and `lilac` `#C5B8FF`
  of `iris` `#C2BAFF` — near-duplicates that could also be mapped to the
  existing tokens; awaiting his decision before the components PR uses
  them.
- **Affects:** `design/tokens/base.json`, `design/tokens/light.json`,
  `design/tokens/dark.json`, `design/src/styles/components.css`
  (`.sd-overlay`), generated `design/src/styles/tokens.css`,
  `design/src/generated/tokens.ts`, `design/compose/Colors*.kt`.
- **Status:** Proposed (design tokens PR; founder reviews before merge).

## D-1318 — Autofill fills verified browsers only: caller verification against a bundled browser allowlist (13b security fix, R-1301)

- **Decision:** the 13b `AutofillService` fills and saves only for
  verified web browsers. The web scheme/domain strings in the fill
  structure are app-provided (`ViewStructure.setWebDomain` sets both —
  R-1301), so they never authorize a fill on their own. The caller is
  verified instead: the system-stamped `structure.activityComponent`
  package must be on a bundled browser allowlist AND its signing
  certificate SHA-256 must match a listed release signature (androidx
  `CallingAppInfo` semantics: with multiple signers all current
  fingerprints must be listed, otherwise the newest certificate).
  The check runs in the service on every fill and save request (A5) and
  is re-checked in `AutofillAuthActivity` against the calling package
  passed in the service's own immutable PendingIntent. The allowlist is
  a filtered copy of Google's passkey privileged-apps list
  (`https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json`,
  downloaded over HTTPS on 2026-12-30, SHA-256
  `700e3b9f574d12b354022b6424f8a5c2f0c45f8abdbdc3a135e39e8988a0f503`;
  Google's documentation pages do not print the list — the gstatic URL
  is its only published machine-readable form). It is bundled in the
  APK, hash-pinned in code, and never fetched at runtime. Debug/test
  packages, `userdebug` signatures and non-browser entries (Play
  services, remote desktop, FIDO/credential clients) are excluded, and
  any entry not clearly a browser is left out; the full exclusion table
  is in `docs/privileged-browsers.md`. A debug-only test-browser
  exception (`src/debug` asset) exists for the instrumented tests and is
  provably absent from release builds (CI assembles release and asserts
  the asset and the debug-only activity classes are not in the APK).
  Everything else fails closed; native-app filling stays deferred to
  issue #104. The same fix also resolves the origin per field (A3: all
  username+password fields must share one origin from the nearest node
  carrying a domain) and gives every auth/save request its own one-shot
  immutable PendingIntent (A4: no fixed request codes, no
  `FLAG_UPDATE_CURRENT`).
- **Why:** R-1301 (found 2026-12-30): any app can call
  `ViewStructure.setWebDomain()` on its own views and claim a saved
  login's origin; the previous design trusted those strings as "never
  app-provided", which was wrong (see the D-1314 correction). Founder
  decision 2026-12-30: reuse Google's published privileged-apps list
  rather than inventing package names or fingerprints, filtered to real
  browsers for release builds.
- **Affects:** `android/app/src/main/kotlin/com/studge/pass/autofill/`
  (`BrowserVerifier.kt`, `JsonParser.kt`, `FillModels.kt`,
  `StudgeAutofillService.kt`, `AutofillAuthActivity.kt`,
  `FillStructureParser.kt`, `FieldOrigins.kt`,
  `AutofillPendingIntents.kt`),
  `android/app/src/main/assets/privileged_browsers.json`,
  `android/app/src/debug/assets/debug_test_browser.json`,
  `android/app/src/main/AndroidManifest.xml` (`<queries>` for listed
  browsers only), `tools/build-browser-list.py`,
  `docs/privileged-browsers.md`, `docs/data/privileged-apps-source.json`,
  SPEC §12.3, THREAT_MODEL R-1301, the CI release-build check.
- **Status:** Approved by founder (2026-12-30, relayed decision on the
  gstatic URL and the release-filter rules).

## D-0605 — Studge Pass shares the Studge 2FA look

- **Decision:** the palette, type, corners and flat surfaces follow Studge 2FA.
  The logo is the monochrome S mark from PR 95, used unaltered. Geist replaces
  Figtree, with Geist Mono for passwords and codes; the Noto families stay.
  Status colours keep a separate green (good) and amber (caution), because
  Studge 2FA uses lime for success and has no caution colour.
- **Options considered:** keeping the teal keyhole logo; keeping Figtree;
  using lime for "good".
- **New tokens:** `bgSunken`, `line`, `accentText`, `info`, `infoFg`,
  `radius.xl`, `font.family.mono`, `font.letterSpacing`. **Removed:** the teal
  and neutral scales and `dataviz`, which nothing uses any more.
- **Fonts:** Geist 1.800 and Geist Mono 1.701, SIL OFL 1.1, Latin subsets taken
  from the founder's Studge 2FA file. No new dependency and no runtime request.
- **Status:** Approved by founder (2026-12-22).

## D-0606 — English only for now, for an international audience

- **Decision:** the apps ship in English only. The Hindi strings and the
  bundled Noto fonts for Devanagari, Bengali, Tamil and Telugu are removed.
  The i18n framework stays (i18next on desktop, Android string resources), so
  a language can be added later.
- **Replaces:** the "Noto families stay" part of D-0605, and the Hindi and
  Indian-script goals in the Phase 6 and Phase 7 planning.
- **Effects:** text in other scripts, for example an item name, now uses the
  system font. A saved `"hi"` language setting falls back to English. The
  language picker is hidden until there is a second language. The Aadhaar,
  PAN, UPI and netbanking item types stay.
- **Options considered:** keeping Hindi next to English; keeping only the fonts.
- **Status:** Approved by founder (2026-12-22).

## D-0607 — More ways to sign in, unlock and back up

- **Decision:** Studge Pass will offer a PIN, passkeys, security keys, Google,
  Apple and email sign-in, cloud drives, WebDAV, USB, automatic backup and
  backup history. The master password and Secret Key stay the root of all keys.
- **Design:** `docs/proposals/sign-in-and-backup-options.md`. SPEC.md and
  THREAT_MODEL.md change only when each part is approved, before its code.
- **Options considered:** leaving out account sign-in and the PIN.
- **Status:** Options requested by founder (2026-12-22). Design details Proposed.

## D-0608 — Ops name their vault key (op schema version 2, `key_id`)

- **Decision:** every newly written op is schema_version 2 and carries a signed
  `key_id` field: the first 16 bytes of a BLAKE3 derive-key hash with the label
  `studge/v1/vault-key-id` over `vault_key || vault_id`. Version-1 ops stay
  valid forever with their old bytes and hash and are always opened with the
  vault's first key. A client opens an op only with the key whose `key_id`
  matches and never tries one key after another; a non-matching key gives its
  own clear error that names no secret. `key_epoch` keeps its present meaning
  for membership only. SPEC §6.1a and §9.5.
- **Why:** an epoch number does not name a key — `share add` raises `key_epoch`
  without creating a new key, and two offline owner devices can create the same
  number with different keys. Naming the key is what makes "ops written by a
  removed member after the removal are refused" enforceable.
- **Options considered:** `key_epoch` in the op (rejected: does not name a
  key); trying each known key until one opens (rejected: ambiguous errors that
  look like damaged data and hide which key is missing).
- **Status:** Approved by founder (2026-12-28).

## D-0609 — Fields have no visible border at rest (design system refresh)

- **Decision:** text fields keep a 1px **transparent** border at rest (so
  nothing moves when the border appears) and show no visible border line;
  the field is distinguished by its fill. On a card or sheet the field fills
  with the page background so it stays visible. On focus the border uses
  `--color-accent-text` (#465d0f light / #d0fa68 dark); the error border uses
  `--color-critical`. A real border is restored under `forced-colors: active`
  and `prefers-contrast: more`, and every field has a visible label above it.
- **Measured fill contrast (recorded honestly):** the field fill against the
  page background measures about **1.09:1 in light** and **1.13:1 in dark** —
  far below WCAG 1.4.11's 3:1 non-text contrast. The field boundary is
  therefore not perceivable by contrast alone at rest; perception relies on
  the fill shape, the visible label and the focus border. **This choice can
  be revisited** (for example by checking the Figma file for a stroke or
  darkening the fill) without breaking anything built on it.
- **Why:** the founder confirmed on 2026-12-30 that the borderless-at-rest
  look matches the approved design, with the focus border and the
  forced-colors / prefers-contrast borders kept.
- **Status:** Approved by founder (2026-12-30); revisit allowed.

## D-1319 — Token corrections after founder review of D-1317 merges

- **Decision:** (1) `font.size.secret` = 36px is added back. D-1317 merged
  the mockup's 36px secret display into the existing 39px (`3xl`); the
  Figma specs show the generator password text is 354 units wide inside a
  358-unit container at 36px, so at 39px it would need ~383 units and
  overflow — the difference is visible and layout-breaking, so the real
  size is restored as its own use-named token. (2) `brand.graphite`
  (#161614) and `brand.lilac` (#C5B8FF) are removed and mapped to the
  existing `brand.base` (#141517) and `brand.iris` (#C2BAFF): RGB distance
  3.7 and 3.6 of a maximum 441, and WCAG contrast ratios differ by at most
  0.15:1 on paper, ink, white and mint in both themes — imperceptible, with
  identical AA verdicts. Nothing referenced either token. (3) The mockup's
  32px "Settings" screen title is flagged, not changed: every other screen
  uses an 18px app-bar title at the same position (y=76) and 27px is the
  large-title role, so 32px looks like a mockup outlier. Recommendation:
  build Settings with the standard 18px app-bar title; founder to confirm.
- **Merged sizes kept (differ by at most 1px, per the founder's rule):**
  21→22 (`title`), 26 and 28→27 (`screenTitle`), 15.96→16 (`md`, float
  artifact), 23.56→24→25 (`xl`), 30→31 (`2xl`); radii 15/16.6/17→16
  (`field`), 21→20 (`l`). Radius 17.2 appears only on third-party brand
  icons, which the app does not render (monogram avatars, D-1317 rule 3).
- **Why:** the founder's review rule for D-1317 — values more than 1px apart
  may merge only when the difference is not visible; near-duplicate colours
  may map only when a side-by-side shows no visible difference and WCAG AA
  still passes.
- **Status:** Proposed (shared components PR; founder reviews before merge).
## D-0610 — S3 verified local backup uses SQLite's own online backup API

- **Decision:** the desktop local backup (S3, work order 2026-12-30 part B) is
  a consistent snapshot of `studge.db` taken with SQLite's online backup API
  (rusqlite's `backup` feature on the already-pinned rusqlite 0.44 — a feature
  flag, not a new crate), written to a temp file in the same folder, flushed
  (`sync_all`), then renamed to a unique name. An older backup is never
  overwritten (unique timestamp+random names, an exists-check before the
  rename, and `snapshot_to` refuses any target that already holds data). The
  temp file is pre-created with the vault file's own permissions so the
  ciphertext is restricted from its first byte.
- **Why:** copying an open SQLite file can produce a torn mix of pages;
  `VACUUM INTO` needs an exclusive lock and cannot run alongside writers; the
  online backup API is SQLite's own answer for a consistent copy of a live
  database, and it re-copies a source that changes mid-backup (tested:
  `snapshot_includes_a_write_made_between_steps`).
- **Options considered:** file copy of the open DB (rejected: torn copies);
  `VACUUM INTO` (rejected: exclusive lock, no concurrent writers); a new
  backup crate (rejected: supply-chain surface for something SQLite already
  does).
- **Status:** Proposed (S3 draft PR).

## D-0611 — A backup counts only after read-only re-verification against the live vault

- **Decision:** after the snapshot is renamed, the finished file is reopened
  READ-ONLY and must pass: SQLite `integrity_check`, the schema-version check,
  opening with the unlocked session's keys (the account bundle must unwrap
  with the session's account key; every vault id in the file must be the
  session's vault), signed-history verification (every op into the DAG, every
  vault key against its key id, every item decrypting, the signed local head
  verifying and naming only ops in the DAG), and an exact comparison of item
  count, op count, Lamport clock and DAG heads with the live vault. Any
  failure removes the file and returns a clear error — never a reported
  success. A verification record (file name, counts, heads, local head) is
  written into the live store's meta table only after all checks pass.
- **Why:** "the file exists" is not "the backup works"; the record lets the
  later guard re-verify the file standalone (against the record, not the live
  vault, which may have moved on) and so detect a cut-off or changed file.
- **Status:** Proposed (S3 draft PR).

## D-0612 — Restore works on a copy, keeps the present vault, and rolls back on any failure

- **Decision:** restore verifies the backup on a working COPY in the same
  folder (the original backup file is never opened for writing and never
  modified — it stays the user's untouched recovery evidence; an older schema
  migrates on the copy, a newer one is refused). The present vault is copied
  to `studge.db.pre-restore-<timestamp>-<random>` BEFORE the swap and is never
  auto-deleted. The verified working copy then takes the vault's place by
  rename (one step on platforms whose rename replaces an existing target —
  pinned by the core test `rename_replaces_an_existing_file_on_this_platform`;
  a rename-aside fallback with rollback exists for other platforms). The
  restored vault must then open successfully through the normal unlock path
  and match the pre-swap verification; any failure at any point rolls the
  present vault back to its expected path and resyncs the session. A different
  account or vault, and an unsupported schema, are refused.
- **Why:** B3 requires a failure at ANY point to leave the present vault
  usable; working on a copy plus a keep-copy plus rollback gives that without
  ever deleting user data.
- **Status:** Proposed (S3 draft PR).

## D-0613 — A restore keeps the newest known server head, separate from the local head

- **Decision:** the sync-state `pinned_head` (S2-C.1) is the newest known
  SERVER head and stays strictly separate from the local head (heads table).
  On restore, the pinned heads of the present vault and of the backup are both
  read (each verified against its own store's account bundle). The strictly
  newer head (by op count and Lamport clock) is written into the restored
  vault's sync state; heads that cannot be ordered (equal counters, different
  hashes — a possible fork) REFUSE the restore before any file is touched.
  Unsynced local ops (the pending queue) are NOT merged: they remain in the
  kept pre-restore file. An unreadable pin is NEVER silently treated as
  absent: `RestoreInfo.server_head` reports `LostUnreadable` (B6, D-0617),
  while the restore itself stays possible.
- **Why:** B4 — a restore must never make the client forget what it has seen
  from the server, so a server showing an older history afterwards is still
  detected as a rollback. After the B5 engine fix, a restored client (pin
  kept, ops not) gets `RollbackDetected` — not `OpVerificationFailed` — when
  the server withholds the pinned ops after a complete pull (core tests
  `b5_restored_client_old_server_reports_rollback`,
  `b5_restored_client_honest_server_fast_forwards`,
  `b5_restored_client_server_with_no_head_reports_rollback`,
  `b5_fork_detection_is_not_weakened`). Merging pending ops would need
  re-verification against the restored history; deferring that is the safest
  undoable choice and is listed for the founder.
- **Status:** Proposed (S3 draft PR).

## D-0614 — One guard function for the later sync code, re-verifying against the record and covering every live op

- **Decision:** `require_verified_backup(state)` is the one backend guard the
  later sync code must call before the first sync and before any local-vault
  replacement (the unused `operation` parameter was removed — both operations
  have the same rule). It refuses unless a verification record for this vault
  exists in the store's meta, the named file exists, the file re-verifies
  standalone on a working copy (older schemas may migrate there) with counts
  and heads matching the RECORD, AND the backup contains EVERY op now in the
  live vault — otherwise `NewBackupNeeded` ("a new backup is needed"). A
  restore writes a fresh record for the file it restored from, so the guard
  passes after a restore.
- **Why:** B5 + the founder's B4 correction — a backup from months ago must
  not allow the first sync although newer items are in no backup. Checking
  the file against its record (not the live vault) is what still detects a
  cut-off or changed backup file; the every-op rule is what makes "the user
  edited items after the backup" demand a fresh backup instead of silently
  passing. Test `guard_refuses_without_a_backup_and_detects_a_changed_file`.
- **Status:** Proposed (S3 draft PR).

## D-0615 — The backup requires the existing recovery-kit-confirmed flag; no screens, no command wiring yet

- **Decision:** `create_verified_backup` refuses unless the existing
  `recovery_kit_confirmed` config flag (set by `recovery_kit_confirm`) is true
  — this is the required "recovery kit confirmed" input prepared for the later
  screen, which needs no new mechanism. The S3 functions are backend-only: no
  Tauri commands are registered and no screen exists yet; the later screen
  wires them. Only the latest backup per vault is recorded (older backup files
  are never deleted but are no longer "the" verified backup for the guard).
- **Why:** reusing the existing flag avoids a second confirmation mechanism
  that could drift; keeping the PR backend-only matches the work order ("no
  new screens… prepare a required input, do not design a screen").
- **Status:** Proposed (S3 draft PR).

## D-0616 — The restore overwrites the live database's content under SQLite's own lock instead of renaming files

- **Decision:** the restore no longer swaps files. It holds SQLite's own
  EXCLUSIVE lock on the live database (`locking_mode=EXCLUSIVE` plus a
  self-undoing probe write; released with `locking_mode=NORMAL` + a read) for
  the whole critical window — kept-copy snapshot → pin merge → overwrite →
  post-verification → record — and overwrites the live database's CONTENT
  through SQLite's online backup API (working copy → live connection). Every
  writer, in this process or another one such as the CLI, is kept out for that
  window: a save is either refused with the clear error `VaultBusy`
  (`CoreError::StorageBusy`, mapped from SQLITE_BUSY) or lands in the kept
  copy or the active vault. A failed overwrite leaves the live database
  unchanged (SQLite rolls the destination transaction back; proven by test),
  and a failure after the overwrite rolls the live database back from the
  kept copy — a failed rollback returns `RollbackFailed(kept file name)`,
  never an ignored error. A full disk maps to `StorageFull`.
- **Why:** the founder reproduced a lost item with the rename design (a save
  between the keep-copy and the rename landed in neither file). A file lock
  follows the inode, so a rename swap cannot hold a lock over the name
  `studge.db`, and Windows refuses to rename an open file at all; writing the
  verified content into the live database while SQLite's own lock is held is
  the approach that can actually be proven (spiked and tested, including a
  second process and a thread saving continuously). Read-only commands also
  return `VaultBusy` during the short critical window — accepted and
  documented.
- **Status:** Proposed (S3 draft PR) — listed for the founder.

## D-0617 — The restore result states the pinned-head fate and the kept-copy method

- **Decision:** `RestoreInfo.server_head` is `Kept` / `NoneExisted` /
  `LostUnreadable` (B6): an unreadable pin in the PRESENT vault is reported as
  lost (taking precedence over a kept backup pin) instead of being silently
  treated as "none". `RestoreInfo.kept_copy_method` is `SnapshotVerified` /
  `SnapshotUnverified` / `ByteCopy` (B2, amended by D-0620): when the present
  vault is too damaged for a verified snapshot, the kept copy's content is
  unverified and the result says so.
- **Why:** the founder's B2/B6 corrections — the user must be told when the
  rollback protection was lost and when the kept copy is unverified.
- **Status:** Proposed (S3 draft PR).

## D-0618 — A present vault that cannot be opened at all refuses the restore, keeping a byte copy

- **Decision:** if the present `studge.db` cannot be opened by this build at
  all (damaged beyond opening, or a newer schema), the restore is REFUSED
  before touching it — but a byte-for-byte copy is made first (flushed and
  compared) and named in the error `PresentVaultUnreadable`. Likewise,
  `unlock`/`open_vault` never create a new empty database when the config
  already names an account: they return `VaultFileMissing` (B3).
- **Why:** the locked content-overwrite design needs a writable, lockable
  connection to the live database; without one, atomicity against concurrent
  savers cannot be proven, so refusing (with the bytes preserved) is the
  safest undoable choice. Listed for the founder.
- **Amended by D-0621 (B4, 2026-12-30c):** refusing is no longer the only
  outcome for a missing or unopenable present vault — the new
  `restore_backup_without_vault` path restores a fully verified backup with
  only the backup file + master password + Secret Key. The normal (unlocked)
  restore keeps this refusal (it needs the lock). The `VaultFileMissing`
  text no longer names "create a new account": `init` refuses when the
  config already names an account (`AccountExists`), so that way out does
  not exist.
- **Status:** Proposed (S3 draft PR) — listed for the founder.

## D-0619 — A vault with orphan ops still backs up: the orphans are reported by id, never dropped or deleted

- **Decision:** an op whose parents are missing from the store (an orphan —
  the shape pre-guard writers left after a restore, B1 of 2026-12-30c) no
  longer fails backup verification. The backup COMPLETES; `BackupInfo`
  (and `RestoreInfo`, and the verification record the B5 guard re-checks)
  carry `orphan_ops`: the orphan op ids as hash hex only, never contents.
  The orphan stays in the live vault and inside the backup file — it is
  never dropped silently and never deleted. `op_count`/`item_count` count
  only the verified history. Any OTHER rejection (bad signature, unknown
  device, a parent that exists but was itself rejected) still fails the
  verification with `BackupVerificationFailed`.
- **Why:** with the B1 guard in the store, new orphans cannot be written;
  but a vault damaged BEFORE the guard (or by file-level corruption) would
  otherwise refuse every backup forever (`BackupVerificationFailed` on each
  attempt, even after new items are added) — the founder reproduced exactly
  that. Refusing forever blocks the user's only safety net; silently
  dropping the op would hide damage. Completing the backup with the ids
  listed is the safe, explicit result: the bytes are preserved for forensics
  and later repair, and the user is told precisely which ops are not part of
  the verified history. Test: `backup_reports_orphan_ops_and_still_completes`.
- **Status:** Proposed (S3 draft PR) — listed for the founder.

## D-0620 — The locked restore window never opens the live file through a second handle

- **Decision:** while the restore holds SQLite's exclusive lock on the live
  `studge.db`, no code path opens that file (or its `-wal`/`-shm`) through a
  second handle — not `std::fs`, not a second connection. The kept copy of a
  damaged present vault is the snapshot made through the locked connection
  itself, reported as `KeptCopyMethod::SnapshotUnverified` (content not
  verified, said so in the result). If the snapshot itself cannot be made
  through the locked connection, the restore is REFUSED before anything is
  touched (`PresentVaultUncopyable`; a full disk or busy database keeps its
  own error). The byte-for-byte `std::fs` copy remains only where no lock is
  held: the phase-2 early path (the present file cannot be opened at all,
  D-0618) and the B4 no-openable-vault restore path.
- **Why:** on POSIX, closing ANY handle to a file drops all of the process's
  fcntl locks on that file. The old fallback (`byte_copy_kept` via
  `std::fs::copy`/`read` while the connection held the lock) therefore
  silently released the restore's lock in exactly the damaged-vault case —
  the founder reproduced a second process writing during the restore on
  Linux, its write then lost. Windows locks are handle-based and unaffected,
  which is why the bug only showed on POSIX. Test:
  `a_second_process_cannot_write_during_the_restore_of_a_damaged_vault`
  (real second process, damaged present vault; fails before the fix).
- **Status:** Proposed (S3 draft PR) — listed for the founder.

## D-0621 — A verified backup restores without any openable vault; newest-ness is unprovable and the result says so

- **Decision:** a new backend restore path (`restore_backup_without_vault`,
  desktop) needs NO openable vault: the backup file name + master password +
  Secret Key are enough. It refuses when the config names no account
  (`NoAccount`); when the present vault file can still be opened
  (`PresentVaultOpenable` — unlock and use the normal restore, which keeps
  stronger guarantees: verified kept copy, pin merge, writer lockout); and
  when the present file was written by a newer schema
  (`VaultFileNewerSchema`, no downgrade path). Otherwise it verifies the
  WHOLE backup on a working copy BEFORE anything changes: integrity, schema,
  account match (the backup's bundle must be stored under the config's
  account id and unwrap with the given credentials — a wrong password or
  Secret Key is `WrongCredentials`, another account's backup is
  `BackupAccountMismatch`), then full history verification with the derived
  account key (the same checks as the normal restore, orphans reported per
  D-0619). Only then does it install: any session is dropped (secrets
  zeroized on drop), a byte-for-byte copy of any existing file is kept FIRST
  and named in the result, stale `-wal`/`-shm`/`-journal` files are removed,
  and the verified working copy is atomically renamed over `studge.db`. No
  lock is held on this path (the present vault is missing or unopenable), so
  the `std::fs` copy is safe here — D-0620's second-handle rule applies only
  while a lock is held. Because the present vault could not be read,
  newest-ness is UNPROVABLE: `RestoreWithoutVaultInfo.newest_proven` is
  false and the server-head status follows the known rules (a present pin is
  `Unreadable` when a damaged file existed; a kept pin comes from the backup
  only). `unlock` never creates an empty vault (`VaultFileMissing`) and maps
  open failures to clear errors (`VaultFileNewerSchema` / `VaultBusy` /
  `VaultFileUnreadable`, never a bare `Internal`); `init` refuses when the
  config already names an account (`AccountExists`), on desktop and CLI.
  Error texts name only ways out that really exist.
- **Why:** the founder reproduced being locked out of a damaged vault with no
  way to restore — D-0618's refusal left no path at all once `unlock` itself
  fails on the damaged file. Failing closed on an openable present vault
  keeps the stronger normal-restore guarantees the default; the byte copy
  preserves the damaged file as forensic evidence; stating newest-ness as
  unprovable avoids claiming a guarantee this path cannot keep. Tests:
  `restore_without_vault_*` (missing file, garbage file, truncated file,
  wrong password, wrong Secret Key, another account's backup, changed backup
  file, openable present vault, power loss at each of 9 steps),
  `unlock_gives_a_clear_error_for_a_newer_schema_vault_file`,
  `init_refuses_when_the_config_already_names_an_account` (desktop + CLI).
- **Status:** Proposed (S3 draft PR) — listed for the founder.

## D-0622 — A session-refresh failure after a finished restore reports "restored, please unlock again" and locks the session

- **Decision:** in the normal restore, once the overwrite and the
  post-verify have succeeded, the live vault IS the restored backup. If
  refreshing the in-memory session from the locked connection then fails,
  the restore does NOT return the generic refresh error (which reads as
  "the restore failed" and would invite a retry into a worse state). It
  returns `RestoredUnlockAgain` ("the vault was restored from the backup,
  but the session could not be refreshed; please unlock again") and LOCKS
  the session (`state.session = None`; secrets are zeroized on drop) so no
  stale in-memory state survives against the replaced file. The kept copy
  of the pre-restore vault remains on disk as always.
- **Why:** a refresh failure after a finished restore was previously
  reported as a generic error while the vault content had in fact been
  replaced, and the stale session stayed in memory — the user was told the
  restore failed when it had succeeded. Test:
  `restore_reports_restored_unlock_again_when_the_session_refresh_fails`
  (fail-point step 13; seen failing pre-fix with the generic `Internal`
  error, passing post-fix; asserts the new error, the locked session, and
  that the live vault is the restored backup).
- **Status:** Proposed (S3 draft PR) — listed for the founder.

## D-0623 — The stale-history write guard lives inside the store, not in its callers

- **Decision:** (B1 of 2026-12-30c; recorded here in the B6 docs pass — the
  code landed in 047126d before this entry existed.) The check that refuses
  an op or head write based on REPLACED history is enforced inside the store
  itself, not only in `commit_sync_point`'s callers: `put_op` verifies every
  parent exists in the SAME transaction as the insert (an idempotent
  re-store of an identical op is a no-op checked first), `put_head` verifies
  every op the head names, and `commit_sync_point` checks both the batched
  ops' parents and the head tips in its guard phase — in the SQLite store
  AND the memory store. A violating write fails with `CoreError::UnknownParent`
  and writes nothing. All seven production writers (CLI add_login, CLI share
  add, desktop share_add_member, core-ffi commit_op and import_store_into,
  core-wasm commit_op and import_store_inner) additionally write op + head
  through `commit_sync_point` in ONE transaction, so the op and the head that
  names it can never land in different transactions. Because the guard is in
  the store, no present or future caller can forget it — visibility/type
  level enforcement, not a comment. By design NOT guarded: the core-internal
  single-transaction replace primitives `replace_rebuilt_ops` (sync-engine
  clock-held rebuild, replaces a known op set) and `commit_removal` (K3
  member removal, currently OFF, no production caller) — they are atomic
  replace primitives with their own invariants, not append paths.
- **Why:** the founder reproduced a save lost when a restore replaced the
  history between a writer's read and write phases (the writer's new op
  named parents that no longer existed). Guarding only `commit_sync_point`
  left every direct `put_op`/`put_head` caller unprotected; guarding only
  the callers left the next caller one forgot away from the same bug.
  Race tests with a real second writer seen failing pre-fix: the real CLI
  binary (`add_login_refuses_a_write_based_on_replaced_history`), desktop
  share add, core-ffi commit_op + import_store, core-wasm commit_op, and
  store-level guard tests for both stores.
- **Status:** Proposed (S3 draft PR) — listed for the founder.
## D-0627 — Autofill caller verification checks the CURRENT signing certificate only (A2 fix)

- **Decision:** the verified-browser gate (`BrowserVerifier`) verifies the
  caller's CURRENT signing certificate(s) only. Single signer: the current
  certificate is the LAST entry of `signingCertificateHistory` (Android
  documents the array oldest-first: index 0 = the original certificate,
  last = the current signer —
  developer.android.com/reference/android/content/pm/SigningInfo).
  Multiple signers: every current signer (`apkContentsSigners`) must be
  listed — fail closed if any is missing. `PackageManager
  .hasSigningCertificate` is NOT used for acceptance because it matches
  past (rotated-away) certificates too.
- **Why:** the previous code read `signingCertificateHistory[0]` believing
  it was the newest certificate; it is the original/oldest, so a browser
  that rotated its signing key could be wrongly refused, and — worse — a
  package whose current key is unlisted but whose rotated-away key is
  still listed would be wrongly accepted (downgrade path: an attacker
  holding a compromised old key can self-rotate to a new key, because
  proof-of-rotation only requires the old key, and would pass any check
  that trusts history entries).
- **Options considered:** `hasSigningCertificate` with
  `CERT_INPUT_SHA256` (rejected for acceptance: matches the whole history
  including past certificates — the same downgrade path); accept any
  listed fingerprint found anywhere in the history (rejected: same);
  current-signer-only (chosen). The list format remains the one
  androidx.credentials `CallingAppInfo.getOrigin(privilegedAllowlist)`
  consumes; the verification policy is ours.
- **Residual (R-1319):** if Google's published list still carries a
  rotated-away fingerprint, a fresh-install app signed with that old key
  (history = [old], current = old) still passes — that is upstream list
  hygiene, not verifier logic; the verifier fails closed whenever the
  current signer is unlisted.
- **Status:** Proposed (work-order Part A step A2, 2026-12-31); founder
  review via draft PR #155.
- **Tests:** `BrowserVerifierTest.rotationVerifiesTheCurrentSignerNotTheOriginal`
  (failed pre-fix: the function returned the original certificate's
  fingerprint — log D:/dev/tmp/a2-red.log), `noRotationSingleEntryHistoryIsTheCurrentSigner`,
  `multipleSignersReturnsAllCurrentSignersAndAllMustBeListed`,
  `wrongCertificateIsNotVerified`, `emptyOrNullSigningInfoFailsClosed`.

## D-0631 — The no-openable-vault restore judges the present vault with unlock's rules; environmental errors refuse (work order 2027-01-02, B1)

- **Decision:** `classify_present_vault` no longer runs the strict backup
  check (`verify_store_with_keys`). It runs the same load sequence
  `api::unlock` runs — device registry, `load_dag` (which TOLERATES
  rejected ops and reports them), vault keyring, materialise, write key —
  on the probe copy. If that load succeeds, unlock would work and the
  restore refuses with `PresentVaultOpenable` (the normal restore is the
  way for such a vault). Only content damage proceeds. Errors that say
  nothing about damage — busy, disk full, a missing or unopenable probe
  file, a newer schema — refuse with their own error, never proceed.
- **Why:** the strict check fails on any rejected op, and every error of
  it was treated as "damaged", so a vault unlock can still open (the
  founder's reproduction: one rejected op beside healthy ones, unlock
  shows the remaining items and reports rejected_ops 1) was replaced by
  the restore — the newer item survived only in the kept copy. The install
  phase also held no lock, so a vault another process was using could be
  renamed over (on POSIX the rename succeeds over another process's
  locks). Both are data loss.
- **Install-phase guard:** before anything touches the live file,
  `SqliteStore::probe_write_lock` checks for another process's WRITE lock
  (raw open, no initialise — no schema creation, no migration, no journal
  recovery; BEGIN IMMEDIATE + ROLLBACK writes nothing and leaves the file
  byte-identical, proven by test). Only SQLITE_BUSY refuses; any other
  probe error (a corrupt file — this path exists to replace those) is not
  evidence of another writer.
- **Options considered:** run the strict check but special-case rejected
  ops (rejected: it duplicates unlock's tolerant load and drifts from it);
  block the main thread in onCreate to pre-compute the judgment
  (rejected: main-thread I/O); relax the strict backup check itself
  (rejected here — that is B3, a separate proposal for the founder).
- **Status:** Proposed (work-order Part B step B1, 2027-01-02); founder
  review via draft PR #145.
- **Tests:** `restore_without_vault_refuses_a_vault_unlock_can_still_open`
  (red pre-fix: the restore went through, `Ok(RestoreWithoutVaultInfo{
  item_count: 3, kept_present_vault_as: Some(..) })` — log
  D:/dev/tmp/b1-red-desktop.log; green after, including the normal
  restore working on the same vault), `restore_without_vault_refuses_a_busy_present_vault`
  (red pre-fix: Err(Internal) on Windows, rename-over-lock on POSIX),
  `classify_present_vault_refuses_a_busy_probe`,
  `classify_present_vault_refuses_environmental_probe_errors`,
  `classify_open_error_refuses_everything_that_is_not_damage`,
  `judgment_env_refuses_environmental_errors_only`, core
  `probe_write_lock_detects_a_held_lock_and_leaves_the_file_byte_identical`,
  `probe_write_lock_on_a_corrupt_file_is_not_a_busy_error`,
  `probe_write_lock_reports_a_missing_file`; the six open-but-useless
  cases and the full core (455) + desktop suites re-run green.

## D-0632 — A vault file that exists but cannot be opened is never reported as missing (work order 2027-01-02, B2)

- **Decision:** `SqliteStore::open_existing` maps SQLITE_CANTOPEN to
  `VaultFileMissing` only when the file is really not there
  (`!path.exists()`); a present-but-unopenable file (permissions, a
  read-only file opened read-write, a directory in its place) gives the
  new `CoreError::VaultFileUnreadable`, which the desktop maps to
  `ApiError::VaultFileNotOpenable` ("exists but cannot be opened; check
  its permissions; nothing was changed").
- **Why:** every "cannot open" error was called missing, so a vault file
  without read permission was reported as missing — and in the
  no-openable-vault restore the generic error arm treated it as damage
  and proceeded to replace it. Wrong guidance plus data loss.
- **Platform note:** on Windows the read-only ATTRIBUTE does not block
  the read-write open in practice (verified empirically on the dev
  machine), so the read-only-file tests are `cfg(unix)`; the directory
  case is the platform-independent present-but-unopenable trigger and
  real ACL denials still surface as CANTOPEN everywhere.
- **Status:** Proposed (work-order Part B step B2, 2027-01-02); founder
  review via draft PR #145.
- **Tests:** core `open_existing_reports_unreadable_for_a_directory`
  (red pre-fix: got VaultFileMissing — log D:/dev/tmp/b2-red-core.log),
  `open_existing_reports_unreadable_not_missing_for_a_read_only_file`
  (cfg(unix)), desktop `unlock_gives_a_clear_error_for_an_unopenable_vault_file`
  (cfg(unix)) and `classify_present_vault_refuses_environmental_probe_errors`.

# Desktop sync design (DRAFT — for founder review)

Status: draft proposal, docs only. No sync code in this PR. Incorporates the
founder's decisions of 2026-12-23: sync comes before Phase 13c (Android
passkeys); app order is desktop, then Android, then extension; Android uses
option B (Kotlin-side transport with FFI callbacks, all encryption and all
checking of server data in Rust); because desktop does not need core-ffi, the
Android transport/FFI work moves to after desktop sync works; the relay
security review must be finished before any real user can sync.

Related: issue #100 (Android sync options), SPEC §3.2, §7, §12.2,
D-0114 (folder layout), D-1311 (Android sync deferral), THREAT_MODEL
(relay-as-attacker rows).

## 1. Goals and non-goals

Goals: a second desktop can sign in to the same account and converge to the
same vault; offline use always works; the relay is treated as an attacker and
cannot read, modify, reorder, roll back or substitute data without detection;
nothing the user has saved ever disappears silently.

Non-goals for the first desktop sync release: Android/extension sync (later
PRs), shared vaults over sync (Phase 11 sharing uses its own invites flow),
automatic cloud-drive backup (D-0607, not approved), passkey unlock (D-0607).

## 2. Current state — finished, stub, missing (file references)

Finished:
- Op-log DAG with Lamport clocks, parent hashes and per-device signatures;
  deterministic conflict resolution already implemented: the winning op is the
  highest `(lamport, device_id, hash)` among reachable ops
  (`core/src/oplog/materialise.rs:4,82`).
- `SyncEngine` and `VaultSyncState` with DAG, pinned head, TOFU detection and
  `confirm_head` (`core/src/sync/engine.rs`).
- `Transport` trait: `push`, `pull`, `put_head`, `get_head`
  (`core/src/sync/transport.rs:106`).
- `sync-transports` crate: `HttpRelayTransport` (reqwest + rustls),
  `FolderTransport`, `MemoryTransport` (`sync-transports/src/http.rs`,
  `folder.rs`, `lib.rs`).
- `DeviceRegistry` (`core/src/oplog/devices.rs:14`).
- OPAQUE client and server registration/login primitives
  (`core/src/crypto/opaque.rs:75,89`).
- Relay routes: register, login, account, vault ops (`push_ops`, `fetch_ops`,
  `get_head`, `put_head` — `relay/src/routes/vault.rs:35,169,237,261`),
  members, KT log, invites, recovery, emergency (`relay/src/routes/`).
- Evil relay with parameterized attacks: `Honest`, `DropOps`, `ReorderOps`,
  `ReplayOldOp`, `RollbackHead`, `ForkHead`, `SwapCiphertext`, signature byte
  flip (`test-harness/src/evil_relay.rs:35`).
- Desktop already stores the Secret Key in the OS keyring and carries the
  keyring crates (`desktop/src-tauri/src/api.rs:5,139`,
  `desktop/src-tauri/Cargo.toml:23-32`) — session tokens and device keys can
  use the same store with no new dependency.

Stubs:
- `cli/src/commands/sync.rs` and `cli/src/commands/devices.rs` print
  "not implemented".

Missing:
- No client UI anywhere calls the relay sync routes. Desktop links
  `studge-sync-transports` only for `HibpLookup`
  (`desktop/src-tauri/src/api.rs:31`). core-ffi has no sync surface
  (`core-ffi/src/lib.rs:1059`). The extension has sync compiled into wasm but
  no UI.
- No account sign-up/login/sign-out flow on any client.
- No session-token storage, expiry or revocation design on clients.
- No two-device integration test suite against the real relay (the evil-relay
  harness exists; real-relay two-device tests do not).
- No conflict-surfacing UI (core resolves deterministically, but the losing
  value is not shown anywhere).

## 3. Accounts and devices

- Sign-up: OPAQUE registration against the relay (`register.rs`), Account Key
  wrapped for the relay exactly as SPEC §7 requires; the Secret Key and
  recovery kit flow is the existing Phase 12 one.
- Login: OPAQUE login (`login.rs`); the relay never sees the master password
  or any password-equivalent hash (SPEC §7.11).
- Sign-out: local session token destroyed; vault stays locally, encrypted.
- Add device: new device keypair generated in core on the new device; device
  cert signed by the account key; KT log append (`kt.rs`) so key substitution
  is detectable; the new device confirms the head fingerprint (TOFU
  `confirm_head`, `engine.rs:105`) shown as a safety-code-style comparison.
- Name device: local metadata + signed device record update.
- Remove device: revocation record signed by the account key, KT append; the
  relay rejects the removed device's session tokens immediately; the removed
  device's next sync fails verification and tells the user their access was
  revoked.

## 4. Token and device-key storage, expiry, removal

- Session tokens: OS keyring on desktop (same store as the Secret Key today,
  `desktop/src-tauri/src/api.rs:139`); never in the vault file, never in
  logs, never in analytics. Token hashes only on the relay (SPEC §3.2).
- Device private keys: generated in core, stored in the OS keyring, wrapped
  copy in the local store encrypted under the account key so a keyring wipe
  does not orphan the vault.
- Expiry: session tokens are short-lived (proposed 30 days rolling, decision
  D-S6 below); on expiry the client re-runs OPAQUE login silently if the
  Secret Key is in the keyring, otherwise prompts for the master password.
  Expiry never deletes local data.
- Device removal: see §3; a removed device cannot re-add itself without the
  master password.

## 5. Enabling sync on an existing vault; signing in with a different local vault

Hard rule: never overwrite and never silently merge.

- Local vault exists, no account yet: "Turn on sync" offers create-account or
  sign-in. On success the local ops are uploaded as the initial history and
  the head is TOFU-pinned locally.
- Sign-in on a computer that already holds a different local vault: the
  client compares vault ids. Different vault id means different history —
  merging is impossible by construction (every op is bound to its vault id).
  The user gets an explicit blocking choice: (a) upload this local vault to
  the account as an additional vault (quota permitting), (b) replace the
  local vault with the account's vault — only after a local backup (§9) and
  an explicit warning naming what will be replaced, (c) cancel. Default is
  cancel.
- Same vault id, divergent heads: normal conflict flow (§7); no data is
  discarded.

## 6. When sync runs; offline; retries; interrupted uploads; user-visible errors

- Triggers (proposed, decision D-S3): manual "Sync now" button in the first
  release; automatic on unlock, on window focus and debounced after local
  edits in a later PR once the evil-relay suite passes.
- Offline: every local operation works with no network; sync is best-effort.
  The status area shows "Offline — changes are safe locally, will sync when
  connected".
- Retries: exponential backoff with jitter, bounded count, then a calm
  persistent status with a retry button.
- Interrupted uploads: ops are content-addressed by hash and push is
  idempotent, so an interrupted push resumes by re-sending from the last
  acknowledged op; no duplicates are created (the relay dedupes by op hash —
  verify in `vault.rs push_ops` during S3).
- Error taxonomy shown to the user: auth expired (re-login prompt), quota
  exceeded (message with current usage), server unreachable (offline
  indicator), and verification failure (hard stop, §8). Verification failure
  never applies data and never retries silently.

## 7. Conflicts — nothing disappears silently

- Core already resolves deterministically: highest `(lamport, device_id,
  hash)` wins (`core/src/oplog/materialise.rs:82`). Every device computes the
  same winner, so replicas converge.
- Two devices edit the same field: both ops stay in the log forever. The UI
  must surface the conflict: a marker on the field with both values and a
  "keep this value" choice that writes a new op. Until that UI exists
  (PR S4), sync shows a "conflicts need review" state instead of pretending
  everything is fine.
- One device edits, the other deletes: deletes are tombstone ops, not row
  removals. If an edit reaches a higher `(lamport, device_id, hash)` than the
  tombstone, the item comes back and the UI shows "deleted on another device,
  edited here — restore or delete again". If the tombstone wins, the item
  stays in the trash view with its full history and a restore action.
- Trash/recently-deleted is retained locally and synced as ops, so a delete
  is never silent on any device.

## 8. Malicious or restored server

The relay is the attacker (AGENTS.md; SPEC §3.2, §7.11, §7.12). Protections,
all enforced client-side in Rust:

- Every op is signed by its author device and hash-chained to its parents;
  the client verifies the full chain on every pull. `SwapCiphertext` and
  signature-flip attacks fail verification.
- Heads are signed; the client checks head descent from its pinned head.
  `RollbackHead` (restored/old server) and `ForkHead` (ghost tip) are
  detected and refused.
- `DropOps`/`ReorderOps`/`ReplayOldOp`: the client tracks the expected hash
  chain and op count; gaps, reordering and replays break verification.
- Missing data: a pulled history that does not descend from the pinned head
  is refused, not merged.
- Different history per device (equivocation): signed heads make two
  divergent histories require forged signatures; users can compare head
  fingerprints out of band (safety-code style). Whether we additionally need
  a witness/cosigner is decision D-S4.
- On any verification failure: hard error, nothing applied, local data
  untouched, user told plainly what happened and what to do (keep working
  offline, contact support, or reset sync from a backup §9).

## 9. Local backup before first sync, and recovery

- Before the first upload, the desktop offers an encrypted local snapshot of
  the store file (same format as today's store, crash-atomic writes from #107)
  plus the existing recovery-kit export. Proposed: offered and strongly
  recommended; mandatory before automatic sync is enabled (decision D-S5).
- Recovery: restore the snapshot file, unlock, re-run sync; the client
  re-verifies the pulled history against signatures before accepting anything.
  If the server history fails verification after a restore, the local snapshot
  remains the authoritative copy and the user is told.

## 10. Server choice, HTTPS, no hardcoded domain

- The relay URL is user-configured (official server or self-hosted). No
  domain is hardcoded in client code; the official URL is introduced as a
  config value when the founder has a domain (decision D-S7).
- HTTPS only: TLS via rustls in `HttpRelayTransport` (`sync-transports/src/http.rs`),
  certificate validation on, no plain HTTP except an explicit localhost
  development opt-in behind a warning.
- Self-hosted: the same relay binary; the client trusts nothing about the
  server for data integrity anyway (all signatures verified), so a
  self-hosted URL gets the same protections.

## 11. Tests

Two-device tests against the real relay: spin up `studge-relay` in-process
(the pattern in `relay/tests/helpers.rs`) and drive two independent core
clients (two `DeviceRegistry` identities). Scenarios: sign-up, login, second
device add + head confirm, first upload, first download, offline edit then
reconnect, same-field conflict convergence, edit-vs-delete, interrupted push
resume, token expiry re-login, device removal revocation.

Against the evil relay (`test-harness/src/evil_relay.rs`): every `Attack`
variant must be detected and refused by the client, with the local vault
unchanged. This suite is a gate for enabling automatic sync (S7) and for any
real user (S8).

## 12. Small code PRs, each with acceptance tests

- S1 Account foundation on desktop: OPAQUE sign-up/login/sign-out wiring
  (core `opaque.rs` + relay routes already exist), session token in the OS
  keyring, expired-token re-login. Acceptance: unit tests for token storage
  and expiry; Tauri command tests; no plaintext secrets in logs (grep test).
- S2 Device management: add/name/remove device, KT verification, head
  fingerprint confirm. Acceptance: two-device test against in-process real
  relay; removed-device token rejected.
- S3 Sync wiring: transport config (URL entry, HTTPS rules), manual
  "Sync now", status area, push/pull through `SyncEngine`. Acceptance:
  two-device first-upload/first-download test vs real relay; interrupted-push
  resume test.
- S4 Conflict surfacing: field-level conflict marker with both values,
  trash/restore for edit-vs-delete. Acceptance: UI tests + core test proving
  deterministic convergence on both devices.
- S5 Evil-relay suite for the desktop client path: every `Attack` variant
  detected, local vault unchanged. Acceptance: all attacks refused; suite
  runs in CI.
- S6 Backup before first sync + recovery flow. Acceptance: snapshot restore
  test; recovery after simulated server rollback.
- S7 Automatic sync triggers + offline/retry/error UX. Gated on S5 green.
  Acceptance: offline-edit-reconnect test; error taxonomy UI tests.
- S8 Relay security review (ASVS L3 per AGENTS.md) — must be complete before
  any real user can sync. Acceptance: review doc + all findings fixed or
  formally accepted by the founder.
- Later (after desktop sync works, per founder): Android option B transport
  (Kotlin-side HTTP + FFI callbacks, all crypto/checking in Rust) and the
  core-ffi sync surface; then the extension.

## 13. Decisions needed from the founder (each with a recommendation)

- D-S1 Token/device-key storage: OS keyring (existing crates, no new
  dependency) with a wrapped copy in the local store. Recommendation: approve
  as written in §4.
- D-S2 Conflict UX: deterministic core resolution (already implemented) plus
  a visible conflict marker with both values. Recommendation: approve; do not
  ship sync without the marker (S4 before S7).
- D-S3 Auto-sync default: manual-only first release, automatic after the
  evil-relay suite passes. Recommendation: approve.
- D-S4 Equivocation witness/cosigner: defer; signed heads + out-of-band head
  fingerprint comparison for now, revisit before beta. Recommendation: defer
  with the beta review as the forcing function.
- D-S5 Backup before first sync: offered and strongly recommended; mandatory
  before automatic sync. Recommendation: approve.
- D-S6 Session token lifetime: 30 days rolling, silent re-login when the
  Secret Key is in the keyring. Recommendation: approve.
- D-S7 Official server URL: no hardcoded domain; user-entered/config value
  until the founder buys a domain. Recommendation: approve; add the URL as a
  release config when the domain exists.
- D-S8 Desktop screens with no finished mockup design (Devices, Settings,
  Unlock, Onboarding...): sync UI needs at least a Devices/settings surface.
  Recommendation: build the sync UI with the current design system now and
  restyle when the mockup designs exist (or commission those screens first —
  founder's choice).

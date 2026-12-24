# Desktop sync design (DRAFT — for founder review)

Status: draft proposal, docs only. No sync code in this PR. Incorporates the
founder's decisions of 2026-12-23 and 2026-12-24: sync comes before Phase 13c
(Android passkeys); app order is desktop, then Android, then extension;
Android uses option B (Kotlin-side transport with FFI callbacks, all
encryption and all checking of server data in Rust); because desktop does not
need core-ffi, the Android transport/FFI work moves to after desktop sync
works; the relay security review must be finished before any real user can
sync. The 2026-12-24 answers to D-S1..D-S8 are recorded in §13, the twelve
code corrections the founder listed are verified and incorporated throughout
(each marked "correction n"), and the build order is now S1..S9 (§12).

Related: issue #100 (Android sync options), SPEC §3.2, §7, §12.2,
D-0114 (folder layout), D-1311 (Android sync deferral), THREAT_MODEL
(relay-as-attacker rows, R-0106, R-0110).

## 1. Goals and non-goals

Goals: a second desktop can sign in to the same account and converge to the
same vault; offline use always works; the relay is treated as an attacker and
cannot read, modify, reorder, roll back or substitute data without detection;
nothing the user has saved ever disappears silently; conflicts are surfaced
and resolved only by an explicit user choice.

Non-goals for the first desktop sync release: Android/extension sync (later
PRs), shared vaults over sync (Phase 11 sharing uses its own invites flow),
automatic cloud-drive backup (D-0607, not approved), passkey unlock (D-0607).

## 2. Current state — finished, stub, missing (file references)

Finished:
- Op-log DAG with Lamport clocks, parent hashes and per-device signatures
  (`core/src/oplog/`). Note (correction 3): each op is a full snapshot of one
  item (`core/src/oplog/op.rs:110` — `kind`, `item_id`, `payload`), so
  conflicts are per whole item, not per field.
- `SyncEngine` and `VaultSyncState` (`core/src/sync/engine.rs`) — but
  correction 4: `VaultSyncState` (DAG, pinned head, pending queue, pull
  cursor, TOFU flag) is **in memory only**; nothing is persisted yet.
- `Transport` trait: `push`, `pull`, `put_head`, `get_head`
  (`core/src/sync/transport.rs:106`).
- `sync-transports` crate: `HttpRelayTransport` (reqwest + rustls),
  `FolderTransport`, `MemoryTransport` (`sync-transports/src/`). Correction 1:
  `HttpRelayTransport` does **not** currently match the relay (see S1).
- `DeviceRegistry` (`core/src/oplog/devices.rs:14`).
- OPAQUE client and server registration/login primitives
  (`core/src/crypto/opaque.rs:75,89`).
- Relay routes: register, login, account, vault ops (`push_ops`, `fetch_ops`,
  `get_head`, `put_head` — `relay/src/routes/vault.rs`), members, KT log,
  invites, recovery, emergency (`relay/src/routes/`).
- Evil relay with parameterized attacks: `Honest`, `DropOps`, `ReorderOps`,
  `ReplayOldOp`, `RollbackHead`, `ForkHead`, `SwapCiphertext`, signature byte
  flip (`test-harness/src/evil_relay.rs:35`).

Stubs / known gaps (all verified against the code on 2026-12-24):
- Correction 1: `HttpRelayTransport.pull` expects a top-level CBOR array of
  ops, but the relay's `fetch_ops` returns a CBOR **map** `{"ops": [...]}`
  (`relay/src/routes/vault.rs:169`); the client never reads the `next-cursor`
  response header, so it stops at 100 ops; `push` sends all ops in one array
  while the relay rejects more than `DEFAULT_MAX_OPS_PER_PUSH = 100`
  (`relay/src/config.rs:20`); `get_head` returns an array of numbers where the
  client expects base64 text. Fixed in S1.
- Correction 2: relay `parse_ops` (`relay/src/extract.rs:277`) rejects ops
  with `created_at` older than 24 h as well as more than 24 h in the future —
  existing vaults and long-offline devices could never upload. Fixed in S1
  (past limit removed, future limit and live non-revoked session kept).
- Correction 5: desktop `unlock`/`open_vault` discard `dag.add` results
  (`let _ = dag.add(...)` in `desktop/src-tauri/src/api.rs`), so a rejected op
  and everything after it can vanish silently. Fixed in S2 (visible hard
  error).
- Correction 11: desktop `update_item` rebuilds the item and drops its saved
  field history (documented in D-1313). Fixed in S2.
- Correction 8: the KT log holds **account** keys, not devices
  (`core/src/kt.rs` — `KtEntry` carries account identity keys; no device
  records), so "KT append on device removal" is not currently possible.
- Desktop keyring (found 2026-12-24, fixed in the #135 update): the desktop
  never called `keyring_core::set_default_store`, so in real (non-test)
  builds every keyring operation failed with `NoDefaultStore`. The Secret Key
  was therefore **not** actually persisted by real builds; the fix selects the
  platform store exactly like the CLI does.

Missing:
- No client UI anywhere calls the relay sync routes. Desktop links
  `studge-sync-transports` only for `HibpLookup`. core-ffi has no sync
  surface. The extension has sync compiled into wasm but no UI.
- No account sign-up/login/sign-out flow on any client.
- No session-token storage, expiry or revocation design on clients.
- Correction 6: no new-device sign-in flow exists (login refuses unknown
  devices; enrolment needs a session; a new device cannot get `account_salt`
  before login; no relay record carries the owner's wrapped vault key). The
  proposed flow is in §3 and needs the founder's approval before S5 is coded.
- No two-device integration test suite against the real relay.
- No conflict-surfacing UI; correction 3: the deterministic
  highest-`(lamport, device_id, hash)` resolution in
  `core/src/oplog/materialise.rs` must NOT silently decide user-facing
  conflicts — core must report the item as conflicted (see §7).

## 3. Accounts and devices

- Sign-up: OPAQUE registration against the relay (`register.rs`); the Account
  Key is wrapped for the relay exactly as SPEC §7 requires; the Secret Key and
  recovery kit flow is the existing Phase 12 one. At registration the relay
  also stores a **recovery commitment** (public key derived from the Secret
  Key) — new, needed for flow (b) below; relay change, part of S5.
- Login: OPAQUE login (`login.rs`); the relay never sees the master password
  or any password-equivalent hash (SPEC §7.11).
- Sign-out (correction 9): the local session token is destroyed; the
  encrypted vault **stays** on the computer. "Remove vault from this
  computer" is a separate, explicit action, blocked while unsent changes or
  unresolved conflicts exist.
- Correction 6 — new-device sign-in (PROPOSED, needs founder approval before
  S5 is coded). Two flows:

  **(a) An existing device is available (approval flow).**
  1. On the new device the user enters Account ID, Secret Key and master
     password. The client asks the relay for the login start (Account ID is a
     public identifier; the salt it returns is not secret).
  2. OPAQUE login with the master password proves password knowledge; the
     relay issues a **pending** session that cannot read vault data yet.
  3. The new device generates a device keypair and uploads an enrolment
     request: its public device key plus a proof of Secret Key possession
     (a signature under a key derived from the Secret Key and Account ID —
     the Secret Key itself never leaves the device).
  4. The relay stores the request and notifies nothing; the existing device,
     on its next sync, pulls pending enrolment requests.
  5. The existing device verifies the proof of Secret Key possession, shows
     the user "a new device is asking to join — approve?" with the requesting
     device's public-key fingerprint to compare out of band, and on approval
     signs the new device's certificate with the Account Key and uploads it.
  6. The new device pulls the account bundle and its certificate, unwraps the
     Account Key locally with Secret Key + master password, verifies its own
     certificate and the KT log, and only then syncs.

  What is sent: Account ID, OPAQUE envelopes, the account bundle (ciphertext),
  device public keys, certificates (signatures), session tokens (hashed on the
  relay). What the relay can see: all of the above — never the master
  password, Secret Key, Account Key, vault keys or plaintext. What a dishonest
  relay could do: withhold the approval or the bundle (denial — visible to the
  user as "approval pending"); serve an old account bundle (detected by KT/head
  verification, correction 8); substitute a device public key (detected — the
  certificate signature and KT log are verified client-side); enrol a device of
  its own (impossible — it cannot produce the Account Key signature or the
  Secret Key proof).

  **(b) No other device is left (recovery flow).**
  1. The user enters Account ID, Secret Key and master password from the
     recovery kit.
  2. OPAQUE login proves the master password; the client additionally signs an
     enrolment request with the recovery key derived from the Secret Key.
  3. The relay verifies the recovery signature against the commitment stored
     at registration (new relay check, S5) and only then releases the account
     bundle to the session.
  4. The device continues exactly as in (a) steps 5-6, self-approving with the
     Account Key it just unwrapped, and the user is told plainly that this
     flow bypasses device approval because no other device exists.

  What the relay sees and what a dishonest relay could do are the same as in
  (a); the additional risk of (b) is that anyone holding the recovery kit can
  enrol — which is exactly what the recovery kit is for, and the user is told.
  Both flows need relay changes (pending-enrolment storage, recovery
  commitment, bundle release rules) and are therefore scheduled in S5, after
  the founder approves this section.

- Name device: local metadata + signed device record update.
- Remove device (correction 8): the KT log holds account keys, not devices, so
  the earlier "KT append on removal" claim is withdrawn. A removed device
  **keeps everything it already had**, and with a dishonest server it could
  also read later changes, because keys are not rotated on removal — said
  plainly in the UI. The relay must not hide a revocation by serving an old
  account bundle (client verifies bundle freshness against the KT log and
  signed heads). Key rotation on removal is proposed as a separate design
  (decision in §13, scheduled with S9).

## 4. Token and device-key storage, expiry, removal

- D-S1 (approved 2026-12-24): session token and device key in the OS keyring,
  with the device key also wrapped in the local store. **No master password in
  the keyring** — the desktop stopped storing it (PR #135 and its update);
  legacy `pw:` entries are swept on every start.
- Session tokens: OS keyring on desktop (same store as the Secret Key); never
  in the vault file, never in logs, never in analytics. Token hashes only on
  the relay (SPEC §3.2).
- Device private keys: generated in core, stored in the OS keyring, wrapped
  copy in the local store encrypted under the account key so a keyring wipe
  does not orphan the vault.
- D-S6 (changed 2026-12-24): keep the 24-hour session lifetime of SPEC §7.3
  and the relay. Renew **only while unlocked**, with the login secret held in
  memory only; otherwise renew at the next unlock. The earlier "30 days
  rolling with silent re-login from the keyring Secret Key" proposal is
  rejected.
- Expiry never deletes local data. Device removal: see §3.

## 5. Enabling sync on an existing vault; signing in with a different local vault

Hard rule: never overwrite and never silently merge.

- Local vault exists, no account yet: "Turn on sync" offers create-account or
  sign-in. On success the local ops are uploaded as the initial history and
  the head is TOFU-pinned locally.
- Correction 7: sign-in on a computer that already holds a different local
  vault compares the **account id as well as the vault id**. For the first
  release the user gets exactly two options: (a) **cancel** (the default), or
  (b) **back up, then replace** — only after the mandatory verified local
  backup (§9) and an explicit warning naming what will be replaced. Never
  merge vaults; the earlier "upload as an additional vault" option is dropped
  for the first release.
- Same account and vault id, divergent heads: normal conflict flow (§7); no
  data is discarded.

## 6. When sync runs; offline; retries; interrupted uploads; user-visible errors

- D-S3 (approved): manual "Sync now" first; automatic triggers only in S8,
  after the evil-relay suite passes.
- Correction 4: `VaultSyncState` is currently in memory only. S2 persists the
  pending queue, the pull cursor, the "not yet verified" flag and the last
  verified server head — kept **separate** from the local head.
- Offline: every local operation works with no network; sync is best-effort.
  The status area shows "Offline — changes are safe locally, will sync when
  connected".
- Retries: exponential backoff with jitter, bounded count, then a calm
  persistent status with a retry button.
- Interrupted uploads: ops are content-addressed by hash and push is
  idempotent, so an interrupted push resumes by re-sending from the last
  acknowledged op; no duplicates (relay dedupes by op hash — verified in S1
  tests). S1 also adds: a cursor that repeats or never ends stops with an
  error instead of looping.
- Error taxonomy shown to the user: auth expired (re-login prompt), quota
  exceeded, server unreachable (offline indicator), verification failure
  (hard stop, §8). Verification failure never applies data and never retries
  silently.

## 7. Conflicts — nothing disappears silently

- Correction 3: conflicts are **per whole item**, because every op is a full
  snapshot of one item. Core must report an item as conflicted when its latest
  ops are not ancestors of each other — including edit-versus-delete — and
  show **both versions**. Only an explicit user choice may resolve a conflict;
  the resolution writes a new op. The words "newer edit" must not be used: the
  winner is not chosen by clock time, and the deterministic
  highest-`(lamport, device_id, hash)` order in `materialise.rs` is a
  convergence mechanism for the log, not a user-facing conflict decision.
- D-S2 (changed 2026-12-24): a **visible conflict state is required in the
  first release that syncs, including manual sync**. Sync must not ship
  without it; until the conflict UI exists, sync shows a "conflicts need
  review" state instead of pretending everything is fine.
- One device edits, the other deletes: both versions are shown; the user
  chooses restore or delete again. Nothing is auto-resolved.
- Trash/recently-deleted is retained locally and synced as ops, so a delete is
  never silent on any device.
- Correction 5 (S2): a rejected op is a visible hard error, never silently
  dropped; this includes a device revoked after its ops were accepted, tested
  with clock skew.

## 8. Malicious or restored server

The relay is the attacker (AGENTS.md; SPEC §3.2, §7.11, §7.12). Protections,
all enforced client-side in Rust:

- Every op is signed by its author device and hash-chained to its parents;
  the client verifies the full chain on every pull. `SwapCiphertext` and
  signature-flip attacks fail verification.
- Heads are signed; the client checks head descent from its pinned head.
  `RollbackHead` (restored/old server) and `ForkHead` (ghost tip) are
  detected and refused.
- Correction 12 (wording fix): `DropOps`/`ReorderOps` break hash-chain
  verification and are refused. `ReplayOldOp` is **harmless by design**: a
  re-sent op with the same id and content is idempotent-accepted (a no-op),
  not "detected and refused"; what is refused is the same op id with
  **different** content. The earlier wording "replays break verification" is
  corrected here.
- D-S4 (deferred to the beta review) with a correction to this section: a
  server can show devices **different histories**, or freeze one device, by
  **withholding genuine signed changes** — no forgery needed (R-0106,
  R-0110). Signed heads alone do not prevent this. Mitigations in the first
  release: show the last sync time on every device, and let users compare the
  head code (fingerprint) between devices out of band. Whether a
  witness/cosigner is additionally needed is deferred to the beta review.
- Correction 8: the relay must not hide a revocation by serving an old account
  bundle; the client verifies bundle freshness against the KT log and signed
  heads.
- Missing data: a pulled history that does not descend from the pinned head
  is refused, not merged.
- On any verification failure: hard error, nothing applied, local data
  untouched, user told plainly what happened and what to do (keep working
  offline, contact support, or reset sync from a backup §9).

## 9. Local backup before first sync, and recovery

- D-S5 (changed 2026-12-24): a **verified local backup is mandatory** before
  the first sync and before replacing any local vault. It is a one-time local
  file — not cloud, not automatic backup.
- Correction 10: the desktop store is **SQLite** (`studge.db`), not the
  crash-atomic file store of #107 (that is Android). The backup takes a
  consistent SQLite snapshot, **reopens it to verify it**, and confirms the
  user has their recovery kit. After a restore, the client keeps the newest
  known server head (separate from the local head, correction 4).
- Recovery: restore the snapshot, unlock, re-run sync; the client re-verifies
  the pulled history against signatures before accepting anything. If the
  server history fails verification after a restore, the local snapshot
  remains the authoritative copy and the user is told.

## 10. Server choice, HTTPS, no hardcoded domain

- D-S7 (approved): official server or self-hosted; the relay URL is
  user-configured; no domain is hardcoded in client code; the official URL is
  introduced as a config value when the founder has a domain.
- HTTPS only, enforced in S1: TLS via rustls in `HttpRelayTransport`,
  certificate validation on, **redirects refused**, timeouts and response size
  limits set, and no plain HTTP except an explicit localhost development
  opt-in behind a warning.
- Self-hosted: the same relay binary; the client trusts nothing about the
  server for data integrity anyway (all signatures verified).

## 11. Tests

Two-device tests against the real relay: spin up `studge-relay` in-process
(the pattern in `relay/tests/helpers.rs`) and drive two independent core
clients through `HttpRelayTransport`. S1 acceptance scenarios: 250+ ops,
ops older than 24 hours, an interrupted push that resumes without duplicates,
simultaneous edits that reach both devices, both clients ending with
**identical history**, plus malformed, oversized and redirecting responses.
Later steps add: sign-up, login, second device add + head confirm, first
upload, first download, offline edit then reconnect, edit-vs-delete conflict,
token expiry re-login, device removal revocation.

Against the evil relay (`test-harness/src/evil_relay.rs`), through the real
desktop path (S6): every `Attack` variant — including restart, freeze, split
view (different history per device, §8) and an old account bundle — must be
detected and refused by the client, with the local vault unchanged. This suite
is a gate for automatic sync (S8) and for any real user (S9).

## 12. Small code PRs, each with acceptance tests (order set 2026-12-24)

- **S1 Transport and relay compatibility.** Make `HttpRelayTransport` match
  the relay (correction 1: pull reads `{"ops": [...]}`, one agreed head
  encoding, follow `next-cursor` until it ends with loop protection, push in
  batches of at most 100); remove the 24 h past limit in `parse_ops` keeping
  the future limit and the live non-revoked session check (correction 2);
  require HTTPS except an explicit localhost development option, refuse
  redirects, set timeouts and response size limits. Update SPEC §7.6,
  `docs/relay-api.md` and the threat model. No UI, no accounts in the desktop
  app, no new crypto. Acceptance: the §11 S1 scenarios, all existing tests
  green.
- **S2 Core safety.** Persist sync state (correction 4); per-item conflict
  detection and reporting (correction 3); no silently dropped ops —
  `dag.add` errors become visible hard errors (correction 5); keep field
  history on update (correction 11). Acceptance: unit tests for each,
  including a device revoked after its ops were accepted, with clock skew.
- **S3 Verified backup and restore** (correction 10, D-S5). Acceptance:
  snapshot-reopen verification test; restore keeps the newest known server
  head; recovery after simulated server rollback.
- **S4 Sign-up, login, sign-out, tokens** (D-S1, D-S6, correction 9).
  Acceptance: token storage/expiry tests; sign-out keeps the encrypted vault;
  "remove vault from this computer" blocked while unsent changes or conflicts
  exist; no plaintext secrets in logs.
- **S5 Add and remove devices** — only after the founder approves the §3
  correction-6 flow. Acceptance: two-device approval flow test; recovery flow
  test; removed-device token rejected; old-account-bundle attack refused.
- **S6 Evil-relay tests through the real desktop path**: restart, freeze,
  split view, old account bundle (§11). Acceptance: all attacks refused,
  local vault unchanged, suite runs in CI.
- **S7 Manual sync together with the conflict screens** — the sync, device
  and conflict designs are approved (D-S8 update 2026-12-24) and are built in
  this step, where the feature works. Acceptance: manual sync end-to-end;
  conflict marker shows both versions; only an explicit choice resolves.
  Test vaults only until S7 passes.
- **S8 Automatic sync** (triggers, offline/retry/error UX). Gated on S6 green.
- **S9 Relay security review (ASVS L3) and the key-rotation-on-removal
  decision** (correction 8). No real user syncs before S9 is finished.
- Later (after desktop sync works): Android option B transport (Kotlin-side
  HTTP + FFI callbacks, all crypto/checking in Rust) and the core-ffi sync
  surface; then the extension.

## 13. Decisions — founder answers recorded 2026-12-24, and what is still open

Answered:
- **D-S1 approved.** Session token and device key in the OS keyring, device
  key also wrapped in the local store. No master password (see #135).
- **D-S2 changed.** A visible conflict state is required in the first release
  that syncs, including manual sync (§7).
- **D-S3 approved.** Manual sync first; automatic only in S8.
- **D-S4 deferred to the beta review**, with §8 corrected: withholding genuine
  signed changes can split or freeze devices without forgery; show last sync
  time and head codes for comparison.
- **D-S5 changed.** Verified local backup mandatory before first sync and
  before replacing any local vault; one-time local file (§9).
- **D-S6 rejected.** Keep 24 hours (SPEC §7.3, relay); renew only while
  unlocked with the login secret in memory only, otherwise at next unlock.
- **D-S7 approved.** Official or self-hosted server, no hardcoded domain.
- **D-S8 updated.** The sync, device and conflict designs are now approved;
  they are built in the step where the feature works (S4, S5, S7), not before.

Still open (founder to decide):
1. **Correction-6 new-device sign-in flow (§3)** — approve (a) and (b) as
   written, or change them. Needed before S5 is coded. Recommendation:
   approve as written; the relay can see only ciphertext, public keys and
   signatures in both flows.
2. **Key rotation on device removal** (correction 8, scheduled with S9).
   Recommendation: design it in S9 together with the relay security review;
   until then the UI says plainly that a removed device keeps what it had.
3. **Equivocation witness/cosigner** (D-S4) — deferred to the beta review as
   decided; no action now.

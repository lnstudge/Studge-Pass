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
Updated 2026-12-27 with the founder's corrections 2.1-2.10: a separate
login-params call before login/start (2.1); vault keys wrapped under the
Account Key per vault and key epoch (2.2); lockout counts every start (2.3);
clock-independent expiry (2.4); 10-digit approval code (2.5); the nonce rule
and the flow-(b) alert caveat (2.6); flow (b) renamed (2.7); the signed
revocation record required before device removal ships (2.8); the 25-digit
recovery confirmation code (2.9); and the plain-English summary below (2.10).
Updated 2026-12-28 with the founder's Part C pass (C1-C6): the summary above
is the founder's exact text (C1, verified word for word); §3.1 item 3 now
says where the unapproved new device gets account_identity_key (C3); the two
KT-log bundle-freshness claims now use the signed bundle version and state
what it does not protect against (C4); §13 no longer lists the approved 3.2
redesign as open and notes the SPEC §4.7 nonce wording change for S5 (C5);
THREAT_MODEL R-1201 now describes the approved 25-digit code and stays Not
mitigated (C2).

Related: issue #100 (Android sync options), SPEC §3.2, §7, §12.2,
D-0114 (folder layout), D-1311 (Android sync deferral), THREAT_MODEL
(relay-as-attacker rows, R-0106, R-0110).

## Plain-English summary — what signing in looks like

Signing in on a new computer when you still have an old one. You install Studge Pass on the new computer and enter your Account ID, your Secret Key and your master password. The new computer shows a code of ten digits. You type those digits on your old computer. Only do this for a computer you are signing in yourself, never because someone asked you to on the phone or in a message. The old computer checks the code itself and only then adds the new computer to your account. Until then the new computer cannot read your passwords. Three wrong entries cancel the request and you start again. After approval the new computer downloads your encrypted vault and shows a 'not yet verified' note until you compare a short fingerprint with your old computer. This helps you notice if a dishonest server gives you an old copy of your vault.

Signing in when no old computer is left. You need your Account ID, your Secret Key and your master password. The server cannot know whether you still have an old computer, so this way is always open. Anyone who has all three can use it too, so keep your Secret Key and your password in separate places. Your other computers show an alert that names the new device. A dishonest server could hide or delay that alert, so treat it as a warning, not a guarantee.

Recovering your account with guardians. This is for when you have lost your master password, your Secret Key or both, and you chose three guardians earlier. Your new device shows a code of 25 digits. You read it to each guardian yourself, in person or on a call where you know each other's voice. The guardian types it into their own app. Their app checks it and never shows them the right code. A typing mistake lets them try again. Two of your three guardians must approve. After the second approval a waiting time starts. It is 72 hours unless you chose another time between 24 hours and 30 days. During that time any of your existing devices can cancel the request. When it ends, you choose a new master password and get a new Secret Key and a new recovery kit.

What nobody can do for you. If you have no signed-in device, no Secret Key and no guardians, nobody can open your vault, and that includes us.

What the server sees. The server never sees your master password, your Secret Key, your vault keys or the contents of your vault. It does see your Account ID, the names and public keys of your devices, and the times and sizes of what is stored.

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
- Name device: local metadata + signed device record update.
- Remove device (correction 8): the KT log holds account keys, not devices, so
  the earlier "KT append on removal" claim is withdrawn. A removed device
  **keeps everything it already had**, and with a dishonest server it could
  also read later changes, because keys are not rotated on removal — said
  plainly in the UI. **(Removal control, required 2026-12-27 — planned in
  §12 S5/S9.)** Device removal must not ship without a **signed revocation
  record that names the last accepted ops of the removed device**: ops in
  that history are accepted; every other op from that device is refused
  whatever its date, and shown to the user. This one control fixes both
  R-0107 (backdated ops from a stolen device together with a dishonest relay)
  and the case of a device with a fast clock that is later removed. R-0107
  stays **high and open** until it is built; it is **REQUIRED before device
  removal ships and before real users**. The relay must not hide a revocation by serving an old
  account bundle (client verifies bundle freshness against the **signed
  bundle version** of §3.1 item 8 and signed heads — the KT log alone cannot
  prove freshness). What the signed version does not protect against: it
  detects a stale bundle only once the client has seen a newer version, so
  first-sync honesty still rests on the out-of-band head-code comparison,
  and a dishonest relay can still withhold data entirely. Key rotation on removal is proposed as a separate design
  (decision in §13, scheduled with S9).

### 3.1 New-device sign-in (correction 6 — approved WITH the changes below, 2026-12-24)

Status: the founder approved flows (a) and (b) **with the changes numbered
below**, not as previously written. S5 code waits until the founder has read
this updated section. Both flows need relay changes (pending-request storage,
limited pending sessions, bundle release rules, recovery commitment) and are
scheduled in S5.

**Login order, salt and KDF parameters (change 1, corrected 2026-12-27).**
The client needs `account_salt` and the KDF parameters *before* it can compute
the OPAQUE secret, and `LoginStartIn` already carries the OPAQUE
`credential_request` — so **one request cannot work**: the salt must arrive in
a **separate call before** `login/start`. S5 defines: `POST /v1/login/params`
takes `account_id` and returns `{account_salt, kdf_params}`; only then does the
client derive the OPAQUE secret and send `POST /v1/login/start` with the
credential request. (The earlier option "login/start returns the salt" is
removed — it cannot work.) **Unknown accounts get the same stable fake salt
AND the same KDF parameters as normal accounts** (fake salt derived from a
relay server secret over the account id, same shape and timing) so nobody can
test which accounts exist (D-0113). The client **refuses KDF parameters weaker
than the floor of SPEC §4.3** — a relay downgrading them is refused
client-side.

**Flow (a) — an existing device is available (approval flow).**

1. The new device's user enters Account ID, Secret Key and master password.
   The client fetches salt + KDF parameters (above), then runs OPAQUE login.
   The relay issues a **pending session** — strictly limited (change 6 below).
2. The new device generates a device keypair and creates an enrolment request
   `{account_id, request_id, device_id, device_pubkey, nonce, created_at,
   expiry, device_name}`. The request goes to the relay, which stores it and
   serves it to the account's other sessions. The relay never sees the
   approval code.
   **(Nonce — replaces SPEC §4.7, 2026-12-27.)** SPEC §4.7 says the
   *approving* device issues the nonce; the new flow replaces that rule: the
   **new device** generates the nonce inside its enrolment request, because
   the approving device has not seen the request yet. Freshness is enforced by
   the relay (single-use `request_id`, one open request per account) and by
   the approving device, which refuses a request whose nonce it has already
   seen.
3. **Approval code (changes 2 and 3).** The new device shows a code; the user
   **types** it on the existing device; the compare is constant-time; only
   then is the device certificate signed. **No auto-approve. The code is never
   sent to the relay.** The code is **keyed** — do not copy the recovery code
   of SPEC §10.7 (unkeyed, grindable; see §3.2): `code_key = HKDF(Secret Key,
   label "studge/v1/device-approve-code")` (own domain label in the SPEC §5
   label registry) and `code = truncate(HMAC(code_key, canonical_cbor(request
   || account_identity_key)))` computed over the canonical request: account_id,
   request_id, new device_id, device public key, nonce, created_at, expiry,
   device name and the account identity key. Because both devices hold the
   Secret Key and the relay does not, the code (i) **proves the new device
   holds the Secret Key** and (ii) cannot be ground out by the relay (it cannot
   compute the HMAC). **Where the not-yet-approved new device gets
   `account_identity_key`** (C3, 2026-12-28): from the relay — the KT log or
   the account record — and it is **unverified** at that point (item 6
   releases the account bundle only after approval). The code binds that key,
   so a relay that substitutes a wrong identity key makes the new device's
   code differ from the old device's own computation: the constant-time
   compare fails and the old device **refuses**. Fail-closed — the relay can
   at worst delay approval, never enrol a device under a wrong key. **At most 3 wrong entries, then the request is
   cancelled.** If an attacker has **both** the Secret Key and the
   relay, they can compute valid codes and enrol devices — Secret Key
   compromise is already game over for vault decryption, and this section says
   so plainly: the typed code adds no protection in that case. **Rendered as
   10 decimal digits** (founder decision 2026-12-27): the code is keyed with
   the Secret Key so the relay cannot compute or grind it, and the old device
   allows only 3 tries — 10 digits against 3 online tries is ample, and digits
   work for people in every language, unlike word lists. (The earlier
   6-word rendering is dropped.)
4. The existing device, on its next sync, pulls the pending request, verifies
   the typed code (constant time) against its own computation, shows the
   requesting device's name, and on approval signs the device certificate
   **with the account identity signing key** (change 5 — not the "Account
   Key") and uploads it.
5. **The KT log does not protect device keys (change 4).** The KT log holds
   account keys, not device keys; the earlier claim "substituting a device key
   is detected by the KT log" is withdrawn. **The typed code is the
   protection** against device-key substitution.
6. **Pending-session limits (change 6).** Before approval the pending session
   may only create, poll and cancel its own request — no account bundle, no
   ops, no heads, no KT writes, no device list. Today `GET /v1/account` hands
   the bundle to any session; **S5 must change that** — in flow (a) the bundle
   is released only after approval. Relay-enforced, and clients refuse anything
   unexpected.
7. **Wrapped vault key (change 12, corrected 2026-12-27).** No relay record
   carries the wrapped vault key today. S5 defines **one owner-wrapped record
   per vault and key epoch**: the vault key wrapped under the **Account Key
   with the vault id** (SPEC §4.9, `wrap_vault_key`) — not under a key derived
   from the Secret Key and master password. The record is released under the
   **same rules as the account bundle** (flow a: only after approval; flow b:
   only after the flow-(b) proof below). The new device unwraps it locally
   with the Account Key it just recovered; the relay never sees the vault
   key.
8. **First-sync honesty (change 13).** A brand-new device cannot detect an old
   copy served by a dishonest relay. It shows **"not yet verified"** until the
   head code has been compared with another device. The KT log cannot prove a
   device list is fresh; S5 proposes a **signed bundle version** (an
   identity-key-signed counter in the account bundle, checked on every pull) so
   stale bundles become detectable.

**Flow (b) — no other device is left (sign-in without an existing device).**
(Named plainly, 2026-12-27: this flow is not called a "recovery flow" —
guardian recovery already has that name.)

9. **(Change 7.)** Needs the Secret Key **and** the master password — not only
   the recovery kit. The kit alone is not enough; this text says so.
10. **(Change 8.)** The relay cannot know that no other device is left, so this
    path is **always available**. All other devices must show a clear alert on
    their next sync, naming the new device, with a quick way to remove it.
    **A dishonest relay can hide or delay that alert** (said plainly,
    2026-12-27): the alert is a warning to the user, not a security control.
11. **(Change 9.)** The recovery proof signs a **fresh relay challenge** plus
    account_id, new device_id, device public key and expiry, so it cannot be
    replayed. The recovery key derived from the Secret Key gets its own domain
    label (`studge/v1/recovery-proof`). The **recovery commitment** (public key
    derived from the Secret Key) is registered at sign-up for new accounts; for
    existing accounts S5 defines a one-time registration flow (authenticated
    with master password + Secret Key); it is **replaced when the Secret Key
    changes**, and the **identity key signs** the commitment record. Only then
    does the relay release the account bundle to the session.

**Both flows.**

12. **(Change 10, corrected 2026-12-27.)** Requests are **single use**, and
    only **one is open per account**. **Expiry never depends on two device
    clocks:** the relay enforces the **10-minute** expiry with its own clock,
    and the approving device adds a **local timer from the moment it received
    the request**; neither side compares the other device's `created_at`
    against its own clock. Decline, cancel, rate limits and the device limit
    apply. **Lockout counts every login start, not only completed logins**
    (corrected 2026-12-27): with OPAQUE a client already knows after
    `login/start` whether the password was right, so counting only completions
    would remove the guess limit entirely — an attacker would simply never
    finish. Instead: **devices already on the account have their own
    allowance, proven with their device key**; unknown sources get a **limit
    per account and IP**, plus a **slower overall limit per account that
    delays instead of locking** — a stranger who knows an Account ID can slow
    the owner down but not lock them out.
13. **(Change 11.)** The relay only checks the **structure** of
    `POST /v1/devices`. Clients must verify themselves: the certificate
    signature against the identity key, the nonce, the expiry, and (flow a) the
    typed code.
14. **Relay visibility (both flows).** The relay sees: Account ID, OPAQUE
    envelopes, salt/KDF parameters, the account bundle (ciphertext) after
    release, device public keys, certificates, session tokens (hashed), and
    commitments. It never sees: the master password, the Secret Key, vault
    keys, plaintext, or the approval code. A dishonest relay can withhold
    (visible denial), serve stale bundles (detected via the signed bundle
    version and head-code comparison), and swap device keys (defeated by the
    typed code, change 4).

### 3.2 Recovery confirmation code — R-1201 corrected (2026-12-24)

**The current code is not a mitigation.** SPEC §10.7 / D-1203 define the
recovery confirmation code as `decimal(BE_uint64(XOF("studge/v1/recovery-confirm"
|| canonical_cbor(request))[0..8]) mod 10^10)` — an **unkeyed** hash of a
request the relay can read, cut to 10 digits. The founder measured ≈257,000
tries/second on one core with our own `confirmation_code` function: the first
6 digits fall in under 3 seconds, and the full 10^10 space takes ≈11 hours on
an ordinary computer — well inside the 72-hour recovery window. A malicious
relay can therefore grind a forged request (or a swapped `request_pubkey`)
whose code collides with the one the owner reads out, and the guardian's client
would accept it. **R-1201 is corrected from "Mitigated" to "Not mitigated" in
the threat model.**

**Approved design (founder decision 2026-12-27; no code yet; REQUIRED before
real users).** The earlier keyed commit-then-reveal proposal is replaced, for
three reasons stated by the founder. (i) The code **cannot be keyed with the
Secret Key**: SPEC §10.9 presumes the old kit is lost, so the recovering device
often has no Secret Key at all. (ii) A commit step is **weaker than a long hash
of the request**: a guardian who hears the code and works with the relay can
craft a forged request whose commit matches, an honest guardian would then
approve it, and two shares are enough. (iii) A 10-minute expiry does not fit a
72-hour recovery with several guardians. The approved design:

1. `code = 25 decimal digits` taken from `BLAKE3-XOF(new label
   "studge/v1/recovery-confirm-v2" || canonical_cbor(request))`: read 16 bytes
   as an unsigned integer, mod 10^25, zero-padded, shown and typed as **5
   groups of 5**. No secret, no commit step.
2. The guardian's client computes the code from the request it received, as
   today. Forging needs about 10^25 tries — at a trillion tries per second
   that is roughly 300,000 years — and the design **stays safe even if the
   relay learns the code**.
3. Kept rules: typed by the guardian, constant-time compare, no auto-approve,
   never sent to the relay, one approval per guardian, the 72-hour window. A
   typing mistake lets the guardian try again and does not cancel the request.
   The expected code is **never shown on the guardian's screen**.
4. **SPEC §10.7 is corrected** (it calls 10 digits enough — the measurement
   above shows it is not). Tests to write with the implementation: known
   answer; a changed value in every field of the request; a forged request;
   24- and 26-digit codes refused; old 10-digit codes refused.
5. **R-1201 stays "Not mitigated"** until this is built; scheduled with the
   recovery work, **REQUIRED before real users**. No code now. This supersedes
   the code format of D-1203 (the no-auto-approve and out-of-band rules
   stay).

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
  bundle; the client verifies bundle freshness against the **signed bundle
  version** (§3.1 item 8) and signed heads — the KT log alone cannot prove
  freshness, and the signed version detects staleness only after the client
  has seen a newer version (first sync still relies on the out-of-band head
  code).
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
- **S5 Add and remove devices** — the §3.1 flow is approved with changes;
  code waits until the founder has read the updated §3. Acceptance: two-device
  approval flow test; flow-(b) sign-in test (no existing device); removed-device
  token rejected; the **signed revocation record** naming the removed device's
  last accepted ops (2026-12-27): ops in that history accepted, every other op
  from that device refused whatever its date and shown to the user — REQUIRED
  before device removal ships;
  old-account-bundle attack refused; **and the §3.1 attack list**: a relay
  that swaps the device key (defeated by the typed code, constant-time
  compare); a replayed request (nonce + expiry refused); an expired request
  (10-minute expiry); a wrong code (3 strikes, then the request is cancelled);
  a pending session that tries to read the account bundle, ops, heads, KT or
  the device list (refused relay-side and client-side); an unknown account
  getting a stable fake salt (no account-existence oracle); weaker-than-minimum
  KDF parameters refused client-side; a new device stuck at "not yet verified"
  until the head code is compared; a stale signed bundle version refused.
- **S6 Evil-relay tests through the real desktop path**: restart, freeze,
  split view, old account bundle (§11). Acceptance: all attacks refused,
  local vault unchanged, suite runs in CI.
- **S7 Manual sync together with the conflict screens** — the sync, device
  and conflict designs are approved (D-S8 update 2026-12-24) and are built in
  this step, where the feature works. Acceptance: manual sync end-to-end;
  conflict marker shows both versions; only an explicit choice resolves;
  **the rejected-op count and the conflict error are shown to the user**
  (required from the S2 review, 2026-12-27). Test vaults only until S7
  passes.
- **S8 Automatic sync** (triggers, offline/retry/error UX). Gated on S6 green.
- **S9 Relay security review (ASVS L3) and the key-rotation-on-removal
  decision** (correction 8), together with the **signed revocation record**
  (2026-12-27) if it is not already built in S5 — R-0107 stays high and open
  until it is built and is REQUIRED before real users. No real user syncs
  before S9 is finished.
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
1. **Correction-6 new-device sign-in flow (§3.1)** — **approved WITH the
   changes listed in §3.1** (2026-12-24). S5 code waits until the founder has
   read the updated section; the relay sees only ciphertext, public keys,
   signatures and commitments in both flows. The §3.2 recovery-code redesign
   (R-1201) is **approved** (2026-12-27, correction 2.9: 25-digit code;
   SPEC §10.7 replacement documented) and is scheduled with the recovery
   work — REQUIRED before real users, no code yet. Note for S5: the nonce
   wording in SPEC §4.7 changes when S5 is built (correction 2.6).
2. **Key rotation on device removal** (correction 8, scheduled with S9).
   Recommendation: design it in S9 together with the relay security review;
   until then the UI says plainly that a removed device keeps what it had.
3. **Equivocation witness/cosigner** (D-S4) — deferred to the beta review as
   decided; no action now.

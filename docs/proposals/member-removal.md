# Member removal: what must exist before it is turned on

Status: **proposal, document only, no code.** Member removal stays **OFF** on
every client until every REQUIRED item below is built and tested. Written
2026-12-29 as the follow-up of the #140 review (Part F2). All 7 decisions in
§8 are **accepted 2026-12-30, with corrections F1 to F3** (see §8 and the
corrected §5); the corrections are part of the plan of record.

## 1. Where things stand

- Op format **version 2** (`key_id` in every new op), local schema **v3**
  (every vault key kept by `(vault_id, key_id)`) and the replay-order fix are
  merged (#140 merged, #142 merged as `57c7512`). The public removal
  entries answer "not available yet".
- **R-0120 (high, open):** an op written by a removed member *after* the
  removal still verifies and opens today (probe
  `k6_probe_a_removed_members_post_removal_op_still_verifies_and_opens_today`).
- **R-0107 (high, open):** device revocation is time-based, so backdated ops
  from a removed device still verify.
- This document records the approved design decisions, the breakage points
  confirmed by reading the code, and the test list for turning removal on.

## 2. Write key after rotations (K4 resolution)

- **Not local schema v4.** A record on one computer does not reach the
  owner's second device; the rule must live in the signed op history.
- The **signed, encrypted payload of the rotation op** names:
  - the `key_id` it **introduces**, and
  - the list of **all** `key_id`s it **retires**.
- **Write key** = the key introduced by the rotation that has **every other
  rotation in its own history**.
- If **no such rotation exists** (concurrent rotations, neither having seen
  the other): **writing is refused** with a clear message, **reading still
  works** with every held key, and the owner's client can always make a
  **merge rotation** that retires all open keys.
- **Today this is impossible:** the removal code itself first asks for the
  write key (`share_remove_member_impl` calls `ring.write_key()`, which
  refuses with `ConcurrentRotations`), so the merge rotation can never be
  built. The write-key lookup must be removed from the removal path first.
- Note: SPEC 9.5 currently describes the stopgap rule ("a rotation names the
  key it retires; the write key is the held key no rotation names"). The
  design above replaces it; SPEC 9.5 must be updated when this is built.

## 3. Revocation record (K6 / R-0120)

- Removal stays **OFF** until a **signed revocation record** exists.
- It names the **last accepted ops of each device of the removed member**.
- **Anything else from those devices is refused whatever its date says**,
  and the user is told.
- Same mechanism as **R-0107**; planned together with **S5 and S9**.
- R-0120 stays **high and open** until this is built. It is **REQUIRED**
  before device removal ships and before real users.

## 4. Retired-key rule (extra rule)

- **Refuse an op that is sealed with a key which a rotation in its OWN
  history has already retired.** This stops exactly the K6 probe op (a
  post-removal op whose history contains the rotation).
- It does **not** replace the revocation record: a removed member can attach
  an op to an **older point** in the history, where no rotation in its own
  history retired the key.
- **Version-1 ops written after a rotation:** v1 ops are opened with the
  vault's first key. If a rotation in the op's own history retired the first
  key, the retired-key rule refuses the op with the clear missing-key error
  ("operation needs a vault key this client does not have" / "sealed with a
  retired key") — never as damaged data. Consequence: after the first
  rotation, clients still writing v1 ops must upgrade. Since removal stays
  off until all of this is built, no real vault has rotations yet.

## 5. New members get all keys (K5) — corrected 2026-12-30 (F1)

- "share add" must hand over **all** keys that the existing items need, not
  only the newest one. **A new member can therefore read the existing items
  and their old versions** — say this plainly in the invite UI when it is
  built.
- **Corrected design (replaces the earlier "wrapped under the Account Key"
  wording, which was wrong: the owner does not have the new member's Account
  Key, and the new member cannot open anything wrapped under the owner's):**
  - The owner's client seals every needed vault key to the new member's
    **OWN public key**, using the hybrid public-key sealing that
    `VkShareWrap` already uses (X-Wing hybrid seal, `core/src/share/rotate.rs`).
  - That public key must be **the one whose fingerprint was verified in the
    invite**. If it was not verified, or it has changed, **nothing is sent**.
  - The sealed data is **bound to the vault id, the `key_id` and the member
    it is for** (as AAD / bound fields, like `VkShareWrap`'s
    `member_account_id` and `member_key_fingerprint`), so it cannot be moved
    to another vault or person.
  - The new member's client opens it, **recomputes the `key_id` from the key
    and refuses a mismatch** (the K2 check), and only then stores the key
    wrapped under the **member's own Account Key**.
- Keys never leave the owner's client in plaintext; the membership change is
  signed in the membership op. If this needs more design, it stays a proposal
  and is not built in the removal PR.

## 6. Confirmed breakage after the first rotation

Each item below was confirmed by reading the code on main `d3964c5`.

1. **CLI `load_vault_view` and desktop `load_membership_view` opened every
   membership op with the current key only.** Older membership ops name the
   old key, so after a rotation they are refused.
   **Status: FIXED in draft PR #142** — `replay_membership_ops` opens each
   op with the key it names (`keys.key_for`). Writers still use the
   write-key stopgap.
2. **Desktop unlock asks for the write key**
   (`desktop/src-tauri/src/api.rs:359`, comment "K2 stopgap until K4"; the
   error is mapped to `ApiError::Internal`). Two open rotations block
   **unlocking and even reading**.
   **Fix:** unlock must not require a write key; the session keeps the whole
   ring; the write key is resolved lazily per write with the clear
   concurrent-rotations message.
3. **CLI "emergency grant" (`cli/src/commands/emergency.rs:52-56`) and the
   extension `hibp_cache_ctx` / `emergency_grant_inner`
   (`core-wasm/src/lib.rs:1784`) load the keyring with an empty history**
   (`Dag::new`), so they do not know which keys are retired. An emergency
   grant also carries only **one** key, but old items need the old keys.
   **Fix:** load the real DAG before building the ring; the grant must carry
   every key (wrapped), not one.
4. **Two membership changes made at the same time on two owner devices use
   the same epoch number**, and the second is refused as a rollback
   (`core/src/share/state.rs`, `apply_membership`: same epoch + different
   members → `MembershipRollback`).
   **Fix (accepted 2026-12-30, correction F2 — must fail safe):** concurrent
   same-epoch membership changes are kept as competing versions and shown to
   the user (like item conflicts), not silently refused. **Until the owner
   has chosen: a person removed in EITHER version counts as removed, nobody
   is added again silently, and no new key or share goes to anyone the two
   versions disagree about.** Only the owner can resolve it, with a signed op
   that names both versions.
5. **One op that names an unknown key makes the whole vault unreadable**
   (`core/src/oplog/materialise.rs:194` propagates the key error; desktop
   `open_vault` maps it to `ApiError::Internal`).
   **Fix (accepted 2026-12-30, correction F3):** per-item degradation — items
   whose ops cannot be opened are listed as unavailable with a clear reason
   and a count; every other item stays readable (same pattern as rejected
   ops, S2-C.2). The user sees "N items could not be opened because a key is
   missing", never a dead vault. **The app never shows an older version of
   that item as if it were the current one: the item is marked as not
   readable on this device and cannot be edited, overwritten or deleted until
   the key arrives. Other items work normally.**

## 7. Test list for turning removal on

Through the **real CLI and desktop commands**, not only core functions:

1. Add items, add a member, remove the member, close, reopen, read every old
   item, edit an old item, add a new item, reopen again.
2. Remove two members one after the other.
3. Two rotations at the same time (concurrent) → merge-rotation flow; reading
   works throughout, writing refuses with the clear message until the merge.
4. A fault at each write leaves the vault completely old or completely new.
5. The removed member's keys must not open anything written after the
   removal.
6. A synced second device of the owner ends with the same items.
7. Ops written by a removed member after the removal are refused (revocation
   record), whatever their date says, and shown to the user.
8. An op sealed with a key a rotation in its own history retired is refused
   (retired-key rule).
9. A v1 op written after a rotation gets the clear error, not damaged data.
10. A new member receives **all** keys the existing items need (not only the
    newest) and reads every old item **and its old versions**. The keys are
    sealed to the member's **own verified public key** (F1): nothing is sent
    when the invite fingerprint was not verified or has changed; the sealed
    data is bound to vault id, `key_id` and member; the member's client
    recomputes each `key_id` and refuses a mismatch before storing the key
    under its own Account Key. A wrap moved to another vault or member is
    refused.
11. An op naming an unknown key leaves the vault readable; the affected items
    are marked unavailable with a count (F3). The app never shows an older
    version of such an item as if it were current; the item cannot be edited,
    overwritten or deleted until the key arrives; other items work normally.
12. CLI and desktop agree on the membership view after a rotation (replay
    order, PR #142 test).
13. Two concurrent same-epoch membership changes fail safe (F2): a person
    removed in either version counts as removed, nobody is re-added silently,
    no new key or share goes to anyone the versions disagree about, and only
    the owner's signed op naming both versions resolves the conflict.

## 8. Decisions for the founder (plain English)

**All 7 decisions below are ACCEPTED 2026-12-30, with corrections F1 to F3**
(founder's words). The corrected text of decisions 4 and 5 and of §5 is part
of the plan of record.

1. **Rotation payload content.** The rotation op should name the key it
   introduces *and* every key it retires, instead of the current SPEC 9.5
   wording ("names the key it retires").
   **Accepted 2026-12-30** — update SPEC 9.5 when this is built.
2. **Write-key rule.** The write key is the key of the rotation that has all
   other rotations in its own history; if there is none, the vault is
   read-only until the owner makes a merge rotation.
   **Accepted 2026-12-30.**
3. **Old-format (v1) ops after a rotation.** They are refused with a clear
   "upgrade your client" error, because the retired-key rule applies to them
   too.
   **Accepted 2026-12-30** — exempting v1 ops would reopen the exact hole
   the rule closes.
4. **Concurrent membership changes.** Two owner devices changing membership
   at the same time currently make the second change fail; they should
   instead appear as competing versions the user chooses between.
   **Accepted 2026-12-30, with correction F2 — must fail safe:** until the
   owner has chosen, a person removed in EITHER version counts as removed,
   nobody is added again silently, and no new key or share goes to anyone the
   two versions disagree about. Only the owner can resolve it, with a signed
   op that names both versions.
5. **Unknown key in one op.** One op naming a missing key currently makes
   the whole vault unreadable; it should only mark the affected items as
   unavailable while everything else stays readable.
   **Accepted 2026-12-30, with correction F3:** the app never shows an older
   version of that item as if it were the current one; the item is marked as
   not readable on this device and cannot be edited, overwritten or deleted
   until the key arrives; other items work normally.
6. **Revocation record.** Removal stays off until the signed revocation
   record (R-0107/R-0120 mechanism) exists; it is required before device
   removal ships and before real users.
   **Accepted 2026-12-30** — schedule it with S5/S9.
7. **Emergency grant.** It should carry every vault key (wrapped), not one,
   and load the real history before choosing keys.
   **Accepted 2026-12-30.**

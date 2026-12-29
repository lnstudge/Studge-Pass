# Member removal: what must exist before it is turned on

Status: **proposal, document only, no code.** Member removal stays **OFF** on
every client until every REQUIRED item below is built and tested. Written
2026-12-29 as the follow-up of the #140 review (Part F2).

## 1. Where things stand

- Op format **version 2** (`key_id` in every new op), local schema **v3**
  (every vault key kept by `(vault_id, key_id)`) and the replay-order fix are
  merged or in draft PRs (#140 merged, #142 draft). The public removal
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

## 5. New members get all keys (K5)

- "share add" must hand over **all** keys that the existing items need, not
  only the newest one.
- Design: **one owner-wrapped record per vault key** (per vault id and
  `key_id`), wrapped under the **Account Key**, released under the same rules
  as the bundle. The new member's client unwraps each record and **verifies
  each `key_id`** (the K2 check) before storing it.
- Protection: keys never leave the owner's client in plaintext; each wrap
  binds the vault id and `key_id` as AAD; the membership change is signed in
  the membership op.
- Old items sealed with retired keys stay readable because the member holds
  those keys too. If this needs more design, it stays a proposal and is not
  built in the removal PR.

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
   **Fix needs design:** concurrent same-epoch membership changes must be
   kept as competing versions and shown to the user (like item conflicts),
   not silently refused. Open decision (see §8).
5. **One op that names an unknown key makes the whole vault unreadable**
   (`core/src/oplog/materialise.rs:194` propagates the key error; desktop
   `open_vault` maps it to `ApiError::Internal`).
   **Fix:** per-item degradation — items whose ops cannot be opened are
   listed as unavailable with a clear reason and a count; every other item
   stays readable (same pattern as rejected ops, S2-C.2). The user sees
   "N items could not be opened because a key is missing", never a dead
   vault.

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
10. A new member receives all keys and reads every old item.
11. An op naming an unknown key leaves the vault readable; the affected items
    are marked unavailable with a count.
12. CLI and desktop agree on the membership view after a rotation (replay
    order, PR #142 test).

## 8. Decisions for the founder (plain English)

1. **Rotation payload content.** The rotation op should name the key it
   introduces *and* every key it retires, instead of the current SPEC 9.5
   wording ("names the key it retires").
   **Recommendation: yes** — update SPEC 9.5 when this is built.
2. **Write-key rule.** The write key is the key of the rotation that has all
   other rotations in its own history; if there is none, the vault is
   read-only until the owner makes a merge rotation.
   **Recommendation: yes.**
3. **Old-format (v1) ops after a rotation.** They are refused with a clear
   "upgrade your client" error, because the retired-key rule applies to them
   too.
   **Recommendation: yes** — exempting v1 ops would reopen the exact hole
   the rule closes.
4. **Concurrent membership changes.** Two owner devices changing membership
   at the same time currently make the second change fail; they should
   instead appear as competing versions the user chooses between.
   **Recommendation: yes** — needs a small design before building.
5. **Unknown key in one op.** One op naming a missing key currently makes
   the whole vault unreadable; it should only mark the affected items as
   unavailable while everything else stays readable.
   **Recommendation: yes.**
6. **Revocation record.** Removal stays off until the signed revocation
   record (R-0107/R-0120 mechanism) exists; it is required before device
   removal ships and before real users.
   **Recommendation: yes** — schedule it with S5/S9.
7. **Emergency grant.** It should carry every vault key (wrapped), not one,
   and load the real history before choosing keys.
   **Recommendation: yes.**

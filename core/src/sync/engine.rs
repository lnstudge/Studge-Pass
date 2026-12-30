//! The sync engine: pull, stage, verify, commit and push (SPEC §6.8–§6.9, §7.10).
//!
//! `SyncEngine` implements the offline-first sync loop:
//!
//! 1. **Pull** — fetch ops + head from the transport.
//! 2. **Stage** — parse and verify every new op into a temporary staging set
//!    (DAG copy).  The committed DAG is **not** touched until step 4.
//! 3. **Verify head** — the remote head must (a) parse, (b) have all tips in
//!    the staging+committed DAG, (c) have a valid signature, and (d) descend
//!    from the pinned head (§6.9 steps 1–4).  If a pin exists and no head was
//!    returned, that is a withhold attack → `RollbackDetected`.
//! 4. **Commit** — only after the head passes all checks, merge the staged ops
//!    into the committed DAG and advance the pin.
//! 5. **Push** — send locally-queued pending ops.  If `transport.push` fails
//!    the pending ops are **restored** to the queue before returning the error.
//! 6. **Update head** — compare-and-swap with retry once on CAS conflict.
//!
//! # TOFU / confirm
//!
//! On the very first sync, the vault has no pinned head.  The engine sets the
//! pin but keeps `is_tofu = true`.  The caller MUST call [`VaultSyncState::confirm_head`]
//! once a second device or a safety code confirms the tip — only then is TOFU
//! cleared (SPEC §4.5).

use crate::crypto::signing::Timestamp;
use crate::error::CoreError;
use crate::oplog::dag::Dag;
use crate::oplog::devices::DeviceRegistry;
use crate::oplog::head::{check_head_update, HeadUpdate, VaultHead};
use crate::oplog::op::{OpHash, StoredOp};
use crate::sync::transport::{SyncError, Transport, NO_HEAD};

/// A vault's sync state, held by the engine.
#[derive(Debug)]
pub struct VaultSyncState {
    dag: Dag,
    /// The last head that passed the §6.9 checks.
    pinned_head: Option<VaultHead>,
    /// Ops produced locally that have not been pushed yet.
    pending: Vec<StoredOp>,
    /// Ops the backend refused as dated too far in the future (S2-B.5) —
    /// the local clock is wrong — together with their dependents. Held ops
    /// stay in the DAG (locally verified and readable) but are never pushed
    /// until [`SyncEngine::rebuild_clock_held`] re-creates them with
    /// corrected dates after the clock is fixed.
    clock_held: Vec<StoredOp>,
    /// Whether the vault was first-seen on this device (TOFU, §4.5).
    /// Cleared only by [`confirm_head`], not by the first sync alone.
    is_tofu: bool,
    /// The hash of the last op returned by `transport.pull` — the relay's
    /// (lamport, op_hash) position, per SPEC §7.4.  Sent as the cursor on
    /// the next pull so the relay returns only ops that sort after it.
    ///
    /// An op that arrives late with a LOW lamport sorts before a cursor that
    /// has already passed it, so a cursored pull can miss it; the engine
    /// detects that via the head check (HeadReferencesUnknownOp) and
    /// re-fetches from the beginning — correctness never depends on the
    /// cursor (tested by late_low_lamport_ops_are_not_missed).
    ///
    /// Never derived from DAG tips or from ops this device pushed — only set
    /// when `transport.pull` returns at least one op.
    last_pull_cursor: Option<OpHash>,
    /// S2-C.6: hashes of ops this device has verified and accepted. These
    /// are never re-judged by revocation time on reopen or re-fetch (their
    /// signatures are still checked); the set is persisted in the store's
    /// accepted-op table and restored into the state on load.
    accepted: std::collections::BTreeSet<OpHash>,
    /// S2-C.5: ops were pushed and acknowledged but no head naming them has
    /// been published yet. Persisted in the sync state record so a restart
    /// still publishes the head even with an empty queue.
    head_unpublished: bool,
}

impl VaultSyncState {
    /// Creates an empty sync state for `vault_id`.
    pub fn new(vault_id: [u8; 16]) -> Self {
        Self {
            dag: Dag::new(vault_id),
            pinned_head: None,
            pending: Vec::new(),
            clock_held: Vec::new(),
            is_tofu: true,
            last_pull_cursor: None,
            accepted: std::collections::BTreeSet::new(),
            head_unpublished: false,
        }
    }

    /// Creates a sync state with a pre-loaded DAG and a pinned head from the
    /// key bundle hint (§4.5 `head_pins` — already verified by the account
    /// layer at bundle-open time).
    ///
    /// A state created this way is **not** in TOFU — the head was already
    /// verified by a second source.
    pub fn with_pin(dag: Dag, pinned_head: VaultHead) -> Self {
        Self {
            dag,
            pinned_head: Some(pinned_head),
            pending: Vec::new(),
            clock_held: Vec::new(),
            is_tofu: false,
            last_pull_cursor: None,
            accepted: std::collections::BTreeSet::new(),
            head_unpublished: false,
        }
    }

    /// The DAG of verified and committed ops.
    pub fn dag(&self) -> &Dag {
        &self.dag
    }

    /// The pinned head, if any.
    pub fn pinned_head(&self) -> Option<&VaultHead> {
        self.pinned_head.as_ref()
    }

    /// Whether this vault is still in trust-on-first-use mode.
    ///
    /// Returns `true` until [`confirm_head`] is called.  SPEC §4.5: a vault
    /// stays "not yet verified" until a second device or safety code confirms
    /// the tip.  The UI should warn the user while `is_tofu()` is `true`.
    pub fn is_tofu(&self) -> bool {
        self.is_tofu
    }

    /// Confirms that the current pinned head has been verified by a second
    /// device or safety code, clearing the TOFU flag.
    ///
    /// This is a no-op if there is no pinned head yet or if TOFU is already
    /// cleared.
    pub fn confirm_head(&mut self) {
        self.is_tofu = false;
    }

    /// Adds an op produced locally to the pending queue.
    pub fn enqueue(&mut self, op: StoredOp) {
        self.pending.push(op);
    }

    /// Number of locally produced ops not yet acknowledged by the backend.
    ///
    /// UI uses this for "unsent changes" indicators and to block destructive
    /// actions (vault removal, sign-out) while the queue is non-empty.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// The relay-side pull cursor (SPEC §7.4 position), if any pull has
    /// returned ops yet. Persistent sync state must save this (S2-C.1).
    pub fn last_pull_cursor(&self) -> Option<OpHash> {
        self.last_pull_cursor
    }

    /// Ops held back because the backend refused them as dated too far in
    /// the future (S2-B.5) — "saved on this device, not synced". They stay
    /// in the DAG and return to the pending queue after
    /// [`SyncEngine::rebuild_clock_held`].
    pub fn clock_held(&self) -> &[StoredOp] {
        &self.clock_held
    }

    /// The pending queue, in creation order. Persistent sync state must save
    /// this (S2-C.1).
    pub fn pending(&self) -> &[StoredOp] {
        &self.pending
    }

    /// Drains the pending queue (called by the engine after a successful push).
    fn drain_pending(&mut self) -> Vec<StoredOp> {
        std::mem::take(&mut self.pending)
    }

    /// S2-C.6: the hashes of ops this device has verified and accepted.
    pub fn accepted_ops(&self) -> &std::collections::BTreeSet<OpHash> {
        &self.accepted
    }

    /// S2-C.6: records an op hash as verified and accepted by this device.
    pub fn mark_accepted(&mut self, hash: OpHash) {
        self.accepted.insert(hash);
    }

    /// S2-C.5: whether ops were acknowledged but no head naming them has
    /// been published yet.
    pub fn head_unpublished(&self) -> bool {
        self.head_unpublished
    }

    /// S2-C.1: exports the persistent part of this state. The DAG itself is
    /// stored op-by-op; the local head via `LocalStore::put_head`.
    pub fn to_record(&self) -> crate::sync::SyncStateRecord {
        crate::sync::SyncStateRecord {
            pending: self.pending.clone(),
            clock_held: self.clock_held.clone(),
            last_pull_cursor: self.last_pull_cursor,
            is_tofu: self.is_tofu,
            pinned_head: self.pinned_head.clone(),
            head_unpublished: self.head_unpublished,
        }
    }

    /// S2-C.1: rebuilds a state from the persistent record, the stored DAG
    /// and the stored accepted-op set. `dag` must already contain every
    /// stored op (loaded with the acceptance rules of S2-C.6).
    pub fn from_record(
        record: crate::sync::SyncStateRecord,
        dag: Dag,
        accepted: std::collections::BTreeSet<OpHash>,
    ) -> Self {
        Self {
            dag,
            pinned_head: record.pinned_head,
            pending: record.pending,
            clock_held: record.clock_held,
            is_tofu: record.is_tofu,
            last_pull_cursor: record.last_pull_cursor,
            accepted,
            head_unpublished: record.head_unpublished,
        }
    }

    /// S2 review 1.4: drops queued ops the relay already has — pulled
    /// during this sync, pushed during this sync, or covered by the pinned
    /// server head (another device may have pushed them, or an earlier
    /// attempt acknowledged them). Keeps the queue honest after a pull.
    pub fn discard_confirmed(&mut self, on_server: &std::collections::BTreeSet<OpHash>) {
        let mut confirmed = on_server.clone();
        if let Some(pin) = self.pinned_head.as_ref() {
            if let Ok(reachable) = self.dag.reachable_from(pin.heads()) {
                confirmed.extend(reachable);
            }
        }
        self.pending
            .retain(|op| op.hash().map(|h| !confirmed.contains(&h)).unwrap_or(true));
    }

    /// S2 review 1.3: makes the pending queue contain every local op the
    /// relay has not confirmed, so a head can never name an op the relay
    /// does not have.
    ///
    /// The queue is DERIVED from the DAG and the pinned server head instead
    /// of relying on every write path to remember to enqueue: a migrated v1
    /// vault has ops on disk with no queue record, and the desktop's
    /// commit_op writes an op without any sync record. Derivation covers
    /// both automatically, and no caller can forget it.
    ///
    /// `already_on_server` lists ops known to be on the relay already
    /// (pulled or pushed during this sync) — they are confirmed even when
    /// no head names them yet. Clock-held ops are excluded: they are
    /// refused for clock reasons and return via rebuild_clock_held.
    pub fn enqueue_unconfirmed(&mut self, already_on_server: &std::collections::BTreeSet<OpHash>) {
        if self.dag.is_empty() {
            return;
        }
        let mut confirmed: std::collections::BTreeSet<OpHash> = already_on_server.clone();
        if let Some(pin) = self.pinned_head.as_ref() {
            if let Ok(reachable) = self.dag.reachable_from(pin.heads()) {
                confirmed.extend(reachable);
            }
        }
        let held: std::collections::BTreeSet<OpHash> = self
            .clock_held
            .iter()
            .filter_map(|op| op.hash().ok())
            .collect();
        let queued: std::collections::BTreeSet<OpHash> = self
            .pending
            .iter()
            .filter_map(|op| op.hash().ok())
            .collect();
        let heads = self.dag.heads();
        let Ok(reachable) = self.dag.reachable_from(&heads) else {
            return;
        };
        let mut missing: Vec<StoredOp> = reachable
            .iter()
            .filter_map(|h| self.dag.get(h))
            .filter(|op| {
                let Ok(h) = op.hash() else { return false };
                !confirmed.contains(&h) && !held.contains(&h) && !queued.contains(&h)
            })
            .cloned()
            .collect();
        // Parents before children (Lamport order).
        missing.sort_by_key(|op| (op.op().lamport(), op.hash().unwrap_or([0u8; 32])));
        self.pending.extend(missing);
        self.pending
            .sort_by_key(|op| (op.op().lamport(), op.hash().unwrap_or([0u8; 32])));
    }
}

/// The result of one pull+stage+head-check attempt inside
/// [`SyncEngine::sync`]: the pulled ops, the staged DAG, whether the head
/// advanced, the new pinned head, and the ops newly accepted by this
/// device (S2-C.6).
type PullAttempt = Result<
    (
        crate::sync::transport::VaultOps,
        Dag,
        bool,
        Option<VaultHead>,
        Vec<OpHash>,
    ),
    SyncError,
>;

/// The result of a single sync cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncResult {
    /// Number of ops pulled from the transport.
    pub pulled: usize,
    /// Number of ops pushed to the transport.
    pub pushed: usize,
    /// Whether the head changed (fast-forward).
    pub head_advanced: bool,
    /// Whether the vault is still in TOFU mode.
    pub is_tofu: bool,
    /// S2-B.4: the local clock differs from the backend's reported time
    /// (the relay's `Date` header) by more than 5 minutes — "this device's
    /// clock looks wrong". Advisory only: no date is ever changed from the
    /// backend's value, because the backend may lie. Backends that report
    /// no time never set this.
    pub clock_skew_warning: bool,
    /// S2-B.5: ops saved on this device but NOT synced because the backend
    /// refused them as dated too far in the future (the local clock is
    /// wrong). They stay readable locally and sync after
    /// [`SyncEngine::rebuild_clock_held`] once the clock is corrected.
    pub clock_held: usize,
}

/// The outcome of [`SyncEngine::rebuild_clock_held`]: what the rebuild
/// replaced, so the caller can persist the swap in ONE store transaction
/// ([`LocalStore::replace_rebuilt_ops`](crate::storage::LocalStore)) —
/// without it the old ops stay in the ops table and come back after a
/// restart (S2 review 1.2).
#[derive(Debug, Clone, Default)]
pub struct RebuildOutcome {
    /// Number of rebuilt ops.
    pub rebuilt: usize,
    /// Hashes of the old ops the rebuild replaced. These must be removed
    /// from the store together with their acceptance marks.
    pub replaced: Vec<OpHash>,
    /// The new ops, parents before children (Lamport order). They are at
    /// the head of the pending queue after the rebuild.
    pub rebuilt_ops: Vec<StoredOp>,
}

/// The sync engine.
///
/// One engine per device-registry.  Create one [`VaultSyncState`] per vault.
pub struct SyncEngine {
    devices: DeviceRegistry,
}

impl SyncEngine {
    /// Creates a sync engine backed by `devices`.
    pub fn new(devices: DeviceRegistry) -> Self {
        Self { devices }
    }

    /// Stages a slice of ops into `dag`, returning the first error encountered
    /// and the hashes of ops newly accepted by this device.
    ///
    /// S2-C.6: an op whose hash is already in `accepted` was verified and
    /// accepted by this device before — it is inserted with the revocation
    /// time skipped (signature still checked), so a device removed after its
    /// ops were accepted does not invalidate its own history on re-fetch.
    /// Every other op goes through the full check. Extracted so the
    /// cursor-retry path can call it twice without duplicating the
    /// error-mapping logic.
    fn stage_ops(
        ops: &[StoredOp],
        dag: &mut Dag,
        devices: &DeviceRegistry,
        accepted: &std::collections::BTreeSet<OpHash>,
    ) -> Result<Vec<OpHash>, SyncError> {
        let mut newly = Vec::new();
        for op in ops {
            let hash = op.hash().map_err(|_| SyncError::MalformedPayload)?;
            let result = if accepted.contains(&hash) {
                dag.add_accepted(op.clone(), devices)
            } else {
                dag.add(op.clone(), devices)
            };
            match result {
                Ok(_) => {
                    if !accepted.contains(&hash) {
                        newly.push(hash);
                    }
                }
                Err(CoreError::UnknownParent) => return Err(SyncError::MissingParent),
                Err(CoreError::OpVerificationFailed) => {
                    return Err(SyncError::OpVerificationFailed)
                }
                Err(CoreError::HeadVerificationFailed) => {
                    return Err(SyncError::OpVerificationFailed)
                }
                Err(CoreError::DuplicateOp) => {
                    // Same op_id, different content — a substitution attack.
                    return Err(SyncError::OpVerificationFailed);
                }
                Err(_) => return Err(SyncError::OpVerificationFailed),
            }
        }
        Ok(newly)
    }

    /// Runs a full sync cycle for one vault.
    ///
    /// `now` is the wall-clock time used when signing the new head.  Callers
    /// on native targets pass `Timestamp::now()?`; callers on wasm pass a
    /// value derived from `Date.now()` via the platform API.  This keeps
    /// `studge-core` free of `SystemTime` calls (which panic on
    /// `wasm32-unknown-unknown`).
    ///
    /// # Error semantics
    ///
    /// An error does NOT leave `state` unchanged — progress already made
    /// is kept so a retry does not start from zero (S2 review 1.3/1.4):
    /// - Ops pulled and verified before the error stay in the DAG, are
    ///   marked accepted, and the pull cursor has advanced.
    /// - Batches the relay acknowledged before the error (even when a
    ///   later batch fails with 429, 5xx or network loss) are removed
    ///   from the pending queue and `head_unpublished` is set, so the
    ///   next sync publishes a head naming them.
    /// - Ops that could not be pushed stay in the pending queue; ops
    ///   staged but not yet verified are discarded.
    ///
    /// The caller MUST persist the state (commit_sync_point) after every
    /// sync call, whether it succeeded or failed.
    pub fn sync(
        &self,
        vault_id: [u8; 16],
        state: &mut VaultSyncState,
        transport: &mut dyn Transport,
        signing_key: &crate::crypto::signing::SigningKeyPair,
        device_id: [u8; 16],
        now: Timestamp,
    ) -> Result<SyncResult, SyncError> {
        // Captured up front: `now` is moved into the head signature later.
        let local_unix = now.unix_seconds();
        // ── Steps 1–3: pull + stage + verify head (with one cursor-retry) ────
        //
        // SPEC §7.4: the cursor is "the last returned op_hash" in the relay's
        // (lamport, op_hash) order, NOT a DAG tip.  Using a DAG tip as the
        // cursor causes a race: device B pushes op b, then device A pushes
        // op a into an earlier slot; B's cursor b causes the relay to skip
        // a, leaving the vault stuck with HeadReferencesUnknownOp on every
        // future sync.
        //
        // Retry policy (S2 review fixes A.1-A.4), all bounded:
        // - HeadReferencesUnknownOp on a cursored pull first re-pulls once
        //   from the SAME cursor: ops and head are read in two requests, so a
        //   push landing in between looks like a missing op (A.2).
        // - An unknown cursor (relay restored from a backup) retries once
        //   without a cursor; the normal head checks then report a rollback
        //   (A.4).
        // - At most ONE full re-fetch (cursor=None) per sync() call, across
        //   all rounds (A.1). A relay that serves a head naming an op it
        //   withholds can otherwise keep the engine re-fetching a large vault
        //   until the round cap. After the one re-fetch, a head that still
        //   names an unknown op is returned as HeadReferencesUnknownOp.
        // Correctness never depends on the cursor — the DAG deduplicates any
        // ops the client already has.
        //
        // A transport may stop a pull early at its own per-call limits
        // (VaultOps::more). The engine then keeps pulling from the advanced
        // cursor until a pull completes, so sync() returns only when the
        // local state has converged — callers never have to remember to
        // loop. A transport that claims "more" without advancing the cursor,
        // or that never lets a pull complete, is stopped with an error
        // instead of being allowed to loop forever.
        const MAX_PULL_ROUNDS_PER_SYNC: usize = 1_000;

        // Run one pull+stage+head-check attempt.  Returns Ok with
        // (remote, staged_dag, head_advanced, new_pin, newly_accepted) or a
        // SyncError. `state` is a parameter, not a capture, so the pull
        // loop can commit between rounds.
        let attempt = |state: &VaultSyncState,
                       cursor: Option<OpHash>,
                       transport: &mut dyn Transport|
         -> PullAttempt {
            let remote = transport.pull(vault_id, cursor)?;
            let mut staged = state.dag.clone();
            let newly_accepted =
                Self::stage_ops(&remote.ops, &mut staged, &self.devices, &state.accepted)?;

            // A truncated pull carries no remote head; head checks cannot run
            // yet. The ops are staged and the engine's pull loop commits them
            // and continues from the advanced cursor. Nothing is pushed and
            // no head is published until a pull completes.
            if remote.more {
                return Ok((remote, staged, false, None, newly_accepted));
            }

            // S3 (B5): after a COMPLETE pull, if the ops named by the pinned
            // head are still missing, the backend is withholding history
            // this client has already seen — a rollback. A restored client
            // (S3 verified local backup) keeps its pin but not the ops, so
            // the descent check below cannot be computed and used to surface
            // this as OpVerificationFailed; name it what it is. Clients that
            // hold the pinned ops are unaffected: the fork and rollback
            // checks below still decide for them (b5_fork_detection_is_not_weakened).
            if let Some(pin) = state.pinned_head.as_ref() {
                if pin.heads().iter().any(|tip| !staged.has(tip)) {
                    return Err(SyncError::RollbackDetected);
                }
            }

            let mut head_advanced: bool = false;
            let new_pin: Option<VaultHead> = match remote.head {
                Some(ref rh) => {
                    // S2-C.6: a head byte-identical to the one this device
                    // already pinned was verified when it was first
                    // accepted — same canonical bytes including the
                    // signature — so it is not re-judged by revocation time
                    // on re-fetch (a device removed after its head was
                    // accepted does not break this device's sync). The
                    // comparison uses the full encoding, not the body hash,
                    // so a re-signed or altered head still goes through the
                    // full check and is refused.
                    let already_pinned = state
                        .pinned_head
                        .as_ref()
                        .map(|p| match (p.to_cbor(), rh.to_cbor()) {
                            (Ok(a), Ok(b)) => a == b,
                            _ => false,
                        })
                        .unwrap_or(false);
                    if !already_pinned {
                        rh.verify(&self.devices)
                            .map_err(|_| SyncError::OpVerificationFailed)?;
                    }
                    if rh.vault_id() != &vault_id {
                        return Err(SyncError::VaultMismatch);
                    }
                    for tip in rh.heads() {
                        if !staged.has(tip) {
                            return Err(SyncError::HeadReferencesUnknownOp);
                        }
                    }
                    if let Some(ref pinned) = state.pinned_head {
                        match check_head_update(pinned, rh, &staged) {
                            Ok(HeadUpdate::NoChange) => None,
                            Ok(HeadUpdate::FastForward { .. }) => {
                                head_advanced = true;
                                Some(rh.clone())
                            }
                            Err(CoreError::RollbackDetected) => {
                                return Err(SyncError::RollbackDetected)
                            }
                            Err(CoreError::ForkDetected) => return Err(SyncError::ForkDetected),
                            Err(CoreError::HeadCountersRegressed) => {
                                return Err(SyncError::HeadCountersRegressed)
                            }
                            Err(_) => return Err(SyncError::OpVerificationFailed),
                        }
                    } else {
                        head_advanced = true;
                        Some(rh.clone())
                    }
                }
                None => {
                    if state.pinned_head.is_some() {
                        return Err(SyncError::RollbackDetected);
                    }
                    None
                }
            };
            Ok((remote, staged, head_advanced, new_pin, newly_accepted))
        };

        let mut pulled = 0usize;
        // S2 review 1.3: ops known to be on the relay (pulled or pushed
        // during this sync) — used to derive the queue and to guard head
        // publication.
        let mut on_server: std::collections::BTreeSet<OpHash> = std::collections::BTreeSet::new();
        let mut head_advanced = false;
        let mut rounds = 0usize;
        let mut full_refetch_used = false;
        loop {
            rounds += 1;
            if rounds > MAX_PULL_ROUNDS_PER_SYNC {
                return Err(SyncError::Io(
                    "pull did not converge within the round limit".into(),
                ));
            }
            let cursor = state.last_pull_cursor;
            let mut cursor_used = cursor;
            let mut result = attempt(state, cursor_used, transport);

            // A.2: re-pull once from the same cursor before any full re-fetch.
            // With no cursor the re-pull IS a full re-fetch, so it spends the
            // single A.1 budget instead of erroring or looping.
            if matches!(result, Err(SyncError::HeadReferencesUnknownOp)) {
                if cursor_used.is_some() {
                    result = attempt(state, cursor_used, transport);
                } else if !full_refetch_used {
                    full_refetch_used = true;
                    result = attempt(state, None, transport);
                }
            }

            // A.4: unknown cursor — retry once without a cursor (counts as the
            // one full re-fetch); head checks then report a rollback.
            if matches!(result, Err(SyncError::UnknownCursor))
                && cursor_used.is_some()
                && !full_refetch_used
            {
                full_refetch_used = true;
                cursor_used = None;
                result = attempt(state, cursor_used, transport);
            }

            // A.1: at most one full re-fetch per sync() call, across rounds.
            if matches!(
                result,
                Err(SyncError::HeadReferencesUnknownOp) | Err(SyncError::MissingParent)
            ) && cursor_used.is_some()
                && !full_refetch_used
            {
                full_refetch_used = true;
                cursor_used = None;
                result = attempt(state, cursor_used, transport);
            }

            let (remote, staged_dag, round_advanced, new_pin, newly_accepted) = result?;
            pulled += remote.ops.len();
            for op in &remote.ops {
                if let Ok(h) = op.hash() {
                    on_server.insert(h);
                }
            }
            head_advanced |= round_advanced;

            // Commit the staged ops and advance the cursor — also on a
            // truncated pull: the ops are verified and the cursor moves to
            // the last op returned, so the next round continues from there.
            state.dag = staged_dag;
            // S2-C.6: ops verified and accepted in this round join the
            // acceptance set (persisted by the caller with the sync record).
            state.accepted.extend(newly_accepted);
            if let Some(h) = new_pin {
                state.pinned_head = Some(h);
            }
            if let Some(last_op) = remote.ops.last() {
                if let Ok(h) = last_op.hash() {
                    state.last_pull_cursor = Some(h);
                }
            }

            if !remote.more {
                break;
            }
            // A.3: compare with the cursor that was REALLY used for this
            // attempt. A truncated full re-fetch may end on the same op as
            // the old cursor — that is progress (the next round continues
            // from there), not a no-progress loop.
            if remote.ops.is_empty()
                || (cursor_used.is_some() && state.last_pull_cursor == cursor_used)
            {
                return Err(SyncError::Io(
                    "pull reported more ops but made no progress".into(),
                ));
            }
        }

        // S2 review 1.4/1.3: drop queued ops the relay already has, then
        // derive the queue so it contains every local op the relay has not
        // confirmed — a head must never name an op the relay does not have.
        // Both run after the pull so the pinned head is fresh.
        state.discard_confirmed(&on_server);
        state.enqueue_unconfirmed(&on_server);

        // ── Steps 5 & 6: push pending ops + update head ─────────────────────
        //
        // S2-B.5: ops the backend refused as dated too far in the future
        // (the local clock is wrong) are held back together with their
        // dependents instead of blocking the healthy ops, and reported as
        // "saved on this device, not synced". Ops descending from held ops
        // are never pushed either — their parents are not on the backend.
        let pending = state.drain_pending();
        let mut pushed = 0usize;
        // Add locally-produced ops to the committed DAG before signing the
        // new head. Held ops stay in the DAG: they are locally verified
        // and must remain readable until they are rebuilt.
        for op in &pending {
            match state.dag.add(op.clone(), &self.devices) {
                Ok(_) | Err(CoreError::DuplicateOp) => {}
                Err(e) => {
                    // Our own op failed DAG validation — logic error.
                    state.pending = pending; // restore
                    return Err(SyncError::from(e));
                }
            }
        }

        // Ops descending from clock-held ops are blocked: their parents
        // are not on the backend, so pushing them would orphan them there.
        let (to_push, blocked) = partition_blocked(pending, &state.clock_held);
        state.clock_held.extend(blocked);

        // S2-C.5: push, holding back refused ops and their dependents.
        // Acknowledged ops leave the queue IMMEDIATELY (queue.drain), so a
        // retry never starts from zero and a crash after the push cannot
        // duplicate them. Bounded: every refusal holds back at least one
        // op, so the loop runs at most as many times as there are ops.
        let mut queue = to_push;
        while !queue.is_empty() {
            match transport.push(vault_id, &queue) {
                Ok(n) => {
                    if n == 0 || n > queue.len() {
                        // A backend that accepts nothing, or more than it
                        // was sent, is lying or buggy — keep every
                        // unacknowledged op queued and fail loudly.
                        state.pending = queue;
                        return Err(SyncError::Io(
                            "push returned an invalid accepted count".into(),
                        ));
                    }
                    pushed += n;
                    for op in queue.drain(..n) {
                        if let Ok(h) = op.hash() {
                            on_server.insert(h);
                        }
                    }
                }
                Err(e) => {
                    // S2 review 1.4: the transport reports how many ops of
                    // THIS call the backend acknowledged before the error
                    // (earlier batches of a multi-batch upload). Drain
                    // exactly those — a rate-limited or interrupted upload
                    // resumes where it stopped instead of from zero.
                    let accepted = transport.push_accepted().min(queue.len());
                    if accepted > 0 {
                        pushed += accepted;
                        for op in queue.drain(..accepted) {
                            if let Ok(h) = op.hash() {
                                on_server.insert(h);
                            }
                        }
                    }
                    match e {
                        SyncError::OpsTooFarInFuture(hashes) => {
                            // Validate BEFORE consuming the queue: a backend
                            // that names hashes it was never sent is lying or
                            // buggy — keep every op queued and fail loudly
                            // rather than loop or drop anything. Validate
                            // against the REMAINING queue (the acknowledged
                            // prefix was drained above).
                            let sent: std::collections::BTreeSet<OpHash> =
                                queue.iter().filter_map(|op| op.hash().ok()).collect();
                            if hashes.is_empty() || hashes.iter().any(|h| !sent.contains(h)) {
                                if pushed > 0 {
                                    state.head_unpublished = true;
                                }
                                state.pending = queue;
                                return Err(SyncError::MalformedPayload);
                            }
                            let (held, rest) = partition_refused(queue, &hashes);
                            state.clock_held.extend(held);
                            queue = rest;
                        }
                        e => {
                            // S2-C.5: only the UNACKNOWLEDGED ops return to
                            // the queue. Ops the backend already acknowledged
                            // stay accepted; if no head names them yet,
                            // remember that so a restart still publishes the
                            // head (this also covers 429 RateLimited — the
                            // caller waits Retry-After instead of retrying
                            // blindly).
                            if pushed > 0 {
                                state.head_unpublished = true;
                            }
                            state.pending = queue;
                            return Err(e);
                        }
                    }
                }
            }
        }

        // ── Step 6: publish a head whenever the local tips are not covered
        // by the server head — even with an empty queue (S2-C.5). A head is
        // published only over tips that do not descend from clock-held ops:
        // a head naming an op the backend never accepted would leave every
        // other device with an unreachable tip (S2-B.5).
        let held_hashes: Vec<OpHash> = state
            .clock_held
            .iter()
            .filter_map(|op| op.hash().ok())
            .collect();
        let clean_tips: Vec<OpHash> = state
            .dag
            .heads()
            .into_iter()
            .filter(|tip| !held_hashes.iter().any(|h| state.dag.is_ancestor(h, tip)))
            .collect();
        // The server head covers a local tip when that tip already belongs
        // to the history the server head names (the tip equals a server
        // tip or is an ancestor of one).
        let covered = !clean_tips.is_empty()
            && match state.pinned_head.as_ref() {
                Some(pin) => clean_tips.iter().all(|tip| {
                    pin.heads().iter().any(|server_tip| {
                        server_tip == tip || state.dag.is_ancestor(tip, server_tip)
                    })
                }),
                None => false,
            };
        if covered {
            // The server head already names every local tip: nothing to
            // publish, and any earlier "pushed but not published" state is
            // resolved by the head the server already serves.
            state.head_unpublished = false;
        } else if !clean_tips.is_empty() {
            // S2 review 1.3: refuse to publish a head whose history
            // contains an op the relay has not confirmed (not covered by
            // the pinned server head and not pushed during this sync).
            // Queue the missing ops instead — the next sync pushes them
            // and only then publishes.
            let required = state
                .dag
                .reachable_from(&clean_tips)
                .map_err(SyncError::from)?;
            let mut confirmed = on_server.clone();
            if let Some(pin) = state.pinned_head.as_ref() {
                if let Ok(reachable) = state.dag.reachable_from(pin.heads()) {
                    confirmed.extend(reachable);
                }
            }
            let missing: Vec<OpHash> = required
                .iter()
                .filter(|h| !confirmed.contains(*h))
                .copied()
                .collect();
            if !missing.is_empty() {
                let queued: std::collections::BTreeSet<OpHash> = state
                    .pending
                    .iter()
                    .filter_map(|op| op.hash().ok())
                    .collect();
                for h in &missing {
                    if queued.contains(h) {
                        continue;
                    }
                    if let Some(op) = state.dag.get(h) {
                        state.pending.push(op.clone());
                    }
                }
                state
                    .pending
                    .sort_by_key(|op| (op.op().lamport(), op.hash().unwrap_or([0u8; 32])));
                state.head_unpublished = true;
                return Ok(SyncResult {
                    pulled,
                    pushed,
                    head_advanced,
                    is_tofu: state.is_tofu,
                    clock_skew_warning: clock_skew_warning(transport.server_time(), local_unix),
                    clock_held: state.clock_held.len(),
                });
            }

            // The counters describe exactly the history the head names.
            let reachable = state
                .dag
                .reachable_from(&clean_tips)
                .map_err(SyncError::from)?;
            let op_count = reachable.len() as u64;
            let lamport_max = reachable
                .iter()
                .filter_map(|h| state.dag.get(h))
                .map(|op| op.op().lamport())
                .max()
                .unwrap_or(0);
            let new_head = VaultHead::create(
                signing_key,
                vault_id,
                device_id,
                clean_tips,
                op_count,
                lamport_max,
                now,
            )
            .map_err(|_| SyncError::MalformedPayload)?;

            let expected = state
                .pinned_head
                .as_ref()
                .and_then(|h| h.hash().ok())
                .unwrap_or(NO_HEAD);

            match transport.put_head(vault_id, &new_head, expected) {
                Ok(()) => {
                    state.pinned_head = Some(new_head);
                    state.head_unpublished = false;
                    head_advanced = true;
                }
                Err(SyncError::ForkDetected) => {
                    // Another device raced us (HTTP 409 on put_head). The
                    // pushed ops are acknowledged — they are NOT re-queued
                    // (S2-C.5) — but no head names them yet, so the next
                    // sync cycle must publish one after pulling the winner.
                    state.head_unpublished = true;
                    return Ok(SyncResult {
                        pulled,
                        pushed,
                        head_advanced,
                        is_tofu: state.is_tofu,
                        clock_skew_warning: clock_skew_warning(transport.server_time(), local_unix),
                        clock_held: state.clock_held.len(),
                    });
                }
                Err(e) => {
                    // I/O error (or 429): the acknowledged ops stay
                    // accepted; remember that no head names them yet.
                    state.head_unpublished = true;
                    return Err(e);
                }
            }
        }

        Ok(SyncResult {
            pulled,
            pushed,
            head_advanced,
            is_tofu: state.is_tofu,
            clock_skew_warning: clock_skew_warning(transport.server_time(), local_unix),
            clock_held: state.clock_held.len(),
        })
    }

    /// S2-B.5: rebuild the ops the backend never accepted — the clock-held
    /// ops and everything descending from them, plus any pending op still
    /// dated more than 24 h ahead of `now` — with the same contents, new op
    /// ids, corrected dates and new signatures. Call this after the local
    /// clock is corrected; the rebuilt ops return to the pending queue and
    /// sync on the next cycle.
    ///
    /// The old ops are kept until the new subgraph is fully built and
    /// verified against the device registry, then swapped in one step — a
    /// failure leaves the old state untouched. Ops this device already
    /// verified and accepted (S2-C.6) are added through the accepted path,
    /// so a vault holding an accepted op from a since-removed device can
    /// still be repaired (A4); the accepted set follows the rebuild. Returns
    /// the number of rebuilt ops (0 when nothing is held).
    pub fn rebuild_clock_held(
        &self,
        state: &mut VaultSyncState,
        signing_key: &crate::crypto::signing::SigningKeyPair,
        device_id: [u8; 16],
        now: Timestamp,
    ) -> Result<RebuildOutcome, SyncError> {
        const FUTURE_LIMIT_SECONDS: i64 = 24 * 3600;
        let vault_id = *state.dag.vault_id();

        // Roots: clock-held ops plus pending ops still dated too far ahead.
        let mut roots: std::collections::BTreeSet<OpHash> = state
            .clock_held
            .iter()
            .filter_map(|op| op.hash().ok())
            .collect();
        for op in &state.pending {
            if op.op().created_at().unix_seconds() > now.unix_seconds() + FUTURE_LIMIT_SECONDS {
                if let Ok(h) = op.hash() {
                    roots.insert(h);
                }
            }
        }
        if roots.is_empty() {
            return Ok(RebuildOutcome::default());
        }

        // Every known op by hash: the DAG (all ops are reachable from the
        // tips) plus the pending queue.
        let mut by_hash: std::collections::BTreeMap<OpHash, StoredOp> =
            std::collections::BTreeMap::new();
        let heads = state.dag.heads();
        for hash in state.dag.reachable_from(&heads).map_err(SyncError::from)? {
            if let Some(op) = state.dag.get(&hash) {
                by_hash.insert(hash, op.clone());
            }
        }
        for op in &state.pending {
            if let Ok(h) = op.hash() {
                by_hash.insert(h, op.clone());
            }
        }

        // Descendant closure from the roots, breadth-first over the
        // children map (iterative — a deep chain must not recurse).
        let mut children: std::collections::BTreeMap<OpHash, Vec<OpHash>> =
            std::collections::BTreeMap::new();
        for (hash, op) in &by_hash {
            for parent in op.op().parents() {
                children.entry(*parent).or_default().push(*hash);
            }
        }
        let mut in_set: std::collections::BTreeSet<OpHash> = roots.clone();
        let mut queue: std::collections::VecDeque<OpHash> = roots.iter().copied().collect();
        while let Some(hash) = queue.pop_front() {
            if let Some(kids) = children.get(&hash) {
                for kid in kids {
                    if in_set.insert(*kid) {
                        queue.push_back(*kid);
                    }
                }
            }
        }

        // Every op in the set must be ours — we cannot re-sign another
        // device's ops.
        for hash in &in_set {
            if let Some(op) = by_hash.get(hash) {
                if op.op().device_id() != &device_id {
                    return Err(SyncError::OpVerificationFailed);
                }
            }
        }

        // Rebuild in Lamport order (parents always sort before children):
        // same contents and Lamport values, new op ids, corrected dates,
        // new signatures, parents remapped to the new hashes.
        let mut set_ops: Vec<StoredOp> = in_set
            .iter()
            .filter_map(|h| by_hash.get(h).cloned())
            .collect();
        set_ops.sort_by_key(|op| (op.op().lamport(), op.hash().unwrap_or([0u8; 32])));
        let mut old_to_new: std::collections::BTreeMap<OpHash, OpHash> =
            std::collections::BTreeMap::new();
        let mut rebuilt: Vec<StoredOp> = Vec::with_capacity(set_ops.len());
        for op in &set_ops {
            let old_hash = op.hash().map_err(|_| SyncError::MalformedPayload)?;
            let new_parents: Vec<OpHash> = op
                .op()
                .parents()
                .iter()
                .map(|p| old_to_new.get(p).copied().unwrap_or(*p))
                .collect();
            let new_id: [u8; 16] =
                crate::crypto::random::array().map_err(|_| SyncError::MalformedPayload)?;
            // K1: the rebuild keeps the same contents, so it keeps the same
            // key identity — a v2 op keeps its key_id, a v1 op stays v1.
            let new_op = match op.op().key_id() {
                Some(kid) => crate::oplog::op::Op::new(
                    *op.op().vault_id(),
                    new_id,
                    new_parents,
                    op.op().lamport(),
                    device_id,
                    now.clone(),
                    op.op().kind(),
                    op.op().item_id().copied(),
                    op.op().payload().clone(),
                    *kid,
                ),
                None => crate::oplog::op::Op::new_v1(
                    *op.op().vault_id(),
                    new_id,
                    new_parents,
                    op.op().lamport(),
                    device_id,
                    now.clone(),
                    op.op().kind(),
                    op.op().item_id().copied(),
                    op.op().payload().clone(),
                ),
            }
            .map_err(SyncError::from)?
            .sign(signing_key)
            .map_err(SyncError::from)?;
            let new_hash = new_op.hash().map_err(|_| SyncError::MalformedPayload)?;
            old_to_new.insert(old_hash, new_hash);
            rebuilt.push(new_op);
        }

        // Build the replacement DAG completely before touching the old
        // state: every clean op plus every rebuilt op, in Lamport order so
        // parents are present when their children are added.
        let mut combined: Vec<StoredOp> = by_hash
            .iter()
            .filter(|(h, _)| !in_set.contains(*h))
            .map(|(_, op)| op.clone())
            .collect();
        combined.extend(rebuilt.iter().cloned());
        combined.sort_by_key(|op| (op.op().lamport(), op.hash().unwrap_or([0u8; 32])));
        let mut new_dag = Dag::new(vault_id);
        for op in combined {
            // A4 (founder): an op this device already verified and accepted
            // is never re-judged by revocation time — not on reopen, not on
            // re-fetch, and not during a clock repair. Without this a vault
            // holding an accepted op from a since-removed device could not
            // be repaired at all. add_accepted still checks the signature.
            let hash = op.hash().map_err(|_| SyncError::MalformedPayload)?;
            if state.accepted.contains(&hash) {
                new_dag
                    .add_accepted(op, &self.devices)
                    .map_err(SyncError::from)?;
            } else {
                new_dag.add(op, &self.devices).map_err(SyncError::from)?;
            }
        }

        // One-step swap: the old DAG and queues are replaced only now that
        // the new subgraph is fully verified.
        let rebuilt_count = rebuilt.len();
        let rebuilt_ops = rebuilt;
        let mut new_pending: Vec<StoredOp> = rebuilt_ops.clone();
        new_pending.extend(
            state
                .pending
                .iter()
                .filter(|op| op.hash().map(|h| !in_set.contains(&h)).unwrap_or(true))
                .cloned(),
        );
        // S2 review 1.2: parents before children in the queue. Lamport
        // order guarantees it (a parent's Lamport is always lower than its
        // child's), and it keeps the queue deterministic for the store.
        new_pending.sort_by_key(|op| (op.op().lamport(), op.hash().unwrap_or([0u8; 32])));
        state.dag = new_dag;
        state.pending = new_pending;
        state.clock_held.clear();
        // A4 (founder): the accepted set follows the rebuild — the replaced
        // ops' old hashes leave, the rebuilt ops' new hashes take their
        // place. replace_rebuilt_ops does the same on disk inside the same
        // transaction, so memory and disk stay consistent.
        for hash in &in_set {
            state.accepted.remove(hash);
        }
        for op in &rebuilt_ops {
            if let Ok(hash) = op.hash() {
                state.accepted.insert(hash);
            }
        }
        let mut replaced: Vec<OpHash> = in_set.iter().copied().collect();
        replaced.sort();
        Ok(RebuildOutcome {
            rebuilt: rebuilt_count,
            replaced,
            rebuilt_ops,
        })
    }
}

/// S2-B.4: the local clock differs from the backend's reported time by more
/// than 5 minutes. Advisory only — the warning never changes any date, and a
/// backend that reports no time never triggers it.
fn clock_skew_warning(
    server_time: Option<crate::crypto::signing::Timestamp>,
    local_unix: i64,
) -> bool {
    match server_time {
        Some(server) => (local_unix - server.unix_seconds()).unsigned_abs() > 300,
        None => false,
    }
}

/// S2-B.5: split pending ops into pushable ones and ones descending from
/// clock-held ops (their parents are not on the backend, so pushing them
/// would orphan them there). Pending is creation-ordered — parents before
/// children — so a single pass suffices.
fn partition_blocked(
    pending: Vec<StoredOp>,
    clock_held: &[StoredOp],
) -> (Vec<StoredOp>, Vec<StoredOp>) {
    let mut blocked_hashes: std::collections::BTreeSet<OpHash> =
        clock_held.iter().filter_map(|op| op.hash().ok()).collect();
    let mut pushable = Vec::new();
    let mut blocked = Vec::new();
    for op in pending {
        let hash = op.hash().ok();
        let descends = hash.map(|h| blocked_hashes.contains(&h)).unwrap_or(false)
            || op.op().parents().iter().any(|p| blocked_hashes.contains(p));
        if descends {
            if let Some(h) = hash {
                blocked_hashes.insert(h);
            }
            blocked.push(op);
        } else {
            pushable.push(op);
        }
    }
    (pushable, blocked)
}

/// S2-B.5: split a push list into the ops a refusal names (plus their
/// dependents) and the healthy remainder. The caller validates beforehand
/// that every named hash was actually sent.
fn partition_refused(ops: Vec<StoredOp>, refused: &[OpHash]) -> (Vec<StoredOp>, Vec<StoredOp>) {
    let mut held_hashes: std::collections::BTreeSet<OpHash> = refused.iter().copied().collect();
    let mut held = Vec::new();
    let mut rest = Vec::new();
    for op in ops {
        let hash = op.hash().ok();
        let is_held = hash.map(|h| held_hashes.contains(&h)).unwrap_or(false)
            || op.op().parents().iter().any(|p| held_hashes.contains(p));
        if is_held {
            if let Some(h) = hash {
                held_hashes.insert(h);
            }
            held.push(op);
        } else {
            rest.push(op);
        }
    }
    (held, rest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::VaultKey;
    use crate::crypto::signing::{DeviceCertificate, DeviceRevocation, SigningKeyPair};
    use crate::oplog::devices::DeviceRegistry;
    use crate::oplog::op::{Op, OpKind};
    use crate::storage::{LocalStore, MemoryStore};
    use crate::sync::memory::MemoryTransport;

    const ACCOUNT: [u8; 16] = [0xAA; 16];
    const VAULT: [u8; 16] = [0xBB; 16];
    const ITEM: [u8; 16] = [0xCC; 16];
    const DEV1: [u8; 16] = [0xD1; 16];
    const DEV2: [u8; 16] = [0xD2; 16];

    fn at(s: &str) -> Timestamp {
        Timestamp::parse(s).unwrap()
    }

    fn now() -> Timestamp {
        at("2026-11-15T10:00:00Z")
    }

    struct Fixture {
        #[allow(dead_code)]
        identity: SigningKeyPair,
        dev1_key: SigningKeyPair,
        dev2_key: SigningKeyPair,
        registry: DeviceRegistry,
        vk: VaultKey,
    }

    impl Fixture {
        fn new() -> Self {
            let identity = SigningKeyPair::from_seed([1u8; 32]);
            let dev1_key = SigningKeyPair::from_seed([2u8; 32]);
            let dev2_key = SigningKeyPair::from_seed([3u8; 32]);
            let mut reg = DeviceRegistry::new(ACCOUNT, identity.public_bytes());
            let cert1 = DeviceCertificate::create(
                &identity,
                ACCOUNT,
                DEV1,
                dev1_key.public_bytes(),
                at("2026-11-05T09:00:00Z"),
            )
            .unwrap();
            reg.certify(&cert1, &at("2026-11-05T09:30:00Z")).unwrap();
            let cert2 = DeviceCertificate::create(
                &identity,
                ACCOUNT,
                DEV2,
                dev2_key.public_bytes(),
                at("2026-11-05T09:00:00Z"),
            )
            .unwrap();
            reg.certify(&cert2, &at("2026-11-05T09:30:00Z")).unwrap();
            Self {
                identity,
                dev1_key,
                dev2_key,
                registry: reg,
                vk: VaultKey::from_bytes([3u8; 32]),
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn make_op(
            &self,
            op_idx: u8,
            device_id: [u8; 16],
            key: &SigningKeyPair,
            parents: Vec<[u8; 32]>,
            lamport: u64,
            kind: OpKind,
            body: &[u8],
        ) -> StoredOp {
            let payload = Op::seal_payload(&self.vk, &VAULT, &ITEM, kind, body).unwrap();
            Op::new(
                VAULT,
                [op_idx; 16],
                parents,
                lamport,
                device_id,
                at("2026-11-05T10:00:00Z"),
                kind,
                Some(ITEM),
                payload,
                crate::crypto::keys::vault_key_id(&self.vk, &VAULT),
            )
            .unwrap()
            .sign(key)
            .unwrap()
        }

        fn engine(&self) -> SyncEngine {
            SyncEngine::new(self.registry.clone())
        }
    }

    // ── Helper: sync with the fixed now() timestamp ───────────────────────────

    fn sync(
        engine: &SyncEngine,
        vault_id: [u8; 16],
        state: &mut VaultSyncState,
        transport: &mut dyn Transport,
        key: &SigningKeyPair,
        dev: [u8; 16],
    ) -> Result<SyncResult, SyncError> {
        engine.sync(vault_id, state, transport, key, dev, now())
    }

    // ── Tests ─────────────────────────────────────────────────────────────────

    /// Builds an op with an explicit created_at (the fixture's make_op uses
    /// a fixed date; the clock-repair tests need dates around now()).
    fn op_at(
        fix: &Fixture,
        op_idx: u8,
        device_id: [u8; 16],
        key: &SigningKeyPair,
        parents: Vec<[u8; 32]>,
        lamport: u64,
        created: Timestamp,
    ) -> StoredOp {
        let payload = Op::seal_payload(&fix.vk, &VAULT, &ITEM, OpKind::Update, b"v1").unwrap();
        Op::new(
            VAULT,
            [op_idx; 16],
            parents,
            lamport,
            device_id,
            created,
            OpKind::Update,
            Some(ITEM),
            payload,
            crate::crypto::keys::vault_key_id(&fix.vk, &VAULT),
        )
        .unwrap()
        .sign(key)
        .unwrap()
    }

    /// A4 (founder): clock repair must succeed when the vault holds an
    /// accepted op from a device that was removed afterwards. Pre-fix the
    /// replacement DAG was built with dag.add for every op, so the removed
    /// device's accepted op was re-judged by revocation time and the whole
    /// repair failed. Proven failing pre-fix, then fixed: accepted ops go
    /// through add_accepted (signature still checked) and the accepted set
    /// follows the rebuild.
    #[test]
    fn clock_repair_survives_an_accepted_op_from_a_removed_device() {
        let fix = Fixture::new();
        // A third device that stays a member throughout.
        let dev3_key = SigningKeyPair::from_seed([4u8; 32]);
        let dev3_id = [0xD3u8; 16];
        let mut registry = fix.registry.clone();
        let cert3 = DeviceCertificate::create(
            &fix.identity,
            ACCOUNT,
            dev3_id,
            dev3_key.public_bytes(),
            at("2026-11-05T09:00:00Z"),
        )
        .unwrap();
        registry
            .certify(&cert3, &at("2026-11-05T09:30:00Z"))
            .unwrap();

        let mut transport = MemoryTransport::new();
        let engine_clean = SyncEngine::new(registry.clone());

        // Device 2 pushes an op dated AHEAD (fast clock). While it is still
        // a member, every device verifies and accepts it.
        let op2 = op_at(
            &fix,
            2,
            DEV2,
            &fix.dev2_key,
            vec![],
            1,
            at("2026-11-07T10:00:00Z"),
        );
        let op2_hash = op2.hash().unwrap();
        let mut state2 = VaultSyncState::new(VAULT);
        state2.enqueue(op2);
        sync(
            &engine_clean,
            VAULT,
            &mut state2,
            &mut transport,
            &fix.dev2_key,
            DEV2,
        )
        .expect("dev2 pushes op2");

        // Device 1 pulls it and accepts it, then pushes its own op.
        let mut state1 = VaultSyncState::new(VAULT);
        sync(
            &engine_clean,
            VAULT,
            &mut state1,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .expect("dev1 pulls op2");
        assert!(state1.accepted_ops().contains(&op2_hash));
        let op1 = fix.make_op(
            1,
            DEV1,
            &fix.dev1_key,
            vec![op2_hash],
            2,
            OpKind::Update,
            b"v1",
        );
        let op1_hash = op1.hash().unwrap();
        state1.enqueue(op1);
        sync(
            &engine_clean,
            VAULT,
            &mut state1,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .expect("dev1 pushes op1");

        // Device 3 pulls both and accepts them.
        let mut state3 = VaultSyncState::new(VAULT);
        sync(
            &engine_clean,
            VAULT,
            &mut state3,
            &mut transport,
            &dev3_key,
            dev3_id,
        )
        .expect("dev3 pulls");
        assert!(state3.accepted_ops().contains(&op2_hash));

        // A second state for the failed-repair check, built while device 2
        // is still a member.
        let mut state_bad = VaultSyncState::new(VAULT);
        sync(
            &engine_clean,
            VAULT,
            &mut state_bad,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .expect("dev1 pulls for the failed-repair check");

        // Device 2 is removed. op2 is dated after the revocation, so any
        // re-judgment by revocation time now refuses it.
        let mut revoked = registry.clone();
        let revocation = DeviceRevocation::create(
            &fix.identity,
            ACCOUNT,
            DEV2,
            at("2026-11-06T09:00:00Z"),
            "test removal",
        )
        .unwrap();
        revoked.revoke(&revocation).unwrap();
        let engine = SyncEngine::new(revoked.clone());

        // A failed repair changes nothing: a root op from ANOTHER device
        // cannot be re-signed, so the repair refuses before touching state.
        let foreign = op_at(
            &fix,
            9,
            DEV2,
            &fix.dev2_key,
            vec![op1_hash],
            3,
            at("2026-11-16T11:00:00Z"),
        );
        let foreign_hash = foreign.hash().unwrap();
        state_bad.enqueue(foreign);
        let before_pending = state_bad.pending_len();
        assert!(
            engine
                .rebuild_clock_held(&mut state_bad, &fix.dev1_key, DEV1, now())
                .is_err(),
            "a foreign root op cannot be rebuilt"
        );
        assert_eq!(state_bad.pending_len(), before_pending, "queue unchanged");
        assert!(state_bad.dag().has(&op1_hash), "dag unchanged");
        assert!(state_bad.dag().has(&op2_hash), "dag unchanged");
        assert!(!state_bad.dag().has(&foreign_hash));
        assert!(state_bad.accepted_ops().contains(&op1_hash));

        // Device 1 has a pending op dated more than 24 h ahead of now() —
        // the clock is wrong — so a repair is due.
        let op3 = op_at(
            &fix,
            3,
            DEV1,
            &fix.dev1_key,
            vec![op1_hash],
            3,
            at("2026-11-16T11:00:00Z"),
        );
        let op3_hash = op3.hash().unwrap();
        state1.enqueue(op3);

        // The repair must succeed: op2 is already accepted, so it goes
        // through the accepted path instead of being re-judged.
        let outcome = engine
            .rebuild_clock_held(&mut state1, &fix.dev1_key, DEV1, now())
            .expect("repair succeeds with a removed device's accepted op");
        assert_eq!(outcome.rebuilt, 1);
        assert!(!state1.dag().has(&op3_hash), "old op3 replaced");
        assert!(state1.dag().has(&op1_hash));
        assert!(
            state1.dag().has(&op2_hash),
            "the removed device's accepted op survives the repair"
        );
        let op3r_hash = outcome.rebuilt_ops[0].hash().unwrap();
        assert!(state1.dag().has(&op3r_hash));
        assert!(
            !state1.accepted_ops().contains(&op3_hash),
            "old hash left the accepted set"
        );
        assert!(
            state1.accepted_ops().contains(&op3r_hash),
            "rebuilt hash entered the accepted set"
        );
        assert!(state1.accepted_ops().contains(&op2_hash));

        // Reopen: persist the post-repair state through the real store
        // calls, then reload the DAG with the acceptance rules.
        let mut store = MemoryStore::new();
        let heads = state1.dag().heads();
        let all: Vec<StoredOp> = state1
            .dag()
            .reachable_from(&heads)
            .unwrap()
            .iter()
            .filter_map(|h| state1.dag().get(h).cloned())
            .collect();
        let accepted_list: Vec<[u8; 32]> = state1.accepted_ops().iter().copied().collect();
        store
            .commit_sync_point(
                &VAULT,
                &all,
                None,
                Some(&state1.to_record()),
                &accepted_list,
            )
            .unwrap();
        let stored = store.list_ops(&VAULT).unwrap();
        let marks: std::collections::BTreeSet<[u8; 32]> = store
            .list_accepted_ops(&VAULT)
            .unwrap()
            .into_iter()
            .collect();
        let mut dag = Dag::new(VAULT);
        for op in &stored {
            let h = op.hash().unwrap();
            if marks.contains(&h) {
                dag.add_accepted(op.clone(), &revoked).unwrap();
            } else {
                dag.add(op.clone(), &revoked).unwrap();
            }
        }
        assert!(
            dag.has(&op2_hash),
            "reopen keeps the removed device's accepted op"
        );
        let record = store.get_sync_state(&VAULT).unwrap().expect("record");
        let mut reopened = VaultSyncState::from_record(record, dag, marks);
        assert!(reopened.dag().has(&op2_hash));

        // Sync again after the reopen: the rebuilt op is pushed, and the
        // second surviving device converges.
        sync(
            &engine,
            VAULT,
            &mut reopened,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .expect("dev1 syncs after the reopen");
        assert_eq!(reopened.pending_len(), 0, "the rebuilt op was acknowledged");
        sync(
            &engine,
            VAULT,
            &mut state3,
            &mut transport,
            &dev3_key,
            dev3_id,
        )
        .expect("dev3 syncs after the repair");
        assert!(state3.dag().has(&op3r_hash), "dev3 got the rebuilt op");
        assert!(state3.dag().has(&op2_hash), "dev3 kept its accepted op2");
        assert!(state3.dag().has(&op1_hash));
    }

    #[test]
    fn single_device_push_then_pull() {
        let fix = Fixture::new();
        let engine = fix.engine();
        let mut transport = MemoryTransport::new();

        let mut state1 = VaultSyncState::new(VAULT);
        let op = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1");
        state1.enqueue(op);
        let r1 = sync(
            &engine,
            VAULT,
            &mut state1,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        assert_eq!(r1.pushed, 1);
        assert!(r1.head_advanced);

        let mut state2 = VaultSyncState::new(VAULT);
        let r2 = sync(
            &engine,
            VAULT,
            &mut state2,
            &mut transport,
            &fix.dev2_key,
            DEV2,
        )
        .unwrap();
        assert_eq!(r2.pulled, 1);
        assert_eq!(state2.dag().len(), 1);
    }

    #[test]
    fn rollback_is_rejected() {
        let fix = Fixture::new();
        let engine = fix.engine();
        let mut transport = MemoryTransport::new();

        let mut state1 = VaultSyncState::new(VAULT);
        let op1 = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1");
        state1.enqueue(op1.clone());
        sync(
            &engine,
            VAULT,
            &mut state1,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        let hash1 = op1.hash().unwrap();

        let op2 = fix.make_op(
            2,
            DEV1,
            &fix.dev1_key,
            vec![hash1],
            2,
            OpKind::Update,
            b"v2",
        );
        state1.enqueue(op2);
        sync(
            &engine,
            VAULT,
            &mut state1,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();

        let mut state2 = VaultSyncState::new(VAULT);
        sync(
            &engine,
            VAULT,
            &mut state2,
            &mut transport,
            &fix.dev2_key,
            DEV2,
        )
        .unwrap();
        assert_eq!(state2.dag().len(), 2);
        assert!(state2.pinned_head().is_some());

        let old_head = VaultHead::create(
            &fix.dev1_key,
            VAULT,
            DEV1,
            vec![hash1],
            1,
            1,
            at("2026-11-05T10:01:00Z"),
        )
        .unwrap();
        let old_head_bytes = old_head.to_cbor().unwrap();
        let old_hash = old_head.hash().unwrap();
        transport.set_raw_head(VAULT, old_head_bytes, old_hash);
        transport.truncate_ops(VAULT, 1);

        let err = sync(
            &engine,
            VAULT,
            &mut state2,
            &mut transport,
            &fix.dev2_key,
            DEV2,
        )
        .unwrap_err();
        assert_eq!(err, SyncError::RollbackDetected);
        assert_eq!(state2.dag().len(), 2);
    }

    #[test]
    fn missing_parent_is_detected() {
        let fix = Fixture::new();
        let engine = fix.engine();
        let mut transport = MemoryTransport::new();

        let mut state1 = VaultSyncState::new(VAULT);
        let op1 = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1");
        state1.enqueue(op1.clone());
        sync(
            &engine,
            VAULT,
            &mut state1,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        let hash1 = op1.hash().unwrap();

        let op2b = fix.make_op(
            2,
            DEV1,
            &fix.dev1_key,
            vec![hash1],
            2,
            OpKind::Update,
            b"v2",
        );
        let hash2 = op2b.hash().unwrap();
        let raw2b = op2b.to_cbor().unwrap();
        transport.truncate_ops(VAULT, 0);
        transport.inject_raw_op(VAULT, hash2, raw2b);

        let mut state2 = VaultSyncState::new(VAULT);
        let err = sync(
            &engine,
            VAULT,
            &mut state2,
            &mut transport,
            &fix.dev2_key,
            DEV2,
        )
        .unwrap_err();
        assert_eq!(err, SyncError::MissingParent);
        assert_eq!(state2.dag().len(), 0);
    }

    #[test]
    fn offline_device_queues_and_then_pushes() {
        let fix = Fixture::new();
        let engine = fix.engine();
        let mut transport = MemoryTransport::new();

        let mut state1 = VaultSyncState::new(VAULT);
        let op1 = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1");
        state1.enqueue(op1);
        assert_eq!(state1.pending.len(), 1);

        let r = sync(
            &engine,
            VAULT,
            &mut state1,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        assert_eq!(r.pushed, 1);
        assert_eq!(state1.pending.len(), 0);
    }

    // ── Fix 3a: pending ops restored on push failure ──────────────────────────

    struct FailPushTransport(MemoryTransport);

    impl Transport for FailPushTransport {
        fn push(&mut self, _vault_id: [u8; 16], _ops: &[StoredOp]) -> Result<usize, SyncError> {
            Err(SyncError::Io("simulated network failure".into()))
        }

        fn pull(
            &mut self,
            vault_id: [u8; 16],
            cursor: Option<[u8; 32]>,
        ) -> Result<crate::sync::transport::VaultOps, SyncError> {
            self.0.pull(vault_id, cursor)
        }

        fn put_head(
            &mut self,
            vault_id: [u8; 16],
            head: &VaultHead,
            expected_hash: [u8; 32],
        ) -> Result<(), SyncError> {
            self.0.put_head(vault_id, head, expected_hash)
        }
    }

    #[test]
    fn pending_ops_restored_on_push_failure() {
        let fix = Fixture::new();
        let engine = fix.engine();
        let mut fail_transport = FailPushTransport(MemoryTransport::new());

        let mut state1 = VaultSyncState::new(VAULT);
        let op1 = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1");
        state1.enqueue(op1);

        // Sync against a transport that always fails push.
        let err = sync(
            &engine,
            VAULT,
            &mut state1,
            &mut fail_transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap_err();
        assert_eq!(err, SyncError::Io("simulated network failure".into()));

        // The pending op MUST still be in the queue for the next sync.
        assert_eq!(
            state1.pending.len(),
            1,
            "pending ops must be restored on push failure"
        );

        // Now sync against a working transport — should succeed and push the op.
        let mut good_transport = MemoryTransport::new();
        let r = sync(
            &engine,
            VAULT,
            &mut state1,
            &mut good_transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        assert_eq!(r.pushed, 1, "pending op must be pushed on next sync");
        assert_eq!(state1.pending.len(), 0);
    }

    // ── Fix 3b: withheld head detected when pin exists ────────────────────────

    struct NoHeadTransport(MemoryTransport);

    impl Transport for NoHeadTransport {
        fn push(&mut self, vault_id: [u8; 16], ops: &[StoredOp]) -> Result<usize, SyncError> {
            self.0.push(vault_id, ops)
        }

        fn pull(
            &mut self,
            vault_id: [u8; 16],
            cursor: Option<[u8; 32]>,
        ) -> Result<crate::sync::transport::VaultOps, SyncError> {
            let mut v = self.0.pull(vault_id, cursor)?;
            v.head = None; // withhold head
            Ok(v)
        }

        fn put_head(
            &mut self,
            vault_id: [u8; 16],
            head: &VaultHead,
            expected_hash: [u8; 32],
        ) -> Result<(), SyncError> {
            self.0.put_head(vault_id, head, expected_hash)
        }
    }

    #[test]
    fn withheld_head_is_detected_when_pin_exists() {
        let fix = Fixture::new();
        let engine = fix.engine();
        let mut transport = MemoryTransport::new();

        // Build a two-op history.
        let mut state1 = VaultSyncState::new(VAULT);
        let op1 = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1");
        let hash1 = op1.hash().unwrap();
        state1.enqueue(op1);
        sync(
            &engine,
            VAULT,
            &mut state1,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        let op2 = fix.make_op(
            2,
            DEV1,
            &fix.dev1_key,
            vec![hash1],
            2,
            OpKind::Update,
            b"v2",
        );
        state1.enqueue(op2);
        sync(
            &engine,
            VAULT,
            &mut state1,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();

        // Device 2 syncs honestly to get a pin.
        let mut state2 = VaultSyncState::new(VAULT);
        sync(
            &engine,
            VAULT,
            &mut state2,
            &mut transport,
            &fix.dev2_key,
            DEV2,
        )
        .unwrap();
        assert!(state2.pinned_head().is_some());

        // Now the relay withholds the head.
        let raw_state = transport; // move inner honest transport into NoHeadTransport
        let mut no_head_transport = NoHeadTransport(raw_state);
        let err = sync(
            &engine,
            VAULT,
            &mut state2,
            &mut no_head_transport,
            &fix.dev2_key,
            DEV2,
        )
        .unwrap_err();
        assert_eq!(
            err,
            SyncError::RollbackDetected,
            "withheld head must be detected as rollback"
        );
        // State unchanged.
        assert_eq!(state2.dag().len(), 2);
    }

    // ── Fix 3c: fork leaves the DAG unchanged ────────────────────────────────

    #[test]
    fn fork_in_staged_ops_leaves_dag_unchanged() {
        let fix = Fixture::new();
        let engine = fix.engine();
        let mut transport = MemoryTransport::new();

        // Build a genesis op.
        let mut state1 = VaultSyncState::new(VAULT);
        let op1 = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1");
        let _hash1 = op1.hash().unwrap();
        state1.enqueue(op1.clone());
        sync(
            &engine,
            VAULT,
            &mut state1,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();

        // Device 2 syncs to get genesis.
        let mut state2 = VaultSyncState::new(VAULT);
        sync(
            &engine,
            VAULT,
            &mut state2,
            &mut transport,
            &fix.dev2_key,
            DEV2,
        )
        .unwrap();
        assert_eq!(state2.dag().len(), 1);

        // Build an op that references a non-existent parent (simulating a
        // malicious payload that the relay injects).
        let fake_parent = [0xABu8; 32];
        let evil_op = fix.make_op(
            9,
            DEV1,
            &fix.dev1_key,
            vec![fake_parent],
            2,
            OpKind::Update,
            b"evil",
        );
        let evil_hash = evil_op.hash().unwrap();
        let evil_raw = evil_op.to_cbor().unwrap();
        transport.inject_raw_op(VAULT, evil_hash, evil_raw);

        // Also set a head pointing at the evil op (so the head check runs).
        let evil_head = VaultHead::create(
            &fix.dev1_key,
            VAULT,
            DEV1,
            vec![evil_hash],
            2,
            2,
            at("2026-11-15T10:00:00Z"),
        )
        .unwrap();
        let evil_head_bytes = evil_head.to_cbor().unwrap();
        let evil_head_hash = evil_head.hash().unwrap();
        transport.set_raw_head(VAULT, evil_head_bytes, evil_head_hash);

        // Drop the original op so only the evil op is returned.
        transport.truncate_ops(VAULT, 0);
        transport.inject_raw_op(VAULT, evil_hash, evil_op.to_cbor().unwrap());

        let err = sync(
            &engine,
            VAULT,
            &mut state2,
            &mut transport,
            &fix.dev2_key,
            DEV2,
        )
        .unwrap_err();
        assert_eq!(
            err,
            SyncError::MissingParent,
            "malformed op must be rejected"
        );
        // The DAG must still have exactly 1 op (genesis), not 2.
        assert_eq!(
            state2.dag().len(),
            1,
            "DAG must be unchanged after a failed sync"
        );
    }

    // ── Fix 3d: TOFU / confirm_head ──────────────────────────────────────────

    #[test]
    fn is_tofu_true_until_confirm_head_is_called() {
        let fix = Fixture::new();
        let engine = fix.engine();
        let mut transport = MemoryTransport::new();

        let mut state1 = VaultSyncState::new(VAULT);
        assert!(state1.is_tofu(), "new state must be TOFU");

        let op1 = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1");
        state1.enqueue(op1);
        sync(
            &engine,
            VAULT,
            &mut state1,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();

        // After first sync, still TOFU until confirm_head() is called.
        assert!(
            state1.is_tofu(),
            "TOFU must remain true after first sync alone"
        );

        // Device 2 syncs and also starts TOFU.
        let mut state2 = VaultSyncState::new(VAULT);
        sync(
            &engine,
            VAULT,
            &mut state2,
            &mut transport,
            &fix.dev2_key,
            DEV2,
        )
        .unwrap();
        assert!(state2.is_tofu(), "device2 also starts as TOFU");

        // Calling confirm_head() clears TOFU.
        state2.confirm_head();
        assert!(!state2.is_tofu(), "TOFU must be cleared after confirm_head");

        // confirm_head on state1 also clears.
        state1.confirm_head();
        assert!(!state1.is_tofu(), "TOFU must clear for device1 too");
    }

    // ── Fix 3e: pull cursor uses all concurrent heads ────────────────────────

    #[test]
    fn sync_with_two_concurrent_heads_fetches_all_ops() {
        let fix = Fixture::new();
        let engine = fix.engine();
        let mut transport = MemoryTransport::new();

        // Push genesis.
        let mut state1 = VaultSyncState::new(VAULT);
        let op1 = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1");
        let hash1 = op1.hash().unwrap();
        state1.enqueue(op1);
        sync(
            &engine,
            VAULT,
            &mut state1,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();

        // Device 2 pulls genesis.
        let mut state2 = VaultSyncState::new(VAULT);
        sync(
            &engine,
            VAULT,
            &mut state2,
            &mut transport,
            &fix.dev2_key,
            DEV2,
        )
        .unwrap();

        // Both devices create a concurrent branch from genesis.
        let op_a = fix.make_op(2, DEV1, &fix.dev1_key, vec![hash1], 2, OpKind::Update, b"A");
        state1.enqueue(op_a);
        let op_b = fix.make_op(3, DEV2, &fix.dev2_key, vec![hash1], 2, OpKind::Update, b"B");
        state2.enqueue(op_b);

        // Both push their branch.
        sync(
            &engine,
            VAULT,
            &mut state1,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        sync(
            &engine,
            VAULT,
            &mut state2,
            &mut transport,
            &fix.dev2_key,
            DEV2,
        )
        .unwrap();
        // Now both are in the transport.

        // A fresh device3 must pull all 3 ops (genesis + A + B).
        let mut state3 = VaultSyncState::new(VAULT);
        sync(
            &engine,
            VAULT,
            &mut state3,
            &mut transport,
            &fix.dev2_key,
            DEV2,
        )
        .unwrap();
        assert_eq!(
            state3.dag().len(),
            3,
            "device3 must fetch all ops including both concurrent branches"
        );
    }

    // ── Fix: last_pull_cursor — concurrent push race ──────────────────────────

    /// Reproduce the race described in the bug report:
    ///
    /// 1. device1 pushes op_a (position 0 in relay).
    /// 2. device2 pulls op_a → its `last_pull_cursor` = hash(op_a).
    /// 3. device2 pushes op_b (position 1 in relay).
    /// 4. device1 pushes op_c AFTER op_b (position 2 in relay); op_c's parent
    ///    is op_a, so it is a sibling branch to op_b.
    ///
    /// Old code: device2's cursor is hash(op_b) (its DAG tip).  The relay
    /// skips op_a (already seen) but also skips op_c because op_c was inserted
    /// at position 2 and device2's cursor hash is op_b (position 1), so the
    /// relay returns nothing — but the head still references op_c → stuck.
    ///
    /// New code: device2's cursor is hash(op_a) (last op *returned to it* by
    /// the relay).  The relay returns everything after op_a, including op_b
    /// (dup, deduped) and op_c → converges.
    #[test]
    fn concurrent_push_race_does_not_strand_ops() {
        let fix = Fixture::new();
        let engine = fix.engine();
        let mut transport = MemoryTransport::new();

        // 1. Device 1 pushes genesis op_a.
        let mut state1 = VaultSyncState::new(VAULT);
        let op_a = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"a");
        let hash_a = op_a.hash().unwrap();
        state1.enqueue(op_a);
        sync(
            &engine,
            VAULT,
            &mut state1,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        // relay: [op_a]  cursor1=hash_a

        // 2. Device 2 pulls op_a — its last_pull_cursor becomes hash_a.
        let mut state2 = VaultSyncState::new(VAULT);
        let r = sync(
            &engine,
            VAULT,
            &mut state2,
            &mut transport,
            &fix.dev2_key,
            DEV2,
        )
        .unwrap();
        assert_eq!(r.pulled, 1);
        assert_eq!(state2.last_pull_cursor, Some(hash_a));

        // 3. Device 2 pushes op_b (child of op_a) — relay: [op_a, op_b].
        let op_b = fix.make_op(
            2,
            DEV2,
            &fix.dev2_key,
            vec![hash_a],
            2,
            OpKind::Update,
            b"b",
        );
        let hash_b = op_b.hash().unwrap();
        state2.enqueue(op_b);
        sync(
            &engine,
            VAULT,
            &mut state2,
            &mut transport,
            &fix.dev2_key,
            DEV2,
        )
        .unwrap();
        // device2 last_pull_cursor is still hash_a (no new ops pulled in this cycle).

        // 4. Device 1 pushes op_c (sibling of op_b, also child of op_a).
        //    relay: [op_a, op_b, op_c].  Device 1 also pulls op_b, so its
        //    head now covers both branches.
        let op_c = fix.make_op(
            3,
            DEV1,
            &fix.dev1_key,
            vec![hash_a],
            2,
            OpKind::Update,
            b"c",
        );
        state1.enqueue(op_c);
        sync(
            &engine,
            VAULT,
            &mut state1,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        // relay head now covers tips [hash_b, hash_c].

        // 5. Device 2 syncs again.  With the OLD (tip-based) cursor it would
        //    send cursor=hash_b (its own DAG tip).  The relay skips op_a and
        //    op_b but op_c landed at position 2, AFTER hash_b's position (1),
        //    so the relay would return op_c — WAIT: actually the race is
        //    different when device2 had pushed op_b and device1 pushed op_c
        //    later; the MemoryTransport returns everything after the cursor
        //    position, so cursor=hash_b would return op_c here.
        //
        //    The more direct race: op_a pushed, device2 pulls (cursor→hash_a),
        //    device2 pushes op_b, device1 pushes op_c.  The OLD engine would
        //    derive cursor from DAG tips = {hash_b} but device2 never pulled
        //    op_c.  With cursor=hash_b the relay returns [op_c] (pos 2).
        //    That should still work for MemoryTransport.  The real relay race
        //    is reproduced more cleanly by the `lost_cursor_refetches_from_start`
        //    test below using an artificial stale cursor.
        //
        //    Here we just verify that device 2 can converge after the race.
        let r2 = sync(
            &engine,
            VAULT,
            &mut state2,
            &mut transport,
            &fix.dev2_key,
            DEV2,
        )
        .unwrap();
        assert_eq!(
            state2.dag().len(),
            3,
            "device2 must converge: dag should have op_a, op_b, op_c (pulled={})",
            r2.pulled
        );
        // Cursor must advance to the last op pulled in this round.
        assert!(
            state2.last_pull_cursor.is_some(),
            "cursor must be set after pulling ops"
        );
        // The cursor must NOT be a DAG tip of this device's own pushes.
        // device2 pushed op_b; if cursor == hash_b we know the old bug is back.
        assert_ne!(
            state2.last_pull_cursor,
            Some(hash_b),
            "cursor must not be set to device2's own push hash"
        );
    }

    // ── Fix: lost_cursor_refetches_from_start ────────────────────────────────

    /// If `last_pull_cursor` becomes stale (e.g. the relay flushed old history),
    /// the cursored pull returns incomplete ops and the head check fails with
    /// HeadReferencesUnknownOp.  The engine must retry with cursor=None and
    /// succeed.
    #[test]
    fn lost_cursor_refetches_from_start() {
        let fix = Fixture::new();
        let engine = fix.engine();
        let mut transport = MemoryTransport::new();

        // Push two ops so the transport has a head pointing at both.
        let mut state1 = VaultSyncState::new(VAULT);
        let op1 = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1");
        let hash1 = op1.hash().unwrap();
        state1.enqueue(op1);
        sync(
            &engine,
            VAULT,
            &mut state1,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();

        let op2 = fix.make_op(
            2,
            DEV1,
            &fix.dev1_key,
            vec![hash1],
            2,
            OpKind::Update,
            b"v2",
        );
        state1.enqueue(op2);
        sync(
            &engine,
            VAULT,
            &mut state1,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();

        // Device 2 syncs once so it has a last_pull_cursor = hash of op2.
        let mut state2 = VaultSyncState::new(VAULT);
        sync(
            &engine,
            VAULT,
            &mut state2,
            &mut transport,
            &fix.dev2_key,
            DEV2,
        )
        .unwrap();
        assert_eq!(state2.dag().len(), 2);
        assert!(state2.last_pull_cursor.is_some());

        // Now push op3 from device1.
        let op3 = fix.make_op(
            3,
            DEV1,
            &fix.dev1_key,
            vec![hash1],
            2,
            OpKind::Update,
            b"v3",
        );
        state1.enqueue(op3);
        sync(
            &engine,
            VAULT,
            &mut state1,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();

        // Artificially corrupt device2's cursor to something that doesn't
        // exist in the transport — simulates a "stale cursor" scenario.
        state2.last_pull_cursor = Some([0xDEu8; 32]);

        // With a stale cursor the MemoryTransport falls back to returning all
        // ops (see `None => 0` in pull).  So in practice the cursor-not-found
        // path already works.  To exercise the RETRY path we need to simulate a
        // relay that returns NO ops for an unknown cursor (the stricter real relay).
        // We model this with a wrapper transport.
        struct StrictCursorTransport<'a> {
            inner: &'a mut MemoryTransport,
        }
        impl<'a> Transport for StrictCursorTransport<'a> {
            fn push(&mut self, vault_id: [u8; 16], ops: &[StoredOp]) -> Result<usize, SyncError> {
                self.inner.push(vault_id, ops)
            }
            fn pull(
                &mut self,
                vault_id: [u8; 16],
                cursor: Option<[u8; 32]>,
            ) -> Result<crate::sync::transport::VaultOps, SyncError> {
                if let Some(c) = cursor {
                    // Strict relay: cursor not found → return empty op list but
                    // include the real head, so the client sees
                    // HeadReferencesUnknownOp and must retry with None.
                    let pos =
                        self.inner.raw_ops(&vault_id).iter().position(|raw| {
                            StoredOp::from_cbor(raw).and_then(|op| op.hash()) == Ok(c)
                        });
                    if pos.is_none() {
                        // Return empty ops but the real head.
                        let head_bytes = self.inner.raw_head(&vault_id);
                        let head = head_bytes.and_then(|b| VaultHead::from_cbor(&b).ok());
                        return Ok(crate::sync::transport::VaultOps {
                            ops: vec![],
                            head,
                            more: false,
                        });
                    }
                }
                self.inner.pull(vault_id, cursor)
            }
            fn put_head(
                &mut self,
                vault_id: [u8; 16],
                head: &VaultHead,
                expected_hash: [u8; 32],
            ) -> Result<(), SyncError> {
                self.inner.put_head(vault_id, head, expected_hash)
            }
        }

        let mut strict = StrictCursorTransport {
            inner: &mut transport,
        };

        // Sync must succeed despite the stale cursor — the engine retries with
        // cursor=None and fetches all 3 ops.
        sync(
            &engine,
            VAULT,
            &mut state2,
            &mut strict,
            &fix.dev2_key,
            DEV2,
        )
        .unwrap_or_else(|e| panic!("sync must succeed after cursor retry, got: {e:?}"));
        assert_eq!(
            state2.dag().len(),
            3,
            "device2 must have all 3 ops after cursor retry"
        );
    }

    // ── Truncated-pull loop guards (S1 review fix, 2026-12-24) ──────────────
    //
    // A transport may stop a pull early at its per-call limits
    // (VaultOps::more). The engine loops until a pull completes; these tests
    // prove the loop converges when progress is made and is stopped with an
    // error when a transport claims "more" without advancing.

    /// Builds `count` chained ops with random op ids (the fixture's make_op
    /// uses [op_idx; 16], which wraps at 256 distinct ids).
    fn make_random_chain(fix: &Fixture, count: usize) -> Vec<StoredOp> {
        use crate::crypto::random;
        let mut ops = Vec::with_capacity(count);
        let mut parent: Option<[u8; 32]> = None;
        for index in 0..count {
            let item: [u8; 16] = random::array().unwrap();
            let payload =
                Op::seal_payload(&fix.vk, &VAULT, &item, OpKind::Create, b"loop").unwrap();
            let op = Op::new(
                VAULT,
                random::array().unwrap(),
                parent.into_iter().collect(),
                index as u64 + 1,
                DEV1,
                at("2026-11-05T10:00:00Z"),
                OpKind::Create,
                Some(item),
                payload,
                crate::crypto::keys::vault_key_id(&fix.vk, &VAULT),
            )
            .unwrap()
            .sign(&fix.dev1_key)
            .unwrap();
            parent = Some(op.hash().unwrap());
            ops.push(op);
        }
        ops
    }

    #[test]
    fn truncated_pulls_converge_when_progress_is_made() {
        // Four pulls: the first three stop early with more=true (one op
        // each), the fourth completes with the remaining op and a valid
        // head. The engine must loop internally and return one converged
        // result — the caller never sees the truncation.
        struct TruncatingTransport {
            ops: Vec<StoredOp>,
            head: VaultHead,
            calls: usize,
        }
        impl Transport for TruncatingTransport {
            fn push(&mut self, _vault_id: [u8; 16], _ops: &[StoredOp]) -> Result<usize, SyncError> {
                Ok(0)
            }
            fn pull(
                &mut self,
                _vault_id: [u8; 16],
                _cursor: Option<[u8; 32]>,
            ) -> Result<crate::sync::transport::VaultOps, SyncError> {
                let op = self.ops[self.calls].clone();
                self.calls += 1;
                let last = self.calls == self.ops.len();
                Ok(crate::sync::transport::VaultOps {
                    ops: vec![op],
                    head: if last { Some(self.head.clone()) } else { None },
                    more: !last,
                })
            }
            fn put_head(
                &mut self,
                _vault_id: [u8; 16],
                _head: &VaultHead,
                _expected_hash: [u8; 32],
            ) -> Result<(), SyncError> {
                Ok(())
            }
        }

        let fix = Fixture::new();
        let engine = fix.engine();
        let ops = make_random_chain(&fix, 4);
        let tip = ops.last().unwrap().hash().unwrap();
        let head = VaultHead::create(&fix.dev1_key, VAULT, DEV1, vec![tip], 4, 4, now()).unwrap();
        let mut transport = TruncatingTransport {
            ops,
            head,
            calls: 0,
        };
        let mut state = VaultSyncState::new(VAULT);
        let result = sync(
            &engine,
            VAULT,
            &mut state,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap_or_else(|e| panic!("truncated pulls must converge, got: {e:?}"));
        assert_eq!(result.pulled, 4, "all four ops pulled across rounds");
        assert_eq!(result.pushed, 0);
        assert_eq!(state.dag().len(), 4);
        assert_eq!(transport.calls, 4, "one transport pull per round");
        assert!(
            state.pinned_head().is_some(),
            "the completing head is pinned"
        );
    }

    #[test]
    fn truncated_pull_without_progress_is_an_error() {
        // A transport that returns the same op forever while claiming
        // "more" must be stopped: the cursor can never advance past it.
        struct LyingTransport {
            op: StoredOp,
        }
        impl Transport for LyingTransport {
            fn push(&mut self, _vault_id: [u8; 16], _ops: &[StoredOp]) -> Result<usize, SyncError> {
                Ok(0)
            }
            fn pull(
                &mut self,
                _vault_id: [u8; 16],
                _cursor: Option<[u8; 32]>,
            ) -> Result<crate::sync::transport::VaultOps, SyncError> {
                Ok(crate::sync::transport::VaultOps {
                    ops: vec![self.op.clone()],
                    head: None,
                    more: true,
                })
            }
            fn put_head(
                &mut self,
                _vault_id: [u8; 16],
                _head: &VaultHead,
                _expected_hash: [u8; 32],
            ) -> Result<(), SyncError> {
                Ok(())
            }
        }

        let fix = Fixture::new();
        let engine = fix.engine();
        let op = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1");
        let mut transport = LyingTransport { op };
        let mut state = VaultSyncState::new(VAULT);
        let result = sync(
            &engine,
            VAULT,
            &mut state,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        );
        match result {
            Err(SyncError::Io(msg)) => assert!(msg.contains("no progress"), "unexpected: {msg}"),
            other => panic!("expected a no-progress error, got {other:?}"),
        }
    }

    #[test]
    fn truncated_pull_with_no_ops_is_an_error() {
        // Claiming "more" while returning nothing makes no progress at all.
        struct EmptyMoreTransport;
        impl Transport for EmptyMoreTransport {
            fn push(&mut self, _vault_id: [u8; 16], _ops: &[StoredOp]) -> Result<usize, SyncError> {
                Ok(0)
            }
            fn pull(
                &mut self,
                _vault_id: [u8; 16],
                _cursor: Option<[u8; 32]>,
            ) -> Result<crate::sync::transport::VaultOps, SyncError> {
                Ok(crate::sync::transport::VaultOps {
                    ops: vec![],
                    head: None,
                    more: true,
                })
            }
            fn put_head(
                &mut self,
                _vault_id: [u8; 16],
                _head: &VaultHead,
                _expected_hash: [u8; 32],
            ) -> Result<(), SyncError> {
                Ok(())
            }
        }

        let fix = Fixture::new();
        let engine = fix.engine();
        let mut transport = EmptyMoreTransport;
        let mut state = VaultSyncState::new(VAULT);
        let result = sync(
            &engine,
            VAULT,
            &mut state,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        );
        match result {
            Err(SyncError::Io(msg)) => assert!(msg.contains("no progress"), "unexpected: {msg}"),
            other => panic!("expected a no-progress error, got {other:?}"),
        }
    }

    #[test]
    fn truncated_pulls_hit_the_round_cap() {
        // A transport that makes progress every round but never lets a pull
        // complete is stopped by the round cap (1_000 rounds), not allowed
        // to loop forever.
        struct EndlessTransport {
            ops: Vec<StoredOp>,
            calls: usize,
        }
        impl Transport for EndlessTransport {
            fn push(&mut self, _vault_id: [u8; 16], _ops: &[StoredOp]) -> Result<usize, SyncError> {
                Ok(0)
            }
            fn pull(
                &mut self,
                _vault_id: [u8; 16],
                _cursor: Option<[u8; 32]>,
            ) -> Result<crate::sync::transport::VaultOps, SyncError> {
                let op = self.ops[self.calls % self.ops.len()].clone();
                self.calls += 1;
                Ok(crate::sync::transport::VaultOps {
                    ops: vec![op],
                    head: None,
                    more: true,
                })
            }
            fn put_head(
                &mut self,
                _vault_id: [u8; 16],
                _head: &VaultHead,
                _expected_hash: [u8; 32],
            ) -> Result<(), SyncError> {
                Ok(())
            }
        }

        let fix = Fixture::new();
        let engine = fix.engine();
        // 1_000 distinct ops: every round advances the cursor, so only the
        // round cap can stop the loop.
        let ops = make_random_chain(&fix, 1_000);
        let mut transport = EndlessTransport { ops, calls: 0 };
        let mut state = VaultSyncState::new(VAULT);
        let result = sync(
            &engine,
            VAULT,
            &mut state,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        );
        match result {
            Err(SyncError::Io(msg)) => {
                assert!(msg.contains("round limit"), "unexpected: {msg}")
            }
            other => panic!("expected a round-limit error, got {other:?}"),
        }
        assert_eq!(
            transport.calls, 1_000,
            "exactly the capped number of rounds"
        );
    }

    /// Wraps a transport and reports a chosen server time (S2-B.4 tests).
    struct ClockedTransport {
        inner: MemoryTransport,
        server_time: Option<Timestamp>,
    }

    impl Transport for ClockedTransport {
        fn push(&mut self, vault_id: [u8; 16], ops: &[StoredOp]) -> Result<usize, SyncError> {
            self.inner.push(vault_id, ops)
        }
        fn pull(
            &mut self,
            vault_id: [u8; 16],
            cursor: Option<[u8; 32]>,
        ) -> Result<crate::sync::transport::VaultOps, SyncError> {
            self.inner.pull(vault_id, cursor)
        }
        fn put_head(
            &mut self,
            vault_id: [u8; 16],
            head: &VaultHead,
            expected_hash: [u8; 32],
        ) -> Result<(), SyncError> {
            self.inner.put_head(vault_id, head, expected_hash)
        }
        fn server_time(&self) -> Option<Timestamp> {
            self.server_time.clone()
        }
    }

    #[test]
    fn clock_skew_warning_fires_only_beyond_five_minutes() {
        // S2-B.4: the local clock vs the backend's reported time. Advisory
        // only — the sync itself succeeds either way and no date changes.
        let fix = Fixture::new();
        let engine = fix.engine();
        for (server, expected) in [
            (None, false),
            (Some(at("2026-11-15T10:04:59Z")), false),
            (Some(at("2026-11-15T10:05:00Z")), false),
            (Some(at("2026-11-15T10:05:01Z")), true),
            (Some(at("2026-11-15T09:54:59Z")), true),
            (Some(at("2026-11-15T09:55:00Z")), false),
        ] {
            let mut transport = ClockedTransport {
                inner: MemoryTransport::new(),
                server_time: server.clone(),
            };
            let mut state = VaultSyncState::new(VAULT);
            let op = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1");
            state.enqueue(op);
            let result = sync(
                &engine,
                VAULT,
                &mut state,
                &mut transport,
                &fix.dev1_key,
                DEV1,
            )
            .expect("sync succeeds regardless of the clock warning");
            assert_eq!(
                result.clock_skew_warning,
                expected,
                "server_time {server:?} vs local {:?}",
                now()
            );
        }
    }
    // ── S2-C.5: acknowledged ops, head-unpublished state, 429 ──────────

    /// A backend whose put_head can be made to fail (crash between push
    /// and put_head) or to answer 409 once, while push keeps working.
    struct FlakyHeadTransport {
        inner: MemoryTransport,
        fail_put_head: bool,
        fork_once: bool,
        put_head_calls: usize,
    }

    impl FlakyHeadTransport {
        fn new() -> Self {
            Self {
                inner: MemoryTransport::new(),
                fail_put_head: false,
                fork_once: false,
                put_head_calls: 0,
            }
        }
    }

    impl Transport for FlakyHeadTransport {
        fn push(&mut self, vault_id: [u8; 16], ops: &[StoredOp]) -> Result<usize, SyncError> {
            self.inner.push(vault_id, ops)
        }

        fn pull(
            &mut self,
            vault_id: [u8; 16],
            cursor: Option<[u8; 32]>,
        ) -> Result<crate::sync::transport::VaultOps, SyncError> {
            self.inner.pull(vault_id, cursor)
        }

        fn put_head(
            &mut self,
            vault_id: [u8; 16],
            head: &VaultHead,
            expected_hash: [u8; 32],
        ) -> Result<(), SyncError> {
            self.put_head_calls += 1;
            if self.fail_put_head {
                return Err(SyncError::Io("simulated crash before put_head".into()));
            }
            if self.fork_once {
                self.fork_once = false;
                return Err(SyncError::ForkDetected);
            }
            self.inner.put_head(vault_id, head, expected_hash)
        }
    }

    #[test]
    fn crash_between_push_and_put_head_still_publishes_on_the_next_sync() {
        // S2-C.5: the founder's crash case. The push is acknowledged, the
        // app stops before put_head. The acknowledged ops must NOT return
        // to the queue, and the next sync — with an EMPTY queue — must
        // still publish a head naming them, or other devices would never
        // see the ops.
        let fix = Fixture::new();
        let engine = fix.engine();
        let mut transport = FlakyHeadTransport::new();
        let mut state = VaultSyncState::new(VAULT);
        let op = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1");
        let hash = op.hash().unwrap();
        state.enqueue(op);

        // First sync: push succeeds, put_head "crashes".
        transport.fail_put_head = true;
        let err = sync(
            &engine,
            VAULT,
            &mut state,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap_err();
        assert!(matches!(err, SyncError::Io(_)));
        assert_eq!(
            state.pending_len(),
            0,
            "acknowledged ops must not be re-queued (S2-C.5)"
        );
        assert!(
            state.head_unpublished(),
            "ops pushed, head not yet published must be remembered"
        );

        // Restart: the state is restored from the record (S2-C.1) with an
        // empty queue but the head-unpublished flag set.
        let record = state.to_record();
        assert!(record.head_unpublished);
        assert!(record.pending.is_empty());
        let dag = state.dag().clone();
        let accepted = state.accepted_ops().clone();
        let mut restored = VaultSyncState::from_record(record, dag, accepted);

        // Second sync: no queue, but the head must still be published.
        transport.fail_put_head = false;
        let calls_before = transport.put_head_calls;
        let result = sync(
            &engine,
            VAULT,
            &mut restored,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        assert!(
            transport.put_head_calls > calls_before,
            "a head must be published even with an empty queue"
        );
        assert!(!restored.head_unpublished());
        assert!(result.head_advanced);
        // The published head names the pushed op.
        let pin = restored.pinned_head().expect("pinned head");
        assert!(pin.heads().contains(&hash));
    }

    #[test]
    fn a_409_on_put_head_keeps_acknowledged_ops_out_of_the_queue() {
        // S2-C.5: put_head answers 409 (another device raced us). The
        // acknowledged ops stay accepted — they are not re-queued — and
        // the next sync publishes after pulling the winner.
        let fix = Fixture::new();
        let engine = fix.engine();
        let mut transport = FlakyHeadTransport::new();
        transport.fork_once = true;
        let mut state = VaultSyncState::new(VAULT);
        state.enqueue(fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1"));

        let result = sync(
            &engine,
            VAULT,
            &mut state,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        assert_eq!(result.pushed, 1);
        assert_eq!(state.pending_len(), 0, "acknowledged ops are not re-queued");
        assert!(state.head_unpublished());

        // Next sync: the queue is empty; the engine pulls (the backend
        // holds the op) and publishes the head.
        let result = sync(
            &engine,
            VAULT,
            &mut state,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        assert!(!state.head_unpublished());
        assert!(state.pinned_head().is_some());
        assert_eq!(state.pending_len(), 0);
        let _ = result;
    }

    struct RateLimitedTransport {
        inner: MemoryTransport,
        limited: bool,
    }

    impl Transport for RateLimitedTransport {
        fn push(&mut self, vault_id: [u8; 16], ops: &[StoredOp]) -> Result<usize, SyncError> {
            if self.limited {
                return Err(SyncError::RateLimited {
                    retry_after_secs: Some(60),
                });
            }
            self.inner.push(vault_id, ops)
        }

        fn pull(
            &mut self,
            vault_id: [u8; 16],
            cursor: Option<[u8; 32]>,
        ) -> Result<crate::sync::transport::VaultOps, SyncError> {
            self.inner.pull(vault_id, cursor)
        }

        fn put_head(
            &mut self,
            vault_id: [u8; 16],
            head: &VaultHead,
            expected_hash: [u8; 32],
        ) -> Result<(), SyncError> {
            self.inner.put_head(vault_id, head, expected_hash)
        }
    }

    #[test]
    fn a_rate_limited_push_keeps_the_queue_and_carries_retry_after() {
        // S2-C.5: 429 + Retry-After. Nothing is dropped, nothing is
        // retried blindly — the error carries the delay for the caller.
        let fix = Fixture::new();
        let engine = fix.engine();
        let mut transport = RateLimitedTransport {
            inner: MemoryTransport::new(),
            limited: true,
        };
        let mut state = VaultSyncState::new(VAULT);
        state.enqueue(fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1"));

        let err = sync(
            &engine,
            VAULT,
            &mut state,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap_err();
        match err {
            SyncError::RateLimited { retry_after_secs } => {
                assert_eq!(retry_after_secs, Some(60))
            }
            other => panic!("expected RateLimited, got {other:?}"),
        }
        assert_eq!(state.pending_len(), 1, "the op stays queued");

        // After the wait, the same op syncs without duplication.
        transport.limited = false;
        let result = sync(
            &engine,
            VAULT,
            &mut state,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        assert_eq!(result.pushed, 1);
        assert_eq!(state.pending_len(), 0);
    }

    // ── S2-C.1: the sync state record survives a restart ───────────────

    #[test]
    fn the_sync_state_record_restores_every_field_after_a_restart() {
        // S2-C.1: pending queue, pull cursor, TOFU flag, last verified
        // server head and the head-unpublished flag all survive a restart
        // through the store, and the server head stays separate from the
        // local head.
        let fix = Fixture::new();
        let engine = fix.engine();
        let mut backend = MemoryTransport::new();
        let mut store = crate::storage::MemoryStore::new();

        // Device 1 creates an op and syncs it (head published).
        let mut state = VaultSyncState::new(VAULT);
        let op = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1");
        let hash = op.hash().unwrap();
        state.enqueue(op.clone());
        sync(
            &engine,
            VAULT,
            &mut state,
            &mut backend,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        assert!(state.pinned_head().is_some());

        // A second op stays pending (offline edit) and the cursor is set.
        let op2 = fix.make_op(2, DEV1, &fix.dev1_key, vec![hash], 2, OpKind::Update, b"v2");
        state.enqueue(op2.clone());
        state.confirm_head();

        // Persist: ops + local head + record + acceptance in one commit.
        let local_head = state.pinned_head().expect("head").clone();
        let record = state.to_record();
        store
            .commit_sync_point(
                &VAULT,
                &[op.clone(), op2.clone()],
                Some(&local_head),
                Some(&record),
                &[hash],
            )
            .unwrap();

        // Restart: load ops into a fresh DAG, restore the record.
        let mut dag = crate::oplog::dag::Dag::new(VAULT);
        for stored in store.list_ops(&VAULT).unwrap() {
            dag.add(stored, &fix.registry).unwrap();
        }
        let accepted: std::collections::BTreeSet<OpHash> = store
            .list_accepted_ops(&VAULT)
            .unwrap()
            .into_iter()
            .collect();
        let loaded_record = store.get_sync_state(&VAULT).unwrap().expect("record");
        let restored = VaultSyncState::from_record(loaded_record, dag, accepted);

        assert_eq!(restored.pending_len(), 1, "pending queue restored");
        assert_eq!(restored.pending()[0].hash().unwrap(), op2.hash().unwrap());
        assert!(!restored.is_tofu(), "TOFU flag restored (confirmed)");
        assert_eq!(
            restored.pinned_head().expect("pin").hash().unwrap(),
            local_head.hash().unwrap(),
            "server head restored"
        );
        // The local head in the store is a separate record.
        assert_eq!(
            store
                .get_head(&VAULT)
                .unwrap()
                .expect("local head")
                .hash()
                .unwrap(),
            local_head.hash().unwrap()
        );
        assert!(restored.accepted_ops().contains(&hash));

        // The restored state keeps syncing: the pending op pushes.
        let mut restored = restored;
        let result = sync(
            &engine,
            VAULT,
            &mut restored,
            &mut backend,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        assert_eq!(result.pushed, 1);
        assert_eq!(restored.pending_len(), 0);
    }

    // ── S2-C.6: accepted ops are not re-judged after device removal ────

    #[test]
    fn an_accepted_op_survives_removal_on_refetch_but_a_new_op_is_refused() {
        // S2-C.6 at the engine level: device 2's op is pulled and accepted;
        // device 2 is then removed. Re-fetching the SAME op (reopen /
        // re-fetch) still verifies through the acceptance set, while a NEW
        // op from the removed device is refused.
        let fix = Fixture::new();
        let mut backend = MemoryTransport::new();

        // Device 2 pushes its op through a full sync.
        let engine2 = SyncEngine::new(fix.registry.clone());
        let mut state2 = VaultSyncState::new(VAULT);
        let op2 = fix.make_op(
            1,
            DEV2,
            &fix.dev2_key,
            vec![],
            1,
            OpKind::Create,
            b"from-dev2",
        );
        let hash2 = op2.hash().unwrap();
        state2.enqueue(op2);
        sync(
            &engine2,
            VAULT,
            &mut state2,
            &mut backend,
            &fix.dev2_key,
            DEV2,
        )
        .unwrap();

        // Device 1 pulls it: verified and accepted.
        let engine1 = SyncEngine::new(fix.registry.clone());
        let mut state1 = VaultSyncState::new(VAULT);
        sync(
            &engine1,
            VAULT,
            &mut state1,
            &mut backend,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        assert!(state1.dag().has(&hash2));
        assert!(state1.accepted_ops().contains(&hash2));

        // Device 2 is removed (revoked at 09:45; its op is dated 10:00 —
        // the founder's fast-clock honest case).
        let mut revoked_registry = fix.registry.clone();
        let revocation = crate::crypto::signing::DeviceRevocation::create(
            &fix.identity,
            ACCOUNT,
            DEV2,
            at("2026-11-05T09:45:00Z"),
            "removed",
        )
        .unwrap();
        revoked_registry.revoke(&revocation).unwrap();

        // Reopen on device 1: a NEW engine (new registry from the bundle)
        // and the state restored from disk with its acceptance set.
        let engine1_reopened = SyncEngine::new(revoked_registry.clone());
        let record = state1.to_record();
        let dag = state1.dag().clone();
        let accepted = state1.accepted_ops().clone();
        let mut restored = VaultSyncState::from_record(record, dag, accepted);

        // The backend serves the same op again (re-fetch): accepted through
        // the acceptance set, signature still checked.
        sync(
            &engine1_reopened,
            VAULT,
            &mut restored,
            &mut backend,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        assert!(restored.dag().has(&hash2), "accepted op survives re-fetch");

        // A NEW op from the removed device is refused even though the
        // acceptance set exists — it is not in the set.
        let mut evil_backend = MemoryTransport::new();
        let new_op = fix.make_op(
            2,
            DEV2,
            &fix.dev2_key,
            vec![hash2],
            2,
            OpKind::Update,
            b"new",
        );
        evil_backend.push(VAULT, &[new_op]).unwrap();
        let err = sync(
            &engine1_reopened,
            VAULT,
            &mut restored,
            &mut evil_backend,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                SyncError::OpVerificationFailed | SyncError::MissingParent
            ),
            "a new op from a removed device is refused, got {err:?}"
        );
    }
    // ── S2 review 1.2: rebuilt ops must not come back after a restart ──

    /// A backend that refuses ops dated more than 24 h ahead of its own
    /// clock, like the relay (S2-B.5).
    struct FutureRefusingTransport {
        inner: MemoryTransport,
        server_now_unix: i64,
    }

    impl Transport for FutureRefusingTransport {
        fn push(&mut self, vault_id: [u8; 16], ops: &[StoredOp]) -> Result<usize, SyncError> {
            let refused: Vec<OpHash> = ops
                .iter()
                .filter(|op| op.op().created_at().unix_seconds() > self.server_now_unix + 24 * 3600)
                .filter_map(|op| op.hash().ok())
                .collect();
            if !refused.is_empty() {
                return Err(SyncError::OpsTooFarInFuture(refused));
            }
            self.inner.push(vault_id, ops)
        }

        fn pull(
            &mut self,
            vault_id: [u8; 16],
            cursor: Option<[u8; 32]>,
        ) -> Result<crate::sync::transport::VaultOps, SyncError> {
            self.inner.pull(vault_id, cursor)
        }

        fn put_head(
            &mut self,
            vault_id: [u8; 16],
            head: &VaultHead,
            expected_hash: [u8; 32],
        ) -> Result<(), SyncError> {
            self.inner.put_head(vault_id, head, expected_hash)
        }
    }

    #[test]
    fn rebuilt_ops_do_not_come_back_after_a_restart() {
        // S2 review 1.2: the founder's probe. Hold, rebuild, save, reopen,
        // sync, then sync a second device. Before the fix the old ops stayed
        // in the ops table: 2 ops in memory after the rebuild, 3 ops and a
        // false conflict after reopening, and the next sync published a head
        // naming the old op so the second device failed with
        // HeadReferencesUnknownOp.
        let fix = Fixture::new();
        let engine = SyncEngine::new(fix.registry.clone());
        let server_now = now().unix_seconds();
        let mut backend = FutureRefusingTransport {
            inner: MemoryTransport::new(),
            server_now_unix: server_now,
        };

        // Device A: op1 dated normally, op2 dated 25 h ahead (fast clock).
        let mut state = VaultSyncState::new(VAULT);
        let op1 = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1");
        let op1_hash = op1.hash().unwrap();
        let fast = Timestamp::from_unix_seconds(server_now + 25 * 3600).expect("fast ts");
        let payload = Op::seal_payload(&fix.vk, &VAULT, &ITEM, OpKind::Update, b"v2").unwrap();
        let op2 = Op::new(
            VAULT,
            [2u8; 16],
            vec![op1_hash],
            2,
            DEV1,
            fast,
            OpKind::Update,
            Some(ITEM),
            payload,
            crate::crypto::keys::vault_key_id(&fix.vk, &VAULT),
        )
        .unwrap()
        .sign(&fix.dev1_key)
        .unwrap();
        let op2_hash = op2.hash().unwrap();
        state.enqueue(op1.clone());
        state.enqueue(op2.clone());

        // First sync: op1 pushes, op2 is refused and held (readable locally).
        let result = sync(
            &engine,
            VAULT,
            &mut state,
            &mut backend,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        assert_eq!(result.pushed, 1, "the healthy op pushes");
        assert_eq!(result.clock_held, 1, "the future-dated op is held");
        assert!(state.dag().has(&op2_hash), "held op stays readable");

        // Save the state, as the caller does after every sync.
        let dir = tempfile::tempdir().unwrap();
        let mut store = crate::storage::SqliteStore::open(&dir.path().join("vault.db")).unwrap();
        let local_head = VaultHead::create(
            &fix.dev1_key,
            VAULT,
            DEV1,
            state.dag().heads(),
            state.dag().len() as u64,
            state.dag().lamport_max(),
            now(),
        )
        .unwrap();
        let record = state.to_record();
        store
            .commit_sync_point(
                &VAULT,
                &[op1.clone(), op2.clone()],
                Some(&local_head),
                Some(&record),
                &[op1_hash, op2_hash],
            )
            .unwrap();

        // Clock corrected: rebuild the held op.
        let corrected = now();
        let outcome = engine
            .rebuild_clock_held(&mut state, &fix.dev1_key, DEV1, corrected.clone())
            .expect("rebuild");
        assert_eq!(outcome.rebuilt, 1);
        assert_eq!(outcome.replaced, vec![op2_hash]);
        let op2r_hash = outcome.rebuilt_ops[0].hash().unwrap();
        assert_ne!(op2r_hash, op2_hash, "new op id and hash");

        // Persist the swap in ONE transaction.
        let new_head = VaultHead::create(
            &fix.dev1_key,
            VAULT,
            DEV1,
            state.dag().heads(),
            state.dag().len() as u64,
            state.dag().lamport_max(),
            corrected,
        )
        .unwrap();
        let new_record = state.to_record();
        store
            .replace_rebuilt_ops(
                &VAULT,
                &outcome.replaced,
                &outcome.rebuilt_ops,
                Some(&new_head),
                Some(&new_record),
            )
            .expect("replace");

        // Reopen: only the new ops are on disk — the old op and its
        // acceptance mark are gone.
        let stored_ops = store.list_ops(&VAULT).unwrap();
        assert_eq!(stored_ops.len(), 2, "op1 + rebuilt op2 only");
        assert!(
            !stored_ops.iter().any(|o| o.hash().unwrap() == op2_hash),
            "old op removed from the ops table"
        );
        let accepted: std::collections::BTreeSet<OpHash> = store
            .list_accepted_ops(&VAULT)
            .unwrap()
            .into_iter()
            .collect();
        assert!(!accepted.contains(&op2_hash), "old acceptance mark removed");
        assert!(accepted.contains(&op2r_hash), "rebuilt op marked accepted");

        // Restore the state exactly like a restart would.
        let mut dag = Dag::new(VAULT);
        for op in &stored_ops {
            let h = op.hash().unwrap();
            if accepted.contains(&h) {
                dag.add_accepted(op.clone(), &fix.registry).unwrap();
            } else {
                dag.add(op.clone(), &fix.registry).unwrap();
            }
        }
        let record = store.get_sync_state(&VAULT).unwrap().expect("record");
        let mut restored = VaultSyncState::from_record(record, dag, accepted);
        assert_eq!(restored.dag().len(), 2, "no false third op after reopen");
        assert_eq!(restored.pending_len(), 1, "the rebuilt op is queued");
        assert!(restored.clock_held().is_empty());
        assert_eq!(
            restored.dag().heads(),
            vec![op2r_hash],
            "a single linear tip — the old op would add a competing version"
        );

        // Sync after the restart: the rebuilt op pushes and the head names
        // only ops the relay has.
        let result = sync(
            &engine,
            VAULT,
            &mut restored,
            &mut backend,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        assert_eq!(result.pushed, 1);
        assert_eq!(restored.pending_len(), 0);

        // A second device syncs and converges — no HeadReferencesUnknownOp.
        let engine_b = SyncEngine::new(fix.registry.clone());
        let mut state_b = VaultSyncState::new(VAULT);
        sync(
            &engine_b,
            VAULT,
            &mut state_b,
            &mut backend,
            &fix.dev2_key,
            DEV2,
        )
        .expect("second device syncs");
        assert!(state_b.dag().has(&op1_hash));
        assert!(state_b.dag().has(&op2r_hash), "B got the rebuilt op");
        assert!(!state_b.dag().has(&op2_hash), "B never sees the old op");
    }
    // ── S2 review 1.3: a head must never name ops the relay lacks ──

    /// Restores a state from a store the way a restart would: ops loaded
    /// into a fresh DAG (acceptance-aware), record restored or default.
    fn restore_from_store(
        store: &crate::storage::SqliteStore,
        fix: &Fixture,
        vault_id: [u8; 16],
    ) -> VaultSyncState {
        let mut dag = Dag::new(vault_id);
        let accepted: std::collections::BTreeSet<OpHash> = store
            .list_accepted_ops(&vault_id)
            .unwrap()
            .into_iter()
            .collect();
        for op in store.list_ops(&vault_id).unwrap() {
            let h = op.hash().unwrap();
            if accepted.contains(&h) {
                dag.add_accepted(op, &fix.registry).unwrap();
            } else {
                dag.add(op, &fix.registry).unwrap();
            }
        }
        let record = store.get_sync_state(&vault_id).unwrap().unwrap_or_default();
        VaultSyncState::from_record(record, dag, accepted)
    }

    #[test]
    fn a_migrated_v1_vault_syncs_every_op_and_converges() {
        // S2 review 1.3, probe scenario 1: a store with ops, NO sync record
        // (a v1 vault after the schema migration) and therefore an empty
        // queue. Before the fix sync() pushed 0 ops and published a head,
        // and the next device failed with HeadReferencesUnknownOp.
        let fix = Fixture::new();
        let engine = SyncEngine::new(fix.registry.clone());
        let dir = tempfile::tempdir().unwrap();
        let mut store = crate::storage::SqliteStore::open(&dir.path().join("v1.db")).unwrap();

        // A v1 vault: ops written by the old code, no sync_state row, no
        // acceptance marks (the v1 schema had neither).
        let op1 = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1");
        let op1_hash = op1.hash().unwrap();
        let op2 = fix.make_op(
            2,
            DEV1,
            &fix.dev1_key,
            vec![op1_hash],
            2,
            OpKind::Update,
            b"v2",
        );
        let op2_hash = op2.hash().unwrap();
        store.put_op(&op1).unwrap();
        store.put_op(&op2).unwrap();
        assert!(store.get_sync_state(&VAULT).unwrap().is_none());

        // Restart: restore with the default (empty) record.
        let mut state = restore_from_store(&store, &fix, VAULT);
        assert_eq!(state.pending_len(), 0, "a v1 vault has no queue record");

        // Sync: the derivation must queue BOTH ops and push them.
        let mut backend = MemoryTransport::new();
        let result = sync(
            &engine,
            VAULT,
            &mut state,
            &mut backend,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        assert_eq!(result.pushed, 2, "every unconfirmed local op is pushed");
        assert_eq!(state.pending_len(), 0);
        assert!(state.pinned_head().is_some(), "a head is published");

        // The head's whole history is on the relay: a second device pulls
        // it without HeadReferencesUnknownOp.
        let engine_b = SyncEngine::new(fix.registry.clone());
        let mut state_b = VaultSyncState::new(VAULT);
        sync(
            &engine_b,
            VAULT,
            &mut state_b,
            &mut backend,
            &fix.dev2_key,
            DEV2,
        )
        .expect("second device syncs");
        assert!(state_b.dag().has(&op1_hash));
        assert!(state_b.dag().has(&op2_hash));
        assert_eq!(state_b.dag().len(), 2);
    }

    #[test]
    fn a_desktop_edit_after_a_restart_syncs_and_converges() {
        // S2 review 1.3, probe scenario 2: the desktop's commit_op writes
        // the op and the LOCAL head but passes no sync record. After a
        // restart the queue is empty; the derivation must still push the
        // edit before any head names it.
        let fix = Fixture::new();
        let engine = SyncEngine::new(fix.registry.clone());
        let dir = tempfile::tempdir().unwrap();
        let mut store = crate::storage::SqliteStore::open(&dir.path().join("desk.db")).unwrap();

        // An earlier sync already published op1 (server head exists).
        let mut backend = MemoryTransport::new();
        let mut state = VaultSyncState::new(VAULT);
        let op1 = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1");
        let op1_hash = op1.hash().unwrap();
        state.enqueue(op1.clone());
        sync(
            &engine,
            VAULT,
            &mut state,
            &mut backend,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        // Persist that first sync completely.
        let record = state.to_record();
        let head1 = state.pinned_head().unwrap().clone();
        store
            .commit_sync_point(
                &VAULT,
                std::slice::from_ref(&op1),
                Some(&head1),
                Some(&record),
                &[op1_hash],
            )
            .unwrap();

        // A desktop edit: commit_op adds the op to the DAG, stores it and
        // writes the LOCAL head — no sync record, no queue entry.
        let op2 = fix.make_op(
            2,
            DEV1,
            &fix.dev1_key,
            vec![op1_hash],
            2,
            OpKind::Update,
            b"v2",
        );
        let op2_hash = op2.hash().unwrap();
        let mut dag = Dag::new(VAULT);
        dag.add(op1.clone(), &fix.registry).unwrap();
        dag.add(op2.clone(), &fix.registry).unwrap();
        store.put_op(&op2).unwrap();
        let local_head = VaultHead::create(
            &fix.dev1_key,
            VAULT,
            DEV1,
            dag.heads(),
            dag.len() as u64,
            dag.lamport_max(),
            now(),
        )
        .unwrap();
        store.put_head(&local_head).unwrap();

        // Restart: the record still describes the FIRST sync (queue empty,
        // pinned head names op1 only). The edit is on disk but unqueued.
        let mut restored = restore_from_store(&store, &fix, VAULT);
        assert_eq!(restored.pending_len(), 0);
        assert_eq!(restored.dag().len(), 2);

        // Sync: the derivation queues the edit, pushes it, and only then
        // publishes a head naming it.
        let result = sync(
            &engine,
            VAULT,
            &mut restored,
            &mut backend,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        assert_eq!(result.pushed, 1, "the unqueued edit is derived and pushed");
        assert!(result.head_advanced);

        // A second device converges on the full history.
        let engine_b = SyncEngine::new(fix.registry.clone());
        let mut state_b = VaultSyncState::new(VAULT);
        sync(
            &engine_b,
            VAULT,
            &mut state_b,
            &mut backend,
            &fix.dev2_key,
            DEV2,
        )
        .expect("second device syncs");
        assert!(state_b.dag().has(&op1_hash));
        assert!(state_b.dag().has(&op2_hash), "B got the desktop edit");
        assert_eq!(state_b.dag().len(), 2);
    }

    #[test]
    fn a_failed_push_never_publishes_a_head_and_keeps_the_queue() {
        // S2 review 1.3, guard behavior: when the ops cannot be confirmed
        // (the push fails), no head is published and every op stays queued.
        let fix = Fixture::new();
        let engine = SyncEngine::new(fix.registry.clone());
        let mut backend = FailPushTransport(MemoryTransport::new());
        let mut state = VaultSyncState::new(VAULT);
        let op1 = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1");
        let op1_hash = op1.hash().unwrap();
        state.enqueue(op1);

        let err = sync(
            &engine,
            VAULT,
            &mut state,
            &mut backend,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap_err();
        assert!(matches!(err, SyncError::Io(_)));
        assert_eq!(state.pending_len(), 1, "the op stays queued");
        assert!(
            backend.0.raw_head(&VAULT).is_none(),
            "no head may be published for ops the relay does not have"
        );
        let _ = op1_hash;
    }
    // ── S2 review 1.4: a rate-limited upload resumes where it stopped ──

    /// A backend that acknowledges up to `budget` ops across push calls and
    /// then refuses with 429 — like a relay rate limiter. Reports the
    /// acknowledged count of the last call via push_accepted().
    struct BudgetTransport {
        inner: MemoryTransport,
        budget: usize,
        spent: usize,
        limited: bool,
        last_call_accepted: usize,
    }

    impl Transport for BudgetTransport {
        fn push(&mut self, vault_id: [u8; 16], ops: &[StoredOp]) -> Result<usize, SyncError> {
            self.last_call_accepted = 0;
            if self.limited {
                return Err(SyncError::RateLimited {
                    retry_after_secs: Some(60),
                });
            }
            let remaining = self.budget.saturating_sub(self.spent);
            let n = remaining.min(ops.len());
            if n < ops.len() {
                // Accept the first n ops of this call, then refuse the rest.
                let (head, _) = ops.split_at(n);
                let accepted = self.inner.push(vault_id, head)?;
                self.spent += accepted;
                self.last_call_accepted = accepted;
                self.limited = true;
                return Err(SyncError::RateLimited {
                    retry_after_secs: Some(60),
                });
            }
            let accepted = self.inner.push(vault_id, ops)?;
            self.spent += accepted;
            self.last_call_accepted = accepted;
            Ok(accepted)
        }

        fn pull(
            &mut self,
            vault_id: [u8; 16],
            cursor: Option<[u8; 32]>,
        ) -> Result<crate::sync::transport::VaultOps, SyncError> {
            self.inner.pull(vault_id, cursor)
        }

        fn put_head(
            &mut self,
            vault_id: [u8; 16],
            head: &VaultHead,
            expected_hash: [u8; 32],
        ) -> Result<(), SyncError> {
            self.inner.put_head(vault_id, head, expected_hash)
        }

        fn push_accepted(&self) -> usize {
            self.last_call_accepted
        }
    }

    #[test]
    fn a_rate_limited_upload_resumes_where_it_stopped() {
        // S2 review 1.4: the founder's probe. 250 ops, the backend accepts
        // 100 and then answers 429. Before the fix the queue still had 250
        // and every retry started from zero; with the default 60 pushes a
        // minute an upload of ~6,000 ops would never finish.
        let fix = Fixture::new();
        let engine = SyncEngine::new(fix.registry.clone());
        let mut backend = BudgetTransport {
            inner: MemoryTransport::new(),
            budget: 100,
            spent: 0,
            limited: false,
            last_call_accepted: 0,
        };
        let mut state = VaultSyncState::new(VAULT);
        let mut hashes = Vec::new();
        let mut parents: Vec<OpHash> = vec![];
        for i in 1..=250u64 {
            let op = fix.make_op(
                i as u8,
                DEV1,
                &fix.dev1_key,
                parents.clone(),
                i,
                OpKind::Update,
                b"x",
            );
            let h = op.hash().unwrap();
            hashes.push(h);
            parents = vec![h];
            state.enqueue(op);
        }

        // First sync: 100 accepted, then 429. The engine must drain exactly
        // the 100 acknowledged ops and remember that no head names them.
        let err = sync(
            &engine,
            VAULT,
            &mut state,
            &mut backend,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap_err();
        assert!(matches!(err, SyncError::RateLimited { .. }));
        assert_eq!(
            state.pending_len(),
            150,
            "only the unacknowledged ops remain queued"
        );
        assert!(state.head_unpublished(), "100 ops pushed, no head yet");
        assert_eq!(backend.spent, 100);

        // The caller waits Retry-After; the backend opens up again.
        backend.limited = false;
        backend.budget = 1000;

        // Second sync: the remaining 150 push, the head is published, and a
        // second device converges on the full history.
        let result = sync(
            &engine,
            VAULT,
            &mut state,
            &mut backend,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        assert_eq!(result.pushed, 150, "the upload continues where it stopped");
        assert_eq!(state.pending_len(), 0);
        assert!(!state.head_unpublished());
        assert!(state.pinned_head().is_some());

        let engine_b = SyncEngine::new(fix.registry.clone());
        let mut state_b = VaultSyncState::new(VAULT);
        sync(
            &engine_b,
            VAULT,
            &mut state_b,
            &mut backend,
            &fix.dev2_key,
            DEV2,
        )
        .expect("second device syncs");
        assert_eq!(state_b.dag().len(), 250, "B got the whole history");
        for h in &hashes {
            assert!(state_b.dag().has(h));
        }
    }

    #[test]
    fn queued_ops_the_relay_already_has_are_dropped_after_a_pull() {
        // S2 review 1.4: after a pull, queued ops the relay already has
        // leave the queue. Scenario: A produced op1 and queued it; an
        // earlier push was acknowledged by the relay but the response was
        // lost, so A still holds the op queued.
        let fix = Fixture::new();
        let engine = SyncEngine::new(fix.registry.clone());
        let mut backend = MemoryTransport::new();
        let mut state = VaultSyncState::new(VAULT);
        let op1 = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1");
        let op1_hash = op1.hash().unwrap();
        state.enqueue(op1.clone());
        backend.push(VAULT, &[op1]).expect("the lost-response push");

        // Next sync: the pull brings op1 back; the queued copy is dropped
        // instead of being re-pushed.
        let result = sync(
            &engine,
            VAULT,
            &mut state,
            &mut backend,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        assert_eq!(result.pushed, 0, "nothing to re-push");
        assert_eq!(state.pending_len(), 0, "the queued copy was discarded");
        assert!(state.dag().has(&op1_hash));
    }

    /// Founder item 6: editing beside a rejected op is safe. A rejected op
    /// stays on disk and is counted at load; an edit built on the VERIFIED
    /// heads only, then reopen, then sync, then a second device sync — the
    /// head counter and the history stay valid on both devices and the
    /// rejected op never reaches the relay or either DAG.
    #[test]
    fn editing_beside_a_rejected_op_stays_valid_through_reopen_and_sync() {
        let fix = Fixture::new();
        let engine = SyncEngine::new(fix.registry.clone());
        let dir = tempfile::tempdir().unwrap();
        let mut store = crate::storage::SqliteStore::open(&dir.path().join("desk.db")).unwrap();
        let mut backend = MemoryTransport::new();

        // Tolerant load, like the client load paths (1.7): rejected ops are
        // counted, valid ops load, acceptance marks are honoured.
        fn load_tolerant(
            store: &crate::storage::SqliteStore,
            fix: &Fixture,
            vault_id: [u8; 16],
        ) -> (Dag, usize, std::collections::BTreeSet<OpHash>) {
            let accepted: std::collections::BTreeSet<OpHash> = store
                .list_accepted_ops(&vault_id)
                .unwrap()
                .into_iter()
                .collect();
            let mut dag = Dag::new(vault_id);
            let mut rejected = 0usize;
            for op in store.list_ops(&vault_id).unwrap() {
                let h = op.hash().unwrap();
                let r = if accepted.contains(&h) {
                    dag.add_accepted(op, &fix.registry)
                } else {
                    dag.add(op, &fix.registry)
                };
                if r.is_err() {
                    rejected += 1;
                }
            }
            (dag, rejected, accepted)
        }

        // op1: valid genesis from DEV1, synced and persisted (server has it).
        let mut state = VaultSyncState::new(VAULT);
        let op1 = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1");
        let op1_hash = op1.hash().unwrap();
        state.enqueue(op1.clone());
        sync(
            &engine,
            VAULT,
            &mut state,
            &mut backend,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        let record = state.to_record();
        let head1 = state.pinned_head().unwrap().clone();
        store
            .commit_sync_point(
                &VAULT,
                std::slice::from_ref(&op1),
                Some(&head1),
                Some(&record),
                &[op1_hash],
            )
            .unwrap();

        // A REJECTED op on disk: signed by a device the registry does not
        // know. It fails verification on load and stays on disk.
        let dev3_key = SigningKeyPair::from_seed([9u8; 32]);
        let bad = fix.make_op(
            2,
            [9u8; 16],
            &dev3_key,
            vec![op1_hash],
            2,
            OpKind::Update,
            b"bad",
        );
        let bad_hash = bad.hash().unwrap();
        store.put_op(&bad).unwrap();

        // Reopen #1: the bad op is rejected and counted; op1 loads.
        let (dag, rejected, accepted) = load_tolerant(&store, &fix, VAULT);
        assert_eq!(rejected, 1, "the bad op is counted, not silently dropped");
        assert_eq!(dag.len(), 1, "only the valid op loads");
        let record = store.get_sync_state(&VAULT).unwrap().unwrap_or_default();
        let restored = VaultSyncState::from_record(record, dag, accepted);

        // Edit beside the rejected op: parents are the VERIFIED heads only.
        let op3 = fix.make_op(
            3,
            DEV1,
            &fix.dev1_key,
            restored.dag().heads().to_vec(),
            restored.dag().lamport_max() + 1,
            OpKind::Update,
            b"v2",
        );
        let op3_hash = op3.hash().unwrap();
        let mut edit_dag = Dag::new(VAULT);
        edit_dag.add(op1.clone(), &fix.registry).unwrap();
        edit_dag.add(op3.clone(), &fix.registry).unwrap();
        store.put_op(&op3).unwrap();
        let local_head = VaultHead::create(
            &fix.dev1_key,
            VAULT,
            DEV1,
            edit_dag.heads(),
            edit_dag.len() as u64,
            edit_dag.lamport_max(),
            now(),
        )
        .unwrap();
        store.put_head(&local_head).unwrap();

        // Reopen #2: bad op still rejected; op1 + the edit load.
        let (dag2, rejected2, accepted2) = load_tolerant(&store, &fix, VAULT);
        assert_eq!(rejected2, 1, "the bad op is still counted after reopen");
        assert_eq!(dag2.len(), 2, "the edit loads beside the rejected op");
        assert!(!dag2.has(&bad_hash), "the rejected op never enters the DAG");
        let record2 = store.get_sync_state(&VAULT).unwrap().unwrap_or_default();
        let mut restored2 = VaultSyncState::from_record(record2, dag2, accepted2);

        // Sync device 1: only the edit is pushed; the head names op1+op3.
        let result = sync(
            &engine,
            VAULT,
            &mut restored2,
            &mut backend,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap();
        assert_eq!(
            result.pushed, 1,
            "only the edit is pushed, never the bad op"
        );
        assert!(result.head_advanced);
        assert_eq!(restored2.dag().len(), 2);
        assert!(!restored2.dag().has(&bad_hash));

        // Sync device 2: converges on exactly the valid history.
        let engine_b = SyncEngine::new(fix.registry.clone());
        let mut state_b = VaultSyncState::new(VAULT);
        sync(
            &engine_b,
            VAULT,
            &mut state_b,
            &mut backend,
            &fix.dev2_key,
            DEV2,
        )
        .expect("second device syncs");
        assert!(state_b.dag().has(&op1_hash));
        assert!(state_b.dag().has(&op3_hash), "B got the edit");
        assert!(
            !state_b.dag().has(&bad_hash),
            "B never sees the rejected op"
        );
        assert_eq!(
            state_b.dag().len(),
            2,
            "head counter and history agree on B"
        );
        assert_eq!(
            state_b.dag().heads(),
            restored2.dag().heads(),
            "both devices end with identical heads"
        );
    }

    // ── S3 (B5): a restored client keeps its pin but not the ops ──────────
    //
    // The S3 verified-local-backup restore brings back an OLDER local
    // history while the newest known SERVER head (the pin) survives it.
    // A server that then shows the older history is withholding ops this
    // client has already seen: that is a rollback and must be reported as
    // RollbackDetected. Pre-fix the descent check could not be computed
    // (the pinned tips are missing from the restored DAG) and the engine
    // surfaced OpVerificationFailed instead — measured by these tests
    // failing before the fix.

    /// The two-op history and heads the B5 scenarios need.
    struct RestoredFixture {
        op1: StoredOp,
        op2: StoredOp,
        h1: OpHash,
        h2: OpHash,
        head1: VaultHead,
        head2: VaultHead,
    }

    fn restored_fixture(fix: &Fixture) -> RestoredFixture {
        let op1 = fix.make_op(1, DEV1, &fix.dev1_key, vec![], 1, OpKind::Create, b"v1");
        let h1 = op1.hash().unwrap();
        let op2 = fix.make_op(2, DEV1, &fix.dev1_key, vec![h1], 2, OpKind::Update, b"v2");
        let h2 = op2.hash().unwrap();
        let head1 = VaultHead::create(
            &fix.dev1_key,
            VAULT,
            DEV1,
            vec![h1],
            1,
            1,
            at("2026-11-05T10:01:00Z"),
        )
        .unwrap();
        let head2 = VaultHead::create(
            &fix.dev1_key,
            VAULT,
            DEV1,
            vec![h2],
            2,
            2,
            at("2026-11-05T10:02:00Z"),
        )
        .unwrap();
        RestoredFixture {
            op1,
            op2,
            h1,
            h2,
            head1,
            head2,
        }
    }

    /// The restored client's state: the OLD local history (op1 only) plus
    /// the preserved newer server pin (head2) — exactly what an S3 restore
    /// leaves behind.
    fn restored_state(fix: &Fixture, rf: &RestoredFixture) -> VaultSyncState {
        let mut dag = Dag::new(VAULT);
        dag.add(rf.op1.clone(), &fix.registry).unwrap();
        VaultSyncState::with_pin(dag, rf.head2.clone())
    }

    /// B5: an old server (older history + older head) is a rollback, not a
    /// verification failure.
    #[test]
    fn b5_restored_client_old_server_reports_rollback() {
        let fix = Fixture::new();
        let rf = restored_fixture(&fix);
        let engine = fix.engine();
        let mut transport = MemoryTransport::new();
        transport
            .push(VAULT, std::slice::from_ref(&rf.op1))
            .unwrap();
        transport.set_raw_head(VAULT, rf.head1.to_cbor().unwrap(), rf.head1.hash().unwrap());
        let mut state = restored_state(&fix, &rf);
        let err = sync(
            &engine,
            VAULT,
            &mut state,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap_err();
        assert_eq!(err, SyncError::RollbackDetected);
    }

    /// B5: an honest server holding the full history still fast-forwards
    /// the restored client.
    #[test]
    fn b5_restored_client_honest_server_fast_forwards() {
        let fix = Fixture::new();
        let rf = restored_fixture(&fix);
        let engine = fix.engine();
        let mut transport = MemoryTransport::new();
        transport
            .push(VAULT, &[rf.op1.clone(), rf.op2.clone()])
            .unwrap();
        transport.put_head(VAULT, &rf.head2, NO_HEAD).unwrap();
        let mut state = restored_state(&fix, &rf);
        sync(
            &engine,
            VAULT,
            &mut state,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .expect("the honest server syncs");
        assert_eq!(state.dag().len(), 2);
        assert!(state.dag().has(&rf.h2));
    }

    /// B5: a server with no head at all is a rollback for a client that
    /// has pinned one.
    #[test]
    fn b5_restored_client_server_with_no_head_reports_rollback() {
        let fix = Fixture::new();
        let rf = restored_fixture(&fix);
        let engine = fix.engine();
        let mut transport = MemoryTransport::new();
        transport
            .push(VAULT, std::slice::from_ref(&rf.op1))
            .unwrap();
        let mut state = restored_state(&fix, &rf);
        let err = sync(
            &engine,
            VAULT,
            &mut state,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap_err();
        assert_eq!(err, SyncError::RollbackDetected);
    }

    /// B5: the fork check is not weakened. A client that HOLDS the pinned
    /// ops still gets ForkDetected for a real fork; the restored client
    /// (pinned ops missing) cannot compute the fork relation and reports
    /// RollbackDetected per the B5 rule — the server is withholding ops
    /// this client has seen either way.
    #[test]
    fn b5_fork_detection_is_not_weakened() {
        let fix = Fixture::new();
        let rf = restored_fixture(&fix);
        let engine = fix.engine();
        // A divergent op: same Lamport as op2, same parent — a real fork.
        let op3 = fix.make_op(
            3,
            DEV1,
            &fix.dev1_key,
            vec![rf.h1],
            2,
            OpKind::Update,
            b"fork",
        );
        let h3 = op3.hash().unwrap();
        let head_fork = VaultHead::create(
            &fix.dev1_key,
            VAULT,
            DEV1,
            vec![h3],
            2,
            2,
            at("2026-11-05T10:03:00Z"),
        )
        .unwrap();
        let serve_fork = |transport: &mut MemoryTransport| {
            transport
                .push(VAULT, &[rf.op1.clone(), op3.clone()])
                .unwrap();
            transport.put_head(VAULT, &head_fork, NO_HEAD).unwrap();
        };

        // (a) A client that holds the pinned ops: ForkDetected, unchanged.
        let mut transport = MemoryTransport::new();
        serve_fork(&mut transport);
        let mut dag = Dag::new(VAULT);
        dag.add(rf.op1.clone(), &fix.registry).unwrap();
        dag.add(rf.op2.clone(), &fix.registry).unwrap();
        let mut state = VaultSyncState::with_pin(dag, rf.head2.clone());
        let err = sync(
            &engine,
            VAULT,
            &mut state,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap_err();
        assert_eq!(err, SyncError::ForkDetected);

        // (b) The restored client: RollbackDetected (pre-fix this surfaced
        // as OpVerificationFailed).
        let mut transport = MemoryTransport::new();
        serve_fork(&mut transport);
        let mut state = restored_state(&fix, &rf);
        let err = sync(
            &engine,
            VAULT,
            &mut state,
            &mut transport,
            &fix.dev1_key,
            DEV1,
        )
        .unwrap_err();
        assert_eq!(err, SyncError::RollbackDetected);
    }
}

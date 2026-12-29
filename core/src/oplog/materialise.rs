//! Materialising a DAG into current item state (SPEC §6.6–§6.7).
//!
//! Every op carries a full item snapshot, so the state of an item is simply
//! its winning op: the highest `(lamport, device_id)` among the ops reachable
//! from the current heads. Ties on that pair are impossible between two honest
//! devices and resolved by the op hash between two forks of one device, which
//! keeps the rule total and identical on every client.
//!
//! Losing versions are never discarded — they stay in the DAG and in the item's
//! field history, which is what makes "an attacker cannot make a change
//! disappear" true (§6.7).

use crate::error::{CoreError, CoreResult};
use crate::oplog::dag::Dag;
use crate::oplog::keyring::KeySource;
use crate::oplog::op::{hash_eq, OpHash, OpKind};
use crate::vault::items::{Item, ItemId};
use std::collections::BTreeMap;

/// The materialised state of one vault.
#[derive(Debug, Clone)]
pub struct VaultState {
    vault_id: [u8; 16],
    items: BTreeMap<ItemId, Item>,
    heads: Vec<OpHash>,
    op_count: u64,
    lamport_max: u64,
    /// S2-C.3: items with concurrent edits. Each lists EVERY competing
    /// version (a delete is a version with no item), so nothing disappears
    /// while the user has not chosen. Empty when no item is conflicted.
    conflicts: Vec<ItemConflict>,
}

/// S2-C.3: one competing version of a conflicted item.
#[derive(Debug, Clone)]
pub struct ConflictVersion {
    /// The tip op this version comes from.
    pub op_hash: OpHash,
    /// The decrypted item, or None when this version is a delete
    /// (edit-vs-delete conflict).
    pub item: Option<Item>,
}

/// S2-C.3: an item with more than one open version (SPEC §6.6).
///
/// Only an explicit `resolve` op ends a conflict, and only for the versions
/// in its OWN history: a resolve supersedes every version of the item in
/// its history (so a conflict can never become impossible to resolve) and
/// never a version it has not seen. A non-resolve op built on several
/// competing versions supersedes nothing and is itself shown as one more
/// version. Until a resolve covers them, every device computes the same
/// conflict from the same DAG, whatever order the ops arrived in.
#[derive(Debug, Clone)]
pub struct ItemConflict {
    /// The conflicted item.
    pub item_id: ItemId,
    /// Every competing version, newest first by the SPEC §6.6 total order
    /// (display order only — it does not pick a winner).
    pub versions: Vec<ConflictVersion>,
}

impl VaultState {
    /// The vault id.
    pub fn vault_id(&self) -> &[u8; 16] {
        &self.vault_id
    }

    /// An item by id.
    pub fn item(&self, id: &ItemId) -> Option<&Item> {
        self.items.get(id)
    }

    /// Every item, ordered by id.
    pub fn items(&self) -> impl Iterator<Item = &Item> {
        self.items.values()
    }

    /// Number of live items.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether the vault has no items.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// The heads this state was built from.
    pub fn heads(&self) -> &[OpHash] {
        &self.heads
    }

    /// Number of ops that produced it.
    pub fn op_count(&self) -> u64 {
        self.op_count
    }

    /// Highest Lamport clock in it.
    pub fn lamport_max(&self) -> u64 {
        self.lamport_max
    }

    /// S2-C.3: the items with concurrent edits and every competing version.
    pub fn conflicts(&self) -> &[ItemConflict] {
        &self.conflicts
    }

    /// S2-C.3: whether one item has an open conflict.
    pub fn is_conflicted(&self, id: &ItemId) -> bool {
        self.conflicts.iter().any(|c| &c.item_id == id)
    }
}

/// The winning op for one item, by the total order of SPEC §6.6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Candidate {
    lamport: u64,
    device_id: [u8; 16],
    hash: OpHash,
}

impl Candidate {
    fn beats(&self, other: &Self) -> bool {
        (self.lamport, self.device_id, self.hash) > (other.lamport, other.device_id, other.hash)
    }
}

/// Materialises the state at the DAG's current heads.
pub fn materialise<K: KeySource>(dag: &Dag, keys: &K) -> CoreResult<VaultState> {
    let heads = dag.heads();
    materialise_at(dag, &heads, keys)
}

/// Materialises the state at explicit heads.
///
/// Every op reachable from `heads` is decrypted; a missing parent, an
/// unsupported kind, a tag failure or a malformed payload stops the whole
/// materialisation (SPEC §5.8, §6.4).
pub fn materialise_at<K: KeySource>(
    dag: &Dag,
    heads: &[OpHash],
    keys: &K,
) -> CoreResult<VaultState> {
    if heads.is_empty() {
        return Ok(VaultState {
            vault_id: *dag.vault_id(),
            items: BTreeMap::new(),
            heads: Vec::new(),
            op_count: 0,
            lamport_max: 0,
            conflicts: Vec::new(),
        });
    }
    let reachable = dag.reachable_from(heads)?;

    let mut winners: BTreeMap<ItemId, Candidate> = BTreeMap::new();
    let mut item_ops: BTreeMap<ItemId, Vec<OpHash>> = BTreeMap::new();
    let mut lamport_max = 0u64;
    for hash in &reachable {
        let stored = dag.get(hash).ok_or(CoreError::UnknownParent)?;
        let op = stored.op();
        if !op.kind().is_supported() {
            return Err(CoreError::UnsupportedOpKind);
        }
        lamport_max = lamport_max.max(op.lamport());
        // Vault-scoped kinds (membership, key_rotation) carry no item and do
        // not affect item state; they are counted in op_count below.
        let Some(item_id) = op.item_id() else {
            continue;
        };
        item_ops.entry(*item_id).or_default().push(*hash);
        let candidate = Candidate {
            lamport: op.lamport(),
            device_id: *op.device_id(),
            hash: *hash,
        };
        match winners.get(item_id) {
            Some(existing) if !candidate.beats(existing) => {}
            _ => {
                winners.insert(*item_id, candidate);
            }
        }
    }

    let mut items = BTreeMap::new();
    for (item_id, winner) in winners {
        let stored = dag.get(&winner.hash).ok_or(CoreError::UnknownParent)?;
        let op = stored.op();
        if op.kind() == OpKind::Delete {
            continue;
        }
        #[cfg(test)]
        let _t_dec = std::time::Instant::now();
        let plaintext = op.open_payload(keys.key_for(op)?, dag.vault_id())?;
        #[cfg(test)]
        DECRYPT_NANOS.with(|c| c.set(c.get().saturating_add(_t_dec.elapsed().as_nanos() as u64)));
        // 1.6: a resolve op with an EMPTY payload is an explicit
        // resolve-to-delete — the user chose "keep it deleted". Any other
        // resolve payload must parse strictly as an item snapshot (below).
        if op.kind() == OpKind::Resolve && plaintext.is_empty() {
            continue;
        }
        let item = Item::from_payload_bytes(*dag.vault_id(), item_id, &plaintext)?;
        if !hash_eq(&winner.hash, &stored.hash()?) {
            return Err(CoreError::OpVerificationFailed);
        }
        items.insert(item_id, item);
    }

    let mut sorted_heads = heads.to_vec();
    sorted_heads.sort_unstable();

    // S2-C.3 + 1.5 + A1 (founder, 2026-12-27): conflict detection. An item
    // is conflicted when it has more than one open version (tip). The
    // computation is purely structural, so every device reaches the same
    // result whatever order the ops arrived in.
    //
    // The exact rule (SPEC 6.6, A1 wording): an OPEN version of item X in a
    // history is a version of X that no other op in that history supersedes.
    // A non-resolve op on X (update or delete) looks at the open versions
    // of X in its OWN history — all its ancestors, not only its direct
    // parents, and ancestry may run through other items' ops. With exactly
    // one open version it supersedes that version. With two or more it
    // supersedes NOTHING and is itself shown as one more version. A Resolve
    // supersedes every version of X in its own history, and never a version
    // it has not seen. The result depends only on the ops, never on the
    // order in which they arrive. In particular a plain update or delete
    // built on top of versions that were joined by an op of ANOTHER item
    // does not end the conflict (the old direct-parent check missed this).
    let mut children: BTreeMap<OpHash, Vec<OpHash>> = BTreeMap::new();
    for hash in &reachable {
        let stored = dag.get(hash).ok_or(CoreError::UnknownParent)?;
        for parent in stored.op().parents() {
            if reachable.contains(parent) {
                children.entry(*parent).or_default().push(*hash);
            }
        }
    }

    // 1.8: index structures for the fast conflict pass. Kahn's algorithm
    // gives a topological order in which parents ALWAYS come before
    // children — guaranteed structurally by the parent->children edges, not
    // by trusting any clock. (dag.add additionally enforces
    // lamport = max(parent lamport) + 1, so lamport order would also be
    // topological; the fast path deliberately does not rely on that
    // invariant.) Each op's index is its position in this order, so
    // iterating indices in reverse handles children before parents.
    let n = reachable.len();
    let mut indegree: BTreeMap<OpHash, usize> = BTreeMap::new();
    for hash in &reachable {
        let stored = dag.get(hash).ok_or(CoreError::UnknownParent)?;
        let d = stored
            .op()
            .parents()
            .iter()
            .filter(|p| reachable.contains(*p))
            .count();
        indegree.insert(*hash, d);
    }
    let mut order: Vec<OpHash> = Vec::with_capacity(n);
    let mut queue: Vec<OpHash> = indegree
        .iter()
        .filter(|(_, &d)| d == 0)
        .map(|(h, _)| *h)
        .collect();
    // 1.8b: breadth-first (FIFO) Kahn order instead of a LIFO dive. Any
    // topological order is correct for the pass below (indices strictly
    // increase along every edge); the order only affects the cost. A
    // depth-first dive spreads one item's ops across the whole order, so
    // the item's index range grows with the vault and the per-item pass
    // becomes quadratic on long shared histories. Breadth-first keeps an
    // item's ops within a window bounded by the graph's width at their
    // depths.
    let mut head = 0usize;
    while head < queue.len() {
        let m = queue[head];
        head += 1;
        order.push(m);
        if let Some(kids) = children.get(&m) {
            for k in kids {
                if let Some(d) = indegree.get_mut(k) {
                    *d -= 1;
                    if *d == 0 {
                        queue.push(*k);
                    }
                }
            }
        }
    }
    if order.len() != n {
        // Defensive fallback (a cycle is impossible: dag.add rejects any op
        // whose lamport is not max(parent)+1): append the rest by lamport.
        let mut rest: Vec<OpHash> = reachable
            .iter()
            .copied()
            .filter(|h| !order.contains(h))
            .collect();
        rest.sort_by_key(|h| dag.get(h).map(|s| s.op().lamport()).unwrap_or(0));
        order.extend(rest);
    }
    let mut index: BTreeMap<OpHash, usize> = BTreeMap::new();
    for (i, h) in order.iter().enumerate() {
        index.insert(*h, i);
    }
    // Parents as indices, for the A1 conflict pass (a(M) unions over
    // parents; parents always have a smaller Kahn index than the child).
    let mut parents_idx: Vec<Vec<usize>> = vec![Vec::new(); n];
    for h in &reachable {
        let stored = dag.get(h).ok_or(CoreError::UnknownParent)?;
        let i = index[h];
        for parent in stored.op().parents() {
            if let Some(&j) = index.get(parent) {
                parents_idx[i].push(j);
            }
        }
    }
    let mut is_resolve: Vec<bool> = vec![false; n];
    for (h, i) in &index {
        if dag
            .get(h)
            .map(|s| s.op().kind() == OpKind::Resolve)
            .unwrap_or(false)
        {
            is_resolve[*i] = true;
        }
    }

    // A6 (founder): segment compression for the conflict pass. When the
    // closure cap is exceeded (hostile many-join history) or a test forces
    // it, items fall back to the range-walk algorithm, which is correct for
    // every shape — only slower.
    let seg_index = SegmentIndex::build(n, &parents_idx, SEGMENT_ENTRY_CAP);
    #[cfg(test)]
    PEAK_SEGMENT_BYTES.with(|c| c.set(c.get().max(seg_index.memory_bytes())));
    #[cfg(test)]
    let force_range_walk = FORCE_RANGE_WALK.with(|c| c.get());
    #[cfg(not(test))]
    let force_range_walk = false;
    let use_segments = !seg_index.capped && !force_range_walk;

    // 1.8b fast path: if every reachable op has at most one parent and at
    // most one child inside the reachable graph, that graph is a single
    // chain. In a chain no item can conflict: an op has at most one direct
    // parent, so it is never an illegal join, and each op of an item after
    // the first closes exactly the one still-open version of that item (a
    // Resolve closes all open versions). Every item therefore has exactly
    // one tip. This is a proven special case of the DP below, and the
    // random-history equivalence test plus the interleaved growth shape
    // verify it empirically.
    let is_chain = reachable.iter().all(|h| {
        let parents_in = dag
            .get(h)
            .map(|s| {
                s.op()
                    .parents()
                    .iter()
                    .filter(|p| reachable.contains(*p))
                    .count()
            })
            .unwrap_or(2);
        parents_in <= 1 && children.get(h).map(|k| k.len()).unwrap_or(0) <= 1
    });
    let mut scratch = TipsScratch::new(n);
    let mut conflicts = Vec::new();
    for (item_id, hashes) in &item_ops {
        if is_chain {
            break; // a single chain can never conflict (see above)
        }
        let mut tips: Vec<OpHash> = if hashes.len() <= 1 {
            // A single op of the item is always its only tip.
            hashes.clone()
        } else {
            // The item's ops in Kahn index order (parents always first —
            // structural, never a clock), used by the exact fast skips and
            // by the A1 pass.
            let mut sorted: Vec<OpHash> = hashes.to_vec();
            sorted.sort_by_key(|h| index.get(h).copied().unwrap_or(usize::MAX));
            // Skip (a): every op of the item is a leaf in the reachable
            // graph. No later op exists, so no op can supersede another and
            // all of them are tips (a star of concurrent versions).
            let all_leaves = hashes
                .iter()
                .all(|h| children.get(h).map(|k| k.is_empty()).unwrap_or(true));
            // Skip (b): the ops form one direct line in index order — each
            // op is the direct child of the previous one. Proven exact
            // under the A1 rule: all earlier ops are ancestors of every
            // later one and no other op of the item exists, so each op sees
            // exactly one open version (its predecessor) and supersedes it;
            // only the last op is a tip.
            let one_line = !all_leaves
                && sorted.windows(2).all(|w| {
                    children
                        .get(&w[0])
                        .map(|k| k.contains(&w[1]))
                        .unwrap_or(false)
                });
            if all_leaves {
                hashes.clone()
            } else if one_line {
                match sorted.last() {
                    Some(&last) => vec![last],
                    None => hashes.clone(),
                }
            } else {
                #[cfg(test)]
                let _t_tips = std::time::Instant::now();
                // A6 cost choice between the two proven-equivalent paths:
                // the segmented path costs ~k^2 ancestry queries, the
                // range-walk ~range x words word-ops. Pick the cheaper;
                // for one item with very many versions (k^2 > range) the
                // range-walk wins, for many items in a shared history the
                // segmented path wins by orders of magnitude.
                let k = sorted.len() as u64;
                let lo = sorted
                    .iter()
                    .map(|h| index.get(h).copied().unwrap_or(usize::MAX))
                    .min()
                    .unwrap_or(0);
                let hi = sorted
                    .iter()
                    .map(|h| index.get(h).copied().unwrap_or(usize::MAX))
                    .max()
                    .unwrap_or(0);
                let range = hi.saturating_sub(lo).saturating_add(1) as u64;
                #[cfg(test)]
                let force_segmented = FORCE_SEGMENTED.with(|c| c.get());
                #[cfg(not(test))]
                let force_segmented = false;
                let pick_segmented = use_segments && (force_segmented || k * k <= range);
                let t = if pick_segmented {
                    item_tips_segmented(&sorted, &index, &is_resolve, &seg_index)
                } else {
                    #[cfg(test)]
                    RANGE_WALK_USED.with(|c| c.set(c.get() + 1));
                    item_tips_fast(
                        &sorted,
                        &index,
                        &parents_idx,
                        &is_resolve,
                        &order,
                        &mut scratch,
                    )
                };
                #[cfg(test)]
                TIPS_NANOS
                    .with(|c| c.set(c.get().saturating_add(_t_tips.elapsed().as_nanos() as u64)));
                t
            }
        };
        if tips.len() <= 1 {
            continue;
        }
        // Display order only: newest first by the SPEC §6.6 total order.
        tips.sort_by_key(|h| {
            let op = dag.get(h).map(|s| s.op().lamport()).unwrap_or(0);
            let device = dag.get(h).map(|s| *s.op().device_id()).unwrap_or([0; 16]);
            (op, device, *h)
        });
        tips.reverse();
        let mut versions = Vec::with_capacity(tips.len());
        for tip in tips {
            let stored = dag.get(&tip).ok_or(CoreError::UnknownParent)?;
            let op = stored.op();
            let item = if op.kind() == OpKind::Delete {
                None
            } else {
                #[cfg(test)]
                let _t_dec = std::time::Instant::now();
                let plaintext = op.open_payload(keys.key_for(op)?, dag.vault_id())?;
                #[cfg(test)]
                DECRYPT_NANOS
                    .with(|c| c.set(c.get().saturating_add(_t_dec.elapsed().as_nanos() as u64)));
                if op.kind() == OpKind::Resolve && plaintext.is_empty() {
                    // 1.6: resolve-to-delete is a version with no item.
                    None
                } else {
                    Some(Item::from_payload_bytes(
                        *dag.vault_id(),
                        *item_id,
                        &plaintext,
                    )?)
                }
            };
            versions.push(ConflictVersion { op_hash: tip, item });
        }
        conflicts.push(ItemConflict {
            item_id: *item_id,
            versions,
        });
    }
    conflicts.sort_by_key(|c| c.item_id);

    Ok(VaultState {
        vault_id: *dag.vault_id(),
        items,
        heads: sorted_heads,
        op_count: reachable.len() as u64,
        lamport_max,
        conflicts,
    })
}

#[cfg(test)]
thread_local! {
    /// 1.8 op-count instrumentation: edge relaxations performed by
    /// item_tips_fast (read by the op-count test).
    static DP_EDGE_RELAXATIONS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// A1/A6: peak bytes held by the conflict-pass scratch buffers
    /// (a + bad + s + sup_acc as u64 words, plus is_x), read by the
    /// measurement test. Test-only.
    static PEAK_SCRATCH_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// 1.8b benchmark instrumentation: nanoseconds spent in the conflict
    /// tips pass (item_tips_fast calls) and in payload decryption
    /// (open_payload calls) during materialise_at. Test-only; release
    /// builds contain neither the timers nor the reads.
    static TIPS_NANOS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static DECRYPT_NANOS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// A6: ancestry queries and word-operations of the segmented conflict
    /// path, and closure-merge operations of the segment build (read by
    /// the op-count tests). Test-only.
    static ANCESTRY_QUERIES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static SEG_WORD_OPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static SEG_BUILD_OPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// A6: peak bytes held by the segment index. Test-only.
    static PEAK_SEGMENT_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// A6 test hook: force the range-walk path so both fast paths can be
    /// compared on the same history. Test-only.
    static FORCE_RANGE_WALK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// A6 test hook: force the segmented path (cost choice overridden).
    /// Test-only.
    static FORCE_SEGMENTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// A6: how many items took the range-walk path (cap exceeded or
    /// forced). Test-only.
    static RANGE_WALK_USED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// A1 (founder, 2026-12-27): fast conflict tips for one item under the
/// approved SPEC 6.6 rule.
///
/// Operational restatement. For an op M of item X, with ancestry taken
/// structurally from the DAG (through ANY ops, including other items'):
///   a(M) = ops of X that are strict ancestors of M,
///   s(M) = open versions of X in ancestors(M),
///   O(M) = open versions of X in H(M) = ancestors(M) + M.
/// An op W of X supersedes V iff V is in a(W) and either W is a Resolve
/// (it supersedes every version in its own history) or W is not a Resolve
/// and s(W) = {V}. With two or more open versions a non-resolve supersedes
/// NOTHING and is itself one more version. A tip is an op that no op
/// supersedes.
///
/// Recursion (parents always processed before children — Kahn order,
/// structural, never a clock):
///   a(M) = OR over parents p of (a(p) + p when p is an op of X)
///   s(M) = a(M) minus OR over parents p of bad(p), where
///     bad(p) = (a(p) + p when p is an op of X) minus O(p) — exactly the
///     versions in H(p) that are NOT open in H(p), so s(M) implements
///     "open in every parent history that contains the version"
///   O(M) = {M} when M is an op of X that is a Resolve or has |s(M)| = 1,
///     otherwise s(M) + M when M is an op of X, otherwise s(M)
///   bad(M) = (a(M) + M when M is an op of X) minus O(M).
///
/// Pass 1 computes a() only and checks the ancestry-line special case: when
/// every op of the item (in index order) has ALL earlier ops of the item as
/// ancestors, the item's versions form one line and only the last op is a
/// tip (proven exact; this covers long shared histories where edits to
/// different items follow each other, where the direct-line skip does not
/// apply). Pass 2 runs only when the line check fails and computes s(),
/// bad() and the supersedees. Bitsets over the item's ops keep the inner
/// loop to whole-word operations. Cost per item: O(range x parents x
/// words), range = the Kahn-index span of the item's own ops.
fn item_tips_fast(
    sorted: &[OpHash],
    index: &BTreeMap<OpHash, usize>,
    parents_idx: &[Vec<usize>],
    is_resolve: &[bool],
    order: &[OpHash],
    scratch: &mut TipsScratch,
) -> Vec<OpHash> {
    let k = sorted.len();
    let words = k.div_ceil(64);
    let n = index.len();
    let mut lo = n;
    let mut hi = 0usize;
    for h in sorted {
        let i = index[h];
        lo = lo.min(i);
        hi = hi.max(i);
    }
    let range = hi - lo + 1;
    let need = range * words;
    scratch.ensure(need, words);
    let TipsScratch {
        a,
        bad,
        s,
        sup_acc,
        is_x,
    } = scratch;
    // Bit position of each op of the item = its position in `sorted`.
    let mut bit_of: BTreeMap<OpHash, usize> = BTreeMap::new();
    for (pos, h) in sorted.iter().enumerate() {
        bit_of.insert(*h, pos);
        is_x[index[h]] = true;
    }
    a[..need].fill(0);
    // Pass 1: a() only, plus the ancestry-line check.
    let mut line = true;
    for i in lo..=hi {
        let row = (i - lo) * words;
        for &j in &parents_idx[i] {
            if j < lo {
                continue; // no op of this item below lo; a() is empty there
            }
            let prow = (j - lo) * words;
            for w in 0..words {
                a[row + w] |= a[prow + w];
            }
            #[cfg(test)]
            DP_EDGE_RELAXATIONS.with(|c| c.set(c.get() + words as u64));
            if is_x[j] {
                let pos = bit_of[&order[j]];
                a[row + pos / 64] |= 1u64 << (pos % 64);
            }
        }
        if is_x[i] {
            let pos = bit_of[&order[i]];
            let mut cnt = 0u32;
            for w in 0..words {
                cnt += a[row + w].count_ones();
            }
            if cnt as usize != pos {
                line = false;
            }
        }
    }
    if line {
        for h in sorted {
            is_x[index[h]] = false;
        }
        return vec![sorted[k - 1]];
    }
    // Pass 2: s(), bad() and the supersedees.
    bad[..need].fill(0);
    s[..need].fill(0);
    sup_acc[..words].fill(0);
    for i in lo..=hi {
        let row = (i - lo) * words;
        s[row..row + words].copy_from_slice(&a[row..row + words]);
        for &j in &parents_idx[i] {
            if j < lo {
                continue;
            }
            let prow = (j - lo) * words;
            for w in 0..words {
                s[row + w] &= !bad[prow + w];
            }
            #[cfg(test)]
            DP_EDGE_RELAXATIONS.with(|c| c.set(c.get() + words as u64));
        }
        if is_x[i] {
            if is_resolve[i] {
                // Supersedes every version in its own history; O(M) = {M}.
                for w in 0..words {
                    sup_acc[w] |= a[row + w];
                }
                bad[row..row + words].copy_from_slice(&a[row..row + words]);
            } else {
                let mut cnt = 0u32;
                for w in 0..words {
                    cnt += s[row + w].count_ones();
                }
                if cnt == 1 {
                    // Exactly one open version: supersede it; O(M) = {M}.
                    for w in 0..words {
                        sup_acc[w] |= s[row + w];
                    }
                    bad[row..row + words].copy_from_slice(&a[row..row + words]);
                } else {
                    // Zero or several open versions: supersede nothing;
                    // O(M) = s(M) + M, so bad = a minus s.
                    for w in 0..words {
                        bad[row + w] = a[row + w] & !s[row + w];
                    }
                }
            }
        } else {
            // Not an op of this item: O(M) = s(M), so bad = a minus s.
            for w in 0..words {
                bad[row + w] = a[row + w] & !s[row + w];
            }
        }
    }
    let mut tips = Vec::new();
    for (pos, h) in sorted.iter().enumerate() {
        if sup_acc[pos / 64] & (1u64 << (pos % 64)) == 0 {
            tips.push(*h);
        }
    }
    for h in sorted {
        is_x[index[h]] = false;
    }
    tips
}

/// Reusable scratch for item_tips_fast, allocated once per materialise call
/// and grown to the largest item seen (per-item allocation of range-length
/// vectors would itself cost items x ops).
struct TipsScratch {
    a: Vec<u64>,
    bad: Vec<u64>,
    s: Vec<u64>,
    sup_acc: Vec<u64>,
    is_x: Vec<bool>,
}

impl TipsScratch {
    fn new(n: usize) -> Self {
        Self {
            a: Vec::new(),
            bad: Vec::new(),
            s: Vec::new(),
            sup_acc: Vec::new(),
            is_x: vec![false; n],
        }
    }

    fn ensure(&mut self, need: usize, words: usize) {
        if self.a.len() < need {
            self.a.resize(need, 0);
            self.bad.resize(need, 0);
            self.s.resize(need, 0);
        }
        if self.sup_acc.len() < words {
            self.sup_acc.resize(words, 0);
        }
        #[cfg(test)]
        PEAK_SCRATCH_BYTES.with(|c| {
            let bytes = (self.a.len() + self.bad.len() + self.s.len() + self.sup_acc.len()) * 8
                + self.is_x.len();
            c.set(c.get().max(bytes));
        });
    }
}

/// A6 (founder): segment compression of the DAG for the conflict pass.
///
/// The Kahn order is split into straight segments: op `i` continues the
/// previous segment iff its ONLY parent is the immediately previous op in
/// the order (`parents_idx[i] == [i-1]`); otherwise it starts a new
/// segment. Within a segment the ops form a chain, so every ancestor-closed
/// subset of a segment is a prefix — which is what makes the per-segment
/// history summary exact.
///
/// For each segment S, `closure[S]` is the transitively closed history of
/// S's first op as a sorted list of (segment, max offset) pairs: every op
/// of that segment up to max offset is an ancestor of S's first op. Built
/// in first-op order from the parents' closures (parents always have a
/// smaller Kahn index, so their segments are already built). All merges
/// happen at segment starts, so every external ancestry path enters a
/// segment through its first op and the closure captures it.
///
/// "Is op x an ancestor of op y" is then: same segment -> offset compare;
/// otherwise binary-search x's segment in closure[seg(y)] and compare
/// offsets. O(log |closure|) per query, no walk of the history.
///
/// MEMORY CAP (founder requirement): the total number of closure entries
/// is capped at SEGMENT_ENTRY_CAP. A hostile history with very many joins
/// makes the closures quadratic in the segment count; above the cap the
/// build stops and the caller falls back to the range-walk algorithm
/// (item_tips_fast), which is correct for every shape — only slower.
pub const SEGMENT_ENTRY_CAP: usize = 1_000_000;

pub struct SegmentIndex {
    seg_of: Vec<u32>,
    offset_of: Vec<u32>,
    closure: Vec<Vec<(u32, u32)>>,
    capped: bool,
}

impl SegmentIndex {
    fn build(n: usize, parents_idx: &[Vec<usize>], cap: usize) -> SegmentIndex {
        let mut seg_of = vec![0u32; n];
        let mut offset_of = vec![0u32; n];
        let mut seg_first: Vec<usize> = Vec::new();
        for i in 0..n {
            #[cfg(test)]
            SEG_BUILD_OPS.with(|c| c.set(c.get() + 1));
            let continues = i > 0 && parents_idx[i].len() == 1 && parents_idx[i][0] == i - 1;
            if !continues {
                seg_first.push(i);
            }
            seg_of[i] = seg_first.len() as u32 - 1;
            offset_of[i] = if continues { offset_of[i - 1] + 1 } else { 0 };
        }
        let nseg = seg_first.len();
        let mut closure: Vec<Vec<(u32, u32)>> = Vec::with_capacity(nseg);
        let mut total = 0usize;
        let mut capped = false;
        for (s, &f) in seg_first.iter().enumerate() {
            let mut map: std::collections::BTreeMap<u32, u32> = std::collections::BTreeMap::new();
            map.insert(s as u32, 0);
            for &p in &parents_idx[f] {
                let ps = seg_of[p];
                let po = offset_of[p];
                for &(cs, co) in &closure[ps as usize] {
                    #[cfg(test)]
                    SEG_BUILD_OPS.with(|c| c.set(c.get() + 1));
                    let e = map.entry(cs).or_insert(0);
                    *e = (*e).max(co);
                }
                let e = map.entry(ps).or_insert(0);
                *e = (*e).max(po);
                if map.len() > cap {
                    capped = true;
                    break;
                }
            }
            if capped {
                break;
            }
            total += map.len();
            if total > cap {
                capped = true;
                break;
            }
            closure.push(map.into_iter().collect());
        }
        SegmentIndex {
            seg_of,
            offset_of,
            closure,
            capped,
        }
    }

    /// Is op `x` an ancestor of (or equal to) op `y`? Both are Kahn
    /// indices. Only call when the build was not capped.
    fn is_ancestor(&self, x: usize, y: usize) -> bool {
        let sx = self.seg_of[x];
        let sy = self.seg_of[y];
        if sx == sy {
            return self.offset_of[x] <= self.offset_of[y];
        }
        let ox = self.offset_of[x];
        let cl = &self.closure[sy as usize];
        match cl.binary_search_by_key(&sx, |&(s, _)| s) {
            Ok(i) => ox <= cl[i].1,
            Err(_) => false,
        }
    }

    #[cfg(test)]
    fn memory_bytes(&self) -> usize {
        self.seg_of.len() * 4
            + self.offset_of.len() * 4
            + self.closure.iter().map(|c| c.len() * 8 + 24).sum::<usize>()
            + 24
    }
}

/// A6 (founder): conflict tips for one item via the segment index — the
/// per-item recurrence over the item's OWN ops, equivalent to the
/// range-walk DP in item_tips_fast (kept below as the cap fallback).
///
/// Equivalence argument: bad() flows down every edge in all cases (for a
/// non-X op bad(M) is the union of its parents' bad; for an X op it is a
/// superset of each parent's bad), so s(M) = a(M) minus the union of
/// bad(l) over the X-op ancestors l of M — only X-op ancestors' bad
/// matters. The recurrence below computes exactly that with ancestry
/// queries instead of walking the index range:
///   anc_i  = { xj : j < i, xj in H(xi) }        (k ancestry queries)
///   S_i    = anc_i minus OR of bad_l over l in anc_i
///   Resolve or |S_i| = 1 -> sup = (Resolve ? anc_i : S_i), bad_i = anc_i
///   otherwise           -> sup = {},           bad_i = anc_i minus S_i
///   tips   = ops of the item in no sup_l
/// Cost per item: O(k^2 log|closure| + k^2 x words) instead of
/// O(range x parents x words) — on a long shared history the range is the
/// whole vault while k is the item's own version count.
fn item_tips_segmented(
    sorted: &[OpHash],
    index: &BTreeMap<OpHash, usize>,
    is_resolve: &[bool],
    seg: &SegmentIndex,
) -> Vec<OpHash> {
    let k = sorted.len();
    let words = k.div_ceil(64);
    let idx: Vec<usize> = sorted.iter().map(|h| index[h]).collect();
    let mut anc: Vec<u64> = vec![0; k * words];
    let mut bad: Vec<u64> = vec![0; k * words];
    let mut sup_acc: Vec<u64> = vec![0; words];
    for i in 0..k {
        let row = i * words;
        for j in 0..i {
            #[cfg(test)]
            ANCESTRY_QUERIES.with(|c| c.set(c.get() + 1));
            if seg.is_ancestor(idx[j], idx[i]) {
                anc[row + j / 64] |= 1u64 << (j % 64);
            }
        }
        // S_i = anc_i minus OR of bad_l over the ancestors l.
        let mut s: Vec<u64> = anc[row..row + words].to_vec();
        for l in 0..i {
            if anc[row + l / 64] & (1u64 << (l % 64)) != 0 {
                let lrow = l * words;
                for w in 0..words {
                    s[w] &= !bad[lrow + w];
                    #[cfg(test)]
                    SEG_WORD_OPS.with(|c| c.set(c.get() + 1));
                }
            }
        }
        let cnt: u32 = s.iter().map(|w| w.count_ones()).sum();
        if is_resolve[idx[i]] || cnt == 1 {
            // Supersede: a Resolve supersedes every version in its own
            // history; exactly one open version -> supersede that one.
            // O_i = {i}, so bad_i = anc_i.
            for w in 0..words {
                let add = if is_resolve[idx[i]] {
                    anc[row + w]
                } else {
                    s[w]
                };
                sup_acc[w] |= add;
                #[cfg(test)]
                SEG_WORD_OPS.with(|c| c.set(c.get() + 1));
            }
            bad[row..row + words].copy_from_slice(&anc[row..row + words]);
        } else {
            // Two or more open versions: supersede NOTHING; O_i = S_i + {i},
            // so bad_i = anc_i minus S_i.
            for w in 0..words {
                bad[row + w] = anc[row + w] & !s[w];
                #[cfg(test)]
                SEG_WORD_OPS.with(|c| c.set(c.get() + 1));
            }
        }
    }
    let mut tips = Vec::new();
    for j in 0..k {
        if sup_acc[j / 64] & (1u64 << (j % 64)) == 0 {
            tips.push(sorted[j]);
        }
    }
    tips
}

/// A1: the reference tips computation, written DIRECTLY from the SPEC 6.6
/// definition and sharing no helper with the fast pass. Test-only; the
/// equivalence test compares the fast pass against this on many fixed-seed
/// random histories. Deliberately slow (ancestry matrix + set operations).
#[cfg(test)]
fn item_tips_reference(dag: &Dag, hashes: &[OpHash]) -> Vec<OpHash> {
    let k = hashes.len();
    if k <= 1 {
        return hashes.to_vec();
    }
    // anc[i][j]: hashes[i] is a strict ancestor of hashes[j] (structural,
    // through any ops). Computed with one breadth-first search per op of
    // the item (HashSet visited) instead of k^2 depth-first searches —
    // same information, same definition; the supersession logic below is
    // untouched and still shares no helper with the fast pass. (Founder:
    // make the equivalence test faster without using fewer cases.)
    let idx_of: BTreeMap<OpHash, usize> = hashes.iter().enumerate().map(|(i, h)| (*h, i)).collect();
    let mut anc = vec![vec![false; k]; k];
    for j in 0..k {
        let mut seen: std::collections::HashSet<OpHash> = std::collections::HashSet::new();
        let mut stack = vec![hashes[j]];
        while let Some(h) = stack.pop() {
            if !seen.insert(h) {
                continue;
            }
            if let Some(st) = dag.get(&h) {
                for par in st.op().parents() {
                    if let Some(&i) = idx_of.get(par) {
                        if i != j {
                            anc[i][j] = true;
                        }
                    }
                    stack.push(*par);
                }
            }
        }
    }
    // Topological order over the item's ops: repeatedly emit every op whose
    // item-op ancestors are all already emitted (parents before children,
    // structurally).
    let mut emitted = vec![false; k];
    let mut order: Vec<usize> = Vec::with_capacity(k);
    while order.len() < k {
        let mut progressed = false;
        for j in 0..k {
            if !emitted[j] && (0..k).all(|i| !anc[i][j] || emitted[i]) {
                emitted[j] = true;
                order.push(j);
                progressed = true;
            }
        }
        if !progressed {
            panic!("reference: no topological order (cycle)");
        }
    }
    // sup[w] = the ops (indices) that w supersedes, computed directly from
    // the definition: W supersedes V iff V is in ancestors(W) and either W
    // is a Resolve or W is a non-resolve whose open versions in
    // ancestors(W) are exactly {V}.
    let mut sup: Vec<std::collections::BTreeSet<usize>> =
        vec![std::collections::BTreeSet::new(); k];
    for &w in &order {
        let ancw: std::collections::BTreeSet<usize> = (0..k).filter(|&i| anc[i][w]).collect();
        // S(W) = open versions in ancestors(W): U in anc(W) such that no
        // Z in anc(W) supersedes U.
        let s_set: std::collections::BTreeSet<usize> = ancw
            .iter()
            .copied()
            .filter(|&u| !ancw.iter().any(|&z| sup[z].contains(&u)))
            .collect();
        let is_res = dag
            .get(&hashes[w])
            .map(|st| st.op().kind() == OpKind::Resolve)
            .unwrap_or(false);
        if is_res {
            sup[w] = ancw;
        } else if s_set.len() == 1 {
            sup[w] = s_set;
        }
    }
    let mut tips = Vec::new();
    for (v, h) in hashes.iter().enumerate() {
        if !(0..k).any(|w| sup[w].contains(&v)) {
            tips.push(*h);
        }
    }
    tips
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::VaultKey;
    use crate::crypto::signing::{DeviceCertificate, SigningKeyPair, Timestamp};
    use crate::oplog::devices::DeviceRegistry;
    use crate::oplog::op::{Op, StoredOp};
    use crate::test_util::demo_password;
    use crate::vault::items::{ItemKind, UrlMatch};
    use zeroize::Zeroizing;

    const ACCOUNT: [u8; 16] = [0xA1; 16];
    const VAULT: [u8; 16] = [0x22; 16];
    const ITEM: [u8; 16] = [0x33; 16];

    fn at(text: &str) -> Timestamp {
        Timestamp::parse(text).expect("timestamp")
    }

    fn item_bytes(title: &str, password: &str) -> Zeroizing<Vec<u8>> {
        let mut item =
            Item::new(ITEM, VAULT, ItemKind::Login, at("2026-11-05T09:00:00Z")).expect("item");
        item.set_field("title", title, &at("2026-11-05T09:00:00Z"))
            .expect("title");
        item.set_field("password", password, &at("2026-11-05T09:00:00Z"))
            .expect("password");
        item.add_url(
            "https://demo.example",
            UrlMatch::ExactHost,
            &at("2026-11-05T09:00:00Z"),
        )
        .expect("url");
        item.to_payload_bytes().expect("payload")
    }

    fn item_bytes_on(item: [u8; 16], title: &str, password: &str) -> Zeroizing<Vec<u8>> {
        let mut it =
            Item::new(item, VAULT, ItemKind::Login, at("2026-11-05T09:00:00Z")).expect("item");
        it.set_field("title", title, &at("2026-11-05T09:00:00Z"))
            .expect("title");
        it.set_field("password", password, &at("2026-11-05T09:00:00Z"))
            .expect("password");
        it.add_url(
            "https://demo.example",
            UrlMatch::ExactHost,
            &at("2026-11-05T09:00:00Z"),
        )
        .expect("url");
        it.to_payload_bytes().expect("payload")
    }

    struct Fixture {
        identity: SigningKeyPair,
        registry: DeviceRegistry,
        vk: VaultKey,
        dag: Dag,
        device_a: SigningKeyPair,
        device_b: SigningKeyPair,
        id_a: [u8; 16],
        id_b: [u8; 16],
    }

    impl Fixture {
        fn new() -> Self {
            let identity = SigningKeyPair::from_seed([1u8; 32]);
            let device_a = SigningKeyPair::from_seed([2u8; 32]);
            let device_b = SigningKeyPair::from_seed([3u8; 32]);
            let id_a = [0x0A; 16];
            let id_b = [0x0B; 16];
            let mut registry = DeviceRegistry::new(ACCOUNT, identity.public_bytes());
            for (id, key) in [(id_a, &device_a), (id_b, &device_b)] {
                let cert = DeviceCertificate::create(
                    &identity,
                    ACCOUNT,
                    id,
                    key.public_bytes(),
                    at("2026-11-05T09:00:00Z"),
                )
                .expect("cert");
                registry
                    .certify(&cert, &at("2026-11-05T09:30:00Z"))
                    .expect("certify");
            }
            Self {
                identity,
                registry,
                vk: VaultKey::from_bytes([3u8; 32]),
                dag: Dag::new(VAULT),
                device_a,
                device_b,
                id_a,
                id_b,
            }
        }

        fn op(
            &mut self,
            op_id: u8,
            parents: Vec<[u8; 32]>,
            lamport: u64,
            device: bool,
            kind: OpKind,
            body: &[u8],
        ) -> [u8; 32] {
            let (signer, device_id) = if device {
                (&self.device_b, self.id_b)
            } else {
                (&self.device_a, self.id_a)
            };
            let payload =
                Op::seal_payload(&self.vk, &VAULT, &ITEM, kind, body).expect("seal payload");
            let op = Op::new(
                VAULT,
                [op_id; 16],
                parents,
                lamport,
                device_id,
                at("2026-11-05T10:00:00Z"),
                kind,
                Some(ITEM),
                payload,
                crate::crypto::keys::vault_key_id(&self.vk, &VAULT),
            )
            .expect("op")
            .sign(signer)
            .expect("sign");
            self.dag.add(op, &self.registry).expect("add")
        }

        /// Same as `op` but on an explicit item id, so tests can build ops
        /// of a SECOND item (cross-item joins, A1).
        #[allow(clippy::too_many_arguments)] // test helper mirrors `op` + item
        fn op_on(
            &mut self,
            item: [u8; 16],
            op_id: u8,
            parents: Vec<[u8; 32]>,
            lamport: u64,
            device: bool,
            kind: OpKind,
            body: &[u8],
        ) -> [u8; 32] {
            let (signer, device_id) = if device {
                (&self.device_b, self.id_b)
            } else {
                (&self.device_a, self.id_a)
            };
            let payload =
                Op::seal_payload(&self.vk, &VAULT, &item, kind, body).expect("seal payload");
            let op = Op::new(
                VAULT,
                [op_id; 16],
                parents,
                lamport,
                device_id,
                at("2026-11-05T10:00:00Z"),
                kind,
                Some(item),
                payload,
                crate::crypto::keys::vault_key_id(&self.vk, &VAULT),
            )
            .expect("op")
            .sign(signer)
            .expect("sign");
            self.dag.add(op, &self.registry).expect("add")
        }
    }

    #[test]
    fn builds_state_from_a_linear_history() {
        let mut fixture = Fixture::new();
        let first = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", "one"),
        );
        fixture.op(
            2,
            vec![first],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", "two"),
        );

        let state = materialise(&fixture.dag, &fixture.vk).expect("materialise");
        assert_eq!(state.len(), 1);
        assert_eq!(state.op_count(), 2);
        let item = state.item(&ITEM).expect("item");
        assert_eq!(item.field("password"), Some("two"));
        assert_eq!(item.urls().len(), 1);
    }

    /// A1 (founder, 2026-12-27, proven on 49d8b6c): versions A and B of an
    /// item joined by an op on ANOTHER item, then a plain Update built on
    /// that join. The old rule looked only at DIRECT same-item parents, so
    /// the update silently ended the conflict. The approved rule looks at
    /// the open versions in the op's OWN history (all ancestors): A and B
    /// are both still open there, so the update supersedes NOTHING and is
    /// itself shown as one more version.
    #[test]
    fn a_plain_update_after_a_cross_item_join_does_not_end_the_conflict() {
        let mut f = Fixture::new();
        let other = [0x44; 16];
        let g = f.op_on(
            ITEM,
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let a = f.op_on(
            ITEM,
            2,
            vec![g],
            2,
            false,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let b = f.op_on(
            ITEM,
            3,
            vec![g],
            2,
            true,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        // Cross-item join: an op on item Y whose parents are A and B.
        let join = f.op_on(
            other,
            4,
            vec![a, b],
            3,
            false,
            OpKind::Update,
            &item_bytes_on(other, "Other", &demo_password()),
        );
        // Plain update of X whose only parent is an op of ANOTHER item, so
        // the old direct-parent check saw no join at all.
        let u = f.op_on(
            ITEM,
            5,
            vec![join],
            4,
            false,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );

        let state = materialise(&f.dag, &f.vk).expect("materialise");
        let conflict = state
            .conflicts()
            .iter()
            .find(|c| c.item_id == ITEM)
            .expect("the conflict must still be reported");
        let hashes: Vec<[u8; 32]> = conflict.versions.iter().map(|v| v.op_hash).collect();
        assert_eq!(
            hashes.len(),
            3,
            "A, B and U must all stay visible, got {hashes:?}"
        );
        assert!(hashes.contains(&a) && hashes.contains(&b) && hashes.contains(&u));
    }

    /// A1 delete variant: the same shape with a Delete built on the
    /// cross-item join. The old rule let the delete win silently and the
    /// item disappeared with no conflict shown.
    #[test]
    fn a_delete_after_a_cross_item_join_keeps_every_version_visible() {
        let mut f = Fixture::new();
        let other = [0x44; 16];
        let g = f.op_on(
            ITEM,
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let a = f.op_on(
            ITEM,
            2,
            vec![g],
            2,
            false,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let b = f.op_on(
            ITEM,
            3,
            vec![g],
            2,
            true,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let join = f.op_on(
            other,
            4,
            vec![a, b],
            3,
            false,
            OpKind::Update,
            &item_bytes_on(other, "Other", &demo_password()),
        );
        let d = f.op_on(ITEM, 5, vec![join], 4, false, OpKind::Delete, &[]);

        let state = materialise(&f.dag, &f.vk).expect("materialise");
        let conflict = state
            .conflicts()
            .iter()
            .find(|c| c.item_id == ITEM)
            .expect("the conflict must still be reported");
        let hashes: Vec<[u8; 32]> = conflict.versions.iter().map(|v| v.op_hash).collect();
        assert_eq!(
            hashes.len(),
            3,
            "A, B and the delete must all stay visible, got {hashes:?}"
        );
        assert!(hashes.contains(&a) && hashes.contains(&b) && hashes.contains(&d));
        let del = conflict
            .versions
            .iter()
            .find(|v| v.op_hash == d)
            .expect("delete version");
        assert!(del.item.is_none(), "a delete version has no item snapshot");
    }

    /// A1: a Delete whose parents are the TIPS OF TWO OTHER ITEMS, each
    /// descending from one competing version. The delete's own history
    /// contains both versions (through the other items' ops), so it sees two
    /// open versions, supersedes NOTHING and is shown as one more version.
    /// The old direct-parent rule ended the conflict silently here.
    #[test]
    fn a_delete_whose_parents_are_tips_of_two_other_items_keeps_the_conflict() {
        let mut f = Fixture::new();
        let y_item = [0x44; 16];
        let z_item = [0x55; 16];
        let g = f.op_on(
            ITEM,
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let a = f.op_on(
            ITEM,
            2,
            vec![g],
            2,
            false,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let b = f.op_on(
            ITEM,
            3,
            vec![g],
            2,
            true,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let y = f.op_on(
            y_item,
            4,
            vec![a],
            3,
            false,
            OpKind::Update,
            &item_bytes_on(y_item, "Y", &demo_password()),
        );
        let z = f.op_on(
            z_item,
            5,
            vec![b],
            3,
            false,
            OpKind::Update,
            &item_bytes_on(z_item, "Z", &demo_password()),
        );
        let d = f.op_on(ITEM, 6, vec![y, z], 4, false, OpKind::Delete, &[]);

        let state = materialise(&f.dag, &f.vk).expect("materialise");
        let conflict = state
            .conflicts()
            .iter()
            .find(|c| c.item_id == ITEM)
            .expect("the conflict must still be reported");
        let mut hashes: Vec<[u8; 32]> = conflict.versions.iter().map(|v| v.op_hash).collect();
        hashes.sort();
        let mut expected = vec![a, b, d];
        expected.sort();
        assert_eq!(
            hashes, expected,
            "A, B and the delete must all stay visible"
        );
    }

    /// A1: the same shape with THREE competing versions; the second other
    /// item's op joins two of them on the way.
    #[test]
    fn a_delete_whose_parents_are_tips_of_two_other_items_with_three_versions() {
        let mut f = Fixture::new();
        let y_item = [0x44; 16];
        let z_item = [0x55; 16];
        let g = f.op_on(
            ITEM,
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let a = f.op_on(
            ITEM,
            2,
            vec![g],
            2,
            false,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let b = f.op_on(
            ITEM,
            3,
            vec![g],
            2,
            true,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let c = f.op_on(
            ITEM,
            4,
            vec![g],
            2,
            false,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let y = f.op_on(
            y_item,
            5,
            vec![a],
            3,
            false,
            OpKind::Update,
            &item_bytes_on(y_item, "Y", &demo_password()),
        );
        let z = f.op_on(
            z_item,
            6,
            vec![b, c],
            3,
            false,
            OpKind::Update,
            &item_bytes_on(z_item, "Z", &demo_password()),
        );
        let d = f.op_on(ITEM, 7, vec![y, z], 4, false, OpKind::Delete, &[]);

        let state = materialise(&f.dag, &f.vk).expect("materialise");
        let conflict = state
            .conflicts()
            .iter()
            .find(|c| c.item_id == ITEM)
            .expect("the conflict must still be reported");
        let mut hashes: Vec<[u8; 32]> = conflict.versions.iter().map(|v| v.op_hash).collect();
        hashes.sort();
        let mut expected = vec![a, b, c, d];
        expected.sort();
        assert_eq!(
            hashes, expected,
            "A, B, C and the delete must all stay visible"
        );
    }

    /// A1: a plain Update after a cross-item join of THREE versions.
    #[test]
    fn a_plain_update_after_a_cross_item_join_with_three_versions() {
        let mut f = Fixture::new();
        let other = [0x44; 16];
        let g = f.op_on(
            ITEM,
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let a = f.op_on(
            ITEM,
            2,
            vec![g],
            2,
            false,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let b = f.op_on(
            ITEM,
            3,
            vec![g],
            2,
            true,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let c = f.op_on(
            ITEM,
            4,
            vec![g],
            2,
            false,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let join = f.op_on(
            other,
            5,
            vec![a, b, c],
            3,
            false,
            OpKind::Update,
            &item_bytes_on(other, "Other", &demo_password()),
        );
        let u = f.op_on(
            ITEM,
            6,
            vec![join],
            4,
            false,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );

        let state = materialise(&f.dag, &f.vk).expect("materialise");
        let conflict = state
            .conflicts()
            .iter()
            .find(|c| c.item_id == ITEM)
            .expect("the conflict must still be reported");
        let mut hashes: Vec<[u8; 32]> = conflict.versions.iter().map(|v| v.op_hash).collect();
        hashes.sort();
        let mut expected = vec![a, b, c, u];
        expected.sort();
        assert_eq!(hashes, expected);
    }

    /// A1: a Resolve built on the update that followed a cross-item join
    /// supersedes every version in its own history — the conflict ends.
    #[test]
    fn a_resolve_after_a_cross_item_join_update_ends_the_conflict() {
        let mut f = Fixture::new();
        let other = [0x44; 16];
        let g = f.op_on(
            ITEM,
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let a = f.op_on(
            ITEM,
            2,
            vec![g],
            2,
            false,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let b = f.op_on(
            ITEM,
            3,
            vec![g],
            2,
            true,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let join = f.op_on(
            other,
            4,
            vec![a, b],
            3,
            false,
            OpKind::Update,
            &item_bytes_on(other, "Other", &demo_password()),
        );
        let u = f.op_on(
            ITEM,
            5,
            vec![join],
            4,
            false,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        // CodeQL rust/hard-coded-cryptographic-value: test secrets are
        // built at run time (demo_password), never string literals.
        let resolved = demo_password();
        let r = f.op_on(
            ITEM,
            6,
            vec![u],
            5,
            false,
            OpKind::Resolve,
            &item_bytes_on(ITEM, "Demo", &resolved),
        );

        let state = materialise(&f.dag, &f.vk).expect("materialise");
        assert!(
            state.conflicts().iter().all(|c| c.item_id != ITEM),
            "the resolve must end the conflict"
        );
        assert_eq!(
            state.item(&ITEM).expect("item").field("password"),
            Some(resolved.as_str())
        );
        let _ = (g, a, b, r);
    }

    /// A1: a Resolve built on the delete that followed a cross-item join.
    #[test]
    fn a_resolve_after_a_cross_item_join_delete_ends_the_conflict() {
        let mut f = Fixture::new();
        let other = [0x44; 16];
        let g = f.op_on(
            ITEM,
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let a = f.op_on(
            ITEM,
            2,
            vec![g],
            2,
            false,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let b = f.op_on(
            ITEM,
            3,
            vec![g],
            2,
            true,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let join = f.op_on(
            other,
            4,
            vec![a, b],
            3,
            false,
            OpKind::Update,
            &item_bytes_on(other, "Other", &demo_password()),
        );
        let d = f.op_on(ITEM, 5, vec![join], 4, false, OpKind::Delete, &[]);
        let resolved = demo_password();
        let r = f.op_on(
            ITEM,
            6,
            vec![d],
            5,
            false,
            OpKind::Resolve,
            &item_bytes_on(ITEM, "Demo", &resolved),
        );

        let state = materialise(&f.dag, &f.vk).expect("materialise");
        assert!(
            state.conflicts().iter().all(|c| c.item_id != ITEM),
            "the resolve must end the conflict"
        );
        assert_eq!(
            state.item(&ITEM).expect("item").field("password"),
            Some(resolved.as_str())
        );
        let _ = (g, a, b, r);
    }

    /// A1: a Resolve that has seen only SOME of the competing versions
    /// supersedes those and leaves the rest — the conflict stays open with
    /// the resolve and the unseen version.
    #[test]
    fn a_resolve_that_has_seen_only_some_versions_leaves_the_rest() {
        let mut f = Fixture::new();
        let g = f.op_on(
            ITEM,
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let a = f.op_on(
            ITEM,
            2,
            vec![g],
            2,
            false,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let b = f.op_on(
            ITEM,
            3,
            vec![g],
            2,
            true,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        // The resolve's only parent is A: it has NOT seen B.
        let r = f.op_on(
            ITEM,
            4,
            vec![a],
            3,
            false,
            OpKind::Resolve,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );

        let state = materialise(&f.dag, &f.vk).expect("materialise");
        let conflict = state
            .conflicts()
            .iter()
            .find(|c| c.item_id == ITEM)
            .expect("the unseen version must keep the conflict open");
        let mut hashes: Vec<[u8; 32]> = conflict.versions.iter().map(|v| v.op_hash).collect();
        hashes.sort();
        let mut expected = vec![r, b];
        expected.sort();
        assert_eq!(hashes, expected, "the resolve and the unseen version");
        let _ = g;
    }

    /// A1: a Delete and an Update both built on the two competing versions
    /// (direct same-item parents), then an Update on top of the delete.
    /// Every one of them sees two or more open versions, so none supersedes
    /// anything and all stay visible. The OLD rule let the last update
    /// supersede through the join and hid the delete; the new rule keeps
    /// every edit visible (behavior change, noted in the PR).
    #[test]
    fn a_delete_and_an_update_in_conflict_and_an_update_on_top_of_the_join() {
        let mut f = Fixture::new();
        let g = f.op_on(
            ITEM,
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let a = f.op_on(
            ITEM,
            2,
            vec![g],
            2,
            false,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let b = f.op_on(
            ITEM,
            3,
            vec![g],
            2,
            true,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let d = f.op_on(ITEM, 4, vec![a, b], 3, false, OpKind::Delete, &[]);
        let u = f.op_on(
            ITEM,
            5,
            vec![a, b],
            3,
            false,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let u2 = f.op_on(
            ITEM,
            6,
            vec![d],
            4,
            false,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );

        let state = materialise(&f.dag, &f.vk).expect("materialise");
        let conflict = state
            .conflicts()
            .iter()
            .find(|c| c.item_id == ITEM)
            .expect("the conflict must still be reported");
        let mut hashes: Vec<[u8; 32]> = conflict.versions.iter().map(|v| v.op_hash).collect();
        hashes.sort();
        let mut expected = vec![a, b, d, u, u2];
        expected.sort();
        assert_eq!(
            hashes, expected,
            "every edit stays visible, including the delete inside the join"
        );
        let _ = g;
    }

    /// A1: the cross-item join conflict gives the same result in different
    /// arrival orders (ops built once, DAG rebuilt in another order).
    #[test]
    fn cross_item_join_conflicts_are_order_independent() {
        let mut source = Fixture::new();
        let other = [0x44; 16];
        let g = source.op_on(
            ITEM,
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let a = source.op_on(
            ITEM,
            2,
            vec![g],
            2,
            false,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let b = source.op_on(
            ITEM,
            3,
            vec![g],
            2,
            true,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let join = source.op_on(
            other,
            4,
            vec![a, b],
            3,
            false,
            OpKind::Update,
            &item_bytes_on(other, "Other", &demo_password()),
        );
        let u = source.op_on(
            ITEM,
            5,
            vec![join],
            4,
            false,
            OpKind::Update,
            &item_bytes_on(ITEM, "Demo", &demo_password()),
        );
        let ops: Vec<StoredOp> = [g, a, b, join, u]
            .iter()
            .map(|h| source.dag.get(h).expect("op").clone())
            .collect();

        let build = |order: [usize; 5]| {
            let mut dag = Dag::new(VAULT);
            for i in order {
                dag.add(ops[i].clone(), &source.registry).expect("add");
            }
            dag
        };
        let versions_of = |dag: &Dag| {
            let state = materialise(dag, &source.vk).expect("m");
            let mut v: Vec<OpHash> = state
                .conflicts()
                .iter()
                .find(|c| c.item_id == ITEM)
                .expect("conflict")
                .versions
                .iter()
                .map(|v| v.op_hash)
                .collect();
            v.sort();
            v
        };
        // Valid arrival orders: g first, a/b in either order, join after
        // both, u last (parents must exist when an op is added).
        let d1 = build([0, 1, 2, 3, 4]);
        let d2 = build([0, 2, 1, 3, 4]);
        assert_eq!(
            versions_of(&d1),
            versions_of(&d2),
            "same result in every arrival order"
        );
        let mut expected = vec![a, b, u];
        expected.sort();
        assert_eq!(versions_of(&d1), expected);
    }

    #[test]
    fn the_higher_lamport_wins_a_conflict() {
        let mut fixture = Fixture::new();
        let first = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", "base"),
        );
        // Branch A goes one step deeper, branch B stays at Lamport 2.
        let a1 = fixture.op(
            2,
            vec![first],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", "a1"),
        );
        fixture.op(
            3,
            vec![a1],
            3,
            false,
            OpKind::Update,
            &item_bytes("Demo", "from-a"),
        );
        fixture.op(
            4,
            vec![first],
            2,
            true,
            OpKind::Update,
            &item_bytes("Demo", "from-b"),
        );

        // Lamport 3 beats Lamport 2 even though device B has the higher id.
        let state = materialise(&fixture.dag, &fixture.vk).expect("materialise");
        assert_eq!(
            state.item(&ITEM).expect("item").field("password"),
            Some("from-a")
        );
    }

    #[test]
    fn the_higher_device_id_breaks_a_lamport_tie() {
        let mut fixture = Fixture::new();
        let first = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", "base"),
        );
        // Same Lamport clock, device A (0x0A) vs device B (0x0B): B wins.
        fixture.op(
            2,
            vec![first],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", "from-a"),
        );
        fixture.op(
            3,
            vec![first],
            2,
            true,
            OpKind::Update,
            &item_bytes("Demo", "from-b"),
        );

        let state = materialise(&fixture.dag, &fixture.vk).expect("materialise");
        assert_eq!(
            state.item(&ITEM).expect("item").field("password"),
            Some("from-b")
        );
    }

    #[test]
    fn a_delete_removes_the_item_but_keeps_the_history() {
        let mut fixture = Fixture::new();
        let first = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", "one"),
        );
        let second = fixture.op(
            2,
            vec![first],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", "two"),
        );
        let deleted = fixture.op(3, vec![second], 3, false, OpKind::Delete, b"");

        let state = materialise(&fixture.dag, &fixture.vk).expect("materialise");
        assert!(state.is_empty());
        assert_eq!(state.op_count(), 3);
        // The ops are still there: deletion is a tombstone, not an erasure.
        assert!(fixture.dag.has(&deleted));
        assert_eq!(fixture.dag.len(), 3);
    }

    #[test]
    fn an_op_that_is_not_reachable_is_ignored() {
        let mut fixture = Fixture::new();
        let first = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", "one"),
        );
        // A second statement of the same item on another branch.
        let branch = fixture.op(
            2,
            vec![first],
            2,
            true,
            OpKind::Update,
            &item_bytes("Demo", "two"),
        );

        let state = materialise_at(&fixture.dag, &[first], &fixture.vk).expect("materialise");
        assert_eq!(
            state.item(&ITEM).expect("item").field("password"),
            Some("one")
        );
        assert!(!state.heads().contains(&branch));
    }

    #[test]
    fn a_dropped_parent_is_a_hard_error() {
        let mut fixture = Fixture::new();
        let first = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", "one"),
        );
        let second = fixture.op(
            2,
            vec![first],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", "two"),
        );
        // Rebuild a DAG that only contains the second op, as a truncating relay
        // would serve it.
        let mut truncated = Dag::new(VAULT);
        let stored: StoredOp = fixture.dag.get(&second).expect("stored").clone();
        assert_eq!(
            truncated
                .add(stored, &fixture.registry)
                .expect_err("orphan"),
            CoreError::UnknownParent
        );
    }

    #[test]
    fn a_tampered_payload_fails_materialisation() {
        let mut fixture = Fixture::new();
        // A malicious certified device seals the item under one item id and
        // publishes the ciphertext under another. The signature is valid (the
        // device made the op); the AAD binding is what refuses it.
        let payload = Op::seal_payload(
            &fixture.vk,
            &VAULT,
            &[0x99; 16],
            OpKind::Create,
            &item_bytes("Demo", "one"),
        )
        .expect("seal");
        let op = Op::new(
            VAULT,
            [1u8; 16],
            vec![],
            1,
            fixture.id_a,
            at("2026-11-05T10:00:00Z"),
            OpKind::Create,
            Some(ITEM),
            payload,
            crate::crypto::keys::vault_key_id(&fixture.vk, &VAULT),
        )
        .expect("op")
        .sign(&fixture.device_a)
        .expect("sign");

        fixture.dag.add(op, &fixture.registry).expect("add");
        assert!(matches!(
            materialise(&fixture.dag, &fixture.vk),
            Err(CoreError::Crypto(
                crate::crypto::CryptoError::DecryptionFailed
            ))
        ));
    }

    #[test]
    fn editing_the_payload_breaks_the_signature() {
        let mut fixture = Fixture::new();
        let first = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", "one"),
        );
        let stored = fixture.dag.get(&first).expect("stored").clone();
        let bytes = stored.to_cbor().expect("encode");

        // Flip one ciphertext byte inside the envelope, keep everything else.
        let mut cursor = std::io::Cursor::new(bytes);
        let mut value: ciborium::value::Value =
            ciborium::de::from_reader(&mut cursor).expect("decode");
        let ciborium::value::Value::Map(ref mut entries) = value else {
            panic!("map");
        };
        for (key, entry) in entries.iter_mut() {
            if key == &ciborium::value::Value::Text("payload".into()) {
                let ciborium::value::Value::Bytes(env) = entry else {
                    panic!("payload");
                };
                let mut env_cursor = std::io::Cursor::new(env.clone());
                let mut env_value: ciborium::value::Value =
                    ciborium::de::from_reader(&mut env_cursor).expect("envelope");
                let ciborium::value::Value::Map(ref mut env_entries) = env_value else {
                    panic!("envelope map");
                };
                for (env_key, env_entry) in env_entries.iter_mut() {
                    if env_key == &ciborium::value::Value::Text("ct".into()) {
                        let ciborium::value::Value::Bytes(ref mut ct) = env_entry else {
                            panic!("ct");
                        };
                        ct[0] ^= 0x01;
                    }
                }
                *env = crate::crypto::aad::canonical_bytes(&env_value).expect("encode");
            }
        }
        let tampered = crate::crypto::aad::canonical_bytes(&value).expect("encode");
        let parsed = StoredOp::from_cbor(&tampered).expect("parse");
        // The payload is inside the signed op, so the hash changes and the
        // signature no longer covers it.
        assert_eq!(
            parsed.verify(&fixture.registry).expect_err("signature"),
            CoreError::OpVerificationFailed
        );
        let mut dag = Dag::new(VAULT);
        assert!(dag.add(parsed, &fixture.registry).is_err());
    }

    #[test]
    fn an_empty_vault_materialises_to_nothing() {
        let fixture = Fixture::new();
        let state = materialise(&fixture.dag, &fixture.vk).expect("materialise");
        assert!(state.is_empty());
        assert_eq!(state.op_count(), 0);
    }
    // ── S2-C.3: per-item conflicts ──────────────────────────────────────

    // Demo passwords come from the OS RNG (crate::test_util::demo_password)
    // so no literal ever flows into a password field (CodeQL).

    #[test]
    fn concurrent_edits_are_reported_with_every_version() {
        // Two devices edit the same item offline from the same parent.
        let mut fixture = Fixture::new();
        let pw_parent = demo_password();
        let pw_a = demo_password();
        let pw_b = demo_password();
        let parent = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", &pw_parent),
        );
        let edit_a = fixture.op(
            2,
            vec![parent],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_a),
        );
        let edit_b = fixture.op(
            3,
            vec![parent],
            2,
            true,
            OpKind::Update,
            &item_bytes("Demo", &pw_b),
        );

        let state = materialise(&fixture.dag, &fixture.vk).expect("materialise");
        assert_eq!(state.conflicts().len(), 1, "one conflicted item");
        let conflict = &state.conflicts()[0];
        assert_eq!(conflict.item_id, ITEM);
        assert_eq!(conflict.versions.len(), 2, "both versions are reported");
        // Every competing version is present with its full contents.
        let mut passwords: Vec<String> = conflict
            .versions
            .iter()
            .map(|v| {
                v.item
                    .as_ref()
                    .expect("edit version")
                    .field("password")
                    .expect("password field")
                    .to_string()
            })
            .collect();
        passwords.sort();
        let mut expected = vec![pw_a.clone(), pw_b.clone()];
        expected.sort();
        assert_eq!(passwords, expected);
        // The version ops are exactly the two tips.
        let mut hashes: Vec<OpHash> = conflict.versions.iter().map(|v| v.op_hash).collect();
        hashes.sort();
        let mut expected_hashes = vec![edit_a, edit_b];
        expected_hashes.sort();
        assert_eq!(hashes, expected_hashes);
        // Nothing disappears: the item is still readable through the
        // deterministic winner as before, and the conflict is visible.
        assert!(state.item(&ITEM).is_some());
        assert!(state.is_conflicted(&ITEM));
    }

    #[test]
    fn edit_against_delete_is_a_conflict_with_both_versions() {
        let mut fixture = Fixture::new();
        let pw_parent = demo_password();
        let pw_edit = demo_password();
        let parent = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", &pw_parent),
        );
        fixture.op(
            2,
            vec![parent],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_edit),
        );
        fixture.op(3, vec![parent], 2, true, OpKind::Delete, b"");

        let state = materialise(&fixture.dag, &fixture.vk).expect("materialise");
        assert_eq!(state.conflicts().len(), 1);
        let conflict = &state.conflicts()[0];
        assert_eq!(conflict.versions.len(), 2);
        let deletes = conflict
            .versions
            .iter()
            .filter(|v| v.item.is_none())
            .count();
        let edits = conflict
            .versions
            .iter()
            .filter(|v| v.item.is_some())
            .count();
        assert_eq!(deletes, 1, "the delete is a version too");
        assert_eq!(edits, 1, "the edit is a version too");
    }

    #[test]
    fn three_devices_in_conflict_report_all_three_versions() {
        let mut fixture = Fixture::new();
        // Certify a third device inline (the registry is pinned to the
        // fixture's identity key, seed [1u8; 32]).
        let identity = SigningKeyPair::from_seed([1u8; 32]);
        let device_c = SigningKeyPair::from_seed([4u8; 32]);
        let id_c = [0x0C; 16];
        let cert = DeviceCertificate::create(
            &identity,
            ACCOUNT,
            id_c,
            device_c.public_bytes(),
            at("2026-11-05T09:00:00Z"),
        )
        .expect("cert");
        fixture
            .registry
            .certify(&cert, &at("2026-11-05T09:30:00Z"))
            .expect("certify");

        let pw_parent = demo_password();
        let pw_a = demo_password();
        let pw_b = demo_password();
        let pw_c = demo_password();
        let parent = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", &pw_parent),
        );
        fixture.op(
            2,
            vec![parent],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_a),
        );
        fixture.op(
            3,
            vec![parent],
            2,
            true,
            OpKind::Update,
            &item_bytes("Demo", &pw_b),
        );
        // Device C's op, signed inline.
        let payload = Op::seal_payload(
            &fixture.vk,
            &VAULT,
            &ITEM,
            OpKind::Update,
            &item_bytes("Demo", &pw_c),
        )
        .expect("seal");
        let op_c = Op::new(
            VAULT,
            [4u8; 16],
            vec![parent],
            2,
            id_c,
            at("2026-11-05T10:00:00Z"),
            OpKind::Update,
            Some(ITEM),
            payload,
            crate::crypto::keys::vault_key_id(&fixture.vk, &VAULT),
        )
        .expect("op")
        .sign(&device_c)
        .expect("sign");
        fixture.dag.add(op_c, &fixture.registry).expect("add c");

        let state = materialise(&fixture.dag, &fixture.vk).expect("materialise");
        assert_eq!(state.conflicts().len(), 1);
        assert_eq!(
            state.conflicts()[0].versions.len(),
            3,
            "all three versions are reported"
        );
    }

    #[test]
    fn an_explicit_resolve_op_ends_the_conflict() {
        let mut fixture = Fixture::new();
        let pw_parent = demo_password();
        let pw_a = demo_password();
        let pw_b = demo_password();
        let parent = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", &pw_parent),
        );
        let edit_a = fixture.op(
            2,
            vec![parent],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_a),
        );
        let edit_b = fixture.op(
            3,
            vec![parent],
            2,
            true,
            OpKind::Update,
            &item_bytes("Demo", &pw_b),
        );
        assert_eq!(
            materialise(&fixture.dag, &fixture.vk)
                .expect("m")
                .conflicts()
                .len(),
            1
        );

        // The user chooses the second version: an explicit resolve op whose
        // parents are the competing tips, carrying the chosen snapshot.
        fixture.op(
            4,
            vec![edit_a, edit_b],
            3,
            false,
            OpKind::Resolve,
            &item_bytes("Demo", &pw_b),
        );

        let state = materialise(&fixture.dag, &fixture.vk).expect("materialise");
        assert!(
            state.conflicts().is_empty(),
            "the resolve op ends the conflict"
        );
        assert!(!state.is_conflicted(&ITEM));
        let item = state.item(&ITEM).expect("item");
        assert_eq!(
            item.field("password").expect("password"),
            pw_b.as_str(),
            "the chosen version wins"
        );
    }

    #[test]
    fn the_same_conflict_is_reached_whatever_order_ops_arrive() {
        // Build the ops ONCE (sealing uses a random nonce, so rebuilding
        // would change the hashes), then insert the same ops into two DAGs
        // in opposite orders: the reported conflict must be identical.
        let mut source = Fixture::new();
        let pw_parent = demo_password();
        let pw_a = demo_password();
        let pw_b = demo_password();
        let parent_hash = source.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", &pw_parent),
        );
        let a_hash = source.op(
            2,
            vec![parent_hash],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_a),
        );
        let b_hash = source.op(
            3,
            vec![parent_hash],
            2,
            true,
            OpKind::Update,
            &item_bytes("Demo", &pw_b),
        );
        // Pull the StoredOps back out of the source DAG.
        let ops: Vec<StoredOp> = [parent_hash, a_hash, b_hash]
            .iter()
            .map(|h| source.dag.get(h).expect("op").clone())
            .collect();

        let build = |order: [usize; 3]| {
            let mut dag = Dag::new(VAULT);
            for i in order {
                dag.add(ops[i].clone(), &source.registry).expect("add");
            }
            dag
        };
        let dag1 = build([0, 1, 2]);
        let dag2 = build([0, 2, 1]);
        let state1 = materialise(&dag1, &source.vk).expect("m1");
        let state2 = materialise(&dag2, &source.vk).expect("m2");
        assert_eq!(state1.conflicts().len(), 1);
        assert_eq!(state2.conflicts().len(), 1);
        let mut v1: Vec<OpHash> = state1.conflicts()[0]
            .versions
            .iter()
            .map(|v| v.op_hash)
            .collect();
        let mut v2: Vec<OpHash> = state2.conflicts()[0]
            .versions
            .iter()
            .map(|v| v.op_hash)
            .collect();
        v1.sort();
        v2.sort();
        assert_eq!(v1, v2, "same versions whatever the arrival order");
        let mut expected = vec![a_hash, b_hash];
        expected.sort();
        assert_eq!(v1, expected);
    }

    /// 1.5 helper: an op for a DIFFERENT item than the fixture's ITEM.
    fn op_for(
        f: &mut Fixture,
        item: [u8; 16],
        op_id: u8,
        parents: Vec<[u8; 32]>,
        lamport: u64,
        kind: OpKind,
        body: &[u8],
    ) -> [u8; 32] {
        let (signer, device_id) = (&f.device_a, f.id_a);
        let payload = Op::seal_payload(&f.vk, &VAULT, &item, kind, body).expect("seal payload");
        let op = Op::new(
            VAULT,
            [op_id; 16],
            parents,
            lamport,
            device_id,
            at("2026-11-05T10:00:00Z"),
            kind,
            Some(item),
            payload,
            crate::crypto::keys::vault_key_id(&f.vk, &VAULT),
        )
        .expect("op")
        .sign(signer)
        .expect("sign");
        f.dag.add(op, &f.registry).expect("add")
    }

    fn version_passwords(state: &VaultState) -> Vec<String> {
        let mut pw: Vec<String> = state.conflicts()[0]
            .versions
            .iter()
            .map(|v| {
                v.item
                    .as_ref()
                    .expect("version item")
                    .field("password")
                    .expect("password")
                    .to_string()
            })
            .collect();
        pw.sort();
        pw
    }

    /// 1.5: a plain Update whose parents are two competing versions of the
    /// same item must NOT end the conflict. Before this rule was enforced in
    /// core the probe went from 1 conflict to 0.
    #[test]
    fn a_plain_update_on_competing_versions_does_not_end_the_conflict() {
        let mut fixture = Fixture::new();
        let pw_parent = demo_password();
        let pw_a = demo_password();
        let pw_b = demo_password();
        let pw_m = demo_password();
        let parent = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", &pw_parent),
        );
        let edit_a = fixture.op(
            2,
            vec![parent],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_a),
        );
        let edit_b = fixture.op(
            3,
            vec![parent],
            2,
            true,
            OpKind::Update,
            &item_bytes("Demo", &pw_b),
        );
        assert_eq!(
            materialise(&fixture.dag, &fixture.vk)
                .expect("m")
                .conflicts()
                .len(),
            1
        );

        // A plain update built on BOTH competing versions: an illegal join.
        fixture.op(
            4,
            vec![edit_a, edit_b],
            3,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_m),
        );

        let state = materialise(&fixture.dag, &fixture.vk).expect("materialise");
        assert_eq!(
            state.conflicts().len(),
            1,
            "an illegal join does not end the conflict"
        );
        // Check 4b: the edit inside the illegal join is NOT lost — it stays
        // available as a version alongside the two originals.
        assert_eq!(state.conflicts()[0].versions.len(), 3);
        let mut expected = vec![pw_a.clone(), pw_b.clone(), pw_m.clone()];
        expected.sort();
        assert_eq!(version_passwords(&state), expected);
    }

    /// 1.5: a Delete built on competing versions is an illegal join too; the
    /// edit-vs-delete conflict persists instead of silently deleting.
    #[test]
    fn a_delete_on_competing_versions_does_not_end_the_conflict() {
        let mut fixture = Fixture::new();
        let pw_parent = demo_password();
        let pw_a = demo_password();
        let pw_b = demo_password();
        let parent = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", &pw_parent),
        );
        let edit_a = fixture.op(
            2,
            vec![parent],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_a),
        );
        let edit_b = fixture.op(
            3,
            vec![parent],
            2,
            true,
            OpKind::Update,
            &item_bytes("Demo", &pw_b),
        );
        fixture.op(4, vec![edit_a, edit_b], 3, false, OpKind::Delete, b"");

        let state = materialise(&fixture.dag, &fixture.vk).expect("materialise");
        assert_eq!(state.conflicts().len(), 1, "the conflict persists");
        // The delete built on both versions is itself a version (no item),
        // alongside the two edits — nothing is silently deleted.
        assert_eq!(state.conflicts()[0].versions.len(), 3);
        let deletes = state.conflicts()[0]
            .versions
            .iter()
            .filter(|v| v.item.is_none())
            .count();
        assert_eq!(deletes, 1, "the join delete is a version too");
        let mut pw: Vec<String> = state.conflicts()[0]
            .versions
            .iter()
            .filter_map(|v| {
                v.item
                    .as_ref()
                    .map(|i| i.field("password").expect("pw").to_string())
            })
            .collect();
        pw.sort();
        let mut expected = vec![pw_a.clone(), pw_b.clone()];
        expected.sort();
        assert_eq!(pw, expected);
    }

    /// 1.5: a resolve ends the conflict only for the versions in its own
    /// history; a third competing version is still shown.
    #[test]
    fn a_resolve_ends_the_conflict_only_for_its_own_history() {
        let mut fixture = Fixture::new();
        let pw_parent = demo_password();
        let pw_a = demo_password();
        let pw_b = demo_password();
        let pw_c = demo_password();
        let pw_r = demo_password();
        let parent = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", &pw_parent),
        );
        let a = fixture.op(
            2,
            vec![parent],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_a),
        );
        let b = fixture.op(
            3,
            vec![parent],
            2,
            true,
            OpKind::Update,
            &item_bytes("Demo", &pw_b),
        );
        let _c = fixture.op(
            4,
            vec![parent],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_c),
        );
        assert_eq!(
            materialise(&fixture.dag, &fixture.vk)
                .expect("m")
                .conflicts()[0]
                .versions
                .len(),
            3
        );

        // Partial resolve: covers a and b only.
        fixture.op(
            5,
            vec![a, b],
            3,
            false,
            OpKind::Resolve,
            &item_bytes("Demo", &pw_r),
        );

        let state = materialise(&fixture.dag, &fixture.vk).expect("materialise");
        assert_eq!(
            state.conflicts().len(),
            1,
            "the third version still conflicts"
        );
        assert_eq!(state.conflicts()[0].versions.len(), 2);
        let mut expected = vec![pw_c.clone(), pw_r.clone()];
        expected.sort();
        assert_eq!(
            version_passwords(&state),
            expected,
            "the resolve and the untouched third version are shown"
        );
    }

    /// 1.5: two different resolves at the same time remain a conflict.
    #[test]
    fn two_resolves_at_the_same_time_remain_a_conflict() {
        let mut fixture = Fixture::new();
        let pw_parent = demo_password();
        let pw_a = demo_password();
        let pw_b = demo_password();
        let pw_r1 = demo_password();
        let pw_r2 = demo_password();
        let parent = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", &pw_parent),
        );
        let a = fixture.op(
            2,
            vec![parent],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_a),
        );
        let b = fixture.op(
            3,
            vec![parent],
            2,
            true,
            OpKind::Update,
            &item_bytes("Demo", &pw_b),
        );
        fixture.op(
            4,
            vec![a, b],
            3,
            false,
            OpKind::Resolve,
            &item_bytes("Demo", &pw_r1),
        );
        fixture.op(
            5,
            vec![a, b],
            3,
            true,
            OpKind::Resolve,
            &item_bytes("Demo", &pw_r2),
        );

        let state = materialise(&fixture.dag, &fixture.vk).expect("materialise");
        assert_eq!(
            state.conflicts().len(),
            1,
            "two resolves conflict with each other"
        );
        assert_eq!(state.conflicts()[0].versions.len(), 2);
        let mut expected = vec![pw_r1.clone(), pw_r2.clone()];
        expected.sort();
        assert_eq!(version_passwords(&state), expected);
    }

    /// 1.5: the same conflict is reached whatever order the ops arrive in,
    /// including a resolve arriving before the third version.
    #[test]
    fn resolve_conflicts_are_order_independent() {
        // Build the ops ONCE (sealing uses a random nonce, so rebuilding
        // would change the hashes), then insert the same ops into two DAGs
        // in different orders: the reported conflict must be identical.
        let mut source = Fixture::new();
        let pw_parent = demo_password();
        let pw_a = demo_password();
        let pw_b = demo_password();
        let pw_c = demo_password();
        let pw_r = demo_password();
        let parent_hash = source.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", &pw_parent),
        );
        let a_hash = source.op(
            2,
            vec![parent_hash],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_a),
        );
        let b_hash = source.op(
            3,
            vec![parent_hash],
            2,
            true,
            OpKind::Update,
            &item_bytes("Demo", &pw_b),
        );
        let c_hash = source.op(
            4,
            vec![parent_hash],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_c),
        );
        let r_hash = source.op(
            5,
            vec![a_hash, b_hash],
            3,
            false,
            OpKind::Resolve,
            &item_bytes("Demo", &pw_r),
        );
        let ops: Vec<StoredOp> = [parent_hash, a_hash, b_hash, c_hash, r_hash]
            .iter()
            .map(|h| source.dag.get(h).expect("op").clone())
            .collect();

        // Order 1: the third version before the resolve. Order 2: the
        // resolve before the third version.
        let build = |order: [usize; 5]| {
            let mut dag = Dag::new(VAULT);
            for i in order {
                dag.add(ops[i].clone(), &source.registry).expect("add");
            }
            dag
        };
        let dag1 = build([0, 1, 2, 3, 4]);
        let dag2 = build([0, 1, 2, 4, 3]);
        let state1 = materialise(&dag1, &source.vk).expect("m1");
        let state2 = materialise(&dag2, &source.vk).expect("m2");
        assert_eq!(state1.conflicts().len(), 1);
        assert_eq!(state2.conflicts().len(), 1);
        assert_eq!(state1.conflicts()[0].versions.len(), 2);
        assert_eq!(state2.conflicts()[0].versions.len(), 2);
        let mut v1: Vec<OpHash> = state1.conflicts()[0]
            .versions
            .iter()
            .map(|v| v.op_hash)
            .collect();
        let mut v2: Vec<OpHash> = state2.conflicts()[0]
            .versions
            .iter()
            .map(|v| v.op_hash)
            .collect();
        v1.sort();
        v2.sort();
        assert_eq!(v1, v2, "same versions whatever the arrival order");
        let mut expected = vec![c_hash, r_hash];
        expected.sort();
        assert_eq!(v1, expected, "the resolve and the third version are shown");
    }

    /// 1.5: edits to OTHER items that have the competing ops in their
    /// history are not affected and do not create conflicts.
    #[test]
    fn edits_to_other_items_are_not_affected() {
        let mut fixture = Fixture::new();
        let item2 = [0x44u8; 16];
        let pw_parent = demo_password();
        let pw_a = demo_password();
        let pw_b = demo_password();
        let pw_g = demo_password();
        let parent = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", &pw_parent),
        );
        let edit_a = fixture.op(
            2,
            vec![parent],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_a),
        );
        let edit_b = fixture.op(
            3,
            vec![parent],
            2,
            true,
            OpKind::Update,
            &item_bytes("Demo", &pw_b),
        );
        // An op of item2 built on both competing ITEM ops.
        op_for(
            &mut fixture,
            item2,
            4,
            vec![edit_a, edit_b],
            3,
            OpKind::Create,
            &item_bytes("Other", &pw_g),
        );

        let state = materialise(&fixture.dag, &fixture.vk).expect("materialise");
        assert_eq!(
            state.conflicts().len(),
            1,
            "only the original item conflicts"
        );
        assert_eq!(state.conflicts()[0].item_id, ITEM);
        assert!(state.item(&item2).is_some(), "the other item is readable");
    }

    /// 1.5: a linear history that routes through another item's ops is not a
    /// false conflict (full-DAG ancestry still counts for supersession).
    #[test]
    fn a_linear_history_through_another_items_ops_is_not_a_conflict() {
        let mut fixture = Fixture::new();
        let item2 = [0x44u8; 16];
        let pw_parent = demo_password();
        let pw_a = demo_password();
        let pw_g = demo_password();
        let pw_h = demo_password();
        let parent = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", &pw_parent),
        );
        let edit_a = fixture.op(
            2,
            vec![parent],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_a),
        );
        let g = op_for(
            &mut fixture,
            item2,
            3,
            vec![edit_a],
            3,
            OpKind::Create,
            &item_bytes("Other", &pw_g),
        );
        fixture.op(
            4,
            vec![g],
            4,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_h),
        );

        let state = materialise(&fixture.dag, &fixture.vk).expect("materialise");
        assert!(
            state.conflicts().is_empty(),
            "routing through another item's op is still linear"
        );
        assert_eq!(
            state
                .item(&ITEM)
                .expect("item")
                .field("password")
                .expect("pw"),
            pw_h.as_str()
        );
    }

    /// 1.6: an edit-vs-delete conflict can end as DELETED: a resolve op with
    /// an empty payload is an explicit resolve-to-delete ("keep it deleted").
    #[test]
    fn a_resolve_to_delete_ends_an_edit_against_delete_conflict_as_deleted() {
        let mut fixture = Fixture::new();
        let pw_parent = demo_password();
        let pw_edit = demo_password();
        let parent = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", &pw_parent),
        );
        let edit = fixture.op(
            2,
            vec![parent],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_edit),
        );
        let delete = fixture.op(3, vec![parent], 2, true, OpKind::Delete, b"");
        assert_eq!(
            materialise(&fixture.dag, &fixture.vk)
                .expect("m")
                .conflicts()
                .len(),
            1
        );

        // The user chooses "keep it deleted": a resolve with an EMPTY payload.
        fixture.op(4, vec![edit, delete], 3, false, OpKind::Resolve, b"");

        let state = materialise(&fixture.dag, &fixture.vk).expect("materialise");
        assert!(
            state.conflicts().is_empty(),
            "the resolve ends the conflict"
        );
        assert!(state.item(&ITEM).is_none(), "the item stays deleted");
    }

    /// 1.6: the same edit-vs-delete conflict can end as EDITED: a resolve op
    /// carrying the chosen snapshot.
    #[test]
    fn a_resolve_with_a_snapshot_ends_an_edit_against_delete_conflict_as_edited() {
        let mut fixture = Fixture::new();
        let pw_parent = demo_password();
        let pw_edit = demo_password();
        let pw_chosen = demo_password();
        let parent = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", &pw_parent),
        );
        let edit = fixture.op(
            2,
            vec![parent],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_edit),
        );
        let delete = fixture.op(3, vec![parent], 2, true, OpKind::Delete, b"");
        assert_eq!(
            materialise(&fixture.dag, &fixture.vk)
                .expect("m")
                .conflicts()
                .len(),
            1
        );

        fixture.op(
            4,
            vec![edit, delete],
            3,
            false,
            OpKind::Resolve,
            &item_bytes("Demo", &pw_chosen),
        );

        let state = materialise(&fixture.dag, &fixture.vk).expect("materialise");
        assert!(state.conflicts().is_empty());
        let item = state.item(&ITEM).expect("item kept");
        assert_eq!(
            item.field("password").expect("password"),
            pw_chosen.as_str(),
            "the chosen snapshot wins"
        );
    }

    /// 1.6 strict parsing: a resolve payload that is neither empty nor a
    /// valid item snapshot is a hard error, never a silent delete.
    #[test]
    fn a_resolve_payload_that_is_not_a_valid_item_is_a_hard_error() {
        let mut fixture = Fixture::new();
        let pw_parent = demo_password();
        let pw_edit = demo_password();
        let parent = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", &pw_parent),
        );
        let edit = fixture.op(
            2,
            vec![parent],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_edit),
        );
        let delete = fixture.op(3, vec![parent], 2, true, OpKind::Delete, b"");
        fixture.op(
            4,
            vec![edit, delete],
            3,
            false,
            OpKind::Resolve,
            b"\x00\x01\x02garbage",
        );

        assert!(
            materialise(&fixture.dag, &fixture.vk).is_err(),
            "a malformed resolve payload is a hard error"
        );
    }

    /// Check 4a: a Resolve built on top of an illegal join still ends the
    /// conflict — a conflict must never become impossible to resolve — and
    /// it ends it only for the versions in its own history.
    #[test]
    fn a_resolve_built_on_an_illegal_join_ends_the_conflict() {
        let mut fixture = Fixture::new();
        let pw_parent = demo_password();
        let pw_a = demo_password();
        let pw_b = demo_password();
        let pw_c = demo_password();
        let pw_m = demo_password();
        let pw_r = demo_password();
        let pw_r2 = demo_password();
        let parent = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", &pw_parent),
        );
        let a = fixture.op(
            2,
            vec![parent],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_a),
        );
        let b = fixture.op(
            3,
            vec![parent],
            2,
            true,
            OpKind::Update,
            &item_bytes("Demo", &pw_b),
        );
        let c = fixture.op(
            4,
            vec![parent],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_c),
        );
        // Illegal join: a plain update built on two competing versions.
        let e = fixture.op(
            5,
            vec![a, b],
            3,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_m),
        );
        // A resolve built on top of the illegal join — the parents a client
        // would actually use (the current heads).
        let r = fixture.op(
            6,
            vec![e],
            4,
            false,
            OpKind::Resolve,
            &item_bytes("Demo", &pw_r),
        );

        let state = materialise(&fixture.dag, &fixture.vk).expect("materialise");
        assert_eq!(
            state.conflicts().len(),
            1,
            "the third version still conflicts"
        );
        assert_eq!(state.conflicts()[0].versions.len(), 2);
        let mut expected = vec![pw_c.clone(), pw_r.clone()];
        expected.sort();
        assert_eq!(
            version_passwords(&state),
            expected,
            "the resolve covers a and b through the illegal join; c is still shown"
        );

        // Resolving the remaining conflict is always possible.
        fixture.op(
            7,
            vec![r, c],
            5,
            false,
            OpKind::Resolve,
            &item_bytes("Demo", &pw_r2),
        );
        let state = materialise(&fixture.dag, &fixture.vk).expect("materialise");
        assert!(
            state.conflicts().is_empty(),
            "the conflict can always be resolved"
        );
        assert_eq!(
            state
                .item(&ITEM)
                .expect("item")
                .field("password")
                .expect("pw"),
            pw_r2.as_str()
        );
    }

    /// Check 4c: the same conflict is reached in every arrival order and
    /// after save and reopen (ops reloaded from a store into a fresh DAG).
    #[test]
    fn illegal_join_conflicts_are_order_independent_and_survive_reopen() {
        let mut source = Fixture::new();
        let pw_parent = demo_password();
        let pw_a = demo_password();
        let pw_b = demo_password();
        let pw_m = demo_password();
        let parent_hash = source.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", &pw_parent),
        );
        let a_hash = source.op(
            2,
            vec![parent_hash],
            2,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_a),
        );
        let b_hash = source.op(
            3,
            vec![parent_hash],
            2,
            true,
            OpKind::Update,
            &item_bytes("Demo", &pw_b),
        );
        let e_hash = source.op(
            4,
            vec![a_hash, b_hash],
            3,
            false,
            OpKind::Update,
            &item_bytes("Demo", &pw_m),
        );
        let ops: Vec<StoredOp> = [parent_hash, a_hash, b_hash, e_hash]
            .iter()
            .map(|h| source.dag.get(h).expect("op").clone())
            .collect();

        let build = |order: [usize; 4]| {
            let mut dag = Dag::new(VAULT);
            for i in order {
                dag.add(ops[i].clone(), &source.registry).expect("add");
            }
            dag
        };
        let versions_of = |dag: &Dag| {
            let state = materialise(dag, &source.vk).expect("m");
            let mut v: Vec<OpHash> = state.conflicts()[0]
                .versions
                .iter()
                .map(|v| v.op_hash)
                .collect();
            v.sort();
            (
                state.conflicts().len(),
                state.conflicts()[0].versions.len(),
                v,
            )
        };
        let d1 = build([0, 1, 2, 3]);
        let d2 = build([0, 2, 1, 3]);
        assert_eq!(
            versions_of(&d1),
            versions_of(&d2),
            "same result in every arrival order"
        );

        // Save and reopen: reload the ops from a store into a fresh DAG.
        use crate::storage::LocalStore;
        let mut store = crate::storage::MemoryStore::new();
        for op in &ops {
            store.put_op(op).expect("put");
        }
        let mut reopened = Dag::new(VAULT);
        for op in store.list_ops(&VAULT).expect("list") {
            reopened.add(op, &source.registry).expect("add");
        }
        assert_eq!(
            versions_of(&d1),
            versions_of(&reopened),
            "same result after save and reopen"
        );

        // Check 4b: the illegal join's edit is one of the versions.
        let (_, n, v) = versions_of(&d1);
        assert_eq!(
            n, 3,
            "both competing versions and the join's edit are shown"
        );
        let mut expected = vec![a_hash, b_hash, e_hash];
        expected.sort();
        assert_eq!(v, expected);
    }

    /// Check 5a: an empty payload is accepted only on a Resolve (resolve-to-
    /// delete) and on a Delete (which carries no snapshot); on every op type
    /// that needs a payload it is a hard error.
    #[test]
    fn an_empty_payload_is_a_hard_error_on_ops_that_need_one() {
        // Genesis Create with an empty payload.
        let mut f1 = Fixture::new();
        f1.op(1, vec![], 1, false, OpKind::Create, b"");
        assert!(
            materialise(&f1.dag, &f1.vk).is_err(),
            "empty Create payload is a hard error"
        );

        // Move is not a supported op kind (op.rs is_supported), so Update is
        // the only non-genesis op type that needs a payload.
        {
            let mut f = Fixture::new();
            let pw = demo_password();
            let parent = f.op(
                1,
                vec![],
                1,
                false,
                OpKind::Create,
                &item_bytes("Demo", &pw),
            );
            f.op(2, vec![parent], 2, false, OpKind::Update, b"");
            assert!(
                materialise(&f.dag, &f.vk).is_err(),
                "empty payload on an op that needs one is a hard error"
            );
        }

        // A Resolve with an empty payload is the one accepted case (1.6).
        let mut f2 = Fixture::new();
        let pw = demo_password();
        let parent = f2.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", &pw),
        );
        f2.op(2, vec![parent], 2, false, OpKind::Resolve, b"");
        let state = materialise(&f2.dag, &f2.vk).expect("resolve-to-delete is accepted");
        assert!(
            state.item(&ITEM).is_none(),
            "an empty Resolve payload means keep it deleted"
        );
    }

    /// Check 5b: a damaged or cut-off payload can never be read as "keep it
    /// deleted" — decryption or parsing fails as a hard error. Here the
    /// ciphertext is cut in half and the op re-signed so the signature is
    /// valid: AEAD decryption must fail, never yield an empty plaintext.
    #[test]
    fn a_damaged_resolve_payload_is_never_read_as_deleted() {
        use crate::crypto::aad::{canonical_bytes, canonical_map};
        use crate::crypto::labels::SUITE_V1;
        use ciborium::value::Value;
        let mut fixture = Fixture::new();
        let pw = demo_password();
        let parent = fixture.op(
            1,
            vec![],
            1,
            false,
            OpKind::Create,
            &item_bytes("Demo", &pw),
        );
        let sealed = Op::seal_payload(
            &fixture.vk,
            &VAULT,
            &ITEM,
            OpKind::Resolve,
            &item_bytes("Demo", &pw),
        )
        .expect("seal");
        // Cut the ciphertext in half, keep the envelope structure valid, and
        // re-sign so the signature check passes: AEAD decryption must fail,
        // never yield an empty plaintext.
        let mut ct = sealed.ciphertext().to_vec();
        ct.truncate(ct.len() / 2);
        let map = canonical_map(vec![
            ("suite", Value::Text(SUITE_V1.to_string())),
            ("nonce", Value::Bytes(sealed.nonce().to_vec())),
            ("ct", Value::Bytes(ct)),
        ]);
        let bytes = canonical_bytes(&map).expect("cbor");
        let envelope = crate::crypto::aead::Envelope::from_cbor(&bytes).expect("envelope");
        let op = Op::new(
            VAULT,
            [9u8; 16],
            vec![parent],
            2,
            fixture.id_a,
            at("2026-11-05T10:00:00Z"),
            OpKind::Resolve,
            Some(ITEM),
            envelope,
            crate::crypto::keys::vault_key_id(&fixture.vk, &VAULT),
        )
        .expect("op")
        .sign(&fixture.device_a)
        .expect("sign");
        fixture.dag.add(op, &fixture.registry).expect("add");
        match materialise(&fixture.dag, &fixture.vk) {
            Err(_) => {} // hard error: correct
            Ok(state) => panic!(
                "a cut-off payload must never materialise (item present: {})",
                state.item(&ITEM).is_some()
            ),
        }
    }

    /// 1.8: xorshift64 PRNG — fixed seeds, no new dependencies.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// Build a random DAG (fixed seed) with several items, deletes,
    /// resolves, resolve-to-delete and illegal joins, then check that the
    /// fast production materialise reports exactly the conflicts the
    /// reference (pre-optimisation) tips computation predicts.
    fn check_random_history(f: &mut Fixture, seed: u64) -> (bool, bool) {
        let mut rng = Rng(seed | 1);
        // Reuse the fixture's KEYS across seeds (founder: make the test
        // faster by reusing keys, not by using fewer cases); only the DAG
        // is fresh per history.
        f.dag = Dag::new(VAULT);
        let items = [ITEM, [0x44u8; 16], [0x55u8; 16]];
        let n_items = 1 + rng.below(3) as usize;
        let n_ops = 8 + rng.below(40) as usize;
        let mut hashes: Vec<OpHash> = Vec::new();
        let mut lamports: std::collections::BTreeMap<OpHash, u64> =
            std::collections::BTreeMap::new();
        let mut item_of: std::collections::BTreeMap<OpHash, usize> =
            std::collections::BTreeMap::new();
        for i in 0..n_ops {
            let item_idx = rng.below(n_items as u64) as usize;
            let item = items[item_idx];
            let kind = match rng.below(100) {
                0..=19 => OpKind::Create,
                20..=64 => OpKind::Update,
                65..=79 => OpKind::Delete,
                _ => OpKind::Resolve,
            };
            let body: Vec<u8> =
                if kind == OpKind::Delete || (kind == OpKind::Resolve && rng.below(10) < 3) {
                    b"".to_vec() // delete, or resolve-to-delete
                } else {
                    item_bytes("T", &demo_password()).to_vec()
                };
            // Parents: never empty after the first op (a second genesis is
            // rejected); biased towards the same item to create joins.
            let parents: Vec<OpHash> = if i == 0 {
                vec![]
            } else {
                let same_item: Vec<OpHash> = hashes
                    .iter()
                    .copied()
                    .filter(|h| item_of.get(h) == Some(&item_idx))
                    .collect();
                let pool: &[OpHash] = if !same_item.is_empty() && rng.below(10) < 6 {
                    &same_item
                } else {
                    &hashes
                };
                let count = 1 + rng.below(3.min(pool.len() as u64)) as usize;
                let mut chosen: Vec<OpHash> = Vec::new();
                for _ in 0..count {
                    let h = pool[rng.below(pool.len() as u64) as usize];
                    if !chosen.contains(&h) {
                        chosen.push(h);
                    }
                }
                chosen
            };
            let lamport = if parents.is_empty() {
                1
            } else {
                parents
                    .iter()
                    .map(|h| lamports.get(h).copied().unwrap_or(1))
                    .max()
                    .unwrap_or(1)
                    + 1
            };
            let h = op_for(f, item, (i + 1) as u8, parents, lamport, kind, &body);
            hashes.push(h);
            lamports.insert(h, lamport);
            item_of.insert(h, item_idx);
        }

        // Reference setup: reachable set and per-item ops. The reference
        // itself is computed directly from the SPEC 6.6 definition (A1) and
        // shares no helper with the fast pass; the random histories already
        // contain ops of other items between an item's versions (parents
        // are drawn from all ops), which is the A1 cross-item-join case.
        let heads = f.dag.heads().to_vec();
        let reachable = f.dag.reachable_from(&heads).expect("reachable");
        let mut item_ops: BTreeMap<usize, Vec<OpHash>> = BTreeMap::new();
        for h in &reachable {
            let stored = f.dag.get(h).expect("op");
            if let Some(it) = stored.op().item_id() {
                if let Some(idx) = items.iter().position(|x| x == it) {
                    item_ops.entry(idx).or_default().push(*h);
                }
            }
        }

        let state = materialise(&f.dag, &f.vk).expect("materialise");
        let mut expected_conflicts = 0usize;
        for (idx, ops) in &item_ops {
            if ops.len() <= 1 {
                continue;
            }
            let mut reference = item_tips_reference(&f.dag, ops);
            reference.sort();
            let item_id = items[*idx];
            let produced: Option<Vec<OpHash>> = state
                .conflicts()
                .iter()
                .find(|c| c.item_id == item_id)
                .map(|c| {
                    let mut v: Vec<OpHash> = c.versions.iter().map(|v| v.op_hash).collect();
                    v.sort();
                    v
                });
            if reference.len() > 1 {
                expected_conflicts += 1;
                match produced {
                    Some(v) => assert_eq!(
                        v, reference,
                        "seed {seed}: item {idx} conflict versions differ (fast vs reference)"
                    ),
                    None => panic!(
                        "seed {seed}: item {idx} should conflict with {:?} but no conflict was reported",
                        reference
                    ),
                }
            } else if produced.is_some() {
                panic!(
                    "seed {seed}: item {idx} reported a conflict but the reference finds a single tip"
                );
            }
        }
        assert_eq!(
            state.conflicts().len(),
            expected_conflicts,
            "seed {seed}: conflict count differs"
        );

        // A1 evidence: does this history really exercise cross-item
        // ancestry? (between) an op whose parent belongs to another item
        // while that parent's history already contains an op of the op's
        // own item; (join) an op of another item with two parents of the
        // same item. Insertion order is topological here (parents are
        // always drawn from earlier ops), so ancestor sets are computed in
        // one pass.
        let pos_of: BTreeMap<OpHash, usize> =
            hashes.iter().enumerate().map(|(i, h)| (*h, i)).collect();
        let n = hashes.len();
        let mut anc: Vec<std::collections::BTreeSet<usize>> =
            vec![std::collections::BTreeSet::new(); n];
        let mut parents_pos: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (i, h) in hashes.iter().enumerate() {
            let stored = f.dag.get(h).expect("op");
            for par in stored.op().parents() {
                if let Some(&j) = pos_of.get(par) {
                    parents_pos[i].push(j);
                    anc[i].insert(j);
                    let inherited: Vec<usize> = anc[j].iter().copied().collect();
                    anc[i].extend(inherited);
                }
            }
        }
        let item_of_pos: Vec<usize> = hashes.iter().map(|h| item_of[h]).collect();
        let mut between = false;
        let mut join = false;
        for i in 0..n {
            let mi = item_of_pos[i];
            for &j in &parents_pos[i] {
                if item_of_pos[j] != mi && anc[j].iter().any(|&q| item_of_pos[q] == mi) {
                    between = true;
                }
            }
            for x in 0..parents_pos[i].len() {
                for y in (x + 1)..parents_pos[i].len() {
                    let px = parents_pos[i][x];
                    let py = parents_pos[i][y];
                    if item_of_pos[px] == item_of_pos[py] && item_of_pos[px] != mi {
                        join = true;
                    }
                }
            }
        }
        // A6: the two fast paths must agree with each other (and through
        // the comparison above with the reference) on every random history.
        FORCE_RANGE_WALK.with(|c| c.set(true));
        let state_rw = materialise(&f.dag, &f.vk).expect("materialise rw");
        FORCE_RANGE_WALK.with(|c| c.set(false));
        let proj = |st: &VaultState| -> Vec<([u8; 16], Vec<OpHash>)> {
            let mut v: Vec<([u8; 16], Vec<OpHash>)> = st
                .conflicts()
                .iter()
                .map(|c| {
                    let mut hs: Vec<OpHash> = c.versions.iter().map(|v| v.op_hash).collect();
                    hs.sort();
                    (c.item_id, hs)
                })
                .collect();
            v.sort();
            v
        };
        assert_eq!(
            proj(&state),
            proj(&state_rw),
            "seed {seed}: segmented and range-walk fast paths disagree"
        );

        (between, join)
    }

    /// 1.8 + 1.8b (founder): fast and reference agree on at least 1,000
    /// fixed-seed random histories — deletes, resolves, resolve-to-delete,
    /// illegal joins, partial resolves, several items. Fixed seeds; the
    /// seed is printed in the panic message when a case fails.
    #[test]
    fn fast_and_reference_agree_on_random_histories() {
        let mut f = Fixture::new();
        let mut between = 0usize;
        let mut join = 0usize;
        for seed in 1u64..=1000 {
            let (b, j) = check_random_history(&mut f, seed);
            between += b as usize;
            join += j as usize;
        }
        println!(
            "A1 evidence: {between}/1000 histories have an item's history running through another item's op; {join}/1000 have a cross-item join of same-item parents"
        );
        // Guard against a generator change that stops exercising the A1
        // cross-item cases (measured 545 and 527 of 1000 on 2026-12-27).
        assert!(
            between >= 400,
            "too few histories exercise cross-item ancestry: {between}/1000"
        );
        assert!(
            join >= 400,
            "too few histories exercise cross-item joins: {join}/1000"
        );
    }

    /// 1.8 (founder item 10): counts operations instead of timing. The fast
    /// pass must relax each DAG edge exactly once per item that has two or
    /// more ops — linear in the graph size, not quadratic in the versions.
    #[test]
    fn fast_pass_relaxes_each_edge_once_per_multi_op_item() {
        let mut f = Fixture::new();
        let items = [ITEM, [0x44u8; 16], [0x55u8; 16]];
        // 3 items x 4 concurrent versions each (star around one base op).
        let mut bases = Vec::new();
        for (i, item) in items.iter().enumerate() {
            // Only the first op of a vault may have no parents (a second
            // genesis is rejected), so the bases chain through each other.
            let (parents, lamport) = match bases.last() {
                None => (vec![], 1),
                Some(prev) => (vec![*prev], i as u64 + 1),
            };
            let body = item_bytes("T", &demo_password());
            let base = op_for(
                &mut f,
                *item,
                (i + 1) as u8,
                parents,
                lamport,
                OpKind::Create,
                &body,
            );
            bases.push(base);
            for v in 0..3u8 {
                op_for(
                    &mut f,
                    *item,
                    10 + (i as u8) * 10 + v,
                    vec![base],
                    lamport + 1,
                    OpKind::Update,
                    &body,
                );
            }
        }
        let heads = f.dag.heads().to_vec();
        let reachable = f.dag.reachable_from(&heads).expect("reachable");
        let mut edges = 0u64;
        for h in &reachable {
            edges += f
                .dag
                .get(h)
                .expect("op")
                .op()
                .parents()
                .iter()
                .filter(|p| reachable.contains(*p))
                .count() as u64;
        }
        // A6: the work counter is path-dependent; both paths are tested.
        // Range-walk path (forced): each edge relaxed at most once per
        // multi-op item — the 1.8 property, unchanged.
        FORCE_RANGE_WALK.with(|c| c.set(true));
        DP_EDGE_RELAXATIONS.with(|c| c.set(0));
        let state_rw = materialise(&f.dag, &f.vk).expect("materialise rw");
        FORCE_RANGE_WALK.with(|c| c.set(false));
        let relaxations = DP_EDGE_RELAXATIONS.with(|c| c.get());
        assert!(
            relaxations <= 3 * edges,
            "each edge relaxed at most once per multi-op item: got {relaxations} for {edges} edges"
        );
        assert!(relaxations > 0, "the pass did real work on a branching DAG");

        // Segmented path: each pair of an item's ops is ancestry-queried at
        // most once (k^2 per item) and the word-ops stay bounded by
        // pairs x words plus the per-op supersede loops.
        FORCE_SEGMENTED.with(|c| c.set(true));
        ANCESTRY_QUERIES.with(|c| c.set(0));
        SEG_WORD_OPS.with(|c| c.set(0));
        let state = materialise(&f.dag, &f.vk).expect("materialise");
        FORCE_SEGMENTED.with(|c| c.set(false));
        let queries = ANCESTRY_QUERIES.with(|c| c.get());
        let word_ops = SEG_WORD_OPS.with(|c| c.get());
        // 3 items x k=4 ops: k^2 = 16 pairs per item, words = 1.
        let pair_bound: u64 = 3 * 16;
        let word_bound: u64 = 3 * (16 + 2 * 4);
        assert!(
            queries > 0 && queries <= pair_bound,
            "each pair queried at most once: got {queries} for bound {pair_bound}"
        );
        assert!(
            word_ops <= word_bound,
            "word ops bounded: got {word_ops} for bound {word_bound}"
        );
        assert_eq!(state.conflicts().len(), 3, "each star item conflicts");
        // Both fast paths agree on this branching DAG.
        let proj = |st: &VaultState| -> Vec<([u8; 16], Vec<OpHash>)> {
            let mut v: Vec<([u8; 16], Vec<OpHash>)> = st
                .conflicts()
                .iter()
                .map(|c| {
                    let mut hs: Vec<OpHash> = c.versions.iter().map(|v| v.op_hash).collect();
                    hs.sort();
                    (c.item_id, hs)
                })
                .collect();
            v.sort();
            v
        };
        assert_eq!(proj(&state), proj(&state_rw), "fast paths disagree");
    }

    /// Helper for large histories: like op_for but with a full 16-byte
    /// op_id (op_for repeats a single byte, which collides past 256 ops).
    fn op_full(
        f: &mut Fixture,
        item: [u8; 16],
        counter: u32,
        parents: Vec<OpHash>,
        lamport: u64,
        kind: OpKind,
        body: &[u8],
    ) -> OpHash {
        let mut op_id = [0u8; 16];
        op_id[..4].copy_from_slice(&counter.to_le_bytes());
        let env = Op::seal_payload(&f.vk, &VAULT, &item, kind, body).expect("seal");
        let op = Op::new(
            VAULT,
            op_id,
            parents,
            lamport,
            f.id_a,
            at("2026-11-05T10:00:00Z"),
            kind,
            Some(item),
            env,
            crate::crypto::keys::vault_key_id(&f.vk, &VAULT),
        )
        .expect("op")
        .sign(&f.device_a)
        .expect("sign");
        f.dag.add(op, &f.registry).expect("add")
    }

    /// 1.8 (founder item 10): benchmark — run with
    ///
    /// (release profile for meaningful numbers). Prints fast vs reference
    /// times for the conflict pass on 1000x5, 5000x3 and 1x1000 histories.
    #[test]
    #[ignore]
    fn bench_materialise_conflict_pass() {
        for (items_n, versions) in [(1000usize, 5usize), (5000, 3), (1, 1000)] {
            let mut f = Fixture::new();
            let t_build = std::time::Instant::now();
            let mut counter = 1u32;
            let mut prev_base: Option<OpHash> = None;
            for i in 0..items_n {
                let mut item = [0u8; 16];
                item[..4].copy_from_slice(&(i as u32).to_le_bytes());
                item[15] = 0x33;
                // Only one genesis per vault: chain the bases.
                let (parents, lamport) = match prev_base {
                    None => (vec![], 1u64),
                    Some(prev) => (vec![prev], i as u64 + 1),
                };
                let body = item_bytes("T", &demo_password());
                let base = op_full(
                    &mut f,
                    item,
                    counter,
                    parents,
                    lamport,
                    OpKind::Create,
                    &body,
                );
                counter += 1;
                prev_base = Some(base);
                for _ in 0..versions - 1 {
                    op_full(
                        &mut f,
                        item,
                        counter,
                        vec![base],
                        lamport + 1,
                        OpKind::Update,
                        &body,
                    );
                    counter += 1;
                }
            }
            let build = t_build.elapsed();
            let heads = f.dag.heads().to_vec();
            let reachable = f.dag.reachable_from(&heads).expect("reachable");
            let mut item_ops: BTreeMap<[u8; 16], Vec<OpHash>> = BTreeMap::new();
            for h in &reachable {
                let stored = f.dag.get(h).expect("op");
                if let Some(it) = stored.op().item_id() {
                    item_ops.entry(*it).or_default().push(*h);
                }
            }
            // Reference (A1 definition-direct) timing over the same per-item
            // inputs. Skipped for the largest shape: the reference is the
            // slow path this step replaces, and timing it there would
            // dominate the run.
            let t_ref = std::time::Instant::now();
            let mut ref_total = 0usize;
            for ops in item_ops
                .values()
                .take(if items_n > 1000 { 0 } else { usize::MAX })
            {
                if ops.len() <= 1 {
                    continue;
                }
                ref_total += item_tips_reference(&f.dag, ops).len();
            }
            let ref_time = t_ref.elapsed();
            // Fast (production) timing: full materialise, with the
            // conflict pass and the decryption time printed separately
            // (1.8b, founder: show the two apart).
            TIPS_NANOS.with(|c| c.set(0));
            DECRYPT_NANOS.with(|c| c.set(0));
            let t_fast = std::time::Instant::now();
            let state = materialise(&f.dag, &f.vk).expect("materialise");
            let fast_time = t_fast.elapsed();
            let tips_nanos = TIPS_NANOS.with(|c| c.get());
            let decrypt_nanos = DECRYPT_NANOS.with(|c| c.get());
            println!(
                "BENCH items={items_n} versions={versions} ops={} build={build:?} reference_tips={ref_time:?} (tips {}) fast_materialise={fast_time:?} conflict_pass={:.3?} decrypt={:.3?} conflicts={}",
                reachable.len(),
                ref_total,
                std::time::Duration::from_nanos(tips_nanos),
                std::time::Duration::from_nanos(decrypt_nanos),
                state.conflicts().len()
            );
        }
    }

    /// 1.8b helper: build one realistic history shape and return
    /// (ops, edge relaxations of the conflict pass). All ops are real
    /// signed ops, so this measures the production pass end to end.
    fn count_shape(shape: &str, items_n: usize) -> (usize, u64, u64, usize) {
        fn add(
            f: &mut Fixture,
            counter: &mut u32,
            lamports: &mut std::collections::BTreeMap<OpHash, u64>,
            item: [u8; 16],
            parents: Vec<OpHash>,
            kind: OpKind,
        ) -> OpHash {
            let lamport = if parents.is_empty() {
                1
            } else {
                parents
                    .iter()
                    .map(|h| lamports.get(h).copied().unwrap_or(1))
                    .max()
                    .unwrap_or(1)
                    + 1
            };
            let body = item_bytes("T", &demo_password());
            let h = op_full(f, item, *counter, parents, lamport, kind, &body);
            *counter += 1;
            lamports.insert(h, lamport);
            h
        }
        fn item_id(i: usize) -> [u8; 16] {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&(i as u32).to_le_bytes());
            id[15] = 0x33;
            id
        }
        let mut f = Fixture::new();
        let mut counter = 1u32;
        let mut lamports: std::collections::BTreeMap<OpHash, u64> =
            std::collections::BTreeMap::new();
        match shape {
            // A: one long shared history; edits to different items follow
            // each other in bursts of three, and versions 2 and 3 are
            // siblings (a real two-version conflict per item).
            "sequential" => {
                let mut prev: Option<OpHash> = None;
                for i in 0..items_n {
                    let item = item_id(i);
                    let parents = match prev {
                        None => vec![],
                        Some(p) => vec![p],
                    };
                    let v1 = add(
                        &mut f,
                        &mut counter,
                        &mut lamports,
                        item,
                        parents,
                        OpKind::Create,
                    );
                    let v2 = add(
                        &mut f,
                        &mut counter,
                        &mut lamports,
                        item,
                        vec![v1],
                        OpKind::Update,
                    );
                    add(
                        &mut f,
                        &mut counter,
                        &mut lamports,
                        item,
                        vec![v1],
                        OpKind::Update,
                    );
                    prev = Some(v2);
                }
            }
            // B: several devices working in parallel — four device chains
            // from one genesis that merge every fifth item; each item's
            // three versions are created consecutively by one device.
            "parallel" => {
                let devices = 4usize;
                let genesis = add(
                    &mut f,
                    &mut counter,
                    &mut lamports,
                    item_id(0),
                    vec![],
                    OpKind::Create,
                );
                let mut tips: Vec<OpHash> = vec![genesis; devices];
                let mut item_i = 1usize;
                while item_i < items_n {
                    for d in 0..devices {
                        if item_i >= items_n {
                            break;
                        }
                        let item = item_id(item_i);
                        let v1 = add(
                            &mut f,
                            &mut counter,
                            &mut lamports,
                            item,
                            vec![tips[d]],
                            OpKind::Create,
                        );
                        add(
                            &mut f,
                            &mut counter,
                            &mut lamports,
                            item,
                            vec![v1],
                            OpKind::Update,
                        );
                        let v3 = add(
                            &mut f,
                            &mut counter,
                            &mut lamports,
                            item,
                            vec![v1],
                            OpKind::Update,
                        );
                        tips[d] = v3;
                        item_i += 1;
                        if item_i.is_multiple_of(5) {
                            let other = tips[(d + 1) % devices];
                            let parents = if other == tips[d] {
                                vec![tips[d]]
                            } else {
                                vec![tips[d], other]
                            };
                            let m = add(
                                &mut f,
                                &mut counter,
                                &mut lamports,
                                item_id(item_i % items_n),
                                parents,
                                OpKind::Update,
                            );
                            tips[d] = m;
                        }
                    }
                }
            }
            // C: interleaved round-robin on a single chain — item i's
            // versions sit at positions i, I+i, 2I+i, so its index range
            // spans most of the graph. A pure chain can never conflict, so
            // the chain fast path must reduce this shape to zero work.
            "interleaved" => {
                let mut prev: Option<OpHash> = None;
                for round in 0..3usize {
                    for i in 0..items_n {
                        let item = item_id(i);
                        let parents = match prev {
                            None => vec![],
                            Some(p) => vec![p],
                        };
                        let kind = if round == 0 {
                            OpKind::Create
                        } else {
                            OpKind::Update
                        };
                        let h = add(&mut f, &mut counter, &mut lamports, item, parents, kind);
                        prev = Some(h);
                    }
                }
            }
            // D: a star forest — every item's versions are direct
            // children of the one genesis and are leaves. Exact skip (a)
            // applies: zero edge relaxations.
            "star" => {
                let genesis = add(
                    &mut f,
                    &mut counter,
                    &mut lamports,
                    item_id(0),
                    vec![],
                    OpKind::Create,
                );
                for i in 1..items_n {
                    let item = item_id(i);
                    for _ in 0..3usize {
                        add(
                            &mut f,
                            &mut counter,
                            &mut lamports,
                            item,
                            vec![genesis],
                            OpKind::Update,
                        );
                    }
                }
            }
            // E: the interleaved chain plus ONE extra branch op, which
            // defeats the single-chain fast path. Known super-linear shape
            // (measured for the record in the growth test, not asserted):
            // each item's versions sit far apart in any topological order
            // of a near-chain, so its index range grows with the vault.
            "interleaved_branch" => {
                let mut prev: Option<OpHash> = None;
                let mut middle: Option<OpHash> = None;
                for round in 0..3usize {
                    for i in 0..items_n {
                        let item = item_id(i);
                        let parents = match prev {
                            None => vec![],
                            Some(p) => vec![p],
                        };
                        let kind = if round == 0 {
                            OpKind::Create
                        } else {
                            OpKind::Update
                        };
                        let h = add(&mut f, &mut counter, &mut lamports, item, parents, kind);
                        if round == 1 && i == items_n / 2 {
                            middle = Some(h);
                        }
                        prev = Some(h);
                    }
                }
                if let Some(m) = middle {
                    add(
                        &mut f,
                        &mut counter,
                        &mut lamports,
                        item_id(0),
                        vec![m],
                        OpKind::Update,
                    );
                }
            }
            _ => panic!("unknown shape {shape}"),
        }
        let heads = f.dag.heads().to_vec();
        let reachable = f.dag.reachable_from(&heads).expect("reachable");
        let ops = reachable.len();
        DP_EDGE_RELAXATIONS.with(|c| c.set(0));
        ANCESTRY_QUERIES.with(|c| c.set(0));
        SEG_WORD_OPS.with(|c| c.set(0));
        SEG_BUILD_OPS.with(|c| c.set(0));
        let state = materialise(&f.dag, &f.vk).expect("materialise");
        // A6: pass work (range-walk relaxations + segmented queries/word
        // ops) and the one-time segment build are counted separately.
        let pass_work = DP_EDGE_RELAXATIONS.with(|c| c.get())
            + ANCESTRY_QUERIES.with(|c| c.get())
            + SEG_WORD_OPS.with(|c| c.get());
        let build_ops = SEG_BUILD_OPS.with(|c| c.get());
        let n_conflicts = state.conflicts().len();
        println!(
            "GROWTH shape={shape} items={items_n} ops={ops} pass_work={pass_work} build_ops={build_ops} conflicts={n_conflicts}"
        );
        (ops, pass_work + build_ops, pass_work, n_conflicts)
    }

    /// Compares a materialise result with the definition-direct reference
    /// for every multi-op item (A6 cap test helper).
    fn assert_matches_reference(f: &Fixture, state: &VaultState) {
        let mut item_ops: BTreeMap<[u8; 16], Vec<OpHash>> = BTreeMap::new();
        let heads = f.dag.heads().to_vec();
        for h in f.dag.reachable_from(&heads).expect("reachable") {
            if let Some(it) = f.dag.get(&h).expect("op").op().item_id() {
                item_ops.entry(*it).or_default().push(h);
            }
        }
        let mut expected = 0usize;
        for (item_id, ops) in &item_ops {
            if ops.len() <= 1 {
                continue;
            }
            let mut reference = item_tips_reference(&f.dag, ops);
            reference.sort();
            let produced: Option<Vec<OpHash>> = state
                .conflicts()
                .iter()
                .find(|c| c.item_id == *item_id)
                .map(|c| {
                    let mut v: Vec<OpHash> = c.versions.iter().map(|v| v.op_hash).collect();
                    v.sort();
                    v
                });
            if reference.len() > 1 {
                expected += 1;
                assert_eq!(
                    produced.as_ref(),
                    Some(&reference),
                    "item conflict versions differ from the reference"
                );
            } else {
                assert!(
                    produced.is_none(),
                    "conflict reported but the reference finds a single tip"
                );
            }
        }
        assert_eq!(
            state.conflicts().len(),
            expected,
            "conflict count differs from the reference"
        );
    }

    /// A6 (founder): the segment-closure memory cap, both sides. A ladder
    /// history where every op joins the two previous ops makes the closures
    /// quadratic in the segment count (n(n+1)/2 entries). Under the cap the
    /// segmented path runs; over it the build stops and every item falls
    /// back to the range-walk path. Both sides must match the reference,
    /// and a genuinely conflicted item is included so the comparison is
    /// not vacuous.
    #[test]
    fn segment_cap_falls_back_and_both_sides_match_the_reference() {
        fn ladder(f: &mut Fixture, n: usize, items: usize) -> Vec<OpHash> {
            let mut hashes: Vec<OpHash> = Vec::with_capacity(n);
            let mut counter = 1u32;
            for i in 0..n {
                let parents: Vec<OpHash> = match i {
                    0 => vec![],
                    1 => vec![hashes[0]],
                    _ => vec![hashes[i - 1], hashes[i - 2]],
                };
                let mut item = [0u8; 16];
                item[..4].copy_from_slice(&((i % items) as u32).to_le_bytes());
                item[15] = 0x77;
                let kind = if i == 0 {
                    OpKind::Create
                } else {
                    OpKind::Update
                };
                let body = item_bytes("T", &demo_password());
                let h = op_full(f, item, counter, parents, (i + 1) as u64, kind, &body);
                counter += 1;
                hashes.push(h);
            }
            // One genuinely conflicted item: two concurrent versions.
            let mut xid = [0u8; 16];
            xid[0] = 0xEE;
            xid[15] = 0x99;
            let body = item_bytes("T", &demo_password());
            op_full(f, xid, counter, vec![hashes[5]], 7, OpKind::Update, &body);
            op_full(
                f,
                xid,
                counter + 1,
                vec![hashes[10]],
                12,
                OpKind::Update,
                &body,
            );
            hashes
        }

        // Under the cap: n=1200 -> ~720k closure entries < 1_000_000.
        let mut f = Fixture::new();
        ladder(&mut f, 1200, 60);
        RANGE_WALK_USED.with(|c| c.set(0));
        PEAK_SEGMENT_BYTES.with(|c| c.set(0));
        let state = materialise(&f.dag, &f.vk).expect("materialise under cap");
        let used = RANGE_WALK_USED.with(|c| c.get());
        let peak = PEAK_SEGMENT_BYTES.with(|c| c.get());
        println!(
            "CAP under: range_walk_items={used} peak_segment_bytes={peak} conflicts={}",
            state.conflicts().len()
        );
        assert_eq!(used, 0, "under the cap the segmented path must be used");
        assert!(peak > 0, "segment memory must be measured");
        assert_eq!(state.conflicts().len(), 1, "the conflicted item conflicts");
        assert_matches_reference(&f, &state);

        // Over the cap: n=1500 -> ~1.13M entries > 1_000_000 -> fallback.
        let mut f2 = Fixture::new();
        ladder(&mut f2, 1500, 60);
        RANGE_WALK_USED.with(|c| c.set(0));
        let state2 = materialise(&f2.dag, &f2.vk).expect("materialise over cap");
        let used2 = RANGE_WALK_USED.with(|c| c.get());
        println!(
            "CAP over: range_walk_items={used2} conflicts={}",
            state2.conflicts().len()
        );
        assert!(
            used2 > 0,
            "over the cap the range-walk fallback must be used"
        );
        assert_eq!(state2.conflicts().len(), 1, "the conflicted item conflicts");
        assert_matches_reference(&f2, &state2);
    }

    /// 1.8b (founder): operation-count growth check, not a timing test.
    /// When the ops double, the count must roughly double (at most 2.5x),
    /// on realistic shapes — not become four times as large.
    ///
    /// Runs in the RELEASE profile: building ~114k real signed ops across
    /// all shapes and sizes takes minutes in debug (ed25519 + AEAD per
    /// op), seconds in release. Run with:
    /// cargo test -p studge-core --release --lib oplog::materialise
    ///   -- --ignored --nocapture
    #[test]
    #[ignore = "benchmark-scale op-count test; run in release (see doc comment)"]
    fn conflict_pass_growth_is_roughly_linear() {
        // A6 (founder): interleaved_branch (one branch in a long near-chain)
        // is now ASSERTED, not just printed — the segmented path must keep
        // it linear so it can no longer grow x4 unnoticed. Before A6 it was
        // the documented super-linear shape (exactly x4 per doubling).
        for shape in [
            "sequential",
            "parallel",
            "interleaved",
            "star",
            "interleaved_branch",
        ] {
            let mut prev: Option<(usize, u64)> = None;
            for items_n in [1000usize, 2000, 4000, 8000] {
                let (ops, work, pass_work, n_conflicts) = count_shape(shape, items_n);
                if shape == "interleaved" {
                    // A pure chain: the fast path must find zero conflicts
                    // and do zero per-item pass work (the one-time segment
                    // build is O(n) and counted in `work`).
                    assert_eq!(n_conflicts, 0, "interleaved chain must not conflict");
                    assert_eq!(
                        pass_work, 0,
                        "interleaved chain must skip the per-item pass"
                    );
                }
                if let Some((prev_ops, prev_count)) = prev {
                    let ops_ratio = ops as f64 / prev_ops as f64;
                    let count_ratio = if prev_count == 0 {
                        1.0
                    } else {
                        work as f64 / prev_count as f64
                    };
                    println!(
                        "GROWTH shape={shape} ops {prev_ops}->{ops} (x{ops_ratio:.2}) work x{count_ratio:.2}"
                    );
                    assert!(
                        count_ratio <= 1.5 * ops_ratio,
                        "shape {shape}: work grew x{count_ratio:.2} while ops grew x{ops_ratio:.2} — super-linear"
                    );
                }
                prev = Some((ops, work));
            }
        }
    }

    /// A1/A6 measurement (founder): time and PEAK SCRATCH MEMORY of the new
    /// bitset conflict pass on the review's shapes. Run in RELEASE:
    /// cargo test -p studge-core --release --lib a1_branch_shape -- --ignored --nocapture
    #[test]
    #[ignore]
    fn a1_branch_shape_timing_and_memory() {
        fn item_id(i: usize) -> [u8; 16] {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&(i as u32).to_le_bytes());
            id[15] = 0x33;
            id
        }
        fn add(
            f: &mut Fixture,
            counter: &mut u32,
            lamports: &mut BTreeMap<OpHash, u64>,
            item: [u8; 16],
            parents: Vec<OpHash>,
            kind: OpKind,
        ) -> OpHash {
            let lamport = if parents.is_empty() {
                1
            } else {
                parents
                    .iter()
                    .map(|h| lamports.get(h).copied().unwrap_or(1))
                    .max()
                    .unwrap_or(1)
                    + 1
            };
            let body = item_bytes("T", &demo_password());
            let h = op_full(f, item, *counter, parents, lamport, kind, &body);
            *counter += 1;
            lamports.insert(h, lamport);
            h
        }
        fn report(f: &Fixture, label: &str, total: std::time::Duration) {
            let ops = f.dag.reachable_from(&f.dag.heads()).expect("r").len();
            let tips = TIPS_NANOS.with(|c| c.get());
            let decrypt = DECRYPT_NANOS.with(|c| c.get());
            let peak = PEAK_SCRATCH_BYTES.with(|c| c.get());
            let seg_peak = PEAK_SEGMENT_BYTES.with(|c| c.get());
            let rw = RANGE_WALK_USED.with(|c| c.get());
            println!(
                "A1MEASURE shape={label} ops={ops} total={total:?} conflict_pass={}us decrypt={}us peak_scratch={}bytes peak_segment={}bytes range_walk_items={rw}",
                tips / 1000,
                decrypt / 1000,
                peak,
                seg_peak
            );
        }

        fn reset_counters() {
            PEAK_SCRATCH_BYTES.with(|c| c.set(0));
            PEAK_SEGMENT_BYTES.with(|c| c.set(0));
            TIPS_NANOS.with(|c| c.set(0));
            DECRYPT_NANOS.with(|c| c.set(0));
            RANGE_WALK_USED.with(|c| c.set(0));
        }

        // Shape A: 5,000 items x 6 versions in one long shared chain plus
        // ONE branch op in the middle (the review's "5,000 x 6 with one
        // branch" shape; 1.38 s on the pre-A1 code, target < 0.5 s).
        {
            let items_n = 5000usize;
            let mut f = Fixture::new();
            let mut counter = 1u32;
            let mut lamports: BTreeMap<OpHash, u64> = BTreeMap::new();
            let mut prev: Option<OpHash> = None;
            let mut middle: Option<OpHash> = None;
            for round in 0..6usize {
                for i in 0..items_n {
                    let parents = match prev {
                        None => vec![],
                        Some(p) => vec![p],
                    };
                    let kind = if round == 0 {
                        OpKind::Create
                    } else {
                        OpKind::Update
                    };
                    let h = add(
                        &mut f,
                        &mut counter,
                        &mut lamports,
                        item_id(i),
                        parents,
                        kind,
                    );
                    if round == 2 && i == items_n / 2 {
                        middle = Some(h);
                    }
                    prev = Some(h);
                }
            }
            if let Some(m) = middle {
                add(
                    &mut f,
                    &mut counter,
                    &mut lamports,
                    item_id(0),
                    vec![m],
                    OpKind::Update,
                );
            }
            PEAK_SCRATCH_BYTES.with(|c| c.set(0));
            TIPS_NANOS.with(|c| c.set(0));
            DECRYPT_NANOS.with(|c| c.set(0));
            let t = std::time::Instant::now();
            let _state = materialise(&f.dag, &f.vk).expect("materialise");
            let total = t.elapsed();
            report(&f, "5000x6+1branch", total);
        }

        // Shape B: 1 item x 1,000 versions in a chain plus ONE branch op
        // (defeats the chain/line/leaf skips so the bitset DP really runs
        // with k = 1,001 -> 16 words per row).
        {
            let mut f = Fixture::new();
            let mut counter = 1u32;
            let mut lamports: BTreeMap<OpHash, u64> = BTreeMap::new();
            let item = item_id(0);
            let mut prev: Option<OpHash> = None;
            let mut middle: Option<OpHash> = None;
            for i in 0..1000usize {
                let parents = match prev {
                    None => vec![],
                    Some(p) => vec![p],
                };
                let kind = if i == 0 {
                    OpKind::Create
                } else {
                    OpKind::Update
                };
                let h = add(&mut f, &mut counter, &mut lamports, item, parents, kind);
                if i == 500 {
                    middle = Some(h);
                }
                prev = Some(h);
            }
            if let Some(m) = middle {
                add(
                    &mut f,
                    &mut counter,
                    &mut lamports,
                    item,
                    vec![m],
                    OpKind::Update,
                );
            }
            PEAK_SCRATCH_BYTES.with(|c| c.set(0));
            TIPS_NANOS.with(|c| c.set(0));
            DECRYPT_NANOS.with(|c| c.set(0));
            let t = std::time::Instant::now();
            let _state = materialise(&f.dag, &f.vk).expect("materialise");
            let total = t.elapsed();
            report(&f, "1x1000+1branch", total);
        }

        // Shapes C and D (founder): the review's 1,000 x 5 and 5,000 x 3
        // shapes — a long shared chain plus one branch op.
        fn chain_shape(items_n: usize, rounds: usize) -> Fixture {
            let mut f = Fixture::new();
            let mut counter = 1u32;
            let mut lamports: BTreeMap<OpHash, u64> = BTreeMap::new();
            let mut prev: Option<OpHash> = None;
            let mut middle: Option<OpHash> = None;
            for round in 0..rounds {
                for i in 0..items_n {
                    let parents = match prev {
                        None => vec![],
                        Some(p) => vec![p],
                    };
                    let kind = if round == 0 {
                        OpKind::Create
                    } else {
                        OpKind::Update
                    };
                    let h = add(
                        &mut f,
                        &mut counter,
                        &mut lamports,
                        item_id(i),
                        parents,
                        kind,
                    );
                    if round == 1 && i == items_n / 2 {
                        middle = Some(h);
                    }
                    prev = Some(h);
                }
            }
            if let Some(m) = middle {
                add(
                    &mut f,
                    &mut counter,
                    &mut lamports,
                    item_id(0),
                    vec![m],
                    OpKind::Update,
                );
            }
            f
        }
        for (items_n, rounds, label) in [
            (1000usize, 5usize, "1000x5+1branch"),
            (5000usize, 3usize, "5000x3+1branch"),
        ] {
            let f = chain_shape(items_n, rounds);
            reset_counters();
            let t = std::time::Instant::now();
            let _state = materialise(&f.dag, &f.vk).expect("materialise");
            let total = t.elapsed();
            report(&f, label, total);
        }

        // Shape E (founder): 5,000 x 6 with THREE devices that branch and
        // join 100 times. Chain ops are signed round-robin by three
        // devices; 100 extra join ops each merge two distant chain points.
        #[allow(clippy::too_many_arguments)]
        fn add3(
            f: &mut Fixture,
            registry: &DeviceRegistry,
            keys: &[(SigningKeyPair, [u8; 16])],
            counter: &mut u32,
            lamports: &mut BTreeMap<OpHash, u64>,
            item: [u8; 16],
            parents: Vec<OpHash>,
            kind: OpKind,
            dev: usize,
        ) -> OpHash {
            let lamport = if parents.is_empty() {
                1
            } else {
                parents
                    .iter()
                    .map(|h| lamports.get(h).copied().unwrap_or(1))
                    .max()
                    .unwrap_or(1)
                    + 1
            };
            let body = item_bytes("T", &demo_password());
            let mut op_id = [0u8; 16];
            op_id[..4].copy_from_slice(&counter.to_le_bytes());
            let env = Op::seal_payload(&f.vk, &VAULT, &item, kind, &body).expect("seal");
            let (key, dev_id) = &keys[dev];
            let op = Op::new(
                VAULT,
                op_id,
                parents,
                lamport,
                *dev_id,
                at("2026-11-05T10:00:00Z"),
                kind,
                Some(item),
                env,
                crate::crypto::keys::vault_key_id(&f.vk, &VAULT),
            )
            .expect("op")
            .sign(key)
            .expect("sign");
            *counter += 1;
            let h = op.hash().expect("hash");
            lamports.insert(h, lamport);
            f.dag.add(op, registry).expect("add");
            h
        }
        {
            let items_n = 5000usize;
            let rounds = 6usize;
            let mut f = Fixture::new();
            let dev_c = SigningKeyPair::from_seed([4u8; 32]);
            let id_c = [0x0Cu8; 16];
            let cert_c = DeviceCertificate::create(
                &f.identity,
                ACCOUNT,
                id_c,
                dev_c.public_bytes(),
                at("2026-11-05T09:00:00Z"),
            )
            .expect("cert c");
            let mut registry3 = f.registry.clone();
            registry3
                .certify(&cert_c, &at("2026-11-05T09:30:00Z"))
                .expect("certify c");
            let keys: Vec<(SigningKeyPair, [u8; 16])> = vec![
                (SigningKeyPair::from_seed([2u8; 32]), f.id_a),
                (SigningKeyPair::from_seed([3u8; 32]), f.id_b),
                (dev_c, id_c),
            ];
            let mut counter = 1u32;
            let mut lamports: BTreeMap<OpHash, u64> = BTreeMap::new();
            let mut chain: Vec<OpHash> = Vec::new();
            let mut prev: Option<OpHash> = None;
            for round in 0..rounds {
                for i in 0..items_n {
                    let parents = match prev {
                        None => vec![],
                        Some(p) => vec![p],
                    };
                    let kind = if round == 0 {
                        OpKind::Create
                    } else {
                        OpKind::Update
                    };
                    let dev = (round * items_n + i) % 3;
                    let h = add3(
                        &mut f,
                        &registry3,
                        &keys,
                        &mut counter,
                        &mut lamports,
                        item_id(i),
                        parents,
                        kind,
                        dev,
                    );
                    chain.push(h);
                    prev = Some(h);
                }
            }
            let clen = chain.len();
            for j in 0..100usize {
                let p1 = chain[(j * 137 + 11) % clen];
                let p2 = chain[(j * 271 + 503) % clen];
                let parents = if p1 == p2 { vec![p1] } else { vec![p1, p2] };
                add3(
                    &mut f,
                    &registry3,
                    &keys,
                    &mut counter,
                    &mut lamports,
                    item_id(j),
                    parents,
                    OpKind::Update,
                    j % 3,
                );
            }
            reset_counters();
            let t = std::time::Instant::now();
            let state = materialise(&f.dag, &f.vk).expect("materialise");
            let total = t.elapsed();
            println!(
                "A1MEASURE shape=5000x6-3dev-100joins conflicts={}",
                state.conflicts().len()
            );
            report(&f, "5000x6-3dev-100joins", total);
        }
    }
}

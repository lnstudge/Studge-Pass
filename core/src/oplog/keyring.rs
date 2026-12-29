//! The vault key ring (K2, SPEC §6.1a): every vault key a client holds for
//! one vault, and the rule that selects which key opens which op.
//!
//! A version-2 op names the key that sealed it (`key_id`); a version-1 op
//! names none and is opened with the vault's FIRST key. A client never
//! tries one key after another on a version-2 op: a key that does not match
//! the named `key_id` is refused with `CoreError::VaultKeyUnavailable`, its
//! own clear error that names no secret and does not look like damaged data.

use std::collections::HashMap;

use crate::crypto::aead::Envelope;
use crate::crypto::keys::{unwrap_vault_key, vault_key_id, AccountKey, VaultKey};
use crate::error::{CoreError, CoreResult};
use crate::oplog::dag::Dag;
use crate::oplog::op::{Op, OpKind};
use crate::storage::{LocalStore, LEGACY_VAULT_KEY_ID};

/// Where an op's payload key comes from (K2).
///
/// [`Op::open_payload`] still verifies the op's own `key_id` against the
/// key it is given, so any source that hands out the wrong key produces
/// `VaultKeyUnavailable`, never a silent wrong decryption.
pub trait KeySource {
    /// The key that opens `op`'s payload, or a clear error.
    fn key_for(&self, op: &Op) -> CoreResult<&VaultKey>;
}

/// A single vault key used as the source for every op.
///
/// Single-key clients (and most tests) use this: the op's own `key_id`
/// check inside [`Op::open_payload`] refuses a version-2 op this key did
/// not seal, so the behaviour stays correct without a ring.
impl KeySource for VaultKey {
    fn key_for(&self, _op: &Op) -> CoreResult<&VaultKey> {
        Ok(self)
    }
}

/// Every vault key a client holds for one vault, selected per op (K2).
pub struct VaultKeyRing {
    by_id: HashMap<[u8; 16], VaultKey>,
    first_key_id: Option<[u8; 16]>,
    /// K4: key ids named by rotation ops in the vault's history — every
    /// retired key. Computed once at load (load_vault_keyring) from the
    /// DAG; the write key is the held key no rotation names.
    retired: std::collections::BTreeSet<[u8; 16]>,
}

impl std::fmt::Debug for VaultKeyRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Key ids are public one-way digests (§6.1a); the keys themselves
        // are never printed.
        f.debug_struct("VaultKeyRing")
            .field("key_ids", &self.key_ids())
            .field("first_key_id", &self.first_key_id)
            .finish()
    }
}

impl VaultKeyRing {
    /// A ring holding one key, as both the named key and the first key.
    pub fn single(vault_id: &[u8; 16], vk: VaultKey) -> Self {
        let key_id = vault_key_id(&vk, vault_id);
        let mut by_id = HashMap::new();
        by_id.insert(key_id, vk);
        Self {
            by_id,
            first_key_id: Some(key_id),
            retired: std::collections::BTreeSet::new(),
        }
    }

    /// Builds a ring from (key_id, key) pairs, verifying each key id
    /// against the key itself. A pair that does not match is refused with
    /// `CoreError::VaultKeyMismatch`.
    pub fn from_pairs(vault_id: &[u8; 16], pairs: Vec<([u8; 16], VaultKey)>) -> CoreResult<Self> {
        let mut by_id = HashMap::new();
        for (key_id, vk) in pairs {
            if vault_key_id(&vk, vault_id) != key_id {
                return Err(CoreError::VaultKeyMismatch);
            }
            by_id.insert(key_id, vk);
        }
        Ok(Self {
            by_id,
            first_key_id: None,
            retired: std::collections::BTreeSet::new(),
        })
    }

    /// The key ids in the ring, sorted. Public one-way digests (§6.1a).
    pub fn key_ids(&self) -> Vec<[u8; 16]> {
        let mut ids: Vec<[u8; 16]> = self.by_id.keys().copied().collect();
        ids.sort();
        ids
    }

    /// The key new ops are written with (K4): the key of the newest
    /// rotation in the vault's own history — equivalently, the held key
    /// that NO rotation op names, because every retired key is named by
    /// the rotation that retired it. The retired set is computed once at
    /// load from the DAG (`load_vault_keyring`).
    ///
    /// - Exactly one candidate: that key writes.
    /// - Several candidates: concurrent rotations (neither having seen the
    ///   other) — `CoreError::ConcurrentRotations`; the owner must rotate
    ///   again before writing, because each removed member may hold the
    ///   other key.
    /// - No candidate but keys are held: every held key was retired —
    ///   `CoreError::NoCurrentVaultKey` (for example a removed member).
    /// - No keys at all: `CoreError::VaultKeyUnavailable`.
    pub fn write_key(&self) -> CoreResult<&VaultKey> {
        let mut candidates: Vec<&[u8; 16]> = self
            .by_id
            .keys()
            .filter(|kid| !self.retired.contains(*kid))
            .collect();
        candidates.sort_unstable();
        match candidates.len() {
            0 => {
                if self.by_id.is_empty() {
                    Err(CoreError::VaultKeyUnavailable)
                } else {
                    Err(CoreError::NoCurrentVaultKey)
                }
            }
            1 => self
                .by_id
                .get(candidates[0])
                .ok_or(CoreError::VaultKeyUnavailable),
            _ => Err(CoreError::ConcurrentRotations),
        }
    }

    /// How many keys the ring holds.
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Whether the ring holds no key.
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    /// Identifies the vault's FIRST key once, from the DAG (K2, SPEC
    /// §6.1a): the key that opens the genesis op — a root op with no
    /// parents. A version-2 root names its key; a version-1 root is opened
    /// with each stored key once, and the one that opens it is first. If
    /// several roots exist they must agree on the same first key.
    pub fn identify_first_key(&mut self, dag: &Dag) -> CoreResult<()> {
        if dag.is_empty() {
            return Ok(());
        }
        let reachable = dag.reachable_from(&dag.heads())?;
        let mut first: Option<[u8; 16]> = None;
        for hash in &reachable {
            let Some(stored) = dag.get(hash) else {
                continue;
            };
            let op = stored.op();
            if !op.parents().is_empty() {
                continue;
            }
            let key_id = match op.key_id() {
                Some(kid) => {
                    if !self.by_id.contains_key(kid) {
                        return Err(CoreError::VaultKeyUnavailable);
                    }
                    *kid
                }
                None => {
                    // A version-1 root names no key: try each stored key
                    // exactly once; only the first key opens it.
                    let mut found = None;
                    for (kid, vk) in &self.by_id {
                        if op.open_payload(vk, op.vault_id()).is_ok() {
                            found = Some(*kid);
                            break;
                        }
                    }
                    found.ok_or(CoreError::VaultKeyUnavailable)?
                }
            };
            match first {
                None => first = Some(key_id),
                Some(existing) if existing != key_id => {
                    return Err(CoreError::InvalidOp);
                }
                _ => {}
            }
        }
        self.first_key_id = first;
        Ok(())
    }
}

impl KeySource for VaultKeyRing {
    fn key_for(&self, op: &Op) -> CoreResult<&VaultKey> {
        match op.key_id() {
            Some(kid) => self.by_id.get(kid).ok_or(CoreError::VaultKeyUnavailable),
            None => {
                let first = self.first_key_id.ok_or(CoreError::VaultKeyUnavailable)?;
                self.by_id.get(&first).ok_or(CoreError::VaultKeyUnavailable)
            }
        }
    }
}

/// Loads and verifies every stored vault key for a vault and builds the
/// ring (K2). This is the shared unlock step every client uses:
///
/// - each stored envelope is unwrapped with the account key;
/// - the unwrapped key's own key id is recomputed — a row stored under a
///   different id is refused with `CoreError::VaultKeyMismatch` (the local
///   key store is corrupt or was tampered with);
/// - a legacy pre-v3 row (stored under [`LEGACY_VAULT_KEY_ID`]) is re-keyed
///   under its computed id in one transaction;
/// - the vault's first key is identified from the DAG.
pub fn load_vault_keyring<S: LocalStore>(
    store: &mut S,
    account_key: &AccountKey,
    vault_id: &[u8; 16],
    dag: &Dag,
) -> CoreResult<VaultKeyRing> {
    let (pairs, legacy) = collect_key_pairs(store, account_key, vault_id)?;
    for (computed, envelope) in legacy {
        store.rekey_vault_key(vault_id, &LEGACY_VAULT_KEY_ID, &computed, &envelope)?;
    }
    finish_ring(vault_id, pairs, dag)
}

/// S3 (B2): the same ring load as [`load_vault_keyring`] but with NO write —
/// for verification paths that open a store read-only (a backup file must
/// never be modified by the act of checking it). A legacy row is used under
/// its computed id without being re-keyed on disk.
pub fn load_vault_keyring_readonly<S: LocalStore>(
    store: &S,
    account_key: &AccountKey,
    vault_id: &[u8; 16],
    dag: &Dag,
) -> CoreResult<VaultKeyRing> {
    let (pairs, _legacy) = collect_key_pairs(store, account_key, vault_id)?;
    finish_ring(vault_id, pairs, dag)
}

/// Unwrapped vault keys as (key_id, key) pairs, plus the legacy rows still
/// needing a rekey write as (computed key id, envelope).
type KeyPairs = (Vec<([u8; 16], VaultKey)>, Vec<([u8; 16], Envelope)>);

/// Unwraps every stored vault key and verifies each key id against the key
/// itself. Returns the (key_id, key) pairs — a legacy row carries its
/// COMPUTED id — plus the legacy rows still needing a rekey write, as
/// (computed key id, envelope). All unwrapping happens before any caller
/// write, so a bad row never leaves a half-rekeyed store behind.
fn collect_key_pairs<S: LocalStore>(
    store: &S,
    account_key: &AccountKey,
    vault_id: &[u8; 16],
) -> CoreResult<KeyPairs> {
    let rows = store.list_vault_keys(vault_id)?;
    let mut pairs = Vec::with_capacity(rows.len());
    let mut legacy = Vec::new();
    for (key_id, envelope) in rows {
        let vk = unwrap_vault_key(account_key, vault_id, &envelope)?;
        let computed = vault_key_id(&vk, vault_id);
        if key_id == LEGACY_VAULT_KEY_ID {
            legacy.push((computed, envelope));
            pairs.push((computed, vk));
        } else if computed != key_id {
            return Err(CoreError::VaultKeyMismatch);
        } else {
            pairs.push((key_id, vk));
        }
    }
    Ok((pairs, legacy))
}

/// Builds the ring from verified pairs: first-key identification from the
/// DAG, then the K4 retired set.
fn finish_ring(
    vault_id: &[u8; 16],
    pairs: Vec<([u8; 16], VaultKey)>,
    dag: &Dag,
) -> CoreResult<VaultKeyRing> {
    let mut ring = VaultKeyRing::from_pairs(vault_id, pairs)?;
    ring.identify_first_key(dag)?;
    // K4: the retired set — key ids named by rotation ops in the vault's
    // history. A version-1 rotation names no key; ignoring it can only add
    // write-key candidates, which fails safe (a refusal, never a wrong key).
    if !dag.is_empty() {
        for hash in dag.reachable_from(&dag.heads())? {
            if let Some(stored) = dag.get(&hash) {
                let op = stored.op();
                if op.kind() == OpKind::KeyRotation {
                    if let Some(kid) = op.key_id() {
                        ring.retired.insert(*kid);
                    }
                }
            }
        }
    }
    Ok(ring)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::{wrap_vault_key, AccountKey};
    use crate::crypto::signing::{SigningKeyPair, Timestamp};
    use crate::oplog::dag::Dag;
    use crate::oplog::devices::DeviceRegistry;
    use crate::oplog::op::{Op, OpKind, StoredOp};
    use crate::storage::MemoryStore;

    const VAULT: [u8; 16] = [0x22; 16];
    const ITEM: [u8; 16] = [0x33; 16];
    const ACCOUNT: [u8; 16] = [0xA1; 16];
    const DEVICE: [u8; 16] = [0xD1; 16];

    fn now() -> Timestamp {
        Timestamp::parse("2026-11-05T09:30:00Z").expect("timestamp")
    }

    fn vk_a() -> VaultKey {
        VaultKey::from_bytes([3u8; 32])
    }

    fn vk_b() -> VaultKey {
        VaultKey::from_bytes([4u8; 32])
    }

    fn device() -> SigningKeyPair {
        SigningKeyPair::from_seed([2u8; 32])
    }

    fn registry() -> DeviceRegistry {
        let identity = SigningKeyPair::from_seed([1u8; 32]);
        let dev = device();
        let mut registry = DeviceRegistry::new(ACCOUNT, identity.public_bytes());
        let cert = crate::crypto::signing::DeviceCertificate::create(
            &identity,
            ACCOUNT,
            DEVICE,
            dev.public_bytes(),
            now(),
        )
        .expect("cert");
        registry.certify(&cert, &now()).expect("certify");
        registry
    }

    /// One signed op sealed under `vk`, as version 2 when `key_id` is given.
    fn make_op(
        vk: &VaultKey,
        key_id: Option<[u8; 16]>,
        lamport: u64,
        parents: Vec<[u8; 32]>,
    ) -> StoredOp {
        let envelope =
            Op::seal_payload(vk, &VAULT, &ITEM, OpKind::Create, b"item bytes").expect("seal");
        let op = match key_id {
            Some(kid) => Op::new(
                VAULT,
                [lamport as u8; 16],
                parents,
                lamport,
                DEVICE,
                now(),
                OpKind::Create,
                Some(ITEM),
                envelope,
                kid,
            ),
            None => Op::new_v1(
                VAULT,
                [lamport as u8; 16],
                parents,
                lamport,
                DEVICE,
                now(),
                OpKind::Create,
                Some(ITEM),
                envelope,
            ),
        }
        .expect("op");
        op.sign(&device()).expect("sign")
    }

    fn dag_with(ops: Vec<StoredOp>) -> Dag {
        let mut dag = Dag::new(VAULT);
        let registry = registry();
        for op in ops {
            dag.add(op, &registry).expect("add");
        }
        dag
    }

    #[test]
    fn single_key_source_opens_its_own_ops() {
        let vk = vk_a();
        let kid = vault_key_id(&vk, &VAULT);
        let op = make_op(&vk, Some(kid), 1, vec![]);
        let opened = op
            .op()
            .open_payload(vk.key_for(op.op()).expect("key"), &VAULT)
            .expect("open");
        assert_eq!(&opened[..], b"item bytes");
    }

    #[test]
    fn ring_selects_the_named_key_and_refuses_an_unknown_one() {
        let ka = vault_key_id(&vk_a(), &VAULT);
        let kb = vault_key_id(&vk_b(), &VAULT);
        let ring =
            VaultKeyRing::from_pairs(&VAULT, vec![(ka, vk_a()), (kb, vk_b())]).expect("ring");
        let op_a = make_op(&vk_a(), Some(ka), 1, vec![]);
        // Non-genesis ops need parents (build rule: genesis is exactly
        // "no parents, lamport 1"); the dummy parents are never resolved
        // because these ops are never inserted into a DAG.
        let op_b = make_op(&vk_b(), Some(kb), 2, vec![[0xAB; 32]]);
        assert!(op_a
            .op()
            .open_payload(ring.key_for(op_a.op()).expect("ka"), &VAULT)
            .is_ok());
        assert!(op_b
            .op()
            .open_payload(ring.key_for(op_b.op()).expect("kb"), &VAULT)
            .is_ok());
        // An op naming a key the ring does not hold is refused clearly.
        let unknown = make_op(&vk_a(), Some([0x77; 16]), 3, vec![[0xCD; 32]]);
        assert!(matches!(
            ring.key_for(unknown.op()),
            Err(CoreError::VaultKeyUnavailable)
        ));
    }

    #[test]
    fn from_pairs_refuses_a_key_that_does_not_match_its_id() {
        let ka = vault_key_id(&vk_a(), &VAULT);
        assert!(matches!(
            VaultKeyRing::from_pairs(&VAULT, vec![(ka, vk_b())]),
            Err(CoreError::VaultKeyMismatch)
        ));
    }

    #[test]
    fn v1_ops_open_with_the_identified_first_key() {
        let ka = vault_key_id(&vk_a(), &VAULT);
        let kb = vault_key_id(&vk_b(), &VAULT);
        // Genesis is a v1 op sealed under key A; a later v2 op uses key B.
        let genesis = make_op(&vk_a(), None, 1, vec![]);
        let genesis_hash = genesis.hash().expect("hash");
        let later = make_op(&vk_b(), Some(kb), 2, vec![genesis_hash]);
        let dag = dag_with(vec![genesis, later]);

        let mut ring =
            VaultKeyRing::from_pairs(&VAULT, vec![(ka, vk_a()), (kb, vk_b())]).expect("ring");
        ring.identify_first_key(&dag).expect("identify");
        assert_eq!(ring.first_key_id, Some(ka));

        // The v1 genesis opens with the first key through the ring.
        let root = dag.get(&genesis_hash).expect("root");
        let opened = root
            .op()
            .open_payload(ring.key_for(root.op()).expect("first"), &VAULT)
            .expect("open");
        assert_eq!(&opened[..], b"item bytes");
    }

    #[test]
    fn first_key_identification_fails_clearly_when_the_key_is_missing() {
        let kb = vault_key_id(&vk_b(), &VAULT);
        let genesis = make_op(&vk_a(), None, 1, vec![]);
        let dag = dag_with(vec![genesis]);
        let mut ring = VaultKeyRing::from_pairs(&VAULT, vec![(kb, vk_b())]).expect("ring");
        assert!(matches!(
            ring.identify_first_key(&dag),
            Err(CoreError::VaultKeyUnavailable)
        ));
    }

    #[test]
    fn v2_genesis_names_its_own_first_key() {
        let ka = vault_key_id(&vk_a(), &VAULT);
        let genesis = make_op(&vk_a(), Some(ka), 1, vec![]);
        let dag = dag_with(vec![genesis]);
        let mut ring = VaultKeyRing::from_pairs(&VAULT, vec![(ka, vk_a())]).expect("ring");
        ring.identify_first_key(&dag).expect("identify");
        assert_eq!(ring.first_key_id, Some(ka));
    }

    #[test]
    fn load_rekeys_a_legacy_row_and_refuses_a_mismatched_one() {
        let ak = AccountKey::from_bytes([5u8; 32]);
        let vk = vk_a();
        let computed = vault_key_id(&vk, &VAULT);
        let envelope = wrap_vault_key(&ak, &VAULT, &vk).expect("wrap");

        // A legacy pre-v3 row: stored under the sentinel, no key id.
        let mut store = MemoryStore::new();
        store
            .put_vault_key(&VAULT, &LEGACY_VAULT_KEY_ID, &envelope)
            .expect("put legacy");
        let dag = dag_with(vec![make_op(&vk, Some(computed), 1, vec![])]);
        let ring = load_vault_keyring(&mut store, &ak, &VAULT, &dag).expect("load");
        assert_eq!(ring.key_ids(), vec![computed]);
        // The sentinel row is gone; the computed id is stored instead.
        let rows = store.list_vault_keys(&VAULT).expect("list");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, computed);

        // A row stored under a wrong key id is refused, not silently used.
        let mut store2 = MemoryStore::new();
        store2
            .put_vault_key(&VAULT, &[0x99; 16], &envelope)
            .expect("put wrong");
        let dag2 = dag_with(vec![make_op(&vk, Some(computed), 1, vec![])]);
        assert!(matches!(
            load_vault_keyring(&mut store2, &ak, &VAULT, &dag2),
            Err(CoreError::VaultKeyMismatch)
        ));
    }

    /// S3 (B2): the read-only ring load verifies a legacy row under its
    /// computed id WITHOUT re-keying it on disk — checking a backup file
    /// must never modify the file being checked.
    #[test]
    fn readonly_load_uses_a_legacy_row_without_writing() {
        let ak = AccountKey::from_bytes([5u8; 32]);
        let vk = vk_a();
        let computed = vault_key_id(&vk, &VAULT);
        let envelope = wrap_vault_key(&ak, &VAULT, &vk).expect("wrap");
        let mut store = MemoryStore::new();
        store
            .put_vault_key(&VAULT, &LEGACY_VAULT_KEY_ID, &envelope)
            .expect("put legacy");
        let dag = dag_with(vec![make_op(&vk, Some(computed), 1, vec![])]);
        let ring = load_vault_keyring_readonly(&store, &ak, &VAULT, &dag).expect("load");
        assert_eq!(ring.key_ids(), vec![computed]);
        // Nothing was written: the sentinel row is still there.
        let rows = store.list_vault_keys(&VAULT).expect("list");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, LEGACY_VAULT_KEY_ID);
        // A mismatched row is refused on the read-only path too.
        let mut store2 = MemoryStore::new();
        store2
            .put_vault_key(&VAULT, &[0x99; 16], &envelope)
            .expect("put wrong");
        assert!(matches!(
            load_vault_keyring_readonly(&store2, &ak, &VAULT, &dag),
            Err(CoreError::VaultKeyMismatch)
        ));
    }

    #[test]
    fn a_new_key_never_overwrites_an_old_one() {
        let ak = AccountKey::from_bytes([5u8; 32]);
        let env_a = wrap_vault_key(&ak, &VAULT, &vk_a()).expect("wrap a");
        let env_b = wrap_vault_key(&ak, &VAULT, &vk_b()).expect("wrap b");
        let ka = vault_key_id(&vk_a(), &VAULT);
        let kb = vault_key_id(&vk_b(), &VAULT);
        let mut store = MemoryStore::new();
        store.put_vault_key(&VAULT, &ka, &env_a).expect("put a");
        store.put_vault_key(&VAULT, &kb, &env_b).expect("put b");
        // Same id, same envelope: a no-op. Same id, different envelope: refused.
        store.put_vault_key(&VAULT, &ka, &env_a).expect("again");
        assert!(matches!(
            store.put_vault_key(&VAULT, &ka, &env_b),
            Err(CoreError::VaultKeyMismatch)
        ));
        let rows = store.list_vault_keys(&VAULT).expect("list");
        assert_eq!(rows.len(), 2, "both keys kept");
        assert_eq!(rows[0].0, ka.min(kb));
    }
    /// A rotation op naming the key it retires (dummy payload — the DAG
    /// verifies signatures and parenting, not payload contents).
    fn make_rotation(
        retiring_vk: &VaultKey,
        lamport: u64,
        parents: Vec<[u8; 32]>,
        op_id_byte: u8,
    ) -> StoredOp {
        let kid = crate::crypto::keys::vault_key_id(retiring_vk, &VAULT);
        let envelope =
            Op::seal_vault_payload(retiring_vk, &VAULT, OpKind::KeyRotation, b"rotation")
                .expect("seal");
        Op::new(
            VAULT,
            [op_id_byte; 16],
            parents,
            lamport,
            DEVICE,
            now(),
            OpKind::KeyRotation,
            None,
            envelope,
            kid,
        )
        .expect("op")
        .sign(&device())
        .expect("sign")
    }

    fn write_key_id(ring: &VaultKeyRing) -> CoreResult<[u8; 16]> {
        Ok(crate::crypto::keys::vault_key_id(ring.write_key()?, &VAULT))
    }

    /// K4: the write key is the held key no rotation names.
    #[test]
    fn write_key_picks_the_key_no_rotation_names() {
        let ka = crate::crypto::keys::vault_key_id(&vk_a(), &VAULT);
        let kb = crate::crypto::keys::vault_key_id(&vk_b(), &VAULT);
        let kc = crate::crypto::keys::vault_key_id(&VaultKey::from_bytes([6u8; 32]), &VAULT);

        // One held key, no rotations: it writes.
        let ring = VaultKeyRing::from_pairs(&VAULT, vec![(ka, vk_a())]).expect("ring");
        assert_eq!(write_key_id(&ring).expect("wk"), ka);

        // Two held keys, the first retired by a rotation: the second writes.
        let mut ring =
            VaultKeyRing::from_pairs(&VAULT, vec![(ka, vk_a()), (kb, vk_b())]).expect("ring");
        ring.retired.insert(ka);
        assert_eq!(write_key_id(&ring).expect("wk"), kb);

        // Sequential rotations: only the newest key is unnamed.
        let mut ring = VaultKeyRing::from_pairs(
            &VAULT,
            vec![
                (ka, vk_a()),
                (kb, vk_b()),
                (kc, VaultKey::from_bytes([6u8; 32])),
            ],
        )
        .expect("ring");
        ring.retired.insert(ka);
        ring.retired.insert(kb);
        assert_eq!(write_key_id(&ring).expect("wk"), kc);

        // Concurrent rotations (both name ka): two candidates — refuse.
        let mut ring = VaultKeyRing::from_pairs(
            &VAULT,
            vec![
                (ka, vk_a()),
                (kb, vk_b()),
                (kc, VaultKey::from_bytes([6u8; 32])),
            ],
        )
        .expect("ring");
        ring.retired.insert(ka);
        assert!(matches!(
            ring.write_key(),
            Err(CoreError::ConcurrentRotations)
        ));

        // Two held keys and no rotation known: ambiguous — refuse (fail safe).
        let ring =
            VaultKeyRing::from_pairs(&VAULT, vec![(ka, vk_a()), (kb, vk_b())]).expect("ring");
        assert!(matches!(
            ring.write_key(),
            Err(CoreError::ConcurrentRotations)
        ));

        // Every held key retired (a removed member): no current key.
        let mut ring = VaultKeyRing::from_pairs(&VAULT, vec![(ka, vk_a())]).expect("ring");
        ring.retired.insert(ka);
        assert!(matches!(
            ring.write_key(),
            Err(CoreError::NoCurrentVaultKey)
        ));

        // No keys at all.
        let ring = VaultKeyRing::from_pairs(&VAULT, vec![]).expect("ring");
        assert!(matches!(
            ring.write_key(),
            Err(CoreError::VaultKeyUnavailable)
        ));
    }

    /// K4: load_vault_keyring computes the retired set from the DAG, so the
    /// write key after a rotation is the new key.
    #[test]
    fn load_vault_keyring_computes_the_retired_set() {
        let ak = AccountKey::from_bytes([5u8; 32]);
        let ka = crate::crypto::keys::vault_key_id(&vk_a(), &VAULT);
        let kb = crate::crypto::keys::vault_key_id(&vk_b(), &VAULT);

        // The vault's history: a v2 genesis under key A, then a rotation
        // that retires key A (names ka) and introduces key B.
        let genesis = make_op(&vk_a(), Some(ka), 1, vec![]);
        let genesis_hash = genesis.hash().expect("hash");
        let rotation = make_rotation(&vk_a(), 2, vec![genesis_hash], 2);
        let dag = dag_with(vec![genesis, rotation]);

        // The client holds both keys, stored under their key ids.
        let mut store = MemoryStore::new();
        store
            .put_vault_key(
                &VAULT,
                &ka,
                &crate::crypto::keys::wrap_vault_key(&ak, &VAULT, &vk_a()).expect("wrap a"),
            )
            .expect("put a");
        store
            .put_vault_key(
                &VAULT,
                &kb,
                &crate::crypto::keys::wrap_vault_key(&ak, &VAULT, &vk_b()).expect("wrap b"),
            )
            .expect("put b");

        let ring = load_vault_keyring(&mut store, &ak, &VAULT, &dag).expect("load");
        assert_eq!(write_key_id(&ring).expect("wk"), kb, "the new key writes");
    }
}

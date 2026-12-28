//! The DAG of ops (SPEC §6.4–§6.5).
//!
//! `add` is the only way in, and it enforces every structural rule: the
//! signature verifies against a certified device, every parent is already
//! present, the Lamport clock is exactly `1 + max(parents)`, and a reused
//! `op_id` with different content is refused. A relay that withholds a parent
//! therefore produces a detectable error, never a silent gap.

use crate::crypto::signing::Timestamp;
use crate::error::{CoreError, CoreResult};
use crate::oplog::devices::DeviceRegistry;
use crate::oplog::op::{hash_eq, OpHash, OpId, StoredOp};
use std::collections::{BTreeMap, BTreeSet};

/// The verified history of one vault.
#[derive(Debug, Clone)]
pub struct Dag {
    vault_id: [u8; 16],
    ops: BTreeMap<OpHash, StoredOp>,
    by_id: BTreeMap<OpId, OpHash>,
}

impl Dag {
    /// An empty history for `vault_id`.
    pub fn new(vault_id: [u8; 16]) -> Self {
        Self {
            vault_id,
            ops: BTreeMap::new(),
            by_id: BTreeMap::new(),
        }
    }

    /// The vault this DAG belongs to.
    pub fn vault_id(&self) -> &[u8; 16] {
        &self.vault_id
    }

    /// Verifies and inserts an op, returning its hash.
    ///
    /// Inserting the same op twice is idempotent; two different ops with the
    /// same `op_id` are rejected (SPEC §6.1).
    pub fn add(&mut self, stored: StoredOp, devices: &DeviceRegistry) -> CoreResult<OpHash> {
        if stored.op().vault_id() != &self.vault_id {
            return Err(CoreError::InvalidOp);
        }
        stored.verify(devices)?;
        self.insert_verified(stored)
    }

    /// Inserts an op this device has ALREADY verified and accepted (S2-C.6).
    ///
    /// The signature is still checked against the certified device key, but
    /// the revocation-time comparison is skipped: an op accepted while the
    /// device was a member remains valid history after removal, on reopen
    /// and on re-fetch. Every other check (vault, op_id uniqueness, Lamport
    /// and parent structure) is identical to [`Dag::add`]. Only call this
    /// for ops present in the local acceptance set — a NEW op from a
    /// removed device must go through [`Dag::add`] and be refused.
    pub fn add_accepted(
        &mut self,
        stored: StoredOp,
        devices: &DeviceRegistry,
    ) -> CoreResult<OpHash> {
        if stored.op().vault_id() != &self.vault_id {
            return Err(CoreError::InvalidOp);
        }
        stored.verify_accepted(devices)?;
        self.insert_verified(stored)
    }

    /// Structural insertion shared by [`Dag::add`] and [`Dag::add_accepted`]
    /// after the signature check has passed.
    fn insert_verified(&mut self, stored: StoredOp) -> CoreResult<OpHash> {
        let hash = stored.hash()?;

        if self.ops.contains_key(&hash) {
            return Ok(hash);
        }
        if let Some(existing) = self.by_id.get(stored.op().op_id()) {
            if !hash_eq(existing, &hash) {
                return Err(CoreError::DuplicateOp);
            }
        }

        let parents = stored.op().parents();
        if parents.is_empty() {
            if stored.op().lamport() != 1 {
                return Err(CoreError::InvalidOp);
            }
            if !self.ops.is_empty() {
                // A second genesis would fork the vault's root.
                return Err(CoreError::InvalidOp);
            }
        } else {
            let mut max_parent = 0u64;
            for parent in parents {
                let parent_op = self.ops.get(parent).ok_or(CoreError::UnknownParent)?;
                max_parent = max_parent.max(parent_op.op().lamport());
            }
            if stored.op().lamport() != max_parent + 1 {
                return Err(CoreError::InvalidOp);
            }
        }

        self.by_id.insert(*stored.op().op_id(), hash);
        self.ops.insert(hash, stored);
        Ok(hash)
    }

    /// An op by hash.
    pub fn get(&self, hash: &OpHash) -> Option<&StoredOp> {
        self.ops.get(hash)
    }

    /// Whether the hash is present.
    pub fn has(&self, hash: &OpHash) -> bool {
        self.ops.contains_key(hash)
    }

    /// Number of ops.
    pub fn len(&self) -> usize {
        self.ops.len()
    }

    /// Whether the history is empty.
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// The highest Lamport clock, or 0 for an empty history.
    pub fn lamport_max(&self) -> u64 {
        self.ops
            .values()
            .map(|op| op.op().lamport())
            .max()
            .unwrap_or(0)
    }

    /// The tips: ops that are not a parent of any other op, sorted.
    pub fn heads(&self) -> Vec<OpHash> {
        let mut referenced: BTreeSet<OpHash> = BTreeSet::new();
        for op in self.ops.values() {
            for parent in op.op().parents() {
                referenced.insert(*parent);
            }
        }
        self.ops
            .keys()
            .filter(|hash| !referenced.contains(*hash))
            .copied()
            .collect()
    }

    /// Every op reachable from `roots`, or `UnknownParent` if a parent is
    /// missing (SPEC §6.4).
    pub fn reachable_from(&self, roots: &[OpHash]) -> CoreResult<BTreeSet<OpHash>> {
        let mut seen: BTreeSet<OpHash> = BTreeSet::new();
        let mut stack: Vec<OpHash> = roots.to_vec();
        while let Some(hash) = stack.pop() {
            if !seen.insert(hash) {
                continue;
            }
            let op = self.ops.get(&hash).ok_or(CoreError::UnknownParent)?;
            for parent in op.op().parents() {
                if !self.ops.contains_key(parent) {
                    return Err(CoreError::UnknownParent);
                }
                stack.push(*parent);
            }
        }
        Ok(seen)
    }

    /// Whether `ancestor` is `of` itself or one of its ancestors.
    pub fn is_ancestor(&self, ancestor: &OpHash, of: &OpHash) -> bool {
        let mut seen: BTreeSet<OpHash> = BTreeSet::new();
        let mut stack = vec![*of];
        while let Some(hash) = stack.pop() {
            if hash_eq(&hash, ancestor) {
                return true;
            }
            if !seen.insert(hash) {
                continue;
            }
            if let Some(op) = self.ops.get(&hash) {
                for parent in op.op().parents() {
                    stack.push(*parent);
                }
            }
        }
        false
    }

    /// The ordered ops an item's history consists of, newest Lamport last.
    pub fn ops_for_item(&self, item_id: &[u8; 16]) -> Vec<&StoredOp> {
        let mut ops: Vec<&StoredOp> = self
            .ops
            .values()
            .filter(|op| op.op().item_id() == Some(item_id))
            .collect();
        ops.sort_by_key(|op| (op.op().lamport(), *op.op().device_id()));
        ops
    }

    /// The creation time of the earliest op, for display.
    pub fn earliest_created_at(&self) -> Option<&Timestamp> {
        self.ops
            .values()
            .map(|op| op.op().created_at())
            .min_by_key(|at| at.unix_seconds())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::VaultKey;
    use crate::crypto::signing::{DeviceCertificate, SigningKeyPair};
    use crate::oplog::op::{Op, OpKind};

    const ACCOUNT: [u8; 16] = [0xA1; 16];
    const VAULT: [u8; 16] = [0x22; 16];
    const ITEM: [u8; 16] = [0x33; 16];
    const DEVICE: [u8; 16] = [0xD1; 16];

    fn at(text: &str) -> Timestamp {
        Timestamp::parse(text).expect("timestamp")
    }

    struct Fixture {
        identity: SigningKeyPair,
        device: SigningKeyPair,
        registry: DeviceRegistry,
        vk: VaultKey,
        dag: Dag,
    }

    impl Fixture {
        fn new() -> Self {
            let identity = SigningKeyPair::from_seed([1u8; 32]);
            let device = SigningKeyPair::from_seed([2u8; 32]);
            let mut registry = DeviceRegistry::new(ACCOUNT, identity.public_bytes());
            let cert = DeviceCertificate::create(
                &identity,
                ACCOUNT,
                DEVICE,
                device.public_bytes(),
                at("2026-11-05T09:00:00Z"),
            )
            .expect("cert");
            registry
                .certify(&cert, &at("2026-11-05T09:30:00Z"))
                .expect("certify");
            Self {
                identity,
                device,
                registry,
                vk: VaultKey::from_bytes([3u8; 32]),
                dag: Dag::new(VAULT),
            }
        }

        fn op(
            &self,
            op_id: u8,
            parents: Vec<[u8; 32]>,
            lamport: u64,
            kind: OpKind,
            body: &[u8],
        ) -> StoredOp {
            let payload = Op::seal_payload(&self.vk, &VAULT, &ITEM, kind, body).expect("seal");
            Op::new(
                VAULT,
                [op_id; 16],
                parents,
                lamport,
                DEVICE,
                at("2026-11-05T10:00:00Z"),
                kind,
                Some(ITEM),
                payload,
                crate::crypto::keys::vault_key_id(&self.vk, &VAULT),
            )
            .expect("op")
            .sign(&self.device)
            .expect("sign")
        }

        fn genesis(&mut self) -> [u8; 32] {
            let op = self.op(1, vec![], 1, OpKind::Create, b"v1");
            self.dag.add(op, &self.registry).expect("genesis")
        }
    }

    #[test]
    fn builds_a_linear_history_and_reports_heads() {
        let mut fixture = Fixture::new();
        let first = fixture.genesis();
        let second = fixture.op(2, vec![first], 2, OpKind::Update, b"v2");
        let second_hash = fixture.dag.add(second, &fixture.registry).expect("add");
        assert_eq!(fixture.dag.len(), 2);
        assert_eq!(fixture.dag.heads(), vec![second_hash]);
        assert!(fixture.dag.is_ancestor(&first, &second_hash));
        assert!(!fixture.dag.is_ancestor(&second_hash, &first));
        assert_eq!(fixture.dag.lamport_max(), 2);
    }

    #[test]
    fn a_merge_has_two_parents_and_one_head() {
        let mut fixture = Fixture::new();
        let first = fixture.genesis();
        let left = fixture.op(2, vec![first], 2, OpKind::Update, b"left");
        let left_hash = fixture.dag.add(left, &fixture.registry).expect("left");
        let right = fixture.op(3, vec![first], 2, OpKind::Update, b"right");
        let right_hash = fixture.dag.add(right, &fixture.registry).expect("right");
        assert_eq!(fixture.dag.heads().len(), 2);

        let merge = fixture.op(4, vec![left_hash, right_hash], 3, OpKind::Update, b"merge");
        let merge_hash = fixture.dag.add(merge, &fixture.registry).expect("merge");
        assert_eq!(fixture.dag.heads(), vec![merge_hash]);
        assert!(fixture.dag.is_ancestor(&left_hash, &merge_hash));
        assert!(fixture.dag.is_ancestor(&right_hash, &merge_hash));
    }

    #[test]
    fn rejects_a_missing_parent() {
        let mut fixture = Fixture::new();
        fixture.genesis();
        let orphan = fixture.op(2, vec![[0xAB; 32]], 2, OpKind::Update, b"x");
        assert_eq!(
            fixture
                .dag
                .add(orphan, &fixture.registry)
                .expect_err("orphan"),
            CoreError::UnknownParent
        );
    }

    #[test]
    fn rejects_a_wrong_lamport_clock() {
        let mut fixture = Fixture::new();
        let first = fixture.genesis();
        for lamport in [1, 3, 4] {
            let op = fixture.op(2, vec![first], lamport, OpKind::Update, b"x");
            assert_eq!(
                fixture.dag.add(op, &fixture.registry).expect_err("lamport"),
                CoreError::InvalidOp,
                "lamport {lamport}"
            );
        }
    }

    #[test]
    fn rejects_a_replayed_op_id_with_new_content() {
        let mut fixture = Fixture::new();
        let first = fixture.genesis();
        let a = fixture.op(2, vec![first], 2, OpKind::Update, b"a");
        fixture.dag.add(a, &fixture.registry).expect("a");
        let b = fixture.op(2, vec![first], 2, OpKind::Update, b"b");
        assert_eq!(
            fixture.dag.add(b, &fixture.registry).expect_err("dup"),
            CoreError::DuplicateOp
        );
    }

    #[test]
    fn inserting_the_same_op_twice_is_idempotent() {
        let mut fixture = Fixture::new();
        let first = fixture.genesis();
        let op = fixture.op(2, vec![first], 2, OpKind::Update, b"x");
        let hash = fixture
            .dag
            .add(op.clone(), &fixture.registry)
            .expect("first");
        assert_eq!(
            fixture.dag.add(op, &fixture.registry).expect("second"),
            hash
        );
        assert_eq!(fixture.dag.len(), 2);
    }

    #[test]
    fn a_tampered_signature_is_rejected() {
        let mut fixture = Fixture::new();
        let first = fixture.genesis();
        let op = fixture.op(2, vec![first], 2, OpKind::Update, b"x");
        let bytes = op.to_cbor().expect("encode");
        // Flip one bit of the signature by re-encoding with a bad sig.
        let mut cursor = std::io::Cursor::new(bytes);
        let mut value: ciborium::value::Value =
            ciborium::de::from_reader(&mut cursor).expect("decode");
        let ciborium::value::Value::Map(ref mut entries) = value else {
            panic!("map");
        };
        for (key, entry) in entries.iter_mut() {
            if key == &ciborium::value::Value::Text("sig".into()) {
                let ciborium::value::Value::Bytes(ref mut sig) = entry else {
                    panic!("sig");
                };
                sig[0] ^= 0xFF;
            }
        }
        let tampered = crate::crypto::aad::canonical_bytes(&value).expect("encode");
        let parsed = StoredOp::from_cbor(&tampered).expect("parse");
        assert_eq!(
            fixture
                .dag
                .add(parsed, &fixture.registry)
                .expect_err("signature"),
            CoreError::OpVerificationFailed
        );
        assert!(fixture.identity.public_bytes().len() == 32);
    }

    #[test]
    fn an_op_from_a_revoked_device_is_rejected() {
        let mut fixture = Fixture::new();
        let first = fixture.genesis();
        let revocation = crate::crypto::signing::DeviceRevocation::create(
            &fixture.identity,
            ACCOUNT,
            DEVICE,
            at("2026-11-05T09:45:00Z"),
            "lost",
        )
        .expect("revocation");
        fixture.registry.revoke(&revocation).expect("revoke");
        // The helper signs at 10:00, after the revocation.
        let op = fixture.op(2, vec![first], 2, OpKind::Update, b"x");
        assert!(fixture.dag.add(op, &fixture.registry).is_err());
    }

    #[test]
    fn a_backdated_op_from_a_revoked_device_still_verifies() {
        // Documents today's behaviour (R-0107, corrected 2026-12-24): the
        // revocation check compares the op's created_at with revoked_at, so
        // an op backdated before the revocation still verifies and enters
        // the DAG — no matter how far back it is dated. An honest relay
        // blocks the revoked device's session, but a stolen device together
        // with a dishonest relay can add such ops. The client-side control
        // (a revocation record pinning the last accepted head of the revoked
        // device, so its later ops are refused regardless of created_at) is
        // REQUIRED before real users and is designed with S5/S9; it is
        // deliberately NOT built here.
        let mut fixture = Fixture::new();
        let first = fixture.genesis();
        let revocation = crate::crypto::signing::DeviceRevocation::create(
            &fixture.identity,
            ACCOUNT,
            DEVICE,
            at("2026-11-05T09:45:00Z"),
            "lost",
        )
        .expect("revocation");
        fixture.registry.revoke(&revocation).expect("revoke");
        // Backdated 48 h before the revocation, signed with the revoked
        // device's key.
        let payload =
            Op::seal_payload(&fixture.vk, &VAULT, &ITEM, OpKind::Update, b"x").expect("seal");
        let op = Op::new(
            VAULT,
            [2u8; 16],
            vec![first],
            2,
            DEVICE,
            at("2026-11-03T09:45:00Z"),
            OpKind::Update,
            Some(ITEM),
            payload,
            crate::crypto::keys::vault_key_id(&fixture.vk, &VAULT),
        )
        .expect("op")
        .sign(&fixture.device)
        .expect("sign");
        // Today this is ACCEPTED — that is the gap R-0107 records.
        let hash = fixture
            .dag
            .add(op, &fixture.registry)
            .expect("backdated op from a revoked device still verifies today");
        assert!(fixture.dag.has(&hash));
    }

    #[test]
    fn a_second_genesis_is_rejected() {
        let mut fixture = Fixture::new();
        fixture.genesis();
        let second = fixture.op(9, vec![], 1, OpKind::Create, b"other");
        assert_eq!(
            fixture
                .dag
                .add(second, &fixture.registry)
                .expect_err("second genesis"),
            CoreError::InvalidOp
        );
    }

    #[test]
    fn created_at_is_advisory_ops_dated_far_future_or_past_still_verify() {
        // S2-B.1: a client never rejects an op because its created_at is in
        // the future or the past. The date is signed metadata; the revocation
        // cut-off compares it with the revocation's own date, never with the
        // local clock.
        let mut fixture = Fixture::new();
        let genesis = fixture.genesis();
        for (op_id, date) in [(2u8, "2099-01-01T00:00:00Z"), (3u8, "2020-01-01T00:00:00Z")] {
            let payload =
                Op::seal_payload(&fixture.vk, &VAULT, &ITEM, OpKind::Update, b"x").expect("seal");
            let op = Op::new(
                VAULT,
                [op_id; 16],
                vec![genesis],
                2,
                DEVICE,
                at(date),
                OpKind::Update,
                Some(ITEM),
                payload,
                crate::crypto::keys::vault_key_id(&fixture.vk, &VAULT),
            )
            .expect("op")
            .sign(&fixture.device)
            .expect("sign");
            fixture
                .dag
                .add(op, &fixture.registry)
                .unwrap_or_else(|e| panic!("op dated {date} must verify: {e:?}"));
        }
        assert_eq!(fixture.dag.len(), 3);
    }

    #[test]
    fn an_accepted_op_survives_the_device_removal_but_a_new_one_does_not() {
        // S2-C.6: the founder's honest-case repro. Device B's op is
        // accepted, device A builds on it, then device B is removed.
        // Reopening must NOT re-judge the accepted op by revocation time
        // (add_accepted), while a NEW op from the removed device is still
        // refused (add). The signature check still applies to both paths.
        let mut fixture = Fixture::new();
        // Second device, certified inline.
        let device_b = SigningKeyPair::from_seed([7u8; 32]);
        let id_b = [0xD2u8; 16];
        let cert_b = DeviceCertificate::create(
            &fixture.identity,
            ACCOUNT,
            id_b,
            device_b.public_bytes(),
            at("2026-11-05T09:00:00Z"),
        )
        .expect("cert");
        fixture
            .registry
            .certify(&cert_b, &at("2026-11-05T09:30:00Z"))
            .expect("certify");

        // Genesis from device A (the fixture device, never revoked). Built
        // once and reused below: sealing uses a random nonce, so rebuilding
        // an op would produce different bytes and a different hash.
        let genesis_op = fixture.op(1, vec![], 1, OpKind::Create, b"v1");
        let first = fixture
            .dag
            .add(genesis_op.clone(), &fixture.registry)
            .expect("genesis");
        // Device B's op, accepted while B was still a member. Dated 10:00.
        let payload_b =
            Op::seal_payload(&fixture.vk, &VAULT, &ITEM, OpKind::Update, b"from-b").expect("seal");
        let op_b = Op::new(
            VAULT,
            [2u8; 16],
            vec![first],
            2,
            id_b,
            at("2026-11-05T10:00:00Z"),
            OpKind::Update,
            Some(ITEM),
            payload_b,
            crate::crypto::keys::vault_key_id(&fixture.vk, &VAULT),
        )
        .expect("op")
        .sign(&device_b)
        .expect("sign");
        let accepted_hash = fixture
            .dag
            .add(op_b.clone(), &fixture.registry)
            .expect("accepted while a member");
        // Device A builds on it.
        let child = fixture.op(3, vec![accepted_hash], 3, OpKind::Update, b"built-on-it");
        fixture
            .dag
            .add(child, &fixture.registry)
            .expect("child of the accepted op");
        // Device B is removed (revoked at 09:45; its op is dated 10:00 —
        // after the revocation, which is exactly the founder's 2-hours-fast
        // clock case).
        let revocation = crate::crypto::signing::DeviceRevocation::create(
            &fixture.identity,
            ACCOUNT,
            id_b,
            at("2026-11-05T09:45:00Z"),
            "removed",
        )
        .expect("revocation");
        fixture.registry.revoke(&revocation).expect("revoke");

        // Reopen: a fresh DAG re-loads the stored ops. The genesis (device
        // A) still verifies fully; device B's accepted op would be refused
        // by a full re-judgment today — this is the failure add_accepted
        // exists to fix — but loads through the acceptance path.
        let mut reopened = Dag::new(VAULT);
        reopened
            .add(genesis_op, &fixture.registry)
            .expect("genesis still verifies");
        assert!(
            reopened.add(op_b.clone(), &fixture.registry).is_err(),
            "full re-verification refuses the accepted op today"
        );
        reopened
            .add_accepted(op_b.clone(), &fixture.registry)
            .expect("previously accepted op loads after removal");
        let child = fixture.op(3, vec![accepted_hash], 3, OpKind::Update, b"built-on-it");
        reopened
            .add_accepted(child, &fixture.registry)
            .expect("child loads too");
        assert_eq!(reopened.len(), 3);

        // A NEW op from the removed device is refused on the full path.
        let payload_new =
            Op::seal_payload(&fixture.vk, &VAULT, &ITEM, OpKind::Update, b"new").expect("seal");
        let new_op = Op::new(
            VAULT,
            [4u8; 16],
            vec![accepted_hash],
            3,
            id_b,
            at("2026-11-05T10:00:00Z"),
            OpKind::Update,
            Some(ITEM),
            payload_new,
            crate::crypto::keys::vault_key_id(&fixture.vk, &VAULT),
        )
        .expect("op")
        .sign(&device_b)
        .expect("sign");
        assert!(reopened.add(new_op.clone(), &fixture.registry).is_err());
        // Defence in depth: the accepted path still verifies the SIGNATURE,
        // so a forged op is refused on both paths.
        let bytes = new_op.to_cbor().expect("encode");
        let mut cursor = std::io::Cursor::new(bytes);
        let mut value: ciborium::value::Value =
            ciborium::de::from_reader(&mut cursor).expect("decode");
        let ciborium::value::Value::Map(ref mut entries) = value else {
            panic!("map");
        };
        for (key, entry) in entries.iter_mut() {
            if key == &ciborium::value::Value::Text("sig".into()) {
                let ciborium::value::Value::Bytes(ref mut sig) = entry else {
                    panic!("sig");
                };
                sig[0] ^= 0xFF;
            }
        }
        let tampered = crate::crypto::aad::canonical_bytes(&value).expect("encode");
        let forged = StoredOp::from_cbor(&tampered).expect("parse");
        assert!(reopened.add_accepted(forged, &fixture.registry).is_err());
    }
}

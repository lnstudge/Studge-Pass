//! Building and applying `membership` / `key_rotation` ops (SPEC §9.1, §9.5).
//!
//! Both kinds are vault-scoped (no `item_id`). Their payloads are sealed under
//! the **current** epoch's op-payload key; a rotation moves future ops to the
//! new epoch's key (D-1103). Applying a rotation requires the payload's
//! `key_epoch` to be exactly current + 1.

use crate::crypto::keys::VaultKey;
use crate::crypto::signing::{SigningKeyPair, Timestamp};
use crate::error::{CoreError, CoreResult};
use crate::oplog::dag::Dag;
use crate::oplog::devices::DeviceRegistry;
use crate::oplog::head::VaultHead;
use crate::oplog::keyring::KeySource;
use crate::oplog::op::{Op, OpHash, OpId, OpKind, StoredOp};
use crate::share::capability::SignedCapability;
use crate::share::rotate::{MembershipPayload, RotationPayload, VkShareWrap};
use crate::share::state::MembershipView;

/// Per-epoch vault keys a client has seen (D-1103): old ops stay readable
/// with the old epoch's key, new ops use the new one.
#[derive(Debug, Default)]
pub struct EpochKeys {
    epochs: std::collections::BTreeMap<u64, VaultKey>,
}

impl EpochKeys {
    /// A client that only knows epoch 1.
    pub fn single(epoch: u64, vk: VaultKey) -> Self {
        let mut epochs = std::collections::BTreeMap::new();
        epochs.insert(epoch, vk);
        Self { epochs }
    }

    /// Inserts an epoch's key.
    pub fn insert(&mut self, epoch: u64, vk: VaultKey) {
        self.epochs.insert(epoch, vk);
    }

    /// The key for `epoch`.
    pub fn get(&self, epoch: u64) -> Option<&VaultKey> {
        self.epochs.get(&epoch)
    }

    /// The highest epoch seen.
    pub fn current_epoch(&self) -> Option<u64> {
        self.epochs.keys().next_back().copied()
    }
}

/// Builds a `membership` op sealing `payload` under the current epoch's
/// op-payload key.
#[allow(clippy::too_many_arguments)]
pub fn build_membership_op(
    vault_id: [u8; 16],
    op_id: OpId,
    parents: Vec<OpHash>,
    lamport: u64,
    device_id: [u8; 16],
    now: &Timestamp,
    vk: &VaultKey,
    capabilities: Vec<SignedCapability>,
    key_epoch: u64,
    device: &SigningKeyPair,
) -> CoreResult<StoredOp> {
    let payload = MembershipPayload {
        key_epoch,
        capabilities,
    };
    let plaintext = payload.to_cbor()?;
    let envelope = Op::seal_vault_payload(vk, &vault_id, OpKind::Membership, &plaintext)?;
    let op = Op::new(
        vault_id,
        op_id,
        parents,
        lamport,
        device_id,
        now.clone(),
        OpKind::Membership,
        None,
        envelope,
        crate::crypto::keys::vault_key_id(vk, &vault_id),
    )?;
    op.sign(device)
}

/// Builds a `key_rotation` op: the payload carries the new epoch and the
/// per-member wraps of the NEW vault key, sealed under the CURRENT epoch's
/// op-payload key.
#[allow(clippy::too_many_arguments)]
pub fn build_rotation_op(
    vault_id: [u8; 16],
    op_id: OpId,
    parents: Vec<OpHash>,
    lamport: u64,
    device_id: [u8; 16],
    now: &Timestamp,
    current_vk: &VaultKey,
    new_key_epoch: u64,
    wraps: Vec<VkShareWrap>,
    device: &SigningKeyPair,
) -> CoreResult<StoredOp> {
    let payload = RotationPayload {
        key_epoch: new_key_epoch,
        wraps,
    };
    let plaintext = payload.to_cbor()?;
    let envelope = Op::seal_vault_payload(current_vk, &vault_id, OpKind::KeyRotation, &plaintext)?;
    let op = Op::new(
        vault_id,
        op_id,
        parents,
        lamport,
        device_id,
        now.clone(),
        OpKind::KeyRotation,
        None,
        envelope,
        crate::crypto::keys::vault_key_id(current_vk, &vault_id),
    )?;
    op.sign(device)
}

/// Applies a verified `membership` op to the view. `owner_public` is the
/// KT-pinned owner identity key.
pub fn apply_membership_op(
    view: &mut MembershipView,
    op: &StoredOp,
    vk: &VaultKey,
    owner_public: &[u8; 32],
) -> CoreResult<()> {
    if op.op().kind() != OpKind::Membership {
        return Err(CoreError::InvalidOp);
    }
    let plaintext = op.op().open_payload(vk, op.op().vault_id())?;
    let payload = MembershipPayload::from_cbor(&plaintext)?;
    view.apply_membership(&payload, owner_public)
}

/// Applies a verified `key_rotation` op: checks the epoch rule and returns
/// the new epoch and the wraps so the caller can unwrap its own.
/// F1 (founder 2026-12-29): replays every membership op of the vault into
/// the view in DAG order - (lamport, hash), so a parent always applies before
/// its children - opening each op with the key the op itself names (K1/K2),
/// never a single current key. ONE function shared by the CLI and the desktop
/// so their membership views cannot differ again.
///
/// `dag` must hold only VERIFIED ops (build it with `Dag::add`); a client must
/// not replay raw stored ops. A failing membership op is a hard error, never
/// ignored: the view would be silently wrong otherwise.
pub fn replay_membership_ops<K: KeySource>(
    view: &mut MembershipView,
    dag: &Dag,
    keys: &K,
    owner_public: &[u8; 32],
) -> CoreResult<()> {
    let mut ops: Vec<(u64, OpHash, &StoredOp)> = Vec::new();
    for hash in dag.reachable_from(&dag.heads())? {
        if let Some(stored) = dag.get(&hash) {
            if stored.op().kind() == OpKind::Membership {
                ops.push((stored.op().lamport(), hash, stored));
            }
        }
    }
    ops.sort_by_key(|(lamport, hash, _)| (*lamport, *hash));
    for (_, _, op) in ops {
        let vk = keys.key_for(op.op())?;
        apply_membership_op(view, op, vk, owner_public)?;
    }
    Ok(())
}

pub fn apply_rotation_op(
    view: &mut MembershipView,
    op: &StoredOp,
    vk: &VaultKey,
) -> CoreResult<RotationPayload> {
    if op.op().kind() != OpKind::KeyRotation {
        return Err(CoreError::InvalidOp);
    }
    let plaintext = op.op().open_payload(vk, op.op().vault_id())?;
    let payload = RotationPayload::from_cbor(&plaintext)?;
    if payload.key_epoch != view.key_epoch() + 1 {
        return Err(CoreError::RotationEpochRejected);
    }
    view.set_key_epoch(payload.key_epoch);
    Ok(payload)
}

/// K3 (SPEC §9.5): builds the removal op pair in the approved order — the
/// membership op that removes the member (parents: the current heads,
/// lamport: max + 1), then the rotation op whose ONLY parent is the
/// membership op (lamport: membership lamport + 1). Both ops are verified
/// against the DAG first (signatures, parenting, lamport — added to a
/// clone, so nothing is written on failure); the caller persists the pair
/// with `LocalStore::commit_removal` in one transaction.
///
/// Returns `(membership op, rotation op, new local head)`.
#[allow(clippy::too_many_arguments)]
pub fn build_removal_ops(
    dag: &Dag,
    devices: &DeviceRegistry,
    vault_id: [u8; 16],
    device_id: [u8; 16],
    now: &Timestamp,
    vk: &VaultKey,
    capabilities: Vec<SignedCapability>,
    new_epoch: u64,
    wraps: Vec<VkShareWrap>,
    device: &SigningKeyPair,
) -> CoreResult<(StoredOp, StoredOp, VaultHead)> {
    let heads = dag.heads();
    let lamport = dag.lamport_max() + 1;
    let op_id: OpId = crate::crypto::random::array()?;
    let mop = build_membership_op(
        vault_id,
        op_id,
        heads,
        lamport,
        device_id,
        now,
        vk,
        capabilities,
        new_epoch,
        device,
    )?;
    let mop_hash = mop.hash()?;
    let op_id2: OpId = crate::crypto::random::array()?;
    // K3: the rotation op's only parent is the membership op, lamport + 1.
    let rop = build_rotation_op(
        vault_id,
        op_id2,
        vec![mop_hash],
        lamport + 1,
        device_id,
        now,
        vk,
        new_epoch,
        wraps,
        device,
    )?;
    // Verify both ops first: add them to a clone of the DAG. Signatures,
    // parenting and lamport must all check out before anything is written.
    let mut check = dag.clone();
    check.add(mop.clone(), devices)?;
    check.add(rop.clone(), devices)?;
    let head = VaultHead::create(
        device,
        vault_id,
        device_id,
        check.heads(),
        check.len() as u64,
        check.lamport_max(),
        now.clone(),
    )?;
    Ok((mop, rop, head))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hpke::XwingRecipient;
    use crate::crypto::keys::VaultKey;
    use crate::crypto::signing::SigningKeyPair;
    use crate::share::capability::{Capability, Role};
    use crate::share::rotate::vk_share_info;

    const VAULT: [u8; 16] = [0x22; 16];

    fn now() -> Timestamp {
        Timestamp::parse("2026-12-14T00:00:00Z").expect("ts")
    }

    fn owner() -> SigningKeyPair {
        SigningKeyPair::from_seed([0x44; 32])
    }

    fn cap(member: [u8; 16], role: Role, epoch: u64, owner: &SigningKeyPair) -> SignedCapability {
        let c = Capability {
            vault_id: VAULT,
            member_account_id: member,
            member_key_fingerprint: crate::kt::KtEntry::key_fingerprint(&owner.public_bytes()),
            role,
            key_epoch: epoch,
            issued_at: now(),
        };
        let signature = c.sign(owner).expect("sign");
        SignedCapability {
            capability: c,
            signature,
        }
    }

    #[test]
    fn membership_op_round_trip_and_enforcement() {
        let device = SigningKeyPair::from_seed([0x55; 32]);
        let vk = VaultKey::from_bytes([0x42; 32]);
        let owner = owner();
        let owner_id = [0x01; 16];
        let mut view = MembershipView::genesis(
            VAULT,
            owner_id,
            crate::kt::KtEntry::key_fingerprint(&owner.public_bytes()),
            &now(),
        );

        let op = build_membership_op(
            VAULT,
            [0x09; 16],
            vec![],
            1,
            [0x08; 16],
            &now(),
            &vk,
            vec![
                cap(owner_id, Role::Owner, 2, &owner),
                cap([0x02; 16], Role::Viewer, 2, &owner),
            ],
            2,
            &device,
        )
        .expect("op");
        apply_membership_op(&mut view, &op, &vk, &owner.public_bytes()).expect("apply");
        assert_eq!(view.key_epoch(), 2);
        assert_eq!(
            view.enforce_op(&[0x02; 16], OpKind::Create)
                .expect_err("viewer"),
            CoreError::RoleViolation
        );

        // Rotation to epoch 3, then a rotation to epoch 3 again is rejected.
        let new_vk = VaultKey::from_bytes([0x43; 32]);
        let recipient = XwingRecipient::generate().expect("gen");
        let wrap = VkShareWrap::wrap(
            &VAULT,
            owner_id,
            [0x03; 32],
            &recipient.public_bytes().expect("pk"),
            3,
            &new_vk,
        )
        .expect("wrap");
        let rot = build_rotation_op(
            VAULT,
            [0x0A; 16],
            vec![op.hash().expect("hash")],
            2,
            [0x08; 16],
            &now(),
            &vk,
            3,
            vec![wrap],
            &device,
        )
        .expect("rot");
        let payload = apply_rotation_op(&mut view, &rot, &vk).expect("apply");
        assert_eq!(payload.key_epoch, 3);

        // A rotation to the same epoch is rejected.
        let rot2 = build_rotation_op(
            VAULT,
            [0x0B; 16],
            vec![op.hash().expect("hash")],
            2,
            [0x08; 16],
            &now(),
            &vk,
            3,
            vec![],
            &device,
        )
        .expect("rot2");
        assert_eq!(
            apply_rotation_op(&mut view, &rot2, &vk).expect_err("same epoch"),
            CoreError::RotationEpochRejected
        );

        // The new VK opens the wrap under epoch 3 info.
        let info = vk_share_info(&VAULT, &owner_id, 3).expect("info");
        let aad = crate::share::rotate::vk_share_aad(&VAULT).expect("aad");
        let opened = crate::crypto::hpke::open_xwing(
            &recipient,
            &info,
            aad.as_bytes(),
            &payload.wraps[0].sealed,
        )
        .expect("open");
        assert_eq!(&opened[..], new_vk.as_bytes());
        // ... but not under the old epoch's info (epoch binding).
        let old_info = vk_share_info(&VAULT, &owner_id, 2).expect("info");
        assert!(crate::crypto::hpke::open_xwing(
            &recipient,
            &old_info,
            aad.as_bytes(),
            &payload.wraps[0].sealed
        )
        .is_err());
    }
    /// K3: the removal pair has the approved order — the rotation op's only
    /// parent is the membership op (lamport + 1) — and both ops verify
    /// against the DAG before anything is written.
    #[test]
    fn removal_pair_has_the_approved_order_and_verifies() {
        let device = SigningKeyPair::from_seed([0x55; 32]);
        let device_id = [0x08; 16];
        let account = [0x01; 16];
        let owner = owner();
        let vk = VaultKey::from_bytes([0x42; 32]);
        let new_vk = VaultKey::from_bytes([0x43; 32]);

        // A registry certifying the device (identity = the owner key).
        let mut registry =
            crate::oplog::devices::DeviceRegistry::new(account, owner.public_bytes());
        let cert = crate::crypto::signing::DeviceCertificate::create(
            &owner,
            account,
            device_id,
            device.public_bytes(),
            now(),
        )
        .expect("cert");
        registry.certify(&cert, &now()).expect("certify");

        // A genesis op in the DAG.
        let mut dag = crate::oplog::dag::Dag::new(VAULT);
        let item_id = [0x33; 16];
        let sealed =
            Op::seal_payload(&vk, &VAULT, &item_id, OpKind::Create, b"genesis").expect("seal");
        let genesis = Op::new(
            VAULT,
            [0x01; 16],
            vec![],
            1,
            device_id,
            now(),
            OpKind::Create,
            Some(item_id),
            sealed,
            crate::crypto::keys::vault_key_id(&vk, &VAULT),
        )
        .expect("op")
        .sign(&device)
        .expect("sign");
        dag.add(genesis, &registry).expect("add genesis");

        let caps = vec![cap(account, Role::Owner, 2, &owner)];
        let recipient = XwingRecipient::from_seed([0x36; 32]);
        let wraps = vec![VkShareWrap::wrap(
            &VAULT,
            [0x02; 16],
            crate::kt::KtEntry::key_fingerprint(&owner.public_bytes()),
            &recipient.public_bytes().expect("pub"),
            2,
            &new_vk,
        )
        .expect("wrap")];

        let (mop, rop, head) = build_removal_ops(
            &dag,
            &registry,
            VAULT,
            device_id,
            &now(),
            &vk,
            caps,
            2,
            wraps,
            &device,
        )
        .expect("build removal ops");

        // Approved order: the rotation op's only parent is the membership
        // op, with lamport + 1; the membership op extends the current heads.
        let mop_hash = mop.hash().expect("hash");
        assert_eq!(
            rop.op().parents(),
            &[mop_hash],
            "rotation parented on membership"
        );
        assert_eq!(
            rop.op().lamport(),
            mop.op().lamport() + 1,
            "rotation lamport + 1"
        );
        assert_eq!(mop.op().lamport(), 2, "membership extends the genesis");

        // Both verify against the DAG (signatures, parenting, lamport).
        let mut check = dag.clone();
        check.add(mop.clone(), &registry).expect("mop verifies");
        check.add(rop.clone(), &registry).expect("rop verifies");
        assert_eq!(check.len(), 3, "genesis + both removal ops");

        // The new head names the rotation op as the tip.
        let rop_hash = rop.hash().expect("hash");
        assert_eq!(head.heads(), &[rop_hash], "head tip is the rotation op");
        assert_eq!(head.op_count(), 3);
        assert_eq!(head.lamport_max(), 3);
    }
    /// K6 probe: an op written by a removed MEMBER after the removal.
    ///
    /// Vault member removal publishes a membership op plus a key rotation
    /// (K3). It does NOT revoke the member's device certificate - vault
    /// membership and account device revocation are separate - and the old
    /// vault key stays readable by design (K2 keeps every key). This test
    /// documents plainly what the current code does with such an op; the
    /// control that refuses it (the signed revocation record naming the
    /// removed device's last accepted ops, S5/S9; R-0107 and the fast-clock
    /// case) is NOT built yet, so member removal stays OFF (K8).
    #[test]
    fn k6_probe_a_removed_members_post_removal_op_still_verifies_and_opens_today() {
        use crate::oplog::keyring::KeySource;

        let owner_device = SigningKeyPair::from_seed([0x55; 32]);
        let owner_device_id = [0x08; 16];
        let member_device = SigningKeyPair::from_seed([0x66; 32]);
        let member_device_id = [0x09; 16];
        let account = [0x01; 16];
        let owner = owner();
        let vk = VaultKey::from_bytes([0x42; 32]);
        let new_vk = VaultKey::from_bytes([0x43; 32]);

        // One account registry with BOTH devices certified; the member's
        // device is never revoked.
        let mut registry =
            crate::oplog::devices::DeviceRegistry::new(account, owner.public_bytes());
        for (dev, id) in [
            (&owner_device, owner_device_id),
            (&member_device, member_device_id),
        ] {
            let cert = crate::crypto::signing::DeviceCertificate::create(
                &owner,
                account,
                id,
                dev.public_bytes(),
                now(),
            )
            .expect("cert");
            registry.certify(&cert, &now()).expect("certify");
        }

        // Genesis by the owner under the first key.
        let mut dag = crate::oplog::dag::Dag::new(VAULT);
        let item_id = [0x33; 16];
        let sealed =
            Op::seal_payload(&vk, &VAULT, &item_id, OpKind::Create, b"genesis").expect("seal");
        let genesis = Op::new(
            VAULT,
            [0x01; 16],
            vec![],
            1,
            owner_device_id,
            now(),
            OpKind::Create,
            Some(item_id),
            sealed,
            crate::crypto::keys::vault_key_id(&vk, &VAULT),
        )
        .expect("op")
        .sign(&owner_device)
        .expect("sign");
        dag.add(genesis, &registry).expect("add genesis");

        // The owner removes the member (K3 pair), wrapping the new key to
        // the remaining owner.
        let caps = vec![cap(account, Role::Owner, 2, &owner)];
        let recipient = XwingRecipient::from_seed([0x36; 32]);
        let wraps = vec![VkShareWrap::wrap(
            &VAULT,
            account,
            crate::kt::KtEntry::key_fingerprint(&owner.public_bytes()),
            &recipient.public_bytes().expect("pub"),
            2,
            &new_vk,
        )
        .expect("wrap")];
        let (mop, rop, _head) = build_removal_ops(
            &dag,
            &registry,
            VAULT,
            owner_device_id,
            &now(),
            &vk,
            caps,
            2,
            wraps,
            &owner_device,
        )
        .expect("build removal ops");
        dag.add(mop, &registry).expect("mop");
        dag.add(rop.clone(), &registry).expect("rop");
        let rop_hash = rop.hash().expect("hash");

        // The removed member's device writes a NEW op after the removal:
        // sealed with the OLD key it still holds, naming the old key_id,
        // parented on the removal tip, dated after the removal, signed with
        // its own still-certified device key.
        let later = Timestamp::parse("2026-12-15T00:00:00Z").expect("ts");
        let evil_sealed =
            Op::seal_payload(&vk, &VAULT, &item_id, OpKind::Update, b"post-removal edit")
                .expect("seal");
        let evil = Op::new(
            VAULT,
            [0x77; 16],
            vec![rop_hash],
            rop.op().lamport() + 1,
            member_device_id,
            later,
            OpKind::Update,
            Some(item_id),
            evil_sealed,
            crate::crypto::keys::vault_key_id(&vk, &VAULT),
        )
        .expect("op")
        .sign(&member_device)
        .expect("sign");

        // K6 answer, today: NOT refused. The signature verifies (no device
        // revocation exists for vault member removal) and the op enters the
        // owner's DAG.
        let hash = dag
            .add(evil.clone(), &registry)
            .expect("K6 probe: a removed member's post-removal op verifies today");
        assert!(dag.has(&hash));

        // And it still OPENS for the owner: the old key is kept for reading
        // (K2), so the removed member's post-removal edit decrypts and would
        // appear in the owner's item list.
        let old_kid = crate::crypto::keys::vault_key_id(&vk, &VAULT);
        let new_kid = crate::crypto::keys::vault_key_id(&new_vk, &VAULT);
        let ring = crate::oplog::keyring::VaultKeyRing::from_pairs(
            &VAULT,
            vec![
                (old_kid, VaultKey::from_bytes([0x42; 32])),
                (new_kid, VaultKey::from_bytes([0x43; 32])),
            ],
        )
        .expect("ring");
        let key = ring.key_for(evil.op()).expect("the old key still opens it");
        let opened = evil.op().open_payload(key, &VAULT).expect("decrypt");
        assert_eq!(&opened[..], b"post-removal edit");
    }

    /// F1 (founder 2026-12-29): membership ops must replay in DAG order
    /// (lamport, hash), not hash order. This history is constructed (disjoint
    /// hash ranges, see the grind below — deterministic since 2026-12-30, after
    /// the bounded random grind flaked in CI) so the HASH order is the exact
    /// reverse of the history order, which makes the old
    /// CLI bug (sort_unstable on hashes) fail EVERY time instead of half the
    /// time. Part 1 replays the old algorithm inline and proves the
    /// deterministic rejection; part 2 replays the SAME stored ops through
    /// the shared core function and proves the vault loads again with no
    /// repair step.
    #[test]
    fn f1_membership_replay_uses_dag_order_not_hash_order() {
        let device = SigningKeyPair::from_seed([0x55; 32]);
        let device_id = [0x08; 16];
        let account = [0x01; 16];
        let owner = owner();
        let vk = VaultKey::from_bytes([0x42; 32]);
        let member_a = [0x02; 16];
        let member_b = [0x03; 16];

        let mut registry =
            crate::oplog::devices::DeviceRegistry::new(account, owner.public_bytes());
        let cert = crate::crypto::signing::DeviceCertificate::create(
            &owner,
            account,
            device_id,
            device.public_bytes(),
            now(),
        )
        .expect("cert");
        registry.certify(&cert, &now()).expect("certify");

        // Genesis item op (lamport 1) for the membership ops to chain onto.
        let item_id = [0x33; 16];
        let sealed =
            Op::seal_payload(&vk, &VAULT, &item_id, OpKind::Create, b"genesis").expect("seal");
        let genesis = Op::new(
            VAULT,
            [0x01; 16],
            vec![],
            1,
            device_id,
            now(),
            OpKind::Create,
            Some(item_id),
            sealed,
            crate::crypto::keys::vault_key_id(&vk, &VAULT),
        )
        .expect("op")
        .sign(&device)
        .expect("sign");
        let genesis_hash = genesis.hash().expect("hash");

        let caps = |epoch: u64, members: &[[u8; 16]]| -> Vec<SignedCapability> {
            let mut v = vec![cap(account, Role::Owner, epoch, &owner)];
            for m in members {
                v.push(cap(*m, Role::Editor, epoch, &owner));
            }
            v
        };

        // History order: mop1 (epoch 2) -> mop2 (epoch 3, adds A) -> mop3
        // (epoch 4, adds B). The hash order must be the exact reverse of the
        // history order: hash(mop1) > hash(mop2) > hash(mop3).
        //
        // Every build_membership_op call seals the payload with a fresh random
        // OsRng nonce (security rule 3), so each candidate op gets an
        // independent uniform BLAKE3 hash — the hash cannot be pinned by
        // choosing op_ids. The previous version of this test ground one op_id
        // byte over the bounded range 1..=255 and took the FIRST hash below
        // the previous one; when that hash happened to be small, no candidate
        // in the bounded range qualified and the test panicked ("ground mop2"
        // / "ground mop3") — a random flake (~1% of runs), seen in CI on code
        // identical to main that passed on other runs and on the other OS.
        // The construction below keeps every assertion and the same proof but
        // builds the descending order from disjoint hash ranges instead of a
        // bounded search: each stage grinds an unbounded counter (expected
        // <= 4 tries) until its hash lands in its range, so h1 > h2 > h3 holds
        // by construction and the search can never exhaust. No assertion is
        // removed, nothing is skipped, no retry is added, and part 1 still
        // proves that replaying in hash order is rejected.
        let mut counter: u64 = 0;
        let mut grind = |parents: Vec<OpHash>,
                         epoch: u64,
                         members: &[[u8; 16]],
                         in_range: &dyn Fn(&OpHash) -> bool| {
            loop {
                counter += 1;
                let mut op_id = [0u8; 16];
                op_id[..8].copy_from_slice(&counter.to_le_bytes());
                let op = build_membership_op(
                    VAULT,
                    op_id,
                    parents.clone(),
                    epoch,
                    device_id,
                    &now(),
                    &vk,
                    caps(epoch, members),
                    epoch,
                    &device,
                )
                .expect("grind op");
                let h = op.hash().expect("grind hash");
                if in_range(&h) {
                    return (op, h);
                }
            }
        };
        // Disjoint, descending first-byte ranges guarantee the ordering:
        // h1[0] >= 0x80 > h2[0] >= 0x40 > h3[0], so h1 > h2 > h3 always.
        let (mop1, h1) = grind(vec![genesis_hash], 2, &[], &|h| h[0] >= 0x80);
        let (mop2, h2) = grind(vec![h1], 3, &[member_a], &|h| h[0] >= 0x40 && h[0] < 0x80);
        let (mop3, h3) = grind(vec![h2], 4, &[member_a, member_b], &|h| h[0] < 0x40);
        assert!(
            h1 > h2 && h2 > h3,
            "hash order must be the reverse of history order"
        );

        let mut dag = crate::oplog::dag::Dag::new(VAULT);
        dag.add(genesis, &registry).expect("genesis");
        dag.add(mop1, &registry).expect("mop1");
        dag.add(mop2, &registry).expect("mop2");
        dag.add(mop3, &registry).expect("mop3");

        let owner_public = owner.public_bytes();
        let owner_fp = crate::kt::KtEntry::key_fingerprint(&owner_public);

        // Part 1: the OLD CLI algorithm (collect reachable hashes, sort by
        // hash, apply in that order with the current key) is rejected on
        // this history EVERY time - this is the bug, made deterministic.
        let mut old_view = MembershipView::genesis(VAULT, account, owner_fp, &now());
        let mut ordered: Vec<_> = dag
            .reachable_from(&dag.heads())
            .expect("reachable")
            .into_iter()
            .collect();
        ordered.sort_unstable();
        let mut old_err = None;
        for hash in ordered {
            if let Some(stored) = dag.get(&hash) {
                if stored.op().kind() == OpKind::Membership {
                    if let Err(e) = apply_membership_op(&mut old_view, stored, &vk, &owner_public) {
                        old_err = Some(e);
                        break;
                    }
                }
            }
        }
        assert!(
            matches!(old_err, Some(crate::CoreError::MembershipRollback)),
            "hash-order replay must be rejected on this history, got {old_err:?}"
        );

        // Part 2: the shared core replay function loads the SAME stored ops
        // in DAG order - the vault that showed the error today works again
        // with no repair step.
        let kid = crate::crypto::keys::vault_key_id(&vk, &VAULT);
        let ring = crate::oplog::keyring::VaultKeyRing::from_pairs(
            &VAULT,
            vec![(kid, VaultKey::from_bytes([0x42; 32]))],
        )
        .expect("ring");
        let mut view = MembershipView::genesis(VAULT, account, owner_fp, &now());
        replay_membership_ops(&mut view, &dag, &ring, &owner_public).expect("DAG-order replay");
        assert_eq!(view.key_epoch(), 4);
        assert_eq!(view.members().len(), 3, "owner + member A + member B");
    }
}

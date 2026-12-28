//! Building and applying `membership` / `key_rotation` ops (SPEC §9.1, §9.5).
//!
//! Both kinds are vault-scoped (no `item_id`). Their payloads are sealed under
//! the **current** epoch's op-payload key; a rotation moves future ops to the
//! new epoch's key (D-1103). Applying a rotation requires the payload's
//! `key_epoch` to be exactly current + 1.

use crate::crypto::keys::VaultKey;
use crate::crypto::signing::{SigningKeyPair, Timestamp};
use crate::error::{CoreError, CoreResult};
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
}

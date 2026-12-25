//! The membership view of a shared vault and its client-side enforcement
//! (SPEC §9.1, D-1102).
//!
//! Membership is derived **only** from verified `membership` ops; the relay's
//! `vault_members` table is never consulted for truth (D-1104). The rules:
//!
//! - an op from a non-member is rejected ([`CoreError::NotAMember`]);
//! - a content op (`create`/`update`/`delete`) from a `viewer` is rejected
//!   ([`CoreError::RoleViolation`]);
//! - `membership`/`key_rotation` ops must carry owner-signed capabilities and
//!   the author must hold the owner role;
//! - a membership view with a lower `key_epoch` than one already applied is
//!   rejected ([`CoreError::MembershipRollback`], R-1108).

use crate::crypto::signing::{Timestamp, PUBLIC_KEY_BYTES};
use crate::error::{CoreError, CoreResult};
use crate::oplog::op::OpKind;
use crate::share::capability::{Capability, Role};
use crate::share::rotate::MembershipPayload;
use std::collections::BTreeMap;

/// One member's entry in the view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberEntry {
    /// The role.
    pub role: Role,
    /// `BLAKE3(member identity ed25519 pubkey)`.
    pub key_fingerprint: [u8; 32],
    /// When the owner issued the capability.
    pub issued_at: Timestamp,
}

/// The membership view of one vault at one key epoch.
#[derive(Debug, Clone)]
pub struct MembershipView {
    vault_id: [u8; 16],
    key_epoch: u64,
    members: BTreeMap<[u8; 16], MemberEntry>,
}

impl MembershipView {
    /// A fresh vault: the owner is the sole member at epoch 1.
    pub fn genesis(
        vault_id: [u8; 16],
        owner_account_id: [u8; 16],
        owner_fingerprint: [u8; 32],
        now: &Timestamp,
    ) -> Self {
        let mut members = BTreeMap::new();
        members.insert(
            owner_account_id,
            MemberEntry {
                role: Role::Owner,
                key_fingerprint: owner_fingerprint,
                issued_at: now.clone(),
            },
        );
        Self {
            vault_id,
            key_epoch: 1,
            members,
        }
    }

    /// The vault this view belongs to.
    pub fn vault_id(&self) -> &[u8; 16] {
        &self.vault_id
    }

    /// The current key epoch.
    pub fn key_epoch(&self) -> u64 {
        self.key_epoch
    }

    /// Advances the key epoch after an accepted rotation (D-1103).
    pub fn set_key_epoch(&mut self, epoch: u64) {
        self.key_epoch = epoch;
    }

    /// The members, ordered by account id.
    pub fn members(&self) -> &BTreeMap<[u8; 16], MemberEntry> {
        &self.members
    }

    /// Looks up a member.
    pub fn member(&self, account_id: &[u8; 16]) -> Option<&MemberEntry> {
        self.members.get(account_id)
    }

    /// Applies a verified `membership` op payload.
    ///
    /// Every capability must be signed by the owner identity key (`owner_public`,
    /// pinned via KT), must name this vault, and all must carry the payload's
    /// `key_epoch`. The epoch must not be lower than the current one.
    pub fn apply_membership(
        &mut self,
        payload: &MembershipPayload,
        owner_public: &[u8; PUBLIC_KEY_BYTES],
    ) -> CoreResult<()> {
        if payload.key_epoch < self.key_epoch {
            return Err(CoreError::MembershipRollback);
        }
        // Every capability: owner-signed, right vault, right epoch.
        for signed in &payload.capabilities {
            let cap: &Capability = &signed.capability;
            if cap.vault_id != self.vault_id {
                return Err(CoreError::CapabilityVerificationFailed);
            }
            if cap.key_epoch != payload.key_epoch {
                return Err(CoreError::CapabilityVerificationFailed);
            }
            cap.verify(owner_public, &signed.signature)?;
        }
        // The owner must always be present.
        if !payload
            .capabilities
            .iter()
            .any(|c| c.capability.role == Role::Owner)
        {
            return Err(CoreError::CapabilityVerificationFailed);
        }
        let mut members = BTreeMap::new();
        for signed in &payload.capabilities {
            let cap = &signed.capability;
            members.insert(
                cap.member_account_id,
                MemberEntry {
                    role: cap.role,
                    key_fingerprint: cap.member_key_fingerprint,
                    issued_at: cap.issued_at.clone(),
                },
            );
        }
        if payload.key_epoch == self.key_epoch && members != self.members {
            // Same epoch with different content: a conflicting view, reject.
            return Err(CoreError::MembershipRollback);
        }
        self.key_epoch = payload.key_epoch;
        self.members = members;
        Ok(())
    }

    /// Enforces the role rules for one op authored by `author_account`
    /// (SPEC §9.1). Call after mapping the op's device to its account.
    pub fn enforce_op(&self, author_account: &[u8; 16], kind: OpKind) -> CoreResult<()> {
        let member = self.member(author_account).ok_or(CoreError::NotAMember)?;
        match kind {
            OpKind::Create | OpKind::Update | OpKind::Delete | OpKind::Move | OpKind::Resolve => {
                if member.role == Role::Viewer {
                    return Err(CoreError::RoleViolation);
                }
            }
            OpKind::Membership | OpKind::KeyRotation => {
                if member.role != Role::Owner {
                    return Err(CoreError::RoleViolation);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::signing::SigningKeyPair;
    use crate::share::capability::SignedCapability;

    const VAULT: [u8; 16] = [0x22; 16];

    fn now() -> Timestamp {
        Timestamp::parse("2026-12-14T00:00:00Z").expect("ts")
    }

    fn cap(
        vault: [u8; 16],
        member: [u8; 16],
        role: Role,
        epoch: u64,
        owner: &SigningKeyPair,
    ) -> SignedCapability {
        let c = Capability {
            vault_id: vault,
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
    fn membership_rules_enforced() {
        let owner = SigningKeyPair::from_seed([0x44; 32]);
        let owner_pub = owner.public_bytes();
        let owner_id = [0x01; 16];
        let fp = crate::kt::KtEntry::key_fingerprint(&owner_pub);
        let mut view = MembershipView::genesis(VAULT, owner_id, fp, &now());

        // Non-member op rejected.
        assert_eq!(
            view.enforce_op(&[0x09; 16], OpKind::Create)
                .expect_err("non-member"),
            CoreError::NotAMember
        );
        // Owner can do everything.
        view.enforce_op(&owner_id, OpKind::Membership)
            .expect("owner");

        // Add a viewer and an editor at epoch 2.
        let payload = MembershipPayload {
            key_epoch: 2,
            capabilities: vec![
                cap(VAULT, owner_id, Role::Owner, 2, &owner),
                cap(VAULT, [0x02; 16], Role::Viewer, 2, &owner),
                cap(VAULT, [0x03; 16], Role::Editor, 2, &owner),
            ],
        };
        view.apply_membership(&payload, &owner_pub).expect("apply");
        assert_eq!(view.key_epoch(), 2);

        // Viewer content op rejected; editor allowed.
        assert_eq!(
            view.enforce_op(&[0x02; 16], OpKind::Update)
                .expect_err("viewer"),
            CoreError::RoleViolation
        );
        view.enforce_op(&[0x03; 16], OpKind::Create)
            .expect("editor");
        // Editor cannot change membership or rotate.
        assert_eq!(
            view.enforce_op(&[0x03; 16], OpKind::Membership)
                .expect_err("editor"),
            CoreError::RoleViolation
        );
        assert_eq!(
            view.enforce_op(&[0x03; 16], OpKind::KeyRotation)
                .expect_err("editor"),
            CoreError::RoleViolation
        );
        // Viewer cannot rotate either.
        assert_eq!(
            view.enforce_op(&[0x02; 16], OpKind::KeyRotation)
                .expect_err("viewer"),
            CoreError::RoleViolation
        );
    }

    #[test]
    fn membership_rollback_and_forgery_rejected() {
        let owner = SigningKeyPair::from_seed([0x44; 32]);
        let owner_pub = owner.public_bytes();
        let owner_id = [0x01; 16];
        let fp = crate::kt::KtEntry::key_fingerprint(&owner_pub);
        let mut view = MembershipView::genesis(VAULT, owner_id, fp, &now());

        let payload2 = MembershipPayload {
            key_epoch: 2,
            capabilities: vec![
                cap(VAULT, owner_id, Role::Owner, 2, &owner),
                cap(VAULT, [0x02; 16], Role::Editor, 2, &owner),
            ],
        };
        view.apply_membership(&payload2, &owner_pub)
            .expect("apply epoch 2");

        // Lower epoch rejected (rollback, R-1108).
        let payload1 = MembershipPayload {
            key_epoch: 1,
            capabilities: vec![cap(VAULT, owner_id, Role::Owner, 1, &owner)],
        };
        assert_eq!(
            view.apply_membership(&payload1, &owner_pub)
                .expect_err("rollback"),
            CoreError::MembershipRollback
        );

        // Same epoch, different content rejected.
        let payload2b = MembershipPayload {
            key_epoch: 2,
            capabilities: vec![
                cap(VAULT, owner_id, Role::Owner, 2, &owner),
                cap(VAULT, [0x05; 16], Role::Editor, 2, &owner),
            ],
        };
        assert!(view.apply_membership(&payload2b, &owner_pub).is_err());

        // Forged capability (signed by a non-owner) rejected.
        let forger = SigningKeyPair::from_seed([0x66; 32]);
        let forged = MembershipPayload {
            key_epoch: 3,
            capabilities: vec![
                cap(VAULT, owner_id, Role::Owner, 3, &owner),
                cap(VAULT, [0x02; 16], Role::Owner, 3, &forger), // privilege escalation attempt
            ],
        };
        assert!(view.apply_membership(&forged, &owner_pub).is_err());

        // Capability for another vault rejected.
        let wrong_vault = MembershipPayload {
            key_epoch: 3,
            capabilities: vec![
                cap(VAULT, owner_id, Role::Owner, 3, &owner),
                cap([0x99; 16], [0x02; 16], Role::Editor, 3, &owner),
            ],
        };
        assert!(view.apply_membership(&wrong_vault, &owner_pub).is_err());
    }
}

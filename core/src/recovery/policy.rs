//! The owner-signed recovery policy (SPEC §10.6, D-1206).
//!
//! Canonical CBOR, signed by the owner's identity key over the BLAKE3 digest
//! with domain `studge/v1/recovery-policy`. The relay stores it but verifies
//! only structure and signature; clients refuse an epoch lower than one
//! already applied (same rule as §9.1 membership, R-1203).

use crate::cbor::{
    as_array, as_hash32, as_id16, as_text, as_u64, bytes as cbor_bytes, parse_map,
    text as cbor_text,
};
use crate::crypto::aad::{canonical_bytes, canonical_map, parse_strict};
use crate::crypto::labels::{RECOVERY_POLICY, SUITE_V1};
use crate::crypto::signing::{
    verify, SigningKeyPair, Timestamp, PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
};
use crate::error::{CoreError, CoreResult};
use ciborium::value::Value;

/// The policy record type tag.
pub const POLICY_TYPE: &str = "recovery-policy";

/// Minimum cancellation window: 24 hours.
pub const MIN_WINDOW_SECONDS: u64 = 24 * 60 * 60;

/// Maximum cancellation window: 30 days.
pub const MAX_WINDOW_SECONDS: u64 = 30 * 24 * 60 * 60;

/// One guardian reference: account id + key fingerprint of its identity key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardianRef {
    /// The guardian's account id (16 bytes).
    pub account_id: [u8; 16],
    /// `BLAKE3(guardian identity ed25519 pubkey)`.
    pub key_fingerprint: [u8; 32],
}

/// The signed recovery policy (SPEC §10.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryPolicy {
    /// The owner's account id.
    pub account_id: [u8; 16],
    /// Exactly three distinct guardians, none of them the owner.
    pub guardians: [GuardianRef; 3],
    /// Monotonic; +1 on every guardian change.
    pub recovery_epoch: u64,
    /// Cancellation window in seconds (24 h .. 30 d).
    pub window_seconds: u64,
    /// Issue time.
    pub issued_at: Timestamp,
}

impl RecoveryPolicy {
    /// Creates and signs a policy. `epoch` must be exactly `current + 1`
    /// (or 1 when arming for the first time, `current = 0`).
    pub fn create(
        owner: &SigningKeyPair,
        account_id: [u8; 16],
        guardians: [GuardianRef; 3],
        current_epoch: u64,
        window_seconds: u64,
        now: &Timestamp,
    ) -> CoreResult<(Self, [u8; SIGNATURE_BYTES])> {
        if guardians.iter().any(|g| g.account_id == account_id) {
            return Err(CoreError::RecoveryPolicyRejected);
        }
        if guardians[0].account_id == guardians[1].account_id
            || guardians[1].account_id == guardians[2].account_id
            || guardians[0].account_id == guardians[2].account_id
        {
            return Err(CoreError::RecoveryPolicyRejected);
        }
        if !(MIN_WINDOW_SECONDS..=MAX_WINDOW_SECONDS).contains(&window_seconds) {
            return Err(CoreError::RecoveryPolicyRejected);
        }
        let recovery_epoch = current_epoch
            .checked_add(1)
            .ok_or(CoreError::RecoveryPolicyRejected)?;
        let policy = RecoveryPolicy {
            account_id,
            guardians,
            recovery_epoch,
            window_seconds,
            issued_at: now.clone(),
        };
        let sig = policy.sign(owner)?;
        Ok((policy, sig))
    }

    /// Whether `self.recovery_epoch` is acceptable against `pinned_epoch`:
    /// strictly greater (a lower or equal epoch is a rollback, R-1203).
    pub fn accept_epoch(&self, pinned_epoch: u64) -> CoreResult<()> {
        if self.recovery_epoch <= pinned_epoch {
            return Err(CoreError::RecoveryPolicyRejected);
        }
        Ok(())
    }

    /// Canonical CBOR (without signature).
    pub fn to_cbor(&self) -> CoreResult<Vec<u8>> {
        let guardians = Value::Array(
            self.guardians
                .iter()
                .map(|g| {
                    canonical_map(vec![
                        ("account_id", cbor_bytes(&g.account_id)),
                        ("key_fingerprint", cbor_bytes(&g.key_fingerprint)),
                    ])
                })
                .collect(),
        );
        let map = canonical_map(vec![
            ("suite", cbor_text(SUITE_V1)),
            ("type", cbor_text(POLICY_TYPE)),
            ("account_id", cbor_bytes(&self.account_id)),
            ("guardians", guardians),
            ("recovery_epoch", Value::Integer(self.recovery_epoch.into())),
            ("window_seconds", Value::Integer(self.window_seconds.into())),
            ("issued_at", cbor_text(self.issued_at.as_str())),
        ]);
        Ok(canonical_bytes(&map)?)
    }

    /// Strict parser; unknown fields and wrong types are rejected.
    pub fn from_cbor(bytes: &[u8]) -> CoreResult<Self> {
        parse_strict(bytes).map_err(|_| CoreError::RecoveryPolicyRejected)?;
        let entries = parse_map(&bytes).map_err(|_| CoreError::RecoveryPolicyRejected)?;
        let mut account_id: Option<[u8; 16]> = None;
        let mut guardians: Option<Vec<GuardianRef>> = None;
        let mut recovery_epoch: Option<u64> = None;
        let mut window_seconds: Option<u64> = None;
        let mut issued_at: Option<Timestamp> = None;
        let mut suite_ok = false;
        let mut type_ok = false;
        for (key, val) in &entries {
            match key.as_str() {
                "suite" => {
                    if as_text(val)? == SUITE_V1 {
                        suite_ok = true;
                    }
                }
                "type" => {
                    if as_text(val)? == POLICY_TYPE {
                        type_ok = true;
                    }
                }
                "account_id" => {
                    account_id = Some(as_id16(val)?.ok_or(CoreError::RecoveryPolicyRejected)?)
                }
                "guardians" => {
                    let arr = as_array(val)?;
                    if arr.len() != 3 {
                        return Err(CoreError::RecoveryPolicyRejected);
                    }
                    let mut gs = Vec::with_capacity(3);
                    for g in arr {
                        let g_entries = parse_map(
                            &canonical_bytes(g).map_err(|_| CoreError::RecoveryPolicyRejected)?,
                        )
                        .map_err(|_| CoreError::RecoveryPolicyRejected)?;
                        let mut ga: Option<[u8; 16]> = None;
                        let mut gf: Option<[u8; 32]> = None;
                        for (gk, gv) in &g_entries {
                            match gk.as_str() {
                                "account_id" => {
                                    ga = Some(
                                        as_id16(gv)?.ok_or(CoreError::RecoveryPolicyRejected)?,
                                    )
                                }
                                "key_fingerprint" => gf = Some(as_hash32(gv)?),
                                _ => return Err(CoreError::RecoveryPolicyRejected),
                            }
                        }
                        gs.push(GuardianRef {
                            account_id: ga.ok_or(CoreError::RecoveryPolicyRejected)?,
                            key_fingerprint: gf.ok_or(CoreError::RecoveryPolicyRejected)?,
                        });
                    }
                    guardians = Some(gs);
                }
                "recovery_epoch" => recovery_epoch = Some(as_u64(val)?),
                "window_seconds" => window_seconds = Some(as_u64(val)?),
                "issued_at" => {
                    issued_at = Some(Timestamp::parse(as_text(val)?).map_err(CoreError::Crypto)?)
                }
                _ => return Err(CoreError::RecoveryPolicyRejected),
            }
        }
        if !suite_ok || !type_ok {
            return Err(CoreError::RecoveryPolicyRejected);
        }
        let guardians = guardians.ok_or(CoreError::RecoveryPolicyRejected)?;
        let mut arr = [GuardianRef {
            account_id: [0; 16],
            key_fingerprint: [0; 32],
        }; 3];
        arr.copy_from_slice(&guardians);
        let policy = RecoveryPolicy {
            account_id: account_id.ok_or(CoreError::RecoveryPolicyRejected)?,
            guardians: arr,
            recovery_epoch: recovery_epoch.ok_or(CoreError::RecoveryPolicyRejected)?,
            window_seconds: window_seconds.ok_or(CoreError::RecoveryPolicyRejected)?,
            issued_at: issued_at.ok_or(CoreError::RecoveryPolicyRejected)?,
        };
        // Re-run the structural rules on parsed data.
        policy.validate()?;
        Ok(policy)
    }

    fn validate(&self) -> CoreResult<()> {
        if self
            .guardians
            .iter()
            .any(|g| g.account_id == self.account_id)
        {
            return Err(CoreError::RecoveryPolicyRejected);
        }
        if self.guardians[0].account_id == self.guardians[1].account_id
            || self.guardians[1].account_id == self.guardians[2].account_id
            || self.guardians[0].account_id == self.guardians[2].account_id
        {
            return Err(CoreError::RecoveryPolicyRejected);
        }
        if !(MIN_WINDOW_SECONDS..=MAX_WINDOW_SECONDS).contains(&self.window_seconds) {
            return Err(CoreError::RecoveryPolicyRejected);
        }
        if self.recovery_epoch == 0 {
            return Err(CoreError::RecoveryPolicyRejected);
        }
        Ok(())
    }

    /// Signs the canonical CBOR with the domain-separated digest.
    pub fn sign(&self, owner: &SigningKeyPair) -> CoreResult<[u8; SIGNATURE_BYTES]> {
        let cbor = self.to_cbor()?;
        let digest = blake3::hash(&[RECOVERY_POLICY.as_bytes(), &cbor].concat());
        Ok(owner.sign(digest.as_bytes()))
    }

    /// Verifies the signature against the owner's identity public key.
    pub fn verify(
        &self,
        owner_public: &[u8; PUBLIC_KEY_BYTES],
        sig: &[u8; SIGNATURE_BYTES],
    ) -> CoreResult<()> {
        let cbor = self.to_cbor()?;
        let digest = blake3::hash(&[RECOVERY_POLICY.as_bytes(), &cbor].concat());
        verify(owner_public, digest.as_bytes(), sig).map_err(|_| CoreError::RecoveryPolicyRejected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guardian(seed: u8) -> GuardianRef {
        GuardianRef {
            account_id: [seed; 16],
            key_fingerprint: [seed.wrapping_add(9); 32],
        }
    }

    #[test]
    fn policy_sign_verify_roundtrip() {
        let owner = SigningKeyPair::from_seed([0x42; 32]);
        let now = Timestamp::parse("2026-12-15T00:00:00Z").expect("ts");
        let (policy, sig) = RecoveryPolicy::create(
            &owner,
            [0x01; 16],
            [guardian(0x11), guardian(0x22), guardian(0x33)],
            0,
            72 * 3600,
            &now,
        )
        .expect("create");
        assert_eq!(policy.recovery_epoch, 1);
        policy.verify(&owner.public_bytes(), &sig).expect("verify");
        let parsed = RecoveryPolicy::from_cbor(&policy.to_cbor().expect("cbor")).expect("parse");
        assert_eq!(parsed, policy);
        parsed
            .verify(&owner.public_bytes(), &sig)
            .expect("verify parsed");
    }

    #[test]
    fn policy_rejects_owner_as_guardian_and_duplicates() {
        let owner = SigningKeyPair::from_seed([0x42; 32]);
        let now = Timestamp::parse("2026-12-15T00:00:00Z").expect("ts");
        assert!(RecoveryPolicy::create(
            &owner,
            [0x01; 16],
            [guardian(0x01), guardian(0x22), guardian(0x33)],
            0,
            72 * 3600,
            &now
        )
        .is_err());
        assert!(RecoveryPolicy::create(
            &owner,
            [0x01; 16],
            [guardian(0x22), guardian(0x22), guardian(0x33)],
            0,
            72 * 3600,
            &now
        )
        .is_err());
        // Window outside 24 h .. 30 d.
        assert!(RecoveryPolicy::create(
            &owner,
            [0x01; 16],
            [guardian(0x11), guardian(0x22), guardian(0x33)],
            0,
            3600,
            &now
        )
        .is_err());
        assert!(RecoveryPolicy::create(
            &owner,
            [0x01; 16],
            [guardian(0x11), guardian(0x22), guardian(0x33)],
            0,
            31 * 24 * 3600,
            &now
        )
        .is_err());
    }

    #[test]
    fn policy_epoch_must_increase() {
        let owner = SigningKeyPair::from_seed([0x42; 32]);
        let now = Timestamp::parse("2026-12-15T00:00:00Z").expect("ts");
        let (p1, _) = RecoveryPolicy::create(
            &owner,
            [0x01; 16],
            [guardian(0x11), guardian(0x22), guardian(0x33)],
            0,
            72 * 3600,
            &now,
        )
        .expect("p1");
        p1.accept_epoch(0).expect("first arm ok");
        assert!(matches!(
            p1.accept_epoch(1),
            Err(CoreError::RecoveryPolicyRejected)
        ));
        assert!(matches!(
            p1.accept_epoch(5),
            Err(CoreError::RecoveryPolicyRejected)
        ));
    }
}

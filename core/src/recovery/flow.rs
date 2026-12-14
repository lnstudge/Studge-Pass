//! Guardian setup, re-arm and the lockout guard (SPEC §10.2/§10.9/§10.10,
//! D-1206/D-1204/D-1208).
//!
//! Setup draws the Recovery Key `S`, stores the `k_rec` AK envelope on the
//! relay and seals one share per guardian. Re-arm repeats setup at
//! `recovery_epoch + 1` with a fresh `S` after a completed recovery, so used
//! shares and approvals become worthless.

use crate::cbor::{bytes as cbor_bytes, text as cbor_text};
use crate::crypto::aad::{canonical_bytes, canonical_map};
use crate::crypto::aad::{Aad, RecordType};
use crate::crypto::aead::{self, Envelope};
use crate::crypto::hpke::{open_xwing, seal_to_xwing, HybridSealedKey, XwingRecipient};
use crate::crypto::kdf::derive_subkey;
use crate::crypto::labels::{RECOVERY_AK, SUITE_V1_XWING_D06};
use crate::crypto::random;
use crate::crypto::signing::{SigningKeyPair, Timestamp, SIGNATURE_BYTES};
use crate::error::{CoreError, CoreResult};
use crate::kt::KtEntry;
use crate::recovery::policy::{GuardianRef, RecoveryPolicy};
use crate::recovery::sharing::{split, RECOVERY_KEY_BYTES};
use ciborium::value::Value;
use zeroize::Zeroizing;

/// The HPKE `info` binding for a guardian share at setup (SPEC §10.2).
pub fn share_info(
    account_id: &[u8; 16],
    guardian: &GuardianRef,
    share_index: u8,
    recovery_epoch: u64,
) -> CoreResult<Vec<u8>> {
    let map = canonical_map(vec![
        ("suite", cbor_text(SUITE_V1_XWING_D06)),
        ("account_id", cbor_bytes(account_id)),
        ("record_type", cbor_text("recovery-share")),
        ("guardian_id", cbor_bytes(&guardian.account_id)),
        (
            "guardian_key_fingerprint",
            cbor_bytes(&guardian.key_fingerprint),
        ),
        ("share_index", Value::Integer((share_index as i64).into())),
        ("recovery_epoch", Value::Integer(recovery_epoch.into())),
    ]);
    Ok(canonical_bytes(&map)?)
}

/// The account-scoped AAD for guardian shares and the k_rec envelope.
pub fn share_aad(account_id: &[u8; 16]) -> CoreResult<Aad> {
    Ok(Aad::builder(RecordType::RecoveryShare)
        .account(*account_id)
        .build()?)
}

/// The account-scoped AAD for the `k_rec` envelope.
pub fn envelope_aad(account_id: &[u8; 16]) -> CoreResult<Aad> {
    Ok(Aad::builder(RecordType::RecoveryEnvelope)
        .account(*account_id)
        .build()?)
}

/// Everything the owner's client uploads when arming or re-arming guardians.
pub struct RecoverySetup {
    /// The signed policy (epoch already bumped).
    pub policy: RecoveryPolicy,
    /// The owner's signature over the policy.
    pub policy_sig: [u8; SIGNATURE_BYTES],
    /// The `k_rec` envelope (AK sealed under `HKDF(S, …)`).
    pub k_rec_envelope: Envelope,
    /// One sealed share per guardian, in policy order.
    pub sealed_shares: [HybridSealedKey; 3],
}

/// Arms or re-arms the guardian set: fresh `S`, fresh `k_rec` envelope, fresh
/// shares at `current_epoch + 1`, owner-signed policy (D-1206).
///
/// `guardian_entries` are the guardians' KT entries (caller-verified against
/// the pinned STH); their X-Wing public keys seal the shares and their
/// fingerprints go into the policy.
pub fn setup_guardians(
    owner: &SigningKeyPair,
    account_id: [u8; 16],
    account_key: &[u8; 32],
    guardian_entries: &[KtEntry; 3],
    current_epoch: u64,
    window_seconds: u64,
    now: &Timestamp,
) -> CoreResult<RecoverySetup> {
    let guardians: [GuardianRef; 3] = [
        GuardianRef {
            account_id: guardian_entries[0].account_id,
            key_fingerprint: KtEntry::key_fingerprint(&guardian_entries[0].ed25519),
        },
        GuardianRef {
            account_id: guardian_entries[1].account_id,
            key_fingerprint: KtEntry::key_fingerprint(&guardian_entries[1].ed25519),
        },
        GuardianRef {
            account_id: guardian_entries[2].account_id,
            key_fingerprint: KtEntry::key_fingerprint(&guardian_entries[2].ed25519),
        },
    ];
    let (policy, policy_sig) = RecoveryPolicy::create(
        owner,
        account_id,
        guardians.clone(),
        current_epoch,
        window_seconds,
        now,
    )?;

    // Fresh Recovery Key and k_rec envelope.
    let s: [u8; RECOVERY_KEY_BYTES] = random::array()?;
    let k_rec_key = derive_subkey(&s, Some(&account_id), RECOVERY_AK)?;
    let k_rec_envelope = aead::seal(&k_rec_key, &envelope_aad(&account_id)?, account_key)?;

    // Split and seal one share per guardian.
    let shares = split(&s)?;
    let mut sealed = Vec::with_capacity(3);
    for (i, entry) in guardian_entries.iter().enumerate() {
        let info = share_info(
            &account_id,
            &guardians[i],
            (i + 1) as u8,
            policy.recovery_epoch,
        )?;
        let aad = share_aad(&account_id)?;
        sealed.push(seal_to_xwing(
            &entry.xwing,
            &info,
            aad.as_bytes(),
            &shares[i][..],
        )?);
    }
    let sealed_shares: [HybridSealedKey; 3] =
        [sealed.remove(0), sealed.remove(0), sealed.remove(0)];
    Ok(RecoverySetup {
        policy,
        policy_sig,
        k_rec_envelope,
        sealed_shares,
    })
}

/// The guardian's client opens its own sealed share (setup share) with its
/// X-Wing recipient. `entry` is the guardian's own KT entry (self).
pub fn open_own_share(
    guardian_xwing: &XwingRecipient,
    account_id: &[u8; 16],
    guardian: &GuardianRef,
    share_index: u8,
    recovery_epoch: u64,
    sealed: &HybridSealedKey,
) -> CoreResult<Zeroizing<[u8; crate::recovery::sharing::SHARE_BYTES]>> {
    let info = share_info(account_id, guardian, share_index, recovery_epoch)?;
    let aad = share_aad(account_id)?;
    let opened = open_xwing(guardian_xwing, &info, aad.as_bytes(), sealed)?;
    if opened.len() != crate::recovery::sharing::SHARE_BYTES {
        return Err(CoreError::RecoveryApprovalRejected);
    }
    let mut out = Zeroizing::new([0u8; crate::recovery::sharing::SHARE_BYTES]);
    out.copy_from_slice(&opened);
    Ok(out)
}

/// Inputs to the lockout guard (D-1208, SPEC §10.10).
#[derive(Debug, Clone, Default)]
pub struct LockoutState {
    /// A device with the Secret Key in the OS keystore.
    pub has_keystore_device: bool,
    /// The user confirmed they saved the printed kit.
    pub has_confirmed_kit: bool,
    /// A guardian set is armed (policy epoch ≥ 1, shares stored).
    pub guardian_set_armed: bool,
    /// Active emergency grants.
    pub emergency_grants: usize,
}

/// How many ways to unlock the account has, and whether to warn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockoutGuard {
    /// Number of independent ways to unlock.
    pub ways: usize,
    /// Warn when only one way remains.
    pub warn: bool,
}

/// Computes the lockout guard (SPEC §10.10, D-1208).
pub fn lockout_guard(state: &LockoutState) -> LockoutGuard {
    let mut ways = 0usize;
    if state.has_keystore_device {
        ways += 1;
    }
    if state.has_confirmed_kit {
        ways += 1;
    }
    if state.guardian_set_armed {
        ways += 1;
    }
    if state.emergency_grants > 0 {
        ways += 1;
    }
    LockoutGuard {
        ways,
        warn: ways <= 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hpke::XwingRecipient;
    use crate::recovery::sharing::combine;

    fn entry(seed: u8) -> KtEntry {
        let signing = SigningKeyPair::from_seed([seed; 32]);
        KtEntry {
            account_id: [seed; 16],
            ed25519: signing.public_bytes(),
            x25519: [seed.wrapping_add(1); 32],
            mlkem768: vec![seed.wrapping_add(2); crate::kt::MLKEM768_PUBLIC_BYTES],
            xwing: XwingRecipient::from_seed([seed.wrapping_add(3); 32])
                .public_bytes()
                .expect("xwing"),
            epoch: 1,
        }
    }

    #[test]
    fn setup_and_reconstruct_roundtrip() {
        let owner = SigningKeyPair::from_seed([0x42; 32]);
        let ak: [u8; 32] = random::array().expect("ak");
        let entries = [entry(0x11), entry(0x22), entry(0x33)];
        let now = Timestamp::parse("2026-12-15T00:00:00Z").expect("ts");
        let setup =
            setup_guardians(&owner, [0x01; 16], &ak, &entries, 0, 72 * 3600, &now).expect("setup");
        assert_eq!(setup.policy.recovery_epoch, 1);
        setup
            .policy
            .verify(&owner.public_bytes(), &setup.policy_sig)
            .expect("policy sig");

        // Each guardian opens its share; any two combine to S; S opens k_rec.
        let guardian_ref = |i: usize| GuardianRef {
            account_id: entries[i].account_id,
            key_fingerprint: KtEntry::key_fingerprint(&entries[i].ed25519),
        };
        let mut pads = Vec::new();
        for i in 0..3 {
            // entries[i] uses xwing seed (0x11 + i*0x11) + 3
            let xr = XwingRecipient::from_seed(
                [0x11u8.wrapping_add((i as u8) * 0x11).wrapping_add(3); 32],
            );
            let share = open_own_share(
                &xr,
                &[0x01; 16],
                &guardian_ref(i),
                (i + 1) as u8,
                setup.policy.recovery_epoch,
                &setup.sealed_shares[i],
            )
            .expect("open share");
            pads.push(*share);
        }
        let s = combine(&pads[0], &pads[1]).expect("combine");
        let key = derive_subkey(&s[..], Some(&[0x01; 16]), RECOVERY_AK).expect("kdf");
        let opened = aead::open(
            &key,
            &envelope_aad(&[0x01; 16]).expect("aad"),
            &setup.k_rec_envelope,
        )
        .expect("open k_rec");
        assert_eq!(&*opened, &ak);
    }

    #[test]
    fn old_epoch_share_cannot_open_new_setup() {
        // R-1203: after re-arm at epoch+1, an old share fails the new binding.
        let owner = SigningKeyPair::from_seed([0x42; 32]);
        let ak: [u8; 32] = random::array().expect("ak");
        let entries = [entry(0x11), entry(0x22), entry(0x33)];
        let now = Timestamp::parse("2026-12-15T00:00:00Z").expect("ts");
        let setup1 =
            setup_guardians(&owner, [0x01; 16], &ak, &entries, 0, 72 * 3600, &now).expect("s1");
        let setup2 =
            setup_guardians(&owner, [0x01; 16], &ak, &entries, 1, 72 * 3600, &now).expect("s2");
        assert_eq!(setup2.policy.recovery_epoch, 2);
        let g0 = GuardianRef {
            account_id: entries[0].account_id,
            key_fingerprint: KtEntry::key_fingerprint(&entries[0].ed25519),
        };
        let xr = XwingRecipient::from_seed([0x14; 32]);
        // Old share opened with the NEW epoch binding must fail.
        assert!(open_own_share(&xr, &[0x01; 16], &g0, 1, 2, &setup1.sealed_shares[0]).is_err());
        // And with its own epoch it works.
        assert!(open_own_share(&xr, &[0x01; 16], &g0, 1, 1, &setup1.sealed_shares[0]).is_ok());
    }

    #[test]
    fn lockout_guard_cases() {
        assert!(lockout_guard(&LockoutState::default()).warn);
        assert_eq!(lockout_guard(&LockoutState::default()).ways, 0);
        let one = LockoutState {
            has_keystore_device: true,
            ..Default::default()
        };
        assert!(lockout_guard(&one).warn);
        assert_eq!(lockout_guard(&one).ways, 1);
        let two = LockoutState {
            has_keystore_device: true,
            guardian_set_armed: true,
            ..Default::default()
        };
        assert!(!lockout_guard(&two).warn);
        assert_eq!(lockout_guard(&two).ways, 2);
    }
}

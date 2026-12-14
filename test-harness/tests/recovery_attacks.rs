//! Phase 12 adversarial tests for recovery + emergency access (SPEC §10).
//!
//! Each test is one concrete attack and names the check that blocks it.
//! Test names are referenced from THREAT_MODEL.md (R-1201..R-1210). All key
//! material is derived from patterned seeds; no random-looking hex.

use studge_core::crypto::aad::{Aad, RecordType};
use studge_core::crypto::aead;
use studge_core::crypto::hpke::XwingRecipient;
use studge_core::crypto::kdf::derive_subkey;
use studge_core::crypto::labels::RECOVERY_AK;
use studge_core::crypto::signing::{SigningKeyPair, Timestamp};
use studge_core::emergency::EmergencyGrant;
use studge_core::error::{CoreError, CoreResult};
use studge_core::kt::KtEntry;
use studge_core::recovery::approval::{finish_recovery, Approval, RecoveryCompletion};
use studge_core::recovery::flow::{open_own_share, setup_guardians, RecoverySetup};
use studge_core::recovery::policy::GuardianRef;
use studge_core::recovery::request::{confirmation_code, RecoveryRequest, RequestKeyPair};
use studge_core::recovery::sharing::{combine, split, SHARE_BYTES};

const ACCOUNT: [u8; 16] = [0xA0; 16];
const AK: [u8; 32] = [0x5A; 32];

fn now() -> Timestamp {
    Timestamp::parse("2026-12-14T00:00:00Z").expect("ts")
}

fn owner_key() -> SigningKeyPair {
    SigningKeyPair::from_seed([0x44; 32])
}

/// A guardian KT entry from a patterned seed: xwing seed = seed + 3.
fn guardian_entry(seed: u8) -> KtEntry {
    let signing = SigningKeyPair::from_seed([seed; 32]);
    KtEntry {
        account_id: [seed; 16],
        ed25519: signing.public_bytes(),
        x25519: [seed.wrapping_add(1); 32],
        mlkem768: vec![seed.wrapping_add(2); studge_core::kt::MLKEM768_PUBLIC_BYTES],
        xwing: XwingRecipient::from_seed([seed.wrapping_add(3); 32])
            .public_bytes()
            .expect("xwing pub"),
        epoch: 1,
    }
}

fn guardian_xwing(seed: u8) -> XwingRecipient {
    XwingRecipient::from_seed([seed.wrapping_add(3); 32])
}

struct Setup {
    setup: RecoverySetup,
    entries: [KtEntry; 3],
    request_key: RequestKeyPair,
    request: RecoveryRequest,
    code: String,
}

fn make_setup(current_epoch: u64) -> Setup {
    let owner = owner_key();
    let entries = [
        guardian_entry(0x11),
        guardian_entry(0x22),
        guardian_entry(0x33),
    ];
    let setup = setup_guardians(
        &owner,
        ACCOUNT,
        &AK,
        &entries,
        current_epoch,
        72 * 3600,
        &now(),
    )
    .expect("setup");
    let request_key = RequestKeyPair::generate().expect("request key");
    let request = RecoveryRequest::create(
        ACCOUNT,
        &request_key,
        "laptop",
        setup.policy.recovery_epoch,
        &now(),
    )
    .expect("request");
    let code = confirmation_code(&request).expect("code");
    Setup {
        setup,
        entries,
        request_key,
        request,
        code,
    }
}

/// A guardian opens its own sealed share and builds an approval (the code gate
/// runs inside `Approval::build`).
fn guardian_approve(
    s: &Setup,
    guardian_seed: u8,
    share_index: u8,
    code: &str,
) -> CoreResult<Approval> {
    let entry = guardian_entry(guardian_seed);
    let gref = GuardianRef {
        account_id: entry.account_id,
        key_fingerprint: KtEntry::key_fingerprint(&entry.ed25519),
    };
    let sealed = &s.setup.sealed_shares[(share_index - 1) as usize];
    let share = open_own_share(
        &guardian_xwing(guardian_seed),
        &ACCOUNT,
        &gref,
        share_index,
        s.setup.policy.recovery_epoch,
        sealed,
    )?;
    Approval::build(
        &SigningKeyPair::from_seed([guardian_seed; 32]),
        entry.account_id,
        gref.key_fingerprint,
        &share,
        share_index,
        &s.request,
        code,
    )
}

fn finish(s: &Setup, approvals: &[Approval]) -> CoreResult<()> {
    let ak = finish_recovery(
        &s.request,
        &s.request_key,
        &s.setup.policy,
        &s.setup.k_rec_envelope,
        approvals,
        &s.entries,
    )?;
    assert_eq!(&*ak, &AK, "recovered account key must match");
    Ok(())
}

// ── R-1201: relay-forged request / pubkey swap ─────────────────────────────────

/// A relay that forges a recovery request (or swaps `request_pubkey`) cannot
/// collect approvals: the 10-digit code is derived from the canonical request
/// the requester actually shows the guardians, so the forged request's code
/// differs and `Approval::build` fails with `ConfirmationCodeMismatch` before
/// any approval exists.
#[test]
fn relay_forged_request_is_refused_without_code() {
    let s = make_setup(0);
    // Sanity: the real code approves the real request.
    let a1 = guardian_approve(&s, 0x11, 1, &s.code).expect("approve g1");
    let a2 = guardian_approve(&s, 0x22, 2, &s.code).expect("approve g2");
    finish(&s, &[a1, a2]).expect("honest finish works");

    // The relay swaps the request pubkey and serves the forged request.
    let mut forged = s.request.clone();
    forged.request_pubkey = XwingRecipient::from_seed([0x99; 32])
        .public_bytes()
        .expect("forged pubkey");
    let forged_code = confirmation_code(&forged).expect("forged code");
    // The guardians typed the code of the request they were SHOWN (the real
    // one); against the forged request the gate must fail.
    let build_err = Approval::build(
        &SigningKeyPair::from_seed([0x11; 32]),
        [0x11; 16],
        KtEntry::key_fingerprint(&guardian_entry(0x11).ed25519),
        &[0u8; SHARE_BYTES],
        1,
        &forged,
        &s.code,
    )
    .expect_err("forged request must refuse the real code");
    assert!(matches!(build_err, CoreError::ConfirmationCodeMismatch));
    // And even the forged request's own code must not match the real one
    // (they differ with overwhelming probability; assert the derivation
    // actually binds the pubkey by checking the codes differ here).
    assert_ne!(forged_code, s.code);

    // Replaying the honest approvals against the forged request fails at finish.
    let a1 = guardian_approve(&s, 0x11, 1, &s.code).expect("a1");
    let a2 = guardian_approve(&s, 0x22, 2, &s.code).expect("a2");
    let forged_key = RequestKeyPair::generate().expect("forged key");
    let err = finish_recovery(
        &forged,
        &forged_key,
        &s.setup.policy,
        &s.setup.k_rec_envelope,
        &[a1, a2],
        &s.entries,
    )
    .expect_err("honest approvals must not open a forged request");
    // The approval's sealed share is bound to BLAKE3(request); the forged
    // request has a different hash, so the AEAD open fails (hard error).
    assert!(matches!(
        err,
        CoreError::RecoveryApprovalRejected | CoreError::Crypto(_)
    ));
}

// ── R-1203: old guardians + a relay-kept old envelope ─────────────────────────

/// After a re-arm at epoch+1 (fresh `S`, fresh envelope), the OLD shares
/// cannot open the NEW envelope: the share seal is bound to the epoch, and
/// combining old pads yields the old `S`, whose AEAD open of the new envelope
/// fails.
#[test]
fn old_epoch_shares_cannot_open_new_envelope() {
    let old = make_setup(0); // epoch 1
    let new = make_setup(1); // epoch 2 (re-arm)
    assert_eq!(old.setup.policy.recovery_epoch, 1);
    assert_eq!(new.setup.policy.recovery_epoch, 2);

    // The old sealed share cannot be opened under the new epoch's info.
    let entry = guardian_entry(0x11);
    let gref = GuardianRef {
        account_id: entry.account_id,
        key_fingerprint: KtEntry::key_fingerprint(&entry.ed25519),
    };
    let open_err = open_own_share(
        &guardian_xwing(0x11),
        &ACCOUNT,
        &gref,
        1,
        new.setup.policy.recovery_epoch, // epoch 2 info against epoch-1 seal
        &old.setup.sealed_shares[0],
    )
    .expect_err("epoch binding must reject cross-epoch share");
    assert!(matches!(
        open_err,
        CoreError::RecoveryApprovalRejected | CoreError::Crypto(_)
    ));

    // Even with the old pads directly, the new envelope does not open.
    let old_s: [u8; 32] = {
        // Recover the old S from two old shares (the guardians' pads).
        let e1 = guardian_entry(0x11);
        let e2 = guardian_entry(0x22);
        let r1 = GuardianRef {
            account_id: e1.account_id,
            key_fingerprint: KtEntry::key_fingerprint(&e1.ed25519),
        };
        let r2 = GuardianRef {
            account_id: e2.account_id,
            key_fingerprint: KtEntry::key_fingerprint(&e2.ed25519),
        };
        let sh1 = open_own_share(
            &guardian_xwing(0x11),
            &ACCOUNT,
            &r1,
            1,
            1,
            &old.setup.sealed_shares[0],
        )
        .expect("s1");
        let sh2 = open_own_share(
            &guardian_xwing(0x22),
            &ACCOUNT,
            &r2,
            2,
            1,
            &old.setup.sealed_shares[1],
        )
        .expect("s2");
        *combine(&sh1, &sh2).expect("combine")
    };
    // combine() yields the recovery key S (not the AK itself).
    assert_ne!(old_s, AK);
    let k_old = derive_subkey(&old_s, Some(&ACCOUNT), RECOVERY_AK).expect("k");
    let aad = Aad::builder(RecordType::RecoveryEnvelope)
        .account(ACCOUNT)
        .build()
        .expect("aad");
    // Old S opens the OLD envelope...
    let ak_old = aead::open(&k_old, &aad, &old.setup.k_rec_envelope).expect("old envelope opens");
    assert_eq!(&*ak_old, &AK);
    // ...but NOT the new one (hard AEAD error, never silently repaired).
    assert!(aead::open(&k_old, &aad, &new.setup.k_rec_envelope).is_err());
}

// ── R-1204: replayed / duplicate / cross-request approvals ────────────────────

#[test]
fn replayed_approval_is_rejected() {
    let s = make_setup(0);
    let a1 = guardian_approve(&s, 0x11, 1, &s.code).expect("a1");
    let a2 = guardian_approve(&s, 0x22, 2, &s.code).expect("a2");
    // Same approvals, different request (replay across requests).
    let other_key = RequestKeyPair::generate().expect("key");
    let other = RecoveryRequest::create(ACCOUNT, &other_key, "phone", 1, &now()).expect("req");
    let err = finish_recovery(
        &other,
        &other_key,
        &s.setup.policy,
        &s.setup.k_rec_envelope,
        &[a1.clone(), a2.clone()],
        &s.entries,
    )
    .expect_err("replay across requests must fail");
    assert!(matches!(err, CoreError::RecoveryApprovalRejected));
    // Duplicate guardian (same approval twice).
    let err = finish_recovery(
        &s.request,
        &s.request_key,
        &s.setup.policy,
        &s.setup.k_rec_envelope,
        &[a1.clone(), a1.clone()],
        &s.entries,
    )
    .expect_err("duplicate guardian must fail");
    assert!(matches!(err, CoreError::RecoveryApprovalRejected));
    // Wrong epoch in the request.
    let mut old_epoch_req = s.request.clone();
    old_epoch_req.recovery_epoch = 99;
    let err = finish_recovery(
        &old_epoch_req,
        &s.request_key,
        &s.setup.policy,
        &s.setup.k_rec_envelope,
        &[a1, a2],
        &s.entries,
    )
    .expect_err("wrong epoch must fail");
    assert!(matches!(err, CoreError::RecoveryApprovalRejected));
}

#[test]
fn one_approval_is_not_enough() {
    let s = make_setup(0);
    let a1 = guardian_approve(&s, 0x11, 1, &s.code).expect("a1");
    let err = finish_recovery(
        &s.request,
        &s.request_key,
        &s.setup.policy,
        &s.setup.k_rec_envelope,
        &[a1],
        &s.entries,
    )
    .expect_err("one approval must not suffice");
    assert!(matches!(err, CoreError::InsufficientApprovals));
}

// ── R-1205: guardian key substitution ────────────────────────────────────────

/// An approval claiming guardian g1 but signed by the attacker's key fails
/// signature verification against the KT-resolved guardian key; a substituted
/// KT entry (relay-served different key) also fails.
#[test]
fn guardian_key_substitution_is_detected() {
    let s = make_setup(0);
    let g1 = guardian_entry(0x11);
    let gref = GuardianRef {
        account_id: g1.account_id,
        key_fingerprint: KtEntry::key_fingerprint(&g1.ed25519),
    };
    let share = open_own_share(
        &guardian_xwing(0x11),
        &ACCOUNT,
        &gref,
        1,
        s.setup.policy.recovery_epoch,
        &s.setup.sealed_shares[0],
    )
    .expect("share");
    // Attacker signs with its own key but claims g1's identity.
    let attacker = SigningKeyPair::from_seed([0xEE; 32]);
    let forged = Approval::build(
        &attacker,
        g1.account_id,
        gref.key_fingerprint,
        &share,
        1,
        &s.request,
        &s.code,
    )
    .expect("build (code gate passes; signature is the attack)");
    assert!(forged.verify_signature(&g1).is_err());
    let a2 = guardian_approve(&s, 0x22, 2, &s.code).expect("a2");
    let err = finish_recovery(
        &s.request,
        &s.request_key,
        &s.setup.policy,
        &s.setup.k_rec_envelope,
        &[forged, a2],
        &s.entries,
    )
    .expect_err("finish must reject the substituted key");
    assert!(matches!(err, CoreError::RecoveryApprovalRejected));

    // A relay-served substitute KT entry (different ed25519) fails too.
    let mut evil_entries = s.entries.clone();
    evil_entries[0] = guardian_entry(0x77); // different key, same account id slot
    evil_entries[0].account_id = g1.account_id;
    let a1 = guardian_approve(&s, 0x11, 1, &s.code).expect("a1");
    let a2 = guardian_approve(&s, 0x22, 2, &s.code).expect("a2b");
    assert!(finish_recovery(
        &s.request,
        &s.request_key,
        &s.setup.policy,
        &s.setup.k_rec_envelope,
        &[a1, a2],
        &evil_entries,
    )
    .is_err());
}

// ── R-1207: stale emergency grant after a vault-key rotation ─────────────────

#[test]
fn stale_grant_cannot_open_new_epoch() {
    let owner = owner_key();
    let contact = guardian_entry(0x55);
    let vk1: [u8; 32] = [0x61; 32];
    let vk2: [u8; 32] = [0x62; 32];
    let ts = now();
    let grant = EmergencyGrant::create(
        &owner,
        ACCOUNT,
        &contact,
        [0xB0; 16],
        1,
        &vk1,
        7 * 24 * 3600,
        &ts,
    )
    .expect("grant");
    // Tampering the epoch field breaks the info binding: open fails.
    let mut tampered = grant.clone();
    tampered.key_epoch = 2;
    assert!(tampered.open(&guardian_xwing(0x55)).is_err());
    // After rotation the grant is re-wrapped to epoch 2 with the new VK.
    let re = grant
        .rewrap_on_rotation(&owner, &vk2, 2, &contact.xwing)
        .expect("rewrap");
    assert_eq!(re.key_epoch, 2);
    let opened = re.open(&guardian_xwing(0x55)).expect("open new");
    assert_eq!(&*opened, &vk2);
    // The stale epoch-1 grant still opens only the OLD vk — it can never yield
    // the new one.
    let old_opened = grant.open(&guardian_xwing(0x55)).expect("open old");
    assert_eq!(&*old_opened, &vk1);
    assert_ne!(&*old_opened, &vk2);
    // Epoch regression is refused.
    assert!(matches!(
        grant.rewrap_on_rotation(&owner, &vk2, 1, &contact.xwing),
        Err(CoreError::RotationEpochRejected)
    ));
}

// ── 2-of-3 split/combine invariants ───────────────────────────────────────────

/// Any two distinct shares recover S; one share reveals nothing (XOR of all
/// pads is uniform); combining a share with itself is refused.
#[test]
fn split_combine_two_of_three_invariants() {
    let s: [u8; 32] = [0x11; 32]; // patterned KAT input (SPEC §10.2)
    let shares = split(&s).expect("split");
    for i in 0..3 {
        for j in 0..3 {
            if i == j {
                assert!(matches!(
                    combine(&shares[i], &shares[j]),
                    Err(CoreError::InsufficientApprovals)
                ));
            } else {
                assert_eq!(&*combine(&shares[i], &shares[j]).expect("combine"), &s);
            }
        }
    }
}

// ── completion record binds account + request (R-1210 building block) ───────

#[test]
fn recovery_completion_binds_request_and_verifies() {
    let s = make_setup(0);
    let owner = owner_key();
    let c = RecoveryCompletion::create(&owner, ACCOUNT, s.request.request_id, &now()).expect("c");
    c.verify(&owner.public_bytes()).expect("verify");
    // Wrong account in the completion fails verification at the relay gate.
    let mut bad = c.clone();
    bad.account_id = [0xEE; 16];
    assert!(bad.verify(&owner.public_bytes()).is_err());
    // Round-trip through CBOR keeps it verifiable.
    let parsed = RecoveryCompletion::from_cbor(&c.to_cbor().expect("cbor")).expect("parse");
    parsed.verify(&owner.public_bytes()).expect("verify parsed");
}

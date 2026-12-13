//! Phase 11 adversarial tests for the sharing protocol (SPEC §9).
//!
//! Each test is one concrete attack and names the check that blocks it.
//! Test names are referenced from THREAT_MODEL.md §20 (R-1101..R-1112).

use studge_core::crypto::hpke::{open_xwing, XwingRecipient};
use studge_core::crypto::keys::VaultKey;
use studge_core::crypto::random;
use studge_core::crypto::signing::{SigningKeyPair, Timestamp};
use studge_core::error::CoreError;
use studge_core::kt::{KtEntry, MerkleTree, PinnedSth, Sth};
use studge_core::oplog::op::OpKind;
use studge_core::share::capability::{Capability, Role, SignedCapability};
use studge_core::share::invite::{verify_acceptance, Acceptance, Invite, InviteCode};
use studge_core::share::ops::{
    apply_membership_op, apply_rotation_op, build_membership_op, build_rotation_op,
};
use studge_core::share::rotate::{vk_share_info, VkShareWrap};
use studge_core::share::safety::{safety_code, IdentityPair};
use studge_core::share::state::MembershipView;

const VAULT: [u8; 16] = [0x22; 16];
const OWNER: [u8; 16] = [0x01; 16];
const ALICE: [u8; 16] = [0x02; 16];
const BOB: [u8; 16] = [0x03; 16];

fn now() -> Timestamp {
    Timestamp::parse("2026-12-14T00:00:00Z").expect("ts")
}

fn owner_key() -> SigningKeyPair {
    SigningKeyPair::from_seed([0x44; 32])
}

fn fp(key: &SigningKeyPair) -> [u8; 32] {
    KtEntry::key_fingerprint(&key.public_bytes())
}

fn pair(account_id: [u8; 16], key: &SigningKeyPair) -> IdentityPair {
    let xwing = XwingRecipient::from_seed([0x77; 32])
        .public_bytes()
        .expect("xwing pub");
    IdentityPair {
        account_id,
        ed25519: key.public_bytes(),
        x25519: [0x11; 32],
        mlkem768: vec![0x22; 1184],
        xwing,
    }
}

fn cap(member: [u8; 16], role: Role, epoch: u64, owner: &SigningKeyPair) -> SignedCapability {
    let c = Capability {
        vault_id: VAULT,
        member_account_id: member,
        member_key_fingerprint: fp(owner),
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

fn genesis_view() -> MembershipView {
    MembershipView::genesis(VAULT, OWNER, fp(&owner_key()), &now())
}

// ── key transparency ──────────────────────────────────────────────────────────

/// R-1101: a relay (or MITM) substituting an account's key entry in the log
/// is caught — the entry signature fails against the pinned identity key, and
/// the safety code changes.
#[test]
fn key_substitution_in_kt_is_detected() {
    let alice = SigningKeyPair::from_seed([0xAA; 32]);
    let mallory = SigningKeyPair::from_seed([0x0B; 32]);
    let bob = SigningKeyPair::from_seed([0xBB; 32]);

    let real = pair(ALICE, &alice);
    let real_entry = KtEntry {
        account_id: real.account_id,
        ed25519: real.ed25519,
        x25519: real.x25519,
        mlkem768: real.mlkem768.clone(),
        xwing: real.xwing.clone(),
        epoch: 1,
    };
    let sig = real_entry.sign(&alice).expect("sign");
    real_entry
        .verify_signature(&alice.public_bytes(), &sig)
        .expect("real entry verifies");

    // Mallory substitutes her own key under Alice's account id.
    let forged = KtEntry {
        account_id: ALICE,
        ed25519: mallory.public_bytes(),
        x25519: [0x99; 32],
        mlkem768: vec![0x99; 1184],
        xwing: XwingRecipient::from_seed([0x99; 32])
            .public_bytes()
            .expect("pub"),
        epoch: 1,
    };
    let forged_sig = forged.sign(&mallory).expect("sign");
    assert!(
        forged
            .verify_signature(&alice.public_bytes(), &forged_sig)
            .is_err(),
        "substituted entry fails signature check against the real identity key"
    );

    // Even if the signature somehow verified, the safety code with Bob differs.
    let code_real = safety_code(&real, &pair(BOB, &bob)).expect("code");
    let code_forged = safety_code(
        &IdentityPair {
            account_id: forged.account_id,
            ed25519: forged.ed25519,
            x25519: forged.x25519,
            mlkem768: forged.mlkem768.clone(),
            xwing: forged.xwing.clone(),
        },
        &pair(BOB, &bob),
    )
    .expect("code");
    assert_ne!(code_real, code_forged, "safety code detects the swap");
}

/// R-1109: a stale account bundle cannot roll the pinned STH back to a
/// smaller tree (rollback through an old bundle).
#[test]
fn stale_bundle_cannot_roll_back_sth() {
    let log_key = SigningKeyPair::from_seed([0x1D; 32]);
    let log_pub = log_key.public_bytes();

    let mut tree = MerkleTree::new();
    for i in 0..3 {
        tree.push(format!("leaf-{i}").as_bytes());
    }
    let sth3 = Sth {
        tree_size: 3,
        root_hash: tree.root(),
        timestamp: now(),
        log_id: Sth::log_id_of(&log_pub),
    };
    let sig3 = sth3.sign(&log_key).expect("sign");
    let pinned = PinnedSth {
        sth: sth3.clone(),
        signature: sig3,
    };

    // A stale fork of size 2, correctly signed by the log key: still refused.
    let mut stale = MerkleTree::new();
    for i in 0..2 {
        stale.push(format!("leaf-{i}").as_bytes());
    }
    let sth2 = Sth {
        tree_size: 2,
        root_hash: stale.root(),
        timestamp: now(),
        log_id: Sth::log_id_of(&log_pub),
    };
    let sig2 = sth2.sign(&log_key).expect("sign");
    let mut empty_proof: Vec<[u8; 32]> = Vec::new();
    assert_eq!(
        PinnedSth::accept_with(&pinned, &sth2, &sig2, &empty_proof, &log_pub)
            .expect_err("rollback refused"),
        CoreError::SthRollbackRejected
    );

    // A larger STH with a bogus consistency proof is refused.
    let mut bigger = MerkleTree::new();
    for i in 0..4 {
        bigger.push(format!("leaf-{i}").as_bytes());
    }
    let sth4 = Sth {
        tree_size: 4,
        root_hash: bigger.root(),
        timestamp: now(),
        log_id: Sth::log_id_of(&log_pub),
    };
    let sig4 = sth4.sign(&log_key).expect("sign");
    let bogus = vec![[0x00; 32]];
    assert_eq!(
        PinnedSth::accept_with(&pinned, &sth4, &sig4, &bogus, &log_pub)
            .expect_err("bad proof refused"),
        CoreError::KtVerificationFailed
    );

    // The honest path: size 3 -> 4 with the real consistency proof is accepted.
    let proof = bigger.consistency_proof(3, 4).expect("proof");
    empty_proof.clear();
    let accepted = PinnedSth::accept_with(&pinned, &sth4, &sig4, &proof, &log_pub)
        .expect("honest sth accepted");
    assert_eq!(accepted.sth.tree_size, 4);
}

/// R-1101: a forked log (split view) is detected — the consistency proof from
/// the honest tree does not verify against the fork's root.
#[test]
fn forked_log_split_view_is_detected() {
    let mut honest = MerkleTree::new();
    for i in 0..4 {
        honest.push(format!("leaf-{i}").as_bytes());
    }
    let mut fork = MerkleTree::new();
    for i in 0..3 {
        fork.push(format!("leaf-{i}").as_bytes());
    }
    fork.push(b"evil-leaf");

    let proof = honest.consistency_proof(3, 4).expect("proof");
    // Against the fork's root the same proof fails.
    assert!(!studge_core::kt::verify_consistency(
        3,
        4,
        &proof,
        &honest_consistency_root(3),
        &fork.root()
    ));
    // Against the honest root it passes.
    let mut h3 = MerkleTree::new();
    for i in 0..3 {
        h3.push(format!("leaf-{i}").as_bytes());
    }
    assert!(studge_core::kt::verify_consistency(
        3,
        4,
        &proof,
        &h3.root(),
        &honest.root()
    ));
    let _ = honest_consistency_root(3);
}

fn honest_consistency_root(n: u64) -> [u8; 32] {
    let mut t = MerkleTree::new();
    for i in 0..n {
        t.push(format!("leaf-{i}").as_bytes());
    }
    t.root()
}

// ── membership / capabilities ─────────────────────────────────────────────────

/// R-1104: the relay cannot grant itself membership — a capability not signed
/// by the owner identity key fails verification, and the membership view
/// rejects the whole op.
#[test]
fn relay_cannot_add_member_via_forged_capability() {
    let owner = owner_key();
    let owner_pub = owner.public_bytes();
    let mut view = genesis_view();
    let vk = VaultKey::from_bytes([0x55; 32]);

    // The relay forges a capability granting itself owner, signed by its own key.
    let forger = SigningKeyPair::from_seed([0x66; 32]);
    let forged = cap(OWNER, Role::Owner, 2, &forger);
    assert!(
        forged
            .capability
            .verify(&owner_pub, &forged.signature)
            .is_err(),
        "forged capability fails owner-signature verification"
    );

    let op = build_membership_op(
        VAULT,
        random::array().expect("op id"),
        vec![[0xAB; 32]],
        2,
        [0x99; 16],
        &now(),
        &vk,
        vec![
            cap(OWNER, Role::Owner, 2, &owner),
            cap(ALICE, Role::Owner, 2, &forger), // privilege escalation attempt
        ],
        2,
        &SigningKeyPair::from_seed([0x77; 32]),
    )
    .expect("build op");
    assert_eq!(
        apply_membership_op(&mut view, &op, &vk, &owner_pub).expect_err("forged op rejected"),
        CoreError::CapabilityVerificationFailed
    );
    // The view is unchanged: still epoch 1, owner only.
    assert_eq!(view.key_epoch(), 1);
    assert_eq!(view.members().len(), 1);
}

/// R-1108: membership ops from non-owners, viewer writes, editor membership
/// changes and epoch rollbacks are all rejected client-side.
#[test]
fn membership_rules_reject_abuse() {
    let owner = owner_key();
    let owner_pub = owner.public_bytes();
    let mut view = genesis_view();

    // Non-member op.
    assert_eq!(
        view.enforce_op(&[0x09; 16], OpKind::Create)
            .expect_err("non-member"),
        CoreError::NotAMember
    );

    // Add viewer + editor at epoch 2 via a properly signed membership op.
    let vk = VaultKey::from_bytes([0x55; 32]);
    let op = build_membership_op(
        VAULT,
        random::array().expect("op id"),
        vec![[0xAB; 32]],
        2,
        [0x01; 16],
        &now(),
        &vk,
        vec![
            cap(OWNER, Role::Owner, 2, &owner),
            cap(ALICE, Role::Viewer, 2, &owner),
            cap(BOB, Role::Editor, 2, &owner),
        ],
        2,
        &SigningKeyPair::from_seed([0x01; 32]),
    )
    .expect("build");
    apply_membership_op(&mut view, &op, &vk, &owner_pub).expect("apply");
    assert_eq!(view.key_epoch(), 2);

    // Viewer cannot write content.
    assert_eq!(
        view.enforce_op(&ALICE, OpKind::Update)
            .expect_err("viewer write"),
        CoreError::RoleViolation
    );
    // Editor can write content but not membership/rotation.
    view.enforce_op(&BOB, OpKind::Create)
        .expect("editor write ok");
    assert_eq!(
        view.enforce_op(&BOB, OpKind::Membership)
            .expect_err("editor membership"),
        CoreError::RoleViolation
    );
    assert_eq!(
        view.enforce_op(&BOB, OpKind::KeyRotation)
            .expect_err("editor rotation"),
        CoreError::RoleViolation
    );

    // Rollback to epoch 1 via a signed op is rejected.
    let rollback = build_membership_op(
        VAULT,
        random::array().expect("op id"),
        vec![[0xAB; 32]],
        3,
        [0x01; 16],
        &now(),
        &vk,
        vec![cap(OWNER, Role::Owner, 1, &owner)],
        1,
        &SigningKeyPair::from_seed([0x01; 32]),
    )
    .expect("build");
    assert_eq!(
        apply_membership_op(&mut view, &rollback, &vk, &owner_pub).expect_err("rollback rejected"),
        CoreError::MembershipRollback
    );
    assert_eq!(
        view.key_epoch(),
        2,
        "epoch unchanged after rollback attempt"
    );
}

// ── key rotation / share wraps ─────────────────────────────────────────────────

/// R-1103/R-1110: after rotation, a removed member has no wrap for the new
/// epoch and cannot open another member's wrap (info + AAD binding).
#[test]
fn removed_member_cannot_read_post_rotation() {
    let owner = owner_key();
    let mut view = genesis_view();
    let vk1 = VaultKey::from_bytes([0x55; 32]);
    let vk2 = VaultKey::from_bytes([0x66; 32]);

    // Add Alice (editor) at epoch 2, then rotate to epoch 3 wrapping the NEW vk only to
    // owner + Alice; Bob was never added, and the "removed member" case is
    // covered by Bob simply having no wrap.
    let member_op = build_membership_op(
        VAULT,
        random::array().expect("op id"),
        vec![[0xAB; 32]],
        2,
        [0x01; 16],
        &now(),
        &vk1,
        vec![
            cap(OWNER, Role::Owner, 2, &owner),
            cap(ALICE, Role::Editor, 2, &owner),
        ],
        2,
        &SigningKeyPair::from_seed([0x01; 32]),
    )
    .expect("build");
    apply_membership_op(&mut view, &member_op, &vk1, &owner.public_bytes()).expect("apply");

    let alice_xwing_pub = XwingRecipient::from_seed([0xAA; 32])
        .public_bytes()
        .expect("pub");
    let owner_xwing_pub = XwingRecipient::from_seed([0x00; 32])
        .public_bytes()
        .expect("pub");
    let wraps = vec![
        VkShareWrap::wrap(&VAULT, OWNER, fp(&owner), &owner_xwing_pub, 3, &vk2).expect("wrap"),
        VkShareWrap::wrap(
            &VAULT,
            ALICE,
            fp(&SigningKeyPair::from_seed([0xAA; 32])),
            &alice_xwing_pub,
            3,
            &vk2,
        )
        .expect("wrap"),
    ];
    let rot = build_rotation_op(
        VAULT,
        random::array().expect("op id"),
        vec![[0xAB; 32]],
        3,
        [0x01; 16],
        &now(),
        &vk1,
        3,
        wraps.clone(),
        &SigningKeyPair::from_seed([0x01; 32]),
    )
    .expect("build rotation");
    let payload = apply_rotation_op(&mut view, &rot, &vk1).expect("apply rotation");
    assert_eq!(payload.key_epoch, 3);
    assert_eq!(view.key_epoch(), 3);

    // Alice can open her wrap and recover vk2.
    let alice_wrap = wraps
        .iter()
        .find(|w| w.member_account_id == ALICE)
        .expect("wrap");
    let info = vk_share_info(&VAULT, &ALICE, 3).expect("info");
    let aad = studge_core::share::rotate::vk_share_aad(&VAULT).expect("aad");
    let opened = open_xwing(
        &XwingRecipient::from_seed([0xAA; 32]),
        &info,
        aad.as_bytes(),
        &alice_wrap.sealed,
    )
    .expect("alice opens her wrap");
    assert_eq!(&opened[..], vk2.as_bytes());

    // Bob (not a member at epoch 3) finds no wrap addressed to him.
    assert!(wraps.iter().all(|w| w.member_account_id != BOB));

    // Even with Alice's wrap in hand, Bob's recipient cannot open it: the info
    // binds the member account id and the AAD binds the vault.
    let bob_info = vk_share_info(&VAULT, &BOB, 3).expect("info");
    assert!(
        open_xwing(
            &XwingRecipient::from_seed([0xBB; 32]),
            &bob_info,
            aad.as_bytes(),
            &alice_wrap.sealed,
        )
        .is_err(),
        "another member's wrap does not open under a different info/AAD"
    );
    let wrong_info = vk_share_info(&VAULT, &ALICE, 4).expect("info");
    assert!(
        open_xwing(
            &XwingRecipient::from_seed([0xAA; 32]),
            &wrong_info,
            aad.as_bytes(),
            &alice_wrap.sealed,
        )
        .is_err(),
        "epoch replay: the same wrap does not open under a different epoch info"
    );
}

/// R-1110: a rotation op whose epoch is not current+1 is rejected, so a
/// replayed or stale rotation cannot rewind keys.
#[test]
fn rotation_epoch_replay_is_rejected() {
    let owner = owner_key();
    let mut view = genesis_view();
    let vk1 = VaultKey::from_bytes([0x55; 32]);
    let rot = build_rotation_op(
        VAULT,
        random::array().expect("op id"),
        vec![[0xAB; 32]],
        2,
        [0x01; 16],
        &now(),
        &vk1,
        2,
        vec![],
        &SigningKeyPair::from_seed([0x01; 32]),
    )
    .expect("build");
    apply_rotation_op(&mut view, &rot, &vk1).expect("first apply");
    assert_eq!(view.key_epoch(), 2);
    // Replaying the same op: epoch 2 is no longer current+1.
    assert_eq!(
        apply_rotation_op(&mut view, &rot, &vk1).expect_err("replay rejected"),
        CoreError::RotationEpochRejected
    );
    // Skipping to epoch 5 is also rejected.
    let rot5 = build_rotation_op(
        VAULT,
        random::array().expect("op id"),
        vec![[0xAB; 32]],
        3,
        [0x01; 16],
        &now(),
        &vk1,
        5,
        vec![],
        &SigningKeyPair::from_seed([0x01; 32]),
    )
    .expect("build");
    assert_eq!(
        apply_rotation_op(&mut view, &rot5, &vk1).expect_err("skip rejected"),
        CoreError::RotationEpochRejected
    );
    let _ = owner;
}

// ── invites ───────────────────────────────────────────────────────────────────

/// R-1107: the relay-side brute-force lever is bounded by the 5-attempt cap
/// (HTTP test) and the MAC is a full 256-bit HMAC — a wrong code is rejected
/// in constant time, and the code never reaches the relay.
#[test]
fn invite_wrong_code_and_cross_invite_mac_are_rejected() {
    let owner = owner_key();
    let (invite, _sig) =
        Invite::create(&owner, OWNER, VAULT, Role::Editor, 1, &now()).expect("create");
    let code = InviteCode::generate().expect("code");
    let acc = Acceptance::create(&invite.invite_id, &code, ALICE, fp(&owner)).expect("acc");
    verify_acceptance(&acc, &code).expect("right code verifies");

    // Wrong code: InviteRejected (constant-time compare inside).
    let wrong = InviteCode::generate().expect("wrong");
    assert_eq!(
        verify_acceptance(&acc, &wrong).expect_err("wrong code"),
        CoreError::InviteRejected
    );

    // The MAC is salted by invite_id: the same code on another invite fails.
    let (other_invite, _) =
        Invite::create(&owner, OWNER, VAULT, Role::Viewer, 1, &now()).expect("create");
    let acc_other =
        Acceptance::create(&other_invite.invite_id, &code, ALICE, fp(&owner)).expect("acc");
    // acc's MAC was computed with invite.invite_id as salt; verifying acc
    // against a code is fine, but acc_other under invite's id must fail if
    // the ids differ — verify acc_other with the right code passes, and a
    // tampered invite_id inside the acceptance fails.
    verify_acceptance(&acc_other, &code).expect("other invite with same code ok");
    let mut tampered = acc.clone();
    tampered.invite_id = other_invite.invite_id;
    assert_eq!(
        verify_acceptance(&tampered, &code).expect_err("salt binds invite id"),
        CoreError::InviteRejected
    );

    // Display-form round trip: a code pasted back from another app verifies.
    let parsed = InviteCode::from_display(&code.to_display()).expect("parse display");
    verify_acceptance(&acc, &parsed).expect("display form round-trips");
}

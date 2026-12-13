//! Phase 11 relay tests: key transparency log, invites, member access control.
//!
//! These exercise the HTTP surface of SPEC §9.3/§9.6/§9.1 (D-1104, D-1105,
//! D-1107). The cryptographic attack tests (forged capabilities, STH rollback,
//! wrap replay, MAC brute force at the client) live in
//! `test-harness/tests/sharing_attacks.rs`.

mod helpers;

use helpers::{hex, hex_id, random_id, Relay, TestAccount};
use serde_json::{json, Value};
use studge_core::crypto::signing::Timestamp;
use studge_core::kt::{KtEntry, MerkleTree, Sth};
use studge_core::share::capability::Role;
use studge_core::share::invite::{Acceptance, Invite, InviteCode};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn now() -> Timestamp {
    Timestamp::now().expect("now")
}

/// A well-formed KT entry for `account`, signed by its identity key.
fn kt_entry_for(account: &TestAccount) -> (KtEntry, [u8; 64]) {
    let entry = KtEntry {
        account_id: account.account_id,
        ed25519: account.identity_signing().public_bytes(),
        x25519: [0x11; 32],
        mlkem768: vec![0x22; 1184],
        xwing: vec![0x33; 1216],
        epoch: 1,
    };
    let sig = entry.sign(account.identity_signing()).expect("sign");
    (entry, sig)
}

async fn post_key(relay: &Relay, token: &str, entry: &KtEntry, sig: &[u8; 64]) -> u16 {
    relay
        .client()
        .post(relay.url("/v1/keys"))
        .bearer_auth(token)
        .json(&json!({
            "entry": hex(&entry.to_cbor().expect("cbor")),
            "sig": hex(sig),
        }))
        .send()
        .await
        .expect("request")
        .status()
        .as_u16()
}

// ── key transparency log ──────────────────────────────────────────────────────

#[tokio::test]
async fn kt_append_lookup_and_proofs_verify() {
    let relay = Relay::start().await;
    let alice = TestAccount::new();
    alice.register(&relay).await;
    let alice_token = alice.login(&relay).await;
    let bob = TestAccount::new();
    bob.register(&relay).await;
    let bob_token = bob.login(&relay).await;

    // Alice appends her entry.
    let (entry_a, sig_a) = kt_entry_for(&alice);
    let status = post_key(&relay, &alice_token, &entry_a, &sig_a).await;
    assert_eq!(status, 201, "append accepted");

    // Bob appends his — the tree now has 2 leaves.
    let (entry_b, sig_b) = kt_entry_for(&bob);
    let status = post_key(&relay, &bob_token, &entry_b, &sig_b).await;
    assert_eq!(status, 201, "second append accepted");

    // GET /v1/keys/:account returns the entry, an inclusion proof and the STH.
    let resp = relay
        .client()
        .get(relay.url(&format!("/v1/keys/{}", hex_id(&alice.account_id))))
        .bearer_auth(&bob_token)
        .send()
        .await
        .expect("get key");
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.expect("json");
    assert_eq!(
        body["entry"].as_str().expect("entry"),
        hex(&entry_a.to_cbor().expect("cbor"))
    );
    let tree_size = body["tree_size"].as_u64().expect("tree_size");
    assert_eq!(tree_size, 2);
    let seq = body["seq"].as_u64().expect("seq");
    let sth = Sth::from_cbor(&unhex(body["sth"].as_str().expect("sth"))).expect("sth parse");
    assert_eq!(sth.tree_size, 2);
    let proof: Vec<[u8; 32]> = body["proof"]
        .as_array()
        .expect("proof array")
        .iter()
        .map(|h| {
            let bytes = unhex(h.as_str().expect("hex"));
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            arr
        })
        .collect();
    // The inclusion proof verifies against the STH root (RFC 9162 §2.1.3.2).
    assert!(studge_core::kt::verify_inclusion(
        &entry_a.to_cbor().expect("cbor"),
        seq - 1,
        tree_size,
        &proof,
        &sth.root_hash
    ));

    // Consistency proof 1 -> 2 verifies between the two STHs.
    let resp = relay
        .client()
        .get(relay.url("/v1/kt/consistency?from=1&to=2"))
        .bearer_auth(&alice_token)
        .send()
        .await
        .expect("consistency");
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.expect("json");
    let proof: Vec<[u8; 32]> = body["proof"]
        .as_array()
        .expect("proof")
        .iter()
        .map(|h| {
            let bytes = unhex(h.as_str().expect("hex"));
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            arr
        })
        .collect();
    // Recompute both roots locally from the two entries.
    let mut tree = MerkleTree::new();
    tree.push(&entry_a.to_cbor().expect("cbor"));
    let root1 = tree.root();
    tree.push(&entry_b.to_cbor().expect("cbor"));
    let root2 = tree.root();
    assert!(studge_core::kt::verify_consistency(
        1, 2, &proof, &root1, &root2
    ));

    // from > to is rejected.
    let resp = relay
        .client()
        .get(relay.url("/v1/kt/consistency?from=2&to=1"))
        .bearer_auth(&alice_token)
        .send()
        .await
        .expect("bad consistency");
    assert_eq!(resp.status(), 400);

    // Unknown account: 404.
    let resp = relay
        .client()
        .get(relay.url(&format!("/v1/keys/{}", hex_id(&random_id()))))
        .bearer_auth(&alice_token)
        .send()
        .await
        .expect("get unknown");
    assert_eq!(resp.status(), 404);
}

#[tokio::test]
async fn kt_append_rejects_foreign_account_and_bad_signature() {
    let relay = Relay::start().await;
    let alice = TestAccount::new();
    alice.register(&relay).await;
    let alice_token = alice.login(&relay).await;
    let bob = TestAccount::new();
    bob.register(&relay).await;
    let bob_token = bob.login(&relay).await;

    // Entry claims Bob's account but Alice's session pushes it: 400.
    let (entry_b, sig_b) = kt_entry_for(&bob);
    let status = post_key(&relay, &alice_token, &entry_b, &sig_b).await;
    assert_eq!(status, 400, "cannot publish another account's entry");

    // Right account, wrong signature (signed by Bob's key instead): 400.
    let (entry_a, _sig_a) = kt_entry_for(&alice);
    let status = post_key(&relay, &alice_token, &entry_a, &sig_b).await;
    assert_eq!(status, 400, "bad signature rejected");

    // Nothing was stored.
    let resp = relay
        .client()
        .get(relay.url(&format!("/v1/keys/{}", hex_id(&alice.account_id))))
        .bearer_auth(&bob_token)
        .send()
        .await
        .expect("get");
    assert_eq!(resp.status(), 404, "no entry stored for rejected appends");
}

// ── invites ───────────────────────────────────────────────────────────────────

struct InviteFixture {
    invite: Invite,
    sig: [u8; 64],
    code: InviteCode,
}

fn make_invite(owner: &TestAccount, vault_id: [u8; 16], role: Role) -> InviteFixture {
    let (invite, sig) = Invite::create(
        owner.identity_signing(),
        owner.account_id,
        vault_id,
        role,
        1,
        &now(),
    )
    .expect("create invite");
    let code = InviteCode::generate().expect("code");
    InviteFixture { invite, sig, code }
}

async fn accept_invite(
    relay: &Relay,
    invitee_token: &str,
    fix: &InviteFixture,
    invitee: &TestAccount,
) -> (u16, Option<u32>) {
    let acc = Acceptance::create(
        &fix.invite.invite_id,
        &fix.code,
        invitee.account_id,
        KtEntry::key_fingerprint(&invitee.identity_signing().public_bytes()),
    )
    .expect("acceptance");
    let resp = relay
        .client()
        .post(relay.url(&format!(
            "/v1/invites/{}/accept",
            hex_id(&fix.invite.invite_id)
        )))
        .bearer_auth(invitee_token)
        .json(&json!({
            "invite": hex(&fix.invite.to_cbor().expect("cbor")),
            "invite_sig": hex(&fix.sig),
            "acceptance": hex(&acc.to_cbor().expect("cbor")),
        }))
        .send()
        .await
        .expect("accept request");
    let status = resp.status().as_u16();
    let attempt = if status == 202 {
        let body: Value = resp.json().await.expect("json");
        Some(body["attempt"].as_u64().expect("attempt") as u32)
    } else {
        None
    };
    (status, attempt)
}

#[tokio::test]
async fn invite_accept_attempt_limit_single_use_and_no_code_stored() {
    let relay = Relay::start().await;
    let owner = TestAccount::new();
    owner.register(&relay).await;
    let owner_token = owner.login(&relay).await;
    let invitee = TestAccount::new();
    invitee.register(&relay).await;
    let invitee_token = invitee.login(&relay).await;

    let vault_id = random_id();
    let fix = make_invite(&owner, vault_id, Role::Editor);

    // Five attempts are recorded (the relay never sees the code, so it cannot
    // tell right from wrong — the 5-attempt cap bounds brute force, R-1107).
    for expected in 1..=5 {
        let (status, attempt) = accept_invite(&relay, &invitee_token, &fix, &invitee).await;
        assert_eq!(status, 202);
        assert_eq!(attempt, Some(expected));
    }
    // The 6th attempt is refused with 429.
    let (status, _) = accept_invite(&relay, &invitee_token, &fix, &invitee).await;
    assert_eq!(status, 429, "past the 5-attempt limit");

    // The owner polls pending invites and sees the 5 acceptances; the raw
    // code bytes appear nowhere in the stored rows (the relay stores only the
    // MAC-bearing acceptance).
    let resp = relay
        .client()
        .get(relay.url("/v1/invites/pending"))
        .bearer_auth(&owner_token)
        .send()
        .await
        .expect("pending");
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.expect("json");
    let invites = body["invites"].as_array().expect("invites");
    assert_eq!(invites.len(), 1);
    let accs = invites[0]["acceptances"].as_array().expect("acceptances");
    assert_eq!(accs.len(), 5);
    let code_bytes = fix.code.as_bytes();
    for acc in accs {
        let stored = unhex(acc[1].as_str().expect("acceptance hex"));
        assert!(
            !stored.windows(code_bytes.len()).any(|w| w == code_bytes),
            "the raw invite code must not appear in any stored row"
        );
    }

    // Owner consumes the invite (single use); further accepts get 410.
    let resp = relay
        .client()
        .post(relay.url(&format!(
            "/v1/invites/{}/consume",
            hex_id(&fix.invite.invite_id)
        )))
        .bearer_auth(&owner_token)
        .send()
        .await
        .expect("consume");
    assert_eq!(resp.status(), 200);
    let (status, _) = accept_invite(&relay, &invitee_token, &fix, &invitee).await;
    assert_eq!(status, 410, "consumed invite is gone");

    // A non-owner cannot consume someone else's invite.
    let fix2 = make_invite(&owner, vault_id, Role::Viewer);
    let resp = relay
        .client()
        .post(relay.url(&format!(
            "/v1/invites/{}/consume",
            hex_id(&fix2.invite.invite_id)
        )))
        .bearer_auth(&invitee_token)
        .send()
        .await
        .expect("consume by non-owner");
    assert_eq!(resp.status(), 404, "only the owner can consume");
}

#[tokio::test]
async fn invite_accept_rejects_forged_and_expired_invites() {
    let relay = Relay::start().await;
    let owner = TestAccount::new();
    owner.register(&relay).await;
    let invitee = TestAccount::new();
    invitee.register(&relay).await;
    let invitee_token = invitee.login(&relay).await;

    let vault_id = random_id();

    // Forged invite signature (signed by the invitee's key): 400.
    let (invite, _sig) = Invite::create(
        owner.identity_signing(),
        owner.account_id,
        vault_id,
        Role::Editor,
        1,
        &now(),
    )
    .expect("create");
    let wrong_sig = invite
        .sign(invitee.identity_signing())
        .expect("sign with wrong key");
    let code = InviteCode::generate().expect("code");
    let acc = Acceptance::create(
        &invite.invite_id,
        &code,
        invitee.account_id,
        KtEntry::key_fingerprint(&invitee.identity_signing().public_bytes()),
    )
    .expect("acc");
    let resp = relay
        .client()
        .post(relay.url(&format!("/v1/invites/{}/accept", hex_id(&invite.invite_id))))
        .bearer_auth(&invitee_token)
        .json(&json!({
            "invite": hex(&invite.to_cbor().expect("cbor")),
            "invite_sig": hex(&wrong_sig),
            "acceptance": hex(&acc.to_cbor().expect("cbor")),
        }))
        .send()
        .await
        .expect("request");
    assert_eq!(resp.status(), 400, "forged invite signature rejected");

    // Expired invite (built directly with a past expiry, owner-signed): 410.
    let past = Timestamp::parse("2020-01-01T00:00:00Z").expect("ts");
    let expired = Invite {
        invite_id: random_id(),
        owner_account_id: owner.account_id,
        owner_key_fingerprint: KtEntry::key_fingerprint(&owner.identity_signing().public_bytes()),
        vault_id,
        role: Role::Viewer,
        key_epoch: 1,
        expires_at: past,
    };
    let expired_sig = expired.sign(owner.identity_signing()).expect("sign");
    let acc2 = Acceptance::create(
        &expired.invite_id,
        &code,
        invitee.account_id,
        KtEntry::key_fingerprint(&invitee.identity_signing().public_bytes()),
    )
    .expect("acc");
    let resp = relay
        .client()
        .post(relay.url(&format!(
            "/v1/invites/{}/accept",
            hex_id(&expired.invite_id)
        )))
        .bearer_auth(&invitee_token)
        .json(&json!({
            "invite": hex(&expired.to_cbor().expect("cbor")),
            "invite_sig": hex(&expired_sig),
            "acceptance": hex(&acc2.to_cbor().expect("cbor")),
        }))
        .send()
        .await
        .expect("request");
    assert_eq!(resp.status(), 410, "expired invite is gone");
}

// ── member access control ───────────────────────────────────────────────────────

#[tokio::test]
async fn members_list_requires_owner_signature_and_grants_access() {
    let relay = Relay::start().await;
    let owner = TestAccount::new();
    owner.register(&relay).await;
    let owner_token = owner.login(&relay).await;
    let member = TestAccount::new();
    member.register(&relay).await;
    let member_token = member.login(&relay).await;
    let stranger = TestAccount::new();
    stranger.register(&relay).await;
    let stranger_token = stranger.login(&relay).await;

    // Owner claims the vault with a first push.
    let vault_id = random_id();
    let resp = relay
        .client()
        .post(relay.url(&format!("/v1/vaults/{}/ops", hex_id(&vault_id))))
        .bearer_auth(&owner_token)
        .header("content-type", "application/cbor")
        .body(helpers::make_ops(&vault_id, 1))
        .send()
        .await
        .expect("push");
    assert_eq!(resp.status(), 200);

    // The owner signs the members list {member: editor} and PUTs it.
    let list = vec![(member.account_id.to_vec(), "editor".to_string())];
    let message = studge_relay::members_message(&vault_id, &list, 1).expect("message");
    let digest = blake3::hash(&message);
    let sig = owner.identity_signing().sign(digest.as_bytes());
    let resp = relay
        .client()
        .put(relay.url(&format!("/v1/vaults/{}/members", hex_id(&vault_id))))
        .bearer_auth(&owner_token)
        .json(&json!({
            "members": [{"account_id": hex_id(&member.account_id), "role": "editor"}],
            "key_epoch": 1,
            "sig": hex(&sig),
        }))
        .send()
        .await
        .expect("put members");
    assert_eq!(resp.status(), 200, "owner-signed list accepted");

    // The member can now push and read (ops land under the owner's account).
    let resp = relay
        .client()
        .post(relay.url(&format!("/v1/vaults/{}/ops", hex_id(&vault_id))))
        .bearer_auth(&member_token)
        .header("content-type", "application/cbor")
        .body(helpers::make_ops(&vault_id, 1))
        .send()
        .await
        .expect("member push");
    assert_eq!(resp.status(), 200, "listed member may push");
    let resp = relay
        .client()
        .get(relay.url(&format!("/v1/vaults/{}/ops", hex_id(&vault_id))))
        .bearer_auth(&member_token)
        .send()
        .await
        .expect("member fetch");
    assert_eq!(resp.status(), 200, "listed member may read");

    // A stranger still gets the same 404 as a missing vault.
    let resp = relay
        .client()
        .get(relay.url(&format!("/v1/vaults/{}/ops", hex_id(&vault_id))))
        .bearer_auth(&stranger_token)
        .send()
        .await
        .expect("stranger fetch");
    assert_eq!(resp.status(), 404, "non-member gets 404");
    let resp = relay
        .client()
        .post(relay.url(&format!("/v1/vaults/{}/ops", hex_id(&vault_id))))
        .bearer_auth(&stranger_token)
        .header("content-type", "application/cbor")
        .body(helpers::make_ops(&vault_id, 1))
        .send()
        .await
        .expect("stranger push");
    assert_eq!(resp.status(), 404, "non-member cannot push");

    // A list signed by the non-owner (the relay operator's own key) is 400:
    // the relay cannot add itself or anyone else.
    let forged_message = studge_relay::members_message(
        &vault_id,
        &[(stranger.account_id.to_vec(), "editor".to_string())],
        1,
    )
    .expect("message");
    let forged_sig = member
        .identity_signing()
        .sign(blake3::hash(&forged_message).as_bytes());
    let resp = relay
        .client()
        .put(relay.url(&format!("/v1/vaults/{}/members", hex_id(&vault_id))))
        .bearer_auth(&owner_token)
        .json(&json!({
            "members": [{"account_id": hex_id(&stranger.account_id), "role": "editor"}],
            "key_epoch": 1,
            "sig": hex(&forged_sig),
        }))
        .send()
        .await
        .expect("forged put");
    assert_eq!(resp.status(), 400, "non-owner signature rejected");

    // The non-owner cannot even call PUT on the vault: 404 (owner-only route).
    let msg2 = studge_relay::members_message(&vault_id, &[], 1).expect("message");
    let sig2 = member
        .identity_signing()
        .sign(blake3::hash(&msg2).as_bytes());
    let resp = relay
        .client()
        .put(relay.url(&format!("/v1/vaults/{}/members", hex_id(&vault_id))))
        .bearer_auth(&member_token)
        .json(&json!({
            "members": [],
            "key_epoch": 1,
            "sig": hex(&sig2),
        }))
        .send()
        .await
        .expect("non-owner put");
    assert_eq!(resp.status(), 404, "only the vault owner may set members");

    // The stranger is still locked out after the forged attempts.
    let resp = relay
        .client()
        .get(relay.url(&format!("/v1/vaults/{}/ops", hex_id(&vault_id))))
        .bearer_auth(&stranger_token)
        .send()
        .await
        .expect("stranger fetch 2");
    assert_eq!(resp.status(), 404);
}

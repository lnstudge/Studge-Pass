//! Phase 12 relay tests: recovery + emergency endpoints (SPEC §7.4/§10.11;
//! R-1201, R-1202, R-1206, R-1209, R-1210). The cryptographic attack tests
//! (forged requests, replayed approvals, key substitution, stale grants) live
//! in `test-harness/tests/recovery_attacks.rs`.

mod helpers;

use helpers::{hex, hex_id, random_id, Relay, TestAccount};
use serde_json::{json, Value};
use studge_core::crypto::hpke::XwingRecipient;
use studge_core::crypto::signing::Timestamp;
use studge_core::emergency::EmergencyGrant;
use studge_core::kt::KtEntry;
use studge_core::recovery::approval::{
    finish_recovery, Approval, Cancellation, RecoveryCompletion,
};
use studge_core::recovery::flow::{open_own_share, setup_guardians};
use studge_core::recovery::policy::GuardianRef;
use studge_core::recovery::request::{confirmation_code, RecoveryRequest, RequestKeyPair};
use studge_relay::RelayConfig;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn now() -> Timestamp {
    Timestamp::now().expect("now")
}

/// A guardian KT entry whose X-Wing key is a patterned test seed.
fn guardian_kt(g: &TestAccount, xwing_seed: u8) -> KtEntry {
    KtEntry {
        account_id: g.account_id,
        ed25519: g.identity_signing().public_bytes(),
        x25519: [0x11; 32],
        mlkem768: vec![0x22; studge_core::kt::MLKEM768_PUBLIC_BYTES],
        xwing: XwingRecipient::from_seed([xwing_seed; 32])
            .public_bytes()
            .expect("xwing"),
        epoch: 1,
    }
}

/// Everything a recovery test needs: an owner with a signed policy, envelope
/// and shares on the relay, plus a pending request.
struct RecoveryFixture {
    relay: Relay,
    state: studge_relay::RelayState,
    owner: TestAccount,
    owner_token: String,
    guardians: [TestAccount; 3],
    guardian_tokens: [String; 3],
    guardian_entries: [KtEntry; 3],
    setup: studge_core::recovery::flow::RecoverySetup,
    request_key: RequestKeyPair,
    request: RecoveryRequest,
    code: String,
}

async fn recovery_fixture() -> RecoveryFixture {
    // The re-registration test drives several register/start calls from the
    // same IP, so give this relay a generous register limit.
    let config = RelayConfig {
        register_per_ip_hour: 100,
        ..RelayConfig::default()
    };
    let (relay, state) = Relay::start_with_state(config, None).await;
    let owner = TestAccount::new();
    owner.register(&relay).await;
    let owner_token = owner.login(&relay).await;
    let mut guardians = [TestAccount::new(), TestAccount::new(), TestAccount::new()];
    let mut guardian_tokens = Vec::new();
    for g in guardians.iter_mut() {
        g.register(&relay).await;
        guardian_tokens.push(g.login(&relay).await);
    }
    let guardian_entries = [
        guardian_kt(&guardians[0], 0x61),
        guardian_kt(&guardians[1], 0x62),
        guardian_kt(&guardians[2], 0x63),
    ];
    // Owner arms the guardian set (AK here is a patterned test value).
    let ak: [u8; 32] = [0x5A; 32];
    let setup = setup_guardians(
        owner.identity_signing(),
        owner.account_id,
        &ak,
        &guardian_entries,
        0,
        72 * 3600,
        &now(),
    )
    .expect("setup");
    let policy_hex = hex(&setup.policy.to_cbor().expect("policy cbor"));
    let status = relay
        .client()
        .put(relay.url("/v1/recovery/policy"))
        .bearer_auth(&owner_token)
        .json(&json!({
            "account_id": hex_id(&owner.account_id),
            "policy": policy_hex,
            "sig": hex(&setup.policy_sig),
        }))
        .send()
        .await
        .expect("put policy")
        .status()
        .as_u16();
    assert_eq!(status, 200);
    let status = relay
        .client()
        .put(relay.url("/v1/recovery/envelope"))
        .bearer_auth(&owner_token)
        .json(&json!({
            "envelope": hex(&setup.k_rec_envelope.to_cbor().expect("env cbor")),
            "epoch": setup.policy.recovery_epoch,
        }))
        .send()
        .await
        .expect("put envelope")
        .status()
        .as_u16();
    assert_eq!(status, 200);
    let shares: Vec<Value> = (0..3)
        .map(|i| {
            json!({
                "share_index": i + 1,
                "guardian_account_id": hex_id(&guardian_entries[i].account_id),
                "sealed": hex(&setup.sealed_shares[i].to_cbor().expect("share cbor")),
            })
        })
        .collect();
    let status = relay
        .client()
        .post(relay.url("/v1/recovery/shares"))
        .bearer_auth(&owner_token)
        .json(&json!({ "epoch": setup.policy.recovery_epoch, "shares": shares }))
        .send()
        .await
        .expect("post shares")
        .status()
        .as_u16();
    assert_eq!(status, 201);

    // A new device creates the request (unauthenticated).
    let request_key = RequestKeyPair::generate().expect("request key");
    let request = RecoveryRequest::create(
        owner.account_id,
        &request_key,
        "laptop",
        setup.policy.recovery_epoch,
        &now(),
    )
    .expect("request");
    let code = confirmation_code(&request).expect("code");
    let status = relay
        .client()
        .post(relay.url("/v1/recovery/request"))
        .json(&json!({
            "account_id": hex_id(&owner.account_id),
            "request": hex(&request.to_cbor().expect("request cbor")),
        }))
        .send()
        .await
        .expect("create request")
        .status()
        .as_u16();
    assert_eq!(status, 202);
    RecoveryFixture {
        relay,
        state,
        owner,
        owner_token,
        guardians,
        guardian_tokens: [
            guardian_tokens[0].clone(),
            guardian_tokens[1].clone(),
            guardian_tokens[2].clone(),
        ],
        guardian_entries,
        setup,
        request_key,
        request,
        code,
    }
}

/// One guardian fetches its share, opens it and posts an approval.
async fn guardian_approve_http(f: &RecoveryFixture, g: usize) -> u16 {
    let token = &f.guardian_tokens[g];
    let entry = &f.guardian_entries[g];
    let share_resp: Value = f
        .relay
        .client()
        .get(f.relay.url(&format!(
            "/v1/recovery/share?owner={}",
            hex_id(&f.owner.account_id)
        )))
        .bearer_auth(token)
        .send()
        .await
        .expect("get share")
        .json()
        .await
        .expect("share json");
    let share_index = share_resp["share_index"].as_u64().expect("index") as u8;
    let sealed = studge_core::crypto::hpke::HybridSealedKey::from_cbor(&unhex(
        share_resp["sealed"].as_str().expect("sealed"),
    ))
    .expect("sealed");
    let gref = GuardianRef {
        account_id: entry.account_id,
        key_fingerprint: KtEntry::key_fingerprint(&entry.ed25519),
    };
    let xwing_seed = [0x61u8, 0x62, 0x63][g];
    let share = open_own_share(
        &XwingRecipient::from_seed([xwing_seed; 32]),
        &f.owner.account_id,
        &gref,
        share_index,
        f.setup.policy.recovery_epoch,
        &sealed,
    )
    .expect("open share");
    let approval = Approval::build(
        f.guardians[g].identity_signing(),
        entry.account_id,
        gref.key_fingerprint,
        &share,
        share_index,
        &f.request,
        &f.code,
    )
    .expect("approval");
    f.relay
        .client()
        .post(f.relay.url(&format!(
            "/v1/recovery/request/{}/approve",
            hex(&f.request.request_id)
        )))
        .bearer_auth(token)
        .json(&json!({ "approval": hex(&approval.to_cbor().expect("approval cbor")) }))
        .send()
        .await
        .expect("approve")
        .status()
        .as_u16()
}

// ── R-1209: request creation surface ─────────────────────────────────────────

/// Unknown accounts get the same 202 shape as known ones (no enumeration),
/// and an account can hold only one active request.
#[tokio::test]
async fn recovery_request_unknown_account_looks_the_same() {
    let relay = Relay::start().await;
    let alice = TestAccount::new();
    alice.register(&relay).await;

    let make_request = |account_id: [u8; 16]| {
        let key = RequestKeyPair::generate().expect("key");
        RecoveryRequest::create(account_id, &key, "laptop", 1, &now()).expect("request")
    };
    let req_known = make_request(alice.account_id);
    let resp: Value = relay
        .client()
        .post(relay.url("/v1/recovery/request"))
        .json(&json!({
            "account_id": hex_id(&alice.account_id),
            "request": hex(&req_known.to_cbor().expect("cbor")),
        }))
        .send()
        .await
        .expect("send")
        .json()
        .await
        .expect("json");
    assert_eq!(resp["status"].as_str().expect("status"), "open");
    assert!(resp["request_id"].as_str().expect("id").len() == 32);

    // Unknown account: same 202 shape, nothing stored.
    let unknown = random_id();
    let req_unknown = make_request(unknown);
    let status = relay
        .client()
        .post(relay.url("/v1/recovery/request"))
        .json(&json!({
            "account_id": hex_id(&unknown),
            "request": hex(&req_unknown.to_cbor().expect("cbor")),
        }))
        .send()
        .await
        .expect("send")
        .status()
        .as_u16();
    assert_eq!(status, 202);
    let resp: Value = relay
        .client()
        .post(relay.url("/v1/recovery/request"))
        .json(&json!({
            "account_id": hex_id(&unknown),
            "request": hex(&req_unknown.to_cbor().expect("cbor")),
        }))
        .send()
        .await
        .expect("send")
        .json()
        .await
        .expect("json");
    assert_eq!(resp["status"].as_str().expect("status"), "open");
    assert!(relay
        .store()
        .recovery_request(&req_unknown.request_id)
        .await
        .expect("store")
        .is_none());

    // A second active request for the same account is refused.
    let req_again = make_request(alice.account_id);
    let status = relay
        .client()
        .post(relay.url("/v1/recovery/request"))
        .json(&json!({
            "account_id": hex_id(&alice.account_id),
            "request": hex(&req_again.to_cbor().expect("cbor")),
        }))
        .send()
        .await
        .expect("send")
        .status()
        .as_u16();
    assert_eq!(status, 409);
}

/// Per-IP rate limit on the unauthenticated request endpoint (R-1209).
#[tokio::test]
async fn recovery_request_rate_limit_per_ip() {
    let config = RelayConfig {
        recovery_request_per_ip_hour: 3,
        recovery_request_per_account_hour: 100,
        ..RelayConfig::default()
    };
    let (relay, _state) = Relay::start_with_state(config, None).await;
    let mut statuses = Vec::new();
    for _ in 0..4 {
        let account = random_id();
        let key = RequestKeyPair::generate().expect("key");
        let request = RecoveryRequest::create(account, &key, "dev", 1, &now()).expect("req");
        let status = relay
            .client()
            .post(relay.url("/v1/recovery/request"))
            .json(&json!({
                "account_id": hex_id(&account),
                "request": hex(&request.to_cbor().expect("cbor")),
            }))
            .send()
            .await
            .expect("send")
            .status()
            .as_u16();
        statuses.push(status);
    }
    assert_eq!(statuses, vec![202, 202, 202, 429]);
}

// ── R-1202: window, approvals release, cancel ───────────────────────────────

#[tokio::test]
async fn recovery_window_approvals_and_cancel() {
    let f = recovery_fixture().await;
    let request_hex = hex(&f.request.request_id);

    // Guardian 0 approves: 201, approvals = 1. Window must NOT be open yet.
    let status = guardian_approve_http(&f, 0).await;
    assert_eq!(status, 201);
    let out: Value = f
        .relay
        .client()
        .get(
            f.relay
                .url(&format!("/v1/recovery/request/{request_hex}/approvals")),
        )
        .send()
        .await
        .expect("get approvals")
        .json()
        .await
        .expect("json");
    let _ = out; // pre-approval release check below uses status code
    let status = f
        .relay
        .client()
        .get(
            f.relay
                .url(&format!("/v1/recovery/request/{request_hex}/approvals")),
        )
        .send()
        .await
        .expect("send")
        .status()
        .as_u16();
    assert_eq!(
        status, 403,
        "approvals must not be released before 2 guardians"
    );

    // Guardian 1 approves: approvals = 2, status flips to approved and the
    // cancellation window starts.
    let status = guardian_approve_http(&f, 1).await;
    assert_eq!(status, 201);
    let req_status: Value = f
        .relay
        .client()
        .get(f.relay.url(&format!("/v1/recovery/request/{request_hex}")))
        .send()
        .await
        .expect("send")
        .json()
        .await
        .expect("json");
    assert_eq!(req_status["status"].as_str().expect("status"), "approved");
    assert_eq!(req_status["approvals"].as_u64().expect("n"), 2);
    assert!(req_status["window_started_at"].is_string());

    // Still inside the 72h window: release refused (the honest relay is the
    // time lock; clients also refuse early — R-1202).
    let status = f
        .relay
        .client()
        .get(
            f.relay
                .url(&format!("/v1/recovery/request/{request_hex}/approvals")),
        )
        .send()
        .await
        .expect("send")
        .status()
        .as_u16();
    assert_eq!(status, 403);

    // Advance the clock past the window: approvals are released.
    let base = now().unix_seconds();
    f.state.set_clock_override(Some(
        Timestamp::from_unix_seconds(base + 73 * 3600).expect("ts"),
    ));
    let status = f
        .relay
        .client()
        .get(
            f.relay
                .url(&format!("/v1/recovery/request/{request_hex}/approvals")),
        )
        .send()
        .await
        .expect("send")
        .status()
        .as_u16();
    assert_eq!(status, 200);
    let out: Value = f
        .relay
        .client()
        .get(
            f.relay
                .url(&format!("/v1/recovery/request/{request_hex}/approvals")),
        )
        .send()
        .await
        .expect("send")
        .json()
        .await
        .expect("json");
    let approvals: Vec<Approval> = out["approvals"]
        .as_array()
        .expect("array")
        .iter()
        .map(|a| {
            Approval::from_cbor(&unhex(a.as_str().expect("hex")))
                .expect("parse")
                .0
        })
        .collect();
    assert_eq!(approvals.len(), 2);
    // Client-side: the released approvals really do finish the recovery.
    let ak = finish_recovery(
        &f.request,
        &f.request_key,
        &f.setup.policy,
        &f.setup.k_rec_envelope,
        &approvals,
        &f.guardian_entries,
    )
    .expect("finish");
    assert_eq!(&*ak, &[0x5A; 32]);

    // Owner sees the pending request (R-0111 notification path)...
    let status = f
        .relay
        .client()
        .get(f.relay.url("/v1/recovery/pending"))
        .bearer_auth(&f.owner_token)
        .send()
        .await
        .expect("send")
        .status()
        .as_u16();
    assert_eq!(status, 200);

    // ...and can cancel it: the relay must honour the signed cancellation.
    let cancel = Cancellation::create(
        f.owner.identity_signing(),
        f.owner.account_id,
        f.request.request_id,
        &now(),
    )
    .expect("cancel");
    let status = f
        .relay
        .client()
        .post(
            f.relay
                .url(&format!("/v1/recovery/request/{request_hex}/cancel")),
        )
        .bearer_auth(&f.owner_token)
        .json(&json!({ "cancellation": hex(&cancel.to_cbor().expect("cbor")) }))
        .send()
        .await
        .expect("send")
        .status()
        .as_u16();
    assert_eq!(status, 200);
    // Approvals are gone for good (410), status is cancelled, pending is 404.
    let status = f
        .relay
        .client()
        .get(
            f.relay
                .url(&format!("/v1/recovery/request/{request_hex}/approvals")),
        )
        .send()
        .await
        .expect("send")
        .status()
        .as_u16();
    assert_eq!(status, 410);
    let req_status: Value = f
        .relay
        .client()
        .get(f.relay.url(&format!("/v1/recovery/request/{request_hex}")))
        .send()
        .await
        .expect("send")
        .json()
        .await
        .expect("json");
    assert_eq!(req_status["status"].as_str().expect("status"), "cancelled");
    let status = f
        .relay
        .client()
        .get(f.relay.url("/v1/recovery/pending"))
        .bearer_auth(&f.owner_token)
        .send()
        .await
        .expect("send")
        .status()
        .as_u16();
    assert_eq!(status, 404);
    // A cancelled request fails the re-registration gate (R-1210).
    assert!(!f
        .state
        .store()
        .recovery_request_gate(&f.owner.account_id, &f.request.request_id)
        .await
        .expect("gate"));
}

// ── R-1206: emergency time-lock ──────────────────────────────────────────────

/// An honest relay releases an emergency grant only after the waiting period,
/// and never after the owner rejected.
#[tokio::test]
async fn honest_relay_refuses_early_release() {
    let (relay, state) = Relay::start_with_state(RelayConfig::default(), None).await;
    let owner = TestAccount::new();
    owner.register(&relay).await;
    let owner_token = owner.login(&relay).await;
    let contact = TestAccount::new();
    contact.register(&relay).await;
    let contact_token = contact.login(&relay).await;

    let vault_id = random_id();
    // The emergency_vault_access FK references vaults, so claim the vault.
    assert!(relay
        .store()
        .claim_vault(&owner.account_id, &vault_id)
        .await
        .expect("claim vault"));
    let vk: [u8; 32] = [0x62; 32];
    let contact_entry = KtEntry {
        account_id: contact.account_id,
        ed25519: contact.identity_signing().public_bytes(),
        x25519: [0x11; 32],
        mlkem768: vec![0x22; studge_core::kt::MLKEM768_PUBLIC_BYTES],
        xwing: XwingRecipient::from_seed([0x71; 32])
            .public_bytes()
            .expect("xwing"),
        epoch: 1,
    };
    let grant = EmergencyGrant::create(
        owner.identity_signing(),
        owner.account_id,
        &contact_entry,
        vault_id,
        1,
        &vk,
        24 * 3600, // minimum waiting period: 1 day
        &now(),
    )
    .expect("grant");
    let grant_id_hex = hex(&grant.grant_id);
    let status = relay
        .client()
        .post(relay.url("/v1/emergency/grants"))
        .bearer_auth(&owner_token)
        .json(&json!({ "grant": hex(&grant.to_cbor().expect("cbor")) }))
        .send()
        .await
        .expect("post grant")
        .status()
        .as_u16();
    assert_eq!(status, 201);

    // The contact opens a request.
    let resp: Value = relay
        .client()
        .post(relay.url("/v1/emergency/requests"))
        .bearer_auth(&contact_token)
        .json(&json!({ "grant_id": grant_id_hex }))
        .send()
        .await
        .expect("post request")
        .json()
        .await
        .expect("json");
    let request_id = resp["request_id"].as_str().expect("request id").to_string();
    assert_eq!(resp["status"].as_str().expect("status"), "open");

    // Early poll: NOT released (grant is null).
    let out: Value = relay
        .client()
        .get(relay.url(&format!("/v1/emergency/requests/{request_id}")))
        .bearer_auth(&contact_token)
        .send()
        .await
        .expect("get request")
        .json()
        .await
        .expect("json");
    assert_eq!(out["status"].as_str().expect("status"), "open");
    assert!(
        out["grant"].is_null(),
        "relay must not release early (R-1206)"
    );

    // After the waiting period the relay releases the grant; the contact
    // opens the sealed vault key with its own X-Wing recipient.
    let base = now().unix_seconds();
    state.set_clock_override(Some(
        Timestamp::from_unix_seconds(base + 2 * 24 * 3600).expect("ts"),
    ));
    let resp = relay
        .client()
        .get(relay.url(&format!("/v1/emergency/requests/{request_id}")))
        .bearer_auth(&contact_token)
        .send()
        .await
        .expect("get request");
    let st = resp.status().as_u16();
    let body = resp.text().await.expect("body");
    assert_eq!(st, 200, "released GET failed: {body}");
    let out: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(out["status"].as_str().expect("status"), "released");
    let grant_bytes = unhex(out["grant"].as_str().expect("grant"));
    let released = EmergencyGrant::from_cbor(&grant_bytes).expect("parse");
    let opened = released
        .open(&XwingRecipient::from_seed([0x71; 32]))
        .expect("open");
    assert_eq!(&*opened, &vk);

    // Rejected request: never released, even past the waiting period.
    let grant2 = EmergencyGrant::create(
        owner.identity_signing(),
        owner.account_id,
        &contact_entry,
        vault_id,
        1,
        &vk,
        24 * 3600,
        &now(),
    )
    .expect("grant2");
    let status = relay
        .client()
        .post(relay.url("/v1/emergency/grants"))
        .bearer_auth(&owner_token)
        .json(&json!({ "grant": hex(&grant2.to_cbor().expect("cbor")) }))
        .send()
        .await
        .expect("post grant2")
        .status()
        .as_u16();
    assert_eq!(status, 201);
    let resp: Value = relay
        .client()
        .post(relay.url("/v1/emergency/requests"))
        .bearer_auth(&contact_token)
        .json(&json!({ "grant_id": hex(&grant2.grant_id) }))
        .send()
        .await
        .expect("post request2")
        .json()
        .await
        .expect("json");
    let request2_id = resp["request_id"].as_str().expect("id2").to_string();
    let status = relay
        .client()
        .post(relay.url(&format!("/v1/emergency/requests/{request2_id}/reject")))
        .bearer_auth(&owner_token)
        .send()
        .await
        .expect("reject")
        .status()
        .as_u16();
    assert_eq!(status, 200);
    state.set_clock_override(Some(
        Timestamp::from_unix_seconds(base + 30 * 24 * 3600).expect("ts"),
    ));
    let out: Value = relay
        .client()
        .get(relay.url(&format!("/v1/emergency/requests/{request2_id}")))
        .bearer_auth(&contact_token)
        .send()
        .await
        .expect("get request2")
        .json()
        .await
        .expect("json");
    assert_eq!(out["status"].as_str().expect("status"), "rejected");
    assert!(out["grant"].is_null());

    // Revoking a grant deletes it.
    let status = relay
        .client()
        .delete(relay.url(&format!("/v1/emergency/grants/{}", hex(&grant2.grant_id))))
        .bearer_auth(&owner_token)
        .send()
        .await
        .expect("delete")
        .status()
        .as_u16();
    assert_eq!(status, 200);
}

// ── R-1210: re-registration gate ──────────────────────────────────────────────

/// Re-registering an existing account without a completed recovery is refused;
/// with a valid completion for an approved (uncancelled) request it succeeds
/// and old sessions are revoked.
#[tokio::test]
async fn re_registration_without_recovery_is_refused() {
    let f = recovery_fixture().await;
    let relay = &f.relay;
    let alice = &f.owner;

    // No proof at all: 409.
    let status = alice.register_raw(relay).await;
    assert_eq!(status, 409);
    // Garbage proof: 400.
    let status = alice.register_raw_with_proof(relay, "aabbcc").await;
    assert_eq!(status, 400);
    // Well-formed but unbacked proof (no such request): 403.
    let fake = RecoveryCompletion::create(
        alice.identity_signing(),
        alice.account_id,
        random_id(),
        &now(),
    )
    .expect("completion");
    let status = alice
        .register_raw_with_proof(relay, &hex(&fake.to_cbor().expect("cbor")))
        .await;
    assert_eq!(status, 403);

    // Drive the request to "approved" (two guardians).
    assert_eq!(guardian_approve_http(&f, 0).await, 201);
    assert_eq!(guardian_approve_http(&f, 1).await, 201);
    // The gate accepts approved requests: a completion for THIS request
    // passes the gate and the re-registration succeeds (200), revoking the
    // old session.
    let old_token = alice.login(relay).await;
    let completion = RecoveryCompletion::create(
        alice.identity_signing(),
        alice.account_id,
        f.request.request_id,
        &now(),
    )
    .expect("completion");
    let status = alice
        .register_raw_with_proof(relay, &hex(&completion.to_cbor().expect("cbor")))
        .await;
    assert_eq!(status, 200);
    // Old session is dead.
    let status = relay
        .client()
        .get(relay.url("/v1/recovery/pending"))
        .bearer_auth(&old_token)
        .send()
        .await
        .expect("send")
        .status()
        .as_u16();
    assert_eq!(status, 401);
    // Fresh login works.
    let _new_token = alice.login(relay).await;
    // The request is now "completed": a second re-registration with the same
    // proof still passes the gate only while status is completed — and the
    // credentials were replaced, which the fresh login above proves.
}

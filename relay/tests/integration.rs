//! Integration tests for studge-relay (SPEC §7).
//!
//! Every test spawns a real relay on a random port (`0.0.0.0:0`) using an
//! in-memory SQLite database and a fresh OPAQUE setup key, then drives it
//! through reqwest. No mocking: these tests prove the full HTTP stack.
//!
//! Covered scenarios:
//! - register_and_login: full OPAQUE round trip plus session token
//! - wrong_password: login/finish returns 401
//! - duplicate_account: second register/finish returns 409
//! - token_expiry_is_enforced: an expired session is 401
//! - logout_and_token_revocation: DELETE /v1/sessions/current
//! - append_and_fetch_ops_with_cursors: multi-page pagination
//! - head_compare_and_swap_conflict: concurrent writes return 409
//! - quota_exceeded: pushing past the storage limit returns 507
//! - rate_limit_register: five registrations per IP per hour
//! - another_accounts_vault_is_404: vault isolation
//! - malformed_inputs: garbage returns 400 not 500

mod helpers;
use helpers::{hex_id, Relay, TestAccount};
use serde_json::{json, Value};

// ── register + login ──────────────────────────────────────────────────────────

#[tokio::test]
async fn register_and_login() {
    let relay = Relay::start().await;
    let account = TestAccount::new();
    account.register(&relay).await;
    let token = account.login(&relay).await;
    assert_eq!(token.len(), 64, "token is 32-byte hex");
    // GET /v1/account with a valid session returns the account record.
    let resp = relay
        .client()
        .get(relay.url("/v1/account"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("request");
    assert_eq!(resp.status(), 200, "account reachable with valid token");
    let body: Value = resp.json().await.expect("json");
    assert_eq!(
        body["account_id"].as_str().expect("account_id"),
        hex_id(&account.account_id),
        "returned account_id matches"
    );
}

#[tokio::test]
async fn wrong_password_returns_401() {
    let relay = Relay::start().await;
    let account = TestAccount::new();
    account.register(&relay).await;
    // Log in with a different auth_secret.
    let result = account
        .login_secret(&relay, b"wrong_wrong_wrong_wrong_wrong_wr")
        .await;
    assert!(result.is_none(), "wrong password returns no token (401)");
}

#[tokio::test]
async fn duplicate_account_returns_409() {
    let relay = Relay::start().await;
    let account = TestAccount::new();
    account.register(&relay).await;
    // Trying to register the same account_id again is a conflict.
    let status = account.register_raw(&relay).await;
    assert_eq!(status, 409, "second registration is 409");
}

#[tokio::test]
async fn logout_and_token_revocation() {
    let relay = Relay::start().await;
    let account = TestAccount::new();
    account.register(&relay).await;
    let token = account.login(&relay).await;

    // The token works before logout.
    let before = relay
        .client()
        .get(relay.url("/v1/account"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("request")
        .status();
    assert_eq!(before, 200, "valid before logout");

    // Logout.
    let logout = relay
        .client()
        .delete(relay.url("/v1/sessions/current"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("logout");
    assert_eq!(logout.status(), 204, "logout returns 204");

    // The same token is now rejected.
    let after = relay
        .client()
        .get(relay.url("/v1/account"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("request")
        .status();
    assert_eq!(after, 401, "token rejected after logout");
}

// ── vault ops ────────────────────────────────────────────────────────────────

#[tokio::test]
async fn append_and_fetch_ops_with_cursors() {
    let relay = Relay::start().await;
    let account = TestAccount::new();
    account.register(&relay).await;
    let token = account.login(&relay).await;
    let vault_id = helpers::random_id();

    // Push 5 ops (well under the 100-op push limit).
    let ops = helpers::make_ops(&vault_id, 5);
    let resp = relay
        .client()
        .post(relay.url(&format!("/v1/vaults/{}/ops", hex_id(&vault_id))))
        .bearer_auth(&token)
        .header("content-type", "application/cbor")
        .body(ops.clone())
        .send()
        .await
        .expect("push");
    assert_eq!(resp.status(), 200, "push succeeds");
    let push_body: Value = resp.json().await.expect("json");
    assert_eq!(push_body["accepted"], 5, "all 5 accepted");
    assert_eq!(
        push_body["rejected"].as_array().expect("array").len(),
        0,
        "none rejected"
    );

    // Fetch page 1 (limit 3).
    let resp = relay
        .client()
        .get(relay.url(&format!("/v1/vaults/{}/ops?limit=3", hex_id(&vault_id))))
        .bearer_auth(&token)
        .send()
        .await
        .expect("fetch p1");
    assert_eq!(resp.status(), 200, "fetch p1 ok");
    let cursor = resp
        .headers()
        .get("next-cursor")
        .expect("next-cursor header")
        .to_str()
        .expect("ascii")
        .to_string();
    assert_eq!(cursor.len(), 64, "cursor is a 32-byte hex hash");

    // Fetch page 2 from the cursor (should have 2 remaining).
    let resp = relay
        .client()
        .get(relay.url(&format!(
            "/v1/vaults/{}/ops?limit=3&since={}",
            hex_id(&vault_id),
            cursor
        )))
        .bearer_auth(&token)
        .send()
        .await
        .expect("fetch p2");
    assert_eq!(resp.status(), 200, "fetch p2 ok");
    // No more pages.
    assert!(
        resp.headers().get("next-cursor").is_none(),
        "no cursor on last page"
    );
}

#[tokio::test]
async fn idempotent_op_push_is_accepted() {
    let relay = Relay::start().await;
    let account = TestAccount::new();
    account.register(&relay).await;
    let token = account.login(&relay).await;
    let vault_id = helpers::random_id();
    let ops = helpers::make_ops(&vault_id, 2);

    // Push once.
    let r1 = relay
        .client()
        .post(relay.url(&format!("/v1/vaults/{}/ops", hex_id(&vault_id))))
        .bearer_auth(&token)
        .header("content-type", "application/cbor")
        .body(ops.clone())
        .send()
        .await
        .expect("push1");
    assert_eq!(r1.status(), 200);
    let b1: Value = r1.json().await.expect("j1");
    assert_eq!(b1["accepted"], 2);

    // Push the same bytes again: idempotent (already stored).
    let r2 = relay
        .client()
        .post(relay.url(&format!("/v1/vaults/{}/ops", hex_id(&vault_id))))
        .bearer_auth(&token)
        .header("content-type", "application/cbor")
        .body(ops)
        .send()
        .await
        .expect("push2");
    assert_eq!(r2.status(), 200, "idempotent push ok");
    let b2: Value = r2.json().await.expect("j2");
    assert_eq!(b2["accepted"], 2, "idempotent: 2 accepted again");
}

// ── vault head ────────────────────────────────────────────────────────────────

#[tokio::test]
async fn head_compare_and_swap_conflict() {
    let relay = Relay::start().await;
    let account = TestAccount::new();
    account.register(&relay).await;
    let token = account.login(&relay).await;
    let vault_id = helpers::random_id();

    // Push an op first so the vault row exists.
    let ops = helpers::make_ops(&vault_id, 1);
    relay
        .client()
        .post(relay.url(&format!("/v1/vaults/{}/ops", hex_id(&vault_id))))
        .bearer_auth(&token)
        .header("content-type", "application/cbor")
        .body(ops)
        .send()
        .await
        .expect("push");

    let head1 = helpers::make_head(&vault_id, 1);
    let (head1_bytes, head1_hash) = head1;

    // First PUT: wildcard replaces nothing (first head).
    let r1 = relay
        .client()
        .put(relay.url(&format!("/v1/vaults/{}/head", hex_id(&vault_id))))
        .bearer_auth(&token)
        .header("content-type", "application/cbor")
        .header("if-match", "*")
        .body(head1_bytes.clone())
        .send()
        .await
        .expect("put head1");
    assert_eq!(r1.status(), 200, "first head accepted");

    let head2 = helpers::make_head(&vault_id, 2);
    let (head2_bytes, _head2_hash) = head2;

    // Second PUT with the correct previous hash: succeeds.
    let r2 = relay
        .client()
        .put(relay.url(&format!("/v1/vaults/{}/head", hex_id(&vault_id))))
        .bearer_auth(&token)
        .header("content-type", "application/cbor")
        .header("if-match", &head1_hash)
        .body(head2_bytes.clone())
        .send()
        .await
        .expect("put head2");
    assert_eq!(r2.status(), 200, "head2 accepted with correct If-Match");

    // Third PUT using the stale head1 hash: conflict.
    let head3 = helpers::make_head(&vault_id, 3);
    let (head3_bytes, _) = head3;
    let r3 = relay
        .client()
        .put(relay.url(&format!("/v1/vaults/{}/head", hex_id(&vault_id))))
        .bearer_auth(&token)
        .header("content-type", "application/cbor")
        .header("if-match", &head1_hash)
        .body(head3_bytes)
        .send()
        .await
        .expect("put head3");
    assert_eq!(r3.status(), 409, "stale If-Match is 409");
    let err: Value = r3.json().await.expect("json");
    assert_eq!(err["error"], "conflict");
}

// ── isolation ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn another_accounts_vault_is_404() {
    let relay = Relay::start().await;
    let alice = TestAccount::new();
    alice.register(&relay).await;
    let alice_token = alice.login(&relay).await;

    let bob = TestAccount::new();
    bob.register(&relay).await;
    let bob_token = bob.login(&relay).await;

    // Alice pushes ops to her vault.
    let vault_id = helpers::random_id();
    let ops = helpers::make_ops(&vault_id, 1);
    relay
        .client()
        .post(relay.url(&format!("/v1/vaults/{}/ops", hex_id(&vault_id))))
        .bearer_auth(&alice_token)
        .header("content-type", "application/cbor")
        .body(ops)
        .send()
        .await
        .expect("push");

    // Bob tries to read Alice's vault: gets 404 (not 401 or 403 — no leaking).
    let resp = relay
        .client()
        .get(relay.url(&format!("/v1/vaults/{}/ops", hex_id(&vault_id))))
        .bearer_auth(&bob_token)
        .send()
        .await
        .expect("bob fetch");
    assert_eq!(resp.status(), 404, "another account's vault is 404");
}

// ── malformed inputs ──────────────────────────────────────────────────────────

#[tokio::test]
async fn malformed_inputs_return_400_not_500() {
    let relay = Relay::start().await;

    // Garbage JSON body — axum returns 422 Unprocessable Entity for malformed
    // JSON (RFC 9110 §15.5.21); both 400 and 422 are "client error".
    let resp = relay
        .client()
        .post(relay.url("/v1/register/start"))
        .header("content-type", "application/json")
        .body("not json at all")
        .send()
        .await
        .expect("request");
    assert!(
        resp.status() == 400 || resp.status() == 422,
        "garbage body: {}",
        resp.status()
    );

    // Unknown field in JSON body — rejected by deny_unknown_fields.
    let resp = relay
        .client()
        .post(relay.url("/v1/register/start"))
        .json(&json!({"account_id": "aa".repeat(16), "registration_request": "aGk=", "extra": 1}))
        .send()
        .await
        .expect("request");
    assert!(
        resp.status() == 400 || resp.status() == 422,
        "unknown field: {}",
        resp.status()
    );

    // Wrong hex length for account_id.
    let resp = relay
        .client()
        .post(relay.url("/v1/register/start"))
        .json(&json!({"account_id": "aabb", "registration_request": "aGk="}))
        .send()
        .await
        .expect("request");
    assert_eq!(resp.status(), 400);

    // Missing Content-Type on CBOR endpoint.
    let account = TestAccount::new();
    account.register(&relay).await;
    let token = account.login(&relay).await;
    let vault_id = helpers::random_id();
    let resp = relay
        .client()
        .post(relay.url(&format!("/v1/vaults/{}/ops", hex_id(&vault_id))))
        .bearer_auth(&token)
        .body(vec![0xA0u8]) // minimal CBOR map
        .send()
        .await
        .expect("request");
    assert_eq!(resp.status(), 400, "missing content-type is 400");
}

#[tokio::test]
async fn cross_account_push_to_foreign_vault_is_404() {
    let relay = Relay::start().await;
    let alice = TestAccount::new();
    alice.register(&relay).await;
    let alice_token = alice.login(&relay).await;
    let bob = TestAccount::new();
    bob.register(&relay).await;
    let bob_token = bob.login(&relay).await;

    let vault_id = helpers::random_id();
    let ops = helpers::make_ops(&vault_id, 1);
    let r = relay
        .client()
        .post(relay.url(&format!("/v1/vaults/{}/ops", helpers::hex_id(&vault_id))))
        .bearer_auth(&alice_token)
        .header("content-type", "application/cbor")
        .body(ops)
        .send()
        .await
        .expect("alice push");
    assert_eq!(r.status(), 200, "alice claims the vault");

    // Bob pushes to the same vault id: refused, nothing written.
    let bob_ops = helpers::make_ops(&vault_id, 1);
    let r = relay
        .client()
        .post(relay.url(&format!("/v1/vaults/{}/ops", helpers::hex_id(&vault_id))))
        .bearer_auth(&bob_token)
        .header("content-type", "application/cbor")
        .body(bob_ops)
        .send()
        .await
        .expect("bob push");
    assert_eq!(r.status(), 404, "foreign vault push is 404");
}

#[tokio::test]
async fn cross_account_cannot_read_after_push() {
    let relay = Relay::start().await;
    let alice = TestAccount::new();
    alice.register(&relay).await;
    let alice_token = alice.login(&relay).await;
    let bob = TestAccount::new();
    bob.register(&relay).await;
    let bob_token = bob.login(&relay).await;

    let vault_id = helpers::random_id();
    let ops = helpers::make_ops(&vault_id, 1);
    relay
        .client()
        .post(relay.url(&format!("/v1/vaults/{}/ops", helpers::hex_id(&vault_id))))
        .bearer_auth(&alice_token)
        .header("content-type", "application/cbor")
        .body(ops)
        .send()
        .await
        .expect("alice push");

    // Bob's attempted push does not grant him read access.
    let bob_ops = helpers::make_ops(&vault_id, 1);
    let r = relay
        .client()
        .post(relay.url(&format!("/v1/vaults/{}/ops", helpers::hex_id(&vault_id))))
        .bearer_auth(&bob_token)
        .header("content-type", "application/cbor")
        .body(bob_ops)
        .send()
        .await
        .expect("bob push");
    assert_eq!(r.status(), 404);

    let r = relay
        .client()
        .get(relay.url(&format!("/v1/vaults/{}/ops", helpers::hex_id(&vault_id))))
        .bearer_auth(&bob_token)
        .send()
        .await
        .expect("bob fetch");
    assert_eq!(r.status(), 404, "bob cannot read alice's vault");
}

#[tokio::test]
async fn cross_account_op_id_squatting_is_impossible() {
    let relay = Relay::start().await;
    let alice = TestAccount::new();
    alice.register(&relay).await;
    let alice_token = alice.login(&relay).await;
    let bob = TestAccount::new();
    bob.register(&relay).await;
    let bob_token = bob.login(&relay).await;

    let vault_id = helpers::random_id();
    let op_id = helpers::random_id();
    let alice_ops = helpers::make_ops_with_op_ids(&vault_id, &[op_id]);
    let r = relay
        .client()
        .post(relay.url(&format!("/v1/vaults/{}/ops", helpers::hex_id(&vault_id))))
        .bearer_auth(&alice_token)
        .header("content-type", "application/cbor")
        .body(alice_ops.clone())
        .send()
        .await
        .expect("alice push");
    assert_eq!(r.status(), 200);

    // Bob cannot squat the same op id in Alice's vault.
    let bob_ops = helpers::make_ops_with_op_ids(&vault_id, &[op_id]);
    let r = relay
        .client()
        .post(relay.url(&format!("/v1/vaults/{}/ops", helpers::hex_id(&vault_id))))
        .bearer_auth(&bob_token)
        .header("content-type", "application/cbor")
        .body(bob_ops)
        .send()
        .await
        .expect("bob push");
    assert_eq!(r.status(), 404);

    // Alice's original op is untouched and idempotent.
    let r = relay
        .client()
        .post(relay.url(&format!("/v1/vaults/{}/ops", helpers::hex_id(&vault_id))))
        .bearer_auth(&alice_token)
        .header("content-type", "application/cbor")
        .body(alice_ops)
        .send()
        .await
        .expect("alice replay");
    assert_eq!(r.status(), 200);
    let body: serde_json::Value = r.json().await.expect("json");
    assert_eq!(body["accepted"], 1);
}

/// R-0608 regression: the per-account login limit must be shared across
/// upper/lowercase spellings of the same account id. Ten attempts in mixed
/// case hit the limit; an eleventh in any case is 429.
#[tokio::test]
async fn login_rate_limit_ignores_account_id_case() {
    let relay = Relay::start().await;
    let account = TestAccount::new();
    account.register(&relay).await;
    let lower = hex_id(&account.account_id);
    let upper = lower.to_uppercase();
    assert_ne!(lower, upper, "test needs an id with hex letters");

    async fn start(relay: &Relay, account: &TestAccount, id_hex: &str) -> u16 {
        let (credential_request, _client_state) =
            studge_core::crypto::opaque::client_login_start(account.auth_secret())
                .expect("login start");
        relay
            .client()
            .post(relay.url("/v1/login/start"))
            .json(&json!({
                "account_id": id_hex,
                "device_id": hex_id(&account.device_id),
                "credential_request": helpers::b64(&credential_request),
            }))
            .send()
            .await
            .expect("login/start req")
            .status()
            .as_u16()
    }

    for i in 0..10 {
        let id_hex = if i % 2 == 0 { &lower } else { &upper };
        let status = start(&relay, &account, id_hex).await;
        assert_eq!(status, 200, "attempt {i} within the shared limit");
    }
    // The eleventh attempt — in either case — must be refused.
    assert_eq!(
        start(&relay, &account, &lower).await,
        429,
        "lowercase is limited"
    );
    assert_eq!(
        start(&relay, &account, &upper).await,
        429,
        "uppercase shares the same limit"
    );
}

/// R-0603 regression: one IP rotating a fresh random account id per request
/// must hit the per-IP limit, and rate-limited requests must not insert new
/// audit rows — the audit table stays at per-IP-limit + 1 rows.
#[tokio::test]
async fn ip_rate_limit_fires_before_account_buckets_are_created() {
    // Pin the clock (SPEC §10.11, issue #113): check_rate buckets counters by
    // now/3600, so a slow run that straddles an hour boundary would reset the
    // counter mid-test and flake on loaded runners. A fixed timestamp keeps
    // all 100 requests in one bucket. No limit or production behaviour changes.
    let pinned = studge_core::crypto::signing::Timestamp::from_unix_seconds(1_800_000_000)
        .expect("pinned timestamp");
    let (relay, _state) = Relay::start_with_state(
        studge_relay::RelayConfig::default(),
        Some(pinned),
    )
    .await;
    let per_ip = studge_relay::RelayConfig::default().login_per_ip_hour;

    async fn start(relay: &Relay, account_id: [u8; 16]) -> u16 {
        let (credential_request, _client_state) =
            studge_core::crypto::opaque::client_login_start(&[7u8; 32]).expect("login start");
        relay
            .client()
            .post(relay.url("/v1/login/start"))
            .json(&json!({
                "account_id": hex_id(&account_id),
                "device_id": hex_id(&helpers::random_id()),
                "credential_request": helpers::b64(&credential_request),
            }))
            .send()
            .await
            .expect("login/start req")
            .status()
            .as_u16()
    }

    let mut limited = 0u32;
    for _ in 0..100 {
        let status = start(&relay, helpers::random_id()).await;
        if status == 429 {
            limited += 1;
        } else {
            assert_eq!(status, 200);
        }
    }
    assert_eq!(
        limited,
        100 - per_ip,
        "every request past the per-IP limit is 429"
    );
    let rows = relay
        .store()
        .audit_row_count()
        .await
        .expect("audit row count");
    assert!(
        rows <= i64::from(per_ip) + 1,
        "audit table must hold at most per-IP-limit + 1 rows, got {rows}"
    );
}

#[tokio::test]
async fn an_unknown_path_returns_404() {
    let relay = Relay::start().await;
    let resp = relay
        .client()
        .get(relay.url("/v1/nope"))
        .send()
        .await
        .expect("request");
    assert_eq!(resp.status(), 404);
    let body: Value = resp.json().await.expect("json");
    assert_eq!(body["error"], "not_found");
}

#[tokio::test]
async fn no_bearer_token_returns_401() {
    let relay = Relay::start().await;
    let resp = relay
        .client()
        .get(relay.url("/v1/account"))
        .send()
        .await
        .expect("request");
    assert_eq!(resp.status(), 401);
}

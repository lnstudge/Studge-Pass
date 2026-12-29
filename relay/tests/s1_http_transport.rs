//! S1 integration tests (2026-12-24): `HttpRelayTransport` against a real
//! in-process relay, plus the transport's protocol guards.
//!
//! Covers the founder's S1 acceptance list: 250+ ops through the batched
//! push and cursor-paginated pull, ops older than 24 hours, an interrupted
//! push that resumes without duplicates, simultaneous edits reaching both
//! devices with identical final history, and malformed / oversized /
//! redirecting / cursor-looping responses. HTTPS enforcement and the
//! explicit loopback-development option are tested at the constructor.

mod helpers;

use helpers::{Relay, TestAccount};
use studge_core::crypto::keys::VaultKey;
use studge_core::crypto::random;
use studge_core::crypto::signing::{DeviceCertificate, SigningKeyPair, Timestamp};
use studge_core::oplog::devices::DeviceRegistry;
use studge_core::oplog::head::VaultHead;
use studge_core::oplog::op::{Op, OpKind, StoredOp};
use studge_core::sync::engine::{SyncEngine, SyncResult, VaultSyncState};
use studge_core::sync::transport::{SyncError, Transport};
use studge_sync_transports::HttpRelayTransport;

const DEV_A_SEED: [u8; 32] = [0xA2; 32];
const DEV_B_SEED: [u8; 32] = [0xA3; 32];

fn now() -> Timestamp {
    Timestamp::now().expect("now")
}

/// reqwest's blocking client builds a temporary tokio runtime inside
/// `ClientBuilder::build()`, and dropping that runtime panics when the call
/// happens on an async-context thread — so every transport is constructed on
/// a blocking thread, never in the async test body.
async fn build_blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.expect("join")
}

/// The signing context for test ops: the vault key, the vault id and the
/// device identity that signs them.
struct Device<'a> {
    vk: &'a VaultKey,
    vault_id: [u8; 16],
    id: [u8; 16],
    key: &'a SigningKeyPair,
}

/// One chained, signed, sealed op — the same shape the engine's own fixtures
/// build, with a caller-chosen `created_at`.
fn make_op(
    dev: &Device,
    parents: Vec<[u8; 32]>,
    lamport: u64,
    created_at: &Timestamp,
    item_id: [u8; 16],
) -> StoredOp {
    let envelope = Op::seal_payload(
        dev.vk,
        &dev.vault_id,
        &item_id,
        OpKind::Create,
        b"s1 test payload",
    )
    .expect("seal");
    let op = Op::new(
        dev.vault_id,
        random::array().expect("op_id"),
        parents,
        lamport,
        dev.id,
        created_at.clone(),
        OpKind::Create,
        Some(item_id),
        envelope,
        studge_core::crypto::keys::vault_key_id(dev.vk, &dev.vault_id),
    )
    .expect("op");
    op.sign(dev.key).expect("sign")
}

/// A chain of `count` ops (genesis + each parented to the previous).
fn make_chain(dev: &Device, count: usize, created_at: &Timestamp) -> Vec<StoredOp> {
    let mut ops = Vec::with_capacity(count);
    let mut parent: Option<[u8; 32]> = None;
    for index in 0..count {
        let parents: Vec<[u8; 32]> = parent.into_iter().collect();
        let op = make_op(
            dev,
            parents,
            index as u64 + 1,
            created_at,
            random::array().expect("item_id"),
        );
        parent = Some(op.hash().expect("hash"));
        ops.push(op);
    }
    ops
}

fn op_hashes(ops: &[StoredOp]) -> Vec<[u8; 32]> {
    ops.iter().map(|op| op.hash().expect("hash")).collect()
}

/// Runs one engine sync cycle on a blocking thread (reqwest's blocking client
/// must not run inside the async runtime).
async fn run_sync(
    engine: SyncEngine,
    mut state: VaultSyncState,
    mut transport: HttpRelayTransport,
    signing_key: SigningKeyPair,
    device_id: [u8; 16],
    vault_id: [u8; 16],
) -> (VaultSyncState, Result<SyncResult, SyncError>) {
    tokio::task::spawn_blocking(move || {
        let now = now();
        let result = engine.sync(
            vault_id,
            &mut state,
            &mut transport,
            &signing_key,
            device_id,
            now,
        );
        (state, result)
    })
    .await
    .expect("join")
}

async fn push_ops(
    mut transport: HttpRelayTransport,
    vault_id: [u8; 16],
    ops: Vec<StoredOp>,
) -> Result<usize, SyncError> {
    tokio::task::spawn_blocking(move || transport.push(vault_id, &ops))
        .await
        .expect("join")
}

async fn pull_ops(
    mut transport: HttpRelayTransport,
    vault_id: [u8; 16],
) -> Result<studge_core::sync::transport::VaultOps, SyncError> {
    tokio::task::spawn_blocking(move || transport.pull(vault_id, None))
        .await
        .expect("join")
}

/// Account + two enrolled devices + a registry certifying both, mirroring the
/// engine's own fixture pattern with public APIs only.
struct Fixture {
    account: TestAccount,
    vault_id: [u8; 16],
    vk: VaultKey,
    dev_a_id: [u8; 16],
    dev_a_key: SigningKeyPair,
    dev_b_id: [u8; 16],
    dev_b_key: SigningKeyPair,
    registry: DeviceRegistry,
}

impl Fixture {
    async fn new(relay: &Relay) -> Self {
        let account = TestAccount::new();
        account.register(relay).await;
        let identity = account.identity_signing();
        let dev_a_id = account.device_id;
        let dev_a_key = SigningKeyPair::from_seed(DEV_A_SEED);
        let dev_b_id: [u8; 16] = random::array().expect("dev_b_id");
        let dev_b_key = SigningKeyPair::from_seed(DEV_B_SEED);

        // Device A's row was created by register; device B is enrolled
        // directly in the store (fixture setup — the enrolment flow itself is
        // S5 scope, not S1).
        let now = now();
        relay
            .store()
            .add_device(
                &account.account_id,
                &dev_b_id,
                &dev_b_key.public_bytes(),
                b"s1 fixture certificate",
                now.as_str(),
            )
            .await
            .expect("add device B");

        let mut registry = DeviceRegistry::new(account.account_id, identity.public_bytes());
        for (id, key) in [(dev_a_id, &dev_a_key), (dev_b_id, &dev_b_key)] {
            let cert = DeviceCertificate::create(
                identity,
                account.account_id,
                id,
                key.public_bytes(),
                now.clone(),
            )
            .expect("cert");
            registry.certify(&cert, &now).expect("certify");
        }

        Self {
            account,
            vault_id: random::array().expect("vault_id"),
            vk: VaultKey::from_bytes([0x5E; 32]),
            dev_a_id,
            dev_a_key,
            dev_b_id,
            dev_b_key,
            registry,
        }
    }

    async fn transport(&self, relay: &Relay, token: String) -> HttpRelayTransport {
        // The test relay is plain HTTP on 127.0.0.1, so the explicit
        // loopback-development constructor is the only way in — which also
        // exercises that option on every test.
        let url = relay.url("");
        build_blocking(move || {
            HttpRelayTransport::new_localhost_dev(url, token).expect("transport")
        })
        .await
    }
}

#[test]
fn https_is_required_and_loopback_dev_is_explicit() {
    // Strict constructor: plain HTTP refused everywhere, even loopback.
    assert!(HttpRelayTransport::new("http://example.com", "t").is_err());
    assert!(HttpRelayTransport::new("http://127.0.0.1:8080", "t").is_err());
    assert!(HttpRelayTransport::new("ftp://example.com", "t").is_err());
    assert!(HttpRelayTransport::new("https://relay.example.com", "t").is_ok());
    // Explicit dev constructor: loopback plain HTTP only.
    assert!(HttpRelayTransport::new_localhost_dev("http://example.com", "t").is_err());
    assert!(HttpRelayTransport::new_localhost_dev("http://192.168.1.5:8080", "t").is_err());
    assert!(HttpRelayTransport::new_localhost_dev("http://127.0.0.1:8080", "t").is_ok());
    assert!(HttpRelayTransport::new_localhost_dev("http://localhost:8080", "t").is_ok());
    assert!(HttpRelayTransport::new_localhost_dev("https://relay.example.com", "t").is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_engines_converge_250_ops_with_identical_history() {
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token_a = fix.account.login(&relay).await;
    let token_b = fix
        .account
        .login_as_device(&relay, &fix.dev_b_id)
        .await
        .expect("login B");

    // SyncEngine is not Clone; each sync run gets a fresh engine over the same registry.
    let mut state_a = VaultSyncState::new(fix.vault_id);
    let mut state_b = VaultSyncState::new(fix.vault_id);

    // Device A produces 250 chained ops and syncs once: the transport must
    // batch the push (100+100+50) and B's pull must follow next-cursor pages.
    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };
    let ops = make_chain(&dev_a, 250, &now());
    let hashes = op_hashes(&ops);
    for op in ops {
        state_a.enqueue(op);
    }
    let transport_a = fix.transport(&relay, token_a).await;
    let (new_state_a, result_a) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport_a,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
    )
    .await;
    state_a = new_state_a;
    let result_a = result_a.expect("sync A");
    assert_eq!(result_a.pushed, 250, "all 250 ops pushed in batches");

    // Device B pulls everything through the cursor-paginated pull.
    let transport_b = fix.transport(&relay, token_b.clone()).await;
    let (new_state_b, result_b) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_b,
        transport_b,
        SigningKeyPair::from_seed(DEV_B_SEED),
        fix.dev_b_id,
        fix.vault_id,
    )
    .await;
    state_b = new_state_b;
    let result_b = result_b.expect("sync B");
    assert_eq!(result_b.pulled, 250, "B pulled all 250 ops across pages");
    for hash in &hashes {
        assert!(state_b.dag().has(hash), "B is missing an op");
    }

    // Simultaneous edit: B enqueues one op of its own and syncs; A pulls it.
    let b_op = make_op(
        &Device {
            vk: &fix.vk,
            vault_id: fix.vault_id,
            id: fix.dev_b_id,
            key: &fix.dev_b_key,
        },
        state_b.dag().heads(),
        state_b.dag().lamport_max() + 1,
        &now(),
        random::array().expect("item_id"),
    );
    let b_hash = b_op.hash().expect("hash");
    state_b.enqueue(b_op);
    let transport_b2 = fix.transport(&relay, token_b).await;
    let (new_state_b, result_b2) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_b,
        transport_b2,
        SigningKeyPair::from_seed(DEV_B_SEED),
        fix.dev_b_id,
        fix.vault_id,
    )
    .await;
    state_b = new_state_b;
    result_b2.expect("sync B2");

    let transport_a2 = fix.transport(&relay, fix.account.login(&relay).await).await;
    let (new_state_a, result_a2) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport_a2,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
    )
    .await;
    state_a = new_state_a;
    let result_a2 = result_a2.expect("sync A2");
    assert!(result_a2.pulled >= 1, "A pulled B's edit");
    assert!(state_a.dag().has(&b_hash), "A has B's op");

    // Identical history on both devices: same op set reachable from heads.
    let heads_a = state_a.dag().heads();
    let heads_b = state_b.dag().heads();
    let set_a = state_a.dag().reachable_from(&heads_a).expect("reach A");
    let set_b = state_b.dag().reachable_from(&heads_b).expect("reach B");
    assert_eq!(set_a, set_b, "both devices ended with identical history");
    assert_eq!(set_a.len(), 251);
    assert_eq!(
        state_a.pinned_head().map(|h| h.hash().expect("hash")),
        state_b.pinned_head().map(|h| h.hash().expect("hash")),
        "both devices pinned the same head"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ops_older_than_24_hours_are_accepted() {
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token = fix.account.login(&relay).await;

    let old = Timestamp::from_unix_seconds(now().unix_seconds() - 48 * 3600).expect("old ts");
    let ops = make_chain(
        &Device {
            vk: &fix.vk,
            vault_id: fix.vault_id,
            id: fix.dev_a_id,
            key: &fix.dev_a_key,
        },
        3,
        &old,
    );
    let transport = fix.transport(&relay, token).await;
    let accepted = push_ops(transport, fix.vault_id, ops)
        .await
        .expect("push old ops");
    assert_eq!(accepted, 3, "ops older than 24 h are accepted (S1)");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_push_resumes_without_duplicates() {
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token = fix.account.login(&relay).await;

    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };
    let ops = make_chain(&dev_a, 250, &now());
    let hashes = op_hashes(&ops);

    // First attempt stalls after 150 ops (two batches: 100 + 50).
    let transport1 = fix.transport(&relay, token.clone()).await;
    let first = push_ops(transport1, fix.vault_id, ops[..150].to_vec())
        .await
        .expect("first push");
    assert_eq!(first, 150);

    // Reconnect and re-send everything from the queue, including the 150
    // already accepted: the relay dedupes by hash, so nothing duplicates.
    let transport2 = fix.transport(&relay, token.clone()).await;
    let second = push_ops(transport2, fix.vault_id, ops.clone())
        .await
        .expect("resume push");
    assert_eq!(second, 250, "re-send accepted idempotently");

    let transport3 = fix.transport(&relay, token).await;
    let pulled = pull_ops(transport3, fix.vault_id).await.expect("pull");
    let pulled_hashes = op_hashes(&pulled.ops);
    let unique: std::collections::HashSet<[u8; 32]> = pulled_hashes.iter().copied().collect();
    assert_eq!(pulled.ops.len(), 250, "exactly 250 ops stored");
    assert_eq!(unique.len(), 250, "no duplicates after resume");
    for hash in &hashes {
        assert!(unique.contains(hash), "missing op after resume");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn k1_version_2_ops_round_trip_through_the_relay_unchanged() {
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token = fix.account.login(&relay).await;

    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };
    let ops = make_chain(&dev_a, 3, &now());
    // Every newly written op is version 2 and names its vault key.
    for op in &ops {
        assert!(op.op().key_id().is_some(), "new ops must carry a key_id");
    }
    let sent: std::collections::HashMap<[u8; 32], Vec<u8>> = ops
        .iter()
        .map(|o| (o.hash().expect("hash"), o.to_cbor().expect("cbor")))
        .collect();

    let transport1 = fix.transport(&relay, token.clone()).await;
    let pushed = push_ops(transport1, fix.vault_id, ops).await.expect("push");
    assert_eq!(pushed, 3);

    // The relay must store and return version-2 ops byte-identical (K1).
    let transport2 = fix.transport(&relay, token).await;
    let pulled = pull_ops(transport2, fix.vault_id).await.expect("pull");
    assert_eq!(pulled.ops.len(), 3);
    for pulled_op in &pulled.ops {
        let hash = pulled_op.hash().expect("hash");
        let expected = sent.get(&hash).expect("pulled op must be one we sent");
        assert_eq!(
            &pulled_op.to_cbor().expect("cbor"),
            expected,
            "relay changed a version-2 op in transit"
        );
        assert!(pulled_op.op().key_id().is_some());
    }
}

// ── protocol guards against a fake server ────────────────────────────────────

/// Spawns a fake HTTP server on a random loopback port with the given handler.
async fn spawn_fake(
    handler: impl Fn(axum::extract::Request) -> axum::response::Response + Clone + Send + Sync + 'static,
) -> String {
    use axum::routing::any;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    // axum 0.8 handlers must return a future; wrap the sync closure.
    let app = axum::Router::new().route(
        "/v1/vaults/{vault_id}/ops",
        any(move |req: axum::extract::Request| {
            let handler = handler.clone();
            async move { handler(req) }
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .expect("serve");
    });
    format!("http://{addr}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_response_is_an_error() {
    let base = spawn_fake(|_req| {
        axum::response::Response::builder()
            .status(200)
            .header("content-type", "application/cbor")
            .body(axum::body::Body::from(vec![0xFFu8, 0xFF, 0x00, 0x13]))
            .expect("response")
    })
    .await;
    let transport = build_blocking(move || {
        HttpRelayTransport::new_localhost_dev(base, "t").expect("transport")
    })
    .await;
    let vault_id = random::array().expect("vault");
    let result = pull_ops(transport, vault_id).await;
    assert!(
        matches!(result, Err(SyncError::MalformedPayload)),
        "{result:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversized_response_is_refused() {
    let base = spawn_fake(|_req| {
        axum::response::Response::builder()
            .status(200)
            .header("content-type", "application/cbor")
            .body(axum::body::Body::from(vec![0u8; 8 * 1024 * 1024 + 1]))
            .expect("response")
    })
    .await;
    let transport = build_blocking(move || {
        HttpRelayTransport::new_localhost_dev(base, "t").expect("transport")
    })
    .await;
    let vault_id = random::array().expect("vault");
    let result = pull_ops(transport, vault_id).await;
    assert!(
        result.is_err(),
        "oversized body must be refused: {result:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redirects_are_refused() {
    let base = spawn_fake(|_req| {
        axum::response::Response::builder()
            .status(302)
            .header("location", "https://evil.example.com/steal")
            .body(axum::body::Body::empty())
            .expect("response")
    })
    .await;
    let transport = build_blocking(move || {
        HttpRelayTransport::new_localhost_dev(base, "t").expect("transport")
    })
    .await;
    let vault_id = random::array().expect("vault");
    let result = pull_ops(transport, vault_id).await;
    assert!(result.is_err(), "redirect must not be followed: {result:?}");
}

/// A fake relay page body: CBOR map {"ops": [<op bytes>…]} plus an optional
/// next-cursor header value.
fn fake_page(ops: &[StoredOp], next_cursor: Option<[u8; 32]>) -> axum::response::Response {
    use ciborium::value::Value;
    let items: Vec<Value> = ops
        .iter()
        .map(|op| Value::Bytes(op.to_cbor().expect("cbor")))
        .collect();
    let map = Value::Map(vec![(Value::Text("ops".into()), Value::Array(items))]);
    let mut body = Vec::new();
    ciborium::ser::into_writer(&map, &mut body).expect("cbor");
    let mut builder = axum::response::Response::builder()
        .status(200)
        .header("content-type", "application/cbor");
    if let Some(hash) = next_cursor {
        builder = builder.header("next-cursor", helpers::hex(&hash));
    }
    builder
        .body(axum::body::Body::from(body))
        .expect("response")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeating_cursor_is_an_error() {
    let vk = VaultKey::from_bytes([0x5E; 32]);
    let vault_id: [u8; 16] = random::array().expect("vault");
    let dev_id: [u8; 16] = random::array().expect("dev");
    let dev_key = SigningKeyPair::from_seed(DEV_A_SEED);
    let ops = make_chain(
        &Device {
            vk: &vk,
            vault_id,
            id: dev_id,
            key: &dev_key,
        },
        1,
        &now(),
    );
    let loop_hash: [u8; 32] = [0x77; 32];

    // Every page returns one op and the SAME next-cursor: the second page
    // repeats a cursor already seen, which must stop with an error.
    let ops_clone = ops.clone();
    let base = spawn_fake(move |_req| fake_page(&ops_clone, Some(loop_hash))).await;
    let transport = build_blocking(move || {
        HttpRelayTransport::new_localhost_dev(base, "t").expect("transport")
    })
    .await;
    let result = pull_ops(transport, vault_id).await;
    match result {
        Err(SyncError::Io(msg)) => assert!(msg.contains("cursor"), "unexpected: {msg}"),
        other => panic!("expected a cursor-loop error, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty_page_with_next_cursor_is_an_error() {
    let loop_hash: [u8; 32] = [0x88; 32];
    let base = spawn_fake(move |_req| fake_page(&[], Some(loop_hash))).await;
    let transport = build_blocking(move || {
        HttpRelayTransport::new_localhost_dev(base, "t").expect("transport")
    })
    .await;
    let vault_id = random::array().expect("vault");
    let result = pull_ops(transport, vault_id).await;
    match result {
        Err(SyncError::Io(msg)) => assert!(msg.contains("never ends"), "unexpected: {msg}"),
        other => panic!("expected a never-ending-cursor error, got {other:?}"),
    }
}

// ── Review fixes (2026-12-24, founder review of #136) ──────────────────────

/// A raw HTTP/1.1 server that answers every request with a chunked body of
/// `chunks` x `chunk` bytes and NO Content-Length, counting the bytes it
/// managed to write before the peer went away. Used to prove the client
/// refuses an oversized body while streaming instead of buffering it whole.
fn spawn_raw_chunked_server(
    chunks: usize,
    chunk: usize,
    sent: std::sync::Arc<std::sync::atomic::AtomicUsize>,
) -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        // Accept in a loop: a client that reconnects (retry, probe) must not
        // hang waiting for a second accept that never comes.
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { return };
            let mut buf = [0u8; 4096];
            let mut req = Vec::new();
            loop {
                match sock.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        req.extend_from_slice(&buf[..n]);
                        if req.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            if sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
                .is_err()
            {
                continue;
            }
            let data = vec![0xAB; chunk];
            for _ in 0..chunks {
                if sock.write_all(format!("{chunk:x}\r\n").as_bytes()).is_err()
                    || sock.write_all(&data).is_err()
                    || sock.write_all(b"\r\n").is_err()
                {
                    break;
                }
                sent.fetch_add(chunk, std::sync::atomic::Ordering::SeqCst);
            }
            let _ = sock.write_all(b"0\r\n\r\n");
        }
    });
    format!("http://{addr}")
}

#[test]
fn loopback_host_matching_is_exact() {
    // Suffix attacks must not pass: the host is matched as a parsed address,
    // never by string prefix. (Review fix: starts_with("127.") accepted
    // http://127.evil.com and refused the documented [::1].)
    assert!(HttpRelayTransport::new_localhost_dev("http://127.evil.com", "t").is_err());
    assert!(HttpRelayTransport::new_localhost_dev("http://127.0.0.1.evil.com", "t").is_err());
    assert!(
        HttpRelayTransport::new_localhost_dev("http://127.0.0.1.example.org:8080", "t").is_err()
    );
    // The documented IPv6 loopback must be accepted (host_str() brackets it).
    assert!(HttpRelayTransport::new_localhost_dev("http://[::1]:8080", "t").is_ok());
    // The whole 127.0.0.0/8 range is loopback, not just 127.0.0.1.
    assert!(HttpRelayTransport::new_localhost_dev("http://127.0.0.2:8080", "t").is_ok());
    // The strict constructor still refuses every plain-HTTP URL.
    assert!(HttpRelayTransport::new("http://[::1]:8080", "t").is_err());
    assert!(HttpRelayTransport::new("http://127.evil.com", "t").is_err());
    assert!(HttpRelayTransport::new("http://localhost:8080", "t").is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversized_chunked_response_is_refused_while_streaming() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    // 100 MiB chunked, no Content-Length. The client must refuse after
    // reading at most cap+1 bytes — not after buffering the whole body.
    let sent = Arc::new(AtomicUsize::new(0));
    let base = spawn_raw_chunked_server(100, 1024 * 1024, sent.clone());
    let transport = build_blocking(move || {
        HttpRelayTransport::new_localhost_dev(base, "t").expect("transport")
    })
    .await;
    let vault_id = random::array().expect("vault");
    let result = pull_ops(transport, vault_id).await;
    assert!(
        matches!(&result, Err(SyncError::Io(m)) if m.contains("size limit")),
        "expected a size-limit error, got {result:?}"
    );
    // The deterministic invariant: the client closed the connection before
    // the server finished sending the 100 MiB body. An unbounded client
    // would read the whole body (the server would finish, written == 100
    // MiB) and only then refuse. How many bytes the server manages to write
    // into TCP buffers after the client stops reading is timing-dependent,
    // so no tighter byte bound is asserted here.
    let written = sent.load(Ordering::SeqCst);
    assert!(
        written < 100 * 1024 * 1024,
        "server wrote all {written} bytes: the client read the whole body before refusing"
    );
}

// ── Review fixes 1.3 (2026-12-24): pull guards and per-pull limits ──────────
//
// Founder review of #136: a pull could run forever (a server repeating the
// same op with an ever-changing cursor kept the client looping), a
// next-cursor header that was not valid text was silently treated as "end of
// list", and nothing bounded the work per pull. The client now refuses a
// cursor that does not match the last op of its page, an op that appears
// twice, and a cursor header that is not valid text; and it stops a pull
// early at per-pull limits on pages, ops and bytes (VaultOps::more), keeping
// the progress so the next pull continues.

/// Extracts the `since=<hex>` cursor from a request query string.
fn since_param(req: &axum::extract::Request) -> Option<[u8; 32]> {
    let query = req.uri().query()?;
    for part in query.split('&') {
        if let Some(hex) = part.strip_prefix("since=") {
            return unhex32(hex);
        }
    }
    None
}

fn unhex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// One pull with an explicit cursor on a fresh transport (the blocking
/// client must be built and used on a blocking thread).
async fn pull_from(
    base: &str,
    vault_id: [u8; 16],
    cursor: Option<[u8; 32]>,
) -> Result<studge_core::sync::transport::VaultOps, SyncError> {
    let base = base.to_string();
    build_blocking(move || {
        let mut transport = HttpRelayTransport::new_localhost_dev(base, "t").expect("transport");
        transport.pull(vault_id, cursor)
    })
    .await
}

/// The CBOR body of a fake relay page: map {"ops": [<op bytes>…]}.
fn fake_page_body(ops: &[StoredOp]) -> Vec<u8> {
    use ciborium::value::Value;
    let items: Vec<Value> = ops
        .iter()
        .map(|op| Value::Bytes(op.to_cbor().expect("cbor")))
        .collect();
    let map = Value::Map(vec![(Value::Text("ops".into()), Value::Array(items))]);
    let mut body = Vec::new();
    ciborium::ser::into_writer(&map, &mut body).expect("cbor");
    body
}

/// One tiny signed op for the guard tests.
fn one_op() -> (StoredOp, [u8; 16]) {
    let vk = VaultKey::from_bytes([0x5E; 32]);
    let vault_id: [u8; 16] = random::array().expect("vault");
    let dev_id: [u8; 16] = random::array().expect("dev");
    let dev_key = SigningKeyPair::from_seed(DEV_A_SEED);
    let ops = make_chain(
        &Device {
            vk: &vk,
            vault_id,
            id: dev_id,
            key: &dev_key,
        },
        1,
        &now(),
    );
    (ops.into_iter().next().expect("op"), vault_id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ever_changing_cursor_is_an_error() {
    // The founder's attack: the server repeats the same op with an
    // ever-changing next-cursor, which kept the client looping (4,598 pages
    // in 5 seconds). The cursor must equal the last op of its page, so the
    // first page already fails. The server caps itself at 200 requests so a
    // client without the guard fails boundedly instead of hanging the test.
    let (op, vault_id) = one_op();
    let requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reqs = requests.clone();
    let base = spawn_fake(move |_req| {
        let n = reqs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if n >= 200 {
            return axum::response::Response::builder()
                .status(500)
                .body(axum::body::Body::empty())
                .expect("response");
        }
        fake_page(std::slice::from_ref(&op), Some([n as u8; 32]))
    })
    .await;
    let result = pull_from(&base, vault_id, None).await;
    match result {
        Err(SyncError::Io(msg)) => {
            assert!(msg.contains("does not match"), "unexpected: {msg}")
        }
        other => panic!("expected a cursor-mismatch error, got {other:?}"),
    }
    assert!(
        requests.load(std::sync::atomic::Ordering::SeqCst) <= 2,
        "the client must stop after the first bad page, not loop"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_op_within_a_page_is_an_error() {
    // One page carrying the same op twice: the cursor guards cannot see
    // this (the next-cursor matches the last op), only the duplicate-op
    // check can.
    let (op, vault_id) = one_op();
    let op_hash = op.hash().expect("hash");
    let requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reqs = requests.clone();
    let base = spawn_fake(move |_req| {
        let n = reqs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if n >= 200 {
            return axum::response::Response::builder()
                .status(500)
                .body(axum::body::Body::empty())
                .expect("response");
        }
        fake_page(&[op.clone(), op.clone()], Some(op_hash))
    })
    .await;
    let result = pull_from(&base, vault_id, None).await;
    match result {
        Err(SyncError::Io(msg)) => assert!(msg.contains("twice"), "unexpected: {msg}"),
        other => panic!("expected a duplicate-op error, got {other:?}"),
    }
    assert_eq!(
        requests.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the first page already carries the duplicate"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_op_across_pages_is_an_error() {
    // The server answers every cursor with the same op and a next-cursor
    // that matches it: page two repeats an op page one already delivered.
    let (op, vault_id) = one_op();
    let op_hash = op.hash().expect("hash");
    let requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reqs = requests.clone();
    let base = spawn_fake(move |_req| {
        let n = reqs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if n >= 200 {
            return axum::response::Response::builder()
                .status(500)
                .body(axum::body::Body::empty())
                .expect("response");
        }
        fake_page(std::slice::from_ref(&op), Some(op_hash))
    })
    .await;
    let result = pull_from(&base, vault_id, None).await;
    match result {
        Err(SyncError::Io(msg)) => assert!(msg.contains("twice"), "unexpected: {msg}"),
        other => panic!("expected a duplicate-op error, got {other:?}"),
    }
    assert_eq!(
        requests.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "the duplicate appears on the second page"
    );
}

/// A raw HTTP server whose /ops response carries a next-cursor header with
/// non-text bytes (0xFF 0xFE), and whose /head answers 404. Header values
/// are bytes on the wire; a present header that is not valid text must be an
/// error, never a silent "end of list".
fn spawn_raw_invalid_cursor_server(page_body: Vec<u8>) -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { return };
            let mut buf = [0u8; 4096];
            let mut req = Vec::new();
            loop {
                match sock.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        req.extend_from_slice(&buf[..n]);
                        if req.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            let text = String::from_utf8_lossy(&req);
            if text.contains("/head") {
                let _ = sock.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            } else {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\nnext-cursor: ",
                    page_body.len()
                );
                if sock.write_all(head.as_bytes()).is_err()
                    || sock.write_all(&[0xFF, 0xFE]).is_err()
                    || sock.write_all(b"\r\n\r\n").is_err()
                    || sock.write_all(&page_body).is_err()
                {
                    return;
                }
            }
        }
    });
    format!("http://{addr}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_next_cursor_header_text_is_an_error() {
    let (op, vault_id) = one_op();
    let base = spawn_raw_invalid_cursor_server(fake_page_body(&[op]));
    let result = pull_from(&base, vault_id, None).await;
    assert!(
        matches!(result, Err(SyncError::MalformedPayload)),
        "a present but non-text next-cursor header must be an error, got {result:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pull_page_limit_truncates_and_resumes() {
    // 250 tiny ops served ONE per page: the per-pull page limit (100) stops
    // the first two pulls early with more=true, and the third completes.
    // Progress is kept every time: the union is exactly the 250 ops.
    let vk = VaultKey::from_bytes([0x5E; 32]);
    let vault_id: [u8; 16] = random::array().expect("vault");
    let dev_id: [u8; 16] = random::array().expect("dev");
    let dev_key = SigningKeyPair::from_seed(DEV_A_SEED);
    let ops = std::sync::Arc::new(make_chain(
        &Device {
            vk: &vk,
            vault_id,
            id: dev_id,
            key: &dev_key,
        },
        250,
        &now(),
    ));
    let hashes = std::sync::Arc::new(op_hashes(&ops));
    let requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let (ops_h, hashes_h, reqs) = (ops.clone(), hashes.clone(), requests.clone());
    let base = spawn_fake(move |req| {
        reqs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let start = match since_param(&req).and_then(|h| hashes_h.iter().position(|x| *x == h)) {
            Some(pos) => pos + 1,
            None => 0,
        };
        if start >= ops_h.len() {
            return fake_page(&[], None);
        }
        let next = if start + 1 < ops_h.len() {
            Some(hashes_h[start])
        } else {
            None
        };
        fake_page(std::slice::from_ref(&ops_h[start]), next)
    })
    .await;

    let p1 = pull_from(&base, vault_id, None).await.expect("pull 1");
    assert!(p1.more, "first pull must stop at the page limit");
    assert_eq!(p1.ops.len(), 100);
    let p2 = pull_from(&base, vault_id, Some(hashes[99]))
        .await
        .expect("pull 2");
    assert!(p2.more, "second pull must also stop at the page limit");
    assert_eq!(p2.ops.len(), 100);
    let p3 = pull_from(&base, vault_id, Some(hashes[199]))
        .await
        .expect("pull 3");
    assert!(!p3.more, "third pull must complete");
    assert_eq!(p3.ops.len(), 50);

    let mut all = Vec::new();
    for page in [&p1, &p2, &p3] {
        all.extend(op_hashes(&page.ops));
    }
    let unique: std::collections::HashSet<[u8; 32]> = all.iter().copied().collect();
    assert_eq!(unique.len(), 250, "no duplicates across resumed pulls");
    for hash in hashes.iter() {
        assert!(unique.contains(hash), "an op was lost between pulls");
    }
    assert_eq!(
        requests.load(std::sync::atomic::Ordering::SeqCst),
        250,
        "exactly one request per op across the three pulls"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pull_ops_limit_truncates_and_resumes() {
    // 10,500 tiny ops served 1,000 per page — a page far larger than the
    // client asked for (a stress case, not the relay's behaviour) — so only
    // the per-pull OPS limit (10,000) can stop the first pull, after 10
    // pages. The second pull completes with the remaining 500.
    let vk = VaultKey::from_bytes([0x5E; 32]);
    let vault_id: [u8; 16] = random::array().expect("vault");
    let dev_id: [u8; 16] = random::array().expect("dev");
    let dev_key = SigningKeyPair::from_seed(DEV_A_SEED);
    let ops = std::sync::Arc::new(make_chain(
        &Device {
            vk: &vk,
            vault_id,
            id: dev_id,
            key: &dev_key,
        },
        10_500,
        &now(),
    ));
    let hashes = std::sync::Arc::new(op_hashes(&ops));
    let requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let (ops_h, hashes_h, reqs) = (ops.clone(), hashes.clone(), requests.clone());
    let base = spawn_fake(move |req| {
        reqs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let start = match since_param(&req).and_then(|h| hashes_h.iter().position(|x| *x == h)) {
            Some(pos) => pos + 1,
            None => 0,
        };
        let end = (start + 1_000).min(ops_h.len());
        if start >= end {
            return fake_page(&[], None);
        }
        let next = if end < ops_h.len() {
            Some(hashes_h[end - 1])
        } else {
            None
        };
        fake_page(&ops_h[start..end], next)
    })
    .await;

    let p1 = pull_from(&base, vault_id, None).await.expect("pull 1");
    assert!(p1.more, "first pull must stop at the ops limit");
    assert_eq!(p1.ops.len(), 10_000);
    let p2 = pull_from(&base, vault_id, Some(hashes[9_999]))
        .await
        .expect("pull 2");
    assert!(!p2.more, "second pull must complete");
    assert_eq!(p2.ops.len(), 500);

    let mut all = op_hashes(&p1.ops);
    all.extend(op_hashes(&p2.ops));
    let unique: std::collections::HashSet<[u8; 32]> = all.iter().copied().collect();
    assert_eq!(unique.len(), 10_500, "no duplicates across resumed pulls");
    for hash in hashes.iter() {
        assert!(unique.contains(hash), "an op was lost between pulls");
    }
    assert_eq!(
        requests.load(std::sync::atomic::Ordering::SeqCst),
        11,
        "10 pages for the first pull, 1 for the second"
    );
}

/// A chain of `count` ops whose sealed payload is `payload_bytes` long.
fn make_sized_chain(
    dev: &Device,
    count: usize,
    payload_bytes: usize,
    created_at: &Timestamp,
) -> Vec<StoredOp> {
    let payload = vec![0x42u8; payload_bytes];
    let mut ops = Vec::with_capacity(count);
    let mut parent: Option<[u8; 32]> = None;
    for index in 0..count {
        let item_id: [u8; 16] = random::array().expect("item_id");
        let envelope = Op::seal_payload(dev.vk, &dev.vault_id, &item_id, OpKind::Create, &payload)
            .expect("seal");
        let op = Op::new(
            dev.vault_id,
            random::array().expect("op_id"),
            parent.into_iter().collect(),
            index as u64 + 1,
            dev.id,
            created_at.clone(),
            OpKind::Create,
            Some(item_id),
            envelope,
            studge_core::crypto::keys::vault_key_id(dev.vk, &dev.vault_id),
        )
        .expect("op")
        .sign(dev.key)
        .expect("sign");
        parent = Some(op.hash().expect("hash"));
        ops.push(op);
    }
    ops
}

/// Wraps a transport and counts pull calls, to prove the engine loops
/// pull rounds internally instead of expecting the caller to retry.
struct CountingTransport {
    inner: HttpRelayTransport,
    pulls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Transport for CountingTransport {
    fn push(&mut self, vault_id: [u8; 16], ops: &[StoredOp]) -> Result<usize, SyncError> {
        self.inner.push(vault_id, ops)
    }
    fn pull(
        &mut self,
        vault_id: [u8; 16],
        cursor: Option<[u8; 32]>,
    ) -> Result<studge_core::sync::transport::VaultOps, SyncError> {
        self.pulls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.pull(vault_id, cursor)
    }
    fn put_head(
        &mut self,
        vault_id: [u8; 16],
        head: &VaultHead,
        expected_hash: [u8; 32],
    ) -> Result<(), SyncError> {
        self.inner.put_head(vault_id, head, expected_hash)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_vault_converges_across_pull_rounds_with_identical_history() {
    // 700 ops of ~19 KiB each against the REAL relay: one pull round
    // cannot hold them under the 8 MiB per-pull byte limit, so the
    // transport truncates and the engine must loop rounds until a pull
    // completes — all inside ONE sync call. Both devices must end with
    // identical history: the limits bound the work per round, never the
    // size of an honest vault.
    //
    // The 19 KiB payload keeps each 100-op push batch (~1.98 MB) under the
    // relay's effective request body limit. NOTE (found while writing this
    // test): that effective limit is axum's 2 MiB `Bytes` extractor default,
    // not the configured 8 MiB `max_body_bytes` — the relay never sets
    // `DefaultBodyLimit`, so the configuration is silently overridden.
    // Fix 1.4 (byte-based push batching) must make the configured limit
    // authoritative and batch under it.
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token_a = fix.account.login(&relay).await;
    let token_b = fix
        .account
        .login_as_device(&relay, &fix.dev_b_id)
        .await
        .expect("login B");

    const N: usize = 700;
    const PAYLOAD: usize = 19 * 1024;
    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };
    let ops = make_sized_chain(&dev_a, N, PAYLOAD, &now());
    let hashes = op_hashes(&ops);

    let mut state_a = VaultSyncState::new(fix.vault_id);
    for op in ops {
        state_a.enqueue(op);
    }
    let transport_a = fix.transport(&relay, token_a).await;
    let (new_state_a, result_a) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport_a,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
    )
    .await;
    state_a = new_state_a;
    let result_a = result_a.expect("sync A");
    assert_eq!(result_a.pushed, N, "all ops pushed in count batches");

    // B calls sync ONCE; the engine loops the pull rounds internally.
    let pulls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let transport_b = fix.transport(&relay, token_b).await;
    let counting = CountingTransport {
        inner: transport_b,
        pulls: pulls.clone(),
    };
    let registry = fix.registry.clone();
    let vault_id = fix.vault_id;
    let dev_b_id = fix.dev_b_id;
    let state_b = VaultSyncState::new(vault_id);
    let (new_state_b, result_b) = tokio::task::spawn_blocking(move || {
        let mut counting = counting;
        let mut state_b = state_b;
        let engine = SyncEngine::new(registry);
        let key = SigningKeyPair::from_seed(DEV_B_SEED);
        let result = engine.sync(vault_id, &mut state_b, &mut counting, &key, dev_b_id, now());
        (state_b, result)
    })
    .await
    .expect("join");
    let state_b = new_state_b;
    let result_b = result_b.expect("sync B");
    assert_eq!(result_b.pulled, N, "B pulled every op across the rounds");
    assert!(
        pulls.load(std::sync::atomic::Ordering::SeqCst) >= 2,
        "the engine must loop pull rounds inside one sync call"
    );

    for hash in &hashes {
        assert!(state_b.dag().has(hash), "B is missing an op");
    }
    let heads_a = state_a.dag().heads();
    let heads_b = state_b.dag().heads();
    let set_a = state_a.dag().reachable_from(&heads_a).expect("reach A");
    let set_b = state_b.dag().reachable_from(&heads_b).expect("reach B");
    assert_eq!(set_a, set_b, "both devices ended with identical history");
    assert_eq!(set_a.len(), N);
    assert_eq!(
        state_a.pinned_head().map(|h| h.hash().expect("hash")),
        state_b.pinned_head().map(|h| h.hash().expect("hash")),
        "both devices pinned the same head"
    );
}

// ── Review fix 1.4 (2026-12-24): large items must sync ─────────────────────
//
// Founder review of #136: 12 ops of 900 KB never synced — the push went out
// as ONE count-limited batch (10.8 MB, over the relay body limit -> 413) and
// a count-limited pull page of large ops exceeded the client's response cap.
// Pushes are now batched by encoded bytes as well as by count, and relay
// pages are byte-bounded, always carry at least one op, and send next-cursor
// whenever more rows remain (not only when the page is full).
//
// Found while writing these tests: the relay's effective request body limit
// was axum's 2 MiB `Bytes` extractor default, not the configured 8 MiB
// `max_body_bytes` — the app never set `DefaultBodyLimit`, so the
// configuration was silently overridden. The app now sets
// `DefaultBodyLimit::max(config.max_body_bytes)`;
// `configured_body_limit_is_authoritative` proves it.

/// One fetch_ops page read raw, to assert page sizes and cursor semantics.
async fn raw_page(
    relay: &Relay,
    token: &str,
    vault_id: &[u8; 16],
    since: Option<[u8; 32]>,
) -> (Vec<StoredOp>, Option<[u8; 32]>) {
    let mut path = format!("/v1/vaults/{}/ops?limit=100", helpers::hex_id(vault_id));
    if let Some(h) = since {
        path.push_str(&format!("&since={}", helpers::hex(&h)));
    }
    let resp = relay
        .client()
        .get(relay.url(&path))
        .header("Authorization", format!("Bearer {token}"))
        .header("Accept", "application/cbor")
        .send()
        .await
        .expect("get page");
    assert_eq!(resp.status().as_u16(), 200, "page request failed");
    let next = resp
        .headers()
        .get("next-cursor")
        .and_then(|v| v.to_str().ok())
        .map(|s| unhex32(s).expect("cursor hex"));
    let body = resp.bytes().await.expect("body");
    let mut cursor = std::io::Cursor::new(&body[..]);
    let value: ciborium::value::Value = ciborium::de::from_reader(&mut cursor).expect("page cbor");
    let map = match value {
        ciborium::value::Value::Map(m) => m,
        _ => panic!("page is not a CBOR map"),
    };
    let (_, val) = map.into_iter().next().expect("ops key");
    let arr = match val {
        ciborium::value::Value::Array(a) => a,
        _ => panic!("ops is not an array"),
    };
    let ops = arr
        .into_iter()
        .map(|item| match item {
            ciborium::value::Value::Bytes(b) => StoredOp::from_cbor(&b).expect("op cbor"),
            _ => panic!("op is not a byte string"),
        })
        .collect();
    (ops, next)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn near_max_size_ops_push_and_pull_through_the_engine() {
    // The founder's scenario: 12 ops of 900 KB through the engine and the
    // real relay. Before this fix the push was one 10.8 MB request (413)
    // and the pull page exceeded the client's response cap.
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token_a = fix.account.login(&relay).await;
    let token_b = fix
        .account
        .login_as_device(&relay, &fix.dev_b_id)
        .await
        .expect("login B");

    const N: usize = 12;
    const PAYLOAD: usize = 900 * 1024;
    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };
    let ops = make_sized_chain(&dev_a, N, PAYLOAD, &now());
    let hashes = op_hashes(&ops);

    // A pushes through the engine. (The byte-based split itself is proven
    // by push_batches_by_encoded_bytes_as_well_as_count below; here we prove
    // the founder's scenario syncs end to end.)
    let transport_a = fix.transport(&relay, token_a).await;
    let mut state_a = VaultSyncState::new(fix.vault_id);
    for op in ops {
        state_a.enqueue(op);
    }
    let (new_state_a, result_a) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport_a,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
    )
    .await;
    state_a = new_state_a;
    let result_a = result_a.expect("sync A");
    assert_eq!(result_a.pushed, N, "all 12 large ops pushed");

    // B pulls everything through the byte-bounded pages.
    let transport_b = fix.transport(&relay, token_b).await;
    let (new_state_b, result_b) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        VaultSyncState::new(fix.vault_id),
        transport_b,
        SigningKeyPair::from_seed(DEV_B_SEED),
        fix.dev_b_id,
        fix.vault_id,
    )
    .await;
    let state_b = new_state_b;
    let result_b = result_b.expect("sync B");
    assert_eq!(result_b.pulled, N, "B pulled all 12 large ops");
    for hash in &hashes {
        assert!(state_b.dag().has(hash), "B is missing an op");
    }
    let heads_a = state_a.dag().heads();
    let heads_b = state_b.dag().heads();
    let set_a = state_a.dag().reachable_from(&heads_a).expect("reach A");
    let set_b = state_b.dag().reachable_from(&heads_b).expect("reach B");
    assert_eq!(set_a, set_b, "identical history on both devices");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn configured_body_limit_is_authoritative() {
    // Regression test for the discovery made while writing fix 1.4: the
    // relay never set axum's DefaultBodyLimit, so the `Bytes` extractor's
    // 2 MiB default silently overrode the configured 8 MiB max_body_bytes.
    // One push batch between 2 MiB and 8 MiB must be accepted.
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token = fix.account.login(&relay).await;
    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };
    // 3 ops x 900 KB = 2.7 MB: over the old effective 2 MiB default, under
    // the configured 8 MiB.
    let ops = make_sized_chain(&dev_a, 3, 900 * 1024, &now());
    let transport = fix.transport(&relay, token).await;
    let accepted = push_ops(transport, fix.vault_id, ops)
        .await
        .expect("a 2.7 MB batch must be accepted under the configured 8 MiB limit");
    assert_eq!(accepted, 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_pages_are_byte_bounded_and_cursor_follows_remaining_rows() {
    // 20 ops of 900 KB stored in 2-op pushes (which fit any body limit, so
    // this test isolates the PULL side), then raw page reads: each page must
    // be byte-bounded rather than count-bounded, carry next-cursor whenever
    // more rows remain — even when the page is not full — and the last page
    // must not carry one.
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token = fix.account.login(&relay).await;
    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };
    let ops = make_sized_chain(&dev_a, 20, 900 * 1024, &now());
    let hashes = op_hashes(&ops);
    for chunk in ops.chunks(2) {
        let transport = fix.transport(&relay, token.clone()).await;
        push_ops(transport, fix.vault_id, chunk.to_vec())
            .await
            .expect("push chunk");
    }

    let (p1, c1) = raw_page(&relay, &token, &fix.vault_id, None).await;
    assert!(
        p1.len() < 20,
        "page must be byte-bounded, not count-bounded: got {} ops",
        p1.len()
    );
    assert!(!p1.is_empty(), "a page always carries at least one op");
    let c1 = c1.expect("next-cursor whenever more rows remain, even on a non-full page");
    assert_eq!(
        c1,
        hashes[p1.len() - 1],
        "next-cursor is the hash of the last op on the page"
    );

    let mut seen = op_hashes(&p1);
    let mut cursor = Some(c1);
    let mut pages = 1;
    while let Some(c) = cursor {
        let (page, next) = raw_page(&relay, &token, &fix.vault_id, Some(c)).await;
        pages += 1;
        assert!(!page.is_empty(), "a page always carries at least one op");
        seen.extend(op_hashes(&page));
        cursor = next;
    }
    assert!(
        pages >= 2,
        "20 large ops must span multiple byte-bounded pages"
    );
    let unique: std::collections::HashSet<[u8; 32]> = seen.iter().copied().collect();
    assert_eq!(unique.len(), 20, "no op lost or duplicated across pages");
    for hash in &hashes {
        assert!(unique.contains(hash), "an op was lost between pages");
    }
}

/// Counts the items of a CBOR array-of-byte-strings body (the push shape).
fn count_cbor_array_items(body: &[u8]) -> usize {
    let first = body[0];
    let (count, mut pos) = match first {
        0x80..=0x97 => ((first - 0x80) as usize, 1usize),
        0x98 => (body[1] as usize, 2),
        0x99 => (u16::from_be_bytes([body[1], body[2]]) as usize, 3),
        other => panic!("unexpected array header {other:#x}"),
    };
    let mut items = 0usize;
    while items < count {
        let b = body[pos];
        let (len, hlen) = match b {
            0x40..=0x57 => ((b - 0x40) as usize, 1usize),
            0x58 => (body[pos + 1] as usize, 2),
            0x59 => (
                u16::from_be_bytes([body[pos + 1], body[pos + 2]]) as usize,
                3,
            ),
            0x5A => (
                u32::from_be_bytes([body[pos + 1], body[pos + 2], body[pos + 3], body[pos + 4]])
                    as usize,
                5,
            ),
            other => panic!("unexpected item header {other:#x}"),
        };
        pos += hlen + len;
        items += 1;
    }
    items
}

/// Raw HTTP server that reads each push request fully, counts the ops in its
/// CBOR array body, records (items, body_bytes) per request, and answers
/// `{"accepted": <items>}` — letting a test observe the client's batching.
fn spawn_raw_push_recorder(seen: std::sync::Arc<std::sync::Mutex<Vec<(usize, usize)>>>) -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { return };
            let mut buf = [0u8; 8192];
            let mut req = Vec::new();
            let header_end = loop {
                match sock.read(&mut buf) {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => {
                        req.extend_from_slice(&buf[..n]);
                        if let Some(p) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(p + 4);
                        }
                    }
                }
            };
            let Some(header_end) = header_end else {
                continue;
            };
            let headers = String::from_utf8_lossy(&req[..header_end]).to_string();
            let content_length = headers
                .lines()
                .find_map(|l| {
                    l.strip_prefix("content-length:")
                        .or_else(|| l.strip_prefix("Content-Length:"))
                })
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let mut body = req[header_end..].to_vec();
            while body.len() < content_length {
                match sock.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => body.extend_from_slice(&buf[..n]),
                }
            }
            body.truncate(content_length);
            let items = count_cbor_array_items(&body);
            seen.lock().expect("lock").push((items, content_length));
            let payload = format!("{{\"accepted\":{items}}}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                payload.len(),
                payload
            );
            let _ = sock.write_all(resp.as_bytes());
        }
    });
    format!("http://{addr}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn push_batches_by_encoded_bytes_as_well_as_count() {
    // 12 ops of 900 KB at a raw server that records every request: the
    // client must split them into multiple requests, each under the 7 MiB
    // push budget. A count-only batch would be ONE ~10.8 MB request.
    let vk = VaultKey::from_bytes([0x5E; 32]);
    let vault_id: [u8; 16] = random::array().expect("vault");
    let dev_id: [u8; 16] = random::array().expect("dev");
    let dev_key = SigningKeyPair::from_seed(DEV_A_SEED);
    let ops = make_sized_chain(
        &Device {
            vk: &vk,
            vault_id,
            id: dev_id,
            key: &dev_key,
        },
        12,
        900 * 1024,
        &now(),
    );
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let base = spawn_raw_push_recorder(seen.clone());
    let transport = build_blocking(move || {
        HttpRelayTransport::new_localhost_dev(base, "t").expect("transport")
    })
    .await;
    let accepted = push_ops(transport, vault_id, ops).await.expect("push");
    assert_eq!(accepted, 12, "every op accepted exactly once");
    let seen = seen.lock().expect("lock");
    assert!(
        seen.len() >= 2,
        "12 x 900 KB must be split into multiple requests, got {}",
        seen.len()
    );
    let total_items: usize = seen.iter().map(|(n, _)| n).sum();
    assert_eq!(total_items, 12, "every op sent exactly once");
    for (items, bytes) in seen.iter() {
        assert!(*items >= 1 && *items <= 100, "count limit respected");
        assert!(
            *bytes <= 7 * 1024 * 1024 + 1024,
            "request body {bytes} exceeds the push byte budget"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_always_carries_at_least_one_op() {
    // With a page byte budget smaller than a single op, the page must still
    // carry that one op (plus next-cursor while rows remain) — otherwise a
    // large op could never be pulled at all.
    // Page byte budget smaller than one 900 KB op.
    let config = studge_relay::RelayConfig {
        max_fetch_page_bytes: 600 * 1024,
        ..Default::default()
    };
    let (relay, _state) = Relay::start_with_state(config, None).await;
    let fix = Fixture::new(&relay).await;
    let token = fix.account.login(&relay).await;
    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };
    let ops = make_sized_chain(&dev_a, 3, 900 * 1024, &now());
    let hashes = op_hashes(&ops);
    for chunk in ops.chunks(2) {
        let transport = fix.transport(&relay, token.clone()).await;
        push_ops(transport, fix.vault_id, chunk.to_vec())
            .await
            .expect("push chunk");
    }

    let (p1, c1) = raw_page(&relay, &token, &fix.vault_id, None).await;
    assert_eq!(p1.len(), 1, "one op per page even over the byte budget");
    assert_eq!(c1, Some(hashes[0]), "cursor while rows remain");
    let (p2, c2) = raw_page(&relay, &token, &fix.vault_id, c1).await;
    assert_eq!(p2.len(), 1);
    assert_eq!(c2, Some(hashes[1]));
    let (p3, c3) = raw_page(&relay, &token, &fix.vault_id, c2).await;
    assert_eq!(p3.len(), 1);
    assert_eq!(c3, None, "no cursor when no rows remain");
}

// ── Review fix 1.6 (2026-12-24): tests that prove their names ──────────────
//
// Founder review of #136: the existing "simultaneous edit" test had B pull
// first and only B edit, and the "interrupted push" test never failed.
// These two tests exercise the real scenarios through the sync engine and
// the real relay.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_edits_from_the_same_parent_converge() {
    // Both devices edit the SAME item offline from the SAME parent op,
    // then both sync. Neither edit may disappear: both devices must end
    // with the same heads, both versions in the history, and the same
    // pinned head.
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token_a = fix.account.login(&relay).await;
    let token_b = fix
        .account
        .login_as_device(&relay, &fix.dev_b_id)
        .await
        .expect("login B");

    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };
    let dev_b = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_b_id,
        key: &fix.dev_b_key,
    };
    let item_id: [u8; 16] = random::array().expect("item_id");

    // 1. A creates the item (genesis op) and syncs; B pulls it. Both now
    //    hold the same parent op.
    let parent_op = make_op(&dev_a, vec![], 1, &now(), item_id);
    let parent_hash = parent_op.hash().expect("hash");
    let mut state_a = VaultSyncState::new(fix.vault_id);
    state_a.enqueue(parent_op);
    let transport = fix.transport(&relay, token_a).await;
    let (new_state_a, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
    )
    .await;
    state_a = new_state_a;
    result.expect("sync A genesis");

    let mut state_b = VaultSyncState::new(fix.vault_id);
    let transport = fix.transport(&relay, token_b.clone()).await;
    let (new_state_b, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_b,
        transport,
        SigningKeyPair::from_seed(DEV_B_SEED),
        fix.dev_b_id,
        fix.vault_id,
    )
    .await;
    state_b = new_state_b;
    result.expect("sync B pull");
    assert!(state_b.dag().has(&parent_hash));

    // 2. Both devices go offline and edit the same item from the same
    //    parent. Neither syncs yet.
    let edit_a = make_op(&dev_a, vec![parent_hash], 2, &now(), item_id);
    let edit_b = make_op(&dev_b, vec![parent_hash], 2, &now(), item_id);
    let hash_a = edit_a.hash().expect("hash");
    let hash_b = edit_b.hash().expect("hash");
    assert_ne!(hash_a, hash_b);
    state_a.enqueue(edit_a);
    state_b.enqueue(edit_b);

    // 3. A syncs first: pushes its edit and publishes a head pointing at it.
    let transport = fix.transport(&relay, fix.account.login(&relay).await).await;
    let (new_state_a, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
    )
    .await;
    state_a = new_state_a;
    result.expect("sync A edit");

    // 4. B syncs: pulls A's edit, then pushes its own concurrent edit and
    //    publishes a head with BOTH tips.
    let transport = fix.transport(&relay, token_b).await;
    let (new_state_b, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_b,
        transport,
        SigningKeyPair::from_seed(DEV_B_SEED),
        fix.dev_b_id,
        fix.vault_id,
    )
    .await;
    state_b = new_state_b;
    result.expect("sync B edit");

    // 5. A syncs again and pulls B's edit.
    let transport = fix.transport(&relay, fix.account.login(&relay).await).await;
    let (new_state_a, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
    )
    .await;
    state_a = new_state_a;
    result.expect("sync A re-pull");

    // Both versions are in both histories, and both devices agree on the
    // heads and the pinned head.
    for state in [&state_a, &state_b] {
        assert!(state.dag().has(&parent_hash), "parent op missing");
        assert!(state.dag().has(&hash_a), "A's edit missing");
        assert!(state.dag().has(&hash_b), "B's edit missing");
    }
    let heads_a = state_a.dag().heads();
    let heads_b = state_b.dag().heads();
    let mut sorted_a = heads_a.clone();
    let mut sorted_b = heads_b.clone();
    sorted_a.sort();
    sorted_b.sort();
    assert_eq!(sorted_a, sorted_b, "both devices ended with the same heads");
    assert_eq!(sorted_a.len(), 2, "both concurrent edits are tips");
    let set_a = state_a.dag().reachable_from(&heads_a).expect("reach A");
    let set_b = state_b.dag().reachable_from(&heads_b).expect("reach B");
    assert_eq!(set_a, set_b, "identical history on both devices");
    assert_eq!(set_a.len(), 3, "parent plus both edits");
    assert_eq!(
        state_a.pinned_head().map(|h| h.hash().expect("hash")),
        state_b.pinned_head().map(|h| h.hash().expect("hash")),
        "both devices pinned the same head"
    );
}

/// Wraps the real HTTP transport and injects a connection failure on a
/// chosen push batch: earlier batches really reach the relay, the failing
/// batch returns an I/O error without sending, later batches are not
/// attempted. Pull and put_head delegate unchanged.
struct FailOnPushBatchTransport {
    inner: HttpRelayTransport,
    batch: usize,
    fail_on_batch: usize,
    batch_calls: usize,
    /// S2 review 1.4: ops acknowledged before the injected failure.
    last_call_accepted: usize,
}

impl Transport for FailOnPushBatchTransport {
    fn push(&mut self, vault_id: [u8; 16], ops: &[StoredOp]) -> Result<usize, SyncError> {
        let mut total = 0usize;
        self.last_call_accepted = 0;
        for chunk in ops.chunks(self.batch) {
            self.batch_calls += 1;
            if self.batch_calls == self.fail_on_batch {
                self.last_call_accepted = total;
                return Err(SyncError::Io("connection reset by peer (injected)".into()));
            }
            total += self.inner.push(vault_id, chunk)?;
            self.last_call_accepted = total;
        }
        Ok(total)
    }

    fn push_accepted(&self) -> usize {
        self.last_call_accepted
    }
    fn pull(
        &mut self,
        vault_id: [u8; 16],
        cursor: Option<[u8; 32]>,
    ) -> Result<studge_core::sync::transport::VaultOps, SyncError> {
        self.inner.pull(vault_id, cursor)
    }
    fn put_head(
        &mut self,
        vault_id: [u8; 16],
        head: &VaultHead,
        expected_hash: [u8; 32],
    ) -> Result<(), SyncError> {
        self.inner.put_head(vault_id, head, expected_hash)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_push_keeps_the_queue_and_resumes_without_loss_or_duplicates() {
    // A really fails on push batch 2 of 3 (250 ops in batches of 100)
    // through the sync engine: batch 1 really lands on the relay, the
    // engine must keep the whole pending queue, and the next sync must
    // finish with no lost and no doubled ops.
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token_a = fix.account.login(&relay).await;
    let token_b = fix
        .account
        .login_as_device(&relay, &fix.dev_b_id)
        .await
        .expect("login B");

    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };
    let ops = make_chain(&dev_a, 250, &now());
    let hashes = op_hashes(&ops);

    let mut state_a = VaultSyncState::new(fix.vault_id);
    for op in ops {
        state_a.enqueue(op);
    }

    // First sync: the connection dies on batch 2.
    let transport = fix.transport(&relay, token_a.clone()).await;
    let failing = FailOnPushBatchTransport {
        inner: transport,
        batch: 100,
        fail_on_batch: 2,
        batch_calls: 0,
        last_call_accepted: 0,
    };
    let registry = fix.registry.clone();
    let vault_id = fix.vault_id;
    let dev_a_id = fix.dev_a_id;
    let (new_state_a, result_a) = tokio::task::spawn_blocking(move || {
        let mut failing = failing;
        let mut state_a = state_a;
        let engine = SyncEngine::new(registry);
        let key = SigningKeyPair::from_seed(DEV_A_SEED);
        let result = engine.sync(vault_id, &mut state_a, &mut failing, &key, dev_a_id, now());
        (state_a, result)
    })
    .await
    .expect("join");
    state_a = new_state_a;
    match result_a {
        Err(SyncError::Io(msg)) => assert!(msg.contains("injected"), "unexpected: {msg}"),
        other => panic!("expected the injected connection failure, got {other:?}"),
    }
    // S2 review 1.4: the 100 ops of batch 1 were acknowledged before the
    // connection died, so the engine drains exactly those; the
    // unacknowledged 150 stay queued and no head names the pushed ops yet.
    assert_eq!(
        state_a.pending_len(),
        150,
        "only the unacknowledged ops remain queued"
    );
    assert!(
        state_a.head_unpublished(),
        "100 ops pushed, no head names them yet"
    );

    // Second sync with a healthy transport: pulls the 100 ops batch 1
    // landed (own ops, deduplicated), pushes the remaining 150 — the
    // upload continues where it stopped — and publishes the head.
    let transport = fix.transport(&relay, token_a).await;
    let (new_state_a, result_a) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
    )
    .await;
    state_a = new_state_a;
    let result_a = result_a.expect("resume sync");
    assert_eq!(
        result_a.pushed, 150,
        "the upload continues where it stopped, not from zero"
    );
    assert_eq!(state_a.pending_len(), 0, "queue drained after success");

    // A fresh device pulls everything: exactly 250 unique ops, no lost
    // and no doubled ops, identical history with A.
    let mut state_b = VaultSyncState::new(fix.vault_id);
    let transport = fix.transport(&relay, token_b).await;
    let (new_state_b, result_b) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_b,
        transport,
        SigningKeyPair::from_seed(DEV_B_SEED),
        fix.dev_b_id,
        fix.vault_id,
    )
    .await;
    state_b = new_state_b;
    let result_b = result_b.expect("sync B");
    assert_eq!(result_b.pulled, 250, "B pulled exactly 250 ops");
    for hash in &hashes {
        assert!(state_b.dag().has(hash), "an op was lost");
        assert!(state_a.dag().has(hash), "an op was lost on A");
    }
    let heads_a = state_a.dag().heads();
    let heads_b = state_b.dag().heads();
    let set_a = state_a.dag().reachable_from(&heads_a).expect("reach A");
    let set_b = state_b.dag().reachable_from(&heads_b).expect("reach B");
    assert_eq!(set_a, set_b, "identical history on both devices");
    assert_eq!(set_a.len(), 250, "no doubled ops in the history");
}

// ── Review fix 1.7 (2026-12-24): late low-lamport ops are not missed ───────
//
// Founder review of #136: the cursor is a position in the relay's
// (lamport, op_hash) order, not an insertion position. An op that arrives
// late with a LOW lamport sorts before a cursor that has already passed it,
// so a cursored pull can miss it. This test proves the engine does not miss
// such ops: the head check detects the gap (HeadReferencesUnknownOp) and the
// engine re-fetches from the beginning inside the same sync call.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_low_lamport_ops_are_not_missed() {
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token_a = fix.account.login(&relay).await;
    let token_b = fix
        .account
        .login_as_device(&relay, &fix.dev_b_id)
        .await
        .expect("login B");

    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };
    let dev_b = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_b_id,
        key: &fix.dev_b_key,
    };

    // 1. A creates ops 1..5 and syncs; B pulls them. Both sit at lamport 5.
    let ops_a1 = make_chain(&dev_a, 5, &now());
    let mut state_a = VaultSyncState::new(fix.vault_id);
    for op in ops_a1 {
        state_a.enqueue(op);
    }
    let transport = fix.transport(&relay, token_a.clone()).await;
    let (new_state_a, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
    )
    .await;
    state_a = new_state_a;
    result.expect("sync A 1..5");

    let mut state_b = VaultSyncState::new(fix.vault_id);
    let transport = fix.transport(&relay, token_b.clone()).await;
    let (new_state_b, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_b,
        transport,
        SigningKeyPair::from_seed(DEV_B_SEED),
        fix.dev_b_id,
        fix.vault_id,
    )
    .await;
    state_b = new_state_b;
    result.expect("sync B pull 1..5");
    let parent_hash = state_b.dag().heads()[0];

    // 2. A pulls ahead: ops 6..10 (lamport 6..10), syncs. A's cursor is now
    //    at lamport 10.
    let mut parents = vec![parent_hash];
    for lamport in 6u64..11 {
        let op = make_op(
            &dev_a,
            parents.clone(),
            lamport,
            &now(),
            random::array().expect("item"),
        );
        parents = vec![op.hash().expect("hash")];
        state_a.enqueue(op);
    }
    let transport = fix.transport(&relay, token_a.clone()).await;
    let (new_state_a, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
    )
    .await;
    state_a = new_state_a;
    result.expect("sync A 6..10");
    assert_eq!(state_a.dag().lamport_max(), 10);

    // 2b. A syncs again so its cursor advances past its own ops to lamport
    //     10 (the cursor only moves when a pull returns ops).
    let transport = fix.transport(&relay, token_a.clone()).await;
    let (new_state_a, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
    )
    .await;
    state_a = new_state_a;
    result.expect("sync A cursor advance");

    // 3. B was offline at lamport 5 and now creates ops with lamport 6 and 7
    //    (same parent as A's op 6) — LOWER lamport than A's cursor.
    let late_b1 = make_op(
        &dev_b,
        vec![parent_hash],
        6,
        &now(),
        random::array().expect("item"),
    );
    let late_b1_hash = late_b1.hash().expect("hash");
    let late_b2 = make_op(
        &dev_b,
        vec![late_b1_hash],
        7,
        &now(),
        random::array().expect("item"),
    );
    let late_b2_hash = late_b2.hash().expect("hash");
    state_b.enqueue(late_b1);
    state_b.enqueue(late_b2);

    // 4. B syncs: pulls A's 6..10, then pushes its low-lamport ops and
    //    publishes a head whose tips include them.
    let transport = fix.transport(&relay, token_b).await;
    let (new_state_b, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_b,
        transport,
        SigningKeyPair::from_seed(DEV_B_SEED),
        fix.dev_b_id,
        fix.vault_id,
    )
    .await;
    state_b = new_state_b;
    result.expect("sync B late ops");
    assert!(state_b.dag().has(&late_b1_hash));
    assert!(state_b.dag().has(&late_b2_hash));

    // 5. A syncs. Its cursor sits at lamport 10, so the cursored pull returns
    //    nothing (B's ops sort before it) — but the head now references B's
    //    ops, so the engine must detect the gap and re-fetch from the
    //    beginning within the same sync call.
    let pulls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let transport = fix.transport(&relay, token_a).await;
    let counting = CountingTransport {
        inner: transport,
        pulls: pulls.clone(),
    };
    let registry = fix.registry.clone();
    let vault_id = fix.vault_id;
    let dev_a_id = fix.dev_a_id;
    let (new_state_a, result) = tokio::task::spawn_blocking(move || {
        let mut counting = counting;
        let mut state_a = state_a;
        let engine = SyncEngine::new(registry);
        let key = SigningKeyPair::from_seed(DEV_A_SEED);
        let result = engine.sync(vault_id, &mut state_a, &mut counting, &key, dev_a_id, now());
        (state_a, result)
    })
    .await
    .expect("join");
    state_a = new_state_a;
    result.expect("sync A recovers late ops");
    assert!(
        pulls.load(std::sync::atomic::Ordering::SeqCst) >= 2,
        "the cursored pull missed the late ops; the engine must re-fetch from the beginning"
    );

    // A now holds B's late low-lamport ops, and both devices converge.
    assert!(
        state_a.dag().has(&late_b1_hash),
        "A missed B's late lamport-6 op"
    );
    assert!(
        state_a.dag().has(&late_b2_hash),
        "A missed B's late lamport-7 op"
    );
    let heads_a = state_a.dag().heads();
    let heads_b = state_b.dag().heads();
    let set_a = state_a.dag().reachable_from(&heads_a).expect("reach A");
    let set_b = state_b.dag().reachable_from(&heads_b).expect("reach B");
    assert_eq!(set_a, set_b, "identical history on both devices");
    assert_eq!(set_a.len(), 12, "5 + 5 + 2 ops");
    assert_eq!(
        state_a.pinned_head().map(|h| h.hash().expect("hash")),
        state_b.pinned_head().map(|h| h.hash().expect("hash")),
        "both devices pinned the same head"
    );
}

// ── S2 review step A (2026-12-24): bounded re-fetches, push-during-pull,
// no-progress vs the cursor used, unknown cursor, exact chunked bound ──────

/// Delegates to the real transport but removes one chosen op (by hash) from
/// every pull, leaving the head untouched — a relay that serves a head
/// naming an op it withholds.
struct WithholdOpTransport {
    inner: HttpRelayTransport,
    withheld: [u8; 32],
    pulls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Transport for WithholdOpTransport {
    fn push(&mut self, vault_id: [u8; 16], ops: &[StoredOp]) -> Result<usize, SyncError> {
        self.inner.push(vault_id, ops)
    }
    fn pull(
        &mut self,
        vault_id: [u8; 16],
        cursor: Option<[u8; 32]>,
    ) -> Result<studge_core::sync::transport::VaultOps, SyncError> {
        self.pulls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut remote = self.inner.pull(vault_id, cursor)?;
        remote
            .ops
            .retain(|op| op.hash().map(|h| h != self.withheld).unwrap_or(true));
        Ok(remote)
    }
    fn put_head(
        &mut self,
        vault_id: [u8; 16],
        head: &VaultHead,
        expected_hash: [u8; 32],
    ) -> Result<(), SyncError> {
        self.inner.put_head(vault_id, head, expected_hash)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_refetch_is_bounded_when_relay_withholds_an_op() {
    // A.1 + A.3: a vault that genuinely spans several pull calls and a relay
    // that serves the real head but withholds the tip op. One pull call
    // returns at most ~500 of these ops (100-op pages, and the client's
    // 8 MiB cap is only checked between pages), so 700 ops need two pull
    // calls: round 1 truncates at op 500, round 2 completes and hits the
    // withheld tip. The engine must give up with HeadReferencesUnknownOp
    // after its ONE full re-fetch, not re-fetch until the round cap
    // (≈8 GB of traffic). The truncated re-fetch ends on the same op as the
    // old cursor — that is progress (A.3), not a no-progress error.
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token = fix.account.login(&relay).await;
    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };
    let ops = make_sized_chain(&dev_a, 700, 19 * 1024, &now());
    let tip = ops.last().expect("tip").hash().expect("hash");

    let mut state_a = VaultSyncState::new(fix.vault_id);
    for op in ops {
        state_a.enqueue(op);
    }
    let transport = fix.transport(&relay, token).await;
    let (_state_a, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
    )
    .await;
    result.expect("initial sync");

    // A fresh device pulls through the withholding wrapper.
    let pulls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let inner = fix
        .transport(
            &relay,
            fix.account
                .login_as_device(&relay, &fix.dev_b_id)
                .await
                .expect("login B"),
        )
        .await;
    let withholding = WithholdOpTransport {
        inner,
        withheld: tip,
        pulls: pulls.clone(),
    };
    let registry = fix.registry.clone();
    let vault_id = fix.vault_id;
    let dev_b_id = fix.dev_b_id;
    let state_b = VaultSyncState::new(vault_id);
    let (_state_b, result) = tokio::task::spawn_blocking(move || {
        let mut withholding = withholding;
        let mut state_b = state_b;
        let engine = SyncEngine::new(registry);
        let key = SigningKeyPair::from_seed(DEV_B_SEED);
        let result = engine.sync(
            vault_id,
            &mut state_b,
            &mut withholding,
            &key,
            dev_b_id,
            now(),
        );
        (state_b, result)
    })
    .await
    .expect("join");
    match result {
        Err(SyncError::HeadReferencesUnknownOp) => {}
        other => panic!("expected HeadReferencesUnknownOp, got {other:?}"),
    }
    let pulls = pulls.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        pulls <= 20,
        "the re-fetch must be bounded, got {pulls} pull calls (round-cap loop)"
    );
}

/// Simulates a push landing between the ops request and the head request of
/// one pull: the first pull's ops are returned with the head read AFTER the
/// other device's real push+head-publish. Later pulls delegate unchanged.
struct RacePushTransport {
    inner: HttpRelayTransport,
    /// The other device's whole sync machinery, run once mid-pull.
    other: Option<Box<dyn FnOnce() + Send>>,
    pulls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    cursors: std::sync::Arc<std::sync::Mutex<Vec<Option<[u8; 32]>>>>,
}

impl Transport for RacePushTransport {
    fn push(&mut self, vault_id: [u8; 16], ops: &[StoredOp]) -> Result<usize, SyncError> {
        self.inner.push(vault_id, ops)
    }
    fn pull(
        &mut self,
        vault_id: [u8; 16],
        cursor: Option<[u8; 32]>,
    ) -> Result<studge_core::sync::transport::VaultOps, SyncError> {
        self.pulls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.cursors.lock().expect("lock").push(cursor);
        let first = self.inner.pull(vault_id, cursor)?;
        if let Some(other_sync) = self.other.take() {
            // The other device pushes and publishes a head between our ops
            // read and our head read.
            other_sync();
            let second = self.inner.pull(vault_id, cursor)?;
            return Ok(studge_core::sync::transport::VaultOps {
                ops: first.ops,
                head: second.head,
                more: first.more && second.more,
            });
        }
        Ok(first)
    }
    fn put_head(
        &mut self,
        vault_id: [u8; 16],
        head: &VaultHead,
        expected_hash: [u8; 32],
    ) -> Result<(), SyncError> {
        self.inner.put_head(vault_id, head, expected_hash)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn push_during_pull_repulls_same_cursor_before_full_refetch() {
    // A.2: B's push lands between A's ops request and A's head request, so
    // A's first pull returns ops without B's op but a head naming it. The
    // engine must re-pull once from the SAME cursor (which now sees the op)
    // and must NOT do a full re-fetch.
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token_a = fix.account.login(&relay).await;
    let token_b = fix
        .account
        .login_as_device(&relay, &fix.dev_b_id)
        .await
        .expect("login B");
    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };
    let dev_b = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_b_id,
        key: &fix.dev_b_key,
    };

    // Both devices share op1.
    let op1 = make_op(&dev_a, vec![], 1, &now(), random::array().expect("item"));
    let op1_hash = op1.hash().expect("hash");
    let mut state_a = VaultSyncState::new(fix.vault_id);
    state_a.enqueue(op1);
    let transport = fix.transport(&relay, token_a.clone()).await;
    let (new_state_a, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
    )
    .await;
    state_a = new_state_a;
    result.expect("sync A op1");
    let mut state_b = VaultSyncState::new(fix.vault_id);
    let transport = fix.transport(&relay, token_b.clone()).await;
    let (new_state_b, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_b,
        transport,
        SigningKeyPair::from_seed(DEV_B_SEED),
        fix.dev_b_id,
        fix.vault_id,
    )
    .await;
    state_b = new_state_b;
    result.expect("sync B op1");

    // A pulls op1 back so its cursor is a real op hash. Without this A's
    // cursor would be None and the raced pull would be a full fetch, not the
    // cursored pull this test is about.
    let transport = fix.transport(&relay, token_a.clone()).await;
    let (new_state_a, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
    )
    .await;
    state_a = new_state_a;
    result.expect("A advances its cursor");
    assert!(state_a.last_pull_cursor().is_some(), "A must hold a cursor");

    // B creates op2 (child of op1) but has not synced it yet.
    let op2 = make_op(
        &dev_b,
        vec![op1_hash],
        2,
        &now(),
        random::array().expect("item"),
    );
    let op2_hash = op2.hash().expect("hash");
    state_b.enqueue(op2);

    // B's sync machinery, to be run once inside A's pull.
    let b_registry = fix.registry.clone();
    let b_vault = fix.vault_id;
    let b_dev = fix.dev_b_id;
    let b_transport = fix.transport(&relay, token_b).await;
    let other_sync = move || {
        let mut state_b = state_b;
        let mut transport = b_transport;
        let engine = SyncEngine::new(b_registry);
        let key = SigningKeyPair::from_seed(DEV_B_SEED);
        engine
            .sync(b_vault, &mut state_b, &mut transport, &key, b_dev, now())
            .expect("B mid-pull sync");
    };

    // A syncs through the race wrapper.
    let pulls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let cursors = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let inner = fix.transport(&relay, token_a).await;
    let racing = RacePushTransport {
        inner,
        other: Some(Box::new(other_sync)),
        pulls: pulls.clone(),
        cursors: cursors.clone(),
    };
    let registry = fix.registry.clone();
    let vault_id = fix.vault_id;
    let dev_a_id = fix.dev_a_id;
    let (new_state_a, result) = tokio::task::spawn_blocking(move || {
        let mut racing = racing;
        let mut state_a = state_a;
        let engine = SyncEngine::new(registry);
        let key = SigningKeyPair::from_seed(DEV_A_SEED);
        let result = engine.sync(vault_id, &mut state_a, &mut racing, &key, dev_a_id, now());
        (state_a, result)
    })
    .await
    .expect("join");
    state_a = new_state_a;
    result.expect("A syncs through the race");

    assert!(state_a.dag().has(&op2_hash), "A must end with B's op");
    assert_eq!(
        pulls.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "one raced pull plus one re-pull from the same cursor"
    );
    let cursors = cursors.lock().expect("lock");
    assert!(
        cursors.iter().all(|c| c.is_some()),
        "no full re-fetch (cursor=None) may happen: {cursors:?}"
    );
    assert_eq!(cursors[0], cursors[1], "the re-pull uses the same cursor");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn push_during_pull_with_no_cursor_retries_once_within_budget() {
    // A.2 with no cursor: a FRESH device state (empty DAG, no cursor, no
    // pin — like a reinstall or a restored backup) pulls while another
    // device pushes between the ops read and the head read. "Pull once more
    // from the current cursor" is a full fetch here, so it must spend the
    // single A.1 budget: exactly one retry, then success — not an error and
    // not an unbounded re-fetch loop.
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token_a = fix.account.login(&relay).await;
    let token_b = fix
        .account
        .login_as_device(&relay, &fix.dev_b_id)
        .await
        .expect("login B");
    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };
    let dev_b = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_b_id,
        key: &fix.dev_b_key,
    };

    // Both devices share op1.
    let op1 = make_op(&dev_a, vec![], 1, &now(), random::array().expect("item"));
    let op1_hash = op1.hash().expect("hash");
    let mut state_a = VaultSyncState::new(fix.vault_id);
    state_a.enqueue(op1);
    let transport = fix.transport(&relay, token_a.clone()).await;
    let (_state_a, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
    )
    .await;
    result.expect("sync A op1");
    let mut state_b = VaultSyncState::new(fix.vault_id);
    let transport = fix.transport(&relay, token_b.clone()).await;
    let (new_state_b, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_b,
        transport,
        SigningKeyPair::from_seed(DEV_B_SEED),
        fix.dev_b_id,
        fix.vault_id,
    )
    .await;
    state_b = new_state_b;
    result.expect("sync B op1");

    // B creates op2 (child of op1) but has not synced it yet.
    let op2 = make_op(
        &dev_b,
        vec![op1_hash],
        2,
        &now(),
        random::array().expect("item"),
    );
    let op2_hash = op2.hash().expect("hash");
    state_b.enqueue(op2);

    // B's sync machinery, to be run once inside the fresh device's pull.
    let b_registry = fix.registry.clone();
    let b_vault = fix.vault_id;
    let b_dev = fix.dev_b_id;
    let b_transport = fix.transport(&relay, token_b).await;
    let other_sync = move || {
        let mut state_b = state_b;
        let mut transport = b_transport;
        let engine = SyncEngine::new(b_registry);
        let key = SigningKeyPair::from_seed(DEV_B_SEED);
        engine
            .sync(b_vault, &mut state_b, &mut transport, &key, b_dev, now())
            .expect("B mid-pull sync");
    };

    // A fresh state for device A: no DAG, no cursor, no pin.
    let fresh = VaultSyncState::new(fix.vault_id);
    let pulls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let cursors = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let inner = fix.transport(&relay, token_a).await;
    let racing = RacePushTransport {
        inner,
        other: Some(Box::new(other_sync)),
        pulls: pulls.clone(),
        cursors: cursors.clone(),
    };
    let registry = fix.registry.clone();
    let vault_id = fix.vault_id;
    let dev_a_id = fix.dev_a_id;
    let (new_state, result) = tokio::task::spawn_blocking(move || {
        let mut racing = racing;
        let mut state = fresh;
        let engine = SyncEngine::new(registry);
        let key = SigningKeyPair::from_seed(DEV_A_SEED);
        let result = engine.sync(vault_id, &mut state, &mut racing, &key, dev_a_id, now());
        (state, result)
    })
    .await
    .expect("join");
    result.expect("fresh device syncs through the race");
    assert!(new_state.dag().has(&op1_hash), "fresh device missed op1");
    assert!(new_state.dag().has(&op2_hash), "fresh device missed B's op");
    assert_eq!(
        pulls.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "one raced pull plus exactly one budgeted retry"
    );
    let cursors = cursors.lock().expect("lock");
    assert!(
        cursors.iter().all(|c| c.is_none()),
        "with no cursor both pulls are full fetches: {cursors:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_low_lamport_ops_large_vault_converge_with_one_refetch() {
    // A.1/A.2 large-vault coverage: a vault spanning several pulls, B offline
    // at lamport 400 while A advances to 500, then B pushes lamport-401/402
    // ops that sort before A's cursor. A's cursored pull misses them; the
    // engine recovers with exactly ONE full re-fetch and converges.
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token_a = fix.account.login(&relay).await;
    let token_b = fix
        .account
        .login_as_device(&relay, &fix.dev_b_id)
        .await
        .expect("login B");
    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };
    let dev_b = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_b_id,
        key: &fix.dev_b_key,
    };

    // A creates 400 ops (≈8 MB), syncs twice (cursor at the tip).
    let ops400 = make_sized_chain(&dev_a, 400, 19 * 1024, &now());
    let mut state_a = VaultSyncState::new(fix.vault_id);
    for op in ops400 {
        state_a.enqueue(op);
    }
    for _ in 0..2 {
        let transport = fix.transport(&relay, token_a.clone()).await;
        let (new_state_a, result) = run_sync(
            SyncEngine::new(fix.registry.clone()),
            state_a,
            transport,
            SigningKeyPair::from_seed(DEV_A_SEED),
            fix.dev_a_id,
            fix.vault_id,
        )
        .await;
        state_a = new_state_a;
        result.expect("sync A 400");
    }
    // B pulls everything (cursor at 400).
    let mut state_b = VaultSyncState::new(fix.vault_id);
    let transport = fix.transport(&relay, token_b.clone()).await;
    let (new_state_b, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_b,
        transport,
        SigningKeyPair::from_seed(DEV_B_SEED),
        fix.dev_b_id,
        fix.vault_id,
    )
    .await;
    state_b = new_state_b;
    result.expect("sync B 400");
    let b_tip = state_b.dag().heads()[0];

    // A advances to 500 and moves its cursor there.
    let mut parents = vec![b_tip];
    for lamport in 401u64..501 {
        let op = make_op(
            &dev_a,
            parents.clone(),
            lamport,
            &now(),
            random::array().expect("item"),
        );
        parents = vec![op.hash().expect("hash")];
        state_a.enqueue(op);
    }
    for _ in 0..2 {
        let transport = fix.transport(&relay, token_a.clone()).await;
        let (new_state_a, result) = run_sync(
            SyncEngine::new(fix.registry.clone()),
            state_a,
            transport,
            SigningKeyPair::from_seed(DEV_A_SEED),
            fix.dev_a_id,
            fix.vault_id,
        )
        .await;
        state_a = new_state_a;
        result.expect("sync A 500");
    }
    assert_eq!(state_a.dag().lamport_max(), 500);

    // B (still at 400) creates late ops with lamport 401/402 — they sort
    // before A's cursor at 500.
    let late1 = make_op(
        &dev_b,
        vec![b_tip],
        401,
        &now(),
        random::array().expect("item"),
    );
    let late1_hash = late1.hash().expect("hash");
    let late2 = make_op(
        &dev_b,
        vec![late1_hash],
        402,
        &now(),
        random::array().expect("item"),
    );
    let late2_hash = late2.hash().expect("hash");
    state_b.enqueue(late1);
    state_b.enqueue(late2);
    let transport = fix.transport(&relay, token_b).await;
    let (new_state_b, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_b,
        transport,
        SigningKeyPair::from_seed(DEV_B_SEED),
        fix.dev_b_id,
        fix.vault_id,
    )
    .await;
    state_b = new_state_b;
    result.expect("sync B late ops");

    // A syncs through a cursor-recording wrapper.
    let cursors = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let inner = fix.transport(&relay, token_a).await;
    let recording = RacePushTransport {
        inner,
        other: None,
        pulls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        cursors: cursors.clone(),
    };
    let registry = fix.registry.clone();
    let vault_id = fix.vault_id;
    let dev_a_id = fix.dev_a_id;
    let (new_state_a, result) = tokio::task::spawn_blocking(move || {
        let mut recording = recording;
        let mut state_a = state_a;
        let engine = SyncEngine::new(registry);
        let key = SigningKeyPair::from_seed(DEV_A_SEED);
        let result = engine.sync(
            vault_id,
            &mut state_a,
            &mut recording,
            &key,
            dev_a_id,
            now(),
        );
        (state_a, result)
    })
    .await
    .expect("join");
    state_a = new_state_a;
    result.expect("A recovers the late ops");

    assert!(
        state_a.dag().has(&late1_hash),
        "A missed the lamport-401 op"
    );
    assert!(
        state_a.dag().has(&late2_hash),
        "A missed the lamport-402 op"
    );
    let cursors = cursors.lock().expect("lock");
    let none_pulls = cursors.iter().filter(|c| c.is_none()).count();
    assert_eq!(
        none_pulls, 1,
        "exactly one full re-fetch may happen in the whole sync: {cursors:?}"
    );
    assert!(cursors.len() <= 8, "bounded pulls: {cursors:?}");
    let heads_a = state_a.dag().heads();
    let heads_b = state_b.dag().heads();
    let set_a = state_a.dag().reachable_from(&heads_a).expect("reach A");
    let set_b = state_b.dag().reachable_from(&heads_b).expect("reach B");
    assert_eq!(set_a, set_b, "identical history on both devices");
    assert_eq!(set_a.len(), 502, "400 + 100 + 2 ops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_low_lamport_op_with_push_during_pull_converges_with_one_refetch() {
    // A.2 combined scenario: a LARGE vault (700 sized ops, genuinely
    // spanning several pull calls), a late low-lamport op from an offline
    // device, AND that device pushing while A is mid-pull. The raced pull
    // reads the head after B's push, so it names B's late tip; the re-pull
    // from the same cursor still misses the late ops (they sort before the
    // cursor), so exactly ONE full re-fetch must recover them and both
    // devices must converge on identical history.
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token_a = fix.account.login(&relay).await;
    let token_b = fix
        .account
        .login_as_device(&relay, &fix.dev_b_id)
        .await
        .expect("login B");
    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };
    let dev_b = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_b_id,
        key: &fix.dev_b_key,
    };

    // A creates 400 sized ops (≈8 MB), syncs twice (cursor at the tip).
    let ops400 = make_sized_chain(&dev_a, 400, 19 * 1024, &now());
    let mut state_a = VaultSyncState::new(fix.vault_id);
    for op in ops400 {
        state_a.enqueue(op);
    }
    for _ in 0..2 {
        let transport = fix.transport(&relay, token_a.clone()).await;
        let (new_state_a, result) = run_sync(
            SyncEngine::new(fix.registry.clone()),
            state_a,
            transport,
            SigningKeyPair::from_seed(DEV_A_SEED),
            fix.dev_a_id,
            fix.vault_id,
        )
        .await;
        state_a = new_state_a;
        result.expect("sync A 400");
    }
    // B pulls everything (cursor at 400).
    let mut state_b = VaultSyncState::new(fix.vault_id);
    let transport = fix.transport(&relay, token_b.clone()).await;
    let (new_state_b, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_b,
        transport,
        SigningKeyPair::from_seed(DEV_B_SEED),
        fix.dev_b_id,
        fix.vault_id,
    )
    .await;
    state_b = new_state_b;
    result.expect("sync B 400");
    let b_tip = state_b.dag().heads()[0];

    // A advances to 700 with more sized ops and moves its cursor there.
    let payload = vec![0x42u8; 19 * 1024];
    let mut parents = vec![b_tip];
    for lamport in 401u64..701 {
        let item_id: [u8; 16] = random::array().expect("item_id");
        let envelope = Op::seal_payload(
            dev_a.vk,
            &dev_a.vault_id,
            &item_id,
            OpKind::Create,
            &payload,
        )
        .expect("seal");
        let op = Op::new(
            dev_a.vault_id,
            random::array().expect("op_id"),
            parents.clone(),
            lamport,
            dev_a.id,
            now(),
            OpKind::Create,
            Some(item_id),
            envelope,
            studge_core::crypto::keys::vault_key_id(dev_a.vk, &dev_a.vault_id),
        )
        .expect("op")
        .sign(dev_a.key)
        .expect("sign");
        parents = vec![op.hash().expect("hash")];
        state_a.enqueue(op);
    }
    for _ in 0..2 {
        let transport = fix.transport(&relay, token_a.clone()).await;
        let (new_state_a, result) = run_sync(
            SyncEngine::new(fix.registry.clone()),
            state_a,
            transport,
            SigningKeyPair::from_seed(DEV_A_SEED),
            fix.dev_a_id,
            fix.vault_id,
        )
        .await;
        state_a = new_state_a;
        result.expect("sync A 700");
    }
    assert_eq!(state_a.dag().lamport_max(), 700);

    // B (offline until now) creates late ops at lamport 401/402 — they sort
    // before A's cursor at lamport 700.
    let late1 = make_op(
        &dev_b,
        vec![b_tip],
        401,
        &now(),
        random::array().expect("item"),
    );
    let late1_hash = late1.hash().expect("hash");
    let late2 = make_op(
        &dev_b,
        vec![late1_hash],
        402,
        &now(),
        random::array().expect("item"),
    );
    let late2_hash = late2.hash().expect("hash");
    state_b.enqueue(late1);
    state_b.enqueue(late2);

    // B's sync machinery, run once inside A's first pull: B pulls A's ops,
    // pushes the late ops and publishes a head naming both tips.
    let b_registry = fix.registry.clone();
    let b_vault = fix.vault_id;
    let b_dev = fix.dev_b_id;
    let b_transport = fix.transport(&relay, token_b).await;
    let other_sync = move || {
        let mut state_b = state_b;
        let mut transport = b_transport;
        let engine = SyncEngine::new(b_registry);
        let key = SigningKeyPair::from_seed(DEV_B_SEED);
        engine
            .sync(b_vault, &mut state_b, &mut transport, &key, b_dev, now())
            .expect("B mid-pull sync");
    };

    // A syncs through the race wrapper.
    let pulls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let cursors = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let inner = fix.transport(&relay, token_a).await;
    let racing = RacePushTransport {
        inner,
        other: Some(Box::new(other_sync)),
        pulls: pulls.clone(),
        cursors: cursors.clone(),
    };
    let registry = fix.registry.clone();
    let vault_id = fix.vault_id;
    let dev_a_id = fix.dev_a_id;
    let (new_state_a, result) = tokio::task::spawn_blocking(move || {
        let mut racing = racing;
        let mut state_a = state_a;
        let engine = SyncEngine::new(registry);
        let key = SigningKeyPair::from_seed(DEV_A_SEED);
        let result = engine.sync(vault_id, &mut state_a, &mut racing, &key, dev_a_id, now());
        (state_a, result)
    })
    .await
    .expect("join");
    state_a = new_state_a;
    result.expect("A recovers the late ops through the race");

    assert!(
        state_a.dag().has(&late1_hash),
        "A missed the lamport-401 op"
    );
    assert!(
        state_a.dag().has(&late2_hash),
        "A missed the lamport-402 op"
    );
    let cursors = cursors.lock().expect("lock");
    let none_pulls = cursors.iter().filter(|c| c.is_none()).count();
    assert_eq!(
        none_pulls, 1,
        "exactly one full re-fetch may happen in the whole sync: {cursors:?}"
    );
    assert!(cursors.len() <= 8, "bounded pulls: {cursors:?}");
    let heads_a = state_a.dag().heads();
    let set_a = state_a.dag().reachable_from(&heads_a).expect("reach A");
    assert_eq!(set_a.len(), 702, "700 + 2 late ops");
}

/// Rewrites every cursored pull to a bogus cursor (the relay does not know
/// it), passes cursor=None through, and counts cursor-less pulls.
struct BogusCursorTransport {
    inner: HttpRelayTransport,
    bogus: [u8; 32],
    none_pulls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// When set, every pull's head is replaced with this older head.
    serve_head: Option<VaultHead>,
    saved_head: Option<VaultHead>,
}

impl Transport for BogusCursorTransport {
    fn push(&mut self, vault_id: [u8; 16], ops: &[StoredOp]) -> Result<usize, SyncError> {
        self.inner.push(vault_id, ops)
    }
    fn pull(
        &mut self,
        vault_id: [u8; 16],
        cursor: Option<[u8; 32]>,
    ) -> Result<studge_core::sync::transport::VaultOps, SyncError> {
        let effective = match cursor {
            Some(_) => Some(self.bogus),
            None => {
                self.none_pulls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                None
            }
        };
        let mut remote = self.inner.pull(vault_id, effective)?;
        if self.saved_head.is_none() {
            self.saved_head = remote.head.clone();
        }
        if let Some(h) = &self.serve_head {
            remote.head = Some(h.clone());
        }
        Ok(remote)
    }
    fn put_head(
        &mut self,
        vault_id: [u8; 16],
        head: &VaultHead,
        expected_hash: [u8; 32],
    ) -> Result<(), SyncError> {
        self.inner.put_head(vault_id, head, expected_hash)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_cursor_has_specific_code_and_engine_retries_once() {
    // A.4a: the relay answers a specific code for an unknown cursor.
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token = fix.account.login(&relay).await;
    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };
    let ops = make_chain(&dev_a, 3, &now());
    let mut state_a = VaultSyncState::new(fix.vault_id);
    for op in ops {
        state_a.enqueue(op);
    }
    let transport = fix.transport(&relay, token.clone()).await;
    let (new_state_a, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
    )
    .await;
    state_a = new_state_a;
    result.expect("initial sync");

    let bogus = [0xEEu8; 32];
    let resp = relay
        .client()
        .get(relay.url(&format!(
            "/v1/vaults/{}/ops?limit=100&since={}",
            helpers::hex_id(&fix.vault_id),
            helpers::hex(&bogus)
        )))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .expect("get");
    assert_eq!(resp.status().as_u16(), 400);
    let body: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(
        body.get("error").and_then(|e| e.as_str()),
        Some("unknown_cursor"),
        "specific error code for an unknown cursor: {body}"
    );

    // A.4b: the engine retries once without a cursor and syncs.
    let none_pulls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let inner = fix.transport(&relay, token).await;
    let bogus_transport = BogusCursorTransport {
        inner,
        bogus,
        none_pulls: none_pulls.clone(),
        serve_head: None,
        saved_head: None,
    };
    state_a.enqueue(make_op(
        &dev_a,
        state_a.dag().heads(),
        state_a.dag().lamport_max() + 1,
        &now(),
        random::array().expect("item"),
    ));
    let registry = fix.registry.clone();
    let vault_id = fix.vault_id;
    let dev_a_id = fix.dev_a_id;
    let (new_state_a, result) = tokio::task::spawn_blocking(move || {
        let mut t = bogus_transport;
        let mut state_a = state_a;
        let engine = SyncEngine::new(registry);
        let key = SigningKeyPair::from_seed(DEV_A_SEED);
        let result = engine.sync(vault_id, &mut state_a, &mut t, &key, dev_a_id, now());
        (state_a, result)
    })
    .await
    .expect("join");
    state_a = new_state_a;
    let result = result.expect("sync recovers from an unknown cursor");
    assert_eq!(result.pushed, 1);
    assert_eq!(
        none_pulls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "exactly one cursor-less retry"
    );

    // A.4c: after the cursor-less retry, the normal head checks report a
    // rollback when the relay serves an older head than the pin.
    let saved_head = {
        // Re-run a sync through a wrapper that records the first head seen.
        let inner = fix.transport(&relay, fix.account.login(&relay).await).await;
        let probe = BogusCursorTransport {
            inner,
            bogus,
            none_pulls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            serve_head: None,
            saved_head: None,
        };
        // Pull once to capture the current head. The blocking transport must
        // be built and dropped outside the async context (spawn_blocking),
        // otherwise dropping its runtime panics.
        let vault_id = fix.vault_id;
        let remote = tokio::task::spawn_blocking(move || {
            let mut probe = probe;
            probe.pull(vault_id, None).expect("probe pull")
        })
        .await
        .expect("join");
        remote.head.expect("head")
    };
    // Advance the vault so the saved head is now older than the pin.
    state_a.enqueue(make_op(
        &dev_a,
        state_a.dag().heads(),
        state_a.dag().lamport_max() + 1,
        &now(),
        random::array().expect("item"),
    ));
    let transport = fix.transport(&relay, fix.account.login(&relay).await).await;
    let (new_state_a, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
    )
    .await;
    state_a = new_state_a;
    result.expect("advance past the saved head");

    let inner = fix.transport(&relay, fix.account.login(&relay).await).await;
    let old_head_transport = BogusCursorTransport {
        inner,
        bogus,
        none_pulls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        serve_head: Some(saved_head),
        saved_head: None,
    };
    let registry = fix.registry.clone();
    let vault_id = fix.vault_id;
    let dev_a_id = fix.dev_a_id;
    let (_state_a, result) = tokio::task::spawn_blocking(move || {
        let mut t = old_head_transport;
        let mut state_a = state_a;
        let engine = SyncEngine::new(registry);
        let key = SigningKeyPair::from_seed(DEV_A_SEED);
        let result = engine.sync(vault_id, &mut state_a, &mut t, &key, dev_a_id, now());
        (state_a, result)
    })
    .await
    .expect("join");
    match result {
        Err(SyncError::RollbackDetected) => {}
        other => panic!("expected RollbackDetected after the cursor-less retry, got {other:?}"),
    }
}

/// Raw server that sends exactly cap+2 bytes of chunked body and then holds
/// the connection open without sending more. A client with a bounded read
/// returns the size-limit error immediately; a client that reads further
/// blocks until the timeout.
fn spawn_raw_cap_plus_two_hold_server() -> String {
    use std::io::{Read, Write};
    const CAP: usize = 8 * 1024 * 1024;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { return };
            let mut buf = [0u8; 8192];
            let mut req = Vec::new();
            loop {
                match sock.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        req.extend_from_slice(&buf[..n]);
                        if req.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            if sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .is_err()
            {
                continue;
            }
            // One chunk of CAP+2 bytes, then hold the connection open.
            let data = vec![0xAB; CAP + 2];
            if sock
                .write_all(format!("{:x}\r\n", CAP + 2).as_bytes())
                .is_err()
                || sock.write_all(&data).is_err()
                || sock.write_all(b"\r\n").is_err()
            {
                continue;
            }
            // Hold: read until the client closes (or errors).
            loop {
                match sock.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    });
    format!("http://{addr}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chunked_cap_plus_two_held_open_returns_size_limit_not_timeout() {
    // A.5: the server sends exactly cap+2 bytes and then sends nothing more,
    // keeping the connection open. The client must return the size-limit
    // error immediately — not block until the timeout. This is exact: a
    // client whose bound were loosened (e.g. reading 90 MiB) would block
    // here and fail with a timeout error instead.
    let base = spawn_raw_cap_plus_two_hold_server();
    let transport = build_blocking(move || {
        HttpRelayTransport::new_localhost_dev(base, "t").expect("transport")
    })
    .await;
    let vault_id = random::array().expect("vault");
    let result = pull_ops(transport, vault_id).await;
    assert!(
        matches!(&result, Err(SyncError::Io(m)) if m.contains("size limit")),
        "expected the size-limit error, not a timeout: {result:?}"
    );
}

/// Wraps the HTTP transport and shifts the reported server time (S2-B.4).
struct SkewedClockTransport {
    inner: HttpRelayTransport,
    skew_seconds: i64,
}

impl Transport for SkewedClockTransport {
    fn push(&mut self, vault_id: [u8; 16], ops: &[StoredOp]) -> Result<usize, SyncError> {
        self.inner.push(vault_id, ops)
    }
    fn pull(
        &mut self,
        vault_id: [u8; 16],
        cursor: Option<[u8; 32]>,
    ) -> Result<studge_core::sync::transport::VaultOps, SyncError> {
        self.inner.pull(vault_id, cursor)
    }
    fn put_head(
        &mut self,
        vault_id: [u8; 16],
        head: &VaultHead,
        expected_hash: [u8; 32],
    ) -> Result<(), SyncError> {
        self.inner.put_head(vault_id, head, expected_hash)
    }
    fn server_time(&self) -> Option<Timestamp> {
        self.inner.server_time().map(|t| {
            Timestamp::from_unix_seconds(t.unix_seconds() + self.skew_seconds).expect("shifted")
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_date_header_reaches_the_clock_warning() {
    // S2-B.4 end to end: the in-process relay sends a Date header, the
    // transport parses it, and the engine warns only when the clocks
    // disagree by more than 5 minutes. The warning is advisory: the sync
    // itself succeeds either way.
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token = fix.account.login(&relay).await;
    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };

    // The transport records the relay's Date header from the first response.
    // The blocking transport is used and dropped inside spawn_blocking.
    let vault_id = fix.vault_id;
    let server_time = {
        let mut transport = fix.transport(&relay, token.clone()).await;
        tokio::task::spawn_blocking(move || {
            assert!(transport.server_time().is_none(), "no request yet");
            let empty = transport.pull(vault_id, None).expect("empty pull");
            assert!(empty.ops.is_empty());
            transport.server_time()
        })
        .await
        .expect("join")
    }
    .expect("Date header parsed");
    let skew = (now().unix_seconds() - server_time.unix_seconds()).unsigned_abs();
    assert!(
        skew < 60,
        "relay clock should agree with ours, skew {skew}s"
    );

    // A sync through the real transport reports no warning when clocks agree.
    let op = make_op(&dev_a, vec![], 1, &now(), random::array().expect("item"));
    let mut state_a = VaultSyncState::new(fix.vault_id);
    state_a.enqueue(op);
    let transport = fix.transport(&relay, token.clone()).await;
    let (_state_a, result) = run_sync(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
    )
    .await;
    let result = result.expect("sync");
    assert!(!result.clock_skew_warning, "clocks agree: no warning");

    // A transport reporting a skewed clock produces the warning, and the
    // sync still succeeds (advisory only, no date is changed).
    let mut skewed = SkewedClockTransport {
        inner: fix.transport(&relay, token).await,
        skew_seconds: 3600,
    };
    let mut state_b = VaultSyncState::new(fix.vault_id);
    let registry = fix.registry.clone();
    let vault_id = fix.vault_id;
    let dev_a_id = fix.dev_a_id;
    let result = tokio::task::spawn_blocking(move || {
        let engine = SyncEngine::new(registry);
        let key = SigningKeyPair::from_seed(DEV_A_SEED);
        engine.sync(vault_id, &mut state_b, &mut skewed, &key, dev_a_id, now())
    })
    .await
    .expect("join")
    .expect("sync succeeds despite the warning");
    assert!(result.clock_skew_warning, "one hour of skew must warn");
}

// ── S2 step B.5/B.6: clock behaviour ────────────────────────────────────────

fn at_unix(seconds: i64) -> Timestamp {
    Timestamp::from_unix_seconds(seconds).expect("timestamp")
}

/// Sync with a caller-chosen `now` (the device's clock), unlike run_sync
/// which always uses the real clock.
async fn run_sync_at(
    engine: SyncEngine,
    mut state: VaultSyncState,
    mut transport: HttpRelayTransport,
    signing_key: SigningKeyPair,
    device_id: [u8; 16],
    vault_id: [u8; 16],
    at: Timestamp,
) -> (VaultSyncState, Result<SyncResult, SyncError>) {
    tokio::task::spawn_blocking(move || {
        let result = engine.sync(
            vault_id,
            &mut state,
            &mut transport,
            &signing_key,
            device_id,
            at,
        );
        (state, result)
    })
    .await
    .expect("join")
}

/// Raw push of pre-encoded ops; returns (status, JSON body).
async fn raw_push(
    relay: &Relay,
    token: &str,
    vault_id: [u8; 16],
    ops: &[StoredOp],
) -> (u16, serde_json::Value) {
    let value = ciborium::value::Value::Array(
        ops.iter()
            .map(|op| ciborium::value::Value::Bytes(op.to_cbor().expect("cbor")))
            .collect(),
    );
    let mut body = Vec::new();
    ciborium::ser::into_writer(&value, &mut body).expect("encode");
    let resp = relay
        .client()
        .post(relay.url(&format!("/v1/vaults/{}/ops", helpers::hex_id(&vault_id))))
        .bearer_auth(token)
        .header("content-type", "application/cbor")
        .body(body)
        .send()
        .await
        .expect("push");
    let status = resp.status().as_u16();
    let json = resp.json().await.expect("json");
    (status, json)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn future_dated_push_is_refused_with_code_and_hashes() {
    // S2-B.5 relay side: a batch containing ops dated more than 24 h ahead
    // is refused whole (400) with the specific code and exactly the refused
    // op hashes named — so the client can hold back those ops and their
    // dependents while syncing the healthy ones.
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token = fix.account.login(&relay).await;
    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };
    let real = now();
    let fast = at_unix(real.unix_seconds() + 25 * 3600);
    let op_ok = make_op(&dev_a, vec![], 1, &real, random::array().expect("item"));
    let op_ok_hash = op_ok.hash().expect("h");
    let op_fast = make_op(
        &dev_a,
        vec![op_ok_hash],
        2,
        &fast,
        random::array().expect("item"),
    );
    let op_fast_hash = op_fast.hash().expect("h");
    let op_fast2 = make_op(
        &dev_a,
        vec![op_ok_hash],
        2,
        &fast,
        random::array().expect("item"),
    );
    let op_fast2_hash = op_fast2.hash().expect("h");

    // A healthy batch is still accepted.
    let (status, body) = raw_push(&relay, &token, fix.vault_id, &[op_ok]).await;
    assert_eq!(status, 200, "healthy push accepted: {body}");
    assert_eq!(body["accepted"], 1);

    // A batch of only future-dated ops: refused, both hashes named.
    let (status, body) = raw_push(&relay, &token, fix.vault_id, &[op_fast, op_fast2]).await;
    assert_eq!(status, 400, "future-dated batch refused: {body}");
    assert_eq!(body["error"], "op_too_far_in_future");
    let named: Vec<&str> = body["ops"]
        .as_array()
        .expect("ops array")
        .iter()
        .map(|v| v.as_str().expect("hex"))
        .collect();
    assert_eq!(named.len(), 2, "both refused ops named: {named:?}");
    assert!(named.contains(&helpers::hex(&op_fast_hash).as_str()));
    assert!(named.contains(&helpers::hex(&op_fast2_hash).as_str()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fast_clock_holds_ops_then_rebuild_resyncs() {
    // S2-B.5 + B.6 (25 h fast): a device whose clock jumps 25 h ahead must
    // not lose edits and must not block healthy ops; dependents of held ops
    // are blocked too; after the clock is corrected the held ops are
    // rebuilt (same contents, new ids/dates/signatures) and everything
    // converges on identical history.
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token_a = fix.account.login(&relay).await;
    let token_b = fix
        .account
        .login_as_device(&relay, &fix.dev_b_id)
        .await
        .expect("login B");
    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };
    let real = now();
    let fast = at_unix(real.unix_seconds() + 25 * 3600);

    // A creates op1 with a CORRECT date but does not sync yet; the clock
    // then jumps and A creates op2 (child of op1) with the wrong date.
    let op1 = make_op(&dev_a, vec![], 1, &real, random::array().expect("item"));
    let op1_hash = op1.hash().expect("h");
    let op2 = make_op(
        &dev_a,
        vec![op1_hash],
        2,
        &fast,
        random::array().expect("item"),
    );
    let op2_hash = op2.hash().expect("h");
    let mut state_a = VaultSyncState::new(fix.vault_id);
    state_a.enqueue(op1);
    state_a.enqueue(op2);
    let transport = fix.transport(&relay, token_a.clone()).await;
    let (new_state_a, result) = run_sync_at(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
        fast.clone(),
    )
    .await;
    state_a = new_state_a;
    let result = result.expect("sync succeeds with held ops");
    assert_eq!(result.pushed, 1, "the healthy op syncs despite the refusal");
    assert_eq!(result.clock_held, 1, "the future-dated op is held");
    assert!(result.clock_skew_warning, "25 h of skew warns");
    assert_eq!(state_a.clock_held().len(), 1);
    assert_eq!(state_a.clock_held()[0].hash().expect("h"), op2_hash);
    // Both ops remain readable locally.
    assert!(state_a.dag().has(&op1_hash));
    assert!(state_a.dag().has(&op2_hash));

    // B sees the healthy op but not the held one.
    let mut state_b = VaultSyncState::new(fix.vault_id);
    let transport = fix.transport(&relay, token_b.clone()).await;
    let (new_state_b, result) = run_sync_at(
        SyncEngine::new(fix.registry.clone()),
        state_b,
        transport,
        SigningKeyPair::from_seed(DEV_B_SEED),
        fix.dev_b_id,
        fix.vault_id,
        now(),
    )
    .await;
    state_b = new_state_b;
    result.expect("B syncs");
    assert!(state_b.dag().has(&op1_hash), "B got the healthy op");
    assert!(!state_b.dag().has(&op2_hash), "B must not see the held op");

    // A creates op3 (child of the held op2) while the clock is still wrong:
    // it must be blocked from push — its parent is not on the relay.
    let op3 = make_op(
        &dev_a,
        vec![op2_hash],
        3,
        &fast,
        random::array().expect("item"),
    );
    let op3_hash = op3.hash().expect("h");
    state_a.enqueue(op3);
    let transport = fix.transport(&relay, token_a.clone()).await;
    let (new_state_a, result) = run_sync_at(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
        fast.clone(),
    )
    .await;
    state_a = new_state_a;
    let result = result.expect("sync with blocked dependent");
    assert_eq!(
        result.pushed, 0,
        "nothing pushable while the parent is held"
    );
    assert_eq!(result.clock_held, 2, "op2 and op3 are both held");
    assert!(state_a.dag().has(&op3_hash), "op3 stays readable locally");

    // Clock corrected: rebuild the held ops — same contents, new ids,
    // corrected dates, new signatures, parents remapped.
    let corrected = now();
    let engine = SyncEngine::new(fix.registry.clone());
    let key_a = SigningKeyPair::from_seed(DEV_A_SEED);
    let rebuilt = engine
        .rebuild_clock_held(&mut state_a, &key_a, fix.dev_a_id, corrected.clone())
        .expect("rebuild");
    assert_eq!(rebuilt.rebuilt, 2, "op2 and op3 rebuilt");
    assert!(state_a.clock_held().is_empty());
    assert_eq!(state_a.pending_len(), 2);
    assert!(!state_a.dag().has(&op2_hash), "old op2 replaced");
    assert!(!state_a.dag().has(&op3_hash), "old op3 replaced");
    let pending = state_a.pending();
    assert_eq!(pending.len(), 2);
    let op2r_hash = pending[0].hash().expect("h");
    let op3r_hash = pending[1].hash().expect("h");
    assert_ne!(op2r_hash, op2_hash, "new op id and hash");
    assert_eq!(pending[0].op().lamport(), 2, "lamport preserved");
    assert_eq!(
        pending[0].op().parents(),
        &[op1_hash],
        "clean parent unchanged"
    );
    assert_eq!(
        pending[0].op().created_at().unix_seconds(),
        corrected.unix_seconds(),
        "corrected date"
    );
    assert_eq!(
        pending[1].op().parents(),
        &[op2r_hash],
        "parent remapped to the rebuilt hash"
    );
    assert_eq!(pending[1].op().lamport(), 3);
    assert!(state_a.dag().has(&op2r_hash) && state_a.dag().has(&op3r_hash));

    // The rebuilt ops sync, and B converges on identical history.
    let transport = fix.transport(&relay, token_a).await;
    let (new_state_a, result) = run_sync_at(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
        corrected.clone(),
    )
    .await;
    state_a = new_state_a;
    let result = result.expect("rebuilt ops sync");
    assert_eq!(result.pushed, 2);
    assert_eq!(result.clock_held, 0);
    assert!(!result.clock_skew_warning, "clocks agree again");

    let transport = fix.transport(&relay, token_b).await;
    let (new_state_b, result) = run_sync_at(
        SyncEngine::new(fix.registry.clone()),
        state_b,
        transport,
        SigningKeyPair::from_seed(DEV_B_SEED),
        fix.dev_b_id,
        fix.vault_id,
        now(),
    )
    .await;
    state_b = new_state_b;
    result.expect("B converges");
    let set_a = state_a
        .dag()
        .reachable_from(&state_a.dag().heads())
        .expect("reach A");
    let set_b = state_b
        .dag()
        .reachable_from(&state_b.dag().heads())
        .expect("reach B");
    assert_eq!(set_a, set_b, "identical history after the rebuild");
    assert_eq!(set_a.len(), 3, "op1 + rebuilt op2 + rebuilt op3");
    assert!(
        !set_b.contains(&op2_hash) && !set_b.contains(&op3_hash),
        "the old future-dated hashes never reached B"
    );
}

/// A transport whose push always refuses with an UNKNOWN hash (a lying
/// backend), delegating everything else.
struct LyingRefusalTransport {
    inner: HttpRelayTransport,
}

impl Transport for LyingRefusalTransport {
    fn push(&mut self, _vault_id: [u8; 16], _ops: &[StoredOp]) -> Result<usize, SyncError> {
        Err(SyncError::OpsTooFarInFuture(vec![[0xEEu8; 32]]))
    }
    fn pull(
        &mut self,
        vault_id: [u8; 16],
        cursor: Option<[u8; 32]>,
    ) -> Result<studge_core::sync::transport::VaultOps, SyncError> {
        self.inner.pull(vault_id, cursor)
    }
    fn put_head(
        &mut self,
        vault_id: [u8; 16],
        head: &VaultHead,
        expected_hash: [u8; 32],
    ) -> Result<(), SyncError> {
        self.inner.put_head(vault_id, head, expected_hash)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refusal_naming_unknown_hashes_keeps_ops_queued_and_errors() {
    // S2-B.5 robustness: a backend that names hashes it was never sent must
    // produce a loud error, not a hold-back loop — and no op may be lost.
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token = fix.account.login(&relay).await;
    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };
    let op = make_op(&dev_a, vec![], 1, &now(), random::array().expect("item"));
    let mut state = VaultSyncState::new(fix.vault_id);
    state.enqueue(op);
    let mut lying = LyingRefusalTransport {
        inner: fix.transport(&relay, token).await,
    };
    let registry = fix.registry.clone();
    let vault_id = fix.vault_id;
    let dev_a_id = fix.dev_a_id;
    let (new_state, result) = tokio::task::spawn_blocking(move || {
        let engine = SyncEngine::new(registry);
        let key = SigningKeyPair::from_seed(DEV_A_SEED);
        let result = engine.sync(vault_id, &mut state, &mut lying, &key, dev_a_id, now());
        (state, result)
    })
    .await
    .expect("join");
    match result {
        Err(SyncError::MalformedPayload) => {}
        other => panic!("expected MalformedPayload, got {other:?}"),
    }
    assert_eq!(new_state.pending_len(), 1, "the op stays queued, not lost");
    assert!(new_state.clock_held().is_empty(), "nothing held on a lie");
}

/// S2-B.6 scenario helper: one device with a shifted clock must still sync
/// with zero edits lost, and a second device on the real clock must accept
/// its ops and heads.
async fn check_shifted_clock_sync(shift_seconds: i64) {
    let relay = Relay::start().await;
    let fix = Fixture::new(&relay).await;
    let token_a = fix.account.login(&relay).await;
    let token_b = fix
        .account
        .login_as_device(&relay, &fix.dev_b_id)
        .await
        .expect("login B");
    let dev_a = Device {
        vk: &fix.vk,
        vault_id: fix.vault_id,
        id: fix.dev_a_id,
        key: &fix.dev_a_key,
    };
    let real = now();
    let shifted = at_unix(real.unix_seconds() + shift_seconds);
    let op = make_op(&dev_a, vec![], 1, &shifted, random::array().expect("item"));
    let op_hash = op.hash().expect("h");
    let mut state_a = VaultSyncState::new(fix.vault_id);
    state_a.enqueue(op);
    let transport = fix.transport(&relay, token_a).await;
    let (new_state_a, result) = run_sync_at(
        SyncEngine::new(fix.registry.clone()),
        state_a,
        transport,
        SigningKeyPair::from_seed(DEV_A_SEED),
        fix.dev_a_id,
        fix.vault_id,
        shifted,
    )
    .await;
    state_a = new_state_a;
    let result = result.expect("A syncs with a shifted clock");
    assert_eq!(result.pushed, 1, "the op is accepted by the relay");
    assert_eq!(
        result.clock_held, 0,
        "within the relay's 24 h future limit nothing is held"
    );
    assert_eq!(
        result.clock_skew_warning,
        shift_seconds.unsigned_abs() > 300,
        "the warning tracks the 5-minute rule"
    );

    // B, on the real clock, must accept the shifted op and head (B.1:
    // created_at is advisory — a fast device must not make others reject
    // its ops).
    let mut state_b = VaultSyncState::new(fix.vault_id);
    let transport = fix.transport(&relay, token_b).await;
    let (new_state_b, result) = run_sync_at(
        SyncEngine::new(fix.registry.clone()),
        state_b,
        transport,
        SigningKeyPair::from_seed(DEV_B_SEED),
        fix.dev_b_id,
        fix.vault_id,
        now(),
    )
    .await;
    state_b = new_state_b;
    result.expect("B accepts the shifted op and head");
    assert!(state_b.dag().has(&op_hash), "no edit is lost");
    let set_a = state_a
        .dag()
        .reachable_from(&state_a.dag().heads())
        .expect("reach A");
    let set_b = state_b
        .dag()
        .reachable_from(&state_b.dag().heads())
        .expect("reach B");
    assert_eq!(set_a, set_b, "identical history on both devices");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_ten_minutes_fast_still_syncs() {
    check_shifted_clock_sync(10 * 60).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_two_hours_fast_still_syncs() {
    check_shifted_clock_sync(2 * 3600).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_one_year_behind_still_syncs() {
    check_shifted_clock_sync(-365 * 24 * 3600).await;
}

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
    let written = sent.load(Ordering::SeqCst);
    assert!(
        written < 32 * 1024 * 1024,
        "server wrote {written} bytes before the client refused; the read was not bounded"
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

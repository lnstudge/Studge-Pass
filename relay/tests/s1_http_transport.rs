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
        let Ok((mut sock, _)) = listener.accept() else { return };
        let mut buf = [0u8; 4096];
        let mut req = Vec::new();
        loop {
            match sock.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    req.extend_from_slice(&buf[..n]);
                    if req.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
            }
        }
        if sock
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\nTransfer-Encoding: chunked\r\n\r\n")
            .is_err()
        {
            return;
        }
        let data = vec![0xAB; chunk];
        for _ in 0..chunks {
            if sock.write_all(format!("{chunk:x}\r\n").as_bytes()).is_err()
                || sock.write_all(&data).is_err()
                || sock.write_all(b"\r\n").is_err()
            {
                return;
            }
            sent.fetch_add(chunk, std::sync::atomic::Ordering::SeqCst);
        }
        let _ = sock.write_all(b"0\r\n\r\n");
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
    assert!(HttpRelayTransport::new_localhost_dev("http://127.0.0.1.example.org:8080", "t").is_err());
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

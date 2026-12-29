//! S2 review 1.4: over real HTTP, a rate-limited multi-batch upload reports
//! how many ops were accepted before the 429, and a retry resumes where it
//! stopped. Uses a mock HTTP server (std TcpListener) and the real
//! HttpRelayTransport — no relay process needed.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use studge_core::crypto::keys::VaultKey;
use studge_core::crypto::signing::{SigningKeyPair, Timestamp};
use studge_core::oplog::op::{Op, OpKind, StoredOp};
use studge_sync_transports::HttpRelayTransport;

const VAULT: [u8; 16] = [0x22; 16];
const ITEM: [u8; 16] = [0x33; 16];
const DEVICE: [u8; 16] = [0xD1; 16];

fn make_op(
    i: u8,
    parents: Vec<[u8; 32]>,
    lamport: u64,
    key: &SigningKeyPair,
    vk: &VaultKey,
) -> StoredOp {
    let payload = Op::seal_payload(vk, &VAULT, &ITEM, OpKind::Update, b"x").expect("seal");
    Op::new(
        VAULT,
        [i; 16],
        parents,
        lamport,
        DEVICE,
        Timestamp::parse("2026-11-05T10:00:00Z").expect("ts"),
        OpKind::Update,
        Some(ITEM),
        payload,
        studge_core::crypto::keys::vault_key_id(vk, &VAULT),
    )
    .expect("op")
    .sign(key)
    .expect("sign")
}

/// Reads one HTTP request (headers + body) from the stream.
fn read_request(stream: &mut std::net::TcpStream) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    // Headers, up to \r\n\r\n.
    while !buf.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).expect("read") == 0 {
            break;
        }
        buf.push(byte[0]);
        if buf.len() > 65536 {
            panic!("headers too large");
        }
    }
    let headers = String::from_utf8_lossy(&buf).to_string();
    let content_length: usize = headers
        .lines()
        .find_map(|l| {
            let (name, value) = l.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("content-length") {
                value.trim().parse().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    let mut body = vec![0u8; content_length];
    stream.read_exact(&mut body).expect("body");
    (headers, body)
}

fn respond(stream: &mut std::net::TcpStream, status: &str, extra_headers: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra_headers}Connection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).expect("write");
}

/// A mock relay push endpoint: accepts the first `accept_batches` batches,
/// then answers 429 with Retry-After. Counts ops per batch by decoding the
/// CBOR array body.
fn spawn_mock_relay(accept_batches: usize) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let handle = thread::spawn(move || {
        let mut batch = 0usize;
        for stream in listener.incoming() {
            let mut stream = match stream {
                Ok(s) => s,
                Err(_) => break,
            };
            let (_headers, body) = read_request(&mut stream);
            let ops_in_batch =
                match ciborium::de::from_reader::<ciborium::value::Value, _>(&body[..]) {
                    Ok(ciborium::value::Value::Array(items)) => items.len(),
                    _ => 0,
                };
            batch += 1;
            if batch <= accept_batches {
                respond(
                    &mut stream,
                    "200 OK",
                    "",
                    &format!("{{\"accepted\":{ops_in_batch}}}"),
                );
            } else {
                respond(
                    &mut stream,
                    "429 Too Many Requests",
                    "Retry-After: 60\r\n",
                    "{}",
                );
            }
        }
    });
    (port, handle)
}

#[test]
fn a_rate_limited_upload_reports_partial_acceptance_and_resumes() {
    // 250 ops = 3 batches of at most 100 (MAX_OPS_PER_PUSH). The mock
    // accepts 2 batches (200 ops) and answers 429 on the third.
    let key = SigningKeyPair::from_seed([2u8; 32]);
    let vk = VaultKey::from_bytes([3u8; 32]);
    let mut ops = Vec::new();
    let mut parents = vec![];
    for i in 1..=250u64 {
        let op = make_op(i as u8, parents.clone(), i, &key, &vk);
        parents = vec![op.hash().expect("hash")];
        ops.push(op);
    }

    let (port, _server) = spawn_mock_relay(2);
    let url = format!("http://127.0.0.1:{port}");
    let mut transport =
        HttpRelayTransport::new_localhost_dev(url.as_str(), "test-token").expect("transport");

    // First push: batches 1-2 accepted (200 ops), batch 3 refused with 429.
    use studge_core::sync::Transport;
    let err = transport.push(VAULT, &ops).unwrap_err();
    assert!(
        matches!(
            err,
            studge_core::sync::SyncError::RateLimited {
                retry_after_secs: Some(60)
            }
        ),
        "expected 429 RateLimited, got {err:?}"
    );
    assert_eq!(
        transport.push_accepted(),
        200,
        "the transport reports the ops accepted before the 429"
    );

    // The engine drains those 200; the caller retries the remaining 50
    // after waiting Retry-After. A fresh server that accepts everything:
    // the retry completes.
    let (port2, _server2) = spawn_mock_relay(usize::MAX);
    let url2 = format!("http://127.0.0.1:{port2}");
    let mut transport2 =
        HttpRelayTransport::new_localhost_dev(url2.as_str(), "test-token").expect("transport2");
    let remaining = &ops[200..];
    let accepted = transport2.push(VAULT, remaining).expect("retry completes");
    assert_eq!(accepted, 50, "the retry pushes exactly the remaining ops");
    assert_eq!(transport2.push_accepted(), 50);
}

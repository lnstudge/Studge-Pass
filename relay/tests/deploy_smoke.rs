//! Regression test for the relay deployability fix.
//!
//! This suite spawns the **real `studge-relay` binary** (the other suites
//! build the app in-process, which is exactly why they never caught this):
//! `main.rs` used to serve the router without
//! `into_make_service_with_connect_info`, so every handler that extracts
//! `ConnectInfo` (register, login, invites, recovery) failed the extraction
//! and axum answered **500** for every sign-up and login. A malformed
//! request must instead reach the handler and answer **400**.

use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use reqwest::Client;

/// Kills the child on drop so a failing test never leaves a relay running.
struct RelayChild(Child);

impl Drop for RelayChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A free local port (bind-and-release; the small race is acceptable here).
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral port")
        .local_addr()
        .expect("local addr")
        .port()
}

#[tokio::test]
async fn malformed_register_start_answers_400_not_500() {
    let temp = tempfile::tempdir().expect("tempdir");

    // The KT log key must be exactly 32 bytes (D-1105: the relay refuses to
    // start without it). Patterned test-only key material, written at runtime
    // into a temp dir — no key material is ever committed.
    let kt_key_path = temp.path().join("kt-log-key.bin");
    let key_bytes: Vec<u8> = (0..32u8).collect();
    std::fs::write(&kt_key_path, &key_bytes).expect("write kt log key");

    let port = free_port();
    let child = Command::new(env!("CARGO_BIN_EXE_studge-relay"))
        .env("STUDGE_RELAY_LISTEN", format!("127.0.0.1:{port}"))
        .env("STUDGE_RELAY_DATABASE_PATH", temp.path().join("relay.db"))
        .env(
            "STUDGE_RELAY_SERVER_SETUP_PATH",
            temp.path().join("setup.bin"),
        )
        .env("STUDGE_RELAY_KT_LOG_KEY_PATH", &kt_key_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn studge-relay");
    let _child = RelayChild(child);

    let client = Client::new();
    let base = format!("http://127.0.0.1:{port}");

    // Wait for /health, up to 10 seconds.
    let deadline = Instant::now() + Duration::from_secs(10);
    let healthy = loop {
        if let Ok(resp) = client.get(format!("{base}/health")).send().await {
            if resp.status().is_success() {
                break true;
            }
        }
        if Instant::now() >= deadline {
            break false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(healthy, "relay did not become healthy within 10 s");

    // Well-formed JSON, invalid registration payload: the handler must run
    // and reject it with 400. Without the ConnectInfo service attached, the
    // extractor fails first and the answer is 500.
    let resp = client
        .post(format!("{base}/v1/register/start"))
        .header("content-type", "application/json")
        .body(r#"{"account_id":"aabbccddeeff00112233445566778899","registration_request":"AAAA"}"#)
        .send()
        .await
        .expect("post register/start");
    assert_eq!(
        resp.status().as_u16(),
        400,
        "malformed register/start must answer 400, got {}",
        resp.status()
    );
}

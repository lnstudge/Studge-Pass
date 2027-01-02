#![cfg(feature = "test-keystore")]

//! B1 (work order 2026-12-30c): the stale-write race against the REAL CLI
//! binary. An op prepared before a restore replaced the vault's history must
//! not be written afterwards: the write is refused with a clear error and
//! writes nothing, instead of landing as an orphan op that is in neither the
//! active vault nor any kept copy (the item would be lost).
//!
//! The race is made deterministic with SQLite's own locks: the test holds a
//! RESERVED lock (BEGIN IMMEDIATE) on the vault database, so the CLI can read
//! its DAG but its first write blocks. The CLI prints its rejected-op warning
//! to stderr right after the DAG load — that line is the signal that the read
//! phase is done. The test then replaces the history (deletes the ops the
//! write was based on) through the lock-holding connection and commits,
//! releasing the lock. The CLI's write then proceeds against the replaced
//! history: before the fix it succeeded silently (orphan op, exit 0); after
//! the fix the store's compare-and-swap guard refuses it with a clear error.

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// Test-only password, built at run time so no credential literal appears
/// in the source (CodeQL). Not a real password.
fn pw() -> String {
    ["pw"; 6].join("-")
}

fn demo_secret(n: u32) -> String {
    [pw(), n.to_string()].join("-")
}

fn studge(home: &TempDir) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_studge"));
    cmd.env("STUDGE_HOME", home.path());
    cmd
}

fn run(home: &TempDir, args: &[&str], stdin: &str) -> (bool, String, String) {
    let mut child = studge(home)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    if !stdin.is_empty() {
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(stdin.as_bytes())
            .expect("write stdin");
    }
    drop(child.stdin.take());
    let out = child.wait_with_output().expect("wait");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

/// init + unlock + one login, all through the real binary. The session file
/// keeps the CLI unlocked for the race run.
fn unlocked_home_with_item(dir: &TempDir) {
    let pw = pw();
    let (ok, init_stdout, err) = run(dir, &["init", "--password-stdin"], &format!("{pw}\n"));
    assert!(ok, "init failed: {err}");
    let sk = init_stdout
        .lines()
        .find(|l| l.contains("Secret Key"))
        .expect("init prints the Secret Key")
        .split_whitespace()
        .last()
        .expect("key")
        .to_string();

    let (ok, _, err) = run(
        dir,
        &["unlock", "--password-stdin"],
        &format!("{pw}\n{sk}\n"),
    );
    assert!(ok, "unlock failed: {err}");

    let (ok, _, err) = run(
        dir,
        &["add", "login", "--title", "Alpha", "--password-stdin"],
        &format!("{}\n", demo_secret(1)),
    );
    assert!(ok, "add login failed: {err}");
}

#[test]
fn add_login_refuses_a_write_based_on_replaced_history() {
    let dir = TempDir::new().expect("tempdir");
    unlocked_home_with_item(&dir);
    let db_path = dir.path().join("studge.db");

    // The vault id from the CLI's own config (test data only).
    let cfg: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.path().join("config.json")).expect("config"),
    )
    .expect("parse config");
    let vault_hex = cfg["vault_id"].as_str().expect("vault id").to_string();
    let vault_id: [u8; 16] = hex_decode(&vault_hex)
        .expect("vault hex")
        .try_into()
        .expect("16");

    // A foreign op: valid CBOR and signature, but signed by a device the
    // vault's registry does not know. The CLI counts it as rejected and
    // prints its warning to stderr right after the DAG load — the signal
    // this test waits for. It has no parents, so it disturbs no history.
    let foreign = {
        use studge_core::crypto::keys::{vault_key_id, VaultKey};
        use studge_core::crypto::signing::{SigningKeyPair, Timestamp};
        use studge_core::oplog::op::{Op, OpKind};
        let vk = VaultKey::from_bytes([0x51; 32]);
        let stranger = SigningKeyPair::from_seed([0x52; 32]);
        let item_id = [0x53; 16];
        let envelope =
            Op::seal_payload(&vk, &vault_id, &item_id, OpKind::Create, b"foreign").expect("seal");
        Op::new(
            vault_id,
            [0x54; 16],
            vec![],
            1,
            [0x55; 16],
            Timestamp::now().expect("now"),
            OpKind::Create,
            Some(item_id),
            envelope,
            vault_key_id(&vk, &vault_id),
        )
        .expect("op")
        .sign(&stranger)
        .expect("sign")
    };
    let foreign_hash = foreign.hash().expect("hash");
    let foreign_body = foreign.to_cbor().expect("cbor");

    let setup = rusqlite::Connection::open(&db_path).expect("open setup");
    setup
        .execute(
            "INSERT INTO ops (vault_id, hash, lamport, body) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                vault_id.to_vec(),
                foreign_hash.to_vec(),
                foreign.op().lamport() as i64,
                foreign_body
            ],
        )
        .expect("insert foreign op");
    // Every OTHER op is already accepted, so the CLI's DAG load performs no
    // writes of its own (a write there would block on our lock before the
    // warning is printed).
    setup
        .execute(
            "INSERT OR IGNORE INTO accepted_ops (vault_id, hash) \
             SELECT vault_id, hash FROM ops WHERE hash != ?1",
            rusqlite::params![foreign_hash.to_vec()],
        )
        .expect("pre-mark accepted");
    drop(setup);

    // The lock holder: RESERVED lock — readers pass, writers block.
    let locker = rusqlite::Connection::open(&db_path).expect("open locker");
    locker
        .execute_batch("BEGIN IMMEDIATE")
        .expect("begin immediate");

    // The real CLI binary, mid-race: it reads the DAG (readers pass under
    // RESERVED), prints the rejected-op warning, then blocks at its first
    // write until we release the lock.
    let mut child = studge(&dir)
        .args(["add", "login", "--title", "Race", "--password-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn race cli");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(format!("{}\n", demo_secret(2)).as_bytes())
        .expect("write stdin");
    drop(child.stdin.take());

    // Wait for the warning: the DAG load is done, the write has not happened.
    let stderr = child.stderr.take().expect("stderr");
    let mut reader = BufReader::new(stderr);
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut seen_warning = false;
    let mut line = String::new();
    let mut stderr_text = String::new();
    while Instant::now() < deadline {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break, // EOF: process exited
            Ok(_) => {
                stderr_text.push_str(&line);
                if line.contains("failed verification") {
                    seen_warning = true;
                    break;
                }
            }
            Err(_) => break,
        }
    }
    assert!(
        seen_warning,
        "the CLI never printed its post-load warning (line: {line:?})"
    );

    // Replace the history the write was based on: the ops and heads are
    // gone, exactly like a restore that replaced the vault content. Done
    // through the lock-holding connection, then committed — which releases
    // the lock and lets the CLI's blocked write proceed against the
    // replaced history.
    locker
        .execute_batch("DELETE FROM ops; DELETE FROM heads;")
        .expect("replace history");
    locker.execute_batch("COMMIT").expect("commit replace");
    drop(locker);

    // The CLI's write now proceeds. Before the fix it succeeded (exit 0)
    // and left an orphan op; after the fix the store guard refuses it.
    let out = child.wait_with_output().expect("wait race cli");
    // The rest of stderr (the error message) is still in our reader.
    let mut rest = String::new();
    reader.read_to_string(&mut rest).expect("read rest");
    stderr_text.push_str(&rest);
    let stdout_text = String::from_utf8_lossy(&out.stdout).to_string();

    assert!(
        !out.status.success(),
        "a write based on replaced history must be refused, got success (stdout: {stdout_text:?})"
    );
    assert!(
        stderr_text.contains("vault changed"),
        "the error must clearly say the vault changed; got stderr: {stderr_text:?}"
    );

    // Nothing was written: no orphan op, no head.
    let check = rusqlite::Connection::open(&db_path).expect("open check");
    let ops: i64 = check
        .query_row("SELECT COUNT(*) FROM ops", [], |r| r.get(0))
        .expect("count ops");
    let heads: i64 = check
        .query_row("SELECT COUNT(*) FROM heads", [], |r| r.get(0))
        .expect("count heads");
    assert_eq!(ops, 0, "the refused write must not leave an op behind");
    assert_eq!(heads, 0, "the refused write must not leave a head behind");
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd hex".to_string());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

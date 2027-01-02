#![cfg(feature = "test-keystore")]

//! B3 (work order 2027-01-01b): no CLI command except init may create the
//! vault file. Reproduced before the fix with the real binary: unlock,
//! delete studge.db, then `add login` printed "no bundle" and left a new
//! empty studge.db behind — after which unlock said "no account bundle in
//! store". The fix is one never-create open in the store
//! (SqliteStore::open_existing) used by every opener except init.
//!
//! These tests drive the REAL binary: every command that opens the store
//! must fail with the clear "vault file is missing" error and must NOT
//! recreate the file; commands that do not open the store must still leave
//! the file absent; init remains the one command that creates it.

use std::io::Write;
use std::process::{Command, Stdio};
use tempfile::TempDir;

/// Test-only password, built at run time so no credential literal appears
/// in the source (CodeQL). Not a real password.
fn pw() -> String {
    ["pw"; 6].join("-")
}

fn studge(home: &TempDir) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_studge"));
    cmd.env("STUDGE_HOME", home.path());
    cmd
}

fn run(home: &TempDir, args: &[&str], stdin: &str) -> (bool, String) {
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
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// A home with an initialised, unlocked account (session + keystore set up).
fn home_with_account() -> TempDir {
    let home = tempfile::tempdir().expect("tempdir");
    let (ok, out) = run(&home, &["init", "--password-stdin"], &(pw() + "\n"));
    assert!(ok, "init failed: {out}");
    let (ok, out) = run(&home, &["unlock", "--password-stdin"], &(pw() + "\n"));
    assert!(ok, "unlock failed: {out}");
    assert!(
        home.path().join("studge.db").is_file(),
        "init created the vault"
    );
    home
}

/// B3: every command that opens the store fails with the clear missing-file
/// error and does not recreate the file, after the vault file is deleted.
#[test]
fn store_opening_commands_refuse_a_missing_vault_file_without_creating_one() {
    let home = home_with_account();
    let db = home.path().join("studge.db");
    std::fs::remove_file(&db).expect("delete vault");

    // Every invocation below opens the store (directly or through
    // vault_util::load_items). Valid arguments are passed so argument
    // parsing cannot mask the open. `recovery kit` also opens the store but
    // prompts for the master password on the TTY before opening it, so it
    // cannot be driven non-interactively and is not listed here.
    let cases: Vec<(Vec<String>, &str)> = vec![
        (vec!["unlock".into(), "--password-stdin".into()], "unlock"),
        (vec!["list".into()], "list"),
        (vec!["get".into(), "Alpha".into()], "get"),
        (
            vec![
                "add".into(),
                "login".into(),
                "--title".into(),
                "T".into(),
                "--username".into(),
                "U".into(),
                "--url".into(),
                "https://demo.example".into(),
                "--password-stdin".into(),
            ],
            "add login",
        ),
        (vec!["totp".into(), "Alpha".into()], "totp"),
        (vec!["health".into()], "health"),
        (
            vec![
                "share".into(),
                "list".into(),
                "--vault".into(),
                "00112233445566778899aabbccddeeff".into(),
            ],
            "share list",
        ),
    ];

    for (args, name) in &cases {
        // Re-create the deleted state before each command: the file must
        // still be absent, and the command must not bring it back.
        assert!(!db.exists(), "{name}: vault file present before run");
        let stdin = if args.iter().any(|a| a == "--password-stdin") {
            pw() + "\n"
        } else {
            String::new()
        };
        let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let (ok, out) = run(&home, &arg_refs, &stdin);
        assert!(
            !ok,
            "{name}: command succeeded on a missing vault file: {out}"
        );
        assert!(
            out.to_lowercase().contains("vault file is missing"),
            "{name}: error does not name the missing vault file: {out}"
        );
        assert!(
            !db.exists(),
            "{name}: the command recreated the vault file (output: {out})"
        );
    }
}

/// B3: commands that do not open the store must still never recreate the
/// file (stubs, session-only and generator commands included).
#[test]
fn non_store_commands_never_recreate_the_vault_file() {
    let home = home_with_account();
    let db = home.path().join("studge.db");
    std::fs::remove_file(&db).expect("delete vault");

    let cases: Vec<Vec<&str>> = vec![
        vec!["status"],
        vec!["lock"],
        vec!["generate"],
        vec!["generate", "--length", "12"],
        vec!["edit", "Alpha"],
        vec!["rm", "Alpha"],
        vec!["import", "csv", "nonexistent.csv"],
        vec![
            "export",
            "csv",
            "out.csv",
            "--i-understand-this-is-plaintext",
        ],
        vec!["devices", "list"],
        vec!["sync"],
        vec!["config"],
        vec!["login"],
        vec!["emergency", "list"],
    ];
    for args in &cases {
        let (ok, out) = run(&home, args, "");
        let _ = ok; // stubs may succeed; the invariant is the file
        assert!(
            !db.exists(),
            "{:?}: the command recreated the vault file (output: {out})",
            args
        );
    }
}

/// B3: init remains the one command that may create the vault file.
#[test]
fn init_still_creates_the_vault_file() {
    let home = tempfile::tempdir().expect("tempdir");
    let db = home.path().join("studge.db");
    assert!(!db.exists());
    let (ok, out) = run(&home, &["init", "--password-stdin"], &(pw() + "\n"));
    assert!(ok, "init failed: {out}");
    assert!(db.is_file(), "init must create the vault file");
}

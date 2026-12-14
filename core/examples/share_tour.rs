//! A guided tour of the Phase 11 sharing protocol (SPEC §9).
//!
//! **DEMO ONLY.** Every value here is fake, derived from fixed demo seeds, and
//! safe to print or paste. Nothing is generated from a real password and
//! nothing touches the network.
//!
//! Run it with:
//!
//! ```text
//! .\x.ps1 "cargo run -p studge-core --example share_tour"
//! ```
//!
//! With `--json <path>` it also writes the machine-readable demo that the
//! preview dashboard renders (`docs/preview/demo-phase-11.json`).

use std::error::Error;

use studge_core::crypto::hpke::XwingRecipient;
use studge_core::crypto::keys::derive_xwing_seed;
use studge_core::crypto::signing::{SigningKeyPair, Timestamp};
use studge_core::kt::{KtEntry, MerkleTree, Sth};
use studge_core::share::invite::{Invite, InviteCode};
use studge_core::share::safety::{safety_code, IdentityPair};

// Fixed demo seeds — DEMO ONLY, never used for real accounts.
const ALICE_SEED: [u8; 32] = [0xA1; 32];
const BOB_SEED: [u8; 32] = [0xB0; 32];
const ALICE_KEM: [u8; 64] = [0xA2; 64];
const BOB_KEM: [u8; 64] = [0xB1; 64];
const ALICE_ACCOUNT: [u8; 16] = [0xAA; 16];
const BOB_ACCOUNT: [u8; 16] = [0xBB; 16];
const DEMO_VAULT: [u8; 16] = [0xCC; 16];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn pair(account_id: [u8; 16], identity: &SigningKeyPair, kem_seed: &[u8; 64]) -> IdentityPair {
    let xwing_seed = derive_xwing_seed(kem_seed, &account_id).expect("derive");
    IdentityPair {
        account_id,
        ed25519: identity.public_bytes(),
        x25519: studge_core::account::identity_encryption_public_from_secret(&[0x5A; 32]),
        mlkem768: studge_core::account::kem_public_from_seed(kem_seed).expect("kem pub"),
        xwing: XwingRecipient::from_seed(*xwing_seed)
            .public_bytes()
            .expect("xwing pub"),
    }
}

fn entry_of(account_id: [u8; 16], identity: &SigningKeyPair, kem_seed: &[u8; 64]) -> KtEntry {
    let p = pair(account_id, identity, kem_seed);
    KtEntry {
        account_id: p.account_id,
        ed25519: p.ed25519,
        x25519: p.x25519,
        mlkem768: p.mlkem768,
        xwing: p.xwing,
        epoch: 1,
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let json_path = std::env::args()
        .nth(1)
        .and_then(|a| a.strip_prefix("--json=").map(str::to_owned));

    println!("Studge Pass sharing tour - DEMO ONLY, fake data");
    println!("================================================\n");

    let alice = SigningKeyPair::from_seed(ALICE_SEED);
    let bob = SigningKeyPair::from_seed(BOB_SEED);
    let alice_entry = entry_of(ALICE_ACCOUNT, &alice, &ALICE_KEM);
    let bob_entry = entry_of(BOB_ACCOUNT, &bob, &BOB_KEM);
    let alice_sig = alice_entry.sign(&alice)?;
    let bob_sig = bob_entry.sign(&bob)?;

    // ── KT log ──────────────────────────────────────────────────────────────
    println!("[1] Key-transparency log (SPEC 9.3)");
    let mut tree = MerkleTree::new();
    let alice_leaf = alice_entry.to_cbor()?;
    let bob_leaf = bob_entry.to_cbor()?;
    tree.push(&alice_leaf);
    tree.push(&bob_leaf);
    let size = tree.tree_size();
    let demo_log_key = SigningKeyPair::from_seed([0x1D; 32]); // DEMO ONLY log key
    let sth = Sth {
        tree_size: size,
        root_hash: tree.root(),
        timestamp: Timestamp::parse("2026-12-15T00:00:00Z")?,
        log_id: Sth::log_id_of(&demo_log_key.public_bytes()),
    };
    let sth_sig = sth.sign(&demo_log_key)?;
    sth.verify_signature(&demo_log_key.public_bytes(), &sth_sig)?;
    println!("    tree size : {size}");
    println!("    STH root  : {}", hex(&sth.root_hash));
    println!("    STH signature verifies under the demo log key: true");
    println!(
        "    inclusion proof for Alice (leaf 0): {} nodes",
        tree.inclusion_proof(0)?.len()
    );
    let proof0 = tree.inclusion_proof(0)?;
    let ok0 = studge_core::kt::verify_inclusion(&alice_leaf, 0, size, &proof0, &sth.root_hash);
    let ok1 = {
        let p1 = tree.inclusion_proof(1)?;
        studge_core::kt::verify_inclusion(&bob_leaf, 1, size, &p1, &sth.root_hash)
    };
    println!("    verify Alice inclusion: {ok0}; Bob inclusion: {ok1}");
    assert!(ok0 && ok1);
    // Tampered leaf fails.
    let mut evil = alice_leaf.clone();
    let n = evil.len();
    evil[n - 1] ^= 0x01;
    assert!(!studge_core::kt::verify_inclusion(
        &evil,
        0,
        size,
        &proof0,
        &sth.root_hash
    ));
    println!("    tampered leaf rejected: true");

    // ── Safety codes ──────────────────────────────────────────────────────────
    println!("\n[2] Safety codes (SPEC 9.4)");
    let code_ab = safety_code(
        &pair(ALICE_ACCOUNT, &alice, &ALICE_KEM),
        &pair(BOB_ACCOUNT, &bob, &BOB_KEM),
    )?;
    let code_ba = safety_code(
        &pair(BOB_ACCOUNT, &bob, &BOB_KEM),
        &pair(ALICE_ACCOUNT, &alice, &ALICE_KEM),
    )?;
    println!("    Alice vs Bob : {code_ab}");
    println!("    Bob   vs Alice: {code_ba}");
    assert_eq!(code_ab, code_ba, "safety code is symmetric");
    println!("    symmetric: true");

    // ── Invite ───────────────────────────────────────────────────────────────
    println!("\n[3] Invite (SPEC 9.6) — link and code travel by DIFFERENT channels");
    let now = Timestamp::parse("2026-12-15T00:00:00Z")?;
    // Fixed demo invite id and code so the generated demo JSON is reproducible.
    let invite = Invite {
        invite_id: [0xD1; 16],
        owner_account_id: ALICE_ACCOUNT,
        owner_key_fingerprint: KtEntry::key_fingerprint(&alice.public_bytes()),
        vault_id: DEMO_VAULT,
        role: studge_core::share::capability::Role::Editor,
        key_epoch: 1,
        expires_at: Timestamp::parse("2026-12-16T00:00:00Z")?,
    };
    assert!(
        !invite.is_expired(&now),
        "demo invite must be live at demo now"
    );
    println!(
        "    invite expired at demo time: {}",
        invite.is_expired(&now)
    );
    let sig = invite.sign(&alice)?;
    let link = invite.to_link(&sig)?;
    let code = InviteCode::from_bytes([0xD3; 32]);
    println!("    link (channel 1, e.g. email): {link}");
    println!("    code (channel 2, e.g. Signal): {}", code.to_display());
    println!("    code QR encodes the CODE ONLY, never the link");
    let acc = studge_core::share::invite::Acceptance::create(
        &invite.invite_id,
        &code,
        BOB_ACCOUNT,
        KtEntry::key_fingerprint(&bob.public_bytes()),
    )?;
    studge_core::share::invite::verify_acceptance(&acc, &code)?;
    println!("    owner-side MAC verification with the right code: ok");
    let wrong = InviteCode::from_bytes([0xD4; 32]);
    assert!(studge_core::share::invite::verify_acceptance(&acc, &wrong).is_err());
    println!("    wrong code rejected: true");

    // ── Demo JSON for the preview dashboard ─────────────────────────────────
    if let Some(path) = json_path {
        let json = serde_json::json!({
            "demo_only": true,
            "generated_by": "cargo run -p studge-core --example share_tour -- --json=<path>",
            "accounts": [
                { "name": "Alice (demo)", "account_id": hex(&ALICE_ACCOUNT),
                  "fingerprint": hex(&KtEntry::key_fingerprint(&alice.public_bytes())) },
                { "name": "Bob (demo)", "account_id": hex(&BOB_ACCOUNT),
                  "fingerprint": hex(&KtEntry::key_fingerprint(&bob.public_bytes())) },
            ],
            "kt_log": {
                "tree_size": size,
                "sth_root": hex(&sth.root_hash),
                "sth_timestamp": sth.timestamp.as_str(),
                "log_id": hex(&sth.log_id),
                "entries": [
                    { "account": "Alice (demo)", "seq": 1, "entry": hex(&alice_leaf), "sig": hex(&alice_sig),
                      "proof": proof0.iter().map(|h| hex(h)).collect::<Vec<_>>() },
                    { "account": "Bob (demo)", "seq": 2, "entry": hex(&bob_leaf), "sig": hex(&bob_sig),
                      "proof": tree.inclusion_proof(1)?.iter().map(|h| hex(h)).collect::<Vec<_>>() },
                ],
            },
            "safety_codes": {
                "alice_vs_bob": code_ab,
                "bob_vs_alice": code_ba,
                "match": code_ab == code_ba,
            },
            "invite": {
                "link": link,
                "code": code.to_display(),
                "role": "editor",
                "expires_at": invite.expires_at.as_str(),
                "note": "The QR encodes the code only; send the link and the code by different apps.",
            },
        });
        std::fs::write(&path, serde_json::to_string_pretty(&json)?)?;
        println!("\n    wrote demo JSON to {path}");
    }

    println!("\nAll demo checks passed.");
    Ok(())
}

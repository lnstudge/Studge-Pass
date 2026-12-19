//! A guided tour of the Phase 12 recovery + emergency access protocol
//! (SPEC §10, D-1201..D-1208).
//!
//! **DEMO ONLY.** Every value here is fake, derived from fixed demo seeds, and
//! safe to print or paste. No real password, key or vault data is used and
//! nothing touches the network. The confirmation code printed below is derived
//! from a demo request, not a real one.
//!
//! Run it with:
//!
//! ```text
//! .\x.ps1 "cargo run -p studge-core --example recovery_tour"
//! ```

use std::error::Error;

use studge_core::crypto::hpke::XwingRecipient;
use studge_core::crypto::signing::{SigningKeyPair, Timestamp};
use studge_core::emergency::EmergencyGrant;
use studge_core::kt::KtEntry;
use studge_core::recovery::approval::{finish_recovery, Approval, RecoveryCompletion};
use studge_core::recovery::flow::{lockout_guard, open_own_share, setup_guardians, LockoutState};
use studge_core::recovery::policy::GuardianRef;
use studge_core::recovery::request::{confirmation_code, RecoveryRequest, RequestKeyPair};

// Fixed demo seeds — DEMO ONLY, never used for real accounts.
const OWNER_SEED: [u8; 32] = [0x0A; 32];
const G1_SEED: [u8; 32] = [0x61; 32];
const G2_SEED: [u8; 32] = [0x62; 32];
const G3_SEED: [u8; 32] = [0x63; 32];
const OWNER_ACCOUNT: [u8; 16] = [0x0A; 16];
const DEMO_VAULT: [u8; 16] = [0x0C; 16];
/// Demo account key — DEMO ONLY.
const DEMO_AK: [u8; 32] = [0x5A; 32];
/// Demo vault key — DEMO ONLY.
const DEMO_VK: [u8; 32] = [0x6B; 32];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn demo_ts() -> Timestamp {
    Timestamp::parse("2026-12-15T00:00:00Z").expect("demo ts")
}

fn guardian_entry(seed: [u8; 32]) -> KtEntry {
    let signing = SigningKeyPair::from_seed(seed);
    KtEntry {
        account_id: [seed[0]; 16],
        ed25519: signing.public_bytes(),
        x25519: [seed[0].wrapping_add(1); 32],
        mlkem768: vec![seed[0].wrapping_add(2); studge_core::kt::MLKEM768_PUBLIC_BYTES],
        xwing: XwingRecipient::from_seed([seed[0].wrapping_add(3); 32])
            .public_bytes()
            .expect("demo xwing"),
        epoch: 1,
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let json_path = std::env::args()
        .nth(1)
        .and_then(|a| a.strip_prefix("--json=").map(str::to_owned));

    println!("=== Studge Pass Phase 12 tour: recovery + emergency access (DEMO ONLY) ===\n");

    // 1. The owner arms a 2-of-3 guardian set (SPEC §10.6).
    let owner = SigningKeyPair::from_seed(OWNER_SEED);
    let guardians = [
        guardian_entry(G1_SEED),
        guardian_entry(G2_SEED),
        guardian_entry(G3_SEED),
    ];
    let setup = setup_guardians(
        &owner,
        OWNER_ACCOUNT,
        &DEMO_AK,
        &guardians,
        0,
        72 * 3600,
        &demo_ts(),
    )?;
    println!(
        "1. Guardian set armed at recovery epoch {}",
        setup.policy.recovery_epoch
    );
    println!(
        "   window: {} h, guardians: {}",
        setup.policy.window_seconds / 3600,
        setup
            .policy
            .guardians
            .iter()
            .map(|g| hex(&g.account_id))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!(
        "   the relay stores: policy + sig, k_rec envelope, 3 sealed shares — all ciphertext\n"
    );

    // 2. A new device creates a recovery request (SPEC §10.7).
    let request_key = RequestKeyPair::generate()?;
    let request = RecoveryRequest::create(
        OWNER_ACCOUNT,
        &request_key,
        "new laptop",
        setup.policy.recovery_epoch,
        &demo_ts(),
    )?;
    let code = confirmation_code(&request)?;
    println!("2. New device created request {}", hex(&request.request_id));
    println!(
        "   confirmation code (read to guardians out of band, never sent to the relay): {code}\n"
    );

    // 3. Two guardians approve. A wrong code is refused first (R-1201).
    let wrong: String = code
        .chars()
        .enumerate()
        .map(|(i, c)| {
            if i == 0 {
                if c == '0' {
                    '1'
                } else {
                    '0'
                }
            } else {
                c
            }
        })
        .collect();
    let refused = Approval::build(
        &SigningKeyPair::from_seed(G1_SEED),
        guardians[0].account_id,
        KtEntry::key_fingerprint(&guardians[0].ed25519),
        &[0u8; 64],
        1,
        &request,
        &wrong,
    );
    println!(
        "3. Guardian 1 with a WRONG code: refused = {}",
        refused.is_err()
    );
    let mut approvals = Vec::new();
    for (i, seed) in [(0u8, G1_SEED), (1u8, G2_SEED)] {
        let share_index = i + 1;
        let gref = GuardianRef {
            account_id: guardians[i as usize].account_id,
            key_fingerprint: KtEntry::key_fingerprint(&guardians[i as usize].ed25519),
        };
        let share = open_own_share(
            &XwingRecipient::from_seed([seed[0].wrapping_add(3); 32]),
            &OWNER_ACCOUNT,
            &gref,
            share_index,
            setup.policy.recovery_epoch,
            &setup.sealed_shares[i as usize],
        )?;
        let a = Approval::build(
            &SigningKeyPair::from_seed(seed),
            gref.account_id,
            gref.key_fingerprint,
            &share,
            share_index,
            &request,
            &code,
        )?;
        println!("   guardian {} approved (share index {share_index})", i + 1);
        approvals.push(a);
    }
    println!();

    // 4. The finishing device combines the approvals and unwraps the AK.
    let ak = finish_recovery(
        &request,
        &request_key,
        &setup.policy,
        &setup.k_rec_envelope,
        &approvals,
        &guardians,
    )?;
    println!(
        "4. finish_recovery unwrapped the account key: {}",
        hex(&*ak)
    );
    println!("   (demo key matches: {})", hex(&*ak) == hex(&DEMO_AK));
    let completion =
        RecoveryCompletion::create(&owner, OWNER_ACCOUNT, request.request_id, &demo_ts())?;
    println!(
        "   recovery_proof for OPAQUE re-registration: {} bytes, signed",
        completion.to_cbor()?.len()
    );
    println!("   new Secret Key issued at finish (D-1204) — printed only in the CLI, never here\n");

    // 5. Lockout guard (SPEC §10.10).
    let g = lockout_guard(&LockoutState {
        has_keystore_device: true,
        has_confirmed_kit: true,
        guardian_set_armed: true,
        emergency_grants: 1,
    });
    println!(
        "5. Lockout guard: {} ways to unlock, warn = {}\n",
        g.ways, g.warn
    );

    // 6. Emergency access: the owner pre-wraps the vault key for a contact.
    let grant = EmergencyGrant::create(
        &owner,
        OWNER_ACCOUNT,
        &guardians[2],
        DEMO_VAULT,
        1,
        &DEMO_VK,
        7 * 24 * 3600,
        &demo_ts(),
    )?;
    let opened = grant.open(&XwingRecipient::from_seed([G3_SEED[0].wrapping_add(3); 32]))?;
    println!(
        "6. Emergency grant created (wait 7 d); the contact can open the sealed vault key: {}",
        hex(&*opened) == hex(&DEMO_VK)
    );
    println!("   the relay only ever holds the sealed grant and enforces the time lock (R-1206)");

    println!("\n=== end of demo (all values DEMO ONLY) ===");

    if let Some(path) = json_path {
        let json = serde_json::json!({
            "demo_only": true,
            "generated_by": "cargo run -p studge-core --example recovery_tour -- --json=<path>",
            "accounts": [
                { "name": "Owner (demo)", "account_id": hex(&OWNER_ACCOUNT), "role": "owner" },
                { "name": "Guardian 1 (demo)", "account_id": hex(&guardians[0].account_id), "role": "guardian" },
                { "name": "Guardian 2 (demo)", "account_id": hex(&guardians[1].account_id), "role": "guardian" },
                { "name": "Guardian 3 (demo)", "account_id": hex(&guardians[2].account_id), "role": "guardian" },
            ],
            "timeline": [
                { "step": 1, "title": "Guardian set armed", "detail": format!("epoch {} · window {} h · 3 sealed shares", setup.policy.recovery_epoch, setup.policy.window_seconds / 3600) },
                { "step": 2, "title": "New device creates a request", "detail": format!("request {} · device 'new laptop'", hex(&request.request_id)) },
                { "step": 3, "title": "Confirmation code read out of band", "detail": format!("10-digit code {code} — never sent to the relay") },
                { "step": 4, "title": "Two guardians approve", "detail": "guardian 1 (share 1) + guardian 2 (share 2); a wrong code is refused" },
                { "step": 5, "title": "Cancellation window elapses", "detail": format!("{} h — the owner could cancel any time before this", setup.policy.window_seconds / 3600) },
                { "step": 6, "title": "Recovered", "detail": "finish_recovery unwrapped the account key; new Secret Key issued (D-1204)" },
            ],
            "confirmation_code": code,
            "lockout": { "ways": g.ways, "warn": g.warn },
            "emergency": {
                "wait_days": 7,
                "grant_id": hex(&grant.grant_id),
                "contact": hex(&guardians[2].account_id),
                "vault_id": hex(&DEMO_VAULT),
            },
        });
        std::fs::write(&path, serde_json::to_string_pretty(&json)?)?;
        println!("demo JSON written to {path}");
    }
    Ok(())
}

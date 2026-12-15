//! `studge recovery …` — guardian recovery (SPEC §10; D-1201..D-1208).
//!
//! Like `share`, these commands build the cryptographic artifacts locally and
//! print the exact relay call to make (the CLI has no session transport yet).
//! The confirmation code is printed for the requester to read to guardians out
//! of band; it is never sent to the relay.

use crate::app::App;
use crate::config::Config;
use anyhow::{Context, Result};
use std::fs;
use std::path::PathBuf;
use studge_core::account::identity_signing_from_bundle;
use studge_core::crypto::hpke::XwingRecipient;
use studge_core::crypto::keys::AccountKey;
use studge_core::crypto::secret_key::SecretKey;
use studge_core::crypto::signing::{SigningKeyPair, Timestamp};
use studge_core::kt::KtEntry;
use studge_core::recovery::approval::{
    finish_recovery, Approval, Cancellation, RecoveryCompletion,
};
use studge_core::recovery::flow::{lockout_guard, setup_guardians, LockoutState};
use studge_core::recovery::policy::RecoveryPolicy;
use studge_core::recovery::request::{confirmation_code, RecoveryRequest, RequestKeyPair};
use studge_core::storage::LocalStore;

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err(anyhow::anyhow!("odd hex length"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).context("bad hex"))
        .collect()
}

pub(crate) fn hex_id16(s: &str) -> Result<[u8; 16]> {
    let bytes = hex_decode(s)?;
    if bytes.len() != 16 {
        return Err(anyhow::anyhow!("expected 16-byte id"));
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&bytes);
    Ok(id)
}

pub(crate) struct Ctx {
    pub account_id: [u8; 16],
    pub identity: SigningKeyPair,
    pub account_key: AccountKey,
    pub kem_seed: [u8; 64],
}

pub(crate) fn load_context(app: &App, cfg: &Config) -> Result<Ctx> {
    let account_hex = cfg.account_id.clone().context("no account; run init")?;
    let device_hex = cfg.device_id.clone().context("no device")?;
    let seed_hex = cfg.device_key_seed.clone().context("no device key")?;
    let account_id = hex_id16(&account_hex)?;
    let device_id = hex_id16(&device_hex)?;
    let seed_bytes = hex_decode(&seed_hex)?;
    if seed_bytes.len() != 32 {
        return Err(anyhow::anyhow!("device key seed must be 32 bytes hex"));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&seed_bytes);
    let _device_key = SigningKeyPair::from_seed(seed);
    let session_path = app.home.join("session.bin");
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (ak_bytes, sess_dev) =
        crate::vault_util::load_session_pub(&account_hex, device_id, &session_path, now_unix)?;
    if sess_dev != device_id {
        return Err(anyhow::anyhow!("session device mismatch"));
    }
    let account_key = AccountKey::from_bytes(*ak_bytes);
    let store = app.open_store()?;
    let bundle = store
        .get_bundle(&account_id)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .context("no bundle; run unlock")?;
    let identity =
        identity_signing_from_bundle(&account_key, &bundle).map_err(|e| anyhow::anyhow!("{e}"))?;
    let (kem_seed, _enc) =
        studge_core::account::identity_secrets_from_bundle(&account_key, &bundle)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(Ctx {
        account_id,
        identity,
        account_key,
        kem_seed: *kem_seed,
    })
}

pub(crate) fn xwing_recipient(ctx: &Ctx) -> Result<XwingRecipient> {
    let seed = studge_core::crypto::keys::derive_xwing_seed(&ctx.kem_seed, &ctx.account_id)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(XwingRecipient::from_seed(*seed))
}

fn now() -> Result<Timestamp> {
    Timestamp::now().map_err(|e| anyhow::anyhow!("{e}"))
}

/// Escapes text for the self-contained HTML kit.
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// `studge recovery kit --out <path>` — write the self-contained HTML kit
/// (SPEC §10.1, D-1207). Requires the master password (SPEC §4.2).
pub fn kit(out: String) -> Result<()> {
    let app = App::new()?;
    let cfg = Config::load(&app.home.join("config.json"))?;
    let account_hex = cfg.account_id.clone().context("no account")?;
    let account_id = hex_id16(&account_hex)?;
    let password = rpassword::prompt_password("Master password: ").context("read password")?;
    let sk_encoded = crate::session::load_secret_key(&account_hex)?
        .context("no Secret Key in keyring; run unlock")?;
    let secret_key = SecretKey::decode(&sk_encoded).map_err(|e| anyhow::anyhow!("{e}"))?;
    let store = app.open_store()?;
    let bundle = store
        .get_bundle(&account_id)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .context("no bundle; run unlock")?;
    // Verify the password (SPEC §4.2: showing the kit requires it).
    let _unlocked = studge_core::account::unlock(&password, &secret_key, &bundle)
        .map_err(|e| anyhow::anyhow!("wrong password: {e}"))?;
    let relay = cfg
        .relay_url
        .clone()
        .unwrap_or_else(|| "(not configured)".to_string());
    let date = now()?.as_str().to_string();
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Studge Pass recovery kit</title>
<style>body{{font-family:system-ui,sans-serif;max-width:34rem;margin:2rem auto;padding:0 1rem;line-height:1.5}}code{{background:#eee;padding:.1em .3em}}.key{{font-size:1.2rem;word-break:break-all}}</style>
</head><body>
<h1>Studge Pass recovery kit</h1>
<p>This page is self-contained. Store it somewhere safe (a printed sheet in a
safe place, not a cloud-synced folder). It does <strong>not</strong> contain
your master password — both are needed to unlock.</p>
<p>Account id: <code>{}</code></p>
<p>Secret Key: <code class="key">{}</code></p>
<p>Relay: <code>{}</code></p>
<p>Created: {}</p>
<p>If you lose every device, unlock with your master password plus this Secret
Key on a new device. If a guardian set is armed, recovery is also possible via
<code>studge recovery request</code> — read the confirmation code to your
guardians yourself.</p>
</body></html>
"#,
        html_escape(&account_hex),
        html_escape(&secret_key.encode()),
        html_escape(&relay),
        html_escape(&date)
    );
    let path = PathBuf::from(&out);
    fs::write(&path, html).context("write kit")?;
    println!("Recovery kit written to {}", path.display());
    println!("Keep it out of cloud-synced folders. It never contains the master password.");
    Ok(())
}

/// `studge recovery guardians set --entry <hexKtEntry> x3 [--window-hours N]`.
pub fn guardians_set(entries: Vec<String>, window_hours: u64) -> Result<()> {
    if entries.len() != 3 {
        return Err(anyhow::anyhow!(
            "exactly 3 --entry <hex KT entry> arguments"
        ));
    }
    let app = App::new()?;
    let cfg = Config::load(&app.home.join("config.json"))?;
    let ctx = load_context(&app, &cfg)?;
    let mut kt_vec: Vec<KtEntry> = Vec::with_capacity(3);
    for e in &entries {
        kt_vec.push(
            KtEntry::from_cbor(&hex_decode(e)?)
                .map_err(|e| anyhow::anyhow!("bad KT entry: {e}"))?,
        );
    }
    let kt_entries: [KtEntry; 3] = kt_vec
        .try_into()
        .map_err(|_| anyhow::anyhow!("exactly 3 --entry arguments"))?;
    // Current epoch from local state (0 when never armed).
    let state_path = app.home.join("recovery-state.json");
    let current_epoch: u64 = if state_path.exists() {
        let v: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&state_path).context("read state")?)
                .context("parse state")?;
        v["recovery_epoch"].as_u64().unwrap_or(0)
    } else {
        0
    };
    let window_seconds = window_hours * 3600;
    let ts = now()?;
    let setup = setup_guardians(
        &ctx.identity,
        ctx.account_id,
        ctx.account_key.as_bytes(),
        &kt_entries,
        current_epoch,
        window_seconds,
        &ts,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    // Local state marker (drives `status` and the lockout guard).
    fs::write(
        &state_path,
        serde_json::json!({
            "recovery_epoch": setup.policy.recovery_epoch,
            "guardians": setup.policy.guardians.iter().map(|g| hex_encode(&g.account_id)).collect::<Vec<_>>(),
            "window_seconds": setup.policy.window_seconds,
            "armed": true,
        })
        .to_string(),
    )
    .context("write state")?;
    println!(
        "policy (hex): {}",
        hex_encode(&setup.policy.to_cbor().map_err(|e| anyhow::anyhow!("{e}"))?)
    );
    println!("policy_sig (hex): {}", hex_encode(&setup.policy_sig));
    println!(
        "envelope (hex): {}",
        hex_encode(
            &setup
                .k_rec_envelope
                .to_cbor()
                .map_err(|e| anyhow::anyhow!("{e}"))?
        )
    );
    for (i, share) in setup.sealed_shares.iter().enumerate() {
        println!(
            "share[{}] guardian={} (hex): {}",
            i + 1,
            hex_encode(&setup.policy.guardians[i].account_id),
            hex_encode(&share.to_cbor().map_err(|e| anyhow::anyhow!("{e}"))?)
        );
    }
    println!("epoch: {}", setup.policy.recovery_epoch);
    println!("(PUT /v1/recovery/policy, PUT /v1/recovery/envelope, POST /v1/recovery/shares with these blobs)");
    Ok(())
}

/// `studge recovery status` — local armed state + lockout guard + relay hints.
pub fn status() -> Result<()> {
    let app = App::new()?;
    let state_path = app.home.join("recovery-state.json");
    let armed = state_path.exists();
    let epoch = if armed {
        let v: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&state_path).context("read state")?)
                .context("parse state")?;
        v["recovery_epoch"].as_u64().unwrap_or(0)
    } else {
        0
    };
    let emergency_path = app.home.join("emergency.json");
    let grants = if emergency_path.exists() {
        let v: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&emergency_path).context("read emergency")?)
                .context("parse emergency")?;
        v.as_array().map(|a| a.len()).unwrap_or(0)
    } else {
        0
    };
    let guard = lockout_guard(&LockoutState {
        has_keystore_device: true, // the CLI keeps the Secret Key in the OS keyring
        has_confirmed_kit: app.home.join("kit.confirmed").exists(),
        guardian_set_armed: armed,
        emergency_grants: grants,
    });
    println!("guardian set armed: {armed} (epoch {epoch})");
    println!("emergency grants: {grants}");
    println!(
        "lockout guard: {} way(s) to unlock{}",
        guard.ways,
        if guard.warn {
            " — WARNING: only one way remains"
        } else {
            ""
        }
    );
    println!(
        "(relay-side: GET /v1/recovery/pending and GET /v1/recovery/policy with a session token)"
    );
    Ok(())
}

/// `studge recovery request --account <hex> --device <name> --epoch N [--out <seedfile>]` —
/// new-device side: creates the request and prints the confirmation code to
/// read to the guardians out of band (never sent to the relay).
pub fn request(account_hex: String, device: String, epoch: u64, out: Option<String>) -> Result<()> {
    let account_id = hex_id16(&account_hex)?;
    let key = RequestKeyPair::generate().map_err(|e| anyhow::anyhow!("{e}"))?;
    let ts = now()?;
    let req = RecoveryRequest::create(account_id, &key, &device, epoch, &ts)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if let Some(path) = &out {
        fs::write(path, hex_encode(&key.recipient().to_seed())).context("write request seed")?;
        println!("request key seed written to {path} (keep it; needed at finish)");
    }
    let code = confirmation_code(&req).map_err(|e| anyhow::anyhow!("{e}"))?;
    println!(
        "request (hex): {}",
        hex_encode(&req.to_cbor().map_err(|e| anyhow::anyhow!("{e}"))?)
    );
    println!("request_id: {}", hex_encode(&req.request_id));
    println!("confirmation code: {code}");
    println!("Read this code to each guardian yourself (phone/in person). The guardian's");
    println!("client refuses to approve without it. Never send it to the relay.");
    println!(
        "(POST /v1/recovery/request with the account id and the request blob; unauthenticated)"
    );
    Ok(())
}

/// `studge recovery approve --request <hex> --code <10 digits> --share <hex sealed> --share-index N`.
/// The code gate runs first: a wrong code fails here (R-1201).
pub fn approve(
    request_hex: String,
    code: String,
    share_hex: String,
    share_index: u8,
) -> Result<()> {
    let app = App::new()?;
    let cfg = Config::load(&app.home.join("config.json"))?;
    let ctx = load_context(&app, &cfg)?;
    let request = RecoveryRequest::from_cbor(&hex_decode(&request_hex)?)
        .map_err(|e| anyhow::anyhow!("bad request: {e}"))?;
    let sealed = studge_core::crypto::hpke::HybridSealedKey::from_cbor(&hex_decode(&share_hex)?)
        .map_err(|e| anyhow::anyhow!("bad share: {e}"))?;
    let guardian_ref = studge_core::recovery::policy::GuardianRef {
        account_id: ctx.account_id,
        key_fingerprint: KtEntry::key_fingerprint(&ctx.identity.public_bytes()),
    };
    let share = studge_core::recovery::flow::open_own_share(
        &xwing_recipient(&ctx)?,
        &request.account_id,
        &guardian_ref,
        share_index,
        request.recovery_epoch,
        &sealed,
    )
    .map_err(|e| anyhow::anyhow!("cannot open own share: {e}"))?;
    let approval = Approval::build(
        &ctx.identity,
        ctx.account_id,
        guardian_ref.key_fingerprint,
        &share,
        share_index,
        &request,
        &code,
    )
    .map_err(|e| anyhow::anyhow!("approval refused: {e}"))?;
    println!(
        "approval (hex): {}",
        hex_encode(&approval.to_cbor().map_err(|e| anyhow::anyhow!("{e}"))?)
    );
    println!(
        "(POST /v1/recovery/request/{}/approve with this blob and your session token)",
        hex_encode(&request.request_id)
    );
    Ok(())
}

/// `studge recovery cancel --request <hex>` — owner signs a cancellation.
pub fn cancel(request_hex: String) -> Result<()> {
    let app = App::new()?;
    let cfg = Config::load(&app.home.join("config.json"))?;
    let ctx = load_context(&app, &cfg)?;
    let request_id = hex_id16(&request_hex)?;
    let c = Cancellation::create(&ctx.identity, ctx.account_id, request_id, &now()?)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    println!(
        "cancellation (hex): {}",
        hex_encode(&c.to_cbor().map_err(|e| anyhow::anyhow!("{e}"))?)
    );
    println!(
        "(POST /v1/recovery/request/{}/cancel with this blob; the relay must honour it)",
        request_hex
    );
    Ok(())
}

/// `studge recovery finish --request <hex> --envelope <hex> --bundle <hex> --approvals <hex>... --request-seed <hex>`
/// Combines two approvals, unwraps the AK, derives the identity key from the
/// recovered bundle, and prints the signed RecoveryCompletion for the OPAQUE
/// re-registration gate (R-1210) plus a new Secret Key (D-1204).
#[allow(clippy::too_many_arguments)]
pub fn finish(
    request_hex: String,
    envelope_hex: String,
    bundle_hex: String,
    approvals: Vec<String>,
    request_seed_hex: String,
    policy_hex: String,
    kt_entries_hex: String,
) -> Result<()> {
    if approvals.len() < 2 {
        return Err(anyhow::anyhow!("need at least 2 --approvals"));
    }
    let request = RecoveryRequest::from_cbor(&hex_decode(&request_hex)?)
        .map_err(|e| anyhow::anyhow!("bad request: {e}"))?;
    let seed_bytes = hex_decode(&request_seed_hex)?;
    if seed_bytes.len() != 32 {
        return Err(anyhow::anyhow!("request seed must be 32 bytes hex"));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&seed_bytes);
    let request_key = RequestKeyPair::from_seed(seed).map_err(|e| anyhow::anyhow!("{e}"))?;
    let envelope = studge_core::crypto::aead::Envelope::from_cbor(&hex_decode(&envelope_hex)?)
        .map_err(|e| anyhow::anyhow!("bad envelope: {e}"))?;
    let bundle = studge_core::account::AccountBundle::from_cbor(&hex_decode(&bundle_hex)?)
        .map_err(|e| anyhow::anyhow!("bad bundle: {e}"))?;
    let policy = RecoveryPolicy::from_cbor(&hex_decode(&policy_hex)?)
        .map_err(|e| anyhow::anyhow!("bad policy: {e}"))?;
    let guardian_entries: Vec<KtEntry> = kt_entries_hex
        .split(',')
        .map(|h| {
            KtEntry::from_cbor(&hex_decode(h)?).map_err(|e| anyhow::anyhow!("bad KT entry: {e}"))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut parsed = Vec::with_capacity(approvals.len());
    for a in &approvals {
        let (approval, _sig) = Approval::from_cbor(&hex_decode(a)?)
            .map_err(|e| anyhow::anyhow!("bad approval: {e}"))?;
        parsed.push(approval);
    }
    // Any failure here is a hard error — no "try another pair" fallback (§10.2).
    let ak = finish_recovery(
        &request,
        &request_key,
        &policy,
        &envelope,
        &parsed,
        &guardian_entries,
    )
    .map_err(|e| anyhow::anyhow!("recovery failed: {e}"))?;
    println!("account key recovered ({} bytes).", ak.len());
    // Open the key bundle with the recovered AK to get the identity key.
    let account_key = AccountKey::from_bytes(*ak);
    let identity =
        identity_signing_from_bundle(&account_key, &bundle).map_err(|e| anyhow::anyhow!("{e}"))?;
    let completion =
        RecoveryCompletion::create(&identity, request.account_id, request.request_id, &now()?)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    println!(
        "recovery_proof (hex): {}",
        hex_encode(&completion.to_cbor().map_err(|e| anyhow::anyhow!("{e}"))?)
    );
    println!("(POST /v1/register/finish for the EXISTING account with this recovery_proof;",);
    println!(" the relay requires a completed, uncancelled recovery — R-1210)");
    let new_sk = SecretKey::generate().map_err(|e| anyhow::anyhow!("{e}"))?;
    println!("new Secret Key (D-1204): {}", new_sk.encode());
    println!("Then: studge recovery kit --out <path> to print the new kit.");
    Ok(())
}

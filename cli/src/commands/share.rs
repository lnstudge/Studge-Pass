//! `studge share …` (SPEC §9). Relay sync from the CLI is a follow-up (same
//! as `sync`), so these commands operate on the local store and print the
//! artifacts (link, code, acceptance JSON) for the relay manually.

use anyhow::{Context, Result};
use studge_core::crypto::keys::AccountKey;
use studge_core::crypto::signing::{SigningKeyPair, Timestamp};
use studge_core::kt::KtEntry;
use studge_core::oplog::Dag;
use studge_core::share::capability::{Capability, Role, SignedCapability};
use studge_core::share::invite::{verify_acceptance, Acceptance, Invite, InviteCode};
use studge_core::share::ops::{apply_membership_op, build_membership_op, build_removal_ops};
use studge_core::share::rotate::{vk_share_aad, VkShareWrap};
use studge_core::share::safety::{safety_code, IdentityPair};
use studge_core::share::state::MembershipView;
use studge_core::storage::LocalStore;

use crate::app::App;
use crate::config::Config;
use crate::vault_util;

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(anyhow::anyhow!("bad hex"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| anyhow::anyhow!("bad hex")))
        .collect()
}

fn hex_id16(s: &str) -> Result<[u8; 16]> {
    let bytes = hex_decode(s)?;
    let mut id = [0u8; 16];
    if bytes.len() != 16 {
        return Err(anyhow::anyhow!("id must be 16 bytes hex"));
    }
    id.copy_from_slice(&bytes);
    Ok(id)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct ShareContext {
    account_id: [u8; 16],
    device_id: [u8; 16],
    device_key: SigningKeyPair,
    account_key: AccountKey,
    identity: SigningKeyPair,
    kem_seed: zeroize::Zeroizing<[u8; 64]>,
    enc_secret: zeroize::Zeroizing<[u8; 32]>,
}

fn load_context(app: &App, cfg: &Config) -> Result<ShareContext> {
    let account_hex = cfg
        .account_id
        .clone()
        .context("no account; run init/login")?;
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
    let device_key = SigningKeyPair::from_seed(seed);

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
    let identity = studge_core::account::identity_signing_from_bundle(&account_key, &bundle)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let (kem_seed, enc_secret) =
        studge_core::account::identity_secrets_from_bundle(&account_key, &bundle)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(ShareContext {
        account_id,
        device_id,
        device_key,
        account_key,
        identity,
        kem_seed,
        enc_secret,
    })
}

impl ShareContext {
    fn identity_pair(&self) -> Result<IdentityPair> {
        let x25519_public =
            studge_core::account::identity_encryption_public_from_secret(&self.enc_secret);
        let mlkem768 = studge_core::account::kem_public_from_seed(&self.kem_seed)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let xwing = studge_core::crypto::keys::derive_xwing_seed(&self.kem_seed, &self.account_id)
            .map_err(|e| anyhow::anyhow!("{e}"))
            .and_then(|seed| {
                studge_core::crypto::hpke::XwingRecipient::from_seed(*seed)
                    .public_bytes()
                    .map_err(|e| anyhow::anyhow!("{e}"))
            })?;
        Ok(IdentityPair {
            account_id: self.account_id,
            ed25519: self.identity.public_bytes(),
            x25519: x25519_public,
            mlkem768,
            xwing,
        })
    }
}

/// Parses the grouped base32 display form of a code back to raw bytes.
fn code_from_display(display: &str) -> Result<InviteCode> {
    let compact: String = display.chars().filter(|c| *c != ' ').collect();
    if compact.len() != 52 {
        return Err(anyhow::anyhow!("code must be 52 base32 chars"));
    }
    let mut out = [0u8; 32];
    let mut bitbuf: u32 = 0;
    let mut bits = 0;
    let mut pos = 0;
    for ch in compact.chars() {
        let idx = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
            .find(ch)
            .ok_or_else(|| anyhow::anyhow!("bad base32 char"))? as u32;
        bitbuf = (bitbuf << 5) | idx;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out[pos] = ((bitbuf >> bits) & 0xff) as u8;
            pos += 1;
        }
    }
    if pos != 32 {
        return Err(anyhow::anyhow!("bad code length"));
    }
    Ok(InviteCode::from_bytes(out))
}

fn role_of(s: &str) -> Result<Role> {
    match s {
        "owner" => Ok(Role::Owner),
        "editor" => Ok(Role::Editor),
        "viewer" => Ok(Role::Viewer),
        _ => Err(anyhow::anyhow!("role must be owner|editor|viewer")),
    }
}

fn load_vault_view(
    app: &App,
    ctx: &ShareContext,
    vault_id: [u8; 16],
) -> Result<(
    MembershipView,
    Dag,
    studge_core::oplog::VaultKeyRing,
    studge_core::oplog::devices::DeviceRegistry,
)> {
    let mut store = app.open_store()?;
    let bundle = store
        .get_bundle(&ctx.account_id)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .context("no bundle")?;
    let devices = studge_core::account::device_registry_from_bundle(&ctx.account_key, &bundle)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    // 1.7: sharing REFUSES when any op failed verification — a share exports
    // this device's history to another device, so a partial view must never
    // be shared silently (matches the desktop behavior).
    let (dag, rejected) = vault_util::load_dag_counted(&mut store, vault_id, &devices)?;
    if rejected > 0 {
        return Err(anyhow::anyhow!(
            "{rejected} op(s) failed verification; refusing to share until they are resolved"
        ));
    }
    // K2: load every stored vault key (verified against its key id); the
    // view and any new membership op use the ring's write key.
    let ring =
        studge_core::oplog::load_vault_keyring(&mut store, &ctx.account_key, &vault_id, &dag)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    let fp = KtEntry::key_fingerprint(&ctx.identity.public_bytes());
    let mut view = MembershipView::genesis(
        vault_id,
        ctx.account_id,
        fp,
        &Timestamp::now().map_err(|e| anyhow::anyhow!("{e}"))?,
    );
    // F1: replay in DAG order ((lamport, hash)) through the ONE shared core
    // function; each op opens with the key it names. The old code sorted the
    // reachable hashes (random order) and applied in that order, so after two
    // share-adds about half the vaults failed with "membership rollback
    // rejected". A failing membership op stays a hard error.
    studge_core::share::ops::replay_membership_ops(
        &mut view,
        &dag,
        &ring,
        &ctx.identity.public_bytes(),
    )
    .map_err(|e| anyhow::anyhow!("membership op failed to apply: {e}"))?;
    Ok((view, dag, ring, devices))
}

pub fn invite(vault: String, role: String) -> Result<()> {
    let app = App::new()?;
    let cfg = Config::load(&app.home.join("config.json"))?;
    let ctx = load_context(&app, &cfg)?;
    let vault_id = hex_id16(&vault)?;
    let role = role_of(&role)?;
    let now = Timestamp::now().map_err(|e| anyhow::anyhow!("{e}"))?;
    let (invite, sig) = Invite::create(&ctx.identity, ctx.account_id, vault_id, role, 1, &now)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let code = InviteCode::generate().map_err(|e| anyhow::anyhow!("{e}"))?;
    let link = invite.to_link(&sig).map_err(|e| anyhow::anyhow!("{e}"))?;
    println!("link: {link}");
    println!("code: {}", code.to_display());
    println!("(send the code by a different channel than the link; it expires in 24 h)");
    Ok(())
}

pub fn accept(link: String, code: String) -> Result<()> {
    let app = App::new()?;
    let cfg = Config::load(&app.home.join("config.json"))?;
    let ctx = load_context(&app, &cfg)?;
    let (invite, _sig) = Invite::from_link(&link).map_err(|e| anyhow::anyhow!("bad link: {e}"))?;
    let code = code_from_display(&code)?;
    let fp = KtEntry::key_fingerprint(&ctx.identity.public_bytes());
    let acc = Acceptance::create(&invite.invite_id, &code, ctx.account_id, fp)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let bytes = acc.to_cbor().map_err(|e| anyhow::anyhow!("{e}"))?;
    println!("{}", hex_encode(&bytes));
    println!(
        "(POST this acceptance to /v1/invites/{}/accept; the relay never sees the code)",
        hex_encode(&invite.invite_id)
    );
    Ok(())
}

pub fn verify(link: String, code: String, acceptance_hex: String) -> Result<()> {
    let app = App::new()?;
    let cfg = Config::load(&app.home.join("config.json"))?;
    let ctx = load_context(&app, &cfg)?;
    let (invite, sig) = Invite::from_link(&link).map_err(|e| anyhow::anyhow!("bad link: {e}"))?;
    invite
        .verify(&ctx.identity.public_bytes(), &sig)
        .map_err(|e| anyhow::anyhow!("invite signature: {e}"))?;
    let code = if code.bytes().all(|b| b.is_ascii_hexdigit()) && code.len() == 64 {
        let raw = hex_decode(&code)?;
        let mut a = [0u8; 32];
        a.copy_from_slice(&raw);
        InviteCode::from_bytes(a)
    } else {
        code_from_display(&code)?
    };
    let acc_bytes = hex_decode(&acceptance_hex)?;
    let acc =
        Acceptance::from_cbor(&acc_bytes).map_err(|e| anyhow::anyhow!("bad acceptance: {e}"))?;
    verify_acceptance(&acc, &code).map_err(|e| anyhow::anyhow!("MAC rejected: {e}"))?;
    println!(
        "acceptance verified; invitee account {} fingerprint {}",
        hex_encode(&acc.invitee_account_id),
        hex_encode(&acc.invitee_key_fingerprint)
    );
    Ok(())
}

pub fn safety_code_with(other_entry_hex: String) -> Result<()> {
    let app = App::new()?;
    let cfg = Config::load(&app.home.join("config.json"))?;
    let ctx = load_context(&app, &cfg)?;
    let other_bytes = hex_decode(&other_entry_hex)?;
    let other =
        KtEntry::from_cbor(&other_bytes).map_err(|e| anyhow::anyhow!("bad KT entry: {e}"))?;
    let other_pair = IdentityPair {
        account_id: other.account_id,
        ed25519: other.ed25519,
        x25519: other.x25519,
        mlkem768: other.mlkem768,
        xwing: other.xwing,
    };
    let code =
        safety_code(&ctx.identity_pair()?, &other_pair).map_err(|e| anyhow::anyhow!("{e}"))?;
    println!("{code}");
    Ok(())
}

pub fn list(vault: String) -> Result<()> {
    let app = App::new()?;
    let cfg = Config::load(&app.home.join("config.json"))?;
    let ctx = load_context(&app, &cfg)?;
    let vault_id = hex_id16(&vault)?;
    let (view, _dag, _ring, _devices) = load_vault_view(&app, &ctx, vault_id)?;
    println!(
        "vault {} key_epoch {}",
        hex_encode(&vault_id),
        view.key_epoch()
    );
    for (account, member) in view.members() {
        println!(
            "  {}  {}  fp {}",
            hex_encode(account),
            member.role.as_str(),
            hex_encode(&member.key_fingerprint)
        );
    }
    Ok(())
}

pub fn add(vault: String, member: String, role: String, member_fingerprint: String) -> Result<()> {
    let app = App::new()?;
    let cfg = Config::load(&app.home.join("config.json"))?;
    let ctx = load_context(&app, &cfg)?;
    let vault_id = hex_id16(&vault)?;
    let member_id = hex_id16(&member)?;
    let role = role_of(&role)?;
    if role == Role::Owner {
        return Err(anyhow::anyhow!("only one owner"));
    }
    let (view, dag, ring, _devices) = load_vault_view(&app, &ctx, vault_id)?;
    let vk = ring.write_key().map_err(|e| anyhow::anyhow!("{e}"))?;
    let now = Timestamp::now().map_err(|e| anyhow::anyhow!("{e}"))?;
    let new_epoch = view.key_epoch() + 1;
    let mut caps: Vec<SignedCapability> = view
        .members()
        .iter()
        .map(|(account, entry)| {
            let c = Capability {
                vault_id,
                member_account_id: *account,
                member_key_fingerprint: entry.key_fingerprint,
                role: entry.role,
                key_epoch: new_epoch,
                issued_at: now.clone(),
            };
            let signature = c.sign(&ctx.identity).map_err(|e| anyhow::anyhow!("{e}"))?;
            Ok(SignedCapability {
                capability: c,
                signature,
            })
        })
        .collect::<Result<_>>()?;
    // The member's key fingerprint comes from their KT entry (checked via KT on
    // real clients); the local CLI takes it explicitly.
    let fp_bytes = hex_decode(&member_fingerprint)?;
    if fp_bytes.len() != 32 {
        return Err(anyhow::anyhow!("member fingerprint must be 32 bytes hex"));
    }
    let mut fp = [0u8; 32];
    fp.copy_from_slice(&fp_bytes);
    let c = Capability {
        vault_id,
        member_account_id: member_id,
        member_key_fingerprint: fp,
        role,
        key_epoch: new_epoch,
        issued_at: now.clone(),
    };
    let signature = c.sign(&ctx.identity).map_err(|e| anyhow::anyhow!("{e}"))?;
    caps.push(SignedCapability {
        capability: c,
        signature,
    });
    let heads = dag.heads();
    let lamport = dag.lamport_max() + 1;
    let op_id: [u8; 16] =
        studge_core::crypto::random::array().map_err(|e| anyhow::anyhow!("{e}"))?;
    let op = build_membership_op(
        vault_id,
        op_id,
        heads,
        lamport,
        ctx.device_id,
        &now,
        vk,
        caps,
        new_epoch,
        &ctx.device_key,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut store = app.open_store()?;
    let op_id_hex = hex_encode(op.op().op_id());
    // S3 B1 (2026-12-30c): the guarded one-transaction commit — a write
    // prepared from replaced history is refused with a clear error and
    // writes nothing.
    store
        .commit_sync_point(&vault_id, &[op], None, None, &[])
        .map_err(vault_util::map_store_err)?;
    println!("membership op {} appended (epoch {})", op_id_hex, new_epoch);
    Ok(())
}

pub fn remove(vault: String, member: String, wraps: Vec<String>) -> Result<()> {
    // K8 (founder): member removal stays OFF. K6 showed that a removed
    // member's post-removal ops still verify and open for the remaining
    // members (R-0120, docs/THREAT_MODEL.md); the signed revocation record
    // (R-0107/R-0120, designed with S5/S9) is REQUIRED before removal
    // ships. The K2/K3 machinery behind remove_impl has landed. This
    // returns before App::new, so nothing is read or written.
    let _ = (vault, member, wraps);
    Err(anyhow::anyhow!("Removing a member is not available yet"))
}

/// The K3 removal implementation (build_removal_ops + commit_removal,
/// one transaction). Dead code while removal is off (K8): it goes live
/// only when the signed revocation record (R-0107/R-0120) lands.
#[allow(dead_code)]
fn remove_impl(vault: String, member: String, wraps: Vec<String>) -> Result<()> {
    let app = App::new()?;
    let cfg = Config::load(&app.home.join("config.json"))?;
    let ctx = load_context(&app, &cfg)?;
    let vault_id = hex_id16(&vault)?;
    let member_id = hex_id16(&member)?;
    let (mut view, dag, ring, devices) = load_vault_view(&app, &ctx, vault_id)?;
    let vk = ring.write_key().map_err(|e| anyhow::anyhow!("{e}"))?;
    if view.member(&member_id).is_none() {
        return Err(anyhow::anyhow!("not a member"));
    }
    let now = Timestamp::now().map_err(|e| anyhow::anyhow!("{e}"))?;
    let new_epoch = view.key_epoch() + 1;
    // New VK at the new epoch, wrapped to each remaining member. The CLI is
    // local-only, so the caller supplies each remaining member's X-Wing
    // public key as MEMBER_HEX=XWING_PUBKEY_HEX.
    let new_vk =
        studge_core::crypto::keys::VaultKey::generate().map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut wrap_list = Vec::new();
    for spec in &wraps {
        let (m, pk) = spec
            .split_once('=')
            .context("wrap spec must be MEMBER=XWING_PUBKEY")?;
        let mid = hex_id16(m)?;
        let pk_bytes = hex_decode(pk)?;
        let entry = view
            .member(&mid)
            .context("wrap target must be a remaining member")?;
        let wrap = VkShareWrap::wrap(
            &vault_id,
            mid,
            entry.key_fingerprint,
            &pk_bytes,
            new_epoch,
            &new_vk,
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        wrap_list.push(wrap);
    }
    // K3: capabilities for the remaining members at the new epoch.
    let caps: Vec<studge_core::share::capability::SignedCapability> = view
        .members()
        .iter()
        .filter(|(account, _)| **account != member_id)
        .map(|(account, entry)| {
            let c = studge_core::share::capability::Capability {
                vault_id,
                member_account_id: *account,
                member_key_fingerprint: entry.key_fingerprint,
                role: entry.role,
                key_epoch: new_epoch,
                issued_at: now.clone(),
            };
            let signature = c.sign(&ctx.identity).map_err(|e| anyhow::anyhow!("{e}"))?;
            Ok(studge_core::share::capability::SignedCapability {
                capability: c,
                signature,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    // K3: build the pair in the approved order (rotation op parented on the
    // membership op, lamport + 1), verify both against the DAG, then persist
    // ops + accepted marks + head + new key in ONE transaction.
    let (mop, rop, head) = build_removal_ops(
        &dag,
        &devices,
        vault_id,
        ctx.device_id,
        &now,
        vk,
        caps,
        new_epoch,
        wrap_list,
        &ctx.device_key,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut store = app.open_store()?;
    // Persist the new VK for the owner under the new epoch (vk-owner AAD).
    let env = studge_core::crypto::keys::wrap_vault_key(&ctx.account_key, &vault_id, &new_vk)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let key_id = studge_core::crypto::keys::vault_key_id(&new_vk, &vault_id);
    store
        .commit_removal(
            &vault_id,
            &[mop.clone(), rop.clone()],
            &head,
            (&key_id, &env),
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    // Apply the membership op so the printed view drops the member.
    apply_membership_op(&mut view, &mop, vk, &ctx.identity.public_bytes())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let _ = vk_share_aad;
    println!(
        "membership op {} + key_rotation op {} appended (epoch {}); removed member cannot read new ops (R-0105 wording: they keep what they already had)",
        hex_encode(mop.op().op_id()),
        hex_encode(rop.op().op_id()),
        new_epoch
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    /// K8: removal is off — it refuses with the clear message before
    /// opening the app or the store, so nothing can be written.
    #[test]
    fn remove_is_off_and_writes_nothing() {
        let err = super::remove(
            "00".repeat(16),
            "11".repeat(16),
            vec![format!("{}={}", "22".repeat(16), "33".repeat(32))],
        )
        .expect_err("removal must refuse while it is off");
        assert_eq!(err.to_string(), "Removing a member is not available yet");
    }
}

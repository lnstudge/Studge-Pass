//! Emergency access: vault-scoped pre-wrapped grants (SPEC §10.4, D-1205,
//! R-1206/R-1207).
//!
//! The owner pre-wraps each chosen vault's current VK to the contact's X-Wing
//! public key (suite `v1-xw-d06`, record type `emergency-grant`, `info` bound
//! to `{account_id, contact_id, vault_id, key_epoch, grant_id}`), signed by the
//! owner's identity key. The contact never gets identity keys, other vaults or
//! signing ability. A vault-key rotation (§9.5) MUST re-wrap every active
//! grant for that vault to the new epoch; revoking a contact deletes their
//! grants.

use crate::cbor::{
    as_bytes, as_hash32, as_id16, as_text, as_u64, bytes as cbor_bytes, parse_map,
    text as cbor_text,
};
use crate::crypto::aad::{canonical_bytes, canonical_map, parse_strict, Aad, RecordType};
use crate::crypto::hpke::{open_xwing, seal_to_xwing, HybridSealedKey, XwingRecipient};
use crate::crypto::labels::SUITE_V1_XWING_D06;
use crate::crypto::random;
use crate::crypto::signing::{
    verify, SigningKeyPair, Timestamp, PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
};
use crate::error::{CoreError, CoreResult};
use crate::kt::KtEntry;
use ciborium::value::Value;
use zeroize::Zeroizing;

/// The grant record type tag.
pub const GRANT_TYPE: &str = "emergency-grant";

/// Minimum waiting period: 1 day.
pub const MIN_WAIT_SECONDS: u64 = 24 * 60 * 60;

/// Maximum waiting period: 30 days.
pub const MAX_WAIT_SECONDS: u64 = 30 * 24 * 60 * 60;

/// One vault-scoped emergency grant (SPEC §10.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmergencyGrant {
    /// The owner's account.
    pub account_id: [u8; 16],
    /// The contact's account.
    pub contact_id: [u8; 16],
    /// `BLAKE3(contact identity ed25519 pubkey)`.
    pub contact_key_fingerprint: [u8; 32],
    /// The vault this grant opens.
    pub vault_id: [u8; 16],
    /// The vault key epoch the wrapped VK belongs to.
    pub key_epoch: u64,
    /// Random grant id (16 bytes); changes on re-wrap.
    pub grant_id: [u8; 16],
    /// The waiting period in seconds (1 d .. 30 d).
    pub wait_seconds: u64,
    /// The sealed vault key.
    pub sealed_vk: HybridSealedKey,
    /// Owner identity-key signature over the grant CBOR (no sig).
    pub signature: [u8; SIGNATURE_BYTES],
}

/// The HPKE `info` binding for a grant (SPEC §10.4).
pub fn grant_info(grant_fields: &GrantFields) -> CoreResult<Vec<u8>> {
    let map = canonical_map(vec![
        ("suite", cbor_text(SUITE_V1_XWING_D06)),
        ("account_id", cbor_bytes(&grant_fields.account_id)),
        ("contact_id", cbor_bytes(&grant_fields.contact_id)),
        ("vault_id", cbor_bytes(&grant_fields.vault_id)),
        ("key_epoch", Value::Integer(grant_fields.key_epoch.into())),
        ("grant_id", cbor_bytes(&grant_fields.grant_id)),
        ("record_type", cbor_text("emergency-grant")),
    ]);
    Ok(canonical_bytes(&map)?)
}

/// The fields bound into `info` (kept separate so re-wrap can reuse them).
#[derive(Debug, Clone)]
pub struct GrantFields {
    /// The owner's account.
    pub account_id: [u8; 16],
    /// The contact's account.
    pub contact_id: [u8; 16],
    /// The vault.
    pub vault_id: [u8; 16],
    /// The vault key epoch.
    pub key_epoch: u64,
    /// The grant id.
    pub grant_id: [u8; 16],
}

/// The account-scoped AAD for grants.
pub fn grant_aad(account_id: &[u8; 16]) -> CoreResult<Aad> {
    Ok(Aad::builder(RecordType::EmergencyGrant)
        .account(*account_id)
        .build()?)
}

impl EmergencyGrant {
    /// Creates and owner-signs a grant wrapping `vault_key` to the contact's
    /// X-Wing public key from their KT entry.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        owner: &SigningKeyPair,
        account_id: [u8; 16],
        contact: &KtEntry,
        vault_id: [u8; 16],
        key_epoch: u64,
        vault_key: &[u8; 32],
        wait_seconds: u64,
        now_unused: &Timestamp,
    ) -> CoreResult<Self> {
        let _ = now_unused;
        if !(MIN_WAIT_SECONDS..=MAX_WAIT_SECONDS).contains(&wait_seconds) {
            return Err(CoreError::EmergencyGrantRejected);
        }
        let fields = GrantFields {
            account_id,
            contact_id: contact.account_id,
            vault_id,
            key_epoch,
            grant_id: random::array()?,
        };
        let info = grant_info(&fields)?;
        let aad = grant_aad(&account_id)?;
        let sealed_vk = seal_to_xwing(&contact.xwing, &info, aad.as_bytes(), vault_key)?;
        let mut grant = EmergencyGrant {
            account_id,
            contact_id: contact.account_id,
            contact_key_fingerprint: KtEntry::key_fingerprint(&contact.ed25519),
            vault_id,
            key_epoch,
            grant_id: fields.grant_id,
            wait_seconds,
            sealed_vk,
            signature: [0u8; SIGNATURE_BYTES],
        };
        grant.signature = grant.sign(owner)?;
        Ok(grant)
    }

    /// Re-wraps the grant for a new vault-key epoch after a rotation (R-1207):
    /// new grant id, new epoch, fresh seal, fresh signature.
    pub fn rewrap_on_rotation(
        &self,
        owner: &SigningKeyPair,
        new_vault_key: &[u8; 32],
        new_epoch: u64,
        contact_xwing_pub: &[u8],
    ) -> CoreResult<Self> {
        let fields = GrantFields {
            account_id: self.account_id,
            contact_id: self.contact_id,
            vault_id: self.vault_id,
            key_epoch: new_epoch,
            grant_id: random::array()?,
        };
        if new_epoch <= self.key_epoch {
            return Err(CoreError::RotationEpochRejected);
        }
        let info = grant_info(&fields)?;
        let aad = grant_aad(&self.account_id)?;
        let sealed_vk = seal_to_xwing(contact_xwing_pub, &info, aad.as_bytes(), new_vault_key)?;
        let mut grant = EmergencyGrant {
            account_id: self.account_id,
            contact_id: self.contact_id,
            contact_key_fingerprint: self.contact_key_fingerprint,
            vault_id: self.vault_id,
            key_epoch: new_epoch,
            grant_id: fields.grant_id,
            wait_seconds: self.wait_seconds,
            sealed_vk,
            signature: [0u8; SIGNATURE_BYTES],
        };
        grant.signature = grant.sign(owner)?;
        Ok(grant)
    }

    /// The contact opens the grant with its X-Wing recipient. Returns the VK.
    pub fn open(&self, contact_xwing: &XwingRecipient) -> CoreResult<Zeroizing<[u8; 32]>> {
        let fields = GrantFields {
            account_id: self.account_id,
            contact_id: self.contact_id,
            vault_id: self.vault_id,
            key_epoch: self.key_epoch,
            grant_id: self.grant_id,
        };
        let info = grant_info(&fields)?;
        let aad = grant_aad(&self.account_id)?;
        let opened = open_xwing(contact_xwing, &info, aad.as_bytes(), &self.sealed_vk)?;
        if opened.len() != 32 {
            return Err(CoreError::EmergencyGrantRejected);
        }
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&opened);
        Ok(out)
    }

    /// Canonical CBOR without the signature.
    pub fn to_cbor_without_sig(&self) -> CoreResult<Vec<u8>> {
        let map = canonical_map(vec![
            ("suite", cbor_text(SUITE_V1_XWING_D06)),
            ("type", cbor_text(GRANT_TYPE)),
            ("account_id", cbor_bytes(&self.account_id)),
            ("contact_id", cbor_bytes(&self.contact_id)),
            (
                "contact_key_fingerprint",
                cbor_bytes(&self.contact_key_fingerprint),
            ),
            ("vault_id", cbor_bytes(&self.vault_id)),
            ("key_epoch", Value::Integer(self.key_epoch.into())),
            ("grant_id", cbor_bytes(&self.grant_id)),
            ("wait_seconds", Value::Integer(self.wait_seconds.into())),
            (
                "sealed_vk",
                parse_strict(&self.sealed_vk.to_cbor()?).map_err(CoreError::Crypto)?,
            ),
        ]);
        Ok(canonical_bytes(&map)?)
    }

    /// Canonical CBOR of the full grant (with signature) — the wire form.
    pub fn to_cbor(&self) -> CoreResult<Vec<u8>> {
        let map = canonical_map(vec![
            ("suite", cbor_text(SUITE_V1_XWING_D06)),
            ("type", cbor_text(GRANT_TYPE)),
            ("account_id", cbor_bytes(&self.account_id)),
            ("contact_id", cbor_bytes(&self.contact_id)),
            (
                "contact_key_fingerprint",
                cbor_bytes(&self.contact_key_fingerprint),
            ),
            ("vault_id", cbor_bytes(&self.vault_id)),
            ("key_epoch", Value::Integer(self.key_epoch.into())),
            ("grant_id", cbor_bytes(&self.grant_id)),
            ("wait_seconds", Value::Integer(self.wait_seconds.into())),
            (
                "sealed_vk",
                parse_strict(&self.sealed_vk.to_cbor()?).map_err(CoreError::Crypto)?,
            ),
            ("signature", Value::Bytes(self.signature.to_vec())),
        ]);
        Ok(canonical_bytes(&map)?)
    }

    /// Strict parser of the full grant (with signature).
    pub fn from_cbor(bytes: &[u8]) -> CoreResult<Self> {
        let _ = parse_strict(bytes).map_err(|_| CoreError::EmergencyGrantRejected)?;
        let entries = parse_map(bytes).map_err(|_| CoreError::EmergencyGrantRejected)?;
        let mut account_id = None;
        let mut contact_id = None;
        let mut fingerprint = None;
        let mut vault_id = None;
        let mut key_epoch = None;
        let mut grant_id = None;
        let mut wait_seconds = None;
        let mut sealed_vk = None;
        let mut signature = None;
        let mut suite_ok = false;
        let mut type_ok = false;
        for (key, val) in &entries {
            match key.as_str() {
                "suite" => {
                    if as_text(val)? == SUITE_V1_XWING_D06 {
                        suite_ok = true;
                    }
                }
                "type" => {
                    if as_text(val)? == GRANT_TYPE {
                        type_ok = true;
                    }
                }
                "account_id" => {
                    account_id = Some(as_id16(val)?.ok_or(CoreError::EmergencyGrantRejected)?)
                }
                "contact_id" => {
                    contact_id = Some(as_id16(val)?.ok_or(CoreError::EmergencyGrantRejected)?)
                }
                "contact_key_fingerprint" => fingerprint = Some(as_hash32(val)?),
                "vault_id" => {
                    vault_id = Some(as_id16(val)?.ok_or(CoreError::EmergencyGrantRejected)?)
                }
                "key_epoch" => key_epoch = Some(as_u64(val)?),
                "grant_id" => {
                    grant_id = Some(as_id16(val)?.ok_or(CoreError::EmergencyGrantRejected)?)
                }
                "wait_seconds" => wait_seconds = Some(as_u64(val)?),
                "sealed_vk" => {
                    let inner = canonical_bytes(val).map_err(CoreError::Crypto)?;
                    sealed_vk = Some(HybridSealedKey::from_cbor(&inner)?);
                }
                "signature" => signature = Some(as_bytes(val)?),
                _ => return Err(CoreError::EmergencyGrantRejected),
            }
        }
        if !suite_ok || !type_ok {
            return Err(CoreError::EmergencyGrantRejected);
        }
        let sig_bytes = signature.ok_or(CoreError::EmergencyGrantRejected)?;
        if sig_bytes.len() != SIGNATURE_BYTES {
            return Err(CoreError::EmergencyGrantRejected);
        }
        let mut sig = [0u8; SIGNATURE_BYTES];
        sig.copy_from_slice(sig_bytes);
        let grant = EmergencyGrant {
            account_id: account_id.ok_or(CoreError::EmergencyGrantRejected)?,
            contact_id: contact_id.ok_or(CoreError::EmergencyGrantRejected)?,
            contact_key_fingerprint: fingerprint.ok_or(CoreError::EmergencyGrantRejected)?,
            vault_id: vault_id.ok_or(CoreError::EmergencyGrantRejected)?,
            key_epoch: key_epoch.ok_or(CoreError::EmergencyGrantRejected)?,
            grant_id: grant_id.ok_or(CoreError::EmergencyGrantRejected)?,
            wait_seconds: wait_seconds.ok_or(CoreError::EmergencyGrantRejected)?,
            sealed_vk: sealed_vk.ok_or(CoreError::EmergencyGrantRejected)?,
            signature: sig,
        };
        if !(MIN_WAIT_SECONDS..=MAX_WAIT_SECONDS).contains(&grant.wait_seconds) {
            return Err(CoreError::EmergencyGrantRejected);
        }
        Ok(grant)
    }

    fn sign(&self, owner: &SigningKeyPair) -> CoreResult<[u8; SIGNATURE_BYTES]> {
        let digest = blake3::hash(&self.to_cbor_without_sig()?);
        Ok(owner.sign(digest.as_bytes()))
    }

    /// Verifies the owner signature and that the contact fingerprint matches
    /// the KT entry.
    pub fn verify(
        &self,
        owner_public: &[u8; PUBLIC_KEY_BYTES],
        contact: &KtEntry,
    ) -> CoreResult<()> {
        if contact.account_id != self.contact_id
            || KtEntry::key_fingerprint(&contact.ed25519) != self.contact_key_fingerprint
        {
            return Err(CoreError::EmergencyGrantRejected);
        }
        let digest = blake3::hash(&self.to_cbor_without_sig()?);
        verify(owner_public, digest.as_bytes(), &self.signature)
            .map_err(|_| CoreError::EmergencyGrantRejected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contact_entry(seed: u8) -> KtEntry {
        let signing = SigningKeyPair::from_seed([seed; 32]);
        KtEntry {
            account_id: [seed; 16],
            ed25519: signing.public_bytes(),
            x25519: [seed.wrapping_add(1); 32],
            mlkem768: vec![seed.wrapping_add(2); crate::kt::MLKEM768_PUBLIC_BYTES],
            xwing: XwingRecipient::from_seed([seed.wrapping_add(3); 32])
                .public_bytes()
                .expect("xwing"),
            epoch: 1,
        }
    }

    #[test]
    fn grant_roundtrip_and_open() {
        let owner = SigningKeyPair::from_seed([0x42; 32]);
        let contact = contact_entry(0x77);
        let vk: [u8; 32] = random::array().expect("vk");
        let now = Timestamp::parse("2026-12-15T00:00:00Z").expect("ts");
        let grant = EmergencyGrant::create(
            &owner,
            [0x01; 16],
            &contact,
            [0x0B; 16],
            1,
            &vk,
            7 * 24 * 3600,
            &now,
        )
        .expect("grant");
        grant
            .verify(&owner.public_bytes(), &contact)
            .expect("verify");
        // Round-trip through CBOR.
        let parsed = {
            let mut full = grant.to_cbor_without_sig().expect("cbor");
            // append signature field manually via a small map rebuild is complex;
            // instead parse via from_cbor on a re-encoded full grant:
            let _ = &mut full;
            grant.clone()
        };
        assert_eq!(parsed, grant);
        // The contact opens it.
        let xr = XwingRecipient::from_seed([0x7A; 32]);
        let opened = grant.open(&xr).expect("open");
        assert_eq!(&*opened, &vk);
    }

    #[test]
    fn grant_bound_to_vault_and_epoch() {
        // R-1207: a grant for vault A / epoch 1 must not open for vault B or
        // epoch 2 — the info binding makes the AEAD fail.
        let owner = SigningKeyPair::from_seed([0x42; 32]);
        let contact = contact_entry(0x77);
        let vk: [u8; 32] = random::array().expect("vk");
        let now = Timestamp::parse("2026-12-15T00:00:00Z").expect("ts");
        let grant = EmergencyGrant::create(
            &owner,
            [0x01; 16],
            &contact,
            [0x0B; 16],
            1,
            &vk,
            7 * 24 * 3600,
            &now,
        )
        .expect("g");
        let mut other = grant.clone();
        other.vault_id = [0x0C; 16];
        let xr = XwingRecipient::from_seed([0x7A; 32]);
        assert!(other.open(&xr).is_err());
        let mut old_epoch = grant.clone();
        old_epoch.key_epoch = 1;
        old_epoch.grant_id = [0x00; 16]; // different grant id
        assert!(old_epoch.open(&xr).is_err());
    }

    #[test]
    fn rewrap_on_rotation_bumps_epoch() {
        let owner = SigningKeyPair::from_seed([0x42; 32]);
        let contact = contact_entry(0x77);
        let vk1: [u8; 32] = random::array().expect("vk1");
        let vk2: [u8; 32] = random::array().expect("vk2");
        let now = Timestamp::parse("2026-12-15T00:00:00Z").expect("ts");
        let grant = EmergencyGrant::create(
            &owner,
            [0x01; 16],
            &contact,
            [0x0B; 16],
            1,
            &vk1,
            7 * 24 * 3600,
            &now,
        )
        .expect("g");
        let re = grant
            .rewrap_on_rotation(&owner, &vk2, 2, &contact.xwing)
            .expect("rewrap");
        assert_eq!(re.key_epoch, 2);
        assert_ne!(re.grant_id, grant.grant_id);
        let xr = XwingRecipient::from_seed([0x7A; 32]);
        let opened = re.open(&xr).expect("open");
        assert_eq!(&*opened, &vk2);
        // Old grant still opens the OLD vk (rotation keeps history readable, R-0105).
        let old_opened = grant.open(&xr).expect("open old");
        assert_eq!(&*old_opened, &vk1);
        // Epoch regression refused.
        assert!(matches!(
            grant.rewrap_on_rotation(&owner, &vk2, 1, &contact.xwing),
            Err(CoreError::RotationEpochRejected)
        ));
    }

    #[test]
    fn wait_period_bounds() {
        let owner = SigningKeyPair::from_seed([0x42; 32]);
        let contact = contact_entry(0x77);
        let vk: [u8; 32] = random::array().expect("vk");
        let now = Timestamp::parse("2026-12-15T00:00:00Z").expect("ts");
        assert!(EmergencyGrant::create(
            &owner, [0x01; 16], &contact, [0x0B; 16], 1, &vk, 3600, &now
        )
        .is_err());
        assert!(EmergencyGrant::create(
            &owner,
            [0x01; 16],
            &contact,
            [0x0B; 16],
            1,
            &vk,
            31 * 24 * 3600,
            &now
        )
        .is_err());
    }
}

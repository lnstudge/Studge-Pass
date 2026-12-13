//! Vault-key shares and key rotation (SPEC §9.2, §9.5; D-1101, D-1103).
//!
//! - A share-wrap seals the vault key to one member's X-Wing public key with
//!   suite `v1-xw-d06`; the HPKE `info` is
//!   `CBOR{suite, scope: vault_id, record_type: "vk-share", member_id,
//!   key_epoch}` and the AEAD `aad` is the vault-scoped `vk-share` record, so a
//!   wrap cannot be replayed to another member, vault or epoch (R-1112).
//! - A `key_rotation` op's payload carries the new epoch and one wrap per
//!   remaining member; new ops are sealed under the new epoch's op-payload
//!   key, old ops stay readable with the old epoch's key (D-1103).

use crate::cbor::{
    as_array, as_hash32, as_id16, as_text, as_u64, bytes as cbor_bytes, parse_map,
    text as cbor_text,
};
use crate::crypto::aad::{canonical_bytes, canonical_map, Aad, RecordType};
use crate::crypto::error::CryptoError;
use crate::crypto::hpke::{seal_to_xwing, HybridSealedKey, XWING_PUBLIC_KEY_BYTES};
use crate::crypto::keys::VaultKey;
use crate::crypto::labels::SUITE_V1_XWING_D06;
use crate::error::{CoreError, CoreResult};
use crate::share::capability::SignedCapability;
use ciborium::value::Value;

/// The HPKE `info` for a vk-share wrap (SPEC §9.2).
pub fn vk_share_info(
    vault_id: &[u8; 16],
    member_id: &[u8; 16],
    key_epoch: u64,
) -> CoreResult<Vec<u8>> {
    let map = canonical_map(vec![
        ("suite", cbor_text(SUITE_V1_XWING_D06)),
        ("scope", cbor_bytes(vault_id)),
        ("record_type", cbor_text("vk-share")),
        ("member_id", cbor_bytes(member_id)),
        ("key_epoch", Value::Integer(key_epoch.into())),
    ]);
    Ok(canonical_bytes(&map)?)
}

/// The AEAD `aad` for a vk-share wrap: the vault-scoped `vk-share` record.
pub fn vk_share_aad(vault_id: &[u8; 16]) -> CoreResult<Aad> {
    Ok(Aad::builder(RecordType::VkShare).vault(*vault_id).build()?)
}

/// One member's wrap of the vault key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VkShareWrap {
    /// The member account.
    pub member_account_id: [u8; 16],
    /// `BLAKE3(member identity ed25519 pubkey)`.
    pub member_key_fingerprint: [u8; 32],
    /// The X-Wing sealed vault key.
    pub sealed: HybridSealedKey,
}

impl VkShareWrap {
    /// Seals `vk` to the member's X-Wing public key for `key_epoch`.
    pub fn wrap(
        vault_id: &[u8; 16],
        member_account_id: [u8; 16],
        member_key_fingerprint: [u8; 32],
        member_xwing_public: &[u8],
        key_epoch: u64,
        vk: &VaultKey,
    ) -> CoreResult<Self> {
        if member_xwing_public.len() != XWING_PUBLIC_KEY_BYTES {
            return Err(CoreError::InvalidLength {
                expected: XWING_PUBLIC_KEY_BYTES,
                actual: member_xwing_public.len(),
            });
        }
        let info = vk_share_info(vault_id, &member_account_id, key_epoch)?;
        let aad = vk_share_aad(vault_id)?;
        let sealed = seal_to_xwing(member_xwing_public, &info, aad.as_bytes(), vk.as_bytes())?;
        Ok(Self {
            member_account_id,
            member_key_fingerprint,
            sealed,
        })
    }

    /// Canonical CBOR of the wrap.
    pub fn to_cbor(&self) -> CoreResult<Vec<u8>> {
        let map = canonical_map(vec![
            ("member_account_id", cbor_bytes(&self.member_account_id)),
            (
                "member_key_fingerprint",
                cbor_bytes(&self.member_key_fingerprint),
            ),
            ("sealed", {
                let bytes = self.sealed.to_cbor()?;
                ciborium::de::from_reader(&bytes[..])
                    .map_err(|_| CoreError::Crypto(CryptoError::MalformedCbor))?
            }),
        ]);
        Ok(canonical_bytes(&map)?)
    }

    /// Strict parser for [`VkShareWrap::to_cbor`].
    pub fn from_cbor(bytes: &[u8]) -> CoreResult<Self> {
        let entries = parse_map(bytes)?;
        let expected = ["member_account_id", "member_key_fingerprint", "sealed"];
        if entries.len() != expected.len() {
            return Err(CoreError::MalformedPayload);
        }
        let find = |name: &str| -> CoreResult<&Value> {
            entries
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value)
                .ok_or(CoreError::MalformedPayload)
        };
        for (key, _) in &entries {
            if !expected.contains(&key.as_str()) {
                return Err(CoreError::MalformedPayload);
            }
        }
        let member_account_id =
            as_id16(find("member_account_id")?)?.ok_or(CoreError::MalformedPayload)?;
        let member_key_fingerprint = as_hash32(find("member_key_fingerprint")?)?;
        let sealed_bytes = {
            let mut out = Vec::new();
            ciborium::ser::into_writer(find("sealed")?, &mut out)
                .map_err(|_| CoreError::Crypto(CryptoError::MalformedCbor))?;
            out
        };
        let sealed_bytes = canonical_bytes(
            &crate::crypto::aad::parse_strict(&sealed_bytes).map_err(CoreError::Crypto)?,
        )?;
        let sealed = HybridSealedKey::from_cbor(&sealed_bytes).map_err(CoreError::Crypto)?;
        Ok(Self {
            member_account_id,
            member_key_fingerprint,
            sealed,
        })
    }
}

/// The payload of a `key_rotation` op (sealed under the **current** epoch's
/// op-payload key with record type `op/key-rotation`, SPEC §9.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationPayload {
    /// The new key epoch (must be current + 1).
    pub key_epoch: u64,
    /// One wrap per remaining member.
    pub wraps: Vec<VkShareWrap>,
}

impl RotationPayload {
    /// Canonical CBOR.
    pub fn to_cbor(&self) -> CoreResult<Vec<u8>> {
        let wraps = self
            .wraps
            .iter()
            .map(|wrap| {
                let bytes = wrap.to_cbor()?;
                ciborium::de::from_reader(&bytes[..])
                    .map_err(|_| CoreError::Crypto(CryptoError::MalformedCbor))
            })
            .collect::<CoreResult<Vec<Value>>>()?;
        let map = canonical_map(vec![
            ("suite", cbor_text(crate::crypto::labels::SUITE_V1)),
            ("type", cbor_text("key-rotation")),
            ("key_epoch", Value::Integer(self.key_epoch.into())),
            ("wraps", Value::Array(wraps)),
        ]);
        Ok(canonical_bytes(&map)?)
    }

    /// Strict parser for [`RotationPayload::to_cbor`].
    pub fn from_cbor(bytes: &[u8]) -> CoreResult<Self> {
        let entries = parse_map(bytes)?;
        let expected = ["suite", "type", "key_epoch", "wraps"];
        if entries.len() != expected.len() {
            return Err(CoreError::MalformedPayload);
        }
        let find = |name: &str| -> CoreResult<&Value> {
            entries
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value)
                .ok_or(CoreError::MalformedPayload)
        };
        for (key, _) in &entries {
            if !expected.contains(&key.as_str()) {
                return Err(CoreError::MalformedPayload);
            }
        }
        if as_text(find("suite")?)? != crate::crypto::labels::SUITE_V1 {
            return Err(CoreError::Crypto(CryptoError::UnknownSuite));
        }
        if as_text(find("type")?)? != "key-rotation" {
            return Err(CoreError::Crypto(CryptoError::UnsupportedRecordType));
        }
        let key_epoch = as_u64(find("key_epoch")?)?;
        let mut wraps = Vec::new();
        for item in as_array(find("wraps")?)? {
            let mut out = Vec::new();
            ciborium::ser::into_writer(item, &mut out)
                .map_err(|_| CoreError::Crypto(CryptoError::MalformedCbor))?;
            let canonical = canonical_bytes(
                &crate::crypto::aad::parse_strict(&out).map_err(CoreError::Crypto)?,
            )?;
            wraps.push(VkShareWrap::from_cbor(&canonical)?);
        }
        Ok(Self { key_epoch, wraps })
    }
}

/// The payload of a `membership` op (sealed under the current op-payload key
/// with record type `op/membership`, SPEC §9.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipPayload {
    /// The key epoch this membership view applies to.
    pub key_epoch: u64,
    /// The full member list, each with an owner-signed capability.
    pub capabilities: Vec<SignedCapability>,
}

impl MembershipPayload {
    /// Canonical CBOR.
    pub fn to_cbor(&self) -> CoreResult<Vec<u8>> {
        let caps = self
            .capabilities
            .iter()
            .map(|cap| {
                let bytes = cap.to_cbor()?;
                ciborium::de::from_reader(&bytes[..])
                    .map_err(|_| CoreError::Crypto(CryptoError::MalformedCbor))
            })
            .collect::<CoreResult<Vec<Value>>>()?;
        let map = canonical_map(vec![
            ("suite", cbor_text(crate::crypto::labels::SUITE_V1)),
            ("type", cbor_text("membership")),
            ("key_epoch", Value::Integer(self.key_epoch.into())),
            ("capabilities", Value::Array(caps)),
        ]);
        Ok(canonical_bytes(&map)?)
    }

    /// Strict parser for [`MembershipPayload::to_cbor`].
    pub fn from_cbor(bytes: &[u8]) -> CoreResult<Self> {
        let entries = parse_map(bytes)?;
        let expected = ["suite", "type", "key_epoch", "capabilities"];
        if entries.len() != expected.len() {
            return Err(CoreError::MalformedPayload);
        }
        let find = |name: &str| -> CoreResult<&Value> {
            entries
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value)
                .ok_or(CoreError::MalformedPayload)
        };
        for (key, _) in &entries {
            if !expected.contains(&key.as_str()) {
                return Err(CoreError::MalformedPayload);
            }
        }
        if as_text(find("suite")?)? != crate::crypto::labels::SUITE_V1 {
            return Err(CoreError::Crypto(CryptoError::UnknownSuite));
        }
        if as_text(find("type")?)? != "membership" {
            return Err(CoreError::Crypto(CryptoError::UnsupportedRecordType));
        }
        let key_epoch = as_u64(find("key_epoch")?)?;
        let mut capabilities = Vec::new();
        for item in as_array(find("capabilities")?)? {
            let mut out = Vec::new();
            ciborium::ser::into_writer(item, &mut out)
                .map_err(|_| CoreError::Crypto(CryptoError::MalformedCbor))?;
            let canonical = canonical_bytes(
                &crate::crypto::aad::parse_strict(&out).map_err(CoreError::Crypto)?,
            )?;
            capabilities.push(SignedCapability::from_cbor(&canonical)?);
        }
        Ok(Self {
            key_epoch,
            capabilities,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hpke::XwingRecipient;

    const VAULT: [u8; 16] = [0x22; 16];

    #[test]
    fn vk_share_info_binds_vault_member_epoch() {
        let a = vk_share_info(&VAULT, &[0x01; 16], 1).expect("a");
        let b = vk_share_info(&VAULT, &[0x02; 16], 1).expect("b");
        let c = vk_share_info(&VAULT, &[0x01; 16], 2).expect("c");
        let d = vk_share_info(&[0x99; 16], &[0x01; 16], 1).expect("d");
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
    }

    #[test]
    fn wrap_round_trip_and_replay_rejection() {
        let recipient = XwingRecipient::generate().expect("gen");
        let public = recipient.public_bytes().expect("pk");
        let vk = VaultKey::from_bytes([0x42; 32]);
        let wrap =
            VkShareWrap::wrap(&VAULT, [0x01; 16], [0x03; 32], &public, 1, &vk).expect("wrap");
        let bytes = wrap.to_cbor().expect("encode");
        assert_eq!(VkShareWrap::from_cbor(&bytes).expect("parse"), wrap);

        // Opens under the right member+epoch only.
        let info = vk_share_info(&VAULT, &[0x01; 16], 1).expect("info");
        let aad = vk_share_aad(&VAULT).expect("aad");
        let opened =
            crate::crypto::hpke::open_xwing(&recipient, &info, aad.as_bytes(), &wrap.sealed)
                .expect("open");
        assert_eq!(&opened[..], vk.as_bytes());

        // Wrong member id (replay to another member) fails.
        let wrong_member = vk_share_info(&VAULT, &[0x02; 16], 1).expect("info");
        assert!(crate::crypto::hpke::open_xwing(
            &recipient,
            &wrong_member,
            aad.as_bytes(),
            &wrap.sealed
        )
        .is_err());
        // Wrong epoch fails.
        let wrong_epoch = vk_share_info(&VAULT, &[0x01; 16], 2).expect("info");
        assert!(crate::crypto::hpke::open_xwing(
            &recipient,
            &wrong_epoch,
            aad.as_bytes(),
            &wrap.sealed
        )
        .is_err());
        // Wrong vault fails (AAD).
        let wrong_aad = vk_share_aad(&[0x99; 16]).expect("aad");
        assert!(crate::crypto::hpke::open_xwing(
            &recipient,
            &info,
            wrong_aad.as_bytes(),
            &wrap.sealed
        )
        .is_err());
        // Wrong recipient fails.
        let other = XwingRecipient::generate().expect("gen");
        assert!(
            crate::crypto::hpke::open_xwing(&other, &info, aad.as_bytes(), &wrap.sealed).is_err()
        );
    }

    #[test]
    fn rotation_and_membership_payloads_round_trip() {
        let recipient = XwingRecipient::generate().expect("gen");
        let public = recipient.public_bytes().expect("pk");
        let vk = VaultKey::from_bytes([0x42; 32]);
        let wrap =
            VkShareWrap::wrap(&VAULT, [0x01; 16], [0x03; 32], &public, 2, &vk).expect("wrap");
        let rotation = RotationPayload {
            key_epoch: 2,
            wraps: vec![wrap],
        };
        let bytes = rotation.to_cbor().expect("encode");
        assert_eq!(RotationPayload::from_cbor(&bytes).expect("parse"), rotation);

        let membership = MembershipPayload {
            key_epoch: 2,
            capabilities: vec![],
        };
        let bytes = membership.to_cbor().expect("encode");
        assert_eq!(
            MembershipPayload::from_cbor(&bytes).expect("parse"),
            membership
        );
    }
}

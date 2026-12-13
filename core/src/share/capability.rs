//! Owner-signed capabilities (SPEC §9.1, D-1102).
//!
//! A capability says "account X is a member of vault V with role R at key
//! epoch E". It is signed by the vault **owner's identity signing key** over
//! the BLAKE3 digest of its canonical CBOR (D-0207), so a signature can never
//! be replayed in another role. Clients reject membership ops whose
//! capabilities do not verify against the owner key pinned via the KT log.

use crate::cbor::{
    as_hash32, as_id16, as_text, as_u64, bytes as cbor_bytes, parse_map, text as cbor_text,
};
use crate::crypto::aad::{canonical_bytes, canonical_map};
use crate::crypto::error::CryptoError;
use crate::crypto::signing::{
    verify, SigningKeyPair, Timestamp, PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
};
use crate::error::{CoreError, CoreResult};
use crate::kt::KtEntry;
use ciborium::value::Value;

/// The capability record type tag (domain separation, D-0106).
pub const CAPABILITY_TYPE: &str = "capability";

/// A member's role (SPEC §9.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Full control: membership changes, rotation, content ops.
    Owner,
    /// Content ops only.
    Editor,
    /// Honest clients refuse this member's writes; they can still read
    /// everything (the VK is in their hands) — stated plainly in SPEC §9.1.
    Viewer,
}

impl Role {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Editor => "editor",
            Self::Viewer => "viewer",
        }
    }

    /// Parses a wire name; unknown roles are rejected.
    pub fn parse(value: &str) -> CoreResult<Self> {
        match value {
            "owner" => Ok(Self::Owner),
            "editor" => Ok(Self::Editor),
            "viewer" => Ok(Self::Viewer),
            _ => Err(CoreError::MalformedPayload),
        }
    }
}

/// One capability: a signed membership statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    /// The vault.
    pub vault_id: [u8; 16],
    /// The member account.
    pub member_account_id: [u8; 16],
    /// `BLAKE3(member identity ed25519 pubkey)` — binds the role to a key, so a
    /// relay cannot swap accounts, only keys (caught by KT + safety codes).
    pub member_key_fingerprint: [u8; 32],
    /// The role.
    pub role: Role,
    /// The key epoch this membership applies to.
    pub key_epoch: u64,
    /// When the owner issued it.
    pub issued_at: Timestamp,
}

impl Capability {
    /// Builds the canonical CBOR of the capability (without signature).
    pub fn to_cbor(&self) -> CoreResult<Vec<u8>> {
        let map = canonical_map(vec![
            ("suite", cbor_text(crate::crypto::labels::SUITE_V1)),
            ("type", cbor_text(CAPABILITY_TYPE)),
            ("vault_id", cbor_bytes(&self.vault_id)),
            ("member_account_id", cbor_bytes(&self.member_account_id)),
            (
                "member_key_fingerprint",
                cbor_bytes(&self.member_key_fingerprint),
            ),
            ("role", cbor_text(self.role.as_str())),
            ("key_epoch", Value::Integer(self.key_epoch.into())),
            ("issued_at", cbor_text(self.issued_at.as_str())),
        ]);
        Ok(canonical_bytes(&map)?)
    }

    /// Strict parser; unknown fields and wrong types are rejected.
    pub fn from_cbor(bytes: &[u8]) -> CoreResult<Self> {
        let entries = parse_map(bytes)?;
        let expected = [
            "suite",
            "type",
            "vault_id",
            "member_account_id",
            "member_key_fingerprint",
            "role",
            "key_epoch",
            "issued_at",
        ];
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
        if as_text(find("type")?)? != CAPABILITY_TYPE {
            return Err(CoreError::Crypto(CryptoError::UnsupportedRecordType));
        }
        let vault_id = as_id16(find("vault_id")?)?.ok_or(CoreError::MalformedPayload)?;
        let member_account_id =
            as_id16(find("member_account_id")?)?.ok_or(CoreError::MalformedPayload)?;
        let member_key_fingerprint = as_hash32(find("member_key_fingerprint")?)?;
        let role = Role::parse(as_text(find("role")?)?)?;
        let key_epoch = as_u64(find("key_epoch")?)?;
        let issued_at =
            Timestamp::parse(as_text(find("issued_at")?)?).map_err(CoreError::Crypto)?;
        Ok(Self {
            vault_id,
            member_account_id,
            member_key_fingerprint,
            role,
            key_epoch,
            issued_at,
        })
    }

    /// The fingerprint of a member's identity key.
    pub fn fingerprint_of(identity_public: &[u8; PUBLIC_KEY_BYTES]) -> [u8; 32] {
        KtEntry::key_fingerprint(identity_public)
    }

    /// Signs with the owner identity key.
    pub fn sign(&self, owner: &SigningKeyPair) -> CoreResult<[u8; SIGNATURE_BYTES]> {
        let digest = blake3::hash(&self.to_cbor()?);
        Ok(owner.sign(digest.as_bytes()))
    }

    /// Verifies against the owner identity pubkey (pinned via KT). Any failure
    /// is final.
    pub fn verify(
        &self,
        owner_public: &[u8; PUBLIC_KEY_BYTES],
        signature: &[u8; SIGNATURE_BYTES],
    ) -> CoreResult<()> {
        let digest = blake3::hash(&self.to_cbor()?);
        verify(owner_public, digest.as_bytes(), signature)
            .map_err(|_| CoreError::CapabilityVerificationFailed)
    }
}

/// A capability plus its owner signature — what a `membership` payload carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCapability {
    /// The capability.
    pub capability: Capability,
    /// The owner identity signature over its digest.
    pub signature: [u8; SIGNATURE_BYTES],
}

impl SignedCapability {
    /// Canonical CBOR `{cap, sig}`.
    pub fn to_cbor(&self) -> CoreResult<Vec<u8>> {
        let cap_value: Value = ciborium::de::from_reader(&self.capability.to_cbor()?[..])
            .map_err(|_| CoreError::Crypto(CryptoError::MalformedCbor))?;
        let map = canonical_map(vec![
            ("cap", cap_value),
            ("sig", cbor_bytes(&self.signature)),
        ]);
        Ok(canonical_bytes(&map)?)
    }

    /// Strict parser for [`SignedCapability::to_cbor`].
    pub fn from_cbor(bytes: &[u8]) -> CoreResult<Self> {
        let entries = parse_map(bytes)?;
        if entries.len() != 2 {
            return Err(CoreError::MalformedPayload);
        }
        let find = |name: &str| -> CoreResult<&Value> {
            entries
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value)
                .ok_or(CoreError::MalformedPayload)
        };
        let cap_bytes = {
            let value = find("cap")?;
            let mut out = Vec::new();
            ciborium::ser::into_writer(value, &mut out)
                .map_err(|_| CoreError::Crypto(CryptoError::MalformedCbor))?;
            // Re-canonicalise so the signature covers exactly what we parse.
            let reparsed = crate::crypto::aad::parse_strict(&out).map_err(CoreError::Crypto)?;
            let mut canon = Vec::new();
            ciborium::ser::into_writer(&reparsed, &mut canon)
                .map_err(|_| CoreError::Crypto(CryptoError::MalformedCbor))?;
            canon
        };
        let capability = Capability::from_cbor(&cap_bytes)?;
        let signature = {
            let bytes = crate::cbor::as_bytes(find("sig")?)?;
            let mut sig = [0u8; SIGNATURE_BYTES];
            if bytes.len() != SIGNATURE_BYTES {
                return Err(CoreError::InvalidLength {
                    expected: SIGNATURE_BYTES,
                    actual: bytes.len(),
                });
            }
            sig.copy_from_slice(bytes);
            sig
        };
        Ok(Self {
            capability,
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cap() -> Capability {
        Capability {
            vault_id: [0x01; 16],
            member_account_id: [0x02; 16],
            member_key_fingerprint: [0x03; 32],
            role: Role::Editor,
            key_epoch: 1,
            issued_at: Timestamp::parse("2026-12-14T00:00:00Z").expect("ts"),
        }
    }

    #[test]
    fn round_trip_and_strictness() {
        let c = cap();
        let bytes = c.to_cbor().expect("encode");
        assert_eq!(Capability::from_cbor(&bytes).expect("parse"), c);

        // Unknown field rejected.
        let mut value: Value = ciborium::de::from_reader(&bytes[..]).expect("decode");
        let Value::Map(ref mut entries) = value else {
            panic!("map")
        };
        entries.push((cbor_text("extra"), Value::Bool(true)));
        let mut tampered = Vec::new();
        ciborium::ser::into_writer(&value, &mut tampered).expect("encode");
        assert!(Capability::from_cbor(&tampered).is_err());

        // Unknown role rejected.
        let mut bad = c.clone();
        bad.role = Role::Viewer;
        let bytes = bad.to_cbor().expect("encode");
        let mut value: Value = ciborium::de::from_reader(&bytes[..]).expect("decode");
        let Value::Map(ref mut entries) = value else {
            panic!("map")
        };
        for (k, v) in entries.iter_mut() {
            if let Value::Text(key) = k {
                if key == "role" {
                    *v = cbor_text("admin");
                }
            }
        }
        let mut tampered = Vec::new();
        ciborium::ser::into_writer(&value, &mut tampered).expect("encode");
        assert!(Capability::from_cbor(&tampered).is_err());
    }

    #[test]
    fn owner_signature_verifies_and_tampering_fails() {
        let owner = SigningKeyPair::from_seed([0x44; 32]);
        let c = cap();
        let sig = c.sign(&owner).expect("sign");
        c.verify(&owner.public_bytes(), &sig).expect("verify");

        let other = SigningKeyPair::from_seed([0x55; 32]);
        assert_eq!(
            c.verify(&other.public_bytes(), &sig)
                .expect_err("wrong key"),
            CoreError::CapabilityVerificationFailed
        );

        let mut tampered = c.clone();
        tampered.role = Role::Owner;
        assert!(tampered.verify(&owner.public_bytes(), &sig).is_err());
    }

    #[test]
    fn signed_capability_round_trip() {
        let owner = SigningKeyPair::from_seed([0x44; 32]);
        let c = cap();
        let sig = c.sign(&owner).expect("sign");
        let sc = SignedCapability {
            capability: c.clone(),
            signature: sig,
        };
        let bytes = sc.to_cbor().expect("encode");
        let parsed = SignedCapability::from_cbor(&bytes).expect("parse");
        assert_eq!(parsed, sc);
        parsed
            .capability
            .verify(&owner.public_bytes(), &parsed.signature)
            .expect("verify");
    }
}

//! Invites: a signed link plus an out-of-band one-time code (SPEC §9.6, D-1107).
//!
//! - The link carries only the signed [`Invite`] — never the code.
//! - The code is 256 bits from OsRng, shown as grouped base32 (copyable) and as
//!   a QR in the UI; it travels by a **different channel** than the link.
//! - The invitee sends the relay only an [`Acceptance`]: the MAC over the
//!   other fields keyed by `HKDF(code, salt = invite_id, "studge/v1/invite-accept")`.
//!   **The relay never sees the code, not even inside TLS, and stores nothing
//!   derived from it** — it only enforces single use and the attempt limit.
//! - Only the owner's client verifies the MAC (constant time), then checks the
//!   invitee's keys through the KT log before wrapping the VK. The code
//!   authenticates the invitee *to the owner*; key substitution is caught by
//!   KT + safety codes, not by the code.

use crate::cbor::{
    as_hash32, as_id16, as_text, as_u64, bytes as cbor_bytes, parse_map, text as cbor_text,
};
use crate::codec::{base64url_decode, base64url_encode};
use crate::crypto::aad::{canonical_bytes, canonical_map, parse_strict};
use crate::crypto::error::CryptoError;
use crate::crypto::labels::INVITE_ACCEPT;
use crate::crypto::random;
use crate::crypto::signing::{
    verify, SigningKeyPair, Timestamp, PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
};
use crate::error::{CoreError, CoreResult};
use crate::kt::KtEntry;
use crate::share::capability::Role;
use crate::webauthn::hmac_sha256;
use ciborium::value::Value;
use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// The invite record type tag (domain separation, D-0106).
pub const INVITE_TYPE: &str = "invite";

/// The acceptance record type tag.
pub const ACCEPTANCE_TYPE: &str = "invite-acceptance";

/// Invite code length: 256 bits.
pub const CODE_BYTES: usize = 32;

/// Invite lifetime: 24 hours (families send codes through another app).
pub const INVITE_TTL_SECONDS: i64 = 24 * 60 * 60;

/// The signed invite carried in the link (SPEC §9.6). Never contains the
/// code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    /// Random invite id (16 bytes); the MAC salt.
    pub invite_id: [u8; 16],
    /// The owner's account.
    pub owner_account_id: [u8; 16],
    /// `BLAKE3(owner identity ed25519 pubkey)`.
    pub owner_key_fingerprint: [u8; 32],
    /// The vault to share.
    pub vault_id: [u8; 16],
    /// The role offered (never owner).
    pub role: Role,
    /// The key epoch the invite applies to.
    pub key_epoch: u64,
    /// Expiry (24 h after issue).
    pub expires_at: Timestamp,
}

impl Invite {
    /// Creates a new invite, signed by the owner identity key.
    pub fn create(
        owner: &SigningKeyPair,
        owner_account_id: [u8; 16],
        vault_id: [u8; 16],
        role: Role,
        key_epoch: u64,
        now: &Timestamp,
    ) -> CoreResult<(Self, [u8; SIGNATURE_BYTES])> {
        if role == Role::Owner {
            return Err(CoreError::RoleViolation);
        }
        let invite_id: [u8; 16] = random::array()?;
        let expires_at = Timestamp::from_unix_seconds(now.unix_seconds() + INVITE_TTL_SECONDS)
            .map_err(CoreError::Crypto)?;
        let invite = Invite {
            invite_id,
            owner_account_id,
            owner_key_fingerprint: KtEntry::key_fingerprint(&owner.public_bytes()),
            vault_id,
            role,
            key_epoch,
            expires_at,
        };
        let sig = invite.sign(owner)?;
        Ok((invite, sig))
    }

    /// Canonical CBOR of the invite (without signature).
    pub fn to_cbor(&self) -> CoreResult<Vec<u8>> {
        let map = canonical_map(vec![
            ("suite", cbor_text(crate::crypto::labels::SUITE_V1)),
            ("type", cbor_text(INVITE_TYPE)),
            ("invite_id", cbor_bytes(&self.invite_id)),
            ("owner_account_id", cbor_bytes(&self.owner_account_id)),
            (
                "owner_key_fingerprint",
                cbor_bytes(&self.owner_key_fingerprint),
            ),
            ("vault_id", cbor_bytes(&self.vault_id)),
            ("role", cbor_text(self.role.as_str())),
            ("key_epoch", Value::Integer(self.key_epoch.into())),
            ("expires_at", cbor_text(self.expires_at.as_str())),
        ]);
        Ok(canonical_bytes(&map)?)
    }

    /// Strict parser for [`Invite::to_cbor`].
    pub fn from_cbor(bytes: &[u8]) -> CoreResult<Self> {
        let entries = parse_map(bytes)?;
        let expected = [
            "suite",
            "type",
            "invite_id",
            "owner_account_id",
            "owner_key_fingerprint",
            "vault_id",
            "role",
            "key_epoch",
            "expires_at",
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
        if as_text(find("type")?)? != INVITE_TYPE {
            return Err(CoreError::Crypto(CryptoError::UnsupportedRecordType));
        }
        let invite_id = as_id16(find("invite_id")?)?.ok_or(CoreError::MalformedPayload)?;
        let owner_account_id =
            as_id16(find("owner_account_id")?)?.ok_or(CoreError::MalformedPayload)?;
        let owner_key_fingerprint = as_hash32(find("owner_key_fingerprint")?)?;
        let vault_id = as_id16(find("vault_id")?)?.ok_or(CoreError::MalformedPayload)?;
        let role = Role::parse(as_text(find("role")?)?)?;
        if role == Role::Owner {
            return Err(CoreError::RoleViolation);
        }
        let key_epoch = as_u64(find("key_epoch")?)?;
        let expires_at =
            Timestamp::parse(as_text(find("expires_at")?)?).map_err(CoreError::Crypto)?;
        Ok(Self {
            invite_id,
            owner_account_id,
            owner_key_fingerprint,
            vault_id,
            role,
            key_epoch,
            expires_at,
        })
    }

    /// Signs with the owner identity key.
    pub fn sign(&self, owner: &SigningKeyPair) -> CoreResult<[u8; SIGNATURE_BYTES]> {
        let digest = blake3::hash(&self.to_cbor()?);
        Ok(owner.sign(digest.as_bytes()))
    }

    /// Verifies against the owner identity pubkey pinned via KT.
    pub fn verify(
        &self,
        owner_public: &[u8; PUBLIC_KEY_BYTES],
        signature: &[u8; SIGNATURE_BYTES],
    ) -> CoreResult<()> {
        if self.owner_key_fingerprint != KtEntry::key_fingerprint(owner_public) {
            return Err(CoreError::CapabilityVerificationFailed);
        }
        let digest = blake3::hash(&self.to_cbor()?);
        verify(owner_public, digest.as_bytes(), signature)
            .map_err(|_| CoreError::CapabilityVerificationFailed)
    }

    /// Whether the invite is expired at `now`.
    pub fn is_expired(&self, now: &Timestamp) -> bool {
        self.expires_at.unix_seconds() <= now.unix_seconds()
    }

    /// The link payload: canonical CBOR `{invite, sig}` as base64url.
    pub fn to_link(&self, signature: &[u8; SIGNATURE_BYTES]) -> CoreResult<String> {
        let invite_value: Value = ciborium::de::from_reader(&self.to_cbor()?[..])
            .map_err(|_| CoreError::Crypto(CryptoError::MalformedCbor))?;
        let map = canonical_map(vec![
            ("invite", invite_value),
            ("sig", cbor_bytes(signature)),
        ]);
        Ok(base64url_encode(&canonical_bytes(&map)?))
    }

    /// Parses a link payload back into (invite, signature). Strict.
    pub fn from_link(link: &str) -> CoreResult<(Self, [u8; SIGNATURE_BYTES])> {
        let bytes = base64url_decode(link)?;
        let value = parse_strict(&bytes).map_err(CoreError::Crypto)?;
        let Value::Map(entries) = value else {
            return Err(CoreError::MalformedPayload);
        };
        let mut invite: Option<Value> = None;
        let mut sig: Option<Vec<u8>> = None;
        for (key, value) in entries {
            let Value::Text(name) = key else {
                return Err(CoreError::MalformedPayload);
            };
            match name.as_str() {
                "invite" => {
                    if invite.is_some() {
                        return Err(CoreError::MalformedPayload);
                    }
                    invite = Some(value);
                }
                "sig" => {
                    if sig.is_some() {
                        return Err(CoreError::MalformedPayload);
                    }
                    let Value::Bytes(b) = value else {
                        return Err(CoreError::MalformedPayload);
                    };
                    sig = Some(b);
                }
                _ => return Err(CoreError::MalformedPayload),
            }
        }
        let invite_value = invite.ok_or(CoreError::MalformedPayload)?;
        let mut invite_bytes = Vec::new();
        ciborium::ser::into_writer(&invite_value, &mut invite_bytes)
            .map_err(|_| CoreError::Crypto(CryptoError::MalformedCbor))?;
        let invite_bytes =
            canonical_bytes(&parse_strict(&invite_bytes).map_err(CoreError::Crypto)?)?;
        let invite = Invite::from_cbor(&invite_bytes)?;
        let sig_bytes = sig.ok_or(CoreError::MalformedPayload)?;
        let mut signature = [0u8; SIGNATURE_BYTES];
        if sig_bytes.len() != SIGNATURE_BYTES {
            return Err(CoreError::InvalidLength {
                expected: SIGNATURE_BYTES,
                actual: sig_bytes.len(),
            });
        }
        signature.copy_from_slice(&sig_bytes);
        Ok((invite, signature))
    }
}

/// The one-time code. 256 bits from OsRng; never sent to the relay, never in
/// the link, never logged.
#[derive(Clone)]
pub struct InviteCode(Zeroizing<[u8; CODE_BYTES]>);

impl std::fmt::Debug for InviteCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InviteCode(<redacted>)")
    }
}

/// RFC 4648 base32 alphabet (no padding).
const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

impl InviteCode {
    /// Generates a fresh code from OsRng.
    pub fn generate() -> CoreResult<Self> {
        Ok(Self(Zeroizing::new(random::array::<CODE_BYTES>()?)))
    }

    /// Rebuilds a code from its 32 raw bytes (e.g. after the user pasted the
    /// display form back). The bytes are the code; handle like the code.
    pub fn from_bytes(bytes: [u8; CODE_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The raw code bytes (for the MAC computation only — never logged/sent
    /// to the relay).
    pub fn as_bytes(&self) -> &[u8; CODE_BYTES] {
        &self.0
    }

    /// The display form: base32 in groups of 4 characters, space-separated
    /// (copyable string; the UI also renders it as a QR).
    pub fn to_display(&self) -> String {
        let bytes: &[u8] = &self.0[..];
        let mut out = String::with_capacity(64);
        let mut bitbuf: u32 = 0;
        let mut bits = 0;
        let mut count = 0;
        for &byte in bytes {
            bitbuf = (bitbuf << 8) | u32::from(byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                let idx = ((bitbuf >> bits) & 0x1f) as usize;
                if count > 0 && count % 4 == 0 {
                    out.push(' ');
                }
                out.push(B32[idx] as char);
                count += 1;
            }
        }
        if bits > 0 {
            let idx = ((bitbuf << (5 - bits)) & 0x1f) as usize;
            if count > 0 && count % 4 == 0 {
                out.push(' ');
            }
            out.push(B32[idx] as char);
        }
        out
    }

    /// Parses the display form back into a code (SPEC §9.6). Accepts upper or
    /// lower case and ignores whitespace; the trailing padding bits must be
    /// zero, anything else is rejected.
    pub fn from_display(display: &str) -> CoreResult<Self> {
        let compact: String = display
            .chars()
            .filter(|c| !c.is_whitespace())
            .flat_map(|c| c.to_uppercase())
            .collect();
        // 256 bits -> ceil(256/5) = 52 base32 chars.
        if compact.len() != 52 {
            return Err(CoreError::InvalidLength {
                expected: 52,
                actual: compact.len(),
            });
        }
        let mut out = [0u8; CODE_BYTES];
        let mut bitbuf: u64 = 0;
        let mut bits = 0usize;
        let mut pos = 0usize;
        for ch in compact.bytes() {
            let idx = B32
                .iter()
                .position(|&b| b == ch)
                .ok_or(CoreError::MalformedPayload)? as u64;
            bitbuf = (bitbuf << 5) | idx;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out[pos] = ((bitbuf >> bits) & 0xff) as u8;
                pos += 1;
            }
        }
        // 52*5 - 256 = 4 leftover bits; they are the zero padding of the last
        // char and must be zero. (bitbuf wraps mod 2^64, which preserves the
        // low bits we test here.)
        if pos != CODE_BYTES || (bitbuf & ((1u64 << bits) - 1)) != 0 {
            return Err(CoreError::MalformedPayload);
        }
        Ok(Self(Zeroizing::new(out)))
    }
}

/// The acceptance the invitee sends to the relay (SPEC §9.6). Contains no
/// code material — only the MAC the owner can check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acceptance {
    /// The invite id (MAC salt).
    pub invite_id: [u8; 16],
    /// The invitee's account.
    pub invitee_account_id: [u8; 16],
    /// `BLAKE3(invitee identity ed25519 pubkey)`.
    pub invitee_key_fingerprint: [u8; 32],
    /// `HMAC-SHA256(HKDF(code, invite_id, "studge/v1/invite-accept"), canonical(acceptance without mac))`.
    pub mac: [u8; 32],
}

impl Acceptance {
    /// Builds the acceptance for `invite` and `code`.
    pub fn create(
        invite_id: &[u8; 16],
        code: &InviteCode,
        invitee_account_id: [u8; 16],
        invitee_key_fingerprint: [u8; 32],
    ) -> CoreResult<Self> {
        let partial = Acceptance {
            invite_id: *invite_id,
            invitee_account_id,
            invitee_key_fingerprint,
            mac: [0u8; 32],
        };
        let msg = partial.to_cbor_without_mac()?;
        let mac = acceptance_mac(code.as_bytes(), invite_id, &msg)?;
        Ok(Acceptance { mac, ..partial })
    }

    /// Canonical CBOR of the acceptance **without** the `mac` field — this is
    /// the MAC message.
    pub fn to_cbor_without_mac(&self) -> CoreResult<Vec<u8>> {
        let map = canonical_map(vec![
            ("suite", cbor_text(crate::crypto::labels::SUITE_V1)),
            ("type", cbor_text(ACCEPTANCE_TYPE)),
            ("invite_id", cbor_bytes(&self.invite_id)),
            ("invitee_account_id", cbor_bytes(&self.invitee_account_id)),
            (
                "invitee_key_fingerprint",
                cbor_bytes(&self.invitee_key_fingerprint),
            ),
        ]);
        Ok(canonical_bytes(&map)?)
    }

    /// Canonical CBOR of the full acceptance (what the relay stores).
    pub fn to_cbor(&self) -> CoreResult<Vec<u8>> {
        let map = canonical_map(vec![
            ("suite", cbor_text(crate::crypto::labels::SUITE_V1)),
            ("type", cbor_text(ACCEPTANCE_TYPE)),
            ("invite_id", cbor_bytes(&self.invite_id)),
            ("invitee_account_id", cbor_bytes(&self.invitee_account_id)),
            (
                "invitee_key_fingerprint",
                cbor_bytes(&self.invitee_key_fingerprint),
            ),
            ("mac", cbor_bytes(&self.mac)),
        ]);
        Ok(canonical_bytes(&map)?)
    }

    /// Strict parser for [`Acceptance::to_cbor`].
    pub fn from_cbor(bytes: &[u8]) -> CoreResult<Self> {
        let entries = parse_map(bytes)?;
        let expected = [
            "suite",
            "type",
            "invite_id",
            "invitee_account_id",
            "invitee_key_fingerprint",
            "mac",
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
        if as_text(find("type")?)? != ACCEPTANCE_TYPE {
            return Err(CoreError::Crypto(CryptoError::UnsupportedRecordType));
        }
        let invite_id = as_id16(find("invite_id")?)?.ok_or(CoreError::MalformedPayload)?;
        let invitee_account_id =
            as_id16(find("invitee_account_id")?)?.ok_or(CoreError::MalformedPayload)?;
        let invitee_key_fingerprint = as_hash32(find("invitee_key_fingerprint")?)?;
        let mac = as_hash32(find("mac")?)?;
        Ok(Self {
            invite_id,
            invitee_account_id,
            invitee_key_fingerprint,
            mac,
        })
    }
}

/// `HMAC-SHA256(HKDF-SHA256(ikm = code, salt = invite_id, info =
/// "studge/v1/invite-accept", L = 32), message)` (SPEC §9.6).
pub fn acceptance_mac(
    code: &[u8; CODE_BYTES],
    invite_id: &[u8; 16],
    message: &[u8],
) -> CoreResult<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(invite_id), code);
    let mut key = Zeroizing::new([0u8; 32]);
    // HKDF-Expand with the label as info; 32 bytes always fits SHA-256.
    hk.expand(INVITE_ACCEPT.as_bytes(), key.as_mut())
        .map_err(|_| {
            CoreError::Crypto(CryptoError::InvalidLength {
                expected: 32,
                actual: 0,
            })
        })?;
    Ok(hmac_sha256(&key[..], message))
}

/// Verifies an acceptance MAC in constant time. Called only by the owner's
/// client (SPEC §9.6).
pub fn verify_acceptance(acceptance: &Acceptance, code: &InviteCode) -> CoreResult<()> {
    let msg = acceptance.to_cbor_without_mac()?;
    let expected = acceptance_mac(code.as_bytes(), &acceptance.invite_id, &msg)?;
    if bool::from(expected.ct_eq(&acceptance.mac)) {
        Ok(())
    } else {
        Err(CoreError::InviteRejected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner() -> SigningKeyPair {
        SigningKeyPair::from_seed([0x44; 32])
    }

    #[test]
    fn invite_link_round_trip_and_signature() {
        let now = Timestamp::parse("2026-12-14T00:00:00Z").expect("ts");
        let (invite, sig) = Invite::create(&owner(), [0x01; 16], [0x02; 16], Role::Editor, 1, &now)
            .expect("create");
        let link = invite.to_link(&sig).expect("link");
        let (parsed, parsed_sig) = Invite::from_link(&link).expect("parse");
        assert_eq!(parsed, invite);
        assert_eq!(parsed_sig, sig);
        parsed
            .verify(&owner().public_bytes(), &parsed_sig)
            .expect("verify");

        // Wrong owner key fails.
        let other = SigningKeyPair::from_seed([0x55; 32]);
        assert!(parsed.verify(&other.public_bytes(), &parsed_sig).is_err());
        // Expired invite is detected.
        let later = Timestamp::parse("2026-12-16T00:00:00Z").expect("ts");
        assert!(parsed.is_expired(&later));
        assert!(!parsed.is_expired(&now));
        // Owner role is refused.
        assert!(Invite::create(&owner(), [0x01; 16], [0x02; 16], Role::Owner, 1, &now).is_err());
    }

    #[test]
    fn code_display_is_grouped_base32() {
        let code = InviteCode::generate().expect("gen");
        let display = code.to_display();
        let compact: String = display.chars().filter(|c| *c != ' ').collect();
        // 256 bits → 52 base32 chars (ceil(256/5)).
        assert_eq!(compact.len(), 52);
        assert!(compact.bytes().all(|b| B32.contains(&b)));
        // Groups of 4: 13 groups for 52 chars.
        assert_eq!(display.split(' ').count(), 13);
        assert!(display.split(' ').all(|g| g.len() == 4));

        // Display round-trips through from_display, case-insensitively.
        let parsed = InviteCode::from_display(&display).expect("parse display");
        assert_eq!(parsed.as_bytes(), code.as_bytes());
        let lower = display.to_lowercase();
        assert_eq!(
            InviteCode::from_display(&lower)
                .expect("parse lower")
                .as_bytes(),
            code.as_bytes()
        );
        // Bad length, bad char and non-zero padding are rejected.
        assert!(InviteCode::from_display("AAAA").is_err());
        assert!(InviteCode::from_display(&"A!".repeat(26)).is_err());
        let mut bad = compact.clone().into_bytes();
        *bad.last_mut().expect("last") = b'Z'; // flips padding bits to non-zero
        let bad = String::from_utf8(bad).expect("utf8");
        assert!(InviteCode::from_display(&bad).is_err());
    }

    #[test]
    fn acceptance_mac_verifies_and_wrong_code_fails() {
        let code = InviteCode::generate().expect("gen");
        let invite_id = [0x07; 16];
        let acc = Acceptance::create(&invite_id, &code, [0x08; 16], [0x09; 32]).expect("acc");
        verify_acceptance(&acc, &code).expect("verify");

        let bytes = acc.to_cbor().expect("encode");
        assert_eq!(Acceptance::from_cbor(&bytes).expect("parse"), acc);

        // A different code must fail (constant-time compare path).
        let wrong = InviteCode::generate().expect("gen");
        assert_eq!(
            verify_acceptance(&acc, &wrong).expect_err("wrong code"),
            CoreError::InviteRejected
        );

        // Tampered invitee id fails.
        let mut tampered = acc.clone();
        tampered.invitee_account_id = [0x0A; 16];
        assert!(verify_acceptance(&tampered, &code).is_err());
    }

    #[test]
    fn mac_depends_on_invite_id_salt() {
        let code = InviteCode::generate().expect("gen");
        let acc = Acceptance::create(&[0x07; 16], &code, [0x08; 16], [0x09; 32]).expect("acc");
        let msg = acc.to_cbor_without_mac().expect("msg");
        let mac_a = acceptance_mac(code.as_bytes(), &[0x07; 16], &msg).expect("mac");
        let mac_b = acceptance_mac(code.as_bytes(), &[0x06; 16], &msg).expect("mac");
        assert_ne!(mac_a, mac_b);
    }
}

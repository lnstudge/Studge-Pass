//! Encrypted HIBP breach-cache (SPEC §8.3, D-1001, R-1001).
//!
//! The cache maps a 5-hex-char HIBP prefix to the suffix list that was fetched
//! for it. The *set of queried prefixes* is sensitive (it is a k-anonymized
//! fingerprint of the user's passwords), so the whole cache is one AEAD
//! envelope sealed under a vault-derived key with AAD record type
//! `hibp-cache` (vault-scoped, no item, no field) and stored in the local
//! store as opaque bytes. Entries expire after [`HIBP_CACHE_TTL_SECS`]; any
//! decryption or parse failure is a hard error — never "repair".
//!
//! The full SHA-1 and the password are never stored here — only prefixes and
//! public suffix lists.

use crate::crypto::aad::{Aad, RecordType};
use crate::crypto::aead::{self, Envelope};
use crate::crypto::kdf::derive_subkey;
use crate::crypto::keys::VaultKey;
use crate::error::{CoreError, CoreResult};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// How long a cached range stays valid.
pub const HIBP_CACHE_TTL_SECS: u64 = 7 * 24 * 60 * 60;

/// The local-store meta key holding the sealed cache envelope.
pub const HIBP_CACHE_META_KEY: &str = "hibp-cache";

/// One cached range: prefix (5 uppercase hex chars) + suffix list + fetch time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheEntry {
    pub prefix: String,
    pub suffixes: Vec<(String, u64)>,
    pub fetched_at_unix: u64,
}

impl CacheEntry {
    /// Validate the entry shape. The prefix must be exactly 5 uppercase hex
    /// chars; suffixes must be 35-char uppercase hex with a count.
    pub fn validate(&self) -> CoreResult<()> {
        if self.prefix.len() != 5
            || !self
                .prefix
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase())
        {
            return Err(CoreError::InvalidText);
        }
        for (s, _) in &self.suffixes {
            if s.len() != 35
                || !s
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase())
            {
                return Err(CoreError::InvalidText);
            }
        }
        Ok(())
    }

    fn is_fresh(&self, now_unix: u64) -> bool {
        now_unix.saturating_sub(self.fetched_at_unix) < HIBP_CACHE_TTL_SECS
    }
}

/// The cache encryption key, derived from the vault key (label `hibp-cache`).
fn cache_key(vk: &VaultKey, vault_id: &[u8; 16]) -> CoreResult<aead::AeadKey> {
    derive_subkey(
        vk.as_bytes(),
        Some(vault_id),
        crate::crypto::labels::HIBP_CACHE,
    )
    .map_err(CoreError::Crypto)
}

fn cache_aad(vault_id: &[u8; 16]) -> CoreResult<Aad> {
    Aad::builder(RecordType::HibpCache)
        .vault(*vault_id)
        .build()
        .map_err(CoreError::Crypto)
}

/// Seal the cache into an envelope. All entries are validated first.
pub fn seal_cache(
    vk: &VaultKey,
    vault_id: &[u8; 16],
    entries: &[CacheEntry],
) -> CoreResult<Envelope> {
    for e in entries {
        e.validate()?;
    }
    let mut plaintext = Vec::new();
    ciborium::ser::into_writer(entries, &mut plaintext).map_err(|_| CoreError::MalformedPayload)?;
    let key = cache_key(vk, vault_id)?;
    let aad = cache_aad(vault_id)?;
    aead::seal(&key, &aad, &plaintext).map_err(CoreError::Crypto)
}

/// Open a sealed cache envelope. Returns the entries and whether any entry
/// was expired at `now_unix` (the caller should re-seal the fresh subset).
/// Any tamper or malformed content is a hard error.
pub fn open_cache(
    vk: &VaultKey,
    vault_id: &[u8; 16],
    envelope: &Envelope,
    now_unix: u64,
) -> CoreResult<(Vec<CacheEntry>, bool)> {
    let key = cache_key(vk, vault_id)?;
    let aad = cache_aad(vault_id)?;
    let plaintext = aead::open(&key, &aad, envelope).map_err(CoreError::Crypto)?;
    let entries: Vec<CacheEntry> =
        ciborium::de::from_reader(plaintext.as_slice()).map_err(|_| CoreError::MalformedPayload)?;
    let mut any_expired = false;
    let mut fresh = Vec::with_capacity(entries.len());
    for e in entries {
        e.validate()?;
        if e.is_fresh(now_unix) {
            fresh.push(e);
        } else {
            any_expired = true;
        }
    }
    Ok((fresh, any_expired))
}

/// Convenience: does the (already opened) cache contain a prefix?
pub fn cache_lookup<'a>(entries: &'a [CacheEntry], prefix5: &str) -> Option<&'a [(String, u64)]> {
    entries
        .iter()
        .find(|e| e.prefix == prefix5)
        .map(|e| e.suffixes.as_slice())
}

/// Zeroizing wrapper used for opened cache plaintext at call sites.
pub type CachePlaintext = Zeroizing<Vec<u8>>;

#[cfg(test)]
mod tests {
    use super::*;

    fn vk() -> VaultKey {
        VaultKey::from_bytes([9u8; 32])
    }

    fn vid() -> [u8; 16] {
        [7u8; 16]
    }

    fn entry(prefix: &str, fetched_at_unix: u64) -> CacheEntry {
        CacheEntry {
            prefix: prefix.to_string(),
            suffixes: vec![("A".repeat(35), 3)],
            fetched_at_unix,
        }
    }

    #[test]
    fn seal_open_roundtrip_and_expiry() {
        let entries = vec![
            entry("ABCDE", 1_000_000),
            entry("F0F0F", 1_000_000 - HIBP_CACHE_TTL_SECS),
        ];
        let env = seal_cache(&vk(), &vid(), &entries).expect("seal");
        let (fresh, pruned) = open_cache(&vk(), &vid(), &env, 1_000_000).expect("open");
        assert_eq!(fresh.len(), 1);
        assert!(pruned);
        assert_eq!(fresh[0].prefix, "ABCDE");
        assert_eq!(
            cache_lookup(&fresh, "ABCDE"),
            Some(&[("A".repeat(35), 3)][..])
        );
        assert!(cache_lookup(&fresh, "F0F0F").is_none());
    }

    #[test]
    fn tamper_and_wrong_vault_are_hard_errors() {
        let env = seal_cache(&vk(), &vid(), &[entry("ABCDE", 5)]).expect("seal");
        let mut bad = env.to_cbor().expect("cbor");
        let n = bad.len();
        bad[n / 2] ^= 0x01; // flip a ciphertext byte
                            // unparseable is also a hard failure
        if let Ok(bad_env) = Envelope::from_cbor(&bad) {
            assert!(open_cache(&vk(), &vid(), &bad_env, 10).is_err());
        }
        // wrong vault id: AAD mismatch
        assert!(open_cache(&vk(), &[8u8; 16], &env, 10).is_err());
        // wrong key
        assert!(open_cache(&VaultKey::from_bytes([1u8; 32]), &vid(), &env, 10).is_err());
    }

    #[test]
    fn invalid_entries_are_rejected_at_seal() {
        assert!(seal_cache(&vk(), &vid(), &[entry("abcde", 1)]).is_err()); // lowercase
        assert!(seal_cache(&vk(), &vid(), &[entry("ABCD", 1)]).is_err()); // too short
        let mut e = entry("ABCDE", 1);
        e.suffixes = vec![("tooshort".to_string(), 1)];
        assert!(seal_cache(&vk(), &vid(), &[e]).is_err());
    }
}

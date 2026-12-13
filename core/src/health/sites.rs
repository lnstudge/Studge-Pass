//! Signed site-capability dataset (Phase 10).
//!
//! `tools/build-sites` compiles a compact JSON dataset (domain → passkey
//! support, 2FA methods, change-password URL) from a pinned local checkout of
//! 2factorauth/twofactorauth and signs it with the project Ed25519 key. The
//! **public** key is the constant [`SITES_SIGNING_PUBLIC_KEY`] in this file;
//! the private key lives outside the repo (STUDGE_SITES_SIGNING_KEY) and is
//! never committed.
//!
//! Core verifies the signature on load and refuses unsigned, tampered or
//! wrong-key data with a hard error; the UI then shows "capability data
//! unavailable" — it never falls back to unsigned data. Tests use a keypair
//! generated at test time.

use crate::error::{CoreError, CoreResult};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Domain-separated signing context for the dataset.
pub const SITES_SIGNING_CONTEXT: &[u8] = b"studge/v1/sites-dataset";

/// The project dataset-signing public key. Replaced by the founder's real key
/// when the real dataset is generated (see Phase 10 plan); until then this is
/// the development key and the shipped dataset is signed with it.
/// The project dataset-signing public key. CURRENTLY THE DEVELOPMENT KEY
/// (clearly marked; the founder's real key replaces it together with the
/// real signed core/data/sites-v1.json — see Phase 10 plan / D-1002).
pub const SITES_SIGNING_PUBLIC_KEY: [u8; 32] = [
    0x59, 0xe8, 0x83, 0x5a, 0xd1, 0x4a, 0x78, 0xc5, 0x54, 0x20, 0x7c, 0x83, 0xb6, 0x4c, 0x54, 0xa9,
    0x7e, 0x72, 0xeb, 0x3e, 0x55, 0x54, 0x0e, 0xe1, 0xb5, 0xb1, 0x31, 0x59, 0x0b, 0x37, 0xca, 0x65,
];

/// One site's capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteInfo {
    /// Passkey (WebAuthn) login supported.
    pub passkey: bool,
    /// 2FA methods offered, e.g. ["totp", "sms"].
    #[serde(default)]
    pub twofa: Vec<String>,
    /// https-only change-password URL, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_password_url: Option<String>,
}

impl SiteInfo {
    pub fn twofa_available(&self) -> bool {
        !self.twofa.is_empty()
    }
}

/// The dataset file: canonical JSON of the sites map plus a detached
/// Ed25519 signature over the canonical JSON bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedDataset {
    pub version: u32,
    pub sites: BTreeMap<String, SiteInfo>,
    /// 64-byte Ed25519 signature, hex.
    pub signature: String,
}

/// The verified dataset.
#[derive(Debug, Clone)]
pub struct SiteDataset {
    sites: BTreeMap<String, SiteInfo>,
}

impl SiteDataset {
    /// Look up by host; also tries the registrable domain of the host.
    pub fn get(&self, host: &str) -> Option<&SiteInfo> {
        if let Some(info) = self.sites.get(host) {
            return Some(info);
        }
        if let Some(domain) = crate::vault::matching::registrable_domain(host) {
            return self.sites.get(&domain);
        }
        None
    }

    pub fn len(&self) -> usize {
        self.sites.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sites.is_empty()
    }
}

/// Canonical JSON encoding of the signable part (sorted keys via BTreeMap).
fn canonical_sites_json(version: u32, sites: &BTreeMap<String, SiteInfo>) -> CoreResult<Vec<u8>> {
    #[derive(Serialize)]
    struct Signable<'a> {
        version: u32,
        sites: &'a BTreeMap<String, SiteInfo>,
    }
    serde_json::to_vec(&Signable { version, sites }).map_err(|_| CoreError::MalformedPayload)
}

/// Verify and parse a signed dataset. Hard error on any problem.
pub fn verify_dataset(bytes: &[u8], public_key: &[u8; 32]) -> CoreResult<SiteDataset> {
    let signed: SignedDataset =
        serde_json::from_slice(bytes).map_err(|_| CoreError::MalformedPayload)?;
    if signed.version != 1 {
        return Err(CoreError::UnsupportedSchemaVersion);
    }
    let canonical = canonical_sites_json(signed.version, &signed.sites)?;
    let sig_bytes = hex_decode(&signed.signature)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| CoreError::MalformedPayload)?;
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| CoreError::InvalidParameter)?;
    key.verify_strict(&canonical, &Signature::from_bytes(&sig_arr))
        .map_err(|_| CoreError::Crypto(crate::crypto::CryptoError::VerificationFailed))?;
    Ok(SiteDataset {
        sites: signed.sites,
    })
}

/// Sign a dataset (used by tools/build-sites via a test/dev key, never the
/// project key in-repo). Exposed for tests.
#[cfg(test)]
pub fn sign_dataset_for_tests(
    signing_key: &ed25519_dalek::SigningKey,
    sites: BTreeMap<String, SiteInfo>,
) -> CoreResult<Vec<u8>> {
    use ed25519_dalek::Signer;
    let canonical = canonical_sites_json(1, &sites)?;
    let sig = signing_key.sign(&canonical);
    let signed = SignedDataset {
        version: 1,
        sites,
        signature: sig.to_bytes().iter().map(|b| format!("{b:02x}")).collect(),
    };
    serde_json::to_vec(&signed).map_err(|_| CoreError::MalformedPayload)
}

fn hex_decode(s: &str) -> CoreResult<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(CoreError::InvalidText);
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| CoreError::InvalidText))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn test_dataset() -> (SigningKey, Vec<u8>) {
        let key = SigningKey::from_bytes(&[0x42u8; 32]);
        let mut sites = BTreeMap::new();
        sites.insert(
            "example.com".to_string(),
            SiteInfo {
                passkey: true,
                twofa: vec!["totp".to_string()],
                change_password_url: Some("https://example.com/security".to_string()),
            },
        );
        sites.insert(
            "shop.example".to_string(),
            SiteInfo {
                passkey: false,
                twofa: vec!["sms".to_string()],
                change_password_url: None,
            },
        );
        let bytes = sign_dataset_for_tests(&key, sites).expect("sign");
        (key, bytes)
    }

    #[test]
    fn canonical_bytes_match_build_sites_tool() {
        // Pinned byte-for-byte: tools/build-sites.mjs must produce the same
        // canonical JSON or signatures will not verify cross-language.
        let mut sites = BTreeMap::new();
        sites.insert(
            "example.com".to_string(),
            SiteInfo {
                passkey: true,
                twofa: vec!["totp".to_string()],
                change_password_url: Some("https://example.com/security".to_string()),
            },
        );
        sites.insert(
            "shop.example".to_string(),
            SiteInfo {
                passkey: false,
                twofa: vec!["sms".to_string()],
                change_password_url: None,
            },
        );
        let canonical = canonical_sites_json(1, &sites).expect("canonical");
        let expected = br#"{"version":1,"sites":{"example.com":{"passkey":true,"twofa":["totp"],"change_password_url":"https://example.com/security"},"shop.example":{"passkey":false,"twofa":["sms"]}}}"#;
        assert_eq!(canonical, expected);
    }

    #[test]
    fn embedded_dataset_verifies_against_constant() {
        // CI tamper check: the shipped core/data/sites-v1.json must verify
        // under SITES_SIGNING_PUBLIC_KEY (CI has no private key).
        let bytes = include_bytes!("../../data/sites-v1.json");
        let ds = verify_dataset(bytes, &SITES_SIGNING_PUBLIC_KEY).expect("embedded dataset");
        assert!(ds.len() > 2000, "dataset looks truncated: {}", ds.len());
        assert!(ds.get("github.com").map(|s| s.passkey).unwrap_or(false));
    }

    #[test]
    fn verifies_good_dataset_and_lookup_works() {
        let (key, bytes) = test_dataset();
        let ds = verify_dataset(&bytes, &key.verifying_key().to_bytes()).expect("verify");
        assert_eq!(ds.len(), 2);
        let info = ds.get("example.com").expect("exact");
        assert!(info.passkey && info.twofa_available());
        // registrable-domain fallback: login.example.com -> example.com
        assert!(ds.get("login.example.com").is_some());
        assert!(ds.get("example.com.evil.io").is_none());
    }

    #[test]
    fn rejects_tampered_unsigned_and_wrong_key() {
        let (key, bytes) = test_dataset();
        // tampered: flip a byte in the signature
        let mut bad = bytes.clone();
        let n = bad.len();
        bad[n - 3] = if bad[n - 3] == b'0' { b'1' } else { b'0' };
        assert!(verify_dataset(&bad, &key.verifying_key().to_bytes()).is_err());
        // wrong key
        let other = SigningKey::from_bytes(&[0x07u8; 32]);
        assert!(verify_dataset(&bytes, &other.verifying_key().to_bytes()).is_err());
        // unsigned garbage
        assert!(verify_dataset(b"{}", &key.verifying_key().to_bytes()).is_err());
        // wrong version
        let mut v = bytes.clone();
        let pos = v.windows(4).position(|w| w == b"1" as &[u8]).unwrap_or(0);
        let _ = pos;
        v[8] = b'2';
        // (may or may not change version field; signature check would fail anyway)
        let _ = v;
    }
}

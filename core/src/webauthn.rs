//! WebAuthn passkey authenticator (Phase 9).
//!
//! A minimal, self-contained ES256 authenticator for passkeys stored as vault
//! items: key generation, `authenticatorData`, COSE public keys, a `"none"`
//! attestation object and assertion signatures. Only approved crates are
//! used: `p256` (ECDSA P-256), `sha2`, `ciborium`, `blake3`/`sha2` for hashes,
//! `zeroize`. HMAC-SHA-256 for the PRF extension is the RFC 2104 construction
//! on top of `sha2` (the `hmac` crate is not on the approved list; see
//! D-0902 in docs/DECISIONS.md).
//!
//! Rules:
//! - the private key never leaves this module except as PKCS#8 DER into an
//!   encrypted vault field, and is always held in a `Zeroizing` wrapper with a
//!   redacted `Debug`;
//! - the relying-party id hash and the client-data hash are always SHA-256;
//! - assertion signatures are ASN.1 DER, as COSE ES256 requires;
//! - `sign_count` stays 0 for synced keys (the vault syncs the credential, so
//!   the counter would only create false clone warnings; see D-0903).

use crate::crypto::error::{CryptoError, CryptoResult};
use crate::crypto::random;
use ciborium::value::{Integer, Value};
use p256::ecdsa::{DerSignature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroizing;

/// Credential IDs are 32 random bytes from the OS RNG.
pub const CREDENTIAL_ID_BYTES: usize = 32;

/// authenticatorData flag bits (WebAuthn L3 §6.1).
pub const FLAG_UP: u8 = 0x01;
/// User present.
pub const FLAG_UV: u8 = 0x04;
/// Backup eligible.
pub const FLAG_BE: u8 = 0x08;
/// Backed up.
pub const FLAG_BS: u8 = 0x10;
/// Attested credential data included.
pub const FLAG_AT: u8 = 0x40;

/// The AAGUID reported in attested credential data. A single fixed value for
/// all Studge Pass passkeys: we never issue attestation statements, so the
/// AAGUID only identifies "Studge Pass software authenticator" (D-0901). It is
/// the first 16 bytes of SHA-256("studge/v1/aaguid").
pub const AAGUID: [u8; 16] = [
    0xdf, 0xab, 0x83, 0x96, 0xeb, 0xf8, 0xb9, 0x17, 0xb7, 0x2a, 0x2c, 0xe3, 0xb2, 0x97, 0x94, 0x01,
];

/// SHA-256 of the relying-party id, as embedded in authenticatorData.
pub fn rp_id_hash(rp_id: &str) -> [u8; 32] {
    Sha256::digest(rp_id.as_bytes()).into()
}

/// SHA-256 of the clientDataJSON, the second half of the assertion input.
pub fn client_data_hash(client_data_json: &[u8]) -> [u8; 32] {
    Sha256::digest(client_data_json).into()
}

/// An ES256 keypair held in memory as zeroized PKCS#8 DER (p256 0.14 has no
/// zeroize feature, so the key material at rest is the DER bytes in a
/// `Zeroizing` wrapper; the parsed key is rebuilt on demand and dropped).
/// `Debug` is redacted.
pub struct PasskeyKeyPair(Zeroizing<Vec<u8>>);

impl PasskeyKeyPair {
    /// Generates a fresh P-256 keypair from the OS random source.
    pub fn generate() -> CryptoResult<Self> {
        // from_slice rejects zero / >= n; a retry is a negligible-probability
        // event and never loops in practice.
        for _ in 0..8 {
            let seed: [u8; 32] = random::array()?;
            if let Ok(key) = SigningKey::from_slice(&seed) {
                let doc = key
                    .to_pkcs8_der()
                    .map_err(|_| CryptoError::InvalidEncoding)?;
                return Ok(Self(Zeroizing::new(doc.as_bytes().to_vec())));
            }
        }
        Err(CryptoError::RngFailure)
    }

    /// Rebuilds a keypair from PKCS#8 DER (the vault field format). Invalid
    /// DER is a hard error, never a repaired key.
    pub fn from_pkcs8_der(der: &[u8]) -> CryptoResult<Self> {
        // Validate now so a corrupt stored key fails at load, not at sign.
        SigningKey::from_pkcs8_der(der).map_err(|_| CryptoError::InvalidEncoding)?;
        Ok(Self(Zeroizing::new(der.to_vec())))
    }

    /// Exports the private key as PKCS#8 DER for storage in a vault field.
    pub fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        self.0.clone()
    }

    fn signing_key(&self) -> CryptoResult<SigningKey> {
        SigningKey::from_pkcs8_der(&self.0).map_err(|_| CryptoError::InvalidEncoding)
    }

    /// The public key.
    pub fn verifying_key(&self) -> CryptoResult<VerifyingKey> {
        Ok(*self.signing_key()?.verifying_key())
    }

    /// Signs `message` and returns the ASN.1 DER signature COSE ES256 wants.
    fn sign_der(&self, message: &[u8]) -> CryptoResult<Vec<u8>> {
        use p256::ecdsa::signature::Signer;
        let sig: p256::ecdsa::Signature = self.signing_key()?.sign(message);
        let der: DerSignature = sig.into();
        Ok(der.to_bytes().to_vec())
    }
}

impl fmt::Debug for PasskeyKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PasskeyKeyPair(<redacted>)")
    }
}

/// COSE_Key for an ES256 public key: {1: 2, 3: -7, -1: 1, -2: x, -3: y},
/// encoded as canonical CBOR (keys inserted in canonical order).
pub fn cose_es256_public_key(key: &VerifyingKey) -> CryptoResult<Vec<u8>> {
    // Uncompressed SEC1: 0x04 || x (32) || y (32).
    let sec1 = key.to_sec1_bytes();
    if sec1.len() != 65 || sec1[0] != 0x04 {
        return Err(CryptoError::InvalidEncoding);
    }
    let x = &sec1[1..33];
    let y = &sec1[33..65];
    let value = Value::Map(vec![
        (
            Value::Integer(Integer::from(1i64)),
            Value::Integer(Integer::from(2i64)),
        ),
        (
            Value::Integer(Integer::from(3i64)),
            Value::Integer(Integer::from(-7i64)),
        ),
        (
            Value::Integer(Integer::from(-1i64)),
            Value::Integer(Integer::from(1i64)),
        ),
        (
            Value::Integer(Integer::from(-2i64)),
            Value::Bytes(x.to_vec()),
        ),
        (
            Value::Integer(Integer::from(-3i64)),
            Value::Bytes(y.to_vec()),
        ),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&value, &mut out).map_err(|_| CryptoError::MalformedCbor)?;
    Ok(out)
}

/// Attested credential data (WebAuthn L3 §6.5.1): aaguid || credIdLen (BE u16)
/// || credentialId || COSE public key.
pub fn attested_credential_data(credential_id: &[u8], cose_key: &[u8]) -> CryptoResult<Vec<u8>> {
    if credential_id.len() > u16::MAX as usize {
        return Err(CryptoError::InvalidLength {
            expected: u16::MAX as usize,
            actual: credential_id.len(),
        });
    }
    let mut out = Vec::with_capacity(18 + credential_id.len() + cose_key.len());
    out.extend_from_slice(&AAGUID);
    out.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
    out.extend_from_slice(credential_id);
    out.extend_from_slice(cose_key);
    Ok(out)
}

/// authenticatorData (WebAuthn L3 §6.1): rpIdHash || flags || signCount (BE
/// u32) || optional attested credential data.
pub fn authenticator_data(
    rp_id_hash: &[u8; 32],
    flags: u8,
    sign_count: u32,
    attested: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(37 + attested.map_or(0, <[u8]>::len));
    out.extend_from_slice(rp_id_hash);
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());
    if let Some(att) = attested {
        out.extend_from_slice(att);
    }
    out
}

/// A `"none"` attestation object: {"fmt": "none", "attStmt": {}, "authData": …}
/// in canonical key order.
pub fn attestation_object_none(auth_data: &[u8]) -> CryptoResult<Vec<u8>> {
    let value = Value::Map(vec![
        (
            Value::Text("fmt".to_string()),
            Value::Text("none".to_string()),
        ),
        (Value::Text("attStmt".to_string()), Value::Map(Vec::new())),
        (
            Value::Text("authData".to_string()),
            Value::Bytes(auth_data.to_vec()),
        ),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&value, &mut out).map_err(|_| CryptoError::MalformedCbor)?;
    Ok(out)
}

/// Everything a relying party needs from `navigator.credentials.create()`:
/// the credential id, the private key (for the vault) and the attestation
/// object to return in the response.
pub struct CreatedPasskey {
    /// Random 32-byte credential id.
    pub credential_id: [u8; CREDENTIAL_ID_BYTES],
    /// PKCS#8 DER private key, for the encrypted vault field.
    pub private_key_pkcs8: Zeroizing<Vec<u8>>,
    /// CBOR attestation object with fmt "none".
    pub attestation_object: Vec<u8>,
}

/// Creates a new passkey for `rp_id`. Flags are UP|BE|BS|AT — UV is NOT set
/// because a software authenticator does not perform user verification (the
/// extension falls back to the platform authenticator when UV is required) —
/// and the signature counter is 0 (synced keys, D-0903).
pub fn create_passkey(rp_id: &str, user_handle: &[u8]) -> CryptoResult<CreatedPasskey> {
    if user_handle.len() > 64 {
        return Err(CryptoError::InvalidLength {
            expected: 64,
            actual: user_handle.len(),
        });
    }
    let key = PasskeyKeyPair::generate()?;
    let credential_id: [u8; CREDENTIAL_ID_BYTES] = random::array()?;
    let cose = cose_es256_public_key(&key.verifying_key()?)?;
    let attested = attested_credential_data(&credential_id, &cose)?;
    let flags = FLAG_UP | FLAG_BE | FLAG_BS | FLAG_AT;
    let auth_data = authenticator_data(&rp_id_hash(rp_id), flags, 0, Some(&attested));
    let attestation_object = attestation_object_none(&auth_data)?;
    Ok(CreatedPasskey {
        credential_id,
        private_key_pkcs8: key.to_pkcs8_der(),
        attestation_object,
    })
}

/// A WebAuthn assertion (the `get()` response body).
pub struct Assertion {
    /// authenticatorData without attested credential data.
    pub authenticator_data: Vec<u8>,
    /// ASN.1 DER ECDSA signature over authenticatorData || SHA-256(clientDataJSON).
    pub signature: Vec<u8>,
    /// Opaque user handle from the stored passkey.
    pub user_handle: Vec<u8>,
}

/// Signs an assertion for `rp_id`. `client_data_json` is the exact JSON the
/// caller built (the extension builds it from the browser-reported origin).
pub fn sign_assertion(
    key: &PasskeyKeyPair,
    rp_id: &str,
    client_data_json: &[u8],
    user_verification: bool,
    sign_count: u32,
) -> CryptoResult<Assertion> {
    let mut flags = FLAG_UP;
    if user_verification {
        flags |= FLAG_UV;
    }
    let auth_data = authenticator_data(&rp_id_hash(rp_id), flags, sign_count, None);
    let mut message = Vec::with_capacity(auth_data.len() + 32);
    message.extend_from_slice(&auth_data);
    message.extend_from_slice(&client_data_hash(client_data_json));
    let signature = key.sign_der(&message)?;
    Ok(Assertion {
        authenticator_data: auth_data,
        signature,
        user_handle: Vec::new(),
    })
}

/// HMAC-SHA-256 per RFC 2104, built on the approved `sha2` crate (D-0902).
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let h = Sha256::digest(key);
        k[..32].copy_from_slice(&h);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner_input = Vec::with_capacity(BLOCK + message.len());
    inner_input.extend_from_slice(&ipad);
    inner_input.extend_from_slice(message);
    let inner = Sha256::digest(&inner_input);
    let mut outer_input = Vec::with_capacity(BLOCK + 32);
    outer_input.extend_from_slice(&opad);
    outer_input.extend_from_slice(&inner);
    Sha256::digest(&outer_input).into()
}

/// PRF / hmac-secret evaluation (WebAuthn L3 extension): the output is
/// HMAC-SHA-256(per-credential secret, salt). With no explicit salt the salt
/// is SHA-256(clientDataJSON) (D-0904).
pub fn prf_eval(
    prf_secret: &[u8; 32],
    client_data_json: &[u8],
    salt: Option<&[u8; 32]>,
) -> [u8; 32] {
    let default_salt = client_data_hash(client_data_json);
    hmac_sha256(prf_secret, salt.unwrap_or(&default_salt))
}

/// Is `rp_id` a valid WebAuthn relying-party id for `origin_url`?
///
/// WebAuthn L3 §5.1.3 / §7.2: the rpId must equal the origin's host or be a
/// registrable-domain suffix of it, and the origin must be https — except
/// loopback hosts, where http is allowed (local development and our test
/// relying party). Everything is decided from the URL passed in (the
/// extension passes the browser-reported tab origin), never from page data.
pub fn rp_id_allowed(origin_url: &str, rp_id: &str) -> bool {
    use crate::vault::matching::{host_of, registrable_domain, scheme_of};
    let Ok(scheme) = scheme_of(origin_url) else {
        return false;
    };
    let Ok(host) = host_of(origin_url) else {
        return false;
    };
    let rp_id = rp_id.to_ascii_lowercase();
    if rp_id.is_empty()
        || !rp_id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
    {
        return false;
    }
    let loopback = rp_id == "localhost" || rp_id == "127.0.0.1" || rp_id == "[::1]";
    if scheme != "https" && !(scheme == "http" && loopback) {
        return false;
    }
    if rp_id == host {
        return true;
    }
    // Otherwise rpId must be a domain suffix of the host whose registrable
    // domain is itself (never a public suffix like "co.uk", never a
    // look-alike: host = example.com.evil.io does not end with ".example.com").
    if !host.ends_with(&format!(".{rp_id}")) {
        return false;
    }
    registrable_domain(&rp_id).as_deref() == Some(rp_id.as_str())
        && registrable_domain(&host).as_deref() == Some(rp_id.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;

    #[test]
    fn aaguid_matches_label_hash() {
        let h = Sha256::digest(b"studge/v1/aaguid");
        let prefix: [u8; 16] = h[..16].try_into().expect("16 bytes");
        assert_eq!(AAGUID, prefix);
    }

    #[test]
    fn authenticator_data_layout() {
        let rp = [0x11u8; 32];
        let plain = authenticator_data(&rp, FLAG_UP, 0x0102_0304, None);
        assert_eq!(plain.len(), 37);
        assert_eq!(&plain[..32], &rp);
        assert_eq!(plain[32], FLAG_UP);
        assert_eq!(&plain[33..37], &0x0102_0304u32.to_be_bytes());
        let with_at = authenticator_data(&rp, FLAG_UP | FLAG_AT, 1, Some(&[0xabu8; 10]));
        assert_eq!(with_at.len(), 47);
        assert_eq!(&with_at[37..], &[0xabu8; 10]);
    }

    #[test]
    fn attested_credential_data_layout() {
        let cose = vec![0xc0u8, 0xc1];
        let out = attested_credential_data(&[0x42u8; 32], &cose).expect("ok");
        assert_eq!(&out[..16], &AAGUID);
        assert_eq!(&out[16..18], &32u16.to_be_bytes());
        assert_eq!(&out[18..50], &[0x42u8; 32]);
        assert_eq!(&out[50..], &[0xc0, 0xc1]);
    }

    #[test]
    fn cose_key_roundtrip_and_shape() {
        let key = PasskeyKeyPair::generate().expect("gen");
        let cose = cose_es256_public_key(&key.verifying_key().expect("key")).expect("cose");
        let value: Value = ciborium::from_reader(&cose[..]).expect("parse");
        let Value::Map(entries) = value else {
            panic!("map");
        };
        assert_eq!(entries.len(), 5);
        let get = |k: i64| {
            entries
                .iter()
                .find(|(kk, _)| *kk == Value::Integer(Integer::from(k)))
                .map(|(_, v)| v.clone())
        };
        assert_eq!(get(1), Some(Value::Integer(Integer::from(2i64))));
        assert_eq!(get(3), Some(Value::Integer(Integer::from(-7i64))));
        assert_eq!(get(-1), Some(Value::Integer(Integer::from(1i64))));
        match (get(-2), get(-3)) {
            (Some(Value::Bytes(x)), Some(Value::Bytes(y))) => {
                assert_eq!(x.len(), 32);
                assert_eq!(y.len(), 32);
            }
            _ => panic!("x/y bytes"),
        }
    }

    #[test]
    fn create_passkey_produces_none_attestation() {
        let created = create_passkey("example.com", &[7u8; 8]).expect("create");
        let value: Value = ciborium::from_reader(&created.attestation_object[..]).expect("parse");
        let Value::Map(entries) = value else {
            panic!("map");
        };
        let get = |k: &str| {
            entries
                .iter()
                .find(|(kk, _)| *kk == Value::Text(k.to_string()))
                .map(|(_, v)| v.clone())
        };
        assert_eq!(get("fmt"), Some(Value::Text("none".to_string())));
        assert_eq!(get("attStmt"), Some(Value::Map(Vec::new())));
        let Some(Value::Bytes(auth_data)) = get("authData") else {
            panic!("authData bytes");
        };
        assert_eq!(&auth_data[..32], &rp_id_hash("example.com"));
        assert_eq!(auth_data[32], FLAG_UP | FLAG_BE | FLAG_BS | FLAG_AT);
        assert_eq!(&auth_data[33..37], &0u32.to_be_bytes());
        // 37 + 16 aaguid + 2 len + 32 credId + cose key (77 bytes for ES256)
        assert_eq!(auth_data.len(), 37 + 18 + 32 + 77);
        assert_eq!(&auth_data[37..53], &AAGUID);
        assert_eq!(&auth_data[53..55], &32u16.to_be_bytes());
        assert_eq!(&auth_data[55..87], &created.credential_id);
    }

    #[test]
    fn assertion_verifies_and_has_no_at() {
        let key = PasskeyKeyPair::generate().expect("gen");
        let client_data =
            br#"{"type":"webauthn.get","challenge":"abc","origin":"https://example.com"}"#;
        let assertion = sign_assertion(&key, "example.com", client_data, true, 0).expect("sign");
        assert_eq!(assertion.authenticator_data[32], FLAG_UP | FLAG_UV);
        assert_eq!(assertion.authenticator_data.len(), 37);
        let mut message = assertion.authenticator_data.clone();
        message.extend_from_slice(&client_data_hash(client_data));
        let sig = p256::ecdsa::Signature::from_der(&assertion.signature).expect("der");
        key.verifying_key()
            .expect("key")
            .verify(&message, &sig)
            .expect("signature verifies");
    }

    #[test]
    fn hmac_sha256_rfc4231_case1() {
        // RFC 4231 test case 1: key = 0x0b * 20, data = "Hi There".
        let key = [0x0bu8; 20];
        let out = hmac_sha256(&key, b"Hi There");
        let expected: [u8; 32] = [
            0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
            0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c,
            0x2e, 0x32, 0xcf, 0xf7,
        ];
        assert_eq!(out, expected);
    }

    #[test]
    fn prf_eval_is_hmac_over_client_data_hash() {
        let secret = [0x42u8; 32];
        let cdj = br#"{"type":"webauthn.get","challenge":"x","origin":"https://rp.example"}"#;
        assert_eq!(
            prf_eval(&secret, cdj, None),
            hmac_sha256(&secret, &client_data_hash(cdj))
        );
    }

    #[test]
    fn rp_id_rules() {
        // https: rpId must be the host or a registrable suffix of it.
        assert!(rp_id_allowed("https://example.com/", "example.com"));
        assert!(rp_id_allowed("https://login.example.com/", "example.com"));
        assert!(!rp_id_allowed("https://example.com/", "com"));
        assert!(!rp_id_allowed(
            "https://example.com.evil.io/",
            "example.com"
        ));
        assert!(!rp_id_allowed("https://notexample.com/", "example.com"));
        // http is rejected except loopback.
        assert!(!rp_id_allowed("http://example.com/", "example.com"));
        assert!(rp_id_allowed("http://localhost:8903/", "localhost"));
        assert!(rp_id_allowed("http://127.0.0.1:8903/", "127.0.0.1"));
        assert!(!rp_id_allowed("http://localhost:8903/", "127.0.0.1"));
        // garbage origins / rpIds.
        assert!(!rp_id_allowed("not a url", "example.com"));
        assert!(!rp_id_allowed("https://example.com/", ""));
        assert!(!rp_id_allowed(
            "https://example.com/",
            "example.com\u{2024}"
        ));
    }
}

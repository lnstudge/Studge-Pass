//! FIDO CXF v1.0 export, sealed with HPKE (D-0905).
//!
//! The CXF document (header → accounts → items → typed credentials) is built
//! as JSON per the CXF v1.0 Proposed Standard, then sealed to the account's
//! X25519 identity key with the v1 HPKE suite, because the CXP encryption
//! profile is still a draft. The outer envelope is canonical CBOR and binds
//! the suite id, the record type and the account id in the structure (and the
//! account id again in the HPKE AAD), so a sealed export cannot be replayed
//! for another account or record type.
//!
//! This exporter reads decrypted items (it runs on a materialised vault) but
//! never writes plaintext to disk itself: the only output is the sealed
//! envelope.

use crate::codec::{base64url_decode, base64url_encode};
use crate::crypto::aad::{canonical_bytes, canonical_map, parse_strict};
use crate::crypto::error::{CryptoError, CryptoResult};
use crate::crypto::hpke::{self, SealedKey, PUBLIC_KEY_BYTES};
use crate::crypto::labels::SUITE_V1;
use crate::crypto::signing::Timestamp;
use crate::error::{CoreError, CoreResult};
use crate::vault::items::{Item, ItemKind};
use ciborium::value::Value;
use serde::Serialize;

/// HPKE info string for CXF exports (domain separation, D-0905).
pub const CXF_EXPORT_INFO: &[u8] = b"studge/v1/cxf-export";
/// Envelope record type.
pub const CXF_EXPORT_TYPE: &str = "cxf-export";

#[derive(Serialize)]
struct CxfVersion {
    major: u32,
    minor: u32,
}

#[derive(Serialize)]
struct CxfDocument {
    version: CxfVersion,
    #[serde(rename = "exporterRpId")]
    exporter_rp_id: String,
    #[serde(rename = "exporterDisplayName")]
    exporter_display_name: String,
    timestamp: i64,
    accounts: Vec<CxfAccount>,
}

#[derive(Serialize)]
struct CxfAccount {
    id: String,
    username: String,
    items: Vec<CxfItem>,
}

#[derive(Serialize)]
struct CxfItem {
    id: String,
    title: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<CxfScope>,
    credentials: Vec<CxfCredential>,
}

#[derive(Serialize)]
struct CxfScope {
    urls: Vec<String>,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
enum CxfCredential {
    #[serde(rename = "basic-auth")]
    BasicAuth {
        username: CxfField,
        password: CxfField,
    },
    #[serde(rename = "passkey")]
    Passkey {
        #[serde(rename = "credentialId")]
        credential_id: String,
        #[serde(rename = "rpId")]
        rp_id: String,
        #[serde(rename = "userName", skip_serializing_if = "String::is_empty")]
        user_name: String,
        #[serde(rename = "userDisplayName", skip_serializing_if = "String::is_empty")]
        user_display_name: String,
        #[serde(rename = "userHandle", skip_serializing_if = "String::is_empty")]
        user_handle: String,
        key: String,
    },
    #[serde(rename = "totp")]
    Totp { uri: CxfField },
    #[serde(rename = "note")]
    Note { title: String, note: CxfField },
}

#[derive(Serialize)]
struct CxfField {
    #[serde(rename = "fieldType")]
    field_type: String,
    value: String,
}

fn text_field(value: &str) -> CxfField {
    CxfField {
        field_type: "string".to_string(),
        value: value.to_string(),
    }
}

fn concealed_field(value: &str) -> CxfField {
    CxfField {
        field_type: "concealed-string".to_string(),
        value: value.to_string(),
    }
}

fn item_to_cxf(item: &Item) -> Option<CxfItem> {
    let id = base64url_encode(item.id());
    let title = item.field("title").unwrap_or("").to_string();
    let tags = item.tags().iter().map(|t| t.to_string()).collect();
    let urls: Vec<String> = item.urls().iter().map(|u| u.url().to_string()).collect();
    let scope = if urls.is_empty() {
        None
    } else {
        Some(CxfScope { urls })
    };
    let credentials: Vec<CxfCredential> = match item.kind() {
        ItemKind::Login => {
            let mut creds = Vec::new();
            let username = item.field("username").unwrap_or("").to_string();
            let password = item.field("password").unwrap_or("").to_string();
            if !username.is_empty() || !password.is_empty() {
                creds.push(CxfCredential::BasicAuth {
                    username: text_field(&username),
                    password: concealed_field(&password),
                });
            }
            if let Some(totp) = item.field("totp") {
                creds.push(CxfCredential::Totp {
                    uri: text_field(totp),
                });
            }
            creds
        }
        ItemKind::Passkey => {
            vec![CxfCredential::Passkey {
                credential_id: item.field("credential_id").unwrap_or("").to_string(),
                rp_id: item.field("rp_id").unwrap_or("").to_string(),
                user_name: item.field("user_name").unwrap_or("").to_string(),
                user_display_name: item.field("display_name").unwrap_or("").to_string(),
                user_handle: item.field("user_handle").unwrap_or("").to_string(),
                key: item.field("private_key_pkcs8").unwrap_or("").to_string(),
            }]
        }
        ItemKind::SecureNote => {
            vec![CxfCredential::Note {
                title: title.clone(),
                note: text_field(item.field("notes").unwrap_or("")),
            }]
        }
        // Cards and identities have no CXF v1.0 credential type we map to; they
        // are skipped rather than lossy-converted.
        _ => Vec::new(),
    };
    if credentials.is_empty() {
        return None;
    }
    Some(CxfItem {
        id,
        title,
        tags,
        scope,
        credentials,
    })
}

/// Builds the CXF v1.0 JSON document for the given items.
pub fn cxf_document(
    vault_items: &[Item],
    account_id: &[u8; 16],
    now: &Timestamp,
) -> CoreResult<Vec<u8>> {
    let mut items = Vec::new();
    for item in vault_items {
        if let Some(cxf) = item_to_cxf(item) {
            items.push(cxf);
        }
    }
    let doc = CxfDocument {
        version: CxfVersion { major: 1, minor: 0 },
        exporter_rp_id: "studge.pass".to_string(),
        exporter_display_name: "Studge Pass".to_string(),
        timestamp: now.unix_seconds(),
        accounts: vec![CxfAccount {
            id: base64url_encode(account_id),
            username: format!("studge-{}", hex_prefix(account_id)),
            items,
        }],
    };
    serde_json::to_vec(&doc).map_err(|_| CoreError::MalformedPayload)
}

fn hex_prefix(bytes: &[u8; 16]) -> String {
    bytes[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// Seals the CXF document to the account's HPKE recipient key and returns the
/// canonical CBOR envelope.
pub fn export_cxf_envelope(
    vault_items: &[Item],
    account_id: &[u8; 16],
    recipient_public: &[u8; PUBLIC_KEY_BYTES],
    now: &Timestamp,
) -> CryptoResult<Vec<u8>> {
    let document =
        cxf_document(vault_items, account_id, now).map_err(|_| CryptoError::MalformedCbor)?;
    let aad = aad_bytes(account_id);
    let sealed = hpke::seal_to(recipient_public, CXF_EXPORT_INFO, &aad, &document)?;
    let envelope = canonical_map(vec![
        ("suite", Value::Text(SUITE_V1.to_string())),
        ("type", Value::Text(CXF_EXPORT_TYPE.to_string())),
        ("account_id", Value::Bytes(account_id.to_vec())),
        ("enc", Value::Bytes(sealed.enc().to_vec())),
        ("ciphertext", Value::Bytes(sealed.ciphertext().to_vec())),
    ]);
    canonical_bytes(&envelope)
}

fn aad_bytes(account_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64);
    aad.extend_from_slice(SUITE_V1.as_bytes());
    aad.push(0);
    aad.extend_from_slice(CXF_EXPORT_TYPE.as_bytes());
    aad.push(0);
    aad.extend_from_slice(account_id);
    aad
}

/// The sealed payload of a CXF envelope (for tests and the importer).
pub fn parse_cxf_envelope(bytes: &[u8]) -> CryptoResult<([u8; 16], SealedKey)> {
    let value = parse_strict(bytes)?;
    let Value::Map(entries) = value else {
        return Err(CryptoError::MalformedCbor);
    };
    let mut suite = None;
    let mut record_type = None;
    let mut account_id = None;
    let mut enc = None;
    let mut ciphertext = None;
    for (key, val) in entries {
        let Value::Text(name) = key else {
            return Err(CryptoError::MalformedCbor);
        };
        match name.as_str() {
            "suite" => {
                if val != Value::Text(SUITE_V1.to_string()) {
                    return Err(CryptoError::UnknownSuite);
                }
                suite = Some(());
            }
            "type" => {
                if val != Value::Text(CXF_EXPORT_TYPE.to_string()) {
                    return Err(CryptoError::UnsupportedRecordType);
                }
                record_type = Some(());
            }
            "account_id" => {
                let Value::Bytes(b) = val else {
                    return Err(CryptoError::MalformedCbor);
                };
                let arr: [u8; 16] = b.try_into().map_err(|_| CryptoError::InvalidLength {
                    expected: 16,
                    actual: 0,
                })?;
                account_id = Some(arr);
            }
            "enc" => {
                let Value::Bytes(b) = val else {
                    return Err(CryptoError::MalformedCbor);
                };
                enc = Some(b);
            }
            "ciphertext" => {
                let Value::Bytes(b) = val else {
                    return Err(CryptoError::MalformedCbor);
                };
                ciphertext = Some(b);
            }
            _ => return Err(CryptoError::MalformedCbor),
        }
    }
    if suite.is_none() || record_type.is_none() {
        return Err(CryptoError::MalformedCbor);
    }
    let account_id = account_id.ok_or(CryptoError::MalformedCbor)?;
    let enc: [u8; hpke::ENC_BYTES] =
        enc.ok_or(CryptoError::MalformedCbor)?
            .try_into()
            .map_err(|_| CryptoError::InvalidLength {
                expected: 0,
                actual: 0,
            })?;
    let ciphertext = ciphertext.ok_or(CryptoError::MalformedCbor)?;
    Ok((account_id, SealedKey::from_parts(enc, ciphertext)))
}

/// Opens a CXF envelope with the account's HPKE recipient and returns the
/// JSON document bytes.
pub fn open_cxf_envelope(
    recipient: &hpke::HpkeRecipient,
    expected_account_id: &[u8; 16],
    bytes: &[u8],
) -> CryptoResult<Vec<u8>> {
    let (account_id, sealed) = parse_cxf_envelope(bytes)?;
    if &account_id != expected_account_id {
        // Wrong account: the AAD binding makes the open fail anyway, but we
        // check first so the error is not even attempted.
        return Err(CryptoError::DecryptionFailed);
    }
    let opened = hpke::open_from(recipient, CXF_EXPORT_INFO, &aad_bytes(&account_id), &sealed)?;
    Ok(opened.to_vec())
}

/// Re-export for the wasm wrapper; keeps base64url helpers in one place.
pub fn cxf_b64(bytes: &[u8]) -> String {
    base64url_encode(bytes)
}

pub fn cxf_unb64(text: &str) -> CoreResult<Vec<u8>> {
    base64url_decode(text).map_err(|_| CoreError::InvalidText)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip_shape() {
        let account_id = [0xabu8; 16];
        let recipient = hpke::HpkeRecipient::generate().expect("gen");
        let public = recipient.public_bytes();
        let now = Timestamp::from_unix_seconds(1_700_000_000).expect("ts");
        let envelope = export_cxf_envelope(&[], &account_id, &public, &now).expect("export");
        let (aid, sealed) = parse_cxf_envelope(&envelope).expect("parse");
        assert_eq!(aid, account_id);
        assert_eq!(sealed.enc().len(), hpke::ENC_BYTES);
        let doc = open_cxf_envelope(&recipient, &account_id, &envelope).expect("open");
        let text = String::from_utf8(doc).expect("utf8");
        assert!(text.contains("\"major\":1"));
        assert!(text.contains("studge.pass"));
        // Wrong account id is rejected before opening.
        assert!(open_cxf_envelope(&recipient, &[0x00u8; 16], &envelope).is_err());
        // Tampered ciphertext fails AEAD.
        let mut bad = envelope.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert!(open_cxf_envelope(&recipient, &account_id, &bad).is_err());
    }
}

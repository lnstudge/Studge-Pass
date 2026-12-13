//! FIDO CXF v1.0 import (D-0905). The input is the HPKE-sealed envelope from
//! [`crate::export::cxf`]; opening needs the unlocked account's recipient key,
//! so this runs after unlock. The JSON document is parsed strictly
//! (`deny_unknown_fields`, closed credential-type set) and mapped onto
//! [`ParsedItem`]s, which go through the same template validation as every
//! other importer.

use crate::codec::base64url_decode;
use crate::error::{CoreError, CoreResult};
use crate::export::cxf;
use crate::import::{ImportOutcome, ParsedItem, SkipReason, MAX_IMPORT_BYTES, MAX_IMPORT_ITEMS};
use crate::vault::items::{ItemKind, UrlMatch};
use p256::pkcs8::DecodePrivateKey;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)] // wire-format struct: fields are parsed strictly (deny_unknown_fields); not all are read
struct CxfDocument {
    version: CxfVersion,
    #[serde(rename = "exporterRpId")]
    exporter_rp_id: String,
    #[serde(rename = "exporterDisplayName")]
    exporter_display_name: String,
    timestamp: i64,
    accounts: Vec<CxfAccount>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)] // wire-format struct: fields are parsed strictly (deny_unknown_fields); not all are read
struct CxfVersion {
    major: u32,
    minor: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)] // wire-format struct: fields are parsed strictly (deny_unknown_fields); not all are read
struct CxfAccount {
    id: String,
    username: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    items: Vec<CxfItem>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)] // wire-format struct: fields are parsed strictly (deny_unknown_fields); not all are read
struct CxfItem {
    id: String,
    title: String,
    #[serde(default)]
    subtitle: Option<String>,
    #[serde(default)]
    favorite: bool,
    #[serde(default)]
    scope: Option<CxfScope>,
    #[serde(default)]
    credentials: Vec<CxfCredential>,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)] // wire-format struct: fields are parsed strictly (deny_unknown_fields); not all are read
struct CxfScope {
    #[serde(default)]
    urls: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)] // wire-format struct: fields are parsed strictly (deny_unknown_fields); not all are read
struct CxfField {
    #[serde(rename = "fieldType")]
    field_type: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
enum CxfCredential {
    #[serde(rename = "basic-auth")]
    BasicAuth {
        username: Option<CxfField>,
        password: Option<CxfField>,
    },
    #[serde(rename = "passkey")]
    Passkey {
        #[serde(rename = "credentialId")]
        credential_id: String,
        #[serde(rename = "rpId")]
        rp_id: String,
        #[serde(rename = "userName")]
        user_name: Option<String>,
        #[serde(rename = "userDisplayName")]
        user_display_name: Option<String>,
        #[serde(rename = "userHandle")]
        user_handle: Option<String>,
        key: String,
    },
    #[serde(rename = "totp")]
    Totp { uri: CxfField },
    #[serde(rename = "note")]
    Note {
        title: Option<String>,
        note: CxfField,
    },
}

/// Opens a sealed CXF envelope and parses it into parsed items.
///
/// `document` must already be the decrypted CXF JSON (the caller opens the
/// HPKE envelope with the account key via [`cxf::open_cxf_envelope`]).
pub fn parse_cxf(document: &[u8]) -> CoreResult<ImportOutcome> {
    if document.len() > MAX_IMPORT_BYTES {
        return Err(CoreError::InvalidParameter);
    }
    let doc: CxfDocument =
        serde_json::from_slice(document).map_err(|_| CoreError::MalformedPayload)?;
    if doc.version.major != 1 {
        return Err(CoreError::UnsupportedSchemaVersion);
    }
    let mut outcome = ImportOutcome::default();
    let mut index = 0usize;
    for account in &doc.accounts {
        if outcome.items.len() >= MAX_IMPORT_ITEMS {
            break;
        }
        for item in &account.items {
            index += 1;
            match cxf_item_to_parsed(item) {
                Ok(parsed) => outcome.push(parsed),
                Err(reason) => outcome.skip(index, reason),
            }
        }
    }
    Ok(outcome)
}

fn cxf_item_to_parsed(item: &CxfItem) -> Result<ParsedItem, SkipReason> {
    let title = item.title.trim().to_string();
    if title.is_empty() {
        return Err(SkipReason::MissingTitle);
    }
    let urls: Vec<(String, UrlMatch)> = item
        .scope
        .as_ref()
        .map(|s| {
            s.urls
                .iter()
                .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
                .map(|u| (u.clone(), UrlMatch::ExactHost))
                .collect()
        })
        .unwrap_or_default();
    let tags = item.tags.clone();
    let mut parsed = ParsedItem {
        kind: ItemKind::Login,
        fields: vec![("title".to_string(), title)],
        urls,
        custom: Vec::new(),
        tags,
        favourite: item.favorite,
    };
    for cred in &item.credentials {
        match cred {
            CxfCredential::BasicAuth { username, password } => {
                parsed.kind = ItemKind::Login;
                if let Some(u) = username {
                    parsed
                        .fields
                        .push(("username".to_string(), u.value.clone()));
                }
                if let Some(p) = password {
                    parsed
                        .fields
                        .push(("password".to_string(), p.value.clone()));
                }
            }
            CxfCredential::Totp { uri } => {
                parsed.kind = ItemKind::Login;
                parsed.fields.push(("totp".to_string(), uri.value.clone()));
            }
            CxfCredential::Passkey {
                credential_id,
                rp_id,
                user_name,
                user_display_name,
                user_handle,
                key,
            } => {
                parsed.kind = ItemKind::Passkey;
                // Validate the key shape now: a corrupt PKCS#8 blob must not
                // reach the vault (same rule as items.rs validation).
                let der = base64url_decode(key).map_err(|_| SkipReason::InvalidValue)?;
                p256::SecretKey::from_pkcs8_der(&der).map_err(|_| SkipReason::InvalidValue)?;
                parsed.fields = vec![
                    ("title".to_string(), rp_id.clone()),
                    ("credential_id".to_string(), credential_id.clone()),
                    ("rp_id".to_string(), rp_id.clone()),
                    (
                        "user_name".to_string(),
                        user_name.clone().unwrap_or_default(),
                    ),
                    (
                        "display_name".to_string(),
                        user_display_name.clone().unwrap_or_default(),
                    ),
                    (
                        "user_handle".to_string(),
                        user_handle.clone().unwrap_or_default(),
                    ),
                    ("private_key_pkcs8".to_string(), key.clone()),
                    ("sign_count".to_string(), "0".to_string()),
                    ("backup_eligible".to_string(), "true".to_string()),
                    ("backup_state".to_string(), "true".to_string()),
                ];
                // A passkey item carries exactly one credential; extra ones are
                // ignored after the first.
                break;
            }
            CxfCredential::Note { title, note } => {
                parsed.kind = ItemKind::SecureNote;
                parsed.fields = vec![
                    (
                        "title".to_string(),
                        title.clone().unwrap_or_else(|| item.title.clone()),
                    ),
                    ("notes".to_string(), note.value.clone()),
                ];
                break;
            }
        }
    }
    if parsed.kind == ItemKind::Passkey && !parsed.tags.iter().any(|t| t == "source:cxf-import") {
        // Non-secret import metadata: the health dashboard's "passkey came
        // from another manager" finding reads this tag.
        parsed.tags.push("source:cxf-import".to_string());
    }
    if parsed.fields.iter().all(|(n, _)| n != "title") {
        return Err(SkipReason::MissingTitle);
    }
    Ok(parsed)
}

/// Convenience: open + parse in one call.
pub fn import_cxf_envelope(
    recipient: &crate::crypto::hpke::HpkeRecipient,
    expected_account_id: &[u8; 16],
    envelope_b64: &str,
) -> CoreResult<ImportOutcome> {
    let bytes = base64url_decode(envelope_b64).map_err(|_| CoreError::InvalidText)?;
    let document = cxf::open_cxf_envelope(recipient, expected_account_id, &bytes)
        .map_err(|_| CoreError::MalformedPayload)?;
    parse_cxf(&document)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hpke;
    use crate::crypto::signing::Timestamp;
    use crate::vault::items::{Item, ItemKind};

    fn sample_document() -> Vec<u8> {
        let doc = r#"{
            "version": {"major": 1, "minor": 0},
            "exporterRpId": "other.pm",
            "exporterDisplayName": "Other PM",
            "timestamp": 1700000000,
            "accounts": [{
                "id": "AAAA",
                "username": "alice",
                "items": [
                    {"id": "i1", "title": "Bank", "scope": {"urls": ["https://bank.example"]},
                     "credentials": [
                        {"type": "basic-auth", "username": {"fieldType": "string", "value": "alice"},
                         "password": {"fieldType": "concealed-string", "value": "s3cret"}},
                        {"type": "totp", "uri": {"fieldType": "string", "value": "otpauth://totp/Bank?secret=AAAA"}}
                     ]},
                    {"id": "i2", "title": "Note", "credentials": [
                        {"type": "note", "title": "Note", "note": {"fieldType": "string", "value": "hello"}}]}
                ]
            }]
        }"#;
        doc.as_bytes().to_vec()
    }

    #[test]
    fn parses_logins_and_notes() {
        let outcome = parse_cxf(&sample_document()).expect("parse");
        assert_eq!(outcome.report.imported, 2);
        assert_eq!(outcome.items[0].kind, ItemKind::Login);
        let pw = outcome.items[0]
            .fields
            .iter()
            .find(|(n, _)| n == "password")
            .map(|(_, v)| v.as_str());
        assert_eq!(pw, Some("s3cret"));
        assert_eq!(outcome.items[1].kind, ItemKind::SecureNote);
    }

    #[test]
    fn rejects_unknown_fields_and_versions() {
        let mut doc = sample_document();
        let bad = String::from_utf8(doc.clone())
            .expect("utf8")
            .replace("\"major\": 1", "\"major\": 2");
        assert!(parse_cxf(bad.as_bytes()).is_err());
        let extra = String::from_utf8(doc.clone()).expect("utf8").replace(
            "\"timestamp\": 1700000000",
            "\"timestamp\": 1700000000, \"evil\": 1",
        );
        assert!(parse_cxf(extra.as_bytes()).is_err());
        doc.clear();
    }

    #[test]
    fn roundtrip_with_export() {
        // Build a passkey item, export, seal, open, parse.
        let now = Timestamp::from_unix_seconds(1_700_000_000).expect("ts");
        let vault_id = [0x11u8; 16];
        let created = crate::webauthn::create_passkey("example.com", &[7u8; 8]).expect("create");
        let mut item =
            Item::new([0x22u8; 16], vault_id, ItemKind::Passkey, now.clone()).expect("item");
        item.set_field("title", "example.com", &now).expect("f");
        item.set_field(
            "credential_id",
            &crate::codec::base64url_encode(&created.credential_id),
            &now,
        )
        .expect("f");
        item.set_field("rp_id", "example.com", &now).expect("f");
        item.set_field("user_handle", "Bw", &now).expect("f");
        item.set_field("user_name", "alice", &now).expect("f");
        item.set_field("display_name", "Alice", &now).expect("f");
        item.set_field(
            "private_key_pkcs8",
            &crate::codec::base64url_encode(&created.private_key_pkcs8),
            &now,
        )
        .expect("f");
        item.set_field("sign_count", "0", &now).expect("f");
        item.set_field("backup_eligible", "true", &now).expect("f");
        item.set_field("backup_state", "true", &now).expect("f");

        let account_id = [0xabu8; 16];
        let recipient = hpke::HpkeRecipient::generate().expect("gen");
        let envelope = crate::export::cxf::export_cxf_envelope(
            &[item],
            &account_id,
            &recipient.public_bytes(),
            &now,
        )
        .expect("export");
        let outcome = import_cxf_envelope(
            &recipient,
            &account_id,
            &crate::codec::base64url_encode(&envelope),
        )
        .expect("import");
        assert_eq!(outcome.report.imported, 1);
        assert_eq!(outcome.items[0].kind, ItemKind::Passkey);
        let rp = outcome.items[0]
            .fields
            .iter()
            .find(|(n, _)| n == "rp_id")
            .map(|(_, v)| v.as_str());
        assert_eq!(rp, Some("example.com"));
    }
}

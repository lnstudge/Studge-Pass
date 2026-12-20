//! Small strict helpers on top of `ciborium::value::Value`.
//!
//! Every payload in Phase 3 is a CBOR map with a closed key set. The helpers
//! here make "reject unknown fields, duplicate keys and wrong types" the easy
//! path, so each parser is a list of expected keys rather than a match tree.

use crate::crypto::aad::parse_strict;
use crate::error::{CoreError, CoreResult};
use ciborium::value::Value;
use zeroize::Zeroize;

/// Parses canonical CBOR and returns the map entries in encoded order.
///
/// Rejects a non-map, a non-text key and a duplicate key. Duplicates would
/// otherwise survive `parse_strict` (re-encoding a map with two equal keys can
/// reproduce the input) and let a parser read one value while a signer signed
/// another. The entries are moved out of the parsed map (not cloned) so callers
/// can zeroize them on drop — see [`WipedEntries`].
pub fn parse_map(bytes: &[u8]) -> CoreResult<Vec<(String, Value)>> {
    map_pairs_owned(parse_strict(bytes)?)
}

/// Owned variant of [`map_pairs`]: moves entries out of the map instead of
/// cloning each value.
fn map_pairs_owned(value: Value) -> CoreResult<Vec<(String, Value)>> {
    let Value::Map(entries) = value else {
        return Err(CoreError::MalformedPayload);
    };
    let mut out: Vec<(String, Value)> = Vec::with_capacity(entries.len());
    for (key, value) in entries {
        let Value::Text(name) = key else {
            return Err(CoreError::MalformedPayload);
        };
        if out.iter().any(|(existing, _)| *existing == name) {
            return Err(CoreError::MalformedPayload);
        }
        out.push((name, value));
    }
    Ok(out)
}

/// Zeroizes every text and byte string in a parsed CBOR tree, in place.
/// Parsed payload trees hold decrypted material, so wipe them before drop.
pub fn wipe_value(value: &mut Value) {
    match value {
        Value::Text(text) => text.zeroize(),
        Value::Bytes(bytes) => bytes.zeroize(),
        Value::Array(items) => {
            for item in items {
                wipe_value(item);
            }
        }
        Value::Map(entries) => {
            for (key, item) in entries {
                if let Value::Text(text) = key {
                    text.zeroize();
                }
                wipe_value(item);
            }
        }
        Value::Tag(_, item) => wipe_value(item),
        _ => {}
    }
}

/// Zeroizes the values of owned map entries (keys are fixed schema field
/// names, not secret).
pub fn wipe_entries(entries: &mut [(String, Value)]) {
    for (_, value) in entries {
        wipe_value(value);
    }
}

/// Owned map entries from [`parse_map`] that are zeroized on drop, on every
/// exit path (success and error). Parsed item payloads contain decrypted
/// field values, so parse them into this instead of a plain `Vec`.
pub struct WipedEntries(Vec<(String, Value)>);

impl WipedEntries {
    pub fn new(entries: Vec<(String, Value)>) -> Self {
        Self(entries)
    }
}

impl std::ops::Deref for WipedEntries {
    type Target = Vec<(String, Value)>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for WipedEntries {
    fn drop(&mut self) {
        wipe_entries(&mut self.0);
    }
}

/// Returns the entries of an already-parsed CBOR map, rejecting a non-map, a
/// non-text key and a duplicate key.
pub fn map_pairs(value: &Value) -> CoreResult<Vec<(String, &Value)>> {
    let Value::Map(entries) = value else {
        return Err(CoreError::MalformedPayload);
    };
    let mut out: Vec<(String, &Value)> = Vec::with_capacity(entries.len());
    for (key, value) in entries {
        let Value::Text(name) = key else {
            return Err(CoreError::MalformedPayload);
        };
        if out.iter().any(|(existing, _)| existing == name) {
            return Err(CoreError::MalformedPayload);
        }
        out.push((name.clone(), value));
    }
    Ok(out)
}

/// Reads a text value.
pub fn as_text(value: &Value) -> CoreResult<&str> {
    match value {
        Value::Text(text) => Ok(text),
        _ => Err(CoreError::MalformedPayload),
    }
}

/// Reads a byte string.
pub fn as_bytes(value: &Value) -> CoreResult<&[u8]> {
    match value {
        Value::Bytes(bytes) => Ok(bytes),
        _ => Err(CoreError::MalformedPayload),
    }
}

/// Reads a non-negative integer that fits in `u64`.
pub fn as_u64(value: &Value) -> CoreResult<u64> {
    match value {
        Value::Integer(integer) => {
            let raw = i128::from(*integer);
            u64::try_from(raw).map_err(|_| CoreError::MalformedPayload)
        }
        _ => Err(CoreError::MalformedPayload),
    }
}

/// Reads a boolean.
pub fn as_bool(value: &Value) -> CoreResult<bool> {
    match value {
        Value::Bool(flag) => Ok(*flag),
        _ => Err(CoreError::MalformedPayload),
    }
}

/// Reads an array of values.
pub fn as_array(value: &Value) -> CoreResult<&[Value]> {
    match value {
        Value::Array(items) => Ok(items),
        _ => Err(CoreError::MalformedPayload),
    }
}

/// Reads an optional 16-byte id (`null` when absent).
pub fn as_id16(value: &Value) -> CoreResult<Option<[u8; 16]>> {
    match value {
        Value::Null => Ok(None),
        other => {
            let bytes = as_bytes(other)?;
            if bytes.len() != 16 {
                return Err(CoreError::InvalidLength {
                    expected: 16,
                    actual: bytes.len(),
                });
            }
            let mut id = [0u8; 16];
            id.copy_from_slice(bytes);
            Ok(Some(id))
        }
    }
}

/// Reads a fixed-length 32-byte hash.
pub fn as_hash32(value: &Value) -> CoreResult<[u8; 32]> {
    let bytes = as_bytes(value)?;
    if bytes.len() != 32 {
        return Err(CoreError::InvalidLength {
            expected: 32,
            actual: bytes.len(),
        });
    }
    let mut hash = [0u8; 32];
    hash.copy_from_slice(bytes);
    Ok(hash)
}

/// Builds a text value.
pub fn text(value: &str) -> Value {
    Value::Text(value.to_string())
}

/// Builds a byte-string value.
pub fn bytes(value: &[u8]) -> Value {
    Value::Bytes(value.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::aad::{canonical_bytes, canonical_map};
    use crate::crypto::error::CryptoError;

    #[test]
    fn rejects_duplicate_and_non_text_keys() {
        // The strict front door (parse_strict's structural validator, D-1306)
        // now rejects both cases before this module's own checks run, so the
        // error surfaces as Crypto(MalformedCbor). The checks below remain as
        // defense in depth for values parsed elsewhere.
        let duplicate = Value::Map(vec![
            (text("a"), Value::Integer(1i64.into())),
            (text("a"), Value::Integer(2i64.into())),
        ]);
        let bytes = canonical_bytes(&duplicate).expect("encode");
        assert_eq!(
            parse_map(&bytes).expect_err("duplicate"),
            CoreError::Crypto(CryptoError::MalformedCbor)
        );

        let non_text = Value::Map(vec![(
            Value::Integer(1i64.into()),
            Value::Integer(1i64.into()),
        )]);
        let bytes = canonical_bytes(&non_text).expect("encode");
        assert_eq!(
            parse_map(&bytes).expect_err("key type"),
            CoreError::Crypto(CryptoError::MalformedCbor)
        );
    }

    #[test]
    fn reads_the_expected_types_only() {
        assert_eq!(as_text(&text("x")).expect("text"), "x");
        assert!(as_text(&Value::Bool(true)).is_err());
        assert_eq!(as_u64(&Value::Integer(7i64.into())).expect("uint"), 7);
        assert!(as_u64(&Value::Integer((-1i64).into())).is_err());
        assert!(as_id16(&Value::Null).expect("null id").is_none());
        assert!(!as_bool(&Value::Bool(false)).expect("bool"));
    }

    #[test]
    fn canonical_round_trip_survives_the_helper() {
        let value = canonical_map(vec![
            ("b", Value::Integer(2i64.into())),
            ("a", Value::Integer(1i64.into())),
        ]);
        let bytes = canonical_bytes(&value).expect("encode");
        let entries = parse_map(&bytes).expect("parse");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0, "a");
    }

    #[test]
    fn wipe_value_zeroizes_nested_text_and_bytes() {
        let mut value = canonical_map(vec![
            ("a", text("secret-one")),
            ("b", bytes(&[1, 2, 3, 4])),
            (
                "c",
                Value::Array(vec![
                    text("secret-two"),
                    Value::Map(vec![(text("k"), text("secret-three"))]),
                ]),
            ),
        ]);
        wipe_value(&mut value);

        fn collect(value: &Value, texts: &mut Vec<String>, bytes: &mut Vec<Vec<u8>>) {
            match value {
                Value::Text(text) => texts.push(text.clone()),
                Value::Bytes(raw) => bytes.push(raw.clone()),
                Value::Array(items) => {
                    for item in items {
                        collect(item, texts, bytes);
                    }
                }
                Value::Map(entries) => {
                    for (key, item) in entries {
                        if let Value::Text(text) = key {
                            texts.push(text.clone());
                        }
                        collect(item, texts, bytes);
                    }
                }
                Value::Tag(_, inner) => collect(inner, texts, bytes),
                _ => {}
            }
        }
        let mut texts = Vec::new();
        let mut byte_strings = Vec::new();
        collect(&value, &mut texts, &mut byte_strings);
        assert_eq!(texts.len(), 7, "3 values + 4 keys");
        assert!(
            texts.iter().all(|text| text.is_empty()),
            "every text wiped: {texts:?}"
        );
        assert_eq!(byte_strings.len(), 1);
        assert!(
            byte_strings[0].iter().all(|byte| *byte == 0),
            "every byte zeroized: {:?}",
            byte_strings[0]
        );
    }
}

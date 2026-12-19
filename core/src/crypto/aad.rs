//! Typed AAD builder and deterministic CBOR (SPEC §5.3).
//!
//! The AAD binds a ciphertext to exactly one place in the data model. Two
//! properties matter and are enforced here:
//!
//! - **Typed.** A caller names a [`RecordType`] and the builder checks that the
//!   scope, item id and field name are exactly what that type allows. You
//!   cannot forget the AAD: [`crate::crypto::aead::seal`] takes an [`Aad`].
//! - **Deterministic.** The map is encoded with RFC 8949 §4.2.1 key ordering
//!   (shorter keys first, then bytewise), so every client produces the same
//!   bytes for the same context.

use crate::crypto::error::{CryptoError, CryptoResult};
use crate::crypto::labels::SUITE_V1;
use ciborium::value::Value;
use std::collections::HashSet;

/// The entry name inside an account key bundle (SPEC §4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleEntry {
    /// Ed25519 identity signing key.
    IdentitySigning,
    /// X25519 identity encryption key.
    IdentityEncryption,
    /// ML-KEM-768 identity key.
    IdentityKem,
    /// Last verified heads per vault.
    HeadPins,
    /// Certified devices and revocations.
    DeviceList,
    /// Bundle format version.
    BundleVersion,
}

impl BundleEntry {
    /// The wire name used inside `record_type`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IdentitySigning => "identity_signing",
            Self::IdentityEncryption => "identity_encryption",
            Self::IdentityKem => "identity_kem",
            Self::HeadPins => "head_pins",
            Self::DeviceList => "device_list",
            Self::BundleVersion => "bundle_version",
        }
    }

    /// Parses a wire name; an unknown entry is rejected, never defaulted.
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "identity_signing" => Self::IdentitySigning,
            "identity_encryption" => Self::IdentityEncryption,
            "identity_kem" => Self::IdentityKem,
            "head_pins" => Self::HeadPins,
            "device_list" => Self::DeviceList,
            "bundle_version" => Self::BundleVersion,
            _ => return None,
        })
    }
}

/// The closed set of record types from SPEC §5.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordType {
    /// The wrapped Account Key.
    Ak,
    /// A CLI session: the Account Key sealed under a per-session key.
    Session,
    /// One entry of the account key bundle.
    Bundle(BundleEntry),
    /// A vault key wrapped for its owner.
    VkOwner,
    /// A vault key wrapped for a member (Phase 11).
    VkShare,
    /// A wrapped item key.
    Ik,
    /// One encrypted item field.
    ItemField,
    /// An op payload for create/update.
    OpItem,
    /// An op payload for delete.
    OpItemDelete,
    /// An op payload for move.
    OpItemMove,
    /// An op payload for a membership change.
    OpMembership,
    /// An op payload for a key rotation.
    OpKeyRotation,
    /// A guardian's recovery share (Phase 12).
    RecoveryShare,
    /// The `k_rec` AK envelope stored on the relay (Phase 12, §10.2).
    /// Account-scoped, no item, no field.
    RecoveryEnvelope,
    /// An emergency-access grant (Phase 12).
    EmergencyGrant,
    /// A key-transparency leaf (Phase 11).
    KtEntry,
    /// The encrypted HIBP breach-cache blob (Phase 10, D-1001). Vault-scoped,
    /// no item, no field.
    HibpCache,
    /// Sealed contact-verification state for a shared vault (Phase 11, §9.4).
    /// Vault-scoped, no item, no field.
    ContactVerify,
}

impl RecordType {
    /// The exact `record_type` string that goes into the AAD.
    pub fn as_str(self) -> String {
        match self {
            Self::Ak => "ak".to_string(),
            Self::Session => "session/ak".to_string(),
            Self::Bundle(entry) => format!("bundle/{}", entry.as_str()),
            Self::VkOwner => "vk-owner".to_string(),
            Self::VkShare => "vk-share".to_string(),
            Self::Ik => "ik".to_string(),
            Self::ItemField => "item-field".to_string(),
            Self::OpItem => "op/item".to_string(),
            Self::OpItemDelete => "op/item-delete".to_string(),
            Self::OpItemMove => "op/item-move".to_string(),
            Self::OpMembership => "op/membership".to_string(),
            Self::OpKeyRotation => "op/key-rotation".to_string(),
            Self::RecoveryShare => "recovery-share".to_string(),
            Self::RecoveryEnvelope => "recovery-envelope".to_string(),
            Self::EmergencyGrant => "emergency-grant".to_string(),
            Self::KtEntry => "kt-entry".to_string(),
            Self::HibpCache => "hibp-cache".to_string(),
            Self::ContactVerify => "contact-verify".to_string(),
        }
    }

    /// Whether the scope is an account id or a vault id.
    fn account_scoped(self) -> bool {
        matches!(
            self,
            Self::Ak
                | Self::Session
                | Self::Bundle(_)
                | Self::RecoveryShare
                | Self::RecoveryEnvelope
                | Self::EmergencyGrant
                | Self::KtEntry
        )
    }

    /// Whether an `item_id` is required.
    fn needs_item(self) -> bool {
        matches!(
            self,
            Self::Ik | Self::ItemField | Self::OpItem | Self::OpItemDelete | Self::OpItemMove
        )
    }

    /// Whether a `field_name` is required.
    fn needs_field(self) -> bool {
        matches!(self, Self::ItemField)
    }
}

/// Which identifier the scope carries.
#[derive(Debug, Clone, Copy)]
enum Scope {
    Account([u8; 16]),
    Vault([u8; 16]),
}

/// A validated AAD, already in canonical CBOR.
#[derive(Clone, PartialEq, Eq)]
pub struct Aad(Vec<u8>);

impl Aad {
    /// Starts a builder for `record_type`.
    pub fn builder(record_type: RecordType) -> AadBuilder {
        AadBuilder {
            record_type,
            scope: None,
            item_id: None,
            field_name: None,
            schema_version: 1,
        }
    }

    /// The canonical CBOR bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for Aad {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Aad").field("bytes", &self.0.len()).finish()
    }
}

/// Builder for [`Aad`]. `build()` enforces the per-record-type rules.
#[derive(Debug, Clone)]
pub struct AadBuilder {
    record_type: RecordType,
    scope: Option<Scope>,
    item_id: Option<[u8; 16]>,
    field_name: Option<String>,
    schema_version: u8,
}

impl AadBuilder {
    /// Account-scoped records (`ak`, key bundle, recovery, transparency).
    pub fn account(mut self, account_id: [u8; 16]) -> Self {
        self.scope = Some(Scope::Account(account_id));
        self
    }

    /// Vault-scoped records (vault key, item key, item fields, op payloads).
    pub fn vault(mut self, vault_id: [u8; 16]) -> Self {
        self.scope = Some(Scope::Vault(vault_id));
        self
    }

    /// The item this record belongs to.
    pub fn item(mut self, item_id: [u8; 16]) -> Self {
        self.item_id = Some(item_id);
        self
    }

    /// The field name (only for `item-field`).
    pub fn field(mut self, name: &str) -> Self {
        self.field_name = Some(name.to_string());
        self
    }

    /// Overrides the schema version (v1 only; anything else is rejected).
    pub fn schema_version(mut self, version: u8) -> Self {
        self.schema_version = version;
        self
    }

    /// Validates the combination and produces canonical CBOR.
    pub fn build(self) -> CryptoResult<Aad> {
        if self.schema_version != 1 {
            return Err(CryptoError::UnsupportedSchemaVersion);
        }

        let scope_bytes = match (self.scope, self.record_type.account_scoped()) {
            (Some(Scope::Account(id)), true) => id,
            (Some(Scope::Vault(id)), false) => id,
            (Some(_), _) => return Err(CryptoError::MissingAadField),
            (None, _) => return Err(CryptoError::MissingAadField),
        };

        match (self.record_type.needs_item(), self.item_id) {
            (true, Some(_)) => {}
            (true, None) => return Err(CryptoError::MissingAadField),
            (false, Some(_)) => return Err(CryptoError::UnexpectedAadField),
            (false, None) => {}
        }

        let field_name = match (self.record_type.needs_field(), self.field_name) {
            (true, Some(name)) => {
                validate_field_name(&name)?;
                Some(name)
            }
            (true, None) => return Err(CryptoError::MissingAadField),
            (false, Some(_)) => return Err(CryptoError::UnexpectedAadField),
            (false, None) => None,
        };

        let item_value = match self.item_id {
            Some(id) => Value::Bytes(id.to_vec()),
            None => Value::Null,
        };
        let field_value = match field_name {
            Some(name) => Value::Text(name),
            None => Value::Null,
        };

        let map = canonical_map(vec![
            ("suite", Value::Text(SUITE_V1.to_string())),
            ("scope", Value::Bytes(scope_bytes.to_vec())),
            ("item_id", item_value),
            ("record_type", Value::Text(self.record_type.as_str())),
            ("field_name", field_value),
            ("schema_version", Value::Integer(1i64.into())),
        ]);
        Ok(Aad(canonical_bytes(&map)?))
    }
}

/// Field names come from item templates (SPEC §5.6): a short ASCII identifier,
/// never free text. This blocks look-alike labels at the crypto layer (R-0114).
fn validate_field_name(name: &str) -> CryptoResult<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(CryptoError::InvalidEncoding)
    }
}

/// Builds a CBOR map whose keys are ordered per RFC 8949 §4.2.1.
pub fn canonical_map(entries: Vec<(&str, Value)>) -> Value {
    let mut keyed: Vec<(Vec<u8>, Value, Value)> = entries
        .into_iter()
        .map(|(key, value)| {
            let encoded = encode_text_key(key);
            (encoded, Value::Text(key.to_string()), value)
        })
        .collect();
    keyed.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
    Value::Map(
        keyed
            .into_iter()
            .map(|(_, key, value)| (key, value))
            .collect(),
    )
}

fn encode_text_key(key: &str) -> Vec<u8> {
    let len = key.len();
    let mut out = Vec::with_capacity(len + 9);
    if len < 24 {
        out.push(0x60 | len as u8);
    } else if len < 256 {
        out.push(0x78);
        out.push(len as u8);
    } else {
        out.push(0x79);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(key.as_bytes());
    out
}

/// Recursively sorts map entries into canonical order.
fn canonicalise(value: &Value) -> CryptoResult<Value> {
    match value {
        Value::Map(entries) => {
            let mut keyed: Vec<(Vec<u8>, Value, Value)> = Vec::with_capacity(entries.len());
            for (key, entry) in entries {
                let mut encoded = Vec::new();
                ciborium::ser::into_writer(key, &mut encoded)
                    .map_err(|_| CryptoError::MalformedCbor)?;
                keyed.push((encoded, canonicalise(key)?, canonicalise(entry)?));
            }
            keyed.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
            Ok(Value::Map(
                keyed
                    .into_iter()
                    .map(|(_, key, value)| (key, value))
                    .collect(),
            ))
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalise(item)?);
            }
            Ok(Value::Array(out))
        }
        other => Ok(other.clone()),
    }
}

/// Encodes any value as canonical CBOR.
pub fn canonical_bytes(value: &Value) -> CryptoResult<Vec<u8>> {
    let canonical = canonicalise(value)?;
    let mut out = Vec::new();
    ciborium::ser::into_writer(&canonical, &mut out).map_err(|_| CryptoError::MalformedCbor)?;
    Ok(out)
}

/// Upper bound for one CBOR payload handed to the parser. Aligns with the
/// largest legitimate single-payload parse (a full backup file,
/// `export::backup::MAX_BACKUP_BYTES`); every other caller (AAD values, op
/// log records, sharing/recovery blobs) is orders of magnitude smaller and
/// the relay caps its blobs far lower. `parse_strict` takes a slice, so the
/// bound is enforced on the slice length before any parsing runs; callers
/// that read from I/O apply their own caps first.
const MAX_CBOR_INPUT_BYTES: usize = 512 * 1024 * 1024;

/// Deepest container nesting the strict parser accepts. Every payload this
/// crate produces nests only a handful of levels (envelope maps holding
/// arrays of maps); 32 leaves generous headroom while bounding the recursion
/// of the validator and the canonical re-encoder, so a hostile payload cannot
/// exhaust the call stack (D-1306).
const MAX_CBOR_NESTING_DEPTH: usize = 32;

/// Recursion limit passed to the decoder as a second layer under the
/// validator's container cap. The library's counter decrements per element
/// access, which can exceed the container count, so this sits above
/// [`MAX_CBOR_NESTING_DEPTH`] while staying at half the library default of
/// 256. The validator remains the binding depth constraint: nothing deeper
/// than 32 containers ever reaches the decoder.
const DECODER_RECURSION_LIMIT: usize = 128;

/// Parses CBOR and rejects anything not already in canonical form.
///
/// Validate-then-materialize (D-1306): the raw bytes are checked structurally
/// by [`validate_cbor_structure`] before any deserialize call runs, and the
/// decode then reads the validated slice through the library with an explicit
/// recursion limit — never an unvalidated streaming read. The canonical
/// re-encode equality check finally rejects anything not in canonical form.
pub fn parse_strict(bytes: &[u8]) -> CryptoResult<Value> {
    parse_strict_bounded(bytes, MAX_CBOR_INPUT_BYTES)
}

/// [`parse_strict`] with an explicit input bound, so the bound is testable
/// without allocating hundreds of megabytes.
fn parse_strict_bounded(bytes: &[u8], max_bytes: usize) -> CryptoResult<Value> {
    if bytes.len() > max_bytes {
        return Err(CryptoError::MalformedCbor);
    }
    validate_cbor_structure(bytes)?;
    // A `&[u8]` is the library's slice-backed reader: the decode reads the
    // validated in-memory slice only, with an explicit recursion limit
    // instead of the library default.
    let value: Value =
        ciborium::de::from_reader_with_recursion_limit(bytes, DECODER_RECURSION_LIMIT)
            .map_err(|_| CryptoError::MalformedCbor)?;
    let reencoded = canonical_bytes(&value)?;
    if reencoded != bytes {
        return Err(CryptoError::NonCanonicalCbor);
    }
    Ok(value)
}

/// Structural validation of raw CBOR bytes (RFC 8949), run before any
/// deserialize call. Enforces the generic invariants every payload in this
/// crate satisfies: a definite-length top-level map or array (the SPEC §7 ops
/// push is a bare array of stored ops), text-string keys in every map, no
/// duplicate keys, no indefinite-length items, no tags, no trailing bytes,
/// nesting at most [`MAX_CBOR_NESTING_DEPTH`] deep, and no truncated or
/// reserved encodings. Per-payload key sets and value types are enforced by
/// each caller's typed decoder after materialization, so this layer stays
/// generic and every payload type shares one strict front door.
fn validate_cbor_structure(bytes: &[u8]) -> CryptoResult<()> {
    // The top level must be a map or an array (major types 5 or 4);
    // definiteness is enforced by the item parser, which rejects the
    // indefinite-length form.
    match bytes.first().map(|b| b >> 5) {
        Some(4) | Some(5) => {}
        _ => return Err(CryptoError::MalformedCbor),
    }
    let mut cursor = Validator { bytes, pos: 0 };
    cursor.item(0)?;
    if cursor.pos != bytes.len() {
        // Trailing bytes after the top-level item.
        return Err(CryptoError::MalformedCbor);
    }
    Ok(())
}

/// Byte-level CBOR cursor used only by [`validate_cbor_structure`]. It builds
/// no values; it walks the wire format and rejects anything outside the
/// strict subset above.
struct Validator<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Validator<'a> {
    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn read_u8(&mut self) -> CryptoResult<u8> {
        let byte = *self.bytes.get(self.pos).ok_or(CryptoError::MalformedCbor)?;
        self.pos += 1;
        Ok(byte)
    }

    /// Reads `n` big-endian bytes as an unsigned integer.
    fn read_be(&mut self, n: usize) -> CryptoResult<u64> {
        if n > self.remaining() {
            return Err(CryptoError::MalformedCbor);
        }
        let mut value = 0u64;
        for &byte in &self.bytes[self.pos..self.pos + n] {
            value = (value << 8) | u64::from(byte);
        }
        self.pos += n;
        Ok(value)
    }

    /// Reads the additional-information argument. Reserved (28–30) and
    /// indefinite-length (31) encodings are rejected outright.
    fn argument(&mut self, additional: u8) -> CryptoResult<u64> {
        match additional {
            0..=23 => Ok(u64::from(additional)),
            24 => self.read_be(1),
            25 => self.read_be(2),
            26 => self.read_be(4),
            27 => self.read_be(8),
            _ => Err(CryptoError::MalformedCbor),
        }
    }

    /// Reads a definite-length string payload and returns its length.
    fn length(&mut self, additional: u8) -> CryptoResult<usize> {
        let len = self.argument(additional)?;
        let len = usize::try_from(len).map_err(|_| CryptoError::MalformedCbor)?;
        if len > self.remaining() {
            return Err(CryptoError::MalformedCbor);
        }
        Ok(len)
    }

    /// Rejects container nesting deeper than [`MAX_CBOR_NESTING_DEPTH`].
    fn container(&self, depth: usize) -> CryptoResult<()> {
        if depth + 1 > MAX_CBOR_NESTING_DEPTH {
            return Err(CryptoError::MalformedCbor);
        }
        Ok(())
    }

    /// Validates one item at `depth` enclosing containers.
    fn item(&mut self, depth: usize) -> CryptoResult<()> {
        let initial = self.read_u8()?;
        let major = initial >> 5;
        let additional = initial & 0x1f;
        match major {
            // Unsigned / negative integers: argument only, no payload.
            0 | 1 => {
                self.argument(additional)?;
            }
            // Byte strings and text strings: definite length plus payload.
            2 | 3 => {
                let len = self.length(additional)?;
                if major == 3 {
                    // Text strings must be valid UTF-8 (RFC 8949 §3.1).
                    std::str::from_utf8(&self.bytes[self.pos..self.pos + len])
                        .map_err(|_| CryptoError::MalformedCbor)?;
                }
                self.pos += len;
            }
            // Arrays: definite length, then that many items.
            4 => {
                self.container(depth)?;
                let count = self.argument(additional)?;
                // Every item needs at least one byte, so an impossible count
                // is rejected before the loop rather than spinning on it.
                if count > self.remaining() as u64 {
                    return Err(CryptoError::MalformedCbor);
                }
                for _ in 0..count {
                    self.item(depth + 1)?;
                }
            }
            // Maps: definite length, then that many key/value pairs. Keys
            // must be text strings and must not repeat.
            5 => {
                self.container(depth)?;
                let count = self.argument(additional)?;
                // A pair needs at least two bytes (smallest key plus value).
                if count > (self.remaining() / 2) as u64 {
                    return Err(CryptoError::MalformedCbor);
                }
                let mut keys: HashSet<Vec<u8>> = HashSet::new();
                for _ in 0..count {
                    if !keys.insert(self.text_key()?) {
                        return Err(CryptoError::MalformedCbor);
                    }
                    self.item(depth + 1)?;
                }
            }
            // Tags are outside the strict subset.
            6 => return Err(CryptoError::MalformedCbor),
            // Simple values and floats: argument-sized payload only. The
            // break stop code (31) and reserved values are rejected.
            7 => match additional {
                0..=23 => {}
                24 => {
                    self.read_be(1)?;
                }
                25 => {
                    self.read_be(2)?;
                }
                26 => {
                    self.read_be(4)?;
                }
                27 => {
                    self.read_be(8)?;
                }
                _ => return Err(CryptoError::MalformedCbor),
            },
            _ => return Err(CryptoError::MalformedCbor),
        }
        Ok(())
    }

    /// Parses one map key, which must be a definite-length text string, and
    /// returns its content bytes for duplicate detection. Comparing content
    /// rather than wire bytes also catches the same key written with a
    /// different length encoding.
    fn text_key(&mut self) -> CryptoResult<Vec<u8>> {
        let initial = self.read_u8()?;
        if initial >> 5 != 3 {
            return Err(CryptoError::MalformedCbor);
        }
        let len = self.length(initial & 0x1f)?;
        let key = self.bytes[self.pos..self.pos + len].to_vec();
        std::str::from_utf8(&key).map_err(|_| CryptoError::MalformedCbor)?;
        self.pos += len;
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::value::Value;

    const ACCOUNT: [u8; 16] = [0x11; 16];
    const VAULT: [u8; 16] = [0x22; 16];
    const ITEM: [u8; 16] = [0x33; 16];

    fn field_aad() -> Aad {
        Aad::builder(RecordType::ItemField)
            .vault(VAULT)
            .item(ITEM)
            .field("password")
            .build()
            .expect("valid")
    }

    #[test]
    fn encoding_is_deterministic() {
        assert_eq!(field_aad().as_bytes(), field_aad().as_bytes());
    }

    #[test]
    fn every_field_changes_the_bytes() {
        let base = field_aad();
        let other_field = Aad::builder(RecordType::ItemField)
            .vault(VAULT)
            .item(ITEM)
            .field("username")
            .build()
            .expect("valid");
        let other_item = Aad::builder(RecordType::ItemField)
            .vault(VAULT)
            .item([0x44; 16])
            .field("password")
            .build()
            .expect("valid");
        let other_vault = Aad::builder(RecordType::ItemField)
            .vault([0x55; 16])
            .item(ITEM)
            .field("password")
            .build()
            .expect("valid");
        assert_ne!(base.as_bytes(), other_field.as_bytes());
        assert_ne!(base.as_bytes(), other_item.as_bytes());
        assert_ne!(base.as_bytes(), other_vault.as_bytes());
    }

    #[test]
    fn keys_are_in_canonical_order() {
        let value = parse_strict(field_aad().as_bytes()).expect("canonical");
        let Value::Map(entries) = value else {
            panic!("AAD must be a map");
        };
        let keys: Vec<String> = entries
            .iter()
            .map(|(k, _)| match k {
                Value::Text(t) => t.clone(),
                other => panic!("unexpected key {other:?}"),
            })
            .collect();
        assert_eq!(
            keys,
            vec![
                "scope",
                "suite",
                "item_id",
                "field_name",
                "record_type",
                "schema_version"
            ]
        );
    }

    #[test]
    fn rejects_missing_scope_item_and_field() {
        assert_eq!(
            Aad::builder(RecordType::ItemField)
                .vault(VAULT)
                .field("password")
                .build()
                .expect_err("item missing"),
            CryptoError::MissingAadField
        );
        assert_eq!(
            Aad::builder(RecordType::ItemField)
                .vault(VAULT)
                .item(ITEM)
                .build()
                .expect_err("field missing"),
            CryptoError::MissingAadField
        );
        assert!(!Aad::builder(RecordType::Ak)
            .account(ACCOUNT)
            .build()
            .expect("account + no item is right for ak")
            .as_bytes()
            .is_empty());
        assert_eq!(
            Aad::builder(RecordType::Ak)
                .vault(VAULT)
                .build()
                .expect_err("wrong scope kind"),
            CryptoError::MissingAadField
        );
    }

    #[test]
    fn rejects_item_or_field_where_not_allowed() {
        assert_eq!(
            Aad::builder(RecordType::Ak)
                .account(ACCOUNT)
                .item(ITEM)
                .build()
                .expect_err("item not allowed"),
            CryptoError::UnexpectedAadField
        );
        assert_eq!(
            Aad::builder(RecordType::Ik)
                .vault(VAULT)
                .item(ITEM)
                .field("password")
                .build()
                .expect_err("field not allowed"),
            CryptoError::UnexpectedAadField
        );
    }

    #[test]
    fn rejects_look_alike_field_names() {
        for name in [
            "Passwort",
            "pass wort",
            "pass\u{043e}rd",
            "",
            &"a".repeat(65),
        ] {
            let result = Aad::builder(RecordType::ItemField)
                .vault(VAULT)
                .item(ITEM)
                .field(name)
                .build();
            assert_eq!(
                result.expect_err("must reject"),
                CryptoError::InvalidEncoding,
                "name: {name:?}"
            );
        }
    }

    #[test]
    fn rejects_unknown_schema_version() {
        assert_eq!(
            Aad::builder(RecordType::Ak)
                .account(ACCOUNT)
                .schema_version(2)
                .build()
                .expect_err("v2 unknown"),
            CryptoError::UnsupportedSchemaVersion
        );
    }

    #[test]
    fn strict_parser_rejects_non_canonical_maps() {
        // A map with the keys in the wrong order must be rejected.
        let shuffled = Value::Map(vec![
            (Value::Text("suite".into()), Value::Text("v1".into())),
            (Value::Text("scope".into()), Value::Bytes(vec![0u8; 16])),
        ]);
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&shuffled, &mut bytes).expect("encode");
        assert_eq!(
            parse_strict(&bytes).expect_err("must reject"),
            CryptoError::NonCanonicalCbor
        );
    }

    #[test]
    fn parse_strict_enforces_the_input_bound() {
        let encoded = canonical_bytes(&canonical_map(vec![("k", Value::Null)])).expect("encode");
        // Within the bound: parses fine.
        assert!(parse_strict_bounded(&encoded, encoded.len()).is_ok());
        // Over the bound: refused before any parsing runs.
        assert_eq!(
            parse_strict_bounded(&encoded, encoded.len() - 1).expect_err("over bound"),
            CryptoError::MalformedCbor
        );
    }

    #[test]
    fn strict_parser_rejects_scalar_top_level() {
        // A top-level integer is outside the strict subset even when canonical.
        let encoded = canonical_bytes(&Value::Integer(1.into())).expect("encode");
        assert_eq!(
            parse_strict(&encoded).expect_err("integer top level"),
            CryptoError::MalformedCbor
        );
        assert_eq!(
            parse_strict(&[]).expect_err("empty input"),
            CryptoError::MalformedCbor
        );
    }

    #[test]
    fn strict_parser_accepts_top_level_array() {
        // The SPEC §7 ops push is a bare array; scalar top levels stay refused.
        let encoded = canonical_bytes(&Value::Array(vec![Value::Null, Value::Integer(1.into())]))
            .expect("encode");
        let value = parse_strict(&encoded).expect("array top level");
        assert!(matches!(value, Value::Array(_)));
    }

    #[test]
    fn strict_parser_rejects_indefinite_lengths() {
        // Indefinite-length top-level map (0xBF ... break 0xFF).
        assert_eq!(
            parse_strict(&[0xBF, 0xFF]).expect_err("indefinite map"),
            CryptoError::MalformedCbor
        );
        // Indefinite-length text key inside a definite map.
        assert_eq!(
            parse_strict(&[0xA1, 0x7F, 0x61, 0x61, 0xFF, 0xF6]).expect_err("indefinite key"),
            CryptoError::MalformedCbor
        );
        // Indefinite-length array value: {"a": [_ null]}.
        assert_eq!(
            parse_strict(&[0xA1, 0x61, 0x61, 0x9F, 0xF6, 0xFF]).expect_err("indefinite array"),
            CryptoError::MalformedCbor
        );
        // A bare break stop code as a value.
        assert_eq!(
            parse_strict(&[0xA1, 0x61, 0x61, 0xFF]).expect_err("break"),
            CryptoError::MalformedCbor
        );
    }

    #[test]
    fn strict_parser_rejects_duplicate_keys() {
        // {"a": null, "a": null}.
        assert_eq!(
            parse_strict(&[0xA2, 0x61, 0x61, 0xF6, 0x61, 0x61, 0xF6]).expect_err("duplicate"),
            CryptoError::MalformedCbor
        );
        // The same key written with a different length encoding (0x78 0x01).
        assert_eq!(
            parse_strict(&[0xA2, 0x61, 0x61, 0xF6, 0x78, 0x01, 0x61, 0xF6])
                .expect_err("re-encoded duplicate"),
            CryptoError::MalformedCbor
        );
        // Duplicates in a nested map: {"a": {"b": null, "b": null}}.
        assert_eq!(
            parse_strict(&[0xA1, 0x61, 0x61, 0xA2, 0x61, 0x62, 0xF6, 0x61, 0x62, 0xF6])
                .expect_err("nested duplicate"),
            CryptoError::MalformedCbor
        );
    }

    #[test]
    fn strict_parser_rejects_non_text_keys() {
        // {1: null} — integer key.
        assert_eq!(
            parse_strict(&[0xA1, 0x01, 0xF6]).expect_err("integer key"),
            CryptoError::MalformedCbor
        );
        // {h'00': null} — byte-string key.
        assert_eq!(
            parse_strict(&[0xA1, 0x41, 0x00, 0xF6]).expect_err("bytes key"),
            CryptoError::MalformedCbor
        );
    }

    #[test]
    fn strict_parser_rejects_tags() {
        // {"a": tag(0) null} — 0xC0 0xF6 as the value.
        assert_eq!(
            parse_strict(&[0xA1, 0x61, 0x61, 0xC0, 0xF6]).expect_err("tagged value"),
            CryptoError::MalformedCbor
        );
    }

    #[test]
    fn strict_parser_bounds_nesting_depth() {
        // A top-level map whose value nests arrays. 31 arrays (32 containers
        // with the map) is the deepest accepted shape...
        let mut accepted = vec![0xA1, 0x61, 0x61];
        accepted.extend([0x81; 31]);
        accepted.push(0xF6);
        assert!(parse_strict(&accepted).is_ok(), "depth 32 must parse");
        // ...and one more level is refused before the decoder runs.
        let mut rejected = vec![0xA1, 0x61, 0x61];
        rejected.extend([0x81; 32]);
        rejected.push(0xF6);
        assert_eq!(
            parse_strict(&rejected).expect_err("depth 33"),
            CryptoError::MalformedCbor
        );
    }

    #[test]
    fn strict_parser_rejects_trailing_bytes() {
        let mut encoded =
            canonical_bytes(&canonical_map(vec![("k", Value::Null)])).expect("encode");
        encoded.push(0x00);
        assert_eq!(
            parse_strict(&encoded).expect_err("trailing byte"),
            CryptoError::MalformedCbor
        );
    }

    #[test]
    fn strict_parser_rejects_truncated_and_reserved() {
        // Map header promises two pairs, only one is present.
        assert_eq!(
            parse_strict(&[0xA2, 0x61, 0x61, 0xF6]).expect_err("truncated map"),
            CryptoError::MalformedCbor
        );
        // Byte string of length 5 with only two payload bytes.
        assert_eq!(
            parse_strict(&[0xA1, 0x61, 0x61, 0x45, 0x41, 0x42]).expect_err("truncated string"),
            CryptoError::MalformedCbor
        );
        // Reserved additional information (28) on an integer value.
        assert_eq!(
            parse_strict(&[0xA1, 0x61, 0x61, 0x1C]).expect_err("reserved ai"),
            CryptoError::MalformedCbor
        );
        // Invalid UTF-8 inside a text string value.
        assert_eq!(
            parse_strict(&[0xA1, 0x61, 0x61, 0x61, 0xFF]).expect_err("invalid utf-8"),
            CryptoError::MalformedCbor
        );
    }

    #[test]
    fn strict_parser_rejects_non_canonical_encodings() {
        // Key "a" written with a non-shortest length frame (0x78 0x01): the
        // structure is valid, so the canonical re-encode check rejects it.
        assert_eq!(
            parse_strict(&[0xA1, 0x78, 0x01, 0x61, 0xF6]).expect_err("non-shortest key"),
            CryptoError::NonCanonicalCbor
        );
        // Integer 1 written as 0x18 0x01 instead of 0x01.
        assert_eq!(
            parse_strict(&[0xA1, 0x61, 0x61, 0x18, 0x01]).expect_err("non-shortest int"),
            CryptoError::NonCanonicalCbor
        );
    }
}

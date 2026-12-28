//! The operation: SPEC §6.1–§6.3.
//!
//! An op is a signed statement that changes one vault. Its identity is
//! `BLAKE3(canonical bytes without sig)`; its signature covers that hash, not
//! the bytes, so verification always recomputes the message from local fields
//! (D-0207). A parser that trusted the transmitted bytes would let an attacker
//! choose what was signed.
//!
//! `move` parses to a `kind` but is rejected with [`CoreError::UnsupportedOpKind`]
//! in v1 (D-0305): an op nobody can interpret must stop a client, not be
//! skipped. `membership` and `key_rotation` are defined in Phase 11 (SPEC
//! §9.1/§9.5) and carry vault-scoped payloads (no `item_id`).

use crate::cbor::{
    as_array, as_id16, as_text, as_u64, bytes as cbor_bytes, parse_map, text as cbor_text,
};
use crate::crypto::aad::{canonical_bytes, canonical_map, Aad, RecordType};
use crate::crypto::aead::{self, AeadKey, Envelope};
use crate::crypto::error::CryptoError;
use crate::crypto::signing::{verify, SigningKeyPair, Timestamp, SIGNATURE_BYTES};
use crate::error::{CoreError, CoreResult};
use crate::oplog::devices::DeviceRegistry;
use ciborium::value::Value;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// An operation identifier (SPEC §4.1).
pub type OpId = [u8; 16];
/// A BLAKE3 operation hash.
pub type OpHash = [u8; 32];

/// At most 16 parents per op (SPEC §6.11).
pub const MAX_PARENTS: usize = 16;

/// The closed set of op kinds (SPEC §6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpKind {
    /// First write of an item.
    Create,
    /// Later write of an item.
    Update,
    /// Removal of an item.
    Delete,
    /// S2-C.3: an explicit conflict resolution. Carries the chosen item
    /// snapshot like `update`; its parents are the competing tips, and it
    /// is the ONLY op that ends an item conflict.
    Resolve,
    /// Reserved; rejected in v1 (D-0305).
    Move,
    /// Reserved for sharing (Phase 11).
    Membership,
    /// Reserved for vault-key rotation (Phase 11).
    KeyRotation,
}

impl OpKind {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
            Self::Resolve => "resolve",
            Self::Move => "move",
            Self::Membership => "membership",
            Self::KeyRotation => "key_rotation",
        }
    }

    /// Parses a wire name.
    pub fn parse(value: &str) -> CoreResult<Self> {
        match value {
            "create" => Ok(Self::Create),
            "update" => Ok(Self::Update),
            "delete" => Ok(Self::Delete),
            "resolve" => Ok(Self::Resolve),
            "move" => Ok(Self::Move),
            "membership" => Ok(Self::Membership),
            "key_rotation" => Ok(Self::KeyRotation),
            _ => Err(CoreError::UnknownKind),
        }
    }

    /// The payload record type this kind must carry (SPEC §6.1).
    pub fn record_type(self) -> RecordType {
        match self {
            Self::Create | Self::Update | Self::Resolve => RecordType::OpItem,
            Self::Delete => RecordType::OpItemDelete,
            Self::Move => RecordType::OpItemMove,
            Self::Membership => RecordType::OpMembership,
            Self::KeyRotation => RecordType::OpKeyRotation,
        }
    }

    /// Whether the op names an item.
    pub fn touches_item(self) -> bool {
        matches!(
            self,
            Self::Create | Self::Update | Self::Delete | Self::Move | Self::Resolve
        )
    }

    /// Whether this build can produce and materialise the kind (D-0305:
    /// `move` stays rejected in v1; `membership`/`key_rotation` landed in
    /// Phase 11, SPEC §9).
    pub fn is_supported(self) -> bool {
        matches!(
            self,
            Self::Create
                | Self::Update
                | Self::Delete
                | Self::Resolve
                | Self::Membership
                | Self::KeyRotation
        )
    }
}

/// An op without its signature.
#[derive(Clone)]
pub struct Op {
    vault_id: [u8; 16],
    op_id: OpId,
    parents: Vec<OpHash>,
    lamport: u64,
    device_id: [u8; 16],
    created_at: Timestamp,
    kind: OpKind,
    item_id: Option<[u8; 16]>,
    payload: Envelope,
    /// K1 (op format v2): the id of the vault key this op was sealed
    /// under. None for parsed version-1 ops, which keep their old bytes.
    key_id: Option<[u8; 16]>,
}

impl std::fmt::Debug for Op {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Op")
            .field("vault_id", &self.vault_id)
            .field("op_id", &self.op_id)
            .field("parents", &self.parents.len())
            .field("lamport", &self.lamport)
            .field("device_id", &self.device_id)
            .field("kind", &self.kind)
            .field("item", &self.item_id.is_some())
            .field("key_v2", &self.key_id.is_some())
            .field("payload_len", &self.payload.ciphertext().len())
            .finish()
    }
}

impl Op {
    /// Builds an op, rejecting an unsupported kind and normalising `parents`.
    ///
    /// The argument list mirrors the wire format field by field. Grouping it
    /// behind a builder would only move the same number of values one level
    /// down, so the lint is allowed here rather than hidden elsewhere.
    /// Builds a NEW op. K1: every new op is written as version 2 and
    /// carries the key_id of the vault key it was sealed under.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        vault_id: [u8; 16],
        op_id: OpId,
        parents: Vec<OpHash>,
        lamport: u64,
        device_id: [u8; 16],
        created_at: Timestamp,
        kind: OpKind,
        item_id: Option<[u8; 16]>,
        payload: Envelope,
        key_id: [u8; 16],
    ) -> CoreResult<Self> {
        Self::build(
            vault_id,
            op_id,
            parents,
            lamport,
            device_id,
            created_at,
            kind,
            item_id,
            payload,
            Some(key_id),
        )
    }

    /// Rebuilds a parsed version-1 op (K1): no key_id, original bytes and
    /// hash kept forever. Only `from_cbor` uses this.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_v1(
        vault_id: [u8; 16],
        op_id: OpId,
        parents: Vec<OpHash>,
        lamport: u64,
        device_id: [u8; 16],
        created_at: Timestamp,
        kind: OpKind,
        item_id: Option<[u8; 16]>,
        payload: Envelope,
    ) -> CoreResult<Self> {
        Self::build(
            vault_id, op_id, parents, lamport, device_id, created_at, kind, item_id, payload, None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        vault_id: [u8; 16],
        op_id: OpId,
        mut parents: Vec<OpHash>,
        lamport: u64,
        device_id: [u8; 16],
        created_at: Timestamp,
        kind: OpKind,
        item_id: Option<[u8; 16]>,
        payload: Envelope,
        key_id: Option<[u8; 16]>,
    ) -> CoreResult<Self> {
        if !kind.is_supported() {
            return Err(CoreError::UnsupportedOpKind);
        }
        if parents.len() > MAX_PARENTS {
            return Err(CoreError::TooManyEntries);
        }
        parents.sort_unstable();
        if parents.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(CoreError::InvalidOp);
        }
        if lamport == 0 {
            return Err(CoreError::InvalidOp);
        }
        // Genesis is exactly "no parents, lamport 1"; everything else needs
        // parents, and the Lamport value is checked against them on insert.
        if parents.is_empty() && lamport != 1 {
            return Err(CoreError::InvalidOp);
        }
        match (kind.touches_item(), item_id) {
            (true, Some(_)) => {}
            (true, None) => return Err(CoreError::InvalidOp),
            (false, Some(_)) => return Err(CoreError::InvalidOp),
            (false, None) => {}
        }
        Ok(Self {
            vault_id,
            op_id,
            parents,
            lamport,
            device_id,
            created_at,
            kind,
            item_id,
            payload,
            key_id,
        })
    }

    /// The vault this op belongs to.
    pub fn vault_id(&self) -> &[u8; 16] {
        &self.vault_id
    }

    /// K1: the key_id this op names — Some for version-2 ops, None for v1.
    pub fn key_id(&self) -> Option<&[u8; 16]> {
        self.key_id.as_ref()
    }

    /// The op id.
    pub fn op_id(&self) -> &OpId {
        &self.op_id
    }

    /// Parent hashes, sorted ascending.
    pub fn parents(&self) -> &[OpHash] {
        &self.parents
    }

    /// The Lamport clock.
    pub fn lamport(&self) -> u64 {
        self.lamport
    }

    /// The device that signed it.
    pub fn device_id(&self) -> &[u8; 16] {
        &self.device_id
    }

    /// The advisory creation time (never used for ordering).
    pub fn created_at(&self) -> &Timestamp {
        &self.created_at
    }

    /// The kind.
    pub fn kind(&self) -> OpKind {
        self.kind
    }

    /// The item the op changes, when the kind touches one.
    pub fn item_id(&self) -> Option<&[u8; 16]> {
        self.item_id.as_ref()
    }

    /// The sealed payload.
    pub fn payload(&self) -> &Envelope {
        &self.payload
    }

    /// The canonical CBOR of the op **without** the signature (§6.2).
    pub fn canonical_bytes(&self) -> CoreResult<Vec<u8>> {
        let parents = Value::Array(self.parents.iter().map(|hash| cbor_bytes(hash)).collect());
        let item = match self.item_id {
            Some(id) => cbor_bytes(&id),
            None => Value::Null,
        };
        let payload = Value::Bytes(self.payload.to_cbor()?);
        let mut fields = vec![
            ("suite", cbor_text(crate::crypto::labels::SUITE_V1)),
            ("vault_id", cbor_bytes(&self.vault_id)),
            ("op_id", cbor_bytes(&self.op_id)),
            ("parents", parents),
            ("lamport", Value::Integer(self.lamport.into())),
            ("device_id", cbor_bytes(&self.device_id)),
            ("created_at", cbor_text(self.created_at.as_str())),
            ("kind", cbor_text(self.kind.as_str())),
            ("item_id", item),
        ];
        // K1: version-2 ops carry the key_id they were sealed under and are
        // written as schema_version 2; version-1 ops keep their original
        // bytes and hash forever (schema_version 1, no key_id field).
        let schema_version = match self.key_id {
            Some(key_id) => {
                fields.push(("key_id", cbor_bytes(&key_id)));
                2i64
            }
            None => 1i64,
        };
        fields.push(("schema_version", Value::Integer(schema_version.into())));
        fields.push(("payload", payload));
        let map = canonical_map(fields);
        Ok(canonical_bytes(&map)?)
    }

    /// `BLAKE3(canonical bytes without sig)` (SPEC §6.2).
    pub fn hash(&self) -> CoreResult<OpHash> {
        Ok(*blake3::hash(&self.canonical_bytes()?).as_bytes())
    }

    /// Signs the hash with a device key (SPEC §6.3).
    pub fn sign(self, device: &SigningKeyPair) -> CoreResult<StoredOp> {
        let hash = self.hash()?;
        let signature = device.sign(&hash);
        Ok(StoredOp {
            op: self,
            signature,
        })
    }

    /// Seals an item payload for this op's kind and ids (SPEC §5.2, §5.3).
    pub fn seal_payload(
        vk: &crate::crypto::keys::VaultKey,
        vault_id: &[u8; 16],
        item_id: &[u8; 16],
        kind: OpKind,
        plaintext: &[u8],
    ) -> CoreResult<Envelope> {
        if !kind.touches_item() || !kind.is_supported() {
            return Err(CoreError::UnsupportedOpKind);
        }
        let key = op_key(vk, vault_id)?;
        let aad = Aad::builder(kind.record_type())
            .vault(*vault_id)
            .item(*item_id)
            .build()?;
        Ok(aead::seal(&key, &aad, plaintext)?)
    }

    /// Seals a vault-scoped payload (no item) for `membership`/`key_rotation`
    /// (SPEC §9.1/§9.5). The AAD carries no item id for these kinds.
    pub fn seal_vault_payload(
        vk: &crate::crypto::keys::VaultKey,
        vault_id: &[u8; 16],
        kind: OpKind,
        plaintext: &[u8],
    ) -> CoreResult<Envelope> {
        if kind.touches_item() || !kind.is_supported() {
            return Err(CoreError::UnsupportedOpKind);
        }
        let key = op_key(vk, vault_id)?;
        let aad = Aad::builder(kind.record_type()).vault(*vault_id).build()?;
        Ok(aead::seal(&key, &aad, plaintext)?)
    }

    /// Opens this op's payload under the vault key. A tag failure is final.
    pub fn open_payload(
        &self,
        vk: &crate::crypto::keys::VaultKey,
        expected_vault: &[u8; 16],
    ) -> CoreResult<Zeroizing<Vec<u8>>> {
        if &self.vault_id != expected_vault {
            return Err(CoreError::OpVerificationFailed);
        }
        // K1: a version-2 op opens only with the key whose key_id it names.
        // key_id binds the vault key to the op's own (signed) vault id; the
        // caller's expected_vault stays enforced by the AAD below, so a wrong
        // vault id is still a binding failure, not a missing-key error.
        // A different key is refused with its own clear error — never a
        // silent tag failure that looks like damaged data, and never a
        // try-each-key loop. Version-1 ops name no key and are opened with
        // the vault's first key (the caller's responsibility, K2).
        if let Some(key_id) = self.key_id {
            if crate::crypto::keys::vault_key_id(vk, &self.vault_id) != key_id {
                return Err(CoreError::VaultKeyUnavailable);
            }
        }
        let key = op_key(vk, expected_vault)?;
        let builder = Aad::builder(self.kind.record_type()).vault(*expected_vault);
        let aad = match self.item_id {
            Some(item_id) => builder.item(item_id).build()?,
            None => builder.build()?,
        };
        Ok(aead::open(&key, &aad, &self.payload)?)
    }
}

fn op_key(vk: &crate::crypto::keys::VaultKey, vault_id: &[u8; 16]) -> CoreResult<AeadKey> {
    Ok(crate::crypto::keys::op_payload_key(vk, vault_id)?)
}

/// An op plus its signature — what is stored and transmitted (SPEC §6.1).
#[derive(Clone)]
pub struct StoredOp {
    op: Op,
    signature: [u8; SIGNATURE_BYTES],
}

impl std::fmt::Debug for StoredOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredOp")
            .field("op", &self.op)
            .field("signed", &true)
            .finish()
    }
}

impl StoredOp {
    /// The unsigned part.
    pub fn op(&self) -> &Op {
        &self.op
    }

    /// The signature bytes.
    pub fn signature(&self) -> &[u8; SIGNATURE_BYTES] {
        &self.signature
    }

    /// The op hash.
    pub fn hash(&self) -> CoreResult<OpHash> {
        self.op.hash()
    }

    /// The stored form: the op's canonical map plus `sig` (§6.1).
    pub fn to_cbor(&self) -> CoreResult<Vec<u8>> {
        let mut entries: Vec<(String, Value)> = parse_map(&self.op.canonical_bytes()?)?;
        entries.push(("sig".to_string(), cbor_bytes(&self.signature)));
        // canonical_map takes &str keys; rebuild through the canonicaliser.
        let map = Value::Map(
            entries
                .into_iter()
                .map(|(key, value)| (cbor_text(&key), value))
                .collect(),
        );
        Ok(canonical_bytes(&map)?)
    }

    /// Parses a stored op, rejecting any key set other than the SPEC's.
    pub fn from_cbor(bytes: &[u8]) -> CoreResult<Self> {
        let entries = parse_map(bytes)?;
        let find = |name: &str| -> CoreResult<&Value> {
            entries
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value)
                .ok_or(CoreError::MalformedPayload)
        };
        // K1: version-1 ops have no key_id; version-2 ops must carry one.
        // Any other version, a v1 op with a key_id, or a v2 op without one
        // is refused — the strict key lists make the shape exact.
        let version = as_u64(find("schema_version")?)?;
        let expected: &[&str] = match version {
            1 => &[
                "suite",
                "vault_id",
                "op_id",
                "parents",
                "lamport",
                "device_id",
                "created_at",
                "kind",
                "item_id",
                "schema_version",
                "payload",
                "sig",
            ],
            2 => &[
                "suite",
                "vault_id",
                "op_id",
                "parents",
                "lamport",
                "device_id",
                "created_at",
                "kind",
                "item_id",
                "key_id",
                "schema_version",
                "payload",
                "sig",
            ],
            _ => return Err(CoreError::UnsupportedSchemaVersion),
        };
        if entries.len() != expected.len() {
            return Err(CoreError::MalformedPayload);
        }
        for (key, _) in &entries {
            if !expected.contains(&key.as_str()) {
                return Err(CoreError::MalformedPayload);
            }
        }
        if as_text(find("suite")?)? != crate::crypto::labels::SUITE_V1 {
            return Err(CoreError::Crypto(CryptoError::UnknownSuite));
        }

        let vault_id = as_id16(find("vault_id")?)?.ok_or(CoreError::MalformedPayload)?;
        let op_id = as_id16(find("op_id")?)?.ok_or(CoreError::MalformedPayload)?;
        let device_id = as_id16(find("device_id")?)?.ok_or(CoreError::MalformedPayload)?;

        let mut parents = Vec::new();
        for parent in as_array(find("parents")?)? {
            let bytes = crate::cbor::as_bytes(parent)?;
            if bytes.len() != 32 {
                return Err(CoreError::InvalidLength {
                    expected: 32,
                    actual: bytes.len(),
                });
            }
            let mut hash = [0u8; 32];
            hash.copy_from_slice(bytes);
            parents.push(hash);
        }

        let lamport = as_u64(find("lamport")?)?;
        let created_at = Timestamp::parse(as_text(find("created_at")?)?)?;
        let kind = OpKind::parse(as_text(find("kind")?)?)?;
        let item_id = as_id16(find("item_id")?)?;
        let key_id = if version == 2 {
            Some(as_id16(find("key_id")?)?.ok_or(CoreError::MalformedPayload)?)
        } else {
            None
        };
        let payload = Envelope::from_cbor(crate::cbor::as_bytes(find("payload")?)?)
            .map_err(CoreError::Crypto)?;
        let signature_bytes = crate::cbor::as_bytes(find("sig")?)?;
        if signature_bytes.len() != SIGNATURE_BYTES {
            return Err(CoreError::InvalidLength {
                expected: SIGNATURE_BYTES,
                actual: signature_bytes.len(),
            });
        }
        let mut signature = [0u8; SIGNATURE_BYTES];
        signature.copy_from_slice(signature_bytes);

        let op = match key_id {
            Some(kid) => Op::new(
                vault_id, op_id, parents, lamport, device_id, created_at, kind, item_id, payload,
                kid,
            )?,
            None => Op::new_v1(
                vault_id, op_id, parents, lamport, device_id, created_at, kind, item_id, payload,
            )?,
        };

        // The signature must cover the hash of the fields we just parsed, not
        // the bytes that arrived. Re-encoding proves the two agree.
        let reencoded = {
            let mut entries: Vec<(String, Value)> = parse_map(&op.canonical_bytes()?)?;
            entries.push(("sig".to_string(), cbor_bytes(&signature)));
            let map = Value::Map(
                entries
                    .into_iter()
                    .map(|(key, value)| (cbor_text(&key), value))
                    .collect(),
            );
            canonical_bytes(&map)?
        };
        if reencoded != bytes {
            return Err(CoreError::MalformedPayload);
        }

        Ok(Self { op, signature })
    }

    /// Verifies the signature against the device key the registry holds, and
    /// the revocation cut-off at `created_at` (SPEC §6.3, §4.8).
    pub fn verify(&self, devices: &DeviceRegistry) -> CoreResult<()> {
        let hash = self.op.hash()?;
        let device_key = devices.key_at(&self.op.device_id, &self.op.created_at)?;
        verify(&device_key, &hash, &self.signature).map_err(|_| CoreError::OpVerificationFailed)
    }

    /// Verifies an op this device has ALREADY accepted (S2-C.6): the
    /// signature is checked against the certified device key, but the
    /// revocation-time comparison is skipped, so an op accepted before the
    /// device was removed stays valid history on reopen and on re-fetch.
    /// Only call this for ops present in the local acceptance set.
    pub fn verify_accepted(&self, devices: &DeviceRegistry) -> CoreResult<()> {
        let hash = self.op.hash()?;
        let device_key = devices.key_for_accepted_op(&self.op.device_id)?;
        verify(&device_key, &hash, &self.signature).map_err(|_| CoreError::OpVerificationFailed)
    }
}

/// Constant-time hash equality (AGENTS.md rule 5). Hashes are public, but the
/// habit is what keeps a future secret comparison honest.
pub fn hash_eq(left: &OpHash, right: &OpHash) -> bool {
    bool::from(left.ct_eq(right))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::VaultKey;
    use crate::crypto::signing::SigningKeyPair;

    const VAULT: [u8; 16] = [0x22; 16];
    const ITEM: [u8; 16] = [0x33; 16];

    fn now() -> Timestamp {
        Timestamp::parse("2026-11-05T09:30:00Z").expect("timestamp")
    }

    fn vk() -> VaultKey {
        VaultKey::from_bytes([3u8; 32])
    }

    fn payload() -> Envelope {
        Op::seal_payload(&vk(), &VAULT, &ITEM, OpKind::Create, b"item bytes").expect("seal")
    }

    fn op() -> Op {
        Op::new(
            VAULT,
            [1u8; 16],
            vec![],
            1,
            [9u8; 16],
            now(),
            OpKind::Create,
            Some(ITEM),
            payload(),
            crate::crypto::keys::vault_key_id(&vk(), &VAULT),
        )
        .expect("op")
    }

    #[test]
    fn hash_is_stable_and_covers_every_header_field() {
        let base = op();
        let hash = base.hash().expect("hash");
        assert_eq!(hash, base.hash().expect("again"));

        let other_kind = Op::new(
            VAULT,
            [1u8; 16],
            vec![],
            1,
            [9u8; 16],
            now(),
            OpKind::Update,
            Some(ITEM),
            payload(),
            crate::crypto::keys::vault_key_id(&vk(), &VAULT),
        )
        .expect("op");
        assert!(!hash_eq(&hash, &other_kind.hash().expect("hash")));

        let other_device = Op::new(
            VAULT,
            [1u8; 16],
            vec![],
            1,
            [8u8; 16],
            now(),
            OpKind::Create,
            Some(ITEM),
            payload(),
            crate::crypto::keys::vault_key_id(&vk(), &VAULT),
        )
        .expect("op");
        assert!(!hash_eq(&hash, &other_device.hash().expect("hash")));
    }

    #[test]
    fn signature_covers_the_hash_not_the_bytes() {
        let device = SigningKeyPair::from_seed([0x44; 32]);
        let stored = op().sign(&device).expect("sign");
        let hash = stored.hash().expect("hash");
        // Signing something else must not verify.
        let wrong = device.sign(b"not the hash");
        assert!(verify(&device.public_bytes(), &hash, &wrong).is_err());
        assert!(verify(&device.public_bytes(), &hash, stored.signature()).is_ok());
    }

    #[test]
    fn stored_form_round_trips_byte_for_byte() {
        let device = SigningKeyPair::from_seed([0x44; 32]);
        let stored = op().sign(&device).expect("sign");
        let bytes = stored.to_cbor().expect("encode");
        let parsed = StoredOp::from_cbor(&bytes).expect("parse");
        assert_eq!(parsed.hash().expect("hash"), stored.hash().expect("hash"));
        assert_eq!(parsed.to_cbor().expect("re-encode"), bytes);
    }

    #[test]
    fn rejects_non_canonical_or_unknown_keys() {
        let device = SigningKeyPair::from_seed([0x44; 32]);
        let stored = op().sign(&device).expect("sign");
        let bytes = stored.to_cbor().expect("encode");

        let mut cursor = std::io::Cursor::new(bytes.clone());
        let mut value: Value = ciborium::de::from_reader(&mut cursor).expect("decode");
        let Value::Map(ref mut entries) = value else {
            panic!("map");
        };
        entries.push((cbor_text("extra"), Value::Bool(true)));
        let tampered = canonical_bytes(&value).expect("encode");
        assert!(StoredOp::from_cbor(&tampered).is_err());

        let mut truncated = bytes.clone();
        truncated.truncate(bytes.len() - 1);
        assert!(StoredOp::from_cbor(&truncated).is_err());
    }

    #[test]
    fn rejects_unsupported_kinds_and_bad_item_ids() {
        assert_eq!(
            Op::new(
                VAULT,
                [1u8; 16],
                vec![],
                1,
                [9u8; 16],
                now(),
                OpKind::Move,
                Some(ITEM),
                payload(),
                crate::crypto::keys::vault_key_id(&vk(), &VAULT),
            )
            .expect_err("move"),
            CoreError::UnsupportedOpKind
        );
        assert_eq!(
            Op::new(
                VAULT,
                [1u8; 16],
                vec![],
                1,
                [9u8; 16],
                now(),
                OpKind::Create,
                None,
                payload(),
                crate::crypto::keys::vault_key_id(&vk(), &VAULT),
            )
            .expect_err("no item"),
            CoreError::InvalidOp
        );
        // membership/key_rotation are supported since Phase 11 but carry no
        // item id; with an item id they are malformed.
        assert_eq!(
            Op::new(
                VAULT,
                [1u8; 16],
                vec![],
                1,
                [9u8; 16],
                now(),
                OpKind::Membership,
                Some(ITEM),
                payload(),
                crate::crypto::keys::vault_key_id(&vk(), &VAULT),
            )
            .expect_err("membership with item"),
            CoreError::InvalidOp
        );
        assert_eq!(
            Op::new(
                VAULT,
                [1u8; 16],
                vec![],
                1,
                [9u8; 16],
                now(),
                OpKind::Move,
                None,
                payload(),
                crate::crypto::keys::vault_key_id(&vk(), &VAULT),
            )
            .expect_err("move"),
            CoreError::UnsupportedOpKind
        );
    }

    #[test]
    fn genesis_rules_and_parent_normalisation() {
        assert_eq!(
            Op::new(
                VAULT,
                [1u8; 16],
                vec![],
                2,
                [9u8; 16],
                now(),
                OpKind::Create,
                Some(ITEM),
                payload(),
                crate::crypto::keys::vault_key_id(&vk(), &VAULT),
            )
            .expect_err("genesis lamport"),
            CoreError::InvalidOp
        );
        let mut parents = vec![[2u8; 32], [1u8; 32]];
        let op = Op::new(
            VAULT,
            [1u8; 16],
            parents.clone(),
            2,
            [9u8; 16],
            now(),
            OpKind::Create,
            Some(ITEM),
            payload(),
            crate::crypto::keys::vault_key_id(&vk(), &VAULT),
        )
        .expect("op");
        parents.sort_unstable();
        assert_eq!(op.parents(), parents.as_slice());

        let duplicated = vec![[1u8; 32], [1u8; 32]];
        assert_eq!(
            Op::new(
                VAULT,
                [1u8; 16],
                duplicated,
                2,
                [9u8; 16],
                now(),
                OpKind::Create,
                Some(ITEM),
                payload(),
                crate::crypto::keys::vault_key_id(&vk(), &VAULT),
            )
            .expect_err("duplicate parents"),
            CoreError::InvalidOp
        );
    }

    #[test]
    fn payload_is_bound_to_the_item_and_kind() {
        let op = op();
        let opened = op.open_payload(&vk(), &VAULT).expect("open");
        assert_eq!(&opened[..], b"item bytes");
        // Another vault id is a different AAD scope.
        assert_eq!(
            op.open_payload(&vk(), &[0x77; 16]).expect_err("vault"),
            CoreError::OpVerificationFailed
        );
        // A different payload key fails the tag.
        let other = VaultKey::from_bytes([4u8; 32]);
        assert!(op.open_payload(&other, &VAULT).is_err());
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn k1_key_id_known_answer() {
        // K1 known-answer vector: BLAKE3 derive-key with label
        // "studge/v1/vault-key-id" over vault key || vault id, first 16 bytes.
        assert_eq!(
            hex(&crate::crypto::keys::vault_key_id(
                &VaultKey::from_bytes([0x11; 32]),
                &[0x22; 16]
            )),
            "df634c1beda0b58df6922ed363577a88"
        );
        assert_eq!(
            hex(&crate::crypto::keys::vault_key_id(&vk(), &VAULT)),
            "93de94529a1a6d7bb3cccbb61f674360"
        );
    }

    fn k1_fixed_envelope() -> Envelope {
        let env_cbor = canonical_bytes(&canonical_map(vec![
            ("suite", Value::Text("v1".to_string())),
            ("nonce", Value::Bytes(vec![0xAA; 24])),
            ("ct", Value::Bytes(vec![0xBB; 32])),
        ]))
        .expect("env cbor");
        Envelope::from_cbor(&env_cbor).expect("envelope")
    }

    fn k1_v2_stored() -> StoredOp {
        let kid = crate::crypto::keys::vault_key_id(&vk(), &VAULT);
        Op::new(
            VAULT,
            [0x01; 16],
            vec![],
            1,
            [0x09; 16],
            now(),
            OpKind::Create,
            Some(ITEM),
            k1_fixed_envelope(),
            kid,
        )
        .expect("op2")
        .sign(&SigningKeyPair::from_seed([0x48; 32]))
        .expect("sign2")
    }

    fn k1_v1_stored() -> StoredOp {
        Op::new_v1(
            VAULT,
            [0x01; 16],
            vec![],
            1,
            [0x09; 16],
            now(),
            OpKind::Create,
            Some(ITEM),
            k1_fixed_envelope(),
        )
        .expect("op1")
        .sign(&SigningKeyPair::from_seed([0x48; 32]))
        .expect("sign1")
    }

    #[test]
    fn k1_v2_op_known_answer() {
        let stored = k1_v2_stored();
        assert_eq!(
            hex(&stored.hash().expect("hash")),
            "702db97dc9e73903c18cda7f31cb0bf220ceb4924ee0f85d37c9026c8f384b63"
        );
        let cbor = stored.to_cbor().expect("cbor");
        assert_eq!(hex(&cbor), "ad637369675840462e1ca92c2f72026aa8d95ea2af7f57dffe2a3119568152417d8d1de5483f7f6af8548086cfd38ceb8cb14ea32403102d588049a24dfaf5ea21ae7625adef0f646b696e6466637265617465656f705f69645001010101010101010101010101010101657375697465627631666b65795f69645093de94529a1a6d7bb3cccbb61f674360676974656d5f69645033333333333333333333333333333333676c616d706f72740167706172656e747380677061796c6f6164584fa36263745820bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb656e6f6e63655818aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa657375697465627631687661756c745f69645022222222222222222222222222222222696465766963655f696450090909090909090909090909090909096a637265617465645f617474323032362d31312d30355430393a33303a30305a6e736368656d615f76657273696f6e02");
        // Round-trip keeps the hash, the exact bytes and the key_id.
        let parsed = StoredOp::from_cbor(&cbor).expect("parse");
        assert_eq!(
            hex(&parsed.hash().expect("hash2")),
            "702db97dc9e73903c18cda7f31cb0bf220ceb4924ee0f85d37c9026c8f384b63"
        );
        assert_eq!(parsed.to_cbor().expect("re-encode"), cbor);
        assert_eq!(
            parsed.op().key_id(),
            Some(&crate::crypto::keys::vault_key_id(&vk(), &VAULT))
        );
    }

    #[test]
    fn k1_v1_op_known_answer() {
        // A version-1 op keeps its old bytes and hash forever.
        let stored = k1_v1_stored();
        assert_eq!(
            hex(&stored.hash().expect("hash")),
            "31c48f94dcb72c1b9d869ddd31979f81bd5a0bf9b12968a0e096dd61db6658a9"
        );
        let cbor = stored.to_cbor().expect("cbor");
        assert_eq!(hex(&cbor), "ac637369675840d2e50ea528a777e6cef7174d653062ddf6f5e89b36a6f80590877032707d5c5dc4d0212bd876ba3dcda18a0236be93ef1e63aba6c51acdd62a4ecc1146208005646b696e6466637265617465656f705f69645001010101010101010101010101010101657375697465627631676974656d5f69645033333333333333333333333333333333676c616d706f72740167706172656e747380677061796c6f6164584fa36263745820bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb656e6f6e63655818aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa657375697465627631687661756c745f69645022222222222222222222222222222222696465766963655f696450090909090909090909090909090909096a637265617465645f617474323032362d31312d30355430393a33303a30305a6e736368656d615f76657273696f6e01");
        let parsed = StoredOp::from_cbor(&cbor).expect("parse");
        assert_eq!(parsed.op().key_id(), None);
        assert_eq!(parsed.to_cbor().expect("re-encode"), cbor);
        assert_eq!(
            hex(&parsed.hash().expect("hash2")),
            "31c48f94dcb72c1b9d869ddd31979f81bd5a0bf9b12968a0e096dd61db6658a9"
        );
    }

    #[test]
    fn k1_new_ops_are_version_2() {
        let o = op();
        let kid = crate::crypto::keys::vault_key_id(&vk(), &VAULT);
        assert_eq!(o.key_id(), Some(&kid));
        let entries = parse_map(&o.canonical_bytes().expect("cb")).expect("map");
        let get = |name: &str| {
            entries
                .iter()
                .find(|(k, _)| k.as_str() == name)
                .map(|(_, v)| v)
        };
        assert_eq!(
            as_u64(get("schema_version").expect("sv")).expect("sv u64"),
            2
        );
        assert_eq!(
            crate::cbor::as_bytes(get("key_id").expect("kid")).expect("kid bytes"),
            &kid[..]
        );
    }

    #[test]
    fn k1_wrong_key_gets_its_own_clear_error() {
        let o = op();
        // A key that does not match the named key_id is refused with its own
        // error — it must not look like damaged data.
        let wrong = VaultKey::from_bytes([4u8; 32]);
        assert!(matches!(
            o.open_payload(&wrong, &VAULT),
            Err(CoreError::VaultKeyUnavailable)
        ));
        // The matching key still opens.
        assert!(o.open_payload(&vk(), &VAULT).is_ok());
        // A wrong vault id is still an AAD binding failure, not a missing key.
        assert_eq!(
            o.open_payload(&vk(), &[0x77; 16]).expect_err("vault"),
            CoreError::OpVerificationFailed
        );
    }

    #[test]
    fn k1_v1_op_opens_with_the_first_key() {
        let o = Op::new_v1(
            VAULT,
            [0x01; 16],
            vec![],
            1,
            [0x09; 16],
            now(),
            OpKind::Create,
            Some(ITEM),
            payload(),
        )
        .expect("op1");
        assert_eq!(o.key_id(), None);
        let opened = o.open_payload(&vk(), &VAULT).expect("open");
        assert_eq!(&opened[..], b"item bytes");
    }

    fn k1_remap(stored: &StoredOp, f: impl FnOnce(&mut Vec<(Value, Value)>)) -> Vec<u8> {
        let bytes = stored.to_cbor().expect("encode");
        let mut cursor = std::io::Cursor::new(bytes);
        let mut value: Value = ciborium::de::from_reader(&mut cursor).expect("decode");
        let Value::Map(ref mut entries) = value else {
            panic!("map");
        };
        f(entries);
        canonical_bytes(&value).expect("re-encode")
    }

    #[test]
    fn k1_unknown_version_is_refused() {
        let stored = op()
            .sign(&SigningKeyPair::from_seed([0x44; 32]))
            .expect("sign");
        let tampered = k1_remap(&stored, |entries| {
            for (key, value) in entries.iter_mut() {
                if key == &cbor_text("schema_version") {
                    *value = Value::Integer(3u64.into());
                }
            }
        });
        assert!(matches!(
            StoredOp::from_cbor(&tampered),
            Err(CoreError::UnsupportedSchemaVersion)
        ));
    }

    #[test]
    fn k1_v1_op_with_a_key_id_is_refused() {
        let stored = k1_v1_stored();
        let tampered = k1_remap(&stored, |entries| {
            entries.push((cbor_text("key_id"), cbor_bytes(&[0x55; 16])));
        });
        assert!(matches!(
            StoredOp::from_cbor(&tampered),
            Err(CoreError::MalformedPayload)
        ));
    }

    #[test]
    fn k1_v2_op_without_a_key_id_is_refused() {
        let stored = k1_v2_stored();
        let tampered = k1_remap(&stored, |entries| {
            entries.retain(|(key, _)| key != &cbor_text("key_id"));
        });
        assert!(matches!(
            StoredOp::from_cbor(&tampered),
            Err(CoreError::MalformedPayload)
        ));
    }
}

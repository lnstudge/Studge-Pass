//! Round-trip proof for the strict front door (D-1306): every payload type
//! this crate produces must still pass through `parse_strict`'s
//! validate-then-materialize path, and the typed decoders must still enforce
//! their exact key sets on top of the generic structural validator.
//!
//! All key material and inputs are patterned; nothing random-looking.

use ciborium::value::Value;
use studge_core::account::create_account;
use studge_core::crypto::aad::{canonical_bytes, parse_strict, Aad, RecordType};
use studge_core::crypto::aead::{self, AeadKey, Envelope};
use studge_core::crypto::hpke::{
    HpkeRecipient, HybridSealedKey, SealedKey, XwingRecipient, ENC_BYTES, XWING_ENC_BYTES,
};
use studge_core::crypto::signing::{
    DeviceCertificate, SigningKeyPair, Timestamp, PUBLIC_KEY_BYTES as SIGNING_PUBLIC_KEY_BYTES,
    SIGNATURE_BYTES,
};
use studge_core::emergency::EmergencyGrant;
use studge_core::export::backup::BackupFile;
use studge_core::export::cxf::{export_cxf_envelope, parse_cxf_envelope};
use studge_core::kt::{KtEntry, MLKEM768_PUBLIC_BYTES};
use studge_core::oplog::op::{Op, OpKind, StoredOp};
use studge_core::recovery::approval::Approval;
use studge_core::recovery::request::RecoveryRequest;
use studge_core::share::capability::{Capability, Role};
use studge_core::share::invite::{Acceptance, Invite};
use studge_core::vault::items::{Item, ItemKind};

const ACCOUNT: [u8; 16] = [0xA0; 16];
const VAULT: [u8; 16] = [0xB0; 16];
const ITEM: [u8; 16] = [0xC0; 16];
const DEVICE: [u8; 16] = [0xD0; 16];

fn now() -> Timestamp {
    Timestamp::parse("2026-12-14T00:00:00Z").expect("timestamp")
}

fn test_password() -> String {
    ["pw"; 6].join("-")
}

fn key() -> AeadKey {
    AeadKey::from_bytes([0x33; 32])
}

fn aad() -> Aad {
    Aad::builder(RecordType::ItemField)
        .vault(VAULT)
        .item(ITEM)
        .field("password")
        .build()
        .expect("aad")
}

/// Parses through the strict front door and proves the canonical re-encode
/// reproduces the input byte for byte.
fn strict_round_trip(bytes: &[u8]) -> Value {
    let value = parse_strict(bytes).expect("strict parse");
    let reencoded = canonical_bytes(&value).expect("re-encode");
    assert_eq!(reencoded, bytes, "canonical re-encode must reproduce input");
    value
}

#[test]
fn aad_payload_round_trips() {
    let bytes = aad().as_bytes().to_vec();
    let value = strict_round_trip(&bytes);
    let Value::Map(entries) = value else {
        panic!("aad must be a map");
    };
    assert_eq!(entries.len(), 6);
}

#[test]
fn aead_envelope_round_trips() {
    let envelope = aead::seal(&key(), &aad(), b"patterned plaintext").expect("seal");
    let bytes = envelope.to_cbor().expect("encode");
    strict_round_trip(&bytes);
    Envelope::from_cbor(&bytes).expect("typed decode");
}

#[test]
fn hpke_sealed_key_round_trips() {
    let sealed = SealedKey::from_parts([0x44; ENC_BYTES], vec![0x45; 64]);
    let bytes = sealed.to_cbor().expect("encode");
    strict_round_trip(&bytes);
    SealedKey::from_cbor(&bytes).expect("typed decode");
}

#[test]
fn signing_certificate_round_trips() {
    let cert = DeviceCertificate::from_parts(
        ACCOUNT,
        DEVICE,
        [0x46; SIGNING_PUBLIC_KEY_BYTES],
        now(),
        [0x47; SIGNATURE_BYTES],
    );
    let bytes = cert.to_cbor().expect("encode");
    strict_round_trip(&bytes);
    DeviceCertificate::from_cbor(&bytes).expect("typed decode");
}

#[test]
fn oplog_stored_op_round_trips() {
    let payload = aead::seal(&key(), &aad(), b"patterned op body").expect("seal");
    let op = Op::new(
        VAULT,
        [0x01; 16],
        vec![],
        1,
        DEVICE,
        now(),
        OpKind::Create,
        Some(ITEM),
        payload,
        studge_core::crypto::keys::vault_key_id(
            &studge_core::crypto::keys::VaultKey::from_bytes([0x55; 32]),
            &VAULT,
        ),
    )
    .expect("op");
    let stored = op
        .sign(&SigningKeyPair::from_seed([0x48; 32]))
        .expect("sign");
    let bytes = stored.to_cbor().expect("encode");
    strict_round_trip(&bytes);
    StoredOp::from_cbor(&bytes).expect("typed decode");
}

#[test]
fn cxf_envelope_round_trips() {
    let item = Item::new(ITEM, VAULT, ItemKind::Login, now()).expect("item");
    let recipient = HpkeRecipient::from_bytes([0x55; 32]);
    let bytes =
        export_cxf_envelope(&[item], &ACCOUNT, &recipient.public_bytes(), &now()).expect("export");
    strict_round_trip(&bytes);
    parse_cxf_envelope(&bytes).expect("typed decode");
}

#[test]
fn backup_file_round_trips() {
    let (bundle, _secret_key, _kit) = create_account(&test_password()).expect("account");
    let backup = BackupFile::new(now(), bundle, vec![]);
    let bytes = backup.to_bytes().expect("encode");
    // The body after the 13-byte magic+version header goes through the
    // strict front door on import.
    let body = &bytes[13..];
    strict_round_trip(body);
    let parsed = BackupFile::from_bytes(&bytes).expect("typed decode");
    assert_eq!(parsed.created_at().as_str(), now().as_str());
}

#[test]
fn recovery_request_round_trips() {
    let request = RecoveryRequest {
        account_id: ACCOUNT,
        request_id: [0x11; 16],
        request_pubkey: XwingRecipient::from_seed([0x77; 32])
            .public_bytes()
            .expect("xwing pub"),
        device_name: "patterned device".to_string(),
        created_at: now(),
        recovery_epoch: 1,
    };
    let bytes = request.to_cbor().expect("encode");
    strict_round_trip(&bytes);
    RecoveryRequest::from_cbor(&bytes).expect("typed decode");
}

#[test]
fn recovery_approval_round_trips() {
    let approval = Approval {
        request_id: [0x11; 16],
        guardian_account_id: [0x22; 16],
        guardian_key_fingerprint: [0x33; 32],
        share_index: 1,
        sealed_share: HybridSealedKey::from_parts(vec![0x44; XWING_ENC_BYTES], vec![0x45; 64])
            .expect("sealed share"),
        signature: [0x46; SIGNATURE_BYTES],
    };
    let bytes = approval.to_cbor().expect("encode");
    strict_round_trip(&bytes);
    Approval::from_cbor(&bytes).expect("typed decode");
}

#[test]
fn share_invite_and_acceptance_round_trip() {
    let owner = SigningKeyPair::from_seed([0x52; 32]);
    let (invite, _signature) =
        Invite::create(&owner, ACCOUNT, VAULT, Role::Viewer, 1, &now()).expect("invite");
    let bytes = invite.to_cbor().expect("encode");
    strict_round_trip(&bytes);
    Invite::from_cbor(&bytes).expect("typed decode");

    let acceptance = Acceptance {
        invite_id: invite.invite_id,
        invitee_account_id: [0x61; 16],
        invitee_key_fingerprint: [0x62; 32],
        mac: [0x63; 32],
    };
    let bytes = acceptance.to_cbor().expect("encode");
    strict_round_trip(&bytes);
    Acceptance::from_cbor(&bytes).expect("typed decode");
}

#[test]
fn share_capability_round_trips() {
    let capability = Capability {
        vault_id: VAULT,
        member_account_id: [0x61; 16],
        member_key_fingerprint: [0x62; 32],
        role: Role::Viewer,
        key_epoch: 1,
        issued_at: now(),
    };
    let bytes = capability.to_cbor().expect("encode");
    strict_round_trip(&bytes);
    Capability::from_cbor(&bytes).expect("typed decode");
}

#[test]
fn kt_entry_round_trips() {
    let signing = SigningKeyPair::from_seed([0x71; 32]);
    let entry = KtEntry {
        account_id: ACCOUNT,
        ed25519: signing.public_bytes(),
        x25519: [0x72; 32],
        mlkem768: vec![0x73; MLKEM768_PUBLIC_BYTES],
        xwing: XwingRecipient::from_seed([0x74; 32])
            .public_bytes()
            .expect("xwing pub"),
        epoch: 1,
    };
    let bytes = entry.to_cbor().expect("encode");
    strict_round_trip(&bytes);
    KtEntry::from_cbor(&bytes).expect("typed decode");
}

#[test]
fn emergency_grant_round_trips() {
    let grant = EmergencyGrant {
        account_id: ACCOUNT,
        contact_id: [0x81; 16],
        contact_key_fingerprint: [0x82; 32],
        vault_id: VAULT,
        key_epoch: 1,
        grant_id: [0x83; 16],
        wait_seconds: 86_400,
        sealed_vk: HybridSealedKey::from_parts(vec![0x84; XWING_ENC_BYTES], vec![0x85; 64])
            .expect("sealed vk"),
        signature: [0x86; SIGNATURE_BYTES],
    };
    let bytes = grant.to_cbor().expect("encode");
    strict_round_trip(&bytes);
    EmergencyGrant::from_cbor(&bytes).expect("typed decode");
}

#[test]
fn relay_ops_push_array_round_trips() {
    // SPEC §7: the ops push body is a bare CBOR array of stored-op byte
    // strings, parsed through parse_strict by the relay (extract::parse_ops).
    let payload = aead::seal(&key(), &aad(), b"patterned op body").expect("seal");
    let op = Op::new(
        VAULT,
        [0x01; 16],
        vec![],
        1,
        DEVICE,
        now(),
        OpKind::Create,
        Some(ITEM),
        payload,
        studge_core::crypto::keys::vault_key_id(
            &studge_core::crypto::keys::VaultKey::from_bytes([0x55; 32]),
            &VAULT,
        ),
    )
    .expect("op");
    let stored = op
        .sign(&SigningKeyPair::from_seed([0x48; 32]))
        .expect("sign");
    let op_bytes = stored.to_cbor().expect("encode");
    let body = canonical_bytes(&Value::Array(vec![Value::Bytes(op_bytes)])).expect("encode");
    let value = strict_round_trip(&body);
    let Value::Array(items) = value else {
        panic!("ops push must be an array");
    };
    assert_eq!(items.len(), 1);
    let Value::Bytes(bytes) = &items[0] else {
        panic!("op must be a byte string");
    };
    StoredOp::from_cbor(bytes).expect("typed decode");
}

#[test]
fn typed_decoders_enforce_exact_key_sets_above_the_validator() {
    let envelope = aead::seal(&key(), &aad(), b"patterned plaintext").expect("seal");
    let bytes = envelope.to_cbor().expect("encode");
    let value = strict_round_trip(&bytes);
    let Value::Map(mut entries) = value else {
        panic!("envelope must be a map");
    };
    entries.push((Value::Text("extra".to_string()), Value::Null));
    let with_extra = canonical_bytes(&Value::Map(entries)).expect("encode");
    // The generic structural layer accepts the well-formed map...
    strict_round_trip(&with_extra);
    // ...and the typed decoder rejects the unknown key.
    assert!(
        Envelope::from_cbor(&with_extra).is_err(),
        "typed decoder must reject an unknown key"
    );
}

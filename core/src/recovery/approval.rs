//! Guardian approvals (SPEC §10.8, R-1201/R-1204).
//!
//! The guardian's client opens its own sealed share, re-seals it to the
//! request's X-Wing public key with `info` bound to the request hash, epoch and
//! share index, and signs the approval with the guardian's identity key. The
//! confirmation-code gate runs **first**: without the correct typed code the
//! approval is never built (R-1201 — a relay-forged request fails here).
//!
//! The requester verifies every approval against the policy and the guardians'
//! KT entries, requires two distinct guardians with distinct share indexes,
//! opens the re-sealed shares with the request private key, combines them into
//! `S` and unwraps the `k_rec` envelope. Any AEAD failure is a hard error.

use crate::cbor::{
    as_bytes, as_hash32, as_id16, as_text, as_u64, bytes as cbor_bytes, parse_map,
    text as cbor_text,
};
use crate::crypto::aad::{canonical_bytes, canonical_map, parse_strict, Aad, RecordType};
use crate::crypto::aead::{self, Envelope};
use crate::crypto::hpke::{open_xwing, seal_to_xwing, HybridSealedKey};
use crate::crypto::kdf::derive_subkey;
use crate::crypto::labels::{RECOVERY_AK, SUITE_V1_XWING_D06};
use crate::crypto::signing::{verify, SigningKeyPair, PUBLIC_KEY_BYTES, SIGNATURE_BYTES};
use crate::error::{CoreError, CoreResult};
use crate::kt::KtEntry;
use crate::recovery::policy::RecoveryPolicy;
use crate::recovery::request::{verify_confirmation_code, RecoveryRequest, RequestKeyPair};
use crate::recovery::sharing::{combine, SHARE_BYTES};
use ciborium::value::Value;
use zeroize::Zeroizing;

/// The approval record type tag.
pub const APPROVAL_TYPE: &str = "recovery-approval";

/// The re-sealed share's record type inside the approval.
pub const APPROVAL_SHARE_TYPE: &str = "recovery-approval-share";

/// One guardian approval (SPEC §10.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// The request this approves.
    pub request_id: [u8; 16],
    /// The approving guardian's account.
    pub guardian_account_id: [u8; 16],
    /// `BLAKE3(guardian identity ed25519 pubkey)`.
    pub guardian_key_fingerprint: [u8; 32],
    /// Which share (1..=3).
    pub share_index: u8,
    /// The share re-sealed to the request public key.
    pub sealed_share: HybridSealedKey,
    /// Guardian identity-key signature over the approval CBOR (no sig).
    pub signature: [u8; SIGNATURE_BYTES],
}

/// The HPKE `info` binding for a re-sealed approval share (SPEC §10.8).
pub fn approval_info(
    account_id: &[u8; 16],
    request: &RecoveryRequest,
    share_index: u8,
) -> CoreResult<Vec<u8>> {
    let request_hash = request.hash()?;
    let map = canonical_map(vec![
        ("suite", cbor_text(SUITE_V1_XWING_D06)),
        ("account_id", cbor_bytes(account_id)),
        ("request_id", cbor_bytes(&request.request_id)),
        ("request_hash", cbor_bytes(&request_hash)),
        ("share_index", Value::Integer((share_index as i64).into())),
        (
            "recovery_epoch",
            Value::Integer(request.recovery_epoch.into()),
        ),
        ("record_type", cbor_text(APPROVAL_SHARE_TYPE)),
    ]);
    Ok(canonical_bytes(&map)?)
}

/// The AAD for a re-sealed approval share: account-scoped recovery-share record.
pub fn approval_aad(account_id: &[u8; 16]) -> CoreResult<Aad> {
    Ok(Aad::builder(RecordType::RecoveryShare)
        .account(*account_id)
        .build()?)
}

impl Approval {
    /// Builds an approval. **The confirmation code gate runs first**: without
    /// the code the owner read to the guardian out of band, this fails with
    /// `ConfirmationCodeMismatch` and no approval exists (R-1201).
    pub fn build(
        guardian: &SigningKeyPair,
        guardian_account_id: [u8; 16],
        guardian_key_fingerprint: [u8; 32],
        share: &[u8; SHARE_BYTES],
        share_index: u8,
        request: &RecoveryRequest,
        confirmation_code_typed: &str,
    ) -> CoreResult<Self> {
        // R-1201 gate: never auto-approve; the code must match the displayed request.
        verify_confirmation_code(request, confirmation_code_typed)?;
        if !(1..=3).contains(&share_index) {
            return Err(CoreError::RecoveryApprovalRejected);
        }
        if request.account_id != guardian_account_id && request.account_id.len() != 16 {
            return Err(CoreError::RecoveryApprovalRejected);
        }
        let info = approval_info(&request.account_id, request, share_index)?;
        let aad = approval_aad(&request.account_id)?;
        let sealed_share = seal_to_xwing(&request.request_pubkey, &info, aad.as_bytes(), share)?;
        let mut approval = Approval {
            request_id: request.request_id,
            guardian_account_id,
            guardian_key_fingerprint,
            share_index,
            sealed_share,
            signature: [0u8; SIGNATURE_BYTES],
        };
        approval.signature = approval.sign(guardian)?;
        Ok(approval)
    }

    /// Canonical CBOR without the signature.
    pub fn to_cbor_without_sig(&self) -> CoreResult<Vec<u8>> {
        let map = canonical_map(vec![
            ("suite", cbor_text(SUITE_V1_XWING_D06)),
            ("type", cbor_text(APPROVAL_TYPE)),
            ("request_id", cbor_bytes(&self.request_id)),
            ("guardian_account_id", cbor_bytes(&self.guardian_account_id)),
            (
                "guardian_key_fingerprint",
                cbor_bytes(&self.guardian_key_fingerprint),
            ),
            (
                "share_index",
                Value::Integer((self.share_index as i64).into()),
            ),
            (
                "sealed_share",
                parse_strict(&self.sealed_share.to_cbor()?).map_err(CoreError::Crypto)?,
            ),
        ]);
        Ok(canonical_bytes(&map)?)
    }

    /// Canonical CBOR of the full approval (with signature) — the wire form.
    pub fn to_cbor(&self) -> CoreResult<Vec<u8>> {
        let map = canonical_map(vec![
            ("suite", cbor_text(SUITE_V1_XWING_D06)),
            ("type", cbor_text(APPROVAL_TYPE)),
            ("request_id", cbor_bytes(&self.request_id)),
            ("guardian_account_id", cbor_bytes(&self.guardian_account_id)),
            (
                "guardian_key_fingerprint",
                cbor_bytes(&self.guardian_key_fingerprint),
            ),
            (
                "share_index",
                Value::Integer((self.share_index as i64).into()),
            ),
            (
                "sealed_share",
                parse_strict(&self.sealed_share.to_cbor()?).map_err(CoreError::Crypto)?,
            ),
            ("signature", Value::Bytes(self.signature.to_vec())),
        ]);
        Ok(canonical_bytes(&map)?)
    }

    /// Strict parser of the full approval (with signature).
    pub fn from_cbor(bytes: &[u8]) -> CoreResult<(Self, [u8; SIGNATURE_BYTES])> {
        let _ = parse_strict(bytes).map_err(|_| CoreError::RecoveryApprovalRejected)?;
        let entries = parse_map(bytes).map_err(|_| CoreError::RecoveryApprovalRejected)?;
        let mut request_id = None;
        let mut guardian_account_id = None;
        let mut fingerprint = None;
        let mut share_index = None;
        let mut sealed_share = None;
        let mut signature = None;
        let mut suite_ok = false;
        let mut type_ok = false;
        for (key, val) in &entries {
            match key.as_str() {
                "suite" => {
                    if as_text(val)? == SUITE_V1_XWING_D06 {
                        suite_ok = true;
                    }
                }
                "type" => {
                    if as_text(val)? == APPROVAL_TYPE {
                        type_ok = true;
                    }
                }
                "request_id" => {
                    request_id = Some(as_id16(val)?.ok_or(CoreError::RecoveryApprovalRejected)?)
                }
                "guardian_account_id" => {
                    guardian_account_id =
                        Some(as_id16(val)?.ok_or(CoreError::RecoveryApprovalRejected)?)
                }
                "guardian_key_fingerprint" => fingerprint = Some(as_hash32(val)?),
                "share_index" => share_index = Some(as_u64(val)? as u8),
                "sealed_share" => {
                    let inner = canonical_bytes(val).map_err(CoreError::Crypto)?;
                    sealed_share = Some(HybridSealedKey::from_cbor(&inner)?);
                }
                "signature" => signature = Some(as_bytes(val)?),
                _ => return Err(CoreError::RecoveryApprovalRejected),
            }
        }
        if !suite_ok || !type_ok {
            return Err(CoreError::RecoveryApprovalRejected);
        }
        let signature_bytes = signature.ok_or(CoreError::RecoveryApprovalRejected)?;
        if signature_bytes.len() != SIGNATURE_BYTES {
            return Err(CoreError::RecoveryApprovalRejected);
        }
        let mut sig = [0u8; SIGNATURE_BYTES];
        sig.copy_from_slice(signature_bytes);
        let approval = Approval {
            request_id: request_id.ok_or(CoreError::RecoveryApprovalRejected)?,
            guardian_account_id: guardian_account_id.ok_or(CoreError::RecoveryApprovalRejected)?,
            guardian_key_fingerprint: fingerprint.ok_or(CoreError::RecoveryApprovalRejected)?,
            share_index: share_index.ok_or(CoreError::RecoveryApprovalRejected)?,
            sealed_share: sealed_share.ok_or(CoreError::RecoveryApprovalRejected)?,
            signature: sig,
        };
        if !(1..=3).contains(&approval.share_index) {
            return Err(CoreError::RecoveryApprovalRejected);
        }
        Ok((approval, sig))
    }

    fn sign(&self, guardian: &SigningKeyPair) -> CoreResult<[u8; SIGNATURE_BYTES]> {
        let digest = blake3::hash(&self.to_cbor_without_sig()?);
        Ok(guardian.sign(digest.as_bytes()))
    }

    /// Verifies the guardian signature against the KT-resolved identity key.
    pub fn verify_signature(&self, guardian_entry: &KtEntry) -> CoreResult<()> {
        if guardian_entry.account_id != self.guardian_account_id {
            return Err(CoreError::RecoveryApprovalRejected);
        }
        if KtEntry::key_fingerprint(&guardian_entry.ed25519) != self.guardian_key_fingerprint {
            return Err(CoreError::RecoveryApprovalRejected);
        }
        let digest = blake3::hash(&self.to_cbor_without_sig()?);
        verify(&guardian_entry.ed25519, digest.as_bytes(), &self.signature)
            .map_err(|_| CoreError::RecoveryApprovalRejected)
    }
}

/// Verifies a set of approvals against the request and policy, opens the
/// re-sealed shares, combines two distinct ones into `S` and unwraps the
/// `k_rec` envelope. Returns the Account Key. Any failure is a hard error —
/// there is no "try another pair" fallback (SPEC §10.2).
///
/// `guardian_entries` must be the guardians' KT entries already verified by the
/// caller against the pinned STH (fail-closed, R-1205).
pub fn finish_recovery(
    request: &RecoveryRequest,
    request_key: &RequestKeyPair,
    policy: &RecoveryPolicy,
    k_rec_envelope: &Envelope,
    approvals: &[Approval],
    guardian_entries: &[KtEntry],
) -> CoreResult<Zeroizing<[u8; 32]>> {
    if policy.account_id != request.account_id {
        return Err(CoreError::RecoveryApprovalRejected);
    }
    if request.recovery_epoch != policy.recovery_epoch {
        return Err(CoreError::RecoveryApprovalRejected);
    }
    if approvals.len() < 2 {
        return Err(CoreError::InsufficientApprovals);
    }
    let mut seen_guardians: Vec<[u8; 16]> = Vec::new();
    let mut seen_indexes: Vec<u8> = Vec::new();
    let mut pads: Vec<[u8; SHARE_BYTES]> = Vec::new();
    for approval in approvals {
        // Bound to this exact request and epoch (R-1204).
        if approval.request_id != request.request_id {
            return Err(CoreError::RecoveryApprovalRejected);
        }
        // The guardian must be in the current policy with the pinned fingerprint.
        let policy_guardian = policy
            .guardians
            .iter()
            .find(|g| g.account_id == approval.guardian_account_id)
            .ok_or(CoreError::RecoveryApprovalRejected)?;
        if policy_guardian.key_fingerprint != approval.guardian_key_fingerprint {
            return Err(CoreError::RecoveryApprovalRejected);
        }
        // The KT entry (caller-verified) must match and the signature must verify.
        let entry = guardian_entries
            .iter()
            .find(|e| e.account_id == approval.guardian_account_id)
            .ok_or(CoreError::RecoveryApprovalRejected)?;
        approval.verify_signature(entry)?;
        // Two distinct guardians, distinct share indexes.
        if seen_guardians.contains(&approval.guardian_account_id) {
            return Err(CoreError::RecoveryApprovalRejected);
        }
        if seen_indexes.contains(&approval.share_index) {
            return Err(CoreError::RecoveryApprovalRejected);
        }
        seen_guardians.push(approval.guardian_account_id);
        seen_indexes.push(approval.share_index);
        // Open the re-sealed share with the request private key.
        let info = approval_info(&request.account_id, request, approval.share_index)?;
        let aad = approval_aad(&request.account_id)?;
        let opened = open_xwing(
            request_key.recipient(),
            &info,
            aad.as_bytes(),
            &approval.sealed_share,
        )?;
        if opened.len() != SHARE_BYTES {
            return Err(CoreError::RecoveryApprovalRejected);
        }
        let mut pad = [0u8; SHARE_BYTES];
        pad.copy_from_slice(&opened);
        pads.push(pad);
        if pads.len() == 2 {
            break;
        }
    }
    let s = combine(&pads[0], &pads[1])?;
    // Unwrap the k_rec envelope: hard error on any AEAD failure.
    let k_rec_key = derive_subkey(&s[..], Some(&request.account_id), RECOVERY_AK)?;
    let aad = Aad::builder(RecordType::RecoveryEnvelope)
        .account(request.account_id)
        .build()?;
    let ak = aead::open(&k_rec_key, &aad, k_rec_envelope)?;
    if ak.len() != 32 {
        return Err(CoreError::RecoveryApprovalRejected);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&ak);
    Ok(Zeroizing::new(out))
}

/// A signed cancellation of a recovery request (SPEC §10.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cancellation {
    /// The account whose recovery is cancelled.
    pub account_id: [u8; 16],
    /// The request cancelled.
    pub request_id: [u8; 16],
    /// When.
    pub created_at: crate::crypto::signing::Timestamp,
    /// Identity-key (or certified device key) signature.
    pub signature: [u8; SIGNATURE_BYTES],
}

/// The cancellation record type tag.
pub const CANCELLATION_TYPE: &str = "recovery-cancellation";

/// The completion record type tag: a signed statement that a recovery
/// finished, which gates OPAQUE re-registration on the relay (§10.9, R-1210).
pub const COMPLETION_TYPE: &str = "recovery-completion";

/// A signed statement that a recovery completed (SPEC §10.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryCompletion {
    /// The recovered account.
    pub account_id: [u8; 16],
    /// The request that was finished.
    pub request_id: [u8; 16],
    /// When the new OPAQUE record was created.
    pub completed_at: crate::crypto::signing::Timestamp,
    /// Identity-key signature.
    pub signature: [u8; SIGNATURE_BYTES],
}

impl RecoveryCompletion {
    /// Signs a completion statement with the account identity key.
    pub fn create(
        signer: &SigningKeyPair,
        account_id: [u8; 16],
        request_id: [u8; 16],
        now: &crate::crypto::signing::Timestamp,
    ) -> CoreResult<Self> {
        let mut c = RecoveryCompletion {
            account_id,
            request_id,
            completed_at: now.clone(),
            signature: [0u8; SIGNATURE_BYTES],
        };
        c.signature = c.sign(signer)?;
        Ok(c)
    }

    /// Canonical CBOR without the signature.
    pub fn to_cbor_without_sig(&self) -> CoreResult<Vec<u8>> {
        let map = canonical_map(vec![
            ("suite", cbor_text(SUITE_V1_XWING_D06)),
            ("type", cbor_text(COMPLETION_TYPE)),
            ("account_id", cbor_bytes(&self.account_id)),
            ("request_id", cbor_bytes(&self.request_id)),
            ("completed_at", cbor_text(self.completed_at.as_str())),
        ]);
        Ok(canonical_bytes(&map)?)
    }

    /// Canonical CBOR with the signature.
    pub fn to_cbor(&self) -> CoreResult<Vec<u8>> {
        let map = canonical_map(vec![
            ("suite", cbor_text(SUITE_V1_XWING_D06)),
            ("type", cbor_text(COMPLETION_TYPE)),
            ("account_id", cbor_bytes(&self.account_id)),
            ("request_id", cbor_bytes(&self.request_id)),
            ("completed_at", cbor_text(self.completed_at.as_str())),
            ("signature", Value::Bytes(self.signature.to_vec())),
        ]);
        Ok(canonical_bytes(&map)?)
    }

    /// Strict parser.
    pub fn from_cbor(bytes: &[u8]) -> CoreResult<Self> {
        let entries = parse_map(bytes).map_err(|_| CoreError::RecoveryRequestRejected)?;
        let mut account_id = None;
        let mut request_id = None;
        let mut completed_at = None;
        let mut signature = None;
        let mut type_ok = false;
        for (key, val) in &entries {
            match key.as_str() {
                "type" => {
                    if as_text(val)? == COMPLETION_TYPE {
                        type_ok = true;
                    }
                }
                "account_id" => {
                    account_id = Some(as_id16(val)?.ok_or(CoreError::RecoveryRequestRejected)?)
                }
                "request_id" => {
                    request_id = Some(as_id16(val)?.ok_or(CoreError::RecoveryRequestRejected)?)
                }
                "completed_at" => {
                    completed_at = Some(
                        crate::crypto::signing::Timestamp::parse(as_text(val)?)
                            .map_err(CoreError::Crypto)?,
                    )
                }
                "signature" => signature = Some(as_bytes(val)?),
                "suite" => {}
                _ => return Err(CoreError::RecoveryRequestRejected),
            }
        }
        if !type_ok {
            return Err(CoreError::RecoveryRequestRejected);
        }
        let sig = signature.ok_or(CoreError::RecoveryRequestRejected)?;
        if sig.len() != SIGNATURE_BYTES {
            return Err(CoreError::RecoveryRequestRejected);
        }
        let mut s = [0u8; SIGNATURE_BYTES];
        s.copy_from_slice(sig);
        Ok(RecoveryCompletion {
            account_id: account_id.ok_or(CoreError::RecoveryRequestRejected)?,
            request_id: request_id.ok_or(CoreError::RecoveryRequestRejected)?,
            completed_at: completed_at.ok_or(CoreError::RecoveryRequestRejected)?,
            signature: s,
        })
    }

    fn sign(&self, signer: &SigningKeyPair) -> CoreResult<[u8; SIGNATURE_BYTES]> {
        let digest = blake3::hash(&self.to_cbor_without_sig()?);
        Ok(signer.sign(digest.as_bytes()))
    }

    /// Verifies against the account identity public key.
    pub fn verify(&self, owner_public: &[u8; PUBLIC_KEY_BYTES]) -> CoreResult<()> {
        let digest = blake3::hash(&self.to_cbor_without_sig()?);
        verify(owner_public, digest.as_bytes(), &self.signature)
            .map_err(|_| CoreError::RecoveryRequestRejected)
    }
}

impl Cancellation {
    /// Signs a cancellation with the owner identity key.
    pub fn create(
        signer: &SigningKeyPair,
        account_id: [u8; 16],
        request_id: [u8; 16],
        now: &crate::crypto::signing::Timestamp,
    ) -> CoreResult<Self> {
        let mut c = Cancellation {
            account_id,
            request_id,
            created_at: now.clone(),
            signature: [0u8; SIGNATURE_BYTES],
        };
        c.signature = c.sign(signer)?;
        Ok(c)
    }

    /// Canonical CBOR without the signature.
    pub fn to_cbor_without_sig(&self) -> CoreResult<Vec<u8>> {
        let map = canonical_map(vec![
            ("suite", cbor_text(SUITE_V1_XWING_D06)),
            ("type", cbor_text(CANCELLATION_TYPE)),
            ("account_id", cbor_bytes(&self.account_id)),
            ("request_id", cbor_bytes(&self.request_id)),
            ("created_at", cbor_text(self.created_at.as_str())),
        ]);
        Ok(canonical_bytes(&map)?)
    }

    /// Canonical CBOR of the full cancellation (with signature) — the wire form.
    pub fn to_cbor(&self) -> CoreResult<Vec<u8>> {
        let map = canonical_map(vec![
            ("suite", cbor_text(SUITE_V1_XWING_D06)),
            ("type", cbor_text(CANCELLATION_TYPE)),
            ("account_id", cbor_bytes(&self.account_id)),
            ("request_id", cbor_bytes(&self.request_id)),
            ("created_at", cbor_text(self.created_at.as_str())),
            ("signature", Value::Bytes(self.signature.to_vec())),
        ]);
        Ok(canonical_bytes(&map)?)
    }

    fn sign(&self, signer: &SigningKeyPair) -> CoreResult<[u8; SIGNATURE_BYTES]> {
        let digest = blake3::hash(&self.to_cbor_without_sig()?);
        Ok(signer.sign(digest.as_bytes()))
    }

    /// Verifies against the owner identity public key.
    pub fn verify(&self, owner_public: &[u8; PUBLIC_KEY_BYTES]) -> CoreResult<()> {
        let digest = blake3::hash(&self.to_cbor_without_sig()?);
        verify(owner_public, digest.as_bytes(), &self.signature)
            .map_err(|_| CoreError::RecoveryCancelled)
    }
}

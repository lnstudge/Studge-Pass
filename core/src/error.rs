//! Error type for the vault, op log, storage and import/export layers.
//!
//! Two rules, same as `crypto::error`:
//!
//! 1. No variant carries a secret, a plaintext field value, an item title or a
//!    file path — only fixed strings and numbers. An error printed to a log can
//!    therefore never leak vault content.
//! 2. Failures are fail-closed. There is no "repair" or "skip" path: a record
//!    that does not verify stops the operation and says why.

use crate::crypto::CryptoError;
use thiserror::Error;

/// Every failure mode outside the crypto primitives themselves.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CoreError {
    /// A crypto primitive rejected the input.
    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),

    /// A field name outside the item template (SPEC §5.6).
    #[error("field name is not part of the item template")]
    UnknownField,

    /// A field the template requires was not set.
    #[error("required field is missing")]
    MissingField,

    /// A value longer than the 1 MiB cap (SPEC §5.6).
    #[error("field value is too long")]
    FieldTooLong,

    /// Too many tags, URLs, custom fields or passkeys on one item.
    #[error("too many entries on the item")]
    TooManyEntries,

    /// A tag, title or label empty or over its cap.
    #[error("text value is empty or too long")]
    InvalidText,

    /// An item kind or URL match rule this build does not know.
    #[error("unknown item kind or match rule")]
    UnknownKind,

    /// Item CBOR that is not the expected shape.
    #[error("malformed item payload")]
    MalformedPayload,

    /// The encoded payload is over the 1 MiB op cap (SPEC §6.11).
    #[error("payload exceeds the 1 MiB limit")]
    PayloadTooLarge,

    /// An op whose `kind` this version does not implement (D-0305).
    #[error("operation kind is not supported in v1")]
    UnsupportedOpKind,

    /// An op that breaks the DAG or Lamport rules (SPEC §6.4–6.5).
    #[error("operation is not a valid part of the history")]
    InvalidOp,

    /// A parent hash the client has not seen (SPEC §6.4).
    #[error("operation references an unknown parent")]
    UnknownParent,

    /// Two different ops claim the same id (SPEC §6.1).
    #[error("duplicate operation id with different content")]
    DuplicateOp,

    /// A stored op did not verify: hash, signature, device or payload.
    #[error("operation failed verification")]
    OpVerificationFailed,

    /// The vault head did not verify (SPEC §6.8).
    #[error("vault head failed verification")]
    HeadVerificationFailed,

    /// The relay served a history that does not descend from the pinned head
    /// (SPEC §6.9).
    #[error("history does not descend from the pinned head")]
    RollbackDetected,

    /// Two heads with the same op count, neither descending from the other.
    #[error("two conflicting histories for the same vault")]
    ForkDetected,

    /// `op_count` or `lamport_max` went backwards (SPEC §6.9).
    #[error("head counters went backwards")]
    HeadCountersRegressed,

    /// A device was certified twice with different keys.
    #[error("conflicting device certificate")]
    ConflictingDeviceCertificate,

    /// A vault key was not unlocked.
    #[error("vault is locked")]
    Locked,

    /// K1 (op format v2): the op names a vault key (key_id) this client
    /// cannot open it with — the key is missing, or a different key was
    /// offered. Its own clear error that names no secret and does not look
    /// like damaged data: the history verifies, the key is absent.
    #[error("operation needs a vault key this client does not have")]
    VaultKeyUnavailable,

    /// K2: a stored vault key does not match the key id it is stored
    /// under, or a different key is already stored under that id — the
    /// local key store is corrupt or was tampered with. Names no secret.
    #[error("a stored vault key does not match its key id")]
    VaultKeyMismatch,

    /// K4: two rotations were made at the same time, neither having seen
    /// the other, so two held keys are candidates for writing and each
    /// removed member may hold the other one. The owner must make a new
    /// rotation before anything new is written; until then writes are
    /// refused with this clear message instead of guessing.
    #[error("concurrent key rotations; a new rotation is required before writing")]
    ConcurrentRotations,

    /// K4: every vault key this client holds was retired by a rotation —
    /// the client has no current write key (for example a removed member).
    #[error("no current vault key: every held key was retired by a rotation")]
    NoCurrentVaultKey,

    /// A vault id the account does not hold a key for.
    #[error("unknown vault")]
    UnknownVault,

    /// A key bundle entry that is missing or has an unknown name.
    #[error("key bundle is incomplete or malformed")]
    InvalidBundle,

    /// Storage failed.
    #[error("local storage failed")]
    StorageFailure,

    /// S3 (B1): the database is busy — another connection or process holds
    /// the vault lock (for example a restore is running). Transient and
    /// distinct from damage: the caller can ask the user to retry.
    #[error("local storage is busy; another operation holds the vault lock")]
    StorageBusy,

    /// S3 (B9): the disk is full — a write could not grow the database.
    /// Distinct from damage: freeing space and retrying can succeed.
    #[error("local storage is full; free disk space and retry")]
    StorageFull,

    /// B3 (2027-01-01b): an open that never creates found no vault file.
    /// Only init may create the file; every other open must fail here
    /// instead of silently creating a new empty database.
    #[error("the vault file is missing")]
    VaultFileMissing,

    /// B2 (2027-01-02): the file is there but cannot be opened — permissions,
    /// a read-only file opened read-write, a directory in its place. Distinct
    /// from missing (VaultFileMissing) and from content damage: it says
    /// nothing about the data inside.
    #[error("the vault file exists but cannot be opened")]
    VaultFileUnreadable,

    /// A store was opened with a schema version this build does not know.
    #[error("unsupported storage schema version")]
    UnsupportedSchemaVersion,

    /// A backup file that is not the `.studgevault` format.
    #[error("not a Studge Pass backup file")]
    InvalidBackup,

    /// Base64, hex or another text encoding was not in canonical form.
    #[error("invalid encoding")]
    InvalidEncoding,

    /// An import file whose shape is not recognised.
    #[error("unrecognised import format")]
    InvalidImport,

    /// An import entry that could not be mapped without guessing.
    #[error("import entry skipped")]
    ImportSkipped,

    /// A plaintext export was attempted without the explicit opt-in.
    #[error("plaintext export requires allow_plaintext")]
    PlaintextNotAllowed,

    /// A generator or TOTP parameter outside the accepted range.
    #[error("parameter out of range")]
    InvalidParameter,

    /// A value cannot be exported byte-exactly (for example a control character
    /// that XML 1.0 cannot represent, or a custom-field label the KeePass
    /// format reserves). The field is named so the user can fix the data.
    #[error("field {field} cannot be exported: {reason}")]
    FieldNotExportable {
        /// The field that cannot be written.
        field: String,
        /// Why the value cannot be written byte-exactly.
        reason: &'static str,
    },

    /// A key or id had the wrong length.
    #[error("invalid length: expected {expected}, got {actual}")]
    InvalidLength {
        /// Required length in bytes.
        expected: usize,
        /// Supplied length in bytes.
        actual: usize,
    },

    /// The op's author is not a member of the vault (SPEC §9.1).
    #[error("op author is not a vault member")]
    NotAMember,

    /// The op's author holds a role that may not perform it (SPEC §9.1).
    #[error("role may not perform this operation")]
    RoleViolation,

    /// A membership view with a lower key_epoch than one already applied
    /// (SPEC §9.1, R-1108).
    #[error("membership rollback rejected")]
    MembershipRollback,

    /// A key rotation to an epoch not greater than the current one (SPEC §9.5).
    #[error("key rotation epoch rejected")]
    RotationEpochRejected,

    /// A key-transparency proof, entry or signed tree head failed (SPEC §9.3).
    #[error("key-transparency verification failed")]
    KtVerificationFailed,

    /// A pinned signed tree head with a smaller tree size than the stored one
    /// would roll the log back (SPEC §9.3, R-1109).
    #[error("signed tree head rollback rejected")]
    SthRollbackRejected,

    /// An invite is expired, consumed, or its MAC did not verify (SPEC §9.6).
    #[error("invite acceptance rejected")]
    InviteRejected,

    /// A capability signature did not verify against the owner key (SPEC §9.1).
    #[error("capability signature verification failed")]
    CapabilityVerificationFailed,

    /// A recovery policy is malformed, badly signed or epoch-regressed (§10.6).
    #[error("recovery policy rejected")]
    RecoveryPolicyRejected,

    /// A recovery request is malformed or rejected (§10.7).
    #[error("recovery request rejected")]
    RecoveryRequestRejected,

    /// The typed confirmation code does not match the request (D-1203, R-1201).
    #[error("confirmation code mismatch")]
    ConfirmationCodeMismatch,

    /// A guardian approval failed verification (§10.8, R-1204).
    #[error("recovery approval rejected")]
    RecoveryApprovalRejected,

    /// Fewer than two distinct guardians approved (§10.8).
    #[error("insufficient approvals")]
    InsufficientApprovals,

    /// A valid signed cancellation exists for the request (§10.3).
    #[error("recovery cancelled")]
    RecoveryCancelled,

    /// The cancellation window has not ended yet (§10.3).
    #[error("recovery window still active")]
    RecoveryWindowActive,

    /// An emergency grant is malformed, badly signed or bound to the wrong
    /// vault/epoch (§10.4).
    #[error("emergency grant rejected")]
    EmergencyGrantRejected,
}

/// Convenient alias for core results.
pub type CoreResult<T> = Result<T, CoreError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_never_format_secret_material() {
        let printed = format!("{}", CoreError::MalformedPayload);
        assert_eq!(printed, "malformed item payload");
        let printed = format!("{:?}", CoreError::Crypto(CryptoError::DecryptionFailed));
        assert!(printed.contains("DecryptionFailed"));
    }
}

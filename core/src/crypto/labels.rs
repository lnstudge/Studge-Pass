//! Every HKDF label and domain-separation string, in one file.
//!
//! SPEC §5.4: no key is used for two purposes, and every label is
//! `studge/v1/<purpose>`. Nothing outside this file may spell a label.

/// The only cipher suite id in v1.
pub const SUITE_V1: &str = "v1";

/// Share-wrap suite id for X-Wing (X25519 + ML-KEM-768), bound to
/// draft-connolly-cfrg-xwing-kem-06 (D-1101): a later draft change is a new
/// suite id, never a silent change.
pub const SUITE_V1_XWING_D06: &str = "v1-xw-d06";

/// MUK from the Argon2id output plus the Secret Key.
pub const MUK: &str = "studge/v1/muk";

/// OPAQUE password input derived from the MUK.
pub const OPAQUE_PASSWORD: &str = "studge/v1/opaque-password";

/// Account-key wrapping key derived from the MUK.
pub const AK_WRAP: &str = "studge/v1/ak-wrap";

/// Key-bundle key derived from the AK.
pub const KEY_BUNDLE: &str = "studge/v1/key-bundle";

/// Vault-key wrapping key derived from the AK (salt: vault id).
pub const VK_WRAP: &str = "studge/v1/vk-wrap";

/// Item-key wrapping key derived from the VK (salt: item id).
pub const IK_WRAP: &str = "studge/v1/ik-wrap";

/// Item field key derived from the IK (salt: item id).
pub const ITEM_FIELD: &str = "studge/v1/item-field";

/// Operation payload key derived from the VK (salt: vault id).
pub const OP_PAYLOAD: &str = "studge/v1/op-payload";

/// Vault-key identifier (K1, op format v2): BLAKE3 derive-key context for
/// key_id = first 16 bytes of the hash over the vault key and the vault id.
pub const VAULT_KEY_ID: &str = "studge/v1/vault-key-id";

/// HPKE `info` context for a shared vault key (Phase 11).
pub const VK_SHARE: &str = "studge/v1/vk-share";

/// Guardian share encryption context (Phase 12).
pub const RECOVERY_SHARE: &str = "studge/v1/recovery-share";

/// `k_rec` envelope wrap key from the Recovery Key `S` (Phase 12, SPEC §10.2).
pub const RECOVERY_AK: &str = "studge/v1/recovery-ak";

/// Recovery confirmation-code XOF input (Phase 12, SPEC §10.7, D-1203).
pub const RECOVERY_CONFIRM: &str = "studge/v1/recovery-confirm";

/// Signature domain for the owner-signed recovery policy (Phase 12, §10.6).
pub const RECOVERY_POLICY: &str = "studge/v1/recovery-policy";

/// Emergency-access grant context (Phase 12).
pub const EMERGENCY_GRANT: &str = "studge/v1/emergency-grant";

/// HIBP breach-cache encryption key derived from the VK (salt: vault id).
/// Phase 10, D-1001.
pub const HIBP_CACHE: &str = "studge/v1/hibp-cache";

/// Key-transparency leaf context (Phase 11).
pub const KT_ENTRY: &str = "studge/v1/kt-entry";

/// Safety-code digest context.
pub const SAFETY_CODE: &str = "studge/v1/safety-code";

/// X-Wing seed derivation from the stored ML-KEM-768 seed (Phase 11, D-1101).
pub const XWING_SEED: &str = "studge/v1/xwing-seed";

/// HKDF info for the invite-acceptance MAC key (Phase 11, D-1107).
pub const INVITE_ACCEPT: &str = "studge/v1/invite-accept";

/// Printed Secret Key checksum context.
pub const SECRET_KEY_CHECKSUM: &str = "studge/v1/secret-key-checksum";

/// Signature domain: device certificate.
pub const DEVICE_CERT: &str = "studge/v1/device-cert";

/// Signature domain: device enrolment proof.
pub const DEVICE_ENROLL: &str = "studge/v1/device-enroll";

/// Signature domain: device revocation.
pub const DEVICE_REVOCATION: &str = "studge/v1/device-revocation";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_label_has_the_required_prefix() {
        let labels = [
            MUK,
            OPAQUE_PASSWORD,
            AK_WRAP,
            KEY_BUNDLE,
            VK_WRAP,
            IK_WRAP,
            ITEM_FIELD,
            OP_PAYLOAD,
            VK_SHARE,
            RECOVERY_SHARE,
            RECOVERY_AK,
            RECOVERY_CONFIRM,
            RECOVERY_POLICY,
            EMERGENCY_GRANT,
            KT_ENTRY,
            SAFETY_CODE,
            XWING_SEED,
            INVITE_ACCEPT,
            SECRET_KEY_CHECKSUM,
            DEVICE_CERT,
            DEVICE_ENROLL,
            DEVICE_REVOCATION,
        ];
        for label in labels {
            assert!(
                label.starts_with("studge/v1/"),
                "label {label} must start with studge/v1/"
            );
        }
    }

    #[test]
    fn labels_are_unique() {
        let labels = [
            MUK,
            OPAQUE_PASSWORD,
            AK_WRAP,
            KEY_BUNDLE,
            VK_WRAP,
            IK_WRAP,
            ITEM_FIELD,
            OP_PAYLOAD,
            VK_SHARE,
            RECOVERY_SHARE,
            RECOVERY_AK,
            RECOVERY_CONFIRM,
            RECOVERY_POLICY,
            EMERGENCY_GRANT,
            KT_ENTRY,
            SAFETY_CODE,
            XWING_SEED,
            INVITE_ACCEPT,
            SECRET_KEY_CHECKSUM,
            DEVICE_CERT,
            DEVICE_ENROLL,
            DEVICE_REVOCATION,
        ];
        let mut seen = std::collections::BTreeSet::new();
        for label in labels {
            assert!(seen.insert(label), "duplicate label {label}");
        }
    }
}

//! Safety codes (SPEC §9.4, D-1106).
//!
//! Exact encoding: `pair(X) = account_id ‖ ed25519 ‖ x25519 ‖ mlkem768 ‖
//! xwing` (fixed lengths 16/32/32/1184/1216, so no length prefixes are needed).
//! Sort the two pairs by `account_id` bytes; `digest = BLAKE3-XOF(label ‖ first
//! ‖ second, 60)`; each 5-byte chunk is a big-endian unsigned integer reduced
//! mod 100000, zero-padded to 5 decimal digits → 12 groups of 5 digits,
//! space-separated. Symmetric: both parties compute the same code.

use crate::crypto::labels::SAFETY_CODE;
use crate::error::{CoreError, CoreResult};
use crate::kt::{MLKEM768_PUBLIC_BYTES, XWING_PUBLIC_BYTES};

/// The five published identity-key fields of one account, in `pair` order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityPair {
    /// Account id (16 bytes).
    pub account_id: [u8; 16],
    /// Ed25519 identity signing pubkey.
    pub ed25519: [u8; 32],
    /// X25519 identity encryption pubkey.
    pub x25519: [u8; 32],
    /// ML-KEM-768 encapsulation key (1184 bytes).
    pub mlkem768: Vec<u8>,
    /// X-Wing public key (1216 bytes, D-1101).
    pub xwing: Vec<u8>,
}

impl IdentityPair {
    /// Validates the fixed field lengths and returns the `pair` encoding.
    pub fn encode(&self) -> CoreResult<Vec<u8>> {
        if self.mlkem768.len() != MLKEM768_PUBLIC_BYTES || self.xwing.len() != XWING_PUBLIC_BYTES {
            return Err(CoreError::InvalidLength {
                expected: MLKEM768_PUBLIC_BYTES + XWING_PUBLIC_BYTES,
                actual: self.mlkem768.len() + self.xwing.len(),
            });
        }
        let mut out = Vec::with_capacity(16 + 32 + 32 + MLKEM768_PUBLIC_BYTES + XWING_PUBLIC_BYTES);
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.ed25519);
        out.extend_from_slice(&self.x25519);
        out.extend_from_slice(&self.mlkem768);
        out.extend_from_slice(&self.xwing);
        Ok(out)
    }
}

/// The number of 5-digit groups.
pub const GROUPS: usize = 12;
/// Bytes of BLAKE3 XOF output: 12 groups × 5 bytes.
pub const DIGEST_BYTES: usize = GROUPS * 5;

/// Computes the 60-digit safety code for two accounts, as 12 space-separated
/// groups of 5 decimal digits (SPEC §9.4).
pub fn safety_code(a: &IdentityPair, b: &IdentityPair) -> CoreResult<String> {
    // Sort by account_id bytes (fixed 16 bytes, unambiguous order).
    let (first, second) = if a.account_id <= b.account_id {
        (a, b)
    } else {
        (b, a)
    };
    let mut input = Vec::with_capacity(SAFETY_CODE.len() + 2 * (16 + 32 + 32 + 1184 + 1216));
    input.extend_from_slice(SAFETY_CODE.as_bytes());
    input.extend_from_slice(&first.encode()?);
    input.extend_from_slice(&second.encode()?);

    let mut hasher = blake3::Hasher::new();
    hasher.update(&input);
    let mut digest = [0u8; DIGEST_BYTES];
    hasher.finalize_xof().fill(&mut digest);

    let mut groups = Vec::with_capacity(GROUPS);
    for group in 0..GROUPS {
        let chunk = &digest[group * 5..(group + 1) * 5];
        let mut value: u64 = 0;
        for byte in chunk {
            value = (value << 8) | u64::from(*byte);
        }
        groups.push(format!("{:05}", value % 100_000));
    }
    Ok(groups.join(" "))
}

/// Whether a rendered code has exactly 12 groups of 5 digits (UI check).
pub fn is_well_formed(code: &str) -> bool {
    let groups: Vec<&str> = code.split(' ').collect();
    groups.len() == GROUPS
        && groups
            .iter()
            .all(|g| g.len() == 5 && g.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(seed: u8) -> IdentityPair {
        IdentityPair {
            account_id: [seed; 16],
            ed25519: [seed.wrapping_add(1); 32],
            x25519: [seed.wrapping_add(2); 32],
            mlkem768: vec![seed.wrapping_add(3); MLKEM768_PUBLIC_BYTES],
            xwing: vec![seed.wrapping_add(4); XWING_PUBLIC_BYTES],
        }
    }

    #[test]
    fn safety_code_known_answer_vector() {
        // Pinned vector (also recorded in SPEC §9.4): pairs with account ids
        // 0x01… and 0x02…, fields as in `pair()` above.
        let a = pair(0x01);
        let b = pair(0x02);
        let code = safety_code(&a, &b).expect("code");
        assert_eq!(
            code,
            "63135 41792 34274 47487 35582 79498 21043 45272 09739 91824 16083 96652"
        );
        assert!(is_well_formed(&code));
    }

    #[test]
    fn safety_code_is_symmetric() {
        let a = pair(0x10);
        let b = pair(0x20);
        assert_eq!(
            safety_code(&a, &b).expect("ab"),
            safety_code(&b, &a).expect("ba")
        );
    }

    #[test]
    fn different_keys_give_different_codes() {
        let a = pair(0x10);
        let b = pair(0x20);
        let c = pair(0x21);
        assert_ne!(
            safety_code(&a, &b).expect("ab"),
            safety_code(&a, &c).expect("ac")
        );
    }

    #[test]
    fn bad_lengths_rejected() {
        let mut a = pair(0x01);
        a.xwing = vec![0u8; 32];
        assert!(safety_code(&a, &pair(0x02)).is_err());
    }

    #[test]
    fn well_formed_check() {
        let good = ["00000"; GROUPS].join(" ");
        assert!(is_well_formed(&good));
        assert!(!is_well_formed("00000 00000"));
        assert!(!is_well_formed(&good.replace("00000", "0000a")));
    }
}

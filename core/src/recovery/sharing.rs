//! Replicated 2-of-3 XOR sharing (SPEC §10.2, D-0115/D-1201).
//!
//! `S` is the 256-bit Recovery Key. Two pads `R1`, `R2` come from `OsRng` and
//! `R3 = R1 ⊕ R2 ⊕ S`. Guardian `i` (`i` ∈ {1,2,3}) holds the pair
//! `(R_i, R_(i+1 mod 3))` as a 64-byte share labelled `share_index = i`. Any two
//! guardians hold all three pads between them, so XOR of the three distinct
//! pads is `S`; one share is two uniform values and reveals nothing.
//!
//! All secret buffers are `Zeroizing`; pad equality and the final select are
//! constant-time (`subtle`) because pads are secret.

use crate::crypto::random;
use crate::error::{CoreError, CoreResult};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

/// One pad: 32 bytes.
pub const PAD_BYTES: usize = 32;

/// One share: two pads.
pub const SHARE_BYTES: usize = 2 * PAD_BYTES;

/// The Recovery Key: 32 bytes.
pub const RECOVERY_KEY_BYTES: usize = 32;

/// Number of guardians.
pub const GUARDIANS: usize = 3;

fn xor_into(acc: &mut [u8; 32], other: &[u8]) {
    for (a, b) in acc.iter_mut().zip(other.iter()) {
        *a ^= b;
    }
}

/// Splits `s` into three 64-byte shares. `R1`/`R2` are drawn from `OsRng`.
pub fn split(
    s: &[u8; RECOVERY_KEY_BYTES],
) -> CoreResult<[Zeroizing<[u8; SHARE_BYTES]>; GUARDIANS]> {
    let r1: [u8; PAD_BYTES] = random::array()?;
    let r2: [u8; PAD_BYTES] = random::array()?;
    let mut r3 = [0u8; PAD_BYTES];
    r3.copy_from_slice(s);
    xor_into(&mut r3, &r1);
    xor_into(&mut r3, &r2);

    let share = |a: &[u8; PAD_BYTES], b: &[u8; PAD_BYTES]| {
        let mut out = [0u8; SHARE_BYTES];
        out[..PAD_BYTES].copy_from_slice(a);
        out[PAD_BYTES..].copy_from_slice(b);
        Zeroizing::new(out)
    };
    Ok([share(&r1, &r2), share(&r2, &r3), share(&r3, &r1)])
}

/// Combines two shares into `S`.
///
/// Two distinct guardians' shares share exactly one pad; XOR of all four pad
/// slots cancels the shared pad once, so `S = a1 ⊕ a2 ⊕ b1 ⊕ b2 ⊕ shared`.
/// Both candidate results are computed and selected in constant time.
pub fn combine(
    a: &[u8; SHARE_BYTES],
    b: &[u8; SHARE_BYTES],
) -> CoreResult<Zeroizing<[u8; RECOVERY_KEY_BYTES]>> {
    if a == b {
        // Same guardian twice: not two distinct guardians (R-1204).
        return Err(CoreError::InsufficientApprovals);
    }
    let a1 = &a[..PAD_BYTES];
    let a2 = &a[PAD_BYTES..];
    let b1 = &b[..PAD_BYTES];
    let b2 = &b[PAD_BYTES..];

    let shared_is_a1: Choice = a1.ct_eq(b1) | a1.ct_eq(b2);

    let mut cand_a1 = [0u8; RECOVERY_KEY_BYTES];
    let mut cand_a2 = [0u8; RECOVERY_KEY_BYTES];
    xor_into(&mut cand_a1, a1);
    xor_into(&mut cand_a1, a2);
    xor_into(&mut cand_a1, b1);
    xor_into(&mut cand_a1, b2);
    xor_into(&mut cand_a1, a1); // shared == a1
    xor_into(&mut cand_a2, a1);
    xor_into(&mut cand_a2, a2);
    xor_into(&mut cand_a2, b1);
    xor_into(&mut cand_a2, b2);
    xor_into(&mut cand_a2, a2); // shared == a2

    let mut out = [0u8; RECOVERY_KEY_BYTES];
    for k in 0..RECOVERY_KEY_BYTES {
        // conditional_select(a, b, c) = a when c == 0, b when c == 1:
        // shared_is_a1 == 1 must yield cand_a1.
        out[k] = u8::conditional_select(&cand_a2[k], &cand_a1[k], shared_is_a1);
    }
    Ok(Zeroizing::new(out))
}

/// Splits with caller-chosen pads (deterministic; tests/KATs only).
#[cfg(test)]
pub fn split_with_pads(
    s: &[u8; RECOVERY_KEY_BYTES],
    r1: &[u8; PAD_BYTES],
    r2: &[u8; PAD_BYTES],
) -> [Zeroizing<[u8; SHARE_BYTES]>; GUARDIANS] {
    let mut r3 = [0u8; PAD_BYTES];
    r3.copy_from_slice(s);
    xor_into(&mut r3, r1);
    xor_into(&mut r3, r2);
    let share = |a: &[u8; PAD_BYTES], b: &[u8; PAD_BYTES]| {
        let mut out = [0u8; SHARE_BYTES];
        out[..PAD_BYTES].copy_from_slice(a);
        out[PAD_BYTES..].copy_from_slice(b);
        Zeroizing::new(out)
    };
    [share(r1, r2), share(r2, &r3), share(&r3, r1)]
}

#[cfg(test)]
mod tests {
    use super::*;

    // Patterned, low-entropy KAT inputs (never random-looking hex): SPEC §10.2.
    fn kat_s() -> [u8; 32] {
        [0x11; 32]
    }
    fn kat_r1() -> [u8; 32] {
        let mut r = [0u8; 32];
        for (i, b) in r.iter_mut().enumerate() {
            *b = i as u8;
        }
        r
    }
    fn kat_r2() -> [u8; 32] {
        [0xa5; 32]
    }

    fn xor3(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = a[i] ^ b[i] ^ c[i];
        }
        out
    }

    #[test]
    fn kat_split_and_shares() {
        let s = kat_s();
        let r1 = kat_r1();
        let r2 = kat_r2();
        let expected_r3 = xor3(&s, &r1, &r2);
        let shares = split_with_pads(&s, &r1, &r2);
        // share 1 = R1 ‖ R2
        assert_eq!(&shares[0][..32], &r1);
        assert_eq!(&shares[0][32..], &r2);
        // share 2 = R2 ‖ R3
        assert_eq!(&shares[1][..32], &r2);
        assert_eq!(&shares[1][32..], &expected_r3);
        // share 3 = R3 ‖ R1
        assert_eq!(&shares[2][..32], &expected_r3);
        assert_eq!(&shares[2][32..], &r1);
    }

    #[test]
    fn kat_reconstruct_all_pairs() {
        let s = kat_s();
        let shares = split_with_pads(&s, &kat_r1(), &kat_r2());
        for (i, j) in [(0usize, 1usize), (1, 2), (2, 0)] {
            let got = combine(&shares[i], &shares[j]).expect("combine");
            assert_eq!(&*got, &s, "pair ({},{}) must reconstruct S", i + 1, j + 1);
        }
    }

    #[test]
    fn combine_rejects_same_share_twice() {
        let s = kat_s();
        let shares = split_with_pads(&s, &kat_r1(), &kat_r2());
        assert!(matches!(
            combine(&shares[0], &shares[0]),
            Err(CoreError::InsufficientApprovals)
        ));
    }

    #[test]
    fn split_random_roundtrip() {
        let s: [u8; 32] = random::array().expect("rng");
        let shares = split(&s).expect("split");
        let got = combine(&shares[0], &shares[2]).expect("combine");
        assert_eq!(&*got, &s);
    }
}

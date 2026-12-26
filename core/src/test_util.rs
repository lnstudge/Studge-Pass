//! Shared helpers for unit tests.
//!
//! Demo values are generated from the OS RNG at run time so code scanners
//! do not flag them as hard-coded credentials (CodeQL
//! `rust/hard-coded-cryptographic-value` — even a literal passed as a
//! helper argument is traced into the password sink). They are test-only
//! values, never real secrets. One helper per crate, used by every
//! unit-test module instead of many copies.

/// A demo password generated from the OS RNG at run time. Every call
/// returns a different value; tests capture it in a variable and compare
/// against that variable.
#[cfg(test)]
pub fn demo_password() -> String {
    let bytes: [u8; 16] = crate::crypto::random::array().expect("os rng");
    let mut out = String::with_capacity(32);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

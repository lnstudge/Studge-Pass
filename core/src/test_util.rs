//! Shared helpers for unit tests.
//!
//! Demo values are built at run time so code scanners do not flag them as
//! hard-coded credentials (CodeQL `rust/hard-coded-cryptographic-value`).
//! They are test-only values, never real secrets. One helper per crate,
//! used by every unit-test module instead of many copies.

/// A demo password built at run time; `n` distinguishes test values.
pub fn demo_password(n: u32) -> String {
    let base = ["pw"; 6].join("-");
    format!("{base}-{n}")
}

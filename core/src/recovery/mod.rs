//! Recovery protocol (SPEC §10, D-1201..D-1208).
//!
//! - [`sharing`]: replicated 2-of-3 XOR split/combine (D-0115/D-1201).
//! - [`policy`]: the owner-signed recovery policy (D-1206).
//! - [`request`]: recovery requests and the 10-digit confirmation code that
//!   stops a relay-forged request (D-1203, R-1201).
//! - [`approval`]: guardian approvals, cancellation, and `finish_recovery`
//!   (unwrap the `k_rec` envelope; hard error on any AEAD failure).
//! - [`flow`]: guardian setup/re-arm and the lockout guard (D-1204/D-1208).
//!
//! Core makes no network calls; relay access goes through the injected
//! transport trait in `crate::sync`.

pub mod approval;
pub mod flow;
pub mod policy;
pub mod request;
pub mod sharing;

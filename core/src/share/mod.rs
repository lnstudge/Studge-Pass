//! Sharing: capabilities, key rotation, safety codes, invites (SPEC §9,
//! Phase 11).
//!
//! - [`capability`]: owner-signed role capabilities (SPEC §9.1, D-1102).
//! - [`rotate`]: vk-share wrapping and key-rotation payloads (SPEC §9.2/§9.5,
//!   D-1101/D-1103).
//! - [`state`]: the membership view derived from `membership` ops, with the
//!   client-side enforcement rules (non-member / viewer / owner-only).
//! - [`safety`]: the symmetric 60-digit safety code (SPEC §9.4, D-1106).
//! - [`invite`]: signed invites and the MAC-based acceptance (SPEC §9.6,
//!   D-1107) — the relay never sees the code.

pub mod capability;
pub mod invite;
pub mod ops;
pub mod rotate;
pub mod safety;
pub mod state;

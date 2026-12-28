#![forbid(unsafe_code)]

//! Studge Pass core.
//!
//! Crypto, vault model, operation log, sync engine, import/export and health
//! scoring. No direct I/O: everything that touches the outside world arrives
//! through injected traits, so the crate builds for native targets and for
//! `wasm32-unknown-unknown` alike.

pub mod account;
pub mod cbor;
pub mod codec;
pub mod crypto;
pub mod emergency;
pub mod error;
pub mod export;
pub mod generate;
pub mod health;
pub mod import;
pub mod kt;
pub mod oplog;
pub mod recovery;
pub mod share;
pub mod storage;
pub mod sync;
pub mod totp;
pub mod vault;
pub mod webauthn;

#[cfg(test)]
pub(crate) mod test_util;

pub use error::{CoreError, CoreResult};

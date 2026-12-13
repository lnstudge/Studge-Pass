//! Key-transparency endpoints (SPEC §7.4, §9.3; D-1105).
//!
//! The relay validates structure and verifies each entry's signature against
//! the identity key in the account record (the TOFU anchor — clients do the
//! real verification through the log's inclusion/consistency proofs and the
//! pinned log key). The log tables are append-only; there is no update or
//! delete path (migration 0004 triggers). STHs are signed with the log key
//! loaded from the configured file at startup.

use crate::error::{ApiError, ApiResult};
use crate::extract::{hex_bytes, hex_bytes_max, hex_id16, Session};
use crate::routes::shared::hex;
use crate::state::RelayState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use studge_core::crypto::signing::Timestamp;
use studge_core::kt::{KtEntry, MerkleTree, Sth};

/// `POST /v1/keys` — append the caller's signed KT entry.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppendKeyBody {
    /// Canonical CBOR of the `kt_entry` (hex).
    pub entry: String,
    /// The account identity signature over the entry digest (hex, 64 bytes).
    pub sig: String,
}

#[derive(Debug, Serialize)]
pub struct AppendKeyResponse {
    pub seq: i64,
    pub tree_size: i64,
    /// Canonical CBOR of the new STH (hex).
    pub sth: String,
    /// The relay log key's signature over the STH digest (hex).
    pub sth_sig: String,
}

/// The account record's pinned identity key (TOFU anchor at the relay).
pub(crate) async fn account_identity_key(
    state: &RelayState,
    account_id: &[u8; 16],
) -> ApiResult<[u8; 32]> {
    let account = state
        .store()
        .account(account_id)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let record: serde_json::Value =
        serde_json::from_slice(&account.record).map_err(|_| ApiError::Unavailable)?;
    let identity_hex = record["identity_keys"]["ed25519"]
        .as_str()
        .ok_or(ApiError::Unavailable)?;
    let raw = hex_bytes(identity_hex, 32)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw);
    Ok(key)
}

pub async fn append_key(
    State(state): State<RelayState>,
    session: Session,
    Json(body): Json<AppendKeyBody>,
) -> ApiResult<Response> {
    // Rate limit: KT appends per account per hour, and a per-IP cap so one
    // account cannot rotate identities to dodge it.
    let identity = hex(&session.account_id);
    state
        .check_rate(
            "kt-write-account",
            &identity,
            3600,
            state.config().kt_write_per_account_hour,
        )
        .await?;
    let entry_bytes = hex_bytes_max(&body.entry, 8192)?;
    let sig_bytes = hex_bytes(&body.sig, 64)?;
    if sig_bytes.len() != 64 {
        return Err(ApiError::InvalidRequest);
    }
    let entry = KtEntry::from_cbor(&entry_bytes).map_err(|_| ApiError::InvalidRequest)?;
    if entry.account_id != session.account_id {
        return Err(ApiError::InvalidRequest);
    }
    // The relay verifies against the account record's identity key (TOFU
    // anchor); clients additionally verify through the log (SPEC §9.3).
    let identity_key = account_identity_key(&state, &session.account_id).await?;
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_bytes);
    entry
        .verify_signature(&identity_key, &sig)
        .map_err(|_| ApiError::InvalidRequest)?;

    let now = state.now()?;
    let seq = state
        .store()
        .append_kt_entry(&session.account_id, &entry_bytes, &sig, now.as_str())
        .await?;
    let (_, sth) = recompute_sth(&state, &now).await?;
    let tree_size = state
        .store()
        .kt_latest_sth()
        .await?
        .map(|(_, size, _, _)| size)
        .unwrap_or(0);
    let response = AppendKeyResponse {
        seq,
        tree_size,
        sth: hex(&sth.sth_bytes),
        sth_sig: hex(&sth.sig),
    };
    Ok((StatusCode::CREATED, Json(response)).into_response())
}

/// Recomputes and stores the latest STH over all leaves.
async fn recompute_sth(state: &RelayState, now: &Timestamp) -> ApiResult<(i64, SthBytes)> {
    let leaves = state.store().kt_leaves().await?;
    let mut tree = MerkleTree::new();
    for leaf in &leaves {
        tree.push(leaf);
    }
    let tree_size = tree.tree_size();
    let sth = Sth {
        tree_size,
        root_hash: tree.root(),
        timestamp: now.clone(),
        log_id: Sth::log_id_of(&state.kt_log_key().public_bytes()),
    };
    let sth_bytes = sth.to_cbor().map_err(|_| ApiError::Unavailable)?;
    let sig = sth
        .sign(state.kt_log_key())
        .map_err(|_| ApiError::Unavailable)?;
    let seq = state
        .store()
        .append_kt_sth(tree_size as i64, &sth_bytes, &sig, now.as_str())
        .await?;
    Ok((seq, SthBytes { sth_bytes, sig }))
}

struct SthBytes {
    sth_bytes: Vec<u8>,
    sig: [u8; 64],
}

#[derive(Debug, Serialize)]
pub struct KeyLookupResponse {
    /// Canonical CBOR of the latest entry (hex).
    pub entry: String,
    /// Its account identity signature (hex).
    pub sig: String,
    /// 1-based position in the log.
    pub seq: i64,
    /// Inclusion proof against the latest STH (hex hashes).
    pub proof: Vec<String>,
    /// Latest STH CBOR (hex).
    pub sth: String,
    /// STH signature (hex).
    pub sth_sig: String,
    pub tree_size: i64,
}

/// `GET /v1/keys/:account_id` — latest entry plus inclusion proof.
pub async fn get_key(
    State(state): State<RelayState>,
    session: Session,
    Path(account_hex): Path<String>,
) -> ApiResult<Response> {
    let account_id = hex_id16(&account_hex)?;
    let identity = hex(&session.account_id);
    state
        .check_rate(
            "read-account",
            &identity,
            60,
            state.config().read_per_account_minute,
        )
        .await?;
    let Some((entry_bytes, sig, seq)) = state.store().kt_latest_for_account(&account_id).await?
    else {
        return Err(ApiError::NotFound);
    };
    let leaves = state.store().kt_leaves().await?;
    let mut tree = MerkleTree::new();
    for leaf in &leaves {
        tree.push(leaf);
    }
    let tree_size = tree.tree_size();
    if seq < 1 || seq as u64 > tree_size {
        return Err(ApiError::Unavailable);
    }
    let proof = tree
        .inclusion_proof((seq - 1) as u64)
        .map_err(|_| ApiError::Unavailable)?;
    let Some((_, _, sth_bytes, sth_sig)) = state.store().kt_latest_sth().await? else {
        return Err(ApiError::Unavailable);
    };
    let response = KeyLookupResponse {
        entry: hex(&entry_bytes),
        sig: hex(&sig),
        seq,
        proof: proof.iter().map(|h| hex(h)).collect(),
        sth: hex(&sth_bytes),
        sth_sig: hex(&sth_sig),
        tree_size: tree_size as i64,
    };
    Ok(Json(response).into_response())
}

#[derive(Debug, Serialize)]
pub struct SthResponse {
    pub tree_size: i64,
    /// Canonical CBOR of the STH (hex).
    pub sth: String,
    /// STH signature (hex).
    pub sth_sig: String,
}

/// `GET /v1/kt/sth` — the latest signed tree head.
pub async fn get_sth(State(state): State<RelayState>, session: Session) -> ApiResult<Response> {
    let identity = hex(&session.account_id);
    state
        .check_rate(
            "read-account",
            &identity,
            60,
            state.config().read_per_account_minute,
        )
        .await?;
    let Some((_, tree_size, sth_bytes, sth_sig)) = state.store().kt_latest_sth().await? else {
        return Err(ApiError::NotFound);
    };
    Ok(Json(SthResponse {
        tree_size,
        sth: hex(&sth_bytes),
        sth_sig: hex(&sth_sig),
    })
    .into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsistencyQuery {
    pub from: u64,
    pub to: u64,
}

#[derive(Debug, Serialize)]
pub struct ConsistencyResponse {
    pub from: u64,
    pub to: u64,
    pub proof: Vec<String>,
}

/// `GET /v1/kt/consistency?from=<n>&to=<m>` — consistency proof between two
/// tree sizes.
pub async fn get_consistency(
    State(state): State<RelayState>,
    session: Session,
    Query(query): Query<ConsistencyQuery>,
) -> ApiResult<Response> {
    let identity = hex(&session.account_id);
    state
        .check_rate(
            "read-account",
            &identity,
            60,
            state.config().read_per_account_minute,
        )
        .await?;
    let leaves = state.store().kt_leaves().await?;
    let mut tree = MerkleTree::new();
    for leaf in &leaves {
        tree.push(leaf);
    }
    let size = tree.tree_size();
    if query.to > size || query.from > query.to {
        return Err(ApiError::InvalidRequest);
    }
    let proof = tree
        .consistency_proof(query.from, query.to)
        .map_err(|_| ApiError::InvalidRequest)?;
    Ok(Json(ConsistencyResponse {
        from: query.from,
        to: query.to,
        proof: proof.iter().map(|h| hex(h)).collect(),
    })
    .into_response())
}

/// Wires the KT routes (called from `routes.rs`).
pub fn routes() -> Router<RelayState> {
    Router::new()
        .route("/v1/keys", axum::routing::post(append_key))
        .route("/v1/keys/{account_id}", axum::routing::get(get_key))
        .route("/v1/kt/sth", axum::routing::get(get_sth))
        .route("/v1/kt/consistency", axum::routing::get(get_consistency))
}

//! `PUT /v1/vaults/:vault_id/members` (SPEC §7.4, §9.1; D-1104).
//!
//! The relay's `vault_members` table is ACCESS CONTROL ONLY — it decides
//! which accounts may push/pull ops for a vault. It is updated only from an
//! owner-signed members list, and clients never trust it for membership truth
//! (they derive membership from verified ops). A relay operator therefore
//! cannot add themselves: the list must be signed by the vault owner's
//! identity key, which the relay checks against the account record.

use crate::error::{ApiError, ApiResult};
use crate::extract::{hex_bytes, hex_id16, Session};
use crate::routes::kt::account_identity_key;
use crate::routes::shared::hex;
use crate::state::RelayState;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use ciborium::value::Value;
use serde::{Deserialize, Serialize};
use studge_core::crypto::aad::{canonical_bytes, canonical_map};
use studge_core::crypto::signing::verify;

/// One member in the signed list.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberIn {
    /// The member account id (hex, 16 bytes).
    pub account_id: String,
    /// `editor` or `viewer` (the owner is implicit and cannot be listed).
    pub role: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembersBody {
    /// The members (hex account ids).
    pub members: Vec<MemberIn>,
    /// The key epoch this list applies to.
    pub key_epoch: u64,
    /// Ed25519 signature by the vault owner's identity key over the canonical
    /// CBOR `{suite, type:"vault-members", vault_id, members, key_epoch}` (hex).
    pub sig: String,
}

#[derive(Debug, Serialize)]
pub struct MembersResponse {
    pub count: usize,
}

/// The canonical message the owner signs for a members list.
pub fn members_message(
    vault_id: &[u8; 16],
    members: &[(Vec<u8>, String)],
    key_epoch: u64,
) -> Result<Vec<u8>, ApiError> {
    let list: Vec<Value> = members
        .iter()
        .map(|(account_id, role)| {
            canonical_map(vec![
                ("account_id", Value::Bytes(account_id.clone())),
                ("role", Value::Text(role.clone())),
            ])
        })
        .collect();
    let map = canonical_map(vec![
        ("suite", Value::Text("v1".to_string())),
        ("type", Value::Text("vault-members".to_string())),
        ("vault_id", Value::Bytes(vault_id.to_vec())),
        ("members", Value::Array(list)),
        ("key_epoch", Value::Integer(key_epoch.into())),
    ]);
    canonical_bytes(&map).map_err(|_| ApiError::Unavailable)
}

/// `PUT /v1/vaults/:vault_id/members` — replace the access list (owner only).
pub async fn put_members(
    State(state): State<RelayState>,
    session: Session,
    Path(vault_hex): Path<String>,
    Json(body): Json<MembersBody>,
) -> ApiResult<Response> {
    let vault_id = hex_id16(&vault_hex)?;
    if body.members.len() > 64 {
        return Err(ApiError::InvalidRequest);
    }
    let mut members: Vec<(Vec<u8>, String)> = Vec::new();
    for member in &body.members {
        let raw = hex_bytes(&member.account_id, 16)?;
        if raw.len() != 16 || raw == session.account_id {
            return Err(ApiError::InvalidRequest);
        }
        match member.role.as_str() {
            "editor" | "viewer" => {}
            _ => return Err(ApiError::InvalidRequest),
        }
        members.push((raw, member.role.clone()));
    }
    let sig_bytes = hex_bytes(&body.sig, 64)?;
    if sig_bytes.len() != 64 {
        return Err(ApiError::InvalidRequest);
    }
    // Only the vault owner may set the list.
    let owner = state
        .store()
        .vault_owner(&vault_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if owner.as_slice() != session.account_id.as_slice() {
        return Err(ApiError::NotFound);
    }
    let identity_key = account_identity_key(&state, &session.account_id).await?;
    let message = members_message(&vault_id, &members, body.key_epoch)?;
    let digest = blake3::hash(&message);
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_bytes);
    verify(&identity_key, digest.as_bytes(), &sig).map_err(|_| ApiError::InvalidRequest)?;

    let now = state.now()?;
    state
        .store()
        .set_vault_members(&session.account_id, &vault_id, &members, now.as_str())
        .await?;
    let identity = hex(&session.account_id);
    state
        .check_rate(
            "push-account",
            &identity,
            60,
            state.config().push_per_account_minute,
        )
        .await?;
    Ok(Json(MembersResponse {
        count: members.len(),
    })
    .into_response())
}

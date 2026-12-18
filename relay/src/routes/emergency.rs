//! Emergency-access endpoints (SPEC §7.4/§10.4/§10.11, D-1205; R-1206/R-1207).
//!
//! The relay stores the owner-signed grant (with the sealed VK inside) and
//! time-locks release: an honest relay releases only after the waiting period
//! and never when the owner rejected (R-1206).

use crate::error::{ApiError, ApiResult};
use crate::extract::{hex_bytes_max, hex_id16, Session};
use crate::routes::kt::account_identity_key;
use crate::routes::shared::hex;
use crate::state::RelayState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use studge_core::crypto::signing::Timestamp;
use studge_core::emergency::EmergencyGrant;
use studge_core::kt::KtEntry;

/// Body size cap.
const BLOB_CAP: usize = 16 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostGrantBody {
    /// Canonical CBOR of the signed grant (hex).
    pub grant: String,
}

/// `POST /v1/emergency/grants` — the owner stores a signed grant. The signature
/// is verified against the owner's account-record identity key; the contact's
/// fingerprint must match its own account record.
pub async fn post_grant(
    State(state): State<RelayState>,
    session: Session,
    Json(body): Json<PostGrantBody>,
) -> ApiResult<Response> {
    let grant_bytes = hex_bytes_max(&body.grant, BLOB_CAP)?;
    let grant = EmergencyGrant::from_cbor(&grant_bytes).map_err(|_| ApiError::InvalidRequest)?;
    if grant.account_id != session.account_id {
        return Err(ApiError::Forbidden);
    }
    if grant.contact_id == grant.account_id {
        return Err(ApiError::InvalidRequest);
    }
    let owner_key = account_identity_key(&state, &session.account_id).await?;
    // The contact's identity key comes from its own account record; the
    // fingerprint in the grant must match it (KT-equivalent check at the relay).
    let contact_key = account_identity_key(&state, &grant.contact_id).await?;
    let contact_entry = KtEntry {
        account_id: grant.contact_id,
        ed25519: contact_key,
        x25519: [0; 32],
        mlkem768: Vec::new(),
        xwing: Vec::new(),
        epoch: 0,
    };
    grant
        .verify(&owner_key, &contact_entry)
        .map_err(|_| ApiError::InvalidRequest)?;
    let now = state.now()?;
    state
        .store()
        .put_emergency_grant(
            &grant.grant_id,
            &grant.account_id,
            &grant.contact_id,
            &grant.vault_id,
            &grant_bytes,
            grant.wait_seconds as i64,
            now.as_str(),
        )
        .await?;
    Ok(StatusCode::CREATED.into_response())
}

#[derive(Debug, Serialize)]
pub struct GrantOut {
    /// Hex grant id.
    pub grant_id: String,
    /// Hex contact account id.
    pub contact_id: String,
    /// Hex vault id.
    pub vault_id: String,
    /// Key epoch.
    pub key_epoch: u64,
    /// Waiting period in seconds.
    pub wait_seconds: u64,
}

/// `GET /v1/emergency/grants` — the session account's grants (as owner, or as
/// contact if ?role=contact).
pub async fn list_grants(
    State(state): State<RelayState>,
    session: Session,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> ApiResult<Json<Vec<GrantOut>>> {
    let rows = if params.get("role").map(|r| r.as_str()) == Some("contact") {
        // Grants addressed to this account: scan by contact via store (owner list
        // is indexed; contact list is small — filtered query below).
        state
            .store()
            .emergency_grants_for_owner(&session.account_id)
            .await?
            .into_iter()
            .filter(|g| g.contact_id == session.account_id)
            .collect()
    } else {
        state
            .store()
            .emergency_grants_for_owner(&session.account_id)
            .await?
    };
    Ok(Json(
        rows.into_iter()
            .map(|g| GrantOut {
                grant_id: hex(&g.grant_id),
                contact_id: hex(&g.contact_id),
                vault_id: hex(&g.vault_id),
                key_epoch: parse_grant_epoch(&g.grant).unwrap_or(0),
                wait_seconds: g.wait_seconds as u64,
            })
            .collect(),
    ))
}

fn parse_grant_epoch(bytes: &[u8]) -> Option<u64> {
    EmergencyGrant::from_cbor(bytes).ok().map(|g| g.key_epoch)
}

/// `DELETE /v1/emergency/grants/:id` — the owner revokes a grant (deletes the
/// row, its requests and any released access).
pub async fn delete_grant(
    State(state): State<RelayState>,
    session: Session,
    Path(grant_hex): Path<String>,
) -> ApiResult<Response> {
    let grant_id = hex_id16(&grant_hex)?;
    let row = state
        .store()
        .emergency_grant(&grant_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if row.account_id != session.account_id {
        return Err(ApiError::Forbidden);
    }
    state.store().delete_emergency_grant(&grant_id).await?;
    Ok(StatusCode::OK.into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostRequestBody {
    /// Hex grant id.
    pub grant_id: String,
}

#[derive(Debug, Serialize)]
pub struct EmergencyRequestOut {
    /// Hex request id.
    pub request_id: String,
    /// Status: open|rejected|released.
    pub status: String,
    /// When the relay may release (ISO).
    pub release_at: String,
}

/// `POST /v1/emergency/requests` — the contact requests access to a grant
/// addressed to it.
pub async fn post_request(
    State(state): State<RelayState>,
    session: Session,
    Json(body): Json<PostRequestBody>,
) -> ApiResult<Response> {
    let grant_id = hex_id16(&body.grant_id)?;
    let grant = state
        .store()
        .emergency_grant(&grant_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if grant.contact_id != session.account_id {
        return Err(ApiError::Forbidden);
    }
    let request_id: [u8; 16] =
        studge_core::crypto::random::array().map_err(|_| ApiError::Unavailable)?;
    let now = state.now()?;
    let release_at = Timestamp::from_unix_seconds(now.unix_seconds() + grant.wait_seconds)
        .map_err(|_| ApiError::Unavailable)?;
    let created = state
        .store()
        .create_emergency_request(
            &request_id,
            &grant_id,
            &session.account_id,
            release_at.as_str(),
            now.as_str(),
        )
        .await?;
    if !created {
        return Err(ApiError::Conflict);
    }
    Ok((
        StatusCode::CREATED,
        Json(EmergencyRequestOut {
            request_id: hex(&request_id),
            status: "open".to_string(),
            release_at: release_at.as_str().to_string(),
        }),
    )
        .into_response())
}

/// `POST /v1/emergency/requests/:id/reject` — the owner rejects an open request.
pub async fn reject_request(
    State(state): State<RelayState>,
    session: Session,
    Path(request_hex): Path<String>,
) -> ApiResult<Response> {
    let request_id = hex_id16(&request_hex)?;
    let row = state
        .store()
        .emergency_request(&request_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let grant = state
        .store()
        .emergency_grant(&row.grant_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if grant.account_id != session.account_id {
        return Err(ApiError::Forbidden);
    }
    if !state
        .store()
        .reject_emergency_request(&request_id, state.now()?.as_str())
        .await?
    {
        return Err(ApiError::Conflict);
    }
    Ok(StatusCode::OK.into_response())
}

#[derive(Debug, Serialize)]
pub struct RequestStatusOut {
    /// Hex request id.
    pub request_id: String,
    /// Status: open|rejected|released.
    pub status: String,
    /// Release time (ISO).
    pub release_at: String,
    /// The full signed grant CBOR (hex), ONLY once released.
    pub grant: Option<String>,
}

/// `GET /v1/emergency/requests/:id` — the contact polls. If the waiting period
/// has ended and the owner did not reject, the relay releases: marks the
/// request released, grants read-only vault access, and returns the grant
/// (containing the sealed VK). An honest relay never releases early (R-1206).
pub async fn get_request(
    State(state): State<RelayState>,
    session: Session,
    Path(request_hex): Path<String>,
) -> ApiResult<Response> {
    let request_id = hex_id16(&request_hex)?;
    let row = state
        .store()
        .emergency_request(&request_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if row.contact_id != session.account_id {
        return Err(ApiError::Forbidden);
    }
    let now = state.now()?;
    let mut status = row.status.clone();
    let mut grant_out = None;
    if row.status == "open" {
        // The ONLY release path: due + still open.
        if state
            .store()
            .release_emergency_request_if_due(&request_id, now.as_str())
            .await?
        {
            status = "released".to_string();
            let grant = state
                .store()
                .emergency_grant(&row.grant_id)
                .await?
                .ok_or(ApiError::NotFound)?;
            grant_out = Some(hex(&grant.grant));
        }
    }
    Ok((
        StatusCode::OK,
        Json(RequestStatusOut {
            request_id: hex(&request_id),
            status,
            release_at: row.release_at,
            grant: grant_out,
        }),
    )
        .into_response())
}

/// `GET /v1/emergency/pending` — open emergency requests for the owner's grants.
pub async fn pending(
    State(state): State<RelayState>,
    session: Session,
) -> ApiResult<Json<Vec<EmergencyRequestOut>>> {
    let rows = state
        .store()
        .emergency_pending_for_owner(&session.account_id)
        .await?;
    Ok(Json(
        rows.into_iter()
            .map(|r| EmergencyRequestOut {
                request_id: hex(&r.request_id),
                status: r.status,
                release_at: r.release_at,
            })
            .collect(),
    ))
}

/// The emergency routes.
pub fn routes() -> Router<RelayState> {
    Router::new()
        .route("/v1/emergency/grants", axum::routing::post(post_grant))
        .route("/v1/emergency/grants", axum::routing::get(list_grants))
        .route(
            "/v1/emergency/grants/{id}",
            axum::routing::delete(delete_grant),
        )
        .route("/v1/emergency/requests", axum::routing::post(post_request))
        .route(
            "/v1/emergency/requests/{id}",
            axum::routing::get(get_request),
        )
        .route(
            "/v1/emergency/requests/{id}/reject",
            axum::routing::post(reject_request),
        )
        .route("/v1/emergency/pending", axum::routing::get(pending))
}

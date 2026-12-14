//! Invite endpoints (SPEC §7.4, §9.6; D-1107).
//!
//! The relay never sees the one-time code — not even inside TLS — and stores
//! nothing derived from it. It stores only the signed invite (from the link) and
//! the acceptance records (invitee account, fingerprint, MAC). It enforces
//! expiry, single use and the 5-attempt limit per invite; the MAC is verified
//! only by the owner's client.

use crate::error::{ApiError, ApiResult};
use crate::extract::{client_ip, hex_bytes, hex_bytes_max, hex_id16, Session};
use crate::routes::kt::account_identity_key;
use crate::routes::shared::hex;
use crate::state::RelayState;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use studge_core::share::invite::{Acceptance, Invite};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptBody {
    /// Canonical CBOR of the signed invite from the link (hex).
    pub invite: String,
    /// The invite's owner signature (hex, 64 bytes).
    pub invite_sig: String,
    /// Canonical CBOR of the acceptance (hex).
    pub acceptance: String,
}

#[derive(Debug, Serialize)]
pub struct AcceptResponse {
    pub attempt: u32,
}

/// `POST /v1/invites/:invite_id/accept` — record one acceptance attempt.
///
/// The `invite_id` in the path must match the invite's own id; the invite
/// signature is verified against the owner's account-record identity key; the
/// invite must be unexpired and unconsumed; at most 5 attempts are stored.
pub async fn accept(
    State(state): State<RelayState>,
    session: Session,
    Path(invite_hex): Path<String>,
    headers: HeaderMap,
    peer: axum::extract::ConnectInfo<std::net::SocketAddr>,
    Json(body): Json<AcceptBody>,
) -> ApiResult<Response> {
    let invite_id = hex_id16(&invite_hex)?;
    // Per-IP rate limit on acceptance attempts (burning attempts is the only
    // lever a caller has; R-1107).
    let ip = client_ip(peer.ip(), &headers, &state.config().trusted_proxies);
    state
        .check_rate(
            "invite-accept-ip",
            &ip.to_string(),
            3600,
            state.config().invite_accept_per_ip_hour,
        )
        .await?;

    let invite_bytes = hex_bytes_max(&body.invite, 8192)?;
    let invite_sig_bytes = hex_bytes(&body.invite_sig, 64)?;
    let acceptance_bytes = hex_bytes_max(&body.acceptance, 8192)?;
    if invite_sig_bytes.len() != 64 {
        return Err(ApiError::InvalidRequest);
    }
    let invite = Invite::from_cbor(&invite_bytes).map_err(|_| ApiError::InvalidRequest)?;
    if invite.invite_id != invite_id {
        return Err(ApiError::InvalidRequest);
    }
    let mut invite_sig = [0u8; 64];
    invite_sig.copy_from_slice(&invite_sig_bytes);
    // The owner's identity key comes from the owner's account record.
    let owner_key = account_identity_key(&state, &invite.owner_account_id).await?;
    invite
        .verify(&owner_key, &invite_sig)
        .map_err(|_| ApiError::InvalidRequest)?;

    let acceptance =
        Acceptance::from_cbor(&acceptance_bytes).map_err(|_| ApiError::InvalidRequest)?;
    if acceptance.invite_id != invite_id {
        return Err(ApiError::InvalidRequest);
    }

    let now = state.now()?;
    if invite.is_expired(&now) {
        return Err(ApiError::Gone);
    }

    // Register the invite on first sight (owner-signed above); a duplicate
    // insert is ignored (the row is already there from an earlier attempt).
    state
        .store()
        .insert_invite(
            &invite_id,
            &invite.owner_account_id,
            &invite_bytes,
            &invite_sig_bytes,
            invite.expires_at.as_str(),
            now.as_str(),
        )
        .await?;

    let attempt = state
        .store()
        .add_invite_acceptance(
            &invite_id,
            &acceptance_bytes,
            &session.account_id,
            now.as_str(),
        )
        .await??;
    Ok((StatusCode::ACCEPTED, Json(AcceptResponse { attempt })).into_response())
}

#[derive(Debug, Serialize)]
pub struct PendingInvite {
    /// Canonical CBOR of the invite (hex).
    pub invite: String,
    /// Owner signature (hex).
    pub invite_sig: String,
    pub expires_at: String,
    /// Acceptance records: (attempt, acceptance CBOR hex, account hex).
    pub acceptances: Vec<(u32, String, String)>,
}

#[derive(Debug, Serialize)]
pub struct PendingResponse {
    pub invites: Vec<PendingInvite>,
}

/// `GET /v1/invites/pending` — the caller's unconsumed invites with their
/// acceptance attempts (owner polls this to verify MACs locally).
pub async fn pending(State(state): State<RelayState>, session: Session) -> ApiResult<Response> {
    let identity = hex(&session.account_id);
    state
        .check_rate(
            "read-account",
            &identity,
            60,
            state.config().read_per_account_minute,
        )
        .await?;
    let rows = state.store().pending_invites(&session.account_id).await?;
    let now = state.now()?;
    let invites = rows
        .into_iter()
        .filter(|(_, _, expires_at, _)| {
            studge_core::crypto::signing::Timestamp::parse(expires_at)
                .map(|t| t.unix_seconds() > now.unix_seconds())
                .unwrap_or(false)
        })
        .map(|(invite, invite_sig, expires_at, accs)| PendingInvite {
            invite: hex(&invite),
            invite_sig: hex(&invite_sig),
            expires_at,
            acceptances: accs
                .into_iter()
                .map(|(attempt, acc, account)| (attempt, hex(&acc), hex(&account)))
                .collect(),
        })
        .collect();
    Ok(Json(PendingResponse { invites }).into_response())
}

/// `POST /v1/invites/:invite_id/consume` — mark single-use, owner only.
pub async fn consume(
    State(state): State<RelayState>,
    session: Session,
    Path(invite_hex): Path<String>,
) -> ApiResult<Response> {
    let invite_id = hex_id16(&invite_hex)?;
    let identity = hex(&session.account_id);
    state
        .check_rate(
            "push-account",
            &identity,
            60,
            state.config().push_per_account_minute,
        )
        .await?;
    if state
        .store()
        .consume_invite(&invite_id, &session.account_id)
        .await?
    {
        Ok(StatusCode::OK.into_response())
    } else {
        Err(ApiError::NotFound)
    }
}

/// Wires the invite routes.
pub fn routes() -> Router<RelayState> {
    Router::new()
        .route(
            "/v1/invites/{invite_id}/accept",
            axum::routing::post(accept),
        )
        .route("/v1/invites/pending", axum::routing::get(pending))
        .route(
            "/v1/invites/{invite_id}/consume",
            axum::routing::post(consume),
        )
}

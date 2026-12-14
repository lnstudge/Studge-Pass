//! Recovery endpoints (SPEC §7.4/§10.11, D-1201..D-1206; R-1201, R-1204,
//! R-1209, R-1210).
//!
//! The relay stores only opaque sealed/signed blobs. It never sees a pad, `S`,
//! a confirmation code or a request private key. Request creation is
//! unauthenticated by necessity and answers identically for unknown accounts.

use crate::error::{ApiError, ApiResult};
use crate::extract::{client_ip, hex_bytes, hex_bytes_max, hex_id16, Session};
use crate::routes::kt::account_identity_key;
use crate::routes::shared::hex;
use crate::state::RelayState;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use studge_core::crypto::signing::Timestamp;
use studge_core::recovery::approval::{Approval, Cancellation};
use studge_core::recovery::policy::RecoveryPolicy;
use studge_core::recovery::request::RecoveryRequest;

/// How long a recovery request stays open without approvals: 7 days.
const REQUEST_TTL_SECONDS: i64 = 7 * 24 * 3600;

/// Body size cap for any single blob here.
const BLOB_CAP: usize = 16 * 1024;

// ── policy / envelope / shares (owner, authenticated) ──────────────────────

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutPolicyBody {
    /// Hex account id; must equal the session account.
    pub account_id: String,
    /// Canonical CBOR of the policy (hex).
    pub policy: String,
    /// Owner signature (hex, 64 bytes).
    pub sig: String,
}

/// `PUT /v1/recovery/policy` — store the owner-signed policy; refuse a
/// lower-or-equal epoch (R-1203).
pub async fn put_policy(
    State(state): State<RelayState>,
    session: Session,
    Json(body): Json<PutPolicyBody>,
) -> ApiResult<Response> {
    let account_id = hex_id16(&body.account_id)?;
    if account_id != session.account_id {
        return Err(ApiError::Forbidden);
    }
    let policy_bytes = hex_bytes_max(&body.policy, BLOB_CAP)?;
    let sig_bytes = hex_bytes(&body.sig, 64)?;
    let policy = RecoveryPolicy::from_cbor(&policy_bytes).map_err(|_| ApiError::InvalidRequest)?;
    if policy.account_id != account_id {
        return Err(ApiError::InvalidRequest);
    }
    let owner_key = account_identity_key(&state, &account_id).await?;
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_bytes);
    policy
        .verify(&owner_key, &sig)
        .map_err(|_| ApiError::InvalidRequest)?;
    let now = state.now()?;
    let stored = state
        .store()
        .put_recovery_policy(
            &account_id,
            &policy_bytes,
            &sig_bytes,
            policy.recovery_epoch as i64,
            now.as_str(),
        )
        .await?;
    if !stored {
        return Err(ApiError::Conflict);
    }
    Ok(StatusCode::OK.into_response())
}

#[derive(Debug, Serialize)]
pub struct PolicyOut {
    /// Canonical CBOR of the policy (hex).
    pub policy: String,
    /// Owner signature (hex).
    pub sig: String,
    /// The policy epoch.
    pub epoch: u64,
}

/// `GET /v1/recovery/policy` — the account's current policy.
pub async fn get_policy(
    State(state): State<RelayState>,
    session: Session,
) -> ApiResult<Json<PolicyOut>> {
    let found = state
        .store()
        .recovery_policy(&session.account_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(PolicyOut {
        policy: hex(&found.0),
        sig: hex(&found.1),
        epoch: found.2 as u64,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutEnvelopeBody {
    /// Canonical CBOR of the AEAD envelope (hex).
    pub envelope: String,
    /// The policy epoch this envelope belongs to.
    pub epoch: u64,
}

/// `PUT /v1/recovery/envelope` — store the `k_rec` envelope (owner).
pub async fn put_envelope(
    State(state): State<RelayState>,
    session: Session,
    Json(body): Json<PutEnvelopeBody>,
) -> ApiResult<Response> {
    let envelope = hex_bytes_max(&body.envelope, BLOB_CAP)?;
    // The envelope must belong to the current policy epoch.
    let policy = state
        .store()
        .recovery_policy(&session.account_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if policy.2 as u64 != body.epoch {
        return Err(ApiError::Conflict);
    }
    let now = state.now()?;
    state
        .store()
        .put_recovery_envelope(
            &session.account_id,
            &envelope,
            body.epoch as i64,
            now.as_str(),
        )
        .await?;
    Ok(StatusCode::OK.into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareIn {
    /// 1..=3.
    pub share_index: u8,
    /// Hex guardian account id.
    pub guardian_account_id: String,
    /// Canonical CBOR of the sealed share (hex).
    pub sealed: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostSharesBody {
    /// The policy epoch these shares belong to.
    pub epoch: u64,
    /// Exactly three shares, one per policy guardian.
    pub shares: Vec<ShareIn>,
}

/// `POST /v1/recovery/shares` — replace the sealed shares (owner). The
/// guardians must match the current policy exactly.
pub async fn post_shares(
    State(state): State<RelayState>,
    session: Session,
    Json(body): Json<PostSharesBody>,
) -> ApiResult<Response> {
    let policy = state
        .store()
        .recovery_policy(&session.account_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let policy = RecoveryPolicy::from_cbor(&policy.0).map_err(|_| ApiError::InvalidRequest)?;
    if policy.recovery_epoch != body.epoch {
        return Err(ApiError::Conflict);
    }
    if body.shares.len() != 3 {
        return Err(ApiError::InvalidRequest);
    }
    let mut rows: Vec<(i64, Vec<u8>, Vec<u8>)> = Vec::with_capacity(3);
    for share in &body.shares {
        if !(1..=3).contains(&share.share_index) {
            return Err(ApiError::InvalidRequest);
        }
        let guardian = hex_id16(&share.guardian_account_id)?;
        if !policy.guardians.iter().any(|g| g.account_id == guardian) {
            return Err(ApiError::InvalidRequest);
        }
        let sealed = hex_bytes_max(&share.sealed, BLOB_CAP)?;
        rows.push((share.share_index as i64, guardian.to_vec(), sealed));
    }
    let now = state.now()?;
    state
        .store()
        .replace_recovery_shares(&session.account_id, body.epoch as i64, &rows, now.as_str())
        .await?;
    Ok(StatusCode::CREATED.into_response())
}

#[derive(Debug, Serialize)]
pub struct ShareOut {
    /// 1..=3.
    pub share_index: u8,
    /// Canonical CBOR of the sealed share (hex).
    pub sealed: String,
    /// The policy epoch.
    pub epoch: u64,
}

/// `GET /v1/recovery/share?owner=<hex>` — a guardian fetches its own sealed
/// share under the owner's account (the owner id comes from the recovery
/// request the guardian is approving).
pub async fn get_share(
    State(state): State<RelayState>,
    session: Session,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> ApiResult<Json<ShareOut>> {
    let owner_hex = params.get("owner").ok_or(ApiError::InvalidRequest)?;
    let owner = hex_id16(owner_hex)?;
    let found = state
        .store()
        .recovery_share_for_guardian(&owner, &session.account_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(ShareOut {
        share_index: found.0 as u8,
        sealed: hex(&found.1),
        epoch: found.2 as u64,
    }))
}

// ── requests (unauthenticated creation) ────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRequestBody {
    /// Hex account id being recovered.
    pub account_id: String,
    /// Canonical CBOR of the recovery request (hex).
    pub request: String,
}

#[derive(Debug, Serialize)]
pub struct CreateRequestOut {
    /// Hex request id.
    pub request_id: String,
    /// `open`.
    pub status: &'static str,
}

/// `POST /v1/recovery/request` — unauthenticated by necessity (R-1209):
/// per-IP and per-account rate limits, one active request per account, and the
/// same `202` shape for unknown accounts (no enumeration).
pub async fn create_request(
    State(state): State<RelayState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<CreateRequestBody>,
) -> ApiResult<Response> {
    let ip = client_ip(peer.ip(), &headers, &state.config().trusted_proxies);
    state
        .check_rate(
            "recovery-request-ip",
            &ip.to_string(),
            3600,
            state.config().recovery_request_per_ip_hour,
        )
        .await?;
    let account_id = hex_id16(&body.account_id)?;
    state
        .check_rate(
            "recovery-request-account",
            &hex(&account_id),
            3600,
            state.config().recovery_request_per_account_hour,
        )
        .await?;
    let request_bytes = hex_bytes_max(&body.request, BLOB_CAP)?;
    let request =
        RecoveryRequest::from_cbor(&request_bytes).map_err(|_| ApiError::InvalidRequest)?;
    if request.account_id != account_id {
        return Err(ApiError::InvalidRequest);
    }
    let now = state.now()?;
    let expires = Timestamp::from_unix_seconds(now.unix_seconds() + REQUEST_TTL_SECONDS)
        .map_err(|_| ApiError::Unavailable)?;
    // Unknown accounts get the same 202 and nothing is stored; an account with
    // an active request gets 409.
    let exists = state.store().account(&account_id).await?.is_some();
    if !exists {
        return Ok((
            StatusCode::ACCEPTED,
            Json(CreateRequestOut {
                request_id: hex(&request.request_id),
                status: "open",
            }),
        )
            .into_response());
    }
    let created = state
        .store()
        .create_recovery_request(
            &request.request_id,
            &account_id,
            &request_bytes,
            request.recovery_epoch as i64,
            72 * 3600,
            now.as_str(),
            expires.as_str(),
        )
        .await?;
    if !created {
        return Err(ApiError::Conflict);
    }
    Ok((
        StatusCode::ACCEPTED,
        Json(CreateRequestOut {
            request_id: hex(&request.request_id),
            status: "open",
        }),
    )
        .into_response())
}

#[derive(Debug, Serialize)]
pub struct RequestStatusOut {
    /// Hex request id.
    pub request_id: String,
    /// Hex account id.
    pub account_id: String,
    /// Device name (display only).
    pub device_name: String,
    /// Status: open|approved|completed|cancelled|expired.
    pub status: String,
    /// Approvals so far.
    pub approvals: u32,
    /// When the window started, if it did (ISO).
    pub window_started_at: Option<String>,
    /// Window length in seconds.
    pub window_seconds: u64,
    /// Policy epoch.
    pub recovery_epoch: u64,
    /// Created at (ISO).
    pub created_at: String,
}

/// `GET /v1/recovery/request/:id` — public request status (request ids are
/// random 128-bit, so this leaks nothing; the confirmation code is never stored).
pub async fn get_request(
    State(state): State<RelayState>,
    Path(request_hex): Path<String>,
) -> ApiResult<Json<RequestStatusOut>> {
    let request_id = hex_id16(&request_hex)?;
    let row = state
        .store()
        .recovery_request(&request_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let request = RecoveryRequest::from_cbor(&row.request).map_err(|_| ApiError::Unavailable)?;
    let approvals = state.store().recovery_approvals(&request_id).await?.len() as u32;
    Ok(Json(RequestStatusOut {
        request_id: hex(&request_id),
        account_id: hex(&row.account_id),
        device_name: request.device_name,
        status: row.status,
        approvals,
        window_started_at: row.window_started_at,
        window_seconds: row.window_seconds as u64,
        recovery_epoch: row.recovery_epoch as u64,
        created_at: request.created_at.as_str().to_string(),
    }))
}

// ── approvals (guardian, authenticated) ─────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveBody {
    /// Canonical CBOR of the approval (hex).
    pub approval: String,
}

#[derive(Debug, Serialize)]
pub struct ApproveOut {
    /// Total approvals on the request now.
    pub approvals: u32,
}

/// `POST /v1/recovery/request/:id/approve` — a guardian posts its approval.
/// The relay verifies structure, that the guardian is in the current policy,
/// and the approval signature against the guardian's account-record identity
/// key. It does NOT and cannot check the confirmation code — that gate lives in
/// the guardian's client (R-1201).
pub async fn approve(
    State(state): State<RelayState>,
    session: Session,
    Path(request_hex): Path<String>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(body): Json<ApproveBody>,
) -> ApiResult<Response> {
    let ip = client_ip(peer.ip(), &headers, &state.config().trusted_proxies);
    state
        .check_rate(
            "recovery-approve-ip",
            &ip.to_string(),
            3600,
            state.config().recovery_request_per_ip_hour,
        )
        .await?;
    let request_id = hex_id16(&request_hex)?;
    let approval_bytes = hex_bytes_max(&body.approval, BLOB_CAP)?;
    let (approval, _sig) =
        Approval::from_cbor(&approval_bytes).map_err(|_| ApiError::InvalidRequest)?;
    if approval.request_id != request_id {
        return Err(ApiError::InvalidRequest);
    }
    let row = state
        .store()
        .recovery_request(&request_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if row.status != "open" && row.status != "approved" {
        return Err(ApiError::Gone);
    }
    if approval.guardian_account_id != session.account_id {
        return Err(ApiError::Forbidden);
    }
    // The guardian must be in the account's current policy.
    let policy = state
        .store()
        .recovery_policy(&row.account_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let policy = RecoveryPolicy::from_cbor(&policy.0).map_err(|_| ApiError::InvalidRequest)?;
    let in_policy = policy.guardians.iter().any(|g| {
        g.account_id == approval.guardian_account_id
            && g.key_fingerprint == approval.guardian_key_fingerprint
    });
    if !in_policy || policy.recovery_epoch as i64 != row.recovery_epoch {
        return Err(ApiError::InvalidRequest);
    }
    // Verify the approval signature against the guardian's identity key from
    // its own account record.
    let guardian_key = account_identity_key(&state, &session.account_id).await?;
    let request = RecoveryRequest::from_cbor(&row.request).map_err(|_| ApiError::Unavailable)?;
    if request.recovery_epoch as i64 != row.recovery_epoch {
        return Err(ApiError::InvalidRequest);
    }
    // Rebuild the signed bytes: Approval::from_cbor already parsed sig; verify
    // against the guardian key over the canonical CBOR-without-sig.
    let digest = blake3::hash(
        &approval
            .to_cbor_without_sig()
            .map_err(|_| ApiError::InvalidRequest)?,
    );
    studge_core::crypto::signing::verify(&guardian_key, digest.as_bytes(), &approval.signature)
        .map_err(|_| ApiError::InvalidRequest)?;
    let now = state.now()?;
    let count = state
        .store()
        .add_recovery_approval(
            &request_id,
            &session.account_id,
            approval.share_index as i64,
            &approval_bytes,
            now.as_str(),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(ApproveOut {
            approvals: count as u32,
        }),
    )
        .into_response())
}

#[derive(Debug, Serialize)]
pub struct ApprovalsOut {
    /// Canonical CBOR approvals (hex), one per guardian.
    pub approvals: Vec<String>,
}

/// `GET /v1/recovery/request/:id/approvals` — the requester fetches approvals.
/// The relay releases them ONLY after the cancellation window ended and no
/// valid cancellation exists (SPEC §10.3; the relay is the time lock, R-1202).
pub async fn get_approvals(
    State(state): State<RelayState>,
    Path(request_hex): Path<String>,
) -> ApiResult<Response> {
    let request_id = hex_id16(&request_hex)?;
    let row = state
        .store()
        .recovery_request(&request_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if row.status == "cancelled" {
        return Err(ApiError::Gone);
    }
    if row.status != "approved" {
        return Err(ApiError::Forbidden);
    }
    let now = state.now()?;
    let started = row.window_started_at.ok_or(ApiError::Forbidden)?;
    let started_ts = Timestamp::parse(&started).map_err(|_| ApiError::Unavailable)?;
    if now.unix_seconds() < started_ts.unix_seconds() + row.window_seconds {
        return Err(ApiError::Forbidden);
    }
    let approvals = state.store().recovery_approvals(&request_id).await?;
    Ok(Json(ApprovalsOut {
        approvals: approvals.iter().map(|a| hex(&a.approval)).collect(),
    })
    .into_response())
}

// ── cancel / pending (owner devices) ────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelBody {
    /// Canonical CBOR of the signed cancellation (hex).
    pub cancellation: String,
}

/// `POST /v1/recovery/request/:id/cancel` — owner device cancels. The
/// cancellation signature is verified against the account identity key; the
/// relay MUST honour it (SPEC §10.3).
pub async fn cancel(
    State(state): State<RelayState>,
    session: Session,
    Path(request_hex): Path<String>,
    Json(body): Json<CancelBody>,
) -> ApiResult<Response> {
    let request_id = hex_id16(&request_hex)?;
    let cancellation_bytes = hex_bytes_max(&body.cancellation, BLOB_CAP)?;
    let row = state
        .store()
        .recovery_request(&request_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if row.account_id != session.account_id {
        return Err(ApiError::Forbidden);
    }
    // Parse and verify the cancellation against the owner identity key.
    let cancellation = parse_cancellation(&cancellation_bytes)?;
    if cancellation.request_id != request_id {
        return Err(ApiError::InvalidRequest);
    }
    let owner_key = account_identity_key(&state, &session.account_id).await?;
    cancellation
        .verify(&owner_key)
        .map_err(|_| ApiError::InvalidRequest)?;
    let now = state.now()?;
    state
        .store()
        .cancel_recovery_request(&request_id, &cancellation_bytes, now.as_str())
        .await?;
    Ok(StatusCode::OK.into_response())
}

fn parse_cancellation(bytes: &[u8]) -> Result<Cancellation, ApiError> {
    // Cancellation has no from_cbor in core yet; parse via the map directly is
    // not enough (needs all fields) — use a full struct parse:
    let entries = studge_core::cbor::parse_map(bytes).map_err(|_| ApiError::InvalidRequest)?;
    let mut account_id = None;
    let mut request_id = None;
    let mut created_at = None;
    let mut signature = None;
    for (key, val) in &entries {
        match key.as_str() {
            "account_id" => {
                account_id =
                    studge_core::cbor::as_id16(val).map_err(|_| ApiError::InvalidRequest)?
            }
            "request_id" => {
                request_id =
                    studge_core::cbor::as_id16(val).map_err(|_| ApiError::InvalidRequest)?
            }
            "created_at" => {
                created_at = Some(
                    Timestamp::parse(
                        studge_core::cbor::as_text(val).map_err(|_| ApiError::InvalidRequest)?,
                    )
                    .map_err(|_| ApiError::InvalidRequest)?,
                )
            }
            "signature" => {
                signature =
                    Some(studge_core::cbor::as_bytes(val).map_err(|_| ApiError::InvalidRequest)?)
            }
            _ => {}
        }
    }
    let sig = signature.ok_or(ApiError::InvalidRequest)?;
    if sig.len() != 64 {
        return Err(ApiError::InvalidRequest);
    }
    let mut s = [0u8; 64];
    s.copy_from_slice(sig);
    Ok(Cancellation {
        account_id: account_id.ok_or(ApiError::InvalidRequest)?,
        request_id: request_id.ok_or(ApiError::InvalidRequest)?,
        created_at: created_at.ok_or(ApiError::InvalidRequest)?,
        signature: s,
    })
}

/// `GET /v1/recovery/pending` — the account's active request, checked by every
/// client on unlock and on every sync (R-0111 notification path).
pub async fn pending(State(state): State<RelayState>, session: Session) -> ApiResult<Response> {
    let row = state
        .store()
        .recovery_pending_for_account(&session.account_id)
        .await?;
    match row {
        None => Ok(StatusCode::NOT_FOUND.into_response()),
        Some(row) => {
            let request =
                RecoveryRequest::from_cbor(&row.request).map_err(|_| ApiError::Unavailable)?;
            let approvals = state
                .store()
                .recovery_approvals(&row.request_id)
                .await?
                .len() as u32;
            Ok((
                StatusCode::OK,
                Json(RequestStatusOut {
                    request_id: hex(&row.request_id),
                    account_id: hex(&row.account_id),
                    device_name: request.device_name,
                    status: row.status,
                    approvals,
                    window_started_at: row.window_started_at,
                    window_seconds: row.window_seconds as u64,
                    recovery_epoch: row.recovery_epoch as u64,
                    created_at: request.created_at.as_str().to_string(),
                }),
            )
                .into_response())
        }
    }
}

// ── router ──────────────────────────────────────────────────────────────────

/// The recovery routes.
pub fn routes() -> Router<RelayState> {
    Router::new()
        .route("/v1/recovery/policy", axum::routing::put(put_policy))
        .route("/v1/recovery/policy", axum::routing::get(get_policy))
        .route("/v1/recovery/envelope", axum::routing::put(put_envelope))
        .route("/v1/recovery/shares", axum::routing::post(post_shares))
        .route("/v1/recovery/share", axum::routing::get(get_share))
        .route("/v1/recovery/request", axum::routing::post(create_request))
        .route("/v1/recovery/request/{id}", axum::routing::get(get_request))
        .route(
            "/v1/recovery/request/{id}/approve",
            axum::routing::post(approve),
        )
        .route(
            "/v1/recovery/request/{id}/approvals",
            axum::routing::get(get_approvals),
        )
        .route(
            "/v1/recovery/request/{id}/cancel",
            axum::routing::post(cancel),
        )
        .route("/v1/recovery/pending", axum::routing::get(pending))
}

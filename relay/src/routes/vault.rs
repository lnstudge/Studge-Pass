//! Vault endpoints (SPEC §7.4): append-only ops and compare-and-swap heads.
//!
//! The relay validates structure, sizes and ownership; it never verifies op
//! signatures or interprets payloads (§7.6). Op bytes are stored exactly as
//! received.

use crate::error::{ApiError, ApiResult};
use crate::extract::{hex_hash32, hex_id16, parse_ops, Session};
use crate::routes::shared::hex;
use crate::state::RelayState;
use crate::store::OpRow;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use studge_core::oplog::head::VaultHead;

/// The size cap for one stored op: a 1 MiB payload plus header and envelope
/// overhead (SPEC §6.11, §7.7).
pub const MAX_OP_BODY_BYTES: usize = 1024 * 1024 + 4096;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpsQuery {
    /// Page size, at most 1000.
    pub limit: Option<usize>,
    /// The last returned op hash, hex.
    pub since: Option<String>,
}

/// `POST /v1/vaults/:vault_id/ops` — append a batch of ops (CBOR body).
pub async fn push_ops(
    State(state): State<RelayState>,
    session: Session,
    Path(vault_hex): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let vault_id = hex_id16(&vault_hex)?;
    require_media_type(&headers, "application/cbor")?;

    // SPEC §7.7: pushes are limited per account per minute, before any work.
    let identity = hex(&session.account_id);
    state
        .check_rate(
            "push-account",
            &identity,
            60,
            state.config().push_per_account_minute,
        )
        .await?;

    // SPEC §7.4 + §7.8: a vault id belongs to exactly one account (R-0601). A
    // vault owned by someone else answers the same 404 as a vault that does not
    // exist, and nothing is written.
    require_vault_available(&state, &session, &vault_id).await?;
    // Phase 11 (D-1104): members push under the owner's account id.
    let effective_account = resolve_effective_account(&state, &session, &vault_id).await?;

    let ops = parse_ops(&body, state.config().max_ops_per_push)?;

    // Quota: the stored bytes of the vault's owner account must stay under the
    // limit (shared vaults bill the owner).
    let incoming: i64 = ops.iter().map(|op| op.body.len() as i64).sum();
    let used = state
        .store()
        .account_storage_bytes(&effective_account)
        .await?;
    if used + incoming > state.config().storage_quota_bytes {
        tracing::warn!("storage quota exceeded");
        return Err(ApiError::QuotaExceeded);
    }

    // SPEC §7.7: at most 100 vaults per account. A brand-new vault id counts
    // against the cap; re-pushing to an already-owned vault does not.
    if state.store().vault_owner(&vault_id).await?.is_none()
        && state.store().vault_count(&session.account_id).await? >= 100
    {
        tracing::warn!("vault quota exceeded");
        return Err(ApiError::QuotaExceeded);
    }

    // Idempotency (SPEC §7.4): the same bytes for the same (vault, op_id) are
    // accepted silently; different bytes under the same op_id are a conflict.
    // The lookup is scoped to this account, so another account's op ids never
    // answer here (R-0601).
    let mut accepted = 0usize;
    let mut rejected: Vec<(String, &'static str)> = Vec::new();
    let mut rows: Vec<OpRow> = Vec::new();
    let mut max_lamport = 0i64;
    for op in ops {
        if op.body.len() > MAX_OP_BODY_BYTES {
            rejected.push((op.op_id, "too_large"));
            continue;
        }
        match state
            .store()
            .op_hash_for_id(&effective_account, &vault_id, &hex_to_bytes(&op.op_id)?)
            .await?
        {
            Some(existing) if existing == hex_to_bytes(&op.op_hash)? => {
                accepted += 1;
            }
            Some(_) => {
                return Err(ApiError::Conflict);
            }
            None => {
                max_lamport = max_lamport.max(op.lamport);
                rows.push(OpRow {
                    op_hash: hex_to_bytes(&op.op_hash)?,
                    op_id: hex_to_bytes(&op.op_id)?,
                    lamport: op.lamport,
                    body: op.body.clone(),
                    size: op.body.len() as i64,
                    device_id: op.device_id,
                    kind: op.kind,
                    item_id: op.item_id,
                });
            }
        }
    }
    // The authoritative ownership check, in the same store call that creates
    // the row: a racing push from another account cannot slip between the check
    // above and this insert, and the account that loses writes nothing. Only
    // the first push of a brand-new vault claims it; members write under the
    // owner's account id (D-1104).
    if state.store().vault_owner(&vault_id).await?.is_none()
        && !state
            .store()
            .claim_vault(&session.account_id, &vault_id)
            .await?
    {
        return Err(ApiError::NotFound);
    }
    if !rows.is_empty() {
        let inserted = state
            .store()
            .insert_ops(
                &effective_account,
                &vault_id,
                &rows,
                max_lamport,
                state.now()?.as_str(),
            )
            .await?;
        accepted += inserted;
    }
    let vault = state
        .store()
        .vault(&effective_account, &vault_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(json!({
        "accepted": accepted,
        "rejected": rejected.into_iter().map(|(op_id, reason)| json!({
            "op_id": op_id,
            "reason": reason,
        })).collect::<Vec<_>>(),
        "head": vault.head_hash.as_ref().map(|hash| hex(hash)).unwrap_or_default(),
    }))
    .into_response())
}

/// `GET /v1/vaults/:vault_id/ops?since=<hash>&limit=<n>` — CBOR map
/// `{"ops": [...]}` plus a `next-cursor` header whenever more rows remain.
///
/// Pages are bounded by op count AND by encoded bytes
/// (`config.max_fetch_page_bytes`), so a page of near-maximum-size ops
/// still fits under a client's response cap. A page always carries at
/// least one op — even one that alone exceeds the byte budget — otherwise
/// a large op could never be pulled. `next-cursor` is the hash of the last
/// op on the page and is sent whenever rows remain after it, not only when
/// the page is full.
pub async fn fetch_ops(
    State(state): State<RelayState>,
    session: Session,
    Path(vault_hex): Path<String>,
    Query(query): Query<OpsQuery>,
) -> ApiResult<Response> {
    let vault_id = hex_id16(&vault_hex)?;
    require_vault(&state, &session, &vault_id).await?;
    // Shared vaults read under the owner's account id (D-1104).
    let effective_account = resolve_effective_account(&state, &session, &vault_id).await?;
    let identity = hex(&session.account_id);
    state
        .check_rate(
            "read-account",
            &identity,
            60,
            state.config().read_per_account_minute,
        )
        .await?;

    let limit = query.limit.unwrap_or(100).clamp(1, 1000) as i64;
    let cursor = match query.since.as_deref() {
        None => None,
        Some(hash_hex) => {
            let hash = hex_hash32(hash_hex)?;
            let position = state
                .store()
                .op_position(&effective_account, &vault_id, &hash)
                .await?
                .ok_or(ApiError::InvalidRequest)?;
            Some(position)
        }
    };
    // Fetch one extra row to know whether more remain after this page.
    let rows = state
        .store()
        .ops_after(&effective_account, &vault_id, cursor, limit + 1)
        .await?;
    // Contiguous prefix that fits the count and byte budgets; the first row
    // is always included even when it alone exceeds the byte budget.
    let budget = state.config().max_fetch_page_bytes;
    let mut page_bytes = 0usize;
    let mut included = 0usize;
    for row in &rows {
        if included as i64 >= limit {
            break;
        }
        let row_bytes = row.body.len() + 16; // CBOR byte-string header slack
        if included > 0 && page_bytes + row_bytes > budget {
            break;
        }
        page_bytes += row_bytes;
        included += 1;
    }
    let page = &rows[..included];
    let mut body = Vec::new();
    // A CBOR map with exactly one key, "ops", whose value is an array of the
    // stored op bytes, exactly as they arrived.
    use ciborium::value::Value;
    use studge_core::cbor::{bytes as cbor_bytes, text as cbor_text};
    use studge_core::crypto::aad::{canonical_bytes, canonical_map};
    let items: Vec<Value> = page.iter().map(|row| cbor_bytes(&row.body)).collect();
    let array = Value::Array(items);
    body.extend_from_slice(&canonical_bytes(&canonical_map(vec![("ops", array)]))?);
    let _ = cbor_text;

    let mut response = (StatusCode::OK, body).into_response();
    response.headers_mut().insert(
        "content-type",
        "application/cbor"
            .parse()
            .map_err(|_| ApiError::Unavailable)?,
    );
    // next-cursor whenever rows remain after this page — not only when the
    // page is full — so a client never mistakes a byte-bounded page for the
    // end of the list.
    if included < rows.len() {
        if let Some(last) = page.last() {
            response.headers_mut().insert(
                "next-cursor",
                hex(&last.op_hash)
                    .parse()
                    .map_err(|_| ApiError::Unavailable)?,
            );
        }
    }
    Ok(response)
}

/// `GET /v1/vaults/:vault_id/head`.
pub async fn get_head(
    State(state): State<RelayState>,
    session: Session,
    Path(vault_hex): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let vault_id = hex_id16(&vault_hex)?;
    require_vault(&state, &session, &vault_id).await?;
    let effective_account = resolve_effective_account(&state, &session, &vault_id).await?;
    let vault = state
        .store()
        .vault(&effective_account, &vault_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    match (vault.head, vault.head_hash) {
        (Some(head), Some(head_hash)) => Ok(Json(json!({
            // Agreed encoding (S1): the head travels as base64 text in the
            // JSON string, which is what HttpRelayTransport expects.
            "head": studge_core::codec::base64_encode(&head),
            "head_hash": hex(&head_hash),
        }))),
        _ => Err(ApiError::NotFound),
    }
}

/// `PUT /v1/vaults/:vault_id/head` with `If-Match: <head_hash>` (`*` for the
/// first head). A mismatch is `409` and the client re-reads (SPEC §6.8–6.9).
pub async fn put_head(
    State(state): State<RelayState>,
    session: Session,
    Path(vault_hex): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    let vault_id = hex_id16(&vault_hex)?;
    require_vault(&state, &session, &vault_id).await?;
    let effective_account = resolve_effective_account(&state, &session, &vault_id).await?;
    require_media_type(&headers, "application/cbor")?;

    // SPEC §6.11: a head is at most 16 KiB.
    if body.len() > 16 * 1024 {
        return Err(ApiError::TooLarge);
    }
    let head = VaultHead::from_cbor(&body).map_err(|_| ApiError::InvalidRequest)?;
    if head.vault_id() != &vault_id {
        return Err(ApiError::InvalidRequest);
    }
    let head_hash = head.hash().map_err(|_| ApiError::InvalidRequest)?;

    let expected = match headers
        .get("if-match")
        .and_then(|value| value.to_str().ok())
    {
        None => return Err(ApiError::InvalidRequest),
        Some("*") => None,
        Some(hash_hex) => Some(hex_hash32(hash_hex)?),
    };
    let swapped = state
        .store()
        .compare_and_swap_head(
            &effective_account,
            &vault_id,
            expected.as_ref().map(|h| h.as_ref()),
            &body,
            &head_hash,
        )
        .await?;
    if !swapped {
        return Err(ApiError::Conflict);
    }
    Ok((
        StatusCode::OK,
        Json(json!({
            "head_hash": hex(&head_hash),
            "op_count": head.op_count(),
            "lamport_max": head.lamport_max(),
        })),
    ))
}

/// The account whose row space a vault op stream lives in: the owner
/// (D-1104), or the session account for a brand-new vault.
async fn resolve_effective_account(
    state: &RelayState,
    session: &Session,
    vault_id: &[u8; 16],
) -> Result<[u8; 16], ApiError> {
    match state.store().vault_owner(vault_id).await? {
        Some(owner) => {
            let mut id = [0u8; 16];
            id.copy_from_slice(&owner);
            Ok(id)
        }
        None => Ok(session.account_id),
    }
}

async fn require_vault(
    state: &RelayState,
    session: &Session,
    vault_id: &[u8; 16],
) -> Result<(), ApiError> {
    // §7.8: 404 covers both "no such vault" and "not accessible to you" — the
    // vault must exist and the session must be its owner or a listed member
    // (D-1104; the member list is access control only, never membership
    // truth — clients derive that from verified ops).
    if state
        .store()
        .vault_access(&session.account_id, vault_id)
        .await?
    {
        Ok(())
    } else {
        Err(ApiError::NotFound)
    }
}

/// Refuses a vault id that already belongs to another account, with the same
/// `404` the relay uses for a vault that does not exist (SPEC §7.8, R-0601).
async fn require_vault_available(
    state: &RelayState,
    session: &Session,
    vault_id: &[u8; 16],
) -> Result<(), ApiError> {
    // A brand-new vault id may be claimed by this session; an existing one must
    // be accessible to it (owner or listed member, D-1104). Both failure shapes
    // answer 404 (SPEC §7.8, R-0601).
    match state.store().vault_owner(vault_id).await? {
        Some(_) => require_vault(state, session, vault_id).await,
        None => Ok(()),
    }
}

fn require_media_type(headers: &HeaderMap, expected: &str) -> Result<(), ApiError> {
    let media = headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .ok_or(ApiError::InvalidRequest)?;
    if media.split(';').next().map(|part| part.trim()) == Some(expected) {
        Ok(())
    } else {
        Err(ApiError::InvalidRequest)
    }
}

fn hex_to_bytes(value: &str) -> Result<Vec<u8>, ApiError> {
    if !value.len().is_multiple_of(2) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ApiError::InvalidRequest);
    }
    (0..value.len() / 2)
        .map(|index| {
            u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
                .map_err(|_| ApiError::InvalidRequest)
        })
        .collect()
}

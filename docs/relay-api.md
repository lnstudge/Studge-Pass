# Studge Pass relay API (v1)

> Reference for `studge-relay` as implemented in Phase 4. The relay is **treated
> as an attacker**: it stores only ciphertext, public metadata and OPAQUE records.
> See SPEC §7 and `docs/THREAT_MODEL.md` for the security properties.

## Contents

1. [Transport and conventions](#1-transport-and-conventions)
2. [Authentication](#2-authentication)
3. [Error model](#3-error-model)
4. [Rate limits and quotas](#4-rate-limits-and-quotas)
5. [Registration](#5-registration)
6. [Login and sessions](#6-login-and-sessions)
7. [Account](#7-account)
8. [Devices](#8-devices)
9. [Vaults — operations](#9-vaults--operations)
10. [Vaults — heads](#10-vaults--heads)
11. [Health](#11-health)
12. [Recovery and emergency access (Phase 12, SPEC §10)](#12-recovery-and-emergency-access-phase-12-spec-10)
13. [curl / PowerShell examples](#13-curl--powershell-examples)

---

## 1. Transport and conventions

| Property | Value |
| --- | --- |
| TLS | TLS 1.3 preferred, 1.2 minimum (terminate at a reverse proxy; see [Caddy example](#caddy-example)) |
| Default listen | `127.0.0.1:8787` (loopback only; put Caddy in front for the public internet) |
| Versioned prefix | All endpoints live under `/v1`. |
| JSON bodies | `application/json; charset=utf-8`; parsed strictly with unknown fields rejected. |
| CBOR bodies | `application/cbor` for op arrays and vault heads. |
| Binary fields in JSON | Base64 (standard alphabet, padding) for OPAQUE blobs; hex for ids and hashes. |
| Request body cap | 8 MiB default (`limits.max_body_bytes`), enforced both at the service layer and via axum's `DefaultBodyLimit` (without the latter, the extractor's 2 MiB default silently overrode the configuration — fixed 2026-12-24). |
| Request timeout | 30 s (configurable; enforced even for long-running handlers). |
| Unknown path/method | `404 {"error":"not_found"}` — same shape as every error. |
| Security headers | `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'none'`. |

---

## 2. Authentication

Send `Authorization: Bearer <token>` on every authenticated endpoint.

- `token` is 64 lowercase hex characters (32 random bytes from OsRng, returned once at login).
- The relay stores only `SHA-256(token)` and compares in constant time.
- Tokens expire 24 hours after creation.
- A token for a revoked device is rejected and deleted immediately.
- A token for a tombstoned account is rejected with `403 forbidden`.

Omitting the header, sending an unrecognisable header, or sending an expired or revoked token all
return `401 {"error":"unauthorized"}`. No message distinguishes these cases.

---

## 3. Error model

Every error response is `{"error": "<code>"}` — one field, no stack traces, no
request ids, no account identifiers echoed.

| HTTP status | `error` string | When |
| --- | --- | --- |
| 400 | `invalid_request` | Malformed input: unknown field, bad hex/base64, wrong media type, out-of-range value, missing required field. |
| 401 | `unauthorized` | Missing/bad/expired/revoked token, or wrong OPAQUE credentials. |
| 403 | `forbidden` | Authenticated but blocked: the account has been tombstoned. |
| 404 | `not_found` | No such path, vault not found, or vault belongs to another account (intentionally indistinguishable). |
| 409 | `conflict` | Duplicate `(vault_id, op_id)` with different bytes, head CAS mismatch, duplicate `account_id`. |
| 413 | `too_large` | Body over the per-endpoint cap (head > 16 KiB, op body > 1 MiB). |
| 429 | `rate_limited` | Exceeded a per-IP or per-account rate limit. Includes `Retry-After: <seconds>`. |
| 507 | `quota_exceeded` | Account's total storage would exceed the configured limit (default 100 MiB). |
| 503 | `unavailable` | Database or system call failed; retry with back-off. |

---

## 4. Rate limits and quotas

All limits are checked before any expensive work and logged without request content.

| Limit | Default | Config key |
| --- | --- | --- |
| Registrations per IP per hour | 5 | `register_per_ip_hour` |
| Login attempts per account per hour | 10 | `login_per_account_hour` |
| Login attempts per IP per hour | 60 | `login_per_ip_hour` |
| Op pushes per account per minute | 60 | `push_per_account_minute` |
| Reads per account per minute | 300 | `read_per_account_minute` |
| Ops per push request | 100 | `max_ops_per_push` |
| Storage per account | 100 MiB | `storage_quota_bytes` |
| Op body | 1 MiB + 4 KiB (overhead) | (fixed) |
| Vault head | 16 KiB | (fixed) |
| Recovery-request creation per IP per hour | 10 | `recovery_request_per_ip_hour` |
| Recovery-request creation per account per hour | 5 | `recovery_request_per_account_hour` |
| Recovery blobs (policy/envelope/share/approval/cancel/grant) | 16 KiB each | (fixed) |

Rate counters use a fixed window (one bucket per `floor(unix_seconds / window)`) and reset
automatically. Quota is total stored-byte usage; deleting the account clears it.

---

## 5. Registration

Registration is a two-message OPAQUE flow (SPEC §7.2). The client generates
`account_id`, `account_salt`, the Account Key and identity keys locally; none of them
reach the relay in the clear.

### `POST /v1/register/start`

**No auth required.** Rate-limited by IP.

**Request** `application/json`:
```json
{
  "account_id": "<32 hex chars — 16-byte UUID>",
  "registration_request": "<base64 — OPAQUE RegistrationRequest>"
}
```

**Response `200`** `application/json`:
```json
{
  "registration_response": "<base64 — OPAQUE RegistrationResponse>"
}
```

**Errors:** `400 invalid_request` (bad fields), `429 rate_limited`.

> The relay does **not** check whether the account exists; the response is identical
> for a new and an existing `account_id`. Account existence is only revealed at `/finish`.

---

### `POST /v1/register/finish`

**No auth required.**

**Request** `application/json`:
```json
{
  "account_id": "<32 hex>",
  "registration_upload": "<base64 — OPAQUE RegistrationUpload>",
  "account_record": {
    "account_id": "<32 hex>",
    "account_salt": "<32 hex — 16-byte random>",
    "kdf": { "version": 1, "m": 65536, "t": 3, "p": 1 },
    "ak_envelope": "<base64 — AEAD-encrypted Account Key>",
    "bundle_envelope": "<base64 — AEAD-encrypted key bundle>",
    "identity_keys": {
      "ed25519": "<64 hex — 32-byte public key>",
      "x25519": "<64 hex — 32-byte public key>",
      "mlkem768": "<2368 hex — 1184-byte encapsulation key>"
    },
    "version": 1
  },
  "first_device": {
    "device_id": "<32 hex>",
    "device_pubkey": "<64 hex — Ed25519 device public key>",
    "certificate": "<base64 — DeviceCertificate CBOR>"
  }
}
```

**Validation rules:**
- `account_id` in body and in `account_record` must agree.
- `kdf.m ≥ 65536`, `kdf.t ≥ 3`, `kdf.p ≥ 1`, `kdf.version = 1`.
- `account_record.version = 1`.
- The device certificate must verify against `identity_keys.ed25519`; `device_pubkey`
  and `device_id` in the certificate must match `first_device`.

**Response `201`** `application/json`:
```json
{ "account_id": "<32 hex>" }
```

**Errors:** `400 invalid_request`, `409 conflict` (duplicate `account_id` — for an
existing account the body MUST additionally carry `recovery_proof`: a hex CBOR
`RecoveryCompletion` signed by the account identity key for a completed,
uncancelled recovery request; without it the relay answers `409`, with a
malformed or unbacked proof `400`/`403`, and success replaces the OPAQUE
credentials and revokes all sessions — SPEC §10.9, R-1210).

Optional field: `"recovery_proof": "<hex — CBOR RecoveryCompletion>"` (existing accounts only).

---

## 6. Login and sessions

Two-message OPAQUE login (SPEC §7.3). An unknown or tombstoned account receives a
dummy exchange: response shape and timing are identical; only `/finish` fails (SPEC D-0113).

### `POST /v1/login/start`

**No auth required.** Rate-limited by account id and IP.

**Request** `application/json`:
```json
{
  "account_id": "<32 hex>",
  "device_id": "<32 hex>",
  "credential_request": "<base64 — OPAQUE CredentialRequest>"
}
```

**Response `200`** `application/json`:
```json
{ "credential_response": "<base64 — OPAQUE CredentialResponse>" }
```

**Errors:** `400 invalid_request`, `429 rate_limited`.

---

### `POST /v1/login/finish`

**No auth required.**

**Request** `application/json`:
```json
{
  "account_id": "<32 hex>",
  "device_id": "<32 hex>",
  "credential_finalization": "<base64 — OPAQUE CredentialFinalization>"
}
```

**Response `200`** `application/json`:
```json
{
  "token": "<64 lowercase hex — 32 random bytes, returned once>",
  "expires_at": "2026-11-07T04:00:00Z"
}
```

**Errors:** `400 invalid_request`, `401 unauthorized` (wrong password, unknown account,
replayed finalization, revoked device — all identical).

---

### `DELETE /v1/sessions/current`

**Auth required.** Revokes the caller's own session immediately (SPEC D-0112).

**Response `204`** (no body).

---

## 7. Account

### `GET /v1/account`

**Auth required.** Returns the stored account record exactly as it was written.

**Response `200`** `application/json`: the full `account_record` object (same shape as
the `account_record` field in `/register/finish`).

---

### `PUT /v1/account`

**Auth required.** Replaces the account record (password change, KDF upgrade, new
key bundle). Uses optimistic concurrency: the client reads the version from the current
record and sends it as `If-Match`.

**Request** `application/json`:
```json
{
  "account_record": { ...full account record... }
}
```

**Headers:** `If-Match: <version>` — the `version` field from the current record (integer).

**Response `200`** (no body on success).

**Errors:** `400 invalid_request`, `409 conflict` (version mismatch — re-read and retry).

---

### `DELETE /v1/account`

**Auth required.** Tombstones the account; all rows are purged within 24 hours.

**Request** `application/json`:
```json
{ "confirmation": "delete" }
```

The literal string `"delete"` is required to prevent accidental deletion.

**Response `202`** (no body; deletion is asynchronous).

---

## 8. Devices

### `POST /v1/devices`

**Auth required.** Certifies a new device. The relay verifies the certificate against
the account's pinned identity key and that the enrolment proof binds to this account
and device (SPEC §4.7, D-0107).

**Request** `application/json`:
```json
{
  "certificate": "<base64 — DeviceCertificate CBOR>",
  "device_pubkey": "<64 hex — Ed25519 device public key>",
  "enrolment_proof": "<base64 — EnrolmentProof CBOR>"
}
```

**Response `201`** `application/json`:
```json
{ "device_id": "<32 hex>" }
```

**Errors:** `400 invalid_request` (bad certificate or proof), `409 conflict` (device
id already registered).

---

### `DELETE /v1/devices/{device_id}`

**Auth required.** Revokes a device. The caller must send a signed revocation record
(SPEC §4.8). The relay verifies the record's structure and that the signer is the
account's identity key, then marks the device revoked and deletes its sessions.

A device may revoke itself ("sign out everywhere else").

**Request** `application/json`:
```json
{ "revocation_record": "<base64 — DeviceRevocation CBOR>" }
```

**Response `200`** (no body).

**Errors:** `400 invalid_request` (bad revocation record).

---

## 9. Vaults — operations

### `POST /v1/vaults/{vault_id}/ops`

**Auth required.** Appends a batch of ops. Rate-limited per account.

**Request** `application/cbor`: a CBOR array of at most 100 stored-op byte strings.

Each op is validated: canonical CBOR, exact field set, `parents ≤ 16`, parents sorted
and unique, `lamport ≥ 1`, `created_at` not more than 24 h in the future of server
time (SPEC §7.6; the past limit was removed on 2026-12-24 so long-offline devices
can upload old ops). Op bytes are stored exactly as received; the relay does not
re-encode them.

**Idempotency:** re-sending the same bytes for an existing `(vault_id, op_id)` is
silently accepted. Re-sending different bytes under the same `op_id` is `409`.

**Response `200`** `application/json`:
```json
{
  "accepted": 12,
  "rejected": [
    { "op_id": "<64 hex>", "reason": "too_large" }
  ],
  "head": "<64 hex — current head hash, or empty string if none>"
}
```

**Errors:** `400 invalid_request`, `409 conflict`, `413 too_large`, `429 rate_limited`,
`507 quota_exceeded`.

---

### `GET /v1/vaults/{vault_id}/ops`

**Auth required.** Fetches ops ordered by `(lamport, op_hash)` (parents before
children, since a parent always has a strictly smaller lamport). The cursor is a
position in that order, not an insertion position: an op that arrives late with
a low lamport sorts before a cursor that has passed it, and clients detect the
gap via the head check and re-fetch from the beginning.

**Query parameters:**

| Parameter | Default | Notes |
| --- | --- | --- |
| `limit` | 100 | Clamped to 1–1000. |
| `since` | — | The last `op_hash` returned in a previous page (64 hex chars). |

**Response `200`** `application/cbor`: a CBOR map `{"ops": [<op bytes>, …]}`.

Pages are bounded by op count (`limit`) AND by encoded bytes
(`limits.max_fetch_page_bytes`, default 7 MiB, validated to at most 8 MiB so a page always
fits under the reference client's 8 MiB response cap). A page always carries at least one
op, even one that alone exceeds the byte budget.

When more ops follow, the response includes `Next-Cursor: <op_hash hex>` — the hash of the
last op on the page — whenever rows remain, not only when the page is full. Re-fetch with
`since=<that hash>`. If `since` references an unknown hash, the relay returns `400`.

A client that loses its cursor may re-fetch from the beginning and re-verify; correctness
never depends on the cursor.

---

## 10. Vaults — heads

### `GET /v1/vaults/{vault_id}/head`

**Auth required.** Returns the current vault head.

**Response `200`** `application/json`:
```json
{
  "head": "<base64 — VaultHead CBOR bytes>",
  "head_hash": "<64 hex — BLAKE3 of the head>"
}
```

**Errors:** `404 not_found` (no vault or vault has no head yet).

---

### `PUT /v1/vaults/{vault_id}/head`

**Auth required.** Compare-and-swap the vault head. This is a **lost-update guard**,
not a security control (SPEC §6.8).

**Request** `application/cbor`: the new `VaultHead` CBOR bytes.

**Headers:** `If-Match: <head_hash hex>` — the hex hash of the head being replaced.
Use `*` for the very first head. Omitting `If-Match` is `400`.

**Response `200`** `application/json`:
```json
{
  "head_hash": "<64 hex>",
  "op_count": 42,
  "lamport_max": 55
}
```

**Errors:** `400 invalid_request`, `409 conflict` (head hash mismatch — re-read the
current head and retry).

---

## 11. Health

### `GET /health`

**No auth.** Always reachable, even when auth middleware rejects other requests.

**Response `200`** `application/json`:
```json
{ "status": "ok", "version": "0.1.0" }
```

---

## 12. Recovery and emergency access (Phase 12, SPEC §10)

The relay stores only opaque sealed/signed blobs here. It never sees a recovery
pad, the Recovery Key `S`, a confirmation code, a request private key or a
vault key in the clear (D-1201..D-1206).

### `PUT /v1/recovery/policy`
**Token required (owner).** Body: `{ "account_id": "<32 hex>", "policy": "<hex CBOR>", "sig": "<128 hex>" }`.
The policy signature is verified against the account-record identity key; a
lower-or-equal `recovery_epoch` than the stored one is refused (`409`). → `200`.

### `GET /v1/recovery/policy`
**Token required.** → `200 { "policy": "<hex>", "sig": "<hex>", "epoch": n }`, `404` when none.

### `PUT /v1/recovery/envelope`
**Token required (owner).** Body: `{ "envelope": "<hex CBOR AEAD envelope>", "epoch": n }`;
`epoch` must equal the current policy epoch (`409` otherwise). → `200`.

### `POST /v1/recovery/shares`
**Token required (owner).** Body: `{ "epoch": n, "shares": [ { "share_index": 1..3,
"guardian_account_id": "<32 hex>", "sealed": "<hex CBOR>" } x3 ] }`; guardians must
match the current policy exactly. → `201`.

### `GET /v1/recovery/share?owner=<32 hex>`
**Token required (guardian).** Returns this guardian's sealed share for the owner's
account: `200 { "share_index": n, "sealed": "<hex>", "epoch": n }`.

### `POST /v1/recovery/request`
**No auth** (the new device has none — R-1209): per-IP and per-account rate limits,
at most one active request per account, and the **same `202` shape for unknown
accounts** (no enumeration, nothing stored). Body: `{ "account_id": "<32 hex>",
"request": "<hex CBOR RecoveryRequest>" }` → `202 { "request_id": "<32 hex>", "status": "open" }`;
`409` when the account already has an active request; `429` when rate-limited.
Requests expire after 7 days (sweeper).

### `GET /v1/recovery/request/{id}`
**No auth** (request ids are random 128-bit). → `200 { request_id, account_id,
device_name, status: open|approved|completed|cancelled|expired, approvals,
window_started_at, window_seconds, recovery_epoch, created_at }`.

### `POST /v1/recovery/request/{id}/approve`
**Token required (guardian).** Body: `{ "approval": "<hex CBOR>" }`. The relay
verifies the approval structure, that the guardian is in the current policy with
the pinned fingerprint, and the approval signature against the guardian's own
account-record identity key. It does NOT check the confirmation code — that gate
lives in the guardian's client (R-1201). → `201 { "approvals": n }`. From the 2nd
distinct guardian the status becomes `approved` and the cancellation window
(72 h default, 24 h–30 d) starts.

### `GET /v1/recovery/request/{id}/approvals`
**No auth.** Released only when status is `approved`, the window has fully elapsed
and no cancellation exists: `200 { "approvals": ["<hex>", ...] }`; `403` before the
window ends, `410` after cancellation. The relay is the time lock (R-1202).

### `POST /v1/recovery/request/{id}/cancel`
**Token required (owner device).** Body: `{ "cancellation": "<hex CBOR>" }`, signature
verified against the owner identity key; the relay MUST honour it. → `200`.

### `GET /v1/recovery/pending`
**Token required.** The account's active request (checked by clients on unlock and
on every sync — R-0111): `200` as `GET /v1/recovery/request/{id}`, `404` when none.

### `POST /v1/emergency/grants`
**Token required (owner).** Body: `{ "grant": "<hex CBOR EmergencyGrant>" }`; the
owner signature and the contact fingerprint (against the contact's account record)
are verified. → `201`.

### `GET /v1/emergency/grants` / `DELETE /v1/emergency/grants/{id}`
**Token required (owner).** List own grants (`?role=contact` filters grants
addressed to the session account); delete revokes the grant, its requests and any
released access. → `200` / `200`.

### `POST /v1/emergency/requests`
**Token required (contact).** Body: `{ "grant_id": "<32 hex>" }` → `201
{ "request_id": "<32 hex>", "status": "open", "release_at": "<ISO>" }`; `409` if
an open request already exists for the grant.

### `GET /v1/emergency/requests/{id}`
**Token required (contact).** The ONLY release path: when `release_at` has passed and
the request is still `open`, the relay marks it `released`, grants read-only vault
access (`emergency_vault_access`) and returns the full grant (sealed VK inside):
`200 { request_id, status, release_at, grant: "<hex>"|null }`. An honest relay never
releases early or after a rejection (R-1206).

### `POST /v1/emergency/requests/{id}/reject`
**Token required (owner of the grant).** → `200`; a rejected request is never
released.

### `GET /v1/emergency/pending`
**Token required (owner).** Open emergency requests on the owner's grants:
`200 [ { request_id, status, release_at } ]`.

---

## 13. curl / PowerShell examples

These examples assume the relay is running at `http://127.0.0.1:8787`.

### Check health

```powershell
Invoke-RestMethod http://127.0.0.1:8787/health
```

```bash
curl http://127.0.0.1:8787/health
```

### Register (start) — raw hex values are placeholders

```bash
curl -s http://127.0.0.1:8787/v1/register/start \
  -H "Content-Type: application/json" \
  -d '{"account_id":"aabbccddeeff00112233445566778899","registration_request":"<base64>"}'
```

### Login (start)

```bash
curl -s http://127.0.0.1:8787/v1/login/start \
  -H "Content-Type: application/json" \
  -d '{"account_id":"aabbccddeeff00112233445566778899","device_id":"11223344556677889900aabbccddeeff","credential_request":"<base64>"}'
```

### Fetch ops (paginated)

```bash
# First page
curl -s "http://127.0.0.1:8787/v1/vaults/vaultid_32_hex_chars/ops?limit=50" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Accept: application/cbor"

# Next page
curl -s "http://127.0.0.1:8787/v1/vaults/vaultid_32_hex_chars/ops?limit=50&since=$CURSOR" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Accept: application/cbor"
```

### Logout

```bash
curl -s -X DELETE http://127.0.0.1:8787/v1/sessions/current \
  -H "Authorization: Bearer $TOKEN"
```

---

## Caddy example

The compose stack in [`deploy/compose.yml`](../deploy/compose.yml) ships
[`deploy/Caddyfile`](../deploy/Caddyfile) (Caddy 2.11+): it terminates TLS and
proxies to the relay over the internal Docker network. For a non-Docker run in
front of a loopback listener, place this in a `Caddyfile` (Caddy 2.9+). The relay
handles auth; Caddy terminates TLS.

```caddy
relay.example.com {
    encode gzip

    # Forward everything to the relay's loopback listener.
    reverse_proxy 127.0.0.1:8787

    # TLS-only security headers (the relay sets the application-level ones).
    header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
}
```

Run the relay with `STUDGE_RELAY_CONFIG=/etc/studge-relay/relay.toml studge-relay`.
The log level is set with `RUST_LOG` (for example `RUST_LOG=info`); set
`STUDGE_RELAY_LOG_JSON=true` for JSON logs.
See the [relay configuration reference](../relay/README.md) for all TOML keys.

---

## Running in Docker

See [`deploy/compose.yml`](../deploy/compose.yml) for the full stack (relay + Caddy):
copy `deploy/compose.yml` and `deploy/Caddyfile` to the server, set `RELAY_VERSION`
and `RELAY_DOMAIN` in `.env`, and put the KT log key at `secrets/kt-log-key.bin`.
`deploy/backup.sh` (with the included systemd service/timer) takes the encrypted
backup.

```bash
# Build the image
docker build -t studge-relay .

# Quick smoke test — the relay refuses to start without a KT log key (D-1105),
# so generate a throwaway one for the test and delete it afterwards:
head -c 32 /dev/urandom > kt-log-key.bin
docker run --rm -p 8787:8787 \
  -v "$PWD/kt-log-key.bin:/run/studge/kt-log-key.bin:ro" \
  studge-relay
curl http://localhost:8787/health
```

For production: mount a persistent volume at `/data` for the SQLite database and the
OPAQUE server-setup key file, and mount the KT log key read-only at
`/run/studge/kt-log-key.bin`. The relay runs as a non-root user (`nobody`) inside the
image.

-- 0005 — Phase 12: recovery and emergency access (SPEC §10, D-1201..D-1208).
--
-- The relay stores only opaque sealed/signed blobs and metadata. It never
-- sees a pad, the Recovery Key S, a confirmation code, a request private key
-- or a vault key in the clear.

-- The owner-signed recovery policy (SPEC §10.6). One row per account; the
-- epoch column makes rollback visible at the SQL level.
CREATE TABLE recovery_policy (
    account_id BLOB PRIMARY KEY,
    policy     BLOB NOT NULL,   -- canonical CBOR of the policy (no sig)
    sig        BLOB NOT NULL,   -- 64-byte Ed25519 by the owner identity key
    epoch      INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

-- The k_rec envelope: the AK sealed under HKDF(S, "studge/v1/recovery-ak").
CREATE TABLE recovery_envelope (
    account_id BLOB PRIMARY KEY,
    envelope   BLOB NOT NULL,
    epoch      INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

-- One sealed share per guardian (SPEC §10.2). Deleted on guardian change.
CREATE TABLE recovery_shares (
    account_id         BLOB NOT NULL,
    share_index        INTEGER NOT NULL CHECK (share_index BETWEEN 1 AND 3),
    guardian_account_id BLOB NOT NULL,
    sealed             BLOB NOT NULL,
    epoch              INTEGER NOT NULL,
    PRIMARY KEY (account_id, share_index),
    FOREIGN KEY (account_id) REFERENCES accounts (account_id) ON DELETE CASCADE
);

-- Recovery requests. Creation is unauthenticated by necessity (the new device
-- has no session), so the route rate-limits hard and answers identically for
-- unknown accounts (R-1209). At most one active request per account.
CREATE TABLE recovery_requests (
    request_id       BLOB PRIMARY KEY,
    account_id       BLOB NOT NULL,
    request          BLOB NOT NULL,  -- canonical CBOR of the request
    recovery_epoch   INTEGER NOT NULL,
    status           TEXT NOT NULL CHECK (status IN ('open','approved','completed','cancelled','expired')),
    window_seconds   INTEGER NOT NULL,
    window_started_at TEXT,           -- set when the 2nd approval lands
    created_at       TEXT NOT NULL,
    expires_at       TEXT NOT NULL,
    completed_at     TEXT,
    cancelled_at     TEXT,
    FOREIGN KEY (account_id) REFERENCES accounts (account_id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX recovery_one_active_per_account
    ON recovery_requests (account_id) WHERE status IN ('open','approved');

-- Guardian approvals: one per guardian per request; the sealed share is
-- re-sealed to the request public key (SPEC §10.8). Released to the requester
-- only after the cancellation window ends.
CREATE TABLE recovery_approvals (
    request_id          BLOB NOT NULL REFERENCES recovery_requests (request_id),
    guardian_account_id BLOB NOT NULL,
    share_index         INTEGER NOT NULL,
    approval            BLOB NOT NULL,  -- canonical CBOR of the approval
    created_at          TEXT NOT NULL,
    PRIMARY KEY (request_id, guardian_account_id)
);

-- Signed cancellations (SPEC §10.3); the relay honours them.
CREATE TABLE recovery_cancellations (
    request_id   BLOB PRIMARY KEY REFERENCES recovery_requests (request_id),
    cancellation BLOB NOT NULL,
    created_at   TEXT NOT NULL
);

-- Emergency grants (SPEC §10.4): vault-scoped pre-wrapped VKs, owner-signed.
CREATE TABLE emergency_grants (
    grant_id     BLOB PRIMARY KEY,
    account_id   BLOB NOT NULL,
    contact_id   BLOB NOT NULL,
    vault_id     BLOB NOT NULL,
    grant        BLOB NOT NULL,   -- full signed grant CBOR (sealed VK inside)
    wait_seconds INTEGER NOT NULL,
    created_at   TEXT NOT NULL,
    FOREIGN KEY (account_id) REFERENCES accounts (account_id) ON DELETE CASCADE
);
CREATE INDEX emergency_grants_by_contact ON emergency_grants (contact_id);

-- Emergency access requests: the contact asks; the owner may reject before
-- release_at; afterwards the relay releases the grant's sealed key and grants
-- read-only vault access (the emergency_vault_access table, like
-- vault_members but a separate table so the role CHECK in 0004 is untouched).
CREATE TABLE emergency_requests (
    request_id BLOB PRIMARY KEY,
    grant_id   BLOB NOT NULL REFERENCES emergency_grants (grant_id),
    contact_id BLOB NOT NULL,
    status     TEXT NOT NULL CHECK (status IN ('open','rejected','released')),
    release_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    decided_at TEXT
);
CREATE UNIQUE INDEX emergency_one_open_per_grant
    ON emergency_requests (grant_id) WHERE status = 'open';

-- Read-only access granted to a contact after an emergency release. Access
-- control only; clients still verify everything they read (D-1104 pattern).
CREATE TABLE emergency_vault_access (
    account_id        BLOB NOT NULL,  -- the vault owner's account
    vault_id          BLOB NOT NULL,
    contact_account_id BLOB NOT NULL,
    granted_at        TEXT NOT NULL,
    PRIMARY KEY (account_id, vault_id, contact_account_id),
    FOREIGN KEY (account_id, vault_id) REFERENCES vaults (account_id, vault_id)
        ON DELETE CASCADE
);

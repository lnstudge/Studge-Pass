-- 0004 — Phase 11: vault member access table, key-transparency log, invites
-- (D-1104, D-1105, D-1107).
--
-- vault_members is ACCESS CONTROL ONLY: it decides which accounts may
-- push/pull ops for a vault (R-0601). It is never trusted for membership
-- truth — clients derive membership from verified ops in the log (SPEC §9.1).
-- Rows are written only from an owner-signed members list
-- (PUT /v1/vaults/:id/members).

CREATE TABLE vault_members (
    account_id        BLOB NOT NULL,  -- the vault owner's account
    vault_id          BLOB NOT NULL,
    member_account_id BLOB NOT NULL,
    role              TEXT NOT NULL CHECK (role IN ('editor', 'viewer')),
    added_at          TEXT NOT NULL,
    PRIMARY KEY (account_id, vault_id, member_account_id),
    FOREIGN KEY (account_id, vault_id) REFERENCES vaults (account_id, vault_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS vault_members_by_member
    ON vault_members (member_account_id, vault_id);

-- kt_log: the append-only key-transparency log (D-1105). The triggers make
-- UPDATE and DELETE impossible at the SQL level; there is also no code path.
CREATE TABLE kt_log (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id BLOB NOT NULL,
    entry      BLOB NOT NULL,  -- canonical CBOR of the kt_entry (no sig)
    sig        BLOB NOT NULL,  -- 64-byte Ed25519 by the account identity key
    created_at TEXT NOT NULL
);

CREATE TRIGGER kt_log_no_update BEFORE UPDATE ON kt_log
BEGIN SELECT RAISE(ABORT, 'kt_log is append-only'); END;
CREATE TRIGGER kt_log_no_delete BEFORE DELETE ON kt_log
BEGIN SELECT RAISE(ABORT, 'kt_log is append-only'); END;

-- kt_sth: append-only signed tree heads (one row per appended entry batch).
CREATE TABLE kt_sth (
    seq       INTEGER PRIMARY KEY AUTOINCREMENT,
    tree_size INTEGER NOT NULL,
    sth       BLOB NOT NULL,  -- canonical CBOR of the sth (no sig)
    sig       BLOB NOT NULL,  -- Ed25519 by the relay log key
    created_at TEXT NOT NULL
);

CREATE TRIGGER kt_sth_no_update BEFORE UPDATE ON kt_sth
BEGIN SELECT RAISE(ABORT, 'kt_sth is append-only'); END;
CREATE TRIGGER kt_sth_no_delete BEFORE DELETE ON kt_sth
BEGIN SELECT RAISE(ABORT, 'kt_sth is append-only'); END;

-- invites + acceptances (D-1107). The relay stores the signed invite and the
-- acceptance records ONLY. The one-time code is never sent here and nothing
-- derived from it is stored: the acceptance carries just a MAC keyed by
-- HKDF(code, invite_id) that only the owner's client can check.
CREATE TABLE invites (
    invite_id        BLOB PRIMARY KEY,
    owner_account_id BLOB NOT NULL,
    invite           BLOB NOT NULL,  -- canonical CBOR of the signed invite
    invite_sig       BLOB NOT NULL,
    expires_at       TEXT NOT NULL,
    consumed         INTEGER NOT NULL DEFAULT 0,
    created_at       TEXT NOT NULL
);

CREATE TABLE invite_acceptances (
    invite_id  BLOB NOT NULL REFERENCES invites (invite_id),
    attempt    INTEGER NOT NULL,  -- 1-based attempt number per invite
    acceptance BLOB NOT NULL,    -- canonical CBOR acceptance (mac, no code)
    account_id BLOB NOT NULL,    -- session account that posted it
    created_at TEXT NOT NULL,
    PRIMARY KEY (invite_id, attempt)
);

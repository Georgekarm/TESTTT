-- Day 4 Migration: Audit (append-only hash chain) + Actions + Transactional Outbox with strict RLS

CREATE TABLE IF NOT EXISTS audit.audit_entries (
    id                      UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL,
    sequence_number         BIGINT NOT NULL,
    actor_user_id           UUID NULL,
    action_type             VARCHAR(120) NOT NULL,
    canonical_payload_json  TEXT NOT NULL,
    previous_hash_sha256    CHAR(64) NOT NULL,
    entry_hash_sha256       CHAR(64) NOT NULL,
    occurred_at_utc         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, sequence_number)
);

-- Enforce append-only immutability on audit_entries even at the SQL permission level!
REVOKE UPDATE, DELETE ON TABLE audit.audit_entries FROM app_runtime, app_worker;

CREATE TABLE IF NOT EXISTS act.action_requests (
    id                              UUID PRIMARY KEY,
    tenant_id                       UUID NOT NULL,
    site_id                         UUID NOT NULL,
    action_code                     VARCHAR(100) NOT NULL,
    risk_level                      INT NOT NULL,
    status                          INT NOT NULL,
    requested_by_user_id            UUID NOT NULL,
    frozen_envelope_json            TEXT NULL,
    canonical_envelope_sha256_hex   CHAR(64) NULL,
    platform_ed25519_sig_base64     TEXT NULL,
    passkey_approvals_json          TEXT NULL,
    dry_run_preview_json            TEXT NULL,
    before_snapshot_json            TEXT NULL,
    after_snapshot_json             TEXT NULL,
    created_at_utc                  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS act.outbox_messages (
    id              UUID PRIMARY KEY,
    tenant_id       UUID NOT NULL,
    source_module   VARCHAR(64) NOT NULL,
    event_type      VARCHAR(200) NOT NULL,
    payload_json    TEXT NOT NULL,
    occurred_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    processed_at_utc TIMESTAMPTZ NULL,
    attempt_count   INT NOT NULL DEFAULT 0,
    last_error      TEXT NULL
);

CREATE INDEX IF NOT EXISTS ix_outbox_unprocessed
    ON act.outbox_messages (occurred_at_utc) WHERE processed_at_utc IS NULL;

ALTER TABLE audit.audit_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_entries FORCE  ROW LEVEL SECURITY;
ALTER TABLE act.action_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE act.action_requests FORCE  ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_audit_entries ON audit.audit_entries;
CREATE POLICY tenant_isolation_audit_entries ON audit.audit_entries
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation_action_requests ON act.action_requests;
CREATE POLICY tenant_isolation_action_requests ON act.action_requests
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

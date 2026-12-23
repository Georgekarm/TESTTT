-- Day 3 Migration: Identity schema (iam.*) with strict PostgreSQL RLS

CREATE TABLE IF NOT EXISTS iam.users (
    id                           UUID PRIMARY KEY,
    tenant_id                    UUID NOT NULL,
    email                        VARCHAR(256) NOT NULL,
    full_name                    VARCHAR(200) NOT NULL,
    role                         VARCHAR(64) NOT NULL,
    password_hash_phc            TEXT NOT NULL,
    is_active                    BOOLEAN NOT NULL DEFAULT TRUE,
    totp_secret_encrypted_base64 TEXT NULL,
    is_totp_enabled              BOOLEAN NOT NULL DEFAULT FALSE,
    last_accepted_totp_step      BIGINT NULL,
    created_at_utc               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, email)
);

CREATE TABLE IF NOT EXISTS iam.passkey_credentials (
    id                      UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL,
    user_id                 UUID NOT NULL REFERENCES iam.users(id) ON DELETE CASCADE,
    friendly_name           VARCHAR(150) NOT NULL,
    credential_id_base64url VARCHAR(512) NOT NULL,
    public_key_spki         BYTEA NOT NULL,
    sign_count              BIGINT NOT NULL DEFAULT 0,
    is_active               BOOLEAN NOT NULL DEFAULT TRUE,
    registered_at_utc       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at_utc          TIMESTAMPTZ NULL,
    UNIQUE (tenant_id, credential_id_base64url)
);

CREATE TABLE IF NOT EXISTS iam.refresh_tokens (
    id                      UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL,
    user_id                 UUID NOT NULL REFERENCES iam.users(id) ON DELETE CASCADE,
    family_id               UUID NOT NULL,
    token_hash_sha256_hex   CHAR(64) NOT NULL UNIQUE,
    issued_at_utc           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at_utc          TIMESTAMPTZ NOT NULL,
    used_at_utc             TIMESTAMPTZ NULL,
    revoked_at_utc          TIMESTAMPTZ NULL,
    revocation_reason       VARCHAR(128) NULL
);

CREATE INDEX IF NOT EXISTS ix_refresh_tokens_family ON iam.refresh_tokens (tenant_id, family_id);

ALTER TABLE iam.users               ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.users               FORCE  ROW LEVEL SECURITY;
ALTER TABLE iam.passkey_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.passkey_credentials FORCE  ROW LEVEL SECURITY;
ALTER TABLE iam.refresh_tokens      ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.refresh_tokens      FORCE  ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_users ON iam.users;
CREATE POLICY tenant_isolation_users ON iam.users
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation_passkeys ON iam.passkey_credentials;
CREATE POLICY tenant_isolation_passkeys ON iam.passkey_credentials
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation_refresh_tokens ON iam.refresh_tokens;
CREATE POLICY tenant_isolation_refresh_tokens ON iam.refresh_tokens
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

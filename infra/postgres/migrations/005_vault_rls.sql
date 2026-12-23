-- Day 6 Migration: Vault metadata & Backup Guardian observations (vault.*) with strict RLS

CREATE TABLE IF NOT EXISTS vault.config_artifacts (
    id                      UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL,
    site_id                 UUID NOT NULL,
    artifact_kind           INT NOT NULL,
    logical_name            VARCHAR(200) NOT NULL,
    s3_object_key           TEXT NOT NULL UNIQUE,
    s3_version_id           VARCHAR(128) NULL,
    plaintext_sha256_hex    CHAR(64) NOT NULL,
    plaintext_length_bytes  INT NOT NULL,
    stored_at_utc           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS vault.backup_health_snapshots (
    id                          UUID PRIMARY KEY,
    tenant_id                   UUID NOT NULL,
    site_id                     UUID NOT NULL,
    backup_product              VARCHAR(64) NOT NULL, -- 'WindowsServerBackup' or 'Veeam'
    last_successful_backup_utc  TIMESTAMPTZ NULL,
    last_job_status             VARCHAR(32) NOT NULL,
    backup_server_domain_joined BOOLEAN NOT NULL DEFAULT FALSE,
    writable_smb_share_exposed  BOOLEAN NOT NULL DEFAULT FALSE,
    has_immutable_or_offline    BOOLEAN NOT NULL DEFAULT FALSE,
    observed_at_utc             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE vault.config_artifacts        ENABLE ROW LEVEL SECURITY;
ALTER TABLE vault.config_artifacts        FORCE  ROW LEVEL SECURITY;
ALTER TABLE vault.backup_health_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE vault.backup_health_snapshots FORCE  ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_vault_artifacts ON vault.config_artifacts;
CREATE POLICY tenant_isolation_vault_artifacts ON vault.config_artifacts
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation_backup_snapshots ON vault.backup_health_snapshots;
CREATE POLICY tenant_isolation_backup_snapshots ON vault.backup_health_snapshots
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

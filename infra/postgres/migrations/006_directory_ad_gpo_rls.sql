-- Days 8-11 Migration: Active Directory Mirror & GPO Search Index (dir.*) with pg_trgm fast search & strict RLS

CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE TABLE IF NOT EXISTS dir.sync_cursors (
    id                      UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL,
    site_id                 UUID NOT NULL,
    dc_dns_hostname         VARCHAR(255) NOT NULL,
    dc_invocation_id        UUID NOT NULL,
    last_committed_usn      BIGINT NOT NULL DEFAULT 0,
    last_synced_at_utc      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, site_id)
);

CREATE TABLE IF NOT EXISTS dir.ad_users (
    id                          UUID PRIMARY KEY,
    tenant_id                   UUID NOT NULL,
    site_id                     UUID NOT NULL,
    object_guid                 UUID NOT NULL,
    sam_account_name            VARCHAR(64) NOT NULL,
    user_principal_name         VARCHAR(256) NOT NULL,
    distinguished_name          TEXT NOT NULL,
    parent_ou_dn                TEXT NOT NULL,
    display_name                VARCHAR(256) NOT NULL,
    department                  VARCHAR(150) NULL,
    job_title                   VARCHAR(150) NULL,
    is_enabled                  BOOLEAN NOT NULL,
    is_locked_out               BOOLEAN NOT NULL DEFAULT FALSE,
    password_never_expires      BOOLEAN NOT NULL DEFAULT FALSE,
    is_direct_or_shadow_admin   BOOLEAN NOT NULL DEFAULT FALSE,
    has_external_drift          BOOLEAN NOT NULL DEFAULT FALSE,
    usn_changed                 BIGINT NOT NULL,
    full_settings_json          JSONB NOT NULL,
    updated_at_utc              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, site_id, object_guid)
);

CREATE INDEX IF NOT EXISTS ix_ad_users_search_trgm
    ON dir.ad_users USING GIN ((sam_account_name || ' ' || display_name || ' ' || COALESCE(department, '')) gin_trgm_ops);

CREATE TABLE IF NOT EXISTS dir.ad_groups (
    id                          UUID PRIMARY KEY,
    tenant_id                   UUID NOT NULL,
    site_id                     UUID NOT NULL,
    object_guid                 UUID NOT NULL,
    sam_account_name            VARCHAR(128) NOT NULL,
    display_name                VARCHAR(256) NOT NULL,
    distinguished_name          TEXT NOT NULL,
    group_scope                 INT NOT NULL,
    group_category              INT NOT NULL,
    is_tier_zero_privileged     BOOLEAN NOT NULL DEFAULT FALSE,
    has_external_drift          BOOLEAN NOT NULL DEFAULT FALSE,
    usn_changed                 BIGINT NOT NULL,
    members_guids_json          JSONB NOT NULL,
    updated_at_utc              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, site_id, object_guid)
);

CREATE TABLE IF NOT EXISTS dir.gpos (
    id                          UUID PRIMARY KEY,
    tenant_id                   UUID NOT NULL,
    site_id                     UUID NOT NULL,
    gpo_guid                    UUID NOT NULL,
    display_name                VARCHAR(256) NOT NULL,
    version_number              INT NOT NULL,
    is_sanad_managed            BOOLEAN NOT NULL DEFAULT FALSE,
    is_canary_stage             BOOLEAN NOT NULL DEFAULT FALSE,
    has_auth_users_read         BOOLEAN NOT NULL DEFAULT TRUE,
    has_external_drift          BOOLEAN NOT NULL DEFAULT FALSE,
    links_json                  JSONB NOT NULL,
    security_filters_json       JSONB NOT NULL,
    when_changed_utc            TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, site_id, gpo_guid)
);

CREATE TABLE IF NOT EXISTS dir.gpo_settings_index (
    id                          UUID PRIMARY KEY,
    tenant_id                   UUID NOT NULL,
    site_id                     UUID NOT NULL,
    gpo_guid                    UUID NOT NULL,
    gpo_display_name            VARCHAR(256) NOT NULL,
    policy_scope                INT NOT NULL,
    category_path               TEXT NOT NULL,
    setting_name_en             TEXT NOT NULL,
    setting_name_ar             TEXT NOT NULL,
    state_label                 VARCHAR(64) NOT NULL,
    configured_value            TEXT NOT NULL,
    registry_or_policy_key      TEXT NULL,
    security_tags_csv           VARCHAR(256) NOT NULL DEFAULT ''
);

-- Sub-millisecond GIN trigram search index across GPO name, setting title, registry key, category, and value
CREATE INDEX IF NOT EXISTS ix_gpo_settings_trgm
    ON dir.gpo_settings_index USING GIN (
        (gpo_display_name || ' ' || category_path || ' ' || setting_name_en || ' ' || setting_name_ar || ' ' || configured_value || ' ' || COALESCE(registry_or_policy_key, '') || ' ' || security_tags_csv)
        gin_trgm_ops
    );

ALTER TABLE dir.sync_cursors       ENABLE ROW LEVEL SECURITY;
ALTER TABLE dir.sync_cursors       FORCE  ROW LEVEL SECURITY;
ALTER TABLE dir.ad_users           ENABLE ROW LEVEL SECURITY;
ALTER TABLE dir.ad_users           FORCE  ROW LEVEL SECURITY;
ALTER TABLE dir.ad_groups          ENABLE ROW LEVEL SECURITY;
ALTER TABLE dir.ad_groups          FORCE  ROW LEVEL SECURITY;
ALTER TABLE dir.gpos               ENABLE ROW LEVEL SECURITY;
ALTER TABLE dir.gpos               FORCE  ROW LEVEL SECURITY;
ALTER TABLE dir.gpo_settings_index ENABLE ROW LEVEL SECURITY;
ALTER TABLE dir.gpo_settings_index FORCE  ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_dir_cursors ON dir.sync_cursors;
CREATE POLICY tenant_isolation_dir_cursors ON dir.sync_cursors
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation_dir_users ON dir.ad_users;
CREATE POLICY tenant_isolation_dir_users ON dir.ad_users
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation_dir_groups ON dir.ad_groups;
CREATE POLICY tenant_isolation_dir_groups ON dir.ad_groups
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation_dir_gpos ON dir.gpos;
CREATE POLICY tenant_isolation_dir_gpos ON dir.gpos
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation_dir_gpo_settings ON dir.gpo_settings_index;
CREATE POLICY tenant_isolation_dir_gpo_settings ON dir.gpo_settings_index
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

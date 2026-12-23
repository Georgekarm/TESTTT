-- ============================================================================
-- Migration 010: Phase 1 & Phase 2 Tables with Strict PostgreSQL RLS Isolation
-- Schemas: dir (Custom GPO & Guarded PowerShell), assess (SOC Incidents),
--          agents (Signed Sensor Job Queue & MCP Invocations), notify (Webhooks)
-- ============================================================================

-- 1. dir.custom_gpo_rules
CREATE TABLE IF NOT EXISTS dir.custom_gpo_rules (
    id              TEXT PRIMARY KEY,
    tenant_id       UUID NOT NULL,
    display_name    TEXT NOT NULL,
    target_ou_dn    TEXT NOT NULL,
    scope           TEXT NOT NULL CHECK (scope IN ('Computer', 'User')),
    registry_hive   TEXT NOT NULL CHECK (registry_hive IN ('HKLM', 'HKCU')),
    registry_path   TEXT NOT NULL,
    value_name      TEXT NOT NULL,
    value_type      TEXT NOT NULL,
    value_data      TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    policy_hash     TEXT NOT NULL,
    created_by      TEXT NOT NULL,
    created_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE dir.custom_gpo_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE dir.custom_gpo_rules FORCE  ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_dir_custom_gpo_tenant ON dir.custom_gpo_rules;
CREATE POLICY rls_dir_custom_gpo_tenant ON dir.custom_gpo_rules
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- 2. dir.powershell_scripts
CREATE TABLE IF NOT EXISTS dir.powershell_scripts (
    id              TEXT PRIMARY KEY,
    tenant_id       UUID NOT NULL,
    name            TEXT NOT NULL,
    target_scope    TEXT NOT NULL,
    script_content  TEXT NOT NULL,
    risk_tier       TEXT NOT NULL CHECK (risk_tier IN ('Low', 'Medium', 'High')),
    status          TEXT NOT NULL,
    script_sha256   TEXT NOT NULL,
    approval_id     TEXT,
    created_by      TEXT NOT NULL,
    created_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE dir.powershell_scripts ENABLE ROW LEVEL SECURITY;
ALTER TABLE dir.powershell_scripts FORCE  ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_dir_ps_scripts_tenant ON dir.powershell_scripts;
CREATE POLICY rls_dir_ps_scripts_tenant ON dir.powershell_scripts
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- 3. assess.security_incidents
CREATE TABLE IF NOT EXISTS assess.security_incidents (
    id                      TEXT PRIMARY KEY,
    tenant_id               UUID NOT NULL,
    title_ar                TEXT NOT NULL,
    description_ar          TEXT NOT NULL,
    severity                TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status                  TEXT NOT NULL CHECK (status IN ('open', 'investigating', 'contained', 'resolved', 'false_positive')),
    source_module           TEXT NOT NULL,
    mitre_technique         TEXT NOT NULL,
    target_asset            TEXT NOT NULL,
    assigned_to             TEXT NOT NULL,
    recommended_playbook_id TEXT NOT NULL,
    linked_approval_id      TEXT,
    timeline_json           JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at_utc          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE assess.security_incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE assess.security_incidents FORCE  ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_assess_soc_incidents_tenant ON assess.security_incidents;
CREATE POLICY rls_assess_soc_incidents_tenant ON assess.security_incidents
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- 4. agents.sensor_jobs
CREATE TABLE IF NOT EXISTS agents.sensor_jobs (
    id                  TEXT PRIMARY KEY,
    tenant_id           UUID NOT NULL,
    approval_id         TEXT NOT NULL,
    action_code         TEXT NOT NULL,
    target_scope        TEXT NOT NULL,
    payload_sha256      TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    assigned_sensor_id  TEXT,
    transcript          TEXT,
    created_at_utc      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at_utc    TIMESTAMPTZ
);

ALTER TABLE agents.sensor_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE agents.sensor_jobs FORCE  ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_agents_sensor_jobs_tenant ON agents.sensor_jobs;
CREATE POLICY rls_agents_sensor_jobs_tenant ON agents.sensor_jobs
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- 5. agents.mcp_invocations
CREATE TABLE IF NOT EXISTS agents.mcp_invocations (
    id              TEXT PRIMARY KEY,
    tenant_id       UUID NOT NULL,
    method          TEXT NOT NULL,
    tool_name       TEXT NOT NULL,
    actor           TEXT NOT NULL,
    status          TEXT NOT NULL,
    approval_id     TEXT,
    duration_ms     INTEGER NOT NULL DEFAULT 0,
    created_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE agents.mcp_invocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE agents.mcp_invocations FORCE  ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_agents_mcp_invocations_tenant ON agents.mcp_invocations;
CREATE POLICY rls_agents_mcp_invocations_tenant ON agents.mcp_invocations
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- 6. notify.tenant_webhooks (SSRF-validated, secret URL sealed)
CREATE TABLE IF NOT EXISTS notify.tenant_webhooks (
    id              TEXT PRIMARY KEY,
    tenant_id       UUID NOT NULL,
    channel_type    TEXT NOT NULL CHECK (channel_type IN ('slack', 'teams', 'telegram', 'webhook')),
    display_name    TEXT NOT NULL,
    masked_url      TEXT NOT NULL,
    url_hash_sha256 TEXT NOT NULL,
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    created_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE notify.tenant_webhooks ENABLE ROW LEVEL SECURITY;
ALTER TABLE notify.tenant_webhooks FORCE  ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_notify_webhooks_tenant ON notify.tenant_webhooks;
CREATE POLICY rls_notify_webhooks_tenant ON notify.tenant_webhooks
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

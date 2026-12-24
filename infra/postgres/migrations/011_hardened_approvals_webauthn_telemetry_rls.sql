-- =============================================================================
-- Migration 011: Hardened Distinct 2-Person Approvals, Signed Sensor Jobs,
--                WebAuthn Passkeys, and Real SiteSensor Telemetry with RLS
-- =============================================================================

ALTER TABLE IF EXISTS actions.approvals
    ADD COLUMN IF NOT EXISTS primary_signer_user_id UUID,
    ADD COLUMN IF NOT EXISTS primary_signer_name TEXT,
    ADD COLUMN IF NOT EXISTS second_signer_user_id UUID,
    ADD COLUMN IF NOT EXISTS verification_method TEXT;

ALTER TABLE IF EXISTS agent_gateway.sensor_jobs
    ADD COLUMN IF NOT EXISTS target_sensor_id TEXT,
    ADD COLUMN IF NOT EXISTS nonce TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS issued_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ADD COLUMN IF NOT EXISTS expires_at_utc TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '15 minutes'),
    ADD COLUMN IF NOT EXISTS required_approval_level TEXT NOT NULL DEFAULT 'SingleApprover',
    ADD COLUMN IF NOT EXISTS ed25519_signature TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS agent_gateway.sensor_telemetry (
    sensor_id TEXT PRIMARY KEY,
    tenant_id UUID NOT NULL,
    host_name TEXT NOT NULL,
    os_version TEXT NOT NULL,
    agent_mode TEXT NOT NULL,
    telemetry_payload_json JSONB NOT NULL,
    collected_at_utc TIMESTAMPTZ NOT NULL,
    received_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE agent_gateway.sensor_telemetry ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_gateway.sensor_telemetry FORCE  ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_sensor_telemetry_tenant_isolation ON agent_gateway.sensor_telemetry;
CREATE POLICY p_sensor_telemetry_tenant_isolation ON agent_gateway.sensor_telemetry
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

CREATE TABLE IF NOT EXISTS identity.webauthn_credentials (
    id TEXT PRIMARY KEY,
    tenant_id UUID NOT NULL,
    user_id UUID NOT NULL,
    credential_id TEXT NOT NULL UNIQUE,
    public_key_spki TEXT,
    label TEXT NOT NULL,
    sign_count BIGINT NOT NULL DEFAULT 0,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE identity.webauthn_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity.webauthn_credentials FORCE  ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_webauthn_credentials_tenant_isolation ON identity.webauthn_credentials;
CREATE POLICY p_webauthn_credentials_tenant_isolation ON identity.webauthn_credentials
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

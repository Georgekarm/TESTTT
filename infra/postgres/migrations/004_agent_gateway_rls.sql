-- Day 5 Migration: AgentGateway schema (agents.*) with strict PostgreSQL RLS

CREATE TABLE IF NOT EXISTS agents.enrollment_tokens (
    id                      UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL,
    site_id                 UUID NOT NULL,
    token_hash_sha256_hex   CHAR(64) NOT NULL UNIQUE,
    created_at_utc          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at_utc          TIMESTAMPTZ NOT NULL,
    consumed_at_utc         TIMESTAMPTZ NULL
);

CREATE TABLE IF NOT EXISTS agents.registered_agents (
    id                              UUID PRIMARY KEY,
    tenant_id                       UUID NOT NULL,
    site_id                         UUID NOT NULL,
    certificate_thumbprint_sha256   CHAR(64) NOT NULL UNIQUE,
    certificate_serial_hex          VARCHAR(64) NOT NULL,
    is_revoked                      BOOLEAN NOT NULL DEFAULT FALSE,
    revocation_reason               VARCHAR(256) NULL,
    last_accepted_sequence          BIGINT NOT NULL DEFAULT 0,
    active_transport                VARCHAR(32) NOT NULL DEFAULT 'gRPC',
    last_heartbeat_utc              TIMESTAMPTZ NULL,
    enrolled_at_utc                 TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE agents.enrollment_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE agents.enrollment_tokens FORCE  ROW LEVEL SECURITY;
ALTER TABLE agents.registered_agents ENABLE ROW LEVEL SECURITY;
ALTER TABLE agents.registered_agents FORCE  ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_enrollment_tokens ON agents.enrollment_tokens;
CREATE POLICY tenant_isolation_enrollment_tokens ON agents.enrollment_tokens
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation_registered_agents ON agents.registered_agents;
CREATE POLICY tenant_isolation_registered_agents ON agents.registered_agents
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

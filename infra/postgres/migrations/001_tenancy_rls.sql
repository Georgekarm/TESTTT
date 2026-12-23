-- Day 2 Migration: Tenancy schema + strict PostgreSQL 17 Row-Level Security (RLS)
-- Every multi-tenant table enforces ENABLE + FORCE ROW LEVEL SECURITY bound to transaction-local app.tenant_id.

CREATE TABLE IF NOT EXISTS tenancy.msp_organizations (
    id              UUID PRIMARY KEY,
    name_ar         VARCHAR(200) NOT NULL,
    name_en         VARCHAR(200) NOT NULL,
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tenancy.tenants (
    tenant_id                           UUID PRIMARY KEY,
    name_ar                             VARCHAR(200) NOT NULL,
    name_en                             VARCHAR(200) NOT NULL,
    msp_organization_id                 UUID NULL REFERENCES tenancy.msp_organizations(id),
    is_active                           BOOLEAN NOT NULL DEFAULT TRUE,
    require_second_approver_high_risk   BOOLEAN NOT NULL DEFAULT TRUE,
    action_envelope_ttl_minutes         INT NOT NULL DEFAULT 10 CHECK (action_envelope_ttl_minutes BETWEEN 2 AND 30),
    canary_bake_hours                   INT NOT NULL DEFAULT 24 CHECK (canary_bake_hours BETWEEN 1 AND 168),
    target_frameworks_csv               VARCHAR(200) NOT NULL DEFAULT 'FRA,NCA_ECC,CIS_IG1',
    created_at_utc                      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tenancy.sites (
    id              UUID PRIMARY KEY,
    tenant_id       UUID NOT NULL REFERENCES tenancy.tenants(tenant_id) ON DELETE RESTRICT,
    name            VARCHAR(150) NOT NULL,
    domain_fqdn     VARCHAR(255) NOT NULL,
    time_zone_id    VARCHAR(100) NOT NULL DEFAULT 'Africa/Cairo',
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, domain_fqdn)
);

CREATE TABLE IF NOT EXISTS tenancy.external_operator_grants (
    id                          UUID PRIMARY KEY,
    tenant_id                   UUID NOT NULL REFERENCES tenancy.tenants(tenant_id) ON DELETE RESTRICT,
    operator_email              VARCHAR(256) NOT NULL,
    operator_organization_name  VARCHAR(200) NOT NULL,
    status                      INT NOT NULL DEFAULT 1,
    granted_by_user_id          UUID NOT NULL,
    granted_at_utc              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at_utc              TIMESTAMPTZ NULL,
    revoked_at_utc              TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS ix_external_grants_tenant_email
    ON tenancy.external_operator_grants (tenant_id, operator_email, status);

-- Enable and FORCE Row-Level Security (applies even to table owner unless BYPASSRLS, which app_runtime NEVER has)
ALTER TABLE tenancy.tenants                  ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenancy.tenants                  FORCE  ROW LEVEL SECURITY;
ALTER TABLE tenancy.sites                    ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenancy.sites                    FORCE  ROW LEVEL SECURITY;
ALTER TABLE tenancy.external_operator_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenancy.external_operator_grants FORCE  ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_tenants ON tenancy.tenants;
CREATE POLICY tenant_isolation_tenants ON tenancy.tenants
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation_sites ON tenancy.sites;
CREATE POLICY tenant_isolation_sites ON tenancy.sites
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation_external_grants ON tenancy.external_operator_grants;
CREATE POLICY tenant_isolation_external_grants ON tenancy.external_operator_grants
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

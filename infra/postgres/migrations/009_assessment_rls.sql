-- Day 15 Migration: Assessment & Evidence-Backed Compliance Reports (assess.*) with strict RLS

CREATE TABLE IF NOT EXISTS assess.site_assessment_reports (
    id                          UUID PRIMARY KEY,
    tenant_id                   UUID NOT NULL,
    site_id                     UUID NOT NULL,
    ransomware_readiness_score  INT NOT NULL CHECK (ransomware_readiness_score BETWEEN 0 AND 100),
    total_rules_evaluated       INT NOT NULL,
    passed_rules_count          INT NOT NULL,
    findings_json               JSONB NOT NULL,
    compliance_scores_json      JSONB NOT NULL,
    evaluated_at_utc            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_assess_reports_tenant_site_time
    ON assess.site_assessment_reports (tenant_id, site_id, evaluated_at_utc DESC);

ALTER TABLE assess.site_assessment_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE assess.site_assessment_reports FORCE  ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_assess_reports ON assess.site_assessment_reports;
CREATE POLICY tenant_isolation_assess_reports ON assess.site_assessment_reports
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- Day 12 Migration: Firewall policy snapshots, config backup metadata & filtered security syslogs (fw.*) with strict RLS

CREATE TABLE IF NOT EXISTS fw.firewall_snapshots (
    id                      UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL,
    site_id                 UUID NOT NULL,
    vendor_name             VARCHAR(64) NOT NULL,
    device_hostname         VARCHAR(150) NOT NULL,
    serial_number           VARCHAR(100) NOT NULL,
    firmware_version        VARCHAR(64) NOT NULL,
    is_firmware_outdated    BOOLEAN NOT NULL DEFAULT FALSE,
    wan_mgmt_exposed_json   JSONB NOT NULL,
    rules_json              JSONB NOT NULL,
    captured_at_utc         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fw.security_syslog_events (
    id                      UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL,
    site_id                 UUID NOT NULL,
    event_time_utc          TIMESTAMPTZ NOT NULL,
    device_name             VARCHAR(150) NOT NULL,
    log_type                VARCHAR(32) NOT NULL,
    sub_type                VARCHAR(32) NOT NULL,
    severity_level          VARCHAR(32) NOT NULL,
    action                  VARCHAR(64) NOT NULL,
    source_ip               VARCHAR(64) NULL,
    destination_ip          VARCHAR(64) NULL,
    destination_port        INT NULL,
    protocol                VARCHAR(32) NULL,
    username                VARCHAR(150) NULL,
    policy_id               INT NULL,
    message                 TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_fw_syslogs_tenant_time
    ON fw.security_syslog_events (tenant_id, site_id, event_time_utc DESC);

ALTER TABLE fw.firewall_snapshots     ENABLE ROW LEVEL SECURITY;
ALTER TABLE fw.firewall_snapshots     FORCE  ROW LEVEL SECURITY;
ALTER TABLE fw.security_syslog_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE fw.security_syslog_events FORCE  ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_fw_snapshots ON fw.firewall_snapshots;
CREATE POLICY tenant_isolation_fw_snapshots ON fw.firewall_snapshots
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation_fw_syslogs ON fw.security_syslog_events;
CREATE POLICY tenant_isolation_fw_syslogs ON fw.security_syslog_events
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

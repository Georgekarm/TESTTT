-- Days 13-14 Migration: Network Radar Asset Identity Graph & Approved Unmanaged Devices (net.*) with strict RLS

CREATE TABLE IF NOT EXISTS net.network_assets (
    id                          UUID PRIMARY KEY,
    tenant_id                   UUID NOT NULL,
    site_id                     UUID NOT NULL,
    primary_mac_address         CHAR(17) NOT NULL,
    is_randomized_mobile_mac    BOOLEAN NOT NULL DEFAULT FALSE,
    vendor_name                 VARCHAR(150) NOT NULL,
    current_ip_address          VARCHAR(64) NOT NULL,
    historical_ips_json         JSONB NOT NULL,
    hostname                    VARCHAR(255) NULL,
    ad_computer_object_guid     UUID NULL,
    category                    INT NOT NULL,
    trust_state                 INT NOT NULL,
    connected_switch_hostname   VARCHAR(150) NULL,
    connected_switch_port       VARCHAR(64) NULL,
    vlan_id                     INT NULL,
    open_dangerous_ports_json   JSONB NOT NULL,
    smbv1_exposed               BOOLEAN NOT NULL DEFAULT FALSE,
    unencrypted_http_admin      BOOLEAN NOT NULL DEFAULT FALSE,
    is_eol_os                   BOOLEAN NOT NULL DEFAULT FALSE,
    discovery_sources_json      JSONB NOT NULL,
    last_seen_utc               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, site_id, primary_mac_address)
);

CREATE TABLE IF NOT EXISTS net.approved_unmanaged_macs (
    id                  UUID PRIMARY KEY,
    tenant_id           UUID NOT NULL,
    site_id             UUID NOT NULL,
    mac_address         CHAR(17) NOT NULL,
    friendly_label      VARCHAR(200) NOT NULL,
    approved_by_user_id UUID NOT NULL,
    approved_at_utc     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, site_id, mac_address)
);

ALTER TABLE net.network_assets          ENABLE ROW LEVEL SECURITY;
ALTER TABLE net.network_assets          FORCE  ROW LEVEL SECURITY;
ALTER TABLE net.approved_unmanaged_macs ENABLE ROW LEVEL SECURITY;
ALTER TABLE net.approved_unmanaged_macs FORCE  ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_net_assets ON net.network_assets;
CREATE POLICY tenant_isolation_net_assets ON net.network_assets
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_isolation_net_approved ON net.approved_unmanaged_macs;
CREATE POLICY tenant_isolation_net_approved ON net.approved_unmanaged_macs
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

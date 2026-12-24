export type UiLang = "ar" | "en";
export type ThemeMode = "light" | "dark";
export type SeverityKind = "critical" | "high" | "warning" | "secure" | "info";
export type ActionRiskTier = "Low" | "Medium" | "High";
export type FirewallVendor = "FortiGate" | "MikroTik" | "Sophos" | "CiscoASA" | "pfSense";

export interface AuthUser {
  id: string;
  email: string;
  fullName: string;
  companyName: string;
  role: "admin" | "msp_admin" | "operator";
  totpConfirmed: boolean;
  passkeyCount?: number;
}

export interface SiteSensorItem {
  id: string;
  siteNameAr: string;
  siteNameEn: string;
  hostName: string;
  version: string;
  mode: "ReadOnlyAssessor" | "DelegatedOperator";
  transport: "gRPC-mTLS" | "SignalR-Fallback";
  lastSeq: number;
  lastHeartbeatUtc: string;
  online: boolean;
  dpapiBufferEntries: number;
}

export interface AdUserItem {
  id: string;
  samAccountName: string;
  displayNameAr: string;
  displayNameEn: string;
  department: string;
  ouDn: string;
  enabled: boolean;
  daysSinceLogon: number;
  passwordNeverExpires: boolean;
  isShadowAdmin: boolean;
  shadowPath?: string;
  groups: string[];
  vpnEnabled: boolean;
  m365Enabled: boolean;
}

export interface GpoPolicyItem {
  id: string;
  name: string;
  linkedOu: string;
  enforced: boolean;
  blockInheritance: boolean;
  isSanadManaged: boolean;
  canaryStage: "Draft" | "Canary-5%" | "Enforced";
  hasDrift: boolean;
  settingKey: string;
  settingValue: string;
  conflictWith?: string;
}

export interface FirewallRuleItem {
  id: string;
  name: string;
  srcZone: string;
  dstZone: string;
  srcAddr: string;
  dstAddr: string;
  service: string;
  action: "ACCEPT" | "DENY";
  enabled: boolean;
  utmEnabled: boolean;
  loggingEnabled: boolean;
  hitCount24h: number;
}

export interface FirewallAnomaly {
  ruleId: string;
  ruleName: string;
  kind: "ANY_ANY" | "WAN_TO_LAN_OPEN" | "SHADOWED" | "NO_UTM" | "NO_LOGGING";
  shadowedByRuleId?: string;
  severity: SeverityKind;
  detailAr: string;
  detailEn: string;
}

export interface FirewallDeviceItem {
  id: string;
  vendor: FirewallVendor;
  model: string;
  firmware: string;
  mgmtIp: string;
  siteAr: string;
  siteEn: string;
  cveAdvisory?: string;
  lastConfigHash: string;
  lastBackupUtc: string;
  rules: FirewallRuleItem[];
  diffLines: { type: "ctx" | "add" | "del"; text: string }[];
}

export interface NetworkAssetItem {
  id: string;
  ip: string;
  mac: string;
  vendor: string;
  hostname: string;
  category: "Server" | "Workstation" | "Network" | "Unknown";
  trustState: "Managed" | "Unmanaged" | "Rogue" | "Quarantined";
  switchPort: string;
  openPorts: number[];
  domainJoined: boolean;
  llmnrPoisoning: boolean;
  lapsManaged: boolean;
}

export interface ServerHostHealthItem {
  id: string;
  hostname: string;
  osVersion: string;
  diskUsedPercent: number;
  cpuPercent: number;
  pendingSecurityPatches: number;
  criticalCveCount: number;
  lapsRotatedDaysAgo: number;
  sslCertDomain?: string;
  sslCertDaysLeft?: number;
  gmsaGpLinkDelegated: boolean;
  services: { name: string; status: "running" | "stopped" | "degraded" }[];
}

export interface BackupGuardianState {
  platform: "Veeam" | "WindowsServerBackup";
  hostName: string;
  lastSuccessHoursAgo: number;
  domainJoined: boolean;
  rdpExposed: boolean;
  immutableCopy: boolean;
  lastSizeGb: number;
  baselineSizeGb: number;
  sizeSpikePercent: number;
  sizeAnomalyAlert: boolean;
  lastRestoreVerifiedDaysAgo: number;
  daysStrip: { day: number; status: "ok" | "failed" | "stale" }[];
}

export interface ExternalSurfaceCheck {
  domain: string;
  spfValid: boolean;
  dkimValid: boolean;
  dmarcPolicy: "none" | "quarantine" | "reject";
  exposedWanPorts: number[];
  tlsGrade: "A+" | "A" | "B" | "C";
  certDaysRemaining: number;
}

export interface FindingItem {
  id: string;
  domain: "identity" | "firewall" | "network" | "backup" | "external";
  severity: SeverityKind;
  status: "open" | "resolved";
  titleAr: string;
  titleEn: string;
  evidenceAr: string;
  evidenceEn: string;
  blastRadiusAr: string;
  blastRadiusEn: string;
  mitreTechnique: string;
  fraControl: string;
  cisControl: string;
  actionCode: string;
  targetId: string;
  weight: number;
  fixId: string;
}

export interface ActionApprovalItem {
  id: string;
  tenantSlug: string;
  actionCode: string;
  findingId?: string;
  targetId: string;
  titleAr: string;
  titleEn: string;
  requestedBy: string;
  requestedAtUtc: string;
  expiresAtUtc: string;
  riskTier: ActionRiskTier;
  dryRunLinesAr: string[];
  dryRunLinesEn: string[];
  platformEd25519Sig: string;
  canonicalHash: string;
  primarySignerUserId?: string;
  primarySignedBy?: string;
  primarySignedAtUtc?: string;
  secondApproverRequired: boolean;
  secondSignerUserId?: string;
  secondSignedBy?: string;
  secondSignedAtUtc?: string;
  verificationMethod?: string;
  status: "pending" | "awaiting_second" | "queued_for_sensor" | "executed" | "rejected" | "rolled_back";
  rejectionReason?: string;
  hasBeforeSnapshot: boolean;
}

export interface AuditLedgerEntry {
  seq: number;
  tenantSlug: string;
  occurredAtUtc: string;
  actor: string;
  category: "auth" | "assessment" | "approval" | "remediation" | "rollback" | "sensor";
  severity: SeverityKind;
  titleAr: string;
  titleEn: string;
  detailAr: string;
  detailEn: string;
  prevHash: string;
  entryHash: string;
}

export interface DigitalTwinNode {
  id: string;
  labelAr: string;
  labelEn: string;
  layer: "entry" | "network" | "identity" | "crown";
  compromisedRisk: number;
  x: number;
  y: number;
}

export interface DigitalTwinEdge {
  id: string;
  from: string;
  to: string;
  technique: string;
  labelAr: string;
  labelEn: string;
  probability: number;
  mitigatedByFixId?: string;
  active: boolean;
}

export interface ChokePointRecommendation {
  fixId: string;
  findingId: string;
  titleAr: string;
  titleEn: string;
  actionCode: string;
  riskDropPercent: number;
  riskTier: ActionRiskTier;
}

export interface DigitalTwinResult {
  domainTakeoverProb: number;
  ransomwareLossProb: number;
  fastestCompromiseMinutes: number;
  nodes: DigitalTwinNode[];
  edges: DigitalTwinEdge[];
  criticalPathNodeIds: string[];
  chokePoints: ChokePointRecommendation[];
}

export interface ComplianceControlItem {
  code: string;
  cisCode: string;
  titleAr: string;
  titleEn: string;
  evidenceSource: string;
  passed: boolean;
  linkedFindingId?: string;
}

export interface ResilienceMeasurement {
  overallScore: number;
  fraReadinessPercent: number;
  cisReadinessPercent: number;
  openCount: number;
  criticalCount: number;
  domains: {
    identity: number;
    firewall: number;
    network: number;
    backup: number;
    external: number;
  };
  controls: ComplianceControlItem[];
}

export interface TenantStateData {
  slug: string;
  nameAr: string;
  nameEn: string;
  sectorAr: string;
  sectorEn: string;
  regulatoryBadge: "FRA / CBE" | "CBE / ISO 27001" | "CIS IG1";
  lastAssessmentUtc: string;
  sensors: SiteSensorItem[];
  adUsers: AdUserItem[];
  gpos: GpoPolicyItem[];
  firewalls: FirewallDeviceItem[];
  networkAssets: NetworkAssetItem[];
  serverHosts: ServerHostHealthItem[];
  backup: BackupGuardianState;
  externalSurface: ExternalSurfaceCheck;
  findings: FindingItem[];
}

export interface MspClientSummary {
  slug: string;
  nameAr: string;
  nameEn: string;
  sectorAr: string;
  sectorEn: string;
  regulatoryBadge: string;
  resilienceScore: number;
  fraReadinessPercent: number;
  openFindings: number;
  criticalFindings: number;
  backupHealthy: boolean;
  backupStaleHours: number;
  backupSizeAnomaly: boolean;
  rogueDevices: number;
  expiringCerts: number;
  pendingApprovals: number;
  sensorsOnline: number;
  sensorsTotal: number;
  lastAssessmentUtc: string;
}

export interface TenantWorkspaceResponse {
  tenant: TenantStateData;
  measurement: ResilienceMeasurement;
  firewallAnomalies: Record<string, FirewallAnomaly[]>;
  digitalTwin: DigitalTwinResult;
  approvals: ActionApprovalItem[];
  auditLogs: AuditLedgerEntry[];
  chainVerified: boolean;
}

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import type {
  ActionApprovalItem,
  ActionRiskTier,
  AuditLedgerEntry,
  AuthUser,
  MspClientSummary,
  SeverityKind,
  TenantStateData,
} from "../src/lib/types";
import { calculateResilienceMeasurement } from "../src/lib/engines";
import { WHITELISTED_ACTION_CODES } from "../src/lib/security";
import {
  computeAuditEntryHash,
  GENESIS_AUDIT_HASH,
  hashOpaqueToken,
  signCanonicalEnvelope,
  verifyAuditLedgerChain,
} from "./crypto";
import { buildSeedTenants } from "./seed";

const DATA_DIR = path.resolve(process.cwd(), "data");
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DB_PATH = path.join(DATA_DIR, "sanad.sqlite");
const db = new DatabaseSync(DB_PATH);

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    company_name TEXT NOT NULL,
    role TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    totp_secret TEXT,
    totp_confirmed INTEGER NOT NULL DEFAULT 0,
    last_totp_step INTEGER,
    recovery_hashes_json TEXT,
    default_tenant_slug TEXT NOT NULL,
    created_at_utc TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS tenants (
    slug TEXT PRIMARY KEY,
    state_json TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS action_approvals (
    id TEXT PRIMARY KEY,
    tenant_slug TEXT NOT NULL,
    action_code TEXT NOT NULL,
    finding_id TEXT,
    target_id TEXT NOT NULL,
    title_ar TEXT NOT NULL,
    title_en TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    requested_at_utc TEXT NOT NULL,
    expires_at_utc TEXT NOT NULL,
    risk_tier TEXT NOT NULL,
    dry_run_ar_json TEXT NOT NULL,
    dry_run_en_json TEXT NOT NULL,
    platform_ed25519_sig TEXT NOT NULL,
    canonical_hash TEXT NOT NULL,
    primary_signer_user_id TEXT,
    primary_signed_by TEXT,
    primary_signed_at_utc TEXT,
    second_approver_required INTEGER NOT NULL DEFAULT 0,
    second_signer_user_id TEXT,
    second_signed_by TEXT,
    second_signed_at_utc TEXT,
    verification_method TEXT,
    status TEXT NOT NULL,
    rejection_reason TEXT,
    before_snapshot_json TEXT
  );

  CREATE TABLE IF NOT EXISTS audit_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    seq INTEGER NOT NULL,
    tenant_slug TEXT NOT NULL,
    occurred_at_utc TEXT NOT NULL,
    actor TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    title_ar TEXT NOT NULL,
    title_en TEXT NOT NULL,
    detail_ar TEXT NOT NULL,
    detail_en TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    UNIQUE(tenant_slug, seq)
  );

  CREATE TABLE IF NOT EXISTS agent_sensors (
    agent_id TEXT PRIMARY KEY,
    tenant_slug TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    last_seq INTEGER NOT NULL DEFAULT 0,
    revoked INTEGER NOT NULL DEFAULT 0,
    last_heartbeat_utc TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS approval_challenges (
    challenge_id TEXT PRIMARY KEY,
    approval_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti TEXT PRIMARY KEY,
    exp INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS custom_gpo_policies (
    id TEXT PRIMARY KEY,
    tenant_slug TEXT NOT NULL,
    title_ar TEXT NOT NULL,
    title_en TEXT NOT NULL,
    desc_ar TEXT NOT NULL,
    scope TEXT NOT NULL,
    registry_path TEXT NOT NULL,
    value_name TEXT NOT NULL,
    value_type TEXT NOT NULL,
    value_data TEXT NOT NULL,
    target_ou TEXT NOT NULL,
    approval_id TEXT,
    created_by TEXT NOT NULL,
    created_at_utc TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS powershell_scripts (
    id TEXT PRIMARY KEY,
    tenant_slug TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    target_scope TEXT NOT NULL,
    script_body TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    risk_tier TEXT NOT NULL,
    findings_json TEXT NOT NULL,
    approval_id TEXT,
    status TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at_utc TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS security_incidents (
    id TEXT PRIMARY KEY,
    tenant_slug TEXT NOT NULL,
    title_ar TEXT NOT NULL,
    title_en TEXT NOT NULL,
    summary_ar TEXT NOT NULL,
    source TEXT NOT NULL,
    severity TEXT NOT NULL,
    mitre_tactic TEXT NOT NULL,
    mitre_technique TEXT NOT NULL,
    affected_asset TEXT NOT NULL,
    status TEXT NOT NULL,
    assignee TEXT NOT NULL,
    playbook_id TEXT,
    linked_approval_id TEXT,
    notes_json TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS sensor_jobs (
    id TEXT PRIMARY KEY,
    tenant_slug TEXT NOT NULL,
    approval_id TEXT NOT NULL,
    target_sensor_id TEXT,
    action_code TEXT NOT NULL,
    target_scope TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    nonce TEXT NOT NULL,
    issued_at_utc TEXT NOT NULL,
    expires_at_utc TEXT NOT NULL,
    required_approval_level TEXT NOT NULL,
    ed25519_signature TEXT NOT NULL,
    status TEXT NOT NULL,
    transcript TEXT,
    executed_by_sensor TEXT,
    created_at_utc TEXT NOT NULL,
    completed_at_utc TEXT
  );

  CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    credential_id TEXT NOT NULL UNIQUE,
    public_key_spki TEXT,
    label TEXT NOT NULL,
    sign_count INTEGER NOT NULL DEFAULT 0,
    created_at_utc TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS webauthn_challenges (
    challenge TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    purpose TEXT NOT NULL,
    approval_id TEXT,
    expires_at_ms INTEGER NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS sensor_telemetry (
    sensor_id TEXT PRIMARY KEY,
    tenant_slug TEXT NOT NULL,
    host_name TEXT NOT NULL,
    os_version TEXT NOT NULL,
    agent_mode TEXT NOT NULL,
    ip_addresses_json TEXT NOT NULL,
    arp_neighbors_json TEXT NOT NULL,
    services_json TEXT NOT NULL,
    firewall_rules_json TEXT NOT NULL,
    local_users_json TEXT NOT NULL,
    collected_at_utc TEXT NOT NULL,
    received_at_utc TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS tenant_webhooks (
    id TEXT PRIMARY KEY,
    tenant_slug TEXT NOT NULL,
    channel_type TEXT NOT NULL,
    label TEXT NOT NULL,
    masked_url TEXT NOT NULL,
    url_hash TEXT NOT NULL,
    events_json TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_dispatched_utc TEXT,
    created_at_utc TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS mcp_invocations (
    id TEXT PRIMARY KEY,
    tenant_slug TEXT NOT NULL,
    actor TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    access_mode TEXT NOT NULL,
    status TEXT NOT NULL,
    approval_id TEXT,
    duration_ms INTEGER NOT NULL,
    created_at_utc TEXT NOT NULL
  );
`);

function ensureColumn(table: string, column: string, definition: string): void {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all() as { name: string }[];
  if (!cols.some((c) => c.name === column)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
  }
}

ensureColumn("action_approvals", "primary_signer_user_id", "TEXT");
ensureColumn("action_approvals", "second_signer_user_id", "TEXT");
ensureColumn("action_approvals", "verification_method", "TEXT");
ensureColumn("sensor_jobs", "target_sensor_id", "TEXT");
ensureColumn("sensor_jobs", "nonce", "TEXT NOT NULL DEFAULT ''");
ensureColumn("sensor_jobs", "issued_at_utc", "TEXT NOT NULL DEFAULT ''");
ensureColumn("sensor_jobs", "expires_at_utc", "TEXT NOT NULL DEFAULT '2099-01-01T00:00:00.000Z'");
ensureColumn("sensor_jobs", "required_approval_level", "TEXT NOT NULL DEFAULT 'SingleApprover'");
ensureColumn("sensor_jobs", "ed25519_signature", "TEXT NOT NULL DEFAULT ''");

export function initSeedDataIfEmpty(): void {
  const row = db.prepare("SELECT COUNT(*) AS cnt FROM tenants").get() as { cnt: number };
  if (row.cnt > 0) return;

  const seedTenants = buildSeedTenants();
  const insertTenant = db.prepare(
    "INSERT INTO tenants (slug, state_json, updated_at_utc) VALUES (?, ?, ?)"
  );
  const insertSensor = db.prepare(
    "INSERT OR IGNORE INTO agent_sensors (agent_id, tenant_slug, token_hash, last_seq, revoked, last_heartbeat_utc) VALUES (?, ?, ?, ?, 0, ?)"
  );

  for (const t of seedTenants) {
    insertTenant.run(t.slug, JSON.stringify(t), t.lastAssessmentUtc);
    for (const s of t.sensors) {
      // Unique server-side sensor token hash (never exposed to browser)
      const sensorHash = hashOpaqueToken(`sensor-provisioned-${s.id}-${crypto.randomBytes(16).toString("hex")}`);
      insertSensor.run(s.id, t.slug, sensorHash, s.lastSeq, s.lastHeartbeatUtc);
    }

    appendAuditEntry({
      tenantSlug: t.slug,
      actor: "Sanad SiteSensor",
      category: "assessment",
      severity: "info",
      titleAr: "اكتمال الفحص الصامت الأولي (15 دقيقة — قراءة فقط)",
      titleEn: "Initial 15-minute silent read-only assessment completed",
      detailAr: `تم فحص AD والفايروول والباك أب ورادار الشبكة لـ ${t.nameAr} وتسجيل البصمة الجنائية.`,
      detailEn: `Scanned AD, firewalls, backups, and network radar for ${t.nameEn} with signed audit genesis.`,
    });

    // Seed one initial pending 3-lock approval for Nile Trading so the Approval Room is immediately actionable
    if (t.slug === "nile-trading") {
      const f = t.findings[0];
      if (f) {
        createApprovalRecord({
          tenantSlug: t.slug,
          actionCode: f.actionCode,
          findingId: f.id,
          targetId: f.targetId,
          titleAr: `إغلاق شامل لحساب الموظف المغادر (${f.targetId}) وسحب VPN والمجموعات`,
          titleEn: `Full offboarding for departed user (${f.targetId}) + VPN/Group revocation`,
          requestedBy: "Sanad Auto-Triage",
          riskTier: "Medium",
          dryRunLinesAr: [
            "تعطيل حساب a.samir في Active Directory + نقل إلى OU=Disabled",
            "سحب العضوية من Finance-Share-RW, VPN-Users, ERP-Accountants",
            "إلغاء جلسات VPN وMicrosoft 365 وحفظ Snapshot كامل للتراجع الفوري",
          ],
          dryRunLinesEn: [
            "Disable AD account a.samir and move to OU=Disabled",
            "Revoke groups: Finance-Share-RW, VPN-Users, ERP-Accountants",
            "Revoke VPN & M365 sessions and save full Before-Snapshot for instant rollback",
          ],
        });
      }
    }

    // Seed initial correlated SOC incidents from tenant findings
    seedInitialIncidentsForTenant(t);
  }
}

export interface DbUserRow {
  id: string;
  email: string;
  full_name: string;
  company_name: string;
  role: "admin" | "msp_admin" | "operator";
  password_hash: string;
  totp_secret: string | null;
  totp_confirmed: number;
  last_totp_step: number | null;
  recovery_hashes_json: string | null;
  default_tenant_slug: string;
  created_at_utc: string;
}

export function getUserCount(): number {
  const row = db.prepare("SELECT COUNT(*) AS cnt FROM users").get() as { cnt: number };
  return row.cnt;
}

export function hasAdminUser(): boolean {
  const row = db
    .prepare("SELECT COUNT(*) AS cnt FROM users WHERE role IN ('admin', 'msp_admin')")
    .get() as { cnt: number };
  return row.cnt > 0;
}

export function findUserByEmail(email: string): DbUserRow | null {
  const row = db.prepare("SELECT * FROM users WHERE email = ?").get(email.toLowerCase()) as
    | DbUserRow
    | undefined;
  return row ?? null;
}

export function findUserById(id: string): DbUserRow | null {
  const row = db.prepare("SELECT * FROM users WHERE id = ?").get(id) as DbUserRow | undefined;
  return row ?? null;
}

export function countUserPasskeys(userId: string): number {
  const row = db
    .prepare("SELECT COUNT(*) AS cnt FROM webauthn_credentials WHERE user_id = ?")
    .get(userId) as { cnt: number };
  return row.cnt;
}

export function toPublicAuthUser(row: DbUserRow): AuthUser {
  return {
    id: row.id,
    email: row.email,
    fullName: row.full_name,
    companyName: row.company_name,
    role: row.role,
    totpConfirmed: row.totp_confirmed === 1,
    passkeyCount: countUserPasskeys(row.id),
  };
}

export function insertUser(params: {
  email: string;
  fullName: string;
  companyName: string;
  role: "admin" | "msp_admin" | "operator";
  passwordHash: string;
  defaultTenantSlug?: string;
}): DbUserRow {
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const tenantSlug = params.defaultTenantSlug ?? "nile-trading";
  db.prepare(
    `INSERT INTO users (id, email, full_name, company_name, role, password_hash, totp_confirmed, default_tenant_slug, created_at_utc)
     VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)`
  ).run(
    id,
    params.email.toLowerCase(),
    params.fullName,
    params.companyName,
    params.role,
    params.passwordHash,
    tenantSlug,
    now
  );
  return findUserById(id)!;
}

export function setPendingTotpSecret(userId: string, base32Secret: string): void {
  db.prepare("UPDATE users SET totp_secret = ?, totp_confirmed = 0, last_totp_step = NULL WHERE id = ?").run(
    base32Secret,
    userId
  );
}

export function confirmUserTotp(userId: string, matchedStep: number, recoveryHashes: string[]): void {
  db.prepare(
    "UPDATE users SET totp_confirmed = 1, last_totp_step = ?, recovery_hashes_json = ? WHERE id = ?"
  ).run(matchedStep, JSON.stringify(recoveryHashes), userId);
}

export function updateLastTotpStep(userId: string, matchedStep: number): void {
  db.prepare("UPDATE users SET last_totp_step = ? WHERE id = ?").run(matchedStep, userId);
}

export function revokeJwt(jti: string, exp: number): void {
  db.prepare("INSERT OR REPLACE INTO revoked_tokens (jti, exp) VALUES (?, ?)").run(jti, exp);
  const now = Math.floor(Date.now() / 1000);
  db.prepare("DELETE FROM revoked_tokens WHERE exp < ?").run(now);
}

export function isJwtRevoked(jti: string): boolean {
  const row = db.prepare("SELECT 1 AS found FROM revoked_tokens WHERE jti = ?").get(jti) as
    | { found: number }
    | undefined;
  return Boolean(row);
}

// ================= TENANTS =================
export function listAllTenants(): TenantStateData[] {
  const rows = db.prepare("SELECT state_json FROM tenants ORDER BY slug ASC").all() as {
    state_json: string;
  }[];
  return rows.map((r) => JSON.parse(r.state_json) as TenantStateData);
}

export function getTenantBySlug(slug: string): TenantStateData | null {
  const row = db.prepare("SELECT state_json FROM tenants WHERE slug = ?").get(slug) as
    | { state_json: string }
    | undefined;
  return row ? (JSON.parse(row.state_json) as TenantStateData) : null;
}

export function saveTenantState(tenant: TenantStateData): void {
  db.prepare("UPDATE tenants SET state_json = ?, updated_at_utc = ? WHERE slug = ?").run(
    JSON.stringify(tenant),
    new Date().toISOString(),
    tenant.slug
  );
}

export function getMspFleetSummary(): MspClientSummary[] {
  const tenants = listAllTenants();
  return tenants.map((t) => {
    const m = calculateResilienceMeasurement(t);
    const pendingRow = db
      .prepare(
        "SELECT COUNT(*) AS cnt FROM action_approvals WHERE tenant_slug = ? AND status IN ('pending', 'awaiting_second')"
      )
      .get(t.slug) as { cnt: number };

    const rogueDevices = t.networkAssets.filter((a) => a.trustState === "Rogue").length;
    const expiringCerts = t.serverHosts.filter(
      (h) => typeof h.sslCertDaysLeft === "number" && h.sslCertDaysLeft <= 21
    ).length;

    return {
      slug: t.slug,
      nameAr: t.nameAr,
      nameEn: t.nameEn,
      sectorAr: t.sectorAr,
      sectorEn: t.sectorEn,
      regulatoryBadge: t.regulatoryBadge,
      resilienceScore: m.overallScore,
      fraReadinessPercent: m.fraReadinessPercent,
      openFindings: m.openCount,
      criticalFindings: m.criticalCount,
      backupHealthy: t.backup.lastSuccessHoursAgo <= 24 && !t.backup.sizeAnomalyAlert,
      backupStaleHours: t.backup.lastSuccessHoursAgo,
      backupSizeAnomaly: t.backup.sizeAnomalyAlert,
      rogueDevices,
      expiringCerts,
      pendingApprovals: pendingRow.cnt,
      sensorsOnline: t.sensors.filter((s) => s.online).length,
      sensorsTotal: t.sensors.length,
      lastAssessmentUtc: t.lastAssessmentUtc,
    };
  });
}

// ================= AUDIT HASH CHAIN =================
export function appendAuditEntry(params: {
  tenantSlug: string;
  actor: string;
  category: AuditLedgerEntry["category"];
  severity: SeverityKind;
  titleAr: string;
  titleEn: string;
  detailAr: string;
  detailEn: string;
}): AuditLedgerEntry {
  const last = db
    .prepare(
      "SELECT seq, entry_hash FROM audit_ledger WHERE tenant_slug = ? ORDER BY seq DESC LIMIT 1"
    )
    .get(params.tenantSlug) as { seq: number; entry_hash: string } | undefined;

  const seq = (last?.seq ?? 0) + 1;
  const prevHash = last?.entry_hash ?? GENESIS_AUDIT_HASH;
  const occurredAtUtc = new Date().toISOString();
  const entryHash = computeAuditEntryHash(
    prevHash,
    seq,
    params.tenantSlug,
    occurredAtUtc,
    params.category,
    params.titleEn,
    params.detailEn
  );

  db.prepare(
    `INSERT INTO audit_ledger
     (seq, tenant_slug, occurred_at_utc, actor, category, severity, title_ar, title_en, detail_ar, detail_en, prev_hash, entry_hash)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    seq,
    params.tenantSlug,
    occurredAtUtc,
    params.actor,
    params.category,
    params.severity,
    params.titleAr,
    params.titleEn,
    params.detailAr,
    params.detailEn,
    prevHash,
    entryHash
  );

  return {
    seq,
    tenantSlug: params.tenantSlug,
    occurredAtUtc,
    actor: params.actor,
    category: params.category,
    severity: params.severity,
    titleAr: params.titleAr,
    titleEn: params.titleEn,
    detailAr: params.detailAr,
    detailEn: params.detailEn,
    prevHash,
    entryHash,
  };
}

export function getTenantAuditLedger(tenantSlug: string): {
  entries: AuditLedgerEntry[];
  verified: boolean;
} {
  const rows = db
    .prepare("SELECT * FROM audit_ledger WHERE tenant_slug = ? ORDER BY seq ASC")
    .all(tenantSlug) as {
    seq: number;
    tenant_slug: string;
    occurred_at_utc: string;
    actor: string;
    category: AuditLedgerEntry["category"];
    severity: SeverityKind;
    title_ar: string;
    title_en: string;
    detail_ar: string;
    detail_en: string;
    prev_hash: string;
    entry_hash: string;
  }[];

  const entries: AuditLedgerEntry[] = rows.map((r) => ({
    seq: r.seq,
    tenantSlug: r.tenant_slug,
    occurredAtUtc: r.occurred_at_utc,
    actor: r.actor,
    category: r.category,
    severity: r.severity,
    titleAr: r.title_ar,
    titleEn: r.title_en,
    detailAr: r.detail_ar,
    detailEn: r.detail_en,
    prevHash: r.prev_hash,
    entryHash: r.entry_hash,
  }));

  const verified = verifyAuditLedgerChain(entries);
  return { entries: [...entries].reverse(), verified };
}

// ================= 3-LOCK APPROVALS & REAL EXECUTION + ROLLBACK =================
function mapApprovalRow(r: Record<string, unknown>): ActionApprovalItem {
  return {
    id: String(r.id),
    tenantSlug: String(r.tenant_slug),
    actionCode: String(r.action_code),
    findingId: r.finding_id ? String(r.finding_id) : undefined,
    targetId: String(r.target_id),
    titleAr: String(r.title_ar),
    titleEn: String(r.title_en),
    requestedBy: String(r.requested_by),
    requestedAtUtc: String(r.requested_at_utc),
    expiresAtUtc: String(r.expires_at_utc),
    riskTier: r.risk_tier as ActionRiskTier,
    dryRunLinesAr: JSON.parse(String(r.dry_run_ar_json)) as string[],
    dryRunLinesEn: JSON.parse(String(r.dry_run_en_json)) as string[],
    platformEd25519Sig: String(r.platform_ed25519_sig),
    canonicalHash: String(r.canonical_hash),
    primarySignerUserId: r.primary_signer_user_id ? String(r.primary_signer_user_id) : undefined,
    primarySignedBy: r.primary_signed_by ? String(r.primary_signed_by) : undefined,
    primarySignedAtUtc: r.primary_signed_at_utc ? String(r.primary_signed_at_utc) : undefined,
    secondApproverRequired: Number(r.second_approver_required) === 1,
    secondSignerUserId: r.second_signer_user_id ? String(r.second_signer_user_id) : undefined,
    secondSignedBy: r.second_signed_by ? String(r.second_signed_by) : undefined,
    secondSignedAtUtc: r.second_signed_at_utc ? String(r.second_signed_at_utc) : undefined,
    verificationMethod: r.verification_method ? String(r.verification_method) : undefined,
    status: r.status as ActionApprovalItem["status"],
    rejectionReason: r.rejection_reason ? String(r.rejection_reason) : undefined,
    hasBeforeSnapshot: Boolean(r.before_snapshot_json),
  };
}

export function listTenantApprovals(tenantSlug: string): ActionApprovalItem[] {
  const rows = db
    .prepare("SELECT * FROM action_approvals WHERE tenant_slug = ? ORDER BY requested_at_utc DESC")
    .all(tenantSlug) as Record<string, unknown>[];
  return rows.map(mapApprovalRow);
}

export function getApprovalById(tenantSlug: string, id: string): ActionApprovalItem | null {
  const row = db
    .prepare("SELECT * FROM action_approvals WHERE tenant_slug = ? AND id = ?")
    .get(tenantSlug, id) as Record<string, unknown> | undefined;
  return row ? mapApprovalRow(row) : null;
}

export function createApprovalRecord(params: {
  tenantSlug: string;
  actionCode: string;
  findingId?: string;
  targetId: string;
  titleAr: string;
  titleEn: string;
  requestedBy: string;
  riskTier: ActionRiskTier;
  dryRunLinesAr: string[];
  dryRunLinesEn: string[];
}): ActionApprovalItem {
  if (!WHITELISTED_ACTION_CODES.has(params.actionCode)) {
    throw new Error(`ActionCode '${params.actionCode}' is not whitelisted.`);
  }

  // Prevent duplicate active pending approval for same finding/target
  const dup = db
    .prepare(
      "SELECT * FROM action_approvals WHERE tenant_slug = ? AND action_code = ? AND target_id = ? AND status IN ('pending', 'awaiting_second')"
    )
    .get(params.tenantSlug, params.actionCode, params.targetId) as
    | Record<string, unknown>
    | undefined;
  if (dup) {
    return mapApprovalRow(dup);
  }

  const id = `APR-${crypto.randomInt(1000, 9999)}`;
  const now = new Date();
  const requestedAtUtc = now.toISOString();
  const expiresAtUtc = new Date(now.getTime() + 15 * 60 * 1000).toISOString();
  const secondRequired = params.riskTier === "High" ? 1 : 0;

  const canonicalPayload = JSON.stringify({
    id,
    tenantSlug: params.tenantSlug,
    actionCode: params.actionCode,
    targetId: params.targetId,
    riskTier: params.riskTier,
    requestedAtUtc,
  });
  const { canonicalHash, signatureBase64 } = signCanonicalEnvelope(canonicalPayload);

  db.prepare(
    `INSERT INTO action_approvals (
      id, tenant_slug, action_code, finding_id, target_id, title_ar, title_en,
      requested_by, requested_at_utc, expires_at_utc, risk_tier,
      dry_run_ar_json, dry_run_en_json, platform_ed25519_sig, canonical_hash,
      second_approver_required, status
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')`
  ).run(
    id,
    params.tenantSlug,
    params.actionCode,
    params.findingId ?? null,
    params.targetId,
    params.titleAr,
    params.titleEn,
    params.requestedBy,
    requestedAtUtc,
    expiresAtUtc,
    params.riskTier,
    JSON.stringify(params.dryRunLinesAr),
    JSON.stringify(params.dryRunLinesEn),
    signatureBase64,
    canonicalHash,
    secondRequired
  );

  return getApprovalById(params.tenantSlug, id)!;
}

export function issueApprovalChallenge(approvalId: string, userId: string): {
  challengeId: string;
  nonce: string;
  expiresAtMs: number;
} {
  const challengeId = crypto.randomUUID();
  const nonce = crypto.randomBytes(24).toString("base64url");
  const expiresAtMs = Date.now() + 120_000;
  db.prepare(
    "INSERT INTO approval_challenges (challenge_id, approval_id, user_id, nonce, expires_at_ms, consumed) VALUES (?, ?, ?, ?, ?, 0)"
  ).run(challengeId, approvalId, userId, nonce, expiresAtMs);
  return { challengeId, nonce, expiresAtMs };
}

export function consumeApprovalChallenge(
  challengeId: string,
  approvalId: string,
  userId: string
): boolean {
  const row = db
    .prepare(
      "SELECT * FROM approval_challenges WHERE challenge_id = ? AND approval_id = ? AND user_id = ?"
    )
    .get(challengeId, approvalId, userId) as
    | { consumed: number; expires_at_ms: number }
    | undefined;

  if (!row || row.consumed === 1 || Date.now() > row.expires_at_ms) {
    return false;
  }
  db.prepare("UPDATE approval_challenges SET consumed = 1 WHERE challenge_id = ?").run(challengeId);
  return true;
}

function applyCompiledActionToTenant(tenant: TenantStateData, approval: ActionApprovalItem): void {
  switch (approval.actionCode) {
    case "AD.OffboardUserFull": {
      const u = tenant.adUsers.find((x) => x.id === approval.targetId);
      if (u) {
        u.enabled = false;
        u.vpnEnabled = false;
        u.m365Enabled = false;
        u.groups = [];
        u.ouDn = u.ouDn.replace(/^OU=[^,]+,/, "OU=Disabled,");
      }
      break;
    }
    case "AD.RevokeShadowAdminAcl": {
      const u = tenant.adUsers.find((x) => x.id === approval.targetId);
      if (u) {
        u.isShadowAdmin = false;
        u.shadowPath = undefined;
        u.groups = u.groups.filter((g) => !/admin/i.test(g));
      }
      break;
    }
    case "AD.RotateLapsPasswords": {
      for (const h of tenant.serverHosts) {
        h.lapsRotatedDaysAgo = 0;
      }
      for (const n of tenant.networkAssets) {
        if (n.domainJoined) n.lapsManaged = true;
      }
      break;
    }
    case "GPO.DeployCanaryHardening": {
      const g = tenant.gpos.find((x) => x.id === approval.targetId) ?? tenant.gpos[0];
      if (g) {
        g.canaryStage = "Enforced";
        g.enforced = true;
        g.hasDrift = false;
      }
      for (const other of tenant.gpos) {
        if (!other.isSanadManaged && other.hasDrift) {
          other.enforced = false;
          other.hasDrift = false;
        }
      }
      break;
    }
    case "FW.DisableUnsafeRule": {
      const [fwId, ruleId] = approval.targetId.split(":");
      const fw = tenant.firewalls.find((x) => x.id === fwId);
      const rule = fw?.rules.find((r) => r.id === ruleId);
      if (rule) {
        rule.enabled = false;
      }
      break;
    }
    case "FW.EnableUtmAndLogging": {
      const [fwId, ruleId] = approval.targetId.split(":");
      const fw = tenant.firewalls.find((x) => x.id === fwId);
      const rule = fw?.rules.find((r) => r.id === ruleId);
      if (rule) {
        rule.utmEnabled = true;
        rule.loggingEnabled = true;
      }
      break;
    }
    case "NET.QuarantineRogueAsset": {
      const asset = tenant.networkAssets.find((a) => a.id === approval.targetId);
      if (asset) {
        asset.trustState = "Quarantined";
        asset.llmnrPoisoning = false;
        asset.openPorts = [];
      }
      break;
    }
    case "BKP.IsolateBackupHost": {
      tenant.backup.domainJoined = false;
      tenant.backup.rdpExposed = false;
      tenant.backup.immutableCopy = true;
      tenant.backup.lastSuccessHoursAgo = 1;
      tenant.backup.sizeAnomalyAlert = false;
      tenant.backup.sizeSpikePercent = 3;
      tenant.backup.lastSizeGb = tenant.backup.baselineSizeGb;
      tenant.backup.daysStrip = tenant.backup.daysStrip.map((d) => ({ ...d, status: "ok" }));
      break;
    }
    case "EXT.EnforceDmarcReject": {
      tenant.externalSurface.dmarcPolicy = "reject";
      tenant.externalSurface.dkimValid = true;
      tenant.externalSurface.tlsGrade = "A+";
      tenant.externalSurface.certDaysRemaining = 90;
      for (const h of tenant.serverHosts) {
        if (typeof h.sslCertDaysLeft === "number" && h.sslCertDaysLeft <= 21) {
          h.sslCertDaysLeft = 90;
        }
      }
      break;
    }
  }

  // Mark linked finding(s) resolved
  for (const f of tenant.findings) {
    if (
      (approval.findingId && f.id === approval.findingId) ||
      (f.actionCode === approval.actionCode && f.targetId === approval.targetId)
    ) {
      f.status = "resolved";
    }
  }
}

export function signAndMaybeExecuteApproval(params: {
  tenantSlug: string;
  approvalId: string;
  signerUserId: string;
  signerName: string;
  verificationMethod: string;
  targetSensorId?: string | null;
}): { approval: ActionApprovalItem; queuedJob?: SensorJobRecord; executed: boolean } | { error: string; status: number } {
  const approval = getApprovalById(params.tenantSlug, params.approvalId);
  if (!approval) return { error: "Approval request not found.", status: 404 };
  if (approval.status !== "pending" && approval.status !== "awaiting_second") {
    return { error: `Approval is already ${approval.status}.`, status: 409 };
  }

  const now = new Date().toISOString();
  const needsSecond = approval.secondApproverRequired;

  // Server-authoritative state transition: NEVER trust client isSecondApprover flags!
  if (approval.status === "pending" && !approval.primarySignedBy) {
    if (needsSecond) {
      db.prepare(
        `UPDATE action_approvals
         SET primary_signer_user_id = ?, primary_signed_by = ?, primary_signed_at_utc = ?,
             verification_method = ?, status = 'awaiting_second'
         WHERE id = ? AND status = 'pending'`
      ).run(params.signerUserId, params.signerName, now, params.verificationMethod, approval.id);

      appendAuditEntry({
        tenantSlug: params.tenantSlug,
        actor: params.signerName,
        category: "approval",
        severity: "info",
        titleAr: `توقيع القفل الثاني (الموافق الأول) على ${approval.id}`,
        titleEn: `Lock 2 (Primary Passkey) signed for ${approval.id}`,
        detailAr: `التحقق عبر ${params.verificationMethod} — بانتظار توقيع مستخدم ثانٍ مختلف (Four-Eyes) قبل إرسال المهمة إلى SiteSensor.`,
        detailEn: `Verified via ${params.verificationMethod}; awaiting a distinct second approver (Four-Eyes Lock 3) before queueing to SiteSensor.`,
      });
      return { approval: getApprovalById(params.tenantSlug, approval.id)!, executed: false };
    }

    // Single-approver Low/Medium risk -> save rollback snapshot & enqueue signed sensor job (status = queued_for_sensor)
    const tenant = getTenantBySlug(params.tenantSlug)!;
    const beforeSnapshotJson = JSON.stringify(tenant);

    db.prepare(
      `UPDATE action_approvals
       SET primary_signer_user_id = ?, primary_signed_by = ?, primary_signed_at_utc = ?,
           verification_method = ?, status = 'queued_for_sensor', before_snapshot_json = ?
       WHERE id = ? AND status = 'pending'`
    ).run(params.signerUserId, params.signerName, now, params.verificationMethod, beforeSnapshotJson, approval.id);

    const job = enqueueSensorJob({
      tenantSlug: params.tenantSlug,
      approvalId: approval.id,
      targetSensorId: params.targetSensorId ?? null,
      actionCode: approval.actionCode,
      targetScope: approval.targetId,
      payloadSha256: approval.canonicalHash,
      requiredApprovalLevel: "SingleApprover",
    });

    appendAuditEntry({
      tenantSlug: params.tenantSlug,
      actor: params.signerName,
      category: "approval",
      severity: "info",
      titleAr: `اعتماد وإرسال مهمة موقّعة إلى SiteSensor (${approval.id} -> ${job.id})`,
      titleEn: `Approved and queued signed SiteSensor job (${approval.id} -> ${job.id})`,
      detailAr: `التحقق عبر ${params.verificationMethod} • بانتظار سحب وتنفيذ SiteSensor مع تأكيد القراءة الراجعة.`,
      detailEn: `Verified via ${params.verificationMethod}; queued signed job ${job.id} awaiting SiteSensor confirmation.`,
    });

    return { approval: getApprovalById(params.tenantSlug, approval.id)!, queuedJob: job, executed: false };
  }

  // Lock 3: Distinct Second Approver strictly enforced on server!
  if (approval.status === "awaiting_second") {
    if (approval.primarySignerUserId && approval.primarySignerUserId === params.signerUserId) {
      appendAuditEntry({
        tenantSlug: params.tenantSlug,
        actor: params.signerName,
        category: "approval",
        severity: "warning",
        titleAr: `رفض محاولة توقيع مزدوج من نفس المستخدم (${approval.id})`,
        titleEn: `Blocked self-approval attempt on Lock 3 (${approval.id})`,
        detailAr: "سياسة الرقابة الثنائية (Four-Eyes) تمنع نفس الحساب من توقيع القفل الثاني والثالث معاً.",
        detailEn: "Four-Eyes policy strictly forbids the same user ID from signing both Lock 2 and Lock 3.",
      });
      return {
        error: "لا يمكن لنفس المستخدم توقيع القفل الثاني والثالث معاً — يجب موافقة مستخدم ثانٍ مختلف (Four-Eyes Control).",
        status: 403,
      };
    }

    const tenant = getTenantBySlug(params.tenantSlug)!;
    const beforeSnapshotJson = JSON.stringify(tenant);

    db.prepare(
      `UPDATE action_approvals
       SET second_signer_user_id = ?, second_signed_by = ?, second_signed_at_utc = ?,
           verification_method = ?, status = 'queued_for_sensor', before_snapshot_json = ?
       WHERE id = ? AND status = 'awaiting_second'`
    ).run(params.signerUserId, params.signerName, now, params.verificationMethod, beforeSnapshotJson, approval.id);

    const job = enqueueSensorJob({
      tenantSlug: params.tenantSlug,
      approvalId: approval.id,
      targetSensorId: params.targetSensorId ?? null,
      actionCode: approval.actionCode,
      targetScope: approval.targetId,
      payloadSha256: approval.canonicalHash,
      requiredApprovalLevel: "TwoPersonFourEyes",
    });

    appendAuditEntry({
      tenantSlug: params.tenantSlug,
      actor: params.signerName,
      category: "approval",
      severity: "secure",
      titleAr: `اكتمال الأقفال الثلاثة (شخصان مختلفان) وجدولة مهمة SiteSensor (${job.id})`,
      titleEn: `All 3 Locks verified by two distinct users; queued SiteSensor job (${job.id})`,
      detailAr: `الموافق الأول: ${approval.primarySignedBy ?? "—"} • الموافق الثاني: ${params.signerName} (${params.verificationMethod}) • بانتظار تنفيذ السينسور.`,
      detailEn: `Primary: ${approval.primarySignedBy ?? "-"} · Second: ${params.signerName} (${params.verificationMethod}) · Queued for SiteSensor.`,
    });

    return { approval: getApprovalById(params.tenantSlug, approval.id)!, queuedJob: job, executed: false };
  }

  return { error: "Invalid approval state transition.", status: 400 };
}

export function rejectApprovalRecord(
  tenantSlug: string,
  approvalId: string,
  actor: string,
  reason: string
): ActionApprovalItem | null {
  const approval = getApprovalById(tenantSlug, approvalId);
  if (!approval || (approval.status !== "pending" && approval.status !== "awaiting_second")) {
    return null;
  }
  db.prepare("UPDATE action_approvals SET status = 'rejected', rejection_reason = ? WHERE id = ?").run(
    reason,
    approvalId
  );
  db.prepare("UPDATE powershell_scripts SET status = 'rejected' WHERE approval_id = ?").run(approvalId);
  appendAuditEntry({
    tenantSlug,
    actor,
    category: "approval",
    severity: "warning",
    titleAr: `رفض طلب التنفيذ ${approvalId}`,
    titleEn: `Rejected approval request ${approvalId}`,
    detailAr: `السبب: ${reason}`,
    detailEn: `Reason: ${reason}`,
  });
  return getApprovalById(tenantSlug, approvalId);
}

export function rollbackApprovalRecord(
  tenantSlug: string,
  approvalId: string,
  actor: string
): ActionApprovalItem | null {
  const row = db
    .prepare("SELECT * FROM action_approvals WHERE tenant_slug = ? AND id = ? AND status = 'executed'")
    .get(tenantSlug, approvalId) as Record<string, unknown> | undefined;
  if (!row || !row.before_snapshot_json) return null;

  const previousTenantState = JSON.parse(String(row.before_snapshot_json)) as TenantStateData;
  saveTenantState(previousTenantState);

  db.prepare("UPDATE action_approvals SET status = 'rolled_back' WHERE id = ?").run(approvalId);
  appendAuditEntry({
    tenantSlug,
    actor,
    category: "rollback",
    severity: "warning",
    titleAr: `تراجع فوري (Rollback) عن الإجراء ${approvalId}`,
    titleEn: `Instant Rollback restored prior state for ${approvalId}`,
    detailAr: `تمت استعادة الحالة الأصلية الكاملة قبل تنفيذ ${String(row.action_code)}.`,
    detailEn: `Restored exact pre-execution snapshot prior to ${String(row.action_code)}.`,
  });

  return getApprovalById(tenantSlug, approvalId);
}

// ================= AUTHENTICATED AGENT HEARTBEAT (PERSISTED MONOTONIC SEQ) =================
export function validateAgentHeartbeat(
  agentId: string,
  presentedToken: string,
  sequenceNumber: number
): { accepted: boolean; reason: string } {
  const row = db.prepare("SELECT * FROM agent_sensors WHERE agent_id = ?").get(agentId) as
    | { tenant_slug: string; token_hash: string; last_seq: number; revoked: number }
    | undefined;
  if (!row) return { accepted: false, reason: "Unknown sensor identity." };
  if (row.revoked === 1) return { accepted: false, reason: "Sensor certificate revoked." };

  const presentedHash = hashOpaqueToken(presentedToken);
  const expectedBuf = Buffer.from(row.token_hash, "utf8");
  const actualBuf = Buffer.from(presentedHash, "utf8");
  if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
    return { accepted: false, reason: "Invalid sensor credential." };
  }

  if (!Number.isSafeInteger(sequenceNumber) || sequenceNumber <= row.last_seq) {
    return {
      accepted: false,
      reason: `Replay/out-of-order rejected (${sequenceNumber} <= ${row.last_seq}).`,
    };
  }
  // Prevent sequence jump DoS (e.g., jumping to MAX_SAFE_INTEGER)
  if (sequenceNumber > row.last_seq + 1000) {
    return { accepted: false, reason: "Abnormal sequence jump rejected." };
  }

  db.prepare("UPDATE agent_sensors SET last_seq = ?, last_heartbeat_utc = ? WHERE agent_id = ?").run(
    sequenceNumber,
    new Date().toISOString(),
    agentId
  );
  return { accepted: true, reason: "Accepted" };
}

// ================= CUSTOM GPO REGISTRY POLICIES =================
export interface CustomGpoRecord {
  id: string;
  tenantSlug: string;
  titleAr: string;
  titleEn: string;
  descAr: string;
  scope: "Computer Configuration" | "User Configuration";
  registryPath: string;
  valueName: string;
  valueType: string;
  valueData: string;
  targetOu: string;
  approvalId: string | null;
  createdBy: string;
  createdAtUtc: string;
}

export function listCustomGpos(tenantSlug: string): CustomGpoRecord[] {
  const rows = db
    .prepare("SELECT * FROM custom_gpo_policies WHERE tenant_slug = ? ORDER BY created_at_utc DESC")
    .all(tenantSlug) as Record<string, unknown>[];
  return rows.map((r) => ({
    id: String(r.id),
    tenantSlug: String(r.tenant_slug),
    titleAr: String(r.title_ar),
    titleEn: String(r.title_en),
    descAr: String(r.desc_ar),
    scope: String(r.scope) as CustomGpoRecord["scope"],
    registryPath: String(r.registry_path),
    valueName: String(r.value_name),
    valueType: String(r.value_type),
    valueData: String(r.value_data),
    targetOu: String(r.target_ou),
    approvalId: r.approval_id ? String(r.approval_id) : null,
    createdBy: String(r.created_by),
    createdAtUtc: String(r.created_at_utc),
  }));
}

export function insertCustomGpo(record: CustomGpoRecord): CustomGpoRecord {
  db.prepare(
    `INSERT INTO custom_gpo_policies (
      id, tenant_slug, title_ar, title_en, desc_ar, scope, registry_path,
      value_name, value_type, value_data, target_ou, approval_id, created_by, created_at_utc
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    record.id,
    record.tenantSlug,
    record.titleAr,
    record.titleEn,
    record.descAr,
    record.scope,
    record.registryPath,
    record.valueName,
    record.valueType,
    record.valueData,
    record.targetOu,
    record.approvalId,
    record.createdBy,
    record.createdAtUtc
  );
  return record;
}

// ================= GOVERNED POWERSHELL SCRIPTS =================
export interface PowerShellScriptRecord {
  id: string;
  tenantSlug: string;
  name: string;
  description: string;
  targetScope: string;
  scriptBody: string;
  sha256Hash: string;
  riskTier: "Low" | "Medium" | "High";
  findings: unknown[];
  approvalId: string | null;
  status: "pending_approval" | "executed" | "rejected";
  createdBy: string;
  createdAtUtc: string;
}

export function listPowerShellScripts(tenantSlug: string): PowerShellScriptRecord[] {
  const rows = db
    .prepare("SELECT * FROM powershell_scripts WHERE tenant_slug = ? ORDER BY created_at_utc DESC")
    .all(tenantSlug) as Record<string, unknown>[];
  return rows.map((r) => ({
    id: String(r.id),
    tenantSlug: String(r.tenant_slug),
    name: String(r.name),
    description: String(r.description),
    targetScope: String(r.target_scope),
    scriptBody: String(r.script_body),
    sha256Hash: String(r.sha256_hash),
    riskTier: String(r.risk_tier) as PowerShellScriptRecord["riskTier"],
    findings: JSON.parse(String(r.findings_json || "[]")),
    approvalId: r.approval_id ? String(r.approval_id) : null,
    status: String(r.status) as PowerShellScriptRecord["status"],
    createdBy: String(r.created_by),
    createdAtUtc: String(r.created_at_utc),
  }));
}

export function insertPowerShellScript(record: PowerShellScriptRecord): PowerShellScriptRecord {
  db.prepare(
    `INSERT INTO powershell_scripts (
      id, tenant_slug, name, description, target_scope, script_body,
      sha256_hash, risk_tier, findings_json, approval_id, status, created_by, created_at_utc
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    record.id,
    record.tenantSlug,
    record.name,
    record.description,
    record.targetScope,
    record.scriptBody,
    record.sha256Hash,
    record.riskTier,
    JSON.stringify(record.findings),
    record.approvalId,
    record.status,
    record.createdBy,
    record.createdAtUtc
  );
  return record;
}

// ================= SOC INCIDENT TRIAGE & RESPONSE PERSISTENCE =================
export interface DbSocIncident {
  id: string;
  tenantSlug: string;
  titleAr: string;
  titleEn: string;
  summaryAr: string;
  source: "Firewall" | "AD" | "NetworkRadar" | "Backup" | "PowerShell" | "IOC-Hunt";
  severity: SeverityKind;
  mitreTactic: string;
  mitreTechnique: string;
  affectedAsset: string;
  status: "open" | "investigating" | "contained" | "closed";
  assignee: string;
  playbookId: string | null;
  linkedApprovalId: string | null;
  notes: { atUtc: string; actor: string; text: string }[];
  createdAtUtc: string;
  updatedAtUtc: string;
}

function seedInitialIncidentsForTenant(tenant: TenantStateData): void {
  const now = new Date().toISOString();
  const initial: Omit<DbSocIncident, "tenantSlug">[] = [
    {
      id: `INC-${tenant.slug.slice(0, 3).toUpperCase()}-101`,
      titleAr: "نشاط تسميم LLMNR من جهاز غير مسجّل على الشبكة الداخلية",
      titleEn: "Rogue Host LLMNR Poisoning Responder Activity",
      summaryAr: "رصد جهاز غير منضم للدومين يستجيب لاستعلامات LLMNR على منفذ Switch فرعي لمحاولة اقتناص هاشات NTLM.",
      source: "NetworkRadar",
      severity: "critical",
      mitreTactic: "Credential Access",
      mitreTechnique: "T1557.001",
      affectedAsset: tenant.networkAssets.find((a) => a.trustState === "Rogue")?.ip ?? "10.10.20.15",
      status: "open",
      assignee: "SOC L2 Queue",
      playbookId: "PB-ROGUE-03",
      linkedApprovalId: null,
      notes: [
        {
          atUtc: now,
          actor: "Sanad SiteSensor",
          text: "تم رصد استجابات UDP/5355 غير مصرحة من عنوان MAC غير موجود في سجل AD Computers.",
        },
      ],
      createdAtUtc: now,
      updatedAtUtc: now,
    },
    {
      id: `INC-${tenant.slug.slice(0, 3).toUpperCase()}-102`,
      titleAr: "محاولات اتصال متكررة على قاعدة فايروول مفتوحة (WAN -> LAN)",
      titleEn: "Exposed WAN-to-LAN Permissive Firewall Policy Hits",
      summaryAr: "ارتفاع غير طبيعي في الضربات الواردة من الإنترنت على قاعدة مفتوحة بدون فحص IPS/UTM.",
      source: "Firewall",
      severity: "critical",
      mitreTactic: "Initial Access",
      mitreTechnique: "T1133",
      affectedAsset: tenant.firewalls[0]?.model ?? "FortiGate 100F",
      status: "investigating",
      assignee: "SOC L2 Queue",
      playbookId: "PB-FW-04",
      linkedApprovalId: null,
      notes: [
        {
          atUtc: now,
          actor: "Sanad 5-Tuple Solver",
          text: "القاعدة #14 تسمح بالمرور بدون UTM أو تقييد منفذ — يوصى بتشغيل خطة PB-FW-04.",
        },
      ],
      createdAtUtc: now,
      updatedAtUtc: now,
    },
    {
      id: `INC-${tenant.slug.slice(0, 3).toUpperCase()}-103`,
      titleAr: "حساب موظف سابق نشط مع صلاحية VPN وملفات حساسة",
      titleEn: "Dormant Former Employee Account with Active VPN",
      summaryAr: "حساب لم يسجل دخولاً منذ أكثر من 90 يوماً وما زال مفعّلاً داخل مجموعة VPN-Users.",
      source: "AD",
      severity: "high",
      mitreTactic: "Initial Access",
      mitreTechnique: "T1078",
      affectedAsset: tenant.adUsers.find((u) => u.daysSinceLogon >= 60)?.samAccountName ?? "a.samir",
      status: "open",
      assignee: "IAM Triage",
      playbookId: "PB-CRED-02",
      linkedApprovalId: null,
      notes: [],
      createdAtUtc: now,
      updatedAtUtc: now,
    },
    {
      id: `INC-${tenant.slug.slice(0, 3).toUpperCase()}-104`,
      titleAr: "خطر تشفير النسخ الاحتياطي (سيرفر الباك أب منضم للدومين ومتأخر)",
      titleEn: "Backup Host Ransomware Exposure & Stale Snapshot",
      summaryAr: "سيرفر النسخ الاحتياطي منضم لنفس الدومين ولم تكتمل آخر نسخة احتياطية بنجاح.",
      source: "Backup",
      severity: "high",
      mitreTactic: "Impact",
      mitreTechnique: "T1490",
      affectedAsset: tenant.backup.hostName,
      status: "open",
      assignee: "Backup Ops",
      playbookId: "PB-RANSOM-01",
      linkedApprovalId: null,
      notes: [],
      createdAtUtc: now,
      updatedAtUtc: now,
    },
  ];

  for (const inc of initial) {
    insertSocIncident({ ...inc, tenantSlug: tenant.slug });
  }
}

function mapIncidentRow(r: Record<string, unknown>): DbSocIncident {
  return {
    id: String(r.id),
    tenantSlug: String(r.tenant_slug),
    titleAr: String(r.title_ar),
    titleEn: String(r.title_en),
    summaryAr: String(r.summary_ar),
    source: String(r.source) as DbSocIncident["source"],
    severity: String(r.severity) as SeverityKind,
    mitreTactic: String(r.mitre_tactic),
    mitreTechnique: String(r.mitre_technique),
    affectedAsset: String(r.affected_asset),
    status: String(r.status) as DbSocIncident["status"],
    assignee: String(r.assignee),
    playbookId: r.playbook_id ? String(r.playbook_id) : null,
    linkedApprovalId: r.linked_approval_id ? String(r.linked_approval_id) : null,
    notes: JSON.parse(String(r.notes_json || "[]")),
    createdAtUtc: String(r.created_at_utc),
    updatedAtUtc: String(r.updated_at_utc),
  };
}

export function listSocIncidents(tenantSlug: string): DbSocIncident[] {
  const rows = db
    .prepare("SELECT * FROM security_incidents WHERE tenant_slug = ? ORDER BY updated_at_utc DESC")
    .all(tenantSlug) as Record<string, unknown>[];
  return rows.map(mapIncidentRow);
}

export function getSocIncidentById(tenantSlug: string, id: string): DbSocIncident | null {
  const row = db
    .prepare("SELECT * FROM security_incidents WHERE tenant_slug = ? AND id = ?")
    .get(tenantSlug, id) as Record<string, unknown> | undefined;
  return row ? mapIncidentRow(row) : null;
}

export function insertSocIncident(inc: DbSocIncident): DbSocIncident {
  db.prepare(
    `INSERT OR IGNORE INTO security_incidents (
      id, tenant_slug, title_ar, title_en, summary_ar, source, severity,
      mitre_tactic, mitre_technique, affected_asset, status, assignee,
      playbook_id, linked_approval_id, notes_json, created_at_utc, updated_at_utc
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    inc.id,
    inc.tenantSlug,
    inc.titleAr,
    inc.titleEn,
    inc.summaryAr,
    inc.source,
    inc.severity,
    inc.mitreTactic,
    inc.mitreTechnique,
    inc.affectedAsset,
    inc.status,
    inc.assignee,
    inc.playbookId,
    inc.linkedApprovalId,
    JSON.stringify(inc.notes),
    inc.createdAtUtc,
    inc.updatedAtUtc
  );
  return inc;
}

export function updateSocIncident(params: {
  tenantSlug: string;
  id: string;
  status?: DbSocIncident["status"];
  assignee?: string;
  linkedApprovalId?: string;
  note?: { actor: string; text: string };
}): DbSocIncident | null {
  const current = getSocIncidentById(params.tenantSlug, params.id);
  if (!current) return null;
  const now = new Date().toISOString();
  const nextNotes = params.note
    ? [...current.notes, { atUtc: now, actor: params.note.actor, text: params.note.text }]
    : current.notes;
  db.prepare(
    `UPDATE security_incidents
     SET status = ?, assignee = ?, linked_approval_id = ?, notes_json = ?, updated_at_utc = ?
     WHERE tenant_slug = ? AND id = ?`
  ).run(
    params.status ?? current.status,
    params.assignee ?? current.assignee,
    params.linkedApprovalId ?? current.linkedApprovalId,
    JSON.stringify(nextNotes),
    now,
    params.tenantSlug,
    params.id
  );
  return getSocIncidentById(params.tenantSlug, params.id);
}

// ================= SITESENSOR PROVISIONING, LIVE TELEMETRY & SIGNED JOB QUEUE =================
export interface SensorJobRecord {
  id: string;
  tenantSlug: string;
  approvalId: string;
  targetSensorId: string | null;
  actionCode: string;
  targetScope: string;
  payloadSha256: string;
  nonce: string;
  issuedAtUtc: string;
  expiresAtUtc: string;
  requiredApprovalLevel: "SingleApprover" | "TwoPersonFourEyes";
  ed25519Signature: string;
  status: "queued" | "dispatched" | "completed" | "failed";
  transcript: string | null;
  executedBySensor: string | null;
  createdAtUtc: string;
  completedAtUtc: string | null;
}

export interface AgentSensorRow {
  agentId: string;
  tenantSlug: string;
  lastSeq: number;
  revoked: boolean;
  lastHeartbeatUtc: string;
}

export interface SensorTelemetrySnapshot {
  sensorId: string;
  tenantSlug: string;
  hostName: string;
  osVersion: string;
  agentMode: "ReadOnlyAssessor" | "DelegatedOperator";
  ipAddresses: string[];
  arpNeighbors: { ip: string; mac: string; interfaceName?: string }[];
  services: { name: string; status: string }[];
  firewallRules: { name: string; direction: string; action: string; port?: string; enabled: boolean }[];
  localUsers: { name: string; enabled: boolean }[];
  collectedAtUtc: string;
  receivedAtUtc: string;
}

export function listAgentSensorsForTenant(tenantSlug: string): AgentSensorRow[] {
  const rows = db
    .prepare("SELECT agent_id, tenant_slug, last_seq, revoked, last_heartbeat_utc FROM agent_sensors WHERE tenant_slug = ? ORDER BY agent_id ASC")
    .all(tenantSlug) as Record<string, unknown>[];
  return rows.map((r) => ({
    agentId: String(r.agent_id),
    tenantSlug: String(r.tenant_slug),
    lastSeq: Number(r.last_seq),
    revoked: Number(r.revoked) === 1,
    lastHeartbeatUtc: String(r.last_heartbeat_utc),
  }));
}

export function enrollTenantSensor(params: {
  tenantSlug: string;
  siteNameAr: string;
  siteNameEn: string;
  hostName: string;
  mode: "ReadOnlyAssessor" | "DelegatedOperator";
}): { agentId: string; oneTimeToken: string; lastSeq: number; lastHeartbeatUtc: string } {
  const agentId = `SNS-${params.tenantSlug.slice(0, 3).toUpperCase()}-${crypto.randomInt(100, 999)}`;
  const oneTimeToken = `snd_sensor_${crypto.randomBytes(24).toString("base64url")}`;
  const tokenHash = hashOpaqueToken(oneTimeToken);
  const now = new Date().toISOString();

  db.prepare(
    `INSERT INTO agent_sensors (agent_id, tenant_slug, token_hash, last_seq, revoked, last_heartbeat_utc)
     VALUES (?, ?, ?, 1, 0, ?)`
  ).run(agentId, params.tenantSlug, tokenHash, now);

  const tenant = getTenantBySlug(params.tenantSlug);
  if (tenant) {
    tenant.sensors.push({
      id: agentId,
      siteNameAr: params.siteNameAr,
      siteNameEn: params.siteNameEn,
      hostName: params.hostName,
      version: "v2.0.0 (.NET 10 Native Service)",
      mode: params.mode,
      transport: "gRPC-mTLS",
      lastSeq: 1,
      lastHeartbeatUtc: now,
      online: true,
      dpapiBufferEntries: 0,
    });
    saveTenantState(tenant);
  }

  return { agentId, oneTimeToken, lastSeq: 1, lastHeartbeatUtc: now };
}

export function revokeTenantSensor(tenantSlug: string, agentId: string): boolean {
  const res = db
    .prepare("UPDATE agent_sensors SET revoked = 1 WHERE tenant_slug = ? AND agent_id = ?")
    .run(tenantSlug, agentId);
  if (Number(res.changes) === 0) return false;
  const tenant = getTenantBySlug(tenantSlug);
  if (tenant) {
    for (const s of tenant.sensors) {
      if (s.id === agentId) s.online = false;
    }
    saveTenantState(tenant);
  }
  return true;
}

export function bumpSensorHeartbeatInTenant(tenantSlug: string, agentId: string): { lastSeq: number; lastHeartbeatUtc: string } | null {
  const row = db
    .prepare("SELECT last_seq, revoked FROM agent_sensors WHERE tenant_slug = ? AND agent_id = ?")
    .get(tenantSlug, agentId) as { last_seq: number; revoked: number } | undefined;
  if (!row || row.revoked === 1) return null;
  const nextSeq = row.last_seq + 1;
  const now = new Date().toISOString();
  db.prepare("UPDATE agent_sensors SET last_seq = ?, last_heartbeat_utc = ? WHERE agent_id = ?").run(
    nextSeq,
    now,
    agentId
  );
  const tenant = getTenantBySlug(tenantSlug);
  if (tenant) {
    for (const s of tenant.sensors) {
      if (s.id === agentId) {
        s.lastSeq = nextSeq;
        s.lastHeartbeatUtc = now;
        s.online = true;
      }
    }
    saveTenantState(tenant);
  }
  return { lastSeq: nextSeq, lastHeartbeatUtc: now };
}

export function verifyAgentCredentials(agentId: string, presentedToken: string): { valid: boolean; tenantSlug?: string; agentId?: string } {
  const row = db.prepare("SELECT agent_id, tenant_slug, token_hash, revoked FROM agent_sensors WHERE agent_id = ?").get(agentId) as
    | { agent_id: string; tenant_slug: string; token_hash: string; revoked: number }
    | undefined;
  if (!row || row.revoked === 1) return { valid: false };
  const presentedHash = hashOpaqueToken(presentedToken);
  const expectedBuf = Buffer.from(row.token_hash, "utf8");
  const actualBuf = Buffer.from(presentedHash, "utf8");
  if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
    return { valid: false };
  }
  return { valid: true, tenantSlug: row.tenant_slug, agentId: row.agent_id };
}

export function authenticateAgentByTokenOnly(presentedToken: string): { valid: boolean; tenantSlug?: string; agentId?: string } {
  const presentedHash = hashOpaqueToken(presentedToken);
  const row = db
    .prepare("SELECT agent_id, tenant_slug, revoked FROM agent_sensors WHERE token_hash = ? LIMIT 1")
    .get(presentedHash) as { agent_id: string; tenant_slug: string; revoked: number } | undefined;
  if (!row || row.revoked === 1) return { valid: false };
  return { valid: true, tenantSlug: row.tenant_slug, agentId: row.agent_id };
}

export function saveSensorTelemetry(snapshot: Omit<SensorTelemetrySnapshot, "receivedAtUtc">): SensorTelemetrySnapshot {
  const receivedAtUtc = new Date().toISOString();
  db.prepare(
    `INSERT OR REPLACE INTO sensor_telemetry (
      sensor_id, tenant_slug, host_name, os_version, agent_mode,
      ip_addresses_json, arp_neighbors_json, services_json, firewall_rules_json, local_users_json,
      collected_at_utc, received_at_utc
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    snapshot.sensorId,
    snapshot.tenantSlug,
    snapshot.hostName,
    snapshot.osVersion,
    snapshot.agentMode,
    JSON.stringify(snapshot.ipAddresses),
    JSON.stringify(snapshot.arpNeighbors),
    JSON.stringify(snapshot.services),
    JSON.stringify(snapshot.firewallRules),
    JSON.stringify(snapshot.localUsers),
    snapshot.collectedAtUtc,
    receivedAtUtc
  );
  bumpSensorHeartbeatInTenant(snapshot.tenantSlug, snapshot.sensorId);
  return { ...snapshot, receivedAtUtc };
}

export function listSensorTelemetry(tenantSlug: string): SensorTelemetrySnapshot[] {
  const rows = db
    .prepare("SELECT * FROM sensor_telemetry WHERE tenant_slug = ? ORDER BY received_at_utc DESC")
    .all(tenantSlug) as Record<string, unknown>[];
  return rows.map((r) => ({
    sensorId: String(r.sensor_id),
    tenantSlug: String(r.tenant_slug),
    hostName: String(r.host_name),
    osVersion: String(r.os_version),
    agentMode: (String(r.agent_mode) === "DelegatedOperator" ? "DelegatedOperator" : "ReadOnlyAssessor"),
    ipAddresses: JSON.parse(String(r.ip_addresses_json || "[]")),
    arpNeighbors: JSON.parse(String(r.arp_neighbors_json || "[]")),
    services: JSON.parse(String(r.services_json || "[]")),
    firewallRules: JSON.parse(String(r.firewall_rules_json || "[]")),
    localUsers: JSON.parse(String(r.local_users_json || "[]")),
    collectedAtUtc: String(r.collected_at_utc),
    receivedAtUtc: String(r.received_at_utc),
  }));
}

export function enqueueSensorJob(params: {
  tenantSlug: string;
  approvalId: string;
  targetSensorId?: string | null;
  actionCode: string;
  targetScope: string;
  payloadSha256: string;
  requiredApprovalLevel?: "SingleApprover" | "TwoPersonFourEyes";
  ttlMinutes?: number;
}): SensorJobRecord {
  const id = `JOB-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
  const now = new Date();
  const issuedAtUtc = now.toISOString();
  const expiresAtUtc = new Date(now.getTime() + (params.ttlMinutes ?? 15) * 60 * 1000).toISOString();
  const nonce = crypto.randomBytes(16).toString("hex");
  const requiredApprovalLevel = params.requiredApprovalLevel ?? "SingleApprover";
  const targetSensorId = params.targetSensorId ?? null;

  const canonicalJob = JSON.stringify({
    jobId: id,
    tenantSlug: params.tenantSlug,
    approvalId: params.approvalId,
    targetSensorId,
    actionCode: params.actionCode,
    targetScope: params.targetScope,
    payloadSha256: params.payloadSha256,
    nonce,
    issuedAtUtc,
    expiresAtUtc,
    requiredApprovalLevel,
  });
  const { signatureBase64 } = signCanonicalEnvelope(canonicalJob);

  const job: SensorJobRecord = {
    id,
    tenantSlug: params.tenantSlug,
    approvalId: params.approvalId,
    targetSensorId,
    actionCode: params.actionCode,
    targetScope: params.targetScope,
    payloadSha256: params.payloadSha256,
    nonce,
    issuedAtUtc,
    expiresAtUtc,
    requiredApprovalLevel,
    ed25519Signature: signatureBase64,
    status: "queued",
    transcript: null,
    executedBySensor: null,
    createdAtUtc: issuedAtUtc,
    completedAtUtc: null,
  };

  db.prepare(
    `INSERT INTO sensor_jobs (
      id, tenant_slug, approval_id, target_sensor_id, action_code, target_scope, payload_sha256,
      nonce, issued_at_utc, expires_at_utc, required_approval_level, ed25519_signature,
      status, transcript, executed_by_sensor, created_at_utc, completed_at_utc
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, NULL)`
  ).run(
    job.id,
    job.tenantSlug,
    job.approvalId,
    job.targetSensorId,
    job.actionCode,
    job.targetScope,
    job.payloadSha256,
    job.nonce,
    job.issuedAtUtc,
    job.expiresAtUtc,
    job.requiredApprovalLevel,
    job.ed25519Signature,
    job.status,
    job.createdAtUtc
  );
  return job;
}

export function listSensorJobs(tenantSlug: string): SensorJobRecord[] {
  const rows = db
    .prepare("SELECT * FROM sensor_jobs WHERE tenant_slug = ? ORDER BY created_at_utc DESC LIMIT 40")
    .all(tenantSlug) as Record<string, unknown>[];
  return rows.map((r) => ({
    id: String(r.id),
    tenantSlug: String(r.tenant_slug),
    approvalId: String(r.approval_id),
    targetSensorId: r.target_sensor_id ? String(r.target_sensor_id) : null,
    actionCode: String(r.action_code),
    targetScope: String(r.target_scope),
    payloadSha256: String(r.payload_sha256),
    nonce: String(r.nonce || ""),
    issuedAtUtc: String(r.issued_at_utc || r.created_at_utc),
    expiresAtUtc: String(r.expires_at_utc || "2099-01-01T00:00:00.000Z"),
    requiredApprovalLevel:
      String(r.required_approval_level) === "TwoPersonFourEyes" ? "TwoPersonFourEyes" : "SingleApprover",
    ed25519Signature: String(r.ed25519_signature || ""),
    status: String(r.status) as SensorJobRecord["status"],
    transcript: r.transcript ? String(r.transcript) : null,
    executedBySensor: r.executed_by_sensor ? String(r.executed_by_sensor) : null,
    createdAtUtc: String(r.created_at_utc),
    completedAtUtc: r.completed_at_utc ? String(r.completed_at_utc) : null,
  }));
}

export function completeSensorJob(params: {
  tenantSlug: string;
  jobId: string;
  sensorId: string;
  transcript: string;
  success: boolean;
}): SensorJobRecord | null {
  const now = new Date().toISOString();
  // Atomic one-time state transition: rejects duplicate completions, wrong target sensor, or expired jobs
  const res = db
    .prepare(
      `UPDATE sensor_jobs
       SET status = ?, transcript = ?, executed_by_sensor = ?, completed_at_utc = ?
       WHERE tenant_slug = ? AND id = ? AND status = 'queued'
         AND (target_sensor_id IS NULL OR target_sensor_id = ?)
         AND expires_at_utc > ?`
    )
    .run(
      params.success ? "completed" : "failed",
      params.transcript,
      params.sensorId,
      now,
      params.tenantSlug,
      params.jobId,
      params.sensorId,
      now
    );

  if (Number(res.changes) === 0) return null;

  const job = listSensorJobs(params.tenantSlug).find((j) => j.id === params.jobId) ?? null;
  if (job && params.success) {
    const approval = getApprovalById(params.tenantSlug, job.approvalId);
    if (approval && approval.status === "queued_for_sensor") {
      const tenant = getTenantBySlug(params.tenantSlug);
      if (tenant) {
        applyCompiledActionToTenant(tenant, approval);
        saveTenantState(tenant);
      }
      db.prepare(
        "UPDATE action_approvals SET status = 'executed' WHERE tenant_slug = ? AND id = ? AND status = 'queued_for_sensor'"
      ).run(params.tenantSlug, approval.id);
      db.prepare("UPDATE powershell_scripts SET status = 'executed' WHERE approval_id = ?").run(approval.id);
      appendAuditEntry({
        tenantSlug: params.tenantSlug,
        actor: params.sensorId,
        category: "remediation",
        severity: "secure",
        titleAr: `تأكيد التنفيذ الفعلي من SiteSensor: ${approval.titleAr}`,
        titleEn: `SiteSensor confirmed execution: ${approval.titleEn}`,
        detailAr: `المهمة ${job.id} (${job.actionCode}) اكتملت بنجاح وتم التحقق من التنفيذ.`,
        detailEn: `Signed job ${job.id} (${job.actionCode}) completed with verified proof.`,
      });
    }
  }
  return job;
}

// ================= WEBAUTHN PASSKEY CREDENTIALS & CHALLENGES =================
export interface WebAuthnCredentialRecord {
  id: string;
  userId: string;
  credentialId: string;
  publicKeySpki: string | null;
  label: string;
  signCount: number;
  createdAtUtc: string;
}

export function issueWebAuthnChallenge(
  userId: string,
  purpose: "register" | "sign",
  approvalId?: string
): { challenge: string; expiresAtMs: number } {
  const challenge = crypto.randomBytes(32).toString("base64url");
  const expiresAtMs = Date.now() + 120_000;
  db.prepare(
    `INSERT INTO webauthn_challenges (challenge, user_id, purpose, approval_id, expires_at_ms, consumed)
     VALUES (?, ?, ?, ?, ?, 0)`
  ).run(challenge, userId, purpose, approvalId ?? null, expiresAtMs);
  return { challenge, expiresAtMs };
}

export function consumeWebAuthnChallenge(
  challenge: string,
  userId: string,
  purpose: "register" | "sign"
): boolean {
  const row = db
    .prepare(
      "SELECT expires_at_ms, consumed FROM webauthn_challenges WHERE challenge = ? AND user_id = ? AND purpose = ?"
    )
    .get(challenge, userId, purpose) as { expires_at_ms: number; consumed: number } | undefined;
  if (!row || row.consumed === 1 || Date.now() > row.expires_at_ms) return false;
  const upd = db
    .prepare("UPDATE webauthn_challenges SET consumed = 1 WHERE challenge = ? AND consumed = 0")
    .run(challenge);
  return Number(upd.changes) === 1;
}

export function saveWebAuthnCredential(params: {
  userId: string;
  credentialId: string;
  publicKeySpki: string | null;
  label: string;
}): WebAuthnCredentialRecord {
  const rec: WebAuthnCredentialRecord = {
    id: `PK-${crypto.randomBytes(4).toString("hex").toUpperCase()}`,
    userId: params.userId,
    credentialId: params.credentialId,
    publicKeySpki: params.publicKeySpki,
    label: params.label,
    signCount: 0,
    createdAtUtc: new Date().toISOString(),
  };
  db.prepare(
    `INSERT INTO webauthn_credentials (id, user_id, credential_id, public_key_spki, label, sign_count, created_at_utc)
     VALUES (?, ?, ?, ?, ?, 0, ?)`
  ).run(rec.id, rec.userId, rec.credentialId, rec.publicKeySpki, rec.label, rec.createdAtUtc);
  return rec;
}

export function listUserWebAuthnCredentials(userId: string): WebAuthnCredentialRecord[] {
  const rows = db
    .prepare("SELECT * FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at_utc DESC")
    .all(userId) as Record<string, unknown>[];
  return rows.map((r) => ({
    id: String(r.id),
    userId: String(r.user_id),
    credentialId: String(r.credential_id),
    publicKeySpki: r.public_key_spki ? String(r.public_key_spki) : null,
    label: String(r.label),
    signCount: Number(r.sign_count),
    createdAtUtc: String(r.created_at_utc),
  }));
}

export function deleteUserWebAuthnCredential(userId: string, id: string): boolean {
  const res = db
    .prepare("DELETE FROM webauthn_credentials WHERE user_id = ? AND id = ?")
    .run(userId, id);
  return Number(res.changes) > 0;
}

// ================= OUTBOUND WEBHOOK CHANNELS (SSRF-SAFE, MASKED) =================
export interface TenantWebhookRecord {
  id: string;
  tenantSlug: string;
  channelType: "telegram" | "teams" | "slack" | "webhook";
  label: string;
  maskedUrl: string;
  events: string[];
  enabled: boolean;
  lastDispatchedUtc: string | null;
  createdAtUtc: string;
}

export function listTenantWebhooks(tenantSlug: string): TenantWebhookRecord[] {
  const rows = db
    .prepare("SELECT * FROM tenant_webhooks WHERE tenant_slug = ? ORDER BY created_at_utc DESC")
    .all(tenantSlug) as Record<string, unknown>[];
  return rows.map((r) => ({
    id: String(r.id),
    tenantSlug: String(r.tenant_slug),
    channelType: String(r.channel_type) as TenantWebhookRecord["channelType"],
    label: String(r.label),
    maskedUrl: String(r.masked_url),
    events: JSON.parse(String(r.events_json || "[]")),
    enabled: Number(r.enabled) === 1,
    lastDispatchedUtc: r.last_dispatched_utc ? String(r.last_dispatched_utc) : null,
    createdAtUtc: String(r.created_at_utc),
  }));
}

export function insertTenantWebhook(params: {
  tenantSlug: string;
  channelType: "telegram" | "teams" | "slack" | "webhook";
  label: string;
  rawUrl: string;
  events: string[];
}): TenantWebhookRecord {
  const parsed = new URL(params.rawUrl);
  const maskedUrl = `${parsed.protocol}//${parsed.hostname}/***[SEALED]`;
  const record: TenantWebhookRecord = {
    id: `WH-${crypto.randomBytes(3).toString("hex").toUpperCase()}`,
    tenantSlug: params.tenantSlug,
    channelType: params.channelType,
    label: params.label,
    maskedUrl,
    events: params.events,
    enabled: true,
    lastDispatchedUtc: null,
    createdAtUtc: new Date().toISOString(),
  };
  db.prepare(
    `INSERT INTO tenant_webhooks (
      id, tenant_slug, channel_type, label, masked_url, url_hash, events_json, enabled, last_dispatched_utc, created_at_utc
    ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, NULL, ?)`
  ).run(
    record.id,
    record.tenantSlug,
    record.channelType,
    record.label,
    record.maskedUrl,
    hashOpaqueToken(params.rawUrl),
    JSON.stringify(record.events),
    record.createdAtUtc
  );
  return record;
}

export function deleteTenantWebhook(tenantSlug: string, webhookId: string): boolean {
  const res = db
    .prepare("DELETE FROM tenant_webhooks WHERE tenant_slug = ? AND id = ?")
    .run(tenantSlug, webhookId);
  return Number(res.changes) > 0;
}

// ================= MCP JSON-RPC 2.0 INVOCATION LOG =================
export interface McpInvocationRecord {
  id: string;
  tenantSlug: string;
  actor: string;
  toolName: string;
  accessMode: "read_only" | "approval_gated";
  status: string;
  approvalId: string | null;
  durationMs: number;
  createdAtUtc: string;
}

export function recordMcpInvocation(params: Omit<McpInvocationRecord, "id" | "createdAtUtc">): McpInvocationRecord {
  const rec: McpInvocationRecord = {
    ...params,
    id: `MCP-${crypto.randomBytes(3).toString("hex").toUpperCase()}`,
    createdAtUtc: new Date().toISOString(),
  };
  db.prepare(
    `INSERT INTO mcp_invocations (
      id, tenant_slug, actor, tool_name, access_mode, status, approval_id, duration_ms, created_at_utc
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    rec.id,
    rec.tenantSlug,
    rec.actor,
    rec.toolName,
    rec.accessMode,
    rec.status,
    rec.approvalId,
    rec.durationMs,
    rec.createdAtUtc
  );
  return rec;
}

export function listMcpInvocations(tenantSlug: string): McpInvocationRecord[] {
  const rows = db
    .prepare("SELECT * FROM mcp_invocations WHERE tenant_slug = ? ORDER BY created_at_utc DESC LIMIT 25")
    .all(tenantSlug) as Record<string, unknown>[];
  return rows.map((r) => ({
    id: String(r.id),
    tenantSlug: String(r.tenant_slug),
    actor: String(r.actor),
    toolName: String(r.tool_name),
    accessMode: String(r.access_mode) as McpInvocationRecord["accessMode"],
    status: String(r.status),
    approvalId: r.approval_id ? String(r.approval_id) : null,
    durationMs: Number(r.duration_ms),
    createdAtUtc: String(r.created_at_utc),
  }));
}


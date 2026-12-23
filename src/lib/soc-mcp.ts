import type { ActionRiskTier, SeverityKind, TenantStateData } from "./types";
import { containsUnsafePayload, sanitizePlainText } from "./security";

// ================= TENANT ISOLATION & RBAC POLICY =================
export type UserRole = "admin" | "msp_admin" | "operator";

export function canAccessTenant(
  auth: { role: UserRole; tid: string },
  requestedTenantSlug: string
): boolean {
  const cleanSlug = requestedTenantSlug.trim().toLowerCase();
  if (!cleanSlug || !/^[a-z0-9-]{2,48}$/.test(cleanSlug)) return false;
  if (auth.role === "msp_admin") return true;
  return auth.tid.trim().toLowerCase() === cleanSlug;
}

export function canManageSecuritySettings(role: UserRole): boolean {
  return role === "admin" || role === "msp_admin";
}

// ================= SOC INCIDENT TRIAGE STATE MACHINE =================
export type IncidentStatus = "open" | "investigating" | "contained" | "closed";

export interface SocIncidentRecord {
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
  status: IncidentStatus;
  assignee: string;
  playbookId?: string;
  linkedApprovalId?: string;
  notes: { atUtc: string; actor: string; text: string }[];
  createdAtUtc: string;
  updatedAtUtc: string;
}

const VALID_TRANSITIONS: Record<IncidentStatus, IncidentStatus[]> = {
  open: ["investigating", "contained", "closed"],
  investigating: ["contained", "closed", "open"],
  contained: ["closed", "investigating"],
  closed: ["investigating"],
};

export function isValidIncidentTransition(from: IncidentStatus, to: IncidentStatus): boolean {
  if (from === to) return true;
  return VALID_TRANSITIONS[from]?.includes(to) ?? false;
}

// ================= INCIDENT RESPONSE PLAYBOOKS (ZERO RAW SHELL) =================
export interface IncidentPlaybookDef {
  id: string;
  code: string;
  nameAr: string;
  nameEn: string;
  mitreTactic: string;
  mitreTechnique: string;
  riskTier: ActionRiskTier;
  actionCode: string;
  descriptionAr: string;
  stepsAr: string[];
  stepsEn: string[];
}

export const SOC_PLAYBOOKS: IncidentPlaybookDef[] = [
  {
    id: "PB-RANSOM-01",
    code: "SOC.Playbook.RansomwareContain",
    nameAr: "احتواء فوري لهجوم الفدية (Ransomware Containment)",
    nameEn: "Immediate Ransomware Containment Playbook",
    mitreTactic: "Impact / Lateral Movement",
    mitreTechnique: "T1486 / T1021.002",
    riskTier: "High",
    actionCode: "SOC.Playbook.Execute",
    descriptionAr:
      "عزل الجهاز المشتبه به عن الشبكة، تعطيل الحساب المرتبط مؤقتاً، قفل SMBv1، وتجميد نسخة Veeam الاحتياطية لمنع تشفيرها.",
    stepsAr: [
      "1. عزل منفذ الشبكة/الجهاز المستهدف عن VLAN السيرفرات الداخلية",
      "2. فرض سياسة إغلاق SMBv1 وتوقيع SMB Signing على النطاق المتأثر",
      "3. تعطيل الجلسات النشطة وتأمين سيرفر النسخ الاحتياطي (Veeam Isolation)",
      "4. حفظ Snapshot كاملة قبل التنفيذ لضمان التراجع الفوري (Rollback)",
    ],
    stepsEn: [
      "1. Isolate target host from internal server VLAN",
      "2. Enforce SMBv1 block and SMB Signing on affected OU",
      "3. Revoke active sessions and verify Veeam backup host isolation",
      "4. Capture pre-execution vault snapshot for instant rollback",
    ],
  },
  {
    id: "PB-CRED-02",
    code: "SOC.Playbook.CompromisedAccount",
    nameAr: "عزل حساب مخترق وإلغاء الجلسات (Compromised Credential Lockdown)",
    nameEn: "Compromised Identity & VPN Session Lockdown",
    mitreTactic: "Credential Access / Initial Access",
    mitreTechnique: "T1078 / T1110",
    riskTier: "Medium",
    actionCode: "AD.OffboardUserFull",
    descriptionAr:
      "تعطيل الحساب فوراً في Active Directory، نقله إلى OU=Quarantine، سحب عضوية VPN والمجموعات الحساسة، وإلغاء تذاكر Kerberos.",
    stepsAr: [
      "1. تعطيل الحساب (ACCOUNTDISABLE) وإلغاء تذاكر Kerberos/TGT",
      "2. إزالة العضوية من VPN-Users ومجموعات الصلاحيات الحساسة",
      "3. نقل الحساب إلى OU=Quarantine مع حفظ حالة العضويات السابقة",
    ],
    stepsEn: [
      "1. Disable AD account and revoke active Kerberos/VPN sessions",
      "2. Strip VPN-Users and privileged security group memberships",
      "3. Move account to OU=Quarantine with full before-snapshot",
    ],
  },
  {
    id: "PB-ROGUE-03",
    code: "SOC.Playbook.RogueHostQuarantine",
    nameAr: "عزل جهاز دخيل وإيقاف تسميم LLMNR (Rogue Host Quarantine)",
    nameEn: "Rogue Device Quarantine & LLMNR Poisoning Mitigation",
    mitreTactic: "Credential Access / Discovery",
    mitreTechnique: "T1557.001",
    riskTier: "High",
    actionCode: "NET.QuarantineRogueAsset",
    descriptionAr:
      "حظر عنوان MAC/IP للجهاز غير المصرح على الجدار الناري وتطبيق سياسة تعطيل LLMNR و NetBIOS على كل أجهزة العمل.",
    stepsAr: [
      "1. وضع الجهاز الدخيل في حالة عزل (Quarantined) وحجب مروره للـ VLAN الداخلية",
      "2. نشر قالب SANAD-Disable-LLMNR لإيقاف سرقة هاشات NTLM",
      "3. توثيق المنفذ (Switch Port) في السجل الجنائي لمتابعة فريق الشبكات",
    ],
    stepsEn: [
      "1. Quarantine rogue MAC/IP and block lateral VLAN traffic",
      "2. Enforce SANAD-Disable-LLMNR across workstation OU",
      "3. Record switch port evidence in SHA-256 forensic ledger",
    ],
  },
  {
    id: "PB-FW-04",
    code: "SOC.Playbook.FirewallEmergencyLock",
    nameAr: "إغلاق فوري لقواعد الفايروول المكشوفة (WAN Exposure Lockdown)",
    nameEn: "Emergency WAN-to-LAN / RDP Firewall Lockdown",
    mitreTactic: "Initial Access",
    mitreTechnique: "T1133 / T1190",
    riskTier: "High",
    actionCode: "FW.DisableUnsafeRule",
    descriptionAr:
      "أخذ نسخة مشفرة من إعدادات الجدار الناري، تعطيل القواعد المفتوحة (Any-Any / WAN RDP)، وتفعيل فحص IPS/UTM والتسجيل.",
    stepsAr: [
      "1. أخذ Snapshot مشفرة لإعدادات الفايروول قبل التعديل",
      "2. تعطيل القاعدة المفتوحة من الإنترنت (WAN -> LAN Any/RDP)",
      "3. الإبقاء على أنفاق IPsec VPN المعتمدة فقط دون تعطيل الفروع",
    ],
    stepsEn: [
      "1. Capture AES-256-GCM firewall config snapshot",
      "2. Disable permissive WAN-to-LAN Any-Any / RDP rule",
      "3. Preserve site-to-site IPsec VPN tunnels intact",
    ],
  },
];

export function buildPlaybookExecutionPlan(
  playbookId: string,
  targetAsset: string
): {
  playbook: IncidentPlaybookDef;
  target: string;
  dryRunLinesAr: string[];
  dryRunLinesEn: string[];
} | null {
  const pb = SOC_PLAYBOOKS.find((p) => p.id === playbookId);
  if (!pb) return null;
  const cleanTarget = sanitizePlainText(targetAsset).slice(0, 120);
  if (!cleanTarget || containsUnsafePayload(cleanTarget)) return null;
  return {
    playbook: pb,
    target: cleanTarget,
    dryRunLinesAr: [
      `  Playbook: ${pb.id} (${pb.code}) | MITRE ${pb.mitreTechnique}`,
      `  Target Asset/Scope: ${cleanTarget}`,
      ...pb.stepsAr.map((s) => `+ ${s}`),
    ],
    dryRunLinesEn: [
      `  Playbook: ${pb.id} (${pb.code}) | MITRE ${pb.mitreTechnique}`,
      `  Target Asset/Scope: ${cleanTarget}`,
      ...pb.stepsEn.map((s) => `+ ${s}`),
    ],
  };
}

// ================= DETERMINISTIC IOC THREAT HUNTER =================
export interface IocHuntHit {
  id: string;
  indicator: string;
  indicatorType: "IP" | "Port" | "Identity" | "Backup" | "Rule";
  severity: SeverityKind;
  mitreTactic: string;
  mitreTechnique: string;
  matchedAsset: string;
  titleAr: string;
  titleEn: string;
  evidenceAr: string;
  recommendedPlaybookId: string;
}

export function runDeterministicIocHunt(
  tenant: TenantStateData,
  customIndicator?: string
): IocHuntHit[] {
  const hits: IocHuntHit[] = [];
  const query = sanitizePlainText(customIndicator ?? "").toLowerCase();

  // 1. Rogue hosts & LLMNR responder ports (5355)
  for (const asset of tenant.networkAssets) {
    const matchesCustom =
      query &&
      (asset.ip.toLowerCase().includes(query) ||
        asset.mac.toLowerCase().includes(query) ||
        asset.hostname.toLowerCase().includes(query));
    if (asset.trustState === "Rogue" || asset.llmnrPoisoning || matchesCustom) {
      hits.push({
        id: `IOC-NET-${asset.id}`,
        indicator: `${asset.ip} (${asset.mac})`,
        indicatorType: "IP",
        severity: asset.llmnrPoisoning ? "critical" : "high",
        mitreTactic: "Credential Access",
        mitreTechnique: "T1557.001",
        matchedAsset: `${asset.hostname} @ ${asset.switchPort}`,
        titleAr: asset.llmnrPoisoning
          ? `رصد نشاط تسميم LLMNR من جهاز دخيل (${asset.ip})`
          : `تطابق مؤشر بحث شبكي مع الجهاز (${asset.hostname})`,
        titleEn: asset.llmnrPoisoning
          ? `LLMNR Poisoning Responder detected on rogue host (${asset.ip})`
          : `IOC indicator matched network asset (${asset.hostname})`,
        evidenceAr: `البورتات المفتوحة: ${asset.openPorts.join(", ")} • المنفذ: ${asset.switchPort}`,
        recommendedPlaybookId: "PB-ROGUE-03",
      });
    }
  }

  // 2. Shadow Admin & Stale Enabled Accounts
  for (const u of tenant.adUsers) {
    const matchesCustom =
      query &&
      (u.samAccountName.toLowerCase().includes(query) || u.ouDn.toLowerCase().includes(query));
    if ((u.enabled && u.daysSinceLogon >= 60) || u.isShadowAdmin || matchesCustom) {
      hits.push({
        id: `IOC-AD-${u.id}`,
        indicator: u.samAccountName,
        indicatorType: "Identity",
        severity: u.isShadowAdmin ? "critical" : "high",
        mitreTactic: u.isShadowAdmin ? "Privilege Escalation" : "Initial Access",
        mitreTechnique: u.isShadowAdmin ? "T1098" : "T1078",
        matchedAsset: `${u.samAccountName} (${u.ouDn})`,
        titleAr: u.isShadowAdmin
          ? `مسار تصعيد صلاحيات خفي (Shadow Admin): ${u.samAccountName}`
          : `حساب مهجور نشط منذ ${u.daysSinceLogon} يوماً مع صلاحية VPN: ${u.samAccountName}`,
        titleEn: u.isShadowAdmin
          ? `Shadow Admin escalation path detected for ${u.samAccountName}`
          : `Stale enabled account (${u.daysSinceLogon}d) with VPN access: ${u.samAccountName}`,
        evidenceAr: u.shadowPath || `المجموعات: ${u.groups.join(", ")}`,
        recommendedPlaybookId: "PB-CRED-02",
      });
    }
  }

  // 3. Exposed WAN-to-LAN / Any-Any Firewall Rules
  for (const fw of tenant.firewalls) {
    for (const r of fw.rules) {
      const matchesCustom =
        query &&
        (r.name.toLowerCase().includes(query) ||
          r.service.toLowerCase().includes(query) ||
          fw.mgmtIp.includes(query));
      const isRisky =
        r.enabled &&
        r.action === "ACCEPT" &&
        r.srcZone.toUpperCase().startsWith("WAN") &&
        (r.service.toUpperCase() === "ALL" || r.service.includes("3389") || r.service.toUpperCase().includes("RDP"));
      if (isRisky || matchesCustom) {
        hits.push({
          id: `IOC-FW-${fw.id}-${r.id}`,
          indicator: `${fw.vendor} Policy #${r.id} (${r.service})`,
          indicatorType: "Rule",
          severity: "critical",
          mitreTactic: "Initial Access",
          mitreTechnique: "T1133",
          matchedAsset: `${fw.model} (${fw.mgmtIp})`,
          titleAr: `تعرّض مباشر من الإنترنت عبر القاعدة #${r.id} (${r.name})`,
          titleEn: `Direct WAN exposure on Policy #${r.id} (${r.name})`,
          evidenceAr: `${r.srcZone} -> ${r.dstZone} | Service: ${r.service} | Hits(24h): ${r.hitCount24h}`,
          recommendedPlaybookId: "PB-FW-04",
        });
      }
    }
  }

  // 4. Backup Ransomware Exposure
  if (
    tenant.backup.domainJoined ||
    tenant.backup.lastSuccessHoursAgo > 48 ||
    (query && tenant.backup.hostName.toLowerCase().includes(query))
  ) {
    hits.push({
      id: `IOC-BKP-${tenant.backup.hostName}`,
      indicator: tenant.backup.hostName,
      indicatorType: "Backup",
      severity: "high",
      mitreTactic: "Impact",
      mitreTechnique: "T1490",
      matchedAsset: `${tenant.backup.hostName} (${tenant.backup.platform})`,
      titleAr: `خطر على النسخ الاحتياطي: ${tenant.backup.hostName} متأخر ${tenant.backup.lastSuccessHoursAgo}س ومنضم للدومين`,
      titleEn: `Backup host ${tenant.backup.hostName} stale (${tenant.backup.lastSuccessHoursAgo}h) and domain-joined`,
      evidenceAr: `DomainJoined=${tenant.backup.domainJoined} | Immutable=${tenant.backup.immutableCopy} | RDP=${tenant.backup.rdpExposed}`,
      recommendedPlaybookId: "PB-RANSOM-01",
    });
  }

  return hits;
}

// ================= MCP (MODEL CONTEXT PROTOCOL — JSON-RPC 2.0, ZERO AI) =================
export interface McpToolDefinition {
  name: string;
  category: "IT Ops" | "Cybersecurity" | "Governance";
  accessMode: "read_only" | "approval_gated";
  titleAr: string;
  descriptionAr: string;
  descriptionEn: string;
  inputSchema: {
    type: "object";
    properties: Record<string, { type: string; description: string; default?: string }>;
    required: string[];
  };
}

export const SANAD_MCP_TOOLS: McpToolDefinition[] = [
  {
    name: "sanad.ad.list_risky_users",
    category: "IT Ops",
    accessMode: "read_only",
    titleAr: "قراءة حسابات Active Directory عالية الخطورة",
    descriptionAr: "يعيد قائمة الحسابات المهجورة أو التي تمتلك مسارات Shadow Admin دون تعديل أي بيانات.",
    descriptionEn: "Returns stale enabled accounts and Shadow Admin paths in read-only mode.",
    inputSchema: {
      type: "object",
      properties: {
        minInactiveDays: { type: "number", description: "Minimum inactive days threshold", default: "60" },
      },
      required: [],
    },
  },
  {
    name: "sanad.firewall.analyze_anomalies",
    category: "Cybersecurity",
    accessMode: "read_only",
    titleAr: "تحليل تعارضات وثغرات قواعد الفايروول",
    descriptionAr: "يشغّل محلّل القواعد خماسي الأبعاد (5-Tuple Solver) لرصد Any-Any و Shadowed Rules.",
    descriptionEn: "Runs the deterministic 5-Tuple Firewall Anomaly Solver across all onboarded appliances.",
    inputSchema: {
      type: "object",
      properties: {},
      required: [],
    },
  },
  {
    name: "sanad.gpo.list_policies",
    category: "IT Ops",
    accessMode: "read_only",
    titleAr: "جرد سياسات GPO المطبّقة والمخصّصة",
    descriptionAr: "يعرض السياسات الحالية والمخصّصة المحفوظة في قاعدة البيانات ومؤشرات الانحراف (Drift).",
    descriptionEn: "Lists active baseline GPOs and tenant-persisted Custom Registry GPOs.",
    inputSchema: {
      type: "object",
      properties: {},
      required: [],
    },
  },
  {
    name: "sanad.soc.hunt_iocs",
    category: "Cybersecurity",
    accessMode: "read_only",
    titleAr: "مسح استباقي لمؤشرات الاختراق (IOC Threat Hunt)",
    descriptionAr: "يفحص الشبكة والفايروول والدليل والنسخ الاحتياطي ضد مؤشر بحث مخصّص أو قواعد التهديد القياسية.",
    descriptionEn: "Runs deterministic IOC hunting across assets, AD, firewalls, and backup hosts.",
    inputSchema: {
      type: "object",
      properties: {
        indicator: { type: "string", description: "Optional IP, hostname, account, or rule keyword", default: "" },
      },
      required: [],
    },
  },
  {
    name: "sanad.audit.verify_chain",
    category: "Governance",
    accessMode: "read_only",
    titleAr: "التحقق التشفيري من سلسلة سجل التدقيق (SHA-256)",
    descriptionAr: "يعيد حساب بصمات SHA-256 لكل سجل للتحقق من عدم وجود أي تلاعب أو حذف.",
    descriptionEn: "Recomputes the entire tenant SHA-256 hash chain to prove tamper-evidence.",
    inputSchema: {
      type: "object",
      properties: {},
      required: [],
    },
  },
  {
    name: "sanad.ad.offboard_user",
    category: "IT Ops",
    accessMode: "approval_gated",
    titleAr: "طلب عزل موظف وسحب صلاحياته (محكوم بـ 3 أقفال)",
    descriptionAr: "لا ينفذ مباشرة! ينشئ ظرف موافقة موقّع بـ Ed25519 في غرفة الموافقات لتعطيل الحساب وسحب VPN.",
    descriptionEn: "Never executes directly — drafts an Ed25519-signed 3-Lock Approval Envelope to offboard an AD user.",
    inputSchema: {
      type: "object",
      properties: {
        samAccountName: { type: "string", description: "AD sAMAccountName to offboard", default: "a.samir" },
      },
      required: ["samAccountName"],
    },
  },
  {
    name: "sanad.soc.run_playbook",
    category: "Cybersecurity",
    accessMode: "approval_gated",
    titleAr: "تشغيل خطة استجابة للحوادث (Playbook محكوم بـ 3 أقفال)",
    descriptionAr: "يجهّز خطة احتواء (مثل الفدية أو عزل جهاز دخيل) ويحيلها فوراً لغرفة الموافقات الثلاثية.",
    descriptionEn: "Prepares a deterministic containment playbook and routes it through the 3-Lock Approval Room.",
    inputSchema: {
      type: "object",
      properties: {
        playbookId: { type: "string", description: "Playbook ID (PB-RANSOM-01..PB-FW-04)", default: "PB-RANSOM-01" },
        targetAsset: { type: "string", description: "Target hostname, IP, or OU", default: "10.10.20.15" },
      },
      required: ["playbookId", "targetAsset"],
    },
  },
  {
    name: "sanad.ps.queue_script",
    category: "IT Ops",
    accessMode: "approval_gated",
    titleAr: "جدولة سكربت PowerShell عبر درع الأمان (محكوم بـ 3 أقفال)",
    descriptionAr: "يمرر السكربت عبر الفحص الأمني الثابت (PowerShell Guard)، يحظر الأوامر الخطيرة، ويحفظ السليم كطلب موافقة.",
    descriptionEn: "Runs Static PowerShell Guard, blocks malicious payloads, and queues safe scripts for 3-Lock approval.",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string", description: "Script title", default: "تحديث سياسات المجموعة للأجهزة" },
        targetScope: { type: "string", description: "Target OU DN", default: "OU=Workstations,OU=Corp,DC=nile,DC=local" },
        scriptBody: {
          type: "string",
          description: "PowerShell commands to analyze and queue",
          default: "gpupdate /force\nGet-Service -Name WinDefend | Select-Object Name,Status",
        },
      },
      required: ["name", "scriptBody"],
    },
  },
];

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id: string | number;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export function validateJsonRpcRequest(body: unknown): {
  valid: boolean;
  request?: JsonRpcRequest;
  errorResponse?: JsonRpcResponse;
} {
  if (!body || typeof body !== "object") {
    return {
      valid: false,
      errorResponse: { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid JSON-RPC Request." } },
    };
  }
  const obj = body as Record<string, unknown>;
  const id = typeof obj.id === "string" || typeof obj.id === "number" ? obj.id : null;
  if (obj.jsonrpc !== "2.0" || typeof obj.method !== "string" || !obj.method.trim()) {
    return {
      valid: false,
      errorResponse: {
        jsonrpc: "2.0",
        id,
        error: { code: -32600, message: "JSON-RPC 2.0 header and method are required." },
      },
    };
  }
  const allowedMethods = new Set(["initialize", "tools/list", "tools/call"]);
  if (!allowedMethods.has(obj.method)) {
    return {
      valid: false,
      errorResponse: {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Method not found: ${obj.method}` },
      },
    };
  }
  return {
    valid: true,
    request: {
      jsonrpc: "2.0",
      id: id ?? 1,
      method: obj.method,
      params: obj.params && typeof obj.params === "object" ? (obj.params as Record<string, unknown>) : {},
    },
  };
}

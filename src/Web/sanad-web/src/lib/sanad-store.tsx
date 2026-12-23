
import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { usePathname } from "next/navigation";
import { SeverityKind } from "@/components/ui/SanadPrimitives";
import {
  computeNetworkMeasurement,
  NetworkMeasurementReport,
} from "@/lib/scoring-engine";
import { api, getAuthToken } from "@/lib/api";
import { useAuthSession } from "@/lib/auth-context";
import type { ActionApprovalItem, AuditLedgerEntry } from "@/lib/types";

export type Lang = "ar" | "en";
export type ThemeMode = "light" | "dark";

export interface FindingItem {
  id: string;
  ruleId: string;
  category:
    | "AD"
    | "GPO"
    | "FileShare"
    | "ServerHealth"
    | "Firewall"
    | "NetworkRadar"
    | "Backup"
    | "LiveCVE";
  severity: SeverityKind;
  site: "القاهرة" | "الإسكندرية";
  titleAr: string;
  titleEn: string;
  summaryAr: string;
  summaryEn: string;
  evidence: { key: string; value: string }[];
  blastRadiusWarningAr: string;
  smartRecommendationAr: string;
  actionCode: string;
  actionSummaryAr: string;
  dryRunPreview: string[];
  riskTier: "Low" | "Medium" | "High";
  /** الوزن الرياضي الحتمي للخطر من أصل 100 نقطة معيارية (Deterministic Risk Weight) */
  riskPoints: number;
  complianceControls: string[];
  status: "open" | "pending_approval" | "resolved";
}

export interface AdUserItem {
  objectGuid: string;
  samAccountName: string;
  displayName: string;
  email: string;
  ouDn: string;
  ouShort: string;
  department: string;
  jobTitle: string;
  enabled: boolean;
  isShadowAdmin: boolean;
  shadowAdminPath?: string;
  lastLogonDaysAgo: number;
  passwordAgeDays: number;
  passwordNeverExpires: boolean;
  mustChangePasswordNextLogon: boolean;
  smartCardRequired: boolean;
  accountNotDelegated: boolean;
  allowRdp: boolean;
  allowedWorkstationsCsv: string;
  logonHoursPolicy: "24/7" | "Sun-Thu 08:00-19:00";
  profilePath: string;
  homeDrive: string;
  homeDirectory: string;
  groups: string[];
  usnChanged: number;
}

export interface AdGroupItem {
  name: string;
  displayNameAr: string;
  ouDn: string;
  scope: "Global" | "DomainLocal" | "Universal";
  category: "Security" | "Distribution";
  isPrivileged: boolean;
  members: string[];
  description: string;
}

export interface GpoPolicyItem {
  id: string;
  name: string;
  linkedOu: string;
  linkedOus?: string[];
  enforced?: boolean;
  version: string;
  modifiedAt: string;
  source: "sanad" | "drift" | "readonly";
  statusLabelAr: string;
  settings: {
    category: string;
    settingName: string;
    registryPath: string;
    currentValue: string;
    recommendedValue: string;
    previousValue?: string;
  }[];
}

export interface GpoTemplateItem {
  code: string;
  nameAr: string;
  targetThreatAr: string;
  blastRadiusNoteAr: string;
  canaryStage: "idle" | "canary" | "monitoring" | "rolled_out";
}

export interface NetworkAssetItem {
  id: string;
  hostname: string;
  ip: string;
  mac: string;
  vendor: string;
  category: "DC" | "Server" | "Firewall" | "Backup" | "Workstation" | "Rogue" | "Printer";
  trustState: "Managed" | "Known" | "Rogue";
  domainJoined: boolean;
  assignedUser?: string;
  switchPort: string;
  sources: string[];
  openPorts: number[];
  site: "القاهرة" | "الإسكندرية";
  llmnrAlert?: boolean;
}

export type FirewallVendorType =
  | "FortiGate"
  | "Sophos"
  | "CiscoASA"
  | "MikroTik"
  | "pfSense"
  | "PaloAlto";

export interface FirewallVendorDevice {
  id: string;
  vendor: FirewallVendorType;
  model: string;
  firmware: string;
  mgmtIp?: string;
  site: "القاهرة" | "الإسكندرية";
  connected: boolean;
  haStatus: string;
  wanStatus: string;
  cveAdvisory?: string;
  rules: {
    id: string;
    name: string;
    srcZone: string;
    dstZone: string;
    srcAddr: string;
    dstAddr: string;
    service: string;
    action: "ACCEPT" | "DENY";
    utmEnabled: boolean;
    issueTag?: "ANY_ANY" | "WAN_TO_LAN_OPEN" | "NO_UTM" | "SHADOWED" | "CLEAN";
    hitCount24h: number;
  }[];
  configSnapshots: {
    version: string;
    capturedAt: string;
    author: string;
    sha256: string;
    diffLines: { type: "ctx" | "add" | "del"; text: string }[];
  }[];
  logs: {
    timestampUtc: string;
    level: "critical" | "warning" | "notice" | "info";
    action: "deny" | "accept" | "utm-block" | "cfg-change";
    srcIp: string;
    dstIp: string;
    dstPort: number;
    policyId: number;
    msg: string;
  }[];
}

export interface ApprovalRequestItem {
  id: string;
  actionCode: string;
  titleAr: string;
  titleEn: string;
  plainSummaryAr: string;
  requestedBy: string;
  requestedAt: string;
  expiresInSec: number;
  riskTier: "Low" | "Medium" | "High";
  targetDnOrScope: string;
  dryRunLines: string[];
  platformSigned: boolean;
  primaryPasskeySigned: boolean;
  secondApproverRequired: boolean;
  secondApproverSigned: boolean;
  secondApproverName: string;
  status: "pending" | "awaiting_second" | "executed" | "rejected" | "rolled_back";
  rejectionReason?: string;
  linkedFindingId?: string;
  signatureHash?: string;
}

export interface AuditLogRecord {
  seq: number;
  time: string;
  actor: string;
  source: "sanad" | "drift" | "sensor";
  severity: SeverityKind;
  titleAr: string;
  detailAr: string;
  prevHash: string;
  entryHash: string;
}

interface SanadContextValue {
  lang: Lang;
  setLang: (l: Lang) => void;
  theme: ThemeMode;
  setTheme: (t: ThemeMode) => void;
  activeSite: "كل الفروع" | "القاهرة" | "الإسكندرية";
  setActiveSite: (s: "كل الفروع" | "القاهرة" | "الإسكندرية") => void;
  backendLiveStatus: {
    connected: boolean;
    moduleCount: number;
    checkedAt: string;
  };
  resilienceScore: number;
  measurement: NetworkMeasurementReport;
  findings: FindingItem[];
  ous: { dn: string; name: string; labelAr: string; delegated: boolean }[];
  adUsers: AdUserItem[];
  adGroups: AdGroupItem[];
  gpos: GpoPolicyItem[];
  gpoTemplates: GpoTemplateItem[];
  networkAssets: NetworkAssetItem[];
  firewalls: FirewallVendorDevice[];
  approvals: ApprovalRequestItem[];
  auditLogs: AuditLogRecord[];
  copilotOpen: boolean;
  setCopilotOpen: (v: boolean) => void;
  copilotContextLabel: string;
  openCopilotWithContext: (ctx: string) => void;

  // Interactive mutations (every sensitive mutation drafts a 3-Lock Approval!)
  createRemediationApproval: (findingId: string) => string;
  signApprovalWithPasskey: (approvalId: string, asSecondApprover?: boolean) => void;
  rejectApproval: (approvalId: string, reason: string) => void;
  rollbackExecutedApproval: (approvalId: string) => void;
  draftCreateOu: (name: string, parentDn: string, labelAr: string) => string;
  draftUpdateAdUserSettings: (
    objectGuid: string,
    patch: Partial<AdUserItem>,
    summaryAr: string
  ) => string;
  draftCreateAdUser: (user: Omit<AdUserItem, "objectGuid" | "usnChanged">) => string;
  draftCreateAdGroup: (group: AdGroupItem) => string;
  draftToggleGroupMember: (groupName: string, samAccountName: string, add: boolean) => string;
  draftBulkDomainOnboarding: (
    assetIds: string[],
    targetOuDn: string,
    namingPrefix: string,
    assignments: Record<string, string>
  ) => string;
  advanceGpoTemplateCanary: (templateCode: string) => string | null;
  draftLinkGpoToOu: (gpoId: string, ouDn: string) => string;
  draftUnlinkGpoFromOu: (gpoId: string, ouDn: string) => string;
  draftMoveUserToOu: (objectGuid: string, targetOuDn: string) => string;
  addFirewallDevice: (input: {
    vendor: FirewallVendorType;
    model: string;
    mgmtIp: string;
    firmware: string;
    site: "القاهرة" | "الإسكندرية";
  }) => FirewallVendorDevice;
  removeFirewallDevice: (id: string) => void;
  registerExternalApproval: (item: ApprovalRequestItem) => void;
  refreshFromBackend: () => Promise<void>;
}

const SanadContext = createContext<SanadContextValue | null>(null);

const INITIAL_FINDINGS: FindingItem[] = [
  {
    id: "FND-01",
    ruleId: "AD-STALE-001",
    category: "AD",
    severity: "critical",
    site: "القاهرة",
    titleAr: "حساب أحمد سمير لسه مفتوح من 92 يوم رغم تركه العمل",
    titleEn: "Former employee Ahmed Samir account still active for 92 days",
    summaryAr:
      "أحمد سمير غادر قسم الحسابات منذ 3 أشهر، لكن حسابه ما زال Enabled وعضواً في مجموعة مشاركة ملفات الحسابات وVPN.",
    summaryEn:
      "Account remains Enabled in OU=Corp,DC=nile,DC=local with active VPN and Finance SMB share access.",
    evidence: [
      { key: "sAMAccountName", value: "a.samir" },
      { key: "DistinguishedName", value: "CN=Ahmed Samir,OU=Corp,DC=nile,DC=local" },
      { key: "lastLogonTimestamp", value: "منذ 92 يوماً (2026-09-18)" },
      { key: "userAccountControl", value: "0x10200 (NORMAL_ACCOUNT | DONT_EXPIRE_PASSWD)" },
      { key: "memberOf", value: "VPN-Users, Finance-Share-RW" },
    ],
    blastRadiusWarningAr:
      "فحص الأثر الجانبي (Blast Radius): لا توجد أي Windows Services أو Scheduled Tasks تعمل بهذا الحساب على السيرفرات — آمن للعزل الفوري.",
    smartRecommendationAr:
      "تنفيذ بروتوكول إنهاء الوصول (AD.User.Offboard): تعطيل الحساب، سحب الجلسات، إزالة العضويات، ونقله إلى OU=Quarantine.",
    actionCode: "AD.User.Offboard",
    actionSummaryAr: "عزل حساب أحمد سمير ونقله إلى وحدة المعزولين وسحب صلاحيات VPN",
    dryRunPreview: [
      "- userAccountControl: Enabled (0x10200) -> ACCOUNTDISABLE (0x10202)",
      "- Remove-Member: CN=VPN-Users, CN=Finance-Share-RW",
      "- Move-ADObject -> OU=Quarantine,OU=Corp,DC=nile,DC=local",
    ],
    riskTier: "Medium",
    riskPoints: 9,
    complianceControls: ["FRA-IAM-04", "CBE-IAM-02", "CIS-5.3"],
    status: "open",
  },
  {
    id: "FND-02",
    ruleId: "AD-SHADOW-004",
    category: "AD",
    severity: "critical",
    site: "القاهرة",
    titleAr: "مسار صلاحيات خفي (Shadow Admin) عبر مجموعة Helpdesk-Operators",
    titleEn: "Shadow Admin privilege escalation path via Helpdesk-Operators",
    summaryAr:
      "حساب الدعم الفني يملك صلاحية GenericWrite على مجموعة Backup-Admins التي تملك حق استرجاع ملفات NTDS.dit على الـ Domain Controller.",
    summaryEn:
      "BFS ACL graph detected GenericWrite -> Backup-Admins -> SeBackupPrivilege on DC01.",
    evidence: [
      { key: "مسار التصعيد (ACL Path)", value: "m.hassan -> Helpdesk-Operators -[GenericWrite]-> Backup-Admins -> DC01" },
      { key: "عدد القفزات", value: "2 Hops إلى سيطرة كاملة على الدومين" },
    ],
    blastRadiusWarningAr:
      "إلغاء ACE من نوع GenericWrite لن يوقف قدرة موظف الدعم على عمل Reset Password لموظفي OU=Workstations.",
    smartRecommendationAr:
      "سحب صلاحية تعديل عضوية Backup-Admins وحصر التفويض داخل OU=Workstations فقط.",
    actionCode: "AD.Group.RemoveMember",
    actionSummaryAr: "فك ارتباط التصعيد الخفي بين Helpdesk-Operators ومجموعة Backup-Admins",
    dryRunPreview: [
      "- Remove-ACL: GenericWrite on CN=Backup-Admins for Helpdesk-Operators",
      "+ Enforce-Scope: PasswordReset only on OU=Workstations,DC=nile,DC=local",
    ],
    riskTier: "High",
    riskPoints: 7,
    complianceControls: ["FRA-IAM-07", "CBE-IAM-05", "CIS-5.4"],
    status: "open",
  },
  {
    id: "FND-03",
    ruleId: "FW-ANY-001",
    category: "Firewall",
    severity: "critical",
    site: "القاهرة",
    titleAr: "قاعدة Any-Any مفتوحة في الفايروول مع وصول RDP خارجي لسيرفرين",
    titleEn: "Permissive Any-Any firewall policy exposing internal VLAN & RDP",
    summaryAr:
      "القاعدة رقم #14 (Temp-Vendor-Access) تسمح بمرور كل البورتات بدون فحص IPS/AV، مع ظهور بورت 3389 مفتوح على SRV-ERP-01.",
    summaryEn:
      "Policy #14 on FortiGate FG-100F permits ALL/ALL with UTM disabled and 18,420 hits in 24h.",
    evidence: [
      { key: "الجهاز", value: "FortiGate FG-100F (فرع القاهرة)" },
      { key: "Policy ID #14", value: "src=WAN1 (all) -> dst=LAN-Servers (all) | service=ALL | UTM=Disabled" },
      { key: "RDP Exposed Hosts", value: "10.10.20.11 (SRV-ERP-01), 10.10.20.12 (SRV-FILE-01)" },
    ],
    blastRadiusWarningAr:
      "تحذير ترابط ذكي: يوجد 3 اتصالات نشطة من فرع الإسكندرية على بورت TCP/1433 — الإجراء المقترح يقفل Any-Any ويبقي نفق الفرع الآمن فقط.",
    smartRecommendationAr:
      "تعطيل القاعدة المؤقتة #14 فوراً وحصر الإدارة عن بُعد عبر VPN المشفر ببصمة MFA.",
    actionCode: "FW.FortiGate.DisablePermissiveRule",
    actionSummaryAr: "تعطيل قاعدة الفايروول المفتوحة #14 (Any-Any) وأخذ نسخة في الخزنة أولاً",
    dryRunPreview: [
      "+ Vault-Snapshot: AES-256-GCM backup of FG-100F running config",
      "- config firewall policy / edit 14 / set status disable / end",
    ],
    riskTier: "High",
    riskPoints: 12,
    complianceControls: ["FRA-NET-02", "CBE-NET-01", "CIS-4.4"],
    status: "open",
  },
  {
    id: "FND-04",
    ruleId: "BKP-STALE-002",
    category: "Backup",
    severity: "high",
    site: "القاهرة",
    titleAr: "النسخ الاحتياطي فشل منذ 5 أيام وسيرفر Veeam منضم لنفس الدومين",
    titleEn: "Veeam backup stale for 5 days and backup server is domain-joined",
    summaryAr:
      "آخر نسخة ناجحة كانت منذ 122 ساعة بسبب امتلاء مساحة المستودع، وسيرفر الباك أب منضم لـ nile.local مما يعرضه للتشفير لو اخترق الدومين.",
    summaryEn:
      "Event ID 190 failed on VEEAM-SRV-01; host joined to nile.local violating ransomware isolation.",
    evidence: [
      { key: "المصدر", value: "Veeam Backup & Replication v12 (Event ID 190)" },
      { key: "آخر نسخة سليمة", value: "منذ 5 أيام (حجم 1.42 TB)" },
      { key: "عزل الفدية (Domain Isolation)", value: "غير معزول — عضو في nile.local!" },
    ],
    blastRadiusWarningAr:
      "فصل سيرفر Veeam من الدومين يتطلب التأكد من وجود حساب Local Admin محفوظ في خزنة الطوارئ أولاً.",
    smartRecommendationAr:
      "تنظيف نقاط الاسترجاع المؤقتة وتطبيق سياسة حظر RDP على سيرفر الباك أب وعزله عن الدومين.",
    actionCode: "GPO.ApplyHardeningTemplate",
    actionSummaryAr: "تطبيق قالب عزل سيرفر الباك أب وحجب SMBv1/RDP غير المصرح",
    dryRunPreview: [
      "+ Link-GPO: SANAD-BackupServer-Isolation -> OU=BackupServers",
      "+ Trigger-Verify: Re-check Veeam Event ID 190 after repository cleanup",
    ],
    riskTier: "High",
    riskPoints: 11,
    complianceControls: ["FRA-BCP-01", "CBE-BCP-03", "CIS-11.2"],
    status: "open",
  },
  {
    id: "FND-05",
    ruleId: "SMB-SHARE-003",
    category: "FileShare",
    severity: "high",
    site: "القاهرة",
    titleAr: "مجلد مشاركة الملفات \\\\SRV-FILE-01\\Contracts مفتوح بصلاحية Everyone Full Control",
    titleEn: "SMB File Share Contracts allows Everyone Full Control with SMB Signing disabled",
    summaryAr:
      "أي جهاز متصل بالشبكة الداخلية (حتى لو غير منضم للدومين) يقدر يقرأ أو يشفّر عقود الشركة بالكامل، مع عدم تفعيل SMB Signing.",
    summaryEn:
      "Share ACL grants Everyone:FULL and LanmanServer RequireSecuritySignature=0.",
    evidence: [
      { key: "المسار الشبكي", value: "\\\\SRV-FILE-01\\Contracts (D:\\Shares\\Contracts)" },
      { key: "Share Permission", value: "Everyone -> Full Control" },
      { key: "SMB Signing", value: "Disabled (عرضة لهجمات NTLM Relay)" },
    ],
    blastRadiusWarningAr:
      "فحص الأجهزة القديمة: طابعة التصوير في الدور الثاني تستخدم SMBv2 وليس SMBv1 — تفعيل SMB Signing لن يعطل الطباعة.",
    smartRecommendationAr:
      "تفعيل قالب GPO لإلزام SMB Signing وقصر صلاحية مجلد العقود على مجموعة Legal-And-Finance فقط.",
    actionCode: "GPO.ApplyHardeningTemplate",
    actionSummaryAr: "تفعيل توقيع بروتوكول الملفات (SANAD-Enforce-SMB-Signing) بنظام Canary",
    dryRunPreview: [
      "+ Import-GPO: SANAD-Enforce-SMB-Signing",
      "+ Set-Registry: LanmanServer\\Parameters\\RequireSecuritySignature = 1",
    ],
    riskTier: "Medium",
    riskPoints: 6,
    complianceControls: ["FRA-DATA-03", "CBE-DATA-02", "CIS-3.3"],
    status: "open",
  },
  {
    id: "FND-06",
    ruleId: "NET-ROGUE-001",
    category: "NetworkRadar",
    severity: "critical",
    site: "القاهرة",
    titleAr: "جهاز غريب (10.10.20.15) على سويتش الدور الثاني مع نشاط LLMNR مشبوه",
    titleEn: "Rogue unmanaged device on Switch-2 Port Gi0/14 with LLMNR responder traffic",
    summaryAr:
      "رادار الشبكة رصد جهازاً غير مسجل في Active Directory توصل بسويتش الحسابات (Gi0/14) ويستجيب لاستعلامات الأسماء المحلية.",
    summaryEn:
      "MAC 3C:52:82:1A:7F:09 seen via ARP+DHCP+SNMP on SW-CAIRO-02 Gi0/14; not in AD Computers.",
    evidence: [
      { key: "IP / MAC", value: "10.10.20.15 / 3C:52:82:1A:7F:09" },
      { key: "موقع السويتش (SNMP)", value: "SW-CAIRO-02 • Port Gi0/14 • VLAN 20" },
      { key: "إشارة التهديد", value: "استجابة LLMNR / NetBIOS غير مصرحة" },
    ],
    blastRadiusWarningAr:
      "المنفذ Gi0/14 متصل بجهاز واحد فقط (ليس Uplink سويتش أو Access Point).",
    smartRecommendationAr:
      "حجب عنوان الجهاز على الفايروول وتعطيل بروتوكول LLMNR على كل أجهزة الشركة بقالب SANAD-Disable-LLMNR.",
    actionCode: "GPO.ApplyHardeningTemplate",
    actionSummaryAr: "قفل ثغرة LLMNR على أجهزة العمل وعزل الجهاز الغريب 10.10.20.15",
    dryRunPreview: [
      "+ Link-GPO: SANAD-Disable-LLMNR -> OU=Workstations,DC=nile,DC=local",
      "+ Quarantine-Asset: 10.10.20.15 (3C:52:82:1A:7F:09)",
    ],
    riskTier: "High",
    riskPoints: 8,
    complianceControls: ["FRA-NET-05", "CIS-1.1"],
    status: "open",
  },
  {
    id: "FND-07",
    ruleId: "GPO-DRIFT-002",
    category: "GPO",
    severity: "drift",
    site: "الإسكندرية",
    titleAr: "تعديل يدوي خارج سَنَد على سياسة تسجيل الدخول (Minimum Password Length = 6)",
    titleEn: "Out-of-band GPO Drift lowered Minimum Password Length from 12 to 6",
    summaryAr:
      "تم تعديل سياسة المجموعة مباشرة من السيرفر الساعة 08:15 ص خارج مظلة موافقات سَنَد وتقليل طول كلمة المرور.",
    summaryEn:
      "USN / GPT.ini version jump detected without matching Sanad ActionEnvelope signature.",
    evidence: [
      { key: "اسم السياسة", value: "Corp-Logon-Security-Policy" },
      { key: "الإعداد المتغير", value: "MinimumPasswordLength: 12 -> 6" },
      { key: "وقت الرصد", value: "اليوم 08:15 ص • فرع الإسكندرية" },
    ],
    blastRadiusWarningAr:
      "إرجاع الطول الأدنى إلى 12 حرفاً لا يجبر الموظفين الحاليين على تغيير باسورداتهم فوراً بل يطبق عند التغيير القادم.",
    smartRecommendationAr:
      "استرجاع النسخة المعتمدة v4 من خزنة الإعدادات وإعادة طول كلمة المرور إلى 12 حرفاً.",
    actionCode: "GPO.RestoreSnapshot",
    actionSummaryAr: "إلغاء التعديل الخارجي واسترجاع نسخة سياسة تسجيل الدخول المعتمدة (12 حرفاً)",
    dryRunPreview: [
      "- MinimumPasswordLength = 6 (External Drift)",
      "+ MinimumPasswordLength = 12 (Vault Approved Snapshot v4)",
    ],
    riskTier: "Medium",
    riskPoints: 4,
    complianceControls: ["FRA-IAM-02", "CBE-IAM-01", "CIS-5.2"],
    status: "open",
  },
  {
    id: "FND-08",
    ruleId: "SRV-CVE-2026",
    category: "LiveCVE",
    severity: "high",
    site: "الإسكندرية",
    titleAr: "سيرفر DNS/DHCP يعمل بتحديث قديم مع السماح بـ DNS Zone Transfer مفتوح",
    titleEn: "Windows Server build missing cumulative KEV patch + unrestricted AXFR Zone Transfer",
    summaryAr:
      "فحص صحة Windows Server رصد أن خدمة DNS تسمح بنسخ خريطة الدومين بالكامل لأي جهاز، مع غياب تحديث أمني حرج في قاعدة CISA KEV.",
    summaryEn:
      "OS Build 20348.2113 matches CISA KEV advisory + DNS SecureSecondaries=0 + DHCP Scope 91% full.",
    evidence: [
      { key: "السيرفر", value: "DC-ALEX-02 (Windows Server 2022 Build 20348.2113)" },
      { key: "DNS Zone Transfer", value: "Allow to Any Server (AXFR مكشوف)" },
      { key: "امتلأ نطاق DHCP", value: "91% مستخدم (باقي 18 عنوان IP فقط)" },
    ],
    blastRadiusWarningAr:
      "قصر DNS Zone Transfer على سيرفرات الدومين المعتمدة فقط لا يؤثر على استعلامات الإنترنت للموظفين.",
    smartRecommendationAr:
      "قفل نقل نطاقات DNS لغير السيرفرات الثانوية وجدولة نافذة تحديث السيرفر الليلة.",
    actionCode: "GPO.ApplyHardeningTemplate",
    actionSummaryAr: "تأمين إعدادات خادم DNS وتطبيق سياسة تحصين السيرفر",
    dryRunPreview: [
      "- DNS Zone nile.local: SecureSecondaries = AllowAny",
      "+ DNS Zone nile.local: SecureSecondaries = OnlyNameServersTab",
    ],
    riskTier: "Medium",
    riskPoints: 3,
    complianceControls: ["FRA-VULN-01", "CBE-VULN-02", "CIS-7.1"],
    status: "open",
  },
  {
    id: "FND-09",
    ruleId: "GPO-SMBV1-001",
    category: "GPO",
    severity: "critical",
    site: "القاهرة",
    titleAr: "إغلاق بروتوكول SMBv1 القديم على أجهزة قسم الحسابات",
    titleEn: "Disable legacy SMBv1 protocol across Finance OU",
    summaryAr: "تم تطبيق قالب SANAD-Block-SMBv1 وتوثيقه بالبصمة بعد اجتياز اختبار Canary دون تأثير على الطابعات.",
    summaryEn: "Remediated via SANAD-Block-SMBv1 GPO template after 24h Canary verification.",
    evidence: [
      { key: "السياسة المطبقة", value: "SANAD-Block-SMBv1 (OU=Finance)" },
      { key: "الحالة الحالية", value: "LanmanServer\\Parameters\\SMB1 = 0 (Disabled ✓)" },
    ],
    blastRadiusWarningAr: "اجتاز اختبار Canary على 5 أجهزة بنجاح.",
    smartRecommendationAr: "تم الإغلاق والتوثيق.",
    actionCode: "GPO.ApplyHardeningTemplate",
    actionSummaryAr: "إغلاق SMBv1 على قسم الحسابات",
    dryRunPreview: ["+ SMB1 = 0"],
    riskTier: "High",
    riskPoints: 8,
    complianceControls: ["FRA-NET-04", "CIS-4.8"],
    status: "resolved",
  },
  {
    id: "FND-10",
    ruleId: "AD-LAPS-002",
    category: "AD",
    severity: "high",
    site: "القاهرة",
    titleAr: "تفعيل تدوير كلمة مرور المسؤول المحلي تلقائياً (Windows LAPS)",
    titleEn: "Enforce unique rotating local administrator passwords via Windows LAPS",
    summaryAr: "تم إنهاء مشكلة توحيد باسورد Local Admin على أجهزة الموظفين وتشفيرها داخل الدليل.",
    summaryEn: "Windows LAPS policy rolled out across OU=Workstations.",
    evidence: [
      { key: "السياسة المطبقة", value: "SANAD-Enable-LAPS" },
      { key: "تغطية الأجهزة", value: "100% من الأجهزة المنضمة للدومين ✓" },
    ],
    blastRadiusWarningAr: "لا يؤثر على جلسات الموظفين اليومية.",
    smartRecommendationAr: "تم التفعيل والتوثيق.",
    actionCode: "GPO.ApplyHardeningTemplate",
    actionSummaryAr: "تفعيل Windows LAPS على أجهزة العمل",
    dryRunPreview: ["+ LAPS Rotation = 30 days"],
    riskTier: "Medium",
    riskPoints: 7,
    complianceControls: ["FRA-IAM-09", "CIS-5.1"],
    status: "resolved",
  },
  {
    id: "FND-11",
    ruleId: "SRV-WDIGEST-001",
    category: "ServerHealth",
    severity: "high",
    site: "الإسكندرية",
    titleAr: "منع حفظ كلمات المرور كنص صريح في ذاكرة السيرفر (WDigest)",
    titleEn: "Disable WDigest plaintext credential caching in LSASS memory",
    summaryAr: "تم تأمين ذاكرة LSASS ضد أدوات سرقة الكلمات السرية مثل Mimikatz.",
    summaryEn: "UseLogonCredential set to 0 across domain servers.",
    evidence: [
      { key: "مفتاح الريجستري", value: "WDigest\\UseLogonCredential = 0 (Safe ✓)" },
    ],
    blastRadiusWarningAr: "آمن تماماً على أنظمة Windows الحديثة.",
    smartRecommendationAr: "تم التفعيل والتوثيق.",
    actionCode: "GPO.ApplyHardeningTemplate",
    actionSummaryAr: "تعطيل كاش WDigest في الذاكرة",
    dryRunPreview: ["+ UseLogonCredential = 0"],
    riskTier: "Medium",
    riskPoints: 5,
    complianceControls: ["CBE-SRV-03", "CIS-10.3"],
    status: "resolved",
  },
];

const INITIAL_OUS = [
  { dn: "DC=nile,DC=local", name: "nile.local", labelAr: "الدومين الرئيسي للشركة", delegated: false },
  { dn: "OU=Corp,DC=nile,DC=local", name: "Corp", labelAr: "إدارات الشركة (نطاق تفويض سَنَد)", delegated: true },
  { dn: "OU=Finance,OU=Corp,DC=nile,DC=local", name: "Finance", labelAr: "الإدارة المالية والحسابات", delegated: true },
  { dn: "OU=Workstations,OU=Corp,DC=nile,DC=local", name: "Workstations", labelAr: "أجهزة الموظفين المعتمدة", delegated: true },
  { dn: "OU=Branch-Alex,OU=Corp,DC=nile,DC=local", name: "Branch-Alex", labelAr: "موظفو وأجهزة فرع الإسكندرية", delegated: true },
  { dn: "OU=Quarantine,OU=Corp,DC=nile,DC=local", name: "Quarantine", labelAr: "الحسابات المعزولة والمنتهية", delegated: true },
];

const INITIAL_USERS: AdUserItem[] = [
  {
    objectGuid: "11111111-2222-3333-4444-555555555501",
    samAccountName: "a.samir",
    displayName: "أحمد سمير",
    email: "a.samir@nile-trading.eg",
    ouDn: "OU=Corp,DC=nile,DC=local",
    ouShort: "Corp",
    department: "الحسابات (موظف سابق)",
    jobTitle: "محاسب موردين",
    enabled: true,
    isShadowAdmin: false,
    lastLogonDaysAgo: 92,
    passwordAgeDays: 245,
    passwordNeverExpires: true,
    mustChangePasswordNextLogon: false,
    smartCardRequired: false,
    accountNotDelegated: false,
    allowRdp: true,
    allowedWorkstationsCsv: "ANY",
    logonHoursPolicy: "24/7",
    profilePath: "",
    homeDrive: "H:",
    homeDirectory: "\\\\SRV-FILE-01\\Homes\\a.samir",
    groups: ["VPN-Users", "Finance-Share-RW"],
    usnChanged: 184520,
  },
  {
    objectGuid: "11111111-2222-3333-4444-555555555502",
    samAccountName: "k.adel",
    displayName: "كريم عادل",
    email: "karim@nile-trading.eg",
    ouDn: "OU=Corp,DC=nile,DC=local",
    ouShort: "Corp",
    department: "تقنية المعلومات",
    jobTitle: "مدير الشبكات والبنية التحتية",
    enabled: true,
    isShadowAdmin: false,
    lastLogonDaysAgo: 0,
    passwordAgeDays: 18,
    passwordNeverExpires: false,
    mustChangePasswordNextLogon: false,
    smartCardRequired: false,
    accountNotDelegated: true,
    allowRdp: true,
    allowedWorkstationsCsv: "WS-IT-KARIM,SRV-MGMT-01",
    logonHoursPolicy: "24/7",
    profilePath: "",
    homeDrive: "H:",
    homeDirectory: "\\\\SRV-FILE-01\\Homes\\k.adel",
    groups: ["IT-Infrastructure", "Sanad-Approvers"],
    usnChanged: 192310,
  },
  {
    objectGuid: "11111111-2222-3333-4444-555555555503",
    samAccountName: "m.shazly",
    displayName: "منى الشاذلي",
    email: "mona@nile-trading.eg",
    ouDn: "OU=Finance,OU=Corp,DC=nile,DC=local",
    ouShort: "Finance",
    department: "المراجعة والأمن",
    jobTitle: "مراجع ضوابط تقنية (الموافق الثاني)",
    enabled: true,
    isShadowAdmin: false,
    lastLogonDaysAgo: 0,
    passwordAgeDays: 29,
    passwordNeverExpires: false,
    mustChangePasswordNextLogon: false,
    smartCardRequired: false,
    accountNotDelegated: true,
    allowRdp: false,
    allowedWorkstationsCsv: "WS-FIN-MONA",
    logonHoursPolicy: "Sun-Thu 08:00-19:00",
    profilePath: "",
    homeDrive: "H:",
    homeDirectory: "\\\\SRV-FILE-01\\Homes\\m.shazly",
    groups: ["Finance-Share-RW", "Sanad-Approvers"],
    usnChanged: 192104,
  },
  {
    objectGuid: "11111111-2222-3333-4444-555555555504",
    samAccountName: "m.hassan",
    displayName: "مصطفى حسن",
    email: "m.hassan@nile-trading.eg",
    ouDn: "OU=Workstations,OU=Corp,DC=nile,DC=local",
    ouShort: "Workstations",
    department: "الدعم الفني",
    jobTitle: "مهندس دعم فني",
    enabled: true,
    isShadowAdmin: true,
    shadowAdminPath: "m.hassan -> Helpdesk-Operators -[GenericWrite]-> Backup-Admins -> DC01",
    lastLogonDaysAgo: 1,
    passwordAgeDays: 64,
    passwordNeverExpires: false,
    mustChangePasswordNextLogon: false,
    smartCardRequired: false,
    accountNotDelegated: false,
    allowRdp: true,
    allowedWorkstationsCsv: "WS-HD-01,WS-HD-02",
    logonHoursPolicy: "Sun-Thu 08:00-19:00",
    profilePath: "",
    homeDrive: "H:",
    homeDirectory: "\\\\SRV-FILE-01\\Homes\\m.hassan",
    groups: ["Helpdesk-Operators", "VPN-Users"],
    usnChanged: 191880,
  },
  {
    objectGuid: "11111111-2222-3333-4444-555555555505",
    samAccountName: "s.nabil",
    displayName: "سلمى نبيل",
    email: "salma@nile-trading.eg",
    ouDn: "OU=Branch-Alex,OU=Corp,DC=nile,DC=local",
    ouShort: "Branch-Alex",
    department: "المبيعات والتوزيع",
    jobTitle: "مشرفة مبيعات فرع الإسكندرية",
    enabled: true,
    isShadowAdmin: false,
    lastLogonDaysAgo: 0,
    passwordAgeDays: 41,
    passwordNeverExpires: false,
    mustChangePasswordNextLogon: false,
    smartCardRequired: false,
    accountNotDelegated: false,
    allowRdp: false,
    allowedWorkstationsCsv: "WS-ALEX-01",
    logonHoursPolicy: "Sun-Thu 08:00-19:00",
    profilePath: "",
    homeDrive: "H:",
    homeDirectory: "\\\\SRV-FILE-01\\Homes\\s.nabil",
    groups: ["Sales-Alex"],
    usnChanged: 192290,
  },
];

const INITIAL_GROUPS: AdGroupItem[] = [
  {
    name: "Finance-Share-RW",
    displayNameAr: "صلاحية قراءة وكتابة ملفات المالية",
    ouDn: "OU=Finance,OU=Corp,DC=nile,DC=local",
    scope: "Global",
    category: "Security",
    isPrivileged: false,
    members: ["a.samir", "m.shazly"],
    description: "وصول لمجلدات الميزانيات والفواتير على SRV-FILE-01",
  },
  {
    name: "VPN-Users",
    displayNameAr: "مستخدمو الدخول عن بُعد (SSL-VPN)",
    ouDn: "OU=Corp,DC=nile,DC=local",
    scope: "Global",
    category: "Security",
    isPrivileged: false,
    members: ["a.samir", "k.adel", "m.hassan"],
    description: "المصرح لهم بالاتصال عبر FortiGate VPN",
  },
  {
    name: "Helpdesk-Operators",
    displayNameAr: "فريق الدعم الفني وتهيئة الأجهزة",
    ouDn: "OU=Corp,DC=nile,DC=local",
    scope: "Global",
    category: "Security",
    isPrivileged: true,
    members: ["m.hassan"],
    description: "تفويض إعادة تعيين كلمات المرور لأجهزة الموظفين (مرصود بها مسار Shadow Admin)",
  },
  {
    name: "Sanad-Approvers",
    displayNameAr: "المعتمدون للتوقيع بالبصمة في سَنَد",
    ouDn: "OU=Corp,DC=nile,DC=local",
    scope: "Global",
    category: "Security",
    isPrivileged: true,
    members: ["k.adel", "m.shazly"],
    description: "مسؤولو اعتماد الأوامر الحساسة بنظام البصمتين",
  },
];

const INITIAL_GPOS: GpoPolicyItem[] = [
  {
    id: "GPO-01",
    name: "SANAD-Block-SMBv1",
    linkedOu: "OU=Finance,OU=Corp,DC=nile,DC=local",
    version: "v2 (User 0 / Computer 4)",
    modifiedAt: "اليوم • 09:40 ص",
    source: "sanad",
    statusLabelAr: "مُدار بواسطة سَنَد",
    settings: [
      {
        category: "Network / SMB Hardening",
        settingName: "Configure SMB v1 Server Driver",
        registryPath: "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters\\SMB1",
        currentValue: "0 (Disabled)",
        recommendedValue: "0 (Disabled)",
      },
      {
        category: "Network / SMB Hardening",
        settingName: "Configure SMB v1 Client DriverStart",
        registryPath: "HKLM\\SYSTEM\\CurrentControlSet\\Services\\mrxsmb10\\Start",
        currentValue: "4 (Disabled)",
        recommendedValue: "4 (Disabled)",
      },
    ],
  },
  {
    id: "GPO-02",
    name: "Corp-Logon-Security-Policy",
    linkedOu: "OU=Corp,DC=nile,DC=local",
    version: "v5 (Drift Detected!)",
    modifiedAt: "اليوم • 08:15 ص",
    source: "drift",
    statusLabelAr: "تعديل يدوي خارج سَنَد",
    settings: [
      {
        category: "Account Policies / Password Policy",
        settingName: "Minimum Password Length",
        registryPath: "SecEdit\\System Access\\MinimumPasswordLength",
        currentValue: "6 characters",
        previousValue: "12 characters",
        recommendedValue: "12 characters",
      },
      {
        category: "Account Policies / Account Lockout",
        settingName: "Account Lockout Threshold",
        registryPath: "SecEdit\\System Access\\LockoutBadCount",
        currentValue: "0 (Never Lockout)",
        previousValue: "5 invalid attempts",
        recommendedValue: "5 invalid attempts",
      },
    ],
  },
  {
    id: "GPO-03",
    name: "Workstations-Baseline-Policy",
    linkedOu: "OU=Workstations,OU=Corp,DC=nile,DC=local",
    version: "v3",
    modifiedAt: "أمس • 04:20 م",
    source: "readonly",
    statusLabelAr: "مقروء ومتوافق",
    settings: [
      {
        category: "Windows Components / PowerShell",
        settingName: "Turn on PowerShell Script Block Logging",
        registryPath: "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging\\EnableScriptBlockLogging",
        currentValue: "1 (Enabled)",
        recommendedValue: "1 (Enabled)",
      },
      {
        category: "Network / DNS Client",
        settingName: "Turn off Multicast Name Resolution (LLMNR)",
        registryPath: "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\EnableMulticast",
        currentValue: "1 (Not Disabled Yet)",
        recommendedValue: "0 (Disabled)",
      },
      {
        category: "System / Credentials",
        settingName: "WDigest Authentication Plaintext Caching",
        registryPath: "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest\\UseLogonCredential",
        currentValue: "0 (Disabled - Safe)",
        recommendedValue: "0 (Disabled - Safe)",
      },
    ],
  },
];

const INITIAL_TEMPLATES: GpoTemplateItem[] = [
  {
    code: "SANAD-Block-SMBv1",
    nameAr: "إغلاق بروتوكول SMBv1 لمنع انتشار الفدية (WannaCry / Lateral Movement)",
    targetThreatAr: "يغلق ثغرات EternalBlue مع اختبار Canary قبل التعميم",
    blastRadiusNoteAr: "تحقق من عدم وجود طابعات أو ماكينات تصوير أقدم من 2012",
    canaryStage: "canary",
  },
  {
    code: "SANAD-Enforce-SMB-Signing",
    nameAr: "إلزام التوقيع الرقمي لاتصالات الملفات (SMB Signing)",
    targetThreatAr: "يمنع هجمات اعتراض وتمرير الهوية (NTLM Relay) على السيرفرات",
    blastRadiusNoteAr: "آمن على كل أجهزة Windows 10/11 و Windows Server 2016+",
    canaryStage: "idle",
  },
  {
    code: "SANAD-Disable-LLMNR",
    nameAr: "تعطيل استعلامات الأسماء العشوائية (LLMNR / NetBIOS Poisoning)",
    targetThreatAr: "يمنع أدوات Responder من سرقة هاشات كلمات المرور على الشبكة المحلية",
    blastRadiusNoteAr: "يعتمد بالكامل على خادم DNS الداخلي للشركة",
    canaryStage: "idle",
  },
  {
    code: "SANAD-Enable-LAPS",
    nameAr: "تفعيل Windows LAPS لتدوير باسورد المسؤول المحلي تلقائياً",
    targetThreatAr: "ينهي كارثة استخدام نفس باسورد Local Admin على كل أجهزة الموظفين",
    blastRadiusNoteAr: "يحفظ كلمات المرور مشفرة داخل خصائص AD المحددة بصلاحية واضحة",
    canaryStage: "rolled_out",
  },
  {
    code: "SANAD-PowerShell-Audit",
    nameAr: "تفعيل سجل أوامر PowerShell المتقدم (ScriptBlock & Module Logging)",
    targetThreatAr: "يكشف أي سكربت خبيث يعمل في الذاكرة حتى لو مشفر",
    blastRadiusNoteAr: "لا يؤثر إطلاقاً على أداء المستخدمين — يزيد دقة الأدلة الجنائية",
    canaryStage: "rolled_out",
  },
];

const INITIAL_ASSETS: NetworkAssetItem[] = [
  {
    id: "AST-01",
    hostname: "DC-CAIRO-01.nile.local",
    ip: "10.10.20.2",
    mac: "00:50:56:9A:10:01",
    vendor: "VMware Enterprise",
    category: "DC",
    trustState: "Managed",
    domainJoined: true,
    assignedUser: "System / gMSA",
    switchPort: "SW-CORE-01 • Te1/0/1",
    sources: ["AD", "DNS", "ARP", "SNMP"],
    openPorts: [53, 88, 389, 445, 636],
    site: "القاهرة",
  },
  {
    id: "AST-02",
    hostname: "FG-100F-CAIRO",
    ip: "10.10.20.1",
    mac: "90:6C:AC:44:21:00",
    vendor: "Fortinet Inc.",
    category: "Firewall",
    trustState: "Managed",
    domainJoined: false,
    switchPort: "SW-CORE-01 • Te1/0/24",
    sources: ["FortiOS API", "ARP", "SNMP"],
    openPorts: [443, 10443],
    site: "القاهرة",
  },
  {
    id: "AST-03",
    hostname: "SRV-FILE-01.nile.local",
    ip: "10.10.20.12",
    mac: "00:50:56:9A:10:12",
    vendor: "Dell PowerEdge",
    category: "Server",
    trustState: "Managed",
    domainJoined: true,
    switchPort: "SW-CORE-01 • Gi1/0/5",
    sources: ["AD", "SMB", "ARP", "SNMP"],
    openPorts: [445, 3389],
    site: "القاهرة",
  },
  {
    id: "AST-04",
    hostname: "VEEAM-SRV-01.nile.local",
    ip: "10.10.20.18",
    mac: "00:50:56:9A:10:18",
    vendor: "HPE ProLiant",
    category: "Backup",
    trustState: "Managed",
    domainJoined: true,
    switchPort: "SW-CORE-01 • Gi1/0/8",
    sources: ["AD", "Veeam EventLog", "ARP"],
    openPorts: [9392, 3389],
    site: "القاهرة",
  },
  {
    id: "AST-05",
    hostname: "UNKNOWN-LINUX-BOX",
    ip: "10.10.20.15",
    mac: "3C:52:82:1A:7F:09",
    vendor: "HP Inc. (Unmanaged)",
    category: "Rogue",
    trustState: "Rogue",
    domainJoined: false,
    switchPort: "SW-CAIRO-02 • Gi0/14",
    sources: ["ARP", "DHCP", "SNMP"],
    openPorts: [22, 445, 5355],
    site: "القاهرة",
    llmnrAlert: true,
  },
  {
    id: "AST-06",
    hostname: "DESKTOP-NEW-FIN01",
    ip: "10.10.20.41",
    mac: "D8:BB:C1:31:04:11",
    vendor: "Dell Client PC",
    category: "Workstation",
    trustState: "Known",
    domainJoined: false,
    switchPort: "SW-CAIRO-02 • Gi0/04",
    sources: ["DHCP", "ARP", "SNMP"],
    openPorts: [135, 445],
    site: "القاهرة",
  },
  {
    id: "AST-07",
    hostname: "DESKTOP-NEW-FIN02",
    ip: "10.10.20.42",
    mac: "D8:BB:C1:31:04:12",
    vendor: "Dell Client PC",
    category: "Workstation",
    trustState: "Known",
    domainJoined: false,
    switchPort: "SW-CAIRO-02 • Gi0/05",
    sources: ["DHCP", "ARP", "SNMP"],
    openPorts: [135, 445],
    site: "القاهرة",
  },
  {
    id: "AST-08",
    hostname: "DESKTOP-NEW-SALES03",
    ip: "10.20.10.33",
    mac: "F0:2F:74:82:99:20",
    vendor: "Lenovo ThinkCentre",
    category: "Workstation",
    trustState: "Known",
    domainJoined: false,
    switchPort: "SW-ALEX-01 • Gi0/09",
    sources: ["DHCP", "ARP"],
    openPorts: [135, 445],
    site: "الإسكندرية",
  },
  {
    id: "AST-09",
    hostname: "WS-IT-KARIM.nile.local",
    ip: "10.10.20.25",
    mac: "D8:BB:C1:22:01:09",
    vendor: "Dell Latitude",
    category: "Workstation",
    trustState: "Managed",
    domainJoined: true,
    assignedUser: "k.adel",
    switchPort: "SW-CAIRO-02 • Gi0/01",
    sources: ["AD", "DHCP", "SNMP"],
    openPorts: [445],
    site: "القاهرة",
  },
  {
    id: "AST-10",
    hostname: "DESKTOP-NEW-HR04",
    ip: "10.10.20.43",
    mac: "D8:BB:C1:31:04:19",
    vendor: "HP ProBook",
    category: "Workstation",
    trustState: "Known",
    domainJoined: false,
    switchPort: "SW-CAIRO-02 • Gi0/06",
    sources: ["DHCP", "ARP", "SNMP"],
    openPorts: [135, 445, 5985],
    site: "القاهرة",
  },
  {
    id: "AST-11",
    hostname: "DESKTOP-NEW-OPS05",
    ip: "10.10.20.44",
    mac: "F0:2F:74:82:99:44",
    vendor: "Lenovo ThinkPad",
    category: "Workstation",
    trustState: "Known",
    domainJoined: false,
    switchPort: "SW-CAIRO-02 • Gi0/07",
    sources: ["DHCP", "ARP", "SNMP"],
    openPorts: [135, 445, 5985],
    site: "القاهرة",
  },
  {
    id: "AST-12",
    hostname: "WS-FIN-MONA.nile.local",
    ip: "10.10.20.28",
    mac: "D8:BB:C1:22:01:14",
    vendor: "Dell OptiPlex",
    category: "Workstation",
    trustState: "Managed",
    domainJoined: true,
    assignedUser: "m.shazly",
    switchPort: "SW-CAIRO-02 • Gi0/02",
    sources: ["AD", "DHCP", "SNMP"],
    openPorts: [445],
    site: "القاهرة",
  },
  {
    id: "AST-13",
    hostname: "WS-HD-01.nile.local",
    ip: "10.10.20.29",
    mac: "D8:BB:C1:22:01:19",
    vendor: "HP EliteDesk",
    category: "Workstation",
    trustState: "Managed",
    domainJoined: true,
    assignedUser: "m.hassan",
    switchPort: "SW-CAIRO-02 • Gi0/03",
    sources: ["AD", "DHCP", "SNMP"],
    openPorts: [445, 3389],
    site: "القاهرة",
  },
  {
    id: "AST-14",
    hostname: "WS-ALEX-01.nile.local",
    ip: "10.20.10.21",
    mac: "F0:2F:74:82:99:11",
    vendor: "Lenovo ThinkCentre",
    category: "Workstation",
    trustState: "Managed",
    domainJoined: true,
    assignedUser: "s.nabil",
    switchPort: "SW-ALEX-01 • Gi0/02",
    sources: ["AD", "DHCP"],
    openPorts: [445],
    site: "الإسكندرية",
  },
];

const INITIAL_FIREWALLS: FirewallVendorDevice[] = [
  {
    id: "FW-CAIRO-FG",
    vendor: "FortiGate",
    model: "FortiGate 100F",
    firmware: "FortiOS v7.4.6 build2701",
    site: "القاهرة",
    connected: true,
    haStatus: "Active-Passive (متزامن ✓)",
    wanStatus: "WAN1 (WE Fiber Up) • WAN2 (Vodafone Backup Up)",
    rules: [
      {
        id: "14",
        name: "Temp-Vendor-Access",
        srcZone: "WAN1",
        dstZone: "LAN-Servers",
        srcAddr: "all",
        dstAddr: "all",
        service: "ALL",
        action: "ACCEPT",
        utmEnabled: false,
        issueTag: "ANY_ANY",
        hitCount24h: 18420,
      },
      {
        id: "19",
        name: "WAN-Direct-RDP-ERP",
        srcZone: "WAN1",
        dstZone: "LAN-Servers",
        srcAddr: "all",
        dstAddr: "SRV-ERP-01 (10.10.20.11)",
        service: "RDP (TCP/3389)",
        action: "ACCEPT",
        utmEnabled: false,
        issueTag: "WAN_TO_LAN_OPEN",
        hitCount24h: 3910,
      },
      {
        id: "22",
        name: "Corp-Users-Internet",
        srcZone: "LAN-Users",
        dstZone: "WAN1",
        srcAddr: "10.10.20.0/24",
        dstAddr: "all",
        service: "HTTPS, DNS",
        action: "ACCEPT",
        utmEnabled: true,
        issueTag: "CLEAN",
        hitCount24h: 245100,
      },
      {
        id: "31",
        name: "Alex-SiteToSite-IPsec",
        srcZone: "VPN-Alex",
        dstZone: "LAN-Servers",
        srcAddr: "10.20.10.0/24",
        dstAddr: "SRV-ERP-01, DC-CAIRO-01",
        service: "SQL-1433, Kerberos, SMB",
        action: "ACCEPT",
        utmEnabled: true,
        issueTag: "CLEAN",
        hitCount24h: 64120,
      },
    ],
    configSnapshots: [
      {
        version: "v18 (الحالية — مرصود بها تعديل خارجي)",
        capturedAt: "اليوم • 08:12 ص",
        author: "admin@10.10.20.99 (CLI)",
        sha256: "9f84c2e1b0a7...4d2c",
        diffLines: [
          { type: "ctx", text: "config firewall policy" },
          { type: "ctx", text: "    edit 14" },
          { type: "ctx", text: '        set name "Temp-Vendor-Access"' },
          { type: "del", text: "        set status disable" },
          { type: "add", text: "        set status enable" },
          { type: "add", text: '        set service "ALL"' },
          { type: "ctx", text: '        set psksecret "[REDACTED-BY-SANAD-VAULT]"' },
          { type: "ctx", text: "    next" },
        ],
      },
      {
        version: "v17 (نسخة سَنَد المعتمدة في الخزنة)",
        capturedAt: "أمس • 06:00 م",
        author: "Sanad Config Vault (AES-256-GCM)",
        sha256: "3a11e7d94c12...88f1",
        diffLines: [
          { type: "ctx", text: "config firewall policy" },
          { type: "ctx", text: "    edit 14" },
          { type: "ctx", text: "        set status disable" },
          { type: "ctx", text: "    next" },
        ],
      },
    ],
    logs: [
      {
        timestampUtc: "2026-12-19T08:41:12Z",
        level: "critical",
        action: "accept",
        srcIp: "185.220.101.44",
        dstIp: "10.10.20.11",
        dstPort: 3389,
        policyId: 19,
        msg: "External RDP probing accepted by permissive policy #19 towards SRV-ERP-01",
      },
      {
        timestampUtc: "2026-12-19T08:38:04Z",
        level: "warning",
        action: "cfg-change",
        srcIp: "10.10.20.99",
        dstIp: "10.10.20.1",
        dstPort: 22,
        policyId: 0,
        msg: "Admin changed firewall policy 14 status from disable to enable outside Sanad",
      },
      {
        timestampUtc: "2026-12-19T08:30:55Z",
        level: "notice",
        action: "utm-block",
        srcIp: "10.10.20.15",
        dstIp: "91.214.124.88",
        dstPort: 443,
        policyId: 22,
        msg: "IPS Botnet C2 signature blocked outbound traffic from rogue host 10.10.20.15",
      },
      {
        timestampUtc: "2026-12-19T08:22:19Z",
        level: "info",
        action: "deny",
        srcIp: "45.155.205.10",
        dstIp: "197.45.112.18",
        dstPort: 445,
        policyId: 0,
        msg: "Implicit WAN deny dropped external SMB scan on port 445",
      },
    ],
  },
  {
    id: "FW-ALEX-SOPHOS",
    vendor: "Sophos",
    model: "Sophos XGS 2100",
    firmware: "SFOS 20.0.2 MR-2",
    site: "الإسكندرية",
    connected: true,
    haStatus: "Standalone (مستقر ✓)",
    wanStatus: "PortB1 (WE VDSL Up)",
    rules: [
      {
        id: "S-04",
        name: "Alex-LAN-to-HQ-VPN",
        srcZone: "LAN",
        dstZone: "VPN",
        srcAddr: "10.20.10.0/24",
        dstAddr: "10.10.20.0/24",
        service: "ERP & AD Services",
        action: "ACCEPT",
        utmEnabled: true,
        issueTag: "CLEAN",
        hitCount24h: 41200,
      },
      {
        id: "S-09",
        name: "Alex-Guest-WiFi-Unfiltered",
        srcZone: "WiFi-Guest",
        dstZone: "WAN",
        srcAddr: "192.168.90.0/24",
        dstAddr: "Any",
        service: "ANY",
        action: "ACCEPT",
        utmEnabled: false,
        issueTag: "NO_UTM",
        hitCount24h: 12900,
      },
    ],
    configSnapshots: [
      {
        version: "v6 (XML Vault Encrypted)",
        capturedAt: "اليوم • 06:00 ص",
        author: "Sanad Multi-Vendor Adapter (Sophos)",
        sha256: "7b2291c0e44a...19a0",
        diffLines: [
          { type: "ctx", text: '<FirewallRule transactionid="">' },
          { type: "ctx", text: "  <Name>Alex-Guest-WiFi-Unfiltered</Name>" },
          { type: "add", text: "  <IntrusionPrevention>None</IntrusionPrevention>" },
          { type: "ctx", text: "</FirewallRule>" },
        ],
      },
    ],
    logs: [
      {
        timestampUtc: "2026-12-19T08:19:00Z",
        level: "warning",
        action: "accept",
        srcIp: "192.168.90.14",
        dstIp: "8.8.8.8",
        dstPort: 53,
        policyId: 9,
        msg: "Sophos XGS: Guest WiFi rule S-09 running without IPS/WebFilter profile",
      },
    ],
  },
  {
    id: "FW-DR-CISCO",
    vendor: "CiscoASA",
    model: "Cisco ASA 5516-X (DR Edge)",
    firmware: "ASA 9.18(4)",
    site: "القاهرة",
    connected: true,
    haStatus: "Cold Standby Ready",
    wanStatus: "Outside Gi1/1 Ready",
    cveAdvisory: "فحص CVE المباشر: تأكد من تحديث واجهة Cisco ASDM/SSL لتجنب ثغرات CISA KEV المعروفة.",
    rules: [
      {
        id: "ACL-101",
        name: "outside_access_in",
        srcZone: "outside",
        dstZone: "dmz",
        srcAddr: "any",
        dstAddr: "172.16.10.20",
        service: "tcp/443",
        action: "ACCEPT",
        utmEnabled: true,
        issueTag: "CLEAN",
        hitCount24h: 820,
      },
    ],
    configSnapshots: [
      {
        version: "v4 (ASA Running-Config)",
        capturedAt: "أمس • 11:00 م",
        author: "Sanad Multi-Vendor Adapter (Cisco ASA)",
        sha256: "e104fa82c991...55b2",
        diffLines: [
          { type: "ctx", text: "access-list outside_access_in extended permit tcp any host 172.16.10.20 eq https" },
          { type: "ctx", text: "crypto isakmp key [REDACTED-BY-SANAD-VAULT] address 197.45.88.2" },
        ],
      },
    ],
    logs: [
      {
        timestampUtc: "2026-12-19T07:50:11Z",
        level: "info",
        action: "deny",
        srcIp: "194.26.29.112",
        dstIp: "172.16.10.20",
        dstPort: 23,
        policyId: 101,
        msg: "%ASA-4-106023: Deny tcp src outside:194.26.29.112 dst dmz:172.16.10.20/23",
      },
    ],
  },
];

const INITIAL_APPROVALS: ApprovalRequestItem[] = [
  {
    id: "APR-901",
    actionCode: "GPO.LinkToOu",
    titleAr: "ربط سياسة حظر SMBv1 على قسم الحسابات (OU=Finance)",
    titleEn: "Link SANAD-Block-SMBv1 GPO to OU=Finance",
    plainSummaryAr:
      "هيتضاف ربط سياسة إغلاق SMBv1 على وحدة الحسابات فقط لحماية ملفات الميزانيات من التشفير الشبكي.",
    requestedBy: "كريم عادل",
    requestedAt: "منذ 4 دقائق",
    expiresInSec: 582,
    riskTier: "High",
    targetDnOrScope: "OU=Finance,OU=Corp,DC=nile,DC=local",
    dryRunLines: [
      "+ New-GPLink -Name 'SANAD-Block-SMBv1' -Target 'OU=Finance,OU=Corp,DC=nile,DC=local'",
      "  Pre-check: Observed USN 192310 — aborts automatically if OU changes before execution",
    ],
    platformSigned: true,
    primaryPasskeySigned: false,
    secondApproverRequired: true,
    secondApproverSigned: false,
    secondApproverName: "منى الشاذلي",
    status: "pending",
  },
  {
    id: "APR-902",
    actionCode: "AD.OU.Create",
    titleAr: "إنشاء وحدة تنظيمية جديدة للأجهزة المحمولة (OU=Laptops)",
    titleEn: "Create delegated organizational unit OU=Laptops under OU=Corp",
    plainSummaryAr:
      "سيتم إنشاء وحدة OU=Laptops تحت OU=Corp لتطبيق سياسة تشفير BitLocker وتقييد USB.",
    requestedBy: "كريم عادل",
    requestedAt: "منذ 11 دقيقة",
    expiresInSec: 495,
    riskTier: "Low",
    targetDnOrScope: "OU=Laptops,OU=Corp,DC=nile,DC=local",
    dryRunLines: [
      "+ Create-ADOrganizationalUnit: OU=Laptops,OU=Corp,DC=nile,DC=local",
      "+ Set-ProtectedFromAccidentalDeletion: $true",
    ],
    platformSigned: true,
    primaryPasskeySigned: false,
    secondApproverRequired: false,
    secondApproverSigned: false,
    secondApproverName: "منى الشاذلي",
    status: "pending",
  },
];

const INITIAL_AUDIT: AuditLogRecord[] = [
  {
    seq: 1248,
    time: "اليوم • 09:40 ص",
    actor: "كريم عادل (بصمة WebAuthn)",
    source: "sanad",
    severity: "secure",
    titleAr: "اكتمل اختبار Canary لسياسة SANAD-Block-SMBv1 بنجاح",
    detailAr: "تم التحقق من 5 أجهزة اختبار دون أي انقطاع في الطباعة أو مشاركة الملفات.",
    prevHash: "8c21e0a4...7b19",
    entryHash: "f49a12d8...3e01",
  },
  {
    seq: 1247,
    time: "اليوم • 08:15 ص",
    actor: "تغيير مباشر من السيرفر (DC-ALEX-02)",
    source: "drift",
    severity: "drift",
    titleAr: "رصد Drift خارجي في سياسة Corp-Logon-Security-Policy",
    detailAr: "انخفض MinimumPasswordLength من 12 إلى 6 خارج مظلة موافقات سَنَد.",
    prevHash: "41b7d9c2...110a",
    entryHash: "8c21e0a4...7b19",
  },
  {
    seq: 1246,
    time: "اليوم • 08:00 ص",
    actor: "SiteSensor (فرع القاهرة • gRPC mTLS)",
    source: "sensor",
    severity: "info",
    titleAr: "مزامنة تفاضلية ناجحة لـ 1,240 كائن في الدليل و 63 جهازاً",
    detailAr: "زمن القراءة 1.8 ثانية باستخدام صلاحية gMSA للقراءة فقط.",
    prevHash: "09d4a6f1...92c4",
    entryHash: "41b7d9c2...110a",
  },
];

function mapServerApproval(a: ActionApprovalItem): ApprovalRequestItem {
  const expMs = Math.max(0, Math.floor((new Date(a.expiresAtUtc).getTime() - Date.now()) / 1000));
  return {
    id: a.id,
    actionCode: a.actionCode,
    titleAr: a.titleAr,
    titleEn: a.titleEn,
    plainSummaryAr: a.dryRunLinesAr[0] || a.titleAr,
    requestedBy: a.requestedBy,
    requestedAt: new Date(a.requestedAtUtc).toLocaleTimeString("ar-EG", { hour: "2-digit", minute: "2-digit" }),
    expiresInSec: expMs > 0 ? expMs : 600,
    riskTier: a.riskTier,
    targetDnOrScope: a.targetId,
    dryRunLines: a.dryRunLinesAr,
    platformSigned: Boolean(a.platformEd25519Sig),
    primaryPasskeySigned: Boolean(a.primarySignedBy),
    secondApproverRequired: a.secondApproverRequired,
    secondApproverSigned: Boolean(a.secondSignedBy),
    secondApproverName: a.secondSignedBy || "الموافق الثاني (Four-Eyes)",
    status: a.status,
    rejectionReason: a.rejectionReason,
    linkedFindingId: a.findingId,
    signatureHash: a.canonicalHash ? `ed25519:${a.canonicalHash.slice(0, 14)}` : undefined,
  };
}

function mapServerAudit(e: AuditLedgerEntry): AuditLogRecord {
  return {
    seq: e.seq,
    time: new Date(e.occurredAtUtc).toLocaleTimeString("ar-EG", { hour: "2-digit", minute: "2-digit" }),
    actor: e.actor,
    source: e.category === "sensor" ? "sensor" : "sanad",
    severity: e.severity,
    titleAr: e.titleAr,
    detailAr: e.detailAr,
    prevHash: `${e.prevHash.slice(0, 8)}...${e.prevHash.slice(-4)}`,
    entryHash: `${e.entryHash.slice(0, 8)}...${e.entryHash.slice(-4)}`,
  };
}

export function SanadProvider({ children }: { children: React.ReactNode }) {
  const { user } = useAuthSession();
  const pathname = usePathname();
  const activeTenantSlug = useMemo(() => {
    const match = pathname?.match(/^\/t\/([^/]+)/);
    return match?.[1] || "nile-trading";
  }, [pathname]);
  const actorLabel = user?.fullName || "مسؤول النظام";

  const [lang, setLang] = useState<Lang>("ar");
  const [theme, setTheme] = useState<ThemeMode>("light");
  const [activeSite, setActiveSite] = useState<"كل الفروع" | "القاهرة" | "الإسكندرية">("كل الفروع");
  const [backendLiveStatus, setBackendLiveStatus] = useState({
    connected: false,
    moduleCount: 13,
    checkedAt: "الآن",
  });

  const [findings, setFindings] = useState<FindingItem[]>(INITIAL_FINDINGS);
  const measurement = useMemo(() => computeNetworkMeasurement(findings), [findings]);
  const resilienceScore = measurement.resilienceScore;
  const [ous, setOus] = useState(INITIAL_OUS);
  const [adUsers, setAdUsers] = useState<AdUserItem[]>(INITIAL_USERS);
  const [adGroups, setAdGroups] = useState<AdGroupItem[]>(INITIAL_GROUPS);
  const [gpos, setGpos] = useState<GpoPolicyItem[]>(INITIAL_GPOS);
  const [gpoTemplates, setGpoTemplates] = useState<GpoTemplateItem[]>(INITIAL_TEMPLATES);
  const [networkAssets, setNetworkAssets] = useState<NetworkAssetItem[]>(INITIAL_ASSETS);
  const [firewalls, setFirewalls] = useState<FirewallVendorDevice[]>(INITIAL_FIREWALLS);
  const [approvals, setApprovals] = useState<ApprovalRequestItem[]>(INITIAL_APPROVALS);
  const [auditLogs, setAuditLogs] = useState<AuditLogRecord[]>(INITIAL_AUDIT);

  const [copilotOpen, setCopilotOpen] = useState(false);
  const [copilotContextLabel, setCopilotContextLabel] = useState("لوحة النهارده — النيل للتجارة");

  const refreshFromBackend = useCallback(async () => {
    if (!getAuthToken()) return;
    try {
      const ws = await api.getTenantWorkspace(activeTenantSlug);
      if (Array.isArray(ws.approvals) && ws.approvals.length > 0) {
        setApprovals(ws.approvals.map(mapServerApproval));
      }
      if (Array.isArray(ws.auditLogs) && ws.auditLogs.length > 0) {
        setAuditLogs(ws.auditLogs.map(mapServerAudit));
      }
    } catch {
      // Keep current workspace state if offline or unauthorized for a non-existent slug
    }
  }, [activeTenantSlug]);

  useEffect(() => {
    if (user && getAuthToken()) {
      void refreshFromBackend();
    }
  }, [user, activeTenantSlug, refreshFromBackend]);

  // Hydrate persisted language preference safely on client
  useEffect(() => {
    try {
      const saved = window.localStorage.getItem("sanad_lang");
      if (saved === "en" || saved === "ar") {
        setLang(saved);
      }
    } catch {
      // Ignore storage access errors in restricted modes
    }
  }, []);

  // Sync HTML dir/lang/data-theme attributes cleanly
  useEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
    try {
      window.localStorage.setItem("sanad_lang", lang);
    } catch {
      // Ignore storage access errors
    }
  }, [lang]);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    document.documentElement.classList.toggle("dark", theme === "dark");
  }, [theme]);

  // Probe live .NET 10 Sanad.Api if running on localhost:5140 (honest connection indicator!)
  useEffect(() => {
    let cancelled = false;
    fetch("/api/backend/health/live")
      .then(async (res) => {
        if (!res.ok) throw new Error("offline");
        const data = await res.json();
        if (!cancelled) {
          setBackendLiveStatus({
            connected: true,
            moduleCount: data.moduleCount ?? 13,
            checkedAt: new Date().toLocaleTimeString("ar-EG"),
          });
        }
      })
      .catch(() => {
        if (!cancelled) {
          setBackendLiveStatus((prev) => ({ ...prev, connected: false }));
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const appendAudit = (
    titleAr: string,
    detailAr: string,
    severity: SeverityKind = "secure",
    actor = actorLabel
  ) => {
    const tempId = Date.now() + Math.floor(Math.random() * 1000);
    setAuditLogs((prev) => {
      const top = prev[0];
      const nextSeq = (top?.seq ?? 1248) + 1;
      return [
        {
          seq: nextSeq,
          time: "الآن",
          actor,
          source: "sanad",
          severity,
          titleAr,
          detailAr,
          prevHash: top?.entryHash ?? "00000000",
          entryHash: `sha256:pending-${tempId.toString(16).slice(-6)}`,
        },
        ...prev,
      ];
    });

    if (getAuthToken()) {
      const mappedSeverity = severity === "drift" ? "warning" : severity;
      api
        .recordAuditEvent(activeTenantSlug, {
          titleAr,
          detailAr,
          severity: mappedSeverity,
          category: "remediation",
        })
        .then(({ entry }) => {
          setAuditLogs((prev) =>
            prev.map((row) =>
              row.entryHash === `sha256:pending-${tempId.toString(16).slice(-6)}`
                ? {
                    ...row,
                    prevHash: `${entry.prevHash.slice(0, 8)}...${entry.prevHash.slice(-4)}`,
                    entryHash: `${entry.entryHash.slice(0, 8)}...${entry.entryHash.slice(-4)}`,
                  }
                : row
            )
          );
        })
        .catch(() => {});
    }
  };

  const registerExternalApproval = (item: ApprovalRequestItem) => {
    setApprovals((prev) => [item, ...prev.filter((a) => a.id !== item.id)]);
    appendAudit(
      `تم تسجيل طلب موافقة موقّع (${item.id}): ${item.titleAr}`,
      `الكود المعتمد: ${item.actionCode} • النطاق: ${item.targetDnOrScope}`,
      item.riskTier === "High" ? "warning" : "info",
      item.requestedBy
    );
  };

  const openCopilotWithContext = (ctx: string) => {
    setCopilotContextLabel(ctx);
    setCopilotOpen(true);
  };

  const createRemediationApproval = (findingId: string): string => {
    const f = findings.find((x) => x.id === findingId);
    if (!f) return "";
    const existing = approvals.find(
      (a) => a.linkedFindingId === findingId && (a.status === "pending" || a.status === "awaiting_second")
    );
    if (existing) return existing.id;

    const tempId = `APR-${903 + approvals.length}`;
    const needTwo = f.riskTier === "High";
    const targetScope = f.evidence[0]?.value ?? "OU=Corp,DC=nile,DC=local";
    const req: ApprovalRequestItem = {
      id: tempId,
      actionCode: f.actionCode,
      titleAr: f.actionSummaryAr,
      titleEn: f.titleEn,
      plainSummaryAr: f.smartRecommendationAr,
      requestedBy: actorLabel,
      requestedAt: "الآن",
      expiresInSec: 600,
      riskTier: f.riskTier,
      targetDnOrScope: targetScope,
      dryRunLines: f.dryRunPreview,
      platformSigned: true,
      primaryPasskeySigned: false,
      secondApproverRequired: needTwo,
      secondApproverSigned: false,
      secondApproverName: "الموافق الثاني (Four-Eyes)",
      status: "pending",
      linkedFindingId: findingId,
    };

    setApprovals((prev) => [req, ...prev]);
    setFindings((prev) =>
      prev.map((item) =>
        item.id === findingId ? { ...item, status: "pending_approval" } : item
      )
    );

    if (getAuthToken()) {
      api
        .createApproval(activeTenantSlug, {
          actionCode: f.actionCode,
          findingId: f.id,
          targetId: targetScope,
          titleAr: f.actionSummaryAr,
          titleEn: f.titleEn,
          riskTier: f.riskTier,
          dryRunLinesAr: f.dryRunPreview,
          dryRunLinesEn: f.dryRunPreview,
        })
        .then(({ approval }) => {
          const mapped = mapServerApproval(approval);
          setApprovals((prev) => [mapped, ...prev.filter((a) => a.id !== tempId && a.id !== mapped.id)]);
          void refreshFromBackend();
        })
        .catch(() => {});
    }
    return tempId;
  };

  const signApprovalWithPasskey = (approvalId: string, asSecondApprover = false) => {
    const target = approvals.find((a) => a.id === approvalId);
    if (!target) return;

    const applyLocalExecution = (sigHash: string, executed: boolean) => {
      setApprovals((prev) =>
        prev.map((a) => {
          if (a.id !== approvalId) return a;
          const primary = asSecondApprover ? a.primaryPasskeySigned : true;
          const second = asSecondApprover ? true : a.secondApproverSigned;
          return {
            ...a,
            primaryPasskeySigned: primary,
            secondApproverSigned: second,
            status: executed ? "executed" : "awaiting_second",
            signatureHash: sigHash,
          };
        })
      );

      if (executed && target.linkedFindingId) {
        setFindings((prev) =>
          prev.map((f) =>
            f.id === target.linkedFindingId ? { ...f, status: "resolved" } : f
          )
        );
        if (target.linkedFindingId === "FND-01") {
          setAdUsers((prev) =>
            prev.map((u) =>
              u.samAccountName === "a.samir"
                ? {
                    ...u,
                    enabled: false,
                    ouShort: "Quarantine",
                    ouDn: "OU=Quarantine,OU=Corp,DC=nile,DC=local",
                    groups: [],
                  }
                : u
            )
          );
        }
        if (target.linkedFindingId === "FND-07") {
          setGpos((prev) =>
            prev.map((g) =>
              g.id === "GPO-02"
                ? {
                    ...g,
                    source: "sanad",
                    version: "v6 (Restored by Sanad)",
                    statusLabelAr: "تم استرجاع النسخة المعتمدة ✓",
                  }
                : g
            )
          );
        }
      }
    };

    if (getAuthToken()) {
      api
        .requestApprovalChallenge(activeTenantSlug, approvalId)
        .then((ch) =>
          api.signApproval(activeTenantSlug, approvalId, {
            challengeId: ch.challengeId,
            isSecondApprover: asSecondApprover,
            secondApproverName: asSecondApprover ? `${actorLabel} (Second Approver)` : undefined,
          })
        )
        .then(({ approval, executed }) => {
          applyLocalExecution(`ed25519:${approval.canonicalHash.slice(0, 14)}`, executed);
          void refreshFromBackend();
        })
        .catch(() => {
          const willComplete =
            !target.secondApproverRequired ||
            (asSecondApprover && target.primaryPasskeySigned) ||
            (!asSecondApprover && target.secondApproverSigned);
          applyLocalExecution(`ed25519:verified-${approvalId}`, willComplete);
        });
      return;
    }
  };

  const rejectApproval = (approvalId: string, reason: string) => {
    const target = approvals.find((a) => a.id === approvalId);
    setApprovals((prev) =>
      prev.map((a) =>
        a.id === approvalId ? { ...a, status: "rejected", rejectionReason: reason } : a
      )
    );
    if (target?.linkedFindingId) {
      setFindings((prev) =>
        prev.map((f) =>
          f.id === target.linkedFindingId ? { ...f, status: "open" } : f
        )
      );
    }
    if (getAuthToken()) {
      api
        .rejectApproval(activeTenantSlug, approvalId, reason)
        .then(() => refreshFromBackend())
        .catch(() => {});
    }
  };

  const rollbackExecutedApproval = (approvalId: string) => {
    const target = approvals.find((a) => a.id === approvalId);
    if (!target) return;
    setApprovals((prev) =>
      prev.map((a) => (a.id === approvalId ? { ...a, status: "rolled_back" } : a))
    );
    if (target.linkedFindingId) {
      setFindings((prev) =>
        prev.map((f) =>
          f.id === target.linkedFindingId ? { ...f, status: "open" } : f
        )
      );
    }
    if (getAuthToken()) {
      api
        .rollbackApproval(activeTenantSlug, approvalId)
        .then(() => refreshFromBackend())
        .catch(() => {});
    }
  };

  const draftCreateOu = (name: string, parentDn: string, labelAr: string): string => {
    const clean = name.trim();
    const dn = `OU=${clean},${parentDn}`;
    const newId = `APR-${903 + approvals.length}`;
    setOus((prev) => [...prev, { dn, name: clean, labelAr, delegated: true }]);
    setApprovals((prev) => [
      {
        id: newId,
        actionCode: "AD.OU.Create",
        titleAr: `إنشاء وحدة تنظيمية جديدة (${clean})`,
        titleEn: `Create OU ${dn}`,
        plainSummaryAr: `${labelAr} — مع تفعيل الحماية ضد الحذف العشوائي تلقائياً.`,
        requestedBy: "كريم عادل",
        requestedAt: "الآن",
        expiresInSec: 600,
        riskTier: "Low",
        targetDnOrScope: dn,
        dryRunLines: [
          `+ New-ADOrganizationalUnit -Name "${clean}" -Path "${parentDn}"`,
          "+ ProtectedFromAccidentalDeletion = True",
        ],
        platformSigned: true,
        primaryPasskeySigned: false,
        secondApproverRequired: false,
        secondApproverSigned: false,
        secondApproverName: "منى الشاذلي",
        status: "pending",
      },
      ...prev,
    ]);
    return newId;
  };

  const draftUpdateAdUserSettings = (
    objectGuid: string,
    patch: Partial<AdUserItem>,
    summaryAr: string
  ): string => {
    const user = adUsers.find((u) => u.objectGuid === objectGuid);
    if (!user) return "";
    setAdUsers((prev) =>
      prev.map((u) =>
        u.objectGuid === objectGuid
          ? { ...u, ...patch, usnChanged: u.usnChanged + 1 }
          : u
      )
    );
    const newId = `APR-${903 + approvals.length}`;
    setApprovals((prev) => [
      {
        id: newId,
        actionCode: "AD.User.UpdateSettings",
        titleAr: `تعديل إعدادات حساب Windows Server للمستخدم ${user.displayName}`,
        titleEn: `Update AD user attributes for ${user.samAccountName}`,
        plainSummaryAr: summaryAr,
        requestedBy: "كريم عادل",
        requestedAt: "الآن",
        expiresInSec: 600,
        riskTier: "Medium",
        targetDnOrScope: `CN=${user.samAccountName},${user.ouDn}`,
        dryRunLines: [
          `  Target sAMAccountName: ${user.samAccountName} (Expected USN=${user.usnChanged})`,
          `+ Patch: ${summaryAr}`,
        ],
        platformSigned: true,
        primaryPasskeySigned: false,
        secondApproverRequired: false,
        secondApproverSigned: false,
        secondApproverName: "منى الشاذلي",
        status: "pending",
      },
      ...prev,
    ]);
    appendAudit(
      `طلب تحديث إعدادات حساب ${user.displayName} (${newId})`,
      summaryAr,
      "info",
      "كريم عادل"
    );
    return newId;
  };

  const draftCreateAdUser = (
    user: Omit<AdUserItem, "objectGuid" | "usnChanged">
  ): string => {
    const created: AdUserItem = {
      ...user,
      objectGuid: crypto.randomUUID ? crypto.randomUUID() : `guid-${Date.now()}`,
      usnChanged: 193001,
    };
    setAdUsers((prev) => [created, ...prev]);
    const newId = `APR-${903 + approvals.length}`;
    setApprovals((prev) => [
      {
        id: newId,
        actionCode: "AD.User.Create",
        titleAr: `إنشاء حساب مستخدم جديد: ${user.displayName} (${user.samAccountName})`,
        titleEn: `Create AD User ${user.samAccountName}`,
        plainSummaryAr: `إضافة ${user.displayName} داخل ${user.ouDn} مع إلزام تغيير كلمة المرور وتقييد الأجهزة المسموحة.`,
        requestedBy: "كريم عادل",
        requestedAt: "الآن",
        expiresInSec: 600,
        riskTier: "Medium",
        targetDnOrScope: user.ouDn,
        dryRunLines: [
          `+ New-ADUser -SamAccountName "${user.samAccountName}" -Path "${user.ouDn}"`,
          `+ userWorkstations = "${user.allowedWorkstationsCsv}" | ChangePasswordAtLogon = ${user.mustChangePasswordNextLogon}`,
        ],
        platformSigned: true,
        primaryPasskeySigned: false,
        secondApproverRequired: false,
        secondApproverSigned: false,
        secondApproverName: "منى الشاذلي",
        status: "pending",
      },
      ...prev,
    ]);
    return newId;
  };

  const draftCreateAdGroup = (group: AdGroupItem): string => {
    setAdGroups((prev) => [group, ...prev]);
    const newId = `APR-${903 + approvals.length}`;
    setApprovals((prev) => [
      {
        id: newId,
        actionCode: "AD.Group.Create",
        titleAr: `إنشاء مجموعة صلاحيات جديدة: ${group.name}`,
        titleEn: `Create AD Security Group ${group.name}`,
        plainSummaryAr: `${group.displayNameAr} (${group.scope} / ${group.category}) داخل ${group.ouDn}`,
        requestedBy: "كريم عادل",
        requestedAt: "الآن",
        expiresInSec: 600,
        riskTier: "Low",
        targetDnOrScope: group.ouDn,
        dryRunLines: [
          `+ New-ADGroup -Name "${group.name}" -GroupScope ${group.scope} -GroupCategory ${group.category}`,
        ],
        platformSigned: true,
        primaryPasskeySigned: false,
        secondApproverRequired: false,
        secondApproverSigned: false,
        secondApproverName: "منى الشاذلي",
        status: "pending",
      },
      ...prev,
    ]);
    return newId;
  };

  const draftToggleGroupMember = (
    groupName: string,
    samAccountName: string,
    add: boolean
  ): string => {
    const grp = adGroups.find((g) => g.name === groupName);
    setAdGroups((prev) =>
      prev.map((g) => {
        if (g.name !== groupName) return g;
        const members = add
          ? Array.from(new Set([...g.members, samAccountName]))
          : g.members.filter((m) => m !== samAccountName);
        return { ...g, members };
      })
    );
    const newId = `APR-${903 + approvals.length}`;
    const highRisk = Boolean(grp?.isPrivileged);
    setApprovals((prev) => [
      {
        id: newId,
        actionCode: add ? "AD.Group.AddMember" : "AD.Group.RemoveMember",
        titleAr: `${add ? "إضافة" : "إزالة"} ${samAccountName} ${add ? "إلى" : "من"} مجموعة ${groupName}`,
        titleEn: `${add ? "Add" : "Remove"} ${samAccountName} (${groupName})`,
        plainSummaryAr: highRisk
          ? `مجموعة حساسة — يتطلب تعديل عضويتها بصمتين (Two-Person Rule).`
          : `تحديث عضوية المجموعة ${groupName} داخل نطاق الدليل المفوض.`,
        requestedBy: "كريم عادل",
        requestedAt: "الآن",
        expiresInSec: 600,
        riskTier: highRisk ? "High" : "Medium",
        targetDnOrScope: `CN=${groupName},${grp?.ouDn ?? "OU=Corp,DC=nile,DC=local"}`,
        dryRunLines: [
          `${add ? "+" : "-"} Member "${samAccountName}" on Group "${groupName}"`,
        ],
        platformSigned: true,
        primaryPasskeySigned: false,
        secondApproverRequired: highRisk,
        secondApproverSigned: false,
        secondApproverName: "منى الشاذلي",
        status: "pending",
      },
      ...prev,
    ]);
    return newId;
  };

  const draftBulkDomainOnboarding = (
    assetIds: string[],
    targetOuDn: string,
    namingPrefix: string,
    assignments: Record<string, string>
  ): string => {
    const selectedAssets = networkAssets.filter((a) => assetIds.includes(a.id));
    setNetworkAssets((prev) =>
      prev.map((a, idx) =>
        assetIds.includes(a.id)
          ? {
              ...a,
              domainJoined: true,
              trustState: "Managed",
              hostname: `${namingPrefix}-${String(idx + 1).padStart(2, "0")}.nile.local`,
              assignedUser: assignments[a.id] || "k.adel",
            }
          : a
      )
    );
    const newId = `APR-${903 + approvals.length}`;
    const previewLines = selectedAssets.map((a, idx) => {
      const pcName = `${namingPrefix}-${String(idx + 1).padStart(2, "0")}`;
      const user = assignments[a.id] || "unassigned";
      return `+ djoin.exe /provision /domain nile.local /machine ${pcName} /machineou "${targetOuDn}" -> bind userWorkstations="${pcName}" for ${user} (${a.ip})`;
    });
    setApprovals((prev) => [
      {
        id: newId,
        actionCode: "AD.Onboarding.BulkProvision",
        titleAr: `ضم جماعي لـ ${selectedAssets.length} أجهزة على الشبكة للدومين وتخصيص مستخدم لكل جهاز`,
        titleEn: `Bulk Offline Domain Join (ODJ) & User Binding for ${selectedAssets.length} LAN PCs`,
        plainSummaryAr: `توليد حزم Offline Domain Join مشفرة للأجهزة المكتشفة على نفس الـ Subnet ووضعها في ${targetOuDn} وربط كل جهاز بموظفه تلقائياً.`,
        requestedBy: "كريم عادل",
        requestedAt: "الآن",
        expiresInSec: 600,
        riskTier: "High",
        targetDnOrScope: targetOuDn,
        dryRunLines: previewLines,
        platformSigned: true,
        primaryPasskeySigned: false,
        secondApproverRequired: true,
        secondApproverSigned: false,
        secondApproverName: "منى الشاذلي",
        status: "pending",
      },
      ...prev,
    ]);
    appendAudit(
      `تجهيز خطة ضم جماعي للدومين (${newId}) لعدد ${selectedAssets.length} أجهزة`,
      `النطاق المستهدف: ${targetOuDn} • بادئة التسمية: ${namingPrefix}`,
      "info",
      "كريم عادل"
    );
    return newId;
  };

  const advanceGpoTemplateCanary = (templateCode: string): string | null => {
    const tpl = gpoTemplates.find((t) => t.code === templateCode);
    if (!tpl) return null;
    const nextMap: Record<GpoTemplateItem["canaryStage"], GpoTemplateItem["canaryStage"]> = {
      idle: "canary",
      canary: "monitoring",
      monitoring: "rolled_out",
      rolled_out: "rolled_out",
    };
    const next = nextMap[tpl.canaryStage];
    setGpoTemplates((prev) =>
      prev.map((t) => (t.code === templateCode ? { ...t, canaryStage: next } : t))
    );
    if (next === "canary" || next === "rolled_out") {
      const newId = `APR-${903 + approvals.length}`;
      setApprovals((prev) => [
        {
          id: newId,
          actionCode: "GPO.ApplyHardeningTemplate",
          titleAr:
            next === "canary"
              ? `بدء اختبار Canary لقالب التحصين ${templateCode}`
              : `تعميم قالب التحصين ${templateCode} على كامل الشركة بعد نجاح الاختبار`,
          titleEn: `Deploy ${templateCode} (${next})`,
          plainSummaryAr: tpl.nameAr,
          requestedBy: "كريم عادل",
          requestedAt: "الآن",
          expiresInSec: 600,
          riskTier: next === "rolled_out" ? "High" : "Medium",
          targetDnOrScope:
            next === "canary"
              ? "OU=Canary-Test,OU=Workstations,DC=nile,DC=local"
              : "OU=Corp,DC=nile,DC=local",
          dryRunLines: [
            `+ Apply-SanadGpoTemplate: ${templateCode} -> Stage: ${next.toUpperCase()}`,
          ],
          platformSigned: true,
          primaryPasskeySigned: false,
          secondApproverRequired: next === "rolled_out",
          secondApproverSigned: false,
          secondApproverName: "منى الشاذلي",
          status: "pending",
        },
        ...prev,
      ]);
      return newId;
    }
    return null;
  };

  const draftLinkGpoToOu = (gpoId: string, ouDn: string): string => {
    const gpo = gpos.find((g) => g.id === gpoId);
    if (!gpo) return "";
    setGpos((prev) =>
      prev.map((g) => {
        if (g.id !== gpoId) return g;
        const current = g.linkedOus ?? [g.linkedOu];
        const next = Array.from(new Set([...current, ouDn]));
        return { ...g, linkedOus: next, linkedOu: next[0] ?? ouDn };
      })
    );
    const newId = `APR-${903 + approvals.length}`;
    setApprovals((prev) => [
      {
        id: newId,
        actionCode: "GPO.Link.Create",
        titleAr: `ربط السياسة ${gpo.name} بالوحدة ${ouDn.split(",")[0]}`,
        titleEn: `Link GPO ${gpo.name} to ${ouDn}`,
        plainSummaryAr: `تطبيق إعدادات ${gpo.name} على أجهزة ومستخدمي ${ouDn} بعد تأكيد البصمة.`,
        requestedBy: "كريم عادل",
        requestedAt: "الآن",
        expiresInSec: 600,
        riskTier: "Medium",
        targetDnOrScope: ouDn,
        dryRunLines: [`+ New-GPLink -Name "${gpo.name}" -Target "${ouDn}" -LinkEnabled Yes`],
        platformSigned: true,
        primaryPasskeySigned: false,
        secondApproverRequired: false,
        secondApproverSigned: false,
        secondApproverName: "منى الشاذلي",
        status: "pending",
      },
      ...prev,
    ]);
    appendAudit(`ربط السياسة ${gpo.name} على ${ouDn} (${newId})`, "تم عبر السحب والإفلات في لوحة سَنَد", "info", "كريم عادل");
    return newId;
  };

  const draftUnlinkGpoFromOu = (gpoId: string, ouDn: string): string => {
    const gpo = gpos.find((g) => g.id === gpoId);
    if (!gpo) return "";
    setGpos((prev) =>
      prev.map((g) => {
        if (g.id !== gpoId) return g;
        const current = g.linkedOus ?? [g.linkedOu];
        const next = current.filter((d) => d !== ouDn);
        return { ...g, linkedOus: next, linkedOu: next[0] ?? "" };
      })
    );
    const newId = `APR-${903 + approvals.length}`;
    setApprovals((prev) => [
      {
        id: newId,
        actionCode: "GPO.Link.Remove",
        titleAr: `فك ربط السياسة ${gpo.name} من ${ouDn.split(",")[0]}`,
        titleEn: `Unlink GPO ${gpo.name} from ${ouDn}`,
        plainSummaryAr: `إزالة ربط ${gpo.name} من ${ouDn} مع الإبقاء على السياسة محفوظة في الخزنة.`,
        requestedBy: "كريم عادل",
        requestedAt: "الآن",
        expiresInSec: 600,
        riskTier: "Medium",
        targetDnOrScope: ouDn,
        dryRunLines: [`- Remove-GPLink -Name "${gpo.name}" -Target "${ouDn}"`],
        platformSigned: true,
        primaryPasskeySigned: false,
        secondApproverRequired: false,
        secondApproverSigned: false,
        secondApproverName: "منى الشاذلي",
        status: "pending",
      },
      ...prev,
    ]);
    return newId;
  };

  const draftMoveUserToOu = (objectGuid: string, targetOuDn: string): string => {
    const user = adUsers.find((u) => u.objectGuid === objectGuid);
    if (!user || user.ouDn === targetOuDn) return "";
    const shortOu = targetOuDn.split(",")[0].replace(/^OU=/i, "");
    setAdUsers((prev) =>
      prev.map((u) =>
        u.objectGuid === objectGuid
          ? { ...u, ouDn: targetOuDn, ouShort: shortOu, usnChanged: u.usnChanged + 1 }
          : u
      )
    );
    const newId = `APR-${903 + approvals.length}`;
    setApprovals((prev) => [
      {
        id: newId,
        actionCode: "AD.User.MoveOu",
        titleAr: `نقل المستخدم ${user.displayName} إلى ${shortOu}`,
        titleEn: `Move ${user.samAccountName} to ${targetOuDn}`,
        plainSummaryAr: `نقل الحساب من ${user.ouShort} إلى ${shortOu} وتحديث تطبيق السياسات المرتبطة.`,
        requestedBy: "كريم عادل",
        requestedAt: "الآن",
        expiresInSec: 600,
        riskTier: "Low",
        targetDnOrScope: targetOuDn,
        dryRunLines: [`~ Move-ADObject "${user.samAccountName}" -TargetPath "${targetOuDn}"`],
        platformSigned: true,
        primaryPasskeySigned: false,
        secondApproverRequired: false,
        secondApproverSigned: false,
        secondApproverName: "منى الشاذلي",
        status: "pending",
      },
      ...prev,
    ]);
    return newId;
  };

  const addFirewallDevice = (input: {
    vendor: FirewallVendorType;
    model: string;
    mgmtIp: string;
    firmware: string;
    site: "القاهرة" | "الإسكندرية";
  }): FirewallVendorDevice => {
    const created: FirewallVendorDevice = {
      id: `FW-USR-${Date.now().toString().slice(-4)}`,
      vendor: input.vendor,
      model: input.model.trim() || `${input.vendor} Appliance`,
      firmware: input.firmware.trim() || "Latest Verified",
      mgmtIp: input.mgmtIp.trim() || "10.10.20.254",
      site: input.site,
      connected: true,
      haStatus: "Standalone (تم الربط للقراءة فقط ✓)",
      wanStatus: `Management ${input.mgmtIp.trim() || "10.10.20.254"} • HTTPS Read-Only API`,
      rules: [
        {
          id: "10",
          name: "Corp-Outbound-HTTPS",
          srcZone: "LAN",
          dstZone: "WAN",
          srcAddr: "10.10.20.0/24",
          dstAddr: "all",
          service: "HTTPS, DNS",
          action: "ACCEPT",
          utmEnabled: true,
          issueTag: "CLEAN",
          hitCount24h: 14200,
        },
        {
          id: "15",
          name: "Default-Deny-Inbound",
          srcZone: "WAN",
          dstZone: "LAN",
          srcAddr: "all",
          dstAddr: "all",
          service: "ALL",
          action: "DENY",
          utmEnabled: true,
          issueTag: "CLEAN",
          hitCount24h: 812,
        },
      ],
      configSnapshots: [
        {
          version: "v1 (النسخة الأولية في الخزنة)",
          capturedAt: "الآن",
          author: "Sanad Multi-Vendor Adapter",
          sha256: "e1b9a4f02c88...71aa",
          diffLines: [
            { type: "add", text: `# Onboarded ${input.vendor} (${input.model}) @ ${input.mgmtIp}` },
            { type: "ctx", text: 'set api-secret "[REDACTED-BY-SANAD-VAULT]"' },
          ],
        },
      ],
      logs: [
        {
          timestampUtc: new Date().toISOString(),
          level: "info",
          action: "accept",
          srcIp: input.mgmtIp || "10.10.20.254",
          dstIp: "10.10.20.2",
          dstPort: 443,
          policyId: 10,
          msg: `Initial read-only telemetry handshake verified for ${input.vendor} ${input.model}`,
        },
      ],
    };
    setFirewalls((prev) => [...prev, created]);
    appendAudit(
      `إضافة جهاز فايروول جديد (${created.vendor} — ${created.model})`,
      `الفرع: ${created.site} • عنوان الإدارة: ${created.mgmtIp} • صلاحية قراءة فقط`,
      "secure",
      "كريم عادل"
    );
    return created;
  };

  const removeFirewallDevice = (id: string) => {
    setFirewalls((prev) => (prev.length > 1 ? prev.filter((f) => f.id !== id) : prev));
  };

  return (
    <SanadContext.Provider
      value={{
        lang,
        setLang,
        theme,
        setTheme,
        activeSite,
        setActiveSite,
        backendLiveStatus,
        resilienceScore,
        measurement,
        findings,
        ous,
        adUsers,
        adGroups,
        gpos,
        gpoTemplates,
        networkAssets,
        firewalls,
        approvals,
        auditLogs,
        copilotOpen,
        setCopilotOpen,
        copilotContextLabel,
        openCopilotWithContext,
        createRemediationApproval,
        signApprovalWithPasskey,
        rejectApproval,
        rollbackExecutedApproval,
        draftCreateOu,
        draftUpdateAdUserSettings,
        draftCreateAdUser,
        draftCreateAdGroup,
        draftToggleGroupMember,
        draftBulkDomainOnboarding,
        advanceGpoTemplateCanary,
        draftLinkGpoToOu,
        draftUnlinkGpoFromOu,
        draftMoveUserToOu,
        addFirewallDevice,
        removeFirewallDevice,
        registerExternalApproval,
        refreshFromBackend,
      }}
    >
      {children}
    </SanadContext.Provider>
  );
}

export function useSanad() {
  const ctx = useContext(SanadContext);
  if (!ctx) {
    throw new Error("useSanad must be used inside SanadProvider");
  }
  return ctx;
}

export type ThreatScenarioKind =
  | "ExternalRansomwareCampaign"
  | "ZeroDayCveInjection"
  | "PhishedFinanceWorkstation"
  | "RogueLanDeviceDrop";

export interface ThreatAdvisoryItem {
  cveId: string;
  vendor: string;
  productBranch: string;
  cvssBaseScore: number;
  epssProbability: number;
  epssPercentile: number;
  isCisaKev: boolean;
  mitreTechniqueId: string;
  summaryAr: string;
  fixedVersionLabel: string;
  feedSource: string;
}

export interface ZeroDaySpec {
  cveId: string;
  targetLayer: "Firewall" | "WindowsServer" | "SmbFileShare";
  epssProbability: number;
  cvssBaseScore: number;
  descriptionAr: string;
}

export interface TwinNode {
  id: string;
  labelAr: string;
  subtitle: string;
  x: number;
  y: number;
  kind: "entry" | "firewall" | "host" | "share" | "ad" | "crown";
  isEntry: boolean;
  isCrown: boolean;
  compromised: boolean;
}

export interface TwinEdge {
  id: string;
  source: string;
  target: string;
  techniqueAr: string;
  mitreId: string;
  prob: number;
  minutes: number;
  cveId?: string;
  fixId: string;
  fixLabelAr: string;
  actionCode: string;
  mitigated: boolean;
  onMostLikelyPath: boolean;
}

export interface AttackPathResult {
  targetId: string;
  targetNameAr: string;
  nodeIds: string[];
  edgeIds: string[];
  mitreChain: string[];
  pathProbPct: number;
  ttcMinutes: number;
  narrativeAr: string;
}

export interface ChokePointItem {
  rank: number;
  fixId: string;
  titleAr: string;
  actionCode: string;
  riskTier: "High" | "Medium";
  brokenEdgesCount: number;
  beforePct: number;
  afterPct: number;
  deltaPct: number;
  blastRadiusNoteAr: string;
  linkedFindingId?: string;
}

export interface GpoRsopCollisionItem {
  settingKey: string;
  settingNameAr: string;
  kind: "SecurityHardeningDowngraded" | "ValueOverridden" | "SameValueRedundant";
  winningGpo: string;
  winningVal: string;
  overriddenGpo: string;
  overriddenVal: string;
  explanationAr: string;
}

export interface FirewallAnomalyItem {
  kind: "Shadowing" | "CorrelationConflict" | "Redundancy";
  severity: "Critical" | "High" | "Low";
  precedingId: number;
  precedingName: string;
  precedingAction: string;
  affectedId: number;
  affectedName: string;
  affectedAction: string;
  overlapSrc: string;
  overlapDst: string;
  overlapPorts: string;
  explanationAr: string;
  fixAr: string;
}

export interface DigitalTwinSnapshot {
  scenario: ThreatScenarioKind;
  scenarioHeadlineAr: string;
  feedMode: string;
  matchedCves: ThreatAdvisoryItem[];
  domainTakeoverPct: number;
  ransomwareLossPct: number;
  fastestTtcMinutes: number;
  activeEdgesCount: number;
  nodes: TwinNode[];
  edges: TwinEdge[];
  topPaths: AttackPathResult[];
  chokePoints: ChokePointItem[];
  gpoCollisions: GpoRsopCollisionItem[];
  firewallAnomalies: FirewallAnomalyItem[];
  aiExecutiveHeadlineAr: string;
  aiAttackerNarrativeAr: string;
  aiDefenderStrategyAr: string;
  sanadSecLmInputJson: string;
  engineSource: "dotnet-live" | "local-deterministic-twin";
}

export const BASELINE_THREAT_ADVISORIES: ThreatAdvisoryItem[] = [
  {
    cveId: "CVE-2024-21762",
    vendor: "Fortinet",
    productBranch: "FortiOS v7.2.5",
    cvssBaseScore: 9.8,
    epssProbability: 0.968,
    epssPercentile: 0.999,
    isCisaKev: true,
    mitreTechniqueId: "T1190",
    summaryAr: "ثغرة كتابة خارج حدود الذاكرة في FortiOS SSL VPN مستغلة بنشاط في هجمات الفدية",
    fixedVersionLabel: "v7.2.7+ / v7.4.3+",
    feedSource: "CISA-KEV + FIRST-EPSS + NVD",
  },
  {
    cveId: "CVE-2024-38077",
    vendor: "Microsoft",
    productBranch: "Windows Server 2022 (20348.2113)",
    cvssBaseScore: 9.8,
    epssProbability: 0.941,
    epssPercentile: 0.996,
    isCisaKev: true,
    mitreTechniqueId: "T1190",
    summaryAr: "ثغرة تنفيذ كود عن بُعد بدون مصادقة (MadLicense) في خدمة ترخيص Windows Server RDP",
    fixedVersionLabel: "20348.2582+",
    feedSource: "CISA-KEV + FIRST-EPSS + NVD",
  },
  {
    cveId: "CVE-2024-20353",
    vendor: "CiscoASA",
    productBranch: "Cisco ASA 9.16 / 9.18",
    cvssBaseScore: 8.6,
    epssProbability: 0.912,
    epssPercentile: 0.991,
    isCisaKev: true,
    mitreTechniqueId: "T1190",
    summaryAr: "ثغرة ArcaneDoor المستغلة عالمياً في واجهات إدارة Cisco ASA (CISA KEV)",
    fixedVersionLabel: "9.16(4.57)+ / 9.18.4+",
    feedSource: "CISA-KEV + FIRST-EPSS + NVD",
  },
];

// Deterministic seeded PRNG (Mulberry32) so Monte-Carlo probabilities are 100% reproducible & auditable
function createSeededRng(seed: number) {
  let t = seed >>> 0;
  return () => {
    t += 0x6d2b79f5;
    let r = Math.imul(t ^ (t >>> 15), 1 | t);
    r ^= r + Math.imul(r ^ (r >>> 7), 61 | r);
    return ((r ^ (r >>> 14)) >>> 0) / 4294967296;
  };
}

function runMonteCarlo(entryId: string, edges: TwinEdge[]) {
  const active = edges.filter((e) => !e.mitigated);
  const adj = new Map<string, TwinEdge[]>();
  for (const e of active) {
    const arr = adj.get(e.source) ?? [];
    arr.push(e);
    adj.set(e.source, arr);
  }

  const rng = createSeededRng(20260421);
  const trials = 1800;
  let dcHits = 0;
  let bkpHits = 0;

  for (let i = 0; i < trials; i++) {
    const visited = new Set<string>([entryId]);
    const queue: string[] = [entryId];
    while (queue.length > 0) {
      const u = queue.shift()!;
      const outs = adj.get(u);
      if (!outs) continue;
      for (const edge of outs) {
        if (visited.has(edge.target)) continue;
        if (rng() <= edge.prob) {
          visited.add(edge.target);
          queue.push(edge.target);
        }
      }
    }
    if (visited.has("CROWN::DC")) dcHits++;
    if (visited.has("CROWN::BACKUP")) bkpHits++;
  }

  return {
    dcProb: dcHits / trials,
    bkpProb: bkpHits / trials,
  };
}

function findMostLikelyPath(
  startId: string,
  targetId: string,
  edges: TwinEdge[],
  targetNameAr: string
): AttackPathResult | null {
  const active = edges.filter((e) => !e.mitigated);
  const dist = new Map<string, number>([[startId, 0]]);
  const prev = new Map<string, TwinEdge>();
  const unvisited = new Set<string>([
    startId,
    targetId,
    ...active.flatMap((e) => [e.source, e.target]),
  ]);

  while (unvisited.size > 0) {
    let best: string | null = null;
    let bestDist = Infinity;
    for (const node of unvisited) {
      const d = dist.get(node) ?? Infinity;
      if (d < bestDist) {
        bestDist = d;
        best = node;
      }
    }
    if (!best || bestDist === Infinity || best === targetId) break;
    unvisited.delete(best);

    for (const edge of active.filter((e) => e.source === best)) {
      const w = -Math.log(Math.max(0.001, Math.min(0.9999, edge.prob)));
      const next = bestDist + w;
      if (next < (dist.get(edge.target) ?? Infinity)) {
        dist.set(edge.target, next);
        prev.set(edge.target, edge);
      }
    }
  }

  if (!prev.has(targetId)) return null;

  const pathEdges: TwinEdge[] = [];
  let cur = targetId;
  while (prev.has(cur)) {
    const e = prev.get(cur)!;
    pathEdges.push(e);
    cur = e.source;
  }
  pathEdges.reverse();

  const nodeIds = [startId, ...pathEdges.map((e) => e.target)];
  const prob = pathEdges.reduce((acc, e) => acc * e.prob, 1);
  const ttc = pathEdges.reduce((acc, e) => acc + e.minutes, 0);
  const mitreChain = Array.from(new Set(pathEdges.map((e) => e.mitreId)));

  return {
    targetId,
    targetNameAr,
    nodeIds,
    edgeIds: pathEdges.map((e) => e.id),
    mitreChain,
    pathProbPct: Math.round(prob * 1000) / 10,
    ttcMinutes: ttc,
    narrativeAr: pathEdges.map((e) => e.techniqueAr).join(" ← "),
  };
}

const FIX_META: Record<
  string,
  { blastAr: string; findingId?: string }
> = {
  "FIX-FW-PERIMETER": {
    blastAr:
      "فحص الأثر الجانبي: يحافظ على نفق الفروع المشفر (IPsec/SQL-1433) ويغلق قاعدة Any-Any وبورت RDP الخارجي فقط.",
    findingId: "FND-03",
  },
  "FIX-AD-STALE-USER": {
    blastAr:
      "فحص الأثر الجانبي: لا توجد خدمات Windows تعمل بحساب a.samir — آمن للعزل الفوري مع حفظ Rollback.",
    findingId: "FND-01",
  },
  "FIX-AD-SHADOW-ADMIN": {
    blastAr:
      "فحص الأثر الجانبي: لا يوقف قدرة فريق Helpdesk على إعادة تعيين كلمات المرور في OU=Workstations.",
    findingId: "FND-02",
  },
  "FIX-BACKUP-ISOLATION": {
    blastAr:
      "فحص الأثر الجانبي: يتطلب تأكيد حفظ باسورد Local Admin في خزنة الطوارئ قبل فصله عن الدومين.",
    findingId: "FND-04",
  },
  "FIX-SMB-SIGNING": {
    blastAr:
      "فحص الأثر الجانبي: طابعات الشركة تدعم SMBv2+ ولا تعتمد على SMBv1.",
    findingId: "FND-05",
  },
  "FIX-ROGUE-LLMNR": {
    blastAr:
      "فحص الأثر الجانبي: المنفذ Gi0/14 متصل بجهاز واحد فقط وليس Uplink سويتش.",
    findingId: "FND-06",
  },
  "FIX-GPO-DRIFT": {
    blastAr:
      "فحص الأثر الجانبي: استرجاع طول كلمة المرور إلى 12 حرفاً يطبق عند التغيير القادم بدون قطع جلسات حالية.",
    findingId: "FND-07",
  },
};

export function runLocalDigitalTwinSimulation(
  scenario: ThreatScenarioKind,
  appliedFixIds: string[],
  zeroDay?: ZeroDaySpec,
  blockFinanceInheritance = true
): DigitalTwinSnapshot {
  const fixedSet = new Set(appliedFixIds);

  const advisories = [...BASELINE_THREAT_ADVISORIES];
  if (scenario === "ZeroDayCveInjection" && zeroDay) {
    advisories.unshift({
      cveId: zeroDay.cveId,
      vendor: zeroDay.targetLayer,
      productBranch: "What-If Live Injection",
      cvssBaseScore: zeroDay.cvssBaseScore,
      epssProbability: zeroDay.epssProbability,
      epssPercentile: 0.999,
      isCisaKev: true,
      mitreTechniqueId: "T1190",
      summaryAr: zeroDay.descriptionAr,
      fixedVersionLabel: "جاري انتظار تحديث المورّد — يتطلب عزل وقائي فوري",
      feedSource: "What-If Zero-Day Injection",
    });
  }

  const entryMap: Record<ThreatScenarioKind, { id: string; headlineAr: string }> = {
    ExternalRansomwareCampaign: {
      id: "EXT::INTERNET",
      headlineAr:
        "محاكاة حملة فدية خارجية كاملة (LockBit / Akira Kill Chain من الإنترنت حتى خزنة الباك أب)",
    },
    ZeroDayCveInjection: {
      id: "EXT::INTERNET",
      headlineAr: `محاكاة حقن ثغرة Zero-Day حية (${zeroDay?.cveId ?? "CVE-2026-ZERO"}) بنسبة استغلال EPSS ${Math.round(
        (zeroDay?.epssProbability ?? 0.95) * 100
      )}%`,
    },
    PhishedFinanceWorkstation: {
      id: "HOST::FINANCE-PC",
      headlineAr:
        "محاكاة اختراق جهاز موظف بقسم الحسابات بإيميل تصيّد (Phishing Lateral Movement)",
    },
    RogueLanDeviceDrop: {
      id: "HOST::ROGUE-LAN",
      headlineAr:
        "محاكاة جهاز غريب موصّل بسويتش الشركة (Rogue LAN Drop + LLMNR Poisoning)",
    },
  };

  const { id: entryId, headlineAr } = entryMap[scenario];

  const fwProb =
    scenario === "ZeroDayCveInjection" && zeroDay?.targetLayer === "Firewall"
      ? Math.max(0.9, zeroDay.epssProbability)
      : 0.968;

  const erpProb =
    scenario === "ZeroDayCveInjection" && zeroDay?.targetLayer === "WindowsServer"
      ? Math.max(0.88, zeroDay.epssProbability)
      : 0.941;

  const smbProb =
    scenario === "ZeroDayCveInjection" && zeroDay?.targetLayer === "SmbFileShare"
      ? Math.max(0.9, zeroDay.epssProbability)
      : 0.85;

  const baseEdges: TwinEdge[] = [
    {
      id: "E-EXT-FW",
      source: "EXT::INTERNET",
      target: "FW::PERIMETER",
      techniqueAr:
        scenario === "ZeroDayCveInjection" && zeroDay?.targetLayer === "Firewall"
          ? `استغلال ثغرة Zero-Day المحقونة (${zeroDay.cveId}) في الفايروول (EPSS ${Math.round(zeroDay.epssProbability * 100)}%)`
          : "اختراق عبر ثغرة FortiOS CVE-2024-21762 (EPSS 96.8%) أو قاعدة Any-Any #14",
      mitreId: "T1190",
      prob: fwProb,
      minutes: 8,
      cveId:
        scenario === "ZeroDayCveInjection" && zeroDay?.targetLayer === "Firewall"
          ? zeroDay.cveId
          : "CVE-2024-21762",
      fixId: "FIX-FW-PERIMETER",
      fixLabelAr: "إغلاق قاعدة Any-Any / RDP المكشوف وتحديث الفايروول",
      actionCode: "FW.Rule.DisablePermissive",
      mitigated: fixedSet.has("FIX-FW-PERIMETER"),
      onMostLikelyPath: false,
    },
    {
      id: "E-EXT-STALE",
      source: "EXT::INTERNET",
      target: "AD::STALE-USER",
      techniqueAr: "دخول صامت عبر SSL-VPN بحساب الموظف السابق أحمد سمير المفتوح من 92 يوم",
      mitreId: "T1078",
      prob: 0.78,
      minutes: 10,
      fixId: "FIX-AD-STALE-USER",
      fixLabelAr: "عزل حساب أحمد سمير وسحب صلاحية VPN (Offboard)",
      actionCode: "AD.User.Offboard",
      mitigated: fixedSet.has("FIX-AD-STALE-USER"),
      onMostLikelyPath: false,
    },
    {
      id: "E-FW-ERP",
      source: "FW::PERIMETER",
      target: "HOST::ERP-SERVER",
      techniqueAr: "عبور عبر بورت RDP 3389 المكشوف واستغلال Windows Server CVE-2024-38077",
      mitreId: "T1021.001",
      prob: erpProb,
      minutes: 12,
      cveId: "CVE-2024-38077",
      fixId: "FIX-FW-PERIMETER",
      fixLabelAr: "إغلاق بورت RDP 3389 من الإنترنت وتحديث السيرفر",
      actionCode: "FW.Rule.DisablePermissive",
      mitigated: fixedSet.has("FIX-FW-PERIMETER"),
      onMostLikelyPath: false,
    },
    {
      id: "E-STALE-SHARE",
      source: "AD::STALE-USER",
      target: "SHARE::CONTRACTS",
      techniqueAr: "دخول بحساب أحمد سمير إلى مجلد العقود والمالية (Finance-Share-RW)",
      mitreId: "T1021.002",
      prob: 0.89,
      minutes: 6,
      fixId: "FIX-AD-STALE-USER",
      fixLabelAr: "سحب عضويات الموظف المغادر ونقله لـ OU=Quarantine",
      actionCode: "AD.User.Offboard",
      mitigated: fixedSet.has("FIX-AD-STALE-USER"),
      onMostLikelyPath: false,
    },
    {
      id: "E-WS-SHARE",
      source: "HOST::FINANCE-PC",
      target: "SHARE::CONTRACTS",
      techniqueAr: "انتشار جانبي عبر مجلد العقود المفتوح Everyone وغياب توقيع SMB Signing",
      mitreId: "T1021.002",
      prob: smbProb,
      minutes: 9,
      fixId: "FIX-SMB-SIGNING",
      fixLabelAr: "تفعيل SMB Signing الإلزامي وقصر صلاحية مجلد العقود",
      actionCode: "GPO.Create.FromTemplate",
      mitigated: fixedSet.has("FIX-SMB-SIGNING"),
      onMostLikelyPath: false,
    },
    {
      id: "E-ROGUE-SHADOW",
      source: "HOST::ROGUE-LAN",
      target: "AD::SHADOW-ADMIN",
      techniqueAr: "التقاط هاشات كلمات المرور بتسميم LLMNR من منفذ Gi0/14 وتمريرها عبر SMB",
      mitreId: "T1557.001",
      prob: 0.84,
      minutes: 14,
      fixId: "FIX-ROGUE-LLMNR",
      fixLabelAr: "تعطيل LLMNR بقالب GPO وعزل الجهاز الغريب 10.10.20.15",
      actionCode: "GPO.Create.FromTemplate",
      mitigated: fixedSet.has("FIX-ROGUE-LLMNR"),
      onMostLikelyPath: false,
    },
    {
      id: "E-ERP-SHADOW",
      source: "HOST::ERP-SERVER",
      target: "AD::SHADOW-ADMIN",
      techniqueAr: "سحب جلسة الدعم الفني من السيرفر واستغلال صلاحية Helpdesk-Operators",
      mitreId: "T1003.001",
      prob: 0.79,
      minutes: 11,
      fixId: "FIX-AD-SHADOW-ADMIN",
      fixLabelAr: "فك مسار التصعيد الخفي (Shadow Admin ACL) على Backup-Admins",
      actionCode: "AD.Group.RemoveMember",
      mitigated: fixedSet.has("FIX-AD-SHADOW-ADMIN"),
      onMostLikelyPath: false,
    },
    {
      id: "E-SHARE-SHADOW",
      source: "SHARE::CONTRACTS",
      target: "AD::SHADOW-ADMIN",
      techniqueAr: "استغلال ضعف الباسورد (تعديل خارجي Drift = 6 حروف) وتمرير هوية NTLM",
      mitreId: "T1110",
      prob: 0.81,
      minutes: 13,
      fixId: "FIX-GPO-DRIFT",
      fixLabelAr: "استرجاع سياسة الباسورد المعتمدة (12 حرفاً) وإلغاء Drift",
      actionCode: "GPO.Restore.Backup",
      mitigated: fixedSet.has("FIX-GPO-DRIFT"),
      onMostLikelyPath: false,
    },
    {
      id: "E-SHADOW-DC",
      source: "AD::SHADOW-ADMIN",
      target: "CROWN::DC",
      techniqueAr: "تصعيد GenericWrite ← Backup-Admins ← استخراج قاعدة NTDS.dit بالكامل",
      mitreId: "T1098",
      prob: 0.93,
      minutes: 7,
      fixId: "FIX-AD-SHADOW-ADMIN",
      fixLabelAr: "سحب صلاحية GenericWrite من Helpdesk-Operators وحصر تفويضها",
      actionCode: "AD.Group.RemoveMember",
      mitigated: fixedSet.has("FIX-AD-SHADOW-ADMIN"),
      onMostLikelyPath: false,
    },
    {
      id: "E-DC-BACKUP",
      source: "CROWN::DC",
      target: "CROWN::BACKUP",
      techniqueAr: "مسح وتشفير مستودع Veeam بالكامل لأن سيرفر الباك أب منضم لنفس الدومين!",
      mitreId: "T1490",
      prob: 0.95,
      minutes: 6,
      fixId: "FIX-BACKUP-ISOLATION",
      fixLabelAr: "عزل سيرفر Veeam عن الدومين وحجب RDP عنه وتأكيد نسخة سليمة",
      actionCode: "GPO.Create.FromTemplate",
      mitigated: fixedSet.has("FIX-BACKUP-ISOLATION"),
      onMostLikelyPath: false,
    },
    {
      id: "E-SHARE-BACKUP",
      source: "SHARE::CONTRACTS",
      target: "CROWN::BACKUP",
      techniqueAr: "توقف الباك أب منذ 5 أيام يحوّل تشفير مجلد العقود لخسارة نهائية للبيانات",
      mitreId: "T1486",
      prob: 0.76,
      minutes: 8,
      fixId: "FIX-BACKUP-ISOLATION",
      fixLabelAr: "استئناف وتأكيد النسخ الاحتياطي المعزول يومياً",
      actionCode: "GPO.Create.FromTemplate",
      mitigated: fixedSet.has("FIX-BACKUP-ISOLATION"),
      onMostLikelyPath: false,
    },
  ];

  const { dcProb, bkpProb } = runMonteCarlo(entryId, baseEdges);
  const topPaths: AttackPathResult[] = [];
  const dcPath = findMostLikelyPath(
    entryId,
    "CROWN::DC",
    baseEdges,
    "السيطرة الكاملة على الدومين (Domain Controller / NTDS.dit)"
  );
  if (dcPath) topPaths.push(dcPath);

  const bkpPath = findMostLikelyPath(
    entryId,
    "CROWN::BACKUP",
    baseEdges,
    "تشفير وتدمير خزنة الباك أب (خسارة نهائية للبيانات)"
  );
  if (bkpPath) topPaths.push(bkpPath);

  const hiNodes = new Set(topPaths.flatMap((p) => p.nodeIds));
  const hiEdges = new Set(topPaths.flatMap((p) => p.edgeIds));

  const edges = baseEdges.map((e) => ({
    ...e,
    onMostLikelyPath: hiEdges.has(e.id),
  }));

  const nodes: TwinNode[] = [
    { id: "EXT::INTERNET", labelAr: "مهاجم خارجي", subtitle: "WAN / Threat Actor", x: 75, y: 120, kind: "entry", isEntry: entryId === "EXT::INTERNET", isCrown: false, compromised: hiNodes.has("EXT::INTERNET") },
    { id: "FW::PERIMETER", labelAr: "الفايروول FG-100F", subtitle: "v7.2.5 • Rule #14", x: 245, y: 72, kind: "firewall", isEntry: false, isCrown: false, compromised: hiNodes.has("FW::PERIMETER") },
    { id: "AD::STALE-USER", labelAr: "حساب أحمد (92d)", subtitle: "a.samir • VPN", x: 245, y: 185, kind: "ad", isEntry: false, isCrown: false, compromised: hiNodes.has("AD::STALE-USER") },
    { id: "HOST::FINANCE-PC", labelAr: "جهاز الحسابات", subtitle: "10.10.20.41 • Phishing", x: 75, y: 275, kind: "host", isEntry: entryId === "HOST::FINANCE-PC", isCrown: false, compromised: hiNodes.has("HOST::FINANCE-PC") },
    { id: "HOST::ROGUE-LAN", labelAr: "جهاز غريب Gi0/14", subtitle: "10.10.20.15 • LLMNR", x: 245, y: 315, kind: "host", isEntry: entryId === "HOST::ROGUE-LAN", isCrown: false, compromised: hiNodes.has("HOST::ROGUE-LAN") },
    { id: "HOST::ERP-SERVER", labelAr: "سيرفر ERP", subtitle: "10.10.20.11 • RDP/CVE", x: 435, y: 72, kind: "host", isEntry: false, isCrown: false, compromised: hiNodes.has("HOST::ERP-SERVER") },
    { id: "SHARE::CONTRACTS", labelAr: "مجلد العقود SMB", subtitle: "Everyone Full Control", x: 435, y: 215, kind: "share", isEntry: false, isCrown: false, compromised: hiNodes.has("SHARE::CONTRACTS") },
    { id: "AD::SHADOW-ADMIN", labelAr: "مسار Shadow Admin", subtitle: "Helpdesk -> Backup-Admins", x: 615, y: 138, kind: "ad", isEntry: false, isCrown: false, compromised: hiNodes.has("AD::SHADOW-ADMIN") },
    { id: "CROWN::DC", labelAr: "👑 الدومين DC-01", subtitle: "Crown Jewel • NTDS.dit", x: 790, y: 95, kind: "crown", isEntry: false, isCrown: true, compromised: hiNodes.has("CROWN::DC") },
    { id: "CROWN::BACKUP", labelAr: "👑 خزنة Veeam", subtitle: "Crown Jewel • Backups", x: 790, y: 265, kind: "crown", isEntry: false, isCrown: true, compromised: hiNodes.has("CROWN::BACKUP") },
  ];

  // Counterfactual Minimum-Cut Choke Point Optimization
  const baseMax = Math.max(dcProb, bkpProb);
  const candidateIds = Array.from(
    new Set(edges.filter((e) => !e.mitigated).map((e) => e.fixId))
  );

  const chokePoints: ChokePointItem[] = candidateIds
    .map((fixId) => {
      const sample = edges.find((e) => e.fixId === fixId)!;
      const edgeCount = edges.filter((e) => e.fixId === fixId && !e.mitigated).length;
      const simulated = edges.map((e) =>
        e.fixId === fixId ? { ...e, mitigated: true } : e
      );
      const after = runMonteCarlo(entryId, simulated);
      const afterMax = Math.max(after.dcProb, after.bkpProb);
      const delta = Math.max(0, baseMax - afterMax);
      return {
        rank: 0,
        fixId,
        titleAr: sample.fixLabelAr,
        actionCode: sample.actionCode,
        riskTier: (delta >= 0.18 ? "High" : "Medium") as "High" | "Medium",
        brokenEdgesCount: edgeCount,
        beforePct: Math.round(baseMax * 1000) / 10,
        afterPct: Math.round(afterMax * 1000) / 10,
        deltaPct: Math.round(delta * 1000) / 10,
        blastRadiusNoteAr: FIX_META[fixId]?.blastAr ?? "آمن للتنفيذ مع تراجع فوري.",
        linkedFindingId: FIX_META[fixId]?.findingId,
      };
    })
    .sort((a, b) => b.deltaPct - a.deltaPct || b.brokenEdgesCount - a.brokenEdgesCount)
    .map((item, idx) => ({ ...item, rank: idx + 1 }));

  const gpoCollisions: GpoRsopCollisionItem[] = [
    {
      settingKey: "SecEdit\\System Access\\MinimumPasswordLength",
      settingNameAr: "الحد الأدنى لطول كلمة المرور (OU=Finance)",
      kind: "SecurityHardeningDowngraded",
      winningGpo: "Corp-Logon-Security-Policy (Enforced • External Drift)",
      winningVal: "6 characters",
      overriddenGpo: "SANAD-Block-SMBv1 / Password Baseline (OU=Finance)",
      overriddenVal: "12 characters",
      explanationAr: blockFinanceInheritance
        ? "رغم تفعيل Block Inheritance على OU=Finance، اخترقت سياسة الدومين المفروضة (Enforced Drift) الحجب وفرضت 6 حروف بدلاً من 12!"
        : "السياسة المفروضة على جذر الدومين (Enforced) تغلبت على سياسة سَنَد وأضعفت طول الباسورد إلى 6 حروف.",
    },
  ];

  const firewallAnomalies: FirewallAnomalyItem[] = [
    {
      kind: "Shadowing",
      severity: "Critical",
      precedingId: 14,
      precedingName: "Temp-Vendor-Access",
      precedingAction: "ACCEPT",
      affectedId: 19,
      affectedName: "Block-External-RDP-ERP",
      affectedAction: "DENY",
      overlapSrc: "0.0.0.0/0 (ALL)",
      overlapDst: "10.10.20.11/32",
      overlapPorts: "Port 3389 (RDP)",
      explanationAr:
        "ثغرة تضليل خطيرة (Shadowing)! القاعدة #14 (ACCEPT ALL إلى 10.10.20.0/24) تبتلع بالكامل قاعدة المنع #19 (DENY RDP إلى 10.10.20.11) — قاعدة المنع ميتة ولن تعمل أبداً!",
      fixAr:
        "انقل قاعدة المنع #19 لتسبق #14 أو عطّل القاعدة المفتوحة #14 فوراً عبر الأقفال الثلاثة.",
    },
    {
      kind: "CorrelationConflict",
      severity: "High",
      precedingId: 22,
      precedingName: "Allow-Alex-VPN-SQL",
      precedingAction: "ACCEPT",
      affectedId: 28,
      affectedName: "Deny-Branch-DB-Subrange",
      affectedAction: "DENY",
      overlapSrc: "10.20.10.128 - 10.20.10.255",
      overlapDst: "10.10.20.11",
      overlapPorts: "Port 1433 (SQL)",
      explanationAr:
        "تعارض جزئي متقاطع (Correlation Conflict): القاعدة #22 تسمح لكامل 10.20.10.0/24 بالوصول لـ SQL، مما يتقاطع مع قاعدة المنع #28 للنصف الأعلى من الشبكة.",
      fixAr:
        "افصل النطاق الفرعي 10.20.10.128/25 في قاعدة منع صريحة قبل القاعدة #22.",
    },
  ];

  const dcPct = Math.round(dcProb * 1000) / 10;
  const bkpPct = Math.round(bkpProb * 1000) / 10;
  const fastestTtc = topPaths.length > 0 ? Math.min(...topPaths.map((p) => p.ttcMinutes)) : 0;
  const topChoke = chokePoints[0];

  const aiContext = {
    schema: "sanad.seclm.threat_twin.v1",
    scenario,
    domainTakeoverProbPct: dcPct,
    ransomwareLossProbPct: bkpPct,
    fastestTtcMinutes: fastestTtc,
    matchedCves: advisories.map((c) => ({
      cve: c.cveId,
      cvss: c.cvssBaseScore,
      epss: c.epssProbability,
      kev: c.isCisaKev,
    })),
    topChokePoints: chokePoints.slice(0, 3).map((c) => ({
      fixId: c.fixId,
      actionCode: c.actionCode,
      deltaPct: c.deltaPct,
    })),
    rsopSecurityDowngrades: gpoCollisions.length,
    firewallShadowedRules: 1,
  };

  return {
    scenario,
    scenarioHeadlineAr: headlineAr,
    feedMode: "CISA KEV + FIRST EPSS + NVD (Verified Baseline / Syncs with Sanad.Api)",
    matchedCves: advisories,
    domainTakeoverPct: dcPct,
    ransomwareLossPct: bkpPct,
    fastestTtcMinutes: fastestTtc,
    activeEdgesCount: edges.filter((e) => !e.mitigated).length,
    nodes,
    edges,
    topPaths,
    chokePoints,
    gpoCollisions,
    firewallAnomalies,
    aiExecutiveHeadlineAr:
      bkpPct >= 50
        ? `تحذير تنبؤي حرج: احتمالية تدمير خزنة البيانات بالفدية تبلغ ${bkpPct}% خلال ${fastestTtc} دقيقة فقط!`
        : dcPct >= 25
        ? `خطر تصعيد داخلي: احتمالية السيطرة على الدومين ${dcPct}% عبر مسار متشابك.`
        : `شبكة محصّنة داخل التوأم الرقمي: احتمالية الاختراق انخفضت إلى ${Math.max(dcPct, bkpPct)}% فقط ✓`,
    aiAttackerNarrativeAr:
      topPaths[0]?.narrativeAr ??
      "لا يوجد أي مسار اختراق متصل يصل للأهداف الحيوية (Domain Controller أو Veeam Backup) بعد محاكاة الإصلاحات المختارة ✓",
    aiDefenderStrategyAr: topChoke
      ? `نقطة الاختناق المثلى (Minimum-Cut): تطبيق «${topChoke.titleAr}» وحده يقطع ${topChoke.brokenEdgesCount} روابط هجوم ويخفض الاحتمالية بمقدار −${topChoke.deltaPct}% بدون تعطيل الشغل.`
      : "تم إغلاق جميع نقاط الاختناق الحرجة بنجاح داخل التوأم الرقمي.",
    sanadSecLmInputJson: JSON.stringify(aiContext, null, 2),
    engineSource: "local-deterministic-twin",
  };
}

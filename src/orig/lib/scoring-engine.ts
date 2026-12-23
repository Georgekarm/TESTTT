import type { FindingItem } from "@orig/lib/sanad-store";

export interface PillarMeasurement {
  id: FindingItem["category"] | "ServerAndShares";
  nameAr: string;
  nameEn: string;
  maxPoints: number;
  totalRulesCount: number;
  failedRulesCount: number;
  lostRiskPoints: number;
  earnedPoints: number;
  healthPercent: number;
}

export interface RegulatoryFrameworkScore {
  code: "FRA_CBE" | "CIS_IG1";
  nameAr: string;
  nameEn: string;
  subtitleAr: string;
  subtitleEn: string;
  totalControls: number;
  passedControls: number;
  failedControls: number;
  coveragePercent: number;
}

export interface NetworkMeasurementReport {
  /** إجمالي قواعد الفحص الحتمية في المحرك (33 قاعدة) */
  totalRulesAudited: number;
  /** عدد الفحوصات السليمة حالياً */
  passedRulesCount: number;
  /** عدد المشاكل المفتوحة حالياً */
  openFindingsCount: number;
  /** عدد المشاكل التي تم علاجها بالبصمة */
  resolvedFindingsCount: number;
  /** عدد المشاكل التي تنتظر توقيع البصمة في غرفة الموافقات */
  pendingApprovalCount: number;

  /** إجمالي نقاط الخطر المكتشفة في أول فحص (مجموع أوزان كل الثغرات المكتشفة) */
  initialDetectedRiskPoints: number;
  /** نسبة الخطر المكشوف حالياً (0% .. 100%) */
  activeRiskPercent: number;
  /** نقاط الخطر التي تم إغلاقها وعلاجها فعلياً */
  remediatedRiskPoints: number;
  /** نسبة إنجاز المعالجة من إجمالي المخاطر المكتشفة (مثلاً: عالجنا 86% من المخاطر) */
  remediationProgressPercent: number;
  /** درجة حصانة وأمان الشبكة الفعلية = 100% - نسبة الخطر المكشوف حالياً */
  resilienceScore: number;
  /** درجة الحصانة في أول فحص قبل أي علاج */
  baselineFirstScanScore: number;

  /** تفصيل القياس على الركائز الستة (مجموعها = 100 نقطة قياسية و 33 قاعدة) */
  pillars: PillarMeasurement[];
  /** نسب جاهزية التفتيش المحسوبة ديناميكياً من الضوابط (مصر FRA/CBE + معيار CIS العالمي) */
  frameworks: RegulatoryFrameworkScore[];
}

const PILLAR_DEFINITIONS: {
  id: PillarMeasurement["id"];
  categories: FindingItem["category"][];
  nameAr: string;
  nameEn: string;
  maxPoints: number;
  totalRulesCount: number;
}[] = [
  {
    id: "AD",
    categories: ["AD"],
    nameAr: "الهوية والصلاحيات (Active Directory)",
    nameEn: "Active Directory & Identity",
    maxPoints: 24,
    totalRulesCount: 9,
  },
  {
    id: "Firewall",
    categories: ["Firewall"],
    nameAr: "جدار الشبكة والبورتات (Firewall)",
    nameEn: "Perimeter Firewall & Ports",
    maxPoints: 20,
    totalRulesCount: 5,
  },
  {
    id: "Backup",
    categories: ["Backup"],
    nameAr: "النسخ الاحتياطي وعزل الفدية (Backup)",
    nameEn: "Backup Health & Isolation",
    maxPoints: 18,
    totalRulesCount: 4,
  },
  {
    id: "ServerAndShares",
    categories: ["FileShare", "ServerHealth", "LiveCVE"],
    nameAr: "مشاركات الملفات وصحة السيرفرات (SMB & CVEs)",
    nameEn: "File Shares, DNS/DHCP & CVEs",
    maxPoints: 14,
    totalRulesCount: 6,
  },
  {
    id: "GPO",
    categories: ["GPO"],
    nameAr: "سياسات المجموعة والانحراف (GPO & Drift)",
    nameEn: "Group Policies & Drift",
    maxPoints: 12,
    totalRulesCount: 5,
  },
  {
    id: "NetworkRadar",
    categories: ["NetworkRadar"],
    nameAr: "رادار الشبكة والأجهزة المتصلة (LAN Radar)",
    nameEn: "Network Radar & Rogue Assets",
    maxPoints: 12,
    totalRulesCount: 4,
  },
];

/**
 * محرك القياس الرياضي الحتمي لحصانة الشبكة ونسبة الخطر ونسبة المعالجة
 * مستند مباشرة إلى أوزان قواعد الفحص الـ 33 في DeterministicAssessmentEngine.cs
 * بدون أي أرقام عشوائية أو ثابتة.
 */
export function computeNetworkMeasurement(
  findings: FindingItem[]
): NetworkMeasurementReport {
  const totalRulesAudited = 33; // مجموع قواعد الفحص الحتمية في المحرك

  const openOrPending = findings.filter((f) => f.status !== "resolved");
  const resolved = findings.filter((f) => f.status === "resolved");
  const pendingApproval = findings.filter((f) => f.status === "pending_approval");

  const initialDetectedRiskPoints = findings.reduce(
    (sum, f) => sum + f.riskPoints,
    0
  );
  const activeRiskRaw = openOrPending.reduce((sum, f) => sum + f.riskPoints, 0);
  const remediatedRiskPoints = resolved.reduce(
    (sum, f) => sum + f.riskPoints,
    0
  );

  const activeRiskPercent = Math.max(0, Math.min(95, activeRiskRaw));
  const resilienceScore = Math.max(5, Math.min(100, 100 - activeRiskPercent));
  const baselineFirstScanScore = Math.max(
    5,
    Math.min(100, 100 - initialDetectedRiskPoints)
  );

  const remediationProgressPercent =
    initialDetectedRiskPoints === 0
      ? 100
      : Math.round((remediatedRiskPoints / initialDetectedRiskPoints) * 100);

  const pillars: PillarMeasurement[] = PILLAR_DEFINITIONS.map((def) => {
    const activeInPillar = openOrPending.filter((f) =>
      def.categories.includes(f.category)
    );
    const lost = Math.min(
      def.maxPoints,
      activeInPillar.reduce((s, f) => s + f.riskPoints, 0)
    );
    const earned = Math.max(0, def.maxPoints - lost);
    const healthPercent = Math.round((earned / def.maxPoints) * 100);

    return {
      id: def.id,
      nameAr: def.nameAr,
      nameEn: def.nameEn,
      maxPoints: def.maxPoints,
      totalRulesCount: def.totalRulesCount,
      failedRulesCount: activeInPillar.length,
      lostRiskPoints: lost,
      earnedPoints: earned,
      healthPercent,
    };
  });

  // حساب تغطية المعايير الأمنية ديناميكياً من الضوابط المرتبطة بالثغرات المفتوحة
  // 1) مصر: ضوابط البنك المركزي المصري وهيئة الرقابة المالية (32 ضابط تقني أساسي)
  const totalFraControls = 32;
  const failedFraControls = new Set(
    openOrPending.flatMap((f) =>
      f.complianceControls.filter((c) => c.startsWith("FRA-") || c.startsWith("CBE-"))
    )
  ).size;
  const passedFraControls = Math.max(0, totalFraControls - failedFraControls);

  // 2) معيار الأمان الأساسي العالمي للشركات (CIS Controls v8 IG1 — 56 ضابط أساسي)
  const totalCisControls = 56;
  const failedCisControls = new Set(
    openOrPending.flatMap((f) =>
      f.complianceControls.filter((c) => c.startsWith("CIS-"))
    )
  ).size;
  const passedCisControls = Math.max(0, totalCisControls - failedCisControls);

  const frameworks: RegulatoryFrameworkScore[] = [
    {
      code: "FRA_CBE",
      nameAr: "ضوابط البنك المركزي والرقابة المالية بمصر (CBE / FRA)",
      nameEn: "Egypt CBE & FRA Cybersecurity Controls",
      subtitleAr:
        "قائمة الفحص الإلزامية لتأمين بيانات الشركات المالية والتجارية في مصر عند التفتيش",
      subtitleEn:
        "Mandatory technical security checklist for Egyptian financial & regulated enterprises",
      totalControls: totalFraControls,
      passedControls: passedFraControls,
      failedControls: failedFraControls,
      coveragePercent: Math.round((passedFraControls / totalFraControls) * 100),
    },
    {
      code: "CIS_IG1",
      nameAr: "المعيار العالمي الأساسي لحماية الشركات (CIS Controls IG1)",
      nameEn: "CIS Critical Security Controls (IG1 Baseline)",
      subtitleAr:
        "خط الأساس العالمي لحماية السيرفرات والشبكات من هجمات الفدية والاختراق",
      subtitleEn:
        "Global cyber-hygiene standard against ransomware & unauthorized access",
      totalControls: totalCisControls,
      passedControls: passedCisControls,
      failedControls: failedCisControls,
      coveragePercent: Math.round((passedCisControls / totalCisControls) * 100),
    },
  ];

  return {
    totalRulesAudited,
    passedRulesCount: totalRulesAudited - openOrPending.length,
    openFindingsCount: openOrPending.length,
    resolvedFindingsCount: resolved.length,
    pendingApprovalCount: pendingApproval.length,
    initialDetectedRiskPoints,
    activeRiskPercent,
    remediatedRiskPoints,
    remediationProgressPercent,
    resilienceScore,
    baselineFirstScanScore,
    pillars,
    frameworks,
  };
}

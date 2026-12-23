import type {
  ChokePointRecommendation,
  ComplianceControlItem,
  DigitalTwinEdge,
  DigitalTwinNode,
  DigitalTwinResult,
  FindingItem,
  FirewallAnomaly,
  FirewallRuleItem,
  ResilienceMeasurement,
  TenantStateData,
} from "./types";

function isAnyToken(s: string): boolean {
  const v = s.trim().toLowerCase();
  return v === "any" || v === "all" || v === "0.0.0.0/0" || v === "*";
}

function isWanZone(z: string): boolean {
  const v = z.trim().toLowerCase();
  return v.includes("wan") || v.includes("untrust") || v.includes("internet") || v === "any";
}

/**
 * Deterministic 5-tuple Firewall Policy Anomaly & Shadowing Solver.
 * Detects ANY-ANY rules, WAN-to-LAN exposure, shadowed deny rules, missing UTM, and disabled logging.
 */
export function analyzeFirewallAnomalies(rules: FirewallRuleItem[]): FirewallAnomaly[] {
  const anomalies: FirewallAnomaly[] = [];
  const enabledRules = rules.filter((r) => r.enabled);

  for (let i = 0; i < enabledRules.length; i++) {
    const r = enabledRules[i];

    if (r.action === "ACCEPT") {
      const anyAny = isAnyToken(r.srcAddr) && isAnyToken(r.service);
      const wanToLan = isWanZone(r.srcZone) && !isWanZone(r.dstZone);

      if (anyAny) {
        anomalies.push({
          ruleId: r.id,
          ruleName: r.name,
          kind: "ANY_ANY",
          severity: "critical",
          detailAr: `القاعدة #${r.id} (${r.name}) تسمح بكل الخدمات (ANY/ALL) من نطاق مفتوح.`,
          detailEn: `Rule #${r.id} (${r.name}) permits ALL services from an unrestricted source.`,
        });
      } else if (wanToLan) {
        anomalies.push({
          ruleId: r.id,
          ruleName: r.name,
          kind: "WAN_TO_LAN_OPEN",
          severity: "critical",
          detailAr: `القاعدة #${r.id} (${r.name}) تكشف الشبكة الداخلية مباشرة للإنترنت (WAN → LAN).`,
          detailEn: `Rule #${r.id} (${r.name}) exposes internal LAN directly from WAN.`,
        });
      }

      if (!r.utmEnabled) {
        anomalies.push({
          ruleId: r.id,
          ruleName: r.name,
          kind: "NO_UTM",
          severity: "warning",
          detailAr: `القاعدة #${r.id} (${r.name}) تعمل بدون تفعيل فحص IPS/AV.`,
          detailEn: `Rule #${r.id} (${r.name}) operates without IPS/AV inspection.`,
        });
      }

      if (!r.loggingEnabled) {
        anomalies.push({
          ruleId: r.id,
          ruleName: r.name,
          kind: "NO_LOGGING",
          severity: "warning",
          detailAr: `القاعدة #${r.id} (${r.name}) لا تسجل الحركة (Logging Disabled) مما يضعف التحقيق الجنائي.`,
          detailEn: `Rule #${r.id} (${r.name}) has traffic logging disabled, breaking forensic visibility.`,
        });
      }
    }

    // Shadowing check: earlier broader ACCEPT rule shadows a later DENY rule on matching zones
    if (r.action === "DENY") {
      for (let j = 0; j < i; j++) {
        const earlier = enabledRules[j];
        if (earlier.action !== "ACCEPT") continue;
        const zoneCovers =
          (isAnyToken(earlier.srcZone) || earlier.srcZone.toLowerCase() === r.srcZone.toLowerCase()) &&
          (isAnyToken(earlier.dstZone) || earlier.dstZone.toLowerCase() === r.dstZone.toLowerCase());
        const addrCovers =
          (isAnyToken(earlier.srcAddr) || earlier.srcAddr === r.srcAddr) &&
          (isAnyToken(earlier.dstAddr) ||
            earlier.dstAddr === r.dstAddr ||
            (earlier.dstAddr.endsWith("/24") && r.dstAddr.startsWith(earlier.dstAddr.slice(0, 8))));
        const svcCovers =
          isAnyToken(earlier.service) ||
          earlier.service.toLowerCase().includes(r.service.toLowerCase());

        if (zoneCovers && addrCovers && svcCovers) {
          anomalies.push({
            ruleId: r.id,
            ruleName: r.name,
            kind: "SHADOWED",
            shadowedByRuleId: earlier.id,
            severity: "high",
            detailAr: `قاعدة المنع #${r.id} (${r.name}) محجوبة بالكامل (Shadowed) بواسطة القاعدة الأسبق #${earlier.id} (${earlier.name}) ولن تُنفَّذ أبداً!`,
            detailEn: `Deny rule #${r.id} (${r.name}) is completely shadowed by earlier rule #${earlier.id} (${earlier.name}) and will never fire.`,
          });
          break;
        }
      }
    }
  }

  return anomalies;
}

/**
 * Deterministic Resilience & FRA/CBE/CIS Compliance Scoring Engine.
 */
export function calculateResilienceMeasurement(tenant: TenantStateData): ResilienceMeasurement {
  const domainPenalty: Record<FindingItem["domain"], number> = {
    identity: 0,
    firewall: 0,
    network: 0,
    backup: 0,
    external: 0,
  };

  let totalWeight = 0;
  let openPenalty = 0;
  let openCount = 0;
  let criticalCount = 0;

  for (const f of tenant.findings) {
    totalWeight += f.weight;
    if (f.status === "open") {
      openCount++;
      openPenalty += f.weight;
      domainPenalty[f.domain] += f.weight * 2.2;
      if (f.severity === "critical") criticalCount++;
    }
  }

  const domainScore = (d: FindingItem["domain"]) =>
    Math.max(15, Math.min(100, Math.round(100 - domainPenalty[d])));

  const dIdentity = domainScore("identity");
  const dFirewall = domainScore("firewall");
  const dNetwork = domainScore("network");
  const dBackup = domainScore("backup");
  const dExternal = domainScore("external");

  // True multi-domain resilience score (healthy tenants with 1 minor finding score ~90%, heavily exposed tenants score ~40-50%)
  const overallScore =
    openCount === 0
      ? 100
      : Math.max(
          15,
          Math.min(
            99,
            Math.round(
              dIdentity * 0.25 +
                dFirewall * 0.25 +
                dBackup * 0.22 +
                dNetwork * 0.16 +
                dExternal * 0.12 -
                Math.min(12, criticalCount * 3)
            )
          )
        );

  const findOpen = (domain: FindingItem["domain"], codeHint?: string) =>
    tenant.findings.find(
      (f) => f.status === "open" && f.domain === domain && (!codeHint || f.actionCode === codeHint)
    );

  const controls: ComplianceControlItem[] = [
    {
      code: "FRA-IAM-04 / CBE-IAM-02",
      cisCode: "CIS-5.3",
      titleAr: "إغلاق حسابات الموظفين المغادرين وعزل الصلاحيات الظلية",
      titleEn: "Disable departed employee accounts & remove shadow admin paths",
      evidenceSource: "AD Mirror + Offboarding Engine",
      passed: !findOpen("identity"),
      linkedFindingId: findOpen("identity")?.id,
    },
    {
      code: "FRA-NET-02 / CBE-NET-01",
      cisCode: "CIS-4.4",
      titleAr: "إزالة قواعد الفايروول المفتوحة (Any-Any / WAN-to-LAN) وتفعيل UTM",
      titleEn: "Eliminate Any-Any / WAN-to-LAN firewall rules & enforce UTM",
      evidenceSource: "Multi-Vendor 5-Tuple Firewall Solver",
      passed: !findOpen("firewall"),
      linkedFindingId: findOpen("firewall")?.id,
    },
    {
      code: "FRA-BCP-01 / CBE-BCP-03",
      cisCode: "CIS-11.2",
      titleAr: "سلامة النسخ الاحتياطي اليومي وعزله عن الدومين وهجمات الفدية",
      titleEn: "Daily backup freshness, size-anomaly check & domain isolation",
      evidenceSource: "Backup Guardian (Veeam / WSB Telemetry)",
      passed: !findOpen("backup"),
      linkedFindingId: findOpen("backup")?.id,
    },
    {
      code: "FRA-NET-04 / CBE-NET-04",
      cisCode: "CIS-4.8",
      titleAr: "عزل الأجهزة الغريبة وإغلاق بروتوكولات LLMNR وSMBv1",
      titleEn: "Quarantine rogue network devices & disable LLMNR/SMBv1",
      evidenceSource: "Network Radar + GPO Canary RSOP",
      passed: !findOpen("network"),
      linkedFindingId: findOpen("network")?.id,
    },
    {
      code: "FRA-EXT-01 / CBE-MAIL-02",
      cisCode: "CIS-9.5",
      titleAr: "حماية النطاق الخارجي ومنع انتحال البريد (SPF / DKIM / DMARC Reject)",
      titleEn: "External attack surface hardening & DMARC reject enforcement",
      evidenceSource: "External Surface & DNS Auditor",
      passed: !findOpen("external"),
      linkedFindingId: findOpen("external")?.id,
    },
    {
      code: "FRA-AUD-01 / CBE-AUD-01",
      cisCode: "CIS-8.2",
      titleAr: "سجل مراجعة جنائي مشفر بـ SHA-256 وموافقات ثلاثية الأقفال",
      titleEn: "SHA-256 hash-chained immutable audit ledger & 3-lock approvals",
      evidenceSource: "Sanad Cryptographic Ledger",
      passed: true,
    },
  ];

  const passedControls = controls.filter((c) => c.passed).length;
  const fraReadinessPercent = Math.round((passedControls / controls.length) * 100);
  const cisReadinessPercent = Math.min(100, Math.round(fraReadinessPercent * 0.94 + overallScore * 0.06));

  return {
    overallScore,
    fraReadinessPercent,
    cisReadinessPercent,
    openCount,
    criticalCount,
    domains: {
      identity: dIdentity,
      firewall: dFirewall,
      network: dNetwork,
      backup: dBackup,
      external: dExternal,
    },
    controls,
  };
}

function createSeededRandom(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(1664525, state) + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

function runMonteCarloReachability(
  entryIds: string[],
  edges: DigitalTwinEdge[],
  targetId: string,
  trials = 1200
): number {
  const rng = createSeededRandom(20261222);
  const activeEdges = edges.filter((e) => e.active && e.probability > 0);
  let reached = 0;

  for (let t = 0; t < trials; t++) {
    const visited = new Set<string>(entryIds);
    const queue = [...entryIds];
    let hit = false;

    while (queue.length > 0) {
      const current = queue.shift()!;
      if (current === targetId) {
        hit = true;
        break;
      }
      for (const e of activeEdges) {
        if (e.from === current && !visited.has(e.to)) {
          if (rng() <= e.probability) {
            visited.add(e.to);
            queue.push(e.to);
          }
        }
      }
    }
    if (hit) reached++;
  }

  return Math.round((reached / trials) * 100);
}

function buildGraphForTenant(tenant: TenantStateData, appliedFixes: Set<string>) {
  const isOpen = (fixId: string) =>
    !appliedFixes.has(fixId) &&
    tenant.findings.some((f) => f.fixId === fixId && f.status === "open");

  const fwOpen = isOpen("FIX-FW-RULE");
  const rogueOpen = isOpen("FIX-NET-ROGUE");
  const staleOpen = isOpen("FIX-AD-STALE");
  const shadowOpen = isOpen("FIX-AD-SHADOW");
  const gpoOpen = isOpen("FIX-GPO-SMB");
  const bkpOpen = isOpen("FIX-BKP-ISO");
  const extOpen = isOpen("FIX-EXT-DMARC");

  const nodes: DigitalTwinNode[] = [
    { id: "EXT", labelAr: "الإنترنت / تصيّد", labelEn: "Internet / Phish", layer: "entry", compromisedRisk: extOpen || fwOpen ? 82 : 20, x: 85, y: 78 },
    { id: "ROGUE", labelAr: "جهاز غريب (LAN)", labelEn: "Rogue LAN Box", layer: "entry", compromisedRisk: rogueOpen ? 88 : 10, x: 85, y: 242 },
    { id: "FW", labelAr: "الفايروول", labelEn: "Perimeter FW", layer: "network", compromisedRisk: fwOpen ? 79 : 14, x: 310, y: 78 },
    { id: "LAN", labelAr: "شبكة الموظفين", labelEn: "Corp LAN / SMB", layer: "network", compromisedRisk: rogueOpen || gpoOpen ? 76 : 18, x: 310, y: 242 },
    { id: "STALE", labelAr: "حساب خامل", labelEn: "Stale Account", layer: "identity", compromisedRisk: staleOpen ? 74 : 8, x: 540, y: 78 },
    { id: "SHADOW", labelAr: "صلاحية ظلية AD", labelEn: "Shadow Admin ACL", layer: "identity", compromisedRisk: shadowOpen ? 86 : 10, x: 540, y: 242 },
    { id: "DC", labelAr: "Domain Controller", labelEn: "Domain Controller", layer: "crown", compromisedRisk: shadowOpen ? 84 : 16, x: 765, y: 78 },
    { id: "BACKUP", labelAr: "خزنة الباك أب", labelEn: "Backup Vault", layer: "crown", compromisedRisk: bkpOpen ? 81 : 12, x: 765, y: 242 },
  ];

  const edges: DigitalTwinEdge[] = [
    {
      id: "e1",
      from: "EXT",
      to: "FW",
      technique: "T1190",
      labelAr: "استغلال قاعدة WAN المفتوحة",
      labelEn: "Exploit open WAN rule",
      probability: fwOpen ? 0.78 : 0.08,
      mitigatedByFixId: "FIX-FW-RULE",
      active: fwOpen,
    },
    {
      id: "e2",
      from: "EXT",
      to: "STALE",
      technique: "T1566",
      labelAr: "تصيد / انتحال بريد بلا DMARC",
      labelEn: "Phishing / Spoofing (No DMARC)",
      probability: extOpen && staleOpen ? 0.62 : 0.09,
      mitigatedByFixId: "FIX-EXT-DMARC",
      active: extOpen && staleOpen,
    },
    {
      id: "e3",
      from: "FW",
      to: "STALE",
      technique: "T1078",
      labelAr: "دخول عبر حساب موظف مغادر",
      labelEn: "Valid stale employee creds",
      probability: staleOpen ? 0.72 : 0.06,
      mitigatedByFixId: "FIX-AD-STALE",
      active: staleOpen,
    },
    {
      id: "e4",
      from: "ROGUE",
      to: "LAN",
      technique: "T1557.001",
      labelAr: "تسميم LLMNR والتقاط NTLM",
      labelEn: "LLMNR Poisoning & NTLM Capture",
      probability: rogueOpen ? 0.84 : 0.05,
      mitigatedByFixId: "FIX-NET-ROGUE",
      active: rogueOpen,
    },
    {
      id: "e5",
      from: "LAN",
      to: "SHADOW",
      technique: "T1021.002",
      labelAr: "حركة جانبية عبر SMBv1 / GPO ضعيف",
      labelEn: "Lateral movement via SMBv1 / Weak GPO",
      probability: gpoOpen ? 0.76 : 0.14,
      mitigatedByFixId: "FIX-GPO-SMB",
      active: gpoOpen,
    },
    {
      id: "e6",
      from: "STALE",
      to: "SHADOW",
      technique: "T1069",
      labelAr: "تصعيد عبر مجموعات AD",
      labelEn: "AD group privilege escalation",
      probability: shadowOpen ? 0.68 : 0.08,
      mitigatedByFixId: "FIX-AD-SHADOW",
      active: shadowOpen,
    },
    {
      id: "e7",
      from: "SHADOW",
      to: "DC",
      technique: "T1484",
      labelAr: "استغلال GenericWrite للسيطرة على الدومين",
      labelEn: "GenericWrite escalation to Domain Controller",
      probability: shadowOpen ? 0.88 : 0.07,
      mitigatedByFixId: "FIX-AD-SHADOW",
      active: shadowOpen,
    },
    {
      id: "e8",
      from: "DC",
      to: "BACKUP",
      technique: "T1490",
      labelAr: "تشفير Veeam المرتبط بالدومين",
      labelEn: "Encrypt domain-joined Backup Host",
      probability: bkpOpen ? 0.86 : 0.06,
      mitigatedByFixId: "FIX-BKP-ISO",
      active: bkpOpen,
    },
    {
      id: "e9",
      from: "SHADOW",
      to: "BACKUP",
      technique: "T1486",
      labelAr: "وصول Backup-Admins مباشرة للباك أب",
      labelEn: "Direct Backup-Admins ransomware wipe",
      probability: bkpOpen && shadowOpen ? 0.74 : 0.05,
      mitigatedByFixId: "FIX-BKP-ISO",
      active: bkpOpen && shadowOpen,
    },
  ];

  return { nodes, edges };
}

/**
 * Cyber Digital Twin Simulator with Monte-Carlo Reachability & Counterfactual Minimum-Cut Choke Points.
 */
export function runDigitalTwinSimulation(
  tenant: TenantStateData,
  simulatedAppliedFixIds: string[] = []
): DigitalTwinResult {
  const applied = new Set(simulatedAppliedFixIds);
  const { nodes, edges } = buildGraphForTenant(tenant, applied);

  const domainTakeoverProb = runMonteCarloReachability(["EXT", "ROGUE"], edges, "DC");
  const ransomwareLossProb = runMonteCarloReachability(["EXT", "ROGUE"], edges, "BACKUP");

  // Compute counterfactual choke points for every currently open finding not yet simulated
  const openFindings = tenant.findings.filter((f) => f.status === "open" && !applied.has(f.fixId));
  const baselineMax = Math.max(domainTakeoverProb, ransomwareLossProb);

  const chokePoints: ChokePointRecommendation[] = openFindings
    .map((f) => {
      const nextSet = new Set(applied);
      nextSet.add(f.fixId);
      const { edges: simEdges } = buildGraphForTenant(tenant, nextSet);
      const simDc = runMonteCarloReachability(["EXT", "ROGUE"], simEdges, "DC", 800);
      const simBkp = runMonteCarloReachability(["EXT", "ROGUE"], simEdges, "BACKUP", 800);
      const afterMax = Math.max(simDc, simBkp);
      const drop = Math.max(2, baselineMax - afterMax);
      const riskTier: ChokePointRecommendation["riskTier"] =
        f.severity === "critical" ? "High" : f.severity === "high" ? "Medium" : "Low";
      return {
        fixId: f.fixId,
        findingId: f.id,
        titleAr: f.titleAr,
        titleEn: f.titleEn,
        actionCode: f.actionCode,
        riskDropPercent: drop,
        riskTier,
      };
    })
    .sort((a, b) => b.riskDropPercent - a.riskDropPercent);

  const criticalPathNodeIds =
    ransomwareLossProb >= 35
      ? ["ROGUE", "LAN", "SHADOW", "DC", "BACKUP"]
      : domainTakeoverProb >= 25
        ? ["EXT", "FW", "STALE", "SHADOW", "DC"]
        : [];

  const fastestCompromiseMinutes =
    baselineMax >= 70 ? 18 : baselineMax >= 45 ? 42 : baselineMax >= 25 ? 110 : 480;

  return {
    domainTakeoverProb,
    ransomwareLossProb,
    fastestCompromiseMinutes,
    nodes,
    edges,
    criticalPathNodeIds,
    chokePoints,
  };
}

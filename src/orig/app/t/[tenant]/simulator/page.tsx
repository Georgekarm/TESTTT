
import React, { useEffect, useMemo, useState } from "react";
import { useParams, useRouter } from "next/navigation";
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  ChevronDown,
  Database,
  Fingerprint,
  Flame,
  Globe,
  Laptop,
  Lock,
  MailWarning,
  RotateCcw,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  WifiOff,
  Zap,
} from "lucide-react";
import {
  DigitalTwinSnapshot,
  runLocalDigitalTwinSimulation,
  ThreatScenarioKind,
  ZeroDaySpec,
} from "@orig/lib/digital-twin-engine";
import { useSanad } from "@orig/lib/sanad-store";
import { getAuthToken } from "../../../../../lib/api";

const SCENARIOS: {
  id: ThreatScenarioKind;
  title: string;
  desc: string;
  Icon: React.ComponentType<{ className?: string }>;
}[] = [
  {
    id: "ExternalRansomwareCampaign",
    title: "هجوم فدية من الإنترنت",
    desc: "هاكر خارجي يحاول دخول الشبكة وتشفير الملفات والباك أب",
    Icon: Globe,
  },
  {
    id: "ZeroDayCveInjection",
    title: "ثغرة جديدة فجأة (Zero-Day)",
    desc: "اختبر ظهور ثغرة خطيرة النهارده قبل نزول تحديث لها",
    Icon: Zap,
  },
  {
    id: "PhishedFinanceWorkstation",
    title: "موظف فتح إيميل مزيف",
    desc: "فيروس بدأ من جهاز موظف في الحسابات وبيحاول ينتشر",
    Icon: MailWarning,
  },
  {
    id: "RogueLanDeviceDrop",
    title: "جهاز غريب اتوصل في الشركة",
    desc: "شخص وصّل لابتوب غير مصرح في سويتش الشبكة الداخلية",
    Icon: WifiOff,
  },
];

export default function ThreatSimulationStudioPage() {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const router = useRouter();

  const { backendLiveStatus, createRemediationApproval } = useSanad();

  const [scenario, setScenario] = useState<ThreatScenarioKind>(
    "ExternalRansomwareCampaign"
  );
  const [appliedFixes, setAppliedFixes] = useState<string[]>([]);
  const [backendSynced, setBackendSynced] = useState(false);
  const [showAdvancedSolvers, setShowAdvancedSolvers] = useState(false);

  const [zeroDay, setZeroDay] = useState<ZeroDaySpec>({
    cveId: "CVE-2026-49102",
    targetLayer: "Firewall",
    epssProbability: 0.94,
    cvssBaseScore: 9.8,
    descriptionAr: "ثغرة جديدة مكتشفة في بوابة VPN / الفايروول قبل نزول التحديث الرسمي.",
  });

  const localTwin = useMemo(
    () =>
      runLocalDigitalTwinSimulation(
        scenario,
        appliedFixes,
        scenario === "ZeroDayCveInjection" ? zeroDay : undefined,
        true
      ),
    [scenario, appliedFixes, zeroDay]
  );

  const [twin, setTwin] = useState<DigitalTwinSnapshot>(localTwin);

  useEffect(() => {
    setTwin(localTwin);
  }, [localTwin]);

  // Live .NET 10 Digital Twin API Sync when Sanad.Api is running
  useEffect(() => {
    if (!backendLiveStatus.connected) {
      setBackendSynced(false);
      return;
    }

    let cancelled = false;
    const scenarioEnumNum: Record<ThreatScenarioKind, number> = {
      ExternalRansomwareCampaign: 1,
      ZeroDayCveInjection: 2,
      PhishedFinanceWorkstation: 3,
      RogueLanDeviceDrop: 4,
    };

    const token = getAuthToken();
    fetch("/api/backend/api/v1/digital-twin/simulate", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({
        simulationRequest: {
          scenario: scenarioEnumNum[scenario],
          simulatedAppliedFixIds: appliedFixes,
          injectedZeroDay: scenario === "ZeroDayCveInjection" ? zeroDay : null,
        },
      }),
    })
      .then(async (res) => {
        if (!res.ok) return;
        const data = await res.json();
        if (!cancelled && data?.simulation) {
          setBackendSynced(true);
          setTwin((prev) => ({
            ...prev,
            domainTakeoverPct:
              data.simulation.domainTakeoverProbabilityPercent ?? prev.domainTakeoverPct,
            ransomwareLossPct:
              data.simulation.ransomwareTotalLossProbabilityPercent ?? prev.ransomwareLossPct,
            fastestTtcMinutes:
              data.simulation.fastestTimeToCompromiseMinutes ?? prev.fastestTtcMinutes,
            engineSource: "dotnet-live",
          }));
        }
      })
      .catch(() => {
        if (!cancelled) setBackendSynced(false);
      });

    return () => {
      cancelled = true;
    };
  }, [backendLiveStatus.connected, scenario, appliedFixes, zeroDay]);

  const toggleFix = (fixId: string) => {
    setAppliedFixes((prev) =>
      prev.includes(fixId) ? prev.filter((x) => x !== fixId) : [...prev, fixId]
    );
  };

  // Build crystal-clear 4-step visual story based on active scenario
  const visualKillChainSteps = useMemo(() => {
    if (scenario === "PhishedFinanceWorkstation") {
      return [
        {
          id: "step1",
          icon: Laptop,
          actor: "١. بداية الاختراق",
          title: "موظف فتح ملف مرفق مزيف",
          detail: "تم تشغيل كود خبيث على جهاز قسم الحسابات (WS-FIN-01).",
          minutes: "0 د",
          fixId: "FIX-SMB-SIGNING",
          fixButton: "أقفل مشاركة الملفات المفتوحة",
          alwaysOpen: false,
        },
        {
          id: "step2",
          icon: Server,
          actor: "٢. الانتشار للملفات",
          title: "تشفير مجلد العقود والحسابات",
          detail: "مجلد Contracts مفتوح بصلاحية Everyone بدون توقيع SMB.",
          minutes: "9 د",
          fixId: "FIX-SMB-SIGNING",
          fixButton: "فعّل حماية SMB",
          alwaysOpen: false,
        },
        {
          id: "step3",
          icon: ShieldAlert,
          actor: "٣. السيطرة على الدومين",
          title: "تصعيد الصلاحية للـ Domain Controller",
          detail: "المهاجم استغل صلاحية خفية (Shadow Admin) في فريق الدعم.",
          minutes: "18 د",
          fixId: "FIX-AD-SHADOW-ADMIN",
          fixButton: "اسحب الصلاحية الخفية",
          alwaysOpen: false,
        },
        {
          id: "step4",
          icon: Database,
          actor: "٤. تدمير الباك أب",
          title: "مسح النسخ الاحتياطية للشركة",
          detail: "سيرفر الباك أب منضم لنفس الدومين فالمهاجم مسحه بسهولة.",
          minutes: "24 د",
          fixId: "FIX-BACKUP-ISOLATION",
          fixButton: "اعزل سيرفر الباك أب",
          alwaysOpen: false,
        },
      ];
    }

    if (scenario === "RogueLanDeviceDrop") {
      return [
        {
          id: "step1",
          icon: WifiOff,
          actor: "١. دخول فيزيائي",
          title: "توصيل جهاز غريب على السويتش",
          detail: "جهاز غير معروف اتوصل على منفذ Gi0/14 داخل المكتب.",
          minutes: "0 د",
          fixId: "FIX-ROGUE-LLMNR",
          fixButton: "اعزل الجهاز الغريب",
          alwaysOpen: false,
        },
        {
          id: "step2",
          icon: Zap,
          actor: "٢. سرقة كلمات السر",
          title: "التقاط بيانات الدخول عبر LLMNR",
          detail: "بروتوكول LLMNR لسه مفتوح فالجهاز الغريب التقط هاشات كلمات المرور.",
          minutes: "14 د",
          fixId: "FIX-ROGUE-LLMNR",
          fixButton: "عطّل LLMNR فوراً",
          alwaysOpen: false,
        },
        {
          id: "step3",
          icon: ShieldAlert,
          actor: "٣. السيطرة على الدومين",
          title: "الدخول على السيرفر الرئيسي",
          detail: "استغل حساب دعم فني له مسار خفي لصلاحية Admin.",
          minutes: "21 د",
          fixId: "FIX-AD-SHADOW-ADMIN",
          fixButton: "اقفل مسار Shadow Admin",
          alwaysOpen: false,
        },
        {
          id: "step4",
          icon: Database,
          actor: "٤. تشفير الباك أب",
          title: "تدمير النسخ الاحتياطية",
          detail: "الوصول لخزنة النسخ الاحتياطي وتشفيرها بالكامل.",
          minutes: "27 د",
          fixId: "FIX-BACKUP-ISOLATION",
          fixButton: "اعزل سيرفر الباك أب",
          alwaysOpen: false,
        },
      ];
    }

    return [
      {
        id: "step1",
        icon: Flame,
        actor: "١. اختراق الباب الخارجي",
        title:
          scenario === "ZeroDayCveInjection"
            ? `استغلال الثغرة الجديدة (${zeroDay.cveId})`
            : "الدخول من بورت مفتوح على الفايروول",
        detail:
          scenario === "ZeroDayCveInjection"
            ? "ثغرة حرجة على جدار الحماية تفتح الطريق مباشرة للداخل."
            : "قاعدة Any-Any وبورت RDP 3389 مفتوحين للإنترنت بدون حماية.",
        minutes: "8 د",
        fixId: "FIX-FW-PERIMETER",
        fixButton: "أغلق البورت وقاعدة Any-Any",
        alwaysOpen: false,
      },
      {
        id: "step2",
        icon: Server,
        actor: "٢. الدخول لسيرفر الحسابات",
        title: "عبور مباشر لسيرفر التطبيقات و ERP",
        detail: "المهاجم وصل لسيرفر ERP الداخلي وحساب موظف سابق مفتوح بالـ VPN.",
        minutes: "20 د",
        fixId: "FIX-AD-STALE-USER",
        fixButton: "اعزل حساب الموظف السابق",
        alwaysOpen: false,
      },
      {
        id: "step3",
        icon: ShieldAlert,
        actor: "٣. السيطرة الكاملة على الدومين",
        title: "الاستيلاء على خادم Active Directory",
        detail: "تصعيد الصلاحيات عبر مسار خفي (Shadow Admin) داخل مجموعات الدعم.",
        minutes: "27 د",
        fixId: "FIX-AD-SHADOW-ADMIN",
        fixButton: "اقفل الصلاحية الخفية",
        alwaysOpen: false,
      },
      {
        id: "step4",
        icon: Database,
        actor: "٤. الكارثة النهائية",
        title: "تشفير الملفات ومسح النسخ الاحتياطية",
        detail: "لأن سيرفر الباك أب منضم للدومين ومتوقف من 5 أيام — لا يمكن الاسترجاع!",
        minutes: "33 د",
        fixId: "FIX-BACKUP-ISOLATION",
        fixButton: "اعزل الباك أب وأمّنه",
        alwaysOpen: false,
      },
    ];
  }, [scenario, zeroDay.cveId]);

  const peakRiskPct = Math.max(twin.domainTakeoverPct, twin.ransomwareLossPct);
  const isSafe = peakRiskPct <= 10;

  return (
    <div className="space-y-6">
      {/* Crystal-Clear Plain Arabic Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-2 text-xs font-bold text-[var(--lapis-600)]">
            <Sparkles className="w-4 h-4" />
            <span>
              اختبار الهجوم التخيّلي{" "}
              {backendSynced ? "• متصل حيّاً بمحرك .NET 10" : "• محاكاة فورية على بيانات شبكتك"}
            </span>
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1">
            لو هاكر هاجم شركتك النهارده… هيوصل لبياناتك إزاي؟
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-0.5">
            اختار نوع الهجوم، شوف خطوات المهاجم خطوة بخطوة، وجرّب تقفل أي باب عشان تشوف الخطر بينزل لـ 0% قدام عينك.
          </p>
        </div>

        {appliedFixes.length > 0 && (
          <button
            type="button"
            onClick={() => setAppliedFixes([])}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:border-[var(--lapis-600)] text-xs font-bold cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>إعادة الاختبار للوضع الأصلي</span>
          </button>
        )}
      </div>

      {/* Step 1: Pick a Plain-Language Attack Scenario */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
        {SCENARIOS.map((sc) => {
          const Icon = sc.Icon;
          const active = scenario === sc.id;
          return (
            <button
              key={sc.id}
              type="button"
              onClick={() => {
                setScenario(sc.id);
                setAppliedFixes([]);
              }}
              className={`p-4 rounded-2xl border text-start transition cursor-pointer space-y-2 ${
                active
                  ? "bg-[var(--lapis-600)] border-[var(--lapis-600)] text-white shadow-md"
                  : "bg-[var(--bg-surface)] border-[var(--border-subtle)] hover:border-[var(--lapis-500)]"
              }`}
            >
              <div
                className={`w-9 h-9 rounded-xl flex items-center justify-center ${
                  active
                    ? "bg-white/15 text-white"
                    : "bg-[var(--lapis-50)] text-[var(--lapis-600)]"
                }`}
              >
                <Icon className="w-4 h-4" />
              </div>
              <div className="font-bold text-sm">{sc.title}</div>
              <p
                className={`text-xs leading-relaxed ${
                  active ? "text-white/80" : "text-[var(--text-secondary)]"
                }`}
              >
                {sc.desc}
              </p>
            </button>
          );
        })}
      </div>

      {/* Simple Zero-Day Slider only when Zero-Day scenario is selected */}
      {scenario === "ZeroDayCveInjection" && (
        <div className="sanad-card p-4 flex flex-wrap items-center justify-between gap-4 bg-[var(--lapis-50)]/50">
          <div className="text-xs font-bold">
            ثغرة الاختبار:{" "}
            <span className="font-mono-tech text-[var(--lapis-600)]">{zeroDay.cveId}</span>
            {" • "}احتمالية الاستغلال:{" "}
            <span className="text-[var(--critical)]">
              {Math.round(zeroDay.epssProbability * 100)}%
            </span>
          </div>
          <input
            type="range"
            min={0.3}
            max={0.99}
            step={0.01}
            value={zeroDay.epssProbability}
            onChange={(e) =>
              setZeroDay((z) => ({ ...z, epssProbability: Number(e.target.value) }))
            }
            className="w-60 accent-[var(--lapis-600)] cursor-pointer"
          />
        </div>
      )}

      {/* Step 2: Big Clear Result Verdict Banner */}
      <div
        className={`rounded-2xl p-6 border transition-all duration-300 flex flex-col md:flex-row md:items-center justify-between gap-6 ${
          isSafe
            ? "bg-[var(--secure-bg)] border-[var(--secure)]/40"
            : "bg-[#10173B] text-white border-[#2A3A87]"
        }`}
      >
        <div className="flex items-center gap-4">
          <div
            className={`w-16 h-16 rounded-2xl flex items-center justify-center shrink-0 ${
              isSafe ? "bg-[var(--secure)] text-white" : "bg-[#C81E4A] text-white"
            }`}
          >
            {isSafe ? (
              <ShieldCheck className="w-8 h-8" />
            ) : (
              <ShieldAlert className="w-8 h-8" />
            )}
          </div>
          <div>
            <div
              className={`text-xs font-bold ${
                isSafe ? "text-[var(--secure)]" : "text-[#FFB494]"
              }`}
            >
              {isSafe ? "نتيجة الاختبار: الهجوم فشل تماماً ✓" : "نتيجة الاختبار: المهاجم يقدر يوصل لبياناتك!"}
            </div>
            <h2 className="font-display text-xl sm:text-2xl font-bold mt-0.5">
              {isSafe
                ? "تم قطع مسار الهجوم بالكامل — شبكتك والباك أب في أمان."
                : `احتمالية نجاح الهجوم ${peakRiskPct}% — يقدر يسيطر على الشبكة في ${twin.fastestTtcMinutes} دقيقة.`}
            </h2>
          </div>
        </div>

        <div className="flex items-center gap-4 shrink-0">
          <div className="text-center px-4 py-2 rounded-xl bg-black/10">
            <div className="font-display text-3xl font-bold tabular-nums">
              {peakRiskPct}%
            </div>
            <div className="text-[11px] opacity-80">خطر الاختراق</div>
          </div>

          {!isSafe && (
            <button
              type="button"
              onClick={() =>
                setAppliedFixes([
                  "FIX-FW-PERIMETER",
                  "FIX-AD-STALE-USER",
                  "FIX-AD-SHADOW-ADMIN",
                  "FIX-BACKUP-ISOLATION",
                  "FIX-ROGUE-LLMNR",
                  "FIX-SMB-SIGNING",
                ])
              }
              className="px-4 py-3 rounded-xl bg-[#E86F3A] hover:bg-[#D75F2A] text-white text-xs font-bold shadow-md cursor-pointer transition"
            >
              جرّب قفل كل الثغرات الآن ←
            </button>
          )}
        </div>
      </div>

      {/* Step 3: Crystal-Clear Visual 4-Step Attack Chain (Click ANY Step to Block It!) */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="font-bold text-base">
            مسار المهاجم خطوة بخطوة (اضغط على أي خطوة عشان تقفلها وتشوف النتيجة فوراً)
          </h3>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          {visualKillChainSteps.map((step, idx) => {
            const Icon = step.icon;
            const isBlocked = appliedFixes.includes(step.fixId);
            const earlierBlocked = visualKillChainSteps
              .slice(0, idx)
              .some((s) => appliedFixes.includes(s.fixId));

            return (
              <div
                key={step.id}
                className={`sanad-card p-5 flex flex-col justify-between gap-4 relative transition-all duration-300 ${
                  isBlocked
                    ? "border-2 border-[var(--secure)] bg-[var(--secure-bg)]/45"
                    : earlierBlocked
                    ? "opacity-60 border-dashed"
                    : "border-t-4 border-t-[var(--critical)]"
                }`}
              >
                <div className="space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`text-[11px] font-bold px-2.5 py-0.5 rounded-full ${
                        isBlocked
                          ? "bg-[var(--secure)] text-white"
                          : earlierBlocked
                          ? "bg-[var(--bg-subtle)] text-[var(--text-muted)]"
                          : "bg-[var(--critical-bg)] text-[var(--critical)]"
                      }`}
                    >
                      {isBlocked
                        ? "تم صدّه هنا ✓"
                        : earlierBlocked
                        ? "محمي (اتوقف قبله)"
                        : step.actor}
                    </span>
                    <span className="text-[11px] font-mono-tech text-[var(--text-muted)]">
                      {step.minutes}
                    </span>
                  </div>

                  <div className="flex items-center gap-2.5">
                    <div
                      className={`w-10 h-10 rounded-xl flex items-center justify-center shrink-0 ${
                        isBlocked
                          ? "bg-[var(--secure)] text-white"
                          : "bg-[var(--bg-subtle)] text-[var(--text-primary)]"
                      }`}
                    >
                      {isBlocked ? (
                        <Lock className="w-5 h-5" />
                      ) : (
                        <Icon className="w-5 h-5" />
                      )}
                    </div>
                    <h4 className="font-bold text-sm leading-snug">{step.title}</h4>
                  </div>

                  <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
                    {step.detail}
                  </p>
                </div>

                <button
                  type="button"
                  onClick={() => toggleFix(step.fixId)}
                  className={`w-full py-2.5 rounded-xl text-xs font-bold transition cursor-pointer flex items-center justify-center gap-1.5 ${
                    isBlocked
                      ? "bg-[var(--bg-surface)] border border-[var(--secure)] text-[var(--secure)]"
                      : "bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white"
                  }`}
                >
                  {isBlocked ? (
                    <>
                      <CheckCircle2 className="w-4 h-4" />
                      <span>مغلق في المحاكاة (اضغط للإلغاء)</span>
                    </>
                  ) : (
                    <span>{step.fixButton}</span>
                  )}
                </button>
              </div>
            );
          })}
        </div>
      </div>

      {/* Step 4: Clean Executive Action Bar -> Send Fixes to Passkey Approval */}
      <div className="sanad-card p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4 bg-[var(--lapis-50)]/55 border-[var(--lapis-500)]/30">
        <div className="space-y-1">
          <div className="font-bold text-base flex items-center gap-2">
            <Fingerprint className="w-5 h-5 text-[var(--lapis-600)]" />
            <span>عاجبك نتيجة الحماية؟ حوّلها لقرار فعلي ببصمتك</span>
          </div>
          <p className="text-xs text-[var(--text-secondary)]">
            سَنَد هيجهّزلك أوامر الإصلاح الآمنة في غرفة الموافقات — مفيش أي حاجة هتتنفذ على شبكتك إلا بعد ما توافق ببصمة جهازك.
          </p>
        </div>

        <button
          type="button"
          onClick={() => {
            createRemediationApproval("FND-03");
            createRemediationApproval("FND-01");
            router.push(`/t/${tenantSlug}/approvals`);
          }}
          className="inline-flex items-center justify-center gap-2 px-5 py-3 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs sm:text-sm font-bold shadow-sm shrink-0 cursor-pointer transition"
        >
          <span>أرسل خطة الحماية لغرفة الموافقات</span>
          <ArrowLeft className="w-4 h-4" />
        </button>
      </div>

      {/* Optional Collapsible Deep Technical Checks (Hidden by default so page stays ultra-clean!) */}
      <div className="sanad-card overflow-hidden">
        <button
          type="button"
          onClick={() => setShowAdvancedSolvers((v) => !v)}
          className="w-full px-5 py-4 flex items-center justify-between text-xs font-bold text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
        >
          <span className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-[var(--lapis-600)]" />
            <span>
              تفاصيل الفحص العميق للمهندسين (تعارضات الفايروول و الـ GPO المكتشفة تلقائياً)
            </span>
          </span>
          <ChevronDown
            className={`w-4 h-4 transition-transform ${showAdvancedSolvers ? "rotate-180" : ""}`}
          />
        </button>

        {showAdvancedSolvers && (
          <div className="px-5 pb-5 pt-2 border-t border-[var(--border-subtle)] grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="p-4 rounded-xl bg-[var(--critical-bg)]/45 border border-[var(--critical)]/25 space-y-2">
              <div className="font-bold text-[var(--critical)] flex items-center gap-1.5">
                <AlertTriangle className="w-4 h-4" />
                <span>تعارض في قواعد الفايروول (قاعدة بتلغي قاعدة!)</span>
              </div>
              <p className="text-[var(--text-secondary)] leading-relaxed">
                القاعدة #14 (`Temp-Vendor-Access`) مفتوحة للكل، فبتلغي تماماً مفعول قاعدة منع الـ RDP #19 اللي تحتها — يعني قاعدة المنع شغالة شكلاً بس!
              </p>
            </div>

            <div className="p-4 rounded-xl bg-[var(--warning-bg)]/60 border border-[var(--warning)]/30 space-y-2">
              <div className="font-bold text-[var(--copper-600)] flex items-center gap-1.5">
                <AlertTriangle className="w-4 h-4" />
                <span>تعارض في سياسات الـ GPO على قسم الحسابات</span>
              </div>
              <p className="text-[var(--text-secondary)] leading-relaxed">
                في تعديل يدوي مفروض (`Enforced`) على الدومين نزل الحد الأدنى للباسورد إلى 6 حروف ولغى سياسة سَنَد (12 حرف).
              </p>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}


import React, { useState } from "react";
import Link from "next/link";
import {
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Compass,
  FileCheck2,
  Fingerprint,
  Layers,
  Radar,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { Lang } from "@/lib/sanad-store";

interface JourneyStage {
  num: string;
  key: string;
  tabAr: string;
  tabEn: string;
  durationAr: string;
  durationEn: string;
  roleAr: string;
  roleEn: string;
  headlineAr: string;
  headlineEn: string;
  descAr: string;
  descEn: string;
  highlightsAr: { title: string; detail: string }[];
  highlightsEn: { title: string; detail: string }[];
  ctaLabelAr: string;
  ctaLabelEn: string;
  ctaHref: string;
  previewMetrics: { labelAr: string; labelEn: string; val: string; badgeAr: string; badgeEn: string }[];
}

const STAGES: JourneyStage[] = [
  {
    num: "01",
    key: "discover",
    tabAr: "الاكتشاف والبداية",
    tabEn: "Discovery & Setup",
    durationAr: "١٥ دقيقة فقط",
    durationEn: "15 minutes flat",
    roleAr: "مدير تقنية المعلومات",
    roleEn: "IT Administrator",
    headlineAr: "ربط آمن للقراءة فقط… وأول صورة حقيقية لشبكتك في ربع ساعة.",
    headlineEn: "Read-only gMSA pairing and a complete baseline in 15 minutes.",
    descAr:
      "بدون فتح أي بورت في الفايروول وبدون مشاركة كلمات السر الرئيسية. تثبّت SiteSensor على سيرفر جانبي بكود ربط مؤقت (15 دقيقة)، فيقرأ حالة الدومين والسيرفرات والشبكة فوراً.",
    descEn:
      "No inbound firewall rules and no master passwords shared. Pair SiteSensor via a 15-minute one-time code to map AD, GPOs, File Shares, Firewalls, and LAN assets.",
    highlightsAr: [
      {
        title: "حساب خدمة مقيد gMSA",
        detail: "سكربت تفويض شفاف ومفتوح للمراجعة قبل التشغيل على OU محددة فقط.",
      },
      {
        title: "تأمين الحساب ببصمتين (Passkey + TOTP)",
        detail: "بصمة الجهاز الأساسية + تطبيق مصادقة + 10 أكواد استرجاع للطوارئ.",
      },
      {
        title: "فحص 8 طبقات في نفس اللحظة",
        detail: "AD + GPO + مشاركات SMB + DNS/DHCP + الفايروول + رادار الشبكة + Veeam + CVEs.",
      },
    ],
    highlightsEn: [
      {
        title: "Scoped gMSA Service Account",
        detail: "Auditable delegation script restricted strictly to your chosen OU.",
      },
      {
        title: "Two-Step Account Hardening",
        detail: "Hardware Passkey + RFC 6238 TOTP + 10 single-use recovery codes.",
      },
      {
        title: "8-Layer Deterministic Scan",
        detail: "AD, GPO, SMB Shares, Server Health, Multi-Vendor Firewall, Radar, Backup & KEV CVEs.",
      },
    ],
    ctaLabelAr: "جرّب معالج البداية وربط السينسور",
    ctaLabelEn: "Try the 5-Step Onboarding Wizard",
    ctaHref: "/onboarding",
    previewMetrics: [
      { labelAr: "صلاحية السينسور عند الفحص", labelEn: "Initial Sensor Mode", val: "Read-Only gMSA", badgeAr: "آمن 100%", badgeEn: "100% Safe" },
      { labelAr: "اتصال الشبكة", labelEn: "Transport", val: "Outbound mTLS 1.3", badgeAr: "بدون فتح بورتات", badgeEn: "No Open Ports" },
      { labelAr: "متوسط زمن أول فحص", labelEn: "First Scan Time", val: "14m 20s", badgeAr: "1,240 كائن", badgeEn: "1,240 Objects" },
    ],
  },
  {
    num: "02",
    key: "daily",
    tabAr: "الشغل اليومي",
    tabEn: "Daily Operations",
    durationAr: "٥ دقائق كل صباح",
    durationEn: "5 minutes every morning",
    roleAr: "مهندس الشبكات والدعم",
    roleEn: "Network & Systems Admin",
    headlineAr: "إدارة كاملة للدليل، الـ GPO، ضم الأجهزة الجماعي، والفايروول من شاشة هادية.",
    headlineEn: "Manage AD users, targeted GPO search, bulk domain join & firewalls calmly.",
    descAr:
      "بدل التنقل بين عشرات نوافذ Windows Server القديمة، كل إعدادات المستخدمين والمجموعات، البحث اللحظي داخل GPO، وضم أجهزة الشركة الجديدة للدومين في مكان واحد واضح.",
    descEn:
      "Replace scattered MMC snap-ins with unified AD user settings, instant Registry/GPO search, bulk Offline Domain Join, and multi-vendor firewall visibility.",
    highlightsAr: [
      {
        title: "تحكم شامل في Active Directory وضم الأجهزة (Bulk ODJ)",
        detail: "تعديل كل خصائص المستخدم وساعات الدخول والأجهزة المسموحة، أو ضم عشرات أجهزة الـ LAN للدومين دفعة واحدة.",
      },
      {
        title: "بحث لحظي عميق داخل سياسات GPO",
        detail: "ابحث باسم الإعداد أو مسار الـ Registry أو القيمة في أجزاء من الثانية مع مقارنة Diff.",
      },
      {
        title: "فايروول متعدد الموردين وتحميل السجلات (.log / .csv)",
        detail: "دعم FortiGate و Sophos و Cisco ASA مع فلترة القواعد وتنزيل ملفات اللوج الآمنة.",
      },
    ],
    highlightsEn: [
      {
        title: "Full AD Settings & Bulk Domain Onboarding",
        detail: "Edit UAC flags, Logon Hours, Workstations, Groups, and bulk-join LAN PCs via ODJ.",
      },
      {
        title: "Instant Targeted GPO Search",
        detail: "Search across Registry paths, setting names, values, and linked OUs instantaneously.",
      },
      {
        title: "Multi-Vendor Firewall & Safe Log Export",
        detail: "FortiGate, Sophos & Cisco ASA rule auditing, redacted config diffs, and .log/.csv download.",
      },
    ],
    ctaLabelAr: "افتح لوحة «النهارده» التفاعلية",
    ctaLabelEn: "Open Interactive 'Today' Dashboard",
    ctaHref: "/t/nile-trading/today",
    previewMetrics: [
      { labelAr: "بحث سياسات GPO", labelEn: "GPO Search Latency", val: "< 35 ms", badgeAr: "بالـ Registry والـ OU", badgeEn: "Registry & OU" },
      { labelAr: "ضم جماعي للدومين", labelEn: "Bulk Onboarding", val: "ODJ + User Bind", badgeAr: "أوتوماتيك", badgeEn: "Automated" },
      { labelAr: "موردو الفايروول", labelEn: "Firewall Vendors", val: "FortiGate • Sophos • Cisco", badgeAr: "متعدد", badgeEn: "Multi-Vendor" },
    ],
  },
  {
    num: "03",
    key: "respond",
    tabAr: "الاستجابة والتحصين",
    tabEn: "Response & Hardening",
    durationAr: "تحقق من الأثر قبل التنفيذ",
    durationEn: "Blast-radius verified",
    roleAr: "مدير IT + الموافق الثاني",
    roleEn: "IT Manager + Second Approver",
    headlineAr: "توصيات ذكية بتحسب الأثر الجانبي… وتنفيذ محكوم بالأقفال الثلاثة.",
    headlineEn: "Blast-radius-aware recommendations sealed by 3 cryptographic locks.",
    descAr:
      "قبل ما تقفل SMBv1 أو تعطل قاعدة فايروول، سَنَد بيفحص هل فيه طابعة أو سيرفر هيتأثر، ويطبق التغيير بنظام Canary متدرج مع زر استرجاع فوري.",
    descEn:
      "Before locking down a policy, Sanad checks active dependencies across SMB/Network Radar, rolls out via Canary, and guarantees 1-click Vault Rollback.",
    highlightsAr: [
      {
        title: "تحليل Blast Radius الذكي",
        detail: "يربط بيانات الدليل برادار الشبكة ومشاركات الملفات عشان ما تكسرش الشغل وأنت بتأمنه.",
      },
      {
        title: "نظام الأقفال الثلاثة ببصمة الجهاز",
        detail: "توقيع المنصة + بصمتك + موافق ثاني للإجراءات الحرجة (Two-Person Rule).",
      },
      {
        title: "كشف التلاعب الخارجي (Out-of-Band Drift)",
        detail: "لو حد عدّل GPO أو فايروول يدوياً من السيرفر، سَنَد بيرصده ويعرض استرجاع النسخة المعتمدة.",
      },
    ],
    highlightsEn: [
      {
        title: "Cross-Layer Blast Radius Check",
        detail: "Correlates AD, SMB shares, and LAN traffic before suggesting any change.",
      },
      {
        title: "3-Lock Hardware Passkey Signing",
        detail: "Platform Ed25519 + Engineer WebAuthn + Second Approver on critical scopes.",
      },
      {
        title: "Out-of-Band Drift Detection",
        detail: "Instantly spots manual server edits made outside Sanad and offers 1-click restore.",
      },
    ],
    ctaLabelAr: "عاين بطاقة الموافقات والبصمة",
    ctaLabelEn: "Test 3-Lock Passkey Approvals",
    ctaHref: "/t/nile-trading/approvals",
    previewMetrics: [
      { labelAr: "التحقق داخل السينسور", labelEn: "Agent Verification", val: "8 Security Gates", badgeAr: "محلياً Offline", badgeEn: "Local Offline" },
      { labelAr: "تطبيق سياسات التحصين", labelEn: "GPO Deployment", val: "Canary -> Company", badgeAr: "تدرّج آمن", badgeEn: "Safe Rollout" },
      { labelAr: "استرجاع الإعدادات", labelEn: "Config Rollback", val: "AES-256-GCM Vault", badgeAr: "ضغطة واحدة", badgeEn: "1-Click" },
    ],
  },
  {
    num: "04",
    key: "decisions",
    tabAr: "القرارات وجاهزية التفتيش",
    tabEn: "Executive & Inspection Proof",
    durationAr: "٣٠ ثانية لصاحب الشركة",
    durationEn: "30-second CEO clarity",
    roleAr: "المدير التنفيذي ومراجع الأمان",
    roleEn: "CEO, Board & Auditors",
    headlineAr: "أرقام حقيقية بلغة البيزنس للإدارة… وشهادة جاهزية للتفتيش في مصر.",
    headlineEn: "Measured percentages for the CEO and evidence-backed inspection proof.",
    descAr:
      "صاحب الشركة مش محتاج يفهم LDAP أو GPO. بيشوف شاشة واحدة فيها ٣ نسب محسوبة بالمعادلة: درجة الحصانة، نسبة الخطر المتبقي، ونسبة ما تم علاجه — مع شيك ليست جاهزة لأي تفتيش أمني في مصر.",
    descEn:
      "Executives get a single calm screen showing mathematically measured resilience, active risk %, remediation progress %, and inspection readiness.",
    highlightsAr: [
      {
        title: "بوابة الإدارة التنفيذية (CEO Portal)",
        detail: "3 جمل واضحة بلغة الأعمال وتطور الأمان الحقيقي بدون جدول تقني واحد.",
      },
      {
        title: "تجهيز آلي لتفتيش البنك المركزي والرقابة المالية في مصر",
        detail: "تحويل نتائج الفحص تلقائياً لإثباتات تغطي متطلبات الفحص الأمني للشركات في مصر ومعيار CIS العالمي.",
      },
      {
        title: "سجل جنائي غير قابل للمسح (Hash-Chained Audit)",
        detail: "كل حدث وتوقيع مرتبط باللي قبله بـ SHA-256 مع زر فحص سلامة السلسلة بالكامل.",
      },
    ],
    highlightsEn: [
      {
        title: "Zero-Jargon CEO Portal",
        detail: "Single-screen executive summary, 6-month trajectory, and upcoming renewals.",
      },
      {
        title: "Egypt Regulatory & CIS Security Proof",
        detail: "Automated evidence mapping to Egyptian CBE/FRA security checklists and CIS IG1.",
      },
      {
        title: "Tamper-Evident SHA-256 Audit Chain",
        detail: "Immutable append-only ledger with instant cryptographic integrity verification.",
      },
    ],
    ctaLabelAr: "افتح بوابة المدير التنفيذي (CEO)",
    ctaLabelEn: "Open Executive CEO Portal",
    ctaHref: "/t/nile-trading/ceo",
    previewMetrics: [
      { labelAr: "معادلة القياس الحتمية", labelEn: "Deterministic Math", val: "33 rules = 100 pts", badgeAr: "صفر عشوائية", badgeEn: "Zero Guesswork" },
      { labelAr: "شيك ليست التفتيش في مصر (FRA / CBE)", labelEn: "Egypt FRA / CBE", val: "Live Evidence Mapped", badgeAr: "مصر", badgeEn: "Egypt" },
      { labelAr: "معيار الحماية العالمي للشركات", labelEn: "CIS Controls IG1", val: "56 Core Controls", badgeAr: "عالمي", badgeEn: "Global" },
    ],
  },
];

export function JourneyGuideSection({ lang = "ar" }: { lang?: Lang }) {
  const [activeIdx, setActiveIdx] = useState(0);
  const stage = STAGES[activeIdx];
  const ArrowIcon = lang === "ar" ? ArrowLeft : ArrowRight;

  return (
    <section
      id="journey-guide"
      className="py-20 px-4 sm:px-8 max-w-7xl mx-auto"
    >
      {/* Header */}
      <div className="max-w-3xl mb-10">
        <span className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-bold bg-[var(--lapis-100)] text-[var(--lapis-600)]">
          <Compass className="w-3.5 h-3.5" />
          <span>{lang === "ar" ? "دليل الرحلة في سَنَد" : "The Sanad Journey"}</span>
        </span>
        <h2 className="font-display text-3xl sm:text-4xl font-bold text-[var(--text-primary)] mt-3 leading-tight">
          {lang === "ar"
            ? "من أول ١٥ دقيقة فحص… لحد قرار الإدارة الهادي."
            : "From the first 15-minute scan to calm executive decisions."}
        </h2>
        <p className="text-base text-[var(--text-secondary)] mt-2.5">
          {lang === "ar"
            ? "أربع مراحل مترابطة بتحول فوضى الشبكة اليومية لنظام واضح ومؤمّن بالبصمة — اختار أي مرحلة عشان تشوف بتشتغل إزاي وتجربها بنفسك."
            : "Four connected stages turning daily IT firefighting into evidence-driven calm control. Select any stage to inspect its live workflow."}
        </p>
      </div>

      {/* Top Interactive Milestone Track (Preserving the clean top progression the user liked) */}
      <div className="relative mb-8">
        <div className="hidden md:block absolute top-1/2 start-8 end-8 -translate-y-1/2 h-0.5 border-t-2 border-dashed border-[var(--border-strong)] pointer-events-none" />
        <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3 relative z-10">
          {STAGES.map((item, idx) => {
            const active = idx === activeIdx;
            return (
              <button
                key={item.key}
                type="button"
                onClick={() => setActiveIdx(idx)}
                className={`text-start p-4 rounded-2xl border transition-all cursor-pointer flex items-center gap-3.5 ${
                  active
                    ? "bg-[var(--lapis-600)] text-white border-[var(--lapis-600)] shadow-lg"
                    : "bg-[var(--bg-surface)] text-[var(--text-primary)] border-[var(--border-subtle)] hover:border-[var(--lapis-500)]"
                }`}
              >
                <span
                  className={`w-10 h-10 rounded-xl font-mono-tech font-bold text-sm flex items-center justify-center shrink-0 ${
                    active
                      ? "bg-white/20 text-white"
                      : "bg-[var(--lapis-50)] text-[var(--lapis-600)]"
                  }`}
                >
                  {item.num}
                </span>
                <div className="min-w-0">
                  <div className="font-bold text-sm truncate">
                    {lang === "ar" ? item.tabAr : item.tabEn}
                  </div>
                  <div
                    className={`text-xs truncate ${
                      active ? "text-white/80" : "text-[var(--text-muted)]"
                    }`}
                  >
                    {lang === "ar" ? item.durationAr : item.durationEn}
                  </div>
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Redesigned Bottom Area: Spacious Interactive Workflow Showcase (NO raw page-number dumps!) */}
      <div className="sanad-card-elevated p-6 sm:p-10 grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-10 items-center">
        {/* Right/Start Narrative & Capabilities (7 cols) */}
        <div className="lg:col-span-7 space-y-6">
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="px-3 py-1 rounded-full text-xs font-bold bg-[var(--lapis-50)] text-[var(--lapis-600)]">
              {lang === "ar" ? `المرحلة ${stage.num}` : `Stage ${stage.num}`}
            </span>
            <span className="px-3 py-1 rounded-full text-xs font-semibold bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
              {lang === "ar" ? `المسؤول: ${stage.roleAr}` : `Role: ${stage.roleEn}`}
            </span>
            <span
              className="px-3 py-1 rounded-full text-xs font-semibold"
              style={{
                backgroundColor: "var(--copper-100)",
                color: "var(--copper-600)",
              }}
            >
              {lang === "ar" ? stage.durationAr : stage.durationEn}
            </span>
          </div>

          <div>
            <h3 className="font-display text-2xl sm:text-3xl font-bold text-[var(--text-primary)] leading-snug">
              {lang === "ar" ? stage.headlineAr : stage.headlineEn}
            </h3>
            <p className="text-sm sm:text-base text-[var(--text-secondary)] mt-3 leading-relaxed">
              {lang === "ar" ? stage.descAr : stage.descEn}
            </p>
          </div>

          <div className="space-y-3">
            {(lang === "ar" ? stage.highlightsAr : stage.highlightsEn).map(
              (h, i) => (
                <div
                  key={i}
                  className="p-4 rounded-xl bg-[var(--bg-subtle)]/70 border border-[var(--border-subtle)] flex items-start gap-3"
                >
                  <CheckCircle2 className="w-5 h-5 text-[var(--secure)] shrink-0 mt-0.5" />
                  <div>
                    <div className="font-bold text-sm text-[var(--text-primary)]">
                      {h.title}
                    </div>
                    <div className="text-xs sm:text-sm text-[var(--text-secondary)] mt-0.5">
                      {h.detail}
                    </div>
                  </div>
                </div>
              )
            )}
          </div>

          <div className="pt-2">
            <Link
              href={stage.ctaHref}
              className="inline-flex items-center gap-2.5 px-6 py-3.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white font-bold text-sm transition shadow-md"
            >
              <span>{lang === "ar" ? stage.ctaLabelAr : stage.ctaLabelEn}</span>
              <ArrowIcon className="w-4 h-4" />
            </Link>
          </div>
        </div>

        {/* Left/End Visual Architectural Preview Card (5 cols) */}
        <div className="lg:col-span-5">
          <div className="rounded-2xl bg-[#10173B] text-white p-6 sm:p-7 border border-[#2C3878] shadow-xl space-y-5">
            <div className="flex items-center justify-between border-b border-white/10 pb-4">
              <div className="flex items-center gap-3">
                <div className="w-11 h-11 rounded-xl bg-[#2440C9] flex items-center justify-center">
                  {activeIdx === 0 ? (
                    <Radar className="w-6 h-6 text-white" />
                  ) : activeIdx === 1 ? (
                    <Layers className="w-6 h-6 text-white" />
                  ) : activeIdx === 2 ? (
                    <Fingerprint className="w-6 h-6 text-[#FFB494]" />
                  ) : (
                    <FileCheck2 className="w-6 h-6 text-[#86F5C8]" />
                  )}
                </div>
                <div>
                  <div className="text-xs text-[#B9BDD4]">
                    {lang === "ar" ? "ملخص التشغيل الفعلي" : "Live Architecture Specs"}
                  </div>
                  <div className="font-bold text-base">
                    {lang === "ar" ? stage.tabAr : stage.tabEn}
                  </div>
                </div>
              </div>
              <Sparkles className="w-5 h-5 text-[#E08256]" />
            </div>

            <div className="space-y-3.5">
              {stage.previewMetrics.map((m, i) => (
                <div
                  key={i}
                  className="rounded-xl bg-white/[0.06] border border-white/10 p-4 flex items-center justify-between gap-3"
                >
                  <div>
                    <div className="text-xs text-[#B9BDD4]">
                      {lang === "ar" ? m.labelAr : m.labelEn}
                    </div>
                    <div className="font-mono-tech font-bold text-sm text-white mt-1">
                      {m.val}
                    </div>
                  </div>
                  <span className="px-2.5 py-1 rounded-full text-[11px] font-bold bg-[#1A9E6F]/25 text-[#86F5C8] border border-[#36D399]/30 shrink-0">
                    {lang === "ar" ? m.badgeAr : m.badgeEn}
                  </span>
                </div>
              ))}
            </div>

            <div className="rounded-xl bg-[#1A2352] p-3.5 flex items-center gap-2.5 text-xs text-[#D7E0FF]">
              <ShieldCheck className="w-4 h-4 text-[#36D399] shrink-0" />
              <span>
                {lang === "ar"
                  ? "كل خطوة في المرحلة دي متسجلة بتوقيع SHA-256 غير قابل للمسح."
                  : "Every action in this phase is recorded in the SHA-256 hash-chained ledger."}
              </span>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

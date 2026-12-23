"use client";


import React, { useEffect, useState } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Bot,
  Briefcase,
  Building2,
  Check,
  CheckCircle2,
  ChevronDown,
  FileSpreadsheet,
  Fingerprint,
  Flame,
  FolderTree,
  Globe,
  Handshake,
  HardDriveDownload,
  Laptop,
  Lock,
  Moon,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Sparkles,
  Sun,
  Wrench,
} from "lucide-react";
import { SanadLogo, SanadMarkSvg } from "@/components/brand/SanadLogo";
import { StoryTheater } from "@/components/marketing/StoryTheater";
import { useSanad } from "@/lib/sanad-store";

interface BilingualFaq {
  cat: "all" | "company" | "it" | "security";
  qAr: string;
  qEn: string;
  aAr: string;
  aEn: string;
}

const FAQS: BilingualFaq[] = [
  {
    cat: "company",
    qAr: "ما الفرق بين «ابدأ حساب شركتك» و «اطلب شريك IT معتمد»؟",
    qEn: "What is the difference between starting a company account and requesting a Certified IT Partner?",
    aAr: "لو عندك مهندس IT داخلي وعايز أداة قوية تحمي شبكتكم وتديك رؤية واضحة، أنشئ حساب شركتك مباشرة. أما لو ما عندكش قسم IT وعايز نرشّحلك شركة IT معتمدة تديرلك السيرفرات والأجهزة على نفس المنصة تحت إشرافك وبصمتك، اضغط «اطلب شريك IT معتمد» وهنتواصل معك خلال 24 ساعة.",
    aEn: "If you already have an in-house IT engineer and want a secure cloud console with full visibility, start your company workspace directly. If you don't have an IT department, request a Certified IT Partner—we match you with a vetted MSP that operates your network on Sanad under your hardware Passkey sign-off.",
  },
  {
    cat: "it",
    qAr: "أنا شركة IT أو مهندس نظم — إزاي أستفيد من سَنَد وأكبر شغلي؟",
    qEn: "I am an IT engineer or MSP—how does Sanad save time and help grow my business?",
    aAr: "أولاً: بتختصر ساعات يومياً بأداة واحدة تجمع شجرة Active Directory، محرر 22 سياسة Windows GPO (قفل USB و CMD ولوحة التحكم)، الضم التلقائي للأجهزة، والفايروول متعدد الموردين. ثانياً: بتسجّل كشريك معتمد في شبكتنا لاستقبال ترشيحات شركات جديدة وتقديم تقارير A4 وبوابة CEO تقنع عميلك بالتجديد السنوي.",
    aEn: "First, you eliminate repetitive manual work using one unified tool: ADUC directory tree, 22-policy Windows GPO editor, zero-touch bulk domain join, and multi-vendor firewall auditing. Second, certified MSP partners receive vetted client introductions and deliver executive A4 reports that prove ROI every month.",
  },
  {
    cat: "security",
    qAr: "هل يطلب سَنَد صلاحية Domain Admin أو كلمة سر السيرفر الرئيسي؟",
    qEn: "Does Sanad ever ask for Domain Admin credentials or root server passwords?",
    aAr: "إطلاقاً. الفحص الأولي يعمل بحساب خدمة مُدار للقراءة فقط (gMSA)، وأي تنفيذ يتم بتفويض مقيد على الـ OU التي تحددها أنت فقط — ولا يُنفَّذ أي تغيير خطير على شبكتك إلا بعد توقيعك ببصمة جهازك (WebAuthn Passkey).",
    aEn: "Never. Initial telemetry runs via a read-only Group Managed Service Account (gMSA), and remediation is strictly scoped to delegated OUs. Every sensitive change requires cryptographic WebAuthn Passkey approval from an authorized decision-maker.",
  },
  {
    cat: "security",
    qAr: "لو غيّرت شركة الـ IT مستقبلاً — هل أخسر إعدادات شركتي؟",
    qEn: "If I switch IT providers later, do I lose my company's configurations or history?",
    aAr: "أبداً. لأن مساحة العمل وخزنة الإعدادات (Config Vault) مسجّلة باسم شركتك أنت، تقدر تسحب صلاحية أي شركة خارجية بضغطة واحدة في أي وقت وتحتفظ بكامل سجل التغييرات والنسخ المشفرة لإعداداتك.",
    aEn: "Not at all. Your workspace and AES-256 Config Vault are legally and technically owned by your company. You can revoke an external IT partner's access in one click while keeping every configuration backup and tamper-evident audit log.",
  },
  {
    cat: "it",
    qAr: "هل يدعم سَنَد أجهزة فايروول غير FortiGate؟",
    qEn: "Does Sanad support firewalls other than FortiGate?",
    aAr: "نعم، تقدر تضيف أجهزتك بنفسك من FortiGate و Sophos XGS و Cisco ASA و MikroTik و pfSense و Palo Alto، مع كشف تضارب القواعد، نسخ الإعدادات المشفر، وتنزيل السجلات.",
    aEn: "Yes. You can onboard your own FortiGate, Sophos XGS, Cisco ASA, MikroTik, pfSense, and Palo Alto firewalls—complete with policy conflict/shadowing detection, encrypted config snapshots, and log export.",
  },
];

export default function MarketingLandingPage() {
  const { lang, setLang, theme, setTheme } = useSanad();
  const isAr = lang === "ar";
  const ArrowIcon = isAr ? ArrowLeft : ArrowRight;

  const [audience, setAudience] = useState<"company" | "it">("company");
  const [heroProtectedMode, setHeroProtectedMode] = useState(false);
  const [heroAutoPlay, setHeroAutoPlay] = useState(true);
  const [pricingTrack, setPricingTrack] = useState<"company" | "it">("company");
  const [faqCat, setFaqCat] = useState<"all" | "company" | "it" | "security">("all");
  const [openFaqIdx, setOpenFaqIdx] = useState<number>(0);
  const [empCount, setEmpCount] = useState<number>(75);

  // Auto-morph Hero Command Window from Exposed (Red) -> Protected (Green) after 2.8s
  useEffect(() => {
    if (!heroAutoPlay) return;
    const timer = window.setTimeout(() => {
      setHeroProtectedMode(true);
    }, 2800);
    return () => window.clearTimeout(timer);
  }, [heroAutoPlay]);

  const filteredFaqs = FAQS.filter((f) => faqCat === "all" || f.cat === faqCat);
  const estimatedMonthlyEgp = Math.round(3200 + empCount * 26);

  return (
    <div className="min-h-screen bg-[var(--bg-surface)] text-[var(--text-primary)] overflow-x-clip selection:bg-[var(--lapis-600)] selection:text-white">
      {/* ================= FLOATING ARCHITECTURAL NAVBAR ================= */}
      <header className="sticky top-0 z-40 backdrop-blur-xl bg-[var(--bg-surface)]/88 border-b border-[var(--border-subtle)]">
        <div className="max-w-7xl mx-auto px-4 sm:px-8 h-16 flex items-center justify-between gap-4">
          <Link href="/" className="focus:outline-none shrink-0">
            <SanadLogo size="md" lang={lang} />
          </Link>

          <nav
            aria-label={isAr ? "التنقل الرئيسي" : "Main navigation"}
            className="hidden lg:flex items-center gap-1"
          >
            {[
              {
                href: "#story-theater",
                label: isAr ? "القصة التفاعلية" : "Interactive Story",
              },
              {
                href: "#two-paths",
                label: isAr ? "المساران" : "Two Tracks",
              },
              {
                href: "#capabilities",
                label: isAr ? "قدرات المنصة" : "Capabilities",
              },
              {
                href: "#pricing",
                label: isAr ? "الباقات" : "Pricing",
              },
              {
                href: "#faq",
                label: isAr ? "الأسئلة الشائعة" : "FAQ",
              },
            ].map((item) => (
              <a
                key={item.href}
                href={item.href}
                className="px-3.5 py-2 rounded-lg text-xs font-semibold text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-subtle)]/80 transition"
              >
                {item.label}
              </a>
            ))}
          </nav>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setLang(isAr ? "en" : "ar")}
              aria-label={isAr ? "Switch to English" : "التبديل إلى العربية"}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] hover:border-[var(--lapis-500)] text-xs font-bold text-[var(--text-primary)] transition cursor-pointer"
            >
              <Globe className="w-3.5 h-3.5 text-[var(--lapis-600)]" />
              <span>{isAr ? "EN" : "عربي"}</span>
            </button>

            <button
              type="button"
              onClick={() => setTheme(theme === "light" ? "dark" : "light")}
              aria-label={isAr ? "تبديل المظهر" : "Toggle theme"}
              className="p-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-[var(--text-secondary)] hover:text-[var(--lapis-600)] transition cursor-pointer"
            >
              {theme === "light" ? (
                <Moon className="w-4 h-4" />
              ) : (
                <Sun className="w-4 h-4" />
              )}
            </button>

            <Link
              href="/signin"
              className="hidden sm:inline-flex px-3.5 py-2 rounded-lg text-xs font-bold text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-subtle)]/70 transition"
            >
              {isAr ? "تسجيل الدخول" : "Sign In"}
            </Link>

            <Link
              href="/t/nile-trading/today"
              className="px-4 py-2 rounded-lg bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold transition shadow-xs"
            >
              {isAr ? "جرّب لوحة التحكم" : "Try Console"}
            </Link>
          </div>
        </div>
      </header>

      {/* ================= BAND 1: CLEAN ARCHITECTURAL HERO ================= */}
      <section className="relative bg-[var(--bg-surface)] border-b border-[var(--border-subtle)] overflow-hidden">
        {/* Crisp Architectural Dot Grid + Subtle Ambient Glow */}
        <div
          className="pointer-events-none absolute inset-0 opacity-[0.42]"
          style={{
            backgroundImage:
              "radial-gradient(var(--border-strong) 1px, transparent 1px)",
            backgroundSize: "24px 24px",
            maskImage:
              "linear-gradient(to bottom, rgba(0,0,0,0.85) 0%, rgba(0,0,0,0.2) 75%, transparent 100%)",
          }}
        />
        <div
          className="pointer-events-none absolute -top-32 start-1/2 -translate-x-1/2 w-[820px] h-[360px] rounded-full opacity-20 blur-3xl"
          style={{
            background:
              "radial-gradient(ellipse at center, rgba(36,64,201,0.45) 0%, rgba(26,158,111,0.18) 45%, transparent 75%)",
          }}
        />

        <div className="relative max-w-7xl mx-auto px-4 sm:px-8 pt-12 pb-16 lg:pt-16 lg:pb-22">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-center">
            {/* Narrative & Dual-Audience Switcher Column (6 cols) */}
            <div className="lg:col-span-6 space-y-6">
              {/* Top Security Standard Badge */}
              <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full bg-[var(--lapis-50)] border border-[var(--lapis-100)] text-[11px] font-bold text-[var(--lapis-700)]">
                <ShieldCheck className="w-3.5 h-3.5 text-[var(--lapis-600)]" />
                <span>
                  {isAr
                    ? "صفر Domain Admin • موافقة ببصمة WebAuthn • توافق OWASP & NIST"
                    : "Zero Domain Admin • WebAuthn Hardware Sign-Off • OWASP & NIST"}
                </span>
              </div>

              {/* Clean Segmented Audience Switcher */}
              <div className="inline-flex p-1 rounded-xl bg-[var(--bg-subtle)]/90 border border-[var(--border-subtle)] gap-1">
                <button
                  type="button"
                  onClick={() => {
                    setAudience("company");
                    setPricingTrack("company");
                  }}
                  className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-bold transition cursor-pointer ${
                    audience === "company"
                      ? "bg-[var(--bg-surface)] text-[var(--lapis-600)] shadow-xs border border-[var(--border-subtle)]"
                      : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  <Building2 className="w-3.5 h-3.5" />
                  <span>
                    {isAr ? "أنا صاحب شركة / مدير" : "Business Owner / CEO"}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setAudience("it");
                    setPricingTrack("it");
                  }}
                  className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-bold transition cursor-pointer ${
                    audience === "it"
                      ? "bg-[var(--bg-surface)] text-[var(--lapis-600)] shadow-xs border border-[var(--border-subtle)]"
                      : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  <Wrench className="w-3.5 h-3.5" />
                  <span>
                    {isAr ? "أنا شركة IT أو مهندس نظم" : "IT Engineer / MSP"}
                  </span>
                </button>
              </div>

              {/* Audience-Specific Copy */}
              {audience === "company" ? (
                <div className="space-y-4 animate-fade-up">
                  <h1 className="font-display text-3xl sm:text-5xl font-bold leading-[1.16] tracking-tight">
                    {isAr ? (
                      <>
                        تحكّم كامل في أمان شبكتك —{" "}
                        <span className="text-[var(--lapis-600)]">
                          سواء عندك فريق IT أو لأ.
                        </span>
                      </>
                    ) : (
                      <>
                        Total control over your company network —{" "}
                        <span className="text-[var(--lapis-600)]">
                          with or without an IT team.
                        </span>
                      </>
                    )}
                  </h1>
                  <p className="text-base sm:text-[17px] text-[var(--text-secondary)] leading-relaxed max-w-xl">
                    {isAr
                      ? "لو عندك مهندس IT، سَنَد بيديه أقوى أداة إدارة وبيديك رؤية وتقارير واضحة. ولو ما عندكش قسم IT، بنرشّحلك شركة IT معتمدة تديرلك السيرفرات والأجهزة على نفس المنصة تحت إشرافك وبصمتك."
                      : "Already have an IT engineer? Sanad equips them with enterprise automation while giving you clear visibility. No IT department? We match you with a vetted Certified IT Partner operating on the same console under your hardware Passkey approval."}
                  </p>
                </div>
              ) : (
                <div className="space-y-4 animate-fade-up">
                  <h1 className="font-display text-3xl sm:text-5xl font-bold leading-[1.16] tracking-tight">
                    {isAr ? (
                      <>
                        أدِر الدومين والفايروول لكل عملائك من{" "}
                        <span className="text-[var(--copper-500)]">
                          شاشة واحدة.
                        </span>
                      </>
                    ) : (
                      <>
                        Run Active Directory, GPOs & firewalls from{" "}
                        <span className="text-[var(--copper-500)]">
                          one precision console.
                        </span>
                      </>
                    )}
                  </h1>
                  <p className="text-base sm:text-[17px] text-[var(--text-secondary)] leading-relaxed max-w-xl">
                    {isAr
                      ? "شجرة Active Directory كاملة، محرر 22 سياسة Windows GPO، ضم عشرات الأجهزة للدومين في الخلفية، فحص الفايروول متعدد الموردين، وتقارير A4 رسمية تثبت قيمة شغلك لكل عميل."
                      : "Full ADUC tree, 22-policy Windows GPO editor, zero-touch bulk domain join, multi-vendor firewall conflict analysis, attack-path simulation, and crisp A4 executive reports that prove your monthly ROI."}
                  </p>
                </div>
              )}

              {/* Clear Primary + Secondary CTAs */}
              <div className="flex flex-wrap items-center gap-3 pt-1">
                {audience === "company" ? (
                  <>
                    <Link
                      href="/signup?role=company"
                      className="inline-flex items-center gap-2 px-6 py-3.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white font-bold text-sm shadow-sm transition"
                    >
                      <span>
                        {isAr ? "ابدأ حساب شركتك الآن" : "Start Company Account"}
                      </span>
                      <ArrowIcon className="w-4 h-4" />
                    </Link>
                    <Link
                      href="/partners/request"
                      className="inline-flex items-center gap-2 px-5 py-3.5 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-strong)] hover:border-[var(--copper-500)] text-[var(--text-primary)] hover:text-[var(--copper-600)] font-bold text-sm transition"
                    >
                      <Handshake className="w-4 h-4 text-[var(--copper-500)]" />
                      <span>
                        {isAr
                          ? "اطلب شريك IT معتمد لشركتك"
                          : "Request Certified IT Partner"}
                      </span>
                    </Link>
                  </>
                ) : (
                  <>
                    <Link
                      href="/t/nile-trading/today"
                      className="inline-flex items-center gap-2 px-6 py-3.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white font-bold text-sm shadow-sm transition"
                    >
                      <span>
                        {isAr ? "جرّب لوحة مهندس الـ IT" : "Open IT Admin Console"}
                      </span>
                      <ArrowIcon className="w-4 h-4" />
                    </Link>
                    <Link
                      href="/partners/apply"
                      className="inline-flex items-center gap-2 px-5 py-3.5 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-strong)] hover:border-[var(--lapis-600)] text-[var(--text-primary)] hover:text-[var(--lapis-600)] font-bold text-sm transition"
                    >
                      <Handshake className="w-4 h-4 text-[var(--lapis-600)]" />
                      <span>
                        {isAr
                          ? "انضم كشريك IT معتمد"
                          : "Apply as Certified MSP Partner"}
                      </span>
                    </Link>
                  </>
                )}
              </div>
            </div>

            {/* Interactive Auto-Morphing Command Window (6 cols) */}
            <div className="lg:col-span-6">
              <div
                className={`rounded-2xl border-2 bg-[var(--bg-surface)] shadow-xl overflow-hidden transition-all duration-700 ${
                  heroProtectedMode
                    ? "border-[var(--secure)]/45 shadow-[var(--secure)]/10"
                    : "border-[var(--critical)]/45 shadow-[var(--critical)]/10"
                }`}
              >
                {/* Clean Window Chrome Bar */}
                <div
                  className={`px-5 py-3.5 border-b flex flex-wrap items-center justify-between gap-2 transition-colors duration-500 ${
                    heroProtectedMode
                      ? "bg-[var(--secure-bg)]/55 border-[var(--secure)]/20"
                      : "bg-[var(--critical-bg)]/55 border-[var(--critical)]/20"
                  }`}
                >
                  <div className="flex items-center gap-2.5">
                    <div
                      className={`w-8 h-8 rounded-lg flex items-center justify-center transition-colors duration-500 ${
                        heroProtectedMode
                          ? "bg-[var(--secure)] text-white"
                          : "bg-[var(--critical)] text-white"
                      }`}
                    >
                      {heroProtectedMode ? (
                        <SanadMarkSvg size={22} lightOnDark />
                      ) : (
                        <AlertTriangle className="w-4 h-4 animate-pulse" />
                      )}
                    </div>
                    <div>
                      <div className="text-xs font-bold">
                        {heroProtectedMode
                          ? isAr
                            ? "وضع الحماية الكاملة — مع سَنَد ✓"
                            : "Full Protection Active — With Sanad ✓"
                          : isAr
                            ? "الوضع التقليدي — بدون سَنَد"
                            : "Traditional Setup — Without Sanad"}
                      </div>
                      <div className="text-[11px] text-[var(--text-secondary)]">
                        {heroProtectedMode
                          ? isAr
                            ? "كل الثغرات مغلقة وموثقة ببصمة WebAuthn"
                            : "All gaps sealed under WebAuthn sign-off"
                          : isAr
                            ? "4 مخاطر صامتة مكشوفة في الشبكة حالياً…"
                            : "4 silent security risks currently exposed…"}
                      </div>
                    </div>
                  </div>

                  {/* Interactive State Toggle */}
                  <div className="inline-flex p-0.5 rounded-lg bg-[var(--bg-surface)] border border-[var(--border-subtle)]">
                    <button
                      type="button"
                      onClick={() => {
                        setHeroAutoPlay(false);
                        setHeroProtectedMode(false);
                      }}
                      className={`px-2.5 py-1 rounded-md text-[11px] font-bold transition cursor-pointer ${
                        !heroProtectedMode
                          ? "bg-[var(--critical)] text-white"
                          : "text-[var(--text-secondary)]"
                      }`}
                    >
                      {isAr ? "بدون سَنَد" : "Without"}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setHeroAutoPlay(false);
                        setHeroProtectedMode(true);
                      }}
                      className={`px-2.5 py-1 rounded-md text-[11px] font-bold transition cursor-pointer ${
                        heroProtectedMode
                          ? "bg-[var(--secure)] text-white"
                          : "text-[var(--text-secondary)]"
                      }`}
                    >
                      {isAr ? "مع سَنَد ✓" : "With Sanad ✓"}
                    </button>
                  </div>
                </div>

                {/* Live Animated 4-Pillar Status Grid */}
                <div className="p-5 grid grid-cols-1 sm:grid-cols-2 gap-3 bg-[var(--bg-canvas)]/45">
                  {[
                    {
                      Icon: FolderTree,
                      titleAr: "الدليل والموظفون (AD)",
                      titleEn: "Active Directory & Identity",
                      onAr: "حسابات المغادرين معزولة تلقائياً ✓",
                      onEn: "Leaver accounts quarantined automatically ✓",
                      offAr: "حساب موظف سابق مفتوح منذ 90 يوماً ✗",
                      offEn: "Ex-employee account active for 90 days ✗",
                    },
                    {
                      Icon: Sliders,
                      titleAr: "سياسات الأجهزة (GPO)",
                      titleEn: "Windows GPO Controls",
                      onAr: "الفلاشات و CMD ولوحة التحكم مقفولة ✓",
                      onEn: "USB, CMD & Control Panel locked ✓",
                      offAr: "الموظفون يثبّتون برامج وفلاشات بحرية ✗",
                      offEn: "Unrestricted USB drives & installs ✗",
                    },
                    {
                      Icon: Flame,
                      titleAr: "الفايروول والشبكة",
                      titleEn: "Firewall & Network Radar",
                      onAr: "قاعدة Any-Any مغلقة والرادار يقظ ✓",
                      onEn: "Any-Any rule closed & radar active ✓",
                      offAr: "بورت RDP 3389 مكشوف للإنترنت ✗",
                      offEn: "RDP port 3389 exposed to WAN ✗",
                    },
                    {
                      Icon: HardDriveDownload,
                      titleAr: "الباك أب والتقارير",
                      titleEn: "Backups & CEO Reports",
                      onAr: "باك أب معزول سليم + تقرير A4 شهري ✓",
                      onEn: "Immutable backup healthy + A4 report ✓",
                      offAr: "الباك أب متوقف منذ 5 أيام بدون تنبيه ✗",
                      offEn: "Backup job failing for 5 days silently ✗",
                    },
                  ].map((tile) => {
                    const Icon = tile.Icon;
                    return (
                      <div
                        key={tile.titleEn}
                        className={`p-4 rounded-xl border bg-[var(--bg-surface)] transition-all duration-500 space-y-2 ${
                          heroProtectedMode
                            ? "border-[var(--secure)]/30"
                            : "border-[var(--critical)]/35"
                        }`}
                      >
                        <div className="flex items-center justify-between">
                          <div
                            className={`w-8 h-8 rounded-lg flex items-center justify-center transition-colors duration-500 ${
                              heroProtectedMode
                                ? "bg-[var(--secure-bg)] text-[var(--secure)]"
                                : "bg-[var(--critical-bg)] text-[var(--critical)]"
                            }`}
                          >
                            <Icon className="w-4 h-4" />
                          </div>
                          <span
                            className={`px-2 py-0.5 rounded-full text-[10px] font-bold transition-colors duration-500 ${
                              heroProtectedMode
                                ? "bg-[var(--secure-bg)] text-[var(--secure)]"
                                : "bg-[var(--critical-bg)] text-[var(--critical)]"
                            }`}
                          >
                            {heroProtectedMode
                              ? isAr
                                ? "آمن"
                                : "HARDENED"
                              : isAr
                                ? "مكشوف"
                                : "EXPOSED"}
                          </span>
                        </div>
                        <div className="font-bold text-xs">
                          {isAr ? tile.titleAr : tile.titleEn}
                        </div>
                        <div
                          className={`text-[11px] leading-snug transition-colors duration-500 ${
                            heroProtectedMode
                              ? "text-[var(--secure)] font-semibold"
                              : "text-[var(--critical)] font-semibold"
                          }`}
                        >
                          {heroProtectedMode
                            ? isAr
                              ? tile.onAr
                              : tile.onEn
                            : isAr
                              ? tile.offAr
                              : tile.offEn}
                        </div>
                      </div>
                    );
                  })}
                </div>

                {/* Window Footer Bar */}
                <div className="px-5 py-3 bg-[var(--bg-surface)] border-t border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-2 text-[11px]">
                  <span className="inline-flex items-center gap-1.5 text-[var(--text-secondary)] font-medium">
                    <Lock
                      className={`w-3.5 h-3.5 ${
                        heroProtectedMode
                          ? "text-[var(--secure)]"
                          : "text-[var(--critical)]"
                      }`}
                    />
                    <span>
                      {heroProtectedMode
                        ? isAr
                          ? "تم إغلاق الثغرات الأربع وتفعيل أقفال البصمة"
                          : "4 critical risks sealed under hardware Passkey"
                        : isAr
                          ? "جاري التحول التلقائي لوضع الحماية الكاملة…"
                          : "Auto-transitioning to Sanad protected state…"}
                    </span>
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      setHeroAutoPlay(false);
                      setHeroProtectedMode((v) => !v);
                    }}
                    className="inline-flex items-center gap-1 text-[var(--lapis-600)] font-bold hover:underline cursor-pointer"
                  >
                    <RotateCcw className="w-3 h-3" />
                    <span>
                      {heroProtectedMode
                        ? isAr
                          ? "أعد العرض"
                          : "Replay Before"
                        : isAr
                          ? "فعّل الحماية"
                          : "Activate Protection"}
                    </span>
                  </button>
                </div>
              </div>
            </div>
          </div>

          {/* Crisp 4-Column Architectural Metrics Bar */}
          <div className="mt-14 pt-8 border-t border-[var(--border-subtle)] grid grid-cols-2 lg:grid-cols-4 gap-6">
            {[
              {
                val: "0",
                labelAr: "كلمات مرور Domain Admin مطلوبة",
                labelEn: "Domain Admin Passwords Required",
              },
              {
                val: "22+",
                labelAr: "سياسة Windows GPO جاهزة للتطبيق",
                labelEn: "Built-in Windows GPO Hardening Controls",
              },
              {
                val: "6",
                labelAr: "شركات فايروول مدعومة من شاشة واحدة",
                labelEn: "Firewall Vendors Supported Natively",
              },
              {
                val: "100%",
                labelAr: "توقيع ببصمة WebAuthn قبل أي تغيير خطير",
                labelEn: "WebAuthn Hardware Sign-Off on Critical Changes",
              },
            ].map((stat) => (
              <div key={stat.labelEn} className="space-y-1">
                <div className="font-display text-2xl sm:text-3xl font-bold text-[var(--lapis-600)] tabular-nums">
                  {stat.val}
                </div>
                <div className="text-xs text-[var(--text-secondary)] font-medium leading-snug">
                  {isAr ? stat.labelAr : stat.labelEn}
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ================= BAND 2: INTERACTIVE STORY THEATER (UNTOUCHED!) ================= */}
      <StoryTheater lang={lang} />

      {/* ================= BAND 3: CLEAN LIGHT SPLIT-CANVAS TWO TRACKS ================= */}
      <section
        id="two-paths"
        className="py-20 lg:py-24 px-4 sm:px-8 bg-[var(--bg-canvas)] border-y border-[var(--border-subtle)]"
      >
        <div className="max-w-7xl mx-auto space-y-12">
          <div className="flex flex-col md:flex-row md:items-end justify-between gap-6">
            <div className="space-y-2.5 max-w-2xl">
              <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-bold bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--lapis-600)]">
                <Handshake className="w-3.5 h-3.5" />
                <span>
                  {isAr ? "نموذج مرن يناسب وضعك الحالي" : "Flexible Dual-Track Architecture"}
                </span>
              </span>
              <h2 className="font-display text-3xl sm:text-4xl font-bold tracking-tight">
                {isAr
                  ? "مساران واضحان… اختر الأنسب لشركتك."
                  : "Two clear tracks—choose how you want to operate."}
              </h2>
            </div>
            <p className="text-sm text-[var(--text-secondary)] max-w-md leading-relaxed">
              {isAr
                ? "صمّمنا سَنَد ليخدم فرق وشركات الـ IT كأداة هندسية فائقة، وفي نفس الوقت يخدم أصحاب الشركات اللي ما عندهمش قسم IT عبر شركاء معتمدين تحت إشرافهم."
                : "Sanad empowers in-house IT teams and MSPs with deep cloud automation—while giving companies without IT access to vetted Certified Partners on the exact same platform."}
            </p>
          </div>

          {/* Crisp Elevated Architectural Cards (Clean White + Refined Top Accent Bar) */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* TRACK 01: IT Teams & MSPs */}
            <div className="rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] hover:border-[var(--lapis-500)]/60 shadow-sm hover:shadow-md transition overflow-hidden flex flex-col justify-between">
              <div>
                <div className="h-1.5 w-full bg-[var(--lapis-600)]" />
                <div className="p-7 sm:p-8 space-y-5">
                  <div className="flex items-center justify-between gap-3">
                    <span className="inline-flex items-center gap-2 px-3 py-1 rounded-lg bg-[var(--lapis-50)] text-[var(--lapis-700)] text-xs font-bold">
                      <Wrench className="w-3.5 h-3.5" />
                      <span>
                        {isAr ? "المسار 01 • أداة سَنَد السحابية" : "TRACK 01 • SANAD CLOUD TOOL"}
                      </span>
                    </span>
                    <span className="font-mono-tech text-[11px] font-bold text-[var(--text-muted)]">
                      IT TEAMS & MSPs
                    </span>
                  </div>

                  <div className="space-y-1.5">
                    <h3 className="font-display text-2xl font-bold">
                      {isAr
                        ? "لديك فريق IT داخلي أو أنت شركة IT تدير عملاء"
                        : "For in-house IT teams & Managed Service Providers"}
                    </h3>
                    <p className="text-sm text-[var(--text-secondary)] leading-relaxed">
                      {isAr
                        ? "احصل على كامل الصلاحيات الهندسية والأتمتة العميقة لإدارة السيرفرات والأجهزة والفايروول في دقائق."
                        : "Unlock full engineering automation for Active Directory, Group Policy hardening, bulk device onboarding, and multi-vendor firewalls."}
                    </p>
                  </div>

                  <ul className="space-y-3 pt-3 border-t border-[var(--border-subtle)] text-sm text-[var(--text-secondary)]">
                    {(isAr
                      ? [
                          "شجرة Active Directory كاملة (OUs + مستخدمون + أجهزة + سحب للمجموعات)",
                          "محرر 22 سياسة Windows GPO (قفل USB، CMD، لوحة التحكم، الريجستري)",
                          "ضم عشرات الأجهزة للدومين عن بُعد بدون القعود على جهاز جهاز",
                          "إضافة أي فايروول (FortiGate، Sophos، Cisco، MikroTik، pfSense)",
                          "محاكي هجمات تنبؤي + إمكانية الانضمام كشريك IT معتمد لاستقبال عملاء",
                        ]
                      : [
                          "Classic ADUC tree with drag-and-drop group & OU management",
                          "22-policy Windows GPO editor (USB lock, CMD, Control Panel, RDP)",
                          "Zero-touch remote bulk domain join for new workstations",
                          "Multi-vendor firewall onboarding (FortiGate, Sophos, Cisco, MikroTik, pfSense)",
                          "Predictive attack-path simulator + Certified MSP partner listing",
                        ]
                    ).map((item) => (
                      <li key={item} className="flex items-start gap-2.5">
                        <span className="w-5 h-5 rounded-full bg-[var(--lapis-50)] text-[var(--lapis-600)] flex items-center justify-center shrink-0 mt-0.5">
                          <Check className="w-3 h-3" />
                        </span>
                        <span>{item}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>

              <div className="px-7 sm:px-8 py-5 bg-[var(--bg-canvas)]/70 border-t border-[var(--border-subtle)] grid grid-cols-1 sm:grid-cols-2 gap-3">
                <Link
                  href="/signup?role=it"
                  className="py-2.5 px-4 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-center font-bold text-xs sm:text-sm transition"
                >
                  {isAr ? "ابدأ كفريق / مهندس IT" : "Start as IT Team"}
                </Link>
                <Link
                  href="/partners/apply"
                  className="py-2.5 px-4 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-strong)] hover:border-[var(--lapis-600)] text-[var(--text-primary)] text-center font-bold text-xs sm:text-sm transition"
                >
                  {isAr ? "انضم كشريك IT معتمد" : "Apply as Certified MSP"}
                </Link>
              </div>
            </div>

            {/* TRACK 02: Business Owners Without IT */}
            <div className="rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] hover:border-[var(--copper-500)]/60 shadow-sm hover:shadow-md transition overflow-hidden flex flex-col justify-between">
              <div>
                <div className="h-1.5 w-full bg-[var(--copper-500)]" />
                <div className="p-7 sm:p-8 space-y-5">
                  <div className="flex items-center justify-between gap-3">
                    <span className="inline-flex items-center gap-2 px-3 py-1 rounded-lg bg-[var(--copper-100)]/70 text-[var(--copper-600)] text-xs font-bold">
                      <Briefcase className="w-3.5 h-3.5" />
                      <span>
                        {isAr
                          ? "المسار 02 • سَنَد + شريك IT معتمد"
                          : "TRACK 02 • SANAD + CERTIFIED PARTNER"}
                      </span>
                    </span>
                    <span className="font-mono-tech text-[11px] font-bold text-[var(--text-muted)]">
                      COMPANIES WITHOUT IT
                    </span>
                  </div>

                  <div className="space-y-1.5">
                    <h3 className="font-display text-2xl font-bold">
                      {isAr
                        ? "صاحب شركة بدون قسم IT وتحتاج شريكاً موثوقاً"
                        : "For business owners who need vetted IT operations"}
                    </h3>
                    <p className="text-sm text-[var(--text-secondary)] leading-relaxed">
                      {isAr
                        ? "نرشّحلك شركة IT معتمدة تشتغل على شركتك من خلال منصتنا، بينما تبقى أنت صاحب الملكية الكاملة والقرار النهائي ببصمتك."
                        : "We match you with a vetted IT partner working inside your Sanad workspace—while you keep 100% ownership, approval control, and executive visibility."}
                    </p>
                  </div>

                  <ul className="space-y-3 pt-3 border-t border-[var(--border-subtle)] text-sm text-[var(--text-secondary)]">
                    {(isAr
                      ? [
                          "ترشيح شركة IT معتمدة تناسب حجم شركتك وميزانيتك ومحافظتك",
                          "بوابة CEO هادئة تقرأ فيها صحة شركتك في 10 ثوانٍ بدون مصطلحات معقدة",
                          "موافقة البصمة لك وحدك — لا يمكن تنفيذ تغيير خطير بدون إذنك",
                          "ملكية كاملة لإعداداتك وخزنة الطوارئ باسم شركتك حتى لو غيرت الشريك",
                          "تقارير A4 شهرية رسمية ومختومة جاهزة للإدارة والتفتيش",
                        ]
                      : [
                          "Matched with a vetted Certified IT Partner tailored to your region & size",
                          "Calm CEO Portal showing company health in 10 seconds with zero jargon",
                          "Hardware Passkey sign-off stays with you—no silent risky changes",
                          "You retain full Config Vault ownership even if you change IT providers",
                          "Monthly signed A4 executive & audit readiness reports",
                        ]
                    ).map((item) => (
                      <li key={item} className="flex items-start gap-2.5">
                        <span className="w-5 h-5 rounded-full bg-[var(--copper-100)]/80 text-[var(--copper-600)] flex items-center justify-center shrink-0 mt-0.5">
                          <Check className="w-3 h-3" />
                        </span>
                        <span>{item}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>

              <div className="px-7 sm:px-8 py-5 bg-[var(--bg-canvas)]/70 border-t border-[var(--border-subtle)] grid grid-cols-1 sm:grid-cols-2 gap-3">
                <Link
                  href="/partners/request"
                  className="py-2.5 px-4 rounded-xl bg-[var(--copper-500)] hover:bg-[var(--copper-600)] text-white text-center font-bold text-xs sm:text-sm transition"
                >
                  {isAr ? "اطلب شريك IT معتمد" : "Request Certified Partner"}
                </Link>
                <Link
                  href="/t/nile-trading/ceo"
                  className="py-2.5 px-4 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-strong)] hover:border-[var(--copper-500)] text-[var(--text-primary)] text-center font-bold text-xs sm:text-sm transition"
                >
                  {isAr ? "استعرض بوابة الـ CEO" : "View CEO Portal"}
                </Link>
              </div>
            </div>
          </div>

          {/* Crisp Side-by-Side Comparison Strip */}
          <div className="rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-xs sm:text-sm text-start">
                <thead className="bg-[var(--bg-subtle)]/70 border-b border-[var(--border-subtle)]">
                  <tr>
                    <th className="py-3.5 px-5 text-start font-bold text-[var(--text-secondary)]">
                      {isAr ? "وجه المقارنة" : "Comparison"}
                    </th>
                    <th className="py-3.5 px-5 text-start font-bold text-[var(--lapis-600)]">
                      {isAr ? "المسار 01 • فريق / شركة IT" : "Track 01 • IT Teams & MSPs"}
                    </th>
                    <th className="py-3.5 px-5 text-start font-bold text-[var(--copper-600)]">
                      {isAr ? "المسار 02 • بدون قسم IT" : "Track 02 • With Certified Partner"}
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)]">
                  {[
                    {
                      kAr: "التشغيل اليومي",
                      kEn: "Daily Operations",
                      aAr: "فريقك الداخلي أو مهندسو شركتك",
                      aEn: "Your in-house IT engineers",
                      bAr: "شريك IT معتمد مرشّح عبر سَنَد",
                      bEn: "Vetted Certified IT Partner via Sanad",
                    },
                    {
                      kAr: "ملكية البيانات والخزنة",
                      kEn: "Vault & Config Ownership",
                      aAr: "100% باسم الشركة (أو معزولة لكل عميل)",
                      aEn: "100% company-owned (strict tenant RLS)",
                      bAr: "100% باسم شركتك — لا تُرهن لأي مورد",
                      bEn: "100% yours—never locked to one vendor",
                    },
                    {
                      kAr: "الموافقة على التعديلات الحساسة",
                      kEn: "Critical Change Approval",
                      aAr: "بصمة WebAuthn + سجل تدقيق غير قابل للتعديل",
                      aEn: "WebAuthn Passkey + tamper-evident log",
                      bAr: "بصمة المدير التنفيذي قبل التنفيذ",
                      bEn: "Executive Passkey required before execution",
                    },
                  ].map((row) => (
                    <tr key={row.kEn}>
                      <td className="py-3.5 px-5 font-bold text-[var(--text-primary)]">
                        {isAr ? row.kAr : row.kEn}
                      </td>
                      <td className="py-3.5 px-5 text-[var(--text-secondary)]">
                        {isAr ? row.aAr : row.aEn}
                      </td>
                      <td className="py-3.5 px-5 text-[var(--text-secondary)]">
                        {isAr ? row.bAr : row.bEn}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </section>

      {/* ================= BAND 4: PRECISION ASYMMETRIC BENTO CAPABILITIES ================= */}
      <section
        id="capabilities"
        className="py-20 lg:py-24 px-4 sm:px-8 bg-[var(--bg-surface)] border-b border-[var(--border-subtle)]"
      >
        <div className="max-w-7xl mx-auto space-y-12">
          <div className="text-center max-w-2xl mx-auto space-y-3">
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-bold bg-[var(--lapis-50)] text-[var(--lapis-600)]">
              <Sparkles className="w-3.5 h-3.5" />
              <span>
                {isAr ? "قدرات تقنية مترابطة" : "Unified Deep-Tech Engine"}
              </span>
            </span>
            <h2 className="font-display text-3xl sm:text-4xl font-bold tracking-tight">
              {isAr
                ? "كل أدوات الإدارة والأمان في منظومة واحدة."
                : "Everything needed to secure and run Windows networks."}
            </h2>
            <p className="text-sm text-[var(--text-secondary)]">
              {isAr
                ? "محركات هندسية حقيقية مبنية لبيئات Windows Server والفايروول — بدون تشتّت بين 7 أدوات متفرقة."
                : "Purpose-built solvers for Windows Server, Active Directory, GPO, firewalls, and backups—without juggling seven disconnected tools."}
            </p>
          </div>

          {/* 6-Column Asymmetric Bento Grid with Mini Visual Diagrams */}
          <div className="grid grid-cols-1 md:grid-cols-6 gap-5">
            {/* Wide Card 1 (3 cols): Predictive Attack Path Simulator + AI Copilot */}
            <div className="md:col-span-3 rounded-2xl p-6 sm:p-7 bg-[var(--bg-canvas)] border border-[var(--border-subtle)] hover:border-[var(--lapis-500)]/60 transition flex flex-col justify-between gap-6">
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <div className="w-10 h-10 rounded-xl bg-[var(--lapis-600)] text-white flex items-center justify-center">
                    <Bot className="w-5 h-5" />
                  </div>
                  <span className="px-2.5 py-1 rounded-full text-[11px] font-bold bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--lapis-600)]">
                    {isAr ? "التوأم الرقمي والمساعد الذكي" : "Digital Twin & AI Copilot"}
                  </span>
                </div>
                <h3 className="font-display text-xl font-bold">
                  {isAr
                    ? "محاكاة مسارات الاختراق قبل وقوع الهجوم"
                    : "Simulate breach paths before attackers find them"}
                </h3>
                <p className="text-xs sm:text-sm text-[var(--text-secondary)] leading-relaxed">
                  {isAr
                    ? "يحسب المحرك أسرع طريق يمكن أن يستغله المهاجم للوصول للدومين، ويقترح أسرع نقطة اختناق لإغلاقها مع قياس نسبة تقليل المخاطر بالأرقام."
                    : "Our graph & Monte-Carlo engine traces how an attacker could pivot to your Domain Controller and pinpoints the exact choke point that slashes breach probability."}
                </p>
              </div>

              {/* Clean Mini Visual Attack-Path Diagram */}
              <div className="p-4 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono-tech">
                  <span className="px-2 py-1 rounded-md bg-[var(--critical-bg)] text-[var(--critical)] font-bold">
                    WAN :3389
                  </span>
                  <span className="text-[var(--text-muted)]">→</span>
                  <span className="px-2 py-1 rounded-md bg-[var(--warning-bg)] text-[var(--warning)] font-bold">
                    {isAr ? "حساب مغادر" : "Leaver AD"}
                  </span>
                  <span className="text-[var(--text-muted)]">→</span>
                  <span className="px-2 py-1 rounded-md bg-[var(--secure-bg)] text-[var(--secure)] font-bold inline-flex items-center gap-1">
                    <ShieldAlert className="w-3 h-3" />
                    {isAr ? "قطع المسار ✓" : "Choke Cut ✓"}
                  </span>
                </div>
                <div className="flex items-center justify-between text-[11px] text-[var(--text-secondary)]">
                  <span>
                    {isAr
                      ? "تخفيض احتمالية الاختراق بعد التطبيق:"
                      : "Projected breach risk reduction:"}
                  </span>
                  <span className="font-bold text-[var(--secure)]">-82%</span>
                </div>
              </div>
            </div>

            {/* Wide Card 2 (3 cols): ADUC Tree + 22 Windows GPOs */}
            <div className="md:col-span-3 rounded-2xl p-6 sm:p-7 bg-[var(--bg-canvas)] border border-[var(--border-subtle)] hover:border-[var(--lapis-500)]/60 transition flex flex-col justify-between gap-6">
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <div className="w-10 h-10 rounded-xl bg-[var(--lapis-600)] text-white flex items-center justify-center">
                    <Sliders className="w-5 h-5" />
                  </div>
                  <span className="px-2.5 py-1 rounded-full text-[11px] font-bold bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--lapis-600)]">
                    ADUC + 22 Windows GPOs
                  </span>
                </div>
                <h3 className="font-display text-xl font-bold">
                  {isAr
                    ? "إدارة شجرة الدليل وسياسات Windows بضغطة زر"
                    : "Visual ADUC directory & 22-policy Windows GPO editor"}
                </h3>
                <p className="text-xs sm:text-sm text-[var(--text-secondary)] leading-relaxed">
                  {isAr
                    ? "تصفح الـ OUs والمستخدمين والمجموعات بالسحب والإفلات، واقفل الفلاشات USB و CMD ولوحة التحكم وتثبيت البرامج على أي قسم بأمان."
                    : "Manage OUs, users, and drag-and-drop groups effortlessly—and enforce USB storage locks, CMD/Registry restrictions, and Control Panel policies across any department."}
                </p>
              </div>

              {/* Clean Mini Policy Pills Preview */}
              <div className="p-4 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] flex flex-wrap gap-2 text-[11px] font-bold">
                {[
                  isAr ? "قفل فلاشات USB ✓" : "Block USB Storage ✓",
                  isAr ? "منع CMD / PowerShell ✓" : "Restrict CMD & PS ✓",
                  isAr ? "إغلاق لوحة التحكم ✓" : "Lock Control Panel ✓",
                  isAr ? "تقييد أجهزة الموظف ✓" : "Workstation Binding ✓",
                ].map((pill) => (
                  <span
                    key={pill}
                    className="px-2.5 py-1 rounded-lg bg-[var(--secure-bg)] text-[var(--secure)]"
                  >
                    {pill}
                  </span>
                ))}
              </div>
            </div>

            {/* 4 Precision Lower Bento Cards (2+2+2 on md:grid-cols-6 -> wait 3 cards x 2 cols or 4 cards in 4-col row) */}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
            {[
              {
                Icon: Laptop,
                badge: "Zero-Touch",
                titleAr: "ضم الأجهزة للدومين عن بُعد",
                titleEn: "Remote Bulk Domain Join",
                descAr:
                  "حدّد 5 إلى 50 جهازاً جديداً على الشبكة واضممهم للدومين وعيّن موظفيهم في الخلفية بدون اللف على جهاز جهاز.",
                descEn:
                  "Select 5 to 50 newly plugged-in PCs and join them to your domain in the background without walking desk to desk.",
              },
              {
                Icon: Flame,
                badge: "6 Vendors",
                titleAr: "فايروول متعدد الموردين + اللوجات",
                titleEn: "Multi-Vendor Firewall & Logs",
                descAr:
                  "FortiGate و Sophos و Cisco و MikroTik و pfSense و Palo Alto — كشف تضارب القواعد وتصدير السجلات.",
                descEn:
                  "Onboard FortiGate, Sophos, Cisco, MikroTik, pfSense & Palo Alto—detect shadowed/Any-Any rules and export logs.",
              },
              {
                Icon: HardDriveDownload,
                badge: "AES-256",
                titleAr: "حارس الباك أب وخزنة الطوارئ",
                titleEn: "Backup Guardian & Config Vault",
                descAr:
                  "تحقق يومي من سلامة نسخ Veeam وعزلها ضد الفدية مع حفظ لقطات إعدادات مشفرة للاسترجاع السريع.",
                descEn:
                  "Daily immutable Veeam backup verification plus AES-256 encrypted snapshots for instant rollback.",
              },
              {
                Icon: FileSpreadsheet,
                badge: "A4 + CEO",
                titleAr: "تقارير A4 رسمية وبوابة المدير",
                titleEn: "Printable A4 Reports & CEO View",
                descAr:
                  "تقارير A4 احترافية جاهزة للطباعة والتوقيع وملخص تنفيذي هادئ يفهمه المدير في ثوانٍ.",
                descEn:
                  "Crisp print-ready A4 audit documents alongside a calm executive dashboard built for busy leaders.",
              },
            ].map((item) => {
              const Icon = item.Icon;
              return (
                <div
                  key={item.titleEn}
                  className="rounded-2xl p-6 bg-[var(--bg-surface)] border border-[var(--border-subtle)] hover:border-[var(--lapis-500)]/60 hover:shadow-sm transition space-y-3.5"
                >
                  <div className="flex items-center justify-between">
                    <div className="w-10 h-10 rounded-xl bg-[var(--lapis-50)] text-[var(--lapis-600)] flex items-center justify-center">
                      <Icon className="w-5 h-5" />
                    </div>
                    <span className="font-mono-tech text-[10px] font-bold px-2 py-0.5 rounded-md bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
                      {item.badge}
                    </span>
                  </div>
                  <h3 className="font-bold text-base">
                    {isAr ? item.titleAr : item.titleEn}
                  </h3>
                  <p className="text-xs sm:text-sm text-[var(--text-secondary)] leading-relaxed">
                    {isAr ? item.descAr : item.descEn}
                  </p>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* ================= BAND 5: CLEAN PRICING + EGP ESTIMATOR ================= */}
      <section
        id="pricing"
        className="py-20 lg:py-24 px-4 sm:px-8 bg-[var(--bg-canvas)] border-b border-[var(--border-subtle)]"
      >
        <div className="max-w-7xl mx-auto space-y-10">
          <div className="text-center max-w-2xl mx-auto space-y-4">
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-bold bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--lapis-600)]">
              <Fingerprint className="w-3.5 h-3.5" />
              <span>{isAr ? "باقات واضحة بلا رسوم مخفية" : "Transparent Plans"}</span>
            </span>
            <h2 className="font-display text-3xl sm:text-4xl font-bold tracking-tight">
              {isAr
                ? "اختر الباقة المناسبة لمسارك."
                : "Simple plans tailored to your track."}
            </h2>

            <div className="inline-flex p-1 rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-subtle)] gap-1">
              <button
                type="button"
                onClick={() => setPricingTrack("company")}
                className={`px-4 py-2 rounded-lg text-xs font-bold transition cursor-pointer ${
                  pricingTrack === "company"
                    ? "bg-[var(--bg-surface)] text-[var(--lapis-600)] shadow-xs"
                    : "text-[var(--text-secondary)]"
                }`}
              >
                {isAr ? "للشركات وأصحاب الأعمال" : "Companies & Executives"}
              </button>
              <button
                type="button"
                onClick={() => setPricingTrack("it")}
                className={`px-4 py-2 rounded-lg text-xs font-bold transition cursor-pointer ${
                  pricingTrack === "it"
                    ? "bg-[var(--bg-surface)] text-[var(--lapis-600)] shadow-xs"
                    : "text-[var(--text-secondary)]"
                }`}
              >
                {isAr ? "لشركات ومهندسي الـ IT" : "IT Teams & MSP Partners"}
              </button>
            </div>
          </div>

          {pricingTrack === "company" ? (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
              {/* Plan 1: Free Assessment */}
              <div className="rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] p-7 flex flex-col justify-between gap-6">
                <div className="space-y-4">
                  <div className="font-mono-tech text-xs font-bold text-[var(--text-muted)]">
                    {isAr ? "مجاني • FREE ASSESSMENT" : "FREE ASSESSMENT"}
                  </div>
                  <h3 className="font-display text-2xl font-bold">
                    {isAr ? "جلسة تقييم مبدئي" : "Initial Security Review"}
                  </h3>
                  <p className="text-sm text-[var(--text-secondary)]">
                    {isAr
                      ? "مراجعة مبدئية لحالة الدومين والباك أب والفايروول بدون أي التزام."
                      : "Read-only initial review of your Active Directory, firewall, and backup posture."}
                  </p>
                  <ul className="space-y-2.5 text-xs sm:text-sm text-[var(--text-secondary)] pt-4 border-t border-[var(--border-subtle)]">
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[var(--secure)] shrink-0" />
                      <span>
                        {isAr
                          ? "تقييم الدومين والفايروول والباك أب"
                          : "AD, firewall & backup risk review"}
                      </span>
                    </li>
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[var(--secure)] shrink-0" />
                      <span>
                        {isAr
                          ? "تقرير A4 واضح للإدارة التنفيذية"
                          : "Executive A4 summary report"}
                      </span>
                    </li>
                  </ul>
                </div>
                <Link
                  href="/assessment"
                  className="w-full py-3 rounded-xl border border-[var(--border-strong)] hover:border-[var(--lapis-600)] text-center font-bold text-sm transition"
                >
                  {isAr ? "احجز تقييمك المجاني" : "Book Free Assessment"}
                </Link>
              </div>

              {/* Plan 2: Recommended Sanad Protect */}
              <div className="rounded-2xl bg-[var(--bg-surface)] border-2 border-[var(--lapis-600)] shadow-md p-7 flex flex-col justify-between gap-6 relative">
                <span className="absolute -top-3 start-6 px-3 py-0.5 rounded-full text-[11px] font-bold bg-[var(--lapis-600)] text-white">
                  {isAr ? "للشركات اللي عندها IT داخلي" : "Most Popular • In-House IT"}
                </span>
                <div className="space-y-4">
                  <div className="font-mono-tech text-xs font-bold text-[var(--lapis-600)]">
                    SANAD PROTECT
                  </div>
                  <h3 className="font-display text-2xl font-bold">
                    {isAr ? "منصة سَنَد الكاملة لشركتك" : "Full Sanad Cloud Platform"}
                  </h3>
                  <p className="text-sm text-[var(--text-secondary)]">
                    {isAr
                      ? "كامل أدوات الأتمتة لمهندس الـ IT + بوابة CEO وتقارير A4 وبصمة موافقة لك."
                      : "Full IT automation suite for your engineer plus CEO portal, A4 reports & hardware Passkey control."}
                  </p>
                  <ul className="space-y-2.5 text-xs sm:text-sm text-[var(--text-secondary)] pt-4 border-t border-[var(--border-subtle)]">
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[var(--secure)] shrink-0" />
                      <span>
                        {isAr
                          ? "شجرة ADUC + 22 سياسة GPO + ضم تلقائي"
                          : "ADUC Tree + 22 GPOs + Bulk Domain Join"}
                      </span>
                    </li>
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[var(--secure)] shrink-0" />
                      <span>
                        {isAr
                          ? "الفايروول + حارس الباك أب + محاكي الهجمات"
                          : "Multi-Vendor Firewall + Backup + Simulator"}
                      </span>
                    </li>
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[var(--secure)] shrink-0" />
                      <span>
                        {isAr
                          ? "بصمة WebAuthn وخزنة إعدادات مشفرة"
                          : "WebAuthn Passkey & AES-256 Config Vault"}
                      </span>
                    </li>
                  </ul>
                </div>
                <Link
                  href="/signup?role=company"
                  className="w-full py-3 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-center font-bold text-sm transition"
                >
                  {isAr ? "أنشئ مساحة عمل شركتك" : "Create Company Workspace"}
                </Link>
              </div>

              {/* Plan 3: Sanad + Certified Partner */}
              <div className="rounded-2xl bg-[var(--bg-surface)] border-2 border-[var(--copper-500)]/60 p-7 flex flex-col justify-between gap-6 relative">
                <span className="absolute -top-3 start-6 px-3 py-0.5 rounded-full text-[11px] font-bold bg-[var(--copper-500)] text-white">
                  {isAr ? "بدون قسم IT داخلي" : "No In-House IT Needed"}
                </span>
                <div className="space-y-4">
                  <div className="font-mono-tech text-xs font-bold text-[var(--copper-500)]">
                    SANAD + CERTIFIED PARTNER
                  </div>
                  <h3 className="font-display text-2xl font-bold">
                    {isAr ? "المنصة + شريك IT معتمد" : "Platform + Vetted IT Partner"}
                  </h3>
                  <p className="text-sm text-[var(--text-secondary)]">
                    {isAr
                      ? "نرشّحلك شركة IT معتمدة تدير شبكتك بالكامل على سَنَد تحت إشرافك وبصمتك."
                      : "We connect you with a vetted IT partner managing your infrastructure on Sanad under your oversight."}
                  </p>
                  <ul className="space-y-2.5 text-xs sm:text-sm text-[var(--text-secondary)] pt-4 border-t border-[var(--border-subtle)]">
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[var(--copper-500)] shrink-0" />
                      <span>
                        {isAr
                          ? "ترشيح شريك IT معتمد حسب قطاعك ومنطقتك"
                          : "Matched Certified IT Partner by region & industry"}
                      </span>
                    </li>
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[var(--copper-500)] shrink-0" />
                      <span>
                        {isAr
                          ? "إعداداتك وخزنة الطوارئ باسم شركتك دائماً"
                          : "100% client-owned Vault & hardware sign-off"}
                      </span>
                    </li>
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[var(--copper-500)] shrink-0" />
                      <span>
                        {isAr
                          ? "بوابة CEO + تقارير A4 شهرية مختومة"
                          : "Calm CEO Portal + signed monthly A4 reports"}
                      </span>
                    </li>
                  </ul>
                </div>
                <Link
                  href="/partners/request"
                  className="w-full py-3 rounded-xl bg-[var(--copper-500)] hover:bg-[var(--copper-600)] text-white text-center font-bold text-sm transition"
                >
                  {isAr ? "اطلب شريك IT معتمد" : "Request Certified Partner"}
                </Link>
              </div>
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6 max-w-4xl mx-auto">
              <div className="rounded-2xl bg-[var(--bg-surface)] border-2 border-[var(--lapis-600)] p-7 flex flex-col justify-between gap-6">
                <div className="space-y-4">
                  <div className="font-mono-tech text-xs font-bold text-[var(--lapis-600)]">
                    IT ADMIN PRO
                  </div>
                  <h3 className="font-display text-2xl font-bold">
                    {isAr ? "رخصة فريق الـ IT" : "In-House IT Team License"}
                  </h3>
                  <p className="text-sm text-[var(--text-secondary)]">
                    {isAr
                      ? "كامل قوة سَنَد لإدارة شركتك أو فروعك بسرعة واحترافية وبصفر أخطاء يدوية."
                      : "Full Sanad engineering power to administer your domain, GPOs, firewalls, and endpoints cleanly."}
                  </p>
                  <ul className="space-y-2.5 text-xs sm:text-sm text-[var(--text-secondary)] pt-4 border-t border-[var(--border-subtle)]">
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[var(--secure)] shrink-0" />
                      <span>
                        {isAr
                          ? "شجرة ADUC + محرر GPO + الضم التلقائي"
                          : "ADUC Tree + 22 GPOs + Remote Domain Join"}
                      </span>
                    </li>
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[var(--secure)] shrink-0" />
                      <span>
                        {isAr
                          ? "الفايروول متعدد الموردين + محاكي الهجمات"
                          : "Multi-Vendor Firewalls + Attack Path Lab"}
                      </span>
                    </li>
                  </ul>
                </div>
                <Link
                  href="/signup?role=it"
                  className="w-full py-3 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-center font-bold text-sm transition"
                >
                  {isAr ? "ابدأ حسابك كمهندس IT" : "Start as IT Admin"}
                </Link>
              </div>

              <div className="rounded-2xl bg-[var(--bg-surface)] border-2 border-[var(--copper-500)] p-7 flex flex-col justify-between gap-6">
                <div className="space-y-4">
                  <div className="font-mono-tech text-xs font-bold text-[var(--copper-500)]">
                    CERTIFIED MSP PARTNER
                  </div>
                  <h3 className="font-display text-2xl font-bold">
                    {isAr ? "شريك IT معتمد (MSP)" : "Certified MSP Partner"}
                  </h3>
                  <p className="text-sm text-[var(--text-secondary)]">
                    {isAr
                      ? "أدِر عملاءك بعزل كامل، قدّم تقارير بشعارك، واستقبل ترشيحات عملاء جدد عبر سَنَد."
                      : "Manage clients with strict PostgreSQL RLS isolation, deliver white-label reports, and receive vetted referrals."}
                  </p>
                  <ul className="space-y-2.5 text-xs sm:text-sm text-[var(--text-secondary)] pt-4 border-t border-[var(--border-subtle)]">
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[var(--copper-500)] shrink-0" />
                      <span>
                        {isAr
                          ? "إدراج شركتك ضمن شبكة الشركاء المعتمدين"
                          : "Listed inside Sanad Certified Partner Network"}
                      </span>
                    </li>
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[var(--copper-500)] shrink-0" />
                      <span>
                        {isAr
                          ? "عزل كامل لكل عميل + تقارير A4 بشعارك"
                          : "Strict per-tenant isolation + white-label A4 reports"}
                      </span>
                    </li>
                  </ul>
                </div>
                <Link
                  href="/partners/apply"
                  className="w-full py-3 rounded-xl bg-[var(--copper-500)] hover:bg-[var(--copper-600)] text-white text-center font-bold text-sm transition"
                >
                  {isAr
                    ? "قدّم طلب الانضمام كشريك معتمد"
                    : "Apply as Certified Partner"}
                </Link>
              </div>
            </div>
          )}

          {/* Clean Inline Monthly Estimator */}
          <div className="rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] p-6 flex flex-col md:flex-row items-center justify-between gap-6">
            <div className="space-y-0.5">
              <div className="font-bold text-base">
                {isAr
                  ? `حاسبة تقديرية لاشتراك المنصة: ${empCount} موظف`
                  : `Quick Platform Estimator: ${empCount} employees`}
              </div>
              <p className="text-xs text-[var(--text-secondary)]">
                {isAr
                  ? "تسعير محلي شفاف بالجنيه المصري — يشمل كل موديولات المنصة."
                  : "Transparent local EGP pricing—includes all core platform modules."}
              </p>
            </div>
            <div className="w-full md:w-72">
              <input
                type="range"
                min={25}
                max={400}
                step={25}
                value={empCount}
                onChange={(e) => setEmpCount(Number(e.target.value))}
                aria-label={isAr ? "عدد الموظفين" : "Employee count"}
                className="w-full accent-[var(--lapis-600)] cursor-pointer"
              />
            </div>
            <div className="font-display text-2xl font-bold text-[var(--lapis-600)] tabular-nums shrink-0">
              {estimatedMonthlyEgp.toLocaleString()}{" "}
              <span className="text-sm font-semibold text-[var(--text-secondary)]">
                {isAr ? "ج.م / شهرياً" : "EGP / mo"}
              </span>
            </div>
          </div>
        </div>
      </section>

      {/* ================= BAND 6: CLEAN SPLIT FAQ ================= */}
      <section id="faq" className="py-20 px-4 sm:px-8 bg-[var(--bg-surface)]">
        <div className="max-w-6xl mx-auto grid grid-cols-1 lg:grid-cols-12 gap-10 items-start">
          <div className="lg:col-span-4 lg:sticky lg:top-24 space-y-4">
            <h2 className="font-display text-3xl font-bold tracking-tight">
              {isAr ? "الأسئلة الشائعة" : "Frequently asked questions"}
            </h2>
            <p className="text-sm text-[var(--text-secondary)] leading-relaxed">
              {isAr
                ? "إجابات مباشرة وشفافة حول الأمان، المسارين، وكيفية عمل سَنَد داخل شبكتك."
                : "Direct answers about security boundaries, our two tracks, and how Sanad integrates with your network."}
            </p>
            <div className="flex flex-wrap gap-2 pt-1">
              {[
                { id: "all" as const, ar: "الكل", en: "All" },
                { id: "company" as const, ar: "أصحاب الشركات", en: "Business Owners" },
                { id: "it" as const, ar: "شركات الـ IT", en: "IT & MSPs" },
                { id: "security" as const, ar: "الأمان", en: "Security" },
              ].map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => {
                    setFaqCat(tab.id);
                    setOpenFaqIdx(0);
                  }}
                  className={`px-3.5 py-1.5 rounded-lg text-xs font-bold cursor-pointer transition ${
                    faqCat === tab.id
                      ? "bg-[var(--lapis-600)] text-white"
                      : "bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  {isAr ? tab.ar : tab.en}
                </button>
              ))}
            </div>
          </div>

          <div className="lg:col-span-8 space-y-3">
            {filteredFaqs.map((item, idx) => {
              const isOpen = openFaqIdx === idx;
              return (
                <div
                  key={item.qEn}
                  className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/55 overflow-hidden transition"
                >
                  <button
                    type="button"
                    onClick={() => setOpenFaqIdx(isOpen ? -1 : idx)}
                    className="w-full px-5 py-4 flex items-center justify-between gap-4 text-start cursor-pointer hover:bg-[var(--bg-subtle)]/40 transition"
                  >
                    <span className="font-bold text-sm sm:text-[15px]">
                      {isAr ? item.qAr : item.qEn}
                    </span>
                    <ChevronDown
                      className={`w-4 h-4 text-[var(--lapis-600)] shrink-0 transition-transform duration-200 ${
                        isOpen ? "rotate-180" : ""
                      }`}
                    />
                  </button>
                  {isOpen && (
                    <div className="px-5 pb-5 pt-1 text-sm text-[var(--text-secondary)] leading-relaxed border-t border-[var(--border-subtle)]/60">
                      {isAr ? item.aAr : item.aEn}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* ================= BAND 7: CLEAN ARCHITECTURAL FOOTER ================= */}
      <footer className="bg-[var(--bg-canvas)] border-t border-[var(--border-subtle)] py-12 px-4 sm:px-8">
        <div className="max-w-7xl mx-auto flex flex-col md:flex-row items-start md:items-center justify-between gap-8">
          <div className="space-y-2.5">
            <SanadLogo size="md" lang={lang} showTagline />
            <p className="text-xs text-[var(--text-secondary)] max-w-md leading-relaxed">
              {isAr
                ? "منصة سَنَد — إدارة وتأمين شبكات الشركات بوضوح، سواء لفريقك الداخلي أو عبر شبكة شركاء IT معتمدين."
                : "Sanad — Cyber-first IT governance for Windows domains & firewalls, empowering in-house IT teams and vetted MSP partners."}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-5 text-xs font-semibold text-[var(--text-secondary)]">
            <Link
              href="/partners/request"
              className="hover:text-[var(--copper-600)] transition"
            >
              {isAr ? "اطلب شريك IT معتمد" : "Request Partner"}
            </Link>
            <Link
              href="/partners/apply"
              className="hover:text-[var(--lapis-600)] transition"
            >
              {isAr ? "انضم كشريك IT" : "Partner Apply"}
            </Link>
            <Link
              href="/t/nile-trading/today"
              className="hover:text-[var(--lapis-600)] transition"
            >
              {isAr ? "لوحة التحكم" : "Console"}
            </Link>
            <Link
              href="/t/nile-trading/ceo"
              className="hover:text-[var(--lapis-600)] transition"
            >
              {isAr ? "بوابة الـ CEO" : "CEO Portal"}
            </Link>
            <Link
              href="/signin"
              className="hover:text-[var(--lapis-600)] transition"
            >
              {isAr ? "تسجيل الدخول" : "Sign In"}
            </Link>
          </div>
        </div>
      </footer>
    </div>
  );
}

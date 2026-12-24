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
  Menu,
  Moon,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Sparkles,
  Sun,
  Wrench,
  X,
} from "lucide-react";
import { SanadLogo, SanadMarkSvg } from "@/components/brand/SanadLogo";
import { StoryTheater } from "@/components/marketing/StoryTheater";
import { MotionReveal } from "@/components/ui/MotionReveal";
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
    aAr: "أولاً: بتختصر ساعات يومياً بأداة واحدة تجمع شجرة Active Directory، محرر سياسات Windows GPO الجاهزة والمخصّصة، الضم التلقائي للأجهزة، والفايروول متعدد الموردين. ثانياً: بتسجّل كشريك معتمد في شبكتنا لاستقبال ترشيحات شركات جديدة وتقديم تقارير A4 وبوابة CEO تقنع عميلك بالتجديد السنوي.",
    aEn: "First, you eliminate repetitive manual work using one unified console: ADUC directory tree, built-in and custom Windows GPO editor, zero-touch bulk domain join, and multi-vendor firewall auditing. Second, certified MSP partners receive vetted client introductions and deliver executive A4 reports that prove ROI every month.",
  },
  {
    cat: "security",
    qAr: "هل يحتاج سَنَد كلمات السر الرئيسية للسيرفرات أو حساب المدير الأعلى؟",
    qEn: "Does Sanad ever ask for master server passwords or top-level admin credentials?",
    aAr: "إطلاقاً. الفحص الأولي يعمل بصلاحية قراءة فقط ومحددة على الإدارات التي تختارها أنت، ولا يُنفَّذ أي تغيير حساس على شبكتك إلا بعد موافقتك الشخصية ببصمة جهازك (WebAuthn Passkey).",
    aEn: "Never. Initial telemetry runs with strictly read-only scoped access to departments you choose, and zero sensitive changes can run on your network without your personal hardware Passkey approval.",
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
  const [heroProtectedMode, setHeroProtectedMode] = useState(true);
  const [heroAutoPlay, setHeroAutoPlay] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [mobileTrackTab, setMobileTrackTab] = useState<"it" | "company">("it");
  const [pricingTrack, setPricingTrack] = useState<"company" | "it">("company");
  const [faqCat, setFaqCat] = useState<"all" | "company" | "it" | "security">("all");
  const [openFaqIdx, setOpenFaqIdx] = useState<number>(0);
  const [empCount, setEmpCount] = useState<number>(75);

  useEffect(() => {
    if (!heroAutoPlay) return;
    const timer = window.setTimeout(() => {
      setHeroProtectedMode(true);
      setHeroAutoPlay(false);
    }, 2400);
    return () => window.clearTimeout(timer);
  }, [heroAutoPlay]);

  const navItems = [
    { href: "#story-theater", label: isAr ? "القصة التفاعلية" : "Interactive Story" },
    { href: "#two-paths", label: isAr ? "المساران" : "Two Tracks" },
    { href: "#capabilities", label: isAr ? "قدرات المنصة" : "Capabilities" },
    { href: "#pricing", label: isAr ? "الباقات" : "Pricing" },
    { href: "#faq", label: isAr ? "الأسئلة الشائعة" : "FAQ" },
  ];

  const filteredFaqs = FAQS.filter((f) => faqCat === "all" || f.cat === faqCat);
  const estimatedMonthlyEgp = Math.round(3200 + empCount * 26);

  return (
    <div className="min-h-screen bg-[var(--bg-canvas)] text-[var(--text-primary)] overflow-x-clip selection:bg-[var(--lapis-600)] selection:text-white">
      {/* ================= ADAPTIVE HEADER (MOBILE 56px • TABLET FULL BAR • DESKTOP FLOATING PILL NAV) ================= */}
      <header className="sticky top-0 z-40 h-14 md:h-16 backdrop-blur-xl bg-[var(--bg-surface)]/92 border-b border-[var(--border-subtle)]/90 transition-colors">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-full flex items-center justify-between gap-2.5 md:gap-4">
          {/* Zone 1: Brand Wordmark */}
          <Link href="/" className="focus:outline-none shrink-0" aria-label={isAr ? "سَنَد — الصفحة الرئيسية" : "Sanad Home"}>
            <span className="md:hidden">
              <SanadLogo size="sm" lang={lang} />
            </span>
            <span className="hidden md:inline-flex">
              <SanadLogo size="md" lang={lang} />
            </span>
          </Link>

          {/* Zone 2: Tablet & Desktop Single-Line Navigation (Visible from md: 768px!) */}
          <nav
            aria-label={isAr ? "التنقل الرئيسي" : "Main navigation"}
            className="hidden md:flex items-center gap-0.5 lg:gap-1 bg-[var(--bg-canvas)]/80 border border-[var(--border-subtle)] rounded-xl p-1"
          >
            {navItems.map((item, idx) => (
              <a
                key={item.href}
                href={item.href}
                className={`${idx === 4 ? "hidden lg:inline-flex" : "inline-flex"} px-2.5 lg:px-3.5 py-1.5 rounded-lg text-xs font-semibold text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-surface)] whitespace-nowrap transition-colors`}
              >
                {item.label}
              </a>
            ))}
          </nav>

          {/* Zone 3: Clean Utilities + Actions */}
          <div className="flex items-center gap-2 shrink-0">
            {/* Mobile-only ultra-clean language toggle (theme lives in drawer to keep 390px header airy) */}
            <button
              type="button"
              onClick={() => setLang(isAr ? "en" : "ar")}
              aria-label={isAr ? "Switch to English" : "التبديل إلى العربية"}
              className="md:hidden inline-flex items-center justify-center gap-1 px-3 min-h-[40px] rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs font-bold text-[var(--text-primary)] cursor-pointer"
            >
              <Globe className="w-3.5 h-3.5 text-[var(--lapis-600)]" />
              <span>{isAr ? "EN" : "عربي"}</span>
            </button>

            {/* Tablet & Desktop Language + Theme Switcher */}
            <div className="hidden md:inline-flex items-center rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-0.5">
              <button
                type="button"
                onClick={() => setLang(isAr ? "en" : "ar")}
                aria-label={isAr ? "Switch to English" : "التبديل إلى العربية"}
                className="inline-flex items-center gap-1.5 px-2.5 min-h-[36px] rounded-lg hover:bg-[var(--bg-surface)] text-xs font-bold text-[var(--text-primary)] transition-colors cursor-pointer"
              >
                <Globe className="w-3.5 h-3.5 text-[var(--lapis-600)]" />
                <span>{isAr ? "EN" : "عربي"}</span>
              </button>
              <span className="w-px h-4 bg-[var(--border-subtle)]" aria-hidden="true" />
              <button
                type="button"
                onClick={() => setTheme(theme === "light" ? "dark" : "light")}
                aria-label={isAr ? "تبديل المظهر" : "Toggle theme"}
                className="inline-flex items-center justify-center w-9 min-h-[36px] rounded-lg hover:bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--lapis-600)] transition-colors cursor-pointer"
              >
                {theme === "light" ? <Moon className="w-4 h-4" /> : <Sun className="w-4 h-4" />}
              </button>
            </div>

            <Link
              href="/signin"
              className="hidden md:inline-flex items-center px-3 lg:px-3.5 min-h-[40px] rounded-xl text-xs font-bold text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-subtle)]/75 whitespace-nowrap transition-colors"
            >
              {isAr ? "تسجيل الدخول" : "Sign In"}
            </Link>

            <Link
              href="/t/nile-trading/today"
              className="hidden md:inline-flex items-center gap-1.5 px-3.5 lg:px-4 min-h-[40px] rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold whitespace-nowrap shadow-sm transition-transform active:scale-[0.98]"
            >
              <span>{isAr ? "جرّب المنصة" : "Try Console"}</span>
              <ArrowIcon className="w-3.5 h-3.5" />
            </Link>

            {/* Mobile Hamburger Menu Button (< md only; Tablet gets full bar!) */}
            <button
              type="button"
              onClick={() => setMobileMenuOpen((v) => !v)}
              aria-label={mobileMenuOpen ? (isAr ? "إغلاق القائمة" : "Close menu") : (isAr ? "فتح القائمة" : "Open menu")}
              aria-expanded={mobileMenuOpen}
              className="md:hidden inline-flex items-center justify-center w-10 h-10 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-[var(--text-primary)] hover:border-[var(--lapis-500)] transition-colors cursor-pointer"
            >
              {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
            </button>
          </div>
        </div>

        {/* Mobile Slide-Down Navigation Sheet */}
        {mobileMenuOpen && (
          <div className="md:hidden border-b border-[var(--border-subtle)] bg-[var(--bg-surface)]/98 backdrop-blur-xl shadow-2xl animate-fade-up">
            <div className="max-w-7xl mx-auto px-4 py-4 space-y-3">
              <nav className="grid grid-cols-1 gap-1" aria-label={isAr ? "قائمة الجوال" : "Mobile navigation"}>
                {navItems.map((item) => (
                  <a
                    key={item.href}
                    href={item.href}
                    onClick={() => setMobileMenuOpen(false)}
                    className="flex items-center justify-between px-3.5 min-h-[44px] rounded-xl text-sm font-semibold text-[var(--text-primary)] hover:bg-[var(--bg-subtle)] transition-colors"
                  >
                    <span>{item.label}</span>
                    <ArrowIcon className="w-4 h-4 text-[var(--text-muted)]" />
                  </a>
                ))}
              </nav>

              <div className="flex items-center justify-between px-3.5 py-2 rounded-xl bg-[var(--bg-canvas)] border border-[var(--border-subtle)]">
                <span className="text-xs font-bold text-[var(--text-secondary)]">
                  {isAr ? "المظهر (ليلي / نهاري)" : "Appearance"}
                </span>
                <button
                  type="button"
                  onClick={() => setTheme(theme === "light" ? "dark" : "light")}
                  className="inline-flex items-center gap-1.5 px-3 min-h-[36px] rounded-lg bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-xs font-bold text-[var(--text-primary)] cursor-pointer"
                >
                  {theme === "light" ? <Moon className="w-3.5 h-3.5" /> : <Sun className="w-3.5 h-3.5" />}
                  <span>{theme === "light" ? (isAr ? "ليلي" : "Dark") : isAr ? "نهاري" : "Light"}</span>
                </button>
              </div>

              <div className="pt-2 border-t border-[var(--border-subtle)] grid grid-cols-2 gap-2.5">
                <Link
                  href="/signin"
                  onClick={() => setMobileMenuOpen(false)}
                  className="inline-flex items-center justify-center min-h-[44px] px-4 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] text-sm font-bold text-[var(--text-primary)]"
                >
                  {isAr ? "تسجيل الدخول" : "Sign In"}
                </Link>
                <Link
                  href="/t/nile-trading/today"
                  onClick={() => setMobileMenuOpen(false)}
                  className="inline-flex items-center justify-center gap-1.5 min-h-[44px] px-4 rounded-xl bg-[var(--lapis-600)] text-white text-sm font-bold shadow-sm"
                >
                  <span>{isAr ? "جرّب المنصة" : "Try Console"}</span>
                  <ArrowIcon className="w-4 h-4" />
                </Link>
              </div>
            </div>
          </div>
        )}
      </header>

      {/* ================= BAND 1: ELEVATED ARCHITECTURAL HERO ================= */}
      <section className="relative bg-[var(--bg-canvas)] border-b border-[var(--border-subtle)] overflow-hidden">
        {/* Layered Architectural Depth Backdrop (No flat white void!) */}
        <div className="pointer-events-none absolute inset-0 bg-girih-light opacity-90" />
        <div
          className="pointer-events-none absolute -top-36 start-[-8%] w-[640px] h-[440px] rounded-full opacity-35 blur-3xl"
          style={{
            background:
              "radial-gradient(ellipse at center, rgba(36,64,201,0.32) 0%, rgba(36,64,201,0.08) 52%, transparent 74%)",
          }}
        />
        <div
          className="pointer-events-none absolute -bottom-28 end-[-6%] w-[520px] h-[380px] rounded-full opacity-25 blur-3xl"
          style={{
            background:
              "radial-gradient(ellipse at center, rgba(194,100,58,0.28) 0%, rgba(26,158,111,0.12) 55%, transparent 78%)",
          }}
        />

        <div className="relative max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 pt-5 pb-8 md:pt-10 md:pb-14 lg:pt-14 lg:pb-18">
          {/* True Adaptive Grid: Compact Mobile App Hero (< md) -> Balanced 2-Col Tablet Split (md:) -> Full Desktop Split (lg:) */}
          <div className="grid grid-cols-1 md:grid-cols-12 gap-6 md:gap-7 lg:gap-10 items-center">
            {/* Start Column: Persona Switcher + Clear Executive Typography + Actions (Immediate LCP paint!) */}
            <MotionReveal immediate className="md:col-span-6 space-y-4 md:space-y-5 lg:space-y-6">
              {/* Quiet Single-Line Eyebrow (Short on mobile so it NEVER wraps onto 2 awkward lines) */}
              <div className="flex items-center gap-2 text-xs font-bold text-[var(--lapis-600)]">
                <ShieldCheck className="w-4 h-4 shrink-0" />
                <span className="lg:hidden truncate">
                  {isAr
                    ? "أمان شبكات الشركات ببصمة جهازك"
                    : "Enterprise Network Security • Passkey Protected"}
                </span>
                <span className="hidden lg:inline">
                  {isAr
                    ? "مركز قيادة وأمان شبكات الشركات • موافقة ببصمة جهازك قبل أي تعديل"
                    : "Enterprise Network Command & Security • Hardware Passkey Protected"}
                </span>
              </div>

              {/* Signature Dual-Persona Switcher: Sleek 1-Row Horizontal Segmented Pill on Mobile & Tablet, Rich Subtitle Bar on Desktop */}
              <div
                role="tablist"
                aria-label={isAr ? "اختر دورك" : "Choose your role"}
                className="grid grid-cols-2 gap-1.5 p-1 rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] shadow-sm max-w-xl"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={audience === "company"}
                  onClick={() => {
                    setAudience("company");
                    setPricingTrack("company");
                    setMobileTrackTab("company");
                  }}
                  className={`flex items-center justify-center lg:justify-start gap-2 lg:gap-3 px-2.5 lg:px-4 py-2.5 lg:py-3 min-h-[44px] lg:min-h-[54px] rounded-xl text-center lg:text-start transition-all cursor-pointer ${
                    audience === "company"
                      ? "bg-[var(--lapis-600)] text-white shadow-sm"
                      : "text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  <span
                    className={`hidden sm:flex w-8 h-8 lg:w-9 lg:h-9 rounded-lg items-center justify-center shrink-0 ${
                      audience === "company"
                        ? "bg-white/18 text-white"
                        : "bg-[var(--lapis-50)] text-[var(--lapis-600)]"
                    }`}
                  >
                    <Building2 className="w-4 h-4" />
                  </span>
                  <span className="min-w-0">
                    <span className="block text-xs lg:text-[13px] font-bold leading-snug truncate">
                      {isAr ? "صاحب شركة / مدير" : "Business Owner"}
                    </span>
                    <span
                      className={`hidden lg:block text-[11px] truncate mt-0.5 ${
                        audience === "company" ? "text-white/80" : "text-[var(--text-muted)]"
                      }`}
                    >
                      {isAr ? "رؤية واضحة وبصمة موافقة لك" : "Clear visibility & sign-off"}
                    </span>
                  </span>
                </button>

                <button
                  type="button"
                  role="tab"
                  aria-selected={audience === "it"}
                  onClick={() => {
                    setAudience("it");
                    setPricingTrack("it");
                    setMobileTrackTab("it");
                  }}
                  className={`flex items-center justify-center lg:justify-start gap-2 lg:gap-3 px-2.5 lg:px-4 py-2.5 lg:py-3 min-h-[44px] lg:min-h-[54px] rounded-xl text-center lg:text-start transition-all cursor-pointer ${
                    audience === "it"
                      ? "bg-[var(--copper-500)] text-white shadow-sm"
                      : "text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  <span
                    className={`hidden sm:flex w-8 h-8 lg:w-9 lg:h-9 rounded-lg items-center justify-center shrink-0 ${
                      audience === "it"
                        ? "bg-white/18 text-white"
                        : "bg-[var(--copper-100)] text-[var(--copper-600)]"
                    }`}
                  >
                    <Wrench className="w-4 h-4" />
                  </span>
                  <span className="min-w-0">
                    <span className="block text-xs lg:text-[13px] font-bold leading-snug truncate">
                      {isAr ? "شركة أو مهندس IT" : "IT Team / MSP"}
                    </span>
                    <span
                      className={`hidden lg:block text-[11px] truncate mt-0.5 ${
                        audience === "it" ? "text-white/80" : "text-[var(--text-muted)]"
                      }`}
                    >
                      {isAr ? "أتمتة الدومين، GPO والفايروول" : "AD, GPO & firewall automation"}
                    </span>
                  </span>
                </button>
              </div>

              {/* Audience-Specific Headline & Copy (Clean Arabic Cairo line-height, concise on mobile!) */}
              <div className="min-h-[124px] md:min-h-[168px] flex flex-col justify-center">
                {audience === "company" ? (
                  <div key="company-copy" className="space-y-3 md:space-y-4 animate-fade-up">
                    <h1
                      className="font-display font-extrabold text-[1.75rem] sm:text-[2.15rem] md:text-[2.25rem] lg:text-[3.1rem] leading-[1.32] text-balance"
                    >
                      {isAr ? (
                        <>
                          تحكّم كامل في أمان شبكتك —{" "}
                          <span className="text-[var(--lapis-600)]">
                            سواء عندك فريق IT أو لأ.
                          </span>
                        </>
                      ) : (
                        <>
                          Total clarity over your network —{" "}
                          <span className="text-[var(--lapis-600)]">
                            with or without an IT team.
                          </span>
                        </>
                      )}
                    </h1>
                    <p className="text-[13.5px] sm:text-sm lg:text-base text-[var(--text-secondary)] leading-relaxed max-w-xl">
                      <span className="md:hidden">
                        {isAr
                          ? "رؤية واضحة وتقارير فورية لفريقك، أو شريك IT معتمد يدير شبكتك تحت إشرافك وبصمتك."
                          : "Clear visibility for your IT engineer, or a vetted Certified IT Partner operating under your Passkey."}
                      </span>
                      <span className="hidden md:inline">
                        {isAr
                          ? "لو عندك مهندس IT، سَنَد بيديه أقوى أداة إدارة وبيديك رؤية وتقارير واضحة بدون تعقيد. ولو ما عندكش قسم IT، بنرشّحلك شركة IT معتمدة تديرلك السيرفرات والأجهزة على نفس المنصة تحت إشرافك وبصمتك."
                          : "Have an in-house IT engineer? Sanad gives them precision automation while giving you clear executive visibility. No IT department? We connect you with a vetted Certified IT Partner operating under your hardware Passkey approval."}
                      </span>
                    </p>
                  </div>
                ) : (
                  <div key="it-copy" className="space-y-3 md:space-y-4 animate-fade-up">
                    <h1
                      className="font-display font-extrabold text-[1.75rem] sm:text-[2.15rem] md:text-[2.25rem] lg:text-[3.1rem] leading-[1.32] text-balance"
                    >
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
                    <p className="text-[13.5px] sm:text-sm lg:text-base text-[var(--text-secondary)] leading-relaxed max-w-xl">
                      <span className="md:hidden">
                        {isAr
                          ? "شجرة Active Directory، سياسات GPO، ضم الأجهزة عن بُعد، والفايروول في لوحة واحدة سريعة."
                          : "ADUC tree, custom GPOs, remote domain join, and multi-vendor firewalls in one fast console."}
                      </span>
                      <span className="hidden md:inline">
                        {isAr
                          ? "شجرة Active Directory كاملة، سياسات Windows GPO جاهزة ومخصّصة بـ PowerShell، ضم الأجهزة للدومين عن بُعد، فحص الفايروول متعدد الموردين، وتقارير A4 رسمية تثبت قيمة شغلك لكل عميل."
                          : "Full ADUC tree, built-in and custom PowerShell Windows GPO policies, remote bulk domain join, multi-vendor firewall conflict analysis, and crisp A4 executive reports that prove your monthly value."}
                      </span>
                    </p>
                  </div>
                )}
              </div>

              {/* Adaptive CTAs: Compact Paired Row on Mobile, Full Comfort on Tablet & Desktop */}
              <div className="grid grid-cols-1 sm:flex sm:flex-wrap items-stretch sm:items-center gap-2.5 md:gap-3 pt-1">
                {audience === "company" ? (
                  <>
                    <Link
                      href="/signup?role=company"
                      className="inline-flex items-center justify-center gap-2 px-5 lg:px-6 min-h-[46px] lg:min-h-[48px] rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white font-bold text-sm shadow-md transition-transform active:scale-[0.98]"
                    >
                      <span>{isAr ? "ابدأ حساب شركتك الآن" : "Start Company Account"}</span>
                      <ArrowIcon className="w-4 h-4" />
                    </Link>
                    <Link
                      href="/partners/request"
                      className="inline-flex items-center justify-center gap-2 px-4 lg:px-5 min-h-[44px] lg:min-h-[48px] rounded-xl bg-[var(--bg-surface)] border border-[var(--border-strong)] hover:border-[var(--copper-500)] text-[var(--text-primary)] hover:text-[var(--copper-600)] font-bold text-xs sm:text-sm transition-colors"
                    >
                      <Handshake className="w-4 h-4 text-[var(--copper-500)] shrink-0" />
                      <span>
                        {isAr ? "اطلب شريك IT معتمد" : "Request Certified Partner"}
                      </span>
                    </Link>
                  </>
                ) : (
                  <>
                    <Link
                      href="/t/nile-trading/today"
                      className="inline-flex items-center justify-center gap-2 px-5 lg:px-6 min-h-[46px] lg:min-h-[48px] rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white font-bold text-sm shadow-md transition-transform active:scale-[0.98]"
                    >
                      <span>{isAr ? "جرّب لوحة مهندس الـ IT" : "Open IT Admin Console"}</span>
                      <ArrowIcon className="w-4 h-4" />
                    </Link>
                    <Link
                      href="/partners/apply"
                      className="inline-flex items-center justify-center gap-2 px-4 lg:px-5 min-h-[44px] lg:min-h-[48px] rounded-xl bg-[var(--bg-surface)] border border-[var(--border-strong)] hover:border-[var(--lapis-600)] text-[var(--text-primary)] hover:text-[var(--lapis-600)] font-bold text-xs sm:text-sm transition-colors"
                    >
                      <Handshake className="w-4 h-4 text-[var(--lapis-600)] shrink-0" />
                      <span>
                        {isAr ? "انضم كشريك IT معتمد" : "Apply as Certified MSP"}
                      </span>
                    </Link>
                  </>
                )}
              </div>

              {/* Plain-Language Human Trust Strip (Hidden on narrow 390px phone to keep fold crisp & uncluttered; visible md+) */}
              <div className="hidden md:flex flex-wrap items-center gap-x-4 lg:gap-x-5 gap-y-2 pt-1 text-xs text-[var(--text-secondary)] font-medium">
                <span className="inline-flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-[var(--secure)] shrink-0" />
                  <span>{isAr ? "بدون مشاركة كلمات السر الرئيسية" : "No master passwords shared"}</span>
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-[var(--secure)] shrink-0" />
                  <span>{isAr ? "إعداد وتقييم خلال 15 دقيقة" : "15-minute read-only setup"}</span>
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-[var(--secure)] shrink-0" />
                  <span>{isAr ? "تراجع فوري بضغطة واحدة" : "1-click encrypted rollback"}</span>
                </span>
              </div>
            </MotionReveal>

            {/* End Column: Mobile-Native Compact Card (< md) + Full Night-Lapis Live Console (md+ Tablet & Desktop) */}
            <MotionReveal immediate className="md:col-span-6">
              {/* MOBILE-NATIVE COMPACT PROTECTION WIDGET (< 768px — tight 2x2 grid instead of 4 tall stacked boxes!) */}
              <div className="md:hidden rounded-2xl bg-gradient-to-br from-[#121A42] via-[#0F1536] to-[#0A0E24] text-white border border-white/15 shadow-xl overflow-hidden">
                <div className="px-4 py-3 border-b border-white/10 flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span
                      className={`font-display text-2xl font-extrabold tabular-nums ${
                        heroProtectedMode ? "text-[#5CE6B5]" : "text-[#FF7A9C]"
                      }`}
                    >
                      {heroProtectedMode ? "94%" : "40%"}
                    </span>
                    <div className="min-w-0">
                      <div className="text-xs font-bold truncate">
                        {heroProtectedMode
                          ? isAr ? "حماية سَنَد مفعّلة" : "Sanad Protected"
                          : isAr ? "شبكة بدون حماية" : "Unprotected"}
                      </div>
                      <div className="text-[10px] text-[#AEB6DC] truncate">
                        {heroProtectedMode
                          ? isAr ? "0 ثغرات حرجة" : "0 critical gaps"
                          : isAr ? "4 مخاطر مفتوحة" : "4 risks open"}
                      </div>
                    </div>
                  </div>
                  <div className="inline-flex p-0.5 rounded-xl bg-black/40 border border-white/10 shrink-0">
                    <button
                      type="button"
                      onClick={() => {
                        setHeroAutoPlay(false);
                        setHeroProtectedMode(false);
                      }}
                      className={`px-2.5 py-1.5 rounded-lg text-[11px] font-bold cursor-pointer ${
                        !heroProtectedMode ? "bg-[#C81E4A] text-white" : "text-[#AEB6DC]"
                      }`}
                    >
                      {isAr ? "بدون" : "Off"}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setHeroAutoPlay(false);
                        setHeroProtectedMode(true);
                      }}
                      className={`px-2.5 py-1.5 rounded-lg text-[11px] font-bold cursor-pointer ${
                        heroProtectedMode ? "bg-[#1A9E6F] text-white" : "text-[#AEB6DC]"
                      }`}
                    >
                      {isAr ? "مع سَنَد" : "On ✓"}
                    </button>
                  </div>
                </div>

                {/* Tight 2x2 Pillar Status Grid on Mobile */}
                <div className="p-3 grid grid-cols-2 gap-2">
                  {[
                    {
                      Icon: FolderTree,
                      tAr: "حسابات AD",
                      tEn: "Staff AD",
                      onAr: "المغادرون معزولون ✓",
                      onEn: "Leavers isolated ✓",
                      offAr: "حساب مفتوح 90 يوم",
                      offEn: "90-day stale user",
                    },
                    {
                      Icon: Sliders,
                      tAr: "سياسات GPO",
                      tEn: "GPO Locks",
                      onAr: "USB و CMD مقفول ✓",
                      onEn: "USB & CMD locked ✓",
                      offAr: "فلاشات غير مقيدة",
                      offEn: "Open USB access",
                    },
                    {
                      Icon: Flame,
                      tAr: "الفايروول",
                      tEn: "Firewall",
                      onAr: "المنافذ مغلقة ✓",
                      onEn: "Ports sealed ✓",
                      offAr: "RDP مكشوف للإنترنت",
                      offEn: "RDP exposed online",
                    },
                    {
                      Icon: HardDriveDownload,
                      tAr: "الباك أب",
                      tEn: "Backups",
                      onAr: "معزول + تقرير A4 ✓",
                      onEn: "Isolated + A4 ✓",
                      offAr: "متوقف منذ 5 أيام",
                      offEn: "Failed for 5 days",
                    },
                  ].map((item) => {
                    const Icon = item.Icon;
                    return (
                      <div
                        key={item.tEn}
                        className={`p-2.5 rounded-xl border ${
                          heroProtectedMode
                            ? "bg-white/[0.05] border-[#36D399]/25"
                            : "bg-[#C81E4A]/12 border-[#FF5C8A]/30"
                        }`}
                      >
                        <div className="flex items-center gap-1.5 mb-1">
                          <Icon
                            className={`w-3.5 h-3.5 shrink-0 ${
                              heroProtectedMode ? "text-[#5CE6B5]" : "text-[#FF85A6]"
                            }`}
                          />
                          <span className="text-[11px] font-bold text-white truncate">
                            {isAr ? item.tAr : item.tEn}
                          </span>
                        </div>
                        <div
                          className={`text-[10.5px] leading-snug ${
                            heroProtectedMode ? "text-[#C5F6E3]" : "text-[#FFC2D2]"
                          }`}
                        >
                          {heroProtectedMode
                            ? isAr ? item.onAr : item.onEn
                            : isAr ? item.offAr : item.offEn}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* TABLET & DESKTOP FULL ELEVATED NIGHT-LAPIS CONSOLE (md:block) */}
              <div
                className="hidden md:block relative rounded-3xl p-[1px] shadow-2xl transition-colors duration-500"
                style={{
                  background: heroProtectedMode
                    ? "linear-gradient(145deg, rgba(54,211,153,0.55) 0%, rgba(58,85,224,0.45) 55%, rgba(255,255,255,0.12) 100%)"
                    : "linear-gradient(145deg, rgba(255,92,138,0.65) 0%, rgba(228,87,46,0.45) 55%, rgba(255,255,255,0.12) 100%)",
                }}
              >
                <div className="rounded-[23px] bg-gradient-to-br from-[#121A42] via-[#0F1536] to-[#0A0E24] text-white overflow-hidden">
                  {/* Architectural Console Top Chrome */}
                  <div className="px-4 sm:px-5 py-3.5 border-b border-white/10 bg-white/[0.03] flex flex-wrap items-center justify-between gap-3">
                    <div className="flex items-center gap-3 min-w-0">
                      <div
                        className={`w-9 h-9 rounded-xl flex items-center justify-center shrink-0 transition-colors duration-300 ${
                          heroProtectedMode
                            ? "bg-[#1A9E6F]/25 border border-[#36D399]/40 text-[#86F5C8]"
                            : "bg-[#C81E4A]/25 border border-[#FF5C8A]/45 text-[#FF9EB5]"
                        }`}
                      >
                        {heroProtectedMode ? (
                          <SanadMarkSvg size={22} lightOnDark />
                        ) : (
                          <AlertTriangle className="w-4 h-4" />
                        )}
                      </div>
                      <div className="min-w-0">
                        <div className="text-xs sm:text-sm font-bold text-white truncate">
                          {heroProtectedMode
                            ? isAr
                              ? "شبكة محمية بالكامل — مع سَنَد"
                              : "Full Protection Active — With Sanad"
                            : isAr
                              ? "الشبكة التقليدية — بدون سَنَد"
                              : "Unmanaged Network — Without Sanad"}
                        </div>
                        <div className="text-[11px] text-[#AEB6DC] truncate">
                          {heroProtectedMode
                            ? isAr
                              ? "الثغرات مغلقة وموثقة ببصمة جهازك"
                              : "Critical exposures sealed under Passkey"
                            : isAr
                              ? "4 مخاطر صامتة تهدد استقرار الشركة"
                              : "4 silent risks currently exposed"}
                        </div>
                      </div>
                    </div>

                    {/* Interactive Comparison Switch */}
                    <div className="inline-flex p-1 rounded-xl bg-black/35 border border-white/10 shrink-0">
                      <button
                        type="button"
                        onClick={() => {
                          setHeroAutoPlay(false);
                          setHeroProtectedMode(false);
                        }}
                        className={`px-3 py-1.5 rounded-lg text-[11px] font-bold transition-colors cursor-pointer ${
                          !heroProtectedMode
                            ? "bg-[#C81E4A] text-white shadow-sm"
                            : "text-[#AEB6DC] hover:text-white"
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
                        className={`px-3 py-1.5 rounded-lg text-[11px] font-bold transition-colors cursor-pointer ${
                          heroProtectedMode
                            ? "bg-[#1A9E6F] text-white shadow-sm"
                            : "text-[#AEB6DC] hover:text-white"
                        }`}
                      >
                        {isAr ? "مع سَنَد ✓" : "With Sanad ✓"}
                      </button>
                    </div>
                  </div>

                  {/* Live Score Summary Strip inside Console */}
                  <div className="px-4 sm:px-5 pt-4 pb-2 flex items-center justify-between gap-4">
                    <div>
                      <div className="text-[11px] text-[#9EA7D1] font-medium">
                        {isAr ? "درجة أمان الشبكة الحقيقية" : "Live Network Security Score"}
                      </div>
                      <div className="flex items-baseline gap-2 mt-0.5">
                        <span
                          className={`font-display text-3xl font-bold tabular-nums transition-colors duration-300 ${
                            heroProtectedMode ? "text-[#5CE6B5]" : "text-[#FF7A9C]"
                          }`}
                        >
                          {heroProtectedMode ? "94%" : "40%"}
                        </span>
                        <span className="text-xs font-semibold text-[#C6CDEA]">
                          {heroProtectedMode
                            ? isAr
                              ? "حصانة عالية • 0 ثغرات حرجة"
                              : "High resilience • 0 critical gaps"
                            : isAr
                              ? "خطر مرتفع • 4 ثغرات حرجة"
                              : "High risk • 4 critical exposures"}
                        </span>
                      </div>
                    </div>

                    <div className="hidden lg:block w-36 h-2.5 rounded-full bg-white/10 overflow-hidden shrink-0">
                      <div
                        className="h-full rounded-full transition-all duration-500"
                        style={{
                          width: heroProtectedMode ? "94%" : "40%",
                          backgroundColor: heroProtectedMode ? "#36D399" : "#FF4D79",
                        }}
                      />
                    </div>
                  </div>

                  {/* 4-Pillar Status Grid (Fixed proportions for zero CLS) */}
                  <div className="p-4 sm:p-5 grid grid-cols-1 sm:grid-cols-2 gap-3">
                    {[
                      {
                        Icon: FolderTree,
                        titleAr: "حسابات الموظفين (AD)",
                        titleEn: "Staff Accounts (AD)",
                        onAr: "حسابات المغادرين معزولة تلقائياً",
                        onEn: "Leaver accounts isolated automatically",
                        offAr: "حساب موظف سابق مفتوح منذ 90 يوماً",
                        offEn: "Ex-employee account active 90 days",
                      },
                      {
                        Icon: Sliders,
                        titleAr: "سياسات الأجهزة (GPO)",
                        titleEn: "Device Policies (GPO)",
                        onAr: "الفلاشات والأوامر مقفولة بأمان",
                        onEn: "USB drives & admin shells locked",
                        offAr: "الموظفون يثبّتون برامج وفلاشات بحرية",
                        offEn: "Unrestricted USB drives & installs",
                      },
                      {
                        Icon: Flame,
                        titleAr: "الفايروول والشبكة",
                        titleEn: "Firewall & Network",
                        onAr: "المنافذ الخطرة مغلقة والرادار يقظ",
                        onEn: "Risky WAN ports closed & monitored",
                        offAr: "منفذ التحكم عن بُعد مكشوف للإنترنت",
                        offEn: "Remote desktop port exposed online",
                      },
                      {
                        Icon: HardDriveDownload,
                        titleAr: "النسخ الاحتياطي والتقارير",
                        titleEn: "Backups & Reports",
                        onAr: "نسخ احتياطي معزول + تقرير A4 شهري",
                        onEn: "Isolated backup + monthly A4 report",
                        offAr: "النسخ الاحتياطي متوقف منذ 5 أيام",
                        offEn: "Backup jobs silently failing 5 days",
                      },
                    ].map((tile) => {
                      const Icon = tile.Icon;
                      return (
                        <div
                          key={tile.titleEn}
                          className={`p-3.5 rounded-2xl border transition-colors duration-300 space-y-2 ${
                            heroProtectedMode
                              ? "bg-white/[0.045] border-[#36D399]/25"
                              : "bg-[#C81E4A]/[0.09] border-[#FF5C8A]/30"
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <div
                              className={`w-8 h-8 rounded-lg flex items-center justify-center ${
                                heroProtectedMode
                                  ? "bg-[#1A9E6F]/25 text-[#86F5C8]"
                                  : "bg-[#C81E4A]/25 text-[#FF9EB5]"
                              }`}
                            >
                              <Icon className="w-4 h-4" />
                            </div>
                            <span
                              className={`text-[11px] font-bold ${
                                heroProtectedMode ? "text-[#5CE6B5]" : "text-[#FF85A6]"
                              }`}
                            >
                              {heroProtectedMode
                                ? isAr
                                  ? "مؤمّن ✓"
                                  : "Secured ✓"
                                : isAr
                                  ? "مكشوف ✗"
                                  : "Exposed ✗"}
                            </span>
                          </div>
                          <div className="font-bold text-xs text-white">
                            {isAr ? tile.titleAr : tile.titleEn}
                          </div>
                          <div
                            className={`text-[11px] leading-snug ${
                              heroProtectedMode ? "text-[#C5F6E3]" : "text-[#FFC2D2]"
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

                  {/* Console Footer Action Strip */}
                  <div className="px-4 sm:px-5 py-3 bg-black/25 border-t border-white/10 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                    <span className="inline-flex items-center gap-1.5 text-[#C6CDEA] font-medium">
                      <Lock
                        className={`w-3.5 h-3.5 shrink-0 ${
                          heroProtectedMode ? "text-[#5CE6B5]" : "text-[#FF85A6]"
                        }`}
                      />
                      <span>
                        {heroProtectedMode
                          ? isAr
                            ? "أقفال البصمة وسجل التدقيق مفعّلان"
                            : "Passkey locks & tamper-proof audit active"
                          : isAr
                            ? "اضغط للمقارنة مع وضع الحماية الكاملة"
                            : "Toggle to compare Sanad full protection"}
                      </span>
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        setHeroAutoPlay(false);
                        setHeroProtectedMode((v) => !v);
                      }}
                      className="inline-flex items-center gap-1.5 text-[#FFB494] hover:text-white font-bold transition-colors cursor-pointer"
                    >
                      <RotateCcw className="w-3 h-3" />
                      <span>
                        {heroProtectedMode
                          ? isAr
                            ? "شاهد الوضع بدون سَنَد"
                            : "Preview Unprotected"
                          : isAr
                            ? "فعّل حماية سَنَد"
                            : "Enable Protection"}
                      </span>
                    </button>
                  </div>
                </div>
              </div>
            </MotionReveal>
          </div>

          {/* Crisp 4-Column Plain-Language Value Metrics (Compact 2x2 on mobile, 4-col on tablet & desktop!) */}
          <div className="mt-7 md:mt-12 pt-6 md:pt-8 border-t border-[var(--border-subtle)] grid grid-cols-2 md:grid-cols-4 gap-3 md:gap-5">
            {[
              {
                val: "0",
                shortAr: "كلمات سر رئيسية مطلوبة",
                shortEn: "Master Passwords Needed",
                labelAr: "كلمات سر رئيسية تُشارك معنا — صلاحيات محددة فقط",
                labelEn: "Master Passwords Shared — Scoped Access Only",
              },
              {
                val: "40+",
                shortAr: "سياسة Windows GPO",
                shortEn: "Windows GPO Policies",
                labelAr: "سياسة أمان جاهزة ومخصّصة لأجهزة Windows",
                labelEn: "Built-In & Custom Windows Security Policies",
              },
              {
                val: "6",
                shortAr: "أنظمة فايروول مدعومة",
                shortEn: "Firewall Vendors Unified",
                labelAr: "أنظمة فايروول عالمية تُدار من شاشة واحدة",
                labelEn: "Global Firewall Vendors Managed in One Place",
              },
              {
                val: "100%",
                shortAr: "موافقة ببصمة يدك",
                shortEn: "Passkey Sign-Off",
                labelAr: "موافقة ببصمة يدك قبل تنفيذ أي تعديل حساس",
                labelEn: "Hardware Fingerprint Approval on Critical Changes",
              },
            ].map((stat) => (
              <div
                key={stat.labelEn}
                className="p-3 md:p-4 rounded-xl md:rounded-2xl bg-[var(--bg-surface)]/85 border border-[var(--border-subtle)] space-y-1"
              >
                <div className="font-display text-xl md:text-2xl lg:text-3xl font-extrabold text-[var(--lapis-600)] tabular-nums">
                  {stat.val}
                </div>
                <div className="text-[11px] md:text-xs text-[var(--text-secondary)] font-medium leading-snug">
                  <span className="md:hidden">{isAr ? stat.shortAr : stat.shortEn}</span>
                  <span className="hidden md:inline">{isAr ? stat.labelAr : stat.labelEn}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ================= BAND 2: INTERACTIVE STORY THEATER (PRESERVED + 100% BILINGUAL) ================= */}
      <MotionReveal>
        <StoryTheater lang={lang} />
      </MotionReveal>

      {/* ================= BAND 3: CLEAN LIGHT SPLIT-CANVAS TWO TRACKS ================= */}
      <section
        id="two-paths"
        className="py-16 lg:py-24 px-4 sm:px-6 lg:px-8 bg-[var(--bg-canvas)] border-y border-[var(--border-subtle)]"
      >
        <MotionReveal className="max-w-7xl mx-auto space-y-10 sm:space-y-12">
          <div className="flex flex-col md:flex-row md:items-end justify-between gap-5">
            <div className="space-y-2.5 max-w-2xl">
              <div className="inline-flex items-center gap-1.5 text-xs font-bold text-[var(--lapis-600)]">
                <Handshake className="w-4 h-4" />
                <span>
                  {isAr ? "نموذج مرن يناسب وضعك الحالي" : "Flexible Dual-Track Architecture"}
                </span>
              </div>
              <h2 className="font-display text-2xl sm:text-4xl font-bold tracking-tight text-balance">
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

          {/* Mobile-Only Interactive Track Switcher (eliminates stacking two 600px cards vertically on 390px phone!) */}
          <div className="md:hidden grid grid-cols-2 gap-1.5 p-1 rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)]">
            <button
              type="button"
              onClick={() => setMobileTrackTab("it")}
              className={`min-h-[44px] px-3 rounded-xl text-xs font-bold transition cursor-pointer ${
                mobileTrackTab === "it"
                  ? "bg-[var(--lapis-600)] text-white shadow-xs"
                  : "text-[var(--text-secondary)]"
              }`}
            >
              {isAr ? "01 • فريق / شركة IT" : "01 • IT Teams & MSP"}
            </button>
            <button
              type="button"
              onClick={() => setMobileTrackTab("company")}
              className={`min-h-[44px] px-3 rounded-xl text-xs font-bold transition cursor-pointer ${
                mobileTrackTab === "company"
                  ? "bg-[var(--copper-500)] text-white shadow-xs"
                  : "text-[var(--text-secondary)]"
              }`}
            >
              {isAr ? "02 • بدون قسم IT" : "02 • With Partner"}
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-5 lg:gap-6">
            {/* TRACK 01: IT Teams & MSPs */}
            <div
              className={`${
                mobileTrackTab === "it" ? "flex" : "hidden md:flex"
              } rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] hover:border-[var(--lapis-500)]/60 shadow-sm hover:shadow-md transition-all overflow-hidden flex-col justify-between`}
            >
              <div>
                <div className="h-1.5 w-full bg-[var(--lapis-600)]" />
                <div className="p-6 sm:p-8 space-y-5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-2 text-xs font-bold text-[var(--lapis-600)]">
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
                    <h3 className="font-display text-xl sm:text-2xl font-bold">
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
                          "محرر سياسات Windows GPO الجاهزة والمخصّصة عبر PowerShell",
                          "ضم عشرات الأجهزة للدومين عن بُعد بدون المرور على جهاز جهاز",
                          "إضافة أي فايروول (FortiGate، Sophos، Cisco، MikroTik، pfSense)",
                          "انضمام كشريك IT معتمد لاستقبال ترشيحات عملاء جدد وتقارير A4",
                        ]
                      : [
                          "Classic ADUC tree with drag-and-drop group & OU management",
                          "Built-in & custom PowerShell Windows GPO policy editor",
                          "Zero-touch remote bulk domain join for new workstations",
                          "Multi-vendor firewall onboarding (FortiGate, Sophos, Cisco, MikroTik, pfSense)",
                          "Certified MSP partner listing + crisp A4 client reports",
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

              <div className="px-6 sm:px-8 py-5 bg-[var(--bg-canvas)]/70 border-t border-[var(--border-subtle)] grid grid-cols-1 sm:grid-cols-2 gap-3">
                <Link
                  href="/signup?role=it"
                  className="inline-flex items-center justify-center min-h-[44px] px-4 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-center font-bold text-xs sm:text-sm transition"
                >
                  {isAr ? "ابدأ كفريق / مهندس IT" : "Start as IT Team"}
                </Link>
                <Link
                  href="/partners/apply"
                  className="inline-flex items-center justify-center min-h-[44px] px-4 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-strong)] hover:border-[var(--lapis-600)] text-[var(--text-primary)] text-center font-bold text-xs sm:text-sm transition"
                >
                  {isAr ? "انضم كشريك IT معتمد" : "Apply as Certified MSP"}
                </Link>
              </div>
            </div>

            {/* TRACK 02: Business Owners Without IT */}
            <div
              className={`${
                mobileTrackTab === "company" ? "flex" : "hidden md:flex"
              } rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] hover:border-[var(--copper-500)]/60 shadow-sm hover:shadow-md transition-all overflow-hidden flex-col justify-between`}
            >
              <div>
                <div className="h-1.5 w-full bg-[var(--copper-500)]" />
                <div className="p-6 sm:p-8 space-y-5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-2 text-xs font-bold text-[var(--copper-600)]">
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
                    <h3 className="font-display text-xl sm:text-2xl font-bold">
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

              <div className="px-6 sm:px-8 py-5 bg-[var(--bg-canvas)]/70 border-t border-[var(--border-subtle)] grid grid-cols-1 sm:grid-cols-2 gap-3">
                <Link
                  href="/partners/request"
                  className="inline-flex items-center justify-center min-h-[44px] px-4 rounded-xl bg-[var(--copper-500)] hover:bg-[var(--copper-600)] text-white text-center font-bold text-xs sm:text-sm transition"
                >
                  {isAr ? "اطلب شريك IT معتمد" : "Request Certified Partner"}
                </Link>
                <Link
                  href="/t/nile-trading/ceo"
                  className="inline-flex items-center justify-center min-h-[44px] px-4 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-strong)] hover:border-[var(--copper-500)] text-[var(--text-primary)] text-center font-bold text-xs sm:text-sm transition"
                >
                  {isAr ? "استعرض بوابة الـ CEO" : "View CEO Portal"}
                </Link>
              </div>
            </div>
          </div>

          {/* Responsive Comparison (Cards on mobile, Crisp Table on md+) */}
          <div className="rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] overflow-hidden">
            <div className="hidden md:block overflow-x-auto">
              <table className="w-full text-sm text-start">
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
                      aEn: "100% company-owned (strict tenant isolation)",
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

            {/* Mobile Compact Comparison Summary (2-col mini comparison — zero repetitive full-width stack) */}
            <div className="md:hidden divide-y divide-[var(--border-subtle)]">
              {[
                {
                  kAr: "التشغيل اليومي",
                  kEn: "Daily Operations",
                  aAr: "فريقك الداخلي",
                  aEn: "Your IT team",
                  bAr: "شريك IT معتمد",
                  bEn: "Certified Partner",
                },
                {
                  kAr: "ملكية الخزنة",
                  kEn: "Vault Ownership",
                  aAr: "100% لشركتك",
                  aEn: "100% yours",
                  bAr: "100% لشركتك",
                  bEn: "100% yours",
                },
                {
                  kAr: "قرار التعديل",
                  kEn: "Change Approval",
                  aAr: "بصمة WebAuthn",
                  aEn: "Passkey lock",
                  bAr: "بصمة المدير",
                  bEn: "CEO Passkey",
                },
              ].map((row) => (
                <div key={row.kEn} className="px-4 py-3 grid grid-cols-3 gap-2 items-center text-[11px]">
                  <span className="font-bold text-[var(--text-primary)]">{isAr ? row.kAr : row.kEn}</span>
                  <span className="text-[var(--lapis-600)] font-semibold text-center bg-[var(--lapis-50)] py-1 px-2 rounded-lg">
                    {isAr ? row.aAr : row.aEn}
                  </span>
                  <span className="text-[var(--copper-600)] font-semibold text-center bg-[var(--copper-100)]/60 py-1 px-2 rounded-lg">
                    {isAr ? row.bAr : row.bEn}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </MotionReveal>
      </section>

      {/* ================= BAND 4: PRECISION ASYMMETRIC BENTO CAPABILITIES ================= */}
      <section
        id="capabilities"
        className="py-16 lg:py-24 px-4 sm:px-6 lg:px-8 bg-[var(--bg-surface)] border-b border-[var(--border-subtle)]"
      >
        <MotionReveal className="max-w-7xl mx-auto space-y-10 sm:space-y-12">
          <div className="text-center max-w-2xl mx-auto space-y-3">
            <div className="inline-flex items-center gap-1.5 text-xs font-bold text-[var(--lapis-600)]">
              <Sparkles className="w-4 h-4" />
              <span>{isAr ? "قدرات تقنية مترابطة" : "Unified Engineering Control Plane"}</span>
            </div>
            <h2 className="font-display text-2xl sm:text-4xl font-bold tracking-tight text-balance">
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

          <div className="grid grid-cols-1 md:grid-cols-6 gap-5">
            {/* Wide Card 1 */}
            <div className="md:col-span-3 rounded-2xl p-6 sm:p-7 bg-[var(--bg-canvas)] border border-[var(--border-subtle)] hover:border-[var(--lapis-500)]/60 transition flex flex-col justify-between gap-6">
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="w-10 h-10 rounded-xl bg-[var(--lapis-600)] text-white flex items-center justify-center shrink-0">
                    <Bot className="w-5 h-5" />
                  </div>
                  <span className="text-[11px] font-bold text-[var(--lapis-600)]">
                    {isAr ? "01 • التوأم الرقمي والأثر الجانبي" : "01 • Digital Twin & Impact"}
                  </span>
                </div>
                <h3 className="font-display text-xl font-bold">
                  {isAr
                    ? "تحليل الثغرات والأثر الجانبي قبل أي تنفيذ"
                    : "Trace risks & blast radius before executing changes"}
                </h3>
                <p className="text-xs sm:text-sm text-[var(--text-secondary)] leading-relaxed">
                  {isAr
                    ? "يقيس المحرك أثر كل ثغرة بالأرقام، ويتأكد قبل أي تعديل أنه لن يوقف طابعة أو سيرفر شغّال، مع خطة تنفيذ آمنة وموقّعة بالبصمة."
                    : "Our deterministic engine weighs every vulnerability, checks active dependencies so nothing breaks in production, and prepares passkey-signed remediation."}
                </p>
              </div>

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
                    {isAr ? "قطع المسار ✓" : "Path Blocked ✓"}
                  </span>
                </div>
                <div className="flex items-center justify-between text-[11px] text-[var(--text-secondary)]">
                  <span>
                    {isAr ? "تخفيض احتمالية الاختراق بعد التطبيق:" : "Projected risk reduction:"}
                  </span>
                  <span className="font-bold text-[var(--secure)] tabular-nums">-82%</span>
                </div>
              </div>
            </div>

            {/* Wide Card 2 */}
            <div className="md:col-span-3 rounded-2xl p-6 sm:p-7 bg-[var(--bg-canvas)] border border-[var(--border-subtle)] hover:border-[var(--lapis-500)]/60 transition flex flex-col justify-between gap-6">
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="w-10 h-10 rounded-xl bg-[var(--lapis-600)] text-white flex items-center justify-center shrink-0">
                    <Sliders className="w-5 h-5" />
                  </div>
                  <span className="text-[11px] font-bold text-[var(--lapis-600)]">
                    {isAr ? "02 • الدليل وسياسات GPO" : "02 • ADUC & Custom GPOs"}
                  </span>
                </div>
                <h3 className="font-display text-xl font-bold">
                  {isAr
                    ? "إدارة شجرة الدليل وسياسات Windows بضغطة زر"
                    : "Visual ADUC directory & custom Windows GPO editor"}
                </h3>
                <p className="text-xs sm:text-sm text-[var(--text-secondary)] leading-relaxed">
                  {isAr
                    ? "تصفح الـ OUs والمستخدمين والمجموعات بالسحب والإفلات، واقفل الفلاشات USB و CMD ولوحة التحكم، أو أنشئ سياسة PowerShell مخصّصة لأي قسم."
                    : "Manage OUs, users, and drag-and-drop groups effortlessly—enforce USB locks, CMD/Registry policies, or author custom PowerShell GPOs for any department."}
                </p>
              </div>

              <div className="p-4 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] flex flex-wrap gap-2 text-[11px] font-bold">
                {[
                  isAr ? "قفل فلاشات USB ✓" : "Block USB Storage ✓",
                  isAr ? "منع CMD / PowerShell ✓" : "Restrict CMD & PS ✓",
                  isAr ? "إغلاق لوحة التحكم ✓" : "Lock Control Panel ✓",
                  isAr ? "سياسات GPO مخصّصة ✓" : "Custom GPO Scripts ✓",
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
          </div>

          {/* Horizontal Touch Snap Carousel on Mobile (< md), 2-Col on Tablet, 4-Col on Desktop */}
          <div className="space-y-2">
            <div className="md:hidden flex items-center justify-between text-[11px] font-bold text-[var(--text-muted)] px-1">
              <span>{isAr ? "اسحب لاستعراض باقي الأدوات" : "Swipe to explore more tools"}</span>
              <span>← →</span>
            </div>
            <div className="flex md:grid md:grid-cols-2 lg:grid-cols-4 gap-3.5 md:gap-5 overflow-x-auto md:overflow-visible snap-x snap-mandatory pb-2 md:pb-0 -mx-4 px-4 md:mx-0 md:px-0 no-scrollbar">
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
                    className="w-[82vw] max-w-[300px] md:w-auto md:max-w-none shrink-0 snap-start rounded-2xl p-5 md:p-6 bg-[var(--bg-surface)] border border-[var(--border-subtle)] hover:border-[var(--lapis-500)]/60 hover:shadow-sm transition space-y-3"
                  >
                    <div className="flex items-center justify-between">
                      <div className="w-10 h-10 rounded-xl bg-[var(--lapis-50)] text-[var(--lapis-600)] flex items-center justify-center">
                        <Icon className="w-5 h-5" />
                      </div>
                      <span className="font-mono-tech text-[10px] font-bold text-[var(--text-muted)]">
                        {item.badge}
                      </span>
                    </div>
                    <h3 className="font-bold text-sm md:text-base">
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
        </MotionReveal>
      </section>

      {/* ================= BAND 5: CLEAN PRICING + EGP ESTIMATOR ================= */}
      <section
        id="pricing"
        className="py-16 lg:py-24 px-4 sm:px-6 lg:px-8 bg-[var(--bg-canvas)] border-b border-[var(--border-subtle)]"
      >
        <MotionReveal className="max-w-7xl mx-auto space-y-10">
          <div className="text-center max-w-2xl mx-auto space-y-4">
            <div className="inline-flex items-center gap-1.5 text-xs font-bold text-[var(--lapis-600)]">
              <Fingerprint className="w-4 h-4" />
              <span>{isAr ? "باقات واضحة بلا رسوم مخفية" : "Transparent Plans"}</span>
            </div>
            <h2 className="font-display text-2xl sm:text-4xl font-bold tracking-tight text-balance">
              {isAr ? "اختر الباقة المناسبة لمسارك." : "Simple plans tailored to your track."}
            </h2>

            <div className="inline-flex p-1 rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-subtle)] gap-1">
              <button
                type="button"
                onClick={() => setPricingTrack("company")}
                className={`px-4 min-h-[40px] rounded-lg text-xs font-bold transition cursor-pointer ${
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
                className={`px-4 min-h-[40px] rounded-lg text-xs font-bold transition cursor-pointer ${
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
            <div className="space-y-2">
              <div className="md:hidden flex items-center justify-between text-[11px] font-bold text-[var(--text-muted)] px-1">
                <span>{isAr ? "اسحب لمقارنة الباقات" : "Swipe to compare plans"}</span>
                <span>← →</span>
              </div>
              <div className="flex md:grid md:grid-cols-2 lg:grid-cols-3 gap-4 md:gap-6 overflow-x-auto md:overflow-visible snap-x snap-mandatory pt-4 pb-2 md:pt-0 md:pb-0 -mx-4 px-4 md:mx-0 md:px-0 no-scrollbar">
              {/* Plan 1 */}
              <div className="w-[84vw] max-w-[320px] md:w-auto md:max-w-none shrink-0 snap-center rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] p-6 sm:p-7 flex flex-col justify-between gap-6">
                <div className="space-y-4">
                  <div className="font-mono-tech text-xs font-bold text-[var(--text-muted)]">
                    {isAr ? "مجاني • تقييم مبدئي" : "FREE ASSESSMENT"}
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
                      <span>{isAr ? "تقييم الدومين والفايروول والباك أب" : "AD, firewall & backup risk review"}</span>
                    </li>
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[var(--secure)] shrink-0" />
                      <span>{isAr ? "تقرير A4 واضح للإدارة التنفيذية" : "Executive A4 summary report"}</span>
                    </li>
                  </ul>
                </div>
                <Link
                  href="/assessment"
                  className="inline-flex items-center justify-center w-full min-h-[46px] rounded-xl border border-[var(--border-strong)] hover:border-[var(--lapis-600)] text-center font-bold text-sm transition"
                >
                  {isAr ? "احجز تقييمك المجاني" : "Book Free Assessment"}
                </Link>
              </div>

              {/* Plan 2 */}
              <div className="w-[84vw] max-w-[320px] md:w-auto md:max-w-none shrink-0 snap-center rounded-2xl bg-[var(--bg-surface)] border-2 border-[var(--lapis-600)] shadow-md p-6 sm:p-7 flex flex-col justify-between gap-6 relative">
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
                      <span>{isAr ? "شجرة ADUC + سياسات GPO جاهزة ومخصّصة" : "ADUC Tree + Built-In & Custom GPOs"}</span>
                    </li>
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[var(--secure)] shrink-0" />
                      <span>{isAr ? "الفايروول متعدد الموردين + حارس الباك أب" : "Multi-Vendor Firewall + Backup Guardian"}</span>
                    </li>
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[var(--secure)] shrink-0" />
                      <span>{isAr ? "بصمة WebAuthn وخزنة إعدادات مشفرة" : "WebAuthn Passkey & AES-256 Config Vault"}</span>
                    </li>
                  </ul>
                </div>
                <Link
                  href="/signup?role=company"
                  className="inline-flex items-center justify-center w-full min-h-[46px] rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-center font-bold text-sm transition"
                >
                  {isAr ? "أنشئ مساحة عمل شركتك" : "Create Company Workspace"}
                </Link>
              </div>

              {/* Plan 3 */}
              <div className="w-[84vw] max-w-[320px] md:w-auto md:max-w-none md:col-span-2 lg:col-span-1 shrink-0 snap-center rounded-2xl bg-[var(--bg-surface)] border-2 border-[var(--copper-500)]/60 p-6 sm:p-7 flex flex-col justify-between gap-6 relative">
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
                      <span>{isAr ? "ترشيح شريك IT معتمد حسب قطاعك ومنطقتك" : "Matched Certified IT Partner by region & industry"}</span>
                    </li>
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[var(--copper-500)] shrink-0" />
                      <span>{isAr ? "إعداداتك وخزنة الطوارئ باسم شركتك دائماً" : "100% client-owned Vault & hardware sign-off"}</span>
                    </li>
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[var(--copper-500)] shrink-0" />
                      <span>{isAr ? "بوابة CEO + تقارير A4 شهرية مختومة" : "Calm CEO Portal + signed monthly A4 reports"}</span>
                    </li>
                  </ul>
                </div>
                <Link
                  href="/partners/request"
                  className="inline-flex items-center justify-center w-full min-h-[46px] rounded-xl bg-[var(--copper-500)] hover:bg-[var(--copper-600)] text-white text-center font-bold text-sm transition"
                >
                  {isAr ? "اطلب شريك IT معتمد" : "Request Certified Partner"}
                </Link>
              </div>
              </div>
            </div>
          ) : (
            <div className="space-y-2">
              <div className="md:hidden flex items-center justify-between text-[11px] font-bold text-[var(--text-muted)] px-1">
                <span>{isAr ? "اسحب لمقارنة الباقات" : "Swipe to compare plans"}</span>
                <span>← →</span>
              </div>
              <div className="flex md:grid md:grid-cols-2 gap-4 md:gap-6 max-w-4xl mx-auto overflow-x-auto md:overflow-visible snap-x snap-mandatory pb-2 md:pb-0 -mx-4 px-4 md:mx-auto md:px-0 no-scrollbar">
                <div className="w-[84vw] max-w-[320px] md:w-auto md:max-w-none shrink-0 snap-center rounded-2xl bg-[var(--bg-surface)] border-2 border-[var(--lapis-600)] p-6 sm:p-7 flex flex-col justify-between gap-6">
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
                      <span>{isAr ? "شجرة ADUC + محرر GPO + الضم التلقائي" : "ADUC Tree + Custom GPOs + Remote Domain Join"}</span>
                    </li>
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[var(--secure)] shrink-0" />
                      <span>{isAr ? "الفايروول متعدد الموردين + رادار الشبكة" : "Multi-Vendor Firewalls + Network Radar"}</span>
                    </li>
                  </ul>
                </div>
                <Link
                  href="/signup?role=it"
                  className="inline-flex items-center justify-center w-full min-h-[46px] rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-center font-bold text-sm transition"
                >
                  {isAr ? "ابدأ حسابك كمهندس IT" : "Start as IT Admin"}
                </Link>
              </div>

              <div className="w-[84vw] max-w-[320px] md:w-auto md:max-w-none shrink-0 snap-center rounded-2xl bg-[var(--bg-surface)] border-2 border-[var(--copper-500)] p-6 sm:p-7 flex flex-col justify-between gap-6">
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
                      : "Manage clients with strict isolation, deliver white-label reports, and receive vetted referrals."}
                  </p>
                  <ul className="space-y-2.5 text-xs sm:text-sm text-[var(--text-secondary)] pt-4 border-t border-[var(--border-subtle)]">
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[var(--copper-500)] shrink-0" />
                      <span>{isAr ? "إدراج شركتك ضمن شبكة الشركاء المعتمدين" : "Listed inside Sanad Certified Partner Network"}</span>
                    </li>
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[var(--copper-500)] shrink-0" />
                      <span>{isAr ? "عزل كامل لكل عميل + تقارير A4 بشعارك" : "Strict per-tenant isolation + white-label A4 reports"}</span>
                    </li>
                  </ul>
                </div>
                <Link
                  href="/partners/apply"
                  className="inline-flex items-center justify-center w-full min-h-[46px] rounded-xl bg-[var(--copper-500)] hover:bg-[var(--copper-600)] text-white text-center font-bold text-sm transition"
                >
                  {isAr ? "قدّم طلب الانضمام كشريك معتمد" : "Apply as Certified Partner"}
                </Link>
              </div>
            </div>
            </div>
          )}

          {/* Clean Inline Monthly Estimator */}
          <div className="rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] p-5 sm:p-6 flex flex-col md:flex-row items-start md:items-center justify-between gap-5">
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
                className="w-full accent-[var(--lapis-600)] cursor-pointer h-6"
              />
            </div>
            <div className="font-display text-2xl font-bold text-[var(--lapis-600)] tabular-nums shrink-0">
              {estimatedMonthlyEgp.toLocaleString()}{" "}
              <span className="text-sm font-semibold text-[var(--text-secondary)]">
                {isAr ? "ج.م / شهرياً" : "EGP / mo"}
              </span>
            </div>
          </div>
        </MotionReveal>
      </section>

      {/* ================= BAND 6: CLEAN SPLIT FAQ ================= */}
      <section id="faq" className="py-12 md:py-16 lg:py-20 px-4 sm:px-6 lg:px-8 bg-[var(--bg-surface)]">
        <MotionReveal className="max-w-6xl mx-auto grid grid-cols-1 md:grid-cols-12 gap-6 md:gap-8 lg:gap-10 items-start">
          <div className="md:col-span-4 md:sticky md:top-24 space-y-3 md:space-y-4">
            <h2 className="font-display text-2xl sm:text-3xl font-bold tracking-tight">
              {isAr ? "الأسئلة الشائعة" : "Frequently asked questions"}
            </h2>
            <p className="text-xs sm:text-sm text-[var(--text-secondary)] leading-relaxed">
              {isAr
                ? "إجابات مباشرة وشفافة حول الأمان، المسارين، وكيفية عمل سَنَد داخل شبكتك."
                : "Direct answers about security boundaries, our two tracks, and how Sanad integrates with your network."}
            </p>
            <div className="flex md:flex-wrap gap-2 pt-1 overflow-x-auto md:overflow-visible -mx-4 px-4 md:mx-0 md:px-0 no-scrollbar">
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
                  className={`shrink-0 px-3.5 min-h-[38px] rounded-lg text-xs font-bold cursor-pointer transition ${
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

          <div className="md:col-span-8 space-y-3">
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
                    className="w-full px-5 py-4 min-h-[52px] flex items-center justify-between gap-4 text-start cursor-pointer hover:bg-[var(--bg-subtle)]/40 transition"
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
                    <div className="px-5 pb-5 pt-2 text-sm text-[var(--text-secondary)] leading-relaxed border-t border-[var(--border-subtle)]/60">
                      {isAr ? item.aAr : item.aEn}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </MotionReveal>
      </section>

      {/* ================= BAND 7: CLEAN ARCHITECTURAL FOOTER ================= */}
      <footer className="bg-[var(--bg-canvas)] border-t border-[var(--border-subtle)] py-10 sm:py-12 px-4 sm:px-6 lg:px-8">
        <div className="max-w-7xl mx-auto flex flex-col md:flex-row items-start md:items-center justify-between gap-6">
          <div className="space-y-2.5">
            <SanadLogo size="md" lang={lang} showTagline />
            <p className="text-xs text-[var(--text-secondary)] max-w-md leading-relaxed">
              {isAr
                ? "منصة سَنَد — إدارة وتأمين شبكات الشركات بوضوح، سواء لفريقك الداخلي أو عبر شبكة شركاء IT معتمدين."
                : "Sanad — Cyber-first IT governance for Windows domains & firewalls, empowering in-house IT teams and vetted MSP partners."}
            </p>
          </div>
          <div className="grid grid-cols-2 sm:flex sm:flex-wrap items-center gap-x-5 gap-y-2 text-xs font-semibold text-[var(--text-secondary)] w-full md:w-auto">
            <Link href="/partners/request" className="hover:text-[var(--copper-600)] transition py-1">
              {isAr ? "اطلب شريك IT معتمد" : "Request Partner"}
            </Link>
            <Link href="/partners/apply" className="hover:text-[var(--lapis-600)] transition py-1">
              {isAr ? "انضم كشريك IT" : "Partner Apply"}
            </Link>
            <Link href="/t/nile-trading/today" className="hover:text-[var(--lapis-600)] transition py-1">
              {isAr ? "لوحة التحكم" : "Console"}
            </Link>
            <Link href="/t/nile-trading/ceo" className="hover:text-[var(--lapis-600)] transition py-1">
              {isAr ? "بوابة الـ CEO" : "CEO Portal"}
            </Link>
            <Link href="/signin" className="hover:text-[var(--lapis-600)] transition py-1">
              {isAr ? "تسجيل الدخول" : "Sign In"}
            </Link>
          </div>
        </div>
      </footer>
    </div>
  );
}

"use client";

import React from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import {
  ArrowLeft,
  ArrowRight,
  CalendarClock,
  CheckCircle2,
  FileSpreadsheet,
  Globe,
  HardDrive,
  Moon,
  ShieldCheck,
  Sun,
  Users,
} from "lucide-react";
import { SanadLogo } from "@/components/brand/SanadLogo";
import { ShieldRing } from "@/components/ui/SanadPrimitives";
import { useSanad } from "@/lib/sanad-store";

export default function CeoExecutivePortalPage() {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const { lang, setLang, theme, setTheme, resilienceScore, findings } = useSanad();
  const isAr = lang === "ar";
  const ArrowIcon = isAr ? ArrowLeft : ArrowRight;

  const openCount = findings.filter((f) => f.status === "open").length;
  const resolvedCount = findings.filter((f) => f.status === "resolved").length;

  const statusHeadline =
    resilienceScore >= 80
      ? isAr
        ? "شركتك في وضع آمن ومستقر"
        : "Your company is secure and stable"
      : resilienceScore >= 55
      ? isAr
        ? "الوضع تحت السيطرة مع نقاط يتابعها الفريق"
        : "Under control with active items tracked by IT"
      : isAr
      ? "يوجد نقاط مهمة تحتاج اعتمادك اليوم"
      : "Priority security items require your approval today";

  const months = [
    { name: isAr ? "يوليو" : "Jul", score: 28 },
    { name: isAr ? "أغسطس" : "Aug", score: 36 },
    { name: isAr ? "سبتمبر" : "Sep", score: 45 },
    { name: isAr ? "أكتوبر" : "Oct", score: 54 },
    { name: isAr ? "نوفمبر" : "Nov", score: 63 },
    { name: isAr ? "ديسمبر" : "Dec", score: resilienceScore },
  ];

  return (
    <div className="min-h-screen bg-[var(--bg-canvas)] text-[var(--text-primary)] flex flex-col">
      {/* Executive Header */}
      <header className="no-print border-b border-[var(--border-subtle)] bg-[var(--bg-surface)]/90 backdrop-blur-md px-4 sm:px-8 min-h-16 py-2 flex flex-wrap items-center justify-between gap-2 sm:gap-4">
        <div className="flex items-center gap-3 min-w-0">
          <Link href="/" className="shrink-0">
            <SanadLogo size="sm" lang={lang} />
          </Link>
          <span className="hidden md:inline text-xs font-bold px-3 py-1 rounded-full bg-[var(--lapis-50)] text-[var(--lapis-600)] truncate">
            {isAr
              ? "ملخص المدير التنفيذي • النيل للتجارة"
              : "Executive CEO Summary • Nile Trading"}
          </span>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <Link
            href={`/t/${tenantSlug}/reports`}
            className="inline-flex items-center gap-1.5 min-h-[38px] px-3 sm:px-4 py-2 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold transition shadow-xs"
          >
            <FileSpreadsheet className="w-3.5 h-3.5" />
            <span className="hidden sm:inline">
              {isAr ? "طباعة التقرير الرسمي" : "Print Executive Report"}
            </span>
            <span className="sm:hidden">{isAr ? "تقرير A4" : "A4"}</span>
          </Link>
          <button
            type="button"
            onClick={() => setLang(isAr ? "en" : "ar")}
            className="inline-flex items-center gap-1 min-h-[38px] px-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-xs font-bold cursor-pointer"
          >
            <Globe className="w-3.5 h-3.5 text-[var(--lapis-600)]" />
            <span>{isAr ? "EN" : "عربي"}</span>
          </button>
          <button
            type="button"
            onClick={() => setTheme(theme === "light" ? "dark" : "light")}
            aria-label={isAr ? "تبديل المظهر" : "Toggle theme"}
            className="min-h-[38px] min-w-[38px] flex items-center justify-center rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] cursor-pointer"
          >
            {theme === "light" ? <Moon className="w-4 h-4" /> : <Sun className="w-4 h-4" />}
          </button>
          <Link
            href={`/t/${tenantSlug}/today`}
            className="inline-flex items-center gap-1.5 min-h-[38px] px-3 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:border-[var(--lapis-600)] text-xs font-bold transition"
          >
            <span className="hidden sm:inline">{isAr ? "لوحة فريق الـ IT" : "IT Workspace"}</span>
            <span className="sm:hidden">IT</span>
            <ArrowIcon className="w-3.5 h-3.5" />
          </Link>
        </div>
      </header>

      <main className="max-w-5xl w-full mx-auto px-4 sm:px-8 py-5 md:py-9 space-y-6 md:space-y-8 animate-fade-up">
        {/* Hero Executive Verdict */}
        <section className="rounded-2xl md:rounded-3xl bg-[#10173B] text-white p-5 md:p-9 shadow-xl flex flex-col md:flex-row items-center justify-between gap-5 md:gap-8">
          <div className="space-y-2.5 md:space-y-3 text-center md:text-start max-w-xl">
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-[11px] font-bold bg-white/10 text-[#86F5C8]">
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>
                {isAr ? "تحديث لحظي • ديسمبر 2026" : "Live Executive Update • Dec 2026"}
              </span>
            </span>
            <h1 className="font-display text-xl sm:text-3xl md:text-4xl font-bold leading-snug">
              {statusHeadline}
            </h1>
            <p className="text-xs sm:text-sm text-[#C7CBE2] leading-relaxed">
              {isAr
                ? `فريق تقنية المعلومات أغلق ${resolvedCount} نقاط أمان هذا الشهر، ويتابع حالياً ${openCount} نقاط مفتوحة لضمان استمرار العمل بدون توقف.`
                : `Your IT team resolved ${resolvedCount} security risks this month and is actively tracking ${openCount} open items to keep business operations uninterrupted.`}
            </p>
          </div>

          <div className="shrink-0">
            <div className="md:hidden">
              <ShieldRing
                score={resilienceScore}
                size={132}
                label={isAr ? "مستوى الأمان" : "Security Score"}
                onDark
              />
            </div>
            <div className="hidden md:block">
              <ShieldRing
                score={resilienceScore}
                size={172}
                label={isAr ? "مستوى الأمان" : "Security Score"}
                onDark
              />
            </div>
          </div>
        </section>

        {/* 3 Plain-Language Business Pillars (Horizontal Snap Carousel on Mobile, 3-Col on Tablet+) */}
        <section className="flex md:grid md:grid-cols-3 gap-3.5 md:gap-5 overflow-x-auto md:overflow-visible snap-x snap-mandatory -mx-4 px-4 md:mx-0 md:px-0 pb-1 md:pb-0 no-scrollbar">
          {[
            {
              Icon: HardDrive,
              title: isAr ? "سلامة بيانات الشركة" : "Company Data Safety",
              status: isAr ? "تحت المتابعة اليومية" : "Monitored Daily",
              desc: isAr
                ? "التأكد يومياً من وجود نسخة احتياطية سليمة لملفات الحسابات والعقود."
                : "Daily verification that accounting records and contracts have a verified offline backup.",
              ok: false,
            },
            {
              Icon: Users,
              title: isAr ? "حسابات الموظفين" : "Employee Accounts",
              status: isAr ? "مراقبة فورية" : "Real-Time Oversight",
              desc: isAr
                ? "رصد أي حساب لموظف سابق أو صلاحية غير مصرح بها قبل استغلالها."
                : "Instant detection of departed employee accounts or unauthorized privilege changes.",
              ok: true,
            },
            {
              Icon: CheckCircle2,
              title: isAr ? "جاهزية التفتيش الرسمي" : "Audit & Board Readiness",
              status: isAr ? "مستندات جاهزة للطباعة" : "Print-Ready Evidence",
              desc: isAr
                ? "كل التغييرات موثّقة بتوقيع البصمة وجاهزة لتقديمها في أي مراجعة."
                : "Every infrastructure change is hardware-signed and ready for regulatory or board review.",
              ok: true,
            },
          ].map((card) => {
            const Icon = card.Icon;
            return (
              <div
                key={card.title}
                className="w-[78vw] max-w-[280px] md:w-auto md:max-w-none shrink-0 snap-start sanad-card p-5 md:p-6 space-y-2.5 md:space-y-3"
              >
                <div className="w-10 h-10 md:w-11 md:h-11 rounded-2xl bg-[var(--lapis-50)] text-[var(--lapis-600)] flex items-center justify-center">
                  <Icon className="w-5 h-5" />
                </div>
                <div className="font-bold text-sm md:text-base">{card.title}</div>
                <div
                  className="text-xs font-bold"
                  style={{ color: card.ok ? "var(--secure)" : "var(--warning)" }}
                >
                  {card.status}
                </div>
                <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
                  {card.desc}
                </p>
              </div>
            );
          })}
        </section>

        {/* 6-Month Visual Progress + Renewals */}
        <section className="grid grid-cols-1 md:grid-cols-12 gap-5">
          <div className="md:col-span-7 sanad-card p-6 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-bold text-base">
                {isAr ? "تطوّر أمان الشركة (آخر ٦ شهور)" : "6-Month Security Progress"}
              </h2>
              <span className="text-xs font-bold text-[var(--secure)]">
                {isAr ? "تحسّن مستمر ↑" : "Steady Improvement ↑"}
              </span>
            </div>

            <div className="grid grid-cols-6 gap-2 sm:gap-3 items-end h-40 pt-4">
              {months.map((m, idx) => {
                const isLatest = idx === months.length - 1;
                return (
                  <div key={m.name} className="flex flex-col items-center gap-2 h-full justify-end">
                    <span className="text-[11px] font-mono-tech font-bold text-[var(--text-secondary)]">
                      {m.score}%
                    </span>
                    <div className="w-full max-w-[40px] bg-[var(--bg-subtle)] rounded-xl h-28 flex items-end overflow-hidden">
                      <div
                        className="w-full rounded-xl transition-all duration-700"
                        style={{
                          height: `${Math.max(12, m.score)}%`,
                          backgroundColor: isLatest
                            ? "var(--lapis-600)"
                            : "rgba(36, 64, 201, 0.35)",
                        }}
                      />
                    </div>
                    <span className="text-[11px] font-semibold text-[var(--text-muted)]">
                      {m.name}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="md:col-span-5 sanad-card p-6 flex flex-col justify-between gap-4">
            <div className="space-y-3">
              <div className="flex items-center gap-2 font-bold text-base">
                <CalendarClock className="w-4 h-4 text-[var(--lapis-600)]" />
                <span>{isAr ? "تجديدات إدارية قادمة" : "Upcoming Renewals"}</span>
              </div>

              <div className="p-3.5 rounded-xl bg-[var(--warning-bg)] flex items-center justify-between gap-2 text-xs">
                <div>
                  <div className="font-bold">
                    {isAr ? "ترخيص حماية الشبكة (القاهرة)" : "Network Firewall License (Cairo)"}
                  </div>
                  <div className="text-[var(--text-secondary)]">
                    {isAr ? "يناير 2027" : "January 2027"}
                  </div>
                </div>
                <span className="font-bold text-[var(--warning)] shrink-0">
                  {isAr ? "بعد 25 يوم" : "In 25 days"}
                </span>
              </div>

              <div className="p-3.5 rounded-xl bg-[var(--bg-subtle)] flex items-center justify-between gap-2 text-xs">
                <div>
                  <div className="font-bold">
                    {isAr ? "اسم نطاق الشركة الرسمي" : "Official Company Domain"}
                  </div>
                  <div className="text-[var(--text-secondary)]">nile-trading.eg</div>
                </div>
                <span className="font-bold text-[var(--lapis-600)] shrink-0">
                  {isAr ? "بعد 62 يوم" : "In 62 days"}
                </span>
              </div>
            </div>

            <Link
              href={`/t/${tenantSlug}/reports`}
              className="w-full py-2.5 rounded-xl bg-[var(--lapis-50)] hover:bg-[var(--lapis-100)] text-[var(--lapis-600)] text-center text-xs font-bold transition"
            >
              {isAr
                ? "معاينة وطباعة التقرير الشهري الكامل ←"
                : "Preview & Print Full Monthly Report →"}
            </Link>
          </div>
        </section>
      </main>
    </div>
  );
}

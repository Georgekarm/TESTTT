"use client";


import React from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import {
  ArrowLeft,
  CalendarClock,
  CheckCircle2,
  FileSpreadsheet,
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
  const { lang, theme, setTheme, resilienceScore, findings } = useSanad();

  const openCount = findings.filter((f) => f.status === "open").length;
  const resolvedCount = findings.filter((f) => f.status === "resolved").length;

  const statusHeadline =
    resilienceScore >= 80
      ? "شركتك في وضع آمن ومستقر"
      : resilienceScore >= 55
      ? "الوضع تحت السيطرة مع نقاط يتابعها الفريق"
      : "يوجد نقاط مهمة تحتاج اعتمادك اليوم";

  const months = [
    { name: "يوليو", score: 28 },
    { name: "أغسطس", score: 36 },
    { name: "سبتمبر", score: 45 },
    { name: "أكتوبر", score: 54 },
    { name: "نوفمبر", score: 63 },
    { name: "ديسمبر", score: resilienceScore },
  ];

  return (
    <div className="min-h-screen bg-[var(--bg-canvas)] text-[var(--text-primary)] flex flex-col">
      {/* Ultra-Clean Executive Header */}
      <header className="no-print border-b border-[var(--border-subtle)] bg-[var(--bg-surface)]/90 backdrop-blur-md px-4 sm:px-8 h-16 flex items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <Link href="/">
            <SanadLogo size="sm" lang={lang} />
          </Link>
          <span className="hidden sm:inline text-xs font-bold px-3 py-1 rounded-full bg-[var(--lapis-50)] text-[var(--lapis-600)]">
            ملخص المدير التنفيذي • النيل للتجارة
          </span>
        </div>

        <div className="flex items-center gap-2">
          <Link
            href={`/t/${tenantSlug}/reports`}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold transition shadow-xs"
          >
            <FileSpreadsheet className="w-3.5 h-3.5" />
            <span>طباعة التقرير الرسمي</span>
          </Link>
          <button
            type="button"
            onClick={() => setTheme(theme === "light" ? "dark" : "light")}
            className="p-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] cursor-pointer"
          >
            {theme === "light" ? <Moon className="w-4 h-4" /> : <Sun className="w-4 h-4" />}
          </button>
          <Link
            href={`/t/${tenantSlug}/today`}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:border-[var(--lapis-600)] text-xs font-bold transition"
          >
            <span>لوحة فريق الـ IT</span>
            <ArrowLeft className="w-3.5 h-3.5" />
          </Link>
        </div>
      </header>

      {/* Calm, Airy 10-Second Executive Stage */}
      <main className="max-w-5xl w-full mx-auto px-4 sm:px-8 py-10 space-y-8 animate-fade-up">
        {/* Hero Executive Verdict */}
        <section className="rounded-3xl bg-[#10173B] text-white p-8 sm:p-10 shadow-xl flex flex-col md:flex-row items-center justify-between gap-8">
          <div className="space-y-3 text-center md:text-start max-w-xl">
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-bold bg-white/10 text-[#86F5C8]">
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>تحديث لحظي • ديسمبر 2026</span>
            </span>
            <h1 className="font-display text-2xl sm:text-4xl font-bold leading-snug">
              {statusHeadline}
            </h1>
            <p className="text-sm text-[#C7CBE2] leading-relaxed">
              فريق تقنية المعلومات أغلق {resolvedCount} نقاط أمان هذا الشهر، ويتابع حالياً {openCount} نقاط مفتوحة لضمان استمرار العمل بدون توقف.
            </p>
          </div>

          <div className="shrink-0">
            <ShieldRing
              score={resilienceScore}
              size={186}
              label="مستوى الأمان"
              onDark
            />
          </div>
        </section>

        {/* 3 Plain-Language Business Pillars (Zero Tech Jargon!) */}
        <section className="grid grid-cols-1 md:grid-cols-3 gap-5">
          {[
            {
              Icon: HardDrive,
              title: "سلامة بيانات الشركة",
              status: "تحت المتابعة اليومية",
              desc: "التأكد يومياً من وجود نسخة احتياطية سليمة لملفات الحسابات والعقود.",
              ok: false,
            },
            {
              Icon: Users,
              title: "حسابات الموظفين",
              status: "مراقبة فورية",
              desc: "رصد أي حساب لموظف سابق أو صلاحية غير مصرح بها قبل استغلالها.",
              ok: true,
            },
            {
              Icon: CheckCircle2,
              title: "جاهزية التفتيش الرسمي",
              status: "مستندات جاهزة للطباعة",
              desc: "كل التغييرات موثّقة بتوقيع البصمة وجاهزة لتقديمها في أي مراجعة.",
              ok: true,
            },
          ].map((card) => {
            const Icon = card.Icon;
            return (
              <div key={card.title} className="sanad-card p-6 space-y-3">
                <div className="w-11 h-11 rounded-2xl bg-[var(--lapis-50)] text-[var(--lapis-600)] flex items-center justify-center">
                  <Icon className="w-5 h-5" />
                </div>
                <div className="font-bold text-base">{card.title}</div>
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

        {/* Clean 6-Month Visual Progress + Renewals */}
        <section className="grid grid-cols-1 md:grid-cols-12 gap-5">
          <div className="md:col-span-7 sanad-card p-6 space-y-5">
            <div className="flex items-center justify-between">
              <h2 className="font-bold text-base">تطوّر أمان الشركة (آخر ٦ شهور)</h2>
              <span className="text-xs font-bold text-[var(--secure)]">
                تحسّن مستمر ↑
              </span>
            </div>

            <div className="grid grid-cols-6 gap-3 items-end h-40 pt-4">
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
                <span>تجديدات إدارية قادمة</span>
              </div>

              <div className="p-3.5 rounded-xl bg-[var(--warning-bg)] flex items-center justify-between text-xs">
                <div>
                  <div className="font-bold">ترخيص حماية الشبكة (القاهرة)</div>
                  <div className="text-[var(--text-secondary)]">يناير 2027</div>
                </div>
                <span className="font-bold text-[var(--warning)]">بعد 25 يوم</span>
              </div>

              <div className="p-3.5 rounded-xl bg-[var(--bg-subtle)] flex items-center justify-between text-xs">
                <div>
                  <div className="font-bold">اسم نطاق الشركة الرسمي</div>
                  <div className="text-[var(--text-secondary)]">nile-trading.eg</div>
                </div>
                <span className="font-bold text-[var(--lapis-600)]">بعد 62 يوم</span>
              </div>
            </div>

            <Link
              href={`/t/${tenantSlug}/reports`}
              className="w-full py-2.5 rounded-xl bg-[var(--lapis-50)] hover:bg-[var(--lapis-100)] text-[var(--lapis-600)] text-center text-xs font-bold transition"
            >
              معاينة وطباعة التقرير الشهري الكامل ←
            </Link>
          </div>
        </section>
      </main>
    </div>
  );
}

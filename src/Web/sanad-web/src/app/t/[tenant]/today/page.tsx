"use client";


import React from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import {
  ArrowLeft,
  Bot,
  CheckCircle2,
  FileSpreadsheet,
  Fingerprint,
  Flame,
  Laptop,
  Lock,
  ShieldAlert,
  Sparkles,
  UserPlus,
} from "lucide-react";
import { SeverityBadge, ShieldRing } from "@/components/ui/SanadPrimitives";
import { useSanad } from "@/lib/sanad-store";
import { useAuthSession } from "@/lib/auth-context";

export default function TodayDashboardPage() {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const router = useRouter();
  const { user } = useAuthSession();
  const firstName = user?.fullName?.trim().split(/\s+/)[0] || (/* fallback */ "المشرف");

  const {
    lang,
    activeSite,
    resilienceScore,
    findings,
    approvals,
    auditLogs,
    networkAssets,
    createRemediationApproval,
  } = useSanad();

  const visibleFindings = findings.filter(
    (f) =>
      f.status === "open" &&
      (activeSite === "كل الفروع" || f.site === activeSite)
  );
  const pendingApprovals = approvals.filter(
    (a) => a.status === "pending" || a.status === "awaiting_second"
  );
  const unjoinedPcsCount = networkAssets.filter(
    (a) => !a.domainJoined && a.category === "Workstation"
  ).length;

  return (
    <div className="space-y-7">
      {/* Clean Calm Top Row */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold tracking-tight">
            {lang === "ar" ? `أهلاً يا ${firstName}` : `Welcome back, ${firstName}`}
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-1">
            {visibleFindings.length > 0
              ? `عندك ${visibleFindings.length} نقاط مفتوحة و ${pendingApprovals.length} موافقات منتظرة في ${activeSite}.`
              : "كل شيء هادئ ومؤمّن بالكامل اليوم ✓"}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <Link
            href={`/t/${tenantSlug}/copilot`}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-[var(--lapis-50)] hover:bg-[var(--lapis-100)] text-[var(--lapis-600)] text-xs font-bold transition"
          >
            <Bot className="w-4 h-4" />
            <span>اسأل المساعد الذكي</span>
          </Link>
          <Link
            href={`/t/${tenantSlug}/reports`}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:border-[var(--lapis-600)] text-xs font-bold transition"
          >
            <FileSpreadsheet className="w-4 h-4 text-[var(--lapis-600)]" />
            <span>طباعة تقرير (A4)</span>
          </Link>
        </div>
      </div>

      {/* 4 Clean Scannable KPI Tiles (Crisp Visual Alignment!) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="sanad-card p-5 flex items-center justify-between gap-4 hover:-translate-y-0.5">
          <div className="min-w-0">
            <div className="text-xs font-semibold text-[var(--text-muted)]">
              مستوى الأمان العام
            </div>
            <div className="font-display text-2xl sm:text-3xl font-bold mt-1 tabular-nums text-[var(--text-primary)]">
              {resilienceScore}%
            </div>
            <div className="text-[11px] font-semibold text-[var(--secure)] mt-1">
              مراقبة مستمرة ✓
            </div>
          </div>
          <div className="shrink-0">
            <ShieldRing score={resilienceScore} size={72} />
          </div>
        </div>

        <Link
          href={`/t/${tenantSlug}/findings`}
          className="sanad-card p-5 flex flex-col justify-between hover:border-[var(--critical)]/50 hover:-translate-y-0.5"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-[var(--text-muted)]">
              نقاط تحتاج إجراء
            </span>
            <ShieldAlert className="w-4 h-4 text-[var(--critical)]" />
          </div>
          <div className="font-display text-3xl font-bold mt-2 tabular-nums">
            {visibleFindings.length}
          </div>
          <div className="text-[11px] font-semibold text-[var(--text-secondary)] mt-1">
            افتح التفاصيل ←
          </div>
        </Link>

        <Link
          href={`/t/${tenantSlug}/approvals`}
          className="sanad-card p-5 flex flex-col justify-between hover:border-[var(--lapis-500)] hover:-translate-y-0.5"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-[var(--text-muted)]">
              موافقات بالبصمة
            </span>
            <Lock className="w-4 h-4 text-[var(--lapis-600)]" />
          </div>
          <div className="font-display text-3xl font-bold mt-2 tabular-nums">
            {pendingApprovals.length}
          </div>
          <div className="text-[11px] font-semibold text-[var(--lapis-600)] mt-1">
            مراجعة وتوقيع ←
          </div>
        </Link>

        <Link
          href={`/t/${tenantSlug}/directory?tab=onboarding`}
          className="sanad-card p-5 flex flex-col justify-between hover:border-[var(--copper-500)] hover:-translate-y-0.5"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-[var(--text-muted)]">
              أجهزة جديدة للضم
            </span>
            <Laptop className="w-4 h-4 text-[var(--copper-500)]" />
          </div>
          <div className="font-display text-3xl font-bold mt-2 tabular-nums">
            {unjoinedPcsCount}
          </div>
          <div className="text-[11px] font-semibold text-[var(--copper-600)] mt-1">
            ضم تلقائي للدومين ←
          </div>
        </Link>
      </div>

      {/* Main 2-Column Calm Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Priority Actions (7 cols) — Clean, crisp, zero clutter */}
        <div className="lg:col-span-7 sanad-card p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="font-bold text-base">أهم أولويات اليوم</h2>
            <Link
              href={`/t/${tenantSlug}/findings`}
              className="text-xs font-bold text-[var(--lapis-600)] hover:underline inline-flex items-center gap-1"
            >
              <span>كل النتائج</span>
              <ArrowLeft className="w-3.5 h-3.5" />
            </Link>
          </div>

          {visibleFindings.length === 0 ? (
            <div className="py-10 text-center space-y-2">
              <CheckCircle2 className="w-10 h-10 text-[var(--secure)] mx-auto" />
              <div className="font-bold text-sm">لا توجد مخاطر عاجلة</div>
            </div>
          ) : (
            <div className="space-y-3">
              {visibleFindings
                .slice()
                .sort((a, b) => b.riskPoints - a.riskPoints)
                .slice(0, 4)
                .map((item) => (
                  <div
                    key={item.id}
                    className="p-4 rounded-xl border border-[var(--border-subtle)] hover:border-[var(--lapis-500)]/60 bg-[var(--bg-canvas)]/50 transition flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                  >
                    <div className="space-y-1 min-w-0">
                      <div className="flex items-center gap-2">
                        <SeverityBadge kind={item.severity} lang={lang} />
                        <span className="text-[11px] text-[var(--text-muted)] font-semibold">
                          {item.site}
                        </span>
                      </div>
                      <div className="font-bold text-sm text-[var(--text-primary)] truncate">
                        {item.titleAr}
                      </div>
                    </div>

                    <button
                      type="button"
                      onClick={() => {
                        createRemediationApproval(item.id);
                        router.push(`/t/${tenantSlug}/approvals`);
                      }}
                      className="px-4 py-2 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold shrink-0 transition cursor-pointer"
                    >
                      إصلاح بالبصمة
                    </button>
                  </div>
                ))}
            </div>
          )}
        </div>

        {/* Quick Actions Launchpad + Compact Pulse (5 cols) */}
        <div className="lg:col-span-5 space-y-6">
          {/* Quick Actions Grid */}
          <div className="sanad-card p-6 space-y-4">
            <h2 className="font-bold text-base">إجراءات سريعة</h2>
            <div className="grid grid-cols-2 gap-2.5">
              {[
                {
                  href: `/t/${tenantSlug}/directory?action=new-user`,
                  label: "إضافة مستخدم",
                  Icon: UserPlus,
                },
                {
                  href: `/t/${tenantSlug}/directory?tab=onboarding`,
                  label: "ضم أجهزة للدومين",
                  Icon: Laptop,
                },
                {
                  href: `/t/${tenantSlug}/firewall`,
                  label: "إدارة الفايروول",
                  Icon: Flame,
                },
                {
                  href: `/t/${tenantSlug}/simulator`,
                  label: "محاكاة هجوم",
                  Icon: Sparkles,
                },
              ].map((qa) => {
                const Icon = qa.Icon;
                return (
                  <Link
                    key={qa.label}
                    href={qa.href}
                    className="p-3.5 rounded-xl border border-[var(--border-subtle)] hover:border-[var(--lapis-600)] hover:bg-[var(--lapis-50)]/60 transition flex items-center gap-2.5 text-xs font-bold text-[var(--text-primary)]"
                  >
                    <div className="w-8 h-8 rounded-lg bg-[var(--lapis-50)] text-[var(--lapis-600)] flex items-center justify-center shrink-0">
                      <Icon className="w-4 h-4" />
                    </div>
                    <span className="truncate">{qa.label}</span>
                  </Link>
                );
              })}
            </div>
          </div>

          {/* Compact Approvals / Activity */}
          <div className="sanad-card p-6 space-y-3.5">
            <div className="flex items-center justify-between">
              <h2 className="font-bold text-base">آخر الأحداث</h2>
              <Link
                href={`/t/${tenantSlug}/activity`}
                className="text-xs font-bold text-[var(--lapis-600)] hover:underline"
              >
                السجل الكامل ←
              </Link>
            </div>

            <div className="space-y-2.5">
              {auditLogs.slice(0, 3).map((log) => (
                <div
                  key={log.seq}
                  className="p-3 rounded-xl bg-[var(--bg-canvas)]/70 border border-[var(--border-subtle)]/70 flex items-center justify-between gap-3"
                >
                  <div className="min-w-0">
                    <div className="text-xs font-bold text-[var(--text-primary)] truncate">
                      {log.titleAr}
                    </div>
                    <div className="text-[11px] text-[var(--text-muted)] mt-0.5">
                      {log.actor} • {log.time}
                    </div>
                  </div>
                  <Fingerprint className="w-4 h-4 text-[var(--text-muted)] shrink-0" />
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

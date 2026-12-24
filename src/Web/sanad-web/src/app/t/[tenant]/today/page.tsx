"use client";

import React from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import {
  ArrowLeft,
  ArrowRight,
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
import {
  localizePersonName,
  localizeRelativeTime,
  localizeSite,
  localizeText,
} from "@/lib/i18n";

export default function TodayDashboardPage() {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const router = useRouter();
  const { user } = useAuthSession();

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

  const isAr = lang === "ar";
  const ArrowIcon = isAr ? ArrowLeft : ArrowRight;

  const rawFirst = user?.fullName?.trim().split(/\s+/)[0] || (isAr ? "المشرف" : "Admin");
  const firstName = isAr ? rawFirst : localizePersonName(lang, rawFirst);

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
    <div className="space-y-6 sm:space-y-7">
      {/* Clean Calm Top Row */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="min-w-0">
          <h1 className="font-display text-2xl sm:text-3xl font-bold tracking-tight">
            {isAr ? `أهلاً يا ${firstName}` : `Welcome back, ${firstName}`}
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-1">
            {visibleFindings.length > 0
              ? isAr
                ? `عندك ${visibleFindings.length} نقاط مفتوحة و ${pendingApprovals.length} موافقات منتظرة في ${activeSite}.`
                : `You have ${visibleFindings.length} open findings and ${pendingApprovals.length} pending approvals in ${localizeSite(lang, activeSite)}.`
              : isAr
              ? "كل شيء هادئ ومؤمّن بالكامل اليوم ✓"
              : "Everything is quiet and fully secured today ✓"}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <Link
            href={`/t/${tenantSlug}/copilot`}
            className="inline-flex items-center gap-2 min-h-[42px] px-4 py-2 rounded-xl bg-[var(--lapis-50)] hover:bg-[var(--lapis-100)] text-[var(--lapis-600)] text-xs font-bold transition"
          >
            <Bot className="w-4 h-4" />
            <span>{isAr ? "اسأل المساعد الذكي" : "AI Copilot"}</span>
          </Link>
          <Link
            href={`/t/${tenantSlug}/reports`}
            className="inline-flex items-center gap-2 min-h-[42px] px-4 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:border-[var(--lapis-600)] text-xs font-bold transition"
          >
            <FileSpreadsheet className="w-4 h-4 text-[var(--lapis-600)]" />
            <span>{isAr ? "طباعة تقرير (A4)" : "Print Report (A4)"}</span>
          </Link>
        </div>
      </div>

      {/* 4 Clean Scannable KPI Tiles — Compact 2x2 Bento on Mobile & Tablet, 4-Col Row on Desktop */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5 sm:gap-4">
        <div className="sanad-card p-3.5 sm:p-5 flex items-center justify-between gap-2 sm:gap-4 hover:-translate-y-0.5">
          <div className="min-w-0">
            <div className="text-[11px] sm:text-xs font-semibold text-[var(--text-muted)] truncate">
              {isAr ? "مستوى الأمان" : "Security Score"}
            </div>
            <div className="font-display text-2xl sm:text-3xl font-extrabold mt-0.5 sm:mt-1 tabular-nums text-[var(--text-primary)]">
              {resilienceScore}%
            </div>
            <div className="text-[10.5px] sm:text-[11px] font-semibold text-[var(--secure)] mt-0.5 truncate">
              {isAr ? "مراقبة مستمرة ✓" : "Live Monitoring ✓"}
            </div>
          </div>
          <div className="shrink-0">
            <span className="sm:hidden">
              <ShieldRing score={resilienceScore} size={52} />
            </span>
            <span className="hidden sm:inline-block">
              <ShieldRing score={resilienceScore} size={72} />
            </span>
          </div>
        </div>

        <Link
          href={`/t/${tenantSlug}/findings`}
          className="sanad-card p-3.5 sm:p-5 flex flex-col justify-between hover:border-[var(--critical)]/50 hover:-translate-y-0.5"
        >
          <div className="flex items-center justify-between gap-1">
            <span className="text-[11px] sm:text-xs font-semibold text-[var(--text-muted)] truncate">
              {isAr ? "نقاط مفتوحة" : "Open Findings"}
            </span>
            <ShieldAlert className="w-4 h-4 text-[var(--critical)] shrink-0" />
          </div>
          <div className="font-display text-2xl sm:text-3xl font-extrabold mt-1.5 sm:mt-2 tabular-nums">
            {visibleFindings.length}
          </div>
          <div className="text-[11px] font-semibold text-[var(--text-secondary)] mt-0.5">
            {isAr ? "التفاصيل ←" : "Details →"}
          </div>
        </Link>

        <Link
          href={`/t/${tenantSlug}/approvals`}
          className="sanad-card p-3.5 sm:p-5 flex flex-col justify-between hover:border-[var(--lapis-500)] hover:-translate-y-0.5"
        >
          <div className="flex items-center justify-between gap-1">
            <span className="text-[11px] sm:text-xs font-semibold text-[var(--text-muted)] truncate">
              {isAr ? "موافقات بالبصمة" : "Approvals"}
            </span>
            <Lock className="w-4 h-4 text-[var(--lapis-600)] shrink-0" />
          </div>
          <div className="font-display text-2xl sm:text-3xl font-extrabold mt-1.5 sm:mt-2 tabular-nums">
            {pendingApprovals.length}
          </div>
          <div className="text-[11px] font-semibold text-[var(--lapis-600)] mt-0.5">
            {isAr ? "مراجعة وتوقيع ←" : "Review →"}
          </div>
        </Link>

        <Link
          href={`/t/${tenantSlug}/directory?tab=onboarding`}
          className="sanad-card p-3.5 sm:p-5 flex flex-col justify-between hover:border-[var(--copper-500)] hover:-translate-y-0.5"
        >
          <div className="flex items-center justify-between gap-1">
            <span className="text-[11px] sm:text-xs font-semibold text-[var(--text-muted)] truncate">
              {isAr ? "أجهزة للضم" : "Unjoined PCs"}
            </span>
            <Laptop className="w-4 h-4 text-[var(--copper-500)] shrink-0" />
          </div>
          <div className="font-display text-2xl sm:text-3xl font-extrabold mt-1.5 sm:mt-2 tabular-nums">
            {unjoinedPcsCount}
          </div>
          <div className="text-[11px] font-semibold text-[var(--copper-600)] mt-0.5">
            {isAr ? "ضم للدومين ←" : "Auto-Join →"}
          </div>
        </Link>
      </div>

      {/* Main 2-Column Calm Workspace — Active on BOTH Tablet (md:) and Desktop (lg:)! */}
      <div className="grid grid-cols-1 md:grid-cols-12 gap-5 lg:gap-6 items-start">
        {/* Priority Actions (7 cols on md+) */}
        <div className="md:col-span-7 sanad-card p-4 sm:p-6 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h2 className="font-bold text-base">
              {isAr ? "أهم أولويات اليوم" : "Today's Top Priorities"}
            </h2>
            <Link
              href={`/t/${tenantSlug}/findings`}
              className="text-xs font-bold text-[var(--lapis-600)] hover:underline inline-flex items-center gap-1"
            >
              <span>{isAr ? "كل النتائج" : "All Findings"}</span>
              <ArrowIcon className="w-3.5 h-3.5" />
            </Link>
          </div>

          {visibleFindings.length === 0 ? (
            <div className="py-10 text-center space-y-2">
              <CheckCircle2 className="w-10 h-10 text-[var(--secure)] mx-auto" />
              <div className="font-bold text-sm">
                {isAr ? "لا توجد مخاطر عاجلة" : "No Urgent Risks Open"}
              </div>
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
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge kind={item.severity} lang={lang} />
                        <span className="text-[11px] text-[var(--text-muted)] font-semibold">
                          {localizeSite(lang, item.site)}
                        </span>
                      </div>
                      <div className="font-bold text-sm text-[var(--text-primary)] line-clamp-2 leading-snug">
                        {isAr ? item.titleAr : item.titleEn || localizeText(lang, item.titleAr)}
                      </div>
                    </div>

                    <button
                      type="button"
                      onClick={() => {
                        createRemediationApproval(item.id);
                        router.push(`/t/${tenantSlug}/approvals`);
                      }}
                      className="min-h-[40px] px-4 py-2 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold shrink-0 transition cursor-pointer"
                    >
                      {isAr ? "إصلاح بالبصمة" : "Fix with Passkey"}
                    </button>
                  </div>
                ))}
            </div>
          )}
        </div>

        {/* Quick Actions Launchpad + Compact Pulse (5 cols on md+) */}
        <div className="md:col-span-5 space-y-5">
          <div className="sanad-card p-4 sm:p-6 space-y-3.5">
            <h2 className="font-bold text-base">
              {isAr ? "إجراءات سريعة" : "Quick Actions"}
            </h2>
            <div className="grid grid-cols-2 md:grid-cols-1 xl:grid-cols-2 gap-2.5">
              {[
                {
                  href: `/t/${tenantSlug}/directory?action=new-user`,
                  label: isAr ? "إضافة مستخدم" : "Add User",
                  Icon: UserPlus,
                },
                {
                  href: `/t/${tenantSlug}/directory?tab=onboarding`,
                  label: isAr ? "ضم أجهزة للدومين" : "Join Workstations",
                  Icon: Laptop,
                },
                {
                  href: `/t/${tenantSlug}/firewall`,
                  label: isAr ? "إدارة الفايروول" : "Manage Firewalls",
                  Icon: Flame,
                },
                {
                  href: `/t/${tenantSlug}/simulator`,
                  label: isAr ? "محاكاة هجوم" : "Attack Lab",
                  Icon: Sparkles,
                },
              ].map((qa) => {
                const Icon = qa.Icon;
                return (
                  <Link
                    key={qa.href}
                    href={qa.href}
                    className="min-h-[48px] p-3.5 rounded-xl border border-[var(--border-subtle)] hover:border-[var(--lapis-600)] hover:bg-[var(--lapis-50)]/60 transition flex items-center gap-2.5 text-xs font-bold text-[var(--text-primary)]"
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

          <div className="sanad-card p-5 sm:p-6 space-y-3.5">
            <div className="flex items-center justify-between gap-2">
              <h2 className="font-bold text-base">
                {isAr ? "آخر الأحداث" : "Recent Activity"}
              </h2>
              <Link
                href={`/t/${tenantSlug}/activity`}
                className="text-xs font-bold text-[var(--lapis-600)] hover:underline"
              >
                {isAr ? "السجل الكامل ←" : "Full Audit Log →"}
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
                      {isAr ? log.titleAr : log.titleEn || localizeText(lang, log.titleAr)}
                    </div>
                    <div className="text-[11px] text-[var(--text-muted)] mt-0.5 truncate">
                      {localizePersonName(lang, log.actor)} •{" "}
                      {localizeRelativeTime(lang, log.time)}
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

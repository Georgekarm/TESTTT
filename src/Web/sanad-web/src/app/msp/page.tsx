"use client";

import React, { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  ArrowLeft,
  ArrowRight,
  Building2,
  Globe,
  HardDrive,
  Lock,
  Search,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { SanadLogo } from "@/components/brand/SanadLogo";
import { SeverityBadge, ShieldRing } from "@/components/ui/SanadPrimitives";
import { useSanad } from "@/lib/sanad-store";
import { api } from "@/lib/api";
import type { MspClientSummary } from "@/lib/types";

export default function MspFleetConsolePage() {
  const { lang, setLang, resilienceScore } = useSanad();
  const isAr = lang === "ar";
  const BackIcon = isAr ? ArrowRight : ArrowLeft;

  const [clients, setClients] = useState<MspClientSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<"all" | "critical" | "healthy">("all");

  useEffect(() => {
    let active = true;
    api
      .getMspFleet()
      .then((res) => {
        if (active) setClients(res.clients || []);
      })
      .catch(() => {})
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const filteredClients = useMemo(() => {
    return clients.filter((c) => {
      if (filter === "critical" && c.criticalFindings === 0 && c.backupHealthy) return false;
      if (filter === "healthy" && (c.criticalFindings > 0 || !c.backupHealthy)) return false;
      if (query.trim()) {
        const q = query.trim().toLowerCase();
        const hay = `${c.nameAr} ${c.nameEn} ${c.sectorAr} ${c.sectorEn} ${c.regulatoryBadge}`.toLowerCase();
        return hay.includes(q);
      }
      return true;
    });
  }, [clients, filter, query]);

  const totalCritical = useMemo(
    () => clients.reduce((sum, c) => sum + c.criticalFindings, 0),
    [clients]
  );
  const totalApprovals = useMemo(
    () => clients.reduce((sum, c) => sum + c.pendingApprovals, 0),
    [clients]
  );
  const avgScore = useMemo(() => {
    if (clients.length === 0) return resilienceScore;
    return Math.round(clients.reduce((sum, c) => sum + c.resilienceScore, 0) / clients.length);
  }, [clients, resilienceScore]);

  return (
    <div className="min-h-screen bg-[var(--bg-canvas)] text-[var(--text-primary)]">
      <header className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 sm:px-8 h-16 flex items-center justify-between max-w-7xl mx-auto gap-3">
        <div className="flex items-center gap-3">
          <Link href="/">
            <SanadLogo size="md" lang={lang} />
          </Link>
          <span className="hidden sm:inline-block text-xs font-bold px-2.5 py-1 rounded-full bg-[var(--copper-100)] text-[var(--copper-600)]">
            MSP Multi-Tenant Console
          </span>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setLang(isAr ? "en" : "ar")}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs font-bold cursor-pointer"
          >
            <Globe className="w-3.5 h-3.5 text-[var(--lapis-600)]" />
            <span>{isAr ? "EN" : "عربي"}</span>
          </button>
          <Link
            href="/t/nile-trading/today"
            className="inline-flex items-center gap-1.5 text-xs font-bold text-[var(--lapis-600)]"
          >
            <BackIcon className="w-4 h-4" />
            <span>{isAr ? "العودة لمساحة العمل" : "Back to Workspace"}</span>
          </Link>
        </div>
      </header>

      <main className="max-w-6xl mx-auto px-4 sm:px-8 py-10 space-y-6">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <div className="text-xs font-semibold text-[var(--text-muted)]">
              {isAr
                ? "بوابة شركات إدارة تقنية المعلومات (MSPs) / لوحة تعدد الشركات"
                : "Managed Service Provider (MSP) Portal / Fleet View"}
            </div>
            <h1 className="font-display text-3xl font-bold mt-1">
              {isAr ? "لوحة كل العملاء (MSP Fleet)" : "Client Fleet Console (MSP)"}
            </h1>
            <p className="text-sm text-[var(--text-secondary)] mt-0.5">
              {isAr
                ? "مراقبة فورية لجميع شركات العملاء بعزل بيانات كامل لكل مستأجر وموافقات مشفّرة."
                : "Live multi-tenant posture across client organizations with strict tenant isolation and signed approvals."}
            </p>
          </div>

          <Link
            href="/partners/apply"
            className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold transition"
          >
            <span>
              {isAr ? "قدّم كشريك IT معتمد ←" : "Apply as Certified Partner →"}
            </span>
          </Link>
        </div>

        {/* Fleet Summary KPIs matching Original Sanad Cards */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="sanad-card p-5 space-y-1">
            <div className="text-xs font-semibold text-[var(--text-muted)]">
              {isAr ? "الشركات المدارة" : "Managed Clients"}
            </div>
            <div className="font-display text-3xl font-bold">{clients.length}</div>
            <div className="text-[11px] font-semibold text-[var(--secure)]">
              {isAr ? "عزل بيانات كامل ✓" : "Isolated Tenants ✓"}
            </div>
          </div>

          <div className="sanad-card p-5 space-y-1">
            <div className="text-xs font-semibold text-[var(--text-muted)]">
              {isAr ? "متوسط الأمان للأسطول" : "Fleet Avg. Score"}
            </div>
            <div className="font-display text-3xl font-bold">{avgScore}%</div>
            <div className="text-[11px] font-semibold text-[var(--lapis-600)]">
              {isAr ? "تحديث حي من الخادم" : "Live Server Telemetry"}
            </div>
          </div>

          <div className="sanad-card p-5 space-y-1">
            <div className="text-xs font-semibold text-[var(--text-muted)]">
              {isAr ? "مخاطر حرجة بالأسطول" : "Fleet Critical Findings"}
            </div>
            <div className="font-display text-3xl font-bold text-[var(--critical)]">
              {totalCritical}
            </div>
            <div className="text-[11px] font-semibold text-[var(--text-secondary)]">
              {isAr ? "تتطلب معالجة فورية" : "Require immediate action"}
            </div>
          </div>

          <div className="sanad-card p-5 space-y-1">
            <div className="text-xs font-semibold text-[var(--text-muted)]">
              {isAr ? "موافقات بانتظار التوقيع" : "Pending Approvals"}
            </div>
            <div className="font-display text-3xl font-bold text-[var(--lapis-600)]">
              {totalApprovals}
            </div>
            <div className="text-[11px] font-semibold text-[var(--text-secondary)]">
              {isAr ? "بنظام الأقفال الثلاثية" : "3-Lock Signed Queue"}
            </div>
          </div>
        </div>

        {/* Search & Filter Toolbar */}
        <div className="sanad-card p-3.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 px-3 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] flex-1 min-w-[220px]">
            <Search className="w-4 h-4 text-[var(--text-muted)] shrink-0" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={
                isAr
                  ? "ابحث باسم العميل أو القطاع أو المعيار (FRA / CBE)…"
                  : "Search client name, sector, or compliance standard…"
              }
              className="bg-transparent text-xs w-full outline-none"
            />
          </div>

          <div className="flex items-center gap-1.5">
            {(
              [
                { id: "all", ar: "الكل", en: "All" },
                { id: "critical", ar: "يحتاج تدخل عاجل", en: "Needs Attention" },
                { id: "healthy", ar: "مستقر", en: "Healthy" },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setFilter(tab.id)}
                className={`px-3 py-1.5 rounded-xl text-xs font-bold transition cursor-pointer ${
                  filter === tab.id
                    ? "bg-[var(--lapis-600)] text-white"
                    : "bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                }`}
              >
                {isAr ? tab.ar : tab.en}
              </button>
            ))}
          </div>
        </div>

        {/* Live Client Cards in Original Sanad Ring Card Style */}
        <div className="space-y-4">
          {loading ? (
            <div className="sanad-card p-8 text-center text-sm text-[var(--text-secondary)]">
              {isAr ? "جاري تحميل أسطول شركات العملاء…" : "Loading client fleet…"}
            </div>
          ) : filteredClients.length === 0 ? (
            <div className="sanad-card p-8 text-center text-sm text-[var(--text-secondary)]">
              {isAr ? "لا توجد شركات مطابقة للبحث الحالي." : "No matching client organizations."}
            </div>
          ) : (
            filteredClients.map((client) => {
              const needsAction = client.criticalFindings > 0 || !client.backupHealthy;
              return (
                <div
                  key={client.slug}
                  className="sanad-card-elevated p-6 flex flex-col md:flex-row md:items-center justify-between gap-6"
                >
                  <div className="flex flex-col sm:flex-row sm:items-center gap-4 sm:gap-5">
                    <ShieldRing score={client.resilienceScore} size={84} />
                    <div className="space-y-1.5 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <Building2 className="w-4 h-4 text-[var(--lapis-600)] shrink-0" />
                        <span className="font-display text-xl font-bold">
                          {isAr ? client.nameAr : client.nameEn}
                        </span>
                        <SeverityBadge
                          lang={lang}
                          kind={needsAction ? "critical" : "secure"}
                          customLabel={
                            needsAction
                              ? isAr
                                ? `${client.criticalFindings} حرج`
                                : `${client.criticalFindings} Critical`
                              : isAr
                              ? "وضع آمن ✓"
                              : "Healthy ✓"
                          }
                        />
                        <span className="text-[11px] font-mono-tech font-bold px-2 py-0.5 rounded-lg bg-[var(--lapis-50)] text-[var(--lapis-600)]">
                          {client.regulatoryBadge} • {client.fraReadinessPercent}%
                        </span>
                      </div>

                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[var(--text-secondary)]">
                        <span>{isAr ? client.sectorAr : client.sectorEn}</span>
                        <span className="inline-flex items-center gap-1">
                          <ShieldAlert className="w-3.5 h-3.5 text-[var(--warning)]" />
                          {isAr
                            ? `${client.openFindings} نقاط مفتوحة`
                            : `${client.openFindings} open findings`}
                        </span>
                        <span className="inline-flex items-center gap-1">
                          <HardDrive className="w-3.5 h-3.5 text-[var(--lapis-600)]" />
                          {client.backupHealthy
                            ? isAr
                              ? "الباك أب سليم"
                              : "Backup Healthy"
                            : isAr
                            ? `الباك أب متأخر (${client.backupStaleHours}س)`
                            : `Backup Stale (${client.backupStaleHours}h)`}
                        </span>
                        <span className="inline-flex items-center gap-1">
                          <ShieldCheck className="w-3.5 h-3.5 text-[var(--secure)]" />
                          {isAr
                            ? `السينسور: ${client.sensorsOnline}/${client.sensorsTotal}`
                            : `Sensors: ${client.sensorsOnline}/${client.sensorsTotal}`}
                        </span>
                      </div>

                      <div className="text-[11px] text-[var(--text-muted)] flex items-center gap-1.5">
                        <Lock className="w-3.5 h-3.5" />
                        <span>
                          {isAr
                            ? `عزل بيانات كامل • ${client.pendingApprovals} موافقات بانتظار التوقيع`
                            : `Tenant isolated • ${client.pendingApprovals} pending approvals`}
                        </span>
                      </div>
                    </div>
                  </div>

                  <Link
                    href={`/t/${client.slug}/today`}
                    className="px-5 py-3 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold text-center shrink-0 transition"
                  >
                    {isAr ? "افتح مساحة العمل ←" : "Open Workspace →"}
                  </Link>
                </div>
              );
            })
          )}
        </div>
      </main>
    </div>
  );
}

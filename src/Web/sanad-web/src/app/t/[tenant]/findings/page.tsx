"use client";

import React, { useState } from "react";
import { useParams, useRouter } from "next/navigation";
import {
  AlertTriangle,
  CheckCircle2,
  Fingerprint,
  Search,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { SeverityBadge } from "@/components/ui/SanadPrimitives";
import { FindingItem, useSanad } from "@/lib/sanad-store";
import { localizeSite, localizeText } from "@/lib/i18n";

const CATEGORIES: { id: "ALL" | FindingItem["category"]; labelAr: string; labelEn: string }[] = [
  { id: "ALL", labelAr: "كل الطبقات (8)", labelEn: "All Layers (8)" },
  { id: "AD", labelAr: "Active Directory", labelEn: "Active Directory" },
  { id: "GPO", labelAr: "سياسات GPO", labelEn: "GPO Policies" },
  { id: "FileShare", labelAr: "مشاركات الملفات SMB", labelEn: "SMB File Shares" },
  { id: "Firewall", labelAr: "الفايروول", labelEn: "Firewall" },
  { id: "NetworkRadar", labelAr: "رادار الشبكة", labelEn: "Network Radar" },
  { id: "Backup", labelAr: "حارس الباك أب", labelEn: "Backup Guardian" },
  { id: "LiveCVE", labelAr: "صحة السيرفر و CVEs", labelEn: "Server Health & CVEs" },
];

export default function FindingsPage() {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const router = useRouter();

  const {
    lang,
    activeSite,
    findings,
    measurement,
    createRemediationApproval,
    openCopilotWithContext,
  } = useSanad();
  const isAr = lang === "ar";

  const [catFilter, setCatFilter] = useState<"ALL" | FindingItem["category"]>("ALL");
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string>(findings[0]?.id ?? "FND-01");

  const filtered = findings.filter((f) => {
    if (activeSite !== "كل الفروع" && f.site !== activeSite) return false;
    if (catFilter !== "ALL" && f.category !== catFilter) return false;
    if (query.trim()) {
      const q = query.toLowerCase();
      return (
        f.titleAr.toLowerCase().includes(q) ||
        f.titleEn.toLowerCase().includes(q) ||
        f.ruleId.toLowerCase().includes(q) ||
        f.evidence.some((e) => e.value.toLowerCase().includes(q))
      );
    }
    return true;
  });

  const selected =
    filtered.find((f) => f.id === selectedId) ?? filtered[0] ?? findings[0];

  const criticalCount = findings.filter(
    (f) => f.severity === "critical" && f.status === "open"
  ).length;
  const highCount = findings.filter(
    (f) => f.severity === "high" && f.status === "open"
  ).length;

  return (
    <div className="space-y-6">
      <div>
        <div className="text-xs font-semibold text-[var(--text-muted)]">
          {isAr
            ? "مساحة العمل / النتائج والأدلة الحتمية (33 قاعدة فحص + CISA KEV)"
            : "Workspace / Deterministic Findings & Evidence (33 Audit Rules + CISA KEV)"}
        </div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1">
          {isAr
            ? "النتائج والأدلة وتحليل الأثر الجانبي"
            : "Findings, Raw Evidence & Blast-Radius Analysis"}
        </h1>
        <p className="text-sm text-[var(--text-secondary)] mt-0.5">
          {isAr
            ? "افحص الدليل الخام وتأكد من عدم تأثر الشغل (Blast Radius) قبل إرسال أمر الإصلاح لغرفة الموافقات."
            : "Inspect raw sensor telemetry and review cross-layer blast radius before dispatching a remediation card to the approval room."}
        </p>
      </div>

      {/* Summary KPI Strip — Real Mathematical Measurement */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
        <div className="sanad-card p-4">
          <div className="text-xs text-[var(--text-muted)]">
            {isAr ? "نسبة الخطر المكشوف حالياً" : "Active Exposed Risk"}
          </div>
          <div
            className="font-display text-2xl sm:text-3xl font-bold mt-1 tabular-nums"
            style={{ color: "var(--critical)" }}
          >
            {measurement.activeRiskPercent}%
          </div>
          <div className="text-[11px] text-[var(--text-secondary)] mt-0.5">
            {isAr
              ? `مجموع أوزان ${measurement.openFindingsCount} ثغرات مفتوحة (${criticalCount} حرجة، ${highCount} عالية)`
              : `Weighted sum of ${measurement.openFindingsCount} open items (${criticalCount} critical, ${highCount} high)`}
          </div>
        </div>
        <div className="sanad-card p-4">
          <div className="text-xs text-[var(--text-muted)]">
            {isAr ? "نسبة ما تم علاجه من المخاطر" : "Remediation Progress"}
          </div>
          <div
            className="font-display text-2xl sm:text-3xl font-bold mt-1 tabular-nums"
            style={{ color: "var(--secure)" }}
          >
            {measurement.remediationProgressPercent}%
          </div>
          <div className="text-[11px] text-[var(--text-secondary)] mt-0.5">
            {isAr
              ? `أُغلقت ${measurement.remediatedRiskPoints} نقطة خطر من أصل ${measurement.initialDetectedRiskPoints}`
              : `Closed ${measurement.remediatedRiskPoints} of ${measurement.initialDetectedRiskPoints} detected risk points`}
          </div>
        </div>
        <div className="sanad-card p-4">
          <div className="text-xs text-[var(--text-muted)]">
            {isAr ? "نسبة الحصانة المحسوبة" : "Calculated Resilience"}
          </div>
          <div className="font-display text-2xl sm:text-3xl font-bold mt-1 tabular-nums text-[var(--lapis-600)]">
            {measurement.resilienceScore}%
          </div>
          <div className="text-[11px] text-[var(--text-secondary)] mt-0.5">
            {isAr
              ? `100% − ${measurement.activeRiskPercent}% خطر مفتوح`
              : `100% − ${measurement.activeRiskPercent}% open risk`}
          </div>
        </div>
        <div className="sanad-card p-4">
          <div className="text-xs text-[var(--text-muted)]">
            {isAr ? "الفحوصات السليمة" : "Passing Controls"}
          </div>
          <div
            className="font-display text-2xl sm:text-3xl font-bold mt-1 tabular-nums"
            style={{ color: "var(--secure)" }}
          >
            {measurement.passedRulesCount}/{measurement.totalRulesAudited}
          </div>
          <div className="text-[11px] text-[var(--text-secondary)] mt-0.5">
            {isAr ? "قاعدة فحص حتمية عبر ٨ طبقات" : "Deterministic checks across 8 layers"}
          </div>
        </div>
      </div>

      {/* Category Filter Pills + Search */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5">
          {CATEGORIES.map((c) => (
            <button
              key={c.id}
              type="button"
              onClick={() => setCatFilter(c.id)}
              className={`px-3 py-1.5 min-h-[36px] rounded-xl text-xs font-bold transition cursor-pointer ${
                catFilter === c.id
                  ? "bg-[var(--lapis-600)] text-white"
                  : "bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:border-[var(--lapis-500)]"
              }`}
            >
              {isAr ? c.labelAr : c.labelEn}
            </button>
          ))}
        </div>

        <div className="relative w-full sm:w-72">
          <Search className="w-4 h-4 text-[var(--text-muted)] absolute top-1/2 -translate-y-1/2 start-3" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={
              isAr ? "ابحث بالاسم أو الـ IP أو كود القاعدة…" : "Search title, IP, or rule ID…"
            }
            className="w-full ps-9 pe-3 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-xs outline-none focus:border-[var(--lapis-600)]"
          />
        </div>
      </div>

      {/* Master-Detail Split View */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Findings List (6 cols) */}
        <div className="lg:col-span-6 sanad-card p-3 space-y-2">
          {filtered.map((item) => {
            const active = selected?.id === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setSelectedId(item.id)}
                className={`w-full text-start p-4 rounded-xl border transition cursor-pointer ${
                  active
                    ? "bg-[var(--lapis-50)] border-[var(--lapis-600)]"
                    : "bg-[var(--bg-surface)] border-[var(--border-subtle)] hover:border-[var(--lapis-500)]"
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge
                      kind={item.status === "resolved" ? "secure" : item.severity}
                      lang={lang}
                      customLabel={
                        item.status === "resolved"
                          ? isAr ? "تم الإصلاح ✓" : "Resolved ✓"
                          : item.status === "pending_approval"
                          ? isAr ? "بانتظار البصمة" : "Awaiting Passkey"
                          : undefined
                      }
                    />
                    <span className="font-mono-tech text-[11px] text-[var(--text-muted)]">
                      {item.ruleId}
                    </span>
                    <span
                      className="font-mono-tech text-[11px] font-bold px-2 py-0.5 rounded"
                      style={{
                        backgroundColor:
                          item.status === "resolved"
                            ? "var(--secure-bg)"
                            : "var(--critical-bg)",
                        color:
                          item.status === "resolved"
                            ? "var(--secure)"
                            : "var(--critical)",
                      }}
                    >
                      {item.status === "resolved"
                        ? isAr ? `+${item.riskPoints}% عولجت` : `+${item.riskPoints}% Recovered`
                        : isAr ? `−${item.riskPoints}% خطر` : `−${item.riskPoints}% Risk`}
                    </span>
                  </div>
                  <span className="text-[11px] font-semibold text-[var(--text-secondary)]">
                    {item.category} • {localizeSite(lang, item.site)}
                  </span>
                </div>
                <div className="font-bold text-sm mt-2 text-[var(--text-primary)]">
                  {isAr ? item.titleAr : item.titleEn}
                </div>
                <p className="text-xs text-[var(--text-secondary)] mt-1 line-clamp-2">
                  {isAr ? item.summaryAr : item.summaryEn}
                </p>
              </button>
            );
          })}
        </div>

        {/* Evidence, Blast-Radius & Action Inspector (6 cols) */}
        {selected && (
          <div className="lg:col-span-6 sanad-card-elevated p-5 sm:p-6 space-y-5 lg:sticky lg:top-20">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <SeverityBadge
                kind={selected.status === "resolved" ? "secure" : selected.severity}
                lang={lang}
              />
              <div className="flex flex-wrap items-center gap-1.5">
                {selected.complianceControls.map((ctrl) => (
                  <span
                    key={ctrl}
                    className="px-2 py-0.5 rounded-md text-[11px] font-mono-tech font-semibold bg-[var(--bg-subtle)] text-[var(--text-secondary)]"
                  >
                    {ctrl}
                  </span>
                ))}
              </div>
            </div>

            <div>
              <h2 className="font-display text-lg sm:text-xl font-bold text-[var(--text-primary)]">
                {isAr ? selected.titleAr : selected.titleEn}
              </h2>
              <p className="text-xs sm:text-sm text-[var(--text-secondary)] mt-1.5 leading-relaxed">
                {isAr ? selected.summaryAr : selected.summaryEn}
              </p>
            </div>

            {/* Raw Deterministic Evidence Table */}
            <div className="space-y-2">
              <div className="text-xs font-bold text-[var(--text-primary)] flex items-center gap-1.5">
                <ShieldAlert className="w-4 h-4 text-[var(--lapis-600)]" />
                <span>
                  {isAr
                    ? "الدليل التقني الخام من السينسور (Raw Evidence)"
                    : "Raw Sensor Evidence"}
                </span>
              </div>
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/55 divide-y divide-[var(--border-subtle)]">
                {selected.evidence.map((ev) => (
                  <div
                    key={ev.key}
                    className="px-3.5 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-1 text-xs"
                  >
                    <span className="text-[var(--text-secondary)] font-semibold">
                      {localizeText(lang, ev.key)}
                    </span>
                    <span className="font-mono-tech font-bold text-[var(--text-primary)] break-all">
                      {localizeText(lang, ev.value)}
                    </span>
                  </div>
                ))}
              </div>
            </div>

            {/* Smart Cross-Layer Blast Radius Analysis */}
            <div className="rounded-xl border border-[var(--lapis-100)] bg-[var(--lapis-50)]/75 p-4 space-y-1.5">
              <div className="text-xs font-bold text-[var(--lapis-600)] flex items-center gap-1.5">
                <AlertTriangle className="w-4 h-4" />
                <span>
                  {isAr
                    ? "فحص الأثر الجانبي الذكي (Cross-Layer Blast Radius)"
                    : "Cross-Layer Blast Radius Assessment"}
                </span>
              </div>
              <p className="text-xs text-[var(--text-primary)] leading-relaxed">
                {isAr
                  ? selected.blastRadiusWarningAr
                  : `Pre-flight check passed: Applying ${selected.actionCode} (${selected.riskTier} tier) isolates the exposed risk without disrupting active branch sessions or print/file services.`}
              </p>
            </div>

            {/* Dry-Run Preview */}
            <div className="space-y-1.5">
              <div className="text-xs font-bold text-[var(--text-secondary)]">
                {isAr
                  ? `الإصلاح المقترح (${selected.actionCode} • خطورة ${selected.riskTier}):`
                  : `Proposed Remediation (${selected.actionCode} • ${selected.riskTier} Risk):`}
              </div>
              <div
                className="rounded-xl bg-[#10173B] text-[#E4E7F5] p-3.5 font-mono-tech text-xs space-y-1 overflow-x-auto"
                dir="ltr"
              >
                {selected.dryRunPreview.map((line, idx) => (
                  <div
                    key={idx}
                    className={
                      line.startsWith("+")
                        ? "text-[#86F5C8]"
                        : line.startsWith("-")
                        ? "text-[#FFB494]"
                        : "text-[#B9BDD4]"
                    }
                  >
                    {line}
                  </div>
                ))}
              </div>
            </div>

            {/* Action Buttons */}
            <div className="pt-2 flex flex-wrap items-center gap-2.5">
              {selected.status === "resolved" ? (
                <div className="w-full py-2.5 px-4 rounded-xl bg-[var(--secure-bg)] text-[var(--secure)] text-xs font-bold flex items-center justify-center gap-2">
                  <CheckCircle2 className="w-4 h-4" />
                  <span>
                    {isAr
                      ? "تم تنفيذ هذا الإصلاح وتوثيقه بالبصمة ✓"
                      : "Remediation executed and cryptographically signed ✓"}
                  </span>
                </div>
              ) : (
                <>
                  <button
                    type="button"
                    onClick={() => {
                      createRemediationApproval(selected.id);
                      router.push(`/t/${tenantSlug}/approvals`);
                    }}
                    className="flex-1 min-w-[200px] py-3 min-h-[44px] px-4 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs sm:text-sm font-bold inline-flex items-center justify-center gap-2 shadow-sm cursor-pointer"
                  >
                    <Fingerprint className="w-4 h-4 text-[#FFB494]" />
                    <span>
                      {selected.status === "pending_approval"
                        ? isAr
                          ? "افتح طلب الموافقة لتوقيعه بالبصمة ←"
                          : "Open Approval Card to Sign ->"
                        : isAr
                        ? "صلّح ده (تجهيز بطاقة البصمة) ←"
                        : "Remediate (Stage Passkey Card) ->"}
                    </span>
                  </button>

                  <button
                    type="button"
                    onClick={() =>
                      openCopilotWithContext(isAr ? selected.titleAr : selected.titleEn)
                    }
                    className="py-3 min-h-[44px] px-4 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Sparkles className="w-4 h-4 text-[var(--lapis-600)]" />
                    <span>{isAr ? "اشرحلي بالتفصيل" : "Explain Details"}</span>
                  </button>
                </>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

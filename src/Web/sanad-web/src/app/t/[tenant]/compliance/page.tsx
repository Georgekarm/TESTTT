"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { Download, ExternalLink, FileCheck2, Info } from "lucide-react";
import {
  MeasurementBreakdownPanel,
  SeverityBadge,
  ShieldRing,
} from "@/components/ui/SanadPrimitives";
import { useSanad } from "@/lib/sanad-store";
import { api } from "@/lib/api";

export default function ComplianceMatrixPage() {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const { findings, measurement, lang } = useSanad();
  const isAr = lang === "ar";

  const [selectedFw, setSelectedFw] = useState<"FRA_CBE" | "CIS_IG1">("FRA_CBE");
  const [exportStatus, setExportStatus] = useState<string | null>(null);

  const handleExportEvidence = async (format: "csv" | "json") => {
    setExportStatus(null);
    try {
      const content = await api.exportComplianceEvidence(tenantSlug, format);
      const blob = new Blob([content], {
        type: format === "csv" ? "text/csv;charset=utf-8" : "application/json;charset=utf-8",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `sanad-compliance-evidence-${tenantSlug}.${format}`;
      a.click();
      URL.revokeObjectURL(url);
      setExportStatus(
        format === "csv"
          ? isAr
            ? "تم تصدير حزمة أدلة الامتثال (CSV محمي ضد حقن المعادلات) مع إثبات سلسلة SHA-256."
            : "Exported compliance evidence bundle (formula-safe CSV) with SHA-256 chain proof."
          : isAr
          ? "تم تصدير حزمة الأدلة الموقّعة (JSON) متضمّنة إثبات سلامة سجل التدقيق."
          : "Exported signed audit evidence bundle (JSON) with forensic ledger integrity proof."
      );
    } catch (err) {
      setExportStatus(
        err instanceof Error
          ? err.message
          : isAr ? "تعذر تصدير حزمة الأدلة." : "Unable to export compliance evidence."
      );
    }
  };

  const controls = [
    {
      code: selectedFw === "FRA_CBE" ? "FRA-IAM-04 / CBE-IAM-02" : "CIS-5.3",
      domain: isAr
        ? "إغلاق حسابات الموظفين المغادرين فور تركهم العمل"
        : "Immediate revocation & isolation of offboarded employee accounts",
      evidenceSource: "Active Directory Mirror (lastLogonTimestamp & UAC)",
      linkedFinding: findings.find((f) => f.id === "FND-01"),
    },
    {
      code: selectedFw === "FRA_CBE" ? "FRA-NET-02 / CBE-NET-01" : "CIS-4.4",
      domain: isAr
        ? "حماية جدار الشبكة ومنع قواعد Any-Any وبورت RDP المكشوف"
        : "Perimeter firewall hardening — zero Any-Any rules or exposed RDP",
      evidenceSource: "Multi-Vendor Firewall Policy Auditor",
      linkedFinding: findings.find((f) => f.id === "FND-03"),
    },
    {
      code: selectedFw === "FRA_CBE" ? "FRA-BCP-01 / CBE-BCP-03" : "CIS-11.2",
      domain: isAr
        ? "انتظام النسخ الاحتياطي اليومي وعزله عن هجمات الفدية"
        : "Daily verified backups with ransomware domain isolation",
      evidenceSource: "Backup Guardian (Veeam Event ID 190 & Domain Isolation)",
      linkedFinding: findings.find((f) => f.id === "FND-04"),
    },
    {
      code: selectedFw === "FRA_CBE" ? "FRA-NET-04" : "CIS-4.8",
      domain: isAr
        ? "إغلاق البروتوكولات القديمة الخطرة (SMBv1 & WDigest)"
        : "Disable legacy insecure protocols (SMBv1 & WDigest cleartext)",
      evidenceSource: "GPO Intelligence (SANAD-Block-SMBv1 Verified)",
      linkedFinding: findings.find((f) => f.id === "FND-09"),
    },
    {
      code: selectedFw === "FRA_CBE" ? "FRA-AUD-01" : "CIS-8.2",
      domain: isAr
        ? "سجل مراجعة جنائي غير قابل للمسح وتوقيع مزدوج للتغييرات"
        : "Immutable SHA-256 audit ledger with two-person hardware approvals",
      evidenceSource: "Sanad SHA-256 Hash-Chained Ledger + 3-Lock Passkey",
      linkedFinding: undefined,
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="min-w-0">
          <div className="text-xs font-semibold text-[var(--text-muted)]">
            {isAr
              ? "مساحة العمل / جاهزية التفتيش الأمني في مصر والمعايير الفنية"
              : "Workspace / Egypt Regulatory Audit Readiness & Technical Benchmarks"}
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1">
            {isAr ? "جاهزية التفتيش والمعايير الأمنية" : "Audit Readiness & Compliance Matrix"}
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-0.5">
            {isAr
              ? "تجهيز آلي للأدلة المطلوبة عند تفتيش أمن المعلومات على الشركات في مصر (البنك المركزي CBE والرقابة المالية FRA ومعيار CIS العالمي)."
              : "Automated evidence mapping for Egypt CBE & FRA regulatory inspections alongside global CIS IG1 security controls."}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void handleExportEvidence("csv")}
            className="inline-flex items-center gap-1.5 px-3.5 py-2.5 min-h-[42px] rounded-xl border border-[var(--border-strong)] hover:border-[var(--lapis-600)] bg-[var(--bg-surface)] text-xs font-bold cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>{isAr ? "تصدير الأدلة (CSV)" : "Export Evidence (CSV)"}</span>
          </button>
          <button
            type="button"
            onClick={() => void handleExportEvidence("json")}
            className="inline-flex items-center gap-1.5 px-3.5 py-2.5 min-h-[42px] rounded-xl border border-[var(--border-strong)] hover:border-[var(--lapis-600)] bg-[var(--bg-surface)] text-xs font-bold cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>{isAr ? "حزمة التفتيش (JSON)" : "Audit Pack (JSON)"}</span>
          </button>
          <Link
            href={`/t/${tenantSlug}/reports`}
            className="inline-flex items-center gap-2 px-4 py-2.5 min-h-[42px] rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold"
          >
            <FileCheck2 className="w-4 h-4" />
            <span>{isAr ? "معاينة التقرير الجاهز للطباعة ←" : "Preview Printable Report ->"}</span>
          </Link>
        </div>
      </div>

      {exportStatus && (
        <div className="p-3.5 rounded-xl bg-[var(--secure-bg)] border border-[var(--secure)]/35 text-xs font-bold text-[var(--secure)]">
          {exportStatus}
        </div>
      )}

      {/* Plain-Language Explainer Box */}
      <div className="rounded-2xl border border-[var(--lapis-100)] bg-[var(--lapis-50)]/75 p-5 flex items-start gap-3.5">
        <Info className="w-5 h-5 text-[var(--lapis-600)] shrink-0 mt-0.5" />
        <div className="space-y-1 text-xs sm:text-sm">
          <div className="font-bold text-[var(--text-primary)]">
            {isAr ? "يعني إيه الصفحة دي ببساطة؟" : "What does this page give your company?"}
          </div>
          <p className="text-[var(--text-secondary)] leading-relaxed">
            {isAr
              ? "أي شركة مالية أو تمويلية أو تجارية كبيرة في مصر لما بيجيلها تفتيش دوري أو بتتعاقد مع بنك، بيتطلب منها إثبات عملي إنها بتقفل حسابات الموظفين اللي مشيوا، وعندها باك أب شغال، وقافلة البورتات الخطرة. بدل ما تقعد أسبوعين تجمع صور شاشات وملفات Excel، سَنَد بيحسب النسبة دي أوتوماتيك من الفحص الحقيقي ويربط كل بند بدليله."
              : "When auditors or banking partners inspect your business, they require live proof that departed staff accounts are locked, backups run daily, and risky ports are closed. Instead of spending two weeks collecting screenshots in spreadsheets, Sanad computes compliance coverage continuously and links each control directly to live telemetry."}
          </p>
        </div>
      </div>

      {/* 2 Dynamic Framework Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        {measurement.frameworks.map((fw) => {
          const active = fw.code === selectedFw;
          const fwTitle = isAr
            ? fw.nameAr
            : fw.code === "FRA_CBE"
            ? "Egypt FRA & CBE Security Readiness"
            : "CIS Controls v8 (IG1 Baseline)";
          const fwSub = isAr
            ? fw.subtitleAr
            : fw.code === "FRA_CBE"
            ? "Financial Regulatory Authority & Central Bank of Egypt technical audit controls"
            : "Essential cyber hygiene controls for SMEs and multi-branch networks";

          return (
            <button
              key={fw.code}
              type="button"
              onClick={() => setSelectedFw(fw.code)}
              className={`text-start p-5 sm:p-6 rounded-2xl border transition cursor-pointer flex items-center justify-between gap-4 ${
                active
                  ? "bg-[var(--lapis-50)] border-2 border-[var(--lapis-600)] shadow-sm"
                  : "bg-[var(--bg-surface)] border-[var(--border-subtle)] hover:border-[var(--lapis-500)]"
              }`}
            >
              <div className="space-y-1.5 min-w-0">
                <div className="font-bold text-sm sm:text-base">{fwTitle}</div>
                <p className="text-xs text-[var(--text-secondary)]">{fwSub}</p>
                <div className="text-xs font-mono-tech font-bold text-[var(--lapis-600)] pt-1">
                  {isAr
                    ? `${fw.passedControls} من أصل ${fw.totalControls} بند مستوفى بالدليل الحي`
                    : `${fw.passedControls} of ${fw.totalControls} controls verified by live telemetry`}
                </div>
              </div>
              <ShieldRing score={fw.coveragePercent} size={96} />
            </button>
          );
        })}
      </div>

      {/* Live Mathematical Pillars Breakdown */}
      <MeasurementBreakdownPanel measurement={measurement} lang={lang} compact />

      {/* Controls & Evidence Table */}
      <div className="sanad-card overflow-x-auto">
        <table className="w-full min-w-[640px] text-start text-xs">
          <thead className="bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
            <tr>
              <th className="p-3.5 text-start">{isAr ? "رقم البند" : "Control ID"}</th>
              <th className="p-3.5 text-start">
                {isAr ? "المطلوب في التفتيش" : "Audit Requirement"}
              </th>
              <th className="p-3.5 text-start">
                {isAr ? "مصدر الدليل الآلي من الشبكة" : "Automated Evidence Source"}
              </th>
              <th className="p-3.5 text-start">{isAr ? "الحالة الفعلية" : "Live Status"}</th>
              <th className="p-3.5 text-end">{isAr ? "الدليل" : "Evidence"}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--border-subtle)]">
            {controls.map((c) => {
              const resolved =
                !c.linkedFinding || c.linkedFinding.status === "resolved";
              return (
                <tr key={c.code} className="hover:bg-[var(--bg-subtle)]/35">
                  <td className="p-3.5 font-mono-tech font-bold text-[var(--lapis-600)]">
                    {c.code}
                  </td>
                  <td className="p-3.5 font-bold">{c.domain}</td>
                  <td className="p-3.5 font-mono-tech text-[11px] text-[var(--text-secondary)]">
                    {c.evidenceSource}
                  </td>
                  <td className="p-3.5">
                    {resolved ? (
                      <SeverityBadge
                        kind="secure"
                        lang={lang}
                        customLabel={isAr ? "مستوفى بالدليل ✓" : "Verified ✓"}
                      />
                    ) : (
                      <SeverityBadge
                        kind="warning"
                        lang={lang}
                        customLabel={
                          isAr
                            ? `ثغرة مفتوحة (−${c.linkedFinding?.riskPoints ?? 0}%)`
                            : `Open Risk (−${c.linkedFinding?.riskPoints ?? 0}%)`
                        }
                      />
                    )}
                  </td>
                  <td className="p-3.5 text-end">
                    <Link
                      href={
                        c.linkedFinding
                          ? `/t/${tenantSlug}/findings`
                          : `/t/${tenantSlug}/activity`
                      }
                      className="inline-flex items-center gap-1 text-[var(--lapis-600)] font-bold hover:underline"
                    >
                      <span>{isAr ? "عرض الدليل" : "View Evidence"}</span>
                      <ExternalLink className="w-3 h-3" />
                    </Link>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

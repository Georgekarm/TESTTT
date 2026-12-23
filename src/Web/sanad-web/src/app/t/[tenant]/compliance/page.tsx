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
          ? "تم تصدير حزمة أدلة الامتثال (CSV محمي ضد حقن المعادلات) مع إثبات سلسلة SHA-256."
          : "تم تصدير حزمة الأدلة الموقّعة (JSON) متضمّنة إثبات سلامة سجل التدقيق."
      );
    } catch (err) {
      setExportStatus(err instanceof Error ? err.message : "تعذر تصدير حزمة الأدلة.");
    }
  };

  const controls = [
    {
      code: selectedFw === "FRA_CBE" ? "FRA-IAM-04 / CBE-IAM-02" : "CIS-5.3",
      domain: "إغلاق حسابات الموظفين المغادرين فور تركهم العمل",
      evidenceSource: "Active Directory Mirror (lastLogonTimestamp & UAC)",
      linkedFinding: findings.find((f) => f.id === "FND-01"),
    },
    {
      code: selectedFw === "FRA_CBE" ? "FRA-NET-02 / CBE-NET-01" : "CIS-4.4",
      domain: "حماية جدار الشبكة ومنع قواعد Any-Any وبورت RDP المكشوف",
      evidenceSource: "Multi-Vendor Firewall Policy Auditor",
      linkedFinding: findings.find((f) => f.id === "FND-03"),
    },
    {
      code: selectedFw === "FRA_CBE" ? "FRA-BCP-01 / CBE-BCP-03" : "CIS-11.2",
      domain: "انتظام النسخ الاحتياطي اليومي وعزله عن هجمات الفدية",
      evidenceSource: "Backup Guardian (Veeam Event ID 190 & Domain Isolation)",
      linkedFinding: findings.find((f) => f.id === "FND-04"),
    },
    {
      code: selectedFw === "FRA_CBE" ? "FRA-NET-04" : "CIS-4.8",
      domain: "إغلاق البروتوكولات القديمة الخطرة (SMBv1 & WDigest)",
      evidenceSource: "GPO Intelligence (SANAD-Block-SMBv1 Verified)",
      linkedFinding: findings.find((f) => f.id === "FND-09"),
    },
    {
      code: selectedFw === "FRA_CBE" ? "FRA-AUD-01" : "CIS-8.2",
      domain: "سجل مراجعة جنائي غير قابل للمسح وتوقيع مزدوج للتغييرات",
      evidenceSource: "Sanad SHA-256 Hash-Chained Ledger + 3-Lock Passkey",
      linkedFinding: undefined,
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="text-xs font-semibold text-[var(--text-muted)]">
            مساحة العمل / جاهزية التفتيش الأمني في مصر والمعايير الفنية
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1">
            جاهزية التفتيش والمعايير الأمنية
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-0.5">
            تجهيز آلي للأدلة المطلوبة عند تفتيش أمن المعلومات على الشركات في مصر (البنك المركزي CBE والرقابة المالية FRA ومعيار CIS العالمي).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void handleExportEvidence("csv")}
            className="inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-xl border border-[var(--border-strong)] hover:border-[var(--lapis-600)] bg-[var(--bg-surface)] text-xs font-bold cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>تصدير الأدلة (CSV)</span>
          </button>
          <button
            type="button"
            onClick={() => void handleExportEvidence("json")}
            className="inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-xl border border-[var(--border-strong)] hover:border-[var(--lapis-600)] bg-[var(--bg-surface)] text-xs font-bold cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>حزمة التفتيش (JSON)</span>
          </button>
          <Link
            href={`/t/${tenantSlug}/reports`}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold"
          >
            <FileCheck2 className="w-4 h-4" />
            <span>معاينة التقرير الجاهز للطباعة ←</span>
          </Link>
        </div>
      </div>

      {exportStatus && (
        <div className="p-3.5 rounded-xl bg-[var(--secure-bg)] border border-[var(--secure)]/35 text-xs font-bold text-[var(--secure)]">
          {exportStatus}
        </div>
      )}

      {/* Plain-Language Explainer Box for Non-Compliance Specialists */}
      <div className="rounded-2xl border border-[var(--lapis-100)] bg-[var(--lapis-50)]/75 p-5 flex items-start gap-3.5">
        <Info className="w-5 h-5 text-[var(--lapis-600)] shrink-0 mt-0.5" />
        <div className="space-y-1 text-xs sm:text-sm">
          <div className="font-bold text-[var(--text-primary)]">
            يعني إيه الصفحة دي ببساطة؟
          </div>
          <p className="text-[var(--text-secondary)] leading-relaxed">
            أي شركة مالية أو تمويلية أو تجارية كبيرة في مصر لما بيجيلها تفتيش دوري أو بتتعاقد مع بنك، بيتطلب منها إثبات عملي إنها بتقفل حسابات الموظفين اللي مشيوا، وعندها باك أب شغال، وقافلة البورتات الخطرة. بدل ما تقعد أسبوعين تجمع صور شاشات وملفات Excel، سَنَد بيحسب النسبة دي أوتوماتيك من الفحص الحقيقي ويربط كل بند بدليله.
          </p>
        </div>
      </div>

      {/* 2 Dynamic Framework Cards (Egypt FRA/CBE + Global CIS IG1 — Zero Saudi) */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        {measurement.frameworks.map((fw) => {
          const active = fw.code === selectedFw;
          return (
            <button
              key={fw.code}
              type="button"
              onClick={() => setSelectedFw(fw.code)}
              className={`text-start p-6 rounded-2xl border transition cursor-pointer flex items-center justify-between gap-4 ${
                active
                  ? "bg-[var(--lapis-50)] border-2 border-[var(--lapis-600)] shadow-sm"
                  : "bg-[var(--bg-surface)] border-[var(--border-subtle)] hover:border-[var(--lapis-500)]"
              }`}
            >
              <div className="space-y-1.5">
                <div className="font-bold text-sm sm:text-base">{fw.nameAr}</div>
                <p className="text-xs text-[var(--text-secondary)]">
                  {fw.subtitleAr}
                </p>
                <div className="text-xs font-mono-tech font-bold text-[var(--lapis-600)] pt-1">
                  {fw.passedControls} من أصل {fw.totalControls} بند مستوفى بالدليل الحي
                </div>
              </div>
              <ShieldRing score={fw.coveragePercent} size={102} />
            </button>
          );
        })}
      </div>

      {/* Live Mathematical Pillars Breakdown */}
      <MeasurementBreakdownPanel measurement={measurement} lang={lang} compact />

      {/* Controls & Evidence Table */}
      <div className="sanad-card overflow-x-auto">
        <table className="w-full text-start text-xs">
          <thead className="bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
            <tr>
              <th className="p-3.5 text-start">رقم البند</th>
              <th className="p-3.5 text-start">المطلوب في التفتيش</th>
              <th className="p-3.5 text-start">مصدر الدليل الآلي من الشبكة</th>
              <th className="p-3.5 text-start">الحالة الفعلية</th>
              <th className="p-3.5 text-end">الدليل</th>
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
                      <SeverityBadge kind="secure" customLabel="مستوفى بالدليل ✓" />
                    ) : (
                      <SeverityBadge
                        kind="warning"
                        customLabel={`ثغرة مفتوحة (−${c.linkedFinding?.riskPoints ?? 0}%)`}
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
                      <span>عرض الدليل</span>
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

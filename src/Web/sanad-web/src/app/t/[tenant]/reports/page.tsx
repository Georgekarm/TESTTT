"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import {
  CheckCircle2,
  FileCheck2,
  Printer,
  ShieldCheck,
} from "lucide-react";
import { SanadLogo } from "@/components/brand/SanadLogo";
import { SanadSelect } from "@/components/ui/SanadPrimitives";
import { useSanad } from "@/lib/sanad-store";
import { localizeSite } from "@/lib/i18n";

type ReportPreset = "ceo" | "audit" | "infra";

export default function ReportsPage() {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const {
    lang,
    resilienceScore,
    findings,
    adUsers,
    firewalls,
    networkAssets,
    approvals,
  } = useSanad();
  const uiAr = lang === "ar";

  const [reportType, setReportType] = useState<ReportPreset>("ceo");
  const [reportLang, setReportLang] = useState<"ar" | "en">(lang);
  const [includeFindingsTable, setIncludeFindingsTable] = useState(true);
  const [includeSignatures, setIncludeSignatures] = useState(true);

  useEffect(() => {
    setReportLang(lang);
  }, [lang]);

  const openFindings = findings.filter((f) => f.status === "open");
  const resolvedFindings = findings.filter((f) => f.status === "resolved");
  const executedApprovals = approvals.filter((a) => a.status === "executed");
  const isAr = reportLang === "ar";

  const docTitle =
    reportType === "ceo"
      ? isAr
        ? "التقرير التنفيذي الشهري لأمان واستمرارية الأعمال"
        : "Monthly Executive Security & Continuity Report"
      : reportType === "audit"
      ? isAr
        ? "تقرير جاهزية التفتيش الأمني والحوكمة"
        : "Audit & Security Governance Readiness Report"
      : isAr
      ? "التقرير الفني لحالة البنية التحتية والشبكات"
      : "Technical Infrastructure & Network Posture Report";

  const docRef =
    reportType === "ceo"
      ? "SND-EXEC-2026-12"
      : reportType === "audit"
      ? "SND-AUD-2026-12"
      : "SND-INF-2026-12";

  return (
    <div className="space-y-6">
      {/* ================= CLEAN NON-PRINTING TOOLBAR ================= */}
      <div className="no-print space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="min-w-0">
            <h1 className="font-display text-2xl sm:text-3xl font-bold">
              {uiAr ? "التقارير الرسمية القابلة للطباعة (A4)" : "Printable Official A4 Reports"}
            </h1>
            <p className="text-sm text-[var(--text-secondary)] mt-0.5">
              {uiAr
                ? "معاينة حقيقية بحجم ورقة A4 جاهزة للطباعة المباشرة أو الحفظ كـ PDF رسمي بدون أي عناصر من واجهة الموقع."
                : "Authentic A4 board-ready document preview ready for direct printing or clean PDF export without dashboard chrome."}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <Link
              href={`/t/${tenantSlug}/compliance`}
              className="inline-flex items-center gap-2 px-4 py-2.5 min-h-[42px] rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] hover:border-[var(--lapis-600)] text-xs sm:text-sm font-bold transition"
            >
              <FileCheck2 className="w-4 h-4 text-[var(--lapis-600)]" />
              <span>
                {uiAr ? "حزمة أدلة الامتثال (FRA / CBE)" : "Compliance Evidence (FRA / CBE)"}
              </span>
            </Link>
            <button
              type="button"
              onClick={() => window.print()}
              className="inline-flex items-center gap-2 px-5 py-2.5 min-h-[42px] rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs sm:text-sm font-bold shadow-md transition cursor-pointer"
            >
              <Printer className="w-4 h-4" />
              <span>
                {uiAr ? "طباعة / حفظ كـ PDF رسمي (A4)" : "Print / Save Official PDF (A4)"}
              </span>
            </button>
          </div>
        </div>

        <div className="sanad-card p-4 flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-3 w-full sm:w-auto">
            <div className="w-full sm:w-64">
              <SanadSelect
                compact
                lang={lang}
                value={reportType}
                onChange={(v) => setReportType(v as ReportPreset)}
                options={[
                  {
                    value: "ceo",
                    label: uiAr
                      ? "تقرير مجلس الإدارة والمدير التنفيذي"
                      : "Board & Executive Brief",
                  },
                  {
                    value: "audit",
                    label: uiAr
                      ? "تقرير جاهزية التفتيش الأمني (مصر)"
                      : "Security Audit Readiness (Egypt)",
                  },
                  {
                    value: "infra",
                    label: uiAr
                      ? "التقرير الفني للشبكة والدومين"
                      : "Technical Network & Domain Report",
                  },
                ]}
              />
            </div>

            <div className="inline-flex rounded-xl p-1 bg-[var(--bg-subtle)]">
              <button
                type="button"
                onClick={() => setReportLang("ar")}
                className={`px-3 py-1.5 rounded-lg text-xs font-bold transition cursor-pointer ${
                  isAr
                    ? "bg-[var(--bg-surface)] text-[var(--lapis-600)] shadow-xs"
                    : "text-[var(--text-secondary)]"
                }`}
              >
                {uiAr ? "العربية" : "Arabic"}
              </button>
              <button
                type="button"
                onClick={() => setReportLang("en")}
                className={`px-3 py-1.5 rounded-lg text-xs font-bold transition cursor-pointer ${
                  !isAr
                    ? "bg-[var(--bg-surface)] text-[var(--lapis-600)] shadow-xs"
                    : "text-[var(--text-secondary)]"
                }`}
              >
                English
              </button>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-4 text-xs font-semibold text-[var(--text-secondary)]">
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={includeFindingsTable}
                onChange={(e) => setIncludeFindingsTable(e.target.checked)}
                className="accent-[var(--lapis-600)] w-4 h-4 rounded"
              />
              <span>
                {uiAr ? "جدول الملاحظات والإجراءات" : "Findings & Actions Register"}
              </span>
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={includeSignatures}
                onChange={(e) => setIncludeSignatures(e.target.checked)}
                className="accent-[var(--lapis-600)] w-4 h-4 rounded"
              />
              <span>{uiAr ? "خانة الاعتماد والتوقيعات" : "Official Sign-Off Block"}</span>
            </label>
          </div>
        </div>
      </div>

      {/* ================= AUTHENTIC A4 DOCUMENT CANVAS (2 FORMAL PAGES) ================= */}
      <div dir={isAr ? "rtl" : "ltr"} className="space-y-8 pb-10">
        {/* ---------- A4 PAGE 1: OFFICIAL LETTERHEAD + EXECUTIVE BRIEF ---------- */}
        <article className="print-a4-sheet mx-auto max-w-[820px] bg-white text-[#141726] rounded-xl border border-[#DCD6C8] shadow-xl overflow-hidden">
          <div className="h-2 bg-[#151E4D]" />

          <div className="p-5 sm:p-11 space-y-8 min-h-[820px] sm:min-h-[1040px] flex flex-col justify-between">
            <div className="space-y-8">
              {/* Official Document Letterhead */}
              <div className="flex flex-wrap items-start justify-between gap-4 pb-6 border-b-2 border-[#151E4D]/15">
                <div className="space-y-2">
                  <SanadLogo size="md" lang={reportLang} />
                  <div className="text-xs text-[#5A6075]">
                    {isAr
                      ? "منصة سَنَد لحوكمة وتأمين البنية التحتية — تقرير موثّق"
                      : "Sanad Infrastructure Governance & Security Platform"}
                  </div>
                </div>

                <div className="text-end text-xs space-y-1 text-[#4A4F63]">
                  <div className="inline-block px-2.5 py-0.5 rounded bg-[#F3F5FE] text-[#2440C9] font-mono-tech font-bold">
                    {docRef}
                  </div>
                  <div className="font-bold text-[#141726]">
                    {isAr ? "شركة النيل للتجارة" : "Nile Trading Co."}
                  </div>
                  <div>{isAr ? "تاريخ الإصدار: 22 ديسمبر 2026" : "Issued: Dec 22, 2026"}</div>
                  <div className="text-[11px] text-[#C81E4A] font-bold">
                    {isAr ? "سري • للاستخدام الإداري والرقابي" : "CONFIDENTIAL"}
                  </div>
                </div>
              </div>

              {/* Document Title Block */}
              <div className="space-y-2">
                <div className="text-xs font-bold text-[#2440C9] uppercase tracking-wider">
                  {isAr ? "مستند رسمي صادر عن نظام المراقبة المستمرة" : "OFFICIAL POSTURE REPORT"}
                </div>
                <h2 className="font-display text-xl sm:text-3xl font-bold text-[#141726] leading-snug">
                  {docTitle}
                </h2>
                <p className="text-sm text-[#4A4F63] leading-relaxed">
                  {isAr
                    ? "يلخّص هذا التقرير الحالة الفعلية للبنية التحتية وأمان الشبكات وحسابات الموظفين في فروع القاهرة والإسكندرية، استناداً إلى القراءات المباشرة من السيرفرات وأجهزة الحماية وسجل الموافقات الموقّع رقمياً."
                    : "This document summarizes the verified security posture across Cairo and Alexandria branches based on live server, firewall, and signed approval telemetry."}
                </p>
              </div>

              {/* Formal 4-Box KPI Summary Grid */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3.5">
                {[
                  {
                    label: isAr ? "مؤشر الأمان العام" : "Security Index",
                    val: `${resilienceScore}%`,
                    accent: "#2440C9",
                  },
                  {
                    label: isAr ? "نقاط تم إغلاقها" : "Issues Resolved",
                    val: `${resolvedFindings.length}`,
                    accent: "#1A9E6F",
                  },
                  {
                    label: isAr ? "نقاط قيد المعالجة" : "Open Items",
                    val: `${openFindings.length}`,
                    accent: openFindings.length > 0 ? "#C81E4A" : "#1A9E6F",
                  },
                  {
                    label: isAr ? "الأصول الخاضعة للمراقبة" : "Monitored Assets",
                    val: `${networkAssets.length + adUsers.length}`,
                    accent: "#151E4D",
                  },
                ].map((box) => (
                  <div
                    key={box.label}
                    className="p-4 rounded-lg border border-[#E2DDD2] bg-[#FAF8F4]"
                  >
                    <div className="text-[11px] font-bold text-[#5A6075]">
                      {box.label}
                    </div>
                    <div
                      className="font-display text-2xl sm:text-3xl font-bold mt-1 tabular-nums"
                      style={{ color: box.accent }}
                    >
                      {box.val}
                    </div>
                  </div>
                ))}
              </div>

              {/* Structured Domain Readiness Section */}
              <div className="space-y-3">
                <h3 className="font-bold text-sm text-[#151E4D] border-b border-[#E6E0D4] pb-2">
                  {isAr ? "١. ملخص الحالة حسب محاور البنية التحتية" : "1. Infrastructure Pillar Summary"}
                </h3>

                <div className="border border-[#E2DDD2] rounded-lg overflow-x-auto">
                  <table className="w-full min-w-[460px] text-xs">
                    <thead className="bg-[#F2EEE6] text-[#151E4D]">
                      <tr>
                        <th className="p-3 text-start font-bold">
                          {isAr ? "المحور" : "Domain"}
                        </th>
                        <th className="p-3 text-start font-bold">
                          {isAr ? "النطاق المفحوص" : "Scope Audited"}
                        </th>
                        <th className="p-3 text-start font-bold">
                          {isAr ? "الوضع الحالي" : "Current Status"}
                        </th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#EAE5DB]">
                      <tr>
                        <td className="p-3 font-bold">
                          {isAr ? "الهوية وحسابات الموظفين (AD)" : "Identity & Accounts"}
                        </td>
                        <td className="p-3 text-[#4A4F63]">
                          {adUsers.length}{" "}
                          {isAr ? "حسابات رئيسية و 5 وحدات تنظيمية" : "core accounts & 5 OUs"}
                        </td>
                        <td className="p-3 font-bold text-[#D99A0B]">
                          {isAr ? "قيد المراجعة (عزل حساب مغادر)" : "Action In Progress"}
                        </td>
                      </tr>
                      <tr>
                        <td className="p-3 font-bold">
                          {isAr ? "جدران الحماية (Firewalls)" : "Perimeter Firewalls"}
                        </td>
                        <td className="p-3 text-[#4A4F63]">
                          {firewalls.length}{" "}
                          {isAr ? "أجهزة حماية فعّالة" : "active firewall appliances"}
                        </td>
                        <td className="p-3 font-bold text-[#C81E4A]">
                          {isAr ? "يتطلب إغلاق قاعدة مؤقتة مفتوحة" : "Permissive Rule Flagged"}
                        </td>
                      </tr>
                      <tr>
                        <td className="p-3 font-bold">
                          {isAr ? "النسخ الاحتياطي واستمرارية العمل" : "Backups & Continuity"}
                        </td>
                        <td className="p-3 text-[#4A4F63]">
                          {isAr ? "خادم النسخ الاحتياطي ومجلدات المالية" : "Backup Server & Finance Shares"}
                        </td>
                        <td className="p-3 font-bold text-[#1A9E6F]">
                          {isAr ? "تحت الرصد اليومي المباشر" : "Monitored Daily"}
                        </td>
                      </tr>
                      <tr>
                        <td className="p-3 font-bold">
                          {isAr ? "أجهزة الشبكة والانضمام للدومين" : "Endpoints & Domain Join"}
                        </td>
                        <td className="p-3 text-[#4A4F63]">
                          {networkAssets.length}{" "}
                          {isAr ? "جهاز مكتشف على الشبكة" : "discovered LAN assets"}
                        </td>
                        <td className="p-3 font-bold text-[#2440C9]">
                          {isAr ? "تتبع آلي مستمر للأجهزة الغريبة" : "Continuous Radar Active"}
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Key Executive Recommendations */}
              <div className="space-y-3">
                <h3 className="font-bold text-sm text-[#151E4D] border-b border-[#E6E0D4] pb-2">
                  {isAr ? "٢. أهم التوصيات والقرارات المقترحة" : "2. Key Executive Takeaways"}
                </h3>
                <div className="space-y-2 text-xs text-[#2E3347] leading-relaxed">
                  {[
                    isAr
                      ? "تُنفَّذ جميع تعديلات الأمان عبر نظام الموافقة الثنائية بالبصمة (WebAuthn) دون أي تدخل عشوائي أو توقف للعمل."
                      : "All security remediations execute strictly via signed WebAuthn approvals with zero service disruption.",
                    isAr
                      ? "تم توثيق سجل كامل لجميع التغييرات غير القابل للتعديل (SHA-256) لدعم مراجعات الجهات الرقابية في مصر."
                      : "An immutable SHA-256 ledger logs every change to support regulatory inspections.",
                    isAr
                      ? "يُوصى باستكمال اعتماد النقاط المفتوحة في الصفحة التالية لرفع مؤشر الأمان فوق 90% خلال الأسبوع الجاري."
                      : "Completing the open items listed on Page 2 elevates the security index above 90%.",
                  ].map((line, i) => (
                    <div key={i} className="flex items-start gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[#1A9E6F] shrink-0 mt-0.5" />
                      <span>{line}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            <footer className="pt-4 border-t border-[#E6E0D4] flex items-center justify-between text-[11px] text-[#7C8197]">
              <span>
                {isAr
                  ? "صادر إلكترونياً عن منصة سَنَد • شركة النيل للتجارة"
                  : "Electronically issued by Sanad • Nile Trading Co."}
              </span>
              <span className="font-mono-tech font-bold">
                {isAr ? "صفحة 1 من 2" : "Page 1 of 2"}
              </span>
            </footer>
          </div>
        </article>

        {/* ---------- A4 PAGE 2: DETAILED AUDIT TABLE & FORMAL SIGNATURES ---------- */}
        {(includeFindingsTable || includeSignatures) && (
          <article className="print-a4-sheet mx-auto max-w-[820px] bg-white text-[#141726] rounded-xl border border-[#DCD6C8] shadow-xl overflow-hidden">
            <div className="h-1.5 bg-[#2440C9]" />

            <div className="p-5 sm:p-11 space-y-8 min-h-[820px] sm:min-h-[1040px] flex flex-col justify-between">
              <div className="space-y-8">
                <div className="flex flex-wrap items-center justify-between gap-2 pb-4 border-b border-[#E6E0D4] text-xs text-[#5A6075]">
                  <span className="font-bold text-[#151E4D]">{docTitle}</span>
                  <span className="font-mono-tech">{docRef}</span>
                </div>

                {includeFindingsTable && (
                  <div className="space-y-3">
                    <h3 className="font-bold text-sm text-[#151E4D] flex items-center gap-2">
                      <FileCheck2 className="w-4 h-4 text-[#2440C9]" />
                      <span>
                        {isAr
                          ? "٣. سجل الملاحظات الفنية وحالة المعالجة"
                          : "3. Technical Findings & Remediation Register"}
                      </span>
                    </h3>

                    <div className="border border-[#E2DDD2] rounded-lg overflow-x-auto">
                      <table className="w-full min-w-[520px] text-xs">
                        <thead className="bg-[#F2EEE6] text-[#151E4D]">
                          <tr>
                            <th className="p-2.5 text-start font-bold">ID</th>
                            <th className="p-2.5 text-start font-bold">
                              {isAr ? "البند" : "Item"}
                            </th>
                            <th className="p-2.5 text-start font-bold">
                              {isAr ? "الفرع" : "Site"}
                            </th>
                            <th className="p-2.5 text-start font-bold">
                              {isAr ? "الأولوية" : "Priority"}
                            </th>
                            <th className="p-2.5 text-start font-bold">
                              {isAr ? "الحالة" : "Status"}
                            </th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[#EAE5DB]">
                          {findings.map((f) => (
                            <tr key={f.id}>
                              <td className="p-2.5 font-mono-tech font-bold text-[#2440C9]">
                                {f.id}
                              </td>
                              <td className="p-2.5 font-semibold text-[#141726]">
                                {isAr ? f.titleAr : f.titleEn}
                              </td>
                              <td className="p-2.5 text-[#5A6075]">
                                {localizeSite(reportLang, f.site)}
                              </td>
                              <td className="p-2.5 font-bold">
                                <span
                                  style={{
                                    color:
                                      f.severity === "critical"
                                        ? "#C81E4A"
                                        : f.severity === "high"
                                        ? "#E4572E"
                                        : "#D99A0B",
                                  }}
                                >
                                  {f.severity === "critical"
                                    ? isAr ? "حرج" : "Critical"
                                    : f.severity === "high"
                                    ? isAr ? "عالي" : "High"
                                    : isAr ? "متوسط" : "Medium"}
                                </span>
                              </td>
                              <td className="p-2.5 font-bold">
                                {f.status === "resolved" ? (
                                  <span className="text-[#1A9E6F]">
                                    {isAr ? "مُعالج ✓" : "Resolved ✓"}
                                  </span>
                                ) : f.status === "pending_approval" ? (
                                  <span className="text-[#2440C9]">
                                    {isAr ? "بانتظار البصمة" : "Pending Sign-Off"}
                                  </span>
                                ) : (
                                  <span className="text-[#C81E4A]">
                                    {isAr ? "مفتوح" : "Open"}
                                  </span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>

                    {executedApprovals.length > 0 && (
                      <div className="p-4 rounded-lg bg-[#E7F6F0] border border-[#1A9E6F]/25 text-xs text-[#145C42] flex items-center gap-2">
                        <ShieldCheck className="w-4 h-4 shrink-0" />
                        <span>
                          {isAr
                            ? `تم تنفيذ ${executedApprovals.length} إجراءات إصلاح بنجاح بعد توقيع البصمة الإلكترونية.`
                            : `${executedApprovals.length} remediation actions executed under verified passkey signatures.`}
                        </span>
                      </div>
                    )}
                  </div>
                )}

                {includeSignatures && (
                  <div className="space-y-4 pt-4">
                    <h3 className="font-bold text-sm text-[#151E4D] border-b border-[#E6E0D4] pb-2">
                      {isAr ? "٤. الاعتماد والتوقيعات الرسمية" : "4. Official Sign-Off"}
                    </h3>

                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                      {[
                        {
                          role: isAr ? "إعداد: مدير نظم المعلومات" : "Prepared By: IT Lead",
                          name: isAr ? "م. كريم عادل" : "Eng. Karim Adel",
                        },
                        {
                          role: isAr ? "مراجعة: المراقب الأمني" : "Reviewed By: Security Approver",
                          name: isAr ? "أ. منى الشاذلي" : "Mona El-Shazly",
                        },
                        {
                          role: isAr ? "اعتماد: المدير التنفيذي" : "Approved By: Chief Executive",
                          name: isAr ? "أ. طارق المنصور" : "Tarek El-Mansour",
                        },
                      ].map((sig) => (
                        <div
                          key={sig.role}
                          className="p-4 rounded-lg border border-dashed border-[#C9C0AF] space-y-6"
                        >
                          <div>
                            <div className="text-[11px] font-bold text-[#5A6075]">
                              {sig.role}
                            </div>
                            <div className="text-xs font-bold text-[#141726] mt-0.5">
                              {sig.name}
                            </div>
                          </div>
                          <div className="pt-4 border-t border-[#E6E0D4] flex justify-between text-[10px] text-[#7C8197]">
                            <span>{isAr ? "التوقيع:" : "Signature:"}</span>
                            <span>____ / ____ / 2026</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              <footer className="pt-4 border-t border-[#E6E0D4] flex items-center justify-between text-[11px] text-[#7C8197]">
                <span className="font-mono-tech">
                  SHA-256 Ledger Verified • Sanad Governance
                </span>
                <span className="font-mono-tech font-bold">
                  {isAr ? "صفحة 2 من 2" : "Page 2 of 2"}
                </span>
              </footer>
            </div>
          </article>
        )}
      </div>
    </div>
  );
}

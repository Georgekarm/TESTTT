"use client";


import React, { useState } from "react";
import Link from "next/link";
import {
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Lock,
  Plus,
  Radar,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { SanadLogo } from "@/components/brand/SanadLogo";
import { SanadSelect } from "@/components/ui/SanadPrimitives";
import { useSanad } from "@/lib/sanad-store";
import {
  containsUnsafePayload,
  validateCompanyName,
  validateEmail,
  validatePersonName,
  validatePhone,
} from "@/lib/security-validation";

const SECTORS = [
  { ar: "التجارة والتوزيع", en: "Trading & Distribution" },
  { ar: "التصنيع والمصانع", en: "Manufacturing" },
  { ar: "الخدمات المالية", en: "Financial Services" },
  { ar: "المقاولات والعقارات", en: "Real Estate" },
  { ar: "الرعاية الصحية", en: "Healthcare" },
  { ar: "التكنولوجيا", en: "Technology" },
];

export default function AssessmentRequestPage() {
  const { lang, setLang } = useSanad();
  const isAr = lang === "ar";
  const BackIcon = isAr ? ArrowRight : ArrowLeft;

  const [submittedRef, setSubmittedRef] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const [company, setCompany] = useState("");
  const [selectedSectors, setSelectedSectors] = useState<string[]>(["Trading & Distribution"]);
  const [customSector, setCustomSector] = useState("");
  const [showCustom, setShowCustom] = useState(false);
  const [employees, setEmployees] = useState("25-75");
  const [hasItTeam, setHasItTeam] = useState<"yes" | "no">("yes");
  const [contactName, setContactName] = useState("");
  const [contactEmail, setContactEmail] = useState("");
  const [phone, setPhone] = useState("");

  const [errors, setErrors] = useState<Record<string, string>>({});
  const [serverError, setServerError] = useState<string | null>(null);

  const toggleSector = (sec: string) => {
    setSelectedSectors((prev) =>
      prev.includes(sec) ? prev.filter((x) => x !== sec) : [...prev, sec]
    );
  };

  const addCustom = () => {
    const clean = customSector.trim();
    if (!clean || clean.length < 2 || containsUnsafePayload(clean)) return;
    if (!selectedSectors.includes(clean)) setSelectedSectors((prev) => [...prev, clean]);
    setCustomSector("");
    setShowCustom(false);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setServerError(null);

    const nextErr: Record<string, string> = {};
    const compRes = validateCompanyName(company, lang);
    const nameRes = validatePersonName(contactName, lang);
    const phoneRes = validatePhone(phone, lang);
    const emailRes = validateEmail(contactEmail, lang);

    if (!compRes.valid && compRes.error) nextErr.company = compRes.error;
    if (!nameRes.valid && nameRes.error) nextErr.contactName = nameRes.error;
    if (!phoneRes.valid && phoneRes.error) nextErr.phone = phoneRes.error;
    if (!emailRes.valid && emailRes.error) nextErr.contactEmail = emailRes.error;

    setErrors(nextErr);
    if (Object.keys(nextErr).length > 0) return;

    setSubmitting(true);
    try {
      const res = await fetch("/api/backend/api/v1/public/assessment", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          companyName: compRes.sanitized,
          employeesRange: employees,
          hasItTeam,
          sectors: selectedSectors,
          contactName: nameRes.sanitized,
          phone: phoneRes.sanitized,
          email: emailRes.sanitized,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setServerError(
          data.error ||
            (isAr ? "رفض الخادم البيانات لعدم مطابقة شروط التحقق." : "Server rejected invalid form data.")
        );
        return;
      }
      setSubmittedRef(data.referenceId ?? "ASM-VERIFIED");
    } catch {
      setServerError(
        isAr ? "تعذر الاتصال بخادم Sanad.Api." : "Could not connect to Sanad.Api."
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[var(--bg-canvas)] text-[var(--text-primary)] flex flex-col justify-between">
      <header className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 sm:px-8 h-16 flex items-center justify-between">
        <Link href="/">
          <SanadLogo size="sm" lang={lang} />
        </Link>
        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => setLang(isAr ? "en" : "ar")}
            className="px-3 py-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-xs font-bold cursor-pointer"
          >
            {isAr ? "EN" : "عربي"}
          </button>
          <Link
            href="/"
            className="inline-flex items-center gap-1.5 text-xs font-bold text-[var(--text-secondary)] hover:text-[var(--lapis-600)]"
          >
            <BackIcon className="w-4 h-4" />
            <span>{isAr ? "العودة للرئيسية" : "Back to Home"}</span>
          </Link>
        </div>
      </header>

      <main className="max-w-5xl w-full mx-auto px-4 sm:px-8 py-10 grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
        <div className="lg:col-span-5 rounded-3xl bg-[#0D1333] text-white p-7 space-y-5 shadow-xl">
          <span className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-bold bg-white/10 text-[#FFB494]">
            <Radar className="w-3.5 h-3.5" />
            <span>{isAr ? "تقييم مبدئي مجاني للشبكة" : "Free Baseline Assessment"}</span>
          </span>
          <h1 className="font-display text-2xl sm:text-3xl font-bold leading-snug">
            {isAr
              ? "احجز جلسة تقييم مبدئية مجانية لشبكة شركتك."
              : "Book a free read-only security assessment."}
          </h1>
          <p className="text-xs sm:text-sm text-[#CDD4EE] leading-relaxed">
            {isAr
              ? "جلسة قراءة فقط بدون تعديل أي إعداد وبدون مشاركة كلمات مرور المدير الرئيسية، وتخرج منها بتقرير A4 واضح."
              : "100% read-only audit with zero master passwords shared, delivering a formal A4 executive report."}
          </p>
          <div className="pt-4 border-t border-white/10 flex items-center gap-2 text-xs text-[#86F5C8]">
            <Lock className="w-4 h-4 shrink-0" />
            <span>{isAr ? "تحقق صارم للبيانات — صفر فحص وهمي." : "Strict OWASP validation — zero fake scans."}</span>
          </div>
        </div>

        <div className="lg:col-span-7 sanad-card-elevated p-7 sm:p-9">
          {!submittedRef ? (
            <form noValidate onSubmit={handleSubmit} className="space-y-5">
              <h2 className="font-display text-2xl font-bold">
                {isAr ? "بيانات طلب التقييم" : "Assessment Booking Details"}
              </h2>

              {serverError && (
                <div className="p-3.5 rounded-xl bg-[var(--critical-bg)] border border-[var(--critical)]/35 text-[var(--critical)] text-xs font-bold flex items-start gap-2">
                  <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{serverError}</span>
                </div>
              )}

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="sm:col-span-2 space-y-1">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    {isAr ? "اسم الشركة *" : "Company Name *"}
                  </label>
                  <input
                    value={company}
                    onChange={(e) => {
                      setCompany(e.target.value);
                      if (errors.company) setErrors((p) => ({ ...p, company: "" }));
                    }}
                    placeholder={isAr ? "اكتب اسم شركتك" : "Enter company name"}
                    className={`w-full px-3.5 py-2.5 rounded-xl border bg-[var(--bg-canvas)] text-sm outline-none ${
                      errors.company ? "border-[var(--critical)]" : "border-[var(--border-subtle)]"
                    }`}
                  />
                  {errors.company && <p className="text-[11px] font-bold text-[var(--critical)]">{errors.company}</p>}
                </div>

                <div className="space-y-1">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    {isAr ? "عدد الموظفين" : "Employees"}
                  </label>
                  <SanadSelect
                    lang={lang}
                    value={employees}
                    onChange={setEmployees}
                    options={[
                      { value: "10-25", label: isAr ? "10 – 25 موظف" : "10 – 25" },
                      { value: "25-75", label: isAr ? "25 – 75 موظف" : "25 – 75" },
                      { value: "75-200", label: isAr ? "75 – 200 موظف" : "75 – 200" },
                      { value: "200+", label: isAr ? "أكثر من 200" : "200+" },
                    ]}
                  />
                </div>

                <div className="space-y-1">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    {isAr ? "هل لديكم فريق IT داخلي؟" : "Do you have an internal IT team?"}
                  </label>
                  <div className="grid grid-cols-2 gap-2">
                    <button
                      type="button"
                      onClick={() => setHasItTeam("yes")}
                      className={`py-2.5 rounded-xl text-xs font-bold border cursor-pointer ${
                        hasItTeam === "yes"
                          ? "bg-[var(--lapis-600)] border-[var(--lapis-600)] text-white"
                          : "bg-[var(--bg-canvas)] border-[var(--border-subtle)]"
                      }`}
                    >
                      {isAr ? "نعم لدينا" : "Yes, we do"}
                    </button>
                    <button
                      type="button"
                      onClick={() => setHasItTeam("no")}
                      className={`py-2.5 rounded-xl text-xs font-bold border cursor-pointer ${
                        hasItTeam === "no"
                          ? "bg-[var(--copper-500)] border-[var(--copper-500)] text-white"
                          : "bg-[var(--bg-canvas)] border-[var(--border-subtle)]"
                      }`}
                    >
                      {isAr ? "نحتاج شريك IT" : "Need a Partner"}
                    </button>
                  </div>
                </div>
              </div>

              <div className="space-y-2">
                <label className="text-xs font-bold text-[var(--text-secondary)] block">
                  {isAr ? "القطاع" : "Industry"}
                </label>
                <div className="flex flex-wrap gap-2">
                  {SECTORS.map((sec) => {
                    const active = selectedSectors.includes(sec.en);
                    return (
                      <button
                        key={sec.en}
                        type="button"
                        onClick={() => toggleSector(sec.en)}
                        className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-bold border cursor-pointer ${
                          active
                            ? "bg-[var(--lapis-600)] border-[var(--lapis-600)] text-white"
                            : "bg-[var(--bg-canvas)] border-[var(--border-subtle)] text-[var(--text-secondary)]"
                        }`}
                      >
                        {active && <Check className="w-3.5 h-3.5" />}
                        <span>{isAr ? sec.ar : sec.en}</span>
                      </button>
                    );
                  })}
                  <button
                    type="button"
                    onClick={() => setShowCustom((v) => !v)}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-xl text-xs font-bold border border-dashed border-[var(--lapis-500)] text-[var(--lapis-600)] cursor-pointer"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    <span>{isAr ? "قطاع آخر" : "Other"}</span>
                  </button>
                </div>
                {showCustom && (
                  <div className="flex items-center gap-2 pt-1">
                    <input
                      value={customSector}
                      onChange={(e) => setCustomSector(e.target.value)}
                      className="flex-1 px-3 py-2 rounded-xl border border-[var(--lapis-500)] bg-[var(--bg-canvas)] text-xs outline-none"
                    />
                    <button
                      type="button"
                      onClick={addCustom}
                      className="px-4 py-2 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold cursor-pointer"
                    >
                      {isAr ? "إضافة" : "Add"}
                    </button>
                  </div>
                )}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2 border-t border-[var(--border-subtle)]">
                <div className="space-y-1">
                  <input
                    value={contactName}
                    onChange={(e) => {
                      setContactName(e.target.value);
                      if (errors.contactName) setErrors((p) => ({ ...p, contactName: "" }));
                    }}
                    placeholder={isAr ? "الاسم الكامل *" : "Full Name *"}
                    className={`w-full px-3.5 py-2.5 rounded-xl border bg-[var(--bg-canvas)] text-sm outline-none ${
                      errors.contactName ? "border-[var(--critical)]" : "border-[var(--border-subtle)]"
                    }`}
                  />
                  {errors.contactName && (
                    <p className="text-[11px] font-bold text-[var(--critical)]">{errors.contactName}</p>
                  )}
                </div>

                <div className="space-y-1">
                  <input
                    value={phone}
                    onChange={(e) => {
                      setPhone(e.target.value);
                      if (errors.phone) setErrors((p) => ({ ...p, phone: "" }));
                    }}
                    placeholder={isAr ? "رقم الموبايل / واتساب *" : "Mobile / WhatsApp *"}
                    className={`w-full px-3.5 py-2.5 rounded-xl border bg-[var(--bg-canvas)] text-sm font-mono-tech outline-none ${
                      errors.phone ? "border-[var(--critical)]" : "border-[var(--border-subtle)]"
                    }`}
                  />
                  {errors.phone && (
                    <p className="text-[11px] font-bold text-[var(--critical)]">{errors.phone}</p>
                  )}
                </div>

                <div className="sm:col-span-2 space-y-1">
                  <input
                    type="email"
                    value={contactEmail}
                    onChange={(e) => {
                      setContactEmail(e.target.value);
                      if (errors.contactEmail) setErrors((p) => ({ ...p, contactEmail: "" }));
                    }}
                    placeholder={isAr ? "البريد الإلكتروني للعمل *" : "Work Email *"}
                    className={`w-full px-3.5 py-2.5 rounded-xl border bg-[var(--bg-canvas)] text-sm font-mono-tech outline-none ${
                      errors.contactEmail ? "border-[var(--critical)]" : "border-[var(--border-subtle)]"
                    }`}
                  />
                  {errors.contactEmail && (
                    <p className="text-[11px] font-bold text-[var(--critical)]">{errors.contactEmail}</p>
                  )}
                </div>
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="w-full py-3.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] disabled:opacity-50 text-white font-bold text-sm cursor-pointer"
              >
                {submitting
                  ? isAr
                    ? "جاري التحقق…"
                    : "Validating…"
                  : isAr
                  ? "حجز جلسة التقييم المجانية ←"
                  : "Book Free Assessment →"}
              </button>
            </form>
          ) : (
            <div className="py-10 text-center space-y-4">
              <div className="w-16 h-16 rounded-2xl bg-[var(--secure-bg)] text-[var(--secure)] flex items-center justify-center mx-auto">
                <CheckCircle2 className="w-9 h-9" />
              </div>
              <div className="font-mono-tech text-xs font-bold text-[var(--lapis-600)]">
                REF: {submittedRef}
              </div>
              <h2 className="font-display text-2xl font-bold">
                {isAr
                  ? `تم تسجيل طلب التقييم لشركة «${company}» بنجاح!`
                  : `Assessment request recorded for "${company}"!`}
              </h2>
              <p className="text-sm text-[var(--text-secondary)] max-w-md mx-auto">
                {isAr
                  ? `هنتواصل مع ${contactName} خلال 24 ساعة لتنسيق الموعد.`
                  : `We'll reach out to ${contactName} within 24 hours to schedule your session.`}
              </p>
              <Link
                href="/"
                className="inline-block px-5 py-3 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold"
              >
                {isAr ? "العودة للرئيسية" : "Back to Home"}
              </Link>
            </div>
          )}
        </div>
      </main>

      <footer className="py-5 text-center text-xs text-[var(--text-muted)]">
        <span className="inline-flex items-center gap-1.5">
          <ShieldCheck className="w-3.5 h-3.5 text-[var(--lapis-600)]" />
          {isAr ? "سَنَد © 2026 — خصوصية تامة لكل شركة." : "Sanad © 2026 — Isolated Enterprise Privacy."}
        </span>
      </footer>
    </div>
  );
}

"use client";


import React, { useState } from "react";
import Link from "next/link";
import {
  ArrowLeft,
  ArrowRight,
  Award,
  Check,
  CheckCircle2,
  Clock,
  Layers,
  Plus,
  ShieldAlert,
  Users,
  Wrench,
} from "lucide-react";
import { SanadLogo } from "@/components/brand/SanadLogo";
import { SanadSelect } from "@/components/ui/SanadPrimitives";
import { useSanad } from "@/lib/sanad-store";
import {
  containsUnsafePayload,
  validateCompanyName,
  validateEmail,
  validateOptionalHttpsUrl,
  validatePersonName,
  validatePhone,
} from "@/lib/security-validation";

const IT_SPECIALTIES = [
  "Windows Server & Active Directory",
  "FortiGate Firewalls",
  "Sophos / Cisco / MikroTik",
  "Veeam & Disaster Recovery",
  "IT Helpdesk & On-site Support",
  "Cybersecurity & Audit Readiness",
];

export default function ApplyItPartnerPage() {
  const { lang, setLang } = useSanad();
  const isAr = lang === "ar";
  const BackIcon = isAr ? ArrowRight : ArrowLeft;

  const [submittedRef, setSubmittedRef] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const [itCompanyName, setItCompanyName] = useState("");
  const [yearsExp, setYearsExp] = useState("3-5");
  const [engineersCount, setEngineersCount] = useState("5-15");
  const [coverage, setCoverage] = useState("Greater Cairo");
  const [specialties, setSpecialties] = useState<string[]>([
    "Windows Server & Active Directory",
    "FortiGate Firewalls",
  ]);
  const [customSpec, setCustomSpec] = useState("");
  const [showCustomSpec, setShowCustomSpec] = useState(false);
  const [contactName, setContactName] = useState("");
  const [phone, setPhone] = useState("");
  const [email, setEmail] = useState("");
  const [website, setWebsite] = useState("");

  const [errors, setErrors] = useState<Record<string, string>>({});
  const [serverError, setServerError] = useState<string | null>(null);

  const toggleSpec = (s: string) => {
    setSpecialties((prev) =>
      prev.includes(s) ? prev.filter((x) => x !== s) : [...prev, s]
    );
    if (errors.specialties) setErrors((p) => ({ ...p, specialties: "" }));
  };

  const addCustomSpec = () => {
    const clean = customSpec.trim();
    if (!clean || clean.length < 2 || containsUnsafePayload(clean)) {
      setErrors((p) => ({
        ...p,
        specialties: isAr
          ? "أدخل اسماً صحيحاً وآمناً للتخصص (حرفان على الأقل)."
          : "Enter a valid, safe specialty name (at least 2 characters).",
      }));
      return;
    }
    if (!specialties.includes(clean)) setSpecialties((prev) => [...prev, clean]);
    setCustomSpec("");
    setShowCustomSpec(false);
    setErrors((p) => ({ ...p, specialties: "" }));
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setServerError(null);

    const nextErr: Record<string, string> = {};
    const compRes = validateCompanyName(itCompanyName, lang);
    const nameRes = validatePersonName(contactName, lang);
    const phoneRes = validatePhone(phone, lang);
    const emailRes = validateEmail(email, lang);
    const urlRes = validateOptionalHttpsUrl(website, lang);

    if (!compRes.valid && compRes.error) nextErr.itCompanyName = compRes.error;
    if (!nameRes.valid && nameRes.error) nextErr.contactName = nameRes.error;
    if (!phoneRes.valid && phoneRes.error) nextErr.phone = phoneRes.error;
    if (!emailRes.valid && emailRes.error) nextErr.email = emailRes.error;
    if (!urlRes.valid && urlRes.error) nextErr.website = urlRes.error;
    if (specialties.length === 0) {
      nextErr.specialties = isAr
        ? "اختر تخصصاً تقنياً واحداً على الأقل."
        : "Select at least one technical specialty.";
    }

    setErrors(nextErr);
    if (Object.keys(nextErr).length > 0) return;

    setSubmitting(true);
    try {
      const res = await fetch("/api/backend/api/v1/public/partner-apply", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          itCompanyName: compRes.sanitized,
          yearsExp,
          engineersCount,
          coverage,
          specialties,
          contactName: nameRes.sanitized,
          phone: phoneRes.sanitized,
          email: emailRes.sanitized,
          website: urlRes.sanitized || null,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (data.fieldErrors) setErrors(data.fieldErrors);
        setServerError(
          data.error ||
            (isAr ? "رفض الخادم البيانات لعدم مطابقة شروط التحقق." : "Server rejected invalid form data.")
        );
        return;
      }
      setSubmittedRef(data.referenceId ?? "MSP-VERIFIED");
    } catch {
      setServerError(
        isAr
          ? "تعذر إرسال الطلب إلى خادم Sanad.Api. تأكد من تشغيل الباك إند."
          : "Could not reach Sanad.Api server to validate and record your application."
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[var(--bg-canvas)] text-[var(--text-primary)] flex flex-col">
      <header className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 sm:px-8 h-16 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <Link href="/">
            <SanadLogo size="sm" lang={lang} />
          </Link>
          <span className="hidden sm:inline text-xs font-bold px-2.5 py-1 rounded-full bg-[var(--lapis-50)] text-[var(--lapis-600)]">
            {isAr ? "برنامج شركاء الـ IT المعتمدين" : "Certified IT Partners Program"}
          </span>
        </div>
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

      <main className="max-w-6xl w-full mx-auto px-4 sm:px-8 py-10 flex-1 grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
        <div className="lg:col-span-5 space-y-5">
          <div className="rounded-3xl bg-[#0D1333] text-white p-7 space-y-5 shadow-xl">
            <span className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-bold bg-white/10 text-[#9FB8FF]">
              <Wrench className="w-3.5 h-3.5" />
              <span>{isAr ? "لشركات الـ IT و مزودي الخدمات المدارة (MSPs)" : "For IT Companies & MSPs"}</span>
            </span>
            <h1 className="font-display text-2xl sm:text-3xl font-bold leading-snug">
              {isAr
                ? "انضم لشبكة شركاء سَنَد — وكبّر حجم عملائك بأقوى أداة إدارة."
                : "Join Sanad's Certified Partner Network and scale your MSP."}
            </h1>
            <p className="text-xs sm:text-sm text-[#CDD4EE] leading-relaxed">
              {isAr
                ? "أدِر عشرات العملاء بأقل عدد مهندسين، واستقبل ترشيحات شركات تبحث عن دعم IT معتمد عبر منصة سَنَد."
                : "Manage dozens of client networks with fewer engineers and receive verified client referrals through Sanad."}
            </p>

            <div className="space-y-3 pt-2 border-t border-white/10 text-xs">
              {[
                {
                  Icon: Layers,
                  arT: "إدارة متعددة الشركات (Multi-Tenant)",
                  enT: "Multi-Tenant Isolation",
                  arD: "عزل بيانات كامل بـ PostgreSQL RLS وتقارير A4 بشعارك.",
                  enD: "Full PostgreSQL RLS isolation & white-label A4 reports.",
                },
                {
                  Icon: Users,
                  arT: "ترشيح عملاء جدد لشركتك",
                  enT: "Qualified Client Referrals",
                  arD: "نوجّه الشركات الطالبة لدعم IT للشركاء المعتمدين حسب التخصص.",
                  enD: "Companies requesting IT support are matched to certified partners.",
                },
                {
                  Icon: Award,
                  arT: "بوابة CEO تثبت قيمة شغلك",
                  enT: "Executive CEO Portal",
                  arD: "تقارير شهرية واضحة ترفع معدل تجديد عقودك السنوية.",
                  enD: "Clear executive reports that make annual renewals effortless.",
                },
              ].map((b) => {
                const Icon = b.Icon;
                return (
                  <div key={b.enT} className="flex items-start gap-3">
                    <div className="w-8 h-8 rounded-lg bg-white/10 text-[#86F5C8] flex items-center justify-center shrink-0">
                      <Icon className="w-4 h-4" />
                    </div>
                    <div>
                      <div className="font-bold text-white">{isAr ? b.arT : b.enT}</div>
                      <div className="text-[#B9BDD4]">{isAr ? b.arD : b.enD}</div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="sanad-card p-5 space-y-2 border-dashed border-2 border-[var(--border-strong)]">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold text-[var(--lapis-600)]">
                {isAr ? "لوحة تعدد العملاء الآلية (MSP Fleet)" : "Self-Serve MSP Fleet Console"}
              </span>
              <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-[var(--warning-bg)] text-[var(--warning)] text-[10px] font-bold">
                <Clock className="w-3 h-3" />
                Coming Soon
              </span>
            </div>
            <p className="text-xs text-[var(--text-secondary)]">
              {isAr
                ? "سيتم تفعيل إضافة عملاء متعددين آلياً في المرحلة القادمة. سجّل الآن لتكون ضمن الدفعة الأولى من الشركاء."
                : "Automated multi-client provisioning launches in the next milestone. Apply now for early partner onboarding."}
            </p>
          </div>
        </div>

        {/* Strictly OWASP-Validated Form */}
        <div className="lg:col-span-7 sanad-card-elevated p-7 sm:p-9">
          {!submittedRef ? (
            <form noValidate onSubmit={handleSubmit} className="space-y-5">
              <div>
                <h2 className="font-display text-2xl font-bold">
                  {isAr ? "نموذج اعتماد شركة IT شريكة" : "Certified IT Partner Application"}
                </h2>
                <p className="text-xs text-[var(--text-secondary)] mt-1">
                  {isAr
                    ? "جميع الحقول تخضع لفحص أمني صارم (OWASP) على المتصفح والخادم."
                    : "All inputs are strictly validated client-side & server-side to OWASP ASVS standards."}
                </p>
              </div>

              {serverError && (
                <div className="p-3.5 rounded-xl bg-[var(--critical-bg)] border border-[var(--critical)]/35 text-[var(--critical)] text-xs font-bold flex items-start gap-2">
                  <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{serverError}</span>
                </div>
              )}

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="sm:col-span-2 space-y-1">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    {isAr ? "اسم شركة الـ IT *" : "IT Company Name *"}
                  </label>
                  <input
                    value={itCompanyName}
                    onChange={(e) => {
                      setItCompanyName(e.target.value);
                      if (errors.itCompanyName) setErrors((p) => ({ ...p, itCompanyName: "" }));
                    }}
                    placeholder={isAr ? "مثال: شركة دلتا لحلول الشبكات" : "e.g. Delta Network Solutions"}
                    className={`w-full px-3.5 py-2.5 rounded-xl border bg-[var(--bg-canvas)] text-sm outline-none ${
                      errors.itCompanyName ? "border-[var(--critical)]" : "border-[var(--border-subtle)] focus:border-[var(--lapis-600)]"
                    }`}
                  />
                  {errors.itCompanyName && (
                    <p className="text-[11px] font-bold text-[var(--critical)]">{errors.itCompanyName}</p>
                  )}
                </div>

                <div className="space-y-1">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    {isAr ? "سنوات الخبرة" : "Years in Business"}
                  </label>
                  <SanadSelect
                    lang={lang}
                    value={yearsExp}
                    onChange={setYearsExp}
                    options={[
                      { value: "1-3", label: isAr ? "1 – 3 سنوات" : "1 – 3 years" },
                      { value: "3-5", label: isAr ? "3 – 5 سنوات" : "3 – 5 years" },
                      { value: "5-10", label: isAr ? "5 – 10 سنوات" : "5 – 10 years" },
                      { value: "10+", label: isAr ? "أكثر من 10 سنوات" : "10+ years" },
                    ]}
                  />
                </div>

                <div className="space-y-1">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    {isAr ? "عدد المهندسين" : "Engineering Team Size"}
                  </label>
                  <SanadSelect
                    lang={lang}
                    value={engineersCount}
                    onChange={setEngineersCount}
                    options={[
                      { value: "1-4", label: isAr ? "1 – 4 مهندسين" : "1 – 4 engineers" },
                      { value: "5-15", label: isAr ? "5 – 15 مهندس" : "5 – 15 engineers" },
                      { value: "15+", label: isAr ? "أكثر من 15 مهندس" : "15+ engineers" },
                    ]}
                  />
                </div>

                <div className="sm:col-span-2 space-y-1">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    {isAr ? "نطاق التغطية الجغرافية" : "Geographic Coverage"}
                  </label>
                  <SanadSelect
                    lang={lang}
                    value={coverage}
                    onChange={setCoverage}
                    options={[
                      { value: "Greater Cairo", label: isAr ? "القاهرة والجيزة" : "Greater Cairo & Giza" },
                      { value: "Alexandria & Delta", label: isAr ? "الإسكندرية والدلتا" : "Alexandria & Delta" },
                      { value: "All Egypt", label: isAr ? "جميع محافظات مصر" : "All Egypt Governorates" },
                      { value: "Egypt + Remote MENA", label: isAr ? "مصر ودعم عن بُعد" : "Egypt + Remote Support" },
                    ]}
                  />
                </div>
              </div>

              <div className="space-y-2">
                <label className="text-xs font-bold text-[var(--text-secondary)] block">
                  {isAr ? "التخصصات التقنية لشركتكم *" : "Technical Specialties *"}
                </label>
                <div className="flex flex-wrap gap-2">
                  {Array.from(new Set([...IT_SPECIALTIES, ...specialties])).map((sp) => {
                    const active = specialties.includes(sp);
                    return (
                      <button
                        key={sp}
                        type="button"
                        onClick={() => toggleSpec(sp)}
                        className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-bold border transition cursor-pointer ${
                          active
                            ? "bg-[var(--lapis-600)] border-[var(--lapis-600)] text-white"
                            : "bg-[var(--bg-canvas)] border-[var(--border-subtle)] text-[var(--text-secondary)]"
                        }`}
                      >
                        {active && <Check className="w-3.5 h-3.5" />}
                        <span>{sp}</span>
                      </button>
                    );
                  })}
                  <button
                    type="button"
                    onClick={() => setShowCustomSpec((v) => !v)}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-xl text-xs font-bold border border-dashed border-[var(--lapis-500)] text-[var(--lapis-600)] cursor-pointer"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    <span>{isAr ? "إضافة تخصص" : "Add Specialty"}</span>
                  </button>
                </div>
                {showCustomSpec && (
                  <div className="flex items-center gap-2 pt-1">
                    <input
                      value={customSpec}
                      onChange={(e) => setCustomSpec(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.preventDefault();
                          addCustomSpec();
                        }
                      }}
                      placeholder="VMware ESXi / Azure AD"
                      className="flex-1 px-3 py-2 rounded-xl border border-[var(--lapis-500)] bg-[var(--bg-canvas)] text-xs outline-none"
                      autoFocus
                    />
                    <button
                      type="button"
                      onClick={addCustomSpec}
                      className="px-4 py-2 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold cursor-pointer"
                    >
                      {isAr ? "إضافة" : "Add"}
                    </button>
                  </div>
                )}
                {errors.specialties && (
                  <p className="text-[11px] font-bold text-[var(--critical)]">{errors.specialties}</p>
                )}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2 border-t border-[var(--border-subtle)]">
                <div className="space-y-1">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    {isAr ? "اسم المدير المسؤول *" : "Lead Contact Name *"}
                  </label>
                  <input
                    value={contactName}
                    onChange={(e) => {
                      setContactName(e.target.value);
                      if (errors.contactName) setErrors((p) => ({ ...p, contactName: "" }));
                    }}
                    placeholder={isAr ? "م. شريف عبد الرحمن" : "Eng. Sherif Abdelrahman"}
                    className={`w-full px-3.5 py-2.5 rounded-xl border bg-[var(--bg-canvas)] text-sm outline-none ${
                      errors.contactName ? "border-[var(--critical)]" : "border-[var(--border-subtle)] focus:border-[var(--lapis-600)]"
                    }`}
                  />
                  {errors.contactName && (
                    <p className="text-[11px] font-bold text-[var(--critical)]">{errors.contactName}</p>
                  )}
                </div>

                <div className="space-y-1">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    {isAr ? "رقم الموبايل / واتساب *" : "Mobile / WhatsApp *"}
                  </label>
                  <input
                    value={phone}
                    onChange={(e) => {
                      setPhone(e.target.value);
                      if (errors.phone) setErrors((p) => ({ ...p, phone: "" }));
                    }}
                    placeholder="01012345678"
                    className={`w-full px-3.5 py-2.5 rounded-xl border bg-[var(--bg-canvas)] text-sm font-mono-tech outline-none ${
                      errors.phone ? "border-[var(--critical)]" : "border-[var(--border-subtle)] focus:border-[var(--lapis-600)]"
                    }`}
                  />
                  {errors.phone && (
                    <p className="text-[11px] font-bold text-[var(--critical)]">{errors.phone}</p>
                  )}
                </div>

                <div className="space-y-1">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    {isAr ? "البريد الإلكتروني الرسمي *" : "Official Work Email *"}
                  </label>
                  <input
                    type="email"
                    value={email}
                    onChange={(e) => {
                      setEmail(e.target.value);
                      if (errors.email) setErrors((p) => ({ ...p, email: "" }));
                    }}
                    placeholder="partners@company.com"
                    className={`w-full px-3.5 py-2.5 rounded-xl border bg-[var(--bg-canvas)] text-sm font-mono-tech outline-none ${
                      errors.email ? "border-[var(--critical)]" : "border-[var(--border-subtle)] focus:border-[var(--lapis-600)]"
                    }`}
                  />
                  {errors.email && (
                    <p className="text-[11px] font-bold text-[var(--critical)]">{errors.email}</p>
                  )}
                </div>

                <div className="space-y-1">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    {isAr ? "الموقع أو LinkedIn (اختياري • https://)" : "Website or LinkedIn (Optional • https://)"}
                  </label>
                  <input
                    type="url"
                    value={website}
                    onChange={(e) => {
                      setWebsite(e.target.value);
                      if (errors.website) setErrors((p) => ({ ...p, website: "" }));
                    }}
                    placeholder="https://linkedin.com/company/..."
                    className={`w-full px-3.5 py-2.5 rounded-xl border bg-[var(--bg-canvas)] text-sm font-mono-tech outline-none ${
                      errors.website ? "border-[var(--critical)]" : "border-[var(--border-subtle)] focus:border-[var(--lapis-600)]"
                    }`}
                  />
                  {errors.website && (
                    <p className="text-[11px] font-bold text-[var(--critical)]">{errors.website}</p>
                  )}
                </div>
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="w-full py-3.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] disabled:opacity-50 text-white font-bold text-sm shadow-md transition cursor-pointer"
              >
                {submitting
                  ? isAr
                    ? "جاري التحقق الأمني وإرسال الطلب…"
                    : "Validating & submitting…"
                  : isAr
                  ? "إرسال طلب الانضمام كشريك IT معتمد ←"
                  : "Submit Certified Partner Application →"}
              </button>
            </form>
          ) : (
            <div className="py-10 text-center space-y-5">
              <div className="w-16 h-16 rounded-2xl bg-[var(--secure-bg)] text-[var(--secure)] flex items-center justify-center mx-auto">
                <CheckCircle2 className="w-9 h-9" />
              </div>
              <div className="font-mono-tech text-xs font-bold text-[var(--lapis-600)]">
                REF: {submittedRef}
              </div>
              <h2 className="font-display text-2xl font-bold">
                {isAr
                  ? `تم استلام طلب اعتماد «${itCompanyName}» بنجاح!`
                  : `Application received for "${itCompanyName}"!`}
              </h2>
              <p className="text-sm text-[var(--text-secondary)] max-w-md mx-auto">
                {isAr
                  ? "سيتواصل معك فريق شراكات سَنَد خلال 48 ساعة لمراجعة الاعتماد الفني."
                  : "Sanad's partner team will contact you within 48 hours to complete technical onboarding."}
              </p>
              <div className="pt-2 flex flex-wrap justify-center gap-3">
                <Link
                  href="/t/nile-trading/today"
                  className="px-5 py-3 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold"
                >
                  {isAr ? "استعرض لوحة مهندس الـ IT ←" : "Explore IT Workspace →"}
                </Link>
                <Link
                  href="/"
                  className="px-5 py-3 rounded-xl border border-[var(--border-strong)] text-xs font-bold"
                >
                  {isAr ? "العودة للرئيسية" : "Back to Home"}
                </Link>
              </div>
            </div>
          )}
        </div>
      </main>
    </div>
  );
}

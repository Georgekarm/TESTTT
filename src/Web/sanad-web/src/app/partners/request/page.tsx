"use client";


import React, { useState } from "react";
import Link from "next/link";
import {
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Clock,
  Fingerprint,
  Handshake,
  PhoneCall,
  Plus,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { SanadLogo } from "@/components/brand/SanadLogo";
import { SanadSelect } from "@/components/ui/SanadPrimitives";
import { useSanad } from "@/lib/sanad-store";
import {
  containsUnsafePayload,
  validateCompanyName,
  validateEmail,
  validateFreeTextOptional,
  validatePersonName,
  validatePhone,
} from "@/lib/security-validation";

const PRESET_SECTORS = [
  { ar: "التجارة والتوزيع", en: "Trading & Distribution" },
  { ar: "التصنيع والمصانع", en: "Manufacturing" },
  { ar: "الخدمات المالية", en: "Financial Services" },
  { ar: "المقاولات والعقارات", en: "Construction & Real Estate" },
  { ar: "الرعاية الصحية", en: "Healthcare" },
  { ar: "التكنولوجيا والبرمجيات", en: "Technology" },
];

const SUPPORT_NEEDS = [
  { ar: "إدارة السيرفرات وحسابات الموظفين (AD)", en: "Servers & Active Directory Management" },
  { ar: "تأمين الشبكة والفايروول", en: "Firewall & Network Hardening" },
  { ar: "متابعة النسخ الاحتياطي والحماية من الفدية", en: "Backup Guardian & Ransomware Defense" },
  { ar: "دعم فني لأجهزة الموظفين (Helpdesk)", en: "Employee Workstations & Helpdesk" },
  { ar: "تقارير شهرية وجاهزية التفتيش", en: "Monthly Executive & Audit Reports" },
];

export default function RequestItPartnerPage() {
  const { lang, setLang } = useSanad();
  const isAr = lang === "ar";
  const BackIcon = isAr ? ArrowRight : ArrowLeft;

  const [submittedRef, setSubmittedRef] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const [companyName, setCompanyName] = useState("");
  const [selectedSectors, setSelectedSectors] = useState<string[]>(["Trading & Distribution"]);
  const [customSectorInput, setCustomSectorInput] = useState("");
  const [showCustomSector, setShowCustomSector] = useState(false);

  const [employeesRange, setEmployeesRange] = useState("25-75");
  const [city, setCity] = useState("Greater Cairo");
  const [selectedNeeds, setSelectedNeeds] = useState<string[]>([
    "Servers & Active Directory Management",
    "Firewall & Network Hardening",
  ]);
  const [contactName, setContactName] = useState("");
  const [phone, setPhone] = useState("");
  const [email, setEmail] = useState("");
  const [notes, setNotes] = useState("");

  const [errors, setErrors] = useState<Record<string, string>>({});
  const [serverError, setServerError] = useState<string | null>(null);

  const toggleSector = (key: string) => {
    setSelectedSectors((prev) =>
      prev.includes(key) ? prev.filter((x) => x !== key) : [...prev, key]
    );
    if (errors.sectors) setErrors((p) => ({ ...p, sectors: "" }));
  };

  const addCustomSector = () => {
    const clean = customSectorInput.trim();
    if (!clean || clean.length < 2 || containsUnsafePayload(clean)) {
      setErrors((p) => ({
        ...p,
        sectors: isAr
          ? "أدخل اسم قطاع صحيح وآمن (حرفان على الأقل)."
          : "Enter a valid, safe industry name (at least 2 chars).",
      }));
      return;
    }
    if (!selectedSectors.includes(clean)) setSelectedSectors((prev) => [...prev, clean]);
    setCustomSectorInput("");
    setShowCustomSector(false);
    setErrors((p) => ({ ...p, sectors: "" }));
  };

  const toggleNeed = (key: string) => {
    setSelectedNeeds((prev) =>
      prev.includes(key) ? prev.filter((x) => x !== key) : [...prev, key]
    );
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setServerError(null);

    const nextErr: Record<string, string> = {};
    const compRes = validateCompanyName(companyName, lang);
    const nameRes = validatePersonName(contactName, lang);
    const phoneRes = validatePhone(phone, lang);
    const emailRes = validateEmail(email, lang);
    const notesRes = validateFreeTextOptional(notes, 600, lang);

    if (!compRes.valid && compRes.error) nextErr.companyName = compRes.error;
    if (!nameRes.valid && nameRes.error) nextErr.contactName = nameRes.error;
    if (!phoneRes.valid && phoneRes.error) nextErr.phone = phoneRes.error;
    if (!emailRes.valid && emailRes.error) nextErr.email = emailRes.error;
    if (!notesRes.valid && notesRes.error) nextErr.notes = notesRes.error;
    if (selectedSectors.length === 0) {
      nextErr.sectors = isAr ? "اختر قطاعاً واحداً على الأقل." : "Select at least one industry sector.";
    }

    setErrors(nextErr);
    if (Object.keys(nextErr).length > 0) return;

    setSubmitting(true);
    try {
      const res = await fetch("/api/backend/api/v1/public/partner-request", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          companyName: compRes.sanitized,
          employeesRange,
          city,
          sectors: selectedSectors,
          needs: selectedNeeds,
          contactName: nameRes.sanitized,
          phone: phoneRes.sanitized,
          email: emailRes.sanitized,
          notes: notesRes.sanitized || null,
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
      setSubmittedRef(data.referenceId ?? "REQ-VERIFIED");
    } catch {
      setServerError(
        isAr
          ? "تعذر الاتصال بخادم Sanad.Api للتحقق وحفظ الطلب."
          : "Could not reach Sanad.Api to validate and record your request."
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
          <span className="hidden sm:inline text-xs font-bold px-2.5 py-1 rounded-full bg-[var(--copper-100)] text-[var(--copper-600)]">
            {isAr ? "طلب شريك IT معتمد لشركتك" : "Request a Certified IT Partner"}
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
            <span className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-bold bg-white/10 text-[#FFB494]">
              <Handshake className="w-3.5 h-3.5" />
              <span>{isAr ? "دعم IT موثوق تحت إشرافك" : "Trusted IT Under Your Oversight"}</span>
            </span>
            <h1 className="font-display text-2xl sm:text-3xl font-bold leading-snug">
              {isAr
                ? "ما عندكش قسم IT؟ بنرشّحلك شريك معتمد يشتغل على سَنَد قدام عينك."
                : "No in-house IT team? We match you with a certified IT partner on Sanad."}
            </h1>
            <p className="text-xs sm:text-sm text-[#CDD4EE] leading-relaxed">
              {isAr
                ? "فريق سَنَد يتواصل معك، يفهم احتياج شركتك وميزانيتك، ويرشّحلك أنسب شركة IT معتمدة تشتغل من خلال منصتنا."
                : "Our specialists review your company size and security goals, then recommend a vetted IT partner operating transparently on Sanad."}
            </p>
            <div className="space-y-3 pt-2 border-t border-white/10 text-xs">
              {[
                {
                  Icon: Fingerprint,
                  arT: "مفيش تغيير يتم بدون بصمتك",
                  enT: "Nothing changes without your passkey",
                },
                {
                  Icon: ShieldCheck,
                  arT: "إعدادات شركتك وخزنة الطوارئ باسمك دائماً",
                  enT: "You always own your company Config Vault",
                },
                {
                  Icon: PhoneCall,
                  arT: "تواصل مباشر خلال 24 ساعة",
                  enT: "Direct response within 24 hours",
                },
              ].map((b) => {
                const Icon = b.Icon;
                return (
                  <div key={b.enT} className="flex items-center gap-3">
                    <div className="w-8 h-8 rounded-lg bg-white/10 text-[#86F5C8] flex items-center justify-center shrink-0">
                      <Icon className="w-4 h-4" />
                    </div>
                    <span className="font-bold text-white">{isAr ? b.arT : b.enT}</span>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="sanad-card p-5 space-y-2 border-dashed border-2 border-[var(--border-strong)]">
            <div className="flex items-center justify-between gap-2">
              <span className="font-bold text-xs flex items-center gap-1.5 text-[var(--lapis-600)]">
                <Sparkles className="w-4 h-4" />
                <span>{isAr ? "دليل الاختيار المباشر للشركاء" : "Direct Partner Marketplace"}</span>
              </span>
              <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-[var(--warning-bg)] text-[var(--warning)] text-[10px] font-bold">
                <Clock className="w-3 h-3" />
                Coming Soon
              </span>
            </div>
            <p className="text-xs text-[var(--text-secondary)]">
              {isAr
                ? "قريباً ستتمكن من مقارنة تقييمات الشركاء والاختيار المباشر. حالياً نرشّح لك الشريك الأنسب بعناية."
                : "Soon you'll browse partner ratings directly. Today our team curates your match personally."}
            </p>
          </div>
        </div>

        {/* Strictly Validated Form */}
        <div className="lg:col-span-7 sanad-card-elevated p-7 sm:p-9">
          {!submittedRef ? (
            <form noValidate onSubmit={handleSubmit} className="space-y-5">
              <div>
                <h2 className="font-display text-2xl font-bold">
                  {isAr ? "احكيلنا عن شركتك واللي محتاجه" : "Tell us about your company"}
                </h2>
                <p className="text-xs text-[var(--text-secondary)] mt-1">
                  {isAr
                    ? "جميع الحقول محمية بفحص OWASP على المتصفح والخادم."
                    : "Protected with strict OWASP client & server validation."}
                </p>
              </div>

              {serverError && (
                <div className="p-3.5 rounded-xl bg-[var(--critical-bg)] border border-[var(--critical)]/35 text-[var(--critical)] text-xs font-bold flex items-start gap-2">
                  <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{serverError}</span>
                </div>
              )}

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div className="sm:col-span-3 space-y-1">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    {isAr ? "اسم الشركة *" : "Company Name *"}
                  </label>
                  <input
                    value={companyName}
                    onChange={(e) => {
                      setCompanyName(e.target.value);
                      if (errors.companyName) setErrors((p) => ({ ...p, companyName: "" }));
                    }}
                    placeholder={isAr ? "مثال: شركة النيل للتجارة" : "e.g. Nile Trading Co."}
                    className={`w-full px-3.5 py-2.5 rounded-xl border bg-[var(--bg-canvas)] text-sm outline-none ${
                      errors.companyName ? "border-[var(--critical)]" : "border-[var(--border-subtle)] focus:border-[var(--lapis-600)]"
                    }`}
                  />
                  {errors.companyName && (
                    <p className="text-[11px] font-bold text-[var(--critical)]">{errors.companyName}</p>
                  )}
                </div>

                <div className="space-y-1">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    {isAr ? "عدد الموظفين" : "Employees"}
                  </label>
                  <SanadSelect
                    lang={lang}
                    value={employeesRange}
                    onChange={setEmployeesRange}
                    options={[
                      { value: "10-25", label: isAr ? "10 – 25 موظف" : "10 – 25" },
                      { value: "25-75", label: isAr ? "25 – 75 موظف" : "25 – 75" },
                      { value: "75-200", label: isAr ? "75 – 200 موظف" : "75 – 200" },
                      { value: "200+", label: isAr ? "أكثر من 200" : "200+" },
                    ]}
                  />
                </div>

                <div className="sm:col-span-2 space-y-1">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    {isAr ? "المقر الرئيسي" : "Primary Location"}
                  </label>
                  <SanadSelect
                    lang={lang}
                    value={city}
                    onChange={setCity}
                    options={[
                      { value: "Greater Cairo", label: isAr ? "القاهرة والجيزة" : "Greater Cairo & Giza" },
                      { value: "Alexandria", label: isAr ? "الإسكندرية" : "Alexandria" },
                      { value: "Delta", label: isAr ? "مدن الدلتا" : "Delta Cities" },
                      { value: "Other", label: isAr ? "محافظة أخرى" : "Other Governorate" },
                    ]}
                  />
                </div>
              </div>

              {/* Interactive Sector Chips */}
              <div className="space-y-2">
                <label className="text-xs font-bold text-[var(--text-secondary)] block">
                  {isAr ? "مجال عمل الشركة *" : "Industry Sector *"}
                </label>
                <div className="flex flex-wrap gap-2">
                  {PRESET_SECTORS.map((sec) => {
                    const active = selectedSectors.includes(sec.en);
                    return (
                      <button
                        key={sec.en}
                        type="button"
                        onClick={() => toggleSector(sec.en)}
                        className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-bold border transition cursor-pointer ${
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
                  {selectedSectors
                    .filter((s) => !PRESET_SECTORS.some((p) => p.en === s))
                    .map((custom) => (
                      <button
                        key={custom}
                        type="button"
                        onClick={() => toggleSector(custom)}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-bold border bg-[var(--lapis-600)] border-[var(--lapis-600)] text-white cursor-pointer"
                      >
                        <Check className="w-3.5 h-3.5" />
                        <span>{custom}</span>
                      </button>
                    ))}
                  <button
                    type="button"
                    onClick={() => setShowCustomSector((v) => !v)}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-xl text-xs font-bold border border-dashed border-[var(--lapis-500)] text-[var(--lapis-600)] cursor-pointer"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    <span>{isAr ? "إضافة قطاع آخر" : "Add Sector"}</span>
                  </button>
                </div>

                {showCustomSector && (
                  <div className="flex items-center gap-2 pt-1">
                    <input
                      value={customSectorInput}
                      onChange={(e) => setCustomSectorInput(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.preventDefault();
                          addCustomSector();
                        }
                      }}
                      placeholder={isAr ? "اكتب مجال شركتك…" : "Type your industry…"}
                      className="flex-1 px-3 py-2 rounded-xl border border-[var(--lapis-500)] bg-[var(--bg-canvas)] text-xs outline-none"
                      autoFocus
                    />
                    <button
                      type="button"
                      onClick={addCustomSector}
                      className="px-4 py-2 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold cursor-pointer"
                    >
                      {isAr ? "إضافة" : "Add"}
                    </button>
                  </div>
                )}
                {errors.sectors && (
                  <p className="text-[11px] font-bold text-[var(--critical)]">{errors.sectors}</p>
                )}
              </div>

              {/* Support Needs */}
              <div className="space-y-2">
                <label className="text-xs font-bold text-[var(--text-secondary)] block">
                  {isAr ? "الخدمات المطلوبة" : "Services Needed"}
                </label>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {SUPPORT_NEEDS.map((n) => {
                    const active = selectedNeeds.includes(n.en);
                    return (
                      <button
                        key={n.en}
                        type="button"
                        onClick={() => toggleNeed(n.en)}
                        className={`p-3 rounded-xl border text-start text-xs font-semibold flex items-center gap-2 cursor-pointer ${
                          active
                            ? "bg-[var(--lapis-50)] border-[var(--lapis-600)] text-[var(--lapis-600)]"
                            : "bg-[var(--bg-canvas)] border-[var(--border-subtle)] text-[var(--text-secondary)]"
                        }`}
                      >
                        <div
                          className={`w-4 h-4 rounded flex items-center justify-center shrink-0 border ${
                            active
                              ? "bg-[var(--lapis-600)] border-[var(--lapis-600)] text-white"
                              : "border-[var(--border-strong)]"
                          }`}
                        >
                          {active && <Check className="w-3 h-3" />}
                        </div>
                        <span>{isAr ? n.ar : n.en}</span>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Contact Fields */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2 border-t border-[var(--border-subtle)]">
                <div className="space-y-1">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    {isAr ? "اسم المسؤول *" : "Contact Name *"}
                  </label>
                  <input
                    value={contactName}
                    onChange={(e) => {
                      setContactName(e.target.value);
                      if (errors.contactName) setErrors((p) => ({ ...p, contactName: "" }));
                    }}
                    placeholder={isAr ? "طارق المنصور" : "Tarek El-Mansour"}
                    className={`w-full px-3.5 py-2.5 rounded-xl border bg-[var(--bg-canvas)] text-sm outline-none ${
                      errors.contactName ? "border-[var(--critical)]" : "border-[var(--border-subtle)]"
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
                      errors.phone ? "border-[var(--critical)]" : "border-[var(--border-subtle)]"
                    }`}
                  />
                  {errors.phone && (
                    <p className="text-[11px] font-bold text-[var(--critical)]">{errors.phone}</p>
                  )}
                </div>

                <div className="sm:col-span-2 space-y-1">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    {isAr ? "البريد الإلكتروني للعمل *" : "Work Email *"}
                  </label>
                  <input
                    type="email"
                    value={email}
                    onChange={(e) => {
                      setEmail(e.target.value);
                      if (errors.email) setErrors((p) => ({ ...p, email: "" }));
                    }}
                    placeholder="name@company.com"
                    className={`w-full px-3.5 py-2.5 rounded-xl border bg-[var(--bg-canvas)] text-sm font-mono-tech outline-none ${
                      errors.email ? "border-[var(--critical)]" : "border-[var(--border-subtle)]"
                    }`}
                  />
                  {errors.email && (
                    <p className="text-[11px] font-bold text-[var(--critical)]">{errors.email}</p>
                  )}
                </div>

                <div className="sm:col-span-2 space-y-1">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    {isAr ? "ملاحظات إضافية (اختياري)" : "Additional Notes (Optional)"}
                  </label>
                  <textarea
                    rows={2}
                    value={notes}
                    onChange={(e) => {
                      setNotes(e.target.value);
                      if (errors.notes) setErrors((p) => ({ ...p, notes: "" }));
                    }}
                    className={`w-full px-3.5 py-2.5 rounded-xl border bg-[var(--bg-canvas)] text-sm outline-none ${
                      errors.notes ? "border-[var(--critical)]" : "border-[var(--border-subtle)]"
                    }`}
                  />
                  {errors.notes && (
                    <p className="text-[11px] font-bold text-[var(--critical)]">{errors.notes}</p>
                  )}
                </div>
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="w-full py-3.5 rounded-xl bg-[var(--copper-500)] hover:bg-[var(--copper-600)] disabled:opacity-50 text-white font-bold text-sm shadow-md transition cursor-pointer"
              >
                {submitting
                  ? isAr
                    ? "جاري التحقق وإرسال الطلب…"
                    : "Validating & submitting…"
                  : isAr
                  ? "إرسال طلب ترشيح شريك IT معتمد ←"
                  : "Request Certified IT Partner →"}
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
                  ? `تم استلام طلب شركة «${companyName}» بنجاح!`
                  : `Partner match request received for "${companyName}"!`}
              </h2>
              <p className="text-sm text-[var(--text-secondary)] max-w-md mx-auto">
                {isAr
                  ? `فريق سَنَد سيتواصل مع ${contactName} خلال 24 ساعة.`
                  : `Sanad's team will reach out to ${contactName} within 24 hours.`}
              </p>
              <div className="pt-2 flex flex-wrap justify-center gap-3">
                <Link
                  href="/t/nile-trading/ceo"
                  className="px-5 py-3 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold"
                >
                  {isAr ? "شاهد بوابة الـ CEO ←" : "Preview CEO Portal →"}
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

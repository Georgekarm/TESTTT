"use client";

import React, { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import {
  Building2,
  Check,
  Compass,
  Eye,
  EyeOff,
  Fingerprint,
  Lock,
  MailCheck,
  ShieldAlert,
  ShieldCheck,
  Wrench,
  X,
} from "lucide-react";
import { SanadLogo } from "@/components/brand/SanadLogo";
import { useSanad } from "@/lib/sanad-store";
import {
  validateCompanyName,
  validateConfirmPassword,
  validateEmail,
  validateOtpCode,
  validatePersonName,
  validateStrongPassword,
} from "@/lib/security-validation";

function SignUpInner() {
  const { lang, setLang } = useSanad();
  const isAr = lang === "ar";
  const router = useRouter();
  const searchParams = useSearchParams();

  const [role, setRole] = useState<"company" | "it">("company");
  const [step, setStep] = useState<"form" | "verify_otp">("form");

  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [company, setCompany] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPass, setShowPass] = useState(false);

  const [errors, setErrors] = useState<Record<string, string>>({});
  const [serverError, setServerError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // Real Email OTP State
  const [challengeId, setChallengeId] = useState("");
  const [normalizedEmail, setNormalizedEmail] = useState("");
  const [devPreviewOtp, setDevPreviewOtp] = useState<string | null>(null);
  const [otpInput, setOtpInput] = useState("");
  const [otpError, setOtpError] = useState<string | null>(null);

  useEffect(() => {
    const r = searchParams.get("role");
    if (r === "company" || r === "it") setRole(r);
  }, [searchParams]);

  const pwdEval = validateStrongPassword(password, lang, { email, name: fullName });

  const handleRequestOtp = async (e: React.FormEvent) => {
    e.preventDefault();
    setServerError(null);

    const nextErrors: Record<string, string> = {};
    const nameRes = validatePersonName(fullName, lang);
    const compRes = validateCompanyName(company, lang);
    const emailRes = validateEmail(email, lang);
    const confRes = validateConfirmPassword(password, confirmPassword, lang);

    if (!nameRes.valid && nameRes.error) nextErrors.fullName = nameRes.error;
    if (!compRes.valid && compRes.error) nextErrors.company = compRes.error;
    if (!emailRes.valid && emailRes.error) nextErrors.email = emailRes.error;
    if (!pwdEval.valid && pwdEval.error) nextErrors.password = pwdEval.error;
    if (!confRes.valid && confRes.error) nextErrors.confirmPassword = confRes.error;

    setErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) return;

    setSubmitting(true);
    try {
      const res = await fetch("/api/backend/api/v1/auth/signup/request-otp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          role,
          fullName: nameRes.sanitized,
          companyName: compRes.sanitized,
          email: emailRes.sanitized,
          password,
          confirmPassword,
        }),
      });

      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (data.fieldErrors) setErrors(data.fieldErrors);
        setServerError(
          data.code === "ACCOUNT_EXISTS"
            ? isAr
              ? "يوجد حساب مسجّل بهذا البريد الإلكتروني بالفعل. يرجى تسجيل الدخول."
              : "An account with this email already exists. Please sign in instead."
            : data.error || (isAr ? "فشل التحقق من البيانات على الخادم." : "Server validation failed.")
        );
        return;
      }

      setChallengeId(data.challengeId);
      setNormalizedEmail(data.email);
      setDevPreviewOtp(data.devPreviewOtp ?? null);
      setOtpInput("");
      setOtpError(null);
      setStep("verify_otp");
    } catch {
      setServerError(
        isAr
          ? "تعذر الاتصال بخادم التحقق (Sanad.Api) لإصدار كود التحقق (OTP). تأكد من تشغيل الباك إند."
          : "Cannot reach Sanad.Api to issue an Email OTP challenge. Ensure the backend server is running."
      );
    } finally {
      setSubmitting(false);
    }
  };

  const handleVerifyOtp = async (e: React.FormEvent) => {
    e.preventDefault();
    setOtpError(null);
    const otpRes = validateOtpCode(otpInput, lang);
    if (!otpRes.valid) {
      setOtpError(otpRes.error ?? "Invalid OTP");
      return;
    }

    setSubmitting(true);
    try {
      const res = await fetch("/api/backend/api/v1/auth/signup/verify-otp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challengeId,
          email: normalizedEmail,
          otpCode: otpRes.sanitized,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const rem = typeof data.remainingAttempts === "number" ? data.remainingAttempts : null;
        setOtpError(
          isAr
            ? `كود التحقق غير صحيح أو منتهي الصلاحية.${rem !== null ? ` (المحاولات المتبقية: ${rem})` : ""}`
            : `Incorrect or expired 6-digit code.${rem !== null ? ` (Remaining attempts: ${rem})` : ""}`
        );
        return;
      }

      window.sessionStorage.setItem("sanad_auth_email", normalizedEmail);
      router.push(`/setup-security?email=${encodeURIComponent(normalizedEmail)}`);
    } catch {
      setOtpError(
        isAr ? "تعذر التحقق من الكود عبر الخادم." : "Failed to verify OTP with the server."
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-auth-topography text-white flex flex-col justify-between p-4 sm:p-8">
      <div className="max-w-7xl w-full mx-auto flex items-center justify-between">
        <Link href="/">
          <SanadLogo size="md" variant="light-on-dark" lang={lang} />
        </Link>
        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => setLang(isAr ? "en" : "ar")}
            className="px-3.5 py-1.5 rounded-xl bg-white/10 hover:bg-white/20 border border-white/15 text-xs font-bold cursor-pointer"
          >
            {isAr ? "English" : "العربية"}
          </button>
          <Link
            href="/"
            className="px-3.5 py-1.5 rounded-xl bg-white/10 hover:bg-white/20 border border-white/15 text-xs font-bold"
          >
            {isAr ? "الرئيسية" : "Home"}
          </Link>
        </div>
      </div>

      <div className="max-w-6xl w-full mx-auto my-8 grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
        <div className="lg:col-span-6 order-2 lg:order-1">
          <div className="rounded-3xl bg-[#FAF8F4] text-[#141726] p-7 sm:p-9 shadow-2xl border border-[#E6E0D4] space-y-5">
            {step === "form" ? (
              <>
                <div className="grid grid-cols-2 gap-1.5 p-1 rounded-xl bg-[#EAE5DB]">
                  <button
                    type="button"
                    onClick={() => setRole("company")}
                    className={`py-2 rounded-lg text-xs font-bold flex items-center justify-center gap-1.5 transition cursor-pointer ${
                      role === "company" ? "bg-[#2440C9] text-white shadow-xs" : "text-[#4A4F63]"
                    }`}
                  >
                    <Building2 className="w-3.5 h-3.5" />
                    <span>{isAr ? "حساب شركة" : "Company Account"}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setRole("it")}
                    className={`py-2 rounded-lg text-xs font-bold flex items-center justify-center gap-1.5 transition cursor-pointer ${
                      role === "it" ? "bg-[#2440C9] text-white shadow-xs" : "text-[#4A4F63]"
                    }`}
                  >
                    <Wrench className="w-3.5 h-3.5" />
                    <span>{isAr ? "شركة / مهندس IT" : "IT Team / MSP"}</span>
                  </button>
                </div>

                <div>
                  <h1 className="font-display text-2xl sm:text-3xl font-bold">
                    {role === "company"
                      ? isAr
                        ? "أنشئ مساحة عمل شركتك"
                        : "Create your company workspace"
                      : isAr
                      ? "أنشئ حساب مهندس / شركة IT"
                      : "Create your IT / MSP account"}
                  </h1>
                  <p className="text-xs text-[#4A4F63] mt-1">
                    {isAr
                      ? "الخطوة ١: التحقق الصارم من البيانات ثم تأكيد بريدك الإلكتروني بكود OTP من 6 أرقام."
                      : "Step 1: Strict OWASP validation followed by 6-digit Email OTP verification."}
                  </p>
                </div>

                {serverError && (
                  <div
                    role="alert"
                    className="p-3.5 rounded-xl bg-[#FBE7ED] border border-[#C81E4A]/35 text-[#9E1639] text-xs font-bold flex items-start gap-2"
                  >
                    <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                    <span>{serverError}</span>
                  </div>
                )}

                <form noValidate onSubmit={handleRequestOtp} className="space-y-3.5">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                    <div className="space-y-1">
                      <label className="text-xs font-bold text-[#4A4F63]">
                        {isAr ? "الاسم بالكامل *" : "Full Name *"}
                      </label>
                      <input
                        value={fullName}
                        onChange={(e) => {
                          setFullName(e.target.value);
                          if (errors.fullName) setErrors((p) => ({ ...p, fullName: "" }));
                        }}
                        placeholder={isAr ? "أحمد مصطفى" : "Ahmed Mostafa"}
                        className={`w-full px-3.5 py-2.5 rounded-xl border bg-white text-sm outline-none ${
                          errors.fullName ? "border-[#C81E4A]" : "border-[#E6E0D4] focus:border-[#2440C9]"
                        }`}
                      />
                      {errors.fullName && (
                        <p className="text-[11px] font-bold text-[#C81E4A]">{errors.fullName}</p>
                      )}
                    </div>

                    <div className="space-y-1">
                      <label className="text-xs font-bold text-[#4A4F63]">
                        {role === "company"
                          ? isAr
                            ? "اسم الشركة *"
                            : "Company Name *"
                          : isAr
                          ? "اسم شركة الـ IT *"
                          : "IT Company / Org *"}
                      </label>
                      <input
                        value={company}
                        onChange={(e) => {
                          setCompany(e.target.value);
                          if (errors.company) setErrors((p) => ({ ...p, company: "" }));
                        }}
                        placeholder={isAr ? "النيل للتجارة" : "Nile Trading Co."}
                        className={`w-full px-3.5 py-2.5 rounded-xl border bg-white text-sm outline-none ${
                          errors.company ? "border-[#C81E4A]" : "border-[#E6E0D4] focus:border-[#2440C9]"
                        }`}
                      />
                      {errors.company && (
                        <p className="text-[11px] font-bold text-[#C81E4A]">{errors.company}</p>
                      )}
                    </div>
                  </div>

                  <div className="space-y-1">
                    <label className="text-xs font-bold text-[#4A4F63]">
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
                      className={`w-full px-3.5 py-2.5 rounded-xl border bg-white text-sm font-mono-tech outline-none ${
                        errors.email ? "border-[#C81E4A]" : "border-[#E6E0D4] focus:border-[#2440C9]"
                      }`}
                    />
                    {errors.email && (
                      <p className="text-[11px] font-bold text-[#C81E4A]">{errors.email}</p>
                    )}
                  </div>

                  {/* Strong Password + Live NIST/OWASP Checklist */}
                  <div className="space-y-1.5">
                    <label className="text-xs font-bold text-[#4A4F63]">
                      {isAr ? "كلمة المرور القوية (12 حرفاً على الأقل) *" : "Strong Password (min 12 chars) *"}
                    </label>
                    <div className="relative">
                      <input
                        type={showPass ? "text" : "password"}
                        autoComplete="new-password"
                        value={password}
                        onChange={(e) => {
                          setPassword(e.target.value);
                          if (errors.password) setErrors((p) => ({ ...p, password: "" }));
                        }}
                        placeholder={isAr ? "مثال: Cairo#Secure2026!" : "e.g. Cairo#Secure2026!"}
                        className={`w-full ps-3.5 pe-10 py-2.5 rounded-xl border bg-white text-sm font-mono-tech outline-none ${
                          errors.password ? "border-[#C81E4A]" : "border-[#E6E0D4] focus:border-[#2440C9]"
                        }`}
                      />
                      <button
                        type="button"
                        onClick={() => setShowPass((v) => !v)}
                        className="absolute top-1/2 -translate-y-1/2 end-3 text-[#7C8197] cursor-pointer"
                      >
                        {showPass ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>

                    {/* Strength Bars */}
                    <div className="grid grid-cols-4 gap-1.5 pt-1">
                      {[1, 2, 3, 4].map((bar) => (
                        <div
                          key={bar}
                          className="h-1.5 rounded-full transition-colors"
                          style={{
                            backgroundColor:
                              bar <= pwdEval.score
                                ? pwdEval.score <= 2
                                  ? "#C81E4A"
                                  : pwdEval.score === 3
                                  ? "#D99A0B"
                                  : "#1A9E6F"
                                : "#E6E0D4",
                          }}
                        />
                      ))}
                    </div>

                    {/* Live 6-Rule NIST/OWASP Checklist */}
                    <div className="grid grid-cols-2 gap-1 pt-1 text-[11px]">
                      {[
                        { ok: pwdEval.checks.minLength, ar: "12 حرفاً على الأقل", en: "12+ characters" },
                        { ok: pwdEval.checks.hasUpper, ar: "حرف كبير (A-Z)", en: "Uppercase (A-Z)" },
                        { ok: pwdEval.checks.hasLower, ar: "حرف صغير (a-z)", en: "Lowercase (a-z)" },
                        { ok: pwdEval.checks.hasDigit, ar: "رقم (0-9)", en: "Number (0-9)" },
                        { ok: pwdEval.checks.hasSpecial, ar: "رمز خاص (!@#$)", en: "Special (!@#$)" },
                        {
                          ok: pwdEval.checks.notBreachedOrContextual,
                          ar: "غير شائعة ولا تحتوي اسمك",
                          en: "Not common or personal",
                        },
                      ].map((chk) => (
                        <div
                          key={chk.en}
                          className={`flex items-center gap-1 font-semibold ${
                            chk.ok ? "text-[#1A9E6F]" : "text-[#7C8197]"
                          }`}
                        >
                          {chk.ok ? <Check className="w-3 h-3 shrink-0" /> : <X className="w-3 h-3 shrink-0" />}
                          <span>{isAr ? chk.ar : chk.en}</span>
                        </div>
                      ))}
                    </div>

                    {errors.password && (
                      <p className="text-[11px] font-bold text-[#C81E4A]">{errors.password}</p>
                    )}
                  </div>

                  {/* Mandatory Password Confirmation */}
                  <div className="space-y-1">
                    <label className="text-xs font-bold text-[#4A4F63]">
                      {isAr ? "تأكيد كلمة المرور *" : "Confirm Password *"}
                    </label>
                    <input
                      type={showPass ? "text" : "password"}
                      autoComplete="new-password"
                      value={confirmPassword}
                      onChange={(e) => {
                        setConfirmPassword(e.target.value);
                        if (errors.confirmPassword) setErrors((p) => ({ ...p, confirmPassword: "" }));
                      }}
                      placeholder={isAr ? "أعد كتابة كلمة المرور للتأكيد" : "Re-enter password to confirm"}
                      className={`w-full px-3.5 py-2.5 rounded-xl border bg-white text-sm font-mono-tech outline-none ${
                        errors.confirmPassword
                          ? "border-[#C81E4A]"
                          : confirmPassword && confirmPassword === password
                          ? "border-[#1A9E6F]"
                          : "border-[#E6E0D4] focus:border-[#2440C9]"
                      }`}
                    />
                    {errors.confirmPassword && (
                      <p className="text-[11px] font-bold text-[#C81E4A]">{errors.confirmPassword}</p>
                    )}
                  </div>

                  <button
                    type="submit"
                    disabled={submitting}
                    className="w-full py-3.5 rounded-xl bg-[#2440C9] hover:bg-[#1E329E] disabled:opacity-50 text-white font-bold text-sm transition shadow-lg cursor-pointer"
                  >
                    {submitting
                      ? isAr
                        ? "جاري فحص البيانات وإرسال كود التحقق…"
                        : "Validating & issuing Email OTP…"
                      : isAr
                      ? "إرسال كود التحقق للبريد الإلكتروني (OTP) ←"
                      : "Send Email Verification Code (OTP) →"}
                  </button>
                </form>

                <div className="pt-2 border-t border-[#E6E0D4] flex flex-wrap items-center justify-between gap-2 text-xs">
                  <Link
                    href={role === "company" ? "/partners/request" : "/partners/apply"}
                    className="font-bold text-[#C2643A] hover:underline"
                  >
                    {role === "company"
                      ? isAr
                        ? "ما عندكش IT؟ اطلب شريك معتمد ←"
                        : "Need IT support? Request a Partner →"
                      : isAr
                      ? "قدّم كشريك IT معتمد ←"
                      : "Apply as a Certified IT Partner →"}
                  </Link>
                  <Link href="/signin" className="font-bold text-[#2440C9] hover:underline">
                    {isAr ? "لديك حساب؟ دخول" : "Have an account? Sign in"}
                  </Link>
                </div>
              </>
            ) : (
              /* STEP 2: REAL 6-DIGIT EMAIL OTP VERIFICATION */
              <form noValidate onSubmit={handleVerifyOtp} className="space-y-5">
                <div className="w-12 h-12 rounded-2xl bg-[#E7ECFC] text-[#2440C9] flex items-center justify-center">
                  <MailCheck className="w-6 h-6" />
                </div>
                <div>
                  <h2 className="font-display text-2xl font-bold">
                    {isAr ? "تأكيد البريد الإلكتروني (OTP)" : "Verify Your Email (OTP)"}
                  </h2>
                  <p className="text-xs text-[#4A4F63] mt-1">
                    {isAr
                      ? `أدخل كود التحقق المكوّن من 6 أرقام الصادر للبريد ${normalizedEmail} (صالح لـ 5 دقائق ولمرة واحدة فقط).`
                      : `Enter the single-use 6-digit code issued for ${normalizedEmail} (valid for 5 minutes).`}
                  </p>
                </div>

                {/* Honest Local-Dev SMTP Notice showing the server's real CSPRNG code so user can test wrong vs right OTP */}
                {devPreviewOtp && (
                  <div className="p-3.5 rounded-xl bg-[#FDF5E1] border border-[#D99A0B]/40 text-xs text-[#7D5704] space-y-1">
                    <div className="font-bold">
                      {isAr
                        ? "معاينة التطوير المحلي (خادم SMTP الإنتاجي غير مفعّل بعد):"
                        : "Local Dev Preview (Production SMTP provider not yet wired):"}
                    </div>
                    <div>
                      {isAr ? "كود التحقق الصادر من .NET 10 الآن:" : "Server-issued CSPRNG OTP:"}{" "}
                      <span className="font-mono-tech font-bold text-sm text-[#141726] bg-white px-2 py-0.5 rounded border">
                        {devPreviewOtp}
                      </span>
                    </div>
                  </div>
                )}

                {otpError && (
                  <div className="p-3 rounded-xl bg-[#FBE7ED] border border-[#C81E4A]/35 text-[#9E1639] text-xs font-bold">
                    {otpError}
                  </div>
                )}

                <div className="space-y-1.5">
                  <label className="text-xs font-bold text-[#4A4F63]">
                    {isAr ? "كود التحقق (6 أرقام)" : "6-Digit Verification Code"}
                  </label>
                  <input
                    dir="ltr"
                    inputMode="numeric"
                    maxLength={6}
                    value={otpInput}
                    onChange={(e) => setOtpInput(e.target.value.replace(/\D/g, "").slice(0, 6))}
                    placeholder="000000"
                    className="w-full px-4 py-3 text-center text-2xl tracking-[0.4em] font-mono-tech font-bold rounded-xl border border-[#C9C0AF] bg-white outline-none focus:border-[#2440C9]"
                  />
                </div>

                <div className="flex items-center gap-2.5">
                  <button
                    type="button"
                    onClick={() => setStep("form")}
                    className="px-4 py-3 rounded-xl border border-[#C9C0AF] text-xs font-bold cursor-pointer"
                  >
                    {isAr ? "رجوع" : "Back"}
                  </button>
                  <button
                    type="submit"
                    disabled={submitting || otpInput.length !== 6}
                    className="flex-1 py-3 rounded-xl bg-[#2440C9] hover:bg-[#1E329E] disabled:opacity-45 text-white font-bold text-sm cursor-pointer"
                  >
                    {submitting
                      ? isAr
                        ? "جاري التحقق…"
                        : "Verifying…"
                      : isAr
                      ? "تأكيد الكود وإنشاء الحساب ←"
                      : "Verify Code & Create Account →"}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>

        {/* Right Info Column */}
        <div className="lg:col-span-6 order-1 lg:order-2 space-y-6">
          <div className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full text-xs font-semibold bg-white/10 border border-white/15 text-[#D7E0FF]">
            <Compass className="w-3.5 h-3.5 text-[#E08256]" />
            <span>
              {isAr ? "أمان يبدأ من أول حقل إدخال" : "Security starts at the very first input"}
            </span>
          </div>
          <h2 className="font-display text-4xl sm:text-5xl font-bold leading-tight">
            {isAr
              ? "حساب موثّق بالبريد والمصادقة الثنائية."
              : "Email-verified & 2FA-hardened accounts."}
          </h2>
          <p className="text-base text-[#C7CBE2] max-w-xl leading-relaxed">
            {isAr
              ? "لا نسمح ببيانات وهمية أو كلمات مرور ضعيفة أو إنشاء حسابات بدون تأكيد البريد الإلكتروني — لأن أمان شركتك يبدأ من أمان حسابك."
              : "We enforce strict NIST/OWASP validation, block disposable emails and XSS payloads, and verify every email via single-use 6-digit OTP before activating your workspace."}
          </p>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 max-w-xl pt-2">
            {[
              { n: "01", ar: "تحقق صارم + OTP", en: "Strict + Email OTP", Icon: MailCheck },
              { n: "02", ar: "تشفير Argon2id", en: "Argon2id Hashed", Icon: Lock },
              { n: "03", ar: "QR حقيقي + Passkey", en: "Real TOTP & Passkey", Icon: Fingerprint },
            ].map((s) => {
              const Icon = s.Icon;
              return (
                <div
                  key={s.n}
                  className="rounded-2xl bg-white/[0.06] border border-white/12 p-4 space-y-2"
                >
                  <div className="flex items-center justify-between text-xs text-[#B9BDD4]">
                    <Icon className="w-4 h-4 text-[#9FB0FF]" />
                    <span className="font-mono-tech">{s.n}</span>
                  </div>
                  <div className="font-bold text-sm">{isAr ? s.ar : s.en}</div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      <div className="max-w-7xl w-full mx-auto flex items-center justify-between text-xs text-[#7E84A3]">
        <span>© 2026 {isAr ? "سَنَد" : "Sanad"}</span>
        <span className="inline-flex items-center gap-1.5">
          <ShieldCheck className="w-3.5 h-3.5" />
          OWASP ASVS v4.0 Verified
        </span>
      </div>
    </div>
  );
}

export default function SignUpPage() {
  return (
    <Suspense fallback={<div className="min-h-screen bg-[#0B0F26]" />}>
      <SignUpInner />
    </Suspense>
  );
}

import React, { useEffect, useState } from "react";
import {
  Compass,
  Eye,
  EyeOff,
  Fingerprint,
  KeyRound,
  Lock,
  Mail,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import Link from "next/link";
import { SanadLogo } from "@orig/components/brand/SanadLogo";
import { useSanad } from "@orig/lib/sanad-store";
import { api, setAuthToken } from "@orig/lib/api";
import type { AuthUser } from "@orig/lib/types";

interface SignInViewProps {
  onAuthenticated: (user: AuthUser) => void;
}

export function SignInView({ onAuthenticated }: SignInViewProps) {
  const { lang, setLang } = useSanad();
  const isAr = lang === "ar";

  const [requiresFirstRunSetup, setRequiresFirstRunSetup] = useState(false);
  const [loadingStatus, setLoadingStatus] = useState(true);

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [mfaRequired, setMfaRequired] = useState(false);
  const [showPass, setShowPass] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [serverError, setServerError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<{ email?: string; password?: string }>({});
  const [lockoutSeconds, setLockoutSeconds] = useState(0);

  useEffect(() => {
    let active = true;
    api
      .getAuthStatus()
      .then((res) => {
        if (active) setRequiresFirstRunSetup(res.requiresFirstRunSetup);
      })
      .catch(() => {})
      .finally(() => {
        if (active) setLoadingStatus(false);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (lockoutSeconds <= 0) return;
    const timer = window.setInterval(() => {
      setLockoutSeconds((s) => (s <= 1 ? 0 : s - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [lockoutSeconds]);

  const handleEmailLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setServerError(null);
    setFieldErrors({});

    const nextFieldErrors: { email?: string; password?: string } = {};
    if (!email.trim() || !email.includes("@")) {
      nextFieldErrors.email = isAr
        ? "يرجى إدخال بريد إلكتروني صحيح."
        : "Please enter a valid work email.";
    }
    if (!password) {
      nextFieldErrors.password = isAr ? "يرجى إدخال كلمة المرور." : "Please enter your password.";
    }
    if (Object.keys(nextFieldErrors).length > 0) {
      setFieldErrors(nextFieldErrors);
      return;
    }

    setSubmitting(true);
    try {
      const res = await api.login({
        email: email.trim(),
        password,
        totpCode: mfaRequired ? totpCode : undefined,
      });
      if (res.mfaRequired && !res.token) {
        setMfaRequired(true);
        setSubmitting(false);
        return;
      }
      if (res.token && res.user) {
        setAuthToken(res.token);
        onAuthenticated(res.user);
      }
    } catch (err) {
      const eObj = err as Error & {
        retryAfterSeconds?: number;
        fieldErrors?: Record<string, string>;
      };
      if (eObj.retryAfterSeconds && eObj.retryAfterSeconds > 0) {
        setLockoutSeconds(eObj.retryAfterSeconds);
      }
      setServerError(
        eObj.message ||
          (isAr ? "بيانات الدخول غير صحيحة." : "Invalid email or password.")
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-auth-topography text-white flex flex-col justify-between p-4 sm:p-8">
      {/* Top Bar */}
      <div className="max-w-7xl w-full mx-auto flex flex-wrap items-center justify-between gap-3">
        <Link href="/">
          <SanadLogo size="md" variant="light-on-dark" lang={lang} />
        </Link>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setLang(isAr ? "en" : "ar")}
            className="min-h-[44px] px-3.5 py-2 rounded-xl bg-white/10 hover:bg-white/20 border border-white/15 text-xs font-bold cursor-pointer transition"
          >
            {isAr ? "English" : "العربية"}
          </button>
          <Link
            href="/"
            className="min-h-[44px] inline-flex items-center px-3.5 py-2 rounded-xl bg-white/10 hover:bg-white/20 border border-white/15 text-xs font-bold transition"
          >
            {isAr ? "الرئيسية" : "Home"}
          </Link>
        </div>
      </div>

      {/* Main Split Grid — Preserving Original Cream Card + Dark Lapis Narrative */}
      <div className="max-w-6xl w-full mx-auto my-6 sm:my-8 grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-10 items-center">
        {/* Left Card Column — Form First on Mobile */}
        <div className="lg:col-span-5 order-1">
          <div className="rounded-3xl bg-[#FAF8F4] text-[#141726] p-5 sm:p-8 shadow-2xl border border-[#E6E0D4] space-y-5">
            <div>
              <h1 className="font-display text-2xl sm:text-3xl font-bold">
                {isAr ? "تسجيل الدخول الآمن" : "Secure Sign In"}
              </h1>
              <p className="text-xs text-[#4A4F63] mt-1">
                {isAr
                  ? "دخول موثّق على الخادم بتشفير scrypt وجلسة بالذاكرة فقط (صفر localStorage)."
                  : "Server-verified scrypt login with memory-only Bearer session (zero localStorage)."}
              </p>
            </div>

            {!loadingStatus && requiresFirstRunSetup && (
              <div className="p-3.5 rounded-xl bg-[#E7ECFC] border border-[#2440C9]/30 text-[#151E4D] text-xs space-y-2">
                <div className="font-bold">
                  {isAr
                    ? "أول تشغيل آمن — لم يتم إنشاء حساب المدير بعد"
                    : "First-Run Secure Setup — No Admin Account Yet"}
                </div>
                <p className="text-[#4A4F63] leading-relaxed">
                  {isAr
                    ? "تم إزالة أي كلمات مرور افتراضية من الكود. أنشئ حساب مدير المنصة الأول بكلمة مرور قوية من اختيارك:"
                    : "Zero hardcoded passwords exist in this build. Claim your initial platform administrator account with your own strong password:"}
                </p>
                <Link
                  href="/signup?setup=1"
                  className="inline-flex items-center justify-center w-full py-2.5 rounded-xl bg-[#2440C9] hover:bg-[#1E329E] text-white font-bold text-xs transition"
                >
                  {isAr
                    ? "تهيئة حساب المدير الأول الآن ←"
                    : "Claim Initial Admin Account →"}
                </Link>
              </div>
            )}

            {serverError && (
              <div
                role="alert"
                className="p-3.5 rounded-xl bg-[#FBE7ED] border border-[#C81E4A]/35 text-[#9E1639] text-xs font-bold flex items-start gap-2"
              >
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{serverError}</span>
              </div>
            )}

            <form noValidate onSubmit={handleEmailLogin} className="space-y-4">
              <div className="space-y-1">
                <label htmlFor="signin-email" className="text-xs font-bold text-[#4A4F63]">
                  {isAr ? "البريد الإلكتروني للعمل" : "Work Email"}
                </label>
                <div className="relative">
                  <Mail className="w-4 h-4 text-[#7C8197] absolute top-1/2 -translate-y-1/2 start-3.5" />
                  <input
                    id="signin-email"
                    type="email"
                    autoComplete="username"
                    value={email}
                    onChange={(e) => {
                      setEmail(e.target.value);
                      if (fieldErrors.email) setFieldErrors((p) => ({ ...p, email: undefined }));
                    }}
                    placeholder="name@company.com"
                    className={`w-full ps-10 pe-3.5 py-2.5 rounded-xl border bg-white text-sm font-mono-tech outline-none ${
                      fieldErrors.email
                        ? "border-[#C81E4A] ring-2 ring-[#C81E4A]/15"
                        : "border-[#E6E0D4] focus:border-[#2440C9]"
                    }`}
                  />
                </div>
                {fieldErrors.email && (
                  <p className="text-[11px] font-bold text-[#C81E4A]">{fieldErrors.email}</p>
                )}
              </div>

              <div className="space-y-1">
                <label htmlFor="signin-password" className="text-xs font-bold text-[#4A4F63]">
                  {isAr ? "كلمة المرور" : "Password"}
                </label>
                <div className="relative">
                  <input
                    id="signin-password"
                    type={showPass ? "text" : "password"}
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => {
                      setPassword(e.target.value);
                      if (fieldErrors.password)
                        setFieldErrors((p) => ({ ...p, password: undefined }));
                    }}
                    placeholder={isAr ? "أدخل كلمة المرور" : "Enter your password"}
                    className={`w-full ps-3.5 pe-10 py-2.5 rounded-xl border bg-white text-sm outline-none ${
                      fieldErrors.password
                        ? "border-[#C81E4A] ring-2 ring-[#C81E4A]/15"
                        : "border-[#E6E0D4] focus:border-[#2440C9]"
                    }`}
                  />
                  <button
                    type="button"
                    onClick={() => setShowPass((v) => !v)}
                    aria-label={isAr ? "إظهار أو إخفاء كلمة المرور" : "Toggle password visibility"}
                    className="absolute top-1/2 -translate-y-1/2 end-3 text-[#7C8197] cursor-pointer"
                  >
                    {showPass ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
                {fieldErrors.password && (
                  <p className="text-[11px] font-bold text-[#C81E4A]">{fieldErrors.password}</p>
                )}
              </div>

              {mfaRequired && (
                <div className="space-y-1">
                  <label
                    htmlFor="signin-totp"
                    className="text-xs font-bold text-[#2440C9] flex items-center gap-1.5"
                  >
                    <KeyRound className="w-3.5 h-3.5" />
                    <span>
                      {isAr ? "كود المصادقة الثنائية (6 أرقام)" : "6-Digit Authenticator Code"}
                    </span>
                  </label>
                  <input
                    id="signin-totp"
                    dir="ltr"
                    inputMode="numeric"
                    maxLength={6}
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                    placeholder="000000"
                    className="w-full px-4 py-2.5 text-center text-lg tracking-[0.35em] font-mono-tech font-bold rounded-xl border border-[#2440C9] bg-white outline-none"
                  />
                </div>
              )}

              <button
                type="submit"
                disabled={submitting || lockoutSeconds > 0}
                className="w-full min-h-[48px] py-3 rounded-xl bg-[#151E4D] hover:bg-[#2440C9] disabled:opacity-45 text-white font-bold text-sm transition cursor-pointer"
              >
                {lockoutSeconds > 0
                  ? isAr
                    ? `مقفل مؤقتاً (${lockoutSeconds}ث)`
                    : `Locked (${lockoutSeconds}s)`
                  : submitting
                    ? isAr
                      ? "جاري التحقق عبر الخادم…"
                      : "Verifying on server…"
                    : isAr
                      ? "تسجيل الدخول الآمن ←"
                      : "Secure Sign In →"}
              </button>
            </form>

            <div className="pt-2 border-t border-[#E6E0D4] flex items-center justify-between text-xs font-bold">
              <Link href="/signup" className="text-[#2440C9] hover:underline">
                {requiresFirstRunSetup
                  ? isAr
                    ? "تهيئة حساب المدير الأول"
                    : "Claim Admin Account"
                  : isAr
                    ? "أنشئ حساباً جديداً"
                    : "Create an account"}
              </Link>
              <Link href="/" className="text-[#4A4F63] hover:text-[#2440C9]">
                {isAr ? "العودة للصفحة الرئيسية" : "Back to Home"}
              </Link>
            </div>
          </div>
        </div>

        {/* Right Info Column — Exact Original Lapis Narrative */}
        <div className="lg:col-span-7 order-2 space-y-5 sm:space-y-6">
          <div className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full text-xs font-semibold bg-white/10 border border-white/15 text-[#D7E0FF]">
            <Compass className="w-3.5 h-3.5 text-[#E08256] shrink-0" />
            <span>
              {isAr
                ? "حماية بمعايير OWASP ASVS و NIST SP 800-63B"
                : "Hardened to OWASP ASVS & NIST SP 800-63B"}
            </span>
          </div>
          <h2 className="font-display text-3xl sm:text-5xl font-bold leading-tight">
            {isAr ? (
              <>
                دخول محصّن ضد الاختراق.
                <br />
                وكل خطوة موثّقة.
              </>
            ) : (
              <>
                Hardened authentication.
                <br />
                Zero weak shortcuts.
              </>
            )}
          </h2>
          <p className="text-base text-[#C7CBE2] max-w-xl leading-relaxed">
            {isAr
              ? "حماية كاملة ضد تخمين كلمات المرور (Brute-Force Lockout)، تشفير scrypt على الخادم بدون أي كلمات مرور ثابتة، ومصادقة ثنائية حقيقية عبر Google/Microsoft Authenticator."
              : "Protected with server-side scrypt hashing, zero hardcoded credentials, progressive brute-force lockout, memory-only Bearer tokens, and real RFC 6238 TOTP."}
          </p>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 max-w-xl">
            {[
              { num: "01", ar: "تشفير scrypt بالخادم", en: "Server scrypt Hash", Icon: Lock },
              { num: "02", ar: "حماية Brute-Force", en: "Rate-Limit Lockout", Icon: ShieldCheck },
              { num: "03", ar: "تحقق TOTP حقيقي", en: "Real RFC 6238 TOTP", Icon: Fingerprint },
            ].map((item) => {
              const Icon = item.Icon;
              return (
                <div
                  key={item.num}
                  className="rounded-2xl bg-white/[0.06] border border-white/12 p-4 space-y-2"
                >
                  <div className="flex items-center justify-between text-xs text-[#B9BDD4]">
                    <Icon className="w-4 h-4 text-[#9FB0FF]" />
                    <span className="font-mono-tech">{item.num}</span>
                  </div>
                  <div className="font-bold text-sm">{isAr ? item.ar : item.en}</div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Footer */}
      <div className="max-w-7xl w-full mx-auto flex flex-wrap items-center justify-between gap-2 text-xs text-[#7E84A3]">
        <span>© 2026 {isAr ? "سَنَد" : "Sanad"}</span>
        <span>scrypt • OWASP ASVS • RFC 6238 TOTP • Zero LocalStorage</span>
      </div>
    </div>
  );
}

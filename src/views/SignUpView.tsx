import React, { useEffect, useState } from "react";
import {
  Building2,
  Check,
  Compass,
  Eye,
  EyeOff,
  Fingerprint,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Wrench,
} from "lucide-react";
import Link from "next/link";
import { SanadLogo } from "@orig/components/brand/SanadLogo";
import { useSanad } from "@orig/lib/sanad-store";
import { api, setAuthToken } from "@orig/lib/api";
import { validateStrongPassword } from "@orig/lib/security";
import type { AuthUser } from "@orig/lib/types";

interface SignUpViewProps {
  initialRole?: "company" | "it";
  onAuthenticated: (user: AuthUser) => void;
}

export function SignUpView({ initialRole = "company", onAuthenticated }: SignUpViewProps) {
  const { lang, setLang } = useSanad();
  const isAr = lang === "ar";

  const [role, setRole] = useState<"company" | "it">(initialRole);
  const [requiresFirstRunSetup, setRequiresFirstRunSetup] = useState(false);
  const [loadingStatus, setLoadingStatus] = useState(true);

  const [fullName, setFullName] = useState("");
  const [companyName, setCompanyName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPass, setShowPass] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [serverError, setServerError] = useState<string | null>(null);
  const [errors, setErrors] = useState<Record<string, string>>({});

  useEffect(() => {
    setRole(initialRole);
  }, [initialRole]);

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

  const pwdEval = validateStrongPassword(password, { email, name: fullName });

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setServerError(null);
    setErrors({});
    setSubmitting(true);

    try {
      const payload = {
        fullName: fullName.trim(),
        companyName: companyName.trim(),
        email: email.trim(),
        password,
        confirmPassword,
      };
      const res = requiresFirstRunSetup
        ? await api.bootstrapAdmin(payload)
        : await api.register(payload);

      setAuthToken(res.token);
      onAuthenticated(res.user);
    } catch (err) {
      const eObj = err as Error & { fieldErrors?: Record<string, string> };
      setServerError(
        eObj.message ||
          (isAr ? "تعذر إنشاء الحساب. راجع الحقول المطلوبة." : "Could not create account.")
      );
      if (eObj.fieldErrors) setErrors(eObj.fieldErrors);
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

      {/* Main Split Grid — Exact Original Cream Card + Dark Lapis Narrative */}
      <div className="max-w-6xl w-full mx-auto my-6 sm:my-8 grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-10 items-center">
        <div className="lg:col-span-6 order-1">
          <div className="rounded-3xl bg-[#FAF8F4] text-[#141726] p-5 sm:p-8 shadow-2xl border border-[#E6E0D4] space-y-5">
            {/* Role Switcher */}
            <div className="grid grid-cols-2 gap-1.5 p-1 rounded-xl bg-[#EAE5DB]">
              <button
                type="button"
                onClick={() => setRole("company")}
                className={`min-h-[44px] py-2 rounded-lg text-xs font-bold flex items-center justify-center gap-1.5 transition cursor-pointer ${
                  role === "company" ? "bg-[#2440C9] text-white shadow-xs" : "text-[#4A4F63]"
                }`}
              >
                <Building2 className="w-3.5 h-3.5" />
                <span>{isAr ? "حساب شركة" : "Company Account"}</span>
              </button>
              <button
                type="button"
                onClick={() => setRole("it")}
                className={`min-h-[44px] py-2 rounded-lg text-xs font-bold flex items-center justify-center gap-1.5 transition cursor-pointer ${
                  role === "it" ? "bg-[#2440C9] text-white shadow-xs" : "text-[#4A4F63]"
                }`}
              >
                <Wrench className="w-3.5 h-3.5" />
                <span>{isAr ? "شركة / مهندس IT" : "IT Team / MSP"}</span>
              </button>
            </div>

            <div>
              <h1 className="font-display text-2xl sm:text-3xl font-bold">
                {requiresFirstRunSetup
                  ? isAr
                    ? "تهيئة حساب مدير المنصة الأول"
                    : "Claim Initial Platform Admin"
                  : role === "company"
                    ? isAr
                      ? "أنشئ مساحة عمل شركتك"
                      : "Create your company workspace"
                    : isAr
                      ? "أنشئ حساب مهندس / شركة IT"
                      : "Create your IT / MSP account"}
              </h1>
              <p className="text-xs text-[#4A4F63] mt-1">
                {requiresFirstRunSetup
                  ? isAr
                    ? "تهيئة آمنة لمرة واحدة بدون أي كلمات مرور ثابتة — يُقفل هذا المسار فور إنشاء حساب المدير."
                    : "One-time secure bootstrap with zero hardcoded passwords — locks automatically once claimed."
                  : isAr
                    ? "تحقق صارم من البيانات وتشفير scrypt على الخادم وفق مبدأ أقل الصلاحيات."
                    : "Strict OWASP input validation and server-side scrypt hashing with least-privilege permissions."}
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

            <form noValidate onSubmit={handleSubmit} className="space-y-3.5">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                <div className="space-y-1">
                  <label htmlFor="signup-fullname" className="text-xs font-bold text-[#4A4F63]">
                    {isAr ? "الاسم بالكامل *" : "Full Name *"}
                  </label>
                  <input
                    id="signup-fullname"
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
                  <label htmlFor="signup-company" className="text-xs font-bold text-[#4A4F63]">
                    {role === "company"
                      ? isAr
                        ? "اسم الشركة *"
                        : "Company Name *"
                      : isAr
                        ? "اسم شركة الـ IT *"
                        : "IT Company / Org *"}
                  </label>
                  <input
                    id="signup-company"
                    value={companyName}
                    onChange={(e) => {
                      setCompanyName(e.target.value);
                      if (errors.companyName) setErrors((p) => ({ ...p, companyName: "" }));
                    }}
                    placeholder={isAr ? "النيل للتجارة" : "Nile Trading Co."}
                    className={`w-full px-3.5 py-2.5 rounded-xl border bg-white text-sm outline-none ${
                      errors.companyName
                        ? "border-[#C81E4A]"
                        : "border-[#E6E0D4] focus:border-[#2440C9]"
                    }`}
                  />
                  {errors.companyName && (
                    <p className="text-[11px] font-bold text-[#C81E4A]">{errors.companyName}</p>
                  )}
                </div>
              </div>

              <div className="space-y-1">
                <label htmlFor="signup-email" className="text-xs font-bold text-[#4A4F63]">
                  {isAr ? "البريد الإلكتروني للعمل *" : "Work Email *"}
                </label>
                <input
                  id="signup-email"
                  type="email"
                  autoComplete="email"
                  value={email}
                  onChange={(e) => {
                    setEmail(e.target.value);
                    if (errors.email) setErrors((p) => ({ ...p, email: "" }));
                  }}
                  placeholder="name@company.eg"
                  className={`w-full px-3.5 py-2.5 rounded-xl border bg-white text-sm font-mono-tech outline-none ${
                    errors.email ? "border-[#C81E4A]" : "border-[#E6E0D4] focus:border-[#2440C9]"
                  }`}
                />
                {errors.email && (
                  <p className="text-[11px] font-bold text-[#C81E4A]">{errors.email}</p>
                )}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                <div className="space-y-1">
                  <label htmlFor="signup-password" className="text-xs font-bold text-[#4A4F63]">
                    {isAr ? "كلمة المرور (12+ حرف) *" : "Password (12+ chars) *"}
                  </label>
                  <div className="relative">
                    <input
                      id="signup-password"
                      type={showPass ? "text" : "password"}
                      autoComplete="new-password"
                      value={password}
                      onChange={(e) => {
                        setPassword(e.target.value);
                        if (errors.password) setErrors((p) => ({ ...p, password: "" }));
                      }}
                      className={`w-full ps-3.5 pe-10 py-2.5 rounded-xl border bg-white text-sm font-mono-tech outline-none ${
                        errors.password
                          ? "border-[#C81E4A]"
                          : "border-[#E6E0D4] focus:border-[#2440C9]"
                      }`}
                    />
                    <button
                      type="button"
                      onClick={() => setShowPass((v) => !v)}
                      aria-label={isAr ? "إظهار كلمة المرور" : "Toggle password visibility"}
                      className="absolute top-1/2 -translate-y-1/2 end-3 text-[#7C8197] cursor-pointer"
                    >
                      {showPass ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                  {errors.password && (
                    <p className="text-[11px] font-bold text-[#C81E4A]">{errors.password}</p>
                  )}
                </div>

                <div className="space-y-1">
                  <label htmlFor="signup-confirm" className="text-xs font-bold text-[#4A4F63]">
                    {isAr ? "تأكيد كلمة المرور *" : "Confirm Password *"}
                  </label>
                  <input
                    id="signup-confirm"
                    type={showPass ? "text" : "password"}
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => {
                      setConfirmPassword(e.target.value);
                      if (errors.confirmPassword) setErrors((p) => ({ ...p, confirmPassword: "" }));
                    }}
                    className={`w-full px-3.5 py-2.5 rounded-xl border bg-white text-sm font-mono-tech outline-none ${
                      errors.confirmPassword
                        ? "border-[#C81E4A]"
                        : "border-[#E6E0D4] focus:border-[#2440C9]"
                    }`}
                  />
                  {errors.confirmPassword && (
                    <p className="text-[11px] font-bold text-[#C81E4A]">{errors.confirmPassword}</p>
                  )}
                </div>
              </div>

              {/* NIST/OWASP Live Password Checklist */}
              <div className="grid grid-cols-2 gap-1.5 p-3 rounded-xl bg-[#F2EEE6] text-[11px]">
                {[
                  { ok: password.length >= 12, label: isAr ? "12 حرفاً فأكثر" : "12+ characters" },
                  { ok: /[A-Z]/.test(password), label: isAr ? "حرف كبير (A-Z)" : "Uppercase (A-Z)" },
                  { ok: /[a-z]/.test(password), label: isAr ? "حرف صغير (a-z)" : "Lowercase (a-z)" },
                  { ok: /\d/.test(password), label: isAr ? "رقم (0-9)" : "Digit (0-9)" },
                  {
                    ok: /[^A-Za-z0-9\s]/.test(password),
                    label: isAr ? "رمز خاص (!@#$)" : "Special char (!@#$)",
                  },
                  {
                    ok:
                      !pwdEval.reasons.includes("contextual_email") &&
                      !pwdEval.reasons.includes("contextual_name"),
                    label: isAr ? "لا يطابق الاسم/البريد" : "Not name/email",
                  },
                ].map((r) => (
                  <div
                    key={r.label}
                    className={`flex items-center gap-1.5 font-semibold ${
                      r.ok ? "text-[#1A9E6F]" : "text-[#7C8197]"
                    }`}
                  >
                    <Check className="w-3.5 h-3.5 shrink-0" />
                    <span>{r.label}</span>
                  </div>
                ))}
              </div>

              <button
                type="submit"
                disabled={submitting || loadingStatus}
                className="w-full min-h-[48px] py-3 rounded-xl bg-[#2440C9] hover:bg-[#1E329E] disabled:opacity-45 text-white font-bold text-sm transition cursor-pointer"
              >
                {submitting
                  ? isAr
                    ? "جاري التحقق وتشفير الحساب…"
                    : "Validating & hashing account…"
                  : requiresFirstRunSetup
                    ? isAr
                      ? "تفعيل حساب المدير الأول والدخول ←"
                      : "Claim Platform Admin & Enter →"
                    : isAr
                      ? "إنشاء الحساب والدخول الآمن ←"
                      : "Create Account & Enter →"}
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
          </div>
        </div>

        {/* Right Info Column — Exact Original Lapis Narrative */}
        <div className="lg:col-span-6 order-2 space-y-5 sm:space-y-6">
          <div className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full text-xs font-semibold bg-white/10 border border-white/15 text-[#D7E0FF]">
            <Compass className="w-3.5 h-3.5 text-[#E08256] shrink-0" />
            <span>
              {isAr ? "أمان يبدأ من أول حقل إدخال" : "Security starts at the very first input"}
            </span>
          </div>
          <h2 className="font-display text-3xl sm:text-5xl font-bold leading-tight">
            {isAr
              ? "حساب محصّن بالتشفير والمصادقة الثنائية."
              : "Hardened & 2FA-ready workspaces."}
          </h2>
          <p className="text-base text-[#C7CBE2] max-w-xl leading-relaxed">
            {isAr
              ? "لا نسمح ببيانات وهمية أو كلمات مرور ضعيفة أو تخزين مفاتيح الجلسة في المتصفح — لأن أمان شركتك يبدأ من أمان حسابك."
              : "We enforce strict NIST/OWASP password rules, block XSS/SQLi payloads, hash passwords server-side with scrypt, and keep sessions strictly in memory."}
          </p>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 max-w-xl pt-2">
            {[
              { n: "01", ar: "تحقق صارم للمدخلات", en: "Strict Input Guard", Icon: ShieldCheck },
              { n: "02", ar: "تشفير scrypt بالخادم", en: "scrypt Hashed", Icon: Lock },
              { n: "03", ar: "QR حقيقي (TOTP)", en: "Real RFC 6238 TOTP", Icon: Fingerprint },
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

      {/* Footer */}
      <div className="max-w-7xl w-full mx-auto flex flex-wrap items-center justify-between gap-2 text-xs text-[#7E84A3]">
        <span>© 2026 {isAr ? "سَنَد" : "Sanad"}</span>
        <span className="inline-flex items-center gap-1.5">
          <ShieldCheck className="w-3.5 h-3.5" />
          OWASP ASVS v4.0 Verified
        </span>
      </div>
    </div>
  );
}

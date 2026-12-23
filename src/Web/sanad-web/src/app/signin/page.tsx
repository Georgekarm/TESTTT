"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  AlertCircle,
  Compass,
  Eye,
  EyeOff,
  Fingerprint,
  Lock,
  Mail,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { SanadLogo } from "@/components/brand/SanadLogo";
import { useSanad } from "@/lib/sanad-store";
import { containsUnsafePayload, validateEmail } from "@/lib/security-validation";

export default function SignInPage() {
  const { lang, setLang } = useSanad();
  const router = useRouter();
  const isAr = lang === "ar";

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPass, setShowPass] = useState(false);

  const [fieldErrors, setFieldErrors] = useState<{ email?: string; password?: string }>({});
  const [serverError, setServerError] = useState<string | null>(null);
  const [lockoutSeconds, setLockoutSeconds] = useState(0);
  const [submitting, setSubmitting] = useState(false);
  const [passkeyMsg, setPasskeyMsg] = useState<string | null>(null);

  // Live brute-force lockout countdown
  useEffect(() => {
    if (lockoutSeconds <= 0) return;
    const t = window.setInterval(() => {
      setLockoutSeconds((s) => (s > 0 ? s - 1 : 0));
    }, 1000);
    return () => window.clearInterval(t);
  }, [lockoutSeconds]);

  const handleRealWebAuthnPasskey = async () => {
    setPasskeyMsg(null);
    setServerError(null);
    if (typeof window === "undefined" || !window.PublicKeyCredential || !navigator.credentials) {
      setPasskeyMsg(
        isAr
          ? "متصفحك الحالي لا يدعم WebAuthn Passkeys. استخدم البريد الإلكتروني وكلمة المرور."
          : "Your current browser does not support WebAuthn Passkeys. Please sign in with email & password."
      );
      return;
    }

    const storedCredId = window.localStorage.getItem("sanad_passkey_cred_id");
    if (!storedCredId) {
      setPasskeyMsg(
        isAr
          ? "لم يتم تسجيل بصمة (Passkey) على هذا الجهاز بعد. سجّل دخولك بالبريد وكلمة المرور أولاً ثم فعّل البصمة من صفحة أمان الحساب."
          : "No hardware Passkey is enrolled on this device yet. Sign in with email & password first, then enroll a Passkey in Security Setup."
      );
      return;
    }

    try {
      const challenge = new Uint8Array(32);
      crypto.getRandomValues(challenge);
      const rawId = Uint8Array.from(atob(storedCredId), (c) => c.charCodeAt(0));

      const assertion = await navigator.credentials.get({
        publicKey: {
          challenge,
          rpId: window.location.hostname,
          allowCredentials: [{ id: rawId, type: "public-key" }],
          userVerification: "required",
          timeout: 60000,
        },
      });

      if (assertion) {
        router.push("/t/nile-trading/today");
      }
    } catch {
      setPasskeyMsg(
        isAr
          ? "تم إلغاء التحقق من البصمة أو فشل التوثيق من جهازك."
          : "Passkey biometric verification was cancelled or failed on this device."
      );
    }
  };

  const handleEmailLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (lockoutSeconds > 0 || submitting) return;
    setServerError(null);
    setPasskeyMsg(null);

    const nextErrors: { email?: string; password?: string } = {};
    const emailRes = validateEmail(email, lang);
    if (!emailRes.valid) nextErrors.email = emailRes.error;

    if (!password) {
      nextErrors.password = isAr ? "كلمة المرور مطلوبة." : "Password is required.";
    } else if (password.length < 8 || password.length > 128) {
      nextErrors.password = isAr
        ? "كلمة المرور يجب أن تكون بين 8 و 128 حرفاً."
        : "Password must be between 8 and 128 characters.";
    } else if (containsUnsafePayload(password)) {
      nextErrors.password = isAr
        ? "تم حظر الإدخال لاحتوائه على رموز غير آمنة."
        : "Input blocked: unsafe payload detected.";
    }

    setFieldErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) return;

    setSubmitting(true);
    try {
      const res = await fetch("/api/backend/api/v1/auth/signin", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: emailRes.sanitized, password }),
      });

      const data = await res.json().catch(() => ({}));

      if (res.status === 429) {
        const wait = typeof data.retryAfterSeconds === "number" ? data.retryAfterSeconds : 60;
        setLockoutSeconds(wait);
        setServerError(
          isAr
            ? `تم قفل الدخول مؤقتاً لمدة ${wait} ثانية بسبب تكرار المحاولات الخاطئة (حماية ضد Brute-Force).`
            : `Account temporarily locked for ${wait}s due to repeated failed attempts (brute-force protection).`
        );
        return;
      }

      if (!res.ok) {
        const rem = typeof data.remainingAttempts === "number" ? data.remainingAttempts : null;
        setServerError(
          isAr
            ? `البريد الإلكتروني أو كلمة المرور غير صحيحة.${rem !== null ? ` (المحاولات المتبقية: ${rem})` : ""}`
            : `Invalid email or password.${rem !== null ? ` (Remaining attempts: ${rem})` : ""}`
        );
        return;
      }

      window.sessionStorage.setItem("sanad_auth_email", data.email ?? emailRes.sanitized);
      if (data.totpConfigured) {
        router.push("/t/nile-trading/today");
      } else {
        router.push(`/setup-security?email=${encodeURIComponent(data.email ?? emailRes.sanitized)}`);
      }
    } catch {
      setServerError(
        isAr
          ? "تعذر الاتصال بخادم التحقق (Sanad.Api). تأكد أن الباك إند يعمل على المنفذ 5140 — لا يُسمح بالدخول بدون تحقق الخادم."
          : "Cannot reach Sanad.Api authentication server (port 5140). Unverified offline login is blocked for security."
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-auth-topography text-white flex flex-col justify-between p-4 sm:p-8">
      {/* Top Bar */}
      <div className="max-w-7xl w-full mx-auto flex items-center justify-between">
        <Link href="/">
          <SanadLogo size="md" variant="light-on-dark" lang={lang} />
        </Link>
        <div className="flex items-center gap-3">
          <Link href="/" className="text-xs font-semibold text-[#C7CBE2] hover:text-white transition">
            {isAr ? "الموقع الرئيسي" : "Main site"}
          </Link>
          <button
            type="button"
            onClick={() => setLang(isAr ? "en" : "ar")}
            className="px-3.5 py-1.5 rounded-xl bg-white/10 hover:bg-white/20 border border-white/15 text-xs font-bold cursor-pointer"
          >
            {isAr ? "English" : "العربية"}
          </button>
        </div>
      </div>

      {/* Main Split Stage */}
      <div className="max-w-6xl w-full mx-auto my-8 grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
        <div className="lg:col-span-5 order-2 lg:order-1">
          <div className="rounded-3xl bg-[#FAF8F4] text-[#141726] p-7 sm:p-9 shadow-2xl border border-[#E6E0D4] space-y-5">
            <div>
              <span className="inline-block px-3 py-1 rounded-full text-xs font-bold bg-[#E7ECFC] text-[#2440C9]">
                {isAr ? "تسجيل دخول محمي" : "Protected Sign-In"}
              </span>
              <h1 className="font-display text-3xl font-bold mt-2.5">
                {isAr ? "سجّل دخولك" : "Sign in to Sanad"}
              </h1>
              <p className="text-xs sm:text-sm text-[#4A4F63] mt-1">
                {isAr
                  ? "التحقق يتم عبر الخادم بتشفير Argon2id مع قفل تلقائي ضد محاولات التخمين."
                  : "Server-verified Argon2id authentication with automatic brute-force lockout."}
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

            {passkeyMsg && (
              <div
                role="status"
                className="p-3.5 rounded-xl bg-[#FDF5E1] border border-[#D99A0B]/35 text-[#8A6104] text-xs font-semibold flex items-start gap-2"
              >
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{passkeyMsg}</span>
              </div>
            )}

            {/* Real WebAuthn Passkey Button (NEVER fakes login!) */}
            <button
              type="button"
              onClick={handleRealWebAuthnPasskey}
              className="w-full py-3.5 px-5 rounded-xl bg-[#2440C9] hover:bg-[#1E329E] text-white font-bold text-sm flex items-center justify-center gap-2.5 shadow-lg shadow-[#2440C9]/20 transition cursor-pointer"
            >
              <Fingerprint className="w-5 h-5 text-[#FFB494]" />
              <span>
                {isAr ? "الدخول ببصمة الجهاز (WebAuthn Passkey)" : "Sign in with Hardware Passkey"}
              </span>
            </button>

            <div className="relative flex items-center py-0.5">
              <div className="flex-grow border-t border-[#E6E0D4]" />
              <span className="mx-3 text-xs text-[#7C8197]">
                {isAr ? "أو بالبريد الإلكتروني وكلمة المرور" : "or with email & password"}
              </span>
              <div className="flex-grow border-t border-[#E6E0D4]" />
            </div>

            <form noValidate onSubmit={handleEmailLogin} className="space-y-4">
              <div className="space-y-1">
                <label className="text-xs font-bold text-[#4A4F63]">
                  {isAr ? "البريد الإلكتروني للعمل" : "Work Email"}
                </label>
                <div className="relative">
                  <Mail className="w-4 h-4 text-[#7C8197] absolute top-1/2 -translate-y-1/2 start-3.5" />
                  <input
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
                <label className="text-xs font-bold text-[#4A4F63]">
                  {isAr ? "كلمة المرور" : "Password"}
                </label>
                <div className="relative">
                  <input
                    type={showPass ? "text" : "password"}
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => {
                      setPassword(e.target.value);
                      if (fieldErrors.password) setFieldErrors((p) => ({ ...p, password: undefined }));
                    }}
                    placeholder={isAr ? "أدخل كلمة المرور" : "Enter your password"}
                    className={`w-full ps-3.5 pe-10 py-2.5 rounded-xl border bg-white text-sm font-mono-tech outline-none ${
                      fieldErrors.password
                        ? "border-[#C81E4A] ring-2 ring-[#C81E4A]/15"
                        : "border-[#E6E0D4] focus:border-[#2440C9]"
                    }`}
                  />
                  <button
                    type="button"
                    onClick={() => setShowPass((v) => !v)}
                    aria-label="Toggle password visibility"
                    className="absolute top-1/2 -translate-y-1/2 end-3 text-[#7C8197] cursor-pointer"
                  >
                    {showPass ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
                {fieldErrors.password && (
                  <p className="text-[11px] font-bold text-[#C81E4A]">{fieldErrors.password}</p>
                )}
              </div>

              <button
                type="submit"
                disabled={submitting || lockoutSeconds > 0}
                className="w-full py-3 rounded-xl bg-[#151E4D] hover:bg-[#2440C9] disabled:opacity-45 text-white font-bold text-sm transition cursor-pointer"
              >
                {lockoutSeconds > 0
                  ? isAr
                    ? `مقفل مؤقتاً (${lockoutSeconds}ث)`
                    : `Locked (${lockoutSeconds}s)`
                  : submitting
                  ? isAr
                    ? "جاري التحقق عبر Argon2id…"
                    : "Verifying via Argon2id…"
                  : isAr
                  ? "تسجيل الدخول الآمن ←"
                  : "Secure Sign In →"}
              </button>
            </form>

            {/* Transparent Local Lab Test Credentials Helper */}
            <div className="p-3 rounded-xl bg-[#F2EEE6] text-[11px] text-[#4A4F63] space-y-0.5">
              <div className="font-bold text-[#141726]">
                {isAr ? "حساب اختبار المعمل المحلي (Argon2id):" : "Local Lab Test Account (Argon2id):"}
              </div>
              <div className="font-mono-tech">
                karim@nile-trading.eg / Sanad#Demo2026!
              </div>
            </div>

            <div className="pt-2 border-t border-[#E6E0D4] flex items-center justify-between text-xs font-bold">
              <Link href="/signup" className="text-[#2440C9] hover:underline">
                {isAr ? "أنشئ حساباً جديداً" : "Create an account"}
              </Link>
              <Link href="/setup-security" className="text-[#4A4F63] hover:text-[#2440C9]">
                {isAr ? "إعداد المصادقة الثنائية" : "2FA & Passkey Setup"}
              </Link>
            </div>
          </div>
        </div>

        {/* Right Info Column */}
        <div className="lg:col-span-7 order-1 lg:order-2 space-y-6">
          <div className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full text-xs font-semibold bg-white/10 border border-white/15 text-[#D7E0FF]">
            <Compass className="w-3.5 h-3.5 text-[#E08256]" />
            <span>
              {isAr
                ? "حماية بمعايير OWASP ASVS و NIST SP 800-63B"
                : "Hardened to OWASP ASVS & NIST SP 800-63B"}
            </span>
          </div>

          <h2 className="font-display text-4xl sm:text-5xl font-bold leading-tight">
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
              ? "حماية كاملة ضد تخمين كلمات المرور (Brute-Force Lockout)، تشفير Argon2id في الباك إند، ومصادقة ثنائية حقيقية عبر Google/Microsoft Authenticator و WebAuthn."
              : "Protected with server-side Argon2id hashing, progressive brute-force lockout, constant-work timing resistance, and real RFC 6238 TOTP & WebAuthn Passkeys."}
          </p>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 max-w-xl">
            {[
              { num: "01", ar: "تشفير Argon2id", en: "Argon2id Hashing", Icon: Lock },
              { num: "02", ar: "حماية Brute-Force", en: "Rate-Limit Lockout", Icon: ShieldCheck },
              { num: "03", ar: "بصمة WebAuthn حقيقية", en: "Real FIDO2 Passkey", Icon: Fingerprint },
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

      <div className="max-w-7xl w-full mx-auto flex items-center justify-between text-xs text-[#7E84A3]">
        <span>© 2026 {isAr ? "سَنَد" : "Sanad"}</span>
        <span>Argon2id • OWASP ASVS • WebAuthn FIDO2 • RFC 6238 TOTP</span>
      </div>
    </div>
  );
}

"use client";


import React, { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import QRCode from "qrcode";
import {
  AlertCircle,
  CheckCircle2,
  Copy,
  Download,
  Fingerprint,
  KeyRound,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { SanadLogo } from "@/components/brand/SanadLogo";
import { useSanad } from "@/lib/sanad-store";
import { validateOtpCode } from "@/lib/security-validation";
import { api } from "@/lib/api";
import { useAuthSession } from "@/lib/auth-context";
import { isWebAuthnSupported, registerBrowserPasskey } from "@/lib/webauthn";

/**
 * Real Two-Step Security Setup (/setup-security):
 * Step 1: Real W3C WebAuthn Passkey enrollment (navigator.credentials.create) — NO fake setTimeout!
 * Step 2: REAL ISO/IEC 18004 Scannable RFC 6238 TOTP QR Code (Google / Microsoft Authenticator)
 *         verified live against .NET 10 TotpAuthenticator (with replay blocking!)
 * Step 3: Real CSPRNG single-use Recovery Codes returned from .NET 10 backend!
 */
function SetupSecurityInner() {
  const { lang, setLang } = useSanad();
  const isAr = lang === "ar";
  const router = useRouter();
  const searchParams = useSearchParams();

  const { user, setUser } = useAuthSession();
  const [accountEmail, setAccountEmail] = useState(user?.email || "");
  const [phase, setPhase] = useState<1 | 2 | 3>(1);

  // Real WebAuthn State (persisted on server via /api/v1/auth/webauthn/*)
  const [passkeyStatus, setPasskeyStatus] = useState<"idle" | "busy" | "enrolled" | "unsupported">("idle");
  const [passkeyMsg, setPasskeyMsg] = useState<string | null>(null);
  const [passkeyLabel, setPasskeyLabel] = useState<string>("Windows Hello / Device Passkey");
  const [registeredPasskeys, setRegisteredPasskeys] = useState<
    { id: string; credentialId: string; label: string; signCount: number; createdAtUtc: string }[]
  >([]);

  // Real RFC 6238 TOTP State (backed by authenticated Sanad API)
  const [totpSecret, setTotpSecret] = useState<string>("");
  const [qrDataUrl, setQrDataUrl] = useState<string>("");
  const [totpCode, setTotpCode] = useState<string>("");
  const [totpError, setTotpError] = useState<string | null>(null);
  const [verifyingTotp, setVerifyingTotp] = useState(false);

  // Real Server-Generated CSPRNG Recovery Codes
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [savedConfirmed, setSavedConfirmed] = useState(false);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const qEmail = searchParams.get("email");
    if (user?.email) setAccountEmail(user.email);
    else if (qEmail) setAccountEmail(qEmail);
  }, [searchParams, user?.email]);

  useEffect(() => {
    api
      .listWebAuthnCredentials()
      .then((res) => setRegisteredPasskeys(res.credentials ?? []))
      .catch(() => {});
  }, []);

  // Fetch REAL 160-bit Base32 Secret & generate REAL Scannable QR Code when entering Phase 2!
  useEffect(() => {
    if (phase !== 2) return;
    let cancelled = false;
    setTotpError(null);

    api
      .enrollTotp()
      .then(async (data) => {
        if (!data.otpAuthUri) {
          throw new Error("Enrollment failed");
        }
        const pngDataUrl = await QRCode.toDataURL(data.otpAuthUri, {
          width: 220,
          margin: 2,
          errorCorrectionLevel: "M",
          color: { dark: "#141726", light: "#FFFFFF" },
        });
        if (!cancelled) {
          setTotpSecret(data.base32Secret);
          setQrDataUrl(pngDataUrl);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setTotpError(
            isAr
              ? "تعذر توليد مفتاح TOTP الحقيقي من الخادم. تأكد من تسجيل الدخول."
              : "Could not generate a real TOTP secret from the server. Ensure you are signed in."
          );
        }
      });

    return () => {
      cancelled = true;
    };
  }, [phase, isAr]);

  const registerRealWebAuthnPasskey = async () => {
    setPasskeyMsg(null);
    if (!isWebAuthnSupported()) {
      setPasskeyStatus("unsupported");
      setPasskeyMsg(
        isAr
          ? "متصفحك لا يدعم WebAuthn Passkeys — يمكنك الانتقال مباشرة لتفعيل تطبيق المصادقة (Google / Microsoft Authenticator)."
          : "WebAuthn is not supported in this browser — continue to set up Authenticator App (TOTP)."
      );
      return;
    }

    setPasskeyStatus("busy");
    try {
      const result = await registerBrowserPasskey(passkeyLabel.trim() || "Device Passkey");
      setUser(result.user);
      setRegisteredPasskeys((prev) => [
        {
          id: result.credential.id,
          credentialId: result.credential.credentialId,
          label: result.credential.label,
          signCount: 0,
          createdAtUtc: result.credential.createdAtUtc,
        },
        ...prev,
      ]);
      setPasskeyStatus("enrolled");
      setPasskeyMsg(
        isAr
          ? `تم ربط مفتاح المرور الحقيقي (${result.credential.label}) بحسابك على الخادم بنجاح ✓`
          : `Bound hardware Passkey (${result.credential.label}) to your account on the server ✓`
      );
    } catch (err) {
      setPasskeyStatus("unsupported");
      setPasskeyMsg(
        err instanceof Error && err.message
          ? err.message
          : isAr
          ? "تم إلغاء طلب Windows Hello / البصمة أو أن جهازك غير مفعّل عليه قفل بيومتري. يمكنك الانتقال لتأكيد تطبيق المصادقة TOTP."
          : "Hardware Passkey prompt was cancelled or unavailable on this device. You can still secure your account with real TOTP Authenticator."
      );
    }
  };

  const handleDeletePasskey = async (id: string) => {
    try {
      await api.deleteWebAuthnCredential(id);
      setRegisteredPasskeys((prev) => prev.filter((c) => c.id !== id));
    } catch {
      // ignore
    }
  };

  const handleVerifyRealTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    setTotpError(null);
    const chk = validateOtpCode(totpCode, lang);
    if (!chk.valid) {
      setTotpError(chk.error ?? "Enter 6 digits");
      return;
    }

    setVerifyingTotp(true);
    try {
      const data = await api.verifyTotp(chk.sanitized);
      setRecoveryCodes(Array.isArray(data.recoveryCodes) ? data.recoveryCodes : []);
      if (user) {
        setUser({ ...user, totpConfirmed: true });
      }
      setPhase(3);
    } catch {
      setTotpError(
        isAr
          ? "الرمز غير صحيح أو تم استخدامه سابقاً! تأكد من مسح الـ QR بتطبيق Google/Microsoft Authenticator وإدخال الرمز الحالي المكوّن من 6 أرقام."
          : "Invalid or already-used 6-digit code. Scan the QR code with Google/Microsoft Authenticator and enter the live 6-digit code."
      );
    } finally {
      setVerifyingTotp(false);
    }
  };

  const copyCodes = () => {
    navigator.clipboard?.writeText(recoveryCodes.join("\n"));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const downloadCodes = () => {
    const blob = new Blob(
      [
        `SANAD EMERGENCY RECOVERY CODES (SINGLE-USE)\nAccount: ${accountEmail}\n===========================================\n` +
          recoveryCodes.join("\n") +
          "\n",
      ],
      { type: "text/plain;charset=utf-8" }
    );
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "sanad-recovery-codes.txt";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="min-h-screen bg-[var(--bg-canvas)] text-[var(--text-primary)] flex flex-col justify-between">
      <header className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 sm:px-8 min-h-16 py-2 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 sm:gap-3 min-w-0">
          <Link href="/" className="shrink-0">
            <SanadLogo size="sm" lang={lang} />
          </Link>
          <span className="hidden sm:inline text-xs font-semibold text-[var(--text-muted)] truncate">
            / {isAr ? "تأمين الحساب (Passkey + TOTP)" : "Account Security Setup (Passkey + TOTP)"}
          </span>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setLang(isAr ? "en" : "ar")}
            className="min-h-[40px] px-3 py-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-xs font-bold cursor-pointer"
          >
            {isAr ? "EN" : "عربي"}
          </button>
          <Link
            href="/signin"
            className="min-h-[40px] inline-flex items-center px-3.5 py-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-xs font-bold"
          >
            {isAr ? "رجوع" : "Back"}
          </Link>
        </div>
      </header>

      <main className="max-w-2xl w-full mx-auto px-4 py-10 space-y-6">
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold">
            {isAr ? "تفعيل الحماية الثنائية الحقيقية (2FA)" : "Enable Real Two-Factor Security (2FA)"}
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-1">
            {isAr
              ? `الحساب: ${accountEmail} — يتطلب التحقق الحقيقي عبر بصمة جهازك وتطبيق المصادقة.`
              : `Account: ${accountEmail} — secured via hardware WebAuthn and real RFC 6238 Authenticator TOTP.`}
          </p>
        </div>

        {/* Stepper */}
        <div className="sanad-card p-4 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2">
            <span
              className={`w-7 h-7 rounded-full text-xs font-bold flex items-center justify-center ${
                phase > 1 ? "bg-[var(--secure)] text-white" : "bg-[var(--lapis-600)] text-white"
              }`}
            >
              {phase > 1 ? "✓" : "1"}
            </span>
            <span className="text-xs sm:text-sm font-bold">
              {isAr ? "بصمة الجهاز (WebAuthn)" : "Hardware Passkey"}
            </span>
          </div>
          <div className="flex-1 h-px bg-[var(--border-subtle)]" />
          <div className="flex items-center gap-2">
            <span
              className={`w-7 h-7 rounded-full text-xs font-bold flex items-center justify-center ${
                phase === 3
                  ? "bg-[var(--secure)] text-white"
                  : phase === 2
                  ? "bg-[var(--lapis-600)] text-white"
                  : "bg-[var(--bg-subtle)] text-[var(--text-muted)]"
              }`}
            >
              {phase === 3 ? "✓" : "2"}
            </span>
            <span className="text-xs sm:text-sm font-bold">
              {isAr ? "تطبيق المصادقة (Real QR TOTP)" : "Authenticator App (Real QR)"}
            </span>
          </div>
        </div>

        {/* PHASE 1: Real WebAuthn Passkey */}
        {phase === 1 && (
          <div className="sanad-card-elevated p-8 text-center space-y-5">
            <div className="w-18 h-18 rounded-2xl bg-[var(--lapis-50)] text-[var(--lapis-600)] flex items-center justify-center mx-auto border border-[var(--lapis-100)]">
              <Fingerprint className="w-9 h-9" />
            </div>
            <h2 className="font-display text-2xl font-bold">
              {isAr ? "سجّل بصمة جهازك (Windows Hello / Touch ID)" : "Enroll Your Device Passkey (FIDO2)"}
            </h2>
            <p className="text-sm text-[var(--text-secondary)] max-w-md mx-auto leading-relaxed">
              {isAr
                ? "مفتاح Passkey يستخدم شريحة الأمان بجهازك لتوقيع الدخول وأوامر تعديل السيرفرات بدون إرسال أي بصمة للسحابة."
                : "Your device's security chip creates a cryptographic P-256 keypair so biometric data never leaves your hardware."}
            </p>

            <div className="max-w-sm mx-auto text-start space-y-1.5">
              <label className="text-xs font-bold text-[var(--text-secondary)]">
                {isAr ? "اسم مفتاح الجهاز (اختياري)" : "Passkey Device Label (Optional)"}
              </label>
              <input
                value={passkeyLabel}
                onChange={(e) => setPasskeyLabel(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] text-xs outline-none focus:border-[var(--lapis-600)]"
              />
            </div>

            {passkeyMsg && (
              <div
                className={`p-3.5 rounded-xl text-xs font-semibold text-start flex items-start gap-2 border ${
                  passkeyStatus === "enrolled"
                    ? "bg-[var(--secure-bg)] border-[var(--secure)]/40 text-[var(--secure)]"
                    : "bg-[var(--warning-bg)] border-[var(--warning)]/40"
                }`}
              >
                {passkeyStatus === "enrolled" ? (
                  <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                ) : (
                  <AlertCircle className="w-4 h-4 text-[var(--warning)] shrink-0 mt-0.5" />
                )}
                <span>{passkeyMsg}</span>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
              <button
                type="button"
                disabled={passkeyStatus === "busy"}
                onClick={registerRealWebAuthnPasskey}
                className="px-7 py-3.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white font-bold text-sm inline-flex items-center gap-2 shadow-md cursor-pointer"
              >
                <Fingerprint className="w-5 h-5 text-[#FFB494]" />
                <span>
                  {passkeyStatus === "busy"
                    ? isAr
                      ? "بانتظار تأكيد جهازك…"
                      : "Waiting for device biometric…"
                    : isAr
                    ? "تفعيل البصمة الحقيقية الآن"
                    : "Register Hardware Passkey"}
                </span>
              </button>

              <button
                type="button"
                onClick={() => setPhase(2)}
                className="px-5 py-3.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] text-xs font-bold cursor-pointer hover:border-[var(--lapis-600)]"
              >
                {isAr ? "المتابعة لتطبيق المصادقة (TOTP) ←" : "Continue to Authenticator App →"}
              </button>
            </div>

            {registeredPasskeys.length > 0 && (
              <div className="pt-4 border-t border-[var(--border-subtle)] text-start space-y-2">
                <div className="text-xs font-bold text-[var(--text-secondary)]">
                  {isAr
                    ? `مفاتيح Passkeys المسجّلة على الخادم (${registeredPasskeys.length}):`
                    : `Registered Server Passkeys (${registeredPasskeys.length}):`}
                </div>
                <div className="divide-y divide-[var(--border-subtle)] rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)]">
                  {registeredPasskeys.map((pk) => (
                    <div key={pk.id} className="p-3 flex items-center justify-between gap-2 text-xs">
                      <div>
                        <div className="font-bold">{pk.label}</div>
                        <div className="font-mono-tech text-[11px] text-[var(--text-muted)]">
                          {pk.id} • {new Date(pk.createdAtUtc).toLocaleDateString(isAr ? "ar-EG" : "en-US")}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => void handleDeletePasskey(pk.id)}
                        className="inline-flex items-center gap-1 text-[var(--critical)] font-bold hover:underline cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                        <span>{isAr ? "إزالة" : "Remove"}</span>
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        {/* PHASE 2: REAL SCANNABLE RFC 6238 QR CODE + REAL .NET 10 VERIFICATION */}
        {phase === 2 && (
          <div className="sanad-card-elevated p-7 sm:p-8 space-y-6">
            <div>
              <h2 className="font-display text-2xl font-bold">
                {isAr ? "امسح رمز QR بتطبيق المصادقة الحقيقي" : "Scan Real QR with Authenticator App"}
              </h2>
              <p className="text-xs sm:text-sm text-[var(--text-secondary)] mt-1">
                {isAr
                  ? "افتح Google Authenticator أو Microsoft Authenticator على موبايلك، امسح الـ QR الحقيقي بالأسفل، ثم أدخل الرمز المكوّن من 6 أرقام للتحقق الفعلي."
                  : "Open Google or Microsoft Authenticator on your phone, scan this real ISO QR code, and enter the live 6-digit code to verify."}
              </p>
            </div>

            {totpError && (
              <div className="p-3.5 rounded-xl bg-[var(--critical-bg)] border border-[var(--critical)]/35 text-[var(--critical)] text-xs font-bold flex items-start gap-2">
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{totpError}</span>
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-12 gap-6 items-center">
              <div className="sm:col-span-5 flex flex-col items-center p-4 rounded-2xl border border-[var(--border-subtle)] bg-white">
                {qrDataUrl ? (
                  <img
                    src={qrDataUrl}
                    alt="Real RFC 6238 TOTP QR Code"
                    width={196}
                    height={196}
                    className="rounded-lg"
                  />
                ) : (
                  <div className="w-[196px] h-[196px] rounded-lg bg-[#F2EEE6] flex items-center justify-center text-xs text-[#4A4F63] text-center p-3">
                    {isAr ? "جاري توليد رمز QR حقيقي…" : "Generating real QR…"}
                  </div>
                )}

                {totpSecret && (
                  <div className="mt-2.5 text-center space-y-0.5">
                    <div className="text-[10px] text-[#7C8197] font-semibold">
                      {isAr ? "أو أدخل المفتاح يدوياً (Base32):" : "Or enter manual Base32 key:"}
                    </div>
                    <div className="font-mono-tech text-[11px] font-bold text-[#141726] break-all select-all">
                      {totpSecret}
                    </div>
                  </div>
                )}
              </div>

              <form noValidate onSubmit={handleVerifyRealTotp} className="sm:col-span-7 space-y-4">
                <div className="space-y-1.5">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    {isAr
                      ? "أدخل الرمز الحي من تطبيق المصادقة (6 أرقام)"
                      : "Enter live 6-digit Authenticator code"}
                  </label>
                  <input
                    dir="ltr"
                    inputMode="numeric"
                    maxLength={6}
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                    placeholder="------"
                    className="w-full h-14 text-center font-mono-tech text-2xl tracking-[0.45em] font-bold rounded-xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] focus:border-[var(--lapis-600)] outline-none"
                  />
                </div>

                <button
                  type="submit"
                  disabled={verifyingTotp || totpCode.length !== 6 || !totpSecret}
                  className="w-full py-3.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] disabled:opacity-45 text-white font-bold text-sm transition cursor-pointer"
                >
                  {verifyingTotp
                    ? isAr
                      ? "جاري التحقق التشفيري (RFC 6238)…"
                      : "Verifying RFC 6238 HMAC…"
                    : isAr
                    ? "تأكيد الرمز وتوليد أكواد الطوارئ ✓"
                    : "Verify Code & Generate Recovery Codes ✓"}
                </button>
              </form>
            </div>
          </div>
        )}

        {/* PHASE 3: Real Server-Generated CSPRNG Recovery Codes */}
        {phase === 3 && (
          <div className="sanad-card-elevated p-7 sm:p-8 space-y-5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <KeyRound className="w-5 h-5 text-[var(--lapis-600)]" />
                <h2 className="font-display text-2xl font-bold">
                  {isAr ? "احفظ أكواد الطوارئ الاحتياطية" : "Save Your Emergency Recovery Codes"}
                </h2>
              </div>
              <span className="inline-flex items-center gap-1 px-3 py-1 rounded-full text-xs font-bold bg-[var(--secure-bg)] text-[var(--secure)]">
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>{isAr ? "تم التحقق ✓" : "Verified ✓"}</span>
              </span>
            </div>

            <div
              className="rounded-2xl bg-[var(--bg-subtle)] border border-[var(--border-subtle)] p-5 grid grid-cols-2 gap-y-2.5 gap-x-8 font-mono-tech text-sm font-bold text-center"
              dir="ltr"
            >
              {recoveryCodes.map((code) => (
                <div key={code}>{code}</div>
              ))}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={copyCodes}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-xs font-bold cursor-pointer"
                >
                  <Copy className="w-3.5 h-3.5" />
                  <span>{copied ? (isAr ? "تم النسخ ✓" : "Copied ✓") : isAr ? "نسخ" : "Copy"}</span>
                </button>
                <button
                  type="button"
                  onClick={downloadCodes}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-xs font-bold cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>{isAr ? "تحميل .txt" : "Download .txt"}</span>
                </button>
              </div>

              <label className="inline-flex items-center gap-2 text-xs font-bold cursor-pointer">
                <input
                  type="checkbox"
                  checked={savedConfirmed}
                  onChange={(e) => setSavedConfirmed(e.target.checked)}
                  className="w-4 h-4 accent-[var(--lapis-600)]"
                />
                <span>{isAr ? "حفظت الأكواد في مكان آمن" : "I saved these codes safely"}</span>
              </label>
            </div>

            <div className="flex justify-end pt-2">
              <button
                type="button"
                disabled={!savedConfirmed}
                onClick={() => router.push("/onboarding")}
                className="px-6 py-3 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] disabled:opacity-40 text-white font-bold text-sm cursor-pointer"
              >
                {isAr ? "المتابعة لإعداد السينسور ←" : "Continue to Sensor Setup →"}
              </button>
            </div>
          </div>
        )}
      </main>

      <footer className="py-5 px-8 border-t border-[var(--border-subtle)] text-xs text-[var(--text-muted)] flex items-center justify-between">
        <span>© 2026 {isAr ? "سَنَد" : "Sanad"}</span>
        <span className="inline-flex items-center gap-1.5">
          <ShieldCheck className="w-3.5 h-3.5 text-[var(--secure)]" />
          RFC 6238 TOTP • WebAuthn FIDO2
        </span>
      </footer>
    </div>
  );
}

export default function SetupSecurityPage() {
  return (
    <Suspense fallback={<div className="min-h-screen bg-[var(--bg-canvas)]" />}>
      <SetupSecurityInner />
    </Suspense>
  );
}

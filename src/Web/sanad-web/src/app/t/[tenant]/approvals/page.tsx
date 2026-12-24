"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import {
  CheckCircle2,
  Clock,
  Fingerprint,
  KeyRound,
  Lock,
  RotateCcw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  XCircle,
} from "lucide-react";
import {
  SeverityBadge,
  ThreeLocksStrip,
} from "@/components/ui/SanadPrimitives";
import { useSanad } from "@/lib/sanad-store";
import { useAuthSession } from "@/lib/auth-context";
import { isWebAuthnSupported, signWithBrowserPasskey } from "@/lib/webauthn";
import {
  localizePersonName,
  localizeRelativeTime,
  localizeText,
} from "@/lib/i18n";

export default function ApprovalsRoomPage() {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const { user } = useAuthSession();
  const {
    lang,
    approvals,
    signApprovalWithPasskey,
    rejectApproval,
    rollbackExecutedApproval,
  } = useSanad();
  const isAr = lang === "ar";
  const rawSigner = user?.fullName?.trim() || (isAr ? "مدير المنصة" : "Platform Admin");
  const signerLabel = isAr ? rawSigner : localizePersonName(lang, rawSigner);

  const [tab, setTab] = useState<"pending" | "history">("pending");
  const [selectedId, setSelectedId] = useState<string>(approvals[0]?.id ?? "");
  const [rejectReason, setRejectReason] = useState("");
  const [showRejectBox, setShowRejectBox] = useState(false);
  const [justStampedId, setJustStampedId] = useState<string | null>(null);
  const [signSuccessMsg, setSignSuccessMsg] = useState<string | null>(null);
  const [signErrorMsg, setSignErrorMsg] = useState<string | null>(null);
  const [signingBusy, setSigningBusy] = useState(false);
  const [totpCode, setTotpCode] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [elapsedSec, setElapsedSec] = useState(0);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setElapsedSec((s) => s + 1);
    }, 1000);
    return () => window.clearInterval(timer);
  }, []);

  const pendingList = approvals.filter(
    (a) =>
      a.status === "pending" ||
      a.status === "awaiting_second" ||
      a.status === "queued_for_sensor"
  );
  const historyList = approvals.filter(
    (a) =>
      a.status === "executed" ||
      a.status === "rejected" ||
      a.status === "rolled_back"
  );

  const activeList = tab === "pending" ? pendingList : historyList;
  const current =
    activeList.find((a) => a.id === selectedId) ?? activeList[0] ?? null;

  const isSamePrimarySignerTryingLock3 = Boolean(
    current &&
      current.status === "awaiting_second" &&
      current.primarySignerUserId &&
      user?.id &&
      current.primarySignerUserId === user.id
  );

  const hasPasskeyEnrolled = Boolean((user?.passkeyCount ?? 0) > 0);
  const hasTotpEnrolled = Boolean(user?.totpConfirmed);

  const handleSignWithWebAuthn = async (id: string) => {
    setSignErrorMsg(null);
    setSignSuccessMsg(null);
    setSigningBusy(true);
    try {
      const assertion = await signWithBrowserPasskey(id);
      const res = await signApprovalWithPasskey(id, { webauthnAssertion: assertion });
      if (!res.ok) {
        setSignErrorMsg(
          res.error
            ? localizeText(lang, res.error)
            : isAr
            ? "رفض الخادم توقيع البصمة."
            : "Server rejected the passkey signature."
        );
        return;
      }
      setJustStampedId(id);
      setSignSuccessMsg(
        res.approval?.status === "queued_for_sensor"
          ? isAr
            ? "تم توقيع الظرف ببصمة WebAuthn الحقيقية وأُدرج في طابور SiteSensor للتنفيذ ✓"
            : "Envelope signed with hardware WebAuthn passkey and queued for SiteSensor execution ✓"
          : isAr
          ? "تم تسجيل القفل الثاني ببصمة WebAuthn بنجاح — بانتظار موافق ثانٍ بحساب مختلف للقفل الثالث."
          : "Lock 2 signed with WebAuthn — awaiting a different second approver for Lock 3."
      );
      setTimeout(() => setJustStampedId(null), 2200);
    } catch (err) {
      setSignErrorMsg(
        err instanceof Error
          ? localizeText(lang, err.message)
          : isAr
          ? "تعذر التوقيع ببصمة الجهاز."
          : "Could not sign with device passkey."
      );
    } finally {
      setSigningBusy(false);
    }
  };

  const handleSignWithStepUp = async (id: string) => {
    setSignErrorMsg(null);
    setSignSuccessMsg(null);
    setSigningBusy(true);
    try {
      const res = await signApprovalWithPasskey(id, {
        totpCode: totpCode.trim() || undefined,
        currentPassword: confirmPassword || undefined,
      });
      if (!res.ok) {
        setSignErrorMsg(
          res.error
            ? localizeText(lang, res.error)
            : isAr
            ? "تعذر إتمام التوقيع الأمني."
            : "Could not complete step-up security signature."
        );
        return;
      }
      setTotpCode("");
      setConfirmPassword("");
      setJustStampedId(id);
      setSignSuccessMsg(
        res.approval?.status === "queued_for_sensor"
          ? isAr
            ? "اكتملت الأقفال التشفيرية وأُدرجت المهمة الموقّعة في طابور SiteSensor بانتظار التنفيذ الفعلي ✓"
            : "All cryptographic locks satisfied — signed job queued for SiteSensor execution ✓"
          : isAr
          ? "تم تسجيل توقيع القفل الثاني بنجاح — بانتظار توقيع مدير ثانٍ بحساب مختلف لإتمام القفل الثالث."
          : "Lock 2 recorded — awaiting a second approver with a different account for Lock 3."
      );
      setTimeout(() => setJustStampedId(null), 2200);
    } finally {
      setSigningBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="min-w-0">
          <div className="text-xs font-semibold text-[var(--text-muted)]">
            {isAr
              ? "مساحة العمل / غرفة الموافقات والأقفال الثلاثة"
              : "Workspace / Three-Lock Approval Room"}
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1">
            {isAr ? "الموافقات والتوقيع بالبصمة" : "Approvals & Passkey Signing"}
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-0.5">
            {isAr
              ? "ولا إجراء بيتنفذ على السيرفرات أو الفايروول من غير معاينة Dry-Run واكتمال الأقفال التشفيرية الثلاثة واستلام SiteSensor للمهمة الموقّعة."
              : "No action executes on servers or firewalls without a Dry-Run preview, three cryptographic locks, and signed SiteSensor dispatch."}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Link
            href="/setup-security"
            className="inline-flex items-center gap-2 min-h-[40px] px-3.5 py-2 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] text-xs font-bold hover:border-[var(--lapis-600)]"
          >
            <KeyRound className="w-4 h-4 text-[var(--lapis-600)]" />
            <span>{isAr ? "إعداد Passkey و 2FA" : "Configure Passkey & 2FA"}</span>
          </Link>
          {current && (
            <Link
              href={`/approve/${current.id}`}
              className="inline-flex items-center gap-2 min-h-[40px] px-3.5 py-2 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] text-xs font-bold hover:border-[var(--lapis-600)]"
            >
              <Smartphone className="w-4 h-4 text-[var(--lapis-600)]" />
              <span>{isAr ? "معاينة الموافقة من الموبايل" : "Mobile Quick-Approve"}</span>
            </Link>
          )}
        </div>
      </div>

      {/* Tabs */}
      <div className="flex flex-wrap items-center gap-2 border-b border-[var(--border-subtle)] pb-2">
        <button
          type="button"
          onClick={() => setTab("pending")}
          className={`min-h-[40px] px-4 py-2 rounded-xl text-xs font-bold transition cursor-pointer ${
            tab === "pending"
              ? "bg-[var(--lapis-600)] text-white"
              : "text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
          }`}
        >
          {isAr
            ? `بانتظار البصمة والسينسور (${pendingList.length})`
            : `Pending Passkey & Sensor (${pendingList.length})`}
        </button>
        <button
          type="button"
          onClick={() => setTab("history")}
          className={`min-h-[40px] px-4 py-2 rounded-xl text-xs font-bold transition cursor-pointer ${
            tab === "history"
              ? "bg-[var(--lapis-600)] text-white"
              : "text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
          }`}
        >
          {isAr
            ? `السجل والاسترجاع الفوري Rollback (${historyList.length})`
            : `History & Instant Rollback (${historyList.length})`}
        </button>
      </div>

      {activeList.length === 0 ? (
        <div className="sanad-card p-10 sm:p-12 text-center space-y-3">
          <ShieldCheck className="w-12 h-12 text-[var(--secure)] mx-auto" />
          <h3 className="font-display text-xl font-bold">
            {tab === "pending"
              ? isAr
                ? "مفيش طلبات معلّقة حالياً — كل التغييرات متوقعة ✓"
                : "No pending approvals — all changes are signed ✓"
              : isAr
              ? "لا توجد عمليات منفذة بعد في هذه الجلسة"
              : "No executed operations yet in this session"}
          </h3>
          <p className="text-xs text-[var(--text-secondary)]">
            {isAr
              ? "أي إجراء تطلبه من صفحة النتائج أو الدليل أو الـ GPO هيظهر هنا فوراً للمعاينة والتوقيع."
              : "Any action initiated from Findings, Directory, Firewall, or GPO appears here immediately for preview and signing."}
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Queue List (4 cols) */}
          <div className="lg:col-span-4 sanad-card p-3 space-y-2">
            {activeList.map((item) => {
              const active = current?.id === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setSelectedId(item.id);
                    setShowRejectBox(false);
                    setSignErrorMsg(null);
                    setSignSuccessMsg(null);
                  }}
                  className={`w-full text-start p-3.5 rounded-xl border transition cursor-pointer ${
                    active
                      ? "bg-[var(--lapis-50)] border-[var(--lapis-600)]"
                      : "bg-[var(--bg-surface)] border-[var(--border-subtle)] hover:border-[var(--lapis-500)]"
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono-tech text-xs font-bold text-[var(--lapis-600)]">
                      {item.id}
                    </span>
                    <SeverityBadge
                      lang={lang}
                      kind={
                        item.status === "executed"
                          ? "secure"
                          : item.status === "queued_for_sensor"
                          ? "info"
                          : item.status === "rejected" || item.status === "rolled_back"
                          ? "warning"
                          : item.riskTier === "High"
                          ? "critical"
                          : "info"
                      }
                      customLabel={
                        item.status === "executed"
                          ? isAr
                            ? "تم التنفيذ ✓"
                            : "Executed ✓"
                          : item.status === "queued_for_sensor"
                          ? isAr
                            ? "بانتظار تنفيذ SiteSensor"
                            : "Queued for SiteSensor"
                          : item.status === "awaiting_second"
                          ? isAr
                            ? "بانتظار موافق ثانٍ"
                            : "Awaiting 2nd Approver"
                          : item.status === "rolled_back"
                          ? isAr
                            ? "تم الاسترجاع ↺"
                            : "Rolled Back ↺"
                          : item.status === "rejected"
                          ? isAr
                            ? "مرفوض"
                            : "Rejected"
                          : item.riskTier === "High"
                          ? isAr
                            ? "خطر عالي • بصمتان"
                            : "High Risk • Dual Sign"
                          : isAr
                          ? "بصمة واحدة"
                          : "Single Passkey"
                      }
                    />
                  </div>
                  <div className="font-bold text-sm mt-1.5">
                    {isAr ? item.titleAr : item.titleEn || localizeText(lang, item.titleAr)}
                  </div>
                  <div className="text-[11px] text-[var(--text-muted)] mt-1 flex items-center justify-between gap-2">
                    <span className="font-mono-tech truncate">{item.actionCode}</span>
                    <span className="shrink-0">{localizeRelativeTime(lang, item.requestedAt)}</span>
                  </div>
                </button>
              );
            })}
          </div>

          {/* Official Sanad Approval Card (8 cols) */}
          {current && (
            <div className="lg:col-span-8 sanad-card-elevated p-5 sm:p-8 space-y-6 min-w-0">
              <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-[var(--border-subtle)]">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge
                    lang={lang}
                    kind={current.riskTier === "High" ? "critical" : "warning"}
                    customLabel={
                      current.riskTier === "High"
                        ? isAr
                          ? "إجراء عالي الخطورة • يتطلب بصمتين من شخصين مختلفين (Four-Eyes)"
                          : "High Risk • Requires Two Distinct Approvers (Four-Eyes)"
                        : isAr
                        ? `مستوى الخطورة: ${current.riskTier}`
                        : `Risk Tier: ${current.riskTier}`
                    }
                  />
                  <span className="font-mono-tech text-xs px-2.5 py-1 rounded-md bg-[var(--bg-subtle)]">
                    {current.actionCode}
                  </span>
                </div>
                <span className="inline-flex items-center gap-1.5 font-mono-tech text-xs font-bold text-[var(--text-secondary)]">
                  <Clock className="w-4 h-4 text-[var(--copper-500)]" />
                  <span>
                    {(() => {
                      const rem = Math.max(0, (current.expiresInSec ?? 600) - elapsedSec);
                      if (rem === 0) return isAr ? "انتهت صلاحية الظرف" : "Envelope Expired";
                      const mm = String(Math.floor(rem / 60)).padStart(2, "0");
                      const ss = String(rem % 60).padStart(2, "0");
                      return isAr
                        ? `ينتهي الظرف خلال ${mm}:${ss}`
                        : `Envelope expires in ${mm}:${ss}`;
                    })()}
                  </span>
                </span>
              </div>

              <div>
                <h2 className="font-display text-xl sm:text-2xl font-bold">
                  {isAr ? current.titleAr : current.titleEn || localizeText(lang, current.titleAr)}
                </h2>
                <p className="text-xs text-[var(--text-muted)] mt-1 break-words">
                  {isAr
                    ? `طلب بواسطة ${current.requestedBy} • ${current.requestedAt} • النطاق: `
                    : `Requested by ${localizePersonName(lang, current.requestedBy)} • ${localizeRelativeTime(lang, current.requestedAt)} • Scope: `}
                  <span className="font-mono-tech">{current.targetDnOrScope}</span>
                </p>
                <p className="text-sm text-[var(--text-secondary)] mt-3 leading-relaxed">
                  {localizeText(lang, current.plainSummaryAr)}
                </p>
              </div>

              {/* Dry-Run Preview Box */}
              <div className="space-y-2">
                <div className="text-xs font-bold text-[var(--text-primary)]">
                  {isAr
                    ? "المعاينة الدقيقة قبل التنفيذ (Dry-Run Envelope):"
                    : "Pre-Execution Dry-Run Envelope:"}
                </div>
                <div
                  className="rounded-xl bg-[#10173B] text-[#E4E7F5] p-4 font-mono-tech text-xs space-y-1.5 overflow-x-auto"
                  dir="ltr"
                >
                  {current.dryRunLines.map((line, i) => (
                    <div
                      key={i}
                      className={
                        line.startsWith("+")
                          ? "text-[#86F5C8]"
                          : line.startsWith("-")
                          ? "text-[#FFB494]"
                          : "text-[#C7CBE2]"
                      }
                    >
                      {isAr ? line : localizeText(lang, line)}
                    </div>
                  ))}
                </div>
                <div className="text-[11px] text-[var(--text-muted)]">
                  {isAr
                    ? "شرط الأمان الذري: لن يتحول الطلب إلى «تم التنفيذ» إلا بعد سحبه والتحقق من توقيعه Ed25519 وتنفيذه فعلياً عبر SiteSensor المحلي."
                    : "Atomic execution guarantee: status only transitions to Executed after SiteSensor verifies the Ed25519 signature and returns a live transcript."}
                </div>
              </div>

              {/* 3 Cryptographic Locks */}
              <div className="space-y-2">
                <div className="text-xs font-bold text-[var(--text-primary)]">
                  {isAr
                    ? "حالة الأقفال الثلاثة (يتحقق منها الخادم والسينسور محلياً):"
                    : "Three Cryptographic Locks (Verified by Server & Local Sensor):"}
                </div>
                <ThreeLocksStrip
                  platformSigned={current.platformSigned}
                  primaryPasskeySigned={current.primaryPasskeySigned}
                  secondApproverRequired={current.secondApproverRequired}
                  secondApproverSigned={current.secondApproverSigned}
                  secondApproverName={
                    current.secondApproverName
                      ? localizePersonName(lang, current.secondApproverName)
                      : undefined
                  }
                  lang={lang}
                />
              </div>

              {signSuccessMsg && (
                <div
                  className={`${
                    justStampedId === current.id ? "animate-stamp-pop " : ""
                  }p-3.5 rounded-xl bg-[var(--secure-bg)] border border-[var(--secure)]/35 text-[var(--secure)] text-xs font-bold flex items-center gap-2`}
                >
                  <CheckCircle2 className="w-5 h-5 shrink-0" />
                  <span>{signSuccessMsg}</span>
                </div>
              )}

              {signErrorMsg && (
                <div className="p-3.5 rounded-xl bg-[var(--critical-bg)] border border-[var(--critical)]/35 text-[var(--critical)] text-xs font-bold flex items-start gap-2">
                  <ShieldAlert className="w-5 h-5 shrink-0 mt-0.5" />
                  <span>{signErrorMsg}</span>
                </div>
              )}

              {current.status === "queued_for_sensor" && (
                <div className="p-4 rounded-xl bg-[var(--lapis-50)] border border-[var(--lapis-600)]/30 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-xs font-bold text-[var(--lapis-600)]">
                      <Server className="w-4 h-4 shrink-0" />
                      <span>
                        {isAr
                          ? "تم التوقيع بالكامل — المهمة الآن في طابور SiteSensor بانتظار التنفيذ والتحقق"
                          : "Fully Signed — Job Queued for SiteSensor Execution & Verification"}
                      </span>
                    </div>
                    <Link
                      href={`/t/${tenantSlug}/sensors`}
                      className="px-3.5 py-2 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold"
                    >
                      {isAr ? "افتح طابور SiteSensor ←" : "Open SiteSensor Queue →"}
                    </Link>
                  </div>
                  <div className="text-[11px] text-[var(--text-secondary)] break-all">
                    {isAr ? "التوقيع التشفيري: " : "Cryptographic Signature: "}
                    <span className="font-mono-tech">{current.signatureHash}</span>
                    {current.verificationMethod
                      ? isAr
                        ? ` • وسيلة التحقق: ${current.verificationMethod}`
                        : ` • Verification: ${current.verificationMethod}`
                      : ""}
                  </div>
                </div>
              )}

              {(current.status === "pending" ||
                current.status === "awaiting_second") && (
                <div className="pt-2 space-y-4">
                  {isSamePrimarySignerTryingLock3 && (
                    <div className="p-3.5 rounded-xl bg-[var(--warning-bg)] border border-[var(--warning)]/40 text-xs leading-relaxed flex items-start gap-2">
                      <Lock className="w-4 h-4 text-[var(--warning)] shrink-0 mt-0.5" />
                      <div>
                        <strong>
                          {isAr
                            ? "قاعدة الشخصين (Four-Eyes Rule) مفعّلة على الخادم:"
                            : "Four-Eyes Dual-Control Enforced Server-Side:"}
                        </strong>{" "}
                        {isAr
                          ? `قمت بتوقيع القفل الثاني بهذا الحساب (${signerLabel}). لإتمام القفل الثالث يجب تسجيل الدخول بحساب مدير ثانٍ مختلف (الخادم يرفض برمجياً توقيع نفس الحساب للقفلين بكود 403).`
                          : `You already signed Lock 2 as ${signerLabel}. To complete Lock 3, a different authorized administrator must sign in (the server rejects same-account dual signing with HTTP 403).`}
                      </div>
                    </div>
                  )}

                  <div className="p-4 rounded-xl bg-[var(--bg-subtle)]/60 border border-[var(--border-subtle)] space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <span className="font-bold text-[var(--text-primary)]">
                        {isAr
                          ? "التحقق الإضافي قبل التوقيع (Step-Up Verification):"
                          : "Step-Up Verification Before Signing:"}
                      </span>
                      <span className="text-[11px] text-[var(--text-muted)]">
                        {hasPasskeyEnrolled
                          ? isAr
                            ? "Passkey مفعّل ✓"
                            : "Passkey Enrolled ✓"
                          : hasTotpEnrolled
                          ? isAr
                            ? "تطبيق المصادقة 2FA مفعّل ✓"
                            : "Authenticator 2FA Active ✓"
                          : isAr
                          ? "يمكنك التأكيد برمز 2FA أو كلمة المرور"
                          : "Verify with 2FA code or account password"}
                      </span>
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                      <div className="space-y-1">
                        <label className="font-bold text-[var(--text-secondary)]">
                          {isAr
                            ? `رمز تطبيق المصادقة (6 أرقام TOTP)${hasTotpEnrolled ? " *" : " (اختياري)"}`
                            : `Authenticator 6-Digit Code${hasTotpEnrolled ? " *" : " (Optional)"}`}
                        </label>
                        <input
                          dir="ltr"
                          inputMode="numeric"
                          maxLength={6}
                          value={totpCode}
                          onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                          placeholder="000000"
                          className="w-full min-h-[42px] px-3 py-2 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] font-mono-tech outline-none focus:border-[var(--lapis-600)]"
                        />
                      </div>
                      <div className="space-y-1">
                        <label className="font-bold text-[var(--text-secondary)]">
                          {isAr ? "أو إعادة تأكيد كلمة مرور حسابك" : "Or re-enter account password"}
                        </label>
                        <input
                          type="password"
                          value={confirmPassword}
                          onChange={(e) => setConfirmPassword(e.target.value)}
                          placeholder="••••••••••••"
                          className="w-full min-h-[42px] px-3 py-2 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] outline-none focus:border-[var(--lapis-600)]"
                        />
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-col sm:flex-row flex-wrap items-stretch sm:items-center gap-3">
                    {hasPasskeyEnrolled && isWebAuthnSupported() && (
                      <button
                        type="button"
                        disabled={signingBusy}
                        onClick={() => void handleSignWithWebAuthn(current.id)}
                        className="flex-1 min-h-[46px] py-3 px-5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] disabled:opacity-50 text-white font-bold text-sm inline-flex items-center justify-center gap-2 shadow-md cursor-pointer"
                      >
                        <Fingerprint className="w-5 h-5 text-[#FFB494]" />
                        <span>
                          {current.status === "awaiting_second"
                            ? isAr
                              ? `توقيع القفل الثالث بـ Passkey (${signerLabel})`
                              : `Sign Lock 3 with Passkey (${signerLabel})`
                            : isAr
                            ? `توقيع ببصمة WebAuthn Passkey (${signerLabel})`
                            : `Sign with WebAuthn Passkey (${signerLabel})`}
                        </span>
                      </button>
                    )}

                    <button
                      type="button"
                      disabled={signingBusy}
                      onClick={() => void handleSignWithStepUp(current.id)}
                      className={`flex-1 min-h-[46px] py-3 px-5 rounded-xl font-bold text-sm inline-flex items-center justify-center gap-2 shadow-md cursor-pointer disabled:opacity-50 ${
                        current.status === "awaiting_second"
                          ? "bg-[var(--secure)] hover:opacity-95 text-white"
                          : hasPasskeyEnrolled
                          ? "border border-[var(--lapis-600)] text-[var(--lapis-600)] bg-[var(--bg-surface)]"
                          : "bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white"
                      }`}
                    >
                      <Fingerprint className="w-5 h-5" />
                      <span>
                        {signingBusy
                          ? isAr
                            ? "جاري التحقق التشفيري…"
                            : "Verifying Cryptographic Signature…"
                          : current.status === "awaiting_second"
                          ? isAr
                            ? `توقيع القفل الثالث (${signerLabel})`
                            : `Sign Lock 3 (${signerLabel})`
                          : isAr
                          ? `وافق ووقّع الطلب (${signerLabel})`
                          : `Approve & Sign (${signerLabel})`}
                      </span>
                    </button>

                    <button
                      type="button"
                      onClick={() => setShowRejectBox((v) => !v)}
                      className="min-h-[46px] py-3 px-5 rounded-xl border border-[var(--border-strong)] hover:border-[var(--critical)] text-[var(--critical)] font-bold text-sm inline-flex items-center justify-center gap-1.5 cursor-pointer"
                    >
                      <XCircle className="w-4 h-4" />
                      <span>{isAr ? "رفض مع سبب" : "Reject"}</span>
                    </button>
                  </div>

                  {showRejectBox && (
                    <div className="p-4 rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-subtle)] flex flex-col sm:flex-row gap-2.5">
                      <input
                        value={rejectReason}
                        onChange={(e) => setRejectReason(e.target.value)}
                        placeholder={
                          isAr
                            ? "اكتب سبب الرفض ليُحفظ في سجل المراجعة…"
                            : "Enter rejection reason for the immutable audit log…"
                        }
                        className="flex-1 min-h-[40px] px-3.5 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-xs"
                      />
                      <button
                        type="button"
                        onClick={() => {
                          if (!rejectReason.trim()) return;
                          rejectApproval(current.id, rejectReason);
                          setRejectReason("");
                          setShowRejectBox(false);
                        }}
                        className="min-h-[40px] px-4 py-2 rounded-xl bg-[var(--critical)] text-white text-xs font-bold cursor-pointer"
                      >
                        {isAr ? "تأكيد الرفض" : "Confirm Rejection"}
                      </button>
                    </div>
                  )}
                </div>
              )}

              {current.status === "executed" && (
                <div className="pt-2 border-t border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-3">
                  <div className="text-xs text-[var(--secure)] font-bold flex items-center gap-2 break-all">
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    <span>
                      {isAr
                        ? "تم التنفيذ عبر SiteSensor والتحقق بالقراءة • التوقيع: "
                        : "Executed by SiteSensor & Verified • Signature: "}
                      <span className="font-mono-tech">{current.signatureHash}</span>
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => rollbackExecutedApproval(current.id)}
                    className="inline-flex items-center gap-1.5 min-h-[40px] px-4 py-2 rounded-xl border border-[var(--warning)] text-[var(--warning)] hover:bg-[var(--warning-bg)] text-xs font-bold cursor-pointer"
                  >
                    <RotateCcw className="w-3.5 h-3.5" />
                    <span>
                      {isAr
                        ? "استرجاع فوري للحالة السابقة (Rollback)"
                        : "Instant Rollback to Previous State"}
                    </span>
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

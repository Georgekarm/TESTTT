"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import {
  CheckCircle2,
  Clock,
  Fingerprint,
  Globe,
  Lock,
  ShieldCheck,
} from "lucide-react";
import { SanadLogo } from "@/components/brand/SanadLogo";
import { SeverityBadge } from "@/components/ui/SanadPrimitives";
import { useSanad } from "@/lib/sanad-store";
import { localizePersonName, localizeRelativeTime, localizeText } from "@/lib/i18n";

export default function MobileQuickApprovePage() {
  const params = useParams<{ id: string }>();
  const approvalId = params?.id || "APR-901";

  const { lang, setLang, approvals, signApprovalWithPasskey, rejectApproval } = useSanad();
  const isAr = lang === "ar";
  const item = approvals.find((a) => a.id === approvalId) ?? approvals[0];

  const [mode, setMode] = useState<"review" | "reject" | "done">("review");
  const [reason, setReason] = useState(
    isAr ? "أحتاج مراجعة نطاق القسم أولاً." : "Need to review department scope first."
  );
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (!item) return null;

  return (
    <div className="min-h-screen bg-girih-light flex flex-col items-center justify-center p-4">
      <div className="w-full max-w-md sanad-card-elevated p-5 sm:p-6 space-y-6">
        <div className="flex items-center justify-between gap-2 border-b border-[var(--border-subtle)] pb-4">
          <SanadLogo size="sm" lang={lang} />
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setLang(isAr ? "en" : "ar")}
              className="inline-flex items-center gap-1 min-h-[36px] px-2.5 py-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs font-bold cursor-pointer"
            >
              <Globe className="w-3.5 h-3.5 text-[var(--lapis-600)]" />
              <span>{isAr ? "EN" : "عربي"}</span>
            </button>
            <Link
              href="/t/nile-trading/approvals"
              className="text-xs font-bold text-[var(--lapis-600)]"
            >
              {isAr ? "كل الموافقات ←" : "All Approvals →"}
            </Link>
          </div>
        </div>

        {mode === "review" && (
          <>
            <div>
              <div className="text-xs text-[var(--text-muted)]">
                {isAr
                  ? "النيل للتجارة / موافقة سريعة بالبصمة"
                  : "Nile Trading / Quick Passkey Approval"}
              </div>
              <h1 className="font-display text-2xl font-bold mt-1">
                {isAr ? "راجع طلب الموافقة" : "Review Approval Request"}
              </h1>
            </div>

            <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/55 p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <SeverityBadge
                  lang={lang}
                  kind={item.riskTier === "High" ? "critical" : "warning"}
                  customLabel={
                    item.riskTier === "High"
                      ? isAr
                        ? "خطر عالي • يحتاج بصمتين"
                        : "High Risk • Dual Approval"
                      : isAr
                      ? "يحتاج بصمة واحدة"
                      : "Single Passkey Required"
                  }
                />
                <span className="font-mono-tech text-xs inline-flex items-center gap-1">
                  <Clock className="w-3.5 h-3.5" /> 09:42
                </span>
              </div>

              <div className="font-bold text-base">
                {isAr ? item.titleAr : item.titleEn || localizeText(lang, item.titleAr)}
              </div>
              <div className="text-xs text-[var(--text-muted)]">
                {isAr
                  ? `طلب بواسطة ${item.requestedBy} • ${item.requestedAt}`
                  : `Requested by ${localizePersonName(lang, item.requestedBy)} • ${localizeRelativeTime(lang, item.requestedAt)}`}
              </div>

              <div className="pt-2 border-t border-[var(--border-subtle)] text-xs text-[var(--text-secondary)]">
                <strong className="text-[var(--text-primary)] block mb-1">
                  {isAr ? "المعاينة قبل التنفيذ:" : "Pre-Execution Preview:"}
                </strong>
                {localizeText(lang, item.plainSummaryAr)}
              </div>
            </div>

            {/* Compact 3 Locks */}
            <div className="divide-y divide-[var(--border-subtle)] text-xs">
              <div className="py-2.5 flex items-center justify-between gap-2">
                <span className="font-bold flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-[var(--secure)] shrink-0" />
                  {isAr ? "توقيع المنصة (Ed25519)" : "Platform Signature (Ed25519)"}
                </span>
                <span className="text-[var(--secure)] font-bold shrink-0">
                  {isAr ? "مؤكّد ✓" : "Verified ✓"}
                </span>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-2">
                <span className="font-bold flex items-center gap-2">
                  <Fingerprint className="w-4 h-4 text-[var(--lapis-600)] shrink-0" />
                  {isAr ? "بصمتك (WebAuthn)" : "Your Passkey (WebAuthn)"}
                </span>
                <span className="text-[var(--text-secondary)] shrink-0">
                  {isAr ? "بانتظارك" : "Awaiting You"}
                </span>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-2">
                <span className="font-bold flex items-center gap-2">
                  <Lock className="w-4 h-4 text-[var(--text-muted)] shrink-0" />
                  {isAr
                    ? `الموافق الثاني (${item.secondApproverName})`
                    : `Second Approver (${localizePersonName(lang, item.secondApproverName || "N/A")})`}
                </span>
                <span className="text-[var(--text-muted)] shrink-0">
                  {item.secondApproverRequired
                    ? isAr
                      ? "مطلوب"
                      : "Required"
                    : isAr
                    ? "غير مطلوب"
                    : "Not Required"}
                </span>
              </div>
            </div>

            {errorMsg && (
              <div className="p-3 rounded-xl bg-[var(--critical-bg)] border border-[var(--critical)]/35 text-xs font-bold text-[var(--critical)]">
                {errorMsg}
              </div>
            )}

            <div className="space-y-2.5 pt-2">
              <button
                type="button"
                disabled={busy}
                onClick={async () => {
                  setErrorMsg(null);
                  setBusy(true);
                  const res = await signApprovalWithPasskey(item.id);
                  setBusy(false);
                  if (!res.ok) {
                    setErrorMsg(
                      res.error
                        ? localizeText(lang, res.error)
                        : isAr
                        ? "تعذر إتمام التوقيع — يرجى إكمال التحقق من غرفة الموافقات."
                        : "Could not complete signature — please verify from the Approval Room."
                    );
                    return;
                  }
                  setMode("done");
                }}
                className="w-full min-h-[48px] py-3.5 rounded-2xl bg-[var(--lapis-600)] disabled:opacity-50 text-white font-bold text-sm flex items-center justify-center gap-2.5 shadow-lg cursor-pointer"
              >
                <Fingerprint className="w-5 h-5 text-[#FFB494]" />
                <span>
                  {busy
                    ? isAr
                      ? "جاري التوقيع…"
                      : "Signing…"
                    : isAr
                    ? "وافق ببصمتك"
                    : "Approve with Passkey"}
                </span>
              </button>
              <button
                type="button"
                onClick={() => setMode("reject")}
                className="w-full min-h-[44px] py-3 rounded-2xl text-xs font-bold text-[var(--critical)] cursor-pointer"
              >
                {isAr ? "ارفض الطلب مع سبب" : "Reject Request with Reason"}
              </button>
            </div>
          </>
        )}

        {mode === "reject" && (
          <div className="space-y-4">
            <h2 className="font-display text-2xl font-bold">
              {isAr ? "رفض الموافقة" : "Reject Approval"}
            </h2>
            <p className="text-xs text-[var(--text-secondary)]">
              {isAr
                ? "وضّح السبب ليُحفظ في سجل النشاط غير القابل للمسح."
                : "Provide a reason to be permanently recorded in the tamper-evident audit log."}
            </p>
            <textarea
              rows={3}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              className="w-full p-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs"
            />
            <button
              type="button"
              onClick={() => {
                rejectApproval(item.id, reason);
                setMode("done");
              }}
              className="w-full min-h-[46px] py-3.5 rounded-2xl bg-[var(--critical)] text-white font-bold text-sm cursor-pointer"
            >
              {isAr ? "أرسل الرفض" : "Submit Rejection"}
            </button>
            <button
              type="button"
              onClick={() => setMode("review")}
              className="w-full min-h-[40px] py-2 text-xs font-bold text-[var(--lapis-600)] cursor-pointer"
            >
              {isAr ? "رجوع لمراجعة الطلب" : "Back to Review"}
            </button>
          </div>
        )}

        {mode === "done" && (
          <div className="py-6 text-center space-y-4 animate-stamp-pop">
            <div className="w-16 h-16 rounded-full bg-[var(--secure-bg)] text-[var(--secure)] flex items-center justify-center mx-auto">
              <CheckCircle2 className="w-9 h-9" />
            </div>
            <h2 className="font-display text-2xl font-bold">
              {isAr ? "تم تسجيل قرارك بنجاح" : "Your Decision Has Been Recorded"}
            </h2>
            <p className="text-xs text-[var(--text-secondary)]">
              {isAr
                ? "تم توثيق التوقيع في سلسلة السجل الجنائي SHA-256."
                : "Your signature is cryptographically anchored in the SHA-256 audit chain."}
            </p>
            <Link
              href="/t/nile-trading/approvals"
              className="block w-full py-3.5 rounded-2xl bg-[var(--lapis-600)] text-white font-bold text-sm"
            >
              {isAr ? "رجوع لغرفة الموافقات" : "Return to Approval Room"}
            </Link>
          </div>
        )}
      </div>
    </div>
  );
}

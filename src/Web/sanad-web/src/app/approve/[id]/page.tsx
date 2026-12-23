"use client";


import React, { useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import {
  CheckCircle2,
  Clock,
  Fingerprint,
  Lock,
  ShieldCheck,
} from "lucide-react";
import { SanadLogo } from "@/components/brand/SanadLogo";
import { SeverityBadge } from "@/components/ui/SanadPrimitives";
import { useSanad } from "@/lib/sanad-store";

export default function MobileQuickApprovePage() {
  const params = useParams<{ id: string }>();
  const approvalId = params?.id || "APR-901";

  const { approvals, signApprovalWithPasskey, rejectApproval } = useSanad();
  const item = approvals.find((a) => a.id === approvalId) ?? approvals[0];

  const [mode, setMode] = useState<"review" | "reject" | "done">("review");
  const [reason, setReason] = useState("أحتاج مراجعة نطاق القسم أولاً.");

  if (!item) return null;

  return (
    <div className="min-h-screen bg-girih-light flex flex-col items-center justify-center p-4">
      <div className="w-full max-w-md sanad-card-elevated p-6 space-y-6">
        <div className="flex items-center justify-between border-b border-[var(--border-subtle)] pb-4">
          <SanadLogo size="sm" />
          <Link
            href="/t/nile-trading/approvals"
            className="text-xs font-bold text-[var(--lapis-600)]"
          >
            كل الموافقات ←
          </Link>
        </div>

        {mode === "review" && (
          <>
            <div>
              <div className="text-xs text-[var(--text-muted)]">
                النيل للتجارة / موافقة سريعة بالبصمة
              </div>
              <h1 className="font-display text-2xl font-bold mt-1">
                راجع طلب الموافقة
              </h1>
            </div>

            <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/55 p-4 space-y-3">
              <div className="flex items-center justify-between">
                <SeverityBadge
                  kind={item.riskTier === "High" ? "critical" : "warning"}
                  customLabel={
                    item.riskTier === "High"
                      ? "خطر عالي • يحتاج بصمتين"
                      : "يحتاج بصمة واحدة"
                  }
                />
                <span className="font-mono-tech text-xs inline-flex items-center gap-1">
                  <Clock className="w-3.5 h-3.5" /> 09:42
                </span>
              </div>

              <div className="font-bold text-base">{item.titleAr}</div>
              <div className="text-xs text-[var(--text-muted)]">
                طلب بواسطة {item.requestedBy} • {item.requestedAt}
              </div>

              <div className="pt-2 border-t border-[var(--border-subtle)] text-xs text-[var(--text-secondary)]">
                <strong className="text-[var(--text-primary)] block mb-1">
                  المعاينة قبل التنفيذ:
                </strong>
                {item.plainSummaryAr}
              </div>
            </div>

            {/* Compact 3 Locks */}
            <div className="divide-y divide-[var(--border-subtle)] text-xs">
              <div className="py-2.5 flex items-center justify-between">
                <span className="font-bold flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-[var(--secure)]" />
                  توقيع المنصة (Ed25519)
                </span>
                <span className="text-[var(--secure)] font-bold">مؤكّد ✓</span>
              </div>
              <div className="py-2.5 flex items-center justify-between">
                <span className="font-bold flex items-center gap-2">
                  <Fingerprint className="w-4 h-4 text-[var(--lapis-600)]" />
                  بصمتك (WebAuthn)
                </span>
                <span className="text-[var(--text-secondary)]">بانتظارك</span>
              </div>
              <div className="py-2.5 flex items-center justify-between">
                <span className="font-bold flex items-center gap-2">
                  <Lock className="w-4 h-4 text-[var(--text-muted)]" />
                  الموافق الثاني ({item.secondApproverName})
                </span>
                <span className="text-[var(--text-muted)]">
                  {item.secondApproverRequired ? "مطلوب" : "غير مطلوب"}
                </span>
              </div>
            </div>

            <div className="space-y-2.5 pt-2">
              <button
                type="button"
                onClick={() => {
                  signApprovalWithPasskey(item.id, false);
                  setMode("done");
                }}
                className="w-full py-4 rounded-2xl bg-[var(--lapis-600)] text-white font-bold text-sm flex items-center justify-center gap-2.5 shadow-lg cursor-pointer"
              >
                <Fingerprint className="w-5 h-5 text-[#FFB494]" />
                <span>وافق ببصمتك</span>
              </button>
              <button
                type="button"
                onClick={() => setMode("reject")}
                className="w-full py-3 rounded-2xl text-xs font-bold text-[var(--critical)] cursor-pointer"
              >
                ارفض الطلب مع سبب
              </button>
            </div>
          </>
        )}

        {mode === "reject" && (
          <div className="space-y-4">
            <h2 className="font-display text-2xl font-bold">رفض الموافقة</h2>
            <p className="text-xs text-[var(--text-secondary)]">
              وضّح السبب ليُحفظ في سجل النشاط غير القابل للمسح.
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
              className="w-full py-3.5 rounded-2xl bg-[var(--critical)] text-white font-bold text-sm cursor-pointer"
            >
              أرسل الرفض
            </button>
            <button
              type="button"
              onClick={() => setMode("review")}
              className="w-full py-2 text-xs font-bold text-[var(--lapis-600)] cursor-pointer"
            >
              رجوع لمراجعة الطلب
            </button>
          </div>
        )}

        {mode === "done" && (
          <div className="py-6 text-center space-y-4 animate-stamp-pop">
            <div className="w-16 h-16 rounded-full bg-[var(--secure-bg)] text-[var(--secure)] flex items-center justify-center mx-auto">
              <CheckCircle2 className="w-9 h-9" />
            </div>
            <h2 className="font-display text-2xl font-bold">تم تسجيل قرارك بنجاح</h2>
            <p className="text-xs text-[var(--text-secondary)]">
              تم توثيق التوقيع في سلسلة السجل الجنائي SHA-256.
            </p>
            <Link
              href="/t/nile-trading/approvals"
              className="block w-full py-3.5 rounded-2xl bg-[var(--lapis-600)] text-white font-bold text-sm"
            >
              رجوع لغرفة الموافقات
            </Link>
          </div>
        )}
      </div>
    </div>
  );
}

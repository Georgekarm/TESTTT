"use client";


import React, { useEffect, useState } from "react";
import Link from "next/link";
import {
  CheckCircle2,
  Clock,
  Fingerprint,
  RotateCcw,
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

export default function ApprovalsRoomPage() {
  const { user } = useAuthSession();
  const signerLabel = user?.fullName?.trim() || "مدير المنصة";
  const {
    lang,
    approvals,
    signApprovalWithPasskey,
    rejectApproval,
    rollbackExecutedApproval,
  } = useSanad();

  const [tab, setTab] = useState<"pending" | "history">("pending");
  const [selectedId, setSelectedId] = useState<string>(approvals[0]?.id ?? "");
  const [rejectReason, setRejectReason] = useState("");
  const [showRejectBox, setShowRejectBox] = useState(false);
  const [justStampedId, setJustStampedId] = useState<string | null>(null);
  const [elapsedSec, setElapsedSec] = useState(0);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setElapsedSec((s) => s + 1);
    }, 1000);
    return () => window.clearInterval(timer);
  }, []);

  const pendingList = approvals.filter(
    (a) => a.status === "pending" || a.status === "awaiting_second"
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

  const handlePasskeySign = (id: string, second = false) => {
    signApprovalWithPasskey(id, second);
    setJustStampedId(id);
    setTimeout(() => setJustStampedId(null), 1800);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="text-xs font-semibold text-[var(--text-muted)]">
            مساحة العمل / غرفة الموافقات والأقفال الثلاثة
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1">
            الموافقات والتوقيع بالبصمة
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-0.5">
            ولا إجراء بيتنفذ على السيرفرات أو الفايروول من غير معاينة Dry-Run واكتمال الأقفال التشفيرية الثلاثة.
          </p>
        </div>

        {current && (
          <Link
            href={`/approve/${current.id}`}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] text-xs font-bold hover:border-[var(--lapis-600)]"
          >
            <Smartphone className="w-4 h-4 text-[var(--lapis-600)]" />
            <span>معاينة شاشة الموافقة السريعة من الموبايل</span>
          </Link>
        )}
      </div>

      {/* Tabs */}
      <div className="flex items-center gap-2 border-b border-[var(--border-subtle)] pb-2">
        <button
          type="button"
          onClick={() => setTab("pending")}
          className={`px-4 py-2 rounded-xl text-xs font-bold transition cursor-pointer ${
            tab === "pending"
              ? "bg-[var(--lapis-600)] text-white"
              : "text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
          }`}
        >
          بانتظار البصمة ({pendingList.length})
        </button>
        <button
          type="button"
          onClick={() => setTab("history")}
          className={`px-4 py-2 rounded-xl text-xs font-bold transition cursor-pointer ${
            tab === "history"
              ? "bg-[var(--lapis-600)] text-white"
              : "text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
          }`}
        >
          السجل والاسترجاع الفوري Rollback ({historyList.length})
        </button>
      </div>

      {activeList.length === 0 ? (
        <div className="sanad-card p-12 text-center space-y-3">
          <ShieldCheck className="w-12 h-12 text-[var(--secure)] mx-auto" />
          <h3 className="font-display text-xl font-bold">
            {tab === "pending"
              ? "مفيش طلبات معلّقة حالياً — كل التغييرات متوقعة ✓"
              : "لا توجد عمليات منفذة بعد في هذه الجلسة"}
          </h3>
          <p className="text-xs text-[var(--text-secondary)]">
            أي إجراء تطلبه من صفحة النتائج أو الدليل أو الـ GPO هيظهر هنا فوراً للمعاينة والتوقيع.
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
                  }}
                  className={`w-full text-start p-3.5 rounded-xl border transition cursor-pointer ${
                    active
                      ? "bg-[var(--lapis-50)] border-[var(--lapis-600)]"
                      : "bg-[var(--bg-surface)] border-[var(--border-subtle)] hover:border-[var(--lapis-500)]"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono-tech text-xs font-bold text-[var(--lapis-600)]">
                      {item.id}
                    </span>
                    <SeverityBadge
                      kind={
                        item.status === "executed"
                          ? "secure"
                          : item.status === "rejected" || item.status === "rolled_back"
                          ? "warning"
                          : item.riskTier === "High"
                          ? "critical"
                          : "info"
                      }
                      customLabel={
                        item.status === "executed"
                          ? "تم التنفيذ ✓"
                          : item.status === "rolled_back"
                          ? "تم الاسترجاع ↺"
                          : item.status === "rejected"
                          ? "مرفوض"
                          : item.riskTier === "High"
                          ? "خطر عالي • بصمتان"
                          : "بصمة واحدة"
                      }
                    />
                  </div>
                  <div className="font-bold text-sm mt-1.5">{item.titleAr}</div>
                  <div className="text-[11px] text-[var(--text-muted)] mt-1 flex items-center justify-between">
                    <span className="font-mono-tech">{item.actionCode}</span>
                    <span>{item.requestedAt}</span>
                  </div>
                </button>
              );
            })}
          </div>

          {/* Official Sanad Approval Card (8 cols) */}
          {current && (
            <div className="lg:col-span-8 sanad-card-elevated p-6 sm:p-8 space-y-6">
              {/* Top Meta & Countdown */}
              <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-[var(--border-subtle)]">
                <div className="flex items-center gap-2.5">
                  <SeverityBadge
                    kind={current.riskTier === "High" ? "critical" : "warning"}
                    customLabel={
                      current.riskTier === "High"
                        ? "إجراء عالي الخطورة • يتطلب بصمتين (Two-Person Rule)"
                        : `مستوى الخطورة: ${current.riskTier}`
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
                      if (rem === 0) return "انتهت صلاحية الظرف";
                      const mm = String(Math.floor(rem / 60)).padStart(2, "0");
                      const ss = String(rem % 60).padStart(2, "0");
                      return `ينتهي الظرف خلال ${mm}:${ss}`;
                    })()}
                  </span>
                </span>
              </div>

              {/* Plain-Language Description */}
              <div>
                <h2 className="font-display text-2xl font-bold">{current.titleAr}</h2>
                <p className="text-xs text-[var(--text-muted)] mt-1">
                  طلب بواسطة {current.requestedBy} • {current.requestedAt} • النطاق:{" "}
                  <span className="font-mono-tech">{current.targetDnOrScope}</span>
                </p>
                <p className="text-sm text-[var(--text-secondary)] mt-3 leading-relaxed">
                  {current.plainSummaryAr}
                </p>
              </div>

              {/* Dry-Run Preview Box */}
              <div className="space-y-2">
                <div className="text-xs font-bold text-[var(--text-primary)]">
                  المعاينة الدقيقة قبل التنفيذ (Dry-Run Envelope):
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
                      {line}
                    </div>
                  ))}
                </div>
                <div className="text-[11px] text-[var(--text-muted)]">
                  شرط الأمان الذري: لو اتغير رقم USN للكائن على السيرفر قبل وصول الأمر، يلغيه السينسور تلقائياً لمنع التعارض.
                </div>
              </div>

              {/* 3 Cryptographic Locks */}
              <div className="space-y-2">
                <div className="text-xs font-bold text-[var(--text-primary)]">
                  حالة الأقفال الثلاثة (يتحقق منها السينسور محلياً بدون ثقة عمياء في السحابة):
                </div>
                <ThreeLocksStrip
                  platformSigned={current.platformSigned}
                  primaryPasskeySigned={current.primaryPasskeySigned}
                  secondApproverRequired={current.secondApproverRequired}
                  secondApproverSigned={current.secondApproverSigned}
                  secondApproverName={current.secondApproverName}
                  lang={lang}
                />
              </div>

              {/* Stamp Animation Feedback */}
              {justStampedId === current.id && (
                <div className="animate-stamp-pop p-3.5 rounded-xl bg-[var(--secure-bg)] text-[var(--secure)] text-xs font-bold flex items-center gap-2">
                  <CheckCircle2 className="w-5 h-5" />
                  <span>تم التحقق من توقيع بصمة WebAuthn P-256 بنجاح وتسجيل الهاش في السجل!</span>
                </div>
              )}

              {/* Decision Buttons */}
              {(current.status === "pending" ||
                current.status === "awaiting_second") && (
                <div className="pt-2 space-y-3">
                  <div className="flex flex-wrap items-center gap-3">
                    {!current.primaryPasskeySigned && (
                      <button
                        type="button"
                        onClick={() => handlePasskeySign(current.id, false)}
                        className="flex-1 py-3.5 px-6 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white font-bold text-sm inline-flex items-center justify-center gap-2.5 shadow-md cursor-pointer"
                      >
                        <Fingerprint className="w-5 h-5 text-[#FFB494]" />
                        <span>وافق ببصمتك الآن ({signerLabel})</span>
                      </button>
                    )}

                    {current.secondApproverRequired &&
                      current.primaryPasskeySigned &&
                      !current.secondApproverSigned && (
                        <button
                          type="button"
                          onClick={() => handlePasskeySign(current.id, true)}
                          className="flex-1 py-3.5 px-6 rounded-xl bg-[var(--secure)] hover:opacity-95 text-white font-bold text-sm inline-flex items-center justify-center gap-2.5 shadow-md cursor-pointer"
                        >
                          <Fingerprint className="w-5 h-5" />
                          <span>
                            توقيع البصمة الثانية لإتمام التنفيذ ({current.secondApproverName})
                          </span>
                        </button>
                      )}

                    <button
                      type="button"
                      onClick={() => setShowRejectBox((v) => !v)}
                      className="py-3.5 px-5 rounded-xl border border-[var(--border-strong)] hover:border-[var(--critical)] text-[var(--critical)] font-bold text-sm inline-flex items-center gap-1.5 cursor-pointer"
                    >
                      <XCircle className="w-4 h-4" />
                      <span>رفض مع سبب</span>
                    </button>
                  </div>

                  {showRejectBox && (
                    <div className="p-4 rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-subtle)] flex flex-col sm:flex-row gap-2.5">
                      <input
                        value={rejectReason}
                        onChange={(e) => setRejectReason(e.target.value)}
                        placeholder="اكتب سبب الرفض ليُحفظ في سجل المراجعة…"
                        className="flex-1 px-3.5 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-xs"
                      />
                      <button
                        type="button"
                        onClick={() => {
                          if (!rejectReason.trim()) return;
                          rejectApproval(current.id, rejectReason);
                          setRejectReason("");
                          setShowRejectBox(false);
                        }}
                        className="px-4 py-2 rounded-xl bg-[var(--critical)] text-white text-xs font-bold cursor-pointer"
                      >
                        تأكيد الرفض
                      </button>
                    </div>
                  )}
                </div>
              )}

              {/* Executed Item -> Instant 1-Click Rollback */}
              {current.status === "executed" && (
                <div className="pt-2 border-t border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-3">
                  <div className="text-xs text-[var(--secure)] font-bold flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4" />
                    <span>
                      تم التنفيذ والتحقق بالقراءة • التوقيع:{" "}
                      <span className="font-mono-tech">{current.signatureHash}</span>
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => rollbackExecutedApproval(current.id)}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl border border-[var(--warning)] text-[var(--warning)] hover:bg-[var(--warning-bg)] text-xs font-bold cursor-pointer"
                  >
                    <RotateCcw className="w-3.5 h-3.5" />
                    <span>استرجاع فوري للحالة السابقة (Rollback)</span>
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

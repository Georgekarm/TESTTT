"use client";

import React, { useState } from "react";
import { useParams } from "next/navigation";
import { CheckCircle2, Download, ShieldCheck } from "lucide-react";
import { SeverityBadge } from "@/components/ui/SanadPrimitives";
import { useSanad } from "@/lib/sanad-store";
import { api } from "@/lib/api";
import { neutralizeCsvCell } from "@/lib/security";
import { localizePersonName, localizeRelativeTime, localizeText } from "@/lib/i18n";

export default function ActivityAuditLedgerPage() {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const { lang, auditLogs } = useSanad();
  const isAr = lang === "ar";

  const [sourceFilter, setSourceFilter] = useState<"ALL" | "sanad" | "drift" | "sensor">("ALL");
  const [verifying, setVerifying] = useState(false);
  const [verifiedResult, setVerifiedResult] = useState<string | null>(null);

  const visible = auditLogs.filter((l) =>
    sourceFilter === "ALL" ? true : l.source === sourceFilter
  );

  const runIntegrityCheck = async () => {
    setVerifying(true);
    setVerifiedResult(null);
    try {
      const res = await api.verifyAuditChain(tenantSlug);
      if (res.verified) {
        const shortHash = res.latestHash ? `${res.latestHash.slice(0, 12)}…` : "genesis";
        setVerifiedResult(
          isAr
            ? `✓ السجل الجنائي سليم 100% — تم التحقق الفعلي على الخادم من سلسلة SHA-256 لعدد ${res.totalEntries} أحداث مسجّلة في قاعدة البيانات (أحدث هاش: ${shortHash}).`
            : `✓ Forensic ledger 100% intact — Server verified SHA-256 chain across ${res.totalEntries} database records (latest hash: ${shortHash}).`
        );
      } else {
        setVerifiedResult(
          isAr
            ? "✗ تحذير: تم رصد كسر في تسلسل SHA-256 داخل السجل الجنائي!"
            : "✗ Warning: SHA-256 hash-chain discontinuity detected in forensic ledger!"
        );
      }
    } catch {
      setVerifiedResult(
        isAr
          ? "تعذر الوصول لخادم التحقق من سلسلة SHA-256 حالياً."
          : "Unable to reach the SHA-256 verification service right now."
      );
    } finally {
      setVerifying(false);
    }
  };

  const exportCsv = () => {
    const header = "Sequence,Time,Source,Actor,Title,PrevHash,EntryHash";
    const rows = visible.map((r) =>
      [
        r.seq,
        localizeRelativeTime(lang, r.time),
        r.source,
        localizePersonName(lang, r.actor),
        isAr ? r.titleAr : r.titleEn || localizeText(lang, r.titleAr),
        r.prevHash,
        r.entryHash,
      ]
        .map((v) => neutralizeCsvCell(v))
        .join(",")
    );
    const blob = new Blob([[header, ...rows].join("\n")], {
      type: "text/csv;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "sanad-immutable-audit.csv";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="min-w-0">
          <div className="text-xs font-semibold text-[var(--text-muted)]">
            {isAr
              ? "مساحة العمل / السجل الجنائي المتسلسل (Append-Only SHA-256 Hash Chain)"
              : "Workspace / Immutable Forensic Ledger (Append-Only SHA-256 Hash Chain)"}
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1">
            {isAr ? "النشاط والسجل غير القابل للمسح" : "Activity & Immutable Audit Ledger"}
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-0.5">
            {isAr
              ? "كل قراءة من السينسور، كل توقيع بصمة، وكل تعديل خارجي (Drift) مربوط بهاش الحدث السابق لمنع أي تلاعب."
              : "Every sensor read, passkey approval signature, and out-of-band drift event is chained to the previous SHA-256 hash to prevent tampering."}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={runIntegrityCheck}
            className="inline-flex items-center gap-1.5 px-4 py-2.5 min-h-[42px] rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold cursor-pointer"
          >
            <ShieldCheck className="w-4 h-4" />
            <span>
              {verifying
                ? isAr ? "جاري فحص السلسلة…" : "Verifying chain…"
                : isAr ? "اتحقق من سلامة السجل (SHA-256)" : "Verify Ledger Integrity (SHA-256)"}
            </span>
          </button>
          <button
            type="button"
            onClick={exportCsv}
            className="inline-flex items-center gap-1.5 px-3.5 py-2.5 min-h-[42px] rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] text-xs font-bold cursor-pointer"
          >
            <Download className="w-4 h-4" />
            <span>{isAr ? "تصدير CSV" : "Export CSV"}</span>
          </button>
        </div>
      </div>

      {verifiedResult && (
        <div className="p-4 rounded-xl bg-[var(--secure-bg)] border border-[var(--secure)]/35 text-[var(--secure)] text-xs font-bold flex items-center gap-2.5">
          <CheckCircle2 className="w-5 h-5 shrink-0" />
          <span>{verifiedResult}</span>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2">
        {[
          { id: "ALL" as const, label: isAr ? "كل المصادر" : "All Sources" },
          { id: "sanad" as const, label: isAr ? "أوامر سَنَد الموقّعة" : "Signed Sanad Actions" },
          { id: "drift" as const, label: isAr ? "تعديلات خارجية (Drift)" : "Out-of-Band Drift" },
          { id: "sensor" as const, label: isAr ? "قراءات السينسور" : "Sensor Telemetry" },
        ].map((f) => (
          <button
            key={f.id}
            type="button"
            onClick={() => setSourceFilter(f.id)}
            className={`px-3.5 py-1.5 min-h-[36px] rounded-xl text-xs font-bold cursor-pointer ${
              sourceFilter === f.id
                ? "bg-[var(--lapis-600)] text-white"
                : "bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-secondary)]"
            }`}
          >
            {f.label}
          </button>
        ))}
      </div>

      <div className="sanad-card divide-y divide-[var(--border-subtle)]">
        {visible.map((entry) => (
          <div
            key={entry.seq}
            className="p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
          >
            <div className="space-y-1 min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono-tech text-xs font-bold text-[var(--lapis-600)]">
                  #{entry.seq}
                </span>
                <SeverityBadge kind={entry.severity} lang={lang} />
                <span className="font-bold text-sm">
                  {isAr ? entry.titleAr : entry.titleEn || localizeText(lang, entry.titleAr)}
                </span>
              </div>
              <p className="text-xs text-[var(--text-secondary)]">
                {isAr ? entry.detailAr : entry.detailEn || localizeText(lang, entry.detailAr)}
              </p>
              <div className="text-[11px] text-[var(--text-muted)]">
                {isAr ? "الفاعل:" : "Actor:"} {localizePersonName(lang, entry.actor)} •{" "}
                {localizeRelativeTime(lang, entry.time)}
              </div>
            </div>

            <div
              dir="ltr"
              className="font-mono-tech text-[11px] bg-[var(--bg-subtle)] px-3 py-2 rounded-xl border border-[var(--border-subtle)] shrink-0 overflow-x-auto"
            >
              <div>prev: {entry.prevHash}</div>
              <div className="text-[var(--lapis-600)] font-bold">
                hash: {entry.entryHash}
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

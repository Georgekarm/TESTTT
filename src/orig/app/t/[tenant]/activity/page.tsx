
import React, { useState } from "react";
import { useParams } from "next/navigation";
import { CheckCircle2, Download, ShieldCheck } from "lucide-react";
import { SeverityBadge } from "@orig/components/ui/SanadPrimitives";
import { useSanad } from "@orig/lib/sanad-store";
import { api } from "../../../../../lib/api";
import { neutralizeCsvCell } from "../../../../../lib/security";

export default function ActivityAuditLedgerPage() {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const { auditLogs } = useSanad();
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
          `✓ السجل الجنائي سليم 100% — تم التحقق الفعلي على الخادم من سلسلة SHA-256 لعدد ${res.totalEntries} أحداث مسجّلة في قاعدة البيانات (أحدث هاش: ${shortHash}).`
        );
      } else {
        setVerifiedResult("✗ تحذير: تم رصد كسر في تسلسل SHA-256 داخل السجل الجنائي!");
      }
    } catch {
      setVerifiedResult("تعذر الوصول لخادم التحقق من سلسلة SHA-256 حالياً.");
    } finally {
      setVerifying(false);
    }
  };

  const exportCsv = () => {
    const header = "Sequence,Time,Source,Actor,Title,PrevHash,EntryHash";
    const rows = visible.map((r) =>
      [r.seq, r.time, r.source, r.actor, r.titleAr, r.prevHash, r.entryHash]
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
        <div>
          <div className="text-xs font-semibold text-[var(--text-muted)]">
            مساحة العمل / السجل الجنائي المتسلسل (Append-Only SHA-256 Hash Chain)
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1">
            النشاط والسجل غير القابل للمسح
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-0.5">
            كل قراءة من السينسور، كل توقيع بصمة، وكل تعديل خارجي (Drift) مربوط بهاش الحدث السابق لمنع أي تلاعب.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={runIntegrityCheck}
            className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold cursor-pointer"
          >
            <ShieldCheck className="w-4 h-4" />
            <span>
              {verifying ? "جاري فحص السلسلة…" : "اتحقق من سلامة السجل (SHA-256)"}
            </span>
          </button>
          <button
            type="button"
            onClick={exportCsv}
            className="inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] text-xs font-bold cursor-pointer"
          >
            <Download className="w-4 h-4" />
            <span>تصدير CSV</span>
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
          { id: "ALL" as const, label: "كل المصادر" },
          { id: "sanad" as const, label: "أوامر سَنَد الموقّعة" },
          { id: "drift" as const, label: "تعديلات خارجية (Drift)" },
          { id: "sensor" as const, label: "قراءات السينسور" },
        ].map((f) => (
          <button
            key={f.id}
            type="button"
            onClick={() => setSourceFilter(f.id)}
            className={`px-3.5 py-1.5 rounded-xl text-xs font-bold cursor-pointer ${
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
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono-tech text-xs font-bold text-[var(--lapis-600)]">
                  #{entry.seq}
                </span>
                <SeverityBadge kind={entry.severity} />
                <span className="font-bold text-sm">{entry.titleAr}</span>
              </div>
              <p className="text-xs text-[var(--text-secondary)]">{entry.detailAr}</p>
              <div className="text-[11px] text-[var(--text-muted)]">
                الفاعل: {entry.actor} • {entry.time}
              </div>
            </div>

            <div className="font-mono-tech text-[11px] bg-[var(--bg-subtle)] px-3 py-2 rounded-xl border border-[var(--border-subtle)] shrink-0">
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

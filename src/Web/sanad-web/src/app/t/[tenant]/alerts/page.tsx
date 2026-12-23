"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import {
  AlertTriangle,
  Bell,
  CheckCircle2,
  Crosshair,
  Play,
  Radar,
  ShieldAlert,
} from "lucide-react";
import { SeverityBadge } from "@/components/ui/SanadPrimitives";
import { useSanad } from "@/lib/sanad-store";
import { api } from "@/lib/api";

type SocTab = "incidents" | "playbooks" | "hunt";

interface IncidentRow {
  id: string;
  titleAr: string;
  titleEn: string;
  summaryAr: string;
  source: string;
  severity: "critical" | "high" | "warning" | "secure" | "info";
  mitreTactic: string;
  mitreTechnique: string;
  affectedAsset: string;
  status: "open" | "investigating" | "contained" | "closed";
  assignee: string;
  playbookId: string | null;
  linkedApprovalId: string | null;
  notes: { atUtc: string; actor: string; text: string }[];
  updatedAtUtc: string;
}

interface PlaybookRow {
  id: string;
  code: string;
  nameAr: string;
  nameEn: string;
  mitreTactic: string;
  mitreTechnique: string;
  riskTier: "Low" | "Medium" | "High";
  actionCode: string;
  descriptionAr: string;
  stepsAr: string[];
}

interface IocHitRow {
  id: string;
  indicator: string;
  indicatorType: string;
  severity: "critical" | "high" | "warning" | "secure" | "info";
  mitreTactic: string;
  mitreTechnique: string;
  matchedAsset: string;
  titleAr: string;
  evidenceAr: string;
  recommendedPlaybookId: string;
}

const STATUS_LABELS: Record<IncidentRow["status"], { ar: string; kind: "critical" | "warning" | "info" | "secure" }> = {
  open: { ar: "مفتوح (Open)", kind: "critical" },
  investigating: { ar: "قيد التحقيق (Investigating)", kind: "warning" },
  contained: { ar: "تم الاحتواء (Contained)", kind: "info" },
  closed: { ar: "مغلق وموثّق (Closed)", kind: "secure" },
};

export default function AlertsCenterPage() {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const { lang, refreshFromBackend } = useSanad();

  const [activeTab, setActiveTab] = useState<SocTab>("incidents");
  const [incidents, setIncidents] = useState<IncidentRow[]>([]);
  const [playbooks, setPlaybooks] = useState<PlaybookRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  // Note draft per incident
  const [noteDrafts, setNoteDrafts] = useState<Record<string, string>>({});
  // Playbook target inputs
  const [pbTargets, setPbTargets] = useState<Record<string, string>>({
    "PB-RANSOM-01": "SRV-FILE-01.nile.local",
    "PB-CRED-02": "a.samir",
    "PB-ROGUE-03": "10.10.20.15",
    "PB-FW-04": "FG-100F Policy #14",
  });

  // IOC Threat Hunt state
  const [iocQuery, setIocQuery] = useState("");
  const [huntHits, setHuntHits] = useState<IocHitRow[]>([]);
  const [hunting, setHunting] = useState(false);

  const loadSocData = useCallback(async () => {
    setLoading(true);
    try {
      const data = await api.listSocIncidents(tenantSlug);
      setIncidents(data.incidents);
      setPlaybooks(data.playbooks);
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : "تعذر تحميل بيانات مركز العمليات الأمنية.");
    } finally {
      setLoading(false);
    }
  }, [tenantSlug]);

  useEffect(() => {
    void loadSocData();
  }, [loadSocData]);

  const handleTransition = async (inc: IncidentRow, nextStatus: IncidentRow["status"]) => {
    setErrorBanner(null);
    setStatusBanner(null);
    try {
      const note = (noteDrafts[inc.id] || "").trim();
      await api.updateSocIncident(tenantSlug, inc.id, {
        status: nextStatus,
        note: note || undefined,
      });
      setNoteDrafts((prev) => ({ ...prev, [inc.id]: "" }));
      setStatusBanner(`تم تحديث حالة الحادث ${inc.id} إلى «${STATUS_LABELS[nextStatus].ar}» وتوثيقه في سجل SHA-256.`);
      await loadSocData();
      await refreshFromBackend();
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : "تعذر تحديث حالة الحادث.");
    }
  };

  const handleRunPlaybook = async (playbookId: string, targetAsset: string, incidentId?: string) => {
    setErrorBanner(null);
    setStatusBanner(null);
    try {
      const res = await api.runSocPlaybook(tenantSlug, {
        playbookId,
        targetAsset,
        incidentId,
      });
      setStatusBanner(
        `تم تجهيز خطة الاستجابة (${playbookId}) وإرسال ظرف الموافقة ثلاثي الأقفال (${res.approval.id}) إلى غرفة الموافقات.`
      );
      await loadSocData();
      await refreshFromBackend();
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : "تعذر تشغيل خطة الاستجابة.");
    }
  };

  const handleRunHunt = async (escalateHitId?: string) => {
    setHunting(true);
    setErrorBanner(null);
    setStatusBanner(null);
    try {
      const res = await api.runIocHunt(tenantSlug, {
        indicator: iocQuery.trim(),
        escalateHitId,
      });
      setHuntHits(res.hits);
      if (escalateHitId && res.createdIncident) {
        setStatusBanner("تم تصعيد المؤشر إلى حادث أمني نشط في طابور الـ SOC بنجاح.");
        await loadSocData();
      } else {
        setStatusBanner(`اكتمل المسح الاستباقي: تم رصد ${res.hits.length} مؤشر تهديد مطابق.`);
      }
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : "تعذر تشغيل مسح مؤشرات الاختراق.");
    } finally {
      setHunting(false);
    }
  };

  const openCount = incidents.filter((i) => i.status === "open" || i.status === "investigating").length;
  const containedCount = incidents.filter((i) => i.status === "contained" || i.status === "closed").length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="text-xs font-semibold text-[var(--text-muted)]">
            مساحة العمل / مركز العمليات الأمنية والاستجابة للحوادث (SOC)
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1">
            مركز التنبيهات والاستجابة للحوادث
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-0.5">
            فرز الحوادث الأمنية (Triage)، مسح مؤشرات الاختراق (IOC Threat Hunt)، وتشغيل خطط الاحتواء المحكومة بـ 3 أقفال.
          </p>
        </div>

        <Link
          href={`/t/${tenantSlug}/approvals`}
          className="px-4 py-2.5 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold"
        >
          غرفة الموافقات الثلاثية ←
        </Link>
      </div>

      {/* Live SOC Counters */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="sanad-card p-4">
          <div className="text-xs text-[var(--text-muted)] font-semibold">حوادث مفتوحة / قيد التحقيق</div>
          <div className="font-display text-2xl font-bold text-[var(--critical)] mt-1">{openCount}</div>
        </div>
        <div className="sanad-card p-4">
          <div className="text-xs text-[var(--text-muted)] font-semibold">حوادث تم احتواؤها أو إغلاقها</div>
          <div className="font-display text-2xl font-bold text-[var(--secure)] mt-1">{containedCount}</div>
        </div>
        <div className="sanad-card p-4">
          <div className="text-xs text-[var(--text-muted)] font-semibold">خطط الاستجابة المعتمدة (Playbooks)</div>
          <div className="font-display text-2xl font-bold text-[var(--lapis-600)] mt-1">{playbooks.length}</div>
        </div>
      </div>

      {/* Segmented Tabs in Original Sanad Style */}
      <div className="flex flex-wrap items-center gap-2 border-b border-[var(--border-subtle)] pb-3">
        {[
          { id: "incidents" as const, label: `طابور الحوادث (${incidents.length})`, Icon: Bell },
          { id: "playbooks" as const, label: `خطط الاستجابة (${playbooks.length})`, Icon: ShieldAlert },
          { id: "hunt" as const, label: "مسح مؤشرات الاختراق (IOC Hunt)", Icon: Crosshair },
        ].map((t) => {
          const Icon = t.Icon;
          const active = activeTab === t.id;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => setActiveTab(t.id)}
              className={`inline-flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-bold cursor-pointer transition ${
                active
                  ? "bg-[var(--lapis-600)] text-white"
                  : "bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:border-[var(--lapis-500)]"
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{t.label}</span>
            </button>
          );
        })}
      </div>

      {statusBanner && (
        <div className="p-3.5 rounded-xl bg-[var(--secure-bg)] border border-[var(--secure)]/35 text-xs font-bold text-[var(--secure)] flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{statusBanner}</span>
        </div>
      )}
      {errorBanner && (
        <div className="p-3.5 rounded-xl bg-[var(--critical-bg)] border border-[var(--critical)]/35 text-xs font-bold text-[var(--critical)] flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{errorBanner}</span>
        </div>
      )}

      {/* TAB 1: SOC INCIDENT TRIAGE */}
      {activeTab === "incidents" && (
        <div className="sanad-card divide-y divide-[var(--border-subtle)]">
          {loading ? (
            <div className="p-8 text-center text-xs text-[var(--text-secondary)]">
              جاري تحميل طابور الحوادث الأمنية من قاعدة البيانات…
            </div>
          ) : incidents.length === 0 ? (
            <div className="p-8 text-center text-xs text-[var(--text-secondary)]">
              لا توجد حوادث أمنية مسجّلة حالياً.
            </div>
          ) : (
            incidents.map((inc) => {
              const stMeta = STATUS_LABELS[inc.status];
              return (
                <div key={inc.id} className="p-5 space-y-3.5">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono-tech text-xs font-bold text-[var(--lapis-600)]">
                          {inc.id}
                        </span>
                        <SeverityBadge kind={inc.severity} lang={lang} />
                        <SeverityBadge kind={stMeta.kind} customLabel={stMeta.ar} />
                        <span className="text-[11px] font-mono-tech text-[var(--text-muted)]">
                          MITRE {inc.mitreTechnique} ({inc.mitreTactic}) • {inc.source}
                        </span>
                      </div>
                      <div className="font-bold text-sm">{inc.titleAr}</div>
                      <p className="text-xs text-[var(--text-secondary)]">{inc.summaryAr}</p>
                      <div className="text-[11px] font-mono-tech text-[var(--text-muted)]">
                        الهدف المتأثر: {inc.affectedAsset} • المسؤول: {inc.assignee}
                        {inc.linkedApprovalId ? ` • ظرف الموافقة: ${inc.linkedApprovalId}` : ""}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      {inc.status === "open" && (
                        <button
                          type="button"
                          onClick={() => void handleTransition(inc, "investigating")}
                          className="px-3 py-1.5 rounded-xl border border-[var(--border-strong)] hover:border-[var(--lapis-600)] text-xs font-bold cursor-pointer"
                        >
                          بدء التحقيق
                        </button>
                      )}
                      {(inc.status === "open" || inc.status === "investigating") && (
                        <button
                          type="button"
                          onClick={() => void handleTransition(inc, "contained")}
                          className="px-3 py-1.5 rounded-xl border border-[var(--secure)]/40 bg-[var(--secure-bg)] text-[var(--secure)] text-xs font-bold cursor-pointer"
                        >
                          تأكيد الاحتواء
                        </button>
                      )}
                      {inc.status !== "closed" && (
                        <button
                          type="button"
                          onClick={() => void handleTransition(inc, "closed")}
                          className="px-3 py-1.5 rounded-xl border border-[var(--border-subtle)] text-xs font-bold text-[var(--text-secondary)] cursor-pointer"
                        >
                          إغلاق الحادث
                        </button>
                      )}
                      {inc.playbookId && inc.status !== "closed" && (
                        <button
                          type="button"
                          onClick={() => void handleRunPlaybook(inc.playbookId!, inc.affectedAsset, inc.id)}
                          className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold cursor-pointer"
                        >
                          <Play className="w-3 h-3" />
                          <span>تشغيل خطة {inc.playbookId}</span>
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Investigation Note Box + History */}
                  <div className="flex flex-col sm:flex-row gap-2">
                    <input
                      value={noteDrafts[inc.id] || ""}
                      onChange={(e) =>
                        setNoteDrafts((prev) => ({ ...prev, [inc.id]: e.target.value }))
                      }
                      placeholder="أضف ملاحظة تحقيق جنائي قبل تحديث الحالة…"
                      className="flex-1 px-3 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs outline-none focus:border-[var(--lapis-600)]"
                    />
                    <button
                      type="button"
                      disabled={!(noteDrafts[inc.id] || "").trim()}
                      onClick={() => void handleTransition(inc, inc.status)}
                      className="px-3.5 py-2 rounded-xl border border-[var(--border-strong)] disabled:opacity-40 text-xs font-bold cursor-pointer"
                    >
                      حفظ الملاحظة
                    </button>
                  </div>

                  {inc.notes.length > 0 && (
                    <div className="rounded-xl bg-[var(--bg-subtle)]/60 p-3 space-y-1.5 text-[11px]">
                      {inc.notes.map((n, idx) => (
                        <div key={`${inc.id}-n-${idx}`} className="flex flex-wrap gap-2">
                          <span className="font-bold text-[var(--lapis-600)]">{n.actor}:</span>
                          <span className="text-[var(--text-secondary)]">{n.text}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      )}

      {/* TAB 2: INCIDENT RESPONSE PLAYBOOKS */}
      {activeTab === "playbooks" && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          {playbooks.map((pb) => (
            <div key={pb.id} className="sanad-card p-5 space-y-3.5 flex flex-col justify-between">
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono-tech text-xs font-bold text-[var(--lapis-600)]">
                    {pb.id} • MITRE {pb.mitreTechnique}
                  </span>
                  <SeverityBadge
                    kind={pb.riskTier === "High" ? "critical" : "warning"}
                    customLabel={pb.riskTier === "High" ? "خطورة عالية (بصمتان)" : "خطورة متوسطة"}
                  />
                </div>
                <div className="font-bold text-base">{pb.nameAr}</div>
                <p className="text-xs text-[var(--text-secondary)]">{pb.descriptionAr}</p>
                <div className="rounded-xl bg-[var(--bg-subtle)]/65 p-3 space-y-1 text-xs">
                  {pb.stepsAr.map((st) => (
                    <div key={st}>{st}</div>
                  ))}
                </div>
              </div>

              <div className="space-y-2 pt-2 border-t border-[var(--border-subtle)]">
                <label className="text-[11px] font-bold text-[var(--text-secondary)]">
                  الهدف المستهدف بالتنفيذ (الجهاز / الحساب / القاعدة)
                </label>
                <div className="flex gap-2">
                  <input
                    dir="ltr"
                    value={pbTargets[pb.id] || ""}
                    onChange={(e) =>
                      setPbTargets((prev) => ({ ...prev, [pb.id]: e.target.value }))
                    }
                    className="flex-1 px-3 py-2 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] text-xs font-mono-tech outline-none focus:border-[var(--lapis-600)]"
                  />
                  <button
                    type="button"
                    onClick={() => void handleRunPlaybook(pb.id, pbTargets[pb.id] || "nile.local")}
                    className="px-4 py-2 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold cursor-pointer shrink-0"
                  >
                    إرسال للموافقة
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* TAB 3: DETERMINISTIC IOC THREAT HUNTING */}
      {activeTab === "hunt" && (
        <div className="space-y-4">
          <div className="sanad-card p-5 space-y-3">
            <div className="flex items-center gap-2 font-bold text-sm">
              <Radar className="w-4 h-4 text-[var(--lapis-600)]" />
              <span>مسح استباقي لمؤشرات الاختراق (IOC Threat Hunter)</span>
            </div>
            <p className="text-xs text-[var(--text-secondary)]">
              أدخل عنوان IP أو اسم جهاز أو حساب أو اتركه فارغاً لتشغيل المسح الشامل على الدليل والفايروول والشبكة والباك أب.
            </p>
            <div className="flex flex-wrap gap-2">
              <input
                dir="ltr"
                value={iocQuery}
                onChange={(e) => setIocQuery(e.target.value)}
                placeholder="مثال: 10.10.20.15 أو a.samir أو RDP (أو اتركه فارغاً للمسح الشامل)"
                className="flex-1 min-w-[240px] px-3.5 py-2.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] text-xs font-mono-tech outline-none focus:border-[var(--lapis-600)]"
              />
              <button
                type="button"
                disabled={hunting}
                onClick={() => void handleRunHunt()}
                className="px-5 py-2.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] disabled:opacity-50 text-white text-xs font-bold cursor-pointer"
              >
                {hunting ? "جاري المسح…" : "تشغيل مسح IOC الآن"}
              </button>
            </div>
          </div>

          {huntHits.length > 0 && (
            <div className="sanad-card divide-y divide-[var(--border-subtle)]">
              {huntHits.map((hit) => (
                <div
                  key={hit.id}
                  className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge kind={hit.severity} lang={lang} />
                      <span className="font-mono-tech text-xs font-bold text-[var(--lapis-600)]">
                        {hit.indicatorType}: {hit.indicator}
                      </span>
                      <span className="text-[11px] font-mono-tech text-[var(--text-muted)]">
                        MITRE {hit.mitreTechnique}
                      </span>
                    </div>
                    <div className="font-bold text-sm">{hit.titleAr}</div>
                    <div className="text-xs text-[var(--text-secondary)]">
                      {hit.matchedAsset} — {hit.evidenceAr}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleRunHunt(hit.id)}
                    className="px-3.5 py-2 rounded-xl border border-[var(--lapis-600)] text-[var(--lapis-600)] hover:bg-[var(--lapis-50)] text-xs font-bold shrink-0 cursor-pointer"
                  >
                    تصعيد كحادث SOC ←
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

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
import { localizePersonName, localizeText } from "@/lib/i18n";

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

const STATUS_LABELS: Record<
  IncidentRow["status"],
  { ar: string; en: string; kind: "critical" | "warning" | "info" | "secure" }
> = {
  open: { ar: "مفتوح (Open)", en: "Open", kind: "critical" },
  investigating: { ar: "قيد التحقيق (Investigating)", en: "Investigating", kind: "warning" },
  contained: { ar: "تم الاحتواء (Contained)", en: "Contained", kind: "info" },
  closed: { ar: "مغلق وموثّق (Closed)", en: "Closed & Verified", kind: "secure" },
};

export default function AlertsCenterPage() {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const { lang, refreshFromBackend } = useSanad();
  const isAr = lang === "ar";

  const [activeTab, setActiveTab] = useState<SocTab>("incidents");
  const [incidents, setIncidents] = useState<IncidentRow[]>([]);
  const [playbooks, setPlaybooks] = useState<PlaybookRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const [noteDrafts, setNoteDrafts] = useState<Record<string, string>>({});
  const [pbTargets, setPbTargets] = useState<Record<string, string>>({
    "PB-RANSOM-01": "SRV-FILE-01.nile.local",
    "PB-CRED-02": "a.samir",
    "PB-ROGUE-03": "10.10.20.15",
    "PB-FW-04": "FG-100F Policy #14",
  });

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
      setErrorBanner(
        err instanceof Error
          ? err.message
          : isAr
          ? "تعذر تحميل بيانات مركز العمليات الأمنية."
          : "Unable to load SOC incident data."
      );
    } finally {
      setLoading(false);
    }
  }, [tenantSlug, isAr]);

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
      setStatusBanner(
        isAr
          ? `تم تحديث حالة الحادث ${inc.id} إلى «${STATUS_LABELS[nextStatus].ar}» وتوثيقه في سجل SHA-256.`
          : `Updated incident ${inc.id} to "${STATUS_LABELS[nextStatus].en}" and recorded it in the SHA-256 ledger.`
      );
      await loadSocData();
      await refreshFromBackend();
    } catch (err) {
      setErrorBanner(
        err instanceof Error
          ? err.message
          : isAr ? "تعذر تحديث حالة الحادث." : "Unable to update incident status."
      );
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
        isAr
          ? `تم تجهيز خطة الاستجابة (${playbookId}) وإرسال ظرف الموافقة ثلاثي الأقفال (${res.approval.id}) إلى غرفة الموافقات.`
          : `Prepared response playbook (${playbookId}) and dispatched 3-lock approval envelope (${res.approval.id}) to the Approval Room.`
      );
      await loadSocData();
      await refreshFromBackend();
    } catch (err) {
      setErrorBanner(
        err instanceof Error
          ? err.message
          : isAr ? "تعذر تشغيل خطة الاستجابة." : "Unable to stage playbook execution."
      );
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
        setStatusBanner(
          isAr
            ? "تم تصعيد المؤشر إلى حادث أمني نشط في طابور الـ SOC بنجاح."
            : "Escalated IOC hit into an active SOC incident."
        );
        await loadSocData();
      } else {
        setStatusBanner(
          isAr
            ? `اكتمل المسح الاستباقي: تم رصد ${res.hits.length} مؤشر تهديد مطابق.`
            : `Proactive hunt completed: Found ${res.hits.length} matching threat indicators.`
        );
      }
    } catch (err) {
      setErrorBanner(
        err instanceof Error
          ? err.message
          : isAr ? "تعذر تشغيل مسح مؤشرات الاختراق." : "Unable to execute IOC threat hunt."
      );
    } finally {
      setHunting(false);
    }
  };

  const openCount = incidents.filter((i) => i.status === "open" || i.status === "investigating").length;
  const containedCount = incidents.filter((i) => i.status === "contained" || i.status === "closed").length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="min-w-0">
          <div className="text-xs font-semibold text-[var(--text-muted)]">
            {isAr
              ? "مساحة العمل / مركز العمليات الأمنية والاستجابة للحوادث (SOC)"
              : "Workspace / Security Operations & Incident Response (SOC)"}
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1">
            {isAr ? "مركز التنبيهات والاستجابة للحوادث" : "Alerts & Incident Response Center"}
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-0.5">
            {isAr
              ? "فرز الحوادث الأمنية (Triage)، مسح مؤشرات الاختراق (IOC Threat Hunt)، وتشغيل خطط الاحتواء المحكومة بـ 3 أقفال."
              : "Triage live security incidents, run deterministic IOC threat hunts, and execute containment playbooks protected by 3 cryptographic locks."}
          </p>
        </div>

        <Link
          href={`/t/${tenantSlug}/approvals`}
          className="px-4 py-2.5 min-h-[42px] inline-flex items-center rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold"
        >
          {isAr ? "غرفة الموافقات الثلاثية ←" : "3-Lock Approval Room ->"}
        </Link>
      </div>

      {/* Live SOC Counters */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="sanad-card p-4">
          <div className="text-xs text-[var(--text-muted)] font-semibold">
            {isAr ? "حوادث مفتوحة / قيد التحقيق" : "Open / Investigating Incidents"}
          </div>
          <div className="font-display text-2xl font-bold text-[var(--critical)] mt-1 tabular-nums">
            {openCount}
          </div>
        </div>
        <div className="sanad-card p-4">
          <div className="text-xs text-[var(--text-muted)] font-semibold">
            {isAr ? "حوادث تم احتواؤها أو إغلاقها" : "Contained / Closed Incidents"}
          </div>
          <div className="font-display text-2xl font-bold text-[var(--secure)] mt-1 tabular-nums">
            {containedCount}
          </div>
        </div>
        <div className="sanad-card p-4">
          <div className="text-xs text-[var(--text-muted)] font-semibold">
            {isAr ? "خطط الاستجابة المعتمدة (Playbooks)" : "Approved Response Playbooks"}
          </div>
          <div className="font-display text-2xl font-bold text-[var(--lapis-600)] mt-1 tabular-nums">
            {playbooks.length}
          </div>
        </div>
      </div>

      {/* Segmented Tabs */}
      <div className="flex flex-wrap items-center gap-2 border-b border-[var(--border-subtle)] pb-3">
        {[
          {
            id: "incidents" as const,
            label: isAr ? `طابور الحوادث (${incidents.length})` : `Incident Queue (${incidents.length})`,
            Icon: Bell,
          },
          {
            id: "playbooks" as const,
            label: isAr ? `خطط الاستجابة (${playbooks.length})` : `Playbooks (${playbooks.length})`,
            Icon: ShieldAlert,
          },
          {
            id: "hunt" as const,
            label: isAr ? "مسح مؤشرات الاختراق (IOC Hunt)" : "IOC Threat Hunt",
            Icon: Crosshair,
          },
        ].map((item) => {
          const Icon = item.Icon;
          const active = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setActiveTab(item.id)}
              className={`inline-flex items-center gap-2 px-4 py-2 min-h-[40px] rounded-xl text-xs font-bold cursor-pointer transition ${
                active
                  ? "bg-[var(--lapis-600)] text-white"
                  : "bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:border-[var(--lapis-500)]"
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{item.label}</span>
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
              {isAr
                ? "جاري تحميل طابور الحوادث الأمنية من قاعدة البيانات…"
                : "Loading SOC incident queue from server…"}
            </div>
          ) : incidents.length === 0 ? (
            <div className="p-8 text-center text-xs text-[var(--text-secondary)]">
              {isAr ? "لا توجد حوادث أمنية مسجّلة حالياً." : "No active security incidents logged."}
            </div>
          ) : (
            incidents.map((inc) => {
              const stMeta = STATUS_LABELS[inc.status];
              return (
                <div key={inc.id} className="p-4 sm:p-5 space-y-3.5">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono-tech text-xs font-bold text-[var(--lapis-600)]">
                          {inc.id}
                        </span>
                        <SeverityBadge kind={inc.severity} lang={lang} />
                        <SeverityBadge
                          kind={stMeta.kind}
                          lang={lang}
                          customLabel={isAr ? stMeta.ar : stMeta.en}
                        />
                        <span className="text-[11px] font-mono-tech text-[var(--text-muted)]">
                          MITRE {inc.mitreTechnique} ({inc.mitreTactic}) • {inc.source}
                        </span>
                      </div>
                      <div className="font-bold text-sm">
                        {isAr ? inc.titleAr : inc.titleEn || localizeText(lang, inc.titleAr)}
                      </div>
                      <p className="text-xs text-[var(--text-secondary)]">
                        {localizeText(lang, inc.summaryAr)}
                      </p>
                      <div className="text-[11px] font-mono-tech text-[var(--text-muted)] break-all">
                        {isAr ? "الهدف المتأثر:" : "Affected Asset:"} {inc.affectedAsset} •{" "}
                        {isAr ? "المسؤول:" : "Assignee:"} {localizePersonName(lang, inc.assignee)}
                        {inc.linkedApprovalId
                          ? isAr
                            ? ` • ظرف الموافقة: ${inc.linkedApprovalId}`
                            : ` • Approval Envelope: ${inc.linkedApprovalId}`
                          : ""}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      {inc.status === "open" && (
                        <button
                          type="button"
                          onClick={() => void handleTransition(inc, "investigating")}
                          className="px-3 py-1.5 min-h-[36px] rounded-xl border border-[var(--border-strong)] hover:border-[var(--lapis-600)] text-xs font-bold cursor-pointer"
                        >
                          {isAr ? "بدء التحقيق" : "Investigate"}
                        </button>
                      )}
                      {(inc.status === "open" || inc.status === "investigating") && (
                        <button
                          type="button"
                          onClick={() => void handleTransition(inc, "contained")}
                          className="px-3 py-1.5 min-h-[36px] rounded-xl border border-[var(--secure)]/40 bg-[var(--secure-bg)] text-[var(--secure)] text-xs font-bold cursor-pointer"
                        >
                          {isAr ? "تأكيد الاحتواء" : "Mark Contained"}
                        </button>
                      )}
                      {inc.status !== "closed" && (
                        <button
                          type="button"
                          onClick={() => void handleTransition(inc, "closed")}
                          className="px-3 py-1.5 min-h-[36px] rounded-xl border border-[var(--border-subtle)] text-xs font-bold text-[var(--text-secondary)] cursor-pointer"
                        >
                          {isAr ? "إغلاق الحادث" : "Close Incident"}
                        </button>
                      )}
                      {inc.playbookId && inc.status !== "closed" && (
                        <button
                          type="button"
                          onClick={() => void handleRunPlaybook(inc.playbookId!, inc.affectedAsset, inc.id)}
                          className="inline-flex items-center gap-1.5 px-3.5 py-1.5 min-h-[36px] rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold cursor-pointer"
                        >
                          <Play className="w-3 h-3" />
                          <span>
                            {isAr ? `تشغيل خطة ${inc.playbookId}` : `Run ${inc.playbookId}`}
                          </span>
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
                      placeholder={
                        isAr
                          ? "أضف ملاحظة تحقيق جنائي قبل تحديث الحالة…"
                          : "Add forensic triage note before updating status…"
                      }
                      className="flex-1 px-3 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs outline-none focus:border-[var(--lapis-600)]"
                    />
                    <button
                      type="button"
                      disabled={!(noteDrafts[inc.id] || "").trim()}
                      onClick={() => void handleTransition(inc, inc.status)}
                      className="px-3.5 py-2.5 min-h-[40px] rounded-xl border border-[var(--border-strong)] disabled:opacity-40 text-xs font-bold cursor-pointer"
                    >
                      {isAr ? "حفظ الملاحظة" : "Save Note"}
                    </button>
                  </div>

                  {inc.notes.length > 0 && (
                    <div className="rounded-xl bg-[var(--bg-subtle)]/60 p-3 space-y-1.5 text-[11px]">
                      {inc.notes.map((n, idx) => (
                        <div key={`${inc.id}-n-${idx}`} className="flex flex-wrap gap-2">
                          <span className="font-bold text-[var(--lapis-600)]">
                            {localizePersonName(lang, n.actor)}:
                          </span>
                          <span className="text-[var(--text-secondary)]">
                            {localizeText(lang, n.text)}
                          </span>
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
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono-tech text-xs font-bold text-[var(--lapis-600)]">
                    {pb.id} • MITRE {pb.mitreTechnique}
                  </span>
                  <SeverityBadge
                    kind={pb.riskTier === "High" ? "critical" : "warning"}
                    lang={lang}
                    customLabel={
                      pb.riskTier === "High"
                        ? isAr ? "خطورة عالية (بصمتان)" : "High Risk (2 Passkeys)"
                        : isAr ? "خطورة متوسطة" : "Medium Risk"
                    }
                  />
                </div>
                <div className="font-bold text-base">
                  {isAr ? pb.nameAr : pb.nameEn || localizeText(lang, pb.nameAr)}
                </div>
                <p className="text-xs text-[var(--text-secondary)]">
                  {localizeText(lang, pb.descriptionAr)}
                </p>
                <div className="rounded-xl bg-[var(--bg-subtle)]/65 p-3 space-y-1 text-xs">
                  {pb.stepsAr.map((st, idx) => (
                    <div key={`${pb.id}-st-${idx}`}>{localizeText(lang, st)}</div>
                  ))}
                </div>
              </div>

              <div className="space-y-2 pt-2 border-t border-[var(--border-subtle)]">
                <label className="text-[11px] font-bold text-[var(--text-secondary)]">
                  {isAr
                    ? "الهدف المستهدف بالتنفيذ (الجهاز / الحساب / القاعدة)"
                    : "Execution Target (Host / Account / Policy)"}
                </label>
                <div className="flex flex-col sm:flex-row gap-2">
                  <input
                    dir="ltr"
                    value={pbTargets[pb.id] || ""}
                    onChange={(e) =>
                      setPbTargets((prev) => ({ ...prev, [pb.id]: e.target.value }))
                    }
                    className="flex-1 px-3 py-2.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] text-xs font-mono-tech outline-none focus:border-[var(--lapis-600)]"
                  />
                  <button
                    type="button"
                    onClick={() => void handleRunPlaybook(pb.id, pbTargets[pb.id] || "nile.local")}
                    className="px-4 py-2.5 min-h-[40px] rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold cursor-pointer shrink-0"
                  >
                    {isAr ? "إرسال للموافقة" : "Send for Approval"}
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
              <span>
                {isAr
                  ? "مسح استباقي لمؤشرات الاختراق (IOC Threat Hunter)"
                  : "Proactive IOC Threat Hunter"}
              </span>
            </div>
            <p className="text-xs text-[var(--text-secondary)]">
              {isAr
                ? "أدخل عنوان IP أو اسم جهاز أو حساب أو اتركه فارغاً لتشغيل المسح الشامل على الدليل والفايروول والشبكة والباك أب."
                : "Enter an IP address, hostname, or account — or leave blank to run a full sweep across Active Directory, Firewalls, LAN, and Backups."}
            </p>
            <div className="flex flex-wrap gap-2">
              <input
                dir="ltr"
                value={iocQuery}
                onChange={(e) => setIocQuery(e.target.value)}
                placeholder={
                  isAr
                    ? "مثال: 10.10.20.15 أو a.samir أو RDP (أو اتركه فارغاً للمسح الشامل)"
                    : "e.g. 10.10.20.15, a.samir, or RDP (leave blank for full sweep)"
                }
                className="flex-1 min-w-[220px] px-3.5 py-2.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] text-xs font-mono-tech outline-none focus:border-[var(--lapis-600)]"
              />
              <button
                type="button"
                disabled={hunting}
                onClick={() => void handleRunHunt()}
                className="px-5 py-2.5 min-h-[42px] rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] disabled:opacity-50 text-white text-xs font-bold cursor-pointer"
              >
                {hunting
                  ? isAr ? "جاري المسح…" : "Hunting…"
                  : isAr ? "تشغيل مسح IOC الآن" : "Run IOC Hunt"}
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
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge kind={hit.severity} lang={lang} />
                      <span className="font-mono-tech text-xs font-bold text-[var(--lapis-600)]">
                        {hit.indicatorType}: {hit.indicator}
                      </span>
                      <span className="text-[11px] font-mono-tech text-[var(--text-muted)]">
                        MITRE {hit.mitreTechnique}
                      </span>
                    </div>
                    <div className="font-bold text-sm">
                      {localizeText(lang, hit.titleAr)}
                    </div>
                    <div className="text-xs text-[var(--text-secondary)]">
                      {hit.matchedAsset} — {localizeText(lang, hit.evidenceAr)}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleRunHunt(hit.id)}
                    className="px-3.5 py-2 min-h-[40px] rounded-xl border border-[var(--lapis-600)] text-[var(--lapis-600)] hover:bg-[var(--lapis-50)] text-xs font-bold shrink-0 cursor-pointer"
                  >
                    {isAr ? "تصعيد كحادث SOC ←" : "Escalate to SOC ->"}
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

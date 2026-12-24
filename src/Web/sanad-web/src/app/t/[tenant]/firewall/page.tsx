"use client";

import React, { useState } from "react";
import { useParams, useRouter } from "next/navigation";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileText,
  Flame,
  GitCompare,
  Plus,
  Search,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import {
  CenterModal,
  SanadSelect,
  SeverityBadge,
} from "@/components/ui/SanadPrimitives";
import { FirewallVendorType, useSanad } from "@/lib/sanad-store";
import { api } from "@/lib/api";
import { analyzeFirewallAnomalies } from "@/lib/engines";
import { containsUnsafePayload, isSafeManagementIpv4, neutralizeCsvCell } from "@/lib/security";
import { localizeSite, localizeText } from "@/lib/i18n";

function safeCsvCell(val: string | number): string {
  return neutralizeCsvCell(val);
}

const VENDOR_CATALOG: { id: FirewallVendorType; label: string; sampleModel: string; sampleFw: string }[] = [
  { id: "FortiGate", label: "Fortinet FortiGate", sampleModel: "FortiGate 100F", sampleFw: "FortiOS v7.4.6" },
  { id: "Sophos", label: "Sophos XGS", sampleModel: "Sophos XGS 2100", sampleFw: "SFOS 20.0 MR2" },
  { id: "CiscoASA", label: "Cisco ASA / FTD", sampleModel: "Cisco ASA 5516-X", sampleFw: "ASA 9.18(4)" },
  { id: "MikroTik", label: "MikroTik RouterOS", sampleModel: "CCR2004-16G-2S+", sampleFw: "RouterOS v7.16" },
  { id: "pfSense", label: "Netgate pfSense", sampleModel: "Netgate 6100", sampleFw: "pfSense Plus 24.03" },
  { id: "PaloAlto", label: "Palo Alto NGFW", sampleModel: "PA-440", sampleFw: "PAN-OS 11.1" },
];

export default function MultiVendorFirewallPage() {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const router = useRouter();

  const {
    lang,
    firewalls,
    addFirewallDevice,
    removeFirewallDevice,
    createRemediationApproval,
  } = useSanad();
  const isAr = lang === "ar";

  const [selectedFwId, setSelectedFwId] = useState<string>(
    firewalls[0]?.id ?? "FW-CAIRO-FG"
  );
  const [tab, setTab] = useState<"rules" | "backups" | "logs">("rules");
  const [ruleFilter, setRuleFilter] = useState<"ALL" | "ISSUES">("ALL");
  const [logLevelFilter, setLogLevelFilter] = useState<string>("ALL");
  const [logSearch, setLogSearch] = useState("");

  const [addModalOpen, setAddModalOpen] = useState(false);
  const [newVendor, setNewVendor] = useState<FirewallVendorType>("FortiGate");
  const [newModel, setNewModel] = useState("FortiGate 60F");
  const [newMgmtIp, setNewMgmtIp] = useState("10.10.20.254");
  const [newFirmware, setNewFirmware] = useState("FortiOS v7.4.6");
  const [newSite, setNewSite] = useState<"القاهرة" | "الإسكندرية">("القاهرة");
  const [newApiToken, setNewApiToken] = useState("");
  const [modalError, setModalError] = useState<string | null>(null);
  const [toastMsg, setToastMsg] = useState<string | null>(null);

  const fw = firewalls.find((x) => x.id === selectedFwId) ?? firewalls[0];

  const fiveTupleAnomalies = analyzeFirewallAnomalies(
    fw.rules.map((r) => ({
      id: r.id,
      name: r.name,
      srcZone: r.srcZone,
      dstZone: r.dstZone,
      srcAddr: r.srcAddr,
      dstAddr: r.dstAddr,
      service: r.service,
      action: r.action,
      enabled: true,
      utmEnabled: r.utmEnabled,
      loggingEnabled: true,
      hitCount24h: r.hitCount24h,
    }))
  );

  const filteredRules = fw.rules.filter((r) =>
    ruleFilter === "ALL" ? true : r.issueTag && r.issueTag !== "CLEAN"
  );

  const filteredLogs = fw.logs.filter((l) => {
    if (logLevelFilter !== "ALL" && l.level !== logLevelFilter) return false;
    if (logSearch.trim()) {
      const q = logSearch.toLowerCase();
      return (
        l.srcIp.includes(q) ||
        l.dstIp.includes(q) ||
        l.msg.toLowerCase().includes(q) ||
        String(l.dstPort).includes(q)
      );
    }
    return true;
  });

  const downloadFirewallLogs = (format: "log" | "csv") => {
    let content = "";
    if (format === "log") {
      content = filteredLogs
        .map(
          (e) =>
            `date=${e.timestampUtc.slice(0, 10)} time=${e.timestampUtc.slice(
              11,
              19
            )} devname="${fw.model}" vendor="${fw.vendor}" level="${
              e.level
            }" action="${e.action}" policyid=${e.policyId} srcip=${
              e.srcIp
            } dstip=${e.dstIp} dstport=${e.dstPort} msg="${e.msg.replace(
              /"/g,
              "'"
            )}"`
        )
        .join("\n");
    } else {
      const header =
        "TimestampUtc,Vendor,Model,Level,Action,PolicyId,SrcIp,DstIp,DstPort,Message";
      const rows = filteredLogs.map((e) =>
        [
          safeCsvCell(e.timestampUtc),
          safeCsvCell(fw.vendor),
          safeCsvCell(fw.model),
          safeCsvCell(e.level),
          safeCsvCell(e.action),
          safeCsvCell(e.policyId),
          safeCsvCell(e.srcIp),
          safeCsvCell(e.dstIp),
          safeCsvCell(e.dstPort),
          safeCsvCell(e.msg),
        ].join(",")
      );
      content = [header, ...rows].join("\n");
    }

    const blob = new Blob([content], {
      type:
        format === "csv"
          ? "text/csv;charset=utf-8"
          : "text/plain;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `sanad-${fw.vendor.toLowerCase()}-logs.${format}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Header + Add Firewall Appliance Button */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="min-w-0">
          <h1 className="font-display text-2xl sm:text-3xl font-bold">
            {isAr ? "جدران الحماية (Firewalls)" : "Multi-Vendor Firewalls"}
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-0.5">
            {isAr
              ? "أضف واختر أجهزة الفايروول الموجودة في شركتك، وافحص القواعد ونسخ الإعدادات وملفات السجل."
              : "Connect and inspect your perimeter firewall appliances, audit 5-tuple rules, review redacted config diffs, and export syslogs."}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setAddModalOpen(true)}
            className="inline-flex items-center gap-1.5 px-4 py-2.5 min-h-[42px] rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold shadow-xs transition cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            <span>{isAr ? "إضافة جهاز فايروول" : "Add Firewall Appliance"}</span>
          </button>
          <button
            type="button"
            onClick={() => downloadFirewallLogs("log")}
            className="inline-flex items-center gap-1.5 px-3.5 py-2.5 min-h-[42px] rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:border-[var(--lapis-600)] text-xs font-bold transition cursor-pointer"
          >
            <Download className="w-4 h-4 text-[var(--lapis-600)]" />
            <span>.log</span>
          </button>
          <button
            type="button"
            onClick={() => downloadFirewallLogs("csv")}
            className="inline-flex items-center gap-1.5 px-3.5 py-2.5 min-h-[42px] rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:border-[var(--lapis-600)] text-xs font-bold transition cursor-pointer"
          >
            <FileText className="w-4 h-4 text-[var(--lapis-600)]" />
            <span>CSV</span>
          </button>
        </div>
      </div>

      {toastMsg && (
        <div className="p-3.5 rounded-xl bg-[var(--secure-bg)] border border-[var(--secure)]/35 text-[var(--secure)] text-xs font-bold flex items-center gap-2 animate-fade-up">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{toastMsg}</span>
        </div>
      )}

      {/* Interactive Device Picker Cards (+ Add Card) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {firewalls.map((device) => {
          const active = device.id === fw.id;
          const issues = device.rules.filter(
            (r) => r.issueTag && r.issueTag !== "CLEAN"
          ).length;
          return (
            <div
              key={device.id}
              onClick={() => setSelectedFwId(device.id)}
              className={`text-start p-4 rounded-2xl border transition cursor-pointer space-y-2.5 relative group ${
                active
                  ? "bg-[var(--lapis-50)] border-2 border-[var(--lapis-600)] shadow-sm"
                  : "bg-[var(--bg-surface)] border-[var(--border-subtle)] hover:border-[var(--lapis-500)]"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono-tech text-[11px] font-bold px-2.5 py-0.5 rounded-md bg-[var(--bg-surface)] border border-[var(--border-subtle)]">
                  {device.vendor}
                </span>
                <div className="flex items-center gap-1.5">
                  {issues > 0 ? (
                    <SeverityBadge
                      kind="critical"
                      lang={lang}
                      customLabel={isAr ? `${issues} خطر` : `${issues} Risk${issues > 1 ? "s" : ""}`}
                    />
                  ) : (
                    <SeverityBadge
                      kind="secure"
                      lang={lang}
                      customLabel={isAr ? "سليم" : "Healthy"}
                    />
                  )}
                  {firewalls.length > 1 && device.id.startsWith("FW-USR-") && (
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        removeFirewallDevice(device.id);
                        setSelectedFwId(firewalls[0].id);
                      }}
                      className="p-1 rounded-md hover:bg-[var(--critical-bg)] text-[var(--text-muted)] hover:text-[var(--critical)] cursor-pointer"
                      title={isAr ? "إزالة الجهاز" : "Remove appliance"}
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </div>
              <div className="font-bold text-sm sm:text-base">{device.model}</div>
              <div className="text-xs text-[var(--text-secondary)]">
                {isAr ? `فرع ${device.site}` : localizeSite(lang, device.site)} •{" "}
                <span className="font-mono-tech">{device.mgmtIp ?? device.firmware}</span>
              </div>
            </div>
          );
        })}

        {/* Quick Add Appliance Tile */}
        <button
          type="button"
          onClick={() => setAddModalOpen(true)}
          className="p-4 rounded-2xl border-2 border-dashed border-[var(--border-strong)] hover:border-[var(--lapis-600)] hover:bg-[var(--lapis-50)]/45 transition flex flex-col items-center justify-center gap-2 text-[var(--text-secondary)] hover:text-[var(--lapis-600)] cursor-pointer min-h-[120px]"
        >
          <div className="w-9 h-9 rounded-xl bg-[var(--bg-subtle)] flex items-center justify-center">
            <Plus className="w-5 h-5" />
          </div>
          <span className="text-xs font-bold">
            {isAr ? "ربط فايروول جديد" : "Connect New Firewall"}
          </span>
        </button>
      </div>

      {fw.cveAdvisory && (
        <div className="p-3.5 rounded-xl bg-[var(--warning-bg)] border border-[var(--warning)]/35 text-xs font-bold flex items-center gap-2.5">
          <AlertTriangle className="w-4 h-4 text-[var(--warning)] shrink-0" />
          <span>{localizeText(lang, fw.cveAdvisory)}</span>
        </div>
      )}

      {fiveTupleAnomalies.length > 0 && (
        <div className="p-3.5 rounded-xl bg-[var(--critical-bg)]/60 border border-[var(--critical)]/30 text-xs flex flex-wrap items-center justify-between gap-2">
          <span className="font-bold text-[var(--critical)]">
            {isAr
              ? `محرك تحليل القواعد (5-Tuple Solver): تم رصد ${fiveTupleAnomalies.length} تعارض/ثغرة فعلية (${fiveTupleAnomalies.map((a) => a.kind).join(" • ")})`
              : `5-Tuple Policy Solver: Detected ${fiveTupleAnomalies.length} active rule anomalies (${fiveTupleAnomalies.map((a) => a.kind).join(" • ")})`}
          </span>
          <span className="text-[11px] text-[var(--text-secondary)]">
            {isAr
              ? "فحص تلقائي للـ Shadowed Rules والـ Any-Any وغياب الـ IPS"
              : "Automated check for Shadowed Rules, Any-Any permits, and missing IPS"}
          </span>
        </div>
      )}

      {/* Clean Segmented Sub-Tabs */}
      <div className="inline-flex flex-wrap items-center gap-1.5 p-1.5 rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] shadow-xs">
        {[
          {
            id: "rules" as const,
            label: isAr ? `القواعد (${fw.rules.length})` : `Rules (${fw.rules.length})`,
          },
          {
            id: "backups" as const,
            label: isAr
              ? `نسخ الإعدادات (${fw.configSnapshots.length})`
              : `Config Backups (${fw.configSnapshots.length})`,
          },
          {
            id: "logs" as const,
            label: isAr
              ? `السجلات Syslog (${fw.logs.length})`
              : `Syslog Stream (${fw.logs.length})`,
          },
        ].map((item) => (
          <button
            key={item.id}
            type="button"
            onClick={() => setTab(item.id)}
            className={`px-4 py-2 min-h-[38px] rounded-xl text-xs font-bold transition cursor-pointer ${
              tab === item.id
                ? "bg-[var(--lapis-600)] text-white shadow-xs"
                : "text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
            }`}
          >
            {item.label}
          </button>
        ))}
      </div>

      {/* TAB 1: RULES */}
      {tab === "rules" && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setRuleFilter("ALL")}
                className={`px-3 py-1.5 min-h-[36px] rounded-lg text-xs font-bold cursor-pointer ${
                  ruleFilter === "ALL"
                    ? "bg-[var(--lapis-100)] text-[var(--lapis-600)]"
                    : "bg-[var(--bg-surface)] border border-[var(--border-subtle)]"
                }`}
              >
                {isAr ? `كل القواعد (${fw.rules.length})` : `All Rules (${fw.rules.length})`}
              </button>
              <button
                type="button"
                onClick={() => setRuleFilter("ISSUES")}
                className={`px-3 py-1.5 min-h-[36px] rounded-lg text-xs font-bold cursor-pointer ${
                  ruleFilter === "ISSUES"
                    ? "bg-[var(--critical-bg)] text-[var(--critical)]"
                    : "bg-[var(--bg-surface)] border border-[var(--border-subtle)]"
                }`}
              >
                {isAr ? "القواعد الخطرة فقط" : "Risky Rules Only"}
              </button>
            </div>
            <span className="text-xs text-[var(--text-muted)]">
              {localizeText(lang, fw.wanStatus)}
            </span>
          </div>

          <div className="sanad-card overflow-x-auto">
            <table className="w-full min-w-[680px] text-start text-xs">
              <thead className="bg-[var(--bg-subtle)]/75 text-[var(--text-secondary)]">
                <tr>
                  <th className="p-3.5 text-start">{isAr ? "القاعدة" : "Rule"}</th>
                  <th className="p-3.5 text-start">
                    {isAr ? "المصدر ← الوجهة" : "Source -> Destination"}
                  </th>
                  <th className="p-3.5 text-start">{isAr ? "الخدمة" : "Service"}</th>
                  <th className="p-3.5 text-start">{isAr ? "فحص IPS" : "IPS Inspection"}</th>
                  <th className="p-3.5 text-start">{isAr ? "الحالة" : "Status"}</th>
                  <th className="p-3.5 text-end">{isAr ? "إجراء" : "Action"}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {filteredRules.map((r) => (
                  <tr key={r.id} className="hover:bg-[var(--bg-subtle)]/35">
                    <td className="p-3.5 font-mono-tech font-bold">
                      #{r.id} • {r.name}
                    </td>
                    <td className="p-3.5 font-mono-tech text-[11px]">
                      {r.srcZone} ({r.srcAddr}) → {r.dstZone} ({r.dstAddr})
                    </td>
                    <td className="p-3.5 font-mono-tech font-bold">{r.service}</td>
                    <td className="p-3.5 font-bold">
                      {r.utmEnabled ? (
                        <span className="text-[var(--secure)]">
                          {isAr ? "مفعّل ✓" : "Enabled ✓"}
                        </span>
                      ) : (
                        <span className="text-[var(--critical)]">
                          {isAr ? "معطّل" : "Disabled"}
                        </span>
                      )}
                    </td>
                    <td className="p-3.5">
                      {r.issueTag === "ANY_ANY" ? (
                        <SeverityBadge kind="critical" lang={lang} customLabel="Any-Any" />
                      ) : r.issueTag === "WAN_TO_LAN_OPEN" ? (
                        <SeverityBadge
                          kind="critical"
                          lang={lang}
                          customLabel={isAr ? "RDP مكشوف" : "Exposed RDP"}
                        />
                      ) : r.issueTag === "NO_UTM" ? (
                        <SeverityBadge
                          kind="warning"
                          lang={lang}
                          customLabel={isAr ? "بدون IPS" : "No IPS"}
                        />
                      ) : (
                        <SeverityBadge
                          kind="secure"
                          lang={lang}
                          customLabel={isAr ? "سليمة" : "Clean"}
                        />
                      )}
                    </td>
                    <td className="p-3.5 text-end">
                      {r.issueTag && r.issueTag !== "CLEAN" ? (
                        <button
                          type="button"
                          onClick={() => {
                            createRemediationApproval("FND-03");
                            router.push(`/t/${tenantSlug}/approvals`);
                          }}
                          className="px-3 py-1.5 min-h-[34px] rounded-lg bg-[var(--lapis-600)] text-white text-xs font-bold cursor-pointer"
                        >
                          {isAr ? "تعطيل بالبصمة" : "Disable w/ Passkey"}
                        </button>
                      ) : (
                        <span className="text-[var(--text-muted)]">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 2: BACKUPS */}
      {tab === "backups" && (
        <div className="space-y-4">
          {fw.configSnapshots.map((snap) => (
            <div key={snap.version} className="sanad-card p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-bold text-sm">
                  <GitCompare className="w-4 h-4 text-[var(--lapis-600)]" />
                  <span>{localizeText(lang, snap.version)}</span>
                </div>
                <span className="inline-flex items-center gap-1.5 text-xs font-bold text-[var(--secure)]">
                  <ShieldCheck className="w-4 h-4" />
                  {isAr
                    ? "الأسرار وكلمات المرور محجوبة تلقائياً"
                    : "Secrets & passwords redacted automatically"}
                </span>
              </div>
              <div
                className="rounded-xl bg-[#0F1534] text-[#E4E7F5] p-4 font-mono-tech text-xs space-y-1 overflow-x-auto"
                dir="ltr"
              >
                {snap.diffLines.map((ln, idx) => (
                  <div
                    key={idx}
                    className={
                      ln.type === "add"
                        ? "bg-[#1A9E6F]/20 text-[#86F5C8] px-2 py-0.5 rounded"
                        : ln.type === "del"
                        ? "bg-[#C81E4A]/25 text-[#FFB494] px-2 py-0.5 rounded"
                        : "text-[#C7CBE2] px-2"
                    }
                  >
                    {ln.type === "add" ? "+ " : ln.type === "del" ? "- " : "  "}
                    {ln.text}
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* TAB 3: SYSLOGS */}
      {tab === "logs" && (
        <div className="space-y-4">
          <div className="sanad-card p-4 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1.5">
              {["ALL", "critical", "warning", "notice", "info"].map((lvl) => (
                <button
                  key={lvl}
                  type="button"
                  onClick={() => setLogLevelFilter(lvl)}
                  className={`px-3 py-1.5 min-h-[36px] rounded-lg text-xs font-bold cursor-pointer ${
                    logLevelFilter === lvl
                      ? "bg-[var(--lapis-600)] text-white"
                      : "bg-[var(--bg-subtle)] text-[var(--text-secondary)]"
                  }`}
                >
                  {lvl === "ALL" ? (isAr ? "الكل" : "All") : lvl.toUpperCase()}
                </button>
              ))}
            </div>
            <div className="relative w-full sm:w-64">
              <Search className="w-3.5 h-3.5 text-[var(--text-muted)] absolute top-1/2 -translate-y-1/2 start-3" />
              <input
                value={logSearch}
                onChange={(e) => setLogSearch(e.target.value)}
                placeholder={isAr ? "فلتر بالـ IP أو البورت…" : "Filter by IP or port…"}
                className="w-full ps-8 pe-3 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs outline-none"
              />
            </div>
          </div>

          <div className="sanad-card overflow-x-auto">
            <table className="w-full min-w-[600px] text-start text-xs">
              <thead className="bg-[var(--bg-subtle)]/75 text-[var(--text-secondary)]">
                <tr>
                  <th className="p-3 text-start">{isAr ? "الوقت" : "Time"}</th>
                  <th className="p-3 text-start">{isAr ? "المستوى" : "Level"}</th>
                  <th className="p-3 text-start">
                    {isAr ? "المصدر → الوجهة" : "Source -> Destination"}
                  </th>
                  <th className="p-3 text-start">{isAr ? "التفاصيل" : "Details"}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {filteredLogs.map((l, idx) => (
                  <tr key={idx} className="hover:bg-[var(--bg-subtle)]/35">
                    <td className="p-3 font-mono-tech text-[11px]">{l.timestampUtc.slice(11, 19)}</td>
                    <td className="p-3">
                      <SeverityBadge
                        kind={l.level === "critical" ? "critical" : l.level === "warning" ? "warning" : "info"}
                        lang={lang}
                        customLabel={l.level}
                      />
                    </td>
                    <td className="p-3 font-mono-tech text-[11px]">
                      {l.srcIp} → {l.dstIp}:{l.dstPort}
                    </td>
                    <td className="p-3 text-[var(--text-secondary)]">
                      {localizeText(lang, l.msg)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* ================= CENTERED MODAL: ONBOARD CUSTOM FIREWALL APPLIANCE ================= */}
      <CenterModal
        open={addModalOpen}
        onClose={() => setAddModalOpen(false)}
        title={isAr ? "إضافة وربط جهاز فايروول جديد" : "Connect New Firewall Appliance"}
        subtitle={
          isAr
            ? "اختر نوع الفايروول الموجود في شركتك ليبدأ السينسور قراءة القواعد والسجلات بأمان"
            : "Select your firewall vendor so SiteSensor can audit rules and syslogs in read-only mode"
        }
        icon={<Flame className="w-5 h-5" />}
        size="lg"
        footer={
          <>
            <button
              type="button"
              onClick={() => setAddModalOpen(false)}
              className="px-4 py-2 min-h-[40px] rounded-xl border border-[var(--border-subtle)] text-xs font-bold cursor-pointer"
            >
              {isAr ? "إلغاء" : "Cancel"}
            </button>
            <button
              type="button"
              onClick={async () => {
                setModalError(null);
                const cleanModel = newModel.trim();
                const cleanFw = newFirmware.trim();
                const cleanIp = newMgmtIp.trim();
                if (!cleanModel || !cleanFw || containsUnsafePayload(cleanModel) || containsUnsafePayload(cleanFw)) {
                  setModalError(
                    isAr
                      ? "يرجى إدخال اسم موديل وإصدار نظام صحيحين بدون رموز غير آمنة."
                      : "Please enter a valid model name and firmware version without unsafe characters."
                  );
                  return;
                }
                if (!isSafeManagementIpv4(cleanIp)) {
                  setModalError(
                    isAr
                      ? "عنوان الـ IP غير صالح أو محظور أمنياً (يُمنع 127.x و 169.254.x و 0.0.0.0). أدخل IP شبكة داخلية صحيح مثل 10.10.20.250."
                      : "Management IP is invalid or blocked for SSRF safety (127.x, 169.254.x, 0.0.0.0 forbidden). Use a valid internal IP such as 10.10.20.250."
                  );
                  return;
                }
                const supportedServerVendors = new Set(["FortiGate", "MikroTik", "Sophos", "CiscoASA", "pfSense"]);
                if (supportedServerVendors.has(newVendor)) {
                  try {
                    await api.addFirewallDevice(tenantSlug, {
                      vendor: newVendor as "FortiGate" | "MikroTik" | "Sophos" | "CiscoASA" | "pfSense",
                      model: cleanModel,
                      firmware: cleanFw,
                      mgmtIp: cleanIp,
                      siteAr: newSite,
                      siteEn: newSite === "القاهرة" ? "Cairo HQ" : "Alexandria",
                    });
                  } catch (err) {
                    setModalError(
                      (err as Error).message ||
                        (isAr ? "تعذر حفظ جهاز الفايروول على الخادم." : "Unable to save firewall appliance on server.")
                    );
                    return;
                  }
                }
                const created = addFirewallDevice({
                  vendor: newVendor,
                  model: cleanModel,
                  mgmtIp: cleanIp,
                  firmware: cleanFw,
                  site: newSite,
                });
                setSelectedFwId(created.id);
                setAddModalOpen(false);
                setNewApiToken("");
                setToastMsg(
                  isAr
                    ? `تمت إضافة ${created.vendor} (${created.model}) والتحقق من عنوان الإدارة وحفظه في السجل ✓`
                    : `Connected ${created.vendor} (${created.model}), verified management IP, and saved to ledger ✓`
                );
                setTimeout(() => setToastMsg(null), 4500);
              }}
              className="px-5 py-2.5 min-h-[40px] rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold cursor-pointer"
            >
              {isAr ? "ربط الجهاز وبدء الفحص ←" : "Connect & Start Audit ->"}
            </button>
          </>
        }
      >
        <div className="space-y-5">
          {modalError && (
            <div role="alert" className="p-3 rounded-xl bg-[var(--critical-bg)] border border-[var(--critical)]/35 text-[var(--critical)] text-xs font-bold">
              {modalError}
            </div>
          )}
          <div className="space-y-2">
            <label className="text-xs font-bold text-[var(--text-secondary)]">
              {isAr ? "١. اختر الشركة المصنّعة للفايروول (Vendor)" : "1. Choose Firewall Vendor"}
            </label>
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
              {VENDOR_CATALOG.map((v) => {
                const selected = newVendor === v.id;
                return (
                  <button
                    key={v.id}
                    type="button"
                    onClick={() => {
                      setNewVendor(v.id);
                      setNewModel(v.sampleModel);
                      setNewFirmware(v.sampleFw);
                    }}
                    className={`p-3 rounded-xl border text-start transition cursor-pointer ${
                      selected
                        ? "bg-[var(--lapis-50)] border-2 border-[var(--lapis-600)]"
                        : "bg-[var(--bg-canvas)] border-[var(--border-subtle)] hover:border-[var(--border-strong)]"
                    }`}
                  >
                    <div className="font-bold text-xs text-[var(--text-primary)]">
                      {v.label}
                    </div>
                    <div className="font-mono-tech text-[10px] text-[var(--text-muted)] mt-0.5">
                      {v.sampleModel}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <label className="text-xs font-bold text-[var(--text-secondary)]">
                {isAr ? "موديل / اسم الجهاز" : "Appliance Model / Name"}
              </label>
              <input
                value={newModel}
                onChange={(e) => setNewModel(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-sm outline-none focus:border-[var(--lapis-600)]"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-bold text-[var(--text-secondary)]">
                {isAr ? "الفرع" : "Branch Site"}
              </label>
              <SanadSelect
                lang={lang}
                value={newSite}
                onChange={(v) => setNewSite(v as "القاهرة" | "الإسكندرية")}
                options={[
                  { value: "القاهرة", label: isAr ? "فرع القاهرة" : "Cairo HQ" },
                  { value: "الإسكندرية", label: isAr ? "فرع الإسكندرية" : "Alexandria Branch" },
                ]}
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-bold text-[var(--text-secondary)]">
                {isAr ? "عنوان الإدارة الداخلي (Management IP)" : "Internal Management IP"}
              </label>
              <input
                dir="ltr"
                value={newMgmtIp}
                onChange={(e) => setNewMgmtIp(e.target.value)}
                placeholder="10.10.20.1"
                className="w-full px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-sm font-mono-tech outline-none focus:border-[var(--lapis-600)]"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-bold text-[var(--text-secondary)]">
                {isAr ? "إصدار النظام (Firmware)" : "Firmware Version"}
              </label>
              <input
                dir="ltr"
                value={newFirmware}
                onChange={(e) => setNewFirmware(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-sm font-mono-tech outline-none focus:border-[var(--lapis-600)]"
              />
            </div>

            <div className="sm:col-span-2 space-y-1.5">
              <label className="text-xs font-bold text-[var(--text-secondary)]">
                {isAr
                  ? "مفتاح API للقراءة فقط (يُحفظ محلياً مشفراً بـ DPAPI داخل السينسور)"
                  : "Read-Only API Key (stored locally with DPAPI encryption on SiteSensor)"}
              </label>
              <input
                dir="ltr"
                type="password"
                value={newApiToken}
                onChange={(e) => setNewApiToken(e.target.value)}
                placeholder={
                  isAr
                    ? "Read-Only API Key / Token (اختياري في وضع المحاكاة)"
                    : "Read-Only API Key / Token (optional in preview mode)"
                }
                className="w-full px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs font-mono-tech outline-none focus:border-[var(--lapis-600)]"
              />
            </div>
          </div>
        </div>
      </CenterModal>
    </div>
  );
}

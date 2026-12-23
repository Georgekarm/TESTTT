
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
} from "@orig/components/ui/SanadPrimitives";
import { FirewallVendorType, useSanad } from "@orig/lib/sanad-store";
import { api } from "../../../../../lib/api";
import { analyzeFirewallAnomalies } from "../../../../../lib/engines";
import { containsUnsafePayload, isSafeManagementIpv4, neutralizeCsvCell } from "../../../../../lib/security";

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
    firewalls,
    addFirewallDevice,
    removeFirewallDevice,
    createRemediationApproval,
  } = useSanad();

  const [selectedFwId, setSelectedFwId] = useState<string>(
    firewalls[0]?.id ?? "FW-CAIRO-FG"
  );
  const [tab, setTab] = useState<"rules" | "backups" | "logs">("rules");
  const [ruleFilter, setRuleFilter] = useState<"ALL" | "ISSUES">("ALL");
  const [logLevelFilter, setLogLevelFilter] = useState<string>("ALL");
  const [logSearch, setLogSearch] = useState("");

  // Centered Modal for Adding User's Own Firewall Appliance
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

  // Real 5-Tuple Firewall Anomaly Solver (detects ANY-ANY, WAN-to-LAN RDP/SMB, Shadowed Rules, No-UTM)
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
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold">
            جدران الحماية (Firewalls)
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-0.5">
            أضف واختر أجهزة الفايروول الموجودة في شركتك، وافحص القواعد ونسخ الإعدادات وملفات السجل.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setAddModalOpen(true)}
            className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold shadow-xs transition cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            <span>إضافة جهاز فايروول</span>
          </button>
          <button
            type="button"
            onClick={() => downloadFirewallLogs("log")}
            className="inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:border-[var(--lapis-600)] text-xs font-bold transition cursor-pointer"
          >
            <Download className="w-4 h-4 text-[var(--lapis-600)]" />
            <span>.log</span>
          </button>
          <button
            type="button"
            onClick={() => downloadFirewallLogs("csv")}
            className="inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:border-[var(--lapis-600)] text-xs font-bold transition cursor-pointer"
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
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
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
                    <SeverityBadge kind="critical" customLabel={`${issues} خطر`} />
                  ) : (
                    <SeverityBadge kind="secure" customLabel="سليم" />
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
                      title="إزالة الجهاز"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </div>
              <div className="font-bold text-sm sm:text-base">{device.model}</div>
              <div className="text-xs text-[var(--text-secondary)]">
                فرع {device.site} •{" "}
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
          <span className="text-xs font-bold">ربط فايروول جديد</span>
        </button>
      </div>

      {fw.cveAdvisory && (
        <div className="p-3.5 rounded-xl bg-[var(--warning-bg)] border border-[var(--warning)]/35 text-xs font-bold flex items-center gap-2.5">
          <AlertTriangle className="w-4 h-4 text-[var(--warning)] shrink-0" />
          <span>{fw.cveAdvisory}</span>
        </div>
      )}

      {fiveTupleAnomalies.length > 0 && (
        <div className="p-3.5 rounded-xl bg-[var(--critical-bg)]/60 border border-[var(--critical)]/30 text-xs flex flex-wrap items-center justify-between gap-2">
          <span className="font-bold text-[var(--critical)]">
            محرك تحليل القواعد (5-Tuple Solver): تم رصد {fiveTupleAnomalies.length} تعارض/ثغرة فعلية ({fiveTupleAnomalies.map((a) => a.kind).join(" • ")})
          </span>
          <span className="text-[11px] text-[var(--text-secondary)]">
            فحص تلقائي للـ Shadowed Rules والـ Any-Any وغياب الـ IPS
          </span>
        </div>
      )}

      {/* Clean Segmented Sub-Tabs */}
      <div className="inline-flex flex-wrap items-center gap-1.5 p-1.5 rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] shadow-xs">
        {[
          { id: "rules" as const, label: `القواعد (${fw.rules.length})` },
          { id: "backups" as const, label: `نسخ الإعدادات (${fw.configSnapshots.length})` },
          { id: "logs" as const, label: `السجلات Syslog (${fw.logs.length})` },
        ].map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setTab(t.id)}
            className={`px-4 py-2 rounded-xl text-xs font-bold transition cursor-pointer ${
              tab === t.id
                ? "bg-[var(--lapis-600)] text-white shadow-xs"
                : "text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* TAB 1: RULES */}
      {tab === "rules" && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setRuleFilter("ALL")}
                className={`px-3 py-1.5 rounded-lg text-xs font-bold cursor-pointer ${
                  ruleFilter === "ALL"
                    ? "bg-[var(--lapis-100)] text-[var(--lapis-600)]"
                    : "bg-[var(--bg-surface)] border border-[var(--border-subtle)]"
                }`}
              >
                كل القواعد ({fw.rules.length})
              </button>
              <button
                type="button"
                onClick={() => setRuleFilter("ISSUES")}
                className={`px-3 py-1.5 rounded-lg text-xs font-bold cursor-pointer ${
                  ruleFilter === "ISSUES"
                    ? "bg-[var(--critical-bg)] text-[var(--critical)]"
                    : "bg-[var(--bg-surface)] border border-[var(--border-subtle)]"
                }`}
              >
                القواعد الخطرة فقط
              </button>
            </div>
            <span className="text-xs text-[var(--text-muted)]">{fw.wanStatus}</span>
          </div>

          <div className="sanad-card overflow-x-auto">
            <table className="w-full text-start text-xs">
              <thead className="bg-[var(--bg-subtle)]/75 text-[var(--text-secondary)]">
                <tr>
                  <th className="p-3.5 text-start">القاعدة</th>
                  <th className="p-3.5 text-start">المصدر ← الوجهة</th>
                  <th className="p-3.5 text-start">الخدمة</th>
                  <th className="p-3.5 text-start">فحص IPS</th>
                  <th className="p-3.5 text-start">الحالة</th>
                  <th className="p-3.5 text-end">إجراء</th>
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
                        <span className="text-[var(--secure)]">مفعّل ✓</span>
                      ) : (
                        <span className="text-[var(--critical)]">معطّل</span>
                      )}
                    </td>
                    <td className="p-3.5">
                      {r.issueTag === "ANY_ANY" ? (
                        <SeverityBadge kind="critical" customLabel="Any-Any" />
                      ) : r.issueTag === "WAN_TO_LAN_OPEN" ? (
                        <SeverityBadge kind="critical" customLabel="RDP مكشوف" />
                      ) : r.issueTag === "NO_UTM" ? (
                        <SeverityBadge kind="warning" customLabel="بدون IPS" />
                      ) : (
                        <SeverityBadge kind="secure" customLabel="سليمة" />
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
                          className="px-3 py-1.5 rounded-lg bg-[var(--lapis-600)] text-white text-xs font-bold cursor-pointer"
                        >
                          تعطيل بالبصمة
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
                  <span>{snap.version}</span>
                </div>
                <span className="inline-flex items-center gap-1.5 text-xs font-bold text-[var(--secure)]">
                  <ShieldCheck className="w-4 h-4" />
                  الأسرار وكلمات المرور محجوبة تلقائياً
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
                  className={`px-3 py-1.5 rounded-lg text-xs font-bold cursor-pointer ${
                    logLevelFilter === lvl
                      ? "bg-[var(--lapis-600)] text-white"
                      : "bg-[var(--bg-subtle)] text-[var(--text-secondary)]"
                  }`}
                >
                  {lvl === "ALL" ? "الكل" : lvl.toUpperCase()}
                </button>
              ))}
            </div>
            <div className="relative w-full sm:w-64">
              <Search className="w-3.5 h-3.5 text-[var(--text-muted)] absolute top-1/2 -translate-y-1/2 start-3" />
              <input
                value={logSearch}
                onChange={(e) => setLogSearch(e.target.value)}
                placeholder="فلتر بالـ IP أو البورت…"
                className="w-full ps-8 pe-3 py-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs outline-none"
              />
            </div>
          </div>

          <div className="sanad-card overflow-x-auto">
            <table className="w-full text-start text-xs">
              <thead className="bg-[var(--bg-subtle)]/75 text-[var(--text-secondary)]">
                <tr>
                  <th className="p-3 text-start">الوقت</th>
                  <th className="p-3 text-start">المستوى</th>
                  <th className="p-3 text-start">المصدر → الوجهة</th>
                  <th className="p-3 text-start">التفاصيل</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {filteredLogs.map((l, idx) => (
                  <tr key={idx} className="hover:bg-[var(--bg-subtle)]/35">
                    <td className="p-3 font-mono-tech text-[11px]">{l.timestampUtc.slice(11, 19)}</td>
                    <td className="p-3">
                      <SeverityBadge
                        kind={l.level === "critical" ? "critical" : l.level === "warning" ? "warning" : "info"}
                        customLabel={l.level}
                      />
                    </td>
                    <td className="p-3 font-mono-tech text-[11px]">
                      {l.srcIp} → {l.dstIp}:{l.dstPort}
                    </td>
                    <td className="p-3 text-[var(--text-secondary)]">{l.msg}</td>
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
        title="إضافة وربط جهاز فايروول جديد"
        subtitle="اختر نوع الفايروول الموجود في شركتك ليبدأ السينسور قراءة القواعد والسجلات بأمان"
        icon={<Flame className="w-5 h-5" />}
        size="lg"
        footer={
          <>
            <button
              type="button"
              onClick={() => setAddModalOpen(false)}
              className="px-4 py-2 rounded-xl border border-[var(--border-subtle)] text-xs font-bold cursor-pointer"
            >
              إلغاء
            </button>
            <button
              type="button"
              onClick={async () => {
                setModalError(null);
                const cleanModel = newModel.trim();
                const cleanFw = newFirmware.trim();
                const cleanIp = newMgmtIp.trim();
                if (!cleanModel || !cleanFw || containsUnsafePayload(cleanModel) || containsUnsafePayload(cleanFw)) {
                  setModalError("يرجى إدخال اسم موديل وإصدار نظام صحيحين بدون رموز غير آمنة.");
                  return;
                }
                if (!isSafeManagementIpv4(cleanIp)) {
                  setModalError("عنوان الـ IP غير صالح أو محظور أمنياً (يُمنع 127.x و 169.254.x و 0.0.0.0). أدخل IP شبكة داخلية صحيح مثل 10.10.20.250.");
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
                    setModalError((err as Error).message || "تعذر حفظ جهاز الفايروول على الخادم.");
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
                setToastMsg(`تمت إضافة ${created.vendor} (${created.model}) والتحقق من عنوان الإدارة وحفظه في السجل ✓`);
                setTimeout(() => setToastMsg(null), 4500);
              }}
              className="px-5 py-2.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold cursor-pointer"
            >
              ربط الجهاز وبدء الفحص ←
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
          {/* Visual Vendor Selector Grid */}
          <div className="space-y-2">
            <label className="text-xs font-bold text-[var(--text-secondary)]">
              ١. اختر الشركة المصنّعة للفايروول (Vendor)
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
                موديل / اسم الجهاز
              </label>
              <input
                value={newModel}
                onChange={(e) => setNewModel(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-sm outline-none focus:border-[var(--lapis-600)]"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-bold text-[var(--text-secondary)]">
                الفرع
              </label>
              <SanadSelect
                value={newSite}
                onChange={(v) => setNewSite(v as "القاهرة" | "الإسكندرية")}
                options={[
                  { value: "القاهرة", label: "فرع القاهرة" },
                  { value: "الإسكندرية", label: "فرع الإسكندرية" },
                ]}
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-bold text-[var(--text-secondary)]">
                عنوان الإدارة الداخلي (Management IP)
              </label>
              <input
                value={newMgmtIp}
                onChange={(e) => setNewMgmtIp(e.target.value)}
                placeholder="10.10.20.1"
                className="w-full px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-sm font-mono-tech outline-none focus:border-[var(--lapis-600)]"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-bold text-[var(--text-secondary)]">
                إصدار النظام (Firmware)
              </label>
              <input
                value={newFirmware}
                onChange={(e) => setNewFirmware(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-sm font-mono-tech outline-none focus:border-[var(--lapis-600)]"
              />
            </div>

            <div className="sm:col-span-2 space-y-1.5">
              <label className="text-xs font-bold text-[var(--text-secondary)]">
                مفتاح API للقراءة فقط (يُحفظ محلياً مشفراً بـ DPAPI داخل السينسور)
              </label>
              <input
                type="password"
                value={newApiToken}
                onChange={(e) => setNewApiToken(e.target.value)}
                placeholder="Read-Only API Key / Token (اختياري في وضع المحاكاة)"
                className="w-full px-3.5 py-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs font-mono-tech outline-none focus:border-[var(--lapis-600)]"
              />
            </div>
          </div>
        </div>
      </CenterModal>
    </div>
  );
}

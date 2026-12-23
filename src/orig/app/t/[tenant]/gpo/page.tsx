import React, { useEffect, useMemo, useState } from "react";
import { useParams, useRouter } from "next/navigation";
import {
  AlertTriangle,
  CheckCircle2,
  FileCode2,
  FolderTree,
  GitCompare,
  Globe,
  GripVertical,
  HardDrive,
  Lock,
  Monitor,
  Plus,
  Save,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Terminal,
  X,
} from "lucide-react";
import {
  CenterModal,
  SanadSelect,
  SeverityBadge,
} from "@orig/components/ui/SanadPrimitives";
import { useSanad } from "@orig/lib/sanad-store";
import { api } from "../../../../../lib/api";
import {
  PolicyCategoryId,
  PolicyState,
  WINDOWS_GPO_CATALOG,
  WindowsGpoCatalogItem,
} from "../../../../../lib/gpo-catalog";
import {
  POWERSHELL_TEMPLATES,
  RegistryValueType,
} from "../../../../../lib/powershell-guard";

interface PersistedScriptRow {
  id: string;
  name: string;
  description: string;
  targetScope: string;
  scriptBody: string;
  sha256Hash: string;
  riskTier: "Low" | "Medium" | "High";
  findings: { ruleId: string; severity: string; titleAr: string; titleEn: string; matchedText: string }[];
  approvalId: string | null;
  status: "pending_approval" | "executed" | "rejected";
  createdBy: string;
  createdAtUtc: string;
}

export default function GroupPoliciesPage() {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const router = useRouter();

  const {
    ous,
    gpos,
    gpoTemplates,
    advanceGpoTemplateCanary,
    createRemediationApproval,
    draftLinkGpoToOu,
    draftUnlinkGpoFromOu,
    registerExternalApproval,
  } = useSanad();

  const [tab, setTab] = useState<"editor" | "scripts" | "dragdrop" | "templates" | "diff">("editor");

  // Windows GPO Policy Editor State (40 built-in ADMX + unlimited server-persisted Custom GPOs)
  const [selectedOuForPolicies, setSelectedOuForPolicies] = useState<string>(
    "OU=Workstations,OU=Corp,DC=nile,DC=local"
  );
  const [policyCat, setPolicyCat] = useState<PolicyCategoryId>("all");
  const [policySearch, setPolicySearch] = useState("");
  const [customPolicies, setCustomPolicies] = useState<WindowsGpoCatalogItem[]>([]);
  const [policyStates, setPolicyStates] = useState<Record<string, PolicyState>>(() => {
    const map: Record<string, PolicyState> = {};
    WINDOWS_GPO_CATALOG.forEach((p) => (map[p.id] = p.defaultState));
    return map;
  });
  const [dirtyCount, setDirtyCount] = useState(0);

  // Custom GPO Modal State
  const [customModalOpen, setCustomModalOpen] = useState(false);
  const [customTitleAr, setCustomTitleAr] = useState("");
  const [customTitleEn, setCustomTitleEn] = useState("");
  const [customDescAr, setCustomDescAr] = useState("");
  const [customScope, setCustomScope] = useState<"Computer Configuration" | "User Configuration">(
    "Computer Configuration"
  );
  const [customRegPath, setCustomRegPath] = useState(
    "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System"
  );
  const [customValueName, setCustomValueName] = useState("EnableSmartScreen");
  const [customValueType, setCustomValueType] = useState<RegistryValueType>("REG_DWORD");
  const [customValueData, setCustomValueData] = useState("1");
  const [customSaving, setCustomSaving] = useState(false);
  const [customError, setCustomError] = useState<string | null>(null);

  // Governed PowerShell Script Studio State
  const [scriptName, setScriptName] = useState(POWERSHELL_TEMPLATES[0].nameAr);
  const [scriptDesc, setScriptDesc] = useState(POWERSHELL_TEMPLATES[0].descAr);
  const [scriptScope, setScriptScope] = useState(POWERSHELL_TEMPLATES[0].targetScope);
  const [scriptBody, setScriptBody] = useState(POWERSHELL_TEMPLATES[0].scriptBody);
  const [analyzingScript, setAnalyzingScript] = useState(false);
  const [queueingScript, setQueueingScript] = useState(false);
  const [scriptError, setScriptError] = useState<string | null>(null);
  const [scriptAnalysis, setScriptAnalysis] = useState<{
    allowed: boolean;
    riskTier: "Low" | "Medium" | "High" | "Blocked";
    requiresTwoPersonApproval: boolean;
    lineCount: number;
    sha256Hash: string;
    findings: { ruleId: string; severity: "blocked" | "high" | "medium"; titleAr: string; titleEn: string; matchedText: string }[];
  } | null>(null);
  const [savedScripts, setSavedScripts] = useState<PersistedScriptRow[]>([]);

  // Drag & Drop State
  const [draggingGpo, setDraggingGpo] = useState<{ id: string; name: string } | null>(null);
  const [hoverOuDn, setHoverOuDn] = useState<string | null>(null);
  const [toast, setToast] = useState<{ msg: string; aprId?: string } | null>(null);

  const showToast = (msg: string, aprId?: string) => {
    setToast({ msg, aprId });
    setTimeout(() => setToast(null), 5000);
  };

  // Load persisted Custom GPOs & PowerShell Scripts from SQLite
  useEffect(() => {
    let active = true;
    api
      .listCustomGpos(tenantSlug)
      .then((res) => {
        if (!active) return;
        const mapped: WindowsGpoCatalogItem[] = (res.policies || []).map((p) => ({
          id: p.id,
          category: "custom",
          scope: p.scope,
          titleAr: p.titleAr,
          titleEn: p.titleEn,
          descAr: p.descAr,
          registryPath: p.registryPath,
          defaultState: "enabled",
          isCustom: true,
          valueType: p.valueType,
          valueData: p.valueData,
        }));
        setCustomPolicies(mapped);
        setPolicyStates((prev) => {
          const next = { ...prev };
          mapped.forEach((m) => {
            if (!next[m.id]) next[m.id] = "enabled";
          });
          return next;
        });
      })
      .catch(() => {});

    api
      .listPowerShellScripts(tenantSlug)
      .then((res) => {
        if (active) setSavedScripts(res.scripts || []);
      })
      .catch(() => {});

    return () => {
      active = false;
    };
  }, [tenantSlug]);

  const fullCatalog = useMemo(
    () => [...customPolicies, ...WINDOWS_GPO_CATALOG],
    [customPolicies]
  );

  const filteredCatalog = useMemo(() => {
    const q = policySearch.trim().toLowerCase();
    return fullCatalog.filter((p) => {
      if (policyCat !== "all" && p.category !== policyCat) return false;
      if (!q) return true;
      return (
        p.titleAr.toLowerCase().includes(q) ||
        p.titleEn.toLowerCase().includes(q) ||
        p.descAr.toLowerCase().includes(q) ||
        p.registryPath.toLowerCase().includes(q)
      );
    });
  }, [fullCatalog, policyCat, policySearch]);

  const categoryCounts = useMemo(() => {
    const counts: Record<string, number> = { all: fullCatalog.length };
    for (const p of fullCatalog) {
      counts[p.category] = (counts[p.category] || 0) + 1;
    }
    return counts;
  }, [fullCatalog]);

  const enabledPoliciesCount = Object.values(policyStates).filter((s) => s === "enabled").length;
  const driftedGpo = gpos.find((g) => g.source === "drift") ?? gpos[1];

  const handleSaveCustomGpo = async () => {
    setCustomError(null);
    setCustomSaving(true);
    try {
      const res = await api.createCustomGpo(tenantSlug, {
        titleAr: customTitleAr,
        titleEn: customTitleEn || customValueName,
        descAr: customDescAr,
        scope: customScope,
        registryPath: customRegPath,
        valueName: customValueName,
        valueType: customValueType,
        valueData: customValueData,
        targetOu: selectedOuForPolicies,
      });

      const newItem: WindowsGpoCatalogItem = {
        id: res.policy.id,
        category: "custom",
        scope: res.policy.scope,
        titleAr: res.policy.titleAr,
        titleEn: res.policy.titleEn,
        descAr: res.policy.descAr,
        registryPath: res.policy.registryPath,
        defaultState: "enabled",
        isCustom: true,
        valueType: res.policy.valueType,
        valueData: res.policy.valueData,
      };
      setCustomPolicies((prev) => [newItem, ...prev]);
      setPolicyStates((prev) => ({ ...prev, [newItem.id]: "enabled" }));
      registerExternalApproval({
        id: res.approvalId,
        actionCode: "GPO.Custom.Apply",
        titleAr: `تطبيق سياسة GPO مخصّصة: ${res.policy.titleAr}`,
        titleEn: `Apply Custom GPO: ${res.policy.titleEn}`,
        plainSummaryAr: `${res.policy.descAr} (${res.policy.registryPath} = ${res.policy.valueData})`,
        requestedBy: res.policy.createdBy,
        requestedAt: "الآن",
        expiresInSec: 600,
        riskTier: "Medium",
        targetDnOrScope: res.policy.targetOu,
        dryRunLines: res.dryRunLines,
        platformSigned: true,
        primaryPasskeySigned: false,
        secondApproverRequired: false,
        secondApproverSigned: false,
        secondApproverName: "منى الشاذلي",
        status: "pending",
      });
      setCustomModalOpen(false);
      setCustomTitleAr("");
      setCustomTitleEn("");
      setCustomDescAr("");
      showToast(`تم حفظ السياسة المخصّصة ${res.policy.id} وتجهيز طلب الموافقة بالبصمة`, res.approvalId);
    } catch (err) {
      setCustomError((err as Error).message || "تعذر حفظ السياسة المخصّصة.");
    } finally {
      setCustomSaving(false);
    }
  };

  const handleAnalyzeScript = async () => {
    setScriptError(null);
    setAnalyzingScript(true);
    try {
      const res = await api.analyzePowerShellScript(tenantSlug, scriptBody);
      setScriptAnalysis(res);
    } catch (err) {
      setScriptError((err as Error).message || "تعذر فحص السكربت أمنياً.");
    } finally {
      setAnalyzingScript(false);
    }
  };

  const handleQueueScript = async () => {
    setScriptError(null);
    setQueueingScript(true);
    try {
      const res = await api.queuePowerShellScript(tenantSlug, {
        name: scriptName,
        description: scriptDesc,
        targetScope: scriptScope,
        scriptBody,
      });
      setSavedScripts((prev) => [res.script, ...prev]);
      registerExternalApproval({
        id: res.approvalId,
        actionCode: "PS.Script.Execute",
        titleAr: `تنفيذ سكربت PowerShell موقّع: ${res.script.name}`,
        titleEn: `Execute Signed PowerShell Script: ${res.script.name}`,
        plainSummaryAr: `${res.script.description} — بصمة SHA-256: ${res.script.sha256Hash.slice(0, 16)}…`,
        requestedBy: res.script.createdBy,
        requestedAt: "الآن",
        expiresInSec: 600,
        riskTier: res.script.riskTier,
        targetDnOrScope: res.script.targetScope,
        dryRunLines: res.dryRunLines,
        platformSigned: true,
        primaryPasskeySigned: false,
        secondApproverRequired: res.script.riskTier === "High",
        secondApproverSigned: false,
        secondApproverName: "منى الشاذلي",
        status: "pending",
      });
      showToast(
        `تم توقيع السكربت بـ SHA-256 وإرساله لغرفة الموافقات (${res.approvalId})`,
        res.approvalId
      );
    } catch (err) {
      const eObj = err as Error & { findings?: { ruleId: string; severity: "blocked" | "high" | "medium"; titleAr: string; titleEn: string; matchedText: string }[]; sha256Hash?: string };
      setScriptError(eObj.message || "تم رفض السكربت أمنياً.");
      if (Array.isArray(eObj.findings)) {
        setScriptAnalysis({
          allowed: false,
          riskTier: "Blocked",
          requiresTwoPersonApproval: false,
          lineCount: scriptBody.split("\n").length,
          sha256Hash: eObj.sha256Hash || "",
          findings: eObj.findings,
        });
      }
    } finally {
      setQueueingScript(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold">
            سياسات المجموعة وسكربتات PowerShell (GPO & Scripts)
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-0.5">
            كتالوج {fullCatalog.length} سياسة Windows ADMX + إنشاء سياسات GPO مخصّصة (Registry) + تنفيذ سكربتات PowerShell مفحوصة وموقّعة بـ SHA-256.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => {
              setCustomError(null);
              setCustomModalOpen(true);
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] hover:border-[var(--lapis-600)] text-xs font-bold cursor-pointer transition"
          >
            <Plus className="w-4 h-4 text-[var(--lapis-600)]" />
            <span>إنشاء سياسة GPO مخصّصة</span>
          </button>

          {dirtyCount > 0 && (
            <button
              type="button"
              onClick={() => {
                const aprId = draftLinkGpoToOu("GPO-01", selectedOuForPolicies);
                setDirtyCount(0);
                showToast(
                  `تم تجهيز تطبيق ${enabledPoliciesCount} سياسة على ${selectedOuForPolicies.split(",")[0]}`,
                  aprId
                );
              }}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold shadow-md cursor-pointer"
            >
              <Save className="w-4 h-4" />
              <span>حفظ وتطبيق ({dirtyCount} تعديلات) بالبصمة ←</span>
            </button>
          )}
        </div>
      </div>

      {toast && (
        <div className="p-3.5 rounded-xl bg-[var(--secure-bg)] border border-[var(--secure)]/35 text-[var(--secure)] text-xs font-bold flex items-center justify-between gap-3">
          <span>{toast.msg}</span>
          {toast.aprId && (
            <button
              type="button"
              onClick={() => router.push(`/t/${tenantSlug}/approvals`)}
              className="px-3 py-1 rounded-lg bg-[var(--secure)] text-white text-[11px] font-bold cursor-pointer"
            >
              توقيع بالبصمة ({toast.aprId}) ←
            </button>
          )}
        </div>
      )}

      {/* Clean Segmented Tabs — Preserving Exact Original Style */}
      <div className="inline-flex flex-wrap items-center gap-1.5 p-1.5 rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] shadow-xs">
        {[
          { id: "editor" as const, label: `محرر سياسات ويندوز (${fullCatalog.length} سياسة)` },
          { id: "scripts" as const, label: `سكربتات PowerShell (${savedScripts.length})` },
          { id: "dragdrop" as const, label: "ربط الـ GPOs بالـ OUs (سحب وإفلات)" },
          { id: "templates" as const, label: `قوالب التحصين (${gpoTemplates.length})` },
          { id: "diff" as const, label: "مقارنة التعديلات (Diff)" },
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

      {/* ================= TAB 1: FULL WINDOWS GPO POLICY EDITOR (40 ADMX + CUSTOM REGISTRY) ================= */}
      {tab === "editor" && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Categories Tree Sidebar (3 cols) */}
          <aside className="lg:col-span-3 sanad-card p-4 space-y-4">
            <div className="space-y-1.5">
              <div className="text-[11px] font-bold text-[var(--text-muted)]">
                تُطبَّق هذه السياسات على:
              </div>
              <SanadSelect
                compact
                value={selectedOuForPolicies}
                onChange={setSelectedOuForPolicies}
                options={ous.map((o) => ({
                  value: o.dn,
                  label: o.labelAr,
                  sublabel: o.name,
                }))}
              />
            </div>

            <div className="space-y-1 pt-2 border-t border-[var(--border-subtle)]">
              <div className="px-2 pb-1 text-[11px] font-bold text-[var(--text-muted)]">
                أقسام سياسات Windows (ADMX)
              </div>
              {[
                { id: "all" as const, label: "كل السياسات", Icon: Sliders },
                { id: "custom" as const, label: "سياساتك المخصّصة (Custom)", Icon: FileCode2 },
                { id: "system" as const, label: "النظام و Control Panel و CMD", Icon: Lock },
                { id: "usb" as const, label: "فلاشات USB و BitLocker", Icon: HardDrive },
                { id: "desktop" as const, label: "سطح المكتب والطابعات", Icon: Monitor },
                { id: "browser" as const, label: "المتصفح و RDP والمتجر", Icon: Globe },
                { id: "security" as const, label: "أمان الدومين و LSASS", Icon: Shield },
                { id: "defender" as const, label: "Windows Defender و ASR", Icon: ShieldCheck },
                { id: "audit" as const, label: "السجلات و LAPS و Kerberos", Icon: Terminal },
              ].map((cat) => {
                const Icon = cat.Icon;
                const active = policyCat === cat.id;
                const count = categoryCounts[cat.id] || 0;
                return (
                  <button
                    key={cat.id}
                    type="button"
                    onClick={() => setPolicyCat(cat.id)}
                    className={`w-full flex items-center justify-between gap-2 px-3 py-2.5 rounded-xl text-xs font-bold transition cursor-pointer ${
                      active
                        ? "bg-[var(--lapis-600)] text-white"
                        : "text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
                    }`}
                  >
                    <span className="flex items-center gap-2 truncate">
                      <Icon className="w-3.5 h-3.5 shrink-0" />
                      <span className="truncate">{cat.label}</span>
                    </span>
                    <span
                      className={`text-[10px] font-mono-tech px-1.5 py-0.5 rounded ${
                        active ? "bg-white/20" : "bg-[var(--bg-subtle)]"
                      }`}
                    >
                      {count}
                    </span>
                  </button>
                );
              })}
            </div>

            <div className="p-3 rounded-xl bg-[var(--lapis-50)] text-xs space-y-1">
              <div className="font-bold text-[var(--lapis-600)]">
                مفعّل حالياً: {enabledPoliciesCount} من {fullCatalog.length}
              </div>
              <div className="text-[11px] text-[var(--text-secondary)]">
                تقدر تضيف أي مفتاح Registry مخصّص عبر زر «إنشاء سياسة GPO مخصّصة».
              </div>
            </div>
          </aside>

          {/* Searchable Policy Toggle List (9 cols) */}
          <div className="lg:col-span-9 space-y-4">
            <div className="sanad-card p-3.5 flex flex-wrap items-center gap-3">
              <div className="relative flex-1 min-w-[220px]">
                <Search className="w-4 h-4 text-[var(--lapis-600)] absolute top-1/2 -translate-y-1/2 start-3" />
                <input
                  value={policySearch}
                  onChange={(e) => setPolicySearch(e.target.value)}
                  placeholder="ابحث داخل الـ 40+ سياسة (مثال: BitLocker، ASR، LAPS، LSASS، USB، CMD، RDP)…"
                  className="w-full ps-9 pe-3 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs sm:text-sm outline-none focus:border-[var(--lapis-600)]"
                />
              </div>
            </div>

            <div className="space-y-3">
              {filteredCatalog.length === 0 ? (
                <div className="sanad-card p-8 text-center text-sm text-[var(--text-secondary)] space-y-3">
                  <p>لا توجد سياسات في هذا القسم حالياً.</p>
                  {policyCat === "custom" && (
                    <button
                      type="button"
                      onClick={() => setCustomModalOpen(true)}
                      className="px-4 py-2 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold cursor-pointer"
                    >
                      + أضف أول سياسة GPO مخصّصة
                    </button>
                  )}
                </div>
              ) : (
                filteredCatalog.map((pol) => {
                  const state = policyStates[pol.id] ?? "not_configured";
                  return (
                    <div
                      key={pol.id}
                      className={`sanad-card p-4 sm:p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4 transition ${
                        state === "enabled"
                          ? "border-s-4 border-s-[var(--secure)]"
                          : state === "disabled"
                          ? "border-s-4 border-s-[var(--critical)]"
                          : ""
                      }`}
                    >
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-bold text-sm text-[var(--text-primary)]">
                            {pol.titleAr}
                          </span>
                          <span className="text-[10px] font-mono-tech px-2 py-0.5 rounded bg-[var(--bg-subtle)] text-[var(--text-muted)]">
                            {pol.scope}
                          </span>
                          {pol.isCustom && (
                            <span className="text-[10px] font-bold px-2 py-0.5 rounded bg-[var(--lapis-50)] text-[var(--lapis-600)]">
                              Custom GPO • {pol.valueType}={pol.valueData}
                            </span>
                          )}
                        </div>
                        <div className="font-mono-tech text-[11px] text-[var(--lapis-600)]">
                          {pol.titleEn}
                        </div>
                        <p className="text-xs text-[var(--text-secondary)]">
                          {pol.descAr}
                        </p>
                        <div className="font-mono-tech text-[10px] text-[var(--text-muted)] truncate pt-0.5">
                          {pol.registryPath}
                        </div>
                      </div>

                      {/* Authentic 3-State Windows GPO Toggle */}
                      <div className="inline-flex p-1 rounded-xl bg-[var(--bg-subtle)] shrink-0 self-start lg:self-center">
                        {(
                          [
                            { id: "not_configured", label: "غير مُعد" },
                            { id: "enabled", label: "مفعّل ✓" },
                            { id: "disabled", label: "معطّل" },
                          ] as const
                        ).map((opt) => {
                          const active = state === opt.id;
                          return (
                            <button
                              key={opt.id}
                              type="button"
                              onClick={() => {
                                setPolicyStates((prev) => ({ ...prev, [pol.id]: opt.id }));
                                setDirtyCount((c) => c + 1);
                              }}
                              className={`px-3 py-1.5 rounded-lg text-xs font-bold transition cursor-pointer ${
                                active
                                  ? opt.id === "enabled"
                                    ? "bg-[var(--secure)] text-white shadow-xs"
                                    : opt.id === "disabled"
                                    ? "bg-[var(--critical)] text-white shadow-xs"
                                    : "bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-xs"
                                  : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                              }`}
                            >
                              {opt.label}
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}

      {/* ================= TAB 2: GOVERNED POWERSHELL SCRIPT STUDIO ================= */}
      {tab === "scripts" && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Left Templates & Saved Queue (4 cols) */}
          <aside className="lg:col-span-4 space-y-4">
            <div className="sanad-card p-4 space-y-3">
              <div className="text-xs font-bold text-[var(--text-muted)] flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5 text-[var(--lapis-600)]" />
                <span>قوالب PowerShell جاهزة للـ IT Admin</span>
              </div>
              <div className="space-y-2">
                {POWERSHELL_TEMPLATES.map((tpl) => (
                  <button
                    key={tpl.id}
                    type="button"
                    onClick={() => {
                      setScriptName(tpl.nameAr);
                      setScriptDesc(tpl.descAr);
                      setScriptScope(tpl.targetScope);
                      setScriptBody(tpl.scriptBody);
                      setScriptAnalysis(null);
                      setScriptError(null);
                    }}
                    className="w-full text-start p-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/70 hover:border-[var(--lapis-600)] transition cursor-pointer space-y-1"
                  >
                    <div className="font-bold text-xs">{tpl.nameAr}</div>
                    <div className="text-[11px] text-[var(--text-secondary)] line-clamp-2">
                      {tpl.descAr}
                    </div>
                  </button>
                ))}
              </div>
            </div>

            <div className="sanad-card p-4 space-y-3">
              <div className="text-xs font-bold text-[var(--text-muted)]">
                السكربتات المحفوظة والموقّعة ({savedScripts.length})
              </div>
              {savedScripts.length === 0 ? (
                <div className="text-xs text-[var(--text-secondary)] py-2">
                  لم يتم جدولة أي سكربت مخصّص بعد.
                </div>
              ) : (
                <div className="space-y-2">
                  {savedScripts.map((sc) => (
                    <div
                      key={sc.id}
                      className="p-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-bold text-xs truncate">{sc.name}</span>
                        <SeverityBadge
                          kind={sc.riskTier === "High" ? "critical" : sc.riskTier === "Medium" ? "warning" : "secure"}
                          customLabel={sc.riskTier}
                        />
                      </div>
                      <div className="font-mono-tech text-[10px] text-[var(--text-muted)] truncate">
                        SHA-256: {sc.sha256Hash.slice(0, 20)}…
                      </div>
                      {sc.approvalId && (
                        <button
                          type="button"
                          onClick={() => router.push(`/t/${tenantSlug}/approvals`)}
                          className="text-[11px] font-bold text-[var(--lapis-600)] hover:underline cursor-pointer"
                        >
                          مراجعة التوقيع ({sc.approvalId}) ←
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </aside>

          {/* Right Script Editor & Security Guard (8 cols) */}
          <div className="lg:col-span-8 sanad-card p-5 sm:p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] pb-3">
              <div>
                <h2 className="font-bold text-base flex items-center gap-2">
                  <Terminal className="w-4 h-4 text-[var(--lapis-600)]" />
                  <span>استوديو أوامر وسكربتات PowerShell المحكوم</span>
                </h2>
                <p className="text-xs text-[var(--text-secondary)] mt-0.5">
                  كل سكربت يمر أولاً على درع الفحص الساكن (Static Guard) ويُوقّع بـ SHA-256 ثم يمر على غرفة الموافقات بالبصمة قبل إرساله للسينسور بوضع ConstrainedLanguage.
                </p>
              </div>
            </div>

            {scriptError && (
              <div role="alert" className="p-3.5 rounded-xl bg-[var(--critical-bg)] border border-[var(--critical)]/35 text-[var(--critical)] text-xs font-bold flex items-start gap-2">
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{scriptError}</span>
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              <div className="space-y-1">
                <label htmlFor="ps-script-name" className="text-xs font-bold text-[var(--text-secondary)]">
                  اسم السكربت / المهمة
                </label>
                <input
                  id="ps-script-name"
                  value={scriptName}
                  onChange={(e) => setScriptName(e.target.value)}
                  className="w-full px-3.5 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs sm:text-sm outline-none focus:border-[var(--lapis-600)]"
                />
              </div>

              <div className="space-y-1">
                <label className="text-xs font-bold text-[var(--text-secondary)]">
                  نطاق الأجهزة المستهدفة (OU)
                </label>
                <SanadSelect
                  compact
                  value={scriptScope}
                  onChange={setScriptScope}
                  options={ous.map((o) => ({
                    value: o.dn,
                    label: o.labelAr,
                    sublabel: o.name,
                  }))}
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="ps-script-body" className="text-xs font-bold text-[var(--text-secondary)]">
                كود PowerShell (يُفحص ضد أوامر التدمير والتحميل العشوائي تلقائياً)
              </label>
              <textarea
                id="ps-script-body"
                dir="ltr"
                rows={9}
                value={scriptBody}
                onChange={(e) => {
                  setScriptBody(e.target.value);
                  setScriptAnalysis(null);
                }}
                className="w-full p-4 rounded-xl bg-[#0F1534] text-[#E4E7F5] font-mono-tech text-xs leading-relaxed border border-[var(--border-strong)] outline-none focus:border-[var(--lapis-600)]"
              />
            </div>

            {scriptAnalysis && (
              <div
                className={`p-4 rounded-xl border space-y-2.5 text-xs ${
                  !scriptAnalysis.allowed
                    ? "bg-[var(--critical-bg)] border-[var(--critical)]/35"
                    : scriptAnalysis.riskTier === "High"
                    ? "bg-[var(--warning-bg)] border-[var(--warning)]/40"
                    : "bg-[var(--secure-bg)] border-[var(--secure)]/35"
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-bold flex items-center gap-1.5">
                    {!scriptAnalysis.allowed ? (
                      <>
                        <AlertTriangle className="w-4 h-4 text-[var(--critical)]" />
                        <span className="text-[var(--critical)]">
                          مرفوض أمنياً (Blocked) — يحتوي على أوامر محظورة
                        </span>
                      </>
                    ) : (
                      <>
                        <CheckCircle2 className="w-4 h-4 text-[var(--secure)]" />
                        <span>
                          اجتاز الفحص الساكن • مستوى الخطورة: {scriptAnalysis.riskTier}
                          {scriptAnalysis.requiresTwoPersonApproval ? " (يتطلب بصمتين)" : " (بصمة واحدة)"}
                        </span>
                      </>
                    )}
                  </span>
                  {scriptAnalysis.sha256Hash && (
                    <span className="font-mono-tech text-[10px] text-[var(--text-secondary)]">
                      SHA-256: {scriptAnalysis.sha256Hash.slice(0, 18)}…
                    </span>
                  )}
                </div>

                {scriptAnalysis.findings.length > 0 && (
                  <ul className="space-y-1 pt-1">
                    {scriptAnalysis.findings.map((f) => (
                      <li key={f.ruleId + f.matchedText} className="font-semibold">
                        [{f.ruleId}] {f.titleAr}{" "}
                        {f.matchedText && (
                          <span className="font-mono-tech text-[11px] opacity-80">
                            ({f.matchedText})
                          </span>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-end gap-2.5 pt-1">
              <button
                type="button"
                disabled={analyzingScript}
                onClick={handleAnalyzeScript}
                className="px-4 py-2.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] hover:border-[var(--lapis-600)] text-xs font-bold cursor-pointer transition"
              >
                {analyzingScript ? "جاري الفحص الأمني…" : "فحص أمني (Static Guard)"}
              </button>
              <button
                type="button"
                disabled={queueingScript || (scriptAnalysis !== null && !scriptAnalysis.allowed)}
                onClick={handleQueueScript}
                className="px-5 py-2.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] disabled:opacity-45 text-white text-xs font-bold cursor-pointer transition shadow-sm"
              >
                {queueingScript
                  ? "جاري التوقيع والجدولة…"
                  : "توقيع SHA-256 وإرسال للموافقة بالبصمة ←"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ================= TAB 3: INTERACTIVE DRAG & DROP GPO -> OU STUDIO ================= */}
      {tab === "dragdrop" && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <div className="lg:col-span-5 sanad-card p-5 space-y-4">
            <div>
              <h2 className="font-bold text-sm flex items-center gap-2">
                <Shield className="w-4 h-4 text-[var(--lapis-600)]" />
                <span>السياسات الجاهزة للسحب ({gpos.length})</span>
              </h2>
              <p className="text-xs text-[var(--text-muted)] mt-0.5">
                اسحب أي سياسة وأفلتها على إحدى الوحدات التنظيمية في اليسار.
              </p>
            </div>

            <div className="space-y-3">
              {gpos.map((g) => (
                <div
                  key={g.id}
                  draggable
                  onDragStart={() => setDraggingGpo({ id: g.id, name: g.name })}
                  onDragEnd={() => {
                    setDraggingGpo(null);
                    setHoverOuDn(null);
                  }}
                  className="p-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/70 hover:border-[var(--lapis-600)] cursor-grab active:cursor-grabbing flex items-start justify-between gap-2"
                >
                  <div className="flex items-start gap-2.5 min-w-0">
                    <GripVertical className="w-4 h-4 text-[var(--text-muted)] shrink-0 mt-0.5" />
                    <div className="min-w-0">
                      <div className="font-mono-tech text-xs sm:text-sm font-bold truncate">
                        {g.name}
                      </div>
                      <div className="text-[11px] text-[var(--text-muted)] mt-0.5">
                        {g.settings.length} إعدادات
                      </div>
                    </div>
                  </div>
                  <SeverityBadge
                    kind={g.source === "sanad" ? "secure" : g.source === "drift" ? "drift" : "info"}
                    customLabel={g.source === "sanad" ? "سَنَد" : g.source === "drift" ? "تعديل خارجي" : "قياسي"}
                  />
                </div>
              ))}
            </div>
          </div>

          <div className="lg:col-span-7 space-y-3.5">
            <div className="text-xs font-bold text-[var(--text-muted)] flex items-center gap-2 px-1">
              <FolderTree className="w-4 h-4 text-[var(--lapis-600)]" />
              <span>الوحدات التنظيمية (OUs) والسياسات المرتبطة</span>
            </div>

            {ous.map((ou) => {
              const linked = gpos.filter((g) =>
                (g.linkedOus ?? [g.linkedOu]).includes(ou.dn)
              );
              const isOver = hoverOuDn === ou.dn;

              return (
                <div
                  key={ou.dn}
                  onDragOver={(e) => {
                    e.preventDefault();
                    setHoverOuDn(ou.dn);
                  }}
                  onDragLeave={() => {
                    if (hoverOuDn === ou.dn) setHoverOuDn(null);
                  }}
                  onDrop={(e) => {
                    e.preventDefault();
                    setHoverOuDn(null);
                    if (!draggingGpo) return;
                    const aprId = draftLinkGpoToOu(draggingGpo.id, ou.dn);
                    showToast(`تم ربط السياسة ${draggingGpo.name} بالوحدة ${ou.labelAr}`, aprId);
                    setDraggingGpo(null);
                  }}
                  className={`sanad-card p-5 space-y-3 transition-all ${
                    isOver
                      ? "border-2 border-dashed border-[var(--lapis-600)] bg-[var(--lapis-50)]/75 animate-drop-pulse"
                      : ""
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <div>
                      <div className="font-bold text-sm">{ou.labelAr}</div>
                      <div className="font-mono-tech text-[11px] text-[var(--text-muted)]">{ou.dn}</div>
                    </div>
                    <span className="text-xs font-bold text-[var(--text-secondary)]">
                      {linked.length} سياسات
                    </span>
                  </div>

                  {linked.length === 0 ? (
                    <div className="p-3 rounded-xl border border-dashed border-[var(--border-subtle)] text-center text-xs text-[var(--text-muted)]">
                      اسحب أي سياسة وأفلتها هنا
                    </div>
                  ) : (
                    <div className="flex flex-wrap gap-2">
                      {linked.map((g, idx) => (
                        <div
                          key={g.id}
                          className="inline-flex items-center gap-2 px-3 py-1.5 rounded-xl bg-[var(--lapis-50)] border border-[var(--lapis-500)]/35 text-xs font-bold text-[var(--lapis-600)]"
                        >
                          <span className="font-mono-tech text-[10px]">#{idx + 1}</span>
                          <span className="font-mono-tech">{g.name}</span>
                          <button
                            type="button"
                            onClick={() => {
                              const aprId = draftUnlinkGpoFromOu(g.id, ou.dn);
                              showToast(`تم فك ربط ${g.name}`, aprId);
                            }}
                            className="hover:text-[var(--critical)] cursor-pointer"
                          >
                            <X className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* ================= TAB 4: HARDENING TEMPLATES & CANARY ================= */}
      {tab === "templates" && (
        <div className="space-y-4">
          {gpoTemplates.map((tpl) => (
            <div key={tpl.code} className="sanad-card p-5 flex flex-wrap items-center justify-between gap-4">
              <div className="space-y-1">
                <span className="font-mono-tech font-bold text-xs text-[var(--lapis-600)]">
                  {tpl.code}
                </span>
                <h3 className="font-bold text-sm sm:text-base">{tpl.nameAr}</h3>
                <p className="text-xs text-[var(--text-secondary)]">{tpl.blastRadiusNoteAr}</p>
              </div>
              {tpl.canaryStage !== "rolled_out" ? (
                <button
                  type="button"
                  onClick={() => {
                    const aprId = advanceGpoTemplateCanary(tpl.code);
                    if (aprId) router.push(`/t/${tenantSlug}/approvals`);
                  }}
                  className="px-4 py-2 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold cursor-pointer"
                >
                  تطبيق متدرّج بالبصمة ←
                </button>
              ) : (
                <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[var(--secure-bg)] text-[var(--secure)] text-xs font-bold">
                  <CheckCircle2 className="w-4 h-4" />
                  مطبّق ✓
                </span>
              )}
            </div>
          ))}
        </div>
      )}

      {/* ================= TAB 5: SIDE-BY-SIDE DRIFT DIFF ================= */}
      {tab === "diff" && driftedGpo && (
        <div className="sanad-card p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <GitCompare className="w-4 h-4 text-[var(--drift)]" />
              <span className="font-mono-tech font-bold text-sm">{driftedGpo.name}</span>
              <SeverityBadge kind="drift" />
            </div>

            <button
              type="button"
              onClick={() => {
                createRemediationApproval("FND-07");
                router.push(`/t/${tenantSlug}/approvals`);
              }}
              className="px-4 py-2 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold cursor-pointer"
            >
              استرجاع النسخة المعتمدة بالبصمة ←
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="rounded-xl border border-[var(--secure)]/35 bg-[var(--secure-bg)]/45 p-4 space-y-2.5">
              <div className="text-xs font-bold text-[var(--secure)]">✓ النسخة المعتمدة</div>
              {driftedGpo.settings.map((s) => (
                <div key={s.settingName} className="p-3 rounded-lg bg-[var(--bg-surface)] font-mono-tech text-xs">
                  <div className="font-bold">{s.settingName}</div>
                  <div className="text-[var(--secure)]">= {s.recommendedValue}</div>
                </div>
              ))}
            </div>

            <div className="rounded-xl border border-[var(--critical)]/35 bg-[var(--critical-bg)]/45 p-4 space-y-2.5">
              <div className="text-xs font-bold text-[var(--critical)]">✗ التعديل اليدوي الحالي</div>
              {driftedGpo.settings.map((s) => (
                <div key={s.settingName} className="p-3 rounded-lg bg-[var(--bg-surface)] font-mono-tech text-xs">
                  <div className="font-bold">{s.settingName}</div>
                  <div className="text-[var(--critical)]">= {s.currentValue}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* ================= CENTER MODAL: CREATE CUSTOM GPO REGISTRY POLICY ================= */}
      <CenterModal
        open={customModalOpen}
        onClose={() => setCustomModalOpen(false)}
        title="إنشاء سياسة GPO مخصّصة (Custom Registry Rule)"
        subtitle="أضف أي قاعدة ويندوز ريجستري خاصة بشركتك لتُطبّق متدرّجاً بعد توقيع البصمة"
        icon={<FileCode2 className="w-5 h-5" />}
        size="lg"
        footer={
          <>
            <button
              type="button"
              onClick={() => setCustomModalOpen(false)}
              className="px-4 py-2 rounded-xl border border-[var(--border-subtle)] text-xs font-bold cursor-pointer"
            >
              إلغاء
            </button>
            <button
              type="button"
              disabled={customSaving}
              onClick={handleSaveCustomGpo}
              className="px-5 py-2.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] disabled:opacity-45 text-white text-xs font-bold cursor-pointer"
            >
              {customSaving ? "جاري التحقق والحفظ…" : "حفظ السياسة وتجهيز الموافقة ←"}
            </button>
          </>
        }
      >
        <div className="space-y-4">
          {customError && (
            <div role="alert" className="p-3 rounded-xl bg-[var(--critical-bg)] border border-[var(--critical)]/35 text-[var(--critical)] text-xs font-bold">
              {customError}
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <div className="space-y-1">
              <label htmlFor="cgpo-title-ar" className="text-xs font-bold text-[var(--text-secondary)]">
                اسم السياسة بالعربية *
              </label>
              <input
                id="cgpo-title-ar"
                value={customTitleAr}
                onChange={(e) => setCustomTitleAr(e.target.value)}
                placeholder="مثال: منع الطباعة على طابعات USB الشخصية"
                className="w-full px-3.5 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-sm outline-none focus:border-[var(--lapis-600)]"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="cgpo-title-en" className="text-xs font-bold text-[var(--text-secondary)]">
                الاسم التقني بالإنجليزية
              </label>
              <input
                id="cgpo-title-en"
                value={customTitleEn}
                onChange={(e) => setCustomTitleEn(e.target.value)}
                placeholder="Block Personal USB Printers"
                className="w-full px-3.5 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-sm font-mono-tech outline-none focus:border-[var(--lapis-600)]"
              />
            </div>

            <div className="space-y-1">
              <label className="text-xs font-bold text-[var(--text-secondary)]">
                نطاق السياسة (Scope)
              </label>
              <SanadSelect
                compact
                value={customScope}
                onChange={(v) => {
                  const next = v as "Computer Configuration" | "User Configuration";
                  setCustomScope(next);
                  setCustomRegPath((prev) =>
                    next === "User Configuration"
                      ? prev.replace(/^HKLM\\/, "HKCU\\")
                      : prev.replace(/^HKCU\\/, "HKLM\\")
                  );
                }}
                options={[
                  { value: "Computer Configuration", label: "Computer Configuration (HKLM\\)" },
                  { value: "User Configuration", label: "User Configuration (HKCU\\)" },
                ]}
              />
            </div>

            <div className="space-y-1">
              <label className="text-xs font-bold text-[var(--text-secondary)]">
                نوع القيمة (Registry Type)
              </label>
              <SanadSelect
                compact
                value={customValueType}
                onChange={(v) => setCustomValueType(v as RegistryValueType)}
                options={[
                  { value: "REG_DWORD", label: "REG_DWORD (رقم)" },
                  { value: "REG_SZ", label: "REG_SZ (نص)" },
                  { value: "REG_EXPAND_SZ", label: "REG_EXPAND_SZ" },
                  { value: "REG_MULTI_SZ", label: "REG_MULTI_SZ" },
                ]}
              />
            </div>

            <div className="sm:col-span-2 space-y-1">
              <label htmlFor="cgpo-reg-path" className="text-xs font-bold text-[var(--text-secondary)]">
                مسار مفتاح الريجستري (Registry Key Path) *
              </label>
              <input
                id="cgpo-reg-path"
                dir="ltr"
                value={customRegPath}
                onChange={(e) => setCustomRegPath(e.target.value)}
                className="w-full px-3.5 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs font-mono-tech outline-none focus:border-[var(--lapis-600)]"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="cgpo-val-name" className="text-xs font-bold text-[var(--text-secondary)]">
                اسم القيمة (Value Name) *
              </label>
              <input
                id="cgpo-val-name"
                dir="ltr"
                value={customValueName}
                onChange={(e) => setCustomValueName(e.target.value)}
                className="w-full px-3.5 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs font-mono-tech outline-none focus:border-[var(--lapis-600)]"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="cgpo-val-data" className="text-xs font-bold text-[var(--text-secondary)]">
                القيمة (Value Data) *
              </label>
              <input
                id="cgpo-val-data"
                dir="ltr"
                value={customValueData}
                onChange={(e) => setCustomValueData(e.target.value)}
                className="w-full px-3.5 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs font-mono-tech outline-none focus:border-[var(--lapis-600)]"
              />
            </div>

            <div className="sm:col-span-2 space-y-1">
              <label htmlFor="cgpo-desc" className="text-xs font-bold text-[var(--text-secondary)]">
                وصف الغرض من السياسة
              </label>
              <input
                id="cgpo-desc"
                value={customDescAr}
                onChange={(e) => setCustomDescAr(e.target.value)}
                placeholder="شرح مختصر يظهر في سجل الموافقات والتقارير…"
                className="w-full px-3.5 py-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs outline-none focus:border-[var(--lapis-600)]"
              />
            </div>
          </div>
        </div>
      </CenterModal>
    </div>
  );
}

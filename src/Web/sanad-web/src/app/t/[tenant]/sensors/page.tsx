"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useParams, useSearchParams } from "next/navigation";
import {
  Activity,
  CheckCircle2,
  Copy,
  Cpu,
  Download,
  Lock,
  Play,
  Plus,
  Radio,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
} from "lucide-react";
import { CenterModal, SeverityBadge } from "@/components/ui/SanadPrimitives";
import { useSanad } from "@/lib/sanad-store";
import { api } from "@/lib/api";
import { localizePersonName, localizeSite, localizeText } from "@/lib/i18n";

type SensorTab = "sensors" | "mcp";

interface SensorItem {
  id: string;
  siteNameAr: string;
  hostName: string;
  version: string;
  mode: "ReadOnlyAssessor" | "DelegatedOperator";
  transport: string;
  lastSeq: number;
  lastHeartbeatUtc: string;
  online: boolean;
  revoked: boolean;
}

interface SensorJobItem {
  id: string;
  approvalId: string;
  targetSensorId?: string | null;
  actionCode: string;
  targetScope: string;
  payloadSha256: string;
  nonce?: string;
  issuedAtUtc?: string;
  expiresAtUtc?: string;
  requiredApprovalLevel?: "SingleApprover" | "TwoPersonFourEyes";
  ed25519Signature?: string;
  status: "queued" | "dispatched" | "completed" | "failed";
  transcript: string | null;
  executedBySensor: string | null;
  createdAtUtc: string;
  completedAtUtc: string | null;
}

interface LiveTelemetryItem {
  sensorId: string;
  tenantSlug: string;
  hostName: string;
  osVersion: string;
  agentMode: "ReadOnlyAssessor" | "DelegatedOperator";
  ipAddresses: string[];
  arpNeighbors: { ip: string; mac: string; interfaceName?: string }[];
  services: { name: string; displayName: string; status: string }[];
  firewallRules: { name: string; direction: string; action: string; enabled: boolean }[];
  localUsers: { name: string; enabled: boolean }[];
  collectedAtUtc: string;
  receivedAtUtc: string;
}

interface McpToolItem {
  name: string;
  category: string;
  accessMode: "read_only" | "approval_gated";
  titleAr: string;
  descriptionAr: string;
  inputSchema: {
    type: "object";
    properties: Record<string, { type: string; description: string; default?: string }>;
    required: string[];
  };
}

interface McpInvocationItem {
  id: string;
  actor: string;
  toolName: string;
  accessMode: "read_only" | "approval_gated";
  status: string;
  approvalId: string | null;
  durationMs: number;
  createdAtUtc: string;
}

export default function SitesAndSensorsPage() {
  const params = useParams<{ tenant: string }>();
  const searchParams = useSearchParams();
  const tenantSlug = params?.tenant || "nile-trading";
  const { lang, refreshFromBackend } = useSanad();
  const isAr = lang === "ar";

  const initialTab: SensorTab = searchParams.get("tab") === "mcp" ? "mcp" : "sensors";
  const [activeTab, setActiveTab] = useState<SensorTab>(initialTab);

  const [sensors, setSensors] = useState<SensorItem[]>([]);
  const [jobs, setJobs] = useState<SensorJobItem[]>([]);
  const [liveTelemetry, setLiveTelemetry] = useState<LiveTelemetryItem[]>([]);
  const [platformPublicKeyPem, setPlatformPublicKeyPem] = useState<string>("");
  const [showPubKey, setShowPubKey] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [enrollOpen, setEnrollOpen] = useState(false);
  const [siteNameAr, setSiteNameAr] = useState("Maadi Branch");
  const [hostName, setHostName] = useState("SRV-SENSOR-MAA01.nile.local");
  const [sensorMode, setSensorMode] = useState<"ReadOnlyAssessor" | "DelegatedOperator">("ReadOnlyAssessor");
  const [issuedCreds, setIssuedCreds] = useState<{
    agentId: string;
    oneTimeToken: string;
    mode: "ReadOnlyAssessor" | "DelegatedOperator";
  } | null>(null);

  const [mcpTools, setMcpTools] = useState<McpToolItem[]>([]);
  const [mcpInvocations, setMcpInvocations] = useState<McpInvocationItem[]>([]);
  const [selectedTool, setSelectedTool] = useState<string>("sanad.firewall.analyze_anomalies");
  const [mcpArgsText, setMcpArgsText] = useState<string>("{}");
  const [rpcRequestPreview, setRpcRequestPreview] = useState<string>("");
  const [rpcResponseText, setRpcResponseText] = useState<string>("");
  const [callingMcp, setCallingMcp] = useState(false);

  const loadSensorsAndJobs = useCallback(async () => {
    try {
      const [res, live] = await Promise.all([
        api.getTenantSensors(tenantSlug),
        api.getLiveTelemetry(tenantSlug).catch(() => ({ telemetry: [], platformEd25519PublicKeyPem: "" })),
      ]);
      setSensors(res.sensors);
      setJobs(res.jobs);
      setLiveTelemetry(live.telemetry ?? []);
      if (live.platformEd25519PublicKeyPem) {
        setPlatformPublicKeyPem(live.platformEd25519PublicKeyPem);
      }
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? localizeText(lang, err.message)
          : isAr
          ? "تعذر تحميل بيانات السينسورات."
          : "Could not load sensor telemetry."
      );
    }
  }, [tenantSlug, lang, isAr]);

  const loadMcpRegistry = useCallback(async () => {
    try {
      const res = await api.getMcpHistory(tenantSlug);
      setMcpTools(res.tools);
      setMcpInvocations(res.invocations);
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? localizeText(lang, err.message)
          : isAr
          ? "تعذر تحميل بوابة MCP."
          : "Could not load MCP registry."
      );
    }
  }, [tenantSlug, lang, isAr]);

  useEffect(() => {
    void loadSensorsAndJobs();
    void loadMcpRegistry();
  }, [loadSensorsAndJobs, loadMcpRegistry]);

  const buildControlPlaneOrigin = () =>
    typeof window !== "undefined" ? window.location.origin : "http://localhost:3000";

  const buildDotnetRunCommand = (tokenPlaceholder: string, mode: "ReadOnlyAssessor" | "DelegatedOperator") =>
    `dotnet run --project src/Agent/Sanad.SiteSensor -- --api-url ${buildControlPlaneOrigin()} --token "${tokenPlaceholder}" --mode ${mode} --interval-sec 30`;

  const downloadPowerShellInstaller = (
    agentId: string,
    tokenValue: string,
    mode: "ReadOnlyAssessor" | "DelegatedOperator"
  ) => {
    const origin = buildControlPlaneOrigin();
    const ps1 = [
      "# Sanad SiteSensor (.NET 10) Local Setup & Runner Script",
      "# Runs strictly outbound HTTPS/HTTP to Control Plane — ZERO inbound ports required.",
      `# Agent ID: ${agentId}`,
      `# Mode: ${mode} (ReadOnlyAssessor collects live telemetry only; DelegatedOperator verifies & runs 3-Lock signed jobs)`,
      "",
      "$ErrorActionPreference = 'Stop'",
      `$env:SANAD_API_URL = "${origin}"`,
      `$env:SANAD_AGENT_TOKEN = "${tokenValue}"`,
      `$env:SANAD_AGENT_MODE = "${mode}"`,
      "",
      'Write-Host "[Sanad SiteSensor] Starting real telemetry collector..." -ForegroundColor Cyan',
      'dotnet run --project src/Agent/Sanad.SiteSensor -- --api-url $env:SANAD_API_URL --token $env:SANAD_AGENT_TOKEN --mode $env:SANAD_AGENT_MODE --interval-sec 30',
      "",
    ].join("\r\n");

    const blob = new Blob([ps1], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `install-sanad-sensor-${agentId.toLowerCase()}.ps1`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleCopyCommand = (cmd: string) => {
    navigator.clipboard?.writeText(cmd);
    setCopiedCmd(true);
    setTimeout(() => setCopiedCmd(false), 2000);
  };

  const handleSelectMcpTool = (tool: McpToolItem) => {
    setSelectedTool(tool.name);
    const defaults: Record<string, unknown> = {};
    for (const [k, prop] of Object.entries(tool.inputSchema.properties)) {
      if (prop.default !== undefined) {
        defaults[k] = prop.type === "number" ? Number(prop.default) : prop.default;
      }
    }
    setMcpArgsText(JSON.stringify(defaults, null, 2));
  };

  const handleCallMcp = async (rpcMethod: "initialize" | "tools/list" | "tools/call") => {
    setErrorMsg(null);
    setStatusMsg(null);
    setCallingMcp(true);
    try {
      let parsedArgs: Record<string, unknown> = {};
      if (rpcMethod === "tools/call") {
        parsedArgs = mcpArgsText.trim() ? JSON.parse(mcpArgsText) : {};
      }
      const payload =
        rpcMethod === "tools/call"
          ? {
              jsonrpc: "2.0" as const,
              id: `req-${Date.now().toString().slice(-4)}`,
              method: "tools/call",
              params: { name: selectedTool, arguments: parsedArgs },
            }
          : {
              jsonrpc: "2.0" as const,
              id: `req-${Date.now().toString().slice(-4)}`,
              method: rpcMethod,
            };

      setRpcRequestPreview(JSON.stringify(payload, null, 2));
      const resp = await api.callMcpRpc(tenantSlug, payload);
      setRpcResponseText(JSON.stringify(resp, null, 2));
      await loadMcpRegistry();
      await refreshFromBackend();
      if (rpcMethod === "tools/call") {
        setStatusMsg(
          isAr
            ? `تم تنفيذ استدعاء MCP (${selectedTool}) وتوثيقه في سجل التدقيق.`
            : `Executed MCP call (${selectedTool}) and recorded in the audit chain.`
        );
      }
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? localizeText(lang, err.message)
          : isAr
          ? "تعذر تنفيذ طلب MCP JSON-RPC 2.0."
          : "Could not execute MCP JSON-RPC 2.0 request."
      );
    } finally {
      setCallingMcp(false);
    }
  };

  const handleEnrollSensor = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    try {
      const res = await api.enrollSensor(tenantSlug, {
        siteNameAr,
        hostName,
        mode: sensorMode,
      });
      setIssuedCreds({ agentId: res.agentId, oneTimeToken: res.oneTimeToken, mode: sensorMode });
      setStatusMsg(
        isAr
          ? `تم توليد السينسور ${res.agentId} وحفظ بصمة التوكن بـ SHA-256 في قاعدة البيانات.`
          : `Enrolled sensor ${res.agentId} and stored its SHA-256 token hash in the database.`
      );
      await loadSensorsAndJobs();
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? localizeText(lang, err.message)
          : isAr
          ? "تعذر تسجيل السينسور الجديد."
          : "Could not enroll new sensor."
      );
    }
  };

  const handlePingSensor = async (sensorId: string, executeNextQueuedJob: boolean) => {
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await api.pingSensor(tenantSlug, sensorId, executeNextQueuedJob);
      setStatusMsg(
        res.completedJob
          ? isAr
            ? `نجحت النبضة (Seq #${res.lastSeq}) وتم سحب وتنفيذ المهمة الموقّعة وتوثيق التقرير التنفيذي (Transcript).`
            : `Heartbeat verified (Seq #${res.lastSeq}), signed job executed, and transcript anchored.`
          : isAr
          ? `تم تأكيد نبضة السينسور ${sensorId} بنجاح (Sequence #${res.lastSeq}).`
          : `Confirmed heartbeat for ${sensorId} (Sequence #${res.lastSeq}).`
      );
      await loadSensorsAndJobs();
      await refreshFromBackend();
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? localizeText(lang, err.message)
          : isAr
          ? "تعذر إرسال النبضة."
          : "Could not ping sensor."
      );
    }
  };

  const handleRevokeSensor = async (sensorId: string) => {
    setErrorMsg(null);
    try {
      await api.revokeSensor(tenantSlug, sensorId);
      setStatusMsg(
        isAr
          ? `تم سحب شهادة السينسور ${sensorId} فوراً ومنع أي اتصالات مستقبلية منه.`
          : `Revoked sensor ${sensorId} immediately and blocked future connections.`
      );
      await loadSensorsAndJobs();
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? localizeText(lang, err.message)
          : isAr
          ? "تعذر سحب شهادة السينسور."
          : "Could not revoke sensor."
      );
    }
  };

  const queuedJobsCount = jobs.filter((j) => j.status === "queued").length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="min-w-0">
          <div className="text-xs font-semibold text-[var(--text-muted)]">
            {isAr
              ? "مساحة العمل / السينسورات المحلية وبوابة بروتوكول MCP"
              : "Workspace / Local SiteSensors & MCP Protocol Gateway"}
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1">
            {isAr ? "الفروع والسينسورات وبوابة MCP" : "Sites, Sensors & MCP Gateway"}
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-0.5">
            {isAr
              ? "إدارة وكلاء الموقع (SiteSensors)، طابور المهام الموقّعة، ومعاينة حية لبروتوكول MCP JSON-RPC 2.0 (بدون أي نموذج AI)."
              : "Manage on-premises SiteSensors, inspect signed job queues, and test the standard MCP JSON-RPC 2.0 gateway."}
          </p>
        </div>

        <button
          type="button"
          onClick={() => {
            setIssuedCreds(null);
            setSiteNameAr(isAr ? "فرع المعادي الجديد" : "Maadi Branch");
            setEnrollOpen(true);
          }}
          className="inline-flex items-center gap-1.5 min-h-[42px] px-4 py-2.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold cursor-pointer"
        >
          <Plus className="w-4 h-4" />
          <span>{isAr ? "توليد سينسور جديد (Token)" : "Enroll New Sensor (Token)"}</span>
        </button>
      </div>

      {/* Tab Switcher */}
      <div className="flex flex-wrap items-center gap-2 border-b border-[var(--border-subtle)] pb-3">
        <button
          type="button"
          onClick={() => setActiveTab("sensors")}
          className={`inline-flex items-center gap-2 min-h-[40px] px-4 py-2 rounded-xl text-xs font-bold cursor-pointer transition ${
            activeTab === "sensors"
              ? "bg-[var(--lapis-600)] text-white"
              : "bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-secondary)]"
          }`}
        >
          <Server className="w-3.5 h-3.5" />
          <span>
            {isAr
              ? `السينسورات وطابور التنفيذ (${sensors.length} • مهام: ${jobs.length})`
              : `Sensors & Execution Queue (${sensors.length} • Jobs: ${jobs.length})`}
          </span>
        </button>
        <button
          type="button"
          onClick={() => setActiveTab("mcp")}
          className={`inline-flex items-center gap-2 min-h-[40px] px-4 py-2 rounded-xl text-xs font-bold cursor-pointer transition ${
            activeTab === "mcp"
              ? "bg-[var(--lapis-600)] text-white"
              : "bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-secondary)]"
          }`}
        >
          <Cpu className="w-3.5 h-3.5" />
          <span>
            {isAr
              ? `ديمو بوابة MCP (JSON-RPC 2.0 — ${mcpTools.length} أدوات)`
              : `MCP Gateway Inspector (JSON-RPC 2.0 — ${mcpTools.length} Tools)`}
          </span>
        </button>
      </div>

      {statusMsg && (
        <div className="p-3.5 rounded-xl bg-[var(--secure-bg)] border border-[var(--secure)]/35 text-xs font-bold text-[var(--secure)] flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{statusMsg}</span>
        </div>
      )}
      {errorMsg && (
        <div className="p-3.5 rounded-xl bg-[var(--critical-bg)] border border-[var(--critical)]/35 text-xs font-bold text-[var(--critical)] flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {activeTab === "sensors" && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {sensors.map((s) => (
              <div key={s.id} className="sanad-card p-5 sm:p-6 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-3 min-w-0">
                    <div className="w-11 h-11 rounded-xl bg-[var(--lapis-50)] text-[var(--lapis-600)] flex items-center justify-center shrink-0">
                      <Server className="w-5 h-5" />
                    </div>
                    <div className="min-w-0">
                      <div className="font-bold text-base truncate">
                        {localizeSite(lang, s.siteNameAr)}
                      </div>
                      <div className="font-mono-tech text-xs text-[var(--text-muted)] truncate">
                        {s.id} • {s.hostName}
                      </div>
                    </div>
                  </div>
                  <SeverityBadge
                    lang={lang}
                    kind={s.revoked ? "critical" : "secure"}
                    customLabel={
                      s.revoked
                        ? isAr
                          ? "مسحوب (Revoked)"
                          : "Revoked"
                        : isAr
                        ? "متصل ✓"
                        : "Connected ✓"
                    }
                  />
                </div>

                <div className="divide-y divide-[var(--border-subtle)] text-xs border-y border-[var(--border-subtle)]">
                  <div className="py-2.5 flex justify-between gap-2">
                    <span className="text-[var(--text-secondary)]">
                      {isAr ? "الإصدار والنقل" : "Version & Transport"}
                    </span>
                    <span className="font-mono-tech font-bold">
                      {s.version} • {s.transport}
                    </span>
                  </div>
                  <div className="py-2.5 flex justify-between gap-2">
                    <span className="text-[var(--text-secondary)]">
                      {isAr ? "وضع الصلاحية" : "Execution Mode"}
                    </span>
                    <span className="font-mono-tech font-bold text-[var(--lapis-600)]">
                      {s.mode}
                    </span>
                  </div>
                  <div className="py-2.5 flex justify-between gap-2">
                    <span className="text-[var(--text-secondary)]">
                      {isAr ? "تسلسل النبضات (Monotonic Seq)" : "Heartbeat Sequence"}
                    </span>
                    <span className="font-mono-tech font-bold">#{s.lastSeq}</span>
                  </div>
                  <div className="py-2.5 flex justify-between gap-2">
                    <span className="text-[var(--text-secondary)]">
                      {isAr ? "آخر نبضة موثّقة" : "Last Verified Heartbeat"}
                    </span>
                    <span className="font-mono-tech">
                      {new Date(s.lastHeartbeatUtc).toLocaleTimeString(isAr ? "ar-EG" : "en-US")}
                    </span>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      disabled={s.revoked}
                      onClick={() => void handlePingSensor(s.id, false)}
                      className="inline-flex items-center gap-1.5 min-h-[38px] px-3 py-1.5 rounded-xl border border-[var(--border-strong)] hover:border-[var(--lapis-600)] disabled:opacity-40 font-bold cursor-pointer"
                    >
                      <Activity className="w-3.5 h-3.5" />
                      <span>{isAr ? "اختبار نبضة" : "Ping Sensor"}</span>
                    </button>
                    {queuedJobsCount > 0 && !s.revoked && (
                      <button
                        type="button"
                        onClick={() => void handlePingSensor(s.id, true)}
                        className="inline-flex items-center gap-1.5 min-h-[38px] px-3 py-1.5 rounded-xl bg-[var(--lapis-600)] text-white font-bold cursor-pointer"
                      >
                        <Play className="w-3.5 h-3.5" />
                        <span>
                          {isAr
                            ? `سحب وتنفيذ مهمة (${queuedJobsCount})`
                            : `Pull & Run Job (${queuedJobsCount})`}
                        </span>
                      </button>
                    )}
                  </div>

                  {!s.revoked && (
                    <button
                      type="button"
                      onClick={() => void handleRevokeSensor(s.id)}
                      className="inline-flex items-center gap-1 text-[var(--critical)] font-bold hover:underline cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      <span>{isAr ? "سحب الشهادة" : "Revoke"}</span>
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>

          {/* Download & Run Real C# .NET 10 SiteSensor Card */}
          <div className="sanad-card p-5 sm:p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="font-bold text-base flex items-center gap-2">
                  <Download className="w-4 h-4 text-[var(--lapis-600)]" />
                  <span>
                    {isAr
                      ? "تحميل وتشغيل وكيل SiteSensor الحقيقي (C# .NET 10)"
                      : "Download & Run Real SiteSensor Agent (C# .NET 10)"}
                  </span>
                </h2>
                <p className="text-xs text-[var(--text-secondary)] mt-0.5">
                  {isAr ? (
                    <>
                      ينزل على جهاز واحد في الشبكة بصلاحية <strong>ReadOnlyAssessor</strong> افتراضياً، يجمع بيانات الشبكة والخدمات وجدار الحماية الحقيقية ويرسلها باتجاه خارجي فقط (Outbound-Only) بدون فتح أي بورت داخلي.
                    </>
                  ) : (
                    <>
                      Deploys on a single host in <strong>ReadOnlyAssessor</strong> mode by default, streaming live host, ARP, Windows services, and firewall rules strictly outbound with zero inbound ports.
                    </>
                  )}
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() =>
                    downloadPowerShellInstaller(
                      sensors[0]?.id ?? "SNS-NEW",
                      "<PASTE_ONE_TIME_TOKEN_HERE>",
                      "ReadOnlyAssessor"
                    )
                  }
                  className="inline-flex items-center gap-1.5 min-h-[40px] px-3.5 py-2 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>
                    {isAr ? "تحميل install-sanad-sensor.ps1" : "Download install-sanad-sensor.ps1"}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={() =>
                    handleCopyCommand(
                      buildDotnetRunCommand("<ONE_TIME_TOKEN>", "ReadOnlyAssessor")
                    )
                  }
                  className="inline-flex items-center gap-1.5 min-h-[40px] px-3.5 py-2 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-surface)] text-xs font-bold cursor-pointer"
                >
                  <Copy className="w-3.5 h-3.5" />
                  <span>
                    {copiedCmd
                      ? isAr
                        ? "تم نسخ الأمر ✓"
                        : "Command Copied ✓"
                      : isAr
                      ? "نسخ أمر التشغيل (.NET 10)"
                      : "Copy .NET 10 Run Command"}
                  </span>
                </button>
              </div>
            </div>

            <pre
              dir="ltr"
              className="p-3.5 rounded-xl bg-[#141726] text-[#E6ECF5] font-mono-tech text-[11px] overflow-x-auto"
            >
              {buildDotnetRunCommand("<ONE_TIME_TOKEN>", "ReadOnlyAssessor")}
            </pre>

            {platformPublicKeyPem && (
              <div className="pt-1">
                <button
                  type="button"
                  onClick={() => setShowPubKey((prev) => !prev)}
                  className="inline-flex items-center gap-1.5 text-xs font-bold text-[var(--lapis-600)] hover:underline cursor-pointer"
                >
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>
                    {showPubKey
                      ? isAr
                        ? "إخفاء المفتاح العام لمنصة سَنَد (Ed25519 Public Key)"
                        : "Hide Platform Ed25519 Public Key"
                      : isAr
                      ? "عرض المفتاح العام للتحقق من توقيع الأوامر (Ed25519 Public Key)"
                      : "Show Platform Ed25519 Public Key"}
                  </span>
                </button>
                {showPubKey && (
                  <pre
                    dir="ltr"
                    className="mt-2 p-3 rounded-xl bg-[var(--bg-subtle)] font-mono-tech text-[11px] overflow-x-auto select-all"
                  >
                    {platformPublicKeyPem}
                  </pre>
                )}
              </div>
            )}
          </div>

          {/* Live Telemetry Section */}
          <div className="sanad-card p-5 sm:p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="font-bold text-base flex items-center gap-2">
                  <Radio className="w-4 h-4 text-[var(--secure)]" />
                  <span>
                    {isAr
                      ? "البيانات الحية الواردة من SiteSensor (Live Telemetry)"
                      : "Live SiteSensor Telemetry Feed"}
                  </span>
                </h2>
                <p className="text-xs text-[var(--text-secondary)]">
                  {isAr ? (
                    <>
                      يعرض فقط البيانات الحقيقية المرسلة عبر{" "}
                      <span className="font-mono-tech">POST /api/v1/agent/telemetry</span> من جهاز يعمل عليه{" "}
                      <span className="font-mono-tech">Sanad.SiteSensor</span> (بدون أي بيانات وهمية).
                    </>
                  ) : (
                    <>
                      Displays strictly real telemetry received via{" "}
                      <span className="font-mono-tech">POST /api/v1/agent/telemetry</span> from an active{" "}
                      <span className="font-mono-tech">Sanad.SiteSensor</span> instance.
                    </>
                  )}
                </p>
              </div>
              <button
                type="button"
                onClick={() => void loadSensorsAndJobs()}
                className="inline-flex items-center gap-1.5 min-h-[38px] px-3 py-1.5 rounded-xl border border-[var(--border-subtle)] text-xs font-bold cursor-pointer hover:border-[var(--lapis-600)]"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>{isAr ? "تحديث القراءات الحية" : "Refresh Live Feed"}</span>
              </button>
            </div>

            {liveTelemetry.length === 0 ? (
              <div className="p-6 rounded-xl bg-[var(--bg-subtle)]/50 border border-dashed border-[var(--border-strong)] text-center space-y-2">
                <div className="text-sm font-bold">
                  {isAr
                    ? "لم يتصل أي SiteSensor حي بعد لإرسال بيانات فعلية من جهازك"
                    : "No live SiteSensor has streamed host telemetry yet"}
                </div>
                <p className="text-xs text-[var(--text-secondary)] max-w-xl mx-auto leading-relaxed">
                  {isAr
                    ? "البيانات الظاهرة في باقي لوحات المعاينة هي بيئة اختبار جاهزة للعرض فقط. لرؤية بيانات جهازك الحقيقية هنا، اضغط «توليد سينسور جديد (Token)» وشغّل Sanad.SiteSensor على جهازك."
                    : "Click 'Enroll New Sensor (Token)' above and run Sanad.SiteSensor on your machine to view live OS details, IPv4 addresses, ARP neighbors, services, and firewall rules here."}
                </p>
              </div>
            ) : (
              <div className="space-y-4">
                {liveTelemetry.map((snap) => (
                  <div
                    key={snap.sensorId}
                    className="p-4 rounded-xl border border-[var(--secure)]/35 bg-[var(--bg-surface)] space-y-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge
                          lang={lang}
                          kind="secure"
                          customLabel={isAr ? "بيانات حية من جهاز فعلي ✓" : "Live Host Telemetry ✓"}
                        />
                        <span className="font-mono-tech font-bold text-sm">{snap.hostName}</span>
                        <span className="font-mono-tech text-xs text-[var(--text-muted)]">
                          ({snap.sensorId} • {snap.agentMode})
                        </span>
                      </div>
                      <span className="font-mono-tech text-[11px] text-[var(--text-muted)]">
                        {isAr ? "آخر استلام: " : "Last received: "}
                        {new Date(snap.receivedAtUtc).toLocaleString(isAr ? "ar-EG" : "en-US")}
                      </span>
                    </div>

                    <div className="text-xs text-[var(--text-secondary)] font-mono-tech">
                      OS: {snap.osVersion}
                    </div>

                    <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs">
                      <div className="p-2.5 rounded-lg bg-[var(--bg-subtle)]/60">
                        <div className="text-[var(--text-muted)]">
                          {isAr ? "عناوين IPv4" : "IPv4 Addresses"}
                        </div>
                        <div className="font-mono-tech font-bold mt-0.5">{snap.ipAddresses.length}</div>
                      </div>
                      <div className="p-2.5 rounded-lg bg-[var(--bg-subtle)]/60">
                        <div className="text-[var(--text-muted)]">
                          {isAr ? "أجهزة الشبكة (ARP)" : "ARP Neighbors"}
                        </div>
                        <div className="font-mono-tech font-bold mt-0.5">{snap.arpNeighbors.length}</div>
                      </div>
                      <div className="p-2.5 rounded-lg bg-[var(--bg-subtle)]/60">
                        <div className="text-[var(--text-muted)]">
                          {isAr ? "خدمات النظام" : "Services"}
                        </div>
                        <div className="font-mono-tech font-bold mt-0.5">{snap.services.length}</div>
                      </div>
                      <div className="p-2.5 rounded-lg bg-[var(--bg-subtle)]/60">
                        <div className="text-[var(--text-muted)]">
                          {isAr ? "قواعد Firewall" : "Firewall Rules"}
                        </div>
                        <div className="font-mono-tech font-bold mt-0.5">{snap.firewallRules.length}</div>
                      </div>
                      <div className="p-2.5 rounded-lg bg-[var(--bg-subtle)]/60">
                        <div className="text-[var(--text-muted)]">
                          {isAr ? "حسابات محلية" : "Local Users"}
                        </div>
                        <div className="font-mono-tech font-bold mt-0.5">{snap.localUsers.length}</div>
                      </div>
                    </div>

                    {snap.ipAddresses.length > 0 && (
                      <div className="text-xs">
                        <span className="font-bold text-[var(--text-secondary)]">
                          {isAr ? "العناوين المكتشفة: " : "Detected IPs: "}
                        </span>
                        <span className="font-mono-tech">{snap.ipAddresses.join(" • ")}</span>
                      </div>
                    )}

                    {snap.arpNeighbors.length > 0 && (
                      <div className="text-xs space-y-1">
                        <div className="font-bold text-[var(--text-secondary)]">
                          {isAr ? "عينة من الأجهزة المجاورة (ARP Neighbors):" : "Sample ARP Neighbors:"}
                        </div>
                        <div dir="ltr" className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 font-mono-tech text-[11px]">
                          {snap.arpNeighbors.slice(0, 6).map((n, idx) => (
                            <div
                              key={`${n.ip}-${idx}`}
                              className="px-2.5 py-1 rounded-lg bg-[var(--bg-subtle)]/50 flex justify-between"
                            >
                              <span>{n.ip}</span>
                              <span className="text-[var(--text-muted)]">{n.mac}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Signed Sensor Execution Job Queue */}
          <div className="sanad-card p-5 sm:p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="font-bold text-base">
                  {isAr
                    ? "طابور مهام التنفيذ الموقّعة (Signed SiteSensor Job Queue)"
                    : "Signed SiteSensor Execution Job Queue"}
                </h2>
                <p className="text-xs text-[var(--text-secondary)]">
                  {isAr
                    ? "كل أمر يكتمل توقيعه في غرفة الموافقات ينزل هنا تلقائياً بـ Nonce فريد + صلاحية زمنية (TTL) + توقيع Ed25519."
                    : "Every signed action from the Approval Room lands here with a unique Nonce, TTL, and Ed25519 signature for sensor pull."}
                </p>
              </div>
              <Link
                href={`/t/${tenantSlug}/approvals`}
                className="text-xs font-bold text-[var(--lapis-600)] hover:underline"
              >
                {isAr ? "غرفة الموافقات ←" : "Approval Room →"}
              </Link>
            </div>

            {jobs.length === 0 ? (
              <div className="p-6 rounded-xl bg-[var(--bg-subtle)]/50 text-center text-xs text-[var(--text-secondary)]">
                {isAr
                  ? "لا توجد مهام تنفيذ بعد — وقّع أي طلب في «غرفة الموافقات» وسيظهر هنا فوراً جاهزاً للسحب بواسطة السينسور."
                  : "No execution jobs queued yet — sign any request in the Approval Room to queue it here for sensor pickup."}
              </div>
            ) : (
              <div className="divide-y divide-[var(--border-subtle)] text-xs">
                {jobs.map((job) => (
                  <div key={job.id} className="py-3.5 space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono-tech font-bold text-[var(--lapis-600)]">{job.id}</span>
                        <SeverityBadge
                          lang={lang}
                          kind={job.status === "completed" ? "secure" : job.status === "failed" ? "critical" : "warning"}
                          customLabel={
                            job.status === "completed"
                              ? isAr
                                ? "مكتمل بالتقرير ✓"
                                : "Completed ✓"
                              : job.status === "queued"
                              ? isAr
                                ? "بانتظار سحب السينسور"
                                : "Queued for Sensor"
                              : job.status
                          }
                        />
                        <span className="font-mono-tech font-bold">{job.actionCode}</span>
                        <span className="text-[var(--text-muted)]">({job.approvalId})</span>
                        {job.requiredApprovalLevel && (
                          <span className="px-2 py-0.5 rounded-md bg-[var(--bg-subtle)] font-mono-tech text-[10px]">
                            {job.requiredApprovalLevel}
                          </span>
                        )}
                      </div>
                      <span className="font-mono-tech text-[11px] text-[var(--text-muted)]">
                        SHA-256: {job.payloadSha256.slice(0, 14)}…
                        {job.nonce ? ` • Nonce: ${job.nonce.slice(0, 8)}…` : ""}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[var(--text-secondary)]">
                      <span className="break-all">
                        {isAr ? "النطاق: " : "Scope: "}
                        {job.targetScope}
                      </span>
                      {job.expiresAtUtc && (
                        <span className="font-mono-tech text-[11px] text-[var(--text-muted)]">
                          {isAr ? "ينتهي: " : "Expires: "}
                          {new Date(job.expiresAtUtc).toLocaleTimeString(isAr ? "ar-EG" : "en-US")}
                        </span>
                      )}
                    </div>
                    {job.transcript && (
                      <pre
                        dir="ltr"
                        className="p-3 rounded-xl bg-[#141726] text-[#E6ECF5] font-mono-tech text-[11px] overflow-x-auto"
                      >
                        {job.transcript}
                      </pre>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {activeTab === "mcp" && (
        <div className="space-y-6">
          <div className="rounded-2xl border border-[var(--lapis-100)] bg-[var(--lapis-50)]/75 p-4 text-xs leading-relaxed">
            <strong>
              {isAr
                ? "بوابة MCP القياسية (Model Context Protocol — JSON-RPC 2.0 بدون أي نموذج AI):"
                : "Standard MCP Gateway (Model Context Protocol — JSON-RPC 2.0):"}
            </strong>{" "}
            {isAr
              ? "تعرض أدوات منصة سَنَد بصيغة MCP قياسية لأي عميل مستقبلي. أدوات القراءة فقط تعيد البيانات فوراً، بينما أدوات التعديل المحكومة تحوّل أي استدعاء تلقائياً إلى ظرف موافقة ثلاثي الأقفال."
              : "Exposes Sanad tools over standard MCP JSON-RPC 2.0. Read-only tools return telemetry immediately while mutation tools automatically generate a Three-Lock approval envelope."}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            <div className="lg:col-span-5 sanad-card p-4 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-[var(--border-subtle)]">
                <span className="font-bold text-sm">
                  {isAr ? `سجل أدوات MCP (${mcpTools.length})` : `MCP Tool Registry (${mcpTools.length})`}
                </span>
                <div className="flex gap-1.5">
                  <button
                    type="button"
                    onClick={() => void handleCallMcp("initialize")}
                    className="px-2.5 py-1 rounded-lg border border-[var(--border-subtle)] text-[11px] font-mono-tech font-bold cursor-pointer"
                  >
                    initialize
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleCallMcp("tools/list")}
                    className="px-2.5 py-1 rounded-lg border border-[var(--border-subtle)] text-[11px] font-mono-tech font-bold cursor-pointer"
                  >
                    tools/list
                  </button>
                </div>
              </div>

              {mcpTools.map((tool) => {
                const active = selectedTool === tool.name;
                return (
                  <button
                    key={tool.name}
                    type="button"
                    onClick={() => handleSelectMcpTool(tool)}
                    className={`w-full text-start p-3 rounded-xl border transition cursor-pointer space-y-1 ${
                      active
                        ? "bg-[var(--lapis-50)] border-[var(--lapis-600)]"
                        : "bg-[var(--bg-surface)] border-[var(--border-subtle)] hover:border-[var(--lapis-500)]"
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono-tech text-xs font-bold text-[var(--lapis-600)] break-all">
                        {tool.name}
                      </span>
                      <SeverityBadge
                        lang={lang}
                        kind={tool.accessMode === "read_only" ? "secure" : "warning"}
                        customLabel={
                          tool.accessMode === "read_only"
                            ? isAr
                              ? "قراءة فقط"
                              : "Read-Only"
                            : isAr
                            ? "محكوم بـ 3 أقفال"
                            : "3-Lock Gated"
                        }
                      />
                    </div>
                    <div className="font-bold text-xs">{localizeText(lang, tool.titleAr)}</div>
                    <div className="text-[11px] text-[var(--text-secondary)]">
                      {localizeText(lang, tool.descriptionAr)}
                    </div>
                  </button>
                );
              })}
            </div>

            <div className="lg:col-span-7 space-y-4 min-w-0">
              <div className="sanad-card p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2 font-bold text-sm min-w-0">
                    <Terminal className="w-4 h-4 text-[var(--lapis-600)] shrink-0" />
                    <span>{isAr ? "مختبر استدعاء MCP الحي:" : "Live MCP Console:"}</span>
                    <span className="font-mono-tech text-[var(--lapis-600)] break-all">
                      {selectedTool}
                    </span>
                  </div>
                  <button
                    type="button"
                    disabled={callingMcp}
                    onClick={() => void handleCallMcp("tools/call")}
                    className="inline-flex items-center gap-1.5 min-h-[40px] px-4 py-2 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] disabled:opacity-50 text-white text-xs font-bold cursor-pointer"
                  >
                    <Play className="w-3.5 h-3.5" />
                    <span>
                      {callingMcp
                        ? isAr
                          ? "جاري الاستدعاء…"
                          : "Calling…"
                        : isAr
                        ? "إرسال طلب tools/call"
                        : "Send tools/call"}
                    </span>
                  </button>
                </div>

                <div className="space-y-1.5">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    {isAr ? "معاملات الأداة (JSON Arguments)" : "Tool JSON Arguments"}
                  </label>
                  <textarea
                    dir="ltr"
                    rows={5}
                    value={mcpArgsText}
                    onChange={(e) => setMcpArgsText(e.target.value)}
                    className="w-full p-3 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] font-mono-tech text-xs outline-none focus:border-[var(--lapis-600)]"
                  />
                </div>

                {rpcRequestPreview && (
                  <div className="grid grid-cols-1 gap-3">
                    <div>
                      <div className="text-[11px] font-bold text-[var(--text-muted)] mb-1">
                        JSON-RPC 2.0 Request
                      </div>
                      <pre
                        dir="ltr"
                        className="p-3 rounded-xl bg-[var(--bg-subtle)] font-mono-tech text-[11px] overflow-x-auto max-h-40"
                      >
                        {rpcRequestPreview}
                      </pre>
                    </div>
                    <div>
                      <div className="text-[11px] font-bold text-[var(--text-muted)] mb-1">
                        JSON-RPC 2.0 Response
                      </div>
                      <pre
                        dir="ltr"
                        className="p-3.5 rounded-xl bg-[#141726] text-[#E6ECF5] font-mono-tech text-[11px] overflow-x-auto max-h-72"
                      >
                        {rpcResponseText}
                      </pre>
                    </div>
                  </div>
                )}
              </div>

              <div className="sanad-card p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-bold text-sm">
                    {isAr
                      ? `سجل استدعاءات MCP الموثّق (${mcpInvocations.length})`
                      : `Verified MCP Invocation Log (${mcpInvocations.length})`}
                  </span>
                  <span className="inline-flex items-center gap-1 text-[11px] text-[var(--text-muted)]">
                    <Lock className="w-3 h-3" />
                    {isAr ? "مربوط بسجل SHA-256" : "SHA-256 Audited"}
                  </span>
                </div>
                {mcpInvocations.length === 0 ? (
                  <div className="text-xs text-[var(--text-secondary)] py-3 text-center">
                    {isAr
                      ? "جرّب استدعاء أي أداة أعلاه لمشاهدة السجل الحي هنا."
                      : "Invoke any MCP tool above to inspect the audited log here."}
                  </div>
                ) : (
                  <div className="divide-y divide-[var(--border-subtle)] text-xs">
                    {mcpInvocations.slice(0, 10).map((inv) => (
                      <div key={inv.id} className="py-2.5 flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-mono-tech font-bold text-[var(--lapis-600)]">
                            {inv.toolName}
                          </span>
                          <SeverityBadge
                            lang={lang}
                            kind={
                              inv.status === "ok"
                                ? "secure"
                                : inv.status === "blocked_by_guard"
                                ? "critical"
                                : "warning"
                            }
                            customLabel={inv.status}
                          />
                        </div>
                        <div className="font-mono-tech text-[11px] text-[var(--text-muted)]">
                          {localizePersonName(lang, inv.actor)} • {inv.durationMs}ms
                          {inv.approvalId ? ` • ${inv.approvalId}` : ""}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Enroll New SiteSensor Modal */}
      <CenterModal
        open={enrollOpen}
        onClose={() => setEnrollOpen(false)}
        title={
          isAr
            ? "توليد شهادة وتوكن لسينسور جديد (SiteSensor)"
            : "Enroll New SiteSensor & Issue One-Time Token"
        }
        subtitle={
          isAr
            ? "التوكن يُعرض مرة واحدة فقط ويُحفظ على الخادم كبصمة SHA-256 مشفرة."
            : "The one-time token is shown once and persisted server-side strictly as a SHA-256 hash."
        }
      >
        {issuedCreds ? (
          <div className="space-y-4 text-xs">
            <div className="p-4 rounded-xl bg-[var(--secure-bg)] border border-[var(--secure)]/35 space-y-2">
              <div className="font-bold text-[var(--secure)]">
                {isAr ? "تم تسجيل السينسور بنجاح ✓" : "Sensor Enrolled Successfully ✓"}
              </div>
              <div>
                {isAr ? "معرّف السينسور (Agent ID): " : "Agent ID: "}
                <strong className="font-mono-tech">{issuedCreds.agentId}</strong>
              </div>
              <div>
                {isAr ? "التوكن لمرة واحدة (One-Time Token):" : "One-Time Token:"}
                <div
                  dir="ltr"
                  className="mt-1 p-2.5 rounded-lg bg-white border border-[var(--border-subtle)] font-mono-tech text-[11px] break-all select-all text-[#141726]"
                >
                  {issuedCreds.oneTimeToken}
                </div>
              </div>
              <div className="pt-2">
                {isAr ? "أمر التشغيل المباشر (PowerShell / Terminal):" : "Direct Run Command (PowerShell / Terminal):"}
                <pre
                  dir="ltr"
                  className="mt-1 p-2.5 rounded-lg bg-[#141726] text-[#E6ECF5] font-mono-tech text-[10px] overflow-x-auto select-all"
                >
                  {buildDotnetRunCommand(issuedCreds.oneTimeToken, issuedCreds.mode)}
                </pre>
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() =>
                  downloadPowerShellInstaller(
                    issuedCreds.agentId,
                    issuedCreds.oneTimeToken,
                    issuedCreds.mode
                  )
                }
                className="flex-1 min-h-[42px] py-2.5 rounded-xl bg-[var(--lapis-600)] text-white font-bold inline-flex items-center justify-center gap-1.5 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                <span>{isAr ? "تحميل سكربت التشغيل (.ps1)" : "Download Runner Script (.ps1)"}</span>
              </button>
              <button
                type="button"
                onClick={() => setEnrollOpen(false)}
                className="min-h-[42px] px-4 py-2.5 rounded-xl border border-[var(--border-strong)] font-bold cursor-pointer"
              >
                {isAr ? "إغلاق" : "Close"}
              </button>
            </div>
          </div>
        ) : (
          <form onSubmit={handleEnrollSensor} className="space-y-4 text-xs">
            <div className="space-y-1">
              <label className="font-bold">
                {isAr ? "اسم الفرع / الموقع" : "Site / Branch Name"}
              </label>
              <input
                value={siteNameAr}
                onChange={(e) => setSiteNameAr(e.target.value)}
                className="w-full min-h-[42px] px-3 py-2.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] outline-none focus:border-[var(--lapis-600)]"
                required
              />
            </div>
            <div className="space-y-1">
              <label className="font-bold">
                {isAr ? "اسم السيرفر (FQDN / Hostname)" : "Server Hostname / FQDN"}
              </label>
              <input
                dir="ltr"
                value={hostName}
                onChange={(e) => setHostName(e.target.value)}
                className="w-full min-h-[42px] px-3 py-2.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] font-mono-tech outline-none focus:border-[var(--lapis-600)]"
                required
              />
            </div>
            <div className="space-y-1">
              <label className="font-bold">{isAr ? "وضع الصلاحية" : "Permission Mode"}</label>
              <select
                value={sensorMode}
                onChange={(e) =>
                  setSensorMode(e.target.value as "ReadOnlyAssessor" | "DelegatedOperator")
                }
                className="w-full min-h-[42px] px-3 py-2.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] outline-none"
              >
                <option value="ReadOnlyAssessor">
                  {isAr
                    ? "ReadOnlyAssessor (فحص قراءة فقط — gMSA)"
                    : "ReadOnlyAssessor (Read-Only Discovery — gMSA)"}
                </option>
                <option value="DelegatedOperator">
                  {isAr
                    ? "DelegatedOperator (تنفيذ أوامر موقّعة بـ 3 أقفال)"
                    : "DelegatedOperator (Executes 3-Lock Signed Jobs)"}
                </option>
              </select>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setEnrollOpen(false)}
                className="min-h-[40px] px-4 py-2 rounded-xl border border-[var(--border-subtle)] font-bold cursor-pointer"
              >
                {isAr ? "إلغاء" : "Cancel"}
              </button>
              <button
                type="submit"
                className="min-h-[40px] px-5 py-2 rounded-xl bg-[var(--lapis-600)] text-white font-bold cursor-pointer"
              >
                {isAr ? "توليد التوكن الآن" : "Issue Token Now"}
              </button>
            </div>
          </form>
        )}
      </CenterModal>
    </div>
  );
}

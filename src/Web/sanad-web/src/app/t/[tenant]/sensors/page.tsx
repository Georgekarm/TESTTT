"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useParams, useSearchParams } from "next/navigation";
import {
  Activity,
  CheckCircle2,
  Cpu,
  Lock,
  Play,
  Plus,
  Server,
  ShieldAlert,
  Terminal,
  Trash2,
} from "lucide-react";
import { CenterModal, SeverityBadge } from "@/components/ui/SanadPrimitives";
import { useSanad } from "@/lib/sanad-store";
import { api } from "@/lib/api";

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
  actionCode: string;
  targetScope: string;
  payloadSha256: string;
  status: "queued" | "dispatched" | "completed" | "failed";
  transcript: string | null;
  executedBySensor: string | null;
  createdAtUtc: string;
  completedAtUtc: string | null;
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
  const { refreshFromBackend } = useSanad();

  const initialTab: SensorTab = searchParams.get("tab") === "mcp" ? "mcp" : "sensors";
  const [activeTab, setActiveTab] = useState<SensorTab>(initialTab);

  // Sensors & Jobs State
  const [sensors, setSensors] = useState<SensorItem[]>([]);
  const [jobs, setJobs] = useState<SensorJobItem[]>([]);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Enroll Sensor Modal
  const [enrollOpen, setEnrollOpen] = useState(false);
  const [siteNameAr, setSiteNameAr] = useState("فرع المعادي الجديد");
  const [hostName, setHostName] = useState("SRV-SENSOR-MAA01.nile.local");
  const [sensorMode, setSensorMode] = useState<"ReadOnlyAssessor" | "DelegatedOperator">("DelegatedOperator");
  const [issuedCreds, setIssuedCreds] = useState<{ agentId: string; oneTimeToken: string } | null>(null);

  // MCP JSON-RPC 2.0 Inspector State (ZERO AI!)
  const [mcpTools, setMcpTools] = useState<McpToolItem[]>([]);
  const [mcpInvocations, setMcpInvocations] = useState<McpInvocationItem[]>([]);
  const [selectedTool, setSelectedTool] = useState<string>("sanad.firewall.analyze_anomalies");
  const [mcpArgsText, setMcpArgsText] = useState<string>("{}");
  const [rpcRequestPreview, setRpcRequestPreview] = useState<string>("");
  const [rpcResponseText, setRpcResponseText] = useState<string>("");
  const [callingMcp, setCallingMcp] = useState(false);

  const loadSensorsAndJobs = useCallback(async () => {
    try {
      const res = await api.getTenantSensors(tenantSlug);
      setSensors(res.sensors);
      setJobs(res.jobs);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "تعذر تحميل بيانات السينسورات.");
    }
  }, [tenantSlug]);

  const loadMcpRegistry = useCallback(async () => {
    try {
      const res = await api.getMcpHistory(tenantSlug);
      setMcpTools(res.tools);
      setMcpInvocations(res.invocations);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "تعذر تحميل بوابة MCP.");
    }
  }, [tenantSlug]);

  useEffect(() => {
    void loadSensorsAndJobs();
    void loadMcpRegistry();
  }, [loadSensorsAndJobs, loadMcpRegistry]);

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
        setStatusMsg(`تم تنفيذ استدعاء MCP (${selectedTool}) وتوثيقه في سجل التدقيق.`);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "تعذر تنفيذ طلب MCP JSON-RPC 2.0.");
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
      setIssuedCreds({ agentId: res.agentId, oneTimeToken: res.oneTimeToken });
      setStatusMsg(`تم توليد السينسور ${res.agentId} وحفظ بصمة التوكن بـ SHA-256 في قاعدة البيانات.`);
      await loadSensorsAndJobs();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "تعذر تسجيل السينسور الجديد.");
    }
  };

  const handlePingSensor = async (sensorId: string, executeNextQueuedJob: boolean) => {
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await api.pingSensor(tenantSlug, sensorId, executeNextQueuedJob);
      setStatusMsg(
        res.completedJob
          ? `نجحت النبضة (Seq #${res.lastSeq}) وتم سحب وتنفيذ المهمة الموقّعة وتوثيق التقرير التنفيذي (Transcript).`
          : `تم تأكيد نبضة السينسور ${sensorId} بنجاح (Sequence #${res.lastSeq}).`
      );
      await loadSensorsAndJobs();
      await refreshFromBackend();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "تعذر إرسال النبضة.");
    }
  };

  const handleRevokeSensor = async (sensorId: string) => {
    setErrorMsg(null);
    try {
      await api.revokeSensor(tenantSlug, sensorId);
      setStatusMsg(`تم سحب شهادة السينسور ${sensorId} فوراً ومنع أي اتصالات مستقبلية منه.`);
      await loadSensorsAndJobs();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "تعذر سحب شهادة السينسور.");
    }
  };

  const queuedJobsCount = jobs.filter((j) => j.status === "queued").length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="text-xs font-semibold text-[var(--text-muted)]">
            مساحة العمل / السينسورات المحلية وبوابة بروتوكول MCP
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1">
            الفروع والسينسورات وبوابة MCP
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-0.5">
            إدارة وكلاء الموقع (SiteSensors)، طابور المهام الموقّعة، ومعاينة حية لبروتوكول MCP JSON-RPC 2.0 (بدون أي نموذج AI).
          </p>
        </div>

        <button
          type="button"
          onClick={() => {
            setIssuedCreds(null);
            setEnrollOpen(true);
          }}
          className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-xs font-bold cursor-pointer"
        >
          <Plus className="w-4 h-4" />
          <span>توليد سينسور جديد (Token)</span>
        </button>
      </div>

      {/* Tab Switcher */}
      <div className="flex flex-wrap items-center gap-2 border-b border-[var(--border-subtle)] pb-3">
        <button
          type="button"
          onClick={() => setActiveTab("sensors")}
          className={`inline-flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-bold cursor-pointer transition ${
            activeTab === "sensors"
              ? "bg-[var(--lapis-600)] text-white"
              : "bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-secondary)]"
          }`}
        >
          <Server className="w-3.5 h-3.5" />
          <span>السينسورات وطابور التنفيذ ({sensors.length} • مهام: {jobs.length})</span>
        </button>
        <button
          type="button"
          onClick={() => setActiveTab("mcp")}
          className={`inline-flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-bold cursor-pointer transition ${
            activeTab === "mcp"
              ? "bg-[var(--lapis-600)] text-white"
              : "bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-secondary)]"
          }`}
        >
          <Cpu className="w-3.5 h-3.5" />
          <span>ديمو بوابة MCP (JSON-RPC 2.0 — {mcpTools.length} أدوات)</span>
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

      {/* TAB 1: SENSORS & SIGNED EXECUTION JOB QUEUE */}
      {activeTab === "sensors" && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {sensors.map((s) => (
              <div key={s.id} className="sanad-card p-6 space-y-4">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-3">
                    <div className="w-11 h-11 rounded-xl bg-[var(--lapis-50)] text-[var(--lapis-600)] flex items-center justify-center">
                      <Server className="w-5 h-5" />
                    </div>
                    <div>
                      <div className="font-bold text-base">{s.siteNameAr}</div>
                      <div className="font-mono-tech text-xs text-[var(--text-muted)]">
                        {s.id} • {s.hostName}
                      </div>
                    </div>
                  </div>
                  <SeverityBadge
                    kind={s.revoked ? "critical" : "secure"}
                    customLabel={s.revoked ? "مسحوب (Revoked)" : "متصل ✓"}
                  />
                </div>

                <div className="divide-y divide-[var(--border-subtle)] text-xs border-y border-[var(--border-subtle)]">
                  <div className="py-2.5 flex justify-between">
                    <span className="text-[var(--text-secondary)]">الإصدار والنقل</span>
                    <span className="font-mono-tech font-bold">{s.version} • {s.transport}</span>
                  </div>
                  <div className="py-2.5 flex justify-between">
                    <span className="text-[var(--text-secondary)]">وضع الصلاحية</span>
                    <span className="font-mono-tech font-bold text-[var(--lapis-600)]">{s.mode}</span>
                  </div>
                  <div className="py-2.5 flex justify-between">
                    <span className="text-[var(--text-secondary)]">تسلسل النبضات (Monotonic Seq)</span>
                    <span className="font-mono-tech font-bold">#{s.lastSeq}</span>
                  </div>
                  <div className="py-2.5 flex justify-between">
                    <span className="text-[var(--text-secondary)]">آخر نبضة موثّقة</span>
                    <span className="font-mono-tech">{new Date(s.lastHeartbeatUtc).toLocaleTimeString("ar-EG")}</span>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      disabled={s.revoked}
                      onClick={() => void handlePingSensor(s.id, false)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-[var(--border-strong)] hover:border-[var(--lapis-600)] disabled:opacity-40 font-bold cursor-pointer"
                    >
                      <Activity className="w-3.5 h-3.5" />
                      <span>اختبار نبضة</span>
                    </button>
                    {queuedJobsCount > 0 && !s.revoked && (
                      <button
                        type="button"
                        onClick={() => void handlePingSensor(s.id, true)}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[var(--lapis-600)] text-white font-bold cursor-pointer"
                      >
                        <Play className="w-3.5 h-3.5" />
                        <span>سحب وتنفيذ مهمة ({queuedJobsCount})</span>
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
                      <span>سحب الشهادة</span>
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>

          {/* Signed Sensor Execution Job Queue */}
          <div className="sanad-card p-6 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h2 className="font-bold text-base">طابور مهام التنفيذ الموقّعة (Signed SiteSensor Job Queue)</h2>
                <p className="text-xs text-[var(--text-secondary)]">
                  كل أمر يكتمل توقيعه في غرفة الموافقات ينزل هنا تلقائياً ببصمة SHA-256 ليسحبه السينسور المحلي ويعيد تقرير التنفيذ (Transcript).
                </p>
              </div>
              <Link
                href={`/t/${tenantSlug}/approvals`}
                className="text-xs font-bold text-[var(--lapis-600)] hover:underline"
              >
                غرفة الموافقات ←
              </Link>
            </div>

            {jobs.length === 0 ? (
              <div className="p-6 rounded-xl bg-[var(--bg-subtle)]/50 text-center text-xs text-[var(--text-secondary)]">
                لا توجد مهام تنفيذ بعد — وقّع أي طلب في «غرفة الموافقات» وسيظهر هنا فوراً جاهزاً للسحب بواسطة السينسور.
              </div>
            ) : (
              <div className="divide-y divide-[var(--border-subtle)] text-xs">
                {jobs.map((job) => (
                  <div key={job.id} className="py-3.5 space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono-tech font-bold text-[var(--lapis-600)]">{job.id}</span>
                        <SeverityBadge
                          kind={job.status === "completed" ? "secure" : job.status === "failed" ? "critical" : "warning"}
                          customLabel={
                            job.status === "completed"
                              ? "مكتمل بالتقرير ✓"
                              : job.status === "queued"
                              ? "بانتظار سحب السينسور"
                              : job.status
                          }
                        />
                        <span className="font-mono-tech font-bold">{job.actionCode}</span>
                        <span className="text-[var(--text-muted)]">({job.approvalId})</span>
                      </div>
                      <span className="font-mono-tech text-[11px] text-[var(--text-muted)]">
                        SHA-256: {job.payloadSha256.slice(0, 14)}…
                      </span>
                    </div>
                    <div className="text-[var(--text-secondary)]">النطاق: {job.targetScope}</div>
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

      {/* TAB 2: LIVE MCP PROTOCOL DEMO & INSPECTOR (JSON-RPC 2.0, ZERO AI) */}
      {activeTab === "mcp" && (
        <div className="space-y-6">
          <div className="rounded-2xl border border-[var(--lapis-100)] bg-[var(--lapis-50)]/75 p-4 text-xs leading-relaxed">
            <strong>بوابة MCP القياسية (Model Context Protocol — JSON-RPC 2.0 بدون أي نموذج AI):</strong>{" "}
            تعرض أدوات منصة سَنَد بصيغة MCP قياسية لأي عميل مستقبلي. أدوات <strong>القراءة فقط</strong> تعيد البيانات فوراً، بينما أدوات <strong>التعديل المحكومة</strong> ممنوعة برمجياً من التنفيذ المباشر وتحوّل أي استدعاء تلقائياً إلى <strong>ظرف موافقة ثلاثي الأقفال</strong>.
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            {/* Tool Catalog (5 cols) */}
            <div className="lg:col-span-5 sanad-card p-4 space-y-2.5">
              <div className="flex items-center justify-between pb-2 border-b border-[var(--border-subtle)]">
                <span className="font-bold text-sm">سجل أدوات MCP ({mcpTools.length})</span>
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
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono-tech text-xs font-bold text-[var(--lapis-600)]">
                        {tool.name}
                      </span>
                      <SeverityBadge
                        kind={tool.accessMode === "read_only" ? "secure" : "warning"}
                        customLabel={tool.accessMode === "read_only" ? "قراءة فقط" : "محكوم بـ 3 أقفال"}
                      />
                    </div>
                    <div className="font-bold text-xs">{tool.titleAr}</div>
                    <div className="text-[11px] text-[var(--text-secondary)]">{tool.descriptionAr}</div>
                  </button>
                );
              })}
            </div>

            {/* Live JSON-RPC 2.0 Console (7 cols) */}
            <div className="lg:col-span-7 space-y-4">
              <div className="sanad-card p-5 space-y-4">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 font-bold text-sm">
                    <Terminal className="w-4 h-4 text-[var(--lapis-600)]" />
                    <span>مختبر استدعاء MCP الحي:</span>
                    <span className="font-mono-tech text-[var(--lapis-600)]">{selectedTool}</span>
                  </div>
                  <button
                    type="button"
                    disabled={callingMcp}
                    onClick={() => void handleCallMcp("tools/call")}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] disabled:opacity-50 text-white text-xs font-bold cursor-pointer"
                  >
                    <Play className="w-3.5 h-3.5" />
                    <span>{callingMcp ? "جاري الاستدعاء…" : "إرسال طلب tools/call"}</span>
                  </button>
                </div>

                <div className="space-y-1.5">
                  <label className="text-xs font-bold text-[var(--text-secondary)]">
                    معاملات الأداة (JSON Arguments)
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

              {/* Persisted MCP Invocations Audit Table */}
              <div className="sanad-card p-5 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="font-bold text-sm">سجل استدعاءات MCP الموثّق ({mcpInvocations.length})</span>
                  <span className="inline-flex items-center gap-1 text-[11px] text-[var(--text-muted)]">
                    <Lock className="w-3 h-3" />
                    مربوط بسجل SHA-256
                  </span>
                </div>
                {mcpInvocations.length === 0 ? (
                  <div className="text-xs text-[var(--text-secondary)] py-3 text-center">
                    جرّب استدعاء أي أداة أعلاه لمشاهدة السجل الحي هنا.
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
                          {inv.actor} • {inv.durationMs}ms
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
        title="توليد شهادة وتوكن لسينسور جديد (SiteSensor)"
        subtitle="التوكن يُعرض مرة واحدة فقط ويُحفظ على الخادم كبصمة SHA-256 مشفرة."
      >
        {issuedCreds ? (
          <div className="space-y-4 text-xs">
            <div className="p-4 rounded-xl bg-[var(--secure-bg)] border border-[var(--secure)]/35 space-y-2">
              <div className="font-bold text-[var(--secure)]">تم تسجيل السينسور بنجاح ✓</div>
              <div>
                معرّف السينسور (Agent ID):{" "}
                <strong className="font-mono-tech">{issuedCreds.agentId}</strong>
              </div>
              <div>
                التوكن لمرة واحدة (One-Time Token):
                <div
                  dir="ltr"
                  className="mt-1 p-2.5 rounded-lg bg-white border border-[var(--border-subtle)] font-mono-tech text-[11px] break-all select-all text-[#141726]"
                >
                  {issuedCreds.oneTimeToken}
                </div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setEnrollOpen(false)}
              className="w-full py-2.5 rounded-xl bg-[var(--lapis-600)] text-white font-bold cursor-pointer"
            >
              تم الحفظ والإغلاق
            </button>
          </div>
        ) : (
          <form onSubmit={handleEnrollSensor} className="space-y-4 text-xs">
            <div className="space-y-1">
              <label className="font-bold">اسم الفرع / الموقع</label>
              <input
                value={siteNameAr}
                onChange={(e) => setSiteNameAr(e.target.value)}
                className="w-full px-3 py-2.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] outline-none focus:border-[var(--lapis-600)]"
                required
              />
            </div>
            <div className="space-y-1">
              <label className="font-bold">اسم السيرفر (FQDN / Hostname)</label>
              <input
                dir="ltr"
                value={hostName}
                onChange={(e) => setHostName(e.target.value)}
                className="w-full px-3 py-2.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] font-mono-tech outline-none focus:border-[var(--lapis-600)]"
                required
              />
            </div>
            <div className="space-y-1">
              <label className="font-bold">وضع الصلاحية</label>
              <select
                value={sensorMode}
                onChange={(e) =>
                  setSensorMode(e.target.value as "ReadOnlyAssessor" | "DelegatedOperator")
                }
                className="w-full px-3 py-2.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] outline-none"
              >
                <option value="ReadOnlyAssessor">ReadOnlyAssessor (فحص قراءة فقط — gMSA)</option>
                <option value="DelegatedOperator">DelegatedOperator (تنفيذ أوامر موقّعة بـ 3 أقفال)</option>
              </select>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setEnrollOpen(false)}
                className="px-4 py-2 rounded-xl border border-[var(--border-subtle)] font-bold cursor-pointer"
              >
                إلغاء
              </button>
              <button
                type="submit"
                className="px-5 py-2 rounded-xl bg-[var(--lapis-600)] text-white font-bold cursor-pointer"
              >
                توليد التوكن الآن
              </button>
            </div>
          </form>
        )}
      </CenterModal>
    </div>
  );
}

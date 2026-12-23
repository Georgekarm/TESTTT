"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import {
  AlertTriangle,
  CheckCircle2,
  Fingerprint,
  Lock,
  Network,
  Shield,
  Trash2,
  Users,
} from "lucide-react";
import { SeverityBadge } from "@/components/ui/SanadPrimitives";
import { api } from "@/lib/api";
import { useAuthSession } from "@/lib/auth-context";

interface WebhookItem {
  id: string;
  channelType: "telegram" | "teams" | "slack" | "webhook";
  label: string;
  maskedUrl: string;
  events: string[];
  enabled: boolean;
}

export default function WorkspaceSettingsPage() {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const { user } = useAuthSession();
  const [section, setSection] = useState<
    "team" | "approvers" | "risk" | "integrations" | "notifications"
  >("team");

  // Persisted SSRF-Safe Webhooks State
  const [webhooks, setWebhooks] = useState<WebhookItem[]>([]);
  const [channelType, setChannelType] = useState<"telegram" | "teams" | "slack" | "webhook">("teams");
  const [whLabel, setWhLabel] = useState("");
  const [whUrl, setWhUrl] = useState("");
  const [whStatus, setWhStatus] = useState<string | null>(null);
  const [whError, setWhError] = useState<string | null>(null);

  const loadWebhooks = useCallback(async () => {
    try {
      const res = await api.listWebhooks(tenantSlug);
      setWebhooks(res.webhooks);
    } catch {
      // Non-fatal
    }
  }, [tenantSlug]);

  useEffect(() => {
    if (section === "notifications") {
      void loadWebhooks();
    }
  }, [section, loadWebhooks]);

  const handleAddWebhook = async (e: React.FormEvent) => {
    e.preventDefault();
    setWhError(null);
    setWhStatus(null);
    try {
      await api.addWebhook(tenantSlug, {
        channelType,
        label: whLabel.trim(),
        url: whUrl.trim(),
        events: ["critical_incident", "approval_required", "sensor_alert"],
      });
      setWhLabel("");
      setWhUrl("");
      setWhStatus("تم حفظ قناة الإشعارات بنجاح بعد التحقق الأمني من الرابط (HTTPS عام فقط).");
      await loadWebhooks();
    } catch (err) {
      setWhError(err instanceof Error ? err.message : "تعذر حفظ قناة الإشعارات.");
    }
  };

  const handleDeleteWebhook = async (id: string) => {
    setWhError(null);
    try {
      await api.deleteWebhook(tenantSlug, id);
      setWhStatus("تم حذف قناة الإشعارات بنجاح.");
      await loadWebhooks();
    } catch (err) {
      setWhError(err instanceof Error ? err.message : "تعذر حذف القناة.");
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <div className="text-xs font-semibold text-[var(--text-muted)]">
          مساحة العمل / الإعدادات وحوكمة الأمان
        </div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1">
          إعدادات النيل للتجارة
        </h1>
        <p className="text-sm text-[var(--text-secondary)] mt-0.5">
          إدارة الفريق، الموافقين بالبصمة، مصفوفة الخطورة، وتكاملات الفايروول وقنوات الإشعارات المؤمّنة.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Side Menu (3 cols) */}
        <div className="lg:col-span-3 sanad-card p-3 space-y-1">
          {[
            { id: "team" as const, label: "الفريق والأدوار", Icon: Users },
            { id: "approvers" as const, label: "الموافقون والبصمات", Icon: Fingerprint },
            { id: "risk" as const, label: "سياسة الخطورة (26 إجراء)", Icon: Shield },
            { id: "integrations" as const, label: "التكاملات والشبكات", Icon: Network },
            { id: "notifications" as const, label: "قنوات الإشعارات (Webhooks)", Icon: Lock },
          ].map((item) => {
            const Icon = item.Icon;
            const active = section === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setSection(item.id)}
                className={`w-full text-start px-3.5 py-2.5 rounded-xl text-xs font-bold flex items-center gap-2.5 cursor-pointer ${
                  active
                    ? "bg-[var(--lapis-50)] text-[var(--lapis-600)]"
                    : "text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>

        {/* Content Panel (9 cols) */}
        <div className="lg:col-span-9 sanad-card p-6 space-y-5">
          {section === "team" && (
            <>
              <div className="flex items-center justify-between">
                <h2 className="font-bold text-base">أعضاء الفريق وصلاحياتهم (RBAC)</h2>
                <Link
                  href="/setup-security"
                  className="px-3.5 py-2 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold"
                >
                  إعداد البصمة والتأكيد المزدوج (2FA)
                </Link>
              </div>
              <div className="divide-y divide-[var(--border-subtle)] text-xs">
                {user && (
                  <div className="py-3.5 flex flex-wrap items-center justify-between gap-3 bg-[var(--lapis-50)]/45 px-3 rounded-xl">
                    <div>
                      <div className="font-bold text-sm">
                        {user.fullName} (حسابك النشط الآن)
                      </div>
                      <div className="text-[var(--text-secondary)]">
                        الدور الفعلي: <span className="font-mono-tech font-bold">{user.role}</span> •{" "}
                        <span className="font-mono-tech">{user.email}</span>
                      </div>
                    </div>
                    <SeverityBadge
                      kind={user.totpConfirmed ? "secure" : "warning"}
                      customLabel={user.totpConfirmed ? "TOTP 2FA مفعّل ✓" : "يوصى بتفعيل 2FA"}
                    />
                  </div>
                )}
                {[
                  {
                    name: "منى الشاذلي",
                    email: "mona@nile-trading.eg",
                    role: "الموافق الثاني للإجراءات الحرجة (Second Approver)",
                    passkey: "Touch ID P-256 + TOTP",
                  },
                  {
                    name: "طارق المنياوي",
                    email: "tarek@nile-trading.eg",
                    role: "المدير التنفيذي — قراءة بوابة الإدارة فقط (CEO Read-Only)",
                    passkey: "Passkey + TOTP",
                  },
                ].map((m) => (
                  <div
                    key={m.email}
                    className="py-3.5 flex flex-wrap items-center justify-between gap-3"
                  >
                    <div>
                      <div className="font-bold text-sm">{m.name}</div>
                      <div className="text-[var(--text-secondary)]">
                        {m.role} • <span className="font-mono-tech">{m.email}</span>
                      </div>
                    </div>
                    <SeverityBadge kind="secure" customLabel={m.passkey} />
                  </div>
                ))}
              </div>
            </>
          )}

          {section === "approvers" && (
            <div className="space-y-4">
              <h2 className="font-bold text-base">
                سجل مفاتيح البصمات المثبتة محلياً عند السينسور (SiteSensor TrustStore)
              </h2>
              <div className="p-4 rounded-xl bg-[var(--lapis-50)] border border-[var(--lapis-100)] text-xs leading-relaxed">
                <strong>قاعدة الحماية ضد اختراق السحابة:</strong> السينسور لا يقبل إضافة أي موافق جديد من السحابة إلا إذا كانت رسالة التحديث موقّعة رقمياً ببصمة WebAuthn الخاصة بموافق حالي مسجّل مسبقاً عند السينسور!
              </div>
              <div className="font-mono-tech text-xs space-y-2">
                <div className="p-3.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/50">
                  Approver #1: {user?.email || "admin@nile-trading.eg"} • Role: {user?.role || "msp_admin"}
                </div>
                <div className="p-3.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/50">
                  Approver #2: mona@nile-trading.eg • CredentialId: fido2-ecdsa-p256-3d17...8e90
                </div>
              </div>
            </div>
          )}

          {section === "risk" && (
            <div className="space-y-4">
              <h2 className="font-bold text-base">
                قائمة أكواد الإجراءات المعتمدة برمجياً (ActionCode Whitelist — Zero Raw Shell)
              </h2>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs font-mono-tech">
                {[
                  ["AD.OU.Create", "Low (بصمة واحدة)"],
                  ["AD.User.Offboard", "Medium (بصمة واحدة)"],
                  ["GPO.Custom.Apply", "Medium (بصمة واحدة)"],
                  ["PS.Script.Execute", "Medium / High (فحص PowerShell Guard)"],
                  ["SOC.Playbook.Execute", "High (بصمتان)"],
                  ["AD.Onboarding.BulkProvision", "High (بصمتان)"],
                  ["GPO.ApplyHardeningTemplate", "High (بصمتان)"],
                  ["FW.FortiGate.DisablePermissiveRule", "High (بصمتان)"],
                ].map(([code, tier]) => (
                  <div
                    key={code}
                    className="p-3 rounded-xl border border-[var(--border-subtle)] flex items-center justify-between"
                  >
                    <span className="font-bold">{code}</span>
                    <span className="font-sans text-[11px] text-[var(--lapis-600)] font-bold">
                      {tier}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {section === "integrations" && (
            <div className="space-y-4 text-xs">
              <h2 className="font-bold text-base">
                تكاملات البنية التحتية النشطة وبوابة MCP
              </h2>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="p-4 rounded-xl border border-[var(--border-subtle)] space-y-1">
                  <div className="font-bold">FortiGate / Sophos / Cisco Adapters</div>
                  <div className="font-mono-tech text-[var(--text-secondary)]">
                    10.10.20.1 (FG-100F) • 10.20.10.1 (Sophos XGS)
                  </div>
                </div>
                <div className="p-4 rounded-xl border border-[var(--border-subtle)] space-y-1">
                  <div className="font-bold">بوابة MCP القياسية (JSON-RPC 2.0)</div>
                  <div className="font-mono-tech text-[var(--text-secondary)]">
                    POST /api/v1/tenants/{tenantSlug}/mcp
                  </div>
                  <Link
                    href={`/t/${tenantSlug}/sensors?tab=mcp`}
                    className="inline-block text-[var(--lapis-600)] font-bold hover:underline pt-1"
                  >
                    فتح مختبر MCP التفاعلي ←
                  </Link>
                </div>
                <div className="p-4 rounded-xl border border-[var(--border-subtle)] space-y-1 sm:col-span-2">
                  <div className="font-bold">نطاقات رادار الشبكة والاستثناءات (OT/Medical Safe List)</div>
                  <div className="font-mono-tech text-[var(--text-secondary)]">
                    Allowed: 10.10.20.0/24, 10.20.10.0/24 | Excluded: 10.10.20.240/28
                  </div>
                </div>
              </div>
            </div>
          )}

          {section === "notifications" && (
            <div className="space-y-5">
              <div>
                <h2 className="font-bold text-base">
                  قنوات الإشعارات الخارجية المؤمّنة (Telegram / Teams / Slack / Webhook)
                </h2>
                <p className="text-xs text-[var(--text-secondary)] mt-0.5">
                  يُسمح فقط بروابط HTTPS عامة صالحة مع إخفاء الرابط السري بعد الحفظ ومنع أي عناوين داخلية.
                </p>
              </div>

              {whStatus && (
                <div className="p-3 rounded-xl bg-[var(--secure-bg)] border border-[var(--secure)]/35 text-xs font-bold text-[var(--secure)] flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>{whStatus}</span>
                </div>
              )}
              {whError && (
                <div className="p-3 rounded-xl bg-[var(--critical-bg)] border border-[var(--critical)]/35 text-xs font-bold text-[var(--critical)] flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  <span>{whError}</span>
                </div>
              )}

              <form onSubmit={handleAddWebhook} className="grid grid-cols-1 sm:grid-cols-12 gap-3 text-xs">
                <div className="sm:col-span-3 space-y-1">
                  <label className="font-bold">نوع القناة</label>
                  <select
                    value={channelType}
                    onChange={(e) =>
                      setChannelType(e.target.value as "telegram" | "teams" | "slack" | "webhook")
                    }
                    className="w-full px-3 py-2.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] outline-none"
                  >
                    <option value="teams">Microsoft Teams</option>
                    <option value="telegram">Telegram Bot</option>
                    <option value="slack">Slack Incoming</option>
                    <option value="webhook">Custom HTTPS Webhook</option>
                  </select>
                </div>
                <div className="sm:col-span-4 space-y-1">
                  <label className="font-bold">اسم القناة</label>
                  <input
                    value={whLabel}
                    onChange={(e) => setWhLabel(e.target.value)}
                    placeholder="مثال: غرفة طوارئ SOC"
                    required
                    className="w-full px-3 py-2.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] outline-none focus:border-[var(--lapis-600)]"
                  />
                </div>
                <div className="sm:col-span-5 space-y-1">
                  <label className="font-bold">رابط الـ Webhook (HTTPS عام فقط)</label>
                  <input
                    dir="ltr"
                    value={whUrl}
                    onChange={(e) => setWhUrl(e.target.value)}
                    placeholder="https://hooks.slack.com/services/..."
                    required
                    className="w-full px-3 py-2.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] font-mono-tech outline-none focus:border-[var(--lapis-600)]"
                  />
                </div>
                <div className="sm:col-span-12 flex justify-end">
                  <button
                    type="submit"
                    className="px-5 py-2.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white font-bold cursor-pointer"
                  >
                    حفظ قناة الإشعارات
                  </button>
                </div>
              </form>

              <div className="divide-y divide-[var(--border-subtle)] text-xs border-t border-[var(--border-subtle)] pt-2">
                {webhooks.length === 0 ? (
                  <div className="py-4 text-center text-[var(--text-secondary)]">
                    لا توجد قنوات إشعارات مضافة بعد.
                  </div>
                ) : (
                  webhooks.map((wh) => (
                    <div key={wh.id} className="py-3 flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <div className="font-bold">
                          {wh.label}{" "}
                          <span className="font-mono-tech text-[11px] text-[var(--lapis-600)]">
                            ({wh.channelType})
                          </span>
                        </div>
                        <div dir="ltr" className="font-mono-tech text-[11px] text-[var(--text-muted)]">
                          {wh.maskedUrl}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => void handleDeleteWebhook(wh.id)}
                        className="inline-flex items-center gap-1 text-[var(--critical)] font-bold hover:underline cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                        <span>حذف</span>
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

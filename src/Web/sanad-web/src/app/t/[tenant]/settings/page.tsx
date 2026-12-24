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
import { useSanad } from "@/lib/sanad-store";
import { localizePersonName } from "@/lib/i18n";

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
  const { lang } = useSanad();
  const isAr = lang === "ar";

  const [section, setSection] = useState<
    "team" | "approvers" | "risk" | "integrations" | "notifications"
  >("team");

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
      setWhStatus(
        isAr
          ? "تم حفظ قناة الإشعارات بنجاح بعد التحقق الأمني من الرابط (HTTPS عام فقط)."
          : "Notification channel saved after SSRF security validation (public HTTPS only)."
      );
      await loadWebhooks();
    } catch (err) {
      setWhError(
        err instanceof Error
          ? err.message
          : isAr ? "تعذر حفظ قناة الإشعارات." : "Unable to save notification channel."
      );
    }
  };

  const handleDeleteWebhook = async (id: string) => {
    setWhError(null);
    try {
      await api.deleteWebhook(tenantSlug, id);
      setWhStatus(
        isAr ? "تم حذف قناة الإشعارات بنجاح." : "Notification channel deleted successfully."
      );
      await loadWebhooks();
    } catch (err) {
      setWhError(
        err instanceof Error
          ? err.message
          : isAr ? "تعذر حذف القناة." : "Unable to delete notification channel."
      );
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <div className="text-xs font-semibold text-[var(--text-muted)]">
          {isAr
            ? "مساحة العمل / الإعدادات وحوكمة الأمان"
            : "Workspace / Settings & Security Governance"}
        </div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1">
          {isAr ? "إعدادات النيل للتجارة" : "Nile Trading Workspace Settings"}
        </h1>
        <p className="text-sm text-[var(--text-secondary)] mt-0.5">
          {isAr
            ? "إدارة الفريق، الموافقين بالبصمة، مصفوفة الخطورة، وتكاملات الفايروول وقنوات الإشعارات المؤمّنة."
            : "Manage RBAC team roles, hardware passkey approvers, action risk policy, firewall adapters, and SSRF-safe webhooks."}
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Side Menu (3 cols) */}
        <div className="lg:col-span-3 sanad-card p-3 flex lg:flex-col gap-1 overflow-x-auto">
          {[
            { id: "team" as const, label: isAr ? "الفريق والأدوار" : "Team & Roles", Icon: Users },
            { id: "approvers" as const, label: isAr ? "الموافقون والبصمات" : "Passkey Approvers", Icon: Fingerprint },
            { id: "risk" as const, label: isAr ? "سياسة الخطورة (26 إجراء)" : "Risk Policy (26 Actions)", Icon: Shield },
            { id: "integrations" as const, label: isAr ? "التكاملات والشبكات" : "Integrations & MCP", Icon: Network },
            { id: "notifications" as const, label: isAr ? "قنوات الإشعارات (Webhooks)" : "Alert Webhooks", Icon: Lock },
          ].map((item) => {
            const Icon = item.Icon;
            const active = section === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setSection(item.id)}
                className={`shrink-0 lg:w-full text-start px-3.5 py-2.5 min-h-[40px] rounded-xl text-xs font-bold flex items-center gap-2.5 cursor-pointer ${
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
        <div className="lg:col-span-9 sanad-card p-5 sm:p-6 space-y-5">
          {section === "team" && (
            <>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h2 className="font-bold text-base">
                  {isAr ? "أعضاء الفريق وصلاحياتهم (RBAC)" : "Team Members & RBAC Roles"}
                </h2>
                <Link
                  href="/setup-security"
                  className="px-3.5 py-2 min-h-[40px] inline-flex items-center rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold"
                >
                  {isAr ? "إعداد البصمة والتأكيد المزدوج (2FA)" : "Configure Passkey & 2FA"}
                </Link>
              </div>
              <div className="divide-y divide-[var(--border-subtle)] text-xs">
                {user && (
                  <div className="py-3.5 flex flex-wrap items-center justify-between gap-3 bg-[var(--lapis-50)]/45 px-3 rounded-xl">
                    <div className="min-w-0">
                      <div className="font-bold text-sm">
                        {localizePersonName(lang, user.fullName)}{" "}
                        {isAr ? "(حسابك النشط الآن)" : "(Your Active Session)"}
                      </div>
                      <div className="text-[var(--text-secondary)] break-all">
                        {isAr ? "الدور الفعلي:" : "Effective Role:"}{" "}
                        <span className="font-mono-tech font-bold">{user.role}</span> •{" "}
                        <span className="font-mono-tech">{user.email}</span>
                      </div>
                    </div>
                    <SeverityBadge
                      lang={lang}
                      kind={user.totpConfirmed ? "secure" : "warning"}
                      customLabel={
                        user.totpConfirmed
                          ? isAr ? "TOTP 2FA مفعّل ✓" : "TOTP 2FA Enabled ✓"
                          : isAr ? "يوصى بتفعيل 2FA" : "2FA Recommended"
                      }
                    />
                  </div>
                )}
                {[
                  {
                    name: isAr ? "منى الشاذلي" : "Mona El-Shazly",
                    email: "mona@nile-trading.eg",
                    role: isAr
                      ? "الموافق الثاني للإجراءات الحرجة (Second Approver)"
                      : "Second Approver for High-Risk Actions (Four-Eyes)",
                    passkey: "Touch ID P-256 + TOTP",
                  },
                  {
                    name: isAr ? "طارق المنياوي" : "Tarek El-Menyawi",
                    email: "tarek@nile-trading.eg",
                    role: isAr
                      ? "المدير التنفيذي — قراءة بوابة الإدارة فقط (CEO Read-Only)"
                      : "Chief Executive — Board Portal Read-Only",
                    passkey: "Passkey + TOTP",
                  },
                ].map((m) => (
                  <div
                    key={m.email}
                    className="py-3.5 flex flex-wrap items-center justify-between gap-3"
                  >
                    <div className="min-w-0">
                      <div className="font-bold text-sm">{m.name}</div>
                      <div className="text-[var(--text-secondary)] break-all">
                        {m.role} • <span className="font-mono-tech">{m.email}</span>
                      </div>
                    </div>
                    <SeverityBadge kind="secure" lang={lang} customLabel={m.passkey} />
                  </div>
                ))}
              </div>
            </>
          )}

          {section === "approvers" && (
            <div className="space-y-4">
              <h2 className="font-bold text-base">
                {isAr
                  ? "سجل مفاتيح البصمات المثبتة محلياً عند السينسور (SiteSensor TrustStore)"
                  : "Pinned Approver Public Keys on Local SiteSensor (TrustStore)"}
              </h2>
              <div className="p-4 rounded-xl bg-[var(--lapis-50)] border border-[var(--lapis-100)] text-xs leading-relaxed">
                <strong>
                  {isAr ? "قاعدة الحماية ضد اختراق السحابة:" : "Cloud-Compromise Protection Rule:"}
                </strong>{" "}
                {isAr
                  ? "السينسور لا يقبل إضافة أي موافق جديد من السحابة إلا إذا كانت رسالة التحديث موقّعة رقمياً ببصمة WebAuthn الخاصة بموافق حالي مسجّل مسبقاً عند السينسور!"
                  : "SiteSensor rejects any new cloud-pushed approver unless the enrollment envelope is cryptographically signed by an existing pinned hardware passkey!"}
              </div>
              <div className="font-mono-tech text-xs space-y-2" dir="ltr">
                <div className="p-3.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/50 break-all">
                  Approver #1: {user?.email || "admin@nile-trading.eg"} • Role: {user?.role || "msp_admin"}
                </div>
                <div className="p-3.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/50 break-all">
                  Approver #2: mona@nile-trading.eg • CredentialId: fido2-ecdsa-p256-3d17...8e90
                </div>
              </div>
            </div>
          )}

          {section === "risk" && (
            <div className="space-y-4">
              <h2 className="font-bold text-base">
                {isAr
                  ? "قائمة أكواد الإجراءات المعتمدة برمجياً (ActionCode Whitelist — Zero Raw Shell)"
                  : "Signed ActionCode Allowlist (Zero Arbitrary Shell Execution)"}
              </h2>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs font-mono-tech">
                {[
                  ["AD.OU.Create", isAr ? "Low (بصمة واحدة)" : "Low (1 Passkey)"],
                  ["AD.User.Offboard", isAr ? "Medium (بصمة واحدة)" : "Medium (1 Passkey)"],
                  ["GPO.Custom.Apply", isAr ? "Medium (بصمة واحدة)" : "Medium (1 Passkey)"],
                  ["PS.Script.Execute", isAr ? "Medium / High (فحص PowerShell Guard)" : "Medium / High (AST Guard)"],
                  ["SOC.Playbook.Execute", isAr ? "High (بصمتان)" : "High (2 Passkeys)"],
                  ["AD.Onboarding.BulkProvision", isAr ? "High (بصمتان)" : "High (2 Passkeys)"],
                  ["GPO.ApplyHardeningTemplate", isAr ? "High (بصمتان)" : "High (2 Passkeys)"],
                  ["FW.FortiGate.DisablePermissiveRule", isAr ? "High (بصمتان)" : "High (2 Passkeys)"],
                ].map(([code, tier]) => (
                  <div
                    key={code}
                    className="p-3 rounded-xl border border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-2"
                  >
                    <span className="font-bold break-all">{code}</span>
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
                {isAr
                  ? "تكاملات البنية التحتية النشطة وبوابة MCP"
                  : "Active Infrastructure Adapters & MCP Gateway"}
              </h2>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="p-4 rounded-xl border border-[var(--border-subtle)] space-y-1">
                  <div className="font-bold">FortiGate / Sophos / Cisco Adapters</div>
                  <div className="font-mono-tech text-[var(--text-secondary)]">
                    10.10.20.1 (FG-100F) • 10.20.10.1 (Sophos XGS)
                  </div>
                </div>
                <div className="p-4 rounded-xl border border-[var(--border-subtle)] space-y-1">
                  <div className="font-bold">
                    {isAr ? "بوابة MCP القياسية (JSON-RPC 2.0)" : "Standard MCP Gateway (JSON-RPC 2.0)"}
                  </div>
                  <div className="font-mono-tech text-[var(--text-secondary)] break-all" dir="ltr">
                    POST /api/v1/tenants/{tenantSlug}/mcp
                  </div>
                  <Link
                    href={`/t/${tenantSlug}/sensors?tab=mcp`}
                    className="inline-block text-[var(--lapis-600)] font-bold hover:underline pt-1"
                  >
                    {isAr ? "فتح مختبر MCP التفاعلي ←" : "Open Interactive MCP Lab ->"}
                  </Link>
                </div>
                <div className="p-4 rounded-xl border border-[var(--border-subtle)] space-y-1 sm:col-span-2">
                  <div className="font-bold">
                    {isAr
                      ? "نطاقات رادار الشبكة والاستثناءات (OT/Medical Safe List)"
                      : "Network Radar Subnets & OT/Medical Safe List"}
                  </div>
                  <div className="font-mono-tech text-[var(--text-secondary)]" dir="ltr">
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
                  {isAr
                    ? "قنوات الإشعارات الخارجية المؤمّنة (Telegram / Teams / Slack / Webhook)"
                    : "SSRF-Safe External Alert Channels (Telegram / Teams / Slack / Webhook)"}
                </h2>
                <p className="text-xs text-[var(--text-secondary)] mt-0.5">
                  {isAr
                    ? "يُسمح فقط بروابط HTTPS عامة صالحة مع إخفاء الرابط السري بعد الحفظ ومنع أي عناوين داخلية."
                    : "Only valid public HTTPS endpoints are permitted; secret tokens are masked immediately and internal IP ranges are blocked."}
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
                  <label className="font-bold">{isAr ? "نوع القناة" : "Channel Type"}</label>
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
                  <label className="font-bold">{isAr ? "اسم القناة" : "Channel Name"}</label>
                  <input
                    value={whLabel}
                    onChange={(e) => setWhLabel(e.target.value)}
                    placeholder={isAr ? "مثال: غرفة طوارئ SOC" : "e.g. SOC Incident Room"}
                    required
                    className="w-full px-3 py-2.5 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] outline-none focus:border-[var(--lapis-600)]"
                  />
                </div>
                <div className="sm:col-span-5 space-y-1">
                  <label className="font-bold">
                    {isAr ? "رابط الـ Webhook (HTTPS عام فقط)" : "Webhook URL (Public HTTPS Only)"}
                  </label>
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
                    className="px-5 py-2.5 min-h-[42px] rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white font-bold cursor-pointer"
                  >
                    {isAr ? "حفظ قناة الإشعارات" : "Save Alert Channel"}
                  </button>
                </div>
              </form>

              <div className="divide-y divide-[var(--border-subtle)] text-xs border-t border-[var(--border-subtle)] pt-2">
                {webhooks.length === 0 ? (
                  <div className="py-4 text-center text-[var(--text-secondary)]">
                    {isAr ? "لا توجد قنوات إشعارات مضافة بعد." : "No notification channels configured yet."}
                  </div>
                ) : (
                  webhooks.map((wh) => (
                    <div key={wh.id} className="py-3 flex flex-wrap items-center justify-between gap-2">
                      <div className="min-w-0">
                        <div className="font-bold">
                          {wh.label}{" "}
                          <span className="font-mono-tech text-[11px] text-[var(--lapis-600)]">
                            ({wh.channelType})
                          </span>
                        </div>
                        <div dir="ltr" className="font-mono-tech text-[11px] text-[var(--text-muted)] break-all">
                          {wh.maskedUrl}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => void handleDeleteWebhook(wh.id)}
                        className="inline-flex items-center gap-1 text-[var(--critical)] font-bold hover:underline cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                        <span>{isAr ? "حذف" : "Delete"}</span>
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

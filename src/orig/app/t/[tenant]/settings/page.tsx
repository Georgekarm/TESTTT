
import React, { useState } from "react";
import Link from "next/link";
import { Fingerprint, Lock, Network, Shield, Users } from "lucide-react";
import {
  PendingStageBanner,
  SeverityBadge,
} from "@orig/components/ui/SanadPrimitives";
import { useSanad } from "@orig/lib/sanad-store";

export default function WorkspaceSettingsPage() {
  const { lang } = useSanad();
  const [section, setSection] = useState<
    "team" | "approvers" | "risk" | "integrations" | "notifications"
  >("team");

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
          إدارة الفريق، الموافقين بالبصمة، مصفوفة الخطورة، وتكاملات الفايروول و Veeam.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Side Menu (3 cols) */}
        <div className="lg:col-span-3 sanad-card p-3 space-y-1">
          {[
            { id: "team" as const, label: "الفريق والأدوار", Icon: Users },
            { id: "approvers" as const, label: "الموافقون والبصمات", Icon: Fingerprint },
            { id: "risk" as const, label: "سياسة الخطورة (21 إجراء)", Icon: Shield },
            { id: "integrations" as const, label: "التكاملات والشبكات", Icon: Network },
            { id: "notifications" as const, label: "قنوات الإشعارات (Day 16)", Icon: Lock },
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
                <h2 className="font-bold text-base">أعضاء الفريق وصلاحياتهم</h2>
                <Link
                  href="/setup-security"
                  className="px-3.5 py-2 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold"
                >
                  إعداد البصمة والتأكيد المزدوج
                </Link>
              </div>
              <div className="divide-y divide-[var(--border-subtle)] text-xs">
                {[
                  {
                    name: "كريم عادل",
                    email: "karim@nile-trading.eg",
                    role: "مدير الشبكة وموافق أول (Admin + Approver)",
                    passkey: "Windows Hello P-256 + TOTP",
                  },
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
                  Approver #1: karim@nile-trading.eg • CredentialId: fido2-ecdsa-p256-9a81...c402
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
                قائمة الـ 21 كود إجراء المسموحة برمجياً (ActionCode Whitelist — Zero Raw Shell)
              </h2>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs font-mono-tech">
                {[
                  ["AD.OU.Create", "Low (بصمة واحدة)"],
                  ["AD.User.Create", "Medium (بصمة واحدة)"],
                  ["AD.User.UpdateSettings", "Medium (بصمة واحدة)"],
                  ["AD.User.Offboard", "Medium (بصمة واحدة)"],
                  ["AD.Group.AddMember (Privileged)", "High (بصمتان)"],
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
                تكاملات البنية التحتية النشطة (مع حماية SSRF وحظر عناوين Metadata)
              </h2>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="p-4 rounded-xl border border-[var(--border-subtle)] space-y-1">
                  <div className="font-bold">FortiGate / Sophos / Cisco Adapters</div>
                  <div className="font-mono-tech text-[var(--text-secondary)]">
                    10.10.20.1 (FG-100F) • 10.20.10.1 (Sophos XGS)
                  </div>
                </div>
                <div className="p-4 rounded-xl border border-[var(--border-subtle)] space-y-1">
                  <div className="font-bold">Veeam & Windows Server Backup EventWatcher</div>
                  <div className="font-mono-tech text-[var(--text-secondary)]">
                    VEEAM-SRV-01 (Event IDs 190, 4, 5, 9)
                  </div>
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
            <div className="space-y-4">
              <PendingStageBanner
                dayRange="Day 16 • قيد البناء في الأسبوع الثالث"
                titleAr="واجهة ربط قنوات الإشعارات الخارجية — التفعيل الفعلي للإرسال في اليوم ١٦"
                titleEn="Outbound Notification Channels — Live Dispatch Implementation on Day 16"
                detailAr="عملاً بقاعدة عدم كتابة أي زر وهمي يرجع True بدون تنفيذ: أزرار الاختبار لقنوات WebPush و Telegram و Microsoft Teams معطّلة بوضوح لحين ربط عامل الإرسال الفعلي في اليوم 16."
                detailEn="Buttons for live Telegram/Teams/WebPush test dispatch remain explicitly disabled until Day 16 worker wiring (no fake return-true mocks)."
                lang={lang}
              />
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

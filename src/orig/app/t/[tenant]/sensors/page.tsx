
import React from "react";
import Link from "next/link";
import { Lock, Plus, Server } from "lucide-react";
import { SeverityBadge } from "@orig/components/ui/SanadPrimitives";

export default function SitesAndSensorsPage() {
  const sensors = [
    {
      site: "فرع القاهرة الرئيسي",
      host: "SRV-SENSOR-CAI01.nile.local",
      version: "v1.0.2 (.NET 10 Native Service)",
      transport: "gRPC Bidirectional mTLS 1.3",
      mode: "ScopedRemediation (OU=Corp)",
      heartbeat: "منذ 12 ثانية",
      buffer: "DPAPI SQLite Encrypted (0 queued)",
    },
    {
      site: "فرع الإسكندرية",
      host: "SRV-SENSOR-ALX01.nile.local",
      version: "v1.0.2 (.NET 10 Native Service)",
      transport: "gRPC Bidirectional mTLS 1.3 (SignalR Fallback Ready)",
      mode: "ReadOnlyAssessor (gMSA Read-Only)",
      heartbeat: "منذ 19 ثانية",
      buffer: "DPAPI SQLite Encrypted (0 queued)",
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="text-xs font-semibold text-[var(--text-muted)]">
            مساحة العمل / الفروع والسينسورات المتصلة
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1">
            الفروع والسينسورات (SiteSensors)
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-0.5">
            اتصال صادر فقط بشهادات X.509 mTLS قصيرة العمر ومخزن محلي مشفر بـ Windows DPAPI.
          </p>
        </div>

        <Link
          href="/onboarding"
          className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold"
        >
          <Plus className="w-4 h-4" />
          <span>ربط فرع أو VM لاب جديد</span>
        </Link>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {sensors.map((s) => (
          <div key={s.site} className="sanad-card p-6 space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-3">
                <div className="w-11 h-11 rounded-xl bg-[var(--lapis-50)] text-[var(--lapis-600)] flex items-center justify-center">
                  <Server className="w-5 h-5" />
                </div>
                <div>
                  <div className="font-bold text-base">{s.site}</div>
                  <div className="font-mono-tech text-xs text-[var(--text-muted)]">
                    {s.host}
                  </div>
                </div>
              </div>
              <SeverityBadge kind="secure" customLabel="متصل" />
            </div>

            <div className="divide-y divide-[var(--border-subtle)] text-xs border-y border-[var(--border-subtle)]">
              <div className="py-2.5 flex justify-between">
                <span className="text-[var(--text-secondary)]">الإصدار</span>
                <span className="font-mono-tech font-bold">{s.version}</span>
              </div>
              <div className="py-2.5 flex justify-between">
                <span className="text-[var(--text-secondary)]">قناة الاتصال</span>
                <span className="font-mono-tech">{s.transport}</span>
              </div>
              <div className="py-2.5 flex justify-between">
                <span className="text-[var(--text-secondary)]">وضع الصلاحية المقفل</span>
                <span className="font-mono-tech font-bold text-[var(--lapis-600)]">
                  {s.mode}
                </span>
              </div>
              <div className="py-2.5 flex justify-between">
                <span className="text-[var(--text-secondary)]">آخر نبضة (Heartbeat)</span>
                <span>{s.heartbeat}</span>
              </div>
              <div className="py-2.5 flex justify-between">
                <span className="text-[var(--text-secondary)]">التخزين المؤقت المحلي</span>
                <span className="font-mono-tech">{s.buffer}</span>
              </div>
            </div>

            <div className="flex items-center justify-between text-xs">
              <span className="inline-flex items-center gap-1.5 text-[var(--text-muted)]">
                <Lock className="w-3.5 h-3.5" />
                8 بوابات تحقق محلي قبل أي تنفيذ
              </span>
              <span className="text-[var(--critical)] font-bold">
                سحب الشهادة يتطلب بصمة موافقين
              </span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

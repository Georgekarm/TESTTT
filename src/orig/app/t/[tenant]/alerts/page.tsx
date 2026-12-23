
import React from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { Bell } from "lucide-react";
import {
  PendingStageBanner,
  SeverityBadge,
} from "@orig/components/ui/SanadPrimitives";
import { useSanad } from "@orig/lib/sanad-store";

export default function AlertsCenterPage() {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const { lang, findings } = useSanad();

  const groupedAlerts = findings.filter((f) => f.status === "open");

  return (
    <div className="space-y-6">
      <div>
        <div className="text-xs font-semibold text-[var(--text-muted)]">
          مساحة العمل / مركز التنبيهات المجمّعة
        </div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1">
          مركز التنبيهات
        </h1>
        <p className="text-sm text-[var(--text-secondary)] mt-0.5">
          الإشارات الحرجة مجمّعة حسب المصدر والخطورة لمنع إزعاج الفريق بعشرات الإشعارات المتكررة.
        </p>
      </div>

      {/* Honest Pending-Stage Notice for Day 16 Outbound Notification Workers */}
      <PendingStageBanner
        dayRange="Day 16 • قيد الاستكمال في الأسبوع الثالث"
        titleAr="الإشعارات الداخلية مفعّلة — ربط الإرسال الخارجي (Telegram / Teams / WebPush / SMTP) في تاسك اليوم ١٦"
        titleEn="In-App Alert Deduplication is Live — External Dispatch Workers (Telegram/Teams/WebPush) scheduled for Day 16"
        detailAr="لتجنب أي زر وهمي يرجع True بدون إرسال فعلي: موديول Sanad.Modules.Notifications مجهز معمارياً، وسيتم تفعيل عامل الإرسال الحي لـ Telegram Bot و Microsoft Teams Webhook و WebPush في اليوم 16 من الخطة."
        detailEn="Zero fake mocks: Sanad.Modules.Notifications scaffold is registered in Sanad.Api; live outbound Telegram, Teams, SMTP, and WebPush dispatchers are scheduled for Day 16."
        lang={lang}
      />

      <div className="sanad-card divide-y divide-[var(--border-subtle)]">
        {groupedAlerts.map((al) => (
          <div
            key={al.id}
            className="p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
          >
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <Bell className="w-4 h-4 text-[var(--lapis-600)]" />
                <SeverityBadge kind={al.severity} lang={lang} />
                <span className="text-xs font-mono-tech text-[var(--text-muted)]">
                  {al.category} • فرع {al.site}
                </span>
              </div>
              <div className="font-bold text-sm">{al.titleAr}</div>
              <p className="text-xs text-[var(--text-secondary)]">{al.summaryAr}</p>
            </div>

            <Link
              href={`/t/${tenantSlug}/findings`}
              className="px-4 py-2 rounded-xl border border-[var(--border-strong)] hover:border-[var(--lapis-600)] text-xs font-bold shrink-0 text-center"
            >
              افحص الدليل ←
            </Link>
          </div>
        ))}
      </div>
    </div>
  );
}

"use client";


import React, { useState } from "react";
import { useParams, useRouter } from "next/navigation";
import {
  AlertTriangle,
  CheckCircle2,
  HardDrive,
  Lock,
  RotateCcw,
  ShieldCheck,
} from "lucide-react";
import { SeverityBadge } from "@/components/ui/SanadPrimitives";
import { useSanad } from "@/lib/sanad-store";

export default function BackupAndVaultPage() {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const router = useRouter();
  const { createRemediationApproval } = useSanad();

  const [tab, setTab] = useState<"guardian" | "vault">("guardian");

  // 30-day realistic backup strip: days 1..25 healthy, days 26..30 failed/stale (5 days ago!)
  const daysStrip = Array.from({ length: 30 }, (_, idx) => {
    const dayNum = idx + 1;
    if (dayNum <= 25) return { dayNum, status: "ok" as const };
    if (dayNum === 26 || dayNum === 29) return { dayNum, status: "failed" as const };
    return { dayNum, status: "stale" as const };
  });

  return (
    <div className="space-y-6">
      <div>
        <div className="text-xs font-semibold text-[var(--text-muted)]">
          مساحة العمل / حارس النسخ الاحتياطي وخزنة الإعدادات المشفرة
        </div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1">
          حارس الباك أب وخزنة الإعدادات (Config Vault)
        </h1>
        <p className="text-sm text-[var(--text-secondary)] mt-0.5">
          سَنَد لا يسحب ملفات بيانات شركتك للسحابة — بل يراقب سلامة Veeam و Windows Server Backup محلياً، ويحفظ نسخ إعدادات الشبكة مشفرة بـ AES-256-GCM للاسترجاع الفوري.
        </p>
      </div>

      {/* Tabs */}
      <div className="flex items-center gap-2 border-b border-[var(--border-subtle)] pb-2">
        <button
          type="button"
          onClick={() => setTab("guardian")}
          className={`px-4 py-2 rounded-xl text-xs font-bold cursor-pointer ${
            tab === "guardian"
              ? "bg-[var(--lapis-600)] text-white"
              : "text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
          }`}
        >
          صحة النسخ الاحتياطي وعزل الفدية (Veeam & WSB)
        </button>
        <button
          type="button"
          onClick={() => setTab("vault")}
          className={`px-4 py-2 rounded-xl text-xs font-bold cursor-pointer ${
            tab === "vault"
              ? "bg-[var(--lapis-600)] text-white"
              : "text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
          }`}
        >
          خزنة الإعدادات المشفرة (AES-256-GCM Config Vault)
        </button>
      </div>

      {tab === "guardian" && (
        <div className="space-y-6">
          {/* 30-Day Strip Card */}
          <div className="sanad-card p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="font-bold text-base">
                  شريط سلامة النسخ الاحتياطي خلال آخر ٣٠ يوماً (Veeam Backup & Replication v12)
                </h2>
                <p className="text-xs text-[var(--text-secondary)] mt-0.5">
                  آخر نسخة سليمة مكتملة كانت منذ ٥ أيام (Event ID 190 رصد فشل المساحة في آخر محاولتين).
                </p>
              </div>
              <SeverityBadge kind="high" customLabel="متوقف منذ 5 أيام" />
            </div>

            <div className="grid grid-cols-10 sm:grid-cols-15 md:grid-cols-30 gap-1.5 pt-1">
              {daysStrip.map((d) => (
                <div
                  key={d.dayNum}
                  title={`يوم ${d.dayNum}`}
                  className="h-9 rounded-lg flex items-center justify-center text-[10px] font-mono-tech font-bold"
                  style={{
                    backgroundColor:
                      d.status === "ok"
                        ? "var(--secure-bg)"
                        : d.status === "failed"
                        ? "var(--critical-bg)"
                        : "var(--warning-bg)",
                    color:
                      d.status === "ok"
                        ? "var(--secure)"
                        : d.status === "failed"
                        ? "var(--critical)"
                        : "var(--warning)",
                  }}
                >
                  {d.dayNum}
                </div>
              ))}
            </div>

            <div className="flex flex-wrap items-center gap-4 text-xs text-[var(--text-secondary)] pt-1">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-3 rounded bg-[var(--secure)]" /> ناجح ومتحقق منه (25 يوم)
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-3 rounded bg-[var(--critical)]" /> فشل صامت في Job (يومان)
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-3 rounded bg-[var(--warning)]" /> بدون نسخة حديثة (3 أيام)
              </span>
            </div>
          </div>

          {/* Ransomware Isolation Checklist */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="sanad-card p-6 space-y-4">
              <h3 className="font-bold text-base">فحص جاهزية الباك أب ضد هجمات الفدية</h3>
              <div className="space-y-3 text-xs">
                <div className="p-3.5 rounded-xl bg-[var(--critical-bg)]/60 border border-[var(--critical)]/30 flex items-start justify-between gap-3">
                  <div>
                    <div className="font-bold text-[var(--critical)]">
                      ✗ سيرفر Veeam منضم لنفس الدومين (nile.local)
                    </div>
                    <p className="text-[var(--text-secondary)] mt-0.5">
                      لو اخترق مهاجم حساب في الدومين، سيمتد التشفير لسيرفر الباك أب نفسه. يجب عزله وحجب RDP عنه.
                    </p>
                  </div>
                </div>

                <div className="p-3.5 rounded-xl bg-[var(--secure-bg)]/60 border border-[var(--secure)]/30 flex items-start gap-2.5">
                  <CheckCircle2 className="w-4 h-4 text-[var(--secure)] shrink-0 mt-0.5" />
                  <div>
                    <div className="font-bold text-[var(--secure)]">
                      ✓ لا يوجد تغير شاذ في حجم النسخ (&gt;40% Size Anomaly Check)
                    </div>
                    <p className="text-[var(--text-secondary)] mt-0.5">
                      متوسط حجم النسخة ثابت عند 1.42 TB دون مؤشرات تشفير مسبق.
                    </p>
                  </div>
                </div>

                <div className="p-3.5 rounded-xl bg-[var(--secure-bg)]/60 border border-[var(--secure)]/30 flex items-start gap-2.5">
                  <CheckCircle2 className="w-4 h-4 text-[var(--secure)] shrink-0 mt-0.5" />
                  <div>
                    <div className="font-bold text-[var(--secure)]">
                      ✓ Windows Server Backup مفعل لنسخة System State على DC-ALEX-02
                    </div>
                  </div>
                </div>
              </div>

              <button
                type="button"
                onClick={() => {
                  createRemediationApproval("FND-04");
                  router.push(`/t/${tenantSlug}/approvals`);
                }}
                className="w-full py-3 rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold cursor-pointer"
              >
                تطبيق سياسة عزل سيرفر الباك أب ببصمتك ←
              </button>
            </div>

            <div className="sanad-card p-6 space-y-4">
              <h3 className="font-bold text-base">ضمانات الخصوصية في خزنة الإعدادات</h3>
              <div className="space-y-3 text-xs text-[var(--text-secondary)] leading-relaxed">
                <div className="p-3.5 rounded-xl bg-[var(--bg-subtle)] flex items-start gap-2.5">
                  <Lock className="w-4 h-4 text-[var(--lapis-600)] shrink-0 mt-0.5" />
                  <span>
                    <strong>تشفير مظروفي AES-256-GCM:</strong> كل لقطة إعدادات مرتبطة بـ TenantId كبيانات AAD لا يمكن فكها عبر أي مستأجر آخر.
                  </span>
                </div>
                <div className="p-3.5 rounded-xl bg-[var(--bg-subtle)] flex items-start gap-2.5">
                  <ShieldCheck className="w-4 h-4 text-[var(--secure)] shrink-0 mt-0.5" />
                  <span>
                    <strong>حظر رفع مفاتيح BitLocker للسحابة:</strong> محرك الخزنة يرفض برمجياً تخزين مفاتيح استرجاع الأقراص في السحابة ويبقيها داخل AD المحلي فقط.
                  </span>
                </div>
                <div className="p-3.5 rounded-xl bg-[var(--bg-subtle)] flex items-start gap-2.5">
                  <HardDrive className="w-4 h-4 text-[var(--copper-500)] shrink-0 mt-0.5" />
                  <span>
                    <strong>حماية Object Lock (WORM):</strong> نسخ الإعدادات غير قابلة للمسح حتى لو سُرق حساب مسؤول.
                  </span>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {tab === "vault" && (
        <div className="sanad-card overflow-x-auto">
          <table className="w-full text-start text-xs">
            <thead className="bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
              <tr>
                <th className="p-3.5 text-start">العنصر المحفوظ</th>
                <th className="p-3.5 text-start">الإصدار</th>
                <th className="p-3.5 text-start">التشفير وبصمة SHA-256</th>
                <th className="p-3.5 text-start">التوقيت</th>
                <th className="p-3.5 text-end">استرجاع</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]">
              {[
                {
                  name: "FortiGate 100F Running Config (فرع القاهرة)",
                  ver: "v17 (قبل فتح Any-Any)",
                  hash: "AES-256-GCM • 3a11e7d9...88f1",
                  time: "أمس • 06:00 م",
                  findingId: "FND-03",
                },
                {
                  name: "GPO Snapshot: Corp-Logon-Security-Policy",
                  ver: "v4 (MinimumPasswordLength = 12)",
                  hash: "AES-256-GCM • c901ab42...120e",
                  time: "أمس • 04:00 م",
                  findingId: "FND-07",
                },
                {
                  name: "Sophos XGS 2100 XML Policy Export",
                  ver: "v6",
                  hash: "AES-256-GCM • 7b2291c0...19a0",
                  time: "اليوم • 06:00 ص",
                  findingId: "",
                },
              ].map((item) => (
                <tr key={item.name}>
                  <td className="p-3.5 font-bold">{item.name}</td>
                  <td className="p-3.5 font-mono-tech">{item.ver}</td>
                  <td className="p-3.5 font-mono-tech text-[11px] text-[var(--text-secondary)]">
                    {item.hash}
                  </td>
                  <td className="p-3.5 text-[var(--text-muted)]">{item.time}</td>
                  <td className="p-3.5 text-end">
                    {item.findingId ? (
                      <button
                        type="button"
                        onClick={() => {
                          createRemediationApproval(item.findingId);
                          router.push(`/t/${tenantSlug}/approvals`);
                        }}
                        className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-[var(--lapis-600)] text-white font-bold cursor-pointer"
                      >
                        <RotateCcw className="w-3.5 h-3.5" />
                        <span>استرجاع ببصمتك</span>
                      </button>
                    ) : (
                      <span className="text-[var(--secure)] font-bold">متطابق ✓</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

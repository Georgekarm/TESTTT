"use client";

import React, { useState } from "react";
import { useParams, useRouter } from "next/navigation";
import {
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
  const { lang, createRemediationApproval } = useSanad();
  const isAr = lang === "ar";

  const [tab, setTab] = useState<"guardian" | "vault">("guardian");

  const daysStrip = Array.from({ length: 30 }, (_, idx) => {
    const dayNum = idx + 1;
    if (dayNum <= 25) return { dayNum, status: "ok" as const };
    if (dayNum === 26 || dayNum === 29) return { dayNum, status: "failed" as const };
    return { dayNum, status: "stale" as const };
  });

  const vaultSnapshots = [
    {
      name: isAr
        ? "FortiGate 100F Running Config (فرع القاهرة)"
        : "FortiGate 100F Running Config (Cairo HQ)",
      ver: isAr ? "v17 (قبل فتح Any-Any)" : "v17 (Pre Any-Any Rule)",
      hash: "AES-256-GCM • 3a11e7d9...88f1",
      time: isAr ? "أمس • 06:00 م" : "Yesterday • 06:00 PM",
      findingId: "FND-03",
    },
    {
      name: "GPO Snapshot: Corp-Logon-Security-Policy",
      ver: "v4 (MinimumPasswordLength = 12)",
      hash: "AES-256-GCM • c901ab42...120e",
      time: isAr ? "أمس • 04:00 م" : "Yesterday • 04:00 PM",
      findingId: "FND-07",
    },
    {
      name: "Sophos XGS 2100 XML Policy Export",
      ver: "v6",
      hash: "AES-256-GCM • 7b2291c0...19a0",
      time: isAr ? "اليوم • 06:00 ص" : "Today • 06:00 AM",
      findingId: "",
    },
  ];

  return (
    <div className="space-y-6">
      <div>
        <div className="text-xs font-semibold text-[var(--text-muted)]">
          {isAr
            ? "مساحة العمل / حارس النسخ الاحتياطي وخزنة الإعدادات المشفرة"
            : "Workspace / Backup Guardian & Encrypted Config Vault"}
        </div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1">
          {isAr
            ? "حارس الباك أب وخزنة الإعدادات (Config Vault)"
            : "Backup Guardian & Config Vault"}
        </h1>
        <p className="text-sm text-[var(--text-secondary)] mt-0.5">
          {isAr
            ? "سَنَد لا يسحب ملفات بيانات شركتك للسحابة — بل يراقب سلامة Veeam و Windows Server Backup محلياً، ويحفظ نسخ إعدادات الشبكة مشفرة بـ AES-256-GCM للاسترجاع الفوري."
            : "Sanad never uploads your company files to the cloud — it monitors local Veeam and Windows Server Backup health and stores encrypted AES-256-GCM network config snapshots for instant rollback."}
        </p>
      </div>

      {/* Tabs */}
      <div className="flex flex-wrap items-center gap-2 border-b border-[var(--border-subtle)] pb-2">
        <button
          type="button"
          onClick={() => setTab("guardian")}
          className={`px-4 py-2 min-h-[40px] rounded-xl text-xs font-bold cursor-pointer ${
            tab === "guardian"
              ? "bg-[var(--lapis-600)] text-white"
              : "text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
          }`}
        >
          {isAr
            ? "صحة النسخ الاحتياطي وعزل الفدية (Veeam & WSB)"
            : "Backup Health & Ransomware Isolation (Veeam & WSB)"}
        </button>
        <button
          type="button"
          onClick={() => setTab("vault")}
          className={`px-4 py-2 min-h-[40px] rounded-xl text-xs font-bold cursor-pointer ${
            tab === "vault"
              ? "bg-[var(--lapis-600)] text-white"
              : "text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)]"
          }`}
        >
          {isAr
            ? "خزنة الإعدادات المشفرة (AES-256-GCM Config Vault)"
            : "Encrypted Config Vault (AES-256-GCM)"}
        </button>
      </div>

      {tab === "guardian" && (
        <div className="space-y-6">
          {/* 30-Day Strip Card */}
          <div className="sanad-card p-5 sm:p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="min-w-0">
                <h2 className="font-bold text-base">
                  {isAr
                    ? "شريط سلامة النسخ الاحتياطي خلال آخر ٣٠ يوماً (Veeam Backup & Replication v12)"
                    : "30-Day Backup Integrity Timeline (Veeam Backup & Replication v12)"}
                </h2>
                <p className="text-xs text-[var(--text-secondary)] mt-0.5">
                  {isAr
                    ? "آخر نسخة سليمة مكتملة كانت منذ ٥ أيام (Event ID 190 رصد فشل المساحة في آخر محاولتين)."
                    : "Last verified clean backup completed 5 days ago (Event ID 190 logged repository quota failures on the last two runs)."}
                </p>
              </div>
              <SeverityBadge
                kind="high"
                lang={lang}
                customLabel={isAr ? "متوقف منذ 5 أيام" : "Stale for 5 days"}
              />
            </div>

            <div className="grid grid-cols-6 sm:grid-cols-10 lg:grid-cols-[repeat(30,minmax(0,1fr))] gap-1.5 pt-1">
              {daysStrip.map((d) => (
                <div
                  key={d.dayNum}
                  title={isAr ? `يوم ${d.dayNum}` : `Day ${d.dayNum}`}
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
                <span className="w-3 h-3 rounded bg-[var(--secure)]" />{" "}
                {isAr ? "ناجح ومتحقق منه (25 يوم)" : "Healthy & Verified (25 days)"}
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-3 rounded bg-[var(--critical)]" />{" "}
                {isAr ? "فشل صامت في Job (يومان)" : "Silent Job Failure (2 days)"}
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-3 rounded bg-[var(--warning)]" />{" "}
                {isAr ? "بدون نسخة حديثة (3 أيام)" : "No Fresh Restore Point (3 days)"}
              </span>
            </div>
          </div>

          {/* Ransomware Isolation Checklist */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="sanad-card p-5 sm:p-6 space-y-4">
              <h3 className="font-bold text-base">
                {isAr ? "فحص جاهزية الباك أب ضد هجمات الفدية" : "Ransomware Resilience Checklist"}
              </h3>
              <div className="space-y-3 text-xs">
                <div className="p-3.5 rounded-xl bg-[var(--critical-bg)]/60 border border-[var(--critical)]/30 flex items-start justify-between gap-3">
                  <div>
                    <div className="font-bold text-[var(--critical)]">
                      {isAr
                        ? "✗ سيرفر Veeam منضم لنفس الدومين (nile.local)"
                        : "✗ Veeam server is joined to the production domain (nile.local)"}
                    </div>
                    <p className="text-[var(--text-secondary)] mt-0.5">
                      {isAr
                        ? "لو اخترق مهاجم حساب في الدومين، سيمتد التشفير لسيرفر الباك أب نفسه. يجب عزله وحجب RDP عنه."
                        : "If an attacker compromises a domain credential, ransomware can encrypt the backup repository directly. Isolate it and block inbound RDP."}
                    </p>
                  </div>
                </div>

                <div className="p-3.5 rounded-xl bg-[var(--secure-bg)]/60 border border-[var(--secure)]/30 flex items-start gap-2.5">
                  <CheckCircle2 className="w-4 h-4 text-[var(--secure)] shrink-0 mt-0.5" />
                  <div>
                    <div className="font-bold text-[var(--secure)]">
                      {isAr
                        ? "✓ لا يوجد تغير شاذ في حجم النسخ (>40% Size Anomaly Check)"
                        : "✓ No abnormal backup size spike (>40% Size Anomaly Check)"}
                    </div>
                    <p className="text-[var(--text-secondary)] mt-0.5">
                      {isAr
                        ? "متوسط حجم النسخة ثابت عند 1.42 TB دون مؤشرات تشفير مسبق."
                        : "Average backup delta remains stable at 1.42 TB with no pre-encryption spikes."}
                    </p>
                  </div>
                </div>

                <div className="p-3.5 rounded-xl bg-[var(--secure-bg)]/60 border border-[var(--secure)]/30 flex items-start gap-2.5">
                  <CheckCircle2 className="w-4 h-4 text-[var(--secure)] shrink-0 mt-0.5" />
                  <div>
                    <div className="font-bold text-[var(--secure)]">
                      {isAr
                        ? "✓ Windows Server Backup مفعل لنسخة System State على DC-ALEX-02"
                        : "✓ Windows Server Backup active for System State on DC-ALEX-02"}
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
                className="w-full py-3 min-h-[44px] rounded-xl bg-[var(--lapis-600)] text-white text-xs font-bold cursor-pointer"
              >
                {isAr
                  ? "تطبيق سياسة عزل سيرفر الباك أب ببصمتك ←"
                  : "Apply Backup Isolation Policy w/ Passkey ->"}
              </button>
            </div>

            <div className="sanad-card p-5 sm:p-6 space-y-4">
              <h3 className="font-bold text-base">
                {isAr ? "ضمانات الخصوصية في خزنة الإعدادات" : "Config Vault Privacy Guarantees"}
              </h3>
              <div className="space-y-3 text-xs text-[var(--text-secondary)] leading-relaxed">
                <div className="p-3.5 rounded-xl bg-[var(--bg-subtle)] flex items-start gap-2.5">
                  <Lock className="w-4 h-4 text-[var(--lapis-600)] shrink-0 mt-0.5" />
                  <span>
                    <strong>
                      {isAr ? "تشفير مظروفي AES-256-GCM:" : "Envelope AES-256-GCM Encryption:"}
                    </strong>{" "}
                    {isAr
                      ? "كل لقطة إعدادات مرتبطة بـ TenantId كبيانات AAD لا يمكن فكها عبر أي مستأجر آخر."
                      : "Every configuration snapshot binds TenantId as AAD so it can never be decrypted across tenants."}
                  </span>
                </div>
                <div className="p-3.5 rounded-xl bg-[var(--bg-subtle)] flex items-start gap-2.5">
                  <ShieldCheck className="w-4 h-4 text-[var(--secure)] shrink-0 mt-0.5" />
                  <span>
                    <strong>
                      {isAr ? "حظر رفع مفاتيح BitLocker للسحابة:" : "Zero Cloud BitLocker Recovery Storage:"}
                    </strong>{" "}
                    {isAr
                      ? "محرك الخزنة يرفض برمجياً تخزين مفاتيح استرجاع الأقراص في السحابة ويبقيها داخل AD المحلي فقط."
                      : "The vault programmatically blocks disk recovery keys from leaving your local Active Directory."}
                  </span>
                </div>
                <div className="p-3.5 rounded-xl bg-[var(--bg-subtle)] flex items-start gap-2.5">
                  <HardDrive className="w-4 h-4 text-[var(--copper-500)] shrink-0 mt-0.5" />
                  <span>
                    <strong>
                      {isAr ? "حماية Object Lock (WORM):" : "Immutable Object Lock (WORM):"}
                    </strong>{" "}
                    {isAr
                      ? "نسخ الإعدادات غير قابلة للمسح حتى لو سُرق حساب مسؤول."
                      : "Configuration backups cannot be wiped or altered even if an admin session is compromised."}
                  </span>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {tab === "vault" && (
        <div className="sanad-card overflow-x-auto">
          <table className="w-full min-w-[640px] text-start text-xs">
            <thead className="bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
              <tr>
                <th className="p-3.5 text-start">{isAr ? "العنصر المحفوظ" : "Vault Item"}</th>
                <th className="p-3.5 text-start">{isAr ? "الإصدار" : "Snapshot Version"}</th>
                <th className="p-3.5 text-start">
                  {isAr ? "التشفير وبصمة SHA-256" : "Encryption & SHA-256"}
                </th>
                <th className="p-3.5 text-start">{isAr ? "التوقيت" : "Captured At"}</th>
                <th className="p-3.5 text-end">{isAr ? "استرجاع" : "Rollback"}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]">
              {vaultSnapshots.map((item) => (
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
                        className="inline-flex items-center gap-1 px-3 py-1.5 min-h-[36px] rounded-lg bg-[var(--lapis-600)] text-white font-bold cursor-pointer"
                      >
                        <RotateCcw className="w-3.5 h-3.5" />
                        <span>{isAr ? "استرجاع ببصمتك" : "Restore w/ Passkey"}</span>
                      </button>
                    ) : (
                      <span className="text-[var(--secure)] font-bold">
                        {isAr ? "متطابق ✓" : "Matched ✓"}
                      </span>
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

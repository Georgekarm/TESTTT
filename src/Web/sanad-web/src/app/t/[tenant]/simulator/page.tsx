"use client";

import React from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import {
  Clock,
  Fingerprint,
  Flame,
  Server,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useSanad } from "@/lib/sanad-store";

export default function ThreatSimulationStudioPage() {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const { lang } = useSanad();
  const isAr = lang === "ar";

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="min-w-0">
          <div className="text-xs font-semibold text-[var(--text-muted)]">
            {isAr
              ? "مساحة العمل / مختبر محاكاة الهجمات والتوأم الرقمي"
              : "Workspace / Attack Simulation Lab"}
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1 leading-snug">
            {isAr ? "مختبر محاكاة الهجمات (Attack Simulation Lab)" : "Attack Simulation Lab"}
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-2">
            {isAr
              ? "موقوف مؤقتاً بدون أي أرقام تقديرية أو بيانات مصطنعة حتى ربط قراءات الشبكة الفعلية عبر SiteSensor."
              : "Temporarily paused with zero synthetic numbers until fed by live network telemetry from your SiteSensor."}
          </p>
        </div>

        <span className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-[var(--lapis-50)] border border-[var(--lapis-100)] text-xs font-bold text-[var(--lapis-600)]">
          <Clock className="w-3.5 h-3.5" />
          <span>{isAr ? "قريباً" : "Coming Soon"}</span>
        </span>
      </div>

      <div className="sanad-card-elevated p-6 sm:p-10 text-center space-y-6 max-w-3xl mx-auto">
        <div className="w-16 h-16 rounded-2xl bg-[var(--lapis-50)] border border-[var(--lapis-100)] text-[var(--lapis-600)] flex items-center justify-center mx-auto">
          <ShieldAlert className="w-8 h-8" />
        </div>

        <div className="space-y-2 max-w-xl mx-auto">
          <div className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-[var(--bg-subtle)] text-xs font-bold text-[var(--text-secondary)]">
            <ShieldCheck className="w-3.5 h-3.5 text-[var(--secure)]" />
            <span>
              {isAr
                ? "لا بيانات عشوائية — تشغيل حقيقي فقط في الإصدار القادم"
                : "Zero Mock Telemetry — Live Graph Simulation Next"}
            </span>
          </div>
          <h2 className="font-display text-xl sm:text-2xl font-bold pt-1">
            {isAr
              ? "مختبر محاكاة الهجمات قيد التطوير للمرحلة القادمة"
              : "Attack Path Simulation Launching Soon"}
          </h2>
          <p className="text-sm text-[var(--text-secondary)] leading-relaxed">
            {isAr ? (
              <>
                بناءً على مبدأ الدقة وعدم عرض أرقام اختراق وهمية، سيتم تفعيل محاكاة مسارات الهجوم فقط عندما تتوفر خريطة فعلية حية من{" "}
                <strong>SiteSensor</strong> داخل بيئة الاختبار المعزولة. يمكنك حالياً تشغيل الأدوات الفعلية العاملة بالأسفل.
              </>
            ) : (
              <>
                To keep every security metric verifiable, attack-path simulation will activate only once backed by a live{" "}
                <strong>SiteSensor</strong> topology graph. Meanwhile, explore our live operational tools below.
              </>
            )}
          </p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-start pt-2">
          <Link
            href={`/t/${tenantSlug}/sensors`}
            className="p-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] hover:border-[var(--lapis-600)] transition flex items-start gap-3"
          >
            <Server className="w-5 h-5 text-[var(--lapis-600)] shrink-0 mt-0.5" />
            <div>
              <div className="font-bold text-xs">
                {isAr ? "ربط وتشغيل SiteSensor الحقيقي" : "Connect Real SiteSensor"}
              </div>
              <div className="text-[11px] text-[var(--text-secondary)] mt-0.5">
                {isAr
                  ? "نزّل وشغّل الإيجنت لقراءة بيانات الجهاز والشبكة والخدمات الفعلية."
                  : "Download and run the local agent to stream real host, ARP, service, and firewall telemetry."}
              </div>
            </div>
          </Link>

          <Link
            href={`/t/${tenantSlug}/approvals`}
            className="p-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] hover:border-[var(--lapis-600)] transition flex items-start gap-3"
          >
            <Fingerprint className="w-5 h-5 text-[var(--lapis-600)] shrink-0 mt-0.5" />
            <div>
              <div className="font-bold text-xs">
                {isAr ? "غرفة الموافقات والتوقيع التشفيري" : "Cryptographic Approval Room"}
              </div>
              <div className="text-[11px] text-[var(--text-secondary)] mt-0.5">
                {isAr
                  ? "اختبر الأقفال الثلاثة وتوقيع WebAuthn/2FA وتسليم الأوامر للسينسور."
                  : "Test Three-Lock WebAuthn/2FA signing and Ed25519 job delivery to SiteSensor."}
              </div>
            </div>
          </Link>

          <Link
            href={`/t/${tenantSlug}/firewall`}
            className="p-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] hover:border-[var(--lapis-600)] transition flex items-start gap-3"
          >
            <Flame className="w-5 h-5 text-[var(--lapis-600)] shrink-0 mt-0.5" />
            <div>
              <div className="font-bold text-xs">
                {isAr ? "أجهزة وقواعد جدار الحماية" : "Firewall Rules & Appliances"}
              </div>
              <div className="text-[11px] text-[var(--text-secondary)] mt-0.5">
                {isAr
                  ? "فحص القواعد المفتوحة وتصدير تقارير الجدار الناري بصيغة CSV."
                  : "Audit risky Any-Any rules and export multi-vendor firewall rule tables to CSV."}
              </div>
            </div>
          </Link>

          <Link
            href={`/t/${tenantSlug}/findings`}
            className="p-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] hover:border-[var(--lapis-600)] transition flex items-start gap-3"
          >
            <ShieldCheck className="w-5 h-5 text-[var(--lapis-600)] shrink-0 mt-0.5" />
            <div>
              <div className="font-bold text-xs">
                {isAr ? "نتائج الأمان والاستجابة" : "Security Findings & Response"}
              </div>
              <div className="text-[11px] text-[var(--text-secondary)] mt-0.5">
                {isAr
                  ? "مراجعة نقاط الضعف وخطط العزل والتصعيد الفوري لغرفة الموافقات."
                  : "Review prioritized risks and dispatch signed remediation requests."}
              </div>
            </div>
          </Link>
        </div>
      </div>
    </div>
  );
}

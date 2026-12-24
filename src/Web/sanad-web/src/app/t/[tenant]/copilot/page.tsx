"use client";

import React from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import {
  Bot,
  Clock,
  FileCode2,
  Fingerprint,
  Server,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useSanad } from "@/lib/sanad-store";

export default function DedicatedCopilotChatPage() {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const { lang } = useSanad();
  const isAr = lang === "ar";

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="min-w-0">
          <div className="text-xs font-semibold text-[var(--text-muted)]">
            {isAr ? "مساحة العمل / المساعد الأمني الذكي" : "Workspace / Security AI Copilot"}
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold mt-1 leading-snug">
            {isAr ? "مساعد سَنَد الأمني الذكي" : "Sanad Security AI Copilot"}
          </h1>
          <p className="text-sm text-[var(--text-secondary)] mt-2">
            {isAr
              ? "قيد التجهيز للربط المباشر مع نموذجك الخاص المستضاف محلياً (بدون أي بيانات وهمية أو واجهات AI خارجية)."
              : "Prepared for direct integration with your private self-hosted model — zero mock answers or third-party AI leaks."}
          </p>
        </div>

        <span className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-[var(--lapis-50)] border border-[var(--lapis-100)] text-xs font-bold text-[var(--lapis-600)]">
          <Clock className="w-3.5 h-3.5" />
          <span>{isAr ? "قريباً" : "Coming Soon"}</span>
        </span>
      </div>

      <div className="sanad-card-elevated p-6 sm:p-10 text-center space-y-6 max-w-3xl mx-auto">
        <div className="w-16 h-16 rounded-2xl bg-[var(--lapis-50)] border border-[var(--lapis-100)] text-[var(--lapis-600)] flex items-center justify-center mx-auto">
          <Bot className="w-8 h-8" />
        </div>

        <div className="space-y-2 max-w-xl mx-auto">
          <div className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-[var(--bg-subtle)] text-xs font-bold text-[var(--text-secondary)]">
            <ShieldCheck className="w-3.5 h-3.5 text-[var(--secure)]" />
            <span>
              {isAr
                ? "بدون بيانات مصطنعة • جاهز للربط بـ Sanad-SecLM"
                : "Zero Synthetic Replies • Ready for Sanad-SecLM"}
            </span>
          </div>
          <h2 className="font-display text-xl sm:text-2xl font-bold pt-1">
            {isAr
              ? "المساعد الذكي قريباً مع نموذجك الخاص"
              : "Private Security Copilot Coming Soon"}
          </h2>
          <p className="text-sm text-[var(--text-secondary)] leading-relaxed">
            {isAr ? (
              <>
                تم إيقاف الردود الثابتة والبيانات التجريبية مؤقتاً حتى ربط المنصة مباشرة بنموذجك المدرّب محلياً عبر المتغيّر{" "}
                <span className="font-mono-tech font-bold text-[var(--text-primary)]">
                  SANAD_CUSTOM_MODEL_ENDPOINT
                </span>{" "}
                وبروتوكول MCP القياسي الموجود في صفحة السينسورات.
              </>
            ) : (
              <>
                Static canned replies are intentionally disabled until connected directly to your private model via{" "}
                <span className="font-mono-tech font-bold text-[var(--text-primary)]">
                  SANAD_CUSTOM_MODEL_ENDPOINT
                </span>{" "}
                and the standard MCP JSON-RPC 2.0 gateway available on the Sensors page.
              </>
            )}
          </p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-start pt-2">
          <Link
            href={`/t/${tenantSlug}/gpo`}
            className="p-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] hover:border-[var(--lapis-600)] transition flex items-start gap-3"
          >
            <FileCode2 className="w-5 h-5 text-[var(--lapis-600)] shrink-0 mt-0.5" />
            <div>
              <div className="font-bold text-xs">
                {isAr ? "منشئ سياسات GPO و PowerShell" : "GPO & PowerShell Studio"}
              </div>
              <div className="text-[11px] text-[var(--text-secondary)] mt-0.5">
                {isAr
                  ? "جهّز سياسة مخصّصة وولّد Prompt جاهز لموديلك + سكربت PowerShell مفحوص أمنياً."
                  : "Create custom policies, generate structured model prompts, and guard-scan PowerShell scripts."}
              </div>
            </div>
          </Link>

          <Link
            href={`/t/${tenantSlug}/sensors`}
            className="p-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] hover:border-[var(--lapis-600)] transition flex items-start gap-3"
          >
            <Server className="w-5 h-5 text-[var(--lapis-600)] shrink-0 mt-0.5" />
            <div>
              <div className="font-bold text-xs">
                {isAr ? "السينسورات الحية وبوابة MCP" : "Live Sensors & MCP Gateway"}
              </div>
              <div className="text-[11px] text-[var(--text-secondary)] mt-0.5">
                {isAr
                  ? "اربط SiteSensor الحقيقي واختبر بوابة أدوات MCP JSON-RPC 2.0."
                  : "Connect a real SiteSensor agent and test the MCP JSON-RPC 2.0 tool registry."}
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
                {isAr ? "غرفة الموافقات والأقفال الثلاثة" : "Three-Lock Approval Room"}
              </div>
              <div className="text-[11px] text-[var(--text-secondary)] mt-0.5">
                {isAr
                  ? "وقّع القرارات ببصمة WebAuthn أو رمز 2FA وقاعدة الموافقَين المختلفَين."
                  : "Sign actions with WebAuthn passkeys, 2FA, and server-enforced Four-Eyes control."}
              </div>
            </div>
          </Link>

          <Link
            href={`/t/${tenantSlug}/findings`}
            className="p-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-canvas)] hover:border-[var(--lapis-600)] transition flex items-start gap-3"
          >
            <ShieldAlert className="w-5 h-5 text-[var(--lapis-600)] shrink-0 mt-0.5" />
            <div>
              <div className="font-bold text-xs">
                {isAr ? "نتائج الأمان والتحقيق" : "Security Findings & Triage"}
              </div>
              <div className="text-[11px] text-[var(--text-secondary)] mt-0.5">
                {isAr
                  ? "تابع المخاطر المفتوحة وأرسل خطط الإصلاح مباشرة لغرفة الموافقات."
                  : "Inspect prioritized risks and dispatch signed remediation envelopes."}
              </div>
            </div>
          </Link>
        </div>
      </div>
    </div>
  );
}

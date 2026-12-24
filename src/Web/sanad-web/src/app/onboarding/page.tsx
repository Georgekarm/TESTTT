"use client";


import React, { useState } from "react";
import Link from "next/link";
import {
  ArrowLeft,
  ArrowRight,
  Clock,
  Copy,
  Download,
  Globe,
  Lock,
  Radio,
  ShieldCheck,
  Terminal,
  WifiOff,
} from "lucide-react";
import { SanadLogo } from "@/components/brand/SanadLogo";
import { useSanad } from "@/lib/sanad-store";

/**
 * Honest SiteSensor Pairing & Setup Page (/onboarding)
 * ZERO fake "Sensor Connected" states and ZERO fake progress bar scans!
 * 100% Bilingual AR/EN.
 */
export default function OnboardingWizardPage() {
  const { lang, setLang, backendLiveStatus } = useSanad();
  const isAr = lang === "ar";
  const BackIcon = isAr ? ArrowRight : ArrowLeft;
  const [copiedCode, setCopiedCode] = useState(false);

  const downloadRealGmsaScript = () => {
    const content = `# Sanad SiteSensor — Read-Only gMSA Delegation Script
# Review every single line before executing on your Windows Server Lab!
# Does NOT require Domain Admin for SiteSensor runtime.

$SensorHost = "SENSOR-01.nile.local"
New-ADServiceAccount -Name "gmsa-sanad" -DNSHostName $SensorHost -PrincipalsAllowedToRetrieveManagedPassword "Domain Computers"
Add-ADGroupMember -Identity "Event Log Readers" -Members "gmsa-sanad$"
Add-ADGroupMember -Identity "DHCP Users" -Members "gmsa-sanad$"
Write-Host "Sanad Read-Only gMSA configured safely." -ForegroundColor Green
`;
    const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "sanad-setup-gmsa-readonly.ps1";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="min-h-screen bg-[var(--bg-canvas)] text-[var(--text-primary)] flex flex-col justify-between">
      <header className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 sm:px-8 h-16 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2 sm:gap-3 min-w-0">
          <Link href="/" className="shrink-0">
            <SanadLogo size="sm" lang={lang} />
          </Link>
          <span className="hidden sm:inline text-xs font-bold text-[var(--text-muted)] truncate">
            / {isAr ? "ربط السينسور المحلي (SiteSensor)" : "SiteSensor Pairing"}
          </span>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setLang(isAr ? "en" : "ar")}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs font-bold cursor-pointer"
          >
            <Globe className="w-3.5 h-3.5 text-[var(--lapis-600)]" />
            <span>{isAr ? "EN" : "عربي"}</span>
          </button>
          <Link
            href="/"
            className="inline-flex items-center gap-1.5 text-xs font-bold text-[var(--text-secondary)] hover:text-[var(--lapis-600)]"
          >
            <BackIcon className="w-4 h-4" />
            <span>{isAr ? "العودة للرئيسية" : "Back Home"}</span>
          </Link>
        </div>
      </header>

      <main className="max-w-4xl w-full mx-auto px-4 sm:px-8 py-10 space-y-6">
        <div className="space-y-2">
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-bold bg-[var(--lapis-50)] text-[var(--lapis-600)]">
            <Terminal className="w-3.5 h-3.5" />
            <span>
              {isAr
                ? "لمسؤولي الشبكات ومهندسي الـ IT"
                : "For Network & IT Administrators"}
            </span>
          </span>
          <h1 className="font-display text-2xl sm:text-3xl font-bold">
            {isAr
              ? "تجهيز وربط سينسور سَنَد (Sanad.SiteSensor)"
              : "Prepare & Pair Sanad.SiteSensor"}
          </h1>
          <p className="text-sm text-[var(--text-secondary)]">
            {isAr
              ? "هنا بتجهّز حساب القراءة المقيد (gMSA) وتحصل على كود الربط عشان السينسور يتصل فعلياً من سيرفر شركتك أو معمل الـ VM."
              : "Configure your read-only gMSA delegation account and get your enrollment token so Sanad.SiteSensor connects directly from your server or VM lab."}
          </p>
        </div>

        {/* REAL Honest Connection Status Card — NEVER Fakes "Connected"! */}
        <div className="sanad-card p-6 border-s-4 border-s-[var(--warning)] flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-start gap-3.5">
            <div className="w-11 h-11 rounded-xl bg-[var(--warning-bg)] text-[var(--warning)] flex items-center justify-center shrink-0">
              <WifiOff className="w-5 h-5" />
            </div>
            <div className="space-y-1">
              <div className="font-bold text-sm">
                {isAr
                  ? "حالة السينسور الفعلية: لا يوجد سينسور متصل حالياً"
                  : "Live Sensor Status: No SiteSensor Connected Yet"}
              </div>
              <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
                {isAr
                  ? "لن يبدأ الفحص الحقيقي ولن يظهر «متصل» إلا بعد تثبيت وتشغيل خدمة Sanad.SiteSensor فعلياً على سيرفر داخل شبكتك وتوثيق شهادة mTLS."
                  : "No scan will run and no sensor will show as 'Connected' until Sanad.SiteSensor is actually installed on a server in your network and completes mTLS enrollment."}
              </p>
            </div>
          </div>

          <div className="shrink-0 text-xs font-mono-tech px-3 py-1.5 rounded-lg bg-[var(--bg-subtle)] text-[var(--text-secondary)] flex items-center gap-1.5">
            <Radio
              className="w-3.5 h-3.5"
              style={{
                color: backendLiveStatus.connected
                  ? "var(--secure)"
                  : "var(--text-muted)",
              }}
            />
            <span>API: {backendLiveStatus.connected ? "ONLINE" : "OFFLINE"}</span>
          </div>
        </div>

        {/* Step 1: Real Script + Pairing Token + Honest Coming Soon Installer */}
        <div className="grid grid-cols-1 md:grid-cols-12 gap-6">
          <div className="md:col-span-7 sanad-card p-6 space-y-5">
            <h2 className="font-bold text-base">
              {isAr
                ? "خطوات التجهيز الحقيقية على السيرفر"
                : "Real Server Preparation Steps"}
            </h2>

            <div className="space-y-3 text-xs">
              <div className="p-4 rounded-xl bg-[var(--bg-canvas)] border border-[var(--border-subtle)] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <div className="font-bold text-sm">
                    {isAr
                      ? "١. تنزيل سكربت صلاحيات القراءة فقط (gMSA)"
                      : "1. Download Read-Only gMSA Script"}
                  </div>
                  <div className="text-[var(--text-secondary)] mt-0.5">
                    {isAr
                      ? "سكربت PowerShell مفتوح وشفاف بصلاحيات محددة بدون الحاجة لكلمة مرور المدير الرئيسية."
                      : "Auditable PowerShell script using scoped permissions — no master admin password required."}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={downloadRealGmsaScript}
                  className="inline-flex items-center justify-center gap-1.5 min-h-[42px] px-3.5 py-2 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white font-bold shrink-0 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>{isAr ? "تنزيل .ps1" : "Download .ps1"}</span>
                </button>
              </div>

              <div className="p-4 rounded-xl bg-[var(--bg-canvas)] border border-dashed border-[var(--border-strong)] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <div className="font-bold text-sm flex flex-wrap items-center gap-2">
                    <span>
                      {isAr
                        ? "٢. حزمة التثبيت المباشرة (Sanad.SiteSensor.msi)"
                        : "2. Signed Windows Installer (Sanad.SiteSensor.msi)"}
                    </span>
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-[var(--warning-bg)] text-[var(--warning)] text-[10px]">
                      <Clock className="w-3 h-3" />
                      {isAr ? "قريباً" : "Coming Soon"}
                    </span>
                  </div>
                  <div className="text-[var(--text-secondary)] mt-0.5">
                    {isAr
                      ? "جاري تجهيز حزمة التثبيت الموقّعة رقمياً (MSI) لربطها مباشرة بسيرفر ويندوز."
                      : "Code-signed MSI installer for automated Windows Server enrollment is currently being packaged."}
                  </div>
                </div>
                <button
                  type="button"
                  disabled
                  className="min-h-[42px] px-3.5 py-2 rounded-xl bg-[var(--bg-subtle)] text-[var(--text-muted)] font-bold shrink-0 cursor-not-allowed"
                >
                  {isAr ? "قريباً" : "Soon"}
                </button>
              </div>
            </div>

            <div className="p-3.5 rounded-xl bg-[var(--secure-bg)] text-[var(--secure)] text-xs font-bold flex items-center gap-2">
              <Lock className="w-4 h-4 shrink-0" />
              <span>
                {isAr
                  ? "لا يوجد فحص وهمي هنا — الفحص يبدأ تلقائياً فور أول اتصال حقيقي من السينسور."
                  : "Zero simulated scans—real telemetry begins automatically after first live sensor handshake."}
              </span>
            </div>
          </div>

          {/* Right: One-Time Pairing Token + Optional Sandbox Workspace Jump */}
          <div className="md:col-span-5 space-y-4">
            <div className="sanad-card p-6 text-center space-y-3 bg-[var(--lapis-50)]/55 border-[var(--lapis-100)]">
              <div className="text-xs font-bold text-[var(--lapis-600)]">
                {isAr
                  ? "كود الربط المؤقت للمعمل (Enrollment Code)"
                  : "Lab Enrollment Token"}
              </div>
              <div className="font-mono-tech text-2xl font-bold tracking-widest py-2">
                NILE-7K4Q
              </div>
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard?.writeText("NILE-7K4Q");
                  setCopiedCode(true);
                  setTimeout(() => setCopiedCode(false), 2000);
                }}
                className="w-full py-2.5 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-xs font-bold inline-flex items-center justify-center gap-1.5 cursor-pointer"
              >
                <Copy className="w-3.5 h-3.5" />
                <span>
                  {copiedCode
                    ? isAr
                      ? "تم النسخ ✓"
                      : "Copied ✓"
                    : isAr
                      ? "نسخ كود الربط"
                      : "Copy Token"}
                </span>
              </button>
            </div>

            <div className="sanad-card p-5 space-y-3">
              <div className="text-xs font-bold">
                {isAr
                  ? "حابب تجرّب المنصة قبل تجهيز السيرفر؟"
                  : "Want to explore the console before lab setup?"}
              </div>
              <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
                {isAr
                  ? "تقدر تستكشف بيئة التجربة التفاعلية الجاهزة (شركة النيل للتجارة) وتشوف شجرة الـ AD، محرر الـ GPO، الفايروول، وتقارير A4 الآن."
                  : "Explore our interactive demo workspace (Nile Trading) with ADUC tree, 40+ Windows policies, multi-vendor firewalls, and printable A4 reports."}
              </p>
              <Link
                href="/t/nile-trading/today"
                className="block w-full py-2.5 rounded-xl bg-[var(--lapis-600)] hover:bg-[var(--lapis-700)] text-white text-center text-xs font-bold transition"
              >
                {isAr
                  ? "افتح بيئة التجربة التفاعلية ←"
                  : "Open Interactive Demo Console →"}
              </Link>
            </div>
          </div>
        </div>
      </main>

      <footer className="py-5 px-8 border-t border-[var(--border-subtle)] text-xs text-[var(--text-muted)] flex items-center justify-between">
        <span className="inline-flex items-center gap-1.5">
          <ShieldCheck className="w-3.5 h-3.5 text-[var(--lapis-600)]" />
          {isAr ? "سَنَد © 2026" : "Sanad © 2026"}
        </span>
        <span>Zero Fake Telemetry • Transparent Architecture</span>
      </footer>
    </div>
  );
}

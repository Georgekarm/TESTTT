
import React, { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import {
  AlertOctagon,
  AlertTriangle,
  Calculator,
  Check,
  CheckCircle2,
  ChevronDown,
  Clock,
  Fingerprint,
  Info,
  Laptop,
  Lock,
  Monitor,
  Search,
  Server,
  ShieldCheck,
  TrendingUp,
  X,
  Zap,
} from "lucide-react";
import type { NetworkMeasurementReport } from "@/lib/scoring-engine";

export type SeverityKind =
  | "critical"
  | "high"
  | "warning"
  | "secure"
  | "drift"
  | "info";

const SEVERITY_META: Record<
  SeverityKind,
  {
    ar: string;
    en: string;
    bg: string;
    fg: string;
    Icon: React.ComponentType<{ className?: string }>;
  }
> = {
  critical: {
    ar: "حرج",
    en: "Critical",
    bg: "var(--critical-bg)",
    fg: "var(--critical)",
    Icon: AlertOctagon,
  },
  high: {
    ar: "عالي",
    en: "High",
    bg: "var(--high-bg)",
    fg: "var(--high)",
    Icon: AlertTriangle,
  },
  warning: {
    ar: "متابعة",
    en: "Warning",
    bg: "var(--warning-bg)",
    fg: "var(--warning)",
    Icon: Clock,
  },
  secure: {
    ar: "سليم",
    en: "Secure",
    bg: "var(--secure-bg)",
    fg: "var(--secure)",
    Icon: CheckCircle2,
  },
  drift: {
    ar: "تعديل خارجي",
    en: "External Drift",
    bg: "var(--drift-bg)",
    fg: "var(--drift)",
    Icon: Zap,
  },
  info: {
    ar: "معلومة",
    en: "Info",
    bg: "var(--info-bg)",
    fg: "var(--info)",
    Icon: Info,
  },
};

export function SeverityBadge({
  kind,
  lang = "ar",
  customLabel,
}: {
  kind: SeverityKind;
  lang?: "ar" | "en";
  customLabel?: string;
}) {
  const meta = SEVERITY_META[kind];
  const Icon = meta.Icon;
  return (
    <span
      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold shrink-0"
      style={{
        backgroundColor: meta.bg,
        color: meta.fg,
      }}
    >
      <Icon className="w-3.5 h-3.5 shrink-0" />
      <span>{customLabel ?? (lang === "ar" ? meta.ar : meta.en)}</span>
    </span>
  );
}

/**
 * ShieldRing — Signature 300-degree Security Resilience Ring (UI_UX_SPEC Section 11.2)
 */
export function ShieldRing({
  score,
  size = 176,
  label,
  deltaText,
  onDark = false,
}: {
  score: number;
  size?: number;
  label?: string;
  deltaText?: string;
  onDark?: boolean;
}) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const strokeWidth = size >= 200 ? 13 : size >= 140 ? 10 : size >= 90 ? 7 : 5;
  const radius = (size - strokeWidth * 2 - 2) / 2;
  const circumference = 2 * Math.PI * radius;
  const arcFraction = 300 / 360; // 300-degree open shield arc
  const totalArc = circumference * arcFraction;
  const filledArc = totalArc * (clamped / 100);

  const ringColor =
    clamped < 55
      ? "var(--critical)"
      : clamped < 75
      ? "var(--warning)"
      : clamped >= 88
      ? "var(--secure)"
      : onDark
      ? "#7D92FF"
      : "var(--lapis-600)";

  return (
    <div
      className="relative inline-flex flex-col items-center justify-center select-none shrink-0"
      style={{ width: size, height: size }}
    >
      <svg
        width={size}
        height={size}
        viewBox={`0 0 ${size} ${size}`}
        className="block"
      >
        {/* Background 300° Track rotated so the 60° opening sits cleanly at the bottom */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={onDark ? "rgba(255,255,255,0.14)" : "var(--border-subtle)"}
          strokeWidth={strokeWidth}
          strokeDasharray={`${totalArc} ${circumference}`}
          strokeLinecap="round"
          transform={`rotate(120 ${size / 2} ${size / 2})`}
        />
        {/* Active Resilience Arc */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={ringColor}
          strokeWidth={strokeWidth}
          strokeDasharray={`${filledArc} ${circumference}`}
          strokeLinecap="round"
          transform={`rotate(120 ${size / 2} ${size / 2})`}
          style={{
            transition: "stroke-dasharray 720ms var(--ease-calm), stroke 400ms ease",
          }}
        />
      </svg>

      <div className="absolute inset-0 flex flex-col items-center justify-center text-center pointer-events-none">
        <span
          className={`font-display font-bold tabular-nums leading-none tracking-tight ${
            size >= 200
              ? "text-5xl"
              : size >= 140
              ? "text-4xl"
              : size >= 90
              ? "text-xl"
              : "text-[13px]"
          } ${onDark ? "text-white" : "text-[var(--text-primary)]"}`}
        >
          {clamped}%
        </span>
        {label && size >= 110 && (
          <span
            className={`text-xs font-medium mt-1 ${
              onDark ? "text-[#B9BDD4]" : "text-[var(--text-secondary)]"
            }`}
          >
            {label}
          </span>
        )}
        {deltaText && size >= 150 && (
          <span
            className="text-[11px] font-semibold mt-1 px-2 py-0.5 rounded-full"
            style={{
              backgroundColor: onDark
                ? "rgba(224, 130, 86, 0.2)"
                : "var(--copper-100)",
              color: onDark ? "#F5A37F" : "var(--copper-500)",
            }}
          >
            {deltaText}
          </span>
        )}
      </div>
    </div>
  );
}

/**
 * Honest Pending-Stage Notice — Zero Fake Mocks Rule!
 * Explicitly notifies the user when a UI surface corresponds to Days 16–23 upcoming backend work.
 */
export function PendingStageBanner({
  dayRange,
  titleAr,
  titleEn,
  detailAr,
  detailEn,
  lang = "ar",
}: {
  dayRange: string;
  titleAr: string;
  titleEn: string;
  detailAr: string;
  detailEn: string;
  lang?: "ar" | "en";
}) {
  return (
    <div
      className="rounded-xl border p-4 flex items-start gap-3.5"
      style={{
        backgroundColor: "var(--warning-bg)",
        borderColor: "rgba(217, 154, 11, 0.38)",
      }}
      role="status"
    >
      <div
        className="w-9 h-9 rounded-lg flex items-center justify-center shrink-0 mt-0.5"
        style={{
          backgroundColor: "rgba(217, 154, 11, 0.16)",
          color: "var(--warning)",
        }}
      >
        <Clock className="w-5 h-5" />
      </div>
      <div className="flex-1 min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-bold text-sm text-[var(--text-primary)]">
            {lang === "ar" ? titleAr : titleEn}
          </span>
          <span
            className="text-[11px] font-mono-tech font-semibold px-2 py-0.5 rounded-md border"
            style={{
              borderColor: "rgba(217, 154, 11, 0.45)",
              color: "var(--copper-600)",
              backgroundColor: "var(--bg-surface)",
            }}
          >
            {dayRange}
          </span>
        </div>
        <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
          {lang === "ar" ? detailAr : detailEn}
        </p>
      </div>
    </div>
  );
}

export function ThreeLocksStrip({
  platformSigned = true,
  primaryPasskeySigned = false,
  secondApproverRequired = false,
  secondApproverSigned = false,
  secondApproverName = "منى الشاذلي",
  lang = "ar",
}: {
  platformSigned?: boolean;
  primaryPasskeySigned?: boolean;
  secondApproverRequired?: boolean;
  secondApproverSigned?: boolean;
  secondApproverName?: string;
  lang?: "ar" | "en";
}) {
  const items = [
    {
      id: "platform",
      title: lang === "ar" ? "١. توقيع المنصة (Ed25519)" : "1. Platform Signature (Ed25519)",
      status: platformSigned
        ? lang === "ar"
          ? "تم التحقق رقمياً ✓"
          : "Cryptographically verified ✓"
        : lang === "ar"
        ? "في الانتظار"
        : "Pending",
      done: platformSigned,
      Icon: ShieldCheck,
    },
    {
      id: "engineer",
      title: lang === "ar" ? "٢. بصمتك (WebAuthn Passkey)" : "2. Your Passkey (WebAuthn)",
      status: primaryPasskeySigned
        ? lang === "ar"
          ? "موقّع ببصمة الجهاز ✓"
          : "Signed via hardware passkey ✓"
        : lang === "ar"
        ? "مستنية توقيعك"
        : "Awaiting your passkey",
      done: primaryPasskeySigned,
      Icon: Fingerprint,
    },
    {
      id: "second",
      title:
        lang === "ar"
          ? "٣. الموافق الثاني (Two-Person Rule)"
          : "3. Second Approver (Two-Person Rule)",
      status: !secondApproverRequired
        ? lang === "ar"
          ? "غير مطلوب لهذا المستوى"
          : "Not required for this risk tier"
        : secondApproverSigned
        ? lang === "ar"
          ? `وقّعت ${secondApproverName} ✓`
          : `Signed by ${secondApproverName} ✓`
        : lang === "ar"
        ? `بانتظار بصمة ${secondApproverName}`
        : `Awaiting ${secondApproverName}`,
      done: !secondApproverRequired || secondApproverSigned,
      Icon: Lock,
    },
  ];

  return (
    <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
      {items.map((lock) => {
        const Icon = lock.Icon;
        return (
          <div
            key={lock.id}
            className="rounded-xl border p-3.5 flex flex-col justify-between gap-2 transition-colors"
            style={{
              backgroundColor: lock.done ? "var(--secure-bg)" : "var(--bg-subtle)",
              borderColor: lock.done
                ? "rgba(26, 158, 111, 0.35)"
                : "var(--border-subtle)",
            }}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-bold text-[var(--text-primary)]">
                {lock.title}
              </span>
              <Icon
                className="w-4 h-4 shrink-0"
                style={{
                  color: lock.done ? "var(--secure)" : "var(--lapis-600)",
                }}
              />
            </div>
            <span
              className="text-[11px] font-semibold"
              style={{
                color: lock.done ? "var(--secure)" : "var(--text-secondary)",
              }}
            >
              {lock.status}
            </span>
          </div>
        );
      })}
    </div>
  );
}

export function SlideDrawer({
  open,
  onClose,
  title,
  subtitle,
  children,
  widthClass = "max-w-xl",
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  children: React.ReactNode;
  widthClass?: string;
}) {
  useEffect(() => {
    if (!open) return;
    const handler = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/45 backdrop-blur-[2px]"
      onClick={onClose}
    >
      <div
        className={`w-full ${widthClass} h-full overflow-y-auto bg-[var(--bg-surface)] border-s border-[var(--border-subtle)] p-6 shadow-2xl flex flex-col`}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 pb-4 border-b border-[var(--border-subtle)]">
          <div>
            <h3 className="text-lg font-bold text-[var(--text-primary)]">
              {title}
            </h3>
            {subtitle && (
              <p className="text-xs text-[var(--text-secondary)] mt-0.5">
                {subtitle}
              </p>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close drawer"
            className="p-2 rounded-lg hover:bg-[var(--bg-subtle)] text-[var(--text-secondary)] cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="flex-1 py-5">{children}</div>
      </div>
    </div>
  );
}

/**
 * MeasurementFormulaCard — Transparent mathematical breakdown showing HOW every % is measured
 * (Resilience %, Active Risk %, Remediation Progress %, and the 6 weighted infrastructure pillars = 100 pts / 33 rules)
 */
export function MeasurementBreakdownPanel({
  measurement,
  lang = "ar",
  compact = false,
}: {
  measurement: NetworkMeasurementReport;
  lang?: "ar" | "en";
  compact?: boolean;
}) {
  return (
    <div className="sanad-card p-5 sm:p-6 space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[var(--border-subtle)] pb-4">
        <div className="space-y-1">
          <div className="inline-flex items-center gap-1.5 text-xs font-bold text-[var(--lapis-600)]">
            <Calculator className="w-4 h-4" />
            <span>
              {lang === "ar"
                ? "منهجية القياس الرياضي الحتمي (بدون أي نسب عشوائية)"
                : "Deterministic Risk & Remediation Measurement Formula"}
            </span>
          </div>
          <h3 className="font-bold text-base text-[var(--text-primary)]">
            {lang === "ar"
              ? `فحص ${measurement.totalRulesAudited} قاعدة تقنية موزعة على ١٠٠ نقطة معيارية`
              : `${measurement.totalRulesAudited} Deterministic Checks Weighted Across 100 Standard Points`}
          </h3>
        </div>

        <div className="font-mono-tech text-xs px-3 py-1.5 rounded-xl bg-[var(--bg-subtle)] border border-[var(--border-subtle)] text-[var(--text-secondary)]">
          {lang === "ar"
            ? `الحصانة (${measurement.resilienceScore}%) = 100% − الخطر المفتوح (${measurement.activeRiskPercent}%)`
            : `Resilience (${measurement.resilienceScore}%) = 100% - Active Risk (${measurement.activeRiskPercent}%)`}
        </div>
      </div>

      {/* 3 Core Measured Percentages */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
        <div className="rounded-xl border border-[var(--critical)]/30 bg-[var(--critical-bg)]/55 p-4 space-y-1">
          <div className="text-xs font-bold text-[var(--critical)]">
            {lang === "ar" ? "١. نسبة الخطر المكشوف حالياً" : "1. Active Risk Exposure"}
          </div>
          <div className="font-display text-3xl font-bold tabular-nums text-[var(--critical)]">
            {measurement.activeRiskPercent}%
          </div>
          <div className="text-[11px] text-[var(--text-secondary)]">
            {lang === "ar"
              ? `مجموع أوزان ${measurement.openFindingsCount} ثغرات مفتوحة حالياً من ١٠٠ نقطة`
              : `Sum of ${measurement.openFindingsCount} open vulnerability weights out of 100`}
          </div>
        </div>

        <div className="rounded-xl border border-[var(--secure)]/30 bg-[var(--secure-bg)]/55 p-4 space-y-1">
          <div className="text-xs font-bold text-[var(--secure)] flex items-center gap-1">
            <TrendingUp className="w-3.5 h-3.5" />
            <span>
              {lang === "ar" ? "٢. نسبة ما تم علاجه من المخاطر" : "2. Risks Remediated"}
            </span>
          </div>
          <div className="font-display text-3xl font-bold tabular-nums text-[var(--secure)]">
            {measurement.remediationProgressPercent}%
          </div>
          <div className="text-[11px] text-[var(--text-secondary)]">
            {lang === "ar"
              ? `عولج ${measurement.remediatedRiskPoints} نقطة خطر من أصل ${measurement.initialDetectedRiskPoints} مكتشفة (${measurement.resolvedFindingsCount} ثغرات أُغلقت)`
              : `Closed ${measurement.remediatedRiskPoints} of ${measurement.initialDetectedRiskPoints} detected risk pts`}
          </div>
        </div>

        <div className="rounded-xl border border-[var(--lapis-500)]/30 bg-[var(--lapis-50)] p-4 space-y-1">
          <div className="text-xs font-bold text-[var(--lapis-600)]">
            {lang === "ar" ? "٣. نسبة حصانة وأمان الشبكة" : "3. Network Security Score"}
          </div>
          <div className="font-display text-3xl font-bold tabular-nums text-[var(--lapis-600)]">
            {measurement.resilienceScore}%
          </div>
          <div className="text-[11px] text-[var(--text-secondary)]">
            {lang === "ar"
              ? `${measurement.passedRulesCount} فحص سليم من أصل ${measurement.totalRulesAudited} (أول فحص كان ${measurement.baselineFirstScanScore}%)`
              : `${measurement.passedRulesCount}/${measurement.totalRulesAudited} checks passing (baseline was ${measurement.baselineFirstScanScore}%)`}
          </div>
        </div>
      </div>

      {/* 6 Weighted Pillars Table */}
      {!compact && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 pt-1">
          {measurement.pillars.map((p) => (
            <div
              key={p.id}
              className="p-3.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-subtle)]/45 space-y-2"
            >
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="font-bold text-[var(--text-primary)] truncate">
                  {lang === "ar" ? p.nameAr : p.nameEn}
                </span>
                <span className="font-mono-tech font-bold text-[var(--lapis-600)] shrink-0">
                  {p.earnedPoints}/{p.maxPoints} pt
                </span>
              </div>
              <div className="h-2 rounded-full bg-[var(--border-subtle)] overflow-hidden">
                <div
                  className="h-full rounded-full transition-all duration-500"
                  style={{
                    width: `${p.healthPercent}%`,
                    backgroundColor:
                      p.lostRiskPoints === 0
                        ? "var(--secure)"
                        : p.healthPercent >= 50
                        ? "var(--warning)"
                        : "var(--critical)",
                  }}
                />
              </div>
              <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
                <span>
                  {lang === "ar"
                    ? `${p.totalRulesCount} فحوصات`
                    : `${p.totalRulesCount} checks`}
                </span>
                <span
                  className="font-semibold"
                  style={{
                    color:
                      p.lostRiskPoints > 0 ? "var(--critical)" : "var(--secure)",
                  }}
                >
                  {p.lostRiskPoints > 0
                    ? lang === "ar"
                      ? `خصم خطر: −${p.lostRiskPoints}%`
                      : `Risk penalty: -${p.lostRiskPoints}%`
                    : lang === "ar"
                    ? "مكتمل 100% ✓"
                    : "100% Clean ✓"}
                </span>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

/**
 * CenterModal — Sleek animated centered dialog replacing clunky left/right slide drawers!
 */
export function CenterModal({
  open,
  onClose,
  title,
  subtitle,
  icon,
  size = "lg",
  footer,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  icon?: React.ReactNode;
  size?: "md" | "lg" | "xl";
  footer?: React.ReactNode;
  children: React.ReactNode;
}) {
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
  }, []);

  useEffect(() => {
    if (!open) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener("keydown", onKey);
    };
  }, [open, onClose]);

  if (!open || !mounted) return null;

  const widthMap = {
    md: "max-w-lg",
    lg: "max-w-2xl",
    xl: "max-w-4xl",
  };

  return createPortal(
    <div
      className="fixed inset-0 z-[100] flex items-center justify-center p-4 sm:p-6 bg-[#0B0F26]/60 backdrop-blur-sm animate-backdrop-fade"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
    >
      <div
        className={`w-full ${widthMap[size]} max-h-[88vh] flex flex-col rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] shadow-2xl overflow-hidden animate-modal-pop`}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="px-6 py-4 border-b border-[var(--border-subtle)] flex items-center justify-between gap-4 bg-[var(--bg-canvas)]/70 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            {icon && (
              <div className="w-10 h-10 rounded-xl bg-[var(--lapis-50)] border border-[var(--lapis-100)] text-[var(--lapis-600)] flex items-center justify-center shrink-0">
                {icon}
              </div>
            )}
            <div className="min-w-0">
              <h3 className="font-display font-bold text-base sm:text-lg text-[var(--text-primary)] truncate">
                {title}
              </h3>
              {subtitle && (
                <p className="text-xs text-[var(--text-secondary)] truncate mt-0.5">
                  {subtitle}
                </p>
              )}
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="p-2 rounded-xl hover:bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition cursor-pointer shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 min-h-0 overflow-y-auto px-6 py-5">{children}</div>

        {footer && (
          <div className="px-6 py-4 border-t border-[var(--border-subtle)] bg-[var(--bg-canvas)]/70 flex flex-wrap items-center justify-end gap-2.5 shrink-0">
            {footer}
          </div>
        )}
      </div>
    </div>,
    document.body
  );
}

export interface SanadSelectOption {
  value: string;
  label: string;
  sublabel?: string;
  badge?: string;
}

/**
 * SanadSelect — Custom animated RTL/LTR dropdown replacing ugly native browser <select> elements!
 */
export function SanadSelect({
  value,
  onChange,
  options,
  placeholder,
  searchable = false,
  className = "",
  compact = false,
  lang = "ar",
}: {
  value: string;
  onChange: (val: string) => void;
  options: SanadSelectOption[];
  placeholder?: string;
  searchable?: boolean;
  className?: string;
  compact?: boolean;
  lang?: "ar" | "en";
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const containerRef = useRef<HTMLDivElement | null>(null);
  const resolvedPlaceholder = placeholder ?? (lang === "ar" ? "اختر…" : "Select…");

  useEffect(() => {
    if (!open) return;
    const onOutside = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onOutside);
    return () => document.removeEventListener("mousedown", onOutside);
  }, [open]);

  const activeOpt = options.find((o) => o.value === value);
  const filtered = query.trim()
    ? options.filter(
        (o) =>
          o.label.toLowerCase().includes(query.toLowerCase()) ||
          (o.sublabel ?? "").toLowerCase().includes(query.toLowerCase())
      )
    : options;

  return (
    <div ref={containerRef} className={`relative ${className}`}>
      <button
        type="button"
        onClick={() => {
          setOpen((v) => !v);
          setQuery("");
        }}
        className={`w-full flex items-center justify-between gap-2 rounded-xl border bg-[var(--bg-surface)] text-start transition cursor-pointer ${
          compact ? "px-3 min-h-[38px] text-xs" : "px-3.5 min-h-[44px] text-xs sm:text-sm"
        } ${
          open
            ? "border-[var(--lapis-600)] ring-2 ring-[var(--lapis-600)]/15"
            : "border-[var(--border-subtle)] hover:border-[var(--border-strong)]"
        }`}
      >
        <span className="truncate font-semibold text-[var(--text-primary)]">
          {activeOpt ? activeOpt.label : resolvedPlaceholder}
        </span>
        <ChevronDown
          className={`w-4 h-4 text-[var(--text-muted)] shrink-0 transition-transform duration-200 ${
            open ? "rotate-180 text-[var(--lapis-600)]" : ""
          }`}
        />
      </button>

      {open && (
        <div className="absolute z-50 mt-1.5 w-full min-w-[210px] rounded-xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] shadow-xl overflow-hidden animate-modal-pop">
          {searchable && (
            <div className="p-2 border-b border-[var(--border-subtle)]">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-[var(--text-muted)] absolute top-1/2 -translate-y-1/2 start-2.5" />
                <input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder={lang === "ar" ? "ابحث…" : "Search…"}
                  className="w-full ps-8 pe-2.5 py-2 rounded-lg bg-[var(--bg-subtle)] text-xs outline-none"
                  autoFocus
                />
              </div>
            </div>
          )}
          <div className="max-h-60 overflow-y-auto p-1.5 space-y-0.5">
            {filtered.length === 0 ? (
              <div className="p-3 text-center text-xs text-[var(--text-muted)]">
                {lang === "ar" ? "لا توجد نتائج مطابقة" : "No matching results"}
              </div>
            ) : (
              filtered.map((opt) => {
                const selected = opt.value === value;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    onClick={() => {
                      onChange(opt.value);
                      setOpen(false);
                    }}
                    className={`w-full flex items-center justify-between gap-2 px-3 py-2.5 rounded-lg text-start transition cursor-pointer ${
                      selected
                        ? "bg-[var(--lapis-50)] text-[var(--lapis-600)]"
                        : "hover:bg-[var(--bg-subtle)] text-[var(--text-primary)]"
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="text-xs font-bold truncate">{opt.label}</div>
                      {opt.sublabel && (
                        <div className="text-[11px] text-[var(--text-muted)] truncate">
                          {opt.sublabel}
                        </div>
                      )}
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      {opt.badge && (
                        <span className="text-[10px] px-1.5 py-0.5 rounded bg-[var(--bg-subtle)] text-[var(--text-secondary)] font-semibold">
                          {opt.badge}
                        </span>
                      )}
                      {selected && <Check className="w-3.5 h-3.5 text-[var(--lapis-600)]" />}
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export interface PickableDeviceItem {
  id: string;
  hostname: string;
  ip: string;
  category: string;
  domainJoined: boolean;
  site: string;
}

/**
 * WorkstationPicker — Interactive visual picker for selecting Employee Allowed PCs
 * directly from discovered Network / Active Directory devices (ZERO manual typing!).
 */
export function WorkstationPicker({
  devices,
  selectedCsv,
  onChangeCsv,
  lang = "ar",
}: {
  devices: PickableDeviceItem[];
  selectedCsv: string;
  onChangeCsv: (nextCsv: string) => void;
  lang?: "ar" | "en";
}) {
  const [search, setSearch] = useState("");
  const isAll = selectedCsv.trim().toUpperCase() === "ALL" || selectedCsv.trim() === "";
  const selectedNames = isAll
    ? []
    : selectedCsv
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);

  const candidateDevices = devices.filter(
    (d) =>
      (d.category === "Workstation" || d.category === "Server") &&
      (!search.trim() ||
        d.hostname.toLowerCase().includes(search.toLowerCase()) ||
        d.ip.includes(search))
  );

  const shortHost = (h: string) => h.split(".")[0];

  const toggleHost = (hostname: string) => {
    const short = shortHost(hostname);
    const exists = selectedNames.some(
      (x) => x.toLowerCase() === short.toLowerCase()
    );
    const next = exists
      ? selectedNames.filter((x) => x.toLowerCase() !== short.toLowerCase())
      : [...selectedNames, short];
    onChangeCsv(next.length === 0 ? "ALL" : next.join(","));
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={() => onChangeCsv("ALL")}
            className={`px-3 min-h-[36px] rounded-lg text-xs font-bold transition cursor-pointer ${
              isAll
                ? "bg-[var(--lapis-600)] text-white"
                : "bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            }`}
          >
            {lang === "ar" ? "السماح من أي جهاز (ALL)" : "Allow Any Workstation (ALL)"}
          </button>
          {selectedNames.map((name) => (
            <span
              key={name}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-[var(--lapis-50)] border border-[var(--lapis-500)]/40 text-[var(--lapis-600)] text-xs font-bold"
            >
              <Laptop className="w-3 h-3" />
              <span className="font-mono-tech">{name}</span>
              <button
                type="button"
                onClick={() => toggleHost(name)}
                aria-label={lang === "ar" ? `إزالة ${name}` : `Remove ${name}`}
                className="hover:text-[var(--critical)] cursor-pointer"
              >
                <X className="w-3 h-3" />
              </button>
            </span>
          ))}
        </div>

        <div className="relative w-full sm:w-52">
          <Search className="w-3.5 h-3.5 text-[var(--text-muted)] absolute top-1/2 -translate-y-1/2 start-2.5" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={lang === "ar" ? "فلتر أجهزة الشبكة…" : "Filter network devices…"}
            className="w-full ps-8 pe-2.5 py-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] text-xs outline-none focus:border-[var(--lapis-600)]"
          />
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 max-h-48 overflow-y-auto pe-1">
        {candidateDevices.map((dev) => {
          const short = shortHost(dev.hostname);
          const checked = selectedNames.some(
            (x) => x.toLowerCase() === short.toLowerCase()
          );
          const Icon = dev.category === "Server" ? Server : Monitor;
          const localizedSite =
            lang === "ar"
              ? dev.site
              : dev.site === "القاهرة"
              ? "Cairo HQ"
              : dev.site === "الإسكندرية"
              ? "Alexandria"
              : dev.site;
          return (
            <button
              key={dev.id}
              type="button"
              onClick={() => toggleHost(dev.hostname)}
              className={`p-2.5 rounded-xl border text-start flex items-center justify-between gap-2 transition cursor-pointer ${
                checked
                  ? "bg-[var(--lapis-50)] border-[var(--lapis-600)] shadow-xs"
                  : "bg-[var(--bg-surface)] border-[var(--border-subtle)] hover:border-[var(--border-strong)]"
              }`}
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <div
                  className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 ${
                    checked
                      ? "bg-[var(--lapis-600)] text-white"
                      : "bg-[var(--bg-subtle)] text-[var(--text-secondary)]"
                  }`}
                >
                  <Icon className="w-4 h-4" />
                </div>
                <div className="min-w-0">
                  <div className="font-mono-tech text-xs font-bold text-[var(--text-primary)] truncate">
                    {short}
                  </div>
                  <div className="text-[10px] text-[var(--text-muted)] truncate">
                    {dev.ip} • {localizedSite} •{" "}
                    {dev.domainJoined
                      ? lang === "ar"
                        ? "بالدومين"
                        : "Domain"
                      : lang === "ar"
                      ? "جديد"
                      : "New"}
                  </div>
                </div>
              </div>
              <div
                className={`w-5 h-5 rounded-md border flex items-center justify-center shrink-0 ${
                  checked
                    ? "bg-[var(--lapis-600)] border-[var(--lapis-600)] text-white"
                    : "border-[var(--border-strong)]"
                }`}
              >
                {checked && <Check className="w-3 h-3" />}
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
}

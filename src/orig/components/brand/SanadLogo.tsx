
import React from "react";

export interface SanadLogoProps {
  size?: "sm" | "md" | "lg" | "xl";
  variant?: "auto" | "light-on-dark";
  lang?: "ar" | "en";
  showTagline?: boolean;
  iconOnly?: boolean;
  className?: string;
}

const SIZE_MAP = {
  sm: { box: 32, text: "text-lg", tag: "text-[11px]" },
  md: { box: 38, text: "text-xl", tag: "text-xs" },
  lg: { box: 52, text: "text-2xl", tag: "text-xs" },
  xl: { box: 76, text: "text-3xl", tag: "text-sm" },
};

/**
 * Unified Sanad (سَنَد) Brand Identity
 * Replaces the 4 inconsistent marks from the prototype PDF with one architectural emblem:
 * - Outer Shield-Arch (Egyptian Lapis #2440C9): protection & structural support ("سَنَد")
 * - Inner Keystone Pillar + Precision Radar Arc: calm visibility & 3-lock governance
 * - Warm Copper Node (#C2643A): live pulse of the SiteSensor
 */
export function SanadMarkSvg({
  size = 38,
  lightOnDark = false,
}: {
  size?: number;
  lightOnDark?: boolean;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 48 48"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className="shrink-0"
    >
      {/* Shield-Arch Base */}
      <path
        d="M24 4L40 10.5V23.5C40 33.9 33.1 41.6 24 44.5C14.9 41.6 8 33.9 8 23.5V10.5L24 4Z"
        fill={lightOnDark ? "#3A55E0" : "var(--lapis-600)"}
      />
      {/* Subtle Inner Architectural Arch */}
      <path
        d="M24 8.5L36 13.4V23.3C36 31.4 30.8 37.6 24 40.1C17.2 37.6 12 31.4 12 23.3V13.4L24 8.5Z"
        stroke="#FFFFFF"
        strokeOpacity="0.24"
        strokeWidth="1.5"
      />
      {/* Precision Sensor Arc */}
      <path
        d="M16.5 23.5C16.5 19.3579 19.8579 16 24 16C28.1421 16 31.5 19.3579 31.5 23.5"
        stroke="#FFFFFF"
        strokeWidth="2.4"
        strokeLinecap="round"
      />
      {/* Central Keystone Pillar ("سَنَد" = Structural Support) */}
      <path
        d="M24 21.5V33.5"
        stroke="#FFFFFF"
        strokeWidth="2.8"
        strokeLinecap="round"
      />
      <path
        d="M19.5 30.5L24 34L28.5 30.5"
        stroke="#FFFFFF"
        strokeWidth="2.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      {/* Copper Sensor Node */}
      <circle
        cx="24"
        cy="21.5"
        r="3.2"
        fill="#E08256"
        stroke="#FFFFFF"
        strokeWidth="1.4"
      />
    </svg>
  );
}

export function SanadLogo({
  size = "md",
  variant = "auto",
  lang = "ar",
  showTagline = false,
  iconOnly = false,
  className = "",
}: SanadLogoProps) {
  const cfg = SIZE_MAP[size];
  const isLightOnDark = variant === "light-on-dark";

  return (
    <div className={`inline-flex items-center gap-2.5 select-none ${className}`}>
      <SanadMarkSvg size={cfg.box} lightOnDark={isLightOnDark} />
      {!iconOnly && (
        <div className="flex flex-col leading-tight">
          <span
            className={`font-display font-bold tracking-tight ${cfg.text} ${
              isLightOnDark ? "text-white" : "text-[var(--text-primary)]"
            }`}
          >
            {lang === "ar" ? "سَنَد" : "Sanad"}
          </span>
          {showTagline && (
            <span
              className={`${cfg.tag} ${
                isLightOnDark
                  ? "text-[#B9BDD4]"
                  : "text-[var(--text-secondary)]"
              }`}
            >
              {lang === "ar"
                ? "تحكّم هادي في شبكتك"
                : "Calm control for your IT"}
            </span>
          )}
        </div>
      )}
    </div>
  );
}

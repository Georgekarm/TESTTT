"use client";


import React, { useEffect, useState } from "react";
import Link from "next/link";
import { useParams, usePathname, useRouter } from "next/navigation";
import {
  Activity,
  Bell,
  Bot,
  Briefcase,
  Building2,
  ChevronLeft,
  ChevronRight,
  FileSpreadsheet,
  Flame,
  HardDrive,
  KeyRound,
  Layers,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  Moon,
  Radar,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  Sparkles,
  Sun,
  Users,
  X,
} from "lucide-react";
import { SanadLogo, SanadMarkSvg } from "@/components/brand/SanadLogo";
import { SanadSelect } from "@/components/ui/SanadPrimitives";
import { useSanad } from "@/lib/sanad-store";
import { useAuthSession } from "@/lib/auth-context";

export default function TenantWorkspaceLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  const params = useParams<{ tenant: string }>();
  const tenantSlug = params?.tenant || "nile-trading";
  const pathname = usePathname();
  const router = useRouter();

  const {
    lang,
    setLang,
    theme,
    setTheme,
    activeSite,
    setActiveSite,
    backendLiveStatus,
    approvals,
    findings,
    copilotOpen,
    setCopilotOpen,
  } = useSanad();

  const { user, signOut } = useAuthSession();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [quickQuery, setQuickQuery] = useState("");
  const userInitial = (user?.fullName?.trim()?.[0] || (lang === "ar" ? "ك" : "K")).toUpperCase();

  // If any screen triggers openCopilotWithContext(), smoothly open the dedicated AI Chat page instead of a left drawer!
  useEffect(() => {
    if (copilotOpen) {
      setCopilotOpen(false);
      router.push(`/t/${tenantSlug}/copilot`);
    }
  }, [copilotOpen, setCopilotOpen, router, tenantSlug]);

  const pendingApprovalsCount = approvals.filter(
    (a) => a.status === "pending" || a.status === "awaiting_second"
  ).length;
  const openFindingsCount = findings.filter((f) => f.status === "open").length;

  const isCeoRoute = pathname?.includes("/ceo");

  const navSections = [
    {
      labelAr: "القيادة",
      labelEn: "Command",
      items: [
        {
          href: `/t/${tenantSlug}/today`,
          ar: "الرئيسية",
          en: "Overview",
          Icon: LayoutDashboard,
        },
        {
          href: `/t/${tenantSlug}/approvals`,
          ar: "الموافقات",
          en: "Approvals",
          Icon: Lock,
          badge: pendingApprovalsCount,
        },
        {
          href: `/t/${tenantSlug}/copilot`,
          ar: "المساعد الذكي",
          en: "AI Copilot",
          Icon: Bot,
          accent: true,
        },
        {
          href: `/t/${tenantSlug}/simulator`,
          ar: "محاكاة الهجمات",
          en: "Attack Lab",
          Icon: Sparkles,
        },
      ],
    },
    {
      labelAr: "البنية التحتية",
      labelEn: "Infrastructure",
      items: [
        {
          href: `/t/${tenantSlug}/directory`,
          ar: "الدليل والأجهزة",
          en: "AD & Devices",
          Icon: Users,
        },
        {
          href: `/t/${tenantSlug}/gpo`,
          ar: "سياسات GPO",
          en: "Group Policies",
          Icon: Shield,
        },
        {
          href: `/t/${tenantSlug}/firewall`,
          ar: "الفايروول",
          en: "Firewalls",
          Icon: Flame,
        },
        {
          href: `/t/${tenantSlug}/network`,
          ar: "رادار الشبكة",
          en: "Network Radar",
          Icon: Radar,
        },
        {
          href: `/t/${tenantSlug}/backup`,
          ar: "النسخ الاحتياطي",
          en: "Backup",
          Icon: HardDrive,
        },
      ],
    },
    {
      labelAr: "المتابعة والتقارير",
      labelEn: "Reports & Audit",
      items: [
        {
          href: `/t/${tenantSlug}/findings`,
          ar: "المخاطر والتفتيش",
          en: "Risks & Audit",
          Icon: ShieldAlert,
          badge: openFindingsCount,
        },
        {
          href: `/t/${tenantSlug}/reports`,
          ar: "التقارير (A4)",
          en: "Reports (A4)",
          Icon: FileSpreadsheet,
        },
        {
          href: `/t/${tenantSlug}/activity`,
          ar: "سجل النشاط",
          en: "Activity Log",
          Icon: Activity,
        },
        {
          href: "/msp",
          ar: "لوحة الـ MSP",
          en: "MSP Fleet",
          Icon: Layers,
        },
        {
          href: "/setup-security",
          ar: "أمان الحساب (2FA)",
          en: "2FA Security",
          Icon: KeyRound,
        },
        {
          href: `/t/${tenantSlug}/settings`,
          ar: "الإعدادات",
          en: "Settings",
          Icon: Settings,
        },
      ],
    },
  ];

  // CEO Portal uses its own ultra-calm dedicated executive layout
  if (isCeoRoute) {
    return <>{children}</>;
  }

  return (
    <div className="min-h-screen flex bg-[var(--bg-canvas)] text-[var(--text-primary)] overflow-x-clip">
      {/* Mobile Backdrop */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/40 backdrop-blur-[2px] lg:hidden no-print"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      {/* ================= CALM COLLAPSIBLE SIDEBAR ================= */}
      <aside
        className={`no-print fixed inset-y-0 start-0 z-50 bg-[var(--bg-surface)] border-e border-[var(--border-subtle)] flex flex-col justify-between transition-all duration-200 lg:sticky lg:top-0 lg:h-screen ${
          sidebarCollapsed ? "lg:w-[74px]" : "lg:w-[238px]"
        } w-[248px] ${
          mobileMenuOpen
            ? "translate-x-0"
            : lang === "ar"
            ? "translate-x-full lg:translate-x-0"
            : "-translate-x-full lg:translate-x-0"
        }`}
      >
        {/* Brand + Collapse Toggle */}
        <div className="h-15 px-4 flex items-center justify-between border-b border-[var(--border-subtle)]/70 shrink-0">
          <Link href="/" className="focus:outline-none">
            {sidebarCollapsed ? (
              <div className="w-9 h-9 rounded-xl bg-[var(--lapis-50)] flex items-center justify-center">
                <SanadMarkSvg size={26} />
              </div>
            ) : (
              <SanadLogo size="sm" lang={lang} />
            )}
          </Link>

          <button
            type="button"
            onClick={() => setSidebarCollapsed((c) => !c)}
            aria-label="Toggle sidebar width"
            className="hidden lg:flex w-7 h-7 rounded-lg items-center justify-center text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-subtle)] transition cursor-pointer"
          >
            {sidebarCollapsed ? (
              lang === "ar" ? (
                <ChevronLeft className="w-4 h-4" />
              ) : (
                <ChevronRight className="w-4 h-4" />
              )
            ) : lang === "ar" ? (
              <ChevronRight className="w-4 h-4" />
            ) : (
              <ChevronLeft className="w-4 h-4" />
            )}
          </button>

          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            className="lg:hidden p-1.5 rounded-lg text-[var(--text-secondary)]"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Clean Minimal Navigation Groups */}
        <div className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
          {navSections.map((section) => (
            <div key={section.labelAr} className="space-y-1">
              {!sidebarCollapsed && (
                <div className="px-3 pb-1 text-[10px] font-bold text-[var(--text-muted)] tracking-wide">
                  {lang === "ar" ? section.labelAr : section.labelEn}
                </div>
              )}
              {section.items.map((item) => {
                const Icon = item.Icon;
                const active = pathname === item.href;
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    title={sidebarCollapsed ? (lang === "ar" ? item.ar : item.en) : undefined}
                    onClick={() => setMobileMenuOpen(false)}
                    className={`group flex items-center ${
                      sidebarCollapsed ? "justify-center px-2" : "justify-between px-3"
                    } py-2.5 rounded-xl text-[13px] font-semibold transition-all duration-150 ${
                      active
                        ? "bg-[var(--lapis-600)] text-white shadow-sm"
                        : item.accent
                        ? "text-[var(--lapis-600)] bg-[var(--lapis-50)]/70 hover:bg-[var(--lapis-100)]"
                        : "text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]"
                    }`}
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <Icon
                        className={`w-4 h-4 shrink-0 transition-transform duration-150 group-hover:scale-105 ${
                          active ? "text-white" : ""
                        }`}
                      />
                      {!sidebarCollapsed && (
                        <span className="truncate">
                          {lang === "ar" ? item.ar : item.en}
                        </span>
                      )}
                    </span>
                    {!sidebarCollapsed &&
                      typeof item.badge === "number" &&
                      item.badge > 0 && (
                        <span
                          className={`px-2 py-0.5 rounded-full text-[11px] font-mono-tech font-bold ${
                            active
                              ? "bg-white/20 text-white"
                              : "bg-[var(--critical-bg)] text-[var(--critical)]"
                          }`}
                        >
                          {item.badge}
                        </span>
                      )}
                  </Link>
                );
              })}
            </div>
          ))}
        </div>

        {/* Quiet Single-Line Sensor Pill */}
        <div className="p-3 border-t border-[var(--border-subtle)]/70 shrink-0">
          <div
            className={`rounded-xl bg-[var(--bg-subtle)]/75 px-3 py-2.5 flex items-center ${
              sidebarCollapsed ? "justify-center" : "justify-between"
            } gap-2`}
          >
            <div className="flex items-center gap-2 min-w-0">
              <span className="w-2 h-2 rounded-full bg-[var(--secure)] shrink-0" />
              {!sidebarCollapsed && (
                <span className="text-[11px] font-semibold text-[var(--text-secondary)] truncate">
                  {lang === "ar"
                    ? backendLiveStatus.connected
                      ? "API + السينسور متصل"
                      : "السينسور متصل"
                    : backendLiveStatus.connected
                      ? "API + Sensor Online"
                      : "Lab Telemetry Ready"}
                </span>
              )}
            </div>
            {!sidebarCollapsed && (
              <Link
                href={`/t/${tenantSlug}/sensors`}
                className="text-[10px] font-bold text-[var(--lapis-600)] hover:underline shrink-0"
              >
                {lang === "ar" ? "السينسور و MCP" : "Sensors & MCP"}
              </Link>
            )}
          </div>
        </div>
      </aside>

      {/* ================= MAIN WORKSPACE AREA ================= */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Breathable Minimal Top Bar */}
        <header className="no-print sticky top-0 z-30 h-15 bg-[var(--bg-canvas)]/90 backdrop-blur-md border-b border-[var(--border-subtle)]/80 px-4 sm:px-8 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] cursor-pointer"
            >
              <Menu className="w-4 h-4" />
            </button>

            {/* Custom Styled Branch Selector (No ugly native <select>!) */}
            <div className="flex items-center gap-2 min-w-0">
              <div className="hidden sm:flex items-center gap-1.5 text-xs font-bold text-[var(--text-muted)]">
                <Building2 className="w-3.5 h-3.5 text-[var(--lapis-600)]" />
                <span>{lang === "ar" ? "النيل للتجارة" : "Nile Trading"}</span>
              </div>
              <div className="w-28 sm:w-40 shrink-0">
                <SanadSelect
                  compact
                  value={activeSite}
                  onChange={(v) =>
                    setActiveSite(v as "كل الفروع" | "القاهرة" | "الإسكندرية")
                  }
                  options={[
                    {
                      value: "كل الفروع",
                      label: lang === "ar" ? "كل الفروع (2)" : "All Sites (2)",
                    },
                    {
                      value: "القاهرة",
                      label: lang === "ar" ? "فرع القاهرة" : "Cairo HQ",
                    },
                    {
                      value: "الإسكندرية",
                      label: lang === "ar" ? "فرع الإسكندرية" : "Alexandria",
                    },
                  ]}
                />
              </div>
            </div>

            {/* Clean Quick Search */}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (!quickQuery.trim()) return;
                router.push(`/t/${tenantSlug}/gpo?q=${encodeURIComponent(quickQuery)}`);
              }}
              className="hidden xl:flex items-center gap-2 px-3 py-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] w-64 focus-within:border-[var(--lapis-600)] transition"
            >
              <Search className="w-3.5 h-3.5 text-[var(--text-muted)] shrink-0" />
              <input
                value={quickQuery}
                onChange={(e) => setQuickQuery(e.target.value)}
                placeholder={lang === "ar" ? "بحث سريع…" : "Quick search…"}
                className="bg-transparent text-xs w-full outline-none"
              />
            </form>
          </div>

          {/* Right Controls — Clean, Quiet, Essential Only */}
          <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
            <Link
              href={`/t/${tenantSlug}/alerts`}
              className="relative p-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--lapis-600)] hover:border-[var(--lapis-500)] transition"
              title="التنبيهات"
            >
              <Bell className="w-4 h-4" />
              {openFindingsCount > 0 && (
                <span className="w-2 h-2 rounded-full bg-[var(--critical)] absolute top-1.5 end-1.5" />
              )}
            </Link>

            <Link
              href={`/t/${tenantSlug}/ceo`}
              className="hidden sm:inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] hover:border-[var(--lapis-600)] text-xs font-bold text-[var(--text-primary)] transition"
            >
              <Briefcase className="w-3.5 h-3.5 text-[var(--lapis-600)]" />
              <span>{lang === "ar" ? "وضع الـ CEO" : "CEO View"}</span>
            </Link>

            <button
              type="button"
              onClick={() => setTheme(theme === "light" ? "dark" : "light")}
              className="p-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--lapis-600)] transition cursor-pointer"
              title="تبديل المظهر"
            >
              {theme === "light" ? (
                <Moon className="w-4 h-4" />
              ) : (
                <Sun className="w-4 h-4" />
              )}
            </button>

            <button
              type="button"
              onClick={() => setLang(lang === "ar" ? "en" : "ar")}
              className="px-2.5 py-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-xs font-bold hover:border-[var(--lapis-500)] transition cursor-pointer"
            >
              {lang === "ar" ? "EN" : "عربي"}
            </button>

            <div
              title={user ? `${user.fullName} (${user.email})` : undefined}
              className="hidden sm:flex w-8 h-8 rounded-full bg-[var(--lapis-600)] text-white text-xs font-bold items-center justify-center shadow-xs"
            >
              {userInitial}
            </div>

            <button
              type="button"
              onClick={async () => {
                await signOut();
                router.push("/signin");
              }}
              title={lang === "ar" ? "تسجيل الخروج" : "Sign Out"}
              aria-label={lang === "ar" ? "تسجيل الخروج" : "Sign Out"}
              className="p-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--critical)] hover:border-[var(--critical)]/40 transition cursor-pointer"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </header>

        {/* Breathable Main Content Stage (no CSS transform so fixed overlays stay viewport-rooted) */}
        <main className="flex-1 px-4 sm:px-8 py-6 sm:py-8 max-w-[1320px] w-full mx-auto">
          {children}
        </main>
      </div>
    </div>
  );
}

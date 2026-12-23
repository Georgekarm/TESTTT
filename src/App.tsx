import React, { useState } from "react";
import { navigateTo, usePathname, useSearchParams } from "next/navigation";
import { SanadProvider } from "@orig/lib/sanad-store";
import { AuthSessionProvider, useAuthSession } from "@orig/lib/auth-context";
import type { AuthUser } from "@orig/lib/types";

// Exact Original Public & Marketing Pages
import LandingPage from "@orig/app/page";
import AssessmentPage from "@orig/app/assessment/page";
import PartnerRequestPage from "@orig/app/partners/request/page";
import PartnerApplyPage from "@orig/app/partners/apply/page";
import NotFoundPage from "@orig/app/not-found";

// Hardened Original Auth Pages (zero hardcoded credentials, server scrypt, memory-only Bearer)
import { SignInView } from "./views/SignInView";
import { SignUpView } from "./views/SignUpView";

// Exact Original Authenticated Workspace & MSP Pages
import TenantWorkspaceLayout from "@orig/app/t/[tenant]/layout";
import TodayPage from "@orig/app/t/[tenant]/today/page";
import CeoPage from "@orig/app/t/[tenant]/ceo/page";
import ApprovalsPage from "@orig/app/t/[tenant]/approvals/page";
import DirectoryPage from "@orig/app/t/[tenant]/directory/page";
import GpoPage from "@orig/app/t/[tenant]/gpo/page";
import FirewallPage from "@orig/app/t/[tenant]/firewall/page";
import BackupPage from "@orig/app/t/[tenant]/backup/page";
import NetworkPage from "@orig/app/t/[tenant]/network/page";
import SimulatorPage from "@orig/app/t/[tenant]/simulator/page";
import FindingsPage from "@orig/app/t/[tenant]/findings/page";
import AlertsPage from "@orig/app/t/[tenant]/alerts/page";
import CompliancePage from "@orig/app/t/[tenant]/compliance/page";
import ReportsPage from "@orig/app/t/[tenant]/reports/page";
import ActivityPage from "@orig/app/t/[tenant]/activity/page";
import SensorsPage from "@orig/app/t/[tenant]/sensors/page";
import SettingsPage from "@orig/app/t/[tenant]/settings/page";
import CopilotPage from "@orig/app/t/[tenant]/copilot/page";
import MspDashboardPage from "@orig/app/msp/page";
import SetupSecurityPage from "@orig/app/setup-security/page";
import OnboardingPage from "@orig/app/onboarding/page";
import MobileApprovePage from "@orig/app/approve/[id]/page";

const TENANT_PAGES: Record<string, React.ComponentType> = {
  today: TodayPage,
  ceo: CeoPage,
  approvals: ApprovalsPage,
  directory: DirectoryPage,
  gpo: GpoPage,
  firewall: FirewallPage,
  backup: BackupPage,
  network: NetworkPage,
  simulator: SimulatorPage,
  findings: FindingsPage,
  alerts: AlertsPage,
  compliance: CompliancePage,
  reports: ReportsPage,
  activity: ActivityPage,
  sensors: SensorsPage,
  settings: SettingsPage,
  copilot: CopilotPage,
};

function AppRouter() {
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const { user, setUser } = useAuthSession();
  const [pendingPath, setPendingPath] = useState<string | null>(null);

  const normalizedPath = pathname.length > 1 ? pathname.replace(/\/+$/, "") : "/";

  const handleAuthenticated = (authedUser: AuthUser) => {
    setUser(authedUser);
    const target = pendingPath || "/t/nile-trading/today";
    setPendingPath(null);
    navigateTo(target, true);
  };

  // Public Marketing & Assessment Routes
  if (normalizedPath === "/") {
    return <LandingPage />;
  }
  if (normalizedPath === "/assessment") {
    return <AssessmentPage />;
  }
  if (normalizedPath === "/partners/request") {
    return <PartnerRequestPage />;
  }
  if (normalizedPath === "/partners/apply") {
    return <PartnerApplyPage />;
  }

  // Hardened Auth Routes
  if (normalizedPath === "/signin") {
    return <SignInView onAuthenticated={handleAuthenticated} />;
  }
  if (normalizedPath === "/signup") {
    const roleParam = searchParams.get("role") === "it" ? "it" : "company";
    return <SignUpView initialRole={roleParam} onAuthenticated={handleAuthenticated} />;
  }

  // Protected Routes — Require Authenticated In-Memory Session
  const isTenantRoute = normalizedPath.startsWith("/t/");
  const isApproveRoute = normalizedPath.startsWith("/approve/");
  const isProtectedKnownRoute =
    isTenantRoute ||
    isApproveRoute ||
    normalizedPath === "/msp" ||
    normalizedPath === "/setup-security" ||
    normalizedPath === "/onboarding";

  if (isProtectedKnownRoute && !user) {
    if (pendingPath !== normalizedPath) {
      setPendingPath(normalizedPath);
    }
    return <SignInView onAuthenticated={handleAuthenticated} />;
  }

  if (normalizedPath === "/msp") {
    return <MspDashboardPage />;
  }
  if (normalizedPath === "/setup-security") {
    return <SetupSecurityPage />;
  }
  if (normalizedPath === "/onboarding") {
    return <OnboardingPage />;
  }
  if (isApproveRoute) {
    return <MobileApprovePage />;
  }

  if (isTenantRoute) {
    const segments = normalizedPath.split("/").filter(Boolean); // ["t", tenant, page?]
    const pageKey = segments[2] || "today";
    const PageComponent = TENANT_PAGES[pageKey] ?? TodayPage;
    return (
      <TenantWorkspaceLayout>
        <PageComponent />
      </TenantWorkspaceLayout>
    );
  }

  return <NotFoundPage />;
}

export default function App() {
  return (
    <AuthSessionProvider>
      <SanadProvider>
        <AppRouter />
      </SanadProvider>
    </AuthSessionProvider>
  );
}

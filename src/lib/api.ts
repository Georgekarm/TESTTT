import type {
  ActionApprovalItem,
  ActionRiskTier,
  AuthUser,
  DigitalTwinResult,
  FirewallDeviceItem,
  FirewallVendor,
  MspClientSummary,
  TenantWorkspaceResponse,
} from "./types";

// Strict in-memory Bearer token — NEVER persisted to localStorage or sessionStorage
let inMemoryBearerToken: string | null = null;

export function setAuthToken(token: string | null): void {
  inMemoryBearerToken = token;
}

export function getAuthToken(): string | null {
  return inMemoryBearerToken;
}

async function apiFetch<T>(url: string, init: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(init.headers as Record<string, string> | undefined),
  };
  if (inMemoryBearerToken) {
    headers.Authorization = `Bearer ${inMemoryBearerToken}`;
  }

  const res = await fetch(url, { ...init, headers });
  const text = await res.text();
  let data: unknown = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { raw: text };
  }
  if (!res.ok) {
    const errObj = data as { error?: string; fieldErrors?: Record<string, string>; retryAfterSeconds?: number; remainingAttempts?: number };
    const err = new Error(errObj.error || `Request failed (${res.status})`) as Error & {
      status?: number;
      fieldErrors?: Record<string, string>;
      retryAfterSeconds?: number;
      remainingAttempts?: number;
    };
    err.status = res.status;
    err.fieldErrors = errObj.fieldErrors;
    err.retryAfterSeconds = errObj.retryAfterSeconds;
    err.remainingAttempts = errObj.remainingAttempts;
    throw err;
  }
  return data as T;
}

export const api = {
  getAuthStatus: () =>
    apiFetch<{ requiresFirstRunSetup: boolean; envPasscodeActive: boolean }>("/api/v1/auth/status"),

  bootstrapAdmin: (body: {
    fullName: string;
    companyName: string;
    email: string;
    password: string;
    confirmPassword: string;
  }) =>
    apiFetch<{ token: string; exp: number; user: AuthUser }>("/api/v1/auth/bootstrap-admin", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  register: (body: {
    fullName: string;
    companyName: string;
    email: string;
    password: string;
    confirmPassword: string;
  }) =>
    apiFetch<{ token: string; exp: number; user: AuthUser }>("/api/v1/auth/register", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  login: (body: { email: string; password: string; totpCode?: string }) =>
    apiFetch<{ token?: string; exp?: number; user?: AuthUser; mfaRequired?: boolean }>(
      "/api/v1/auth/login",
      {
        method: "POST",
        body: JSON.stringify(body),
      }
    ),

  logout: () => apiFetch<{ signedOut: boolean }>("/api/v1/auth/logout", { method: "POST" }),

  enrollTotp: (currentCode?: string) =>
    apiFetch<{ email: string; base32Secret: string; otpAuthUri: string }>("/api/v1/auth/totp/enroll", {
      method: "POST",
      body: JSON.stringify({ currentCode }),
    }),

  verifyTotp: (code: string) =>
    apiFetch<{ verified: boolean; recoveryCodes: string[] }>("/api/v1/auth/totp/verify", {
      method: "POST",
      body: JSON.stringify({ code }),
    }),

  getMspFleet: () => apiFetch<{ clients: MspClientSummary[] }>("/api/v1/msp/fleet"),

  getTenantWorkspace: (slug: string) =>
    apiFetch<TenantWorkspaceResponse>(`/api/v1/tenants/${encodeURIComponent(slug)}/workspace`),

  runSilentAssessment: (slug: string) =>
    apiFetch<{ assessedAtUtc: string }>(`/api/v1/tenants/${encodeURIComponent(slug)}/assess`, {
      method: "POST",
    }),

  simulateDigitalTwin: (slug: string, appliedFixIds: string[]) =>
    apiFetch<{ digitalTwin: DigitalTwinResult }>(
      `/api/v1/tenants/${encodeURIComponent(slug)}/simulate`,
      {
        method: "POST",
        body: JSON.stringify({ appliedFixIds }),
      }
    ),

  createApproval: (
    slug: string,
    body: {
      actionCode: string;
      findingId?: string;
      targetId: string;
      titleAr: string;
      titleEn: string;
      riskTier: ActionRiskTier;
      dryRunLinesAr: string[];
      dryRunLinesEn: string[];
    }
  ) =>
    apiFetch<{ approval: ActionApprovalItem }>(
      `/api/v1/tenants/${encodeURIComponent(slug)}/approvals`,
      {
        method: "POST",
        body: JSON.stringify(body),
      }
    ),

  requestApprovalChallenge: (slug: string, approvalId: string) =>
    apiFetch<{ challengeId: string; nonce: string; canonicalHash: string }>(
      `/api/v1/tenants/${encodeURIComponent(slug)}/approvals/${encodeURIComponent(approvalId)}/challenge`,
      { method: "POST" }
    ),

  signApproval: (
    slug: string,
    approvalId: string,
    body: { challengeId: string; isSecondApprover?: boolean; secondApproverName?: string }
  ) =>
    apiFetch<{ approval: ActionApprovalItem; executed: boolean }>(
      `/api/v1/tenants/${encodeURIComponent(slug)}/approvals/${encodeURIComponent(approvalId)}/sign`,
      {
        method: "POST",
        body: JSON.stringify(body),
      }
    ),

  rejectApproval: (slug: string, approvalId: string, reason: string) =>
    apiFetch<{ approval: ActionApprovalItem }>(
      `/api/v1/tenants/${encodeURIComponent(slug)}/approvals/${encodeURIComponent(approvalId)}/reject`,
      {
        method: "POST",
        body: JSON.stringify({ reason }),
      }
    ),

  rollbackApproval: (slug: string, approvalId: string) =>
    apiFetch<{ approval: ActionApprovalItem }>(
      `/api/v1/tenants/${encodeURIComponent(slug)}/approvals/${encodeURIComponent(approvalId)}/rollback`,
      { method: "POST" }
    ),

  addFirewallDevice: (
    slug: string,
    body: {
      vendor: FirewallVendor;
      model: string;
      firmware: string;
      mgmtIp: string;
      siteAr: string;
      siteEn: string;
    }
  ) =>
    apiFetch<{ device: FirewallDeviceItem }>(
      `/api/v1/tenants/${encodeURIComponent(slug)}/firewall/devices`,
      {
        method: "POST",
        body: JSON.stringify(body),
      }
    ),

  downloadFirewallCsv: async (slug: string, fwId: string): Promise<string> => {
    const res = await fetch(
      `/api/v1/tenants/${encodeURIComponent(slug)}/firewall/${encodeURIComponent(fwId)}/export-csv`,
      {
        headers: inMemoryBearerToken ? { Authorization: `Bearer ${inMemoryBearerToken}` } : {},
      }
    );
    if (!res.ok) throw new Error("Failed to export firewall CSV");
    return res.text();
  },

  verifyAuditChain: (slug: string) =>
    apiFetch<{ verified: boolean; totalEntries: number; latestHash: string | null }>(
      `/api/v1/tenants/${encodeURIComponent(slug)}/audit/verify`
    ),

  recordAuditEvent: (
    slug: string,
    body: {
      titleAr: string;
      detailAr: string;
      severity?: "critical" | "high" | "warning" | "secure" | "info";
      category?: string;
    }
  ) =>
    apiFetch<{ entry: { seq: number; prevHash: string; entryHash: string; occurredAtUtc: string } }>(
      `/api/v1/tenants/${encodeURIComponent(slug)}/audit/record`,
      {
        method: "POST",
        body: JSON.stringify(body),
      }
    ),

  listCustomGpos: (slug: string) =>
    apiFetch<{
      policies: {
        id: string;
        titleAr: string;
        titleEn: string;
        descAr: string;
        scope: "Computer Configuration" | "User Configuration";
        registryPath: string;
        valueName: string;
        valueType: string;
        valueData: string;
        targetOu: string;
        approvalId: string | null;
        createdBy: string;
        createdAtUtc: string;
      }[];
    }>(`/api/v1/tenants/${encodeURIComponent(slug)}/gpo/custom`),

  createCustomGpo: (
    slug: string,
    body: {
      titleAr: string;
      titleEn: string;
      descAr: string;
      scope: "Computer Configuration" | "User Configuration";
      registryPath: string;
      valueName: string;
      valueType: "REG_DWORD" | "REG_SZ" | "REG_EXPAND_SZ" | "REG_MULTI_SZ";
      valueData: string;
      targetOu: string;
    }
  ) =>
    apiFetch<{
      policy: {
        id: string;
        titleAr: string;
        titleEn: string;
        descAr: string;
        scope: "Computer Configuration" | "User Configuration";
        registryPath: string;
        valueName: string;
        valueType: string;
        valueData: string;
        targetOu: string;
        approvalId: string | null;
        createdBy: string;
        createdAtUtc: string;
      };
      approvalId: string;
      dryRunLines: string[];
    }>(`/api/v1/tenants/${encodeURIComponent(slug)}/gpo/custom`, {
      method: "POST",
      body: JSON.stringify(body),
    }),

  listPowerShellScripts: (slug: string) =>
    apiFetch<{
      scripts: {
        id: string;
        name: string;
        description: string;
        targetScope: string;
        scriptBody: string;
        sha256Hash: string;
        riskTier: "Low" | "Medium" | "High";
        findings: { ruleId: string; severity: string; titleAr: string; titleEn: string; matchedText: string }[];
        approvalId: string | null;
        status: "pending_approval" | "executed" | "rejected";
        createdBy: string;
        createdAtUtc: string;
      }[];
    }>(`/api/v1/tenants/${encodeURIComponent(slug)}/scripts`),

  analyzePowerShellScript: (slug: string, scriptBody: string) =>
    apiFetch<{
      allowed: boolean;
      riskTier: "Low" | "Medium" | "High" | "Blocked";
      requiresTwoPersonApproval: boolean;
      lineCount: number;
      sha256Hash: string;
      findings: { ruleId: string; severity: "blocked" | "high" | "medium"; titleAr: string; titleEn: string; matchedText: string }[];
    }>(`/api/v1/tenants/${encodeURIComponent(slug)}/scripts/analyze`, {
      method: "POST",
      body: JSON.stringify({ scriptBody }),
    }),

  queuePowerShellScript: (
    slug: string,
    body: { name: string; description: string; targetScope: string; scriptBody: string }
  ) =>
    apiFetch<{
      script: {
        id: string;
        name: string;
        description: string;
        targetScope: string;
        scriptBody: string;
        sha256Hash: string;
        riskTier: "Low" | "Medium" | "High";
        findings: { ruleId: string; severity: string; titleAr: string; titleEn: string; matchedText: string }[];
        approvalId: string | null;
        status: "pending_approval" | "executed" | "rejected";
        createdBy: string;
        createdAtUtc: string;
      };
      approvalId: string;
      dryRunLines: string[];
    }>(`/api/v1/tenants/${encodeURIComponent(slug)}/scripts/queue`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
};

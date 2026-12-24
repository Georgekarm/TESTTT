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

  listWebAuthnCredentials: () =>
    apiFetch<{
      credentials: {
        id: string;
        credentialId: string;
        label: string;
        signCount: number;
        createdAtUtc: string;
      }[];
    }>("/api/v1/auth/webauthn/credentials"),

  deleteWebAuthnCredential: (id: string) =>
    apiFetch<{ deleted: boolean }>(`/api/v1/auth/webauthn/credentials/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),

  getWebAuthnRegisterOptions: () =>
    apiFetch<{
      challenge: string;
      expiresAtMs: number;
      rp: { name: string; id: string };
      user: { id: string; name: string; displayName: string };
      pubKeyCredParams: { type: "public-key"; alg: number }[];
      authenticatorSelection: { residentKey: "preferred"; userVerification: "required" };
      timeout: number;
      attestation: "none";
      excludeCredentials: { id: string; type: "public-key" }[];
    }>("/api/v1/auth/webauthn/register/options", { method: "POST" }),

  verifyWebAuthnRegister: (body: {
    credentialId: string;
    clientDataJSON: string;
    publicKeySpki?: string | null;
    label?: string;
  }) =>
    apiFetch<{
      credential: { id: string; credentialId: string; label: string; createdAtUtc: string };
      user: AuthUser;
    }>("/api/v1/auth/webauthn/register/verify", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  getWebAuthnAssertionOptions: (approvalId?: string) =>
    apiFetch<{
      challenge: string;
      expiresAtMs: number;
      rpId: string;
      timeout: number;
      userVerification: "required";
      allowCredentials: { id: string; type: "public-key" }[];
    }>("/api/v1/auth/webauthn/assertion/options", {
      method: "POST",
      body: JSON.stringify({ approvalId }),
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
    body: {
      challengeId: string;
      totpCode?: string;
      currentPassword?: string;
      webauthnAssertion?: {
        credentialId: string;
        clientDataJSON: string;
        authenticatorData?: string;
        signature?: string;
      };
      targetSensorId?: string;
    }
  ) =>
    apiFetch<{ approval: ActionApprovalItem; queuedForSensor?: boolean; executed: boolean; job?: unknown }>(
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

  // ================= PHASE 2: SOC INCIDENTS, IOC HUNTING & PLAYBOOKS =================
  listSocIncidents: (slug: string) =>
    apiFetch<{
      incidents: {
        id: string;
        tenantSlug: string;
        titleAr: string;
        titleEn: string;
        summaryAr: string;
        source: string;
        severity: "critical" | "high" | "warning" | "secure" | "info";
        mitreTactic: string;
        mitreTechnique: string;
        affectedAsset: string;
        status: "open" | "investigating" | "contained" | "closed";
        assignee: string;
        playbookId: string | null;
        linkedApprovalId: string | null;
        notes: { atUtc: string; actor: string; text: string }[];
        createdAtUtc: string;
        updatedAtUtc: string;
      }[];
      playbooks: {
        id: string;
        code: string;
        nameAr: string;
        nameEn: string;
        mitreTactic: string;
        mitreTechnique: string;
        riskTier: ActionRiskTier;
        actionCode: string;
        descriptionAr: string;
        stepsAr: string[];
        stepsEn: string[];
      }[];
    }>(`/api/v1/tenants/${encodeURIComponent(slug)}/soc/incidents`),

  updateSocIncident: (
    slug: string,
    id: string,
    body: { status?: "open" | "investigating" | "contained" | "closed"; note?: string; assignee?: string }
  ) =>
    apiFetch<{ incident: unknown }>(
      `/api/v1/tenants/${encodeURIComponent(slug)}/soc/incidents/${encodeURIComponent(id)}`,
      {
        method: "PATCH",
        body: JSON.stringify(body),
      }
    ),

  runIocHunt: (slug: string, body: { indicator?: string; escalateHitId?: string }) =>
    apiFetch<{
      hits: {
        id: string;
        indicator: string;
        indicatorType: string;
        severity: "critical" | "high" | "warning" | "secure" | "info";
        mitreTactic: string;
        mitreTechnique: string;
        matchedAsset: string;
        titleAr: string;
        titleEn: string;
        evidenceAr: string;
        recommendedPlaybookId: string;
      }[];
      createdIncident: unknown | null;
    }>(`/api/v1/tenants/${encodeURIComponent(slug)}/soc/hunt`, {
      method: "POST",
      body: JSON.stringify(body),
    }),

  runSocPlaybook: (
    slug: string,
    body: { playbookId: string; targetAsset: string; incidentId?: string }
  ) =>
    apiFetch<{ approval: ActionApprovalItem; incident: unknown | null }>(
      `/api/v1/tenants/${encodeURIComponent(slug)}/soc/playbooks/run`,
      {
        method: "POST",
        body: JSON.stringify(body),
      }
    ),

  // ================= PHASE 2: MCP JSON-RPC 2.0 =================
  getMcpHistory: (slug: string) =>
    apiFetch<{
      protocolVersion: string;
      serverInfo: { name: string; version: string };
      tools: {
        name: string;
        category: string;
        accessMode: "read_only" | "approval_gated";
        titleAr: string;
        descriptionAr: string;
        descriptionEn: string;
        inputSchema: {
          type: "object";
          properties: Record<string, { type: string; description: string; default?: string }>;
          required: string[];
        };
      }[];
      invocations: {
        id: string;
        actor: string;
        toolName: string;
        accessMode: "read_only" | "approval_gated";
        status: string;
        approvalId: string | null;
        durationMs: number;
        createdAtUtc: string;
      }[];
    }>(`/api/v1/tenants/${encodeURIComponent(slug)}/mcp/history`),

  callMcpRpc: (
    slug: string,
    rpcPayload: { jsonrpc: "2.0"; id: string | number; method: string; params?: Record<string, unknown> }
  ) =>
    apiFetch<{ jsonrpc: "2.0"; id: string | number | null; result?: unknown; error?: { code: number; message: string } }>(
      `/api/v1/tenants/${encodeURIComponent(slug)}/mcp`,
      {
        method: "POST",
        body: JSON.stringify(rpcPayload),
      }
    ),

  // ================= PHASE 2: SITESENSOR & JOB QUEUE =================
  getTenantSensors: (slug: string) =>
    apiFetch<{
      sensors: {
        id: string;
        siteNameAr: string;
        siteNameEn: string;
        hostName: string;
        version: string;
        mode: "ReadOnlyAssessor" | "DelegatedOperator";
        transport: string;
        lastSeq: number;
        lastHeartbeatUtc: string;
        online: boolean;
        revoked: boolean;
        dpapiBufferEntries: number;
      }[];
      jobs: {
        id: string;
        approvalId: string;
        targetSensorId?: string | null;
        actionCode: string;
        targetScope: string;
        payloadSha256: string;
        nonce?: string;
        issuedAtUtc?: string;
        expiresAtUtc?: string;
        requiredApprovalLevel?: "SingleApprover" | "TwoPersonFourEyes";
        ed25519Signature?: string;
        status: "queued" | "dispatched" | "completed" | "failed";
        transcript: string | null;
        executedBySensor: string | null;
        createdAtUtc: string;
        completedAtUtc: string | null;
      }[];
    }>(`/api/v1/tenants/${encodeURIComponent(slug)}/sensors`),

  getLiveTelemetry: (slug: string) =>
    apiFetch<{
      telemetry: {
        sensorId: string;
        tenantSlug: string;
        hostName: string;
        osVersion: string;
        agentMode: "ReadOnlyAssessor" | "DelegatedOperator";
        ipAddresses: string[];
        arpNeighbors: { ip: string; mac: string; interfaceName?: string }[];
        services: { name: string; displayName: string; status: string }[];
        firewallRules: { name: string; direction: string; action: string; enabled: boolean }[];
        localUsers: { name: string; enabled: boolean }[];
        collectedAtUtc: string;
        receivedAtUtc: string;
      }[];
      platformEd25519PublicKeyPem: string;
    }>(`/api/v1/tenants/${encodeURIComponent(slug)}/live-telemetry`),

  enrollSensor: (
    slug: string,
    body: { siteNameAr: string; hostName: string; mode: "ReadOnlyAssessor" | "DelegatedOperator" }
  ) =>
    apiFetch<{ agentId: string; oneTimeToken: string; lastSeq: number; lastHeartbeatUtc: string }>(
      `/api/v1/tenants/${encodeURIComponent(slug)}/sensors/enroll`,
      {
        method: "POST",
        body: JSON.stringify(body),
      }
    ),

  revokeSensor: (slug: string, agentId: string) =>
    apiFetch<{ revoked: boolean; agentId: string }>(
      `/api/v1/tenants/${encodeURIComponent(slug)}/sensors/${encodeURIComponent(agentId)}/revoke`,
      { method: "POST" }
    ),

  pingSensor: (slug: string, agentId: string, executeNextQueuedJob = false) =>
    apiFetch<{ lastSeq: number; lastHeartbeatUtc: string; completedJob: unknown | null }>(
      `/api/v1/tenants/${encodeURIComponent(slug)}/sensors/${encodeURIComponent(agentId)}/ping`,
      {
        method: "POST",
        body: JSON.stringify({ executeNextQueuedJob }),
      }
    ),

  // ================= PHASE 2: COMPLIANCE EVIDENCE EXPORT & WEBHOOKS =================
  exportComplianceEvidence: async (slug: string, format: "csv" | "json"): Promise<string> => {
    const res = await fetch(
      `/api/v1/tenants/${encodeURIComponent(slug)}/compliance/export?format=${format}`,
      {
        headers: inMemoryBearerToken ? { Authorization: `Bearer ${inMemoryBearerToken}` } : {},
      }
    );
    if (!res.ok) throw new Error("Failed to export compliance evidence pack.");
    return res.text();
  },

  listWebhooks: (slug: string) =>
    apiFetch<{
      webhooks: {
        id: string;
        channelType: "telegram" | "teams" | "slack" | "webhook";
        label: string;
        maskedUrl: string;
        events: string[];
        enabled: boolean;
        lastDispatchedUtc: string | null;
        createdAtUtc: string;
      }[];
    }>(`/api/v1/tenants/${encodeURIComponent(slug)}/webhooks`),

  addWebhook: (
    slug: string,
    body: { channelType: "telegram" | "teams" | "slack" | "webhook"; label: string; url: string; events: string[] }
  ) =>
    apiFetch<{
      webhook: {
        id: string;
        channelType: "telegram" | "teams" | "slack" | "webhook";
        label: string;
        maskedUrl: string;
        events: string[];
        enabled: boolean;
        lastDispatchedUtc: string | null;
        createdAtUtc: string;
      };
    }>(`/api/v1/tenants/${encodeURIComponent(slug)}/webhooks`, {
      method: "POST",
      body: JSON.stringify(body),
    }),

  deleteWebhook: (slug: string, id: string) =>
    apiFetch<{ deleted: boolean }>(
      `/api/v1/tenants/${encodeURIComponent(slug)}/webhooks/${encodeURIComponent(id)}`,
      { method: "DELETE" }
    ),
};

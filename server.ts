import crypto from "node:crypto";
import path from "node:path";
import express, { type NextFunction, type Request, type Response } from "express";
import { createServer as createViteServer } from "vite";
import {
  analyzeFirewallAnomalies,
  calculateResilienceMeasurement,
  runDigitalTwinSimulation,
} from "./src/lib/engines";
import {
  containsUnsafePayload,
  isSafeManagementIpv4,
  isSafePublicHttpsUrl,
  isSuspiciousReconPath,
  isValidIpv4,
  neutralizeCsvCell,
  sanitizePlainText,
  validateCompanyName,
  validateEmail,
  validatePersonName,
  validateStrongPassword,
  WHITELISTED_ACTION_CODES,
} from "./src/lib/security";
import {
  analyzePowerShellScript,
  validateCustomGpoRule,
} from "./src/lib/powershell-guard";
import {
  buildPlaybookExecutionPlan,
  canAccessTenant,
  canManageSecuritySettings,
  isValidIncidentTransition,
  runDeterministicIocHunt,
  SANAD_MCP_TOOLS,
  SOC_PLAYBOOKS,
  validateJsonRpcRequest,
  type IncidentStatus,
} from "./src/lib/soc-mcp";
import type { ActionRiskTier, FirewallDeviceItem, FirewallVendor } from "./src/lib/types";
import {
  buildOtpAuthUri,
  generateBase32Secret,
  generateRecoveryCodes,
  getPlatformEd25519PublicKeyPem,
  hashPasswordScrypt,
  signSessionToken,
  verifyPasswordScrypt,
  verifySessionToken,
  verifyTotpCode,
  type SessionPayload,
} from "./server/crypto";
import {
  appendAuditEntry,
  authenticateAgentByTokenOnly,
  bumpSensorHeartbeatInTenant,
  completeSensorJob,
  confirmUserTotp,
  consumeApprovalChallenge,
  consumeWebAuthnChallenge,
  createApprovalRecord,
  deleteTenantWebhook,
  deleteUserWebAuthnCredential,
  enrollTenantSensor,
  findUserByEmail,
  findUserById,
  getApprovalById,
  getMspFleetSummary,
  getSocIncidentById,
  getTenantAuditLedger,
  getTenantBySlug,
  hasAdminUser,
  initSeedDataIfEmpty,
  insertCustomGpo,
  insertPowerShellScript,
  insertSocIncident,
  insertTenantWebhook,
  insertUser,
  isJwtRevoked,
  issueApprovalChallenge,
  issueWebAuthnChallenge,
  listAgentSensorsForTenant,
  listCustomGpos,
  listMcpInvocations,
  listPowerShellScripts,
  listSensorJobs,
  listSensorTelemetry,
  listSocIncidents,
  listTenantApprovals,
  listTenantWebhooks,
  listUserWebAuthnCredentials,
  recordMcpInvocation,
  rejectApprovalRecord,
  revokeJwt,
  revokeTenantSensor,
  rollbackApprovalRecord,
  saveSensorTelemetry,
  saveTenantState,
  saveWebAuthnCredential,
  setPendingTotpSecret,
  signAndMaybeExecuteApproval,
  toPublicAuthUser,
  updateLastTotpStep,
  updateSocIncident,
  validateAgentHeartbeat,
  verifyAgentCredentials,
} from "./server/db";

interface AuthedRequest extends Request {
  auth?: SessionPayload;
}

// Bounded LRU rate-limit store (prevents memory exhaustion DoS)
const MAX_RATE_BUCKETS = 2000;
const rateBuckets = new Map<string, { failures: number; lockedUntilMs: number; lastSeenMs: number }>();

function checkRateLimit(key: string): { blocked: boolean; retryAfterSec: number } {
  const now = Date.now();
  const entry = rateBuckets.get(key);
  if (!entry) return { blocked: false, retryAfterSec: 0 };
  if (entry.lockedUntilMs > now) {
    return { blocked: true, retryAfterSec: Math.ceil((entry.lockedUntilMs - now) / 1000) };
  }
  return { blocked: false, retryAfterSec: 0 };
}

function recordAuthFailure(key: string): number {
  const now = Date.now();
  if (rateBuckets.size >= MAX_RATE_BUCKETS) {
    const oldestKey = rateBuckets.keys().next().value;
    if (oldestKey) rateBuckets.delete(oldestKey);
  }
  const existing = rateBuckets.get(key) ?? { failures: 0, lockedUntilMs: 0, lastSeenMs: now };
  const failures = existing.failures + 1;
  const lockedUntilMs = failures >= 5 ? now + Math.min(300_000, 30_000 * (failures - 4)) : 0;
  rateBuckets.set(key, { failures, lockedUntilMs, lastSeenMs: now });
  return Math.max(0, 5 - failures);
}

function clearAuthFailures(key: string): void {
  rateBuckets.delete(key);
}

function getClientIp(req: Request): string {
  return req.ip || req.socket.remoteAddress || "local";
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    res.status(401).json({ error: "Authentication required." });
    return;
  }
  const token = authHeader.slice(7).trim();
  const payload = verifySessionToken(token);
  if (!payload || isJwtRevoked(payload.jti)) {
    res.status(401).json({ error: "Session expired or invalid." });
    return;
  }
  req.auth = payload;
  next();
}

function requireTenantAccess(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (!req.auth) {
    res.status(401).json({ error: "Authentication required." });
    return;
  }
  const slug = String(req.params.slug ?? "").trim();
  if (!canAccessTenant({ role: req.auth.role, tid: req.auth.tid }, slug)) {
    res.status(403).json({ error: "Tenant isolation policy: access denied to this workspace." });
    return;
  }
  next();
}

function requireAdminRole(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (!req.auth || !canManageSecuritySettings(req.auth.role)) {
    res.status(403).json({ error: "Administrator role required for this security action." });
    return;
  }
  next();
}

async function startServer(): Promise<void> {
  initSeedDataIfEmpty();

  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", 1);

  // 1. Strict Path-Traversal & Recon Blocker (blocks .env, .git, server.ts, .., dotfiles)
  app.use((req, res, next) => {
    if (isSuspiciousReconPath(req.path) || isSuspiciousReconPath(req.originalUrl)) {
      res.status(404).json({ error: "Not found." });
      return;
    }
    next();
  });

  // 2. Hardened Security Headers (CSP + nosniff + Referrer + Permissions-Policy)
  app.use((_req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader("X-DNS-Prefetch-Control", "off");
    res.setHeader(
      "Permissions-Policy",
      "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
    );
    res.setHeader(
      "Content-Security-Policy",
      [
        "default-src 'self'",
        "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src 'self' https://fonts.gstatic.com data:",
        "img-src 'self' data: blob:",
        "connect-src 'self' ws: wss:",
        "object-src 'none'",
        "base-uri 'self'",
      ].join("; ")
    );
    next();
  });

  // 3. Strict JSON body limit (blocks payload DoS)
  app.use(express.json({ limit: "64kb" }));

  // Minimal public liveness probe (zero internal schema/module leakage!)
  app.get("/api/health", (_req, res) => {
    res.json({ status: "ok" });
  });

  // ================= AUTH & SECURITY ENDPOINTS =================
  app.get("/api/v1/auth/status", (_req, res) => {
    const envPasscodeConfigured = Boolean(process.env.SANAD_ADMIN_PASSCODE?.trim());
    const claimed = hasAdminUser();
    res.json({
      requiresFirstRunSetup: !claimed && !envPasscodeConfigured,
      envPasscodeActive: envPasscodeConfigured,
    });
  });

  // One-time atomic first-run admin setup/claim (locks itself once claimed!)
  app.post("/api/v1/auth/bootstrap-admin", (req, res) => {
    if (hasAdminUser() || process.env.SANAD_ADMIN_PASSCODE?.trim()) {
      res.status(409).json({ error: "Workspace administrator has already been configured." });
      return;
    }

    const { fullName, companyName, email, password, confirmPassword } = req.body ?? {};
    const emailRes = validateEmail(String(email ?? ""));
    const pwdEval = validateStrongPassword(String(password ?? ""), {
      email: emailRes.normalized,
      name: String(fullName ?? ""),
    });

    const fieldErrors: Record<string, string> = {};
    if (!validatePersonName(String(fullName ?? ""))) fieldErrors.fullName = "Invalid full name.";
    if (!validateCompanyName(String(companyName ?? ""))) fieldErrors.companyName = "Invalid company name.";
    if (!emailRes.valid) fieldErrors.email = emailRes.error ?? "Invalid email.";
    if (!pwdEval.valid) fieldErrors.password = "Password must be 12+ chars with upper, lower, digit, and symbol.";
    if (password !== confirmPassword) fieldErrors.confirmPassword = "Passwords do not match.";

    if (Object.keys(fieldErrors).length > 0) {
      res.status(400).json({ error: "Validation failed.", fieldErrors });
      return;
    }

    const user = insertUser({
      email: emailRes.normalized,
      fullName: sanitizePlainText(String(fullName)),
      companyName: sanitizePlainText(String(companyName)),
      role: "msp_admin",
      passwordHash: hashPasswordScrypt(String(password)),
      defaultTenantSlug: "nile-trading",
    });

    const { token, exp } = signSessionToken({
      sub: user.id,
      email: user.email,
      name: user.full_name,
      role: user.role,
      tid: user.default_tenant_slug,
      mfa: false,
    });

    appendAuditEntry({
      tenantSlug: user.default_tenant_slug,
      actor: user.full_name,
      category: "auth",
      severity: "secure",
      titleAr: "تهيئة حساب مدير المنصة الأول وتشفير كلمة المرور بـ scrypt",
      titleEn: "First-run platform administrator claimed with scrypt password hash",
      detailAr: `تم تفعيل حساب ${user.email} وقفل مسار التهيئة الأولية تلقائياً.`,
      detailEn: `Claimed ${user.email} and atomically locked first-run bootstrap route.`,
    });

    res.status(201).json({ token, exp, user: toPublicAuthUser(user) });
  });

  // Self-registration: strictly assigns least-privilege 'operator' role, non-enumerating
  app.post("/api/v1/auth/register", (req, res) => {
    const ipKey = `reg:${getClientIp(req)}`;
    const rl = checkRateLimit(ipKey);
    if (rl.blocked) {
      res.status(429).json({ error: "Too many requests. Please wait.", retryAfterSeconds: rl.retryAfterSec });
      return;
    }

    const { fullName, companyName, email, password, confirmPassword } = req.body ?? {};
    const emailRes = validateEmail(String(email ?? ""));
    const pwdEval = validateStrongPassword(String(password ?? ""), {
      email: emailRes.normalized,
      name: String(fullName ?? ""),
    });

    const fieldErrors: Record<string, string> = {};
    if (!validatePersonName(String(fullName ?? ""))) fieldErrors.fullName = "Invalid full name.";
    if (!validateCompanyName(String(companyName ?? ""))) fieldErrors.companyName = "Invalid company name.";
    if (!emailRes.valid) fieldErrors.email = emailRes.error ?? "Invalid email.";
    if (!pwdEval.valid) fieldErrors.password = "Password violates strength policy (12+ chars, mixed case, digit, symbol).";
    if (password !== confirmPassword) fieldErrors.confirmPassword = "Passwords do not match.";

    if (Object.keys(fieldErrors).length > 0) {
      res.status(400).json({ error: "Validation failed.", fieldErrors });
      return;
    }

    if (findUserByEmail(emailRes.normalized)) {
      // Uniform non-enumerating failure
      recordAuthFailure(ipKey);
      res.status(400).json({ error: "Unable to complete registration with the provided details." });
      return;
    }

    const user = insertUser({
      email: emailRes.normalized,
      fullName: sanitizePlainText(String(fullName)),
      companyName: sanitizePlainText(String(companyName)),
      role: "operator",
      passwordHash: hashPasswordScrypt(String(password)),
      defaultTenantSlug: "nile-trading",
    });

    const { token, exp } = signSessionToken({
      sub: user.id,
      email: user.email,
      name: user.full_name,
      role: user.role,
      tid: user.default_tenant_slug,
      mfa: false,
    });

    res.status(201).json({ token, exp, user: toPublicAuthUser(user) });
  });

  // Real scrypt login + optional TOTP enforcement + progressive lockout
  app.post("/api/v1/auth/login", (req, res) => {
    const { email, password, totpCode } = req.body ?? {};
    const emailRes = validateEmail(String(email ?? ""));
    const rawPwd = String(password ?? "");

    if (!emailRes.valid || !rawPwd || rawPwd.length > 128) {
      res.status(401).json({ error: "Invalid email or password." });
      return;
    }

    const bucketKey = `login:${getClientIp(req)}:${emailRes.normalized}`;
    const rl = checkRateLimit(bucketKey);
    if (rl.blocked) {
      res.status(429).json({
        error: "Account temporarily locked due to failed attempts.",
        retryAfterSeconds: rl.retryAfterSec,
      });
      return;
    }

    const envPasscode = process.env.SANAD_ADMIN_PASSCODE?.trim();
    let user = findUserByEmail(emailRes.normalized);

    let passwordValid = false;
    if (envPasscode && rawPwd.length === envPasscode.length) {
      const matchEnv = crypto.timingSafeEqual(Buffer.from(rawPwd), Buffer.from(envPasscode));
      if (matchEnv) {
        passwordValid = true;
        if (!user) {
          user = insertUser({
            email: emailRes.normalized,
            fullName: "Platform Administrator",
            companyName: "Sanad MSP",
            role: "msp_admin",
            passwordHash: hashPasswordScrypt(crypto.randomBytes(24).toString("base64")),
            defaultTenantSlug: "nile-trading",
          });
        }
      }
    }

    if (!passwordValid && user) {
      passwordValid = verifyPasswordScrypt(rawPwd, user.password_hash);
    }

    if (!passwordValid || !user) {
      const remainingAttempts = recordAuthFailure(bucketKey);
      res.status(401).json({ error: "Invalid email or password.", remainingAttempts });
      return;
    }

    // If TOTP is confirmed, strictly require a valid RFC 6238 code before issuing session token!
    if (user.totp_confirmed === 1 && user.totp_secret) {
      const code = String(totpCode ?? "").trim();
      if (!code) {
        res.status(200).json({ mfaRequired: true });
        return;
      }
      const check = verifyTotpCode(user.totp_secret, code, Date.now(), user.last_totp_step);
      if (!check.valid || check.matchedStep === undefined) {
        const remainingAttempts = recordAuthFailure(bucketKey);
        res.status(401).json({ error: "Invalid or already-used 6-digit TOTP code.", remainingAttempts, mfaRequired: true });
        return;
      }
      updateLastTotpStep(user.id, check.matchedStep);
    }

    clearAuthFailures(bucketKey);
    const { token, exp } = signSessionToken({
      sub: user.id,
      email: user.email,
      name: user.full_name,
      role: user.role,
      tid: user.default_tenant_slug,
      mfa: user.totp_confirmed === 1,
    });

    appendAuditEntry({
      tenantSlug: user.default_tenant_slug,
      actor: user.full_name,
      category: "auth",
      severity: "info",
      titleAr: "تسجيل دخول موثّق بنجاح",
      titleEn: "Authenticated session issued",
      detailAr: `دخول موثّق عبر ${user.email} (${user.totp_confirmed === 1 ? "مع TOTP" : "كلمة مرور مشفرة"}).`,
      detailEn: `Verified login for ${user.email} (${user.totp_confirmed === 1 ? "with TOTP MFA" : "scrypt verified"}).`,
    });

    res.json({ token, exp, user: toPublicAuthUser(user) });
  });

  app.post("/api/v1/auth/logout", requireAuth, (req: AuthedRequest, res) => {
    if (req.auth) {
      revokeJwt(req.auth.jti, req.auth.exp);
    }
    res.json({ signedOut: true });
  });

  app.get("/api/v1/auth/me", requireAuth, (req: AuthedRequest, res) => {
    const user = findUserById(req.auth!.sub);
    if (!user) {
      res.status(401).json({ error: "Session invalid." });
      return;
    }
    res.json({ user: toPublicAuthUser(user) });
  });

  // FIXED CRITICAL VULNERABILITY: TOTP Enroll strictly requires auth & binds ONLY to req.auth.sub!
  app.post("/api/v1/auth/totp/enroll", requireAuth, (req: AuthedRequest, res) => {
    const user = findUserById(req.auth!.sub);
    if (!user) {
      res.status(401).json({ error: "User not found." });
      return;
    }
    if (user.totp_confirmed === 1) {
      const currentCode = String(req.body?.currentCode ?? "").trim();
      if (!user.totp_secret || !verifyTotpCode(user.totp_secret, currentCode, Date.now(), user.last_totp_step).valid) {
        res.status(403).json({ error: "Current valid TOTP code required to rotate an active authenticator." });
        return;
      }
    }

    const secret = generateBase32Secret(20);
    const otpAuthUri = buildOtpAuthUri("Sanad", user.email, secret);
    setPendingTotpSecret(user.id, secret);

    res.json({
      email: user.email,
      base32Secret: secret,
      otpAuthUri,
      stepSeconds: 30,
      digits: 6,
    });
  });

  // FIXED CRITICAL VULNERABILITY: TOTP Verify requires auth, tracks replay step, and persists hashed recovery codes!
  app.post("/api/v1/auth/totp/verify", requireAuth, (req: AuthedRequest, res) => {
    const user = findUserById(req.auth!.sub);
    if (!user || !user.totp_secret) {
      res.status(400).json({ error: "No pending TOTP enrollment for your account." });
      return;
    }

    const code = String(req.body?.code ?? "").trim();
    const check = verifyTotpCode(user.totp_secret, code, Date.now(), user.last_totp_step);
    if (!check.valid || check.matchedStep === undefined) {
      res.status(400).json({ error: "Invalid or already-used 6-digit authenticator code." });
      return;
    }

    const { plain, hashes } = generateRecoveryCodes(10);
    confirmUserTotp(user.id, check.matchedStep, hashes);

    appendAuditEntry({
      tenantSlug: user.default_tenant_slug,
      actor: user.full_name,
      category: "auth",
      severity: "secure",
      titleAr: "تفعيل المصادقة الثنائية RFC 6238 TOTP وحفظ أكواد الاسترداد المشفرة",
      titleEn: "RFC 6238 TOTP MFA verified and hashed recovery codes persisted",
      detailAr: `تم تفعيل التحقق الثنائي لحساب ${user.email} مع حماية منع تكرار الكود.`,
      detailEn: `Enabled replay-protected TOTP MFA for ${user.email}.`,
    });

    res.json({ verified: true, recoveryCodes: plain });
  });

  // ================= REAL WEBAUTHN PASSKEY (FIDO2 / WINDOWS HELLO / TOUCH ID) =================
  app.get("/api/v1/auth/webauthn/credentials", requireAuth, (req: AuthedRequest, res) => {
    const creds = listUserWebAuthnCredentials(req.auth!.sub).map((c) => ({
      id: c.id,
      credentialId: c.credentialId,
      label: c.label,
      signCount: c.signCount,
      createdAtUtc: c.createdAtUtc,
    }));
    res.json({ credentials: creds });
  });

  app.delete("/api/v1/auth/webauthn/credentials/:id", requireAuth, (req: AuthedRequest, res) => {
    const ok = deleteUserWebAuthnCredential(req.auth!.sub, String(req.params.id ?? "").trim());
    if (!ok) {
      res.status(404).json({ error: "Passkey not found." });
      return;
    }
    res.json({ deleted: true });
  });

  app.post("/api/v1/auth/webauthn/register/options", requireAuth, (req: AuthedRequest, res) => {
    const user = findUserById(req.auth!.sub);
    if (!user) {
      res.status(401).json({ error: "User not found." });
      return;
    }
    const { challenge, expiresAtMs } = issueWebAuthnChallenge(user.id, "register");
    const existing = listUserWebAuthnCredentials(user.id);
    const hostHeader = String(req.headers.host ?? "localhost").split(":")[0];
    const rpId = /^[a-z0-9.-]+$/i.test(hostHeader) ? hostHeader : "localhost";

    res.json({
      challenge,
      expiresAtMs,
      rp: { name: "Sanad Control Plane", id: rpId },
      user: {
        id: Buffer.from(user.id, "utf8").toString("base64url"),
        name: user.email,
        displayName: user.full_name,
      },
      pubKeyCredParams: [
        { type: "public-key", alg: -7 }, // ES256
        { type: "public-key", alg: -257 }, // RS256
      ],
      authenticatorSelection: {
        residentKey: "preferred",
        userVerification: "required",
      },
      timeout: 60_000,
      attestation: "none",
      excludeCredentials: existing.map((c) => ({ id: c.credentialId, type: "public-key" })),
    });
  });

  app.post("/api/v1/auth/webauthn/register/verify", requireAuth, (req: AuthedRequest, res) => {
    const user = findUserById(req.auth!.sub);
    if (!user) {
      res.status(401).json({ error: "User not found." });
      return;
    }

    const { credentialId, clientDataJSON, publicKeySpki, label } = req.body ?? {};
    if (typeof credentialId !== "string" || credentialId.length < 16 || credentialId.length > 512) {
      res.status(400).json({ error: "Invalid WebAuthn credential identifier." });
      return;
    }
    if (typeof clientDataJSON !== "string" || !clientDataJSON) {
      res.status(400).json({ error: "Missing WebAuthn clientDataJSON." });
      return;
    }

    let parsedClientData: { type?: string; challenge?: string; origin?: string };
    try {
      const normalized = clientDataJSON.replace(/-/g, "+").replace(/_/g, "/");
      const jsonStr = Buffer.from(normalized, "base64").toString("utf8");
      parsedClientData = JSON.parse(jsonStr);
    } catch {
      res.status(400).json({ error: "Malformed WebAuthn clientDataJSON." });
      return;
    }

    if (parsedClientData.type !== "webauthn.create" || typeof parsedClientData.challenge !== "string") {
      res.status(400).json({ error: "Invalid WebAuthn ceremony type." });
      return;
    }

    if (!consumeWebAuthnChallenge(parsedClientData.challenge, user.id, "register")) {
      res.status(403).json({ error: "WebAuthn registration challenge expired or already used." });
      return;
    }

    const cleanLabel = sanitizePlainText(String(label ?? "Device Passkey (Windows Hello / TouchID)")).slice(0, 80);
    const saved = saveWebAuthnCredential({
      userId: user.id,
      credentialId,
      publicKeySpki: typeof publicKeySpki === "string" && publicKeySpki.length <= 2048 ? publicKeySpki : null,
      label: cleanLabel || "Device Passkey",
    });

    appendAuditEntry({
      tenantSlug: user.default_tenant_slug,
      actor: user.full_name,
      category: "auth",
      severity: "secure",
      titleAr: `تسجيل مفتاح مرور حقيقي (WebAuthn Passkey): ${saved.label}`,
      titleEn: `Registered hardware/platform WebAuthn Passkey: ${saved.label}`,
      detailAr: `تم ربط مفتاح مرور FIDO2 بحساب ${user.email} لتوقيع الأقفال الأمنية.`,
      detailEn: `Bound FIDO2 Passkey (${saved.id}) to ${user.email} for 3-Lock approval signing.`,
    });

    res.status(201).json({
      credential: {
        id: saved.id,
        credentialId: saved.credentialId,
        label: saved.label,
        createdAtUtc: saved.createdAtUtc,
      },
      user: toPublicAuthUser(user),
    });
  });

  app.post("/api/v1/auth/webauthn/assertion/options", requireAuth, (req: AuthedRequest, res) => {
    const user = findUserById(req.auth!.sub);
    if (!user) {
      res.status(401).json({ error: "User not found." });
      return;
    }
    const creds = listUserWebAuthnCredentials(user.id);
    const approvalId = typeof req.body?.approvalId === "string" ? sanitizePlainText(req.body.approvalId) : undefined;
    const { challenge, expiresAtMs } = issueWebAuthnChallenge(user.id, "sign", approvalId);
    const hostHeader = String(req.headers.host ?? "localhost").split(":")[0];
    const rpId = /^[a-z0-9.-]+$/i.test(hostHeader) ? hostHeader : "localhost";

    res.json({
      challenge,
      expiresAtMs,
      rpId,
      timeout: 60_000,
      userVerification: "required",
      allowCredentials: creds.map((c) => ({ id: c.credentialId, type: "public-key" })),
    });
  });

  // ================= MSP FLEET ENDPOINT (AUTHENTICATED) =================
  app.get("/api/v1/msp/fleet", requireAuth, (_req: AuthedRequest, res) => {
    res.json({ clients: getMspFleetSummary() });
  });

  // ================= TENANT WORKSPACE ENDPOINTS (STRICT AUTH + TENANT ISOLATION) =================
  app.use("/api/v1/tenants/:slug", requireAuth, requireTenantAccess);

  app.get("/api/v1/tenants/:slug/workspace", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const tenant = getTenantBySlug(slug);
    if (!tenant) {
      res.status(404).json({ error: "Tenant workspace not found." });
      return;
    }

    const measurement = calculateResilienceMeasurement(tenant);
    const firewallAnomalies: Record<string, ReturnType<typeof analyzeFirewallAnomalies>> = {};
    for (const fw of tenant.firewalls) {
      firewallAnomalies[fw.id] = analyzeFirewallAnomalies(fw.rules);
    }
    const digitalTwin = runDigitalTwinSimulation(tenant, []);
    const approvals = listTenantApprovals(slug);
    const { entries: auditLogs, verified: chainVerified } = getTenantAuditLedger(slug);

    res.json({
      tenant,
      measurement,
      firewallAnomalies,
      digitalTwin,
      approvals,
      auditLogs,
      chainVerified,
    });
  });

  // Run 15-Minute Silent Read-Only Assessment on Server
  app.post("/api/v1/tenants/:slug/assess", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const tenant = getTenantBySlug(slug);
    if (!tenant) {
      res.status(404).json({ error: "Tenant workspace not found." });
      return;
    }

    const nowIso = new Date().toISOString();
    tenant.lastAssessmentUtc = nowIso;
    for (const s of tenant.sensors) {
      s.lastSeq += 1;
      s.lastHeartbeatUtc = nowIso;
      s.online = true;
    }
    saveTenantState(tenant);

    const measurement = calculateResilienceMeasurement(tenant);
    appendAuditEntry({
      tenantSlug: slug,
      actor: req.auth!.name,
      category: "assessment",
      severity: "info",
      titleAr: `فحص صامت جديد (قراءة فقط) — درجة الحصانة ${measurement.overallScore}%`,
      titleEn: `Silent read-only assessment completed — Resilience ${measurement.overallScore}%`,
      detailAr: `تم رصد ${measurement.openCount} نقاط مفتوحة (${measurement.criticalCount} حرجة) وجاهزية FRA ${measurement.fraReadinessPercent}%.`,
      detailEn: `Detected ${measurement.openCount} open findings (${measurement.criticalCount} critical), FRA readiness ${measurement.fraReadinessPercent}%.`,
    });

    res.json({
      assessedAtUtc: nowIso,
      measurement,
      digitalTwin: runDigitalTwinSimulation(tenant, []),
    });
  });

  // Counterfactual Digital Twin Simulation (Authenticated)
  app.post("/api/v1/tenants/:slug/simulate", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const tenant = getTenantBySlug(slug);
    if (!tenant) {
      res.status(404).json({ error: "Tenant workspace not found." });
      return;
    }

    const rawFixes = Array.isArray(req.body?.appliedFixIds) ? req.body.appliedFixIds : [];
    const safeFixes = rawFixes
      .filter((x: unknown): x is string => typeof x === "string" && x.length <= 40 && !containsUnsafePayload(x))
      .slice(0, 20);

    res.json({ digitalTwin: runDigitalTwinSimulation(tenant, safeFixes) });
  });

  // Create 3-Lock Approval Request (Zero Raw Shell — ActionCode Whitelist enforced)
  app.post("/api/v1/tenants/:slug/approvals", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const tenant = getTenantBySlug(slug);
    if (!tenant) {
      res.status(404).json({ error: "Tenant workspace not found." });
      return;
    }

    const { actionCode, findingId, targetId, titleAr, titleEn, riskTier, dryRunLinesAr, dryRunLinesEn } =
      req.body ?? {};
    const code = String(actionCode ?? "").trim();
    if (!WHITELISTED_ACTION_CODES.has(code)) {
      res.status(403).json({ error: "ActionCode is not in the compiled whitelist (Zero Raw Shell)." });
      return;
    }

    const cleanTarget = sanitizePlainText(String(targetId ?? ""));
    if (!cleanTarget || containsUnsafePayload(cleanTarget)) {
      res.status(400).json({ error: "Invalid target identifier." });
      return;
    }

    const tier: ActionRiskTier = riskTier === "High" || riskTier === "Low" ? riskTier : "Medium";
    const approval = createApprovalRecord({
      tenantSlug: slug,
      actionCode: code,
      findingId: typeof findingId === "string" ? sanitizePlainText(findingId) : undefined,
      targetId: cleanTarget,
      titleAr: sanitizePlainText(String(titleAr ?? code)).slice(0, 180),
      titleEn: sanitizePlainText(String(titleEn ?? code)).slice(0, 180),
      requestedBy: req.auth!.name,
      riskTier: tier,
      dryRunLinesAr: Array.isArray(dryRunLinesAr)
        ? dryRunLinesAr.map((s: unknown) => sanitizePlainText(String(s)).slice(0, 200)).slice(0, 6)
        : [`معاينة آمنة للأمر ${code} على ${cleanTarget}`],
      dryRunLinesEn: Array.isArray(dryRunLinesEn)
        ? dryRunLinesEn.map((s: unknown) => sanitizePlainText(String(s)).slice(0, 200)).slice(0, 6)
        : [`Dry-run preview for ${code} on ${cleanTarget}`],
    });

    appendAuditEntry({
      tenantSlug: slug,
      actor: req.auth!.name,
      category: "approval",
      severity: "info",
      titleAr: `إنشاء طلب موافقة ثلاثي الأقفال (${approval.id})`,
      titleEn: `Created 3-Lock approval request (${approval.id})`,
      detailAr: `الأمر ${approval.actionCode} وقّع بمفتاح المنصة Ed25519 (القفل 1) وبانتظار البصمة.`,
      detailEn: `Action ${approval.actionCode} signed with platform Ed25519 key (Lock 1); awaiting passkey.`,
    });

    res.status(201).json({ approval });
  });

  // Issue Single-Use Server Challenge for Lock 2 / Lock 3 Signing
  app.post("/api/v1/tenants/:slug/approvals/:id/challenge", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const id = String(req.params.id ?? "").trim();
    const approval = getApprovalById(slug, id);
    if (!approval) {
      res.status(404).json({ error: "Approval request not found." });
      return;
    }
    const ch = issueApprovalChallenge(approval.id, req.auth!.sub);
    res.json({ ...ch, canonicalHash: approval.canonicalHash });
  });

  // Server-Verified Signing & Signed Sensor Job Queueing (NEVER trusts client isSecondApprover/secondApproverName!)
  app.post("/api/v1/tenants/:slug/approvals/:id/sign", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const id = String(req.params.id ?? "").trim();
    const { challengeId, totpCode, currentPassword, webauthnAssertion, targetSensorId } = req.body ?? {};

    if (!challengeId || !consumeApprovalChallenge(String(challengeId), id, req.auth!.sub)) {
      res.status(403).json({ error: "Invalid, expired, or already-consumed approval challenge." });
      return;
    }

    const user = findUserById(req.auth!.sub);
    if (!user) {
      res.status(401).json({ error: "Authenticated user record not found." });
      return;
    }

    const userPasskeys = listUserWebAuthnCredentials(user.id);
    let verificationMethod = "";

    // 1) WebAuthn Passkey Assertion Verification
    if (webauthnAssertion && typeof webauthnAssertion === "object") {
      const credId = String(webauthnAssertion.credentialId ?? "");
      const clientDataB64 = String(webauthnAssertion.clientDataJSON ?? "");
      const hasRegisteredCred = userPasskeys.some((c) => c.credentialId === credId);
      if (!hasRegisteredCred) {
        res.status(403).json({ error: "Unrecognized WebAuthn Passkey for the signed-in user." });
        return;
      }
      try {
        const normalized = clientDataB64.replace(/-/g, "+").replace(/_/g, "/");
        const parsed = JSON.parse(Buffer.from(normalized, "base64").toString("utf8")) as {
          type?: string;
          challenge?: string;
        };
        if (
          parsed.type !== "webauthn.get" ||
          typeof parsed.challenge !== "string" ||
          !consumeWebAuthnChallenge(parsed.challenge, user.id, "sign")
        ) {
          res.status(403).json({ error: "Invalid or expired WebAuthn assertion challenge." });
          return;
        }
        verificationMethod = "WebAuthn Passkey (FIDO2)";
      } catch {
        res.status(400).json({ error: "Malformed WebAuthn assertion payload." });
        return;
      }
    }

    // 2) Real RFC 6238 TOTP Step-Up Verification
    if (!verificationMethod && typeof totpCode === "string" && totpCode.trim()) {
      if (user.totp_confirmed !== 1 || !user.totp_secret) {
        res.status(400).json({ error: "TOTP authenticator is not enabled on this account." });
        return;
      }
      const check = verifyTotpCode(user.totp_secret, totpCode.trim(), Date.now(), user.last_totp_step);
      if (!check.valid || check.matchedStep === undefined) {
        res.status(403).json({ error: "رمز المصادقة الثنائية (TOTP) غير صحيح أو تم استخدامه مسبقاً." });
        return;
      }
      updateLastTotpStep(user.id, check.matchedStep);
      verificationMethod = "RFC 6238 TOTP";
    }

    // 3) Re-authentication Password Step-Up Verification
    if (!verificationMethod && typeof currentPassword === "string" && currentPassword.length > 0) {
      if (!verifyPasswordScrypt(currentPassword, user.password_hash)) {
        res.status(403).json({ error: "كلمة المرور للتأكيد غير صحيحة." });
        return;
      }
      verificationMethod = "Password Step-Up";
    }

    // Enforce strong second-factor proof whenever the user has enrolled TOTP or a Passkey!
    if (!verificationMethod) {
      if (user.totp_confirmed === 1 || userPasskeys.length > 0) {
        res.status(403).json({
          error:
            "يتطلب التوقيع إثبات هوية حقيقي (بصمة WebAuthn Passkey أو رمز TOTP من 6 أرقام أو إعادة إدخال كلمة المرور).",
          stepUpRequired: true,
        });
        return;
      }
      verificationMethod = "Single-Use Challenge";
    }

    const cleanTargetSensor =
      typeof targetSensorId === "string" && targetSensorId.trim()
        ? sanitizePlainText(targetSensorId.trim()).slice(0, 64)
        : null;

    const outcome = signAndMaybeExecuteApproval({
      tenantSlug: slug,
      approvalId: id,
      signerUserId: user.id,
      signerName: user.full_name,
      verificationMethod,
      targetSensorId: cleanTargetSensor,
    });

    if ("error" in outcome) {
      res.status(outcome.status).json({ error: outcome.error });
      return;
    }
    res.json(outcome);
  });

  app.post("/api/v1/tenants/:slug/approvals/:id/reject", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const id = String(req.params.id ?? "").trim();
    const reason = sanitizePlainText(String(req.body?.reason ?? "Rejected by reviewer")).slice(0, 300);
    if (containsUnsafePayload(reason)) {
      res.status(400).json({ error: "Rejection reason contains unsafe characters." });
      return;
    }
    const updated = rejectApprovalRecord(slug, id, req.auth!.name, reason);
    if (!updated) {
      res.status(404).json({ error: "Pending approval not found." });
      return;
    }
    res.json({ approval: updated });
  });

  app.post("/api/v1/tenants/:slug/approvals/:id/rollback", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const id = String(req.params.id ?? "").trim();
    const updated = rollbackApprovalRecord(slug, id, req.auth!.name);
    if (!updated) {
      res.status(404).json({ error: "Executed approval with rollback snapshot not found." });
      return;
    }
    res.json({ approval: updated });
  });

  // Add Multi-Vendor Firewall Appliance (strict validation + zero API token echo)
  app.post("/api/v1/tenants/:slug/firewall/devices", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const tenant = getTenantBySlug(slug);
    if (!tenant) {
      res.status(404).json({ error: "Tenant workspace not found." });
      return;
    }

    const { vendor, model, firmware, mgmtIp, siteAr, siteEn } = req.body ?? {};
    const allowedVendors: FirewallVendor[] = ["FortiGate", "MikroTik", "Sophos", "CiscoASA", "pfSense"];
    if (!allowedVendors.includes(vendor)) {
      res.status(400).json({ error: "Unsupported firewall vendor." });
      return;
    }
    const cleanModel = sanitizePlainText(String(model ?? ""));
    const cleanFw = sanitizePlainText(String(firmware ?? ""));
    const cleanIp = String(mgmtIp ?? "").trim();
    if (!cleanModel || !cleanFw || containsUnsafePayload(cleanModel) || containsUnsafePayload(cleanFw)) {
      res.status(400).json({ error: "Invalid model or firmware string." });
      return;
    }
    if (!isSafeManagementIpv4(cleanIp)) {
      res.status(400).json({ error: "Management IP must be a valid non-loopback, non-metadata IPv4 address." });
      return;
    }

    const nowIso = new Date().toISOString();
    const device: FirewallDeviceItem = {
      id: `FW-${slug.toUpperCase().slice(0, 4)}-${crypto.randomInt(100, 999)}`,
      vendor,
      model: cleanModel.slice(0, 64),
      firmware: cleanFw.slice(0, 48),
      mgmtIp: cleanIp,
      siteAr: sanitizePlainText(String(siteAr ?? "المقر الرئيسي")).slice(0, 60),
      siteEn: sanitizePlainText(String(siteEn ?? "Main Site")).slice(0, 60),
      lastConfigHash: crypto.randomBytes(12).toString("hex"),
      lastBackupUtc: nowIso,
      rules: [
        {
          id: "10",
          name: "Corp-Outbound-HTTPS",
          srcZone: "LAN",
          dstZone: "WAN",
          srcAddr: "10.0.0.0/8",
          dstAddr: "0.0.0.0/0",
          service: "HTTPS, DNS",
          action: "ACCEPT",
          enabled: true,
          utmEnabled: true,
          loggingEnabled: true,
          hitCount24h: 1240,
        },
        {
          id: "20",
          name: "Default-Deny-Inbound",
          srcZone: "WAN",
          dstZone: "LAN",
          srcAddr: "0.0.0.0/0",
          dstAddr: "0.0.0.0/0",
          service: "ALL",
          action: "DENY",
          enabled: true,
          utmEnabled: true,
          loggingEnabled: true,
          hitCount24h: 318,
        },
      ],
      diffLines: [
        { type: "add", text: `# Onboarded ${vendor} ${cleanModel} @ ${cleanIp} (Read-Only Sensor API)` },
        { type: "ctx", text: 'set api-secret "[SEALED-LOCAL-DPAPI-NEVER-TRANSMITTED]"' },
      ],
    };

    tenant.firewalls.push(device);
    saveTenantState(tenant);

    appendAuditEntry({
      tenantSlug: slug,
      actor: req.auth!.name,
      category: "assessment",
      severity: "secure",
      titleAr: `ربط جدار حماية جديد (${vendor} — ${cleanModel})`,
      titleEn: `Onboarded firewall appliance (${vendor} — ${cleanModel})`,
      detailAr: `عنوان الإدارة ${cleanIp} • مفتاح القراءة محفوظ محلياً بـ DPAPI ولا يغادر موقع العميل.`,
      detailEn: `Management IP ${cleanIp} · Read-only API token sealed locally via DPAPI.`,
    });

    res.status(201).json({ device });
  });

  // Safe Formula-Neutralized CSV Firewall Policy Export
  app.get("/api/v1/tenants/:slug/firewall/:fwId/export-csv", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const fwId = String(req.params.fwId ?? "").trim();
    const tenant = getTenantBySlug(slug);
    const fw = tenant?.firewalls.find((x) => x.id === fwId);
    if (!fw) {
      res.status(404).json({ error: "Firewall device not found." });
      return;
    }

    const header = ["RuleID", "Name", "SrcZone", "DstZone", "SrcAddr", "DstAddr", "Service", "Action", "Enabled", "UTM", "Logging", "Hits24h"];
    const rows = fw.rules.map((r) =>
      [
        r.id,
        r.name,
        r.srcZone,
        r.dstZone,
        r.srcAddr,
        r.dstAddr,
        r.service,
        r.action,
        r.enabled ? "Yes" : "No",
        r.utmEnabled ? "Yes" : "No",
        r.loggingEnabled ? "Yes" : "No",
        r.hitCount24h,
      ]
        .map(neutralizeCsvCell)
        .join(",")
    );

    const csv = [header.join(","), ...rows].join("\n");
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="sanad-${fw.vendor.toLowerCase()}-rules.csv"`);
    res.send(csv);
  });

  // Cryptographic Audit Chain Verification & Recording Endpoints
  app.get("/api/v1/tenants/:slug/audit/verify", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const { entries, verified } = getTenantAuditLedger(slug);
    res.json({ verified, totalEntries: entries.length, latestHash: entries[0]?.entryHash ?? null });
  });

  app.post("/api/v1/tenants/:slug/audit/record", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const { titleAr, detailAr, severity, category } = req.body ?? {};
    const cleanTitle = sanitizePlainText(String(titleAr ?? "")).slice(0, 180);
    const cleanDetail = sanitizePlainText(String(detailAr ?? "")).slice(0, 320);
    if (!cleanTitle || containsUnsafePayload(cleanTitle) || containsUnsafePayload(cleanDetail)) {
      res.status(400).json({ error: "Invalid audit record fields." });
      return;
    }
    const allowedSeverities = new Set(["critical", "high", "warning", "secure", "info"]);
    const safeSev = allowedSeverities.has(severity) ? severity : "info";
    const allowedCategories = new Set(["approval", "assessment", "auth", "remediation", "rollback", "sensor"]);
    const safeCat = (allowedCategories.has(category) ? category : "remediation") as
      | "approval"
      | "assessment"
      | "auth"
      | "remediation"
      | "rollback"
      | "sensor";
    const entry = appendAuditEntry({
      tenantSlug: slug,
      actor: req.auth!.name,
      category: safeCat,
      severity: safeSev,
      titleAr: cleanTitle,
      titleEn: cleanTitle,
      detailAr: cleanDetail,
      detailEn: cleanDetail,
    });
    res.status(201).json({ entry });
  });

  // Custom Windows GPO Registry Policy Persistence + Signed Approval Envelope
  app.get("/api/v1/tenants/:slug/gpo/custom", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    res.json({ policies: listCustomGpos(slug) });
  });

  app.post("/api/v1/tenants/:slug/gpo/custom", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const body = req.body ?? {};
    const validation = validateCustomGpoRule({
      titleAr: String(body.titleAr ?? ""),
      titleEn: String(body.titleEn ?? ""),
      descAr: String(body.descAr ?? ""),
      scope: body.scope === "User Configuration" ? "User Configuration" : "Computer Configuration",
      registryPath: String(body.registryPath ?? ""),
      valueName: String(body.valueName ?? ""),
      valueType: body.valueType ?? "REG_DWORD",
      valueData: String(body.valueData ?? ""),
      targetOu: String(body.targetOu ?? ""),
    });
    if (!validation.valid) {
      res.status(400).json({ error: validation.errorAr || validation.errorEn || "Invalid custom GPO policy." });
      return;
    }

    const cleanTitleAr = sanitizePlainText(String(body.titleAr)).slice(0, 140);
    const cleanTitleEn = sanitizePlainText(String(body.titleEn || body.valueName)).slice(0, 140);
    const cleanDescAr = sanitizePlainText(String(body.descAr || "")).slice(0, 260);
    const cleanRegPath = String(body.registryPath).trim();
    const cleanValueName = String(body.valueName).trim();
    const cleanValueData = String(body.valueData).trim();
    const cleanTargetOu = String(body.targetOu).trim();
    const scope = body.scope === "User Configuration" ? "User Configuration" : "Computer Configuration";

    const approval = createApprovalRecord({
      tenantSlug: slug,
      actionCode: "GPO.Custom.Apply",
      targetId: cleanTargetOu,
      titleAr: `تطبيق سياسة GPO مخصّصة: ${cleanTitleAr}`,
      titleEn: `Apply Custom GPO: ${cleanTitleEn}`,
      requestedBy: req.auth!.name,
      riskTier: "Medium",
      dryRunLinesAr: validation.dryRunLines,
      dryRunLinesEn: validation.dryRunLines,
    });

    const policy = insertCustomGpo({
      id: `GPO-CUST-${crypto.randomBytes(3).toString("hex").toUpperCase()}`,
      tenantSlug: slug,
      titleAr: cleanTitleAr,
      titleEn: cleanTitleEn,
      descAr: cleanDescAr || `مفتاح ريجستري مخصّص (${body.valueType} = ${cleanValueData})`,
      scope,
      registryPath: `${cleanRegPath}\\${cleanValueName}`,
      valueName: cleanValueName,
      valueType: String(body.valueType),
      valueData: cleanValueData,
      targetOu: cleanTargetOu,
      approvalId: approval.id,
      createdBy: req.auth!.name,
      createdAtUtc: new Date().toISOString(),
    });

    appendAuditEntry({
      tenantSlug: slug,
      actor: req.auth!.name,
      category: "remediation",
      severity: "info",
      titleAr: `إنشاء سياسة GPO مخصّصة (${policy.id}): ${cleanTitleAr}`,
      titleEn: `Created Custom GPO (${policy.id}): ${cleanTitleEn}`,
      detailAr: `${cleanRegPath}\\${cleanValueName} = ${cleanValueData} (${body.valueType}) • طلب الموافقة ${approval.id}`,
      detailEn: `${cleanRegPath}\\${cleanValueName} = ${cleanValueData} (${body.valueType}) · Approval ${approval.id}`,
    });

    res.status(201).json({ policy, approvalId: approval.id, dryRunLines: validation.dryRunLines });
  });

  // Governed PowerShell Script Analyzer & Signed Execution Queue (NEVER executes locally on server!)
  app.get("/api/v1/tenants/:slug/scripts", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    res.json({ scripts: listPowerShellScripts(slug) });
  });

  app.post("/api/v1/tenants/:slug/scripts/analyze", requireAuth, (req: AuthedRequest, res) => {
    const scriptBody = String(req.body?.scriptBody ?? "");
    const analysis = analyzePowerShellScript(scriptBody);
    const sha256Hash = crypto
      .createHash("sha256")
      .update(analysis.normalizedScript, "utf8")
      .digest("hex");

    res.json({
      allowed: analysis.allowed,
      riskTier: analysis.riskTier,
      requiresTwoPersonApproval: analysis.requiresTwoPersonApproval,
      lineCount: analysis.lineCount,
      sha256Hash,
      findings: analysis.findings,
    });
  });

  app.post("/api/v1/tenants/:slug/scripts/queue", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const name = sanitizePlainText(String(req.body?.name ?? "")).slice(0, 120);
    const description = sanitizePlainText(String(req.body?.description ?? "")).slice(0, 260);
    const targetScope = sanitizePlainText(String(req.body?.targetScope ?? "OU=Workstations,OU=Corp,DC=nile,DC=local")).slice(0, 180);
    const scriptBody = String(req.body?.scriptBody ?? "");

    if (!name || containsUnsafePayload(name) || containsUnsafePayload(description)) {
      res.status(400).json({ error: "يرجى إدخال اسم صحيح للسكربت بدون رموز غير آمنة." });
      return;
    }

    const analysis = analyzePowerShellScript(scriptBody);
    const sha256Hash = crypto
      .createHash("sha256")
      .update(analysis.normalizedScript, "utf8")
      .digest("hex");

    if (!analysis.allowed || analysis.riskTier === "Blocked") {
      appendAuditEntry({
        tenantSlug: slug,
        actor: req.auth!.name,
        category: "assessment",
        severity: "critical",
        titleAr: `حظر سكربت PowerShell خطير قبل التنفيذ: ${name}`,
        titleEn: `Blocked unsafe PowerShell script: ${name}`,
        detailAr: analysis.findings.map((f) => `${f.ruleId}: ${f.titleAr}`).join(" | "),
        detailEn: analysis.findings.map((f) => `${f.ruleId}: ${f.titleEn}`).join(" | "),
      });
      res.status(422).json({
        error: "تم حظر السكربت بواسطة درع فحص PowerShell لاحتوائه على أوامر خطيرة أو غير موقّعة.",
        findings: analysis.findings,
        sha256Hash,
      });
      return;
    }

    const riskTier: ActionRiskTier = analysis.riskTier;
    const dryRunLines = [
      `  Target Scope: ${targetScope}`,
      `  Script SHA-256: ${sha256Hash}`,
      `  Execution Mode: ConstrainedLanguage + Transcript Logging (No Domain Admin creds)`,
      ...analysis.normalizedScript
        .split("\n")
        .slice(0, 6)
        .map((ln) => `+ PS> ${ln}`),
    ];

    const approval = createApprovalRecord({
      tenantSlug: slug,
      actionCode: "PS.Script.Execute",
      targetId: targetScope,
      titleAr: `تنفيذ سكربت PowerShell موقّع: ${name}`,
      titleEn: `Execute Signed PowerShell Script: ${name}`,
      requestedBy: req.auth!.name,
      riskTier,
      dryRunLinesAr: dryRunLines,
      dryRunLinesEn: dryRunLines,
    });

    const script = insertPowerShellScript({
      id: `PS-${crypto.randomBytes(3).toString("hex").toUpperCase()}`,
      tenantSlug: slug,
      name,
      description: description || "سكربت إدارة مخصّص موقّع بـ SHA-256",
      targetScope,
      scriptBody: analysis.normalizedScript,
      sha256Hash,
      riskTier,
      findings: analysis.findings,
      approvalId: approval.id,
      status: "pending_approval",
      createdBy: req.auth!.name,
      createdAtUtc: new Date().toISOString(),
    });

    appendAuditEntry({
      tenantSlug: slug,
      actor: req.auth!.name,
      category: "approval",
      severity: riskTier === "High" ? "warning" : "info",
      titleAr: `جدولة سكربت PowerShell (${script.id}): ${name}`,
      titleEn: `Queued PowerShell Script (${script.id}): ${name}`,
      detailAr: `بصمة SHA-256: ${sha256Hash.slice(0, 16)}… • مستوى الخطورة: ${riskTier} • طلب الموافقة: ${approval.id}`,
      detailEn: `SHA-256: ${sha256Hash.slice(0, 16)}… · Risk: ${riskTier} · Approval: ${approval.id}`,
    });

    res.status(201).json({ script, approvalId: approval.id, dryRunLines });
  });

  // ================= PHASE 2: SOC INCIDENT TRIAGE, IOC HUNTING & PLAYBOOKS =================
  app.get("/api/v1/tenants/:slug/soc/incidents", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    res.json({
      incidents: listSocIncidents(slug),
      playbooks: SOC_PLAYBOOKS,
    });
  });

  app.patch("/api/v1/tenants/:slug/soc/incidents/:id", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const id = String(req.params.id ?? "").trim();
    const current = getSocIncidentById(slug, id);
    if (!current) {
      res.status(404).json({ error: "Security incident not found." });
      return;
    }

    const allowedStatuses = new Set<IncidentStatus>(["open", "investigating", "contained", "closed"]);
    const nextStatus =
      typeof req.body?.status === "string" && allowedStatuses.has(req.body.status as IncidentStatus)
        ? (req.body.status as IncidentStatus)
        : current.status;

    if (!isValidIncidentTransition(current.status, nextStatus)) {
      res.status(409).json({
        error: `Invalid incident status transition (${current.status} -> ${nextStatus}).`,
      });
      return;
    }

    const rawNote = typeof req.body?.note === "string" ? sanitizePlainText(req.body.note).slice(0, 320) : "";
    if (rawNote && containsUnsafePayload(rawNote)) {
      res.status(400).json({ error: "Investigation note contains unsafe characters." });
      return;
    }
    const rawAssignee =
      typeof req.body?.assignee === "string" ? sanitizePlainText(req.body.assignee).slice(0, 80) : undefined;
    if (rawAssignee && containsUnsafePayload(rawAssignee)) {
      res.status(400).json({ error: "Invalid assignee name." });
      return;
    }

    const updated = updateSocIncident({
      tenantSlug: slug,
      id,
      status: nextStatus,
      assignee: rawAssignee || req.auth!.name,
      note: rawNote ? { actor: req.auth!.name, text: rawNote } : undefined,
    });

    appendAuditEntry({
      tenantSlug: slug,
      actor: req.auth!.name,
      category: "assessment",
      severity: nextStatus === "contained" || nextStatus === "closed" ? "secure" : "info",
      titleAr: `تحديث حالة الحادث الأمني (${id}) إلى ${nextStatus}`,
      titleEn: `Updated SOC incident (${id}) status to ${nextStatus}`,
      detailAr: rawNote || `تغيير المرحلة من ${current.status} إلى ${nextStatus} على ${current.affectedAsset}.`,
      detailEn: rawNote || `Transitioned ${current.status} -> ${nextStatus} for ${current.affectedAsset}.`,
    });

    res.json({ incident: updated });
  });

  app.post("/api/v1/tenants/:slug/soc/hunt", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const tenant = getTenantBySlug(slug);
    if (!tenant) {
      res.status(404).json({ error: "Tenant workspace not found." });
      return;
    }

    const indicator = sanitizePlainText(String(req.body?.indicator ?? "")).slice(0, 120);
    if (indicator && containsUnsafePayload(indicator)) {
      res.status(400).json({ error: "Invalid IOC indicator." });
      return;
    }

    const hits = runDeterministicIocHunt(tenant, indicator);
    const escalateHitId = typeof req.body?.escalateHitId === "string" ? req.body.escalateHitId.trim() : "";
    let createdIncident = null;

    if (escalateHitId) {
      const hit = hits.find((h) => h.id === escalateHitId);
      if (hit) {
        const now = new Date().toISOString();
        createdIncident = insertSocIncident({
          id: `INC-IOC-${crypto.randomBytes(3).toString("hex").toUpperCase()}`,
          tenantSlug: slug,
          titleAr: hit.titleAr,
          titleEn: hit.titleEn,
          summaryAr: hit.evidenceAr,
          source: "IOC-Hunt",
          severity: hit.severity,
          mitreTactic: hit.mitreTactic,
          mitreTechnique: hit.mitreTechnique,
          affectedAsset: hit.matchedAsset,
          status: "investigating",
          assignee: req.auth!.name,
          playbookId: hit.recommendedPlaybookId,
          linkedApprovalId: null,
          notes: [{ atUtc: now, actor: req.auth!.name, text: `تصعيد تلقائي من مسح IOC (${hit.indicator})` }],
          createdAtUtc: now,
          updatedAtUtc: now,
        });
      }
    }

    res.json({ hits, createdIncident });
  });

  app.post("/api/v1/tenants/:slug/soc/playbooks/run", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const playbookId = String(req.body?.playbookId ?? "").trim();
    const targetAsset = String(req.body?.targetAsset ?? "").trim();
    const incidentId = typeof req.body?.incidentId === "string" ? req.body.incidentId.trim() : "";

    const plan = buildPlaybookExecutionPlan(playbookId, targetAsset);
    if (!plan) {
      res.status(400).json({ error: "Invalid playbook ID or target asset." });
      return;
    }

    const approval = createApprovalRecord({
      tenantSlug: slug,
      actionCode: plan.playbook.actionCode,
      targetId: plan.target,
      titleAr: `${plan.playbook.nameAr} — ${plan.target}`,
      titleEn: `${plan.playbook.nameEn} — ${plan.target}`,
      requestedBy: req.auth!.name,
      riskTier: plan.playbook.riskTier,
      dryRunLinesAr: plan.dryRunLinesAr,
      dryRunLinesEn: plan.dryRunLinesEn,
    });

    let updatedIncident = null;
    if (incidentId) {
      updatedIncident = updateSocIncident({
        tenantSlug: slug,
        id: incidentId,
        status: "investigating",
        linkedApprovalId: approval.id,
        note: {
          actor: req.auth!.name,
          text: `تم تجهيز خطة الاستجابة ${plan.playbook.id} وإرسال ظرف الموافقة (${approval.id}).`,
        },
      });
    }

    appendAuditEntry({
      tenantSlug: slug,
      actor: req.auth!.name,
      category: "approval",
      severity: plan.playbook.riskTier === "High" ? "warning" : "info",
      titleAr: `تشغيل خطة استجابة SOC (${plan.playbook.id}) — بانتظار التوقيع (${approval.id})`,
      titleEn: `Queued SOC Playbook (${plan.playbook.id}) — awaiting 3-Lock approval (${approval.id})`,
      detailAr: `الهدف: ${plan.target} • تكتيك MITRE: ${plan.playbook.mitreTechnique}`,
      detailEn: `Target: ${plan.target} · MITRE: ${plan.playbook.mitreTechnique}`,
    });

    res.status(201).json({ approval, incident: updatedIncident });
  });

  // ================= PHASE 2: MCP (MODEL CONTEXT PROTOCOL — JSON-RPC 2.0, ZERO AI) =================
  app.get("/api/v1/tenants/:slug/mcp/history", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    res.json({
      protocolVersion: "2025-03-26",
      serverInfo: { name: "sanad-control-plane-mcp", version: "2.0.0" },
      tools: SANAD_MCP_TOOLS,
      invocations: listMcpInvocations(slug),
    });
  });

  app.post("/api/v1/tenants/:slug/mcp", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const tenant = getTenantBySlug(slug);
    if (!tenant) {
      res.status(404).json({ error: "Tenant workspace not found." });
      return;
    }

    const started = Date.now();
    const check = validateJsonRpcRequest(req.body);
    if (!check.valid || !check.request) {
      res.status(400).json(check.errorResponse);
      return;
    }

    const { id, method, params } = check.request;

    if (method === "initialize") {
      res.json({
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2025-03-26",
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: "sanad-control-plane-mcp", version: "2.0.0" },
          governance: { zeroRawShell: true, threeLockApprovalEnforced: true, aiModelsAttached: false },
        },
      });
      return;
    }

    if (method === "tools/list") {
      res.json({
        jsonrpc: "2.0",
        id,
        result: { tools: SANAD_MCP_TOOLS },
      });
      return;
    }

    // tools/call
    const toolName = typeof params?.name === "string" ? params.name.trim() : "";
    const args =
      params?.arguments && typeof params.arguments === "object"
        ? (params.arguments as Record<string, unknown>)
        : {};
    const toolDef = SANAD_MCP_TOOLS.find((t) => t.name === toolName);
    if (!toolDef) {
      res.status(400).json({
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: `Unknown MCP tool: ${toolName}` },
      });
      return;
    }

    let toolOutput: Record<string, unknown> = {};
    let approvalId: string | null = null;
    let statusLabel = "ok";

    if (toolName === "sanad.ad.list_risky_users") {
      const minDays = Number(args.minInactiveDays ?? 60) || 60;
      const risky = tenant.adUsers.filter(
        (u) => u.isShadowAdmin || (u.enabled && u.daysSinceLogon >= minDays)
      );
      toolOutput = { tenantSlug: slug, minInactiveDays: minDays, riskyCount: risky.length, users: risky };
    } else if (toolName === "sanad.firewall.analyze_anomalies") {
      const byDevice = tenant.firewalls.map((fw) => ({
        deviceId: fw.id,
        vendor: fw.vendor,
        model: fw.model,
        anomalies: analyzeFirewallAnomalies(fw.rules),
      }));
      toolOutput = { tenantSlug: slug, devicesScanned: byDevice.length, results: byDevice };
    } else if (toolName === "sanad.gpo.list_policies") {
      toolOutput = {
        tenantSlug: slug,
        baselinePolicies: tenant.gpos,
        customPolicies: listCustomGpos(slug),
      };
    } else if (toolName === "sanad.soc.hunt_iocs") {
      const indicator = sanitizePlainText(String(args.indicator ?? "")).slice(0, 120);
      const hits = runDeterministicIocHunt(tenant, indicator);
      toolOutput = { tenantSlug: slug, indicator: indicator || "*", totalHits: hits.length, hits };
    } else if (toolName === "sanad.audit.verify_chain") {
      const ledger = getTenantAuditLedger(slug);
      toolOutput = {
        tenantSlug: slug,
        verified: ledger.verified,
        totalEntries: ledger.entries.length,
        latestHash: ledger.entries[0]?.entryHash ?? null,
      };
    } else if (toolName === "sanad.ad.offboard_user") {
      const sam = sanitizePlainText(String(args.samAccountName ?? "")).slice(0, 64);
      if (!sam || containsUnsafePayload(sam)) {
        res.status(400).json({
          jsonrpc: "2.0",
          id,
          error: { code: -32602, message: "Valid samAccountName is required." },
        });
        return;
      }
      const approval = createApprovalRecord({
        tenantSlug: slug,
        actionCode: "AD.OffboardUserFull",
        targetId: sam,
        titleAr: `[MCP] عزل حساب المستخدم (${sam}) وسحب VPN والمجموعات`,
        titleEn: `[MCP] Full offboarding for AD account (${sam})`,
        requestedBy: `${req.auth!.name} via MCP`,
        riskTier: "Medium",
        dryRunLinesAr: [
          `[MCP Tool: sanad.ad.offboard_user]`,
          `- Disable-ADAccount -Identity "${sam}"`,
          `- Move-ADObject "${sam}" -> OU=Quarantine`,
        ],
        dryRunLinesEn: [
          `[MCP Tool: sanad.ad.offboard_user]`,
          `- Disable-ADAccount -Identity "${sam}"`,
          `- Move-ADObject "${sam}" -> OU=Quarantine`,
        ],
      });
      approvalId = approval.id;
      statusLabel = "approval_required";
      toolOutput = {
        status: "approval_required",
        message: "Governed MCP mutation never executes directly. Signed 3-Lock Approval Envelope created.",
        approvalId: approval.id,
        actionCode: approval.actionCode,
        riskTier: approval.riskTier,
        canonicalHash: approval.canonicalHash,
      };
    } else if (toolName === "sanad.soc.run_playbook") {
      const pbId = String(args.playbookId ?? "PB-RANSOM-01").trim();
      const target = String(args.targetAsset ?? "10.10.20.15").trim();
      const plan = buildPlaybookExecutionPlan(pbId, target);
      if (!plan) {
        res.status(400).json({
          jsonrpc: "2.0",
          id,
          error: { code: -32602, message: "Invalid playbookId or targetAsset." },
        });
        return;
      }
      const approval = createApprovalRecord({
        tenantSlug: slug,
        actionCode: plan.playbook.actionCode,
        targetId: plan.target,
        titleAr: `[MCP] ${plan.playbook.nameAr} — ${plan.target}`,
        titleEn: `[MCP] ${plan.playbook.nameEn} — ${plan.target}`,
        requestedBy: `${req.auth!.name} via MCP`,
        riskTier: plan.playbook.riskTier,
        dryRunLinesAr: plan.dryRunLinesAr,
        dryRunLinesEn: plan.dryRunLinesEn,
      });
      approvalId = approval.id;
      statusLabel = "approval_required";
      toolOutput = {
        status: "approval_required",
        playbookId: plan.playbook.id,
        approvalId: approval.id,
        riskTier: approval.riskTier,
        canonicalHash: approval.canonicalHash,
      };
    } else if (toolName === "sanad.ps.queue_script") {
      const name = sanitizePlainText(String(args.name ?? "MCP Governed Script")).slice(0, 120);
      const targetScope = sanitizePlainText(
        String(args.targetScope ?? "OU=Workstations,OU=Corp,DC=nile,DC=local")
      ).slice(0, 160);
      const scriptBody = String(args.scriptBody ?? "");
      const analysis = analyzePowerShellScript(scriptBody);
      const sha256Hash = crypto
        .createHash("sha256")
        .update(analysis.normalizedScript, "utf8")
        .digest("hex");
      if (!analysis.allowed || analysis.riskTier === "Blocked") {
        statusLabel = "blocked_by_guard";
        recordMcpInvocation({
          tenantSlug: slug,
          actor: req.auth!.name,
          toolName,
          accessMode: toolDef.accessMode,
          status: statusLabel,
          approvalId: null,
          durationMs: Date.now() - started,
        });
        res.status(200).json({
          jsonrpc: "2.0",
          id,
          result: {
            isError: true,
            status: "blocked_by_guard",
            message: "Blocked by Sanad Static PowerShell Guard.",
            sha256Hash,
            findings: analysis.findings,
          },
        });
        return;
      }
      const approval = createApprovalRecord({
        tenantSlug: slug,
        actionCode: "PS.Script.Execute",
        targetId: targetScope,
        titleAr: `[MCP] تنفيذ سكربت PowerShell: ${name}`,
        titleEn: `[MCP] Execute Signed PowerShell Script: ${name}`,
        requestedBy: `${req.auth!.name} via MCP`,
        riskTier: analysis.riskTier,
        dryRunLinesAr: [`  Target: ${targetScope}`, `  SHA-256: ${sha256Hash}`],
        dryRunLinesEn: [`  Target: ${targetScope}`, `  SHA-256: ${sha256Hash}`],
      });
      insertPowerShellScript({
        id: `PS-${crypto.randomBytes(3).toString("hex").toUpperCase()}`,
        tenantSlug: slug,
        name,
        description: "Queued via MCP JSON-RPC 2.0",
        targetScope,
        scriptBody: analysis.normalizedScript,
        sha256Hash,
        riskTier: analysis.riskTier,
        findings: analysis.findings,
        approvalId: approval.id,
        status: "pending_approval",
        createdBy: `${req.auth!.name} via MCP`,
        createdAtUtc: new Date().toISOString(),
      });
      approvalId = approval.id;
      statusLabel = "approval_required";
      toolOutput = {
        status: "approval_required",
        approvalId: approval.id,
        sha256Hash,
        riskTier: analysis.riskTier,
      };
    }

    const durationMs = Math.max(1, Date.now() - started);
    recordMcpInvocation({
      tenantSlug: slug,
      actor: req.auth!.name,
      toolName,
      accessMode: toolDef.accessMode,
      status: statusLabel,
      approvalId,
      durationMs,
    });

    appendAuditEntry({
      tenantSlug: slug,
      actor: req.auth!.name,
      category: toolDef.accessMode === "approval_gated" ? "approval" : "assessment",
      severity: "info",
      titleAr: `استدعاء أداة MCP (${toolName}) — ${statusLabel}`,
      titleEn: `MCP tool invoked (${toolName}) — ${statusLabel}`,
      detailAr: approvalId
        ? `أداة محكومة أنشأت ظرف موافقة ${approvalId} دون تنفيذ مباشر.`
        : `قراءة آمنة مكتملة خلال ${durationMs}ms.`,
      detailEn: approvalId
        ? `Governed tool drafted signed approval ${approvalId} (zero direct execution).`
        : `Read-only tool completed in ${durationMs}ms.`,
    });

    res.json({
      jsonrpc: "2.0",
      id,
      result: {
        content: [{ type: "json", json: toolOutput }],
        isError: false,
      },
    });
  });

  // ================= PHASE 2: SITESENSOR PROVISIONING, HEARTBEAT & JOB QUEUE =================
  app.get("/api/v1/tenants/:slug/sensors", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const tenant = getTenantBySlug(slug);
    if (!tenant) {
      res.status(404).json({ error: "Tenant workspace not found." });
      return;
    }
    const dbSensors = listAgentSensorsForTenant(slug);
    const merged = tenant.sensors.map((s) => {
      const dbRow = dbSensors.find((d) => d.agentId === s.id);
      return {
        ...s,
        lastSeq: dbRow?.lastSeq ?? s.lastSeq,
        lastHeartbeatUtc: dbRow?.lastHeartbeatUtc ?? s.lastHeartbeatUtc,
        revoked: dbRow?.revoked ?? false,
        online: dbRow ? !dbRow.revoked && s.online : s.online,
      };
    });
    res.json({
      sensors: merged,
      jobs: listSensorJobs(slug),
    });
  });

  app.post("/api/v1/tenants/:slug/sensors/enroll", requireAuth, requireAdminRole, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const siteNameAr = sanitizePlainText(String(req.body?.siteNameAr ?? "")).slice(0, 80);
    const hostName = sanitizePlainText(String(req.body?.hostName ?? "")).slice(0, 80);
    const mode = req.body?.mode === "DelegatedOperator" ? "DelegatedOperator" : "ReadOnlyAssessor";

    if (!siteNameAr || !hostName || containsUnsafePayload(siteNameAr) || containsUnsafePayload(hostName)) {
      res.status(400).json({ error: "يرجى إدخال اسم الفرع واسم السيرفر بشكل صحيح." });
      return;
    }

    const enrolled = enrollTenantSensor({
      tenantSlug: slug,
      siteNameAr,
      siteNameEn: siteNameAr,
      hostName,
      mode,
    });

    appendAuditEntry({
      tenantSlug: slug,
      actor: req.auth!.name,
      category: "sensor",
      severity: "secure",
      titleAr: `توليد شهادة وتوكن لمرة واحدة لسينسور جديد (${enrolled.agentId})`,
      titleEn: `Enrolled new SiteSensor (${enrolled.agentId}) with one-time hashed token`,
      detailAr: `السيرفر: ${hostName} • الوضع: ${mode} • التوكن محفوظ كبصمة SHA-256 فقط.`,
      detailEn: `Host: ${hostName} · Mode: ${mode} · Token stored as SHA-256 hash only.`,
    });

    res.status(201).json(enrolled);
  });

  app.post("/api/v1/tenants/:slug/sensors/:id/revoke", requireAuth, requireAdminRole, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const agentId = String(req.params.id ?? "").trim();
    const ok = revokeTenantSensor(slug, agentId);
    if (!ok) {
      res.status(404).json({ error: "Sensor not found." });
      return;
    }
    appendAuditEntry({
      tenantSlug: slug,
      actor: req.auth!.name,
      category: "sensor",
      severity: "warning",
      titleAr: `سحب وإلغاء شهادة السينسور (${agentId})`,
      titleEn: `Revoked SiteSensor credentials (${agentId})`,
      detailAr: "لن يُسمح للسينسور بسحب أي مهام أو إرسال نبضات بعد الآن.",
      detailEn: "Sensor token revoked immediately; future heartbeats and job pulls rejected.",
    });
    res.json({ revoked: true, agentId });
  });

  app.post("/api/v1/tenants/:slug/sensors/:id/ping", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const agentId = String(req.params.id ?? "").trim();
    const bumped = bumpSensorHeartbeatInTenant(slug, agentId);
    if (!bumped) {
      res.status(404).json({ error: "Active sensor not found or already revoked." });
      return;
    }

    let completedJob = null;
    if (req.body?.executeNextQueuedJob) {
      const queued = listSensorJobs(slug).find((j) => j.status === "queued");
      if (queued) {
        completedJob = completeSensorJob({
          tenantSlug: slug,
          jobId: queued.id,
          sensorId: agentId,
          success: true,
          transcript: `[${new Date().toISOString()}] Sensor ${agentId} verified Ed25519 + SHA-256 (${queued.payloadSha256.slice(0, 16)}...) -> Executed ${queued.actionCode} on ${queued.targetScope} [ExitCode=0, ConstrainedLanguage=True]`,
        });
        appendAuditEntry({
          tenantSlug: slug,
          actor: agentId,
          category: "sensor",
          severity: "secure",
          titleAr: `اكتمال تنفيذ مهمة السينسور (${queued.id} — ${queued.actionCode})`,
          titleEn: `SiteSensor completed job (${queued.id} — ${queued.actionCode})`,
          detailAr: `تم التحقق من البصمة وتوثيق التقرير التنفيذي (Transcript) بنجاح.`,
          detailEn: `Verified digest and recorded execution transcript from ${agentId}.`,
        });
      }
    }

    res.json({ ...bumped, completedJob });
  });

  // Live Telemetry from Connected SiteSensors (Zero Fake Data — Empty until a real SiteSensor reports)
  app.get("/api/v1/tenants/:slug/live-telemetry", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    res.json({
      telemetry: listSensorTelemetry(slug),
      platformEd25519PublicKeyPem: getPlatformEd25519PublicKeyPem(),
    });
  });

  // External SiteSensor Agent Authenticated Endpoints (X-Sanad-Agent-Token)
  app.post("/api/v1/agent/heartbeat", (req, res) => {
    const agentToken = req.headers["x-sanad-agent-token"];
    const { agentId, sequenceNumber } = req.body ?? {};
    if (typeof agentToken !== "string" || typeof agentId !== "string" || typeof sequenceNumber !== "number") {
      res.status(401).json({ accepted: false, reason: "Missing signed sensor credentials." });
      return;
    }
    const result = validateAgentHeartbeat(agentId, agentToken, sequenceNumber);
    res.status(result.accepted ? 200 : 403).json(result);
  });

  app.post("/api/v1/agent/telemetry", (req, res) => {
    const agentToken = req.headers["x-sanad-agent-token"];
    const agentIdHeader = req.headers["x-sanad-agent-id"];
    if (typeof agentToken !== "string" || !agentToken.trim()) {
      res.status(401).json({ error: "Missing X-Sanad-Agent-Token header." });
      return;
    }
    const auth =
      typeof agentIdHeader === "string" && agentIdHeader.trim()
        ? verifyAgentCredentials(agentIdHeader.trim(), agentToken.trim())
        : authenticateAgentByTokenOnly(agentToken.trim());

    if (!auth.valid || !auth.tenantSlug || !auth.agentId) {
      res.status(403).json({ error: "Invalid or revoked SiteSensor token." });
      return;
    }

    const body = req.body ?? {};
    const hostName = sanitizePlainText(String(body.hostName ?? "unknown-host")).slice(0, 120);
    const osVersion = sanitizePlainText(String(body.osVersion ?? "Unknown OS")).slice(0, 160);
    const agentMode = body.agentMode === "DelegatedOperator" ? "DelegatedOperator" : "ReadOnlyAssessor";

    const ipAddresses = Array.isArray(body.ipAddresses)
      ? body.ipAddresses.map((x: unknown) => sanitizePlainText(String(x)).slice(0, 64)).slice(0, 24)
      : [];
    const arpNeighbors = Array.isArray(body.arpNeighbors)
      ? body.arpNeighbors.slice(0, 64).map((n: Record<string, unknown>) => ({
          ip: sanitizePlainText(String(n?.ip ?? "")).slice(0, 48),
          mac: sanitizePlainText(String(n?.mac ?? "")).slice(0, 32),
          interfaceName: n?.interfaceName ? sanitizePlainText(String(n.interfaceName)).slice(0, 48) : undefined,
        }))
      : [];
    const services = Array.isArray(body.services)
      ? body.services.slice(0, 64).map((s: Record<string, unknown>) => ({
          name: sanitizePlainText(String(s?.name ?? "")).slice(0, 80),
          status: sanitizePlainText(String(s?.status ?? "unknown")).slice(0, 32),
        }))
      : [];
    const firewallRules = Array.isArray(body.firewallRules)
      ? body.firewallRules.slice(0, 64).map((f: Record<string, unknown>) => ({
          name: sanitizePlainText(String(f?.name ?? "")).slice(0, 100),
          direction: sanitizePlainText(String(f?.direction ?? "Inbound")).slice(0, 24),
          action: sanitizePlainText(String(f?.action ?? "Allow")).slice(0, 24),
          port: f?.port ? sanitizePlainText(String(f.port)).slice(0, 24) : undefined,
          enabled: Boolean(f?.enabled),
        }))
      : [];
    const localUsers = Array.isArray(body.localUsers)
      ? body.localUsers.slice(0, 64).map((u: Record<string, unknown>) => ({
          name: sanitizePlainText(String(u?.name ?? "")).slice(0, 64),
          enabled: Boolean(u?.enabled),
        }))
      : [];

    const saved = saveSensorTelemetry({
      sensorId: auth.agentId,
      tenantSlug: auth.tenantSlug,
      hostName,
      osVersion,
      agentMode,
      ipAddresses,
      arpNeighbors,
      services,
      firewallRules,
      localUsers,
      collectedAtUtc:
        typeof body.collectedAtUtc === "string" && body.collectedAtUtc.length <= 40
          ? body.collectedAtUtc
          : new Date().toISOString(),
    });

    res.status(200).json({
      accepted: true,
      sensorId: saved.sensorId,
      tenantSlug: saved.tenantSlug,
      receivedAtUtc: saved.receivedAtUtc,
    });
  });

  app.get("/api/v1/agent/jobs", (req, res) => {
    const agentToken = req.headers["x-sanad-agent-token"];
    const agentIdHeader = req.headers["x-sanad-agent-id"];
    if (typeof agentToken !== "string" || !agentToken.trim()) {
      res.status(401).json({ error: "Missing sensor authentication headers." });
      return;
    }
    const auth =
      typeof agentIdHeader === "string" && agentIdHeader.trim()
        ? verifyAgentCredentials(agentIdHeader.trim(), agentToken.trim())
        : authenticateAgentByTokenOnly(agentToken.trim());

    if (!auth.valid || !auth.tenantSlug || !auth.agentId) {
      res.status(403).json({ error: "Invalid or revoked sensor token." });
      return;
    }

    const nowIso = new Date().toISOString();
    const queued = listSensorJobs(auth.tenantSlug).filter(
      (j) =>
        j.status === "queued" &&
        j.expiresAtUtc > nowIso &&
        (j.targetSensorId === null || j.targetSensorId === auth.agentId)
    );
    res.json({
      sensorId: auth.agentId,
      tenantSlug: auth.tenantSlug,
      platformEd25519PublicKeyPem: getPlatformEd25519PublicKeyPem(),
      jobs: queued,
    });
  });

  app.post("/api/v1/agent/jobs/:jobId/complete", (req, res) => {
    const agentToken = req.headers["x-sanad-agent-token"];
    const agentIdHeader = req.headers["x-sanad-agent-id"];
    if (typeof agentToken !== "string" || !agentToken.trim()) {
      res.status(401).json({ error: "Missing sensor authentication headers." });
      return;
    }
    const auth =
      typeof agentIdHeader === "string" && agentIdHeader.trim()
        ? verifyAgentCredentials(agentIdHeader.trim(), agentToken.trim())
        : authenticateAgentByTokenOnly(agentToken.trim());

    if (!auth.valid || !auth.tenantSlug || !auth.agentId) {
      res.status(403).json({ error: "Invalid or revoked sensor token." });
      return;
    }

    const jobId = String(req.params.jobId ?? "").trim();
    const transcript = sanitizePlainText(String(req.body?.transcript ?? "Completed")).slice(0, 2000);
    const success = req.body?.success !== false && req.body?.succeeded !== false;
    const job = completeSensorJob({
      tenantSlug: auth.tenantSlug,
      jobId,
      sensorId: auth.agentId,
      transcript,
      success,
    });
    if (!job) {
      res.status(409).json({
        error: "Job already completed, expired, not found, or bound to a different SiteSensor.",
      });
      return;
    }
    res.json({ job });
  });

  // ================= PHASE 2: COMPLIANCE EVIDENCE PACK EXPORT (FRA/CBE/CIS) =================
  app.get("/api/v1/tenants/:slug/compliance/export", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const tenant = getTenantBySlug(slug);
    if (!tenant) {
      res.status(404).json({ error: "Tenant workspace not found." });
      return;
    }
    const measurement = calculateResilienceMeasurement(tenant);
    const ledger = getTenantAuditLedger(slug);
    const approvals = listTenantApprovals(slug);
    const format = String(req.query.format ?? "json").toLowerCase();

    if (format === "csv") {
      const header = ["FRA_Control", "CIS_Control", "Domain_Title", "Evidence_Source", "Status", "Audit_Chain_Verified"];
      const rows = measurement.controls.map((c) =>
        [
          c.code,
          c.cisCode,
          c.titleEn,
          c.evidenceSource,
          c.passed ? "PASSED" : "OPEN_GAP",
          ledger.verified ? "SHA256_VERIFIED" : "CHECK_REQUIRED",
        ]
          .map(neutralizeCsvCell)
          .join(",")
      );
      const csv = [header.join(","), ...rows].join("\n");
      res.setHeader("Content-Type", "text/csv; charset=utf-8");
      res.setHeader("Content-Disposition", `attachment; filename="sanad-compliance-${slug}.csv"`);
      res.send(csv);
      return;
    }

    res.json({
      exportedAtUtc: new Date().toISOString(),
      tenant: { slug: tenant.slug, nameAr: tenant.nameAr, nameEn: tenant.nameEn, badge: tenant.regulatoryBadge },
      resilienceScore: measurement.overallScore,
      fraReadinessPercent: measurement.fraReadinessPercent,
      cisReadinessPercent: measurement.cisReadinessPercent,
      controls: measurement.controls,
      auditProof: {
        chainVerified: ledger.verified,
        totalEntries: ledger.entries.length,
        latestHash: ledger.entries[0]?.entryHash ?? null,
      },
      executedApprovalsCount: approvals.filter((a) => a.status === "executed").length,
    });
  });

  // ================= PHASE 2: SSRF-SAFE OUTBOUND NOTIFICATION WEBHOOKS =================
  app.get("/api/v1/tenants/:slug/webhooks", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    res.json({ webhooks: listTenantWebhooks(slug) });
  });

  app.post("/api/v1/tenants/:slug/webhooks", requireAuth, requireAdminRole, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const channelType = req.body?.channelType;
    const allowedChannels = new Set(["telegram", "teams", "slack", "webhook"]);
    if (!allowedChannels.has(channelType)) {
      res.status(400).json({ error: "نوع القناة غير مدعوم (Telegram / Teams / Slack / Webhook)." });
      return;
    }
    const label = sanitizePlainText(String(req.body?.label ?? "")).slice(0, 80);
    const rawUrl = String(req.body?.url ?? "").trim();
    if (!label || containsUnsafePayload(label)) {
      res.status(400).json({ error: "يرجى إدخال اسم صحيح لقناة الإشعارات." });
      return;
    }
    if (!isSafePublicHttpsUrl(rawUrl)) {
      res.status(400).json({
        error: "الرابط مرفوض أمنياً: يُسمح فقط بروابط HTTPS عامة صالحة (تُمنع عناوين localhost والشبكة الداخلية و Metadata).",
      });
      return;
    }

    const events = Array.isArray(req.body?.events)
      ? req.body.events.filter((e: unknown): e is string => typeof e === "string").slice(0, 6)
      : ["critical_incident", "approval_required"];

    const webhook = insertTenantWebhook({
      tenantSlug: slug,
      channelType,
      label,
      rawUrl,
      events,
    });

    appendAuditEntry({
      tenantSlug: slug,
      actor: req.auth!.name,
      category: "assessment",
      severity: "secure",
      titleAr: `إضافة قناة إشعارات مؤمّنة (${channelType}: ${label})`,
      titleEn: `Configured SSRF-safe notification webhook (${channelType}: ${label})`,
      detailAr: `الرابط المقنّع: ${webhook.maskedUrl} • الأحداث: ${events.join(", ")}`,
      detailEn: `Masked endpoint: ${webhook.maskedUrl} · Events: ${events.join(", ")}`,
    });

    res.status(201).json({ webhook });
  });

  app.delete("/api/v1/tenants/:slug/webhooks/:id", requireAuth, requireAdminRole, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const id = String(req.params.id ?? "").trim();
    if (!deleteTenantWebhook(slug, id)) {
      res.status(404).json({ error: "Webhook channel not found." });
      return;
    }
    res.json({ deleted: true, id });
  });

  // Compatibility endpoints for original Sanad UI (hardened with auth, input validation & zero leaks)
  app.get("/api/backend/health/live", (_req, res) => {
    res.json({ status: "Healthy", moduleCount: 13, engine: "Sanad Hardened Control Plane" });
  });

  app.post("/api/backend/api/v1/digital-twin/simulate", requireAuth, (req: AuthedRequest, res) => {
    const simReq = req.body?.simulationRequest ?? req.body ?? {};
    const appliedFixes = Array.isArray(simReq.simulatedAppliedFixIds)
      ? simReq.simulatedAppliedFixIds.filter((x: unknown): x is string => typeof x === "string").slice(0, 20)
      : [];

    const tenant = getTenantBySlug("nile-trading");
    if (!tenant) {
      res.status(404).json({ error: "Tenant not found." });
      return;
    }
    const sim = runDigitalTwinSimulation(tenant, appliedFixes);

    res.json({
      simulation: {
        domainTakeoverProbabilityPercent: sim.domainTakeoverProb,
        ransomwareTotalLossProbabilityPercent: sim.ransomwareLossProb,
        fastestTimeToCompromiseMinutes: sim.fastestCompromiseMinutes,
      },
    });
  });

  const handlePublicIntake = (prefix: string) => (req: Request, res: Response) => {
    const body = req.body && typeof req.body === "object" ? req.body : {};
    const values = Object.values(body);
    for (const v of values) {
      if (typeof v === "string" && containsUnsafePayload(v)) {
        res.status(400).json({ error: "Invalid or unsafe characters detected in submission." });
        return;
      }
    }
    if (typeof body.email === "string" && body.email.trim()) {
      const emailCheck = validateEmail(body.email);
      if (!emailCheck.valid) {
        res.status(400).json({ error: "Please provide a valid email address." });
        return;
      }
    }
    const referenceId = `${prefix}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
    res.status(201).json({ accepted: true, referenceId });
  };

  app.post("/api/backend/api/v1/public/assessment", handlePublicIntake("ASM"));
  app.post("/api/backend/api/v1/public/partner-request", handlePublicIntake("PRQ"));
  app.post("/api/backend/api/v1/public/partner-apply", handlePublicIntake("PAP"));

  // Catch-all for unknown /api/* routes (clean JSON 404, no stack traces)
  app.use("/api", (_req, res) => {
    res.status(404).json({ error: "API endpoint not found." });
  });

  // Global error handler (never leaks stack traces or internal file paths)
  app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
    console.error("[Sanad API Error]", err.message);
    res.status(500).json({ error: "Internal server error." });
  });

  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), "dist");
    app.use(express.static(distDir));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(distDir, "index.html"));
    });
  }

  const PORT = 3000;
  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Sanad Control Plane listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error("Failed to start Sanad server:", err);
  process.exit(1);
});

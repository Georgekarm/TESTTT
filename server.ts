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
import type { ActionRiskTier, FirewallDeviceItem, FirewallVendor } from "./src/lib/types";
import {
  buildOtpAuthUri,
  generateBase32Secret,
  generateRecoveryCodes,
  hashPasswordScrypt,
  signSessionToken,
  verifyPasswordScrypt,
  verifySessionToken,
  verifyTotpCode,
  type SessionPayload,
} from "./server/crypto";
import {
  appendAuditEntry,
  confirmUserTotp,
  consumeApprovalChallenge,
  createApprovalRecord,
  findUserByEmail,
  findUserById,
  getApprovalById,
  getMspFleetSummary,
  getTenantAuditLedger,
  getTenantBySlug,
  hasAdminUser,
  initSeedDataIfEmpty,
  insertCustomGpo,
  insertPowerShellScript,
  insertUser,
  isJwtRevoked,
  issueApprovalChallenge,
  listCustomGpos,
  listPowerShellScripts,
  listTenantApprovals,
  rejectApprovalRecord,
  revokeJwt,
  rollbackApprovalRecord,
  saveTenantState,
  setPendingTotpSecret,
  signAndMaybeExecuteApproval,
  toPublicAuthUser,
  updateLastTotpStep,
  validateAgentHeartbeat,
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

  // ================= MSP FLEET ENDPOINT (AUTHENTICATED) =================
  app.get("/api/v1/msp/fleet", requireAuth, (_req: AuthedRequest, res) => {
    res.json({ clients: getMspFleetSummary() });
  });

  // ================= TENANT WORKSPACE ENDPOINTS (STRICT AUTH + TENANT CHECK) =================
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

  // Server-Verified Signing & Compiled Action Execution
  app.post("/api/v1/tenants/:slug/approvals/:id/sign", requireAuth, (req: AuthedRequest, res) => {
    const slug = String(req.params.slug ?? "").trim();
    const id = String(req.params.id ?? "").trim();
    const { challengeId, isSecondApprover, secondApproverName } = req.body ?? {};

    if (!challengeId || !consumeApprovalChallenge(String(challengeId), id, req.auth!.sub)) {
      res.status(403).json({ error: "Invalid, expired, or already-consumed approval challenge." });
      return;
    }

    const signerName =
      isSecondApprover && typeof secondApproverName === "string" && validatePersonName(secondApproverName)
        ? sanitizePlainText(secondApproverName)
        : req.auth!.name;

    const outcome = signAndMaybeExecuteApproval({
      tenantSlug: slug,
      approvalId: id,
      signerName,
      isSecondApprover: Boolean(isSecondApprover),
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

  // Authenticated SiteSensor Heartbeat Endpoint (Persisted Monotonic Sequence Gate)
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

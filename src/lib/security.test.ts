import test from "node:test";
import assert from "node:assert/strict";
import {
  containsUnsafePayload,
  escapeLdapFilterValue,
  escapeLdapRdnValue,
  isSafePublicHttpsUrl,
  isSuspiciousReconPath,
  isWithinDelegatedOuScope,
  neutralizeCsvCell,
  validateEmail,
  validateStrongPassword,
} from "./security";
import {
  computeAuditEntryHash,
  computeTotpForStep,
  generateBase32Secret,
  GENESIS_AUDIT_HASH,
  hashPasswordScrypt,
  signCanonicalEnvelope,
  signSessionToken,
  verifyAuditLedgerChain,
  verifyCanonicalEnvelope,
  verifyPasswordScrypt,
  verifySessionToken,
  verifyTotpCode,
} from "../../server/crypto";

test("scrypt password hashing verifies valid passwords and rejects wrong passwords", () => {
  const hash = hashPasswordScrypt("S3cur3#Sanad!2026");
  assert.equal(verifyPasswordScrypt("S3cur3#Sanad!2026", hash), true);
  assert.equal(verifyPasswordScrypt("WrongPassword#2026", hash), false);
});

test("HMAC-SHA256 session JWT verifies intact tokens and rejects tampered tokens", () => {
  const { token } = signSessionToken({
    sub: "usr-1",
    email: "admin@nile-trading.eg",
    name: "Karim Adel",
    role: "msp_admin",
    tid: "nile-trading",
    mfa: true,
  });
  const parsed = verifySessionToken(token);
  assert.ok(parsed);
  assert.equal(parsed.email, "admin@nile-trading.eg");
  assert.equal(verifySessionToken(token.slice(0, -2) + "XX"), null);
});

test("RFC 6238 TOTP verifies current step and strictly blocks replay of same step", () => {
  const secret = generateBase32Secret(20);
  const nowMs = Date.now();
  const step = Math.floor(nowMs / 1000 / 30);
  const code = computeTotpForStep(secret, step);

  const first = verifyTotpCode(secret, code, nowMs, null);
  assert.equal(first.valid, true);
  assert.equal(first.matchedStep, step);

  const replay = verifyTotpCode(secret, code, nowMs, first.matchedStep!);
  assert.equal(replay.valid, false);
});

test("Ed25519 Lock 1 envelope signing verifies canonical digest and rejects tampering", () => {
  const { canonicalHash, signatureBase64 } = signCanonicalEnvelope('{"action":"AD.OffboardUserFull"}');
  assert.equal(verifyCanonicalEnvelope(canonicalHash, signatureBase64), true);
  assert.equal(verifyCanonicalEnvelope(canonicalHash + "0", signatureBase64), false);
});

test("SHA-256 audit ledger chain detects any tampering in historical entries", () => {
  const t1 = "2026-12-22T10:00:00.000Z";
  const h1 = computeAuditEntryHash(GENESIS_AUDIT_HASH, 1, "nile-trading", t1, "auth", "Login", "User signed in");
  const t2 = "2026-12-22T10:05:00.000Z";
  const h2 = computeAuditEntryHash(h1, 2, "nile-trading", t2, "remediation", "Offboard", "Disabled a.samir");

  const validChain = [
    { seq: 1, tenantSlug: "nile-trading", occurredAtUtc: t1, category: "auth", titleEn: "Login", detailEn: "User signed in", prevHash: GENESIS_AUDIT_HASH, entryHash: h1 },
    { seq: 2, tenantSlug: "nile-trading", occurredAtUtc: t2, category: "remediation", titleEn: "Offboard", detailEn: "Disabled a.samir", prevHash: h1, entryHash: h2 },
  ];
  assert.equal(verifyAuditLedgerChain(validChain), true);

  const tampered = [...validChain];
  tampered[0] = { ...tampered[0], detailEn: "Tampered record" };
  assert.equal(verifyAuditLedgerChain(tampered), false);
});

test("Input sanitizers block XSS, SQLi, LDAP breakout, CSV formula injection, SSRF, and path traversal", () => {
  assert.equal(containsUnsafePayload("<script>alert(1)</script>"), true);
  assert.equal(containsUnsafePayload("' OR '1'='1"), true);
  assert.equal(containsUnsafePayload("Normal IT Policy Name"), false);

  assert.equal(validateEmail(".@gmail.com").valid, false);
  assert.equal(validateEmail("user@mailinator.com").valid, false);
  assert.equal(validateEmail("karim@nile-trading.eg").valid, true);

  assert.equal(validateStrongPassword("Weak123").valid, false);
  assert.equal(validateStrongPassword("Karim#2026!Secure", { name: "Karim" }).valid, false);
  assert.equal(validateStrongPassword("Nile$Shield92!Ops", { email: "admin@x.eg", name: "Karim" }).valid, true);

  assert.equal(escapeLdapFilterValue("*)(objectClass=*)"), "\\2a\\29\\28objectClass=\\2a\\29");
  assert.equal(escapeLdapRdnValue("foo,CN=Domain Admins"), "foo\\,CN\\=Domain Admins");
  assert.equal(isWithinDelegatedOuScope("CN=Ahmed,OU=Finance,DC=nile,DC=local", "OU=Finance,DC=nile,DC=local"), true);
  assert.equal(isWithinDelegatedOuScope("CN=Admin,CN=Users,DC=nile,DC=local", "OU=Finance,DC=nile,DC=local"), false);

  assert.equal(neutralizeCsvCell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0");
  assert.equal(neutralizeCsvCell("+SUM(A1:A2)"), "'+SUM(A1:A2)");

  assert.equal(isSafePublicHttpsUrl("http://169.254.169.254/latest/meta-data/"), false);
  assert.equal(isSafePublicHttpsUrl("https://127.0.0.1/admin"), false);
  assert.equal(isSafePublicHttpsUrl("https://192.168.1.1/api"), false);
  assert.equal(isSafePublicHttpsUrl("https://services.nvd.nist.gov/rest/json/cves/2.0"), true);

  assert.equal(isSuspiciousReconPath("/../../etc/passwd"), true);
  assert.equal(isSuspiciousReconPath("/.env"), true);
  assert.equal(isSuspiciousReconPath("/.git/config"), true);
  assert.equal(isSuspiciousReconPath("/server.ts"), true);
  assert.equal(isSuspiciousReconPath("/api/v1/msp/fleet"), false);
});

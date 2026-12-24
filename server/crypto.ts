import crypto from "node:crypto";

const SESSION_SECRET: Buffer = (() => {
  const envSecret = process.env.SANAD_JWT_SECRET?.trim();
  if (envSecret && envSecret.length >= 32) {
    return Buffer.from(envSecret, "utf8");
  }
  return crypto.randomBytes(32);
})();

const PLATFORM_ED25519: { privateKey: crypto.KeyObject; publicKey: crypto.KeyObject } = (() => {
  const rawEnv = process.env.SANAD_ED25519_PRIVATE_KEY?.trim();
  if (rawEnv) {
    try {
      const pem = rawEnv.includes("BEGIN PRIVATE KEY")
        ? rawEnv.replace(/\\n/g, "\n")
        : Buffer.from(rawEnv, "base64").toString("utf8");
      const privateKey = crypto.createPrivateKey({ key: pem, format: "pem" });
      const publicKey = crypto.createPublicKey(privateKey);
      return { privateKey, publicKey };
    } catch {
      // Fallback to fresh ephemeral Ed25519 keypair in dev if env key is malformed
    }
  }
  return crypto.generateKeyPairSync("ed25519");
})();

export function getPlatformEd25519PublicKeyPem(): string {
  return PLATFORM_ED25519.publicKey.export({ type: "spki", format: "pem" }).toString();
}

export const GENESIS_AUDIT_HASH =
  "0000000000000000000000000000000000000000000000000000000000000000";

export function hashPasswordScrypt(password: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$16384$8$1$${salt}$${derived.toString("hex")}`;
}

export function verifyPasswordScrypt(password: string, storedHash: string): boolean {
  const parts = storedHash.split("$");
  if (parts.length !== 6 || parts[0] !== "scrypt") return false;
  const [, nStr, rStr, pStr, salt, hexKey] = parts;
  const N = Number(nStr);
  const r = Number(rStr);
  const p = Number(pStr);
  if (!Number.isFinite(N) || !Number.isFinite(r) || !Number.isFinite(p)) return false;
  const expected = Buffer.from(hexKey, "hex");
  const actual = crypto.scryptSync(password, salt, expected.length, { N, r, p });
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

export interface SessionPayload {
  sub: string;
  email: string;
  name: string;
  role: "admin" | "msp_admin" | "operator";
  tid: string;
  mfa: boolean;
  jti: string;
  iat: number;
  exp: number;
}

function base64UrlEncode(input: Buffer | string): string {
  return Buffer.from(input)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function base64UrlDecode(input: string): Buffer {
  const pad = (4 - (input.length % 4)) % 4;
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(pad);
  return Buffer.from(normalized, "base64");
}

export function signSessionToken(
  payload: Omit<SessionPayload, "jti" | "iat" | "exp">,
  ttlSeconds = 60 * 60 * 8
): { token: string; jti: string; exp: number } {
  const now = Math.floor(Date.now() / 1000);
  const jti = crypto.randomUUID();
  const exp = now + ttlSeconds;
  const fullPayload: SessionPayload = { ...payload, jti, iat: now, exp };

  const headerB64 = base64UrlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payloadB64 = base64UrlEncode(JSON.stringify(fullPayload));
  const data = `${headerB64}.${payloadB64}`;
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(data).digest();
  return { token: `${data}.${base64UrlEncode(sig)}`, jti, exp };
}

export function verifySessionToken(token: string): SessionPayload | null {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts;
  const data = `${headerB64}.${payloadB64}`;
  const expectedSig = crypto.createHmac("sha256", SESSION_SECRET).update(data).digest();
  let actualSig: Buffer;
  try {
    actualSig = base64UrlDecode(sigB64);
  } catch {
    return null;
  }
  if (actualSig.length !== expectedSig.length || !crypto.timingSafeEqual(actualSig, expectedSig)) {
    return null;
  }
  try {
    const parsed = JSON.parse(base64UrlDecode(payloadB64).toString("utf8")) as SessionPayload;
    const now = Math.floor(Date.now() / 1000);
    if (!parsed.sub || !parsed.email || !parsed.exp || parsed.exp <= now) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

// ================= RFC 6238 TOTP (SHA-1, 6 digits, 30s step) =================
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function generateBase32Secret(byteLength = 20): string {
  const bytes = crypto.randomBytes(byteLength);
  let bits = 0;
  let value = 0;
  let out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

export function decodeBase32(secret: string): Buffer {
  const clean = secret.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function computeTotpForStep(base32Secret: string, step: number): string {
  const key = decodeBase32(base32Secret);
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const hmac = crypto.createHmac("sha1", key).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(binary % 1_000_000).padStart(6, "0");
}

export function verifyTotpCode(
  base32Secret: string,
  submittedCode: string,
  nowMs: number,
  lastAcceptedStep: number | null
): { valid: boolean; matchedStep?: number } {
  if (!/^\d{6}$/.test(submittedCode)) return { valid: false };
  const currentStep = Math.floor(nowMs / 1000 / 30);
  const submittedBuf = Buffer.from(submittedCode, "utf8");

  for (const delta of [-1, 0, 1]) {
    const step = currentStep + delta;
    if (lastAcceptedStep !== null && step <= lastAcceptedStep) {
      continue; // Strict replay protection
    }
    const expected = computeTotpForStep(base32Secret, step);
    if (crypto.timingSafeEqual(submittedBuf, Buffer.from(expected, "utf8"))) {
      return { valid: true, matchedStep: step };
    }
  }
  return { valid: false };
}

export function buildOtpAuthUri(issuer: string, email: string, secret: string): string {
  const label = encodeURIComponent(`${issuer}:${email}`);
  return `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

export function generateRecoveryCodes(count = 10): { plain: string[]; hashes: string[] } {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const plain: string[] = [];
  const hashes: string[] = [];
  for (let i = 0; i < count; i++) {
    const bytes = crypto.randomBytes(8);
    let code = "";
    for (let j = 0; j < 8; j++) {
      if (j === 4) code += "-";
      code += alphabet[bytes[j] % alphabet.length];
    }
    plain.push(code);
    hashes.push(hashOpaqueToken(code));
  }
  return { plain, hashes };
}

export function hashOpaqueToken(raw: string): string {
  return crypto.createHash("sha256").update(raw, "utf8").digest("hex");
}

// ================= Ed25519 Platform Lock 1 + SHA-256 Audit Chain =================
export function signCanonicalEnvelope(canonicalPayload: string): {
  canonicalHash: string;
  signatureBase64: string;
} {
  const hash = crypto.createHash("sha256").update(canonicalPayload, "utf8").digest("hex");
  const sig = crypto.sign(null, Buffer.from(hash, "utf8"), PLATFORM_ED25519.privateKey);
  return { canonicalHash: hash, signatureBase64: sig.toString("base64") };
}

export function verifyCanonicalEnvelope(canonicalHash: string, signatureBase64: string): boolean {
  try {
    return crypto.verify(
      null,
      Buffer.from(canonicalHash, "utf8"),
      PLATFORM_ED25519.publicKey,
      Buffer.from(signatureBase64, "base64")
    );
  } catch {
    return false;
  }
}

export function computeAuditEntryHash(
  prevHash: string,
  seq: number,
  tenantSlug: string,
  occurredAtUtc: string,
  category: string,
  titleEn: string,
  detailEn: string
): string {
  const material = `${prevHash}|${seq}|${tenantSlug}|${occurredAtUtc}|${category}|${titleEn}|${detailEn}`;
  return crypto.createHash("sha256").update(material, "utf8").digest("hex");
}

export function verifyAuditLedgerChain(
  entries: {
    seq: number;
    tenantSlug: string;
    occurredAtUtc: string;
    category: string;
    titleEn: string;
    detailEn: string;
    prevHash: string;
    entryHash: string;
  }[]
): boolean {
  let expectedPrev = GENESIS_AUDIT_HASH;
  for (const e of entries) {
    if (e.prevHash !== expectedPrev) return false;
    const recomputed = computeAuditEntryHash(
      e.prevHash,
      e.seq,
      e.tenantSlug,
      e.occurredAtUtc,
      e.category,
      e.titleEn,
      e.detailEn
    );
    if (recomputed !== e.entryHash) return false;
    expectedPrev = e.entryHash;
  }
  return true;
}

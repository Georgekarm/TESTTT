const DISPOSABLE_DOMAINS = new Set([
  "mailinator.com",
  "tempmail.com",
  "temp-mail.org",
  "10minutemail.com",
  "guerrillamail.com",
  "yopmail.com",
  "sharklasers.com",
  "throwawaymail.com",
  "trashmail.com",
  "getnada.com",
  "fakeinbox.com",
]);

const UNSAFE_PATTERNS: RegExp[] = [
  /<\s*\/?\s*(script|iframe|object|embed|svg|img|style|link|meta|form|input|body|math)/i,
  /javascript\s*:/i,
  /vbscript\s*:/i,
  /data\s*:\s*text\/html/i,
  /\bon[a-z]{2,20}\s*=/i,
  /\b(union\s+all\s+select|union\s+select|drop\s+table|truncate\s+table|exec\s+xp_)\b/i,
  /('\s*or\s*'?\d+'?\s*=\s*'?\d+'?|--\s*$|;\s*--)/i,
  /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/,
];

export function containsUnsafePayload(raw: string | null | undefined): boolean {
  if (!raw) return false;
  return UNSAFE_PATTERNS.some((re) => re.test(raw));
}

export function sanitizePlainText(raw: string): string {
  return raw
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

export function validateEmail(raw: string): { valid: boolean; normalized: string; error?: string } {
  if (!raw || containsUnsafePayload(raw)) {
    return { valid: false, normalized: "", error: "Invalid email format." };
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized.length > 254) {
    return { valid: false, normalized: "", error: "Email exceeds maximum length." };
  }
  const parts = normalized.split("@");
  if (parts.length !== 2) {
    return { valid: false, normalized: "", error: "Invalid email format." };
  }
  const [local, domain] = parts;
  if (
    !local ||
    local.length > 64 ||
    local.startsWith(".") ||
    local.endsWith(".") ||
    local.includes("..")
  ) {
    return { valid: false, normalized: "", error: "Invalid email local part." };
  }
  if (!/^[a-z0-9](?:[a-z0-9._%+-]{0,62}[a-z0-9])?$/.test(local)) {
    return { valid: false, normalized: "", error: "Email contains invalid characters." };
  }
  if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/.test(domain)) {
    return { valid: false, normalized: "", error: "Invalid email domain." };
  }
  if (DISPOSABLE_DOMAINS.has(domain)) {
    return { valid: false, normalized: "", error: "Disposable email domains are blocked." };
  }
  return { valid: true, normalized };
}

export function validatePersonName(raw: string): boolean {
  if (!raw || containsUnsafePayload(raw)) return false;
  const s = sanitizePlainText(raw);
  if (s.length < 3 || s.length > 80) return false;
  const letters = (s.match(/\p{L}/gu) ?? []).length;
  return letters >= 3 && /^[\p{L}][\p{L}\s'-]*[\p{L}]$/u.test(s);
}

export function validateCompanyName(raw: string): boolean {
  if (!raw || containsUnsafePayload(raw)) return false;
  const s = sanitizePlainText(raw);
  if (s.length < 2 || s.length > 120) return false;
  const letters = (s.match(/\p{L}/gu) ?? []).length;
  return letters >= 2 && /^[\p{L}\p{N}][\p{L}\p{N}\s.&\-()/+,]*[\p{L}\p{N})]$/u.test(s);
}

export function validateStrongPassword(
  pwd: string,
  context?: { email?: string; name?: string }
): { valid: boolean; score: 0 | 1 | 2 | 3 | 4; reasons: string[] } {
  const reasons: string[] = [];
  if (!pwd || pwd.length < 12 || pwd.length > 128) reasons.push("min_length");
  if (containsUnsafePayload(pwd)) reasons.push("unsafe_chars");
  const hasUpper = /[A-Z]/.test(pwd);
  const hasLower = /[a-z]/.test(pwd);
  const hasDigit = /\d/.test(pwd);
  const hasSpecial = /[^A-Za-z0-9\s]/.test(pwd);
  if (!hasUpper) reasons.push("upper");
  if (!hasLower) reasons.push("lower");
  if (!hasDigit) reasons.push("digit");
  if (!hasSpecial) reasons.push("special");

  const lower = (pwd || "").toLowerCase();
  const local = (context?.email || "").split("@")[0]?.toLowerCase() ?? "";
  if (local.length >= 3 && lower.includes(local)) reasons.push("contextual_email");
  const name = (context?.name || "").trim().toLowerCase();
  if (name.length >= 3 && lower.includes(name)) reasons.push("contextual_name");

  let score = 0;
  if (pwd.length >= 12) score++;
  if (hasUpper && hasLower) score++;
  if (hasDigit) score++;
  if (hasSpecial && reasons.length === 0) score++;

  return {
    valid: reasons.length === 0,
    score: Math.min(4, score) as 0 | 1 | 2 | 3 | 4,
    reasons,
  };
}

/**
 * RFC 4515 LDAP Search Filter escaping — blocks *)(objectClass=*) filter breakouts.
 */
export function escapeLdapFilterValue(raw: string): string {
  if (!raw) return "";
  const encoder = new TextEncoder();
  const bytes = encoder.encode(raw);
  let out = "";
  for (const b of bytes) {
    if (b === 0x00 || b === 0x2a || b === 0x28 || b === 0x29 || b === 0x5c || b < 0x20 || b === 0x7f) {
      out += "\\" + b.toString(16).padStart(2, "0");
    } else {
      out += String.fromCharCode(b);
    }
  }
  return out;
}

/**
 * RFC 4514 LDAP Distinguished Name RDN escaping — blocks CN=x,CN=Domain Admins breakouts.
 */
export function escapeLdapRdnValue(raw: string): string {
  if (!raw) return "";
  let out = "";
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (i === 0 && (ch === " " || ch === "#")) {
      out += "\\" + ch;
    } else if (i === raw.length - 1 && ch === " ") {
      out += "\\ ";
    } else if (",+\"\\<>;=".includes(ch)) {
      out += "\\" + ch;
    } else if (ch === "\0") {
      out += "\\00";
    } else {
      out += ch;
    }
  }
  return out;
}

export function isValidDistinguishedName(dn: string | null | undefined): boolean {
  if (!dn || /[\0\r\n]/.test(dn)) return false;
  const trimmed = dn.trim();
  return (
    /DC=/i.test(trimmed) &&
    (/^(CN|OU|DC)=/i.test(trimmed))
  );
}

export function isWithinDelegatedOuScope(targetDn: string, delegatedRootOuDn: string): boolean {
  if (!isValidDistinguishedName(targetDn) || !isValidDistinguishedName(delegatedRootOuDn)) {
    return false;
  }
  const t = targetDn.trim().toLowerCase();
  const root = delegatedRootOuDn.trim().toLowerCase();
  return t === root || t.endsWith("," + root);
}

/**
 * Neutralizes CSV / Spreadsheet formula injection (=, +, -, @, Tab, CR/LF).
 */
export function neutralizeCsvCell(val: string | number | null | undefined): string {
  const raw = String(val ?? "").replace(/[\r\n]+/g, " ");
  const safe = /^[=+\-@\t]/.test(raw) ? `'${raw}` : raw;
  if (safe.includes(",") || safe.includes('"')) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

/**
 * Strict SSRF guard: only public HTTPS URLs allowed, blocks loopback/private/metadata IPs.
 */
export function isSafePublicHttpsUrl(raw: string): boolean {
  if (!raw || containsUnsafePayload(raw)) return false;
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    return false;
  }
  if (parsed.protocol !== "https:") return false;
  const host = parsed.hostname.toLowerCase();
  if (
    host === "localhost" ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "::1" ||
    host === "[::1]" ||
    host.startsWith("127.") ||
    host.startsWith("10.") ||
    host.startsWith("192.168.") ||
    host.startsWith("169.254.") ||
    host.startsWith("0.") ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(host) ||
    /^(fc|fd|fe80)/i.test(host.replace(/^\[|\]$/g, ""))
  ) {
    return false;
  }
  return /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/.test(host);
}

/**
 * Strict private management IPv4 validator for internal firewall/network onboarding.
 */
export function isValidIpv4(ip: string): boolean {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

/**
 * Blocks loopback, link-local cloud metadata (169.254.x.x), broadcast, and 0.0.0.0 management IPs.
 */
export function isSafeManagementIpv4(ip: string): boolean {
  if (!isValidIpv4(ip)) return false;
  const trimmed = ip.trim();
  if (
    trimmed.startsWith("127.") ||
    trimmed.startsWith("169.254.") ||
    trimmed.startsWith("0.") ||
    trimmed === "255.255.255.255"
  ) {
    return false;
  }
  return true;
}

/**
 * Blocks path traversal and sensitive file recon (.env, .git, dotfiles, parent traversal).
 */
export function isSuspiciousReconPath(urlPath: string): boolean {
  let decoded = urlPath;
  try {
    decoded = decodeURIComponent(urlPath);
  } catch {
    return true;
  }
  const normalized = decoded.replace(/\\/g, "/").toLowerCase();
  if (
    normalized.includes("..") ||
    normalized.includes("\0") ||
    /(^|\/)\.(env|git|htaccess|htpasswd|ssh|aws|npmrc|docker)/i.test(normalized) ||
    /^\/(server\.ts|server\/|data\/|package\.json|package-lock\.json|tsconfig\.json|bun\.lock|etc\/passwd)/i.test(
      normalized
    )
  ) {
    return true;
  }
  return false;
}

export const WHITELISTED_ACTION_CODES = new Set<string>([
  "AD.OffboardUserFull",
  "AD.User.Offboard",
  "AD.User.Create",
  "AD.User.UpdateSettings",
  "AD.User.MoveOu",
  "AD.OU.Create",
  "AD.Group.Create",
  "AD.Group.AddMember",
  "AD.Group.RemoveMember",
  "AD.Onboarding.BulkProvision",
  "AD.RevokeShadowAdminAcl",
  "AD.RotateLapsPasswords",
  "GPO.DeployCanaryHardening",
  "GPO.ApplyHardeningTemplate",
  "GPO.RestoreSnapshot",
  "GPO.Link.Create",
  "GPO.Link.Remove",
  "GPO.Custom.Apply",
  "PS.Script.Execute",
  "FW.DisableUnsafeRule",
  "FW.FortiGate.DisablePermissiveRule",
  "FW.EnableUtmAndLogging",
  "NET.QuarantineRogueAsset",
  "BKP.IsolateBackupHost",
  "EXT.EnforceDmarcReject",
  "SOC.Playbook.Execute",
]);

export type UiLang = "ar" | "en";

export interface ValidationOutcome {
  valid: boolean;
  sanitized: string;
  error?: string;
}

export interface PasswordStrengthOutcome {
  valid: boolean;
  score: 0 | 1 | 2 | 3 | 4;
  error?: string;
  checks: {
    minLength: boolean;
    hasUpper: boolean;
    hasLower: boolean;
    hasDigit: boolean;
    hasSpecial: boolean;
    notBreachedOrContextual: boolean;
  };
}

const DISPOSABLE_EMAIL_DOMAINS = new Set([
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
  "dispostable.com",
]);

const COMMON_WEAK_PASSWORDS = new Set([
  "password",
  "password123",
  "password123!",
  "12345678",
  "1234567890",
  "123456789012",
  "qwerty123456",
  "admin123456",
  "admin@123456",
  "welcome12345",
  "sanad123456",
  "sanad@2026",
  "p@ssw0rd1234",
  "iloveyou1234",
]);

const XSS_AND_INJECTION_PATTERNS: RegExp[] = [
  /<\s*\/?\s*(script|iframe|object|embed|svg|img|style|link|meta|form|input|body|math)/i,
  /javascript\s*:/i,
  /vbscript\s*:/i,
  /data\s*:\s*text\/html/i,
  /\bon[a-z]{2,20}\s*=/i,
  /expression\s*\(/i,
  /\b(union\s+all\s+select|union\s+select|drop\s+table|truncate\s+table|exec\s+xp_)\b/i,
  /('\s*or\s*'?\d+'?\s*=\s*'?\d+'?|--\s*$|;\s*--)/i,
  /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/,
];

/**
 * Detects XSS payloads, script tags, event handlers, SQLi patterns, and control/null bytes (OWASP ASVS 5.1/5.3).
 */
export function containsUnsafePayload(raw: string): boolean {
  if (!raw) return false;
  return XSS_AND_INJECTION_PATTERNS.some((re) => re.test(raw));
}

export function sanitizePlainText(raw: string): string {
  return raw
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Validates human full name (Arabic or English). Rejects dots-only ("."), digits, symbols, or XSS.
 */
export function validatePersonName(raw: string, lang: UiLang): ValidationOutcome {
  const value = sanitizePlainText(raw);
  if (!value) {
    return {
      valid: false,
      sanitized: value,
      error: lang === "ar" ? "الاسم الكامل مطلوب." : "Full name is required.",
    };
  }
  if (containsUnsafePayload(raw)) {
    return {
      valid: false,
      sanitized: value,
      error:
        lang === "ar"
          ? "تم رفض الإدخال لاحتوائه على رموز أو أكواد غير آمنة."
          : "Input rejected: unsafe characters or script syntax detected.",
    };
  }
  if (value.length < 3 || value.length > 80) {
    return {
      valid: false,
      sanitized: value,
      error:
        lang === "ar"
          ? "يجب أن يكون الاسم بين 3 و 80 حرفاً."
          : "Full name must be between 3 and 80 characters.",
    };
  }
  const lettersCount = (value.match(/\p{L}/gu) ?? []).length;
  if (lettersCount < 3) {
    return {
      valid: false,
      sanitized: value,
      error:
        lang === "ar"
          ? "أدخل اسماً حقيقياً (حروف عربية أو إنجليزية فقط — لا يقبل نقاط أو أرقام)."
          : "Please enter a real name using Arabic or Latin letters.",
    };
  }
  if (!/^[\p{L}][\p{L}\s'\-]*[\p{L}]$/u.test(value)) {
    return {
      valid: false,
      sanitized: value,
      error:
        lang === "ar"
          ? "الاسم يجب أن يبدأ وينتهي بحرف ولا يحتوي على رموز أو نقاط عشوائية."
          : "Name must start and end with letters and contain no invalid symbols.",
    };
  }
  if (/[\-']{2,}/.test(value)) {
    return {
      valid: false,
      sanitized: value,
      error:
        lang === "ar"
          ? "صيغة الاسم غير صحيحة."
          : "Invalid punctuation inside name.",
    };
  }
  return { valid: true, sanitized: value };
}

/**
 * Validates company / organization name. Rejects ".", "...", symbols-only, or XSS/SQLi.
 */
export function validateCompanyName(raw: string, lang: UiLang): ValidationOutcome {
  const value = sanitizePlainText(raw);
  if (!value) {
    return {
      valid: false,
      sanitized: value,
      error: lang === "ar" ? "اسم الشركة مطلوب." : "Company name is required.",
    };
  }
  if (containsUnsafePayload(raw)) {
    return {
      valid: false,
      sanitized: value,
      error:
        lang === "ar"
          ? "تم حظر الإدخال لاحتوائه على محاولة حقن أو رموز غير آمنة."
          : "Input blocked: unsafe script or injection pattern detected.",
    };
  }
  if (value.length < 2 || value.length > 120) {
    return {
      valid: false,
      sanitized: value,
      error:
        lang === "ar"
          ? "اسم الشركة يجب أن يكون بين حرفين و 120 حرفاً."
          : "Company name must be between 2 and 120 characters.",
    };
  }
  const lettersCount = (value.match(/\p{L}/gu) ?? []).length;
  if (lettersCount < 2) {
    return {
      valid: false,
      sanitized: value,
      error:
        lang === "ar"
          ? "أدخل اسم شركة حقيقي (لا يقبل نقطة أو رموز فقط)."
          : "Please enter a valid company name containing real letters.",
    };
  }
  if (!/^[\p{L}\p{N}][\p{L}\p{N}\s.&\-()/+,]*[\p{L}\p{N})]$/u.test(value)) {
    return {
      valid: false,
      sanitized: value,
      error:
        lang === "ar"
          ? "اسم الشركة يحتوي على رموز غير مسموح بها أو يبدأ بعلامة ترقيم."
          : "Company name contains disallowed characters or leading punctuation.",
    };
  }
  return { valid: true, sanitized: value };
}

/**
 * Strict RFC 5322 email validator — explicitly blocks ".@gmail.com", leading/trailing/double dots,
 * invalid TLDs, disposable temp-mail providers, and injection strings.
 */
export function validateEmail(raw: string, lang: UiLang): ValidationOutcome {
  const value = raw.trim().toLowerCase();
  if (!value) {
    return {
      valid: false,
      sanitized: value,
      error:
        lang === "ar"
          ? "البريد الإلكتروني مطلوب."
          : "Work email address is required.",
    };
  }
  if (containsUnsafePayload(raw) || /[\r\n\s<>]/.test(raw)) {
    return {
      valid: false,
      sanitized: value,
      error:
        lang === "ar"
          ? "البريد الإلكتروني يحتوي على رموز غير آمنة."
          : "Email contains unsafe or disallowed characters.",
    };
  }
  if (value.length > 254) {
    return {
      valid: false,
      sanitized: value,
      error:
        lang === "ar"
          ? "البريد الإلكتروني طويل جداً."
          : "Email address exceeds maximum RFC length (254).",
    };
  }
  const parts = value.split("@");
  if (parts.length !== 2) {
    return {
      valid: false,
      sanitized: value,
      error:
        lang === "ar"
          ? "أدخل بريداً إلكترونياً صحيحاً (مثال: name@company.com)."
          : "Enter a valid email address (e.g. name@company.com).",
    };
  }
  const [local, domain] = parts;
  if (
    !local ||
    local.length > 64 ||
    local.startsWith(".") ||
    local.endsWith(".") ||
    local.includes("..") ||
    !/^[a-z0-9](?:[a-z0-9._%+-]{0,62}[a-z0-9])?$/.test(local)
  ) {
    return {
      valid: false,
      sanitized: value,
      error:
        lang === "ar"
          ? "صيغة الجزء الأول من البريد غير صحيحة (لا يقبل .@gmail.com أو نقاط متتالية)."
          : "Invalid email username (leading/trailing or consecutive dots are not allowed).",
    };
  }
  if (
    !domain ||
    domain.length > 253 ||
    domain.includes("..") ||
    !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/.test(domain)
  ) {
    return {
      valid: false,
      sanitized: value,
      error:
        lang === "ar"
          ? "اسم النطاق (Domain) في البريد الإلكتروني غير صالح."
          : "Invalid email domain name.",
    };
  }
  if (DISPOSABLE_EMAIL_DOMAINS.has(domain)) {
    return {
      valid: false,
      sanitized: value,
      error:
        lang === "ar"
          ? "غير مسموح باستخدام بريد مؤقت (Disposable Email). استخدم بريدك الرسمي."
          : "Disposable email addresses are blocked. Please use a real email address.",
    };
  }
  return { valid: true, sanitized: value };
}

/**
 * Validates Egyptian mobile numbers (010/011/012/015 or +201...) OR valid E.164 international mobile numbers.
 * Rejects ".", short numbers, letters, and fake repeating sequences like 01000000000.
 */
export function validatePhone(raw: string, lang: UiLang): ValidationOutcome {
  const cleaned = raw.trim().replace(/[\s\-()]/g, "");
  if (!cleaned) {
    return {
      valid: false,
      sanitized: cleaned,
      error:
        lang === "ar"
          ? "رقم الموبايل / واتساب مطلوب."
          : "Mobile / WhatsApp number is required.",
    };
  }
  if (containsUnsafePayload(raw)) {
    return {
      valid: false,
      sanitized: cleaned,
      error:
        lang === "ar"
          ? "إدخال غير آمن في رقم الهاتف."
          : "Unsafe input detected in phone field.",
    };
  }

  const isEgyptLocal = /^01[0125]\d{8}$/.test(cleaned);
  const isEgyptIntl = /^(?:\+?20)1[0125]\d{8}$/.test(cleaned);
  const isIntlE164 = /^\+[1-9]\d{8,14}$/.test(cleaned);

  if (!isEgyptLocal && !isEgyptIntl && !isIntlE164) {
    return {
      valid: false,
      sanitized: cleaned,
      error:
        lang === "ar"
          ? "أدخل رقم موبايل مصري صحيح (11 رقم يبدأ بـ 010/011/012/015) أو رقم دولي يبدأ بـ +."
          : "Enter a valid Egyptian mobile (e.g. 01012345678) or international E.164 number (+20...).",
    };
  }

  const digitsOnly = cleaned.replace(/\D/g, "");
  const tail = digitsOnly.slice(-8);
  if (/^(\d)\1{7}$/.test(tail) || tail === "12345678" || tail === "00000000") {
    return {
      valid: false,
      sanitized: cleaned,
      error:
        lang === "ar"
          ? "رقم الهاتف يبدو غير حقيقي (أرقام مكررة). أدخل رقماً فعلياً للتواصل."
          : "Phone number appears fake/repeating. Please enter a real contact number.",
    };
  }

  return { valid: true, sanitized: cleaned };
}

/**
 * Validates optional Website or LinkedIn URL — enforces strict HTTPS, valid FQDN,
 * and blocks javascript:, data:, file:, localhost, and SSRF private IP targets!
 */
export function validateOptionalHttpsUrl(raw: string, lang: UiLang): ValidationOutcome {
  const value = raw.trim();
  if (!value) {
    return { valid: true, sanitized: "" };
  }
  if (containsUnsafePayload(raw)) {
    return {
      valid: false,
      sanitized: value,
      error:
        lang === "ar"
          ? "تم رفض الرابط لاحتوائه على كود غير آمن."
          : "URL rejected: unsafe script or protocol detected.",
    };
  }
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return {
      valid: false,
      sanitized: value,
      error:
        lang === "ar"
          ? "الرابط غير صحيح — يجب أن يبدأ بـ https:// (مثال: https://linkedin.com/company/your-co)."
          : "Invalid URL — must start with https:// (e.g. https://linkedin.com/company/your-co).",
    };
  }
  if (parsed.protocol !== "https:") {
    return {
      valid: false,
      sanitized: value,
      error:
        lang === "ar"
          ? "لأسباب أمنية يجب أن يستخدم الرابط بروتوكول https:// فقط."
          : "Only secure https:// URLs are accepted.",
    };
  }
  const host = parsed.hostname.toLowerCase();
  const isPrivateOrLocal =
    host === "localhost" ||
    host.endsWith(".local") ||
    /^127\./.test(host) ||
    /^10\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^169\.254\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
    host === "::1" ||
    !host.includes(".");

  if (isPrivateOrLocal || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/.test(host)) {
    return {
      valid: false,
      sanitized: value,
      error:
        lang === "ar"
          ? "نطاق الرابط غير صالح أو عنوان داخلي محظور."
          : "URL domain is invalid or points to a blocked internal host.",
    };
  }
  return { valid: true, sanitized: parsed.toString() };
}

/**
 * NIST SP 800-63B + OWASP ASVS Password Policy Validator
 */
export function validateStrongPassword(
  password: string,
  lang: UiLang,
  contextHints: { email?: string; name?: string } = {}
): PasswordStrengthOutcome {
  const minLength = password.length >= 12 && password.length <= 128;
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasDigit = /\d/.test(password);
  const hasSpecial = /[^A-Za-z0-9\s]/.test(password);

  const lowerPwd = password.toLowerCase();
  const emailLocal = (contextHints.email ?? "").split("@")[0]?.toLowerCase() ?? "";
  const cleanName = (contextHints.name ?? "").trim().toLowerCase();

  const containsEmail = emailLocal.length >= 3 && lowerPwd.includes(emailLocal);
  const containsName = cleanName.length >= 3 && lowerPwd.includes(cleanName);
  const isCommon = COMMON_WEAK_PASSWORDS.has(lowerPwd);
  const notBreachedOrContextual = !isCommon && !containsEmail && !containsName;

  const passedCount = [
    minLength,
    hasUpper,
    hasLower,
    hasDigit,
    hasSpecial,
    notBreachedOrContextual,
  ].filter(Boolean).length;

  const score: 0 | 1 | 2 | 3 | 4 =
    password.length === 0
      ? 0
      : passedCount <= 2
      ? 1
      : passedCount <= 4
      ? 2
      : passedCount === 5
      ? 3
      : 4;

  const valid =
    minLength &&
    hasUpper &&
    hasLower &&
    hasDigit &&
    hasSpecial &&
    notBreachedOrContextual &&
    !containsUnsafePayload(password);

  let error: string | undefined;
  if (!valid) {
    if (!minLength) {
      error =
        lang === "ar"
          ? "كلمة المرور يجب أن تكون 12 حرفاً على الأقل (معيار NIST/OWASP)."
          : "Password must be at least 12 characters long (NIST/OWASP standard).";
    } else if (!hasUpper || !hasLower || !hasDigit || !hasSpecial) {
      error =
        lang === "ar"
          ? "يجب أن تحتوي على حرف كبير (A-Z)، حرف صغير (a-z)، رقم (0-9)، ورمز خاص (!@#$)."
          : "Must include uppercase (A-Z), lowercase (a-z), a number (0-9), and a special symbol (!@#$).";
    } else if (!notBreachedOrContextual) {
      error =
        lang === "ar"
          ? "كلمة المرور شائعة أو تحتوي على اسمك/بريدك الإلكتروني. اختر كلمة مرور أقوى."
          : "Password is too common or contains your name/email. Choose a stronger password.";
    }
  }

  return {
    valid,
    score,
    error,
    checks: {
      minLength,
      hasUpper,
      hasLower,
      hasDigit,
      hasSpecial,
      notBreachedOrContextual,
    },
  };
}

export function validateConfirmPassword(
  password: string,
  confirm: string,
  lang: UiLang
): ValidationOutcome {
  if (!confirm) {
    return {
      valid: false,
      sanitized: "",
      error:
        lang === "ar"
          ? "تأكيد كلمة المرور مطلوب."
          : "Please confirm your password.",
    };
  }
  if (password !== confirm) {
    return {
      valid: false,
      sanitized: "",
      error:
        lang === "ar"
          ? "كلمتا المرور غير متطابقتين."
          : "Passwords do not match.",
    };
  }
  return { valid: true, sanitized: "" };
}

export function validateOtpCode(raw: string, lang: UiLang): ValidationOutcome {
  const cleaned = raw.trim();
  if (!/^\d{6}$/.test(cleaned)) {
    return {
      valid: false,
      sanitized: cleaned,
      error:
        lang === "ar"
          ? "أدخل كود التحقق المكون من 6 أرقام بالضبط."
          : "Enter the exact 6-digit verification code.",
    };
  }
  return { valid: true, sanitized: cleaned };
}

export function validateFreeTextOptional(
  raw: string,
  maxLen: number,
  lang: UiLang
): ValidationOutcome {
  const sanitized = sanitizePlainText(raw);
  if (!sanitized) return { valid: true, sanitized: "" };
  if (containsUnsafePayload(raw)) {
    return {
      valid: false,
      sanitized,
      error:
        lang === "ar"
          ? "تم حظر النص لاحتوائه على أكواد أو رموز غير آمنة."
          : "Text blocked: unsafe HTML or script payload detected.",
    };
  }
  if (sanitized.length > maxLen) {
    return {
      valid: false,
      sanitized,
      error:
        lang === "ar"
          ? `النص تجاوز الحد المسموح (${maxLen} حرف).`
          : `Text exceeds maximum allowed length (${maxLen} chars).`,
    };
  }
  return { valid: true, sanitized };
}

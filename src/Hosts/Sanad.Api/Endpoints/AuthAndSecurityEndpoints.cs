using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Sanad.Api.Infrastructure;
using Sanad.BuildingBlocks.Crypto;

namespace Sanad.Api.Endpoints;

public sealed record BootstrapOrRegisterDto(
    string FullName,
    string CompanyName,
    string Email,
    string Password,
    string ConfirmPassword);

public sealed record HardenedLoginRequestDto(
    string Email,
    string Password,
    string? TotpCode = null);

public sealed record TotpVerifyCodeDto(string Code);
public sealed record WebAuthnRegisterVerifyDto(string CredentialId, string ClientDataJson, string? PublicKeySpki = null, string? Label = null);

public sealed record PublicPartnerRequestDto(
    string CompanyName,
    string ContactName,
    string Phone,
    string Email,
    IReadOnlyList<string> Sectors,
    string? Notes);

public sealed record PublicPartnerApplyDto(
    string ItCompanyName,
    string ContactName,
    string Phone,
    string Email,
    string? Website,
    IReadOnlyList<string> Specialties);

public sealed record PublicAssessmentRequestDto(
    string CompanyName,
    string ContactName,
    string Phone,
    string Email);

/// <summary>
/// Hardened OWASP ASVS / NIST SP 800-63B Authentication & Public Lead Endpoints.
/// Zero hardcoded passwords, zero OTP leakage in HTTP responses, Argon2id hashing, progressive lockout,
/// HMAC-SHA256 JWT sessions, and RFC 6238 TOTP with replay prevention.
/// </summary>
public static partial class AuthAndSecurityEndpoints
{
    private static readonly HashSet<string> DisposableDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "mailinator.com", "tempmail.com", "temp-mail.org", "10minutemail.com",
        "guerrillamail.com", "yopmail.com", "sharklasers.com", "throwawaymail.com"
    };

    public static void MapAuthAndSecurityEndpoints(this IEndpointRouteBuilder app)
    {
        var auth = app.MapGroup("/api/v1/auth");
        var pub = app.MapGroup("/api/v1/public");

        auth.MapGet("/status", (SanadControlPlaneStore store) =>
        {
            var count = store.GetUserCount();
            return Results.Ok(new
            {
                requiresFirstRunSetup = count == 0,
                userCount = count,
                authMode = "argon2id-jwt-memory-only"
            });
        });

        auth.MapPost("/bootstrap-admin", (BootstrapOrRegisterDto req, SanadControlPlaneStore store, SanadJwtAuthority jwt) =>
        {
            if (store.GetUserCount() > 0)
            {
                return Results.Conflict(new { error = "Platform administrator has already been bootstrapped. Please sign in." });
            }

            var errors = ValidateRegistration(req, out var normalizedEmail);
            if (errors.Count > 0)
            {
                return Results.BadRequest(new { error = "Validation failed.", fieldErrors = errors });
            }

            var phcHash = Argon2idPasswordHasher.HashPassword(req.Password);
            var user = store.CreateUser(
                email: normalizedEmail,
                fullName: req.FullName.Trim(),
                companyName: req.CompanyName.Trim(),
                role: "platform_admin",
                tenantSlug: "nile-trading",
                passwordPhcHash: phcHash);

            store.AppendAuditLog(user.TenantSlug, user.FullName, "تهيئة حساب مدير المنصة الأول وتشفير كلمة المرور بـ Argon2id", user.Email, "success");
            var (token, expiresAt) = jwt.IssueToken(new AuthenticatedPrincipal(user.Id, user.Email, user.FullName, user.Role, user.TenantSlug, false));

            return Results.Ok(new
            {
                token,
                expiresAtUtc = expiresAt,
                user = ToPublicUserDto(user)
            });
        });

        auth.MapPost("/register", (BootstrapOrRegisterDto req, SanadControlPlaneStore store, SanadJwtAuthority jwt) =>
        {
            if (store.GetUserCount() == 0)
            {
                return Results.Conflict(new { error = "Initial admin bootstrap required first.", requiresFirstRunSetup = true });
            }

            var errors = ValidateRegistration(req, out var normalizedEmail);
            if (errors.Count > 0)
            {
                return Results.BadRequest(new { error = "Validation failed.", fieldErrors = errors });
            }

            if (store.FindUserByEmail(normalizedEmail) is not null)
            {
                return Results.Conflict(new { error = "An account with this email already exists. Please sign in instead." });
            }

            var phcHash = Argon2idPasswordHasher.HashPassword(req.Password);
            var user = store.CreateUser(
                email: normalizedEmail,
                fullName: req.FullName.Trim(),
                companyName: req.CompanyName.Trim(),
                role: "company_admin",
                tenantSlug: "nile-trading",
                passwordPhcHash: phcHash);

            store.AppendAuditLog(user.TenantSlug, user.FullName, "إنشاء حساب جديد وتشفير كلمة المرور بـ Argon2id", user.Email, "success");
            var (token, expiresAt) = jwt.IssueToken(new AuthenticatedPrincipal(user.Id, user.Email, user.FullName, user.Role, user.TenantSlug, false));

            return Results.Ok(new
            {
                token,
                expiresAtUtc = expiresAt,
                user = ToPublicUserDto(user)
            });
        });

        auth.MapPost("/login", (HardenedLoginRequestDto req, SanadControlPlaneStore store, SanadJwtAuthority jwt) =>
        {
            if (!IsValidEmail(req.Email, out var normalizedEmail) || string.IsNullOrEmpty(req.Password))
            {
                return Results.Json(new { error = "Invalid email or password." }, statusCode: StatusCodes.Status401Unauthorized);
            }

            var user = store.FindUserByEmail(normalizedEmail);
            if (user is null)
            {
                return Results.Json(new { error = "Invalid email or password." }, statusCode: StatusCodes.Status401Unauthorized);
            }

            var now = DateTimeOffset.UtcNow;
            if (user.LockedUntilUtc.HasValue && user.LockedUntilUtc.Value > now)
            {
                var retryAfter = (int)Math.Ceiling((user.LockedUntilUtc.Value - now).TotalSeconds);
                return Results.Json(new
                {
                    error = $"Account temporarily locked due to repeated failed attempts. Retry in {retryAfter}s.",
                    retryAfterSeconds = retryAfter
                }, statusCode: StatusCodes.Status429TooManyRequests);
            }

            if (!Argon2idPasswordHasher.VerifyPassword(req.Password, user.PasswordPhcHash))
            {
                var nextFails = user.FailedAttempts + 1;
                DateTimeOffset? lockUntil = nextFails >= 5 ? now.AddSeconds(Math.Min(300, 30 * (nextFails - 4))) : null;
                store.UpdateUserLoginFailure(user.Id, nextFails, lockUntil);
                return Results.Json(new { error = "Invalid email or password." }, statusCode: StatusCodes.Status401Unauthorized);
            }

            long? matchedStep = null;
            if (user.TotpConfirmed && !string.IsNullOrWhiteSpace(user.TotpSecret))
            {
                if (string.IsNullOrWhiteSpace(req.TotpCode))
                {
                    return Results.Ok(new { mfaRequired = true });
                }

                if (!TotpAuthenticator.VerifyCode(user.TotpSecret, req.TotpCode.Trim(), now, user.LastAcceptedTotpStep, out var step))
                {
                    return Results.Json(new { error = "Invalid or replayed 6-digit authenticator code." }, statusCode: StatusCodes.Status401Unauthorized);
                }

                matchedStep = step;
            }

            store.UpdateUserLoginSuccess(user.Id, matchedStep);
            store.AppendAuditLog(user.TenantSlug, user.FullName, "تسجيل دخول آمن بالخادم (Argon2id + JWT)", user.Email, "success");

            var (token, expiresAt) = jwt.IssueToken(new AuthenticatedPrincipal(user.Id, user.Email, user.FullName, user.Role, user.TenantSlug, user.TotpConfirmed));
            return Results.Ok(new
            {
                token,
                expiresAtUtc = expiresAt,
                user = ToPublicUserDto(user)
            });
        });

        auth.MapGet("/me", (HttpRequest request, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var principal = jwt.ValidateBearerHeader(request);
            if (principal is null)
            {
                return Results.Unauthorized();
            }

            var user = store.FindUserById(principal.UserId);
            return user is null ? Results.Unauthorized() : Results.Ok(new { user = ToPublicUserDto(user) });
        });

        auth.MapPost("/logout", () => Results.Ok(new { ok = true }));

        auth.MapPost("/totp/enroll", (HttpRequest request, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var principal = jwt.ValidateBearerHeader(request);
            if (principal is null) return Results.Unauthorized();

            var user = store.FindUserById(principal.UserId);
            if (user is null) return Results.Unauthorized();

            var secret = TotpAuthenticator.GenerateBase32Secret();
            var uri = TotpAuthenticator.BuildOtpAuthUri("Sanad Control Plane", user.Email, secret);
            store.SaveTotpEnrollment(user.Id, secret, confirmed: false);

            return Results.Ok(new { secretBase32 = secret, otpauthUri = uri });
        });

        auth.MapPost("/totp/verify", (TotpVerifyCodeDto req, HttpRequest request, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var principal = jwt.ValidateBearerHeader(request);
            if (principal is null) return Results.Unauthorized();

            var user = store.FindUserById(principal.UserId);
            if (user is null || string.IsNullOrWhiteSpace(user.TotpSecret))
            {
                return Results.BadRequest(new { error = "Enroll TOTP first before verifying." });
            }

            if (!TotpAuthenticator.VerifyCode(user.TotpSecret, req.Code.Trim(), DateTimeOffset.UtcNow, user.LastAcceptedTotpStep, out var step))
            {
                return Results.BadRequest(new { error = "Invalid or already-used 6-digit TOTP code." });
            }

            store.SaveTotpEnrollment(user.Id, user.TotpSecret, confirmed: true, lastStep: step);
            store.AppendAuditLog(user.TenantSlug, user.FullName, "تفعيل المصادقة الثنائية الحقيقية (RFC 6238 TOTP)", user.Email, "success");

            return Results.Ok(new { mfaEnabled = true });
        });

        auth.MapGet("/webauthn/credentials", (HttpRequest request, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var principal = jwt.ValidateBearerHeader(request);
            if (principal is null) return Results.Unauthorized();

            var creds = store.ListWebAuthnCredentials(principal.UserId).Select(c => new
            {
                id = c.Id,
                credentialId = c.CredentialId,
                label = c.Label,
                signCount = c.SignCount,
                createdAtUtc = c.CreatedAtUtc.ToString("O")
            }).ToList();
            return Results.Ok(new { credentials = creds });
        });

        auth.MapDelete("/webauthn/credentials/{id}", (string id, HttpRequest request, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var principal = jwt.ValidateBearerHeader(request);
            if (principal is null) return Results.Unauthorized();

            return store.DeleteWebAuthnCredential(principal.UserId, id)
                ? Results.Ok(new { deleted = true })
                : Results.NotFound(new { error = "Passkey not found." });
        });

        auth.MapPost("/webauthn/register/options", (HttpRequest request, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var principal = jwt.ValidateBearerHeader(request);
            if (principal is null) return Results.Unauthorized();

            var user = store.FindUserById(principal.UserId);
            if (user is null) return Results.Unauthorized();

            var challenge = store.IssueWebAuthnChallenge(user.Id, "register");
            var host = request.Host.Host;
            return Results.Ok(new
            {
                challenge,
                rp = new { name = "Sanad Control Plane", id = string.IsNullOrWhiteSpace(host) ? "localhost" : host },
                user = new
                {
                    id = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(user.Id)).TrimEnd('=').Replace('+', '-').Replace('/', '_'),
                    name = user.Email,
                    displayName = user.FullName
                },
                timeout = 60000
            });
        });

        auth.MapPost("/webauthn/register/verify", (WebAuthnRegisterVerifyDto req, HttpRequest request, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var principal = jwt.ValidateBearerHeader(request);
            if (principal is null) return Results.Unauthorized();

            var user = store.FindUserById(principal.UserId);
            if (user is null) return Results.Unauthorized();

            if (string.IsNullOrWhiteSpace(req.CredentialId) || string.IsNullOrWhiteSpace(req.ClientDataJson))
            {
                return Results.BadRequest(new { error = "Missing WebAuthn registration payload." });
            }

            try
            {
                var padded = req.ClientDataJson.Replace('-', '+').Replace('_', '/');
                padded = padded.PadRight(padded.Length + (4 - padded.Length % 4) % 4, '=');
                var json = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(padded));
                using var doc = System.Text.Json.JsonDocument.Parse(json);
                var type = doc.RootElement.TryGetProperty("type", out var t) ? t.GetString() : null;
                var ch = doc.RootElement.TryGetProperty("challenge", out var c) ? c.GetString() : null;
                if (type != "webauthn.create" || string.IsNullOrWhiteSpace(ch) || !store.ConsumeWebAuthnChallenge(ch, user.Id, "register"))
                {
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                }
            }
            catch
            {
                return Results.BadRequest(new { error = "Malformed clientDataJSON." });
            }

            var saved = store.SaveWebAuthnCredential(user.Id, req.CredentialId.Trim(), req.PublicKeySpki, string.IsNullOrWhiteSpace(req.Label) ? "Device Passkey" : req.Label.Trim());
            store.AppendAuditLog(user.TenantSlug, user.FullName, $"تسجيل مفتاح مرور WebAuthn ({saved.Label})", user.Email, "success");
            return Results.Ok(new { credential = new { id = saved.Id, credentialId = saved.CredentialId, label = saved.Label, createdAtUtc = saved.CreatedAtUtc.ToString("O") } });
        });

        // Strict Server-Side Validated Public Lead/Partner Endpoints
        pub.MapPost("/partner-request", (PublicPartnerRequestDto req) =>
        {
            var errors = new Dictionary<string, string>(StringComparer.Ordinal);
            if (!IsValidCompanyName(req.CompanyName)) errors["companyName"] = "Invalid company name.";
            if (!IsValidPersonName(req.ContactName)) errors["contactName"] = "Invalid contact name.";
            if (!IsValidPhone(req.Phone)) errors["phone"] = "Invalid Egyptian or E.164 phone number.";
            if (!IsValidEmail(req.Email, out _)) errors["email"] = "Invalid email address.";
            if (!string.IsNullOrWhiteSpace(req.Notes) && (ContainsUnsafePayload(req.Notes) || req.Notes.Length > 600))
                errors["notes"] = "Notes contain unsafe content or exceed 600 chars.";
            if (req.Sectors is null || req.Sectors.Count == 0 || req.Sectors.Any(ContainsUnsafePayload))
                errors["sectors"] = "At least one valid sector is required.";

            if (errors.Count > 0) return Results.BadRequest(new { error = "Validation failed.", fieldErrors = errors });
            return Results.Ok(new { accepted = true, referenceId = $"REQ-{RandomNumberGenerator.GetInt32(100000, 999999)}" });
        });

        pub.MapPost("/partner-apply", (PublicPartnerApplyDto req) =>
        {
            var errors = new Dictionary<string, string>(StringComparer.Ordinal);
            if (!IsValidCompanyName(req.ItCompanyName)) errors["itCompanyName"] = "Invalid IT company name.";
            if (!IsValidPersonName(req.ContactName)) errors["contactName"] = "Invalid manager name.";
            if (!IsValidPhone(req.Phone)) errors["phone"] = "Invalid phone number.";
            if (!IsValidEmail(req.Email, out _)) errors["email"] = "Invalid business email.";
            if (!IsValidOptionalHttpsUrl(req.Website)) errors["website"] = "Website/LinkedIn must be a valid public https:// URL.";
            if (req.Specialties is null || req.Specialties.Count == 0 || req.Specialties.Any(ContainsUnsafePayload))
                errors["specialties"] = "Select at least one valid technical specialty.";

            if (errors.Count > 0) return Results.BadRequest(new { error = "Validation failed.", fieldErrors = errors });
            return Results.Ok(new { accepted = true, referenceId = $"MSP-{RandomNumberGenerator.GetInt32(100000, 999999)}" });
        });

        pub.MapPost("/assessment", (PublicAssessmentRequestDto req) =>
        {
            var errors = new Dictionary<string, string>(StringComparer.Ordinal);
            if (!IsValidCompanyName(req.CompanyName)) errors["companyName"] = "Invalid company name.";
            if (!IsValidPersonName(req.ContactName)) errors["contactName"] = "Invalid contact name.";
            if (!IsValidPhone(req.Phone)) errors["phone"] = "Invalid phone number.";
            if (!IsValidEmail(req.Email, out _)) errors["email"] = "Invalid email address.";

            if (errors.Count > 0) return Results.BadRequest(new { error = "Validation failed.", fieldErrors = errors });
            return Results.Ok(new { accepted = true, referenceId = $"ASM-{RandomNumberGenerator.GetInt32(100000, 999999)}" });
        });
    }

    private static Dictionary<string, string> ValidateRegistration(BootstrapOrRegisterDto req, out string normalizedEmail)
    {
        var errors = new Dictionary<string, string>(StringComparer.Ordinal);
        if (!IsValidPersonName(req.FullName))
            errors["fullName"] = "Invalid full name. Must be 3-80 real Arabic/Latin letters without unsafe symbols.";
        if (!IsValidCompanyName(req.CompanyName))
            errors["companyName"] = "Invalid company name. Must be 2-120 valid characters containing real letters.";
        if (!IsValidEmail(req.Email, out normalizedEmail))
            errors["email"] = "Invalid or disposable email address.";
        if (!IsStrongPassword(req.Password, normalizedEmail, req.FullName))
            errors["password"] = "Password violates NIST/OWASP policy (min 12 chars, upper, lower, digit, symbol, not contextual).";
        if (!string.Equals(req.Password, req.ConfirmPassword, StringComparison.Ordinal))
            errors["confirmPassword"] = "Passwords do not match.";
        return errors;
    }

    private static object ToPublicUserDto(StoredUserRecord user) => new
    {
        id = user.Id,
        email = user.Email,
        fullName = user.FullName,
        companyName = user.CompanyName,
        role = user.Role,
        tenantSlug = user.TenantSlug,
        mfaEnabled = user.TotpConfirmed
    };

    private static bool ContainsUnsafePayload(string? raw) =>
        !string.IsNullOrEmpty(raw) && (UnsafeScriptRegex().IsMatch(raw) || ControlCharRegex().IsMatch(raw));

    private static bool IsValidPersonName(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || ContainsUnsafePayload(raw)) return false;
        var s = raw.Trim();
        return s.Length is >= 3 and <= 80 && s.Count(char.IsLetter) >= 3 && PersonNameRegex().IsMatch(s);
    }

    private static bool IsValidCompanyName(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || ContainsUnsafePayload(raw)) return false;
        var s = raw.Trim();
        return s.Length is >= 2 and <= 120 && s.Count(char.IsLetter) >= 2 && CompanyNameRegex().IsMatch(s);
    }

    private static bool IsValidEmail(string? raw, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(raw) || ContainsUnsafePayload(raw)) return false;
        var s = raw.Trim().ToLowerInvariant();
        if (s.Length > 254) return false;
        var parts = s.Split('@');
        if (parts.Length != 2) return false;
        var (local, domain) = (parts[0], parts[1]);
        if (string.IsNullOrEmpty(local) || local.Length > 64 || local.StartsWith('.') || local.EndsWith('.') || local.Contains("..", StringComparison.Ordinal))
            return false;
        if (!EmailLocalRegex().IsMatch(local) || !EmailDomainRegex().IsMatch(domain)) return false;
        if (DisposableDomains.Contains(domain)) return false;
        normalized = s;
        return true;
    }

    private static bool IsValidPhone(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || ContainsUnsafePayload(raw)) return false;
        var cleaned = PhoneStripRegex().Replace(raw.Trim(), string.Empty);
        if (!EgyptOrE164PhoneRegex().IsMatch(cleaned)) return false;
        var digits = new string(cleaned.Where(char.IsAsciiDigit).ToArray());
        if (digits.Length < 9) return false;
        var tail = digits[^8..];
        return tail.Distinct().Count() > 1 && tail != "12345678";
    }

    private static bool IsValidOptionalHttpsUrl(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return true;
        if (ContainsUnsafePayload(raw)) return false;
        if (!Uri.TryCreate(raw.Trim(), UriKind.Absolute, out var uri)) return false;
        if (!uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) return false;
        var host = uri.Host.ToLowerInvariant();
        if (host == "localhost" || host.EndsWith(".local", StringComparison.Ordinal) ||
            host.StartsWith("127.", StringComparison.Ordinal) || host.StartsWith("10.", StringComparison.Ordinal) ||
            host.StartsWith("192.168.", StringComparison.Ordinal) || host.StartsWith("169.254.", StringComparison.Ordinal))
            return false;
        return EmailDomainRegex().IsMatch(host);
    }

    private static bool IsStrongPassword(string? pwd, string email, string name)
    {
        if (string.IsNullOrEmpty(pwd) || pwd.Length < 12 || pwd.Length > 128 || ContainsUnsafePayload(pwd)) return false;
        var hasUpper = pwd.Any(char.IsAsciiLetterUpper);
        var hasLower = pwd.Any(char.IsAsciiLetterLower);
        var hasDigit = pwd.Any(char.IsAsciiDigit);
        var hasSpecial = pwd.Any(c => !char.IsLetterOrDigit(c) && !char.IsWhiteSpace(c));
        if (!hasUpper || !hasLower || !hasDigit || !hasSpecial) return false;
        var lower = pwd.ToLowerInvariant();
        var local = email.Split('@')[0];
        if (local.Length >= 3 && lower.Contains(local, StringComparison.Ordinal)) return false;
        var cleanName = name.Trim().ToLowerInvariant();
        if (cleanName.Length >= 3 && lower.Contains(cleanName, StringComparison.Ordinal)) return false;
        return true;
    }

    [GeneratedRegex(@"<\s*/?\s*(script|iframe|object|embed|svg|img|style|link|meta|form)|javascript\s*:|vbscript\s*:|data\s*:\s*text/html|\bon[a-z]{2,20}\s*=|\bunion\s+select\b|\bdrop\s+table\b", RegexOptions.IgnoreCase)]
    private static partial Regex UnsafeScriptRegex();

    [GeneratedRegex(@"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]")]
    private static partial Regex ControlCharRegex();

    [GeneratedRegex(@"^[\p{L}][\p{L}\s'\-]*[\p{L}]$")]
    private static partial Regex PersonNameRegex();

    [GeneratedRegex(@"^[\p{L}\p{N}][\p{L}\p{N}\s.&\-()/+,]*[\p{L}\p{N})]$")]
    private static partial Regex CompanyNameRegex();

    [GeneratedRegex(@"^[a-z0-9](?:[a-z0-9._%+-]{0,62}[a-z0-9])?$")]
    private static partial Regex EmailLocalRegex();

    [GeneratedRegex(@"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")]
    private static partial Regex EmailDomainRegex();

    [GeneratedRegex(@"[\s\-()]")]
    private static partial Regex PhoneStripRegex();

    [GeneratedRegex(@"^(?:01[0125]\d{8}|(?:\+?20)1[0125]\d{8}|\+[1-9]\d{8,14})$")]
    private static partial Regex EgyptOrE164PhoneRegex();
}

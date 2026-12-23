using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace Sanad.Api.Infrastructure;

public sealed record AuthenticatedPrincipal(
    string UserId,
    string Email,
    string FullName,
    string Role,
    string TenantSlug,
    bool MfaVerified);

/// <summary>
/// Issues and validates HMAC-SHA256 JWT Bearer sessions for Sanad.Api.
/// Reads SANAD_JWT_SIGNING_KEY from environment or generates a 256-bit ephemeral CSPRNG key in development (never hardcoded).
/// </summary>
public sealed class SanadJwtAuthority
{
    public const string Issuer = "sanad-control-plane";
    public const string Audience = "sanad-web";

    private readonly byte[] _signingKeyBytes;
    private readonly JwtSecurityTokenHandler _handler = new();

    public SanadJwtAuthority(IConfiguration configuration)
    {
        var configured = configuration["SANAD_JWT_SIGNING_KEY"] ?? Environment.GetEnvironmentVariable("SANAD_JWT_SIGNING_KEY");
        if (!string.IsNullOrWhiteSpace(configured) && Encoding.UTF8.GetByteCount(configured) >= 32)
        {
            _signingKeyBytes = SHA256.HashData(Encoding.UTF8.GetBytes(configured));
        }
        else
        {
            _signingKeyBytes = RandomNumberGenerator.GetBytes(32);
        }
    }

    public (string Token, DateTimeOffset ExpiresAtUtc) IssueToken(AuthenticatedPrincipal principal, TimeSpan? lifetime = null)
    {
        var now = DateTimeOffset.UtcNow;
        var expires = now.Add(lifetime ?? TimeSpan.FromHours(8));

        Claim[] claims =
        [
            new(JwtRegisteredClaimNames.Sub, principal.UserId),
            new(JwtRegisteredClaimNames.Email, principal.Email),
            new(JwtRegisteredClaimNames.Name, principal.FullName),
            new(JwtRegisteredClaimNames.Jti, Guid.CreateVersion7().ToString("D")),
            new("role", principal.Role),
            new("tenant", principal.TenantSlug),
            new("mfa", principal.MfaVerified ? "true" : "false")
        ];

        var creds = new SigningCredentials(new SymmetricSecurityKey(_signingKeyBytes), SecurityAlgorithms.HmacSha256);
        var token = new JwtSecurityToken(
            issuer: Issuer,
            audience: Audience,
            claims: claims,
            notBefore: now.UtcDateTime,
            expires: expires.UtcDateTime,
            signingCredentials: creds);

        return (_handler.WriteToken(token), expires);
    }

    public AuthenticatedPrincipal? ValidateBearerHeader(HttpRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var authHeader = request.Headers.Authorization.ToString();
        if (string.IsNullOrWhiteSpace(authHeader) || !authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var token = authHeader["Bearer ".Length..].Trim();
        if (string.IsNullOrEmpty(token))
        {
            return null;
        }

        try
        {
            var parameters = new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidIssuer = Issuer,
                ValidateAudience = true,
                ValidAudience = Audience,
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new SymmetricSecurityKey(_signingKeyBytes),
                ValidateLifetime = true,
                ClockSkew = TimeSpan.FromSeconds(30)
            };

            var principal = _handler.ValidateToken(token, parameters, out _);
            var sub = principal.FindFirstValue(JwtRegisteredClaimNames.Sub) ?? principal.FindFirstValue(ClaimTypes.NameIdentifier);
            var email = principal.FindFirstValue(JwtRegisteredClaimNames.Email) ?? principal.FindFirstValue(ClaimTypes.Email);
            var name = principal.FindFirstValue(JwtRegisteredClaimNames.Name) ?? email ?? "Operator";
            var role = principal.FindFirstValue("role") ?? principal.FindFirstValue(ClaimTypes.Role) ?? "company_admin";
            var tenant = principal.FindFirstValue("tenant") ?? "nile-trading";
            var mfa = string.Equals(principal.FindFirstValue("mfa"), "true", StringComparison.OrdinalIgnoreCase);

            if (string.IsNullOrWhiteSpace(sub) || string.IsNullOrWhiteSpace(email))
            {
                return null;
            }

            return new AuthenticatedPrincipal(sub, email, name, role, tenant, mfa);
        }
        catch (SecurityTokenException)
        {
            return null;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    public static bool CanAccessTenant(AuthenticatedPrincipal principal, string requestedTenantSlug)
    {
        if (string.Equals(principal.Role, "platform_admin", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(principal.Role, "msp_admin", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return string.Equals(principal.TenantSlug, requestedTenantSlug, StringComparison.OrdinalIgnoreCase);
    }

    public static bool CanManageSecuritySettings(AuthenticatedPrincipal principal) =>
        principal.Role is "platform_admin" or "msp_admin" or "company_admin" or "it_admin";
}

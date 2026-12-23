using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Identity.Contracts;
using Sanad.Modules.Identity.Domain;

namespace Sanad.Modules.Identity.Application;

public sealed record JwtIssuerOptions(
    string Issuer,
    string Audience,
    byte[] SigningKeyBytes,
    TimeSpan AccessTokenLifetime,
    TimeSpan RefreshTokenLifetime);

public sealed class JwtTokenService(JwtIssuerOptions options)
{
    public const string TenantIdClaim = "tid";
    public const string MfaVerifiedClaim = "mfa";

    public (string Jwt, DateTimeOffset ExpiresAtUtc) IssueAccessToken(
        SanadUser user,
        bool mfaVerified,
        DateTimeOffset utcNow)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (options.SigningKeyBytes.Length < 32)
        {
            throw new InvalidOperationException("JWT HMAC signing key must be at least 256 bits (32 bytes).");
        }

        var expiresAt = utcNow.Add(options.AccessTokenLifetime);
        Claim[] claims =
        [
            new(JwtRegisteredClaimNames.Sub, user.Id.ToString("D")),
            new(JwtRegisteredClaimNames.Email, user.Email),
            new(JwtRegisteredClaimNames.Jti, Guid.CreateVersion7().ToString("D")),
            new(TenantIdClaim, user.TenantId.Value.ToString("D")),
            new(ClaimTypes.Role, user.Role),
            new(MfaVerifiedClaim, mfaVerified ? "true" : "false")
        ];

        var key = new SymmetricSecurityKey(options.SigningKeyBytes);
        var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

        var token = new JwtSecurityToken(
            issuer: options.Issuer,
            audience: options.Audience,
            claims: claims,
            notBefore: utcNow.UtcDateTime,
            expires: expiresAt.UtcDateTime,
            signingCredentials: creds);

        return (new JwtSecurityTokenHandler().WriteToken(token), expiresAt);
    }

    public static (string OpaqueToken, string Sha256Hex) GenerateOpaqueRefreshToken()
    {
        var raw = RandomNumberGenerator.GetBytes(32);
        var opaque = Convert.ToBase64String(raw).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return (opaque, HashOpaqueToken(opaque));
    }

    public static string HashOpaqueToken(string opaqueToken)
    {
        var digest = SHA256.HashData(Encoding.UTF8.GetBytes(opaqueToken));
        return Convert.ToHexStringLower(digest);
    }

    /// <summary>
    /// Enforces refresh token rotation with automatic family-wide revocation on token reuse (stolen token detection).
    /// </summary>
    public Result<(RefreshTokenRecord Replacement, AuthTokenPair Pair, bool ReuseCompromiseDetected)> RotateRefreshToken(
        SanadUser user,
        string presentedOpaqueToken,
        IReadOnlyList<RefreshTokenRecord> familyTokens,
        DateTimeOffset utcNow)
    {
        var presentedHash = HashOpaqueToken(presentedOpaqueToken);
        var matched = familyTokens.FirstOrDefault(
            t => string.Equals(t.TokenHashSha256Hex, presentedHash, StringComparison.Ordinal));

        if (matched is null)
        {
            return Result.Failure<(RefreshTokenRecord, AuthTokenPair, bool)>(
                SanadError.Unauthorized("Refresh token not recognized."));
        }

        // Reuse or revoked token replay => compromise detected! Revoke entire family immediately.
        if (matched.WasAlreadyUsed || matched.IsRevoked)
        {
            foreach (var token in familyTokens)
            {
                token.Revoke(utcNow, "RefreshTokenReuseCompromiseDetected");
            }

            return Result.Failure<(RefreshTokenRecord, AuthTokenPair, bool)>(
                SanadError.Unauthorized("Refresh token reuse detected. Entire session family revoked."));
        }

        if (matched.IsExpired(utcNow))
        {
            matched.Revoke(utcNow, "Expired");
            return Result.Failure<(RefreshTokenRecord, AuthTokenPair, bool)>(
                SanadError.Unauthorized("Refresh token has expired."));
        }

        matched.MarkUsed(utcNow);
        var (newOpaque, newHash) = GenerateOpaqueRefreshToken();
        var replacement = RefreshTokenRecord.Issue(
            user.TenantId,
            user.Id,
            matched.FamilyId,
            newHash,
            utcNow,
            options.RefreshTokenLifetime);

        var (jwt, accessExpires) = IssueAccessToken(user, user.IsTotpEnabled, utcNow);
        var pair = new AuthTokenPair(jwt, accessExpires, newOpaque, replacement.ExpiresAtUtc);
        return Result.Success((replacement, pair, false));
    }
}

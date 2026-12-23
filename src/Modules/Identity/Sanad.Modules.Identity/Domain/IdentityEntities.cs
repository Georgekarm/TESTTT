using Sanad.BuildingBlocks.Crypto;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Identity.Contracts;

namespace Sanad.Modules.Identity.Domain;

public sealed class SanadUser : ITenantScoped
{
    public Guid Id { get; private set; }
    public Guid TenantGuid { get; private set; }
    public TenantId TenantId => new(TenantGuid);
    public string Email { get; private set; } = string.Empty;
    public string FullName { get; private set; } = string.Empty;
    public string Role { get; private set; } = SanadRoles.CeoViewer;
    public string PasswordHashPhc { get; private set; } = string.Empty;
    public bool IsActive { get; private set; }
    public string? TotpSecretEncryptedBase64 { get; private set; }
    public bool IsTotpEnabled { get; private set; }
    public long? LastAcceptedTotpStep { get; private set; }
    public DateTimeOffset CreatedAtUtc { get; private set; }

    private SanadUser() { }

    public static SanadUser Create(TenantId tenantId, string email, string fullName, string role, string rawPassword)
    {
        if (tenantId.IsEmpty) throw new ArgumentException("TenantId is required.", nameof(tenantId));
        ArgumentException.ThrowIfNullOrWhiteSpace(email);
        ArgumentException.ThrowIfNullOrWhiteSpace(fullName);
        if (string.IsNullOrWhiteSpace(rawPassword) || rawPassword.Length < 12)
        {
            throw new ArgumentException("Password must be at least 12 characters.", nameof(rawPassword));
        }

        return new SanadUser
        {
            Id = Guid.CreateVersion7(),
            TenantGuid = tenantId.Value,
            Email = email.Trim().ToLowerInvariant(),
            FullName = fullName.Trim(),
            Role = role,
            PasswordHashPhc = Argon2idPasswordHasher.HashPassword(rawPassword),
            IsActive = true,
            IsTotpEnabled = false,
            CreatedAtUtc = DateTimeOffset.UtcNow
        };
    }

    public bool VerifyPassword(string rawPassword) =>
        IsActive && Argon2idPasswordHasher.VerifyPassword(rawPassword, PasswordHashPhc);

    public void EnableTotp(string encryptedSecretBase64, long verifiedStep)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(encryptedSecretBase64);
        TotpSecretEncryptedBase64 = encryptedSecretBase64;
        IsTotpEnabled = true;
        LastAcceptedTotpStep = verifiedStep;
    }

    public void RecordTotpStep(long acceptedStep) => LastAcceptedTotpStep = acceptedStep;
}

public sealed class PasskeyCredential : ITenantScoped
{
    public Guid Id { get; private set; }
    public Guid TenantGuid { get; private set; }
    public TenantId TenantId => new(TenantGuid);
    public Guid UserId { get; private set; }
    public string FriendlyName { get; private set; } = string.Empty;
    public string CredentialIdBase64Url { get; private set; } = string.Empty;
    public byte[] PublicKeySpki { get; private set; } = [];
    public uint SignCount { get; private set; }
    public bool IsActive { get; private set; }
    public DateTimeOffset RegisteredAtUtc { get; private set; }
    public DateTimeOffset? RevokedAtUtc { get; private set; }

    private PasskeyCredential() { }

    public static PasskeyCredential Register(
        TenantId tenantId,
        Guid userId,
        string friendlyName,
        string credentialIdBase64Url,
        byte[] publicKeySpki,
        uint initialSignCount)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(friendlyName);
        ArgumentException.ThrowIfNullOrWhiteSpace(credentialIdBase64Url);
        if (publicKeySpki.Length == 0) throw new ArgumentException("SPKI public key is required.", nameof(publicKeySpki));

        return new PasskeyCredential
        {
            Id = Guid.CreateVersion7(),
            TenantGuid = tenantId.Value,
            UserId = userId,
            FriendlyName = friendlyName.Trim(),
            CredentialIdBase64Url = credentialIdBase64Url,
            PublicKeySpki = [.. publicKeySpki],
            SignCount = initialSignCount,
            IsActive = true,
            RegisteredAtUtc = DateTimeOffset.UtcNow
        };
    }

    public void UpdateSignCount(uint newCount) => SignCount = newCount;

    public void Revoke(DateTimeOffset utcNow)
    {
        IsActive = false;
        RevokedAtUtc = utcNow;
    }

    public PasskeyCredentialSummary ToSummary() => new(
        Id,
        UserId,
        TenantId,
        CredentialIdBase64Url,
        [.. PublicKeySpki],
        SignCount,
        IsActive);
}

/// <summary>
/// Rotating refresh token with family tracking for automatic reuse/theft detection.
/// Raw token is NEVER stored — only SHA-256 hex digest.
/// </summary>
public sealed class RefreshTokenRecord : ITenantScoped
{
    public Guid Id { get; private set; }
    public Guid TenantGuid { get; private set; }
    public TenantId TenantId => new(TenantGuid);
    public Guid UserId { get; private set; }
    public Guid FamilyId { get; private set; }
    public string TokenHashSha256Hex { get; private set; } = string.Empty;
    public DateTimeOffset IssuedAtUtc { get; private set; }
    public DateTimeOffset ExpiresAtUtc { get; private set; }
    public DateTimeOffset? UsedAtUtc { get; private set; }
    public DateTimeOffset? RevokedAtUtc { get; private set; }
    public string? RevocationReason { get; private set; }

    private RefreshTokenRecord() { }

    public static RefreshTokenRecord Issue(
        TenantId tenantId,
        Guid userId,
        Guid familyId,
        string tokenHashSha256Hex,
        DateTimeOffset utcNow,
        TimeSpan lifetime)
    {
        return new RefreshTokenRecord
        {
            Id = Guid.CreateVersion7(),
            TenantGuid = tenantId.Value,
            UserId = userId,
            FamilyId = familyId,
            TokenHashSha256Hex = tokenHashSha256Hex,
            IssuedAtUtc = utcNow,
            ExpiresAtUtc = utcNow.Add(lifetime)
        };
    }

    public bool WasAlreadyUsed => UsedAtUtc.HasValue;
    public bool IsRevoked => RevokedAtUtc.HasValue;
    public bool IsExpired(DateTimeOffset utcNow) => utcNow >= ExpiresAtUtc;

    public void MarkUsed(DateTimeOffset utcNow) => UsedAtUtc = utcNow;

    public void Revoke(DateTimeOffset utcNow, string reason)
    {
        if (!RevokedAtUtc.HasValue)
        {
            RevokedAtUtc = utcNow;
            RevocationReason = reason;
        }
    }
}

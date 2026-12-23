using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Tenancy.Contracts;

namespace Sanad.Modules.Tenancy.Domain;

public sealed class MspOrganization
{
    public Guid Id { get; private set; }
    public string NameAr { get; private set; } = string.Empty;
    public string NameEn { get; private set; } = string.Empty;
    public bool IsActive { get; private set; }
    public DateTimeOffset CreatedAtUtc { get; private set; }

    private MspOrganization() { }

    public static MspOrganization Create(string nameAr, string nameEn)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(nameAr);
        ArgumentException.ThrowIfNullOrWhiteSpace(nameEn);

        return new MspOrganization
        {
            Id = Guid.CreateVersion7(),
            NameAr = nameAr.Trim(),
            NameEn = nameEn.Trim(),
            IsActive = true,
            CreatedAtUtc = DateTimeOffset.UtcNow
        };
    }
}

public sealed class Tenant : ITenantScoped
{
    public Guid Id { get; private set; }
    public TenantId TenantId => new(Id);
    public string NameAr { get; private set; } = string.Empty;
    public string NameEn { get; private set; } = string.Empty;
    public Guid? MspOrganizationId { get; private set; }
    public bool IsActive { get; private set; }
    public bool RequireSecondApproverForHighRisk { get; private set; } = true;
    public int ActionEnvelopeTtlMinutes { get; private set; } = 10;
    public int CanaryBakeHours { get; private set; } = 24;
    public string TargetFrameworksCsv { get; private set; } = "FRA,NCA_ECC,CIS_IG1";
    public DateTimeOffset CreatedAtUtc { get; private set; }

    private Tenant() { }

    public static Tenant Create(string nameAr, string nameEn, Guid? mspOrganizationId = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(nameAr);
        ArgumentException.ThrowIfNullOrWhiteSpace(nameEn);

        return new Tenant
        {
            Id = Guid.CreateVersion7(),
            NameAr = nameAr.Trim(),
            NameEn = nameEn.Trim(),
            MspOrganizationId = mspOrganizationId,
            IsActive = true,
            RequireSecondApproverForHighRisk = true,
            ActionEnvelopeTtlMinutes = 10,
            CanaryBakeHours = 24,
            TargetFrameworksCsv = "FRA,NCA_ECC,CIS_IG1",
            CreatedAtUtc = DateTimeOffset.UtcNow
        };
    }

    public Result UpdateRiskPolicy(bool requireSecondApprover, int envelopeTtlMinutes, int canaryBakeHours, IEnumerable<string> frameworks)
    {
        if (envelopeTtlMinutes is < 2 or > 30)
        {
            return Result.Failure(SanadError.Validation("Tenancy.InvalidTtl", "Action envelope TTL must be between 2 and 30 minutes."));
        }

        if (canaryBakeHours is < 1 or > 168)
        {
            return Result.Failure(SanadError.Validation("Tenancy.InvalidBakeHours", "Canary bake period must be between 1 and 168 hours."));
        }

        var normalizedFrameworks = frameworks
            .Where(f => !string.IsNullOrWhiteSpace(f))
            .Select(f => f.Trim().ToUpperInvariant())
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        if (normalizedFrameworks.Length == 0)
        {
            return Result.Failure(SanadError.Validation("Tenancy.EmptyFrameworks", "At least one compliance framework must be selected."));
        }

        RequireSecondApproverForHighRisk = requireSecondApprover;
        ActionEnvelopeTtlMinutes = envelopeTtlMinutes;
        CanaryBakeHours = canaryBakeHours;
        TargetFrameworksCsv = string.Join(',', normalizedFrameworks);
        return Result.Success();
    }

    public TenantSummaryDto ToSummaryDto() => new(
        TenantId,
        NameAr,
        NameEn,
        MspOrganizationId,
        IsActive,
        new TenantRiskPolicyDto(
            RequireSecondApproverForHighRisk,
            ActionEnvelopeTtlMinutes,
            CanaryBakeHours,
            TargetFrameworksCsv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)),
        CreatedAtUtc);
}

public sealed class Site : ITenantScoped
{
    public Guid Id { get; private set; }
    public Guid TenantGuid { get; private set; }
    public TenantId TenantId => new(TenantGuid);
    public string Name { get; private set; } = string.Empty;
    public string DomainFqdn { get; private set; } = string.Empty;
    public string TimeZoneId { get; private set; } = "Africa/Cairo";
    public bool IsActive { get; private set; }
    public DateTimeOffset CreatedAtUtc { get; private set; }

    private Site() { }

    public static Site Create(TenantId tenantId, string name, string domainFqdn, string timeZoneId = "Africa/Cairo")
    {
        if (tenantId.IsEmpty)
        {
            throw new ArgumentException("TenantId is required.", nameof(tenantId));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentException.ThrowIfNullOrWhiteSpace(domainFqdn);

        return new Site
        {
            Id = Guid.CreateVersion7(),
            TenantGuid = tenantId.Value,
            Name = name.Trim(),
            DomainFqdn = domainFqdn.Trim().ToLowerInvariant(),
            TimeZoneId = string.IsNullOrWhiteSpace(timeZoneId) ? "Africa/Cairo" : timeZoneId.Trim(),
            IsActive = true,
            CreatedAtUtc = DateTimeOffset.UtcNow
        };
    }

    public SiteSummaryDto ToSummaryDto() => new(
        new SiteId(Id),
        TenantId,
        Name,
        DomainFqdn,
        TimeZoneId,
        IsActive);
}

/// <summary>
/// Allows a company owner to invite an external IT engineer or MSP to manage their tenant,
/// and revoke that access immediately in 1 click without losing Config Vault or CEO Portal continuity.
/// </summary>
public sealed class ExternalOperatorGrant : ITenantScoped
{
    public Guid Id { get; private set; }
    public Guid TenantGuid { get; private set; }
    public TenantId TenantId => new(TenantGuid);
    public string OperatorEmail { get; private set; } = string.Empty;
    public string OperatorOrganizationName { get; private set; } = string.Empty;
    public ExternalOperatorGrantStatus Status { get; private set; }
    public Guid GrantedByUserId { get; private set; }
    public DateTimeOffset GrantedAtUtc { get; private set; }
    public DateTimeOffset? ExpiresAtUtc { get; private set; }
    public DateTimeOffset? RevokedAtUtc { get; private set; }

    private ExternalOperatorGrant() { }

    public static ExternalOperatorGrant Grant(
        TenantId tenantId,
        string operatorEmail,
        string operatorOrganizationName,
        Guid grantedByUserId,
        DateTimeOffset? expiresAtUtc = null)
    {
        if (tenantId.IsEmpty)
        {
            throw new ArgumentException("TenantId is required.", nameof(tenantId));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(operatorEmail);
        ArgumentException.ThrowIfNullOrWhiteSpace(operatorOrganizationName);

        return new ExternalOperatorGrant
        {
            Id = Guid.CreateVersion7(),
            TenantGuid = tenantId.Value,
            OperatorEmail = operatorEmail.Trim().ToLowerInvariant(),
            OperatorOrganizationName = operatorOrganizationName.Trim(),
            Status = ExternalOperatorGrantStatus.Active,
            GrantedByUserId = grantedByUserId,
            GrantedAtUtc = DateTimeOffset.UtcNow,
            ExpiresAtUtc = expiresAtUtc
        };
    }

    public bool IsCurrentlyActive(DateTimeOffset utcNow) =>
        Status == ExternalOperatorGrantStatus.Active &&
        (!ExpiresAtUtc.HasValue || ExpiresAtUtc.Value > utcNow);

    public void Revoke(DateTimeOffset utcNow)
    {
        if (Status == ExternalOperatorGrantStatus.Revoked)
        {
            return;
        }

        Status = ExternalOperatorGrantStatus.Revoked;
        RevokedAtUtc = utcNow;
    }

    public ExternalOperatorGrantDto ToDto() => new(
        Id,
        TenantId,
        OperatorEmail,
        OperatorOrganizationName,
        Status,
        GrantedAtUtc,
        ExpiresAtUtc,
        RevokedAtUtc);
}

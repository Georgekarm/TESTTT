using Sanad.BuildingBlocks.SharedKernel;

namespace Sanad.Modules.Tenancy.Contracts;

public enum ExternalOperatorGrantStatus
{
    Active = 1,
    Revoked = 2,
    Expired = 3
}

public sealed record TenantRiskPolicyDto(
    bool RequireSecondApproverForHighRisk,
    int ActionEnvelopeTtlMinutes,
    int CanaryBakeHours,
    IReadOnlyList<string> TargetComplianceFrameworks);

public sealed record TenantSummaryDto(
    TenantId TenantId,
    string NameAr,
    string NameEn,
    Guid? MspOrganizationId,
    bool IsActive,
    TenantRiskPolicyDto RiskPolicy,
    DateTimeOffset CreatedAtUtc);

public sealed record SiteSummaryDto(
    SiteId SiteId,
    TenantId TenantId,
    string Name,
    string DomainFqdn,
    string TimeZoneId,
    bool IsActive);

public sealed record ExternalOperatorGrantDto(
    Guid GrantId,
    TenantId TenantId,
    string OperatorEmail,
    string OperatorOrganizationName,
    ExternalOperatorGrantStatus Status,
    DateTimeOffset GrantedAtUtc,
    DateTimeOffset? ExpiresAtUtc,
    DateTimeOffset? RevokedAtUtc);

public interface ITenancyQueries
{
    Task<TenantSummaryDto?> GetTenantAsync(TenantId tenantId, CancellationToken cancellationToken = default);
    Task<SiteSummaryDto?> GetSiteAsync(TenantId tenantId, SiteId siteId, CancellationToken cancellationToken = default);
    Task<bool> IsExternalOperatorActiveAsync(TenantId tenantId, string operatorEmail, CancellationToken cancellationToken = default);
}

using Microsoft.EntityFrameworkCore;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Tenancy.Contracts;
using Sanad.Modules.Tenancy.Domain;
using Sanad.Modules.Tenancy.Infrastructure;

namespace Sanad.Modules.Tenancy.Application;

public sealed class TenancyService(TenancyDbContext dbContext) : ITenancyQueries
{
    public async Task<TenantSummaryDto?> GetTenantAsync(TenantId tenantId, CancellationToken cancellationToken = default)
    {
        var tenant = await dbContext.Tenants
            .AsNoTracking()
            .FirstOrDefaultAsync(t => t.Id == tenantId.Value, cancellationToken);

        return tenant?.ToSummaryDto();
    }

    public async Task<SiteSummaryDto?> GetSiteAsync(TenantId tenantId, SiteId siteId, CancellationToken cancellationToken = default)
    {
        var site = await dbContext.Sites
            .AsNoTracking()
            .FirstOrDefaultAsync(s => s.TenantGuid == tenantId.Value && s.Id == siteId.Value, cancellationToken);

        return site?.ToSummaryDto();
    }

    public async Task<bool> IsExternalOperatorActiveAsync(TenantId tenantId, string operatorEmail, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(operatorEmail))
        {
            return false;
        }

        var normalized = operatorEmail.Trim().ToLowerInvariant();
        var utcNow = DateTimeOffset.UtcNow;

        return await dbContext.ExternalOperatorGrants
            .AsNoTracking()
            .AnyAsync(
                g => g.TenantGuid == tenantId.Value
                     && g.OperatorEmail == normalized
                     && g.Status == ExternalOperatorGrantStatus.Active
                     && (!g.ExpiresAtUtc.HasValue || g.ExpiresAtUtc.Value > utcNow),
                cancellationToken);
    }

    public async Task<Result<SiteSummaryDto>> CreateSiteAsync(
        TenantId tenantId,
        string name,
        string domainFqdn,
        string timeZoneId,
        CancellationToken cancellationToken = default)
    {
        var normalizedFqdn = domainFqdn.Trim().ToLowerInvariant();
        var exists = await dbContext.Sites
            .AnyAsync(s => s.TenantGuid == tenantId.Value && s.DomainFqdn == normalizedFqdn, cancellationToken);

        if (exists)
        {
            return Result.Failure<SiteSummaryDto>(
                SanadError.Conflict("Tenancy.SiteExists", $"A site for domain '{normalizedFqdn}' already exists."));
        }

        var site = Site.Create(tenantId, name, normalizedFqdn, timeZoneId);
        dbContext.Sites.Add(site);
        await dbContext.SaveChangesAsync(cancellationToken);
        return Result.Success(site.ToSummaryDto());
    }

    public async Task<Result<ExternalOperatorGrantDto>> GrantExternalOperatorAsync(
        TenantId tenantId,
        string operatorEmail,
        string organizationName,
        Guid grantedByUserId,
        DateTimeOffset? expiresAtUtc,
        CancellationToken cancellationToken = default)
    {
        var grant = ExternalOperatorGrant.Grant(tenantId, operatorEmail, organizationName, grantedByUserId, expiresAtUtc);
        dbContext.ExternalOperatorGrants.Add(grant);
        await dbContext.SaveChangesAsync(cancellationToken);
        return Result.Success(grant.ToDto());
    }

    public async Task<Result> RevokeExternalOperatorAsync(
        TenantId tenantId,
        Guid grantId,
        CancellationToken cancellationToken = default)
    {
        var grant = await dbContext.ExternalOperatorGrants
            .FirstOrDefaultAsync(g => g.TenantGuid == tenantId.Value && g.Id == grantId, cancellationToken);

        if (grant is null)
        {
            return Result.Failure(SanadError.NotFound("Tenancy.GrantNotFound", "External operator grant not found."));
        }

        grant.Revoke(DateTimeOffset.UtcNow);
        await dbContext.SaveChangesAsync(cancellationToken);
        return Result.Success();
    }
}

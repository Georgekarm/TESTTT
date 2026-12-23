using Microsoft.Extensions.DependencyInjection;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Tenancy.Application;
using Sanad.Modules.Tenancy.Contracts;

namespace Sanad.Modules.Tenancy;

/// <summary>
/// Isolated implementation of the Tenancy vertical module (PostgreSQL schema: 'tenancy').
/// Tenants, optional MSP grouping, sites, risk policies, and revocable external operator grants.
/// </summary>
public sealed class TenancyModule : ISanadModule
{
    public const string SchemaName = "tenancy";

    public string Name => TenancyModuleContract.ModuleName;

    public string PostgresSchema => SchemaName;

    public void Register(IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddScoped<TenancyService>();
        services.AddScoped<ITenancyQueries>(sp => sp.GetRequiredService<TenancyService>());
    }
}

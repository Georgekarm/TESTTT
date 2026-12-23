using Microsoft.Extensions.DependencyInjection;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Audit.Contracts;
using Sanad.Modules.Audit.Infrastructure;

namespace Sanad.Modules.Audit;

public sealed class AuditModule : ISanadModule
{
    public const string SchemaName = "audit";

    public string Name => AuditModuleContract.ModuleName;

    public string PostgresSchema => SchemaName;

    public void Register(IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddScoped<AuditTrailService>();
        services.AddScoped<IAuditTrailWriter>(sp => sp.GetRequiredService<AuditTrailService>());
    }
}

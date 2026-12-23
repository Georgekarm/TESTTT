using Microsoft.Extensions.DependencyInjection;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Identity.Contracts;
using Sanad.Modules.Identity.Infrastructure;

namespace Sanad.Modules.Identity;

public sealed class IdentityModule : ISanadModule
{
    public const string SchemaName = "iam";

    public string Name => IdentityModuleContract.ModuleName;

    public string PostgresSchema => SchemaName;

    public void Register(IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddScoped<IPasskeyRegistryQueries, PasskeyRegistryQueries>();
    }
}

using Microsoft.Extensions.DependencyInjection;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.NetworkRadar.Contracts;

namespace Sanad.Modules.NetworkRadar;

/// <summary>
/// Isolated implementation of the NetworkRadar vertical module (PostgreSQL schema: 'net').
/// Passive/active asset discovery, Asset Identity Graph, IEEE OUI classification, port exposure, and Rogue device detection.
/// </summary>
public sealed class NetworkRadarModule : ISanadModule
{
    public const string SchemaName = "net";

    public string Name => NetworkRadarModuleContract.ModuleName;

    public string PostgresSchema => SchemaName;

    public void Register(IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
    }
}

using Microsoft.Extensions.DependencyInjection;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.AgentGateway.Contracts;

namespace Sanad.Modules.AgentGateway;

/// <summary>
/// Isolated implementation of the AgentGateway vertical module (PostgreSQL schema: 'agents').
/// SiteSensor enrollment, mTLS certificate lifecycle, gRPC/SignalR channels, and command dispatch.
/// </summary>
public sealed class AgentGatewayModule : ISanadModule
{
    public const string SchemaName = "agents";

    public string Name => AgentGatewayModuleContract.ModuleName;

    public string PostgresSchema => SchemaName;

    public void Register(IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
    }
}

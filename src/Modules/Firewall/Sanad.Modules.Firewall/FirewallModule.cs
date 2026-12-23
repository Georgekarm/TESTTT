using Microsoft.Extensions.DependencyInjection;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Firewall.Contracts;

namespace Sanad.Modules.Firewall;

/// <summary>
/// Isolated implementation of the Firewall vertical module (PostgreSQL schema: 'fw').
/// IFirewallAdapter, FortiGate read-only config audit, visual config diff, and filtered security syslog ingestion.
/// </summary>
public sealed class FirewallModule : ISanadModule
{
    public const string SchemaName = "fw";

    public string Name => FirewallModuleContract.ModuleName;

    public string PostgresSchema => SchemaName;

    public void Register(IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
    }
}

using Microsoft.Extensions.DependencyInjection;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Actions.Contracts;

namespace Sanad.Modules.Actions;

/// <summary>
/// Isolated implementation of the Actions vertical module (PostgreSQL schema: 'act').
/// Typed playbooks, risk classification, 3-lock approvals, canonical envelopes, execution tracking, and rollback.
/// </summary>
public sealed class ActionsModule : ISanadModule
{
    public const string SchemaName = "act";

    public string Name => ActionsModuleContract.ModuleName;

    public string PostgresSchema => SchemaName;

    public void Register(IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
    }
}

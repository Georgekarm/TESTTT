using Microsoft.Extensions.DependencyInjection;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Copilot.Contracts;

namespace Sanad.Modules.Copilot;

/// <summary>
/// Isolated implementation of the Copilot vertical module (PostgreSQL schema: 'ai').
/// Asynchronous Nemotron Nano 9B v2 job queue, pgvector RAG, and strict JSON schema playbook validation.
/// </summary>
public sealed class CopilotModule : ISanadModule
{
    public const string SchemaName = "ai";

    public string Name => CopilotModuleContract.ModuleName;

    public string PostgresSchema => SchemaName;

    public void Register(IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
    }
}

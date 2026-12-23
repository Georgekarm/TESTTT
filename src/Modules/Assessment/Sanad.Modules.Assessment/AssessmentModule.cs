using Microsoft.Extensions.DependencyInjection;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Assessment.Application;
using Sanad.Modules.Assessment.Contracts;

namespace Sanad.Modules.Assessment;

/// <summary>
/// Isolated implementation of the Assessment vertical module (PostgreSQL schema: 'assess').
/// Deterministic IRule scanner, Cyber Digital Twin Breach Simulator, Live NVD/CISA KEV/FIRST EPSS intel, and evidence-linked compliance mapping.
/// </summary>
public sealed class AssessmentModule : ISanadModule
{
    public const string SchemaName = "assess";

    public string Name => AssessmentModuleContract.ModuleName;

    public string PostgresSchema => SchemaName;

    public void Register(IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddSingleton<LiveThreatIntelligenceService>();
    }
}

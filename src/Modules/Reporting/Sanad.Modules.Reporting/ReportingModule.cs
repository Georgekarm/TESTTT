using Microsoft.Extensions.DependencyInjection;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Reporting.Contracts;

namespace Sanad.Modules.Reporting;

/// <summary>
/// Isolated implementation of the Reporting vertical module (PostgreSQL schema: 'report').
/// Arabic (RTL) and English (LTR) 15-minute diagnostic and monthly CEO compliance PDF generation.
/// </summary>
public sealed class ReportingModule : ISanadModule
{
    public const string SchemaName = "report";

    public string Name => ReportingModuleContract.ModuleName;

    public string PostgresSchema => SchemaName;

    public void Register(IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
    }
}

using Microsoft.Extensions.DependencyInjection;

namespace Sanad.BuildingBlocks.SharedKernel;

/// <summary>
/// Contract implemented by every isolated vertical module in the Sanad Control Plane.
/// Each module owns an isolated PostgreSQL schema and never queries another module's tables.
/// </summary>
public interface ISanadModule
{
    string Name { get; }
    string PostgresSchema { get; }
    void Register(IServiceCollection services);
}

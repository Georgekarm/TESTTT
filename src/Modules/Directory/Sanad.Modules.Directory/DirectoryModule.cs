using Microsoft.Extensions.DependencyInjection;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Directory.Contracts;

namespace Sanad.Modules.Directory;

/// <summary>
/// Isolated implementation of the Directory vertical module (PostgreSQL schema: 'dir').
/// Active Directory mirror (OUs, Users, Groups, Computers, GPOs), USN delta sync, and external Drift detection.
/// </summary>
public sealed class DirectoryModule : ISanadModule
{
    public const string SchemaName = "dir";

    public string Name => DirectoryModuleContract.ModuleName;

    public string PostgresSchema => SchemaName;

    public void Register(IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
    }
}

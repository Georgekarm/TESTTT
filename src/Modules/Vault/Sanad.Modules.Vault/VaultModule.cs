using Microsoft.Extensions.DependencyInjection;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Vault.Contracts;

namespace Sanad.Modules.Vault;

/// <summary>
/// Isolated implementation of the Vault vertical module (PostgreSQL schema: 'vault').
/// Client-side AES-256-GCM encrypted Config Vault (WORM S3/R2) and Backup Guardian (Veeam & Windows Server Backup).
/// </summary>
public sealed class VaultModule : ISanadModule
{
    public const string SchemaName = "vault";

    public string Name => VaultModuleContract.ModuleName;

    public string PostgresSchema => SchemaName;

    public void Register(IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
    }
}

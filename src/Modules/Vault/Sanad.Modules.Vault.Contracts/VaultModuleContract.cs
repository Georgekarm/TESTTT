namespace Sanad.Modules.Vault.Contracts;

/// <summary>
/// Public cross-module contract boundary for the Vault module.
/// Client-side AES-256-GCM encrypted Config Vault (WORM S3/R2) and Backup Guardian (Veeam & Windows Server Backup).
/// </summary>
public static class VaultModuleContract
{
    public const string ModuleName = "Vault";
}

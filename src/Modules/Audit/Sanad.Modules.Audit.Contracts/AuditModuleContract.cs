namespace Sanad.Modules.Audit.Contracts;

/// <summary>
/// Public cross-module contract boundary for the Audit module.
/// Per-tenant SHA-256 hash-chained tamper-evident audit ledger and chain integrity verifier.
/// </summary>
public static class AuditModuleContract
{
    public const string ModuleName = "Audit";
}

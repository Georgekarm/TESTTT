using Sanad.BuildingBlocks.SharedKernel;

namespace Sanad.Modules.Audit.Contracts;

public sealed record AuditChainVerificationReport(
    bool IsIntact,
    int CheckedEntries,
    long? FirstTamperedSequence,
    string? FailureReason);

public interface IAuditTrailWriter
{
    Task<long> AppendAsync(
        TenantId tenantId,
        Guid? actorUserId,
        string actionType,
        object payload,
        CancellationToken cancellationToken = default);
}

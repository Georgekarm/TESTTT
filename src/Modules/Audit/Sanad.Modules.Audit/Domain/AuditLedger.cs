using Sanad.BuildingBlocks.Crypto;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Audit.Contracts;

namespace Sanad.Modules.Audit.Domain;

/// <summary>
/// Append-only per-tenant hash-chained audit record.
/// Every entry links cryptographically to its predecessor via SHA-256.
/// </summary>
public sealed class AuditEntry : ITenantScoped
{
    public Guid Id { get; private set; }
    public Guid TenantGuid { get; private set; }
    public TenantId TenantId => new(TenantGuid);
    public long SequenceNumber { get; private set; }
    public Guid? ActorUserId { get; private set; }
    public string ActionType { get; private set; } = string.Empty;
    public string CanonicalPayloadJson { get; private set; } = string.Empty;
    public string PreviousHashSha256 { get; private set; } = HashChainCalculator.GenesisHash;
    public string EntryHashSha256 { get; private set; } = string.Empty;
    public DateTimeOffset OccurredAtUtc { get; private set; }

    private AuditEntry() { }

    public static AuditEntry CreateChained(
        TenantId tenantId,
        long sequenceNumber,
        string previousHashSha256,
        Guid? actorUserId,
        string actionType,
        string canonicalPayloadJson,
        DateTimeOffset occurredAtUtc)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(sequenceNumber, 1L);
        ArgumentException.ThrowIfNullOrWhiteSpace(actionType);
        ArgumentException.ThrowIfNullOrWhiteSpace(previousHashSha256);

        var normalizedPayload = CanonicalJsonSerializer.CanonicalizeJson(canonicalPayloadJson);
        var entryHash = HashChainCalculator.ComputeEntryHash(
            previousHashSha256,
            sequenceNumber,
            tenantId.Value,
            occurredAtUtc,
            actionType,
            normalizedPayload);

        return new AuditEntry
        {
            Id = Guid.CreateVersion7(),
            TenantGuid = tenantId.Value,
            SequenceNumber = sequenceNumber,
            ActorUserId = actorUserId,
            ActionType = actionType.Trim(),
            CanonicalPayloadJson = normalizedPayload,
            PreviousHashSha256 = previousHashSha256,
            EntryHashSha256 = entryHash,
            OccurredAtUtc = occurredAtUtc
        };
    }
}

public static class AuditChainVerifier
{
    public static AuditChainVerificationReport Verify(IReadOnlyList<AuditEntry> orderedEntries)
    {
        ArgumentNullException.ThrowIfNull(orderedEntries);
        if (orderedEntries.Count == 0)
        {
            return new AuditChainVerificationReport(true, 0, null, null);
        }

        var expectedPrevHash = HashChainCalculator.GenesisHash;
        long expectedSeq = 1;

        foreach (var entry in orderedEntries)
        {
            if (entry.SequenceNumber != expectedSeq)
            {
                return new AuditChainVerificationReport(
                    false,
                    (int)(expectedSeq - 1),
                    entry.SequenceNumber,
                    $"Sequence gap detected: expected {expectedSeq}, found {entry.SequenceNumber}.");
            }

            if (!string.Equals(entry.PreviousHashSha256, expectedPrevHash, StringComparison.Ordinal))
            {
                return new AuditChainVerificationReport(
                    false,
                    (int)(expectedSeq - 1),
                    entry.SequenceNumber,
                    $"Broken chain link at sequence {entry.SequenceNumber}: previous hash mismatch.");
            }

            var recomputed = HashChainCalculator.ComputeEntryHash(
                entry.PreviousHashSha256,
                entry.SequenceNumber,
                entry.TenantGuid,
                entry.OccurredAtUtc,
                entry.ActionType,
                entry.CanonicalPayloadJson);

            if (!string.Equals(entry.EntryHashSha256, recomputed, StringComparison.Ordinal))
            {
                return new AuditChainVerificationReport(
                    false,
                    (int)(expectedSeq - 1),
                    entry.SequenceNumber,
                    $"Tampering detected at sequence {entry.SequenceNumber}: entry hash does not match payload.");
            }

            expectedPrevHash = entry.EntryHashSha256;
            expectedSeq++;
        }

        return new AuditChainVerificationReport(true, orderedEntries.Count, null, null);
    }
}

using Sanad.BuildingBlocks.SharedKernel;

namespace Sanad.BuildingBlocks.Outbox;

public interface IIntegrationEvent
{
    Guid EventId { get; }
    TenantId TenantId { get; }
    DateTimeOffset OccurredAtUtc { get; }
}

public sealed record OutboxMessage(
    Guid Id,
    TenantId TenantId,
    string SourceModule,
    string EventType,
    string PayloadJson,
    DateTimeOffset OccurredAtUtc,
    DateTimeOffset? ProcessedAtUtc = null,
    int AttemptCount = 0,
    string? LastError = null);

public interface IOutboxWriter
{
    Task EnqueueAsync(IIntegrationEvent integrationEvent, string sourceModule, CancellationToken cancellationToken = default);
}

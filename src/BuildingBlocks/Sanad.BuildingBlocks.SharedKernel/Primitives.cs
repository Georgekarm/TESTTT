namespace Sanad.BuildingBlocks.SharedKernel;

public readonly record struct TenantId(Guid Value)
{
    public static TenantId New() => new(Guid.CreateVersion7());
    public bool IsEmpty => Value == Guid.Empty;
    public override string ToString() => Value.ToString("D");
}

public readonly record struct SiteId(Guid Value)
{
    public static SiteId New() => new(Guid.CreateVersion7());
    public bool IsEmpty => Value == Guid.Empty;
    public override string ToString() => Value.ToString("D");
}

public readonly record struct AgentId(Guid Value)
{
    public static AgentId New() => new(Guid.CreateVersion7());
    public bool IsEmpty => Value == Guid.Empty;
    public override string ToString() => Value.ToString("D");
}

public interface ITenantScoped
{
    TenantId TenantId { get; }
}

public interface ITenantContext
{
    bool IsResolved { get; }
    TenantId TenantId { get; }
    Guid? UserId { get; }
}

public interface IDomainEvent
{
    Guid EventId { get; }
    DateTimeOffset OccurredAtUtc { get; }
}

public abstract class Entity<TId> where TId : notnull
{
    private readonly List<IDomainEvent> _domainEvents = [];

    protected Entity(TId id)
    {
        Id = id;
    }

    public TId Id { get; }

    public IReadOnlyCollection<IDomainEvent> DomainEvents => _domainEvents.AsReadOnly();

    protected void RaiseDomainEvent(IDomainEvent domainEvent) => _domainEvents.Add(domainEvent);

    public void ClearDomainEvents() => _domainEvents.Clear();
}

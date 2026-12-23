using Microsoft.EntityFrameworkCore;
using Sanad.BuildingBlocks.Crypto;
using Sanad.BuildingBlocks.Persistence;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Audit.Contracts;
using Sanad.Modules.Audit.Domain;

namespace Sanad.Modules.Audit.Infrastructure;

public sealed class AuditDbContext(
    DbContextOptions<AuditDbContext> options,
    ITenantContext tenantContext) : SanadDbContextBase(options, tenantContext)
{
    protected override string SchemaName => AuditModule.SchemaName;

    public DbSet<AuditEntry> Entries => Set<AuditEntry>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<AuditEntry>(b =>
        {
            b.ToTable("audit_entries");
            b.HasKey(x => x.Id);
            b.Property(x => x.TenantGuid).HasColumnName("tenant_id").IsRequired();
            b.Ignore(x => x.TenantId);
            b.Property(x => x.ActionType).HasMaxLength(120).IsRequired();
            b.Property(x => x.PreviousHashSha256).HasMaxLength(64).IsRequired();
            b.Property(x => x.EntryHashSha256).HasMaxLength(64).IsRequired();
            b.HasIndex(x => new { x.TenantGuid, x.SequenceNumber }).IsUnique();
            b.HasQueryFilter(x => !TenantContext.IsResolved || x.TenantGuid == TenantContext.TenantId.Value);
        });
    }
}

public sealed class AuditTrailService(AuditDbContext dbContext) : IAuditTrailWriter
{
    public async Task<long> AppendAsync(
        TenantId tenantId,
        Guid? actorUserId,
        string actionType,
        object payload,
        CancellationToken cancellationToken = default)
    {
        var lastEntry = await dbContext.Entries
            .Where(e => e.TenantGuid == tenantId.Value)
            .OrderByDescending(e => e.SequenceNumber)
            .FirstOrDefaultAsync(cancellationToken);

        var nextSequence = lastEntry is null ? 1L : lastEntry.SequenceNumber + 1;
        var prevHash = lastEntry?.EntryHashSha256 ?? HashChainCalculator.GenesisHash;
        var canonicalPayload = CanonicalJsonSerializer.Canonicalize(payload);

        var entry = AuditEntry.CreateChained(
            tenantId,
            nextSequence,
            prevHash,
            actorUserId,
            actionType,
            canonicalPayload,
            DateTimeOffset.UtcNow);

        dbContext.Entries.Add(entry);
        await dbContext.SaveChangesAsync(cancellationToken);
        return entry.SequenceNumber;
    }

    public async Task<AuditChainVerificationReport> VerifyTenantChainAsync(
        TenantId tenantId,
        CancellationToken cancellationToken = default)
    {
        var entries = await dbContext.Entries
            .AsNoTracking()
            .Where(e => e.TenantGuid == tenantId.Value)
            .OrderBy(e => e.SequenceNumber)
            .ToListAsync(cancellationToken);

        return AuditChainVerifier.Verify(entries);
    }
}

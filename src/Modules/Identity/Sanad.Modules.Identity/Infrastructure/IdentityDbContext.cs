using Microsoft.EntityFrameworkCore;
using Sanad.BuildingBlocks.Persistence;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Identity.Contracts;
using Sanad.Modules.Identity.Domain;

namespace Sanad.Modules.Identity.Infrastructure;

public sealed class IdentityDbContext(
    DbContextOptions<IdentityDbContext> options,
    ITenantContext tenantContext) : SanadDbContextBase(options, tenantContext)
{
    protected override string SchemaName => IdentityModule.SchemaName;

    public DbSet<SanadUser> Users => Set<SanadUser>();
    public DbSet<PasskeyCredential> Passkeys => Set<PasskeyCredential>();
    public DbSet<RefreshTokenRecord> RefreshTokens => Set<RefreshTokenRecord>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<SanadUser>(b =>
        {
            b.ToTable("users");
            b.HasKey(x => x.Id);
            b.Property(x => x.TenantGuid).HasColumnName("tenant_id").IsRequired();
            b.Ignore(x => x.TenantId);
            b.Property(x => x.Email).HasMaxLength(256).IsRequired();
            b.Property(x => x.FullName).HasMaxLength(200).IsRequired();
            b.Property(x => x.Role).HasMaxLength(64).IsRequired();
            b.HasIndex(x => new { x.TenantGuid, x.Email }).IsUnique();
            b.HasQueryFilter(x => !TenantContext.IsResolved || x.TenantGuid == TenantContext.TenantId.Value);
        });

        modelBuilder.Entity<PasskeyCredential>(b =>
        {
            b.ToTable("passkey_credentials");
            b.HasKey(x => x.Id);
            b.Property(x => x.TenantGuid).HasColumnName("tenant_id").IsRequired();
            b.Ignore(x => x.TenantId);
            b.Property(x => x.CredentialIdBase64Url).HasMaxLength(512).IsRequired();
            b.HasIndex(x => new { x.TenantGuid, x.CredentialIdBase64Url }).IsUnique();
            b.HasQueryFilter(x => !TenantContext.IsResolved || x.TenantGuid == TenantContext.TenantId.Value);
        });

        modelBuilder.Entity<RefreshTokenRecord>(b =>
        {
            b.ToTable("refresh_tokens");
            b.HasKey(x => x.Id);
            b.Property(x => x.TenantGuid).HasColumnName("tenant_id").IsRequired();
            b.Ignore(x => x.TenantId);
            b.Property(x => x.TokenHashSha256Hex).HasMaxLength(64).IsRequired();
            b.HasIndex(x => x.TokenHashSha256Hex).IsUnique();
            b.HasQueryFilter(x => !TenantContext.IsResolved || x.TenantGuid == TenantContext.TenantId.Value);
        });
    }
}

public sealed class PasskeyRegistryQueries(IdentityDbContext dbContext) : IPasskeyRegistryQueries
{
    public async Task<PasskeyCredentialSummary?> GetActivePasskeyAsync(
        TenantId tenantId,
        Guid userId,
        string credentialIdBase64Url,
        CancellationToken cancellationToken = default)
    {
        var cred = await dbContext.Passkeys
            .AsNoTracking()
            .FirstOrDefaultAsync(
                p => p.TenantGuid == tenantId.Value
                     && p.UserId == userId
                     && p.CredentialIdBase64Url == credentialIdBase64Url
                     && p.IsActive,
                cancellationToken);

        return cred?.ToSummary();
    }

    public async Task<IReadOnlyList<PasskeyCredentialSummary>> GetTenantApproverPasskeysAsync(
        TenantId tenantId,
        CancellationToken cancellationToken = default)
    {
        var creds = await dbContext.Passkeys
            .AsNoTracking()
            .Where(p => p.TenantGuid == tenantId.Value && p.IsActive)
            .ToListAsync(cancellationToken);

        return creds.Select(c => c.ToSummary()).ToArray();
    }
}

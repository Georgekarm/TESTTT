using Microsoft.EntityFrameworkCore;
using Sanad.BuildingBlocks.Persistence;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Tenancy.Domain;

namespace Sanad.Modules.Tenancy.Infrastructure;

public sealed class TenancyDbContext(
    DbContextOptions<TenancyDbContext> options,
    ITenantContext tenantContext) : SanadDbContextBase(options, tenantContext)
{
    protected override string SchemaName => TenancyModule.SchemaName;

    public DbSet<MspOrganization> MspOrganizations => Set<MspOrganization>();
    public DbSet<Tenant> Tenants => Set<Tenant>();
    public DbSet<Site> Sites => Set<Site>();
    public DbSet<ExternalOperatorGrant> ExternalOperatorGrants => Set<ExternalOperatorGrant>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<MspOrganization>(b =>
        {
            b.ToTable("msp_organizations");
            b.HasKey(x => x.Id);
            b.Property(x => x.NameAr).HasMaxLength(200).IsRequired();
            b.Property(x => x.NameEn).HasMaxLength(200).IsRequired();
        });

        modelBuilder.Entity<Tenant>(b =>
        {
            b.ToTable("tenants");
            b.HasKey(x => x.Id);
            b.Property(x => x.Id).HasColumnName("tenant_id");
            b.Ignore(x => x.TenantId);
            b.Property(x => x.NameAr).HasMaxLength(200).IsRequired();
            b.Property(x => x.NameEn).HasMaxLength(200).IsRequired();
            b.Property(x => x.TargetFrameworksCsv).HasMaxLength(200).IsRequired();
            b.HasQueryFilter(x => !TenantContext.IsResolved || x.Id == TenantContext.TenantId.Value);
        });

        modelBuilder.Entity<Site>(b =>
        {
            b.ToTable("sites");
            b.HasKey(x => x.Id);
            b.Property(x => x.TenantGuid).HasColumnName("tenant_id").IsRequired();
            b.Ignore(x => x.TenantId);
            b.Property(x => x.Name).HasMaxLength(150).IsRequired();
            b.Property(x => x.DomainFqdn).HasMaxLength(255).IsRequired();
            b.Property(x => x.TimeZoneId).HasMaxLength(100).IsRequired();
            b.HasIndex(x => new { x.TenantGuid, x.DomainFqdn }).IsUnique();
            b.HasQueryFilter(x => !TenantContext.IsResolved || x.TenantGuid == TenantContext.TenantId.Value);
        });

        modelBuilder.Entity<ExternalOperatorGrant>(b =>
        {
            b.ToTable("external_operator_grants");
            b.HasKey(x => x.Id);
            b.Property(x => x.TenantGuid).HasColumnName("tenant_id").IsRequired();
            b.Ignore(x => x.TenantId);
            b.Property(x => x.OperatorEmail).HasMaxLength(256).IsRequired();
            b.Property(x => x.OperatorOrganizationName).HasMaxLength(200).IsRequired();
            b.HasIndex(x => new { x.TenantGuid, x.OperatorEmail, x.Status });
            b.HasQueryFilter(x => !TenantContext.IsResolved || x.TenantGuid == TenantContext.TenantId.Value);
        });
    }
}

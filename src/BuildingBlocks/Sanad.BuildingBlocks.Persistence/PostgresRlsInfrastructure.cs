using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Npgsql;
using Sanad.BuildingBlocks.SharedKernel;

namespace Sanad.BuildingBlocks.Persistence;

/// <summary>
/// Scoped ambient tenant context populated strictly from verified JWT/mTLS claims,
/// never from HTTP request bodies or query strings (IDOR prevention).
/// </summary>
public sealed class AmbientTenantContext : ITenantContext
{
    public bool IsResolved { get; private set; }
    public TenantId TenantId { get; private set; }
    public Guid? UserId { get; private set; }
    public bool IsSystemScope { get; private set; }

    public void SetTenant(TenantId tenantId, Guid? userId = null)
    {
        if (tenantId.IsEmpty)
        {
            throw new ArgumentException("TenantId cannot be empty.", nameof(tenantId));
        }

        TenantId = tenantId;
        UserId = userId;
        IsSystemScope = false;
        IsResolved = true;
    }

    public void EnableSystemScope()
    {
        IsSystemScope = true;
        IsResolved = false;
        TenantId = default;
        UserId = null;
    }

    public void Clear()
    {
        IsResolved = false;
        IsSystemScope = false;
        TenantId = default;
        UserId = null;
    }
}

/// <summary>
/// Transaction-safe PostgreSQL RLS session interceptor (MASTER_BLUEPRINT Section 4.3).
/// Sets app.tenant_id with is_local = true so pooled Npgsql connections never leak tenant identity.
/// </summary>
public sealed class PostgresRlsTransactionInterceptor(AmbientTenantContext tenantContext) : DbTransactionInterceptor
{
    public const string TenantSettingKey = "app.tenant_id";

    public override async ValueTask<DbTransaction> TransactionStartedAsync(
        DbConnection connection,
        TransactionEndEventData eventData,
        DbTransaction result,
        CancellationToken cancellationToken = default)
    {
        await ApplyRlsTenantSettingAsync(connection, result, cancellationToken);
        return await base.TransactionStartedAsync(connection, eventData, result, cancellationToken);
    }

    public override DbTransaction TransactionStarted(
        DbConnection connection,
        TransactionEndEventData eventData,
        DbTransaction result)
    {
        ApplyRlsTenantSettingAsync(connection, result, CancellationToken.None).GetAwaiter().GetResult();
        return base.TransactionStarted(connection, eventData, result);
    }

    public async Task ApplyRlsTenantSettingAsync(
        DbConnection connection,
        DbTransaction transaction,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(transaction);

        if (tenantContext.IsSystemScope)
        {
            return;
        }

        if (!tenantContext.IsResolved || tenantContext.TenantId.IsEmpty)
        {
            throw new InvalidOperationException(
                "RLS fail-closed violation: Attempted to start a tenant database transaction without a resolved TenantId.");
        }

        await using var cmd = connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = "SELECT set_config('app.tenant_id', @tenant_id, true);";

        var parameter = cmd.CreateParameter();
        parameter.ParameterName = "@tenant_id";
        parameter.Value = tenantContext.TenantId.Value.ToString("D");
        cmd.Parameters.Add(parameter);

        await cmd.ExecuteNonQueryAsync(cancellationToken);
    }

    /// <summary>
    /// Helper for executing raw Npgsql commands under strict transaction-local RLS enforcement.
    /// </summary>
    public static async Task ExecuteWithRlsAsync(
        NpgsqlConnection connection,
        TenantId tenantId,
        Func<NpgsqlTransaction, CancellationToken, Task> work,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(work);

        if (tenantId.IsEmpty)
        {
            throw new ArgumentException("TenantId cannot be empty.", nameof(tenantId));
        }

        await using var tx = await connection.BeginTransactionAsync(cancellationToken);
        await using (var setCmd = new NpgsqlCommand("SELECT set_config('app.tenant_id', @tid, true);", connection, tx))
        {
            setCmd.Parameters.AddWithValue("tid", tenantId.Value.ToString("D"));
            await setCmd.ExecuteNonQueryAsync(cancellationToken);
        }

        await work(tx, cancellationToken);
        await tx.CommitAsync(cancellationToken);
    }
}

public abstract class SanadDbContextBase(
    DbContextOptions options,
    ITenantContext tenantContext) : DbContext(options)
{
    protected abstract string SchemaName { get; }
    protected ITenantContext TenantContext => tenantContext;

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        modelBuilder.HasDefaultSchema(SchemaName);
        base.OnModelCreating(modelBuilder);
    }

    public override Task<int> SaveChangesAsync(CancellationToken cancellationToken = default)
    {
        EnforceTenantWriteIsolation();
        return base.SaveChangesAsync(cancellationToken);
    }

    public override int SaveChanges()
    {
        EnforceTenantWriteIsolation();
        return base.SaveChanges();
    }

    private void EnforceTenantWriteIsolation()
    {
        if (!tenantContext.IsResolved)
        {
            return;
        }

        foreach (var entry in ChangeTracker.Entries<ITenantScoped>())
        {
            if (entry.State is EntityState.Added or EntityState.Modified or EntityState.Deleted &&
                entry.Entity.TenantId != tenantContext.TenantId)
            {
                throw new InvalidOperationException(
                    $"Cross-tenant write blocked: Entity belongs to '{entry.Entity.TenantId}' but ambient context is '{tenantContext.TenantId}'.");
            }
        }
    }
}

using Amazon.Runtime;
using Amazon.S3;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Npgsql;
using StackExchange.Redis;

namespace Sanad.Api.Infrastructure;

public sealed class PostgresRlsSafeHealthCheck(IConfiguration configuration) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(
        HealthCheckContext context,
        CancellationToken cancellationToken = default)
    {
        var connectionString = configuration.GetConnectionString("PostgresRuntime");
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            return HealthCheckResult.Unhealthy("ConnectionStrings:PostgresRuntime is not configured.");
        }

        try
        {
            await using var connection = new NpgsqlConnection(connectionString);
            await connection.OpenAsync(cancellationToken);

            await using var command = new NpgsqlCommand(
                "SELECT current_user, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user;",
                connection);

            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
            {
                return HealthCheckResult.Unhealthy("Unable to inspect current PostgreSQL role metadata.");
            }

            var roleName = reader.GetString(0);
            var isSuperUser = reader.GetBoolean(1);
            var canBypassRls = reader.GetBoolean(2);

            if (isSuperUser || canBypassRls)
            {
                return HealthCheckResult.Unhealthy(
                    $"SECURITY VIOLATION: Runtime DB role '{roleName}' has rolsuper={isSuperUser} or rolbypassrls={canBypassRls}. Runtime role must strictly enforce RLS.");
            }

            return HealthCheckResult.Healthy($"PostgreSQL connected securely as RLS-enforced role '{roleName}'.");
        }
        catch (Exception ex)
        {
            return HealthCheckResult.Unhealthy($"PostgreSQL readiness probe failed: {ex.Message}");
        }
    }
}

public sealed class RedisHealthCheck(IConfiguration configuration) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(
        HealthCheckContext context,
        CancellationToken cancellationToken = default)
    {
        var redisConnection = configuration.GetConnectionString("Redis");
        if (string.IsNullOrWhiteSpace(redisConnection))
        {
            return HealthCheckResult.Unhealthy("ConnectionStrings:Redis is not configured.");
        }

        try
        {
            var options = ConfigurationOptions.Parse(redisConnection);
            options.ConnectTimeout = 2000;
            options.AbortOnConnectFail = true;

            await using var multiplexer = await ConnectionMultiplexer.ConnectAsync(options);
            var latency = await multiplexer.GetDatabase().PingAsync();
            return HealthCheckResult.Healthy($"Redis PING succeeded in {latency.TotalMilliseconds:F1} ms.");
        }
        catch (Exception ex)
        {
            return HealthCheckResult.Unhealthy($"Redis readiness probe failed: {ex.Message}");
        }
    }
}

public sealed class VaultS3HealthCheck(IConfiguration configuration) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(
        HealthCheckContext context,
        CancellationToken cancellationToken = default)
    {
        var endpoint = configuration["VaultS3:Endpoint"];
        var accessKey = configuration["VaultS3:AccessKey"];
        var secretKey = configuration["VaultS3:SecretKey"];

        if (string.IsNullOrWhiteSpace(endpoint) ||
            string.IsNullOrWhiteSpace(accessKey) ||
            string.IsNullOrWhiteSpace(secretKey))
        {
            return HealthCheckResult.Unhealthy("VaultS3 endpoint or credentials are not configured.");
        }

        try
        {
            var s3Config = new AmazonS3Config
            {
                ServiceURL = endpoint,
                ForcePathStyle = true,
                Timeout = TimeSpan.FromSeconds(3),
                MaxErrorRetry = 0
            };

            using var client = new AmazonS3Client(new BasicAWSCredentials(accessKey, secretKey), s3Config);
            var buckets = await client.ListBucketsAsync(cancellationToken);
            var count = buckets.Buckets?.Count ?? 0;
            return HealthCheckResult.Healthy($"S3 Config Vault reachable ({count} buckets visible).");
        }
        catch (Exception ex)
        {
            return HealthCheckResult.Unhealthy($"S3 Config Vault readiness probe failed: {ex.Message}");
        }
    }
}

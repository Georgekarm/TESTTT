using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Sanad.Api.Endpoints;
using Sanad.Api.Gateway;
using Sanad.Api.Infrastructure;
using Sanad.BuildingBlocks.Persistence;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Actions;
using Sanad.Modules.AgentGateway;
using Sanad.Modules.Assessment;
using Sanad.Modules.Audit;
using Sanad.Modules.Copilot;
using Sanad.Modules.Directory;
using Sanad.Modules.Firewall;
using Sanad.Modules.Identity;
using Sanad.Modules.NetworkRadar;
using Sanad.Modules.Notifications;
using Sanad.Modules.Reporting;
using Sanad.Modules.Tenancy;
using Sanad.Modules.Vault;

var builder = WebApplication.CreateBuilder(args);

ISanadModule[] modules =
[
    new TenancyModule(),
    new IdentityModule(),
    new AgentGatewayModule(),
    new DirectoryModule(),
    new ActionsModule(),
    new NetworkRadarModule(),
    new FirewallModule(),
    new VaultModule(),
    new AssessmentModule(),
    new CopilotModule(),
    new NotificationsModule(),
    new ReportingModule(),
    new AuditModule()
];

foreach (var module in modules)
{
    module.Register(builder.Services);
    builder.Services.AddSingleton(module);
}

builder.Services.AddScoped<AmbientTenantContext>();
builder.Services.AddScoped<ITenantContext>(sp => sp.GetRequiredService<AmbientTenantContext>());
builder.Services.AddSingleton<AgentSequenceCoordinator>();
builder.Services.AddSingleton<SanadJwtAuthority>();
builder.Services.AddSingleton(_ =>
    new SanadControlPlaneStore(builder.Configuration["SANAD_SQLITE_PATH"] ?? Environment.GetEnvironmentVariable("SANAD_SQLITE_PATH")));

var allowedOrigins = (builder.Configuration["SANAD_ALLOWED_ORIGINS"] ?? "http://localhost:3000,http://127.0.0.1:3000")
    .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

builder.Services.AddCors(options =>
{
    options.AddPolicy("SanadFrontend", policy =>
    {
        policy.WithOrigins(allowedOrigins)
              .AllowAnyHeader()
              .AllowAnyMethod();
    });
});

builder.Services.AddGrpc();
builder.Services.AddSignalR();

builder.Services.AddHealthChecks()
    .AddCheck<PostgresRlsSafeHealthCheck>("postgres_rls_runtime", tags: ["ready"])
    .AddCheck<RedisHealthCheck>("redis", tags: ["ready"])
    .AddCheck<VaultS3HealthCheck>("vault_s3", tags: ["ready"]);

var app = builder.Build();

app.UseCors("SanadFrontend");

app.Use(async (context, next) =>
{
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["X-Frame-Options"] = "DENY";
    context.Response.Headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
    context.Response.Headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'";
    await next();
});

app.MapGet("/health/live", () => Results.Ok(new
{
    status = "Healthy",
    product = "Sanad Control Plane (.NET 10)",
    moduleCount = modules.Length,
    timestampUtc = DateTimeOffset.UtcNow
}));

app.MapHealthChecks("/health/ready", new HealthCheckOptions
{
    Predicate = registration => registration.Tags.Contains("ready"),
    ResponseWriter = async (context, report) =>
    {
        context.Response.ContentType = "application/json; charset=utf-8";
        var payload = new
        {
            status = report.Status.ToString(),
            totalDurationMs = report.TotalDuration.TotalMilliseconds,
            checks = report.Entries.ToDictionary(
                e => e.Key,
                e => new
                {
                    status = e.Value.Status.ToString(),
                    description = e.Value.Description,
                    durationMs = e.Value.Duration.TotalMilliseconds
                })
        };
        await context.Response.WriteAsJsonAsync(payload);
    }
});

app.MapGet("/api/v1/system/modules", (IEnumerable<ISanadModule> registeredModules) =>
    Results.Ok(registeredModules.Select(m => new
    {
        module = m.Name,
        postgresSchema = m.PostgresSchema
    })));

app.MapWeek2Endpoints();
app.MapDeepTechSimulationEndpoints();
app.MapAuthAndSecurityEndpoints();
app.MapPhase1And2ControlPlaneEndpoints();

app.MapGrpcService<AgentGrpcGatewayService>();
app.MapHub<AgentFallbackHub>("/hubs/agent-fallback");

await app.RunAsync();

public partial class Program;

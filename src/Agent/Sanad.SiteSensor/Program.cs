using Sanad.SiteSensor.Handlers;

namespace Sanad.SiteSensor;

public enum SiteSensorOperatingMode
{
    ReadOnlyAssessor = 1,
    DelegatedOperator = 2
}

public sealed class SiteSensorOptions
{
    public const string SectionName = "SiteSensor";

    /// <summary>
    /// Defaults strictly to ReadOnlyAssessor (15-minute diagnostic mode).
    /// Mutation handlers cannot execute unless explicitly switched to DelegatedOperator.
    /// </summary>
    public SiteSensorOperatingMode Mode { get; init; } = SiteSensorOperatingMode.ReadOnlyAssessor;

    public string GatewayEndpoint { get; init; } = "https://agent.sanad.local";
    public string LocalBufferPath { get; init; } = Path.Combine(AppContext.BaseDirectory, "sanad-buffer.db");
}

public sealed partial class SiteSensorWorker(
    ILogger<SiteSensorWorker> logger,
    IConfiguration configuration) : BackgroundService
{
    [LoggerMessage(Level = LogLevel.Information, Message = "Sanad SiteSensor starting in {OperatingMode} mode (Gateway: {GatewayEndpoint}).")]
    private static partial void LogSensorStarting(ILogger logger, SiteSensorOperatingMode operatingMode, string gatewayEndpoint);

    [LoggerMessage(Level = LogLevel.Debug, Message = "SiteSensor heartbeat tick ({OperatingMode}).")]
    private static partial void LogHeartbeatTick(ILogger logger, SiteSensorOperatingMode operatingMode);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var options = configuration.GetSection(SiteSensorOptions.SectionName).Get<SiteSensorOptions>()
            ?? new SiteSensorOptions();

        LogSensorStarting(logger, options.Mode, options.GatewayEndpoint);

        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        while (!stoppingToken.IsCancellationRequested && await timer.WaitForNextTickAsync(stoppingToken))
        {
            LogHeartbeatTick(logger, options.Mode);
        }
    }
}

public static class Program
{
    public static async Task Main(string[] args)
    {
        var builder = Host.CreateApplicationBuilder(args);
        builder.Services.AddWindowsService(options =>
        {
            options.ServiceName = "SanadSiteSensor";
        });
        builder.Services.AddSingleton<CompiledActionHandlerRegistry>();
        builder.Services.AddHostedService<SiteSensorWorker>();

        var host = builder.Build();
        await host.RunAsync();
    }
}

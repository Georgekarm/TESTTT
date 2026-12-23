namespace Sanad.Workers;

public sealed partial class OutboxDispatcherWorker(ILogger<OutboxDispatcherWorker> logger) : BackgroundService
{
    [LoggerMessage(Level = LogLevel.Information, Message = "Sanad Background Workers started (Outbox, Deterministic Rules, Reports, Async AI Queue).")]
    private static partial void LogWorkersStarted(ILogger logger);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Outbox poll tick.")]
    private static partial void LogOutboxTick(ILogger logger);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        LogWorkersStarted(logger);
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
        while (!stoppingToken.IsCancellationRequested && await timer.WaitForNextTickAsync(stoppingToken))
        {
            LogOutboxTick(logger);
        }
    }
}

public static class Program
{
    public static async Task Main(string[] args)
    {
        var builder = Host.CreateApplicationBuilder(args);
        builder.Services.AddHostedService<OutboxDispatcherWorker>();
        var host = builder.Build();
        await host.RunAsync();
    }
}

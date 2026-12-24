using System.Globalization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Sanad.SiteSensor;
using Sanad.SiteSensor.Collectors;
using Sanad.SiteSensor.Comms;
using Sanad.SiteSensor.Execution;

var options = SiteSensorRuntimeOptions.Parse(args);

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(svc => svc.ServiceName = "SanadSiteSensor");
builder.Services.AddSingleton(options);
builder.Services.AddSingleton<SignedJobVerifierAndExecutor>();
builder.Services.AddHostedService<SiteSensorWorker>();

var host = builder.Build();
await host.RunAsync();

namespace Sanad.SiteSensor
{
public sealed record SiteSensorRuntimeOptions(
    Uri ControlPlaneUri,
    string AgentToken,
    string? AgentId,
    string Mode,
    int PollIntervalSeconds,
    bool RunOnce)
{
    public static SiteSensorRuntimeOptions Parse(string[] cliArgs)
    {
        string? apiUrl = Environment.GetEnvironmentVariable("SANAD_API_URL");
        string? token = Environment.GetEnvironmentVariable("SANAD_AGENT_TOKEN");
        string? agentId = Environment.GetEnvironmentVariable("SANAD_AGENT_ID");
        string mode = Environment.GetEnvironmentVariable("SANAD_AGENT_MODE") ?? "ReadOnlyAssessor";
        int intervalSec = 15;
        bool runOnce = false;

        for (int i = 0; i < cliArgs.Length; i++)
        {
            var arg = cliArgs[i];
            if (arg == "--api-url" && i + 1 < cliArgs.Length) apiUrl = cliArgs[++i];
            else if (arg == "--token" && i + 1 < cliArgs.Length) token = cliArgs[++i];
            else if (arg == "--agent-id" && i + 1 < cliArgs.Length) agentId = cliArgs[++i];
            else if (arg == "--mode" && i + 1 < cliArgs.Length) mode = cliArgs[++i];
            else if (arg == "--interval-sec" && i + 1 < cliArgs.Length && int.TryParse(cliArgs[++i], CultureInfo.InvariantCulture, out var sec))
                intervalSec = Math.Clamp(sec, 5, 300);
            else if (arg == "--once") runOnce = true;
        }

        var normalizedMode = string.Equals(mode, "DelegatedOperator", StringComparison.OrdinalIgnoreCase)
            ? "DelegatedOperator"
            : "ReadOnlyAssessor";

        var uri = Uri.TryCreate(apiUrl, UriKind.Absolute, out var parsed)
            ? parsed
            : new Uri("http://localhost:3000");

        return new SiteSensorRuntimeOptions(uri, token ?? string.Empty, agentId, normalizedMode, intervalSec, runOnce);
    }
}

public sealed class SiteSensorWorker(
    ILogger<SiteSensorWorker> logger,
    SiteSensorRuntimeOptions options,
    SignedJobVerifierAndExecutor executor,
    IHostApplicationLifetime lifetime) : BackgroundService
{
    private static readonly Action<ILogger, string, string, Exception?> LogStartup =
        LoggerMessage.Define<string, string>(
            LogLevel.Information,
            new EventId(1001, nameof(SiteSensorWorker)),
            "Sanad.SiteSensor started. Target={ControlPlane} Mode={Mode} (Outbound-Only Zero-Inbound-Port)");

    private static readonly Action<ILogger, string, int, int, Exception?> LogTelemetryPushed =
        LoggerMessage.Define<string, int, int>(
            LogLevel.Information,
            new EventId(1002, nameof(SiteSensorWorker)),
            "Live telemetry pushed for Sensor={SensorId} (IPs={IpCount}, ARPNeighbors={ArpCount})");

    private static readonly Action<ILogger, string, string, bool, Exception?> LogJobReported =
        LoggerMessage.Define<string, string, bool>(
            LogLevel.Information,
            new EventId(1003, nameof(SiteSensorWorker)),
            "Signed job {JobId} ({ActionCode}) executed & reported. Succeeded={Succeeded}");

    private static readonly Action<ILogger, string, Exception?> LogWarningMsg =
        LoggerMessage.Define<string>(
            LogLevel.Warning,
            new EventId(1004, nameof(SiteSensorWorker)),
            "SiteSensor warning: {Message}");

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        LogStartup(logger, options.ControlPlaneUri.ToString(), options.Mode, null);

        if (string.IsNullOrWhiteSpace(options.AgentToken))
        {
            LogWarningMsg(logger, "SANAD_AGENT_TOKEN is not set. Enroll a SiteSensor in the Sanad Dashboard and pass --token <ONE_TIME_TOKEN>.", null);
            if (options.RunOnce)
            {
                lifetime.StopApplication();
            }
            return;
        }

        using var client = new ControlPlaneHttpClient(options.ControlPlaneUri, options.AgentToken, options.AgentId);

        do
        {
            try
            {
                // 1. Collect & push REAL host/network telemetry
                var snapshot = await LocalMachineTelemetryCollector.CollectAsync(options.Mode, stoppingToken);
                var (ok, confirmedSensorId, err) = await client.SendTelemetryAsync(snapshot, stoppingToken);
                if (ok)
                {
                    LogTelemetryPushed(logger, confirmedSensorId ?? options.AgentId ?? "enrolled", snapshot.IpAddresses.Count, snapshot.ArpNeighbors.Count, null);
                }
                else
                {
                    LogWarningMsg(logger, $"Telemetry push failed: {err}", null);
                }

                // 2. Poll signed jobs from Control Plane
                var polled = await client.PollQueuedJobsAsync(stoppingToken);
                if (polled is not null && polled.Jobs.Count > 0)
                {
                    foreach (var job in polled.Jobs)
                    {
                        var result = await executor.VerifyAndExecuteAsync(job, polled.SensorId, options.Mode, stoppingToken);
                        await client.ReportJobCompletionAsync(job.Id, result.Succeeded, result.Transcript, stoppingToken);
                        LogJobReported(logger, job.Id, job.ActionCode, result.Succeeded, null);
                    }
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }

            if (options.RunOnce)
            {
                lifetime.StopApplication();
                break;
            }

            await Task.Delay(TimeSpan.FromSeconds(options.PollIntervalSeconds), stoppingToken);
        }
        while (!stoppingToken.IsCancellationRequested);
    }
}
}

using System.Globalization;
using System.Net.Http.Json;
using System.Text.Json;
using Sanad.SiteSensor.Collectors;
using Sanad.SiteSensor.Execution;

namespace Sanad.SiteSensor.Comms;

public sealed record PolledJobsResponse(string SensorId, string TenantSlug, IReadOnlyList<QueuedSignedSensorJob> Jobs);

/// <summary>
/// Outbound-only HTTPS/HTTP API client for Sanad.SiteSensor.
/// Authenticates strictly using the X-Sanad-Agent-Token header (never stores plaintext secrets in source).
/// </summary>
public sealed class ControlPlaneHttpClient : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private readonly HttpClient _http;

    public ControlPlaneHttpClient(Uri baseApiUri, string agentToken, string? agentId = null)
    {
        _http = new HttpClient
        {
            BaseAddress = baseApiUri,
            Timeout = TimeSpan.FromSeconds(15)
        };
        _http.DefaultRequestHeaders.Add("X-Sanad-Agent-Token", agentToken);
        if (!string.IsNullOrWhiteSpace(agentId))
        {
            _http.DefaultRequestHeaders.Add("X-Sanad-Agent-Id", agentId);
        }
    }

    public async Task<(bool Ok, string? SensorId, string? Error)> SendTelemetryAsync(
        LocalTelemetrySnapshot snapshot,
        CancellationToken ct)
    {
        try
        {
            using var resp = await _http.PostAsJsonAsync("/api/v1/agent/telemetry", snapshot, JsonOptions, ct);
            if (!resp.IsSuccessStatusCode)
            {
                return (false, null, $"HTTP {(int)resp.StatusCode} ({resp.ReasonPhrase})");
            }

            var doc = await resp.Content.ReadFromJsonAsync<JsonElement>(JsonOptions, ct);
            var sensorId = doc.TryGetProperty("sensorId", out var sid) ? sid.GetString() : null;
            return (true, sensorId, null);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return (false, null, ex.Message);
        }
    }

    public async Task<PolledJobsResponse?> PollQueuedJobsAsync(CancellationToken ct)
    {
        try
        {
            using var resp = await _http.GetAsync("/api/v1/agent/jobs", ct);
            if (!resp.IsSuccessStatusCode) return null;

            var doc = await resp.Content.ReadFromJsonAsync<JsonElement>(JsonOptions, ct);
            var sensorId = doc.TryGetProperty("sensorId", out var s) ? s.GetString() ?? "unknown" : "unknown";
            var tenantSlug = doc.TryGetProperty("tenantSlug", out var t) ? t.GetString() ?? "unknown" : "unknown";
            var jobs = new List<QueuedSignedSensorJob>();

            if (doc.TryGetProperty("jobs", out var arr) && arr.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in arr.EnumerateArray())
                {
                    var id = el.TryGetProperty("id", out var idEl) ? idEl.GetString() ?? "" : "";
                    if (string.IsNullOrWhiteSpace(id)) continue;

                    var issued = el.TryGetProperty("issuedAtUtc", out var issEl) && DateTimeOffset.TryParse(issEl.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var issDt)
                        ? issDt : DateTimeOffset.UtcNow;
                    var expires = el.TryGetProperty("expiresAtUtc", out var expEl) && DateTimeOffset.TryParse(expEl.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var expDt)
                        ? expDt : DateTimeOffset.UtcNow.AddMinutes(15);

                    jobs.Add(new QueuedSignedSensorJob(
                        Id: id,
                        TenantSlug: el.TryGetProperty("tenantSlug", out var tsEl) ? tsEl.GetString() ?? tenantSlug : tenantSlug,
                        ApprovalId: el.TryGetProperty("approvalId", out var aprEl) ? aprEl.GetString() ?? "" : "",
                        TargetSensorId: el.TryGetProperty("targetSensorId", out var tsidEl) && tsidEl.ValueKind == JsonValueKind.String ? tsidEl.GetString() : null,
                        ActionCode: el.TryGetProperty("actionCode", out var acEl) ? acEl.GetString() ?? "" : "",
                        TargetScope: el.TryGetProperty("targetScope", out var scEl) ? scEl.GetString() ?? "" : "",
                        PayloadSha256: el.TryGetProperty("payloadSha256", out var shaEl) ? shaEl.GetString() ?? "" : "",
                        Nonce: el.TryGetProperty("nonce", out var nEl) ? nEl.GetString() ?? "" : "",
                        IssuedAtUtc: issued,
                        ExpiresAtUtc: expires,
                        RequiredApprovalLevel: el.TryGetProperty("requiredApprovalLevel", out var lvlEl) ? lvlEl.GetString() ?? "SingleApprover" : "SingleApprover",
                        Ed25519Signature: el.TryGetProperty("ed25519Signature", out var sigEl) ? sigEl.GetString() ?? "" : ""));
                }
            }

            return new PolledJobsResponse(sensorId, tenantSlug, jobs);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return null;
        }
    }

    public async Task<bool> ReportJobCompletionAsync(string jobId, bool succeeded, string transcript, CancellationToken ct)
    {
        try
        {
            using var resp = await _http.PostAsJsonAsync(
                $"/api/v1/agent/jobs/{Uri.EscapeDataString(jobId)}/complete",
                new { success = succeeded, succeeded, transcript },
                JsonOptions,
                ct);
            return resp.IsSuccessStatusCode;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return false;
        }
    }

    public void Dispose() => _http.Dispose();
}

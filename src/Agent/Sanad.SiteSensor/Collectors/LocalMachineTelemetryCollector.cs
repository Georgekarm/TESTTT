using System.Diagnostics;
using System.Globalization;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace Sanad.SiteSensor.Collectors;

public sealed record ArpNeighborEntry(string Ip, string Mac, string? InterfaceName);
public sealed record HostServiceEntry(string Name, string Status);
public sealed record HostFirewallRuleEntry(string Name, string Direction, string Action, string? Port, bool Enabled);
public sealed record HostLocalUserEntry(string Name, bool Enabled);

public sealed record LocalTelemetrySnapshot(
    string HostName,
    string OsVersion,
    string AgentMode,
    IReadOnlyList<string> IpAddresses,
    IReadOnlyList<ArpNeighborEntry> ArpNeighbors,
    IReadOnlyList<HostServiceEntry> Services,
    IReadOnlyList<HostFirewallRuleEntry> FirewallRules,
    IReadOnlyList<HostLocalUserEntry> LocalUsers,
    DateTimeOffset CollectedAtUtc);

/// <summary>
/// Collects real, read-only local host & network telemetry from the machine running Sanad.SiteSensor.
/// Zero hardcoded or fabricated records; works natively on Windows (with PowerShell/Win32 probes)
/// and gracefully collects real OS/IP/ARP telemetry on Linux/macOS during local verification.
/// </summary>
public static class LocalMachineTelemetryCollector
{
    public static async Task<LocalTelemetrySnapshot> CollectAsync(string agentMode, CancellationToken ct)
    {
        var hostName = Environment.MachineName;
        var osVersion = $"{RuntimeInformation.OSDescription.Trim()} ({RuntimeInformation.OSArchitecture})";
        var ipAddresses = CollectLocalIpv4Addresses();
        var arpNeighbors = await CollectArpNeighborsAsync(ct);

        IReadOnlyList<HostServiceEntry> services = [];
        IReadOnlyList<HostFirewallRuleEntry> firewallRules = [];
        IReadOnlyList<HostLocalUserEntry> localUsers = [];

        if (OperatingSystem.IsWindows())
        {
            services = await CollectWindowsServicesAsync(ct);
            firewallRules = await CollectWindowsFirewallRulesAsync(ct);
            localUsers = await CollectWindowsLocalUsersAsync(ct);
        }

        return new LocalTelemetrySnapshot(
            HostName: hostName,
            OsVersion: osVersion,
            AgentMode: agentMode,
            IpAddresses: ipAddresses,
            ArpNeighbors: arpNeighbors,
            Services: services,
            FirewallRules: firewallRules,
            LocalUsers: localUsers,
            CollectedAtUtc: DateTimeOffset.UtcNow);
    }

    private static List<string> CollectLocalIpv4Addresses()
    {
        var list = new List<string>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                foreach (var addr in nic.GetIPProperties().UnicastAddresses)
                {
                    if (addr.Address.AddressFamily == AddressFamily.InterNetwork)
                    {
                        var ip = addr.Address.ToString();
                        if (!list.Contains(ip, StringComparer.Ordinal))
                        {
                            list.Add(ip);
                        }
                    }
                }
            }
        }
        catch
        {
            // Ignore restricted NIC enumerations
        }

        return list;
    }

    private static async Task<List<ArpNeighborEntry>> CollectArpNeighborsAsync(CancellationToken ct)
    {
        var results = new List<ArpNeighborEntry>();
        try
        {
            if (OperatingSystem.IsLinux() && File.Exists("/proc/net/arp"))
            {
                var lines = await File.ReadAllLinesAsync("/proc/net/arp", ct);
                foreach (var line in lines.Skip(1))
                {
                    var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length >= 6 && parts[3] != "00:00:00:00:00:00")
                    {
                        results.Add(new ArpNeighborEntry(parts[0], parts[3].ToUpperInvariant(), parts[5]));
                    }
                    if (results.Count >= 40) break;
                }
                return results;
            }

            var output = await RunProcessCaptureAsync("arp", ["-a"], 5000, ct);
            if (!string.IsNullOrWhiteSpace(output))
            {
                foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
                {
                    var parts = raw.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length >= 2)
                    {
                        var ip = parts[0].Trim('(', ')');
                        var mac = parts.FirstOrDefault(p => p.Contains('-', StringComparison.Ordinal) || p.Contains(':', StringComparison.Ordinal));
                        if (!string.IsNullOrWhiteSpace(mac) && ip.Count(c => c == '.') == 3)
                        {
                            results.Add(new ArpNeighborEntry(ip, mac.Replace('-', ':').ToUpperInvariant(), null));
                        }
                    }
                    if (results.Count >= 40) break;
                }
            }
        }
        catch
        {
            // ARP table may not be available in minimal containers
        }

        return results;
    }

    private static async Task<List<HostServiceEntry>> CollectWindowsServicesAsync(CancellationToken ct)
    {
        var list = new List<HostServiceEntry>();
        var json = await RunWindowsPowerShellJsonAsync(
            "Get-Service | Select-Object -First 25 Name, @{Name='Status';Expression={$_.Status.ToString()}} | ConvertTo-Json -Compress",
            ct);
        if (string.IsNullOrWhiteSpace(json)) return list;

        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in doc.RootElement.EnumerateArray())
                {
                    var name = el.TryGetProperty("Name", out var n) ? n.GetString() : null;
                    var status = el.TryGetProperty("Status", out var s) ? s.GetString() : "Unknown";
                    if (!string.IsNullOrWhiteSpace(name))
                    {
                        list.Add(new HostServiceEntry(name, status ?? "Unknown"));
                    }
                }
            }
        }
        catch
        {
            // Ignore parse issues on restricted hosts
        }

        return list;
    }

    private static async Task<List<HostFirewallRuleEntry>> CollectWindowsFirewallRulesAsync(CancellationToken ct)
    {
        var list = new List<HostFirewallRuleEntry>();
        var json = await RunWindowsPowerShellJsonAsync(
            "Get-NetFirewallRule -Enabled True | Select-Object -First 25 DisplayName, @{Name='Direction';Expression={$_.Direction.ToString()}}, @{Name='Action';Expression={$_.Action.ToString()}}, @{Name='Enabled';Expression={$_.Enabled.ToString()}} | ConvertTo-Json -Compress",
            ct);
        if (string.IsNullOrWhiteSpace(json)) return list;

        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in doc.RootElement.EnumerateArray())
                {
                    var name = el.TryGetProperty("DisplayName", out var n) ? n.GetString() : null;
                    var dir = el.TryGetProperty("Direction", out var d) ? d.GetString() : "Inbound";
                    var act = el.TryGetProperty("Action", out var a) ? a.GetString() : "Allow";
                    var en = el.TryGetProperty("Enabled", out var e) && string.Equals(e.GetString(), "True", StringComparison.OrdinalIgnoreCase);
                    if (!string.IsNullOrWhiteSpace(name))
                    {
                        list.Add(new HostFirewallRuleEntry(name, dir ?? "Inbound", act ?? "Allow", null, en));
                    }
                }
            }
        }
        catch
        {
            // Ignore parse issues on restricted hosts
        }

        return list;
    }

    private static async Task<List<HostLocalUserEntry>> CollectWindowsLocalUsersAsync(CancellationToken ct)
    {
        var list = new List<HostLocalUserEntry>();
        var json = await RunWindowsPowerShellJsonAsync(
            "Get-LocalUser | Select-Object -First 25 Name, Enabled | ConvertTo-Json -Compress",
            ct);
        if (string.IsNullOrWhiteSpace(json)) return list;

        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in doc.RootElement.EnumerateArray())
                {
                    var name = el.TryGetProperty("Name", out var n) ? n.GetString() : null;
                    var enabled = el.TryGetProperty("Enabled", out var e) && e.ValueKind == JsonValueKind.True;
                    if (!string.IsNullOrWhiteSpace(name))
                    {
                        list.Add(new HostLocalUserEntry(name, enabled));
                    }
                }
            }
        }
        catch
        {
            // Ignore parse issues on restricted hosts
        }

        return list;
    }

    private static Task<string?> RunWindowsPowerShellJsonAsync(string command, CancellationToken ct) =>
        RunProcessCaptureAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command], 8000, ct);

    private static async Task<string?> RunProcessCaptureAsync(
        string fileName,
        IReadOnlyList<string> args,
        int timeoutMs,
        CancellationToken ct)
    {
        using var proc = new Process();
        proc.StartInfo = new ProcessStartInfo
        {
            FileName = fileName,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        foreach (var arg in args)
        {
            proc.StartInfo.ArgumentList.Add(arg);
        }

        if (!proc.Start()) return null;

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        var stdoutTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
        await proc.WaitForExitAsync(cts.Token);
        var stdout = await stdoutTask;
        return proc.ExitCode == 0 ? stdout.Trim() : null;
    }
}

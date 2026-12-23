using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Firewall.Contracts;

namespace Sanad.Modules.Firewall.Application;

/// <summary>
/// Production FortiGate Intelligence Engine (MASTER_BLUEPRINT Section 9):
/// - SSRF-hardened target endpoint validation
/// - FortiOS CMDB policy JSON parser & risk evaluator (Any-Any, WAN->LAN, disabled UTM, disabled logging)
/// - Multi-criteria Firewall Rule Filter
/// - Secret-redacting Visual Config Diff (masks ENC passwords, PSKs, private keys, and API tokens)
/// - FortiOS Key-Value Syslog parser, local noise pre-filter, and safe .log / .csv file exporter
/// </summary>
public sealed partial class FortiGateIntelligenceEngine : IFirewallAdapter
{
    public string VendorName => "FortiGate";

    [GeneratedRegex(@"(\b[a-zA-Z0-9_-]+)=(?:""([^""]*)""|(\S+))", RegexOptions.Compiled)]
    private static partial Regex FortiKeyValueRegex();

    [GeneratedRegex(@"(set\s+(?:password|psksecret|passwd|api-key|secret|private-key|ca)\s+).+$", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex FortiSecretLineRegex();

    private static readonly Dictionary<string, int> SeverityRank = new(StringComparer.OrdinalIgnoreCase)
    {
        ["debug"] = 0,
        ["information"] = 1,
        ["notice"] = 2,
        ["warning"] = 3,
        ["error"] = 4,
        ["critical"] = 5,
        ["alert"] = 6,
        ["emergency"] = 7
    };

    /// <summary>
    /// Prevents SSRF attacks when configuring an on-prem FortiGate management address.
    /// Rejects non-HTTPS URIs, loopback (127.0.0.0/8, ::1), link-local cloud metadata (169.254.0.0/16), and unspecified IPs.
    /// </summary>
    public static Result<Uri> ValidateSafeFortiGateEndpoint(string rawEndpointUrl)
    {
        if (!Uri.TryCreate(rawEndpointUrl, UriKind.Absolute, out var uri) ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return Result.Failure<Uri>(SanadError.Validation("Firewall.HttpsRequired", "FortiGate endpoint must use HTTPS."));
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            return Result.Failure<Uri>(SanadError.Validation("Firewall.NoEmbeddedCreds", "Credentials must not be embedded in the URL."));
        }

        if (IPAddress.TryParse(uri.Host, out var ip))
        {
            if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
            {
                return Result.Failure<Uri>(SanadError.Forbidden("SSRF protection: Loopback or unspecified addresses are forbidden."));
            }

            var bytes = ip.GetAddressBytes();
            if (bytes.Length == 4 && bytes[0] == 169 && bytes[1] == 254)
            {
                return Result.Failure<Uri>(SanadError.Forbidden("SSRF protection: Link-local / cloud metadata 169.254.x.x addresses are forbidden."));
            }
        }
        else if (uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
                 uri.Host.EndsWith(".internal", StringComparison.OrdinalIgnoreCase))
        {
            return Result.Failure<Uri>(SanadError.Forbidden("SSRF protection: Localhost/internal cloud metadata hostnames are forbidden."));
        }

        return Result.Success(uri);
    }

    /// <summary>
    /// Parses FortiOS REST API (/api/v2/cmdb/firewall/policy) JSON response into typed, risk-annotated rules.
    /// </summary>
    public static IReadOnlyList<FirewallRuleDto> ParseFortiOsPoliciesJson(string cmdbPolicyJson)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(cmdbPolicyJson);

        using var doc = JsonDocument.Parse(cmdbPolicyJson);
        var root = doc.RootElement;
        var resultsArray = root.ValueKind == JsonValueKind.Array
            ? root
            : root.TryGetProperty("results", out var r) ? r : throw new InvalidDataException("Missing 'results' array in FortiOS policy JSON.");

        var rules = new List<FirewallRuleDto>();
        foreach (var item in resultsArray.EnumerateArray())
        {
            var policyId = item.TryGetProperty("policyid", out var pid) ? pid.GetInt32() : 0;
            var name = GetString(item, "name") ?? $"Policy-{policyId}";
            var action = (GetString(item, "action") ?? "deny").ToLowerInvariant();
            var status = GetString(item, "status") ?? "enable";
            var isEnabled = !status.Equals("disable", StringComparison.OrdinalIgnoreCase);
            var logTraffic = (GetString(item, "logtraffic") ?? "utm").ToLowerInvariant();
            var utmStatus = (GetString(item, "utm-status") ?? "disable").ToLowerInvariant();

            var srcIntf = ExtractNameList(item, "srcintf");
            var dstIntf = ExtractNameList(item, "dstintf");
            var srcAddr = ExtractNameList(item, "srcaddr");
            var dstAddr = ExtractNameList(item, "dstaddr");
            var services = ExtractNameList(item, "service");

            var hasAv = utmStatus == "enable" && !string.IsNullOrWhiteSpace(GetString(item, "av-profile"));
            var hasIps = utmStatus == "enable" && !string.IsNullOrWhiteSpace(GetString(item, "ips-sensor"));
            var hasWf = utmStatus == "enable" && !string.IsNullOrWhiteSpace(GetString(item, "webfilter-profile"));
            var comments = GetString(item, "comments");

            var isAccept = action == "accept";
            var isSrcAll = srcAddr.Any(a => a.Equals("all", StringComparison.OrdinalIgnoreCase) || a.Equals("any", StringComparison.OrdinalIgnoreCase));
            var isDstAll = dstAddr.Any(a => a.Equals("all", StringComparison.OrdinalIgnoreCase) || a.Equals("any", StringComparison.OrdinalIgnoreCase));
            var isSvcAll = services.Any(s => s.Equals("ALL", StringComparison.OrdinalIgnoreCase) || s.Equals("ANY", StringComparison.OrdinalIgnoreCase));

            var isAnyAny = isAccept && isEnabled && isSrcAll && isDstAll && isSvcAll;
            var isWanSource = srcIntf.Any(i => i.Contains("wan", StringComparison.OrdinalIgnoreCase) || i.Equals("any", StringComparison.OrdinalIgnoreCase));
            var isInternalDest = dstIntf.Any(i => !i.Contains("wan", StringComparison.OrdinalIgnoreCase));
            var isWanToInternalAccept = isAccept && isEnabled && isWanSource && isInternalDest;
            var isMissingUtm = isAccept && isEnabled && (!hasAv || !hasIps);
            var isLoggingDisabled = isAccept && isEnabled && logTraffic == "disable";

            rules.Add(new FirewallRuleDto(
                policyId,
                name,
                srcIntf,
                dstIntf,
                srcAddr,
                dstAddr,
                services,
                action,
                isEnabled,
                logTraffic,
                hasAv,
                hasIps,
                hasWf,
                comments,
                isAnyAny,
                isWanToInternalAccept,
                isMissingUtm,
                isLoggingDisabled));
        }

        return rules;
    }

    public IReadOnlyList<FirewallRuleDto> FilterRules(IEnumerable<FirewallRuleDto> rules, FirewallRuleFilterQuery filter)
    {
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(filter);

        var q = rules;

        if (filter.OnlyEnabled.HasValue)
        {
            q = q.Where(r => r.IsEnabled == filter.OnlyEnabled.Value);
        }

        if (!string.IsNullOrWhiteSpace(filter.Action))
        {
            var act = filter.Action.Trim();
            q = q.Where(r => r.Action.Equals(act, StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(filter.SourceInterface))
        {
            var src = filter.SourceInterface.Trim();
            q = q.Where(r => r.SourceInterfaces.Any(i => i.Equals(src, StringComparison.OrdinalIgnoreCase)));
        }

        if (!string.IsNullOrWhiteSpace(filter.DestinationInterface))
        {
            var dst = filter.DestinationInterface.Trim();
            q = q.Where(r => r.DestinationInterfaces.Any(i => i.Equals(dst, StringComparison.OrdinalIgnoreCase)));
        }

        if (!string.IsNullOrWhiteSpace(filter.ServiceKeyword))
        {
            var svc = filter.ServiceKeyword.Trim();
            q = q.Where(r => r.Services.Any(s => s.Contains(svc, StringComparison.OrdinalIgnoreCase)));
        }

        if (filter.OnlyAnyAny == true)
        {
            q = q.Where(r => r.IsAnyAnyRule);
        }

        if (filter.OnlyMissingUtm == true)
        {
            q = q.Where(r => r.IsMissingUtmInspection);
        }

        if (filter.OnlyRiskyRules == true)
        {
            q = q.Where(r => r.IsAnyAnyRule || r.IsWanToInternalAccept || r.IsMissingUtmInspection || r.IsLoggingDisabledOnAccept);
        }

        if (!string.IsNullOrWhiteSpace(filter.SearchText))
        {
            var needle = filter.SearchText.Trim();
            q = q.Where(r =>
                r.Name.Contains(needle, StringComparison.OrdinalIgnoreCase) ||
                r.PolicyId.ToString(CultureInfo.InvariantCulture) == needle ||
                (r.Comments?.Contains(needle, StringComparison.OrdinalIgnoreCase) ?? false) ||
                r.SourceAddresses.Any(a => a.Contains(needle, StringComparison.OrdinalIgnoreCase)) ||
                r.DestinationAddresses.Any(a => a.Contains(needle, StringComparison.OrdinalIgnoreCase)) ||
                r.Services.Any(s => s.Contains(needle, StringComparison.OrdinalIgnoreCase)));
        }

        return q.ToArray();
    }

    /// <summary>
    /// Computes side-by-side visual diff between two FortiGate configs while strictly redacting encrypted passwords,
    /// PSK secrets, private keys, and API tokens so sensitive material never leaves the Vault into UI responses.
    /// </summary>
    public IReadOnlyList<VisualConfigDiffLineDto> ComputeRedactedVisualDiff(string previousRawConfig, string currentRawConfig)
    {
        var oldLines = SanitizeAndSplitConfigLines(previousRawConfig ?? string.Empty);
        var newLines = SanitizeAndSplitConfigLines(currentRawConfig ?? string.Empty);

        // Compute Longest Common Subsequence (LCS) dynamic table for clean line-by-line visual diff
        var m = oldLines.Length;
        var n = newLines.Length;
        var dp = new int[m + 1, n + 1];

        for (var i = m - 1; i >= 0; i--)
        {
            for (var j = n - 1; j >= 0; j--)
            {
                dp[i, j] = string.Equals(oldLines[i], newLines[j], StringComparison.Ordinal)
                    ? dp[i + 1, j + 1] + 1
                    : Math.Max(dp[i + 1, j], dp[i, j + 1]);
            }
        }

        var output = new List<VisualConfigDiffLineDto>(m + n);
        int oi = 0, ni = 0, lineNo = 1;

        while (oi < m && ni < n)
        {
            if (string.Equals(oldLines[oi], newLines[ni], StringComparison.Ordinal))
            {
                output.Add(new VisualConfigDiffLineDto(lineNo++, ConfigDiffChangeKind.Unchanged, newLines[ni]));
                oi++;
                ni++;
            }
            else if (dp[oi + 1, ni] >= dp[oi, ni + 1])
            {
                output.Add(new VisualConfigDiffLineDto(lineNo++, ConfigDiffChangeKind.Removed, oldLines[oi]));
                oi++;
            }
            else
            {
                output.Add(new VisualConfigDiffLineDto(lineNo++, ConfigDiffChangeKind.Added, newLines[ni]));
                ni++;
            }
        }

        while (oi < m)
        {
            output.Add(new VisualConfigDiffLineDto(lineNo++, ConfigDiffChangeKind.Removed, oldLines[oi++]));
        }

        while (ni < n)
        {
            output.Add(new VisualConfigDiffLineDto(lineNo++, ConfigDiffChangeKind.Added, newLines[ni++]));
        }

        return output;
    }

    public static string RedactConfigSecrets(string rawConfigLine)
    {
        if (string.IsNullOrEmpty(rawConfigLine)) return string.Empty;
        return FortiSecretLineRegex().Replace(rawConfigLine, "$1\"***REDACTED-BY-SANAD***\"");
    }

    /// <summary>
    /// Parses a raw FortiOS syslog message and applies local SiteSensor pre-filtering
    /// (dropping high-volume benign allowed outbound web traffic while keeping all security/admin/UTM/denied events).
    /// </summary>
    public static FortiGateSyslogEventDto? ParseSyslogLine(string rawSyslogLine)
    {
        if (string.IsNullOrWhiteSpace(rawSyslogLine))
        {
            return null;
        }

        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match match in FortiKeyValueRegex().Matches(rawSyslogLine))
        {
            var key = match.Groups[1].Value;
            var val = match.Groups[2].Success ? match.Groups[2].Value : match.Groups[3].Value;
            fields[key] = val;
        }

        if (fields.Count == 0)
        {
            return null;
        }

        var dateStr = fields.GetValueOrDefault("date");
        var timeStr = fields.GetValueOrDefault("time");
        var eventTime = DateTimeOffset.UtcNow;
        if (!string.IsNullOrWhiteSpace(dateStr) && !string.IsNullOrWhiteSpace(timeStr) &&
            DateTimeOffset.TryParse($"{dateStr}T{timeStr}Z", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsedDt))
        {
            eventTime = parsedDt;
        }

        var devName = fields.GetValueOrDefault("devname") ?? "FortiGate";
        var logType = (fields.GetValueOrDefault("type") ?? "event").ToLowerInvariant();
        var subType = (fields.GetValueOrDefault("subtype") ?? "system").ToLowerInvariant();
        var level = (fields.GetValueOrDefault("level") ?? "notice").ToLowerInvariant();
        var action = (fields.GetValueOrDefault("action") ?? "unknown").ToLowerInvariant();
        var srcIp = fields.GetValueOrDefault("srcip");
        var dstIp = fields.GetValueOrDefault("dstip");
        var dstPort = int.TryParse(fields.GetValueOrDefault("dstport"), CultureInfo.InvariantCulture, out var dp) ? dp : (int?)null;
        var proto = fields.GetValueOrDefault("service") ?? fields.GetValueOrDefault("proto");
        var user = fields.GetValueOrDefault("user");
        var policyId = int.TryParse(fields.GetValueOrDefault("policyid"), CultureInfo.InvariantCulture, out var pid) ? pid : (int?)null;
        var msg = fields.GetValueOrDefault("msg") ?? fields.GetValueOrDefault("attack") ?? action;

        var riskyPort = dstPort is 3389 or 445 or 22 or 23 or 21 or 5985 or 1433;
        var highSeverity = SeverityRank.GetValueOrDefault(level, 2) >= SeverityRank["warning"];
        var securityAction = action is not ("accept" or "close" or "client-rst" or "server-rst");

        var isSecurityRelevant =
            logType is "utm" or "anomaly" ||
            (logType == "event" && subType is "system" or "vpn" or "user" or "admin") ||
            highSeverity ||
            securityAction ||
            riskyPort;

        return new FortiGateSyslogEventDto(
            eventTime,
            devName,
            logType,
            subType,
            level,
            action,
            srcIp,
            dstIp,
            dstPort,
            proto,
            user,
            policyId,
            msg,
            isSecurityRelevant);
    }

    public static IReadOnlyList<FortiGateSyslogEventDto> FilterLogs(
        IEnumerable<FortiGateSyslogEventDto> logs,
        FortiGateLogFilterQuery query)
    {
        ArgumentNullException.ThrowIfNull(logs);
        ArgumentNullException.ThrowIfNull(query);

        var q = logs;

        if (query.OnlySecurityRelevant)
        {
            q = q.Where(e => e.IsSecurityRelevant);
        }

        if (!string.IsNullOrWhiteSpace(query.LogType))
        {
            q = q.Where(e => e.LogType.Equals(query.LogType.Trim(), StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(query.SubType))
        {
            q = q.Where(e => e.SubType.Equals(query.SubType.Trim(), StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(query.Action))
        {
            q = q.Where(e => e.Action.Equals(query.Action.Trim(), StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(query.MinSeverity) &&
            SeverityRank.TryGetValue(query.MinSeverity.Trim(), out var minRank))
        {
            q = q.Where(e => SeverityRank.GetValueOrDefault(e.SeverityLevel, 0) >= minRank);
        }

        if (!string.IsNullOrWhiteSpace(query.SourceIp))
        {
            q = q.Where(e => string.Equals(e.SourceIp, query.SourceIp.Trim(), StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(query.DestinationIp))
        {
            q = q.Where(e => string.Equals(e.DestinationIp, query.DestinationIp.Trim(), StringComparison.OrdinalIgnoreCase));
        }

        if (query.DestinationPort.HasValue)
        {
            q = q.Where(e => e.DestinationPort == query.DestinationPort.Value);
        }

        if (!string.IsNullOrWhiteSpace(query.Username))
        {
            q = q.Where(e => e.Username?.Contains(query.Username.Trim(), StringComparison.OrdinalIgnoreCase) ?? false);
        }

        if (query.FromUtc.HasValue)
        {
            q = q.Where(e => e.EventTimeUtc >= query.FromUtc.Value);
        }

        if (query.ToUtc.HasValue)
        {
            q = q.Where(e => e.EventTimeUtc <= query.ToUtc.Value);
        }

        if (!string.IsNullOrWhiteSpace(query.SearchText))
        {
            var needle = query.SearchText.Trim();
            q = q.Where(e =>
                e.Message.Contains(needle, StringComparison.OrdinalIgnoreCase) ||
                (e.SourceIp?.Contains(needle, StringComparison.OrdinalIgnoreCase) ?? false) ||
                (e.DestinationIp?.Contains(needle, StringComparison.OrdinalIgnoreCase) ?? false) ||
                (e.Username?.Contains(needle, StringComparison.OrdinalIgnoreCase) ?? false));
        }

        return q.OrderByDescending(e => e.EventTimeUtc).ToArray();
    }

    /// <summary>
    /// Exports filtered FortiGate events as a clean downloadable .log file (CRLF/control-char sanitized).
    /// </summary>
    public static string ExportAsFortiGateLogFile(IEnumerable<FortiGateSyslogEventDto> events)
    {
        ArgumentNullException.ThrowIfNull(events);
        var sb = new StringBuilder();
        foreach (var ev in events)
        {
            static string Clean(string? s) =>
                (s ?? string.Empty).Replace("\r", " ", StringComparison.Ordinal)
                                   .Replace("\n", " ", StringComparison.Ordinal)
                                   .Replace("\"", "'", StringComparison.Ordinal);

            sb.Append(CultureInfo.InvariantCulture,
                $"date={ev.EventTimeUtc:yyyy-MM-dd} time={ev.EventTimeUtc:HH:mm:ss} devname=\"{Clean(ev.DeviceName)}\" type=\"{Clean(ev.LogType)}\" subtype=\"{Clean(ev.SubType)}\" level=\"{Clean(ev.SeverityLevel)}\" action=\"{Clean(ev.Action)}\" srcip={Clean(ev.SourceIp)} dstip={Clean(ev.DestinationIp)} dstport={ev.DestinationPort ?? 0} user=\"{Clean(ev.Username)}\" policyid={ev.PolicyId ?? 0} msg=\"{Clean(ev.Message)}\"");
            sb.AppendLine();
        }

        return sb.ToString();
    }

    /// <summary>
    /// Exports filtered FortiGate events as a spreadsheet-safe .csv file protected against CSV Formula Injection.
    /// </summary>
    public static string ExportAsSafeCsvFile(IEnumerable<FortiGateSyslogEventDto> events)
    {
        ArgumentNullException.ThrowIfNull(events);
        var sb = new StringBuilder();
        sb.AppendLine("TimestampUtc,DeviceName,LogType,SubType,Severity,Action,SourceIp,DestinationIp,DestinationPort,Protocol,Username,PolicyId,Message");

        foreach (var ev in events)
        {
            sb.Append(SecurityInputSanitizer.NeutralizeCsvCell(ev.EventTimeUtc.ToString("O", CultureInfo.InvariantCulture))).Append(',');
            sb.Append(SecurityInputSanitizer.NeutralizeCsvCell(ev.DeviceName)).Append(',');
            sb.Append(SecurityInputSanitizer.NeutralizeCsvCell(ev.LogType)).Append(',');
            sb.Append(SecurityInputSanitizer.NeutralizeCsvCell(ev.SubType)).Append(',');
            sb.Append(SecurityInputSanitizer.NeutralizeCsvCell(ev.SeverityLevel)).Append(',');
            sb.Append(SecurityInputSanitizer.NeutralizeCsvCell(ev.Action)).Append(',');
            sb.Append(SecurityInputSanitizer.NeutralizeCsvCell(ev.SourceIp)).Append(',');
            sb.Append(SecurityInputSanitizer.NeutralizeCsvCell(ev.DestinationIp)).Append(',');
            sb.Append(ev.DestinationPort?.ToString(CultureInfo.InvariantCulture) ?? string.Empty).Append(',');
            sb.Append(SecurityInputSanitizer.NeutralizeCsvCell(ev.Protocol)).Append(',');
            sb.Append(SecurityInputSanitizer.NeutralizeCsvCell(ev.Username)).Append(',');
            sb.Append(ev.PolicyId?.ToString(CultureInfo.InvariantCulture) ?? string.Empty).Append(',');
            sb.AppendLine(SecurityInputSanitizer.NeutralizeCsvCell(ev.Message));
        }

        return sb.ToString();
    }

    private static string[] SanitizeAndSplitConfigLines(string raw)
    {
        return raw.Replace("\r\n", "\n", StringComparison.Ordinal)
            .Split('\n')
            .Select(RedactConfigSecrets)
            .ToArray();
    }

    private static string? GetString(JsonElement obj, string prop) =>
        obj.TryGetProperty(prop, out var val) && val.ValueKind == JsonValueKind.String ? val.GetString() : null;

    private static List<string> ExtractNameList(JsonElement obj, string prop)
    {
        var list = new List<string>();
        if (!obj.TryGetProperty(prop, out var arr) || arr.ValueKind != JsonValueKind.Array)
        {
            return list;
        }

        foreach (var el in arr.EnumerateArray())
        {
            if (el.ValueKind == JsonValueKind.String)
            {
                var s = el.GetString();
                if (!string.IsNullOrWhiteSpace(s)) list.Add(s);
            }
            else if (el.ValueKind == JsonValueKind.Object && el.TryGetProperty("name", out var n) && n.ValueKind == JsonValueKind.String)
            {
                var s = n.GetString();
                if (!string.IsNullOrWhiteSpace(s)) list.Add(s);
            }
        }

        return list;
    }
}

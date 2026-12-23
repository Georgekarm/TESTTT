using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using Sanad.Modules.Firewall.Contracts;

namespace Sanad.Modules.Firewall.Application;

/// <summary>
/// Production Sophos Firewall (XG / XGS SFOS) Adapter:
/// - Parses Sophos XML API (<FirewallRule>) policies into normalized FirewallRuleDto
/// - Redacts Sophos shared secrets/passwords in visual diffs
/// - Parses Sophos SFW Key-Value syslogs (device="SFW" log_type="Firewall"|"ATP"|"Event")
/// </summary>
public sealed partial class SophosFirewallAdapter : IFirewallAdapter
{
    public string VendorName => "Sophos";

    [GeneratedRegex(@"(<(?:Password|PreSharedKey|Secret|Passphrase)>).*?(</(?:Password|PreSharedKey|Secret|Passphrase)>)", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex SophosXmlSecretRegex();

    private readonly FortiGateIntelligenceEngine _sharedDiffAndFilter = new();

    public static IReadOnlyList<FirewallRuleDto> ParseSophosXmlPolicies(string sophosRulesXml)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sophosRulesXml);

        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = 5_000_000
        };

        using var sr = new StringReader(sophosRulesXml);
        using var xr = XmlReader.Create(sr, settings);
        var doc = XDocument.Load(xr);

        var rules = new List<FirewallRuleDto>();
        var idx = 1;

        foreach (var ruleEl in doc.Descendants().Where(e => e.Name.LocalName == "FirewallRule"))
        {
            var name = ruleEl.Element("Name")?.Value?.Trim() ?? $"Sophos-Rule-{idx}";
            var status = ruleEl.Element("Status")?.Value?.Trim() ?? "Enable";
            var isEnabled = !status.Equals("Disable", StringComparison.OrdinalIgnoreCase);

            var policySection = ruleEl.Element("NetworkPolicy") ?? ruleEl.Element("UserPolicy") ?? ruleEl;
            var actionRaw = policySection.Element("Action")?.Value?.Trim() ?? "Drop";
            var isAccept = actionRaw.Equals("Accept", StringComparison.OrdinalIgnoreCase);
            var action = isAccept ? "accept" : "deny";

            var logTraffic = (ruleEl.Element("LogTraffic")?.Value?.Trim() ?? "Disable")
                .Equals("Enable", StringComparison.OrdinalIgnoreCase) ? "all" : "disable";

            var srcZones = ReadChildValues(policySection, "SourceZones", "Zone");
            var dstZones = ReadChildValues(policySection, "DestinationZones", "Zone");
            var srcNets = ReadChildValues(policySection, "SourceNetworks", "Network");
            var dstNets = ReadChildValues(policySection, "DestinationNetworks", "Network");
            var services = ReadChildValues(policySection, "Services", "Service");

            if (srcNets.Count == 0) srcNets.Add("Any");
            if (dstNets.Count == 0) dstNets.Add("Any");
            if (services.Count == 0) services.Add("Any");

            var ipsPolicy = policySection.Element("IntrusionPrevention")?.Value?.Trim();
            var webFilter = policySection.Element("WebFilter")?.Value?.Trim();
            var avScan = policySection.Element("ScanHTTP")?.Value?.Trim() ?? policySection.Element("MalwareScanning")?.Value?.Trim();

            var hasIps = !string.IsNullOrWhiteSpace(ipsPolicy) && !ipsPolicy.Equals("None", StringComparison.OrdinalIgnoreCase);
            var hasWf = !string.IsNullOrWhiteSpace(webFilter) && !webFilter.Equals("None", StringComparison.OrdinalIgnoreCase);
            var hasAv = string.Equals(avScan, "Enable", StringComparison.OrdinalIgnoreCase) || string.Equals(avScan, "true", StringComparison.OrdinalIgnoreCase);

            var isAnyAny = isAccept && isEnabled &&
                           srcNets.Any(IsAnyToken) &&
                           dstNets.Any(IsAnyToken) &&
                           services.Any(IsAnyToken);

            var isWanToLan = isAccept && isEnabled &&
                             srcZones.Any(z => z.Contains("WAN", StringComparison.OrdinalIgnoreCase) || IsAnyToken(z)) &&
                             dstZones.Any(z => !z.Contains("WAN", StringComparison.OrdinalIgnoreCase));

            rules.Add(new FirewallRuleDto(
                idx++,
                name,
                srcZones,
                dstZones,
                srcNets,
                dstNets,
                services,
                action,
                isEnabled,
                logTraffic,
                hasAv,
                hasIps,
                hasWf,
                ruleEl.Element("Description")?.Value,
                isAnyAny,
                isWanToLan,
                isAccept && isEnabled && (!hasIps || !hasAv),
                isAccept && isEnabled && logTraffic == "disable"));
        }

        return rules;
    }

    public IReadOnlyList<FirewallRuleDto> FilterRules(IEnumerable<FirewallRuleDto> rules, FirewallRuleFilterQuery filter) =>
        _sharedDiffAndFilter.FilterRules(rules, filter);

    public IReadOnlyList<VisualConfigDiffLineDto> ComputeRedactedVisualDiff(string previousRawConfig, string currentRawConfig)
    {
        var oldRedacted = SophosXmlSecretRegex().Replace(previousRawConfig ?? string.Empty, "$1***REDACTED-BY-SANAD***$2");
        var newRedacted = SophosXmlSecretRegex().Replace(currentRawConfig ?? string.Empty, "$1***REDACTED-BY-SANAD***$2");
        return _sharedDiffAndFilter.ComputeRedactedVisualDiff(oldRedacted, newRedacted);
    }

    private static bool IsAnyToken(string s) =>
        s.Equals("Any", StringComparison.OrdinalIgnoreCase) || s.Equals("All", StringComparison.OrdinalIgnoreCase);

    private static List<string> ReadChildValues(XElement parent, string containerName, string itemName)
    {
        var container = parent.Element(containerName);
        if (container is null) return [];
        return container.Elements(itemName)
            .Select(e => e.Value.Trim())
            .Where(v => !string.IsNullOrEmpty(v))
            .ToList();
    }
}

/// <summary>
/// Production Cisco ASA / Firepower (FTD) Adapter:
/// - Parses Cisco running-config extended ACLs (access-list ... extended permit/deny ...)
/// - Redacts Cisco enable/username/PSK secrets in visual diffs
/// - Parses Cisco %ASA-severity-code syslogs into normalized FortiGateSyslogEventDto records
/// </summary>
public sealed partial class CiscoAsaFirewallAdapter : IFirewallAdapter
{
    public string VendorName => "CiscoASA";

    [GeneratedRegex(@"^access-list\s+(\S+)\s+extended\s+(permit|deny)\s+(\S+)\s+(any|any4|host\s+\S+|\S+\s+\S+)\s+(any|any4|host\s+\S+|\S+\s+\S+)(?:\s+eq\s+(\S+))?", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex CiscoAclLineRegex();

    [GeneratedRegex(@"((?:enable\s+password|passwd|password|pre-shared-key|key-string)\s+).+$", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex CiscoSecretRegex();

    [GeneratedRegex(@"%ASA-(\d)-(\d{6}):\s*(.+)$", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex CiscoAsaSyslogRegex();

    private readonly FortiGateIntelligenceEngine _sharedDiffAndFilter = new();

    public static IReadOnlyList<FirewallRuleDto> ParseCiscoRunningConfigAcls(string runningConfigText)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(runningConfigText);

        var rules = new List<FirewallRuleDto>();
        var lines = runningConfigText.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        var id = 1;

        foreach (var rawLine in lines)
        {
            var line = rawLine.Trim();
            var match = CiscoAclLineRegex().Match(line);
            if (!match.Success) continue;

            var aclName = match.Groups[1].Value;
            var verb = match.Groups[2].Value.ToLowerInvariant();
            var proto = match.Groups[3].Value.ToUpperInvariant();
            var src = match.Groups[4].Value.Trim();
            var dst = match.Groups[5].Value.Trim();
            var portSvc = match.Groups[6].Success ? $"{proto}/{match.Groups[6].Value}" : proto;

            var isAccept = verb == "permit";
            var isSrcAny = src.Equals("any", StringComparison.OrdinalIgnoreCase) || src.Equals("any4", StringComparison.OrdinalIgnoreCase);
            var isDstAny = dst.Equals("any", StringComparison.OrdinalIgnoreCase) || dst.Equals("any4", StringComparison.OrdinalIgnoreCase);
            var isProtoAny = proto is "IP" or "ANY";

            var isAnyAny = isAccept && isSrcAny && isDstAny && isProtoAny;
            var isOutsideAcl = aclName.Contains("outside", StringComparison.OrdinalIgnoreCase) ||
                               aclName.Contains("wan", StringComparison.OrdinalIgnoreCase);

            rules.Add(new FirewallRuleDto(
                id++,
                $"{aclName}#{id - 1}",
                [aclName],
                [isOutsideAcl ? "inside" : "any"],
                [src],
                [dst],
                [portSvc],
                isAccept ? "accept" : "deny",
                IsEnabled: true,
                LogTrafficMode: line.Contains(" log", StringComparison.OrdinalIgnoreCase) ? "all" : "disable",
                HasAntivirusProfile: false,
                HasIpsProfile: line.Contains("sfr", StringComparison.OrdinalIgnoreCase),
                HasWebFilterProfile: false,
                Comments: line,
                IsAnyAnyRule: isAnyAny,
                IsWanToInternalAccept: isAccept && isOutsideAcl,
                IsMissingUtmInspection: isAccept && isOutsideAcl,
                IsLoggingDisabledOnAccept: isAccept && !line.Contains(" log", StringComparison.OrdinalIgnoreCase)));
        }

        return rules;
    }

    public static FortiGateSyslogEventDto? ParseCiscoAsaSyslogLine(string rawLine, DateTimeOffset receivedAtUtc)
    {
        if (string.IsNullOrWhiteSpace(rawLine)) return null;
        var match = CiscoAsaSyslogRegex().Match(rawLine);
        if (!match.Success) return null;

        var sevNum = int.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture);
        var code = match.Groups[2].Value;
        var msg = match.Groups[3].Value.Trim();

        var level = sevNum switch
        {
            0 => "emergency",
            1 => "alert",
            2 => "critical",
            3 => "error",
            4 => "warning",
            5 => "notice",
            _ => "information"
        };

        var isDenied = code is "106023" or "106100" or "113015" or "716039" ||
                       msg.Contains("Deny", StringComparison.OrdinalIgnoreCase) ||
                       msg.Contains("rejected", StringComparison.OrdinalIgnoreCase);

        var isSecurity = sevNum <= 4 || isDenied || code.StartsWith("111", StringComparison.Ordinal); // 111xxx = config changes

        return new FortiGateSyslogEventDto(
            receivedAtUtc,
            "Cisco-ASA",
            isDenied ? "utm" : "event",
            $"ASA-{code}",
            level,
            isDenied ? "deny" : "notice",
            null,
            null,
            null,
            null,
            null,
            null,
            msg,
            isSecurity);
    }

    public IReadOnlyList<FirewallRuleDto> FilterRules(IEnumerable<FirewallRuleDto> rules, FirewallRuleFilterQuery filter) =>
        _sharedDiffAndFilter.FilterRules(rules, filter);

    public IReadOnlyList<VisualConfigDiffLineDto> ComputeRedactedVisualDiff(string previousRawConfig, string currentRawConfig)
    {
        var oldRedacted = RedactLines(previousRawConfig ?? string.Empty);
        var newRedacted = RedactLines(currentRawConfig ?? string.Empty);
        return _sharedDiffAndFilter.ComputeRedactedVisualDiff(oldRedacted, newRedacted);
    }

    private static string RedactLines(string text)
    {
        var lines = text.Replace("\r\n", "\n", StringComparison.Ordinal)
            .Split('\n')
            .Select(l => CiscoSecretRegex().Replace(l, "$1***REDACTED-BY-SANAD***"));
        return string.Join('\n', lines);
    }
}

/// <summary>
/// Unified Multi-Vendor Firewall Registry supporting FortiGate, Sophos XG/XGS, and Cisco ASA/Firepower.
/// </summary>
public sealed class FirewallAdapterRegistry
{
    private readonly Dictionary<string, IFirewallAdapter> _adapters = new(StringComparer.OrdinalIgnoreCase)
    {
        ["FortiGate"] = new FortiGateIntelligenceEngine(),
        ["Sophos"] = new SophosFirewallAdapter(),
        ["CiscoASA"] = new CiscoAsaFirewallAdapter()
    };

    public IReadOnlyCollection<string> SupportedVendors => _adapters.Keys;

    public IFirewallAdapter GetAdapter(string vendorName)
    {
        if (!_adapters.TryGetValue(vendorName.Trim(), out var adapter))
        {
            throw new ArgumentException($"Unsupported firewall vendor '{vendorName}'. Supported: {string.Join(", ", _adapters.Keys)}.", nameof(vendorName));
        }

        return adapter;
    }
}

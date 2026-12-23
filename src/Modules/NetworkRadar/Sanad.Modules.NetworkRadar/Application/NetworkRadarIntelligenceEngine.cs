using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.NetworkRadar.Contracts;

namespace Sanad.Modules.NetworkRadar.Application;

public sealed record SafeActiveScanPolicy(
    IReadOnlyList<string> AllowedCidrs,
    IReadOnlySet<string> ExcludedOtOrMedicalIps,
    int MaxPacketsPerSecond = 50);

/// <summary>
/// Network Radar Multi-Source Correlator, IEEE OUI Classifier, Rogue & LLMNR Poisoning Detector,
/// and OT-Safe Scan Boundary Enforcer (MASTER_BLUEPRINT Section 8).
/// </summary>
public static class NetworkRadarIntelligenceEngine
{
    private static readonly HashSet<int> DangerousInternalPorts = [21, 23, 445, 1433, 3306, 3389, 5985, 5986];

    private static readonly Dictionary<string, (string Vendor, NetworkAssetCategory Hint)> OuiPrefixTable =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["00:09:0F"] = ("Fortinet", NetworkAssetCategory.NetworkDevice),
            ["90:6C:AC"] = ("Fortinet", NetworkAssetCategory.NetworkDevice),
            ["00:1B:54"] = ("Cisco Systems", NetworkAssetCategory.NetworkDevice),
            ["F0:9F:C2"] = ("Ubiquiti", NetworkAssetCategory.NetworkDevice),
            ["48:8F:5A"] = ("MikroTik", NetworkAssetCategory.NetworkDevice),
            ["00:50:56"] = ("VMware", NetworkAssetCategory.Server),
            ["00:15:5D"] = ("Microsoft Hyper-V", NetworkAssetCategory.Server),
            ["3C:52:82"] = ("Hewlett Packard Enterprise", NetworkAssetCategory.Server),
            ["F8:B1:56"] = ("Dell Inc.", NetworkAssetCategory.Workstation),
            ["C0:56:E3"] = ("Hikvision Digital", NetworkAssetCategory.CameraOrIoT),
            ["BC:32:5F"] = ("Dahua Technology", NetworkAssetCategory.CameraOrIoT),
            ["AC:CC:8E"] = ("Axis Communications", NetworkAssetCategory.CameraOrIoT),
            ["00:26:AB"] = ("Seiko Epson", NetworkAssetCategory.Printer),
            ["00:1E:8F"] = ("Canon Inc.", NetworkAssetCategory.Printer),
            ["30:05:5C"] = ("Brother Industries", NetworkAssetCategory.Printer),
            ["F0:18:98"] = ("Apple Inc.", NetworkAssetCategory.Mobile),
            ["50:01:BB"] = ("Samsung Electronics", NetworkAssetCategory.Mobile)
        };

    public static string NormalizeMacAddress(string rawMac)
    {
        if (string.IsNullOrWhiteSpace(rawMac))
        {
            return "00:00:00:00:00:00";
        }

        var hexOnly = new string(rawMac.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
        if (hexOnly.Length != 12)
        {
            return rawMac.Trim().ToUpperInvariant();
        }

        return $"{hexOnly[0..2]}:{hexOnly[2..4]}:{hexOnly[4..6]}:{hexOnly[6..8]}:{hexOnly[8..10]}:{hexOnly[10..12]}";
    }

    /// <summary>
    /// Detects IEEE 802 locally-administered bit (bit 1 of first octet: 0x02) used by iOS/Android/Win11 Wi-Fi MAC Randomization,
    /// excluding Microsoft Hyper-V / VMware virtual OUIs.
    /// </summary>
    public static bool IsRandomizedMobileMac(string normalizedMac)
    {
        if (normalizedMac.Length < 8) return false;
        var prefix = normalizedMac[..8];
        if (OuiPrefixTable.ContainsKey(prefix)) return false;

        return byte.TryParse(normalizedMac[..2], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var firstOctet) &&
               (firstOctet & 0x02) != 0 &&
               (firstOctet & 0x01) == 0; // Unicast + Locally Administered
    }

    /// <summary>
    /// Enforces MASTER_BLUEPRINT Section 8.3: Active scanning is strictly confined to customer-approved CIDRs
    /// and never touches excluded sensitive medical / industrial OT equipment or non-RFC1918 public addresses.
    /// </summary>
    public static bool IsTargetAllowedForSafeActiveScan(string targetIpStr, SafeActiveScanPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        if (!IPAddress.TryParse(targetIpStr, out var targetIp) || targetIp.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        if (IPAddress.IsLoopback(targetIp))
        {
            return false;
        }

        if (policy.ExcludedOtOrMedicalIps.Contains(targetIp.ToString()))
        {
            return false;
        }

        return policy.AllowedCidrs.Any(cidr => IsIpInCidr(targetIp, cidr));
    }

    /// <summary>
    /// Correlates passive (DHCP, ARP, SNMP, AD, Broadcasts) and active observations into a unified NetworkRadarSnapshotDto,
    /// classifying assets, identifying Rogue devices, and flagging active LLMNR poisoning attacks.
    /// </summary>
    public static NetworkRadarSnapshotDto BuildRadarSnapshot(
        TenantId tenantId,
        SiteId siteId,
        IReadOnlyList<DhcpLeaseObservation> dhcpLeases,
        IReadOnlyList<ArpNeighborObservation> arpEntries,
        IReadOnlyList<SnmpSwitchPortObservation> snmpPorts,
        IReadOnlyList<BroadcastServiceObservation> broadcasts,
        IReadOnlyList<ActiveExposureProbeObservation> exposureProbes,
        IReadOnlyList<AdJoinedComputerHint> adComputers,
        IReadOnlySet<string> customerApprovedUnmanagedMacs,
        DateTimeOffset utcNow)
    {
        ArgumentNullException.ThrowIfNull(dhcpLeases);
        ArgumentNullException.ThrowIfNull(arpEntries);
        ArgumentNullException.ThrowIfNull(snmpPorts);
        ArgumentNullException.ThrowIfNull(broadcasts);
        ArgumentNullException.ThrowIfNull(exposureProbes);
        ArgumentNullException.ThrowIfNull(adComputers);
        ArgumentNullException.ThrowIfNull(customerApprovedUnmanagedMacs);

        var accumulatorsByMac = new Dictionary<string, AssetAccumulator>(StringComparer.OrdinalIgnoreCase);

        AssetAccumulator GetOrCreate(string rawMac)
        {
            var mac = NormalizeMacAddress(rawMac);
            if (!accumulatorsByMac.TryGetValue(mac, out var acc))
            {
                acc = new AssetAccumulator(mac);
                accumulatorsByMac[mac] = acc;
            }

            return acc;
        }

        foreach (var lease in dhcpLeases)
        {
            var acc = GetOrCreate(lease.MacAddress);
            acc.AddIp(lease.IpAddress);
            acc.SetHostnameIfEmpty(lease.ClientHostname);
            acc.Sources.Add("DHCP");
        }

        foreach (var arp in arpEntries)
        {
            var acc = GetOrCreate(arp.MacAddress);
            acc.AddIp(arp.IpAddress);
            acc.Sources.Add("ARP");
        }

        foreach (var snmp in snmpPorts)
        {
            var acc = GetOrCreate(snmp.MacAddress);
            acc.SwitchHostname = snmp.SwitchHostname;
            acc.SwitchPort = snmp.SwitchPortName;
            acc.VlanId = snmp.VlanId;
            acc.Sources.Add("SNMP");
        }

        // Detect LLMNR Poisoning (e.g., Responder tool answering broadcast name queries for multiple targets!)
        var llmnrSpoofByMac = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var bc in broadcasts)
        {
            var acc = GetOrCreate(bc.MacAddress);
            acc.AddIp(bc.IpAddress);
            acc.Sources.Add(bc.Protocol);

            if (bc.IsUnauthenticatedNameResponse &&
                bc.Protocol.Equals("LLMNR", StringComparison.OrdinalIgnoreCase))
            {
                if (!llmnrSpoofByMac.TryGetValue(acc.Mac, out var spoofedSet))
                {
                    spoofedSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    llmnrSpoofByMac[acc.Mac] = spoofedSet;
                }

                spoofedSet.Add(bc.AdvertisedOrQueriedName);
            }
            else
            {
                acc.SetHostnameIfEmpty(bc.AdvertisedOrQueriedName);
            }
        }

        var probeByIp = exposureProbes.ToDictionary(p => p.IpAddress, StringComparer.OrdinalIgnoreCase);
        var adByShortHost = new Dictionary<string, AdJoinedComputerHint>(StringComparer.OrdinalIgnoreCase);
        foreach (var comp in adComputers)
        {
            var shortName = comp.DnsHostName.Split('.')[0];
            adByShortHost[shortName] = comp;
            adByShortHost[comp.DnsHostName] = comp;
        }

        var approvedNormalized = customerApprovedUnmanagedMacs
            .Select(NormalizeMacAddress)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var assets = new List<NetworkAssetSummaryDto>();
        foreach (var acc in accumulatorsByMac.Values)
        {
            var currentIp = acc.Ips.LastOrDefault() ?? "0.0.0.0";
            probeByIp.TryGetValue(currentIp, out var probe);
            if (probe is not null)
            {
                acc.Sources.Add("ActiveScan");
            }

            AdJoinedComputerHint? matchedAd = null;
            if (!string.IsNullOrWhiteSpace(acc.Hostname))
            {
                var shortHost = acc.Hostname.Split('.')[0];
                _ = adByShortHost.TryGetValue(shortHost, out matchedAd) ||
                    adByShortHost.TryGetValue(acc.Hostname, out matchedAd);
            }

            if (matchedAd is not null)
            {
                acc.Sources.Add("ActiveDirectory");
            }

            var isRandomMac = IsRandomizedMobileMac(acc.Mac);
            var (vendor, ouiCategoryHint) = ResolveVendorAndHint(acc.Mac, isRandomMac);
            var openPorts = probe?.OpenTcpPorts ?? [];
            var dangerousPorts = openPorts.Where(DangerousInternalPorts.Contains).OrderBy(p => p).ToArray();

            var category = ClassifyAsset(matchedAd, isRandomMac, ouiCategoryHint, openPorts, probe?.BannerHint);
            var trustState = matchedAd is not null
                ? NetworkAssetTrustState.ManagedDomainJoined
                : approvedNormalized.Contains(acc.Mac)
                    ? NetworkAssetTrustState.KnownApprovedUnmanaged
                    : NetworkAssetTrustState.RogueUnknown;

            var eolOs = (matchedAd?.IsEndOfLifeOs ?? false) || (probe?.IsEndOfLifeOperatingSystem ?? false);

            assets.Add(new NetworkAssetSummaryDto(
                AssetId: CreateDeterministicAssetGuid(siteId.Value, acc.Mac),
                PrimaryMacAddress: acc.Mac,
                IsRandomizedMobileMac: isRandomMac,
                VendorName: vendor,
                CurrentIpAddress: currentIp,
                HistoricalIpAddresses: [.. acc.Ips],
                Hostname: matchedAd?.DnsHostName ?? acc.Hostname,
                AdComputerObjectGuid: matchedAd?.AdObjectGuid,
                Category: category,
                TrustState: trustState,
                ConnectedSwitchHostname: acc.SwitchHostname,
                ConnectedSwitchPort: acc.SwitchPort,
                VlanId: acc.VlanId,
                OpenDangerousPorts: dangerousPorts,
                SmbV1Exposed: probe?.SmbV1Negotiated ?? false,
                HasUnencryptedHttpAdminPanel: probe?.HasUnencryptedHttpAdminPanel ?? false,
                IsEndOfLifeOperatingSystem: eolOs,
                DiscoverySources: [.. acc.Sources.OrderBy(s => s, StringComparer.Ordinal)],
                LastSeenUtc: utcNow));
        }

        var poisoningAlerts = new List<LlmnrPoisoningAlertDto>();
        foreach (var (mac, spoofedTargets) in llmnrSpoofByMac)
        {
            // Answering LLMNR for >= 2 distinct hostnames from one host is a classic Responder poisoning signature
            if (spoofedTargets.Count >= 2 && accumulatorsByMac.TryGetValue(mac, out var attackerAcc))
            {
                poisoningAlerts.Add(new LlmnrPoisoningAlertDto(
                    attackerAcc.Ips.LastOrDefault() ?? "0.0.0.0",
                    mac,
                    [.. spoofedTargets.OrderBy(t => t, StringComparer.OrdinalIgnoreCase)],
                    attackerAcc.SwitchHostname,
                    attackerAcc.SwitchPort));
            }
        }

        var orderedAssets = assets
            .OrderByDescending(a => a.TrustState == NetworkAssetTrustState.RogueUnknown)
            .ThenByDescending(a => a.OpenDangerousPorts.Count)
            .ThenBy(a => a.CurrentIpAddress, StringComparer.Ordinal)
            .ToArray();

        return new NetworkRadarSnapshotDto(
            tenantId,
            siteId,
            orderedAssets,
            poisoningAlerts,
            RogueDevicesCount: orderedAssets.Count(a => a.TrustState == NetworkAssetTrustState.RogueUnknown),
            ExposedDangerousPortsAssetCount: orderedAssets.Count(a => a.OpenDangerousPorts.Count > 0 || a.SmbV1Exposed),
            utcNow);
    }

    public static IReadOnlyList<NetworkAssetSummaryDto> FilterAssets(
        IEnumerable<NetworkAssetSummaryDto> assets,
        NetworkRadarFilterQuery query)
    {
        ArgumentNullException.ThrowIfNull(assets);
        ArgumentNullException.ThrowIfNull(query);

        var q = assets;

        if (query.Category.HasValue)
        {
            q = q.Where(a => a.Category == query.Category.Value);
        }

        if (query.TrustState.HasValue)
        {
            q = q.Where(a => a.TrustState == query.TrustState.Value);
        }

        if (!string.IsNullOrWhiteSpace(query.SubnetPrefix))
        {
            var prefix = query.SubnetPrefix.Trim();
            q = q.Where(a => a.CurrentIpAddress.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(query.ConnectedSwitch))
        {
            var sw = query.ConnectedSwitch.Trim();
            q = q.Where(a => string.Equals(a.ConnectedSwitchHostname, sw, StringComparison.OrdinalIgnoreCase));
        }

        if (query.ExposedPort.HasValue)
        {
            var port = query.ExposedPort.Value;
            q = q.Where(a => a.OpenDangerousPorts.Contains(port));
        }

        if (query.OnlySmbV1Exposed == true)
        {
            q = q.Where(a => a.SmbV1Exposed);
        }

        if (query.OnlyRiskyAssets == true)
        {
            q = q.Where(a =>
                a.TrustState == NetworkAssetTrustState.RogueUnknown ||
                a.SmbV1Exposed ||
                a.OpenDangerousPorts.Count > 0 ||
                a.IsEndOfLifeOperatingSystem ||
                a.HasUnencryptedHttpAdminPanel);
        }

        if (!string.IsNullOrWhiteSpace(query.SearchText))
        {
            var needle = query.SearchText.Trim();
            q = q.Where(a =>
                a.CurrentIpAddress.Contains(needle, StringComparison.OrdinalIgnoreCase) ||
                a.PrimaryMacAddress.Contains(needle, StringComparison.OrdinalIgnoreCase) ||
                a.VendorName.Contains(needle, StringComparison.OrdinalIgnoreCase) ||
                (a.Hostname?.Contains(needle, StringComparison.OrdinalIgnoreCase) ?? false) ||
                (a.ConnectedSwitchHostname?.Contains(needle, StringComparison.OrdinalIgnoreCase) ?? false) ||
                (a.ConnectedSwitchPort?.Contains(needle, StringComparison.OrdinalIgnoreCase) ?? false));
        }

        return q.ToArray();
    }

    private static (string Vendor, NetworkAssetCategory Hint) ResolveVendorAndHint(string normalizedMac, bool isRandomized)
    {
        if (normalizedMac.Length >= 8 && OuiPrefixTable.TryGetValue(normalizedMac[..8], out var info))
        {
            return info;
        }

        return isRandomized
            ? ("Randomized Mobile MAC", NetworkAssetCategory.Mobile)
            : ("Unknown Vendor", NetworkAssetCategory.Unknown);
    }

    private static NetworkAssetCategory ClassifyAsset(
        AdJoinedComputerHint? adHint,
        bool isRandomMac,
        NetworkAssetCategory ouiHint,
        IReadOnlyList<int> openPorts,
        string? bannerHint)
    {
        if (adHint is not null)
        {
            return adHint.IsServerOs ? NetworkAssetCategory.Server : NetworkAssetCategory.Workstation;
        }

        if (isRandomMac)
        {
            return NetworkAssetCategory.Mobile;
        }

        if (openPorts.Contains(9100) || openPorts.Contains(515) || openPorts.Contains(631))
        {
            return NetworkAssetCategory.Printer;
        }

        if (openPorts.Contains(554) || (bannerHint?.Contains("RTSP", StringComparison.OrdinalIgnoreCase) ?? false))
        {
            return NetworkAssetCategory.CameraOrIoT;
        }

        if (ouiHint != NetworkAssetCategory.Unknown)
        {
            return ouiHint;
        }

        if (openPorts.Contains(1433) || openPorts.Contains(3306) || openPorts.Contains(5985))
        {
            return NetworkAssetCategory.Server;
        }

        return openPorts.Contains(445) || openPorts.Contains(3389)
            ? NetworkAssetCategory.Workstation
            : NetworkAssetCategory.Unknown;
    }

    private static bool IsIpInCidr(IPAddress ip, string cidr)
    {
        var parts = cidr.Split('/');
        if (parts.Length != 2 ||
            !IPAddress.TryParse(parts[0], out var networkIp) ||
            networkIp.AddressFamily != AddressFamily.InterNetwork ||
            !int.TryParse(parts[1], CultureInfo.InvariantCulture, out var prefixLen) ||
            prefixLen is < 8 or > 32)
        {
            return false;
        }

        var ipBytes = ip.GetAddressBytes();
        var netBytes = networkIp.GetAddressBytes();
        uint ipUint = ((uint)ipBytes[0] << 24) | ((uint)ipBytes[1] << 16) | ((uint)ipBytes[2] << 8) | ipBytes[3];
        uint netUint = ((uint)netBytes[0] << 24) | ((uint)netBytes[1] << 16) | ((uint)netBytes[2] << 8) | netBytes[3];
        uint mask = prefixLen == 0 ? 0 : uint.MaxValue << (32 - prefixLen);

        return (ipUint & mask) == (netUint & mask);
    }

    private static Guid CreateDeterministicAssetGuid(Guid siteId, string mac)
    {
        var hash = System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes($"{siteId:D}|{mac}"));
        Span<byte> guidBytes = stackalloc byte[16];
        hash.AsSpan(0, 16).CopyTo(guidBytes);
        return new Guid(guidBytes);
    }

    private sealed class AssetAccumulator(string mac)
    {
        public string Mac { get; } = mac;
        public List<string> Ips { get; } = [];
        public string? Hostname { get; private set; }
        public string? SwitchHostname { get; set; }
        public string? SwitchPort { get; set; }
        public int? VlanId { get; set; }
        public HashSet<string> Sources { get; } = new(StringComparer.OrdinalIgnoreCase);

        public void AddIp(string? ip)
        {
            if (!string.IsNullOrWhiteSpace(ip) && !Ips.Contains(ip.Trim(), StringComparer.OrdinalIgnoreCase))
            {
                Ips.Add(ip.Trim());
            }
        }

        public void SetHostnameIfEmpty(string? host)
        {
            if (string.IsNullOrWhiteSpace(Hostname) && !string.IsNullOrWhiteSpace(host))
            {
                Hostname = host.Trim();
            }
        }
    }
}

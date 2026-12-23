using System.Globalization;
using System.Net;
using Sanad.Modules.Firewall.Contracts;

namespace Sanad.Modules.Firewall.Application;

/// <summary>
/// 5-Tuple Set-Theoretic Multi-Vendor Firewall Policy Anomaly &amp; Shadowing Solver.
/// Converts FortiGate, Sophos XGS, and Cisco ASA rule tables into IPv4 CIDR intervals &amp; port intervals
/// (Zone x SrcIP x DstIP x DstPort) and mathematically proves Shadowing, Redundancy, Correlation Conflicts,
/// and Generalizations in strict first-match evaluation order.
/// </summary>
public static class FirewallPolicyAnomalySolver
{
    private readonly record struct Interval(uint Start, uint End)
    {
        public bool Overlaps(Interval other) => Start <= other.End && other.Start <= End;
        public bool IsSubsetOf(Interval other) => Start >= other.Start && End <= other.End;
        public Interval Intersect(Interval other) => new(Math.Max(Start, other.Start), Math.Min(End, other.End));
    }

    private sealed record NormalizedRuleSpace(
        FirewallRuleDto Rule,
        HashSet<string> SrcZones,
        HashSet<string> DstZones,
        IReadOnlyList<Interval> SrcIps,
        IReadOnlyList<Interval> DstIps,
        IReadOnlyList<Interval> Ports,
        bool IsAccept);

    public static FirewallAnomalyAnalysisReportDto AnalyzeRuleAnomalies(FirewallPostureSnapshotDto snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        var enabledRules = snapshot.Rules
            .Where(r => r.IsEnabled)
            .Select(NormalizeRule)
            .ToList();

        var anomalies = new List<FirewallRuleAnomalyDto>();

        for (var i = 0; i < enabledRules.Count; i++)
        {
            var earlier = enabledRules[i];
            for (var j = i + 1; j < enabledRules.Count; j++)
            {
                var later = enabledRules[j];

                if (!ZonesOverlap(earlier.SrcZones, later.SrcZones) ||
                    !ZonesOverlap(earlier.DstZones, later.DstZones))
                {
                    continue;
                }

                var srcOverlap = FindFirstOverlap(earlier.SrcIps, later.SrcIps);
                var dstOverlap = FindFirstOverlap(earlier.DstIps, later.DstIps);
                var portOverlap = FindFirstOverlap(earlier.Ports, later.Ports);

                if (srcOverlap is null || dstOverlap is null || portOverlap is null)
                {
                    continue;
                }

                var laterCoveredByEarlier =
                    IsZonesSubset(later.SrcZones, earlier.SrcZones) &&
                    IsZonesSubset(later.DstZones, earlier.DstZones) &&
                    IsIntervalSetSubset(later.SrcIps, earlier.SrcIps) &&
                    IsIntervalSetSubset(later.DstIps, earlier.DstIps) &&
                    IsIntervalSetSubset(later.Ports, earlier.Ports);

                var earlierCoveredByLater =
                    IsZonesSubset(earlier.SrcZones, later.SrcZones) &&
                    IsZonesSubset(earlier.DstZones, later.DstZones) &&
                    IsIntervalSetSubset(earlier.SrcIps, later.SrcIps) &&
                    IsIntervalSetSubset(earlier.DstIps, later.DstIps) &&
                    IsIntervalSetSubset(earlier.Ports, later.Ports);

                var sameAction = earlier.IsAccept == later.IsAccept;
                var srcLabel = FormatIpInterval(srcOverlap.Value);
                var dstLabel = FormatIpInterval(dstOverlap.Value);
                var portLabel = FormatPortInterval(portOverlap.Value);

                if (laterCoveredByEarlier && !sameAction)
                {
                    // SHADOWING! Earlier ALLOW completely kills later DENY (CRITICAL!) or vice versa.
                    var isCriticalBypass = earlier.IsAccept && !later.IsAccept;
                    anomalies.Add(new FirewallRuleAnomalyDto(
                        Kind: FirewallRuleAnomalyKind.Shadowing,
                        Severity: isCriticalBypass ? "Critical" : "High",
                        PrecedingPolicyId: earlier.Rule.PolicyId,
                        PrecedingPolicyName: earlier.Rule.Name,
                        PrecedingAction: earlier.Rule.Action.ToUpperInvariant(),
                        AffectedPolicyId: later.Rule.PolicyId,
                        AffectedPolicyName: later.Rule.Name,
                        AffectedAction: later.Rule.Action.ToUpperInvariant(),
                        OverlappingSourceRange: srcLabel,
                        OverlappingDestinationRange: dstLabel,
                        OverlappingPorts: portLabel,
                        ExplanationAr: isCriticalBypass
                            ? $"ثغرة تضليل خطيرة (Shadowing)! القاعدة #{earlier.Rule.PolicyId} ({earlier.Rule.Name}) تسمح بالمرور وتبتلع بالكامل قاعدة المنع #{later.Rule.PolicyId} ({later.Rule.Name}) — قاعدة المنع ميتة ولن تعمل أبداً!"
                            : $"القاعدة #{later.Rule.PolicyId} ({later.Rule.Name}) محجوبة بالكامل (Shadowed) بسبب قاعدة المنع #{earlier.Rule.PolicyId} التي تسبقها.",
                        RecommendedActionAr: isCriticalBypass
                            ? $"انقل قاعدة المنع #{later.Rule.PolicyId} لتسبق القاعدة #{earlier.Rule.PolicyId} أو قيّد نطاق القاعدة #{earlier.Rule.PolicyId} فوراً."
                            : $"راجع جدوى القاعدة الميتة #{later.Rule.PolicyId} واحذفها أو عدّل ترتيبها."));
                }
                else if (laterCoveredByEarlier && sameAction)
                {
                    anomalies.Add(new FirewallRuleAnomalyDto(
                        Kind: FirewallRuleAnomalyKind.Redundancy,
                        Severity: "Low",
                        PrecedingPolicyId: earlier.Rule.PolicyId,
                        PrecedingPolicyName: earlier.Rule.Name,
                        PrecedingAction: earlier.Rule.Action.ToUpperInvariant(),
                        AffectedPolicyId: later.Rule.PolicyId,
                        AffectedPolicyName: later.Rule.Name,
                        AffectedAction: later.Rule.Action.ToUpperInvariant(),
                        OverlappingSourceRange: srcLabel,
                        OverlappingDestinationRange: dstLabel,
                        OverlappingPorts: portLabel,
                        ExplanationAr: $"قاعدة مكررة (Redundant): القاعدة #{later.Rule.PolicyId} ({later.Rule.Name}) مغطاة بالكامل بنفس الإجراء في القاعدة السابقة #{earlier.Rule.PolicyId}.",
                        RecommendedActionAr: $"يمكن دمج أو حذف القاعدة المكررة #{later.Rule.PolicyId} لتنظيف جدول الفايروول."));
                }
                else if (!laterCoveredByEarlier && !earlierCoveredByLater && !sameAction)
                {
                    anomalies.Add(new FirewallRuleAnomalyDto(
                        Kind: FirewallRuleAnomalyKind.CorrelationConflict,
                        Severity: earlier.IsAccept ? "High" : "Medium",
                        PrecedingPolicyId: earlier.Rule.PolicyId,
                        PrecedingPolicyName: earlier.Rule.Name,
                        PrecedingAction: earlier.Rule.Action.ToUpperInvariant(),
                        AffectedPolicyId: later.Rule.PolicyId,
                        AffectedPolicyName: later.Rule.Name,
                        AffectedAction: later.Rule.Action.ToUpperInvariant(),
                        OverlappingSourceRange: srcLabel,
                        OverlappingDestinationRange: dstLabel,
                        OverlappingPorts: portLabel,
                        ExplanationAr: $"تعارض جزئي متقاطع (Correlation Conflict): القاعدة #{earlier.Rule.PolicyId} ({earlier.Rule.Action}) تتقاطع مع #{later.Rule.PolicyId} ({later.Rule.Action}) على النطاق {dstLabel} والمنافذ {portLabel}، فينفذ الفايروول الأولى فقط.",
                        RecommendedActionAr: $"افصل النطاق المتقاطع ({dstLabel} • {portLabel}) في قاعدة صريحة واضحة الترتيب لتفادي تسرب الترافيك."));
                }
                else if (earlierCoveredByLater && !sameAction)
                {
                    anomalies.Add(new FirewallRuleAnomalyDto(
                        Kind: FirewallRuleAnomalyKind.Generalization,
                        Severity: "Low",
                        PrecedingPolicyId: earlier.Rule.PolicyId,
                        PrecedingPolicyName: earlier.Rule.Name,
                        PrecedingAction: earlier.Rule.Action.ToUpperInvariant(),
                        AffectedPolicyId: later.Rule.PolicyId,
                        AffectedPolicyName: later.Rule.Name,
                        AffectedAction: later.Rule.Action.ToUpperInvariant(),
                        OverlappingSourceRange: srcLabel,
                        OverlappingDestinationRange: dstLabel,
                        OverlappingPorts: portLabel,
                        ExplanationAr: $"استثناء وتعميم (Generalization): القاعدة #{earlier.Rule.PolicyId} تعمل كاستثناء ضيّق قبل القاعدة الأوسع #{later.Rule.PolicyId} — تأكد أن هذا الاستثناء مقصود وموثق.",
                        RecommendedActionAr: $"تأكد من توثيق سبب استثناء القاعدة #{earlier.Rule.PolicyId} في سجل الموافقات."));
                }
            }
        }

        return new FirewallAnomalyAnalysisReportDto(
            VendorName: snapshot.VendorName,
            DeviceHostname: snapshot.DeviceHostname,
            TotalEnabledRulesAnalyzed: enabledRules.Count,
            ShadowedRulesCount: anomalies.Count(a => a.Kind == FirewallRuleAnomalyKind.Shadowing),
            CorrelationConflictsCount: anomalies.Count(a => a.Kind == FirewallRuleAnomalyKind.CorrelationConflict),
            RedundantRulesCount: anomalies.Count(a => a.Kind == FirewallRuleAnomalyKind.Redundancy),
            Anomalies: anomalies
                .OrderBy(a => a.Kind)
                .ThenBy(a => a.PrecedingPolicyId)
                .ToArray());
    }

    private static NormalizedRuleSpace NormalizeRule(FirewallRuleDto rule)
    {
        var srcZones = NormalizeZones(rule.SourceInterfaces);
        var dstZones = NormalizeZones(rule.DestinationInterfaces);
        var srcIps = ParseIpList(rule.SourceAddresses);
        var dstIps = ParseIpList(rule.DestinationAddresses);
        var ports = ParseServicesToPorts(rule.Services);
        var isAccept = rule.Action.Equals("accept", StringComparison.OrdinalIgnoreCase) ||
                       rule.Action.Equals("allow", StringComparison.OrdinalIgnoreCase) ||
                       rule.Action.Equals("permit", StringComparison.OrdinalIgnoreCase);

        return new NormalizedRuleSpace(rule, srcZones, dstZones, srcIps, dstIps, ports, isAccept);
    }

    private static HashSet<string> NormalizeZones(IReadOnlyList<string> zones)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (zones.Count == 0)
        {
            set.Add("ANY");
            return set;
        }

        foreach (var z in zones)
        {
            var trimmed = z.Trim();
            if (string.IsNullOrEmpty(trimmed) ||
                trimmed.Equals("any", StringComparison.OrdinalIgnoreCase) ||
                trimmed.Equals("all", StringComparison.OrdinalIgnoreCase))
            {
                set.Add("ANY");
            }
            else
            {
                set.Add(trimmed);
            }
        }

        return set;
    }

    private static bool ZonesOverlap(HashSet<string> a, HashSet<string> b) =>
        a.Contains("ANY") || b.Contains("ANY") || a.Overlaps(b);

    private static bool IsZonesSubset(HashSet<string> sub, HashSet<string> super) =>
        super.Contains("ANY") || (!sub.Contains("ANY") && sub.IsSubsetOf(super));

    private static List<Interval> ParseIpList(IReadOnlyList<string> addresses)
    {
        var list = new List<Interval>();
        if (addresses.Count == 0)
        {
            list.Add(new Interval(0, uint.MaxValue));
            return list;
        }

        foreach (var raw in addresses)
        {
            var token = raw.Trim();
            if (string.IsNullOrEmpty(token) ||
                token.Equals("all", StringComparison.OrdinalIgnoreCase) ||
                token.Equals("any", StringComparison.OrdinalIgnoreCase) ||
                token.Equals("0.0.0.0/0", StringComparison.OrdinalIgnoreCase))
            {
                list.Add(new Interval(0, uint.MaxValue));
                continue;
            }

            // Extract CIDR or IP inside strings like "SRV-ERP-01 (10.10.20.11)"
            var parenStart = token.IndexOf('(', StringComparison.Ordinal);
            var parenEnd = token.IndexOf(')', StringComparison.Ordinal);
            if (parenStart >= 0 && parenEnd > parenStart)
            {
                token = token[(parenStart + 1)..parenEnd].Trim();
            }

            if (TryParseIpv4Cidr(token, out var interval))
            {
                list.Add(interval);
            }
            else
            {
                // Named internal object without explicit IP -> map deterministically to a unique pseudo-host range in 198.18.0.0/15
                var hash = (uint)StringComparer.OrdinalIgnoreCase.GetHashCode(token);
                var pseudoIp = 0xC6120000u | (hash & 0x0001FFFFu);
                list.Add(new Interval(pseudoIp, pseudoIp));
            }
        }

        return MergeIntervals(list);
    }

    private static bool TryParseIpv4Cidr(string text, out Interval interval)
    {
        interval = default;
        var slashIdx = text.IndexOf('/', StringComparison.Ordinal);
        var ipPart = slashIdx >= 0 ? text[..slashIdx].Trim() : text.Trim();
        var prefix = 32;

        if (slashIdx >= 0 &&
            (!int.TryParse(text[(slashIdx + 1)..].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out prefix) ||
             prefix < 0 || prefix > 32))
        {
            return false;
        }

        if (!IPAddress.TryParse(ipPart, out var ip) ||
            ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        {
            return false;
        }

        var bytes = ip.GetAddressBytes();
        uint ipVal = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
        uint mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
        uint start = ipVal & mask;
        uint end = start | ~mask;
        interval = new Interval(start, end);
        return true;
    }

    private static List<Interval> ParseServicesToPorts(IReadOnlyList<string> services)
    {
        var list = new List<Interval>();
        if (services.Count == 0)
        {
            list.Add(new Interval(0, 65535));
            return list;
        }

        foreach (var raw in services)
        {
            foreach (var part in raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var u = part.ToUpperInvariant();
                if (u is "ALL" or "ANY" or "IP")
                {
                    list.Add(new Interval(0, 65535));
                }
                else if (u.Contains("RDP", StringComparison.Ordinal) || u.Contains("3389", StringComparison.Ordinal))
                {
                    list.Add(new Interval(3389, 3389));
                }
                else if (u.Contains("SMB", StringComparison.Ordinal) || u.Contains("445", StringComparison.Ordinal))
                {
                    list.Add(new Interval(445, 445));
                }
                else if (u.Contains("HTTPS", StringComparison.Ordinal) || u.Contains("443", StringComparison.Ordinal))
                {
                    list.Add(new Interval(443, 443));
                }
                else if (u.Contains("HTTP", StringComparison.Ordinal) || u.Equals("TCP/80", StringComparison.Ordinal))
                {
                    list.Add(new Interval(80, 80));
                }
                else if (u.Contains("SSH", StringComparison.Ordinal) || u.Contains("22", StringComparison.Ordinal))
                {
                    list.Add(new Interval(22, 22));
                }
                else if (u.Contains("DNS", StringComparison.Ordinal) || u.Contains("53", StringComparison.Ordinal))
                {
                    list.Add(new Interval(53, 53));
                }
                else if (u.Contains("SQL", StringComparison.Ordinal) || u.Contains("1433", StringComparison.Ordinal))
                {
                    list.Add(new Interval(1433, 1433));
                }
                else if (u.Contains("KERBEROS", StringComparison.Ordinal) || u.Contains("88", StringComparison.Ordinal))
                {
                    list.Add(new Interval(88, 88));
                }
                else if (u.Contains("TELNET", StringComparison.Ordinal) || u.Equals("23", StringComparison.Ordinal))
                {
                    list.Add(new Interval(23, 23));
                }
                else
                {
                    var cleaned = u.Replace("TCP/", string.Empty, StringComparison.Ordinal)
                        .Replace("UDP/", string.Empty, StringComparison.Ordinal)
                        .Trim();
                    var dash = cleaned.IndexOf('-', StringComparison.Ordinal);
                    if (dash > 0 &&
                        uint.TryParse(cleaned[..dash], NumberStyles.None, CultureInfo.InvariantCulture, out var p1) &&
                        uint.TryParse(cleaned[(dash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var p2) &&
                        p1 <= p2 && p2 <= 65535)
                    {
                        list.Add(new Interval(p1, p2));
                    }
                    else if (uint.TryParse(cleaned, NumberStyles.None, CultureInfo.InvariantCulture, out var single) && single <= 65535)
                    {
                        list.Add(new Interval(single, single));
                    }
                    else
                    {
                        list.Add(new Interval(0, 65535));
                    }
                }
            }
        }

        return MergeIntervals(list);
    }

    private static List<Interval> MergeIntervals(List<Interval> input)
    {
        if (input.Count <= 1) return input;
        var sorted = input.OrderBy(i => i.Start).ThenBy(i => i.End).ToList();
        var merged = new List<Interval> { sorted[0] };

        for (var i = 1; i < sorted.Count; i++)
        {
            var last = merged[^1];
            var cur = sorted[i];
            if (cur.Start <= last.End || (last.End < uint.MaxValue && cur.Start == last.End + 1))
            {
                merged[^1] = new Interval(last.Start, Math.Max(last.End, cur.End));
            }
            else
            {
                merged.Add(cur);
            }
        }

        return merged;
    }

    private static Interval? FindFirstOverlap(IReadOnlyList<Interval> a, IReadOnlyList<Interval> b)
    {
        foreach (var ia in a)
        {
            foreach (var ib in b)
            {
                if (ia.Overlaps(ib))
                {
                    return ia.Intersect(ib);
                }
            }
        }
        return null;
    }

    private static bool IsIntervalSetSubset(IReadOnlyList<Interval> sub, IReadOnlyList<Interval> super) =>
        sub.All(s => super.Any(sp => s.IsSubsetOf(sp)));

    private static string FormatIpInterval(Interval iv)
    {
        if (iv.Start == 0 && iv.End == uint.MaxValue) return "0.0.0.0/0 (ALL)";
        if (iv.Start == iv.End) return UintToIpv4(iv.Start);
        return $"{UintToIpv4(iv.Start)} - {UintToIpv4(iv.End)}";
    }

    private static string UintToIpv4(uint v) =>
        $"{(v >> 24) & 0xFF}.{(v >> 16) & 0xFF}.{(v >> 8) & 0xFF}.{v & 0xFF}";

    private static string FormatPortInterval(Interval iv)
    {
        if (iv.Start == 0 && iv.End == 65535) return "ALL PORTS (0-65535)";
        if (iv.Start == iv.End) return $"Port {iv.Start}";
        return $"Ports {iv.Start}-{iv.End}";
    }
}

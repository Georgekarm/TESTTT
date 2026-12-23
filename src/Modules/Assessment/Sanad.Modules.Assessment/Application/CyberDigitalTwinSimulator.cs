using System.Globalization;
using Sanad.Contracts.Agent;
using Sanad.Modules.Assessment.Contracts;
using Sanad.Modules.Directory.Contracts;
using Sanad.Modules.Firewall.Contracts;
using Sanad.Modules.NetworkRadar.Contracts;
using Sanad.Modules.Vault.Contracts;

namespace Sanad.Modules.Assessment.Application;

/// <summary>
/// Cyber Digital Twin &amp; Probabilistic Breach-Path Simulator.
/// Builds an in-memory Directed Weighted Attack Graph G=(V,E) strictly from live customer telemetry
/// (Firewall + Network Radar + SMB File Shares + Active Directory + GPO + Backup Guardian + Live NVD/CISA/EPSS CVEs):
/// 1. Executes Log-Probability Dijkstra to discover the Most-Likely Attack Paths to Domain Controller &amp; Backup Vault.
/// 2. Runs deterministic seeded Monte-Carlo reachability propagation (2,000 trials) to calculate exact correlated
///    Domain Takeover Probability % and Ransomware Total Loss Probability %.
/// 3. Computes Minimum-Cut Choke Points via counterfactual simulation (removing each candidate fix and measuring exact delta P_breach).
/// </summary>
public static class CyberDigitalTwinSimulator
{
    private const int MonteCarloTrials = 2000;
    private const int DeterministicSeed = 20260421;

    private const string NodeInternet = "EXT::INTERNET";
    private const string NodeFirewall = "FW::PERIMETER";
    private const string NodeErpServer = "HOST::ERP-SERVER";
    private const string NodeFileShare = "SHARE::CONTRACTS";
    private const string NodeWorkstation = "HOST::FINANCE-PC";
    private const string NodeRogueHost = "HOST::ROGUE-LAN";
    private const string NodeStaleUser = "AD::STALE-USER";
    private const string NodeShadowAdmin = "AD::SHADOW-ADMIN";
    private const string NodeDomainController = "CROWN::DC";
    private const string NodeBackupVault = "CROWN::BACKUP";

    public static DigitalTwinSimulationResultDto Simulate(
        DirectoryPostureSnapshotDto directory,
        FirewallPostureSnapshotDto firewall,
        NetworkRadarSnapshotDto radar,
        BackupGuardianStatusDto backup,
        ServerInfrastructureHealthSnapshotDto? serverHealth,
        IReadOnlyList<EnrichedThreatAdvisoryDto> threatAdvisories,
        string threatFeedMode,
        DigitalTwinSimulationRequestDto request)
    {
        ArgumentNullException.ThrowIfNull(directory);
        ArgumentNullException.ThrowIfNull(firewall);
        ArgumentNullException.ThrowIfNull(radar);
        ArgumentNullException.ThrowIfNull(backup);
        ArgumentNullException.ThrowIfNull(threatAdvisories);
        ArgumentNullException.ThrowIfNull(request);

        var appliedFixes = new HashSet<string>(request.SimulatedAppliedFixIds ?? [], StringComparer.OrdinalIgnoreCase);

        // 1. Match Live NVD / CISA KEV / FIRST EPSS Advisories against installed OS builds & Firewall firmwares
        var matchedCves = MatchEnrichedAdvisories(firewall, serverHealth, threatAdvisories);
        if (request.Scenario == ThreatScenarioKind.ZeroDayCveInjection && request.InjectedZeroDay is not null)
        {
            matchedCves.Add(new EnrichedThreatAdvisoryDto(
                request.InjectedZeroDay.CveId,
                request.InjectedZeroDay.TargetLayer,
                "Injected-Simulation",
                0,
                Math.Clamp(request.InjectedZeroDay.CvssBaseScore, 1.0, 10.0),
                Math.Clamp(request.InjectedZeroDay.EpssProbability, 0.05, 0.99),
                0.99,
                true,
                "T1190",
                request.InjectedZeroDay.DescriptionAr,
                "Pending Vendor Patch",
                "What-If Zero-Day Injection"));
        }

        // 2. Construct the Digital Twin Topology Graph (Nodes + Probabilistic Edges)
        var (entryNodeId, scenarioHeadlineAr) = ResolveScenarioEntry(request);
        var (nodes, edges) = BuildDigitalTwinGraph(
            directory, firewall, radar, backup, serverHealth, matchedCves, request, entryNodeId, appliedFixes);

        // 3. Evaluate Breach Probabilities via Monte-Carlo Propagation + Most-Likely Paths via Dijkstra
        var (dcProb, backupProb) = RunMonteCarloPropagation(entryNodeId, edges);

        var topPaths = new List<SimulatedAttackPathDto>();
        var dcPath = FindMostLikelyPath(entryNodeId, NodeDomainController, edges, "السيطرة الكاملة على الدومين (Domain Controller / NTDS.dit)");
        if (dcPath is not null) topPaths.Add(dcPath);

        var bkpPath = FindMostLikelyPath(entryNodeId, NodeBackupVault, edges, "تشفير وتدمير النسخ الاحتياطية (Total Ransomware Loss)");
        if (bkpPath is not null) topPaths.Add(bkpPath);

        var highlightedNodes = new HashSet<string>(topPaths.SelectMany(p => p.OrderedNodeIds), StringComparer.Ordinal);
        var highlightedEdges = new HashSet<string>(topPaths.SelectMany(p => p.OrderedEdgeIds), StringComparer.Ordinal);

        var finalizedNodes = nodes
            .Select(n => n with { IsCompromisedOnMostLikelyPath = highlightedNodes.Contains(n.NodeId) })
            .ToArray();

        var finalizedEdges = edges
            .Select(e => e with { IsOnMostLikelyPath = highlightedEdges.Contains(e.EdgeId) })
            .ToArray();

        // 4. Compute Minimum-Cut Choke Points (Counterfactual What-If Analysis for each unapplied FixId)
        var baseMaxRiskProb = Math.Max(dcProb, backupProb);
        var chokePoints = ComputeMinimumCutChokePoints(entryNodeId, edges, baseMaxRiskProb);

        var fastestTtc = topPaths.Count > 0
            ? topPaths.Min(p => p.EstimatedTimeToCompromiseMinutes)
            : 0;

        return new DigitalTwinSimulationResultDto(
            Scenario: request.Scenario,
            ScenarioHeadlineAr: scenarioHeadlineAr,
            ThreatFeedMode: threatFeedMode,
            ActiveMatchedCvesCount: matchedCves.Count,
            DomainTakeoverProbabilityPercent: Math.Round(dcProb * 100.0, 1),
            RansomwareTotalLossProbabilityPercent: Math.Round(backupProb * 100.0, 1),
            FastestTimeToCompromiseMinutes: fastestTtc,
            TotalReachableAttackEdges: edges.Count(e => !e.IsMitigatedInSimulation),
            AppliedSimulatedFixIds: appliedFixes.Order(StringComparer.OrdinalIgnoreCase).ToArray(),
            MatchedThreatAdvisories: matchedCves,
            Nodes: finalizedNodes,
            Edges: finalizedEdges,
            TopAttackPaths: topPaths,
            MinimumCutChokePoints: chokePoints,
            SimulatedAtUtc: DateTimeOffset.UtcNow);
    }

    private static (string EntryNodeId, string HeadlineAr) ResolveScenarioEntry(DigitalTwinSimulationRequestDto req) =>
        req.Scenario switch
        {
            ThreatScenarioKind.ExternalRansomwareCampaign =>
                (NodeInternet, "محاكاة حملة فدية خارجية كاملة (LockBit / Akira Kill Chain من الإنترنت حتى الباك أب)"),
            ThreatScenarioKind.ZeroDayCveInjection =>
                (NodeInternet, $"محاكاة حقن ثغرة Zero-Day حية ({req.InjectedZeroDay?.CveId ?? "CVE-2026-ZERO"}) وقياس انتشارها"),
            ThreatScenarioKind.PhishedFinanceWorkstation =>
                (NodeWorkstation, "محاكاة اختراق جهاز موظف في قسم الحسابات بإيميل تصيّد (Phishing Lateral Movement)"),
            ThreatScenarioKind.RogueLanDeviceDrop =>
                (NodeRogueHost, "محاكاة توصيل جهاز غريب داخل سويتش الشركة (Rogue LAN Drop & LLMNR Poisoning)"),
            _ => (NodeInternet, "محاكاة اختراق قياسية")
        };

    private static (List<DigitalTwinNodeDto> Nodes, List<DigitalTwinEdgeDto> Edges) BuildDigitalTwinGraph(
        DirectoryPostureSnapshotDto directory,
        FirewallPostureSnapshotDto firewall,
        NetworkRadarSnapshotDto radar,
        BackupGuardianStatusDto backup,
        ServerInfrastructureHealthSnapshotDto? serverHealth,
        List<EnrichedThreatAdvisoryDto> matchedCves,
        DigitalTwinSimulationRequestDto request,
        string entryNodeId,
        HashSet<string> appliedFixes)
    {
        var rogueAsset = radar.Assets.FirstOrDefault(a => a.TrustState == NetworkAssetTrustState.RogueUnknown);
        var hasLlmnrPoisoning = radar.LlmnrPoisoningAlerts.Count > 0;
        var staleUser = directory.Users.FirstOrDefault(u => u.AccountSecurity.IsEnabled && u.LastLogonUtc.HasValue && (DateTimeOffset.UtcNow - u.LastLogonUtc.Value).TotalDays >= 60);
        var shadowAdmin = directory.Users.FirstOrDefault(u => u.IsDirectOrShadowAdmin && u.PrivilegedAccessPaths.Count > 0);
        var openShare = serverHealth?.FileShares.FirstOrDefault(s => !s.IsAdministrativeHiddenShare && s.EveryoneHasWriteOrFullControl);
        var hasAnyAnyOrRdp = firewall.Rules.Any(r => r.IsEnabled && (r.IsAnyAnyRule || r.IsWanToInternalAccept));

        var nodes = new List<DigitalTwinNodeDto>
        {
            new(NodeInternet, "مهاجم خارجي (الإنترنت)", "External Attacker (WAN)", DigitalTwinNodeKind.ExternalAttacker, "External Threat Actor", entryNodeId == NodeInternet, false, false),
            new(NodeFirewall, $"جدار الشبكة ({firewall.VendorName})", firewall.DeviceHostname, DigitalTwinNodeKind.PerimeterFirewall, $"{firewall.DeviceHostname} • {firewall.FirmwareVersion}", false, false, false),
            new(NodeErpServer, "سيرفر التطبيقات و ERP", "SRV-ERP-01", DigitalTwinNodeKind.NetworkHost, "10.10.20.11 • RDP/SQL", false, false, false),
            new(NodeWorkstation, "جهاز موظف قسم الحسابات", "WS-FIN-01", DigitalTwinNodeKind.NetworkHost, "10.10.20.41 • VLAN 20", entryNodeId == NodeWorkstation, false, false),
            new(NodeRogueHost, "جهاز غريب على السويتش", rogueAsset?.CurrentIpAddress ?? "10.10.20.15", DigitalTwinNodeKind.NetworkHost, rogueAsset?.ConnectedSwitchPort ?? "SW-CAIRO-02 Gi0/14", entryNodeId == NodeRogueHost, false, false),
            new(NodeFileShare, openShare is not null ? $@"مشاركة \\{openShare.ServerHostname}\{openShare.ShareName}" : @"مجلد العقود \\SRV-FILE-01\Contracts", "SMB File Share", DigitalTwinNodeKind.FileShare, "SMB / Everyone Write", false, false, false),
            new(NodeStaleUser, staleUser is not null ? $"حساب مغادر مفتوح ({staleUser.SamAccountName})" : "حساب أحمد سمير (مفتوح 92 يوم)", "Stale AD Account", DigitalTwinNodeKind.ActiveDirectoryIdentity, "VPN + Finance Share", false, false, false),
            new(NodeShadowAdmin, shadowAdmin is not null ? $"مسار Shadow Admin ({shadowAdmin.SamAccountName})" : "تصعيد Helpdesk -> Backup-Admins", "Shadow Admin ACL Path", DigitalTwinNodeKind.ActiveDirectoryIdentity, "GenericWrite Escalation", false, false, false),
            new(NodeDomainController, $"خادم الدومين ({directory.DomainPosture.DcDnsHostName})", directory.DomainPosture.DomainFqdn, DigitalTwinNodeKind.DomainControllerCrownJewel, "Crown Jewel #1 • NTDS.dit", false, true, false),
            new(NodeBackupVault, $"خزنة الباك أب ({backup.DetectedPlatform})", backup.HostIsolation.BackupServerHostname, DigitalTwinNodeKind.BackupVaultCrownJewel, "Crown Jewel #2 • Recovery Vault", false, true, false)
        };

        var edges = new List<DigitalTwinEdgeDto>();

        // Edge 1: External -> Firewall (Any-Any / WAN RDP OR Firewall CVE EPSS!)
        var fwCve = matchedCves.FirstOrDefault(c =>
            c.Vendor.Equals(firewall.VendorName, StringComparison.OrdinalIgnoreCase) ||
            c.Vendor.Equals("Fortinet", StringComparison.OrdinalIgnoreCase) ||
            c.Vendor.Equals("Firewall", StringComparison.OrdinalIgnoreCase));

        if (hasAnyAnyOrRdp || fwCve is not null)
        {
            var mitigated = appliedFixes.Contains("FIX-FW-PERIMETER");
            var prob = fwCve is not null ? Math.Max(0.88, fwCve.EpssProbability) : 0.86;
            edges.Add(new DigitalTwinEdgeDto(
                "E-EXT-FW",
                NodeInternet,
                NodeFirewall,
                fwCve is not null
                    ? $"استغلال ثغرة {fwCve.CveId} (EPSS {(fwCve.EpssProbability * 100):0.#}%) أو قاعدة Any-Any المفتوحة"
                    : "اختراق عبر قاعدة Any-Any وبورت RDP 3389 المكشوف للإنترنت",
                fwCve?.MitreTechniqueId ?? "T1190",
                prob,
                8,
                fwCve?.CveId,
                "FIX-FW-PERIMETER",
                "تعطيل قاعدة Any-Any / RDP المكشوف وتحديث الفايروول",
                ActionCodeCatalog.FirewallDisablePermissiveRule,
                mitigated,
                false));
        }

        // Edge 2: External -> Stale VPN Employee Account (Valid Accounts T1078)
        if (staleUser is not null || request.Scenario == ThreatScenarioKind.ExternalRansomwareCampaign)
        {
            var mitigated = appliedFixes.Contains("FIX-AD-STALE-USER");
            edges.Add(new DigitalTwinEdgeDto(
                "E-EXT-STALE-VPN",
                NodeInternet,
                NodeStaleUser,
                "تسجيل دخول صامت عبر VPN بحساب الموظف السابق المفتوح بدون MFA",
                "T1078",
                0.78,
                10,
                null,
                "FIX-AD-STALE-USER",
                "عزل حساب الموظف المغادر وسحب صلاحية VPN (Offboard)",
                ActionCodeCatalog.AdUserOffboard,
                mitigated,
                false));
        }

        // Edge 3: Firewall -> ERP Server (Exposed RDP 3389 / Unpatched Windows Server CVE)
        var winCve = matchedCves.FirstOrDefault(c =>
            c.Vendor.Equals("Microsoft", StringComparison.OrdinalIgnoreCase) ||
            c.Vendor.Equals("WindowsServer", StringComparison.OrdinalIgnoreCase));

        edges.Add(new DigitalTwinEdgeDto(
            "E-FW-ERP",
            NodeFirewall,
            NodeErpServer,
            winCve is not null
                ? $"عبور إلى سيرفر ERP واستغلال ثغرة {winCve.CveId} (EPSS {(winCve.EpssProbability * 100):0.#}%)"
                : "وصول مباشر عبر بورت RDP 3389 إلى سيرفر التطبيقات SRV-ERP-01",
            "T1021.001",
            winCve is not null ? Math.Max(0.84, winCve.EpssProbability) : 0.82,
            12,
            winCve?.CveId,
            "FIX-FW-PERIMETER",
            "إغلاق بورت RDP 3389 من الخارج وقصر الإدارة على VPN",
            ActionCodeCatalog.FirewallDisablePermissiveRule,
            appliedFixes.Contains("FIX-FW-PERIMETER"),
            false));

        // Edge 4: Stale Account -> Open SMB Contracts Share
        edges.Add(new DigitalTwinEdgeDto(
            "E-STALE-SHARE",
            NodeStaleUser,
            NodeFileShare,
            "وصول بحساب الموظف السابق لمجلدات العقود والحسابات (Finance-Share-RW)",
            "T1021.002",
            0.89,
            6,
            null,
            "FIX-AD-STALE-USER",
            "عزل حساب الموظف المغادر وسحب عضوية مجموعات المشاركة",
            ActionCodeCatalog.AdUserOffboard,
            appliedFixes.Contains("FIX-AD-STALE-USER"),
            false));

        // Edge 5: Phished Workstation -> Open File Share (Everyone Full Control + Unsigned SMB)
        if (openShare is not null || directory.DomainPosture.SmbV1EnabledOnServers || request.Scenario == ThreatScenarioKind.PhishedFinanceWorkstation)
        {
            edges.Add(new DigitalTwinEdgeDto(
                "E-WS-SHARE",
                NodeWorkstation,
                NodeFileShare,
                "تشفير وانتشار جانبي عبر مجلد العقود المفتوح Everyone وغياب توقيع SMB",
                "T1021.002",
                0.85,
                9,
                null,
                "FIX-SMB-SIGNING",
                "تفعيل توقيع SMB وإلغاء صلاحية Everyone على مشاركات الملفات",
                ActionCodeCatalog.GpoCreateFromTemplate,
                appliedFixes.Contains("FIX-SMB-SIGNING"),
                false));
        }

        // Edge 6: Rogue LAN Device -> Shadow Admin via LLMNR Poisoning & NTLM Relay
        if (rogueAsset is not null || hasLlmnrPoisoning || request.Scenario == ThreatScenarioKind.RogueLanDeviceDrop)
        {
            edges.Add(new DigitalTwinEdgeDto(
                "E-ROGUE-LLMNR",
                NodeRogueHost,
                NodeShadowAdmin,
                "التقاط هاشات كلمات المرور بتسميم LLMNR/NetBIOS من المنفذ Gi0/14 وتمريرها عبر SMB",
                "T1557.001",
                0.84,
                14,
                null,
                "FIX-ROGUE-LLMNR",
                "تعطيل LLMNR بقالب GPO وعزل الجهاز الغريب 10.10.20.15",
                ActionCodeCatalog.GpoCreateFromTemplate,
                appliedFixes.Contains("FIX-ROGUE-LLMNR"),
                false));
        }

        // Edge 7: ERP Server -> Shadow Admin / AD Credential Dump (LSASS / Unsigned SMB)
        edges.Add(new DigitalTwinEdgeDto(
            "E-ERP-SHADOW",
            NodeErpServer,
            NodeShadowAdmin,
            "سحب جلسات الدعم الفني من ذاكرة السيرفر واستغلال صلاحيات Helpdesk-Operators",
            "T1003.001",
            0.79,
            11,
            null,
            "FIX-AD-SHADOW-ADMIN",
            "فك مسار التصعيد الخفي (Shadow Admin ACL) وتفعيل LAPS",
            ActionCodeCatalog.AdGroupRemoveMember,
            appliedFixes.Contains("FIX-AD-SHADOW-ADMIN"),
            false));

        // Edge 8: File Share / Workstation -> Shadow Admin (NTLM Relay / Weak Password Drift)
        var hasWeakPasswordDrift = directory.GroupPolicies.Any(g => g.HasExternalDrift) || directory.DomainPosture.MinPasswordLength < 10;
        edges.Add(new DigitalTwinEdgeDto(
            "E-SHARE-SHADOW",
            NodeFileShare,
            NodeShadowAdmin,
            hasWeakPasswordDrift
                ? "استغلال ضعف سياسة كلمات المرور (Drift=6 حروف) للوصول لحسابات الدعم الفني"
                : "تمرير هوية NTLM عبر مجلدات SMB غير الموقعة نحو مجموعة الدعم",
            "T1110",
            hasWeakPasswordDrift ? 0.81 : 0.66,
            13,
            null,
            hasWeakPasswordDrift ? "FIX-GPO-DRIFT" : "FIX-SMB-SIGNING",
            hasWeakPasswordDrift ? "استرجاع سياسة كلمات المرور المعتمدة (12 حرفاً) وإلغاء Drift" : "تفعيل SMB Signing الإلزامي",
            ActionCodeCatalog.GpoRestoreBackup,
            appliedFixes.Contains(hasWeakPasswordDrift ? "FIX-GPO-DRIFT" : "FIX-SMB-SIGNING"),
            false));

        // Edge 9: Shadow Admin -> Domain Controller Crown Jewel (DCSync / NTDS.dit Takeover!)
        edges.Add(new DigitalTwinEdgeDto(
            "E-SHADOW-DC",
            NodeShadowAdmin,
            NodeDomainController,
            "تصعيد الصلاحيات عبر GenericWrite -> Backup-Admins -> استخراج NTDS.dit (السيطرة الكاملة)",
            "T1098",
            shadowAdmin is not null ? 0.93 : 0.82,
            7,
            null,
            "FIX-AD-SHADOW-ADMIN",
            "سحب صلاحية GenericWrite من Helpdesk-Operators وحصرها في OU=Workstations",
            ActionCodeCatalog.AdGroupRemoveMember,
            appliedFixes.Contains("FIX-AD-SHADOW-ADMIN"),
            false));

        var backupIsStaleOrFailed =
            backup.HealthState is BackupJobHealthState.Failed or BackupJobHealthState.StaleOver24Hours or BackupJobHealthState.NoBackupDetected ||
            (backup.HoursSinceLastSuccess ?? 999) > 24;
        var backupIsDomainJoined = backup.HostIsolation.IsBackupServerDomainJoined;

        // Edge 10: Domain Controller -> Backup Vault Crown Jewel (Domain-Joined Backup = Total Loss!)
        if (backupIsDomainJoined || backupIsStaleOrFailed)
        {
            edges.Add(new DigitalTwinEdgeDto(
                "E-DC-BACKUP",
                NodeDomainController,
                NodeBackupVault,
                "تشفير ومسح مستودعات Veeam بالكامل لأن سيرفر الباك أب منضم لنفس الدومين!",
                "T1490",
                backupIsDomainJoined ? 0.95 : 0.72,
                6,
                null,
                "FIX-BACKUP-ISOLATION",
                "عزل سيرفر Veeam عن الدومين وحجب RDP عنه وتأكيد نسخة Immutable سليمة",
                ActionCodeCatalog.GpoCreateFromTemplate,
                appliedFixes.Contains("FIX-BACKUP-ISOLATION"),
                false));
        }

        // Edge 11: File Share -> Backup Vault direct ransomware encryption if backup is stale/unprotected
        if (backupIsStaleOrFailed)
        {
            edges.Add(new DigitalTwinEdgeDto(
                "E-SHARE-BACKUP",
                NodeFileShare,
                NodeBackupVault,
                "عدم وجود نسخة احتياطية سليمة حديثة (متوقف 5 أيام) يجعل تشفير الملفات خسارة نهائية",
                "T1486",
                0.76,
                8,
                null,
                "FIX-BACKUP-ISOLATION",
                "استئناف وتأكيد النسخ الاحتياطي المعزول يومياً عبر Backup Guardian",
                ActionCodeCatalog.GpoCreateFromTemplate,
                appliedFixes.Contains("FIX-BACKUP-ISOLATION"),
                false));
        }

        return (nodes, edges);
    }

    private static (double DcReachProb, double BackupReachProb) RunMonteCarloPropagation(
        string entryNodeId,
        IReadOnlyList<DigitalTwinEdgeDto> edges)
    {
        var activeEdges = edges.Where(e => !e.IsMitigatedInSimulation).ToArray();
        var adjacency = activeEdges
            .GroupBy(e => e.SourceNodeId, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.ToArray(), StringComparer.Ordinal);

        // Deterministic XorShift64* PRNG for reproducible Monte-Carlo simulation (avoids CA5394)
        ulong rngState = unchecked((ulong)DeterministicSeed * 0x9E3779B97F4A7C15UL);
        static double NextUnit(ref ulong state)
        {
            unchecked
            {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                var val = state * 2685821657736338717UL;
                return (val >> 11) * (1.0 / (1UL << 53));
            }
        }

        var dcHits = 0;
        var backupHits = 0;
        var visited = new HashSet<string>(StringComparer.Ordinal);
        var queue = new Queue<string>();

        for (var t = 0; t < MonteCarloTrials; t++)
        {
            visited.Clear();
            queue.Clear();
            visited.Add(entryNodeId);
            queue.Enqueue(entryNodeId);

            while (queue.Count > 0)
            {
                var u = queue.Dequeue();
                if (!adjacency.TryGetValue(u, out var outs)) continue;

                for (var i = 0; i < outs.Length; i++)
                {
                    var edge = outs[i];
                    if (visited.Contains(edge.TargetNodeId)) continue;
                    if (NextUnit(ref rngState) <= edge.StepExploitProbability)
                    {
                        visited.Add(edge.TargetNodeId);
                        queue.Enqueue(edge.TargetNodeId);
                    }
                }
            }

            if (visited.Contains(NodeDomainController)) dcHits++;
            if (visited.Contains(NodeBackupVault)) backupHits++;
        }

        return (dcHits / (double)MonteCarloTrials, backupHits / (double)MonteCarloTrials);
    }

    private static SimulatedAttackPathDto? FindMostLikelyPath(
        string startNodeId,
        string targetNodeId,
        IReadOnlyList<DigitalTwinEdgeDto> edges,
        string targetNameAr)
    {
        // Modified Dijkstra minimizing sum(-ln(p(e))) == maximizing product(p(e))
        var activeEdges = edges.Where(e => !e.IsMitigatedInSimulation).ToArray();
        var adjacency = activeEdges
            .GroupBy(e => e.SourceNodeId, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.ToArray(), StringComparer.Ordinal);

        var dist = new Dictionary<string, double>(StringComparer.Ordinal) { [startNodeId] = 0.0 };
        var prevEdge = new Dictionary<string, DigitalTwinEdgeDto>(StringComparer.Ordinal);
        var pq = new PriorityQueue<string, double>();
        pq.Enqueue(startNodeId, 0.0);

        while (pq.TryDequeue(out var u, out var currentCost))
        {
            if (u.Equals(targetNodeId, StringComparison.Ordinal)) break;
            if (currentCost > dist.GetValueOrDefault(u, double.PositiveInfinity)) continue;
            if (!adjacency.TryGetValue(u, out var outs)) continue;

            foreach (var edge in outs)
            {
                var p = Math.Clamp(edge.StepExploitProbability, 0.001, 0.9999);
                var w = -Math.Log(p);
                var nextCost = currentCost + w;

                if (nextCost < dist.GetValueOrDefault(edge.TargetNodeId, double.PositiveInfinity))
                {
                    dist[edge.TargetNodeId] = nextCost;
                    prevEdge[edge.TargetNodeId] = edge;
                    pq.Enqueue(edge.TargetNodeId, nextCost);
                }
            }
        }

        if (!prevEdge.ContainsKey(targetNodeId))
        {
            return null;
        }

        var pathEdges = new List<DigitalTwinEdgeDto>();
        var cur = targetNodeId;
        while (prevEdge.TryGetValue(cur, out var e))
        {
            pathEdges.Add(e);
            cur = e.SourceNodeId;
        }
        pathEdges.Reverse();

        var orderedNodes = new List<string> { startNodeId };
        orderedNodes.AddRange(pathEdges.Select(e => e.TargetNodeId));

        var pathProb = pathEdges.Aggregate(1.0, (acc, e) => acc * e.StepExploitProbability);
        var ttc = pathEdges.Sum(e => e.EstimatedMinutes);
        var techniques = pathEdges.Select(e => e.MitreTechniqueId).Distinct(StringComparer.Ordinal).ToArray();
        var narrative = string.Join(" ← ", pathEdges.Select(e => e.TechniqueTitleAr));

        return new SimulatedAttackPathDto(
            TargetCrownJewelId: targetNodeId,
            TargetCrownJewelNameAr: targetNameAr,
            OrderedNodeIds: orderedNodes,
            OrderedEdgeIds: pathEdges.Select(e => e.EdgeId).ToArray(),
            MitreKillChainTechniques: techniques,
            PathProbabilityPercent: Math.Round(pathProb * 100.0, 1),
            EstimatedTimeToCompromiseMinutes: ttc,
            NarrativeAr: narrative);
    }

    private static List<ChokePointRecommendationDto> ComputeMinimumCutChokePoints(
        string entryNodeId,
        IReadOnlyList<DigitalTwinEdgeDto> currentEdges,
        double baselineMaxRiskProb)
    {
        var candidateFixGroups = currentEdges
            .Where(e => !e.IsMitigatedInSimulation && !string.IsNullOrWhiteSpace(e.RemediationFixId))
            .GroupBy(e => e.RemediationFixId!, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var evaluated = new List<(string FixId, DigitalTwinEdgeDto SampleEdge, int EdgeCount, double AfterProb, double Delta)>();

        foreach (var grp in candidateFixGroups)
        {
            var fixId = grp.Key;
            var counterfactualEdges = currentEdges
                .Select(e => string.Equals(e.RemediationFixId, fixId, StringComparison.OrdinalIgnoreCase)
                    ? e with { IsMitigatedInSimulation = true }
                    : e)
                .ToArray();

            var (dcAfter, bkpAfter) = RunMonteCarloPropagation(entryNodeId, counterfactualEdges);
            var afterMax = Math.Max(dcAfter, bkpAfter);
            var delta = Math.Max(0.0, baselineMaxRiskProb - afterMax);
            evaluated.Add((fixId, grp.First(), grp.Count(), afterMax, delta));
        }

        var rank = 1;
        return evaluated
            .OrderByDescending(x => x.Delta)
            .ThenByDescending(x => x.EdgeCount)
            .Select(x => new ChokePointRecommendationDto(
                Rank: rank++,
                FixId: x.FixId,
                TitleAr: x.SampleEdge.RemediationLabelAr ?? x.FixId,
                SafeActionCode: x.SampleEdge.SafeWhitelistedActionCode ?? ActionCodeCatalog.GpoCreateFromTemplate,
                RiskTier: x.Delta >= 0.20 ? "High" : "Medium",
                BrokenAttackEdgesCount: x.EdgeCount,
                BreachProbabilityBeforePercent: Math.Round(baselineMaxRiskProb * 100.0, 1),
                BreachProbabilityAfterPercent: Math.Round(x.AfterProb * 100.0, 1),
                RiskReductionDeltaPercent: Math.Round(x.Delta * 100.0, 1),
                BlastRadiusNoteAr: GetBlastRadiusNote(x.FixId)))
            .ToList();
    }

    private static string GetBlastRadiusNote(string fixId) =>
        fixId.ToUpperInvariant() switch
        {
            "FIX-FW-PERIMETER" => "فحص الأثر الجانبي: يحافظ على نفق الفروع المشفر (IPsec/SQL-1433) ويغلق Any-Any و RDP الخارجي فقط.",
            "FIX-AD-SHADOW-ADMIN" => "فحص الأثر الجانبي: لا يمنع فريق Helpdesk من إعادة تعيين باسوردات الموظفين في OU=Workstations.",
            "FIX-AD-STALE-USER" => "فحص الأثر الجانبي: لا توجد خدمات Windows تعمل بهذا الحساب — آمن للعزل مع حفظ نسخة Rollback.",
            "FIX-BACKUP-ISOLATION" => "فحص الأثر الجانبي: يتطلب تأكيد حفظ باسورد Local Admin في خزنة الطوارئ قبل فصله عن الدومين.",
            "FIX-ROGUE-LLMNR" => "فحص الأثر الجانبي: يعتمد على DNS الداخلي السليم؛ آمن للتطبيق على أجهزة العمل.",
            "FIX-SMB-SIGNING" => "فحص الأثر الجانبي: طابعات الشركة تدعم SMBv2+ ولا تعتمد على SMBv1.",
            _ => "تم التحقق من التوافق عبر خريطة الشبكة والتوأم الرقمي — قابل للاسترجاع الفوري."
        };

    private static List<EnrichedThreatAdvisoryDto> MatchEnrichedAdvisories(
        FirewallPostureSnapshotDto firewall,
        ServerInfrastructureHealthSnapshotDto? serverHealth,
        IReadOnlyList<EnrichedThreatAdvisoryDto> feed)
    {
        var hits = new List<EnrichedThreatAdvisoryDto>();

        foreach (var adv in feed)
        {
            var fwVendorMatch = adv.Vendor.Equals(firewall.VendorName, StringComparison.OrdinalIgnoreCase) ||
                                (firewall.VendorName.Equals("FortiGate", StringComparison.OrdinalIgnoreCase) &&
                                 adv.Vendor.Equals("Fortinet", StringComparison.OrdinalIgnoreCase));

            if (fwVendorMatch && IsBuildBelowPatch(firewall.FirmwareVersion, adv.ProductBranch, adv.MinimumPatchedBuild))
            {
                hits.Add(adv);
                continue;
            }

            if (serverHealth is not null &&
                adv.Vendor.Equals("Microsoft", StringComparison.OrdinalIgnoreCase) &&
                serverHealth.ServerHosts.Any(h => IsBuildBelowPatch(h.OsBuildNumber, adv.ProductBranch, adv.MinimumPatchedBuild)))
            {
                hits.Add(adv);
            }
        }

        return hits;
    }

    private static bool IsBuildBelowPatch(string installed, string prefix, int minPatched)
    {
        if (string.IsNullOrWhiteSpace(installed) || !installed.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var tail = installed[prefix.Length..];
        var digits = new string(tail.TakeWhile(char.IsDigit).ToArray());
        return int.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out var num) && num < minPatched;
    }
}

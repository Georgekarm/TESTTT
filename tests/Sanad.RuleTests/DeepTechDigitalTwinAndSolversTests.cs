using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Assessment.Application;
using Sanad.Modules.Assessment.Contracts;
using Sanad.Modules.Copilot.Application;
using Sanad.Modules.Directory.Application;
using Sanad.Modules.Directory.Contracts;
using Sanad.Modules.Firewall.Application;
using Sanad.Modules.Firewall.Contracts;
using Sanad.Modules.NetworkRadar.Contracts;
using Sanad.Modules.Vault.Contracts;
using Xunit;

namespace Sanad.RuleTests;

public sealed class DeepTechDigitalTwinAndSolversTests
{
    [Fact]
    public void EffectiveGpoRsopSolver_RespectsBlockInheritance_PiercedByEnforced_AndDetectsSecurityDowngradeCollision()
    {
        var tenantId = TenantId.New();
        var siteId = SiteId.New();
        var gpoSanad = new GpoSummaryDto(
            Guid.NewGuid(), "SANAD-Password-Baseline", 3, DateTimeOffset.UtcNow,
            true, false, true, ["Authenticated Users"],
            [new GpoLinkDto("OU=Finance,OU=Corp,DC=nile,DC=local", true, false, 1)],
            [new GpoSettingItemDto("Account", "Minimum Password Length", "الحد الأدنى لطول الباسورد", GpoPolicyScope.Computer, "Enabled", "12 characters", @"SecEdit\System Access\MinimumPasswordLength", ["Password"])],
            false);

        var gpoParentBlocked = new GpoSummaryDto(
            Guid.NewGuid(), "Corp-Parent-Blocked", 1, DateTimeOffset.UtcNow,
            false, false, true, ["Authenticated Users"],
            [new GpoLinkDto("OU=Corp,DC=nile,DC=local", true, false, 1)],
            [new GpoSettingItemDto("DNS", "Disable LLMNR", "تعطيل LLMNR", GpoPolicyScope.Computer, "Enabled", "0", @"HKLM\DNS\EnableMulticast", ["LLMNR"])],
            false);

        var gpoDomainEnforcedDrift = new GpoSummaryDto(
            Guid.NewGuid(), "Domain-Drift-Weak-Password", 5, DateTimeOffset.UtcNow,
            false, false, true, ["Authenticated Users"],
            [new GpoLinkDto("DC=nile,DC=local", true, true, 1)], // Enforced! Pierces BlockInheritance & wins!
            [new GpoSettingItemDto("Account", "Minimum Password Length", "الحد الأدنى لطول الباسورد", GpoPolicyScope.Computer, "Enabled", "6 characters", @"SecEdit\System Access\MinimumPasswordLength", ["Password"])],
            true);

        var dir = new DirectoryPostureSnapshotDto(
            tenantId, siteId,
            new AdDomainSecurityPostureDto("nile.local", "DC01.nile.local", Guid.NewGuid(), 100, 6, 12, 0, null, false, false, true, true, true),
            [], [], [], [], [gpoSanad, gpoParentBlocked, gpoDomainEnforcedDrift]);

        var rsop = EffectiveGpoRsopSolver.ComputeEffectiveRsop(
            dir,
            new GpoRsopEvaluationRequestDto(
                "WS-FIN-01$",
                "OU=Finance,OU=Corp,DC=nile,DC=local",
                GpoPolicyScope.Computer,
                [],
                [new GpoOuBlockInheritanceRuleDto("OU=Finance,OU=Corp,DC=nile,DC=local", true)]));

        // Parent non-enforced GPO must be skipped due to BlockInheritance on OU=Finance
        var skippedParent = Assert.Single(rsop.AppliedGpoOrder, s => s.GpoDisplayName == "Corp-Parent-Blocked");
        Assert.True(skippedParent.WasSkippedDueToFilterOrBlock);

        // Domain Enforced Drift GPO must pierce BlockInheritance and win Rank 1
        var enforcedStep = Assert.Single(rsop.AppliedGpoOrder, s => s.GpoDisplayName == "Domain-Drift-Weak-Password");
        Assert.False(enforcedStep.WasSkippedDueToFilterOrBlock);
        Assert.Equal(1, enforcedStep.PrecedenceRank);

        // Effective MinimumPasswordLength must be downgraded to "6 characters" and flagged as SecurityHardeningDowngraded!
        Assert.Equal(1, rsop.SecurityDowngradeCollisionCount);
        var collision = Assert.Single(rsop.Collisions);
        Assert.Equal(GpoCollisionKind.SecurityHardeningDowngraded, collision.Kind);
        Assert.Equal("6 characters", collision.WinningValue);
        Assert.Equal("12 characters", collision.OverriddenValue);
    }

    [Fact]
    public void FirewallPolicyAnomalySolver_Detects5TupleShadowing_Redundancy_AndCorrelationConflict()
    {
        var snapshot = new FirewallPostureSnapshotDto(
            TenantId.New(), SiteId.New(), "FortiGate", "FG-100F", "SN-01", "v7.2.5", true, [], 2, false,
            Rules:
            [
                // Rule #14 allows ALL to 10.10.20.0/24 -> completely shadows Rule #19 DENY RDP to 10.10.20.11/32!
                new(14, "Temp-Vendor-Any", ["wan1"], ["lan"], ["0.0.0.0/0"], ["10.10.20.0/24"], ["ALL"], "accept", true, "all", false, false, false, null, true, true, true, false),
                new(19, "Block-RDP-ERP", ["wan1"], ["lan"], ["0.0.0.0/0"], ["10.10.20.11/32"], ["RDP"], "deny", true, "all", false, false, false, null, false, false, false, false),
                // Rule #22 & #28 overlap partially on 10.20.10.128/25 -> 10.10.20.11/32 port 1433 with opposite actions -> CorrelationConflict!
                new(22, "Allow-Alex-SQL", ["vpn"], ["lan"], ["10.20.10.0/24"], ["10.10.20.11/32"], ["SQL-1433", "HTTPS"], "accept", true, "all", true, true, false, null, false, false, false, false),
                new(28, "Deny-Alex-HighHalf-DB", ["vpn"], ["lan"], ["10.20.10.128/25"], ["10.10.20.0/24"], ["SQL-1433"], "deny", true, "all", false, false, false, null, false, false, false, false),
                // Rule #35 is a strict subset of #14 with SAME action -> Redundancy!
                new(35, "Dup-Allow-HTTPS", ["wan1"], ["lan"], ["197.45.0.0/16"], ["10.10.20.12/32"], ["HTTPS"], "accept", true, "all", true, true, false, null, false, true, false, false)
            ],
            SecurityEvents: []);

        var report = FirewallPolicyAnomalySolver.AnalyzeRuleAnomalies(snapshot);

        Assert.Equal(5, report.TotalEnabledRulesAnalyzed);
        Assert.True(report.ShadowedRulesCount >= 1);
        Assert.True(report.CorrelationConflictsCount >= 1);
        Assert.True(report.RedundantRulesCount >= 1);

        var shadow = Assert.Single(report.Anomalies, a => a.Kind == FirewallRuleAnomalyKind.Shadowing && a.AffectedPolicyId == 19);
        Assert.Equal("Critical", shadow.Severity);
        Assert.Equal(14, shadow.PrecedingPolicyId);
        Assert.Contains("3389", shadow.OverlappingPorts, StringComparison.Ordinal);

        var conflict = Assert.Single(report.Anomalies, a => a.Kind == FirewallRuleAnomalyKind.CorrelationConflict && a.PrecedingPolicyId == 22 && a.AffectedPolicyId == 28);
        Assert.Equal("High", conflict.Severity);
        Assert.Contains("1433", conflict.OverlappingPorts, StringComparison.Ordinal);
    }

    [Fact]
    public void LiveThreatIntelligenceService_ParsesOfficialEpssKevNvdSchemas_AndBlocksSsrfHosts()
    {
        Assert.True(LiveThreatIntelligenceService.IsOfficialIntelUriAllowed(new Uri(LiveThreatIntelligenceService.CisaKevOfficialUrl)));
        Assert.True(LiveThreatIntelligenceService.IsOfficialIntelUriAllowed(new Uri(LiveThreatIntelligenceService.FirstEpssOfficialBaseUrl)));
        Assert.False(LiveThreatIntelligenceService.IsOfficialIntelUriAllowed(new Uri("http://169.254.169.254/latest/meta-data")));
        Assert.False(LiveThreatIntelligenceService.IsOfficialIntelUriAllowed(new Uri("https://evil.example.com/feed.json")));

        var epssMap = LiveThreatIntelligenceService.ParseFirstEpssJson(
            """{"data":[{"cve":"CVE-2024-21762","epss":"0.97142","percentile":"0.9991"}]}""");
        Assert.True(epssMap.TryGetValue("CVE-2024-21762", out var e));
        Assert.InRange(e.Epss, 0.97, 0.98);

        var kevSet = LiveThreatIntelligenceService.ParseCisaKevCveIds(
            """{"vulnerabilities":[{"cveID":"CVE-2024-38077"},{"cveID":"CVE-2024-21762"}]}""");
        Assert.Contains("CVE-2024-38077", kevSet);

        var nvdScores = LiveThreatIntelligenceService.ParseNvdCvssScores(
            """{"vulnerabilities":[{"cve":{"id":"CVE-2024-38077","metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8}}]}}}]}""");
        Assert.Equal(9.8, nvdScores["CVE-2024-38077"]);
    }

    [Fact]
    public async Task CyberDigitalTwinSimulator_PredictsBreachPaths_ComputesChokePoints_AndZeroesRiskAfterCounterfactualFixes()
    {
        var tenantId = TenantId.New();
        var siteId = SiteId.New();
        var intel = new LiveThreatIntelligenceService();

        var dir = new DirectoryPostureSnapshotDto(
            tenantId, siteId,
            new AdDomainSecurityPostureDto("nile.local", "DC-CAIRO-01.nile.local", Guid.NewGuid(), 100, 6, 12, 0, null, true, true, false, true, false),
            [],
            [
                new(Guid.NewGuid(), "a.samir", "a.samir@nile.local", "CN=Ahmed,OU=Corp,DC=nile,DC=local", "OU=Corp,DC=nile,DC=local", 10,
                    new("Ahmed", "Ahmed", "Samir", null, null, null, null, null, null),
                    new(null, null, null, null, null),
                    new(true, false, false, false, true, false, false, false, false, false, false, false, null, [], null),
                    new(null, null, null, null, true),
                    DateTimeOffset.UtcNow.AddDays(-95), DateTimeOffset.UtcNow.AddDays(-200), 0, [], [], false, [], false),
                new(Guid.NewGuid(), "m.hassan", "m.hassan@nile.local", "CN=Mostafa,OU=Corp,DC=nile,DC=local", "OU=Corp,DC=nile,DC=local", 11,
                    new("Mostafa", "Mostafa", "Hassan", null, null, null, null, null, null),
                    new(null, null, null, null, null),
                    new(true, false, false, false, false, false, false, false, false, false, false, false, null, [], null),
                    new(null, null, null, null, true),
                    DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, 0, [], [], true, ["m.hassan -> Backup-Admins -> DC01"], false)
            ],
            [], [], []);

        var fw = new FirewallPostureSnapshotDto(
            tenantId, siteId, "FortiGate", "FG-100F", "SN1", "v7.2.5", true, ["wan1"], 2, true,
            [new(14, "Any-Any", ["wan1"], ["lan"], ["all"], ["all"], ["ALL"], "accept", true, "disable", false, false, false, null, true, true, true, true)],
            []);

        var radar = new NetworkRadarSnapshotDto(tenantId, siteId, [], [], 0, 0, DateTimeOffset.UtcNow);
        var bkp = new BackupGuardianStatusDto(
            tenantId, siteId, "Veeam", BackupJobHealthState.StaleOver24Hours,
            DateTimeOffset.UtcNow.AddDays(-5), 120, 5, false, 0,
            new BackupHostIsolationAuditDto("VEEAM-SRV-01", true, true, false, false),
            ["Stale & Domain-Joined"]);
        var srv = new ServerInfrastructureHealthSnapshotDto(
            [new("SRV-FILE-01", "Contracts", @"D:\Contracts", false, true, true, true, false, false, true)],
            new DnsAndDhcpServerPostureDto(true, true, false, 10.0, false, false),
            [new("DC01", "Windows Server 2022", "20348.2113", true, false, 5, false, 2, [], 5, 10, 20.0)]);

        // 1. Baseline External Ransomware Simulation -> High Breach Probability + Choke Points
        var baseline = CyberDigitalTwinSimulator.Simulate(
            dir, fw, radar, bkp, srv,
            intel.GetCurrentAdvisories(), intel.ActiveFeedMode,
            new DigitalTwinSimulationRequestDto(ThreatScenarioKind.ExternalRansomwareCampaign));

        Assert.True(baseline.ActiveMatchedCvesCount >= 2); // CVE-2024-21762 (FortiGate v7.2.5) + CVE-2024-38077 (Windows Server 20348.2113)
        Assert.True(baseline.DomainTakeoverProbabilityPercent >= 45.0);
        Assert.True(baseline.RansomwareTotalLossProbabilityPercent >= 50.0);
        Assert.NotEmpty(baseline.TopAttackPaths);
        Assert.NotEmpty(baseline.MinimumCutChokePoints);

        // 2. Apply top Minimum-Cut Choke Points counterfactually -> Ransomware loss must drop to 0%!
        var mitigated = CyberDigitalTwinSimulator.Simulate(
            dir, fw, radar, bkp, srv,
            intel.GetCurrentAdvisories(), intel.ActiveFeedMode,
            new DigitalTwinSimulationRequestDto(
                ThreatScenarioKind.ExternalRansomwareCampaign,
                SimulatedAppliedFixIds: ["FIX-FW-PERIMETER", "FIX-AD-STALE-USER", "FIX-BACKUP-ISOLATION"]));

        Assert.Equal(0.0, mitigated.DomainTakeoverProbabilityPercent);
        Assert.Equal(0.0, mitigated.RansomwareTotalLossProbabilityPercent);
        Assert.Empty(mitigated.TopAttackPaths);

        // 3. AI-Driven Neuro-Symbolic Orchestrator produces sanitized JSON context + executable playbook
        var aiPkg = await AiDrivenThreatOrchestrator.BuildAiThreatAnalysisAsync(baseline, null, null);
        Assert.NotEmpty(aiPkg.PrioritizedExecutablePlaybook);
        Assert.Contains("sanad.seclm.threat_twin.v1", aiPkg.StructuredModelInputJson, StringComparison.Ordinal);
        Assert.DoesNotContain("password", aiPkg.StructuredModelInputJson, StringComparison.OrdinalIgnoreCase);
    }
}

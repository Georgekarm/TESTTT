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

namespace Sanad.Api.Endpoints;

public sealed record RunGpoRsopApiRequestDto(
    DirectoryPostureSnapshotDto Directory,
    GpoRsopEvaluationRequestDto Request);

public sealed record RunDigitalTwinApiRequestDto(
    DigitalTwinSimulationRequestDto SimulationRequest,
    DirectoryPostureSnapshotDto? Directory = null,
    FirewallPostureSnapshotDto? Firewall = null,
    NetworkRadarSnapshotDto? Radar = null,
    BackupGuardianStatusDto? Backup = null,
    ServerInfrastructureHealthSnapshotDto? ServerHealth = null);

public static class DeepTechSimulationEndpoints
{
    public static void MapDeepTechSimulationEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/v1");

        // 1. Live NVD / CISA KEV / FIRST EPSS Threat Intelligence Feed
        group.MapGet("/threat-intel/feed", async (
            bool? refresh,
            LiveThreatIntelligenceService intelService,
            CancellationToken ct) =>
        {
            if (refresh == true)
            {
                using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(8) };
                http.DefaultRequestHeaders.UserAgent.ParseAdd("SanadThreatIntel/1.0");
                await intelService.TryRefreshLiveFeedsAsync(http, ct).ConfigureAwait(false);
            }

            return Results.Ok(new
            {
                feedMode = intelService.ActiveFeedMode,
                advisoriesCount = intelService.GetCurrentAdvisories().Count,
                advisories = intelService.GetCurrentAdvisories()
            });
        });

        // 2. Effective GPO RSOP & Policy Collision Solver
        group.MapPost("/directory/gpo/rsop", (
            ITenantContext tenantContext,
            RunGpoRsopApiRequestDto payload) =>
        {
            if (!tenantContext.IsResolved)
            {
                return Results.Unauthorized();
            }

            var report = EffectiveGpoRsopSolver.ComputeEffectiveRsop(payload.Directory, payload.Request);
            return Results.Ok(report);
        });

        // 3. 5-Tuple Firewall Policy Shadowing & Conflict Solver
        group.MapPost("/firewall/anomalies/analyze", (
            ITenantContext tenantContext,
            FirewallPostureSnapshotDto firewallSnapshot) =>
        {
            if (!tenantContext.IsResolved)
            {
                return Results.Unauthorized();
            }

            var report = FirewallPolicyAnomalySolver.AnalyzeRuleAnomalies(firewallSnapshot);
            return Results.Ok(report);
        });

        // 4. Full Cyber Digital Twin Breach Simulator + Neuro-Symbolic AI Orchestrator + Solvers
        group.MapPost("/digital-twin/simulate", async (
            RunDigitalTwinApiRequestDto payload,
            LiveThreatIntelligenceService intelService,
            CancellationToken ct) =>
        {
            var refSnap = BuildNileTradingReferenceTelemetry();
            var dir = payload.Directory ?? refSnap.Directory;
            var fw = payload.Firewall ?? refSnap.Firewall;
            var radar = payload.Radar ?? refSnap.Radar;
            var bkp = payload.Backup ?? refSnap.Backup;
            var srv = payload.ServerHealth ?? refSnap.ServerHealth;

            var simulation = CyberDigitalTwinSimulator.Simulate(
                dir,
                fw,
                radar,
                bkp,
                srv,
                intelService.GetCurrentAdvisories(),
                intelService.ActiveFeedMode,
                payload.SimulationRequest);

            var rsop = EffectiveGpoRsopSolver.ComputeEffectiveRsop(
                dir,
                new GpoRsopEvaluationRequestDto(
                    TargetPrincipalOrComputerName: "m.shazly",
                    TargetOuDistinguishedName: "OU=Finance,OU=Corp,DC=nile,DC=local",
                    Scope: GpoPolicyScope.Computer,
                    AdditionalSecurityGroups: ["Finance-Share-RW"],
                    BlockInheritanceFlags: [new GpoOuBlockInheritanceRuleDto("OU=Finance,OU=Corp,DC=nile,DC=local", true)]));

            var fwAnomalies = FirewallPolicyAnomalySolver.AnalyzeRuleAnomalies(fw);

            var aiPackage = await AiDrivenThreatOrchestrator
                .BuildAiThreatAnalysisAsync(simulation, rsop, fwAnomalies, liveSecLmClient: null, ct)
                .ConfigureAwait(false);

            return Results.Ok(new
            {
                simulation,
                gpoRsop = rsop,
                firewallAnomalies = fwAnomalies,
                aiOrchestration = aiPackage
            });
        });
    }

    internal static (
        DirectoryPostureSnapshotDto Directory,
        FirewallPostureSnapshotDto Firewall,
        NetworkRadarSnapshotDto Radar,
        BackupGuardianStatusDto Backup,
        ServerInfrastructureHealthSnapshotDto ServerHealth) BuildNileTradingReferenceTelemetry()
    {
        var tenantId = TenantId.New();
        var siteId = SiteId.New();

        var grpHelpdesk = Guid.Parse("aaaaaaaa-0000-0000-0000-000000000001");
        var grpBackupAdmins = Guid.Parse("aaaaaaaa-0000-0000-0000-000000000002");
        var grpFinance = Guid.Parse("aaaaaaaa-0000-0000-0000-000000000003");
        var userStaleGuid = Guid.Parse("bbbbbbbb-0000-0000-0000-000000000001");
        var userHelpdeskGuid = Guid.Parse("bbbbbbbb-0000-0000-0000-000000000002");

        var users = new[]
        {
            new AdUserSummaryDto(
                userStaleGuid, "a.samir", "a.samir@nile.local", "CN=Ahmed Samir,OU=Corp,DC=nile,DC=local", "OU=Corp,DC=nile,DC=local", 184520,
                new("أحمد سمير", "Ahmed", "Samir", null, "Former Finance Accountant", "Cairo", null, "a.samir@nile-trading.eg", null),
                new("Accountant", "Finance", "Nile Trading", null, "EMP-102"),
                new(true, false, false, false, true, false, false, false, false, false, false, false, null, [], null),
                new(null, null, @"\\SRV-FILE-01\Homes\a.samir", "H:", true),
                DateTimeOffset.UtcNow.AddDays(-92), DateTimeOffset.UtcNow.AddDays(-245), 0, [], [grpFinance], false, [], false),
            new AdUserSummaryDto(
                userHelpdeskGuid, "m.hassan", "m.hassan@nile.local", "CN=Mostafa Hassan,OU=Workstations,OU=Corp,DC=nile,DC=local", "OU=Workstations,OU=Corp,DC=nile,DC=local", 191880,
                new("مصطفى حسن", "Mostafa", "Hassan", null, "Helpdesk Engineer", "Cairo", null, "m.hassan@nile-trading.eg", null),
                new("Helpdesk", "IT", "Nile Trading", null, "EMP-118"),
                new(true, false, false, false, false, false, false, false, false, false, false, false, null, ["WS-HD-01"], null),
                new(null, null, null, null, true),
                DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(-64), 0, [], [grpHelpdesk], true,
                ["m.hassan -> Helpdesk-Operators -[GenericWrite]-> Backup-Admins -> DC-CAIRO-01"], false)
        };

        var groups = new[]
        {
            new AdGroupSummaryDto(grpHelpdesk, "Helpdesk-Operators", "Helpdesk Operators", "CN=Helpdesk-Operators,OU=Corp,DC=nile,DC=local", "Helpdesk Tier 1", AdGroupScope.Global, AdGroupCategory.Security, null, 190001, true, [userHelpdeskGuid], false),
            new AdGroupSummaryDto(grpBackupAdmins, "Backup-Admins", "Backup Admins", "CN=Backup-Admins,OU=Corp,DC=nile,DC=local", "Backup Operators Escalation", AdGroupScope.DomainLocal, AdGroupCategory.Security, null, 190002, true, [grpHelpdesk], false),
            new AdGroupSummaryDto(grpFinance, "Finance-Share-RW", "Finance Share Access", "CN=Finance-Share-RW,OU=Finance,OU=Corp,DC=nile,DC=local", "Finance Files", AdGroupScope.Global, AdGroupCategory.Security, null, 190003, false, [userStaleGuid], false)
        };

        var gpos = new[]
        {
            new GpoSummaryDto(
                Guid.Parse("cccccccc-0000-0000-0000-000000000001"),
                "SANAD-Block-SMBv1",
                4,
                DateTimeOffset.UtcNow.AddHours(-3),
                IsSanadManaged: true,
                IsCanaryStage: false,
                HasAuthenticatedUsersReadPermission: true,
                SecurityFilterPrincipals: ["Authenticated Users"],
                Links: [new GpoLinkDto("OU=Finance,OU=Corp,DC=nile,DC=local", true, false, 1)],
                Settings:
                [
                    new GpoSettingItemDto("Network/SMB", "Configure SMB v1 Server Driver", "تعطيل بروتوكول SMBv1", GpoPolicyScope.Computer, "Enabled", "0 (Disabled)", @"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\SMB1", ["SMBv1"]),
                    new GpoSettingItemDto("Account Policies", "Minimum Password Length", "الحد الأدنى لطول كلمة المرور", GpoPolicyScope.Computer, "Enabled", "12 characters", @"SecEdit\System Access\MinimumPasswordLength", ["Password"])
                ],
                HasExternalDrift: false),
            new GpoSummaryDto(
                Guid.Parse("cccccccc-0000-0000-0000-000000000002"),
                "Corp-Logon-Security-Policy (External Drift)",
                5,
                DateTimeOffset.UtcNow.AddHours(-1),
                IsSanadManaged: false,
                IsCanaryStage: false,
                HasAuthenticatedUsersReadPermission: true,
                SecurityFilterPrincipals: ["Authenticated Users"],
                Links: [new GpoLinkDto("DC=nile,DC=local", true, true, 1)], // Enforced at Domain level — pierces BlockInheritance & overrides SANAD!
                Settings:
                [
                    new GpoSettingItemDto("Account Policies", "Minimum Password Length", "الحد الأدنى لطول كلمة المرور", GpoPolicyScope.Computer, "Enabled", "6 characters", @"SecEdit\System Access\MinimumPasswordLength", ["Password", "Drift"])
                ],
                HasExternalDrift: true),
            new GpoSummaryDto(
                Guid.Parse("cccccccc-0000-0000-0000-000000000003"),
                "Legacy-Corp-Parent-Policy",
                2,
                DateTimeOffset.UtcNow.AddDays(-20),
                IsSanadManaged: false,
                IsCanaryStage: false,
                HasAuthenticatedUsersReadPermission: true,
                SecurityFilterPrincipals: ["Authenticated Users"],
                Links: [new GpoLinkDto("OU=Corp,DC=nile,DC=local", true, false, 1)], // Blocked by BlockInheritance on OU=Finance!
                Settings:
                [
                    new GpoSettingItemDto("Network/DNS", "Turn off LLMNR", "تعطيل LLMNR", GpoPolicyScope.Computer, "Enabled", "0 (Disabled)", @"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast", ["LLMNR"])
                ],
                HasExternalDrift: false)
        };

        var directory = new DirectoryPostureSnapshotDto(
            tenantId, siteId,
            new AdDomainSecurityPostureDto("nile.local", "DC-CAIRO-01.nile.local", Guid.NewGuid(), 192310, 6, 12, 0, DateTimeOffset.UtcNow.AddDays(-400), true, true, false, true, false),
            [
                new(Guid.NewGuid(), "Corp", "OU=Corp,DC=nile,DC=local", "Corporate Scope", true, 190000, false),
                new(Guid.NewGuid(), "Finance", "OU=Finance,OU=Corp,DC=nile,DC=local", "Finance OU", true, 190010, false)
            ],
            users, groups, [], gpos);

        var firewall = new FirewallPostureSnapshotDto(
            tenantId, siteId, "FortiGate", "FG-100F-CAIRO", "FG100FTK24001988", "v7.2.5", true, ["wan1"], 3, true,
            Rules:
            [
                new(14, "Temp-Vendor-Access", ["wan1"], ["lan-servers"], ["0.0.0.0/0"], ["10.10.20.0/24"], ["ALL"], "accept", true, "disable", false, false, false, "Temporary rule", true, true, true, true),
                new(19, "Block-External-RDP-ERP", ["wan1"], ["lan-servers"], ["0.0.0.0/0"], ["10.10.20.11/32"], ["RDP"], "deny", true, "all", false, false, false, "SHADOWED by Rule #14!", false, false, false, false),
                new(22, "Allow-Alex-VPN-SQL", ["vpn-alex"], ["lan-servers"], ["10.20.10.0/24"], ["10.10.20.11/32"], ["SQL-1433", "HTTPS"], "accept", true, "all", true, true, false, "Legit branch traffic", false, false, false, false),
                new(28, "Deny-Branch-DB-Subrange", ["vpn-alex"], ["lan-servers"], ["10.20.10.128/25"], ["10.10.20.0/24"], ["SQL-1433"], "deny", true, "all", false, false, false, "Correlation conflict with #22", false, false, false, false)
            ],
            SecurityEvents: []);

        var radar = new NetworkRadarSnapshotDto(
            tenantId, siteId,
            Assets:
            [
                new(Guid.NewGuid(), "3C:52:82:1A:7F:09", false, "HP Inc.", "10.10.20.15", ["10.10.20.15"], "UNKNOWN-LINUX-BOX", null, NetworkAssetCategory.Unknown, NetworkAssetTrustState.RogueUnknown, "SW-CAIRO-02", "Gi0/14", 20, [22, 445, 5355], false, false, false, ["ARP", "DHCP", "SNMP"], DateTimeOffset.UtcNow),
                new(Guid.NewGuid(), "00:50:56:9A:10:11", false, "VMware", "10.10.20.11", ["10.10.20.11"], "SRV-ERP-01.nile.local", Guid.NewGuid(), NetworkAssetCategory.Server, NetworkAssetTrustState.ManagedDomainJoined, "SW-CORE-01", "Gi1/0/4", 20, [445, 1433, 3389], false, false, false, ["AD", "ARP", "SNMP"], DateTimeOffset.UtcNow)
            ],
            LlmnrPoisoningAlerts:
            [
                new("10.10.20.15", "3C:52:82:1A:7F:09", ["WPAD", "SRV-FILE-01"], "SW-CAIRO-02", "Gi0/14")
            ],
            RogueDevicesCount: 1,
            ExposedDangerousPortsAssetCount: 2,
            CapturedAtUtc: DateTimeOffset.UtcNow);

        var backup = new BackupGuardianStatusDto(
            tenantId, siteId,
            DetectedPlatform: "Veeam",
            HealthState: BackupJobHealthState.StaleOver24Hours,
            LastSuccessfulBackupUtc: DateTimeOffset.UtcNow.AddHours(-122),
            HoursSinceLastSuccess: 122,
            RecentFailuresLast7Days: 5,
            HasAbnormalSizeAnomaly: false,
            SizeDeltaPercentage: 0,
            HostIsolation: new BackupHostIsolationAuditDto("VEEAM-SRV-01", IsBackupServerDomainJoined: true, IsRdpPortExposed: true, HasWritableSmbBackupShareExposed: false, HasOfflineOrImmutableCopy: false),
            RiskFindingsAr: ["Veeam Job Failed (Event ID 190) — Stale 5 days & Domain-Joined"]);

        var serverHealth = new ServerInfrastructureHealthSnapshotDto(
            FileShares:
            [
                new("SRV-FILE-01", "Contracts", @"D:\Shares\Contracts", false, true, true, true, false, false, true)
            ],
            DnsAndDhcp: new DnsAndDhcpServerPostureDto(true, true, false, 9.0, false, false),
            ServerHosts:
            [
                new("DC-CAIRO-01", "Windows Server 2022 Standard", "20348.2113", true, false, 4, false, 2, [], 6, 14, 18.0),
                new("SRV-ERP-01", "Windows Server 2022 Standard", "20348.2113", true, false, 2, false, 1, [], 4, 9, 24.0)
            ]);

        return (directory, firewall, radar, backup, serverHealth);
    }
}

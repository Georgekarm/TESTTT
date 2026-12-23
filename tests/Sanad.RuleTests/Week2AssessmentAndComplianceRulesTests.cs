using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Assessment.Application;
using Sanad.Modules.Assessment.Contracts;
using Sanad.Modules.Copilot.Application;
using Sanad.Modules.Directory.Contracts;
using Sanad.Modules.Firewall.Application;
using Sanad.Modules.Firewall.Contracts;
using Sanad.Modules.NetworkRadar.Contracts;
using Sanad.Modules.Vault.Contracts;
using Xunit;

namespace Sanad.RuleTests;

public sealed class Week2AssessmentAndComplianceRulesTests
{
    [Fact]
    public void Catalog_ContainsAll33DeterministicRules_IncludingFileSharesServerHealthAndLiveCves()
    {
        Assert.Equal(33, DeterministicAssessmentEngine.RulesCatalog.Count);
        Assert.Contains(DeterministicAssessmentEngine.RulesCatalog, r => r.RuleId == "SANAD-FS-001");
        Assert.Contains(DeterministicAssessmentEngine.RulesCatalog, r => r.RuleId == "SANAD-DNS-001");
        Assert.Contains(DeterministicAssessmentEngine.RulesCatalog, r => r.RuleId == "SANAD-SRV-001");
        Assert.Contains(DeterministicAssessmentEngine.RulesCatalog, r => r.RuleId == "SANAD-CVE-001");
        Assert.Contains(DeterministicAssessmentEngine.RulesCatalog, r => r.ComplianceMappings.Any(m => m.FrameworkCode == "FRA_CBE"));
        Assert.Contains(DeterministicAssessmentEngine.RulesCatalog, r => r.ComplianceMappings.Any(m => m.FrameworkCode == "NCA_ECC"));
        Assert.Contains(DeterministicAssessmentEngine.RulesCatalog, r => r.ComplianceMappings.Any(m => m.FrameworkCode == "CIS_IG1"));
    }

    [Fact]
    public void MultiVendorFirewalls_FileShares_LiveCves_AndSmartRecommender_ProduceBlastRadiusAwareGuidance()
    {
        var tenantId = TenantId.New();
        var siteId = SiteId.New();
        var now = DateTimeOffset.UtcNow;

        // 1. Verify Sophos XG XML & Cisco ASA Running-Config Adapters
        var registry = new FirewallAdapterRegistry();
        Assert.Equal(3, registry.SupportedVendors.Count);

        const string sophosXml = """
            <Response>
              <FirewallRule>
                <Name>Sophos-Danger-All</Name>
                <Status>Enable</Status>
                <LogTraffic>Disable</LogTraffic>
                <NetworkPolicy>
                  <Action>Accept</Action>
                  <SourceZones><Zone>WAN</Zone></SourceZones>
                  <DestinationZones><Zone>LAN</Zone></DestinationZones>
                  <SourceNetworks><Network>Any</Network></SourceNetworks>
                  <DestinationNetworks><Network>Any</Network></DestinationNetworks>
                  <Services><Service>Any</Service></Services>
                  <IntrusionPrevention>None</IntrusionPrevention>
                </NetworkPolicy>
              </FirewallRule>
            </Response>
            """;
        var sophosRules = SophosFirewallAdapter.ParseSophosXmlPolicies(sophosXml);
        Assert.Single(sophosRules);
        Assert.True(sophosRules[0].IsAnyAnyRule);

        const string ciscoCfg = """
            enable password SuperSecretCiscoPassword123
            access-list outside_access_in extended permit ip any any
            access-list inside_out extended permit tcp 10.10.20.0 255.255.255.0 any eq 443 log
            """;
        var ciscoAdapter = registry.GetAdapter("CiscoASA");
        var ciscoRules = CiscoAsaFirewallAdapter.ParseCiscoRunningConfigAcls(ciscoCfg);
        Assert.Equal(2, ciscoRules.Count);
        Assert.True(ciscoRules[0].IsAnyAnyRule);
        var ciscoDiff = ciscoAdapter.ComputeRedactedVisualDiff(ciscoCfg, ciscoCfg + "\n!");
        Assert.DoesNotContain(ciscoDiff, l => l.SanitizedLineText.Contains("SuperSecretCiscoPassword123", StringComparison.Ordinal));
        var ciscoSyslog = CiscoAsaFirewallAdapter.ParseCiscoAsaSyslogLine("<164>%ASA-4-106023: Deny tcp src outside:185.1.2.3/4412 dst inside:10.10.20.15/445", now);
        Assert.NotNull(ciscoSyslog);
        Assert.True(ciscoSyslog!.IsSecurityRelevant);

        // 2. Evaluate Full Site including File Shares (Everyone Write), Insecure DNS/DHCP, Server Defender Disabled, and Live CISA KEV CVE
        var serverHealth = new ServerInfrastructureHealthSnapshotDto(
            FileShares:
            [
                new SmbFileShareAuditDto("FILESRV01", "Accounting_Shared", @"D:\Shares\Accounting", false, true, EveryoneHasWriteOrFullControl: true, true, SmbEncryptionRequired: false, AccessBasedEnumerationEnabled: false, ContainsSensitiveFinanceOrHrKeywords: true)
            ],
            DnsAndDhcp: new DnsAndDhcpServerPostureDto(
                AllowUnsecureDynamicDnsUpdates: true,
                AllowDnsZoneTransferToAnyServer: true,
                DnsSecOrCacheLockingEnabled: false,
                LowestDhcpScopeFreePercentage: 4.5,
                RogueDhcpServerDetectedOnLan: true,
                DhcpDnsDynamicUpdateCredentialsConfigured: false),
            ServerHosts:
            [
                new WindowsServerHostHealthDto("FILESRV01", "Windows Server 2022", "20348.2100", // Vulnerable to CVE-2024-38077 (< 2582)!
                    AntivirusRealTimeProtectionEnabled: false, AntivirusTamperProtectionEnabled: false, AntivirusSignatureAgeDays: 14,
                    SmbServerSigningRequired: false, UnexpectedLocalAdministratorsCount: 3,
                    ServicesRunningAsDomainAdmin: ["NILE\\DomainAdminSvc"], MissingCriticalSecurityUpdatesCount: 6, PendingRebootDays: 45,
                    LowestVolumeFreeSpacePercentage: 6.2)
            ]);

        var directory = new DirectoryPostureSnapshotDto(
            tenantId, siteId,
            new AdDomainSecurityPostureDto("nile.local", "dc01.nile.local", Guid.NewGuid(), 1000, 14, 24, 5, now.AddDays(-10), SmbV1EnabledOnServers: true, false, true, true, true),
            [], [], [], [], []);

        var ciscoFirewallSnap = new FirewallPostureSnapshotDto(
            tenantId, siteId, "CiscoASA", "ASA-HQ-01", "FCH12345", "9.16.2", // Vulnerable to CVE-2024-20353 (< 9.16.4)!
            true, [], 2, false, ciscoRules, []);

        var radar = new NetworkRadarSnapshotDto(
            tenantId, siteId,
            [
                new NetworkAssetSummaryDto(Guid.NewGuid(), "00:26:AB:11:22:33", false, "Seiko Epson", "10.10.20.45", ["10.10.20.45"], "EPSON-SCANNER", null, NetworkAssetCategory.Printer, NetworkAssetTrustState.KnownApprovedUnmanaged, "SW-01", "Fa0/8", 10, [445], SmbV1Exposed: true, false, false, ["DHCP"], now),
                new NetworkAssetSummaryDto(Guid.NewGuid(), "F8:B1:56:AA:BB:CC", false, "Dell Inc.", "10.10.20.110", ["10.10.20.110"], "NEW-PC-01", null, NetworkAssetCategory.Workstation, NetworkAssetTrustState.RogueUnknown, "SW-01", "Fa0/12", 10, [], false, false, false, ["DHCP"], now)
            ],
            [], 1, 1, now);

        var backup = new BackupGuardianStatusDto(
            tenantId, siteId, "Veeam", BackupJobHealthState.StaleOver24Hours, now.AddDays(-3), 72, 2, false, null,
            new BackupHostIsolationAuditDto("VEEAM-01", true, false, false, false), []);

        var report = DeterministicAssessmentEngine.EvaluateSite(
            new FullSiteDiagnosticInput(tenantId, siteId, directory, ciscoFirewallSnap, radar, backup, now, serverHealth));

        Assert.Contains(report.Findings, f => f.RuleId == "SANAD-FS-001");
        Assert.Contains(report.Findings, f => f.RuleId == "SANAD-DNS-001");
        Assert.Contains(report.Findings, f => f.RuleId == "SANAD-DHCP-001");
        Assert.Contains(report.Findings, f => f.RuleId == "SANAD-SRV-001");
        Assert.Contains(report.Findings, f => f.RuleId == "SANAD-SRV-002");
        Assert.Contains(report.Findings, f => f.RuleId == "SANAD-CVE-001");

        // 3. Verify Holistic Smart Recommendation Engine catches Printer SMBv1 Blast-Radius + Cisco CLI + Unjoined PC Onboarding!
        var smart = HolisticSmartRecommendationEngine.BuildSmartGuidance(report, directory, ciscoFirewallSnap, radar, backup, serverHealth);
        Assert.NotEmpty(smart.CompoundAttackStories);
        Assert.True(smart.HasUnjoinedLanDevicesReadyForBulkOnboarding);
        Assert.Equal(1, smart.UnjoinedWorkstationsCount);

        var smbCard = smart.PrioritizedSmartRecommendations.Single(c => c.TargetRuleId == "SANAD-GPO-001");
        Assert.Contains("10.10.20.45", smbCard.BlastRadiusWarningAr, StringComparison.Ordinal);

        var fwCard = smart.PrioritizedSmartRecommendations.Single(c => c.TargetRuleId == "SANAD-FW-001");
        Assert.Contains("no access-list outside_access_in", fwCard.GuidedVendorCliSnippet, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void NileTradingScenario_VulnerableSite_ProducesLowScoreWithEvidence_AndHardenedSiteJumpsAbove95()
    {
        var tenantId = TenantId.New();
        var siteId = SiteId.New();
        var now = new DateTimeOffset(2026, 12, 19, 0, 0, 0, TimeSpan.Zero);

        // 1. Vulnerable "Nile Trading Co." initial 15-minute diagnostic snapshot
        var ahmedStaleUser = new AdUserSummaryDto(
            Guid.NewGuid(),
            "ahmed.samir",
            "ahmed.samir@nile.local",
            "CN=Ahmed Samir,OU=Sales,DC=nile,DC=local",
            "OU=Sales,DC=nile,DC=local",
            1050,
            new AdUserGeneralSettingsDto("أحمد سمير", "Ahmed", "Samir", null, null, "Cairo", null, "ahmed@nile.eg", null),
            new AdUserOrganizationSettingsDto("Sales Rep", "Sales", "Nile Trading", null, "EMP-102"),
            new AdUserAccountSecuritySettingsDto(
                IsEnabled: true,
                IsLockedOut: false,
                MustChangePasswordAtNextLogon: false,
                UserCannotChangePassword: false,
                PasswordNeverExpires: true,
                PasswordNotRequiredFlagSet: false,
                ReversibleEncryptionEnabled: false,
                SmartCardRequired: false,
                TrustedForUnconstrainedDelegation: false,
                AccountNotDelegated: false,
                UseDesKeyOnly: false,
                KerberosPreAuthNotRequired: true, // AS-REP Risk!
                AccountExpiresUtc: null,
                AllowedLogonWorkstations: [],
                WeeklyLogonHoursHex21Bytes: null),
            new AdUserProfileAndRemoteSettingsDto(null, null, null, null, true),
            LastLogonUtc: now.AddDays(-92), // 92 days inactive!
            PasswordLastSetUtc: now.AddDays(-400),
            BadPasswordCount: 0,
            ServicePrincipalNames: ["MSSQLSvc/sql01.nile.local:1433"],
            DirectGroupGuids: [],
            IsDirectOrShadowAdmin: true,
            PrivilegedAccessPaths: ["ahmed.samir -> IT-Support -> Server-Ops -> Domain Admins"],
            HasExternalDrift: true);

        var vulnerableInput = new FullSiteDiagnosticInput(
            tenantId,
            siteId,
            new DirectoryPostureSnapshotDto(
                tenantId,
                siteId,
                new AdDomainSecurityPostureDto(
                    "nile.local", "dc01.nile.local", Guid.NewGuid(), 5000,
                    MinPasswordLength: 7, PasswordHistoryCount: 0, AccountLockoutThreshold: 0,
                    KrbtgtPasswordLastSetUtc: now.AddDays(-400),
                    SmbV1EnabledOnServers: true, NtlmV1Allowed: true, LdapSigningRequired: false,
                    PowerShellScriptBlockLoggingEnabled: false, EssentialAdvancedAuditPoliciesEnabled: false),
                [],
                [ahmedStaleUser],
                [],
                [],
                []),
            new FirewallPostureSnapshotDto(
                tenantId, siteId, "FortiGate", "FG-NILE-HQ", "FGT60F001", "v7.0.1",
                IsFirmwareKnownOutdated: true,
                WanInterfacesWithManagementExposed: ["wan1"],
                AdminAccountsCount: 4,
                HasDefaultAdminPortExposed: true,
                Rules:
                [
                    new FirewallRuleDto(1, "Temp-Allow-All", ["wan1"], ["lan"], ["all"], ["all"], ["ALL"], "accept",
                        IsEnabled: true, "disable", false, false, false, null,
                        IsAnyAnyRule: true, IsWanToInternalAccept: true, IsMissingUtmInspection: true, IsLoggingDisabledOnAccept: true)
                ],
                SecurityEvents: []),
            new NetworkRadarSnapshotDto(
                tenantId, siteId,
                Assets:
                [
                    new NetworkAssetSummaryDto(Guid.NewGuid(), "AA:BB:CC:11:22:33", false, "Unknown Vendor", "10.10.20.99",
                        ["10.10.20.99"], "kali-rogue", null, NetworkAssetCategory.Workstation, NetworkAssetTrustState.RogueUnknown,
                        "SW-CORE-01", "Gi1/0/22", 20, [3389, 445], SmbV1Exposed: true, true, false, ["ARP", "SNMP"], now)
                ],
                LlmnrPoisoningAlerts:
                [
                    new LlmnrPoisoningAlertDto("10.10.20.99", "AA:BB:CC:11:22:33", ["FILESRV01", "ERP-DB"], "SW-CORE-01", "Gi1/0/22")
                ],
                RogueDevicesCount: 1,
                ExposedDangerousPortsAssetCount: 1,
                now),
            new BackupGuardianStatusDto(
                tenantId, siteId, "Veeam", BackupJobHealthState.StaleOver24Hours,
                LastSuccessfulBackupUtc: now.AddDays(-5), HoursSinceLastSuccess: 120,
                RecentFailuresLast7Days: 4, HasAbnormalSizeAnomaly: true, SizeDeltaPercentage: -65.0,
                new BackupHostIsolationAuditDto("VEEAM-SRV", IsBackupServerDomainJoined: true, IsRdpPortExposed: true, HasWritableSmbBackupShareExposed: true, HasOfflineOrImmutableCopy: false),
                []),
            now);

        var vulnerableReport = DeterministicAssessmentEngine.EvaluateSite(vulnerableInput);
        Assert.True(vulnerableReport.RansomwareReadinessScore <= 20);
        Assert.True(vulnerableReport.Findings.Count >= 18);
        Assert.All(vulnerableReport.Findings, f => Assert.False(string.IsNullOrWhiteSpace(f.RawEvidenceJson)));

        // 2. Hardened Site Snapshot => Score jumps to 100% and FRA / NCA / CIS all reach 100%
        var cleanAdmin = ahmedStaleUser with
        {
            AccountSecurity = ahmedStaleUser.AccountSecurity with
            {
                PasswordNeverExpires = false,
                KerberosPreAuthNotRequired = false
            },
            LastLogonUtc = now.AddHours(-2),
            ServicePrincipalNames = [],
            PrivilegedAccessPaths = ["karim.admin -> Domain Admins"],
            HasExternalDrift = false
        };

        var hardenedInput = new FullSiteDiagnosticInput(
            tenantId,
            siteId,
            new DirectoryPostureSnapshotDto(
                tenantId, siteId,
                new AdDomainSecurityPostureDto(
                    "nile.local", "dc01.nile.local", Guid.NewGuid(), 6000,
                    MinPasswordLength: 14, PasswordHistoryCount: 24, AccountLockoutThreshold: 5,
                    KrbtgtPasswordLastSetUtc: now.AddDays(-30),
                    SmbV1EnabledOnServers: false, NtlmV1Allowed: false, LdapSigningRequired: true,
                    PowerShellScriptBlockLoggingEnabled: true, EssentialAdvancedAuditPoliciesEnabled: true),
                [],
                [cleanAdmin],
                [],
                [],
                []),
            new FirewallPostureSnapshotDto(
                tenantId, siteId, "FortiGate", "FG-NILE-HQ", "FGT60F001", "v7.4.6",
                IsFirmwareKnownOutdated: false,
                WanInterfacesWithManagementExposed: [],
                AdminAccountsCount: 2,
                HasDefaultAdminPortExposed: false,
                Rules: [],
                SecurityEvents: []),
            new NetworkRadarSnapshotDto(tenantId, siteId, [], [], 0, 0, now),
            new BackupGuardianStatusDto(
                tenantId, siteId, "Veeam", BackupJobHealthState.Healthy,
                LastSuccessfulBackupUtc: now.AddHours(-4), HoursSinceLastSuccess: 4,
                RecentFailuresLast7Days: 0, HasAbnormalSizeAnomaly: false, SizeDeltaPercentage: 2.1,
                new BackupHostIsolationAuditDto("VEEAM-VAULT", IsBackupServerDomainJoined: false, IsRdpPortExposed: false, HasWritableSmbBackupShareExposed: false, HasOfflineOrImmutableCopy: true),
                []),
            now);

        var hardenedReport = DeterministicAssessmentEngine.EvaluateSite(hardenedInput);
        Assert.Equal(100, hardenedReport.RansomwareReadinessScore);
        Assert.Empty(hardenedReport.Findings);
        Assert.All(hardenedReport.ComplianceScores, s => Assert.Equal(100, s.CompliancePercentage));
    }
}

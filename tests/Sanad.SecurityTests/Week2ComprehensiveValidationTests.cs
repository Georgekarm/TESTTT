using System.Text;
using System.Xml;
using Sanad.Api.Endpoints;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Contracts.Agent;
using Sanad.Modules.Directory.Application;
using Sanad.Modules.Directory.Contracts;
using Sanad.Modules.Firewall.Application;
using Sanad.Modules.Firewall.Contracts;
using Sanad.Modules.NetworkRadar.Application;
using Sanad.Modules.NetworkRadar.Contracts;
using Sanad.Modules.Vault.Application;
using Sanad.Modules.Vault.Contracts;
using Sanad.SiteSensor.Handlers;
using Xunit;

namespace Sanad.SecurityTests;

/// <summary>
/// End-to-End Week 2 (Days 8-15) verification suite:
/// - Active Directory OUs, full Windows Server User Settings, Groups & Memberships, Offboarding + Rollback snapshots
/// - Shadow Admin cyclic nested group BFS + USN Delta Sync + External Drift
/// - GPO XXE-hardened parsing, precision targeted search, structured Diff, and Canary Hardening Studio (MS16-072 + Default Domain Policy lock)
/// - FortiGate rule filter, secret-redacting visual diff, syslog filter, and safe .log/.csv file download (CSV Formula Injection & SSRF defense)
/// - Backup Guardian (Veeam & Windows Server Backup Event IDs, >24h staleness, >40% size anomaly, domain-joined risk)
/// - Network Radar Asset Identity Graph, SNMP switch-port mapping, MAC randomization, LLMNR poisoning detection, and OT exclusion guard
/// - LDAP Filter/RDN Injection, SQL Wildcard Injection, FluentValidation encapsulation, and Postgres RLS SQL migration checks
/// </summary>
public sealed class Week2ComprehensiveValidationTests
{
    // =========================================================================
    // 1. INJECTION & ENCAPSULATION HARDENING (LDAP, SQL, CSV, SSRF, DTOs, RLS)
    // =========================================================================

    [Fact]
    public void SecuritySanitizer_BlocksLdapFilterInjection_LdapRdnBreakout_SqlWildcards_AndCsvFormulaInjection()
    {
        // LDAP Filter Injection attempt: *)(objectClass=*
        var maliciousFilterInput = "karim*)(objectClass=*";
        var escapedFilter = SecurityInputSanitizer.EscapeLdapFilterValue(maliciousFilterInput);
        Assert.DoesNotContain("*", escapedFilter, StringComparison.Ordinal);
        Assert.DoesNotContain("(", escapedFilter, StringComparison.Ordinal);
        Assert.DoesNotContain(")", escapedFilter, StringComparison.Ordinal);
        Assert.Equal("karim\\2a\\29\\28objectClass=\\2a", escapedFilter);

        // LDAP DN Breakout attempt: "hacker,CN=Domain Admins" inside OU=Sales
        var safeDn = SecurityInputSanitizer.BuildSafeChildDn("CN", "hacker,CN=Domain Admins", "OU=Sales,OU=Nile,DC=nile,DC=local");
        Assert.Equal("CN=hacker\\,CN\\=Domain Admins,OU=Sales,OU=Nile,DC=nile,DC=local", safeDn);
        Assert.True(SecurityInputSanitizer.IsWithinDelegatedOuScope(safeDn, "OU=Nile,DC=nile,DC=local"));
        Assert.False(SecurityInputSanitizer.IsWithinDelegatedOuScope("CN=Administrator,CN=Users,DC=nile,DC=local", "OU=Nile,DC=nile,DC=local"));

        // SQL LIKE wildcard abuse
        Assert.Equal("admin\\%\\_test\\\\1", SecurityInputSanitizer.EscapeSqlLikePattern("admin%_test\\1"));

        // CSV Formula Injection attempt inside syslog username
        var safeCell = SecurityInputSanitizer.NeutralizeCsvCell("=cmd|'/C powershell -ep bypass'!A0");
        Assert.StartsWith("'=cmd|", safeCell, StringComparison.Ordinal);
    }

    [Fact]
    public void Week2PostgresMigrations_006To009_AllEnforceStrictForceRowLevelSecurity()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SanadPlatform.sln")))
        {
            dir = dir.Parent;
        }

        Assert.NotNull(dir);
        string[] week2Migrations =
        [
            "006_directory_ad_gpo_rls.sql",
            "007_firewall_rls.sql",
            "008_network_radar_rls.sql",
            "009_assessment_rls.sql"
        ];

        foreach (var file in week2Migrations)
        {
            var path = Path.Combine(dir!.FullName, "infra", "postgres", "migrations", file);
            Assert.True(File.Exists(path), $"Missing migration {file}");
            var sql = File.ReadAllText(path);
            Assert.Contains("ENABLE ROW LEVEL SECURITY", sql, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("FORCE  ROW LEVEL SECURITY", sql, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("current_setting('app.tenant_id', true)", sql, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void EncapsulatedDtoValidators_RejectInvalidLogonHours_IllegalGroupCharacters_AndDoNotExposeTenantId()
    {
        // Confirm Input DTOs never accept TenantId from body (IDOR & Mass Assignment defense)
        Assert.Null(typeof(DraftAdUserSettingsInputDto).GetProperty("TenantId"));
        Assert.Null(typeof(DraftAdGroupMutationInputDto).GetProperty("TenantId"));

        var userValidator = new DraftAdUserSettingsValidator();
        var badUserDto = new DraftAdUserSettingsInputDto(
            Guid.NewGuid(), Guid.NewGuid(), 100, "Karim", "IT", "Engineer", null, null,
            "not-an-email", "INVALID_DN", true, false, false, true, false, null, null,
            "ZZZZ_BAD_HEX", null, null, null, "C:"); // C: forbidden for home drive, bad hex, bad DN, bad email

        var validation = userValidator.Validate(badUserDto);
        Assert.False(validation.IsValid);
        Assert.True(validation.Errors.Count >= 4);

        var groupValidator = new DraftAdGroupMutationValidator();
        var badGroup = new DraftAdGroupMutationInputDto(
            Guid.NewGuid(), "Finance/Admins*Injected", "Finance", "OU=Finance,DC=nile,DC=local",
            AdGroupScope.Global, AdGroupCategory.Security, null);
        Assert.False(groupValidator.Validate(badGroup).IsValid);
    }

    // =========================================================================
    // 2. ACTIVE DIRECTORY FULL LIFECYCLE: OUs, USER SETTINGS, GROUPS, OFFBOARDING
    // =========================================================================

    [Fact]
    public async Task ActiveDirectoryHandlers_FullLifecycle_OuUserRichSettingsGroupsOffboarding_AndBoundaryEnforcement()
    {
        var ldap = new InMemoryProtocolLdapSession("OU=NileManaged,DC=nile,DC=local");
        var registry = new CompiledActionHandlerRegistry(CompiledActiveDirectoryHandlers.CreateAll(ldap));

        // 1. Create Finance OU & Quarantine OU
        var createFinanceOu = MakeEnvelope(ActionCodeCatalog.AdOuCreate, null, null, new()
        {
            ["name"] = "Finance",
            ["description"] = "Finance Department"
        });
        Assert.True((await ExecuteAsync(registry, createFinanceOu)).IsSuccess);

        var createQuarantineOu = MakeEnvelope(ActionCodeCatalog.AdOuCreate, null, null, new()
        {
            ["name"] = "Quarantine",
            ["description"] = "Disabled Offboarded Users"
        });
        Assert.True((await ExecuteAsync(registry, createQuarantineOu)).IsSuccess);

        // 2. Attempt to create user OUTSIDE Delegated OU (e.g. CN=Users,DC=nile,DC=local) => MUST BE BLOCKED!
        var outsideScopeUser = MakeEnvelope(ActionCodeCatalog.AdUserCreate, null, null, new()
        {
            ["samAccountName"] = "rogue.admin",
            ["displayName"] = "Rogue Admin",
            ["userPrincipalName"] = "rogue@nile.local",
            ["parentOuDn"] = "CN=Users,DC=nile,DC=local"
        });
        Assert.True((await ExecuteAsync(registry, outsideScopeUser)).IsFailure);

        // 3. Create User inside Finance OU
        var createUser = MakeEnvelope(ActionCodeCatalog.AdUserCreate, null, null, new()
        {
            ["samAccountName"] = "karim.adel",
            ["displayName"] = "Karim Adel",
            ["userPrincipalName"] = "karim.adel@nile.local",
            ["parentOuDn"] = "OU=Finance,OU=NileManaged,DC=nile,DC=local",
            ["department"] = "Finance",
            ["jobTitle"] = "Senior Accountant"
        });
        var createdUserRes = await ExecuteAsync(registry, createUser);
        Assert.True(createdUserRes.IsSuccess);
        var karimSnap = (await ldap.GetByDnAsync("CN=Karim Adel,OU=Finance,OU=NileManaged,DC=nile,DC=local", CancellationToken.None))!;

        // 4. Update full Windows Server User Settings (Workstations, 21-byte Logon Hours, Profile, RDP, UAC flags)
        var valid21ByteHex = new string('F', 42);
        var updateSettings = MakeEnvelope(ActionCodeCatalog.AdUserUpdateSettings, karimSnap.ObjectGuid, karimSnap.UsnChanged, new()
        {
            ["office"] = "Cairo HQ - Floor 3",
            ["telephoneNumber"] = "+201000000000",
            ["allowedWorkstationsCsv"] = "FIN-PC01,FIN-PC02",
            ["weeklyLogonHoursHex21Bytes"] = valid21ByteHex,
            ["profilePath"] = @"\\filesrv01\profiles\karim.adel",
            ["homeDirectory"] = @"\\filesrv01\homes\karim.adel",
            ["homeDriveLetter"] = "H:",
            ["allowRdpRemoteAccess"] = "false",
            ["accountNotDelegated"] = "true",
            ["mustChangePasswordAtNextLogon"] = "true"
        });
        var updateRes = await ExecuteAsync(registry, updateSettings);
        Assert.True(updateRes.IsSuccess);

        // Blocking insecure Reversible Encryption via UpdateSettings!
        var insecureUpdate = MakeEnvelope(ActionCodeCatalog.AdUserUpdateSettings, karimSnap.ObjectGuid, updateRes.Value.ObservedUsnChanged, new()
        {
            ["reversibleEncryption"] = "true"
        });
        Assert.True((await ExecuteAsync(registry, insecureUpdate)).IsFailure);

        // Stale USN Precondition mismatch check MUST abort!
        var staleUsnUpdate = MakeEnvelope(ActionCodeCatalog.AdUserUpdateSettings, karimSnap.ObjectGuid, 1, new()
        {
            ["office"] = "Alexandria"
        });
        Assert.True((await ExecuteAsync(registry, staleUsnUpdate)).IsFailure);

        // 5. Create Security Group, Update Group, Add Karim to Group, Verify Membership
        var createGroup = MakeEnvelope(ActionCodeCatalog.AdGroupCreate, null, null, new()
        {
            ["samAccountName"] = "GRP-Finance-ERP",
            ["displayName"] = "Finance ERP Users",
            ["parentOuDn"] = "OU=Finance,OU=NileManaged,DC=nile,DC=local",
            ["scope"] = "Global",
            ["category"] = "Security",
            ["description"] = "Access to ERP Finance Module"
        });
        Assert.True((await ExecuteAsync(registry, createGroup)).IsSuccess);
        var groupSnap = (await ldap.GetByDnAsync("CN=Finance ERP Users,OU=Finance,OU=NileManaged,DC=nile,DC=local", CancellationToken.None))!;

        var addMember = MakeEnvelope(ActionCodeCatalog.AdGroupAddMember, groupSnap.ObjectGuid, groupSnap.UsnChanged, new()
        {
            ["memberObjectGuid"] = karimSnap.ObjectGuid.ToString("D")
        });
        Assert.True((await ExecuteAsync(registry, addMember)).IsSuccess);

        // Non-empty Finance OU deletion MUST be refused!
        var financeOuSnap = (await ldap.GetByDnAsync("OU=Finance,OU=NileManaged,DC=nile,DC=local", CancellationToken.None))!;
        var deleteNonEmptyOu = MakeEnvelope(ActionCodeCatalog.AdOuDelete, financeOuSnap.ObjectGuid, financeOuSnap.UsnChanged, []);
        Assert.True((await ExecuteAsync(registry, deleteNonEmptyOu)).IsFailure);

        // 6. 1-Click Safe Offboarding of Karim -> Disables account, strips group, moves to Quarantine OU, saves BeforeSnapshot
        var latestKarim = (await ldap.GetByGuidAsync(karimSnap.ObjectGuid, CancellationToken.None))!;
        var offboard = MakeEnvelope(ActionCodeCatalog.AdUserOffboard, karimSnap.ObjectGuid, latestKarim.UsnChanged, new()
        {
            ["quarantineOuDn"] = "OU=Quarantine,OU=NileManaged,DC=nile,DC=local"
        });
        var offboardRes = await ExecuteAsync(registry, offboard);
        Assert.True(offboardRes.IsSuccess);
        Assert.NotNull(offboardRes.Value.BeforeSnapshotJson);

        var quarantinedKarim = (await ldap.GetByGuidAsync(karimSnap.ObjectGuid, CancellationToken.None))!;
        Assert.Equal("CN=Karim Adel,OU=Quarantine,OU=NileManaged,DC=nile,DC=local", quarantinedKarim.DistinguishedName);
        var decodedUac = AdMirrorAndShadowAdminEngine.DecodeUserAccountControl(
            int.Parse(quarantinedKarim.Attributes["userAccountControl"][0], System.Globalization.CultureInfo.InvariantCulture),
            false, -1, null, null, null);
        Assert.False(decodedUac.IsEnabled);

        // 7. Bulk Company LAN Domain Onboarding: Provision multiple LAN PCs + their assigned users + groups + ODJ tickets in one batch!
        var planItems = new[]
        {
            new DeviceUserOnboardingItemDto(
                "F8:B1:56:00:00:01", "10.10.20.101", "NILE-FIN-01",
                "OU=Finance,OU=NileManaged,DC=nile,DC=local",
                "hany.fin", "Hany Kamel", "hany.fin@nile.local", "Finance", "Accountant",
                [groupSnap.DistinguishedName], RestrictUserLogonToThisComputerOnly: true),
            new DeviceUserOnboardingItemDto(
                "F8:B1:56:00:00:02", "10.10.20.102", "NILE-FIN-02",
                "OU=Finance,OU=NileManaged,DC=nile,DC=local",
                "nada.fin", "Nada Tarek", "nada.fin@nile.local", "Finance", "Auditor",
                [groupSnap.DistinguishedName], RestrictUserLogonToThisComputerOnly: true)
        };

        var validatedPlan = BulkDomainOnboardingPlanner.ValidateAndPreparePlan(planItems, ldap.DelegatedRootOuDn);
        Assert.True(validatedPlan.IsValid);
        Assert.Equal(2, validatedPlan.TotalDevices);

        var bulkEnv = MakeEnvelope(ActionCodeCatalog.AdOnboardingBulkProvision, null, null, new()
        {
            ["itemsJson"] = validatedPlan.CanonicalItemsJson
        });
        var bulkRes = await ExecuteAsync(registry, bulkEnv);
        Assert.True(bulkRes.IsSuccess);

        var stagedPc1 = await ldap.GetByDnAsync("CN=NILE-FIN-01,OU=Finance,OU=NileManaged,DC=nile,DC=local", CancellationToken.None);
        var stagedUser1 = await ldap.GetByDnAsync("CN=Hany Kamel,OU=Finance,OU=NileManaged,DC=nile,DC=local", CancellationToken.None);
        Assert.NotNull(stagedPc1);
        Assert.NotNull(stagedUser1);
        Assert.Equal("NILE-FIN-01", stagedUser1!.Attributes["userWorkstations"][0]);
        Assert.Equal(stagedUser1.DistinguishedName, stagedPc1!.Attributes["managedBy"][0]);
    }

    [Fact]
    public void ShadowAdminResolver_FindsMultiHopNestedPaths_EvenWithCyclicGroups_AndDeltaSyncDetectsDrift()
    {
        var userGuid = Guid.NewGuid();
        var gHelpdesk = Guid.NewGuid();
        var gServerOps = Guid.NewGuid();
        var gDomainAdmins = Guid.NewGuid();

        var user = new AdUserSummaryDto(
            userGuid, "sara.it", "sara@nile.local", "CN=Sara,OU=IT,DC=nile,DC=local", "OU=IT,DC=nile,DC=local", 200,
            new("Sara", "Sara", "Ali", null, null, null, null, null, null),
            new("IT Specialist", "IT", "Nile", null, null),
            AdMirrorAndShadowAdminEngine.DecodeUserAccountControl(0x0200, false, 100, null, null, null),
            new(null, null, null, null, false),
            DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, 0, [], [gHelpdesk], false, [], false);

        // Cyclic nesting: Helpdesk <-> ServerOps -> Domain Admins
        AdGroupSummaryDto[] groups =
        [
            new(gHelpdesk, "IT-Helpdesk", "IT Helpdesk", "CN=IT-Helpdesk,OU=IT,DC=nile,DC=local", null, AdGroupScope.Global, AdGroupCategory.Security, null, 100, false, [userGuid, gServerOps], false),
            new(gServerOps, "Server-Ops", "Server Ops", "CN=Server-Ops,OU=IT,DC=nile,DC=local", null, AdGroupScope.Global, AdGroupCategory.Security, null, 101, false, [gHelpdesk], false),
            new(gDomainAdmins, "Domain Admins", "Domain Admins", "CN=Domain Admins,CN=Users,DC=nile,DC=local", null, AdGroupScope.Global, AdGroupCategory.Security, null, 350, true, [gServerOps], false)
        ];

        var paths = AdMirrorAndShadowAdminEngine.ResolvePrivilegedShadowPaths([user], groups);
        Assert.Single(paths[userGuid]);
        Assert.Equal("sara.it -> IT-Helpdesk -> Server-Ops -> Domain Admins", paths[userGuid][0]);

        // Delta Sync: Domain Admins changed at USN 350 outside Sanad -> MUST emit Critical Security Drift Alert!
        var dcId = Guid.NewGuid();
        var cursor = new SyncCursorState(dcId, LastCommittedUsn: 300, new HashSet<Guid> { userGuid, gDomainAdmins });
        var syncReport = AdMirrorAndShadowAdminEngine.EvaluateDeltaSyncAndDrift(
            cursor, dcId, 350, [], [], [groups[2]], new HashSet<Guid> { userGuid, gDomainAdmins }, new Dictionary<Guid, long>());

        Assert.False(syncReport.RequiresFullResync);
        Assert.Single(syncReport.CriticalSecurityDriftAlerts);

        // Changing DC invocationId MUST trigger automatic Full Resync
        var failoverReport = AdMirrorAndShadowAdminEngine.EvaluateDeltaSyncAndDrift(
            cursor, Guid.NewGuid(), 355, [], [], [], null, new Dictionary<Guid, long>());
        Assert.True(failoverReport.RequiresFullResync);
    }

    // =========================================================================
    // 3. GPO PARSER (XXE BLOCK), TARGETED FAST SEARCH, DIFF & CANARY HANDLERS
    // =========================================================================

    [Fact]
    public async Task GpoEngine_BlocksXxeAttack_ExecutesPrecisionTargetedSearch_DiffsVersions_AndProtectsDefaultDomainPolicy()
    {
        // 1. XXE / DTD Attack XML MUST be rejected immediately!
        const string xxeXml = """
            <?xml version="1.0"?>
            <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///c:/windows/win.ini"> ]>
            <GPO><Name>&xxe;</Name></GPO>
            """;
        Assert.Throws<XmlException>(() => GpoIntelligenceEngine.ParseGpmcXmlReport(xxeXml));

        // 2. Parse valid GPMC XML & combine with built-in hardening templates for precision search
        const string validXml = """
            <GPO>
              <Identifier>{88112233-4455-6677-8899-AABBCCDDEEFF}</Identifier>
              <Name>SANAD-Restrict-USB-Storage</Name>
              <ModifiedTime>2026-12-18T10:00:00Z</ModifiedTime>
              <LinksTo><SOMPath>OU=Finance,OU=NileManaged,DC=nile,DC=local</SOMPath><Enabled>true</Enabled><NoOverride>true</NoOverride></LinksTo>
              <Computer>
                <VersionDirectory>3</VersionDirectory>
                <ExtensionData>
                  <Policy>
                    <Name>All Removable Storage classes: Deny all access</Name>
                    <Category>System/Removable Storage Access</Category>
                    <State>Enabled</State>
                    <KeyPath>HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\Deny_All</KeyPath>
                  </Policy>
                </ExtensionData>
              </Computer>
            </GPO>
            """;

        var parsedUsbGpo = GpoIntelligenceEngine.ParseGpmcXmlReport(validXml);
        var smbTemplate = GpoIntelligenceEngine.GetTemplateById("block-smbv1")!;
        var smbGpo = new GpoSummaryDto(
            Guid.NewGuid(), smbTemplate.GeneratedGpoName, 1, DateTimeOffset.UtcNow, true, false, true,
            ["Authenticated Users"], [new GpoLinkDto("OU=Servers,OU=NileManaged,DC=nile,DC=local", true, false, 1)],
            smbTemplate.HardenedSettings, false);

        // Targeted search strictly inside RegistryOrPolicyKey for "LanmanServer"
        var regHits = GpoIntelligenceEngine.SearchGpos(
            [parsedUsbGpo, smbGpo],
            new GpoTargetedSearchQuery("LanmanServer", TargetPart: GpoSearchTargetPart.RegistryOrPolicyKey));
        Assert.Single(regHits);
        Assert.Equal("SANAD-Block-SMBv1", regHits[0].GpoDisplayName);

        // Targeted search strictly inside Linked OU "OU=Finance" + Enforced Links
        var financeHits = GpoIntelligenceEngine.SearchGpos(
            [parsedUsbGpo, smbGpo],
            new GpoTargetedSearchQuery("Removable", LinkedOuDn: "OU=Finance", OnlyEnforcedLinks: true));
        Assert.Single(financeHits);
        Assert.Equal("SANAD-Restrict-USB-Storage", financeHits[0].GpoDisplayName);

        // Diff detection when a setting value changes
        var modifiedUsbGpo = parsedUsbGpo with
        {
            VersionNumber = parsedUsbGpo.VersionNumber + 1,
            Settings = [parsedUsbGpo.Settings[0] with { State = "Disabled", ConfiguredValue = "Disabled" }]
        };
        var diff = GpoIntelligenceEngine.ComputeDiff(parsedUsbGpo, modifiedUsbGpo);
        Assert.True(diff.HasAnyChanges);
        Assert.Single(diff.ModifiedSettings);

        // 3. Canary GPO Handlers: protect Default Domain Policy & preserve MS16-072 Authenticated Users Read
        var gpoSession = new InMemoryGpoSession("OU=NileManaged,DC=nile,DC=local");
        var gpoRegistry = new CompiledActionHandlerRegistry(CompiledGpoCanaryHandlers.CreateAll(gpoSession));

        // Attempt to unlink Default Domain Policy => MUST BE FORBIDDEN!
        var defaultDomainGuid = Guid.Parse(GpoIntelligenceEngine.DefaultDomainPolicyGuid);
        var touchDefaultPolicy = MakeEnvelope(ActionCodeCatalog.GpoUnlink, defaultDomainGuid, null, new()
        {
            ["targetOuDn"] = "OU=Finance,OU=NileManaged,DC=nile,DC=local"
        });
        Assert.True((await ExecuteAsync(gpoRegistry, touchDefaultPolicy)).IsFailure);

        // Create -> Canary Link -> Unlink Rollback on SANAD-Block-SMBv1
        var createGpoEnv = MakeEnvelope(ActionCodeCatalog.GpoCreateFromTemplate, null, null, new()
        {
            ["templateId"] = "block-smbv1",
            ["gpoDisplayName"] = "SANAD-Block-SMBv1"
        });
        Assert.True((await ExecuteAsync(gpoRegistry, createGpoEnv)).IsSuccess);
        var createdGpo = (await gpoSession.GetGpoByNameAsync("SANAD-Block-SMBv1", CancellationToken.None))!;

        var canaryEnv = MakeEnvelope(ActionCodeCatalog.GpoLinkCanary, createdGpo.GpoGuid, null, new()
        {
            ["targetOuDn"] = "OU=Finance,OU=NileManaged,DC=nile,DC=local",
            ["canaryGroupSam"] = "GRP-Canary-PCs"
        });
        Assert.True((await ExecuteAsync(gpoRegistry, canaryEnv)).IsSuccess);
        var afterCanary = (await gpoSession.GetGpoByGuidAsync(createdGpo.GpoGuid, CancellationToken.None))!;
        Assert.True(afterCanary.AuthenticatedUsersHasRead);
        Assert.Contains("GRP-Canary-PCs", afterCanary.ApplyPrincipals);

        var unlinkEnv = MakeEnvelope(ActionCodeCatalog.GpoUnlink, createdGpo.GpoGuid, null, new()
        {
            ["targetOuDn"] = "OU=Finance,OU=NileManaged,DC=nile,DC=local"
        });
        Assert.True((await ExecuteAsync(gpoRegistry, unlinkEnv)).IsSuccess);
        Assert.Empty((await gpoSession.GetGpoByGuidAsync(createdGpo.GpoGuid, CancellationToken.None))!.LinkedOuDns);
    }

    // =========================================================================
    // 4. FORTIGATE (RULES, REDACTED DIFF, SAFE LOG DOWNLOAD, SSRF) & BACKUP GUARDIAN
    // =========================================================================

    [Fact]
    public void FortiGateEngine_FiltersRiskyRules_RedactsConfigSecrets_BlocksSsrf_AndExportsSafeLogAndCsvFiles()
    {
        // 1. SSRF Protection
        Assert.True(FortiGateIntelligenceEngine.ValidateSafeFortiGateEndpoint("https://10.10.1.1:8443").IsSuccess);
        Assert.True(FortiGateIntelligenceEngine.ValidateSafeFortiGateEndpoint("http://10.10.1.1").IsFailure); // No plain HTTP
        Assert.True(FortiGateIntelligenceEngine.ValidateSafeFortiGateEndpoint("https://169.254.169.254/latest/meta-data").IsFailure); // Cloud metadata SSRF
        Assert.True(FortiGateIntelligenceEngine.ValidateSafeFortiGateEndpoint("https://127.0.0.1:8443").IsFailure); // Loopback SSRF

        // 2. Policy JSON Parsing & Rule Filtering
        const string policiesJson = """
            {
              "results": [
                {
                  "policyid": 10,
                  "name": "LAN-to-HTTPS",
                  "srcintf": [{"name":"lan"}],
                  "dstintf": [{"name":"wan1"}],
                  "srcaddr": [{"name":"LAN_SUBNET"}],
                  "dstaddr": [{"name":"all"}],
                  "service": [{"name":"HTTPS"}],
                  "action": "accept",
                  "status": "enable",
                  "logtraffic": "utm",
                  "utm-status": "enable",
                  "av-profile": "default",
                  "ips-sensor": "default"
                },
                {
                  "policyid": 99,
                  "name": "Danger-Any-Any",
                  "srcintf": [{"name":"wan1"}],
                  "dstintf": [{"name":"lan"}],
                  "srcaddr": [{"name":"all"}],
                  "dstaddr": [{"name":"all"}],
                  "service": [{"name":"ALL"}],
                  "action": "accept",
                  "status": "enable",
                  "logtraffic": "disable",
                  "utm-status": "disable"
                }
              ]
            }
            """;

        var engine = new FortiGateIntelligenceEngine();
        var rules = FortiGateIntelligenceEngine.ParseFortiOsPoliciesJson(policiesJson);
        Assert.Equal(2, rules.Count);

        var anyAnyOnly = engine.FilterRules(rules, new FirewallRuleFilterQuery(OnlyAnyAny: true));
        Assert.Single(anyAnyOnly);
        Assert.Equal(99, anyAnyOnly[0].PolicyId);

        // 3. Visual Config Diff with automatic Secret Redaction
        const string oldCfg = """
            config system admin
                edit "admin"
                    set password ENC SH2secretHashOld1111
                next
            end
            """;
        const string newCfg = """
            config system admin
                edit "admin"
                    set password ENC SH2secretHashNew2222
                    set trusthost1 10.10.20.0 255.255.255.0
                next
            end
            """;

        var diffLines = engine.ComputeRedactedVisualDiff(oldCfg, newCfg);
        Assert.DoesNotContain(diffLines, l => l.SanitizedLineText.Contains("SH2secretHash", StringComparison.Ordinal));
        Assert.Contains(diffLines, l => l.ChangeKind == ConfigDiffChangeKind.Added && l.SanitizedLineText.Contains("trusthost1", StringComparison.Ordinal));

        // 4. Syslog Pre-Filter & Safe .log / .csv Download
        var benignLine = """date=2026-12-18 time=12:00:00 devname="FG-HQ" type="traffic" subtype="forward" level="notice" action="accept" srcip=10.10.20.15 dstip=142.250.180.14 dstport=443 service="HTTPS" policyid=10 msg="Allowed" """;
        var attackLine = """date=2026-12-18 time=12:01:05 devname="FG-HQ" type="event" subtype="user" level="alert" action="login-failed" srcip=185.220.101.9 dstip=10.10.1.1 dstport=8443 user="=cmd|'/C calc'!A0" msg="Admin login failed" """;

        var evBenign = FortiGateIntelligenceEngine.ParseSyslogLine(benignLine)!;
        var evAttack = FortiGateIntelligenceEngine.ParseSyslogLine(attackLine)!;
        Assert.False(evBenign.IsSecurityRelevant);
        Assert.True(evAttack.IsSecurityRelevant);

        var secOnly = FortiGateIntelligenceEngine.FilterLogs([evBenign, evAttack], new FortiGateLogFilterQuery(OnlySecurityRelevant: true));
        Assert.Single(secOnly);

        var rawLogDownload = FortiGateIntelligenceEngine.ExportAsFortiGateLogFile(secOnly);
        Assert.Contains("action=\"login-failed\"", rawLogDownload, StringComparison.Ordinal);

        var csvDownload = FortiGateIntelligenceEngine.ExportAsSafeCsvFile(secOnly);
        Assert.Contains("'=cmd|", csvDownload, StringComparison.Ordinal); // Neutralized formula!
    }

    [Fact]
    public void BackupGuardian_EvaluatesWsbAndVeeamLogs_DetectsStaleBackups_SizeAnomalies_AndDomainJoinedRisk()
    {
        var now = DateTimeOffset.UtcNow;
        RawBackupEventRecord[] logs =
        [
            new("Veeam Backup", 190, now.AddDays(-6), "Job ERP_Nightly finished with Success", 100_000_000_000L),
            new("Veeam Backup", 190, now.AddDays(-5), "Job ERP_Nightly finished with Success", 102_000_000_000L),
            new("Veeam Backup", 190, now.AddDays(-3), "Job ERP_Nightly finished with Success", 20_000_000_000L), // -80% size drop anomaly + >24h stale!
            new("Microsoft-Windows-Backup", 517, now.AddHours(-6), "Backup failed with I/O error")
        ];

        var status = BackupGuardianEngine.EvaluateBackupPosture(
            TenantId.New(),
            SiteId.New(),
            logs,
            new BackupHostIsolationAuditDto("VEEAM01", IsBackupServerDomainJoined: true, IsRdpPortExposed: true, HasWritableSmbBackupShareExposed: true, HasOfflineOrImmutableCopy: false),
            now);

        Assert.Equal("Both", status.DetectedPlatform);
        Assert.Equal(BackupJobHealthState.StaleOver24Hours, status.HealthState);
        Assert.True(status.HasAbnormalSizeAnomaly);
        Assert.Equal(1, status.RecentFailuresLast7Days);
        Assert.True(status.RiskFindingsAr.Count >= 5);
    }

    // =========================================================================
    // 5. NETWORK RADAR: ASSET GRAPH, SNMP PORT, MAC RANDOMIZATION, LLMNR & OT GUARD
    // =========================================================================

    [Fact]
    public void NetworkRadar_CorrelatesMultiSourceGraph_HandlesMobileRandomMacs_DetectsRogueAndLlmnrPoisoning_AndProtectsOtIps()
    {
        var policy = new SafeActiveScanPolicy(
            AllowedCidrs: ["10.10.20.0/24"],
            ExcludedOtOrMedicalIps: new HashSet<string>(StringComparer.Ordinal) { "10.10.20.50" });

        Assert.True(NetworkRadarIntelligenceEngine.IsTargetAllowedForSafeActiveScan("10.10.20.15", policy));
        Assert.False(NetworkRadarIntelligenceEngine.IsTargetAllowedForSafeActiveScan("10.10.20.50", policy)); // Excluded OT/Medical!
        Assert.False(NetworkRadarIntelligenceEngine.IsTargetAllowedForSafeActiveScan("192.168.1.10", policy)); // Outside CIDR!

        var now = DateTimeOffset.UtcNow;
        var adGuid = Guid.NewGuid();
        var snapshot = NetworkRadarIntelligenceEngine.BuildRadarSnapshot(
            TenantId.New(),
            SiteId.New(),
            dhcpLeases:
            [
                new("10.10.20.15", "3c-52-82-1a-7f-09", "FILESRV01", now),
                new("10.10.20.88", "DA:A1:19:44:55:66", "Ahmed-iPhone", now) // Locally administered 0xDA (0xDA & 0x02 != 0)
            ],
            arpEntries:
            [
                new("10.10.20.200", "08:00:27:99:88:77", "VLAN20") // Unknown Rogue box!
            ],
            snmpPorts:
            [
                new("08:00:27:99:88:77", "SW-FLOOR2", "Gi1/0/14", 20)
            ],
            broadcasts:
            [
                new("10.10.20.200", "08:00:27:99:88:77", "LLMNR", "FILESRV01", IsUnauthenticatedNameResponse: true),
                new("10.10.20.200", "08:00:27:99:88:77", "LLMNR", "PAYROLL-SRV", IsUnauthenticatedNameResponse: true)
            ],
            exposureProbes:
            [
                new("10.10.20.15", [445, 3389], SmbV1Negotiated: false, false, null, false),
                new("10.10.20.200", [22, 445], SmbV1Negotiated: true, true, null, false)
            ],
            adComputers:
            [
                new(adGuid, "FILESRV01.nile.local", "Windows Server 2022", IsServerOs: true, IsEndOfLifeOs: false)
            ],
            customerApprovedUnmanagedMacs: new HashSet<string> { "DA:A1:19:44:55:66" },
            utcNow: now);

        Assert.Equal(3, snapshot.Assets.Count);
        Assert.Equal(1, snapshot.RogueDevicesCount);
        Assert.Single(snapshot.LlmnrPoisoningAlerts);
        Assert.Equal("Gi1/0/14", snapshot.LlmnrPoisoningAlerts[0].ConnectedSwitchPort);

        var mobile = snapshot.Assets.Single(a => a.CurrentIpAddress == "10.10.20.88");
        Assert.True(mobile.IsRandomizedMobileMac);
        Assert.Equal(NetworkAssetCategory.Mobile, mobile.Category);
        Assert.Equal(NetworkAssetTrustState.KnownApprovedUnmanaged, mobile.TrustState);

        var rogueHits = NetworkRadarIntelligenceEngine.FilterAssets(
            snapshot.Assets,
            new NetworkRadarFilterQuery(TrustState: NetworkAssetTrustState.RogueUnknown, ConnectedSwitch: "SW-FLOOR2"));
        Assert.Single(rogueHits);
    }

    private static ActionEnvelope MakeEnvelope(
        string actionCode,
        Guid? targetGuid,
        long? preconditionUsn,
        Dictionary<string, string> parameters) =>
        new(
            Guid.NewGuid(),
            Guid.NewGuid(),
            Guid.NewGuid(),
            actionCode,
            parameters,
            targetGuid,
            preconditionUsn,
            ActionCodeCatalog.GetMinimumRiskLevel(actionCode),
            Guid.NewGuid().ToString("N"),
            DateTimeOffset.UtcNow,
            DateTimeOffset.UtcNow.AddMinutes(10),
            Guid.NewGuid());

    private static async Task<Result<ActionExecutionOutcome>> ExecuteAsync(
        CompiledActionHandlerRegistry registry,
        ActionEnvelope envelope)
    {
        Assert.True(registry.TryGetHandler(envelope.ActionCode, out var handler));
        var dry = await handler!.DryRunAsync(envelope, CancellationToken.None);
        if (dry.IsFailure) return dry;
        return await handler.ExecuteAsync(envelope, CancellationToken.None);
    }

    private sealed class InMemoryProtocolLdapSession : ILdapDirectorySession
    {
        private readonly Dictionary<Guid, LdapObjectSnapshot> _byGuid = [];
        private readonly Dictionary<string, Guid> _guidByDn = new(StringComparer.OrdinalIgnoreCase);
        private long _usn = 1000;

        public string DelegatedRootOuDn { get; }

        public InMemoryProtocolLdapSession(string rootOuDn)
        {
            DelegatedRootOuDn = rootOuDn;
            var rootGuid = Guid.NewGuid();
            var snap = new LdapObjectSnapshot(rootGuid, rootOuDn, "organizationalUnit", _usn++, new Dictionary<string, IReadOnlyList<string>>());
            _byGuid[rootGuid] = snap;
            _guidByDn[rootOuDn] = rootGuid;
        }

        public Task<LdapObjectSnapshot?> GetByGuidAsync(Guid objectGuid, CancellationToken cancellationToken)
        {
            if (!_byGuid.TryGetValue(objectGuid, out var obj)) return Task.FromResult<LdapObjectSnapshot?>(null);
            return Task.FromResult<LdapObjectSnapshot?>(WithComputedChildren(obj));
        }

        public Task<LdapObjectSnapshot?> GetByDnAsync(string distinguishedName, CancellationToken cancellationToken)
        {
            if (!_guidByDn.TryGetValue(distinguishedName, out var guid)) return Task.FromResult<LdapObjectSnapshot?>(null);
            return GetByGuidAsync(guid, cancellationToken);
        }

        public Task<long> CreateObjectAsync(string distinguishedName, IReadOnlyDictionary<string, object[]> attributes, CancellationToken cancellationToken)
        {
            var guid = Guid.NewGuid();
            var strAttrs = attributes.ToDictionary(
                kv => kv.Key,
                kv => (IReadOnlyList<string>)kv.Value.Select(v => v?.ToString() ?? string.Empty).ToArray(),
                StringComparer.OrdinalIgnoreCase);

            var usn = ++_usn;
            var classes = strAttrs.TryGetValue("objectClass", out var cls) ? cls[^1] : "top";
            var snap = new LdapObjectSnapshot(guid, distinguishedName, classes, usn, strAttrs);
            _byGuid[guid] = snap;
            _guidByDn[distinguishedName] = guid;
            return Task.FromResult(usn);
        }

        public Task<long> ModifyAttributesAsync(string distinguishedName, IReadOnlyDictionary<string, object[]?> replacements, CancellationToken cancellationToken)
        {
            var guid = _guidByDn[distinguishedName];
            var cur = _byGuid[guid];
            var attrs = cur.Attributes.ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.OrdinalIgnoreCase);

            foreach (var (k, v) in replacements)
            {
                if (v is null || v.Length == 0)
                {
                    attrs.Remove(k);
                }
                else
                {
                    attrs[k] = v.Select(item => item is byte[] b ? Convert.ToHexString(b) : item?.ToString() ?? string.Empty).ToArray();
                }
            }

            var usn = ++_usn;
            _byGuid[guid] = cur with { UsnChanged = usn, Attributes = attrs };
            return Task.FromResult(usn);
        }

        public Task<long> ModifySetMembershipAsync(string groupDn, string memberDn, bool addMember, CancellationToken cancellationToken)
        {
            var grpGuid = _guidByDn[groupDn];
            var memGuid = _guidByDn[memberDn];
            var grp = _byGuid[grpGuid];
            var mem = _byGuid[memGuid];

            var grpAttrs = grp.Attributes.ToDictionary(kv => kv.Key, kv => kv.Value.ToList(), StringComparer.OrdinalIgnoreCase);
            var memAttrs = mem.Attributes.ToDictionary(kv => kv.Key, kv => kv.Value.ToList(), StringComparer.OrdinalIgnoreCase);

            if (!grpAttrs.TryGetValue("member", out var members)) members = grpAttrs["member"] = [];
            if (!memAttrs.TryGetValue("memberOf", out var memberOf)) memberOf = memAttrs["memberOf"] = [];

            if (addMember)
            {
                if (!members.Contains(memberDn, StringComparer.OrdinalIgnoreCase)) members.Add(memberDn);
                if (!memberOf.Contains(groupDn, StringComparer.OrdinalIgnoreCase)) memberOf.Add(groupDn);
            }
            else
            {
                members.RemoveAll(x => x.Equals(memberDn, StringComparison.OrdinalIgnoreCase));
                memberOf.RemoveAll(x => x.Equals(groupDn, StringComparison.OrdinalIgnoreCase));
            }

            var usn = ++_usn;
            _byGuid[grpGuid] = grp with { UsnChanged = usn, Attributes = grpAttrs.ToDictionary(k => k.Key, k => (IReadOnlyList<string>)k.Value, StringComparer.OrdinalIgnoreCase) };
            _byGuid[memGuid] = mem with { UsnChanged = ++_usn, Attributes = memAttrs.ToDictionary(k => k.Key, k => (IReadOnlyList<string>)k.Value, StringComparer.OrdinalIgnoreCase) };
            return Task.FromResult(usn);
        }

        public Task<long> MoveObjectAsync(string currentDn, string newRdn, string newParentOuDn, CancellationToken cancellationToken)
        {
            var guid = _guidByDn[currentDn];
            _guidByDn.Remove(currentDn);
            var newDn = $"{newRdn},{newParentOuDn}";
            var usn = ++_usn;
            _byGuid[guid] = _byGuid[guid] with { DistinguishedName = newDn, UsnChanged = usn };
            _guidByDn[newDn] = guid;
            return Task.FromResult(usn);
        }

        public Task DeleteObjectAsync(string distinguishedName, CancellationToken cancellationToken)
        {
            if (_guidByDn.Remove(distinguishedName, out var guid))
            {
                _byGuid.Remove(guid);
            }

            return Task.CompletedTask;
        }

        private LdapObjectSnapshot WithComputedChildren(LdapObjectSnapshot obj)
        {
            var suffix = "," + obj.DistinguishedName;
            var hasChildren = _guidByDn.Keys.Any(dn =>
                !dn.Equals(obj.DistinguishedName, StringComparison.OrdinalIgnoreCase) &&
                dn.EndsWith(suffix, StringComparison.OrdinalIgnoreCase));
            return obj with { HasChildObjects = hasChildren };
        }
    }

    private sealed class InMemoryGpoSession : IGpoManagementSession
    {
        private readonly Dictionary<Guid, GpoNativeDescriptor> _gpos = [];

        public string DelegatedRootOuDn { get; }

        public InMemoryGpoSession(string delegatedRootOuDn)
        {
            DelegatedRootOuDn = delegatedRootOuDn;
            var defGuid = Guid.Parse(GpoIntelligenceEngine.DefaultDomainPolicyGuid);
            _gpos[defGuid] = new GpoNativeDescriptor(defGuid, "Default Domain Policy", true, ["Authenticated Users"], ["DC=nile,DC=local"]);
        }

        public Task<GpoNativeDescriptor?> GetGpoByGuidAsync(Guid gpoGuid, CancellationToken cancellationToken) =>
            Task.FromResult(_gpos.GetValueOrDefault(gpoGuid));

        public Task<GpoNativeDescriptor?> GetGpoByNameAsync(string displayName, CancellationToken cancellationToken) =>
            Task.FromResult(_gpos.Values.FirstOrDefault(g => g.DisplayName.Equals(displayName, StringComparison.OrdinalIgnoreCase)));

        public Task<GpoNativeDescriptor> CreateSanadTemplateGpoAsync(string displayName, string templateId, CancellationToken cancellationToken)
        {
            var gpo = new GpoNativeDescriptor(Guid.NewGuid(), displayName, true, ["Authenticated Users"], []);
            _gpos[gpo.GpoGuid] = gpo;
            return Task.FromResult(gpo);
        }

        public Task<GpoNativeDescriptor> LinkWithCanaryFilterAsync(Guid gpoGuid, string targetOuDn, string canaryGroupSamAccountName, CancellationToken cancellationToken)
        {
            var cur = _gpos[gpoGuid];
            var links = cur.LinkedOuDns.Append(targetOuDn).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            var updated = cur with { AuthenticatedUsersHasRead = true, ApplyPrincipals = [canaryGroupSamAccountName], LinkedOuDns = links };
            _gpos[gpoGuid] = updated;
            return Task.FromResult(updated);
        }

        public Task<GpoNativeDescriptor> PromoteCanaryToFullOuAsync(Guid gpoGuid, string targetOuDn, CancellationToken cancellationToken)
        {
            var cur = _gpos[gpoGuid];
            var updated = cur with { AuthenticatedUsersHasRead = true, ApplyPrincipals = ["Authenticated Users"] };
            _gpos[gpoGuid] = updated;
            return Task.FromResult(updated);
        }

        public Task<GpoNativeDescriptor> UnlinkFromOuAsync(Guid gpoGuid, string targetOuDn, CancellationToken cancellationToken)
        {
            var cur = _gpos[gpoGuid];
            var links = cur.LinkedOuDns.Where(l => !l.Equals(targetOuDn, StringComparison.OrdinalIgnoreCase)).ToArray();
            var updated = cur with { LinkedOuDns = links };
            _gpos[gpoGuid] = updated;
            return Task.FromResult(updated);
        }
    }
}

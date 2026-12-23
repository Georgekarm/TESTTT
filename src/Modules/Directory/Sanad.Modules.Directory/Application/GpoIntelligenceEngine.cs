using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Directory.Contracts;

namespace Sanad.Modules.Directory.Application;

public enum GpoSearchTargetPart
{
    AllParts = 0,
    GpoDisplayName = 1,
    CategoryPath = 2,
    SettingName = 3,
    ConfiguredValue = 4,
    RegistryOrPolicyKey = 5,
    SecurityTag = 6
}

public sealed record GpoTargetedSearchQuery(
    string? SearchText = null,
    GpoSearchTargetPart TargetPart = GpoSearchTargetPart.AllParts,
    GpoPolicyScope? Scope = null,
    string? LinkedOuDn = null,
    bool? OnlyEnforcedLinks = null,
    bool? OnlySanadManaged = null,
    bool? OnlyWithDrift = null);

public sealed record GpoSettingSearchHitDto(
    Guid GpoGuid,
    string GpoDisplayName,
    bool IsSanadManaged,
    IReadOnlyList<string> LinkedOuDns,
    GpoSettingItemDto Setting,
    int RelevanceScore);

public sealed record GpoSettingModificationDiff(
    string SettingIdentityKey,
    string SettingNameEn,
    string OldStateAndValue,
    string NewStateAndValue);

public sealed record GpoDiffReport(
    Guid GpoGuid,
    string DisplayName,
    int OldVersion,
    int NewVersion,
    IReadOnlyList<GpoSettingItemDto> AddedSettings,
    IReadOnlyList<GpoSettingItemDto> RemovedSettings,
    IReadOnlyList<GpoSettingModificationDiff> ModifiedSettings,
    IReadOnlyList<string> LinkChanges,
    IReadOnlyList<string> SecurityFilterChanges)
{
    public bool HasAnyChanges =>
        AddedSettings.Count > 0 ||
        RemovedSettings.Count > 0 ||
        ModifiedSettings.Count > 0 ||
        LinkChanges.Count > 0 ||
        SecurityFilterChanges.Count > 0;
}

public sealed record SanadGpoHardeningTemplate(
    string TemplateId,
    string GeneratedGpoName,
    string TitleAr,
    string TitleEn,
    IReadOnlyList<string> ComplianceControls,
    IReadOnlyList<GpoSettingItemDto> HardenedSettings);

/// <summary>
/// XXE-hardened GPMC XML Parser, Targeted Sub-millisecond GPO Search Engine, Structured Diff Calculator,
/// and 10 Curated SANAD-* Windows Server Ransomware Hardening Templates.
/// </summary>
public static class GpoIntelligenceEngine
{
    public const string DefaultDomainPolicyGuid = "31B2F340-016D-11D2-945F-00C04FB984F9";
    public const string DefaultDomainControllersPolicyGuid = "6AC1786C-016F-11D2-945F-00C04FB984F9";
    public const string SanadGpoPrefix = "SANAD-";

    private static readonly SanadGpoHardeningTemplate[] BuiltInTemplates =
    [
        new("block-smbv1", "SANAD-Block-SMBv1", "تعطيل بروتوكول SMBv1 لمنع انتشار الفدية", "Disable SMBv1 Protocol",
            ["FRA-NET-04", "NCA-ECC-2-5-2", "CIS-4.8"],
            [new("System/LanmanServer", "Configure SMB v1 server", "تعطيل سيرفر SMBv1", GpoPolicyScope.Computer, "Disabled", "0", @"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\SMB1", ["SMBv1", "Ransomware", "WannaCry"])]),

        new("enable-advanced-audit", "SANAD-Enable-Advanced-Audit", "تفعيل سجلات التدقيق الأمنية المتقدمة لويندوز", "Enable Essential Windows Security Audit Policy",
            ["FRA-LOG-01", "NCA-ECC-2-8-1", "CIS-8.2"],
            [new("Security Settings/Advanced Audit Policy", "Audit Account Management & Directory Service Changes", "تسجيل تعديلات الحسابات والـ AD", GpoPolicyScope.Computer, "Enabled", "Success and Failure", "AuditPolicy/DSAccess", ["Audit", "Logging", "SIEM"])]),

        new("restrict-usb-storage", "SANAD-Restrict-USB-Storage", "حظر وحدات التخزين والفلاشات الخارجية USB", "Block Removable USB Storage Devices",
            ["FRA-END-03", "NCA-ECC-2-4-3", "CIS-10.3"],
            [new("Administrative Templates/System/Removable Storage Access", "All Removable Storage classes: Deny all access", "منع الفلاشات ووحدات USB", GpoPolicyScope.Computer, "Enabled", "DenyAll", @"HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\Deny_All", ["USB", "DLP", "فلاشات"])]),

        new("disable-llmnr-netbios", "SANAD-Disable-LLMNR-NetBIOS", "إغلاق بروتوكول LLMNR لمنع سرقة الهاشات داخل الشبكة", "Turn Off Multicast Name Resolution (LLMNR)",
            ["NCA-ECC-2-5-3", "CIS-12.6"],
            [new("Administrative Templates/Network/DNS Client", "Turn off multicast name resolution", "إيقاف LLMNR", GpoPolicyScope.Computer, "Enabled", "0", @"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast", ["LLMNR", "Responder", "CredentialTheft"])]),

        new("enforce-rdp-nla", "SANAD-Enforce-RDP-NLA", "فرض مصادقة مستوى الشبكة NLA والتشفير العالي على RDP", "Require Network Level Authentication for RDP",
            ["FRA-ACC-05", "NCA-ECC-2-2-4", "CIS-18.10.57"],
            [new("Administrative Templates/Windows Components/Remote Desktop Services", "Require user authentication for remote connections by using NLA", "فرض NLA على سطح المكتب البعيد", GpoPolicyScope.Computer, "Enabled", "1", @"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\UserAuthentication", ["RDP", "3389", "NLA"])]),

        new("enable-ps-scriptblock", "SANAD-Enable-PS-ScriptBlock-Logging", "تسجيل أوامر PowerShell الكاملة لكشف الهجمات", "Turn on PowerShell Script Block Logging",
            ["FRA-LOG-02", "NCA-ECC-2-8-2", "CIS-18.10.87"],
            [new("Administrative Templates/Windows Components/Windows PowerShell", "Turn on PowerShell Script Block Logging", "تسجيل سكريبتات PowerShell", GpoPolicyScope.Computer, "Enabled", "1", @"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging", ["PowerShell", "Logging"])]),

        new("block-office-macro-childproc", "SANAD-Block-Office-Macros", "منع تشغيل الماكرو الخبيث في ملفات Office من الإنترنت", "Block Macros from Running in Office Files from the Internet",
            ["FRA-MAL-02", "NCA-ECC-2-3-1", "CIS-10.5"],
            [new("Administrative Templates/Microsoft Office/Security", "Block macros from running in Office files from the Internet", "منع ماكرو الأوفيس الخارجي", GpoPolicyScope.User, "Enabled", "1", @"HKCU\software\policies\microsoft\office\16.0\common\security\blockcontentexecutionfrominternet", ["Office", "Macro", "Phishing"])]),

        new("enforce-ldap-signing", "SANAD-Enforce-LDAP-Signing", "فرض توقيع اتصالات LDAP لمنع هجمات Relay", "Domain controller: LDAP server signing requirements",
            ["FRA-IAM-04", "NCA-ECC-2-2-2", "CIS-2.3.11"],
            [new("Security Settings/Local Policies/Security Options", "Domain controller: LDAP server signing requirements", "إلزام توقيع LDAP", GpoPolicyScope.Computer, "Enabled", "Require signing", @"HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters\LDAPServerIntegrity", ["LDAP", "Relay"])]),

        new("disable-wdigest", "SANAD-Disable-WDigest-Cleartext", "منع حفظ كلمات المرور نصية في الذاكرة (WDigest / Mimikatz)", "Disable WDigest Cleartext Credential Caching",
            ["FRA-IAM-06", "NCA-ECC-2-2-3", "CIS-18.4.8"],
            [new("Security Settings/Registry", "WDigest UseLogonCredential", "منع تخزين الباسورد في الرامات", GpoPolicyScope.Computer, "Enabled", "0", @"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential", ["Mimikatz", "WDigest", "LSASS"])]),

        new("disable-ntlmv1", "SANAD-Disable-NTLMv1", "رفض مصادقة LM و NTLMv1 الضعيفة وإلزام NTLMv2", "Network security: LAN Manager authentication level (Send NTLMv2 only, refuse LM & NTLM)",
            ["FRA-IAM-05", "NCA-ECC-2-2-3", "CIS-2.3.11.7"],
            [new("Security Settings/Local Policies/Security Options", "Network security: LAN Manager authentication level", "رفض NTLMv1 وإلزام NTLMv2", GpoPolicyScope.Computer, "Enabled", "5 (Send NTLMv2 response only. Refuse LM & NTLM)", @"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel", ["NTLM", "NTLMv1", "Authentication"])])
    ];

    public static IReadOnlyList<SanadGpoHardeningTemplate> GetHardeningTemplates() => BuiltInTemplates;

    public static SanadGpoHardeningTemplate? GetTemplateById(string templateId) =>
        BuiltInTemplates.FirstOrDefault(t => string.Equals(t.TemplateId, templateId, StringComparison.OrdinalIgnoreCase));

    public static bool IsProtectedBuiltInGpo(Guid gpoGuid, string? displayName)
    {
        var guidStr = gpoGuid.ToString("D");
        return guidStr.Equals(DefaultDomainPolicyGuid, StringComparison.OrdinalIgnoreCase) ||
               guidStr.Equals(DefaultDomainControllersPolicyGuid, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(displayName?.Trim(), "Default Domain Policy", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(displayName?.Trim(), "Default Domain Controllers Policy", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Parses Windows GPMC XML reports securely (prohibits DTD/XXE attacks and enforces size bounds).
    /// </summary>
    public static GpoSummaryDto ParseGpmcXmlReport(string xmlContent, bool hasExternalDrift = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(xmlContent);

        var readerSettings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = 10_000_000,
            MaxCharactersFromEntities = 1024
        };

        using var stringReader = new StringReader(xmlContent);
        using var xmlReader = XmlReader.Create(stringReader, readerSettings);
        var doc = XDocument.Load(xmlReader);
        var root = doc.Root ?? throw new InvalidDataException("Empty GPO XML document.");

        var guidText = FindElementValue(root, "Identifier") ?? Guid.Empty.ToString("D");
        var cleanedGuid = guidText.Trim().Trim('{', '}');
        var gpoGuid = Guid.TryParse(cleanedGuid, out var parsedGuid) ? parsedGuid : Guid.CreateVersion7();

        var name = FindElementValue(root, "Name") ?? "Unnamed GPO";
        var versionComputer = int.TryParse(FindNestedValue(root, "Computer", "VersionDirectory"), CultureInfo.InvariantCulture, out var vc) ? vc : 0;
        var versionUser = int.TryParse(FindNestedValue(root, "User", "VersionDirectory"), CultureInfo.InvariantCulture, out var vu) ? vu : 0;
        var combinedVersion = (versionComputer << 16) | (versionUser & 0xFFFF);

        var modifiedStr = FindElementValue(root, "ModifiedTime");
        var modifiedUtc = DateTimeOffset.TryParse(modifiedStr, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var dt)
            ? dt
            : DateTimeOffset.UtcNow;

        var links = new List<GpoLinkDto>();
        var order = 1;
        foreach (var linkEl in root.Descendants().Where(e => e.Name.LocalName == "LinksTo"))
        {
            var somPath = FindElementValue(linkEl, "SOMPath") ?? string.Empty;
            var enabled = !string.Equals(FindElementValue(linkEl, "Enabled"), "false", StringComparison.OrdinalIgnoreCase);
            var noOverride = string.Equals(FindElementValue(linkEl, "NoOverride"), "true", StringComparison.OrdinalIgnoreCase);
            if (!string.IsNullOrWhiteSpace(somPath))
            {
                links.Add(new GpoLinkDto(somPath.Trim(), enabled, noOverride, order++));
            }
        }

        var principals = new List<string>();
        var hasAuthUsersRead = false;
        foreach (var perm in root.Descendants().Where(e => e.Name.LocalName == "TrusteePermissions"))
        {
            var trusteeName = FindElementValue(perm, "Name");
            if (string.IsNullOrWhiteSpace(trusteeName)) continue;

            var allowsApply = perm.Descendants().Any(x => x.Name.LocalName == "GPOApply" ||
                                                          string.Equals(x.Value, "Apply Group Policy", StringComparison.OrdinalIgnoreCase));
            var allowsRead = perm.Descendants().Any(x => x.Name.LocalName == "Read" ||
                                                         string.Equals(x.Value, "Read", StringComparison.OrdinalIgnoreCase));

            if (trusteeName.Contains("Authenticated Users", StringComparison.OrdinalIgnoreCase) && allowsRead)
            {
                hasAuthUsersRead = true;
            }

            if (allowsApply)
            {
                principals.Add(trusteeName.Trim());
            }
        }

        if (principals.Count == 0 && !root.Descendants().Any(e => e.Name.LocalName == "TrusteePermissions"))
        {
            hasAuthUsersRead = true;
            principals.Add("NT AUTHORITY\\Authenticated Users");
        }

        var settings = new List<GpoSettingItemDto>();
        ExtractPolicySettingsFromSection(root, "Computer", GpoPolicyScope.Computer, settings);
        ExtractPolicySettingsFromSection(root, "User", GpoPolicyScope.User, settings);

        var isSanad = name.StartsWith(SanadGpoPrefix, StringComparison.OrdinalIgnoreCase);
        var isCanary = isSanad && principals.Any(p => !p.Contains("Authenticated Users", StringComparison.OrdinalIgnoreCase));

        return new GpoSummaryDto(
            gpoGuid,
            name.Trim(),
            combinedVersion,
            modifiedUtc,
            isSanad,
            isCanary,
            hasAuthUsersRead,
            principals,
            links,
            settings,
            hasExternalDrift);
    }

    /// <summary>
    /// Fast, precision-scoped GPO search allowing engineers to search across everything OR pinpoint
    /// a single exact field (Setting Name, Registry Path, Configured Value, Category, GPO Name, or Security Tag),
    /// filtered by Computer/User scope, Linked OU, Enforced status, or Drift.
    /// </summary>
    public static IReadOnlyList<GpoSettingSearchHitDto> SearchGpos(
        IEnumerable<GpoSummaryDto> gpos,
        GpoTargetedSearchQuery query)
    {
        ArgumentNullException.ThrowIfNull(gpos);
        ArgumentNullException.ThrowIfNull(query);

        var filteredGpos = gpos;

        if (query.OnlySanadManaged.HasValue)
        {
            filteredGpos = filteredGpos.Where(g => g.IsSanadManaged == query.OnlySanadManaged.Value);
        }

        if (query.OnlyWithDrift == true)
        {
            filteredGpos = filteredGpos.Where(g => g.HasExternalDrift);
        }

        if (!string.IsNullOrWhiteSpace(query.LinkedOuDn))
        {
            var ouNeedle = query.LinkedOuDn.Trim();
            filteredGpos = filteredGpos.Where(g => g.Links.Any(l =>
                l.TargetOuDn.Contains(ouNeedle, StringComparison.OrdinalIgnoreCase)));
        }

        if (query.OnlyEnforcedLinks == true)
        {
            filteredGpos = filteredGpos.Where(g => g.Links.Any(l => l.IsEnforced && l.IsLinkEnabled));
        }

        var hits = new List<GpoSettingSearchHitDto>();
        var needle = query.SearchText?.Trim();

        foreach (var gpo in filteredGpos)
        {
            var linkedOus = gpo.Links.Select(l => l.TargetOuDn).ToArray();

            foreach (var setting in gpo.Settings)
            {
                if (query.Scope.HasValue && setting.Scope != query.Scope.Value)
                {
                    continue;
                }

                if (string.IsNullOrWhiteSpace(needle))
                {
                    hits.Add(new GpoSettingSearchHitDto(gpo.GpoGuid, gpo.DisplayName, gpo.IsSanadManaged, linkedOus, setting, 10));
                    continue;
                }

                var score = ScoreSettingMatch(gpo.DisplayName, setting, needle, query.TargetPart);
                if (score > 0)
                {
                    hits.Add(new GpoSettingSearchHitDto(gpo.GpoGuid, gpo.DisplayName, gpo.IsSanadManaged, linkedOus, setting, score));
                }
            }
        }

        return hits
            .OrderByDescending(h => h.RelevanceScore)
            .ThenBy(h => h.GpoDisplayName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(h => h.Setting.SettingNameEn, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public static GpoDiffReport ComputeDiff(GpoSummaryDto previous, GpoSummaryDto current)
    {
        ArgumentNullException.ThrowIfNull(previous);
        ArgumentNullException.ThrowIfNull(current);

        static string KeyOf(GpoSettingItemDto s) =>
            $"{s.Scope}|{s.CategoryPath}|{s.SettingNameEn}|{s.RegistryOrPolicyKeyPath}";

        var oldMap = previous.Settings.ToDictionary(KeyOf, StringComparer.OrdinalIgnoreCase);
        var newMap = current.Settings.ToDictionary(KeyOf, StringComparer.OrdinalIgnoreCase);

        var added = new List<GpoSettingItemDto>();
        var removed = new List<GpoSettingItemDto>();
        var modified = new List<GpoSettingModificationDiff>();

        foreach (var (key, newSetting) in newMap)
        {
            if (!oldMap.TryGetValue(key, out var oldSetting))
            {
                added.Add(newSetting);
            }
            else if (!string.Equals(oldSetting.State, newSetting.State, StringComparison.OrdinalIgnoreCase) ||
                     !string.Equals(oldSetting.ConfiguredValue, newSetting.ConfiguredValue, StringComparison.Ordinal))
            {
                modified.Add(new GpoSettingModificationDiff(
                    key,
                    newSetting.SettingNameEn,
                    $"{oldSetting.State}: {oldSetting.ConfiguredValue}",
                    $"{newSetting.State}: {newSetting.ConfiguredValue}"));
            }
        }

        foreach (var (key, oldSetting) in oldMap)
        {
            if (!newMap.ContainsKey(key))
            {
                removed.Add(oldSetting);
            }
        }

        var oldLinks = previous.Links.Select(l => $"{l.TargetOuDn} (Enabled={l.IsLinkEnabled}, Enforced={l.IsEnforced})").ToHashSet(StringComparer.OrdinalIgnoreCase);
        var newLinks = current.Links.Select(l => $"{l.TargetOuDn} (Enabled={l.IsLinkEnabled}, Enforced={l.IsEnforced})").ToHashSet(StringComparer.OrdinalIgnoreCase);

        var linkChanges = new List<string>();
        foreach (var l in newLinks.Except(oldLinks, StringComparer.OrdinalIgnoreCase)) linkChanges.Add($"+ Linked: {l}");
        foreach (var l in oldLinks.Except(newLinks, StringComparer.OrdinalIgnoreCase)) linkChanges.Add($"- Unlinked: {l}");

        var oldFilters = previous.SecurityFilterPrincipals.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var newFilters = current.SecurityFilterPrincipals.ToHashSet(StringComparer.OrdinalIgnoreCase);

        var filterChanges = new List<string>();
        foreach (var f in newFilters.Except(oldFilters, StringComparer.OrdinalIgnoreCase)) filterChanges.Add($"+ Filter: {f}");
        foreach (var f in oldFilters.Except(newFilters, StringComparer.OrdinalIgnoreCase)) filterChanges.Add($"- Filter: {f}");

        return new GpoDiffReport(
            current.GpoGuid,
            current.DisplayName,
            previous.VersionNumber,
            current.VersionNumber,
            added,
            removed,
            modified,
            linkChanges,
            filterChanges);
    }

    private static int ScoreSettingMatch(string gpoName, GpoSettingItemDto s, string needle, GpoSearchTargetPart part)
    {
        static int MatchField(string? field, string q, int exactWeight, int containsWeight)
        {
            if (string.IsNullOrEmpty(field)) return 0;
            if (field.Equals(q, StringComparison.OrdinalIgnoreCase)) return exactWeight;
            if (field.Contains(q, StringComparison.OrdinalIgnoreCase)) return containsWeight;
            return 0;
        }

        return part switch
        {
            GpoSearchTargetPart.GpoDisplayName => MatchField(gpoName, needle, 100, 60),
            GpoSearchTargetPart.CategoryPath => MatchField(s.CategoryPath, needle, 90, 50),
            GpoSearchTargetPart.SettingName => Math.Max(MatchField(s.SettingNameEn, needle, 100, 70), MatchField(s.SettingNameAr, needle, 100, 70)),
            GpoSearchTargetPart.ConfiguredValue => Math.Max(MatchField(s.ConfiguredValue, needle, 90, 60), MatchField(s.State, needle, 80, 40)),
            GpoSearchTargetPart.RegistryOrPolicyKey => MatchField(s.RegistryOrPolicyKeyPath, needle, 100, 75),
            GpoSearchTargetPart.SecurityTag => s.SecurityTags.Any(t => t.Equals(needle, StringComparison.OrdinalIgnoreCase)) ? 100
                : s.SecurityTags.Any(t => t.Contains(needle, StringComparison.OrdinalIgnoreCase)) ? 65 : 0,
            _ =>
                Math.Max(
                    Math.Max(MatchField(s.SettingNameEn, needle, 100, 75), MatchField(s.SettingNameAr, needle, 100, 75)),
                    Math.Max(
                        Math.Max(MatchField(s.RegistryOrPolicyKeyPath, needle, 95, 70), MatchField(gpoName, needle, 85, 50)),
                        Math.Max(
                            Math.Max(MatchField(s.CategoryPath, needle, 70, 40), MatchField(s.ConfiguredValue, needle, 70, 45)),
                            s.SecurityTags.Any(t => t.Contains(needle, StringComparison.OrdinalIgnoreCase)) ? 80 : 0)))
        };
    }

    private static void ExtractPolicySettingsFromSection(
        XElement root,
        string sectionLocalName,
        GpoPolicyScope scope,
        List<GpoSettingItemDto> target)
    {
        var section = root.Elements().FirstOrDefault(e => e.Name.LocalName == sectionLocalName);
        if (section is null) return;

        // Parse Administrative Templates (q1:Policy), Security Options (Account/SecurityOptions), Audit, and Registry Settings
        foreach (var policy in section.Descendants().Where(e =>
                     e.Name.LocalName is "Policy" or "SecurityOptions" or "Account" or "Audit" or "RegistrySetting"))
        {
            var name = FindElementValue(policy, "Name") ?? FindElementValue(policy, "KeyPath");
            if (string.IsNullOrWhiteSpace(name)) continue;

            var category = FindElementValue(policy, "Category") ?? policy.Name.LocalName;
            var state = FindElementValue(policy, "State") ?? FindElementValue(policy, "SettingBoolean") ?? "Configured";
            var val = FindElementValue(policy, "SettingNumber")
                      ?? FindElementValue(policy, "SettingString")
                      ?? FindElementValue(policy, "Value")
                      ?? state;
            var regKey = FindElementValue(policy, "KeyPath");

            var tags = InferSecurityTags(name, category, regKey);
            target.Add(new GpoSettingItemDto(
                category.Trim(),
                name.Trim(),
                name.Trim(),
                scope,
                state.Trim(),
                val.Trim(),
                regKey?.Trim(),
                tags));
        }
    }

    private static List<string> InferSecurityTags(string name, string category, string? regKey)
    {
        var combined = $"{name} {category} {regKey}";
        var tags = new List<string>();
        if (combined.Contains("SMB", StringComparison.OrdinalIgnoreCase)) tags.Add("SMB");
        if (combined.Contains("Removable", StringComparison.OrdinalIgnoreCase) || combined.Contains("USB", StringComparison.OrdinalIgnoreCase)) tags.Add("USB");
        if (combined.Contains("Audit", StringComparison.OrdinalIgnoreCase)) tags.Add("Audit");
        if (combined.Contains("Password", StringComparison.OrdinalIgnoreCase)) tags.Add("Password");
        if (combined.Contains("Terminal", StringComparison.OrdinalIgnoreCase) || combined.Contains("Remote", StringComparison.OrdinalIgnoreCase)) tags.Add("RDP");
        if (combined.Contains("PowerShell", StringComparison.OrdinalIgnoreCase)) tags.Add("PowerShell");
        if (combined.Contains("LDAP", StringComparison.OrdinalIgnoreCase)) tags.Add("LDAP");
        return tags;
    }

    private static string? FindElementValue(XElement parent, string localName) =>
        parent.Descendants().FirstOrDefault(e => e.Name.LocalName == localName)?.Value;

    private static string? FindNestedValue(XElement parent, string outerLocalName, string innerLocalName)
    {
        var outer = parent.Elements().FirstOrDefault(e => e.Name.LocalName == outerLocalName);
        return outer is null ? null : FindElementValue(outer, innerLocalName);
    }
}

using Sanad.Contracts.Agent;
using Sanad.Modules.Assessment.Contracts;
using Sanad.Modules.Directory.Contracts;
using Sanad.Modules.Firewall.Contracts;
using Sanad.Modules.NetworkRadar.Contracts;
using Sanad.Modules.Vault.Contracts;

namespace Sanad.Modules.Copilot.Application;

public sealed record CompoundAttackStoryDto(
    string StoryId,
    FindingSeverity OverallSeverity,
    string HeadlineAr,
    string NarrativeAr,
    IReadOnlyList<string> CorrelatedRuleIds);

public sealed record SmartRemediationCardDto(
    int PriorityRank,
    string TargetRuleId,
    string HeadlineAr,
    string ContextAwareAdviceAr,
    string? BlastRadiusWarningAr,
    string? SafeWhitelistedActionCode,
    IReadOnlyDictionary<string, string>? SuggestedPlaybookParameters,
    string? GuidedVendorCliSnippet);

public sealed record HolisticSmartGuidanceReportDto(
    IReadOnlyList<CompoundAttackStoryDto> CompoundAttackStories,
    IReadOnlyList<SmartRemediationCardDto> PrioritizedSmartRecommendations,
    bool HasUnjoinedLanDevicesReadyForBulkOnboarding,
    int UnjoinedWorkstationsCount);

/// <summary>
/// Context-Aware Smart Recommendation & Multi-Domain Attack Story Engine:
/// Looks across ALL site telemetry simultaneously (AD + GPO + File Shares + DNS/DHCP + Multi-Vendor Firewall
/// + Network Radar + Backup Guardian + Live CVEs) so recommendations are NEVER blind copy-paste advice:
/// - Warns about Blast Radius (e.g. legacy printers/devices using SMBv1 before blocking SMBv1)
/// - Emits vendor-accurate CLI snippets for FortiGate, Sophos, or Cisco ASA rules
/// - Detects unjoined LAN workstations and suggests 1-click Bulk Domain Onboarding!
/// </summary>
public static class HolisticSmartRecommendationEngine
{
    public static HolisticSmartGuidanceReportDto BuildSmartGuidance(
        SiteAssessmentReportDto assessment,
        DirectoryPostureSnapshotDto directory,
        FirewallPostureSnapshotDto firewall,
        NetworkRadarSnapshotDto radar,
        BackupGuardianStatusDto backup,
        ServerInfrastructureHealthSnapshotDto? serverHealth = null)
    {
        ArgumentNullException.ThrowIfNull(assessment);
        ArgumentNullException.ThrowIfNull(directory);
        ArgumentNullException.ThrowIfNull(firewall);
        ArgumentNullException.ThrowIfNull(radar);
        ArgumentNullException.ThrowIfNull(backup);

        var failedRules = assessment.Findings.ToDictionary(f => f.RuleId, StringComparer.Ordinal);
        var stories = new List<CompoundAttackStoryDto>();

        // Story 1: Complete Ransomware Kill-Chain (Entry/Rogue/CVE + Lateral FileShare/SMBv1 + Broken/Domain-Joined Backup)
        string[] ransomwareChainRules = ["SANAD-NET-001", "SANAD-NET-002", "SANAD-CVE-001", "SANAD-FW-001", "SANAD-FS-001", "SANAD-GPO-001", "SANAD-BKP-001", "SANAD-BKP-002"];
        var presentRansomChain = ransomwareChainRules.Where(failedRules.ContainsKey).ToArray();
        if (presentRansomChain.Length >= 3 &&
            (failedRules.ContainsKey("SANAD-BKP-001") || failedRules.ContainsKey("SANAD-BKP-002")))
        {
            stories.Add(new CompoundAttackStoryDto(
                "STORY-RANSOMWARE-TOTAL-LOSS",
                FindingSeverity.Critical,
                "مسار تشفير فدية كامل يؤدي لفقدان البيانات والنسخ الاحتياطية معاً!",
                "اجتماع نقطة اختراق مفتوحة مع مجلدات شير مفتوحة أو SMBv1، بالتزامن مع توقف الباك أب أو انضمام سيرفر الباك أب لنفس الدومين، يعني أن أي اختراق لجهاز موظف واحد سيشفّر ملفات الشركة ويمسح النسخ الاحتياطية في دقائق.",
                presentRansomChain));
        }

        // Story 2: Silent Domain Takeover Chain (LLMNR/Weak Auth/DNS + Shadow Admin / Stale Account / krbtgt)
        string[] takeoverRules = ["SANAD-NET-002", "SANAD-DNS-001", "SANAD-AD-001", "SANAD-AD-002", "SANAD-AD-004", "SANAD-FS-003"];
        var presentTakeover = takeoverRules.Where(failedRules.ContainsKey).ToArray();
        if (presentTakeover.Length >= 2)
        {
            stories.Add(new CompoundAttackStoryDto(
                "STORY-DOMAIN-TAKEOVER",
                FindingSeverity.Critical,
                "مسار سيطرة صامتة على الـ Active Directory بالكامل من داخل الشبكة",
                "يمكن لأي جهاز داخل الشبكة استغلال غياب توقيع SMB/DNS أو تسميم LLMNR مع الحسابات الإدارية المتداخلة (Shadow Admins) للوصول لصلاحية Domain Admin دون معرفة كلمات المرور.",
                presentTakeover));
        }

        var cards = new List<SmartRemediationCardDto>();
        var rank = 1;

        // Smart Card: SMBv1 with Network Radar Blast-Radius Awareness!
        if (failedRules.ContainsKey("SANAD-GPO-001"))
        {
            var legacySmbDevices = radar.Assets
                .Where(a => a.SmbV1Exposed && a.Category is NetworkAssetCategory.Printer or NetworkAssetCategory.CameraOrIoT or NetworkAssetCategory.Unknown)
                .ToArray();

            var blastWarning = legacySmbDevices.Length > 0
                ? $"تنبيه ذكي من رادار الشبكة: يوجد {legacySmbDevices.Length} جهاز قديم/طابعة ({string.Join(", ", legacySmbDevices.Select(d => d.CurrentIpAddress))}) يستخدم SMBv1 حالياً! لا تقفله على الشركة كلها دفعة واحدة حتى لا تتوقف الطباعة/السحب الضوئي؛ طبّقه أولاً عبر Canary Group وحدّث أو اعزل تلك الأجهزة."
                : "فحص رادار الشبكة يؤكد عدم اعتماد الطابعات الحالية على SMBv1؛ آمن للتدرج عبر Canary Group.";

            cards.Add(new SmartRemediationCardDto(
                rank++,
                "SANAD-GPO-001",
                "إغلاق بروتوكول SMBv1 تدريجياً بأمان",
                "أنشئ سياسة التحصين المعزولة SANAD-Block-SMBv1 واربطها بمجموعة اختبار أولاً بدلاً من تعديل Default Domain Policy.",
                blastWarning,
                ActionCodeCatalog.GpoCreateFromTemplate,
                new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["templateId"] = "block-smbv1",
                    ["gpoDisplayName"] = "SANAD-Block-SMBv1"
                },
                null));
        }

        // Smart Card: Open Everyone File Shares with Context-Aware Department Guidance
        if (failedRules.ContainsKey("SANAD-FS-001") && serverHealth is not null)
        {
            var openShares = serverHealth.FileShares.Where(s => !s.IsAdministrativeHiddenShare && s.EveryoneHasWriteOrFullControl).ToArray();
            var shareNames = string.Join("، ", openShares.Select(s => $@"\\{s.ServerHostname}\{s.ShareName}"));
            cards.Add(new SmartRemediationCardDto(
                rank++,
                "SANAD-FS-001",
                "تأمين مجلدات المشاركة المفتوحة للجميع (File Shares)",
                $"أنشئ مجموعات أمان مخصصة في الـ AD لكل قسم واربط بها المجلدات ({shareNames}) بدلاً من صلاحية Everyone Write.",
                "تنبيه تشغيلي: تأكد من إضافة حسابات البرامج المحاسبية أو الماسحات الضوئية للمجموعة الجديدة قبل سحب صلاحية Everyone لتجنب توقف الحفظ التلقائي.",
                ActionCodeCatalog.AdGroupCreate,
                new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["samAccountName"] = "GRP-FileShare-Access",
                    ["displayName"] = "Authorized File Share Users",
                    ["scope"] = "Global",
                    ["category"] = "Security"
                },
                null));
        }

        // Smart Card: Vendor-Specific Firewall Any-Any Remediation (FortiGate vs Sophos vs Cisco ASA!)
        if (failedRules.ContainsKey("SANAD-FW-001"))
        {
            var badRule = firewall.Rules.FirstOrDefault(r => r.IsAnyAnyRule);
            var policyId = badRule?.PolicyId ?? 1;
            var policyName = badRule?.Name ?? "Any-Any";

            var vendorCli = firewall.VendorName.ToUpperInvariant() switch
            {
                "FORTIGATE" => $"config firewall policy\n    edit {policyId}\n        set status disable\n    next\nend",
                "CISCOASA" => $"configure terminal\n! راجع وسحب السطر المفتوح في قائمة الوصول:\nno {badRule?.Comments ?? $"access-list outside_access_in extended permit ip any any"}\nwrite memory",
                "SOPHOS" => $"Sophos WebAdmin -> Rules and policies -> Firewall rules -> Rule '{policyName}' (#{policyId}) -> Turn OFF or restrict Source/Destination/Services & enable IPS.",
                _ => $"Disable or scope permissive rule #{policyId} ({policyName})."
            };

            cards.Add(new SmartRemediationCardDto(
                rank++,
                "SANAD-FW-001",
                $"إغلاق قاعدة Any-Any الخطرة في فايروول {firewall.VendorName} (قاعدة #{policyId}: {policyName})",
                "القاعدة تفتح كامل المنافذ والعناوين؛ راجع سجل اللوج لمعرفة الخدمات الفعلية المستخدمة ثم قيّد القاعدة أو عطّلها.",
                "تنبيه التأثير الجانبي: راجع آخر 24 ساعة من لوجات هذه القاعدة في مستعرض لوجات سَنَد قبل إغلاقها للتأكد من عدم مرور خط ربط فروع (VPN/ERP) عبرها.",
                null,
                null,
                vendorCli));
        }

        // Smart Card: Stale Active Employees -> 1-Click Safe Offboarding with Rollback
        if (failedRules.ContainsKey("SANAD-AD-002"))
        {
            var staleUser = directory.Users.FirstOrDefault(u => u.AccountSecurity.IsEnabled && u.LastLogonUtc.HasValue);
            cards.Add(new SmartRemediationCardDto(
                rank++,
                "SANAD-AD-002",
                "عزل الحسابات الخاملة للموظفين السابقين مع حفظ نسخة تراجع",
                $"استخدم إجراء العزل الآمن لحساب '{staleUser?.SamAccountName ?? "stale.user"}' لحفظ جميع مجموعاته الحالية في الخزنة ونقله لـ OU المعزولين.",
                "ضمان الأمان: إذا اتضح أن الحساب يخص موظفاً في إجازة طويلة، يمكنك استرجاع كامل صلاحياته ومجموعاته بضغطة Rollback واحدة.",
                ActionCodeCatalog.AdUserOffboard,
                new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["samAccountName"] = staleUser?.SamAccountName ?? string.Empty
                },
                null));
        }

        // Detect unjoined LAN workstations on Network Radar ready for 1-Click Bulk Domain Onboarding!
        var unjoinedPcs = radar.Assets.Count(a =>
            a.TrustState != NetworkAssetTrustState.ManagedDomainJoined &&
            !a.IsRandomizedMobileMac &&
            a.Category is NetworkAssetCategory.Workstation or NetworkAssetCategory.Unknown);

        return new HolisticSmartGuidanceReportDto(
            stories,
            cards,
            HasUnjoinedLanDevicesReadyForBulkOnboarding: unjoinedPcs > 0,
            UnjoinedWorkstationsCount: unjoinedPcs);
    }
}

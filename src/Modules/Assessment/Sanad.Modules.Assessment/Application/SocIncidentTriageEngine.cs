using System.Text.RegularExpressions;
using Sanad.Modules.Assessment.Contracts;

namespace Sanad.Modules.Assessment.Application;

/// <summary>
/// Deterministic SOC Incident Triage state machine, compiled Incident Response Playbooks, and IOC Threat Hunter.
/// Zero AI dependencies — all playbooks produce 3-Lock Approval Envelopes and never execute directly.
/// </summary>
public static partial class SocIncidentTriageEngine
{
    private static readonly IReadOnlyList<SocPlaybookDefinition> Playbooks =
    [
        new(
            Id: "PB-RANSOM-01",
            NameAr: "احتواء فدية طارئ وعزل الشبكة + حماية النسخ الاحتياطي",
            NameEn: "Emergency Ransomware Containment & Backup Lock",
            MitreTechnique: "T1486 (Data Encrypted for Impact)",
            RiskTier: "High",
            CompiledActionCode: "SOC.Playbook.Execute",
            DryRunStepsAr:
            [
                "- عزل المنفذ الشبكي للجهاز المصاب عبر سياسة VLAN Quarantine",
                "+ تعطيل SMBv1/v2 المؤقت إلى مخازن النسخ الاحتياطي",
                "+ حفظ لقطة الذاكرة والعمليات النشطة للتحقيق الجنائي"
            ],
            RequiresTwoPersonApproval: true),
        new(
            Id: "PB-CRED-02",
            NameAr: "احتواء سرقة بيانات الاعتماد وتدوير Kerberos TGT",
            NameEn: "Credential Theft Containment & Kerberos Revocation",
            MitreTechnique: "T1558 (Steal or Forge Kerberos Tickets)",
            RiskTier: "High",
            CompiledActionCode: "AD.OffboardUserFull",
            DryRunStepsAr:
            [
                "- تعطيل الحساب المشبوه وسحب جميع جلسات VPN النشطة",
                "- إبطال تذاكر Kerberos وتدوير كلمة المرور فوراً",
                "+ تسجيل الحدث ببصمة SHA-256 في سجل التحقيق"
            ],
            RequiresTwoPersonApproval: true),
        new(
            Id: "PB-ROGUE-03",
            NameAr: "عزل جهاز دخيل على الشبكة وإغلاق تسميم LLMNR",
            NameEn: "Isolate Rogue Device & Block LLMNR Poisoning",
            MitreTechnique: "T1557.001 (LLMNR/NBT-NS Poisoning)",
            RiskTier: "High",
            CompiledActionCode: "SOC.Playbook.Execute",
            DryRunStepsAr:
            [
                "- حظر عنوان MAC/IP للجهاز الدخيل على السويتش والفايروول",
                "+ فرض تعطيل LLMNR/NBT-NS عبر سياسة GPO المعتمدة",
                "+ إرسال إشعار فوري لقنوات طوارئ SOC"
            ],
            RequiresTwoPersonApproval: true),
        new(
            Id: "PB-FW-04",
            NameAr: "إغلاق قاعدة فايروول مكشوفة وتفعيل IPS",
            NameEn: "Close Exposed Firewall Rule & Enable IPS",
            MitreTechnique: "T1133 (External Remote Services)",
            RiskTier: "Medium",
            CompiledActionCode: "FW.RestrictAnyAnyRule",
            DryRunStepsAr:
            [
                "- إلغاء السماح المفتوح (Any-Any) على المنافذ الحرجة",
                "+ تقييد الوصول لشبكة الإدارة عبر VPN فقط مع تفعيل IPS/UTM"
            ],
            RequiresTwoPersonApproval: false)
    ];

    public static IReadOnlyList<SocPlaybookDefinition> GetPlaybookCatalog() => Playbooks;

    public static bool IsValidTransition(SocIncidentStatus from, SocIncidentStatus to)
    {
        if (from == to)
        {
            return true;
        }

        return from switch
        {
            SocIncidentStatus.Open => to is SocIncidentStatus.Investigating or SocIncidentStatus.Contained or SocIncidentStatus.FalsePositive,
            SocIncidentStatus.Investigating => to is SocIncidentStatus.Contained or SocIncidentStatus.Resolved or SocIncidentStatus.FalsePositive,
            SocIncidentStatus.Contained => to is SocIncidentStatus.Resolved or SocIncidentStatus.Investigating,
            SocIncidentStatus.Resolved => to is SocIncidentStatus.Investigating,
            SocIncidentStatus.FalsePositive => to is SocIncidentStatus.Investigating,
            _ => false
        };
    }

    public static SocPlaybookExecutionPlan BuildPlaybookExecutionPlan(string playbookId, string? targetScope)
    {
        var playbook = Playbooks.FirstOrDefault(p => string.Equals(p.Id, playbookId, StringComparison.OrdinalIgnoreCase));
        if (playbook is null)
        {
            return new SocPlaybookExecutionPlan(
                false,
                $"Unknown SOC playbook '{playbookId}'.",
                playbookId,
                string.Empty,
                string.Empty,
                "High",
                true,
                []);
        }

        var cleanedTarget = (targetScope ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(cleanedTarget) ||
            cleanedTarget.Length > 160 ||
            !SafeTargetScopeRegex().IsMatch(cleanedTarget))
        {
            return new SocPlaybookExecutionPlan(
                false,
                "Target scope contains unsafe characters or exceeds length limits.",
                playbook.Id,
                playbook.CompiledActionCode,
                string.Empty,
                playbook.RiskTier,
                playbook.RequiresTwoPersonApproval,
                []);
        }

        var diff = new List<string>
        {
            $"Playbook: {playbook.Id} ({playbook.NameEn})",
            $"TargetScope: {cleanedTarget}"
        };
        diff.AddRange(playbook.DryRunStepsAr);

        return new SocPlaybookExecutionPlan(
            IsValid: true,
            Error: null,
            PlaybookId: playbook.Id,
            CompiledActionCode: playbook.CompiledActionCode,
            SanitizedTarget: cleanedTarget,
            RiskTier: playbook.RiskTier,
            RequiresTwoPersonApproval: playbook.RequiresTwoPersonApproval,
            DryRunDiffLines: diff);
    }

    public static IReadOnlyList<DeterministicIocHit> RunDeterministicIocHunt(IocHuntSnapshotInput input)
    {
        ArgumentNullException.ThrowIfNull(input);
        var hits = new List<DeterministicIocHit>();
        var idx = 1;

        foreach (var asset in input.NetworkAssets)
        {
            if (!asset.DomainJoined && asset.LlmnrObserved)
            {
                hits.Add(new DeterministicIocHit(
                    Id: $"IOC-{idx++:D3}",
                    Severity: "critical",
                    Category: "Network",
                    Indicator: $"{asset.Ip} (LLMNR/UDP-5355)",
                    AssetOrSource: asset.HostName,
                    MitreTechnique: "T1557.001",
                    RecommendedPlaybookId: "PB-ROGUE-03",
                    SummaryAr: $"رصد جهاز دخيل غير منضم للدومين ({asset.Ip}) يرسل ردود تسميم LLMNR لاقتناص هاشات NTLM."));
            }
        }

        foreach (var user in input.DirectoryUsers)
        {
            if (user.Enabled && (user.InactiveDays >= 60 || user.IsShadowAdmin))
            {
                hits.Add(new DeterministicIocHit(
                    Id: $"IOC-{idx++:D3}",
                    Severity: user.IsShadowAdmin ? "critical" : "high",
                    Category: "Identity",
                    Indicator: user.SamAccountName,
                    AssetOrSource: "Active Directory",
                    MitreTechnique: user.IsShadowAdmin ? "T1098" : "T1078",
                    RecommendedPlaybookId: "PB-CRED-02",
                    SummaryAr: user.IsShadowAdmin
                        ? $"حساب ({user.SamAccountName}) يمتلك مسار صلاحيات خفي (Shadow Admin) خارج مجموعة Domain Admins."
                        : $"حساب مهجور ({user.SamAccountName}) ما زال مفعّلاً منذ {user.InactiveDays} يوماً بدون تسجيل دخول."));
            }
        }

        foreach (var rule in input.FirewallRules)
        {
            if (rule.AnyAny || (!rule.IpsEnabled && string.Equals(rule.SourceZone, "WAN", StringComparison.OrdinalIgnoreCase)))
            {
                hits.Add(new DeterministicIocHit(
                    Id: $"IOC-{idx++:D3}",
                    Severity: "critical",
                    Category: "Firewall",
                    Indicator: rule.RuleName,
                    AssetOrSource: $"{rule.SourceZone} -> {rule.DestZone}",
                    MitreTechnique: "T1133",
                    RecommendedPlaybookId: "PB-FW-04",
                    SummaryAr: $"قاعدة فايروول عالية الخطورة ({rule.RuleName}) تسمح بمرور مفتوح أو بدون تفعيل فحص IPS/UTM."));
            }
        }

        foreach (var job in input.BackupJobs)
        {
            if (job.DomainJoinedHost || !job.ImmutableRepo || job.DaysSinceSuccess >= 3)
            {
                hits.Add(new DeterministicIocHit(
                    Id: $"IOC-{idx++:D3}",
                    Severity: "high",
                    Category: "Backup",
                    Indicator: job.JobName,
                    AssetOrSource: "Backup Guardian",
                    MitreTechnique: "T1490",
                    RecommendedPlaybookId: "PB-RANSOM-01",
                    SummaryAr: $"خطر على قابلية الاستعادة في ({job.JobName}): النسخ الاحتياطي غير معزول بالكامل أو متعطل منذ {job.DaysSinceSuccess} أيام."));
            }
        }

        if (!string.IsNullOrWhiteSpace(input.CustomIndicatorQuery))
        {
            var q = input.CustomIndicatorQuery.Trim();
            hits = hits
                .Where(h =>
                    h.Indicator.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                    h.AssetOrSource.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                    h.MitreTechnique.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                    h.Category.Contains(q, StringComparison.OrdinalIgnoreCase))
                .ToList();
        }

        return hits;
    }

    [GeneratedRegex(@"^[A-Za-z0-9._:/@=\-\s\\,]{2,160}$")]
    private static partial Regex SafeTargetScopeRegex();
}

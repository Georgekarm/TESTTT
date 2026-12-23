using System.Text.Json;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Contracts.Agent;
using Sanad.Modules.Assessment.Contracts;
using Sanad.Modules.Directory.Contracts;
using Sanad.Modules.Firewall.Contracts;
using Sanad.Modules.NetworkRadar.Contracts;
using Sanad.Modules.Vault.Contracts;

namespace Sanad.Modules.Assessment.Application;

public sealed record FullSiteDiagnosticInput(
    TenantId TenantId,
    SiteId SiteId,
    DirectoryPostureSnapshotDto Directory,
    FirewallPostureSnapshotDto Firewall,
    NetworkRadarSnapshotDto NetworkRadar,
    BackupGuardianStatusDto Backup,
    DateTimeOffset EvaluationTimeUtc,
    ServerInfrastructureHealthSnapshotDto? ServerHealth = null,
    IReadOnlyList<CveAdvisoryEntry>? CustomLiveCveFeed = null);

/// <summary>
/// Deterministic Security Rule contract (MASTER_BLUEPRINT Section 10).
/// Every rule evaluates factual snapshot evidence in memory with 0% hallucination.
/// </summary>
public interface IDeterministicSecurityRule
{
    string RuleId { get; }
    string DomainCategory { get; }
    FindingSeverity Severity { get; }
    IReadOnlyList<ComplianceControlRefDto> ComplianceMappings { get; }
    AssessmentFindingDto? Evaluate(FullSiteDiagnosticInput input);
}

public static class DeterministicAssessmentEngine
{
    private static readonly IDeterministicSecurityRule[] Catalog = BuildCatalog();

    public static IReadOnlyList<IDeterministicSecurityRule> RulesCatalog => Catalog;

    public static SiteAssessmentReportDto EvaluateSite(FullSiteDiagnosticInput input)
    {
        ArgumentNullException.ThrowIfNull(input);

        var findings = new List<AssessmentFindingDto>();
        var failedRuleIds = new HashSet<string>(StringComparer.Ordinal);

        foreach (var rule in Catalog)
        {
            var finding = rule.Evaluate(input);
            if (finding is not null)
            {
                findings.Add(finding);
                failedRuleIds.Add(rule.RuleId);
            }
        }

        var orderedFindings = findings
            .OrderByDescending(f => f.Severity)
            .ThenBy(f => f.RuleId, StringComparer.Ordinal)
            .ToArray();

        // Weighted penalty scoring (Critical = 12 pts, High = 6 pts, Medium = 3 pts, Low = 1 pt, clamped 5..100)
        var penalty = orderedFindings.Sum(f => f.Severity switch
        {
            FindingSeverity.Critical => 12,
            FindingSeverity.High => 6,
            FindingSeverity.Medium => 3,
            _ => 1
        });
        var readinessScore = orderedFindings.Length == 0 ? 100 : Math.Clamp(100 - penalty, 5, 99);

        var frameworks = new (string Code, string NameAr)[]
        {
            ("FRA_CBE", "ضوابط الهيئة العامة للرقابة المالية والبنك المركزي المصري"),
            ("NCA_ECC", "الضوابط الأساسية للأمن السيبراني (NCA ECC)"),
            ("CIS_IG1", "معايير CIS Controls v8 — المجموعة الأساسية IG1")
        };

        var complianceScores = new List<FrameworkComplianceScoreDto>();
        foreach (var (code, nameAr) in frameworks)
        {
            var mappedRules = Catalog
                .Where(r => r.ComplianceMappings.Any(m => m.FrameworkCode == code))
                .ToArray();

            var total = mappedRules.Length;
            var passed = mappedRules.Count(r => !failedRuleIds.Contains(r.RuleId));
            var pct = total == 0 ? 100 : (int)Math.Round((passed * 100.0) / total);

            complianceScores.Add(new FrameworkComplianceScoreDto(code, nameAr, total, passed, pct));
        }

        return new SiteAssessmentReportDto(
            Guid.CreateVersion7(),
            input.TenantId,
            input.SiteId,
            readinessScore,
            Catalog.Length,
            Catalog.Length - orderedFindings.Length,
            orderedFindings,
            complianceScores,
            input.EvaluationTimeUtc);
    }

    private static IDeterministicSecurityRule[] BuildCatalog() =>
    [
        // --- ACTIVE DIRECTORY RULES (10) ---
        new DelegateRule("SANAD-AD-001", "ActiveDirectory", FindingSeverity.Critical,
            [new("FRA_CBE", "FRA-IAM-01", "تقييد الصلاحيات الإدارية العليا"), new("NCA_ECC", "ECC-1-5-3", "إدارة الحسابات المميزة"), new("CIS_IG1", "CIS-5.4", "حصر صلاحيات المسؤول")],
            i =>
            {
                var admins = i.Directory.Users.Where(u => u.AccountSecurity.IsEnabled && (u.IsDirectOrShadowAdmin || u.PrivilegedAccessPaths.Count > 0)).ToArray();
                var shadowOnly = admins.Where(u => u.PrivilegedAccessPaths.Any(p => p.Split("->").Length > 2)).ToArray();
                if (admins.Length <= 3 && shadowOnly.Length == 0) return null;
                return Finding("SANAD-AD-001", "ActiveDirectory", FindingSeverity.Critical,
                    $"يوجد {admins.Length} حساب بصلاحيات إدارية عليا (منها {shadowOnly.Length} بصلاحيات متداخلة مخفية Shadow Admin)",
                    "Excessive or Nested Shadow Domain Administrators",
                    "كل حساب يملك مساراً لـ Domain Admins يمكّن المخترق من السيطرة الكاملة على الشبكة وتشفير كل السيرفرات.",
                    new { adminCount = admins.Length, shadowAdmins = shadowOnly.Select(s => new { s.SamAccountName, s.PrivilegedAccessPaths }) },
                    "أزل العضويات المتداخلة واقتصر على حسابين أو ثلاثة للإدارة فقط.",
                    ActionCodeCatalog.AdGroupRemoveMember);
            }),

        new DelegateRule("SANAD-AD-002", "ActiveDirectory", FindingSeverity.High,
            [new("FRA_CBE", "FRA-IAM-02", "إغلاق الحسابات غير النشطة"), new("NCA_ECC", "ECC-2-2-2", "مراجعة وإيقاف الحسابات الخاملة"), new("CIS_IG1", "CIS-5.3", "تعطيل الحسابات الخاملة")],
            i =>
            {
                var cutoff = i.EvaluationTimeUtc.AddDays(-60);
                var stale = i.Directory.Users.Where(u => u.AccountSecurity.IsEnabled && u.LastLogonUtc.HasValue && u.LastLogonUtc.Value < cutoff).ToArray();
                if (stale.Length == 0) return null;
                var sample = stale[0];
                var days = (int)(i.EvaluationTimeUtc - sample.LastLogonUtc!.Value).TotalDays;
                return Finding("SANAD-AD-002", "ActiveDirectory", FindingSeverity.High,
                    $"حساب '{sample.General.DisplayName}' و {stale.Length - 1} آخرين خاملون منذ {days} يوماً وما زالوا مفعّلين",
                    "Stale Active User Accounts (>60 Days Inactive)",
                    "حسابات الموظفين السابقين هي أسهل باب يدخل منه المهاجم دون إثارة انتباه.",
                    new { count = stale.Length, accounts = stale.Select(u => new { u.SamAccountName, u.LastLogonUtc }) },
                    "نفّذ إجراء عزل الموظف (Offboard) أو تعطيل الحساب فوراً.",
                    ActionCodeCatalog.AdUserOffboard);
            }),

        new DelegateRule("SANAD-AD-003", "ActiveDirectory", FindingSeverity.High,
            [new("FRA_CBE", "FRA-IAM-03", "دورية كلمات مرور الحسابات الحساسة"), new("NCA_ECC", "ECC-2-2-3", "حوكمة كلمات المرور"), new("CIS_IG1", "CIS-5.2", "استخدام كلمات مرور قوية")],
            i =>
            {
                var risky = i.Directory.Users.Where(u => u.AccountSecurity.IsEnabled && (u.IsDirectOrShadowAdmin || u.PrivilegedAccessPaths.Count > 0) && u.AccountSecurity.PasswordNeverExpires).ToArray();
                return risky.Length == 0 ? null : Finding("SANAD-AD-003", "ActiveDirectory", FindingSeverity.High,
                    $"يوجد {risky.Length} حساب إداري بكلمة مرور لا تنتهي صلاحيتها أبداً",
                    "Privileged Accounts with Non-Expiring Passwords",
                    "بقاء نفس كلمة مرور المسؤول لسنوات يضاعف خطر تسريبها أو كسرها.",
                    new { accounts = risky.Select(u => u.SamAccountName) },
                    "ألغِ خيار PasswordNeverExpires من إعدادات الحساب.",
                    ActionCodeCatalog.AdUserUpdateSettings);
            }),

        new DelegateRule("SANAD-AD-004", "ActiveDirectory", FindingSeverity.Critical,
            [new("FRA_CBE", "FRA-IAM-05", "حماية مصادقة Kerberos"), new("NCA_ECC", "ECC-2-2-3", "مصادقة الهوية الآمنة")],
            i =>
            {
                var asrep = i.Directory.Users.Where(u => u.AccountSecurity.IsEnabled && u.AccountSecurity.KerberosPreAuthNotRequired).ToArray();
                return asrep.Length == 0 ? null : Finding("SANAD-AD-004", "ActiveDirectory", FindingSeverity.Critical,
                    $"يوجد {asrep.Length} حساب معطّل عليه التحقق المسبق لـ Kerberos (ثغرة AS-REP Roasting)",
                    "Accounts Vulnerable to AS-REP Roasting",
                    "يستطيع أي جهاز في الشبكة طلب تذكرة مشفرة لهذا الحساب وكسر باسورده Offline دون أي صلاحيات.",
                    new { accounts = asrep.Select(u => u.SamAccountName) },
                    "فعّل Kerberos Pre-Authentication على هذه الحسابات فوراً.",
                    ActionCodeCatalog.AdUserUpdateSettings);
            }),

        new DelegateRule("SANAD-AD-005", "ActiveDirectory", FindingSeverity.High,
            [new("FRA_CBE", "FRA-IAM-05", "تأمين حسابات الخدمة"), new("NCA_ECC", "ECC-2-2-3", "حماية حسابات الخدمات")],
            i =>
            {
                var kerberoast = i.Directory.Users.Where(u => u.AccountSecurity.IsEnabled && !u.SamAccountName.Equals("krbtgt", StringComparison.OrdinalIgnoreCase) && u.ServicePrincipalNames.Count > 0).ToArray();
                return kerberoast.Length == 0 ? null : Finding("SANAD-AD-005", "ActiveDirectory", FindingSeverity.High,
                    $"يوجد {kerberoast.Length} حساب مستخدم مسجّل عليه SPN وقابل لهجوم Kerberoasting",
                    "User Accounts Vulnerable to Kerberoasting",
                    "حسابات المستخدمين المرتبطة بـ SPN يمكن سحب هاش التذكرة الخاصة بها وكسرها خارج الشبكة.",
                    new { accounts = kerberoast.Select(u => new { u.SamAccountName, u.ServicePrincipalNames }) },
                    "استبدل حسابات الخدمات بحسابات gMSA مدارة تلقائياً.",
                    null);
            }),

        new DelegateRule("SANAD-AD-006", "ActiveDirectory", FindingSeverity.Critical,
            [new("FRA_CBE", "FRA-CRY-01", "منع التخزين القابل للعكس لكلمات المرور"), new("CIS_IG1", "CIS-5.2", "تخزين آمن لكلمات المرور")],
            i =>
            {
                var rev = i.Directory.Users.Where(u => u.AccountSecurity.ReversibleEncryptionEnabled).ToArray();
                return rev.Length == 0 ? null : Finding("SANAD-AD-006", "ActiveDirectory", FindingSeverity.Critical,
                    $"تخزين كلمة المرور بتشفير قابل للعكس مفعّل على {rev.Length} حساب",
                    "Reversible Password Encryption Enabled",
                    "يعادل تخزين الباسورد كنص صريح يسهل استخراجه فور الوصول للدومين.",
                    new { accounts = rev.Select(u => u.SamAccountName) },
                    "عطّل Reversible Encryption وأعد تعيين كلمة المرور.",
                    ActionCodeCatalog.AdUserResetPassword);
            }),

        new DelegateRule("SANAD-AD-007", "ActiveDirectory", FindingSeverity.Critical,
            [new("FRA_CBE", "FRA-IAM-07", "تدوير مفاتيح الدومين الحرجة"), new("NCA_ECC", "ECC-2-2-3", "إدارة مفاتيح المصادقة")],
            i =>
            {
                var last = i.Directory.DomainPosture.KrbtgtPasswordLastSetUtc;
                if (last.HasValue && (i.EvaluationTimeUtc - last.Value).TotalDays <= 180) return null;
                return Finding("SANAD-AD-007", "ActiveDirectory", FindingSeverity.Critical,
                    "لم يتم تدوير كلمة مرور حساب krbtgt منذ أكثر من 180 يوماً (خطر Golden Ticket)",
                    "Stale krbtgt Account Password (>180 Days)",
                    "بقاء مفتاح krbtgt قديماً يسمح للمهاجم بتزوير تذاكر دخول أبدية (Golden Tickets) لكل موارد الدومين.",
                    new { krbtgtLastSetUtc = last },
                    "قم بتدوير باسورد krbtgt مرتين متتاليتين بفاصل زمني آمن وفق إرشادات مايكروسوفت.",
                    null);
            }),

        new DelegateRule("SANAD-AD-008", "ActiveDirectory", FindingSeverity.High,
            [new("FRA_CBE", "FRA-IAM-03", "سياسة تعقيد وقفل كلمات المرور"), new("NCA_ECC", "ECC-2-2-1", "سياسات كلمات المرور"), new("CIS_IG1", "CIS-5.2", "طول كلمة المرور وقفل التخمين")],
            i =>
            {
                var p = i.Directory.DomainPosture;
                if (p.MinPasswordLength >= 12 && p.AccountLockoutThreshold is > 0 and <= 10) return null;
                return Finding("SANAD-AD-008", "ActiveDirectory", FindingSeverity.High,
                    $"سياسة باسورد الدومين ضعيفة (أقل طول حالياً {p.MinPasswordLength} حرف، حد القفل {p.AccountLockoutThreshold})",
                    "Weak Domain Password or Account Lockout Policy",
                    "غياب القفل الآلي أو قصر الباسورد يجعل هجمات Password Spraying تنجح في دقائق.",
                    new { p.MinPasswordLength, p.AccountLockoutThreshold },
                    "ارفع الحد الأدنى لطول الباسورد إلى 12 حرفاً وفعل قفل الحساب بعد 5 محاولات خاطئة.",
                    null);
            }),

        new DelegateRule("SANAD-AD-009", "ActiveDirectory", FindingSeverity.Critical,
            [new("NCA_ECC", "ECC-2-2-4", "منع التفويض غير المقيد")],
            i =>
            {
                var badUsers = i.Directory.Users.Where(u => u.AccountSecurity.TrustedForUnconstrainedDelegation).Select(u => u.SamAccountName).ToArray();
                var badComps = i.Directory.Computers.Where(c => !c.IsDomainController && c.TrustedForUnconstrainedDelegation).Select(c => c.DnsHostName).ToArray();
                if (badUsers.Length == 0 && badComps.Length == 0) return null;
                return Finding("SANAD-AD-009", "ActiveDirectory", FindingSeverity.Critical,
                    "تفويض Kerberos غير مقيّد (Unconstrained Delegation) مفعّل على أجهزة أو حسابات غير DC",
                    "Unconstrained Kerberos Delegation Enabled",
                    "أي جهاز عليه Unconstrained Delegation يحتفظ بتذاكر المسؤولين في الذاكرة ويسهل سرقتها.",
                    new { users = badUsers, computers = badComps },
                    "ألغِ Unconstrained Delegation واستخدم Constrained Delegation عند الضرورة فقط.",
                    ActionCodeCatalog.AdUserUpdateSettings);
            }),

        new DelegateRule("SANAD-AD-010", "ActiveDirectory", FindingSeverity.High,
            [new("FRA_CBE", "FRA-CHG-01", "حوكمة التغييرات الطارئة"), new("NCA_ECC", "ECC-2-8-1", "رصد التغييرات غير المصرحة")],
            i =>
            {
                var driftedGroups = i.Directory.Groups.Where(g => g.HasExternalDrift && g.IsPrivilegedTierZeroGroup).Select(g => g.SamAccountName).ToArray();
                var driftedAdmins = i.Directory.Users.Where(u => u.HasExternalDrift && u.IsDirectOrShadowAdmin).Select(u => u.SamAccountName).ToArray();
                if (driftedGroups.Length == 0 && driftedAdmins.Length == 0) return null;
                return Finding("SANAD-AD-010", "ActiveDirectory", FindingSeverity.High,
                    "رصد تعديلات خارجية (Drift) على مجموعات أو حسابات إدارية خارج منصة سَنَد",
                    "External Privileged Directory Drift Detected",
                    "التعديلات اليدوية المباشرة على المجموعات الحساسة تتجاوز دورة الموافقات وقد تشير لاختراق.",
                    new { driftedGroups, driftedAdmins },
                    "راجع سجل التغييرات الخارجية واعتمدها أو تراجع عنها فوراً.",
                    null);
            }),

        // --- GPO & WINDOWS HARDENING RULES (5) ---
        new DelegateRule("SANAD-GPO-001", "GroupPolicy", FindingSeverity.Critical,
            [new("FRA_CBE", "FRA-NET-04", "تعطيل البروتوكولات المتقادمة"), new("NCA_ECC", "ECC-2-5-2", "إغلاق الخدمات غير الآمنة"), new("CIS_IG1", "CIS-4.8", "إيقاف الخدمات القديمة")],
            i => !i.Directory.DomainPosture.SmbV1EnabledOnServers ? null : Finding("SANAD-GPO-001", "GroupPolicy", FindingSeverity.Critical,
                "بروتوكول SMBv1 مفعّل على السيرفرات (مسار انتشار رئيسي لفيروسات الفدية)",
                "SMBv1 Protocol Enabled on Domain Servers",
                "ثغرات SMBv1 (مثل EternalBlue) تسمح لبرمجيات الفدية بالانتشار التلقائي بين السيرفرات في ثوانٍ.",
                new { i.Directory.DomainPosture.SmbV1EnabledOnServers },
                "طبّق قالب التحصين الجاهز SANAD-Block-SMBv1 عبر مجموعة Canary.",
                ActionCodeCatalog.GpoCreateFromTemplate)),

        new DelegateRule("SANAD-GPO-002", "GroupPolicy", FindingSeverity.High,
            [new("FRA_CBE", "FRA-IAM-05", "منع بروتوكولات المصادقة الضعيفة"), new("NCA_ECC", "ECC-2-2-3", "تأمين المصادقة الشبكية")],
            i => !i.Directory.DomainPosture.NtlmV1Allowed ? null : Finding("SANAD-GPO-002", "GroupPolicy", FindingSeverity.High,
                "مصادقة NTLMv1 القديمة مسموحة في الدومين",
                "Legacy NTLMv1 Authentication Permitted",
                "هاشات NTLMv1 يسهل كسرها وإعادة توجيهها (NTLM Relay) للسيطرة على السيرفرات.",
                new { i.Directory.DomainPosture.NtlmV1Allowed },
                "طبّق قالب SANAD-Disable-NTLMv1 لإلزام NTLMv2 فقط.",
                ActionCodeCatalog.GpoCreateFromTemplate)),

        new DelegateRule("SANAD-GPO-003", "GroupPolicy", FindingSeverity.High,
            [new("FRA_CBE", "FRA-IAM-04", "توقيع اتصالات الدومين"), new("NCA_ECC", "ECC-2-2-2", "حماية قنوات الهوية")],
            i => i.Directory.DomainPosture.LdapSigningRequired ? null : Finding("SANAD-GPO-003", "GroupPolicy", FindingSeverity.High,
                "توقيع اتصالات LDAP غير مُلزم على الـ Domain Controller",
                "Domain Controller LDAP Signing Not Required",
                "غياب توقيع LDAP يفتح الباب لهجمات LDAP Relay واعتراض استعلامات الصلاحيات.",
                new { i.Directory.DomainPosture.LdapSigningRequired },
                "طبّق قالب SANAD-Enforce-LDAP-Signing.",
                ActionCodeCatalog.GpoCreateFromTemplate)),

        new DelegateRule("SANAD-GPO-004", "GroupPolicy", FindingSeverity.Medium,
            [new("FRA_CBE", "FRA-LOG-01", "تفعيل سجلات التدقيق الأمنية"), new("NCA_ECC", "ECC-2-8-1", "تسجيل الأحداث الأمنية"), new("CIS_IG1", "CIS-8.2", "تفعيل سجلات التدقيق")],
            i => (i.Directory.DomainPosture.PowerShellScriptBlockLoggingEnabled && i.Directory.DomainPosture.EssentialAdvancedAuditPoliciesEnabled) ? null :
                Finding("SANAD-GPO-004", "GroupPolicy", FindingSeverity.Medium,
                    "سجلات التدقيق المتقدمة لويندوز أو تسجيل أوامر PowerShell غير مفعّلة بالكامل",
                    "Incomplete Windows Advanced Audit or PowerShell Logging",
                    "إعدادات ويندوز الافتراضية لا تسجل تفاصيل الهجمات وتعديلات الدومين الحساسة.",
                    new { i.Directory.DomainPosture.PowerShellScriptBlockLoggingEnabled, i.Directory.DomainPosture.EssentialAdvancedAuditPoliciesEnabled },
                    "طبّق قالبي SANAD-Enable-Advanced-Audit و SANAD-Enable-PS-ScriptBlock-Logging.",
                    ActionCodeCatalog.GpoCreateFromTemplate)),

        new DelegateRule("SANAD-GPO-005", "GroupPolicy", FindingSeverity.Medium,
            [new("CIS_IG1", "CIS-4.1", "سلامة تطبيق سياسات الأمان")],
            i =>
            {
                var broken = i.Directory.GroupPolicies.Where(g => !g.HasAuthenticatedUsersReadPermission).Select(g => g.DisplayName).ToArray();
                return broken.Length == 0 ? null : Finding("SANAD-GPO-005", "GroupPolicy", FindingSeverity.Medium,
                    $"يوجد {broken.Length} سياسة GPO تفتقد صلاحية القراءة لـ Authenticated Users وقد تفشل في التطبيق (MS16-072)",
                    "GPO Missing MS16-072 Authenticated Users Read Permission",
                    "إزالة صلاحية القراءة لـ Authenticated Users تمنع أجهزة الويندوز من سحب وتطبيق سياسة الأمان.",
                    new { brokenGpos = broken },
                    "أضف صلاحية قراءة فقط (Read) لـ Authenticated Users دون منح صلاحية Apply.",
                    null);
            }),

        // --- FORTIGATE FIREWALL RULES (4) ---
        new DelegateRule("SANAD-FW-001", "Firewall", FindingSeverity.Critical,
            [new("FRA_CBE", "FRA-NET-01", "منع القواعد المفتوحة بالكامل"), new("NCA_ECC", "ECC-2-5-1", "تقييد قواعد جدار الحماية"), new("CIS_IG1", "CIS-4.4", "إدارة جدار الحماية")],
            i =>
            {
                var anyAny = i.Firewall.Rules.Where(r => r.IsAnyAnyRule).ToArray();
                return anyAny.Length == 0 ? null : Finding("SANAD-FW-001", "Firewall", FindingSeverity.Critical,
                    $"يوجد {anyAny.Length} قاعدة Any-Any مفتوحة بالكامل في جدار الحماية ({i.Firewall.VendorName})",
                    "Permissive Any-Any Firewall Rule Detected",
                    "قواعد Any-Any تلغي دور جدار الحماية وتسمح بمرور أي اتصال خبيث بلا قيود.",
                    new { vendor = i.Firewall.VendorName, rules = anyAny.Select(r => new { r.PolicyId, r.Name }) },
                    "قيّد العناوين والخدمات المسموحة في هذه القواعد أو عطّلها.",
                    null);
            }),

        new DelegateRule("SANAD-FW-002", "Firewall", FindingSeverity.Critical,
            [new("FRA_CBE", "FRA-NET-02", "عزل واجهات إدارة الأجهزة الأمنية"), new("NCA_ECC", "ECC-2-5-4", "حماية واجهات الإدارة"), new("CIS_IG1", "CIS-4.5", "تأمين إدارة الشبكة")],
            i => i.Firewall.WanInterfacesWithManagementExposed.Count == 0 ? null : Finding("SANAD-FW-002", "Firewall", FindingSeverity.Critical,
                "واجهة إدارة الفايروول (HTTPS / SSH) مكشوفة مباشرة على الإنترنت (WAN)",
                "FortiGate Management Interface Exposed on WAN",
                "كشف لوحة إدارة الفايروول للإنترنت يعرّض الشركة لاستغلال فوري لأي ثغرة Zero-Day أو تخمين باسورد.",
                new { exposedInterfaces = i.Firewall.WanInterfacesWithManagementExposed },
                "أغلق الإدارة على منافذ WAN واحصرها داخل شبكة إدارة داخلية أو VPN.",
                null)),

        new DelegateRule("SANAD-FW-003", "Firewall", FindingSeverity.High,
            [new("FRA_CBE", "FRA-NET-03", "فحص التهديدات على حركة الإنترنت"), new("NCA_ECC", "ECC-2-5-1", "تفعيل أنظمة منع الاختراق IPS")],
            i =>
            {
                var uninspected = i.Firewall.Rules.Where(r => r.IsWanToInternalAccept && r.IsMissingUtmInspection).ToArray();
                return uninspected.Length == 0 ? null : Finding("SANAD-FW-003", "Firewall", FindingSeverity.High,
                    $"يوجد {uninspected.Length} قاعدة دخول من الإنترنت بدون تفعيل فحص IPS / Antivirus",
                    "Inbound WAN Firewall Rules Missing UTM/IPS Inspection",
                    "مرور الترافيك من الإنترنت للشبكة الداخلية بلا فحص IPS/AV يسمح بدخول البرمجيات الخبيثة.",
                    new { rules = uninspected.Select(r => new { r.PolicyId, r.Name }) },
                    "فعّل بروفايلات IPS و Antivirus على كل القواعد القادمة من الـ WAN.",
                    null);
            }),

        new DelegateRule("SANAD-FW-004", "Firewall", FindingSeverity.High,
            [new("FRA_CBE", "FRA-VUL-01", "تحديث الأنظمة الأمنية"), new("NCA_ECC", "ECC-2-9-1", "إدارة التحديثات والثغرات"), new("CIS_IG1", "CIS-7.1", "تحديث الأنظمة")],
            i => !i.Firewall.IsFirmwareKnownOutdated ? null : Finding("SANAD-FW-004", "Firewall", FindingSeverity.High,
                $"نظام تشغيل الفايروول FortiOS ({i.Firewall.FirmwareVersion}) قديم ويحتاج تحديثاً أمنياً",
                "Outdated FortiGate Firmware Version",
                "النسخ القديمة من أنظمة الفايروول تحتوي غالباً على ثغرات معروفة يستغلها المهاجمون آلياً.",
                new { i.Firewall.DeviceHostname, i.Firewall.FirmwareVersion },
                "خذ نسخة احتياطية من الإعدادات في الخزنة وحدث الـ Firmware للإصدار الموصى به.",
                null)),

        // --- NETWORK RADAR RULES (3) ---
        new DelegateRule("SANAD-NET-001", "NetworkRadar", FindingSeverity.High,
            [new("FRA_CBE", "FRA-AST-01", "حصر ومراقبة الأصول المتصلة"), new("NCA_ECC", "ECC-1-4-1", "جرد الأصول التقنية"), new("CIS_IG1", "CIS-1.1", "حصر الأجهزة المتصلة بالشبكة")],
            i => i.NetworkRadar.RogueDevicesCount == 0 ? null : Finding("SANAD-NET-001", "NetworkRadar", FindingSeverity.High,
                $"رصد {i.NetworkRadar.RogueDevicesCount} جهاز غريب غير معتمد (Rogue) متصل بشبكة الشركة",
                "Unauthorized Rogue Devices Detected on Network",
                "أي جهاز غير مدار على الشبكة الداخلية قد يكون نقطة اختراق أو لابتوب مصاب ينقل العدوى للسيرفرات.",
                new { rogueAssets = i.NetworkRadar.Assets.Where(a => a.TrustState == NetworkAssetTrustState.RogueUnknown).Select(a => new { a.CurrentIpAddress, a.PrimaryMacAddress, a.ConnectedSwitchHostname, a.ConnectedSwitchPort }) },
                "راجع الأجهزة الغريبة في رادار الشبكة واعزل منفذ السويتش إن لم تكن مصرحة.",
                null)),

        new DelegateRule("SANAD-NET-002", "NetworkRadar", FindingSeverity.Critical,
            [new("NCA_ECC", "ECC-2-8-2", "كشف الهجمات الداخلية النشطة")],
            i => i.NetworkRadar.LlmnrPoisoningAlerts.Count == 0 ? null : Finding("SANAD-NET-002", "NetworkRadar", FindingSeverity.Critical,
                "إنذار اختراق نشط: رصد هجوم تسميم LLMNR (أداة Responder) لسرقة كلمات المرور داخل الشبكة!",
                "Active LLMNR Poisoning / Credential Interception Detected",
                "جهاز داخل الشبكة ينتحل أسماء السيرفرات لسرقة هاشات كلمات مرور الموظفين حالياً.",
                new { alerts = i.NetworkRadar.LlmnrPoisoningAlerts },
                "اعزل الجهاز المهاجم من منفذ السويتش فوراً وطبّق قالب SANAD-Disable-LLMNR-NetBIOS.",
                ActionCodeCatalog.GpoCreateFromTemplate)),

        new DelegateRule("SANAD-NET-003", "NetworkRadar", FindingSeverity.High,
            [new("FRA_CBE", "FRA-NET-05", "تقييد منافذ الإدارة الخطرة"), new("NCA_ECC", "ECC-2-5-2", "تأمين المنافذ الداخلية"), new("CIS_IG1", "CIS-4.8", "إغلاق المنافذ غير الضرورية")],
            i =>
            {
                var exposed = i.NetworkRadar.Assets.Where(a => a.OpenDangerousPorts.Contains(3389) || a.OpenDangerousPorts.Contains(23) || a.OpenDangerousPorts.Contains(21) || a.IsEndOfLifeOperatingSystem).ToArray();
                return exposed.Length == 0 ? null : Finding("SANAD-NET-003", "NetworkRadar", FindingSeverity.High,
                    $"يوجد {exposed.Length} جهاز يكشف منافذ خطرة (RDP 3389 / Telnet / FTP) أو يعمل بنظام انتهى دعمه",
                    "Exposed High-Risk Internal Ports or End-of-Life OS",
                    "فتح RDP وبروتوكولات غير مشفرة داخلياً يسهّل الحركة الجانبية للمخترق بين الأجهزة.",
                    new { assets = exposed.Select(a => new { a.CurrentIpAddress, a.Hostname, a.OpenDangerousPorts, a.IsEndOfLifeOperatingSystem }) },
                    "أغلق المنافذ غير المطلوبة وطبّق قالب SANAD-Enforce-RDP-NLA.",
                    ActionCodeCatalog.GpoCreateFromTemplate);
            }),

        // --- BACKUP GUARDIAN RULES (3) ---
        new DelegateRule("SANAD-BKP-001", "Backup", FindingSeverity.Critical,
            [new("FRA_CBE", "FRA-BKP-01", "انتظام واختبار النسخ الاحتياطي"), new("NCA_ECC", "ECC-2-11-1", "استمرارية النسخ الاحتياطي"), new("CIS_IG1", "CIS-11.2", "نسخ احتياطي آلي منتظم")],
            i => i.Backup.HealthState is BackupJobHealthState.Healthy or BackupJobHealthState.Warning && (i.Backup.HoursSinceLastSuccess ?? 999) <= 24 ? null :
                Finding("SANAD-BKP-001", "Backup", FindingSeverity.Critical,
                    i.Backup.HoursSinceLastSuccess.HasValue
                        ? $"النسخ الاحتياطي متوقف: آخر نسخة ناجحة كانت منذ {(int)(i.Backup.HoursSinceLastSuccess.Value / 24)} أيام ({i.Backup.HoursSinceLastSuccess.Value:F0} ساعة)"
                        : "لا توجد أي نسخة احتياطية ناجحة مسجلة على السيرفر!",
                    "Backup Missing, Failing, or Stale (>24 Hours)",
                    "بدون نسخة احتياطية حديثة وسليمة، أي هجوم فدية سيجبر الشركة على التوقف أو خسارة بياناتها.",
                    new { i.Backup.DetectedPlatform, i.Backup.HealthState, i.Backup.LastSuccessfulBackupUtc, i.Backup.RecentFailuresLast7Days },
                    "افحص خدمة النسخ الاحتياطي فوراً وأعد تشغيل المهمة الفاشلة.",
                    null)),

        new DelegateRule("SANAD-BKP-002", "Backup", FindingSeverity.Critical,
            [new("FRA_CBE", "FRA-BKP-02", "عزل وحماية النسخ الاحتياطية من التشفير"), new("NCA_ECC", "ECC-2-11-2", "حماية النسخ الاحتياطية"), new("CIS_IG1", "CIS-11.4", "عزل بيئة النسخ الاحتياطي")],
            i => (!i.Backup.HostIsolation.IsBackupServerDomainJoined && !i.Backup.HostIsolation.HasWritableSmbBackupShareExposed) ? null :
                Finding("SANAD-BKP-002", "Backup", FindingSeverity.Critical,
                    "سيرفر النسخ الاحتياطي غير معزول (منضم لنفس الدومين أو مفتوح عليه مجلد SMB قابل للكتابة)",
                    "Backup Server Joined to Production AD Domain or Exposing Writable Share",
                    "90% من هجمات الفدية تبدأ بمسح نسخ Veeam/WSB عبر صلاحيات الدومين قبل تشفير السيرفرات.",
                    new { i.Backup.HostIsolation.BackupServerHostname, i.Backup.HostIsolation.IsBackupServerDomainJoined, i.Backup.HostIsolation.HasWritableSmbBackupShareExposed },
                    "افصل سيرفر النسخ الاحتياطي عن الدومين (Workgroup) وأغلق أي مشاركة SMB قابلة للكتابة.",
                    null)),

        new DelegateRule("SANAD-BKP-003", "Backup", FindingSeverity.High,
            [new("FRA_CBE", "FRA-BKP-03", "وجود نسخة احتياطية غير قابلة للمسح"), new("NCA_ECC", "ECC-2-11-2", "نسخ احتياطية معزولة"), new("CIS_IG1", "CIS-11.4", "نسخة معزولة Offline/Immutable")],
            i => (i.Backup.HostIsolation.HasOfflineOrImmutableCopy && !i.Backup.HasAbnormalSizeAnomaly) ? null :
                Finding("SANAD-BKP-003", "Backup", FindingSeverity.High,
                    !i.Backup.HostIsolation.HasOfflineOrImmutableCopy
                        ? "لا توجد نسخة احتياطية معزولة (Offline / Immutable) محمية من المسح"
                        : $"تغيّر شاذ في حجم النسخ الاحتياطي بنسبة {i.Backup.SizeDeltaPercentage}%",
                    "Missing Immutable/Offline Backup Copy or Backup Volume Anomaly",
                    "النسخة غير القابلة للمسح هي خط الدفاع الأخير المضمون لاستعادة الشركة بعد الكارثة.",
                    new { i.Backup.HostIsolation.HasOfflineOrImmutableCopy, i.Backup.HasAbnormalSizeAnomaly, i.Backup.SizeDeltaPercentage },
                    "فعّل خاصية Immutability (Object Lock) أو احتفظ بنسخة معزولة عن الشبكة.",
                    null)),

        // --- WINDOWS SERVER FILE SHARING, DNS/DHCP, OS HEALTH & LIVE CVE RULES (8) ---
        new DelegateRule("SANAD-FS-001", "FileSharing", FindingSeverity.Critical,
            [new("FRA_CBE", "FRA-DAT-01", "تقييد صلاحيات مشاركة الملفات الحساسة"), new("NCA_ECC", "ECC-2-6-1", "حماية البيانات المخزنة والمشاركات"), new("CIS_IG1", "CIS-3.3", "حصر صلاحيات الوصول للبيانات")],
            i =>
            {
                var openShares = i.ServerHealth?.FileShares.Where(s => !s.IsAdministrativeHiddenShare && s.EveryoneHasWriteOrFullControl).ToArray() ?? [];
                return openShares.Length == 0 ? null : Finding("SANAD-FS-001", "FileSharing", FindingSeverity.Critical,
                    $"يوجد {openShares.Length} مجلد مشاركة ملفات (File Share) مفتوح بصلاحية الكتابة/التحكم الكامل لـ Everyone!",
                    "SMB File Shares Writable by Everyone",
                    "إصابة جهاز موظف واحد بفيروس الفدية ستؤدي فوراً لتشفير كافة ملفات الشركة المشتركة على هذه المجلدات.",
                    new { shares = openShares.Select(s => new { s.ServerHostname, s.ShareName, s.LocalFolderPath }) },
                    "استبدل صلاحية Everyone بمجموعات أقسام محددة (Security Groups) وفعل مبدأ أقل الصلاحيات.",
                    null);
            }),

        new DelegateRule("SANAD-FS-002", "FileSharing", FindingSeverity.High,
            [new("FRA_CBE", "FRA-DAT-02", "تشفير وعزل مشاركات الإدارات الحساسة"), new("NCA_ECC", "ECC-2-6-2", "تشفير نقل البيانات الداخلية")],
            i =>
            {
                var exposedSensitive = i.ServerHealth?.FileShares.Where(s =>
                    !s.IsAdministrativeHiddenShare &&
                    s.ContainsSensitiveFinanceOrHrKeywords &&
                    (!s.SmbEncryptionRequired || !s.AccessBasedEnumerationEnabled || s.EveryoneHasReadAccess)).ToArray() ?? [];
                return exposedSensitive.Length == 0 ? null : Finding("SANAD-FS-002", "FileSharing", FindingSeverity.High,
                    $"يوجد {exposedSensitive.Length} شير ملفات حساس (حسابات/موارد بشرية) غير مشفر بـ SMB Encryption أو مكشوف الرؤية لغير المختصين",
                    "Sensitive Finance/HR File Shares Missing SMB Encryption or Access-Based Enumeration",
                    "غياب SMB Encryption و Access-Based Enumeration يسمح باستعراض أو اعتراض الملفات المالية والإدارية على الشبكة.",
                    new { shares = exposedSensitive.Select(s => new { s.ServerHostname, s.ShareName, s.SmbEncryptionRequired, s.AccessBasedEnumerationEnabled }) },
                    "فعّل EncryptData و Access-Based Enumeration على مجلدات الأقسام الحساسة.",
                    null);
            }),

        new DelegateRule("SANAD-FS-003", "FileSharing", FindingSeverity.High,
            [new("FRA_CBE", "FRA-NET-06", "توقيع حركة ملفات الشبكة"), new("NCA_ECC", "ECC-2-5-3", "منع هجمات الاعتراض الداخلي")],
            i =>
            {
                var unsignedHosts = i.ServerHealth?.ServerHosts.Where(h => !h.SmbServerSigningRequired).Select(h => h.ServerHostname).ToArray() ?? [];
                return unsignedHosts.Length == 0 ? null : Finding("SANAD-FS-003", "FileSharing", FindingSeverity.High,
                    $"توقيع اتصالات مشاركة الملفات (SMB Signing) غير مُلزم على {unsignedHosts.Length} سيرفر",
                    "Windows Server SMB Signing Not Required",
                    "غياب SMB Signing يمكّن المهاجم داخل الشبكة من تنفيذ هجوم SMB Relay والوصول للسيرفرات بصلاحيات الغير.",
                    new { servers = unsignedHosts },
                    "فعّل RequireSecuritySignature على كافة سيرفرات الملفات عبر GPO.",
                    ActionCodeCatalog.GpoCreateFromTemplate);
            }),

        new DelegateRule("SANAD-DNS-001", "ServerHealth", FindingSeverity.Critical,
            [new("FRA_CBE", "FRA-NET-07", "تأمين خدمات أسماء النطاقات الداخلية"), new("NCA_ECC", "ECC-2-5-2", "تأمين خدمات الشبكة الأساسية")],
            i =>
            {
                var dns = i.ServerHealth?.DnsAndDhcp;
                if (dns is null || (!dns.AllowUnsecureDynamicDnsUpdates && !dns.AllowDnsZoneTransferToAnyServer)) return null;
                return Finding("SANAD-DNS-001", "ServerHealth", FindingSeverity.Critical,
                    "إعدادات سيرفر الـ DNS خطرة (تسمح بتحديث سجلات بدون مصادقة أو نقل Zone Transfer لأي جهاز)",
                    "Insecure Dynamic DNS Updates or Open DNS Zone Transfer Enabled",
                    "يستطيع أي جهاز على الشبكة تزوير عنوان سيرفر الحسابات أو سحب خريطة كافة أسماء أجهزة الشركة.",
                    new { dns.AllowUnsecureDynamicDnsUpdates, dns.AllowDnsZoneTransferToAnyServer },
                    "اضبط Dynamic Updates على Secure Only وامنع Zone Transfers إلا لسيرفرات DNS المحددة.",
                    null);
            }),

        new DelegateRule("SANAD-DHCP-001", "ServerHealth", FindingSeverity.Critical,
            [new("NCA_ECC", "ECC-2-5-3", "حماية توزيع العناوين ومنع الانتحال"), new("CIS_IG1", "CIS-1.2", "التعامل مع الأجهزة والخدمات غير المصرحة")],
            i =>
            {
                var dhcp = i.ServerHealth?.DnsAndDhcp;
                if (dhcp is null || (!dhcp.RogueDhcpServerDetectedOnLan && dhcp.LowestDhcpScopeFreePercentage >= 10.0)) return null;
                return Finding("SANAD-DHCP-001", "ServerHealth", FindingSeverity.Critical,
                    dhcp.RogueDhcpServerDetectedOnLan
                        ? "رصد سيرفر DHCP غريب غير مصرح على الشبكة يوزع إعدادات إنترنت مزورة!"
                        : $"وشك نفاد عناوين IP في الـ DHCP (المتبقي {dhcp.LowestDhcpScopeFreePercentage:F1}% فقط)",
                    "Rogue DHCP Server Detected or Critical DHCP Scope Exhaustion",
                    "سيرفر DHCP الغريب يحوّل ترافيك الموظفين لجهاز مخترق أو يعطّل اتصال الشركة بالكامل.",
                    new { dhcp.RogueDhcpServerDetectedOnLan, dhcp.LowestDhcpScopeFreePercentage },
                    "فعّل DHCP Snooping على السويتشات وراجع سعة نطاق العناوين.",
                    null);
            }),

        new DelegateRule("SANAD-SRV-001", "ServerHealth", FindingSeverity.Critical,
            [new("FRA_CBE", "FRA-MAL-01", "الحماية الفورية ضد البرمجيات الخبيثة"), new("NCA_ECC", "ECC-2-3-1", "حماية الخوادم من الفيروسات"), new("CIS_IG1", "CIS-10.1", "تفعيل مكافح البرمجيات الخبيثة")],
            i =>
            {
                var unprotected = i.ServerHealth?.ServerHosts.Where(h => !h.AntivirusRealTimeProtectionEnabled || !h.AntivirusTamperProtectionEnabled || h.AntivirusSignatureAgeDays > 7).ToArray() ?? [];
                return unprotected.Length == 0 ? null : Finding("SANAD-SRV-001", "ServerHealth", FindingSeverity.Critical,
                    $"الحماية الفورية أو حماية منع التعطيل (Tamper Protection) لمكافح الفيروسات معطلة/قديمة على {unprotected.Length} سيرفر",
                    "Server Antivirus Real-Time or Tamper Protection Disabled or Outdated",
                    "أول خطوة يفعلها مخترق الفدية هي إيقاف مكافح الفيروسات إذا لم يكن محمياً بـ Tamper Protection.",
                    new { servers = unprotected.Select(h => new { h.ServerHostname, h.AntivirusRealTimeProtectionEnabled, h.AntivirusTamperProtectionEnabled, h.AntivirusSignatureAgeDays }) },
                    "فعّل Real-Time Protection و Tamper Protection وحدّث قاعدة التواقيع فوراً.",
                    null);
            }),

        new DelegateRule("SANAD-SRV-002", "ServerHealth", FindingSeverity.Critical,
            [new("FRA_CBE", "FRA-OPS-02", "تأمين خدمات التشغيل واستمرارية السيرفرات"), new("NCA_ECC", "ECC-1-5-3", "منع استخدام حسابات الدومين في الخدمات")],
            i =>
            {
                var badHosts = i.ServerHealth?.ServerHosts.Where(h => h.ServicesRunningAsDomainAdmin.Count > 0 || h.LowestVolumeFreeSpacePercentage < 10.0).ToArray() ?? [];
                return badHosts.Length == 0 ? null : Finding("SANAD-SRV-002", "ServerHealth", FindingSeverity.Critical,
                    $"رصد خدمات ويندوز تعمل بحساب Domain Admin أو انخفاض خطير في مساحة القرص (<10%) على {badHosts.Length} سيرفر",
                    "Services Running as Domain Admin or Critical Server Disk Exhaustion",
                    "تشغيل خدمة بحساب Domain Admin يحفظ كلمة سر المسؤول في ذاكرة السيرفر، وامتلاء القرص يوقف قاعدة بيانات الدومين.",
                    new { servers = badHosts.Select(h => new { h.ServerHostname, h.ServicesRunningAsDomainAdmin, h.LowestVolumeFreeSpacePercentage }) },
                    "انقل الخدمات للعمل بحسابات gMSA وفرّغ مساحة آمنة على أقراص النظام.",
                    null);
            }),

        new DelegateRule("SANAD-CVE-001", "LiveVulnerabilityFeed", FindingSeverity.Critical,
            [new("FRA_CBE", "FRA-VUL-02", "سد الثغرات المستغلة عالمياً بشكل عاجل"), new("NCA_ECC", "ECC-2-9-2", "معالجة الثغرات الحرجة CISA KEV"), new("CIS_IG1", "CIS-7.2", "تطبيق التحديثات الأمنية الحرجة")],
            i =>
            {
                var hits = LiveVulnerabilityFeedMatcher.MatchAssetsAgainstFeed(i.Firewall, i.ServerHealth, i.CustomLiveCveFeed);
                return hits.Count == 0 ? null : Finding("SANAD-CVE-001", "LiveVulnerabilityFeed", FindingSeverity.Critical,
                    $"رصد {hits.Count} ثغرة عالمية حرجة (CISA KEV / CVE) تصيب إصدارات السيرفرات أو الفايروول الحالية!",
                    "Known Exploited Vulnerabilities (CISA KEV / Critical CVEs) Affecting Installed Builds",
                    "هذه الثغرات معلنة ولها أدوات اختراق جاهزة تُستخدم فعلياً حالياً في هجمات الفدية حول العالم.",
                    new { matchedCves = hits },
                    $"قم بالتحديث العاجل إلى الإصدارات المرقعة: {string.Join(" ، ", hits.Select(h => $"{h.AffectedAssetName} -> {h.FixedVersion}"))}.",
                    null);
            })
    ];

    private static AssessmentFindingDto Finding(
        string ruleId,
        string category,
        FindingSeverity severity,
        string titleAr,
        string titleEn,
        string whyAr,
        object rawEvidence,
        string remediationAr,
        string? actionCode)
    {
        var mappings = Catalog.FirstOrDefault(r => r.RuleId == ruleId)?.ComplianceMappings ?? [];
        return new AssessmentFindingDto(
            ruleId,
            category,
            severity,
            titleAr,
            titleEn,
            whyAr,
            JsonSerializer.Serialize(rawEvidence),
            remediationAr,
            actionCode,
            mappings);
    }

    private sealed class DelegateRule(
        string ruleId,
        string domainCategory,
        FindingSeverity severity,
        IReadOnlyList<ComplianceControlRefDto> mappings,
        Func<FullSiteDiagnosticInput, AssessmentFindingDto?> evaluator) : IDeterministicSecurityRule
    {
        public string RuleId => ruleId;
        public string DomainCategory => domainCategory;
        public FindingSeverity Severity => severity;
        public IReadOnlyList<ComplianceControlRefDto> ComplianceMappings => mappings;
        public AssessmentFindingDto? Evaluate(FullSiteDiagnosticInput input) => evaluator(input);
    }
}

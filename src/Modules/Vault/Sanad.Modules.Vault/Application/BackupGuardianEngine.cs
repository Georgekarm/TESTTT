using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Vault.Contracts;

namespace Sanad.Modules.Vault.Application;

/// <summary>
/// Backup Guardian Engine (MASTER_BLUEPRINT Section 9):
/// Evaluates Windows Event Log records from Windows Server Backup and Veeam Backup & Replication,
/// detects >24h staleness, >40% abnormal backup size jumps/drops, and audits backup server ransomware isolation.
/// </summary>
public static class BackupGuardianEngine
{
    // Official Windows Server Backup (Microsoft-Windows-Backup) Operational Event IDs
    private static readonly HashSet<int> WsbSuccessEventIds = [4, 14];
    private static readonly HashSet<int> WsbFailureEventIds = [5, 8, 9, 19, 517, 518, 521, 561];

    // Veeam Backup & Replication job session Event IDs (190 = Backup job finished)
    private const int VeeamJobCompletedEventId = 190;

    public static BackupGuardianStatusDto EvaluateBackupPosture(
        TenantId tenantId,
        SiteId siteId,
        IReadOnlyList<RawBackupEventRecord> events,
        BackupHostIsolationAuditDto hostIsolation,
        DateTimeOffset utcNow)
    {
        ArgumentNullException.ThrowIfNull(events);
        ArgumentNullException.ThrowIfNull(hostIsolation);

        var hasWsb = events.Any(e => e.LogChannelName.Contains("Windows-Backup", StringComparison.OrdinalIgnoreCase));
        var hasVeeam = events.Any(e => e.LogChannelName.Contains("Veeam", StringComparison.OrdinalIgnoreCase));

        var platform = (hasVeeam, hasWsb) switch
        {
            (true, true) => "Both",
            (true, false) => "Veeam",
            (false, true) => "WindowsServerBackup",
            _ => "None"
        };

        DateTimeOffset? lastSuccessUtc = null;
        var failures7d = 0;
        var cutoff7d = utcNow.AddDays(-7);
        var successfulSizes = new List<(DateTimeOffset Time, long Bytes)>();

        foreach (var ev in events.OrderBy(e => e.TimeCreatedUtc))
        {
            var isSuccess = false;
            var isFailure = false;

            if (ev.LogChannelName.Contains("Windows-Backup", StringComparison.OrdinalIgnoreCase))
            {
                if (WsbSuccessEventIds.Contains(ev.EventId)) isSuccess = true;
                else if (WsbFailureEventIds.Contains(ev.EventId)) isFailure = true;
            }
            else if (ev.LogChannelName.Contains("Veeam", StringComparison.OrdinalIgnoreCase) && ev.EventId == VeeamJobCompletedEventId)
            {
                if (ev.MessageText.Contains("Failed", StringComparison.OrdinalIgnoreCase) ||
                    ev.MessageText.Contains("Error", StringComparison.OrdinalIgnoreCase))
                {
                    isFailure = true;
                }
                else if (ev.MessageText.Contains("Success", StringComparison.OrdinalIgnoreCase) ||
                         ev.MessageText.Contains("Warning", StringComparison.OrdinalIgnoreCase))
                {
                    isSuccess = true;
                }
            }

            if (isSuccess)
            {
                if (!lastSuccessUtc.HasValue || ev.TimeCreatedUtc > lastSuccessUtc.Value)
                {
                    lastSuccessUtc = ev.TimeCreatedUtc;
                }

                if (ev.TransferredBytes is > 0)
                {
                    successfulSizes.Add((ev.TimeCreatedUtc, ev.TransferredBytes.Value));
                }
            }
            else if (isFailure && ev.TimeCreatedUtc >= cutoff7d)
            {
                failures7d++;
            }
        }

        double? hoursSinceSuccess = lastSuccessUtc.HasValue
            ? Math.Max(0, (utcNow - lastSuccessUtc.Value).TotalHours)
            : null;

        // Detect >40% sudden size jump/drop compared to rolling average of previous successful backups
        var hasSizeAnomaly = false;
        double? sizeDeltaPct = null;
        if (successfulSizes.Count >= 2)
        {
            var latestBytes = successfulSizes[^1].Bytes;
            var baselineAvg = successfulSizes.Take(successfulSizes.Count - 1).Average(x => (double)x.Bytes);
            if (baselineAvg > 0)
            {
                sizeDeltaPct = Math.Round(((latestBytes - baselineAvg) / baselineAvg) * 100.0, 1);
                hasSizeAnomaly = Math.Abs(sizeDeltaPct.Value) >= 40.0;
            }
        }

        var findingsAr = new List<string>();
        BackupJobHealthState healthState;

        if (!lastSuccessUtc.HasValue)
        {
            healthState = platform == "None" ? BackupJobHealthState.NoBackupDetected : BackupJobHealthState.Failed;
            findingsAr.Add("لم يتم رصد أي نسخة احتياطية ناجحة على السيرفر.");
        }
        else if (hoursSinceSuccess > 24.0)
        {
            healthState = BackupJobHealthState.StaleOver24Hours;
            findingsAr.Add($"مرّ أكثر من {hoursSinceSuccess.Value:F0} ساعة بدون نسخ احتياطي ناجح (الحد الأقصى 24 ساعة).");
        }
        else if (failures7d > 0 || hasSizeAnomaly)
        {
            healthState = BackupJobHealthState.Warning;
        }
        else
        {
            healthState = BackupJobHealthState.Healthy;
        }

        if (failures7d > 0)
        {
            findingsAr.Add($"تم رصد {failures7d} عملية نسخ احتياطي فاشلة خلال آخر 7 أيام.");
        }

        if (hasSizeAnomaly && sizeDeltaPct.HasValue)
        {
            findingsAr.Add($"تغيّر شاذ في حجم النسخة الاحتياطية بنسبة {sizeDeltaPct.Value}% (مؤشر محتمل لتشفير ملفات أو حذف جماعي).");
        }

        if (hostIsolation.IsBackupServerDomainJoined)
        {
            findingsAr.Add("خطر حرج: سيرفر النسخ الاحتياطي منضم لنفس الـ Active Directory؛ اختراق الدومين سيمكّن المهاجم من مسح النسخ الاحتياطية.");
        }

        if (hostIsolation.HasWritableSmbBackupShareExposed)
        {
            findingsAr.Add("خطر حرج: مجلد النسخ الاحتياطي مفتوح كـ SMB Share قابل للكتابة على الشبكة ومعرّض للتشفير المباشر.");
        }

        if (hostIsolation.IsRdpPortExposed)
        {
            findingsAr.Add("تحذير: منفذ RDP (3389) مفتوح على سيرفر النسخ الاحتياطي.");
        }

        if (!hostIsolation.HasOfflineOrImmutableCopy)
        {
            findingsAr.Add("لا توجد نسخة احتياطية معزولة (Offline / Immutable Object Lock) محمية من المسح.");
        }

        return new BackupGuardianStatusDto(
            tenantId,
            siteId,
            platform,
            healthState,
            lastSuccessUtc,
            hoursSinceSuccess,
            failures7d,
            hasSizeAnomaly,
            sizeDeltaPct,
            hostIsolation,
            findingsAr);
    }
}

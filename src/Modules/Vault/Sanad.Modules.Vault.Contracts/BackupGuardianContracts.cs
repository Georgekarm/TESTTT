using Sanad.BuildingBlocks.SharedKernel;

namespace Sanad.Modules.Vault.Contracts;

public enum BackupJobHealthState
{
    Healthy = 1,
    Warning = 2,
    Failed = 3,
    StaleOver24Hours = 4,
    NoBackupDetected = 5
}

public sealed record RawBackupEventRecord(
    string LogChannelName, // "Microsoft-Windows-Backup" or "Veeam Backup"
    int EventId,
    DateTimeOffset TimeCreatedUtc,
    string MessageText,
    long? TransferredBytes = null);

public sealed record BackupHostIsolationAuditDto(
    string BackupServerHostname,
    bool IsBackupServerDomainJoined,
    bool IsRdpPortExposed,
    bool HasWritableSmbBackupShareExposed,
    bool HasOfflineOrImmutableCopy);

public sealed record BackupGuardianStatusDto(
    TenantId TenantId,
    SiteId SiteId,
    string DetectedPlatform, // "Veeam", "WindowsServerBackup", "Both", or "None"
    BackupJobHealthState HealthState,
    DateTimeOffset? LastSuccessfulBackupUtc,
    double? HoursSinceLastSuccess,
    int RecentFailuresLast7Days,
    bool HasAbnormalSizeAnomaly,
    double? SizeDeltaPercentage,
    BackupHostIsolationAuditDto HostIsolation,
    IReadOnlyList<string> RiskFindingsAr);

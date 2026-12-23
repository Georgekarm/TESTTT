using Sanad.BuildingBlocks.SharedKernel;

namespace Sanad.Modules.Firewall.Contracts;

public enum ConfigDiffChangeKind
{
    Unchanged = 0,
    Added = 1,
    Removed = 2
}

public sealed record FirewallRuleDto(
    int PolicyId,
    string Name,
    IReadOnlyList<string> SourceInterfaces,
    IReadOnlyList<string> DestinationInterfaces,
    IReadOnlyList<string> SourceAddresses,
    IReadOnlyList<string> DestinationAddresses,
    IReadOnlyList<string> Services,
    string Action, // "accept" or "deny"
    bool IsEnabled,
    string LogTrafficMode, // "all", "utm", "disable"
    bool HasAntivirusProfile,
    bool HasIpsProfile,
    bool HasWebFilterProfile,
    string? Comments,
    bool IsAnyAnyRule,
    bool IsWanToInternalAccept,
    bool IsMissingUtmInspection,
    bool IsLoggingDisabledOnAccept);

public sealed record FirewallRuleFilterQuery(
    string? SearchText = null,
    string? SourceInterface = null,
    string? DestinationInterface = null,
    string? Action = null,
    string? ServiceKeyword = null,
    bool? OnlyEnabled = null,
    bool? OnlyRiskyRules = null,
    bool? OnlyAnyAny = null,
    bool? OnlyMissingUtm = null);

public sealed record FirewallConfigBackupSummaryDto(
    Guid BackupId,
    TenantId TenantId,
    SiteId SiteId,
    string DeviceHostname,
    string FirmwareVersion,
    string ConfigSha256Hex,
    string VaultObjectKey,
    int AddedLinesSincePrevious,
    int RemovedLinesSincePrevious,
    DateTimeOffset CapturedAtUtc);

public sealed record VisualConfigDiffLineDto(
    int LineNumber,
    ConfigDiffChangeKind ChangeKind,
    string SanitizedLineText);

public sealed record FortiGateSyslogEventDto(
    DateTimeOffset EventTimeUtc,
    string DeviceName,
    string LogType,      // "traffic", "utm", "event"
    string SubType,      // "forward", "ips", "virus", "vpn", "system"
    string SeverityLevel,// "emergency", "alert", "critical", "error", "warning", "notice", "information"
    string Action,       // "accept", "deny", "dropped", "blocked", "login-failed", "cfg-change"
    string? SourceIp,
    string? DestinationIp,
    int? DestinationPort,
    string? Protocol,
    string? Username,
    int? PolicyId,
    string Message,
    bool IsSecurityRelevant);

public sealed record FortiGateLogFilterQuery(
    string? SearchText = null,
    string? LogType = null,
    string? SubType = null,
    string? MinSeverity = null,
    string? Action = null,
    string? SourceIp = null,
    string? DestinationIp = null,
    int? DestinationPort = null,
    string? Username = null,
    DateTimeOffset? FromUtc = null,
    DateTimeOffset? ToUtc = null,
    bool OnlySecurityRelevant = false);

public sealed record FirewallPostureSnapshotDto(
    TenantId TenantId,
    SiteId SiteId,
    string VendorName,
    string DeviceHostname,
    string SerialNumber,
    string FirmwareVersion,
    bool IsFirmwareKnownOutdated,
    IReadOnlyList<string> WanInterfacesWithManagementExposed,
    int AdminAccountsCount,
    bool HasDefaultAdminPortExposed,
    IReadOnlyList<FirewallRuleDto> Rules,
    IReadOnlyList<FortiGateSyslogEventDto> SecurityEvents);

public interface IFirewallAdapter
{
    string VendorName { get; }
    IReadOnlyList<FirewallRuleDto> FilterRules(IEnumerable<FirewallRuleDto> rules, FirewallRuleFilterQuery filter);
    IReadOnlyList<VisualConfigDiffLineDto> ComputeRedactedVisualDiff(string previousRawConfig, string currentRawConfig);
}

namespace Sanad.Modules.Directory.Contracts;

/// <summary>
/// SMB File Sharing posture per Windows Server share (detects Everyone Full Control/Write ransomware exposure,
/// unencrypted sensitive shares, missing Access-Based Enumeration, and exposed administrative shares).
/// </summary>
public sealed record SmbFileShareAuditDto(
    string ServerHostname,
    string ShareName,
    string LocalFolderPath,
    bool IsAdministrativeHiddenShare, // C$, ADMIN$, IPC$
    bool EveryoneHasReadAccess,
    bool EveryoneHasWriteOrFullControl,
    bool AuthenticatedUsersHasWriteAll,
    bool SmbEncryptionRequired,
    bool AccessBasedEnumerationEnabled,
    bool ContainsSensitiveFinanceOrHrKeywords);

/// <summary>
/// Windows DNS & DHCP Server security and availability posture.
/// </summary>
public sealed record DnsAndDhcpServerPostureDto(
    bool AllowUnsecureDynamicDnsUpdates,
    bool AllowDnsZoneTransferToAnyServer,
    bool DnsSecOrCacheLockingEnabled,
    double LowestDhcpScopeFreePercentage,
    bool RogueDhcpServerDetectedOnLan,
    bool DhcpDnsDynamicUpdateCredentialsConfigured);

/// <summary>
/// Full Windows Server OS, Antivirus/EDR, Privileged Service Account, Patching, and Storage health.
/// </summary>
public sealed record WindowsServerHostHealthDto(
    string ServerHostname,
    string OsVersionName,
    string OsBuildNumber, // e.g. "20348.2849" for CVE matching
    bool AntivirusRealTimeProtectionEnabled,
    bool AntivirusTamperProtectionEnabled,
    int AntivirusSignatureAgeDays,
    bool SmbServerSigningRequired,
    int UnexpectedLocalAdministratorsCount,
    IReadOnlyList<string> ServicesRunningAsDomainAdmin,
    int MissingCriticalSecurityUpdatesCount,
    int PendingRebootDays,
    double LowestVolumeFreeSpacePercentage);

/// <summary>
/// Extended full-server posture attached to a Site for comprehensive Windows Server auditing beyond AD & GPO.
/// </summary>
public sealed record ServerInfrastructureHealthSnapshotDto(
    IReadOnlyList<SmbFileShareAuditDto> FileShares,
    DnsAndDhcpServerPostureDto DnsAndDhcp,
    IReadOnlyList<WindowsServerHostHealthDto> ServerHosts);

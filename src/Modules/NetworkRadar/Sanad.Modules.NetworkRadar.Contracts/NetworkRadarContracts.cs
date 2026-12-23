using Sanad.BuildingBlocks.SharedKernel;

namespace Sanad.Modules.NetworkRadar.Contracts;

public enum NetworkAssetCategory
{
    Unknown = 0,
    Server = 1,
    Workstation = 2,
    Printer = 3,
    CameraOrIoT = 4,
    NetworkDevice = 5,
    Mobile = 6
}

public enum NetworkAssetTrustState
{
    ManagedDomainJoined = 1,
    KnownApprovedUnmanaged = 2,
    RogueUnknown = 3
}

public sealed record DhcpLeaseObservation(
    string IpAddress,
    string MacAddress,
    string? ClientHostname,
    DateTimeOffset ObservedAtUtc);

public sealed record ArpNeighborObservation(
    string IpAddress,
    string MacAddress,
    string? VlanOrInterface);

public sealed record SnmpSwitchPortObservation(
    string MacAddress,
    string SwitchHostname,
    string SwitchPortName,
    int? VlanId);

public sealed record BroadcastServiceObservation(
    string IpAddress,
    string MacAddress,
    string Protocol, // "mDNS", "NetBIOS", "LLMNR", "SSDP"
    string AdvertisedOrQueriedName,
    bool IsUnauthenticatedNameResponse);

public sealed record ActiveExposureProbeObservation(
    string IpAddress,
    IReadOnlyList<int> OpenTcpPorts,
    bool SmbV1Negotiated,
    bool HasUnencryptedHttpAdminPanel,
    string? BannerHint,
    bool IsEndOfLifeOperatingSystem);

public sealed record AdJoinedComputerHint(
    Guid AdObjectGuid,
    string DnsHostName,
    string OperatingSystem,
    bool IsServerOs,
    bool IsEndOfLifeOs);

public sealed record NetworkAssetSummaryDto(
    Guid AssetId,
    string PrimaryMacAddress,
    bool IsRandomizedMobileMac,
    string VendorName,
    string CurrentIpAddress,
    IReadOnlyList<string> HistoricalIpAddresses,
    string? Hostname,
    Guid? AdComputerObjectGuid,
    NetworkAssetCategory Category,
    NetworkAssetTrustState TrustState,
    string? ConnectedSwitchHostname,
    string? ConnectedSwitchPort,
    int? VlanId,
    IReadOnlyList<int> OpenDangerousPorts,
    bool SmbV1Exposed,
    bool HasUnencryptedHttpAdminPanel,
    bool IsEndOfLifeOperatingSystem,
    IReadOnlyList<string> DiscoverySources,
    DateTimeOffset LastSeenUtc);

public sealed record LlmnrPoisoningAlertDto(
    string AttackerIpAddress,
    string AttackerMacAddress,
    IReadOnlyList<string> SpoofedTargetNames,
    string? ConnectedSwitchHostname,
    string? ConnectedSwitchPort);

public sealed record NetworkRadarFilterQuery(
    string? SearchText = null,
    NetworkAssetCategory? Category = null,
    NetworkAssetTrustState? TrustState = null,
    string? SubnetPrefix = null,
    string? ConnectedSwitch = null,
    int? ExposedPort = null,
    bool? OnlySmbV1Exposed = null,
    bool? OnlyRiskyAssets = null);

public sealed record NetworkRadarSnapshotDto(
    TenantId TenantId,
    SiteId SiteId,
    IReadOnlyList<NetworkAssetSummaryDto> Assets,
    IReadOnlyList<LlmnrPoisoningAlertDto> LlmnrPoisoningAlerts,
    int RogueDevicesCount,
    int ExposedDangerousPortsAssetCount,
    DateTimeOffset CapturedAtUtc);

using Sanad.BuildingBlocks.SharedKernel;

namespace Sanad.Modules.Directory.Contracts;

/// <summary>
/// Windows Server Active Directory UserAccountControl bitmask flags (MS-ADTS 2.2.16).
/// </summary>
[Flags]
public enum AdUserAccountControlOptions
{
    None = 0,
    Script = 0x0001,
    AccountDisabled = 0x0002,
    HomedirRequired = 0x0008,
    Lockout = 0x0010,
    PasswordNotRequired = 0x0020,
    PasswordCantChange = 0x0040,
    EncryptedTextPasswordAllowed = 0x0080, // Reversible encryption risk!
    NormalAccount = 0x0200,
    DontExpirePassword = 0x10000,
    SmartcardRequired = 0x40000,
    TrustedForDelegation = 0x80000,        // Unconstrained delegation risk!
    NotDelegated = 0x100000,               // Protects sensitive admins from delegation
    UseDesKeyOnly = 0x200000,              // Weak DES crypto risk!
    DontRequirePreauth = 0x400000,         // AS-REP Roasting risk!
    PasswordExpired = 0x800000
}

public enum AdGroupScope
{
    DomainLocal = 1,
    Global = 2,
    Universal = 3
}

public enum AdGroupCategory
{
    Distribution = 1,
    Security = 2
}

public sealed record AdUserGeneralSettingsDto(
    string DisplayName,
    string GivenName,
    string Surname,
    string? Initials,
    string? Description,
    string? Office,
    string? TelephoneNumber,
    string? Email,
    string? WebPageUrl);

public sealed record AdUserOrganizationSettingsDto(
    string? JobTitle,
    string? Department,
    string? Company,
    string? ManagerDistinguishedName,
    string? EmployeeId);

public sealed record AdUserAccountSecuritySettingsDto(
    bool IsEnabled,
    bool IsLockedOut,
    bool MustChangePasswordAtNextLogon,
    bool UserCannotChangePassword,
    bool PasswordNeverExpires,
    bool PasswordNotRequiredFlagSet,
    bool ReversibleEncryptionEnabled,
    bool SmartCardRequired,
    bool TrustedForUnconstrainedDelegation,
    bool AccountNotDelegated,
    bool UseDesKeyOnly,
    bool KerberosPreAuthNotRequired,
    DateTimeOffset? AccountExpiresUtc,
    IReadOnlyList<string> AllowedLogonWorkstations,
    string? WeeklyLogonHoursHex21Bytes);

public sealed record AdUserProfileAndRemoteSettingsDto(
    string? ProfilePath,
    string? LogonScript,
    string? HomeDirectory,
    string? HomeDriveLetter,
    bool AllowRdpRemoteAccess);

public sealed record AdUserSummaryDto(
    Guid ObjectGuid,
    string SamAccountName,
    string UserPrincipalName,
    string DistinguishedName,
    string ParentOuDn,
    long UsnChanged,
    AdUserGeneralSettingsDto General,
    AdUserOrganizationSettingsDto Organization,
    AdUserAccountSecuritySettingsDto AccountSecurity,
    AdUserProfileAndRemoteSettingsDto ProfileAndRemote,
    DateTimeOffset? LastLogonUtc,
    DateTimeOffset? PasswordLastSetUtc,
    int BadPasswordCount,
    IReadOnlyList<string> ServicePrincipalNames,
    IReadOnlyList<Guid> DirectGroupGuids,
    bool IsDirectOrShadowAdmin,
    IReadOnlyList<string> PrivilegedAccessPaths,
    bool HasExternalDrift);

public sealed record AdGroupSummaryDto(
    Guid ObjectGuid,
    string SamAccountName,
    string DisplayName,
    string DistinguishedName,
    string? Description,
    AdGroupScope Scope,
    AdGroupCategory Category,
    string? ManagedByDn,
    long UsnChanged,
    bool IsPrivilegedTierZeroGroup,
    IReadOnlyList<Guid> DirectMemberObjectGuids,
    bool HasExternalDrift);

public sealed record AdOuSummaryDto(
    Guid ObjectGuid,
    string Name,
    string DistinguishedName,
    string? Description,
    bool ProtectedFromAccidentalDeletion,
    long UsnChanged,
    bool HasExternalDrift);

public sealed record AdComputerSummaryDto(
    Guid ObjectGuid,
    string SamAccountName,
    string DnsHostName,
    string DistinguishedName,
    string OperatingSystem,
    string? OperatingSystemVersion,
    bool IsEnabled,
    bool IsDomainController,
    bool TrustedForUnconstrainedDelegation,
    DateTimeOffset? LastLogonUtc,
    long UsnChanged);

public sealed record AdDomainSecurityPostureDto(
    string DomainFqdn,
    string DcDnsHostName,
    Guid DcInvocationId,
    long HighestCommittedUsn,
    int MinPasswordLength,
    int PasswordHistoryCount,
    int AccountLockoutThreshold,
    DateTimeOffset? KrbtgtPasswordLastSetUtc,
    bool SmbV1EnabledOnServers,
    bool NtlmV1Allowed,
    bool LdapSigningRequired,
    bool PowerShellScriptBlockLoggingEnabled,
    bool EssentialAdvancedAuditPoliciesEnabled);

public enum GpoPolicyScope
{
    Computer = 1,
    User = 2
}

public sealed record GpoSettingItemDto(
    string CategoryPath,
    string SettingNameEn,
    string SettingNameAr,
    GpoPolicyScope Scope,
    string State,
    string ConfiguredValue,
    string? RegistryOrPolicyKeyPath,
    IReadOnlyList<string> SecurityTags);

public sealed record GpoLinkDto(
    string TargetOuDn,
    bool IsLinkEnabled,
    bool IsEnforced,
    int LinkOrder);

public sealed record GpoSummaryDto(
    Guid GpoGuid,
    string DisplayName,
    int VersionNumber,
    DateTimeOffset WhenChangedUtc,
    bool IsSanadManaged,
    bool IsCanaryStage,
    bool HasAuthenticatedUsersReadPermission,
    IReadOnlyList<string> SecurityFilterPrincipals,
    IReadOnlyList<GpoLinkDto> Links,
    IReadOnlyList<GpoSettingItemDto> Settings,
    bool HasExternalDrift);

public sealed record DirectoryPostureSnapshotDto(
    TenantId TenantId,
    SiteId SiteId,
    AdDomainSecurityPostureDto DomainPosture,
    IReadOnlyList<AdOuSummaryDto> OrganizationalUnits,
    IReadOnlyList<AdUserSummaryDto> Users,
    IReadOnlyList<AdGroupSummaryDto> Groups,
    IReadOnlyList<AdComputerSummaryDto> Computers,
    IReadOnlyList<GpoSummaryDto> GroupPolicies);

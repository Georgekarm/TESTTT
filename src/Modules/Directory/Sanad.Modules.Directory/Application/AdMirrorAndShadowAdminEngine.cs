using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Directory.Contracts;

namespace Sanad.Modules.Directory.Application;

public sealed record SyncCursorState(
    Guid DcInvocationId,
    long LastCommittedUsn,
    IReadOnlySet<Guid> KnownLiveObjectGuids);

public sealed record DirectorySyncReport(
    bool RequiresFullResync,
    Guid NewDcInvocationId,
    long NewCommittedUsn,
    int UpsertedUsers,
    int UpsertedGroups,
    int UpsertedOus,
    IReadOnlyList<Guid> DeletedObjectGuids,
    IReadOnlyList<string> DetectedDriftSummaries,
    IReadOnlyList<string> CriticalSecurityDriftAlerts);

public sealed record AdUserSearchFilter(
    string? SearchText = null,
    string? ParentOuDn = null,
    string? Department = null,
    bool? OnlyEnabled = null,
    bool? OnlyLockedOut = null,
    bool? OnlyShadowOrDirectAdmins = null,
    bool? OnlyPasswordNeverExpires = null,
    bool? OnlyKerberoastableSpn = null,
    bool? OnlyWithExternalDrift = null,
    int? InactiveDaysThreshold = null);

/// <summary>
/// Core Active Directory intelligence engine:
/// - Decodes/encodes all Windows Server userAccountControl & groupType bitmasks
/// - Resolves multi-hop nested Shadow Admin privilege paths (cycle-safe BFS)
/// - Processes USN Delta Sync with DC invocationId failover detection & External Drift flagging
/// - Executes injection-safe, rich user/group filtering
/// </summary>
public static class AdMirrorAndShadowAdminEngine
{
    private static readonly HashSet<string> TierZeroGroupNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Domain Admins",
        "Enterprise Admins",
        "Schema Admins",
        "Administrators",
        "Account Operators",
        "Server Operators",
        "Backup Operators",
        "Print Operators",
        "Group Policy Creator Owners",
        "DnsAdmins"
    };

    public static bool IsTierZeroPrivilegedGroup(string samAccountNameOrCn) =>
        !string.IsNullOrWhiteSpace(samAccountNameOrCn) &&
        TierZeroGroupNames.Contains(samAccountNameOrCn.Trim());

    public static AdUserAccountSecuritySettingsDto DecodeUserAccountControl(
        int rawUac,
        bool isLockedOutAttribute,
        long pwdLastSetFileTime,
        DateTimeOffset? accountExpiresUtc,
        string? rawUserWorkstationsCsv,
        byte[]? logonHours21Bytes)
    {
        var flags = (AdUserAccountControlOptions)rawUac;
        var workstations = string.IsNullOrWhiteSpace(rawUserWorkstationsCsv)
            ? Array.Empty<string>()
            : rawUserWorkstationsCsv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        var logonHoursHex = logonHours21Bytes is { Length: 21 }
            ? Convert.ToHexStringLower(logonHours21Bytes)
            : null;

        return new AdUserAccountSecuritySettingsDto(
            IsEnabled: !flags.HasFlag(AdUserAccountControlOptions.AccountDisabled),
            IsLockedOut: isLockedOutAttribute || flags.HasFlag(AdUserAccountControlOptions.Lockout),
            MustChangePasswordAtNextLogon: pwdLastSetFileTime == 0,
            UserCannotChangePassword: flags.HasFlag(AdUserAccountControlOptions.PasswordCantChange),
            PasswordNeverExpires: flags.HasFlag(AdUserAccountControlOptions.DontExpirePassword),
            PasswordNotRequiredFlagSet: flags.HasFlag(AdUserAccountControlOptions.PasswordNotRequired),
            ReversibleEncryptionEnabled: flags.HasFlag(AdUserAccountControlOptions.EncryptedTextPasswordAllowed),
            SmartCardRequired: flags.HasFlag(AdUserAccountControlOptions.SmartcardRequired),
            TrustedForUnconstrainedDelegation: flags.HasFlag(AdUserAccountControlOptions.TrustedForDelegation),
            AccountNotDelegated: flags.HasFlag(AdUserAccountControlOptions.NotDelegated),
            UseDesKeyOnly: flags.HasFlag(AdUserAccountControlOptions.UseDesKeyOnly),
            KerberosPreAuthNotRequired: flags.HasFlag(AdUserAccountControlOptions.DontRequirePreauth),
            AccountExpiresUtc: accountExpiresUtc,
            AllowedLogonWorkstations: workstations,
            WeeklyLogonHoursHex21Bytes: logonHoursHex);
    }

    public static int EncodeUserAccountControl(AdUserAccountSecuritySettingsDto settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var flags = AdUserAccountControlOptions.NormalAccount;

        if (!settings.IsEnabled) flags |= AdUserAccountControlOptions.AccountDisabled;
        if (settings.UserCannotChangePassword) flags |= AdUserAccountControlOptions.PasswordCantChange;
        if (settings.PasswordNeverExpires) flags |= AdUserAccountControlOptions.DontExpirePassword;
        if (settings.PasswordNotRequiredFlagSet) flags |= AdUserAccountControlOptions.PasswordNotRequired;
        if (settings.ReversibleEncryptionEnabled) flags |= AdUserAccountControlOptions.EncryptedTextPasswordAllowed;
        if (settings.SmartCardRequired) flags |= AdUserAccountControlOptions.SmartcardRequired;
        if (settings.TrustedForUnconstrainedDelegation) flags |= AdUserAccountControlOptions.TrustedForDelegation;
        if (settings.AccountNotDelegated) flags |= AdUserAccountControlOptions.NotDelegated;
        if (settings.UseDesKeyOnly) flags |= AdUserAccountControlOptions.UseDesKeyOnly;
        if (settings.KerberosPreAuthNotRequired) flags |= AdUserAccountControlOptions.DontRequirePreauth;

        return (int)flags;
    }

    public static int EncodeGroupTypeBitmask(AdGroupScope scope, AdGroupCategory category)
    {
        var mask = scope switch
        {
            AdGroupScope.Global => 0x00000002,
            AdGroupScope.DomainLocal => 0x00000004,
            AdGroupScope.Universal => 0x00000008,
            _ => 0x00000002
        };

        if (category == AdGroupCategory.Security)
        {
            mask |= unchecked((int)0x80000000);
        }

        return mask;
    }

    /// <summary>
    /// Cycle-safe Breadth-First Search resolving direct and nested Shadow Admin paths for all users.
    /// Example path: "karim.adel -> IT-Helpdesk -> Server-Maintenance -> Domain Admins"
    /// </summary>
    public static IReadOnlyDictionary<Guid, IReadOnlyList<string>> ResolvePrivilegedShadowPaths(
        IReadOnlyList<AdUserSummaryDto> users,
        IReadOnlyList<AdGroupSummaryDto> groups)
    {
        ArgumentNullException.ThrowIfNull(users);
        ArgumentNullException.ThrowIfNull(groups);

        var groupByGuid = groups.ToDictionary(g => g.ObjectGuid);
        // Build reverse adjacency: memberGuid -> parent groups containing memberGuid
        var parentGroupsOfMember = new Dictionary<Guid, List<AdGroupSummaryDto>>();
        foreach (var group in groups)
        {
            foreach (var memberGuid in group.DirectMemberObjectGuids)
            {
                if (!parentGroupsOfMember.TryGetValue(memberGuid, out var list))
                {
                    list = [];
                    parentGroupsOfMember[memberGuid] = list;
                }

                list.Add(group);
            }
        }

        var result = new Dictionary<Guid, IReadOnlyList<string>>();

        foreach (var user in users)
        {
            var discoveredPaths = new List<string>();
            var queue = new Queue<(Guid CurrentGroupGuid, List<string> Chain)>();
            var visitedGroups = new HashSet<Guid>();

            var initialGroups = new HashSet<Guid>(user.DirectGroupGuids);
            if (parentGroupsOfMember.TryGetValue(user.ObjectGuid, out var reverseParents))
            {
                foreach (var pg in reverseParents)
                {
                    initialGroups.Add(pg.ObjectGuid);
                }
            }

            foreach (var directGroupGuid in initialGroups)
            {
                if (!groupByGuid.TryGetValue(directGroupGuid, out var directGroup))
                {
                    continue;
                }

                if (visitedGroups.Add(directGroupGuid))
                {
                    queue.Enqueue((directGroupGuid, [user.SamAccountName, directGroup.SamAccountName]));
                }
            }

            while (queue.Count > 0)
            {
                var (currentGuid, chain) = queue.Dequeue();
                var currentGroup = groupByGuid[currentGuid];

                if (currentGroup.IsPrivilegedTierZeroGroup || IsTierZeroPrivilegedGroup(currentGroup.SamAccountName))
                {
                    discoveredPaths.Add(string.Join(" -> ", chain));
                }

                if (!parentGroupsOfMember.TryGetValue(currentGuid, out var parentGroups))
                {
                    continue;
                }

                foreach (var parent in parentGroups)
                {
                    if (visitedGroups.Add(parent.ObjectGuid))
                    {
                        var nextChain = new List<string>(chain) { parent.SamAccountName };
                        queue.Enqueue((parent.ObjectGuid, nextChain));
                    }
                }
            }

            result[user.ObjectGuid] = discoveredPaths;
        }

        return result;
    }

    /// <summary>
    /// Evaluates incoming USN Delta Sync (MASTER_BLUEPRINT Section 7.1):
    /// - Detects DC invocationId change -> forces Full Resync
    /// - Reconciles live GUIDs -> identifies deleted objects without Deleted Objects container permissions
    /// - Tags changes not matching Sanad-executed object+USN pairs as External Drift
    /// </summary>
    public static DirectorySyncReport EvaluateDeltaSyncAndDrift(
        SyncCursorState? previousCursor,
        Guid incomingDcInvocationId,
        long incomingHighestCommittedUsn,
        IReadOnlyList<AdOuSummaryDto> changedOus,
        IReadOnlyList<AdUserSummaryDto> changedUsers,
        IReadOnlyList<AdGroupSummaryDto> changedGroups,
        IReadOnlySet<Guid>? fullReconciliationLiveGuids,
        IReadOnlyDictionary<Guid, long> sanadAuthoredObjectUsns)
    {
        ArgumentNullException.ThrowIfNull(changedOus);
        ArgumentNullException.ThrowIfNull(changedUsers);
        ArgumentNullException.ThrowIfNull(changedGroups);
        ArgumentNullException.ThrowIfNull(sanadAuthoredObjectUsns);

        if (previousCursor is not null &&
            (previousCursor.DcInvocationId != incomingDcInvocationId ||
             incomingHighestCommittedUsn < previousCursor.LastCommittedUsn))
        {
            return new DirectorySyncReport(
                RequiresFullResync: true,
                NewDcInvocationId: incomingDcInvocationId,
                NewCommittedUsn: 0,
                UpsertedUsers: 0,
                UpsertedGroups: 0,
                UpsertedOus: 0,
                DeletedObjectGuids: [],
                DetectedDriftSummaries: ["DC invocationId changed or USN rolled back; triggering Full Resync."],
                CriticalSecurityDriftAlerts: []);
        }

        var drifts = new List<string>();
        var criticalAlerts = new List<string>();

        foreach (var user in changedUsers)
        {
            if (previousCursor is not null && user.UsnChanged > previousCursor.LastCommittedUsn &&
                (!sanadAuthoredObjectUsns.TryGetValue(user.ObjectGuid, out var authoredUsn) || authoredUsn != user.UsnChanged))
            {
                drifts.Add($"External AD User drift: '{user.SamAccountName}' modified outside Sanad (USN {user.UsnChanged}).");
                if (user.IsDirectOrShadowAdmin || user.AccountSecurity.KerberosPreAuthNotRequired || user.AccountSecurity.ReversibleEncryptionEnabled)
                {
                    criticalAlerts.Add($"CRITICAL DRIFT: High-risk or administrative user '{user.SamAccountName}' modified outside Sanad!");
                }
            }
        }

        foreach (var group in changedGroups)
        {
            if (previousCursor is not null && group.UsnChanged > previousCursor.LastCommittedUsn &&
                (!sanadAuthoredObjectUsns.TryGetValue(group.ObjectGuid, out var authoredUsn) || authoredUsn != group.UsnChanged))
            {
                drifts.Add($"External AD Group drift: '{group.SamAccountName}' modified outside Sanad (USN {group.UsnChanged}).");
                if (group.IsPrivilegedTierZeroGroup || IsTierZeroPrivilegedGroup(group.SamAccountName))
                {
                    criticalAlerts.Add($"CRITICAL DRIFT: Privileged Tier-0 group '{group.SamAccountName}' membership/attributes changed outside Sanad!");
                }
            }
        }

        foreach (var ou in changedOus)
        {
            if (previousCursor is not null && ou.UsnChanged > previousCursor.LastCommittedUsn &&
                (!sanadAuthoredObjectUsns.TryGetValue(ou.ObjectGuid, out var authoredUsn) || authoredUsn != ou.UsnChanged))
            {
                drifts.Add($"External AD OU drift: '{ou.DistinguishedName}' modified outside Sanad (USN {ou.UsnChanged}).");
            }
        }

        var deletedGuids = new List<Guid>();
        if (previousCursor is not null && fullReconciliationLiveGuids is not null)
        {
            foreach (var oldGuid in previousCursor.KnownLiveObjectGuids)
            {
                if (!fullReconciliationLiveGuids.Contains(oldGuid))
                {
                    deletedGuids.Add(oldGuid);
                }
            }
        }

        return new DirectorySyncReport(
            RequiresFullResync: false,
            NewDcInvocationId: incomingDcInvocationId,
            NewCommittedUsn: incomingHighestCommittedUsn,
            UpsertedUsers: changedUsers.Count,
            UpsertedGroups: changedGroups.Count,
            UpsertedOus: changedOus.Count,
            DeletedObjectGuids: deletedGuids,
            DetectedDriftSummaries: drifts,
            CriticalSecurityDriftAlerts: criticalAlerts);
    }

    public static IReadOnlyList<AdUserSummaryDto> FilterUsers(
        IEnumerable<AdUserSummaryDto> sourceUsers,
        AdUserSearchFilter filter,
        DateTimeOffset utcNow)
    {
        ArgumentNullException.ThrowIfNull(sourceUsers);
        ArgumentNullException.ThrowIfNull(filter);

        var query = sourceUsers;

        if (!string.IsNullOrWhiteSpace(filter.ParentOuDn))
        {
            var targetOu = filter.ParentOuDn.Trim();
            query = query.Where(u => SecurityInputSanitizer.IsWithinDelegatedOuScope(u.DistinguishedName, targetOu));
        }

        if (!string.IsNullOrWhiteSpace(filter.Department))
        {
            var dept = filter.Department.Trim();
            query = query.Where(u => string.Equals(u.Organization.Department, dept, StringComparison.OrdinalIgnoreCase));
        }

        if (filter.OnlyEnabled.HasValue)
        {
            query = query.Where(u => u.AccountSecurity.IsEnabled == filter.OnlyEnabled.Value);
        }

        if (filter.OnlyLockedOut == true)
        {
            query = query.Where(u => u.AccountSecurity.IsLockedOut);
        }

        if (filter.OnlyShadowOrDirectAdmins == true)
        {
            query = query.Where(u => u.IsDirectOrShadowAdmin || u.PrivilegedAccessPaths.Count > 0);
        }

        if (filter.OnlyPasswordNeverExpires == true)
        {
            query = query.Where(u => u.AccountSecurity.PasswordNeverExpires);
        }

        if (filter.OnlyKerberoastableSpn == true)
        {
            query = query.Where(u => u.ServicePrincipalNames.Count > 0);
        }

        if (filter.OnlyWithExternalDrift == true)
        {
            query = query.Where(u => u.HasExternalDrift);
        }

        if (filter.InactiveDaysThreshold is > 0)
        {
            var cutoff = utcNow.AddDays(-filter.InactiveDaysThreshold.Value);
            query = query.Where(u => !u.LastLogonUtc.HasValue || u.LastLogonUtc.Value < cutoff);
        }

        if (!string.IsNullOrWhiteSpace(filter.SearchText))
        {
            var needle = filter.SearchText.Trim();
            query = query.Where(u =>
                u.SamAccountName.Contains(needle, StringComparison.OrdinalIgnoreCase) ||
                u.UserPrincipalName.Contains(needle, StringComparison.OrdinalIgnoreCase) ||
                u.General.DisplayName.Contains(needle, StringComparison.OrdinalIgnoreCase) ||
                (u.General.Email?.Contains(needle, StringComparison.OrdinalIgnoreCase) ?? false) ||
                (u.Organization.JobTitle?.Contains(needle, StringComparison.OrdinalIgnoreCase) ?? false) ||
                (u.Organization.Department?.Contains(needle, StringComparison.OrdinalIgnoreCase) ?? false));
        }

        return query.OrderBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase).ToArray();
    }
}

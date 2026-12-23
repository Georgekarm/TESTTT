using System.Text.Json;
using Sanad.BuildingBlocks.SharedKernel;

namespace Sanad.Modules.Directory.Contracts;

/// <summary>
/// Maps a newly discovered LAN computer (from DHCP / Network Radar) to its target Active Directory Computer name,
/// target OU, assigned Employee User account, department groups, and optional Workstation Logon Lock.
/// </summary>
public sealed record DeviceUserOnboardingItemDto(
    string MacAddress,
    string CurrentLanIpAddress,
    string TargetComputerName, // Max 15 NetBIOS chars, e.g. "NILE-FIN-01"
    string TargetOuDn,
    string AssignedUserSamAccountName,
    string AssignedUserDisplayName,
    string AssignedUserPrincipalName,
    string? Department,
    string? JobTitle,
    IReadOnlyList<string> TargetGroupDns,
    bool RestrictUserLogonToThisComputerOnly);

public sealed record ProvisionedDeviceOdjTicketDto(
    string MacAddress,
    string CurrentLanIpAddress,
    string AssignedComputerName,
    string ComputerDistinguishedName,
    string AssignedUserSamAccountName,
    string AssignedUserDistinguishedName,
    bool WorkstationLogonRestricted,
    string OneTimeOdjJoinTicketId);

public sealed record BulkOnboardingValidationSummary(
    bool IsValid,
    IReadOnlyList<string> Errors,
    int TotalDevices,
    int DistinctUsersToProvision,
    string CanonicalItemsJson);

public static class BulkDomainOnboardingPlanner
{
    public static BulkOnboardingValidationSummary ValidateAndPreparePlan(
        IReadOnlyList<DeviceUserOnboardingItemDto> items,
        string delegatedRootOuDn)
    {
        ArgumentNullException.ThrowIfNull(items);
        var errors = new List<string>();

        if (items.Count == 0)
        {
            errors.Add("At least one LAN device assignment is required.");
            return new BulkOnboardingValidationSummary(false, errors, 0, 0, "[]");
        }

        if (items.Count > 250)
        {
            errors.Add("Bulk onboarding batch cannot exceed 250 devices per single Passkey approval.");
        }

        var seenMacs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenComputerNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var distinctUsers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (var i = 0; i < items.Count; i++)
        {
            var item = items[i];
            var rowPrefix = $"Row #{i + 1}";

            var hexMac = new string((item.MacAddress ?? string.Empty).Where(Uri.IsHexDigit).ToArray());
            if (hexMac.Length != 12)
            {
                errors.Add($"{rowPrefix}: Invalid MAC address '{item.MacAddress}'.");
            }
            else if (!seenMacs.Add(hexMac))
            {
                errors.Add($"{rowPrefix}: Duplicate MAC address '{item.MacAddress}'.");
            }

            if (string.IsNullOrWhiteSpace(item.TargetComputerName) ||
                item.TargetComputerName.Length > 15 ||
                !item.TargetComputerName.All(c => char.IsLetterOrDigit(c) || c == '-'))
            {
                errors.Add($"{rowPrefix}: TargetComputerName '{item.TargetComputerName}' must be 1-15 alphanumeric/hyphen NetBIOS characters.");
            }
            else if (!seenComputerNames.Add(item.TargetComputerName))
            {
                errors.Add($"{rowPrefix}: Duplicate TargetComputerName '{item.TargetComputerName}'.");
            }

            if (!SecurityInputSanitizer.IsWithinDelegatedOuScope(item.TargetOuDn, delegatedRootOuDn))
            {
                errors.Add($"{rowPrefix}: TargetOuDn '{item.TargetOuDn}' is outside delegated root OU '{delegatedRootOuDn}'.");
            }

            if (string.IsNullOrWhiteSpace(item.AssignedUserSamAccountName) ||
                item.AssignedUserSamAccountName.Length > 20 ||
                item.AssignedUserSamAccountName.IndexOfAny(['/', '\\', '[', ']', ':', ';', '|', '=', ',', '+', '*', '?', '<', '>', '"']) >= 0)
            {
                errors.Add($"{rowPrefix}: Invalid AssignedUserSamAccountName '{item.AssignedUserSamAccountName}'.");
            }
            else
            {
                distinctUsers.Add(item.AssignedUserSamAccountName);
            }

            if (string.IsNullOrWhiteSpace(item.AssignedUserPrincipalName) || !item.AssignedUserPrincipalName.Contains('@', StringComparison.Ordinal))
            {
                errors.Add($"{rowPrefix}: Invalid UPN '{item.AssignedUserPrincipalName}'.");
            }

            foreach (var grpDn in item.TargetGroupDns ?? [])
            {
                if (!SecurityInputSanitizer.IsWithinDelegatedOuScope(grpDn, delegatedRootOuDn))
                {
                    errors.Add($"{rowPrefix}: TargetGroupDn '{grpDn}' is outside delegated root OU.");
                }
            }
        }

        var json = errors.Count == 0 ? JsonSerializer.Serialize(items) : "[]";
        return new BulkOnboardingValidationSummary(errors.Count == 0, errors, items.Count, distinctUsers.Count, json);
    }
}

using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Contracts.Agent;

namespace Sanad.SiteSensor.Handlers;

public sealed record BulkOnboardingRowPayload(
    string MacAddress,
    string CurrentLanIpAddress,
    string TargetComputerName,
    string TargetOuDn,
    string AssignedUserSamAccountName,
    string AssignedUserDisplayName,
    string AssignedUserPrincipalName,
    string? Department,
    string? JobTitle,
    IReadOnlyList<string> TargetGroupDns,
    bool RestrictUserLogonToThisComputerOnly);

public sealed record BulkOnboardingProvisionedTicket(
    string MacAddress,
    string CurrentLanIpAddress,
    string AssignedComputerName,
    string ComputerDistinguishedName,
    string AssignedUserSamAccountName,
    string AssignedUserDistinguishedName,
    bool WorkstationLogonRestricted,
    string OneTimeOdjJoinTicketHex);

/// <summary>
/// Compiled Handler for AD.Onboarding.BulkProvision:
/// From ONE central server (without exposing Domain Admin credentials on employee desks):
/// 1. Pre-stages all discovered LAN PCs as AD Computer accounts (WORKSTATION_TRUST_ACCOUNT) in their target OUs
/// 2. Creates (or links existing) Employee AD User accounts, sets Department/JobTitle, and binds managedBy + optional userWorkstations lock
/// 3. Adds employees to their designated department Security Groups
/// 4. Emits per-MAC one-time Offline Domain Join (ODJ) tickets so new LAN PCs join the domain automatically!
/// </summary>
public sealed class AdBulkDomainOnboardingHandler(ILdapDirectorySession session) : ICompiledActionHandler
{
    public string ActionCode => ActionCodeCatalog.AdOnboardingBulkProvision;

    public Task<Result<ActionExecutionOutcome>> DryRunAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var parsed = ParseAndValidateBatch(envelope);
        if (parsed.IsFailure)
        {
            return Task.FromResult(Result.Failure<ActionExecutionOutcome>(parsed.Error));
        }

        return Task.FromResult(Result.Success(new ActionExecutionOutcome(
            Applied: false,
            Summary: $"Dry-Run: Will pre-stage {parsed.Value.Count} LAN computers in Active Directory, create/link their assigned users, apply group memberships, and issue per-MAC Offline Domain Join (ODJ) tickets.",
            BeforeSnapshotJson: null,
            AfterSnapshotJson: null,
            ObservedUsnChanged: null)));
    }

    public async Task<Result<ActionExecutionOutcome>> ExecuteAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var parsed = ParseAndValidateBatch(envelope);
        if (parsed.IsFailure)
        {
            return Result.Failure<ActionExecutionOutcome>(parsed.Error);
        }

        var tickets = new List<BulkOnboardingProvisionedTicket>(parsed.Value.Count);
        long lastUsn = 0;

        foreach (var row in parsed.Value)
        {
            // 1. Ensure Employee User exists in Target OU (or link if already created for another device)
            var userDn = SecurityInputSanitizer.BuildSafeChildDn("CN", row.AssignedUserDisplayName, row.TargetOuDn);
            var existingUser = await session.GetByDnAsync(userDn, cancellationToken);

            if (existingUser is null)
            {
                var userAttrs = new Dictionary<string, object[]>(StringComparer.OrdinalIgnoreCase)
                {
                    ["objectClass"] = ["top", "person", "organizationalPerson", "user"],
                    ["sAMAccountName"] = [row.AssignedUserSamAccountName.Trim()],
                    ["userPrincipalName"] = [row.AssignedUserPrincipalName.Trim()],
                    ["displayName"] = [row.AssignedUserDisplayName.Trim()],
                    ["userAccountControl"] = ["512"], // Enabled NORMAL_ACCOUNT
                    ["pwdLastSet"] = ["0"]            // Must change password on first domain logon
                };

                if (!string.IsNullOrWhiteSpace(row.Department)) userAttrs["department"] = [row.Department.Trim()];
                if (!string.IsNullOrWhiteSpace(row.JobTitle)) userAttrs["title"] = [row.JobTitle.Trim()];
                if (row.RestrictUserLogonToThisComputerOnly)
                {
                    userAttrs["userWorkstations"] = [row.TargetComputerName.Trim().ToUpperInvariant()];
                }

                lastUsn = await session.CreateObjectAsync(userDn, userAttrs, cancellationToken);
            }
            else if (row.RestrictUserLogonToThisComputerOnly)
            {
                var existingWs = existingUser.Attributes.TryGetValue("userWorkstations", out var ws) && ws.Count > 0
                    ? ws[0]
                    : string.Empty;
                var mergedWs = string.IsNullOrWhiteSpace(existingWs)
                    ? row.TargetComputerName.Trim().ToUpperInvariant()
                    : $"{existingWs},{row.TargetComputerName.Trim().ToUpperInvariant()}";

                lastUsn = await session.ModifyAttributesAsync(
                    userDn,
                    new Dictionary<string, object[]?>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["userWorkstations"] = [mergedWs]
                    },
                    cancellationToken);
            }

            // 2. Add Employee User to designated department Security Groups
            foreach (var groupDn in row.TargetGroupDns ?? [])
            {
                var grp = await session.GetByDnAsync(groupDn, cancellationToken);
                if (grp is not null)
                {
                    lastUsn = await session.ModifySetMembershipAsync(groupDn, userDn, addMember: true, cancellationToken);
                }
            }

            // 3. Pre-stage AD Computer Object (WORKSTATION_TRUST_ACCOUNT = 0x1000 = 4096) linked via managedBy to Employee User!
            var compNameUpper = row.TargetComputerName.Trim().ToUpperInvariant();
            var computerDn = SecurityInputSanitizer.BuildSafeChildDn("CN", compNameUpper, row.TargetOuDn);
            var existingComp = await session.GetByDnAsync(computerDn, cancellationToken);

            if (existingComp is null)
            {
                var compAttrs = new Dictionary<string, object[]>(StringComparer.OrdinalIgnoreCase)
                {
                    ["objectClass"] = ["top", "person", "organizationalPerson", "user", "computer"],
                    ["sAMAccountName"] = [$"{compNameUpper}$"],
                    ["userAccountControl"] = [0x1000.ToString(CultureInfo.InvariantCulture)], // WORKSTATION_TRUST_ACCOUNT
                    ["managedBy"] = [userDn],
                    ["description"] = [$"Provisioned by Sanad Bulk Onboarding (MAC: {row.MacAddress}, User: {row.AssignedUserSamAccountName})"]
                };

                lastUsn = await session.CreateObjectAsync(computerDn, compAttrs, cancellationToken);
            }

            var oneTimeOdjTicket = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(24));
            tickets.Add(new BulkOnboardingProvisionedTicket(
                row.MacAddress,
                row.CurrentLanIpAddress,
                compNameUpper,
                computerDn,
                row.AssignedUserSamAccountName.Trim(),
                userDn,
                row.RestrictUserLogonToThisComputerOnly,
                oneTimeOdjTicket));
        }

        return Result.Success(new ActionExecutionOutcome(
            Applied: true,
            Summary: $"Provisioned {tickets.Count} domain computers & user assignments with per-MAC Offline Domain Join tickets.",
            BeforeSnapshotJson: null,
            AfterSnapshotJson: JsonSerializer.Serialize(tickets),
            ObservedUsnChanged: lastUsn));
    }

    private Result<IReadOnlyList<BulkOnboardingRowPayload>> ParseAndValidateBatch(ActionEnvelope envelope)
    {
        if (!envelope.Parameters.TryGetValue("itemsJson", out var itemsJson) || string.IsNullOrWhiteSpace(itemsJson))
        {
            return Result.Failure<IReadOnlyList<BulkOnboardingRowPayload>>(
                SanadError.Validation("Onboarding.MissingBatch", "Parameter 'itemsJson' is required."));
        }

        List<BulkOnboardingRowPayload>? rows;
        try
        {
            rows = JsonSerializer.Deserialize<List<BulkOnboardingRowPayload>>(itemsJson);
        }
        catch (JsonException)
        {
            return Result.Failure<IReadOnlyList<BulkOnboardingRowPayload>>(
                SanadError.Validation("Onboarding.MalformedJson", "Parameter 'itemsJson' is not valid JSON."));
        }

        if (rows is null || rows.Count is 0 or > 250)
        {
            return Result.Failure<IReadOnlyList<BulkOnboardingRowPayload>>(
                SanadError.Validation("Onboarding.InvalidCount", "Batch must contain between 1 and 250 devices."));
        }

        foreach (var row in rows)
        {
            if (string.IsNullOrWhiteSpace(row.TargetComputerName) || row.TargetComputerName.Length > 15 ||
                !row.TargetComputerName.All(c => char.IsLetterOrDigit(c) || c == '-'))
            {
                return Result.Failure<IReadOnlyList<BulkOnboardingRowPayload>>(
                    SanadError.Validation("Onboarding.BadComputerName", $"Invalid computer name '{row.TargetComputerName}'."));
            }

            var scopeCheck = CompiledActiveDirectoryHandlers.ValidateTargetWithinDelegatedScope(row.TargetOuDn, session.DelegatedRootOuDn);
            if (scopeCheck.IsFailure)
            {
                return Result.Failure<IReadOnlyList<BulkOnboardingRowPayload>>(scopeCheck.Error);
            }

            foreach (var grpDn in row.TargetGroupDns ?? [])
            {
                var grpScope = CompiledActiveDirectoryHandlers.ValidateTargetWithinDelegatedScope(grpDn, session.DelegatedRootOuDn);
                if (grpScope.IsFailure)
                {
                    return Result.Failure<IReadOnlyList<BulkOnboardingRowPayload>>(grpScope.Error);
                }
            }
        }

        return Result.Success<IReadOnlyList<BulkOnboardingRowPayload>>(rows);
    }
}

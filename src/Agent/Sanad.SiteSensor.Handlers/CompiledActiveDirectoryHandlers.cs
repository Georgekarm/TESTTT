using System.Globalization;
using System.Text;
using System.Text.Json;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Contracts.Agent;

namespace Sanad.SiteSensor.Handlers;

/// <summary>
/// Production compiled AD ActionCode handlers (MASTER_BLUEPRINT Section 7.3 — Zero Raw Shell).
/// Covers full OU lifecycle, rich Windows Server User settings, password/unlock, Offboarding with rollback snapshot,
/// and Group lifecycle + membership management with strict Delegated OU and RFC 4514/4515 injection guards.
/// </summary>
public static class CompiledActiveDirectoryHandlers
{
    public static IReadOnlyList<ICompiledActionHandler> CreateAll(ILdapDirectorySession session)
    {
        ArgumentNullException.ThrowIfNull(session);
        return
        [
            new AdOuCreateHandler(session),
            new AdOuUpdateHandler(session),
            new AdOuDeleteHandler(session),
            new AdUserCreateHandler(session),
            new AdUserUpdateSettingsHandler(session),
            new AdUserResetPasswordHandler(session),
            new AdUserUnlockHandler(session),
            new AdUserAccountStateHandler(session, ActionCodeCatalog.AdUserDisable, disableAccount: true),
            new AdUserAccountStateHandler(session, ActionCodeCatalog.AdUserEnable, disableAccount: false),
            new AdUserMoveHandler(session),
            new AdUserOffboardHandler(session),
            new AdGroupCreateHandler(session),
            new AdGroupUpdateHandler(session),
            new AdGroupDeleteHandler(session),
            new AdGroupMembershipHandler(session, ActionCodeCatalog.AdGroupAddMember, addMember: true),
            new AdGroupMembershipHandler(session, ActionCodeCatalog.AdGroupRemoveMember, addMember: false),
            new AdBulkDomainOnboardingHandler(session)
        ];
    }

    internal static Result ValidateTargetWithinDelegatedScope(string targetDn, string delegatedRootOuDn)
    {
        if (!SecurityInputSanitizer.IsWithinDelegatedOuScope(targetDn, delegatedRootOuDn))
        {
            return Result.Failure(SanadError.Forbidden(
                $"Least-Privilege boundary violation: Target DN '{targetDn}' is outside delegated OU '{delegatedRootOuDn}'."));
        }

        return Result.Success();
    }

    internal static Result VerifyUsnPrecondition(ActionEnvelope envelope, LdapObjectSnapshot currentObject)
    {
        if (envelope.PreconditionUsnChanged.HasValue &&
            envelope.PreconditionUsnChanged.Value != currentObject.UsnChanged)
        {
            return Result.Failure(SanadError.Conflict(
                "AD.PreconditionUsnMismatch",
                $"Object '{currentObject.DistinguishedName}' changed since Dry-Run (expected USN {envelope.PreconditionUsnChanged.Value}, actual {currentObject.UsnChanged})."));
        }

        return Result.Success();
    }

    internal static string SerializeSnapshot(LdapObjectSnapshot snapshot) => JsonSerializer.Serialize(snapshot);
}

public sealed class AdOuCreateHandler(ILdapDirectorySession session) : ICompiledActionHandler
{
    public string ActionCode => ActionCodeCatalog.AdOuCreate;

    public async Task<Result<ActionExecutionOutcome>> DryRunAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var check = BuildSafeOuDn(envelope, out var newOuDn, out var description);
        if (check.IsFailure) return Result.Failure<ActionExecutionOutcome>(check.Error);

        var existing = await session.GetByDnAsync(newOuDn, cancellationToken);
        if (existing is not null)
        {
            return Result.Failure<ActionExecutionOutcome>(SanadError.Conflict("AD.OuAlreadyExists", $"OU '{newOuDn}' already exists."));
        }

        return Result.Success(new ActionExecutionOutcome(false, $"Dry-Run: Will create OU '{newOuDn}' ({description}).", null, null, null));
    }

    public async Task<Result<ActionExecutionOutcome>> ExecuteAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var check = BuildSafeOuDn(envelope, out var newOuDn, out var description);
        if (check.IsFailure) return Result.Failure<ActionExecutionOutcome>(check.Error);

        var attrs = new Dictionary<string, object[]>(StringComparer.OrdinalIgnoreCase)
        {
            ["objectClass"] = ["top", "organizationalUnit"]
        };
        if (!string.IsNullOrWhiteSpace(description))
        {
            attrs["description"] = [description];
        }

        var usn = await session.CreateObjectAsync(newOuDn, attrs, cancellationToken);
        var after = await session.GetByDnAsync(newOuDn, cancellationToken);
        return Result.Success(new ActionExecutionOutcome(
            true,
            $"Created OU '{newOuDn}'.",
            null,
            after is null ? null : CompiledActiveDirectoryHandlers.SerializeSnapshot(after),
            usn));
    }

    private Result BuildSafeOuDn(ActionEnvelope envelope, out string newOuDn, out string? description)
    {
        newOuDn = string.Empty;
        description = null;
        if (!envelope.Parameters.TryGetValue("name", out var rawName) || string.IsNullOrWhiteSpace(rawName))
        {
            return Result.Failure(SanadError.Validation("AD.MissingOuName", "Parameter 'name' is required."));
        }

        var parentDn = envelope.Parameters.TryGetValue("parentOuDn", out var p) && !string.IsNullOrWhiteSpace(p)
            ? p.Trim()
            : session.DelegatedRootOuDn;

        var scopeCheck = CompiledActiveDirectoryHandlers.ValidateTargetWithinDelegatedScope(parentDn, session.DelegatedRootOuDn);
        if (scopeCheck.IsFailure) return scopeCheck;

        newOuDn = SecurityInputSanitizer.BuildSafeChildDn("OU", rawName, parentDn);
        _ = envelope.Parameters.TryGetValue("description", out description);
        return Result.Success();
    }
}

public sealed class AdOuUpdateHandler(ILdapDirectorySession session) : ICompiledActionHandler
{
    public string ActionCode => ActionCodeCatalog.AdOuUpdate;

    public async Task<Result<ActionExecutionOutcome>> DryRunAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var target = await ResolveScopedOuAsync(envelope, cancellationToken);
        if (target.IsFailure) return Result.Failure<ActionExecutionOutcome>(target.Error);
        return Result.Success(new ActionExecutionOutcome(
            false,
            $"Dry-Run: Will update OU '{target.Value.DistinguishedName}'.",
            CompiledActiveDirectoryHandlers.SerializeSnapshot(target.Value),
            null,
            target.Value.UsnChanged));
    }

    public async Task<Result<ActionExecutionOutcome>> ExecuteAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var target = await ResolveScopedOuAsync(envelope, cancellationToken);
        if (target.IsFailure) return Result.Failure<ActionExecutionOutcome>(target.Error);

        var mods = new Dictionary<string, object[]?>(StringComparer.OrdinalIgnoreCase);
        if (envelope.Parameters.TryGetValue("description", out var desc))
        {
            mods["description"] = string.IsNullOrWhiteSpace(desc) ? null : [desc.Trim()];
        }

        var newUsn = await session.ModifyAttributesAsync(target.Value.DistinguishedName, mods, cancellationToken);
        var after = await session.GetByDnAsync(target.Value.DistinguishedName, cancellationToken);
        return Result.Success(new ActionExecutionOutcome(
            true,
            $"Updated OU '{target.Value.DistinguishedName}'.",
            CompiledActiveDirectoryHandlers.SerializeSnapshot(target.Value),
            after is null ? null : CompiledActiveDirectoryHandlers.SerializeSnapshot(after),
            newUsn));
    }

    private async Task<Result<LdapObjectSnapshot>> ResolveScopedOuAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        if (!envelope.TargetObjectGuid.HasValue)
        {
            return Result.Failure<LdapObjectSnapshot>(SanadError.Validation("AD.MissingGuid", "TargetObjectGuid is required."));
        }

        var current = await session.GetByGuidAsync(envelope.TargetObjectGuid.Value, cancellationToken);
        if (current is null)
        {
            return Result.Failure<LdapObjectSnapshot>(SanadError.NotFound("AD.OuNotFound", "Target OU not found."));
        }

        var scope = CompiledActiveDirectoryHandlers.ValidateTargetWithinDelegatedScope(current.DistinguishedName, session.DelegatedRootOuDn);
        if (scope.IsFailure) return Result.Failure<LdapObjectSnapshot>(scope.Error);

        var usn = CompiledActiveDirectoryHandlers.VerifyUsnPrecondition(envelope, current);
        return usn.IsFailure ? Result.Failure<LdapObjectSnapshot>(usn.Error) : Result.Success(current);
    }
}

public sealed class AdOuDeleteHandler(ILdapDirectorySession session) : ICompiledActionHandler
{
    public string ActionCode => ActionCodeCatalog.AdOuDelete;

    public async Task<Result<ActionExecutionOutcome>> DryRunAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var check = await ValidateDeletableOuAsync(envelope, cancellationToken);
        if (check.IsFailure) return Result.Failure<ActionExecutionOutcome>(check.Error);
        return Result.Success(new ActionExecutionOutcome(
            false,
            $"Dry-Run: Will delete empty OU '{check.Value.DistinguishedName}'.",
            CompiledActiveDirectoryHandlers.SerializeSnapshot(check.Value),
            null,
            check.Value.UsnChanged));
    }

    public async Task<Result<ActionExecutionOutcome>> ExecuteAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var check = await ValidateDeletableOuAsync(envelope, cancellationToken);
        if (check.IsFailure) return Result.Failure<ActionExecutionOutcome>(check.Error);

        await session.DeleteObjectAsync(check.Value.DistinguishedName, cancellationToken);
        return Result.Success(new ActionExecutionOutcome(
            true,
            $"Deleted empty OU '{check.Value.DistinguishedName}'.",
            CompiledActiveDirectoryHandlers.SerializeSnapshot(check.Value),
            null,
            null));
    }

    private async Task<Result<LdapObjectSnapshot>> ValidateDeletableOuAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        if (!envelope.TargetObjectGuid.HasValue)
        {
            return Result.Failure<LdapObjectSnapshot>(SanadError.Validation("AD.MissingGuid", "TargetObjectGuid is required."));
        }

        var ou = await session.GetByGuidAsync(envelope.TargetObjectGuid.Value, cancellationToken);
        if (ou is null)
        {
            return Result.Failure<LdapObjectSnapshot>(SanadError.NotFound("AD.OuNotFound", "Target OU not found."));
        }

        if (ou.DistinguishedName.Equals(session.DelegatedRootOuDn, StringComparison.OrdinalIgnoreCase))
        {
            return Result.Failure<LdapObjectSnapshot>(SanadError.Forbidden("Refusing to delete the delegated root OU itself."));
        }

        var scope = CompiledActiveDirectoryHandlers.ValidateTargetWithinDelegatedScope(ou.DistinguishedName, session.DelegatedRootOuDn);
        if (scope.IsFailure) return Result.Failure<LdapObjectSnapshot>(scope.Error);

        if (ou.HasChildObjects)
        {
            return Result.Failure<LdapObjectSnapshot>(SanadError.Conflict("AD.OuNotEmpty", "Refusing to delete non-empty OU."));
        }

        var usn = CompiledActiveDirectoryHandlers.VerifyUsnPrecondition(envelope, ou);
        return usn.IsFailure ? Result.Failure<LdapObjectSnapshot>(usn.Error) : Result.Success(ou);
    }
}

public sealed class AdUserCreateHandler(ILdapDirectorySession session) : ICompiledActionHandler
{
    public string ActionCode => ActionCodeCatalog.AdUserCreate;

    public async Task<Result<ActionExecutionOutcome>> DryRunAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var prep = PrepareUserAttributes(envelope);
        if (prep.IsFailure) return Result.Failure<ActionExecutionOutcome>(prep.Error);

        var existing = await session.GetByDnAsync(prep.Value.UserDn, cancellationToken);
        if (existing is not null)
        {
            return Result.Failure<ActionExecutionOutcome>(SanadError.Conflict("AD.UserExists", $"User '{prep.Value.UserDn}' already exists."));
        }

        return Result.Success(new ActionExecutionOutcome(
            false,
            $"Dry-Run: Will create user '{prep.Value.SamAccountName}' in '{prep.Value.ParentOuDn}'.",
            null,
            null,
            null));
    }

    public async Task<Result<ActionExecutionOutcome>> ExecuteAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var prep = PrepareUserAttributes(envelope);
        if (prep.IsFailure) return Result.Failure<ActionExecutionOutcome>(prep.Error);

        var usn = await session.CreateObjectAsync(prep.Value.UserDn, prep.Value.Attributes, cancellationToken);
        var after = await session.GetByDnAsync(prep.Value.UserDn, cancellationToken);
        return Result.Success(new ActionExecutionOutcome(
            true,
            $"Created user '{prep.Value.SamAccountName}'.",
            null,
            after is null ? null : CompiledActiveDirectoryHandlers.SerializeSnapshot(after),
            usn));
    }

    private Result<(string UserDn, string ParentOuDn, string SamAccountName, Dictionary<string, object[]> Attributes)> PrepareUserAttributes(ActionEnvelope envelope)
    {
        if (!envelope.Parameters.TryGetValue("samAccountName", out var sam) || string.IsNullOrWhiteSpace(sam) || sam.Length > 20 ||
            sam.IndexOfAny(['/', '\\', '[', ']', ':', ';', '|', '=', ',', '+', '*', '?', '<', '>', '"']) >= 0)
        {
            return Result.Failure<(string, string, string, Dictionary<string, object[]>)>(
                SanadError.Validation("AD.InvalidSamAccountName", "Valid sAMAccountName (max 20 chars, no special characters) is required."));
        }

        if (!envelope.Parameters.TryGetValue("displayName", out var displayName) || string.IsNullOrWhiteSpace(displayName))
        {
            return Result.Failure<(string, string, string, Dictionary<string, object[]>)>(
                SanadError.Validation("AD.MissingDisplayName", "displayName is required."));
        }

        if (!envelope.Parameters.TryGetValue("userPrincipalName", out var upn) || !upn.Contains('@', StringComparison.Ordinal))
        {
            return Result.Failure<(string, string, string, Dictionary<string, object[]>)>(
                SanadError.Validation("AD.InvalidUpn", "Valid userPrincipalName (user@domain) is required."));
        }

        var parentOu = envelope.Parameters.TryGetValue("parentOuDn", out var p) && !string.IsNullOrWhiteSpace(p)
            ? p.Trim()
            : session.DelegatedRootOuDn;

        var scope = CompiledActiveDirectoryHandlers.ValidateTargetWithinDelegatedScope(parentOu, session.DelegatedRootOuDn);
        if (scope.IsFailure)
        {
            return Result.Failure<(string, string, string, Dictionary<string, object[]>)>(scope.Error);
        }

        var safeDn = SecurityInputSanitizer.BuildSafeChildDn("CN", displayName, parentOu);
        var enabled = !envelope.Parameters.TryGetValue("enabled", out var en) || !string.Equals(en, "false", StringComparison.OrdinalIgnoreCase);
        var uac = enabled ? 0x0200 : 0x0202; // NORMAL_ACCOUNT or NORMAL_ACCOUNT | ACCOUNTDISABLE

        var attrs = new Dictionary<string, object[]>(StringComparer.OrdinalIgnoreCase)
        {
            ["objectClass"] = ["top", "person", "organizationalPerson", "user"],
            ["sAMAccountName"] = [sam.Trim()],
            ["userPrincipalName"] = [upn.Trim()],
            ["displayName"] = [displayName.Trim()],
            ["userAccountControl"] = [uac.ToString(CultureInfo.InvariantCulture)]
        };

        AddOptionalString(envelope.Parameters, "givenName", "givenName", attrs);
        AddOptionalString(envelope.Parameters, "surname", "sn", attrs);
        AddOptionalString(envelope.Parameters, "jobTitle", "title", attrs);
        AddOptionalString(envelope.Parameters, "department", "department", attrs);
        AddOptionalString(envelope.Parameters, "company", "company", attrs);
        AddOptionalString(envelope.Parameters, "office", "physicalDeliveryOfficeName", attrs);
        AddOptionalString(envelope.Parameters, "telephoneNumber", "telephoneNumber", attrs);
        AddOptionalString(envelope.Parameters, "email", "mail", attrs);
        AddOptionalString(envelope.Parameters, "description", "description", attrs);

        return Result.Success((safeDn, parentOu, sam.Trim(), attrs));
    }

    private static void AddOptionalString(
        IReadOnlyDictionary<string, string> parameters,
        string paramKey,
        string ldapAttr,
        Dictionary<string, object[]> target)
    {
        if (parameters.TryGetValue(paramKey, out var value) && !string.IsNullOrWhiteSpace(value))
        {
            target[ldapAttr] = [value.Trim()];
        }
    }
}

/// <summary>
/// Rich Windows Server AD User Settings handler covering ALL tabs cleanly:
/// General, Organization, Account Flags (MustChangePwd, PasswordNeverExpires, SmartCard, NotDelegated),
/// Account Expiration, Allowed Workstations, Weekly Logon Hours (21-byte bitmask), Profile/Script/HomeDrive, and RDP permission.
/// Forbids enabling insecure flags (ReversibleEncryption, UseDesKeyOnly, DontRequirePreauth)!
/// </summary>
public sealed class AdUserUpdateSettingsHandler(ILdapDirectorySession session) : ICompiledActionHandler
{
    public string ActionCode => ActionCodeCatalog.AdUserUpdateSettings;

    private static readonly (string ParamKey, string LdapAttr)[] StringAttributeMappings =
    [
        ("displayName", "displayName"),
        ("givenName", "givenName"),
        ("surname", "sn"),
        ("initials", "initials"),
        ("description", "description"),
        ("office", "physicalDeliveryOfficeName"),
        ("telephoneNumber", "telephoneNumber"),
        ("email", "mail"),
        ("webPageUrl", "wWWHomePage"),
        ("jobTitle", "title"),
        ("department", "department"),
        ("company", "company"),
        ("employeeId", "employeeID"),
        ("profilePath", "profilePath"),
        ("logonScript", "scriptPath"),
        ("homeDirectory", "homeDirectory"),
        ("homeDriveLetter", "homeDrive"),
        ("allowedWorkstationsCsv", "userWorkstations")
    ];

    public async Task<Result<ActionExecutionOutcome>> DryRunAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var check = await BuildModificationsAsync(envelope, cancellationToken);
        if (check.IsFailure) return Result.Failure<ActionExecutionOutcome>(check.Error);

        return Result.Success(new ActionExecutionOutcome(
            false,
            $"Dry-Run: Will update {check.Value.Modifications.Count} Windows AD user attributes on '{check.Value.Current.DistinguishedName}'.",
            CompiledActiveDirectoryHandlers.SerializeSnapshot(check.Value.Current),
            null,
            check.Value.Current.UsnChanged));
    }

    public async Task<Result<ActionExecutionOutcome>> ExecuteAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var check = await BuildModificationsAsync(envelope, cancellationToken);
        if (check.IsFailure) return Result.Failure<ActionExecutionOutcome>(check.Error);

        var usn = await session.ModifyAttributesAsync(check.Value.Current.DistinguishedName, check.Value.Modifications, cancellationToken);
        var after = await session.GetByDnAsync(check.Value.Current.DistinguishedName, cancellationToken);
        return Result.Success(new ActionExecutionOutcome(
            true,
            $"Updated {check.Value.Modifications.Count} settings on '{check.Value.Current.DistinguishedName}'.",
            CompiledActiveDirectoryHandlers.SerializeSnapshot(check.Value.Current),
            after is null ? null : CompiledActiveDirectoryHandlers.SerializeSnapshot(after),
            usn));
    }

    private async Task<Result<(LdapObjectSnapshot Current, Dictionary<string, object[]?> Modifications)>> BuildModificationsAsync(
        ActionEnvelope envelope,
        CancellationToken cancellationToken)
    {
        if (!envelope.TargetObjectGuid.HasValue)
        {
            return Result.Failure<(LdapObjectSnapshot, Dictionary<string, object[]?>)>(
                SanadError.Validation("AD.MissingGuid", "TargetObjectGuid is required."));
        }

        // Security guardrail: Never allow enabling weak/exploitable crypto flags via user settings!
        if ((envelope.Parameters.TryGetValue("reversibleEncryption", out var rev) && rev.Equals("true", StringComparison.OrdinalIgnoreCase)) ||
            (envelope.Parameters.TryGetValue("useDesKeyOnly", out var des) && des.Equals("true", StringComparison.OrdinalIgnoreCase)) ||
            (envelope.Parameters.TryGetValue("kerberosPreAuthNotRequired", out var asrep) && asrep.Equals("true", StringComparison.OrdinalIgnoreCase)))
        {
            return Result.Failure<(LdapObjectSnapshot, Dictionary<string, object[]?>)>(
                SanadError.Forbidden("Security policy blocks enabling Reversible Encryption, DES-only keys, or AS-REP PreAuth bypass."));
        }

        var current = await session.GetByGuidAsync(envelope.TargetObjectGuid.Value, cancellationToken);
        if (current is null)
        {
            return Result.Failure<(LdapObjectSnapshot, Dictionary<string, object[]?>)>(
                SanadError.NotFound("AD.UserNotFound", "Target user not found."));
        }

        var scope = CompiledActiveDirectoryHandlers.ValidateTargetWithinDelegatedScope(current.DistinguishedName, session.DelegatedRootOuDn);
        if (scope.IsFailure) return Result.Failure<(LdapObjectSnapshot, Dictionary<string, object[]?>)>(scope.Error);

        var usn = CompiledActiveDirectoryHandlers.VerifyUsnPrecondition(envelope, current);
        if (usn.IsFailure) return Result.Failure<(LdapObjectSnapshot, Dictionary<string, object[]?>)>(usn.Error);

        var mods = new Dictionary<string, object[]?>(StringComparer.OrdinalIgnoreCase);

        foreach (var (paramKey, ldapAttr) in StringAttributeMappings)
        {
            if (envelope.Parameters.TryGetValue(paramKey, out var val))
            {
                mods[ldapAttr] = string.IsNullOrWhiteSpace(val) ? null : [val.Trim()];
            }
        }

        if (envelope.Parameters.TryGetValue("managerDn", out var managerDn))
        {
            if (!string.IsNullOrWhiteSpace(managerDn) && !SecurityInputSanitizer.IsValidDistinguishedName(managerDn))
            {
                return Result.Failure<(LdapObjectSnapshot, Dictionary<string, object[]?>)>(
                    SanadError.Validation("AD.InvalidManagerDn", "managerDn is not a valid Distinguished Name."));
            }

            mods["manager"] = string.IsNullOrWhiteSpace(managerDn) ? null : [managerDn.Trim()];
        }

        if (envelope.Parameters.TryGetValue("mustChangePasswordAtNextLogon", out var mustChange))
        {
            mods["pwdLastSet"] = mustChange.Equals("true", StringComparison.OrdinalIgnoreCase) ? ["0"] : ["-1"];
        }

        if (envelope.Parameters.TryGetValue("accountExpiresUtc", out var expStr))
        {
            if (string.IsNullOrWhiteSpace(expStr) || expStr.Equals("never", StringComparison.OrdinalIgnoreCase))
            {
                mods["accountExpires"] = ["0"];
            }
            else if (DateTimeOffset.TryParse(expStr, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var expUtc))
            {
                mods["accountExpires"] = [expUtc.ToFileTime().ToString(CultureInfo.InvariantCulture)];
            }
            else
            {
                return Result.Failure<(LdapObjectSnapshot, Dictionary<string, object[]?>)>(
                    SanadError.Validation("AD.InvalidExpiry", "accountExpiresUtc must be ISO-8601 UTC or 'never'."));
            }
        }

        if (envelope.Parameters.TryGetValue("weeklyLogonHoursHex21Bytes", out var hoursHex) && !string.IsNullOrWhiteSpace(hoursHex))
        {
            byte[] hoursBytes;
            try
            {
                hoursBytes = Convert.FromHexString(hoursHex.Trim());
            }
            catch (FormatException)
            {
                return Result.Failure<(LdapObjectSnapshot, Dictionary<string, object[]?>)>(
                    SanadError.Validation("AD.InvalidLogonHours", "weeklyLogonHoursHex21Bytes must be 42 hex chars (21 bytes)."));
            }

            if (hoursBytes.Length != 21)
            {
                return Result.Failure<(LdapObjectSnapshot, Dictionary<string, object[]?>)>(
                    SanadError.Validation("AD.InvalidLogonHours", "Windows AD logonHours requires exactly 21 bytes (168 weekly hours)."));
            }

            mods["logonHours"] = [hoursBytes];
        }

        if (envelope.Parameters.TryGetValue("allowRdpRemoteAccess", out var allowRdp))
        {
            mods["msNPAllowDialin"] = [allowRdp.Equals("true", StringComparison.OrdinalIgnoreCase) ? "TRUE" : "FALSE"];
        }

        // Handle userAccountControl bitmask flags safely while preserving base flags
        var existingUac = 0x0200;
        if (current.Attributes.TryGetValue("userAccountControl", out var uacVals) && uacVals.Count > 0)
        {
            _ = int.TryParse(uacVals[0], CultureInfo.InvariantCulture, out existingUac);
        }

        var updatedUac = existingUac;
        ApplyBoolFlag(envelope.Parameters, "passwordNeverExpires", 0x10000, ref updatedUac);
        ApplyBoolFlag(envelope.Parameters, "smartCardRequired", 0x40000, ref updatedUac);
        ApplyBoolFlag(envelope.Parameters, "accountNotDelegated", 0x100000, ref updatedUac);
        ApplyBoolFlag(envelope.Parameters, "userCannotChangePassword", 0x0040, ref updatedUac);

        if (updatedUac != existingUac)
        {
            mods["userAccountControl"] = [updatedUac.ToString(CultureInfo.InvariantCulture)];
        }

        if (mods.Count == 0)
        {
            return Result.Failure<(LdapObjectSnapshot, Dictionary<string, object[]?>)>(
                SanadError.Validation("AD.NoChanges", "No user setting modifications were specified."));
        }

        return Result.Success((current, mods));
    }

    private static void ApplyBoolFlag(IReadOnlyDictionary<string, string> parameters, string key, int bitFlag, ref int uac)
    {
        if (!parameters.TryGetValue(key, out var raw)) return;
        if (raw.Equals("true", StringComparison.OrdinalIgnoreCase))
        {
            uac |= bitFlag;
        }
        else if (raw.Equals("false", StringComparison.OrdinalIgnoreCase))
        {
            uac &= ~bitFlag;
        }
    }
}

public sealed class AdUserResetPasswordHandler(ILdapDirectorySession session) : ICompiledActionHandler
{
    public string ActionCode => ActionCodeCatalog.AdUserResetPassword;

    public async Task<Result<ActionExecutionOutcome>> DryRunAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var check = await ValidateAsync(envelope, cancellationToken);
        if (check.IsFailure) return Result.Failure<ActionExecutionOutcome>(check.Error);
        return Result.Success(new ActionExecutionOutcome(
            false,
            $"Dry-Run: Will reset password for '{check.Value.Current.DistinguishedName}' and require password change at next logon.",
            null,
            null,
            check.Value.Current.UsnChanged));
    }

    public async Task<Result<ActionExecutionOutcome>> ExecuteAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var check = await ValidateAsync(envelope, cancellationToken);
        if (check.IsFailure) return Result.Failure<ActionExecutionOutcome>(check.Error);

        // MS-ADTS 3.1.1.3.1.5.1: unicodePwd must be surrounded by double quotes and UTF-16LE encoded
        var quotedUtf16 = Encoding.Unicode.GetBytes($"\"{check.Value.NewPassword}\"");
        var forceChange = !envelope.Parameters.TryGetValue("mustChangeAtNextLogon", out var mc) ||
                          !mc.Equals("false", StringComparison.OrdinalIgnoreCase);

        var mods = new Dictionary<string, object[]?>(StringComparer.OrdinalIgnoreCase)
        {
            ["unicodePwd"] = [quotedUtf16],
            ["pwdLastSet"] = [forceChange ? "0" : "-1"]
        };

        var usn = await session.ModifyAttributesAsync(check.Value.Current.DistinguishedName, mods, cancellationToken);
        return Result.Success(new ActionExecutionOutcome(
            true,
            $"Password reset completed for '{check.Value.Current.DistinguishedName}'.",
            null,
            null,
            usn));
    }

    private async Task<Result<(LdapObjectSnapshot Current, string NewPassword)>> ValidateAsync(
        ActionEnvelope envelope,
        CancellationToken cancellationToken)
    {
        if (!envelope.TargetObjectGuid.HasValue)
        {
            return Result.Failure<(LdapObjectSnapshot, string)>(SanadError.Validation("AD.MissingGuid", "TargetObjectGuid is required."));
        }

        if (!envelope.Parameters.TryGetValue("newPassword", out var pwd) || string.IsNullOrEmpty(pwd) || pwd.Length < 12)
        {
            return Result.Failure<(LdapObjectSnapshot, string)>(
                SanadError.Validation("AD.WeakPassword", "New password must be at least 12 characters."));
        }

        var current = await session.GetByGuidAsync(envelope.TargetObjectGuid.Value, cancellationToken);
        if (current is null)
        {
            return Result.Failure<(LdapObjectSnapshot, string)>(SanadError.NotFound("AD.UserNotFound", "Target user not found."));
        }

        var scope = CompiledActiveDirectoryHandlers.ValidateTargetWithinDelegatedScope(current.DistinguishedName, session.DelegatedRootOuDn);
        if (scope.IsFailure) return Result.Failure<(LdapObjectSnapshot, string)>(scope.Error);

        var usn = CompiledActiveDirectoryHandlers.VerifyUsnPrecondition(envelope, current);
        return usn.IsFailure ? Result.Failure<(LdapObjectSnapshot, string)>(usn.Error) : Result.Success((current, pwd));
    }
}

public sealed class AdUserUnlockHandler(ILdapDirectorySession session) : ICompiledActionHandler
{
    public string ActionCode => ActionCodeCatalog.AdUserUnlock;

    public async Task<Result<ActionExecutionOutcome>> DryRunAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        if (!envelope.TargetObjectGuid.HasValue)
        {
            return Result.Failure<ActionExecutionOutcome>(SanadError.Validation("AD.MissingGuid", "TargetObjectGuid is required."));
        }

        var user = await session.GetByGuidAsync(envelope.TargetObjectGuid.Value, cancellationToken);
        if (user is null) return Result.Failure<ActionExecutionOutcome>(SanadError.NotFound("AD.UserNotFound", "Target user not found."));

        var scope = CompiledActiveDirectoryHandlers.ValidateTargetWithinDelegatedScope(user.DistinguishedName, session.DelegatedRootOuDn);
        if (scope.IsFailure) return Result.Failure<ActionExecutionOutcome>(scope.Error);

        return Result.Success(new ActionExecutionOutcome(false, $"Dry-Run: Will unlock '{user.DistinguishedName}'.", null, null, user.UsnChanged));
    }

    public async Task<Result<ActionExecutionOutcome>> ExecuteAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var dry = await DryRunAsync(envelope, cancellationToken);
        if (dry.IsFailure) return dry;

        var user = (await session.GetByGuidAsync(envelope.TargetObjectGuid!.Value, cancellationToken))!;
        var usn = await session.ModifyAttributesAsync(
            user.DistinguishedName,
            new Dictionary<string, object[]?>(StringComparer.OrdinalIgnoreCase) { ["lockoutTime"] = ["0"] },
            cancellationToken);

        return Result.Success(new ActionExecutionOutcome(true, $"Unlocked '{user.DistinguishedName}'.", null, null, usn));
    }
}

public sealed class AdUserAccountStateHandler(ILdapDirectorySession session, string actionCode, bool disableAccount) : ICompiledActionHandler
{
    public string ActionCode => actionCode;

    public async Task<Result<ActionExecutionOutcome>> DryRunAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var user = await ResolveUserAsync(envelope, cancellationToken);
        if (user.IsFailure) return Result.Failure<ActionExecutionOutcome>(user.Error);

        var verb = disableAccount ? "disable" : "enable";
        return Result.Success(new ActionExecutionOutcome(
            false,
            $"Dry-Run: Will {verb} '{user.Value.DistinguishedName}'.",
            CompiledActiveDirectoryHandlers.SerializeSnapshot(user.Value),
            null,
            user.Value.UsnChanged));
    }

    public async Task<Result<ActionExecutionOutcome>> ExecuteAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var user = await ResolveUserAsync(envelope, cancellationToken);
        if (user.IsFailure) return Result.Failure<ActionExecutionOutcome>(user.Error);

        var uac = 0x0200;
        if (user.Value.Attributes.TryGetValue("userAccountControl", out var vals) && vals.Count > 0)
        {
            _ = int.TryParse(vals[0], CultureInfo.InvariantCulture, out uac);
        }

        uac = disableAccount ? (uac | 0x0002) : (uac & ~0x0002);
        var usn = await session.ModifyAttributesAsync(
            user.Value.DistinguishedName,
            new Dictionary<string, object[]?>(StringComparer.OrdinalIgnoreCase)
            {
                ["userAccountControl"] = [uac.ToString(CultureInfo.InvariantCulture)]
            },
            cancellationToken);

        var after = await session.GetByDnAsync(user.Value.DistinguishedName, cancellationToken);
        return Result.Success(new ActionExecutionOutcome(
            true,
            $"{(disableAccount ? "Disabled" : "Enabled")} '{user.Value.DistinguishedName}'.",
            CompiledActiveDirectoryHandlers.SerializeSnapshot(user.Value),
            after is null ? null : CompiledActiveDirectoryHandlers.SerializeSnapshot(after),
            usn));
    }

    private async Task<Result<LdapObjectSnapshot>> ResolveUserAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        if (!envelope.TargetObjectGuid.HasValue)
        {
            return Result.Failure<LdapObjectSnapshot>(SanadError.Validation("AD.MissingGuid", "TargetObjectGuid is required."));
        }

        var user = await session.GetByGuidAsync(envelope.TargetObjectGuid.Value, cancellationToken);
        if (user is null) return Result.Failure<LdapObjectSnapshot>(SanadError.NotFound("AD.UserNotFound", "Target user not found."));

        var scope = CompiledActiveDirectoryHandlers.ValidateTargetWithinDelegatedScope(user.DistinguishedName, session.DelegatedRootOuDn);
        if (scope.IsFailure) return Result.Failure<LdapObjectSnapshot>(scope.Error);

        var usn = CompiledActiveDirectoryHandlers.VerifyUsnPrecondition(envelope, user);
        return usn.IsFailure ? Result.Failure<LdapObjectSnapshot>(usn.Error) : Result.Success(user);
    }
}

public sealed class AdUserMoveHandler(ILdapDirectorySession session) : ICompiledActionHandler
{
    public string ActionCode => ActionCodeCatalog.AdUserMove;

    public async Task<Result<ActionExecutionOutcome>> DryRunAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var check = await ValidateMoveAsync(envelope, cancellationToken);
        if (check.IsFailure) return Result.Failure<ActionExecutionOutcome>(check.Error);
        return Result.Success(new ActionExecutionOutcome(
            false,
            $"Dry-Run: Will move '{check.Value.User.DistinguishedName}' to '{check.Value.DestinationOuDn}'.",
            CompiledActiveDirectoryHandlers.SerializeSnapshot(check.Value.User),
            null,
            check.Value.User.UsnChanged));
    }

    public async Task<Result<ActionExecutionOutcome>> ExecuteAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var check = await ValidateMoveAsync(envelope, cancellationToken);
        if (check.IsFailure) return Result.Failure<ActionExecutionOutcome>(check.Error);

        var commaIdx = check.Value.User.DistinguishedName.IndexOf(',', StringComparison.Ordinal);
        var currentRdn = check.Value.User.DistinguishedName[..commaIdx];

        var usn = await session.MoveObjectAsync(check.Value.User.DistinguishedName, currentRdn, check.Value.DestinationOuDn, cancellationToken);
        var after = await session.GetByGuidAsync(check.Value.User.ObjectGuid, cancellationToken);
        return Result.Success(new ActionExecutionOutcome(
            true,
            $"Moved user to '{check.Value.DestinationOuDn}'.",
            CompiledActiveDirectoryHandlers.SerializeSnapshot(check.Value.User),
            after is null ? null : CompiledActiveDirectoryHandlers.SerializeSnapshot(after),
            usn));
    }

    private async Task<Result<(LdapObjectSnapshot User, string DestinationOuDn)>> ValidateMoveAsync(
        ActionEnvelope envelope,
        CancellationToken cancellationToken)
    {
        if (!envelope.TargetObjectGuid.HasValue)
        {
            return Result.Failure<(LdapObjectSnapshot, string)>(SanadError.Validation("AD.MissingGuid", "TargetObjectGuid is required."));
        }

        if (!envelope.Parameters.TryGetValue("destinationOuDn", out var destOu) || string.IsNullOrWhiteSpace(destOu))
        {
            return Result.Failure<(LdapObjectSnapshot, string)>(SanadError.Validation("AD.MissingDestinationOu", "destinationOuDn is required."));
        }

        var destScope = CompiledActiveDirectoryHandlers.ValidateTargetWithinDelegatedScope(destOu, session.DelegatedRootOuDn);
        if (destScope.IsFailure) return Result.Failure<(LdapObjectSnapshot, string)>(destScope.Error);

        var user = await session.GetByGuidAsync(envelope.TargetObjectGuid.Value, cancellationToken);
        if (user is null) return Result.Failure<(LdapObjectSnapshot, string)>(SanadError.NotFound("AD.UserNotFound", "Target user not found."));

        var srcScope = CompiledActiveDirectoryHandlers.ValidateTargetWithinDelegatedScope(user.DistinguishedName, session.DelegatedRootOuDn);
        if (srcScope.IsFailure) return Result.Failure<(LdapObjectSnapshot, string)>(srcScope.Error);

        var usn = CompiledActiveDirectoryHandlers.VerifyUsnPrecondition(envelope, user);
        return usn.IsFailure ? Result.Failure<(LdapObjectSnapshot, string)>(usn.Error) : Result.Success((user, destOu.Trim()));
    }
}

/// <summary>
/// High-Risk 1-Click Safe Offboarding:
/// Captures complete BeforeSnapshot (original OU + all group memberships + UAC), disables account,
/// strips all group memberships, stamps offboard metadata, and moves user to Quarantine OU.
/// </summary>
public sealed class AdUserOffboardHandler(ILdapDirectorySession session) : ICompiledActionHandler
{
    public string ActionCode => ActionCodeCatalog.AdUserOffboard;

    public async Task<Result<ActionExecutionOutcome>> DryRunAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var check = await ValidateAsync(envelope, cancellationToken);
        if (check.IsFailure) return Result.Failure<ActionExecutionOutcome>(check.Error);

        var groupCount = check.Value.User.Attributes.TryGetValue("memberOf", out var groups) ? groups.Count : 0;
        return Result.Success(new ActionExecutionOutcome(
            false,
            $"Dry-Run: Will disable '{check.Value.User.DistinguishedName}', archive & remove {groupCount} group(s), and move to '{check.Value.QuarantineOuDn}'.",
            CompiledActiveDirectoryHandlers.SerializeSnapshot(check.Value.User),
            null,
            check.Value.User.UsnChanged));
    }

    public async Task<Result<ActionExecutionOutcome>> ExecuteAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var check = await ValidateAsync(envelope, cancellationToken);
        if (check.IsFailure) return Result.Failure<ActionExecutionOutcome>(check.Error);

        var beforeJson = CompiledActiveDirectoryHandlers.SerializeSnapshot(check.Value.User);

        var uac = 0x0200;
        if (check.Value.User.Attributes.TryGetValue("userAccountControl", out var vals) && vals.Count > 0)
        {
            _ = int.TryParse(vals[0], CultureInfo.InvariantCulture, out uac);
        }

        uac |= 0x0002; // ACCOUNTDISABLE
        _ = await session.ModifyAttributesAsync(
            check.Value.User.DistinguishedName,
            new Dictionary<string, object[]?>(StringComparer.OrdinalIgnoreCase)
            {
                ["userAccountControl"] = [uac.ToString(CultureInfo.InvariantCulture)],
                ["description"] = [$"Offboarded by Sanad (Envelope {envelope.EnvelopeId:D}) at {DateTimeOffset.UtcNow:O}"]
            },
            cancellationToken);

        if (check.Value.User.Attributes.TryGetValue("memberOf", out var groupDns))
        {
            foreach (var groupDn in groupDns)
            {
                if (SecurityInputSanitizer.IsWithinDelegatedOuScope(groupDn, session.DelegatedRootOuDn))
                {
                    _ = await session.ModifySetMembershipAsync(groupDn, check.Value.User.DistinguishedName, addMember: false, cancellationToken);
                }
            }
        }

        var commaIdx = check.Value.User.DistinguishedName.IndexOf(',', StringComparison.Ordinal);
        var currentRdn = check.Value.User.DistinguishedName[..commaIdx];
        var finalUsn = await session.MoveObjectAsync(check.Value.User.DistinguishedName, currentRdn, check.Value.QuarantineOuDn, cancellationToken);

        var after = await session.GetByGuidAsync(check.Value.User.ObjectGuid, cancellationToken);
        return Result.Success(new ActionExecutionOutcome(
            true,
            $"Offboarded user to '{check.Value.QuarantineOuDn}' with full rollback snapshot preserved.",
            beforeJson,
            after is null ? null : CompiledActiveDirectoryHandlers.SerializeSnapshot(after),
            finalUsn));
    }

    private async Task<Result<(LdapObjectSnapshot User, string QuarantineOuDn)>> ValidateAsync(
        ActionEnvelope envelope,
        CancellationToken cancellationToken)
    {
        if (!envelope.TargetObjectGuid.HasValue)
        {
            return Result.Failure<(LdapObjectSnapshot, string)>(SanadError.Validation("AD.MissingGuid", "TargetObjectGuid is required."));
        }

        if (!envelope.Parameters.TryGetValue("quarantineOuDn", out var qOu) || string.IsNullOrWhiteSpace(qOu))
        {
            return Result.Failure<(LdapObjectSnapshot, string)>(SanadError.Validation("AD.MissingQuarantineOu", "quarantineOuDn is required."));
        }

        var qScope = CompiledActiveDirectoryHandlers.ValidateTargetWithinDelegatedScope(qOu, session.DelegatedRootOuDn);
        if (qScope.IsFailure) return Result.Failure<(LdapObjectSnapshot, string)>(qScope.Error);

        var user = await session.GetByGuidAsync(envelope.TargetObjectGuid.Value, cancellationToken);
        if (user is null) return Result.Failure<(LdapObjectSnapshot, string)>(SanadError.NotFound("AD.UserNotFound", "Target user not found."));

        var uScope = CompiledActiveDirectoryHandlers.ValidateTargetWithinDelegatedScope(user.DistinguishedName, session.DelegatedRootOuDn);
        if (uScope.IsFailure) return Result.Failure<(LdapObjectSnapshot, string)>(uScope.Error);

        var usn = CompiledActiveDirectoryHandlers.VerifyUsnPrecondition(envelope, user);
        return usn.IsFailure ? Result.Failure<(LdapObjectSnapshot, string)>(usn.Error) : Result.Success((user, qOu.Trim()));
    }
}

public sealed class AdGroupCreateHandler(ILdapDirectorySession session) : ICompiledActionHandler
{
    public string ActionCode => ActionCodeCatalog.AdGroupCreate;

    public async Task<Result<ActionExecutionOutcome>> DryRunAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var prep = PrepareGroup(envelope);
        if (prep.IsFailure) return Result.Failure<ActionExecutionOutcome>(prep.Error);

        var existing = await session.GetByDnAsync(prep.Value.GroupDn, cancellationToken);
        if (existing is not null)
        {
            return Result.Failure<ActionExecutionOutcome>(SanadError.Conflict("AD.GroupExists", $"Group '{prep.Value.GroupDn}' already exists."));
        }

        return Result.Success(new ActionExecutionOutcome(false, $"Dry-Run: Will create group '{prep.Value.GroupDn}'.", null, null, null));
    }

    public async Task<Result<ActionExecutionOutcome>> ExecuteAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var prep = PrepareGroup(envelope);
        if (prep.IsFailure) return Result.Failure<ActionExecutionOutcome>(prep.Error);

        var usn = await session.CreateObjectAsync(prep.Value.GroupDn, prep.Value.Attributes, cancellationToken);
        var after = await session.GetByDnAsync(prep.Value.GroupDn, cancellationToken);
        return Result.Success(new ActionExecutionOutcome(
            true,
            $"Created group '{prep.Value.GroupDn}'.",
            null,
            after is null ? null : CompiledActiveDirectoryHandlers.SerializeSnapshot(after),
            usn));
    }

    private Result<(string GroupDn, Dictionary<string, object[]> Attributes)> PrepareGroup(ActionEnvelope envelope)
    {
        if (!envelope.Parameters.TryGetValue("samAccountName", out var sam) || string.IsNullOrWhiteSpace(sam))
        {
            return Result.Failure<(string, Dictionary<string, object[]>)>(
                SanadError.Validation("AD.MissingGroupSam", "samAccountName is required."));
        }

        var displayName = envelope.Parameters.TryGetValue("displayName", out var dn) && !string.IsNullOrWhiteSpace(dn)
            ? dn.Trim()
            : sam.Trim();

        var parentOu = envelope.Parameters.TryGetValue("parentOuDn", out var p) && !string.IsNullOrWhiteSpace(p)
            ? p.Trim()
            : session.DelegatedRootOuDn;

        var scopeCheck = CompiledActiveDirectoryHandlers.ValidateTargetWithinDelegatedScope(parentOu, session.DelegatedRootOuDn);
        if (scopeCheck.IsFailure) return Result.Failure<(string, Dictionary<string, object[]>)>(scopeCheck.Error);

        var groupScope = envelope.Parameters.TryGetValue("scope", out var sc) ? sc.Trim().ToLowerInvariant() : "global";
        var isSecurity = !envelope.Parameters.TryGetValue("category", out var cat) ||
                         !cat.Equals("distribution", StringComparison.OrdinalIgnoreCase);

        var groupTypeMask = groupScope switch
        {
            "domainlocal" => 0x00000004,
            "universal" => 0x00000008,
            _ => 0x00000002
        };
        if (isSecurity) groupTypeMask |= unchecked((int)0x80000000);

        var safeDn = SecurityInputSanitizer.BuildSafeChildDn("CN", displayName, parentOu);
        var attrs = new Dictionary<string, object[]>(StringComparer.OrdinalIgnoreCase)
        {
            ["objectClass"] = ["top", "group"],
            ["sAMAccountName"] = [sam.Trim()],
            ["displayName"] = [displayName],
            ["groupType"] = [groupTypeMask.ToString(CultureInfo.InvariantCulture)]
        };

        if (envelope.Parameters.TryGetValue("description", out var desc) && !string.IsNullOrWhiteSpace(desc))
        {
            attrs["description"] = [desc.Trim()];
        }

        if (envelope.Parameters.TryGetValue("managedByDn", out var mgr) && !string.IsNullOrWhiteSpace(mgr))
        {
            if (!SecurityInputSanitizer.IsValidDistinguishedName(mgr))
            {
                return Result.Failure<(string, Dictionary<string, object[]>)>(
                    SanadError.Validation("AD.InvalidManagedByDn", "managedByDn is invalid."));
            }

            attrs["managedBy"] = [mgr.Trim()];
        }

        return Result.Success((safeDn, attrs));
    }
}

public sealed class AdGroupUpdateHandler(ILdapDirectorySession session) : ICompiledActionHandler
{
    public string ActionCode => ActionCodeCatalog.AdGroupUpdate;

    public async Task<Result<ActionExecutionOutcome>> DryRunAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        if (!envelope.TargetObjectGuid.HasValue)
        {
            return Result.Failure<ActionExecutionOutcome>(SanadError.Validation("AD.MissingGuid", "TargetObjectGuid is required."));
        }

        var grp = await session.GetByGuidAsync(envelope.TargetObjectGuid.Value, cancellationToken);
        if (grp is null) return Result.Failure<ActionExecutionOutcome>(SanadError.NotFound("AD.GroupNotFound", "Target group not found."));

        var scope = CompiledActiveDirectoryHandlers.ValidateTargetWithinDelegatedScope(grp.DistinguishedName, session.DelegatedRootOuDn);
        if (scope.IsFailure) return Result.Failure<ActionExecutionOutcome>(scope.Error);

        var usn = CompiledActiveDirectoryHandlers.VerifyUsnPrecondition(envelope, grp);
        if (usn.IsFailure) return Result.Failure<ActionExecutionOutcome>(usn.Error);

        return Result.Success(new ActionExecutionOutcome(
            false,
            $"Dry-Run: Will update group '{grp.DistinguishedName}'.",
            CompiledActiveDirectoryHandlers.SerializeSnapshot(grp),
            null,
            grp.UsnChanged));
    }

    public async Task<Result<ActionExecutionOutcome>> ExecuteAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var dry = await DryRunAsync(envelope, cancellationToken);
        if (dry.IsFailure) return dry;

        var grp = (await session.GetByGuidAsync(envelope.TargetObjectGuid!.Value, cancellationToken))!;
        var mods = new Dictionary<string, object[]?>(StringComparer.OrdinalIgnoreCase);

        if (envelope.Parameters.TryGetValue("description", out var desc))
        {
            mods["description"] = string.IsNullOrWhiteSpace(desc) ? null : [desc.Trim()];
        }

        if (envelope.Parameters.TryGetValue("displayName", out var disp) && !string.IsNullOrWhiteSpace(disp))
        {
            mods["displayName"] = [disp.Trim()];
        }

        if (envelope.Parameters.TryGetValue("managedByDn", out var mgr))
        {
            if (!string.IsNullOrWhiteSpace(mgr) && !SecurityInputSanitizer.IsValidDistinguishedName(mgr))
            {
                return Result.Failure<ActionExecutionOutcome>(SanadError.Validation("AD.InvalidManagedByDn", "managedByDn is invalid."));
            }

            mods["managedBy"] = string.IsNullOrWhiteSpace(mgr) ? null : [mgr.Trim()];
        }

        var usn = await session.ModifyAttributesAsync(grp.DistinguishedName, mods, cancellationToken);
        var after = await session.GetByDnAsync(grp.DistinguishedName, cancellationToken);
        return Result.Success(new ActionExecutionOutcome(
            true,
            $"Updated group '{grp.DistinguishedName}'.",
            CompiledActiveDirectoryHandlers.SerializeSnapshot(grp),
            after is null ? null : CompiledActiveDirectoryHandlers.SerializeSnapshot(after),
            usn));
    }
}

public sealed class AdGroupDeleteHandler(ILdapDirectorySession session) : ICompiledActionHandler
{
    public string ActionCode => ActionCodeCatalog.AdGroupDelete;

    public async Task<Result<ActionExecutionOutcome>> DryRunAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        if (!envelope.TargetObjectGuid.HasValue)
        {
            return Result.Failure<ActionExecutionOutcome>(SanadError.Validation("AD.MissingGuid", "TargetObjectGuid is required."));
        }

        var grp = await session.GetByGuidAsync(envelope.TargetObjectGuid.Value, cancellationToken);
        if (grp is null) return Result.Failure<ActionExecutionOutcome>(SanadError.NotFound("AD.GroupNotFound", "Target group not found."));

        var scope = CompiledActiveDirectoryHandlers.ValidateTargetWithinDelegatedScope(grp.DistinguishedName, session.DelegatedRootOuDn);
        if (scope.IsFailure) return Result.Failure<ActionExecutionOutcome>(scope.Error);

        var usn = CompiledActiveDirectoryHandlers.VerifyUsnPrecondition(envelope, grp);
        if (usn.IsFailure) return Result.Failure<ActionExecutionOutcome>(usn.Error);

        return Result.Success(new ActionExecutionOutcome(
            false,
            $"Dry-Run: Will delete group '{grp.DistinguishedName}'.",
            CompiledActiveDirectoryHandlers.SerializeSnapshot(grp),
            null,
            grp.UsnChanged));
    }

    public async Task<Result<ActionExecutionOutcome>> ExecuteAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var dry = await DryRunAsync(envelope, cancellationToken);
        if (dry.IsFailure) return dry;

        var grp = (await session.GetByGuidAsync(envelope.TargetObjectGuid!.Value, cancellationToken))!;
        await session.DeleteObjectAsync(grp.DistinguishedName, cancellationToken);
        return Result.Success(new ActionExecutionOutcome(
            true,
            $"Deleted group '{grp.DistinguishedName}'.",
            CompiledActiveDirectoryHandlers.SerializeSnapshot(grp),
            null,
            null));
    }
}

public sealed class AdGroupMembershipHandler(ILdapDirectorySession session, string actionCode, bool addMember) : ICompiledActionHandler
{
    public string ActionCode => actionCode;

    public async Task<Result<ActionExecutionOutcome>> DryRunAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var resolved = await ResolvePairAsync(envelope, cancellationToken);
        if (resolved.IsFailure) return Result.Failure<ActionExecutionOutcome>(resolved.Error);

        var op = addMember ? "add" : "remove";
        return Result.Success(new ActionExecutionOutcome(
            false,
            $"Dry-Run: Will {op} '{resolved.Value.Member.DistinguishedName}' {(addMember ? "to" : "from")} group '{resolved.Value.Group.DistinguishedName}'.",
            CompiledActiveDirectoryHandlers.SerializeSnapshot(resolved.Value.Group),
            null,
            resolved.Value.Group.UsnChanged));
    }

    public async Task<Result<ActionExecutionOutcome>> ExecuteAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var resolved = await ResolvePairAsync(envelope, cancellationToken);
        if (resolved.IsFailure) return Result.Failure<ActionExecutionOutcome>(resolved.Error);

        var usn = await session.ModifySetMembershipAsync(
            resolved.Value.Group.DistinguishedName,
            resolved.Value.Member.DistinguishedName,
            addMember,
            cancellationToken);

        var after = await session.GetByDnAsync(resolved.Value.Group.DistinguishedName, cancellationToken);
        return Result.Success(new ActionExecutionOutcome(
            true,
            $"{(addMember ? "Added" : "Removed")} member '{resolved.Value.Member.DistinguishedName}' on '{resolved.Value.Group.DistinguishedName}'.",
            CompiledActiveDirectoryHandlers.SerializeSnapshot(resolved.Value.Group),
            after is null ? null : CompiledActiveDirectoryHandlers.SerializeSnapshot(after),
            usn));
    }

    private async Task<Result<(LdapObjectSnapshot Group, LdapObjectSnapshot Member)>> ResolvePairAsync(
        ActionEnvelope envelope,
        CancellationToken cancellationToken)
    {
        if (!envelope.TargetObjectGuid.HasValue)
        {
            return Result.Failure<(LdapObjectSnapshot, LdapObjectSnapshot)>(
                SanadError.Validation("AD.MissingGroupGuid", "TargetObjectGuid (group GUID) is required."));
        }

        if (!envelope.Parameters.TryGetValue("memberObjectGuid", out var memberGuidStr) ||
            !Guid.TryParse(memberGuidStr, out var memberGuid))
        {
            return Result.Failure<(LdapObjectSnapshot, LdapObjectSnapshot)>(
                SanadError.Validation("AD.MissingMemberGuid", "Valid memberObjectGuid parameter is required."));
        }

        var group = await session.GetByGuidAsync(envelope.TargetObjectGuid.Value, cancellationToken);
        if (group is null)
        {
            return Result.Failure<(LdapObjectSnapshot, LdapObjectSnapshot)>(
                SanadError.NotFound("AD.GroupNotFound", "Target group not found."));
        }

        var groupScope = CompiledActiveDirectoryHandlers.ValidateTargetWithinDelegatedScope(group.DistinguishedName, session.DelegatedRootOuDn);
        if (groupScope.IsFailure) return Result.Failure<(LdapObjectSnapshot, LdapObjectSnapshot)>(groupScope.Error);

        var usn = CompiledActiveDirectoryHandlers.VerifyUsnPrecondition(envelope, group);
        if (usn.IsFailure) return Result.Failure<(LdapObjectSnapshot, LdapObjectSnapshot)>(usn.Error);

        var member = await session.GetByGuidAsync(memberGuid, cancellationToken);
        if (member is null)
        {
            return Result.Failure<(LdapObjectSnapshot, LdapObjectSnapshot)>(
                SanadError.NotFound("AD.MemberNotFound", "Target member user/group/computer not found."));
        }

        return Result.Success((group, member));
    }
}

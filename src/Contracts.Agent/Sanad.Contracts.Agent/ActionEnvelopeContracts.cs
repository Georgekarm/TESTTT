namespace Sanad.Contracts.Agent;

public enum ActionRiskLevel
{
    Low = 1,
    Medium = 2,
    High = 3
}

/// <summary>
/// Strict compiled ActionCode whitelist (Decision D7: Zero Raw Shell).
/// Neither Control Plane nor AI Copilot may emit any command outside this catalog.
/// </summary>
public static class ActionCodeCatalog
{
    // Organizational Units
    public const string AdOuCreate = "AD.OU.Create";
    public const string AdOuUpdate = "AD.OU.Update";
    public const string AdOuDelete = "AD.OU.Delete";

    // Users & Complete Windows Server Account Settings
    public const string AdUserCreate = "AD.User.Create";
    public const string AdUserUpdateSettings = "AD.User.UpdateSettings";
    public const string AdUserResetPassword = "AD.User.ResetPassword";
    public const string AdUserUnlock = "AD.User.Unlock";
    public const string AdUserDisable = "AD.User.Disable";
    public const string AdUserEnable = "AD.User.Enable";
    public const string AdUserMove = "AD.User.Move";
    public const string AdUserOffboard = "AD.User.Offboard";

    // Groups & Memberships
    public const string AdGroupCreate = "AD.Group.Create";
    public const string AdGroupUpdate = "AD.Group.Update";
    public const string AdGroupDelete = "AD.Group.Delete";
    public const string AdGroupAddMember = "AD.Group.AddMember";
    public const string AdGroupRemoveMember = "AD.Group.RemoveMember";

    // Group Policy Hardening Studio (Canary & Rollback)
    public const string GpoCreateFromTemplate = "GPO.Create.FromTemplate";
    public const string GpoLinkCanary = "GPO.Link.Canary";
    public const string GpoPromote = "GPO.Promote";
    public const string GpoUnlink = "GPO.Unlink";
    public const string GpoRestoreBackup = "GPO.Restore.Backup";

    // Firewall Safe Rule Hardening (Requires Config Vault Snapshot + 2-Person Passkey)
    public const string FirewallDisablePermissiveRule = "FW.Rule.DisablePermissive";

    // Bulk Company / Branch LAN Domain Onboarding & Device-to-User Provisioning
    public const string AdOnboardingBulkProvision = "AD.Onboarding.BulkProvision";

    private static readonly Dictionary<string, ActionRiskLevel> MinimumRiskByCode =
        new(StringComparer.Ordinal)
        {
            [AdOuCreate] = ActionRiskLevel.Medium,
            [AdOuUpdate] = ActionRiskLevel.Medium,
            [AdOuDelete] = ActionRiskLevel.High,

            [AdUserCreate] = ActionRiskLevel.Medium,
            [AdUserUpdateSettings] = ActionRiskLevel.Medium,
            [AdUserResetPassword] = ActionRiskLevel.High,
            [AdUserUnlock] = ActionRiskLevel.Medium,
            [AdUserDisable] = ActionRiskLevel.Medium,
            [AdUserEnable] = ActionRiskLevel.Medium,
            [AdUserMove] = ActionRiskLevel.Medium,
            [AdUserOffboard] = ActionRiskLevel.High,

            [AdGroupCreate] = ActionRiskLevel.Medium,
            [AdGroupUpdate] = ActionRiskLevel.Medium,
            [AdGroupDelete] = ActionRiskLevel.High,
            [AdGroupAddMember] = ActionRiskLevel.Medium,
            [AdGroupRemoveMember] = ActionRiskLevel.Medium,

            [GpoCreateFromTemplate] = ActionRiskLevel.Medium,
            [GpoLinkCanary] = ActionRiskLevel.High,
            [GpoPromote] = ActionRiskLevel.High,
            [GpoUnlink] = ActionRiskLevel.Medium,
            [GpoRestoreBackup] = ActionRiskLevel.High,
            [FirewallDisablePermissiveRule] = ActionRiskLevel.High,
            [AdOnboardingBulkProvision] = ActionRiskLevel.High
        };

    public static IReadOnlyCollection<string> AllCodes => MinimumRiskByCode.Keys;

    public static bool IsWhitelisted(string actionCode) => MinimumRiskByCode.ContainsKey(actionCode);

    public static ActionRiskLevel GetMinimumRiskLevel(string actionCode)
    {
        if (!MinimumRiskByCode.TryGetValue(actionCode, out var risk))
        {
            throw new ArgumentException($"ActionCode '{actionCode}' is not in the compiled whitelist.", nameof(actionCode));
        }

        return risk;
    }
}

public sealed record ActionEnvelope(
    Guid EnvelopeId,
    Guid TenantId,
    Guid SiteId,
    string ActionCode,
    IReadOnlyDictionary<string, string> Parameters,
    Guid? TargetObjectGuid,
    long? PreconditionUsnChanged,
    ActionRiskLevel RiskLevel,
    string Nonce,
    DateTimeOffset IssuedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    Guid RequestedByUserId);

public sealed record PasskeyApprovalProof(
    Guid ApproverUserId,
    string CredentialIdBase64Url,
    string AuthenticatorDataBase64Url,
    string ClientDataJsonBase64Url,
    string SignatureBase64Url,
    DateTimeOffset SignedAtUtc);

public sealed record SignedActionEnvelope(
    ActionEnvelope Envelope,
    string PlatformEd25519SignatureBase64,
    IReadOnlyList<PasskeyApprovalProof> PasskeyApprovals);

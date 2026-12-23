using System.Text.Json;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Contracts.Agent;

namespace Sanad.SiteSensor.Handlers;

public sealed record GpoNativeDescriptor(
    Guid GpoGuid,
    string DisplayName,
    bool AuthenticatedUsersHasRead,
    IReadOnlyList<string> ApplyPrincipals,
    IReadOnlyList<string> LinkedOuDns);

/// <summary>
/// Typed abstraction over Windows GroupPolicy RSAT operations (zero dynamic PowerShell string execution).
/// Enforces MASTER_BLUEPRINT Section 7.2:
/// - Never touches Default Domain Policy or customer-authored non-SANAD GPOs
/// - Canary link preserves MS16-072 'Authenticated Users' Read permission
/// - Instant 1-second Unlink rollback
/// </summary>
public interface IGpoManagementSession
{
    string DelegatedRootOuDn { get; }
    Task<GpoNativeDescriptor?> GetGpoByGuidAsync(Guid gpoGuid, CancellationToken cancellationToken);
    Task<GpoNativeDescriptor?> GetGpoByNameAsync(string displayName, CancellationToken cancellationToken);
    Task<GpoNativeDescriptor> CreateSanadTemplateGpoAsync(string displayName, string templateId, CancellationToken cancellationToken);
    Task<GpoNativeDescriptor> LinkWithCanaryFilterAsync(Guid gpoGuid, string targetOuDn, string canaryGroupSamAccountName, CancellationToken cancellationToken);
    Task<GpoNativeDescriptor> PromoteCanaryToFullOuAsync(Guid gpoGuid, string targetOuDn, CancellationToken cancellationToken);
    Task<GpoNativeDescriptor> UnlinkFromOuAsync(Guid gpoGuid, string targetOuDn, CancellationToken cancellationToken);
}

public static class CompiledGpoCanaryHandlers
{
    public const string SanadPrefix = "SANAD-";
    private const string DefaultDomainPolicyGuid = "31B2F340-016D-11D2-945F-00C04FB984F9";
    private const string DefaultDcPolicyGuid = "6AC1786C-016F-11D2-945F-00C04FB984F9";

    public static IReadOnlyList<ICompiledActionHandler> CreateAll(IGpoManagementSession gpoSession)
    {
        ArgumentNullException.ThrowIfNull(gpoSession);
        return
        [
            new GpoCreateFromTemplateHandler(gpoSession),
            new GpoLinkCanaryHandler(gpoSession),
            new GpoPromoteHandler(gpoSession),
            new GpoUnlinkRollbackHandler(gpoSession)
        ];
    }

    internal static Result ValidateSanadOwnedGpo(GpoNativeDescriptor gpo)
    {
        var guidStr = gpo.GpoGuid.ToString("D");
        if (guidStr.Equals(DefaultDomainPolicyGuid, StringComparison.OrdinalIgnoreCase) ||
            guidStr.Equals(DefaultDcPolicyGuid, StringComparison.OrdinalIgnoreCase) ||
            !gpo.DisplayName.StartsWith(SanadPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return Result.Failure(SanadError.Forbidden(
                $"Safety policy violation: Refusing to modify non-Sanad or built-in GPO '{gpo.DisplayName}'. Sanad only manages 'SANAD-*' policies."));
        }

        return Result.Success();
    }
}

public sealed class GpoCreateFromTemplateHandler(IGpoManagementSession gpoSession) : ICompiledActionHandler
{
    public string ActionCode => ActionCodeCatalog.GpoCreateFromTemplate;

    public async Task<Result<ActionExecutionOutcome>> DryRunAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        if (!envelope.Parameters.TryGetValue("templateId", out var templateId) || string.IsNullOrWhiteSpace(templateId))
        {
            return Result.Failure<ActionExecutionOutcome>(SanadError.Validation("GPO.MissingTemplate", "templateId is required."));
        }

        if (!envelope.Parameters.TryGetValue("gpoDisplayName", out var name) ||
            !name.StartsWith(CompiledGpoCanaryHandlers.SanadPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return Result.Failure<ActionExecutionOutcome>(
                SanadError.Validation("GPO.InvalidPrefix", "GPO display name must start with 'SANAD-'."));
        }

        var existing = await gpoSession.GetGpoByNameAsync(name.Trim(), cancellationToken);
        if (existing is not null)
        {
            return Result.Failure<ActionExecutionOutcome>(SanadError.Conflict("GPO.AlreadyExists", $"GPO '{name}' already exists."));
        }

        return Result.Success(new ActionExecutionOutcome(
            false,
            $"Dry-Run: Will create unlinked hardening GPO '{name.Trim()}' from template '{templateId.Trim()}'.",
            null,
            null,
            null));
    }

    public async Task<Result<ActionExecutionOutcome>> ExecuteAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var dry = await DryRunAsync(envelope, cancellationToken);
        if (dry.IsFailure) return dry;

        var created = await gpoSession.CreateSanadTemplateGpoAsync(
            envelope.Parameters["gpoDisplayName"].Trim(),
            envelope.Parameters["templateId"].Trim(),
            cancellationToken);

        return Result.Success(new ActionExecutionOutcome(
            true,
            $"Created hardening GPO '{created.DisplayName}' ({created.GpoGuid:D}).",
            null,
            JsonSerializer.Serialize(created),
            null));
    }
}

public sealed class GpoLinkCanaryHandler(IGpoManagementSession gpoSession) : ICompiledActionHandler
{
    public string ActionCode => ActionCodeCatalog.GpoLinkCanary;

    public async Task<Result<ActionExecutionOutcome>> DryRunAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var validated = await ValidateAsync(envelope, cancellationToken);
        if (validated.IsFailure) return Result.Failure<ActionExecutionOutcome>(validated.Error);

        return Result.Success(new ActionExecutionOutcome(
            false,
            $"Dry-Run: Will link '{validated.Value.Gpo.DisplayName}' to '{validated.Value.TargetOuDn}' scoped to Canary group '{validated.Value.CanaryGroup}' (preserving MS16-072 Authenticated Users Read).",
            JsonSerializer.Serialize(validated.Value.Gpo),
            null,
            null));
    }

    public async Task<Result<ActionExecutionOutcome>> ExecuteAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var validated = await ValidateAsync(envelope, cancellationToken);
        if (validated.IsFailure) return Result.Failure<ActionExecutionOutcome>(validated.Error);

        var updated = await gpoSession.LinkWithCanaryFilterAsync(
            validated.Value.Gpo.GpoGuid,
            validated.Value.TargetOuDn,
            validated.Value.CanaryGroup,
            cancellationToken);

        if (!updated.AuthenticatedUsersHasRead)
        {
            throw new InvalidOperationException("MS16-072 safety check failed: Authenticated Users Read permission must remain enabled on Canary GPO.");
        }

        return Result.Success(new ActionExecutionOutcome(
            true,
            $"Linked Canary GPO '{updated.DisplayName}' to '{validated.Value.TargetOuDn}' (Canary group: '{validated.Value.CanaryGroup}').",
            JsonSerializer.Serialize(validated.Value.Gpo),
            JsonSerializer.Serialize(updated),
            null));
    }

    private async Task<Result<(GpoNativeDescriptor Gpo, string TargetOuDn, string CanaryGroup)>> ValidateAsync(
        ActionEnvelope envelope,
        CancellationToken cancellationToken)
    {
        if (!envelope.TargetObjectGuid.HasValue)
        {
            return Result.Failure<(GpoNativeDescriptor, string, string)>(SanadError.Validation("GPO.MissingGuid", "TargetObjectGuid is required."));
        }

        if (!envelope.Parameters.TryGetValue("targetOuDn", out var targetOu) ||
            !SecurityInputSanitizer.IsWithinDelegatedOuScope(targetOu, gpoSession.DelegatedRootOuDn))
        {
            return Result.Failure<(GpoNativeDescriptor, string, string)>(
                SanadError.Forbidden("targetOuDn is missing or outside delegated OU scope."));
        }

        if (!envelope.Parameters.TryGetValue("canaryGroupSam", out var canaryGroup) || string.IsNullOrWhiteSpace(canaryGroup))
        {
            return Result.Failure<(GpoNativeDescriptor, string, string)>(
                SanadError.Validation("GPO.MissingCanaryGroup", "canaryGroupSam is required for staged Canary rollout."));
        }

        var gpo = await gpoSession.GetGpoByGuidAsync(envelope.TargetObjectGuid.Value, cancellationToken);
        if (gpo is null)
        {
            return Result.Failure<(GpoNativeDescriptor, string, string)>(SanadError.NotFound("GPO.NotFound", "Target GPO not found."));
        }

        var ownership = CompiledGpoCanaryHandlers.ValidateSanadOwnedGpo(gpo);
        return ownership.IsFailure
            ? Result.Failure<(GpoNativeDescriptor, string, string)>(ownership.Error)
            : Result.Success((gpo, targetOu.Trim(), canaryGroup.Trim()));
    }
}

public sealed class GpoPromoteHandler(IGpoManagementSession gpoSession) : ICompiledActionHandler
{
    public string ActionCode => ActionCodeCatalog.GpoPromote;

    public async Task<Result<ActionExecutionOutcome>> DryRunAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var check = await ValidateAsync(envelope, cancellationToken);
        if (check.IsFailure) return Result.Failure<ActionExecutionOutcome>(check.Error);

        return Result.Success(new ActionExecutionOutcome(
            false,
            $"Dry-Run: Will promote Canary GPO '{check.Value.Gpo.DisplayName}' to full OU '{check.Value.TargetOuDn}'.",
            JsonSerializer.Serialize(check.Value.Gpo),
            null,
            null));
    }

    public async Task<Result<ActionExecutionOutcome>> ExecuteAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var check = await ValidateAsync(envelope, cancellationToken);
        if (check.IsFailure) return Result.Failure<ActionExecutionOutcome>(check.Error);

        var updated = await gpoSession.PromoteCanaryToFullOuAsync(check.Value.Gpo.GpoGuid, check.Value.TargetOuDn, cancellationToken);
        return Result.Success(new ActionExecutionOutcome(
            true,
            $"Promoted GPO '{updated.DisplayName}' across '{check.Value.TargetOuDn}'.",
            JsonSerializer.Serialize(check.Value.Gpo),
            JsonSerializer.Serialize(updated),
            null));
    }

    private async Task<Result<(GpoNativeDescriptor Gpo, string TargetOuDn)>> ValidateAsync(
        ActionEnvelope envelope,
        CancellationToken cancellationToken)
    {
        if (!envelope.TargetObjectGuid.HasValue)
        {
            return Result.Failure<(GpoNativeDescriptor, string)>(SanadError.Validation("GPO.MissingGuid", "TargetObjectGuid is required."));
        }

        if (!envelope.Parameters.TryGetValue("targetOuDn", out var targetOu) ||
            !SecurityInputSanitizer.IsWithinDelegatedOuScope(targetOu, gpoSession.DelegatedRootOuDn))
        {
            return Result.Failure<(GpoNativeDescriptor, string)>(SanadError.Forbidden("targetOuDn is outside delegated OU scope."));
        }

        var gpo = await gpoSession.GetGpoByGuidAsync(envelope.TargetObjectGuid.Value, cancellationToken);
        if (gpo is null) return Result.Failure<(GpoNativeDescriptor, string)>(SanadError.NotFound("GPO.NotFound", "Target GPO not found."));

        var ownership = CompiledGpoCanaryHandlers.ValidateSanadOwnedGpo(gpo);
        return ownership.IsFailure
            ? Result.Failure<(GpoNativeDescriptor, string)>(ownership.Error)
            : Result.Success((gpo, targetOu.Trim()));
    }
}

public sealed class GpoUnlinkRollbackHandler(IGpoManagementSession gpoSession) : ICompiledActionHandler
{
    public string ActionCode => ActionCodeCatalog.GpoUnlink;

    public async Task<Result<ActionExecutionOutcome>> DryRunAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        if (!envelope.TargetObjectGuid.HasValue ||
            !envelope.Parameters.TryGetValue("targetOuDn", out var targetOu) ||
            !SecurityInputSanitizer.IsWithinDelegatedOuScope(targetOu, gpoSession.DelegatedRootOuDn))
        {
            return Result.Failure<ActionExecutionOutcome>(SanadError.Forbidden("Invalid GPO GUID or targetOuDn outside delegated OU."));
        }

        var gpo = await gpoSession.GetGpoByGuidAsync(envelope.TargetObjectGuid.Value, cancellationToken);
        if (gpo is null) return Result.Failure<ActionExecutionOutcome>(SanadError.NotFound("GPO.NotFound", "Target GPO not found."));

        var ownership = CompiledGpoCanaryHandlers.ValidateSanadOwnedGpo(gpo);
        if (ownership.IsFailure) return Result.Failure<ActionExecutionOutcome>(ownership.Error);

        return Result.Success(new ActionExecutionOutcome(
            false,
            $"Dry-Run: Will immediately unlink '{gpo.DisplayName}' from '{targetOu.Trim()}' (1-second rollback; GPO preserved).",
            JsonSerializer.Serialize(gpo),
            null,
            null));
    }

    public async Task<Result<ActionExecutionOutcome>> ExecuteAsync(ActionEnvelope envelope, CancellationToken cancellationToken)
    {
        var dry = await DryRunAsync(envelope, cancellationToken);
        if (dry.IsFailure) return dry;

        var gpo = (await gpoSession.GetGpoByGuidAsync(envelope.TargetObjectGuid!.Value, cancellationToken))!;
        var targetOu = envelope.Parameters["targetOuDn"].Trim();
        var updated = await gpoSession.UnlinkFromOuAsync(gpo.GpoGuid, targetOu, cancellationToken);

        return Result.Success(new ActionExecutionOutcome(
            true,
            $"Unlinked '{updated.DisplayName}' from '{targetOu}'.",
            JsonSerializer.Serialize(gpo),
            JsonSerializer.Serialize(updated),
            null));
    }
}

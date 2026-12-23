namespace Sanad.Modules.Directory.Contracts;

public enum GpoCollisionKind
{
    None = 0,
    SameValueRedundant = 1,
    ValueOverridden = 2,
    SecurityHardeningDowngraded = 3
}

public sealed record GpoOuBlockInheritanceRuleDto(
    string OuDistinguishedName,
    bool BlockInheritance);

public sealed record GpoRsopEvaluationRequestDto(
    string TargetPrincipalOrComputerName,
    string TargetOuDistinguishedName,
    GpoPolicyScope Scope,
    IReadOnlyList<string> AdditionalSecurityGroups,
    IReadOnlyList<GpoOuBlockInheritanceRuleDto>? BlockInheritanceFlags = null);

public sealed record AppliedGpoChainStepDto(
    int PrecedenceRank, // 1 = highest winning priority (applied last in Windows LSDOU)
    Guid GpoGuid,
    string GpoDisplayName,
    string LinkedContainerDn,
    bool IsEnforced,
    bool IsSanadManaged,
    bool HasExternalDrift,
    bool WasSkippedDueToFilterOrBlock,
    string EvaluationReasonAr);

public sealed record GpoPolicyCollisionDto(
    string SettingKey,
    string SettingNameAr,
    GpoCollisionKind Kind,
    string WinningGpoName,
    string WinningValue,
    string OverriddenGpoName,
    string OverriddenValue,
    string ExplanationAr);

public sealed record EffectiveGpoSettingResultDto(
    string SettingKey,
    string SettingNameEn,
    string SettingNameAr,
    string EffectiveValue,
    string WinningGpoName,
    bool WinningGpoIsEnforced,
    bool WinningGpoHasExternalDrift,
    bool HasConflict,
    IReadOnlyList<string> OverriddenGpoNames);

public sealed record GpoRsopReportDto(
    string TargetName,
    string TargetOuDistinguishedName,
    GpoPolicyScope Scope,
    IReadOnlyList<string> ResolvedSecurityTokenPrincipals,
    IReadOnlyList<AppliedGpoChainStepDto> AppliedGpoOrder,
    IReadOnlyList<EffectiveGpoSettingResultDto> EffectiveSettings,
    IReadOnlyList<GpoPolicyCollisionDto> Collisions,
    int SecurityDowngradeCollisionCount);

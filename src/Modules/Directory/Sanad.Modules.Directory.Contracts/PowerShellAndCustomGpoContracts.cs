namespace Sanad.Modules.Directory.Contracts;

public enum ScriptRiskTier
{
    Low = 0,
    Medium = 1,
    High = 2
}

public sealed record PowerShellGuardAssessment(
    bool Allowed,
    ScriptRiskTier RiskTier,
    bool RequiresTwoPersonApproval,
    IReadOnlyList<string> BlockedReasons,
    IReadOnlyList<string> Warnings,
    string ScriptSha256Hex);

public sealed record CustomGpoRuleInput(
    string DisplayName,
    string TargetOuDn,
    string Scope,
    string RegistryHive,
    string RegistryPath,
    string ValueName,
    string ValueType,
    string ValueData,
    string? Description = null);

public sealed record CustomGpoValidationResult(
    bool IsValid,
    IReadOnlyList<string> Errors,
    string CompiledPolicyHashHex);

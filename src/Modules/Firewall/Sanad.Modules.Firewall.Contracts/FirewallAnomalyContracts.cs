namespace Sanad.Modules.Firewall.Contracts;

/// <summary>
/// Formal Al-Shaer &amp; Hamed 5-Tuple Firewall Policy Anomaly Classification.
/// </summary>
public enum FirewallRuleAnomalyKind
{
    /// <summary>Rule B is completely covered by earlier Rule A with DIFFERENT action — Rule B is dead code and NEVER executes!</summary>
    Shadowing = 1,
    /// <summary>Rule B is completely covered by earlier Rule A with SAME action — Rule B is dead/redundant bloat.</summary>
    Redundancy = 2,
    /// <summary>Rule A and Rule B partially intersect with DIFFERENT actions — partial security bypass risk depending on order!</summary>
    CorrelationConflict = 3,
    /// <summary>Later Rule B is a strict superset of earlier Rule A with DIFFERENT action (valid exception, but requires review).</summary>
    Generalization = 4
}

public sealed record FirewallRuleAnomalyDto(
    FirewallRuleAnomalyKind Kind,
    string Severity, // "Critical", "High", "Medium", "Low"
    int PrecedingPolicyId,
    string PrecedingPolicyName,
    string PrecedingAction,
    int AffectedPolicyId,
    string AffectedPolicyName,
    string AffectedAction,
    string OverlappingSourceRange,
    string OverlappingDestinationRange,
    string OverlappingPorts,
    string ExplanationAr,
    string RecommendedActionAr);

public sealed record FirewallAnomalyAnalysisReportDto(
    string VendorName,
    string DeviceHostname,
    int TotalEnabledRulesAnalyzed,
    int ShadowedRulesCount,
    int CorrelationConflictsCount,
    int RedundantRulesCount,
    IReadOnlyList<FirewallRuleAnomalyDto> Anomalies);

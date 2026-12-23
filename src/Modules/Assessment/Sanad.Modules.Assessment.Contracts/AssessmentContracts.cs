using Sanad.BuildingBlocks.SharedKernel;

namespace Sanad.Modules.Assessment.Contracts;

public enum FindingSeverity
{
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
}

public sealed record ComplianceControlRefDto(
    string FrameworkCode, // "FRA_CBE", "NCA_ECC", "CIS_IG1"
    string ControlId,
    string ControlTitleAr);

public sealed record AssessmentFindingDto(
    string RuleId,
    string DomainCategory, // "ActiveDirectory", "GroupPolicy", "Firewall", "NetworkRadar", "Backup"
    FindingSeverity Severity,
    string TitleAr,
    string TitleEn,
    string WhyItMattersAr,
    string RawEvidenceJson,
    string RemediationAr,
    string? RecommendedActionCode,
    IReadOnlyList<ComplianceControlRefDto> ComplianceMappings);

public sealed record FrameworkComplianceScoreDto(
    string FrameworkCode,
    string FrameworkNameAr,
    int TotalApplicableControls,
    int PassedControls,
    int CompliancePercentage);

public sealed record SiteAssessmentReportDto(
    Guid AssessmentId,
    TenantId TenantId,
    SiteId SiteId,
    int RansomwareReadinessScore,
    int TotalRulesEvaluated,
    int PassedRulesCount,
    IReadOnlyList<AssessmentFindingDto> Findings,
    IReadOnlyList<FrameworkComplianceScoreDto> ComplianceScores,
    DateTimeOffset EvaluatedAtUtc);

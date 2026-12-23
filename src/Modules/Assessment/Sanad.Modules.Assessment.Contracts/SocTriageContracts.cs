namespace Sanad.Modules.Assessment.Contracts;

public enum SocIncidentStatus
{
    Open = 0,
    Investigating = 1,
    Contained = 2,
    Resolved = 3,
    FalsePositive = 4
}

public sealed record SocPlaybookDefinition(
    string Id,
    string NameAr,
    string NameEn,
    string MitreTechnique,
    string RiskTier,
    string CompiledActionCode,
    IReadOnlyList<string> DryRunStepsAr,
    bool RequiresTwoPersonApproval);

public sealed record SocPlaybookExecutionPlan(
    bool IsValid,
    string? Error,
    string PlaybookId,
    string CompiledActionCode,
    string SanitizedTarget,
    string RiskTier,
    bool RequiresTwoPersonApproval,
    IReadOnlyList<string> DryRunDiffLines);

public sealed record DeterministicIocHit(
    string Id,
    string Severity,
    string Category,
    string Indicator,
    string AssetOrSource,
    string MitreTechnique,
    string RecommendedPlaybookId,
    string SummaryAr);

public sealed record IocHuntSnapshotInput(
    IReadOnlyList<(string Ip, string HostName, bool DomainJoined, bool LlmnrObserved)> NetworkAssets,
    IReadOnlyList<(string SamAccountName, bool Enabled, int InactiveDays, bool IsShadowAdmin)> DirectoryUsers,
    IReadOnlyList<(string RuleName, string SourceZone, string DestZone, bool AnyAny, bool IpsEnabled)> FirewallRules,
    IReadOnlyList<(string JobName, bool DomainJoinedHost, bool ImmutableRepo, int DaysSinceSuccess)> BackupJobs,
    string? CustomIndicatorQuery = null);

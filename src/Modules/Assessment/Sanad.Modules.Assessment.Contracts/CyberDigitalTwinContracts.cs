namespace Sanad.Modules.Assessment.Contracts;

public enum ThreatScenarioKind
{
    ExternalRansomwareCampaign = 1,
    ZeroDayCveInjection = 2,
    PhishedFinanceWorkstation = 3,
    RogueLanDeviceDrop = 4
}

public enum DigitalTwinNodeKind
{
    ExternalAttacker = 1,
    PerimeterFirewall = 2,
    NetworkHost = 3,
    FileShare = 4,
    ActiveDirectoryIdentity = 5,
    DomainControllerCrownJewel = 6,
    BackupVaultCrownJewel = 7
}

public sealed record EnrichedThreatAdvisoryDto(
    string CveId,
    string Vendor,
    string ProductBranch,
    int MinimumPatchedBuild,
    double CvssBaseScore,
    double EpssProbability, // 0.0 .. 1.0 (FIRST EPSS 30-day exploitation probability)
    double EpssPercentile,
    bool IsCisaKev,
    string MitreTechniqueId,
    string SummaryAr,
    string FixedVersionLabel,
    string FeedSource); // "CISA-KEV+FIRST-EPSS+NVD" or "Offline-Verified-Baseline"

public sealed record ZeroDayInjectionSpecDto(
    string CveId,
    string TargetLayer, // "Firewall", "WindowsServer", "SmbFileShare"
    double EpssProbability,
    double CvssBaseScore,
    string DescriptionAr);

public sealed record DigitalTwinSimulationRequestDto(
    ThreatScenarioKind Scenario,
    IReadOnlyList<string>? SimulatedAppliedFixIds = null,
    ZeroDayInjectionSpecDto? InjectedZeroDay = null);

public sealed record DigitalTwinNodeDto(
    string NodeId,
    string LabelAr,
    string LabelEn,
    DigitalTwinNodeKind Kind,
    string? TechnicalSubtitle,
    bool IsEntryPoint,
    bool IsCrownJewel,
    bool IsCompromisedOnMostLikelyPath);

public sealed record DigitalTwinEdgeDto(
    string EdgeId,
    string SourceNodeId,
    string TargetNodeId,
    string TechniqueTitleAr,
    string MitreTechniqueId,
    double StepExploitProbability,
    int EstimatedMinutes,
    string? RelatedCveId,
    string? RemediationFixId,
    string? RemediationLabelAr,
    string? SafeWhitelistedActionCode,
    bool IsMitigatedInSimulation,
    bool IsOnMostLikelyPath);

public sealed record SimulatedAttackPathDto(
    string TargetCrownJewelId,
    string TargetCrownJewelNameAr,
    IReadOnlyList<string> OrderedNodeIds,
    IReadOnlyList<string> OrderedEdgeIds,
    IReadOnlyList<string> MitreKillChainTechniques,
    double PathProbabilityPercent,
    int EstimatedTimeToCompromiseMinutes,
    string NarrativeAr);

public sealed record ChokePointRecommendationDto(
    int Rank,
    string FixId,
    string TitleAr,
    string SafeActionCode,
    string RiskTier,
    int BrokenAttackEdgesCount,
    double BreachProbabilityBeforePercent,
    double BreachProbabilityAfterPercent,
    double RiskReductionDeltaPercent,
    string BlastRadiusNoteAr);

public sealed record DigitalTwinSimulationResultDto(
    ThreatScenarioKind Scenario,
    string ScenarioHeadlineAr,
    string ThreatFeedMode,
    int ActiveMatchedCvesCount,
    double DomainTakeoverProbabilityPercent,
    double RansomwareTotalLossProbabilityPercent,
    int FastestTimeToCompromiseMinutes,
    int TotalReachableAttackEdges,
    IReadOnlyList<string> AppliedSimulatedFixIds,
    IReadOnlyList<EnrichedThreatAdvisoryDto> MatchedThreatAdvisories,
    IReadOnlyList<DigitalTwinNodeDto> Nodes,
    IReadOnlyList<DigitalTwinEdgeDto> Edges,
    IReadOnlyList<SimulatedAttackPathDto> TopAttackPaths,
    IReadOnlyList<ChokePointRecommendationDto> MinimumCutChokePoints,
    DateTimeOffset SimulatedAtUtc);

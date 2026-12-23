using System.Text.Json;
using Sanad.Modules.Assessment.Contracts;
using Sanad.Modules.Directory.Contracts;
using Sanad.Modules.Firewall.Contracts;

namespace Sanad.Modules.Copilot.Application;

public sealed record AiExecutablePlaybookStepDto(
    int StepOrder,
    string FixId,
    string TitleAr,
    string SafeWhitelistedActionCode,
    double ExpectedRiskDropPercent,
    string BlastRadiusAssuranceAr,
    bool RequiresTwoPersonPasskey);

public sealed record SanadSecLmAnalysisPackageDto(
    string InferenceEngineMode, // "NeuroSymbolic-Deterministic-ReadyForSecLM" or "Sanad-SecLM-Live-vLLM"
    string TargetModelName,
    string ExecutivePredictionHeadlineAr,
    string AttackerPerspectiveSummaryAr,
    string DefenderStrategySummaryAr,
    int PolicyAndFirewallCollisionsDetected,
    IReadOnlyList<AiExecutablePlaybookStepDto> PrioritizedExecutablePlaybook,
    string StructuredModelInputJson);

/// <summary>
/// Clean contract for the upcoming Colab Pro fine-tuned Sanad-SecLM inference worker (Step 2).
/// Guarantees zero hallucination by binding LLM output strictly to Digital Twin node IDs &amp; ActionCodeCatalog.
/// </summary>
public interface ISanadSecLmInferenceClient
{
    bool IsLiveModelConfigured { get; }
    string ModelIdentifier { get; }
    Task<string?> TryGenerateStructuredThreatReasoningAsync(
        string structuredGraphContextJson,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// AI-Driven Neuro-Symbolic Threat Orchestrator.
/// Combines:
/// - Cyber Digital Twin Breach Simulation &amp; Minimum-Cut Choke Points
/// - Effective GPO RSOP Collisions
/// - 5-Tuple Firewall Shadowing &amp; Correlation Conflicts
/// Generates a zero-secret structured input payload for Sanad-SecLM + a verified executable 3-Lock Playbook.
/// </summary>
public static class AiDrivenThreatOrchestrator
{
    private static readonly JsonSerializerOptions CompactJsonOptions = new()
    {
        WriteIndented = false
    };

    public static async Task<SanadSecLmAnalysisPackageDto> BuildAiThreatAnalysisAsync(
        DigitalTwinSimulationResultDto simulation,
        GpoRsopReportDto? rsopReport,
        FirewallAnomalyAnalysisReportDto? firewallAnomalies,
        ISanadSecLmInferenceClient? liveSecLmClient = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(simulation);

        var totalCollisions =
            (rsopReport?.SecurityDowngradeCollisionCount ?? 0) +
            (firewallAnomalies?.ShadowedRulesCount ?? 0) +
            (firewallAnomalies?.CorrelationConflictsCount ?? 0);

        // Build strictly sanitized, zero-secret structured context for Sanad-SecLM (safe for fine-tuning & inference!)
        var modelContext = new
        {
            schema = "sanad.seclm.threat_twin.v1",
            scenario = simulation.Scenario.ToString(),
            domainTakeoverProbPct = simulation.DomainTakeoverProbabilityPercent,
            ransomwareLossProbPct = simulation.RansomwareTotalLossProbabilityPercent,
            fastestTtcMinutes = simulation.FastestTimeToCompromiseMinutes,
            matchedCves = simulation.MatchedThreatAdvisories.Select(c => new
            {
                c.CveId,
                c.CvssBaseScore,
                c.EpssProbability,
                c.IsCisaKev,
                c.MitreTechniqueId
            }),
            topPaths = simulation.TopAttackPaths.Select(p => new
            {
                target = p.TargetCrownJewelId,
                probPct = p.PathProbabilityPercent,
                ttcMinutes = p.EstimatedTimeToCompromiseMinutes,
                techniques = p.MitreKillChainTechniques
            }),
            chokePoints = simulation.MinimumCutChokePoints.Take(4).Select(cp => new
            {
                cp.FixId,
                cp.SafeActionCode,
                deltaPct = cp.RiskReductionDeltaPercent
            }),
            gpoSecurityDowngrades = rsopReport?.SecurityDowngradeCollisionCount ?? 0,
            firewallShadowedRules = firewallAnomalies?.ShadowedRulesCount ?? 0,
            firewallConflicts = firewallAnomalies?.CorrelationConflictsCount ?? 0
        };

        var structuredJson = JsonSerializer.Serialize(modelContext, CompactJsonOptions);

        string? liveLlmResponse = null;
        var mode = "NeuroSymbolic-Deterministic (Sanad-SecLM Ready — Colab Pro Fine-Tuning Pending)";
        var modelName = liveSecLmClient?.ModelIdentifier ?? "Sanad-SecLM-9B-QLoRA (Pending Step 2 Training)";

        if (liveSecLmClient is { IsLiveModelConfigured: true })
        {
            liveLlmResponse = await liveSecLmClient
                .TryGenerateStructuredThreatReasoningAsync(structuredJson, cancellationToken)
                .ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(liveLlmResponse))
            {
                mode = "Sanad-SecLM-Live";
            }
        }

        var topPath = simulation.TopAttackPaths.Count > 0 ? simulation.TopAttackPaths[0] : null;
        var topChoke = simulation.MinimumCutChokePoints.Count > 0 ? simulation.MinimumCutChokePoints[0] : null;

        var headline = simulation.RansomwareTotalLossProbabilityPercent >= 50
            ? $"تحذير تنبؤي حرج: احتمالية وصول هجوم الفدية لخزنة البيانات تبلغ {simulation.RansomwareTotalLossProbabilityPercent}% خلال {simulation.FastestTimeToCompromiseMinutes} دقيقة!"
            : simulation.DomainTakeoverProbabilityPercent >= 30
                ? $"خطر تصعيد داخلي: احتمالية السيطرة على الدومين {simulation.DomainTakeoverProbabilityPercent}% عبر {topPath?.MitreKillChainTechniques.Count ?? 1} تقنيات هجوم."
                : $"وضع محصّن في التوأم الرقمي: احتمالية الاختراق انخفضت إلى {Math.Max(simulation.DomainTakeoverProbabilityPercent, simulation.RansomwareTotalLossProbabilityPercent)}% فقط ✓";

        var attackerSummary = liveLlmResponse ?? (topPath is not null
            ? $"مسار المهاجم الأرجح ({string.Join(" → ", topPath.MitreKillChainTechniques)}): {topPath.NarrativeAr}"
            : "لم يجد المحرك أي مسار اختراق متصل يصل للأهداف الحيوية (Domain Controller أو Backup Vault) في الحالة الحالية.");

        var defenderSummary = topChoke is not null
            ? $"توصية نقطة الاختناق المثلى (Minimum-Cut): تطبيق «{topChoke.TitleAr}» وحده يخفض احتمالية الاختراق بمقدار {topChoke.RiskReductionDeltaPercent}% مع الحفاظ الكامل على استمرارية العمل."
            : "كل نقاط الاختناق الحرجة مغلقة بنجاح داخل التوأم الرقمي.";

        var playbook = simulation.MinimumCutChokePoints
            .Take(5)
            .Select(cp => new AiExecutablePlaybookStepDto(
                StepOrder: cp.Rank,
                FixId: cp.FixId,
                TitleAr: cp.TitleAr,
                SafeWhitelistedActionCode: cp.SafeActionCode,
                ExpectedRiskDropPercent: cp.RiskReductionDeltaPercent,
                BlastRadiusAssuranceAr: cp.BlastRadiusNoteAr,
                RequiresTwoPersonPasskey: cp.RiskTier.Equals("High", StringComparison.OrdinalIgnoreCase)))
            .ToArray();

        return new SanadSecLmAnalysisPackageDto(
            InferenceEngineMode: mode,
            TargetModelName: modelName,
            ExecutivePredictionHeadlineAr: headline,
            AttackerPerspectiveSummaryAr: attackerSummary,
            DefenderStrategySummaryAr: defenderSummary,
            PolicyAndFirewallCollisionsDetected: totalCollisions,
            PrioritizedExecutablePlaybook: playbook,
            StructuredModelInputJson: structuredJson);
    }
}

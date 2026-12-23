namespace Sanad.Modules.Reporting.Contracts;

public sealed record ComplianceControlEvidenceRow(
    string Framework,
    string ControlId,
    string Title,
    string Status,
    string EvidenceSummary,
    string AuditChainHeadSha256,
    DateTimeOffset EvaluatedAtUtc);

public sealed record ComplianceEvidencePack(
    string TenantSlug,
    DateTimeOffset GeneratedAtUtc,
    int TotalControls,
    int CompliantControls,
    string AuditChainHeadSha256,
    IReadOnlyList<ComplianceControlEvidenceRow> Controls);

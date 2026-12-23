using System.Text.Json;

namespace Sanad.Modules.AgentGateway.Contracts;

public enum McpToolGovernanceMode
{
    ReadOnly = 0,
    ApprovalGated = 1
}

public sealed record McpToolDescriptor(
    string Name,
    string TitleAr,
    string DescriptionAr,
    McpToolGovernanceMode GovernanceMode,
    string RiskTier,
    string SampleArgumentsJson);

public sealed record JsonRpcRequestEnvelope(
    string JsonRpc,
    object? Id,
    string Method,
    JsonElement? Params);

public sealed record JsonRpcValidationResult(
    bool IsValid,
    int? ErrorCode,
    string? ErrorMessage);

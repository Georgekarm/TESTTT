using Sanad.BuildingBlocks.SharedKernel;

namespace Sanad.Modules.Identity.Contracts;

public static class SanadRoles
{
    public const string MspAdmin = "MspAdmin";
    public const string ItEngineer = "ItEngineer";
    public const string CustomerApprover = "CustomerApprover";
    public const string CeoViewer = "CeoViewer";

    public static bool CanApproveActions(string role) =>
        role is MspAdmin or ItEngineer or CustomerApprover;
}

public sealed record PasskeyCredentialSummary(
    Guid CredentialRecordId,
    Guid UserId,
    TenantId TenantId,
    string CredentialIdBase64Url,
    byte[] PublicKeySpki,
    uint SignCount,
    bool IsActive);

public sealed record AuthTokenPair(
    string AccessTokenJwt,
    DateTimeOffset AccessTokenExpiresAtUtc,
    string RefreshTokenOpaque,
    DateTimeOffset RefreshTokenExpiresAtUtc);

public interface IPasskeyRegistryQueries
{
    Task<PasskeyCredentialSummary?> GetActivePasskeyAsync(
        TenantId tenantId,
        Guid userId,
        string credentialIdBase64Url,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<PasskeyCredentialSummary>> GetTenantApproverPasskeysAsync(
        TenantId tenantId,
        CancellationToken cancellationToken = default);
}

using System.Security.Cryptography;
using Sanad.BuildingBlocks.Crypto;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Contracts.Agent;

namespace Sanad.Modules.Actions.Domain;

public enum ActionRequestStatus
{
    Draft = 1,
    DryRunCompleted = 2,
    AwaitingFirstPasskey = 3,
    AwaitingSecondApprover = 4,
    PlatformSigned = 5,
    Dispatched = 6,
    Executed = 7,
    Failed = 8,
    RolledBack = 9,
    Expired = 10
}

/// <summary>
/// Aggregate enforcing MASTER_BLUEPRINT Section 6:
/// Dry-Run -> Canonical RFC 8785 Hash -> Lock 1 (Engineer Passkey) -> Lock 2 (Distinct Second Approver for High Risk)
/// -> Lock 3 (Platform Ed25519 Signature) -> Dispatch -> Read-back & Rollback Snapshot.
/// </summary>
public sealed class ActionExecutionRequest : ITenantScoped
{
    private readonly List<PasskeyApprovalProof> _approvals = [];

    public Guid Id { get; private set; }
    public Guid TenantGuid { get; private set; }
    public TenantId TenantId => new(TenantGuid);
    public Guid SiteGuid { get; private set; }
    public string ActionCode { get; private set; } = string.Empty;
    public ActionRiskLevel RiskLevel { get; private set; }
    public ActionRequestStatus Status { get; private set; }
    public Guid RequestedByUserId { get; private set; }
    public ActionEnvelope? FrozenEnvelope { get; private set; }
    public string? CanonicalEnvelopeSha256Hex { get; private set; }
    public string? PlatformEd25519SignatureBase64 { get; private set; }
    public string? DryRunPreviewJson { get; private set; }
    public string? BeforeSnapshotJson { get; private set; }
    public string? AfterSnapshotJson { get; private set; }
    public DateTimeOffset CreatedAtUtc { get; private set; }
    public IReadOnlyList<PasskeyApprovalProof> Approvals => _approvals.AsReadOnly();

    private ActionExecutionRequest() { }

    public static Result<ActionExecutionRequest> CreateDraft(
        TenantId tenantId,
        SiteId siteId,
        string actionCode,
        ActionRiskLevel requestedRiskLevel,
        Guid requestedByUserId)
    {
        if (!ActionCodeCatalog.IsWhitelisted(actionCode))
        {
            return Result.Failure<ActionExecutionRequest>(
                SanadError.Validation("Actions.NotWhitelisted", $"ActionCode '{actionCode}' is forbidden (Zero Raw Shell)."));
        }

        var minimumRisk = ActionCodeCatalog.GetMinimumRiskLevel(actionCode);
        var effectiveRisk = requestedRiskLevel > minimumRisk ? requestedRiskLevel : minimumRisk;

        return Result.Success(new ActionExecutionRequest
        {
            Id = Guid.CreateVersion7(),
            TenantGuid = tenantId.Value,
            SiteGuid = siteId.Value,
            ActionCode = actionCode,
            RiskLevel = effectiveRisk,
            Status = ActionRequestStatus.Draft,
            RequestedByUserId = requestedByUserId,
            CreatedAtUtc = DateTimeOffset.UtcNow
        });
    }

    public Result RecordDryRunAndFreezeEnvelope(
        IReadOnlyDictionary<string, string> typedParameters,
        Guid? targetObjectGuid,
        long? observedUsnChanged,
        string dryRunPreviewJson,
        DateTimeOffset utcNow,
        int ttlMinutes = 10)
    {
        if (Status != ActionRequestStatus.Draft)
        {
            return Result.Failure(SanadError.Conflict("Actions.InvalidState", "Dry-Run can only be recorded from Draft state."));
        }

        var nonce = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        FrozenEnvelope = new ActionEnvelope(
            EnvelopeId: Id,
            TenantId: TenantGuid,
            SiteId: SiteGuid,
            ActionCode: ActionCode,
            Parameters: new Dictionary<string, string>(typedParameters, StringComparer.Ordinal),
            TargetObjectGuid: targetObjectGuid,
            PreconditionUsnChanged: observedUsnChanged,
            RiskLevel: RiskLevel,
            Nonce: nonce,
            IssuedAtUtc: utcNow,
            ExpiresAtUtc: utcNow.AddMinutes(ttlMinutes),
            RequestedByUserId: RequestedByUserId);

        CanonicalEnvelopeSha256Hex = CanonicalJsonSerializer.ComputeCanonicalSha256Hex(FrozenEnvelope);
        DryRunPreviewJson = dryRunPreviewJson;
        Status = RiskLevel == ActionRiskLevel.Low
            ? ActionRequestStatus.DryRunCompleted
            : ActionRequestStatus.AwaitingFirstPasskey;

        return Result.Success();
    }

    public Result RecordVerifiedPasskeyApproval(
        PasskeyApprovalProof proof,
        byte[] approverPublicKeySpki,
        uint previousSignCount,
        string expectedOrigin,
        string expectedRpId,
        DateTimeOffset utcNow,
        bool requireSecondApproverForHighRisk = true)
    {
        if (FrozenEnvelope is null)
        {
            return Result.Failure(SanadError.Conflict("Actions.NoEnvelope", "Envelope must be frozen via Dry-Run before approval."));
        }

        if (utcNow >= FrozenEnvelope.ExpiresAtUtc)
        {
            Status = ActionRequestStatus.Expired;
            return Result.Failure(SanadError.Validation("Actions.Expired", "Action envelope has expired. Run Dry-Run again."));
        }

        if (Status is not (ActionRequestStatus.AwaitingFirstPasskey or ActionRequestStatus.AwaitingSecondApprover))
        {
            return Result.Failure(SanadError.Conflict("Actions.NotAwaitingApproval", $"Action is in state '{Status}'."));
        }

        // Two-Person Rule: Same user cannot provide two approvals on the same action!
        if (_approvals.Any(a => a.ApproverUserId == proof.ApproverUserId))
        {
            return Result.Failure(SanadError.Forbidden("Two-Person Rule violation: A user cannot approve the same high-risk action twice."));
        }

        var challengeBytes = CanonicalJsonSerializer.ComputeCanonicalSha256(FrozenEnvelope);
        var verification = WebAuthnAssertionVerifier.VerifyP256Assertion(
            challengeBytes,
            expectedOrigin,
            expectedRpId,
            approverPublicKeySpki,
            previousSignCount,
            proof.AuthenticatorDataBase64Url,
            proof.ClientDataJsonBase64Url,
            proof.SignatureBase64Url);

        if (!verification.IsValid)
        {
            return Result.Failure(SanadError.Unauthorized($"Passkey verification failed: {verification.FailureReason}"));
        }

        _approvals.Add(proof);

        var requiredApprovals = RiskLevel == ActionRiskLevel.High && requireSecondApproverForHighRisk ? 2 : 1;
        if (_approvals.Count < requiredApprovals)
        {
            Status = ActionRequestStatus.AwaitingSecondApprover;
        }
        else
        {
            Status = ActionRequestStatus.DryRunCompleted;
        }

        return Result.Success();
    }

    public Result<SignedActionEnvelope> ApplyPlatformEd25519Signature(
        ReadOnlySpan<byte> platformEd25519PrivateKey,
        DateTimeOffset utcNow,
        bool requireSecondApproverForHighRisk = true)
    {
        if (FrozenEnvelope is null)
        {
            return Result.Failure<SignedActionEnvelope>(SanadError.Conflict("Actions.NoEnvelope", "No frozen envelope."));
        }

        if (utcNow >= FrozenEnvelope.ExpiresAtUtc)
        {
            Status = ActionRequestStatus.Expired;
            return Result.Failure<SignedActionEnvelope>(SanadError.Validation("Actions.Expired", "Envelope expired before platform signing."));
        }

        var requiredApprovals = RiskLevel switch
        {
            ActionRiskLevel.Low => 0,
            ActionRiskLevel.Medium => 1,
            ActionRiskLevel.High => requireSecondApproverForHighRisk ? 2 : 1,
            _ => 2
        };

        if (_approvals.Count < requiredApprovals)
        {
            return Result.Failure<SignedActionEnvelope>(
                SanadError.Forbidden($"Cannot platform-sign: requires {requiredApprovals} verified Passkey approval(s), has {_approvals.Count}."));
        }

        var digest = CanonicalJsonSerializer.ComputeCanonicalSha256(FrozenEnvelope);
        var signature = Ed25519Crypto.Sign(digest, platformEd25519PrivateKey);
        PlatformEd25519SignatureBase64 = Convert.ToBase64String(signature);
        Status = ActionRequestStatus.PlatformSigned;

        return Result.Success(new SignedActionEnvelope(
            FrozenEnvelope,
            PlatformEd25519SignatureBase64,
            [.. _approvals]));
    }

    public void MarkExecuted(string? beforeSnapshotJson, string? afterSnapshotJson)
    {
        BeforeSnapshotJson = beforeSnapshotJson;
        AfterSnapshotJson = afterSnapshotJson;
        Status = ActionRequestStatus.Executed;
    }

    public void MarkRolledBack() => Status = ActionRequestStatus.RolledBack;
}

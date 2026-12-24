using System.Security.Cryptography;
using Sanad.BuildingBlocks.Crypto;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Contracts.Agent;

namespace Sanad.SiteSensor.Security;

public enum SiteSensorOperatingMode
{
    ReadOnlyAssessor = 1,
    DelegatedOperator = 2
}

public sealed record TrustedApproverKey(
    Guid UserId,
    string CredentialIdBase64Url,
    byte[] PublicKeySpki,
    uint LastSignCount);

public sealed record ApproverKeyRotationRequest(
    Guid RotationId,
    Guid TenantId,
    Guid SiteId,
    string Operation, // "Add" or "Revoke"
    Guid TargetUserId,
    string TargetCredentialIdBase64Url,
    byte[] TargetPublicKeySpki,
    string Nonce,
    DateTimeOffset ExpiresAtUtc);

/// <summary>
/// Local agent cryptographic trust anchor (MASTER_BLUEPRINT Section 5.2 & 6.4).
/// Independently verifies ALL 3 locks, site binding, expiry, nonce anti-replay, and ReadOnlyAssessor hard lock
/// so even a 100% compromised Control Plane server CANNOT execute unauthorized commands on the customer network.
/// </summary>
public sealed class SiteSensorTrustStore
{
    private readonly byte[] _platformEd25519PublicKey;
    private readonly Guid _boundTenantId;
    private readonly Guid _boundSiteId;
    private readonly string _expectedOrigin;
    private readonly string _expectedRpId;
    private readonly Dictionary<string, TrustedApproverKey> _approversByCredentialId = new(StringComparer.Ordinal);
    private readonly HashSet<string> _consumedNonces = new(StringComparer.Ordinal);
    private readonly bool _requireSecondApproverForHighRisk;

    public SiteSensorOperatingMode OperatingMode { get; private set; }

    public SiteSensorTrustStore(
        byte[] platformEd25519PublicKey,
        Guid boundTenantId,
        Guid boundSiteId,
        string expectedOrigin,
        string expectedRpId,
        TrustedApproverKey initialEnrolledApprover,
        SiteSensorOperatingMode initialMode = SiteSensorOperatingMode.ReadOnlyAssessor,
        bool requireSecondApproverForHighRisk = true)
    {
        if (platformEd25519PublicKey.Length != Ed25519Crypto.PublicKeySizeBytes)
        {
            throw new ArgumentException("Platform Ed25519 public key must be 32 bytes.", nameof(platformEd25519PublicKey));
        }

        ArgumentNullException.ThrowIfNull(initialEnrolledApprover);

        _platformEd25519PublicKey = [.. platformEd25519PublicKey];
        _boundTenantId = boundTenantId;
        _boundSiteId = boundSiteId;
        _expectedOrigin = expectedOrigin;
        _expectedRpId = expectedRpId;
        OperatingMode = initialMode;
        _requireSecondApproverForHighRisk = requireSecondApproverForHighRisk;

        // Trust on Enrollment: first approver public key is pinned locally at installation time.
        _approversByCredentialId[initialEnrolledApprover.CredentialIdBase64Url] = initialEnrolledApprover;
    }

    public int RegisteredApproverCount => _approversByCredentialId.Count;

    public void EnableDelegatedOperatorMode() => OperatingMode = SiteSensorOperatingMode.DelegatedOperator;

    /// <summary>
    /// Enforces MASTER_BLUEPRINT Section 6.4: Adding or removing an approver Passkey MUST be signed
    /// by an ALREADY trusted approver's Passkey (preventing a compromised cloud server from injecting rogue keys).
    /// </summary>
    public Result ApplySignedApproverRotation(
        ApproverKeyRotationRequest request,
        PasskeyApprovalProof existingApproverProof,
        DateTimeOffset utcNow)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(existingApproverProof);

        if (request.TenantId != _boundTenantId || request.SiteId != _boundSiteId)
        {
            return Result.Failure(SanadError.Forbidden("Approver rotation request does not match bound Site/Tenant."));
        }

        if (utcNow >= request.ExpiresAtUtc)
        {
            return Result.Failure(SanadError.Validation("TrustStore.Expired", "Approver rotation request expired."));
        }

        if (_consumedNonces.Contains(request.Nonce))
        {
            return Result.Failure(SanadError.Validation("TrustStore.Replay", "Approver rotation nonce already used."));
        }

        if (!_approversByCredentialId.TryGetValue(existingApproverProof.CredentialIdBase64Url, out var sponsor) ||
            sponsor.UserId != existingApproverProof.ApproverUserId)
        {
            return Result.Failure(SanadError.Unauthorized("Approver rotation rejected: sponsor Passkey is not in local TrustStore."));
        }

        var challenge = CanonicalJsonSerializer.ComputeCanonicalSha256(request);
        var check = WebAuthnAssertionVerifier.VerifyP256Assertion(
            challenge,
            _expectedOrigin,
            _expectedRpId,
            sponsor.PublicKeySpki,
            sponsor.LastSignCount,
            existingApproverProof.AuthenticatorDataBase64Url,
            existingApproverProof.ClientDataJsonBase64Url,
            existingApproverProof.SignatureBase64Url);

        if (!check.IsValid)
        {
            return Result.Failure(SanadError.Unauthorized($"Approver rotation Passkey verification failed: {check.FailureReason}"));
        }

        _approversByCredentialId[sponsor.CredentialIdBase64Url] = sponsor with { LastSignCount = check.NewSignCount };
        _consumedNonces.Add(request.Nonce);

        if (string.Equals(request.Operation, "Add", StringComparison.OrdinalIgnoreCase))
        {
            _approversByCredentialId[request.TargetCredentialIdBase64Url] = new TrustedApproverKey(
                request.TargetUserId,
                request.TargetCredentialIdBase64Url,
                [.. request.TargetPublicKeySpki],
                0);
            return Result.Success();
        }

        if (string.Equals(request.Operation, "Revoke", StringComparison.OrdinalIgnoreCase))
        {
            if (_approversByCredentialId.Count <= 1)
            {
                return Result.Failure(SanadError.Conflict("TrustStore.LastApprover", "Cannot revoke the last remaining approver."));
            }

            _approversByCredentialId.Remove(request.TargetCredentialIdBase64Url);
            return Result.Success();
        }

        return Result.Failure(SanadError.Validation("TrustStore.UnknownOp", $"Unsupported operation '{request.Operation}'."));
    }

    public Result VerifyAndConsumeActionEnvelope(SignedActionEnvelope signedEnvelope, DateTimeOffset utcNow)
    {
        ArgumentNullException.ThrowIfNull(signedEnvelope);
        var env = signedEnvelope.Envelope;

        // 1. Hard ReadOnlyAssessor lock prevents any state mutation during 15-minute diagnostic mode
        if (OperatingMode != SiteSensorOperatingMode.DelegatedOperator)
        {
            return Result.Failure(SanadError.Forbidden(
                "SiteSensor is locked in ReadOnlyAssessor mode. Refusing all mutation commands."));
        }

        // 2. Compiled ActionCode whitelist (Zero Raw Shell)
        if (!ActionCodeCatalog.IsWhitelisted(env.ActionCode))
        {
            return Result.Failure(SanadError.Forbidden($"ActionCode '{env.ActionCode}' is not whitelisted."));
        }

        var minimumRisk = ActionCodeCatalog.GetMinimumRiskLevel(env.ActionCode);
        var effectiveRisk = env.RiskLevel > minimumRisk ? env.RiskLevel : minimumRisk;

        // 3. Site & Tenant binding
        if (env.TenantId != _boundTenantId || env.SiteId != _boundSiteId)
        {
            return Result.Failure(SanadError.Forbidden("Envelope TenantId/SiteId does not match this SiteSensor."));
        }

        // 4. Expiry
        if (utcNow >= env.ExpiresAtUtc)
        {
            return Result.Failure(SanadError.Validation("Sensor.EnvelopeExpired", "Signed envelope has expired."));
        }

        // 5. Anti-Replay Nonce
        if (string.IsNullOrWhiteSpace(env.Nonce) || _consumedNonces.Contains(env.Nonce))
        {
            return Result.Failure(SanadError.Validation("Sensor.NonceReplay", "Envelope nonce is missing or already consumed."));
        }

        // 6. Lock 1: Platform Ed25519 Signature over RFC 8785 Canonical JSON SHA-256
        byte[] platformSigBytes;
        try
        {
            platformSigBytes = Convert.FromBase64String(signedEnvelope.PlatformEd25519SignatureBase64);
        }
        catch (FormatException)
        {
            return Result.Failure(SanadError.Unauthorized("Malformed platform Ed25519 signature."));
        }

        var canonicalDigest = CanonicalJsonSerializer.ComputeCanonicalSha256(env);
        if (!Ed25519Crypto.Verify(canonicalDigest, platformSigBytes, _platformEd25519PublicKey))
        {
            return Result.Failure(SanadError.Unauthorized("Invalid platform Ed25519 signature."));
        }

        // 7. Lock 2 & Lock 3: Passkey approvals count + Two-Person distinct users check
        var requiredPasskeys = effectiveRisk switch
        {
            ActionRiskLevel.Low => 0,
            ActionRiskLevel.Medium => 1,
            ActionRiskLevel.High => _requireSecondApproverForHighRisk ? 2 : 1,
            _ => 2
        };

        var verifiedUsers = new HashSet<Guid>();
        var signCountUpdates = new List<(string CredId, uint NewCount)>();

        foreach (var approval in signedEnvelope.PasskeyApprovals)
        {
            if (!_approversByCredentialId.TryGetValue(approval.CredentialIdBase64Url, out var registered) ||
                registered.UserId != approval.ApproverUserId)
            {
                return Result.Failure(SanadError.Unauthorized(
                    $"Passkey credential '{approval.CredentialIdBase64Url}' is not registered in local TrustStore."));
            }

            var webAuthnResult = WebAuthnAssertionVerifier.VerifyP256Assertion(
                canonicalDigest,
                _expectedOrigin,
                _expectedRpId,
                registered.PublicKeySpki,
                registered.LastSignCount,
                approval.AuthenticatorDataBase64Url,
                approval.ClientDataJsonBase64Url,
                approval.SignatureBase64Url);

            if (!webAuthnResult.IsValid)
            {
                return Result.Failure(SanadError.Unauthorized(
                    $"Local Passkey signature failed: {webAuthnResult.FailureReason}"));
            }

            verifiedUsers.Add(registered.UserId);
            signCountUpdates.Add((registered.CredentialIdBase64Url, webAuthnResult.NewSignCount));
        }

        if (verifiedUsers.Count < requiredPasskeys)
        {
            return Result.Failure(SanadError.Forbidden(
                $"Insufficient distinct Passkey approvals: required {requiredPasskeys}, verified {verifiedUsers.Count}."));
        }

        // All 3 locks + invariants passed! Commit nonce and updated signCounts atomically.
        _consumedNonces.Add(env.Nonce);
        foreach (var (credId, newCount) in signCountUpdates)
        {
            _approversByCredentialId[credId] = _approversByCredentialId[credId] with { LastSignCount = newCount };
        }

        return Result.Success();
    }
}

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Sanad.Api.Gateway;
using Sanad.BuildingBlocks.Crypto;
using Sanad.BuildingBlocks.Persistence;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Contracts.Agent;
using Sanad.Modules.Actions.Domain;
using Sanad.Modules.AgentGateway.Domain;
using Sanad.Modules.Audit.Domain;
using Sanad.Modules.Identity.Application;
using Sanad.Modules.Identity.Contracts;
using Sanad.Modules.Identity.Domain;
using Sanad.Modules.Tenancy.Domain;
using Sanad.Modules.Vault.Application;
using Sanad.SiteSensor;
using Sanad.SiteSensor.Comms;
using Sanad.SiteSensor.Security;
using Sanad.SiteSensor.Storage;
using Xunit;

namespace Sanad.SecurityTests;

/// <summary>
/// Comprehensive Week 1 end-to-end verification suite covering Days 2, 3, 4, 5, and 6
/// across Tenancy/RLS, Identity/Argon2id/JWT/TOTP/Passkeys, Audit Chain, 3-Lock Actions,
/// AgentGateway mTLS/Sequence anti-replay, SiteSensor TrustStore/DPAPI Buffer, and S3 Config Vault.
/// </summary>
public sealed class Week1ComprehensiveSecurityTests
{
    private const string TestOrigin = "https://app.sanad.eg";
    private const string TestRpId = "app.sanad.eg";

    // =========================================================================
    // DAY 2: Tenancy, Revocable External Operator Grants, and RLS SQL Enforcement
    // =========================================================================

    [Fact]
    public void Day2_Tenancy_ExternalOperatorGrant_CanBeRevokedImmediately_AndRiskPolicyValidatesBounds()
    {
        var tenant = Tenant.Create("النيل للتجارة", "Nile Trading Co.");
        Assert.True(tenant.UpdateRiskPolicy(true, 10, 24, ["FRA", "NCA_ECC", "CIS_IG1"]).IsSuccess);
        Assert.True(tenant.UpdateRiskPolicy(true, 999, 24, ["FRA"]).IsFailure);

        var now = DateTimeOffset.UtcNow;
        var grant = ExternalOperatorGrant.Grant(tenant.TenantId, "sara@msp-partner.eg", "Delta MSP", Guid.NewGuid());
        Assert.True(grant.IsCurrentlyActive(now));

        grant.Revoke(now.AddMinutes(5));
        Assert.False(grant.IsCurrentlyActive(now.AddMinutes(6)));
    }

    [Fact]
    public void Day2_PostgresMigrations_MustEnforceForceRls_AndAppendOnlyAuditPermissions()
    {
        var repoRoot = FindRepoRoot();
        var migrationsDir = Path.Combine(repoRoot, "infra", "postgres", "migrations");
        var sqlFiles = Directory.GetFiles(migrationsDir, "*.sql");

        Assert.True(sqlFiles.Length >= 5, "Expected all 5 Week 1 SQL migrations to exist.");

        foreach (var file in sqlFiles)
        {
            var sql = File.ReadAllText(file);
            Assert.Contains("ENABLE ROW LEVEL SECURITY", sql, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("FORCE  ROW LEVEL SECURITY", sql, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("current_setting('app.tenant_id', true)", sql, StringComparison.OrdinalIgnoreCase);
        }

        var auditSql = File.ReadAllText(Path.Combine(migrationsDir, "003_audit_actions_rls.sql"));
        Assert.Contains("REVOKE UPDATE, DELETE ON TABLE audit.audit_entries", auditSql, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Day2_AmbientTenantContext_EnforcesNonEmptyTenantAndSystemScopeSeparation()
    {
        var ctx = new AmbientTenantContext();
        Assert.False(ctx.IsResolved);
        Assert.Throws<ArgumentException>(() => ctx.SetTenant(new TenantId(Guid.Empty)));

        var tid = TenantId.New();
        ctx.SetTenant(tid, Guid.NewGuid());
        Assert.True(ctx.IsResolved);
        Assert.Equal(tid, ctx.TenantId);
    }

    // =========================================================================
    // DAY 3: Identity (Argon2id, TOTP Replay Prevention, JWT + Refresh Reuse Compromise)
    // =========================================================================

    [Fact]
    public void Day3_Identity_Argon2idAndTotp_VerifyValidCredentials_AndBlockTotpStepReplay()
    {
        var tenantId = TenantId.New();
        var user = SanadUser.Create(tenantId, "karim@niletrading.eg", "كريم أحمد", SanadRoles.ItEngineer, "StrongSanad!Pass2026");

        Assert.True(user.VerifyPassword("StrongSanad!Pass2026"));
        Assert.False(user.VerifyPassword("WrongPassword!2026"));
        Assert.StartsWith("$argon2id$v=19$", user.PasswordHashPhc, StringComparison.Ordinal);

        var secret = TotpAuthenticator.GenerateBase32Secret();
        var now = DateTimeOffset.UtcNow;
        var code = TotpAuthenticator.ComputeCode(secret, now);

        Assert.True(TotpAuthenticator.VerifyCode(secret, code, now, lastAcceptedStep: null, out var step1));
        // Replaying the exact same 30-second TOTP step MUST fail
        Assert.False(TotpAuthenticator.VerifyCode(secret, code, now, lastAcceptedStep: step1, out _));
    }

    [Fact]
    public void Day3_Identity_RefreshTokenRotation_DetectsReuseCompromise_AndRevokesEntireFamily()
    {
        var tenantId = TenantId.New();
        var user = SanadUser.Create(tenantId, "mona@niletrading.eg", "منى حسن", SanadRoles.CustomerApprover, "StrongSanad!Pass2026");

        var jwtService = new JwtTokenService(new JwtIssuerOptions(
            "https://api.sanad.eg",
            "sanad-web",
            RandomNumberGenerator.GetBytes(32),
            TimeSpan.FromMinutes(15),
            TimeSpan.FromDays(7)));

        var now = DateTimeOffset.UtcNow;
        var familyId = Guid.NewGuid();
        var (rawToken1, hash1) = JwtTokenService.GenerateOpaqueRefreshToken();
        var record1 = RefreshTokenRecord.Issue(tenantId, user.Id, familyId, hash1, now, TimeSpan.FromDays(7));
        var family = new List<RefreshTokenRecord> { record1 };

        // Legitimate rotation 1 -> 2
        var rotate1 = jwtService.RotateRefreshToken(user, rawToken1, family, now.AddMinutes(5));
        Assert.True(rotate1.IsSuccess);
        family.Add(rotate1.Value.Replacement);
        Assert.NotEmpty(rotate1.Value.Pair.AccessTokenJwt);

        // Attacker replays already-rotated rawToken1 -> MUST fail and revoke ENTIRE family including record2!
        var replay = jwtService.RotateRefreshToken(user, rawToken1, family, now.AddMinutes(6));
        Assert.True(replay.IsFailure);
        Assert.All(family, t => Assert.True(t.IsRevoked));
    }

    // =========================================================================
    // DAY 4: Hash-Chained Audit Ledger + 3-Lock Actions & Two-Person Rule
    // =========================================================================

    [Fact]
    public void Day4_AuditChain_ValidatesIntactChain_AndDetectsExactTamperedSequence()
    {
        var tenantId = TenantId.New();
        var now = DateTimeOffset.UtcNow;

        var e1 = AuditEntry.CreateChained(tenantId, 1, HashChainCalculator.GenesisHash, Guid.NewGuid(), "Action.DryRun", """{"user":"ahmed"}""", now);
        var e2 = AuditEntry.CreateChained(tenantId, 2, e1.EntryHashSha256, Guid.NewGuid(), "Action.Approved", """{"locks":2}""", now.AddSeconds(5));
        var e3 = AuditEntry.CreateChained(tenantId, 3, e2.EntryHashSha256, Guid.NewGuid(), "Action.Executed", """{"status":"ok"}""", now.AddSeconds(10));

        var intact = AuditChainVerifier.Verify([e1, e2, e3]);
        Assert.True(intact.IsIntact);
        Assert.Equal(3, intact.CheckedEntries);

        // Tamper with sequence #2 by substituting a modified entry with wrong previous link
        var tamperedE2 = AuditEntry.CreateChained(tenantId, 2, e1.EntryHashSha256, Guid.NewGuid(), "Action.Approved", """{"locks":99}""", now.AddSeconds(5));
        var tamperedReport = AuditChainVerifier.Verify([e1, tamperedE2, e3]);
        Assert.False(tamperedReport.IsIntact);
        Assert.Equal(3, tamperedReport.FirstTamperedSequence);
    }

    [Fact]
    public void Day4_And_Day6_ThreeLockPasskeyFlow_EnforcesTwoPersonRule_ReadOnlyLock_AndApproverRotation()
    {
        var tenantId = TenantId.New();
        var siteId = SiteId.New();
        var now = DateTimeOffset.UtcNow;
        var platformKeys = Ed25519Crypto.GenerateKeyPair();

        // Create two distinct hardware-backed P-256 Passkeys (Karim = IT Engineer, Mona = Approver 2)
        using var karimKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var monaKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var karimId = Guid.NewGuid();
        var monaId = Guid.NewGuid();
        const string karimCredId = "cred-karim-winhello";
        const string monaCredId = "cred-mona-iphone";

        // 1. Create HIGH-RISK action (AD.User.Offboard) and freeze canonical envelope via Dry-Run
        var draft = ActionExecutionRequest.CreateDraft(tenantId, siteId, ActionCodeCatalog.AdUserOffboard, ActionRiskLevel.High, karimId).Value;
        Assert.True(draft.RecordDryRunAndFreezeEnvelope(
            new Dictionary<string, string> { ["samAccountName"] = "ahmed.samir", ["quarantineOu"] = "OU=Disabled,DC=nile,DC=local" },
            Guid.NewGuid(),
            observedUsnChanged: 44120,
            dryRunPreviewJson: """{"impact":"Disable user and archive 4 groups"}""",
            utcNow: now).IsSuccess);

        var challengeHash = CanonicalJsonSerializer.ComputeCanonicalSha256(draft.FrozenEnvelope!);

        // 2. Karim signs Lock 1 with his Passkey
        var karimProof = CreateRealWebAuthnProof(karimId, karimCredId, karimKey, challengeHash, TestOrigin, TestRpId, signCount: 1, uvFlag: true);
        Assert.True(draft.RecordVerifiedPasskeyApproval(karimProof, karimKey.ExportSubjectPublicKeyInfo(), 0, TestOrigin, TestRpId, now).IsSuccess);
        Assert.Equal(ActionRequestStatus.AwaitingSecondApprover, draft.Status);

        // Two-Person Rule check: Karim CANNOT approve his own High-Risk action a second time!
        var karimSecondTry = CreateRealWebAuthnProof(karimId, karimCredId, karimKey, challengeHash, TestOrigin, TestRpId, signCount: 2, uvFlag: true);
        Assert.True(draft.RecordVerifiedPasskeyApproval(karimSecondTry, karimKey.ExportSubjectPublicKeyInfo(), 1, TestOrigin, TestRpId, now).IsFailure);

        // Cannot platform-sign before Approver 2 signs!
        Assert.True(draft.ApplyPlatformEd25519Signature(platformKeys.PrivateKey, now).IsFailure);

        // 3. Mona (Approver 2) signs Lock 2
        var monaProof = CreateRealWebAuthnProof(monaId, monaCredId, monaKey, challengeHash, TestOrigin, TestRpId, signCount: 1, uvFlag: true);
        Assert.True(draft.RecordVerifiedPasskeyApproval(monaProof, monaKey.ExportSubjectPublicKeyInfo(), 0, TestOrigin, TestRpId, now).IsSuccess);

        // 4. Platform signs Lock 3 (Ed25519)
        var signedResult = draft.ApplyPlatformEd25519Signature(platformKeys.PrivateKey, now);
        Assert.True(signedResult.IsSuccess);
        var signedEnvelope = signedResult.Value;

        // 5. Local SiteSensor TrustStore verification (initialized with Karim on Enrollment -> Trust on Enrollment)
        var trustStore = new SiteSensorTrustStore(
            platformKeys.PublicKey,
            tenantId.Value,
            siteId.Value,
            TestOrigin,
            TestRpId,
            new TrustedApproverKey(karimId, karimCredId, karimKey.ExportSubjectPublicKeyInfo(), 0),
            SiteSensorOperatingMode.ReadOnlyAssessor);

        // Locked in ReadOnlyAssessor mode => MUST reject mutation!
        Assert.True(trustStore.VerifyAndConsumeActionEnvelope(signedEnvelope, now).IsFailure);

        // Enable DelegatedOperator mode -> still rejects because Mona is not yet enrolled in local TrustStore!
        trustStore.EnableDelegatedOperatorMode();
        Assert.True(trustStore.VerifyAndConsumeActionEnvelope(signedEnvelope, now).IsFailure);

        // Enroll Mona via Karim's signed rotation request (proves cloud alone cannot inject rogue approver keys!)
        var rotationReq = new ApproverKeyRotationRequest(
            Guid.NewGuid(),
            tenantId.Value,
            siteId.Value,
            "Add",
            monaId,
            monaCredId,
            monaKey.ExportSubjectPublicKeyInfo(),
            "rot-nonce-1",
            now.AddMinutes(10));
        var rotationChallenge = CanonicalJsonSerializer.ComputeCanonicalSha256(rotationReq);
        var karimRotationProof = CreateRealWebAuthnProof(karimId, karimCredId, karimKey, rotationChallenge, TestOrigin, TestRpId, signCount: 1, uvFlag: true);
        Assert.True(trustStore.ApplySignedApproverRotation(rotationReq, karimRotationProof, now).IsSuccess);
        Assert.Equal(2, trustStore.RegisteredApproverCount);

        // Now Karim signs envelope with incremented signCount = 2 so TrustStore accepts monotonic signCount
        var freshKarimProof = CreateRealWebAuthnProof(karimId, karimCredId, karimKey, challengeHash, TestOrigin, TestRpId, signCount: 2, uvFlag: true);
        var freshSignedEnvelope = signedEnvelope with { PasskeyApprovals = [freshKarimProof, monaProof] };

        Assert.True(trustStore.VerifyAndConsumeActionEnvelope(freshSignedEnvelope, now).IsSuccess);

        // Replay of the exact same envelope/nonce MUST be rejected!
        Assert.True(trustStore.VerifyAndConsumeActionEnvelope(freshSignedEnvelope, now).IsFailure);
    }

    // =========================================================================
    // DAY 5: AgentGateway Internal mTLS CA, One-Time Enrollment & Sequence Anti-Replay
    // =========================================================================

    [Fact]
    public void Day5_AgentGateway_IssuesMtlsCert_ConsumesTokenOnce_AndBlocksSequenceReplayAcrossFailover()
    {
        var tenantId = TenantId.New();
        var siteId = SiteId.New();
        var agentId = AgentId.New();
        var now = DateTimeOffset.UtcNow;

        var ca = InternalAgentCa.CreateSelfSignedRoot();
        var (tokenEntity, rawToken) = AgentEnrollmentToken.CreateOneTime(tenantId, siteId, now);

        // First consumption succeeds; second reuse fails
        Assert.True(tokenEntity.TryConsume(rawToken, now.AddMinutes(1)).IsSuccess);
        Assert.True(tokenEntity.TryConsume(rawToken, now.AddMinutes(2)).IsFailure);

        var cert = ca.IssueClientCertificate(tenantId, siteId, agentId);
        Assert.True(ca.VerifyClientCertificateSignature(cert.CertificatePem));

        var agent = RegisteredAgent.Enroll(tenantId, siteId, agentId, cert, now);
        var coordinator = new AgentSequenceCoordinator();
        var selector = new ResilientTransportSelector();

        var seq1 = selector.NextSequenceNumber();
        Assert.True(agent.AcceptMessageSequence(seq1, "gRPC", now).IsSuccess);
        Assert.True(coordinator.ValidateAndAdvance(agentId.ToString(), seq1).Accepted);

        // Simulate gRPC firewall block -> failover to SignalR WebSockets
        Assert.Equal(SensorTransportChannel.SignalRWebSockets, selector.FailoverToNextChannel());
        var seq2 = selector.NextSequenceNumber();
        Assert.True(agent.AcceptMessageSequence(seq2, "SignalR", now.AddSeconds(5)).IsSuccess);
        Assert.True(coordinator.ValidateAndAdvance(agentId.ToString(), seq2).Accepted);

        // Replay of seq1 MUST be rejected by both RegisteredAgent and AgentSequenceCoordinator
        Assert.True(agent.AcceptMessageSequence(seq1, "SignalR", now.AddSeconds(6)).IsFailure);
        Assert.False(coordinator.ValidateAndAdvance(agentId.ToString(), seq1).Accepted);

        // Revocation immediately blocks future messages
        agent.Revoke("Suspected host compromise");
        coordinator.RevokeAgent(agentId.ToString(), "Suspected host compromise");
        Assert.True(agent.AcceptMessageSequence(3, "SignalR", now.AddSeconds(7)).IsFailure);
        Assert.False(coordinator.ValidateAndAdvance(agentId.ToString(), 3).Accepted);
    }

    // =========================================================================
    // DAY 6: SiteSensor DPAPI Encrypted SQLite Buffer + Encrypted Config Vault
    // =========================================================================

    [Fact]
    public void Day6_SiteSensor_DpapiSqliteBuffer_EncryptsAtRestOnWindows_AndPersistsAntiReplayNonces()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"sanad-buffer-test-{Guid.NewGuid():N}.db");
        try
        {
            const string sensitiveJson = """{"collector":"AD","shadowAdmins":["ahmed.samir"]}""";
            long rowId;
            using (var buffer = new DpapiSqliteLocalBuffer(tempDb))
            {
                rowId = buffer.EnqueueTelemetry("AD", sensitiveJson, DateTimeOffset.UtcNow);
                var rawBlob = buffer.ReadRawStoredBlobForAudit(rowId);

                // Verify ciphertext stored in SQLite is NOT plaintext
                var rawAscii = Encoding.UTF8.GetString(rawBlob);
                Assert.DoesNotContain("ahmed.samir", rawAscii, StringComparison.Ordinal);

                var batch = buffer.PeekBatch(10);
                Assert.Single(batch);
                Assert.Equal(sensitiveJson, batch[0].PayloadJson);

                Assert.True(buffer.TryRecordConsumedNonce("nonce-xyz-1", DateTimeOffset.UtcNow));
                Assert.False(buffer.TryRecordConsumedNonce("nonce-xyz-1", DateTimeOffset.UtcNow));

                buffer.AcknowledgeSent(rowId);
                Assert.Empty(buffer.PeekBatch(10));
            }
        }
        finally
        {
            if (File.Exists(tempDb))
            {
                File.Delete(tempDb);
            }
        }
    }

    [Fact]
    public void Day6_Vault_ClientSideEncryption_VerifiesSha256Manifest_AndPreventsCrossTenantUnseal()
    {
        var masterKek = RandomNumberGenerator.GetBytes(AesGcmEnvelopeCipher.KeySizeBytes);
        var tenantA = TenantId.New();
        var tenantB = TenantId.New();
        var gpoXml = Encoding.UTF8.GetBytes("<GPO><Name>SANAD-Disable-SMBv1</Name></GPO>");

        var sealedBytes = EncryptedConfigVaultService.SealForUpload(gpoXml, masterKek, tenantA, out var sha256Hex);
        var unsealed = EncryptedConfigVaultService.UnsealAfterDownload(sealedBytes, masterKek, tenantA, sha256Hex);
        Assert.Equal(gpoXml, unsealed);

        // Wrong tenant MUST fail GCM AAD authentication
        Assert.ThrowsAny<CryptographicException>(() =>
            EncryptedConfigVaultService.UnsealAfterDownload(sealedBytes, masterKek, tenantB, sha256Hex));

        // Wrong expected manifest hash MUST fail integrity check
        Assert.Throws<CryptographicException>(() =>
            EncryptedConfigVaultService.UnsealAfterDownload(sealedBytes, masterKek, tenantA, new string('a', 64)));
    }

    private static PasskeyApprovalProof CreateRealWebAuthnProof(
        Guid userId,
        string credentialId,
        ECDsa privateKey,
        byte[] challengeHash,
        string origin,
        string rpId,
        uint signCount,
        bool uvFlag)
    {
        var clientDataJson = JsonSerializer.Serialize(new
        {
            type = "webauthn.get",
            challenge = WebAuthnAssertionVerifier.Base64UrlEncode(challengeHash),
            origin
        });
        var clientDataBytes = Encoding.UTF8.GetBytes(clientDataJson);

        var authData = new byte[37];
        var rpIdHash = SHA256.HashData(Encoding.UTF8.GetBytes(rpId));
        Buffer.BlockCopy(rpIdHash, 0, authData, 0, 32);
        authData[32] = uvFlag ? (byte)0x05 : (byte)0x01; // UP (0x01) | UV (0x04)
        BinaryPrimitives.WriteUInt32BigEndian(authData.AsSpan(33, 4), signCount);

        var clientDataHash = SHA256.HashData(clientDataBytes);
        var payloadToSign = new byte[authData.Length + clientDataHash.Length];
        Buffer.BlockCopy(authData, 0, payloadToSign, 0, authData.Length);
        Buffer.BlockCopy(clientDataHash, 0, payloadToSign, authData.Length, clientDataHash.Length);

        var signatureDer = privateKey.SignData(payloadToSign, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

        return new PasskeyApprovalProof(
            userId,
            credentialId,
            WebAuthnAssertionVerifier.Base64UrlEncode(authData),
            WebAuthnAssertionVerifier.Base64UrlEncode(clientDataBytes),
            WebAuthnAssertionVerifier.Base64UrlEncode(signatureDer),
            DateTimeOffset.UtcNow);
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "SanadPlatform.sln")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate SanadPlatform.sln from test base directory.");
    }
}

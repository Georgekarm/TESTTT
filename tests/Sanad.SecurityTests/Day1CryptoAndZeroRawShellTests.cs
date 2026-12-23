using System.Security.Cryptography;
using System.Text;
using Sanad.BuildingBlocks.Crypto;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Contracts.Agent;
using Sanad.SiteSensor.Handlers;
using Xunit;

namespace Sanad.SecurityTests;

public sealed class Day1CryptoAndZeroRawShellTests
{
    [Fact]
    public void CanonicalJson_Rfc8785_ProducesIdenticalDigest_RegardlessOfKeyOrderOrWhitespace()
    {
        var jsonA = """
        {
          "target": "OU=Finance,DC=nile,DC=local",
          "actionCode": "AD.User.Offboard",
          "arabicNote": "عزل حساب موظف سابق",
          "nested": { "z": 10, "a": true }
        }
        """;

        var jsonB = """{"nested":{"a":true,"z":10},"arabicNote":"عزل حساب موظف سابق","actionCode":"AD.User.Offboard","target":"OU=Finance,DC=nile,DC=local"}""";

        var canonicalA = CanonicalJsonSerializer.CanonicalizeJson(jsonA);
        var canonicalB = CanonicalJsonSerializer.CanonicalizeJson(jsonB);

        Assert.Equal(canonicalA, canonicalB);
        Assert.Equal(
            """{"actionCode":"AD.User.Offboard","arabicNote":"عزل حساب موظف سابق","nested":{"a":true,"z":10},"target":"OU=Finance,DC=nile,DC=local"}""",
            canonicalA);
    }

    [Fact]
    public void Ed25519_SignsCanonicalEnvelope_AndRejectsSingleByteTampering()
    {
        var keyPair = Ed25519Crypto.GenerateKeyPair();
        var envelope = new ActionEnvelope(
            EnvelopeId: Guid.NewGuid(),
            TenantId: Guid.NewGuid(),
            SiteId: Guid.NewGuid(),
            ActionCode: ActionCodeCatalog.AdUserOffboard,
            Parameters: new Dictionary<string, string> { ["samAccountName"] = "ahmed.samir" },
            TargetObjectGuid: Guid.NewGuid(),
            PreconditionUsnChanged: 184520,
            RiskLevel: ActionRiskLevel.High,
            Nonce: "nonce-001",
            IssuedAtUtc: DateTimeOffset.UtcNow,
            ExpiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(10),
            RequestedByUserId: Guid.NewGuid());

        var digest = CanonicalJsonSerializer.ComputeCanonicalSha256(envelope);
        var signature = Ed25519Crypto.Sign(digest, keyPair.PrivateKey);

        Assert.True(Ed25519Crypto.Verify(digest, signature, keyPair.PublicKey));

        digest[0] ^= 0xFF;
        Assert.False(Ed25519Crypto.Verify(digest, signature, keyPair.PublicKey));
    }

    [Fact]
    public void AesGcmEnvelope_PreventsCrossTenantCiphertextTransplant()
    {
        var masterKek = RandomNumberGenerator.GetBytes(AesGcmEnvelopeCipher.KeySizeBytes);
        var tenantA = Guid.NewGuid();
        var tenantB = Guid.NewGuid();
        var secretBytes = Encoding.UTF8.GetBytes("FortiGate-ReadOnly-ApiToken-998877");

        var encrypted = AesGcmEnvelopeCipher.Encrypt(secretBytes, masterKek, tenantA);
        var decrypted = AesGcmEnvelopeCipher.Decrypt(encrypted, masterKek, tenantA);

        Assert.Equal(secretBytes, decrypted);

        // Attempting to decrypt Tenant A's envelope under Tenant B's context MUST fail GCM AAD authentication.
        Assert.ThrowsAny<CryptographicException>(() =>
            AesGcmEnvelopeCipher.Decrypt(encrypted, masterKek, tenantB));
    }

    [Fact]
    public void ZeroRawShell_CompiledRegistry_RejectsUnwhitelistedOrRawShellActionCodes()
    {
        Assert.False(ActionCodeCatalog.IsWhitelisted("powershell.exe -Command Remove-ADUser"));
        Assert.True(ActionCodeCatalog.IsWhitelisted(ActionCodeCatalog.AdUserOffboard));

        var rogueHandler = new RogueShellHandler();
        Assert.Throws<InvalidOperationException>(() =>
            new CompiledActionHandlerRegistry([rogueHandler]));
    }

    private sealed class RogueShellHandler : ICompiledActionHandler
    {
        public string ActionCode => "RAW.PowerShell.Invoke";

        public Task<Result<ActionExecutionOutcome>> DryRunAsync(ActionEnvelope envelope, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task<Result<ActionExecutionOutcome>> ExecuteAsync(ActionEnvelope envelope, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
    }
}

using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Sanad.BuildingBlocks.SharedKernel;

namespace Sanad.Modules.AgentGateway.Domain;

public sealed record IssuedAgentCertificate(
    string CertificatePem,
    string PrivateKeyPem,
    string ThumbprintSha256Hex,
    string SerialNumberHex,
    DateTimeOffset NotBeforeUtc,
    DateTimeOffset NotAfterUtc);

/// <summary>
/// Internal private Certificate Authority issuing mTLS client certificates strictly bound to
/// (AgentId, SiteId, TenantId) with EKU=ClientAuth (MASTER_BLUEPRINT Section 5.2 & 13).
/// </summary>
public sealed class InternalAgentCa
{
    private readonly X509Certificate _caCert;
    private readonly AsymmetricKeyParameter _caPrivateKey;

    private InternalAgentCa(X509Certificate caCert, AsymmetricKeyParameter caPrivateKey)
    {
        _caCert = caCert;
        _caPrivateKey = caPrivateKey;
    }

    public string RootCertificatePem => ExportPem(_caCert);

    public static InternalAgentCa CreateSelfSignedRoot(string commonName = "Sanad Internal Agent Root CA", int validityYears = 5)
    {
        var random = new SecureRandom();
        var keyGen = new ECKeyPairGenerator("ECDSA");
        keyGen.Init(new KeyGenerationParameters(random, 256));
        var keyPair = keyGen.GenerateKeyPair();

        var generator = new X509V3CertificateGenerator();
        var serial = BigInteger.ProbablePrime(120, random);
        var subject = new X509Name($"CN={commonName}, O=Sanad Security");

        generator.SetSerialNumber(serial);
        generator.SetIssuerDN(subject);
        generator.SetSubjectDN(subject);
        generator.SetNotBefore(DateTime.UtcNow.AddMinutes(-5));
        generator.SetNotAfter(DateTime.UtcNow.AddYears(validityYears));
        generator.SetPublicKey(keyPair.Public);
        generator.AddExtension(X509Extensions.BasicConstraints, critical: true, new BasicConstraints(cA: true));
        generator.AddExtension(X509Extensions.KeyUsage, critical: true, new KeyUsage(KeyUsage.KeyCertSign | KeyUsage.CrlSign));

        var signatureFactory = new Asn1SignatureFactory("SHA256WITHECDSA", keyPair.Private, random);
        var cert = generator.Generate(signatureFactory);
        return new InternalAgentCa(cert, keyPair.Private);
    }

    public IssuedAgentCertificate IssueClientCertificate(
        TenantId tenantId,
        SiteId siteId,
        AgentId agentId,
        int validityDays = 365)
    {
        var random = new SecureRandom();
        var keyGen = new ECKeyPairGenerator("ECDSA");
        keyGen.Init(new KeyGenerationParameters(random, 256));
        var clientKeys = keyGen.GenerateKeyPair();

        var notBefore = DateTimeOffset.UtcNow.AddMinutes(-2);
        var notAfter = DateTimeOffset.UtcNow.AddDays(validityDays);
        var serial = BigInteger.ProbablePrime(120, random);

        var subject = new X509Name($"CN=agent:{agentId.Value:D}, OU=site:{siteId.Value:D}, O=tenant:{tenantId.Value:D}");
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(serial);
        generator.SetIssuerDN(_caCert.SubjectDN);
        generator.SetSubjectDN(subject);
        generator.SetNotBefore(notBefore.UtcDateTime);
        generator.SetNotAfter(notAfter.UtcDateTime);
        generator.SetPublicKey(clientKeys.Public);
        generator.AddExtension(X509Extensions.BasicConstraints, critical: true, new BasicConstraints(cA: false));
        generator.AddExtension(X509Extensions.KeyUsage, critical: true, new KeyUsage(KeyUsage.DigitalSignature));
        generator.AddExtension(
            X509Extensions.ExtendedKeyUsage,
            critical: false,
            new ExtendedKeyUsage(KeyPurposeID.id_kp_clientAuth));

        var signer = new Asn1SignatureFactory("SHA256WITHECDSA", _caPrivateKey, random);
        var clientCert = generator.Generate(signer);

        var thumbprint = Convert.ToHexStringLower(SHA256.HashData(clientCert.GetEncoded()));
        return new IssuedAgentCertificate(
            ExportPem(clientCert),
            ExportPem(clientKeys.Private),
            thumbprint,
            serial.ToString(16),
            notBefore,
            notAfter);
    }

    public bool VerifyClientCertificateSignature(string clientCertPem)
    {
        using var reader = new StringReader(clientCertPem);
        var pemReader = new PemReader(reader);
        if (pemReader.ReadObject() is not X509Certificate cert)
        {
            return false;
        }

        try
        {
            cert.Verify(_caCert.GetPublicKey());
            cert.CheckValidity(DateTime.UtcNow);
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static string ExportPem(object obj)
    {
        using var writer = new StringWriter();
        var pemWriter = new PemWriter(writer);
        pemWriter.WriteObject(obj);
        pemWriter.Writer.Flush();
        return writer.ToString();
    }
}

public sealed class AgentEnrollmentToken : ITenantScoped
{
    public Guid Id { get; private set; }
    public Guid TenantGuid { get; private set; }
    public TenantId TenantId => new(TenantGuid);
    public Guid SiteGuid { get; private set; }
    public string TokenHashSha256Hex { get; private set; } = string.Empty;
    public DateTimeOffset CreatedAtUtc { get; private set; }
    public DateTimeOffset ExpiresAtUtc { get; private set; }
    public DateTimeOffset? ConsumedAtUtc { get; private set; }

    private AgentEnrollmentToken() { }

    public static (AgentEnrollmentToken Entity, string RawToken) CreateOneTime(
        TenantId tenantId,
        SiteId siteId,
        DateTimeOffset utcNow,
        int ttlMinutes = 15)
    {
        var rawBytes = RandomNumberGenerator.GetBytes(32);
        var rawToken = "sanad_enroll_" + Convert.ToHexStringLower(rawBytes);
        var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(rawToken)));

        var entity = new AgentEnrollmentToken
        {
            Id = Guid.CreateVersion7(),
            TenantGuid = tenantId.Value,
            SiteGuid = siteId.Value,
            TokenHashSha256Hex = hash,
            CreatedAtUtc = utcNow,
            ExpiresAtUtc = utcNow.AddMinutes(ttlMinutes)
        };

        return (entity, rawToken);
    }

    public Result TryConsume(string presentedRawToken, DateTimeOffset utcNow)
    {
        if (ConsumedAtUtc.HasValue)
        {
            return Result.Failure(SanadError.Unauthorized("Enrollment token has already been used."));
        }

        if (utcNow >= ExpiresAtUtc)
        {
            return Result.Failure(SanadError.Unauthorized("Enrollment token has expired."));
        }

        var presentedHash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(presentedRawToken)));
        if (!CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(presentedHash),
                Encoding.ASCII.GetBytes(TokenHashSha256Hex)))
        {
            return Result.Failure(SanadError.Unauthorized("Invalid enrollment token."));
        }

        ConsumedAtUtc = utcNow;
        return Result.Success();
    }
}

/// <summary>
/// Tracks registered SiteSensor identity, mTLS certificate revocation, and monotonic anti-replay sequence numbers.
/// </summary>
public sealed class RegisteredAgent : ITenantScoped
{
    public Guid Id { get; private set; }
    public Guid TenantGuid { get; private set; }
    public TenantId TenantId => new(TenantGuid);
    public Guid SiteGuid { get; private set; }
    public string CertificateThumbprintSha256 { get; private set; } = string.Empty;
    public string CertificateSerialHex { get; private set; } = string.Empty;
    public bool IsRevoked { get; private set; }
    public string? RevocationReason { get; private set; }
    public long LastAcceptedSequence { get; private set; }
    public string ActiveTransport { get; private set; } = "gRPC";
    public DateTimeOffset? LastHeartbeatUtc { get; private set; }
    public DateTimeOffset EnrolledAtUtc { get; private set; }

    private RegisteredAgent() { }

    public static RegisteredAgent Enroll(
        TenantId tenantId,
        SiteId siteId,
        AgentId agentId,
        IssuedAgentCertificate cert,
        DateTimeOffset utcNow)
    {
        return new RegisteredAgent
        {
            Id = agentId.Value,
            TenantGuid = tenantId.Value,
            SiteGuid = siteId.Value,
            CertificateThumbprintSha256 = cert.ThumbprintSha256Hex,
            CertificateSerialHex = cert.SerialNumberHex,
            IsRevoked = false,
            LastAcceptedSequence = 0,
            EnrolledAtUtc = utcNow
        };
    }

    /// <summary>
    /// Enforces MASTER_BLUEPRINT Section 5.3: strictly monotonic sequence numbers per agent, rejecting replays or out-of-order messages.
    /// </summary>
    public Result AcceptMessageSequence(long sequenceNumber, string transportName, DateTimeOffset utcNow)
    {
        if (IsRevoked)
        {
            return Result.Failure(SanadError.Unauthorized("Agent certificate has been revoked."));
        }

        if (sequenceNumber <= LastAcceptedSequence)
        {
            return Result.Failure(SanadError.Validation(
                "Agent.ReplayOrOutOfOrder",
                $"Rejected sequence {sequenceNumber}: must be strictly greater than last accepted {LastAcceptedSequence}."));
        }

        LastAcceptedSequence = sequenceNumber;
        ActiveTransport = transportName;
        LastHeartbeatUtc = utcNow;
        return Result.Success();
    }

    public void Revoke(string reason)
    {
        IsRevoked = true;
        RevocationReason = reason;
    }
}

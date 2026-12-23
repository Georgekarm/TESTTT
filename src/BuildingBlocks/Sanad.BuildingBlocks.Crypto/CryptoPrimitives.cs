using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace Sanad.BuildingBlocks.Crypto;

public sealed record Ed25519KeyPair(byte[] PrivateKey, byte[] PublicKey);

/// <summary>
/// Platform command & update signing using Ed25519 (RFC 8032).
/// </summary>
public static class Ed25519Crypto
{
    public const int PrivateKeySizeBytes = 32;
    public const int PublicKeySizeBytes = 32;
    public const int SignatureSizeBytes = 64;

    public static Ed25519KeyPair GenerateKeyPair()
    {
        var generator = new Ed25519KeyPairGenerator();
        generator.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        var pair = generator.GenerateKeyPair();

        var privateKey = ((Ed25519PrivateKeyParameters)pair.Private).GetEncoded();
        var publicKey = ((Ed25519PublicKeyParameters)pair.Public).GetEncoded();
        return new Ed25519KeyPair(privateKey, publicKey);
    }

    public static byte[] Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> privateKey)
    {
        if (privateKey.Length != PrivateKeySizeBytes)
        {
            throw new ArgumentException("Ed25519 private key must be 32 bytes.", nameof(privateKey));
        }

        var keyParams = new Ed25519PrivateKeyParameters(privateKey.ToArray(), 0);
        var signer = new Ed25519Signer();
        signer.Init(forSigning: true, keyParams);

        var msgBytes = message.ToArray();
        signer.BlockUpdate(msgBytes, 0, msgBytes.Length);
        return signer.GenerateSignature();
    }

    public static bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
    {
        if (publicKey.Length != PublicKeySizeBytes || signature.Length != SignatureSizeBytes)
        {
            return false;
        }

        var keyParams = new Ed25519PublicKeyParameters(publicKey.ToArray(), 0);
        var verifier = new Ed25519Signer();
        verifier.Init(forSigning: false, keyParams);

        var msgBytes = message.ToArray();
        verifier.BlockUpdate(msgBytes, 0, msgBytes.Length);
        return verifier.VerifySignature(signature.ToArray());
    }
}

public sealed record EncryptedEnvelopePayload(
    byte[] WrappedDek,
    byte[] DekNonce,
    byte[] DekTag,
    byte[] Ciphertext,
    byte[] PayloadNonce,
    byte[] PayloadTag);

/// <summary>
/// Per-tenant AES-256-GCM Envelope Encryption binding tenantId into AAD to prevent cross-tenant ciphertext transplant.
/// </summary>
public static class AesGcmEnvelopeCipher
{
    public const int KeySizeBytes = 32;
    public const int NonceSizeBytes = 12;
    public const int TagSizeBytes = 16;

    public static EncryptedEnvelopePayload Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> masterKek,
        Guid tenantId)
    {
        if (masterKek.Length != KeySizeBytes)
        {
            throw new ArgumentException("Master KEK must be 32 bytes (256-bit).", nameof(masterKek));
        }

        var aad = tenantId.ToByteArray();
        Span<byte> dek = stackalloc byte[KeySizeBytes];
        RandomNumberGenerator.Fill(dek);

        try
        {
            var payloadNonce = RandomNumberGenerator.GetBytes(NonceSizeBytes);
            var payloadTag = new byte[TagSizeBytes];
            var ciphertext = new byte[plaintext.Length];

            using (var payloadAes = new AesGcm(dek, TagSizeBytes))
            {
                payloadAes.Encrypt(payloadNonce, plaintext, ciphertext, payloadTag, aad);
            }

            var dekNonce = RandomNumberGenerator.GetBytes(NonceSizeBytes);
            var dekTag = new byte[TagSizeBytes];
            var wrappedDek = new byte[KeySizeBytes];

            using (var kekAes = new AesGcm(masterKek, TagSizeBytes))
            {
                kekAes.Encrypt(dekNonce, dek, wrappedDek, dekTag, aad);
            }

            return new EncryptedEnvelopePayload(
                wrappedDek,
                dekNonce,
                dekTag,
                ciphertext,
                payloadNonce,
                payloadTag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }
    }

    public static byte[] Decrypt(
        EncryptedEnvelopePayload envelope,
        ReadOnlySpan<byte> masterKek,
        Guid tenantId)
    {
        if (masterKek.Length != KeySizeBytes)
        {
            throw new ArgumentException("Master KEK must be 32 bytes (256-bit).", nameof(masterKek));
        }

        var aad = tenantId.ToByteArray();
        Span<byte> dek = stackalloc byte[KeySizeBytes];

        try
        {
            using (var kekAes = new AesGcm(masterKek, TagSizeBytes))
            {
                kekAes.Decrypt(envelope.DekNonce, envelope.WrappedDek, envelope.DekTag, dek, aad);
            }

            var plaintext = new byte[envelope.Ciphertext.Length];
            using (var payloadAes = new AesGcm(dek, TagSizeBytes))
            {
                payloadAes.Decrypt(envelope.PayloadNonce, envelope.Ciphertext, envelope.PayloadTag, plaintext, aad);
            }

            return plaintext;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }
    }
}

/// <summary>
/// Per-tenant SHA-256 tamper-evident audit log hash chain.
/// </summary>
public static class HashChainCalculator
{
    public const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";

    public static string ComputeEntryHash(
        string previousHashHex,
        long sequenceNumber,
        Guid tenantId,
        DateTimeOffset occurredAtUtc,
        string actionType,
        string canonicalPayloadJson)
    {
        var input = $"{previousHashHex}|{sequenceNumber}|{tenantId:D}|{occurredAtUtc.ToUnixTimeMilliseconds()}|{actionType}|{canonicalPayloadJson}";
        var digest = SHA256.HashData(Encoding.UTF8.GetBytes(input));
        return Convert.ToHexStringLower(digest);
    }
}

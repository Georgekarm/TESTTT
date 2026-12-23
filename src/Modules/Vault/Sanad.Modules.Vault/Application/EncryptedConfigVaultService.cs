using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Amazon.S3;
using Amazon.S3.Model;
using Sanad.BuildingBlocks.Crypto;
using Sanad.BuildingBlocks.SharedKernel;

namespace Sanad.Modules.Vault.Application;

public enum VaultArtifactKind
{
    GpoBackup = 1,
    ActiveDirectorySnapshot = 2,
    FirewallConfig = 3,
    DhcpConfig = 4,
    ActionRollbackSnapshot = 5
}

public sealed record VaultStoredManifest(
    string ObjectKey,
    Guid TenantId,
    Guid SiteId,
    VaultArtifactKind Kind,
    string PlaintextSha256Hex,
    int PlaintextLengthBytes,
    DateTimeOffset StoredAtUtc,
    string? S3VersionId);

/// <summary>
/// Client-side AES-256-GCM Encrypted Config Vault (MASTER_BLUEPRINT Section 9).
/// Encrypts configuration snapshots with per-tenant AAD before uploading to S3/MinIO/Cloudflare R2.
/// Strictly refuses storing raw BitLocker keys in cloud storage.
/// </summary>
public sealed class EncryptedConfigVaultService(IAmazonS3 s3Client, string bucketName)
{
    public static byte[] SealForUpload(
        ReadOnlySpan<byte> plaintextConfig,
        ReadOnlySpan<byte> masterKek,
        TenantId tenantId,
        out string plaintextSha256Hex)
    {
        plaintextSha256Hex = Convert.ToHexStringLower(SHA256.HashData(plaintextConfig));
        var envelope = AesGcmEnvelopeCipher.Encrypt(plaintextConfig, masterKek, tenantId.Value);
        var json = JsonSerializer.Serialize(envelope);
        return Encoding.UTF8.GetBytes(json);
    }

    public static byte[] UnsealAfterDownload(
        ReadOnlySpan<byte> sealedJsonBytes,
        ReadOnlySpan<byte> masterKek,
        TenantId tenantId,
        string expectedPlaintextSha256Hex)
    {
        var envelope = JsonSerializer.Deserialize<EncryptedEnvelopePayload>(sealedJsonBytes)
            ?? throw new InvalidDataException("Vault blob is not a valid encrypted envelope.");

        var plaintext = AesGcmEnvelopeCipher.Decrypt(envelope, masterKek, tenantId.Value);
        var actualHash = Convert.ToHexStringLower(SHA256.HashData(plaintext));
        if (!string.Equals(actualHash, expectedPlaintextSha256Hex, StringComparison.OrdinalIgnoreCase))
        {
            throw new CryptographicException("Vault integrity failure: decrypted SHA-256 does not match signed manifest.");
        }

        return plaintext;
    }

    public async Task<VaultStoredManifest> UploadEncryptedArtifactAsync(
        TenantId tenantId,
        SiteId siteId,
        VaultArtifactKind kind,
        string logicalName,
        byte[] plaintextPayload,
        byte[] masterKek,
        CancellationToken cancellationToken = default)
    {
        if (logicalName.Contains("bitlocker", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Policy violation (MASTER_BLUEPRINT Section 9): BitLocker recovery keys must NOT be stored in cloud Config Vault.");
        }

        var sealedBytes = SealForUpload(plaintextPayload, masterKek, tenantId, out var sha256Hex);
        var utcNow = DateTimeOffset.UtcNow;
        var objectKey = $"tenants/{tenantId.Value:D}/sites/{siteId.Value:D}/{kind}/{utcNow:yyyyMMddHHmmss}_{logicalName}.sanadvault";

        using var stream = new MemoryStream(sealedBytes);
        var request = new PutObjectRequest
        {
            BucketName = bucketName,
            Key = objectKey,
            InputStream = stream,
            ContentType = "application/octet-stream"
        };
        request.Metadata["x-sanad-tenant-id"] = tenantId.Value.ToString("D");
        request.Metadata["x-sanad-sha256"] = sha256Hex;

        var response = await s3Client.PutObjectAsync(request, cancellationToken);
        return new VaultStoredManifest(
            objectKey,
            tenantId.Value,
            siteId.Value,
            kind,
            sha256Hex,
            plaintextPayload.Length,
            utcNow,
            response.VersionId);
    }
}

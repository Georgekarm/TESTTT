using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace Sanad.BuildingBlocks.Crypto;

/// <summary>
/// OWASP-compliant Argon2id password hasher (64 MiB memory, 3 iterations, 1 lane) using BouncyCastle.
/// Stored in standard PHC format: $argon2id$v=19$m=65536,t=3,p=1$saltBase64$hashBase64
/// </summary>
public static class Argon2idPasswordHasher
{
    private const int DefaultMemoryKiB = 65_536;
    private const int DefaultIterations = 3;
    private const int DefaultParallelism = 1;
    private const int SaltSizeBytes = 16;
    private const int HashSizeBytes = 32;

    public static string HashPassword(string password)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);

        var salt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
        var hash = DeriveBytes(password, salt, DefaultMemoryKiB, DefaultIterations, DefaultParallelism, HashSizeBytes);

        return $"$argon2id$v=19$m={DefaultMemoryKiB},t={DefaultIterations},p={DefaultParallelism}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    public static bool VerifyPassword(string password, string phcHash)
    {
        if (string.IsNullOrEmpty(password) || string.IsNullOrWhiteSpace(phcHash))
        {
            return false;
        }

        var parts = phcHash.Split('$', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 5 || !parts[0].Equals("argon2id", StringComparison.Ordinal))
        {
            return false;
        }

        int memoryKiB = 0, iterations = 0, parallelism = 0;
        foreach (var kv in parts[2].Split(','))
        {
            var pair = kv.Split('=');
            if (pair.Length != 2)
            {
                return false;
            }

            switch (pair[0])
            {
                case "m":
                    if (!int.TryParse(pair[1], out memoryKiB)) return false;
                    break;
                case "t":
                    if (!int.TryParse(pair[1], out iterations)) return false;
                    break;
                case "p":
                    if (!int.TryParse(pair[1], out parallelism)) return false;
                    break;
            }
        }

        if (memoryKiB <= 0 || iterations <= 0 || parallelism <= 0)
        {
            return false;
        }

        byte[] salt;
        byte[] expectedHash;
        try
        {
            salt = Convert.FromBase64String(parts[3]);
            expectedHash = Convert.FromBase64String(parts[4]);
        }
        catch (FormatException)
        {
            return false;
        }

        var actualHash = DeriveBytes(password, salt, memoryKiB, iterations, parallelism, expectedHash.Length);
        return CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);
    }

    private static byte[] DeriveBytes(string password, byte[] salt, int memoryKiB, int iterations, int parallelism, int outputLen)
    {
        var parameters = new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
            .WithVersion(Argon2Parameters.Version13)
            .WithSalt(salt)
            .WithMemoryAsKB(memoryKiB)
            .WithIterations(iterations)
            .WithParallelism(parallelism)
            .Build();

        var generator = new Argon2BytesGenerator();
        generator.Init(parameters);

        var result = new byte[outputLen];
        generator.GenerateBytes(Encoding.UTF8.GetBytes(password), result);
        return result;
    }
}

/// <summary>
/// RFC 6238 TOTP (Time-Based One-Time Password) authenticator for MFA.
/// </summary>
public static class TotpAuthenticator
{
    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private const int StepSeconds = 30;
    private const int Digits = 6;

    public static string GenerateBase32Secret(int byteLength = 20)
    {
        var randomBytes = RandomNumberGenerator.GetBytes(byteLength);
        return ToBase32(randomBytes);
    }

    public static string BuildOtpAuthUri(string issuer, string accountEmail, string base32Secret)
    {
        var label = Uri.EscapeDataString($"{issuer}:{accountEmail}");
        return $"otpauth://totp/{label}?secret={base32Secret}&issuer={Uri.EscapeDataString(issuer)}&algorithm=SHA1&digits={Digits}&period={StepSeconds}";
    }

    public static string ComputeCode(string base32Secret, DateTimeOffset utcNow)
    {
        var step = utcNow.ToUnixTimeSeconds() / StepSeconds;
        return ComputeHotp(FromBase32(base32Secret), step);
    }

    public static bool VerifyCode(
        string base32Secret,
        string submittedCode,
        DateTimeOffset utcNow,
        long? lastAcceptedStep,
        out long matchedStep)
    {
        matchedStep = 0;
        if (string.IsNullOrWhiteSpace(submittedCode) || submittedCode.Length != Digits)
        {
            return false;
        }

        byte[] keyBytes;
        try
        {
            keyBytes = FromBase32(base32Secret);
        }
        catch (FormatException)
        {
            return false;
        }

        var currentStep = utcNow.ToUnixTimeSeconds() / StepSeconds;
        var submittedBytes = Encoding.ASCII.GetBytes(submittedCode);

        for (long delta = -1; delta <= 1; delta++)
        {
            var candidateStep = currentStep + delta;
            if (lastAcceptedStep.HasValue && candidateStep <= lastAcceptedStep.Value)
            {
                continue;
            }

            var expected = ComputeHotp(keyBytes, candidateStep);
            if (CryptographicOperations.FixedTimeEquals(submittedBytes, Encoding.ASCII.GetBytes(expected)))
            {
                matchedStep = candidateStep;
                return true;
            }
        }

        return false;
    }

    [SuppressMessage(
        "Security",
        "CA5350:Do Not Use Weak Cryptographic Algorithms",
        Justification = "RFC 6238 / RFC 4226 TOTP requires HMAC-SHA1 for compatibility with Microsoft/Google Authenticator apps.")]
    private static string ComputeHotp(byte[] secret, long counter)
    {
        Span<byte> counterBytes = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counterBytes, counter);

        Span<byte> hmac = stackalloc byte[20];
        HMACSHA1.HashData(secret, counterBytes, hmac);

        var offset = hmac[19] & 0x0F;
        var binaryCode =
            ((hmac[offset] & 0x7F) << 24) |
            ((hmac[offset + 1] & 0xFF) << 16) |
            ((hmac[offset + 2] & 0xFF) << 8) |
            (hmac[offset + 3] & 0xFF);

        var otp = binaryCode % 1_000_000;
        return otp.ToString("D6", System.Globalization.CultureInfo.InvariantCulture);
    }

    private static string ToBase32(ReadOnlySpan<byte> data)
    {
        var output = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0, bitsLeft = 0;

        foreach (var b in data)
        {
            buffer = (buffer << 8) | b;
            bitsLeft += 8;
            while (bitsLeft >= 5)
            {
                output.Append(Base32Alphabet[(buffer >> (bitsLeft - 5)) & 31]);
                bitsLeft -= 5;
            }
        }

        if (bitsLeft > 0)
        {
            output.Append(Base32Alphabet[(buffer << (5 - bitsLeft)) & 31]);
        }

        return output.ToString();
    }

    private static byte[] FromBase32(string base32)
    {
        var cleaned = base32.Trim().Replace("=", string.Empty, StringComparison.Ordinal).ToUpperInvariant();
        var bytes = new List<byte>(cleaned.Length * 5 / 8);
        int buffer = 0, bitsLeft = 0;

        foreach (var ch in cleaned)
        {
            var val = Base32Alphabet.IndexOf(ch, StringComparison.Ordinal);
            if (val < 0)
            {
                throw new FormatException($"Invalid Base32 character '{ch}'.");
            }

            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8)
            {
                bytes.Add((byte)((buffer >> (bitsLeft - 8)) & 0xFF));
                bitsLeft -= 8;
            }
        }

        return [.. bytes];
    }
}

public sealed record WebAuthnVerificationResult(bool IsValid, string? FailureReason, uint NewSignCount);

/// <summary>
/// Shared W3C WebAuthn Level 2 Passkey assertion verifier used by BOTH Control Plane and SiteSensor Agent.
/// Verifies: type=="webauthn.get", origin, rpIdHash, UP+UV flags (biometric/PIN proof),
/// exact canonical envelope SHA-256 challenge, and ECDSA P-256 signature.
/// </summary>
public static class WebAuthnAssertionVerifier
{
    private const byte FlagUserPresent = 0x01;
    private const byte FlagUserVerified = 0x04;

    public static WebAuthnVerificationResult VerifyP256Assertion(
        byte[] expectedChallengeBytes,
        string expectedOrigin,
        string expectedRpId,
        byte[] registeredPublicKeySpki,
        uint previousSignCount,
        string authenticatorDataBase64Url,
        string clientDataJsonBase64Url,
        string signatureDerBase64Url)
    {
        byte[] authData;
        byte[] clientDataBytes;
        byte[] signatureDer;

        try
        {
            authData = Base64UrlDecode(authenticatorDataBase64Url);
            clientDataBytes = Base64UrlDecode(clientDataJsonBase64Url);
            signatureDer = Base64UrlDecode(signatureDerBase64Url);
        }
        catch (FormatException)
        {
            return new WebAuthnVerificationResult(false, "Malformed Base64Url WebAuthn payload.", previousSignCount);
        }

        if (authData.Length < 37)
        {
            return new WebAuthnVerificationResult(false, "AuthenticatorData is shorter than 37 bytes.", previousSignCount);
        }

        // 1. Verify clientDataJSON fields (type, challenge, origin)
        using var clientDoc = JsonDocument.Parse(clientDataBytes);
        var root = clientDoc.RootElement;

        if (!root.TryGetProperty("type", out var typeProp) ||
            !string.Equals(typeProp.GetString(), "webauthn.get", StringComparison.Ordinal))
        {
            return new WebAuthnVerificationResult(false, "WebAuthn clientData type must be 'webauthn.get'.", previousSignCount);
        }

        if (!root.TryGetProperty("origin", out var originProp) ||
            !string.Equals(originProp.GetString(), expectedOrigin, StringComparison.OrdinalIgnoreCase))
        {
            return new WebAuthnVerificationResult(false, "WebAuthn origin mismatch.", previousSignCount);
        }

        var expectedChallengeB64Url = Base64UrlEncode(expectedChallengeBytes);
        if (!root.TryGetProperty("challenge", out var challengeProp) ||
            !string.Equals(challengeProp.GetString(), expectedChallengeB64Url, StringComparison.Ordinal))
        {
            return new WebAuthnVerificationResult(false, "WebAuthn challenge does not match canonical envelope SHA-256 hash.", previousSignCount);
        }

        // 2. Verify rpIdHash (first 32 bytes of authenticatorData)
        var expectedRpIdHash = SHA256.HashData(Encoding.UTF8.GetBytes(expectedRpId));
        if (!CryptographicOperations.FixedTimeEquals(authData.AsSpan(0, 32), expectedRpIdHash))
        {
            return new WebAuthnVerificationResult(false, "WebAuthn rpIdHash mismatch.", previousSignCount);
        }

        // 3. Verify UP (User Present) AND UV (User Verified — fingerprint/Windows Hello/FaceID) flags
        var flags = authData[32];
        if ((flags & FlagUserPresent) == 0 || (flags & FlagUserVerified) == 0)
        {
            return new WebAuthnVerificationResult(false, "WebAuthn assertion lacks User Verification (UV) biometric/PIN proof.", previousSignCount);
        }

        // 4. Verify monotonic signCount when authenticator tracks counter
        var newSignCount = BinaryPrimitives.ReadUInt32BigEndian(authData.AsSpan(33, 4));
        if (previousSignCount > 0 && newSignCount > 0 && newSignCount <= previousSignCount)
        {
            return new WebAuthnVerificationResult(false, "WebAuthn signCount rollback/cloning detected.", previousSignCount);
        }

        // 5. Verify ECDSA P-256 signature over (authenticatorData || SHA256(clientDataJSON))
        var clientDataHash = SHA256.HashData(clientDataBytes);
        var verificationPayload = new byte[authData.Length + clientDataHash.Length];
        Buffer.BlockCopy(authData, 0, verificationPayload, 0, authData.Length);
        Buffer.BlockCopy(clientDataHash, 0, verificationPayload, authData.Length, clientDataHash.Length);

        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(registeredPublicKeySpki, out _);
            var valid = ecdsa.VerifyData(
                verificationPayload,
                signatureDer,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.Rfc3279DerSequence);

            return valid
                ? new WebAuthnVerificationResult(true, null, newSignCount)
                : new WebAuthnVerificationResult(false, "WebAuthn cryptographic signature invalid.", previousSignCount);
        }
        catch (CryptographicException)
        {
            return new WebAuthnVerificationResult(false, "Invalid P-256 public key or signature format.", previousSignCount);
        }
    }

    public static string Base64UrlEncode(ReadOnlySpan<byte> bytes)
    {
        return Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    public static byte[] Base64UrlDecode(string input)
    {
        var padded = input.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2: padded += "=="; break;
            case 3: padded += "="; break;
        }

        return Convert.FromBase64String(padded);
    }
}

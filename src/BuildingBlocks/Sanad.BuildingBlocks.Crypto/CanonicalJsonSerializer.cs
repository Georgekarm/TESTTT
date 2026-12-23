using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Sanad.BuildingBlocks.Crypto;

/// <summary>
/// Implements RFC 8785 JSON Canonicalization Scheme (JCS) for deterministic hashing
/// across WebAuthn browser challenges, Sanad Control Plane, and SiteSensor Agent.
/// </summary>
public static class CanonicalJsonSerializer
{
    private static readonly JsonSerializerOptions DefaultParseOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    public static string Canonicalize<T>(T value)
    {
        var rawJson = JsonSerializer.Serialize(value, DefaultParseOptions);
        return CanonicalizeJson(rawJson);
    }

    public static string CanonicalizeJson(string json)
    {
        using var document = JsonDocument.Parse(json);
        var builder = new StringBuilder(json.Length);
        WriteCanonicalElement(document.RootElement, builder);
        return builder.ToString();
    }

    public static byte[] ComputeCanonicalSha256<T>(T value)
    {
        var canonical = Canonicalize(value);
        return SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
    }

    public static string ComputeCanonicalSha256Hex<T>(T value)
    {
        return Convert.ToHexStringLower(ComputeCanonicalSha256(value));
    }

    private static void WriteCanonicalElement(JsonElement element, StringBuilder builder)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                builder.Append('{');
                // RFC 8785 Section 3.2.3: Sort object properties lexicographically by UTF-16 code units (Ordinal).
                var properties = element.EnumerateObject()
                    .OrderBy(p => p.Name, StringComparer.Ordinal)
                    .ToArray();

                for (var i = 0; i < properties.Length; i++)
                {
                    if (i > 0)
                    {
                        builder.Append(',');
                    }

                    WriteCanonicalString(properties[i].Name, builder);
                    builder.Append(':');
                    WriteCanonicalElement(properties[i].Value, builder);
                }

                builder.Append('}');
                break;

            case JsonValueKind.Array:
                builder.Append('[');
                var index = 0;
                foreach (var item in element.EnumerateArray())
                {
                    if (index++ > 0)
                    {
                        builder.Append(',');
                    }

                    WriteCanonicalElement(item, builder);
                }

                builder.Append(']');
                break;

            case JsonValueKind.String:
                WriteCanonicalString(element.GetString() ?? string.Empty, builder);
                break;

            case JsonValueKind.Number:
                WriteCanonicalNumber(element, builder);
                break;

            case JsonValueKind.True:
                builder.Append("true");
                break;

            case JsonValueKind.False:
                builder.Append("false");
                break;

            case JsonValueKind.Null:
            case JsonValueKind.Undefined:
                builder.Append("null");
                break;

            default:
                throw new InvalidOperationException($"Unsupported JSON token kind: {element.ValueKind}");
        }
    }

    private static void WriteCanonicalString(string value, StringBuilder builder)
    {
        builder.Append('"');
        foreach (var ch in value)
        {
            switch (ch)
            {
                case '"':
                    builder.Append("\\\"");
                    break;
                case '\\':
                    builder.Append("\\\\");
                    break;
                case '\b':
                    builder.Append("\\b");
                    break;
                case '\f':
                    builder.Append("\\f");
                    break;
                case '\n':
                    builder.Append("\\n");
                    break;
                case '\r':
                    builder.Append("\\r");
                    break;
                case '\t':
                    builder.Append("\\t");
                    break;
                default:
                    if (ch <= '\u001F')
                    {
                        builder.Append("\\u");
                        builder.Append(((int)ch).ToString("x4", CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        builder.Append(ch);
                    }

                    break;
            }
        }

        builder.Append('"');
    }

    private static void WriteCanonicalNumber(JsonElement element, StringBuilder builder)
    {
        if (element.TryGetInt64(out var int64Value))
        {
            builder.Append(int64Value.ToString(CultureInfo.InvariantCulture));
            return;
        }

        var doubleValue = element.GetDouble();
        if (double.IsNaN(doubleValue) || double.IsInfinity(doubleValue))
        {
            throw new InvalidOperationException("RFC 8785 forbids NaN or Infinity in canonical JSON.");
        }

        if (doubleValue == 0d)
        {
            builder.Append('0');
            return;
        }

        builder.Append(doubleValue.ToString("G17", CultureInfo.InvariantCulture));
    }
}

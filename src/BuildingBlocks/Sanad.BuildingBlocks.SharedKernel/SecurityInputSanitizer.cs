using System.Globalization;
using System.Text;

namespace Sanad.BuildingBlocks.SharedKernel;

/// <summary>
/// Centralized injection defense sanitizer enforcing:
/// - RFC 4515 LDAP Search Filter escaping (blocks *)(objectClass=* filter breakouts)
/// - RFC 4514 LDAP Distinguished Name RDN escaping (blocks CN=foo,CN=Domain Admins DN breakouts)
/// - Delegated OU containment enforcement
/// - SQL LIKE/ILIKE wildcard escaping (blocks % and _ pattern abuse)
/// - CSV/Spreadsheet formula neutralization (blocks =CMD|... formula execution in exported logs)
/// </summary>
public static class SecurityInputSanitizer
{
    public static string EscapeLdapFilterValue(string rawValue)
    {
        if (string.IsNullOrEmpty(rawValue))
        {
            return string.Empty;
        }

        var bytes = Encoding.UTF8.GetBytes(rawValue);
        var sb = new StringBuilder(bytes.Length * 2);

        foreach (var b in bytes)
        {
            // RFC 4515 Section 3: escape NUL, '*', '(', ')', '\', and control / non-ASCII bytes if needed
            if (b is 0x00 or (byte)'*' or (byte)'(' or (byte)')' or (byte)'\\' || b < 0x20 || b == 0x7F)
            {
                sb.Append('\\');
                sb.Append(b.ToString("x2", CultureInfo.InvariantCulture));
            }
            else
            {
                sb.Append((char)b);
            }
        }

        return sb.ToString();
    }

    public static string EscapeLdapRdnValue(string rawRdnValue)
    {
        if (string.IsNullOrEmpty(rawRdnValue))
        {
            return string.Empty;
        }

        var sb = new StringBuilder(rawRdnValue.Length + 8);
        for (var i = 0; i < rawRdnValue.Length; i++)
        {
            var ch = rawRdnValue[i];

            if (i == 0 && (ch == ' ' || ch == '#'))
            {
                sb.Append('\\').Append(ch);
                continue;
            }

            if (i == rawRdnValue.Length - 1 && ch == ' ')
            {
                sb.Append("\\ ");
                continue;
            }

            // RFC 4514 Section 2.4 + '=' protection inside RDN values
            switch (ch)
            {
                case ',':
                case '+':
                case '"':
                case '\\':
                case '<':
                case '>':
                case ';':
                case '=':
                    sb.Append('\\').Append(ch);
                    break;
                case '\0':
                    sb.Append("\\00");
                    break;
                default:
                    if (char.IsControl(ch))
                    {
                        sb.Append('\\').Append(((int)ch).ToString("x2", CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        sb.Append(ch);
                    }

                    break;
            }
        }

        return sb.ToString();
    }

    public static string BuildSafeChildDn(string rdnPrefix, string rawCommonName, string parentDistinguishedName)
    {
        if (rdnPrefix is not ("CN" or "OU"))
        {
            throw new ArgumentException("RDN prefix must be 'CN' or 'OU'.", nameof(rdnPrefix));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(rawCommonName);
        if (!IsValidDistinguishedName(parentDistinguishedName))
        {
            throw new ArgumentException("Parent Distinguished Name is syntactically invalid.", nameof(parentDistinguishedName));
        }

        var escapedName = EscapeLdapRdnValue(rawCommonName.Trim());
        return $"{rdnPrefix}={escapedName},{parentDistinguishedName.Trim()}";
    }

    public static bool IsValidDistinguishedName(string? distinguishedName)
    {
        if (string.IsNullOrWhiteSpace(distinguishedName) ||
            distinguishedName.Contains('\0', StringComparison.Ordinal) ||
            distinguishedName.Contains('\r', StringComparison.Ordinal) ||
            distinguishedName.Contains('\n', StringComparison.Ordinal))
        {
            return false;
        }

        var trimmed = distinguishedName.Trim();
        return trimmed.Contains("DC=", StringComparison.OrdinalIgnoreCase) &&
               (trimmed.StartsWith("CN=", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("OU=", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("DC=", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Verifies that targetDn sits strictly at or beneath delegatedRootOuDn (Least-Privilege OU Scope Guard).
    /// </summary>
    public static bool IsWithinDelegatedOuScope(string targetDn, string delegatedRootOuDn)
    {
        if (!IsValidDistinguishedName(targetDn) || !IsValidDistinguishedName(delegatedRootOuDn))
        {
            return false;
        }

        var normalizedTarget = targetDn.Trim();
        var normalizedRoot = delegatedRootOuDn.Trim();

        return normalizedTarget.Equals(normalizedRoot, StringComparison.OrdinalIgnoreCase) ||
               normalizedTarget.EndsWith("," + normalizedRoot, StringComparison.OrdinalIgnoreCase);
    }

    public static string EscapeSqlLikePattern(string? rawQuery)
    {
        if (string.IsNullOrWhiteSpace(rawQuery))
        {
            return string.Empty;
        }

        return rawQuery.Trim()
            .Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("%", "\\%", StringComparison.Ordinal)
            .Replace("_", "\\_", StringComparison.Ordinal);
    }

    public static string NeutralizeCsvCell(string? cellValue)
    {
        if (string.IsNullOrEmpty(cellValue))
        {
            return string.Empty;
        }

        var sanitized = cellValue
            .Replace("\r", " ", StringComparison.Ordinal)
            .Replace("\n", " ", StringComparison.Ordinal);

        // Defend against CSV Formula Injection (=, +, -, @, Tab) when logs are opened in Excel
        if (sanitized.Length > 0 && sanitized[0] is '=' or '+' or '-' or '@' or '\t')
        {
            sanitized = "'" + sanitized;
        }

        if (sanitized.Contains(',', StringComparison.Ordinal) || sanitized.Contains('"', StringComparison.Ordinal))
        {
            sanitized = "\"" + sanitized.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
        }

        return sanitized;
    }
}

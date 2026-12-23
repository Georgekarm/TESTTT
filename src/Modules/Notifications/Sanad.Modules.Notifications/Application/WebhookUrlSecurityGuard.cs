using System.Net;
using System.Net.Sockets;
using Sanad.Modules.Notifications.Contracts;

namespace Sanad.Modules.Notifications.Application;

/// <summary>
/// Strict SSRF guard for outbound tenant webhook channels (Slack, Teams, Telegram, Generic HTTPS).
/// Allows ONLY public HTTPS destinations, rejects localhost/private/metadata IP ranges, and masks secret URL paths on persistence.
/// </summary>
public static class WebhookUrlSecurityGuard
{
    public static WebhookUrlValidationResult ValidateAndMask(string? rawUrl)
    {
        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            return new WebhookUrlValidationResult(false, "Webhook URL is required.", null);
        }

        var trimmed = rawUrl.Trim();
        if (trimmed.Length > 2048 || !Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            return new WebhookUrlValidationResult(false, "Webhook URL is malformed.", null);
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return new WebhookUrlValidationResult(false, "Only public HTTPS webhook URLs are allowed (http:// is blocked).", null);
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            return new WebhookUrlValidationResult(false, "Embedded credentials in webhook URLs are forbidden.", null);
        }

        var host = uri.Host.Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(host) ||
            host == "localhost" ||
            host.EndsWith(".local", StringComparison.Ordinal) ||
            host.EndsWith(".internal", StringComparison.Ordinal) ||
            host.EndsWith(".localhost", StringComparison.Ordinal) ||
            !host.Contains('.', StringComparison.Ordinal))
        {
            return new WebhookUrlValidationResult(false, "Localhost and internal domain destinations are blocked (SSRF guard).", null);
        }

        if (IPAddress.TryParse(host, out var ip))
        {
            if (IsPrivateOrReservedIp(ip))
            {
                return new WebhookUrlValidationResult(false, "Private, loopback, and cloud metadata IP addresses are blocked (SSRF guard).", null);
            }
        }

        var masked = $"https://{host}/***[SEALED]";
        return new WebhookUrlValidationResult(true, null, masked);
    }

    private static bool IsPrivateOrReservedIp(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip))
        {
            return true;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return b[0] == 0 ||
                   b[0] == 10 ||
                   b[0] == 127 ||
                   (b[0] == 169 && b[1] == 254) ||
                   (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                   (b[0] == 192 && b[1] == 168) ||
                   (b[0] == 100 && b[1] >= 64 && b[1] <= 127);
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            var b = ip.GetAddressBytes();
            return ip.IsIPv6LinkLocal ||
                   ip.IsIPv6SiteLocal ||
                   ip.IsIPv6Multicast ||
                   (b[0] & 0xFE) == 0xFC; // fc00::/7 Unique Local Addresses
        }

        return true;
    }
}

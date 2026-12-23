namespace Sanad.Modules.Notifications.Contracts;

public sealed record WebhookUrlValidationResult(
    bool IsValid,
    string? ErrorReason,
    string? MaskedUrl);

public sealed record TenantWebhookChannelDto(
    string Id,
    string TenantSlug,
    string ChannelType,
    string DisplayName,
    string MaskedUrl,
    bool Enabled,
    DateTimeOffset CreatedAtUtc);

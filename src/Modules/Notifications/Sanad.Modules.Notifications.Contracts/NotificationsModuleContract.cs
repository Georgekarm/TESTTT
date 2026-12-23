namespace Sanad.Modules.Notifications.Contracts;

/// <summary>
/// Public cross-module contract boundary for the Notifications module.
/// Zero-cost notification channels (Web Push VAPID, Telegram, Teams Webhook, Customer SMTP) with deduplication.
/// </summary>
public static class NotificationsModuleContract
{
    public const string ModuleName = "Notifications";
}

using Microsoft.Extensions.DependencyInjection;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Notifications.Contracts;

namespace Sanad.Modules.Notifications;

/// <summary>
/// Isolated implementation of the Notifications vertical module (PostgreSQL schema: 'notify').
/// Zero-cost notification channels (Web Push VAPID, Telegram, Teams Webhook, Customer SMTP) with deduplication.
/// </summary>
public sealed class NotificationsModule : ISanadModule
{
    public const string SchemaName = "notify";

    public string Name => NotificationsModuleContract.ModuleName;

    public string PostgresSchema => SchemaName;

    public void Register(IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
    }
}

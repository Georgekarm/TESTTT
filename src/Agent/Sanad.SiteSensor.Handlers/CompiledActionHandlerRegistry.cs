using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Contracts.Agent;

namespace Sanad.SiteSensor.Handlers;

public sealed record ActionExecutionOutcome(
    bool Applied,
    string Summary,
    string? BeforeSnapshotJson,
    string? AfterSnapshotJson,
    long? ObservedUsnChanged);

/// <summary>
/// Compiled ActionCode handler interface (Decision D7: Zero Raw Shell).
/// Every handler executes strongly-typed compiled Windows/LDAP/GPO APIs — never dynamic script text.
/// </summary>
public interface ICompiledActionHandler
{
    string ActionCode { get; }
    Task<Result<ActionExecutionOutcome>> DryRunAsync(ActionEnvelope envelope, CancellationToken cancellationToken);
    Task<Result<ActionExecutionOutcome>> ExecuteAsync(ActionEnvelope envelope, CancellationToken cancellationToken);
}

public sealed class CompiledActionHandlerRegistry
{
    private readonly Dictionary<string, ICompiledActionHandler> _handlers;

    public CompiledActionHandlerRegistry(IEnumerable<ICompiledActionHandler> handlers)
    {
        ArgumentNullException.ThrowIfNull(handlers);

        var map = new Dictionary<string, ICompiledActionHandler>(StringComparer.Ordinal);
        foreach (var handler in handlers)
        {
            if (!ActionCodeCatalog.IsWhitelisted(handler.ActionCode))
            {
                throw new InvalidOperationException(
                    $"Refusing to register non-whitelisted ActionCode '{handler.ActionCode}'.");
            }

            if (!map.TryAdd(handler.ActionCode, handler))
            {
                throw new InvalidOperationException(
                    $"Duplicate handler registration for ActionCode '{handler.ActionCode}'.");
            }
        }

        _handlers = map;
    }

    public bool TryGetHandler(string actionCode, out ICompiledActionHandler? handler)
    {
        if (!ActionCodeCatalog.IsWhitelisted(actionCode))
        {
            handler = null;
            return false;
        }

        return _handlers.TryGetValue(actionCode, out handler);
    }
}

using System.Collections.Concurrent;
using Grpc.Core;
using Microsoft.AspNetCore.SignalR;
using Sanad.Contracts.Agent.Grpc;

namespace Sanad.Api.Gateway;

/// <summary>
/// Thread-safe monotonic sequence gate shared between primary gRPC stream and fallback SignalR hub.
/// Rejects duplicate or out-of-order sensor messages across transport failovers.
/// </summary>
public sealed class AgentSequenceCoordinator
{
    private readonly ConcurrentDictionary<string, long> _lastSequences = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, string> _revokedAgents = new(StringComparer.Ordinal);

    public (bool Accepted, string Reason) ValidateAndAdvance(string agentId, long sequenceNumber)
    {
        if (string.IsNullOrWhiteSpace(agentId))
        {
            return (false, "Missing agent_id.");
        }

        if (_revokedAgents.TryGetValue(agentId, out var revocationReason))
        {
            return (false, $"Agent revoked: {revocationReason}");
        }

        while (true)
        {
            var current = _lastSequences.GetOrAdd(agentId, 0L);
            if (sequenceNumber <= current)
            {
                return (false, $"Replay/out-of-order rejected: sequence {sequenceNumber} <= last {current}.");
            }

            if (_lastSequences.TryUpdate(agentId, sequenceNumber, current))
            {
                return (true, string.Empty);
            }
        }
    }

    public void RevokeAgent(string agentId, string reason) => _revokedAgents[agentId] = reason;
}

public sealed class AgentGrpcGatewayService(AgentSequenceCoordinator sequences)
    : SiteSensorGateway.SiteSensorGatewayBase
{
    public override async Task ConnectStream(
        IAsyncStreamReader<SensorMessage> requestStream,
        IServerStreamWriter<ControlPlaneMessage> responseStream,
        ServerCallContext context)
    {
        await foreach (var message in requestStream.ReadAllAsync(context.CancellationToken))
        {
            var (accepted, reason) = sequences.ValidateAndAdvance(message.AgentId, message.SequenceNumber);

            await responseStream.WriteAsync(
                new ControlPlaneMessage
                {
                    MessageId = Guid.CreateVersion7().ToString("D"),
                    Ack = new AckPayload
                    {
                        AcknowledgedSequence = message.SequenceNumber,
                        Accepted = accepted,
                        RejectionReason = reason
                    }
                },
                context.CancellationToken);
        }
    }
}

public sealed record SignalRAgentAck(long AcknowledgedSequence, bool Accepted, string RejectionReason);

/// <summary>
/// Automatic WebSockets fallback hub when customer firewalls or proxies inspect/break HTTP/2 gRPC streams.
/// </summary>
public sealed class AgentFallbackHub(AgentSequenceCoordinator sequences) : Hub
{
    public Task<SignalRAgentAck> SendHeartbeatAsync(string agentId, long sequenceNumber, string operatingMode)
    {
        _ = operatingMode;
        var (accepted, reason) = sequences.ValidateAndAdvance(agentId, sequenceNumber);
        return Task.FromResult(new SignalRAgentAck(sequenceNumber, accepted, reason));
    }
}

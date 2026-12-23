namespace Sanad.SiteSensor.Comms;

public enum SensorTransportChannel
{
    GrpcHttp2 = 1,
    SignalRWebSockets = 2,
    HttpsLongPolling = 3
}

/// <summary>
/// Manages resilient outbound-443 channel selection:
/// gRPC (primary) -> SignalR WebSockets (fallback when firewalls break HTTP/2) -> HTTPS Long-Poll.
/// </summary>
public sealed class ResilientTransportSelector
{
    private long _sequenceNumber;

    public SensorTransportChannel ActiveChannel { get; private set; } = SensorTransportChannel.GrpcHttp2;

    public long NextSequenceNumber() => Interlocked.Increment(ref _sequenceNumber);

    public SensorTransportChannel FailoverToNextChannel()
    {
        ActiveChannel = ActiveChannel switch
        {
            SensorTransportChannel.GrpcHttp2 => SensorTransportChannel.SignalRWebSockets,
            SensorTransportChannel.SignalRWebSockets => SensorTransportChannel.HttpsLongPolling,
            _ => SensorTransportChannel.GrpcHttp2
        };

        return ActiveChannel;
    }

    public void RestorePrimaryGrpc() => ActiveChannel = SensorTransportChannel.GrpcHttp2;
}

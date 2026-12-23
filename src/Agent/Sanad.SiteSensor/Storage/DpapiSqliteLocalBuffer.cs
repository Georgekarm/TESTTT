using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;

namespace Sanad.SiteSensor.Storage;

public sealed record BufferedTelemetryItem(long Id, string CollectorName, string PayloadJson, DateTimeOffset CreatedAtUtc);

/// <summary>
/// Offline encrypted SQLite buffer for SiteSensor (MASTER_BLUEPRINT Section 5.2).
/// Encrypts buffered payloads at rest using Windows DPAPI (LocalMachine) and persists consumed anti-replay nonces across reboots.
/// </summary>
public sealed class DpapiSqliteLocalBuffer : IDisposable
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("Sanad.SiteSensor.LocalBuffer.v1");
    private readonly SqliteConnection _connection;

    public DpapiSqliteLocalBuffer(string databasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        SQLitePCL.Batteries_V2.Init();
        var connString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false
        }.ToString();

        _connection = new SqliteConnection(connString);
        _connection.Open();
        EnsureSchema();
    }

    private void EnsureSchema()
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = """
            CREATE TABLE IF NOT EXISTS buffered_telemetry (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                collector_name TEXT NOT NULL,
                protected_payload BLOB NOT NULL,
                created_at_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS consumed_nonces (
                nonce TEXT PRIMARY KEY,
                consumed_at_utc TEXT NOT NULL
            );
            """;
        cmd.ExecuteNonQuery();
    }

    public long EnqueueTelemetry(string collectorName, string payloadJson, DateTimeOffset utcNow)
    {
        var plaintext = Encoding.UTF8.GetBytes(payloadJson);
        var protectedBytes = ProtectBytes(plaintext);

        using var cmd = _connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO buffered_telemetry (collector_name, protected_payload, created_at_utc)
            VALUES ($name, $payload, $created);
            SELECT last_insert_rowid();
            """;
        cmd.Parameters.AddWithValue("$name", collectorName);
        cmd.Parameters.AddWithValue("$payload", protectedBytes);
        cmd.Parameters.AddWithValue("$created", utcNow.ToString("O"));

        return (long)(cmd.ExecuteScalar() ?? 0L);
    }

    public IReadOnlyList<BufferedTelemetryItem> PeekBatch(int maxCount = 50)
    {
        var list = new List<BufferedTelemetryItem>();
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = """
            SELECT id, collector_name, protected_payload, created_at_utc
            FROM buffered_telemetry
            ORDER BY id ASC
            LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$limit", maxCount);

        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            var id = reader.GetInt64(0);
            var name = reader.GetString(1);
            var protectedBlob = (byte[])reader.GetValue(2);
            var createdAt = DateTimeOffset.Parse(reader.GetString(3), System.Globalization.CultureInfo.InvariantCulture);

            var plaintext = UnprotectBytes(protectedBlob);
            list.Add(new BufferedTelemetryItem(id, name, Encoding.UTF8.GetString(plaintext), createdAt));
        }

        return list;
    }

    public void AcknowledgeSent(long id)
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "DELETE FROM buffered_telemetry WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        cmd.ExecuteNonQuery();
    }

    public bool TryRecordConsumedNonce(string nonce, DateTimeOffset utcNow)
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = """
            INSERT OR IGNORE INTO consumed_nonces (nonce, consumed_at_utc)
            VALUES ($nonce, $ts);
            """;
        cmd.Parameters.AddWithValue("$nonce", nonce);
        cmd.Parameters.AddWithValue("$ts", utcNow.ToString("O"));
        return cmd.ExecuteNonQuery() == 1;
    }

    public byte[] ReadRawStoredBlobForAudit(long id)
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "SELECT protected_payload FROM buffered_telemetry WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        return (byte[])(cmd.ExecuteScalar() ?? Array.Empty<byte>());
    }

    private static byte[] ProtectBytes(byte[] plaintext)
    {
        if (OperatingSystem.IsWindows())
        {
            return ProtectedData.Protect(plaintext, Entropy, DataProtectionScope.LocalMachine);
        }

        throw new PlatformNotSupportedException("SiteSensor DPAPI protection requires Windows.");
    }

    private static byte[] UnprotectBytes(byte[] protectedBlob)
    {
        if (OperatingSystem.IsWindows())
        {
            return ProtectedData.Unprotect(protectedBlob, Entropy, DataProtectionScope.LocalMachine);
        }

        throw new PlatformNotSupportedException("SiteSensor DPAPI protection requires Windows.");
    }

    public void Dispose()
    {
        _connection.Dispose();
    }
}

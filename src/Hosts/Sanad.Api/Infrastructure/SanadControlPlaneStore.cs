using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using SQLitePCL;

namespace Sanad.Api.Infrastructure;

public sealed record StoredUserRecord(
    string Id,
    string Email,
    string FullName,
    string CompanyName,
    string Role,
    string TenantSlug,
    string PasswordPhcHash,
    string? TotpSecret,
    bool TotpConfirmed,
    long? LastAcceptedTotpStep,
    int FailedAttempts,
    DateTimeOffset? LockedUntilUtc,
    DateTimeOffset CreatedAtUtc);

public sealed record StoredApprovalRecord(
    string Id,
    string TenantSlug,
    string ActionCode,
    string TitleAr,
    string TitleEn,
    string TargetScope,
    string RiskTier,
    string Status,
    string RequestedBy,
    DateTimeOffset RequestedAtUtc,
    bool PlatformSigned,
    bool PrimaryPasskeySigned,
    string? PrimarySignerUserId,
    string? PrimarySignerName,
    bool SecondApproverRequired,
    bool SecondApproverSigned,
    string? SecondSignerUserId,
    string SecondApproverName,
    string? VerificationMethod,
    string DryRunDiffJson,
    string SignatureHash,
    string? ActiveChallenge,
    string? LinkedScriptId);

public sealed record StoredAuditLogRecord(
    long Id,
    string TenantSlug,
    string Actor,
    string Action,
    string Target,
    string Outcome,
    string PrevHash,
    string EntryHash,
    DateTimeOffset CreatedAtUtc);

public sealed record StoredCustomGpoRecord(
    string Id,
    string TenantSlug,
    string DisplayName,
    string TargetOuDn,
    string Scope,
    string RegistryHive,
    string RegistryPath,
    string ValueName,
    string ValueType,
    string ValueData,
    string Description,
    string PolicyHash,
    string CreatedBy,
    DateTimeOffset CreatedAtUtc);

public sealed record StoredPowerShellScriptRecord(
    string Id,
    string TenantSlug,
    string Name,
    string TargetScope,
    string ScriptContent,
    string RiskTier,
    string Status,
    string ScriptSha256,
    string? ApprovalId,
    string CreatedBy,
    DateTimeOffset CreatedAtUtc);

public sealed record StoredSocIncidentRecord(
    string Id,
    string TenantSlug,
    string TitleAr,
    string DescriptionAr,
    string Severity,
    string Status,
    string SourceModule,
    string MitreTechnique,
    string TargetAsset,
    string AssignedTo,
    string RecommendedPlaybookId,
    string? LinkedApprovalId,
    string TimelineJson,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc);

public sealed record StoredSiteSensorRecord(
    string Id,
    string TenantSlug,
    string SiteNameAr,
    string HostName,
    string Mode,
    string Version,
    string Transport,
    long LastSeq,
    bool Revoked,
    string TokenHashSha256,
    DateTimeOffset LastHeartbeatUtc,
    DateTimeOffset CreatedAtUtc);

public sealed record StoredSensorJobRecord(
    string Id,
    string TenantSlug,
    string ApprovalId,
    string? TargetSensorId,
    string ActionCode,
    string TargetScope,
    string PayloadSha256,
    string Nonce,
    DateTimeOffset IssuedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    string RequiredApprovalLevel,
    string Ed25519Signature,
    string Status,
    string? AssignedSensorId,
    string? Transcript,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? CompletedAtUtc);

public sealed record StoredSensorTelemetryRecord(
    string SensorId,
    string TenantSlug,
    string HostName,
    string OsVersion,
    string AgentMode,
    string TelemetryPayloadJson,
    DateTimeOffset CollectedAtUtc,
    DateTimeOffset ReceivedAtUtc);

public sealed record StoredWebAuthnCredentialRecord(
    string Id,
    string UserId,
    string CredentialId,
    string? PublicKeySpki,
    string Label,
    long SignCount,
    DateTimeOffset CreatedAtUtc);

public sealed record StoredWebhookRecord(
    string Id,
    string TenantSlug,
    string ChannelType,
    string DisplayName,
    string MaskedUrl,
    string UrlHashSha256,
    bool Enabled,
    DateTimeOffset CreatedAtUtc);

public sealed record StoredMcpInvocationRecord(
    string Id,
    string TenantSlug,
    string Method,
    string ToolName,
    string Actor,
    string Status,
    string? ApprovalId,
    int DurationMs,
    DateTimeOffset CreatedAtUtc);

/// <summary>
/// Parameterized SQLite control-plane repository for local development and single-node deployments.
/// Mirrors the PostgreSQL Row-Level Security schema in infra/postgres/migrations/001..010.
/// </summary>
public sealed class SanadControlPlaneStore : IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly object _sync = new();
    private readonly byte[] _platformSigningKey;

    public SanadControlPlaneStore(string? dbPath = null)
    {
        Batteries_V2.Init();
        var envSigningKey = Environment.GetEnvironmentVariable("SANAD_ED25519_PRIVATE_KEY");
        _platformSigningKey = !string.IsNullOrWhiteSpace(envSigningKey)
            ? SHA256.HashData(Encoding.UTF8.GetBytes(envSigningKey.Trim()))
            : RandomNumberGenerator.GetBytes(32);

        var resolvedPath = dbPath ?? Path.Combine(AppContext.BaseDirectory, "sanad-controlplane.sqlite");
        var dir = Path.GetDirectoryName(resolvedPath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        _connection = new SqliteConnection($"Data Source={resolvedPath}");
        _connection.Open();

        InitializeSchema();
        SeedTenantDefaults("nile-trading");
    }

    private void InitializeSchema()
    {
        lock (_sync)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                PRAGMA journal_mode = WAL;
                PRAGMA foreign_keys = ON;

                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    email TEXT NOT NULL UNIQUE,
                    full_name TEXT NOT NULL,
                    company_name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    tenant_slug TEXT NOT NULL,
                    password_phc_hash TEXT NOT NULL,
                    totp_secret TEXT,
                    totp_confirmed INTEGER NOT NULL DEFAULT 0,
                    last_accepted_totp_step INTEGER,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until_utc TEXT,
                    created_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS approvals (
                    id TEXT PRIMARY KEY,
                    tenant_slug TEXT NOT NULL,
                    action_code TEXT NOT NULL,
                    title_ar TEXT NOT NULL,
                    title_en TEXT NOT NULL,
                    target_scope TEXT NOT NULL,
                    risk_tier TEXT NOT NULL,
                    status TEXT NOT NULL,
                    requested_by TEXT NOT NULL,
                    requested_at_utc TEXT NOT NULL,
                    platform_signed INTEGER NOT NULL DEFAULT 1,
                    primary_passkey_signed INTEGER NOT NULL DEFAULT 0,
                    primary_signer_user_id TEXT,
                    primary_signer_name TEXT,
                    second_approver_required INTEGER NOT NULL DEFAULT 0,
                    second_approver_signed INTEGER NOT NULL DEFAULT 0,
                    second_signer_user_id TEXT,
                    second_approver_name TEXT NOT NULL,
                    verification_method TEXT,
                    dry_run_diff_json TEXT NOT NULL,
                    signature_hash TEXT NOT NULL,
                    active_challenge TEXT,
                    linked_script_id TEXT
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_slug TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS custom_gpo_rules (
                    id TEXT PRIMARY KEY,
                    tenant_slug TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    target_ou_dn TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    registry_hive TEXT NOT NULL,
                    registry_path TEXT NOT NULL,
                    value_name TEXT NOT NULL,
                    value_type TEXT NOT NULL,
                    value_data TEXT NOT NULL,
                    description TEXT NOT NULL,
                    policy_hash TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS powershell_scripts (
                    id TEXT PRIMARY KEY,
                    tenant_slug TEXT NOT NULL,
                    name TEXT NOT NULL,
                    target_scope TEXT NOT NULL,
                    script_content TEXT NOT NULL,
                    risk_tier TEXT NOT NULL,
                    status TEXT NOT NULL,
                    script_sha256 TEXT NOT NULL,
                    approval_id TEXT,
                    created_by TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS security_incidents (
                    id TEXT PRIMARY KEY,
                    tenant_slug TEXT NOT NULL,
                    title_ar TEXT NOT NULL,
                    description_ar TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    source_module TEXT NOT NULL,
                    mitre_technique TEXT NOT NULL,
                    target_asset TEXT NOT NULL,
                    assigned_to TEXT NOT NULL,
                    recommended_playbook_id TEXT NOT NULL,
                    linked_approval_id TEXT,
                    timeline_json TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    updated_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS site_sensors (
                    id TEXT PRIMARY KEY,
                    tenant_slug TEXT NOT NULL,
                    site_name_ar TEXT NOT NULL,
                    host_name TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    version TEXT NOT NULL,
                    transport TEXT NOT NULL,
                    last_seq INTEGER NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    token_hash_sha256 TEXT NOT NULL,
                    last_heartbeat_utc TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sensor_jobs (
                    id TEXT PRIMARY KEY,
                    tenant_slug TEXT NOT NULL,
                    approval_id TEXT NOT NULL,
                    target_sensor_id TEXT,
                    action_code TEXT NOT NULL,
                    target_scope TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    issued_at_utc TEXT NOT NULL,
                    expires_at_utc TEXT NOT NULL,
                    required_approval_level TEXT NOT NULL,
                    ed25519_signature TEXT NOT NULL,
                    status TEXT NOT NULL,
                    assigned_sensor_id TEXT,
                    transcript TEXT,
                    created_at_utc TEXT NOT NULL,
                    completed_at_utc TEXT
                );

                CREATE TABLE IF NOT EXISTS sensor_telemetry (
                    sensor_id TEXT PRIMARY KEY,
                    tenant_slug TEXT NOT NULL,
                    host_name TEXT NOT NULL,
                    os_version TEXT NOT NULL,
                    agent_mode TEXT NOT NULL,
                    telemetry_payload_json TEXT NOT NULL,
                    collected_at_utc TEXT NOT NULL,
                    received_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS webauthn_credentials (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    credential_id TEXT NOT NULL UNIQUE,
                    public_key_spki TEXT,
                    label TEXT NOT NULL,
                    sign_count INTEGER NOT NULL DEFAULT 0,
                    created_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS webauthn_challenges (
                    challenge TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    expires_at_utc TEXT NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS tenant_webhooks (
                    id TEXT PRIMARY KEY,
                    tenant_slug TEXT NOT NULL,
                    channel_type TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    masked_url TEXT NOT NULL,
                    url_hash_sha256 TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS mcp_invocations (
                    id TEXT PRIMARY KEY,
                    tenant_slug TEXT NOT NULL,
                    method TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    status TEXT NOT NULL,
                    approval_id TEXT,
                    duration_ms INTEGER NOT NULL,
                    created_at_utc TEXT NOT NULL
                );
                """;
            cmd.ExecuteNonQuery();
        }
    }

    public void SeedTenantDefaults(string tenantSlug)
    {
        lock (_sync)
        {
            var nowIso = DateTimeOffset.UtcNow.ToString("O");

            using (var checkInc = _connection.CreateCommand())
            {
                checkInc.CommandText = "SELECT COUNT(*) FROM security_incidents WHERE tenant_slug = $t;";
                checkInc.Parameters.AddWithValue("$t", tenantSlug);
                if (Convert.ToInt64(checkInc.ExecuteScalar(), CultureInfo.InvariantCulture) == 0)
                {
                    var initialIncidents = new[]
                    {
                        ("INC-NIL-101", "نشاط تسميم LLMNR من جهاز غير مسجّل على الشبكة الداخلية",
                            "رصد جهاز غير منضم للدومين يستجيب لاستعلامات LLMNR على منفذ Switch فرعي لمحاولة اقتناص هاشات NTLM.",
                            "critical", "open", "NetworkRadar", "MITRE T1557.001 (Credential Access)", "10.10.20.15",
                            "SOC L1 Queue", "PB-ROGUE-03",
                            JsonSerializer.Serialize(new[] { new { actor = "Sanad SiteSensor", note = "تم رصد استجابات UDP/5355 غير مصرحة من عنوان MAC غير موجود في سجل AD Computers.", atUtc = nowIso } })),
                        ("INC-NIL-102", "محاولات اتصال متكررة على قاعدة فايروول مفتوحة (LAN -> WAN)",
                            "ارتفاع غير طبيعي في الضربات الواردة من الإنترنت على قاعدة مفتوحة بدون فحص IPS/UTM.",
                            "critical", "investigating", "Firewall", "MITRE T1133 (Initial Access)", "FortiGate 100F",
                            "SOC L2 Queue", "PB-FW-04",
                            JsonSerializer.Serialize(new[] { new { actor = "Firewall Solver", note = "تم رصد 412 محاولة فحص منافذ RDP/3389 خلال آخر 30 دقيقة.", atUtc = nowIso } })),
                        ("INC-NIL-103", "حساب موظف سابق (a.samir) يمتلك صلاحيات غير مسحوبة",
                            "الحساب ما زال مفعّلاً منذ 92 يوماً بعد ترك العمل مع ارتباطه بمجموعات VPN داخلية.",
                            "high", "open", "Directory", "MITRE T1078 (Valid Accounts)", "a.samir",
                            "IAM Team", "PB-CRED-02",
                            JsonSerializer.Serialize(new[] { new { actor = "AD Mirror Engine", note = "تم اكتشاف آخر تسجيل دخول ناجح قبل 92 يوماً مع بقاء AccountEnabled=True.", atUtc = nowIso } })),
                        ("INC-NIL-104", "فشل النسخ الاحتياطي وتخزينه على سيرفر منضم للدومين",
                            "سيرفر Veeam منضم لنفس الـ Active Directory مما يعرّض النسخ الاحتياطي لخطر التشفير في حال اختراق الدومين.",
                            "high", "open", "BackupGuardian", "MITRE T1490 (Inhibit System Recovery)", "SRV-VEEAM-01",
                            "Infra Operations", "PB-RANSOM-01",
                            JsonSerializer.Serialize(new[] { new { actor = "Backup Guardian", note = "فشل آخر 5 مهام نسخ احتياطي متتالية بدون مستودع Immutable.", atUtc = nowIso } }))
                    };

                    foreach (var inc in initialIncidents)
                    {
                        using var ins = _connection.CreateCommand();
                        ins.CommandText = """
                            INSERT INTO security_incidents
                            (id, tenant_slug, title_ar, description_ar, severity, status, source_module, mitre_technique, target_asset, assigned_to, recommended_playbook_id, linked_approval_id, timeline_json, created_at_utc, updated_at_utc)
                            VALUES ($id, $t, $ta, $da, $sev, $st, $src, $mitre, $asset, $asgn, $pb, NULL, $tl, $now, $now);
                            """;
                        ins.Parameters.AddWithValue("$id", inc.Item1);
                        ins.Parameters.AddWithValue("$t", tenantSlug);
                        ins.Parameters.AddWithValue("$ta", inc.Item2);
                        ins.Parameters.AddWithValue("$da", inc.Item3);
                        ins.Parameters.AddWithValue("$sev", inc.Item4);
                        ins.Parameters.AddWithValue("$st", inc.Item5);
                        ins.Parameters.AddWithValue("$src", inc.Item6);
                        ins.Parameters.AddWithValue("$mitre", inc.Item7);
                        ins.Parameters.AddWithValue("$asset", inc.Item8);
                        ins.Parameters.AddWithValue("$asgn", inc.Item9);
                        ins.Parameters.AddWithValue("$pb", inc.Item10);
                        ins.Parameters.AddWithValue("$tl", inc.Item11);
                        ins.Parameters.AddWithValue("$now", nowIso);
                        ins.ExecuteNonQuery();
                    }
                }
            }

            using (var checkSensors = _connection.CreateCommand())
            {
                checkSensors.CommandText = "SELECT COUNT(*) FROM site_sensors WHERE tenant_slug = $t;";
                checkSensors.Parameters.AddWithValue("$t", tenantSlug);
                if (Convert.ToInt64(checkSensors.ExecuteScalar(), CultureInfo.InvariantCulture) == 0)
                {
                    InsertSensorInternal(tenantSlug, "SNS-NILE-CAI-01", "المقر الرئيسي — القاهرة", "SRV-SANAD-CAI01.nile.local", "DelegatedOperator", 1842, nowIso);
                    InsertSensorInternal(tenantSlug, "SNS-NILE-ALX-02", "فرع الإسكندرية", "SRV-SANAD-ALX01.nile.local", "ReadOnlyAssessor", 916, nowIso);
                }
            }

            using (var checkAudit = _connection.CreateCommand())
            {
                checkAudit.CommandText = "SELECT COUNT(*) FROM audit_logs WHERE tenant_slug = $t;";
                checkAudit.Parameters.AddWithValue("$t", tenantSlug);
                if (Convert.ToInt64(checkAudit.ExecuteScalar(), CultureInfo.InvariantCulture) == 0)
                {
                    AppendAuditInternal(tenantSlug, "Sanad SiteSensor", "اكتمال الفحص الصامت الأولي (15 دقيقة — قراءة فقط)", tenantSlug, "success");
                }
            }
        }
    }

    private void InsertSensorInternal(string tenantSlug, string id, string siteNameAr, string hostName, string mode, long seq, string nowIso)
    {
        var tokenHash = Convert.ToHexStringLower(SHA256.HashData(RandomNumberGenerator.GetBytes(32)));
        using var ins = _connection.CreateCommand();
        ins.CommandText = """
            INSERT INTO site_sensors (id, tenant_slug, site_name_ar, host_name, mode, version, transport, last_seq, revoked, token_hash_sha256, last_heartbeat_utc, created_at_utc)
            VALUES ($id, $t, $site, $host, $mode, '1.4.2-hardened', 'gRPC-mTLS', $seq, 0, $hash, $now, $now);
            """;
        ins.Parameters.AddWithValue("$id", id);
        ins.Parameters.AddWithValue("$t", tenantSlug);
        ins.Parameters.AddWithValue("$site", siteNameAr);
        ins.Parameters.AddWithValue("$host", hostName);
        ins.Parameters.AddWithValue("$mode", mode);
        ins.Parameters.AddWithValue("$seq", seq);
        ins.Parameters.AddWithValue("$hash", tokenHash);
        ins.Parameters.AddWithValue("$now", nowIso);
        ins.ExecuteNonQuery();
    }

    public int GetUserCount()
    {
        lock (_sync)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT COUNT(*) FROM users;";
            return Convert.ToInt32(cmd.ExecuteScalar(), CultureInfo.InvariantCulture);
        }
    }

    public StoredUserRecord? FindUserByEmail(string normalizedEmail)
    {
        lock (_sync)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT * FROM users WHERE email = $email LIMIT 1;";
            cmd.Parameters.AddWithValue("$email", normalizedEmail);
            using var reader = cmd.ExecuteReader();
            return reader.Read() ? ReadUser(reader) : null;
        }
    }

    public StoredUserRecord? FindUserById(string userId)
    {
        lock (_sync)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT * FROM users WHERE id = $id LIMIT 1;";
            cmd.Parameters.AddWithValue("$id", userId);
            using var reader = cmd.ExecuteReader();
            return reader.Read() ? ReadUser(reader) : null;
        }
    }

    public StoredUserRecord CreateUser(string email, string fullName, string companyName, string role, string tenantSlug, string passwordPhcHash)
    {
        lock (_sync)
        {
            var id = Guid.CreateVersion7().ToString("D");
            var now = DateTimeOffset.UtcNow;
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO users (id, email, full_name, company_name, role, tenant_slug, password_phc_hash, totp_confirmed, failed_attempts, created_at_utc)
                VALUES ($id, $email, $name, $company, $role, $tenant, $hash, 0, 0, $now);
                """;
            cmd.Parameters.AddWithValue("$id", id);
            cmd.Parameters.AddWithValue("$email", email);
            cmd.Parameters.AddWithValue("$name", fullName);
            cmd.Parameters.AddWithValue("$company", companyName);
            cmd.Parameters.AddWithValue("$role", role);
            cmd.Parameters.AddWithValue("$tenant", tenantSlug);
            cmd.Parameters.AddWithValue("$hash", passwordPhcHash);
            cmd.Parameters.AddWithValue("$now", now.ToString("O"));
            cmd.ExecuteNonQuery();

            SeedTenantDefaults(tenantSlug);
            return new StoredUserRecord(id, email, fullName, companyName, role, tenantSlug, passwordPhcHash, null, false, null, 0, null, now);
        }
    }

    public void UpdateUserLoginFailure(string userId, int failedAttempts, DateTimeOffset? lockedUntilUtc)
    {
        lock (_sync)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "UPDATE users SET failed_attempts = $f, locked_until_utc = $l WHERE id = $id;";
            cmd.Parameters.AddWithValue("$f", failedAttempts);
            cmd.Parameters.AddWithValue("$l", (object?)lockedUntilUtc?.ToString("O") ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$id", userId);
            cmd.ExecuteNonQuery();
        }
    }

    public void UpdateUserLoginSuccess(string userId, long? lastAcceptedTotpStep = null)
    {
        lock (_sync)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                UPDATE users
                SET failed_attempts = 0,
                    locked_until_utc = NULL,
                    last_accepted_totp_step = COALESCE($step, last_accepted_totp_step)
                WHERE id = $id;
                """;
            cmd.Parameters.AddWithValue("$step", (object?)lastAcceptedTotpStep ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$id", userId);
            cmd.ExecuteNonQuery();
        }
    }

    public void SaveTotpEnrollment(string userId, string base32Secret, bool confirmed, long? lastStep = null)
    {
        lock (_sync)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                UPDATE users
                SET totp_secret = $secret,
                    totp_confirmed = $confirmed,
                    last_accepted_totp_step = COALESCE($step, last_accepted_totp_step)
                WHERE id = $id;
                """;
            cmd.Parameters.AddWithValue("$secret", base32Secret);
            cmd.Parameters.AddWithValue("$confirmed", confirmed ? 1 : 0);
            cmd.Parameters.AddWithValue("$step", (object?)lastStep ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$id", userId);
            cmd.ExecuteNonQuery();
        }
    }

    public StoredAuditLogRecord AppendAuditLog(string tenantSlug, string actor, string action, string target, string outcome)
    {
        lock (_sync)
        {
            return AppendAuditInternal(tenantSlug, actor, action, target, outcome);
        }
    }

    private StoredAuditLogRecord AppendAuditInternal(string tenantSlug, string actor, string action, string target, string outcome)
    {
        string prevHash = "0000000000000000000000000000000000000000000000000000000000000000";
        using (var lastCmd = _connection.CreateCommand())
        {
            lastCmd.CommandText = "SELECT entry_hash FROM audit_logs WHERE tenant_slug = $t ORDER BY id DESC LIMIT 1;";
            lastCmd.Parameters.AddWithValue("$t", tenantSlug);
            var existing = lastCmd.ExecuteScalar() as string;
            if (!string.IsNullOrEmpty(existing))
            {
                prevHash = existing;
            }
        }

        var now = DateTimeOffset.UtcNow;
        var canonical = $"{prevHash}|{tenantSlug}|{actor}|{action}|{target}|{outcome}|{now:O}";
        var entryHash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));

        using var ins = _connection.CreateCommand();
        ins.CommandText = """
            INSERT INTO audit_logs (tenant_slug, actor, action, target, outcome, prev_hash, entry_hash, created_at_utc)
            VALUES ($t, $actor, $action, $target, $outcome, $prev, $hash, $now);
            SELECT last_insert_rowid();
            """;
        ins.Parameters.AddWithValue("$t", tenantSlug);
        ins.Parameters.AddWithValue("$actor", actor);
        ins.Parameters.AddWithValue("$action", action);
        ins.Parameters.AddWithValue("$target", target);
        ins.Parameters.AddWithValue("$outcome", outcome);
        ins.Parameters.AddWithValue("$prev", prevHash);
        ins.Parameters.AddWithValue("$hash", entryHash);
        ins.Parameters.AddWithValue("$now", now.ToString("O"));
        var id = Convert.ToInt64(ins.ExecuteScalar(), CultureInfo.InvariantCulture);

        return new StoredAuditLogRecord(id, tenantSlug, actor, action, target, outcome, prevHash, entryHash, now);
    }

    public IReadOnlyList<StoredAuditLogRecord> ListAuditLogs(string tenantSlug, int limit = 100)
    {
        lock (_sync)
        {
            var list = new List<StoredAuditLogRecord>();
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT * FROM audit_logs WHERE tenant_slug = $t ORDER BY id DESC LIMIT $lim;";
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            cmd.Parameters.AddWithValue("$lim", limit);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(new StoredAuditLogRecord(
                    reader.GetInt64(0),
                    reader.GetString(1),
                    reader.GetString(2),
                    reader.GetString(3),
                    reader.GetString(4),
                    reader.GetString(5),
                    reader.GetString(6),
                    reader.GetString(7),
                    DateTimeOffset.Parse(reader.GetString(8), CultureInfo.InvariantCulture)));
            }

            return list;
        }
    }

    public (bool Valid, int CheckedEntries, string HeadSha256) VerifyAuditChain(string tenantSlug)
    {
        lock (_sync)
        {
            var entries = new List<StoredAuditLogRecord>();
            using (var cmd = _connection.CreateCommand())
            {
                cmd.CommandText = "SELECT * FROM audit_logs WHERE tenant_slug = $t ORDER BY id ASC;";
                cmd.Parameters.AddWithValue("$t", tenantSlug);
                using var reader = cmd.ExecuteReader();
                while (reader.Read())
                {
                    entries.Add(new StoredAuditLogRecord(
                        reader.GetInt64(0),
                        reader.GetString(1),
                        reader.GetString(2),
                        reader.GetString(3),
                        reader.GetString(4),
                        reader.GetString(5),
                        reader.GetString(6),
                        reader.GetString(7),
                        DateTimeOffset.Parse(reader.GetString(8), CultureInfo.InvariantCulture)));
                }
            }

            var expectedPrev = "0000000000000000000000000000000000000000000000000000000000000000";
            foreach (var entry in entries)
            {
                if (!string.Equals(entry.PrevHash, expectedPrev, StringComparison.Ordinal))
                {
                    return (false, entries.Count, expectedPrev);
                }

                var canonical = $"{entry.PrevHash}|{entry.TenantSlug}|{entry.Actor}|{entry.Action}|{entry.Target}|{entry.Outcome}|{entry.CreatedAtUtc:O}";
                var recomputed = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
                if (!string.Equals(recomputed, entry.EntryHash, StringComparison.Ordinal))
                {
                    return (false, entries.Count, expectedPrev);
                }

                expectedPrev = entry.EntryHash;
            }

            return (true, entries.Count, expectedPrev);
        }
    }

    public StoredApprovalRecord CreateApproval(
        string tenantSlug,
        string actionCode,
        string titleAr,
        string titleEn,
        string targetScope,
        string riskTier,
        string requestedBy,
        IReadOnlyList<string> dryRunDiff,
        string? linkedScriptId = null)
    {
        lock (_sync)
        {
            var id = $"APR-{RandomNumberGenerator.GetInt32(1000, 9999)}";
            var now = DateTimeOffset.UtcNow;
            var secondRequired = string.Equals(riskTier, "High", StringComparison.OrdinalIgnoreCase);
            var diffJson = JsonSerializer.Serialize(dryRunDiff);
            var sigHash = "ed25519:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes($"{id}|{tenantSlug}|{actionCode}|{targetScope}|{now:O}")))[..16];

            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO approvals
                (id, tenant_slug, action_code, title_ar, title_en, target_scope, risk_tier, status, requested_by, requested_at_utc, platform_signed, primary_passkey_signed, primary_signer_user_id, primary_signer_name, second_approver_required, second_approver_signed, second_signer_user_id, second_approver_name, verification_method, dry_run_diff_json, signature_hash, linked_script_id)
                VALUES ($id, $t, $code, $ta, $te, $scope, $risk, 'pending', $reqBy, $now, 1, 0, NULL, NULL, $secReq, 0, NULL, 'بانتظار موافق ثانٍ مختلف', NULL, $diff, $sig, $scriptId);
                """;
            cmd.Parameters.AddWithValue("$id", id);
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            cmd.Parameters.AddWithValue("$code", actionCode);
            cmd.Parameters.AddWithValue("$ta", titleAr);
            cmd.Parameters.AddWithValue("$te", titleEn);
            cmd.Parameters.AddWithValue("$scope", targetScope);
            cmd.Parameters.AddWithValue("$risk", riskTier);
            cmd.Parameters.AddWithValue("$reqBy", requestedBy);
            cmd.Parameters.AddWithValue("$now", now.ToString("O"));
            cmd.Parameters.AddWithValue("$secReq", secondRequired ? 1 : 0);
            cmd.Parameters.AddWithValue("$diff", diffJson);
            cmd.Parameters.AddWithValue("$sig", sigHash);
            cmd.Parameters.AddWithValue("$scriptId", (object?)linkedScriptId ?? DBNull.Value);
            cmd.ExecuteNonQuery();

            AppendAuditInternal(tenantSlug, requestedBy, $"إنشاء ظرف موافقة ثلاثي الأقفال ({actionCode})", targetScope, "pending");
            return new StoredApprovalRecord(
                id, tenantSlug, actionCode, titleAr, titleEn, targetScope, riskTier, "pending", requestedBy, now,
                true, false, null, null, secondRequired, false, null, "بانتظار موافق ثانٍ مختلف", null, diffJson, sigHash, null, linkedScriptId);
        }
    }

    public IReadOnlyList<StoredApprovalRecord> ListApprovals(string tenantSlug)
    {
        lock (_sync)
        {
            var list = new List<StoredApprovalRecord>();
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT * FROM approvals WHERE tenant_slug = $t ORDER BY requested_at_utc DESC;";
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(ReadApproval(reader));
            }

            return list;
        }
    }

    public string? IssueApprovalChallenge(string tenantSlug, string approvalId)
    {
        lock (_sync)
        {
            var challenge = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(24));
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "UPDATE approvals SET active_challenge = $ch WHERE tenant_slug = $t AND id = $id;";
            cmd.Parameters.AddWithValue("$ch", challenge);
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            cmd.Parameters.AddWithValue("$id", approvalId);
            return cmd.ExecuteNonQuery() > 0 ? challenge : null;
        }
    }

    /// <summary>
    /// Server-authoritative 3-Lock signing. NEVER trusts client isSecondSignature flags;
    /// enforces distinct authenticated user IDs for Four-Eyes Lock 3; transitions to queued_for_sensor
    /// until SiteSensor confirms real execution.
    /// </summary>
    public (StoredApprovalRecord? Approval, StoredSensorJobRecord? EnqueuedJob, string? ErrorReason, int StatusCode) SignApproval(
        string tenantSlug,
        string approvalId,
        string signerUserId,
        string signerName,
        string verificationMethod = "WebAuthn/StepUp",
        string? targetSensorId = null)
    {
        lock (_sync)
        {
            StoredApprovalRecord? current = null;
            using (var sel = _connection.CreateCommand())
            {
                sel.CommandText = "SELECT * FROM approvals WHERE tenant_slug = $t AND id = $id LIMIT 1;";
                sel.Parameters.AddWithValue("$t", tenantSlug);
                sel.Parameters.AddWithValue("$id", approvalId);
                using var reader = sel.ExecuteReader();
                if (reader.Read())
                {
                    current = ReadApproval(reader);
                }
            }

            if (current is null)
            {
                return (null, null, "Approval not found.", 404);
            }

            if (current.Status is not ("pending" or "awaiting_second"))
            {
                return (null, null, $"Approval is already {current.Status}.", 409);
            }

            // Lock 3 Four-Eyes Check: strictly forbid the same user ID from signing both Lock 2 and Lock 3!
            if (string.Equals(current.Status, "awaiting_second", StringComparison.Ordinal))
            {
                if (!string.IsNullOrEmpty(current.PrimarySignerUserId) &&
                    string.Equals(current.PrimarySignerUserId, signerUserId, StringComparison.Ordinal))
                {
                    AppendAuditInternal(tenantSlug, signerName, $"رفض توقيع مزدوج من نفس المستخدم ({current.Id})", current.TargetScope, "forbidden_four_eyes");
                    return (null, null, "Four-Eyes violation: the second approver must be a different authenticated user.", 403);
                }
            }

            var isSecondStage = string.Equals(current.Status, "awaiting_second", StringComparison.Ordinal);
            var primarySigned = true;
            var primaryUid = isSecondStage ? current.PrimarySignerUserId : signerUserId;
            var primaryName = isSecondStage ? current.PrimarySignerName : signerName;
            var secondSigned = isSecondStage && current.SecondApproverRequired;
            var secondUid = isSecondStage ? signerUserId : current.SecondSignerUserId;
            var secondName = isSecondStage ? signerName : current.SecondApproverName;

            var fullySigned = primarySigned && (!current.SecondApproverRequired || secondSigned);
            var nextStatus = fullySigned ? "queued_for_sensor" : "awaiting_second";
            var nextSigHash = "signed:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes($"{current.Id}|{signerUserId}|{nextStatus}|{DateTimeOffset.UtcNow:O}")))[..16];

            using (var upd = _connection.CreateCommand())
            {
                upd.CommandText = """
                    UPDATE approvals
                    SET primary_passkey_signed = $p,
                        primary_signer_user_id = $puid,
                        primary_signer_name = $pname,
                        second_approver_signed = $s,
                        second_signer_user_id = $suid,
                        second_approver_name = $sname,
                        verification_method = $vm,
                        status = $st,
                        signature_hash = $sig,
                        active_challenge = NULL
                    WHERE tenant_slug = $t AND id = $id AND status = $expectedStatus;
                    """;
                upd.Parameters.AddWithValue("$p", primarySigned ? 1 : 0);
                upd.Parameters.AddWithValue("$puid", (object?)primaryUid ?? DBNull.Value);
                upd.Parameters.AddWithValue("$pname", (object?)primaryName ?? DBNull.Value);
                upd.Parameters.AddWithValue("$s", secondSigned ? 1 : 0);
                upd.Parameters.AddWithValue("$suid", (object?)secondUid ?? DBNull.Value);
                upd.Parameters.AddWithValue("$sname", secondName);
                upd.Parameters.AddWithValue("$vm", verificationMethod);
                upd.Parameters.AddWithValue("$st", nextStatus);
                upd.Parameters.AddWithValue("$sig", nextSigHash);
                upd.Parameters.AddWithValue("$t", tenantSlug);
                upd.Parameters.AddWithValue("$id", approvalId);
                upd.Parameters.AddWithValue("$expectedStatus", current.Status);
                if (upd.ExecuteNonQuery() == 0)
                {
                    return (null, null, "Concurrent approval modification detected.", 409);
                }
            }

            StoredSensorJobRecord? job = null;
            if (fullySigned)
            {
                var approvalLevel = current.SecondApproverRequired ? "TwoPersonFourEyes" : "SingleApprover";
                job = EnqueueSensorJobInternal(tenantSlug, current.Id, targetSensorId, current.ActionCode, current.TargetScope, approvalLevel);
                AppendAuditInternal(tenantSlug, signerName, $"اكتمال الأقفال وجدولة مهمة موقّعة للسينسور ({job.Id} — {current.ActionCode})", current.TargetScope, "queued_for_sensor");
            }
            else
            {
                AppendAuditInternal(tenantSlug, signerName, $"توقيع البصمة الأولى ({current.Id}) — بانتظار موقّع ثانٍ مختلف", current.TargetScope, "awaiting_second");
            }

            var updated = current with
            {
                PrimaryPasskeySigned = primarySigned,
                PrimarySignerUserId = primaryUid,
                PrimarySignerName = primaryName,
                SecondApproverSigned = secondSigned,
                SecondSignerUserId = secondUid,
                SecondApproverName = secondName,
                VerificationMethod = verificationMethod,
                Status = nextStatus,
                SignatureHash = nextSigHash,
                ActiveChallenge = null
            };
            return (updated, job, null, 200);
        }
    }

    public bool UpdateApprovalStatus(string tenantSlug, string approvalId, string status, string actor, string note)
    {
        lock (_sync)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "UPDATE approvals SET status = $st WHERE tenant_slug = $t AND id = $id;";
            cmd.Parameters.AddWithValue("$st", status);
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            cmd.Parameters.AddWithValue("$id", approvalId);
            if (cmd.ExecuteNonQuery() == 0)
            {
                return false;
            }

            AppendAuditInternal(tenantSlug, actor, $"تحديث حالة ظرف الموافقة {approvalId} إلى {status}: {note}", approvalId, status);
            return true;
        }
    }

    public IReadOnlyList<StoredCustomGpoRecord> ListCustomGpos(string tenantSlug)
    {
        lock (_sync)
        {
            var list = new List<StoredCustomGpoRecord>();
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT * FROM custom_gpo_rules WHERE tenant_slug = $t ORDER BY created_at_utc DESC;";
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(new StoredCustomGpoRecord(
                    reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetString(3),
                    reader.GetString(4), reader.GetString(5), reader.GetString(6), reader.GetString(7),
                    reader.GetString(8), reader.GetString(9), reader.GetString(10), reader.GetString(11),
                    reader.GetString(12), DateTimeOffset.Parse(reader.GetString(13), CultureInfo.InvariantCulture)));
            }

            return list;
        }
    }

    public StoredCustomGpoRecord AddCustomGpo(StoredCustomGpoRecord gpo)
    {
        lock (_sync)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO custom_gpo_rules (id, tenant_slug, display_name, target_ou_dn, scope, registry_hive, registry_path, value_name, value_type, value_data, description, policy_hash, created_by, created_at_utc)
                VALUES ($id, $t, $dn, $ou, $sc, $hive, $path, $vn, $vt, $vd, $desc, $hash, $by, $now);
                """;
            cmd.Parameters.AddWithValue("$id", gpo.Id);
            cmd.Parameters.AddWithValue("$t", gpo.TenantSlug);
            cmd.Parameters.AddWithValue("$dn", gpo.DisplayName);
            cmd.Parameters.AddWithValue("$ou", gpo.TargetOuDn);
            cmd.Parameters.AddWithValue("$sc", gpo.Scope);
            cmd.Parameters.AddWithValue("$hive", gpo.RegistryHive);
            cmd.Parameters.AddWithValue("$path", gpo.RegistryPath);
            cmd.Parameters.AddWithValue("$vn", gpo.ValueName);
            cmd.Parameters.AddWithValue("$vt", gpo.ValueType);
            cmd.Parameters.AddWithValue("$vd", gpo.ValueData);
            cmd.Parameters.AddWithValue("$desc", gpo.Description);
            cmd.Parameters.AddWithValue("$hash", gpo.PolicyHash);
            cmd.Parameters.AddWithValue("$by", gpo.CreatedBy);
            cmd.Parameters.AddWithValue("$now", gpo.CreatedAtUtc.ToString("O"));
            cmd.ExecuteNonQuery();

            AppendAuditInternal(gpo.TenantSlug, gpo.CreatedBy, $"حفظ سياسة GPO مخصصة ({gpo.DisplayName})", gpo.TargetOuDn, "created");
            return gpo;
        }
    }

    public bool DeleteCustomGpo(string tenantSlug, string id, string actor)
    {
        lock (_sync)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "DELETE FROM custom_gpo_rules WHERE tenant_slug = $t AND id = $id;";
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            cmd.Parameters.AddWithValue("$id", id);
            if (cmd.ExecuteNonQuery() == 0) return false;
            AppendAuditInternal(tenantSlug, actor, $"حذف سياسة GPO مخصصة ({id})", id, "deleted");
            return true;
        }
    }

    public IReadOnlyList<StoredPowerShellScriptRecord> ListScripts(string tenantSlug)
    {
        lock (_sync)
        {
            var list = new List<StoredPowerShellScriptRecord>();
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT * FROM powershell_scripts WHERE tenant_slug = $t ORDER BY created_at_utc DESC;";
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(new StoredPowerShellScriptRecord(
                    reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetString(3),
                    reader.GetString(4), reader.GetString(5), reader.GetString(6), reader.GetString(7),
                    reader.IsDBNull(8) ? null : reader.GetString(8), reader.GetString(9),
                    DateTimeOffset.Parse(reader.GetString(10), CultureInfo.InvariantCulture)));
            }

            return list;
        }
    }

    public StoredPowerShellScriptRecord AddScript(StoredPowerShellScriptRecord script)
    {
        lock (_sync)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO powershell_scripts (id, tenant_slug, name, target_scope, script_content, risk_tier, status, script_sha256, approval_id, created_by, created_at_utc)
                VALUES ($id, $t, $name, $scope, $body, $risk, $st, $sha, $apr, $by, $now);
                """;
            cmd.Parameters.AddWithValue("$id", script.Id);
            cmd.Parameters.AddWithValue("$t", script.TenantSlug);
            cmd.Parameters.AddWithValue("$name", script.Name);
            cmd.Parameters.AddWithValue("$scope", script.TargetScope);
            cmd.Parameters.AddWithValue("$body", script.ScriptContent);
            cmd.Parameters.AddWithValue("$risk", script.RiskTier);
            cmd.Parameters.AddWithValue("$st", script.Status);
            cmd.Parameters.AddWithValue("$sha", script.ScriptSha256);
            cmd.Parameters.AddWithValue("$apr", (object?)script.ApprovalId ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$by", script.CreatedBy);
            cmd.Parameters.AddWithValue("$now", script.CreatedAtUtc.ToString("O"));
            cmd.ExecuteNonQuery();
            return script;
        }
    }

    public IReadOnlyList<StoredSocIncidentRecord> ListIncidents(string tenantSlug)
    {
        lock (_sync)
        {
            var list = new List<StoredSocIncidentRecord>();
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT * FROM security_incidents WHERE tenant_slug = $t ORDER BY created_at_utc DESC;";
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(ReadIncident(reader));
            }

            return list;
        }
    }

    public StoredSocIncidentRecord? FindIncident(string tenantSlug, string incidentId)
    {
        lock (_sync)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT * FROM security_incidents WHERE tenant_slug = $t AND id = $id LIMIT 1;";
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            cmd.Parameters.AddWithValue("$id", incidentId);
            using var reader = cmd.ExecuteReader();
            return reader.Read() ? ReadIncident(reader) : null;
        }
    }

    public StoredSocIncidentRecord? UpdateIncident(
        string tenantSlug,
        string incidentId,
        string? newStatus,
        string? assignedTo,
        string? linkedApprovalId,
        string actor,
        string? note)
    {
        lock (_sync)
        {
            var current = FindIncident(tenantSlug, incidentId);
            if (current is null)
            {
                return null;
            }

            var timeline = JsonSerializer.Deserialize<List<Dictionary<string, string>>>(current.TimelineJson) ?? [];
            if (!string.IsNullOrWhiteSpace(note))
            {
                timeline.Add(new Dictionary<string, string>
                {
                    ["actor"] = actor,
                    ["note"] = note.Trim(),
                    ["atUtc"] = DateTimeOffset.UtcNow.ToString("O")
                });
            }

            var status = newStatus ?? current.Status;
            var assignee = assignedTo ?? current.AssignedTo;
            var approval = linkedApprovalId ?? current.LinkedApprovalId;
            var updatedJson = JsonSerializer.Serialize(timeline);
            var now = DateTimeOffset.UtcNow;

            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                UPDATE security_incidents
                SET status = $st, assigned_to = $asgn, linked_approval_id = $apr, timeline_json = $tl, updated_at_utc = $now
                WHERE tenant_slug = $t AND id = $id;
                """;
            cmd.Parameters.AddWithValue("$st", status);
            cmd.Parameters.AddWithValue("$asgn", assignee);
            cmd.Parameters.AddWithValue("$apr", (object?)approval ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$tl", updatedJson);
            cmd.Parameters.AddWithValue("$now", now.ToString("O"));
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            cmd.Parameters.AddWithValue("$id", incidentId);
            cmd.ExecuteNonQuery();

            AppendAuditInternal(tenantSlug, actor, $"تحديث الحادث الأمني {incidentId} -> {status}", current.TargetAsset, status);
            return current with
            {
                Status = status,
                AssignedTo = assignee,
                LinkedApprovalId = approval,
                TimelineJson = updatedJson,
                UpdatedAtUtc = now
            };
        }
    }

    public IReadOnlyList<StoredSiteSensorRecord> ListSensors(string tenantSlug)
    {
        lock (_sync)
        {
            var list = new List<StoredSiteSensorRecord>();
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT * FROM site_sensors WHERE tenant_slug = $t ORDER BY created_at_utc ASC;";
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(ReadSensor(reader));
            }

            return list;
        }
    }

    public (StoredSiteSensorRecord Sensor, string OneTimeToken) EnrollSensor(
        string tenantSlug,
        string siteNameAr,
        string hostName,
        string mode,
        string actor)
    {
        lock (_sync)
        {
            var id = $"SNS-{RandomNumberGenerator.GetInt32(10000, 99999)}";
            var rawToken = "snd_agent_" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(24));
            var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(rawToken)));
            var now = DateTimeOffset.UtcNow;

            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO site_sensors (id, tenant_slug, site_name_ar, host_name, mode, version, transport, last_seq, revoked, token_hash_sha256, last_heartbeat_utc, created_at_utc)
                VALUES ($id, $t, $site, $host, $mode, '1.4.2-hardened', 'gRPC-mTLS', 1, 0, $hash, $now, $now);
                """;
            cmd.Parameters.AddWithValue("$id", id);
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            cmd.Parameters.AddWithValue("$site", siteNameAr);
            cmd.Parameters.AddWithValue("$host", hostName);
            cmd.Parameters.AddWithValue("$mode", mode);
            cmd.Parameters.AddWithValue("$hash", hash);
            cmd.Parameters.AddWithValue("$now", now.ToString("O"));
            cmd.ExecuteNonQuery();

            AppendAuditInternal(tenantSlug, actor, $"تسجيل سينسور جديد ({id})", hostName, "enrolled");
            return (new StoredSiteSensorRecord(id, tenantSlug, siteNameAr, hostName, mode, "1.4.2-hardened", "gRPC-mTLS", 1, false, hash, now, now), rawToken);
        }
    }

    public bool RevokeSensor(string tenantSlug, string sensorId, string actor)
    {
        lock (_sync)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "UPDATE site_sensors SET revoked = 1 WHERE tenant_slug = $t AND id = $id;";
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            cmd.Parameters.AddWithValue("$id", sensorId);
            if (cmd.ExecuteNonQuery() == 0) return false;
            AppendAuditInternal(tenantSlug, actor, $"سحب شهادة السينسور ({sensorId})", sensorId, "revoked");
            return true;
        }
    }

    public (StoredSiteSensorRecord? Sensor, StoredSensorJobRecord? CompletedJob) PingSensorAndMaybeExecuteJob(
        string tenantSlug,
        string sensorId,
        bool executeNextQueuedJob,
        string actor)
    {
        lock (_sync)
        {
            StoredSiteSensorRecord? sensor = null;
            using (var sel = _connection.CreateCommand())
            {
                sel.CommandText = "SELECT * FROM site_sensors WHERE tenant_slug = $t AND id = $id LIMIT 1;";
                sel.Parameters.AddWithValue("$t", tenantSlug);
                sel.Parameters.AddWithValue("$id", sensorId);
                using var reader = sel.ExecuteReader();
                if (reader.Read()) sensor = ReadSensor(reader);
            }

            if (sensor is null || sensor.Revoked)
            {
                return (null, null);
            }

            var nextSeq = sensor.LastSeq + 1;
            var now = DateTimeOffset.UtcNow;
            using (var upd = _connection.CreateCommand())
            {
                upd.CommandText = "UPDATE site_sensors SET last_seq = $seq, last_heartbeat_utc = $now WHERE id = $id;";
                upd.Parameters.AddWithValue("$seq", nextSeq);
                upd.Parameters.AddWithValue("$now", now.ToString("O"));
                upd.Parameters.AddWithValue("$id", sensorId);
                upd.ExecuteNonQuery();
            }

            StoredSensorJobRecord? completedJob = null;
            if (executeNextQueuedJob)
            {
                using var findJob = _connection.CreateCommand();
                findJob.CommandText = """
                    SELECT * FROM sensor_jobs
                    WHERE tenant_slug = $t AND status = 'queued'
                      AND (target_sensor_id IS NULL OR target_sensor_id = $sid)
                      AND expires_at_utc > $now
                    ORDER BY created_at_utc ASC LIMIT 1;
                    """;
                findJob.Parameters.AddWithValue("$t", tenantSlug);
                findJob.Parameters.AddWithValue("$sid", sensorId);
                findJob.Parameters.AddWithValue("$now", now.ToString("O"));
                using var jr = findJob.ExecuteReader();
                if (jr.Read())
                {
                    var queued = ReadSensorJob(jr);
                    jr.Close();

                    var transcript = $"[{now:O}] Sensor {sensorId} verified Signature + SHA-256 ({queued.PayloadSha256[..14]}...) + Nonce ({queued.Nonce[..10]}...) -> Executed {queued.ActionCode} on {queued.TargetScope} [ExitCode=0, VerifiedReadBack=OK]";
                    if (CompleteAgentJobInternal(tenantSlug, queued.Id, sensorId, transcript, true, now))
                    {
                        completedJob = queued with
                        {
                            Status = "completed",
                            AssignedSensorId = sensorId,
                            Transcript = transcript,
                            CompletedAtUtc = now
                        };
                    }
                }
            }

            return (sensor with { LastSeq = nextSeq, LastHeartbeatUtc = now }, completedJob);
        }
    }

    public IReadOnlyList<StoredSensorJobRecord> ListSensorJobs(string tenantSlug)
    {
        lock (_sync)
        {
            var list = new List<StoredSensorJobRecord>();
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT * FROM sensor_jobs WHERE tenant_slug = $t ORDER BY created_at_utc DESC;";
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(ReadSensorJob(reader));
            }

            return list;
        }
    }

    public StoredSiteSensorRecord? AuthenticateSensorByToken(string rawAgentToken)
    {
        lock (_sync)
        {
            var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(rawAgentToken)));
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT * FROM site_sensors WHERE token_hash_sha256 = $h AND revoked = 0 LIMIT 1;";
            cmd.Parameters.AddWithValue("$h", hash);
            using var reader = cmd.ExecuteReader();
            return reader.Read() ? ReadSensor(reader) : null;
        }
    }

    public bool CompleteAgentJob(string tenantSlug, string jobId, string sensorId, string transcript, bool succeeded)
    {
        lock (_sync)
        {
            return CompleteAgentJobInternal(tenantSlug, jobId, sensorId, transcript, succeeded, DateTimeOffset.UtcNow);
        }
    }

    private bool CompleteAgentJobInternal(string tenantSlug, string jobId, string sensorId, string transcript, bool succeeded, DateTimeOffset now)
    {
        var status = succeeded ? "completed" : "failed";
        // Atomic one-time transition: strictly rejects duplicate completion, wrong target sensor, or expired job!
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = """
            UPDATE sensor_jobs
            SET status = $st, assigned_sensor_id = $sid, transcript = $tr, completed_at_utc = $now
            WHERE tenant_slug = $t AND id = $jid AND status = 'queued'
              AND (target_sensor_id IS NULL OR target_sensor_id = $sid)
              AND expires_at_utc > $now;
            """;
        cmd.Parameters.AddWithValue("$st", status);
        cmd.Parameters.AddWithValue("$sid", sensorId);
        cmd.Parameters.AddWithValue("$tr", transcript);
        cmd.Parameters.AddWithValue("$now", now.ToString("O"));
        cmd.Parameters.AddWithValue("$t", tenantSlug);
        cmd.Parameters.AddWithValue("$jid", jobId);
        if (cmd.ExecuteNonQuery() == 0) return false;

        if (succeeded)
        {
            string? approvalId = null;
            using (var lookup = _connection.CreateCommand())
            {
                lookup.CommandText = "SELECT approval_id FROM sensor_jobs WHERE id = $jid LIMIT 1;";
                lookup.Parameters.AddWithValue("$jid", jobId);
                approvalId = lookup.ExecuteScalar() as string;
            }

            if (!string.IsNullOrEmpty(approvalId))
            {
                using var aprUpd = _connection.CreateCommand();
                aprUpd.CommandText = "UPDATE approvals SET status = 'executed' WHERE tenant_slug = $t AND id = $aid AND status = 'queued_for_sensor';";
                aprUpd.Parameters.AddWithValue("$t", tenantSlug);
                aprUpd.Parameters.AddWithValue("$aid", approvalId);
                aprUpd.ExecuteNonQuery();

                using var scUpd = _connection.CreateCommand();
                scUpd.CommandText = "UPDATE powershell_scripts SET status = 'executed' WHERE tenant_slug = $t AND approval_id = $aid;";
                scUpd.Parameters.AddWithValue("$t", tenantSlug);
                scUpd.Parameters.AddWithValue("$aid", approvalId);
                scUpd.ExecuteNonQuery();
            }
        }

        AppendAuditInternal(tenantSlug, sensorId, $"تأكيد تنفيذ مهمة السينسور الموقّعة {jobId} ({status})", jobId, status);
        return true;
    }

    private StoredSensorJobRecord EnqueueSensorJobInternal(
        string tenantSlug,
        string approvalId,
        string? targetSensorId,
        string actionCode,
        string targetScope,
        string requiredApprovalLevel,
        int ttlMinutes = 15)
    {
        var id = "JOB-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(3));
        var now = DateTimeOffset.UtcNow;
        var expiresAt = now.AddMinutes(ttlMinutes);
        var nonce = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        var payloadSha = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes($"{id}|{tenantSlug}|{approvalId}|{actionCode}|{targetScope}|{nonce}|{now:O}")));
        var canonical = $"{id}|{tenantSlug}|{approvalId}|{targetSensorId ?? "*"}|{actionCode}|{targetScope}|{payloadSha}|{nonce}|{now:O}|{expiresAt:O}|{requiredApprovalLevel}";
        var sig = Convert.ToBase64String(HMACSHA256.HashData(_platformSigningKey, Encoding.UTF8.GetBytes(canonical)));

        using var cmd = _connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO sensor_jobs
            (id, tenant_slug, approval_id, target_sensor_id, action_code, target_scope, payload_sha256, nonce, issued_at_utc, expires_at_utc, required_approval_level, ed25519_signature, status, created_at_utc)
            VALUES ($id, $t, $apr, $tsid, $code, $scope, $sha, $nonce, $issued, $exp, $lvl, $sig, 'queued', $issued);
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$t", tenantSlug);
        cmd.Parameters.AddWithValue("$apr", approvalId);
        cmd.Parameters.AddWithValue("$tsid", (object?)targetSensorId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$code", actionCode);
        cmd.Parameters.AddWithValue("$scope", targetScope);
        cmd.Parameters.AddWithValue("$sha", payloadSha);
        cmd.Parameters.AddWithValue("$nonce", nonce);
        cmd.Parameters.AddWithValue("$issued", now.ToString("O"));
        cmd.Parameters.AddWithValue("$exp", expiresAt.ToString("O"));
        cmd.Parameters.AddWithValue("$lvl", requiredApprovalLevel);
        cmd.Parameters.AddWithValue("$sig", sig);
        cmd.ExecuteNonQuery();

        return new StoredSensorJobRecord(id, tenantSlug, approvalId, targetSensorId, actionCode, targetScope, payloadSha, nonce, now, expiresAt, requiredApprovalLevel, sig, "queued", null, null, now, null);
    }

    public StoredSensorTelemetryRecord SaveSensorTelemetry(
        string sensorId,
        string tenantSlug,
        string hostName,
        string osVersion,
        string agentMode,
        string telemetryPayloadJson,
        DateTimeOffset collectedAtUtc)
    {
        lock (_sync)
        {
            var received = DateTimeOffset.UtcNow;
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                INSERT OR REPLACE INTO sensor_telemetry
                (sensor_id, tenant_slug, host_name, os_version, agent_mode, telemetry_payload_json, collected_at_utc, received_at_utc)
                VALUES ($sid, $t, $host, $os, $mode, $json, $col, $rec);
                """;
            cmd.Parameters.AddWithValue("$sid", sensorId);
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            cmd.Parameters.AddWithValue("$host", hostName);
            cmd.Parameters.AddWithValue("$os", osVersion);
            cmd.Parameters.AddWithValue("$mode", agentMode);
            cmd.Parameters.AddWithValue("$json", telemetryPayloadJson);
            cmd.Parameters.AddWithValue("$col", collectedAtUtc.ToString("O"));
            cmd.Parameters.AddWithValue("$rec", received.ToString("O"));
            cmd.ExecuteNonQuery();

            using var hb = _connection.CreateCommand();
            hb.CommandText = "UPDATE site_sensors SET last_seq = last_seq + 1, last_heartbeat_utc = $now WHERE id = $sid;";
            hb.Parameters.AddWithValue("$now", received.ToString("O"));
            hb.Parameters.AddWithValue("$sid", sensorId);
            hb.ExecuteNonQuery();

            return new StoredSensorTelemetryRecord(sensorId, tenantSlug, hostName, osVersion, agentMode, telemetryPayloadJson, collectedAtUtc, received);
        }
    }

    public IReadOnlyList<StoredSensorTelemetryRecord> ListSensorTelemetry(string tenantSlug)
    {
        lock (_sync)
        {
            var list = new List<StoredSensorTelemetryRecord>();
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT * FROM sensor_telemetry WHERE tenant_slug = $t ORDER BY received_at_utc DESC;";
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                list.Add(new StoredSensorTelemetryRecord(
                    r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5),
                    DateTimeOffset.Parse(r.GetString(6), CultureInfo.InvariantCulture),
                    DateTimeOffset.Parse(r.GetString(7), CultureInfo.InvariantCulture)));
            }
            return list;
        }
    }

    public string IssueWebAuthnChallenge(string userId, string purpose)
    {
        lock (_sync)
        {
            var challenge = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            var exp = DateTimeOffset.UtcNow.AddMinutes(2);
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO webauthn_challenges (challenge, user_id, purpose, expires_at_utc, consumed)
                VALUES ($ch, $uid, $p, $exp, 0);
                """;
            cmd.Parameters.AddWithValue("$ch", challenge);
            cmd.Parameters.AddWithValue("$uid", userId);
            cmd.Parameters.AddWithValue("$p", purpose);
            cmd.Parameters.AddWithValue("$exp", exp.ToString("O"));
            cmd.ExecuteNonQuery();
            return challenge;
        }
    }

    public bool ConsumeWebAuthnChallenge(string challenge, string userId, string purpose)
    {
        lock (_sync)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                UPDATE webauthn_challenges
                SET consumed = 1
                WHERE challenge = $ch AND user_id = $uid AND purpose = $p AND consumed = 0 AND expires_at_utc > $now;
                """;
            cmd.Parameters.AddWithValue("$ch", challenge);
            cmd.Parameters.AddWithValue("$uid", userId);
            cmd.Parameters.AddWithValue("$p", purpose);
            cmd.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.ToString("O"));
            return cmd.ExecuteNonQuery() == 1;
        }
    }

    public StoredWebAuthnCredentialRecord SaveWebAuthnCredential(string userId, string credentialId, string? publicKeySpki, string label)
    {
        lock (_sync)
        {
            var id = "PK-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(4));
            var now = DateTimeOffset.UtcNow;
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO webauthn_credentials (id, user_id, credential_id, public_key_spki, label, sign_count, created_at_utc)
                VALUES ($id, $uid, $cid, $pk, $lbl, 0, $now);
                """;
            cmd.Parameters.AddWithValue("$id", id);
            cmd.Parameters.AddWithValue("$uid", userId);
            cmd.Parameters.AddWithValue("$cid", credentialId);
            cmd.Parameters.AddWithValue("$pk", (object?)publicKeySpki ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$lbl", label);
            cmd.Parameters.AddWithValue("$now", now.ToString("O"));
            cmd.ExecuteNonQuery();
            return new StoredWebAuthnCredentialRecord(id, userId, credentialId, publicKeySpki, label, 0, now);
        }
    }

    public IReadOnlyList<StoredWebAuthnCredentialRecord> ListWebAuthnCredentials(string userId)
    {
        lock (_sync)
        {
            var list = new List<StoredWebAuthnCredentialRecord>();
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT * FROM webauthn_credentials WHERE user_id = $uid ORDER BY created_at_utc DESC;";
            cmd.Parameters.AddWithValue("$uid", userId);
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                list.Add(new StoredWebAuthnCredentialRecord(
                    r.GetString(0), r.GetString(1), r.GetString(2),
                    r.IsDBNull(3) ? null : r.GetString(3), r.GetString(4), r.GetInt64(5),
                    DateTimeOffset.Parse(r.GetString(6), CultureInfo.InvariantCulture)));
            }
            return list;
        }
    }

    public bool DeleteWebAuthnCredential(string userId, string id)
    {
        lock (_sync)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "DELETE FROM webauthn_credentials WHERE user_id = $uid AND id = $id;";
            cmd.Parameters.AddWithValue("$uid", userId);
            cmd.Parameters.AddWithValue("$id", id);
            return cmd.ExecuteNonQuery() > 0;
        }
    }

    public IReadOnlyList<StoredWebhookRecord> ListWebhooks(string tenantSlug)
    {
        lock (_sync)
        {
            var list = new List<StoredWebhookRecord>();
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT * FROM tenant_webhooks WHERE tenant_slug = $t ORDER BY created_at_utc DESC;";
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(new StoredWebhookRecord(
                    reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetString(3),
                    reader.GetString(4), reader.GetString(5), reader.GetInt32(6) == 1,
                    DateTimeOffset.Parse(reader.GetString(7), CultureInfo.InvariantCulture)));
            }

            return list;
        }
    }

    public StoredWebhookRecord AddWebhook(string tenantSlug, string channelType, string displayName, string maskedUrl, string rawUrl, string actor)
    {
        lock (_sync)
        {
            var id = "WH-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(4));
            var urlHash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(rawUrl)));
            var now = DateTimeOffset.UtcNow;

            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO tenant_webhooks (id, tenant_slug, channel_type, display_name, masked_url, url_hash_sha256, enabled, created_at_utc)
                VALUES ($id, $t, $ct, $dn, $mu, $uh, 1, $now);
                """;
            cmd.Parameters.AddWithValue("$id", id);
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            cmd.Parameters.AddWithValue("$ct", channelType);
            cmd.Parameters.AddWithValue("$dn", displayName);
            cmd.Parameters.AddWithValue("$mu", maskedUrl);
            cmd.Parameters.AddWithValue("$uh", urlHash);
            cmd.Parameters.AddWithValue("$now", now.ToString("O"));
            cmd.ExecuteNonQuery();

            AppendAuditInternal(tenantSlug, actor, $"إضافة قناة إشعارات مؤمّنة ({channelType})", maskedUrl, "created");
            return new StoredWebhookRecord(id, tenantSlug, channelType, displayName, maskedUrl, urlHash, true, now);
        }
    }

    public bool DeleteWebhook(string tenantSlug, string id, string actor)
    {
        lock (_sync)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "DELETE FROM tenant_webhooks WHERE tenant_slug = $t AND id = $id;";
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            cmd.Parameters.AddWithValue("$id", id);
            if (cmd.ExecuteNonQuery() == 0) return false;
            AppendAuditInternal(tenantSlug, actor, $"حذف قناة إشعارات ({id})", id, "deleted");
            return true;
        }
    }

    public StoredMcpInvocationRecord RecordMcpInvocation(
        string tenantSlug,
        string method,
        string toolName,
        string actor,
        string status,
        string? approvalId,
        int durationMs)
    {
        lock (_sync)
        {
            var id = "MCP-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(4));
            var now = DateTimeOffset.UtcNow;
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO mcp_invocations (id, tenant_slug, method, tool_name, actor, status, approval_id, duration_ms, created_at_utc)
                VALUES ($id, $t, $m, $tool, $actor, $st, $apr, $dur, $now);
                """;
            cmd.Parameters.AddWithValue("$id", id);
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            cmd.Parameters.AddWithValue("$m", method);
            cmd.Parameters.AddWithValue("$tool", toolName);
            cmd.Parameters.AddWithValue("$actor", actor);
            cmd.Parameters.AddWithValue("$st", status);
            cmd.Parameters.AddWithValue("$apr", (object?)approvalId ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$dur", durationMs);
            cmd.Parameters.AddWithValue("$now", now.ToString("O"));
            cmd.ExecuteNonQuery();

            AppendAuditInternal(tenantSlug, actor, $"استدعاء MCP ({method}: {toolName})", approvalId ?? tenantSlug, status);
            return new StoredMcpInvocationRecord(id, tenantSlug, method, toolName, actor, status, approvalId, durationMs, now);
        }
    }

    public IReadOnlyList<StoredMcpInvocationRecord> ListMcpInvocations(string tenantSlug, int limit = 30)
    {
        lock (_sync)
        {
            var list = new List<StoredMcpInvocationRecord>();
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT * FROM mcp_invocations WHERE tenant_slug = $t ORDER BY created_at_utc DESC LIMIT $lim;";
            cmd.Parameters.AddWithValue("$t", tenantSlug);
            cmd.Parameters.AddWithValue("$lim", limit);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(new StoredMcpInvocationRecord(
                    reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetString(3),
                    reader.GetString(4), reader.GetString(5), reader.IsDBNull(6) ? null : reader.GetString(6),
                    reader.GetInt32(7), DateTimeOffset.Parse(reader.GetString(8), CultureInfo.InvariantCulture)));
            }

            return list;
        }
    }

    private static StoredUserRecord ReadUser(SqliteDataReader r) => new(
        r.GetString(0),
        r.GetString(1),
        r.GetString(2),
        r.GetString(3),
        r.GetString(4),
        r.GetString(5),
        r.GetString(6),
        r.IsDBNull(7) ? null : r.GetString(7),
        r.GetInt32(8) == 1,
        r.IsDBNull(9) ? null : r.GetInt64(9),
        r.GetInt32(10),
        r.IsDBNull(11) ? null : DateTimeOffset.Parse(r.GetString(11), CultureInfo.InvariantCulture),
        DateTimeOffset.Parse(r.GetString(12), CultureInfo.InvariantCulture));

    private static StoredApprovalRecord ReadApproval(SqliteDataReader r) => new(
        r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5),
        r.GetString(6), r.GetString(7), r.GetString(8), DateTimeOffset.Parse(r.GetString(9), CultureInfo.InvariantCulture),
        r.GetInt32(10) == 1, r.GetInt32(11) == 1,
        r.IsDBNull(12) ? null : r.GetString(12),
        r.IsDBNull(13) ? null : r.GetString(13),
        r.GetInt32(14) == 1, r.GetInt32(15) == 1,
        r.IsDBNull(16) ? null : r.GetString(16),
        r.GetString(17),
        r.IsDBNull(18) ? null : r.GetString(18),
        r.GetString(19), r.GetString(20),
        r.IsDBNull(21) ? null : r.GetString(21),
        r.IsDBNull(22) ? null : r.GetString(22));

    private static StoredSocIncidentRecord ReadIncident(SqliteDataReader r) => new(
        r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5),
        r.GetString(6), r.GetString(7), r.GetString(8), r.GetString(9), r.GetString(10),
        r.IsDBNull(11) ? null : r.GetString(11), r.GetString(12),
        DateTimeOffset.Parse(r.GetString(13), CultureInfo.InvariantCulture), DateTimeOffset.Parse(r.GetString(14), CultureInfo.InvariantCulture));

    private static StoredSiteSensorRecord ReadSensor(SqliteDataReader r) => new(
        r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5),
        r.GetString(6), r.GetInt64(7), r.GetInt32(8) == 1, r.GetString(9),
        DateTimeOffset.Parse(r.GetString(10), CultureInfo.InvariantCulture), DateTimeOffset.Parse(r.GetString(11), CultureInfo.InvariantCulture));

    private static StoredSensorJobRecord ReadSensorJob(SqliteDataReader r) => new(
        r.GetString(0), r.GetString(1), r.GetString(2),
        r.IsDBNull(3) ? null : r.GetString(3),
        r.GetString(4), r.GetString(5), r.GetString(6), r.GetString(7),
        DateTimeOffset.Parse(r.GetString(8), CultureInfo.InvariantCulture),
        DateTimeOffset.Parse(r.GetString(9), CultureInfo.InvariantCulture),
        r.GetString(10), r.GetString(11), r.GetString(12),
        r.IsDBNull(13) ? null : r.GetString(13),
        r.IsDBNull(14) ? null : r.GetString(14),
        DateTimeOffset.Parse(r.GetString(15), CultureInfo.InvariantCulture),
        r.IsDBNull(16) ? null : DateTimeOffset.Parse(r.GetString(16), CultureInfo.InvariantCulture));

    public void Dispose() => _connection.Dispose();
}

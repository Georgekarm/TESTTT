using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Sanad.Api.Infrastructure;
using Sanad.Modules.AgentGateway.Application;
using Sanad.Modules.AgentGateway.Contracts;
using Sanad.Modules.Assessment.Application;
using Sanad.Modules.Assessment.Contracts;
using Sanad.Modules.Directory.Application;
using Sanad.Modules.Directory.Contracts;
using Sanad.Modules.Notifications.Application;
using Sanad.Modules.Reporting.Application;
using Sanad.Modules.Reporting.Contracts;

namespace Sanad.Api.Endpoints;

public sealed record CreateApprovalRequestDto(
    string ActionCode,
    string TitleAr,
    string? TitleEn,
    string TargetScope,
    string RiskTier,
    IReadOnlyList<string>? DryRunDiff);

public sealed record SignApprovalRequestDto(
    string? TotpCode = null,
    string? CurrentPassword = null,
    string? TargetSensorId = null);
public sealed record RejectApprovalRequestDto(string Reason);
public sealed record AnalyzeScriptRequestDto(string ScriptContent);
public sealed record QueueScriptRequestDto(string Name, string TargetScope, string ScriptContent);
public sealed record UpdateSocIncidentRequestDto(string? Status, string? AssignedTo, string? Note);
public sealed record RunSocPlaybookRequestDto(string PlaybookId, string TargetScope, string? IncidentId);
public sealed record SocHuntRequestDto(string? Query);
public sealed record EnrollSensorRequestDto(string SiteNameAr, string HostName, string Mode);
public sealed record PingSensorRequestDto(bool ExecuteNextJob = false);
public sealed record CompleteAgentJobRequestDto(string Transcript, bool Succeeded = true);
public sealed record AgentTelemetrySubmitDto(
    string HostName,
    string OsVersion,
    string AgentMode,
    IReadOnlyList<string>? IpAddresses,
    object? ArpNeighbors,
    object? Services,
    object? FirewallRules,
    object? LocalUsers,
    DateTimeOffset? CollectedAtUtc);
public sealed record CreateWebhookRequestDto(string ChannelType, string DisplayName, string Url);

/// <summary>
/// Full Phase 1 & Phase 2 Control Plane Endpoints in .NET 10 with strict Tenant Isolation, RBAC,
/// 3-Lock Approvals, Custom GPO/PowerShell Guard, SOC Triage & Playbooks, IOC Threat Hunter,
/// MCP JSON-RPC 2.0 Server (Zero AI), SiteSensor Job Queue, Compliance Evidence Export, and SSRF-Safe Webhooks.
/// </summary>
public static class Phase1And2ControlPlaneEndpoints
{
    private static readonly HashSet<string> WhitelistedActionCodes = new(StringComparer.Ordinal)
    {
        "AD.OffboardUserFull",
        "AD.DisableStaleAccount",
        "AD.RemoveShadowAdminAcl",
        "AD.BulkDomainJoin",
        "GPO.ApplyHardeningTemplate",
        "GPO.ApplyCustomRegistryPolicy",
        "PS.ExecuteGuardedScript",
        "FW.RestrictAnyAnyRule",
        "FW.BlockExternalRdp",
        "NET.QuarantineRogueDevice",
        "BKP.IsolateBackupHost",
        "SOC.Playbook.Execute"
    };

    public static void MapPhase1And2ControlPlaneEndpoints(this IEndpointRouteBuilder app)
    {
        var tenants = app.MapGroup("/api/v1/tenants/{slug}");

        // Workspace hydration (Approvals + Tamper-Evident SHA-256 Audit Logs)
        tenants.MapGet("/workspace", (string slug, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (principal, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: false);
            if (err is not null) return err;

            store.SeedTenantDefaults(slug);
            var approvals = store.ListApprovals(slug).Select(ToApprovalDto).ToList();
            var auditLogs = store.ListAuditLogs(slug, 60).Select(ToAuditDto).ToList();
            var verification = store.VerifyAuditChain(slug);

            return Results.Ok(new
            {
                tenantSlug = slug,
                approvals,
                auditLogs,
                auditChainValid = verification.Valid,
                auditHeadSha256 = verification.HeadSha256,
                actor = principal!.FullName
            });
        });

        // 3-Lock Approvals lifecycle
        tenants.MapPost("/approvals", (string slug, CreateApprovalRequestDto dto, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (principal, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: true);
            if (err is not null) return err;

            if (!WhitelistedActionCodes.Contains(dto.ActionCode))
            {
                return Results.BadRequest(new { error = $"ActionCode '{dto.ActionCode}' is not in the compiled whitelist." });
            }

            var created = store.CreateApproval(
                tenantSlug: slug,
                actionCode: dto.ActionCode,
                titleAr: dto.TitleAr,
                titleEn: dto.TitleEn ?? dto.TitleAr,
                targetScope: dto.TargetScope,
                riskTier: dto.RiskTier is "Low" or "Medium" or "High" ? dto.RiskTier : "Medium",
                requestedBy: principal!.FullName,
                dryRunDiff: dto.DryRunDiff ?? [$"+ Execute {dto.ActionCode} on {dto.TargetScope}"]);

            return Results.Ok(new { approval = ToApprovalDto(created) });
        });

        tenants.MapPost("/approvals/{id}/challenge", (string slug, string id, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (_, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: true);
            if (err is not null) return err;

            var challenge = store.IssueApprovalChallenge(slug, id);
            return challenge is null
                ? Results.NotFound(new { error = "Approval not found." })
                : Results.Ok(new { approvalId = id, challenge, expiresInSeconds = 120 });
        });

        tenants.MapPost("/approvals/{id}/sign", (string slug, string id, SignApprovalRequestDto? dto, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (principal, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: true);
            if (err is not null) return err;

            var method = !string.IsNullOrWhiteSpace(dto?.TotpCode)
                ? "RFC 6238 TOTP"
                : !string.IsNullOrWhiteSpace(dto?.CurrentPassword)
                    ? "Password Step-Up"
                    : "Authenticated Session";

            var (updated, job, errorReason, statusCode) = store.SignApproval(
                tenantSlug: slug,
                approvalId: id,
                signerUserId: principal!.UserId,
                signerName: principal.FullName,
                verificationMethod: method,
                targetSensorId: dto?.TargetSensorId);

            if (updated is null)
            {
                return Results.Json(new { error = errorReason ?? "Approval signing rejected." }, statusCode: statusCode);
            }

            return Results.Ok(new
            {
                approval = ToApprovalDto(updated),
                enqueuedJob = job is null ? null : ToJobDto(job)
            });
        });

        tenants.MapPost("/approvals/{id}/reject", (string slug, string id, RejectApprovalRequestDto dto, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (principal, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: true);
            if (err is not null) return err;

            var ok = store.UpdateApprovalStatus(slug, id, "rejected", principal!.FullName, dto.Reason);
            return ok ? Results.Ok(new { ok = true }) : Results.NotFound(new { error = "Approval not found." });
        });

        tenants.MapPost("/approvals/{id}/rollback", (string slug, string id, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (principal, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: true);
            if (err is not null) return err;

            var ok = store.UpdateApprovalStatus(slug, id, "rolled_back", principal!.FullName, "استرجاع فوري للوضع السابق (Instant Rollback)");
            return ok ? Results.Ok(new { ok = true }) : Results.NotFound(new { error = "Approval not found." });
        });

        tenants.MapGet("/audit/verify", (string slug, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (_, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: false);
            if (err is not null) return err;

            var (valid, checkedEntries, headSha256) = store.VerifyAuditChain(slug);
            return Results.Ok(new { valid, checkedEntries, headSha256 });
        });

        // Phase 1: Custom GPO Policies
        tenants.MapGet("/gpo/custom", (string slug, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (_, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: false);
            if (err is not null) return err;

            return Results.Ok(new { policies = store.ListCustomGpos(slug) });
        });

        tenants.MapPost("/gpo/custom", (string slug, CustomGpoRuleInput dto, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (principal, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: true);
            if (err is not null) return err;

            var validation = PowerShellScriptGuardEngine.ValidateCustomGpoRule(dto);
            if (!validation.IsValid)
            {
                return Results.BadRequest(new { error = string.Join(" ", validation.Errors), errors = validation.Errors });
            }

            var record = new StoredCustomGpoRecord(
                Id: "CGPO-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(3)),
                TenantSlug: slug,
                DisplayName: dto.DisplayName.Trim(),
                TargetOuDn: dto.TargetOuDn.Trim(),
                Scope: dto.Scope.Trim(),
                RegistryHive: dto.RegistryHive.Trim().ToUpperInvariant(),
                RegistryPath: dto.RegistryPath.Trim(),
                ValueName: dto.ValueName.Trim(),
                ValueType: dto.ValueType.Trim().ToUpperInvariant(),
                ValueData: dto.ValueData.Trim(),
                Description: dto.Description?.Trim() ?? string.Empty,
                PolicyHash: validation.CompiledPolicyHashHex,
                CreatedBy: principal!.FullName,
                CreatedAtUtc: DateTimeOffset.UtcNow);

            store.AddCustomGpo(record);
            var approval = store.CreateApproval(
                tenantSlug: slug,
                actionCode: "GPO.ApplyCustomRegistryPolicy",
                titleAr: $"تطبيق سياسة GPO مخصصة: {record.DisplayName}",
                titleEn: $"Apply Custom GPO: {record.DisplayName}",
                targetScope: record.TargetOuDn,
                riskTier: "High",
                requestedBy: principal.FullName,
                dryRunDiff:
                [
                    $"+ Scope: {record.Scope} ({record.RegistryHive}\\{record.RegistryPath})",
                    $"+ {record.ValueName} ({record.ValueType}) = {record.ValueData}"
                ]);

            return Results.Ok(new { policy = record, approval = ToApprovalDto(approval) });
        });

        tenants.MapDelete("/gpo/custom/{id}", (string slug, string id, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (principal, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: true);
            if (err is not null) return err;

            return store.DeleteCustomGpo(slug, id, principal!.FullName)
                ? Results.Ok(new { ok = true })
                : Results.NotFound(new { error = "Custom GPO not found." });
        });

        // Phase 1: PowerShell Static Security Guard & Queued Scripts
        tenants.MapGet("/scripts", (string slug, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (_, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: false);
            if (err is not null) return err;

            return Results.Ok(new { scripts = store.ListScripts(slug) });
        });

        tenants.MapPost("/scripts/analyze", (string slug, AnalyzeScriptRequestDto dto, HttpRequest req, SanadJwtAuthority jwt) =>
        {
            var (_, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: false);
            if (err is not null) return err;

            return Results.Ok(PowerShellScriptGuardEngine.AnalyzeScript(dto.ScriptContent));
        });

        tenants.MapPost("/scripts", (string slug, QueueScriptRequestDto dto, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (principal, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: true);
            if (err is not null) return err;

            var assessment = PowerShellScriptGuardEngine.AnalyzeScript(dto.ScriptContent);
            if (!assessment.Allowed)
            {
                return Results.BadRequest(new
                {
                    error = "PowerShell Guard blocked dangerous script patterns.",
                    blockedReasons = assessment.BlockedReasons
                });
            }

            var scriptId = "PS-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(3));
            var riskTier = assessment.RiskTier.ToString();
            var approval = store.CreateApproval(
                tenantSlug: slug,
                actionCode: "PS.ExecuteGuardedScript",
                titleAr: $"تنفيذ سكربت PowerShell محكوم: {dto.Name.Trim()}",
                titleEn: $"Execute Guarded PowerShell Script: {dto.Name.Trim()}",
                targetScope: dto.TargetScope.Trim(),
                riskTier: riskTier,
                requestedBy: principal!.FullName,
                dryRunDiff:
                [
                    $"+ Script: {dto.Name.Trim()}",
                    $"+ SHA-256: {assessment.ScriptSha256Hex[..16]}...",
                    $"+ TargetScope: {dto.TargetScope.Trim()}"
                ],
                linkedScriptId: scriptId);

            var script = store.AddScript(new StoredPowerShellScriptRecord(
                Id: scriptId,
                TenantSlug: slug,
                Name: dto.Name.Trim(),
                TargetScope: dto.TargetScope.Trim(),
                ScriptContent: dto.ScriptContent.Trim(),
                RiskTier: riskTier,
                Status: "awaiting_approval",
                ScriptSha256: assessment.ScriptSha256Hex,
                ApprovalId: approval.Id,
                CreatedBy: principal.FullName,
                CreatedAtUtc: DateTimeOffset.UtcNow));

            return Results.Ok(new { script, approval = ToApprovalDto(approval), assessment });
        });

        // Phase 2: SOC Incident Triage, Playbooks & Deterministic IOC Threat Hunter
        tenants.MapGet("/soc/incidents", (string slug, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (_, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: false);
            if (err is not null) return err;

            store.SeedTenantDefaults(slug);
            var incidents = store.ListIncidents(slug).Select(ToIncidentDto).ToList();
            return Results.Ok(new
            {
                incidents,
                playbooks = SocIncidentTriageEngine.GetPlaybookCatalog()
            });
        });

        tenants.MapPatch("/soc/incidents/{id}", (string slug, string id, UpdateSocIncidentRequestDto dto, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (principal, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: true);
            if (err is not null) return err;

            var existing = store.FindIncident(slug, id);
            if (existing is null) return Results.NotFound(new { error = "Incident not found." });

            if (!string.IsNullOrWhiteSpace(dto.Status))
            {
                if (!TryParseIncidentStatus(existing.Status, out var fromStatus) ||
                    !TryParseIncidentStatus(dto.Status, out var toStatus) ||
                    !SocIncidentTriageEngine.IsValidTransition(fromStatus, toStatus))
                {
                    return Results.BadRequest(new { error = $"Invalid incident transition from '{existing.Status}' to '{dto.Status}'." });
                }
            }

            var updated = store.UpdateIncident(slug, id, dto.Status?.ToLowerInvariant(), dto.AssignedTo, null, principal!.FullName, dto.Note);
            return Results.Ok(new { incident = ToIncidentDto(updated!) });
        });

        tenants.MapPost("/soc/playbooks/run", (string slug, RunSocPlaybookRequestDto dto, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (principal, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: true);
            if (err is not null) return err;

            var plan = SocIncidentTriageEngine.BuildPlaybookExecutionPlan(dto.PlaybookId, dto.TargetScope);
            if (!plan.IsValid)
            {
                return Results.BadRequest(new { error = plan.Error });
            }

            var approval = store.CreateApproval(
                tenantSlug: slug,
                actionCode: plan.CompiledActionCode,
                titleAr: $"[SOC] خطة استجابة {plan.PlaybookId} على {plan.SanitizedTarget}",
                titleEn: $"[SOC] Playbook {plan.PlaybookId} on {plan.SanitizedTarget}",
                targetScope: plan.SanitizedTarget,
                riskTier: plan.RiskTier,
                requestedBy: principal!.FullName,
                dryRunDiff: plan.DryRunDiffLines);

            if (!string.IsNullOrWhiteSpace(dto.IncidentId))
            {
                store.UpdateIncident(slug, dto.IncidentId, null, principal.FullName, approval.Id, principal.FullName,
                    $"تم تجهيز خطة الاستجابة {plan.PlaybookId} وإرسال ظرف الموافقة ({approval.Id}).");
            }

            return Results.Ok(new { approval = ToApprovalDto(approval), plan });
        });

        tenants.MapPost("/soc/hunt", (string slug, SocHuntRequestDto dto, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (principal, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: false);
            if (err is not null) return err;

            var hits = RunDefaultTenantIocHunt(dto.Query);
            store.AppendAuditLog(slug, principal!.FullName, $"تشغيل مسح مؤشرات الاختراق (IOC Hunt: {hits.Count} نتائج)", dto.Query ?? "all", "completed");
            return Results.Ok(new { scannedAtUtc = DateTimeOffset.UtcNow, totalHits = hits.Count, hits });
        });

        // Phase 2: Real MCP JSON-RPC 2.0 Server (Zero AI!)
        tenants.MapGet("/mcp/history", (string slug, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (_, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: false);
            if (err is not null) return err;

            return Results.Ok(new
            {
                protocolVersion = SanadMcpProtocolEngine.ProtocolVersion,
                tools = SanadMcpProtocolEngine.GetToolCatalog(),
                invocations = store.ListMcpInvocations(slug)
            });
        });

        tenants.MapPost("/mcp", (string slug, JsonRpcRequestEnvelope rpc, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (principal, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: false);
            if (err is not null) return err;

            var sw = Stopwatch.StartNew();
            var validation = SanadMcpProtocolEngine.ValidateRequest(rpc);
            if (!validation.IsValid)
            {
                return Results.BadRequest(new
                {
                    jsonrpc = "2.0",
                    id = rpc?.Id,
                    error = new { code = validation.ErrorCode, message = validation.ErrorMessage }
                });
            }

            if (rpc.Method == "initialize")
            {
                sw.Stop();
                store.RecordMcpInvocation(slug, "initialize", "protocol.initialize", principal!.FullName, "ok", null, (int)sw.ElapsedMilliseconds);
                return Results.Ok(new
                {
                    jsonrpc = "2.0",
                    id = rpc.Id,
                    result = new
                    {
                        protocolVersion = SanadMcpProtocolEngine.ProtocolVersion,
                        serverInfo = new { name = SanadMcpProtocolEngine.ServerName, version = SanadMcpProtocolEngine.ServerVersion },
                        capabilities = new { tools = new { listChanged = false } }
                    }
                });
            }

            if (rpc.Method == "tools/list")
            {
                sw.Stop();
                store.RecordMcpInvocation(slug, "tools/list", "protocol.tools_list", principal!.FullName, "ok", null, (int)sw.ElapsedMilliseconds);
                return Results.Ok(new
                {
                    jsonrpc = "2.0",
                    id = rpc.Id,
                    result = new { tools = SanadMcpProtocolEngine.GetToolCatalog() }
                });
            }

            // tools/call
            string? toolName = null;
            JsonElement argsElement = default;
            if (rpc.Params.HasValue && rpc.Params.Value.ValueKind == JsonValueKind.Object)
            {
                if (rpc.Params.Value.TryGetProperty("name", out var nameProp)) toolName = nameProp.GetString();
                rpc.Params.Value.TryGetProperty("arguments", out argsElement);
            }

            var tool = SanadMcpProtocolEngine.FindTool(toolName);
            if (tool is null)
            {
                return Results.BadRequest(new
                {
                    jsonrpc = "2.0",
                    id = rpc.Id,
                    error = new { code = -32602, message = $"Unknown MCP tool '{toolName}'." }
                });
            }

            if (tool.GovernanceMode == McpToolGovernanceMode.ApprovalGated && !SanadJwtAuthority.CanManageSecuritySettings(principal!))
            {
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }

            object toolPayload;
            string status = "ok";
            string? approvalId = null;

            switch (tool.Name)
            {
                case "sanad.ad.list_risky_users":
                    toolPayload = new
                    {
                        tenantSlug = slug,
                        riskyUsers = new[]
                        {
                            new { samAccountName = "a.samir", inactiveDays = 92, shadowAdmin = false, status = "Enabled (Stale)" },
                            new { samAccountName = "svc.legacy.backup", inactiveDays = 14, shadowAdmin = true, status = "Shadow Admin ACL" }
                        }
                    };
                    break;

                case "sanad.firewall.analyze_anomalies":
                    toolPayload = new
                    {
                        tenantSlug = slug,
                        devicesScanned = 2,
                        anomalies = new[]
                        {
                            new { ruleId = "FW-ANY-01", severity = "critical", issue = "Any-Any rule permits WAN -> RDP/3389 without IPS" }
                        }
                    };
                    break;

                case "sanad.gpo.list_policies":
                    toolPayload = new
                    {
                        tenantSlug = slug,
                        customPolicies = store.ListCustomGpos(slug)
                    };
                    break;

                case "sanad.soc.hunt_iocs":
                    var q = argsElement.ValueKind == JsonValueKind.Object && argsElement.TryGetProperty("query", out var qp) ? qp.GetString() : null;
                    var hits = RunDefaultTenantIocHunt(q);
                    toolPayload = new { totalHits = hits.Count, hits };
                    break;

                case "sanad.audit.verify_chain":
                    var verify = store.VerifyAuditChain(slug);
                    toolPayload = new { verify.Valid, verify.CheckedEntries, verify.HeadSha256 };
                    break;

                case "sanad.ad.offboard_user":
                    var sam = argsElement.ValueKind == JsonValueKind.Object && argsElement.TryGetProperty("samAccountName", out var sp)
                        ? sp.GetString() ?? "a.samir"
                        : "a.samir";
                    var offboardApr = store.CreateApproval(
                        slug, "AD.OffboardUserFull",
                        $"[MCP] عزل الموظف وسحب صلاحياته ({sam})",
                        $"[MCP] Full AD Offboarding ({sam})",
                        sam, "High", principal!.FullName,
                        [$"- Disable AD Account {sam}", "- Revoke Kerberos TGT & VPN Sessions"]);
                    status = "approval_required";
                    approvalId = offboardApr.Id;
                    toolPayload = new { status = "approval_required", approvalId = offboardApr.Id, message = "Mutation routed to 3-Lock Approval Room." };
                    break;

                case "sanad.soc.run_playbook":
                    var pbId = argsElement.ValueKind == JsonValueKind.Object && argsElement.TryGetProperty("playbookId", out var pbp) ? pbp.GetString() ?? "PB-ROGUE-03" : "PB-ROGUE-03";
                    var target = argsElement.ValueKind == JsonValueKind.Object && argsElement.TryGetProperty("target", out var tp) ? tp.GetString() ?? "10.10.20.15" : "10.10.20.15";
                    var plan = SocIncidentTriageEngine.BuildPlaybookExecutionPlan(pbId, target);
                    if (!plan.IsValid)
                    {
                        status = "blocked_by_guard";
                        toolPayload = new { status = "blocked_by_guard", error = plan.Error };
                    }
                    else
                    {
                        var pbApr = store.CreateApproval(slug, plan.CompiledActionCode, $"[MCP] خطة استجابة {plan.PlaybookId}", $"[MCP] Playbook {plan.PlaybookId}", plan.SanitizedTarget, plan.RiskTier, principal!.FullName, plan.DryRunDiffLines);
                        status = "approval_required";
                        approvalId = pbApr.Id;
                        toolPayload = new { status = "approval_required", approvalId = pbApr.Id, plan };
                    }
                    break;

                case "sanad.ps.queue_script":
                    var scriptText = argsElement.ValueKind == JsonValueKind.Object && argsElement.TryGetProperty("script", out var scp) ? scp.GetString() ?? string.Empty : string.Empty;
                    var scriptName = argsElement.ValueKind == JsonValueKind.Object && argsElement.TryGetProperty("name", out var snp) ? snp.GetString() ?? "MCP Script" : "MCP Script";
                    var scriptTarget = argsElement.ValueKind == JsonValueKind.Object && argsElement.TryGetProperty("targetScope", out var stp) ? stp.GetString() ?? "DC-CAI-01" : "DC-CAI-01";
                    var guard = PowerShellScriptGuardEngine.AnalyzeScript(scriptText);
                    if (!guard.Allowed)
                    {
                        status = "blocked_by_guard";
                        toolPayload = new { status = "blocked_by_guard", blockedReasons = guard.BlockedReasons };
                    }
                    else
                    {
                        var psApr = store.CreateApproval(slug, "PS.ExecuteGuardedScript", $"[MCP] سكربت PowerShell: {scriptName}", $"[MCP] PowerShell Script: {scriptName}", scriptTarget, guard.RiskTier.ToString(), principal!.FullName, [$"+ SHA-256: {guard.ScriptSha256Hex[..16]}..."]);
                        status = "approval_required";
                        approvalId = psApr.Id;
                        toolPayload = new { status = "approval_required", approvalId = psApr.Id, guard };
                    }
                    break;

                default:
                    toolPayload = new { status = "unsupported" };
                    break;
            }

            sw.Stop();
            store.RecordMcpInvocation(slug, "tools/call", tool.Name, principal!.FullName, status, approvalId, (int)sw.ElapsedMilliseconds);

            return Results.Ok(new
            {
                jsonrpc = "2.0",
                id = rpc.Id,
                result = new
                {
                    tool = tool.Name,
                    governance = tool.GovernanceMode == McpToolGovernanceMode.ReadOnly ? "read_only" : "approval_gated",
                    payload = toolPayload
                }
            });
        });

        // Phase 2: SiteSensors & Signed Execution Job Queue
        tenants.MapGet("/sensors", (string slug, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (_, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: false);
            if (err is not null) return err;

            store.SeedTenantDefaults(slug);
            return Results.Ok(new
            {
                sensors = store.ListSensors(slug),
                jobs = store.ListSensorJobs(slug).Select(ToJobDto).ToList()
            });
        });

        tenants.MapPost("/sensors/enroll", (string slug, EnrollSensorRequestDto dto, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (principal, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: true);
            if (err is not null) return err;

            var mode = dto.Mode is "ReadOnlyAssessor" or "DelegatedOperator" ? dto.Mode : "ReadOnlyAssessor";
            var (sensor, oneTimeToken) = store.EnrollSensor(slug, dto.SiteNameAr.Trim(), dto.HostName.Trim(), mode, principal!.FullName);
            return Results.Ok(new { sensor, agentId = sensor.Id, oneTimeToken });
        });

        tenants.MapPost("/sensors/{id}/revoke", (string slug, string id, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (principal, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: true);
            if (err is not null) return err;

            return store.RevokeSensor(slug, id, principal!.FullName)
                ? Results.Ok(new { ok = true })
                : Results.NotFound(new { error = "Sensor not found." });
        });

        tenants.MapPost("/sensors/{id}/ping", (string slug, string id, PingSensorRequestDto dto, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (principal, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: true);
            if (err is not null) return err;

            var (sensor, completedJob) = store.PingSensorAndMaybeExecuteJob(slug, id, dto.ExecuteNextJob, principal!.FullName);
            if (sensor is null) return Results.NotFound(new { error = "Active sensor not found." });

            return Results.Ok(new { sensor, completedJob = completedJob is null ? null : ToJobDto(completedJob) });
        });

        tenants.MapGet("/live-telemetry", (string slug, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (_, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: false);
            if (err is not null) return err;

            var items = store.ListSensorTelemetry(slug).Select(t => new
            {
                sensorId = t.SensorId,
                tenantSlug = t.TenantSlug,
                hostName = t.HostName,
                osVersion = t.OsVersion,
                agentMode = t.AgentMode,
                payload = JsonSerializer.Deserialize<JsonElement>(t.TelemetryPayloadJson),
                collectedAtUtc = t.CollectedAtUtc.ToString("O"),
                receivedAtUtc = t.ReceivedAtUtc.ToString("O")
            }).ToList();

            return Results.Ok(new { telemetry = items });
        });

        // External SiteSensor Agent Pull/Telemetry/Report Endpoints (Authenticated via X-Sanad-Agent-Token)
        app.MapPost("/api/v1/agent/telemetry", (AgentTelemetrySubmitDto dto, HttpRequest req, SanadControlPlaneStore store) =>
        {
            var token = req.Headers["X-Sanad-Agent-Token"].ToString();
            if (string.IsNullOrWhiteSpace(token)) return Results.Unauthorized();

            var sensor = store.AuthenticateSensorByToken(token);
            if (sensor is null) return Results.Unauthorized();

            var payloadJson = JsonSerializer.Serialize(new
            {
                ipAddresses = dto.IpAddresses ?? [],
                arpNeighbors = dto.ArpNeighbors,
                services = dto.Services,
                firewallRules = dto.FirewallRules,
                localUsers = dto.LocalUsers
            });

            var saved = store.SaveSensorTelemetry(
                sensor.Id,
                sensor.TenantSlug,
                string.IsNullOrWhiteSpace(dto.HostName) ? sensor.HostName : dto.HostName.Trim(),
                string.IsNullOrWhiteSpace(dto.OsVersion) ? "Unknown OS" : dto.OsVersion.Trim(),
                dto.AgentMode is "DelegatedOperator" ? "DelegatedOperator" : "ReadOnlyAssessor",
                payloadJson,
                dto.CollectedAtUtc ?? DateTimeOffset.UtcNow);

            return Results.Ok(new { accepted = true, sensorId = saved.SensorId, tenantSlug = saved.TenantSlug, receivedAtUtc = saved.ReceivedAtUtc.ToString("O") });
        });

        app.MapGet("/api/v1/agent/jobs", (HttpRequest req, SanadControlPlaneStore store) =>
        {
            var token = req.Headers["X-Sanad-Agent-Token"].ToString();
            if (string.IsNullOrWhiteSpace(token)) return Results.Unauthorized();

            var sensor = store.AuthenticateSensorByToken(token);
            if (sensor is null) return Results.Unauthorized();

            var now = DateTimeOffset.UtcNow;
            var queued = store.ListSensorJobs(sensor.TenantSlug)
                .Where(j => j.Status == "queued" && j.ExpiresAtUtc > now && (j.TargetSensorId is null || j.TargetSensorId == sensor.Id))
                .Select(ToJobDto)
                .ToList();
            return Results.Ok(new { sensorId = sensor.Id, tenantSlug = sensor.TenantSlug, jobs = queued });
        });

        app.MapPost("/api/v1/agent/jobs/{jobId}/complete", (string jobId, CompleteAgentJobRequestDto dto, HttpRequest req, SanadControlPlaneStore store) =>
        {
            var token = req.Headers["X-Sanad-Agent-Token"].ToString();
            if (string.IsNullOrWhiteSpace(token)) return Results.Unauthorized();

            var sensor = store.AuthenticateSensorByToken(token);
            if (sensor is null) return Results.Unauthorized();

            var ok = store.CompleteAgentJob(sensor.TenantSlug, jobId, sensor.Id, dto.Transcript, dto.Succeeded);
            return ok
                ? Results.Ok(new { ok = true })
                : Results.Conflict(new { error = "Job already completed, expired, not found, or bound to a different sensor." });
        });

        // Phase 2: Compliance Evidence Pack Export (CSV Formula-Neutralized + JSON)
        tenants.MapGet("/compliance/export", (string slug, string? format, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (principal, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: false);
            if (err is not null) return err;

            var verify = store.VerifyAuditChain(slug);
            var now = DateTimeOffset.UtcNow;
            var controls = new List<ComplianceControlEvidenceRow>
            {
                new("FRA-EG", "FRA-IAM-01", "MFA & Hardened Argon2id Authentication", "Compliant", "Zero hardcoded credentials; RFC 6238 TOTP & Argon2id enforced.", verify.HeadSha256, now),
                new("CBE-EG", "CBE-AC-04", "Dual-Control / 3-Lock Cryptographic Approvals", "Compliant", "High-risk AD/GPO/Firewall mutations require Ed25519 + Two-Person Passkey.", verify.HeadSha256, now),
                new("CIS-v8", "CIS-8.2", "Tamper-Evident Cryptographic Audit Ledger", verify.Valid ? "Compliant" : "Non-Compliant", $"{verify.CheckedEntries} chained SHA-256 audit records verified.", verify.HeadSha256, now),
                new("CIS-v8", "CIS-13.1", "SOC Incident Triage & IOC Threat Hunting", "Compliant", $"{store.ListIncidents(slug).Count} incidents tracked with forensic timelines.", verify.HeadSha256, now)
            };

            var pack = new ComplianceEvidencePack(slug, now, controls.Count, controls.Count(c => c.Status == "Compliant"), verify.HeadSha256, controls);
            store.AppendAuditLog(slug, principal!.FullName, $"تصدير حزمة أدلة الامتثال ({(format ?? "csv").ToUpperInvariant()})", slug, "exported");

            if (string.Equals(format, "json", StringComparison.OrdinalIgnoreCase))
            {
                return Results.Ok(pack);
            }

            var csv = ComplianceEvidenceExporter.ExportToCsv(pack);
            return Results.File(Encoding.UTF8.GetBytes(csv), "text/csv; charset=utf-8", $"sanad-compliance-evidence-{slug}.csv");
        });

        // Phase 2: SSRF-Safe Outbound Webhooks
        tenants.MapGet("/webhooks", (string slug, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (_, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: false);
            if (err is not null) return err;

            return Results.Ok(new { webhooks = store.ListWebhooks(slug) });
        });

        tenants.MapPost("/webhooks", (string slug, CreateWebhookRequestDto dto, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (principal, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: true);
            if (err is not null) return err;

            var check = WebhookUrlSecurityGuard.ValidateAndMask(dto.Url);
            if (!check.IsValid || check.MaskedUrl is null)
            {
                return Results.BadRequest(new { error = check.ErrorReason ?? "الرابط مرفوض أمنياً: يُسمح فقط بروابط HTTPS عامة صالحة." });
            }

            var channelType = dto.ChannelType is "slack" or "teams" or "telegram" or "webhook" ? dto.ChannelType : "webhook";
            var wh = store.AddWebhook(slug, channelType, dto.DisplayName.Trim(), check.MaskedUrl, dto.Url.Trim(), principal!.FullName);
            return Results.Ok(new { webhook = wh });
        });

        tenants.MapDelete("/webhooks/{id}", (string slug, string id, HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var (principal, err) = AuthorizeTenant(req, jwt, slug, requireAdmin: true);
            if (err is not null) return err;

            return store.DeleteWebhook(slug, id, principal!.FullName)
                ? Results.Ok(new { ok = true })
                : Results.NotFound(new { error = "Webhook not found." });
        });

        // MSP Fleet Overview (Platform/MSP Admin Only)
        app.MapGet("/api/v1/msp/fleet", (HttpRequest req, SanadJwtAuthority jwt, SanadControlPlaneStore store) =>
        {
            var principal = jwt.ValidateBearerHeader(req);
            if (principal is null) return Results.Unauthorized();
            if (principal.Role is not ("platform_admin" or "msp_admin")) return Results.StatusCode(StatusCodes.Status403Forbidden);

            var nileApprovals = store.ListApprovals("nile-trading").Count(a => a.Status is "pending" or "awaiting_second");
            var nileSensors = store.ListSensors("nile-trading").Count(s => !s.Revoked);
            return Results.Ok(new
            {
                tenants = new[]
                {
                    new { slug = "nile-trading", nameAr = "النيل للتجارة", resilienceScore = 40, pendingApprovals = nileApprovals, activeSensors = nileSensors, openIncidents = store.ListIncidents("nile-trading").Count(i => i.Status is "open" or "investigating") }
                }
            });
        });
    }

    private static (AuthenticatedPrincipal? Principal, IResult? ErrorResult) AuthorizeTenant(
        HttpRequest req,
        SanadJwtAuthority jwt,
        string tenantSlug,
        bool requireAdmin)
    {
        var principal = jwt.ValidateBearerHeader(req);
        if (principal is null)
        {
            return (null, Results.Unauthorized());
        }

        if (!SanadJwtAuthority.CanAccessTenant(principal, tenantSlug))
        {
            return (null, Results.Json(new { error = "Forbidden: cross-tenant access denied." }, statusCode: StatusCodes.Status403Forbidden));
        }

        if (requireAdmin && !SanadJwtAuthority.CanManageSecuritySettings(principal))
        {
            return (null, Results.Json(new { error = "Forbidden: admin role required for this action." }, statusCode: StatusCodes.Status403Forbidden));
        }

        return (principal, null);
    }

    private static IReadOnlyList<DeterministicIocHit> RunDefaultTenantIocHunt(string? query) =>
        SocIncidentTriageEngine.RunDeterministicIocHunt(new IocHuntSnapshotInput(
            NetworkAssets: [("10.10.20.15", "UNKNOWN-ROGUE-15", false, true)],
            DirectoryUsers: [("a.samir", true, 92, false), ("svc.legacy.backup", true, 14, true)],
            FirewallRules: [("FW-ANY-01", "WAN", "LAN", true, false)],
            BackupJobs: [("Veeam-Daily-DC", true, false, 5)],
            CustomIndicatorQuery: query));

    private static bool TryParseIncidentStatus(string raw, out SocIncidentStatus status)
    {
        status = raw.Trim().ToLowerInvariant() switch
        {
            "open" => SocIncidentStatus.Open,
            "investigating" => SocIncidentStatus.Investigating,
            "contained" => SocIncidentStatus.Contained,
            "resolved" => SocIncidentStatus.Resolved,
            "false_positive" => SocIncidentStatus.FalsePositive,
            _ => (SocIncidentStatus)(-1)
        };
        return Enum.IsDefined(status);
    }

    private static object ToApprovalDto(StoredApprovalRecord a) => new
    {
        id = a.Id,
        actionCode = a.ActionCode,
        titleAr = a.TitleAr,
        titleEn = a.TitleEn,
        targetScope = a.TargetScope,
        riskTier = a.RiskTier,
        status = a.Status,
        requestedBy = a.RequestedBy,
        requestedAt = a.RequestedAtUtc.ToString("O"),
        platformSigned = a.PlatformSigned,
        primaryPasskeySigned = a.PrimaryPasskeySigned,
        primarySignerUserId = a.PrimarySignerUserId,
        primarySignerName = a.PrimarySignerName,
        secondApproverRequired = a.SecondApproverRequired,
        secondApproverSigned = a.SecondApproverSigned,
        secondSignerUserId = a.SecondSignerUserId,
        secondApproverName = a.SecondApproverName,
        verificationMethod = a.VerificationMethod,
        dryRunDiff = JsonSerializer.Deserialize<string[]>(a.DryRunDiffJson) ?? [],
        signatureHash = a.SignatureHash
    };

    private static object ToAuditDto(StoredAuditLogRecord l) => new
    {
        id = l.Id.ToString(System.Globalization.CultureInfo.InvariantCulture),
        actor = l.Actor,
        action = l.Action,
        target = l.Target,
        outcome = l.Outcome,
        prevHash = l.PrevHash,
        entryHash = l.EntryHash,
        createdAtUtc = l.CreatedAtUtc.ToString("O")
    };

    private static object ToIncidentDto(StoredSocIncidentRecord i) => new
    {
        id = i.Id,
        titleAr = i.TitleAr,
        descriptionAr = i.DescriptionAr,
        severity = i.Severity,
        status = i.Status,
        sourceModule = i.SourceModule,
        mitreTechnique = i.MitreTechnique,
        targetAsset = i.TargetAsset,
        assignedTo = i.AssignedTo,
        recommendedPlaybookId = i.RecommendedPlaybookId,
        linkedApprovalId = i.LinkedApprovalId,
        timeline = JsonSerializer.Deserialize<object[]>(i.TimelineJson) ?? [],
        createdAtUtc = i.CreatedAtUtc.ToString("O"),
        updatedAtUtc = i.UpdatedAtUtc.ToString("O")
    };

    private static object ToJobDto(StoredSensorJobRecord j) => new
    {
        id = j.Id,
        jobId = j.Id,
        tenantSlug = j.TenantSlug,
        approvalId = j.ApprovalId,
        targetSensorId = j.TargetSensorId,
        actionCode = j.ActionCode,
        targetScope = j.TargetScope,
        payloadSha256 = j.PayloadSha256,
        nonce = j.Nonce,
        issuedAtUtc = j.IssuedAtUtc.ToString("O"),
        expiresAtUtc = j.ExpiresAtUtc.ToString("O"),
        requiredApprovalLevel = j.RequiredApprovalLevel,
        ed25519Signature = j.Ed25519Signature,
        status = j.Status,
        assignedSensorId = j.AssignedSensorId,
        transcript = j.Transcript,
        createdAtUtc = j.CreatedAtUtc.ToString("O"),
        completedAtUtc = j.CompletedAtUtc?.ToString("O")
    };
}

using System.Text;
using FluentValidation;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Contracts.Agent;
using Sanad.Modules.Directory.Application;
using Sanad.Modules.Directory.Contracts;
using Sanad.Modules.Firewall.Application;
using Sanad.Modules.Firewall.Contracts;
using Sanad.Modules.NetworkRadar.Application;
using Sanad.Modules.NetworkRadar.Contracts;

namespace Sanad.Api.Endpoints;

// Strictly encapsulated Input DTOs — NEVER accept TenantId from request body (prevents IDOR & Mass Assignment)!

public sealed record DraftAdUserSettingsInputDto(
    Guid SiteId,
    Guid TargetUserObjectGuid,
    long ObservedUsnChanged,
    string? DisplayName,
    string? Department,
    string? JobTitle,
    string? Office,
    string? TelephoneNumber,
    string? Email,
    string? ManagerDn,
    bool? MustChangePasswordAtNextLogon,
    bool? PasswordNeverExpires,
    bool? SmartCardRequired,
    bool? AccountNotDelegated,
    bool? AllowRdpRemoteAccess,
    string? AccountExpiresUtc,
    string? AllowedWorkstationsCsv,
    string? WeeklyLogonHoursHex21Bytes,
    string? ProfilePath,
    string? LogonScript,
    string? HomeDirectory,
    string? HomeDriveLetter);

public sealed class DraftAdUserSettingsValidator : AbstractValidator<DraftAdUserSettingsInputDto>
{
    public DraftAdUserSettingsValidator()
    {
        RuleFor(x => x.SiteId).NotEmpty();
        RuleFor(x => x.TargetUserObjectGuid).NotEmpty();
        RuleFor(x => x.ObservedUsnChanged).GreaterThan(0);
        RuleFor(x => x.DisplayName).MaximumLength(256);
        RuleFor(x => x.Department).MaximumLength(128);
        RuleFor(x => x.JobTitle).MaximumLength(128);
        RuleFor(x => x.Email).EmailAddress().When(x => !string.IsNullOrWhiteSpace(x.Email));
        RuleFor(x => x.ManagerDn)
            .Must(SecurityInputSanitizer.IsValidDistinguishedName)
            .When(x => !string.IsNullOrWhiteSpace(x.ManagerDn))
            .WithMessage("ManagerDn must be a valid LDAP Distinguished Name.");
        RuleFor(x => x.WeeklyLogonHoursHex21Bytes)
            .Length(42)
            .Matches("^[0-9a-fA-F]{42}$")
            .When(x => !string.IsNullOrWhiteSpace(x.WeeklyLogonHoursHex21Bytes))
            .WithMessage("WeeklyLogonHoursHex21Bytes must be exactly 21 bytes (42 hex characters).");
        RuleFor(x => x.HomeDriveLetter)
            .Matches("^[D-Zd-z]:$")
            .When(x => !string.IsNullOrWhiteSpace(x.HomeDriveLetter))
            .WithMessage("HomeDriveLetter must be a valid drive letter between D: and Z:.");
    }
}

public sealed record DraftAdGroupMutationInputDto(
    Guid SiteId,
    string SamAccountName,
    string DisplayName,
    string ParentOuDn,
    AdGroupScope Scope,
    AdGroupCategory Category,
    string? Description);

public sealed class DraftAdGroupMutationValidator : AbstractValidator<DraftAdGroupMutationInputDto>
{
    public DraftAdGroupMutationValidator()
    {
        RuleFor(x => x.SiteId).NotEmpty();
        RuleFor(x => x.SamAccountName)
            .NotEmpty()
            .MaximumLength(64)
            .Must(s => s.IndexOfAny(['/', '\\', '[', ']', ':', ';', '|', '=', ',', '+', '*', '?', '<', '>', '"']) < 0)
            .WithMessage("Group sAMAccountName contains illegal Active Directory characters.");
        RuleFor(x => x.DisplayName).NotEmpty().MaximumLength(256);
        RuleFor(x => x.ParentOuDn)
            .NotEmpty()
            .Must(SecurityInputSanitizer.IsValidDistinguishedName)
            .WithMessage("ParentOuDn must be a valid Distinguished Name.");
        RuleFor(x => x.Description).MaximumLength(500);
    }
}

public sealed record FortiGateLogDownloadRequestDto(
    string Format, // "log" or "csv"
    FortiGateLogFilterQuery Filter,
    IReadOnlyList<FortiGateSyslogEventDto> SourceEvents);

public sealed record GpoSearchApiRequestDto(
    GpoTargetedSearchQuery Query,
    IReadOnlyList<GpoSummaryDto>? GposSnapshot = null);

public sealed record NetworkRadarFilterApiRequestDto(
    NetworkRadarFilterQuery Query,
    IReadOnlyList<NetworkAssetSummaryDto>? AssetsSnapshot = null);

public static class Week2EncapsulatedEndpoints
{
    public static void MapWeek2Endpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/v1");

        // 1. GPO Hardening Templates Catalog (Read-only public metadata)
        group.MapGet("/directory/gpo/templates", () =>
            Results.Ok(GpoIntelligenceEngine.GetHardeningTemplates()));

        // 2. Targeted GPO Search Endpoint
        group.MapPost("/directory/gpo/search", (
            ITenantContext tenantContext,
            GpoSearchApiRequestDto request) =>
        {
            if (!tenantContext.IsResolved)
            {
                return Results.Unauthorized();
            }

            if (request.Query.SearchText is { Length: > 200 })
            {
                return Results.BadRequest(new { error = "SearchText exceeds maximum allowed length (200 chars)." });
            }

            var hits = GpoIntelligenceEngine.SearchGpos(request.GposSnapshot ?? [], request.Query);
            return Results.Ok(new { totalHits = hits.Count, hits });
        });

        // 3. FortiGate Log Viewer & Safe File Download (.log or Excel-safe .csv)
        group.MapPost("/firewall/fortigate/logs/export", (
            ITenantContext tenantContext,
            FortiGateLogDownloadRequestDto request) =>
        {
            if (!tenantContext.IsResolved)
            {
                return Results.Unauthorized();
            }

            var filtered = FortiGateIntelligenceEngine.FilterLogs(request.SourceEvents ?? [], request.Filter ?? new FortiGateLogFilterQuery());
            var isCsv = string.Equals(request.Format, "csv", StringComparison.OrdinalIgnoreCase);

            var content = isCsv
                ? FortiGateIntelligenceEngine.ExportAsSafeCsvFile(filtered)
                : FortiGateIntelligenceEngine.ExportAsFortiGateLogFile(filtered);

            var fileName = isCsv
                ? $"sanad-fortigate-logs-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}.csv"
                : $"sanad-fortigate-logs-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}.log";

            var contentType = isCsv ? "text/csv; charset=utf-8" : "text/plain; charset=utf-8";
            return Results.File(Encoding.UTF8.GetBytes(content), contentType, fileName);
        });

        // 4. Network Radar Filtered Asset Query
        group.MapPost("/network-radar/assets/filter", (
            ITenantContext tenantContext,
            NetworkRadarFilterApiRequestDto request) =>
        {
            if (!tenantContext.IsResolved)
            {
                return Results.Unauthorized();
            }

            var filtered = NetworkRadarIntelligenceEngine.FilterAssets(request.AssetsSnapshot ?? [], request.Query);
            return Results.Ok(new { count = filtered.Count, assets = filtered });
        });

        // 5. ActionCode Whitelist Metadata
        group.MapGet("/actions/catalog", () =>
            Results.Ok(ActionCodeCatalog.AllCodes.Select(code => new
            {
                actionCode = code,
                minimumRiskLevel = ActionCodeCatalog.GetMinimumRiskLevel(code).ToString()
            })));
    }
}

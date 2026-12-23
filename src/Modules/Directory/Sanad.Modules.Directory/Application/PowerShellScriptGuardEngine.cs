using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Sanad.BuildingBlocks.SharedKernel;
using Sanad.Modules.Directory.Contracts;

namespace Sanad.Modules.Directory.Application;

/// <summary>
/// Deterministic static security analyzer for operator-authored PowerShell scripts and Custom GPO registry rules.
/// Blocks destructive, obfuscated, download-cradle, and security-tampering commands before they can even enter the 3-Lock Approval Queue.
/// </summary>
public static partial class PowerShellScriptGuardEngine
{
    private static readonly (Regex Pattern, string Reason)[] BlockedPatterns =
    [
        (DownloadCradleRegex(), "Blocked remote download cradle / Invoke-Expression (IEX) pattern."),
        (EncodedCommandRegex(), "Blocked obfuscated -EncodedCommand / Base64 execution payload."),
        (DefenderTamperRegex(), "Blocked security control tampering (Defender / AMSI / ETW bypass)."),
        (ShadowCopyWipeRegex(), "Blocked destructive backup / Volume Shadow Copy / disk wipe command."),
        (EventLogClearRegex(), "Blocked forensic anti-audit log clearing command."),
        (ReverseShellRegex(), "Blocked raw TCP socket / reverse shell construction.")
    ];

    private static readonly (Regex Pattern, string Warning)[] HighRiskPatterns =
    [
        (AdMutationRegex(), "Mutates Active Directory identities, groups, or GPO links (Two-Person Approval required)."),
        (RegistrySystemRegex(), "Modifies HKLM system registry or firewall rules (Two-Person Approval required)."),
        (PrivilegeEscalationRegex(), "Modifies local administrators or scheduled tasks (Two-Person Approval required).")
    ];

    private static readonly (Regex Pattern, string Warning)[] MediumRiskPatterns =
    [
        (ServiceControlRegex(), "Restarts or modifies Windows services / IIS / DNS cache."),
        (NetworkConfigRegex(), "Modifies host network or DNS client settings.")
    ];

    public static PowerShellGuardAssessment AnalyzeScript(string? scriptContent)
    {
        if (string.IsNullOrWhiteSpace(scriptContent))
        {
            return new PowerShellGuardAssessment(
                Allowed: false,
                RiskTier: ScriptRiskTier.High,
                RequiresTwoPersonApproval: true,
                BlockedReasons: ["Script body cannot be empty."],
                Warnings: [],
                ScriptSha256Hex: string.Empty);
        }

        var trimmed = scriptContent.Trim();
        var sha256 = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(trimmed)));

        if (trimmed.Length > 16_000)
        {
            return new PowerShellGuardAssessment(
                Allowed: false,
                RiskTier: ScriptRiskTier.High,
                RequiresTwoPersonApproval: true,
                BlockedReasons: ["Script exceeds maximum safe length of 16,000 characters."],
                Warnings: [],
                ScriptSha256Hex: sha256);
        }

        var blocked = new List<string>();
        foreach (var (pattern, reason) in BlockedPatterns)
        {
            if (pattern.IsMatch(trimmed))
            {
                blocked.Add(reason);
            }
        }

        if (blocked.Count > 0)
        {
            return new PowerShellGuardAssessment(
                Allowed: false,
                RiskTier: ScriptRiskTier.High,
                RequiresTwoPersonApproval: true,
                BlockedReasons: blocked,
                Warnings: [],
                ScriptSha256Hex: sha256);
        }

        var warnings = new List<string>();
        var riskTier = ScriptRiskTier.Low;

        foreach (var (pattern, warning) in HighRiskPatterns)
        {
            if (pattern.IsMatch(trimmed))
            {
                riskTier = ScriptRiskTier.High;
                warnings.Add(warning);
            }
        }

        if (riskTier < ScriptRiskTier.High)
        {
            foreach (var (pattern, warning) in MediumRiskPatterns)
            {
                if (pattern.IsMatch(trimmed))
                {
                    riskTier = ScriptRiskTier.Medium;
                    warnings.Add(warning);
                }
            }
        }

        return new PowerShellGuardAssessment(
            Allowed: true,
            RiskTier: riskTier,
            RequiresTwoPersonApproval: riskTier == ScriptRiskTier.High,
            BlockedReasons: [],
            Warnings: warnings,
            ScriptSha256Hex: sha256);
    }

    public static CustomGpoValidationResult ValidateCustomGpoRule(CustomGpoRuleInput input)
    {
        ArgumentNullException.ThrowIfNull(input);
        var errors = new List<string>();

        if (string.IsNullOrWhiteSpace(input.DisplayName) || input.DisplayName.Trim().Length < 3 || input.DisplayName.Trim().Length > 120)
        {
            errors.Add("Custom GPO display name must be between 3 and 120 characters.");
        }

        if (!SecurityInputSanitizer.IsValidDistinguishedName(input.TargetOuDn))
        {
            errors.Add("TargetOuDn must be a valid LDAP Distinguished Name (e.g. OU=Workstations,DC=nile,DC=local).");
        }

        var scope = input.Scope?.Trim() ?? string.Empty;
        if (!string.Equals(scope, "Computer", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(scope, "User", StringComparison.OrdinalIgnoreCase))
        {
            errors.Add("Scope must be either 'Computer' or 'User'.");
        }

        var hive = input.RegistryHive?.Trim().ToUpperInvariant() ?? string.Empty;
        if (hive is not ("HKLM" or "HKCU"))
        {
            errors.Add("RegistryHive must be 'HKLM' or 'HKCU'.");
        }
        else if (string.Equals(scope, "Computer", StringComparison.OrdinalIgnoreCase) && hive != "HKLM")
        {
            errors.Add("Computer-scoped GPO policies must target HKLM.");
        }
        else if (string.Equals(scope, "User", StringComparison.OrdinalIgnoreCase) && hive != "HKCU")
        {
            errors.Add("User-scoped GPO policies must target HKCU.");
        }

        var path = input.RegistryPath?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(path) ||
            path.Contains("..", StringComparison.Ordinal) ||
            !SafeRegistryPathRegex().IsMatch(path) ||
            (!path.StartsWith(@"SOFTWARE\", StringComparison.OrdinalIgnoreCase) &&
             !path.StartsWith(@"SYSTEM\", StringComparison.OrdinalIgnoreCase)))
        {
            errors.Add("RegistryPath must start with SOFTWARE\\ or SYSTEM\\ and contain only safe registry key characters.");
        }

        if (string.IsNullOrWhiteSpace(input.ValueName) || !SafeRegistryValueNameRegex().IsMatch(input.ValueName.Trim()))
        {
            errors.Add("ValueName contains illegal characters.");
        }

        var valueType = input.ValueType?.Trim().ToUpperInvariant() ?? string.Empty;
        if (valueType is not ("REG_DWORD" or "REG_SZ" or "REG_QWORD" or "REG_EXPAND_SZ"))
        {
            errors.Add("ValueType must be REG_DWORD, REG_QWORD, REG_SZ, or REG_EXPAND_SZ.");
        }

        var valueData = input.ValueData?.Trim() ?? string.Empty;
        if (valueType is "REG_DWORD" or "REG_QWORD" && !long.TryParse(valueData, out _))
        {
            errors.Add($"{valueType} requires a numeric ValueData.");
        }

        if (DownloadCradleRegex().IsMatch(valueData) || EncodedCommandRegex().IsMatch(valueData))
        {
            errors.Add("ValueData contains blocked script execution patterns.");
        }

        var canonical = $"{input.DisplayName}|{input.TargetOuDn}|{scope}|{hive}|{path}|{input.ValueName}|{valueType}|{valueData}";
        var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));

        return new CustomGpoValidationResult(errors.Count == 0, errors, hash);
    }

    [GeneratedRegex(@"\b(Invoke-Expression|IEX|DownloadString|DownloadFile|Invoke-WebRequest.*\|.*iex|iwr.*\|.*iex|Net\.WebClient)\b", RegexOptions.IgnoreCase)]
    private static partial Regex DownloadCradleRegex();

    [GeneratedRegex(@"(?:^|\s)-(?:enc|encodedcommand|ec)\b|FromBase64String", RegexOptions.IgnoreCase)]
    private static partial Regex EncodedCommandRegex();

    [GeneratedRegex(@"\b(Set-MpPreference\s+.*Disable|Add-MpPreference\s+.*ExclusionPath|AmsiUtils|amsiInitFailed|Set-ExecutionPolicy\s+Bypass)\b", RegexOptions.IgnoreCase)]
    private static partial Regex DefenderTamperRegex();

    [GeneratedRegex(@"\b(vssadmin\s+delete\s+shadows|wbadmin\s+delete|bcdedit\s+.*recoveryenabled\s+no|Format-Volume|Clear-Disk)\b", RegexOptions.IgnoreCase)]
    private static partial Regex ShadowCopyWipeRegex();

    [GeneratedRegex(@"\b(Clear-EventLog|wevtutil\s+cl|Remove-EventLog)\b", RegexOptions.IgnoreCase)]
    private static partial Regex EventLogClearRegex();

    [GeneratedRegex(@"\b(System\.Net\.Sockets\.TCPClient|New-Object\s+Net\.Sockets)\b", RegexOptions.IgnoreCase)]
    private static partial Regex ReverseShellRegex();

    [GeneratedRegex(@"\b(Set-AD|New-AD|Remove-AD|Add-ADGroupMember|Disable-ADAccount|New-GPLink|Set-GPRegistryValue)\b", RegexOptions.IgnoreCase)]
    private static partial Regex AdMutationRegex();

    [GeneratedRegex(@"\b(Set-ItemProperty\s+.*HKLM:|New-NetFirewallRule|Set-NetFirewallRule|Remove-NetFirewallRule)\b", RegexOptions.IgnoreCase)]
    private static partial Regex RegistrySystemRegex();

    [GeneratedRegex(@"\b(Add-LocalGroupMember|Register-ScheduledTask|icacls\s+.*\/grant)\b", RegexOptions.IgnoreCase)]
    private static partial Regex PrivilegeEscalationRegex();

    [GeneratedRegex(@"\b(Restart-Service|Stop-Service|Start-Service|Clear-DnsClientCache|iisreset)\b", RegexOptions.IgnoreCase)]
    private static partial Regex ServiceControlRegex();

    [GeneratedRegex(@"\b(Set-DnsClientServerAddress|Restart-NetAdapter|Set-NetIPInterface)\b", RegexOptions.IgnoreCase)]
    private static partial Regex NetworkConfigRegex();

    [GeneratedRegex(@"^[A-Za-z0-9_\\.\-\s]+$")]
    private static partial Regex SafeRegistryPathRegex();

    [GeneratedRegex(@"^[A-Za-z0-9_.\-\s]{1,128}$")]
    private static partial Regex SafeRegistryValueNameRegex();
}

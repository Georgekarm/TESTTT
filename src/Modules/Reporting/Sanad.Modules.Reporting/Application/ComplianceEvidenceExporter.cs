using System.Text;
using Sanad.Modules.Reporting.Contracts;

namespace Sanad.Modules.Reporting.Application;

/// <summary>
/// Exports FRA, CBE, and CIS Compliance Evidence Packs with strict CSV formula-injection neutralization (OWASP CSV Injection defense).
/// </summary>
public static class ComplianceEvidenceExporter
{
    private static readonly char[] FormulaTriggerPrefixes = ['=', '+', '-', '@', '\t', '\r'];

    public static string NeutralizeCsvCell(string? raw)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return "\"\"";
        }

        var cleaned = raw.Replace("\r\n", " ", StringComparison.Ordinal)
                         .Replace('\n', ' ')
                         .Replace('\r', ' ');

        var trimmedStart = cleaned.TrimStart();
        if (trimmedStart.Length > 0 && Array.IndexOf(FormulaTriggerPrefixes, trimmedStart[0]) >= 0)
        {
            cleaned = "'" + cleaned;
        }

        var escaped = cleaned.Replace("\"", "\"\"", StringComparison.Ordinal);
        return $"\"{escaped}\"";
    }

    public static string ExportToCsv(ComplianceEvidencePack pack)
    {
        ArgumentNullException.ThrowIfNull(pack);
        var sb = new StringBuilder();
        sb.AppendLine("TenantSlug,Framework,ControlId,Title,Status,EvidenceSummary,AuditChainHeadSha256,EvaluatedAtUtc");

        foreach (var row in pack.Controls)
        {
            sb.Append(NeutralizeCsvCell(pack.TenantSlug)).Append(',')
              .Append(NeutralizeCsvCell(row.Framework)).Append(',')
              .Append(NeutralizeCsvCell(row.ControlId)).Append(',')
              .Append(NeutralizeCsvCell(row.Title)).Append(',')
              .Append(NeutralizeCsvCell(row.Status)).Append(',')
              .Append(NeutralizeCsvCell(row.EvidenceSummary)).Append(',')
              .Append(NeutralizeCsvCell(row.AuditChainHeadSha256)).Append(',')
              .Append(NeutralizeCsvCell(row.EvaluatedAtUtc.ToString("O")))
              .AppendLine();
        }

        return sb.ToString();
    }
}

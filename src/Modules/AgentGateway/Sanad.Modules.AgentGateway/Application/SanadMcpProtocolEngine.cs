using Sanad.Modules.AgentGateway.Contracts;

namespace Sanad.Modules.AgentGateway.Application;

/// <summary>
/// Standards-compliant MCP (Model Context Protocol — JSON-RPC 2.0) Tool Registry and Request Validator.
/// Zero AI model coupling: exposes read-only tools directly and strictly enforces 3-Lock Approval Envelopes for all mutation tools.
/// </summary>
public static class SanadMcpProtocolEngine
{
    public const string ProtocolVersion = "2025-03-26";
    public const string ServerName = "sanad-control-plane-mcp";
    public const string ServerVersion = "2.0.0-dotnet10";

    private static readonly IReadOnlyList<McpToolDescriptor> RegisteredTools =
    [
        new(
            Name: "sanad.ad.list_risky_users",
            TitleAr: "قراءة حسابات Active Directory عالية الخطورة",
            DescriptionAr: "يعيد قائمة الحسابات المهجورة أو التي تمتلك مسارات Shadow Admin دون تعديل أي بيانات.",
            GovernanceMode: McpToolGovernanceMode.ReadOnly,
            RiskTier: "Low",
            SampleArgumentsJson: "{}"),
        new(
            Name: "sanad.firewall.analyze_anomalies",
            TitleAr: "تحليل تعارضات وثغرات قواعد الفايروول",
            DescriptionAr: "يشغّل محلّل القواعد خماسي الأبعاد (5-Tuple Solver) لرصد Any-Any و Shadowed Rules.",
            GovernanceMode: McpToolGovernanceMode.ReadOnly,
            RiskTier: "Low",
            SampleArgumentsJson: "{}"),
        new(
            Name: "sanad.gpo.list_policies",
            TitleAr: "جرد سياسات GPO المطبقة والمخصصة",
            DescriptionAr: "يعرض السياسات الحالية والمخصصة المحفوظة في قاعدة البيانات ومؤشرات الانحراف (Drift).",
            GovernanceMode: McpToolGovernanceMode.ReadOnly,
            RiskTier: "Low",
            SampleArgumentsJson: "{}"),
        new(
            Name: "sanad.soc.hunt_iocs",
            TitleAr: "مسح استباقي لمؤشرات الاختراق (IOC Threat Hunt)",
            DescriptionAr: "يفحص الشبكة والفايروول والدليل والنسخ الاحتياطي ضد مؤشر بحث مخصص أو قواعد التهديد القياسية.",
            GovernanceMode: McpToolGovernanceMode.ReadOnly,
            RiskTier: "Low",
            SampleArgumentsJson: "{ \"query\": \"\" }"),
        new(
            Name: "sanad.audit.verify_chain",
            TitleAr: "التحقق التشفيري من سلسلة سجل التدقيق (SHA-256)",
            DescriptionAr: "يعيد حساب بصمات SHA-256 لكل سجل للتحقق من عدم وجود أي تلاعب أو حذف.",
            GovernanceMode: McpToolGovernanceMode.ReadOnly,
            RiskTier: "Low",
            SampleArgumentsJson: "{}"),
        new(
            Name: "sanad.ad.offboard_user",
            TitleAr: "طلب عزل موظف وسحب صلاحياته (محكوم بـ 3 أقفال)",
            DescriptionAr: "لا ينفذ مباشرة! ينشئ ظرف موافقة موقّع بـ Ed25519 في غرفة الموافقات لتعطيل الحساب وسحب VPN.",
            GovernanceMode: McpToolGovernanceMode.ApprovalGated,
            RiskTier: "High",
            SampleArgumentsJson: "{ \"samAccountName\": \"a.samir\" }"),
        new(
            Name: "sanad.soc.run_playbook",
            TitleAr: "تشغيل خطة استجابة للحوادث (Playbook محكوم بـ 3 أقفال)",
            DescriptionAr: "يجهّز خطة احتواء (مثل الفدية أو عزل جهاز دخيل) ويحيلها فوراً لغرفة الموافقات الثلاثية.",
            GovernanceMode: McpToolGovernanceMode.ApprovalGated,
            RiskTier: "High",
            SampleArgumentsJson: "{ \"playbookId\": \"PB-ROGUE-03\", \"target\": \"10.10.20.15\" }"),
        new(
            Name: "sanad.ps.queue_script",
            TitleAr: "جدولة سكربت PowerShell عبر درع الأمان (محكوم بـ 3 أقفال)",
            DescriptionAr: "يمرر السكربت عبر الفحص الأمني الثابت (PowerShell Guard)، يحظر الأوامر الخطيرة، ويحفظ السليم كطلب موافقة.",
            GovernanceMode: McpToolGovernanceMode.ApprovalGated,
            RiskTier: "High",
            SampleArgumentsJson: "{ \"name\": \"Audit Local Admins\", \"targetScope\": \"DC-CAI-01\", \"script\": \"Get-LocalGroupMember -Group Administrators\" }")
    ];

    public static IReadOnlyList<McpToolDescriptor> GetToolCatalog() => RegisteredTools;

    public static McpToolDescriptor? FindTool(string? name) =>
        RegisteredTools.FirstOrDefault(t => string.Equals(t.Name, name, StringComparison.Ordinal));

    public static JsonRpcValidationResult ValidateRequest(JsonRpcRequestEnvelope? request)
    {
        if (request is null)
        {
            return new JsonRpcValidationResult(false, -32600, "Invalid JSON-RPC 2.0 request payload.");
        }

        if (!string.Equals(request.JsonRpc, "2.0", StringComparison.Ordinal))
        {
            return new JsonRpcValidationResult(false, -32600, "Field 'jsonrpc' must be exactly '2.0'.");
        }

        if (string.IsNullOrWhiteSpace(request.Method))
        {
            return new JsonRpcValidationResult(false, -32600, "Field 'method' is required.");
        }

        if (request.Method is not ("initialize" or "tools/list" or "tools/call"))
        {
            return new JsonRpcValidationResult(false, -32601, $"Unsupported MCP method '{request.Method}'.");
        }

        return new JsonRpcValidationResult(true, null, null);
    }
}

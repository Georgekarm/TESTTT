import { containsUnsafePayload } from "./security";

export type PowerShellRiskTier = "Low" | "Medium" | "High" | "Blocked";

export interface PowerShellGuardFinding {
  ruleId: string;
  severity: "blocked" | "high" | "medium";
  titleAr: string;
  titleEn: string;
  matchedText: string;
}

export interface PowerShellAnalysisResult {
  allowed: boolean;
  riskTier: PowerShellRiskTier;
  requiresTwoPersonApproval: boolean;
  lineCount: number;
  findings: PowerShellGuardFinding[];
  normalizedScript: string;
}

interface GuardRule {
  ruleId: string;
  severity: "blocked" | "high" | "medium";
  pattern: RegExp;
  titleAr: string;
  titleEn: string;
}

const GUARD_RULES: GuardRule[] = [
  {
    ruleId: "PS-BLK-001",
    severity: "blocked",
    pattern: /\b(Invoke-Expression|iex)\b/i,
    titleAr: "ممنوع استخدام Invoke-Expression / IEX لتنفيذ نصوص غير موقّعة ديناميكياً",
    titleEn: "Dynamic execution via Invoke-Expression / IEX is blocked",
  },
  {
    ruleId: "PS-BLK-002",
    severity: "blocked",
    pattern: /-(enc|encodedcommand|ec)\b/i,
    titleAr: "ممنوع تمرير أوامر مشفّرة بـ Base64 (-EncodedCommand) لإخفاء محتوى السكربت",
    titleEn: "Obfuscated -EncodedCommand payloads are blocked",
  },
  {
    ruleId: "PS-BLK-003",
    severity: "blocked",
    pattern: /(DownloadString|DownloadFile|Net\.WebClient|Invoke-WebRequest.*\|.*iex|curl.*\|.*sh)/i,
    titleAr: "ممنوع تحميل وتنفيذ سكربتات مباشرة من الإنترنت (Download Cradle)",
    titleEn: "Remote download-and-execute cradles are blocked",
  },
  {
    ruleId: "PS-BLK-004",
    severity: "blocked",
    pattern: /(DisableRealtimeMonitoring|Set-MpPreference\s+.*-Disable|Add-MpPreference\s+.*-ExclusionPath\s+["']?C:\\)/i,
    titleAr: "ممنوع تعطيل Windows Defender أو استثناء القرص C بالكامل من الفحص",
    titleEn: "Disabling Windows Defender or excluding C:\\ root is blocked",
  },
  {
    ruleId: "PS-BLK-005",
    severity: "blocked",
    pattern: /(mimikatz|sekurlsa|lsass|comsvcs\.dll|ntds\.dit|vssadmin\s+delete\s+shadows|wbadmin\s+delete)/i,
    titleAr: "ممنوع أوامر استخراج بيانات الدخول (LSASS/NTDS) أو مسح نسخ الظل Shadow Copies",
    titleEn: "Credential dumping (LSASS/NTDS) or Shadow Copy deletion is blocked",
  },
  {
    ruleId: "PS-BLK-006",
    severity: "blocked",
    pattern: /(Remove-Item\s+["']?C:\\?["']?\s+.*-Recurse|Format-Volume|Clear-Disk|bcdedit\s+\/set.*recoveryenabled\s+no)/i,
    titleAr: "ممنوع أوامر التدمير الشامل للقرص أو تعطيل استعادة النظام",
    titleEn: "Destructive disk wipe or recovery-disable commands are blocked",
  },
  {
    ruleId: "PS-HIGH-001",
    severity: "high",
    pattern: /\b(Restart-Computer|Stop-Computer|Set-ADUser|Disable-ADAccount|Remove-ADGroupMember|New-NetFirewallRule|Set-NetFirewallProfile)\b/i,
    titleAr: "أمر حساس يؤثر على السيرفر أو Active Directory أو الفايروول (يتطلب بصمتين Two-Person)",
    titleEn: "High-impact AD/Server/Firewall mutation (requires Two-Person approval)",
  },
  {
    ruleId: "PS-HIGH-002",
    severity: "high",
    pattern: /\b(Set-ItemProperty|New-ItemProperty|Remove-ItemProperty|reg\s+add|reg\s+delete)\b/i,
    titleAr: "تعديل مباشر على مفاتيح Windows Registry (يتطلب بصمتين ومراجعة Dry-Run)",
    titleEn: "Direct Windows Registry modification (requires Two-Person approval)",
  },
  {
    ruleId: "PS-MED-001",
    severity: "medium",
    pattern: /\b(Restart-Service|Stop-Service|Start-Service|Clear-DnsClientCache|gpupdate|Set-DnsClientServerAddress)\b/i,
    titleAr: "تعديل تشغيلي على خدمات أو إعدادات الشبكة (يتطلب توقيع بصمة واحدة)",
    titleEn: "Operational service/network mutation (requires single biometric approval)",
  },
];

export function analyzePowerShellScript(rawScript: string): PowerShellAnalysisResult {
  const normalizedScript = String(rawScript ?? "").replace(/\r\n/g, "\n").trim();
  const lines = normalizedScript ? normalizedScript.split("\n") : [];

  if (!normalizedScript) {
    return {
      allowed: false,
      riskTier: "Blocked",
      requiresTwoPersonApproval: false,
      lineCount: 0,
      findings: [
        {
          ruleId: "PS-EMPTY",
          severity: "blocked",
          titleAr: "لا يمكن فحص سكربت فارغ — اكتب أوامر PowerShell أولاً.",
          titleEn: "Script body cannot be empty.",
          matchedText: "",
        },
      ],
      normalizedScript: "",
    };
  }

  if (normalizedScript.length > 8000) {
    return {
      allowed: false,
      riskTier: "Blocked",
      requiresTwoPersonApproval: false,
      lineCount: lines.length,
      findings: [
        {
          ruleId: "PS-SIZE",
          severity: "blocked",
          titleAr: "حجم السكربت يتجاوز الحد الآمن (8000 حرف).",
          titleEn: "Script exceeds maximum safe length (8,000 characters).",
          matchedText: `${normalizedScript.length} chars`,
        },
      ],
      normalizedScript,
    };
  }

  const findings: PowerShellGuardFinding[] = [];
  for (const rule of GUARD_RULES) {
    const match = normalizedScript.match(rule.pattern);
    if (match) {
      findings.push({
        ruleId: rule.ruleId,
        severity: rule.severity,
        titleAr: rule.titleAr,
        titleEn: rule.titleEn,
        matchedText: match[0],
      });
    }
  }

  const hasBlocked = findings.some((f) => f.severity === "blocked");
  const hasHigh = findings.some((f) => f.severity === "high");
  const hasMedium = findings.some((f) => f.severity === "medium");

  const riskTier: PowerShellRiskTier = hasBlocked
    ? "Blocked"
    : hasHigh
      ? "High"
      : hasMedium
        ? "Medium"
        : "Low";

  return {
    allowed: !hasBlocked,
    riskTier,
    requiresTwoPersonApproval: riskTier === "High",
    lineCount: lines.length,
    findings,
    normalizedScript,
  };
}

export type RegistryValueType = "REG_DWORD" | "REG_SZ" | "REG_EXPAND_SZ" | "REG_MULTI_SZ";

export interface CustomGpoInput {
  titleAr: string;
  titleEn: string;
  descAr: string;
  scope: "Computer Configuration" | "User Configuration";
  registryPath: string;
  valueName: string;
  valueType: RegistryValueType;
  valueData: string;
  targetOu: string;
}

export interface CustomGpoValidationResult {
  valid: boolean;
  errorAr?: string;
  errorEn?: string;
  dryRunLines: string[];
}

const VALID_REG_PATH = /^(HKLM|HKCU)\\[A-Za-z0-9_\\\-. {}()]+$/;
const VALID_VALUE_NAME = /^[A-Za-z0-9_.\- ]{1,80}$/;
const VALID_OU_DN = /^(OU|CN|DC)=[A-Za-z0-9\-_ ]+(,(OU|CN|DC)=[A-Za-z0-9\-_ ]+)+$/;

export function validateCustomGpoRule(input: CustomGpoInput): CustomGpoValidationResult {
  const titleAr = (input.titleAr ?? "").trim();
  const titleEn = (input.titleEn ?? "").trim();
  const regPath = (input.registryPath ?? "").trim();
  const valueName = (input.valueName ?? "").trim();
  const valueData = String(input.valueData ?? "").trim();
  const targetOu = (input.targetOu ?? "").trim();

  if (titleAr.length < 3 || titleAr.length > 140) {
    return {
      valid: false,
      errorAr: "يرجى إدخال اسم واضح للسياسة (من 3 إلى 140 حرفاً).",
      errorEn: "Please enter a policy title between 3 and 140 characters.",
      dryRunLines: [],
    };
  }

  for (const field of [titleAr, titleEn, input.descAr ?? "", valueData]) {
    if (containsUnsafePayload(field)) {
      return {
        valid: false,
        errorAr: "تم رصد رموز غير آمنة في حقول السياسة.",
        errorEn: "Unsafe characters detected in policy fields.",
        dryRunLines: [],
      };
    }
  }

  if (!VALID_REG_PATH.test(regPath) || regPath.includes("..")) {
    return {
      valid: false,
      errorAr: "مسار الريجستري غير صحيح — يجب أن يبدأ بـ HKLM\\ أو HKCU\\ بدون رموز حقن.",
      errorEn: "Invalid Registry path — must start with HKLM\\ or HKCU\\ with safe path characters.",
      dryRunLines: [],
    };
  }

  if (input.scope === "User Configuration" && !regPath.startsWith("HKCU\\")) {
    return {
      valid: false,
      errorAr: "سياسات User Configuration يجب أن تستهدف مسار HKCU\\ فقط.",
      errorEn: "User Configuration policies must target HKCU\\ registry keys.",
      dryRunLines: [],
    };
  }

  if (input.scope === "Computer Configuration" && !regPath.startsWith("HKLM\\")) {
    return {
      valid: false,
      errorAr: "سياسات Computer Configuration يجب أن تستهدف مسار HKLM\\ فقط.",
      errorEn: "Computer Configuration policies must target HKLM\\ registry keys.",
      dryRunLines: [],
    };
  }

  if (!VALID_VALUE_NAME.test(valueName)) {
    return {
      valid: false,
      errorAr: "اسم القيمة (Value Name) يجب أن يحتوي على حروف وأرقام إنجليزية فقط.",
      errorEn: "Registry Value Name must use safe alphanumeric characters.",
      dryRunLines: [],
    };
  }

  if (input.valueType === "REG_DWORD" && !/^\d{1,10}$/.test(valueData)) {
    return {
      valid: false,
      errorAr: "قيمة REG_DWORD يجب أن تكون رقماً صحيحاً (مثال: 0 أو 1 أو 300).",
      errorEn: "REG_DWORD value must be a non-negative integer (e.g., 0, 1, 300).",
      dryRunLines: [],
    };
  }

  if (!VALID_OU_DN.test(targetOu)) {
    return {
      valid: false,
      errorAr: "مسار الوحدة التنظيمية (OU DN) غير صالح.",
      errorEn: "Target Organizational Unit Distinguished Name is invalid.",
      dryRunLines: [],
    };
  }

  const psType =
    input.valueType === "REG_DWORD"
      ? "DWord"
      : input.valueType === "REG_EXPAND_SZ"
        ? "ExpandString"
        : input.valueType === "REG_MULTI_SZ"
          ? "MultiString"
          : "String";

  const dryRunLines = [
    `  Scope: ${input.scope} -> ${targetOu}`,
    `+ Set-GPRegistryValue -Name "SANAD-Custom-${valueName}" -Key "${regPath}" -ValueName "${valueName}" -Type ${psType} -Value ${input.valueType === "REG_DWORD" ? valueData : `"${valueData}"`}`,
    `+ Canary Validation: 5 pilot workstations (RSOP verification before full OU rollout)`,
  ];

  return { valid: true, dryRunLines };
}

export interface PowerShellScriptTemplate {
  id: string;
  nameAr: string;
  nameEn: string;
  descAr: string;
  targetScope: string;
  scriptBody: string;
}

export const POWERSHELL_TEMPLATES: PowerShellScriptTemplate[] = [
  {
    id: "TPL-PS-GPUPDATE",
    nameAr: "تحديث سياسات GPO وفحص RSOP فوراً",
    nameEn: "Force GPUpdate & RSOP Verification",
    descAr: "يجبر الأجهزة المستهدفة على سحب أحدث سياسات الـ GPO والتحقق من تطبيقها بدون إعادة تشغيل.",
    targetScope: "OU=Workstations,OU=Corp,DC=nile,DC=local",
    scriptBody: `# Sanad Governed Maintenance Script: Force GPUpdate + RSOP Check
gpupdate /force /wait:30
Get-GPResultantSetOfPolicy -ReportType Xml -Path "$env:TEMP\\sanad-rsop.xml"
Get-Item "$env:TEMP\\sanad-rsop.xml" | Select-Object Name, Length, LastWriteTime`,
  },
  {
    id: "TPL-PS-LOCALADMINS",
    nameAr: "جرد أعضاء Local Administrators على الأجهزة",
    nameEn: "Audit Local Administrators Group",
    descAr: "يكشف أي موظف لديه صلاحية Local Admin غير مصرح بها على أجهزة الموظفين.",
    targetScope: "OU=Workstations,OU=Corp,DC=nile,DC=local",
    scriptBody: `# Sanad Read-Only Audit: Enumerate Local Administrators
Get-LocalGroupMember -Group "Administrators" |
  Select-Object Name, ObjectClass, PrincipalSource |
  Format-Table -AutoSize`,
  },
  {
    id: "TPL-PS-DNS-FLUSH",
    nameAr: "تنظيف كاش DNS وتحديث إعدادات الشبكة",
    nameEn: "Clear DNS Cache & Verify NIC Health",
    descAr: "يحل مشاكل تعليق الوصول للـ ERP والمواقع الداخلية عبر تفريغ DNS Cache وفحص البوابة.",
    targetScope: "OU=Finance,OU=Corp,DC=nile,DC=local",
    scriptBody: `# Sanad Operational Fix: Flush DNS & Inspect Active Adapters
Clear-DnsClientCache
Get-NetIPConfiguration | Select-Object InterfaceAlias, IPv4Address, DNSServer`,
  },
  {
    id: "TPL-PS-SPOOLER",
    nameAr: "إعادة تشغيل خدمة الطباعة Print Spooler بأمان",
    nameEn: "Restart Print Spooler & Clear Stuck Queue",
    descAr: "يعالج تعليق الطابعات في الفروع بإعادة تشغيل Spooler وفحص حالة الخدمة.",
    targetScope: "OU=Branch-Alex,OU=Corp,DC=nile,DC=local",
    scriptBody: `# Sanad Helpdesk Automation: Safe Print Spooler Recovery
Restart-Service -Name Spooler -Force
Get-Service -Name Spooler | Select-Object Name, Status, StartType`,
  },
  {
    id: "TPL-PS-DEFENDER-SIG",
    nameAr: "تحديث بصمات Windows Defender وفحص الحالة",
    nameEn: "Update Defender Signatures & Posture",
    descAr: "يحدّث تعريفات الحماية فوراً ويعرض حالة Real-Time Protection وآخر فحص سريع.",
    targetScope: "OU=Workstations,OU=Corp,DC=nile,DC=local",
    scriptBody: `# Sanad Security Posture: Update & Verify Windows Defender
Update-MpSignature
Get-MpComputerStatus | Select-Object AMRunningMode, AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated`,
  },
];

import type { RegistryValueType } from "./powershell-guard";

export interface SimpleGpoPreset {
  id: string;
  labelAr: string;
  titleAr: string;
  titleEn: string;
  descAr: string;
  scope: "Computer Configuration" | "User Configuration";
  registryPath: string;
  valueName: string;
  valueType: RegistryValueType;
  valueData: string;
}

export const SIMPLE_GPO_PRESETS: SimpleGpoPreset[] = [
  {
    id: "usb-block",
    labelAr: "قفل منافذ USB",
    titleAr: "منع توصيل فلاشات USB التخزينية",
    titleEn: "Block Removable USB Storage",
    descAr: "تعطيل تشغيل وحدات تخزين USB على أجهزة الموظفين لحماية ملفات الشركة من النسخ.",
    scope: "Computer Configuration",
    registryPath: "HKLM\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR",
    valueName: "Start",
    valueType: "REG_DWORD",
    valueData: "4",
  },
  {
    id: "control-panel",
    labelAr: "منع لوحة التحكم",
    titleAr: "منع الوصول إلى لوحة التحكم والإعدادات",
    titleEn: "Prohibit Access to Control Panel and PC Settings",
    descAr: "إخفاء لوحة التحكم وإعدادات الويندوز عن المستخدمين غير الإداريين لمنع تغيير إعدادات الجهاز.",
    scope: "User Configuration",
    registryPath: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer",
    valueName: "NoControlPanel",
    valueType: "REG_DWORD",
    valueData: "1",
  },
  {
    id: "screen-lock",
    labelAr: "قفل الشاشة بعد 5 دقائق",
    titleAr: "قفل شاشة الجهاز تلقائياً بعد 5 دقائق من الخمول",
    titleEn: "Machine Inactivity Limit (300 Seconds)",
    descAr: "قفل الجلسة تلقائياً بعد 300 ثانية بدون حركة لمنع الوصول غير المصرح للجهاز المفتوح.",
    scope: "Computer Configuration",
    registryPath: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
    valueName: "InactivityTimeoutSecs",
    valueType: "REG_DWORD",
    valueData: "300",
  },
  {
    id: "disable-cmd",
    labelAr: "تعطيل CMD لغير الأدمن",
    titleAr: "تعطيل موجه الأوامر (CMD) لغير مديري النظام",
    titleEn: "Prevent Access to Command Prompt",
    descAr: "منع فتح نافذة Command Prompt للمستخدمين العاديين لتقليل مخاطر تشغيل أوامر ضارة.",
    scope: "User Configuration",
    registryPath: "HKCU\\Software\\Policies\\Microsoft\\Windows\\System",
    valueName: "DisableCMD",
    valueType: "REG_DWORD",
    valueData: "1",
  },
  {
    id: "disable-llmnr",
    labelAr: "تعطيل LLMNR",
    titleAr: "تعطيل بروتوكول LLMNR لمنع سرقة كلمات المرور",
    titleEn: "Turn Off Multicast Name Resolution (LLMNR)",
    descAr: "إيقاف البث المحلي LLMNR لسد ثغرة التقاط هاشات NTLMv2 داخل الشبكة المحلية.",
    scope: "Computer Configuration",
    registryPath: "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient",
    valueName: "EnableMulticast",
    valueType: "REG_DWORD",
    valueData: "0",
  },
];

export interface GeneratedGpoBridgeOutput {
  modelPromptContract: {
    endpointEnvVar: "SANAD_CUSTOM_MODEL_ENDPOINT";
    taskType: "gpo_to_powershell_generation";
    systemPrompt: string;
    userPrompt: string;
    constraints: string[];
    structuredSpec: {
      titleAr: string;
      titleEn: string;
      scope: "Computer Configuration" | "User Configuration";
      targetOu: string;
      registryPath: string;
      valueName: string;
      valueType: RegistryValueType;
      valueData: string;
    };
  };
  powerShellScript: string;
}

function escapePsSingleQuote(input: string): string {
  return input.replace(/'/g, "''");
}

function toPsRegistryPath(regPath: string): string {
  const trimmed = regPath.trim();
  if (/^HKLM\\/i.test(trimmed)) return `HKLM:\\${trimmed.slice(5)}`;
  if (/^HKCU\\/i.test(trimmed)) return `HKCU:\\${trimmed.slice(5)}`;
  if (/^HKLM:\\/i.test(trimmed) || /^HKCU:\\/i.test(trimmed)) return trimmed;
  return `HKLM:\\${trimmed.replace(/^\\+/, "")}`;
}

function toPsPropertyType(valueType: RegistryValueType): string {
  switch (valueType) {
    case "REG_DWORD":
      return "DWord";
    case "REG_EXPAND_SZ":
      return "ExpandString";
    case "REG_MULTI_SZ":
      return "MultiString";
    default:
      return "String";
  }
}

/**
 * Deterministically converts a simple IT Admin GPO specification into BOTH:
 * 1) A clean Model Prompt Contract ready for the user's self-hosted fine-tuned model (`SANAD_CUSTOM_MODEL_ENDPOINT`),
 * 2) A safe, idempotent, auditable PowerShell script that passes Sanad's Static Security Guard.
 */
export function buildGpoPowerShellPromptBridge(params: {
  titleAr: string;
  titleEn: string;
  descAr: string;
  scope: "Computer Configuration" | "User Configuration";
  targetOu: string;
  registryPath: string;
  valueName: string;
  valueType: RegistryValueType;
  valueData: string;
}): GeneratedGpoBridgeOutput {
  const cleanTitleAr = params.titleAr.trim() || "سياسة GPO مخصّصة";
  const cleanTitleEn = params.titleEn.trim() || params.valueName.trim() || "CustomGpoPolicy";
  const cleanDescAr = params.descAr.trim() || cleanTitleAr;
  const psPath = toPsRegistryPath(params.registryPath);
  const psPropType = toPsPropertyType(params.valueType);
  const cleanName = params.valueName.trim() || "PolicyValue";
  const cleanData = params.valueData.trim() || "1";
  const psValueExpr =
    params.valueType === "REG_DWORD" && /^\d+$/.test(cleanData)
      ? cleanData
      : `'${escapePsSingleQuote(cleanData)}'`;

  const powerShellScript = [
    `# Sanad Custom GPO Policy Script — ${cleanTitleEn}`,
    `# Target OU: ${params.targetOu}`,
    `# Scope: ${params.scope}`,
    "$ErrorActionPreference = 'Stop'",
    `$regPath = '${escapePsSingleQuote(psPath)}'`,
    `$valueName = '${escapePsSingleQuote(cleanName)}'`,
    "if (-not (Test-Path -Path $regPath)) {",
    "    New-Item -Path $regPath -Force | Out-Null",
    "}",
    `New-ItemProperty -Path $regPath -Name $valueName -PropertyType ${psPropType} -Value ${psValueExpr} -Force | Out-Null`,
    "$verified = Get-ItemPropertyValue -Path $regPath -Name $valueName",
    `Write-Output "[Sanad GPO Verified] ${escapePsSingleQuote(cleanTitleEn)} -> $valueName = $verified"`,
  ].join("\n");

  const systemPrompt =
    "You are Sanad GPO-to-PowerShell Generator. Produce ONLY safe, idempotent, ConstrainedLanguage-compatible Windows PowerShell scripts that configure the requested Group Policy / Registry setting and perform read-back verification. Never use Invoke-Expression, EncodedCommand, DownloadString, Format-Volume, or Clear-EventLog.";

  const userPrompt = [
    `Policy Goal (Arabic): ${cleanTitleAr}`,
    `Policy Description: ${cleanDescAr}`,
    `Target OU: ${params.targetOu}`,
    `Scope: ${params.scope}`,
    `Registry Key: ${params.registryPath}`,
    `Value: ${cleanName} (${params.valueType}) = ${cleanData}`,
    "Output: Safe PowerShell script + read-back verification line.",
  ].join("\n");

  return {
    modelPromptContract: {
      endpointEnvVar: "SANAD_CUSTOM_MODEL_ENDPOINT",
      taskType: "gpo_to_powershell_generation",
      systemPrompt,
      userPrompt,
      constraints: [
        "ConstrainedLanguage compatible only",
        "No network downloaders (iwr/irm/DownloadString) or Invoke-Expression",
        "Must verify setting via Get-ItemPropertyValue after applying",
        "Must pass Sanad 3-Lock Approval + SiteSensor Ed25519 verification before execution",
      ],
      structuredSpec: {
        titleAr: cleanTitleAr,
        titleEn: cleanTitleEn,
        scope: params.scope,
        targetOu: params.targetOu,
        registryPath: params.registryPath,
        valueName: cleanName,
        valueType: params.valueType,
        valueData: cleanData,
      },
    },
    powerShellScript,
  };
}

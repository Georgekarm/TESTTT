import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  buildGpoPowerShellPromptBridge,
  SIMPLE_GPO_PRESETS,
} from "../Web/sanad-web/src/lib/gpo-prompt-bridge";
import { analyzePowerShellScript } from "./powershell-guard";

describe("GPO Model Prompt Bridge & Safe PowerShell Generation", () => {
  it("generates safe PowerShell scripts that pass Static Guard for all built-in presets", () => {
    assert.ok(SIMPLE_GPO_PRESETS.length >= 5);
    for (const preset of SIMPLE_GPO_PRESETS) {
      const output = buildGpoPowerShellPromptBridge({
        titleAr: preset.titleAr,
        titleEn: preset.titleEn,
        descAr: preset.descAr,
        scope: preset.scope,
        targetOu: "OU=Workstations,OU=Corp,DC=nile,DC=local",
        registryPath: preset.registryPath,
        valueName: preset.valueName,
        valueType: preset.valueType,
        valueData: preset.valueData,
      });

      assert.equal(output.modelPromptContract.endpointEnvVar, "SANAD_CUSTOM_MODEL_ENDPOINT");
      assert.equal(output.modelPromptContract.taskType, "gpo_to_powershell_generation");
      assert.match(output.powerShellScript, /New-ItemProperty/);
      assert.match(output.powerShellScript, /Get-ItemPropertyValue/);

      const guard = analyzePowerShellScript(output.powerShellScript);
      assert.equal(guard.allowed, true, `Preset ${preset.id} should pass Static Guard`);
    }
  });

  it("escapes single quotes in Registry string data safely", () => {
    const output = buildGpoPowerShellPromptBridge({
      titleAr: "رسالة تسجيل الدخول",
      titleEn: "LegalNoticeText",
      descAr: "تعيين نص قانوني آمن",
      scope: "Computer Configuration",
      targetOu: "OU=Corp,DC=nile,DC=local",
      registryPath: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
      valueName: "LegalNoticeText",
      valueType: "REG_SZ",
      valueData: "Authorized Company's Users Only",
    });

    assert.match(output.powerShellScript, /Authorized Company''s Users Only/);
  });
});

import test from "node:test";
import assert from "node:assert/strict";
import {
  buildPlaybookExecutionPlan,
  canAccessTenant,
  canManageSecuritySettings,
  isValidIncidentTransition,
  runDeterministicIocHunt,
  SANAD_MCP_TOOLS,
  validateJsonRpcRequest,
} from "./soc-mcp";
import { buildSeedTenants } from "../../server/seed";

test("RBAC and Tenant Isolation enforce strict cross-tenant boundaries", () => {
  assert.equal(canAccessTenant({ role: "operator", tid: "nile-trading" }, "nile-trading"), true);
  assert.equal(canAccessTenant({ role: "operator", tid: "nile-trading" }, "delta-fintech"), false);
  assert.equal(canAccessTenant({ role: "msp_admin", tid: "nile-trading" }, "delta-fintech"), true);
  assert.equal(canAccessTenant({ role: "msp_admin", tid: "nile-trading" }, "../etc/passwd"), false);

  assert.equal(canManageSecuritySettings("msp_admin"), true);
  assert.equal(canManageSecuritySettings("admin"), true);
  assert.equal(canManageSecuritySettings("operator"), false);
});

test("Incident Triage state machine validates allowed lifecycle transitions", () => {
  assert.equal(isValidIncidentTransition("open", "investigating"), true);
  assert.equal(isValidIncidentTransition("investigating", "contained"), true);
  assert.equal(isValidIncidentTransition("contained", "closed"), true);
  assert.equal(isValidIncidentTransition("closed", "contained"), false);
  assert.equal(isValidIncidentTransition("closed", "open"), false);
});

test("Deterministic IOC Threat Hunter flags rogue LLMNR, shadow admin, WAN exposure, and backup risks", () => {
  const nile = buildSeedTenants().find((t) => t.slug === "nile-trading")!;
  const hits = runDeterministicIocHunt(nile);
  assert.ok(hits.length >= 4, `Expected >=4 IOC hits, got ${hits.length}`);
  assert.ok(hits.some((h) => h.indicatorType === "IP" && h.mitreTechnique === "T1557.001"));
  assert.ok(hits.some((h) => h.indicatorType === "Identity"));
  assert.ok(hits.some((h) => h.indicatorType === "Rule"));
  assert.ok(hits.some((h) => h.indicatorType === "Backup"));
});

test("Playbook execution plan blocks unsafe target payloads and builds safe dry-run steps", () => {
  const bad = buildPlaybookExecutionPlan("PB-RANSOM-01", "<script>alert(1)</script>");
  assert.equal(bad, null);

  const good = buildPlaybookExecutionPlan("PB-RANSOM-01", "SRV-FILE-01.nile.local");
  assert.ok(good !== null);
  assert.equal(good!.playbook.riskTier, "High");
  assert.ok(good!.dryRunLinesAr.some((l) => l.includes("PB-RANSOM-01")));
});

test("MCP JSON-RPC 2.0 validator rejects malformed calls and exposes read_only vs approval_gated tools", () => {
  const badMethod = validateJsonRpcRequest({ jsonrpc: "2.0", id: 1, method: "shell/exec" });
  assert.equal(badMethod.valid, false);
  assert.equal(badMethod.errorResponse?.error?.code, -32601);

  const ok = validateJsonRpcRequest({ jsonrpc: "2.0", id: "req-1", method: "tools/list" });
  assert.equal(ok.valid, true);

  const readOnly = SANAD_MCP_TOOLS.filter((t) => t.accessMode === "read_only");
  const gated = SANAD_MCP_TOOLS.filter((t) => t.accessMode === "approval_gated");
  assert.ok(readOnly.length >= 4);
  assert.ok(gated.length >= 3);
});

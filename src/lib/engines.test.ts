import test from "node:test";
import assert from "node:assert/strict";
import { buildSeedTenants } from "../../server/seed";
import {
  analyzeFirewallAnomalies,
  calculateResilienceMeasurement,
  runDigitalTwinSimulation,
} from "./engines";

test("5-tuple firewall anomaly solver detects ANY-ANY and shadowed deny rules", () => {
  const nile = buildSeedTenants()[0];
  const anomalies = analyzeFirewallAnomalies(nile.firewalls[0].rules);

  assert.ok(anomalies.some((a) => a.ruleId === "14" && a.kind === "ANY_ANY"));
  assert.ok(anomalies.some((a) => a.ruleId === "19" && a.kind === "SHADOWED" && a.shadowedByRuleId === "14"));
  assert.ok(anomalies.some((a) => a.ruleId === "14" && a.kind === "NO_UTM"));
  assert.ok(anomalies.some((a) => a.ruleId === "14" && a.kind === "NO_LOGGING"));
});

test("resilience score increases deterministically when findings are resolved", () => {
  const nile = buildSeedTenants()[0];
  const before = calculateResilienceMeasurement(nile);
  assert.ok(before.overallScore < 55);
  assert.equal(before.openCount, nile.findings.length);

  const hardened = structuredClone(nile);
  for (const f of hardened.findings) {
    f.status = "resolved";
  }
  const after = calculateResilienceMeasurement(hardened);
  assert.equal(after.overallScore, 100);
  assert.equal(after.fraReadinessPercent, 100);
  assert.equal(after.openCount, 0);
});

test("Cyber Digital Twin simulation lowers breach probabilities when choke-point fixes are applied", () => {
  const nile = buildSeedTenants()[0];
  const baseline = runDigitalTwinSimulation(nile, []);
  assert.ok(baseline.domainTakeoverProb > 40);
  assert.ok(baseline.ransomwareLossProb > 40);
  assert.ok(baseline.chokePoints.length > 0);

  const allFixIds = nile.findings.map((f) => f.fixId);
  const mitigated = runDigitalTwinSimulation(nile, allFixIds);
  assert.ok(mitigated.domainTakeoverProb < baseline.domainTakeoverProb);
  assert.ok(mitigated.ransomwareLossProb < baseline.ransomwareLossProb);
  assert.ok(mitigated.ransomwareLossProb < 15);
});

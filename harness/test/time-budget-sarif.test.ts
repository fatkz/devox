import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { HttpBroker, type HttpBrokerOptions } from "../src/broker";
import { parseConfig } from "../src/config";
import { executeValidation } from "../src/controller";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { isolateProcess, readProject, ROOT, STATE } from "../src/paths";
import { verifyRun } from "../src/report";
import { exportVerifiedSARIF } from "../src/sarif";
import type { BudgetClock } from "../src/time-budget";

// Real validation/checker/seals/SARIF around an injected in-memory target and
// host clock. No network, provider, model, GPU or production source processing.
const dirs = new Set<string>(), programs = new Set<string>(), prior = new Map<string, string | undefined>();
afterEach(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true }); dirs.clear();
  for (const [key, value] of prior) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } prior.clear();
  if (programs.size) {
    const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true });
    try { for (const program of programs) { db.query("DELETE FROM dispatches WHERE program=?").run(program); db.query("DELETE FROM policies WHERE program=?").run(program); } }
    finally { db.close(); programs.clear(); }
  }
});
const PRIVATE_BODY = "SARIF_PRIVATE_SOURCE_BODY_LITERAL", PRIVATE_CASE = "SARIF_PRIVATE_CASE_DESCRIPTION", PRIVATE_QUERY = "SARIF_PRIVATE_QUERY_VALUE";
async function run(maxSeconds: number, expireSecondReset = false) {
  isolateProcess(); const fixture = createOfflineSystemFixture("vulnerable");
  for (const [key, value] of Object.entries(fixture.env)) { if (!prior.has(key)) prior.set(key, process.env[key]); process.env[key] = value; }
  let wall = Date.parse("2026-10-26T00:00:00Z"), mono = 100, resets = 0;
  const clock: BudgetClock = { wallNow: () => wall, monotonicNow: () => mono };
  const draft = structuredClone(fixture.config); draft.cases[0].invariant = PRIVATE_CASE;
  const prepare = draft.cases[0].workflow!.steps.find(step => step.stage === "prepare")!; prepare.request.body = { label: PRIVATE_BODY };
  draft.cases[0].workflow!.steps.find(step => step.stage === "probe")!.request.path += "?api_key=" + PRIVATE_QUERY;
  draft.cases[0].negative[0].path += "?api_key=" + PRIVATE_QUERY;
  const config = parseConfig({ ...draft, model: undefined, timeBudget: { schemaVersion: 1, maxSeconds, cleanupSeconds: 2 } }); programs.add(config.programId);
  const transport: NonNullable<HttpBrokerOptions["transport"]> = async (...args) => {
    const response = await fixture.targetTransport(...args);
    if (args[2] === "POST" && args[0].pathname === "/__lab/reset" && ++resets === 2 && expireSecondReset) { wall += 4000; mono += 4000; }
    return response;
  };
  const summary = await executeValidation(config, undefined, { timeBudgetClock: clock, onRunStarted: id => { dirs.add(join(ROOT, "harness/runs", id)); dirs.add(join(ROOT, "harness/exports", id)); },
    brokerFactory: (input, store) => new HttpBroker(input, store, { transport }) });
  const runId = String(summary.runId), report = verifyRun(runId) as Record<string, any>, exported = exportVerifiedSARIF({ runId });
  const sarif = JSON.parse(readProject(exported.sarifPath)), provenance = JSON.parse(readProject(exported.provenancePath));
  return { fixture, config, summary, report, exported, sarif, provenance, resets };
}
function safeBoundedProjection(result: Awaited<ReturnType<typeof run>>): void {
  const { fixture, config, report, exported, sarif, provenance } = result, budget = sarif.runs[0].properties.timeBudget;
  expect(budget.bindingEstablished).toBe(true); expect(budget.clockSource).toBe("injected-host-test-clock"); expect(budget.policy).toEqual(config.timeBudget);
  expect(provenance.timeBudget).toEqual(budget); expect(budget.assurance).toContain("not-independent-time-attestation");
  expect(report.eventSealVerified).toBe(true); expect(report.recordsSealVerified).toBe(true); expect(report.accepted).toHaveLength(1); expect(exported.results).toBe(1); expect(sarif.runs[0].results).toHaveLength(1);
  const serialized = JSON.stringify({ sarif, provenance });
  for (const value of [...fixture.privateSecrets(), PRIVATE_BODY, PRIVATE_CASE, PRIVATE_QUERY, "api_key", ...(report.cleanupFailure ? [String(report.cleanupFailure)] : [])]) expect(serialized).not.toContain(value);
  expect(Object.keys(budget).sort()).toEqual(["assurance", "bindingEstablished", "cleanupFailureCode", "clockSource", "failureCode", "policy", "stopCode", "stopPhase"]);
  expect(fixture.statistics.networkCalls).toBe(0); expect(fixture.statistics.modelCallbacks).toBe(0);
  const repeated = exportVerifiedSARIF({ runId: String(result.summary.runId) });
  expect(repeated.reused).toBe(true); expect(repeated.exportDigest).toBe(exported.exportDigest); expect(repeated.sarifSha256).toBe(exported.sarifSha256); expect(repeated.provenanceSha256).toBe(exported.provenanceSha256);
}

test("completed time-bounded validation exports a safe bound policy and successful invocation with one accepted case", async () => {
  const result = await run(30); expect(result.summary.status).toBe("completed"); expect(result.resets).toBe(2);
  safeBoundedProjection(result);
  const budget = result.sarif.runs[0].properties.timeBudget;
  expect(result.sarif.runs[0].invocations[0].executionSuccessful).toBe(true); expect(result.provenance.runStatus).toBe("completed");
  expect(budget.stopCode).toBeNull(); expect(budget.stopPhase).toBeNull(); expect(budget.failureCode).toBeNull(); expect(budget.cleanupFailureCode).toBeNull();
});

test("cleanup expiry exports a failed invocation and typed cleanup stop while preserving prior accepted evidence", async () => {
  const result = await run(1, true); expect(result.summary.status).toBe("failed"); expect(result.resets).toBe(2); expect(result.report.cleanupFailure).toBeTruthy();
  safeBoundedProjection(result);
  const budget = result.sarif.runs[0].properties.timeBudget;
  expect(result.sarif.runs[0].invocations[0].executionSuccessful).toBe(false); expect(result.provenance.runStatus).toBe("failed");
  expect(budget.stopPhase).toBe("cleanup"); expect(budget.stopCode).toBe("exhausted"); expect(budget.cleanupFailureCode).toBe("exhausted");
  expect(result.report.timeBudget.recordedState.stop.scope).toBe("cleanup"); expect(result.report.targetState.verified).toBe(false); expect(result.report.labReset.verified).toBe(false);
});

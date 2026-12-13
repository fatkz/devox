import { afterEach, beforeEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { mkdirSync, rmSync } from "node:fs";
import { join, relative } from "node:path";
import { parseConfig } from "../src/config";
import { bindRunExecution, executeResearch, type RunExecutionContext } from "../src/controller";
import { createExperimentPlan, executeExperiment, experimentDirectory } from "../src/experiment";
import { ModelLedger } from "../src/model-ledger";
import { directory, newId, readProject, ROOT, sha256, STATE, writeExclusive } from "../src/paths";
import { verifyRun } from "../src/report";
import { RunStore } from "../src/store";
import { beginTargetStateCycle, observeTargetState, targetStateRequestMinimum } from "../src/target-state";
import type { Receipt, RequestSpec, Role, RunConfig } from "../src/types";

// Synthetic offline HTTP recordings exercise real state/controller/experiment
// gates. No socket or provider is used; these are not live target snapshots.
let config: RunConfig;
let work: string;
const stores: RunStore[] = [];
const runDirs = new Set<string>();
const experimentIds: string[] = [];
beforeEach(() => {
  work = join(ROOT, ".state/harness/tests", newId("target_state")); mkdirSync(work, { recursive: true });
  const db = new Database(join(work, "knowledge.db"), { create: true });
  try {
    db.exec(readProject("deliverables/schema.sql"));
    db.exec(`INSERT INTO sources(source_id,name,main_url,source_type,content_class,access,verification_status,is_rag_eligible,license)
      VALUES('S','Synthetic state method','https://fixture.invalid','methodology','methodology_guide','open','verified',1,'MIT');
      INSERT INTO catalog_items(item_id,source_id,title,url,is_eval_holdout) VALUES('I','S','Authorization','https://fixture.invalid/method',0);
      INSERT INTO knowledge_extractions(extraction_id,item_id,source_id,vuln_class,root_cause,preconditions,discovery_method,verification_proof,false_positive_conditions,verified_by_human)
      VALUES('E','I','S','Authorization','synthetic root','owned accounts','compare','protected effect','public control',1);
      INSERT INTO omp_skills(skill_id,skill_slug,title,vuln_class,applicability_preconditions,discovery_and_test_steps_md,verification_evidence_spec,false_positive_guards,supporting_extraction_ids_json,status)
      VALUES('K','state-fixture','Synthetic method','Authorization','owned accounts','compare','effect','public control','["E"]','reviewed');`);
  } finally { db.close(); }
  const raw = JSON.parse(readProject("harness/examples/owned-api.json"));
  raw.programId = newId("state_program"); raw.cases = []; raw.knowledgeDb = join(work, "knowledge.db"); raw.skillIds = ["K"];
  raw.actors[0].tokenEnv = "HARNESS_ACTOR_STATE_OFFLINE_MISSING";
  raw.model = { id: "synthetic-offline", baseUrl: "https://fixture.invalid/v1", maxRequests: 2, maxOutputTokens: 64, maxTotalTokens: 5000, timeoutSeconds: 1, pricing: { inputPerMillion: 0, outputPerMillion: 0 } };
  raw.targetState = { schemaVersion: 1, id: "selected-fixture-state", revision: "1", observations: [{ name: "build-and-dataset", request: { target: "owned-api", actor: "owner", path: "/objects/a", method: "GET" }, expectStatus: [200], expect: { "/mode": "synthetic" }, fingerprintPointers: ["/build", "/dataset"] }] };
  config = parseConfig(raw);
});
afterEach(() => {
  for (const store of stores.splice(0)) { try { store.close(); } catch {} }
  for (const dir of runDirs) rmSync(dir, { recursive: true, force: true }); runDirs.clear();
  for (const id of experimentIds.splice(0)) rmSync(experimentDirectory(id), { recursive: true, force: true });
  try {
    const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true });
    try { db.query("DELETE FROM dispatches WHERE program=?").run(config.programId); db.query("DELETE FROM policies WHERE program=?").run(config.programId); }
    finally { db.close(); }
  } catch { /* No broker may have been created for this isolated test. */ }
  rmSync(work, { recursive: true, force: true });
});
function storeFor(input = config): RunStore {
  const store = new RunStore(input); stores.push(store); runDirs.add(store.dir);
  store.event("synthetic_offline_target_state_recording", { noHttpOrModelUsed: true }); beginTargetStateCycle(store); return store;
}
function receipt(store: RunStore, spec: RequestSpec, role: Role, phase: string, body: unknown, actor: Receipt["actor"], status = 200): Receipt {
  const id = newId("http"), dir = directory(join(store.dir, "evidence", id));
  const raw = JSON.stringify(body), bodyPath = join(dir, "response.body.bin"); writeExclusive(bodyPath, raw);
  const result: Receipt = { id, runId: store.id, role, phase, startedAt: new Date().toISOString(), finishedAt: new Date().toISOString(), request: spec, actor,
    url: new URL(spec.path, store.config.targets[0].origin).href, status, responseHeaders: { "content-type": "application/json" }, bodyPath: relative(store.dir, bodyPath), bodySha256: sha256(raw), body: raw, error: null, representation: "node-http-body-not-packet-capture" };
  store.receipt(result, {}); return result;
}
function transport(store: RunStore, body: unknown, options: { identityMismatch?: boolean; status?: number; stale?: boolean } = {}) {
  return { request: async (spec: RequestSpec, role: Role, phase: string): Promise<Receipt> => {
    const declared = store.config.actors.find(actor => actor.id === spec.actor)!;
    const tag = sha256(store.id + "synthetic-credential");
    const identity = receipt(store, { target: spec.target, actor: spec.actor, path: declared.identityPath, method: "GET" }, role, phase,
      { id: options.identityMismatch ? "wrong-owner" : declared.userId, tenant: declared.tenantId, role: declared.role }, { id: declared.id, generation: store.generation, credentialTag: tag });
    if (options.identityMismatch) throw new Error("Synthetic fresh identity mismatch; no main request");
    return receipt(store, spec, role, phase, body, { id: declared.id, userId: declared.userId, tenantId: declared.tenantId, role: declared.role,
      generation: options.stale ? store.generation - 1 : store.generation, credentialTag: tag, identityReceiptId: identity.id }, options.status ?? 200);
  } };
}
const value = (build = "v1") => ({ mode: "synthetic", build, dataset: { a: 1, b: 2 } });

test("state contract is bounded GET-only and identity overhead belongs to the normal run quota", () => {
  expect(targetStateRequestMinimum(config)).toBe(4);
  const raw = structuredClone(config); raw.targetState!.observations[0].request.method = "POST";
  raw.targets[0].methods.push("POST"); expect(() => parseConfig(raw)).toThrow();
  expect(() => parseConfig({ ...config, maxRequests: 3 })).toThrow("fresh identities");
  expect(() => parseConfig({ ...config, targetState: { ...config.targetState, observations: [] } })).toThrow();
  const noContract = { ...config }; delete noContract.targetState;
  expect(Object.hasOwn(parseConfig(noContract), "targetState")).toBe(false);
});
test("selected canonical state is equal across key order, fresh credentials and receipt identities", async () => {
  const store = storeFor();
  const before = await observeTargetState(config, store, transport(store, value()), "before");
  const after = await observeTargetState(config, store, transport(store, { mode: "synthetic", dataset: { b: 2, a: 1 }, build: "v1" }), "after");
  expect(before.fingerprint).toBe(after.fingerprint); expect(before.observations[0].receiptId).not.toBe(after.observations[0].receiptId);
  store.finish(); const report = verifyRun(store.id) as any;
  expect(report.targetState.verified).toBe(true); expect(report.targetState.orderVerified).toBe(true);
  expect(JSON.stringify(report.targetState)).not.toContain('"a":1');
  const second = storeFor();
  expect((await observeTargetState(config, second, transport(second, value()), "before")).fingerprint).toBe(before.fingerprint);
});
test("missing is not null and a denial is not a successful state baseline", async () => {
  config.targetState!.observations[0].fingerprintPointers = ["/optional"];
  const nullable = storeFor();
  await observeTargetState(config, nullable, transport(nullable, { ...value(), optional: null }), "before");
  const missing = storeFor(); await expect(observeTargetState(config, missing, transport(missing, value()), "before")).rejects.toThrow("missing");
  const denial = storeFor(); await expect(observeTargetState(config, denial, transport(denial, value(), { status: 403 }), "before")).rejects.toThrow("request/status");
});
test("failed identity-only observations retain actual phase receipts and cannot prove target state", async () => {
  const store = storeFor(); await expect(observeTargetState(config, store, transport(store, value(), { identityMismatch: true }), "before")).rejects.toThrow();
  store.finish("failed"); const report = verifyRun(store.id) as any;
  expect(report.targetState.verified).toBe(false); expect(report.targetState.failures[0].receiptIds).toHaveLength(1);
  expect(report.receipts).toBe(1);
});
test("stale actor generations are rejected", async () => {
  const store = storeFor(); await expect(observeTargetState(config, store, transport(store, value(), { stale: true }), "before")).rejects.toThrow();
});
test("selected state projections cannot amplify a large target body without a bound", async () => {
  const store = storeFor(); await expect(observeTargetState(config, store, transport(store, { ...value(), dataset: "x".repeat(65537) }), "before")).rejects.toThrow("64 KiB");
});
test("changed selected state remains visible and is not verified equivalent", async () => {
  const store = storeFor(); await observeTargetState(config, store, transport(store, value()), "before");
  await observeTargetState(config, store, transport(store, value("v2")), "after"); store.finish("failed");
  expect((verifyRun(store.id) as any).targetState.verified).toBe(false);
});
test("state labels cannot hide reverse chronology or model work before the baseline", async () => {
  const reverse = storeFor(); await observeTargetState(config, reverse, transport(reverse, value()), "after");
  await observeTargetState(config, reverse, transport(reverse, value()), "before"); reverse.finish(); expect(() => verifyRun(reverse.id)).toThrow("chronology");
  const early = storeFor(); new ModelLedger(early, config.model!).reserve({ inputTokens: 1, outputTokens: 1, purpose: "synthetic early attempt", model: config.model!.id });
  await observeTargetState(config, early, transport(early, value()), "before"); await observeTargetState(config, early, transport(early, value()), "after");
  early.finish("partial"); expect(() => verifyRun(early.id)).toThrow("outside target-state");
});
test("an after label cannot reuse HTTP captured before the last model/checker work", async () => {
  const store = storeFor(); const before = await observeTargetState(config, store, transport(store, value()), "before");
  const phaseId = newId("target_state_after");
  const early = await transport(store, value()).request(config.targetState!.observations[0].request, "validator", phaseId);
  const ledger = new ModelLedger(store, config.model!);
  const attempt = ledger.reserve({ inputTokens: 1, outputTokens: 1, purpose: "synthetic work after premature snapshot", model: config.model!.id }); ledger.settle(attempt.id, { inputTokens: 1, outputTokens: 1 });
  const after = { ...before, phase: "after", phaseId, observations: [{ ...before.observations[0], receiptId: early.id, bodySha256: early.bodySha256, identityReceiptId: early.actor.identityReceiptId }], observedAt: new Date().toISOString() };
  store.set("target_state_after", JSON.stringify(after)); store.event("target_state_observed", after); store.finish();
  expect(() => verifyRun(store.id)).toThrow("before work finished");
});
test("rebuilding the manifest cannot make a forged fingerprint match its receipts", async () => {
  const store = storeFor(); await observeTargetState(config, store, transport(store, value()), "before");
  await observeTargetState(config, store, transport(store, value()), "after"); store.finish();
  const record = JSON.parse(store.get("target_state_before")!); record.fingerprint = "0".repeat(64); store.set("target_state_before", JSON.stringify(record)); store.seal();
  expect(() => verifyRun(store.id)).toThrow("fingerprint/provenance");
});
test("real controller fails the state gate before SDK/model/target dispatch when its dedicated credential is missing", async () => {
  const prior = process.env.HARNESS_ACTOR_STATE_OFFLINE_MISSING; delete process.env.HARNESS_ACTOR_STATE_OFFLINE_MISSING;
  try {
    const summary = await executeResearch({ ...config, profile: "skill-rag" }); const id = String(summary.runId); runDirs.add(join(ROOT, "harness/runs", id));
    const report = verifyRun(id) as any; expect(summary.status).toBe("failed");
    expect(String(summary.failure)).toContain("Missing or invalid dedicated credential");
    expect(report.modelAttempts).toHaveLength(0); expect(report.receipts).toBe(0); expect(report.targetState.verified).toBe(false);
  } finally { if (prior !== undefined) process.env.HARNESS_ACTOR_STATE_OFFLINE_MISSING = prior; }
});

function plan() { const plan = createExperimentPlan(config); experimentIds.push(plan.experimentId); return plan; }
async function syntheticRun(arm: RunConfig, context: RunExecutionContext | undefined, beforeBuild: string, afterBuild = beforeBuild, countModel?: () => void) {
  const store = storeFor(arm); let status: "completed" | "failed" = "completed";
  try {
    try {
      bindRunExecution(store, context);
      const before = await observeTargetState(arm, store, transport(store, value(beforeBuild)), "before"); context?.onTargetStateBefore?.(before);
      countModel?.(); const ledger = new ModelLedger(store, arm.model!);
      const attempt = ledger.reserve({ inputTokens: 50, outputTokens: 5, purpose: "synthetic state test only", model: arm.model!.id }); ledger.settle(attempt.id, { inputTokens: 25, outputTokens: 5 });
      const after = await observeTargetState(arm, store, transport(store, value(afterBuild)), "after");
      if (before.fingerprint !== after.fingerprint) { store.set("target_state_failure", "Synthetic state drift"); status = "failed"; }
    } catch (error) { store.set("failure", String(error)); store.event("run_failure", { error: String(error) }); status = "failed"; }
    return store.finish(status);
  } finally { store.close(); stores.splice(stores.indexOf(store), 1); }
}
test("comparison records selected-state equality only when every sealed before/after agrees", async () => {
  const result = await executeExperiment(plan(), (arm, _resumeId, context) => syntheticRun(arm, context, "v1")) as any;
  expect(result.status).toBe("completed"); expect(result.targetState.resetVerified).toBe(false);
  expect(result.trials.every((trial: any) => trial.targetState.verified)).toBe(true);
});
test("a different next-trial baseline blocks that trial's model work and stops the remainder", async () => {
  let calls = 0, syntheticModels = 0;
  const result = await executeExperiment(plan(), (arm, _resumeId, context) => syntheticRun(arm, context, ++calls === 1 ? "v1" : "v2", calls === 1 ? "v1" : "v2", () => syntheticModels++)) as any;
  expect(calls).toBe(2); expect(syntheticModels).toBe(1); expect(result.state).toBe("stopped");
  expect(result.trials[0].usableForComparison).toBe(true); expect(result.trials[1].usableForComparison).toBe(false); expect(result.trials[2].state).toBe("pending");
});
test("post-run drift makes a trial unusable while preserving its sealed token observations", async () => {
  let calls = 0; const result = await executeExperiment(plan(), (arm, _resumeId, context) => { calls++; return syntheticRun(arm, context, "v1", "v2"); }) as any;
  expect(calls).toBe(1); expect(result.trials[0].usableForComparison).toBe(false);
  expect(result.profiles[0].usage.observedInputTokens).toBe(25); expect(result.profiles[0].usage.totalCostUsd).toBe(null);
});

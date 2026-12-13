import { afterEach, beforeEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { mkdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { createExperimentPlan, executeExperiment, experimentDirectory, experimentReport, knowledgeDigest, profileConfig, saveExperimentPlan } from "../src/experiment";
import { parseConfig } from "../src/config";
import { ModelLedger } from "../src/model-ledger";
import { newId, readProject, ROOT, sha256, writeJson } from "../src/paths";
import { RunStore } from "../src/store";
import { bindRunExecution, type RunExecutionContext } from "../src/controller";
import type { RunConfig } from "../src/types";

// Real SQLite/RunStore/ledger/seal/report; the explicitly labelled host driver
// creates synthetic offline recordings. No target or model server is invoked.
let work: string;
let database: string;
let config: RunConfig;
const runs: string[] = [];
const experiments: string[] = [];

beforeEach(() => {
  work = join(ROOT, ".state/harness/tests", newId("experiment"));
  mkdirSync(work, { recursive: true });
  database = join(work, "knowledge.db");
  const db = new Database(database, { create: true });
  try {
    db.exec(readProject("deliverables/schema.sql"));
    db.query("INSERT INTO sources(source_id,name,main_url,source_type,content_class,access,verification_status,is_rag_eligible,license) VALUES(?,?,?,?,?,?,?,?,?)")
      .run("SRC-TEST", "Synthetic offline method", "https://fixture.invalid", "methodology", "methodology_guide", "open", "verified", 1, "MIT");
    db.query("INSERT INTO catalog_items(item_id,source_id,title,url,is_eval_holdout) VALUES(?,?,?,?,0)")
      .run("ITEM-TEST", "SRC-TEST", "Authorization comparison fixture", "https://fixture.invalid/method");
    db.query("INSERT INTO knowledge_extractions(extraction_id,item_id,source_id,vuln_class,root_cause,preconditions,discovery_method,verification_proof,false_positive_conditions,verified_by_human) VALUES(?,?,?,?,?,?,?,?,?,1)")
      .run("EXT-TEST", "ITEM-TEST", "SRC-TEST", "Authorization", "authorization root", "owned accounts", "compare owned objects", "protected witness", "public object");
    db.query("INSERT INTO omp_skills(skill_id,skill_slug,title,vuln_class,applicability_preconditions,discovery_and_test_steps_md,verification_evidence_spec,false_positive_guards,version_and_filter_constraints,supporting_extraction_ids_json,status) VALUES(?,?,?,?,?,?,?,?,?,?,?)")
      .run("SKILL-TEST", "synthetic-method", "Synthetic method", "Authorization", "owned pair", "compare owned objects", "protected witness", "public object", "synthetic fixture only", '["EXT-TEST"]', "reviewed");
    db.query("INSERT INTO sources_fts(source_id,name) VALUES(?,?)").run("SRC-TEST", "Synthetic authorization");
    db.query("INSERT INTO catalog_items_fts(item_id,source_id,title,url) VALUES(?,?,?,?)").run("ITEM-TEST", "SRC-TEST", "Authorization", "https://fixture.invalid/method");
    db.query("INSERT INTO extractions_fts(extraction_id,vuln_class,root_cause) VALUES(?,?,?)").run("EXT-TEST", "Authorization", "authorization root");
  } finally { db.close(); }
  config = parseConfig({ ...JSON.parse(readProject("harness/examples/owned-api.json")), knowledgeDb: database, skillIds: ["SKILL-TEST"],
    model: { id: "synthetic-offline-driver", baseUrl: "https://fixture.invalid/v1", maxRequests: 2, maxOutputTokens: 64, maxTotalTokens: 5000, timeoutSeconds: 1,
      pricing: { inputPerMillion: 0, outputPerMillion: 0 } } });
});
afterEach(() => {
  for (const dir of runs.splice(0)) rmSync(dir, { recursive: true, force: true });
  for (const id of experiments.splice(0)) rmSync(experimentDirectory(id), { recursive: true, force: true });
  rmSync(work, { recursive: true, force: true });
});

function plan(repetitions = 1) {
  const value = createExperimentPlan(config, repetitions);
  experiments.push(value.experimentId);
  return value;
}
async function synthetic(input: RunConfig, _resumeId?: string, context?: RunExecutionContext): Promise<Record<string, unknown>> {
  const store = new RunStore(input);
  runs.push(store.dir);
  try {
    bindRunExecution(store, context);
    store.event("synthetic_offline_coordinator_recording", { noModelOrHttpUsed: true });
    const ledger = new ModelLedger(store, input.model!);
    const attempt = ledger.reserve({ inputTokens: 50, outputTokens: 5, purpose: "synthetic-offline-test", model: input.model!.id });
    ledger.settle(attempt.id, { inputTokens: 25, outputTokens: 5 });
    return store.finish("completed");
  } finally { store.close(); }
}

test("comparison isolates skills, rotates order, and preserves identical actor/checker/budget controls", () => {
  const p = plan(3);
  expect(p.trials.map(trial => trial.profile)).toEqual(["baseline", "rag", "skill-rag", "rag", "skill-rag", "baseline", "skill-rag", "baseline", "rag"]);
  for (const profile of ["baseline", "rag", "skill-rag"] as const) {
    const arm = profileConfig(config, profile);
    expect(arm.skillIds).toEqual(profile === "skill-rag" ? ["SKILL-TEST"] : []);
    expect(arm.actors).toEqual(config.actors);
    expect(arm.cases).toEqual(config.cases);
    expect(arm.model).toEqual(config.model);
    expect(arm.rate).toEqual(config.rate);
  }
  expect(p.limits.trials).toBe(9);
  expect(p.limits.reservedTokens).toBe(45000);
  expect(p.targetState).toBe("not-reset-or-equivalence-verified");
});

test("all-arm preflight rejects missing, draft or empty skills before any execution", () => {
  expect(() => createExperimentPlan({ ...config, skillIds: [] })).toThrow();
  expect(() => createExperimentPlan({ ...config, skillIds: ["MISSING"] })).toThrow();
  const db = new Database(database, { readwrite: true });
  db.exec("UPDATE omp_skills SET status='draft'"); db.close();
  expect(() => createExperimentPlan(config)).toThrow();
});

test("comparison refuses side effects and unbounded repetitions before a trial", () => {
  expect(() => createExperimentPlan({ ...config, targets: config.targets.map(target => ({ ...target, methods: ["GET", "POST"] })) })).toThrow("read-only");
  for (const count of [0, 31, 1.5, NaN]) expect(() => createExperimentPlan(config, count)).toThrow();
});

test("planned offline reports do not turn unrun trials or unknown cost into zero", () => {
  const p = plan(); saveExperimentPlan(p);
  const report = experimentReport(p.experimentId) as any;
  expect(report.state).toBe("planned");
  expect(report.status).toBe("partial");
  expect(report.profiles.every((profile: any) => profile.pending === 1 && profile.usage.totalCostUsd === null)).toBe(true);
});

test("coordinator verifies real sealed recordings and labels an injected driver as synthetic", async () => {
  const p = plan();
  const observed: RunConfig[] = [];
  const report = await executeExperiment(p, async (arm, resumeId, context) => { observed.push(arm); return synthetic(arm, resumeId, context); }) as any;
  expect(report.status).toBe("completed");
  expect(report.executionSource).toBe("injected-host-test-driver");
  expect(observed.map(arm => arm.skillIds)).toEqual([[], [], ["SKILL-TEST"]]);
  expect(report.trials.every((trial: any) => trial.usableForComparison)).toBe(true);
  expect(report.profiles.every((profile: any) => profile.usage.totalCostUsd === 0 && profile.usage.observedInputTokens === 25)).toBe(true);
  expect(report.scientificClaim).toContain("no ground-truth");
});

test("a coordinator exception preserves finished trials and never blindly replays", async () => {
  const p = plan(); let calls = 0;
  const result = await executeExperiment(p, async (arm, resumeId, context) => { if (++calls === 2) throw new Error("synthetic startup interruption"); return synthetic(arm, resumeId, context); }) as any;
  expect(result.state).toBe("stopped");
  expect(result.trials.map((trial: any) => trial.state)).toEqual(["verified", "error", "pending"]);
  expect(result.profiles[0].usage.totalCostUsd).toBe(0);
  expect(result.profiles[1].usage.totalCostUsd).toBe(null);
  expect(result.profiles[2].usage.totalCostUsd).toBe(null);
  experimentReport(p.experimentId);
  expect(calls).toBe(2);
});

test("run identity is journaled before dispatch and survives an interrupted unsealed driver", async () => {
  const p = plan(); let recordedBeforeReturn = false;
  const result = await executeExperiment(p, async (arm, _resumeId, context) => {
    const store = new RunStore(arm); runs.push(store.dir);
    try {
      bindRunExecution(store, context);
      const progress = JSON.parse(readProject(join(experimentDirectory(p.experimentId), "results.json")));
      recordedBeforeReturn = progress.trials[0].runId === store.id && progress.trials[0].state === "running";
      throw new Error("synthetic interruption after run creation, before model/HTTP");
    } finally { store.close(); }
  }) as any;
  expect(recordedBeforeReturn).toBe(true);
  expect(result.trials[0].runId).toBeTruthy();
  expect(result.trials[0].usableForComparison).toBe(false);
  expect(result.profiles[0].usage.totalCostUsd).toBe(null);
});

test("a wrong-profile sealed run is unusable even when its driver claims success", async () => {
  const p = plan();
  const result = await executeExperiment(p, (arm, resumeId, context) => synthetic({ ...arm, profile: "rag" }, resumeId, context)) as any;
  expect(result.state).toBe("stopped");
  expect(result.trials[0].usableForComparison).toBe(false);
  expect(result.trials[0].issue).toContain("configuration/profile");
});

test("partial model reservations stay held and unknown prices never become zero cost", async () => {
  config.model = { ...config.model!, pricing: undefined };
  const p = plan();
  const result = await executeExperiment(p, async (arm, _resumeId, context) => {
    const store = new RunStore(arm); runs.push(store.dir);
    try {
      bindRunExecution(store, context);
      new ModelLedger(store, arm.model!).reserve({ inputTokens: 50, outputTokens: 5, purpose: "synthetic interrupted attempt", model: arm.model!.id });
      return store.finish("completed");
    } finally { store.close(); }
  }) as any;
  expect(result.status).toBe("partial");
  expect(result.profiles.every((profile: any) => profile.partial === 1 && profile.usage.heldReservationTokens === 55 && profile.usage.unresolvedModelAttempts === 1 && profile.usage.totalCostUsd === null)).toBe(true);
});

test("offline reports reverify event seals and reject duplicate or corrupt run references", async () => {
  const p = plan();
  const result = await executeExperiment(p, synthetic) as any;
  const db = new Database(join(ROOT, "harness/runs", result.trials[0].runId, "run.sqlite"), { readwrite: true });
  db.exec("DELETE FROM events WHERE seq=(SELECT MAX(seq) FROM events)"); db.close();
  const corrupted = experimentReport(p.experimentId) as any;
  expect(corrupted.trials[0].usableForComparison).toBe(false);
  expect(corrupted.profiles[0].usage.totalCostUsd).toBe(null);
  const path = join(experimentDirectory(p.experimentId), "results.json");
  const progress = JSON.parse(readFileSync(path, "utf8"));
  progress.trials[2].runId = progress.trials[1].runId; writeJson(path, progress);
  const duplicate = experimentReport(p.experimentId) as any;
  expect(duplicate.trials[2].issue).toContain("Duplicate run id");
});

test("same-config recordings cannot be reassigned to another experiment", async () => {
  const first = plan(); await executeExperiment(first, synthetic);
  const prior = JSON.parse(readProject(join(experimentDirectory(first.experimentId), "results.json")));
  const second = plan(); saveExperimentPlan(second);
  const next = JSON.parse(readProject(join(experimentDirectory(second.experimentId), "results.json")));
  next.state = "finished"; next.executionSource = prior.executionSource; next.trials = prior.trials;
  writeJson(join(experimentDirectory(second.experimentId), "results.json"), next);
  const result = experimentReport(second.experimentId) as any;
  expect(result.trials.every((trial: any) => !trial.usableForComparison && trial.issue.includes("not bound to this experiment"))).toBe(true);
});

test("resuming and resealing a referenced run invalidates its old trial observation", async () => {
  const p = plan(); const initial = await executeExperiment(p, synthetic) as any;
  const resumed = new RunStore(profileConfig(config, "baseline"), initial.trials[0].runId);
  try { resumed.finish("completed"); } finally { resumed.close(); }
  const result = experimentReport(p.experimentId) as any;
  expect(result.trials[0].usableForComparison).toBe(false);
  expect(result.trials[0].issue).toContain("seal changed");
});

test("logical knowledge fingerprint detects committed WAL content without main-file changes", () => {
  const db = new Database(database, { readwrite: true });
  try {
    db.exec("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint=0");
    const mainHash = sha256(readFileSync(database));
    const before = knowledgeDigest(database);
    db.exec("UPDATE knowledge_extractions SET root_cause='committed WAL revision'");
    expect(sha256(readFileSync(database))).toBe(mainHash);
    expect(knowledgeDigest(database)).not.toBe(before);
  } finally { db.close(); }
});

test("knowledge drift after a run stops the experiment with evidence retained", async () => {
  const p = plan(); let calls = 0;
  const result = await executeExperiment(p, async (arm, resumeId, context) => {
    calls++; const recording = await synthetic(arm, resumeId, context);
    const db = new Database(database, { readwrite: true });
    db.exec("UPDATE knowledge_extractions SET root_cause='changed during run'"); db.close();
    return recording;
  }) as any;
  expect(calls).toBe(1);
  expect(result.state).toBe("stopped");
  expect(result.trials[0].runId).toBeTruthy();
  expect(result.trials[0].usableForComparison).toBe(false);
  expect(result.trials[0].issue).toContain("complete matching local environment");
});

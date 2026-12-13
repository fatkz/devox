import { afterEach, beforeEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseConfig } from "../src/config";
import { bindRunExecution, type RunExecutionContext } from "../src/controller";
import { evaluateExperiments, summarizeLabeledOutcomes, type GroundTruthItem, type LabeledOutcome } from "../src/evaluation";
import { createExperimentPlan, executeExperiment, experimentDirectory, saveExperimentPlan } from "../src/experiment";
import { ModelLedger } from "../src/model-ledger";
import { newId, readProject, ROOT, sha256, writeJson } from "../src/paths";
import { RunStore } from "../src/store";
import type { RunConfig } from "../src/types";

/** Reducer cases are pure labelled arithmetic fixtures, NOT model measurements.
 * Integration uses actual SQLite/RunStore/experiment verification with explicitly
 * injected host drivers and tests that their scientific metrics stay withheld. */
let work: string, database: string, config: RunConfig;
const experimentIds: string[] = [], runDirs: string[] = [];
const V = `experiment_${"1".repeat(32)}`, F = `experiment_${"2".repeat(32)}`;
const labels: GroundTruthItem[] = [
  { caseId: "vuln-a", variant: "vulnerable", pairId: "pair-a", expectedVulnClass: "BOLA" },
  { caseId: "fixed-a", variant: "fixed", pairId: "pair-a", expectedVulnClass: "IDOR/BOLA" },
  { caseId: "vuln-b", variant: "vulnerable", pairId: "pair-b", expectedVulnClass: "BOPLA" },
  { caseId: "fixed-b", variant: "fixed", pairId: "pair-b", expectedVulnClass: "BOPLA" },
];
beforeEach(() => {
  work = join(ROOT, ".state/harness/tests", newId("evaluation")); mkdirSync(work, { recursive: true }); database = join(work, "knowledge.db");
  const db = new Database(database, { create: true });
  try {
    db.exec(readProject("deliverables/schema.sql"));
    db.exec(`INSERT INTO sources(source_id,name,main_url,source_type,content_class,access,verification_status,is_rag_eligible,license)
      VALUES('S','Synthetic evaluation method','https://fixture.invalid','methodology','methodology_guide','open','verified',1,'MIT');
      INSERT INTO catalog_items(item_id,source_id,title,url,is_eval_holdout) VALUES('I','S','Authorization','https://fixture.invalid/method',0);
      INSERT INTO knowledge_extractions(extraction_id,item_id,source_id,vuln_class,root_cause,preconditions,discovery_method,verification_proof,false_positive_conditions,verified_by_human)
      VALUES('E','I','S','Authorization','synthetic root','owned accounts','compare','effect','public control',1);
      INSERT INTO omp_skills(skill_id,skill_slug,title,vuln_class,applicability_preconditions,discovery_and_test_steps_md,verification_evidence_spec,false_positive_guards,supporting_extraction_ids_json,status)
      VALUES('K','eval-fixture','Synthetic method','Authorization','owned accounts','compare','effect','public control','["E"]','reviewed');`);
  } finally { db.close(); }
  config = parseConfig({ ...JSON.parse(readProject("harness/examples/owned-api.json")), programId: newId("eval_program"), knowledgeDb: database, skillIds: ["K"],
    model: { id: "synthetic-offline-evaluation", baseUrl: "https://fixture.invalid/v1", maxRequests: 2, maxOutputTokens: 64, maxTotalTokens: 5000, timeoutSeconds: 1,
      pricing: { inputPerMillion: 0, outputPerMillion: 0 } } });
});
afterEach(() => {
  for (const dir of runDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  for (const id of experimentIds.splice(0)) rmSync(experimentDirectory(id), { recursive: true, force: true });
  rmSync(work, { recursive: true, force: true });
});
function outcome(caseId: string, result: LabeledOutcome["result"], repetition = 1): LabeledOutcome {
  const label = labels.find(item => item.caseId === caseId)!;
  return { ...label, experimentId: label.variant === "vulnerable" ? V : F, trialIndex: repetition === 1 ? 0 : 5, repetition, profile: "baseline", groupId: "group-a", result, reason: null };
}
function manifest(items = labels, experiments: { experimentId: string; variant: "vulnerable" | "fixed"; groupId?: string }[] = []): string {
  const path = join(work, `${newId("manifest")}.json`); writeJson(path, { schemaVersion: 1, datasetId: "synthetic-evaluation-dataset", items, experiments }); return path;
}
function plan() { const value = createExperimentPlan(config); experimentIds.push(value.experimentId); return value; }
async function synthetic(input: RunConfig, _resume?: string, context?: RunExecutionContext): Promise<Record<string, unknown>> {
  const store = new RunStore(input); runDirs.push(store.dir);
  try {
    bindRunExecution(store, context); store.event("synthetic_offline_evaluation_recording", { noHttpOrModelUsed: true });
    const ledger = new ModelLedger(store, input.model!), attempt = ledger.reserve({ inputTokens: 30, outputTokens: 5, purpose: "synthetic arithmetic fixture, no model", model: input.model!.id });
    ledger.settle(attempt.id, { inputTokens: 20, outputTokens: 5 }); return store.finish();
  } finally { store.close(); }
}

test("pure labelled reducer separates TP/FP/FN/TN without claiming model attestation", () => {
  const reduced = summarizeLabeledOutcomes(labels, [outcome("vuln-a", "confirmed"), outcome("fixed-a", "ruled_out"), outcome("vuln-b", "ruled_out"), outcome("fixed-b", "confirmed")]);
  expect(reduced.basis).toContain("no-model-attestation");
  expect(reduced.profiles[0].confusion).toMatchObject({ truePositives: 1, falsePositives: 1, falseNegatives: 1, trueNegatives: 1, precision: 0.5, recall: 0.5, falsePositiveRate: 0.5 });
  expect(reduced.profiles[0].pairedCoverage.completelyMeasuredRepetitionPairs).toBe(2);
  expect(reduced.profiles[1].confusion).toBeNull();
});
test("repetitions are observations rather than unique vulnerabilities and incomplete rates stay conditional", () => {
  const rows = [outcome("vuln-a", "confirmed"), outcome("fixed-a", "ruled_out"), outcome("vuln-b", "ruled_out"), outcome("fixed-b", "confirmed"),
    outcome("vuln-a", "confirmed", 2), outcome("fixed-a", "ruled_out", 2), outcome("vuln-b", "unresolved", 2), outcome("fixed-b", "unmeasured", 2)];
  const profile = summarizeLabeledOutcomes(labels, rows).profiles[0];
  expect(profile.measuredObservations).toBe(6); expect(profile.uniqueGroundTruthCaseKeysMeasured).toHaveLength(4);
  expect(profile.unresolved).toBe(1); expect(profile.unmeasured).toBe(1);
  expect(profile.confusion.recall).toBeNull(); expect(profile.confusion.falsePositiveRate).toBeNull();
  expect(profile.confusion.resolvedSubsetRates.conditionalRecall).toBeCloseTo(2 / 3);
  expect(profile.pairedCoverage).toMatchObject({ observedRepetitionSlots: 4, completelyMeasuredRepetitionPairs: 3, incompleteOrUnmeasuredRepetitionSlots: 1 });
});
test("unknown and unrun outcomes never become negatives", () => {
  const result = summarizeLabeledOutcomes(labels, [outcome("vuln-a", "unresolved"), outcome("fixed-a", "unmeasured"), outcome("vuln-b", "withheld")]);
  expect(result.profiles[0].confusion).toBeNull(); expect(result.profiles[0].coverage.resolvedFraction).toBe(0);
});
test("omitting a labelled variant or case cannot create unconditional full-dataset recall", () => {
  const profile = summarizeLabeledOutcomes(labels, [outcome("vuln-a", "confirmed")]).profiles[0];
  expect(profile.confusion.truePositives).toBe(1); expect(profile.confusion.recall).toBeNull();
  expect(profile.coverage.fullyResolved).toBe(false); expect(profile.coverage.neverMeasuredGroundTruthCaseKeys).toHaveLength(3);
});
test("the reducer refuses duplicate observations and unlabelled or mismatched case identities", () => {
  const row = outcome("vuln-a", "confirmed");
  expect(() => summarizeLabeledOutcomes(labels, [row, row])).toThrow("Duplicate");
  expect(() => summarizeLabeledOutcomes(labels, [{ ...row, pairId: "wrong" }])).toThrow();
  expect(() => summarizeLabeledOutcomes(labels, [{ ...row, caseId: "unlabelled" }])).toThrow();
});
test("empty experiment selection remains unmeasured and does not load labels into model or knowledge", () => {
  const path = manifest(), result = evaluateExperiments({ manifestPath: path, experimentIds: [] });
  expect(result.mode).toBe("unmeasured-or-unresolved"); expect(result.measuredCaseObservations).toBe(0);
  expect(result.profiles.every((profile: any) => profile.confusion === null)).toBe(true);
  expect(result.modelContextLoaded).toBe(false); expect(result.knowledgeWrites).toBe(0); expect(result.manifest.sha256).toBe(sha256(readProject(path)));
});
test("manifest canonical IDs, duplicate labels/pairs and ambiguous assignments fail closed", () => {
  for (const items of [[...labels, labels[0]], [{ ...labels[0], caseId: " spaced " }], [{ ...labels[0], caseId: "ｃａｓｅ" }], [{ ...labels[0], variant: "unknown" }],
    [labels[0], { ...labels[0], caseId: "another-vulnerable" }], [labels[0], { ...labels[1], expectedVulnClass: "BFLA" }]]) {
    expect(() => evaluateExperiments({ manifestPath: manifest(items as GroundTruthItem[]), experimentIds: [] })).toThrow();
  }
  const path = manifest(labels, [{ experimentId: V, variant: "vulnerable" }, { experimentId: F, variant: "vulnerable" }]);
  expect(() => evaluateExperiments({ manifestPath: path, experimentIds: [] })).toThrow("ambiguous");
  expect(() => evaluateExperiments({ manifestPath: manifest(), experimentIds: [V] })).toThrow("not assigned");
});
test("manifest size/path/version bounds protect evaluation-only separation", () => {
  for (const path of ["research/corpus/evaluation-labels.json", "harness/skills/evaluation-labels.json", "deliverables/evaluation-labels.json", "/private/tmp/outside-evaluation.json"]) {
    expect(() => evaluateExperiments({ manifestPath: path, experimentIds: [] })).toThrow();
  }
  const big = join(work, "oversized.json"); writeFileSync(big, " ".repeat(1024 * 1024 + 1));
  expect(() => evaluateExperiments({ manifestPath: big, experimentIds: [] })).toThrow("1MiB");
  const unsupported = join(work, "unsupported.json"); writeJson(unsupported, { schemaVersion: 2, datasetId: "test", items: labels, experiments: [] });
  expect(() => evaluateExperiments({ manifestPath: unsupported, experimentIds: [] })).toThrow();
});
test("real planned experiment reports retain unrun labels and unknown usage without scientific scores", () => {
  const p = plan(); saveExperimentPlan(p);
  const result = evaluateExperiments({ manifestPath: manifest(labels, [{ experimentId: p.experimentId, variant: "vulnerable" }]), experimentIds: [p.experimentId] });
  expect(result.measuredCaseObservations).toBe(0); expect(result.protocolOnly).toBe(false);
  expect(result.profiles.every((profile: any) => profile.unmeasured === 2 && profile.confusion === null)).toBe(true);
  expect(result.experiments[0].profiles.every((profile: any) => profile.usage.totalCostUsd === null)).toBe(true);
});
test("real sealed synthetic drivers are protocol-only and cannot manufacture LLM success", async () => {
  const p = plan(); await executeExperiment(p, synthetic);
  const result = evaluateExperiments({ manifestPath: manifest(labels, [{ experimentId: p.experimentId, variant: "vulnerable" }]), experimentIds: [p.experimentId] });
  expect(result.protocolOnly).toBe(true); expect(result.mode).toBe("protocol-only-metrics-withheld");
  expect(result.measuredCaseObservations).toBe(0); expect(result.profiles.every((profile: any) => profile.confusion === null)).toBe(true);
  expect(result.experiments[0].executionSource).toBe("injected-host-test-driver");
});
test("changing only the coordinator source label cannot turn a synthetic run into model evidence", async () => {
  const p = plan(); await executeExperiment(p, synthetic);
  const path = join(experimentDirectory(p.experimentId), "results.json"), progress = JSON.parse(readProject(path)); progress.executionSource = "configured-model"; writeJson(path, progress);
  const result = evaluateExperiments({ manifestPath: manifest(labels, [{ experimentId: p.experimentId, variant: "vulnerable" }]), experimentIds: [p.experimentId] });
  expect(result.measuredCaseObservations).toBe(0); expect(result.profiles.every((profile: any) => profile.confusion === null)).toBe(true);
}, 30000);
test("interrupted protocol experiments keep pending cases unmeasured instead of false negatives", async () => {
  const p = plan(); let calls = 0;
  await executeExperiment(p, async (input, resume, context) => { if (++calls === 2) throw new Error("synthetic startup interruption"); return synthetic(input, resume, context); });
  const result = evaluateExperiments({ manifestPath: manifest(labels, [{ experimentId: p.experimentId, variant: "vulnerable" }]), experimentIds: [p.experimentId] });
  expect(result.profiles[2].unmeasured).toBe(2); expect(result.profiles[2].confusion).toBeNull();
  expect(result.experiments[0].profiles[2].usage.totalCostUsd).toBeNull();
});
test("an exact evaluation manifest admitted as method extraction refuses measurement, while holdout stays excluded", async () => {
  const p = plan(); await executeExperiment(p, synthetic);
  const path = manifest(labels, [{ experimentId: p.experimentId, variant: "vulnerable" }]);
  const db = new Database(database, { readwrite: true });
  try {
    db.query("INSERT INTO raw_documents(doc_id,item_id,source_id,url,canonical_sha256,raw_content,license_snapshot,redistribution_allowed) VALUES(?,?,?,?,?,?,?,1)")
      .run("D", "I", "S", "https://fixture.invalid/method", sha256(readProject(path)), readProject(path), "MIT");
    db.exec("UPDATE knowledge_extractions SET doc_id='D' WHERE extraction_id='E'");
    expect(() => evaluateExperiments({ manifestPath: path, experimentIds: [p.experimentId] })).toThrow("holdout violated");
    db.exec("UPDATE catalog_items SET is_eval_holdout=1 WHERE item_id='I'");
    const quarantined = evaluateExperiments({ manifestPath: path, experimentIds: [p.experimentId] });
    expect(quarantined.holdout.exactContentChecks[0].exactManifestMatches).toBe(1); expect(quarantined.holdout.exactContentChecks[0].admittedMatches).toBe(0);
  } finally { db.close(); }
}, 30000);

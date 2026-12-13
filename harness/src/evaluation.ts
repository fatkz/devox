import { Database } from "bun:sqlite";
import { constants, closeSync, fstatSync, openSync, readSync } from "node:fs";
import { relative } from "node:path";
import { experimentReport } from "./experiment";
import { assertKnowledgeAdmission, KnowledgeError } from "./knowledge";
import { inside, ROOT, sha256 } from "./paths";
import { canonical } from "./skill-review";
import { classifyVulnerability, sameVulnerabilityClass } from "./taxonomy";
import type { Profile } from "./types";
import { guardH1ReferenceHoldout } from "./h1-holdout";

export type EvaluationVariant = "vulnerable" | "fixed";
export interface GroundTruthItem { caseId: string; variant: EvaluationVariant; pairId: string; expectedVulnClass?: string }
interface Assignment { experimentId: string; variant: EvaluationVariant; groupId: string }
interface EvaluationManifest { schemaVersion: 1; datasetId: string; items: GroundTruthItem[]; experiments: Assignment[] }
export interface EvaluationInput { manifestPath: string; experimentIds: string[] }
export interface LabeledOutcome {
  experimentId: string;
  trialIndex: number;
  repetition: number;
  profile: Profile;
  groupId: string;
  caseId: string;
  pairId: string;
  variant: EvaluationVariant;
  result: "confirmed" | "ruled_out" | "unresolved" | "unmeasured" | "withheld";
  reason: string | null;
}
const PROFILES: Profile[] = ["baseline", "rag", "skill-rag"];
const MAX_BYTES = 1024 * 1024;
const MAX_OUTCOMES = 100000;
const MAX_DETAIL_ROWS = 5000;
function object(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error(`${label} must be an object`);
  return value as Record<string, unknown>;
}
function fields(value: Record<string, unknown>, allowed: string[], required: string[], label: string): void {
  if (Object.keys(value).some(key => !allowed.includes(key)) || required.some(key => !Object.hasOwn(value, key))) throw new Error(`${label} has missing or unsupported fields`);
}
function identifier(value: unknown, label: string): string {
  if (typeof value !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value) || value !== value.normalize("NFKC")) throw new Error(`${label} must be a canonical bounded identifier`);
  return value;
}
function variant(value: unknown): EvaluationVariant {
  if (value !== "vulnerable" && value !== "fixed") throw new Error("Ground-truth variant must be vulnerable or fixed");
  return value;
}
function experimentId(value: unknown): string {
  if (typeof value !== "string" || !/^experiment_[a-f0-9]{32}$/.test(value)) throw new Error("Invalid evaluation experiment id");
  return value;
}
function loadManifest(path: string): { manifest: EvaluationManifest; rawDigest: string; contentDigest: string; digest: string; bytes: number; path: string } {
  const full = inside(path), local = relative(ROOT, full);
  if (["research/corpus", "harness/skills", "deliverables"].some(prefix => local === prefix || local.startsWith(`${prefix}/`))) throw new Error("Evaluation labels must stay outside active knowledge/corpus/skill/database directories");
  const fd = openSync(full, constants.O_RDONLY | constants.O_NOFOLLOW);
  let raw: Buffer;
  try {
    if (!fstatSync(fd).isFile() || fstatSync(fd).size > MAX_BYTES) throw new Error("Evaluation manifest must be a regular project-local JSON file of at most1MiB");
    const buffer = Buffer.alloc(MAX_BYTES + 1); let bytes = 0;
    while (bytes < buffer.length) { const count = readSync(fd, buffer, bytes, buffer.length - bytes, null); if (!count) break; bytes += count; }
    if (bytes > MAX_BYTES) throw new Error("Evaluation manifest exceeds1MiB");
    raw = Buffer.from(buffer.subarray(0, bytes));
  } finally { closeSync(fd); }
  const row = object(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw)), "Evaluation manifest");
  let nodes = 0;
  const bounded = (value: unknown, depth: number): void => {
    if (++nodes > 32768 || depth > 24) throw new Error("Evaluation manifest exceeds node/depth bound");
    if (Array.isArray(value)) for (const entry of value) bounded(entry, depth + 1);
    else if (value && typeof value === "object") for (const entry of Object.values(value)) bounded(entry, depth + 1);
  };
  bounded(row, 0); fields(row, ["schemaVersion", "datasetId", "items", "experiments"], ["schemaVersion", "datasetId", "items", "experiments"], "Evaluation manifest");
  if (row.schemaVersion !== 1 || !Array.isArray(row.items) || !row.items.length || row.items.length > 2048 || !Array.isArray(row.experiments) || row.experiments.length > 128) throw new Error("Unsupported or unbounded evaluation manifest");
  const keys = new Set<string>(), pairs = new Map<string, GroundTruthItem[]>();
  const items = row.items.map(value => {
    const item = object(value, "Ground-truth item"); fields(item, ["caseId", "variant", "pairId", "expectedVulnClass"], ["caseId", "variant", "pairId"], "Ground-truth item");
    const result: GroundTruthItem = { caseId: identifier(item.caseId, "caseId"), variant: variant(item.variant), pairId: identifier(item.pairId, "pairId") };
    if (item.expectedVulnClass !== undefined) { classifyVulnerability(item.expectedVulnClass as string); result.expectedVulnClass = item.expectedVulnClass as string; }
    const key = `${result.variant}:${result.caseId}`;
    if (keys.has(key)) throw new Error("Duplicate ground-truth caseId/variant"); keys.add(key);
    const group = pairs.get(result.pairId) ?? [];
    if (group.some(item => item.variant === result.variant)) throw new Error("pairId must identify at most one case per variant");
    if (result.expectedVulnClass && group.some(item => item.expectedVulnClass && !sameVulnerabilityClass(item.expectedVulnClass, result.expectedVulnClass!))) throw new Error("Paired ground-truth expected vulnerability classes disagree");
    group.push(result); pairs.set(result.pairId, group); return result;
  });
  const ids = new Set<string>(), slots = new Set<string>();
  const experiments = row.experiments.map(value => {
    const assignment = object(value, "Evaluation assignment"); fields(assignment, ["experimentId", "variant", "groupId"], ["experimentId", "variant"], "Evaluation assignment");
    const result: Assignment = { experimentId: experimentId(assignment.experimentId), variant: variant(assignment.variant), groupId: identifier(assignment.groupId ?? "default", "groupId") };
    if (ids.has(result.experimentId) || slots.has(`${result.groupId}:${result.variant}`)) throw new Error("Duplicate experiment assignment or ambiguous group/variant");
    ids.add(result.experimentId); slots.add(`${result.groupId}:${result.variant}`); return result;
  });
  const manifest: EvaluationManifest = { schemaVersion: 1, datasetId: identifier(row.datasetId, "datasetId"), items, experiments };
  return { manifest, rawDigest: sha256(raw), contentDigest: sha256(canonical(row)), digest: sha256(canonical(manifest)), bytes: raw.length, path: local };
}

/** Pure arithmetic only. This helper never attests that an LLM or HTTP ran. */
export function summarizeLabeledOutcomes(items: readonly GroundTruthItem[], outcomes: readonly LabeledOutcome[]): Record<string, any> {
  if (!items.length || items.length > 2048) throw new Error("Reducer requires a bounded nonempty labelled dataset");
  for (const item of items) { identifier(item.caseId, "caseId"); identifier(item.pairId, "pairId"); variant(item.variant); }
  if (outcomes.length > MAX_OUTCOMES) throw new Error("Evaluation exceeds100000 case observations");
  const labels = new Map(items.map(item => [`${item.variant}:${item.caseId}`, item]));
  if (labels.size !== items.length) throw new Error("Duplicate reducer ground-truth labels");
  const seen = new Set<string>();
  for (const outcome of outcomes) {
    const item = labels.get(`${outcome.variant}:${outcome.caseId}`);
    if (!item || item.pairId !== outcome.pairId || !PROFILES.includes(outcome.profile) || !["confirmed", "ruled_out", "unresolved", "unmeasured", "withheld"].includes(outcome.result) || !Number.isSafeInteger(outcome.trialIndex) || outcome.trialIndex < 0 || !Number.isSafeInteger(outcome.repetition) || outcome.repetition < 1 || outcome.repetition > 30) throw new Error("Malformed or unlabelled case observation");
    identifier(outcome.groupId, "groupId"); experimentId(outcome.experimentId);
    const key = `${outcome.experimentId}:${outcome.trialIndex}:${outcome.variant}:${outcome.caseId}`;
    if (seen.has(key)) throw new Error("Duplicate repeated-case observation"); seen.add(key);
  }
  const pairLabels = new Map<string, Set<EvaluationVariant>>();
  for (const item of items) { const values = pairLabels.get(item.pairId) ?? new Set(); values.add(item.variant); pairLabels.set(item.pairId, values); }
  const pairIds = [...pairLabels].filter(([, values]) => values.size === 2).map(([id]) => id);
  const profiles = PROFILES.map(profile => {
    const rows = outcomes.filter(outcome => outcome.profile === profile), measured = rows.filter(row => row.result === "confirmed" || row.result === "ruled_out");
    let truePositives = 0, falsePositives = 0, falseNegatives = 0, trueNegatives = 0;
    for (const row of measured) {
      if (row.variant === "vulnerable") row.result === "confirmed" ? truePositives++ : falseNegatives++;
      else row.result === "confirmed" ? falsePositives++ : trueNegatives++;
    }
    const slots = new Map<string, { vulnerable?: LabeledOutcome; fixed?: LabeledOutcome }>();
    for (const row of rows.filter(row => pairIds.includes(row.pairId))) {
      const key = canonical({ group: row.groupId, pair: row.pairId, repetition: row.repetition });
      const slot = slots.get(key) ?? {};
      if (slot[row.variant]) throw new Error("Ambiguous vulnerable/fixed repetition pair");
      slot[row.variant] = row; slots.set(key, slot);
    }
    const resolved = (row: LabeledOutcome | undefined): boolean => row?.result === "confirmed" || row?.result === "ruled_out";
    const completePairs = [...slots.values()].filter(slot => resolved(slot.vulnerable) && resolved(slot.fixed)).length;
    const measuredKeys = new Set(measured.map(row => `${row.variant}:${row.caseId}`));
    const neverMeasured = [...labels.keys()].filter(key => !measuredKeys.has(key)).sort();
    const complete = rows.length > 0 && measured.length === rows.length && neverMeasured.length === 0;
    const confusion = measured.length ? { truePositives, falsePositives, falseNegatives, trueNegatives,
      precision: truePositives + falsePositives ? truePositives / (truePositives + falsePositives) : null,
      recall: complete && truePositives + falseNegatives ? truePositives / (truePositives + falseNegatives) : null,
      falsePositiveRate: complete && falsePositives + trueNegatives ? falsePositives / (falsePositives + trueNegatives) : null,
      falseNegativeRate: complete && truePositives + falseNegatives ? falseNegatives / (truePositives + falseNegatives) : null,
      resolvedSubsetRates: { conditionalRecall: truePositives + falseNegatives ? truePositives / (truePositives + falseNegatives) : null,
        conditionalFalsePositiveRate: falsePositives + trueNegatives ? falsePositives / (falsePositives + trueNegatives) : null,
        basis: "resolved-subset-only; not-unconditional-coverage-or-recall" } } : null;
    return { profile, observations: rows.length, measuredObservations: measured.length, unresolved: rows.filter(row => row.result === "unresolved").length,
      unmeasured: rows.filter(row => row.result === "unmeasured").length, withheldProtocolObservations: rows.filter(row => row.result === "withheld").length,
      uniqueGroundTruthCaseKeysMeasured: [...measuredKeys].sort(), confusion,
      coverage: { scheduledCaseObservations: rows.length, resolvedCaseObservations: measured.length, declaredGroundTruthCaseKeys: labels.size, neverMeasuredGroundTruthCaseKeys: neverMeasured,
        fullyResolved: complete, resolvedFraction: rows.length ? measured.length / rows.length : null, scope: "selected-experiment-trials-and-declared-ground-truth-label-keys" },
      pairedCoverage: { completeGroundTruthPairs: pairIds.length, observedRepetitionSlots: slots.size, completelyMeasuredRepetitionPairs: completePairs,
        incompleteOrUnmeasuredRepetitionSlots: slots.size - completePairs } };
  });
  return { basis: "data-only-ground-truth-reducer-no-model-attestation", profiles, unpairedGroundTruthPairIds: [...pairLabels].filter(([, values]) => values.size !== 2).map(([id]) => id).sort() };
}

function guardKnowledge(database: string, digests: string[]): { databasePathDigest: string; exactManifestMatches: number; admittedMatches: number } {
  const db = new Database(inside(database), { readonly: true });
  try {
    db.exec("PRAGMA query_only=ON; BEGIN");
    const rows = db.query(`SELECT d.doc_id,e.extraction_id FROM raw_documents d LEFT JOIN knowledge_extractions e ON e.doc_id=d.doc_id WHERE d.canonical_sha256 IN (${digests.map(() => "?").join(",")})`).all(...digests) as { doc_id: string; extraction_id: string | null }[];
    let admittedMatches = 0;
    for (const row of rows) if (row.extraction_id) {
      try { assertKnowledgeAdmission(db, [], [row.extraction_id]); admittedMatches++; }
      catch (error) { if (!(error instanceof KnowledgeError)) throw error; /* policy refusal means not served */ }
    }
    if (admittedMatches) throw new Error("Evaluation manifest content is admitted to RAG/skill extraction; evaluation-only holdout violated");
    return { databasePathDigest: sha256(inside(database)), exactManifestMatches: new Set(rows.map(row => row.doc_id)).size, admittedMatches };
  } finally { try { db.exec("ROLLBACK"); } finally { db.close(); } }
}

/** Evaluation labels never enter agent config, RAG, model context or publication. */
export function evaluateExperiments(input: EvaluationInput): Record<string, any> {
  if (!input || !Array.isArray(input.experimentIds) || input.experimentIds.length > 32 || new Set(input.experimentIds).size !== input.experimentIds.length) throw new Error("Evaluation requires at most32 distinct selected experiment IDs");
  input.experimentIds.forEach(experimentId);
  const loaded = loadManifest(input.manifestPath), manifest = loaded.manifest;
  const assignments = input.experimentIds.map(id => {
    const assignment = manifest.experiments.find(assignment => assignment.experimentId === id);
    if (!assignment) throw new Error("Selected experiment is not assigned a ground-truth variant/group");
    return assignment;
  });
  const outcomes: LabeledOutcome[] = [], experiments: Record<string, any>[] = [], knowledgeGuards = new Map<string, ReturnType<typeof guardKnowledge>>();
  const referenceGuards = new Map<string, ReturnType<typeof guardH1ReferenceHoldout>>();
  const evidenceSources = new Set<string>();
  const comparability: string[] = [];
  let firstModel: string | undefined, firstEnvironment: string | undefined;
  for (const assignment of assignments) {
    const report = experimentReport(assignment.experimentId) as Record<string, any>;
    if (report.experimentId !== assignment.experimentId || !report.evaluationContext || typeof report.evaluationContext.knowledgeDb !== "string" || typeof report.evaluationContext.modelAndBudgetDigest !== "string") throw new Error("Experiment report lacks its bound evaluation context");
    const database = report.evaluationContext.knowledgeDb;
    if (!knowledgeGuards.has(database)) knowledgeGuards.set(database, guardKnowledge(database, [loaded.rawDigest, loaded.contentDigest, loaded.digest]));
    if (report.evaluationContext.hackerone) {
      const fingerprint = report.evaluationContext.hackeroneFingerprint;
      if (typeof fingerprint !== "string") throw new Error("HackerOne evaluation is missing its frozen reference corpus fingerprint");
      const guardKey = canonical({ config: report.evaluationContext.hackerone, fingerprint });
      if (!referenceGuards.has(guardKey)) referenceGuards.set(guardKey, guardH1ReferenceHoldout({ config: report.evaluationContext.hackerone, expectedFingerprint: fingerprint,
        manifestPath: loaded.path, digests: [loaded.rawDigest, loaded.contentDigest, loaded.digest] }));
    }
    const modelControl = report.evaluationContext.modelAndBudgetDigest;
    const environment = canonical(report.environment);
    if (firstModel !== undefined && firstModel !== modelControl) comparability.push("model-or-resource-controls-differ");
    if (firstEnvironment !== undefined && firstEnvironment !== environment) comparability.push("local-backend-knowledge-or-method-inputs-differ");
    firstModel ??= modelControl; firstEnvironment ??= environment;
    evidenceSources.add(report.executionSource);
    const labels = manifest.items.filter(item => item.variant === assignment.variant);
    if (outcomes.length + labels.length * report.trials.length > MAX_OUTCOMES) throw new Error("Evaluation exceeds100000 repeated case observations");
    if (!Array.isArray(report.declaredCases)) throw new Error("Experiment report lacks its bound checker case declarations");
    const definitions = new Map((report.declaredCases as { caseId: string; vulnClass: string }[]).map(test => [test.caseId, test.vulnClass]));
    for (const trial of report.trials) for (const item of labels) {
      let result: LabeledOutcome["result"], reason: string | null = null;
      const state = trial.caseStates.find((test: { id: string }) => test.id === item.caseId)?.state;
      if (report.executionSource === "not-started" || trial.state === "pending") { result = "unmeasured"; reason = "trial-was-not-executed"; }
      else if (report.executionSource === "injected-host-test-driver") { result = "withheld"; reason = "synthetic-or-protocol-driver-is-not-model-evidence"; }
      else if (report.executionSource !== "configured-model" || trial.sealedExecutionSource !== "configured-model") { result = "withheld"; reason = "configured-model-source-is-not-sealed-or-disagrees"; }
      else if (trial.usableForComparison !== true || trial.outcome !== "completed") { result = "unresolved"; reason = "trial-is-not-completed-and-usable"; }
      else if (!trial.modelUsage || trial.modelUsage.admittedAttempts < 1) { result = "withheld"; reason = "no-attested-model-attempt"; }
      else if (!definitions.has(item.caseId)) { result = "unresolved"; reason = "ground-truth-case-is-not-declared-by-this-experiment"; }
      else if (item.expectedVulnClass && !sameVulnerabilityClass(item.expectedVulnClass, definitions.get(item.caseId)!)) { result = "unresolved"; reason = "ground-truth-and-checker-vulnerability-classes-differ"; }
      else if (state === "confirmed" && trial.acceptedCaseIds.includes(item.caseId)) result = "confirmed";
      else if (state === "ruled_out" && !trial.acceptedCaseIds.includes(item.caseId)) result = "ruled_out";
      else { result = "unresolved"; reason = "case-has-no-supported-terminal-sealed-verdict"; }
      outcomes.push({ experimentId: assignment.experimentId, trialIndex: trial.index, repetition: trial.repetition, profile: trial.profile, groupId: assignment.groupId,
        caseId: item.caseId, pairId: item.pairId, variant: item.variant, result, reason });
    }
    experiments.push({ experimentId: assignment.experimentId, variant: assignment.variant, groupId: assignment.groupId, planDigest: report.planDigest, executionSource: report.executionSource,
      state: report.state, status: report.status, repetitions: report.repetitions, targetState: report.targetState,
      profiles: report.profiles.map((profile: Record<string, any>) => ({ profile: profile.profile, scheduled: profile.scheduled, usage: profile.usage, recordedDurationMs: profile.recordedDurationMs })) });
  }
  const reduced = summarizeLabeledOutcomes(manifest.items, outcomes);
  const measured = outcomes.filter(row => row.result === "confirmed" || row.result === "ruled_out").length;
  const protocolOnly = evidenceSources.size > 0 && [...evidenceSources].every(source => source === "injected-host-test-driver" || source === "not-started") && evidenceSources.has("injected-host-test-driver");
  return { schemaVersion: 1, kind: "evaluation-only-ground-truth-experiment-report", datasetId: manifest.datasetId,
    manifest: { path: loaded.path, sha256: loaded.rawDigest, contentCanonicalSha256: loaded.contentDigest, normalizedSha256: loaded.digest, bytes: loaded.bytes }, evaluationOnly: true, modelOrTargetCalls: 0, modelContextLoaded: false, knowledgeWrites: 0,
    mode: protocolOnly ? "protocol-only-metrics-withheld" : measured ? "configured-model-sealed-case-observations" : "unmeasured-or-unresolved", protocolOnly,
    measuredCaseObservations: measured, profiles: reduced.profiles, unpairedGroundTruthPairIds: reduced.unpairedGroundTruthPairIds,
    experiments, observations: outcomes.slice(0, MAX_DETAIL_ROWS), payload: { observationRows: outcomes.length, omittedObservationRows: Math.max(0, outcomes.length - MAX_DETAIL_ROWS) },
    comparability: { localControlsAndInputsMatch: assignments.length >= 2 && comparability.length === 0, issues: [...new Set(comparability)], remoteModelRevisionVerified: false, targetResetAndDatasetGroundTruthIndependentlyVerified: false },
    holdout: { manifestOutsideActiveKnowledgeDirectories: true, exactContentChecks: [...knowledgeGuards.values()], privateReferenceChecks: [...referenceGuards.values()], scope: "raw-or-normalized-manifest-hash-extraction-and-reference-admission-only; not-exhaustive-semantic-benchmark-deduplication" },
    scientificClaim: "Descriptive confusion counts only for declared ground-truth cases in completed usable configured-model trials; repetitions are observations, not unique vulnerabilities or established method benefit.",
    limitations: ["Ground-truth labels and experiment-to-variant/group assignments are operator declarations, never loaded into model context, configuration, RAG or publication by this evaluator.",
      "Injected host drivers are protocol tests. Their confusion metrics are withheld, even when synthetic ledger rows or case verdicts exist.",
      "Unrun, partial, failed, unsealed, wrong-class and unresolved cases are separate; none is counted as a true negative or false negative.",
      "Unconditional recall/false-positive/false-negative rates are withheld whenever scheduled labelled observations remain unknown; resolved-subset rates are explicitly conditional and can be selection-biased.",
      "Repeated case observations and unique labelled case keys are separate. Pair coverage joins only declared vulnerable/fixed labels in the same group/profile/repetition.",
      "Observed token counts and configured-price costs retain experiment certainty. Unknown or missing usage/cost is not zero; these are not independently verified provider invoices.",
      "One repetition, local input equality or a matching remote model alias does not establish statistical method benefit, independent samples, target reset or actual model weight revision.",
      "The exact-content holdout guard is not proof against semantic paraphrases or a privileged local writer altering both records and manifests."] };
}

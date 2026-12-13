import { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { readdirSync } from "node:fs";
import { parseConfig } from "./config";
import { executeResearch, type RunExecutionContext } from "./controller";
import { KnowledgeCatalog } from "./knowledge";
import { directory, inside, newId, readProject, sha256, writeExclusive, writeJson } from "./paths";
import { verifyRun, runDirectory } from "./report";
import { canonical } from "./skill-review";
import { isNativeCodexModel, type ConversationRunBinding, type Profile, type RunConfig } from "./types";
import { targetStateRequestMinimum, type TargetStateRecord } from "./target-state";
import { workflowRequests, workflowHasMutations } from "./workflow";
import { labResetRequestMinimum } from "./lab-reset";
import { buildApiContext } from "./api-context";
import { h1ReferenceFingerprint } from "./h1-runtime";
import { privateH1MethodEnvironment } from "./h1-private-environment";

const PROFILES: Profile[] = ["baseline", "rag", "skill-rag"];
function backendFiles(): string[] { return ["package.json", "bun.lock", ...readdirSync(inside("harness/src")).filter(file => file.endsWith(".ts")).sort().map(file => `src/${file}`)]; }
const KNOWLEDGE_TABLES = ["sources", "catalog_items", "raw_documents", "knowledge_extractions", "omp_skills", "eval_contamination_rules", "sources_fts", "catalog_items_fts", "extractions_fts"];

interface Environment { backendDigest: string; knowledgeDigest: string; skillContextDigest: string; apiContextDigest?: string; hackeroneDigest?: string; privateMethodContextDigest?: string; skillContextBasis?: "private-selected-methods-lazy-reference" | "shared-reviewed-prefill-and-private-selected-methods" }
interface TrialSpec { index: number; repetition: number; profile: Profile; configDigest: string }
interface TrialState { index: number; state: "pending" | "running" | "verified" | "error"; runId?: string; runSealDigest?: string; targetStateBefore?: string; startedAt?: string; finishedAt?: string; error?: string; before?: Environment; after?: Environment }
export interface ExperimentPlan {
  schemaVersion: 1;
  kind: "controlled-knowledge-profile-comparison";
  experimentId: string;
  createdAt: string;
  config: RunConfig;
  controlDigest: string;
  environment: Environment;
  repetitions: number;
  order: "rotating-profile-order";
  targetState: "not-reset-or-equivalence-verified" | "declared-observations-required-not-yet-observed";
  limits: { trials: number; targetRequests: number; modelAttempts: number; reservedTokens: number; maxCostUsd: number | null; stateRequestsPerTrialMinimum?: number };
  trials: TrialSpec[];
}
interface Progress {
  schemaVersion: 1;
  experimentId: string;
  planDigest: string;
  state: "planned" | "running" | "finished" | "stopped";
  executionSource: "not-started" | "configured-model" | "injected-host-test-driver";
  trials: TrialState[];
  stopReason?: string;
  targetStateFingerprint?: string;
}

export interface NativeExperimentExecution {
  nativeResearch: NonNullable<RunExecutionContext["nativeResearch"]>;
  browser?: RunExecutionContext["browser"];
  signal: AbortSignal;
  claimTrial(index: number, config: RunConfig): ConversationRunBinding;
  onRunStarted(index: number, runId: string): void;
  onStarted?(experimentId: string): void;
  withActorSecrets?<T>(config: RunConfig, operation: () => Promise<T>): Promise<T>;
}

export function experimentDirectory(id: string): string {
  if (!/^experiment_[a-f0-9]{32}$/.test(id)) throw new Error("Invalid experiment id");
  return inside(join("harness/experiments", id));
}
export function profileConfig(config: RunConfig, profile: Profile): RunConfig {
  const inputPins: RunConfig["inputPins"] = config.inputPins && profile === "baseline"
    ? { schemaVersion: 1, ...(config.inputPins.apiSpecSha256 ? { apiSpecSha256: config.inputPins.apiSpecSha256 } : {}) }
    : config.inputPins;
  return parseConfig({ ...config, profile, inputPins, skillIds: profile === "skill-rag" ? [...config.skillIds] : [] });
}
function controlDigest(config: RunConfig): string {
  const { profile: _profile, skillIds: _skills, inputPins, ...controls } = config;
  return sha256(canonical({ ...controls, ...(inputPins ? { inputPins: { schemaVersion: 1,
    ...(inputPins.apiSpecSha256 ? { apiSpecSha256: inputPins.apiSpecSha256 } : {}) } } : {}) }));
}
function assertComparison(config: RunConfig): void {
  const privateArm = Boolean(config.hackerone?.exclusive && config.hackerone.methodIds?.length);
  if (config.hackerone?.exclusive && !privateArm) throw new Error("Exclusive HackerOne references require explicitly selected admitted private methods for the Skill+RAG comparison arm");
  if (!config.model) throw new Error("Comparison requires an explicitly configured model");
  if (!privateArm && (!config.skillIds.length || new Set(config.skillIds).size !== config.skillIds.length)) throw new Error("Comparison requires distinct explicitly selected reviewed skills");
  const requests = config.cases.flatMap(test => test.kind === "browser-execution" ? [test.probe, ...test.browser.positive.map(step => step.request), ...test.browser.fixed.map(step => step.request), ...test.browser.negative.map(step => step.request)] : [test.probe, ...test.positive.map(step => step.request), ...(test.before ?? []).map(step => step.request), ...test.negative, ...(test.observe ? [test.observe] : []), ...(test.workflow ? workflowRequests(test.workflow) : [])]);
  const mutations = requests.filter(request => !["GET", "HEAD", "OPTIONS"].includes(request.method ?? "GET"));
  const broad = config.targets.some(target => target.methods.some(method => !["GET", "HEAD", "OPTIONS"].includes(method)));
  if (!config.labReset && (mutations.length || broad && !config.actors.some(actor => actor.session))) throw new Error("Comparison requires read-only target policy and checker recipes unless a controlled lab reset is explicit");
  if (config.labReset) {
    if (!config.targetState) throw new Error("Controlled reset comparisons require selected target-state observations");
    for (const request of mutations) if (!config.labReset.steps.some(step => step.request.target === request.target) || !config.labReset.verification.some(step => step.request.target === request.target) || !config.targetState.observations.some(step => step.request.target === request.target)) throw new Error("Every mutating comparison target requires reset, verification and selected-state coverage");
  }
}

/** A logical read snapshot includes committed WAL content, not just the main file. */
export function knowledgeDigest(database: string): string {
  const db = new Database(inside(database), { readonly: true });
  try {
    db.exec("PRAGMA query_only=ON; PRAGMA busy_timeout=5000");
    return db.transaction(() => {
      const digest = createHash("sha256");
      digest.update(canonical(db.query("SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name").all()));
      for (const table of KNOWLEDGE_TABLES) {
        digest.update(`\n${table}\n`);
        for (const row of db.query(`SELECT rowid,* FROM ${table} ORDER BY rowid`).iterate()) digest.update(canonical(row) + "\n");
      }
      return digest.digest("hex");
    }).deferred();
  } finally { db.close(); }
}

function environment(config: RunConfig): Environment {
  const privateMethods = config.hackerone?.methodIds?.length ? privateH1MethodEnvironment(config.hackerone) : undefined;
  if (config.hackerone?.exclusive) {
    const source = privateMethods ?? privateH1MethodEnvironment(config.hackerone);
    return { backendDigest: sha256(canonical(backendFiles().map(file => ({ file, sha256: sha256(readProject(`harness/${file}`)) })))),
      knowledgeDigest: sha256(canonical({ basis: "private-H1-no-shared-database", fingerprint: source.referenceFingerprint })),
      skillContextDigest: source.methodContextDigest, skillContextBasis: "private-selected-methods-lazy-reference",
      hackeroneDigest: source.referenceFingerprint, ...(config.apiSpec ? { apiContextDigest: sha256(buildApiContext(config)!) } : {}) };
  }
  let skillContext = "";
  // Validate every knowledge arm before the first physical model/target call.
  for (const profile of PROFILES) {
    const catalog = new KnowledgeCatalog(profileConfig(config, profile));
    try {
      catalog.assertReady();
      const context = catalog.skillContext();
      if (profile === "skill-rag") {
        if (!context.trim()) throw new Error("Skill+RAG comparison has no reviewed method context");
        skillContext = context;
      }
    } finally { catalog.close(); }
  }
  const before = knowledgeDigest(config.knowledgeDb);
  // A second admission closes a detected local edit across context/snapshot reads.
  const catalog = new KnowledgeCatalog(profileConfig(config, "skill-rag"));
  try { if (catalog.skillContext() !== skillContext) throw new Error("Knowledge context changed during comparison preflight"); }
  finally { catalog.close(); }
  if (knowledgeDigest(config.knowledgeDb) !== before) throw new Error("Knowledge database changed during comparison preflight");
  return { backendDigest: sha256(canonical(backendFiles().map(file => ({ file, sha256: sha256(readProject(`harness/${file}`)) })))),
    knowledgeDigest: before, skillContextDigest: sha256(skillContext), ...(config.apiSpec ? { apiContextDigest: sha256(buildApiContext(config)!) } : {}),
    ...(config.hackerone ? { hackeroneDigest: privateMethods?.referenceFingerprint ?? h1ReferenceFingerprint(config.hackerone) } : {}),
    ...(privateMethods ? { privateMethodContextDigest: privateMethods.methodContextDigest, skillContextBasis: "shared-reviewed-prefill-and-private-selected-methods" as const } : {}) };
}

function schedule(config: RunConfig, repetitions: number): TrialSpec[] {
  const trials: TrialSpec[] = [];
  for (let repetition = 0; repetition < repetitions; repetition++) for (let position = 0; position < 3; position++) {
    const profile = PROFILES[(repetition + position) % 3];
    trials.push({ index: trials.length, repetition: repetition + 1, profile, configDigest: sha256(canonical(profileConfig(config, profile))) });
  }
  return trials;
}
export function createExperimentPlan(input: RunConfig, repetitions = 1): ExperimentPlan {
  const config = parseConfig(input);
  assertComparison(config);
  if (!Number.isSafeInteger(repetitions) || repetitions < 1 || repetitions > 30) throw new Error("repetitions must be an integer from 1 to 30");
  const trials = schedule(config, repetitions);
  const limits = { trials: trials.length, targetRequests: trials.length * config.maxRequests,
    modelAttempts: trials.length * config.model!.maxRequests, reservedTokens: trials.length * config.model!.maxTotalTokens,
    stateRequestsPerTrialMinimum: targetStateRequestMinimum(config),
    resetRequestsPerTrialMinimum: labResetRequestMinimum(config),
    maxCostUsd: config.model!.maxCostUsd === undefined ? null : trials.length * config.model!.maxCostUsd };
  if (![limits.targetRequests, limits.modelAttempts, limits.reservedTokens].every(Number.isSafeInteger) || limits.maxCostUsd !== null && !Number.isFinite(limits.maxCostUsd)) throw new Error("Combined experiment budget is not representable");
  return { schemaVersion: 1, kind: "controlled-knowledge-profile-comparison", experimentId: newId("experiment"), createdAt: new Date().toISOString(),
    config, controlDigest: controlDigest(config), environment: environment(config), repetitions, order: "rotating-profile-order",
    targetState: config.targetState ? "declared-observations-required-not-yet-observed" : "not-reset-or-equivalence-verified", limits, trials };
}

export function saveExperimentPlan(plan: ExperimentPlan): string {
  const dir = directory(experimentDirectory(plan.experimentId));
  writeExclusive(join(dir, "plan.json"), JSON.stringify(plan, null, 2) + "\n");
  const progress: Progress = { schemaVersion: 1, experimentId: plan.experimentId, planDigest: sha256(canonical(plan)),
    state: "planned", executionSource: "not-started", trials: plan.trials.map(trial => ({ index: trial.index, state: "pending" })) };
  writeExclusive(join(dir, "results.json"), JSON.stringify(progress, null, 2) + "\n");
  return dir;
}

function readExperiment(id: string): { plan: ExperimentPlan; progress: Progress } {
  const dir = experimentDirectory(id);
  const plan = JSON.parse(readProject(join(dir, "plan.json"))) as ExperimentPlan;
  const progress = JSON.parse(readProject(join(dir, "results.json"))) as Progress;
  if (plan.schemaVersion !== 1 || plan.kind !== "controlled-knowledge-profile-comparison" || plan.experimentId !== id || progress.schemaVersion !== 1 || progress.experimentId !== id || progress.planDigest !== sha256(canonical(plan))) throw new Error("Experiment plan/progress integrity mismatch");
  const config = parseConfig(plan.config);
  assertComparison(config);
  if (!Number.isSafeInteger(plan.repetitions) || plan.repetitions < 1 || plan.repetitions > 30 || plan.controlDigest !== controlDigest(config) || canonical(plan.trials) !== canonical(schedule(config, plan.repetitions))) throw new Error("Invalid experiment schedule or controls");
  if (!["planned", "running", "finished", "stopped"].includes(progress.state) || !["not-started", "configured-model", "injected-host-test-driver"].includes(progress.executionSource) || !Array.isArray(progress.trials) || progress.trials.length !== plan.trials.length || progress.trials.some((trial, index) => trial.index !== index || !["pending", "running", "verified", "error"].includes(trial.state))) throw new Error("Malformed experiment progress");
  return { plan, progress };
}

function verifiedTrial(plan: ExperimentPlan, trial: TrialSpec, runId: string, executionSource?: Progress["executionSource"]): Record<string, any> {
  const report = verifyRun(runId);
  const stored = parseConfig(JSON.parse(readProject(join(runDirectory(runId), "config.private.json"))));
  if (sha256(canonical(stored)) !== trial.configDigest || controlDigest(stored) !== plan.controlDigest || report.profile !== trial.profile || report.mode !== "research") throw new Error("Trial run configuration/profile differs from its experiment plan");
  if (report.eventSealVerified !== true || report.recordsSealVerified !== true) throw new Error("Comparison requires verified event and logical record seals");
  if (executionSource === "configured-model" && (report.hostExecutionOverrides || report.modelTransportSource === "host-injected-protocol-fixture" || report.targetTransportSource === "injected-host-test")) throw new Error("Injected protocol/target transports cannot be measured as configured-model trials");
  const expected = { experimentId: plan.experimentId, trialIndex: trial.index, planDigest: sha256(canonical(plan)), ...(executionSource && executionSource !== "not-started" ? { executionSource } : {}) };
  if (canonical(report.experimentContext) !== canonical(expected)) throw new Error("Run is not bound to this experiment trial");
  return report;
}

/** A new comparison never silently resumes an interrupted model attempt. */
export async function executeExperiment(plan: ExperimentPlan, execute: typeof executeResearch = executeResearch, native?: NativeExperimentExecution): Promise<Record<string, unknown>> {
  if (isNativeCodexModel(plan.config.model) !== Boolean(native)) throw new Error("Native comparisons require their existing operator-owned workbench execution context");
  native?.signal.throwIfAborted();
  const dir = saveExperimentPlan(plan);
  const { progress } = readExperiment(plan.experimentId);
  progress.executionSource = execute === executeResearch && (!native || native.nativeResearch.gateway.transportProvenance === "native-node-http")
    ? "configured-model" : "injected-host-test-driver";
  progress.state = "running";
  writeJson(join(dir, "results.json"), progress);
  const used = new Set<string>();
  native?.onStarted?.(plan.experimentId);
  const usedApprovals = native ? new Set<string>() : undefined;
  for (const trial of plan.trials) {
    if (native?.signal.aborted) {
      progress.state = "stopped"; progress.stopReason = "operator-cancelled"; break;
    }
    const state = progress.trials[trial.index];
    try {
      state.before = environment(plan.config);
      if (canonical(state.before) !== canonical(plan.environment)) throw new Error("Local backend/knowledge drift blocks the next trial");
      state.state = "running"; state.startedAt = new Date().toISOString();
      writeJson(join(dir, "results.json"), progress);
      const recordStarted = (runId: string): void => {
        runDirectory(runId);
        if (state.runId ? state.runId !== runId : used.has(runId)) throw new Error("Missing, changed or duplicate trial run id");
        state.runId = runId; used.add(runId);
        writeJson(join(dir, "results.json"), progress);
      };
      const arm = profileConfig(plan.config, trial.profile);
      let binding: ConversationRunBinding | undefined;
      if (native) {
        native.signal.throwIfAborted();
        binding = native.claimTrial(trial.index, arm);
        if (binding.approvedConfigDigest !== trial.configDigest || binding.authProfileId !== native.nativeResearch.profileId ||
            !/^approval_[a-f0-9]{32}$/.test(binding.approvalId) || usedApprovals!.has(binding.approvalId)) {
          throw new Error("Native comparison trial lacks a distinct matching one-use approval");
        }
        usedApprovals!.add(binding.approvalId);
      }
      const operation = () => execute(arm, undefined, {
        ...(native && binding ? { nativeResearch: native.nativeResearch, conversation: binding, browser: native.browser, signal: native.signal } : {}),
        experiment: { experimentId: plan.experimentId, trialIndex: trial.index, planDigest: progress.planDigest, executionSource: progress.executionSource as "configured-model" | "injected-host-test-driver" },
        onRunStarted: runId => { recordStarted(runId); native?.onRunStarted(trial.index, runId); },
        onTargetStateBefore: (record: TargetStateRecord) => {
          state.targetStateBefore = record.fingerprint;
          progress.targetStateFingerprint ??= record.fingerprint;
          writeJson(join(dir, "results.json"), progress);
          if (record.fingerprint !== progress.targetStateFingerprint) throw new Error("Selected target-state observations differ from the experiment baseline; model dispatch blocked");
        },
      });
      const result = await (native?.withActorSecrets ? native.withActorSecrets(arm, operation) : operation());
      if (typeof result.runId !== "string") throw new Error("Missing trial run id");
      recordStarted(result.runId);
      const verified = verifiedTrial(plan, trial, result.runId, progress.executionSource);
      state.runSealDigest = verified.evidenceManifestDigest;
      if (plan.config.targetState && (!verified.targetState?.verified || !progress.targetStateFingerprint || verified.targetState.before.fingerprint !== progress.targetStateFingerprint || state.targetStateBefore !== progress.targetStateFingerprint)) throw new Error("Target-state observations are incomplete, changed, or differ across trials");
      if (plan.config.labReset && !verified.labReset?.verified) throw new Error("Controlled lab reset and postconditions are not fully verified");
      if (verified.sessions?.unresolvedActors?.length) throw new Error("Unresolved owned-session lifecycle blocks subsequent experiment trials");
      state.after = environment(plan.config);
      if (canonical(state.after) !== canonical(plan.environment)) throw new Error("Local backend/knowledge drift invalidates this trial");
      state.state = "verified";
      if (native && (native.signal.aborted || verified.modelAttempts.some((attempt: { state: string }) => attempt.state !== "settled"))) {
        progress.state = "stopped";
        progress.stopReason = native.signal.aborted ? "operator-cancelled" : "Unresolved native usage remains held; further trials were not dispatched";
        break;
      }
    } catch (error) {
      state.state = "error"; state.error = error instanceof Error ? error.message : String(error);
      progress.state = "stopped"; progress.stopReason = state.error;
    } finally {
      state.finishedAt = new Date().toISOString();
      writeJson(join(dir, "results.json"), progress);
    }
    if (state.state === "error") break;
  }
  if (progress.state !== "stopped") progress.state = "finished";
  writeJson(join(dir, "results.json"), progress);
  return experimentReport(plan.experimentId);
}

export function experimentReport(id: string): Record<string, unknown> {
  const { plan, progress } = readExperiment(id);
  const seen = new Set<string>();
  const trials = plan.trials.map(trial => {
    const state = progress.trials[trial.index];
    let report: Record<string, any> | null = null;
    let issue: string | null = state.error ?? null;
    if (state.runId) {
      try {
        if (seen.has(state.runId)) throw new Error("Duplicate run id in experiment progress");
        seen.add(state.runId);
        report = verifiedTrial(plan, trial, state.runId, progress.executionSource);
        if (!state.runSealDigest || state.runSealDigest !== report.evidenceManifestDigest) throw new Error("Trial run seal changed after its coordinator observation");
        if (plan.config.targetState && (!report.targetState?.verified || !progress.targetStateFingerprint || report.targetState.before.fingerprint !== progress.targetStateFingerprint || state.targetStateBefore !== progress.targetStateFingerprint)) throw new Error("Target-state observations do not match the sealed run and cross-trial baseline");
        if (plan.config.labReset && !report.labReset?.verified) throw new Error("Controlled lab reset is incomplete or not verified");
        if (report.sessions?.unresolvedActors?.length) throw new Error("Trial retains an unresolved owned-session lifecycle");
        if (state.state !== "verified" || canonical(state.before) !== canonical(plan.environment) || canonical(state.after) !== canonical(plan.environment)) throw new Error("Trial has no complete matching local environment observation");
      } catch (error) { issue = error instanceof Error ? error.message : String(error); }
    } else if (state.state !== "pending") issue ??= "Trial has no sealed run reference; execution/usage may be unknown";
    const usable = state.state === "verified" && report !== null && issue === null;
    return { ...trial, state: state.state, runId: state.runId ?? null, issue, usableForComparison: usable,
      evidenceManifestDigest: report?.evidenceManifestDigest ?? null, sealedExecutionSource: report?.experimentContext?.executionSource ?? null,
      outcome: report?.status ?? null, acceptedCaseIds: usable ? report!.accepted.map((value: { caseId: string }) => value.caseId) : [],
      caseStates: usable ? report!.cases.map((value: { id: string; state: string }) => ({ id: value.id, state: value.state })) : [],
      modelUsage: report?.modelUsage ?? null,
      unresolvedModelAttempts: report ? report.modelAttempts.filter((attempt: { state: string }) => attempt.state !== "settled").length : null,
      targetState: report?.targetState ?? null,
      labReset: report?.labReset ?? null,
      durationMs: report?.durationMs ?? null, timingCertainty: report?.timingCertainty ?? "unverified" };
  });
  const profiles = PROFILES.map(profile => {
    const selected = trials.filter(trial => trial.profile === profile);
    const eligible = selected.filter(trial => trial.usableForComparison);
    const acceptedCaseIds = [...new Set(eligible.flatMap(trial => trial.acceptedCaseIds))];
    const usages = selected.flatMap(trial => trial.modelUsage ? [trial.modelUsage] : []);
    const totalCostKnown = selected.every(trial => trial.usableForComparison && trial.modelUsage?.totalCostUsd !== null && typeof trial.modelUsage?.totalCostUsd === "number");
    const sum = (key: string): number => usages.reduce((total, usage) => total + (typeof usage[key] === "number" ? usage[key] : 0), 0);
    return { profile, scheduled: selected.length, verified: eligible.length, completed: eligible.filter(trial => trial.outcome === "completed").length,
      partial: eligible.filter(trial => trial.outcome === "partial").length, failed: eligible.filter(trial => trial.outcome === "failed").length,
      pending: selected.filter(trial => trial.state === "pending").length, running: selected.filter(trial => trial.state === "running").length,
      unusable: selected.filter(trial => trial.state !== "pending" && !trial.usableForComparison).length,
      acceptedCaseIds, acceptedOccurrences: eligible.reduce((total, trial) => total + trial.acceptedCaseIds.length, 0),
      caseStates: Object.fromEntries(["confirmed", "ruled_out", "inconclusive", "not_attempted", "validating"].map(state => [state, eligible.flatMap(trial => trial.caseStates).filter(test => test.state === state).length])),
      usage: { admittedAttempts: sum("admittedAttempts"), observedInputTokens: sum("observedInputTokens"), observedOutputTokens: sum("observedOutputTokens"),
        heldReservationTokens: sum("heldReservationTokens"), observedKnownCostUsd: sum("observedKnownCostUsd"), totalCostUsd: totalCostKnown ? sum("totalCostUsd") : null,
        trialsWithUnknownUsage: selected.filter(trial => trial.modelUsage === null).length,
        unresolvedModelAttempts: selected.reduce((total, trial) => total + (trial.unresolvedModelAttempts ?? 0), 0),
        usageCertainty: "provider-reported-or-not-used; missing trials remain unknown", costCertainty: totalCostKnown ? "configured-price-or-not-used" : "partial-or-unknown" },
      recordedDurationMs: eligible.length === selected.length && eligible.every(trial => typeof trial.durationMs === "number") ? eligible.reduce((total, trial) => total + trial.durationMs!, 0) : null };
  });
  return { schemaVersion: 1, experimentId: id, state: progress.state, executionSource: progress.executionSource, planDigest: progress.planDigest,
    repetitions: plan.repetitions, order: plan.order, controlDigest: plan.controlDigest, environment: plan.environment, limits: plan.limits,
    declaredCases: plan.config.cases.map(test => ({ caseId: test.id, vulnClass: test.vulnClass })),
    evaluationContext: { knowledgeDb: plan.config.knowledgeDb, hackerone: plan.config.hackerone ?? null, hackeroneFingerprint: plan.environment.hackeroneDigest ?? null,
      modelAndBudgetDigest: sha256(canonical({ model: plan.config.model, objective: plan.config.objective,
      rate: plan.config.rate, maxRequests: plan.config.maxRequests, timeoutSeconds: plan.config.timeoutSeconds, skillIds: plan.config.skillIds,
      skillVerification: plan.config.skillVerification, knowledgeDigest: plan.environment.knowledgeDigest, backendDigest: plan.environment.backendDigest,
      apiContextDigest: plan.environment.apiContextDigest ?? null, hackerone: plan.config.hackerone ?? null, hackeroneDigest: plan.environment.hackeroneDigest ?? null, timeBudget: plan.config.timeBudget ?? null })) },
    targetState: { plan: plan.targetState, baselineFingerprint: progress.targetStateFingerprint ?? null,
      observationRequestsPerTrialMinimum: targetStateRequestMinimum(plan.config), resetVerified: Boolean(plan.config.labReset && trials.every(trial => trial.usableForComparison && trial.labReset?.verified)), scope: "selected-declared-observations-only" }, profiles, trials, status: progress.state === "finished" && trials.every(trial => trial.usableForComparison && trial.outcome === "completed") ? "completed" : "partial",
    scientificClaim: "verified execution observations; no ground-truth false-positive rate, recall, unique vulnerability count or established method benefit",
    artifact: `harness/experiments/${id}/results.json`, automaticReplay: false };
}

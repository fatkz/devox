import { join } from "node:path";
import { HttpBroker } from "./broker";
import { validateCase } from "./checker";
import { parseConfig } from "./config";
import { H1Runtime, type H1ReadInput } from "./h1-runtime";
import { KnowledgeCatalog } from "./knowledge";
import { acquireRunLease } from "./lease";
import { newId, sha256, writeJson } from "./paths";
import { RunStore } from "./store";
import type { CaseSpec, Proposal, Receipt, RunConfig, RunStatus } from "./types";
import { beginTargetStateCycle, observeTargetState, type TargetStateRecord } from "./target-state";
import { classifyVulnerability, proposalMatchesCase } from "./taxonomy";
import { executeLabReset } from "./lab-reset";
import { buildApiContext } from "./api-context";
import { resolveModelCredentials, resolveModelEndpoint, type performModelHttpAttempt } from "./model-gateway";
import { redactKnownSecrets } from "./redaction";
import { initializeTimeBudget, TimeBudgetError, type BudgetClock, type RunTimeBudget } from "./time-budget";
import { browserTarget, type BrowserExecutionOptions } from "./browser-research";
import type { BrowserTargetInput } from "./browser-research-types";
import { canonical } from "./skill-review";
import { isNativeCodexModel, type ConversationRunBinding } from "./types";
import { verifyResearchInputPins } from "./research-inputs";
import type { NativeResearchHost, PreparedNativeResearch, ResearchTools } from "./omp";
import { createEngagementController, type EngagementController } from "./engagement";

export interface RunExecutionContext {
  experiment?: { experimentId: string; trialIndex: number; planDigest: string; executionSource?: "configured-model" | "injected-host-test-driver" };
  onRunStarted?: (runId: string) => void;
  onTargetStateBefore?: (record: TargetStateRecord) => void;
  signal?: AbortSignal;
  conversation?: ConversationRunBinding;
  nativeResearch?: NativeResearchHost;
  /** Host test seams only, never fields in RunConfig or model tools. */
  brokerFactory?: (config: RunConfig, store: RunStore, signal?: AbortSignal) => HttpBroker;
  modelTransport?: typeof performModelHttpAttempt;
  timeBudgetClock?: BudgetClock;
  /** Parent-selected contained backend; never supplied through RunConfig. */
  browser?: BrowserExecutionOptions;
}

/** Host-owned context: never supplied by a model tool or put into its prompt. */
export function bindRunExecution(store: RunStore, context?: RunExecutionContext): void {
  if (context?.experiment) {
    const value = context.experiment;
    if (!/^experiment_[a-f0-9]{32}$/.test(value.experimentId) || !Number.isSafeInteger(value.trialIndex) || value.trialIndex < 0 || !/^[a-f0-9]{64}$/.test(value.planDigest)) throw new Error("Invalid host experiment lineage");
    if (value.executionSource !== undefined && !["configured-model", "injected-host-test-driver"].includes(value.executionSource)) throw new Error("Invalid experiment execution source");
    const encoded = JSON.stringify(value);
    if (store.get("experiment_context") !== null && store.get("experiment_context") !== encoded) throw new Error("Run already belongs to another experiment trial");
    store.set("experiment_context", encoded);
    store.event("experiment_trial_bound", value);
  }
  if (context?.conversation) {
    const binding = context.conversation;
    if (binding.schemaVersion !== 1 || binding.approvedConfigDigest !== sha256(canonical(store.config)) ||
        isNativeCodexModel(store.config.model) && binding.authProfileId !== store.config.model.authProfileId) throw new Error("Operator approval does not bind this configuration");
    const encoded = canonical(binding), previous = store.get("conversation_run");
    if (previous !== null && previous !== encoded) throw new Error("A run cannot change its approving conversation");
    if (previous === null) store.set("conversation_run", encoded);
    store.event("conversation_run_bound", { binding, generation: store.generation });
  }
  context?.onRunStarted?.(store.id);
}

function checkedProposal(value: Proposal, config: RunConfig, store: RunStore): Proposal {
  if (!value || typeof value !== "object" || typeof value.description !== "string" || !value.description.trim() || value.description.length > 8000 || typeof value.vulnClass !== "string" || value.vulnClass.length > 128) throw new Error("Invalid candidate description/class");
  if (!config.targets.some(t => t.id === value.target) || !["anonymous", ...config.actors.map(a => a.id)].includes(value.actor)) throw new Error("Unknown candidate target/actor");
  if (typeof value.path !== "string" || !value.path.startsWith("/") || value.path.startsWith("//") || /[\\\x00-\x1f\x7f#]/.test(value.path)) throw new Error("Invalid candidate path");
  if (!Array.isArray(value.receiptIds) || !value.receiptIds.length || value.receiptIds.length > 64 || new Set(value.receiptIds).size !== value.receiptIds.length) throw new Error("Candidates require distinct real researcher receipts");
  const receipts = value.receiptIds.map(id => store.getReceipt(id));
  if (receipts.some(r => !r || r.role !== "researcher" || r.runId !== store.id || r.actor.generation !== store.generation || r.error)) throw new Error("Candidate references missing, stale or unrelated execution");
  const normalizedUrl = new URL(value.path, "https://scope.invalid");
  const normalizedPath = `${normalizedUrl.pathname}${normalizedUrl.search}`;
  if (!receipts.some(r => r!.request.target === value.target && r!.request.actor === value.actor && new URL(r!.url).pathname === normalizedUrl.pathname)) throw new Error("Candidate endpoint/actor has no matching executed observation");
  return { vulnClass: value.vulnClass, classification: classifyVulnerability(value.vulnClass), target: value.target, path: normalizedPath, actor: value.actor, receiptIds: [...value.receiptIds], description: value.description };
}
function matches(test: CaseSpec, proposal: Proposal): boolean {
  return proposalMatchesCase(test, proposal);
}
function terminal(store: RunStore, caseId: string): boolean {
  const row = store.db.query("SELECT state FROM cases WHERE id=?").get(caseId) as { state: string } | null;
  return row?.state === "confirmed" || row?.state === "ruled_out";
}
function resumePreflight(store: RunStore): void {
  const leased = store.db.query("SELECT id FROM cases WHERE state='validating'").all() as { id: string }[];
  if (leased.length) throw new Error(`Interrupted validation requires operator reconciliation and a fresh run: ${leased.map(row => row.id).join(", ")}`);
  store.event("resume_state_policy", { actorIdentity: "fresh-observation-before-every-request", completedCases: "not-replayed", unresolvedMutations: "blocked-by-case-lease" });
}
async function execute(input: RunConfig, kind: "research" | "recipe-validation", resumeId?: string, context?: RunExecutionContext): Promise<Record<string, unknown>> {
  const config = parseConfig(input);
  const native = kind === "research" && isNativeCodexModel(config.model);
  context?.signal?.throwIfAborted();
  if (kind === "research" && config.execution === "offline-fixture" && (!context?.brokerFactory || !context.modelTransport || context.nativeResearch)) throw new Error("Offline configurations require explicit host-owned model and target fixtures");
  if (native) {
    if (!context?.nativeResearch || !context.conversation || !config.inputPins || context.modelTransport ||
        !isNativeCodexModel(config.model) || context.nativeResearch.profileId !== config.model.authProfileId ||
        context.conversation.approvedConfigDigest !== sha256(canonical(config))) throw new Error("Native research requires a consumed operator approval and the existing workbench gateway");
  } else if (context?.nativeResearch) throw new Error("Native research host differs from the frozen backend");
  const signals = [context?.signal, context?.browser?.signal].filter((value): value is AbortSignal => value !== undefined);
  const browserOptions: BrowserExecutionOptions = { ...context?.browser, ...(signals.length ? { signal: AbortSignal.any(signals) } : {}) };
  const safeError = (error: unknown): string => {
    const references = config.actors.flatMap(actor => [actor.tokenEnv, ...[actor.session?.login, actor.session?.refresh, actor.session?.logout].flatMap(endpoint => Object.values(endpoint?.bodyEnv ?? {}))]).concat(config.model?.apiKeyEnv);
    return redactKnownSecrets(error instanceof Error ? error.message : String(error), references.flatMap(reference => reference && process.env[reference] ? [process.env[reference]!] : []));
  };
  if (config.labReset && resumeId) throw new Error("Reset-enabled lab runs require a fresh run; automatic reset replay on resume is denied");
  if (kind === "research" && !config.model) throw new Error("Research requires an explicit model configuration; use validate for operator-authored recipes");
  let release = resumeId ? acquireRunLease(resumeId) : undefined;
  let store: RunStore;
  try {
    if (resumeId && kind === "research") await verifyResearchInputPins(config);
    context?.signal?.throwIfAborted();
    store = new RunStore(config, resumeId);
    release ??= acquireRunLease(store.id);
  } catch (error) { release?.(); throw error; }
  let broker: HttpBroker | undefined;
  let catalog: KnowledgeCatalog | undefined;
  let h1: H1Runtime | undefined;
  let nativePrepared: PreparedNativeResearch | undefined;
  let engagement: EngagementController | undefined;
  let timeBudget: RunTimeBudget | undefined;
  let requested: RunStatus = "completed";
  let stateBefore: TargetStateRecord | undefined;
  let resetBeforeDone = false, resetAfterAttempted = false, stateAfterAttempted = false, workStarted = false;
  let inNormalCleanup = false;
  const classifyFailure = (error: unknown, phase: "work" | "cleanup"): void => {
    const snapshot = timeBudget?.snapshot();
    const code = error instanceof TimeBudgetError ? error.code : snapshot?.clockFault ?? (snapshot && snapshot.remainingMs < 1 && (!snapshot.cleanup || snapshot.cleanup.remainingMs < 1) ? "exhausted" : null);
    if (code && !store.get("time_budget_stop")) {
      const stop = { schemaVersion: 1, code, phase, generation: store.generation };
      store.set("time_budget_stop", JSON.stringify(stop)); store.event("run_time_budget_stopped", stop);
    }
    if (code) store.set(phase === "cleanup" ? "cleanup_failure_kind" : "failure_kind", `time_budget:${code}`);
  };
  const afterState = async (): Promise<void> => {
    if (!config.targetState) return;
    stateAfterAttempted = true;
    const stateAfter = await observeTargetState(config, store, broker!, "after");
    if (stateAfter.fingerprint !== stateBefore!.fingerprint) {
      store.set("target_state_failure", "Selected target-state observations changed during the run");
      store.event("target_state_drift", { before: stateBefore!.fingerprint, after: stateAfter.fingerprint });
      throw new Error("Selected target-state observations changed during the run");
    }
  };
  const resetAndObserve = async (): Promise<void> => {
    await executeLabReset(config, store, broker!, "after");
    await afterState();
  };
  try {
    if ( native ) { store.set("native_model_accounting", "1"); store.set("native_model_usage_failure", "not-opened"); }
    if (resumeId && store.get("mode") !== kind) throw new Error("Resume mode mismatch");
    store.set("mode", kind);
    if (context?.brokerFactory || context?.modelTransport || context?.timeBudgetClock) {
      if (context.experiment?.executionSource === "configured-model") throw new Error("Injected transports cannot attest configured-model execution");
      store.set("execution_overrides", "injected-host-test"); store.event("host_test_transport_selected", { target: Boolean(context.brokerFactory), model: Boolean(context.modelTransport), ...(context.timeBudgetClock ? { clock: true } : {}) });
    }
    timeBudget = initializeTimeBudget(store, context?.timeBudgetClock);
    if (config.timeBudget) store.set("time_budget_clock_source", context?.timeBudgetClock ? "injected-host-test-clock" : "host-wall-and-monotonic-clocks");
    bindRunExecution(store, context);
    if (kind === "research" && config.engagement) engagement = createEngagementController(config, store, {
      searchKnowledge: (query, limit) => {
        if (!catalog) throw new Error("Mandatory engagement routing requires the admitted knowledge catalog");
        return catalog.search(query, limit);
      },
      searchHackerone: (query, limit) => {
        if (!h1) throw new Error("Mandatory engagement routing requires the configured HackerOne reader");
        return h1.search(query, limit);
      },
      readHackerone: input => {
        if (!h1) throw new Error("Mandatory engagement routing requires the configured HackerOne reader");
        return h1.read(input);
      },
    });
    timeBudget?.assertWork("run-preflight");
    if (resumeId) resumePreflight(store);
    if (config.targetState) beginTargetStateCycle(store);
    let methodContext: string | undefined, apiContext: string | undefined;
    if (kind === "research") {
      if (!resumeId) await verifyResearchInputPins(config);
      context?.signal?.throwIfAborted();
      if (isNativeCodexModel(config.model)) {
        store.set("native_model_usage_failure", "not-exported");
        const { prepareNativeResearch } = await import("./omp");
        nativePrepared = await prepareNativeResearch(config, store, context!.nativeResearch!, context!.conversation!, context?.signal);
      } else {
        if (!config.model) throw new Error("Compatible model configuration is missing");
        resolveModelEndpoint(config.model.baseUrl, config.model.api); resolveModelCredentials(config.model);
      }
      if (!config.hackerone?.exclusive) {
        catalog = new KnowledgeCatalog(config); catalog.assertReady();
        methodContext = catalog.skillContext();
      }
      apiContext = buildApiContext(config, store);
      if (config.profile !== "baseline" && config.hackerone) h1 = new H1Runtime(config.hackerone, store);
    }
    timeBudget?.assertWork("target-setup");
    context?.signal?.throwIfAborted();
    broker = context?.brokerFactory ? context.brokerFactory(config, store, context.signal) : new HttpBroker(config, store, { signal: context?.signal });
    if (config.labReset) { await executeLabReset(config, store, broker, "before"); resetBeforeDone = true; }
    if (config.targetState) {
      stateBefore = await observeTargetState(config, store, broker, "before");
      context?.onTargetStateBefore?.(stateBefore);
    }
    if (kind === "research") {
      timeBudget?.assertWork("research");
      // Security loading boundary: the CLI isolates HOME/config before this SDK import.
      // Deterministic recipe validation never imports the general agent runtime.
      const { runResearch } = await import("./omp");
      const phase = newId("discovery");
      workStarted = true;
      const researchTools: ResearchTools = {
        request: spec => { context?.signal?.throwIfAborted(); return broker!.request(spec, "researcher", phase); },
        ...(engagement ? { routeEvidence: (receipt: Receipt) => { context?.signal?.throwIfAborted(); return engagement!.observe(receipt); } } : {}),
        ...(config.browser ? { browser: (input: BrowserTargetInput, signal?: AbortSignal) => {
          context?.signal?.throwIfAborted();
          return browserTarget(store, broker!, input, phase, browserOptions, signal);
        } } : {}),
        searchKnowledge: (query, limit) => { context?.signal?.throwIfAborted(); if (!catalog) throw new Error("Knowledge catalog is disabled when HackerOne exclusive mode is active"); return catalog.search(query, limit); },
        ...(h1 ? { searchHackerone: (query: string, limit?: number) => { context?.signal?.throwIfAborted(); return h1!.search(query, limit); }, readHackerone: (input: H1ReadInput) => { context?.signal?.throwIfAborted(); return h1!.read(input); } } : {}),
        propose: proposal => {
          context?.signal?.throwIfAborted();
          const checked = checkedProposal(proposal, config, store), unitId = engagement?.assertCandidate(checked);
          const candidateId = store.proposal({ ...checked, discoveredBy: store.researcherId, generation: store.generation });
          if (unitId) engagement!.recordCandidate(unitId, candidateId, checked);
          return candidateId;
        },
      };
      if (nativePrepared) await nativePrepared.run(researchTools, methodContext, apiContext);
      else await runResearch(config, store, researchTools, methodContext, apiContext, context?.modelTransport, { signal: context?.signal });
      context?.signal?.throwIfAborted();
      const candidates = (store.db.query("SELECT payload FROM proposals ORDER BY rowid").all() as { payload: string }[]).map(row => JSON.parse(row.payload) as Proposal & { discoveredBy: string });
      for (const test of config.cases) {
        context?.signal?.throwIfAborted();
        timeBudget?.assertWork("candidate-validation");
        const candidate = candidates.find(candidate => matches(test, candidate));
        if (!terminal(store, test.id) && candidate) {
          const validation = await validateCase(test, broker, store, candidate.discoveredBy, browserOptions);
          engagement?.recordValidation(candidate, validation);
        }
        context?.signal?.throwIfAborted();
      }
      const unmatched = candidates.filter(candidate => !config.cases.some(test => matches(test, candidate)));
      for (const candidate of unmatched) engagement?.markUnmatchedCandidate(candidate);
      if (unmatched.length) {
        requested = "partial";
        store.event("candidate_proof_gap", { count: unmatched.length, reason: "No operator-authored checker recipe matches; candidate is not accepted" });
      }
      engagement?.finishTurn();
    } else {
      workStarted = true;
      for (const test of config.cases) {
        context?.signal?.throwIfAborted();
        timeBudget?.assertWork("recipe-validation");
        if (!terminal(store, test.id)) await validateCase(test, broker, store, null, browserOptions);
        context?.signal?.throwIfAborted();
      }
    }
    context?.signal?.throwIfAborted();
    if (kind === "research") await verifyResearchInputPins(config);
    timeBudget?.assertWork("work-complete");
    if (config.labReset) {
      resetAfterAttempted = true;
      inNormalCleanup = true;
      if (timeBudget) await timeBudget.withCleanup(resetAndObserve); else await resetAndObserve();
      inNormalCleanup = false;
    } else { await afterState(); timeBudget?.assertWork("verification-complete"); }
    const uncertain = store.db.query("SELECT COUNT(*) AS n FROM model_attempts WHERE state<>'settled'").get() as { n: number };
    if (uncertain.n) requested = "partial";
    if (broker.sessionSnapshots().some(snapshot => snapshot.requiresReconciliation || snapshot.operationInFlight)) requested = "partial";
  } catch (error) {
    requested = context?.signal?.aborted ? "partial" : "failed";
    if (context?.signal?.aborted) { store.set("stop_reason", "operator-cancelled"); store.event("run_cancelled", { generation: store.generation, reason: "operator-cancelled" }); }
    classifyFailure(error, inNormalCleanup ? "cleanup" : "work");
    if (inNormalCleanup) store.set("cleanup_failure", safeError(error));
    store.event("run_failure", { error: safeError(error) });
    store.set("failure", safeError(error));
  } finally {
    if (broker && config.labReset && resetBeforeDone && workStarted && !resetAfterAttempted && !context?.signal?.aborted) {
      resetAfterAttempted = true;
      try {
        const cleanup = async () => { await executeLabReset(config, store, broker!, "after"); if (config.targetState && stateBefore && !stateAfterAttempted) await afterState(); };
        if (timeBudget) await timeBudget.withCleanup(cleanup); else await cleanup();
      } catch (error) {
        requested = "failed"; const reason = safeError(error);
        classifyFailure(error, "cleanup");
        store.set("cleanup_failure", reason); store.event("lab_cleanup_failed", { reason });
      }
    }
    if (context?.signal?.aborted && config.labReset && resetBeforeDone && workStarted && !resetAfterAttempted) {
      store.set("cleanup_failure", "Operator cancellation stopped target traffic; configured cleanup was not replayed");
      store.event("lab_cleanup_not_replayed", { reason: "operator-cancelled", requiresOperatorReconciliation: true });
    }
    try { catalog?.close(); } catch (error) { requested = "failed"; store.set("failure", safeError(error)); }
    try { broker?.close(); } catch (error) { requested = "failed"; store.set("failure", safeError(error)); }
    if (nativePrepared) {
      try { await nativePrepared.close(); }
      catch { requested = "failed"; store.set("native_model_usage_failure", "authority-export-unavailable"); store.set("failure", "Native usage reconciliation/export failed; existing authority reservations remain held"); store.event("native_model_usage_export_failed", { furtherAdmissionClosed: true }); }
    }
    if (timeBudget) {
      try { timeBudget.checkpoint(); } catch (error) {
        requested = "failed";
        if (!store.get("cleanup_failure_kind") && !store.get("failure_kind")) classifyFailure(error, inNormalCleanup ? "cleanup" : "work");
        if (!store.get("failure")) store.set("failure", safeError(error));
      }
      timeBudget.close();
    }
  }
  try { engagement?.close(requested); }
  catch (error) {
    requested = "failed";
    const reason = safeError(error);
    store.set("failure", reason);
    store.event("engagement_close_failed", { reason });
  }
  try {
    const summary = store.finish(requested);
    writeJson(join(store.dir, "run-result.json"), { ...summary, failure: store.get("failure") });
    return { ...summary, failure: store.get("failure") };
  } finally {
    try { store.close(); } finally { release(); }
  }
}
/** Optional execution context is host-only; CLI/RunConfig cannot supply callbacks or clocks. */
export function executeValidation(config: RunConfig, resumeId?: string, context?: RunExecutionContext): Promise<Record<string, unknown>> { return execute(config, "recipe-validation", resumeId, context); }
export function executeResearch(config: RunConfig, resumeId?: string, context?: RunExecutionContext): Promise<Record<string, unknown>> { return execute(config, "research", resumeId, context); }

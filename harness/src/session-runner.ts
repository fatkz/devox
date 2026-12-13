import { join } from "node:path";
import { HttpBroker } from "./broker";
import { parseConfig } from "./config";
import { acquireRunLease } from "./lease";
import { newId, writeJson } from "./paths";
import { redactedPointer } from "./redaction";
import { verifyRun } from "./report";
import { RunStore } from "./store";
import { SessionError } from "./session";
import { initializeTimeBudget, TimeBudgetError, type BudgetClock, type RunTimeBudget } from "./time-budget";
import { jsonBody, pointer, type Actor, type Receipt, type RunConfig, type RunStatus } from "./types";

export type SessionCheckBroker = Pick<HttpBroker, "sessionOperation" | "request" | "logoutAndCheck" | "close">;
export interface SessionCheckOptions {
  actorIds?: string[];
  brokerFactory?: (config: RunConfig, store: RunStore) => SessionCheckBroker;
  /** Host test seam only; never supplied by RunConfig or CLI options. */
  timeBudgetClock?: BudgetClock;
}
export interface ActorSessionCheck {
  actorId: string;
  outcome: "passed" | "failed" | "inconclusive";
  loginIdentityReceiptId: string | null;
  refresh: { configured: boolean; identityReceiptId: string | null };
  logout: { configured: boolean; receiptId: string | null; outcome: "identity-still-readable" | "denial-observed-without-declared-identity" | "inconclusive" | "not-configured"; endpointAcknowledged: boolean };
  issue: { stage: string; code: string; reason: string } | null;
}
const SAFE_CODES = new Set(["configuration", "recording_failed", "clock", "reconciliation_required", "logged_out", "busy", "not_refreshable", "not_configured", "target_scope", "cookie_scope", "expired_or_inactive", "missing_credentials", "missing_input", "missing_refresh_token", "invalid_response", "budget", "transport", "operation_failed", "uncertain_transport"]);
const TIME_CODES = new Set(["exhausted", "clock-regressed", "clock-invalid", "cleanup-denied", "closed", "invalid-state", "invalid-config"]);
function normalized(config: RunConfig): RunConfig {
  const { targetState: _state, labReset: _reset, apiSpec: _spec, model: _model, timeBudget, ...input } = config;
  return parseConfig({ ...input, profile: "baseline", cases: [], skillIds: [], ...(timeBudget ? { timeBudget: { ...timeBudget, cleanupSeconds: 0 } } : {}) });
}
function identityReceiptEligible(actor: Actor, receipt: Receipt, config: RunConfig, store: RunStore): boolean {
  const target = config.targets.find(target => target.id === actor.session!.target)!;
  if (receipt.runId !== store.id || receipt.role !== "validator" || receipt.actor.id !== actor.id || receipt.actor.generation !== store.generation ||
    receipt.request.target !== target.id || receipt.request.actor !== actor.id || receipt.request.path !== actor.identityPath || (receipt.request.method ?? "GET") !== "GET" ||
    receipt.url !== new URL(actor.identityPath, target.origin).href || receipt.error || receipt.status === null || !receipt.bodyPath || !receipt.bodySha256 ||
    Object.values(actor.identityFields).some(path => redactedPointer(receipt, path))) return false;
  return true;
}
function identityMatches(actor: Actor, receipt: Receipt, config: RunConfig, store: RunStore): boolean {
  if (!identityReceiptEligible(actor, receipt, config, store)) return false;
  try {
    const body = jsonBody(receipt);
    return pointer(body, actor.identityFields.userId) === actor.userId && pointer(body, actor.identityFields.tenantId) === actor.tenantId && pointer(body, actor.identityFields.role) === actor.role;
  } catch { return false; }
}
function issue(stage: string, error?: unknown): NonNullable<ActorSessionCheck["issue"]> {
  if (error instanceof TimeBudgetError && TIME_CODES.has(error.code)) return { stage, code: "time_budget:" + error.code,
    reason: "Configured session check stopped because its run time budget rejected further work; inspect the sealed budget and lifecycle metadata." };
  return { stage, code: error instanceof SessionError && SAFE_CODES.has(error.code) ? error.code : "protocol-or-transport-failure",
    reason: "Configured session protocol check was not established; inspect the sealed lifecycle/identity receipt metadata." };
}

/** Separate owned-session protocol run: no model, application cases or reset is executed. */
export async function checkSessions(input: RunConfig, options: SessionCheckOptions = {}): Promise<Record<string, unknown>> {
  const config = normalized(input);
  const available = config.actors.filter(actor => actor.session);
  const ids = options.actorIds ?? available.map(actor => actor.id);
  if (!Array.isArray(ids) || !ids.length || ids.length > 64 || new Set(ids).size !== ids.length ||
    ids.some(id => typeof id !== "string" || !available.some(actor => actor.id === id))) throw new Error("Session check requires distinct explicitly configured lifecycle actor handles");
  const selected = ids.map(id => available.find(actor => actor.id === id)!);
  const minimum = selected.reduce((count, actor) => count + 3 + (actor.session!.refresh ? 3 : 0) + (actor.session!.logout ? 2 : 0), 0);
  if (config.maxRequests < minimum) throw new Error("Target quota cannot cover the configured login/identity/refresh/logout checks");
  const store = new RunStore(config);
  store.set("mode", "session-validation");
  let release: (() => void) | undefined, broker: SessionCheckBroker | undefined;
  let timeBudget: RunTimeBudget | undefined;
  let status: RunStatus = "completed";
  const actors: ActorSessionCheck[] = [];
  const executionSource = options.brokerFactory ? "host-injected-broker-factory" : options.timeBudgetClock ? "host-injected-time-budget-clock" : "default-broker";
  const recordBudgetFailure = (error: unknown): boolean => {
    if (!config.timeBudget || !(error instanceof TimeBudgetError) || !TIME_CODES.has(error.code)) return false;
    store.set("failure_kind", "time_budget:" + error.code);
    if (!store.get("time_budget_stop")) {
      const stop = { schemaVersion: 1, code: error.code, phase: "work", generation: store.generation };
      store.set("time_budget_stop", JSON.stringify(stop)); store.event("run_time_budget_stopped", stop);
    }
    return true;
  };
  try {
    release = acquireRunLease(store.id);
    if (options.brokerFactory || options.timeBudgetClock) {
      store.set("execution_overrides", "injected-host-test"); store.event("host_test_transport_selected", { target: Boolean(options.brokerFactory), model: false, ...(options.timeBudgetClock ? { clock: true } : {}) });
    }
    if (config.timeBudget) store.set("time_budget_clock_source", options.timeBudgetClock ? "injected-host-test-clock" : "host-wall-and-monotonic-clocks");
    timeBudget = initializeTimeBudget(store, options.timeBudgetClock);
    timeBudget?.assertWork("session-check.start");
    store.event("session_protocol_check_started", { selectedActorIds: ids, executionSource, minimumTargetRequests: minimum, modelUsed: false, applicationCasesExecuted: false });
    broker = options.brokerFactory ? options.brokerFactory(config, store) : new HttpBroker(config, store);
    for (const actor of selected) {
      const result: ActorSessionCheck = { actorId: actor.id, outcome: "passed", loginIdentityReceiptId: null,
        refresh: { configured: Boolean(actor.session!.refresh), identityReceiptId: null },
        logout: { configured: Boolean(actor.session!.logout), receiptId: null, outcome: "not-configured", endpointAcknowledged: false }, issue: null };
      let stage = "login";
      let stopped = false;
      try {
        timeBudget?.assertWork("session-check.login.before");
        await broker.sessionOperation(actor.id, "login");
        timeBudget?.assertWork("session-check.login.after");
        stage = "login-identity";
        const first = await broker.request({ target: actor.session!.target, actor: actor.id, path: actor.identityPath, method: "GET" }, "validator", newId("session_check_identity"));
        timeBudget?.assertWork("session-check.identity.after");
        result.loginIdentityReceiptId = first.id;
        if (first.status !== 200 || !identityMatches(actor, first, config, store)) throw new Error("Declared identity was not observed");
        if (actor.session!.refresh) {
          timeBudget?.assertWork("session-check.refresh.before");
          stage = "refresh"; await broker.sessionOperation(actor.id, "refresh");
          timeBudget?.assertWork("session-check.refresh.after");
          stage = "refresh-identity";
          const refreshed = await broker.request({ target: actor.session!.target, actor: actor.id, path: actor.identityPath, method: "GET" }, "validator", newId("session_check_identity"));
          timeBudget?.assertWork("session-check.refresh-identity.after");
          result.refresh.identityReceiptId = refreshed.id;
          if (refreshed.status !== 200 || !identityMatches(actor, refreshed, config, store)) throw new Error("Declared refreshed identity was not observed");
        }
        if (actor.session!.logout) {
          timeBudget?.assertWork("session-check.logout.before");
          stage = "logout-identity-check";
          const logout = await broker.logoutAndCheck(actor.id);
          timeBudget?.assertWork("session-check.logout.after");
          result.logout = { configured: true, receiptId: logout.receipt.id, outcome: logout.outcome, endpointAcknowledged: logout.snapshot.serverLogoutAcknowledged };
          if (logout.outcome === "identity-still-readable" || identityMatches(actor, logout.receipt, config, store)) {
            result.logout.outcome = "identity-still-readable"; result.outcome = "failed"; result.issue = issue(stage);
          } else if (logout.outcome !== "denial-observed-without-declared-identity" || !logout.snapshot.serverLogoutAcknowledged ||
            !identityReceiptEligible(actor, logout.receipt, config, store) || ![401, 403].includes(logout.receipt.status ?? 0)) {
            result.outcome = "inconclusive"; result.issue = issue(stage);
          } else {
            try { jsonBody(logout.receipt); } catch { result.outcome = "inconclusive"; result.issue = issue(stage); }
          }
        }
      } catch (error) { result.outcome = "failed"; result.issue = issue(stage, error); stopped = recordBudgetFailure(error); }
      actors.push(result); store.event("session_protocol_actor_checked", result);
      if (stopped) break;
    }
    if (actors.some(actor => actor.outcome === "failed")) status = "failed";
    else if (actors.some(actor => actor.outcome === "inconclusive")) status = "partial";
    timeBudget?.assertWork("session-check.complete");
  } catch (error) {
    status = "failed";
    recordBudgetFailure(error);
    const failure = issue("host-setup", error);
    store.set("failure", failure.reason); store.event("session_protocol_check_failure", failure);
  } finally {
    try { broker?.close(); }
    catch (error) { status = "failed"; recordBudgetFailure(error); const failure = issue("host-close", error); store.set("failure", failure.reason); store.event("session_protocol_check_failure", failure); }
    if (timeBudget) {
      try { timeBudget.assertWork("session-check.finish"); timeBudget.checkpoint(); }
      catch (error) { status = "failed"; recordBudgetFailure(error); const failure = issue("host-finish", error); if (!store.get("failure")) store.set("failure", failure.reason); store.event("session_protocol_check_failure", failure); }
      finally { timeBudget.close(); }
    }
  }
  try {
    const summary = store.finish(status);
    const report = verifyRun(store.id);
    const result = { schemaVersion: 1, kind: "owned-session-protocol-check", runId: store.id, status: summary.status, mode: "session-validation",
      executionSource, selectedActorIds: ids, actors, minimumTargetRequests: minimum, modelUsed: false, applicationCasesExecuted: false,
      scope: "configured-owned-account-lifecycle-and-identity-endpoint-only; not universal revocation, vulnerability acceptance or application coverage",
      summary, report };
    writeJson(join(store.dir, "session-check.json"), result);
    return result;
  } finally { try { store.close(); } finally { release?.(); } }
}

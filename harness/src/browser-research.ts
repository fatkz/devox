import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { createBrowserSession, type BrowserSession, type BrowserSessionOptions } from "./browser-session";
import { spawnIsolatedWorker } from "./worker-isolation";
import { canonical } from "./skill-review";
import { directory, inside, newId } from "./paths";
import { timeBudgetFor } from "./time-budget";
import type { HttpBroker } from "./broker";
import type { RunStore } from "./store";
import type { Receipt, RequestSpec, Role } from "./types";
import type { BrowserConditions, BrowserOperation, BrowserTargetInput } from "./browser-research-types";
import { assertBrowserOperation, browserDeliveryComplete, toBrowserObservation } from "./browser-research-evidence";

export interface BrowserExecutionOptions {
  spawnWorker?: BrowserSessionOptions["spawnWorker"];
  /** Parent-selected logical workspace; needed by an already-bound SSH connection. */
  workspace?: string;
  signal?: AbortSignal;
}
function receiptMap(store: RunStore): Map<string, Receipt> {
  return new Map((store.db.query("SELECT id,payload FROM receipts").all() as { id: string; payload: string }[]).map(row => [row.id, JSON.parse(row.payload) as Receipt]));
}
export async function runBrowserOperation(store: RunStore, broker: HttpBroker, input: BrowserTargetInput, role: Role, phase: string, conditions: BrowserConditions | null, settleMs: number, options: BrowserExecutionOptions = {}): Promise<BrowserOperation> {
  if (!store.config.browser) throw new Error("Browser capability was not approved");
  const target = store.config.targets.find(item => item.id === input.target);
  if (!target || !["anonymous", ...store.config.actors.map(item => item.id)].includes(input.actor) || typeof input.path !== "string" || input.path.length > 8192 || !input.path.startsWith("/") || input.path.startsWith("//") || /[\\\x00-\x1f\x7f#]/.test(input.path)) throw new Error("Invalid browser target/actor/path");
  const url = new URL(input.path, target.origin);
  if (url.origin !== target.origin) throw new Error("Browser navigation left its bound target");
  if (role === "researcher" && conditions !== null || role === "validator" && conditions === null) throw new Error("Browser checker conditions are host-only");
  store.bindBrowserEvidence();
  const operation: BrowserOperation = {
    schemaVersion: 1, id: newId("browserop"), sessionId: newId("browser"), runId: store.id, generation: store.generation,
    role, phase, target: input.target, actor: input.actor, operation: "navigate-and-snapshot", path: input.path, requestedUrl: url.href,
    startedAt: new Date().toISOString(), finishedAt: new Date().toISOString(), browserVersion: null,
    conditions: conditions ? { ...conditions, challenge: { ...conditions.challenge } } : null,
    navigationComplete: false, snapshotComplete: false, shutdownComplete: false, snapshotRedacted: false, snapshot: null,
    evidence: { traffic: [], unsupported: [], eligibleAtObservation: false, stableThroughShutdown: false, completeness: "quiescent-operation-boundary-not-all-future-page-activity" },
    deliveryComplete: false, error: null,
  };
  const pending = new Set<Promise<unknown>>(), requestReceipts = new Map<string, string>();
  let session: BrowserSession | undefined, ownedWorkspace: string | undefined;
  let window: ReturnType<NonNullable<ReturnType<typeof timeBudgetFor>>["targetWindow"]> | undefined;
  const failure = (error: unknown, stage: string): void => {
    const safe = broker.redactBrowserObservation(error instanceof Error ? error.message : String(error));
    operation.error = operation.error === null ? `${stage}: ${safe}` : `${operation.error}; ${stage}: ${safe}`;
  };
  try {
    if (!options.spawnWorker && process.platform !== "linux") throw new Error("Browser requires an admitted Linux worker backend");
    const spec: RequestSpec = { target: input.target, actor: input.actor, path: input.path, method: "GET" };
    window = timeBudgetFor(store)?.targetWindow(spec, role, phase);
    const signal = options.signal && window ? AbortSignal.any([options.signal, window.signal]) : options.signal ?? window?.signal;
    signal?.throwIfAborted();
    const remaining = Math.max(1, Math.min(window?.check() ?? 120000, 120000));
    const workspace = options.workspace ? inside(options.workspace) : ownedWorkspace = mkdtempSync(join(directory("harness/workspaces"), "browser-"));
    session = await createBrowserSession({
      workspace, signal, startupTimeoutMs: Math.min(30000, remaining), operationTimeoutMs: Math.min(60000, remaining),
      requestTimeoutMs: Math.min(15000, Math.max(1, Math.ceil(store.config.timeoutSeconds * 1000))), lifetimeMs: remaining,
      maxRequests: Math.min(256, store.config.maxRequests), maxResponseBytes: 1048576, maxRequestBytes: 262144, maxDomChars: 65536,
      spawnWorker: worker => (options.spawnWorker ?? spawnIsolatedWorker)({ ...worker, workspaceAccess: "read-only" }),
      request: (request, requestSignal) => {
        const promise = broker.browserRequest(request, { target: input.target, actor: input.actor, operationId: operation.id, sessionId: operation.sessionId }, role, phase, requestSignal).then(response => {
          requestReceipts.set(request.requestId, response.receiptId);
          return response;
        });
        pending.add(promise);
        void promise.then(() => pending.delete(promise), () => pending.delete(promise));
        return promise;
      },
    });
    operation.browserVersion = session.browserVersion;
    await session.navigate(url.href, { signal });
    operation.navigationComplete = true;
    if (settleMs > 0) await Bun.sleep(settleMs);
    window?.check(); signal?.throwIfAborted();
    const proof = await session.snapshot({ signal });
    operation.snapshotComplete = true;
    const safe = { ...proof.value, url: broker.redactBrowserObservation(proof.value.url), title: broker.redactBrowserObservation(proof.value.title), text: broker.redactBrowserObservation(proof.value.text), dom: broker.redactBrowserObservation(proof.value.dom) };
    operation.snapshotRedacted = canonical(safe) !== canonical(proof.value);
    operation.snapshot = safe;
  } catch (error) { failure(error, "operation"); }
  finally {
    if (session) {
      const before = session.evidence();
      operation.evidence.eligibleAtObservation = before.evidenceEligible;
      try { await session.close(); operation.shutdownComplete = true; } catch (error) { failure(error, "shutdown"); }
      await Promise.allSettled([...pending]);
      const after = session.evidence();
      // Correlate actual late broker receipts after cancellation. This adds no
      // delivery acknowledgement or invented status to the worker's observation.
      operation.evidence.traffic = after.traffic.map(item => ({ ...item, ...(item.receiptId || !requestReceipts.has(item.requestId) ? {} : { receiptId: requestReceipts.get(item.requestId)! }) }));
      operation.evidence.unsupported = [...after.unsupported];
      operation.evidence.stableThroughShutdown = canonical(before.traffic) === canonical(operation.evidence.traffic) && canonical(before.unsupported) === canonical(after.unsupported);
    } else await Promise.allSettled([...pending]);
    try { window?.dispose(); } catch (error) { failure(error, "time-window cleanup"); }
    if (ownedWorkspace) try { rmSync(ownedWorkspace, { recursive: true, force: true }); } catch (error) { failure(error, "workspace cleanup"); }
  }
  operation.finishedAt = new Date().toISOString();
  const receipts = receiptMap(store);
  operation.deliveryComplete = browserDeliveryComplete(operation, receipts);
  assertBrowserOperation(operation, store.config, receipts, path => readFileSync(inside(join(store.dir, path))));
  store.browserOperation(operation);
  return operation;
}
export async function browserTarget(store: RunStore, broker: HttpBroker, input: BrowserTargetInput, phase: string, options: BrowserExecutionOptions = {}, signal?: AbortSignal): Promise<Record<string, unknown>> {
  const combined = signal && options.signal ? AbortSignal.any([signal, options.signal]) : signal ?? options.signal;
  const operation = await runBrowserOperation(store, broker, input, "researcher", phase, null, 100, { ...options, signal: combined });
  return toBrowserObservation(operation, receiptMap(store));
}

import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { HttpBroker, type HttpBrokerOptions } from "../src/broker";
import { parseConfig } from "../src/config";
import { executeValidation, type RunExecutionContext } from "../src/controller";
import { ModelLedger } from "../src/model-ledger";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { isolateProcess, ROOT, STATE } from "../src/paths";
import { verifyRun } from "../src/report";
import { RunStore } from "../src/store";
import type { BudgetClock } from "../src/time-budget";
import type { RunConfig } from "../src/types";

// Actual recipe controller, session/broker/workflow/reset/state/checker/seals.
// Synthetic target callbacks and host clocks only; no sockets, SDK or inference.
const dirs = new Set<string>(), programs = new Set<string>(), restorers: (() => void)[] = [];
afterEach(() => {
  for (const restore of restorers.splice(0)) restore();
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true }); dirs.clear();
  try { const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true });
    try { for (const program of programs) { db.query("DELETE FROM dispatches WHERE program=?").run(program); db.query("DELETE FROM policies WHERE program=?").run(program); } } finally { db.close(); }
  } catch { /* Early admission failure may never create a traffic database. */ }
  programs.clear();
});
function clock(): BudgetClock & { advance(ms: number): void } {
  let wall = Date.parse("2026-10-26T00:00:00Z"), mono = 100;
  return { wallNow: () => wall, monotonicNow: () => mono, advance(ms) { wall += ms; mono += ms; } };
}
function setup(budget?: { maxSeconds: number; cleanupSeconds?: number }) {
  isolateProcess(); const fixture = createOfflineSystemFixture("vulnerable"), time = clock();
  const before = Object.fromEntries(Object.keys(fixture.env).map(key => [key, process.env[key]])); Object.assign(process.env, fixture.env);
  restorers.push(() => { for (const [key, value] of Object.entries(before)) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } });
  const config = parseConfig({ ...fixture.config, model: undefined, ...(budget ? { timeBudget: { schemaVersion: 1, ...budget } } : {}) }); programs.add(config.programId);
  const observed: { method: string; path: string; wall: number }[] = [];
  const context = (options: { afterCreate?: () => void; afterReset?: (count: number) => void; onRunStarted?: () => void } = {}): RunExecutionContext => {
    let resetCount = 0;
    const transport: NonNullable<HttpBrokerOptions["transport"]> = async (...args) => {
      const result = await fixture.targetTransport(...args); observed.push({ method: args[2], path: args[0].pathname, wall: time.wallNow() });
      if (args[2] === "POST" && args[0].pathname === "/objects") options.afterCreate?.();
      if (args[2] === "POST" && args[0].pathname === "/__lab/reset") options.afterReset?.(++resetCount);
      return result;
    };
    return { timeBudgetClock: time, onRunStarted: id => { dirs.add(join(ROOT, "harness/runs", id)); options.onRunStarted?.(); },
      brokerFactory: (input, store) => new HttpBroker(input, store, { transport }) };
  };
  return { fixture, config, time, context, observed };
}
function report(summary: Record<string, unknown>): any { return verifyRun(String(summary.runId)); }
function readRun(runId: string): { meta: Record<string, string>; events: { kind: string; data: any }[]; receipts: any[] } {
  const db = new Database(join(ROOT, "harness/runs", runId, "run.sqlite"), { create: false, readonly: true });
  try { return { meta: Object.fromEntries((db.query("SELECT key,value FROM meta").all() as { key: string; value: string }[]).map(row => [row.key, row.value])),
    events: (db.query("SELECT kind,data FROM events ORDER BY seq").all() as { kind: string; data: string }[]).map(row => ({ kind: row.kind, data: JSON.parse(row.data) })),
    receipts: (db.query("SELECT payload FROM receipts ORDER BY rowid").all() as { payload: string }[]).map(row => JSON.parse(row.payload)) }; } finally { db.close(); }
}
function sealedNoModel(result: any): void { expect(result.eventSealVerified).toBe(true); expect(result.recordsSealVerified).toBe(true); expect(result.modelAttempts).toHaveLength(0); }

test("optional budget absence preserves recipe acceptance, reset/state proofs and old report shape", async () => {
  const f = setup(), summary = await executeValidation(f.config, undefined, f.context()), result = report(summary);
  expect(summary.status).toBe("completed"); expect(result.accepted).toHaveLength(1); expect(result.targetState.verified).toBe(true); expect(result.labReset.verified).toBe(true);
  expect(Object.hasOwn(result, "timeBudget")).toBe(false); expect(readRun(String(summary.runId)).meta.time_budget).toBeUndefined();
  expect(f.fixture.statistics.modelCallbacks).toBe(0); expect(f.fixture.statistics.networkCalls).toBe(0); sealedNoModel(result);
});

test("expiry in the host start callback prevents all physical setup and leaves cases unknown", async () => {
  const f = setup({ maxSeconds: 1 }), summary = await executeValidation(f.config, undefined, f.context({ onRunStarted: () => f.time.advance(1100) })), result = report(summary);
  expect(summary.status).toBe("failed"); expect(summary.failureKind).toBe("time_budget:exhausted"); expect(f.observed).toHaveLength(0); expect(f.fixture.statistics.targetCallbacks).toBe(0);
  expect(result.accepted).toHaveLength(0); expect(result.cases.every((entry: any) => entry.state === "not_attempted")).toBe(true); expect(result.coverage.resolvedCases).toBe(0);
  expect(result.timeBudget.bound).toBe(true); expect(result.timeBudget.clockSource).toBe("injected-host-test-clock"); expect(result.timeBudget.controllerStop.code).toBe("exhausted");
  expect(result.timeBudget.assurance).toContain("not-independent-time-attestation"); sealedNoModel(result);
});

test("normal bounded recipe execution completes with accepted case and verified cleanup/state observations", async () => {
  const f = setup({ maxSeconds: 30, cleanupSeconds: 2 }), summary = await executeValidation(f.config, undefined, f.context()), result = report(summary);
  expect(summary.status).toBe("completed"); expect(result.accepted).toHaveLength(1); expect(result.targetState.verified).toBe(true); expect(result.labReset.verified).toBe(true);
  expect(f.fixture.statistics.resetCalls).toBe(2); expect(f.fixture.statistics.objectsCreated).toBe(1); expect(f.fixture.statistics.networkCalls).toBe(0);
  const state = result.timeBudget.recordedState; expect(result.timeBudget.bound).toBe(true); expect(result.timeBudget.controllerStop).toBeNull(); expect(state.cleanup.status).toBe("closed");
  expect(state.cleanup.deadlineWallMs).toBe(state.deadlineWallMs + 2000); expect(state.mainClosed).toBe(true); sealedNoModel(result);
});

test("post-mutation expiry retains error evidence and permits only bounded reset/state cleanup", async () => {
  const f = setup({ maxSeconds: 1, cleanupSeconds: 2 }), summary = await executeValidation(f.config, undefined, f.context({ afterCreate: () => f.time.advance(1100) })), result = report(summary), run = readRun(String(summary.runId));
  expect(summary.status).toBe("failed"); expect(result.failureKind).toBe("time_budget:exhausted"); expect(result.accepted).toHaveLength(0); expect(result.coverage.resolvedCases).toBe(0);
  expect(f.fixture.statistics.objectsCreated).toBe(1); expect(f.fixture.statistics.resetCalls).toBe(2); expect(f.fixture.statistics.anonymousObjectReads).toBe(0);
  expect(run.events.some(event => event.kind === "workflow_step_intent" && event.data.mutation === true)).toBe(true);
  const mutation = run.receipts.find(receipt => receipt.request.method === "POST" && receipt.request.path === "/objects"); expect(mutation).toBeTruthy(); expect(mutation.error).toBeTruthy();
  expect(run.receipts.every(receipt => receipt.role === "validator")).toBe(true); expect(f.fixture.statistics.modelCallbacks).toBe(0);
  const afterExpiry = f.observed.filter(call => call.wall >= result.timeBudget.recordedState.deadlineWallMs);
  expect(afterExpiry.length).toBeGreaterThan(0); expect(afterExpiry.every(call => ["/whoami", "/__lab/reset", "/meta"].includes(call.path))).toBe(true);
  const state = result.timeBudget.recordedState; expect(state.cleanup.status).toBe("closed"); expect(state.cleanup.deadlineWallMs).toBe(state.deadlineWallMs + 2000);
  expect(afterExpiry.every(call => call.wall < state.cleanup.deadlineWallMs)).toBe(true); expect(result.targetState.verified).toBe(true); expect(result.labReset.verified).toBe(true);
  expect(run.events.filter(event => event.kind === "run_time_budget_stopped")).toHaveLength(1); expect(result.timeBudget.controllerStop.phase).toBe("work"); sealedNoModel(result);
});

test("zero cleanup extension cannot reset after expiry or claim complete selected state", async () => {
  const f = setup({ maxSeconds: 1, cleanupSeconds: 0 }), summary = await executeValidation(f.config, undefined, f.context({ afterCreate: () => f.time.advance(1100) })), result = report(summary), run = readRun(String(summary.runId));
  expect(summary.status).toBe("failed"); expect(result.failureKind).toBe("time_budget:exhausted"); expect(result.cleanupFailureKind).toBe("time_budget:exhausted"); expect(result.cleanupFailure).toBeTruthy();
  expect(f.fixture.statistics.resetCalls).toBe(1); expect(f.fixture.statistics.objectsCreated).toBe(1); expect(result.labReset.verified).toBe(false); expect(result.targetState.verified).toBe(false);
  expect(f.observed.filter(call => call.wall >= result.timeBudget.recordedState.deadlineWallMs)).toHaveLength(0); expect(result.accepted).toHaveLength(0); expect(result.coverage.resolvedCases).toBe(0);
  expect(run.events.filter(event => event.kind === "run_time_budget_stopped")).toHaveLength(1); sealedNoModel(result);
});

test("normal after-reset expiry is a cleanup failure with no automatic third reset or false state proof", async () => {
  const f = setup({ maxSeconds: 1, cleanupSeconds: 2 }), summary = await executeValidation(f.config, undefined, f.context({ afterReset: count => { if (count === 2) f.time.advance(4000); } }));
  const result = report(summary), run = readRun(String(summary.runId));
  expect(summary.status).toBe("failed"); expect(f.fixture.statistics.resetCalls).toBe(2); expect(f.fixture.statistics.modelCallbacks).toBe(0);
  expect(result.cleanupFailureKind).toBe("time_budget:exhausted"); expect(result.cleanupFailure).toBeTruthy();
  expect(result.timeBudget.recordedState.stop.scope).toBe("cleanup"); expect(result.timeBudget.controllerStop.phase).toBe("cleanup");
  expect(result.targetState.verified).toBe(false); expect(result.labReset.verified).toBe(false);
  expect(run.events.some(event => event.kind === "validation_recorded" && event.data.verdict === "confirmed")).toBe(true);
  expect(run.events.filter(event => event.kind === "run_time_budget_stopped")).toHaveLength(1); sealedNoModel(result);
});

test("resuming an expired reset-free run retains its deadline and admits no new physical work", async () => {
  const f = setup({ maxSeconds: 1 }), config = parseConfig({ ...f.config, labReset: undefined, targetState: undefined });
  const first = await executeValidation(config, undefined, f.context({ onRunStarted: () => f.time.advance(1100) })), before = report(first); f.time.advance(5000);
  const second = await executeValidation(config, String(first.runId), f.context()), after = report(second);
  expect(first.status).toBe("failed"); expect(second.status).toBe("failed"); expect(f.observed).toHaveLength(0);
  expect(after.timeBudget.recordedState.deadlineWallMs).toBe(before.timeBudget.recordedState.deadlineWallMs); expect(after.timeBudget.recordedState.remainingMs).toBe(0); expect(after.timeBudget.bound).toBe(true);
  expect(after.cases.every((entry: any) => entry.state === "not_attempted")).toBe(true); expect(after.coverage.resolvedCases).toBe(0); sealedNoModel(after);
});

test("time config bounds, unknown fields and unauthorized cleanup extensions reject before execution", () => {
  const f = setup();
  for (const timeBudget of [{ schemaVersion: 2, maxSeconds: 1 }, { schemaVersion: 1, maxSeconds: 0 }, { schemaVersion: 1, maxSeconds: 0.5 }, { schemaVersion: 1, maxSeconds: 86401 },
    { schemaVersion: 1, maxSeconds: 1, cleanupSeconds: -1 }, { schemaVersion: 1, maxSeconds: 1, cleanupSeconds: 61 }, { schemaVersion: 1, maxSeconds: 1, cleanupSeconds: 0.5 }, { schemaVersion: 1, maxSeconds: 1, unknown: true }]) expect(() => parseConfig({ ...f.config, timeBudget })).toThrow();
  expect(() => parseConfig({ ...f.config, labReset: undefined, timeBudget: { schemaVersion: 1, maxSeconds: 1, cleanupSeconds: 1 } })).toThrow("explicit operator-owned");
  expect(parseConfig({ ...f.config, timeBudget: { schemaVersion: 1, maxSeconds: 1 } }).timeBudget!.cleanupSeconds).toBe(0);
});

test("raw sealed time-budget metadata tampering invalidates the finished evidence record", async () => {
  const f = setup({ maxSeconds: 30, cleanupSeconds: 2 }), summary = await executeValidation(f.config, undefined, f.context()); sealedNoModel(report(summary));
  const db = new Database(join(ROOT, "harness/runs", String(summary.runId), "run.sqlite"), { create: false, readwrite: true });
  try { const state = JSON.parse((db.query("SELECT value FROM meta WHERE key='time_budget'").get() as { value: string }).value); state.remainingMs++; db.query("UPDATE meta SET value=? WHERE key='time_budget'").run(JSON.stringify(state)); } finally { db.close(); }
  expect(() => verifyRun(String(summary.runId))).toThrow();
});

test("a budgeted durable model reservation without the budget binding cannot verify as sealed execution", () => {
  const f = setup({ maxSeconds: 1 }), config = { ...f.config, labReset: undefined, targetState: undefined, model: f.fixture.config.model } as RunConfig, store = new RunStore(config); dirs.add(store.dir);
  try { const ledger = new ModelLedger(store, config.model!); ledger.reserve({ inputTokens: 5, outputTokens: 2, purpose: "synthetic-unbound-admission", model: config.model!.id }); store.finish("failed"); } finally { store.close(); }
  expect(() => verifyRun(store.id)).toThrow("durable time budget binding"); expect(f.fixture.statistics.modelCallbacks).toBe(0); expect(f.fixture.statistics.targetCallbacks).toBe(0);
});

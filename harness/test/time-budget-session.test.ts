import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { HttpBroker, type ResponseData } from "../src/broker";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { ROOT, STATE, readProject } from "../src/paths";
import { verifyRun } from "../src/report";
import { SessionError } from "../src/session";
import { checkSessions, type SessionCheckBroker } from "../src/session-runner";
import { timeBudgetFor, TimeBudgetError, type BudgetClock, type RunTimeBudget } from "../src/time-budget";
import type { RunConfig } from "../src/types";

// Mechanical session validation with real broker/session/RunStore/seals and
// injected numeric-loopback callbacks/host clocks. No sockets, SDK or model.
class Clock implements BudgetClock {
  private readonly start = performance.now(); private wallOffset = 0; private monoOffset = 0;
  constructor(private readonly realtime = false) {}
  wallNow = (): number => Date.parse("2026-10-26T00:00:00Z") + this.wallOffset + (this.realtime ? performance.now() - this.start : 0);
  monotonicNow = (): number => 100 + this.monoOffset + (this.realtime ? performance.now() - this.start : 0);
  advance(ms: number): void { this.wallOffset += ms; this.monoOffset += ms; }
  regressWall(ms: number): void { this.wallOffset -= ms; }
}
const paths = new Set<string>(), programs = new Set<string>(), saved = new Map<string, string | undefined>();
afterEach(() => {
  for (const path of paths) rmSync(path, { recursive: true, force: true }); paths.clear();
  try { const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true }); try { for (const program of programs) { db.query("DELETE FROM dispatches WHERE program=?").run(program); db.query("DELETE FROM policies WHERE program=?").run(program); } } finally { db.close(); } } catch {}
  programs.clear(); for (const [key, value] of saved) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } saved.clear();
});
function setup(maxSeconds = 30, realtime = false, noBudget = false) {
  const fixture = createOfflineSystemFixture("fixed"); for (const [key, value] of Object.entries(fixture.env)) { if (!saved.has(key)) saved.set(key, process.env[key]); process.env[key] = value; }
  const config: RunConfig = { ...fixture.config, ...(noBudget ? {} : { timeBudget: { schemaVersion: 1, maxSeconds, cleanupSeconds: 2 } }) }; programs.add(config.programId);
  return { fixture, config, clock: new Clock(realtime) };
}
function track(result: any): any { paths.add(join(ROOT, "harness/runs", result.runId)); return result; }
function records(id: string): { meta: Record<string, string>; events: any[]; receipts: any[] } {
  const db = new Database(join(ROOT, "harness/runs", id, "run.sqlite"), { create: false, readonly: true });
  try { return { meta: Object.fromEntries((db.query("SELECT key,value FROM meta").all() as any[]).map(row => [row.key, row.value])), events: (db.query("SELECT kind,data FROM events ORDER BY seq").all() as any[]).map(row => ({ kind: row.kind, data: JSON.parse(row.data) })), receipts: (db.query("SELECT payload FROM receipts ORDER BY rowid").all() as any[]).map(row => JSON.parse(row.payload)) }; } finally { db.close(); }
}
function sealed(result: any): void { expect(result.report.eventSealVerified).toBe(true); expect(result.report.recordsSealVerified).toBe(true); expect(result.report.cases).toEqual([]); expect(result.report.accepted).toEqual([]); expect(result.report.modelAttempts).toEqual([]); expect(result.modelUsed).toBe(false); }
const response = (value: unknown): ResponseData => ({ status: 200, headers: { "content-type": "application/json" }, rawHeaders: ["Content-Type", "application/json"], body: Buffer.from(JSON.stringify(value)) });

test("full reset-enabled configuration derives a reset-free session run with the same main allowance and no cleanup extension", async () => {
  const f = setup(), original = JSON.stringify(f.config); let derived: RunConfig | undefined;
  const result = track(await checkSessions(f.config, { actorIds: ["owner"], timeBudgetClock: f.clock, brokerFactory: (config, store) => { derived = config; return new HttpBroker(config, store, { transport: f.fixture.targetTransport }); } })) as any;
  expect(result.status).toBe("completed"); expect(result.actors[0].outcome).toBe("passed"); expect(derived!.timeBudget).toEqual({ schemaVersion: 1, maxSeconds: 30, cleanupSeconds: 0 });
  const persisted = JSON.parse(readProject(join(ROOT, "harness/runs", result.runId, "config.private.json")));
  for (const field of ["labReset", "targetState", "model", "apiSpec"] as const) { expect(derived![field]).toBeUndefined(); expect(Object.hasOwn(persisted, field)).toBe(false); }
  expect(derived!.cases).toEqual([]); expect(derived!.skillIds).toEqual([]); expect(derived!.profile).toBe("baseline"); expect(JSON.stringify(f.config)).toBe(original);
  expect(f.fixture.statistics.resetCalls).toBe(0); expect(f.fixture.statistics.objectsCreated).toBe(0); expect(f.fixture.statistics.modelCallbacks).toBe(0); expect(f.fixture.statistics.networkCalls).toBe(0);
  expect(result.report.timeBudget.bound).toBe(true); expect(result.report.timeBudget.policy.cleanupSeconds).toBe(0); expect(result.report.timeBudget.recordedState.cleanup).toBeNull(); expect(result.report.timeBudget.clockSource).toBe("injected-host-test-clock"); expect(result.executionSource).toBe("host-injected-broker-factory"); expect(result.report.hostExecutionOverrides).toBe("injected-host-test"); sealed(result);
});

test("expiry after broker setup permits no lifecycle calls and seals an explicit budget issue", async () => {
  const f = setup(1);
  const result = track(await checkSessions(f.config, { actorIds: ["owner"], timeBudgetClock: f.clock, brokerFactory: (config, store) => { const broker = new HttpBroker(config, store, { transport: f.fixture.targetTransport }); f.clock.advance(1100); return broker; } })) as any;
  expect(result.status).toBe("failed"); expect(result.actors[0].issue.code).toBe("time_budget:exhausted"); expect(result.actors[0].issue.stage).toBe("login"); expect(f.fixture.statistics.targetCallbacks).toBe(0); expect(records(result.runId).receipts).toEqual([]);
  expect(result.report.failureKind).toBe("time_budget:exhausted"); expect(result.report.timeBudget.controllerStop.code).toBe("exhausted"); expect(result.report.timeBudget.recordedState.remainingMs).toBe(0); expect(result.report.timeBudget.recordedState.cleanup).toBeNull(); sealed(result);
});

test("late observed login response cannot open identity/refresh/logout work or install credentials", async () => {
  const f = setup(1);
  const result = track(await checkSessions(f.config, { actorIds: ["owner"], timeBudgetClock: f.clock, brokerFactory: (config, store) => new HttpBroker(config, store, { transport: async (...args) => { const value = await f.fixture.targetTransport(...args); if (args[0].pathname === "/auth/login") f.clock.advance(1100); return value; } }) })) as any;
  expect(result.status).toBe("failed"); expect(result.actors[0].issue.code).toBe("time_budget:exhausted"); expect(f.fixture.statistics.calls.map(call => call.path)).toEqual(["/auth/login"]); expect(result.actors[0].loginIdentityReceiptId).toBeNull();
  const run = records(result.runId); expect(run.receipts).toHaveLength(1); expect(run.receipts[0].status).toBe(200); expect(run.receipts[0].error).toBeTruthy(); expect(run.receipts[0].redaction.kind).toBe("session-lifecycle");
  for (const secret of f.fixture.privateSecrets()) expect(JSON.stringify(result) + readProject(join(ROOT, "harness/runs", result.runId, "session-check.json"))).not.toContain(secret); sealed(result);
});

test("uncooperative pending login is bounded and late resolution cannot alter sealed state after return", async () => {
  const f = setup(), gate = Promise.withResolvers<ResponseData>(), started = Promise.withResolvers<void>(); let budget: RunTimeBudget | undefined;
  const pending = checkSessions(f.config, { actorIds: ["owner"], timeBudgetClock: f.clock, brokerFactory: (config, store) => {
    budget = timeBudgetFor(store); return new HttpBroker(config, store, { transport: async () => { started.resolve(); return gate.promise; } });
  } });
  await started.promise; f.clock.advance(30050); expect(() => budget!.assertWork("session-fixture-deadline")).toThrow(TimeBudgetError);
  const result = track(await pending) as any;
  expect(result.status).toBe("failed"); expect(result.actors[0].issue.code).toBe("time_budget:exhausted"); const before = budget!.snapshot(), manifest = result.report.evidenceManifestDigest;
  gate.resolve(response({ access_token: "UNOBSERVED_LATE_ACCESS", refresh_token: "UNOBSERVED_LATE_REFRESH", expires_in: 300 })); await Bun.sleep(10);
  expect(budget!.snapshot()).toEqual(before); expect(verifyRun(result.runId).evidenceManifestDigest).toBe(manifest); expect(records(result.runId).receipts).toHaveLength(1); expect(readProject(join(ROOT, "harness/runs", result.runId, "session-check.json"))).not.toContain("UNOBSERVED_LATE_ACCESS"); sealed(result);
});

test("specific reconciliation errors remain actor issues even if final budget checkpoint observes expiry", async () => {
  const f = setup(1); let closed = 0;
  const fake: SessionCheckBroker = { sessionOperation: async () => { f.clock.advance(1100); throw new SessionError("reconciliation_required", "PRIVATE_RECONCILIATION_DETAIL"); }, request: async () => { throw new Error("No identity call is permitted"); }, logoutAndCheck: async () => { throw new Error("No logout call is permitted"); }, close: () => { closed++; } };
  const result = track(await checkSessions(f.config, { actorIds: ["owner"], timeBudgetClock: f.clock, brokerFactory: () => fake })) as any;
  expect(result.status).toBe("failed"); expect(result.actors[0].issue.code).toBe("reconciliation_required"); expect(result.report.failureKind).toBe("time_budget:exhausted"); expect(JSON.stringify(result)).not.toContain("PRIVATE_RECONCILIATION_DETAIL"); expect(closed).toBe(1); expect(f.fixture.statistics.targetCallbacks).toBe(0); sealed(result);
});

test("invalid or regressed injected clocks fail with typed sealed reports and zero physical work", async () => {
  const invalid = setup(); let created = 0;
  const bad = track(await checkSessions(invalid.config, { actorIds: ["owner"], timeBudgetClock: { wallNow: () => NaN, monotonicNow: () => 0 }, brokerFactory: () => { created++; throw new Error("must not construct a broker"); } })) as any;
  expect(created).toBe(0); expect(bad.status).toBe("failed"); expect(bad.report.failureKind).toBe("time_budget:clock-invalid"); expect(bad.report.timeBudget.bound).toBe(false); expect(bad.report.timeBudget.clockSource).toBe("injected-host-test-clock"); sealed(bad);
  const f = setup(), result = track(await checkSessions(f.config, { actorIds: ["owner"], timeBudgetClock: f.clock, brokerFactory: (config, store) => { const broker = new HttpBroker(config, store, { transport: f.fixture.targetTransport }); f.clock.regressWall(1000); return broker; } })) as any;
  expect(result.status).toBe("failed"); expect(result.actors[0].issue.code).toBe("time_budget:clock-regressed"); expect(f.fixture.statistics.targetCallbacks).toBe(0); expect(result.report.timeBudget.recordedState.clockFault).toBe("clock-regressed"); sealed(result);
});

test("successful checks close timers before sealing without any later metadata or event changes", async () => {
  const f = setup(); let budget: RunTimeBudget | undefined;
  const result = track(await checkSessions(f.config, { actorIds: ["owner"], timeBudgetClock: f.clock, brokerFactory: (config, store) => { budget = timeBudgetFor(store); return new HttpBroker(config, store, { transport: f.fixture.targetTransport }); } })) as any;
  const state = budget!.snapshot(), before = records(result.runId), digest = result.report.evidenceManifestDigest; f.clock.advance(60000); await Bun.sleep(10);
  expect(budget!.snapshot()).toEqual(state); expect(records(result.runId)).toEqual(before); expect(verifyRun(result.runId).evidenceManifestDigest).toBe(digest); expect(result.status).toBe("completed"); sealed(result);
});

test("no-budget configuration preserves default metadata shape and the existing factory execution-source label", async () => {
  const f = setup(30, false, true), result = track(await checkSessions(f.config, { actorIds: ["owner"], brokerFactory: (config, store) => new HttpBroker(config, store, { transport: f.fixture.targetTransport }) })) as any;
  expect(result.status).toBe("completed"); expect(result.executionSource).toBe("host-injected-broker-factory"); expect(Object.hasOwn(result.report, "timeBudget")).toBe(false); expect(records(result.runId).meta.time_budget).toBeUndefined(); expect(records(result.runId).meta.time_budget_clock_source).toBeUndefined(); expect(f.fixture.statistics.resetCalls).toBe(0); expect(f.fixture.statistics.modelCallbacks).toBe(0); sealed(result);
});

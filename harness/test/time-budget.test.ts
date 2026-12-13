import { afterEach, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { finishedRunRecordsDigest, RunStore } from "../src/store";
import { initializeTimeBudget, timeBudgetFor, RunTimeBudget, TimeBudgetError, type BudgetClock, type TimeBudgetConfig } from "../src/time-budget";
import type { RequestSpec, RunConfig } from "../src/types";
import { newId } from "../src/paths";

// Deterministic host clocks, real project-local SQLite, and no target/model I/O.
const stores = new Set<RunStore>(), budgets = new Set<RunTimeBudget>(), paths = new Set<string>();
afterEach(() => { for (const budget of budgets) budget.close(); budgets.clear(); for (const store of stores) store.close(); stores.clear(); for (const path of paths) rmSync(path, { recursive: true, force: true }); paths.clear(); });
class FakeClock implements BudgetClock {
  wall = 100000; mono = 1000;
  wallNow(): number { return this.wall; }
  monotonicNow(): number { return this.mono; }
  advance(ms: number): void { this.wall += ms; this.mono += ms; }
}
function config(timeBudget?: TimeBudgetConfig, reset = true): RunConfig {
  return { schemaVersion: 1, programId: newId("time_fixture"), profile: "baseline", objective: "Synthetic clock boundary fixture", targets: [{ id: "lab", origin: "http://127.0.0.1:1", pathPrefixes: ["/"], methods: ["GET", "POST", "DELETE"], allowLocal: true }],
    actors: [{ id: "owner", userId: "u1", tenantId: "t1", role: "owner", identityPath: "/whoami", identityFields: { userId: "/id", tenantId: "/tenant", role: "/role" }, session: { schemaVersion: 1, target: "lab", mode: "bearer", accessTokenPointer: "/token", lifetimeSeconds: 3600, refreshSkewSeconds: 10, maxLifecycleRequests: 8, login: { path: "/auth/login", method: "POST", expectStatus: [200] }, refresh: { path: "/auth/refresh", method: "POST", expectStatus: [200] }, logout: { path: "/auth/logout", method: "DELETE", expectStatus: [204] } } },
      { id: "other", userId: "u2", tenantId: "t2", role: "owner", identityPath: "/whoami", identityFields: { userId: "/id", tenantId: "/tenant", role: "/role" } }],
    cases: [], rate: { globalRps: 10, perHostRps: 10 }, maxRequests: 30, timeoutSeconds: 2, knowledgeDb: ".state/harness/tests/time-budget-unused.db", skillIds: [],
    targetState: { schemaVersion: 1, id: "fixture-state", revision: "1", observations: [{ name: "state", request: { target: "lab", actor: "owner", path: "/state", method: "GET" }, expectStatus: [200], fingerprintPointers: ["/revision"] }] },
    ...(reset ? { labReset: { schemaVersion: 1, id: "fixture-reset", revision: "1", authorization: "operator-owned-loopback-lab", steps: [{ name: "reset", request: { target: "lab", actor: "owner", path: "/reset", method: "POST", body: { revision: "fixture" } }, expectStatus: [200] }], verification: [{ name: "verify", request: { target: "lab", actor: "owner", path: "/reset/verify", method: "GET" }, expectStatus: [200], expect: { "/reset": true } }] } } : {}),
    ...(timeBudget ? { timeBudget } : {}) } as RunConfig;
}
function setup(maxSeconds = 10, cleanupSeconds = 2, reset = true) {
  const runConfig = config({ schemaVersion: 1, maxSeconds, cleanupSeconds }, reset), clock = new FakeClock(), store = new RunStore(runConfig); stores.add(store); paths.add(store.dir);
  const budget = initializeTimeBudget(store, clock)!; budgets.add(budget); return { runConfig, clock, store, budget };
}
const phase = (name: string) => name + "_" + "a".repeat(32);
const errorCode = (callback: () => unknown): string => { try { callback(); throw new Error("Expected time-budget rejection"); } catch (error) { if (!(error instanceof TimeBudgetError)) throw error; return error.code; } };
const identity: RequestSpec = { target: "lab", actor: "owner", path: "/whoami", method: "GET" };

test("no configuration preserves old behavior with no budget metadata or event writes", () => {
  const store = new RunStore(config()); stores.add(store); paths.add(store.dir);
  const before = store.db.query("SELECT COUNT(*) AS n FROM events").get();
  expect(initializeTimeBudget(store, new FakeClock())).toBeUndefined(); expect(timeBudgetFor(store)).toBeUndefined(); expect(store.get("time_budget")).toBeNull(); expect(store.db.query("SELECT COUNT(*) AS n FROM events").get()).toEqual(before);
});

test("one shared helper conservatively charges anchored maximum wall or monotonic elapsed without rounding extensions", () => {
  const f = setup(); expect(timeBudgetFor(f.store)).toBe(f.budget); expect(f.budget.assertWork("start")).toBe(10000);
  f.clock.mono += 300.25; f.clock.wall += 100; expect(f.budget.assertWork("monotonic")).toBe(9699);
  f.clock.wall += 200.25; expect(f.budget.assertWork("wall catches up")).toBe(9699);
  f.clock.wall += 1000; expect(f.budget.assertWork("wall forward")).toBe(8699);
  expect(f.budget.snapshot().deadlineWallMs).toBe(110000); expect(f.budget.snapshot().remainingMs).toBe(8699.75);
  expect(errorCode(() => initializeTimeBudget(f.store, new FakeClock()))).toBe("invalid-config");
});

test("resume deducts downtime from stored remaining and never resets the original deadline", () => {
  const f = setup(); f.clock.advance(2250); f.budget.checkpoint(); const before = f.budget.snapshot();
  f.budget.close(); f.store.close(); stores.delete(f.store); f.clock.wall += 3000; f.clock.mono = 10;
  const resumed = new RunStore(f.runConfig, f.store.id); stores.add(resumed); const budget = initializeTimeBudget(resumed, f.clock)!; budgets.add(budget);
  expect(budget.assertWork("resume")).toBe(4750); expect(budget.snapshot().deadlineWallMs).toBe(before.deadlineWallMs); expect(budget.snapshot().startedWallMs).toBe(before.startedWallMs); expect(budget.snapshot().generation).toBe(2);
  f.clock.advance(4750); expect(errorCode(() => budget.assertWork("expired"))).toBe("exhausted");
  expect(budget.snapshot().stop?.code).toBe("exhausted"); expect(budget.snapshot().stop?.scope).toBe("work");
  expect(errorCode(() => budget.assertWork("expired again"))).toBe("exhausted");
  expect((resumed.db.query("SELECT COUNT(*) AS n FROM events WHERE kind='time_budget_stopped'").get() as { n: number }).n).toBe(1);
});

test("expired persisted budget is not replenished by a later resume", () => {
  const f = setup(1, 0); f.clock.advance(1000); f.budget.checkpoint(); f.budget.close(); f.store.close(); stores.delete(f.store); f.clock.wall += 5000; f.clock.mono = 0;
  const resumed = new RunStore(f.runConfig, f.store.id); stores.add(resumed); const budget = initializeTimeBudget(resumed, f.clock)!; budgets.add(budget);
  expect(budget.snapshot().remainingMs).toBe(0); expect(errorCode(() => budget.workWindow("model"))).toBe("exhausted");
});

test("wall or monotonic clock regression is durable and fails closed even after clock recovery", () => {
  for (const kind of ["wall", "mono"] as const) {
    const f = setup(); f.clock.advance(10); f.budget.checkpoint(); f.clock[kind] -= 1;
    expect(errorCode(() => f.budget.assertWork("regression"))).toBe("clock-regressed");
    expect(JSON.parse(f.store.get("time_budget")!).clockFault).toBe("clock-regressed"); f.clock.advance(100);
    expect(f.budget.snapshot().stop?.code).toBe("clock-regressed");
    expect(errorCode(() => f.budget.assertWork("recovered clock"))).toBe("clock-regressed"); expect(f.budget.snapshot().remainingMs).toBe(0);
  }
});

test("resume rejects a backward wall clock and preserves the fault in the current generation", () => {
  const f = setup(); f.clock.advance(100); f.budget.checkpoint(); f.budget.close(); f.store.close(); stores.delete(f.store); f.clock.wall -= 1; f.clock.mono = 0;
  const resumed = new RunStore(f.runConfig, f.store.id); stores.add(resumed);
  expect(errorCode(() => initializeTimeBudget(resumed, f.clock))).toBe("clock-regressed"); expect(JSON.parse(resumed.get("time_budget")!).generation).toBe(2);
});

test("invalid clock values and malformed persisted state cannot mint an allowance", () => {
  const f = setup(); f.clock.wall = NaN; expect(errorCode(() => f.budget.assertWork("invalid clock"))).toBe("clock-invalid");
  const other = setup(); other.budget.close(); other.store.set("time_budget", "{invalid"); other.store.close(); stores.delete(other.store);
  const resumed = new RunStore(other.runConfig, other.store.id); stores.add(resumed); expect(errorCode(() => initializeTimeBudget(resumed, other.clock))).toBe("invalid-state");
});

test("work and target windows abort on expiry; disposal removes timers without writing state", async () => {
  const f = setup(1, 0), window = f.budget.workWindow("provider"); expect(window.timeoutMs).toBe(1000); expect(window.signal.aborted).toBe(false);
  f.clock.advance(1000); expect(errorCode(() => window.check())).toBe("exhausted"); expect(window.signal.aborted).toBe(true); expect((window.signal.reason as TimeBudgetError).code).toBe("exhausted"); window.dispose();
  const g = setup(1, 0); g.clock.advance(999); const timed = g.budget.targetWindow(identity, "validator", phase("ordinary"));
  expect(timed.timeoutMs).toBe(1); await new Promise(resolve => setTimeout(resolve, 5)); expect(timed.signal.aborted).toBe(true); expect(g.budget.snapshot().stop?.code).toBe("exhausted"); timed.dispose();
});

test("explicit cleanup uses only the remaining main budget plus bounded extension and closes normal work", async () => {
  const f = setup(1, 2); f.clock.advance(1500); let calls = 0;
  await f.budget.withCleanup(async () => {
    calls++; expect(errorCode(() => f.budget.assertWork("model"))).toBe("cleanup-denied");
    const window = f.budget.targetWindow(f.runConfig.labReset!.steps[0].request, "validator", phase("lab_reset_after"));
    expect(window.timeoutMs).toBe(1500); f.clock.advance(1500); expect(errorCode(() => window.check())).toBe("exhausted"); window.dispose();
  });
  expect(calls).toBe(1); expect(f.budget.snapshot().cleanup!.deadlineWallMs).toBe(103000); expect(f.budget.snapshot().cleanup!.status).toBe("closed");
  expect(f.budget.snapshot().stop?.scope).toBe("cleanup");
  expect(errorCode(() => f.budget.assertWork("after cleanup"))).toBe("cleanup-denied");
  await expect(f.budget.withCleanup(async () => { calls++; })).rejects.toMatchObject({ code: "cleanup-denied" }); expect(calls).toBe(1);
});

test("cleanup grant is private, validator-only and bound to exact configured after requests and identities", async () => {
  const f = setup();
  await f.budget.withCleanup(async () => {
    for (const [spec, role, name] of [
      [f.runConfig.labReset!.steps[0].request, "validator", "lab_reset_after"],
      [f.runConfig.labReset!.verification[0].request, "validator", "lab_reset_after"],
      [f.runConfig.targetState!.observations[0].request, "validator", "target_state_after"],
      [identity, "validator", "lab_reset_after"], [identity, "validator", "target_state_after"],
    ] as const) { const window = f.budget.targetWindow(spec, role, phase(name)); expect(window.check()).toBeGreaterThan(0); window.dispose(); }
    for (const [spec, role, name] of [
      [f.runConfig.labReset!.steps[0].request, "researcher", "lab_reset_after"],
      [{ ...f.runConfig.labReset!.steps[0].request, body: { revision: "other" } }, "validator", "lab_reset_after"],
      [{ ...identity, actor: "other" }, "validator", "lab_reset_after"],
      [{ ...identity, path: "/whoami?other=1" }, "validator", "lab_reset_after"],
      [identity, "validator", "case_validation"], [identity, "validator", "lab_reset_before"],
    ] as const) expect(errorCode(() => f.budget.targetWindow(spec, role, phase(name)))).toBe("cleanup-denied");
    expect(errorCode(() => f.budget.workWindow("tool"))).toBe("cleanup-denied");
  });
  expect(errorCode(() => f.budget.targetWindow(identity, "validator", phase("lab_reset_after")))).toBe("cleanup-denied");
});

test("cleanup login and refresh use exact configured lifecycle routes for authorized actors only", async () => {
  const f = setup();
  await f.budget.withCleanup(async () => {
    for (const operation of ["login", "refresh"] as const) {
      const spec: RequestSpec = { target: "lab", actor: "owner", path: "/auth/" + operation, method: "POST" };
      const window = f.budget.targetWindow(spec, "validator", phase("session_" + operation), operation); expect(window.check()).toBeGreaterThan(0); window.dispose();
      expect(errorCode(() => f.budget.targetWindow({ ...spec, actor: "other" }, "validator", phase("session_" + operation), operation))).toBe("cleanup-denied");
      expect(errorCode(() => f.budget.targetWindow(spec, "researcher", phase("session_" + operation), operation))).toBe("cleanup-denied");
      expect(errorCode(() => f.budget.targetWindow({ ...spec, path: spec.path + "?extra=1" }, "validator", phase("session_" + operation), operation))).toBe("cleanup-denied");
    }
    expect(errorCode(() => f.budget.targetWindow({ target: "lab", actor: "owner", path: "/auth/logout", method: "DELETE" }, "validator", phase("session_logout"), "logout"))).toBe("cleanup-denied");
  });
});

test("cleanup without extension uses only remaining main time and expired zero-extension cleanup is denied", async () => {
  const f = setup(1, 0, false); f.clock.advance(700);
  await f.budget.withCleanup(async () => { const window = f.budget.targetWindow(f.runConfig.targetState!.observations[0].request, "validator", phase("target_state_after")); expect(window.timeoutMs).toBe(300); window.dispose(); });
  const expired = setup(1, 0, false); expired.clock.advance(1000); let called = false;
  await expect(expired.budget.withCleanup(async () => { called = true; })).rejects.toMatchObject({ code: "exhausted" }); expect(called).toBe(false); expect(expired.budget.snapshot().cleanup).toBeNull();
});

test("cleanup callback failure is recorded once and does not authorize another cleanup after resume", async () => {
  const f = setup(); await expect(f.budget.withCleanup(async () => { throw new Error("synthetic cleanup failure"); })).rejects.toThrow("synthetic cleanup failure");
  const intent = f.budget.snapshot().cleanup!.intentId; f.budget.close(); f.store.close(); stores.delete(f.store); f.clock.advance(100);
  const resumed = new RunStore(f.runConfig, f.store.id); stores.add(resumed); const budget = initializeTimeBudget(resumed, f.clock)!; budgets.add(budget);
  expect(budget.snapshot().cleanup!.intentId).toBe(intent); await expect(budget.withCleanup(async () => {})).rejects.toMatchObject({ code: "cleanup-denied" });
});

test("old work-window timeout cannot stop an authorized cleanup grant", async () => {
  const f = setup(1, 2); f.clock.advance(999); const work = f.budget.workWindow("ending work");
  await f.budget.withCleanup(async () => {
    expect(work.signal.aborted).toBe(true); expect((work.signal.reason as TimeBudgetError).code).toBe("cleanup-denied");
    await new Promise(resolve => setTimeout(resolve, 5)); expect(f.budget.snapshot().stop).toBeNull();
    const window = f.budget.targetWindow(identity, "validator", phase("lab_reset_after")); expect(window.check()).toBe(2001); window.dispose();
  });
});

test("one observed deadline exhaustion immediately aborts sibling work windows", () => {
  const f = setup(10, 0), first = f.budget.workWindow("first pending request"), sibling = f.budget.workWindow("second pending request");
  f.clock.wall += 10001;
  expect(errorCode(() => first.check())).toBe("exhausted"); expect(first.signal.aborted).toBe(true); expect(sibling.signal.aborted).toBe(true);
  expect((sibling.signal.reason as TimeBudgetError).code).toBe("exhausted"); expect(f.budget.snapshot().stop?.scope).toBe("work");
  expect((f.store.db.query("SELECT COUNT(*) AS n FROM events WHERE kind='time_budget_stopped'").get() as { n: number }).n).toBe(1);
  first.dispose(); sibling.dispose();
});

test("cleanup sibling exhaustion broadcasts after a prior work stop without replacing the first stop or restarting cleanup", async () => {
  const f = setup(1, 2), work = f.budget.workWindow("pending main work"); f.clock.advance(1000);
  expect(errorCode(() => work.check())).toBe("exhausted"); const firstStop = f.budget.snapshot().stop;
  await f.budget.withCleanup(async () => {
    const first = f.budget.targetWindow(identity, "validator", phase("lab_reset_after")), sibling = f.budget.targetWindow(identity, "validator", phase("target_state_after"));
    f.clock.advance(2000); expect(errorCode(() => first.check())).toBe("exhausted"); expect(first.signal.aborted).toBe(true); expect(sibling.signal.aborted).toBe(true);
    expect((sibling.signal.reason as TimeBudgetError).code).toBe("exhausted"); expect(f.budget.snapshot().stop).toEqual(firstStop);
    first.dispose(); sibling.dispose();
  });
  expect(f.budget.snapshot().cleanup!.status).toBe("closed"); expect(f.budget.snapshot().cleanup!.remainingMs).toBe(0);
  expect((f.store.db.query("SELECT COUNT(*) AS n FROM events WHERE kind='time_budget_stopped'").get() as { n: number }).n).toBe(1);
  await expect(f.budget.withCleanup(async () => {})).rejects.toMatchObject({ code: "cleanup-denied" });
});

test("an active interrupted cleanup cannot leak its private grant or restart on resume", async () => {
  const f = setup(); let release!: () => void;
  const pending = f.budget.withCleanup(async () => { await new Promise<void>(resolve => { release = resolve; }); });
  const intent = f.budget.snapshot().cleanup!.intentId; expect(f.budget.snapshot().cleanup!.status).toBe("active");
  expect(errorCode(() => f.budget.targetWindow(identity, "validator", phase("lab_reset_after")))).toBe("cleanup-denied");
  f.budget.close(); f.store.close(); stores.delete(f.store); f.clock.advance(100);
  const resumed = new RunStore(f.runConfig, f.store.id); stores.add(resumed); const budget = initializeTimeBudget(resumed, f.clock)!; budgets.add(budget);
  expect(budget.snapshot().cleanup!.intentId).toBe(intent); expect(budget.snapshot().cleanup!.status).toBe("interrupted"); expect(budget.snapshot().cleanup!.remainingMs).toBe(0);
  await expect(budget.withCleanup(async () => {})).rejects.toMatchObject({ code: "cleanup-denied" });
  release(); await pending;
});

test("closing and delayed timer aborts never change sealed records or append post-seal events", async () => {
  const f = setup(1, 0); f.clock.advance(999); const window = f.budget.workWindow("late provider"); f.budget.checkpoint(); f.store.finish("partial");
  const digest = finishedRunRecordsDigest(f.store.db); await new Promise(resolve => setTimeout(resolve, 5)); expect(window.signal.aborted).toBe(true);
  f.budget.close(); expect(finishedRunRecordsDigest(f.store.db)).toBe(digest); expect(errorCode(() => window.check())).toBe("closed");
  expect(f.budget.snapshot().stop).toBeNull();
  expect((f.store.db.query("SELECT kind FROM events ORDER BY seq DESC LIMIT 1").get() as { kind: string }).kind).toBe("run_finished");
});

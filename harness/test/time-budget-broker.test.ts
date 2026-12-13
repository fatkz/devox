import { afterEach, expect, spyOn, test } from "bun:test";
import { Database } from "bun:sqlite";
import { readdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { HttpBroker, type ResponseData } from "../src/broker";
import { parseConfig } from "../src/config";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import * as policy from "../src/policy";
import { RequestAdmission } from "../src/policy";
import { newId, readProject, sha256, STATE } from "../src/paths";
import { RunStore } from "../src/store";
import { initializeTimeBudget, TimeBudgetError, type BudgetClock, type RunTimeBudget } from "../src/time-budget";
import type { Receipt, RunConfig } from "../src/types";

// Actual policy/broker/session/RunStore pipeline. Numeric loopback destinations
// and injected callbacks only: no DNS, HTTP sockets, model or provider calls.
class Clock implements BudgetClock {
  private readonly start = performance.now(); private readonly wall = Date.now(); private offset = 0;
  constructor(private readonly advancesWithRealTime = true) {}
  wallNow = (): number => this.wall + this.monotonicNow();
  monotonicNow = (): number => this.offset + (this.advancesWithRealTime ? performance.now() - this.start : 0);
  advance(milliseconds: number): void { this.offset += milliseconds; }
}
const stores = new Set<RunStore>(), brokers = new Set<HttpBroker>(), budgets = new Set<RunTimeBudget>(), programs = new Set<string>();
const beforeEnv = new Map<string, string | undefined>(), restorers: (() => void)[] = [];
afterEach(() => {
  for (const restore of restorers.splice(0)) restore();
  for (const budget of budgets) budget.close(); budgets.clear();
  for (const broker of brokers) broker.close(); brokers.clear();
  for (const store of stores) { store.close(); rmSync(store.dir, { recursive: true, force: true }); } stores.clear();
  for (const [key, value] of beforeEnv) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } beforeEnv.clear();
  if (programs.size) { const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true }); try { for (const program of programs) { db.query("DELETE FROM dispatches WHERE program=?").run(program); db.query("DELETE FROM policies WHERE program=?").run(program); } } finally { db.close(); programs.clear(); } }
});
function env(key: string, value: string): void { if (!beforeEnv.has(key)) beforeEnv.set(key, process.env[key]); process.env[key] = value; }
function response(value: unknown): ResponseData { return { status: 200, headers: { "content-type": "application/json" }, rawHeaders: ["Content-Type", "application/json"], body: Buffer.from(JSON.stringify(value)) }; }
function setup(options: { maxSeconds?: number; cleanupSeconds?: number; noBudget?: boolean; anonymous?: boolean; maxRequests?: number; rps?: number; clock?: Clock; transport?: NonNullable<ConstructorParameters<typeof HttpBroker>[2]>["transport"] } = {}) {
  const fixture = createOfflineSystemFixture("fixed"); for (const [key, value] of Object.entries(fixture.env)) env(key, value);
  const config: RunConfig = { ...fixture.config, cases: [], model: undefined,
    ...(options.anonymous ? { actors: [], labReset: undefined, targetState: undefined } : {}),
    maxRequests: options.maxRequests ?? fixture.config.maxRequests, rate: { globalRps: options.rps ?? 1000, perHostRps: options.rps ?? 1000 },
    ...(options.noBudget ? {} : { timeBudget: { schemaVersion: 1, maxSeconds: options.maxSeconds ?? 1, cleanupSeconds: options.cleanupSeconds ?? 0 } }) };
  const store = new RunStore(config); stores.add(store); programs.add(config.programId); store.event("synthetic_time_budget_broker_fixture", { noSocketsOrModelUsed: true });
  const clock = options.clock ?? new Clock(), budget = initializeTimeBudget(store, clock); if (budget) budgets.add(budget);
  const calls: { path: string; timeout: number; signal?: AbortSignal }[] = [];
  const physical = options.transport ?? fixture.targetTransport;
  const broker = new HttpBroker(config, store, { transport: async (url, addresses, method, headers, body, timeout, signal) => { calls.push({ path: url.pathname, timeout, signal }); return physical!(url, addresses, method, headers, body, timeout, signal); } }); brokers.add(broker);
  return { fixture, config, store, clock, budget, broker, calls, request: (actor = "anonymous") => ({ target: "offline-api", actor, path: "/meta", method: "GET" }) };
}
function receipts(store: RunStore): Receipt[] { return (store.db.query("SELECT payload FROM receipts ORDER BY rowid").all() as { payload: string }[]).map(row => JSON.parse(row.payload)); }
function writes(store: RunStore): string { return sha256(JSON.stringify({ events: store.db.query("SELECT * FROM events ORDER BY seq").all(), receipts: store.db.query("SELECT * FROM receipts ORDER BY id").all(), meta: store.db.query("SELECT * FROM meta ORDER BY key").all() })); }
function dispatches(config: RunConfig): number { const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readonly: true }); try { return (db.query("SELECT COUNT(*) AS n FROM dispatches WHERE program=?").get(config.programId) as { n: number }).n; } finally { db.close(); } }

test("expired work rejects before owned session ensure/login/identity/probe with zero physical calls", async () => {
  const f = setup(); f.clock.advance(1100);
  await expect(f.broker.request(f.request("owner"), "researcher", newId("discovery"))).rejects.toMatchObject({ code: "exhausted" });
  await expect(f.broker.sessionOperation("owner", "login")).rejects.toMatchObject({ code: "exhausted" });
  expect(f.calls).toHaveLength(0); expect(f.broker.sessionSnapshots()).toHaveLength(0); expect(receipts(f.store)).toHaveLength(0); expect(Number(f.store.get("target_dispatch_count") ?? 0)).toBe(0);
  expect(f.budget!.snapshot().remainingMs).toBe(0); expect(f.budget!.snapshot().stop?.code).toBe("exhausted");
});

test("time consumed by authorization await blocks target dispatch and records no eligible response", async () => {
  const f = setup({ anonymous: true }), original = policy.authorize;
  const mock = spyOn(policy, "authorize").mockImplementation(async (config, request) => { await Promise.resolve(); f.clock.advance(1100); return original(config, request); }); restorers.push(() => mock.mockRestore());
  await expect(f.broker.request(f.request(), "researcher", newId("discovery"))).rejects.toBeInstanceOf(TimeBudgetError);
  expect(mock).toHaveBeenCalledTimes(1); expect(f.calls).toHaveLength(0); expect(Number(f.store.get("target_dispatch_count") ?? 0)).toBe(0); expect(receipts(f.store).every(receipt => receipt.error && !receipt.bodyPath)).toBe(true);
});

test("an uncooperative pending authorization is aborted without later framework writes", async () => {
  const f = setup({ anonymous: true }), original = policy.authorize, gate = Promise.withResolvers<Awaited<ReturnType<typeof policy.authorize>>>();
  const mock = spyOn(policy, "authorize").mockImplementation(async () => gate.promise); restorers.push(() => mock.mockRestore()); f.clock.advance(970);
  await expect(f.broker.request(f.request(), "researcher", newId("discovery"))).rejects.toMatchObject({ code: "exhausted" });
  const before = writes(f.store); gate.resolve(await original(f.config, f.request())); await Bun.sleep(5);
  expect(f.calls).toHaveLength(0); expect(writes(f.store)).toBe(before); expect(Number(f.store.get("target_dispatch_count") ?? 0)).toBe(0);
});

test("shared RPS waiting is interruptible and expired waits do not consume another admission or target quota", async () => {
  const f = setup({ anonymous: true, rps: 1, maxSeconds: 30, clock: new Clock(false) });
  const occupied = new RequestAdmission(f.config); await occupied.acquire("127.0.0.1"); occupied.close();
  const waiting = Promise.withResolvers<void>(), acquire = RequestAdmission.prototype.acquire;
  const admission = spyOn(RequestAdmission.prototype, "acquire").mockImplementation(async function(host, options) {
    f.clock.advance(29960);
    const pending = acquire.call(this, host, options); waiting.resolve(); return pending;
  }); restorers.push(() => admission.mockRestore());
  const outcome = f.broker.request(f.request(), "researcher", newId("discovery"))
    .then(value => ({ value }), (error: unknown) => ({ error }));
  await waiting.promise; const began = performance.now();
  f.clock.advance(50); expect(() => f.budget!.assertWork("fixture-rps-deadline")).toThrow(TimeBudgetError);
  expect(await outcome).toMatchObject({ error: { code: "exhausted" } });
  expect(performance.now() - began).toBeLessThan(400); expect(f.calls).toHaveLength(0); expect(dispatches(f.config)).toBe(1); expect(Number(f.store.get("target_dispatch_count") ?? 0)).toBe(0); expect(receipts(f.store).at(-1)!.error).toMatch(/budget|expired/i);
});

test("SQLite traffic-lock waiting is capped to remaining time rather than the legacy5-second busy timeout", async () => {
  const f = setup({ anonymous: true }), holder = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true });
  holder.exec("BEGIN IMMEDIATE"); f.clock.advance(960);
  const began = performance.now();
  try {
    await expect(f.broker.request(f.request(), "researcher", newId("discovery"))).rejects.toMatchObject({ code: "exhausted" });
    expect(performance.now() - began).toBeLessThan(400); expect(f.calls).toHaveLength(0); expect(Number(f.store.get("target_dispatch_count") ?? 0)).toBe(0);
  } finally { holder.exec("ROLLBACK"); holder.close(); }
});

test("traffic-policy construction also caps SQLite startup waits before any target dispatch", () => {
  const f = setup({ anonymous: true }), holder = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true });
  holder.exec("BEGIN IMMEDIATE"); f.clock.advance(960); const began = performance.now();
  try {
    expect(() => new HttpBroker(f.config, f.store, { transport: async () => { throw new Error("No physical call should occur"); } })).toThrow(TimeBudgetError);
    expect(performance.now() - began).toBeLessThan(400); expect(f.calls).toHaveLength(0); expect(Number(f.store.get("target_dispatch_count") ?? 0)).toBe(0);
  } finally { holder.exec("ROLLBACK"); holder.close(); }
});

test("policy acquire retains its legacy call and rejects an already-aborted guarded admission", async () => {
  const f = setup({ anonymous: true, noBudget: true }), admission = new RequestAdmission(f.config), aborted = new AbortController(); aborted.abort(new Error("synthetic-abort"));
  try { await admission.acquire("127.0.0.1"); await expect(admission.acquire("127.0.0.1", { signal: aborted.signal })).rejects.toThrow("synthetic-abort"); expect(dispatches(f.config)).toBe(1); }
  finally { admission.close(); }
});

test("in-flight uncooperative target transport receives remaining timeout/signal and cannot write after expiry", async () => {
  const gate = Promise.withResolvers<ResponseData>(), started = Promise.withResolvers<void>();
  // Consume the admission allowance only after real policy acquisition, not during fixture setup.
  const f = setup({ anonymous: true, maxSeconds: 30, clock: new Clock(false), transport: async () => { started.resolve(); return gate.promise; } });
  const acquire = RequestAdmission.prototype.acquire;
  const admission = spyOn(RequestAdmission.prototype, "acquire").mockImplementation(async function(host, options) {
    await acquire.call(this, host, options); f.clock.advance(29960);
  }); restorers.push(() => admission.mockRestore());
  const request = f.broker.request(f.request(), "researcher", newId("discovery"));
  const outcome = request.then(value => ({ value }), (error: unknown) => ({ error })); await started.promise;
  expect(f.calls[0].timeout).toBeGreaterThan(0); expect(f.calls[0].timeout).toBeLessThanOrEqual(0.05); expect(f.calls[0].signal).toBeInstanceOf(AbortSignal);
  f.clock.advance(50); expect(() => f.budget!.assertWork("fixture-deadline")).toThrow(TimeBudgetError);
  expect(await outcome).toMatchObject({ error: { code: "exhausted" } });
  const record = receipts(f.store).at(-1)!; expect(record.status).toBeNull(); expect(record.bodyPath).toBeNull(); expect(record.error).toMatch(/budget|expired/i); expect(f.calls[0].signal!.aborted).toBe(true); expect(Number(f.store.get("target_dispatch_count"))).toBe(1);
  const before = writes(f.store); gate.resolve(response({ late: "SOURCE_RESPONSE_NOT_OBSERVED_BEFORE_ABORT" })); await Bun.sleep(5); expect(writes(f.store)).toBe(before); expect(receipts(f.store)).toHaveLength(1);
});

test("a physical response already observed after clock expiry is preserved with an ineligible deadline error", async () => {
  let advance: (() => void) | undefined;
  const f = setup({ anonymous: true, transport: async () => { advance!(); return response({ observedAfterExpiry: true }); } }); advance = () => f.clock.advance(1100);
  await expect(f.broker.request(f.request(), "researcher", newId("discovery"))).rejects.toMatchObject({ code: "exhausted" });
  const receipt = receipts(f.store).at(-1)!; expect(receipt.status).toBe(200); expect(receipt.error).toMatch(/budget|expired/i); expect(receipt.body).toContain("observedAfterExpiry"); expect(receipt.bodyPath).toBeTruthy(); expect(sha256(readFileSync(join(f.store.dir, receipt.bodyPath!)))).toBe(receipt.bodySha256);
});

test("expiry after fresh identity blocks the functional probe and makes identity evidence ineligible", async () => {
  // A legacy identity still uses actual policy, immutable credentials and receipts.
  const raw = JSON.parse(readProject("harness/examples/owned-api.json")); raw.programId = newId("deadline_identity"); raw.actors = [raw.actors[0]]; raw.cases = []; raw.model = undefined; raw.targets[0].origin = "http://127.0.0.1:9"; raw.rate = { globalRps: 1000, perHostRps: 1000 }; raw.timeBudget = { schemaVersion: 1, maxSeconds: 1, cleanupSeconds: 0 }; env(raw.actors[0].tokenEnv, "SYNTHETIC_DEADLINE_LEGACY_SECRET");
  const config = parseConfig(raw), store = new RunStore(config); stores.add(store); programs.add(config.programId); const clock = new Clock(), budget = initializeTimeBudget(store, clock)!; budgets.add(budget); let calls = 0;
  const broker = new HttpBroker(config, store, { transport: async () => { calls++; clock.advance(1100); return response({ id: "owned-owner", tenant: "tenant-a", role: "member" }); } }); brokers.add(broker);
  await expect(broker.request({ target: "owned-api", actor: "owner", path: "/objects/a", method: "GET" }, "researcher", newId("discovery"))).rejects.toMatchObject({ code: "exhausted" }); expect(calls).toBe(1); expect(receipts(store)).toHaveLength(1); expect(receipts(store)[0].bodyPath).toBeTruthy(); expect(receipts(store)[0].error).toMatch(/budget|expired/i);
});

test("an aborted login never installs late credentials or writes a late lifecycle response", async () => {
  const gate = Promise.withResolvers<ResponseData>(), started = Promise.withResolvers<void>();
  const f = setup({ maxSeconds: 30, clock: new Clock(false), transport: async () => { started.resolve(); return gate.promise; } });
  const acquire = RequestAdmission.prototype.acquire;
  const admission = spyOn(RequestAdmission.prototype, "acquire").mockImplementation(async function(host, options) {
    await acquire.call(this, host, options); f.clock.advance(29960);
  }); restorers.push(() => admission.mockRestore());
  const request = f.broker.request(f.request("owner"), "researcher", newId("discovery"));
  const outcome = request.then(value => ({ value }), (error: unknown) => ({ error })); await started.promise;
  f.clock.advance(50); expect(() => f.budget!.assertWork("fixture-deadline")).toThrow(TimeBudgetError);
  expect(await outcome).toMatchObject({ error: { code: "exhausted" } });
  expect(f.calls.map(call => call.path)).toEqual(["/auth/login"]); expect(f.broker.sessionSnapshots()[0].state).toBe("blocked");
  const before = writes(f.store); gate.resolve(response({ access_token: "LATE_PRIVATE_ACCESS", refresh_token: "LATE_PRIVATE_REFRESH", expires_in: 300 })); await Bun.sleep(5);
  expect(writes(f.store)).toBe(before); expect(f.broker.sessionSnapshots()[0].state).toBe("blocked"); expect(receipts(f.store)).toHaveLength(1); expect(receipts(f.store)[0].error).toMatch(/time-budget/);
});

test("credential changes during admission still deny the probe before quota/physical dispatch", async () => {
  const raw = JSON.parse(readProject("harness/examples/owned-api.json")); raw.programId = newId("deadline_credentials"); raw.actors = [raw.actors[0]]; raw.cases = []; raw.model = undefined; raw.targets[0].origin = "http://127.0.0.1:9"; raw.rate = { globalRps: 1000, perHostRps: 1000 }; raw.timeBudget = { schemaVersion: 1, maxSeconds: 5, cleanupSeconds: 0 };
  const first = "SYNTHETIC_OLD_CREDENTIAL", second = "SYNTHETIC_NEW_CREDENTIAL"; env(raw.actors[0].tokenEnv, first);
  const config = parseConfig(raw), store = new RunStore(config); stores.add(store); programs.add(config.programId); const budget = initializeTimeBudget(store, new Clock())!; budgets.add(budget); let physical = 0, admissions = 0;
  const broker = new HttpBroker(config, store, { transport: async () => { physical++; return response({ id: "owned-owner", tenant: "tenant-a", role: "member" }); } }); brokers.add(broker);
  const original = RequestAdmission.prototype.acquire, mock = spyOn(RequestAdmission.prototype, "acquire").mockImplementation(async function(host, options) { if (++admissions === 2) { await Promise.resolve(); env(raw.actors[0].tokenEnv, second); } return original.call(this, host, options); }); restorers.push(() => mock.mockRestore());
  const receipt = await broker.request({ target: "owned-api", actor: "owner", path: "/objects/a", method: "GET" }, "researcher", newId("discovery"));
  expect(receipt.error).toContain("Credential changed while awaiting traffic admission"); expect(physical).toBe(1); expect(Number(store.get("target_dispatch_count"))).toBe(1);
  for (const entry of readdirSync(store.dir, { recursive: true, withFileTypes: true })) if (entry.isFile()) { const path = join(entry.parentPath, entry.name); const text = readFileSync(path).toString(); expect(text).not.toContain(first); expect(text).not.toContain(second); }
});

test("cleanup grants only exact validator reset/state/identity/login paths and do not extend work or logout", async () => {
  const f = setup({ cleanupSeconds: 1 }); f.clock.advance(1100);
  await f.budget!.withCleanup(async () => {
    const phase = newId("lab_reset_after"), request = f.config.labReset!.steps[0].request;
    await expect(f.broker.request(request, "researcher", phase)).rejects.toMatchObject({ code: "cleanup-denied" });
    await expect(f.broker.request({ ...request, body: { unrelated: true } }, "validator", phase)).rejects.toMatchObject({ code: "cleanup-denied" });
    await expect(f.broker.request(f.request("owner"), "validator", newId("discovery"))).rejects.toMatchObject({ code: "cleanup-denied" });
    await expect(f.broker.sessionOperation("other", "login")).rejects.toMatchObject({ code: "cleanup-denied" });
    expect(f.calls).toHaveLength(0);
    const reset = await f.broker.request(request, "validator", phase); expect(reset.status).toBe(200); expect(reset.error).toBeNull(); expect(reset.actor.identityReceiptId).toBeTruthy();
    await expect(f.broker.sessionOperation("owner", "logout")).rejects.toMatchObject({ code: "cleanup-denied" });
    const verification = await f.broker.request(f.config.targetState!.observations[0].request, "validator", newId("target_state_after")); expect(verification.status).toBe(200); expect(verification.error).toBeNull();
  });
  expect(f.calls.map(call => call.path)).toContain("/auth/login"); expect(f.calls.map(call => call.path)).toContain("/whoami"); expect(f.calls.map(call => call.path)).not.toContain("/auth/logout");
  const count = f.calls.length; await expect(f.broker.request(f.config.labReset!.verification[0].request, "validator", newId("lab_reset_after"))).rejects.toMatchObject({ code: "cleanup-denied" }); expect(f.calls).toHaveLength(count);
});

test("cleanup does not bypass target quota even for fresh login and identity", async () => {
  const f = setup({ cleanupSeconds: 1, maxRequests: 1 }); f.clock.advance(1100);
  await expect(f.budget!.withCleanup(async () => f.broker.request(f.config.labReset!.steps[0].request, "validator", newId("lab_reset_after")))).rejects.toThrow("Fresh identity");
  expect(f.calls.map(call => call.path)).toEqual(["/auth/login"]); expect(Number(f.store.get("target_dispatch_count"))).toBe(1);
});

test("cleanup RPS waiting remains bounded by its own remaining allowance", async () => {
  const f = setup({ cleanupSeconds: 1, rps: 1 }), occupied = new RequestAdmission(f.config); await occupied.acquire("127.0.0.1"); occupied.close(); f.clock.advance(1930);
  const began = performance.now(); await expect(f.budget!.withCleanup(async () => f.broker.request(f.config.labReset!.steps[0].request, "validator", newId("lab_reset_after")))).rejects.toBeInstanceOf(TimeBudgetError);
  expect(performance.now() - began).toBeLessThan(400); expect(f.calls).toHaveLength(0); expect(dispatches(f.config)).toBe(1); expect(Number(f.store.get("target_dispatch_count") ?? 0)).toBe(0);
});

test("ordinary session traffic remains authorized without a configured time budget", async () => {
  const f = setup({ noBudget: true }); const receipt = await f.broker.request(f.request("owner"), "researcher", newId("discovery"));
  expect(receipt.status).toBe(200); expect(receipt.error).toBeNull();
  expect(f.calls.map(call => call.path)).toEqual(["/auth/login", "/whoami", "/meta"]);
  expect(f.store.get("time_budget")).toBeNull(); expect(f.fixture.statistics.networkCalls).toBe(0);
});

import { afterEach, expect, spyOn, test } from "bun:test";
import { rmSync } from "node:fs";
import { ModelLedger } from "../src/model-ledger";
import type { performModelHttpAttempt, ModelTransportResult } from "../src/model-gateway";
import type { ResearchTools } from "../src/omp";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { isolateProcess, newId, sha256 } from "../src/paths";
import { verifyRun } from "../src/report";
import { RunStore } from "../src/store";
import { initializeTimeBudget, TimeBudgetError, timeBudgetFor, type BudgetClock, type RunTimeBudget } from "../src/time-budget";
import type { Receipt, RequestSpec, RunConfig } from "../src/types";

// Actual pinned SDK serialization/parser/tool loop with host-injected model
// callbacks only. No real provider credentials, sockets, target requests or inference.
const stores = new Set<RunStore>(), budgets = new Set<RunTimeBudget>(), restore: (() => void)[] = [];
afterEach(() => {
  for (const callback of restore.splice(0)) callback();
  for (const budget of budgets) budget.close(); budgets.clear();
  for (const store of stores) { const dir = store.dir; store.close(); rmSync(dir, { recursive: true, force: true }); } stores.clear();
});
function virtualClock(): BudgetClock & { advance(ms: number): void } {
  let wall = Date.parse("2026-10-26T00:00:00Z"), mono = 100;
  return { wallNow: () => wall, monotonicNow: () => mono, advance(ms) { wall += ms; mono += ms; } };
}
interface BudgetSdkFixture {
  config: RunConfig;
  store: RunStore;
  budget: RunTimeBudget | undefined;
  tools: ResearchTools;
  calls: Record<"request" | "propose" | "knowledge" | "h1Search" | "h1Read", number>;
}
function syntheticObservation(store: RunStore, request: RequestSpec, body: string): Receipt {
  return { id: newId("http"), runId: store.id, role: "researcher", phase: "synthetic-budget-only",
    request, actor: { id: request.actor, generation: store.generation }, status: 200, body, error: null,
    url: new URL(request.path, store.config.targets[0].origin).href, responseHeaders: { "content-type": "text/plain" },
    bodyPath: null, bodySha256: sha256(body), representation: "node-http-body-not-packet-capture", transport: "injected-host-test",
    startedAt: "2026-10-26T00:00:00Z", finishedAt: "2026-10-26T00:00:00Z" };
}
function fixture(clock?: BudgetClock, configured = true, prepare?: (config: RunConfig) => void): BudgetSdkFixture {
  isolateProcess(); const offline = createOfflineSystemFixture("fixed");
  const before = Object.fromEntries(Object.keys(offline.env).map(key => [key, process.env[key]])); Object.assign(process.env, offline.env);
  restore.push(() => { for (const [key, value] of Object.entries(before)) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } });
  const config: RunConfig = { ...offline.config, cases: [], targetState: undefined, labReset: undefined,
    ...(configured ? { timeBudget: { schemaVersion: 1 as const, maxSeconds: 1, cleanupSeconds: 0 } } : {}) };
  prepare?.(config);
  const store = new RunStore(config); stores.add(store); const budget = initializeTimeBudget(store, clock); if (budget) budgets.add(budget);
  const calls = { request: 0, propose: 0, knowledge: 0, h1Search: 0, h1Read: 0 };
  const tools: ResearchTools = {
    request: async request => { calls.request++; return syntheticObservation(store, request, "Owned synthetic observation"); },
    propose: () => { calls.propose++; return "synthetic-candidate"; }, searchKnowledge: () => { calls.knowledge++; return { records: [] }; },
    searchHackerone: () => { calls.h1Search++; return { reports: [], bodyIncluded: false }; }, readHackerone: () => { calls.h1Read++; return { status: "unavailable" }; },
  };
  return { config, store, budget, tools, calls };
}
function reply(model: string, turn: number, tool?: { name: string; args: unknown }, usage = true): ModelTransportResult {
  const delta = tool ? { role: "assistant", tool_calls: [{ index: 0, id: `time_tool_${turn}`, type: "function", function: { name: tool.name, arguments: JSON.stringify(tool.args) } }] } : { role: "assistant", content: "Scripted offline budget protocol complete." };
  const frame = { id: `time_chat_${turn}`, object: "chat.completion.chunk", created: 1, model, choices: [{ index: 0, delta, finish_reason: null }] };
  const end = { ...frame, choices: [{ index: 0, delta: {}, finish_reason: tool ? "tool_calls" : "stop" }], ...(usage ? { usage: { prompt_tokens: 31, completion_tokens: 7, total_tokens: 38 } } : {}) };
  const body = Buffer.from(`data: ${JSON.stringify(frame)}\n\ndata: ${JSON.stringify(end)}\n\ndata: [DONE]\n\n`);
  return { status: 200, headers: { "content-type": "text/event-stream" }, body, requestId: "scripted-time-budget", bytes: body.length };
}
async function run(f: BudgetSdkFixture, transport: typeof performModelHttpAttempt) {
  const { runResearch } = await import("../src/omp"); return runResearch(f.config, f.store, f.tools, undefined, undefined, transport);
}
function attempts(store: RunStore): any[] { return store.db.query("SELECT * FROM model_attempts ORDER BY rowid").all(); }
async function expectBudgetFailure(promise: Promise<unknown>): Promise<TimeBudgetError> {
  try { await promise; throw new Error("Expected time admission failure"); } catch (error) { expect(error).toBeInstanceOf(TimeBudgetError); return error as TimeBudgetError; }
}

test("already expired work admits zero model attempts and invokes no SDK host callback", async () => {
  const clock = virtualClock(), f = fixture(clock); clock.advance(1001); let physical = 0;
  const error = await expectBudgetFailure(run(f, async body => { physical++; return reply(JSON.parse(body).model, physical); }));
  expect(error.code).toBe("exhausted"); expect(physical).toBe(0); expect(attempts(f.store)).toHaveLength(0); expect(Object.values(f.calls).every(value => value === 0)).toBe(true);
});

test("expiry after ledger reservation cannot be counted or dispatched as a physical attempt", async () => {
  const clock = virtualClock(), f = fixture(clock), original = ModelLedger.prototype.reserve; let physical = 0;
  const spy = spyOn(ModelLedger.prototype, "reserve").mockImplementation(function (this: ModelLedger, input) { const value = original.call(this, input); clock.advance(1001); return value; }); restore.push(() => spy.mockRestore());
  await expectBudgetFailure(run(f, async body => { physical++; return reply(JSON.parse(body).model, physical); }));
  expect(physical).toBe(0); const rows = attempts(f.store); expect(rows).toHaveLength(1); expect(rows[0].state).toBe("unreconciled"); expect(rows[0].input_tokens).toBeNull();
  expect(JSON.parse(rows[0].metadata).physicalDispatched).toBe(false); expect(rows[0].reserved_tokens).toBeGreaterThan(0);
});

test("observed usage from a late successful provider result settles before the time limit surfaces", async () => {
  const clock = virtualClock(), f = fixture(clock); let physical = 0;
  const error = await expectBudgetFailure(run(f, async (body, options) => { physical++; expect(options.timeoutMs).toBeLessThanOrEqual(1000); expect(options.signal).toBeInstanceOf(AbortSignal); clock.advance(1001);
    return reply(JSON.parse(body).model, physical, { name: "propose_finding", args: { vulnClass: "IDOR/BOLA", target: "offline-api", actor: "owner", path: "/meta", receiptIds: ["never-dispatched"], description: "Never admitted late model proposal" } }); }));
  expect(error.code).toBe("exhausted"); expect(physical).toBe(1); const rows = attempts(f.store); expect(rows).toHaveLength(1);
  expect(rows[0].state).toBe("settled"); expect(rows[0].input_tokens).toBe(31); expect(rows[0].output_tokens).toBe(7);
  expect(f.calls.propose).toBe(0);
  expect((f.store.db.query("SELECT COUNT(*) AS n FROM events WHERE kind='model_attempt_unreconciled'").get() as { n: number }).n).toBe(0);
});

test("missing usage remains held when a late provider response expires the work window", async () => {
  const clock = virtualClock(), f = fixture(clock);
  await expectBudgetFailure(run(f, async body => { clock.advance(1001); return reply(JSON.parse(body).model, 1, undefined, false); }));
  const rows = attempts(f.store); expect(rows).toHaveLength(1); expect(rows[0].state).toBe("unreconciled"); expect(rows[0].input_tokens).toBeNull(); expect(rows[0].reserved_tokens).toBeGreaterThan(0);
});

test("late target tool observations are not forwarded and cannot trigger another model call or proposal", async () => {
  const clock = virtualClock(), f = fixture(clock); let physical = 0;
  f.tools.request = async request => { f.calls.request++; clock.advance(1001); return syntheticObservation(f.store, request, "LATE_OBSERVATION_SENTINEL"); };
  await expectBudgetFailure(run(f, async body => { physical++; return reply(JSON.parse(body).model, physical, { name: "target_request", args: { target: "offline-api", actor: "owner", path: "/meta", method: "GET" } }); }));
  expect(physical).toBe(1); expect(f.calls.request).toBe(1); expect(f.calls.propose).toBe(0); expect(attempts(f.store)).toHaveLength(1);
  const events = f.store.db.query("SELECT data FROM events WHERE kind='tool_execution_receipted'").all() as { data: string }[]; expect(events).toHaveLength(1); expect(JSON.parse(events[0].data).success).toBe(false);
});

test.each(["search_knowledge", "search_hackerone_reports", "read_hackerone_report"])("late %s callback cannot prefill the next model request", async name => {
  const clock = virtualClock(), f = fixture(clock, true, config => { config.profile = "rag";
    if (name !== "search_knowledge") config.hackerone = { directory: ".state/harness/tests/unused-scripted-reference-directory", reportIds: ["111"], bodyAccess: "metadata-only", exclusive: true, maxSearchCalls: 2, maxReadCalls: 2, maxContextBytes: 8192 }; });
  const late = () => { clock.advance(1001); return { text: "LATE_REFERENCE_SENTINEL" }; };
  f.tools.searchKnowledge = late; f.tools.searchHackerone = late; f.tools.readHackerone = late; let physical = 0;
  await expectBudgetFailure(run(f, async body => { physical++; expect(body).not.toContain("LATE_REFERENCE_SENTINEL"); return reply(JSON.parse(body).model, physical, { name, args: name === "read_hackerone_report" ? { reportId: "111", section: "description_0" } : { query: "synthetic", limit: 1 } }); }));
  expect(physical).toBe(1); expect(attempts(f.store)).toHaveLength(1);
});

test("a provider ignoring cancellation is bounded, held unknown and cannot write after sealing on late return", async () => {
  const f = fixture(); let complete!: (result: ModelTransportResult) => void, physical = 0, lastModel = ""; const started = Date.now();
  await expectBudgetFailure(run(f, async (body, options) => { physical++; lastModel = JSON.parse(body).model; expect(options.timeoutMs).toBeLessThanOrEqual(1000); return await new Promise<ModelTransportResult>(resolve => { complete = resolve; }); }));
  expect(Date.now() - started).toBeLessThan(5000); expect(physical).toBe(1); const rows = attempts(f.store); expect(rows[0].state).toBe("unreconciled"); expect(rows[0].input_tokens).toBeNull(); expect(rows[0].reserved_tokens).toBeGreaterThan(0);
  f.budget!.checkpoint(); f.budget!.close(); f.store.finish("failed"); const count = (f.store.db.query("SELECT COUNT(*) AS n FROM events").get() as { n: number }).n;
  complete(reply(lastModel, 1)); await Bun.sleep(10);
  expect((f.store.db.query("SELECT COUNT(*) AS n FROM events").get() as { n: number }).n).toBe(count); expect(attempts(f.store)[0].state).toBe("unreconciled");
  expect(verifyRun(f.store.id).recordsSealVerified).toBe(true);
}, 8000);

test("without optional timeBudget the old baseline registry, timeout and SDK completion remain unchanged", async () => {
  const f = fixture(undefined, false); let physical = 0;
  const result = await run(f, async (body, options) => { physical++; const input = JSON.parse(body); expect(input.tools.map((tool: any) => tool.function.name).sort()).toEqual(["propose_finding", "target_request"]); expect(options.timeoutMs).toBe(10000); return reply(input.model, physical); });
  expect(result.settled).toBe(true); expect(result.modelAttempts).toBe(1); expect(physical).toBe(1); expect(f.store.get("time_budget")).toBeNull(); expect(timeBudgetFor(f.store)).toBeUndefined(); expect(attempts(f.store)[0].state).toBe("settled");
});

import { expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { ModelLedger, modelUsage } from "../src/model-ledger";
import { RunStore } from "../src/store";
import type { ModelConfig, RunConfig } from "../src/types";

function budgetRun(extra: Partial<ModelConfig> = {}) {
  // These ledger controls need a valid configuration, not a listening target.
  const fixture = createOfflineSystemFixture("fixed");
  const config: RunConfig = { ...fixture.config, cases: [], model: { id: "local-budget-fixture", baseUrl: "http://127.0.0.1:9/v1", maxRequests: 10, maxTotalTokens: 1000, maxOutputTokens: 100, timeoutSeconds: 1, ...extra } };
  const store = new RunStore(config);
  let storeClosed = false;
  const closeStore = () => { if (!storeClosed) { storeClosed = true; store.close(); } };
  return { config, store, closeStore, close: () => { closeStore(); rmSync(store.dir, { recursive: true, force: true }); } };
}
const request = { inputTokens: 500, outputTokens: 100, purpose: "budget-regression", model: "local-budget-fixture" };

test("competing outstanding reservations cannot spend the same remaining tokens", async () => {
  const run = budgetRun();
  try {
    const first = new ModelLedger(run.store, run.config.model!);
    const second = new ModelLedger(run.store, run.config.model!);
    const results = await Promise.allSettled([Promise.resolve().then(() => first.reserve(request)), Promise.resolve().then(() => second.reserve(request))]);
    expect(results.map(result => result.status).sort()).toEqual(["fulfilled", "rejected"]);
    expect(first.heldReservations()).toEqual({ tokens: 600, cost: null, count: 1 });
    expect(modelUsage(run.store.db).totalCostUsd).toBeNull();
  } finally { run.close(); }
});

test("resume retains unknown physical-attempt reservations instead of resetting the budget", () => {
  const run = budgetRun();
  let resumed: RunStore | undefined;
  try {
    const ledger = new ModelLedger(run.store, run.config.model!);
    const attempt = ledger.reserve(request);
    ledger.unreconciled(attempt.id, "interrupted-acknowledgement");
    run.closeStore();
    resumed = new RunStore(run.config, run.store.id);
    const recovered = new ModelLedger(resumed, run.config.model!);
    expect(recovered.heldReservations()).toEqual({ tokens: 600, cost: null, count: 1 });
    expect(() => recovered.reserve(request)).toThrow();
    expect(resumed.generation).toBe(2);
  } finally { resumed?.close(); run.close(); }
});

test("USD admission rejects a reservation before dispatch when the configured price exceeds the cap", () => {
  const run = budgetRun({ maxCostUsd: 0.0001, pricing: { inputPerMillion: 1, outputPerMillion: 2 } });
  try {
    expect(() => new ModelLedger(run.store, run.config.model!).reserve(request)).toThrow();
    expect(modelUsage(run.store.db).admittedAttempts).toBe(0);
  } finally { run.close(); }
});

test("unknown settled cost cannot silently bypass a configured USD cap", () => {
  const run = budgetRun({ maxCostUsd: 1, pricing: { inputPerMillion: 1, outputPerMillion: 2 } });
  try {
    run.store.db.query("INSERT INTO model_attempts VALUES(?,?,?,?,?,?,?,?)").run("prior_unknown", "settled", 100, null, 50, 20, null, "{}");
    expect(() => new ModelLedger(run.store, run.config.model!).reserve(request)).toThrow();
    expect(modelUsage(run.store.db).admittedAttempts).toBe(1);
  } finally { run.close(); }
});

test("known zero price differs from unknown cost and real observed usage releases unused reservation", () => {
  const run = budgetRun({ pricing: { inputPerMillion: 0, outputPerMillion: 0 } });
  try {
    const ledger = new ModelLedger(run.store, run.config.model!);
    const first = ledger.reserve(request);
    ledger.settle(first.id, { inputTokens: 20, outputTokens: 10 });
    ledger.reserve(request);
    expect(modelUsage(run.store.db)).toMatchObject({ observedInputTokens: 20, observedOutputTokens: 10, heldReservationTokens: 600, totalCostUsd: null, costUnknownAttempts: 1 });
    const second = run.store.db.query("SELECT id FROM model_attempts WHERE state='reserved'").get() as { id: string };
    ledger.settle(second.id, { inputTokens: 20, outputTokens: 10 });
    expect(modelUsage(run.store.db)).toMatchObject({ totalCostUsd: 0, costUnknownAttempts: 0, costCertainty: "configured-price" });
  } finally { run.close(); }
});

test("provider output beyond its admitted cap closes the durable admission gate", () => {
  const run = budgetRun({ maxTotalTokens: 10000 });
  try {
    const ledger = new ModelLedger(run.store, run.config.model!);
    const first = ledger.reserve(request);
    expect(() => ledger.settle(first.id, { inputTokens: 20, outputTokens: 101 })).toThrow();
    expect(ledger.stateOf(first.id)).toBe("unreconciled");
    expect(() => ledger.reserve(request)).toThrow();
    expect(modelUsage(run.store.db)).toMatchObject({ admittedAttempts: 1, usageCertainty: "partial-or-unknown" });
  } finally { run.close(); }
});

test("model changes and restarts cannot reprice an admitted attempt or mutate its budget", () => {
  const run = budgetRun({ pricing: { inputPerMillion: 1, outputPerMillion: 2 } });
  try {
    const ledger = new ModelLedger(run.store, run.config.model!);
    run.config.model!.maxRequests = 0;
    run.config.model!.pricing!.inputPerMillion = 999;
    const attempt = ledger.reserve(request);
    const differentModel = { ...run.config.model!, pricing: { inputPerMillion: 100, outputPerMillion: 200 } };
    new ModelLedger(run.store, differentModel).settle(attempt.id, { inputTokens: 20, outputTokens: 10 });
    expect(modelUsage(run.store.db)).toMatchObject({ totalCostUsd: 0.00004, observedInputTokens: 20, observedOutputTokens: 10 });
  } finally { run.close(); }
});

import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { existsSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { directory, newId, readProject, sha256, writeExclusive, writeJson } from "../src/paths";
import { verifyRun } from "../src/report";
import { RunStore } from "../src/store";
import { ModelLedger } from "../src/model-ledger";
import { acquireRunLease } from "../src/lease";
import type { Receipt, RunConfig, Validation } from "../src/types";

/**
 * Synthetic offline recordings exercise sealing/export integrity only.
 * These tests send no HTTP/model traffic and do not claim tool execution or
 * vulnerability discovery. All recordings live in their own temporary runs.
 */
const stores: RunStore[] = [];
const dirs = new Set<string>();
function makeStore(withCase = false, withModel = false): RunStore {
  const request = { target: "synthetic", actor: "anonymous", path: "/synthetic", method: "GET" };
  const config: RunConfig = { schemaVersion: 1, programId: newId("synthetic_offline"), profile: "rag",
    objective: "Synthetic offline evidence-integrity recording; no target/model execution", targets: [{
      id: "synthetic", origin: "http://127.0.0.1:9", pathPrefixes: ["/"], methods: ["GET"], allowLocal: true,
    }], actors: [], cases: withCase ? [{ id: "synthetic-case", vulnClass: "synthetic", invariant: "synthetic only",
      matchPath: "/synthetic", positive: [{ name: "synthetic-positive", request, expectStatus: [200] }],
      probe: request, negative: [request], witness: { pointer: "/synthetic", equals: true } }] : [],
    rate: { globalRps: 1, perHostRps: 1 }, maxRequests: 1, timeoutSeconds: 1,
    knowledgeDb: "deliverables/vuln_knowledge_base.db", skillIds: [],
    model: withModel ? { id: "synthetic-no-model-execution", baseUrl: "http://127.0.0.1:9/v1", maxRequests: 2,
      maxOutputTokens: 100, maxTotalTokens: 1000, timeoutSeconds: 1,
      pricing: { inputPerMillion: 1, outputPerMillion: 2 } } : undefined };
  const store = new RunStore(config);
  stores.push(store); dirs.add(store.dir);
  store.event("synthetic_offline_recording", { noHttpOrModelExecution: true });
  return store;
}
function writeSyntheticTool(store: RunStore, recordEvent = true): string {
  const id = newId("tool");
  const at = new Date().toISOString();
  const payload = { schemaVersion: 1, id, runId: store.id, generation: store.generation,
    tool: "search_knowledge", role: "researcher", toolCallId: newId("synthetic_call"),
    startedAt: at, finishedAt: at, success: true, error: null,
    args: { query: "synthetic fixture only" }, result: { syntheticFixture: true, noExecutionClaim: true },
    representation: "host-observed-tool-execution" };
  const dir = directory(join(store.dir, "evidence", id));
  const serialized = JSON.stringify(payload, null, 2);
  writeExclusive(join(dir, "receipt.json"), serialized);
  writeExclusive(join(dir, "receipt.sha256"), `${sha256(serialized)}\n`);
  if (recordEvent) store.event("tool_execution_receipted", { id, tool: payload.tool, role: payload.role,
    toolCallId: payload.toolCallId, success: payload.success, error: payload.error });
  return id;
}
function writeSyntheticHttp(store: RunStore, error: string | null = null): Receipt {
  const id = newId("http"), at = new Date().toISOString(), body = error ? "" : '{"original":true}';
  const bodyPath = error ? null : join("evidence", id, "response.body");
  const receipt: Receipt = { id, runId: store.id, role: "validator", phase: "synthetic",
    startedAt: at, finishedAt: at, request: { target: "synthetic", actor: "anonymous", path: "/synthetic", method: "GET" },
    actor: { id: "anonymous", generation: 0 }, url: "http://127.0.0.1:9/synthetic", status: error ? null : 200,
    responseHeaders: {}, bodyPath, bodySha256: error ? null : sha256(body), body, error,
    representation: "node-http-body-not-packet-capture", transport: "injected-host-test" };
  if (bodyPath) writeExclusive(join(store.dir, bodyPath), body);
  store.receipt(receipt, {});
  return receipt;
}
function replaceHttpRecord(store: RunStore, receipt: Receipt): void {
  writeFileSync(join(store.dir, "evidence", receipt.id, "receipt.json"), JSON.stringify(receipt, null, 2));
  store.db.query("UPDATE receipts SET payload=? WHERE id=?").run(JSON.stringify(receipt), receipt.id);
}
function legacyManifest(store: RunStore): void {
  const path = join(store.dir, "evidence-manifest.json");
  const manifest = JSON.parse(readProject(path));
  manifest.schemaVersion = 1;
  delete manifest.eventSeal;
  delete manifest.timing;
  writeJson(path, manifest);
}
afterEach(() => {
  for (const store of stores.splice(0)) try { store.close(); } catch { /* may be closed for resume */ }
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
  dirs.clear();
});

test("new offline recordings expose sealed events, linked tools and honest elapsed time", () => {
  const store = makeStore();
  writeSyntheticTool(store);
  store.finish();
  const manifest = JSON.parse(readProject(join(store.dir, "evidence-manifest.json")));
  expect(manifest.schemaVersion).toBe(2);
  const report = verifyRun(store.id);
  expect(report.eventSealVerified).toBe(true);
  expect(report.toolReceipts).toBe(1);
  expect(report.timingCertainty).toBe("recorded-wall-clock");
  expect(Number.isSafeInteger(report.durationMs)).toBe(true);
  expect(Number(report.durationMs)).toBeGreaterThanOrEqual(0);
  expect(report.startedAt).toBe(store.get("started_at"));
  expect(report.finishedAt).toBe(store.get("finished_at"));
});

test("closed sealed runs remain self-contained without externally created WAL sidecars", () => {
  const store = makeStore();
  store.finish("failed");
  store.close();
  rmSync(join(store.dir, "run.sqlite-wal"), { force: true });
  rmSync(join(store.dir, "run.sqlite-shm"), { force: true });
  expect(existsSync(join(store.dir, "run.sqlite-wal"))).toBe(false);
  expect(existsSync(join(store.dir, "run.sqlite-shm"))).toBe(false);
  expect(verifyRun(store.id).recordsSealVerified).toBe(true);
});

test("an active read snapshot preserves WAL sidecars without making close fail", () => {
  const store = makeStore();
  store.finish("failed");
  const reader = new Database(join(store.dir, "run.sqlite"), { readonly: true });
  reader.exec("BEGIN");
  reader.query("SELECT value FROM meta WHERE key='status'").get();
  expect(() => store.close()).not.toThrow();
  reader.exec("ROLLBACK");
  reader.close();
  expect(verifyRun(store.id).recordsSealVerified).toBe(true);
});

test("deleting the event tail cannot preserve a completed verified report", () => {
  const store = makeStore(); store.finish();
  store.db.exec("DELETE FROM events WHERE seq=(SELECT MAX(seq) FROM events)");
  expect(() => verifyRun(store.id)).toThrow();
});

test("deleting every event cannot preserve a verified report", () => {
  const store = makeStore(); store.finish();
  store.db.exec("DELETE FROM events");
  expect(() => verifyRun(store.id)).toThrow();
});

test("a non-contiguous event sequence is refused", () => {
  const store = makeStore(); store.finish();
  store.db.exec("UPDATE events SET seq=seq+10 WHERE seq=2");
  expect(() => verifyRun(store.id)).toThrow();
});

test("deleting a tool and rebuilding the file manifest cannot erase its execution event", () => {
  const store = makeStore(); const toolId = writeSyntheticTool(store); store.finish();
  rmSync(join(store.dir, "evidence", toolId), { recursive: true });
  store.seal();
  expect(() => verifyRun(store.id)).toThrow();
});

test("changing tool content and its checksum cannot reuse the original execution event", () => {
  const store = makeStore(); const toolId = writeSyntheticTool(store); store.finish();
  const path = join(store.dir, "evidence", toolId, "receipt.json");
  const payload = JSON.parse(readProject(path)); payload.result = { changedAfterExecution: true };
  const serialized = JSON.stringify(payload, null, 2);
  writeFileSync(path, serialized);
  writeFileSync(join(store.dir, "evidence", toolId, "receipt.sha256"), `${sha256(serialized)}\n`);
  store.seal();
  expect(() => verifyRun(store.id)).toThrow();
});

test("a tool artifact without an execution event is refused", () => {
  const store = makeStore(); writeSyntheticTool(store, false); store.finish();
  expect(() => verifyRun(store.id)).toThrow();
});

test("resume preserves old-generation tool linkage while sealing the new event tail", () => {
  const first = makeStore(); writeSyntheticTool(first); first.finish(); first.close();
  const resumed = new RunStore(first.config, first.id); stores.push(resumed); resumed.finish();
  const report = verifyRun(resumed.id);
  expect(report.eventSealVerified).toBe(true);
  expect(report.toolReceipts).toBe(1);
});

test("legacy manifests remain reportable with explicitly weaker assurance", () => {
  const store = makeStore(); store.finish(); legacyManifest(store);
  const report = verifyRun(store.id);
  expect(report.eventSealVerified).toBe(false);
  expect(report.recordsSealVerified).toBe(false);
  expect(String(report.evidenceAssurance)).toContain("legacy");
});

test("resuming old unbound tool history preserves legacy assurance rather than inventing an upgrade", () => {
  const first = makeStore();
  const id = writeSyntheticTool(first, false);
  const receipt = JSON.parse(readProject(join(first.dir, "evidence", id, "receipt.json")));
  // Reproduce the old producer's event format, with no receiptSha256 field.
  const kind = "tool_execution_receipted";
  const data = JSON.stringify({ id, tool: receipt.tool, role: receipt.role,
    toolCallId: receipt.toolCallId, success: receipt.success, error: receipt.error });
  const previousHash = (first.db.query("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").get() as { hash: string }).hash;
  const at = new Date().toISOString();
  const hash = sha256(JSON.stringify({ at, kind, payload: data, previousHash }));
  first.db.query("INSERT INTO events(at,kind,data,previous_hash,hash) VALUES(?,?,?,?,?)").run(at, kind, data, previousHash, hash);
  first.finish(); first.close();
  const resumed = new RunStore(first.config, first.id); stores.push(resumed);
  writeSyntheticTool(resumed); resumed.finish();
  expect(JSON.parse(readProject(join(resumed.dir, "evidence-manifest.json"))).schemaVersion).toBe(1);
  const report = verifyRun(resumed.id);
  expect(report.eventSealVerified).toBe(false);
  expect(report.toolReceipts).toBe(2);
  expect(String(report.evidenceAssurance)).toContain("legacy");
});

test("sealed timing rejects a changed metadata timestamp", () => {
  const store = makeStore(); store.finish();
  store.set("finished_at", "2000-01-01T00:00:00.000Z");
  expect(() => verifyRun(store.id)).toThrow();
});

test("missing or invalid legacy time is unknown rather than a fabricated zero duration", () => {
  const store = makeStore(); store.finish(); legacyManifest(store);
  store.set("started_at", "not-a-date");
  const report = verifyRun(store.id);
  expect(report.durationMs).toBeNull();
  expect(report.timingCertainty).toBe("invalid-or-missing");
});

test("validation payload changes cannot detach the verdict from its recorded event", () => {
  const store = makeStore(true);
  const id = newId("validation"); const lease = store.beginCase("synthetic-case", id);
  const result: Validation = { id, caseId: "synthetic-case", caseRevision: lease.revision,
    leaseId: lease.id, discoveredBy: null, validatedBy: store.validatorId, verdict: "inconclusive",
    reason: "Synthetic offline fixture; no target/model execution", receiptIds: [], checks: {}, timestamp: new Date().toISOString() };
  store.validation(result); store.finish();
  result.reason = "changed independently from the recorded validation event";
  store.db.query("UPDATE validations SET payload=? WHERE id=?").run(JSON.stringify(result), id);
  expect(() => verifyRun(store.id)).toThrow();
});

test("settled model usage changes cannot detach experiment metrics from the record seal", () => {
  const store = makeStore(false, true);
  const ledger = new ModelLedger(store, store.config.model!);
  const attempt = ledger.reserve({ inputTokens: 100, outputTokens: 20, purpose: "synthetic offline ledger fixture", model: store.config.model!.id });
  ledger.settle(attempt.id, { inputTokens: 12, outputTokens: 4 });
  store.finish();
  store.db.query("UPDATE model_attempts SET input_tokens=input_tokens+1 WHERE id=?").run(attempt.id);
  expect(() => verifyRun(store.id)).toThrow();
});

test("case-state changes cannot silently change resolved-case experiment metrics", () => {
  const store = makeStore(true);
  store.finish();
  store.db.exec("UPDATE cases SET state='ruled_out' WHERE id='synthetic-case'");
  expect(() => verifyRun(store.id)).toThrow();
});

test("releasing the real controller lease after sealing does not change immutable records", () => {
  const store = makeStore();
  const release = acquireRunLease(store.id);
  let released = false;
  try {
    store.finish();
    expect(store.get("controller_lease")).not.toBeNull();
    release(); released = true;
    expect(store.get("controller_lease")).toBeNull();
    const report = verifyRun(store.id);
    expect(report.eventSealVerified).toBe(true);
    expect(report.recordsSealVerified).toBe(true);
  } finally { if (!released) release(); }
});

test("a legitimate SQLite VACUUM preserves the logical record seal", () => {
  const store = makeStore();
  store.proposal({ syntheticFixture: "first", noExecutionClaim: true });
  store.proposal({ syntheticFixture: "second", noExecutionClaim: true });
  store.finish();
  store.db.exec("VACUUM");
  expect(verifyRun(store.id).recordsSealVerified).toBe(true);
});

test("a v2 manifest cannot omit its finished-record digest", () => {
  const store = makeStore(); store.finish();
  const path = join(store.dir, "evidence-manifest.json");
  const manifest = JSON.parse(readProject(path)); delete manifest.recordsDigest;
  writeJson(path, manifest);
  expect(() => verifyRun(store.id)).toThrow();
});

test("finished-run mode and failure metadata stay bound while controller lease remains mutable", () => {
  const store = makeStore(); store.finish();
  store.set("mode", "recipe-validation");
  store.set("failure", "unrecorded post-seal failure text");
  expect(() => verifyRun(store.id)).toThrow();
});

test("HTTP bodies and matching receipt records cannot be resealed away from original events", () => {
  const store = makeStore(), receipt = writeSyntheticHttp(store); store.finish();
  const originalEvents = store.db.query("SELECT * FROM events ORDER BY seq").all();
  receipt.body = '{"original":false,"forged":true}'; receipt.bodySha256 = sha256(receipt.body);
  writeFileSync(join(store.dir, receipt.bodyPath!), receipt.body);
  replaceHttpRecord(store, receipt); store.seal();
  expect(store.db.query("SELECT * FROM events ORDER BY seq").all()).toEqual(originalEvents);
  expect(() => verifyRun(store.id)).toThrow("HTTP receipt/event mismatch");
});

test.each(["role", "phase", "status", "error", "bodySha256", "actor"] as const)("sealed HTTP %s cannot contradict its event", field => {
  const store = makeStore(), receipt = writeSyntheticHttp(store); store.finish();
  const changes: Record<string, unknown> = { role: "researcher", phase: "other", status: 403,
    error: "changed", bodySha256: "0".repeat(64), actor: { ...receipt.actor, tenantId: "other" } };
  Object.assign(receipt, { [field]: changes[field] }); replaceHttpRecord(store, receipt); store.seal();
  expect(() => verifyRun(store.id)).toThrow("HTTP receipt/event mismatch");
});

test.each(["missing", "duplicate", "orphan"] as const)("sealed HTTP links reject %s events", mode => {
  const store = makeStore(), receipt = writeSyntheticHttp(store);
  const row = store.db.query<{ data: string }, []>("SELECT data FROM events WHERE kind='http_receipt'").get()!;
  const event = row.data;
  if (mode === "missing") store.db.exec("DELETE FROM events WHERE kind='http_receipt'");
  if (mode === "duplicate") store.event("http_receipt", JSON.parse(event));
  if (mode === "orphan") store.db.query("DELETE FROM receipts WHERE id=?").run(receipt.id);
  store.finish();
  expect(() => verifyRun(store.id)).toThrow(mode === "missing" ? "HTTP receipt lacks an event" :
    mode === "duplicate" ? "duplicate HTTP receipt event" : "HTTP receipt event lacks a record");
});

test("successful, denied and failed HTTP receipts retain sealed linkage across resume", () => {
  const first = makeStore();
  writeSyntheticHttp(first); writeSyntheticHttp(first, "Scope denied"); writeSyntheticHttp(first, "Transport failed");
  first.finish(); first.close();
  const resumed = new RunStore(first.config, first.id); stores.push(resumed); resumed.finish();
  const report = verifyRun(resumed.id);
  expect(report.receipts).toBe(3); expect(report.eventSealVerified).toBe(true); expect(report.recordsSealVerified).toBe(true);
});

test("legacy HTTP records without event bindings keep explicitly weaker assurance", () => {
  const store = makeStore(); writeSyntheticHttp(store); store.db.exec("DELETE FROM events WHERE kind='http_receipt'");
  store.finish(); legacyManifest(store);
  const report = verifyRun(store.id);
  expect(report.receipts).toBe(1); expect(report.eventSealVerified).toBe(false); expect(report.recordsSealVerified).toBe(false);
});

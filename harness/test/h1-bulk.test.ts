import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import { prepareH1Bulk, executeH1Bulk, type H1BulkSummary } from "../src/h1-bulk";
import { collectH1Reports, type H1HttpAdapter, type H1HttpResponse } from "../src/h1-collector";
import { directory, newId, readProject, sha256, writeExclusive, writeJson } from "../src/paths";

// Synthetic, injected public-source adapter only. These tests open no sockets or model sessions.
const epoch = Date.parse("2026-10-25T00:00:00.000Z");
const response = (body: string, status = 200, contentType = "application/json"): H1HttpResponse => ({ status, headers: { "content-type": contentType }, body: Buffer.from(body) });
const full = (id: string) => response(JSON.stringify({ id, public: true, title: "Synthetic fixture report", vulnerability_information: "## Summary\nOwned synthetic reference only." }));
function fixture(count = 70, handler?: (id: string) => H1HttpResponse | Promise<H1HttpResponse>) {
  const root = directory(`.state/harness/tests/${newId("h1bulk_test")}`), csv = join(root, "index.csv"), queueDirectory = join(root, "queues"), cacheDir = join(root, "cache");
  const ids = Array.from({ length: count }, (_, index) => String(index + 1));
  writeExclusive(csv, "id,url,title\n" + ids.map(id => `${id},https://hackerone.com/reports/${id},Synthetic ${id}\n`).join(""));
  const calls: string[] = []; let clock = epoch;
  const transport: H1HttpAdapter = async url => {
    calls.push(url);
    if (url.endsWith("/robots.txt")) return response("User-agent: *\nAllow: /reports/\n", 200, "text/plain");
    const id = /\/reports\/(\d+)\.json$/.exec(url)![1]; return handler ? await handler(id) : full(id);
  };
  const runtime = { transport, now: () => clock, sleep: async (ms: number) => { clock += ms; }, stateDirectory: join(root, "state") };
  return { root, csv, queueDirectory, cacheDir, ids, calls, runtime, advance: (ms: number) => { clock += ms; },
    prepare: () => prepareH1Bulk({ indexCsvPath: csv, cacheDir, directory: queueDirectory }),
    execute: (input: { queueId?: string; maxBatches?: number; maxTotalMs?: number; retryUnavailable?: boolean } = {}) => executeH1Bulk({ directory: queueDirectory, ...input }, runtime) };
}
function progress(summary: H1BulkSummary): any { return JSON.parse(readProject(summary.progressPath)); }
function plan(summary: H1BulkSummary): any { return JSON.parse(readProject(summary.planPath)); }

describe("durable all-known-ID H1 collection queue (synthetic adapter)", () => {
  test("prepares the entire explicit frontier without network or model activity", () => {
    const f = fixture(), ready = f.prepare(), frozen = plan(ready);
    expect(ready.totalKnownIds).toBe(70); expect(ready.pending).toBe(70); expect(ready.checked).toBe(0); expect(ready.modelCalls).toBe(0); expect(f.calls).toEqual([]);
    expect(frozen.reportIds).toEqual(f.ids); expect(frozen.indexSha256).toBe(sha256(readProject(f.csv)));
    expect(readProject(frozen.indexSnapshot)).toBe(readProject(f.csv)); expect(frozen.batchSize).toBe(32);
    expect(ready.completeness).toContain("known-index-only"); expect(ready.status).toBe("partial");
  });

  test("checkpoints batches of32, resumes remaining IDs and preserves immutable batch audits", async () => {
    const f = fixture(), ready = f.prepare(), first = await f.execute({ queueId: ready.queueId });
    expect(first.checked).toBe(32); expect(first.pending).toBe(38); expect(first.fetched).toBe(32); expect(first.recordedRequests).toBe(33); expect(first.status).toBe("partial");
    expect(first.stopReason).toBe("bulk-batch-budget-exhausted"); expect(progress(first).activeBatch).toBeNull();
    const firstAuditPath = progress(first).lastBatchArtifact, firstAudit = readProject(firstAuditPath);
    const done = await f.execute({ maxBatches: 2 });
    expect(done.queueId).toBe(ready.queueId); expect(done.status).toBe("completed-checked"); expect(done.checked).toBe(70); expect(done.pending).toBe(0);
    expect(done.batches).toBe(3); expect(done.availability.full_description).toBe(70); expect(done.recordedRequests).toBe(71); expect(done.requestCountComplete).toBe(true);
    expect(readProject(firstAuditPath)).toBe(firstAudit); expect(new Set(f.calls.filter(url => !url.endsWith("robots.txt"))).size).toBe(70);
    const calls = f.calls.length, again = await f.execute(); expect(again.checked).toBe(70); expect(f.calls.length).toBe(calls);
  });

  test("transport failure stops immediately; unattempted reports stay pending across backoff resume", async () => {
    let fail = true;
    const f = fixture(70, id => { if (id === "2" && fail) throw new Error("Synthetic DNS failure"); return full(id); });
    f.prepare(); const first = await f.execute({ maxBatches: 10 });
    expect(first.status).toBe("blocked"); expect(first.stopReason).toBe("transport_error"); expect(first.checked).toBe(2); expect(first.pending).toBe(68);
    expect(first.availability).toEqual({ full_description: 1, transport_error: 1 }); expect(first.fetched).toBe(2); expect(f.calls.length).toBe(3);
    const after = await f.execute({ maxBatches: 10 }); expect(after.checked).toBe(2); expect(after.pending).toBe(68); expect(f.calls.length).toBe(3);
    expect(Object.keys(progress(after).checked).sort()).toEqual(["1", "2"]);
    fail = false; f.advance(3600000); const resumed = await f.execute({ retryUnavailable: true }); expect(resumed.checked).toBe(34); expect(resumed.pending).toBe(36);
    expect(f.calls.some(url => url.endsWith("/2.json"))).toBe(true); expect(f.calls.filter(url => url.endsWith("/2.json")).length).toBe(1);
  });

  test("unknown source policy does not mark any report fetched or failed", async () => {
    const f = fixture(); f.runtime.transport = async url => { f.calls.push(url); return response("denied", 403, "text/plain"); };
    f.prepare(); const blocked = await f.execute({ maxBatches: 100 });
    expect(blocked.status).toBe("blocked"); expect(blocked.checked).toBe(0); expect(blocked.pending).toBe(70); expect(blocked.fetched).toBe(0); expect(blocked.availability).toEqual({});
    expect(f.calls).toEqual(["https://hackerone.com/robots.txt"]); expect(progress(blocked).checked).toEqual({});
    await f.execute(); expect(f.calls.length).toBe(1);
  });

  test("a blocking source failure stays blocked even when it was the final known ID", async () => {
    const f = fixture(1, () => response("denied", 403, "text/plain")); f.prepare();
    const blocked = await f.execute(); expect(blocked.checked).toBe(1); expect(blocked.pending).toBe(0); expect(blocked.status).toBe("blocked");
    expect(blocked.availability.blocked).toBe(1); expect(blocked.stopReason).toBe("blocked");
    const calls = f.calls.length; expect((await f.execute()).status).toBe("blocked"); expect(f.calls.length).toBe(calls);
  });

  test("cached records are checked without new HTTP; completed-checked does not mean all full descriptions", async () => {
    const f = fixture(2, id => id === "1" ? response("missing", 404) : full(id));
    await collectH1Reports({ indexCsvPath: f.csv, cacheDir: f.cacheDir }, f.runtime);
    const calls = f.calls.length; f.prepare(); const done = await f.execute();
    expect(done.status).toBe("completed-checked"); expect(done.checked).toBe(2); expect(done.cached).toBe(2); expect(done.fetched).toBe(0);
    expect(done.availability).toEqual({ not_found: 1, full_description: 1 }); expect(done.recordedRequests).toBe(0); expect(f.calls.length).toBe(calls);
  });

  test("time budget retains the first real fetch and leaves the rest unattempted", async () => {
    const f = fixture(5); f.prepare(); const partial = await f.execute({ maxBatches: 100, maxTotalMs: 1001 });
    expect(partial.status).toBe("partial"); expect(partial.stopReason).toBe("wait-budget-exhausted"); expect(partial.checked).toBe(1); expect(partial.pending).toBe(4);
    expect(partial.recordedRequests).toBe(2); expect(f.calls.length).toBe(2);
  });

  test("resume rejects changed original or frozen index and altered plan before any request", async () => {
    const source = fixture(2), ready = source.prepare(); writeJson(source.csv, { changed: true });
    await expect(source.execute({ queueId: ready.queueId })).rejects.toThrow("index SHA256 changed"); expect(source.calls.length).toBe(0);
    const frozen = fixture(2), second = frozen.prepare(); writeJson(plan(second).indexSnapshot, { changed: true });
    await expect(frozen.execute()).rejects.toThrow("index SHA256 changed"); expect(frozen.calls.length).toBe(0);
    const altered = fixture(2), third = altered.prepare(), data = plan(third); data.reportIds.push("999"); writeJson(third.planPath, data);
    await expect(altered.execute()).rejects.toThrow("plan integrity mismatch"); expect(altered.calls.length).toBe(0);
  });

  test("recovers an already completed immutable batch after interrupted progress write without refetch", async () => {
    const f = fixture(3); f.prepare(); const done = await f.execute(), previous = progress(done), audit = JSON.parse(readProject(previous.lastBatchArtifact));
    const intentPath = previous.lastBatchArtifact.replace(/\.result\.json$/, ".intent.json"), intent = JSON.parse(readProject(intentPath));
    writeJson(done.progressPath, { ...previous, checked: {}, batches: 0, recordedRequests: 0, status: "partial", lastBatchArtifact: null,
      activeBatch: { id: intent.id, offset: intent.offset, selectedReportIds: intent.selectedReportIds, intentPath, resultPath: previous.lastBatchArtifact } });
    const calls = f.calls.length, recovered = await f.execute();
    expect(recovered.status).toBe("completed-checked"); expect(recovered.checked).toBe(3); expect(recovered.recordedRequests).toBe(audit.result.requests); expect(f.calls.length).toBe(calls);
    expect(progress(recovered).activeBatch).toBeNull(); expect(recovered.interruptedBatches).toBe(0);
  });

  test("incomplete read-only intent resumes pending IDs but marks unknown request accounting", async () => {
    const f = fixture(2), ready = f.prepare(), p = progress(ready), root = ready.planPath.replace(/\/plan\.json$/, ""), id = newId("batch");
    const active = { id, offset: 0, selectedReportIds: ["1", "2"], intentPath: join(root, "batches", `${id}.intent.json`), resultPath: join(root, "batches", `${id}.result.json`) };
    writeExclusive(active.intentPath, JSON.stringify({ kind: "hackerone-bulk-readonly-batch-intent", ...active })); writeJson(ready.progressPath, { ...p, activeBatch: active });
    const resumed = await f.execute(); expect(resumed.checked).toBe(2); expect(resumed.interruptedBatches).toBe(1); expect(resumed.requestCountComplete).toBe(false);
    expect(resumed.status).toBe("completed-checked");
  });

  test("live owner and invalid invocation budgets are rejected without dispatch", async () => {
    const f = fixture(2), ready = f.prepare(), root = ready.planPath.replace(/\/plan\.json$/, "");
    writeExclusive(join(root, ".execute.lock"), JSON.stringify({ pid: process.pid, token: "synthetic-owner" }));
    await expect(f.execute()).rejects.toThrow("live process"); expect(f.calls.length).toBe(0);
    await expect(f.execute({ maxTotalMs: 60001 })).rejects.toThrow("time budget");
    await expect(f.execute({ maxBatches: 1001 })).rejects.toThrow("batch count");
  });
});

import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { HttpBroker } from "../src/broker";
import { executeResearch } from "../src/controller";
import { parseH1Config } from "../src/h1-config";
import { normalizeH1Report } from "../src/h1-format";
import { importH1ConvertedBatch, H1ConvertedStore } from "../src/h1-markdown";
import { H1Runtime } from "../src/h1-runtime";
import { H1Store } from "../src/h1-store";
import type { performModelHttpAttempt } from "../src/model-gateway";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { directory, inside, isolateProcess, newId, readProject, ROOT, sha256, STATE, writeExclusive, writeJson } from "../src/paths";
import { verifyRun } from "../src/report";
import { RunStore } from "../src/store";
import type { RunConfig } from "../src/types";

// Real pinned SDK, broker, tool receipts and source evidence. All model and
// target transports are scripted callbacks: no sockets or actual inference.
const paths = new Set<string>(), stores = new Set<RunStore>(), brokers = new Set<HttpBroker>(), programs = new Set<string>();
const envBefore = new Map<string, string | undefined>();
afterEach(() => {
  for (const broker of brokers) broker.close(); brokers.clear();
  for (const store of stores) store.close(); stores.clear();
  for (const path of paths) rmSync(path, { recursive: true, force: true }); paths.clear();
  for (const [key, value] of envBefore) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } envBefore.clear();
  if (programs.size) {
    const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true });
    try { for (const program of programs) { db.query("DELETE FROM dispatches WHERE program=?").run(program); db.query("DELETE FROM policies WHERE program=?").run(program); } }
    finally { db.close(); programs.clear(); }
  }
});
const gitSha = (body: string) => createHash("sha1").update(`blob ${Buffer.byteLength(body)}\0`).update(body).digest("hex");
function textSource(id: string, summary: string): string {
  return `ReportLink:https://hackerone.com/reports/${id}\r\nWeaknessName:Synthetic fixture metadata\r\nReporter:https://hackerone.com/TXT_UNREQUESTED_REPORTER_SENTINEL\r\nReportedTo:Owned fixture\r\nBountyAmount:\r\nSeverity:medium\r\nState:Closed\r\nDateOfDisclosure:01.02.2020 3:04:05\r\n\r\nSummary:\r\n${summary}`;
}
function setup() {
  isolateProcess();
  const root = directory(`.state/harness/tests/${newId("h1textsdk")}`); paths.add(root);
  const cacheDir = join(root, "cache"), convertedDir = join(cacheDir, "markdown-references");
  const raw = textSource("111", "# TXT_ONLY_SELECTION_TITLE\r\n## Overview\r\nTXT_UNREQUESTED_OVERVIEW_SENTINEL\r\n" +
    "Unrequested source introduction. ".repeat(300) + "\r\n## Steps to reproduce\r\nTXT_REPRODUCTION_SENTINEL: compare two owned fixture accounts. ç漢字🧪\r\n" +
    "Source section text only. ".repeat(300) + "\r\nTXT_FAR_UNREQUESTED_SUFFIX_SENTINEL\r\n");
  const outside = textSource("999", "# Other synthetic reference\r\nTXT_OUTSIDE_ALLOWLIST_SENTINEL\r\n");
  const entries = [raw, outside].map((body, index) => ({ index, path: `Synthetic/${index ? "999" : "111"}.txt`, body, gitBlobSha1: gitSha(body), expectedBytes: Buffer.byteLength(body) }));
  const manifestPath = join(root, "manifest.json"), batchPath = join(root, "batch.jsonl");
  writeJson(manifestPath, { schemaVersion: 1, repository: "aldaor/HackerOneReports", commit: "a".repeat(40), treeSha: "b".repeat(40), truncated: false,
    files: entries.map(entry => ({ path: entry.path, sha: entry.gitBlobSha1, size: entry.expectedBytes, type: "blob", mode: "100644" })) });
  writeExclusive(batchPath, entries.map(entry => JSON.stringify(entry)).join("\n") + "\n");
  expect(importH1ConvertedBatch({ batchPath, manifestPath, directory: convertedDir }, "text").imported).toBe(2);
  const offline = createOfflineSystemFixture("fixed");
  for (const [key, value] of Object.entries(offline.env)) { if (!envBefore.has(key)) envBefore.set(key, process.env[key]); process.env[key] = value; }
  const config: RunConfig = { ...offline.config, profile: "rag", cases: [], targetState: undefined, labReset: undefined,
    hackerone: parseH1Config({ directory: cacheDir, reportIds: ["111"], bodyAccess: "private-reference", exclusive: true }) };
  programs.add(config.programId);
  return { root, cacheDir, raw, offline, config, converted: new H1ConvertedStore({ directory: convertedDir, bodyAccess: "private-reference" }) };
}
function reply(model: string, turn: number, tool?: { name: string; arguments: unknown }) {
  const delta = tool ? { role: "assistant", tool_calls: [{ index: 0, id: `text_fixture_call_${turn}`, type: "function", function: { name: tool.name, arguments: JSON.stringify(tool.arguments) } }] } :
    { role: "assistant", content: "Scripted TXT retrieval complete; no real model or vulnerability claim." };
  const frame = { id: `text_fixture_chat_${turn}`, object: "chat.completion.chunk", created: Math.floor(Date.now() / 1000), model, choices: [{ index: 0, delta, finish_reason: null }] };
  const end = { ...frame, choices: [{ index: 0, delta: {}, finish_reason: tool ? "tool_calls" : "stop" }], usage: { prompt_tokens: 100, completion_tokens: 40, total_tokens: 140 } };
  const body = Buffer.from(`data: ${JSON.stringify(frame)}\n\ndata: ${JSON.stringify(end)}\n\ndata: [DONE]\n\n`);
  return { status: 200, headers: { "content-type": "text/event-stream" }, body, requestId: `scripted-text-protocol-${turn}`, bytes: body.length };
}
function toolResults(input: any): any[] {
  return input.messages.filter((message: any) => message.role === "tool").map((message: any) => { try { return typeof message.content === "string" ? JSON.parse(message.content) : message.content; } catch { return null; } }).filter(Boolean);
}
function runtime(f: ReturnType<typeof setup>) {
  const store = new RunStore({ ...f.config, model: undefined }); stores.add(store); paths.add(store.dir);
  const broker = new HttpBroker(store.config, store, { transport: f.offline.targetTransport }); brokers.add(broker);
  return { store, broker, runtime: new H1Runtime(f.config.hackerone!, store),
    observe: () => broker.request({ target: "offline-api", actor: "owner", path: "/meta", method: "GET" }, "researcher", newId("text_observe")) };
}
function primaryBlocked(f: ReturnType<typeof setup>): void {
  // Synthetic source observation for precedence testing, never real HackerOne evidence.
  const body = "Synthetic denied primary-source response", archive = new H1Store({ directory: f.cacheDir });
  archive.recordFetch({ reportId: "111", raw: body, normalized: normalizeH1Report("111", { body, fetch: { url: "https://hackerone.com/reports/111.json",
    checkedAt: new Date().toISOString(), statusCode: 403, transport: "anonymous-http", knownPublicId: true, indexMetadata: { title: "Primary denied source" } } }) });
}

test("actual pinned SDK lazily reads a selected TXT Summary excerpt and preserves exact whole TXT source evidence", async () => {
  const f = setup(), serialized: string[] = [];
  const sequence = [
    { name: "search_hackerone_reports", arguments: { query: "111", limit: 1 } },
    { name: "read_hackerone_report", arguments: { reportId: "111", section: "mirror_text_0", focus: "reproduction", maxBytes: 2048 } },
    { name: "target_request", arguments: { target: "offline-api", actor: "owner", path: "/meta", method: "GET" } },
    { name: "search_hackerone_reports", arguments: { query: "111", limit: 1 } },
    { name: "read_hackerone_report", arguments: { reportId: "111", section: "mirror_text_0", focus: "reproduction", maxBytes: 2048 } },
    { name: "read_hackerone_report", arguments: { reportId: "111", section: "mirror_text_0", focus: "reproduction", maxBytes: 2048 } },
  ];
  const modelTransport: typeof performModelHttpAttempt = async body => {
    const input = JSON.parse(body), turn = serialized.length; serialized.push(body);
    expect(input.tools.map((tool: any) => tool.function.name).sort()).toEqual(["propose_finding", "read_hackerone_report", "search_hackerone_reports", "target_request"]);
    for (const omitted of ["TXT_OUTSIDE_ALLOWLIST_SENTINEL", "TXT_UNREQUESTED_REPORTER_SENTINEL", "TXT_UNREQUESTED_OVERVIEW_SENTINEL", "TXT_FAR_UNREQUESTED_SUFFIX_SENTINEL"]) expect(body).not.toContain(omitted);
    if (turn <= 4) expect(body).not.toContain("TXT_REPRODUCTION_SENTINEL");
    const outputs = toolResults(input), last = outputs.at(-1);
    if (turn === 1) expect(last).toEqual({ status: "observe_target_first" });
    if (turn === 2) expect(last).toEqual({ status: "search_and_select_report_first" });
    if (turn === 3) { expect(last.receiptId).toMatch(/^http_/); expect(last.path).toBe("/meta"); }
    if (turn === 4) {
      expect(last.kind).toBe("h1-metadata-cards"); expect(last.bodyIncluded).toBe(false); expect(last.reports).toHaveLength(1);
      expect(last.reports[0]).toMatchObject({ id: "111", availability: "converted_excerpt", sourceBasis: "historical-converted-text", sourceField: "Summary" });
      expect(last.reports[0].sections[0]).toMatchObject({ id: "mirror_text_0", kind: "converted_text" });
    }
    if (turn === 5) {
      expect(last.status).toBe("available"); expect(last.sourceBasis).toBe("historical-converted-text"); expect(last.availability).toBe("converted_excerpt"); expect(last.sourceField).toBe("Summary");
      expect(last.sourcePointer).toBe("raw-text"); expect(last.text).toContain("TXT_REPRODUCTION_SENTINEL"); expect(last.focusMatched).toBe(true);
      expect(last.text).not.toContain("ReportLink:"); expect(last.text).not.toContain("DateOfDisclosure:"); expect(Buffer.byteLength(JSON.stringify(last))).toBeLessThanOrEqual(2048);
      expect(Buffer.from(f.raw).subarray(last.startByte, last.endByte).toString("utf8")).toBe(last.text); expect(last.excerptSha256).toBe(sha256(last.text));
      expect(last.representation).toContain("not original HackerOne JSON"); expect(last.representation).toContain("unknown");
    }
    if (turn === 6) { expect(last.status).toBe("already_delivered"); expect(last.text).toBeUndefined(); }
    return reply(input.model, turn, sequence[turn]);
  };
  const summary = await executeResearch(f.config, undefined, { onRunStarted: id => paths.add(join(ROOT, "harness/runs", id)),
    brokerFactory: (config, store) => new HttpBroker(config, store, { transport: f.offline.targetTransport }), modelTransport });
  expect(summary.status).toBe("completed"); expect(serialized).toHaveLength(7); expect(f.offline.statistics.networkCalls).toBe(0); expect(f.offline.statistics.loginCalls).toBe(1);
  const runId = String(summary.runId), runDir = join(ROOT, "harness/runs", runId), report = verifyRun(runId) as any;
  expect(report.eventSealVerified).toBe(true); expect(report.recordsSealVerified).toBe(true); expect(report.toolReceipts).toBe(6); expect(report.accepted).toHaveLength(0);
  const sources = join(runDir, "evidence", "h1-sources"), names = readdirSync(sources), whole = names.filter(name => name.endsWith(".txt"));
  expect(whole).toHaveLength(1); expect(names).toHaveLength(2); expect(whole[0]).toBe(`111.${sha256(f.raw)}.txt`);
  expect(readFileSync(join(sources, whole[0])).equals(Buffer.from(f.raw))).toBe(true);
  const provenance = JSON.parse(readProject(join(sources, `111.${sha256(f.raw)}.provenance.json`)));
  expect(provenance).toMatchObject({ reportId: "111", sourceSha256: sha256(f.raw), sourceBasis: "historical-converted-text", sourceField: "Summary", gitBlobSha1: gitSha(f.raw),
    mirror: { repository: "aldaor/HackerOneReports", path: "Synthetic/111.txt", commit: "a".repeat(40), treeSha: "b".repeat(40) }, representation: "untrusted-reference-source-not-target-finding-proof" });
  expect(provenance.rights.sharedCorpusEligible).toBe(false); expect(provenance.rights.redistributionAllowed).toBe(false);
  const db = new Database(join(runDir, "run.sqlite"), { create: false, readonly: true });
  try {
    const events = (db.query("SELECT kind,data FROM events ORDER BY seq").all() as { kind: string; data: string }[]).map(row => ({ kind: row.kind, data: JSON.parse(row.data) }));
    expect([...events.find(event => event.kind === "omp_session_ready")!.data.activeToolNames].sort()).toEqual(["propose_finding", "read_hackerone_report", "search_hackerone_reports", "target_request"]);
    const delivered = events.filter(event => event.kind === "h1_reference_delivered"); expect(delivered).toHaveLength(2);
    const budget = JSON.parse((db.query("SELECT value FROM meta WHERE key='h1_context_budget'").get() as { value: string }).value);
    expect(budget.searches).toBe(1); expect(budget.reads).toBe(1); expect(budget.bytes).toBe(delivered.reduce((sum, event) => sum + event.data.bytes, 0)); expect(budget.bytes).toBeLessThanOrEqual(f.config.hackerone!.maxContextBytes);
    const receipts = events.filter(event => event.kind === "tool_execution_receipted").map(event => JSON.parse(readProject(join(runDir, "evidence", event.data.id, "receipt.json"))));
    expect(receipts.map(receipt => receipt.tool)).toEqual(sequence.map(tool => tool.name)); expect(receipts.every(receipt => receipt.success)).toBe(true);
    expect(receipts[4].result.sourceField).toBe("Summary"); expect(receipts[5].result.status).toBe("already_delivered");
  } finally { db.close(); }
});

test("a blocked primary entry suppresses TXT metadata selection and cannot fall back to a converted source", async () => {
  const f = setup(); primaryBlocked(f); const r = runtime(f); await r.observe();
  const convertedOnlyQuery = r.runtime.search("TXT_ONLY_SELECTION_TITLE", 1) as any; expect(convertedOnlyQuery.reports).toHaveLength(0);
  expect(r.runtime.read({ reportId: "111", section: "mirror_text_0" })).toEqual({ status: "search_and_select_report_first" });
  const primary = r.runtime.search("111", 1) as any; expect(primary.reports).toHaveLength(1); expect(primary.reports[0].availability).toBe("blocked"); expect(primary.reports[0].sourceBasis).toBe("anonymous-http");
  expect(r.runtime.read({ reportId: "111", section: "mirror_text_0" })).toEqual({ status: "primary_version_present_no_converted_fallback" });
  expect(existsSync(join(r.store.dir, "evidence", "h1-sources"))).toBe(false); expect(f.offline.statistics.networkCalls).toBe(0);
});

test("a primary denial added after TXT selection invalidates the cached selection before any source text is delivered", async () => {
  const f = setup(), r = runtime(f); await r.observe(); const selected = r.runtime.search("111", 1) as any;
  expect(selected.reports[0].sourceBasis).toBe("historical-converted-text"); primaryBlocked(f);
  expect(() => r.runtime.read({ reportId: "111", section: "mirror_text_0", focus: "reproduction" })).toThrow("archive changed");
  expect(existsSync(join(r.store.dir, "evidence", "h1-sources"))).toBe(false);
  const budget = JSON.parse(r.store.get("h1_context_budget")!); expect(budget.reads).toBe(0); expect(f.offline.statistics.networkCalls).toBe(0);
});

import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { HttpBroker } from "../src/broker";
import { executeResearch } from "../src/controller";
import { parseConfig } from "../src/config";
import { parseH1Config } from "../src/h1-config";
import { normalizeH1Report } from "../src/h1-format";
import { H1Store } from "../src/h1-store";
import type { performModelHttpAttempt } from "../src/model-gateway";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { directory, inside, isolateProcess, newId, readProject, ROOT, STATE } from "../src/paths";
import { verifyRun } from "../src/report";
import { RunStore } from "../src/store";
import type { RunConfig } from "../src/types";

// The pinned SDK performs real tool registration, schema serialization, dispatch,
// receipt writing and transcript assembly. Model/target sockets are replaced by
// explicitly scripted callbacks: this is not a live LLM capability evaluation.
const paths = new Set<string>(), programs = new Set<string>(), envBefore = new Map<string, string | undefined>();
afterEach(() => {
  for (const path of paths) rmSync(path, { recursive: true, force: true }); paths.clear();
  for (const [key, value] of envBefore) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } envBefore.clear();
  if (programs.size) {
    const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true });
    try { for (const program of programs) { db.query("DELETE FROM dispatches WHERE program=?").run(program); db.query("DELETE FROM policies WHERE program=?").run(program); } }
    finally { db.close(); programs.clear(); }
  }
});
function setup(profile: RunConfig["profile"] = "rag") {
  isolateProcess();
  const root = directory(`.state/harness/tests/${newId("h1sdk")}`); paths.add(root);
  const archive = new H1Store({ directory: join(root, "cache"), bodyAccess: "private-reference" });
  for (const [id, title, description] of [
    ["111", "Authorization object boundary", "## Overview\nUNREQUESTED_OVERVIEW_SENTINEL\n" + "Unrequested introductory text. ".repeat(300) + "\n## Steps to reproduce\nH1_REPRODUCTION_SENTINEL: compare two owned accounts.\n" + "Source reproduction details. ".repeat(300) + "\nFAR_UNREQUESTED_SUFFIX_SENTINEL"],
    ["999", "Authorization unrelated report", "OUTSIDE_ALLOWLIST_SOURCE_SENTINEL"],
  ]) {
    const body = JSON.stringify({ id, public: true, title, vulnerability_information: description, reporter: { avatar_url: "UNREQUESTED_AVATAR_SENTINEL" }, attachments: ["UNREQUESTED_ATTACHMENT_SENTINEL"] });
    const gitBlobSha1 = createHash("sha1").update(`blob ${Buffer.byteLength(body)}\0`).update(body).digest("hex");
    archive.recordFetch({ reportId: id, raw: body, normalized: normalizeH1Report(id, { body, fetch: { url: `https://hackerone.com/reports/${id}.json`, checkedAt: new Date().toISOString(), statusCode: null, transport: "operator-file",
      mirror: { repository: "zzzteph/bugbounty-monitor", commit: "a".repeat(40), treeSha: "b".repeat(40), path: `reports/fixture/${id}.json`, gitBlobSha1 } } }) });
  }
  const offline = createOfflineSystemFixture("fixed");
  for (const [key, value] of Object.entries(offline.env)) { if (!envBefore.has(key)) envBefore.set(key, process.env[key]); process.env[key] = value; }
  const config: RunConfig = { ...offline.config, profile, cases: [], targetState: undefined, labReset: undefined,
    hackerone: parseH1Config({ directory: archive.directory, reportIds: ["111"], bodyAccess: "private-reference", exclusive: true }) };
  programs.add(config.programId);
  return { root, archive, offline, config };
}
function reply(model: string, turn: number, tool?: { name: string; arguments: unknown }) {
  const delta = tool ? { role: "assistant", tool_calls: [{ index: 0, id: `h1_fixture_call_${turn}`, type: "function", function: { name: tool.name, arguments: JSON.stringify(tool.arguments) } }] } :
    { role: "assistant", content: "Scripted offline source-retrieval protocol complete; no live model/target claim." };
  const frame = { id: `h1_fixture_chat_${turn}`, object: "chat.completion.chunk", created: Math.floor(Date.now() / 1000), model, choices: [{ index: 0, delta, finish_reason: null }] };
  const end = { ...frame, choices: [{ index: 0, delta: {}, finish_reason: tool ? "tool_calls" : "stop" }], usage: { prompt_tokens: 100, completion_tokens: 40, total_tokens: 140 } };
  const body = Buffer.from(`data: ${JSON.stringify(frame)}\n\ndata: ${JSON.stringify(end)}\n\ndata: [DONE]\n\n`);
  return { status: 200, headers: { "content-type": "text/event-stream" }, body, requestId: `h1-scripted-protocol-${turn}`, bytes: body.length };
}
function responsesReply(model: string, turn: number) {
  const id = `resp_h1_fixture_${turn}`;
  const item = { id: `msg_h1_fixture_${turn}`, type: "message", role: "assistant", status: "completed",
    content: [{ type: "output_text", text: "Scripted Responses protocol complete.", annotations: [] }] };
  const events = [
    { type: "response.created", response: { id, status: "in_progress", model, output: [] } },
    { type: "response.output_item.added", output_index: 0, item: { ...item, status: "in_progress", content: [] } },
    { type: "response.content_part.added", item_id: item.id, output_index: 0, content_index: 0, part: { type: "output_text", text: "", annotations: [] } },
    { type: "response.output_text.delta", item_id: item.id, output_index: 0, content_index: 0, delta: "Scripted Responses protocol complete." },
    { type: "response.output_text.done", item_id: item.id, output_index: 0, content_index: 0, text: "Scripted Responses protocol complete." },
    { type: "response.output_item.done", output_index: 0, item },
    { type: "response.completed", response: { id, status: "completed", model, output: [item], usage: { input_tokens: 100, output_tokens: 40, total_tokens: 140 } } },
  ];
  const body = Buffer.from(events.map(event => `data: ${JSON.stringify(event)}\n\n`).join(""));
  return { status: 200, headers: { "content-type": "text/event-stream" }, body, requestId: `h1-responses-protocol-${turn}`, bytes: body.length };
}
function toolResults(input: any): any[] {
  return input.messages.filter((message: any) => message.role === "tool").map((message: any) => { try { return typeof message.content === "string" ? JSON.parse(message.content) : message.content; } catch { return null; } }).filter(Boolean);
}
function scanNoSecrets(path: string, secrets: string[]): void {
  for (const entry of readdirSync(inside(path), { withFileTypes: true })) {
    const child = join(path, entry.name);
    if (entry.isSymbolicLink()) throw new Error("Unexpected test artifact symlink");
    if (entry.isDirectory()) scanNoSecrets(child, secrets);
    else for (const secret of secrets) expect(readFileSync(inside(child)).includes(Buffer.from(secret))).toBe(false);
  }
}

test("actual SDK has exactly4 H1-exclusive tools and lazily sends one selected source chunk after a broker observation", async () => {
  const f = setup(), serialized: string[] = [];
  const sequence = [
    { name: "search_hackerone_reports", arguments: { query: "authorization", limit: 1 } },
    { name: "read_hackerone_report", arguments: { reportId: "111", section: "description_0", focus: "reproduction", maxBytes: 2048 } },
    { name: "target_request", arguments: { target: "offline-api", actor: "owner", path: "/meta", method: "GET" } },
    { name: "search_hackerone_reports", arguments: { query: "111", limit: 1 } },
    { name: "read_hackerone_report", arguments: { reportId: "111", section: "description_0", focus: "reproduction", maxBytes: 2048 } },
    { name: "read_hackerone_report", arguments: { reportId: "111", section: "description_0", focus: "reproduction", maxBytes: 2048 } },
  ];
  const modelTransport: typeof performModelHttpAttempt = async (body, options) => {
    const input = JSON.parse(body), turn = serialized.length; serialized.push(body);
    expect(options.endpoint.url).toBe("http://127.0.0.1:9/v1/chat/completions");
    expect(input.tools.map((tool: any) => tool.function.name).sort()).toEqual(["propose_finding", "read_hackerone_report", "search_hackerone_reports", "target_request"]);
    expect(body).not.toContain("OUTSIDE_ALLOWLIST_SOURCE_SENTINEL"); expect(body).not.toContain("UNREQUESTED_OVERVIEW_SENTINEL"); expect(body).not.toContain("FAR_UNREQUESTED_SUFFIX_SENTINEL"); expect(body).not.toContain("UNREQUESTED_AVATAR_SENTINEL"); expect(body).not.toContain("UNREQUESTED_ATTACHMENT_SENTINEL");
    if (turn <= 4) expect(body).not.toContain("H1_REPRODUCTION_SENTINEL");
    const outputs = toolResults(input);
    if (turn === 1) expect(outputs.at(-1)).toEqual({ status: "observe_target_first" });
    if (turn === 2) expect(outputs.at(-1)).toEqual({ status: "search_and_select_report_first" });
    if (turn === 3) { expect(outputs.at(-1).receiptId).toMatch(/^http_/); expect(outputs.at(-1).path).toBe("/meta"); }
    if (turn === 4) { expect(outputs.at(-1).kind).toBe("h1-metadata-cards"); expect(outputs.at(-1).bodyIncluded).toBe(false); expect(outputs.at(-1).reports[0].id).toBe("111"); expect(outputs.at(-1).reports[0].sourceBasis).toBe("historical-public-mirror"); }
    if (turn === 5) { expect(outputs.at(-1).status).toBe("available"); expect(outputs.at(-1).text).toContain("H1_REPRODUCTION_SENTINEL"); expect(outputs.at(-1).sourceBasis).toBe("historical-public-mirror"); expect(outputs.at(-1).sourcePointer).toBe("/vulnerability_information"); expect(outputs.at(-1).archiveCheckedAt).toBeTruthy(); expect(Buffer.byteLength(JSON.stringify(outputs.at(-1)))).toBeLessThanOrEqual(2048); }
    if (turn === 6) { expect(outputs.at(-1).status).toBe("already_delivered"); expect(outputs.at(-1).text).toBeUndefined(); }
    return reply(input.model, turn, sequence[turn]);
  };
  const summary = await executeResearch(f.config, undefined, { onRunStarted: id => paths.add(join(ROOT, "harness/runs", id)), brokerFactory: (config, store) => new HttpBroker(config, store, { transport: f.offline.targetTransport }), modelTransport });
  expect(summary.status).toBe("completed"); expect(serialized).toHaveLength(7); expect(f.offline.statistics.networkCalls).toBe(0); expect(f.offline.statistics.loginCalls).toBe(1);
  const runId = String(summary.runId), runDir = join(ROOT, "harness/runs", runId), report = verifyRun(runId) as any;
  expect(report.eventSealVerified).toBe(true); expect(report.recordsSealVerified).toBe(true); expect(report.toolReceipts).toBe(6); expect(report.accepted).toHaveLength(0);
  const db = new Database(join(runDir, "run.sqlite"), { create: false, readonly: true });
  try {
    const events = (db.query("SELECT kind,data FROM events ORDER BY seq").all() as { kind: string; data: string }[]).map(row => ({ kind: row.kind, data: JSON.parse(row.data) }));
    const active = events.find(event => event.kind === "omp_session_ready")!.data.activeToolNames; expect([...active].sort()).toEqual(["propose_finding", "read_hackerone_report", "search_hackerone_reports", "target_request"]);
    const delivered = events.filter(event => event.kind === "h1_reference_delivered"); expect(delivered).toHaveLength(2);
    const budget = JSON.parse((db.query("SELECT value FROM meta WHERE key='h1_context_budget'").get() as { value: string }).value); expect(budget.searches).toBe(1); expect(budget.reads).toBe(1); expect(budget.bytes).toBe(delivered.reduce((sum, event) => sum + event.data.bytes, 0)); expect(budget.bytes).toBeLessThanOrEqual(f.config.hackerone!.maxContextBytes);
    const toolEvents = events.filter(event => event.kind === "tool_execution_receipted");
    const receipts = toolEvents.map(event => JSON.parse(readProject(join(runDir, "evidence", event.data.id, "receipt.json"))));
    expect(receipts.map(receipt => receipt.tool)).toEqual(sequence.map(tool => tool.name)); expect(receipts.every(receipt => receipt.success)).toBe(true);
    expect(receipts[4].result.excerptSha256).toMatch(/^[a-f0-9]{64}$/); expect(receipts[5].result.status).toBe("already_delivered");
  } finally { db.close(); }
  scanNoSecrets(runDir, f.offline.privateSecrets());
});

test("actual baseline SDK exposes only target request/propose despite configured local H1 archive", async () => {
  const f = setup("baseline"); let callbacks = 0;
  const modelTransport: typeof performModelHttpAttempt = async (body) => {
    const input = JSON.parse(body); callbacks++;
    expect(input.tools.map((tool: any) => tool.function.name).sort()).toEqual(["propose_finding", "target_request"]);
    expect(body).not.toContain("H1_REPRODUCTION_SENTINEL"); expect(body).not.toContain("UNREQUESTED_OVERVIEW_SENTINEL"); return reply(input.model, callbacks);
  };
  const summary = await executeResearch(f.config, undefined, { onRunStarted: id => paths.add(join(ROOT, "harness/runs", id)), brokerFactory: (config, store) => new HttpBroker(config, store, { transport: f.offline.targetTransport }), modelTransport });
  expect(summary.status).toBe("completed"); expect(callbacks).toBe(1); expect(f.offline.statistics.targetCallbacks).toBe(0);
  const report = verifyRun(String(summary.runId)) as any; expect(report.toolReceipts).toBe(0); expect(report.recordsSealVerified).toBe(true);
});

test("compatible OpenAI API high reasoning is sealed into the request and session evidence", async () => {
  const f = setup("baseline");
  const config = parseConfig({ ...f.config, model: { ...f.config.model!, api: "responses", reasoningEffort: "high", tokenLimitField: "max_output_tokens" } });
  let callbacks = 0;
  const modelTransport: typeof performModelHttpAttempt = async (body, options) => {
    const input = JSON.parse(body) as Record<string, any>;
    callbacks++;
    expect(options.endpoint.url).toBe("http://127.0.0.1:9/v1/responses");
    expect(input.reasoning?.effort).toBe("high");
    expect(input.max_output_tokens).toBe(config.model!.maxOutputTokens);
    expect(input).not.toHaveProperty("max_tokens");
    expect(input).not.toHaveProperty("max_completion_tokens");
    return responsesReply(String(input.model), callbacks);
  };
  const summary = await executeResearch(config, undefined, { onRunStarted: id => paths.add(join(ROOT, "harness/runs", id)),
    brokerFactory: (value, store) => new HttpBroker(value, store, { transport: f.offline.targetTransport }), modelTransport });
  expect(summary.status).toBe("completed"); expect(callbacks).toBe(1);
  const runId = String(summary.runId), db = new Database(join(ROOT, "harness/runs", runId, "run.sqlite"), { readonly: true });
  try {
    const row = db.query("SELECT data FROM events WHERE kind='omp_session_ready'").get() as { data: string };
    expect(JSON.parse(row.data)).toMatchObject({ thinkingLevel: "high", configuredThinkingLevel: "high", reasoningEffort: "high", transport: { api: "responses", tokenLimitField: "max_output_tokens" } });
  } finally { db.close(); }
});

test("Responses SSE failure never triggers SDK retry loops or settles failed usage", async () => {
  const f = setup("baseline");
  const config = parseConfig({ ...f.config, model: { ...f.config.model!, api: "responses", reasoningEffort: "high", tokenLimitField: "max_output_tokens" } });
  let callbacks = 0;
  const modelTransport: typeof performModelHttpAttempt = async () => {
    callbacks++;
    const events = [
      { type: "response.created", response: { id: "resp_fail_1", status: "in_progress", output: [] } },
      { type: "response.failed", response: { id: "resp_fail_1", status: "failed", error: { code: "server_error", message: "synthetic upstream failure" }, usage: { input_tokens: 100, output_tokens: 10 } } },
    ];
    const body = Buffer.from(events.map(event => `data: ${JSON.stringify(event)}\n\n`).join(""));
    return { status: 200, headers: { "content-type": "text/event-stream" }, body, requestId: "h1-responses-fail-1", bytes: body.length };
  };
  const summary = await executeResearch(config, undefined, { onRunStarted: id => paths.add(join(ROOT, "harness/runs", id)),
    brokerFactory: (value, store) => new HttpBroker(value, store, { transport: f.offline.targetTransport }), modelTransport });
  expect(summary.status).toBe("failed");
  expect(callbacks).toBe(1);
  const runId = String(summary.runId), db = new Database(join(ROOT, "harness/runs", runId, "run.sqlite"), { readonly: true });
  try {
    const rows = db.query("SELECT state,input_tokens,output_tokens,metadata FROM model_attempts").all() as { state: string; input_tokens: number | null; output_tokens: number | null; metadata: string }[];
    expect(rows).toHaveLength(1);
    expect(rows[0].state).toBe("unreconciled");
    expect(rows[0].input_tokens).toBeNull();
    expect(JSON.parse(rows[0].metadata)).toMatchObject({ unreconciledReason: "provider_stream_error", eventType: "response.failed", errorCode: "server_error" });
  } finally { db.close(); }
});

test("cross-actor differential analyzer, duplicate-probe loop warning and proposal diagnostics enrich tool outputs", async () => {
  const f = setup("baseline");
  // omp.ts must be imported after setup()/isolateProcess() scrubs ambient HOME/env.
  const { computeCrossActorDiff, diagnoseCandidateProposal, toTargetObservation } = await import("../src/omp");
  const store = new RunStore(f.config);
  paths.add(store.dir);
  try {
    const ownerBody = JSON.stringify({ id: "seed", owner_id: "owned-a", secret: "private-marker" });
    const ownerReceipt = {
      id: "http_" + "a".repeat(32), runId: store.id, role: "researcher" as const, phase: "discovery",
      startedAt: new Date().toISOString(), finishedAt: new Date().toISOString(),
      request: { target: "offline-api", actor: "owner", path: "/objects/seed", method: "GET" },
      actor: { id: "owner", generation: store.generation, credentialTag: "tag-owner" },
      url: "http://127.0.0.1:9/objects/seed", status: 200, responseHeaders: { "content-type": "application/json" },
      bodyPath: "evidence/a/body.bin", bodySha256: createHash("sha256").update(ownerBody).digest("hex"), body: ownerBody,
      error: null, representation: "node-http-body-not-packet-capture" as const,
    };
    const otherReceipt = {
      ...ownerReceipt,
      id: "http_" + "b".repeat(32),
      request: { target: "offline-api", actor: "other", path: "/objects/seed", method: "GET" },
      actor: { id: "other", generation: store.generation, credentialTag: "tag-other" },
    };
    const anonDenied = {
      ...ownerReceipt,
      id: "http_" + "c".repeat(32),
      request: { target: "offline-api", actor: "anonymous", path: "/objects/seed", method: "GET" },
      actor: { id: "anonymous", generation: store.generation, credentialTag: "anonymous" },
      status: 401,
      body: JSON.stringify({ error: "unauthenticated" }),
      bodySha256: createHash("sha256").update(JSON.stringify({ error: "unauthenticated" })).digest("hex"),
    };
    store.receipt(ownerReceipt, {});
    store.receipt(otherReceipt, {});
    store.receipt(anonDenied, {});

    const observed = toTargetObservation(otherReceipt);
    expect(observed.signals?.sensitivePointers).toContain("/secret");
    expect(observed.signals?.resourceIdentifiers).toContainEqual({ pointer: "/id", value: "seed", kind: "alphanumeric-id" });

    const diff = computeCrossActorDiff(otherReceipt, [ownerReceipt, anonDenied]);
    expect(diff?.endpointPath).toBe("/objects/seed");
    expect(diff?.peers.find(p => p.actor === "owner")?.assessment).toBe("cross-actor-2xx-body-match");
    expect(diff?.peers.find(p => p.actor === "anonymous")?.assessment).toBe("access-control-differential");

    const diagnostics = diagnoseCandidateProposal({
      vulnClass: "API1:2023",
      target: "offline-api",
      path: "/objects/seed",
      actor: "other",
      receiptIds: [ownerReceipt.id, otherReceipt.id, anonDenied.id],
      description: "Cross-actor BOLA confirmed with anonymous negative control",
    }, store, f.offline.config);
    expect(diagnostics).toMatchObject({
      canonicalVulnClass: "BOLA",
      has2xxObservation: true,
      multiActorComparisonIncluded: true,
      anonymousControlObservedOnPath: true,
      publicEquivalentWarning: false,
      matchedConfiguredCaseIds: ["dynamic-owned-object-boundary"],
    });
  } finally {
    store.close();
  }
});

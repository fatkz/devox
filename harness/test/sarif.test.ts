import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { existsSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { HttpBroker } from "../src/broker";
import { validateCase } from "../src/checker";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { directory, inside, newId, readProject, ROOT, sha256, STATE, writeExclusive, writeJson } from "../src/paths";
import { verifyRun } from "../src/report";
import { exportVerifiedSARIF, SARIF_SCHEMA } from "../src/sarif";
import { RunStore } from "../src/store";
import type { Receipt, RunConfig, Validation } from "../src/types";

// Real broker/checker/sealing around an injected in-memory HTTP
// fixture, plus explicitly synthetic receipts for hostile URL serialization.
// There are no sockets, model calls, source-analysis or provider success claims.
const paths = new Set<string>(), programs = new Set<string>(), stores = new Set<RunStore>(), beforeEnv = new Map<string, string | undefined>();
afterEach(() => {
  for (const store of stores) store.close(); stores.clear();
  for (const path of paths) rmSync(path, { recursive: true, force: true }); paths.clear();
  for (const [key, value] of beforeEnv) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } beforeEnv.clear();
  if (programs.size) { const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true }); try { for (const program of programs) { db.query("DELETE FROM dispatches WHERE program=?").run(program); db.query("DELETE FROM policies WHERE program=?").run(program); } } finally { db.close(); programs.clear(); } }
});
function exportPaths(runId: string): void { paths.add(join(ROOT, "harness/exports", runId)); }
function payload(path: string): any { return JSON.parse(readProject(path)); }
function inventory(path: string): Record<string, string> {
  const result: Record<string, string> = {};
  // SQLite readers update SHM read marks; these coordination files are not
  // sealed content. Persistent DB, manifest and all evidence bytes must match.
  const visit = (dir: string): void => { for (const entry of readdirSync(dir, { withFileTypes: true })) { const child = join(dir, entry.name); if (entry.isDirectory()) visit(child); else if (!/-shm$|-wal$/.test(entry.name)) result[child.slice(path.length)] = sha256(readFileSync(child)); } };
  visit(path); return result;
}
async function checkedRun(mode: "vulnerable" | "fixed", privateQuery = false) {
  const fixture = createOfflineSystemFixture(mode);
  for (const [key, value] of Object.entries(fixture.env)) { if (!beforeEnv.has(key)) beforeEnv.set(key, process.env[key]); process.env[key] = value; }
  const config: RunConfig = { ...fixture.config, model: undefined, labReset: undefined, targetState: undefined };
  if (privateQuery) {
    config.cases = structuredClone(config.cases); config.cases[0].vulnClass = "unrecognized-private-class-label"; config.cases[0].invariant = "PRIVATE_INVARIANT_LITERAL";
    const recipe = config.cases[0];
    if (recipe.kind === "browser-execution") throw new Error("Expected the JSON SARIF fixture");
    recipe.workflow!.steps.find(step => step.stage === "probe")!.request.path += "?api_key=PRIVATE_QUERY_LITERAL&second=PRIVATE_SECOND_QUERY";
    recipe.negative[0].path += "?api_key=PRIVATE_QUERY_LITERAL&second=PRIVATE_SECOND_QUERY";
  }
  programs.add(config.programId);
  const store = new RunStore(config); stores.add(store); paths.add(store.dir); store.set("mode", "recipe-validation"); store.set("execution_overrides", "injected-host-test"); store.event("synthetic_sarif_checker_fixture", { noSocketsOrModelUsed: true });
  const broker = new HttpBroker(config, store, { transport: fixture.targetTransport });
  try { await validateCase(config.cases[0], broker, store, null); const summary = store.finish(); expect(summary.status).toBe("completed"); exportPaths(store.id); return { runId: store.id, fixture }; }
  finally { broker.close(); store.close(); stores.delete(store); }
}
function simpleStore(withCase = false): RunStore {
  const request = { target: "synthetic", actor: "anonymous", path: "/owned", method: "GET" };
  const config: RunConfig = { schemaVersion: 1, programId: newId("sarif_protocol"), profile: "baseline", objective: "Explicit synthetic SARIF protocol fixture; no target/model execution",
    targets: [{ id: "synthetic", origin: "http://127.0.0.1:9", pathPrefixes: ["/"], methods: ["GET"], allowLocal: true }], actors: [],
    cases: withCase ? [{ id: "synthetic-case", vulnClass: "synthetic-private-class", invariant: "Synthetic record only", matchPath: "/owned", positive: [{ name: "positive", request, expectStatus: [200] }], probe: request, negative: [request], witness: { pointer: "/marker", equals: true } }] : [],
    rate: { globalRps: 1, perHostRps: 1 }, maxRequests: 1, timeoutSeconds: 1, knowledgeDb: "deliverables/vuln_knowledge_base.db", skillIds: [] };
  const store = new RunStore(config); stores.add(store); paths.add(store.dir); exportPaths(store.id); store.event("synthetic_sarif_protocol_fixture", { noTargetOrModelUsed: true }); return store;
}
function recordedAcceptedUrl(url: string): RunStore {
  const store = simpleStore(true), id = newId("validation"), lease = store.beginCase("synthetic-case", id), receiptIds: string[] = [];
  for (let index = 0; index < 3; index++) {
    const receiptId = newId("http"), body = JSON.stringify({ marker: true, private_body: "PRIVATE_BODY_LITERAL" }), bodyPath = join("evidence", receiptId, "body.bin"); writeExclusive(join(store.dir, bodyPath), body);
    const at = new Date().toISOString();
    const receipt: Receipt = { id: receiptId, runId: store.id, role: "validator", phase: id, startedAt: at, finishedAt: at,
      request: { target: "synthetic", actor: "anonymous", path: "/owned?api_key=PRIVATE_QUERY_LITERAL", method: "GET" }, actor: { id: "anonymous", generation: store.generation }, url,
      status: 200, responseHeaders: { "x-private": "PRIVATE_HEADER_LITERAL", "set-cookie": "PRIVATE_COOKIE_LITERAL" }, bodyPath, bodySha256: sha256(body), body, error: null, representation: "node-http-body-not-packet-capture", transport: "injected-host-test" };
    store.receipt(receipt, { Authorization: "Bearer PRIVATE_REQUEST_AUTH_LITERAL" }); receiptIds.push(receiptId);
  }
  const validation: Validation = { id, caseId: "synthetic-case", caseRevision: lease.revision, leaseId: lease.id, discoveredBy: null, validatedBy: store.validatorId, verdict: "confirmed",
    reason: "PRIVATE_VALIDATION_REASON_LITERAL", receiptIds, checks: { positiveControls: true, preconditions: true, freshActorBinding: true, forbiddenEffect: true, negativeControls: true, completeEvidence: true }, timestamp: new Date().toISOString() };
  store.validation(validation); store.finish(); return store;
}

// Assertions cover the actual SARIF2.1.0 schema fields emitted by this small
// producer. They are not a general Draft7 validator or a full schema certificate.
// Primary specification/schema: the official OASIS URL exported by SARIF_SCHEMA.
function assertSarifShape(log: any): void {
  expect(Object.keys(log).sort()).toEqual(["$schema", "runs", "version"]); expect(log.$schema).toBe(SARIF_SCHEMA); expect(log.version).toBe("2.1.0"); expect(log.runs).toHaveLength(1);
  const run = log.runs[0]; expect(typeof run.tool.driver.name).toBe("string"); expect(run.tool.driver.version).toBe(payload("harness/package.json").version); expect(Array.isArray(run.tool.driver.rules)).toBe(true); expect(typeof run.invocations[0].executionSuccessful).toBe("boolean"); expect(Array.isArray(run.results)).toBe(true);
  expect(new Set(run.tool.driver.rules.map((rule: any) => rule.name)).size).toBe(run.tool.driver.rules.length);
  expect(run.properties.coverage.exhaustive).toBe(false); expect(run.properties.claims.noVulnerabilities).toBe(false);
  for (const result of run.results) {
    expect(result.ruleId).toMatch(/^harness\.case\/[a-f0-9]{64}$/); expect(Number.isInteger(result.ruleIndex)).toBe(true); expect(run.tool.driver.rules[result.ruleIndex].id).toBe(result.ruleId); expect(typeof result.message.text).toBe("string"); expect(result.kind).toBe("fail"); expect(result.level).toBe("warning");
    expect(result.partialFingerprints["acceptedCase/v1"]).toMatch(/^[a-f0-9]{64}$/); const url = new URL(result.locations[0].physicalLocation.artifactLocation.uri); expect(url.username).toBe(""); expect(url.password).toBe(""); expect(url.search).toBe(""); expect(url.hash).toBe(""); expect(result.locations[0].physicalLocation.region).toBeUndefined();
    expect(result.webRequest.target).toBe(url.origin + url.pathname); expect(result.properties.severityAssessment).toBe("unscored"); expect(result.properties.receiptIds.every((id: string) => /^http_[a-f0-9]{32}$/.test(id))).toBe(true);
  }
}

test("actual offline broker/checker confirmed case exports one standards-shaped result tied to sealed evidence digests", async () => {
  const f = await checkedRun("vulnerable"), before = inventory(join(ROOT, "harness/runs", f.runId)), result = exportVerifiedSARIF({ runId: f.runId }), log = payload(result.sarifPath), provenance = payload(result.provenancePath);
  expect(result.results).toBe(1); expect(result.runStatus).toBe("completed"); expect(result.reused).toBe(false); assertSarifShape(log); expect(log.runs[0].invocations[0].executionSuccessful).toBe(true);
  expect(result.sourceManifestDigest).toBe(verifyRun(f.runId).evidenceManifestDigest); expect(result.sarifSha256).toBe(sha256(readProject(result.sarifPath))); expect(result.provenanceSha256).toBe(sha256(readProject(result.provenancePath)));
  expect(provenance.source.recordsDigest).toMatch(/^[a-f0-9]{64}$/); expect(provenance.source.eventSeal.hash).toMatch(/^[a-f0-9]{64}$/); expect(provenance.evidence[0].receipts.length).toBeGreaterThanOrEqual(3); expect(provenance.evidence[0].receipts.every((item: any) => /^[a-f0-9]{64}$/.test(item.receiptSha256) && /^[a-f0-9]{64}$/.test(item.bodySha256))).toBe(true);
  expect(inventory(join(ROOT, "harness/runs", f.runId))).toEqual(before); expect(f.fixture.statistics.networkCalls).toBe(0);
});

test("zero accepted findings is an empty result set with explicit nonexhaustive/no-no-vulnerabilities claims", async () => {
  const f = await checkedRun("fixed"), result = exportVerifiedSARIF({ runId: f.runId }), log = payload(result.sarifPath); assertSarifShape(log);
  expect(result.results).toBe(0); expect(log.runs[0].results).toEqual([]); expect(log.runs[0].tool.driver.rules).toEqual([]); expect(log.runs[0].properties.coverage.resolvedCases).toBe(1); expect(log.runs[0].properties.claims.noVulnerabilities).toBe(false);
});

test("partial and failed terminal runs are never converted into successful clean invocations", () => {
  for (const requested of ["completed", "failed"] as const) {
    const store = simpleStore(true); store.finish(requested); const result = exportVerifiedSARIF({ runId: store.id }), log = payload(result.sarifPath); assertSarifShape(log);
    expect(result.runStatus).toBe(requested === "completed" ? "partial" : "failed"); expect(log.runs[0].invocations[0].executionSuccessful).toBe(false); expect(log.runs[0].properties.coverage.resolvedCases).toBe(0); expect(log.runs[0].results).toEqual([]);
  }
});

test("unconfirmed proposals do not enter a SARIF result even if they contain plausible free text", () => {
  const store = simpleStore(); store.proposal({ description: "PRIVATE_PROPOSAL_LITERAL", path: "/owned?api_key=PRIVATE_QUERY_LITERAL", vulnClass: "claimed only" }); store.finish(); const result = exportVerifiedSARIF({ runId: store.id });
  expect(result.results).toBe(0); expect(readProject(result.sarifPath)).not.toContain("PRIVATE_PROPOSAL_LITERAL"); expect(readProject(result.provenancePath)).not.toContain("PRIVATE_QUERY_LITERAL");
});

test("actual workflow query values and arbitrary case text/credentials never enter the shareable export", async () => {
  const f = await checkedRun("vulnerable", true), result = exportVerifiedSARIF({ runId: f.runId }), text = readProject(result.sarifPath) + readProject(result.provenancePath); expect(result.results).toBe(1);
  for (const value of ["PRIVATE_QUERY_LITERAL", "PRIVATE_SECOND_QUERY", "PRIVATE_INVARIANT_LITERAL", "unrecognized-private-class-label", ...f.fixture.privateSecrets()]) expect(text).not.toContain(value);
  expect(text).not.toContain("api_key"); expect(payload(result.sarifPath).runs[0].results[0].webRequest.target).toMatch(/^http:\/\/127\.0\.0\.1:9\/objects\/runtime-/);
});

test("synthetic receipt URLs lose userinfo/query/fragment; bodies/headers/reasons/credentials are not copied", () => {
  const store = recordedAcceptedUrl("http://PRIVATE_USER_LITERAL:PRIVATE_URL_PASSWORD@127.0.0.1:9/owned?api_key=PRIVATE_QUERY_LITERAL#PRIVATE_FRAGMENT_LITERAL"), result = exportVerifiedSARIF({ runId: store.id }), text = readProject(result.sarifPath) + readProject(result.provenancePath);
  assertSarifShape(payload(result.sarifPath)); expect(payload(result.sarifPath).runs[0].results[0].webRequest.target).toBe("http://127.0.0.1:9/owned");
  for (const value of ["PRIVATE_USER_LITERAL", "PRIVATE_URL_PASSWORD", "PRIVATE_QUERY_LITERAL", "PRIVATE_FRAGMENT_LITERAL", "PRIVATE_BODY_LITERAL", "PRIVATE_HEADER_LITERAL", "PRIVATE_COOKIE_LITERAL", "PRIVATE_REQUEST_AUTH_LITERAL", "PRIVATE_VALIDATION_REASON_LITERAL", "synthetic-private-class"]) expect(text).not.toContain(value);
});

test("identical verified input is byte-identical and reuses its digest-derived immutable export", async () => {
  const f = await checkedRun("vulnerable"), first = exportVerifiedSARIF({ runId: f.runId }), bytes = readProject(first.sarifPath), provenance = readProject(first.provenancePath), again = exportVerifiedSARIF({ runId: f.runId });
  expect(again.reused).toBe(true); expect(again.exportDigest).toBe(first.exportDigest); expect(again.sarifPath).toBe(first.sarifPath); expect(readProject(again.sarifPath)).toBe(bytes); expect(readProject(again.provenancePath)).toBe(provenance); expect(readdirSync(inside(dirname(first.sarifPath))).sort()).toEqual(["provenance.json", "report.sarif"]);
});

test("tampered source evidence or record/event seals are rejected before writing a new export", async () => {
  const f = await checkedRun("vulnerable"), dir = join(ROOT, "harness/runs", f.runId), manifest = payload(join(dir, "evidence-manifest.json")), file = manifest.files.find((file: any) => file.path.endsWith("body.bin"));
  writeFileSync(inside(join(dir, file.path)), "tampered evidence"); expect(() => exportVerifiedSARIF({ runId: f.runId })).toThrow(); expect(existsSync(inside(join("harness/exports", f.runId)))).toBe(false);
  const store = simpleStore(); store.finish(); store.db.exec("DELETE FROM events"); expect(() => exportVerifiedSARIF({ runId: store.id })).toThrow();
});

test("running or legacy-unanchored runs cannot be advertised as verified SARIF exports", () => {
  const running = simpleStore(); expect(() => exportVerifiedSARIF({ runId: running.id })).toThrow();
  const legacy = simpleStore(); legacy.finish(); const path = join(legacy.dir, "evidence-manifest.json"), manifest = payload(path); manifest.schemaVersion = 1; delete manifest.eventSeal; delete manifest.recordsDigest; delete manifest.timing; writeJson(path, manifest);
  expect(verifyRun(legacy.id).recordsSealVerified).toBe(false); expect(() => exportVerifiedSARIF({ runId: legacy.id })).toThrow("v2");
});

test("outputs are confined to the matching per-run export tree and existing differing artifacts are never overwritten", () => {
  const store = simpleStore(); store.finish();
  for (const outputDirectory of [store.dir, "harness/exports/another-run", "/tmp/sarif-outside"]) expect(() => exportVerifiedSARIF({ runId: store.id, outputDirectory })).toThrow();
  const result = exportVerifiedSARIF({ runId: store.id, outputDirectory: join("harness/exports", store.id, "operator-review") }); expect(result.sarifPath).toContain(`/operator-review/${result.exportDigest}/report.sarif`);
  writeFileSync(inside(result.sarifPath), "PRIVATE_PREEXISTING_EXPORT"); expect(() => exportVerifiedSARIF({ runId: store.id, outputDirectory: join("harness/exports", store.id, "operator-review") })).toThrow("not overwritten"); expect(readProject(result.sarifPath)).toBe("PRIVATE_PREEXISTING_EXPORT");
});

test("accepted endpoint must still belong to its declared target and cannot become arbitrary external data", () => {
  const store = recordedAcceptedUrl("https://outside.invalid/owned?secret=value"); expect(() => exportVerifiedSARIF({ runId: store.id })).toThrow("declared target");
});

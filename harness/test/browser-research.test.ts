import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { HttpBroker } from "../src/broker";
import { validateCase } from "../src/checker";
import { parseConfig } from "../src/config";
import { executeValidation } from "../src/controller";
import { startLab } from "../src/lab";
import { newId, ROOT, STATE } from "../src/paths";
import { verifyRun } from "../src/report";
import { observeResponse } from "../src/response-observation";
import { RunStore } from "../src/store";
import { browserTarget } from "../src/browser-research";
import { verifyBrowserValidation } from "../src/browser-research-evidence";
import { browserExecutionObserved } from "../src/browser-execution-witness";
import { startWebLab, type WebLabMode } from "../src/web-lab";
import type { Receipt, Validation } from "../src/types";

const stores = new Set<RunStore>(), brokers = new Set<HttpBroker>(), labs = new Set<{ stop(): void }>(), programs = new Set<string>(), previous = new Map<string, string | undefined>(), extraDirectories = new Set<string>();
function environment(values: Record<string, string>): void { for (const [key, value] of Object.entries(values)) { if (!previous.has(key)) previous.set(key, process.env[key]); process.env[key] = value; } }
afterEach(() => {
  for (const broker of brokers) broker.close(); brokers.clear();
  for (const store of stores) { store.close(); rmSync(store.dir, { recursive: true, force: true }); } stores.clear();
  for (const lab of labs) lab.stop(); labs.clear();
  for (const path of extraDirectories) rmSync(path, { recursive: true, force: true }); extraDirectories.clear();
  for (const [key, value] of previous) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } previous.clear();
  if (programs.size && existsSync(join(STATE, "traffic.sqlite"))) { const db = new Database(join(STATE, "traffic.sqlite"), { readwrite: true }); try { for (const program of programs) { db.query("DELETE FROM dispatches WHERE program=?").run(program); db.query("DELETE FROM policies WHERE program=?").run(program); } } finally { db.close(); programs.clear(); } }
});
function fixture(mode: WebLabMode, configure?: (config: ReturnType<typeof startWebLab>["config"]) => void) {
  const lab = startWebLab(mode); labs.add(lab); environment(lab.secrets); configure?.(lab.config);
  const store = new RunStore(parseConfig(lab.config)); stores.add(store); programs.add(store.config.programId);
  const broker = new HttpBroker(store.config, store); brokers.add(broker);
  return { lab, store, broker };
}
function receipts(store: RunStore): Map<string, Receipt> { return new Map((store.db.query("SELECT id,payload FROM receipts").all() as { id: string; payload: string }[]).map(row => [row.id, JSON.parse(row.payload) as Receipt])); }
const nativeTest = process.platform === "linux" ? test : test.skip;

nativeTest("real browser execution requires fresh independent controls and sealed portable evidence", async () => {
  const { lab, store, broker } = fixture("vulnerable");
  const result = await validateCase(store.config.cases[0], broker, store, null);
  expect(result.verdict).toBe("confirmed");
  const operations = store.browserOperations(), sessions = new Set<string>(), challenges = new Set<string>();
  for (const operation of operations.values()) {
    expect(sessions.has(operation.sessionId)).toBe(false); sessions.add(operation.sessionId);
    const conditions = operation.conditions; if (!conditions) throw new Error("Missing private checker conditions");
    expect(challenges.has(conditions.challenge.nonce)).toBe(false); challenges.add(conditions.challenge.nonce);
    expect(operation.deliveryComplete).toBe(true);
    expect(browserExecutionObserved(operation.snapshot, conditions.challenge)).toBe(["positive", "probe"].includes(conditions.arm));
  }
  const actual = receipts(store), binary = [...actual.values()].find(item => item.url.endsWith("/assets/probe.bin"));
  if (!binary?.bodyPath) throw new Error("Missing actual binary subresource");
  expect(binary.browser?.response?.textDecoded).toBe(false); expect(binary.error).toBeNull();
  expect([...readFileSync(join(store.dir, binary.bodyPath))]).toEqual([0, 255, 128, 1, 2, 3]);
  expect(observeResponse(binary).kind).toBe("unsupported-binary");
  expect(lab.requests.filter(item => item.path !== "/whoami").every(item => item.authenticated)).toBe(true);
  store.finish(); const report = verifyRun(store.id);
  expect(report.accepted).toHaveLength(1); expect(report.browserExecution).toMatchObject({ completeOperations: 4, incompleteOperations: 0, validationSemanticsRechecked: true }); expect(report.recordsSealVerified).toBe(true);
}, 240000);
for (const mode of ["fixed", "reflected"] as const) nativeTest(`${mode} reflection cannot become a confirmed script-execution finding`, async () => {
  const { store, broker } = fixture(mode), result = await validateCase(store.config.cases[0], broker, store, null);
  expect(result.verdict).toBe("ruled_out"); expect(result.checks.positiveControls).toBe(true); expect(result.checks.negativeControls).toBe(true); expect(result.checks.forbiddenEffect).toBe(false);
  store.finish(); expect(verifyRun(store.id).accepted).toHaveLength(0);
}, 240000);

nativeTest("redirects and subresources cannot leave broker scope or fabricate an HTTP403", async () => {
  const { lab, store, broker } = fixture("fixed");
  const observation = await browserTarget(store, broker, { target: "web-lab", actor: "web", path: "/scope" }, newId("discovery"));
  expect(observation.state).toBe("partial"); expect(lab.outsideHits()).toBe(0);
  const actual = [...receipts(store).values()], redirect = actual.find(item => item.url.endsWith("/redirect-out"));
  expect(redirect).toMatchObject({ status: 302, error: null });
  const denied = actual.find(item => item.browser && !item.url.startsWith(lab.config.targets[0].origin));
  expect(denied).toMatchObject({ status: null }); expect(denied?.error).not.toBeNull();
  const inside = await browserTarget(store, broker, { target: "web-lab", actor: "web", path: "/redirect-in" }, newId("discovery"));
  expect(inside.state).toBe("complete");
}, 150000);
nativeTest("page POST cannot bypass the researcher method grant", async () => {
  const { lab, store, broker } = fixture("fixed");
  const observation = await browserTarget(store, broker, { target: "web-lab", actor: "web", path: "/unsafe-method" }, newId("discovery"));
  expect(observation.state).toBe("partial"); expect(lab.mutationHits()).toBe(0);
  const denied = [...receipts(store).values()].find(item => item.browser && item.request.method === "POST");
  expect(denied?.status).toBeNull(); expect(denied?.error).not.toBeNull();
}, 90000);
for (const [path, verdict] of [["/unsupported", "inconclusive"], ["/tamper-builtins", "ruled_out"], ["/target-error", "inconclusive"]] as const) nativeTest(`${path} cannot forge a successful execution witness`, async () => {
  const { store, broker } = fixture("fixed", config => { config.cases[0].probe.path = path; });
  const result = await validateCase(store.config.cases[0], broker, store, null);
  expect(result.verdict).toBe(verdict);
  if (path === "/tamper-builtins") expect(result.checks.forbiddenEffect).toBe(false);
  else expect(result.checks.completeEvidence).toBe(false);
}, 240000);
nativeTest("actual target403 stays an observed403 rather than a fabricated browser denial", async () => {
  const { store, broker } = fixture("fixed");
  await browserTarget(store, broker, { target: "web-lab", actor: "web", path: "/denied" }, newId("discovery"));
  const denied = [...receipts(store).values()].find(item => item.browser && item.url.endsWith("/denied"));
  expect(denied).toMatchObject({ status: 403, error: null });
}, 90000);
nativeTest("cancellation retains late HTTP receipt lineage in a sealed partial operation", async () => {
  const { lab, store, broker } = fixture("fixed"), abort = new AbortController();
  const pending = browserTarget(store, broker, { target: "web-lab", actor: "web", path: "/slow" }, newId("discovery"), { signal: abort.signal });
  await lab.slowStarted; abort.abort(new Error("Owned cancellation"));
  const observation = await pending; expect(observation.state).toBe("partial");
  const operations = store.browserOperations(), operation = [...operations.values()].find(item => item.path === "/slow");
  if (!operation) throw new Error("Cancelled operation was lost");
  expect(operation.deliveryComplete).toBe(false);
  expect(operation.evidence.traffic.some(item => item.url.endsWith("/slow") && item.receiptId && item.outcome !== "fulfilled")).toBe(true);
  store.finish("partial"); expect(verifyRun(store.id).recordsSealVerified).toBe(true);
}, 90000);
nativeTest("portable verification rejects substituted arms, delivery claims and modified DOM artifacts", async () => {
  const { store, broker } = fixture("vulnerable"), recipe = store.config.cases[0];
  const result = await validateCase(recipe, broker, store, null); expect(result.verdict).toBe("confirmed");
  const operations = store.browserOperations(), actual = receipts(store), substituted: Validation = structuredClone(result);
  substituted.browser!.operationIds[1] = substituted.browser!.operationIds[2];
  expect(() => verifyBrowserValidation(substituted, recipe, store.config, operations, actual)).toThrow();
  const incomplete = new Map([...operations].map(([id, value]) => [id, structuredClone(value)]));
  const probe = incomplete.get(result.browser!.operationIds[1])!; probe.evidence.traffic[0].delivered = false;
  expect(() => verifyBrowserValidation(result, recipe, store.config, incomplete, actual)).toThrow();
  store.finish(); expect(verifyRun(store.id).accepted).toHaveLength(1);
  const operation = operations.values().next().value; if (!operation) throw new Error("Missing executed operation");
  writeFileSync(join(store.dir, "evidence", operation.id, "operation.json"), JSON.stringify({ ...operation, snapshot: null }));
  expect(() => verifyRun(store.id)).toThrow();
}, 240000);

test("encoded query payload does not relax encoded scope-path denial", async () => {
  const { store, broker } = fixture("fixed");
  const allowed = await broker.request({ target: "web-lab", actor: "anonymous", path: "/?q=%3Cscript%3Eowned%3C%2Fscript%3E", method: "GET" }, "researcher", newId("discovery"));
  expect(allowed.status).toBe(401);
  const denied = await broker.request({ target: "web-lab", actor: "anonymous", path: "/outside%2Fscope", method: "GET" }, "researcher", newId("discovery"));
  expect(denied.status).toBeNull(); expect(denied.error).not.toBeNull();
});
test("ordinary HEAD405 and redirect-failed evidence keep their existing semantics", async () => {
  const { store, broker } = fixture("fixed");
  const head = await broker.request({ target: "web-lab", actor: "anonymous", path: "/", method: "HEAD" }, "researcher", newId("discovery"));
  expect(head.status).toBe(405); expect(observeResponse(head).kind).toBe("unsupported-method");
  const redirected = await broker.request({ target: "web-lab", actor: "web", path: "/redirect-in", method: "GET" }, "researcher", newId("discovery"));
  expect(redirected.status).toBe(302); expect(redirected.error).not.toBeNull(); expect(redirected.browser).toBeUndefined();
  store.finish(); expect(verifyRun(store.id).recordsSealVerified).toBe(true);
});
test("existing JSON authorization recipes retain independent validation", async () => {
  const lab = startLab("vulnerable"); labs.add(lab); environment(lab.secrets); programs.add(lab.config.programId);
  const summary = await executeValidation(lab.config), runId = String(summary.runId); extraDirectories.add(join(ROOT, "harness/runs", runId));
  const report = verifyRun(runId); expect(report.accepted).toHaveLength(3); expect(report.recordsSealVerified).toBe(true);
});

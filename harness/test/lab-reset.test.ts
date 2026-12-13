import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdirSync, rmSync } from "node:fs";
import { join, relative } from "node:path";
import { parseConfig } from "../src/config";
import { executeLabReset, labResetDigest, labResetLoopbackHostname, labResetRequestMinimum, parseLabReset, verifyLabReset, type LabResetConfig, type LabResetContract } from "../src/lab-reset";
import { directory, newId, readProject, ROOT, sha256, STATE, writeExclusive } from "../src/paths";
import { RunStore } from "../src/store";
import { canonical } from "../src/skill-review";
import type { Receipt, RequestSpec, Role, RunConfig } from "../src/types";

/** Synthetic offline reset receipts verify host safety/provenance, not a live
 * reset service, HTTP/model execution, or blanket target-state equivalence. */
let config: RunConfig & { labReset: LabResetContract };
let rawReset: Record<string, any>;
let work: string;
const stores: RunStore[] = [];
const dirs = new Set<string>();
beforeEach(() => {
  work = join(ROOT, ".state/harness/tests", newId("lab_reset")); mkdirSync(work, { recursive: true });
  const raw = JSON.parse(readProject("harness/examples/owned-api.json"));
  raw.programId = newId("reset_program"); raw.model = undefined;
  raw.targets = [{ id: "lab", origin: "http://127.0.0.1:9", pathPrefixes: ["/whoami", "/__reset", "/state"], methods: ["GET", "POST", "DELETE"], allowLocal: true }];
  const base = parseConfig(raw);
  rawReset = { schemaVersion: 1, id: "owned-fixture-reset", revision: "1", authorization: "operator-owned-loopback-lab",
    steps: [{ name: "restore-owned-fixture", request: { target: "lab", actor: "owner", path: "/__reset", method: "POST", body: { fixture: "owned-lab" } }, expectStatus: [200] }],
    verification: [{ name: "verify-selected-postconditions", request: { target: "lab", actor: "owner", path: "/state", method: "GET" }, expectStatus: [200], expect: { "/fixture": "owned-lab", "/counter": 0 } }] };
  config = { ...base, labReset: parseLabReset(rawReset, base) };
});
afterEach(() => {
  for (const store of stores.splice(0)) { try { store.close(); } catch {} }
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true }); dirs.clear();
  rmSync(work, { recursive: true, force: true });
});
function storeFor(input = config): RunStore { const store = new RunStore(input); stores.push(store); dirs.add(store.dir); store.event("synthetic_offline_lab_reset", { noHttpOrModelUsed: true }); return store; }
function save(store: RunStore, spec: RequestSpec, role: Role, phase: string, body: unknown, actor: Receipt["actor"], options: { status?: number | null; error?: string | null } = {}): Receipt {
  const id = newId("http"), at = new Date().toISOString(), status = options.status === undefined ? 200 : options.status;
  const raw = status === null ? "" : JSON.stringify(body), path = status === null ? null : join(directory(join(store.dir, "evidence", id)), "response.body.bin");
  if (path) writeExclusive(path, raw);
  const receipt: Receipt = { id, runId: store.id, role, phase, startedAt: at, finishedAt: at, request: spec, actor,
    url: new URL(spec.path, store.config.targets.find(target => target.id === spec.target)!.origin).href,
    status, responseHeaders: {}, bodyPath: path ? relative(store.dir, path) : null, bodySha256: path ? sha256(raw) : null, body: raw,
    error: options.error ?? null, representation: "node-http-body-not-packet-capture" };
  store.receipt(receipt, {}); return receipt;
}
function transport(store: RunStore, options: { loseIdentity?: boolean; responseLost?: boolean; verificationBody?: unknown; wrongIdentityOrigin?: boolean; onRequest?: () => void } = {}) {
  let calls = 0, mutations = 0;
  return { get calls() { return calls; }, get mutations() { return mutations; }, request: async (spec: RequestSpec, role: Role, phase: string): Promise<Receipt> => {
    calls++; options.onRequest?.(); const actor = store.config.actors.find(actor => actor.id === spec.actor);
    let metadata: Receipt["actor"] = { id: "anonymous", generation: store.generation, credentialTag: "anonymous" };
    if (actor) {
      const tag = sha256(store.id + actor.id);
      const identity = save(store, { target: spec.target, actor: actor.id, path: actor.identityPath, method: "GET" }, role, phase,
        { id: actor.userId, tenant: actor.tenantId, role: actor.role }, { id: actor.id, generation: store.generation, credentialTag: tag });
      if (options.loseIdentity) throw new Error("Synthetic identity-only transport interruption");
      if (options.wrongIdentityOrigin) {
        identity.url = "http://different-origin.invalid/whoami";
        store.db.query("UPDATE receipts SET payload=? WHERE id=?").run(JSON.stringify(identity), identity.id);
      }
      metadata = { id: actor.id, userId: actor.userId, tenantId: actor.tenantId, role: actor.role, generation: store.generation, credentialTag: tag, identityReceiptId: identity.id };
    }
    if (spec.method !== "GET") mutations++;
    if (options.responseLost && spec.method !== "GET") return save(store, spec, role, phase, null, metadata, { status: null, error: "Synthetic response lost after mutation" });
    return save(store, spec, role, phase, spec.method === "GET" ? options.verificationBody ?? { fixture: "owned-lab", counter: 0 } : { restored: true }, metadata);
  } };
}
function report(store: RunStore, sealed = true, suppliedEvents?: { kind: string; data: string }[]) {
  const meta = Object.fromEntries((store.db.query("SELECT key,value FROM meta").all() as { key: string; value: string }[]).map(row => [row.key, row.value]));
  const receipts = new Map((store.db.query("SELECT id,payload FROM receipts").all() as { id: string; payload: string }[]).map(row => [row.id, JSON.parse(row.payload) as Receipt]));
  const events = suppliedEvents ?? store.db.query("SELECT kind,data FROM events ORDER BY seq").all() as { kind: string; data: string }[];
  return verifyLabReset(store.config as RunConfig & LabResetConfig, store.id, store.generation, meta, receipts, events, sealed);
}

test("reset authorization and target policy are explicit, bounded and loopback-only", () => {
  for (const host of ["localhost", "127.0.0.1", "127.255.1.9", "::1", "[::1]"]) expect(labResetLoopbackHostname(host)).toBe(true);
  for (const host of ["localhost.invalid", "10.0.0.1", "192.168.1.1", "127.1", "127.999.0.1", "::", "example.org"]) expect(labResetLoopbackHostname(host)).toBe(false);
  expect(labResetRequestMinimum(config)).toBe(8);
  for (const origin of ["https://outside.invalid", "http://10.0.0.1", "http://localhost.invalid"]) expect(() => parseLabReset(rawReset, { ...config, targets: [{ ...config.targets[0], origin }] })).toThrow("loopback");
  expect(() => parseLabReset(rawReset, { ...config, targets: [{ ...config.targets[0], allowLocal: false }] })).toThrow();
  expect(() => parseLabReset({ ...rawReset, authorization: "automatic" }, config)).toThrow();
});
test("reset parser refuses free URLs/headers/captures, unsafe methods, missing verification and oversized input", () => {
  const invalid: Record<string, any>[] = [];
  for (const change of [ { path: "https://outside.invalid/reset" }, { path: "//outside.invalid/reset" }, { path: "/__reset/../state" }, { path: "/outside" }, { method: "GET" }, { headers: { authorization: "not-allowed" } } ]) {
    const value = structuredClone(rawReset); Object.assign(value.steps[0].request, change); invalid.push(value);
  }
  const noVerify = structuredClone(rawReset); noVerify.verification[0].expect = {}; invalid.push(noVerify);
  const wrongVerify = structuredClone(rawReset); wrongVerify.verification[0].request.method = "POST"; invalid.push(wrongVerify);
  const status = structuredClone(rawReset); status.steps[0].expectStatus = [403]; invalid.push(status);
  const duplicate = structuredClone(rawReset); duplicate.verification[0].name = duplicate.steps[0].name; invalid.push(duplicate);
  invalid.push({ ...rawReset, steps: [] }, { ...rawReset, verification: [] }, { ...rawReset, captures: [] });
  for (const value of invalid) expect(() => parseLabReset(value, config)).toThrow();
  expect(() => parseLabReset({ ...rawReset, id: "x".repeat(70000) }, config)).toThrow();
});
test("complete before and after resets bind selected postconditions, identities, step intents and exact phase IDs", async () => {
  const store = storeFor(), broker = transport(store);
  const before = await executeLabReset(config, store, broker, "before");
  store.proposal({ synthetic: true, noModelUsed: true });
  const after = await executeLabReset(config, store, broker, "after"); store.finish();
  const result = report(store);
  expect(broker.calls).toBe(4); expect(broker.mutations).toBe(2);
  expect(result.verified).toBe(true); expect(result.verifiedPhaseIds).toEqual([before.phaseId, after.phaseId]);
  expect(before.receiptIds).toHaveLength(4); expect(before.postconditionDigest).toBe(after.postconditionDigest);
  expect(JSON.stringify(result)).not.toContain('"counter":0');
});
test("durable phase and step intents exist before the first request and no successful stage repeats", async () => {
  const store = storeFor(); let inspected = false;
  const broker = transport(store, { onRequest: () => {
    const intent = JSON.parse(store.get("lab_reset_before")!);
    inspected ||= intent.state === "started" && (store.db.query("SELECT kind FROM events ORDER BY seq DESC LIMIT 1").get() as { kind: string }).kind === "lab_reset_step_started";
  } });
  await executeLabReset(config, store, broker, "before");
  expect(inspected).toBe(true);
  await expect(executeLabReset(config, store, broker, "before")).rejects.toThrow("automatic retry"); expect(broker.calls).toBe(2);
});
test("ambiguous mutation failure and missing selected postconditions forbid retries and cleanup", async () => {
  const store = storeFor(), broker = transport(store, { responseLost: true });
  await expect(executeLabReset(config, store, broker, "before")).rejects.toThrow();
  expect(broker.mutations).toBe(1);
  await expect(executeLabReset(config, store, broker, "before")).rejects.toThrow("automatic retry");
  await expect(executeLabReset(config, store, broker, "after")).rejects.toThrow("failed/interrupted");
  expect(broker.calls).toBe(1); store.finish("failed"); expect(report(store).requiresReconciliation).toBe(true);
  const other = storeFor(), denied = transport(other, { verificationBody: { fixture: "owned-lab", counter: 1 } });
  await expect(executeLabReset(config, other, denied, "before")).rejects.toThrow("postcondition");
});
test("identity-only failure receipts remain visible and cannot authorize cleanup", async () => {
  const store = storeFor(), broker = transport(store, { loseIdentity: true });
  await expect(executeLabReset(config, store, broker, "before")).rejects.toThrow("identity-only"); store.finish("failed");
  const result = report(store);
  expect(result.before.receiptIds).toHaveLength(1); expect(result.before.observedReceiptIds).toHaveLength(1);
  expect(result.verifiedPhaseIds).toEqual([]); expect(broker.mutations).toBe(0);
});
test("identity source mismatches cannot establish successful reset proof", async () => {
  const store = storeFor(), broker = transport(store, { wrongIdentityOrigin: true });
  await expect(executeLabReset(config, store, broker, "before")).rejects.toThrow("fresh identity");
});
test("cleanup cannot run without an actual successful same-generation pre-reset", async () => {
  const store = storeFor(), broker = transport(store);
  await expect(executeLabReset(config, store, broker, "after")).rejects.toThrow("completed before"); expect(broker.calls).toBe(0);
  await executeLabReset(config, store, broker, "before"); store.finish("failed");
  const resumed = new RunStore(config, store.id); stores.push(resumed);
  const resumedBroker = transport(resumed);
  await expect(executeLabReset(config, resumed, resumedBroker, "after")).rejects.toThrow("stale"); expect(resumedBroker.calls).toBe(0);
  resumed.finish("failed"); expect(report(resumed).before.verified).toBe(false);
});
test("null and absent selected postconditions remain distinct", async () => {
  const raw = structuredClone(rawReset); raw.verification[0].expect = { "/nullable": null };
  const input = { ...config, labReset: parseLabReset(raw, config) };
  const passing = storeFor(input); await executeLabReset(input, passing, transport(passing, { verificationBody: { nullable: null } }), "before");
  const missing = storeFor(input); await expect(executeLabReset(input, missing, transport(missing, { verificationBody: {} }), "before")).rejects.toThrow("postcondition");
});
test("pre-reset cannot begin after current-generation model/checker work", async () => {
  const store = storeFor(); store.proposal({ synthetic: true, noModelUsed: true }); const broker = transport(store);
  await expect(executeLabReset(config, store, broker, "before")).rejects.toThrow("precede model/checker"); expect(broker.calls).toBe(0);
});
test("reset stages cannot mutate after their selected-state observation boundary", async () => {
  const input = { ...config, targetState: { schemaVersion: 1 as const, id: "state", revision: "1", observations: [{ name: "counter", request: { target: "lab", actor: "owner", path: "/state", method: "GET" }, expectStatus: [200], fingerprintPointers: ["/counter"] }] } };
  const early = storeFor(input), broker = transport(early); early.set("target_state_before", JSON.stringify({ synthetic: true }));
  await expect(executeLabReset(input, early, broker, "before")).rejects.toThrow("baseline"); expect(broker.calls).toBe(0);
  const late = storeFor(input), cleanup = transport(late); await executeLabReset(input, late, cleanup, "before"); late.set("target_state_after", JSON.stringify({ synthetic: true }));
  await expect(executeLabReset(input, late, cleanup, "after")).rejects.toThrow("final selected-state"); expect(cleanup.calls).toBe(2);
});
test("verified cleanup must precede the actual selected after-observation event", async () => {
  const input = { ...config, targetState: { schemaVersion: 1 as const, id: "state", revision: "1", observations: [{ name: "counter", request: { target: "lab", actor: "owner", path: "/state", method: "GET" }, expectStatus: [200], fingerprintPointers: ["/counter"] }] } };
  const store = storeFor(input), broker = transport(store); await executeLabReset(input, store, broker, "before");
  // A stale/exported event ordering defect, not a live target observation.
  store.event("target_state_observed", { generation: store.generation, phase: "after", contractDigest: sha256(canonical(input.targetState)), synthetic: true });
  await executeLabReset(input, store, broker, "after"); store.finish();
  expect(() => report(store)).toThrow("outside the selected-state");
});
test("relabelled reset proofs or HTTP outside the durable step intent cannot be accepted", async () => {
  const store = storeFor(), broker = transport(store); await executeLabReset(config, store, broker, "before"); store.finish();
  const events = store.db.query("SELECT kind,data FROM events ORDER BY seq").all() as { kind: string; data: string }[];
  const start = events.findIndex(event => event.kind === "lab_reset_step_started");
  const http = events.findIndex(event => event.kind === "http_receipt");
  const [moved] = events.splice(start, 1); events.splice(http + 1, 0, moved);
  expect(() => report(store, true, events)).toThrow("intent");
  const original = JSON.parse(store.get("lab_reset_before")!); original.postconditionDigest = "0".repeat(64); store.set("lab_reset_before", JSON.stringify(original));
  expect(() => report(store)).toThrow("terminal phase metadata");
});
test("model/checker work after cleanup invalidates stage ordering", async () => {
  const store = storeFor(), broker = transport(store); await executeLabReset(config, store, broker, "before"); await executeLabReset(config, store, broker, "after");
  store.proposal({ synthetic: true, noModelUsed: true }); store.finish();
  expect(() => report(store)).toThrow("followed lab cleanup");
});
test("failure intent persists across resume and still prevents a second physical mutation", async () => {
  const store = storeFor(), broker = transport(store, { responseLost: true });
  await expect(executeLabReset(config, store, broker, "before")).rejects.toThrow(); store.finish("failed");
  const resumed = new RunStore(config, store.id); stores.push(resumed); const later = transport(resumed);
  await expect(executeLabReset(config, resumed, later, "before")).rejects.toThrow("automatic retry"); expect(later.calls).toBe(0);
});
test("an actual process interruption leaves a STARTED reset intent that resume cannot replay", async () => {
  const scriptPath = join(work, "interrupted-reset.ts");
  writeExclusive(scriptPath, `import { RunStore } from ${JSON.stringify(join(ROOT, "harness/src/store.ts"))};\nimport { executeLabReset } from ${JSON.stringify(join(ROOT, "harness/src/lab-reset.ts"))};\nconst config=${JSON.stringify(config)};\nconst store=new RunStore(config);\nawait executeLabReset(config,store,{request:async()=>{process.stdout.write(JSON.stringify({runId:store.id,intent:JSON.parse(store.get('lab_reset_before'))})+'\\n'); await new Promise(()=>setInterval(()=>{},1000));throw new Error('unreachable');}},'before');\n`);
  const child = Bun.spawn([process.execPath, scriptPath], { cwd: ROOT, env: { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: directory(join(STATE, "home")), TMPDIR: directory(join(STATE, "tmp")), BUN_INSTALL_CACHE_DIR: directory(join(STATE, "bun-cache")) }, stdin: "ignore", stdout: "pipe", stderr: "pipe" });
  let ready: { runId: string; intent: { state: string } } | undefined;
  try {
    const reader = child.stdout.getReader(); let line = "";
    while (!line.includes("\n")) {
      const chunk = await Promise.race([reader.read(), Bun.sleep(5000).then(() => { throw new Error("Interrupted-reset child did not become ready"); })]);
      if (chunk.done) throw new Error("Interrupted-reset child exited before intent"); line += new TextDecoder().decode(chunk.value);
    }
    reader.releaseLock(); ready = JSON.parse(line.split("\n")[0]); dirs.add(join(ROOT, "harness/runs", ready!.runId));
    expect(ready!.intent.state).toBe("started");
  } finally { child.kill("SIGKILL"); await child.exited; }
  const resumed = new RunStore(config, ready!.runId); stores.push(resumed); const broker = transport(resumed);
  await expect(executeLabReset(config, resumed, broker, "before")).rejects.toThrow("automatic retry"); expect(broker.calls).toBe(0);
  expect(JSON.parse(resumed.get("lab_reset_before")!).contractDigest).toBe(labResetDigest(config.labReset));
}, 10000);

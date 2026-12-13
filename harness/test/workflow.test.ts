import { afterEach, expect, test } from "bun:test";
import { rmSync, unlinkSync } from "node:fs";
import { join, relative } from "node:path";
import { directory, newId, sha256, writeExclusive } from "../src/paths";
import { verifyRun } from "../src/report";
import { RunStore } from "../src/store";
import type { Receipt, RequestSpec, Role, RunConfig } from "../src/types";
import { executeWorkflow, parseWorkflow, validateWorkflowControl, validateWorkflowWitness, workflowHasMutations, workflowRequests, WorkflowExecutionError, type WorkflowContext } from "../src/workflow";
import { evaluateWitness } from "../src/witness";
import { canonical } from "../src/skill-review";

// Actual SQLite/store/body artifacts and engine; the callback writes labelled
// synthetic HTTP recordings. No listener, target/provider, or SDK is used.
const stores: RunStore[] = [];
afterEach(() => { for (const store of stores.splice(0)) { try { store.close(); } catch {} rmSync(store.dir, { recursive: true, force: true }); } });
function fixture() {
  const request = { target: "api", actor: "owner", path: "/orders", method: "GET" };
  const config: RunConfig = { schemaVersion: 1, programId: newId("workflow_offline"), profile: "baseline", objective: "Synthetic offline workflow compiler regression; no model/HTTP used",
    targets: [{ id: "api", origin: "http://127.0.0.1:9", pathPrefixes: ["/orders", "/templates", "/whoami"], methods: ["GET", "POST", "PATCH"], allowLocal: true }],
    actors: [{ id: "owner", userId: "owned-owner", tenantId: "owned-tenant-a", role: "member", tokenEnv: "HARNESS_ACTOR_WORKFLOW_OWNER", identityPath: "/whoami", identityFields: { userId: "/id", tenantId: "/tenant", role: "/role" } },
      { id: "other", userId: "owned-other", tenantId: "owned-tenant-b", role: "member", tokenEnv: "HARNESS_ACTOR_WORKFLOW_OTHER", identityPath: "/whoami", identityFields: { userId: "/id", tenantId: "/tenant", role: "/role" } }],
    cases: [{ id: "owned-workflow", vulnClass: "Business logic", invariant: "Synthetic only", matchPath: "/orders", positive: [{ name: "synthetic-positive", request, expectStatus: [200] }],
      probe: request, negative: [{ ...request, actor: "anonymous" }], witness: { pointer: "/state", equals: "approved" } }],
    rate: { globalRps: 2, perHostRps: 1 }, maxRequests: 40, timeoutSeconds: 1, knowledgeDb: "deliverables/vuln_knowledge_base.db", skillIds: [] };
  const store = new RunStore(config); stores.push(store);
  store.event("synthetic_offline_workflow_fixture", { noTargetOrModelUsed: true });
  const lease = store.beginCase("owned-workflow");
  const context: WorkflowContext = { caseId: "owned-workflow", caseRevision: lease.revision, leaseId: lease.id };
  const hits: RequestSpec[] = [];
  const save = (spec: RequestSpec, role: Role, phase: string, body: unknown, actor: Receipt["actor"], status = 200, redactionPaths?: string[]): Receipt => {
    const id = newId("http"), dir = directory(join(store.dir, "evidence", id)), bytes = JSON.stringify(body), file = join(dir, "response.body.bin");
    writeExclusive(file, bytes);
    const receipt: Receipt = { id, runId: store.id, role, phase, startedAt: new Date().toISOString(), finishedAt: new Date().toISOString(), request: spec, actor,
      url: new URL(spec.path, config.targets[0].origin).href, status, responseHeaders: {}, bodyPath: relative(store.dir, file), bodySha256: sha256(bytes), body: bytes, error: null, representation: "node-http-body-not-packet-capture",
      ...(redactionPaths ? { redaction: { kind: "session-response", rawBodyStored: false, paths: redactionPaths } } : {}) };
    store.receipt(receipt, {}); return receipt;
  };
  const broker = (handler: (spec: RequestSpec, index: number) => { body: unknown; status?: number }, options: { tenantMismatch?: boolean; identityOnlyFailure?: boolean; missingBody?: boolean; mainRedactionPaths?: string[]; identityRedactionPaths?: string[] } = {}) => ({ request: async (spec: RequestSpec, role: Role, phase: string): Promise<Receipt> => {
    const declared = config.actors.find(actor => actor.id === spec.actor);
    let actor: Receipt["actor"] = { id: "anonymous", generation: store.generation, credentialTag: "anonymous" };
    if (declared) {
      const tag = sha256(store.id + declared.id);
      const identity = save({ target: spec.target, actor: spec.actor, path: declared.identityPath, method: "GET" }, role, phase,
        { id: declared.userId, tenant: options.tenantMismatch ? "wrong-tenant" : declared.tenantId, role: declared.role }, { id: declared.id, generation: store.generation, credentialTag: tag }, 200, options.identityRedactionPaths);
      if (options.identityOnlyFailure) throw new Error("Synthetic identity stopped main dispatch");
      actor = { id: declared.id, userId: declared.userId, tenantId: declared.tenantId, role: declared.role, generation: store.generation, credentialTag: tag, identityReceiptId: identity.id };
    }
    hits.push(spec); const output = handler(spec, hits.length - 1); const receipt = save(spec, role, phase, output.body, actor, output.status ?? 200, options.mainRedactionPaths);
    if (options.missingBody) unlinkSync(join(store.dir, receipt.bodyPath!));
    return receipt;
  } });
  return { store, config, context, hits, broker };
}
function recipe() {
  return { schemaVersion: 1, id: "owned-order-sequence", steps: [
    { id: "create", stage: "prepare", request: { target: "api", actor: "owner", path: "/orders", method: "POST", body: { label: "owned-test" } }, expectStatus: [201], expect: { "/state": "draft" },
      captures: [{ name: "order_id", pointer: "/id", allowedActors: ["owner", "other"] }] },
    { id: "submit", stage: "prepare", request: { target: "api", actor: "owner", path: "/orders/{{order_id}}/submit", method: "POST", body: { orderId: { $capture: "order_id" } } }, expectStatus: [200], expect: { "/id": { $capture: "order_id" }, "/state": "submitted" } },
    { id: "approve", stage: "probe", request: { target: "api", actor: "other", path: "/orders/{{order_id}}/approve", method: "POST" }, expectStatus: [200, 403] },
    { id: "inspect", stage: "observe", request: { target: "api", actor: "owner", path: "/orders/{{order_id}}", method: "GET" }, expectStatus: [200], expect: { "/id": { $capture: "order_id" } } },
  ] };
}
const normal = (spec: RequestSpec) => ({ body: spec.path === "/orders" ? { id: "owned-order-1", state: "draft" } : { id: "owned-order-1", state: spec.path.endsWith("submit") ? "submitted" : "approved" }, status: spec.path === "/orders" ? 201 : 200 });

test("workflow compiles response-bound IDs, body values and owned cross-actor receipt lineage", async () => {
  const { store, config, context, hits, broker } = fixture(); const raw = recipe();
  const parsed = parseWorkflow(raw, config); raw.steps[0].request.path = "/outside";
  expect(Object.isFrozen(parsed.steps[0].request)).toBe(true); expect(workflowHasMutations(parsed)).toBe(true); expect(workflowRequests(parsed)).toHaveLength(4);
  const result = await executeWorkflow(parsed, broker(normal), store, context);
  expect(hits.map(hit => hit.path)).toEqual(["/orders", "/orders/owned-order-1/submit", "/orders/owned-order-1/approve", "/orders/owned-order-1"]);
  expect(hits[1].body).toEqual({ orderId: "owned-order-1" });
  expect(result.probe.actor.id).toBe("other"); expect(result.observation.actor.id).toBe("owner"); expect(result.receipts).toHaveLength(4);
  expect(result.captures[0].actor.tenantId).toBe("owned-tenant-a"); expect(JSON.stringify(result.captures)).not.toContain('"value":');
  expect(result.captures[0].valueDigest).toBe(sha256(JSON.stringify("owned-order-1")));
  store.finish("partial"); const report = verifyRun(store.id);
  expect(report.eventSealVerified).toBe(true); expect(report.recordsSealVerified).toBe(true);
});

test("forward, duplicate, undeclared cross-actor and non-GET observation recipes fail before dispatch", async () => {
  const { config, store, context, broker, hits } = fixture();
  const bad = recipe(); bad.steps[0].captures = [{ name: "order_id", pointer: "/id" }];
  expect(() => parseWorkflow(bad, config)).toThrow("cross-actor");
  const forward = recipe(); forward.steps[0].request.path = "/orders/{{order_id}}"; expect(() => parseWorkflow(forward, config)).toThrow("earlier");
  const duplicate = recipe(); duplicate.steps[1].id = duplicate.steps[0].id; expect(() => parseWorkflow(duplicate, config)).toThrow("duplicate");
  const observation = recipe(); observation.steps[3].request.method = "POST"; expect(() => parseWorkflow(observation, config)).toThrow("observation");
  await expect(executeWorkflow(forward, broker(normal), store, context)).rejects.toThrow(); expect(hits).toHaveLength(0);
});

test("untrusted response identifiers cannot create path traversal, URL or separator substitutions", async () => {
  for (const id of ["../admin", "https://other.invalid", "a/b", "a\\b", "%2f", ".", "..", "", "x".repeat(129), -1, 1.5]) {
    const { store, context, broker, hits } = fixture();
    await expect(executeWorkflow(recipe(), broker(() => ({ body: { id, state: "draft" }, status: 201 })), store, context)).rejects.toThrow();
    expect(hits).toHaveLength(1);
  }
});

test("missing capture is distinct from explicit JSON null; raw JSON requires explicit type", async () => {
  const { store, config, context, broker, hits } = fixture();
  const spec = { schemaVersion: 1, id: "json-value", steps: [
    { id: "read", stage: "prepare", request: { target: "api", actor: "owner", path: "/templates", method: "GET" }, expectStatus: [200], captures: [{ name: "options", pointer: "/options", type: "json" }] },
    { id: "apply", stage: "probe", request: { target: "api", actor: "owner", path: "/orders", method: "POST", body: { options: { $capture: "options" } } }, expectStatus: [201] },
  ] };
  await executeWorkflow(spec, broker(spec => ({ body: spec.path === "/templates" ? { options: null } : { id: "created" }, status: spec.path === "/templates" ? 200 : 201 })), store, context);
  expect(hits[1].body).toEqual({ options: null });
  const path = structuredClone(spec); path.steps[1].request.path = "/orders/{{options}}"; expect(() => parseWorkflow(path, config)).toThrow("identifier");
  const missing = fixture(); await expect(executeWorkflow(spec, missing.broker(() => ({ body: {} })), missing.store, missing.context)).rejects.toThrow("missing"); expect(missing.hits).toHaveLength(1);
});

test("runtime requires the actual current case lease and rejects same-lease replay", async () => {
  const { store, context, broker, hits } = fixture();
  await expect(executeWorkflow(recipe(), broker(normal), store, { ...context, caseRevision: 99 })).rejects.toThrow("lease"); expect(hits).toHaveLength(0);
  await executeWorkflow(recipe(), broker(normal), store, context);
  await expect(executeWorkflow(recipe(), broker(normal), store, context)).rejects.toThrow("replay"); expect(hits).toHaveLength(4);
});

test("mutation intent prevents new-lease replay even when broker never reached dispatch", async () => {
  const { store, context, hits, broker } = fixture();
  await expect(executeWorkflow(recipe(), broker(normal, { identityOnlyFailure: true }), store, context)).rejects.toThrow(WorkflowExecutionError);
  expect(hits).toHaveLength(0);
  const failure = JSON.parse((store.db.query("SELECT data FROM events WHERE kind='workflow_failed'").get() as { data: string }).data);
  expect(failure.receiptIds).toHaveLength(0); expect(failure.allPhaseReceiptIds).toHaveLength(1);
  store.db.query("UPDATE cases SET state='inconclusive' WHERE id=?").run(context.caseId);
  const next = store.beginCase(context.caseId);
  await expect(executeWorkflow(recipe(), broker(normal), store, { caseId: context.caseId, leaseId: next.id, caseRevision: next.revision })).rejects.toThrow("reconciliation"); expect(hits).toHaveLength(0);
});

test("wrong tenant, missing body and stale in-flight lease/config cannot establish a captured source", async () => {
  const tenant = fixture(); await expect(executeWorkflow(recipe(), tenant.broker(normal, { tenantMismatch: true }), tenant.store, tenant.context)).rejects.toThrow("actor/tenant/role"); expect(tenant.hits).toHaveLength(1);
  const body = fixture(); await expect(executeWorkflow(recipe(), body.broker(normal, { missingBody: true }), body.store, body.context)).rejects.toThrow(); expect(body.hits).toHaveLength(1);
  const stale = fixture(); await expect(executeWorkflow(recipe(), stale.broker(spec => { stale.store.db.query("UPDATE cases SET revision=revision+1 WHERE id=?").run(stale.context.caseId); return normal(spec); }), stale.store, stale.context)).rejects.toThrow("lease"); expect(stale.hits).toHaveLength(1);
  const changed = fixture(); await expect(executeWorkflow(recipe(), changed.broker(spec => { changed.config.maxRequests++; return normal(spec); }), changed.store, changed.context)).rejects.toThrow("configuration"); expect(changed.hits).toHaveLength(1);
});

test("changed captured receipt invalidates the next step before it can consume the source", async () => {
  const { store, context, broker, hits } = fixture(); let requests = 0;
  const callback = broker(spec => {
    requests++;
    if (requests === 2) {
      const row = store.db.query("SELECT id,payload FROM receipts WHERE json_extract(payload,'$.request.path')='/orders' AND json_extract(payload,'$.status')=201").get() as { id: string; payload: string };
      const value = JSON.parse(row.payload); value.body = JSON.stringify({ id: "other-order", state: "draft" });
      store.db.query("UPDATE receipts SET payload=? WHERE id=?").run(JSON.stringify(value), row.id);
    }
    return normal(spec);
  });
  await expect(executeWorkflow(recipe(), callback, store, context)).rejects.toThrow("source"); expect(hits).toHaveLength(2);
});

test("unsupported executable fields, unknown targets and unbounded plans are refused", () => {
  const { config } = fixture();
  const shell = recipe() as any; shell.steps[0].shell = "never executed"; expect(() => parseWorkflow(shell, config)).toThrow();
  const headers = recipe() as any; headers.steps[0].request.headers = { Authorization: "not permitted" }; expect(() => parseWorkflow(headers, config)).toThrow();
  const target = recipe(); target.steps[0].request.target = "unknown"; expect(() => parseWorkflow(target, config)).toThrow();
  const large = recipe() as any; large.steps = new Array(17).fill(large.steps[0]); expect(() => parseWorkflow(large, config)).toThrow();
  const code = recipe() as any; code.steps[0].request.body = { value: () => "never called" }; expect(() => parseWorkflow(code, config)).toThrow();
});

test("private dynamic witness values resolve only from prior owner baseline receipts", async () => {
  const { config, store, context, broker } = fixture();
  const dynamic = { schemaVersion: 1, id: "dynamic-private-baseline", steps: [
    { id: "ownerBaseline", stage: "prepare", request: { target: "api", actor: "owner", path: "/orders/owned-existing", method: "GET" }, expectStatus: [200], captures: [{ name: "private_marker", pointer: "/privateNote", type: "json" }] },
    { id: "otherProbe", stage: "probe", request: { target: "api", actor: "other", path: "/orders/owned-existing", method: "GET" }, expectStatus: [200] },
  ] };
  const template = { schemaVersion: 1, all: [{ op: "equals", pointer: "/privateNote", value: { $capture: "private_marker" } }] };
  const parsed = parseWorkflow(dynamic, config); expect(validateWorkflowWitness(parsed, template)).toEqual(template);
  const marker = `synthetic-sensitive-${newId("marker")}`;
  const result = await executeWorkflow(parsed, broker(() => ({ body: { privateNote: marker } })), store, context);
  const resolved = result.resolveWitness(template);
  expect(evaluateWitness(JSON.parse(result.probe.body), resolved)).toBe(true);
  expect(evaluateWitness({ privateNote: "different" }, resolved)).toBe(false);
  expect(JSON.stringify(result.captures)).not.toContain(marker);
  const event = (store.db.query("SELECT data FROM events WHERE kind='workflow_witness_resolved'").get() as { data: string }).data;
  expect(event).not.toContain(marker); expect(JSON.parse(event).captures[0].actor.id).toBe("owner");
  const circular = structuredClone(dynamic); circular.steps[1].captures = [{ name: "from_probe", pointer: "/privateNote", type: "json" }];
  expect(() => validateWorkflowWitness(parseWorkflow(circular, config), { pointer: "/privateNote", equals: { $capture: "from_probe" } })).toThrow("before the probe");
  expect(() => validateWorkflowWitness(parsed, { pointer: "/privateNote", equals: { $capture: "unknown" } })).toThrow("before the probe");
});

test.each([
  ["/privateNote", "/privateNote", { privateNote: "[redacted-session-secret]" }],
  ["/private/note", "/private", { private: { note: "[redacted-session-secret]" } }],
  ["/privateNote", "", { privateNote: "[redacted-session-secret]" }],
] as const)("redacted baseline captures cannot become dynamic protected-value proof (%s)", async (pointer, redacted, body) => {
  const { store, context, broker, hits } = fixture();
  const spec = { schemaVersion: 1, id: "masked-baseline", steps: [
    { id: "owner", stage: "prepare", request: { target: "api", actor: "owner", path: "/orders/private", method: "GET" }, expectStatus: [200], captures: [{ name: "marker", pointer, type: "json" }] },
    { id: "other", stage: "probe", request: { target: "api", actor: "other", path: "/orders/private", method: "GET" }, expectStatus: [200] },
  ] };
  await expect(executeWorkflow(spec, broker(() => ({ body }), { mainRedactionPaths: [redacted] }), store, context)).rejects.toThrow("redacted");
  expect(hits).toHaveLength(1);
});

test("step expectations cannot assert a redaction sentinel as real target state", async () => {
  const { store, context, broker, hits } = fixture(); const spec = recipe();
  spec.steps[0].expect = { "/state": "[redacted-session-secret]" };
  await expect(executeWorkflow(spec, broker(() => ({ body: { id: "owned-order", state: "[redacted-session-secret]" }, status: 201 }), { mainRedactionPaths: ["/state"] }), store, context)).rejects.toThrow("redacted");
  expect(hits).toHaveLength(1);
});

test("fresh identity values cannot be established from redacted identity fields", async () => {
  const { store, context, broker, hits } = fixture();
  await expect(executeWorkflow(recipe(), broker(normal, { identityRedactionPaths: ["/id"] }), store, context)).rejects.toThrow("identity fields intersect redacted");
  expect(hits).toHaveLength(1);
});

test("unrelated redacted response fields do not erase intact workflow observations", async () => {
  const { store, context, broker } = fixture();
  const result = await executeWorkflow(recipe(), broker(spec => { const output = normal(spec); return { ...output, body: { ...output.body, credentials: { token: "[redacted-session-secret]" } } }; },
    { mainRedactionPaths: ["/credentials/token"] }), store, context);
  expect(result.receipts).toHaveLength(4); expect(JSON.parse(result.observation.body).state).toBe("approved");
});

test("negative controls resolve the same newly captured resource with explicit anonymous grant", async () => {
  const { config, store, context, broker } = fixture(); const spec = recipe();
  spec.steps[0].captures![0].allowedActors = ["owner", "other", "anonymous"];
  const parsed = parseWorkflow(spec, config);
  const template = { target: "api", actor: "anonymous", path: "/orders/{{order_id}}", method: "GET" };
  expect(validateWorkflowControl(parsed, template, config)).toEqual(template);
  const wire = broker(normal), result = await executeWorkflow(parsed, wire, store, context);
  const request = result.resolveRequest(template); const control = await wire.request(request, "validator", context.leaseId);
  expect(request.path).toBe(result.observation.request.path); expect(control.request.path).toBe("/orders/owned-order-1");
  const event = JSON.parse((store.db.query("SELECT data FROM events WHERE kind='workflow_control_resolved'").get() as { data: string }).data);
  expect(event.requestDigest).toBe(sha256(canonical(request))); expect(event.resourceBinding).toBe("same-observed-resource");
  expect(JSON.stringify(event)).not.toContain("owned-order-1");
});

test("default dynamic controls reject missing grants, post-probe captures and unrelated routes", () => {
  const { config } = fixture(); const spec = recipe();
  const template = { target: "api", actor: "anonymous", path: "/orders/{{order_id}}", method: "GET" };
  expect(() => validateWorkflowControl(parseWorkflow(spec, config), template, config)).toThrow("grant");
  spec.steps[0].captures![0].allowedActors = ["owner", "other", "anonymous"];
  const parsed = parseWorkflow(spec, config);
  expect(() => validateWorkflowControl(parsed, { ...template, path: "/orders/not-the-created-resource" }, config)).toThrow("observed resource");
  expect(() => validateWorkflowControl(parsed, { ...template, path: "/orders/unrelated?ignored={{order_id}}" }, config)).toThrow("exact observed");
  expect(() => validateWorkflowControl(parsed, { ...template, path: "/outside/{{order_id}}" }, config)).toThrow("outside declared");
  expect(() => validateWorkflowControl(parsed, { ...template, path: "/orders/{{missing}}" }, config)).toThrow("prepare");
  const fromProbe = recipe() as any; fromProbe.steps[2].captures = [{ name: "from_probe", pointer: "/id", allowedActors: ["anonymous"] }];
  expect(() => validateWorkflowControl(parseWorkflow(fromProbe, config), { ...template, path: "/orders/{{from_probe}}" }, config)).toThrow("prepare");
  expect(() => validateWorkflowControl(parsed, { ...template, method: "POST" }, config)).toThrow("read-only");
});

test("static controls for static observed resources keep the legacy normalized request shape", async () => {
  const { config, store, context, broker } = fixture();
  const spec = parseWorkflow({ schemaVersion: 1, id: "static", steps: [{ id: "probe", stage: "probe", request: { target: "api", actor: "owner", path: "/orders/static", method: "GET" }, expectStatus: [200] }] }, config);
  const request = { target: "api", actor: "anonymous", path: "/orders/static", method: "GET" };
  expect(JSON.stringify(validateWorkflowControl(spec, request, config))).toBe(JSON.stringify(request));
  expect(() => validateWorkflowControl(spec, { ...request, path: "/orders/unrelated" }, config)).toThrow("exact observed resource");
  const extraTarget = { ...config, targets: [...config.targets, { ...config.targets[0], id: "other-api" }] };
  expect(() => validateWorkflowControl(spec, { ...request, target: "other-api" }, extraTarget)).toThrow("exact observed resource");
  const result = await executeWorkflow(spec, broker(normal), store, context);
  expect(result.resolveRequest(request)).toEqual(request);
});

test("static default controls preserve the observed query variant instead of silently changing resource context", () => {
  const { config } = fixture();
  const spec = parseWorkflow({ schemaVersion: 1, id: "static-query", steps: [{ id: "probe", stage: "probe", request: { target: "api", actor: "owner", path: "/orders/static?view=private", method: "GET" }, expectStatus: [200] }] }, config);
  const request = { target: "api", actor: "anonymous", path: "/orders/static?view=private", method: "GET" };
  expect(validateWorkflowControl(spec, request, config)).toEqual(request);
  expect(() => validateWorkflowControl(spec, { ...request, path: "/orders/static?view=public" }, config)).toThrow("exact observed resource");
});

test("independent owned controls require prepare resource, reason, explicit grants and their own witness", async () => {
  const { config, store, context, broker } = fixture(); const spec = recipe() as any;
  spec.steps.splice(1, 0, { id: "createControl", stage: "prepare", request: { target: "api", actor: "owner", path: "/orders", method: "POST" }, expectStatus: [201],
    captures: [{ name: "control_id", pointer: "/id", allowedActors: ["owner", "anonymous"] }, { name: "control_secret", pointer: "/privateNote", type: "json" }] });
  const witness = { schemaVersion: 1, all: [{ op: "equals", pointer: "/id", value: { $capture: "control_id" } }, { op: "equals", pointer: "/privateNote", value: { $capture: "control_secret" } }, { op: "equals", pointer: "/state", value: "approved" }] };
  const template = { target: "api", actor: "anonymous", path: "/orders/{{control_id}}", method: "GET", resourceBinding: "independent-owned", reason: "Separate operator-owned resource allocated in prepare; independent forbidden-state control", witness };
  const parsed = parseWorkflow(spec, config);
  expect(() => validateWorkflowControl(parsed, { ...template, reason: "" }, config)).toThrow("reason");
  const noWitness: any = { ...template }; delete noWitness.witness; expect(() => validateWorkflowControl(parsed, noWitness, config)).toThrow("separate witness");
  expect(() => validateWorkflowControl(parsed, { ...template, path: "/orders/static-control" }, config)).toThrow("prepare identifier");
  const unknownWitness = { ...template, witness: { pointer: "/state", equals: { $capture: "missing" } } }; expect(() => validateWorkflowControl(parsed, unknownWitness, config)).toThrow("prepare");
  const accepted = validateWorkflowControl(parsed, template, config);
  let created = 0; const marker = "private-control-marker-not-for-events";
  const result = await executeWorkflow(parsed, broker(request => request.path === "/orders" ? { body: { id: ++created === 1 ? "owned-probe-1" : "owned-control-1", state: "draft", privateNote: marker }, status: 201 } :
    { body: { id: "owned-probe-1", state: request.path.endsWith("submit") ? "submitted" : "approved" } }), store, context);
  const outgoing = result.resolveRequest(accepted);
  expect(outgoing).toEqual({ target: "api", actor: "anonymous", path: "/orders/owned-control-1", method: "GET" });
  expect(Object.hasOwn(outgoing, "resourceBinding")).toBe(false); expect(Object.hasOwn(outgoing, "witness")).toBe(false);
  const resolved = result.resolveWitness(accepted.witness!);
  expect(evaluateWitness({ id: "owned-control-1", privateNote: marker, state: "approved" }, resolved)).toBe(true);
  expect(evaluateWitness({ id: "owned-control-1", privateNote: marker, state: "draft" }, resolved)).toBe(false);
  const event = (store.db.query("SELECT data FROM events WHERE kind='workflow_control_resolved'").get() as { data: string }).data;
  expect(event).not.toContain(marker); expect(event).not.toContain("owned-control-1");
});

test("control resolution rechecks source body, configuration and active running lease", async () => {
  const { config, store, context, broker } = fixture(); const spec = recipe(); spec.steps[0].captures![0].allowedActors = ["owner", "other", "anonymous"];
  const result = await executeWorkflow(spec, broker(normal), store, context);
  const template = { target: "api", actor: "anonymous", path: "/orders/{{order_id}}", method: "GET" };
  const source = store.getReceipt(result.captures[0].receiptId)!; unlinkSync(join(store.dir, source.bodyPath!));
  expect(() => result.resolveRequest(template)).toThrow();
  config.maxRequests++; expect(() => result.resolveRequest(template)).toThrow("configuration"); config.maxRequests--;
  store.finish("partial"); expect(() => result.resolveRequest(template)).toThrow("running case");
});

import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { inventoryApi } from "../src/api-inventory";
import { parseConfig } from "../src/config";
import { directory, newId, readProject, ROOT, sha256, writeExclusive, writeJson } from "../src/paths";
import { finishedRunRecordsDigest, RunStore } from "../src/store";
import type { Receipt, RequestSpec, Role, RunConfig } from "../src/types";

/** Real RunStore/SQLite/manifest/coverage; HTTP entries are labelled synthetic.
 * No model, DNS, server, HTTP dispatch, external refs or production DB is used. */
let work: string;
let config: RunConfig;
const stores: RunStore[] = [];
beforeEach(() => {
  work = join(ROOT, ".state/harness/tests", newId("api_inventory")); mkdirSync(work, { recursive: true });
  const raw = JSON.parse(readProject("harness/examples/owned-api.json"));
  raw.programId = newId("api_program"); raw.model = undefined;
  raw.targets = [{ id: "api", origin: "http://127.0.0.1:9", pathPrefixes: ["/objects", "/whoami"], methods: ["GET", "HEAD"], allowLocal: true }];
  config = parseConfig(raw);
});
afterEach(() => {
  for (const store of stores.splice(0)) { try { store.close(); } catch {} rmSync(store.dir, { recursive: true, force: true }); }
  rmSync(work, { recursive: true, force: true });
});
function specification(paths: Record<string, unknown>, extra: Record<string, unknown> = {}): string {
  const path = join(work, `${newId("spec")}.json`);
  writeJson(path, { openapi: "3.1.0", info: { title: "Synthetic inventory specification", version: "1" }, paths, ...extra }); return path;
}
const parameter = (name = "id") => ({ name, in: "path", required: true, schema: { type: "string" } });
const template = (name = "id") => ({ parameters: [parameter(name)], get: { responses: { "200": { description: "synthetic only" } } } });
function storeFor(input = config): RunStore { const store = new RunStore(input); stores.push(store); store.event("synthetic_offline_api_inventory", { noHttpOrModelUsed: true }); return store; }
function save(store: RunStore, spec: RequestSpec, role: Role, phase: string, actor: Receipt["actor"], body: unknown = { fixture: "body-private-secret" }, status: number | null = 200): Receipt {
  const id = newId("http"), at = new Date().toISOString(), content = status === null ? "" : JSON.stringify(body);
  const bodyPath = status === null ? null : `evidence/${id}/response.body.bin`;
  if (bodyPath) { directory(join(store.dir, "evidence", id)); writeExclusive(join(store.dir, bodyPath), content); }
  const value: Receipt = { id, runId: store.id, role, phase, startedAt: at, finishedAt: at, request: spec, actor,
    url: new URL(spec.path, store.config.targets.find(target => target.id === spec.target)!.origin).href,
    status, responseHeaders: { "x-private-header": "header-private-secret" }, bodyPath, bodySha256: bodyPath ? sha256(content) : null, body: content,
    error: status === null ? "synthetic no response, no HTTP used" : null, representation: "node-http-body-not-packet-capture" };
  store.receipt(value, { Authorization: "Bearer credential-private-secret" }); return value;
}
function anonymous(store: RunStore, path: string, options: { method?: string; role?: Role; phase?: string; status?: number | null } = {}): Receipt {
  return save(store, { target: "api", actor: "anonymous", path, method: options.method ?? "GET" }, options.role ?? "researcher", options.phase ?? newId("discovery"),
    { id: "anonymous", generation: store.generation, credentialTag: "anonymous" }, undefined, options.status === undefined ? 200 : options.status);
}
function owner(store: RunStore, path: string, identityOnly = false): Receipt {
  const phase = newId("discovery"), actor = store.config.actors[0], tag = sha256("synthetic-private-credential");
  const identity = save(store, { target: "api", actor: actor.id, path: actor.identityPath, method: "GET" }, "researcher", phase,
    { id: actor.id, generation: store.generation, credentialTag: tag }, { id: actor.userId, tenant: actor.tenantId, role: actor.role });
  if (identityOnly) return identity;
  return save(store, { target: "api", actor: actor.id, path, method: "GET" }, "researcher", phase,
    { id: actor.id, generation: store.generation, credentialTag: tag, identityReceiptId: identity.id, userId: actor.userId, tenantId: actor.tenantId, role: actor.role });
}

test("local path and parameter references produce scoped declared operations and provenance", () => {
  const path = specification({ "/objects/{id}": { $ref: "#/components/pathItems/Object" } }, { components: { pathItems: { Object: { parameters: [{ $ref: "#/components/parameters/Id" }], get: { parameters: [{ name: "filter", in: "query", schema: { default: "query-default-secret" } }] }, post: {} } }, parameters: { Id: parameter() } } });
  const result = inventoryApi(config, { specPath: path });
  expect(result.specification!.sha256).toBe(sha256(readProject(path)));
  expect(result.declaredOperations).toHaveLength(2);
  expect(result.summary.inScopeDeclaredOperations).toBe(1);
  const get = result.declaredOperations.find(operation => operation.method === "GET")!;
  expect(get.pathTemplate).toBe("/objects/{id}"); expect(get.pathParameters).toEqual(["id"]); expect(get.queryParameterNames).toEqual(["filter"]);
  expect(result.summary.plannedActorPairs).toBe(3); expect(result.summary.unobservedPlannedActorPairs).toBe(3);
  expect(JSON.stringify(result)).not.toContain("query-default-secret"); expect(result.modelOrTargetCalls).toBe(0);
});

test("specification servers never expand configured scope or methods", () => {
  const path = specification({ "/objects": { get: {} } }, { servers: [
    { url: "https://out-of-scope.invalid/api" }, { url: "http://user:server-secret@127.0.0.1:9" },
    { url: "http://{host}/", variables: { host: { default: "127.0.0.1:9" } } }, { url: "relative/base" },
  ] });
  const result = inventoryApi(config, { specPath: path });
  expect(result.summary.inScopeDeclaredOperations).toBe(0);
  expect(result.diagnostics.map(value => value.issue)).toEqual(expect.arrayContaining(["server-origin-outside-declared-targets", "server-url-not-a-credential-free-http-base", "server-variables-unsupported", "non-root-relative-server-unsupported"]));
  expect(JSON.stringify(result)).not.toContain("server-secret");
});

test("root-relative bases are explicitly projected and wholly contained templates cannot widen exact scope", () => {
  const narrow = parseConfig({ ...config, targets: [{ ...config.targets[0], pathPrefixes: ["/api/objects/a"] }] });
  const path = specification({ "/objects/{id}": template(), "/objects/a": { get: {} }, "/objects/a/{child}": { parameters: [parameter("child")], get: {} } }, { servers: [{ url: "/api" }] });
  const result = inventoryApi(narrow, { specPath: path });
  expect(result.declaredOperations.find(operation => operation.pathTemplate === "/api/objects/{id}")!.policy.withinDeclaredScope).toBe(false);
  expect(result.summary.inScopeDeclaredOperations).toBe(2);
  expect(result.declaredOperations.every(operation => operation.serverBasis === "root-relative-projected-on-configured-origin")).toBe(true);
});

test("exact paths take precedence over full-segment templates and query values stay private", () => {
  const path = specification({ "/objects/{id}": template(), "/objects/me": { get: {} } });
  const store = storeFor(); anonymous(store, "/objects/me?token=query-private-secret"); owner(store, "/objects/a?token=another-private-value"); store.finish();
  const result = inventoryApi(config, { specPath: path, runIds: [store.id] });
  expect(result.observedVariants.find(route => route.path === "/objects/me")!.match).toBe("exact");
  expect(result.observedVariants.find(route => route.path === "/objects/a")!.match).toBe("template");
  const declared = result.declaredOperations.find(operation => operation.template)!;
  expect(declared.actorResponses.find(actor => actor.actorId === "owner")!.stronglySealedFunctionalResponses).toBe(1);
  expect(result.plannedActorMatrix.find(row => row.operationKey === declared.key && row.actorId === "owner")!.next).toBe("observed");
  const serialized = JSON.stringify(result);
  for (const secret of ["query-private-secret", "another-private-value", "body-private-secret", "header-private-secret", "credential-private-secret"]) expect(serialized).not.toContain(secret);
});

test("identity and target-state observations are discovered responses but never functional probe credit", () => {
  const path = specification({ "/whoami": { get: {} }, "/objects/{id}": template() });
  const store = storeFor(); owner(store, "/whoami", true); anonymous(store, "/objects/a", { role: "validator", phase: newId("target_state_before") }); store.finish();
  const result = inventoryApi(config, { specPath: path, runIds: [store.id] });
  expect(result.summary.discoveredResponseVariants).toBe(2); expect(result.summary.functionallyProbedVariants).toBe(0);
  expect(result.summary.unobservedPlannedActorPairs).toBe(6);
});

test("unmatched observed response routes remain distinct from spec declarations", () => {
  const path = specification({ "/objects/{id}": template() });
  const store = storeFor(); anonymous(store, "/objects/a/deep", { status: 404 }); store.finish();
  const result = inventoryApi(config, { specPath: path, runIds: [store.id] });
  expect(result.summary.declaredOperations).toBe(1); expect(result.summary.unmatchedFunctionalVariants).toBe(1);
  expect(result.observedVariants[0].match).toBe("unmatched");
  expect(result.limitations.join(" ")).toContain("404");
});

test("ambiguous templates do not receive observed probe credit", () => {
  const path = specification({ "/objects/{id}/x": template(), "/objects/b/{name}": template("name") });
  const store = storeFor(); anonymous(store, "/objects/b/x"); store.finish();
  const result = inventoryApi(config, { specPath: path, runIds: [store.id] });
  expect(result.summary.ambiguousObservedVariants).toBe(1); expect(result.declaredOperations.every(operation => operation.counts.functionalResponses === 0)).toBe(true);
});

test("equivalent parameter-name templates are excluded and duplicate server projections are deduplicated", () => {
  const duplicate = specification({ "/objects/{id}": template(), "/objects/{name}": template("name") });
  expect(inventoryApi(config, { specPath: duplicate }).summary.inScopeDeclaredOperations).toBe(0);
  const servers = specification({ "/objects": { get: {} } }, { servers: [{ url: "/" }, { url: "http://127.0.0.1:9/" }] });
  expect(inventoryApi(config, { specPath: servers }).summary.inScopeDeclaredOperations).toBe(1);
});

test("external, unresolved and cyclic path references fail without fetching", () => {
  const invalid = [
    specification({ "/objects": { $ref: "https://outside.invalid/spec.json#/paths/objects" } }),
    specification({ "/objects": { $ref: "#/components/pathItems/Missing" } }),
    specification({ "/objects": { $ref: "#/components/pathItems/A" } }, { components: { pathItems: { A: { $ref: "#/components/pathItems/B" }, B: { $ref: "#/components/pathItems/A" } } } }),
    specification({ "/objects": { $ref: "#/components/pathItems/A", get: {} } }, { components: { pathItems: { A: { get: {} } } } }),
  ];
  for (const path of invalid) expect(() => inventoryApi(config, { specPath: path })).toThrow();
});

test("recursive unused response schemas are not expanded or mistaken for endpoint coverage", () => {
  const path = specification({ "/objects": { get: { responses: { "200": { content: { "application/json": { schema: { $ref: "#/components/schemas/Node" } } } } } } } },
    { components: { schemas: { Node: { type: "object", properties: { child: { $ref: "#/components/schemas/Node" } } } } } });
  expect(inventoryApi(config, { specPath: path }).summary.inScopeDeclaredOperations).toBe(1);
});

test("input/version/path/reference depth and size bounds reject malformed or excessive specs", () => {
  for (const operationPath of ["//objects", "/objects?secret=value", "/objects/../outside", "/objects/%2foutside", "/objects/prefix-{id}"]) {
    expect(() => inventoryApi(config, { specPath: specification({ [operationPath]: template() }) })).toThrow();
  }
  expect(() => inventoryApi(config, { specPath: specification({ "/objects": { get: {} } }, { openapi: "2.0" }) })).toThrow();
  expect(() => inventoryApi(config, { specPath: specification({ "/objects": { get: {} } }, { servers: new Array(17).fill({ url: "/" }) }) })).toThrow();
  const large = join(work, "large.json"); writeFileSync(large, " ".repeat(2 * 1024 * 1024 + 1)); expect(() => inventoryApi(config, { specPath: large })).toThrow("2 MiB");
  let deep: unknown = true; for (let index = 0; index < 55; index++) deep = { nested: deep };
  expect(() => inventoryApi(config, { specPath: specification({ "/objects": { get: {} } }, { deep }) })).toThrow("node/depth");
});

test("missing required path parameters are not silently promoted to ready plans", () => {
  const result = inventoryApi(config, { specPath: specification({ "/objects/{id}": { get: {} } }) });
  expect(result.summary.inScopeDeclaredOperations).toBe(0);
  expect(result.declaredOperations[0].policy.issues).toContain("missing-required-path-parameter:id");
});

test("run references must preserve the selected program, target scope and actor declarations", () => {
  const store = storeFor(); anonymous(store, "/objects/a"); store.finish();
  expect(() => inventoryApi({ ...config, programId: "another-program" }, { runIds: [store.id] })).toThrow("program");
  expect(() => inventoryApi({ ...config, targets: [{ ...config.targets[0], methods: ["GET"] }] }, { runIds: [store.id] })).toThrow("target scope");
  expect(() => inventoryApi(config, { runIds: [store.id, store.id] })).toThrow("distinct");
});

test("legacy responses remain provisional and require a fresh strong probe", () => {
  const path = specification({ "/objects/{id}": template() });
  const store = storeFor(); anonymous(store, "/objects/a"); store.finish();
  const manifestPath = join(store.dir, "evidence-manifest.json"), manifest = JSON.parse(readProject(manifestPath));
  manifest.schemaVersion = 1; delete manifest.eventSeal; delete manifest.recordsDigest; delete manifest.timing; writeJson(manifestPath, manifest);
  const result = inventoryApi(config, { specPath: path, runIds: [store.id] });
  expect(result.evidence[0].provisionalLegacy).toBe(true);
  expect(result.summary.legacyOnlyPlannedActorPairs).toBe(1);
  expect(result.plannedActorMatrix.find(row => row.actorId === "anonymous")!.next).toBe("legacy-reprobe-needed");
});

test("missing responses and post-seal tamper cannot fabricate probed coverage", () => {
  const path = specification({ "/objects/{id}": template() });
  const store = storeFor(); const attempt = anonymous(store, "/objects/a", { status: null }); store.finish();
  const pending = inventoryApi(config, { specPath: path, runIds: [store.id] });
  expect(pending.summary.discoveredResponseVariants).toBe(0); expect(pending.summary.functionallyProbedVariants).toBe(0);
  store.db.query("UPDATE receipts SET phase='edited' WHERE id=?").run(attempt.id);
  expect(() => inventoryApi(config, { specPath: path, runIds: [store.id] })).toThrow();
});

test("inventory reads do not modify sealed records or source bytes", () => {
  const path = specification({ "/objects/{id}": template() }); const source = sha256(readProject(path));
  const store = storeFor(); anonymous(store, "/objects/a"); store.finish(); const records = finishedRunRecordsDigest(store.db);
  const first = inventoryApi(config, { specPath: path, runIds: [store.id] }), second = inventoryApi(config, { specPath: path, runIds: [store.id] });
  expect(first).toEqual(second); expect(finishedRunRecordsDigest(store.db)).toBe(records); expect(sha256(readProject(path))).toBe(source);
});

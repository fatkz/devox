import { afterEach, expect, test } from "bun:test";
import { rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { inspectCoverage } from "../src/coverage";
import { directory, newId, readProject, sha256, writeExclusive, writeJson } from "../src/paths";
import { RunStore } from "../src/store";
import type { Actor, Receipt, RequestSpec, Role, RunConfig } from "../src/types";

/** Synthetic offline HTTP recordings exercise inventory/identity/seal semantics.
 * No HTTP listener, request, DNS, provider, model, SDK or production DB is used. */
const stores: RunStore[] = [];
function makeStore(methods = ["GET", "HEAD"], pathPrefixes = ["/whoami", "/objects", "/state"]): RunStore {
  const actor = (id: string, tenant: string): Actor => ({ id, userId: `owned-${id}`, tenantId: tenant, role: "member", tokenEnv: `HARNESS_ACTOR_${id.toUpperCase()}`,
    identityPath: "/whoami", identityFields: { userId: "/id", tenantId: "/tenant", role: "/role" } });
  const config: RunConfig = { schemaVersion: 1, programId: newId("synthetic_coverage"), profile: "baseline",
    objective: "Synthetic offline coverage recording; no HTTP or model execution", targets: [{ id: "synthetic", origin: "http://127.0.0.1:9", pathPrefixes, methods, allowLocal: true }],
    actors: [actor("owner", "tenant-a"), actor("other", "tenant-b")], cases: [], rate: { globalRps: 1, perHostRps: 1 }, maxRequests: 100, timeoutSeconds: 1,
    knowledgeDb: "deliverables/vuln_knowledge_base.db", skillIds: [] };
  const store = new RunStore(config); stores.push(store);
  store.event("synthetic_offline_coverage_recording", { noHttpOrModelUsed: true });
  return store;
}
function receipt(store: RunStore, request: RequestSpec, role: Role, phase: string, actor: Receipt["actor"], options: { body?: unknown; status?: number | null; error?: string | null } = {}): Receipt {
  const id = newId("http"), at = new Date().toISOString();
  const status = options.status === undefined ? 200 : options.status;
  const body = status === null ? "" : JSON.stringify(options.body ?? { fixture: "private-body-secret", noHttpUsed: true });
  const bodyPath = status === null ? null : `evidence/${id}/response.body.bin`;
  if (bodyPath) { directory(join(store.dir, "evidence", id)); writeExclusive(join(store.dir, bodyPath), body); }
  const value: Receipt = { id, runId: store.id, role, phase, startedAt: at, finishedAt: at, request, actor,
    url: new URL(request.path, store.config.targets[0].origin).href, status, body, bodyPath, bodySha256: bodyPath ? sha256(body) : null,
    responseHeaders: { "x-synthetic": "header-private-secret" }, error: options.error ?? null, representation: "node-http-body-not-packet-capture" };
  store.receipt(value, { Authorization: "Bearer credential-private-secret", Cookie: "cookie-private-secret" });
  return value;
}
function identity(store: RunStore, actorId: string, role: Role, phase: string, mismatch = false, suffix = false): Receipt {
  const actor = store.config.actors.find(value => value.id === actorId)!;
  return receipt(store, { target: "synthetic", actor: actorId, path: "/whoami", method: "GET" }, role, suffix ? `${phase}:identity` : phase,
    { id: actorId, generation: store.generation, credentialTag: sha256(`synthetic-credential-${actorId}`) },
    { body: { id: mismatch ? "unmatched-private-user" : actor.userId, tenant: actor.tenantId, role: actor.role, private: "identity-body-secret" } });
}
function probe(store: RunStore, actorId: string, role: Role, phase: string, path: string, identityReceipt?: Receipt, method = "GET", status: number | null = 200): Receipt {
  const actor = store.config.actors.find(value => value.id === actorId);
  return receipt(store, { target: "synthetic", actor: actorId, path, method }, role, phase,
    actor ? { id: actor.id, generation: store.generation, userId: actor.userId, tenantId: actor.tenantId, role: actor.role,
      credentialTag: sha256(`synthetic-credential-${actorId}`), ...(identityReceipt ? { identityReceiptId: identityReceipt.id } : {}) } : { id: "anonymous", generation: store.generation, credentialTag: "anonymous" },
    { status, ...(status === null ? { error: "synthetic no-response recording; no network used" } : {}) });
}
afterEach(() => {
  for (const store of stores.splice(0)) { try { store.close(); } catch { /* closed during an explicit test */ } rmSync(store.dir, { recursive: true, force: true }); }
});

test("identity observations do not fill functional endpoint coverage, and gaps use only observed routes", () => {
  const store = makeStore(); const phase = newId("discovery");
  const owner = identity(store, "owner", "researcher", phase);
  probe(store, "owner", "researcher", phase, "/objects/a", owner);
  identity(store, "other", "validator", newId("validation"));
  store.finish(); const result = inspectCoverage(store.id);
  expect(result.assurance.recordsSealVerified).toBe(true);
  expect(result.summary.httpReceipts).toBe(3);
  expect(result.summary.httpReceiptsByRole).toEqual({ researcher: 2, validator: 1 });
  expect(result.summary.counts.identity.receipts).toBe(2);
  expect(result.summary.counts.research.responses).toBe(1);
  expect(result.summary.functionalResponseEndpointVariants).toBe(1);
  expect(result.matrix).toHaveLength(3);
  expect(result.gaps.map(row => row.actorId).sort()).toEqual(["anonymous", "other"]);
  expect(result.endpoints.find(endpoint => endpoint.path === "/objects/a")!.actors[0].observedIdentity).toEqual({ userId: "owned-owner", tenantId: "tenant-a", role: "member" });
});

test("a separate actor-bound probe against the identity endpoint remains functional observation", () => {
  const store = makeStore(); const phase = newId("discovery"); const owner = identity(store, "owner", "researcher", phase);
  probe(store, "owner", "researcher", phase, "/whoami", owner); store.finish();
  const result = inspectCoverage(store.id);
  expect(result.summary.counts.identity.receipts).toBe(1);
  expect(result.summary.counts.research.responses).toBe(1);
  expect(result.summary.functionalResponseEndpointVariants).toBe(1);
});

test("query values, body, headers and credentials are omitted while exact variants and methods remain distinct", () => {
  const store = makeStore(["GET", "HEAD", "POST"]); const phase = newId("discovery");
  probe(store, "anonymous", "researcher", phase, "/objects/a?token=query-private-secret");
  probe(store, "anonymous", "validator", phase, "/objects/a?token=query-private-secret");
  probe(store, "anonymous", "researcher", phase, "/objects/a?token=another-private-value");
  probe(store, "anonymous", "validator", phase, "/objects/a?token=query-private-secret", undefined, "POST");
  store.finish(); const result = inspectCoverage(store.id); const serialized = JSON.stringify(result);
  expect(result.endpoints).toHaveLength(3);
  expect(new Set(result.endpoints.map(endpoint => endpoint.queryDigest)).size).toBe(2);
  expect(result.endpoints.every(endpoint => endpoint.queryParameterNames.join(",") === "token" && endpoint.path === "/objects/a")).toBe(true);
  for (const secret of ["query-private-secret", "another-private-value", "private-body-secret", "header-private-secret", "credential-private-secret", "cookie-private-secret"]) expect(serialized).not.toContain(secret);
});

test("self-declared role or tenant fields cannot replace a matching identity receipt body", () => {
  const store = makeStore(); const phase = newId("validation"); const wrong = identity(store, "owner", "validator", phase, true);
  probe(store, "owner", "validator", phase, "/objects/a", wrong);
  probe(store, "anonymous", "researcher", newId("discovery"), "/objects/a", undefined, "GET", 403);
  store.finish(); const result = inspectCoverage(store.id);
  expect(result.summary.counts.unbound.responses).toBe(1);
  expect(result.summary.counts.validation.responses).toBe(0);
  expect(result.identityObservations[0].observedIdentityMatchesDeclaration).toBe(false);
  expect(result.gaps.map(row => row.actorId)).toContain("owner");
  expect(result.endpoints.find(endpoint => endpoint.path === "/objects/a")!.actors.find(actor => actor.actorId === "owner")!.observedIdentity).toBeNull();
  expect(JSON.stringify(result)).not.toContain("unmatched-private-user");
});

test("wrong-phase or wrong-role identity references do not count as authenticated probes", () => {
  const store = makeStore(); const owner = identity(store, "owner", "researcher", newId("discovery"));
  probe(store, "owner", "validator", newId("validation"), "/objects/a", owner);
  store.finish(); const result = inspectCoverage(store.id);
  expect(result.summary.counts.unbound.responses).toBe(1);
  expect(result.summary.functionalResponseEndpointVariants).toBe(0);
  expect(result.matrix).toHaveLength(0);
});

test.each([
  "http://different-origin.invalid/whoami",
  "http://127.0.0.1:9/objects/not-the-identity-route",
  "http://127.0.0.1:9/whoami?different=identity-context",
])("recorded identity source must match the exact scoped identity URL (%s)", alteredUrl => {
  const store = makeStore(); const phase = newId("discovery");
  const owner = identity(store, "owner", "researcher", phase);
  probe(store, "owner", "researcher", phase, "/objects/a", owner);
  probe(store, "anonymous", "validator", newId("validation"), "/objects/a", undefined, "GET", 403);
  store.finish();
  // Reproduce a malformed/stale local recording with an internally valid new
  // seal: matching request metadata/body alone must not establish identity.
  owner.url = alteredUrl;
  store.db.query("UPDATE receipts SET payload=? WHERE id=?").run(JSON.stringify(owner), owner.id);
  writeFileSync(join(store.dir, "evidence", owner.id, "receipt.json"), JSON.stringify(owner, null, 2));
  store.seal();
  const result = inspectCoverage(store.id);
  expect(result.assurance.recordsSealVerified).toBe(true);
  expect(result.summary.counts.unbound.responses).toBe(1);
  expect(result.summary.counts.research.responses).toBe(0);
  expect(result.identityObservations.every(observation => !observation.observedIdentityMatchesDeclaration)).toBe(true);
  expect(result.endpoints.every(route => route.actors.every(actor => actor.observedIdentity === null))).toBe(true);
  expect(result.gaps.map(row => row.actorId)).toContain("owner");
});

test("an exact identity URL outside the declared path policy cannot bind a legitimate in-scope probe", () => {
  const store = makeStore(["GET", "HEAD"], ["/objects"]); const phase = newId("discovery");
  const owner = identity(store, "owner", "researcher", phase);
  probe(store, "owner", "researcher", phase, "/objects/a", owner);
  store.finish(); const result = inspectCoverage(store.id);
  expect(result.summary.counts.unbound.responses).toBe(1);
  expect(result.identityObservations[0].observedIdentityMatchesDeclaration).toBe(false);
  expect(result.endpoints.every(route => route.actors.every(actor => actor.observedIdentity === null))).toBe(true);
});

test("target-state before/after observations stay separate from case validation and research", () => {
  const store = makeStore();
  for (const marker of ["target_state_before", "target_state_after"]) {
    const phase = newId(marker); const owner = identity(store, "owner", "validator", phase, false, true);
    probe(store, "owner", "validator", phase, "/state", owner);
  }
  store.finish(); const result = inspectCoverage(store.id);
  expect(result.summary.counts.identity.receipts).toBe(2);
  expect(result.summary.counts["target-state"].responses).toBe(2);
  expect(result.summary.counts.validation.responses).toBe(0);
  expect(result.summary.functionalResponseEndpointVariants).toBe(0);
  expect(result.gaps).toHaveLength(0);
});

test("no-response attempt does not establish endpoint existence, dispatch or actor coverage", () => {
  const store = makeStore(); probe(store, "anonymous", "researcher", newId("discovery"), "/objects/a", undefined, "GET", null);
  store.finish(); const result = inspectCoverage(store.id);
  expect(result.summary.noResponseReceipts).toBe(1);
  expect(result.summary.observedEndpointVariants).toBe(0);
  expect(result.summary.functionalResponseEndpointVariants).toBe(0);
  expect(result.gaps).toHaveLength(0);
});

test("a recorded response outside declared method policy is flagged and excluded from gap scope", () => {
  const store = makeStore(); probe(store, "anonymous", "validator", newId("validation"), "/objects/a", undefined, "POST");
  store.finish(); const result = inspectCoverage(store.id);
  expect(result.endpoints[0].policy.withinDeclaredRequestPolicy).toBe(false);
  expect(result.endpoints[0].policy.issues).toContain("method-outside-declared-policy");
  expect(result.summary.respondedReceipts).toBe(1);
  expect(result.summary.functionalResponseEndpointVariants).toBe(0);
});

test("legacy inventory remains explicitly provisional rather than silently upgrading assurance", () => {
  const store = makeStore(); probe(store, "anonymous", "researcher", newId("discovery"), "/objects/a"); store.finish();
  const path = join(store.dir, "evidence-manifest.json"); const manifest = JSON.parse(readProject(path));
  manifest.schemaVersion = 1; delete manifest.eventSeal; delete manifest.timing; delete manifest.recordsDigest; writeJson(path, manifest);
  const result = inspectCoverage(store.id);
  expect(result.assurance.eventSealVerified).toBe(false);
  expect(result.assurance.recordsSealVerified).toBe(false);
  expect(result.assurance.provisionalLegacyRecords).toBe(true);
  expect(result.limitations.some(text => text.includes("Legacy"))).toBe(true);
});

test("post-seal receipt edits are refused instead of changing actor coverage", () => {
  const store = makeStore(); const phase = newId("discovery"); const owner = identity(store, "owner", "researcher", phase);
  const observed = probe(store, "owner", "researcher", phase, "/objects/a", owner); store.finish();
  store.db.query("UPDATE receipts SET payload=json_set(payload,'$.actor.role','admin') WHERE id=?").run(observed.id);
  expect(() => inspectCoverage(store.id)).toThrow();
});

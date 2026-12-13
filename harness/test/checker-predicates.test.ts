import { afterEach, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { join, relative } from "node:path";
import { validateCase } from "../src/checker";
import type { HttpBroker } from "../src/broker";
import { parseConfig } from "../src/config";
import { directory, newId, readProject, sha256, writeExclusive } from "../src/paths";
import { verifyRun } from "../src/report";
import { RunStore } from "../src/store";
import type { Receipt, RequestSpec, Role } from "../src/types";

const stores: RunStore[] = [];
afterEach(() => { for (const store of stores.splice(0)) { store.close(); rmSync(store.dir, { recursive: true, force: true }); } });
const protectedData = { ownerId: "owned-owner", private: { salary: 12345, note: "synthetic-private-marker" } };
function fixture(mode: "leak" | "denial-leak" | "fixed" | "public" | "partial-field" | "bad-negative-binding") {
  const raw = JSON.parse(readProject("harness/examples/owned-api.json")); raw.model = undefined;
  raw.cases = [{ id: "field-boundary", vulnClass: "BOPLA", invariant: "The declared private salary field is restricted to the operator-owned owner account", matchPath: "/objects/a",
    positive: [{ name: "owner-baseline", request: { target: "owned-api", actor: "owner", path: "/objects/a", method: "GET" }, expectStatus: [200], expect: { "/ownerId": "owned-owner", "/private/salary": 12345 } }],
    probe: { target: "owned-api", actor: "other", path: "/objects/a", method: "GET" }, negative: [{ target: "owned-api", actor: "anonymous", path: "/objects/a", method: "GET" }],
    witness: { schemaVersion: 1, all: [{ op: "equals", pointer: "/ownerId", value: "owned-owner" }, { op: "exists", pointer: "/private" }, { op: "equals", pointer: "/private/salary", value: 12345 }] } }];
  const config = parseConfig(raw), store = new RunStore(config); stores.push(store);
  store.event("synthetic_offline_checker_predicate_recording", { noTargetOrModelUsed: true });
  const save = (spec: RequestSpec, role: Role, phase: string, body: unknown, status: number, actor: Receipt["actor"]): Receipt => {
    const id = newId("http"), dir = directory(join(store.dir, "evidence", id)); const bytes = JSON.stringify(body);
    const file = join(dir, "response.body.bin"); writeExclusive(file, bytes);
    const receipt: Receipt = { id, runId: store.id, role, phase, startedAt: new Date().toISOString(), finishedAt: new Date().toISOString(), request: spec, actor,
      url: new URL(spec.path, config.targets[0].origin).href, status, responseHeaders: {}, bodyPath: relative(store.dir, file), bodySha256: sha256(bytes), body: bytes, error: null, representation: "node-http-body-not-packet-capture" };
    store.receipt(receipt, {}); return receipt;
  };
  const broker = { request: async (spec: RequestSpec, role: Role, phase: string) => {
    const declared = config.actors.find(actor => actor.id === spec.actor);
    let actor: Receipt["actor"] = { id: "anonymous", generation: mode === "bad-negative-binding" ? store.generation - 1 : store.generation, credentialTag: "anonymous" };
    if (declared) {
      const tag = sha256(store.id + declared.id);
      const identity = save({ target: spec.target, actor: spec.actor, path: declared.identityPath, method: "GET" }, role, phase,
        { id: declared.userId, tenant: declared.tenantId, role: declared.role }, 200, { id: declared.id, generation: store.generation, credentialTag: tag });
      actor = { id: declared.id, generation: store.generation, userId: declared.userId, tenantId: declared.tenantId, role: declared.role, credentialTag: tag, identityReceiptId: identity.id };
    }
    if (spec.actor === "owner") return save(spec, role, phase, protectedData, 200, actor);
    if (spec.actor === "anonymous") return save(spec, role, phase, mode === "public" ? protectedData : { error: "unauthenticated" }, mode === "public" ? 200 : 401, actor);
    return save(spec, role, phase, mode === "fixed" ? { error: "forbidden" } : mode === "partial-field" ? { ownerId: "owned-owner", private: {} } : protectedData, mode === "fixed" || mode === "denial-leak" ? 403 : 200, actor);
  } } as HttpBroker;
  return { store, config, broker };
}

test.each([ ["leak", "confirmed"], ["denial-leak", "confirmed"], ["fixed", "ruled_out"], ["public", "ruled_out"], ["partial-field", "ruled_out"], ["bad-negative-binding", "inconclusive"] ] as const)("compound field witness retains independent controls (%s)", async (mode, expected) => {
  const { store, config, broker } = fixture(mode);
  const result = await validateCase(config.cases[0], broker, store, null);
  expect(result.verdict).toBe(expected);
  if (mode === "bad-negative-binding") expect(result.checks.freshActorBinding).toBe(false);
  store.finish(); const report = verifyRun(store.id) as any;
  expect(report.accepted.length).toBe(expected === "confirmed" ? 1 : 0);
  expect(report.recordsSealVerified).toBe(true);
});

test("unsupported predicate operators are rejected by RunConfig before a run exists", () => {
  const raw = JSON.parse(readProject("harness/examples/compare-owned-api.json"));
  raw.cases[0].witness = { schemaVersion: 1, all: [{ op: "eval", pointer: "/private", value: "throw new Error('not executable')" }] };
  expect(() => parseConfig(raw)).toThrow();
});

test("non-JSON 401/403 negative control denial does not crash witness evaluation into inconclusive", async () => {
  const { store, config } = fixture("leak");
  const saveRaw = (spec: RequestSpec, role: Role, phase: string, rawBody: string, status: number, actor: Receipt["actor"]): Receipt => {
    const id = newId("http"), dir = directory(join(store.dir, "evidence", id));
    const file = join(dir, "response.body.bin"); writeExclusive(file, rawBody);
    const receipt: Receipt = { id, runId: store.id, role, phase, startedAt: new Date().toISOString(), finishedAt: new Date().toISOString(), request: spec, actor,
      url: new URL(spec.path, config.targets[0].origin).href, status, responseHeaders: { "content-type": "text/html" }, bodyPath: relative(store.dir, file), bodySha256: sha256(rawBody), body: rawBody, error: null, representation: "node-http-body-not-packet-capture" };
    store.receipt(receipt, {}); return receipt;
  };
  const broker = { request: async (spec: RequestSpec, role: Role, phase: string) => {
    const declared = config.actors.find(actor => actor.id === spec.actor);
    let actor: Receipt["actor"] = { id: "anonymous", generation: store.generation, credentialTag: "anonymous" };
    if (declared) {
      const tag = sha256(store.id + declared.id);
      const identity = saveRaw({ target: spec.target, actor: spec.actor, path: declared.identityPath, method: "GET" }, role, phase,
        JSON.stringify({ id: declared.userId, tenant: declared.tenantId, role: declared.role }), 200, { id: declared.id, generation: store.generation, credentialTag: tag });
      actor = { id: declared.id, generation: store.generation, userId: declared.userId, tenantId: declared.tenantId, role: declared.role, credentialTag: tag, identityReceiptId: identity.id };
    }
    if (spec.actor === "anonymous") return saveRaw(spec, role, phase, "<html><body>401 Unauthorized</body></html>", 401, actor);
    return saveRaw(spec, role, phase, JSON.stringify(protectedData), 200, actor);
  } } as HttpBroker;
  const result = await validateCase(config.cases[0], broker, store, null);
  expect(result.verdict).toBe("confirmed");
  expect(result.checks.negativeControls).toBe(true);
  store.finish();
  expect(verifyRun(store.id).recordsSealVerified).toBe(true);
});

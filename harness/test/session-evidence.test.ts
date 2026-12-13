import { afterEach, expect, test } from "bun:test";
import { createHmac } from "node:crypto";
import { rmSync } from "node:fs";
import { join, relative } from "node:path";
import { ActorSession, parseSession, type SessionBinding, type SessionConfig, type SessionSnapshot, type SessionTransportRequest, type SessionTransportResponse } from "../src/session";
import { verifySessionEvidence, SessionEvidenceError } from "../src/session-evidence";
import { canonical } from "../src/skill-review";
import { directory, newId, readProject, sha256, writeExclusive } from "../src/paths";
import { verifyRun } from "../src/report";
import { RunStore } from "../src/store";
import type { Receipt, RunConfig } from "../src/types";

// Redacted, explicitly synthetic lifecycle recordings exercise the real
// manager/store/record seal plus the pure verifier. No HTTP/model is invoked.
const stores: RunStore[] = [], dirs = new Set<string>();
afterEach(() => {
  for (const store of stores.splice(0)) { try { store.close(); } catch {} }
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true }); dirs.clear();
});
function sessionConfig(): SessionConfig {
  return parseSession({ schemaVersion: 1, target: "owned-api", mode: "bearer",
    login: { path: "/auth/login", method: "POST", body: { username: null, password: null }, bodyEnv: { "/username": "HARNESS_ACTOR_OWNER_USERNAME", "/password": "HARNESS_ACTOR_OWNER_PASSWORD" } },
    refresh: { path: "/auth/refresh", method: "POST", body: { refresh_token: null }, refreshTokenBodyPointer: "/refresh_token" },
    logout: { path: "/auth/logout", method: "POST", expectStatus: [204] },
    accessTokenPointer: "/access_token", refreshTokenPointer: "/refresh_token", expiresInPointer: "/expires_in",
    lifetimeSeconds: 60, refreshSkewSeconds: 5, maxLifecycleRequests: 8 });
}
function fixture(reply?: (request: SessionTransportRequest) => Promise<Partial<SessionTransportResponse>> | Partial<SessionTransportResponse>, noResponse = false) {
  const raw = JSON.parse(readProject("harness/examples/owned-api.json"));
  raw.actors = [raw.actors[0]]; delete raw.actors[0].tokenEnv; raw.actors[0].session = sessionConfig();
  raw.targets[0] = { ...raw.targets[0], origin: "https://fixture.invalid", pathPrefixes: ["/"], methods: ["GET", "HEAD", "POST"], allowLocal: false };
  const config = raw as RunConfig, store = new RunStore(config); stores.push(store); dirs.add(store.dir);
  store.event("synthetic_session_evidence_fixture", { noHttpOrModelUsed: true });
  let now = 1700000000000;
  const binding: SessionBinding = { actorId: "owner", userId: "owned-owner", tenantId: "tenant-a", role: "member", runId: store.id, generation: store.generation, key: store.key, targetOrigin: "https://fixture.invalid" };
  const transitions: SessionSnapshot[] = [];
  const onTransition = (snapshot: SessionSnapshot) => { transitions.push(snapshot); store.set("session:owner", JSON.stringify(snapshot)); store.event("session_transition", snapshot); };
  const transport = async (request: SessionTransportRequest): Promise<SessionTransportResponse> => {
    const data = await reply?.(request) ?? (request.operation === "logout" ? { status: 204, error: null } : { status: 200, error: null, json: { access_token: "synthetic-access", refresh_token: "synthetic-refresh", expires_in: 20 } });
    const id = newId("http"), phase = newId("session_" + request.operation);
    const status = noResponse ? null : data.status ?? 200, error = noResponse ? "Synthetic pre-dispatch failure" : data.error ?? null;
    const bytes = JSON.stringify({ sessionResponseRedacted: true }), file = join(directory(join(store.dir, "evidence", id)), "response.body.bin");
    if (!noResponse) {
      writeExclusive(file, bytes);
      writeExclusive(join(store.dir, "evidence", id, "response.headers.json"), JSON.stringify({ status, rawHeaders: [] }));
    }
    const url = noResponse ? "" : new URL(request.request.path, binding.targetOrigin).href;
    const receipt: Receipt = { id, runId: store.id, role: "validator", phase, startedAt: new Date().toISOString(), finishedAt: new Date().toISOString(),
      request: request.request, actor: { id: "owner", generation: store.generation, credentialTag: createHmac("sha256", store.key).update(canonical(request.headers)).digest("hex") },
      url, status, responseHeaders: {}, bodyPath: noResponse ? null : relative(store.dir, file), bodySha256: noResponse ? null : sha256(bytes),
      body: noResponse ? "" : bytes, error, representation: "node-http-body-not-packet-capture",
      ...(!noResponse ? { redaction: { kind: "session-lifecycle" as const, rawBodyStored: false, operation: request.operation } } : {}) };
    if (!noResponse) store.event("target_dispatch_admitted", { id, role: "validator", phase, target: request.request.target, actor: request.request.actor, method: request.request.method, url });
    store.receipt(receipt, {});
    return { ...data, receiptId: id, status, error };
  };
  const manager = new ActorSession(sessionConfig(), binding, transport, { env: { HARNESS_ACTOR_OWNER_USERNAME: "owned-owner", HARNESS_ACTOR_OWNER_PASSWORD: "synthetic-private-password" },
    now: () => now, onTransition });
  return { config, store, manager, binding, transitions, transport, onTransition, advance: (value: number) => { now += value; }, now: () => now };
}
function input(store: RunStore) {
  const meta = Object.fromEntries((store.db.query("SELECT key,value FROM meta").all() as { key: string; value: string }[]).map(row => [row.key, row.value]));
  const receipts = new Map((store.db.query("SELECT id,payload FROM receipts ORDER BY rowid").all() as { id: string; payload: string }[]).map(row => [row.id, JSON.parse(row.payload) as Receipt]));
  const events = store.db.query("SELECT kind,data FROM events ORDER BY seq").all() as { kind: string; data: string }[];
  return { meta, receipts, events };
}
function inspect(store: RunStore, sealed = true) {
  const value = input(store);
  return verifySessionEvidence(store.config, store.id, store.generation, value.meta, value.receipts, value.events, sealed);
}
function mutateReceipt(value: ReturnType<typeof input>, change: (receipt: Receipt) => void) {
  const receipt = structuredClone([...value.receipts.values()][0]); change(receipt);
  value.receipts.set(receipt.id, receipt);
  return value;
}
function check(store: RunStore, value: ReturnType<typeof input>, sealed = true) {
  return verifySessionEvidence(store.config, store.id, store.generation, value.meta, value.receipts, value.events, sealed);
}

test("valid login/refresh/logout evidence is sealed structure, never identity or remote revocation proof", async () => {
  const f = fixture(); await f.manager.ensure(); f.advance(16000); await f.manager.ensure(); await f.manager.logout(); f.store.finish();
  expect(verifyRun(f.store.id).recordsSealVerified).toBe(true);
  const report = inspect(f.store);
  expect(report.lifecycle.map(value => value.operation)).toEqual(["login", "refresh", "logout"]);
  expect(report.verifiedPhaseIds).toHaveLength(3);
  expect(report.sessions[0].snapshot?.state).toBe("logged-out"); expect(report.sessions[0].currentGeneration).toBe(true);
  expect(report.assurance.authenticationProven).toBe(false); expect(report.assurance.remoteRevocationProven).toBe(false);
  expect(report.sessions[0].snapshot?.logoutProofBasis).toBe("configured-endpoint-acknowledgement-not-revocation");
  const output = JSON.stringify(report);
  for (const secret of ["synthetic-access", "synthetic-refresh", "synthetic-private-password"]) expect(output).not.toContain(secret);
});

test("legacy or unsealed records never grant lifecycle phase exemptions", async () => {
  const f = fixture(); await f.manager.ensure(); f.store.finish();
  const report = inspect(f.store, false);
  expect(report.lifecycle).toHaveLength(1); expect(report.verifiedPhaseIds).toHaveLength(0);
  expect(report.assurance.basis).toBe("unsealed-or-legacy-provisional");
});

test("configured but uninitialized sessions do not claim current authentication", () => {
  const f = fixture(); f.store.finish();
  const report = inspect(f.store);
  expect(report.sessions[0].snapshot).toBe(null); expect(report.verifiedPhaseIds).toHaveLength(0);
  expect(report.sessions[0].currentGeneration).toBe(false);
});

test("failed pre-dispatch lifecycle records retain an honest no-response disposition", async () => {
  const f = fixture(undefined, true); await expect(f.manager.ensure()).rejects.toThrow(); f.store.finish("failed");
  const report = inspect(f.store);
  expect(report.lifecycle[0].dispatchObserved).toBe(false); expect(report.lifecycle[0].status).toBe(null);
  expect(report.lifecycle[0].outcome).toBe("failed-or-incomplete");
  expect(report.sessions[0].unresolved).toBe(true); expect(report.unresolvedActors).toEqual(["owner"]);
});

test("private bodyEnv and refresh-token wire values cannot replace the recorded redacted request", async () => {
  const f = fixture(); await f.manager.ensure(); f.advance(16000); await f.manager.ensure(); f.store.finish();
  const login = mutateReceipt(input(f.store), receipt => { (receipt.request.body as any).password = "synthetic-private-password"; });
  expect(() => check(f.store, login)).toThrow(SessionEvidenceError);
  const value = input(f.store), refresh = [...value.receipts.values()].find(receipt => receipt.phase.startsWith("session_refresh_"))!;
  (refresh.request.body as any).refresh_token = "synthetic-refresh";
  expect(() => check(f.store, value)).toThrow("redacted endpoint/body");
});

test("raw lifecycle body, raw header values or rawBodyStored markers fail closed", async () => {
  const f = fixture(); await f.manager.ensure(); f.store.finish();
  for (const mutate of [
    (receipt: Receipt) => { receipt.body = JSON.stringify({ sessionResponseRedacted: true, token: "synthetic-access" }); },
    (receipt: Receipt) => { receipt.responseHeaders = { "set-cookie": "sid=synthetic-cookie" }; },
    (receipt: Receipt) => { receipt.redaction!.rawBodyStored = true; },
    (receipt: Receipt) => { receipt.redaction!.operation = "logout"; },
  ]) expect(() => check(f.store, mutateReceipt(input(f.store), mutate))).toThrow(SessionEvidenceError);
});

test("wrong actor/target/path/method/generation or identity claims cannot become lifecycle setup", async () => {
  const f = fixture(); await f.manager.ensure(); f.store.finish();
  for (const mutate of [
    (receipt: Receipt) => { receipt.request.actor = "another"; },
    (receipt: Receipt) => { receipt.request.target = "another"; },
    (receipt: Receipt) => { receipt.url = "https://different.invalid/auth/login"; },
    (receipt: Receipt) => { receipt.request.path = "/unconfigured"; },
    (receipt: Receipt) => { receipt.request.method = "GET"; },
    (receipt: Receipt) => { receipt.actor.generation = 2; },
    (receipt: Receipt) => { receipt.actor.identityReceiptId = newId("http"); },
    (receipt: Receipt) => { receipt.actor.userId = "claimed-authenticated-owner"; },
  ]) expect(() => check(f.store, mutateReceipt(input(f.store), mutate))).toThrow(SessionEvidenceError);
});

test("HTTP and dispatch events must agree with the exact lifecycle receipt", async () => {
  const f = fixture(); await f.manager.ensure(); f.store.finish();
  const value = input(f.store), event = value.events.find(event => event.kind === "http_receipt")!;
  const body = JSON.parse(event.data); body.phase = newId("session_refresh"); event.data = JSON.stringify(body);
  expect(() => check(f.store, value)).toThrow("HTTP event differs");
  const missing = input(f.store); missing.events = missing.events.filter(event => event.kind !== "target_dispatch_admitted");
  expect(() => check(f.store, missing)).toThrow("dispatch");
});

test("one operation admission cannot be reused for duplicate lifecycle receipts/phases", async () => {
  const f = fixture(); await f.manager.ensure(); f.store.finish();
  const value = input(f.store), first = [...value.receipts.values()][0], second = structuredClone(first); second.id = newId("http");
  value.receipts.set(second.id, second);
  expect(() => check(f.store, value)).toThrow("lifecycle HTTP receipt");
});

test("a lifecycle exchange needs a prior matching manager operation transition", async () => {
  const f = fixture(); await f.manager.ensure(); f.store.finish();
  const value = input(f.store); value.events = value.events.filter(event => event.kind !== "session_transition" || JSON.parse(event.data).state !== "authenticating");
  expect(() => check(f.store, value)).toThrow("prior manager operation");
});

test("latest metadata is bound to the final matching session transition", async () => {
  const f = fixture(); await f.manager.ensure(); f.store.finish();
  const value = input(f.store), snapshot = JSON.parse(value.meta["session:owner"]); snapshot.expiresAt += 1000; value.meta["session:owner"] = JSON.stringify(snapshot);
  expect(() => check(f.store, value)).toThrow("final transition");
  const missing = input(f.store); delete missing.meta["session:owner"];
  expect(() => check(f.store, missing)).toThrow("missing");
});

test("unexpected secret fields and fake acknowledgement/identity labels are rejected", async () => {
  const f = fixture(); await f.manager.ensure(); f.store.finish();
  for (const change of [
    (snapshot: any) => { snapshot.accessToken = "synthetic-access"; },
    (snapshot: any) => { snapshot.identityBasis = "authenticated-by-login-200"; },
    (snapshot: any) => { snapshot.serverLogoutAcknowledged = true; },
    (snapshot: any) => { snapshot.declaredIdentity.tenantId = "another-tenant"; },
    (snapshot: any) => { snapshot.credentialGeneration = 99; },
  ]) {
    const value = input(f.store), event = value.events.findLast(event => event.kind === "session_transition")!;
    const snapshot = JSON.parse(event.data); change(snapshot); event.data = JSON.stringify(snapshot);
    value.meta["session:owner"] = JSON.stringify(snapshot);
    expect(() => check(f.store, value)).toThrow(SessionEvidenceError);
  }
});

test("a prior-generation safe snapshot remains historical until the new manager is initialized", async () => {
  const f = fixture(); await f.manager.ensure(); f.store.finish();
  const resumed = new RunStore(f.config, f.store.id); stores.push(resumed); resumed.finish();
  const report = inspect(resumed);
  expect(report.sessions[0].snapshot?.generation).toBe(1); expect(report.sessions[0].currentGeneration).toBe(false);
  expect(report.assurance.authenticationProven).toBe(false);
});

test("unknown actors and regressing transition generations/counters cannot be hidden as history", async () => {
  const f = fixture(); await f.manager.ensure(); f.advance(16000); await f.manager.ensure(); f.store.finish();
  const extra = input(f.store); extra.meta["session:unknown"] = extra.meta["session:owner"];
  expect(() => check(f.store, extra)).toThrow("unconfigured actor");
  const value = input(f.store), event = value.events.findLast(event => event.kind === "session_transition")!;
  const snapshot = JSON.parse(event.data); snapshot.lifecycleAttempts = 1; snapshot.credentialGeneration = 1; event.data = JSON.stringify(snapshot);
  expect(() => check(f.store, value)).toThrow("regressed");
});

test("ordinary session-check identity probes are not mistaken for lifecycle mutations", async () => {
  const f = fixture(); await f.manager.ensure();
  const id = newId("http"), phase = newId("session_check"), file = join(directory(join(f.store.dir, "evidence", id)), "response.body.bin");
  const body = JSON.stringify({ id: "owned-owner", tenant: "tenant-a", role: "member" }); writeExclusive(file, body);
  const receipt: Receipt = { id, runId: f.store.id, role: "validator", phase, startedAt: new Date().toISOString(), finishedAt: new Date().toISOString(),
    request: { target: "owned-api", actor: "owner", path: "/whoami", method: "GET" }, actor: { id: "owner", generation: 1, credentialTag: "a".repeat(64) },
    url: "https://fixture.invalid/whoami", status: 200, responseHeaders: {}, bodyPath: relative(f.store.dir, file), bodySha256: sha256(body), body, error: null, representation: "node-http-body-not-packet-capture" };
  f.store.receipt(receipt, {}); f.store.finish();
  expect(inspect(f.store).lifecycle).toHaveLength(1);
});

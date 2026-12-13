import { afterEach, expect, test } from "bun:test";
import { createHmac } from "node:crypto";
import { readdirSync, readFileSync, rmSync } from "node:fs";
import { join, relative } from "node:path";
import { ActorSession, parseSession, SessionError, type SessionBinding, type SessionConfig, type SessionSnapshot, type SessionTransportRequest, type SessionTransportResponse } from "../src/session";
import { directory, newId, readProject, sha256, writeExclusive } from "../src/paths";
import { verifyRun } from "../src/report";
import { RunStore } from "../src/store";
import type { Receipt, RunConfig } from "../src/types";
import { canonical } from "../src/skill-review";

// All credentials below are explicit synthetic fixture strings. The transport
// records redacted local receipts, never HTTP/model traffic or provider data.
const PRIVATE_USERNAME = "synthetic-login-username-not-for-receipts";
const PRIVATE_PASSWORD = "synthetic-password-not-for-receipts";
const ACCESS_ONE = "synthetic-access-owner-one";
const ACCESS_TWO = "synthetic-access-owner-two";
const REFRESH_ONE = "synthetic-refresh-owner-one";
const REFRESH_TWO = "synthetic-refresh-owner-two";
const COOKIE_ONE = "synthetic-cookie-owner-one";
const COOKIE_TWO = "synthetic-cookie-owner-two";
const stores: RunStore[] = [];
afterEach(() => { for (const store of stores.splice(0)) { store.close(); rmSync(store.dir, { recursive: true, force: true }); } });

function specification(): unknown {
  return { schemaVersion: 1, target: "owned-api", mode: "bearer",
    login: { path: "/auth/login", method: "POST", body: { username: null, password: null }, bodyEnv: { "/username": "HARNESS_ACTOR_OWNER_USERNAME", "/password": "HARNESS_ACTOR_OWNER_PASSWORD" } },
    refresh: { path: "/auth/refresh", method: "POST", body: { refresh_token: null }, refreshTokenBodyPointer: "/refresh_token" },
    logout: { path: "/auth/logout", method: "POST", expectStatus: [204] },
    accessTokenPointer: "/access_token", refreshTokenPointer: "/refresh_token", expiresInPointer: "/expires_in",
    lifetimeSeconds: 60, refreshSkewSeconds: 5, maxLifecycleRequests: 8 };
}
function cookieSpecification(path = "/"): SessionConfig {
  const value = specification() as any;
  value.mode = "cookie"; delete value.accessTokenPointer; delete value.refreshTokenPointer; delete value.expiresInPointer;
  value.cookieNames = ["sid"]; value.cookiePath = path;
  value.refresh = { path: path === "/" ? "/auth/refresh" : path + "/refresh", method: "POST" };
  value.logout = { path: path === "/" ? "/auth/logout" : path + "/logout", method: "POST", expectStatus: [204] };
  return parseSession(value);
}
function response(access = ACCESS_ONE, refresh = REFRESH_ONE, expires = 20): Pick<SessionTransportResponse, "status" | "error" | "json"> {
  return { status: 200, error: null, json: { access_token: access, refresh_token: refresh, expires_in: expires } };
}
function fixture(session = parseSession(specification()), options: { replies?: ((request: SessionTransportRequest, index: number) => Promise<Partial<SessionTransportResponse>> | Partial<SessionTransportResponse>); onTransition?: (snapshot: SessionSnapshot) => void } = {}) {
  const raw = JSON.parse(readProject("harness/examples/owned-api.json"));
  raw.targets[0] = { ...raw.targets[0], origin: "https://fixture.invalid", pathPrefixes: ["/"], methods: ["GET", "HEAD", "POST", "DELETE"], allowLocal: false };
  raw.actors[0].session = session;
  delete raw.actors[0].tokenEnv;
  const store = new RunStore(raw as RunConfig); stores.push(store);
  store.event("synthetic_offline_session_fixture", { noTargetOrModelUsed: true });
  const calls: SessionTransportRequest[] = [], transitions: SessionSnapshot[] = [];
  let now = 1700000000000;
  const binding: SessionBinding = { actorId: "owner", userId: "owned-owner", tenantId: "tenant-a", role: "member", runId: store.id, generation: store.generation, key: store.key, targetOrigin: "https://fixture.invalid" };
  const transport = async (request: SessionTransportRequest): Promise<SessionTransportResponse> => {
    calls.push(request);
    const reply = await options.replies?.(request, calls.length) ?? (request.operation === "logout" ? { status: 204, error: null } : response());
    const id = newId("http"), phase = newId("session_" + request.operation), dir = directory(join(store.dir, "evidence", id));
    const redacted = JSON.stringify({ sessionResponseRedacted: true });
    const file = join(dir, "response.body.bin"); writeExclusive(file, redacted);
    writeExclusive(join(dir, "response.headers.json"), JSON.stringify({ status: reply.status ?? null, rawHeaders: [] }));
    const receipt: Receipt = { id, runId: store.id, role: "validator", phase,
      startedAt: new Date().toISOString(), finishedAt: new Date().toISOString(), request: request.request,
      actor: { id: "owner", generation: store.generation, credentialTag: createHmac("sha256", store.key).update(canonical(request.headers)).digest("hex") }, url: new URL(request.request.path, binding.targetOrigin).href,
      status: reply.status ?? null, responseHeaders: {}, bodyPath: relative(store.dir, file),
      bodySha256: sha256(redacted), body: redacted, error: reply.error ?? null, representation: "node-http-body-not-packet-capture",
      redaction: { kind: "session-lifecycle", rawBodyStored: false, operation: request.operation } };
    // The adapter persists only a sentinel and canonical redacted request;
    // request.wireBody/private headers and reply.json/setCookies stay in memory.
    store.event("target_dispatch_admitted", { id, role: "validator", phase, target: request.request.target, actor: request.request.actor, method: request.request.method, url: receipt.url });
    store.receipt(receipt, {});
    return { ...reply, receiptId: id, status: reply.status ?? null, error: reply.error ?? null };
  };
  const manager = new ActorSession(session, binding, transport, { env: { HARNESS_ACTOR_OWNER_USERNAME: PRIVATE_USERNAME, HARNESS_ACTOR_OWNER_PASSWORD: PRIVATE_PASSWORD }, now: () => now,
    onTransition: snapshot => {
      store.set("session:owner", JSON.stringify(snapshot)); store.event("session_transition", snapshot); transitions.push(snapshot); options.onTransition?.(snapshot);
    } });
  return { store, manager, calls, transitions, binding, transport, advance: (milliseconds: number) => { now += milliseconds; }, now: () => now };
}
function allFiles(path: string): string {
  return readdirSync(path, { withFileTypes: true }).map(entry => entry.isDirectory() ? allFiles(join(path, entry.name)) : readFileSync(join(path, entry.name)).toString("utf8")).join("\n");
}

test("session config is scoped, bounded, JSON-only and requires dedicated null-placeholder env inputs", () => {
  const source = specification() as any;
  const parsed = parseSession(source, { actorId: "owner", targets: [{ id: "owned-api", origin: "https://fixture.invalid", pathPrefixes: ["/auth"], methods: ["POST"] }] });
  expect(parsed.login.bodyEnv?.["/password"]).toBe("HARNESS_ACTOR_OWNER_PASSWORD");
  expect(parsed.login.body?.password).toBe(null);
  for (const mutate of [
    (value: any) => { value.login.method = "GET"; }, (value: any) => { value.login.path = "//outside.invalid/login"; },
    (value: any) => { value.login.bodyEnv["/password"] = "OPENAI_API_KEY"; }, (value: any) => { value.login.body.password = "literal-instead-of-placeholder"; },
    (value: any) => { value.login.bodyEnv["/constructor/prototype"] = "HARNESS_ACTOR_BAD"; },
    (value: any) => { value.maxLifecycleRequests = 1000; }, (value: any) => { value.refreshSkewSeconds = 60; },
  ]) {
    const value = structuredClone(source); mutate(value); expect(() => parseSession(value)).toThrow();
  }
  expect(() => parseSession(source, { targets: [{ id: "owned-api", origin: "https://fixture.invalid", pathPrefixes: ["/objects"], methods: ["GET"] }] })).toThrow();
  expect(() => parseSession(source, { targets: [{ id: "owned-api", origin: "http://public.invalid", pathPrefixes: ["/"], methods: ["POST"], allowLocal: false }] })).toThrow();
});

test("private login wire material never enters canonical receipts, transition records or serialization", async () => {
  const { manager, calls, transitions, store } = fixture();
  const snapshot = await manager.ensure();
  expect(snapshot.state).toBe("active");
  expect(calls[0].wireBody).toEqual({ username: PRIVATE_USERNAME, password: PRIVATE_PASSWORD });
  expect(calls[0].request.body).toEqual({ username: "[redacted-session-input]", password: "[redacted-session-input]" });
  expect(calls[0].responseEvidencePolicy).toBe("entire-lifecycle-body-redacted");
  expect(manager.credentials("owned-api", "/objects/a").headers.Authorization).toBe("Bearer " + ACCESS_ONE);
  expect(transitions.map(value => value.state)).toEqual(["authenticating", "active"]);
  store.finish();
  expect(verifyRun(store.id).recordsSealVerified).toBe(true);
  const persisted = allFiles(store.dir) + JSON.stringify(manager) + JSON.stringify(transitions);
  for (const secret of [PRIVATE_USERNAME, PRIVATE_PASSWORD, ACCESS_ONE, REFRESH_ONE]) expect(persisted).not.toContain(secret);
});

test("concurrent ensure calls coalesce into exactly one lifecycle dispatch", async () => {
  const gate = Promise.withResolvers<Partial<SessionTransportResponse>>();
  const { manager, calls } = fixture(undefined, { replies: () => gate.promise });
  const first = manager.ensure(), second = manager.ensure(), third = manager.ensure();
  expect(calls).toHaveLength(1); gate.resolve(response());
  const snapshots = await Promise.all([first, second, third]);
  expect(snapshots.every(value => value.state === "active" && value.lifecycleAttempts === 1)).toBe(true);
  expect(calls).toHaveLength(1);
});

test("expiry refresh rotates opaque credentials while preserving actor/run binding and private refresh inputs", async () => {
  const { manager, calls, advance } = fixture(undefined, { replies: request => request.operation === "refresh" ? response(ACCESS_TWO, REFRESH_TWO) : response() });
  await manager.ensure(); const first = manager.credentials("owned-api", "/objects/a");
  advance(16000); await manager.ensure(); const second = manager.credentials("owned-api", "/objects/a");
  expect(calls.map(call => call.operation)).toEqual(["login", "refresh"]);
  expect(calls[1].wireBody).toEqual({ refresh_token: REFRESH_ONE });
  expect(calls[1].request.body).toEqual({ refresh_token: "[redacted-session-refresh-token]" });
  expect(second.headers.Authorization).toBe("Bearer " + ACCESS_TWO);
  expect(second.tag).not.toBe(first.tag); expect(second.credentialGeneration).toBe(2);
  expect(() => manager.credentials("another-target", "/objects/a")).toThrow(SessionError);
  for (const secret of [ACCESS_ONE, ACCESS_TWO, REFRESH_ONE, REFRESH_TWO]) expect(manager.redact("echo:" + secret)).not.toContain(secret);
  expect(manager.redactHeaders({ "set-cookie": "sid=" + ACCESS_TWO, "x-debug": ACCESS_ONE })).toEqual({ "set-cookie": "[redacted-session-secret]", "x-debug": "[redacted-session-secret]" });
});

test("ambiguous refresh clears credentials, redacts raw failure and is never automatically retried", async () => {
  const { manager, calls, advance } = fixture(undefined, { replies: request => {
    if (request.operation === "refresh") throw new Error("Synthetic raw transport echo " + ACCESS_ONE + " " + PRIVATE_PASSWORD);
    return response();
  } });
  await manager.ensure(); advance(16000);
  let message = "";
  try { await manager.ensure(); } catch (error) { message = String(error); }
  expect(message).not.toContain(ACCESS_ONE); expect(message).not.toContain(PRIVATE_PASSWORD);
  expect(manager.snapshot().state).toBe("blocked"); expect(manager.snapshot().credentialPresent).toBe(false);
  await expect(manager.ensure()).rejects.toThrow("reconcile"); await expect(manager.login()).rejects.toThrow("reconcile");
  expect(calls).toHaveLength(2);
});

test("JSON-escaped issued credentials are masked while unrelated response bytes remain exact", async () => {
  const { manager } = fixture(); await manager.ensure();
  const encoded = ACCESS_ONE.split("").map(char => "\\u" + char.charCodeAt(0).toString(16).padStart(4, "0")).join("");
  const redacted = manager.redact('{"echo":"' + encoded + '","public_id":"owned-owner"}');
  expect(JSON.parse(redacted)).toEqual({ echo: "[redacted-session-secret]", public_id: "owned-owner" });
  const plain = '{\n  "id": "owned-owner", "array": [1, 2]\n}\n';
  expect(manager.redact(plain)).toBe(plain);
  expect(JSON.parse(manager.redact(JSON.stringify(new Array(50001).fill("untrusted"))))).toMatchObject({ sessionResponseRedacted: true, reason: "bounded-secret-redaction" });
  const password = PRIVATE_PASSWORD.split("").map(char => "\\u" + char.charCodeAt(0).toString(16).padStart(4, "0")).join("");
  expect(JSON.parse(manager.redact('{"echo":"' + password + '"}')).echo).toBe("[redacted-session-secret]");
  const names = manager.redactHeaders({ [ACCESS_ONE.toUpperCase()]: "not-secret", [PRIVATE_PASSWORD]: "also-public", "x-public": "safe" });
  expect(Object.keys(names)).toEqual(["x-redacted-session-header-0", "x-redacted-session-header-1", "x-public"]);
});

test("numeric and boolean JSON echoes cannot reconstruct tracked opaque credentials", async () => {
  const { manager } = fixture(undefined, { replies: () => response("12345", "true") }); await manager.ensure();
  expect(JSON.parse(manager.redact('{"number":12345,"boolean":true,"string":"12345","array":[true]}')))
    .toEqual({ number: "[redacted-session-secret]", boolean: "[redacted-session-secret]", string: "[redacted-session-secret]", array: ["[redacted-session-secret]"] });
});

test("already-public declared identity labels are not erased from fresh identity evidence", async () => {
  const first = fixture();
  const manager = new ActorSession(parseSession(specification()), first.binding, first.transport, { now: first.now,
    env: { HARNESS_ACTOR_OWNER_USERNAME: first.binding.userId, HARNESS_ACTOR_OWNER_PASSWORD: PRIVATE_PASSWORD } });
  await manager.ensure();
  expect(manager.redact(JSON.stringify({ id: first.binding.userId, tenant: first.binding.tenantId, role: first.binding.role })))
    .toBe(JSON.stringify({ id: first.binding.userId, tenant: first.binding.tenantId, role: first.binding.role }));
  expect(manager.redact(PRIVATE_PASSWORD)).toBe("[redacted-session-secret]");
});

test("transition recording failure stops dispatch before any private wire material leaves the manager", async () => {
  const { manager, calls } = fixture(undefined, { onTransition: () => { throw new Error("Synthetic disk failure"); } });
  await expect(manager.ensure()).rejects.toThrow("recorded"); expect(calls).toHaveLength(0);
  expect(manager.snapshot().state).toBe("blocked");
});

test("successful logout clears every credential and ensure does not silently log back in", async () => {
  const { manager, calls } = fixture();
  await manager.ensure(); const snapshot = await manager.logout();
  expect(snapshot.state).toBe("logged-out"); expect(snapshot.serverLogoutAcknowledged).toBe(true); expect(snapshot.credentialPresent).toBe(false);
  expect(snapshot.logoutProofBasis).toBe("configured-endpoint-acknowledgement-not-revocation");
  expect(() => manager.credentials("owned-api", "/objects/a")).toThrow();
  await expect(manager.ensure()).rejects.toThrow("logged out"); expect(calls).toHaveLength(2);
  await manager.login(); expect(calls.map(call => call.operation)).toEqual(["login", "logout", "login"]);
});

test("lifecycle attempt cap remains enforced without dispatching beyond the configured budget", async () => {
  const source = specification() as any; source.maxLifecycleRequests = 1;
  const { manager, calls, advance } = fixture(parseSession(source));
  await manager.ensure(); advance(16000); await expect(manager.ensure()).rejects.toThrow("budget");
  expect(calls).toHaveLength(1); expect(manager.snapshot().requiresReconciliation).toBe(true);
});

test("safe resume restores no credentials and performs fresh login on the higher generation", async () => {
  const first = fixture(); await first.manager.ensure(); const previous = first.manager.snapshot();
  const second = new ActorSession(parseSession(specification()), { ...first.binding, generation: 2 }, first.transport, {
    previous, now: first.now, env: { HARNESS_ACTOR_OWNER_USERNAME: PRIVATE_USERNAME, HARNESS_ACTOR_OWNER_PASSWORD: PRIVATE_PASSWORD },
  });
  expect(second.snapshot().state).toBe("empty"); expect(second.snapshot().credentialPresent).toBe(false);
  await second.ensure();
  expect(first.calls).toHaveLength(2); expect(second.snapshot().lifecycleAttempts).toBe(2);
  expect(second.credentials("owned-api", "/objects/a").tag).not.toBe(first.manager.credentials("owned-api", "/objects/a").tag);
});

test("resume cannot replay an inflight or blocked prior operation and cannot reset its attempt cap", async () => {
  const first = fixture(); await first.manager.ensure(); const safe = first.manager.snapshot();
  for (const state of ["authenticating", "refreshing", "logging-out", "blocked"] as const) {
    const previous: SessionSnapshot = { ...safe, state, operationInFlight: state !== "blocked", requiresReconciliation: state === "blocked" };
    const next = new ActorSession(parseSession(specification()), { ...first.binding, generation: 2 }, first.transport, { previous, now: first.now });
    await expect(next.ensure()).rejects.toThrow("reconcile");
  }
  expect(first.calls).toHaveLength(1);
  const limited = specification() as any; limited.maxLifecycleRequests = 1;
  const next = new ActorSession(parseSession(limited), { ...first.binding, generation: 2 }, first.transport, { previous: safe, now: first.now,
    env: { HARNESS_ACTOR_OWNER_USERNAME: PRIVATE_USERNAME, HARNESS_ACTOR_OWNER_PASSWORD: PRIVATE_PASSWORD } });
  await expect(next.ensure()).rejects.toThrow("budget"); expect(first.calls).toHaveLength(1);
});

test("opaque bearer response and expiry validation fail closed without forwarding response data", async () => {
  for (const invalid of [response("bad\r\nAuthorization: injected"), response(ACCESS_ONE, REFRESH_ONE, 0), { status: 302, error: null, json: { access_token: ACCESS_ONE } }]) {
    const { manager } = fixture(undefined, { replies: () => invalid });
    await expect(manager.ensure()).rejects.toThrow(SessionError);
    expect(manager.snapshot().credentialPresent).toBe(false);
  }
});

test("cookie sessions are isolated by allowed name, target and configured path", async () => {
  const source = cookieSpecification("/app");
  const { manager } = fixture(source, { replies: () => ({ status: 200, error: null, json: null,
    setCookies: ["analytics=ignored; Path=/", "sid=" + COOKIE_ONE + "; Path=/app; Secure; HttpOnly; Max-Age=30"] }) });
  await manager.ensure();
  expect(manager.credentials("owned-api", "/app/object").headers.Cookie).toBe("sid=" + COOKIE_ONE);
  expect(manager.snapshot().cookies[0]).toMatchObject({ name: "sid", path: "/app", hostOnly: true, secure: true, httpOnly: true, sameSite: "unspecified" });
  expect(manager.snapshot().cookies[0]).not.toHaveProperty("value");
  expect(() => manager.credentials("owned-api", "/application/object")).toThrow("outside");
  expect(() => manager.credentials("other-api", "/app/object")).toThrow("another target");
  expect(JSON.stringify(manager)).not.toContain(COOKIE_ONE);
});

test("cookie rotation replaces the active credential, logout removes it and old secrets stay redacted", async () => {
  const { manager, calls, advance } = fixture(cookieSpecification(), { replies: request => request.operation === "logout" ? { status: 204, error: null, setCookies: ["sid=old-stale-cookie; Path=/"] } : {
    status: 200, error: null, json: null, setCookies: ["sid=" + (request.operation === "refresh" ? COOKIE_TWO : COOKIE_ONE) + "; Path=/; Max-Age=20; Secure"] } });
  await manager.ensure(); const first = manager.credentials("owned-api", "/objects/a"); advance(16000); await manager.ensure();
  const second = manager.credentials("owned-api", "/objects/a"); expect(second.headers.Cookie).toBe("sid=" + COOKIE_TWO); expect(second.tag).not.toBe(first.tag);
  expect(calls[1].headers.Cookie).toBe("sid=" + COOKIE_ONE);
  await manager.logout(); expect(manager.snapshot().credentialPresent).toBe(false);
  expect(manager.redact(COOKIE_ONE + COOKIE_TWO)).toBe("[redacted-session-secret][redacted-session-secret]");
});

test("deletion, domain, wrong-path or immediately expired cookies cannot retain a stale session", async () => {
  for (const header of ["sid=; Path=/; Max-Age=0", "sid=" + COOKIE_TWO + "; Domain=fixture.invalid; Path=/", "sid=" + COOKIE_TWO + "; Path=/other", "sid=" + COOKIE_TWO + "; Path=/; Max-Age=1"]) {
    const { manager } = fixture(cookieSpecification(), { replies: request => ({ status: 200, error: null, json: null,
      setCookies: [request.operation === "login" ? "sid=" + COOKIE_ONE + "; Path=/; Max-Age=30" : header] }) });
    await manager.ensure(); await expect(manager.refresh()).rejects.toThrow(SessionError);
    expect(manager.snapshot().credentialPresent).toBe(false);
  }
});

test("refresh without Set-Cookie cannot extend the stored cookie's original expiry", async () => {
  const { manager, advance } = fixture(cookieSpecification(), { replies: request => ({ status: 200, error: null, json: null,
    setCookies: request.operation === "login" ? ["sid=" + COOKIE_ONE + "; Path=/; Max-Age=30"] : [] }) });
  await manager.ensure(); const original = manager.snapshot().expiresAt;
  advance(10000); await manager.refresh(); expect(manager.snapshot().expiresAt).toBe(original);
  advance(16000); await expect(manager.ensure()).rejects.toThrow(SessionError);
  expect(manager.snapshot().credentialPresent).toBe(false);
});

test("manager identity/run/key binding and malformed JSON cannot be spoofed or execute getters", () => {
  const base = fixture();
  expect(() => new ActorSession(parseSession(specification()), { ...base.binding, generation: 0 }, base.transport)).toThrow();
  expect(() => new ActorSession(parseSession(specification()), { ...base.binding, targetOrigin: "http://public.invalid" }, base.transport)).toThrow();
  expect(() => new ActorSession(parseSession(specification()), { ...base.binding, key: new Uint8Array(2) }, base.transport)).toThrow();
  let getterCalls = 0; const source = specification() as any;
  Object.defineProperty(source.login.body, "password", { enumerable: true, get: () => { getterCalls++; return PRIVATE_PASSWORD; } });
  expect(() => parseSession(source)).toThrow(); expect(getterCalls).toBe(0);
});

test("pre-dispatch failure after logout clears serverLogoutAcknowledged and preserves session evidence integrity", async () => {
  const source = specification() as Record<string, unknown>;
  source.maxLifecycleRequests = 2;
  const { manager, store } = fixture(parseSession(source));
  await manager.ensure();
  const loggedOut = await manager.logout();
  expect(loggedOut.serverLogoutAcknowledged).toBe(true);
  await expect(manager.login()).rejects.toThrow("budget");
  const blocked = manager.snapshot();
  expect(blocked.state).toBe("blocked");
  expect(blocked.serverLogoutAcknowledged).toBe(false);
  expect(blocked.lastOperation).toBe("login");
  expect(blocked.lastReceiptId).toBeNull();
  store.finish("partial");
  expect(verifyRun(store.id).recordsSealVerified).toBe(true);
});

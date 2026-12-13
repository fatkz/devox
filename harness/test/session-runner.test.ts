import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { readdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { HttpBroker, type ResponseData } from "../src/broker";
import { checkSessions } from "../src/session-runner";
import { newId, readProject, ROOT, STATE } from "../src/paths";
import type { RunConfig } from "../src/types";

// Real HttpBroker authorization/pinning/admission/quota/redaction/identity and
// session manager; its physical transport is a labelled in-memory fixture.
// No sockets, DNS lookup, model, server or provider are used.
const dirs = new Set<string>(), programs = new Set<string>(), saved = new Map<string, string | undefined>();
afterEach(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true }); dirs.clear();
  try {
    const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true });
    try { for (const id of programs) { db.query("DELETE FROM dispatches WHERE program=?").run(id); db.query("DELETE FROM policies WHERE program=?").run(id); } }
    finally { db.close(); }
  } catch {}
  programs.clear();
  for (const [key, value] of saved) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } saved.clear();
});
function put(key: string, value: string): void { if (!saved.has(key)) saved.set(key, process.env[key]); process.env[key] = value; }
function config(cookie = false): RunConfig {
  const raw = JSON.parse(readProject("harness/examples/session-owned-api.json"));
  raw.programId = newId("session_runner_fixture"); programs.add(raw.programId);
  raw.targets[0] = { ...raw.targets[0], origin: "http://127.0.0.1:9", pathPrefixes: ["/"], methods: ["GET", "HEAD", "POST"], allowLocal: true };
  raw.rate = { globalRps: 1000, perHostRps: 1000 }; raw.maxRequests = 100;
  raw.profile = "skill-rag"; raw.skillIds = ["NOT-LOADED-BY-SESSION-CHECK"]; raw.model = { id: "never-called", baseUrl: "https://never-called.invalid/v1" };
  raw.targetState = { schemaVersion: 999, shouldNotExecute: true }; raw.labReset = { shouldNotExecute: true }; raw.apiSpec = "/outside/not-loaded.json";
  for (const actor of raw.actors) {
    put("HARNESS_ACTOR_" + actor.id.toUpperCase() + "_USERNAME", actor.userId);
    put("HARNESS_ACTOR_" + actor.id.toUpperCase() + "_PASSWORD", "synthetic-private-password-" + actor.id);
    if (cookie) {
      actor.session.mode = "cookie"; delete actor.session.accessTokenPointer; delete actor.session.refreshTokenPointer; delete actor.session.refresh.refreshTokenBodyPointer;
      actor.session.refresh.body = {}; actor.session.cookieNames = ["sid"]; actor.session.cookiePath = "/";
    }
  }
  return raw as RunConfig;
}
function allFiles(path: string): string {
  return readdirSync(path, { withFileTypes: true }).map(entry => entry.isDirectory() ? allFiles(join(path, entry.name)) : readFileSync(join(path, entry.name)).toString("utf8")).join("\n");
}
function protocol(input: RunConfig, options: { keepAfterLogout?: boolean; denialNotJson?: boolean; wrongIdentity?: boolean } = {}) {
  const calls: { actorId: string | null; path: string; method: string }[] = [];
  const tokens = new Map<string, string>(), refresh = new Map<string, string>(), current = new Map<string, string>();
  const secrets = new Set(input.actors.map(actor => "synthetic-private-password-" + actor.id));
  let count = 0;
  const response = (status: number, body: unknown, rawHeaders: string[] = []): ResponseData => ({ status, headers: { "content-type": "application/json", ...Object.fromEntries(rawHeaders.reduce<[string, string][]>((list, _, index) => {
    if (index % 2 === 0) list.push([rawHeaders[index].toLowerCase(), rawHeaders[index + 1]]); return list;
  }, [])) }, rawHeaders, body: Buffer.from(typeof body === "string" ? body : JSON.stringify(body)) });
  const issue = (actorId: string, cookie: boolean): ResponseData => {
    const old = current.get(actorId); if (old) tokens.delete(old);
    const access = "synthetic-session-access-" + actorId + "-" + (++count), renewal = "synthetic-session-refresh-" + actorId + "-" + count;
    tokens.set(access, actorId); refresh.set(renewal, actorId); current.set(actorId, access); secrets.add(access); secrets.add(renewal);
    return response(200, { access_token: access, refresh_token: renewal, expires_in: 300 }, cookie ? ["set-cookie", "sid=" + access + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=300"] : ["x-" + access.toUpperCase(), renewal]);
  };
  const factory = (normalized: RunConfig, store: any) => new HttpBroker(normalized, store, { transport: async (url, addresses, method, headers, wireBody) => {
    if (addresses.some(address => address.address !== "127.0.0.1")) throw new Error("Fixture received a non-loopback pinned address");
    const body = wireBody ? JSON.parse(wireBody) : {};
    const token = headers.Authorization?.replace(/^Bearer /, "") ?? headers.Cookie?.split("sid=")[1]?.split(";")[0];
    let actorId = token ? tokens.get(token) ?? null : null;
    if (url.pathname === "/auth/login") {
      const actor = input.actors.find(actor => actor.userId === body.username);
      calls.push({ actorId: actor?.id ?? null, path: url.pathname, method });
      if (!actor || body.password !== "synthetic-private-password-" + actor.id) return response(401, { error: "unauthenticated" });
      return issue(actor.id, actor.session!.mode === "cookie");
    }
    if (url.pathname === "/auth/refresh") {
      actorId = actorId ?? refresh.get(body.refresh_token) ?? null; calls.push({ actorId, path: url.pathname, method });
      if (!actorId) return response(401, { error: "invalid refresh" });
      const actor = input.actors.find(actor => actor.id === actorId)!; return issue(actor.id, actor.session!.mode === "cookie");
    }
    if (url.pathname === "/auth/logout") {
      calls.push({ actorId, path: url.pathname, method }); if (token && !options.keepAfterLogout) tokens.delete(token);
      return response(204, "");
    }
    calls.push({ actorId, path: url.pathname, method });
    if (!actorId) return options.denialNotJson ? response(401, "not-json") : response(401, { error: "unauthenticated" });
    const actor = input.actors.find(actor => actor.id === actorId)!;
    return response(200, { id: options.wrongIdentity ? "another-owner" : actor.userId, tenant: actor.tenantId, role: actor.role,
      passwordEcho: "synthetic-private-password-" + actor.id, tokenEcho: token }, ["x-" + token!.toUpperCase(), "synthetic-private-password-" + actor.id]);
  } });
  return { factory, calls, secrets };
}
async function checked(input: RunConfig, driver: ReturnType<typeof protocol>, actors?: string[]) {
  const result = await checkSessions(input, { actorIds: actors, brokerFactory: driver.factory }) as any;
  dirs.add(join(ROOT, "harness/runs", result.runId)); return result;
}

test("real broker session protocol runs separately with no model/cases/state/reset/API-spec execution", async () => {
  const input = config(), driver = protocol(input), result = await checked(input, driver);
  expect(result.status).toBe("completed"); expect(result.mode).toBe("session-validation"); expect(result.executionSource).toBe("host-injected-broker-factory");
  expect(result.actors.every((actor: any) => actor.outcome === "passed")).toBe(true);
  expect(result.report.modelAttempts).toHaveLength(0); expect(result.report.cases).toHaveLength(0);
  const stored = JSON.parse(readFileSync(join(ROOT, "harness/runs", result.runId, "config.private.json"), "utf8"));
  expect(stored.profile).toBe("baseline"); expect(stored.skillIds).toEqual([]); expect(stored.cases).toEqual([]);
  for (const field of ["model", "targetState", "labReset", "apiSpec"]) expect(Object.hasOwn(stored, field)).toBe(false);
  expect(result.report.mode).toBe("session-validation"); expect(result.report.eventSealVerified).toBe(true); expect(result.report.recordsSealVerified).toBe(true);
  const persisted = allFiles(join(ROOT, "harness/runs", result.runId)) + JSON.stringify(result);
  for (const secret of driver.secrets) expect(persisted).not.toContain(secret);
  expect(driver.calls).toHaveLength(16); expect(result.minimumTargetRequests).toBe(16);
});

test("cookie lifecycle and old-cookie denial use the same guarded injected broker transport", async () => {
  const input = config(true), driver = protocol(input), result = await checked(input, driver, ["owner"]);
  expect(result.status).toBe("completed"); expect(result.actors[0].logout.outcome).toBe("denial-observed-without-declared-identity");
  expect(result.actors[0].logout.endpointAcknowledged).toBe(true); expect(driver.calls).toHaveLength(8);
  const persisted = allFiles(join(ROOT, "harness/runs", result.runId));
  for (const secret of driver.secrets) expect(persisted).not.toContain(secret);
});

test("selecting one configured session actor never initializes another account", async () => {
  const input = config(), driver = protocol(input), result = await checked(input, driver, ["other"]);
  expect(result.selectedActorIds).toEqual(["other"]); expect(result.actors).toHaveLength(1);
  expect(driver.calls.every(call => call.actorId === "other" || call.actorId === null)).toBe(true);
  expect(result.report.sessions.sessions.find((value: any) => value.actorId === "owner").snapshot).toBe(null);
});

test("logout acknowledgement with still-readable old identity fails the protocol rather than accepting a vulnerability", async () => {
  const input = config(), driver = protocol(input, { keepAfterLogout: true }), result = await checked(input, driver, ["owner"]);
  expect(result.status).toBe("failed"); expect(result.actors[0].outcome).toBe("failed"); expect(result.actors[0].logout.outcome).toBe("identity-still-readable");
  expect(result.report.accepted).toHaveLength(0); expect(result.scope).toContain("not universal revocation");
});

test("a non-JSON logout denial is explicitly inconclusive rather than proof of revocation", async () => {
  const input = config(), driver = protocol(input, { denialNotJson: true }), result = await checked(input, driver, ["owner"]);
  expect(result.status).toBe("partial"); expect(result.actors[0].outcome).toBe("inconclusive"); expect(result.actors[0].logout.outcome).toBe("inconclusive");
});

test("identity mismatch stops that actor before refresh/logout without model or application probes", async () => {
  const input = config(), driver = protocol(input, { wrongIdentity: true }), result = await checked(input, driver, ["owner"]);
  expect(result.status).toBe("failed"); expect(result.actors[0].issue.stage).toBe("login-identity");
  expect(driver.calls.map(call => call.path)).toEqual(["/auth/login", "/whoami"]);
  expect(result.report.accepted).toHaveLength(0);
});

test("no session actors, invalid selectors and insufficient quota fail before broker creation", async () => {
  const input = config(); let called = 0;
  const factory = () => { called++; throw new Error("should never initialize"); };
  const noSessions = structuredClone(input); for (const actor of noSessions.actors) { delete actor.session; actor.tokenEnv = "HARNESS_ACTOR_UNUSED"; }
  await expect(checkSessions(noSessions, { brokerFactory: factory })).rejects.toThrow();
  for (const actorIds of [["missing"], ["owner", "owner"], []]) await expect(checkSessions(input, { actorIds, brokerFactory: factory })).rejects.toThrow();
  await expect(checkSessions({ ...input, maxRequests: 7 }, { actorIds: ["owner"], brokerFactory: factory })).rejects.toThrow("quota");
  expect(called).toBe(0);
});

test("host factory errors are sealed without copying secret error messages", async () => {
  const input = config(), secret = "synthetic-private-password-owner";
  const result = await checkSessions(input, { actorIds: ["owner"], brokerFactory: () => { throw new Error("synthetic startup " + secret); } }) as any;
  dirs.add(join(ROOT, "harness/runs", result.runId));
  expect(result.status).toBe("failed"); expect(result.report.mode).toBe("session-validation");
  expect(allFiles(join(ROOT, "harness/runs", result.runId)) + JSON.stringify(result)).not.toContain(secret);
});

import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { readFileSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { HttpBroker, type ResponseData } from "../src/broker";
import { parseConfig } from "../src/config";
import { newId, readProject, STATE } from "../src/paths";
import { verifyRun } from "../src/report";
import { RunStore } from "../src/store";
import type { RunConfig } from "../src/types";

// Actual broker/session/store/receipt pipeline with a labelled injected
// physical transport. No socket, DNS, model or provider request is made.
const PASSWORD = "private-password-transport-only-12345";
const ACCESS = "private-access-transport-only-12345";
const REFRESH = "private-refresh-transport-only-12345";
const COOKIE = "private-cookie-transport-only-12345";
const LEGACY = "private-legacy-transport-only-12345";
const SECOND = "private-second-actor-access-transport-only-12345";
const envBefore = new Map<string, string | undefined>();
const stores: RunStore[] = [], brokers: HttpBroker[] = [];
function env(key: string, value: string): void { if (!envBefore.has(key)) envBefore.set(key, process.env[key]); process.env[key] = value; }
afterEach(() => {
  for (const broker of brokers.splice(0)) broker.close();
  for (const store of stores.splice(0)) {
    const id = store.config.programId; store.close(); rmSync(store.dir, { recursive: true, force: true });
    const db = new Database(join(STATE, "traffic.sqlite"), { readwrite: true, create: false });
    try { db.query("DELETE FROM dispatches WHERE program=?").run(id); db.query("DELETE FROM policies WHERE program=?").run(id); } finally { db.close(); }
  }
  for (const [key, value] of envBefore) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } envBefore.clear();
});
function configure(mode: "legacy" | "bearer" | "cookie", multiple = false): RunConfig {
  const raw = JSON.parse(readProject(mode === "legacy" ? "harness/examples/owned-api.json" : "harness/examples/session-owned-api.json"));
  raw.programId = newId("broker_errors"); raw.model = undefined; raw.cases = []; raw.rate = { globalRps: 1000, perHostRps: 1000 };
  raw.targets[0].origin = "http://127.0.0.1:9"; if (!multiple) raw.actors = [raw.actors[0]];
  if (mode === "legacy") env(raw.actors[0].tokenEnv, LEGACY);
  else for (const actor of raw.actors) {
    env(`HARNESS_ACTOR_${actor.id.toUpperCase()}_USERNAME`, actor.userId);
    env(`HARNESS_ACTOR_${actor.id.toUpperCase()}_PASSWORD`, PASSWORD);
    if (mode === "cookie") { actor.session.mode = "cookie"; delete actor.session.accessTokenPointer; actor.session.cookieNames = ["sid"]; actor.session.cookiePath = "/"; }
  }
  return parseConfig(raw);
}
function response(value: unknown, cookies: string[] = []): ResponseData {
  return { status: 200, headers: { "content-type": "application/json", ...(cookies.length ? { "set-cookie": cookies.join(", ") } : {}) },
    rawHeaders: ["Content-Type", "application/json", ...cookies.flatMap(value => ["Set-Cookie", value])], body: Buffer.from(JSON.stringify(value)) };
}
function create(config: RunConfig, transport: NonNullable<ConstructorParameters<typeof HttpBroker>[2]>["transport"]) {
  const store = new RunStore(config); stores.push(store); store.event("synthetic_broker_error_redaction", { noHttpOrModelUsed: true });
  const broker = new HttpBroker(config, store, { transport }); brokers.push(broker); return { store, broker };
}
function artifactScan(store: RunStore, secrets: string[]): void {
  const files: string[] = [];
  const visit = (dir: string): void => { for (const entry of readdirSync(dir, { withFileTypes: true })) { const file = join(dir, entry.name); if (entry.isDirectory()) visit(file); else if (entry.isFile()) files.push(file); } };
  visit(store.dir);
  for (const file of files) {
    const bytes = readFileSync(file);
    for (const secret of secrets) expect(bytes.includes(Buffer.from(secret))).toBe(false);
  }
}

test("legacy transport error credential echoes are masked before receipt, event, SQLite and artifact persistence", async () => {
  const { store, broker } = create(configure("legacy"), async (_url, _addresses, _method, headers) => { throw new Error("Synthetic transport echoed " + headers.Authorization); });
  await expect(broker.request({ target: "owned-api", actor: "owner", path: "/objects/a", method: "GET" }, "researcher", newId("discovery"))).rejects.toThrow("Fresh identity");
  const payload = JSON.parse((store.db.query("SELECT payload FROM receipts").get() as { payload: string }).payload);
  expect(payload.error).not.toContain(LEGACY); expect(payload.error).toContain("redacted-session-secret");
  store.finish("failed"); expect(verifyRun(store.id).recordsSealVerified).toBe(true); artifactScan(store, [LEGACY]);
});
test("lifecycle transport errors suppress private wire inputs and newly issued unknown material entirely", async () => {
  const unknown = "newly-issued-but-never-installed-private-material";
  const { store, broker } = create(configure("bearer"), async (_url, _addresses, _method, _headers, body) => { throw new Error(`Synthetic login error ${body} ${unknown}`); });
  await expect(broker.sessionOperation("owner", "login")).rejects.toThrow();
  const payload = JSON.parse((store.db.query("SELECT payload FROM receipts").get() as { payload: string }).payload);
  expect(payload.error).toBe("Session lifecycle request failed; private transport details suppressed");
  store.finish("failed"); verifyRun(store.id); artifactScan(store, [PASSWORD, unknown]);
});
test.each(["bearer", "cookie"] as const)("active %s probe error masks password, access/refresh/cookie material before model-facing receipt", async mode => {
  const { store, broker } = create(configure(mode), async (url, _addresses, _method, headers) => {
    if (url.pathname === "/auth/login") return response({ access_token: ACCESS, refresh_token: REFRESH, expires_in: 300 }, mode === "cookie" ? [`sid=${COOKIE}; Path=/; HttpOnly; Max-Age=300`] : []);
    if (url.pathname === "/whoami") return response({ id: "owned-owner", tenant: "tenant-a", role: "member" });
    throw new Error(`Synthetic protected probe error ${headers.Authorization ?? headers.Cookie} ${PASSWORD} ${REFRESH}`);
  });
  const receipt = await broker.request({ target: "owned-api", actor: "owner", path: "/objects/a", method: "GET" }, "researcher", newId("discovery"));
  expect(receipt.error).toContain("Synthetic protected probe error");
  for (const secret of [ACCESS, REFRESH, COOKIE, PASSWORD]) expect(receipt.error).not.toContain(secret);
  store.finish("failed"); verifyRun(store.id); artifactScan(store, [ACCESS, REFRESH, COOKIE, PASSWORD]);
});
test("all active actor managers contribute secrets to ordinary error redaction", async () => {
  const { store, broker } = create(configure("bearer", true), async (url, _addresses, _method, headers, body) => {
    if (url.pathname === "/auth/login") { const actor = JSON.parse(body!).username; return response({ access_token: actor === "owned-owner" ? ACCESS : SECOND, refresh_token: REFRESH, expires_in: 300 }); }
    if (url.pathname === "/whoami") return response({ id: "owned-owner", tenant: "tenant-a", role: "member" });
    throw new Error(`Synthetic other-manager echo ${SECOND} ${headers.Authorization}`);
  });
  await broker.sessionOperation("other", "login");
  const receipt = await broker.request({ target: "owned-api", actor: "owner", path: "/objects/a", method: "GET" }, "researcher", newId("discovery"));
  expect(receipt.error).not.toContain(SECOND); expect(receipt.error).not.toContain(ACCESS);
  store.finish("failed"); verifyRun(store.id); artifactScan(store, [ACCESS, SECOND, PASSWORD, REFRESH]);
});
test("identity mismatch events record comparisons rather than copying unexpected target identity values", async () => {
  const unexpected = "unexpected-target-user-private-marker";
  const { store, broker } = create(configure("legacy"), async () => response({ id: unexpected, tenant: "tenant-a", role: "member" }));
  await expect(broker.request({ target: "owned-api", actor: "owner", path: "/objects/a", method: "GET" }, "researcher", newId("discovery"))).rejects.toThrow("Observed account");
  const event = JSON.parse((store.db.query("SELECT data FROM events WHERE kind='actor_identity_mismatch'").get() as { data: string }).data);
  expect(event.matches).toEqual({ userId: false, tenantId: true, role: true });
  expect(Object.hasOwn(event, "observed")).toBe(false); expect(JSON.stringify(event)).not.toContain(unexpected);
  store.finish("failed"); verifyRun(store.id); artifactScan(store, [LEGACY]);
});

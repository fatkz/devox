import { afterEach, expect, test } from "bun:test";
import { readFileSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { Database } from "bun:sqlite";
import { HttpBroker } from "../src/broker";
import { executeResearch } from "../src/controller";
import { resolveModelEndpoint } from "../src/model-gateway";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { isolateProcess, newId, ROOT, STATE } from "../src/paths";
import { verifyRun } from "../src/report";
import { RunStore } from "../src/store";

// Transport callbacks replace socket dispatch only. Real controller, OMP SDK,
// session manager, broker, workflow, reset, checker and seals stay in the path.
const dirs = new Set<string>(), programs = new Set<string>();
const restorers: (() => void)[] = [];
afterEach(() => {
  for (const restore of restorers.splice(0)) restore();
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true }); dirs.clear();
  try {
    const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true });
    try { for (const program of programs) { db.query("DELETE FROM dispatches WHERE program=?").run(program); db.query("DELETE FROM policies WHERE program=?").run(program); } }
    finally { db.close(); }
  } catch { /* No broker may have been constructed in a callback-only test. */ }
  programs.clear();
});
function environment(values: Record<string, string>): void {
  const before = Object.fromEntries(Object.keys(values).map(key => [key, process.env[key]])); Object.assign(process.env, values);
  restorers.push(() => { for (const [key, value] of Object.entries(before)) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } });
}
function assertNoPersistedCredentials(dir: string, secrets: string[]): void {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isSymbolicLink()) throw new Error("Offline fixture refuses to follow a run artifact symlink");
    if (entry.isDirectory()) assertNoPersistedCredentials(path, secrets);
    else {
      const text = readFileSync(path).toString("utf8");
      for (let index = 0; index < secrets.length; index++) if (text.includes(secrets[index])) throw new Error(`Synthetic private credential ${index} leaked into ${entry.name}`);
    }
  }
}

test("offline callback fixture is bounded to numeric loopback and exact model protocol", async () => {
  const fixture = createOfflineSystemFixture("vulnerable");
  expect(fixture.config.targetState?.observations).toHaveLength(1);
  expect(fixture.config.labReset?.authorization).toBe("operator-owned-loopback-lab");
  expect(fixture.config.cases[0].workflow?.steps).toHaveLength(2);
  expect(fixture.config.actors.every(actor => actor.session && !actor.tokenEnv)).toBe(true);
  await expect(fixture.targetTransport(new URL("http://outside.invalid/objects"), [{ address: "127.0.0.1", family: 4 }], "GET", {}, undefined, 1)).rejects.toThrow("non-pinned");
  await expect(fixture.modelTransport("{}", { endpoint: resolveModelEndpoint("http://127.0.0.1:9/other"), credentials: { apiKey: "wrong", sourceEnv: undefined }, timeoutMs: 1, attemptId: "not-dispatched" })).rejects.toThrow("exact host");
  expect(fixture.statistics.networkCalls).toBe(0);
});

test.each([["vulnerable", 1], ["fixed", 0], ["public", 0]] as const)("actual controller/SDK/session/workflow/reset integration uses offline adapters (%s)", async (mode, accepted) => {
  isolateProcess();
  const fixture = createOfflineSystemFixture(mode); environment(fixture.env); programs.add(fixture.config.programId);
  const summary = await executeResearch(fixture.config, undefined, {
    onRunStarted: runId => { dirs.add(join(ROOT, "harness/runs", runId)); },
    brokerFactory: (config, store) => new HttpBroker(config, store, { transport: fixture.targetTransport }), modelTransport: fixture.modelTransport,
  });
  const report = verifyRun(String(summary.runId)) as any;
  if (summary.status !== "completed") throw new Error(`Offline ${mode} controller failed: ${String(summary.failure)}; ${JSON.stringify({ cases: report.cases, session: report.sessionEvidence?.unresolvedActors, resets: report.labReset })}`);
  expect(report.accepted).toHaveLength(accepted);
  expect(report.targetState.verified).toBe(true); expect(report.eventSealVerified).toBe(true); expect(report.recordsSealVerified).toBe(true);
  expect(fixture.statistics.modelCallbacks).toBe(3); expect(fixture.statistics.loginCalls).toBe(2); expect(fixture.statistics.resetCalls).toBe(2);
  expect(fixture.statistics.objectsCreated).toBe(1); expect(fixture.statistics.anonymousObjectReads).toBe(1); expect(fixture.statistics.unexpected).toHaveLength(0);
  expect(fixture.statistics.networkCalls).toBe(0);
  assertNoPersistedCredentials(join(ROOT, "harness/runs", String(summary.runId)), fixture.privateSecrets());
});

test("real broker lifecycle exercises refresh, logout and post-logout denial on offline target", async () => {
  const fixture = createOfflineSystemFixture("vulnerable"); environment(fixture.env); programs.add(fixture.config.programId);
  const config = { ...fixture.config, cases: [], labReset: undefined, targetState: undefined, model: undefined };
  const store = new RunStore(config); dirs.add(store.dir); store.set("mode", "offline-session-protocol-fixture");
  store.event("offline_system_fixture", { noNetworkOrModelUsed: true, kind: fixture.statistics.kind });
  const broker = new HttpBroker(config, store, { transport: fixture.targetTransport });
  try {
    expect((await broker.sessionOperation("owner", "login")).state).toBe("active");
    const phase = newId("offline_session_test");
    expect((await broker.request({ target: "offline-api", actor: "owner", path: "/meta", method: "GET" }, "validator", phase)).status).toBe(200);
    expect((await broker.sessionOperation("owner", "refresh")).credentialGeneration).toBe(2);
    expect((await broker.sessionOperation("owner", "logout")).state).toBe("logged-out");
    await expect(broker.request({ target: "offline-api", actor: "owner", path: "/meta", method: "GET" }, "validator", phase)).rejects.toThrow("logged out");
    expect(fixture.statistics.refreshCalls).toBe(1); expect(fixture.statistics.logoutCalls).toBe(1);
    store.finish(); expect(verifyRun(store.id).recordsSealVerified).toBe(true);
    assertNoPersistedCredentials(store.dir, fixture.privateSecrets());
  } finally { broker.close(); store.close(); }
});

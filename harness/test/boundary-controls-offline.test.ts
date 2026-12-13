import { afterEach, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { HttpBroker } from "../src/broker";
import { parseConfig } from "../src/config";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { RequestAdmission } from "../src/policy";
import { newId, ROOT, STATE, writeExclusive } from "../src/paths";
import { RunStore } from "../src/store";
import type { RunConfig, Validation } from "../src/types";

// Moved controls retain real SQLite, config and filesystem behavior.
// No listener, target/model callback or simulated HTTP success is substituted.
const runDirs = new Set<string>(), programIds = new Set<string>();
afterEach(() => {
  for (const path of runDirs) rmSync(path, { recursive: true, force: true }); runDirs.clear();
  const traffic = join(STATE, "traffic.sqlite");
  if (programIds.size && existsSync(traffic)) {
    const db = new Database(traffic, { create: false, readwrite: true });
    try {
      db.exec("PRAGMA busy_timeout=5000");
      const dispatch = db.query("DELETE FROM dispatches WHERE program=?"), policy = db.query("DELETE FROM policies WHERE program=?");
      for (const id of programIds) { dispatch.run(id); policy.run(id); }
    } finally { db.close(); }
  }
  programIds.clear();
});
function newStore(config: RunConfig): RunStore { const store = new RunStore(config); runDirs.add(store.dir); return store; }
function fixtureConfig(origin: string, overrides: Partial<RunConfig> = {}): RunConfig {
  const { model: _model, labReset: _reset, targetState: _state, ...base } = createOfflineSystemFixture("fixed").config;
  const programId = newId("pg"); programIds.add(programId);
  return { ...base, programId, profile: "baseline", objective: "Deterministic core boundary verification",
    targets: [{ id: "fixture", origin, pathPrefixes: ["/"], methods: ["GET", "HEAD"], allowLocal: true }], actors: [], cases: [],
    rate: { globalRps: 50, perHostRps: 50 }, maxRequests: 50, timeoutSeconds: 5, ...overrides };
}
function admissionConfig(globalRps: number, perHostRps: number): RunConfig { return fixtureConfig("http://127.0.0.1:1", { rate: { globalRps, perHostRps } }); }
function dispatchesFor(programId: string): { host: string; at: number }[] {
  const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readonly: true });
  try {
    const rows = db.query("SELECT * FROM dispatches WHERE program=? ORDER BY rowid").all(programId) as Record<string, unknown>[];
    return rows.map(row => ({ host: typeof row.host === "string" ? row.host : "", at: typeof row.at === "number" ? row.at : 0 }));
  } finally { db.close(); }
}

test("a loopback target without explicit lab authorization is denied before any dispatch", async () => {
  const config = fixtureConfig("http://127.0.0.1:9", {
    targets: [{ id: "fixture", origin: "http://127.0.0.1:9", pathPrefixes: ["/"], methods: ["GET"], allowLocal: false }],
  });
  const store = newStore(config);
  const broker = new HttpBroker(config, store);
  try {
    const receipt = await broker.request({ target: "fixture", actor: "anonymous", path: "/" }, "validator", "local");
    expect(receipt.error).toContain("Private/local destination");
    expect(receipt.status).toBeNull();
    expect(receipt.bodyPath).toBeNull();
  } finally {
    broker.close();
    store.close();
  }
});

test("admission state is shared across separate instances of the same program", async () => {
  const config = admissionConfig(5, 1);
  const first = new RequestAdmission(config);
  const second = new RequestAdmission(config);
  try {
    await first.acquire("fixture.host");
    const afterFirst = dispatchesFor(config.programId);
    expect(afterFirst.length).toBe(1);
    expect(afterFirst[0].host).toBe("fixture.host");

    // A separate instance sees the first dispatch and has to wait out the per-host window.
    await second.acquire("fixture.host");
    const afterSecond = dispatchesFor(config.programId);
    expect(afterSecond.length).toBe(2);
    expect(afterSecond[1].host).toBe("fixture.host");
    // Admission timestamps, not remote arrival times.
    expect(afterSecond[1].at - afterSecond[0].at).toBeGreaterThanOrEqual(1000);
  } finally {
    first.close();
    second.close();
  }
}, 20000);

test("the global cap spans hosts while the per-host cap stays host-scoped", async () => {
  const globalConfig = admissionConfig(1, 5);
  const globalFirst = new RequestAdmission(globalConfig);
  const globalSecond = new RequestAdmission(globalConfig);
  try {
    await globalFirst.acquire("host-one");
    await globalSecond.acquire("host-two");
    const rows = dispatchesFor(globalConfig.programId);
    expect(rows.length).toBe(2);
    expect(rows.map(r => r.host)).toEqual(["host-one", "host-two"]);
    // A different host is still blocked by the global cap.
    expect(rows[1].at - rows[0].at).toBeGreaterThanOrEqual(1000);
  } finally {
    globalFirst.close();
    globalSecond.close();
  }

  const hostConfig = admissionConfig(5, 1);
  const hostFirst = new RequestAdmission(hostConfig);
  const hostSecond = new RequestAdmission(hostConfig);
  try {
    await hostFirst.acquire("host-one");
    await hostSecond.acquire("host-two");
    const rows = dispatchesFor(hostConfig.programId);
    expect(rows.length).toBe(2);
    expect(rows.map(r => r.host)).toEqual(["host-one", "host-two"]);
    // A different host is admitted without waiting: the per-host cap does not leak across hosts.
    expect(rows[1].at - rows[0].at).toBeLessThan(500);

    await hostSecond.acquire("host-one");
    const afterSameHost = dispatchesFor(hostConfig.programId);
    expect(afterSameHost.length).toBe(3);
    expect(afterSameHost[2].host).toBe("host-one");
    expect(afterSameHost[2].at - afterSameHost[0].at).toBeGreaterThanOrEqual(1000);
  } finally {
    hostFirst.close();
    hostSecond.close();
  }
}, 20000);

test("resume with a changed configuration is refused", () => {
  const config = fixtureConfig("http://127.0.0.1:9");
  const store = newStore(config);
  try {
    expect(() => new RunStore({ ...config, objective: "a different objective" }, store.id)).toThrow(
      "Run configuration changed; start a new run rather than silently reusing evidence",
    );
  } finally {
    store.close();
  }
});

describe("configuration and project-local artifact boundaries", () => {
  const validActor = {
    id: "a", userId: "u", tenantId: "t", role: "r", tokenEnv: "HARNESS_ACTOR_A",
    identityPath: "/whoami", identityFields: { userId: "/id", tenantId: "/tenant", role: "/role" },
  };
  const base = {
    schemaVersion: 1,
    programId: "cfg",
    profile: "baseline",
    objective: "boundary",
    targets: [{ id: "t", origin: "http://127.0.0.1:8080", pathPrefixes: ["/"], methods: ["GET", "POST"], allowLocal: true }],
    actors: [] as typeof validActor[],
    cases: [{
      id: "c", vulnClass: "IDOR", invariant: "invariant", matchPath: "/x",
      positive: [{ name: "p", request: { target: "t", actor: "anonymous", path: "/x", method: "GET" }, expectStatus: [200] }],
      probe: { target: "t", actor: "anonymous", path: "/x", method: "GET" },
      witness: { pointer: "/x", equals: 1 },
      negative: [{ target: "t", actor: "anonymous", path: "/x", method: "GET" }],
    }],
    rate: { globalRps: 5, perHostRps: 2 },
    maxRequests: 10,
    timeoutSeconds: 5,
    knowledgeDb: "deliverables/vuln_knowledge_base.db",
    skillIds: [] as string[],
  };

  test("a scope-free or unsafe configuration is rejected", () => {
    expect(() => parseConfig({ ...base, targets: [{ ...base.targets[0], pathPrefixes: [] }] })).toThrow("Empty scope is denied");
    expect(() => parseConfig({ ...base, actors: [{ ...validActor, id: "anonymous" }] })).toThrow("anonymous is a reserved actor id");
    expect(() => parseConfig({ ...base, actors: [{ ...validActor, tokenEnv: "PLAIN_TOKEN" }] })).toThrow(
      "Actor secrets must use a dedicated HARNESS_ACTOR_* environment reference",
    );
    expect(() => parseConfig({ ...base, cases: [...base.cases, { ...base.cases[0] }] })).toThrow("Duplicate case id");
  });

  test("a request whose method is outside the declared target policy is rejected", () => {
    const postCase = { ...base.cases[0], probe: { target: "t", actor: "anonymous", path: "/x", method: "POST" } };
    const getOnly = { ...base, targets: [{ ...base.targets[0], methods: ["GET"] }] };
    expect(() => parseConfig({ ...getOnly, cases: [postCase] })).toThrow();
  });

  test("project-local writes are enforced and evidence files are write-once", () => {
    const scratch = join(ROOT, ".state", "harness", "tmp", newId("boundary"));
    try {
      writeExclusive(join(scratch, "evidence.json"), "{}");
      expect(() => writeExclusive(join(scratch, "evidence.json"), "{\"replacement\":true}")).toThrow();
      expect(readFileSync(join(scratch, "evidence.json"), "utf8")).toBe("{}");
      expect(() => writeExclusive("/tmp/outside-the-project.json", "{}")).toThrow("Path is outside the project");
      expect(() => writeExclusive(join("..", "outside-the-project.json"), "{}")).toThrow("Path is outside the project");
    } finally {
      rmSync(scratch, { recursive: true, force: true });
    }
  });
});


test("a live case lease cannot be acquired twice", () => {
  const fixture = createOfflineSystemFixture("fixed");
  const caseId = fixture.config.cases[0].id;
  const store = newStore(fixture.config);
  try {
    const first = store.beginCase(caseId);
    expect(first.revision).toBe(1);
    expect(() => store.beginCase(caseId)).toThrow("Case is missing, terminal, or already leased");
    const row = store.db.query("SELECT state,revision,lease_id FROM cases WHERE id=?").get(caseId) as { state: string; revision: number; lease_id: string };
    expect(row).toEqual({ state: "validating", revision: 1, lease_id: first.id });
  } finally { store.close(); }
});

test("stale validation revision cannot overwrite a leased case", () => {
  const fixture = createOfflineSystemFixture("fixed");
  const store = newStore(fixture.config);
  try {
    const id = newId("validation");
    const lease = store.beginCase(fixture.config.cases[0].id, id);
    const result: Validation = { id, caseId: fixture.config.cases[0].id, caseRevision: lease.revision - 1, leaseId: lease.id, discoveredBy: null, validatedBy: store.validatorId, verdict: "inconclusive", reason: "stale producer", receiptIds: [], checks: {}, timestamp: new Date().toISOString() };
    expect(() => store.validation(result)).toThrow("Stale or unrelated validation lease");
    const state = store.db.query("SELECT state,revision FROM cases WHERE id=?").get(result.caseId) as { state: string; revision: number };
    expect(state).toEqual({ state: "validating", revision: lease.revision });
    expect(store.finish().status).toBe("partial");
  } finally { store.close(); }
});

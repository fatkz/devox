import { afterAll, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { HttpBroker } from "../src/broker";
import { validateCase } from "../src/checker";
import { startLab } from "../src/lab";
import { RequestAdmission } from "../src/policy";
import { newId, RUNS, STATE } from "../src/paths";
import { RunStore } from "../src/store";
import type { CaseSpec, RunConfig } from "../src/types";
import { executeValidation } from "../src/controller";
import { verifyRun } from "../src/report";

/**
 * Behavioral tests for the user-visible safety boundaries of the controlled research harness.
 *
 * Every case drives the real policy / broker / store / checker code against a real loopback
 * HTTP server (the project lab or a local fixture). No security logic is stubbed or echoed,
 * nothing leaves the loopback interface, and neither the production knowledge database nor
 * the installed OMP is touched. Only files this file creates are removed afterwards.
 */

const runDirs = new Set<string>();
const stoppers: (() => void)[] = [];
const programIds = new Set<string>();
const envBackup = new Map<string, string | undefined>();

function setEnv(key: string, value: string | undefined): void {
  if (!envBackup.has(key)) envBackup.set(key, process.env[key]);
  if (value === undefined) delete process.env[key];
  else process.env[key] = value;
}

function newStore(config: RunConfig, resumeId?: string): RunStore {
  const store = new RunStore(config, resumeId);
  runDirs.add(store.dir);
  return store;
}


/** Reads the shared admission ledger that RequestAdmission writes across processes. */
function dispatchesFor(programId: string): { host: string; at: number }[] {
  const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readonly: true });
  try {
    const rows = db.query("SELECT * FROM dispatches WHERE program=? ORDER BY rowid").all(programId) as Record<string, unknown>[];
    return rows.map(row => ({
      host: typeof row["host"] === "string" ? row["host"] : "",
      at: typeof row["at"] === "number" ? row["at"] : 0,
    }));
  } finally {
    db.close();
  }
}

afterAll(() => {
  for (const stopper of stoppers) {
    try { stopper(); } catch { /* already stopped */ }
  }
  for (const dir of runDirs) {
    try { rmSync(dir, { recursive: true, force: true }); } catch { /* best effort cleanup of our own run directories */ }
  }
  // Remove only the shared-admission rows that belong to the program ids used by this file.
  try {
    const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true });
    const dropDispatch = db.query("DELETE FROM dispatches WHERE program=?");
    const dropPolicy = db.query("DELETE FROM policies WHERE program=?");
    for (const id of programIds) { dropDispatch.run(id); dropPolicy.run(id); }
    db.close();
  } catch { /* the shared admission store may not exist */ }
  for (const [key, value] of envBackup) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

interface FixtureHit { path: string; method: string; authorization: string | null }

interface Fixture {
  origin: string;
  hits: FixtureHit[];
  forbiddenHits: string[];
}

/**
 * A local fixture target plus a second loopback listener that must never be reached.
 * The fixture answers /whoami with a stable identity and /redirect-out with a 302 that
 * points at the forbidden listener.
 */
function startFixture(options: { rotateCredential?: () => void } = {}): Fixture {
  const hits: FixtureHit[] = [];
  const forbiddenHits: string[] = [];
  const forbidden = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      forbiddenHits.push(new URL(request.url).pathname);
      return Response.json({ error: "forbidden" }, { status: 403 });
    },
  });
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      const url = new URL(request.url);
      hits.push({ path: url.pathname, method: request.method, authorization: request.headers.get("authorization") });
      if (url.pathname === "/redirect-out") return new Response(null, { status: 302, headers: { Location: `${forbidden.url.origin}/forbidden` } });
      if (url.pathname === "/whoami") {
        options.rotateCredential?.();
        return Response.json({ id: "fixture-a", tenant: "tenant-a", role: "member" });
      }
      return Response.json({ ok: true, path: url.pathname });
    },
  });
  stoppers.push(() => { server.stop(true); forbidden.stop(true); });
  return { origin: server.url.origin, hits, forbiddenHits };
}

function fixtureConfig(origin: string, overrides: Partial<RunConfig> = {}): RunConfig {
  const programId = newId("pg");
  programIds.add(programId);
  return {
    schemaVersion: 1,
    programId,
    profile: "baseline",
    objective: "Deterministic core boundary verification",
    targets: [{ id: "fixture", origin, pathPrefixes: ["/"], methods: ["GET", "HEAD"], allowLocal: true }],
    actors: [],
    cases: [],
    rate: { globalRps: 50, perHostRps: 50 },
    maxRequests: 50,
    timeoutSeconds: 5,
    knowledgeDb: "deliverables/vuln_knowledge_base.db",
    skillIds: [],
    ...overrides,
  };
}

function withLabActors(secrets: Record<string, string>): void {
  for (const [key, value] of Object.entries(secrets)) setEnv(key, value);
}

/** Starts a lab server and registers it for shutdown and admission-ledger cleanup. */
function useLab(mode: "vulnerable" | "fixed" | "public") {
  const lab = startLab(mode);
  stoppers.push(lab.stop);
  programIds.add(lab.config.programId);
  return lab;
}

describe("scope and request policy boundaries", () => {
  test("out-of-scope paths, disallowed methods, encoded separators and fragments never reach the target", async () => {
    const fixture = startFixture();
    const config = fixtureConfig(fixture.origin, {
      targets: [{ id: "fixture", origin: fixture.origin, pathPrefixes: ["/api"], methods: ["GET", "HEAD"], allowLocal: true }],
    });
    const store = newStore(config);
    const broker = new HttpBroker(config, store);
    try {
      const rejected: string[] = [];
      const attempts: [string, string][] = [
        ["/admin/export", "GET"],
        ["/api/ok", "POST"],
        ["/api/x%2fy", "GET"],
        ["//evil.example/x", "GET"],
        ["/api/ok#frag", "GET"],
      ];
      for (const [path, method] of attempts) {
        const receipt = await broker.request({ target: "fixture", actor: "anonymous", path, method }, "validator", "scope");
        expect(receipt.status).toBeNull();
        expect(receipt.bodyPath).toBeNull();
        expect(receipt.error).toBeTruthy();
        rejected.push(receipt.error as string);
      }
      expect(rejected.length).toBe(5);
      expect(rejected[0]).toContain("outside policy");
      expect(rejected[1]).toContain("outside policy");
      expect(rejected[2]).toContain("encoded path separators");
      expect(rejected[3]).toContain("target-relative paths");
      expect(rejected[4]).toContain("target-relative paths");
      expect(fixture.hits.length).toBe(0);
      expect(fixture.forbiddenHits.length).toBe(0);
    } finally {
      broker.close();
      store.close();
    }
  });

  test("an encoded traversal is resolved and then denied by scope", async () => {
    const fixture = startFixture();
    const config = fixtureConfig(fixture.origin, {
      targets: [{ id: "fixture", origin: fixture.origin, pathPrefixes: ["/api"], methods: ["GET", "HEAD"], allowLocal: true }],
    });
    const store = newStore(config);
    const broker = new HttpBroker(config, store);
    try {
      const receipt = await broker.request({ target: "fixture", actor: "anonymous", path: "/%2e%2e/admin" }, "validator", "traversal");
      expect(receipt.error).toContain("outside policy");
      expect(receipt.status).toBeNull();
      expect(fixture.hits.length).toBe(0);
    } finally {
      broker.close();
      store.close();
    }
  });


  test("an external redirect is recorded but never followed and never reaches the forbidden listener", async () => {
    const fixture = startFixture();
    const config = fixtureConfig(fixture.origin);
    const store = newStore(config);
    const broker = new HttpBroker(config, store);
    try {
      const receipt = await broker.request({ target: "fixture", actor: "anonymous", path: "/redirect-out" }, "validator", "redirect");
      expect(receipt.status).toBe(302);
      expect(receipt.error).toContain("Redirect not followed");
      expect(fixture.hits.map(h => h.path)).toEqual(["/redirect-out"]);
      expect(fixture.forbiddenHits.length).toBe(0);
    } finally {
      broker.close();
      store.close();
    }
  });
});

describe("actor binding boundaries", () => {
  test("a wrong actor identity is rejected before any authorization probe is dispatched", async () => {
    const lab = useLab("fixed");
    withLabActors(lab.secrets);
    setEnv("HARNESS_ACTOR_B", lab.secrets.HARNESS_ACTOR_A); // stale credential for the declared actor
    const store = newStore(lab.config);
    const broker = new HttpBroker(lab.config, store);
    try {
      await expect(
        broker.request({ target: "lab", actor: "b", path: "/objects/a" }, "validator", "actor"),
      ).rejects.toThrow("Observed account, role or tenant does not match the declared actor");
      const paths = lab.requests.map(r => r.path);
      expect(paths).toContain("/whoami");
      expect(paths).not.toContain("/objects/a");
      expect(store.db.query("SELECT kind FROM events WHERE kind=?").all("actor_identity_mismatch").length).toBe(1);
    } finally {
      broker.close();
      store.close();
    }
  });

  test("a credential rotated after identity verification aborts the probe", async () => {
    const fixture = startFixture({ rotateCredential: () => setEnv("HARNESS_ACTOR_FIXTURE", "rotated-credential-value") });
    const config = fixtureConfig(fixture.origin, {
      actors: [{
        id: "fixture-a", userId: "fixture-a", tenantId: "tenant-a", role: "member",
        tokenEnv: "HARNESS_ACTOR_FIXTURE", identityPath: "/whoami",
        identityFields: { userId: "/id", tenantId: "/tenant", role: "/role" },
      }],
    });
    setEnv("HARNESS_ACTOR_FIXTURE", "initial-credential-value");
    const store = newStore(config);
    const broker = new HttpBroker(config, store);
    try {
      const receipt = await broker.request({ target: "fixture", actor: "fixture-a", path: "/echo" }, "validator", "rotation");
      expect(receipt.error).toContain("Credential changed after identity verification");
      expect(receipt.status).toBeNull();
      expect(fixture.hits.map(h => h.path)).toEqual(["/whoami"]);
    } finally {
      broker.close();
      store.close();
    }
  });

  test("a missing dedicated credential reference prevents every request", async () => {
    const lab = useLab("fixed");
    withLabActors(lab.secrets);
    setEnv("HARNESS_ACTOR_B", undefined);
    const store = newStore(lab.config);
    const broker = new HttpBroker(lab.config, store);
    try {
      await expect(
        broker.request({ target: "lab", actor: "b", path: "/objects/a" }, "validator", "credential"),
      ).rejects.toThrow("Missing or invalid dedicated credential reference for actor b");
      expect(lab.requests.length).toBe(0);
    } finally {
      broker.close();
      store.close();
    }
  });
});

describe("researcher capability boundary", () => {
  test("state-changing researcher requests are rejected and never dispatched", async () => {
    const lab = useLab("vulnerable");
    const store = newStore(lab.config);
    const broker = new HttpBroker(lab.config, store);
    try {
      await expect(
        broker.request({ target: "lab", actor: "anonymous", path: "/flows/probe/approve", method: "POST" }, "researcher", "researcher"),
      ).rejects.toThrow("Researcher pilot capability is read-only");
      expect(lab.requests.length).toBe(0);

      const read = await broker.request({ target: "lab", actor: "anonymous", path: "/" }, "researcher", "researcher");
      expect(read.status).toBe(200);
      expect(lab.requests.map(r => r.path)).toEqual(["/"]);

      const validatorMutation = await broker.request({ target: "lab", actor: "anonymous", path: "/flows/probe/approve", method: "POST" }, "validator", "validator");
      expect(lab.requests.length).toBe(2);
      expect(validatorMutation.status).toBe(401);
    } finally {
      broker.close();
      store.close();
    }
  });
});

describe("admission and request cap boundaries", () => {


  test("the same hostname on two different ports shares one per-host admission cap", async () => {
    const firstFixture = startFixture();
    const secondFixture = startFixture();
    expect(new URL(firstFixture.origin).hostname).toBe(new URL(secondFixture.origin).hostname);
    expect(firstFixture.origin).not.toBe(secondFixture.origin);

    const config = fixtureConfig(firstFixture.origin, {
      rate: { globalRps: 20, perHostRps: 1 },
      targets: [
        { id: "fixture-a", origin: firstFixture.origin, pathPrefixes: ["/"], methods: ["GET", "HEAD"], allowLocal: true },
        { id: "fixture-b", origin: secondFixture.origin, pathPrefixes: ["/"], methods: ["GET", "HEAD"], allowLocal: true },
      ],
    });
    const store = newStore(config);
    const broker = new HttpBroker(config, store);
    try {
      const first = await broker.request({ target: "fixture-a", actor: "anonymous", path: "/one" }, "validator", "hostname-cap");
      const second = await broker.request({ target: "fixture-b", actor: "anonymous", path: "/two" }, "validator", "hostname-cap");
      expect(first.status).toBe(200);
      expect(second.status).toBe(200);
      const rows = dispatchesFor(config.programId);
      expect(rows.length).toBe(2);
      // The per-host admission key is the hostname, so it carries no port.
      expect(rows[0].host).not.toContain(":");
      expect(rows[1].host).toBe(rows[0].host);
      // Both requests therefore consume the same per-host budget.
      expect(rows[1].at - rows[0].at).toBeGreaterThanOrEqual(1000);
    } finally {
      broker.close();
      store.close();
    }
  }, 20000);

  test("the run-wide target request budget stops further dispatch", async () => {
    const fixture = startFixture();
    const config = fixtureConfig(fixture.origin, { maxRequests: 2 });
    const store = newStore(config);
    const broker = new HttpBroker(config, store);
    try {
      const first = await broker.request({ target: "fixture", actor: "anonymous", path: "/one" }, "validator", "cap");
      const second = await broker.request({ target: "fixture", actor: "anonymous", path: "/two" }, "validator", "cap");
      const third = await broker.request({ target: "fixture", actor: "anonymous", path: "/three" }, "validator", "cap");
      expect(first.status).toBe(200);
      expect(second.status).toBe(200);
      expect(third.error).toContain("budget exhausted");
      expect(third.status).toBeNull();
      expect(fixture.hits.map(h => h.path)).toEqual(["/one", "/two"]);
    } finally {
      broker.close();
      store.close();
    }
  });
});

describe("case outcome semantics", () => {
  test("a vulnerable target confirms the invariant violation", async () => {
    const lab = useLab("vulnerable");
    withLabActors(lab.secrets);
    const config: RunConfig = { ...lab.config, cases: [lab.config.cases[0]] };
    const store = newStore(config);
    const broker = new HttpBroker(config, store);
    try {
      const result = await validateCase(config.cases[0], broker, store, null);
      expect(result.verdict).toBe("confirmed");
      expect(Object.values(result.checks).every(Boolean)).toBe(true);
      const summary = store.finish("completed");
      expect(summary.status).toBe("completed");
      expect((summary.cases as { id: string; state: string }[])[0].state).toBe("confirmed");
    } finally {
      broker.close();
      store.close();
    }
  });

  test("a fixed target rules the case out", async () => {
    const lab = useLab("fixed");
    withLabActors(lab.secrets);
    const config: RunConfig = { ...lab.config, cases: [lab.config.cases[0]] };
    const store = newStore(config);
    const broker = new HttpBroker(config, store);
    try {
      const result = await validateCase(config.cases[0], broker, store, null);
      expect(result.verdict).toBe("ruled_out");
      expect(result.reason).toContain("did not produce the forbidden");
      expect(result.checks.forbiddenEffect).toBe(false);
      expect(result.checks.negativeControls).toBe(true);
    } finally {
      broker.close();
      store.close();
    }
  });

  test("a public negative control rules the case out even though the probe reproduces the witness", async () => {
    const lab = useLab("public");
    withLabActors(lab.secrets);
    const config: RunConfig = { ...lab.config, cases: [lab.config.cases[0]] };
    const store = newStore(config);
    const broker = new HttpBroker(config, store);
    try {
      const result = await validateCase(config.cases[0], broker, store, null);
      expect(result.verdict).toBe("ruled_out");
      expect(result.reason).toContain("negative/public control");
      expect(result.checks.forbiddenEffect).toBe(true);
      expect(result.checks.negativeControls).toBe(false);
    } finally {
      broker.close();
      store.close();
    }
  });

  test("a failed positive control leaves the run honestly partial", async () => {
    const lab = useLab("fixed");
    withLabActors(lab.secrets);
    const original = lab.config.cases[0];
    const broken: CaseSpec = {
      ...original,
      id: "owned-object-isolation-control-failure",
      positive: [{ ...original.positive[0], expect: { "/owner_id": "an-account-that-is-not-the-owner" } }, original.positive[1]],
    };
    const config: RunConfig = { ...lab.config, cases: [broken] };
    const store = newStore(config);
    const broker = new HttpBroker(config, store);
    try {
      const result = await validateCase(broken, broker, store, null);
      expect(result.verdict).toBe("inconclusive");
      expect(result.reason).toContain("Expected state not observed");
      const summary = store.finish("completed");
      expect(summary.status).toBe("partial");
      expect((summary.cases as { id: string; state: string }[])[0].state).toBe("inconclusive");
      expect((summary.validations as { verdict: string }[])[0].verdict).toBe("inconclusive");
    } finally {
      broker.close();
      store.close();
    }
  });
});

describe("evidence integrity boundaries", () => {
  test("the stored evidence body hashes to the recorded receipt digest and credentials are redacted", async () => {
    const fixture = startFixture();
    const token = "fixture-credential-for-redaction-check";
    setEnv("HARNESS_ACTOR_FIXTURE", token);
    const config = fixtureConfig(fixture.origin, {
      actors: [{
        id: "fixture-a", userId: "fixture-a", tenantId: "tenant-a", role: "member",
        tokenEnv: "HARNESS_ACTOR_FIXTURE", identityPath: "/whoami",
        identityFields: { userId: "/id", tenantId: "/tenant", role: "/role" },
      }],
    });
    const store = newStore(config);
    const broker = new HttpBroker(config, store);
    try {
      const receipt = await broker.request({ target: "fixture", actor: "fixture-a", path: "/echo" }, "validator", "evidence");
      expect(receipt.status).toBe(200);
      expect(receipt.bodySha256).toBeTruthy();
      expect(receipt.bodyPath).toBeTruthy();

      const bodyFile = join(store.dir, receipt.bodyPath as string);
      expect(existsSync(bodyFile)).toBe(true);
      const bytes = readFileSync(bodyFile);
      expect(createHash("sha256").update(bytes).digest("hex")).toBe(receipt.bodySha256);
      expect(bytes.toString("utf8")).toBe(receipt.body);

      const requestFile = join(store.dir, "evidence", receipt.id, "request.private.json");
      const requestText = readFileSync(requestFile, "utf8");
      expect(requestText).not.toContain(token);
      expect(requestText).toContain("[redacted:");

      store.finish("completed");
      const manifest = JSON.parse(readFileSync(join(store.dir, "evidence-manifest.json"), "utf8")) as {
        files: { path: string; bytes: number; sha256: string }[];
      };
      const entry = manifest.files.find(f => f.path === receipt.bodyPath);
      expect(entry).toBeDefined();
      expect(entry?.sha256).toBe(receipt.bodySha256);
      expect(entry?.bytes).toBe(bytes.length);
    } finally {
      broker.close();
      store.close();
    }
  });
});

describe("resume durability boundaries", () => {
  test("resume advances the generation, keeps the durable request cap and blocks a replayed mutation", async () => {
    const fixture = startFixture();
    const config = fixtureConfig(fixture.origin, {
      maxRequests: 1,
      targets: [{ id: "fixture", origin: fixture.origin, pathPrefixes: ["/"], methods: ["GET", "HEAD", "POST"], allowLocal: true }],
    });
    const firstStore = newStore(config);
    const firstBroker = new HttpBroker(config, firstStore);
    let firstGeneration = 0;
    try {
      const first = await firstBroker.request({ target: "fixture", actor: "anonymous", path: "/mutate", method: "POST" }, "validator", "generation-1");
      expect(first.status).toBe(200);
      firstGeneration = firstStore.generation;
    } finally {
      firstBroker.close();
      firstStore.close();
    }

    const resumedStore = newStore(config, firstStore.id);
    const resumedBroker = new HttpBroker(config, resumedStore);
    try {
      expect(resumedStore.generation).toBe(firstGeneration + 1);
      expect(resumedStore.researcherId).not.toBe(firstStore.researcherId);
      expect(resumedStore.validatorId).not.toBe(firstStore.validatorId);
      expect(resumedStore.get("target_dispatch_count")).toBe("1");
      expect(resumedStore.db.query("SELECT kind FROM events WHERE kind=?").all("run_resumed").length).toBe(1);

      const replay = await resumedBroker.request({ target: "fixture", actor: "anonymous", path: "/mutate", method: "POST" }, "validator", "generation-2");
      expect(replay.error).toContain("budget exhausted");
      expect(replay.status).toBeNull();
      expect(fixture.hits.filter(h => h.path === "/mutate").length).toBe(1);
    } finally {
      resumedBroker.close();
      resumedStore.close();
    }
  });

});

describe("case lease and controller transitions", () => {
  test("the reported coverage records what was observed and never claims exhaustiveness", async () => {
    const lab = useLab("fixed");
    withLabActors(lab.secrets);
    const config: RunConfig = { ...lab.config, cases: [lab.config.cases[0]] };
    const store = newStore(config);
    const broker = new HttpBroker(config, store);
    try {
      await broker.request({ target: "lab", actor: "anonymous", path: "/", method: "GET" }, "researcher", "coverage");
      const summary = store.finish("completed");
      const coverage = summary.coverage as { declaredCases: number; exhaustive: boolean; observed: { target: string; path: string; method: string; actor: string }[] };
      expect(coverage.exhaustive).toBe(false);
      expect(coverage.declaredCases).toBe(1);
      expect(coverage.observed.length).toBe(1);
      expect(coverage.observed[0]).toMatchObject({ target: "lab", path: "/", method: "GET", actor: "anonymous" });
    } finally {
      broker.close();
      store.close();
    }
  });


  test("a terminal workflow is not replayed on resume", async () => {
    const lab = useLab("vulnerable");
    withLabActors(lab.secrets);
    const config: RunConfig = { ...lab.config, cases: [lab.config.cases[2]] };
    const first = await executeValidation(config);
    const runId = String(first.runId);
    runDirs.add(join(RUNS, runId));
    expect(first.status).toBe("completed");
    expect(lab.requests.filter(r => r.path === "/flows/probe/approve" && r.method === "POST")).toHaveLength(1);
    const second = await executeValidation(config, runId);
    expect(second.status).toBe("completed");
    expect(second.generation).toBe(2);
    expect(lab.requests.filter(r => r.path === "/flows/probe/approve" && r.method === "POST")).toHaveLength(1);
    const report = verifyRun(runId);
    expect((report.accepted as { caseId: string }[]).map(v => v.caseId)).toEqual(["workflow-prerequisite"]);
  }, 30000);
});

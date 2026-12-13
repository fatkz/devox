import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { existsSync, rmSync } from "node:fs";
import { join } from "node:path";
import { HttpBroker } from "../src/broker";
import { parseConfig } from "../src/config";
import { executeResearch } from "../src/controller";
import { createExperimentPlan } from "../src/experiment";
import { H1Store } from "../src/h1-store";
import { KnowledgeCatalog } from "../src/knowledge";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { directory, isolateProcess, newId, ROOT, STATE } from "../src/paths";
import { verifyRun } from "../src/report";

const paths = new Set<string>(), programs = new Set<string>(), prior = new Map<string, string | undefined>();
afterEach(() => {
  for (const path of paths) rmSync(path, { recursive: true, force: true }); paths.clear();
  for (const [key, value] of prior) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } prior.clear();
  try {
    const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true });
    try { for (const program of programs) { db.query("DELETE FROM dispatches WHERE program=?").run(program); db.query("DELETE FROM policies WHERE program=?").run(program); } }
    finally { db.close(); }
  } catch {}
  programs.clear();
});
function setup(profile: "baseline" | "rag" = "rag") {
  const fixture = createOfflineSystemFixture("fixed"), root = directory(join(ROOT, ".state/harness/tests", newId("h1_exclusive")));
  paths.add(root); programs.add(fixture.config.programId);
  const config = parseConfig({ ...fixture.config, profile, cases: [], targetState: undefined, labReset: undefined, apiSpec: undefined,
    knowledgeDb: join(root, "must-not-open-knowledge.db"), skillIds: [],
    hackerone: { directory: join(root, "must-not-open-archive"), reportIds: ["123"], bodyAccess: "metadata-only", exclusive: true } });
  return { fixture, config, root };
}

test("exclusive H1 configuration rejects shared method preload and the unsupported Skill+RAG arm", () => {
  const f = setup();
  expect(() => parseConfig({ ...f.config, profile: "skill-rag" })).toThrow("Exclusive HackerOne");
  expect(() => parseConfig({ ...f.config, skillIds: ["ordinary-reviewed-shared-skill"] })).toThrow("Exclusive HackerOne");
  const mixed = parseConfig({ ...f.config, profile: "skill-rag", skillIds: ["explicitly-reviewed-shared-skill"], hackerone: { ...f.config.hackerone, exclusive: false } });
  expect(mixed.skillIds).toEqual(["explicitly-reviewed-shared-skill"]); expect(mixed.hackerone?.exclusive).toBe(false);
});

test("exclusive private Skill+RAG requires an explicit pinned private method selection while shared preload stays rejected", () => {
  const f = setup(), id = "mth_" + "a".repeat(16);
  const hackerone = { ...f.config.hackerone!, bodyAccess: "private-reference", methodIds: [id], reviewedBundle: { manifestPath: join(f.root, "explicitly-pinned-method-bundle", "manifest.json"), sha256: "b".repeat(64) } };
  const config = parseConfig({ ...f.config, profile: "skill-rag", hackerone });
  expect(config.hackerone?.methodIds).toEqual([id]); expect(config.skillIds).toEqual([]);
  expect(() => parseConfig({ ...config, skillIds: ["ordinary-shared-skill"] })).toThrow("Exclusive HackerOne");
  expect(existsSync(hackerone.reviewedBundle.manifestPath)).toBe(false);
});

test("three-arm comparison clearly refuses H1-exclusive rather than secretly supplying shared methods", () => {
  const f = setup();
  expect(() => createExperimentPlan(f.config)).toThrow("Exclusive HackerOne");
  expect(existsSync(f.config.knowledgeDb)).toBe(false); expect(existsSync(f.config.hackerone!.directory)).toBe(false);
  expect(f.fixture.statistics.modelCallbacks).toBe(0); expect(f.fixture.statistics.targetCallbacks).toBe(0);
});

test.each(["baseline", "rag"] as const)("real controller keeps shared KB methods out of exclusive %s (scripted transports only)", async profile => {
  const f = setup(profile);
  if (profile === "baseline") f.config.hackerone!.reviewedBundle = { manifestPath: join(f.root, "must-not-open-reviewed-bundle", "manifest.json"), sha256: "a".repeat(64) };
  isolateProcess();
  for (const [key, value] of Object.entries(f.fixture.env)) { if (!prior.has(key)) prior.set(key, process.env[key]); process.env[key] = value; }
  const originalSearch = KnowledgeCatalog.prototype.search, originalSkills = KnowledgeCatalog.prototype.skillContext, originalFingerprint = H1Store.prototype.fingerprint;
  KnowledgeCatalog.prototype.search = function () { throw new Error("Exclusive controller must not invoke shared KB search"); };
  KnowledgeCatalog.prototype.skillContext = function () { throw new Error("Exclusive controller must not invoke shared method context"); };
  if (profile === "baseline") H1Store.prototype.fingerprint = function () { throw new Error("Baseline must not open the H1 archive"); };
  let tools: string[] = [];
  try {
    const result = await executeResearch(f.config, undefined, {
      brokerFactory: (config, store) => new HttpBroker(config, store, { transport: f.fixture.targetTransport }),
      modelTransport: async (body, options) => {
        const input = JSON.parse(body); tools = input.tools.map((value: any) => value.function.name).sort();
        expect(tools).not.toContain("search_knowledge");
        expect(JSON.stringify(input.messages)).not.toContain("REVIEWED METHOD CONTEXT");
        // Keep the existing scripted target/proposal protocol, while the real
        // SDK receives and enforces the complete exclusive H1 tool registry.
        input.tools = input.tools.filter((value: any) => ["target_request", "propose_finding"].includes(value.function.name));
        return f.fixture.modelTransport(JSON.stringify(input), options);
      },
    });
    const id = String(result.runId); paths.add(join(ROOT, "harness/runs", id));
    expect(result.status).toBe("partial"); // No application checker recipe was requested.
    expect(f.fixture.statistics.modelCallbacks).toBe(3); expect(f.fixture.statistics.networkCalls).toBe(0);
    expect(tools).toEqual(profile === "baseline" ? ["propose_finding", "target_request"] : ["propose_finding", "read_hackerone_report", "search_hackerone_reports", "target_request"]);
    const report = verifyRun(id) as any;
    expect(report.accepted).toHaveLength(0); expect(report.eventSealVerified).toBe(true); expect(report.recordsSealVerified).toBe(true);
    expect(existsSync(f.config.knowledgeDb)).toBe(false); expect(existsSync(f.config.hackerone!.directory)).toBe(false);
    if (profile === "baseline") expect(existsSync(f.config.hackerone!.reviewedBundle!.manifestPath)).toBe(false);
  } finally {
    KnowledgeCatalog.prototype.search = originalSearch; KnowledgeCatalog.prototype.skillContext = originalSkills; H1Store.prototype.fingerprint = originalFingerprint;
  }
});

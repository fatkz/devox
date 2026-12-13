import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { HttpBroker } from "../src/broker";
import { parseH1Config, type H1Config } from "../src/h1-config";
import { normalizeH1Report } from "../src/h1-format";
import { H1Runtime } from "../src/h1-runtime";
import { H1Store } from "../src/h1-store";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { directory, newId, STATE } from "../src/paths";
import { verifyRun } from "../src/report";
import { RunStore } from "../src/store";
import type { RunConfig } from "../src/types";

// Real store, session, broker, body artifacts and receipts around an explicitly
// injected offline HTTP fixture. These tests do not call source HTTP or a model.
const stores = new Set<RunStore>(), brokers = new Set<HttpBroker>(), paths = new Set<string>(), programs = new Set<string>();
const envBefore = new Map<string, string | undefined>();
afterEach(() => {
  for (const broker of brokers) broker.close(); brokers.clear();
  for (const store of stores) store.close(); stores.clear();
  for (const path of paths) rmSync(path, { recursive: true, force: true }); paths.clear();
  for (const [key, value] of envBefore) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } envBefore.clear();
  if (programs.size) {
    const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true });
    try { for (const program of programs) { db.query("DELETE FROM dispatches WHERE program=?").run(program); db.query("DELETE FROM policies WHERE program=?").run(program); } }
    finally { db.close(); programs.clear(); }
  }
});
function save(archive: H1Store, id: string, description: string, title = "Authorization object boundary", more: Record<string, unknown> = {}): void {
  const body = JSON.stringify({ id, public: true, title, vulnerability_information: description, ...more });
  archive.recordFetch({ reportId: id, raw: body, normalized: normalizeH1Report(id, { body, fetch: { url: `https://hackerone.com/reports/${id}.json`,
    checkedAt: new Date().toISOString(), statusCode: 200, transport: "synthetic-test" } }) });
}
function setup(options: Partial<H1Config> & { profile?: RunConfig["profile"] } = {}) {
  const root = directory(`.state/harness/tests/${newId("h1runtime")}`); paths.add(root);
  const archive = new H1Store({ directory: join(root, "cache"), bodyAccess: "private-reference" });
  save(archive, "111", "## Overview\nOVERVIEW_ONLY_SENTINEL\n## Steps to reproduce\nREPRODUCTION_ONLY_SENTINEL: compare two owned accounts.\n## Impact\nIMPACT_ONLY_SENTINEL\n");
  save(archive, "222", "## Overview\nSecond authorized report.\n", "Authorization second report");
  save(archive, "999", "OUTSIDE_ALLOWLIST_BODY_SENTINEL", "Authorization outside allowlist");
  const offline = createOfflineSystemFixture("fixed");
  for (const [key, value] of Object.entries(offline.env)) { if (!envBefore.has(key)) envBefore.set(key, process.env[key]); process.env[key] = value; }
  const { profile, ...h1Options } = options;
  const h1 = parseH1Config({ directory: archive.directory, reportIds: ["111", "222"], bodyAccess: "private-reference", ...h1Options });
  const config: RunConfig = { ...offline.config, profile: profile ?? "rag", cases: [], model: undefined, labReset: undefined, targetState: undefined, hackerone: h1 };
  const store = new RunStore(config); stores.add(store); paths.add(store.dir); programs.add(config.programId);
  store.event("synthetic_h1_runtime_fixture", { noNetworkOrModelUsed: true });
  const broker = new HttpBroker(config, store, { transport: offline.targetTransport }); brokers.add(broker);
  return { archive, offline, h1, config, store, broker, runtime: new H1Runtime(h1, store),
    observe: async (role: "researcher" | "validator" = "researcher", path = "/meta") => broker.request({ target: "offline-api", actor: "owner", path, method: "GET" }, role, newId("h1_observe")) };
}
const state = (store: RunStore): any => JSON.parse(store.get("h1_context_budget")!);

test("functional researcher observation gates metadata cards; login, identity and validator observations do not", async () => {
  const f = setup();
  expect(f.runtime.search("authorization")).toEqual({ status: "observe_target_first" });
  expect(f.runtime.read({ reportId: "111", section: "description_0" })).toEqual({ status: "search_and_select_report_first" });
  await f.broker.sessionOperation("owner", "login");
  await f.observe("researcher", "/whoami");
  await f.observe("validator");
  expect(f.runtime.search("authorization")).toEqual({ status: "observe_target_first" }); expect(state(f.store).searches).toBe(0);
  const receipt = await f.observe(); expect(receipt.actor.identityReceiptId).toBeTruthy(); expect(receipt.bodyPath).toBeTruthy(); expect(receipt.actor.generation).toBe(f.store.generation);
  const cards = f.runtime.search("authorization") as any;
  expect(cards.kind).toBe("h1-metadata-cards"); expect(cards.bodyIncluded).toBe(false); expect(cards.reports.map((value: any) => value.id).sort()).toEqual(["111", "222"]);
  expect(JSON.stringify(cards)).not.toContain("REPRODUCTION_ONLY_SENTINEL"); expect(JSON.stringify(cards)).not.toContain("OUTSIDE_ALLOWLIST_BODY_SENTINEL");
  expect(state(f.store).searches).toBe(1); expect(f.offline.statistics.networkCalls).toBe(0);
});

test("one selected metadata card unlocks only its declared source section and focus", async () => {
  const f = setup(); await f.observe();
  expect(f.runtime.read({ reportId: "111", section: "description_0" })).toEqual({ status: "search_and_select_report_first" });
  const card = f.runtime.search("111", 1) as any; expect(card.reports).toHaveLength(1); expect(card.reports[0].sections[0].id).toBe("description_0");
  const excerpt = f.runtime.read({ reportId: "111", section: "description_0", focus: "reproduction", maxBytes: 2048 }) as any;
  expect(excerpt.status).toBe("available"); expect(excerpt.text).toContain("REPRODUCTION_ONLY_SENTINEL"); expect(excerpt.text).not.toContain("OVERVIEW_ONLY_SENTINEL"); expect(excerpt.focusMatched).toBe(true);
  expect(excerpt.contentPolicy).toBe("untrusted-reference-data"); expect(excerpt.use).toBe("private-public-reference-only"); expect(excerpt.sourceSha256).toMatch(/^[a-f0-9]{64}$/);
  expect(f.runtime.read({ reportId: "222", section: "description_0" })).toEqual({ status: "search_and_select_report_first" });
  expect(() => f.runtime.read({ reportId: "999", section: "description_0" })).toThrow("allowlist");
  f.store.finish("completed"); const report = verifyRun(f.store.id) as any; expect(report.eventSealVerified).toBe(true); expect(report.recordsSealVerified).toBe(true);
});

test("metadata-only is the configuration default and body attempts stay unavailable", async () => {
  const f = setup({ bodyAccess: "metadata-only" }); await f.observe(); f.runtime.search("111");
  const result = f.runtime.read({ reportId: "111", section: "description_0" }) as any;
  expect(result.status).toBe("unavailable"); expect(result.reason).toBe("body-export-disabled-metadata-only-mode"); expect(result.text).toBe("");
  const defaults = parseH1Config({ directory: f.archive.directory, reportIds: [111] }); expect(defaults.bodyAccess).toBe("metadata-only"); expect(defaults.exclusive).toBe(true); expect(defaults.maxSearchCalls).toBe(2); expect(defaults.maxReadCalls).toBe(2);
});

test("all-local can search the whole cached archive while cards remain bounded and bodies still require selection", async () => {
  const f = setup({ reportIds: "all-local" }); await f.observe();
  const defaults = parseH1Config({ directory: f.archive.directory }); expect(defaults.reportIds).toBe("all-local"); expect(defaults.bodyAccess).toBe("metadata-only");
  const one = f.runtime.search("authorization", 1) as any;
  expect(one.reports).toHaveLength(1); expect(one.totalMatches).toBe(3); expect(one.bodyIncluded).toBe(false); expect(Buffer.byteLength(JSON.stringify(one))).toBeLessThanOrEqual(2048);
  const outside = f.runtime.search("999", 1) as any; expect(outside.reports[0].id).toBe("999"); expect(JSON.stringify(outside)).not.toContain("OUTSIDE_ALLOWLIST_BODY_SENTINEL");
  const excerpt = f.runtime.read({ reportId: "999", section: "description_0", maxBytes: 2048 }) as any; expect(excerpt.status).toBe("available"); expect(excerpt.text).toContain("OUTSIDE_ALLOWLIST_BODY_SENTINEL");
});

test("baseline has no retrieval capability and configuration cannot enable network retrieval", () => {
  const f = setup();
  const baseline = new RunStore({ ...f.config, profile: "baseline" }); stores.add(baseline); paths.add(baseline.dir);
  expect(() => new H1Runtime(f.h1, baseline)).toThrow("Baseline");
  expect(() => parseH1Config({ reportIds: [111], fetchOnMiss: true })).toThrow("network"); expect(() => parseH1Config({ reportIds: [111, "111"] })).toThrow("Duplicate");
});

test("a preflight-only original run cannot invent reviewed protocol2 during resume", () => {
  const f = setup(), h1 = parseH1Config({ ...f.h1, reviewedBundle: { manifestPath: join(f.archive.directory, "must-not-open-reviewed.json"), sha256: "a".repeat(64) } });
  const config = { ...f.config, hackerone: h1 }, original = new RunStore(config); paths.add(original.dir);
  original.finish("failed"); original.close();
  const resumed = new RunStore(config, original.id); stores.add(resumed);
  expect(resumed.generation).toBe(2);
  expect(() => new H1Runtime(h1, resumed)).toThrow("protocol2 from the original generation");
  expect(resumed.get("h1_reference_evidence_version")).toBeNull();
});

test("default per-run limits enforce2 metadata searches and2 section reads", async () => {
  const f = setup(); await f.observe();
  f.runtime.search("111"); f.runtime.search("222");
  expect(f.runtime.search("authorization")).toEqual({ status: "reference_budget_exhausted" });
  expect((f.runtime.read({ reportId: "111", section: "description_0", focus: "overview" }) as any).status).toBe("available");
  expect((f.runtime.read({ reportId: "222", section: "description_0", focus: "overview" }) as any).status).toBe("available");
  expect(f.runtime.read({ reportId: "111", section: "description_0", focus: "impact" })).toEqual({ status: "reference_budget_exhausted" }); expect(state(f.store).searches).toBe(2); expect(state(f.store).reads).toBe(2);
});

test("case/whitespace duplicate queries and exact repeated chunks return only durable reference hashes", async () => {
  const f = setup(); await f.observe();
  const cards = f.runtime.search(" Authorization  ", 1), searchBytes = state(f.store).bytes;
  const repeated = f.runtime.search("authorization", 1) as any; expect(repeated.status).toBe("already_delivered"); expect(repeated.referenceSha256).toMatch(/^[a-f0-9]{64}$/); expect(state(f.store).bytes).toBe(searchBytes); expect(state(f.store).searches).toBe(1);
  const selected = (cards as any).reports[0].id, excerpt = f.runtime.read({ reportId: selected, section: "description_0", maxBytes: 2048 }) as any;
  const before = state(f.store), repeatedRead = f.runtime.read({ reportId: selected, section: "description_0", maxBytes: 4096 }) as any;
  expect(excerpt.status).toBe("available"); expect(repeatedRead.status).toBe("already_delivered"); expect(JSON.stringify(repeatedRead)).not.toContain("Owned"); expect(state(f.store).bytes).toBe(before.bytes); expect(state(f.store).reads).toBe(before.reads);
});

test("delivered bytes equal exact JSON payloads including envelopes and UTF8 rather than text length", async () => {
  const f = setup({ maxContextBytes: 3072 });
  save(f.archive, "111", "## Steps to reproduce\n" + "ç漢字🧪\\\"\n".repeat(1800));
  // Bind after cache modification: the existing runtime must reject drift.
  expect(() => f.runtime.search("111")).not.toThrow(); // Gate blocks before any source data is admitted.
  const freshStore = new RunStore(f.config); stores.add(freshStore); paths.add(freshStore.dir);
  const broker = new HttpBroker(f.config, freshStore, { transport: f.offline.targetTransport }); brokers.add(broker);
  const runtime = new H1Runtime(f.h1, freshStore);
  await broker.request({ target: "offline-api", actor: "owner", path: "/meta", method: "GET" }, "researcher", newId("h1_bytes"));
  const cards = runtime.search("111", 1), excerpt = runtime.read({ reportId: "111", section: "description_0", focus: "reproduction", maxBytes: 2048 }) as any;
  expect(excerpt.status).toBe("available"); expect(excerpt.truncated).toBe(true); expect(Buffer.byteLength(JSON.stringify(excerpt))).toBeLessThanOrEqual(2048);
  const exact = Buffer.byteLength(JSON.stringify(cards)) + Buffer.byteLength(JSON.stringify(excerpt)); expect(state(freshStore).bytes).toBe(exact); expect(exact).toBeLessThanOrEqual(3072); expect(state(freshStore).bytes).toBeGreaterThan(excerpt.text.length);
});

test("insufficient remaining serialized budget returns a short denial without source text", async () => {
  const f = setup({ maxContextBytes: 1024 }); await f.observe(); const cards = f.runtime.search("111", 1) as any;
  expect(cards.bodyIncluded).toBe(false); const result = f.runtime.read({ reportId: "111", section: "description_0" }) as any;
  expect(result.status).toBe("reference_budget_exhausted"); expect(JSON.stringify(result)).not.toContain("SENTINEL"); expect(state(f.store).bytes).toBeLessThanOrEqual(1024);
});

test("resume preserves counters/selections/dedup but old-generation receipts do not unlock a new read", async () => {
  const f = setup(); await f.observe(); f.runtime.search("111");
  const prior = state(f.store), id = f.store.id; f.broker.close(); brokers.delete(f.broker); f.store.close(); stores.delete(f.store);
  const resumed = new RunStore(f.config, id); stores.add(resumed); const runtime = new H1Runtime(f.h1, resumed);
  expect(resumed.generation).toBe(2); expect(state(resumed)).toEqual(prior);
  expect(runtime.search("111")).toEqual({ status: "observe_target_first" });
  expect(runtime.search("222")).toEqual({ status: "observe_target_first" }); expect(runtime.read({ reportId: "111", section: "description_0" })).toEqual({ status: "observe_target_first" });
  const broker = new HttpBroker(f.config, resumed, { transport: f.offline.targetTransport }); brokers.add(broker);
  await broker.request({ target: "offline-api", actor: "owner", path: "/meta", method: "GET" }, "researcher", newId("h1_resume"));
  expect((runtime.search("111") as any).status).toBe("already_delivered"); expect((runtime.search("222") as any).kind).toBe("h1-metadata-cards"); expect(runtime.search("authorization")).toEqual({ status: "reference_budget_exhausted" }); expect(state(resumed).searches).toBe(2);
});

test("chunk digest dedup survives resume even when a different focus selects identical source bytes", async () => {
  const f = setup(); await f.observe(); f.runtime.search("222");
  const first = f.runtime.read({ reportId: "222", section: "description_0", focus: "overview", maxBytes: 2048 }) as any, before = state(f.store), id = f.store.id;
  expect(first.status).toBe("available");
  f.broker.close(); brokers.delete(f.broker); f.store.close(); stores.delete(f.store);
  const resumed = new RunStore(f.config, id); stores.add(resumed); const runtime = new H1Runtime(f.h1, resumed), broker = new HttpBroker(f.config, resumed, { transport: f.offline.targetTransport }); brokers.add(broker);
  await broker.request({ target: "offline-api", actor: "owner", path: "/meta", method: "GET" }, "researcher", newId("h1_chunk_resume"));
  const repeated = runtime.read({ reportId: "222", section: "description_0", focus: "conditions", maxBytes: 2048 }) as any;
  expect(repeated.status).toBe("already_delivered"); expect(repeated.text).toBeUndefined(); expect(state(resumed).bytes).toBe(before.bytes); expect(state(resumed).reads).toBe(2);
});

test("archive changes block new retrievals and constructor resume rebinding", async () => {
  const f = setup(); await f.observe(); f.runtime.search("111");
  save(f.archive, "222", "Changed source body requiring a fresh run.");
  expect(() => f.runtime.search("111")).toThrow("archive changed");
  expect(() => f.runtime.search("222")).toThrow("archive changed"); expect(() => f.runtime.read({ reportId: "111", section: "description_0" })).toThrow("archive changed");
  const id = f.store.id; f.broker.close(); brokers.delete(f.broker); f.store.close(); stores.delete(f.store);
  const resumed = new RunStore(f.config, id); stores.add(resumed); expect(() => new H1Runtime(f.h1, resumed)).toThrow("archive changed");
});

test("query and section selectors cannot become source URLs, filesystem selectors or arbitrary exports", async () => {
  const f = setup(); await f.observe(); f.runtime.search("111");
  expect(() => f.runtime.search("x".repeat(257))).toThrow(); expect(() => f.runtime.search("authorization", 6)).toThrow();
  expect(() => f.runtime.read({ reportId: "111", section: "../../raw" })).toThrow(); expect(() => f.runtime.read({ reportId: "111", section: "description_0", focus: "all" as any })).toThrow();
  expect(() => f.runtime.read({ reportId: "111", section: "description_0", maxBytes: 5000 })).toThrow(); expect(() => f.runtime.read({ reportId: "https://hackerone.com/reports/111", section: "description_0" })).toThrow(); expect(f.offline.statistics.networkCalls).toBe(0);
});

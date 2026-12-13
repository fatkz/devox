import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { HttpBroker } from "../src/broker";
import { parseH1Config, type H1Config } from "../src/h1-config";
import { normalizeH1Report } from "../src/h1-format";
import { H1MarkdownStore, importH1MarkdownBatch } from "../src/h1-markdown";
import { H1Runtime, h1ReferenceFingerprint } from "../src/h1-runtime";
import { H1Store } from "../src/h1-store";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { directory, inside, newId, readProject, sha256, STATE } from "../src/paths";
import { verifyRun } from "../src/report";
import { RunStore } from "../src/store";
import type { RunConfig } from "../src/types";

// Synthetic local reference files and an injected offline target adapter around
// real RunStore/session/broker receipts. No sockets, source HTTP, model or DB ingestion.
const stores = new Set<RunStore>(), brokers = new Set<HttpBroker>(), paths = new Set<string>(), programs = new Set<string>();
const beforeEnv = new Map<string, string | undefined>();
afterEach(() => {
  for (const broker of brokers) broker.close(); brokers.clear(); for (const store of stores) store.close(); stores.clear();
  for (const path of paths) rmSync(path, { recursive: true, force: true }); paths.clear();
  for (const [key, value] of beforeEnv) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } beforeEnv.clear();
  if (programs.size) { const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true }); try { for (const program of programs) { db.query("DELETE FROM dispatches WHERE program=?").run(program); db.query("DELETE FROM policies WHERE program=?").run(program); } } finally { db.close(); programs.clear(); } }
});
function markdown(id: string, body = `# Authorization converted report ${id}\r\nReport URL: https://hackerone.com/reports/${id}\r\n## Overview\r\nUNREQUESTED_MD_OVERVIEW_${id}\r\n## Steps to reproduce\r\nMD_REPRODUCTION_${id}: compare owned accounts.\r\n` + "ç漢字 source detail ".repeat(800)) {
  return { index: 0, path: `reports/${id}.md`, gitBlobSha1: createHash("sha1").update(`blob ${Buffer.byteLength(body)}\0`).update(body).digest("hex"), expectedBytes: Buffer.byteLength(body), body };
}
function primary(archive: H1Store, id: string, availability: "full" | "blocked" | "private" | "metadata_only" = "full") {
  const body = JSON.stringify({ id, public: availability === "private" ? false : true, title: `Authorization primary report ${id}`, ...(availability === "full" ? { vulnerability_information: "PRIMARY_JSON_SOURCE_SENTINEL" } : {}) });
  archive.recordFetch({ reportId: id, raw: body, normalized: normalizeH1Report(id, { body, fetch: { url: `https://hackerone.com/reports/${id}.json`, checkedAt: new Date().toISOString(), statusCode: availability === "blocked" ? 403 : 200, transport: "synthetic-test" } }) });
}
function setup(options: Partial<H1Config> & { primary223?: "blocked" | "private" | "metadata_only" } = {}) {
  const root = directory(`.state/harness/tests/${newId("h1converted")}`), archiveDirectory = directory(join(root, "archive")); paths.add(root);
  const batchPath = join(root, "batch.jsonl"), manifestPath = join(root, "manifest.json"), entries = [markdown("222"), markdown("223")].map((entry, index) => ({ ...entry, index }));
  const manifest = { schemaVersion: 1, repository: "ajaysenr/HackerOne-Disclosed-Reports", commit: "a".repeat(40), treeSha: "b".repeat(40), truncated: false,
    files: entries.map(entry => ({ path: entry.path, sha: entry.gitBlobSha1, size: entry.expectedBytes, reportId: entry.path.slice(8, -3), canonicalReportUrl: `https://hackerone.com/reports/${entry.path.slice(8, -3)}` })) };
  writeFileSync(inside(batchPath), entries.map(entry => JSON.stringify(entry)).join("\n")); writeFileSync(inside(manifestPath), JSON.stringify(manifest));
  const markdownInput = { batchPath, manifestPath, directory: join(archiveDirectory, "markdown-references") }; importH1MarkdownBatch(markdownInput);
  const archive = new H1Store({ directory: archiveDirectory, bodyAccess: "private-reference" }); primary(archive, "111"); if (options.primary223) primary(archive, "223", options.primary223);
  const offline = createOfflineSystemFixture("fixed");
  for (const [key, value] of Object.entries(offline.env)) { if (!beforeEnv.has(key)) beforeEnv.set(key, process.env[key]); process.env[key] = value; }
  const { primary223, ...h1Options } = options;
  const h1 = parseH1Config({ directory: archiveDirectory, reportIds: "all-local", bodyAccess: "private-reference", ...h1Options });
  const config: RunConfig = { ...offline.config, profile: "rag", cases: [], model: undefined, targetState: undefined, labReset: undefined, hackerone: h1 };
  const store = new RunStore(config); stores.add(store); paths.add(store.dir); programs.add(config.programId); store.event("synthetic_converted_h1_runtime_fixture", { noNetworkOrModelUsed: true });
  const broker = new HttpBroker(config, store, { transport: offline.targetTransport }); brokers.add(broker);
  return { archive, entries, manifest, markdownInput, offline, h1, config, store, broker, runtime: new H1Runtime(h1, store),
    observe: () => broker.request({ target: "offline-api", actor: "owner", path: "/meta", method: "GET" }, "researcher", newId("converted_observation")) };
}
const budget = (store: RunStore): any => JSON.parse(store.get("h1_context_budget")!);
const sources = (store: RunStore): string => join(store.dir, "evidence", "h1-sources");

test("functional observation then selected converted card yields a lazy labeled excerpt and exact original run-local source proof", async () => {
  const f = setup();
  expect(f.runtime.search("222", 1)).toEqual({ status: "observe_target_first" }); expect(existsSync(sources(f.store))).toBe(false);
  await f.observe();
  expect(f.runtime.read({ reportId: "222", section: "mirror_markdown_0" })).toEqual({ status: "search_and_select_report_first" });
  const cards = f.runtime.search("222", 1) as any; expect(cards.reports[0].sourceBasis).toBe("historical-converted-markdown"); expect(cards.reports[0].availability).toBe("converted_mirror_excerpt"); expect(cards.reports[0].sections[0].id).toBe("mirror_markdown_0"); expect(cards.bodyIncluded).toBe(false); expect(JSON.stringify(cards)).not.toContain("MD_REPRODUCTION"); expect(existsSync(sources(f.store))).toBe(false);
  const read = f.runtime.read({ reportId: "222", section: "mirror_markdown_0", focus: "reproduction", maxBytes: 2048 }) as any;
  expect(read.status).toBe("available"); expect(read.sourceBasis).toBe("historical-converted-markdown"); expect(read.availability).toBe("converted_mirror_excerpt"); expect(read.text).toContain("MD_REPRODUCTION_222"); expect(read.text).not.toContain("UNREQUESTED_MD_OVERVIEW"); expect(read.truncated).toBe(true); expect(read.excerptSha256).toBe(sha256(read.text)); expect(read.sourceSha256).toBe(sha256(f.entries[0].body));
  const sourcePath = join(sources(f.store), `222.${read.sourceSha256}.md`); expect(readFileSync(inside(sourcePath)).toString("utf8")).toBe(f.entries[0].body);
  const metadataName = readdirSync(inside(sources(f.store))).find(name => name.includes(read.sourceSha256) && name.endsWith(".provenance.json"))!;
  const provenance = JSON.parse(readProject(join(sources(f.store), metadataName))); expect(provenance.reportId).toBe("222"); expect(provenance.sourceSha256).toBe(read.sourceSha256); expect(provenance.sourceBasis).toBe("historical-converted-markdown"); expect(provenance.mirror.path).toBe("reports/222.md"); expect(provenance.rights.sharedCorpusEligible).toBe(false); expect(provenance.representation).toContain("not-target-finding-proof");
  expect(readdirSync(inside(sources(f.store))).filter(name => name.endsWith(".md"))).toHaveLength(1); expect(f.offline.statistics.networkCalls).toBe(0);
  f.store.finish("completed"); const report = verifyRun(f.store.id) as any; expect(report.recordsSealVerified).toBe(true); expect(report.eventSealVerified).toBe(true);
  writeFileSync(inside(sourcePath), "tampered copied source"); expect(() => verifyRun(f.store.id)).toThrow();
});

test("primary and converted metadata cards share one serialized retrieval budget and source snapshots stay out of model payloads", async () => {
  const f = setup({ maxContextBytes: 3072 }); await f.observe();
  const cards = f.runtime.search("authorization", 2) as any;
  expect(cards.reports).toHaveLength(2); expect(cards.reports.some((card: any) => card.sourceBasis === "historical-converted-markdown")).toBe(true); expect(cards.reports.some((card: any) => card.id === "111")).toBe(true); expect(cards.bytes).toBe(Buffer.byteLength(JSON.stringify(cards))); expect(cards.bytes).toBeLessThanOrEqual(2048);
  const converted = cards.reports.find((card: any) => card.sourceBasis === "historical-converted-markdown"), read = f.runtime.read({ reportId: converted.id, section: "mirror_markdown_0", focus: "reproduction", maxBytes: 2048 }) as any;
  expect(read.status).toBe("available"); expect(Buffer.byteLength(JSON.stringify(read))).toBeLessThanOrEqual(2048); expect(read.text.length).toBeLessThan(f.entries[0].body.length);
  const sum = Buffer.byteLength(JSON.stringify(cards)) + Buffer.byteLength(JSON.stringify(read)); expect(budget(f.store).bytes).toBe(sum); expect(sum).toBeLessThanOrEqual(3072); expect(budget(f.store).reads).toBe(1);
  expect(f.runtime.read({ reportId: converted.id, section: "mirror_markdown_0", focus: "overview", maxBytes: 2048 })).toEqual({ status: "reference_budget_exhausted" });
});

test("metadata-only converted reads never snapshot or reveal the original Markdown body", async () => {
  const f = setup({ bodyAccess: "metadata-only" }); await f.observe(); f.runtime.search("222", 1);
  const read = f.runtime.read({ reportId: "222", section: "mirror_markdown_0", maxBytes: 2048 }) as any;
  expect(read.status).toBe("unavailable"); expect(read.reason).toContain("metadata-only"); expect(read.text).toBe(""); expect(JSON.stringify(read)).not.toContain("MD_REPRODUCTION"); expect(existsSync(sources(f.store))).toBe(false);
});

test.each(["blocked", "private", "metadata_only"] as const)("any latest primary JSON (%s) suppresses converted cards and old Markdown read fallback", async availability => {
  const f = setup({ primary223: availability }); await f.observe();
  const cards = f.runtime.search("223", 1) as any; expect(cards.reports).toHaveLength(1); expect(cards.reports[0].availability).toBe(availability); expect(cards.reports[0].sections).toHaveLength(0); expect(cards.reports[0].sourceBasis).not.toBe("historical-converted-markdown");
  expect(f.runtime.read({ reportId: "223", section: "mirror_markdown_0", maxBytes: 2048 })).toEqual({ status: "primary_version_present_no_converted_fallback" });
  const primaryRead = f.runtime.read({ reportId: "223", section: "description_0", maxBytes: 2048 }) as any; expect(primaryRead.status).toBe("unavailable"); expect(primaryRead.text).toBe(""); expect(existsSync(sources(f.store))).toBe(false);
});

test("a newly recorded primary denial invalidates already-selected converted state", async () => {
  const f = setup(); await f.observe(); f.runtime.search("223", 1); primary(f.archive, "223", "blocked");
  expect(() => f.runtime.read({ reportId: "223", section: "mirror_markdown_0", maxBytes: 2048 })).toThrow("archive changed"); expect(existsSync(sources(f.store))).toBe(false);
});

test("converted source changes affect combined fingerprints and refuse mid-run or resumed rebind", async () => {
  const f = setup(); await f.observe(); f.runtime.search("222", 1); const before = h1ReferenceFingerprint(f.h1), changed = markdown("222", "# Authorization changed converted report\nURL: https://hackerone.com/reports/222\n## Impact\nChanged source.\n");
  f.entries[0] = changed; f.manifest.files[0].sha = changed.gitBlobSha1; f.manifest.files[0].size = changed.expectedBytes; f.manifest.commit = "d".repeat(40);
  writeFileSync(inside(f.markdownInput.batchPath), f.entries.map(entry => JSON.stringify(entry)).join("\n")); writeFileSync(inside(f.markdownInput.manifestPath), JSON.stringify(f.manifest)); importH1MarkdownBatch(f.markdownInput);
  expect(new H1MarkdownStore({ directory: f.markdownInput.directory }).latest("222")!.sourceSha256).toBe(sha256(changed.body)); expect(h1ReferenceFingerprint(f.h1)).not.toBe(before);
  expect(() => f.runtime.search("222", 1)).toThrow("archive changed"); expect(() => f.runtime.read({ reportId: "222", section: "mirror_markdown_0", maxBytes: 2048 })).toThrow("archive changed");
  const id = f.store.id; f.broker.close(); brokers.delete(f.broker); f.store.close(); stores.delete(f.store);
  const resumed = new RunStore(f.config, id); stores.add(resumed); expect(() => new H1Runtime(f.h1, resumed)).toThrow("archive changed");
});

test("tiny remaining merge budgets terminate with bounded cards or denial without injecting source text", async () => {
  const f = setup({ maxContextBytes: 1024 }); await f.observe();
  const primaryCards = f.runtime.search("111", 1) as any, convertedCards = f.runtime.search("222", 1) as any;
  expect(Buffer.byteLength(JSON.stringify(primaryCards))).toBeLessThanOrEqual(1024); expect(Buffer.byteLength(JSON.stringify(convertedCards))).toBeLessThanOrEqual(1024); expect(budget(f.store).bytes).toBeLessThanOrEqual(1024); expect(JSON.stringify(convertedCards)).not.toContain("MD_REPRODUCTION");
});

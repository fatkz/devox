import { afterEach, expect, spyOn, test } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import * as fs from "node:fs";
import { dirname, join } from "node:path";
import { parseConfig } from "../src/config";
import { parseH1Config } from "../src/h1-config";
import { normalizeH1Report } from "../src/h1-format";
import { previewReviewedH1, type ReviewedH1Preview } from "../src/h1-reviewed-preview";
import { ReviewedH1Reader } from "../src/h1-reviewed-reader";
import { H1Store } from "../src/h1-store";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { inside, sha256 } from "../src/paths";
import { createReviewedFixture } from "./helpers/h1-reviewed-fixture";

// Explicit operator inspection of synthetic approved records. No model/target
// transport is invoked; inputs are only read by the preview backend.
const fixtures = new Set<ReturnType<typeof createReviewedFixture>>(), restorers: (() => void)[] = [];
afterEach(() => { for (const restore of restorers.splice(0)) restore(); for (const fixture of fixtures) fixture.cleanup(); fixtures.clear(); });
function setup(bodyAccess: "metadata-only" | "private-reference" = "metadata-only", reportIds: string[] = ["111"]) {
  const f = createReviewedFixture(); fixtures.add(f); f.card.facts.preconditions = { value: "Owned synthetic actor only.", basis: "direct", evidenceKeys: ["e1"], note: null };
  const pin = f.admit(), offline = createOfflineSystemFixture("fixed"), archive = new H1Store({ directory: join(f.root, "cache"), bodyAccess: "private-reference" });
  const hackerone = parseH1Config({ directory: archive.directory, reportIds, reviewedBundle: pin, bodyAccess });
  const config = parseConfig({ ...offline.config, profile: "rag", cases: [], labReset: undefined, targetState: undefined, hackerone });
  let sequence = 0;
  const save = (body: string) => archive.recordFetch({ reportId: "111", raw: body, normalized: normalizeH1Report("111", { body, fetch: {
    url: "https://hackerone.com/reports/111.json", checkedAt: `2026-10-26T00:00:${String(++sequence).padStart(2, "0")}.000Z`, statusCode: 200, transport: "synthetic-test",
  } }) });
  return { f, pin, offline, archive, config, save };
}
function inventory(...roots: string[]): Record<string, string> {
  const result: Record<string, string> = {};
  const visit = (path: string) => { for (const entry of readdirSync(path, { withFileTypes: true })) { const child = join(path, entry.name); if (entry.isDirectory()) visit(child); else if (entry.isFile()) result[child] = sha256(readFileSync(child)); } };
  for (const root of roots) visit(root); return result;
}
function flags(result: ReviewedH1Preview): void {
  expect(result.kind).toBe("h1-reviewed-operator-preview"); expect(result.modelCalls).toBe(0); expect(result.targetRequests).toBe(0); expect(result.sourceNetworkRequests).toBe(0);
  expect(result.runCreated).toBe(false); expect(result.modelToolAuthorityGranted).toBe(false);
  expect(result.resultBytes).toBe(Buffer.byteLength(JSON.stringify(result.result))); expect(result.resultBytes).toBeLessThanOrEqual(result.maxResultBytes);
  expect(result.previewBytes).toBe(Buffer.byteLength(JSON.stringify(result))); expect(result.previewBytes).toBeGreaterThan(result.resultBytes);
}

test("default operator search/read preserve configured metadata-only and write no input files", () => {
  const f = setup(), before = inventory(f.f.root, dirname(inside(f.pin.manifestPath))), reader = new ReviewedH1Reader({ ...f.pin, bodyAccess: "metadata-only" });
  const search = previewReviewedH1({ config: f.config, query: "synthetic" }); flags(search); expect(search.result).toEqual(reader.search({ query: "synthetic", limit: 3, maxBytes: 2048 }));
  expect(search.status).toBe("available"); expect(search.result.reports[0].id).toBe("111"); expect(search.maxResultBytes).toBe(2048);
  const read = previewReviewedH1({ config: f.config, reportId: "111" }); flags(read); expect(read.status).toBe("unavailable"); expect(read.result.reason).toBe("body-export-disabled-metadata-only-mode");
  expect(inventory(f.f.root, dirname(inside(f.pin.manifestPath)))).toEqual(before); expect(f.offline.statistics.modelCallbacks).toBe(0); expect(f.offline.statistics.targetCallbacks).toBe(0);
});

test("explicit private-reference inspection equals the whole-fact reader without resolving model credentials", () => {
  const f = setup("private-reference"); Object.defineProperty(f.config, "model", { get() { throw new Error("Preview must not read model configuration or credentials"); } });
  const result = previewReviewedH1({ config: f.config, reportId: "111", focus: "conditions", maxBytes: 4096 }); flags(result);
  const reader = new ReviewedH1Reader({ ...f.pin, bodyAccess: "private-reference" }); expect(result.result).toEqual(reader.read({ reportId: "111", section: "reviewed_report_0", focus: "conditions", maxBytes: 4096 }));
  expect(result.status).toBe("available"); expect(result.result.view.facts.preconditions).toEqual(f.f.card.facts.preconditions); expect(result.result.semanticVerified).toBe(false); expect(result.bodyAccess).toBe("private-reference");
});

test("configured ID scope and current private or revised raw sources suppress approved previews", () => {
  const scoped = setup("private-reference", ["222"]); expect(previewReviewedH1({ config: scoped.config, query: "synthetic" }).result.reports).toHaveLength(0);
  expect(() => previewReviewedH1({ config: scoped.config, reportId: "111" })).toThrow("allowlist");
  for (const privacy of [true, false]) {
    const f = setup("private-reference"); f.save(f.f.raws.get(f.f.sources[0].sourceId)!.toString("utf8")); expect(previewReviewedH1({ config: f.config, reportId: "111" }).status).toBe("available");
    f.save(JSON.stringify({ id: "111", public: !privacy, title: "Changed synthetic state", vulnerability_information: "CURRENT_RAW_REVISION_NOT_FOR_PREVIEW" }));
    const search = previewReviewedH1({ config: f.config, query: "synthetic" }), read = previewReviewedH1({ config: f.config, reportId: "111" });
    expect(search.result.reports).toHaveLength(0); expect(read.status).toBe("unavailable"); expect(read.result.reason).toBe("current_source_requires_new_review"); expect(JSON.stringify(read)).not.toContain("CURRENT_RAW_REVISION_NOT_FOR_PREVIEW");
  }
});

test("baseline touches neither H1 nor model fields while invalid or inapplicable flags still reject", () => {
  const f = setup(), config = { ...f.config, profile: "baseline" as const };
  Object.defineProperty(config, "hackerone", { get() { throw new Error("Baseline must not open any archive or bundle"); } });
  Object.defineProperty(config, "model", { get() { throw new Error("Baseline preview must not resolve a provider"); } });
  const result = previewReviewedH1({ config, query: "synthetic" }); flags(result); expect(result.status).toBe("baseline-no-retrieval"); expect(result.result.status).toBe("unavailable"); expect(Object.hasOwn(result, "referenceFingerprint")).toBe(false);
  for (const fields of [{ query: "x", limit: NaN }, { query: "x", limit: Infinity }, { query: "x", limit: 6 }, { query: "x", maxBytes: 2049 },
    { query: "x", focus: "overview" }, { query: "x", cursor: "invalid" }, { reportId: "111", limit: 1 }, { reportId: "111", maxBytes: 1023 }, { reportId: "111", maxBytes: 4097 },
    { query: "x", reportId: "111" }, { reportId: "111", bodyAccess: "private-reference" }]) expect(() => previewReviewedH1({ config, ...fields } as any)).toThrow(/preview:/);
});

test("nonbaseline invalid bundle pins fail closed without creating a run or resolving a provider", () => {
  const f = setup(), config = { ...f.config, hackerone: { ...f.config.hackerone!, reviewedBundle: { ...f.pin, sha256: "0".repeat(64) } } };
  Object.defineProperty(config, "model", { get() { throw new Error("Preview must not resolve a provider"); } });
  expect(() => previewReviewedH1({ config, query: "synthetic" })).toThrow("manifest-pin-mismatch");
  expect(f.offline.statistics.networkCalls).toBe(0); expect(f.offline.statistics.modelCallbacks).toBe(0); expect(f.offline.statistics.targetCallbacks).toBe(0);
});

test("a current-source change between preview selection and final fingerprint prevents returning stale data", () => {
  const f = setup("private-reference"), original = ReviewedH1Reader.prototype.search;
  const mocked = spyOn(ReviewedH1Reader.prototype, "search").mockImplementation(function(input) {
    const result = original.call(this, input); f.save(JSON.stringify({ id: "111", public: false, title: "Private after selection" })); return result;
  }); restorers.push(() => mocked.mockRestore());
  expect(() => previewReviewedH1({ config: f.config, query: "synthetic" })).toThrow("reference inputs changed");
});

test("bundle mutation after view selection prevents an operator preview from escaping", () => {
  const f = setup("private-reference");
  const rawPath = join(dirname(inside(f.pin.manifestPath)), `raw/${f.f.sources[0].sourceId}.bin`);
  const originalRead = ReviewedH1Reader.prototype.read;
  const observed = spyOn(ReviewedH1Reader.prototype, "read").mockImplementation(function(input) {
    const result = originalRead.call(this, input), bytes = fs.readFileSync(rawPath), stat = fs.statSync(rawPath);
    bytes[bytes.length - 1] ^= 1; fs.writeFileSync(rawPath, bytes); fs.utimesSync(rawPath, stat.atime, stat.mtime);
    return result;
  });
  try { expect(() => previewReviewedH1({ config: f.config, reportId: "111" })).toThrow("member-mismatch"); }
  finally { observed.mockRestore(); }
});

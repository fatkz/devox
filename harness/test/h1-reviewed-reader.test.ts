import { afterEach, expect, test } from "bun:test";
import { readFileSync, writeFileSync } from "node:fs";
import { ReviewedH1Reader, recomputeReviewedH1Read } from "../src/h1-reviewed-reader";
import { verifyReviewedH1Subset } from "../src/h1-reviewed-bundle";
import { canonicalStaging } from "../src/h1-staging-schema";
import { inside, sha256 } from "../src/paths";
import { createReviewedFixture } from "./helpers/h1-reviewed-fixture";

// Admission-backed synthetic control data only: no real report interpretation,
// network/model/SQL/OMP work or executable source payloads.
const fixtures = new Set<ReturnType<typeof createReviewedFixture>>();
afterEach(() => { for (const fixture of fixtures) fixture.cleanup(); fixtures.clear(); });
const make = () => { const fixture = createReviewedFixture(); fixtures.add(fixture); return fixture; };
const input = { reportId: "111", section: "reviewed_report_0" as const, maxBytes: 4096 };
const fact = (value: string, key = "e1", note: string | null = null) => ({ value, basis: "direct", evidenceKeys: [key], note });
function decodedSubset(wire: Record<string, any>): any {
  const { manifestBase64, reviewBase64, reviewChecksumBase64, validationBase64, validationChecksumBase64, sources, sourceManifests, ...metadata } = wire;
  return { ...metadata, manifestBytes: Buffer.from(manifestBase64, "base64"), reviewBytes: Buffer.from(reviewBase64, "base64"), reviewChecksumBytes: Buffer.from(reviewChecksumBase64, "base64"),
    validationBytes: Buffer.from(validationBase64, "base64"), validationChecksumBytes: Buffer.from(validationChecksumBase64, "base64"),
    sources: sources.map((source: any) => ({ sourceId: source.sourceId, raw: Buffer.from(source.rawBase64, "base64") })), sourceManifests: sourceManifests.map((source: any) => ({ sha256: source.sha256, raw: Buffer.from(source.rawBase64, "base64") })) };
}

test("metadata-only default exposes approved compact cards but no whole facts or portable source export", () => {
  const f = make(), pin = f.admit(), reader = new ReviewedH1Reader(pin), cards = reader.search({ query: "synthetic" });
  expect(reader.fingerprint()).toBe(pin.sha256); expect(reader.reportIds()).toEqual(["111"]); expect(reader.sourceHashes("111")).toEqual([f.sources[0].sourceSha256]);
  expect(cards.kind).toBe("h1-metadata-cards"); expect(cards.bodyIncluded).toBe(false); expect(cards.reports).toHaveLength(1); expect(cards.reports[0].id).toBe("111");
  expect(cards.reports[0].sourceBasis).toBe("operator-approved-derived-data"); expect(cards.reports[0].semanticVerified).toBe(false);
  expect(JSON.stringify(cards)).not.toContain("facts"); expect(JSON.stringify(cards)).not.toContain("ç漢字");
  const result = reader.read(input); expect(result.status).toBe("unavailable"); expect(result.reason).toBe("body-export-disabled-metadata-only-mode"); expect(() => reader.getProofSnapshot(input)).toThrow("available private-reference");
});

test("focus returns whole approved facts and only their used evidence aliases without rewriting source-like text", () => {
  const f = make(); f.card.evidence.push({ key: "e2", fragmentId: f.fragments[0].fragmentId });
  f.card.facts.rootCause = fact("Synthetic mechanism ç漢字\r\n", "e1", "Exact synthetic note.");
  f.card.facts.sourceReproduction = fact("INERT SOURCE DATA\r\n```sh\r\necho never-executed\r\n```\r\n", "e2");
  f.card.facts.sourceImpact = fact("Synthetic source impact only.", "e2");
  const reader = new ReviewedH1Reader({ ...f.admit(), bodyAccess: "private-reference" });
  const overview = reader.read(input); expect(overview.status).toBe("available"); expect(overview.view.facts.rootCause).toEqual(f.card.facts.rootCause);
  expect(overview.evidence.map((entry: any) => entry.key)).toEqual(["e1"]); expect(overview.view.unknownFields).toContain("vulnerabilityFamily");
  expect(overview.viewSha256).toBe(sha256(canonicalStaging(overview.view))); expect(overview.cardSha256).toBe(sha256(canonicalStaging(f.card)));
  const reproduction = reader.read({ ...input, focus: "reproduction" }); expect(reproduction.view.facts.sourceReproduction).toEqual(f.card.facts.sourceReproduction); expect(reproduction.evidence.map((entry: any) => entry.key)).toEqual(["e2"]);
  const impact = reader.read({ ...input, focus: "impact" }); expect(Object.keys(impact.view.facts)).toEqual(["sourceImpact"]); expect(impact.semanticVerified).toBe(false);
  expect(impact.reviewKind).toBe("operator-declared-not-identity-attested"); expect(impact.use).toBe("private-public-reference-only"); expect(impact.contentPolicy).toBe("untrusted-reference-data");
  expect(Object.hasOwn(impact, "text")).toBe(false); expect(Object.hasOwn(impact, "methods")).toBe(false); expect(Object.hasOwn(impact, "actions")).toBe(false);
});

test("lexical search uses approved search-card metadata only, eligibility and report filters, with exact total byte budget", () => {
  const f = make(); f.card.facts.rootCause = fact("FACT_ONLY_NOT_SEARCHABLE_SENTINEL"); const reader = new ReviewedH1Reader({ ...f.admit(), bodyAccess: "private-reference" });
  expect(reader.search({ query: "FACT_ONLY_NOT_SEARCHABLE_SENTINEL" }).totalMatches).toBe(0); expect(reader.search({ query: "candidate" }).totalMatches).toBe(0);
  expect(reader.search({ query: "synthetic", reportIds: ["222"] }).reports).toHaveLength(0);
  const checked: string[] = []; expect(reader.search({ query: "synthetic", isEligible: reportId => { checked.push(reportId); return false; } }).reports).toHaveLength(0); expect(checked).toEqual(["111"]);
  for (const maximum of [256, 512, 2048]) { const result = reader.search({ query: "synthetic", maxBytes: maximum }); expect(Buffer.byteLength(JSON.stringify(result))).toBeLessThanOrEqual(maximum); expect(result.bytes).toBe(Buffer.byteLength(JSON.stringify(result))); }
  const result = reader.search({ query: "synthetic" }); result.reports[0].keywords.push("mutated caller data"); expect(reader.search({ query: "mutated caller data" }).totalMatches).toBe(0);
});

test("whole-fact pagination terminates, preserves exact facts and binds every cursor to bundle/card/focus", () => {
  const f = make(), fields = ["summary", "vulnerabilityFamily", "affectedComponent", "rootCause", "trustBoundary", "operation"];
  for (const field of fields) f.card.facts[field] = fact(field + ":" + "X".repeat(650));
  const reader = new ReviewedH1Reader({ ...f.admit(), bodyAccess: "private-reference" }), seen = new Set<string>(), cursors = new Set<string>();
  let cursor: string | undefined, pages = 0;
  do {
    const result = reader.read({ ...input, maxBytes: 3072, ...(cursor ? { cursor } : {}) }); expect(result.status).toBe("available");
    expect(result.bytes).toBe(Buffer.byteLength(JSON.stringify(result))); expect(result.bytes).toBeLessThanOrEqual(3072); expect(cursors.has(result.cursor)).toBe(false); cursors.add(result.cursor);
    for (const [field, value] of Object.entries(result.view.facts)) { expect(value).toEqual(f.card.facts[field]); expect(seen.has(field)).toBe(false); seen.add(field); }
    cursor = result.nextCursor ?? undefined; if (++pages > 8) throw new Error("Reviewed fact cursor did not terminate");
  } while (cursor);
  expect(pages).toBeGreaterThan(1); expect([...seen].sort()).toEqual([...fields].sort());
});

test("oversized facts are omitted whole, unknown fields explicit and empty reads never loop", () => {
  const f = make(); f.card.facts.summary = fact("L".repeat(4096)); f.card.facts.rootCause = fact("Small complete synthetic fact.");
  const reader = new ReviewedH1Reader({ ...f.admit(), bodyAccess: "private-reference" }), result = reader.read(input);
  expect(result.status).toBe("available"); expect(Object.hasOwn(result.view.facts, "summary")).toBe(false); expect(result.omittedFields).toContain("summary"); expect(result.truncated).toBe(true); expect(result.nextCursor).toBeNull();
  expect(result.view.facts.rootCause).toEqual(f.card.facts.rootCause); expect(JSON.stringify(result)).not.toContain("L".repeat(100));
  const unknown = reader.read({ ...input, focus: "impact" }); expect(unknown.status).toBe("unavailable"); expect(unknown.reason).toBe("no-stated-facts-in-focus"); expect(unknown.unknownFields).toContain("sourceImpact"); expect(unknown.nextCursor).toBeNull();
  const tiny = reader.read({ ...input, maxBytes: 256 }); expect(tiny.status).toBe("unavailable"); expect(Buffer.byteLength(JSON.stringify(tiny))).toBeLessThanOrEqual(256);
});

test("invalid selectors and stale cursors cannot become method readers or arbitrary source exports", () => {
  const f = make(), pin = f.admit(), reader = new ReviewedH1Reader({ ...pin, bodyAccess: "private-reference" }), first = reader.read(input);
  expect(() => reader.read({ ...input, section: "method_candidate" as never })).toThrow("section"); expect(() => reader.read({ ...input, cursor: "../../raw" })).toThrow("cursor");
  expect(() => reader.read({ ...input, focus: "impact", cursor: first.cursor })).toThrow("cursor");
  expect(() => reader.read({ ...input, cursor: first.cursor.replace(/:[0-9]+$/, ":999") })).toThrow("cursor");
  expect(() => reader.read({ ...input, sourceBody: true } as any)).toThrow("unsupported"); expect(() => reader.search({ query: "x", limit: 6 })).toThrow("bounded"); expect(() => reader.search({ query: "x", reportIds: ["111", "111"] })).toThrow("duplicate");
  expect(() => reader.read({ ...input, maxBytes: 16385 })).toThrow("byte budget"); expect(() => new ReviewedH1Reader({ ...pin, sha256: "0".repeat(64) })).toThrow();
  const other = make(), another = new ReviewedH1Reader({ ...other.admit(), bodyAccess: "private-reference" }); expect(() => another.read({ ...input, cursor: first.cursor })).toThrow("cursor");
});

test("portable Base64 proof verifies and recomputes the exact read after all original bundle/staging/source files are removed", () => {
  const f = make(), pin = f.admit(), reader = new ReviewedH1Reader({ ...pin, bodyAccess: "private-reference" }), expected = reader.read(input), snapshot = reader.getProofSnapshot(input);
  expect(snapshot.kind).toBe("h1-reviewed-proof-snapshot"); expect(snapshot.bundle.manifestSha256).toBe(pin.sha256); expect(JSON.stringify(snapshot)).not.toContain('"type":"Buffer"');
  const copied = JSON.parse(JSON.stringify(snapshot)), subset = decodedSubset(copied.bundle); f.cleanup();
  const verified = verifyReviewedH1Subset(subset, pin.sha256); expect(verified.manifestSha256).toBe(pin.sha256);
  expect(recomputeReviewedH1Read(copied.readInput, copied.bundle, pin.sha256)).toEqual(expected); expect(copied.result).toEqual(expected);
  expect(subset.sources).toHaveLength(1); expect(sha256(subset.sources[0].raw)).toBe(f.sources[0].sourceSha256);
});

test("source hash indexes and returned views are detached while immutable bundle drift is rejected", () => {
  const f = make(), pin = f.admit(), reader = new ReviewedH1Reader({ ...pin, bodyAccess: "private-reference" }), index = reader.sourceHashIndex() as Map<string, string[]>;
  index.get("111")!.push("0".repeat(64)); index.set("999", ["f".repeat(64)]); expect(reader.sourceHashIndex().get("111")).toEqual([f.sources[0].sourceSha256]); expect(reader.reportIds()).toEqual(["111"]);
  const view = reader.read(input); view.view.facts.summary.value = "caller mutation"; expect(reader.read(input).view.facts.summary.value).toBe(f.card.facts.summary.value);
  const path = inside(pin.manifestPath); writeFileSync(path, readFileSync(path, "utf8") + "\n"); expect(() => reader.fingerprint()).toThrow(); expect(() => reader.read(input)).toThrow(); expect(() => reader.search({ query: "synthetic" })).toThrow();
});

import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { H1ConvertedStore, importH1ConvertedBatch, importH1MarkdownBatch } from "../src/h1-markdown";
import { H1TextStore, importH1TextBatch } from "../src/h1-text";
import { directory, inside, newId, readProject, sha256, writeExclusive } from "../src/paths";

// Mechanical source-format fixtures only: no interpretation, model, network,
// target execution, data acquisition or shared knowledge-database writes.
const repository = "aldaor/HackerOneReports", commit = "a".repeat(40), treeSha = "b".repeat(40);
function body(id = "123", summary = "\r\n# Source heading\r\n## Overview\r\nSOURCE_OVERVIEW\r\n## Steps to reproduce\r\nSOURCE_STEPS ç漢字\r\n## Impact\nSOURCE_IMPACT\n", fields: Record<string, string> = {}) {
  const headers = { ReportLink: `https://hackerone.com/reports/${id}`, WeaknessName: "Uninterpreted source label", Reporter: "https://hackerone.com/fixture", ReportedTo: "SourceProgram(raw-handle)", BountyAmount: "", Severity: "source-value", State: "Closed", DateOfDisclosure: "04.07.2019 8:02:31", ...fields };
  return Object.entries(headers).map(([key, value]) => `${key}:${value}\r\n`).join("") + "\r\nSummary:\r\n" + summary;
}
function entry(id = "123", source = body(id)) {
  return { index: 0, path: `SourceCategory/${id}.txt`, gitBlobSha1: createHash("sha1").update(`blob ${Buffer.byteLength(source)}\0`).update(source).digest("hex"), expectedBytes: Buffer.byteLength(source), body: source };
}
function fixture(initial = [entry()]) {
  const root = directory(`.state/harness/tests/${newId("h1text")}`), convertedDirectory = join(root, "converted"), batchPath = join(root, "batch.jsonl"), manifestPath = join(root, "manifest.json");
  const entries = initial.map((value, index) => ({ ...value, index })), manifest = { schemaVersion: 1, repository, commit, treeSha, truncated: false,
    files: entries.map(value => ({ path: value.path, sha: value.gitBlobSha1, size: value.expectedBytes, type: "blob", mode: "100644", reportId: value.path.match(/\/(\d+)\.txt$/)![1], canonicalReportUrl: `https://hackerone.com/reports/${value.path.match(/\/(\d+)\.txt$/)![1]}` })) };
  writeExclusive(batchPath, entries.map(value => JSON.stringify(value)).join("\n") + "\n"); writeExclusive(manifestPath, JSON.stringify(manifest));
  const input = { batchPath, manifestPath, directory: convertedDirectory };
  return { root, entries, manifest, input, store: (bodyAccess: "metadata-only" | "private-reference" = "private-reference") => new H1TextStore({ directory: convertedDirectory, bodyAccess }) };
}

test("approved TXT descriptor preserves original bytes, numeric identity and pinned provenance without original-description claims", () => {
  const f = fixture(), result = importH1TextBatch(f.input), record = f.store().latest(123)!;
  expect(result.imported).toBe(1); expect(result.kind).toBe("hackerone-converted-text-import"); expect(record.kind).toBe("hackerone-converted-text-reference"); expect(record.availability).toBe("converted_excerpt"); expect(record.sourceBasis).toBe("historical-converted-text");
  expect(record.sourceField).toBe("Summary"); expect(record.sections[0].id).toBe("mirror_text_0"); expect(record.sourceSha256).toBe(sha256(f.entries[0].body)); expect(record.gitBlobSha1).toBe(f.entries[0].gitBlobSha1); expect(record.manifestSha256).toBe(sha256(readProject(f.input.manifestPath)));
  expect(record.mirror).toEqual({ repository, commit, treeSha, path: "SourceCategory/123.txt" }); expect(record.paths.raw.endsWith(".txt")).toBe(true); expect(readFileSync(inside(record.paths.raw)).toString("utf8")).toBe(f.entries[0].body);
  expect(record.representation).toContain("source field Summary"); expect(record.representation).toContain("not original HackerOne JSON"); expect(record.rights.sharedCorpusEligible).toBe(false); expect(record.rights.redistributionAllowed).toBe(false);
});

test("headers split at first colon, preserve opaque source values, and do not infer disclosure or CWE/method facts", () => {
  const f = fixture(); importH1TextBatch(f.input); const record = f.store().latest(123)!;
  expect(record.sourceHeaders!.ReportLink).toBe("https://hackerone.com/reports/123"); expect(record.sourceHeaders!.Reporter).toBe("https://hackerone.com/fixture"); expect(record.sourceHeaders!.DateOfDisclosure).toBe("04.07.2019 8:02:31"); expect(record.sourceHeaders!.State).toBe("Closed");
  expect(record.metadata.title).toBe("Source heading"); expect(record.metadata.program).toBe("SourceProgram(raw-handle)"); expect(record.metadata.disclosedAt).toBeNull(); expect(record.detailsAvailability).toBe("unknown"); expect(record.programSummaryAvailability).toBe("unknown");
  expect(Object.hasOwn(record, "publicConfirmed")).toBe(false); expect(Object.hasOwn(record, "vulnClass")).toBe(false); expect(Object.hasOwn(record, "method")).toBe(false);
});

test("metadata-only is default, cards are compact source-tagged metadata and body requires explicit reference access", () => {
  const f = fixture(); importH1TextBatch(f.input);
  const cards = new H1TextStore({ directory: f.input.directory }).search({ query: "sourceprogram", limit: 1, maxBytes: 2048 }); expect(cards.reports).toHaveLength(1); expect(cards.bodyIncluded).toBe(false); expect(cards.reports[0].sourceBasis).toBe("historical-converted-text"); expect(cards.reports[0].sourceField).toBe("Summary"); expect(cards.reports[0].convertedContentAvailability).toBe("present"); expect(cards.reports[0].sections[0].id).toBe("mirror_text_0"); expect(JSON.stringify(cards)).not.toContain("SOURCE_STEPS"); expect(cards.bytes).toBe(Buffer.byteLength(JSON.stringify(cards)));
  const read = new H1TextStore({ directory: f.input.directory }).read({ reportId: 123, section: "mirror_text_0", maxBytes: 2048 }); expect(read.status).toBe("unavailable"); expect(read.reason).toContain("metadata-only"); expect(read.text).toBe("");
});

test("focus operates on original Summary bytes and does not return private archive header rows as body", () => {
  const f = fixture(); importH1TextBatch(f.input); const read = f.store().read({ reportId: 123, section: "mirror_text_0", focus: "reproduction", maxBytes: 3072 });
  expect(read.status).toBe("available"); expect(read.sourcePointer).toBe("raw-text"); expect(read.sourceField).toBe("Summary"); expect(read.text).toContain("SOURCE_STEPS"); expect(read.text).not.toContain("SOURCE_OVERVIEW"); expect(read.text).not.toContain("DateOfDisclosure:"); expect(read.text).not.toContain("ReportLink:"); expect(read.focusMatched).toBe(true); expect(read.excerptSha256).toBe(sha256(read.text));
  expect(Buffer.from(f.entries[0].body).subarray(read.startByte, read.endByte).toString("utf8")).toBe(read.text); expect(read.sourceSha256).toBe(sha256(f.entries[0].body)); expect(read.availability).toBe("converted_excerpt");
});

test("serialized UTF8 Summary paging reconstructs mixed newlines exactly without truncating code points", () => {
  const summary = "\r\n## Summary:\n" + 'ç漢字🧪\\"\r\n'.repeat(500), f = fixture([entry("123", body("123", summary))]); importH1TextBatch(f.input);
  let cursor: string | undefined, joined = "", count = 0;
  do { const read = f.store().read({ reportId: 123, section: "mirror_text_0", cursor, maxBytes: 2048 }); expect(read.status).toBe("available"); expect(read.bytes).toBe(Buffer.byteLength(JSON.stringify(read))); expect(read.bytes).toBeLessThanOrEqual(2048); expect(read.text).not.toContain("\ufffd"); joined += read.text; cursor = read.nextCursor ?? undefined; if (++count > 200) throw new Error("TXT paging made no bounded progress"); } while (cursor);
  expect(joined).toBe(summary); expect(count).toBeGreaterThan(1);
});

test("same source and manifest reuses immutable records and source changes alter shared fingerprints", () => {
  const f = fixture(); importH1TextBatch(f.input); const before = f.store().fingerprint(), id = f.store().latest(123)!.recordId;
  const again = importH1ConvertedBatch(f.input); expect(again.imported).toBe(0); expect(again.reused).toBe(1); expect(again.rawBytes).toBe(0); expect(f.store().latest(123)!.recordId).toBe(id); expect(f.store().fingerprint()).toBe(before); expect(readdirSync(inside(join(f.input.directory, "reports", "123", "records")))).toHaveLength(1);
  f.manifest.commit = "d".repeat(40); writeFileSync(inside(f.input.manifestPath), JSON.stringify(f.manifest)); expect(importH1TextBatch(f.input).imported).toBe(1); expect(f.store().fingerprint()).not.toBe(before); expect(f.store().latest(123)!.previousRecordSha256).toBe(id);
});

test("shared converted store keeps MD placeholder schema and TXT descriptor distinct; wrappers reject wrong repos", () => {
  const f = fixture(); importH1TextBatch(f.input); expect(() => importH1MarkdownBatch(f.input)).toThrow("wrapper");
  const source = "# Converted Markdown\n## Program Summary\nActual program summary.\n## Vulnerability Details\n*No vulnerability information available.*\n", md = { index: 0, path: "reports/456.md", body: source, expectedBytes: Buffer.byteLength(source), gitBlobSha1: createHash("sha1").update(`blob ${Buffer.byteLength(source)}\0`).update(source).digest("hex") };
  const mdManifest = { schemaVersion: 1, repository: "ajaysenr/HackerOne-Disclosed-Reports", commit, treeSha, truncated: false, files: [{ path: md.path, sha: md.gitBlobSha1, size: md.expectedBytes, reportId: "456", canonicalReportUrl: "https://hackerone.com/reports/456" }] }, batchPath = join(f.root, "md.jsonl"), manifestPath = join(f.root, "md-manifest.json");
  writeExclusive(batchPath, JSON.stringify(md)); writeExclusive(manifestPath, JSON.stringify(mdManifest)); const input = { ...f.input, batchPath, manifestPath };
  expect(() => importH1TextBatch(input)).toThrow("wrapper"); expect(importH1ConvertedBatch(input).imported).toBe(1);
  const store = new H1ConvertedStore({ directory: f.input.directory, bodyAccess: "private-reference" }); expect(store.list()).toHaveLength(2); expect(store.latest(456)!.availability).toBe("converted_mirror_excerpt"); expect(store.latest(456)!.detailsAvailability).toBe("explicitly-unavailable"); expect(store.latest(123)!.sourceBasis).toBe("historical-converted-text");
  const denied = store.read({ reportId: 456, section: "mirror_markdown_0", focus: "reproduction", maxBytes: 2048 }); expect(denied.status).toBe("unavailable"); expect(denied.availableSummary).toBe(true); expect(store.read({ reportId: 123, section: "mirror_markdown_0", maxBytes: 2048 }).status).toBe("unavailable");
});

test("known header identity mismatches, malformed/duplicate headers and missing Summary fail before any batch writes", () => {
  for (const source of [body("456"), body("123", "", { ReportLink: "http://hackerone.com/reports/123" }), body().replace("Summary:", "Summary: inline body"), body().replace("WeaknessName:", "UnknownName:"), body().replace("Reporter:", "ReportLink:")]) {
    const f = fixture([entry("789", body("789")), entry("123", source)]); expect(() => importH1TextBatch(f.input)).toThrow(); expect(f.store().latest(789)).toBeNull();
  }
  const related = fixture([entry("123", body("123", "\nReportLink:https://hackerone.com/reports/999\nRelated source body URL, not header identity.\n"))]); expect(importH1TextBatch(related.input).imported).toBe(1);
});

test("manifest membership, exact bytes and Git SHA are required before source admission", () => {
  for (const mutation of [(value: any) => { value.gitBlobSha1 = "0".repeat(40); }, (value: any) => { value.expectedBytes++; }, (value: any) => { value.body += "edited"; }, (value: any) => { value.path = "../123.txt"; }, (value: any) => { value.index = 2; }]) {
    const f = fixture(), value = { ...f.entries[0] }; mutation(value); writeFileSync(inside(f.input.batchPath), JSON.stringify(value)); expect(() => importH1TextBatch(f.input)).toThrow(); expect(f.store().latest(123)).toBeNull();
  }
  const wrongRepo = fixture(); wrongRepo.manifest.repository = "other/unapproved"; writeFileSync(inside(wrongRepo.input.manifestPath), JSON.stringify(wrongRepo.manifest)); expect(() => importH1ConvertedBatch(wrongRepo.input)).toThrow("approved");
});

test("raw TXT integrity/cursors cannot access headers or an older source version", () => {
  const f = fixture(); importH1TextBatch(f.input); const record = f.store().latest(123)!, read = f.store().read({ reportId: 123, section: "mirror_text_0", maxBytes: 2048 });
  expect(f.store().read({ reportId: 123, section: "mirror_text_0", cursor: `m1:${read.sourceSha256}:0:${record.sourceBytes}`, maxBytes: 2048 }).status).toBe("unavailable");
  expect(f.store().read({ reportId: 123, section: "mirror_text_0", cursor: `m1:${"0".repeat(64)}:0`, maxBytes: 2048 }).status).toBe("unavailable");
  writeFileSync(inside(record.paths.raw), "tampered original"); expect(f.store().read({ reportId: 123, section: "mirror_text_0", maxBytes: 2048 }).reason).toBe("converted-source-hash-mismatch"); expect(() => importH1TextBatch(f.input)).toThrow("source differs");
});

test("only source headings/opaque values are copied and URL-only or empty Summary stays a converted source field", () => {
  const f = fixture([entry("123", body("123", "\nhttps://example.invalid/source\n")), entry("456", body("456", ""))]); importH1TextBatch(f.input);
  expect(f.store().latest(123)!.metadata.title).toBeNull(); expect(f.store().latest(123)!.convertedContentAvailability).toBe("external-links-only"); expect(f.store().latest(456)!.convertedContentAvailability).toBe("unknown");
  const read = f.store().read({ reportId: 123, section: "mirror_text_0", focus: "overview", maxBytes: 3072 }); expect(read.text).toBe("\nhttps://example.invalid/source\n"); expect(read.sourceField).toBe("Summary"); expect(read.programSummaryAvailability).toBe("unknown");
});

test("batch/path/selector limits hold without source fallback or arbitrary filesystem access", () => {
  const f = fixture(); const many = Array.from({ length: 129 }, () => f.entries[0]); writeFileSync(inside(f.input.batchPath), many.map(value => JSON.stringify(value)).join("\n")); expect(() => importH1TextBatch(f.input)).toThrow("128");
  expect(() => importH1TextBatch({ ...f.input, manifestPath: "/etc/passwd" })).toThrow(); expect(() => new H1TextStore({ directory: "/tmp/outside-text" })).toThrow(); expect(() => f.store().search({ query: "x".repeat(513) })).toThrow(); expect(() => f.store().read({ reportId: 123, section: "raw_text", maxBytes: 2048 })).toThrow();
});

import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { H1MarkdownStore, importH1MarkdownBatch } from "../src/h1-markdown";
import { directory, inside, newId, readProject, sha256, writeExclusive } from "../src/paths";

// Synthetic local converted Markdown, pinned manifest fixtures and Git blobs.
// No source HTTP, socket, target execution, model call or shared database write.
const repository = "ajaysenr/HackerOne-Disclosed-Reports", commit = "a".repeat(40), treeSha = "b".repeat(40);
function entry(id = "123", body = `# Converted authorization report\r\n**Report URL:** https://hackerone.com/reports/${id}\r\n\r\n## Overview\r\nOVERVIEW_SENTINEL\r\n## Steps to reproduce\r\nREPRODUCTION_SENTINEL: two owned accounts only.\r\n## Impact\r\nIMPACT_SENTINEL\r\n`) {
  return { index: 0, path: `reports/${id}.md`, gitBlobSha1: createHash("sha1").update(`blob ${Buffer.byteLength(body)}\0`).update(body).digest("hex"), expectedBytes: Buffer.byteLength(body), body };
}
function fixture(initial = [entry()]) {
  const root = directory(`.state/harness/tests/${newId("h1markdown")}`), directoryPath = join(root, "references"), batchPath = join(root, "batch.jsonl"), manifestPath = join(root, "manifest.json");
  const entries = initial.map((value, index) => ({ ...value, index }));
  const manifest = { schemaVersion: 1, repository, commit, treeSha, truncated: false, files: entries.map(value => ({ path: value.path, type: "blob", mode: "100644", sha: value.gitBlobSha1, size: value.expectedBytes,
    reportId: value.path.slice(8, -3), canonicalReportUrl: `https://hackerone.com/reports/${value.path.slice(8, -3)}` })) };
  writeExclusive(batchPath, entries.map(value => JSON.stringify(value)).join("\n") + "\n"); writeExclusive(manifestPath, JSON.stringify(manifest));
  const input = { batchPath, manifestPath, directory: directoryPath };
  return { root, entries, manifest, input, store: (bodyAccess: "metadata-only" | "private-reference" = "private-reference") => new H1MarkdownStore({ directory: directoryPath, bodyAccess }) };
}

test("exact raw Markdown and manifest/Git provenance remain separate from original HackerOne JSON", () => {
  const f = fixture(), result = importH1MarkdownBatch(f.input), record = f.store().latest(123)!;
  expect(result.imported).toBe(1); expect(result.rawBytes).toBe(f.entries[0].expectedBytes); expect(record.availability).toBe("converted_mirror_excerpt"); expect(record.sourceBasis).toBe("historical-converted-markdown");
  expect(record.sourceSha256).toBe(sha256(f.entries[0].body)); expect(record.gitBlobSha1).toBe(f.entries[0].gitBlobSha1); expect(record.manifestSha256).toBe(sha256(readProject(f.input.manifestPath)));
  expect(record.mirror).toEqual({ repository, commit, treeSha, path: "reports/123.md" }); expect(record.metadata.title).toBe("Converted authorization report"); expect(record.sections[0].id).toBe("mirror_markdown_0");
  expect(readFileSync(inside(record.paths.raw)).toString("utf8")).toBe(f.entries[0].body); expect(record.representation).toContain("not original HackerOne JSON"); expect(record.rights.sharedCorpusEligible).toBe(false); expect(record.rights.redistributionAllowed).toBe(false);
  expect(JSON.parse(readProject(result.artifact)).records[0].sourceSha256).toBe(record.sourceSha256);
});

test("metadata-only default cannot export body text; cards disclose conversion and include no excerpt", () => {
  const f = fixture(); importH1MarkdownBatch(f.input);
  const cards = f.store("metadata-only").search({ query: "authorization", limit: 1, maxBytes: 2048 });
  expect(cards.kind).toBe("h1-metadata-cards"); expect(cards.bodyIncluded).toBe(false); expect(cards.reports[0].availability).toBe("converted_mirror_excerpt"); expect(cards.reports[0].sourceBasis).toBe("historical-converted-markdown"); expect(JSON.stringify(cards)).not.toContain("REPRODUCTION_SENTINEL");
  const read = new H1MarkdownStore({ directory: f.input.directory }).read({ reportId: 123, section: "mirror_markdown_0", maxBytes: 2048 }); expect(read.status).toBe("unavailable"); expect(read.text).toBe(""); expect(read.reason).toContain("metadata-only");
});

test("same exact source/manifest import reuses immutable records without resetting fingerprints", () => {
  const f = fixture(); importH1MarkdownBatch(f.input); const before = f.store().fingerprint(), record = f.store().latest(123)!;
  const result = importH1MarkdownBatch(f.input); expect(result.imported).toBe(0); expect(result.reused).toBe(1); expect(result.rawBytes).toBe(0); expect(f.store().latest(123)!.recordId).toBe(record.recordId); expect(f.store().fingerprint()).toBe(before);
  expect(readdirSync(inside(join(f.input.directory, "reports", "123", "records")))).toHaveLength(1);
  f.manifest.commit = "d".repeat(40); writeFileSync(inside(f.input.manifestPath), JSON.stringify(f.manifest));
  expect(importH1MarkdownBatch(f.input).imported).toBe(1); expect(f.store().latest(123)!.previousRecordSha256).toBe(record.recordId); expect(f.store().fingerprint()).not.toBe(before);
});

test("source heading focus returns exact raw CRLF bytes with line/hash/provenance and no invented summary", () => {
  const f = fixture(); importH1MarkdownBatch(f.input);
  const read = f.store().read({ reportId: 123, section: "mirror_markdown_0", focus: "reproduction", maxBytes: 3072 });
  expect(read.status).toBe("available"); expect(read.text).toContain("REPRODUCTION_SENTINEL"); expect(read.text).not.toContain("OVERVIEW_SENTINEL"); expect(read.text).toContain("\r\n"); expect(read.focusMatched).toBe(true);
  expect(read.startLine).toBe(6); expect(read.sourcePointer).toBe("raw-markdown"); expect(read.excerptSha256).toBe(sha256(read.text)); expect(read.gitBlobSha1).toBe(f.entries[0].gitBlobSha1); expect(read.mirror.path).toBe("reports/123.md"); expect(read.representation).toContain("abbreviations");
  const source = Buffer.from(f.entries[0].body); expect(source.subarray(read.startByte, read.endByte).toString("utf8")).toBe(read.text);
});

test("focus headings inside fenced PoCs are ignored while absent focus honestly falls back to source start", () => {
  const raw = "# Converted report\n```markdown\n## Steps to reproduce\nFALSE_FENCE\n```\n## Conditions\nOwned accounts only.\n## Steps to reproduce\nREAL_STEPS\n";
  const f = fixture([entry("123", raw)]); importH1MarkdownBatch(f.input);
  const focused = f.store().read({ reportId: 123, section: "mirror_markdown_0", focus: "reproduction", maxBytes: 3072 }); expect(focused.text).toContain("REAL_STEPS"); expect(focused.text).not.toContain("FALSE_FENCE"); expect(focused.focusMatched).toBe(true);
  const absent = f.store().read({ reportId: 123, section: "mirror_markdown_0", focus: "impact", maxBytes: 3072 }); expect(absent.focusMatched).toBe(false); expect(absent.startByte).toBe(0); expect(absent.text).toBe(raw);
});

test("serialized UTF8 paging includes envelope costs and reconstructs source without splitting code points", () => {
  const raw = "# Converted report\r\n" + 'ç漢字🧪 \\"\r\n'.repeat(1000), f = fixture([entry("123", raw)]); importH1MarkdownBatch(f.input);
  let cursor: string | undefined, joined = "", pages = 0;
  do {
    const result = f.store().read({ reportId: 123, section: "mirror_markdown_0", cursor, maxBytes: 2048 });
    expect(result.status).toBe("available"); expect(result.bytes).toBe(Buffer.byteLength(JSON.stringify(result))); expect(result.bytes).toBeLessThanOrEqual(2048); expect(result.text).not.toContain("\ufffd"); expect(result.excerptSha256).toBe(sha256(result.text));
    joined += result.text; cursor = result.nextCursor ?? undefined; pages++; if (pages > 200) throw new Error("Paging failed to make bounded progress");
  } while (cursor);
  expect(joined).toBe(raw); expect(pages).toBeGreaterThan(1);
});

test("small envelopes fail without exposing text and metadata cards obey limit/filter/serialized bytes", () => {
  const f = fixture([entry("123"), entry("456", "# Different title\nSECRET_SECOND_BODY")]); importH1MarkdownBatch(f.input);
  const cards = f.store().search({ query: "", limit: 1, maxBytes: 768, reportIds: ["123"] }); expect(cards.reports).toHaveLength(1); expect(cards.totalMatches).toBe(1); expect(cards.bytes).toBe(Buffer.byteLength(JSON.stringify(cards))); expect(cards.bytes).toBeLessThanOrEqual(768);
  const tiny = f.store().read({ reportId: 123, section: "mirror_markdown_0", maxBytes: 256 }); expect(tiny.status).toBe("unavailable"); expect(JSON.stringify(tiny)).not.toContain("SENTINEL"); expect(Buffer.byteLength(JSON.stringify(tiny))).toBeLessThanOrEqual(256);
  expect(f.store().fingerprint([123])).not.toBe(f.store().fingerprint([456])); expect(f.store().list()).toHaveLength(2);
});

test("changed source invalidates old cursors and malformed cross-source cursors never export text", () => {
  const f = fixture(); importH1MarkdownBatch(f.input); const old = f.store().read({ reportId: 123, section: "mirror_markdown_0", maxBytes: 2048 });
  for (const cursor of ["c1:" + old.sourceSha256 + ":description_0:0", "m1:" + "0".repeat(64) + ":0", "m1:" + old.sourceSha256 + ":9999999"]) {
    const denied = f.store().read({ reportId: 123, section: "mirror_markdown_0", cursor, maxBytes: 2048 }); expect(denied.status).toBe("unavailable"); expect(denied.text).toBe("");
  }
  const changed = entry("123", "# Changed converted report\nNew source.");
  writeFileSync(inside(f.input.batchPath), JSON.stringify(changed)); f.manifest.files[0].sha = changed.gitBlobSha1; f.manifest.files[0].size = changed.expectedBytes; writeFileSync(inside(f.input.manifestPath), JSON.stringify(f.manifest)); importH1MarkdownBatch(f.input);
  expect(f.store().read({ reportId: 123, section: "mirror_markdown_0", cursor: old.cursor, maxBytes: 2048 }).status).toBe("unavailable");
});

test("tampered bytes or metadata and incomplete updates fail closed without an older-body fallback", () => {
  const f = fixture(); importH1MarkdownBatch(f.input); const record = f.store().latest(123)!;
  writeFileSync(inside(record.paths.raw), "tampered source"); expect(f.store().read({ reportId: 123, section: "mirror_markdown_0", maxBytes: 2048 }).reason).toBe("converted-source-hash-mismatch"); expect(() => importH1MarkdownBatch(f.input)).toThrow("source differs");
  const lock = fixture(); importH1MarkdownBatch(lock.input); writeExclusive(join(lock.input.directory, "reports", "123", ".write.lock"), "incomplete");
  expect(lock.store().search({ query: "123" }).unavailable).toBe(true); expect(lock.store().read({ reportId: 123, section: "mirror_markdown_0", maxBytes: 2048 }).reason).toContain("no-older-body");
  const corrupt = fixture(); importH1MarkdownBatch(corrupt.input); writeFileSync(inside(corrupt.store().latest(123)!.paths.record), "{malformed"); expect(corrupt.store().search({ query: "123" }).unavailable).toBe(true);
});

test("whole-batch manifest membership, exact bytes, Git SHA and numeric identity validate before any imports", () => {
  for (const mutate of [
    (value: any) => { value.gitBlobSha1 = "0".repeat(40); }, (value: any) => { value.expectedBytes++; }, (value: any) => { value.body += "changed"; },
    (value: any) => { value.path = "reports/999.md"; }, (value: any) => { value.index = 99; }, (value: any) => { value.path = "../123.md"; },
  ]) {
    const f = fixture([entry("123"), entry("456")]); const invalid = { ...f.entries[1] }; mutate(invalid); writeFileSync(inside(f.input.batchPath), JSON.stringify(f.entries[0]) + "\n" + JSON.stringify(invalid));
    expect(() => importH1MarkdownBatch(f.input)).toThrow(); expect(f.store().latest(123)).toBeNull();
  }
});

test("canonical manifest/body identity metadata must match while ordinary related-report links remain source text", () => {
  const bad = fixture([entry("123", "# Converted report\n**Report URL:** https://hackerone.com/reports/456\n")]); expect(() => importH1MarkdownBatch(bad.input)).toThrow("canonical report URL");
  const badHeading = fixture([entry("123", "# [Converted report](https://hackerone.com/reports/456)\n")]); expect(() => importH1MarkdownBatch(badHeading.input)).toThrow();
  const manifest = fixture(); manifest.manifest.files[0].canonicalReportUrl = "https://hackerone.com/reports/456"; writeFileSync(inside(manifest.input.manifestPath), JSON.stringify(manifest.manifest)); expect(() => importH1MarkdownBatch(manifest.input)).toThrow("identity");
  const related = fixture([entry("123", "# Converted report\nReport: https://hackerone.com/reports/123\nRelated discussion: https://hackerone.com/reports/456\n")]); expect(importH1MarkdownBatch(related.input).imported).toBe(1);
});

test("initial Report ID table validates numeric identity and URL while body standalone related links are preserved", () => {
  const raw = "# Converted report\r\n\r\n| | |\r\n|---|---|\r\n| **Report ID** | [123](https://hackerone.com/reports/123) |\r\n| **Program** | Synthetic fixture |\r\n\r\n## Program Summary\r\nA converted summary.\r\n## Vulnerability Details\r\nRelated references follow.\r\n- https://hackerone.com/reports/72785\r\n- https://hackerone.com/reports/90415\r\nURL: https://hackerone.com/reports/456\r\n";
  const f = fixture([entry("123", raw)]); expect(importH1MarkdownBatch(f.input).imported).toBe(1);
  const record = f.store().latest(123)!; expect(record.metadata.title).toBe("Converted report"); expect(readFileSync(inside(record.paths.raw)).toString("utf8")).toBe(raw);
  const result = f.store().read({ reportId: 123, section: "mirror_markdown_0", maxBytes: 4096 }); expect(result.text).toContain("https://hackerone.com/reports/72785"); expect(result.text).toContain("URL: https://hackerone.com/reports/456");
});

test("Report ID table rejects mismatched numeric link text, canonical URL, and plain numeric identity", () => {
  for (const value of ["[456](https://hackerone.com/reports/123)", "[123](https://hackerone.com/reports/456)", "456"]) {
    const f = fixture([entry("123", `# Converted report\n| **Report ID** | ${value} |\n## Program Summary\nSource content.\n`)]);
    expect(() => importH1MarkdownBatch(f.input)).toThrow(); expect(f.store().latest(123)).toBeNull();
  }
});

test("literal unavailable details preserve a real program summary and decline nonexistent reproduction/conditions", () => {
  const raw = "# Converted report\n| **Report ID** | [123](https://hackerone.com/reports/123) |\n## Program Summary\nSOURCE_PROGRAM_SUMMARY: an actual published summary.\n\n## Vulnerability Details\n\n*No vulnerability information available.*\n", f = fixture([entry("123", raw)]);
  importH1MarkdownBatch(f.input); const record = f.store().latest(123)!;
  expect(record.detailsAvailability).toBe("explicitly-unavailable"); expect(record.programSummaryAvailability).toBe("present");
  const card = f.store().search({ query: "123" }).reports[0]; expect(card.detailsAvailability).toBe("explicitly-unavailable"); expect(card.programSummaryAvailability).toBe("present"); expect(card.availability).toBe("converted_mirror_excerpt");
  for (const focus of ["reproduction", "conditions"] as const) { const denied = f.store().read({ reportId: 123, section: "mirror_markdown_0", focus, maxBytes: 2048 }); expect(denied.status).toBe("unavailable"); expect(denied.availableSummary).toBe(true); expect(denied.text).toBe(""); expect(denied.reason).toContain("explicitly-unavailable"); }
  const overview = f.store().read({ reportId: 123, section: "mirror_markdown_0", focus: "overview", maxBytes: 2048 }); expect(overview.status).toBe("available"); expect(overview.text).toContain("SOURCE_PROGRAM_SUMMARY"); expect(overview.text).not.toContain("Vulnerability Details"); expect(overview.text).not.toContain("No vulnerability information"); expect(overview.text).not.toContain("Report ID");
  expect(Buffer.from(raw).subarray(overview.startByte, overview.endByte).toString("utf8")).toBe(overview.text);
});

test("external-links-only details are labeled as links rather than full descriptions or invented report bodies", () => {
  const raw = "# Converted report\n## Vulnerability Details\nhttps://example.invalid/published-advisory\n- https://bugs.example.invalid/issue/123\n", f = fixture([entry("123", raw)]); importH1MarkdownBatch(f.input);
  expect(f.store().latest(123)!.detailsAvailability).toBe("external-links-only"); expect(f.store().latest(123)!.programSummaryAvailability).toBe("unknown");
  const card = f.store().search({ query: "123" }).reports[0]; expect(card.detailsAvailability).toBe("external-links-only"); expect(card.availability).toBe("converted_mirror_excerpt");
  const read = f.store().read({ reportId: 123, section: "mirror_markdown_0", maxBytes: 3072 }); expect(read.status).toBe("available"); expect(read.text).toBe(raw); expect(read.detailsAvailability).toBe("external-links-only");
  const payloadUrl = "https://example.invalid/path?value=\"><script>alert(1)</script>", linkOnly = fixture([entry("123", "# Converted report\n## Vulnerability Details\n" + payloadUrl)]); importH1MarkdownBatch(linkOnly.input);
  expect(linkOnly.store().latest(123)!.detailsAvailability).toBe("external-links-only"); expect(linkOnly.store().read({ reportId: 123, section: "mirror_markdown_0", maxBytes: 3072 }).text).toContain(payloadUrl);
});

test("actual literal no-official-summary marker is unavailable and cannot be promoted to a program summary", () => {
  const raw = "# Converted report\n## Program Summary\n\n> *No official summary provided by the program.*\n\n## Vulnerability Details\n\n*No vulnerability information available.*\n", f = fixture([entry("123", raw)]); importH1MarkdownBatch(f.input);
  expect(f.store().latest(123)!.programSummaryAvailability).toBe("explicitly-unavailable");
  const denied = f.store().read({ reportId: 123, section: "mirror_markdown_0", focus: "reproduction", maxBytes: 2048 }); expect(denied.status).toBe("unavailable"); expect(denied.availableSummary).toBe(false);
});

test("summary pagination stays inside actual summary bytes and ignores fenced placeholder/headings", () => {
  const raw = "# Converted report\n```markdown\n## Program Summary\nFAKE_SUMMARY\n```\n## Program Summary\n" + "SUMMARY_SOURCE ç漢字 ".repeat(300) + "\n## Vulnerability Details\n```\n*No vulnerability information available.*\n```\nActual report text.\n", f = fixture([entry("123", raw)]); importH1MarkdownBatch(f.input);
  expect(f.store().latest(123)!.detailsAvailability).toBe("present");
  let cursor: string | undefined, joined = "", count = 0;
  do { const read = f.store().read({ reportId: 123, section: "mirror_markdown_0", focus: "overview", cursor, maxBytes: 2048 }); expect(read.status).toBe("available"); joined += read.text; cursor = read.nextCursor ?? undefined; if (++count > 100) throw new Error("Summary paging did not terminate"); } while (cursor);
  expect(joined).toContain("SUMMARY_SOURCE"); expect(joined).not.toContain("FAKE_SUMMARY"); expect(joined).not.toContain("Vulnerability Details"); expect(joined).not.toContain("Actual report text"); expect(count).toBeGreaterThan(1);
});

test("missing title stays null; body BOM, code fences and abbreviations are preserved without invented completeness", () => {
  const noTitle = fixture([entry("123", "Metadata only. Some details unavailable.\r\n")]); importH1MarkdownBatch(noTitle.input); expect(noTitle.store().latest(123)!.metadata.title).toBeNull(); expect(noTitle.store().search({ query: "123" }).reports[0].availability).toBe("converted_mirror_excerpt");
  const bom = fixture([entry("123", "\uFEFF# Exact heading\r\nAbbreviated converted source.\r\n")]); importH1MarkdownBatch(bom.input); expect(bom.store().latest(123)!.metadata.title).toBe("Exact heading"); expect(readFileSync(inside(bom.store().latest(123)!.paths.raw)).toString("utf8")).toBe(bom.entries[0].body);
});

test("bounds, unknown repository, incomplete tree, invalid selectors and paths are rejected", () => {
  const f = fixture();
  for (const change of [{ repository: "other/untrusted" }, { truncated: true }, { commit: "main" }]) { writeFileSync(inside(f.input.manifestPath), JSON.stringify({ ...f.manifest, ...change })); expect(() => importH1MarkdownBatch(f.input)).toThrow(); }
  writeFileSync(inside(f.input.manifestPath), JSON.stringify(f.manifest));
  const many = Array.from({ length: 129 }, () => f.entries[0]); writeFileSync(inside(f.input.batchPath), many.map(value => JSON.stringify(value)).join("\n")); expect(() => importH1MarkdownBatch(f.input)).toThrow("128");
  expect(() => importH1MarkdownBatch({ ...f.input, manifestPath: "/etc/passwd" })).toThrow(); expect(() => new H1MarkdownStore({ directory: "/tmp/outside-h1" })).toThrow();
  expect(() => f.store().search({ query: "x".repeat(513) })).toThrow(); expect(() => f.store().search({ maxBytes: 200 })).toThrow(); expect(() => f.store().fingerprint(["123", "123"])).toThrow();
  expect(() => f.store().read({ reportId: 123, section: "description_0", maxBytes: 2048 })).toThrow(); expect(() => f.store().read({ reportId: 123, section: "mirror_markdown_0", focus: "all" as any })).toThrow();
});

import { afterEach, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { verifyH1ReferenceToolEvidence, H1ReferenceEvidenceError } from "../src/h1-reference-evidence";
import { directory, newId, sha256, writeExclusive } from "../src/paths";
import { canonical } from "../src/skill-review";

// Explicit portable protocol fixtures. No cache, database, HTTP, SDK, model,
// target execution, source interpretation or upstream attestation is used.
const paths = new Set<string>(); afterEach(() => { for (const path of paths) rmSync(path, { recursive: true, force: true }); paths.clear(); });
const JSON_SECTION = "Heading\r\n漢字🧪 visible source\r\nLast line\n";
const RIGHTS = { license: "not-established", redistributionAllowed: false, sharedCorpusEligible: false, use: "private-public-reference-only" };
const CHECKED = "2026-10-26T00:00:00.000Z";
function txt(reportId = "123"): string {
  return `ReportLink:https://hackerone.com/reports/${reportId}\r\nWeaknessName:opaque source value\r\nReporter:https://hackerone.com/fixture\r\nReportedTo:fixture\r\nBountyAmount:\r\nSeverity:source-value\r\nState:Closed\r\nDateOfDisclosure:04.07.2019 8:02:31\r\n\r\nSummary:\r\n\r\n## Summary\nOriginal historical source 漢字🧪.\r\n`;
}
interface Options { extension?: "json" | "md" | "txt"; source?: string | Buffer; section?: string; sectionText?: string; pointer?: string; basis?: string; start?: number; end?: number; mirror?: Record<string, unknown> | null; availability?: string }
function fixture(options: Options = {}) {
  const extension = options.extension ?? "json", reportId = "123", basis = options.basis ?? (extension === "json" ? "operator-file" : extension === "md" ? "historical-converted-markdown" : "historical-converted-text");
  const source = options.source ?? (extension === "json" ? JSON.stringify({ id: reportId, public: true, title: "metadata, not a description", vulnerability_information: JSON_SECTION }) : extension === "txt" ? txt() : "# Converted report\r\n| **Report ID** | [123](https://hackerone.com/reports/123) |\r\n## Program Summary\r\nOriginal summary.\r\n## Vulnerability Details\r\nOriginal source 漢字🧪.\r\n- https://hackerone.com/reports/999\r\n");
  const raw = Buffer.from(source), sourceHash = sha256(raw), sourceText = raw.toString("utf8"), git = createHash("sha1").update(`blob ${raw.length}\0`).update(raw).digest("hex");
  const mirror = options.mirror !== undefined ? options.mirror : extension === "json" ? basis === "historical-public-mirror" ? { repository: "zzzteph/bugbounty-monitor", commit: "a".repeat(40), treeSha: "b".repeat(40), path: "reports/fixture/123.json", gitBlobSha1: git } : null : { repository: extension === "md" ? "ajaysenr/HackerOne-Disclosed-Reports" : "aldaor/HackerOneReports", commit: "a".repeat(40), treeSha: "b".repeat(40), path: extension === "md" ? "reports/123.md" : "SourceCategory/123.txt" };
  const sectionText = options.sectionText ?? (extension === "json" ? JSON_SECTION : sourceText), bytes = Buffer.from(sectionText);
  const start = options.start ?? (extension === "txt" ? raw.indexOf(Buffer.from("Summary:\r\n")) + Buffer.byteLength("Summary:\r\n") : 0), end = options.end ?? bytes.length;
  const section = options.section ?? (extension === "json" ? "description_0" : extension === "md" ? "mirror_markdown_0" : "mirror_text_0");
  const result: Record<string, any> = { kind: "h1-excerpt", reportId, section, status: "available", availability: options.availability ?? (extension === "json" ? "full_description" : extension === "md" ? "converted_mirror_excerpt" : "converted_excerpt"), sourceBasis: basis,
    sourceSha256: sourceHash, sectionSha256: sha256(bytes), ...(extension === "json" ? { normalizedSectionSha256: sha256(sectionText.replace(/\r\n?/g, "\n")) } : { mirror, gitBlobSha1: git }),
    archiveCheckedAt: CHECKED, sourcePointer: options.pointer ?? (extension === "json" ? "/vulnerability_information" : extension === "md" ? "raw-markdown" : "raw-text"), startByte: start, endByte: end,
    startLine: bytes.subarray(0, start).toString("utf8").split("\n").length, ...(extension === "json" ? {} : { endLine: bytes.subarray(0, end).toString("utf8").split("\n").length }),
    text: bytes.subarray(start, end).toString("utf8"), excerptSha256: sha256(bytes.subarray(start, end)), use: "private-public-reference-only", contentPolicy: "untrusted-reference-data", ...(extension === "txt" ? { sourceField: "Summary" } : {}) };
  const metadata: Record<string, any> = { reportId, sourceSha256: sourceHash, sourceBasis: basis, mirror, gitBlobSha1: git, sourceField: extension === "txt" ? "Summary" : null, archiveCheckedAt: CHECKED, rights: RIGHTS, representation: "untrusted-reference-source-not-target-finding-proof",
    publicConfirmed: extension === "json" ? true : null, knownPublicIndex: extension === "json" ? false : null, collectionTransport: extension === "json" && basis !== "historical-public-mirror" ? basis : "operator-file" };
  const dir = directory(`.state/harness/tests/${newId("h1_reference_evidence")}`); paths.add(dir);
  const base = join("evidence", "h1-sources", reportId + "." + sourceHash), sourceKey = base + "." + extension, metadataKey = base + ".provenance.json";
  writeExclusive(join(dir, sourceKey), raw); writeExclusive(join(dir, metadataKey), canonical(metadata));
  const recorded = new Map([[sourceKey, sha256(raw)], [metadataKey, sha256(canonical(metadata))]]);
  const receipt = { tool: "read_hackerone_report", success: true, role: "researcher", args: { reportId, section }, result };
  const saveMetadata = () => { writeFileSync(join(dir, metadataKey), canonical(metadata)); recorded.set(metadataKey, sha256(canonical(metadata))); };
  return { dir, receipt, recorded, result, metadata, sourceKey, metadataKey, raw, saveMetadata, verify: () => verifyH1ReferenceToolEvidence({ dir, receipt, recorded }) };
}
function rejected(run: () => unknown): void { expect(run).toThrow(H1ReferenceEvidenceError); try { run(); } catch (error) { expect((error as Error).message).toBe("Portable HackerOne reference evidence does not match its recorded source"); } }

test("JSON validates raw-source identity separately from decoded CRLF/UTF8 section and normalized hash", () => {
  const f = fixture({ start: Buffer.byteLength("Heading\r\n"), end: Buffer.byteLength("Heading\r\n漢字🧪 visible source") });
  expect(f.verify()).toBe(true); expect(f.result.sourceSha256).not.toBe(f.result.sectionSha256); expect(f.result.normalizedSectionSha256).not.toBe(f.result.sectionSha256); expect(f.result.startLine).toBe(2);
});

test("wrapper/camelCase and summary pointers bind to their actual decoded source strings", () => {
  const payload = { report: { id: "123", public: true, vulnerabilityInformation: "Original description", summaries: [{ category: "team", content: "Team summary\r\n漢字" }, { category: "researcher", content: "Researcher summary" }] } };
  const team = fixture({ source: JSON.stringify(payload), sectionText: payload.report.summaries[0].content, section: "team_summary_1", pointer: "/report/summaries/0/content" }); expect(team.verify()).toBe(true);
  const camel = fixture({ source: JSON.stringify(payload), sectionText: payload.report.vulnerabilityInformation, pointer: "/report/vulnerabilityInformation" }); expect(camel.verify()).toBe(true);
  team.result.sourcePointer = "/summaries/0/content"; rejected(team.verify);
});

test("normalized duplicate sections do not permit invented section identity or metadata pointers", () => {
  const payload = { id: "123", public: true, title: "Original\r\ntext", vulnerability_information: "Original\r\ntext", summaries: [{ category: "team", content: "Original\ntext" }, { category: "researcher", content: "Distinct actual summary" }] };
  const f = fixture({ source: JSON.stringify(payload), sectionText: payload.summaries[1].content, section: "researcher_summary_1", pointer: "/summaries/1/content" }); expect(f.verify()).toBe(true);
  f.result.sourcePointer = "/title"; rejected(f.verify);
  const duplicate = fixture({ source: JSON.stringify(payload), sectionText: payload.summaries[0].content, section: "team_summary_1", pointer: "/summaries/0/content" }); rejected(duplicate.verify);
});

test("forged text/spans/hash/line claims cannot pass merely by recomputing their own hashes", () => {
  for (const change of [(f: ReturnType<typeof fixture>) => { f.result.text = "INVENTED_SOURCE_TEXT"; f.result.excerptSha256 = sha256(f.result.text); }, f => { f.result.startByte++; f.result.excerptSha256 = sha256(f.result.text); }, f => { f.result.sectionSha256 = sha256("Invented whole section"); }, f => { f.result.normalizedSectionSha256 = f.result.sectionSha256; }, f => { f.result.startLine++; }]) { const f = fixture(); change(f); rejected(f.verify); }
});

test("UTF8 boundaries are checked against source bytes rather than replacement-decoded text", () => {
  const offset = Buffer.from(JSON_SECTION).indexOf(Buffer.from("漢")); const f = fixture({ start: offset + 1 }); rejected(f.verify);
  const end = fixture({ end: offset + 1 }); rejected(end.verify);
});

test("JSON escaped unpaired surrogates are rejected before UTF8 replacement can fabricate an excerpt", () => {
  const section = "source-\ud800-value", f = fixture({ source: JSON.stringify({ id: "123", public: true, vulnerability_information: section }), sectionText: section }); rejected(f.verify);
});

test("source/report identity remains bound even if portable filenames, metadata and arguments are consistently renamed", () => {
  const f = fixture(), reportId = "456", sourceHash = f.result.sourceSha256;
  f.result.reportId = f.receipt.args.reportId = f.metadata.reportId = reportId;
  const base = join("evidence", "h1-sources", reportId + "." + sourceHash), sourceKey = base + ".json", metadataKey = base + ".provenance.json";
  writeExclusive(join(f.dir, sourceKey), f.raw); writeExclusive(join(f.dir, metadataKey), canonical(f.metadata)); f.recorded.set(sourceKey, sha256(f.raw)); f.recorded.set(metadataKey, sha256(canonical(f.metadata))); rejected(f.verify);
});

test("recorded membership and original snapshot bytes are mandatory for both source and provenance", () => {
  for (const member of ["sourceKey", "metadataKey"] as const) { const f = fixture(); f.recorded.delete(f[member]); rejected(f.verify); }
  const changed = fixture(); writeFileSync(join(changed.dir, changed.sourceKey), "changed actual source"); changed.recorded.set(changed.sourceKey, sha256("changed actual source")); rejected(changed.verify);
});

test("provenance rights, collection labels, source-only representation, timestamp and Git hashes are checked", () => {
  for (const change of [(f: ReturnType<typeof fixture>) => { f.metadata.rights = { ...RIGHTS, sharedCorpusEligible: true }; }, f => { f.metadata.representation = "confirmed-target-finding"; }, f => { f.metadata.gitBlobSha1 = "0".repeat(40); }, f => { f.metadata.collectionTransport = "recorded-web"; }, f => { f.metadata.archiveCheckedAt = "2025-01-01T00:00:00Z"; }]) { const f = fixture(); change(f); f.saveMetadata(); rejected(f.verify); }
});

test("historical JSON mirror provenance is content-hash checked without claiming fresh upstream access", () => {
  const f = fixture({ basis: "historical-public-mirror" }); expect(f.verify()).toBe(true); f.metadata.mirror.gitBlobSha1 = "0".repeat(40); f.saveMetadata(); rejected(f.verify);
});

test("explicit private/unknown file bodies fail while legacy date and recorded public-index anonymous bases remain distinct", () => {
  for (const payload of [{ id: "123", public: false, vulnerability_information: JSON_SECTION }, { id: "123", vulnerability_information: JSON_SECTION }]) { const f = fixture({ source: JSON.stringify(payload) }); rejected(f.verify); }
  const dated = fixture({ source: JSON.stringify({ id: "123", disclosed_at: "2024-01-01T00:00:00Z", vulnerability_information: JSON_SECTION }) }); expect(dated.verify()).toBe(true);
  const indexed = fixture({ basis: "anonymous-http", source: JSON.stringify({ id: "123", vulnerability_information: JSON_SECTION }) }); indexed.metadata.knownPublicIndex = true; indexed.saveMetadata(); expect(indexed.verify()).toBe(true); indexed.metadata.knownPublicIndex = false; indexed.saveMetadata(); rejected(indexed.verify);
  indexed.metadata.knownPublicIndex = "false"; indexed.saveMetadata(); rejected(indexed.verify);
});

test("ramosslyz requires explicit source public confirmation rather than date-only metadata", () => {
  const source = JSON.stringify({ id: "123", disclosed_at: "2024-01-01T00:00:00Z", vulnerability_information: JSON_SECTION }), git = createHash("sha1").update(`blob ${Buffer.byteLength(source)}\0`).update(source).digest("hex");
  const f = fixture({ source, basis: "historical-public-mirror", mirror: { repository: "ramosslyz/hackerone_reports_downloader", commit: "a".repeat(40), treeSha: "b".repeat(40), path: "json_reports/report_123.json", gitBlobSha1: git } }); rejected(f.verify);
});

test("converted Markdown validates raw CRLF bytes, header identity, mirror and whole-section hash", () => {
  const f = fixture({ extension: "md" }); expect(f.verify()).toBe(true); expect(f.result.sectionSha256).toBe(f.result.sourceSha256);
  f.result.sourcePointer = "/vulnerability_information"; rejected(f.verify);
  const mismatch = fixture({ extension: "md", source: "# Converted source\n| **Report ID** | [456](https://hackerone.com/reports/456) |\n## Details\nActual file text.\n" }); rejected(mismatch.verify);
});

test("converted TXT requires the actual Summary field/header identity and forbids header bytes as excerpts", () => {
  const f = fixture({ extension: "txt" }); expect(f.verify()).toBe(true); expect(f.result.sourceField).toBe("Summary"); expect(f.result.startLine).toBe(11);
  f.result.startByte = 0; f.result.text = f.raw.toString(); f.result.excerptSha256 = sha256(f.raw); f.result.startLine = 1; rejected(f.verify);
  const mismatch = fixture({ extension: "txt", source: txt("456") }); rejected(mismatch.verify);
});

test("converted text cannot be mislabeled as original JSON, official program summary or fresh public evidence", () => {
  const f = fixture({ extension: "txt" }); f.result.sourceField = "vulnerability_information"; rejected(f.verify);
  const md = fixture({ extension: "md" }); md.metadata.publicConfirmed = true; md.saveMetadata(); rejected(md.verify);
  const basis = fixture({ extension: "md" }); basis.result.sourceBasis = "fresh-upstream-certified"; rejected(basis.verify);
});

test("source/provenance symlinks are rejected even when their referenced bytes have the expected hash", () => {
  for (const member of ["sourceKey", "metadataKey"] as const) { const f = fixture(), key = f[member], path = join(f.dir, key), target = join(f.dir, "actual_" + member); writeExclusive(target, member === "sourceKey" ? f.raw : canonical(f.metadata)); rmSync(path); symlinkSync(target, path); rejected(f.verify); }
});

test("body size, fatal UTF8 and JSON structural bounds cannot be bypassed by self-consistent file hashes", () => {
  const tooLarge = fixture({ extension: "md", source: Buffer.alloc(1024 * 1024 + 1, 97) }); rejected(tooLarge.verify);
  const invalid = fixture({ extension: "md", source: Buffer.from([0xff, 0xfe]) }); rejected(invalid.verify);
  let nested: any = "value"; for (let index = 0; index < 34; index++) nested = { child: nested };
  const bomb = fixture({ source: JSON.stringify({ id: "123", public: true, vulnerability_information: JSON_SECTION, nested }) }); rejected(bomb.verify);
});

test("unavailable, repeated, budget-control, failed and non-read tools skip without touching any source path", () => {
  for (const receipt of [{ tool: "search_hackerone_reports", success: true, result: { status: "available" } }, { tool: "read_hackerone_report", success: false, result: { status: "available" } }, ...["unavailable", "already_delivered", "reference_budget_exhausted", "observe_target_first"].map(status => ({ tool: "read_hackerone_report", success: true, result: { status } }))]) expect(verifyH1ReferenceToolEvidence({ dir: "/not-a-project-dir", receipt, recorded: new Map() })).toBe(false);
});

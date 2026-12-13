import { afterEach, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { StagingSourceCatalog, verifyPortableStagingSource, verifyPortableStagingFragment, verifyPortableStagingSourceFragments } from "../src/h1-staging-source";
import { canonicalStaging, type H1FragmentRecord, type H1SourceRecord } from "../src/h1-staging-schema";
import { directory, newId, ROOT, sha256, writeJson } from "../src/paths";

// Tiny project-local synthetic raw snapshots only; no production corpus, model or network.
const roots = new Set<string>(); afterEach(() => { for (const root of roots) rmSync(root, { recursive: true, force: true }); roots.clear(); });
const git = (body: string) => createHash("sha1").update(`blob ${Buffer.byteLength(body)}\0`).update(body).digest("hex");
const rawJson = (extra: Record<string, unknown> = {}) => JSON.stringify({ id: "111", public: true, title: "Synthetic source", vulnerability_information: "ç漢字\r\n", ...extra });
const txt = (body = "# Exact title\r\n## Summary\r\nç漢字\r\n") => "ReportLink:https://hackerone.com/reports/111\r\nWeaknessName:CWE-639 source label\r\nReporter:https://hackerone.com/synthetic\r\nReportedTo:Exact program\r\nBountyAmount:\r\nSeverity:medium\r\nState:Closed\r\nDateOfDisclosure:04.07.2019 8:02:31\r\n\r\nSummary:\r\n" + body;
function fixture(format: H1SourceRecord["sourceFormat"] = "h1_json", body = rawJson(), repository?: string) {
  const root = directory(`.state/harness/tests/${newId("staging_source")}`); roots.add(root);
  const groupDir = directory(join(root, "raw")), batchPath = join(directory(join(groupDir, "batches")), "00000.jsonl"), manifestPath = join(groupDir, "manifest.json"), artifactPath = join(root, "artifact.json"), pointerPath = join(root, "latest.json");
  const repo = repository ?? (format === "h1_json" ? "zzzteph/bugbounty-monitor" : format === "converted_markdown" ? "ajaysenr/HackerOne-Disclosed-Reports" : "aldaor/HackerOneReports");
  const sourcePath = repo.startsWith("ramosslyz/") ? "json_reports/report_111.json" : format === "h1_json" ? "reports/111.json" : format === "converted_markdown" ? "reports/111.md" : "Synthetic/111.txt";
  const row = { index: 0, path: sourcePath, gitBlobSha1: git(body), expectedBytes: Buffer.byteLength(body), body };
  const manifest = { schemaVersion: 1, repository: repo, commit: "a".repeat(40), treeSha: "b".repeat(40), truncated: false,
    files: [{ path: sourcePath, sha: row.gitBlobSha1, size: row.expectedBytes, type: "blob" }] };
  const group = { directory: groupDir, repository: repo, commit: manifest.commit, treeSha: manifest.treeSha, manifestPath, manifestSha256: "", batchProofs: [{ path: batchPath, sha256: "", rows: 1 }] };
  const artifact = { schemaVersion: 1, sourceGroups: [group] };
  let batchText = JSON.stringify(row) + "\n";
  const seal = (replacement?: string) => { if (replacement !== undefined) batchText = replacement; writeJson(manifestPath, manifest); writeFileSync(batchPath, batchText);
    group.manifestSha256 = sha256(readFileSync(manifestPath)); group.batchProofs[0].sha256 = sha256(readFileSync(batchPath)); group.batchProofs[0].rows = batchText.split("\n").filter(line => line.trim()).length;
    writeJson(artifactPath, artifact); writeJson(pointerPath, { schemaVersion: 1, artifact: artifactPath, sha256: sha256(readFileSync(artifactPath)) }); };
  seal();
  const source = (more: Partial<H1SourceRecord> = {}): H1SourceRecord => ({ schemaVersion: 1, recordType: "h1.source", sourceId: "src_" + sha256([repo, manifest.commit, sourcePath, sha256(body)].join("\n")),
    reportId: "111", canonicalUrl: "https://hackerone.com/reports/111", sourceFormat: format, sourceSha256: sha256(body), sourceBytes: Buffer.byteLength(body),
    locator: { batchPath: relative(ROOT, batchPath), recordIndex: 0, repository: repo, commit: manifest.commit, treeSha: manifest.treeSha, path: sourcePath, gitBlobSha1: row.gitBlobSha1, manifestPath: relative(ROOT, manifestPath), manifestSha256: group.manifestSha256 },
    contentAvailability: format === "h1_json" ? "description_present" : format === "converted_markdown" ? "description_present" : "summary_only", sourcePublicFlag: format === "h1_json" ? true : null,
    currentUpstreamStatus: "not_revalidated", sourceMetadata: { title: null, program: null, disclosedAt: null, severity: null, weaknessLabel: null, cweIds: [] },
    rights: { license: "not-established", redistributionAllowed: false, sharedCorpusEligible: false }, trust: "untrusted-reference-data", ...more });
  return { root, body, row, manifest, group, artifact, batchPath, manifestPath, artifactPath, pointerPath, seal, source, catalog: () => new StagingSourceCatalog(pointerPath) };
}
function fragment(source: H1SourceRecord, section: string, pointer = "/vulnerability_information", kind: H1FragmentRecord["sectionKind"] = "description", changes: Partial<H1FragmentRecord> = {}): H1FragmentRecord {
  const start = changes.startByte ?? 0, end = changes.endByte ?? Buffer.byteLength(section), excerpt = Buffer.from(section).subarray(start, end), digest = sha256(excerpt);
  const value: H1FragmentRecord = { schemaVersion: 1, recordType: "h1.fragment", fragmentId: "", reportId: source.reportId, sourceId: source.sourceId, sourceSha256: source.sourceSha256,
    sectionKey: "source_section", sectionKind: kind, sectionPointer: pointer, coordinateSpace: pointer.startsWith("/") ? "json-string-utf8" : "raw-source-utf8", sectionSha256: sha256(section), startByte: start, endByte: end,
    lineStart: null, lineEnd: null, text: excerpt.toString("utf8"), excerptSha256: digest, excerptBytes: excerpt.length, inDefaultContext: true, ...changes };
  value.fragmentId = "frg_" + sha256(canonicalStaging([value.sourceId, value.sectionPointer, value.startByte, value.endByte, value.excerptSha256])); return value;
}

test("snapshot pointer, source pins and project-relative locators bind exact raw JSON and decoded UTF8 fragments", () => {
  const f = fixture(), c = f.catalog(), s = f.source({ sourceMetadata: { title: "Synthetic source", program: null, disclosedAt: null, severity: null, weaknessLabel: null, cweIds: [] } });
  expect(c.snapshotDigest).toBe(sha256(readFileSync(f.artifactPath))); expect([...c.declaredReportIds]).toEqual(["111"]);
  expect(() => c.verifySource(s)).not.toThrow(); expect(() => c.verifyFragment(fragment(s, "ç漢字\r\n", undefined, undefined, { lineStart: 1, lineEnd: 1 }))).not.toThrow();
  expect(s.sourceSha256).not.toBe(sha256("ç漢字\r\n")); expect(() => c.assertUnchanged()).not.toThrow();
  (c.declaredReportIds as Set<string>).add("invented"); expect(c.declaredReportIds.has("invented")).toBe(false);
});

test("recordIndex counts JSONL objects rather than physical lines or manifest index", () => {
  const f = fixture(), other = rawJson({ id: "222" }), second = { index: 1, path: "reports/222.json", gitBlobSha1: git(other), expectedBytes: Buffer.byteLength(other), body: other };
  f.manifest.files.push({ path: second.path, sha: second.gitBlobSha1, size: second.expectedBytes, type: "blob" }); f.seal("\n" + JSON.stringify(second) + "\n\n" + JSON.stringify(f.row) + "\n");
  const c = f.catalog(), s = f.source(); s.locator.recordIndex = 1; expect(() => c.verifySource(s)).not.toThrow();
  const bad = f.source(); expect(() => c.verifySource(bad)).toThrow("provenance-mismatch"); expect([...c.declaredReportIds].sort()).toEqual(["111", "222"]);
});

test("both approved JSON path styles work and report wrappers require real prefixed pointers", () => {
  const f = fixture("h1_json", JSON.stringify({ report: JSON.parse(rawJson()) }), "ramosslyz/hackerone_reports_downloader"), c = f.catalog(), s = f.source();
  c.verifySource(s); expect(() => c.verifyFragment(fragment(s, "ç漢字\r\n", "/report/vulnerability_information"))).not.toThrow();
  expect(() => c.verifyFragment(fragment(s, "ç漢字\r\n"))).toThrow("coordinate-space-mismatch");
});

test("source format, locator pins, hashes, size and actual payload IDs cannot be relabeled", () => {
  const f = fixture(), c = f.catalog(), initial = f.source();
  for (const change of [ { sourceFormat: "historical_text" }, { sourceBytes: initial.sourceBytes + 1 }, { locator: { ...initial.locator, recordIndex: 20 } },
    { locator: { ...initial.locator, commit: "c".repeat(40) } }, { locator: { ...initial.locator, manifestSha256: "c".repeat(64) } },
    { locator: { ...initial.locator, gitBlobSha1: "c".repeat(40) } } ] as Partial<H1SourceRecord>[]) expect(() => c.verifySource({ ...initial, ...change })).toThrow();
  const wrong = fixture("h1_json", rawJson({ id: "222" })); expect(() => wrong.catalog().verifySource(wrong.source())).toThrow("report-ID-mismatch");
});

test("metadata may be omitted but non-null values and CWE IDs must be actual source metadata", () => {
  const f = fixture("h1_json", rawJson({ team: { handle: "exact-program" }, disclosed_at: "2020-01-01", severity_rating: "medium", weakness: { name: "Explicit source label", cwe_id: "CWE-639" } })), c = f.catalog();
  const s = f.source({ sourceMetadata: { title: "Synthetic source", program: "exact-program", disclosedAt: "2020-01-01", severity: "medium", weaknessLabel: "Explicit source label", cweIds: ["CWE-639"] } });
  expect(() => c.verifySource(s)).not.toThrow();
  for (const field of ["title", "program", "disclosedAt", "severity", "weaknessLabel"] as const) expect(() => c.verifySource({ ...s, sourceMetadata: { ...s.sourceMetadata, [field]: "INVENTED_METADATA_SENTINEL" } })).toThrow("invented-source-metadata");
  expect(() => c.verifySource({ ...s, sourceMetadata: { ...s.sourceMetadata, cweIds: ["CWE-862"] } })).toThrow("invented-source-metadata");
});

test("summary category and field allowlists prevent description upgrades or arbitrary activity fragments", () => {
  const f = fixture("h1_json", rawJson({ vulnerability_information: null, summaries: [{ category: "team", content: "Team original string" }, { content: "Unclassified original string" }], activities: [{ message: "NOT_AN_ALLOWED_SECTION" }] })), c = f.catalog(), s = f.source({ contentAvailability: "summary_only" });
  c.verifySource(s); expect(() => c.verifyFragment(fragment(s, "Team original string", "/summaries/0/content", "team_summary"))).not.toThrow();
  expect(() => c.verifyFragment(fragment(s, "Unclassified original string", "/summaries/1/content", "unknown_summary"))).not.toThrow();
  expect(() => c.verifyFragment(fragment(s, "Unclassified original string", "/summaries/1/content", "researcher_summary"))).toThrow("section-kind");
  expect(() => c.verifyFragment(fragment(s, "NOT_AN_ALLOWED_SECTION", "/activities/0/message", "metadata"))).toThrow("section-kind");
  expect(() => c.verifySource({ ...s, contentAvailability: "description_present" })).toThrow("availability-upgrade");
});

test("private flags override dates/public hints and allow only actual metadata fragments", () => {
  const f = fixture("h1_json", rawJson({ public: false, disclosed_at: "2020-01-01", vulnerability_information: "PRIVATE_BODY_SENTINEL" })), c = f.catalog(), s = f.source({ sourcePublicFlag: false, contentAvailability: "private_explicit" });
  c.verifySource(s); expect(() => c.verifyFragment(fragment(s, "Synthetic source", "/title", "metadata"))).not.toThrow();
  let error = ""; try { c.verifyFragment(fragment(s, "PRIVATE_BODY_SENTINEL")); } catch (e) { error = (e as Error).message; }
  expect(error).toContain("section-kind-or-public-policy"); expect(error).not.toContain("PRIVATE_BODY_SENTINEL");
  expect(() => c.verifySource({ ...s, sourcePublicFlag: true })).toThrow();
  const unknown = fixture("h1_json", rawJson({ public: undefined, disclosed_at: "2020-01-01" })), catalog = unknown.catalog(), unconfirmed = unknown.source({ sourcePublicFlag: null, contentAvailability: "unconfirmed" });
  catalog.verifySource(unconfirmed); expect(() => catalog.verifyFragment(fragment(unconfirmed, "ç漢字\r\n"))).toThrow("public-policy");
});

test("external-reference-only strings cannot become a present description", () => {
  const f = fixture("h1_json", rawJson({ vulnerability_information: "https://example.invalid/only-reference\r\n" })), c = f.catalog();
  expect(() => c.verifySource(f.source())).toThrow("availability-upgrade"); expect(() => c.verifySource(f.source({ contentAvailability: "external_reference_only" }))).not.toThrow();
});

test("decoded section/source/excerpt hashes and UTF8 boundaries are different enforced coordinates", () => {
  const f = fixture(), c = f.catalog(), s = f.source(); c.verifySource(s);
  expect(() => c.verifyFragment(fragment(s, "ç漢字\r\n", undefined, undefined, { sectionSha256: s.sourceSha256 }))).toThrow("section-hash");
  expect(() => c.verifyFragment(fragment(s, "ç漢字\r\n", undefined, undefined, { startByte: 1, endByte: 3, text: null, inDefaultContext: false }))).toThrow("UTF8-span");
  expect(() => c.verifyFragment(fragment(s, "ç漢字\r\n", undefined, undefined, { lineStart: 1, lineEnd: 2 }))).toThrow("line-coordinates");
  const opaque = fragment(s, "ç漢字\r\n", undefined, undefined, { text: null, inDefaultContext: false }); expect(() => c.verifyFragment(opaque)).not.toThrow();
  expect(() => c.verifyFragment({ ...opaque, excerptSha256: "0".repeat(64), fragmentId: "frg_" + sha256(canonicalStaging([opaque.sourceId, opaque.sectionPointer, opaque.startByte, opaque.endByte, "0".repeat(64)])) })).toThrow("excerpt-mismatch");
});

test("converted Markdown fragments stay in real heading ranges and hash the entire raw source", () => {
  const body = "# Exact title\r\n| **Program** | Exact program |\r\n## Program Summary\r\nActual program text.\r\n## Vulnerability Details\r\nç漢字 detail.\r\n";
  const f = fixture("converted_markdown", body), c = f.catalog(), s = f.source({ sourceMetadata: { title: "Exact title", program: "Exact program", disclosedAt: null, severity: null, weaknessLabel: null, cweIds: [] } }); c.verifySource(s);
  const summaryStart = Buffer.byteLength(body.slice(0, body.indexOf("## Program Summary"))), detailStart = Buffer.byteLength(body.slice(0, body.indexOf("## Vulnerability Details")));
  expect(() => c.verifyFragment(fragment(s, body, "raw-markdown", "converted_program_summary", { startByte: summaryStart, endByte: detailStart }))).not.toThrow();
  expect(() => c.verifyFragment(fragment(s, body, "raw-markdown", "converted_details", { startByte: detailStart }))).not.toThrow();
  expect(() => c.verifyFragment(fragment(s, body, "raw-markdown", "converted_program_summary", { startByte: detailStart }))).toThrow("converted-range");
  expect(() => c.verifyFragment(fragment(s, body, "raw-markdown", "description", { startByte: detailStart }))).toThrow("converted-range");
  const absent = fixture("converted_markdown", "# Exact title\n## Program Summary\n> *No official summary provided by the program.*\n## Vulnerability Details\n*No vulnerability information available.*\n");
  expect(() => absent.catalog().verifySource(absent.source())).toThrow("availability-upgrade");
});

test.each(["*No program summary available.*", "> *No official summary provided by the program.*", ""])("unconfirmed converted sources cannot cite missing sections: %s", summary => {
  const body = `# Exact title\n## Program Summary\n${summary}\n## Vulnerability Details\n*No vulnerability information available.*\n`;
  const f = fixture("converted_markdown", body), c = f.catalog(), s = f.source({ contentAvailability: "unconfirmed" });
  c.verifySource(s);
  const summaryStart = Buffer.byteLength(body.slice(0, body.indexOf("## Program Summary"))), detailStart = Buffer.byteLength(body.slice(0, body.indexOf("## Vulnerability Details")));
  for (const [kind, startByte, endByte] of [["converted_program_summary", summaryStart, detailStart], ["converted_details", detailStart, Buffer.byteLength(body)]] as const) {
    const proof = fragment(s, body, "raw-markdown", kind, { startByte, endByte });
    expect(() => c.verifyFragment(proof)).toThrow("converted-content-unavailable");
    expect(() => verifyPortableStagingFragment(s, proof, Buffer.from(body))).toThrow("converted-content-unavailable");
  }
});

test("a real summary cannot lend body eligibility to absent details, or vice versa", () => {
  for (const summaryPresent of [true, false]) {
    const body = `# Exact title\n## Program Summary\n${summaryPresent ? "Actual summary." : "*No program summary available.*"}\n## Vulnerability Details\n${summaryPresent ? "*No vulnerability information available.*" : "Actual details."}\n`;
    const f = fixture("converted_markdown", body), c = f.catalog(), s = f.source({ contentAvailability: summaryPresent ? "summary_only" : "description_present" });
    c.verifySource(s);
    const summaryStart = Buffer.byteLength(body.slice(0, body.indexOf("## Program Summary"))), detailStart = Buffer.byteLength(body.slice(0, body.indexOf("## Vulnerability Details")));
    const proof = fragment(s, body, "raw-markdown", summaryPresent ? "converted_details" : "converted_program_summary", {
      startByte: summaryPresent ? detailStart : summaryStart, endByte: summaryPresent ? Buffer.byteLength(body) : detailStart });
    expect(() => c.verifyFragment(proof)).toThrow("converted-content-unavailable");
    expect(() => verifyPortableStagingFragment(s, proof, Buffer.from(body))).toThrow("converted-content-unavailable");
  }
});

test.each([" \r\n", "*No vulnerability information available.*\r\n", "https://example.invalid/reference\r\n"])("unconfirmed TXT cannot turn absent or external-only summary into evidence: %s", summary => {
  const body = txt(summary), f = fixture("historical_text", body), c = f.catalog(), s = f.source({ contentAvailability: "unconfirmed" });
  c.verifySource(s);
  const proof = fragment(s, body, "raw-text", "historical_summary", { startByte: Buffer.byteLength(body) - Buffer.byteLength(summary) });
  expect(() => c.verifyFragment(proof)).toThrow("converted-content-unavailable");
  expect(() => verifyPortableStagingFragment(s, proof, Buffer.from(body))).toThrow("converted-content-unavailable");
});

test("historical TXT Summary is not original description/team summary and preserves raw CRLF coordinates", () => {
  const body = txt(), f = fixture("historical_text", body), c = f.catalog(), s = f.source({ sourceMetadata: { title: "Exact title", program: "Exact program", disclosedAt: "04.07.2019 8:02:31", severity: "medium", weaknessLabel: "CWE-639 source label", cweIds: ["CWE-639"] } }); c.verifySource(s);
  const start = Buffer.byteLength(body.slice(0, body.indexOf("# Exact title")));
  expect(() => c.verifyFragment(fragment(s, body, "raw-text", "historical_summary", { startByte: start }))).not.toThrow();
  expect(() => c.verifyFragment(fragment(s, body, "raw-text", "team_summary", { startByte: start }))).toThrow("converted-range");
  expect(() => c.verifyFragment(fragment(s, body, "raw-text", "historical_summary", { startByte: 0 }))).toThrow("converted-range");
  expect(() => c.verifySource({ ...s, contentAvailability: "description_present" })).toThrow("availability-upgrade");
  const bad = fixture("historical_text", body.replace("/reports/111", "/reports/222")); expect(() => bad.catalog().verifySource(bad.source())).toThrow("historical-report-ID");
});

test("converted report identity headers cannot contradict source paths and related body links remain valid", () => {
  for (const header of ["| **Report ID** | [222](https://hackerone.com/reports/222) |", "| **Report ID** | [222](https://hackerone.com/reports/111) |", "**Report URL:** https://hackerone.com/reports/222", "# [Exact title](https://hackerone.com/reports/222)"]) {
    const f = fixture("converted_markdown", header + "\n## Vulnerability Details\nActual fixture source.\n"); expect(() => f.catalog().verifySource(f.source())).toThrow("converted-report-ID-mismatch");
  }
  const good = fixture("converted_markdown", "# Exact title\n| **Report ID** | [111](https://hackerone.com/reports/111) |\n## Vulnerability Details\nRelated discussion: https://hackerone.com/reports/222\nActual source text.\n"); expect(() => good.catalog().verifySource(good.source())).not.toThrow();
});

test("historical first-colon separator whitespace is tolerated for identity without rewriting original bytes", () => {
  const body = txt().replace("ReportLink:https:", "ReportLink: https:"), f = fixture("historical_text", body), c = f.catalog(), s = f.source();
  c.verifySource(s); const start = Buffer.byteLength(body.slice(0, body.indexOf("# Exact title")));
  expect(() => c.verifyFragment(fragment(s, body, "raw-text", "historical_summary", { startByte: start }))).not.toThrow();
});

test("verified source bytes are immutable snapshot data until mandatory final drift assertion", () => {
  const f = fixture(), c = f.catalog(), s = f.source(); writeFileSync(f.batchPath, "changed-after-snapshot\n");
  expect(() => c.verifySource(s)).not.toThrow(); expect(() => c.verifyFragment(fragment(s, "ç漢字\r\n"))).not.toThrow();
  expect(() => c.assertUnchanged()).toThrow("drift"); expect(() => { (c as any).snapshotDigest = "0".repeat(64); }).toThrow();
});

test("bad Unicode scalar source fields are rejected without rendering source strings in errors", () => {
  const f = fixture("h1_json", rawJson({ vulnerability_information: "\ud800PRIVATE_SENTINEL" })), c = f.catalog();
  let message = ""; try { c.verifySource(f.source()); } catch (e) { message = (e as Error).message; }
  expect(message).toContain("invalid-source-scalar"); expect(message).not.toContain("PRIVATE_SENTINEL");
});

test("pointer, artifact, manifest and batch drift fail closed even after source verification", () => {
  for (const target of ["pointerPath", "artifactPath", "manifestPath", "batchPath"] as const) {
    const f = fixture(), c = f.catalog(); c.verifySource(f.source()); writeFileSync(f[target], readFileSync(f[target]).toString("utf8") + " "); expect(() => c.assertUnchanged()).toThrow("drift");
  }
});

test("unapproved repositories, broken hash pins and out-of-group batch paths are rejected", () => {
  const unknown = fixture(); unknown.group.repository = "unknown/source"; unknown.manifest.repository = "unknown/source"; unknown.seal(); expect(() => unknown.catalog()).toThrow("unapproved");
  const f = fixture(); writeJson(f.pointerPath, { schemaVersion: 1, artifact: f.artifactPath, sha256: "0".repeat(64) }); expect(() => f.catalog()).toThrow("drift");
  const outside = fixture(), alternate = join(outside.root, "elsewhere.jsonl"); writeFileSync(alternate, JSON.stringify(outside.row)); outside.group.batchProofs[0].path = alternate; outside.seal(); expect(() => outside.catalog()).toThrow("batch-path-binding");
});

test("symlinked raw members and invalid UTF8 batches cannot enter the source catalog", () => {
  const f = fixture(), original = readFileSync(f.batchPath), target = join(f.root, "actual.jsonl"); writeFileSync(target, original); rmSync(f.batchPath); symlinkSync(target, f.batchPath); expect(() => f.catalog()).toThrow("symlinked");
  const bad = fixture(); writeFileSync(bad.batchPath, Buffer.from([0xff])); bad.group.batchProofs[0].sha256 = sha256(Buffer.from([0xff])); writeJson(bad.artifactPath, bad.artifact); writeJson(bad.pointerPath, { schemaVersion: 1, artifact: bad.artifactPath, sha256: sha256(readFileSync(bad.artifactPath)) }); expect(() => bad.catalog()).toThrow("UTF8");
});

test("portable source and fragment checks work after all original snapshot paths are removed", () => {
  const f = fixture(), s = f.source(), raw = Buffer.from(f.body), excerpt = fragment(s, "ç漢字\r\n"), originalSource = canonicalStaging(s), originalFragment = canonicalStaging(excerpt);
  rmSync(f.root, { recursive: true, force: true });
  expect(() => verifyPortableStagingSource(s, raw)).not.toThrow(); expect(() => verifyPortableStagingFragment(s, excerpt, raw)).not.toThrow();
  expect(canonicalStaging(s)).toBe(originalSource); expect(canonicalStaging(excerpt)).toBe(originalFragment); expect(raw.equals(Buffer.from(f.body))).toBe(true);
  expect(() => f.catalog()).toThrow("source-file-unavailable");
});

test("portable policy supports all four closed repositories and exact converted section ranges", () => {
  const md = "# Exact title\r\n## Program Summary\r\nSource summary.\r\n## Vulnerability Details\r\nExact source detail.\r\n";
  for (const [format, body, repository] of [
    ["h1_json", rawJson(), "zzzteph/bugbounty-monitor"],
    ["h1_json", JSON.stringify({ report: JSON.parse(rawJson()) }), "ramosslyz/hackerone_reports_downloader"],
    ["converted_markdown", md, "ajaysenr/HackerOne-Disclosed-Reports"],
    ["historical_text", txt(), "aldaor/HackerOneReports"],
  ] as const) {
    const f = fixture(format, body, repository), s = f.source(), raw = Buffer.from(body); rmSync(f.root, { recursive: true, force: true });
    expect(() => verifyPortableStagingSource(s, raw)).not.toThrow();
    const proof = format === "h1_json" ? fragment(s, "ç漢字\r\n", repository.startsWith("ramosslyz/") ? "/report/vulnerability_information" : "/vulnerability_information") :
      format === "converted_markdown" ? fragment(s, body, "raw-markdown", "converted_details", { startByte: Buffer.byteLength(body.slice(0, body.indexOf("## Vulnerability Details"))) }) :
      fragment(s, body, "raw-text", "historical_summary", { startByte: Buffer.byteLength(body.slice(0, body.indexOf("# Exact title"))) });
    expect(() => verifyPortableStagingFragment(s, proof, raw)).not.toThrow();
  }
});

test("portable byte, Git, format and member identity checks reject forged source records", () => {
  const f = fixture(), s = f.source(), raw = Buffer.from(f.body);
  expect(() => verifyPortableStagingSource(s, Buffer.concat([raw, Buffer.from(" ")]))).toThrow("SHA-or-size");
  expect(() => verifyPortableStagingSource({ ...s, sourceBytes: raw.length + 1 }, raw)).toThrow("SHA-or-size");
  expect(() => verifyPortableStagingSource({ ...s, locator: { ...s.locator, gitBlobSha1: "0".repeat(40) } }, raw)).toThrow("Git-blob");
  for (const change of [{ sourceFormat: "historical_text" }, { locator: { ...s.locator, repository: "unknown/public-source" } }, { locator: { ...s.locator, path: "reports/222.json" } }]) {
    const changed = { ...s, ...change } as H1SourceRecord; changed.sourceId = "src_" + sha256([changed.locator.repository, changed.locator.commit, changed.locator.path, changed.sourceSha256].join("\n"));
    expect(() => verifyPortableStagingSource(changed, raw)).toThrow("repository-format-or-path");
  }
  const wrongId = fixture("h1_json", rawJson({ id: "222" })); expect(() => verifyPortableStagingSource(wrongId.source(), Buffer.from(wrongId.body))).toThrow("report-ID-mismatch");
});

test("portable source proof retains private and unknown-public restrictions and copies metadata only", () => {
  const f = fixture("h1_json", rawJson({ public: false, vulnerability_information: "PRIVATE_BODY_SENTINEL" })), s = f.source({ sourcePublicFlag: false, contentAvailability: "private_explicit" }), raw = Buffer.from(f.body);
  expect(() => verifyPortableStagingSource(s, raw)).not.toThrow();
  expect(() => verifyPortableStagingFragment(s, fragment(s, "Synthetic source", "/title", "metadata"), raw)).not.toThrow();
  let message = ""; try { verifyPortableStagingFragment(s, fragment(s, "PRIVATE_BODY_SENTINEL"), raw); } catch (error) { message = (error as Error).message; }
  expect(message).toContain("public-policy"); expect(message).not.toContain("PRIVATE_BODY_SENTINEL");
  expect(() => verifyPortableStagingSource({ ...s, sourcePublicFlag: true, contentAvailability: "unconfirmed" }, raw)).toThrow("public-flag");
  expect(() => verifyPortableStagingSource({ ...s, sourceMetadata: { ...s.sourceMetadata, title: "Invented" } }, raw)).toThrow("invented-source-metadata");
  const unknown = fixture("h1_json", rawJson({ public: undefined })), u = unknown.source({ sourcePublicFlag: null, contentAvailability: "unconfirmed" });
  expect(() => verifyPortableStagingFragment(u, fragment(u, "ç漢字\r\n"), Buffer.from(unknown.body))).toThrow("public-policy");
});

test("portable fragments bind JSON wrapper, actual summary category and exact UTF8 bytes", () => {
  const body = JSON.stringify({ report: JSON.parse(rawJson({ summaries: [{ content: "Source summary" }] })) }), f = fixture("h1_json", body), s = f.source(), raw = Buffer.from(body);
  expect(() => verifyPortableStagingFragment(s, fragment(s, "Source summary", "/report/summaries/0/content", "unknown_summary"), raw)).not.toThrow();
  expect(() => verifyPortableStagingFragment(s, fragment(s, "Source summary", "/report/summaries/0/content", "team_summary"), raw)).toThrow("section-kind");
  expect(() => verifyPortableStagingFragment(s, fragment(s, "ç漢字\r\n"), raw)).toThrow("coordinate-space");
  expect(() => verifyPortableStagingFragment(s, fragment(s, "ç漢字\r\n", "/report/vulnerability_information", "description", { startByte: 1, endByte: 3, text: null, inDefaultContext: false }), raw)).toThrow("UTF8-span");
  const opaque = fragment(s, "ç漢字\r\n", "/report/vulnerability_information", "description", { text: null, inDefaultContext: false, excerptSha256: "0".repeat(64) });
  expect(() => verifyPortableStagingFragment(s, opaque, raw)).toThrow("excerpt-mismatch");
});

test("portable converted source checks prevent summary-to-description and range upgrades", () => {
  const body = txt(), f = fixture("historical_text", body), s = f.source(), raw = Buffer.from(body), startByte = Buffer.byteLength(body.slice(0, body.indexOf("# Exact title")));
  expect(() => verifyPortableStagingSource({ ...s, contentAvailability: "description_present" }, raw)).toThrow("availability-upgrade");
  expect(() => verifyPortableStagingFragment(s, fragment(s, body, "raw-text", "team_summary", { startByte }), raw)).toThrow("converted-range");
  expect(() => verifyPortableStagingFragment(s, fragment(s, body, "raw-text", "historical_summary", { startByte: 0 }), raw)).toThrow("converted-range");
  const wrong = fixture("historical_text", body.replace("/reports/111", "/reports/222")); expect(() => verifyPortableStagingSource(wrong.source(), Buffer.from(wrong.body))).toThrow("historical-report-ID");
});

test("portable checks reject invalid source scalars and enforce both record schemas", () => {
  const invalidScalar = fixture("h1_json", rawJson({ vulnerability_information: "\ud800SENTINEL" }));
  expect(() => verifyPortableStagingSource(invalidScalar.source(), Buffer.from(invalidScalar.body))).toThrow("invalid-source-scalar");
  const f = fixture(), s = f.source(), raw = Buffer.from(f.body), proof = fragment(s, "ç漢字\r\n");
  expect(() => verifyPortableStagingSource({ ...s, extra: true } as any, raw)).toThrow("unknown record field");
  expect(() => verifyPortableStagingFragment(s, { ...proof, extra: true } as any, raw)).toThrow("unknown record field");
  expect(() => verifyPortableStagingFragment(s, { ...proof, excerptBytes: proof.excerptBytes + 1 }, raw)).toThrow("coordinate/length");
});

test("portable checks accept string report IDs beyond safe numeric range without reading locator paths", () => {
  const id = "900719925474099312345", body = rawJson({ id }), f = fixture("h1_json", body), s = f.source();
  s.reportId = id; s.canonicalUrl = `https://hackerone.com/reports/${id}`; s.locator.path = `reports/${id}.json`;
  s.sourceId = "src_" + sha256([s.locator.repository, s.locator.commit, s.locator.path, s.sourceSha256].join("\n"));
  // Membership and review are separate caller gates; these paths are not opened here.
  s.locator.batchPath = ".state/nonexistent-portable/batch.jsonl"; s.locator.manifestPath = ".state/nonexistent-portable/manifest.json";
  rmSync(f.root, { recursive: true, force: true });
  expect(() => verifyPortableStagingSource(s, Buffer.from(body))).not.toThrow();
  expect(() => verifyPortableStagingFragment(s, fragment(s, "ç漢字\r\n"), Buffer.from(body))).not.toThrow();
});

test("portable fragment batches preserve owned bytes and indexed CRLF and UTF8 boundaries", () => {
  const prefix = "ç漢字\r\n", line = "Owned line\n", section = prefix + line.repeat(1200);
  const body = rawJson({ vulnerability_information: section }), f = fixture("h1_json", body), source = f.source(), raw = Buffer.from(body);
  const proofs = [0, 400, 800, 1199].map(index => {
    const startByte = Buffer.byteLength(prefix) + index * Buffer.byteLength(line);
    return fragment(source, section, undefined, undefined, { startByte, endByte: startByte + Buffer.byteLength("Owned line"), lineStart: index + 2, lineEnd: index + 2 });
  });
  const owned = verifyPortableStagingSourceFragments(source, proofs, raw);
  raw.fill(0);
  expect(owned.equals(Buffer.from(body))).toBe(true);
  expect(() => verifyPortableStagingSourceFragments(source, [proofs[0], { ...proofs[2], lineStart: 999, lineEnd: 999 }], Buffer.from(body))).toThrow("line-coordinates");
  const split = fragment(source, section, undefined, undefined, { startByte: 1, endByte: 2, text: null, inDefaultContext: false });
  expect(() => verifyPortableStagingSourceFragments(source, [split], Buffer.from(body))).toThrow("UTF8-span");
  const altered = Buffer.from(body); altered[altered.length - 1] ^= 1;
  expect(() => verifyPortableStagingSourceFragments(source, proofs, altered)).toThrow("SHA-or-size");
});

test("batch section reuse cannot turn private JSON metadata into body authority", () => {
  const body = rawJson({ public: false, vulnerability_information: "PRIVATE_BATCH_SENTINEL" }), f = fixture("h1_json", body);
  const source = f.source({ sourcePublicFlag: false, contentAvailability: "private_explicit" });
  const metadata = fragment(source, "Synthetic source", "/title", "metadata"), technical = fragment(source, "PRIVATE_BATCH_SENTINEL");
  expect(verifyPortableStagingSourceFragments(source, [metadata], Buffer.from(body)).equals(Buffer.from(body))).toBe(true);
  let failure: unknown;
  try { verifyPortableStagingSourceFragments(source, [metadata, technical], Buffer.from(body)); } catch (error) { failure = error; }
  expect(failure).toBeInstanceOf(Error);
  if (!(failure instanceof Error)) throw new Error("Expected private-source rejection");
  expect(failure.message).toContain("public-policy");
  expect(failure.message).not.toContain("PRIVATE_BATCH_SENTINEL");
});

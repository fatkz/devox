import { afterEach, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { exportH1StagingCompatibility, type H1StagingBridgeInput } from "../src/h1-staging-bridge";
import { StagingSourceCatalog, verifyPortableStagingFragment, verifyPortableStagingSource } from "../src/h1-staging-source";
import { canonicalStaging, parseStagingJson, type H1FragmentRecord, type H1SourceRecord } from "../src/h1-staging-schema";
import { checkH1Staging } from "../src/h1-staging";
import { loadReviewedH1Bundle } from "../src/h1-reviewed-bundle";
import { inside, ROOT, sha256, writeJson } from "../src/paths";
import { createConvertedFixture } from "./helpers/h1-converted-fixture";
import { sealReviewedRecord } from "./helpers/h1-reviewed-fixture";

// Synthetic project-local fixtures only. Never opens or rewrites completed producer staging.
const cleanups: Array<() => void> = [];
afterEach(() => { for (const cleanup of cleanups.reverse()) cleanup(); cleanups.length = 0; });
function source(body: string, format: H1SourceRecord["sourceFormat"] = "converted_markdown", availability: H1SourceRecord["contentAvailability"] = "description_present"): H1SourceRecord {
  const repository = format === "h1_json" ? "zzzteph/bugbounty-monitor" : format === "converted_markdown" ? "ajaysenr/HackerOne-Disclosed-Reports" : "aldaor/HackerOneReports";
  const path = format === "h1_json" ? "reports/111.json" : format === "converted_markdown" ? "reports/111.md" : "Synthetic/111.txt", commit = "a".repeat(40), sourceSha256 = sha256(body);
  return {
    schemaVersion: 1, recordType: "h1.source", sourceId: "src_" + sha256([repository, commit, path, sourceSha256].join("\n")), reportId: "111", canonicalUrl: "https://hackerone.com/reports/111",
    sourceFormat: format, sourceSha256, sourceBytes: Buffer.byteLength(body),
    locator: { batchPath: "synthetic/batches/00000.jsonl", recordIndex: 0, repository, commit, treeSha: "b".repeat(40), path, gitBlobSha1: createHash("sha1").update(`blob ${Buffer.byteLength(body)}\0`).update(body).digest("hex"), manifestPath: "synthetic/manifest.json", manifestSha256: "c".repeat(64) },
    contentAvailability: availability, sourcePublicFlag: format === "h1_json" ? true : null, currentUpstreamStatus: "not_revalidated",
    sourceMetadata: { title: null, program: null, disclosedAt: null, severity: null, weaknessLabel: null, cweIds: [] },
    rights: { license: "not-established", redistributionAllowed: false, sharedCorpusEligible: false }, trust: "untrusted-reference-data",
  };
}
function fragment(s: H1SourceRecord, section: string, kind: H1FragmentRecord["sectionKind"], startByte = 0, endByte = Buffer.byteLength(section), pointer = s.sourceFormat === "h1_json" ? "/vulnerability_information" : s.sourceFormat === "converted_markdown" ? "raw-markdown" : "raw-text"): H1FragmentRecord {
  const raw = Buffer.from(section), excerpt = raw.subarray(startByte, endByte), excerptSha256 = sha256(excerpt);
  return {
    schemaVersion: 1, recordType: "h1.fragment", fragmentId: "frg_" + sha256(canonicalStaging([s.sourceId, pointer, startByte, endByte, excerptSha256])), reportId: s.reportId, sourceId: s.sourceId, sourceSha256: s.sourceSha256,
    sectionKey: "synthetic", sectionKind: kind, sectionPointer: pointer, coordinateSpace: s.sourceFormat === "h1_json" ? "json-string-utf8" : "raw-source-utf8", sectionSha256: sha256(raw), startByte, endByte, lineStart: null, lineEnd: null,
    text: excerpt.length <= 2048 ? excerpt.toString("utf8") : null, excerptSha256, excerptBytes: excerpt.length, inDefaultContext: excerpt.length <= 2048,
  };
}
function fixture(options: Parameters<typeof createConvertedFixture>[0] = {}) {
  const f = createConvertedFixture(options); cleanups.push(f.cleanup); return f;
}
interface BridgeFixture {
  root: string; staging: string; snapshotPath: string; pointerPath: string;
  inventories: Array<{ inputDigest: string }>; files: Record<string, string>; persist(): void;
}
function pin(f: BridgeFixture): H1StagingBridgeInput {
  const snapshotDigest = sha256(readFileSync(f.snapshotPath));
  for (const inventory of f.inventories) inventory.inputDigest = snapshotDigest;
  f.persist();
  const runPath = join(f.staging, "run.json");
  writeJson(runPath, { schemaVersion: 1, recordType: "h1.run_manifest", runId: "synthetic-bridge-generation",
    inputPointer: { path: relative(ROOT, f.pointerPath), sha256: sha256(readFileSync(f.pointerPath)), artifact: relative(ROOT, f.snapshotPath), artifactSha256: snapshotDigest },
    versionsAndHashes: { toolVersion: "synthetic", promptVersion: "synthetic", schemaVersion: 1 },
    outputFiles: Object.values(f.files).filter(path => existsSync(path)).map(path => ({ path: relative(f.staging, path), sha256: sha256(readFileSync(path)) })) });
  return { directory: f.staging, exportDirectory: join(f.root, "compatibility-export"), generationManifestSha256: sha256(readFileSync(runPath)) };
}
function metadataFixture() {
  const f = fixture({ availability: "metadata_only" }); f.omitMethod();
  f.card.facts.rootCause = { value: null, basis: "not-stated", evidenceKeys: [], note: null };
  f.card.facts.summary.value = "The source explicitly marks vulnerability information as unavailable.";
  return f;
}
const header = "# Synthetic source\r\n\r\n| | |\r\n|---|---|\r\n| **Report ID** | [111](https://hackerone.com/reports/111) |\r\n| **Program** | Synthetic |\r\n| **Bounty** | — |\r\n| **Votes** | 0 |\r\n| **Reporter** | Synthetic |\r\n| **Asset** | — (—) |\r\n| **Reported** | 2020-01-01 |\r\n| **Resolution** | Resolved |\r\n\r\n";

test("explicit CWEs in original JSON metadata, title, description and summaries are accepted without taxonomy inference", () => {
  const body = JSON.stringify({ id: "111", public: true, title: "Literal CWE-79", weakness: { external_id: "CWE-502", name: "Literal CWE-639" }, cwe_ids: ["CWE-20"], vulnerability_information: "The source names CWE-89.", summaries: [{ category: "team", content: "The source names cwe-400." }], activities: [{ message: "CWE-999" }], attachments: [{ name: "CWE-321" }] });
  const s = source(body, "h1_json"); s.sourceMetadata.cweIds = ["CWE-20", "CWE-79", "CWE-89", "CWE-400", "CWE-502", "CWE-639"];
  expect(() => verifyPortableStagingSource(s, Buffer.from(body))).not.toThrow();
  for (const invented of ["CWE-862", "CWE-999", "CWE-321"]) expect(() => verifyPortableStagingSource({ ...s, sourceMetadata: { ...s.sourceMetadata, cweIds: [invented] } }, Buffer.from(body))).toThrow("invented-source-metadata");
  const camel = JSON.stringify({ id: "111", public: true, vulnerabilityInformation: "Explicit CWE-22." });
  const c = source(camel, "h1_json"); c.sourceMetadata.cweIds = ["CWE-22"];
  expect(() => verifyPortableStagingSource(c, Buffer.from(camel))).not.toThrow();
});

test("converted and historical CWEs retain literal title and body evidence rather than a weakness taxonomy lookup", () => {
  const md = "# Literal CWE-79\n| **Weakness** | CWE-502 source label |\n## Program Summary\nExplicit CWE-89.\n## Vulnerability Details\nExplicit CWE-400.\n";
  const s = source(md); s.sourceMetadata.cweIds = ["CWE-79", "CWE-89", "CWE-400", "CWE-502"];
  expect(() => verifyPortableStagingSource(s, Buffer.from(md))).not.toThrow();
  expect(() => verifyPortableStagingSource({ ...s, sourceMetadata: { ...s.sourceMetadata, cweIds: ["CWE-862"] } }, Buffer.from(md))).toThrow("invented-source-metadata");
  const txt = "ReportLink:https://hackerone.com/reports/111\nWeaknessName:Source label\nReporter:Synthetic\nReportedTo:Synthetic\nBountyAmount:\nSeverity:low\nState:Closed\nDateOfDisclosure:2020-01-01\nSummary:\n# Explicit CWE-639\nSource text names CWE-22.\n";
  const h = source(txt, "historical_text", "summary_only"); h.sourceMetadata.cweIds = ["CWE-639", "CWE-22"];
  expect(() => verifyPortableStagingSource(h, Buffer.from(txt))).not.toThrow();
});

test.each(["Please check: https://example.invalid/reference", "Please check:\r\n\r\nhttps://example.invalid/reference", "please check: [reference](https://example.invalid/reference)", "Please check:\n- <https://example.invalid/reference>", "See https://example.invalid/reference", "See [reference](https://example.invalid/reference)"])("closed reference prefix does not upgrade JSON content: %s", description => {
  const body = JSON.stringify({ id: "111", public: true, vulnerability_information: description });
  const s = source(body, "h1_json", "external_reference_only");
  expect(() => verifyPortableStagingSource(s, Buffer.from(body))).not.toThrow();
  expect(() => verifyPortableStagingSource({ ...s, contentAvailability: "description_present" }, Buffer.from(body))).toThrow("availability-upgrade");
  expect(() => verifyPortableStagingFragment(s, fragment(s, description, "description"), Buffer.from(body))).toThrow("content-unavailable");
});

test.each(["Please check: the server omits its ownership check.", "Please check: https://example.invalid/reference\nThe server discloses another owned fixture account's record.", "Please check the explanation at https://example.invalid/reference", "See https://example.invalid/reference for the ownership-check explanation.", "See the request body for the source-stated behavior."])("real source prose is not stripped as a reference prefix: %s", description => {
  const body = JSON.stringify({ id: "111", public: true, vulnerability_information: description });
  const s = source(body, "h1_json");
  expect(() => verifyPortableStagingSource(s, Buffer.from(body))).not.toThrow();
  expect(() => verifyPortableStagingSource({ ...s, contentAvailability: "external_reference_only" }, Buffer.from(body))).toThrow("availability-upgrade");
  expect(() => verifyPortableStagingFragment(s, fragment(s, description, "description"), Buffer.from(body))).not.toThrow();
});

test("whole initial Markdown metadata includes only recognized table scaffolding and stops before technical headings", () => {
  const body = header + "## Program Summary\r\nActual source summary.\r\n## Vulnerability Details\r\nActual source details.\r\n", s = source(body), end = Buffer.byteLength(header);
  const proof = fragment(s, body, "metadata", 0, end);
  expect(() => verifyPortableStagingFragment(s, proof, Buffer.from(body))).not.toThrow();
  expect(() => verifyPortableStagingFragment(s, fragment(s, body, "metadata", 0, end + 2), Buffer.from(body))).toThrow("converted-range");
  expect(() => verifyPortableStagingFragment(s, fragment(s, body, "converted_program_summary", 0, end), Buffer.from(body))).toThrow("converted-range");
  const unknown = header + "Technical prose outside a section.\n## Vulnerability Details\nActual details.\n", u = source(unknown);
  expect(() => verifyPortableStagingFragment(u, fragment(u, unknown, "metadata", 0, Buffer.byteLength(unknown.slice(0, unknown.indexOf("## Vulnerability")))), Buffer.from(unknown))).toThrow("converted-range");
});

test("fences and malformed closing markers cannot turn technical body into initial metadata or fake sections", () => {
  const body = "# Synthetic source\n```text\n## Vulnerability Details\nFenced text.\n```not-a-close\n## Program Summary\nStill fenced.\n```\n## Vulnerability Details\nActual details.\n";
  const s = source(body), firstHeading = body.indexOf("## Vulnerability Details"), actualHeading = body.lastIndexOf("## Vulnerability Details");
  expect(() => verifyPortableStagingSource(s, Buffer.from(body))).not.toThrow();
  expect(() => verifyPortableStagingFragment(s, fragment(s, body, "metadata", 0, actualHeading), Buffer.from(body))).toThrow("converted-range");
  expect(() => verifyPortableStagingFragment(s, fragment(s, body, "converted_details", firstHeading, actualHeading), Buffer.from(body))).toThrow("converted-range");
  expect(() => verifyPortableStagingFragment(s, fragment(s, body, "converted_details", actualHeading), Buffer.from(body))).not.toThrow();
});

test("unavailable placeholders, empty excerpts and header-only excerpts never become technical support", () => {
  for (const marker of ["*No vulnerability information available.*", "See title.", "N/A", "None", "—", "", "```\n```", "Please check: https://example.invalid/reference"]) {
    const body = `# Synthetic source\n## Vulnerability Details\n${marker}\n`, s = source(body, "converted_markdown", "unconfirmed"), start = body.indexOf("## Vulnerability Details");
    expect(() => verifyPortableStagingSource(s, Buffer.from(body))).not.toThrow();
    expect(() => verifyPortableStagingFragment(s, fragment(s, body, "converted_details", start), Buffer.from(body))).toThrow("content-unavailable");
    expect(() => verifyPortableStagingFragment(s, fragment(s, body, "metadata", start), Buffer.from(body))).not.toThrow();
  }
  const body = "# Synthetic source\n## Vulnerability Details\nActual details.\n*No vulnerability information available.*\n", s = source(body), start = body.indexOf("## Vulnerability Details"), marker = body.indexOf("*No vulnerability");
  for (const [a, b] of [[start, start], [start, start + "## Vulnerability Details\n".length], [marker, body.length]]) expect(() => verifyPortableStagingFragment(s, fragment(s, body, "converted_details", a, b), Buffer.from(body))).toThrow("content-unavailable");
  expect(() => verifyPortableStagingFragment(s, fragment(s, body, "metadata", marker), Buffer.from(body))).not.toThrow();
});

test("placeholder and reference-only JSON summaries cannot claim technical presence", () => {
  for (const content of ["*No program summary available.*", "Please check: https://example.invalid/reference", "See https://example.invalid/reference"]) {
    const body = JSON.stringify({ id: "111", public: true, summaries: [{ category: "team", content }] }), s = source(body, "h1_json", "unconfirmed");
    expect(() => verifyPortableStagingSource({ ...s, contentAvailability: "summary_only" }, Buffer.from(body))).toThrow("availability-upgrade");
    expect(() => verifyPortableStagingFragment(s, fragment(s, content, "team_summary", 0, Buffer.byteLength(content), "/summaries/0/content"), Buffer.from(body))).toThrow("content-unavailable");
  }
});

test("JSON missing and reference-only spans can retain byte proof as metadata but never technical evidence", () => {
  for (const text of ["", "See title.", "See https://example.invalid/reference", "*No vulnerability information available.*"]) {
    const body = JSON.stringify({ id: "111", public: true, vulnerability_information: text });
    const s = source(body, "h1_json", "unconfirmed"), original = fragment(s, text, "description");
    const projected = { ...original, sectionKind: "metadata" as const };
    expect(projected.fragmentId).toBe(original.fragmentId);
    expect(() => verifyPortableStagingFragment(s, original, Buffer.from(body))).toThrow("content-unavailable");
    expect(() => verifyPortableStagingFragment(s, projected, Buffer.from(body))).not.toThrow();
  }
  const text = "The source describes an actual ownership-check omission.", body = JSON.stringify({ id: "111", public: true, vulnerability_information: text });
  const s = source(body, "h1_json");
  expect(() => verifyPortableStagingFragment(s, fragment(s, text, "metadata"), Buffer.from(body))).toThrow("metadata-projection");
  const privateBody = JSON.stringify({ id: "111", public: false, vulnerability_information: "See title." });
  const privateSource = { ...source(privateBody, "h1_json", "private_explicit"), sourcePublicFlag: false };
  expect(() => verifyPortableStagingFragment(privateSource, fragment(privateSource, "See title.", "metadata"), Buffer.from(privateBody))).toThrow("public-policy");
});

test("born-metadata evidence cannot be mixed into a technical fact to bypass a second export", () => {
  const f = fixture({ details: "Actual synthetic source prose.", availability: "description_present" });
  const raw = f.raws.get(f.sources[0].sourceId)!.toString("utf8"), titleEnd = raw.indexOf("\n") + 1;
  const title = fragment(f.sources[0], raw, "metadata", 0, titleEnd);
  f.fragments.push(title); f.card.evidence.push({ key: "metadataContext", fragmentId: title.fragmentId });
  f.card.facts.rootCause.evidenceKeys = ["e1", "metadataContext"];
  f.persist();
  const validation = f.check();
  expect(validation.status).toBe("invalid"); expect(validation.referencesValid).toBe(false);
  expect(() => exportH1StagingCompatibility(pin(f))).toThrow("technical-fact-content-required");
});

test("unused method metadata is omitted only in an explicit versioned export with a new method identity", () => {
  const f = fixture({ details: "Actual synthetic source prose.", availability: "description_present" });
  const raw = f.raws.get(f.sources[0].sourceId)!.toString("utf8"), title = fragment(f.sources[0], raw, "metadata", 0, raw.indexOf("\n") + 1);
  f.fragments.push(title); f.method.evidence.push({ key: "unusedTitle", reportId: "111", fragmentId: title.fragmentId }); f.persist();
  const originalId = f.method.methodId, originalMethodBytes = readFileSync(f.files.methods);
  const result = exportH1StagingCompatibility(pin(f));
  const method = parseStagingJson(readFileSync(inside(join(result.stagingDirectory, "methods/00000.jsonl")), "utf8").trim());
  if (method.recordType !== "h1.method_candidate") throw new Error("Missing projected method");
  expect(result.manifest.bridgeVersion).toBe(2);
  expect(method.methodId).not.toBe(originalId); expect(method.evidence.some(entry => entry.key === "unusedTitle")).toBe(false);
  expect(method.sourceMechanism).toEqual(f.method.sourceMechanism);
  expect(readFileSync(inside(join(result.exportDirectory, "original", relative(f.staging, f.files.methods))))).toEqual(originalMethodBytes);
  const mappings = result.manifest.mappingPaths.flatMap(path => readFileSync(inside(join(result.exportDirectory, path)), "utf8").trim().split("\n").map(line => JSON.parse(line)));
  expect(mappings.find(row => row.originalId === originalId)?.methodEvidenceProjection).toEqual({ omittedAliases: ["unusedTitle"], originalMethodId: originalId, exportedMethodId: method.methodId });
});

test("explicit export is deterministic, preserves original generation/main bytes, exact spans and semantic identities", () => {
  const f = metadataFixture(), raw = f.raws.get(f.sources[0].sourceId)!, originalFragment = f.fragments[0];
  originalFragment.lineStart = raw.subarray(0, originalFragment.startByte).toString("utf8").split("\n").length;
  originalFragment.lineEnd = raw.subarray(0, originalFragment.endByte - 1).toString("utf8").split("\n").length;
  const input = pin(f), originalFiles = new Map(Object.values(f.files).filter(path => existsSync(path)).map(path => [path, readFileSync(path)]));
  const runRaw = readFileSync(join(f.staging, "run.json")), beforeFragment = canonicalStaging(f.fragments[0]);
  const first = exportH1StagingCompatibility(input), second = exportH1StagingCompatibility({ ...input, exportDirectory: join(f.root, "second-export") });
  expect(first.manifestSha256).toBe(second.manifestSha256); expect(first.manifest).toEqual(second.manifest);
  expect(first.manifest.reclassifiedFragments).toBe(1); expect(first.manifest.input.rawSnapshotDigest).toBe(sha256(readFileSync(f.snapshotPath)));
  expect(first.manifest.input.generationManifest.sha256).toBe(input.generationManifestSha256);
  expect(readFileSync(inside(join(first.exportDirectory, "original/run.json")))).toEqual(runRaw);
  expect(readFileSync(join(f.staging, "run.json"))).toEqual(runRaw);
  for (const [path, bytes] of originalFiles) {
    expect(readFileSync(path)).toEqual(bytes);
    expect(readFileSync(inside(join(first.exportDirectory, "original", relative(f.staging, path))))).toEqual(bytes);
    if (path !== f.files.fragments) expect(readFileSync(inside(join(first.stagingDirectory, relative(f.staging, path))))).toEqual(bytes);
  }
  const original = f.fragments[0], changed = parseStagingJson(readFileSync(inside(join(first.stagingDirectory, "fragments/00000.jsonl")), "utf8").trim());
  expect(changed).toEqual({ ...original, sectionKind: "metadata" }); expect(canonicalStaging(f.fragments[0])).toBe(beforeFragment);
  expect(() => verifyPortableStagingFragment(f.sources[0], original, f.raws.get(f.sources[0].sourceId)!)).toThrow("content-unavailable");
  if (changed.recordType !== "h1.fragment") throw new Error("Synthetic export did not preserve fragment type");
  expect(() => verifyPortableStagingFragment(f.sources[0], changed, f.raws.get(f.sources[0].sourceId)!)).not.toThrow();
  const mappings = first.manifest.mappingPaths.flatMap(path => readFileSync(inside(join(first.exportDirectory, path)), "utf8").trim().split("\n").map(line => JSON.parse(line)));
  const converted = mappings.find(row => row.change === "unavailable-source-fragment-to-metadata");
  expect(converted.originalId).toBe(original.fragmentId); expect(converted.exportedId).toBe(original.fragmentId);
  expect(converted).toMatchObject({ file: "fragments/00000.jsonl", line: 1, exportedFile: "fragments/00000.jsonl", exportedLine: 1 });
  expect(converted.originalRecordSha256).toBe(sha256(beforeFragment)); expect(converted.exportedRecordSha256).toBe(sha256(canonicalStaging(changed)));
  expect(converted.proof).toMatchObject({ startByte: original.startByte, endByte: original.endByte, excerptSha256: original.excerptSha256, sourceSha256: original.sourceSha256 });
  for (const file of first.manifest.files) expect(sha256(readFileSync(inside(join(first.exportDirectory, file.path))))).toBe(file.sha256);
  expect(() => exportH1StagingCompatibility(input)).toThrow("already-exists");
});

test("a bridge export is not approval or admission, and still needs a fresh independent staging check", () => {
  const f = metadataFixture(), result = exportH1StagingCompatibility(pin(f));
  expect(result.manifest).toMatchObject({ reviewed: false, admitted: false, activated: false, sharedPublicationAllowed: false, modelCalls: 0, networkRequests: 0, inputWrites: 0 });
  expect(result.manifest.requiredNextSteps).toEqual(["fresh-staging-check", "explicit-operator-review", "explicit-private-reference-admission"]);
  expect(() => loadReviewedH1Bundle({ manifestPath: result.manifestPath, sha256: result.manifestSha256 })).toThrow();
  const validation = checkH1Staging({ directory: result.stagingDirectory, rawSnapshotPath: f.pointerPath });
  cleanups.push(() => rmSync(inside(dirname(validation.artifact)), { recursive: true, force: true }));
  expect(validation.status).toBe("valid"); expect(validation.reviewed).toBe(false); expect(validation.activated).toBe(false);
  expect(validation.stagingDigest).toBe(result.manifest.exportedStagingDigest);
});

test("an explicit conversion cannot mutate or lend technical support to marker-only card evidence", () => {
  const f = fixture(), input = pin(f), original = readFileSync(f.files.fragments);
  expect(() => exportH1StagingCompatibility(input)).toThrow("technical-card-relies-on-reclassified-evidence");
  expect(existsSync(input.exportDirectory)).toBe(false); expect(readFileSync(f.files.fragments)).toEqual(original);
  const catalog = new StagingSourceCatalog(f.pointerPath); catalog.verifySource(f.sources[0]);
  const converted = catalog.reclassifyUnavailableFragment(f.fragments[0]); expect(converted?.sectionKind).toBe("metadata");
  expect(f.fragments[0].sectionKind).toBe("converted_details"); expect(() => catalog.verifyFragment(f.fragments[0])).toThrow("content-unavailable");
});

test("a technically valid fact may not retain reclassified evidence even alongside real summary evidence", () => {
  const f = fixture({ summary: "Actual source summary.", availability: "summary_only" }), raw = f.raws.get(f.sources[0].sourceId)!, body = raw.toString("utf8");
  const summary = fragment(f.sources[0], body, "converted_program_summary", body.indexOf("## Program Summary"), body.indexOf("## Vulnerability Details"));
  f.fragments.push(summary); f.card.evidence.push({ key: "e2", fragmentId: summary.fragmentId }); f.card.facts.rootCause.evidenceKeys = ["e1", "e2"];
  f.omitMethod(); const input = pin(f);
  expect(() => exportH1StagingCompatibility(input)).toThrow("technical-card-relies-on-reclassified-evidence");
});

test("method evidence cannot rely on reclassified missing details from a summary-bearing report", () => {
  const f = fixture({ summary: "Actual source summary.", availability: "summary_only" });
  f.card.facts.rootCause = { value: null, basis: "not-stated", evidenceKeys: [], note: null };
  const input = pin(f);
  expect(() => exportH1StagingCompatibility(input)).toThrow("technical-method-relies-on-reclassified-evidence");
  expect(existsSync(input.exportDirectory)).toBe(false);
});

test("real converted technical evidence and method identities stay unchanged", () => {
  const f = fixture({ details: "Actual source explanation.", availability: "description_present" }), input = pin(f), original = readFileSync(f.files.methods);
  const result = exportH1StagingCompatibility(input);
  expect(result.manifest.reclassifiedFragments).toBe(0);
  expect(readFileSync(inside(join(result.stagingDirectory, "methods/00000.jsonl")))).toEqual(original);
  expect(result.manifest.exportedStagingDigest).toBe(result.manifest.input.stagingDigest);
});

test("range laundering and source generation drift fail before any export write", () => {
  const f = metadataFixture(), raw = f.raws.get(f.sources[0].sourceId)!.toString("utf8");
  f.fragments[0] = fragment(f.sources[0], raw, "converted_details", 0, raw.indexOf("## Program Summary"));
  f.card.evidence[0].fragmentId = f.fragments[0].fragmentId; f.search.fragmentIds = [f.fragments[0].fragmentId];
  const input = pin(f);
  expect(() => exportH1StagingCompatibility(input)).toThrow("converted-range"); expect(existsSync(input.exportDirectory)).toBe(false);
  const good = metadataFixture(), pinned = pin(good);
  writeFileSync(good.files.fragments, readFileSync(good.files.fragments, "utf8") + " ");
  expect(() => exportH1StagingCompatibility(pinned)).toThrow("input-pin-or-drift"); expect(existsSync(pinned.exportDirectory)).toBe(false);
});

test("explicit generation, inventory and raw pointer pins cannot be substituted", () => {
  const f = metadataFixture(), input = pin(f);
  expect(() => exportH1StagingCompatibility({ ...input, generationManifestSha256: "0".repeat(64) })).toThrow("input-pin-or-drift");
  f.inventories[0].inputDigest = "0".repeat(64); f.persist();
  const runPath = join(f.staging, "run.json"), run = JSON.parse(readFileSync(runPath, "utf8"));
  run.outputFiles = Object.values(f.files).filter(path => existsSync(path)).map(path => ({ path: relative(f.staging, path), sha256: sha256(readFileSync(path)) }));
  writeJson(runPath, run);
  expect(() => exportH1StagingCompatibility({ ...input, generationManifestSha256: sha256(readFileSync(runPath)) })).toThrow("inventory-generation-input-pin");
  const g = metadataFixture(), other = pin(g); writeFileSync(g.pointerPath, readFileSync(g.pointerPath, "utf8") + " ");
  expect(() => exportH1StagingCompatibility(other)).toThrow("input-pin-or-drift");
});

test("source and staging overlap, symlinked input and existing exports are never writable destinations", () => {
  const f = metadataFixture(), input = pin(f);
  for (const output of [f.staging, join(f.staging, "new-export"), f.root]) expect(() => exportH1StagingCompatibility({ ...input, exportDirectory: output })).toThrow("overlaps-input-staging");
  expect(() => exportH1StagingCompatibility({ ...input, exportDirectory: join(f.rawDirectory, "new-export") })).toThrow("overlaps-source-input");
  const saved = join(f.root, "original-fragments.jsonl"); writeFileSync(saved, readFileSync(f.files.fragments)); rmSync(f.files.fragments); symlinkSync(saved, f.files.fragments);
  expect(() => exportH1StagingCompatibility(input)).toThrow(); expect(existsSync(input.exportDirectory)).toBe(false);
});

test("an explicit bridge cannot manufacture Git provenance for a native API source", () => {
  const f = metadataFixture(); f.sources[0].locator.repository = "hackerone/official-api"; sealReviewedRecord(f.sources[0]);
  const input = pin(f);
  expect(() => exportH1StagingCompatibility(input)).toThrow("source-locator-provenance-mismatch"); expect(existsSync(input.exportDirectory)).toBe(false);
});

test("historical unavailable summaries retain exact raw-text spans through the same explicit export", () => {
  const f = metadataFixture(), body = "ReportLink:https://hackerone.com/reports/111\r\nWeaknessName:Source label\r\nReporter:Synthetic\r\nReportedTo:Synthetic\r\nBountyAmount:\r\nSeverity:low\r\nState:Closed\r\nDateOfDisclosure:2020-01-01\r\nSummary:\r\nN/A\r\n";
  const raw = Buffer.from(body), s = source(body, "historical_text", "metadata_only"), path = s.locator.path;
  writeJson(f.manifestPath, { schemaVersion: 1, repository: s.locator.repository, commit: s.locator.commit, treeSha: s.locator.treeSha, truncated: false, files: [{ path, sha: s.locator.gitBlobSha1, size: raw.length, type: "blob" }] });
  writeFileSync(f.batchPath, JSON.stringify({ index: 0, path, gitBlobSha1: s.locator.gitBlobSha1, expectedBytes: raw.length, body }) + "\n");
  Object.assign(s.locator, { batchPath: relative(ROOT, f.batchPath), manifestPath: relative(ROOT, f.manifestPath), manifestSha256: sha256(readFileSync(f.manifestPath)) });
  writeJson(f.snapshotPath, { schemaVersion: 1, sourceGroups: [{ directory: f.rawDirectory, repository: s.locator.repository, commit: s.locator.commit, treeSha: s.locator.treeSha, manifestPath: f.manifestPath, manifestSha256: s.locator.manifestSha256, batchProofs: [{ path: f.batchPath, sha256: sha256(readFileSync(f.batchPath)), rows: 1 }] }] });
  writeJson(f.pointerPath, { schemaVersion: 1, artifact: f.snapshotPath, sha256: sha256(readFileSync(f.snapshotPath)) });
  const proof = fragment(s, body, "historical_summary", Buffer.byteLength(body.slice(0, body.indexOf("N/A"))));
  f.sources.splice(0, f.sources.length, s); f.fragments.splice(0, f.fragments.length, proof);
  Object.assign(f.inventories[0], { sourceIds: [s.sourceId], selectedSourceIds: [s.sourceId] });
  Object.assign(f.card, { sourceIds: [s.sourceId], evidence: [{ key: "e1", fragmentId: proof.fragmentId }] }); f.search.fragmentIds = [proof.fragmentId];
  const result = exportH1StagingCompatibility(pin(f)), changed = parseStagingJson(readFileSync(inside(join(result.stagingDirectory, "fragments/00000.jsonl")), "utf8").trim());
  expect(changed).toEqual({ ...proof, sectionKind: "metadata" });
  expect(() => verifyPortableStagingFragment(s, proof, raw)).toThrow("content-unavailable");
  if (changed.recordType !== "h1.fragment") throw new Error("Synthetic export did not preserve fragment type");
  expect(() => verifyPortableStagingFragment(s, changed, raw)).not.toThrow();
});

test.each(["affectedVersions", "rootCause", "preconditions", "actors", "trustBoundary", "operation", "discoveryMethod", "sourceReproduction", "sourceProof", "sourceImpact", "sourceMitigation", "sourceFalsePositiveNotes"])("no technical card field may depend on reclassified evidence: %s", field => {
  const f = metadataFixture();
  f.card.facts[field] = { value: "Unsupported technical assertion.", basis: "direct", evidenceKeys: ["e1"], note: null };
  const input = pin(f); expect(() => exportH1StagingCompatibility(input)).toThrow("technical-card-relies-on-reclassified-evidence");
  expect(existsSync(input.exportDirectory)).toBe(false);
});

test("more than4096 input main files export every record into bounded mapped shards without losing original bytes", () => {
  const f = fixture({ details: "x".repeat(4200), availability: "description_present" }), body = f.raws.get(f.sources[0].sourceId)!.toString("utf8");
  const content = body.indexOf("## Vulnerability Details\n") + "## Vulnerability Details\n".length;
  const proofs = Array.from({ length: 4100 }, (_, index) => fragment(f.sources[0], body, "converted_details", content + index, content + index + 1));
  f.fragments.splice(0, f.fragments.length, proofs[0]);
  f.card.evidence[0].fragmentId = proofs[0].fragmentId; f.search.fragmentIds = [proofs[0].fragmentId]; f.method.evidence[0].fragmentId = proofs[0].fragmentId;
  for (const key of ["cards", "search", "methods"] as const) {
    const previous = f.files[key]; f.files[key] = join(dirname(previous), "09123.jsonl"); rmSync(previous);
  }
  const input = pin(f), runPath = join(f.staging, "run.json"), run = JSON.parse(readFileSync(runPath, "utf8"));
  for (let index = 1; index < proofs.length; index++) {
    const path = `fragments/${String(index).padStart(5, "0")}.jsonl`, bytes = canonicalStaging(proofs[index]) + "\n";
    writeFileSync(join(f.staging, path), bytes); run.outputFiles.push({ path, sha256: sha256(bytes) });
  }
  writeJson(runPath, run); input.generationManifestSha256 = sha256(readFileSync(runPath));
  const result = exportH1StagingCompatibility(input), m = result.manifest, activeFiles = m.files.filter(file => file.kind === "exported-main");
  expect(m.input.mainFiles.length).toBeGreaterThan(4096);
  expect(m.limits).toEqual({ inputFiles: 16384, inputFileBytes: 64 * 1024 * 1024, inputTotalBytes: 512 * 1024 * 1024, records: 200000, exportedMainFiles: 4095, shardRecords: 1000, shardBytes: 4 * 1024 * 1024 });
  expect(activeFiles.length).toBeLessThan(4096); expect(activeFiles.length).toBe(10);
  expect(m.records).toBe(4105); expect(m.reclassifiedFragments).toBe(0);
  for (const file of m.input.mainFiles) {
    const original = readFileSync(join(f.staging, file.path));
    expect(sha256(original)).toBe(file.sha256);
    expect(readFileSync(inside(join(result.exportDirectory, "original", file.path)))).toEqual(original);
  }
  const exportedRows = new Map<string, string[]>(), fragmentIds = new Set<string>();
  for (const file of activeFiles) {
    const path = file.path.slice("staging/".length), raw = readFileSync(inside(join(result.exportDirectory, file.path))), lines = raw.toString("utf8").trim().split("\n");
    exportedRows.set(path, lines);
    if (!path.startsWith("inventory/")) { expect(raw.length).toBeLessThanOrEqual(m.limits.shardBytes); expect(lines.length).toBeLessThanOrEqual(m.limits.shardRecords); }
    for (const line of lines) { const record = parseStagingJson(line); if (record.recordType === "h1.fragment") fragmentIds.add(record.fragmentId); }
  }
  expect(fragmentIds).toEqual(new Set(proofs.map(proof => proof.fragmentId)));
  const mappings = m.mappingPaths.flatMap(path => readFileSync(inside(join(result.exportDirectory, path)), "utf8").trim().split("\n").map(line => JSON.parse(line)));
  expect(mappings.length).toBe(m.records);
  for (const mapping of mappings) {
    const line = exportedRows.get(mapping.exportedFile)?.[mapping.exportedLine - 1]; expect(line).toBeDefined();
    expect(sha256(canonicalStaging(parseStagingJson(line!)))).toBe(mapping.exportedRecordSha256);
    expect(mapping.originalId).toBe(mapping.exportedId); expect(mapping.originalRecordSha256).toBe(mapping.exportedRecordSha256);
  }
  for (const group of ["cards/reports", "cards/search", "methods"]) {
    expect(exportedRows.has(`${group}/00000.jsonl`)).toBe(true);
    expect(mappings.some(mapping => mapping.file === `${group}/09123.jsonl` && mapping.exportedFile === `${group}/00000.jsonl` && mapping.line === 1 && mapping.exportedLine === 1)).toBe(true);
  }
}, 60000);

test("resharding uses serialized UTF8 byte bounds before the record limit and remains deterministic", () => {
  const f = fixture({ details: "\\\"".repeat(1600), availability: "description_present" }), body = f.raws.get(f.sources[0].sourceId)!.toString("utf8");
  const content = body.indexOf("## Vulnerability Details\n") + "## Vulnerability Details\n".length;
  const proofs = Array.from({ length: 1000 }, (_, index) => fragment(f.sources[0], body, "converted_details", content + index, content + index + 2048));
  f.fragments.splice(0, f.fragments.length, ...proofs);
  f.card.evidence[0].fragmentId = proofs[0].fragmentId; f.search.fragmentIds = [proofs[0].fragmentId]; f.method.evidence[0].fragmentId = proofs[0].fragmentId;
  const input = pin(f), first = exportH1StagingCompatibility(input), second = exportH1StagingCompatibility({ ...input, exportDirectory: join(f.root, "second-sharded-export") });
  expect(first.manifestSha256).toBe(second.manifestSha256);
  const shards = first.manifest.files.filter(file => file.kind === "exported-main" && file.path.startsWith("staging/fragments/"));
  expect(shards.length).toBeGreaterThan(1); expect(shards[0].bytes).toBeLessThanOrEqual(first.manifest.limits.shardBytes);
  let count = 0;
  for (const shard of shards) {
    const raw = readFileSync(inside(join(first.exportDirectory, shard.path))), rows = raw.toString("utf8").trim().split("\n");
    expect(raw.length).toBeLessThanOrEqual(first.manifest.limits.shardBytes);
    expect(rows.length).toBeLessThan(first.manifest.limits.shardRecords); count += rows.length;
  }
  expect(count).toBe(proofs.length);
  expect(readFileSync(inside(join(first.exportDirectory, "original/fragments/00000.jsonl")))).toEqual(readFileSync(f.files.fragments));
}, 30000);

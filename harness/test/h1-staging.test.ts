import { afterEach, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { checkH1Staging, recordH1StagingReview, writeH1StagingSchemas } from "../src/h1-staging";
import { canonicalStaging, STAGING_FACT_FIELDS } from "../src/h1-staging-schema";
import { directory, inside, newId, ROOT, sha256, writeExclusive } from "../src/paths";

// Synthetic pinned files only: actual record/provenance/reference validators,
// with no model, source network, production corpus or installed OMP use.
const roots = new Set<string>(), stages = new Set<string>(), receipts = new Set<string>();
afterEach(() => {
  const output = inside(".state/harness/staging-checks");
  if (existsSync(output)) for (const name of readdirSync(output)) {
    const path = join(output, name, "result.json"); if (!existsSync(path)) continue;
    try { const record = JSON.parse(readFileSync(path, "utf8")); if (stages.has(record.directory)) rmSync(dirname(path), { recursive: true, force: true }); } catch {}
  }
  for (const receipt of receipts) rmSync(dirname(inside(receipt)), { recursive: true, force: true }); receipts.clear();
  for (const root of roots) rmSync(root, { recursive: true, force: true }); roots.clear(); stages.clear();
});
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value));
function seal(record: any): any {
  if (record.recordType === "h1.source") record.sourceId = "src_" + sha256([record.locator.repository, record.locator.commit, record.locator.path, record.sourceSha256].join("\n"));
  else if (record.recordType === "h1.fragment") record.fragmentId = "frg_" + sha256(canonicalStaging([record.sourceId, record.sectionPointer, record.startByte, record.endByte, record.excerptSha256]));
  else if (record.recordType === "h1.report_card") { const { cardId: _id, contentSha256: _sha, ...body } = record; record.contentSha256 = sha256(canonicalStaging(body)); record.cardId = `rpt_${record.reportId}_${record.contentSha256.slice(0, 16)}`; }
  else if (record.recordType === "h1.search_card") { const { cardId: _id, ...body } = record; record.cardId = `sch_${record.reportId}_${sha256(canonicalStaging(body)).slice(0, 16)}`; }
  else if (record.recordType === "h1.method_candidate") { const { methodId: _id, ...body } = record; record.methodId = "mth_" + sha256(canonicalStaging(body)).slice(0, 16); }
  return record;
}
function fixture(mode: "description" | "metadata" | "private" = "description") {
  const root = directory(`.state/harness/tests/${newId("h1_staging")}`); roots.add(root);
  const staging = join(root, "staging"), rawDirectory = join(root, "raw"), manifestPath = join(rawDirectory, "tree-manifest.json"), batchPath = join(rawDirectory, "batches", "00000.jsonl"), snapshotPath = join(root, "snapshot.json"), pointerPath = join(root, "pointer.json"); stages.add(staging);
  const repository = "zzzteph/bugbounty-monitor", commit = "a".repeat(40), treeSha = "b".repeat(40), inputs = new Map<string, Buffer>();
  const put = (path: string, value: string): void => { writeExclusive(path, value); inputs.set(path, Buffer.from(value)); };
  const rows = ["111", "222"].map((id, index) => {
    const body = JSON.stringify({ id, public: mode !== "private", title: "Synthetic source", ...(mode === "description" ? { vulnerability_information: "ç漢字\r\n" } : {}) });
    return { index, path: `reports/${id}.json`, body, expectedBytes: Buffer.byteLength(body), gitBlobSha1: createHash("sha1").update(`blob ${Buffer.byteLength(body)}\0`).update(body).digest("hex") };
  });
  const manifest = JSON.stringify({ schemaVersion: 1, repository, commit, treeSha, truncated: false, files: rows.map(row => ({ path: row.path, sha: row.gitBlobSha1, size: row.expectedBytes, type: "blob", mode: "100644" })) }); put(manifestPath, manifest);
  const batch = rows.map(row => JSON.stringify(row)).join("\n") + "\n"; put(batchPath, batch);
  const snapshot = JSON.stringify({ schemaVersion: 1, sourceGroups: [{ directory: rawDirectory, repository, commit, treeSha, manifestPath, manifestSha256: sha256(manifest), batchProofs: [{ path: batchPath, sha256: sha256(batch), rows: rows.length }] }] }); put(snapshotPath, snapshot);
  put(pointerPath, JSON.stringify({ schemaVersion: 1, kind: "raw-download-latest-pointer", artifact: snapshotPath, sha256: sha256(snapshot) }));
  const availability = mode === "description" ? "description_present" : mode === "metadata" ? "metadata_only" : "private_explicit";
  const sources = rows.map((row, index) => seal({ schemaVersion: 1, recordType: "h1.source", sourceId: "", reportId: index ? "222" : "111", canonicalUrl: `https://hackerone.com/reports/${index ? "222" : "111"}`, sourceFormat: "h1_json", sourceSha256: sha256(row.body), sourceBytes: row.expectedBytes,
    locator: { batchPath: relative(ROOT, batchPath), recordIndex: index, repository, commit, treeSha, path: row.path, gitBlobSha1: row.gitBlobSha1, manifestPath: relative(ROOT, manifestPath), manifestSha256: sha256(manifest) }, contentAvailability: availability, sourcePublicFlag: mode !== "private", currentUpstreamStatus: "not_revalidated",
    sourceMetadata: { title: "Synthetic source", program: null, disclosedAt: null, severity: null, weaknessLabel: null, cweIds: [] }, rights: { license: "not-established", redistributionAllowed: false, sharedCorpusEligible: false }, trust: "untrusted-reference-data" }));
  const text = mode === "description" ? "ç漢字\r\n" : "Synthetic source";
  const fragments = sources.map(source => seal({ schemaVersion: 1, recordType: "h1.fragment", fragmentId: "", reportId: source.reportId, sourceId: source.sourceId, sourceSha256: source.sourceSha256, sectionKey: mode === "description" ? "description" : "title", sectionKind: mode === "description" ? "description" : "metadata", sectionPointer: mode === "description" ? "/vulnerability_information" : "/title", coordinateSpace: "json-string-utf8", sectionSha256: sha256(text), startByte: 0, endByte: Buffer.byteLength(text), lineStart: null, lineEnd: null, text, excerptSha256: sha256(text), excerptBytes: Buffer.byteLength(text), inDefaultContext: true }));
  const facts = Object.fromEntries(STAGING_FACT_FIELDS.map(field => [field, { value: null, basis: "not-stated", evidenceKeys: [], note: null }])); facts.summary = { value: "Synthetic source statement.", basis: "direct", evidenceKeys: ["e1"], note: null };
  const card = seal({ schemaVersion: 1, recordType: "h1.report_card", cardId: "", reportId: "111", sourceIds: [sources[0].sourceId], contentAvailability: availability, analysisStatus: "partial", evidence: [{ key: "e1", fragmentId: fragments[0].fragmentId }], facts, limitations: ["Synthetic control fixture, no target validation."], openQuestions: [], relatedReportIds: [], review: { status: "unreviewed", verifiedByHuman: false }, admission: "staging_only", contentSha256: "" });
  const search = seal({ schemaVersion: 1, recordType: "h1.search_card", cardId: "", reportId: "111", title: "Synthetic source", contentAvailability: availability, headline: null, keywords: ["synthetic"], preconditions: [], reportCardId: card.cardId, fragmentIds: [fragments[0].fragmentId], reviewStatus: "unreviewed", admission: "staging_only" });
  const method = seal({ schemaVersion: 1, recordType: "h1.method_candidate", methodId: "", title: "Synthetic candidate", sourceReportIds: ["111"], supportLevel: "single-report", evidence: [{ key: "e1", reportId: "111", fragmentId: fragments[0].fragmentId }], applicability: { features: [], preconditions: [], requiredActors: ["owned fixture account"], unsupportedConditions: [] }, invariant: "Synthetic declared invariant", sourceMechanism: { value: "Synthetic source mechanism", basis: "direct", evidenceKeys: ["e1"], note: null }, controlledChecks: [{ order: 1, purpose: "Proposed fixture control", kind: "control", basis: "analyst-proposed", evidenceKeys: [], expectedEvidence: [] }], falsePositiveConditions: [], stopConditions: ["Stop outside declared scope."], capabilityNeeds: [], limitations: [], review: { status: "unreviewed", verifiedByHuman: false }, admission: "staging_only", sharedPublicationAllowed: false });
  const inventories = sources.map((source, index) => ({ schemaVersion: 1, recordType: "h1.report_inventory", reportId: source.reportId, sourceIds: [source.sourceId], selectedSourceIds: [source.sourceId], contentAvailability: availability, processingStatus: index ? "pending" : "processed", reason: index ? "synthetic pending control" : null, inputDigest: sha256(source.sourceSha256), reportCardId: index ? null : card.cardId }));
  const files = { sources: join(staging, "inventory/sources.jsonl"), inventories: join(staging, "inventory/reports.jsonl"), fragments: join(staging, "fragments/00000.jsonl"), cards: join(staging, "cards/reports/00000.jsonl"), search: join(staging, "cards/search/00000.jsonl"), methods: join(staging, "methods/00000.jsonl") };
  let includeMethod = mode === "description";
  const persist = () => {
    seal(card); inventories[0].reportCardId = card.cardId; search.reportCardId = card.cardId; seal(search); seal(method);
    const groups = { sources, inventories, fragments, cards: [card], search: [search], methods: includeMethod ? [method] : [] };
    for (const [key, records] of Object.entries(groups)) { const path = inside(files[key as keyof typeof files]); if (!records.length) { rmSync(path, { force: true }); continue; } directory(dirname(path)); writeFileSync(path, records.map(canonicalStaging).join("\n") + "\n"); }
  };
  persist();
  return { root, staging, rawDirectory, pointerPath, snapshotPath, batchPath, inputs, files, sources, fragments, card, search, method, inventories, persist,
    omitMethod: () => { includeMethod = false; }, check: () => checkH1Staging({ directory: staging, rawSnapshotPath: pointerPath }) };
}

function mixedSameReportFixture() {
  const f = fixture(), rows = readFileSync(f.batchPath, "utf8").trim().split("\n").map(line => JSON.parse(line));
  const alternate = rows[1]; alternate.path = "reports/alternate/111.json";
  alternate.body = JSON.stringify({ id: "111", public: true, title: "Synthetic source" }); alternate.expectedBytes = Buffer.byteLength(alternate.body);
  alternate.gitBlobSha1 = createHash("sha1").update(`blob ${alternate.expectedBytes}\0`).update(alternate.body).digest("hex");
  const manifestPath = inside(f.sources[0].locator.manifestPath), manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  manifest.files[1] = { path: alternate.path, sha: alternate.gitBlobSha1, size: alternate.expectedBytes, type: "blob", mode: "100644" };
  writeFileSync(manifestPath, JSON.stringify(manifest)); writeFileSync(f.batchPath, rows.map(row => JSON.stringify(row)).join("\n") + "\n");
  const snapshot = JSON.parse(readFileSync(f.snapshotPath, "utf8")), manifestSha = sha256(readFileSync(manifestPath));
  snapshot.sourceGroups[0].manifestSha256 = manifestSha; snapshot.sourceGroups[0].batchProofs[0].sha256 = sha256(readFileSync(f.batchPath)); writeFileSync(f.snapshotPath, JSON.stringify(snapshot));
  const pointer = JSON.parse(readFileSync(f.pointerPath, "utf8")); pointer.sha256 = sha256(readFileSync(f.snapshotPath)); writeFileSync(f.pointerPath, JSON.stringify(pointer));
  for (const source of f.sources) source.locator.manifestSha256 = manifestSha;
  const source = f.sources[1]; source.reportId = "111"; source.canonicalUrl = "https://hackerone.com/reports/111"; source.sourceSha256 = sha256(alternate.body); source.sourceBytes = alternate.expectedBytes;
  source.locator.path = alternate.path; source.locator.gitBlobSha1 = alternate.gitBlobSha1; source.contentAvailability = "metadata_only"; seal(source);
  const fragment = f.fragments[1]; Object.assign(fragment, { reportId: "111", sourceId: source.sourceId, sourceSha256: source.sourceSha256, sectionKey: "title", sectionKind: "metadata", sectionPointer: "/title", text: "Synthetic source", startByte: 0, endByte: Buffer.byteLength("Synthetic source"), excerptBytes: Buffer.byteLength("Synthetic source"), sectionSha256: sha256("Synthetic source"), excerptSha256: sha256("Synthetic source") }); seal(fragment);
  f.inventories.splice(1); f.inventories[0].sourceIds = f.sources.map(item => item.sourceId).sort(); f.inventories[0].selectedSourceIds = [...f.inventories[0].sourceIds];
  f.omitMethod(); f.persist(); for (const path of f.inputs.keys()) f.inputs.set(path, readFileSync(path));
  return f;
}

test("six valid record types reconstruct pinned sources and references without review, activation or publication", () => {
  const f = fixture(), result = f.check();
  expect(result.status).toBe("valid"); expect(result.schemaValid).toBe(true); expect(result.provenanceValid).toBe(true); expect(result.referencesValid).toBe(true);
  expect(result.counts["h1.source"]).toBe(2); expect(result.counts["h1.method_candidate"]).toBe(1); expect(result.coverage.missingReportCards).toBe(1);
  expect(result.reviewed).toBe(false); expect(result.activated).toBe(false); expect(result.sharedPublicationAllowed).toBe(false); expect(result.modelCalls).toBe(0); expect(result.networkRequests).toBe(0); expect(result.sourceWrites).toBe(0);
  for (const [path, bytes] of f.inputs) expect(readFileSync(path).equals(bytes)).toBe(true);
});

test("missing staging returns not-ready and never reads an unavailable raw snapshot", () => {
  const f = fixture(), missing = join(f.root, "not-produced"); stages.add(missing);
  const result = checkH1Staging({ directory: missing, rawSnapshotPath: join(f.root, "raw-not-downloaded.json") });
  expect(result.status).toBe("not-ready"); expect(result.schemaValid).toBe(false); expect(result.rawSnapshotDigest).toBeNull(); expect(result.issues[0].code).toBe("staging_missing");
});

test("an existing scaffold missing either required inventory remains not-ready before raw catalog access", () => {
  for (const missing of ["sources", "inventories"] as const) {
    const f = fixture(); rmSync(f.files[missing]); writeExclusive(join(f.staging, "README.md"), "Synthetic scaffold only.\n");
    const result = checkH1Staging({ directory: f.staging, rawSnapshotPath: join(f.root, "unavailable-raw.json") });
    expect(result.status).toBe("not-ready"); expect(result.rawSnapshotDigest).toBeNull(); expect(result.files).toEqual([]); expect(result.issues[0].code).toBe("staging_missing");
  }
});

test("zero-candidate optional JSONL stays hash-bound while a blank record and empty required inventories are invalid", () => {
  const f = fixture("metadata"); directory(dirname(f.files.methods)); writeFileSync(f.files.methods, "");
  const result = f.check(), member = result.files.find(file => file.path === "methods/00000.jsonl");
  expect(result.status).toBe("valid"); expect(result.counts["h1.method_candidate"]).toBe(0); expect(member?.bytes).toBe(0); expect(member?.sha256).toBe(sha256(""));
  writeFileSync(f.files.methods, "\n"); const blank = f.check(); expect(blank.status).toBe("invalid"); expect(blank.issues.some(issue => issue.code === "empty_record")).toBe(true);
  rmSync(f.files.methods); writeFileSync(f.files.sources, ""); writeFileSync(f.files.inventories, "");
  const empty = f.check(); expect(empty.status).toBe("invalid"); expect(empty.schemaValid).toBe(false); expect(empty.issues.some(issue => issue.code === "empty_inventory")).toBe(true);
});

test("forged fragment bytes fail provenance even after self-consistent IDs and card links are recomputed", () => {
  const f = fixture(), fragment = f.fragments[0]; fragment.text = "SECRET_RAW_FIXTURE_NOT_FOR_DIAGNOSTICS"; fragment.endByte = fragment.excerptBytes = Buffer.byteLength(fragment.text); fragment.excerptSha256 = sha256(fragment.text); seal(fragment);
  f.card.evidence[0].fragmentId = fragment.fragmentId; f.search.fragmentIds = [fragment.fragmentId]; f.method.evidence[0].fragmentId = fragment.fragmentId; f.persist();
  const result = f.check(); expect(result.schemaValid).toBe(true); expect(result.provenanceValid).toBe(false); expect(result.status).toBe("invalid"); expect(JSON.stringify(result)).not.toContain(fragment.text);
});

test("unknown evidence and cross-report evidence cannot resolve through a different valid report", () => {
  for (const crossReport of [false, true]) {
    const f = fixture(); f.card.evidence[0].fragmentId = crossReport ? f.fragments[1].fragmentId : "frg_" + "f".repeat(64); f.persist();
    const result = f.check(); expect(result.schemaValid).toBe(true); expect(result.provenanceValid).toBe(true); expect(result.referencesValid).toBe(false); expect(result.status).toBe("invalid");
  }
});

test("unknown fields, decoded duplicate JSON keys and oversized serialized search records are rejected", () => {
  for (const mutation of ["unknown", "duplicate", "oversize"] as const) {
    const f = fixture();
    if (mutation === "unknown") { const record = clone(f.sources[0]) as any; record.extra = "forbidden"; writeFileSync(f.files.sources, canonicalStaging(record) + "\n" + canonicalStaging(f.sources[1]) + "\n"); }
    if (mutation === "duplicate") writeFileSync(f.files.sources, readFileSync(f.files.sources, "utf8").replace('"schemaVersion":1', '"schemaVersion":1,"schema\\u0056ersion":1'));
    if (mutation === "oversize") writeFileSync(f.files.search, canonicalStaging(f.search).replace("{", "{" + " ".repeat(1600)) + "\n");
    const result = f.check(); expect(result.schemaValid).toBe(false); expect(result.status).toBe("invalid");
  }
});

test("metadata-only and explicit private sources cannot be upgraded into technical extraction facts", () => {
  for (const mode of ["metadata", "private"] as const) {
    const f = fixture(mode); expect(f.check().status).toBe("valid");
    f.card.facts.rootCause = { value: "Unsupported technical root cause", basis: "direct", evidenceKeys: ["e1"], note: null }; f.persist();
    const result = f.check(); expect(result.schemaValid).toBe(true); expect(result.provenanceValid).toBe(true); expect(result.referencesValid).toBe(false); expect(result.status).toBe("invalid");
  }
});

test("same-report card cannot borrow description availability from a source absent from its own sourceIds", () => {
  const f = mixedSameReportFixture(); expect(f.check().status).toBe("valid");
  f.card.sourceIds = [f.sources[1].sourceId]; f.card.evidence[0].fragmentId = f.fragments[1].fragmentId; f.search.fragmentIds = [f.fragments[1].fragmentId]; f.persist();
  const result = f.check(); expect(result.schemaValid).toBe(true); expect(result.provenanceValid).toBe(true); expect(result.referencesValid).toBe(false);
  expect(result.issues.some(issue => issue.message === "Card availability is not supported by its own source set")).toBe(true);
});

test("technical fact must cite body evidence even when title metadata belongs to a content-bearing selected source", () => {
  const f = mixedSameReportFixture(), bodySource = f.sources[0];
  const titleFragment = seal({ ...clone(f.fragments[1]), sourceId: bodySource.sourceId, sourceSha256: bodySource.sourceSha256 }); f.fragments.push(titleFragment);
  f.card.sourceIds = f.sources.map(source => source.sourceId).sort();
  f.card.evidence = [{ key: "e1", fragmentId: titleFragment.fragmentId }, { key: "e2", fragmentId: f.fragments[0].fragmentId }]; f.search.fragmentIds = [titleFragment.fragmentId];
  f.card.facts.rootCause = { value: "Synthetic technical-field control statement.", basis: "direct", evidenceKeys: ["e1"], note: null }; f.persist();
  const metadata = f.check(); expect(metadata.schemaValid).toBe(true); expect(metadata.provenanceValid).toBe(true); expect(metadata.referencesValid).toBe(false);
  f.card.facts.rootCause.evidenceKeys = ["e2"]; f.persist();
  const body = f.check(); expect(body.status).toBe("valid"); expect(body.referencesValid).toBe(true); expect(body.reviewed).toBe(false); expect(body.activated).toBe(false);
  for (const [path, bytes] of f.inputs) expect(readFileSync(path).equals(bytes)).toBe(true);
});

test("pending inventory cannot claim a processed card and processed inventory cannot omit its card", () => {
  const f = fixture(); f.inventories[0].processingStatus = "pending"; f.persist(); expect(f.check().referencesValid).toBe(false);
  f.inventories[0].processingStatus = "processed"; f.inventories[0].reportCardId = null; writeFileSync(f.files.inventories, f.inventories.map(canonicalStaging).join("\n") + "\n");
  expect(f.check().referencesValid).toBe(false);
});

test("approve and reject receipts record operator declaration without human attestation or activation", () => {
  const f = fixture(), validation = f.check(), original = readFileSync(inside(validation.artifact));
  expect(validation.recordProofVersion).toBe(1); expect(validation.recordMerkleRoot).toMatch(/^[a-f0-9]{64}$/); expect(validation.recordCount).toBe(9);
  for (const decision of ["approve", "reject"] as const) {
    const receipt = recordH1StagingReview({ validationPath: validation.artifact, reviewer: "synthetic-reviewer", decision, note: "Mechanical fixture review only; no human identity claim." }); receipts.add(String(receipt.artifact));
    expect(receipt.decision).toBe(decision); expect(receipt.reviewKind).toBe("operator-declared-not-identity-attested"); expect(receipt.semanticCorrectnessIndependentlyVerified).toBe(false); expect(receipt.activated).toBe(false); expect(receipt.sharedPublicationAllowed).toBe(false); expect(receipt.sourceWrites).toBe(0);
    expect(receipt.recordMerkleRoot).toBe(validation.recordMerkleRoot); expect(receipt.recordCount).toBe(validation.recordCount);
  }
  expect(readFileSync(inside(validation.artifact)).equals(original)).toBe(true); expect(JSON.parse(original.toString()).reviewed).toBe(false);
  for (const [path, bytes] of f.inputs) expect(readFileSync(path).equals(bytes)).toBe(true);
});

test("legacy or altered membership validation cannot be upgraded into a new approval", () => {
  for (const mutation of ["legacy", "root", "count"]) {
    const f = fixture(), validation = f.check(), path = inside(validation.artifact), changed: any = { ...validation };
    if (mutation === "legacy") { delete changed.recordProofVersion; delete changed.recordMerkleRoot; delete changed.recordCount; }
    if (mutation === "root") changed.recordMerkleRoot = "a".repeat(64);
    if (mutation === "count") changed.recordCount++;
    const bytes = JSON.stringify(changed) + "\n"; writeFileSync(path, bytes); writeFileSync(path + ".sha256", sha256(bytes) + "\n");
    expect(() => recordH1StagingReview({ validationPath: path, reviewer: "synthetic-reviewer", decision: "approve", note: "Fixture must require a fresh proof root." })).toThrow("membership");
  }
});

test("staging or pinned raw drift invalidates prior validation before review can be recorded", () => {
  for (const target of ["staging", "raw"] as const) {
    const f = fixture(), validation = f.check(), path = target === "staging" ? f.files.search : f.batchPath;
    writeFileSync(path, readFileSync(path, "utf8") + "\n");
    expect(() => recordH1StagingReview({ validationPath: validation.artifact, reviewer: "synthetic-reviewer", decision: "approve", note: "Must reject drift." })).toThrow("inputs changed");
  }
});

test("schema export is idempotent and never overwrites a changed versioned schema", () => {
  const f = fixture(), path = join(f.root, "schemas"), first = writeH1StagingSchemas(path), second = writeH1StagingSchemas(path);
  expect(first.files).toHaveLength(6); expect(second.files).toEqual(first.files); expect(first.modelCalls).toBe(0);
  const member = inside(first.files[0]); writeFileSync(member, "{\"operatorChanged\":true}\n");
  expect(() => writeH1StagingSchemas(path)).toThrow("version it explicitly"); expect(readFileSync(member, "utf8")).toContain("operatorChanged");
});

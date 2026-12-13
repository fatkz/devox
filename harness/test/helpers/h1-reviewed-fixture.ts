import { existsSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join, relative } from "node:path";
import { canonicalStaging, STAGING_FACT_FIELDS } from "../../src/h1-staging-schema";
import { checkH1Staging, recordH1StagingReview } from "../../src/h1-staging";
import { admitReviewedH1Bundle } from "../../src/h1-reviewed-bundle";
import { directory, inside, newId, ROOT, sha256, writeExclusive } from "../../src/paths";

// Synthetic, pinned public-source control files only. This helper performs no
// semantic analysis, network/model/SQL work or production-source mutation.
export function sealReviewedRecord(record: any): any {
  if (record.recordType === "h1.source") record.sourceId = "src_" + sha256([record.locator.repository, record.locator.commit, record.locator.path, record.sourceSha256].join("\n"));
  else if (record.recordType === "h1.fragment") record.fragmentId = "frg_" + sha256(canonicalStaging([record.sourceId, record.sectionPointer, record.startByte, record.endByte, record.excerptSha256]));
  else if (record.recordType === "h1.report_card") { const { cardId: _id, contentSha256: _sha, ...body } = record; record.contentSha256 = sha256(canonicalStaging(body)); record.cardId = `rpt_${record.reportId}_${record.contentSha256.slice(0, 16)}`; }
  else if (record.recordType === "h1.search_card") { const { cardId: _id, ...body } = record; record.cardId = `sch_${record.reportId}_${sha256(canonicalStaging(body)).slice(0, 16)}`; }
  else if (record.recordType === "h1.method_candidate") { const { methodId: _id, ...body } = record; record.methodId = "mth_" + sha256(canonicalStaging(body)).slice(0, 16); }
  return record;
}
export function createReviewedFixture(options: { mode?: "description" | "metadata" | "private" } = {}) {
  const mode = options.mode ?? "description";
  const root = directory(`.state/harness/tests/${newId("h1_staging")}`);
  const staging = join(root, "staging"), rawDirectory = join(root, "raw"), manifestPath = join(rawDirectory, "tree-manifest.json"), batchPath = join(rawDirectory, "batches", "00000.jsonl"), snapshotPath = join(root, "snapshot.json"), pointerPath = join(root, "pointer.json");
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
  const sources = rows.map((row, index) => sealReviewedRecord({ schemaVersion: 1, recordType: "h1.source", sourceId: "", reportId: index ? "222" : "111", canonicalUrl: `https://hackerone.com/reports/${index ? "222" : "111"}`, sourceFormat: "h1_json", sourceSha256: sha256(row.body), sourceBytes: row.expectedBytes,
    locator: { batchPath: relative(ROOT, batchPath), recordIndex: index, repository, commit, treeSha, path: row.path, gitBlobSha1: row.gitBlobSha1, manifestPath: relative(ROOT, manifestPath), manifestSha256: sha256(manifest) }, contentAvailability: availability, sourcePublicFlag: mode !== "private", currentUpstreamStatus: "not_revalidated",
    sourceMetadata: { title: "Synthetic source", program: null, disclosedAt: null, severity: null, weaknessLabel: null, cweIds: [] }, rights: { license: "not-established", redistributionAllowed: false, sharedCorpusEligible: false }, trust: "untrusted-reference-data" }));
  const text = mode === "description" ? "ç漢字\r\n" : "Synthetic source";
  const fragments = sources.map(source => sealReviewedRecord({ schemaVersion: 1, recordType: "h1.fragment", fragmentId: "", reportId: source.reportId, sourceId: source.sourceId, sourceSha256: source.sourceSha256, sectionKey: mode === "description" ? "description" : "title", sectionKind: mode === "description" ? "description" : "metadata", sectionPointer: mode === "description" ? "/vulnerability_information" : "/title", coordinateSpace: "json-string-utf8", sectionSha256: sha256(text), startByte: 0, endByte: Buffer.byteLength(text), lineStart: null, lineEnd: null, text, excerptSha256: sha256(text), excerptBytes: Buffer.byteLength(text), inDefaultContext: true }));
  const facts = Object.fromEntries(STAGING_FACT_FIELDS.map(field => [field, { value: null, basis: "not-stated", evidenceKeys: [], note: null }])); facts.summary = { value: "Synthetic source statement.", basis: "direct", evidenceKeys: ["e1"], note: null };
  const card = sealReviewedRecord({ schemaVersion: 1, recordType: "h1.report_card", cardId: "", reportId: "111", sourceIds: [sources[0].sourceId], contentAvailability: availability, analysisStatus: "partial", evidence: [{ key: "e1", fragmentId: fragments[0].fragmentId }], facts, limitations: ["Synthetic control fixture, no target validation."], openQuestions: [], relatedReportIds: [], review: { status: "unreviewed", verifiedByHuman: false }, admission: "staging_only", contentSha256: "" });
  const search = sealReviewedRecord({ schemaVersion: 1, recordType: "h1.search_card", cardId: "", reportId: "111", title: "Synthetic source", contentAvailability: availability, headline: null, keywords: ["synthetic"], preconditions: [], reportCardId: card.cardId, fragmentIds: [fragments[0].fragmentId], reviewStatus: "unreviewed", admission: "staging_only" });
  const reportCards = [card], searchCards = [search];
  const method = sealReviewedRecord({ schemaVersion: 1, recordType: "h1.method_candidate", methodId: "", title: "Synthetic candidate", sourceReportIds: ["111"], supportLevel: "single-report", evidence: [{ key: "e1", reportId: "111", fragmentId: fragments[0].fragmentId }], applicability: { features: [], preconditions: [], requiredActors: ["owned fixture account"], unsupportedConditions: [] }, invariant: "Synthetic declared invariant", sourceMechanism: { value: "Synthetic source mechanism", basis: "direct", evidenceKeys: ["e1"], note: null }, controlledChecks: [{ order: 1, purpose: "Proposed fixture control", kind: "control", basis: "analyst-proposed", evidenceKeys: [], expectedEvidence: [] }], falsePositiveConditions: [], stopConditions: ["Stop outside declared scope."], capabilityNeeds: [], limitations: [], review: { status: "unreviewed", verifiedByHuman: false }, admission: "staging_only", sharedPublicationAllowed: false });
  const inventories = sources.map((source, index) => ({ schemaVersion: 1, recordType: "h1.report_inventory", reportId: source.reportId, sourceIds: [source.sourceId], selectedSourceIds: [source.sourceId], contentAvailability: availability, processingStatus: index ? "pending" : "processed", reason: index ? "synthetic pending control" : null, inputDigest: sha256(source.sourceSha256), reportCardId: index ? null : card.cardId }));
  const files = { sources: join(staging, "inventory/sources.jsonl"), inventories: join(staging, "inventory/reports.jsonl"), fragments: join(staging, "fragments/00000.jsonl"), cards: join(staging, "cards/reports/00000.jsonl"), search: join(staging, "cards/search/00000.jsonl"), methods: join(staging, "methods/00000.jsonl") };
  let includeMethod = mode === "description";
  const persist = () => {
    for (const report of reportCards) sealReviewedRecord(report);
    for (const inventory of inventories) { const report = reportCards.find(card => card.reportId === inventory.reportId); if (report) inventory.reportCardId = report.cardId; }
    for (const search of searchCards) { const report = reportCards.find(card => card.reportId === search.reportId); if (report) search.reportCardId = report.cardId; sealReviewedRecord(search); }
    sealReviewedRecord(method);
    const groups = { sources, inventories, fragments, cards: reportCards, search: searchCards, methods: includeMethod ? [method] : [] };
    for (const [key, records] of Object.entries(groups)) { const path = inside(files[key as keyof typeof files]); if (!records.length) { rmSync(path, { force: true }); continue; } directory(dirname(path)); writeFileSync(path, records.map(canonicalStaging).join("\n") + "\n"); }
  };
  persist();
  const raws = new Map(sources.map((source, index) => [source.sourceId as string, Buffer.from(rows[index].body)]));
  const artifacts = new Set<string>();
  const admit = (methodIds?: string[]): { manifestPath: string; sha256: string } => {
    persist(); const validation = checkH1Staging({ directory: staging, rawSnapshotPath: pointerPath }); artifacts.add(dirname(inside(validation.artifact)));
    if (validation.status !== "valid") throw new Error("Synthetic reviewed fixture failed staging validation: " + validation.issues.map(issue => issue.code).join(","));
    const review = recordH1StagingReview({ validationPath: validation.artifact, reviewer: "synthetic-fixture-reviewer", decision: "approve", note: "Synthetic mechanical fixture only; no human or semantic verification claim." });
    const reviewPath = String(review.artifact); artifacts.add(dirname(inside(reviewPath)));
    const result = admitReviewedH1Bundle({ reviewPath, validationPath: validation.artifact, ...(methodIds === undefined ? {} : { methodIds }) }) as unknown as Record<string, any>;
    const manifestPath = result.manifestPath, digest = result.manifestSha256 ?? result.sha256 ?? result.digest;
    if (typeof manifestPath !== "string" || typeof digest !== "string" || !/^[a-f0-9]{64}$/.test(digest)) throw new Error("Synthetic reviewed bundle returned no pinned manifest");
    artifacts.add(dirname(inside(manifestPath)));
    return { manifestPath, sha256: digest };
  };
  const cleanup = (): void => {
    const output = inside(".state/harness/staging-checks");
    if (existsSync(output)) for (const name of readdirSync(output)) {
      const path = join(output, name, "result.json"); if (!existsSync(path)) continue;
      try { const record = JSON.parse(readFileSync(path, "utf8")); if (record.directory === staging) artifacts.add(dirname(path)); } catch {}
    }
    for (const path of artifacts) rmSync(path, { recursive: true, force: true });
    rmSync(root, { recursive: true, force: true });
  };
  return { root, staging, rawDirectory, manifestPath, pointerPath, snapshotPath, batchPath, inputs, files, sources, fragments, card, search, reportCards, searchCards, method, inventories, raws, persist, admit, cleanup,
    omitMethod: () => { includeMethod = false; }, check: () => checkH1Staging({ directory: staging, rawSnapshotPath: pointerPath }) };
}


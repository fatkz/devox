import { constants, closeSync, existsSync, fstatSync, openSync, readdirSync, readSync } from "node:fs";
import { join, relative } from "node:path";
import { inside, newId, ROOT, sha256, writeExclusive } from "./paths";
import { parseStagingJson, stageSchemas, type StagingRecord, type StagingRecordType, type H1SourceRecord, type H1ReportInventoryRecord, type H1FragmentRecord, type H1ReportCardRecord, type H1SearchCardRecord, type H1MethodCandidateRecord } from "./h1-staging-schema";
import { StagingSourceCatalog, H1_TECHNICAL_FACT_FIELDS as TECHNICAL, verifyH1TechnicalFactEvidence } from "./h1-staging-source";
import { canonical } from "./skill-review";
import { buildRecordProofs } from "./h1-record-proof";

const DEFAULT = "research/corpus/hackerone/semantic-staging/v1";
const OUTPUT = ".state/harness/staging-checks";
const MAX_FILE = 64 * 1024 * 1024, MAX_TOTAL = 512 * 1024 * 1024, MAX_RECORDS = 200000, MAX_ISSUES = 64;
const LAYOUT: { path: string; type: StagingRecordType; required?: boolean; directory?: boolean }[] = [
  { path: "inventory/sources.jsonl", type: "h1.source", required: true },
  { path: "inventory/reports.jsonl", type: "h1.report_inventory", required: true },
  { path: "fragments", type: "h1.fragment", directory: true },
  { path: "cards/reports", type: "h1.report_card", directory: true },
  { path: "cards/search", type: "h1.search_card", directory: true },
  { path: "methods", type: "h1.method_candidate", directory: true },
];
interface Binding { path: string; sha256: string; bytes: number; type: StagingRecordType }
interface Issue { code: string; file: string | null; line: number | null; recordId: string | null; message: string }
export interface H1StagingCheckInput { directory?: string; rawSnapshotPath?: string }
export interface H1StagingValidation {
  schemaVersion: 1; kind: "h1-staging-validation"; validationId: string; checkedAt: string;
  directory: string; rawSnapshotPath: string; status: "valid" | "invalid" | "not-ready";
  schemaValid: boolean; provenanceValid: boolean; referencesValid: boolean;
  stagingDigest: string | null; rawSnapshotDigest: string | null;
  recordProofVersion: 1; recordMerkleRoot: string | null; recordCount: number;
  files: Binding[]; counts: Record<StagingRecordType, number>; issues: Issue[]; omittedIssues: number;
  coverage: { declaredRawReportIds: number; inventoryReportIds: number; reportCards: number; missingInventoryReports: number; missingReportCards: number; scope: string };
  reviewed: false; activated: false; sharedPublicationAllowed: false; modelCalls: 0; networkRequests: 0; sourceWrites: 0;
  artifact: string; limitations: string[];
}
function readBounded(path: string, maximum = MAX_FILE): Buffer {
  const fd = openSync(inside(path), constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = fstatSync(fd); if (!stat.isFile() || stat.size > maximum) throw new Error("Staging member is not a bounded regular file");
    const bytes = Buffer.alloc(stat.size + 1); let length = 0;
    while (length < bytes.length) { const count = readSync(fd, bytes, length, bytes.length - length, null); if (!count) break; length += count; }
    if (length !== stat.size) throw new Error("Staging member changed during read");
    return Buffer.from(bytes.subarray(0, length));
  } finally { closeSync(fd); }
}
function collect(directory: string): { path: string; type: StagingRecordType }[] {
  const files: { path: string; type: StagingRecordType }[] = [];
  for (const entry of LAYOUT) {
    const path = inside(join(directory, entry.path));
    if (!existsSync(path)) { if (entry.required) throw new Error("Required staging inventory is missing"); continue; }
    if (!entry.directory) { files.push({ path, type: entry.type }); continue; }
    const names = readdirSync(path, { withFileTypes: true });
    for (const name of names) {
      if (name.isSymbolicLink() || !name.isFile() || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}\.jsonl$/.test(name.name)) throw new Error("Unexpected staging data member");
      files.push({ path: inside(join(path, name.name)), type: entry.type });
    }
  }
  if (files.length > 4096) throw new Error("Staging file bound exceeded");
  return files.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
}
function identity(record: StagingRecord): string {
  if (record.recordType === "h1.source") return record.sourceId;
  if (record.recordType === "h1.fragment") return record.fragmentId;
  if (record.recordType === "h1.method_candidate") return record.methodId;
  return record.recordType === "h1.report_inventory" ? record.reportId : record.cardId;
}

/** Data/provenance validation only. It never promotes another AI's output to trusted instructions. */
export function checkH1Staging(input: H1StagingCheckInput = {}): H1StagingValidation {
  const directory = inside(input.directory ?? DEFAULT), rawSnapshotPath = inside(input.rawSnapshotPath ?? "research/corpus/hackerone/raw-download-latest.json"), validationId = newId("staging");
  const result: H1StagingValidation = { schemaVersion: 1, kind: "h1-staging-validation", validationId, checkedAt: new Date().toISOString(), directory, rawSnapshotPath,
    status: "invalid", schemaValid: false, provenanceValid: false, referencesValid: false, stagingDigest: null, rawSnapshotDigest: null,
    recordProofVersion: 1, recordMerkleRoot: null, recordCount: 0,
    files: [], counts: Object.fromEntries(LAYOUT.map(entry => [entry.type, 0])) as Record<StagingRecordType, number>, issues: [], omittedIssues: 0,
    coverage: { declaredRawReportIds: 0, inventoryReportIds: 0, reportCards: 0, missingInventoryReports: 0, missingReportCards: 0, scope: "input-record-accounting-only-not-vulnerability-or-semantic-coverage" },
    reviewed: false, activated: false, sharedPublicationAllowed: false, modelCalls: 0, networkRequests: 0, sourceWrites: 0,
    artifact: join(OUTPUT, validationId, "result.json"), limitations: ["Schema, source bytes and references do not establish semantic correctness or human review.", "No staging card or draft skill is activated, published or loaded into a model.", "Snapshot hashes bind local inputs; they are not signatures against a privileged local writer."] };
  const issue = (code: string, message: string, file: string | null = null, line: number | null = null, recordId: string | null = null): void => {
    if (result.issues.length < MAX_ISSUES) result.issues.push({ code, message, file, line, recordId }); else result.omittedIssues++;
  };
  const records: StagingRecord[] = [], locations = new Map<string, { file: string; line: number }>();
  let schemaErrors = 0, provenanceErrors = 0, referenceErrors = 0;
  try {
    if (!existsSync(directory) || LAYOUT.some(entry => entry.required && !existsSync(inside(join(directory, entry.path))))) { result.status = "not-ready"; issue("staging_missing", "Required semantic staging inventories have not been produced"); }
    else {
      const members = collect(directory); let total = 0, rowsSeen = 0;
      for (const member of members) {
        const raw = readBounded(member.path); total += raw.length; if (total > MAX_TOTAL) throw new Error("Staging total byte bound exceeded");
        const path = relative(directory, member.path); result.files.push({ path, sha256: sha256(raw), bytes: raw.length, type: member.type });
        let text: string;
        try { text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw); }
        catch { schemaErrors++; issue("invalid_utf8", "Staging member is not exact UTF-8", path); continue; }
        if (text.startsWith("\uFEFF") || text && !text.endsWith("\n")) { schemaErrors++; issue("jsonl_framing", "Staging JSONL requires no BOM and a final LF", path); }
        if (text.length === 0) continue; // An optional zero-candidate output can be an empty JSONL file.
        const lines = text.split("\n");
        for (let index = 0; index < lines.length - (text.endsWith("\n") ? 1 : 0); index++) {
          if (++rowsSeen > MAX_RECORDS) throw new Error("Staging record bound exceeded");
          const line = lines[index]; if (!line.trim()) { schemaErrors++; issue("empty_record", "Blank staging records are not accepted", path, index + 1); continue; }
          try {
            const record = parseStagingJson(line); if (record.recordType !== member.type) throw new Error("Record is in the wrong file group");
            const key = record.recordType + ":" + identity(record);
            if (locations.has(key)) throw new Error("Duplicate record identity");
            records.push(record); locations.set(key, { file: path, line: index + 1 }); result.counts[record.recordType]++;
          } catch { schemaErrors++; issue("invalid_record", "Record rejected by the closed staging v1 schema, identity or byte constraints", path, index + 1); }
        }
      }
      result.stagingDigest = sha256(canonical(result.files));
      const recordProofs = buildRecordProofs(records);
      result.recordMerkleRoot = recordProofs.root; result.recordCount = recordProofs.count;
      result.schemaValid = schemaErrors === 0 && result.counts["h1.source"] > 0 && result.counts["h1.report_inventory"] > 0;
      if (!result.counts["h1.source"] || !result.counts["h1.report_inventory"]) issue("empty_inventory", "Nonempty source and report inventories are required");
      const sources = new Map(records.filter((r): r is H1SourceRecord => r.recordType === "h1.source").map(r => [r.sourceId, r]));
      const inventories = new Map(records.filter((r): r is H1ReportInventoryRecord => r.recordType === "h1.report_inventory").map(r => [r.reportId, r]));
      const fragments = new Map(records.filter((r): r is H1FragmentRecord => r.recordType === "h1.fragment").map(r => [r.fragmentId, r]));
      const cards = new Map(records.filter((r): r is H1ReportCardRecord => r.recordType === "h1.report_card").map(r => [r.cardId, r]));
      const graphIssue = (record: StagingRecord, message: string): void => { referenceErrors++; const loc = locations.get(record.recordType + ":" + identity(record)); issue("reference_binding", message, loc?.file ?? null, loc?.line ?? null, identity(record)); };
      let catalog: StagingSourceCatalog | undefined;
      try { catalog = new StagingSourceCatalog(rawSnapshotPath); result.rawSnapshotDigest = catalog.snapshotDigest; result.coverage.declaredRawReportIds = catalog.declaredReportIds.size; }
      catch { provenanceErrors++; issue("raw_snapshot", "Pinned raw snapshot could not be verified"); }
      for (const source of sources.values()) {
        if (!inventories.get(source.reportId)?.sourceIds.includes(source.sourceId)) graphIssue(source, "Source has no same-report inventory binding");
        if (catalog) try { catalog.verifySource(source); } catch { provenanceErrors++; issue("source_proof", "Source does not match the pinned raw snapshot", null, null, source.sourceId); }
      }
      for (const fragment of fragments.values()) {
        if (sources.get(fragment.sourceId)?.reportId !== fragment.reportId) graphIssue(fragment, "Fragment source/report binding is missing");
        if (catalog) try { catalog.verifyFragment(fragment); } catch { provenanceErrors++; issue("fragment_proof", "Fragment does not reconstruct from its declared original source and coordinate space", null, null, fragment.fragmentId); }
      }
      for (const inventory of inventories.values()) {
        if (!inventory.sourceIds.every(id => sources.get(id)?.reportId === inventory.reportId)) graphIssue(inventory, "Inventory contains missing or other-report sources");
        const selected = inventory.selectedSourceIds.map(id => sources.get(id));
        if (selected.length && !selected.some(source => source?.contentAvailability === inventory.contentAvailability)) graphIssue(inventory, "Inventory availability has no selected source support");
        const card = inventory.reportCardId ? cards.get(inventory.reportCardId) : null;
        if (inventory.processingStatus === "processed" && !card || card && card.reportId !== inventory.reportId) graphIssue(inventory, "Processed inventory is not bound to its same-report card");
        if (["pending", "skipped", "quarantined"].includes(inventory.processingStatus) && inventory.reportCardId !== null) graphIssue(inventory, "Unprocessed inventory cannot claim an extracted report card");
      }
      for (const card of cards.values()) {
        const inventory = inventories.get(card.reportId);
        if (inventory?.reportCardId !== card.cardId || inventory.contentAvailability !== card.contentAvailability || !card.sourceIds.every(id => inventory.selectedSourceIds.includes(id))) graphIssue(card, "Card has no selected inventory/source/availability binding");
        if (!card.sourceIds.some(id => sources.get(id)?.contentAvailability === card.contentAvailability)) graphIssue(card, "Card availability is not supported by its own source set");
        for (const evidence of card.evidence) {
          const fragment = fragments.get(evidence.fragmentId);
          if (!fragment || fragment.reportId !== card.reportId || !card.sourceIds.includes(fragment.sourceId)) graphIssue(card, "Card evidence points outside its selected report sources");
        }
        if (["metadata_only", "private_explicit", "external_reference_only"].includes(card.contentAvailability) && TECHNICAL.some(key => card.facts[key].value !== null)) graphIssue(card, "Missing technical source content cannot support technical extraction fields");
        try { verifyH1TechnicalFactEvidence(card, fragments, sources); }
        catch { graphIssue(card, "Every technical citation must resolve to its own content-bearing source fragment"); }
      }
      for (const search of records.filter((r): r is H1SearchCardRecord => r.recordType === "h1.search_card")) {
        const card = cards.get(search.reportCardId);
        if (!card || card.reportId !== search.reportId || card.contentAvailability !== search.contentAvailability || !search.fragmentIds.every(id => { const fragment = fragments.get(id); return fragment?.reportId === search.reportId && card.sourceIds.includes(fragment.sourceId); })) graphIssue(search, "Search card is not bound to the same report card and source fragments");
      }
      const byReport = new Map([...cards.values()].map(card => [card.reportId, card]));
      for (const method of records.filter((r): r is H1MethodCandidateRecord => r.recordType === "h1.method_candidate")) {
        if (!method.sourceReportIds.every(id => { const card = byReport.get(id); return card && !["metadata_only", "private_explicit", "external_reference_only"].includes(card.contentAvailability); })) graphIssue(method, "Method candidate lacks content-bearing source report cards");
        for (const evidence of method.evidence) {
          const fragment = fragments.get(evidence.fragmentId), card = byReport.get(evidence.reportId);
          if (!fragment || !card || fragment.reportId !== evidence.reportId || !card.sourceIds.includes(fragment.sourceId)) graphIssue(method, "Method evidence points outside its declared source reports");
        }
      }
      if (catalog) try { catalog.assertUnchanged(); } catch { provenanceErrors++; issue("raw_drift", "Raw input changed before validation completed"); }
      result.provenanceValid = provenanceErrors === 0 && Boolean(catalog);
      result.referencesValid = referenceErrors === 0;
      const current = collect(directory);
      if (current.length !== result.files.length || current.some((member, index) => relative(directory, member.path) !== result.files[index].path || sha256(readBounded(member.path)) !== result.files[index].sha256)) { result.schemaValid = false; issue("staging_drift", "Staging changed before validation completed"); }
      result.coverage.inventoryReportIds = inventories.size; result.coverage.reportCards = cards.size;
      result.coverage.missingInventoryReports = catalog ? [...catalog.declaredReportIds].filter(id => !inventories.has(id)).length : 0;
      result.coverage.missingReportCards = [...inventories].filter(([id]) => !byReport.has(id)).length;
      result.status = result.schemaValid && result.provenanceValid && result.referencesValid && !result.issues.length ? "valid" : "invalid";
    }
  } catch { issue("input_unavailable", "Staging structure, total bounds or input files could not be verified"); }
  const serialized = JSON.stringify(result, null, 2) + "\n";
  writeExclusive(result.artifact, serialized); writeExclusive(result.artifact + ".sha256", sha256(serialized) + "\n");
  return result;
}

/** Machine-readable producer contract; it does not process report contents. */
export function writeH1StagingSchemas(directory = "harness/schemas/h1-staging-v1"): { files: string[]; modelCalls: 0 } {
  const files: string[] = [];
  for (const [type, schema] of Object.entries(stageSchemas())) {
    const path = inside(join(directory, type + ".schema.json")), bytes = JSON.stringify(schema, null, 2) + "\n";
    if (existsSync(path)) { if (readBounded(path).toString("utf8") !== bytes) throw new Error("Existing staging schema artifact differs; version it explicitly"); }
    else writeExclusive(path, bytes);
    files.push(relative(ROOT, path));
  }
  return { files, modelCalls: 0 };
}

export interface H1StagingReviewInput { validationPath: string; reviewer: string; decision: "approve" | "reject"; note: string }
export function recordH1StagingReview(input: H1StagingReviewInput): Record<string, unknown> {
  if (!input || !/^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$/.test(input.reviewer) || !["approve", "reject"].includes(input.decision) || typeof input.note !== "string" || !input.note.trim() || Buffer.byteLength(input.note) > 2048) throw new Error("Review requires an explicit bounded reviewer, decision and note");
  const path = inside(input.validationPath), raw = readBounded(path, 4 * 1024 * 1024);
  if (readBounded(path + ".sha256", 128).toString("utf8").trim() !== sha256(raw)) throw new Error("Validation artifact checksum differs");
  const previous = JSON.parse(raw.toString("utf8")) as H1StagingValidation;
  if (previous.kind !== "h1-staging-validation" || previous.schemaVersion !== 1 || previous.activated !== false || previous.sharedPublicationAllowed !== false) throw new Error("Unsupported staging validation artifact");
  const current = checkH1Staging({ directory: previous.directory, rawSnapshotPath: previous.rawSnapshotPath });
  if (current.stagingDigest !== previous.stagingDigest || current.rawSnapshotDigest !== previous.rawSnapshotDigest) throw new Error("Validation inputs changed before review");
  if (input.decision === "approve" && (previous.status !== "valid" || current.status !== "valid")) throw new Error("Invalid or unavailable staging cannot be approved");
  if (input.decision === "approve" && (previous.recordProofVersion !== 1 || !previous.recordMerkleRoot || previous.recordMerkleRoot !== current.recordMerkleRoot || previous.recordCount !== current.recordCount)) throw new Error("Approval requires a fresh validation with matching record membership proofs");
  const reviewId = newId("staging_review"), artifact = join(OUTPUT, reviewId, "review.json");
  const result = { schemaVersion: 1, kind: "h1-staging-review-receipt", reviewId, checkedAt: new Date().toISOString(), reviewer: input.reviewer, reviewKind: "operator-declared-not-identity-attested", decision: input.decision, note: input.note,
    validationSha256: sha256(raw), stagingDigest: current.stagingDigest, rawSnapshotDigest: current.rawSnapshotDigest,
    recordProofVersion: current.recordProofVersion, recordMerkleRoot: current.recordMerkleRoot, recordCount: current.recordCount,
    semanticCorrectnessIndependentlyVerified: false, activated: false, sharedPublicationAllowed: false, sourceWrites: 0, modelCalls: 0, artifact };
  const bytes = JSON.stringify(result, null, 2) + "\n"; writeExclusive(artifact, bytes); writeExclusive(artifact + ".sha256", sha256(bytes) + "\n");
  return result;
}

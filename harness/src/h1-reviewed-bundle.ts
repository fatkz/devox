import { constants, closeSync, existsSync, fstatSync, openSync, readSync, readdirSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join, relative } from "node:path";
import { inside, ROOT, sha256, writeExclusive } from "./paths";
import { canonical } from "./skill-review";
import { checkH1Staging, type H1StagingValidation } from "./h1-staging";
import { canonicalStaging, parseStagingJson, parseStagingRecord, type StagingRecord, type H1SourceRecord, type H1ReportInventoryRecord, type H1FragmentRecord, type H1ReportCardRecord, type H1SearchCardRecord, type H1MethodCandidateRecord } from "./h1-staging-schema";
import { buildRecordProofs, createRecordProofVerifier, type RecordProof } from "./h1-record-proof";
import { verifyPortableStagingSource, verifyPortableStagingSourceFragments, verifyH1TechnicalFactEvidence } from "./h1-staging-source";
import { renderPrivateH1Skill } from "./h1-private-skill";

export const H1_REVIEWED_PROOF_MAX_BYTES = 128 * 1024 * 1024;
export const H1_REVIEWED_DECODED_MAX_BYTES = 96 * 1024 * 1024;
// MAX_TOTAL bounds a whole admitted package (members read into memory on load). The 1,717-batch corpus
// needs ~520 MiB, mostly per-record membership proofs, so the bound is 1 GiB rather than the earlier 512 MiB.
const MAX_SOURCE = 64 * 1024 * 1024, MAX_HEADER = 16 * 1024 * 1024, MAX_TOTAL = 1024 * 1024 * 1024, MAX_RECORDS = 200000;
const HASH = /^[a-f0-9]{64}$/, BASE = "harness/reference-bundles";
const RECORD_TYPES: readonly StagingRecord["recordType"][] = ["h1.source", "h1.report_inventory", "h1.fragment", "h1.report_card", "h1.search_card", "h1.method_candidate"];
type ApprovedValidation = Pick<H1StagingValidation, "directory" | "rawSnapshotPath" | "recordProofVersion" | "recordCount" | "files" | "counts"> & {
  stagingDigest: string; rawSnapshotDigest: string; recordMerkleRoot: string;
};
const UNSUPPORTED = new Set(["metadata_only", "private_explicit", "external_reference_only"]);
export type ReviewedH1Record = StagingRecord;
type FileKind = "records" | "record-proofs" | "review" | "review-checksum" | "validation" | "validation-checksum" | "raw-source" | "source-manifest" | "private-skill";
export interface H1ReviewedBundleFile { path: string; sha256: string; bytes: number; kind: FileKind; sourceId?: string; methodId?: string }
export interface H1ReviewedBundleSelection { admittedReports: number; admittedRecords: number; excludedReports: number; excludedByReason: Record<string, number>; methodsExcluded: number; admittedMethods?: number; excludedMethods?: number }
/** Operator-excluded admissible report; the reason must start with `operator-`. Recorded in format-3 manifests. */
export interface H1AdmissionExclusion { reportId: string; reason: string }
export interface H1ReviewedBundleManifest {
  schemaVersion: 1; kind: "h1-reviewed-reference-bundle"; formatVersion: 1 | 2 | 3; admissionId: string; methodIds?: string[]; exclusions?: H1AdmissionExclusion[];
  private: true; runtimePurpose: "reference-only"; semanticVerified: false; sharedPublicationAllowed: false; activated: false; admittedPrivateReference: true;
  rights: { license: "not-established"; redistributionAllowed: false; sharedCorpusEligible: false };
  reviewKind: "operator-declared-not-identity-attested";
  sourceRawSnapshotDigest: string; stagingDigest: string; reviewSha256: string; validationSha256: string;
  recordMerkleRoot: string; recordCount: number; admittedRecordMerkleRoot: string; admittedRecordCount: number;
  selection: H1ReviewedBundleSelection; files: H1ReviewedBundleFile[];
}
export interface ReviewedH1Subset {
  schemaVersion: 1; kind: "h1-reviewed-bundle-subset"; manifestSha256: string;
  manifestBytes: Buffer; reviewBytes: Buffer; reviewChecksumBytes: Buffer; validationBytes: Buffer; validationChecksumBytes: Buffer;
  recordMerkleRoot: string; recordCount: number;
  records: { record: ReviewedH1Record; proof: RecordProof; admissionProof: RecordProof }[];
  sources: { sourceId: string; raw: Buffer }[];
  sourceManifests: { sha256: string; raw: Buffer }[];
  privateSkills?: { methodId: string; raw: Buffer }[];
}
export interface VerifiedH1Subset {
  manifest: H1ReviewedBundleManifest; manifestBytes: Buffer; manifestSha256: string; digest: string;
  recordMerkleRoot: string; recordCount: number;
  sources: ReadonlyMap<string, H1SourceRecord>; inventories: ReadonlyMap<string, H1ReportInventoryRecord>;
  fragments: ReadonlyMap<string, H1FragmentRecord>; reportCards: ReadonlyMap<string, H1ReportCardRecord>; searchCards: ReadonlyMap<string, H1SearchCardRecord>;
  methods: ReadonlyMap<string, H1MethodCandidateRecord>;
  records: ReadonlyMap<string, ReviewedH1Record>; recordProofs: ReadonlyMap<string, RecordProof>; admissionProofs: ReadonlyMap<string, RecordProof>;
  reviewBytes: Buffer; reviewChecksumBytes: Buffer; validationBytes: Buffer; validationChecksumBytes: Buffer;
  rawSource(sourceId: string): Buffer;
  privateSkill(methodId: string): Buffer;
}
export interface VerifiedH1Bundle extends VerifiedH1Subset {
  /** Full byte and namespace check, including inside an existing operation. */
  assertUnchanged(): void;
  /** Synchronous nested reads share full entry and exit integrity checks. */
  withReadOperation<T>(operation: () => T): T;
  exportSubset(recordIds: readonly string[]): ReviewedH1Subset;
}
export class H1ReviewedBundleError extends Error {
  constructor(readonly code: string) { super("Reviewed HackerOne bundle: " + code); this.name = "H1ReviewedBundleError"; }
}
function fail(code: string): never { throw new H1ReviewedBundleError(code); }
function object(value: any): value is Record<string, any> { return Boolean(value && typeof value === "object" && !Array.isArray(value)); }
function utf8(raw: Buffer): string { try { return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw); } catch { return fail("invalid-utf8"); } }
function json(raw: Buffer): any { try { return JSON.parse(utf8(raw)); } catch { return fail("invalid-json"); } }
function boundedBuffer(raw: unknown, maximum: number): asserts raw is Buffer { if (!Buffer.isBuffer(raw) || raw.length > maximum) fail("byte-bound"); }
function read(path: string, maximum = MAX_SOURCE): Buffer {
  const fd = openSync(inside(path), constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = fstatSync(fd); if (!stat.isFile() || stat.size > maximum) fail("file-bound");
    const bytes = Buffer.alloc(stat.size + 1); let length = 0;
    while (length < bytes.length) { const count = readSync(fd, bytes, length, bytes.length - length, null); if (!count) break; length += count; }
    if (length !== stat.size) fail("file-changed"); return bytes.subarray(0, length);
  } finally { closeSync(fd); }
}
const RECHECK_BUFFER = Buffer.allocUnsafe(64 * 1024);
function verifyDiskMember(directory: string, file: H1ReviewedBundleFile): void {
  const fd = openSync(inside(join(directory, file.path)), constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const before = fstatSync(fd);
    if (!before.isFile() || before.size !== file.bytes) fail("member-mismatch");
    const hash = createHash("sha256");
    let bytes = 0, count: number;
    while ((count = readSync(fd, RECHECK_BUFFER, 0, RECHECK_BUFFER.length, null)) > 0) {
      bytes += count;
      if (bytes > file.bytes) fail("member-mismatch");
      hash.update(RECHECK_BUFFER.subarray(0, count));
    }
    const after = fstatSync(fd);
    if (!after.isFile() || after.size !== file.bytes || bytes !== file.bytes || hash.digest("hex") !== file.sha256) fail("member-mismatch");
  } finally { closeSync(fd); }
}

function id(record: StagingRecord): string {
  if (record.recordType === "h1.source") return record.sourceId;
  if (record.recordType === "h1.fragment") return record.fragmentId;
  if (record.recordType === "h1.method_candidate") return record.methodId;
  return record.recordType === "h1.report_inventory" ? record.reportId : record.cardId;
}
function checksum(raw: Buffer, bytes: Buffer): void { boundedBuffer(bytes, 128); if (utf8(bytes) !== sha256(raw) + "\n") fail("checksum-mismatch"); }
function selectedMethods(value: unknown): string[] {
  if (!Array.isArray(value) || value.length < 1 || value.length > 32 || value.some(id => typeof id !== "string" || !/^mth_[a-f0-9]{16}$/.test(id)) || new Set(value).size !== value.length) fail("invalid-method-selection");
  return [...value].sort();
}
function selectedExclusions(value: unknown): H1AdmissionExclusion[] {
  if (!Array.isArray(value) || value.length < 1 || value.length > 1000) fail("invalid-exclusion-selection");
  for (const entry of value) {
    if (!object(entry) || Object.keys(entry).length !== 2 || typeof entry.reportId !== "string" || !/^[1-9][0-9]{0,15}$/.test(entry.reportId) || typeof entry.reason !== "string" || !/^operator-[a-z][a-z-]{0,54}$/.test(entry.reason)) fail("invalid-exclusion-selection");
  }
  if (new Set(value.map(entry => entry.reportId)).size !== value.length) fail("invalid-exclusion-selection");
  return value.map(entry => ({ reportId: entry.reportId, reason: entry.reason })).sort((a, b) => a.reportId < b.reportId ? -1 : a.reportId > b.reportId ? 1 : 0);
}
function admissionId(stagingDigest: string, reviewSha256: string, methodIds?: string[], exclusions?: H1AdmissionExclusion[]): string {
  if (exclusions) return "h1bundle_" + sha256(canonical({ formatVersion: 3, stagingDigest, reviewSha256, methodIds: methodIds ?? null, exclusions }));
  return "h1bundle_" + sha256(canonical(methodIds === undefined ? { formatVersion: 1, stagingDigest, reviewSha256 } : { formatVersion: 2, stagingDigest, reviewSha256, methodIds }));
}
function assertApprovedValidation(validation: unknown, review: Record<string, unknown>, validationBytes: Buffer): asserts validation is ApprovedValidation {
  if (!object(validation) || validation.schemaVersion !== 1 || validation.kind !== "h1-staging-validation" || validation.status !== "valid" || validation.schemaValid !== true || validation.provenanceValid !== true || validation.referencesValid !== true || validation.reviewed !== false || validation.activated !== false || validation.sharedPublicationAllowed !== false || validation.modelCalls !== 0 || validation.networkRequests !== 0 || validation.sourceWrites !== 0 || !Array.isArray(validation.files) || validation.files.length > 4096 || !Array.isArray(validation.issues) || validation.issues.length || validation.omittedIssues !== 0) fail("invalid-validation");
  if (typeof validation.directory !== "string" || typeof validation.rawSnapshotPath !== "string") fail("invalid-validation");
  for (const file of validation.files) {
    if (!object(file) || typeof file.path !== "string" || typeof file.sha256 !== "string" || typeof file.bytes !== "number" || !RECORD_TYPES.some(type => type === file.type)) fail("invalid-validation");
  }
  if (validation.recordProofVersion !== 1 || review.recordProofVersion !== 1 || typeof validation.recordMerkleRoot !== "string" || !HASH.test(validation.recordMerkleRoot) || !Number.isSafeInteger(validation.recordCount) || validation.recordCount < 1 || validation.recordCount > MAX_RECORDS || review.recordMerkleRoot !== validation.recordMerkleRoot || review.recordCount !== validation.recordCount) fail("approved-record-root-required");
  if (!object(validation.counts) || Object.keys(validation.counts).length !== RECORD_TYPES.length) fail("validation-record-counts");
  let recordCount = 0;
  for (const type of RECORD_TYPES) {
    const count: unknown = validation.counts[type];
    if (typeof count !== "number" || !Number.isSafeInteger(count) || count < 0) fail("validation-record-counts");
    recordCount += count;
  }
  if (recordCount !== validation.recordCount) fail("validation-record-counts");
  if (typeof validation.stagingDigest !== "string" || typeof validation.rawSnapshotDigest !== "string" || !HASH.test(validation.stagingDigest) || !HASH.test(validation.rawSnapshotDigest) || review.stagingDigest !== validation.stagingDigest || review.rawSnapshotDigest !== validation.rawSnapshotDigest || review.validationSha256 !== sha256(validationBytes) || sha256(canonical(validation.files)) !== validation.stagingDigest) fail("approval-binding-mismatch");
}
function approval(reviewBytes: Buffer, reviewChecksumBytes: Buffer, validationBytes: Buffer, validationChecksumBytes: Buffer): { review: Record<string, unknown>; validation: ApprovedValidation } {
  boundedBuffer(reviewBytes, MAX_HEADER); boundedBuffer(validationBytes, MAX_HEADER);
  checksum(reviewBytes, reviewChecksumBytes); checksum(validationBytes, validationChecksumBytes);
  const review = json(reviewBytes), validation: unknown = json(validationBytes);
  if (!object(review) || review.schemaVersion !== 1 || review.kind !== "h1-staging-review-receipt" || review.decision !== "approve" || review.reviewKind !== "operator-declared-not-identity-attested" || review.semanticCorrectnessIndependentlyVerified !== false || review.activated !== false || review.sharedPublicationAllowed !== false || review.sourceWrites !== 0 || review.modelCalls !== 0 || typeof review.reviewer !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$/.test(review.reviewer) || typeof review.note !== "string" || !review.note.trim() || Buffer.byteLength(review.note) > 2048 || !Number.isFinite(Date.parse(review.checkedAt))) fail("unapproved-review");
  assertApprovedValidation(validation, review, validationBytes);
  return { review, validation };
}
function manifest(bytes: Buffer, expected?: string): H1ReviewedBundleManifest {
  boundedBuffer(bytes, MAX_HEADER); const digest = sha256(bytes); if (expected !== undefined && (!HASH.test(expected) || digest !== expected)) fail("manifest-pin-mismatch");
  const value = json(bytes);
  if (!object(value) || value.schemaVersion !== 1 || value.kind !== "h1-reviewed-reference-bundle" || ![1, 2, 3].includes(value.formatVersion) || value.private !== true || value.runtimePurpose !== "reference-only" || value.semanticVerified !== false || value.sharedPublicationAllowed !== false || value.activated !== false || value.admittedPrivateReference !== true || value.reviewKind !== "operator-declared-not-identity-attested" || !object(value.rights) || canonical(value.rights) !== canonical({ license: "not-established", redistributionAllowed: false, sharedCorpusEligible: false })) fail("unsupported-manifest");
  for (const name of ["sourceRawSnapshotDigest", "stagingDigest", "reviewSha256", "validationSha256", "recordMerkleRoot", "admittedRecordMerkleRoot"]) if (typeof value[name] !== "string" || !HASH.test(value[name])) fail("manifest-digest");
  const methodIds = value.formatVersion === 2 || value.formatVersion === 3 && Object.hasOwn(value, "methodIds") ? selectedMethods(value.methodIds) : undefined;
  if (value.formatVersion === 1 && Object.hasOwn(value, "methodIds") || methodIds && canonical(methodIds) !== canonical(value.methodIds)) fail("manifest-method-selection");
  const exclusions = value.formatVersion === 3 ? selectedExclusions(value.exclusions) : undefined;
  if (value.formatVersion !== 3 && Object.hasOwn(value, "exclusions") || exclusions && canonical(exclusions) !== canonical(value.exclusions)) fail("manifest-exclusions");
  if (value.admissionId !== admissionId(value.stagingDigest, value.reviewSha256, methodIds, exclusions) || !Number.isSafeInteger(value.recordCount) || value.recordCount < 1 || value.recordCount > MAX_RECORDS || !Number.isSafeInteger(value.admittedRecordCount) || value.admittedRecordCount < 1 || value.admittedRecordCount > value.recordCount || !object(value.selection) || value.selection.admittedRecords !== value.admittedRecordCount || !Number.isSafeInteger(value.selection.admittedReports) || value.selection.admittedReports < 1 || !Array.isArray(value.files) || value.files.length > 100000) fail("manifest-counts");
  if (!Number.isSafeInteger(value.selection.methodsExcluded) || value.selection.methodsExcluded < 0 || (methodIds ? value.selection.admittedMethods !== methodIds.length || value.selection.excludedMethods !== value.selection.methodsExcluded : Object.hasOwn(value.selection, "admittedMethods") || Object.hasOwn(value.selection, "excludedMethods"))) fail("manifest-method-counts");
  const seen = new Set<string>(); let total = 0;
  for (const file of value.files) {
    if (!object(file) || Object.keys(file).some(key => !["path", "sha256", "bytes", "kind", "sourceId", "methodId"].includes(key)) || typeof file.path !== "string" || seen.has(file.path) || !HASH.test(file.sha256) || !Number.isSafeInteger(file.bytes) || file.bytes < 0 || file.bytes > MAX_SOURCE || (total += file.bytes) > MAX_TOTAL) fail("manifest-member");
    const valid = file.kind === "records" ? /^records\/[0-9]{5}\.jsonl$/.test(file.path) : file.kind === "record-proofs" ? /^proofs\/[0-9]{5}\.jsonl$/.test(file.path) : file.kind === "raw-source" ? /^src_[a-f0-9]{64}$/.test(file.sourceId) && file.path === `raw/${file.sourceId}.bin` : file.kind === "source-manifest" ? /^manifests\/[a-f0-9]{64}\.json$/.test(file.path) && file.path === `manifests/${file.sha256}.json` : file.kind === "private-skill" ? methodIds?.includes(file.methodId) && file.path === `private-skills/${file.methodId}/SKILL.md` : ({ review: "approval/review.json", "review-checksum": "approval/review.json.sha256", validation: "approval/validation.json", "validation-checksum": "approval/validation.json.sha256" } as Record<string, string>)[file.kind] === file.path;
    if (!valid || file.kind !== "raw-source" && file.sourceId !== undefined || file.kind !== "private-skill" && file.methodId !== undefined) fail("manifest-member-path"); seen.add(file.path);
  }
  for (const name of ["approval/review.json", "approval/review.json.sha256", "approval/validation.json", "approval/validation.json.sha256"]) if (!seen.has(name)) fail("approval-member-missing");
  if (!value.files.some((file: any) => file.kind === "records") || !value.files.some((file: any) => file.kind === "record-proofs")) fail("record-members-missing");
  if (methodIds && canonical(value.files.filter((file: any) => file.kind === "private-skill").map((file: any) => file.methodId).sort()) !== canonical(methodIds)) fail("private-skill-members-missing");
  return value as H1ReviewedBundleManifest;
}
function member(raw: Buffer, file: H1ReviewedBundleFile | undefined): void { if (!file || raw.length !== file.bytes || sha256(raw) !== file.sha256) fail("member-mismatch"); }
function bodySource(source: H1SourceRecord): boolean { return source.sourcePublicFlag !== false && !UNSUPPORTED.has(source.contentAvailability) && !(source.sourceFormat === "h1_json" && source.contentAvailability === "unconfirmed"); }
function sourceManifestVerifier(): (source: H1SourceRecord, raw: Buffer) => void {
  type Index = { repository: unknown; commit: unknown; treeSha: unknown; members: Map<unknown, { entry: any; count: number }> };
  const indexes = new Map<string, Index>();
  return (source, raw) => {
    const loc = source.locator; let index = indexes.get(loc.manifestSha256);
    if (!index) {
      boundedBuffer(raw, MAX_HEADER); if (sha256(raw) !== loc.manifestSha256) fail("source-manifest-hash");
      const value = json(raw);
      if (!object(value) || value.schemaVersion !== 1 || value.truncated !== false || !Array.isArray(value.files) || value.files.length > 100000) fail("source-manifest-pin");
      const members: Index["members"] = new Map();
      for (const entry of value.files) { const path = entry?.path, previous = members.get(path); if (previous) previous.count++; else members.set(path, { entry, count: 1 }); }
      index = { repository: value.repository ?? value.repo, commit: value.commit, treeSha: value.treeSha, members }; indexes.set(loc.manifestSha256, index);
    }
    if (index.repository !== loc.repository || index.commit !== loc.commit || index.treeSha !== loc.treeSha) fail("source-manifest-pin");
    const member = index.members.get(loc.path);
    if (!member || member.count !== 1 || member.entry.type !== "blob" || member.entry.sha !== loc.gitBlobSha1 || member.entry.size !== source.sourceBytes) fail("source-manifest-membership");
  };
}
function searchesByCard(searches: Iterable<H1SearchCardRecord>): Map<string, H1SearchCardRecord[]> {
  const result = new Map<string, H1SearchCardRecord[]>();
  for (const search of searches) { const entries = result.get(search.reportCardId); if (entries) entries.push(search); else result.set(search.reportCardId, [search]); }
  return result;
}
function verifyMethodGraph(method: H1MethodCandidateRecord, cards: ReadonlyMap<string, H1ReportCardRecord>, fragments: ReadonlyMap<string, H1FragmentRecord>): void {
  for (const reportId of method.sourceReportIds) {
    if (!cards.has(reportId) || !method.evidence.some(evidence => evidence.reportId === reportId)) fail("method-source-report-not-admitted");
  }
  for (const evidence of method.evidence) {
    const card = cards.get(evidence.reportId), fragment = fragments.get(evidence.fragmentId);
    if (!card || !method.sourceReportIds.includes(evidence.reportId) || !fragment || fragment.reportId !== evidence.reportId || !card.sourceIds.includes(fragment.sourceId) || fragment.sectionKind === "metadata" || fragment.excerptBytes < 1) fail("method-body-evidence-binding");
  }
}
function deepFreeze<T>(value: T): T { if (value && typeof value === "object" && !Buffer.isBuffer(value)) { for (const child of Object.values(value)) deepFreeze(child); Object.freeze(value); } return value; }

function verifySubset(input: ReviewedH1Subset, expected: string | undefined, maximum: number): VerifiedH1Subset {
  if (!object(input) || input.schemaVersion !== 1 || input.kind !== "h1-reviewed-bundle-subset" || !Array.isArray(input.records) || !input.records.length || input.records.length > MAX_RECORDS || !Array.isArray(input.sources) || input.sources.length > 100000 || !Array.isArray(input.sourceManifests) || input.sourceManifests.length > 16) fail("subset-shape");
  let total = 0;
  const countBytes = (bytes: number, bound: number): void => {
    if (!Number.isSafeInteger(bytes) || bytes < 0 || bytes > bound) fail("byte-bound");
    if ((total += bytes) > maximum) fail("aggregate-byte-bound");
  };
  const count = (raw: Buffer, bound: number): void => { boundedBuffer(raw, bound); countBytes(raw.length, bound); };
  for (const raw of [input.manifestBytes, input.reviewBytes, input.validationBytes]) count(raw, MAX_HEADER);
  count(input.reviewChecksumBytes, 128); count(input.validationChecksumBytes, 128);
  for (const entry of input.sources) { if (!object(entry)) fail("raw-source-shape"); count(entry.raw, MAX_SOURCE); }
  for (const entry of input.sourceManifests) { if (!object(entry)) fail("source-manifest-shape"); count(entry.raw, MAX_HEADER); }
  if (input.privateSkills !== undefined) {
    if (!Array.isArray(input.privateSkills) || !input.privateSkills.length || input.privateSkills.length > 32) fail("private-skill-subset-shape");
    for (const entry of input.privateSkills) { if (!object(entry) || Object.keys(entry).length !== 2 || typeof entry.methodId !== "string" || !Object.hasOwn(entry, "raw")) fail("private-skill-subset-shape"); count(entry.raw, MAX_HEADER); }
  }
  const m = manifest(input.manifestBytes, expected), digest = sha256(input.manifestBytes);
  if (!m.methodIds && input.privateSkills !== undefined) fail("methods-not-admitted");
  if (input.manifestSha256 !== digest || input.recordMerkleRoot !== m.recordMerkleRoot || input.recordCount !== m.recordCount) fail("subset-root-mismatch");
  const { review, validation } = approval(input.reviewBytes, input.reviewChecksumBytes, input.validationBytes, input.validationChecksumBytes);
  if (m.reviewSha256 !== sha256(input.reviewBytes) || m.validationSha256 !== sha256(input.validationBytes) || m.stagingDigest !== validation.stagingDigest || m.sourceRawSnapshotDigest !== validation.rawSnapshotDigest || m.recordMerkleRoot !== validation.recordMerkleRoot || m.recordCount !== validation.recordCount || review.stagingDigest !== m.stagingDigest) fail("manifest-approval-mismatch");
  if (!object(m.selection.excludedByReason) || Object.keys(m.selection.excludedByReason).some(key => !/^[a-z][a-z-]{0,63}$/.test(key)) || Object.values(m.selection.excludedByReason).some(count => !Number.isSafeInteger(count) || count < 1) || Object.values(m.selection.excludedByReason).reduce((sum, count) => sum + count, 0) !== m.selection.excludedReports || m.selection.admittedReports + m.selection.excludedReports !== validation.counts["h1.report_inventory"] || m.selection.methodsExcluded !== validation.counts["h1.method_candidate"] - (m.methodIds?.length ?? 0)) fail("selection-accounting");
  const operatorReasons = new Map<string, number>(); for (const exclusion of m.exclusions ?? []) operatorReasons.set(exclusion.reason, (operatorReasons.get(exclusion.reason) ?? 0) + 1);
  for (const [reason, count] of Object.entries(m.selection.excludedByReason)) if (reason.startsWith("operator-") && operatorReasons.get(reason) !== count) fail("exclusion-accounting");
  for (const reason of operatorReasons.keys()) if (!Object.hasOwn(m.selection.excludedByReason, reason)) fail("exclusion-accounting");
  const operatorExcluded = new Set((m.exclusions ?? []).map(exclusion => exclusion.reportId));
  const files = new Map(m.files.map(file => [file.path, file]));
  for (const [path, raw] of [["approval/review.json", input.reviewBytes], ["approval/review.json.sha256", input.reviewChecksumBytes], ["approval/validation.json", input.validationBytes], ["approval/validation.json.sha256", input.validationChecksumBytes]] as const) member(raw, files.get(path));
  const records = new Map<string, ReviewedH1Record>(), recordProofs = new Map<string, RecordProof>(), admissionProofs = new Map<string, RecordProof>();
  const sources = new Map<string, H1SourceRecord>(), inventories = new Map<string, H1ReportInventoryRecord>(), fragments = new Map<string, H1FragmentRecord>(), reportCards = new Map<string, H1ReportCardRecord>(), searchCards = new Map<string, H1SearchCardRecord>(), methods = new Map<string, H1MethodCandidateRecord>();
  {
  const verifier = createRecordProofVerifier();
  for (const entry of input.records) {
    if (!object(entry) || Object.keys(entry).length !== 3 || !Object.hasOwn(entry, "record") || !Object.hasOwn(entry, "proof") || !Object.hasOwn(entry, "admissionProof")) fail("record-entry");
    const subject = verifier.parse(entry.record), record = subject.record;
    if (record.recordType === "h1.method_candidate" && !m.methodIds?.includes(record.methodId)) fail("methods-not-admitted");
    if ((record.recordType === "h1.report_card" || record.recordType === "h1.report_inventory" || record.recordType === "h1.search_card") && operatorExcluded.has(record.reportId)) fail("excluded-report-admitted");
    const key = id(record); if (records.has(key)) fail("duplicate-record");
    subject.verify(entry.proof, m.recordMerkleRoot, m.recordCount); subject.verify(entry.admissionProof, m.admittedRecordMerkleRoot, m.admittedRecordCount);
    countBytes(subject.canonicalBytes, 65536); countBytes(Buffer.byteLength(canonical(entry.proof)), 8192); countBytes(Buffer.byteLength(canonical(entry.admissionProof)), 8192);
    const copy = record; records.set(key, copy); recordProofs.set(key, deepFreeze(JSON.parse(JSON.stringify(entry.proof)))); admissionProofs.set(key, deepFreeze(JSON.parse(JSON.stringify(entry.admissionProof))));
    if (copy.recordType === "h1.source") sources.set(key, copy); else if (copy.recordType === "h1.report_inventory") inventories.set(key, copy); else if (copy.recordType === "h1.fragment") fragments.set(key, copy); else if (copy.recordType === "h1.report_card") reportCards.set(key, copy); else if (copy.recordType === "h1.search_card") searchCards.set(key, copy); else methods.set(key, copy);
  }
  }
  const rawSources = new Map<string, Buffer>(), manifests = new Map<string, Buffer>();
  for (const entry of input.sources) { if (typeof entry.sourceId !== "string" || rawSources.has(entry.sourceId) || !sources.has(entry.sourceId)) fail("raw-source-set"); member(entry.raw, files.get(`raw/${entry.sourceId}.bin`)); rawSources.set(entry.sourceId, entry.raw); }
  for (const entry of input.sourceManifests) { if (typeof entry.sha256 !== "string" || !HASH.test(entry.sha256) || manifests.has(entry.sha256)) fail("source-manifest-set"); member(entry.raw, files.get(`manifests/${entry.sha256}.json`)); manifests.set(entry.sha256, Buffer.from(entry.raw)); }
  if (rawSources.size !== sources.size) fail("raw-source-missing");
  const byReport = new Map<string, H1ReportCardRecord>(), indexedSearches = searchesByCard(searchCards.values()), verifySourceManifest = sourceManifestVerifier();
  for (const card of reportCards.values()) {
    if (byReport.has(card.reportId) || !["supported", "partial"].includes(card.analysisStatus) || UNSUPPORTED.has(card.contentAvailability)) fail("card-not-eligible"); byReport.set(card.reportId, card);
    const inventory = inventories.get(card.reportId);
    if (!inventory || !["processed", "partial"].includes(inventory.processingStatus) || inventory.reportCardId !== card.cardId || inventory.contentAvailability !== card.contentAvailability || !card.sourceIds.length) fail("card-inventory-binding");
    for (const sourceId of card.sourceIds) {
      const source = sources.get(sourceId);
      if (!source || source.reportId !== card.reportId || !bodySource(source) || !inventory.sourceIds.includes(sourceId) || !inventory.selectedSourceIds.includes(sourceId)) fail("card-source-binding");
      if (!card.evidence.some(evidence => { const fragment = fragments.get(evidence.fragmentId); return fragment?.sourceId === sourceId && fragment.sectionKind !== "metadata" && fragment.excerptBytes > 0; })) fail("source-body-evidence-missing");
    }
    if (!card.sourceIds.some(sourceId => sources.get(sourceId)?.contentAvailability === card.contentAvailability)) fail("card-availability-binding");
    for (const evidence of card.evidence) { const fragment = fragments.get(evidence.fragmentId); if (!fragment || fragment.reportId !== card.reportId || !card.sourceIds.includes(fragment.sourceId)) fail("card-evidence-binding"); }
    verifyH1TechnicalFactEvidence(card, fragments, sources);
    if (!indexedSearches.get(card.cardId)?.some(search => search.reportId === card.reportId)) fail("paired-search-missing");
  }
  if (!reportCards.size) fail("empty-reference-subset");
  const fragmentsBySource = new Map<string, H1FragmentRecord[]>();
  for (const fragment of fragments.values()) {
    const source = sources.get(fragment.sourceId), card = byReport.get(fragment.reportId);
    if (!source || !card || source.reportId !== fragment.reportId || !card.sourceIds.includes(source.sourceId)) fail("fragment-source-binding");
    const group = fragmentsBySource.get(fragment.sourceId);
    if (group) group.push(fragment); else fragmentsBySource.set(fragment.sourceId, [fragment]);
  }
  for (const source of sources.values()) {
    if (!bodySource(source) || !byReport.get(source.reportId)?.sourceIds.includes(source.sourceId)) fail("source-not-admitted");
    const raw = rawSources.get(source.sourceId)!, tree = manifests.get(source.locator.manifestSha256); if (!tree) fail("source-manifest-missing");
    const rawFile = files.get(`raw/${source.sourceId}.bin`);
    if (!rawFile || rawFile.sha256 !== source.sourceSha256 || rawFile.bytes !== source.sourceBytes) fail("member-mismatch");
    verifySourceManifest(source, tree);
    rawSources.set(source.sourceId, verifyPortableStagingSourceFragments(source, fragmentsBySource.get(source.sourceId) ?? [], raw));
  }
  for (const search of searchCards.values()) {
    const card = reportCards.get(search.reportCardId);
    if (!card || card.reportId !== search.reportId || card.contentAvailability !== search.contentAvailability || !search.fragmentIds.every(fragmentId => { const fragment = fragments.get(fragmentId); return fragment && fragment.reportId === card.reportId && card.sourceIds.includes(fragment.sourceId); })) fail("search-card-binding");
  }
  for (const inventory of inventories.values()) if (!byReport.has(inventory.reportId)) fail("orphan-inventory");
  const usedManifests = new Set([...sources.values()].map(source => source.locator.manifestSha256));
  if ([...manifests.keys()].some(hash => !usedManifests.has(hash))) fail("unused-source-manifest");
  const skills = new Map<string, Buffer>();
  for (const entry of input.privateSkills ?? []) {
    const method = methods.get(entry.methodId);
    if (!method || skills.has(entry.methodId)) fail("private-skill-set");
    member(entry.raw, files.get(`private-skills/${entry.methodId}/SKILL.md`));
    if (!entry.raw.equals(Buffer.from(renderPrivateH1Skill(method)))) fail("private-skill-render-mismatch");
    skills.set(entry.methodId, Buffer.from(entry.raw));
  }
  if (skills.size !== methods.size) fail("private-skill-missing");
  for (const method of methods.values()) verifyMethodGraph(method, byReport, fragments);
  return { manifest: deepFreeze(m), manifestBytes: Buffer.from(input.manifestBytes), manifestSha256: digest, digest, recordMerkleRoot: m.recordMerkleRoot, recordCount: m.recordCount,
    sources, inventories, fragments, reportCards, searchCards, methods, records, recordProofs, admissionProofs,
    reviewBytes: Buffer.from(input.reviewBytes), reviewChecksumBytes: Buffer.from(input.reviewChecksumBytes), validationBytes: Buffer.from(input.validationBytes), validationChecksumBytes: Buffer.from(input.validationChecksumBytes),
    rawSource(sourceId: string): Buffer { const raw = rawSources.get(sourceId); if (!raw) fail("unknown-source"); return Buffer.from(raw); },
    privateSkill(methodId: string): Buffer { const raw = skills.get(methodId); if (!raw) fail("unknown-private-method"); return Buffer.from(raw); } };
}

/** Pure verification of sealed portable bytes. Operator approval is not a semantic or identity attestation. */
export function verifyReviewedH1Subset(input: ReviewedH1Subset, expectedManifestSha256?: string): VerifiedH1Subset {
  return verifySubset(input, expectedManifestSha256, H1_REVIEWED_DECODED_MAX_BYTES);
}

function jsonLines(raw: Buffer): any[] {
  const text = utf8(raw); if (text.startsWith("\uFEFF") || text && !text.endsWith("\n")) fail("jsonl-framing");
  if (!text) return []; const lines = text.slice(0, -1).split("\n"); if (lines.length > MAX_RECORDS || lines.some(line => !line.trim() || Buffer.byteLength(line) > 65536)) fail("jsonl-bound"); return lines.map(line => json(Buffer.from(line)));
}
function allFiles(directory: string, prefix = ""): string[] {
  const result: string[] = [];
  for (const entry of readdirSync(inside(join(directory, prefix)), { withFileTypes: true })) {
    const name = prefix ? prefix + "/" + entry.name : entry.name;
    if (entry.isSymbolicLink() || !entry.isDirectory() && !entry.isFile()) fail("unexpected-bundle-member");
    if (entry.isDirectory()) { if (name.split("/").length > 3) fail("bundle-depth"); result.push(...allFiles(directory, name)); } else result.push(name);
    if (result.length > 100002) fail("bundle-member-bound");
  }
  return result;
}
function proofData(value: unknown): value is RecordProof {
  return object(value) && RECORD_TYPES.some(type => type === value.recordType) && typeof value.id === "string" && typeof value.recordSha256 === "string" && typeof value.index === "number" && Array.isArray(value.siblings) && value.siblings.every((sibling: unknown) => object(sibling) && (sibling.side === "left" || sibling.side === "right") && typeof sibling.sha256 === "string");
}
function proofEntry(value: unknown): value is { proof: RecordProof; admissionProof: RecordProof } {
  return object(value) && Object.keys(value).length === 2 && proofData(value.proof) && proofData(value.admissionProof);
}
function fromMembers(manifestBytes: Buffer, members: ReadonlyMap<string, Buffer>): ReviewedH1Subset {
  const m = manifest(manifestBytes), records: ReviewedH1Record[] = [], proofs = new Map<string, { proof: RecordProof; admissionProof: RecordProof }>();
  for (const file of m.files) {
    const raw = members.get(file.path); if (!raw) fail("bundle-member-missing"); member(raw, file);
    if (file.kind === "records") for (const row of jsonLines(raw)) { const record = parseStagingRecord(row); if (record.recordType === "h1.method_candidate" && !m.methodIds) fail("methods-not-admitted"); records.push(record); }
    if (file.kind === "record-proofs") for (const row of jsonLines(raw)) { if (!proofEntry(row)) fail("proof-entry"); const key = row.proof.recordType + ":" + row.proof.id; if (proofs.has(key)) fail("duplicate-proof"); proofs.set(key, row); }
    if (records.length > MAX_RECORDS || proofs.size > MAX_RECORDS) fail("record-bound");
  }
  if (records.length !== m.admittedRecordCount || proofs.size !== records.length) fail("admitted-record-count");
  const admitted = buildRecordProofs(records); if (admitted.root !== m.admittedRecordMerkleRoot || admitted.count !== m.admittedRecordCount) fail("admitted-root-mismatch");
  return { schemaVersion: 1, kind: "h1-reviewed-bundle-subset", manifestBytes, manifestSha256: sha256(manifestBytes), recordMerkleRoot: m.recordMerkleRoot, recordCount: m.recordCount,
    reviewBytes: members.get("approval/review.json")!, reviewChecksumBytes: members.get("approval/review.json.sha256")!, validationBytes: members.get("approval/validation.json")!, validationChecksumBytes: members.get("approval/validation.json.sha256")!,
    records: records.map(record => { const proof = proofs.get(record.recordType + ":" + id(record)); if (!proof) fail("record-proof-missing"); return { record, ...proof }; }),
    sources: m.files.filter(file => file.kind === "raw-source").map(file => ({ sourceId: file.sourceId!, raw: members.get(file.path)! })),
    sourceManifests: m.files.filter(file => file.kind === "source-manifest").map(file => ({ sha256: file.sha256, raw: members.get(file.path)! })),
    ...(m.methodIds ? { privateSkills: m.files.filter(file => file.kind === "private-skill").map(file => ({ methodId: file.methodId!, raw: members.get(file.path)! })) } : {}) };
}

export function loadReviewedH1Bundle(input: { manifestPath: string; sha256?: string }): VerifiedH1Bundle {
  const path = inside(input.manifestPath), directory = dirname(path); if (relative(directory, path) !== "manifest.json") fail("manifest-filename");
  const manifestBytes = read(path, MAX_HEADER), checksumBytes = read(path + ".sha256", 128); checksum(manifestBytes, checksumBytes);
  const manifestSha256 = sha256(manifestBytes), m = manifest(manifestBytes, input.sha256), members = new Map<string, Buffer>();
  for (const file of m.files) { const bytes = read(join(directory, file.path)); member(bytes, file); members.set(file.path, bytes); }
  const expectedMembers = new Set([...members.keys(), "manifest.json", "manifest.json.sha256"]);
  const assertMemberNames = (): void => {
    const names = allFiles(directory); if (names.length !== expectedMembers.size || names.some(name => !expectedMembers.has(name))) fail("bundle-members-changed");
  };
  const assertUnchanged = (): void => {
    if (sha256(read(path, MAX_HEADER)) !== manifestSha256 || !read(path + ".sha256", 128).equals(checksumBytes)) fail("bundle-changed");
    assertMemberNames();
    for (const file of m.files) verifyDiskMember(directory, file);
  };
  let operationDepth = 0;
  function runReadOperation<T>(operation: () => T, checkBefore: boolean): T {
    if (typeof operation !== "function") fail("read-operation-required");
    const outer = operationDepth === 0;
    if (outer && checkBefore) assertUnchanged();
    operationDepth++;
    let result!: T, failed = false, failure: unknown;
    try {
      result = operation();
      if (result !== null && (typeof result === "object" || typeof result === "function") &&
        typeof (result as { then?: unknown }).then === "function") fail("async-read-operation");
    } catch (error) { failed = true; failure = error; }
    finally {
      operationDepth--;
      if (outer) {
        try { assertUnchanged(); }
        catch (drift) {
          if (failed) throw new AggregateError([failure, drift], "Reviewed HackerOne bundle operation and integrity recheck failed", { cause: failure });
          throw drift;
        }
      }
    }
    if (failed) throw failure;
    return result;
  }
  function withReadOperation<T>(operation: () => T): T { return runReadOperation(operation, true); }
  // Members were just hashed above; publish only after the full final recheck.
  assertMemberNames();
  let subset!: ReviewedH1Subset;
  const verified = runReadOperation(() => {
    subset = fromMembers(manifestBytes, members);
    const result = verifySubset(subset, input.sha256, MAX_TOTAL + 3 * MAX_HEADER);
    if (result.reportCards.size !== m.selection.admittedReports || result.records.size !== m.selection.admittedRecords || canonical([...result.methods.keys()].sort()) !== canonical(m.methodIds ?? [])) fail("selection-count-mismatch");
    return result;
  }, false);
  const indexedSearches = searchesByCard(verified.searchCards.values());
  for (const entries of indexedSearches.values()) entries.sort((a, b) => a.cardId < b.cardId ? -1 : a.cardId > b.cardId ? 1 : 0);
  const exportSubset = (recordIds: readonly string[]): ReviewedH1Subset => withReadOperation(() => {
    if (!Array.isArray(recordIds) || !recordIds.length || recordIds.length > 4096 || recordIds.some(key => typeof key !== "string" || !verified.records.has(key))) fail("unknown-subset-record");
    const wanted = new Set<string>(), reportIds = new Set<string>();
    for (const key of recordIds) {
      const record = verified.records.get(key)!;
      if (record.recordType === "h1.method_candidate") { record.sourceReportIds.forEach(id => reportIds.add(id)); record.evidence.forEach(entry => wanted.add(entry.fragmentId)); }
      else { reportIds.add(record.reportId); if (record.recordType === "h1.search_card") record.fragmentIds.forEach(id => wanted.add(id)); }
    }
    for (const card of verified.reportCards.values()) if (reportIds.has(card.reportId)) {
      wanted.add(card.cardId); wanted.add(card.reportId); card.sourceIds.forEach(key => wanted.add(key)); card.evidence.forEach(evidence => wanted.add(evidence.fragmentId));
      const search = indexedSearches.get(card.cardId)?.[0];
      if (search) { wanted.add(search.cardId); search.fragmentIds.forEach(key => wanted.add(key)); }
    }
    for (const key of recordIds) wanted.add(key);
    const records = [...wanted].sort().map(key => ({ record: verified.records.get(key)!, proof: verified.recordProofs.get(key)!, admissionProof: verified.admissionProofs.get(key)! }));
    const sources = records.filter(entry => entry.record.recordType === "h1.source").map(entry => ({ sourceId: id(entry.record), raw: verified.rawSource(id(entry.record)) }));
    const hashes = new Set(records.filter(entry => entry.record.recordType === "h1.source").map(entry => (entry.record as H1SourceRecord).locator.manifestSha256));
    const methodRecords = records.filter((entry): entry is typeof entry & { record: H1MethodCandidateRecord } => entry.record.recordType === "h1.method_candidate");
    const { privateSkills: _allSkills, ...common } = subset;
    const result: ReviewedH1Subset = { ...common, manifestBytes: Buffer.from(subset.manifestBytes), reviewBytes: Buffer.from(subset.reviewBytes), reviewChecksumBytes: Buffer.from(subset.reviewChecksumBytes), validationBytes: Buffer.from(subset.validationBytes), validationChecksumBytes: Buffer.from(subset.validationChecksumBytes), records, sources, sourceManifests: subset.sourceManifests.filter(entry => hashes.has(entry.sha256)).map(entry => ({ sha256: entry.sha256, raw: Buffer.from(entry.raw) })),
      ...(methodRecords.length ? { privateSkills: methodRecords.map(entry => ({ methodId: entry.record.methodId, raw: verified.privateSkill(entry.record.methodId) })) } : {}) };
    verifyReviewedH1Subset(result, verified.manifestSha256); return result;
  });
  return { ...verified, assertUnchanged, withReadOperation, exportSubset };
}

function currentApproval(validation: ApprovedValidation): H1StagingValidation {
  const current = checkH1Staging({ directory: validation.directory, rawSnapshotPath: validation.rawSnapshotPath });
  if (current.status !== "valid" || current.stagingDigest !== validation.stagingDigest || current.rawSnapshotDigest !== validation.rawSnapshotDigest || current.recordProofVersion !== 1 || current.recordMerkleRoot !== validation.recordMerkleRoot || current.recordCount !== validation.recordCount) fail("approved-inputs-changed"); return current;
}
function rawBatchReader(): (source: H1SourceRecord) => Buffer {
  let currentPath: string | null = null, rows: string[] = [];
  return source => {
    // Callers group source copies by batch; retain at most one bounded batch.
    const path = inside(source.locator.batchPath);
    if (currentPath !== path) { rows = utf8(read(path)).split("\n").filter(line => line.trim()); currentPath = path; }
    const row = rows[source.locator.recordIndex] ? json(Buffer.from(rows[source.locator.recordIndex])) : null;
    if (!object(row) || row.path !== source.locator.path || row.gitBlobSha1 !== source.locator.gitBlobSha1 || typeof row.body !== "string") fail("raw-locator-mismatch");
    const raw = Buffer.from(row.body); verifyPortableStagingSource(source, raw); return raw;
  };
}
function shard(rows: string[], prefix: string, kind: FileKind, members: Map<string, Buffer>, files: H1ReviewedBundleFile[]): void {
  let pending = "", pendingBytes = 0, index = 0;
  const put = (): void => { if (!pending) return; const path = `${prefix}/${String(index++).padStart(5, "0")}.jsonl`, raw = Buffer.from(pending); members.set(path, raw); files.push({ path, sha256: sha256(raw), bytes: raw.length, kind }); pending = ""; pendingBytes = 0; };
  for (const row of rows) { const bytes = Buffer.byteLength(row) + 1; if (pendingBytes + bytes > MAX_HEADER) put(); pending += row + "\n"; pendingBytes += bytes; } put();
}
export interface H1ReviewedAdmissionSummary { admissionId: string; manifestPath: string; sha256: string; manifestSha256: string; reused: boolean; selection: H1ReviewedBundleSelection; recheckArtifacts: string[]; semanticVerified: false; modelCalls: 0; networkRequests: 0 }

/** Explicit operator admission of approved data. It never activates instructions or publishes source text. */
export function admitReviewedH1Bundle(input: { reviewPath: string; validationPath: string; outputDirectory?: string; methodIds?: string[]; exclusions?: H1AdmissionExclusion[] }): H1ReviewedAdmissionSummary {
  const methodIds = input.methodIds === undefined ? undefined : selectedMethods(input.methodIds);
  const exclusions = input.exclusions === undefined ? undefined : selectedExclusions(input.exclusions);
  const operatorExcluded = new Map((exclusions ?? []).map(exclusion => [exclusion.reportId, exclusion.reason])), appliedExclusions = new Set<string>();
  const reviewPath = inside(input.reviewPath), validationPath = inside(input.validationPath), reviewBytes = read(reviewPath, MAX_HEADER), reviewChecksumBytes = read(reviewPath + ".sha256", 128), validationBytes = read(validationPath, MAX_HEADER), validationChecksumBytes = read(validationPath + ".sha256", 128);
  const { validation } = approval(reviewBytes, reviewChecksumBytes, validationBytes, validationChecksumBytes), first = currentApproval(validation), all: StagingRecord[] = []; let total = 0;
  for (const file of validation.files) {
    if (!object(file) || typeof file.path !== "string" || file.path.split("/").some(part => part === ".." || !part) || file.path.startsWith("/")) fail("staging-member-path");
    const raw = read(join(validation.directory, file.path)); if ((total += raw.length) > MAX_TOTAL || sha256(raw) !== file.sha256 || raw.length !== file.bytes) fail("staging-member-changed");
    const text = utf8(raw); if (text && !text.endsWith("\n")) fail("staging-jsonl");
    for (const line of text ? text.slice(0, -1).split("\n") : []) { const record = parseStagingJson(line); if (record.recordType !== file.type || all.length >= MAX_RECORDS) fail("staging-record-group"); all.push(record); }
  }
  const original = buildRecordProofs(all); if (original.root !== validation.recordMerkleRoot || original.count !== validation.recordCount) fail("staging-record-root");
  const sources = new Map(all.filter((record): record is H1SourceRecord => record.recordType === "h1.source").map(record => [record.sourceId, record])), fragments = new Map(all.filter((record): record is H1FragmentRecord => record.recordType === "h1.fragment").map(record => [record.fragmentId, record]));
  const cards = new Map(all.filter((record): record is H1ReportCardRecord => record.recordType === "h1.report_card").map(record => [record.cardId, record])), searches = all.filter((record): record is H1SearchCardRecord => record.recordType === "h1.search_card"), inventories = all.filter((record): record is H1ReportInventoryRecord => record.recordType === "h1.report_inventory");
  const chosen = new Map<string, ReviewedH1Record>(), excludedByReason: Record<string, number> = {}, indexedSearches = searchesByCard(searches); let admittedReports = 0;
  const exclude = (reason: string): void => { excludedByReason[reason] = (excludedByReason[reason] ?? 0) + 1; };
  for (const inventory of inventories) {
    const card = inventory.reportCardId ? cards.get(inventory.reportCardId) : undefined;
    if (!["processed", "partial"].includes(inventory.processingStatus)) { exclude("inventory-" + inventory.processingStatus); continue; }
    if (!card) { exclude("missing-report-card"); continue; }
    if (!["supported", "partial"].includes(card.analysisStatus) || UNSUPPORTED.has(card.contentAvailability)) { exclude("insufficient-content"); continue; }
    const paired = (indexedSearches.get(card.cardId) ?? []).filter(search => search.reportId === card.reportId); if (!paired.length) { exclude("missing-search-card"); continue; }
    if (!card.sourceIds.length || card.sourceIds.some(sourceId => !sources.has(sourceId) || !bodySource(sources.get(sourceId)!))) { exclude("unsupported-source-set"); continue; }
    if (card.sourceIds.some(sourceId => !card.evidence.some(evidence => { const fragment = fragments.get(evidence.fragmentId); return fragment?.sourceId === sourceId && fragment.sectionKind !== "metadata" && fragment.excerptBytes > 0; }))) { exclude("missing-body-evidence"); continue; }
    const operatorReason = operatorExcluded.get(inventory.reportId); if (operatorReason) { exclude(operatorReason); appliedExclusions.add(inventory.reportId); continue; }
    admittedReports++; chosen.set(id(inventory), inventory); chosen.set(id(card), card);
    for (const sourceId of card.sourceIds) chosen.set(sourceId, sources.get(sourceId)!);
    for (const evidence of card.evidence) chosen.set(evidence.fragmentId, fragments.get(evidence.fragmentId)!);
    for (const search of paired) { chosen.set(id(search), search); for (const fragmentId of search.fragmentIds) chosen.set(fragmentId, fragments.get(fragmentId)!); }
  }
  if (exclusions && appliedExclusions.size !== exclusions.length) fail("operator-exclusion-not-admissible");
  if (!admittedReports) fail("empty-eligible-reference-subset");
  const availableMethods = new Map(all.filter((record): record is H1MethodCandidateRecord => record.recordType === "h1.method_candidate").map(record => [record.methodId, record]));
  if (methodIds) {
    const byReport = new Map([...chosen.values()].filter((record): record is H1ReportCardRecord => record.recordType === "h1.report_card").map(card => [card.reportId, card]));
    for (const methodId of methodIds) {
      const method = availableMethods.get(methodId); if (!method) fail("selected-method-missing");
      verifyMethodGraph(method, byReport, fragments); chosen.set(methodId, method);
      for (const evidence of method.evidence) chosen.set(evidence.fragmentId, fragments.get(evidence.fragmentId)!);
    }
  }
  const records = [...chosen.values()].sort((a, b) => (a.recordType + ":" + id(a)) < (b.recordType + ":" + id(b)) ? -1 : 1), admitted = buildRecordProofs(records), reviewSha256 = sha256(reviewBytes), bundleId = admissionId(validation.stagingDigest!, reviewSha256, methodIds, exclusions), output = inside(join(BASE, bundleId));
  if (input.outputDirectory !== undefined && inside(input.outputDirectory) !== output) fail("output-must-match-immutable-admission-directory");
  const files: H1ReviewedBundleFile[] = [], members = new Map<string, Buffer>();
  const put = (path: string, raw: Buffer, kind: FileKind, sourceId?: string, methodId?: string): void => { members.set(path, raw); files.push({ path, sha256: sha256(raw), bytes: raw.length, kind, ...(sourceId ? { sourceId } : {}), ...(methodId ? { methodId } : {}) }); };
  put("approval/review.json", reviewBytes, "review"); put("approval/review.json.sha256", reviewChecksumBytes, "review-checksum"); put("approval/validation.json", validationBytes, "validation"); put("approval/validation.json.sha256", validationChecksumBytes, "validation-checksum");
  shard(records.map(canonicalStaging), "records", "records", members, files);
  shard(records.map(record => canonical({ proof: original.proofFor(record.recordType, id(record)), admissionProof: admitted.proofFor(record.recordType, id(record)) })), "proofs", "record-proofs", members, files);
  const selectedSources = records.filter((record): record is H1SourceRecord => record.recordType === "h1.source").sort((a, b) => {
    const left = inside(a.locator.batchPath), right = inside(b.locator.batchPath);
    return left < right ? -1 : left > right ? 1 : a.locator.recordIndex - b.locator.recordIndex;
  }), readRaw = rawBatchReader(), verifySourceManifest = sourceManifestVerifier();
  for (const record of selectedSources) {
    put(`raw/${record.sourceId}.bin`, readRaw(record), "raw-source", record.sourceId);
    const path = `manifests/${record.locator.manifestSha256}.json`;
    if (!members.has(path)) { const raw = read(record.locator.manifestPath, MAX_HEADER); verifySourceManifest(record, raw); put(path, raw, "source-manifest"); }
  }
  for (const methodId of methodIds ?? []) put(`private-skills/${methodId}/SKILL.md`, Buffer.from(renderPrivateH1Skill(availableMethods.get(methodId)!)), "private-skill", undefined, methodId);
  const methodsExcluded = availableMethods.size - (methodIds?.length ?? 0);
  const selection: H1ReviewedBundleSelection = { admittedReports, admittedRecords: records.length, excludedReports: inventories.length - admittedReports, excludedByReason, methodsExcluded,
    ...(methodIds ? { admittedMethods: methodIds.length, excludedMethods: methodsExcluded } : {}) };
  const m: H1ReviewedBundleManifest = { schemaVersion: 1, kind: "h1-reviewed-reference-bundle", formatVersion: exclusions ? 3 : methodIds ? 2 : 1, admissionId: bundleId, ...(methodIds ? { methodIds } : {}), ...(exclusions ? { exclusions } : {}), private: true, runtimePurpose: "reference-only", semanticVerified: false, sharedPublicationAllowed: false, activated: false, admittedPrivateReference: true,
    rights: { license: "not-established", redistributionAllowed: false, sharedCorpusEligible: false }, reviewKind: "operator-declared-not-identity-attested", sourceRawSnapshotDigest: validation.rawSnapshotDigest!, stagingDigest: validation.stagingDigest!, reviewSha256, validationSha256: sha256(validationBytes),
    recordMerkleRoot: original.root, recordCount: original.count, admittedRecordMerkleRoot: admitted.root, admittedRecordCount: admitted.count, selection, files: files.sort((a, b) => a.path < b.path ? -1 : 1) };
  const manifestBytes = Buffer.from(canonical(m) + "\n"), digest = sha256(manifestBytes), manifestPath = join(output, "manifest.json"), reusable = existsSync(manifestPath);
  verifySubset(fromMembers(manifestBytes, members), digest, MAX_TOTAL + 3 * MAX_HEADER);
  const expected = new Set([...members.keys(), "manifest.json", "manifest.json.sha256"]);
  if (existsSync(output)) for (const name of allFiles(output)) if (!expected.has(name)) fail("existing-unexpected-member");
  for (const [path, raw] of members) { const file = join(output, path); if (existsSync(file)) { if (!read(file).equals(raw)) fail("immutable-member-conflict"); } else writeExclusive(file, raw); }
  const final = currentApproval(validation);
  if (!read(reviewPath, MAX_HEADER).equals(reviewBytes) || !read(reviewPath + ".sha256", 128).equals(reviewChecksumBytes) || !read(validationPath, MAX_HEADER).equals(validationBytes) || !read(validationPath + ".sha256", 128).equals(validationChecksumBytes)) fail("approval-changed-before-commit");
  for (const file of files) member(read(join(output, file.path)), file);
  if (existsSync(manifestPath)) { if (!read(manifestPath, MAX_HEADER).equals(manifestBytes)) fail("immutable-manifest-conflict"); } else writeExclusive(manifestPath, manifestBytes);
  const checksumPath = manifestPath + ".sha256", manifestChecksum = Buffer.from(digest + "\n"); if (existsSync(checksumPath)) { if (!read(checksumPath, 128).equals(manifestChecksum)) fail("immutable-manifest-checksum-conflict"); } else writeExclusive(checksumPath, manifestChecksum);
  loadReviewedH1Bundle({ manifestPath, sha256: digest });
  return { admissionId: bundleId, manifestPath: relative(ROOT, manifestPath), sha256: digest, manifestSha256: digest, reused: reusable, selection, recheckArtifacts: [first.artifact, final.artifact], semanticVerified: false, modelCalls: 0, networkRequests: 0 };
}

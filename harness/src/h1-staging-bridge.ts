import { constants, closeSync, existsSync, fstatSync, mkdirSync, openSync, readdirSync, readSync, rmSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { inside, ROOT, sha256, writeExclusive, directory as ensureDirectory } from "./paths";
import { canonical } from "./skill-review";
import { canonicalStaging, parseStagingJson, parseStagingRecord, type StagingRecord, type StagingRecordType, type H1SourceRecord, type H1FragmentRecord, type H1ReportInventoryRecord, type H1ReportCardRecord, type H1SearchCardRecord, type H1MethodCandidateRecord } from "./h1-staging-schema";
import { StagingSourceCatalog, H1_TECHNICAL_FACT_FIELDS as TECHNICAL, verifyH1TechnicalFactEvidence } from "./h1-staging-source";

const MAX_FILE = 64 * 1024 * 1024, MAX_TOTAL = 512 * 1024 * 1024, MAX_RECORDS = 200000, MAX_INPUT_FILES = 16384;
const MAX_EXPORTED_FILES = 4095, SHARD_RECORDS = 1000, SHARD_BYTES = 4 * 1024 * 1024;
const HASH = /^[a-f0-9]{64}$/;
const LAYOUT: { path: string; type: StagingRecordType; directory?: boolean }[] = [
  { path: "inventory/sources.jsonl", type: "h1.source" },
  { path: "inventory/reports.jsonl", type: "h1.report_inventory" },
  { path: "fragments", type: "h1.fragment", directory: true },
  { path: "cards/reports", type: "h1.report_card", directory: true },
  { path: "cards/search", type: "h1.search_card", directory: true },
  { path: "methods", type: "h1.method_candidate", directory: true },
];
const UNSUPPORTED: Readonly<Record<string, true>> = { metadata_only: true, private_explicit: true, external_reference_only: true };

export interface H1StagingBridgeInput {
  directory: string;
  exportDirectory: string;
  /** Explicit pin of directory/run.json, not an old validation or review receipt. */
  generationManifestSha256: string;
}
interface FileBinding { path: string; sha256: string; bytes: number }
interface MainBinding extends FileBinding { type: StagingRecordType }
interface ExportBinding extends FileBinding { kind: "original-generation" | "original-raw-pointer" | "original-main" | "exported-main" | "record-mapping" }
export interface H1StagingBridgeManifest {
  schemaVersion: 1; kind: "h1-staging-compatibility-export"; bridgeVersion: 2;
  input: {
    directory: string;
    generationManifest: FileBinding;
    rawSnapshotPointer: FileBinding;
    rawSnapshotDigest: string;
    mainFiles: MainBinding[];
    stagingDigest: string;
  };
  stagingDirectory: "staging";
  exportedStagingDigest: string;
  limits: { inputFiles: number; inputFileBytes: number; inputTotalBytes: number; records: number; exportedMainFiles: number; shardRecords: number; shardBytes: number };
  shardingOrder: "input-file-lexicographic-then-line-within-record-type";
  records: number;
  reclassifiedFragments: number;
  mappingPaths: string[];
  files: ExportBinding[];
  private: true; reviewed: false; admitted: false; activated: false; sharedPublicationAllowed: false;
  semanticCorrectnessIndependentlyVerified: false;
  modelCalls: 0; networkRequests: 0; inputWrites: 0;
  requiredNextSteps: ["fresh-staging-check", "explicit-operator-review", "explicit-private-reference-admission"];
  limitations: string[];
}
export interface H1StagingBridgeExport {
  exportDirectory: string;
  stagingDirectory: string;
  manifestPath: string;
  manifestSha256: string;
  manifest: H1StagingBridgeManifest;
}
interface Member { path: string; type: StagingRecordType }
interface LoadedMember extends Member { raw: Buffer; lines: string[]; records: StagingRecord[]; mappings: OriginalMapping[] }
interface Mapping {
  recordType: StagingRecordType; file: string; line: number;
  exportedFile: string; exportedLine: number;
  originalId: string; exportedId: string; originalRecordSha256: string; exportedRecordSha256: string;
  change: "unchanged" | "unavailable-source-fragment-to-metadata" | "unused-method-metadata-evidence-omitted";
  methodEvidenceProjection?: { omittedAliases: string[]; originalMethodId: string; exportedMethodId: string };
  proof?: {
    sourceId: string; sourceSha256: string; sectionSha256: string; sectionPointer: string;
    startByte: number; endByte: number; excerptSha256: string; excerptBytes: number;
    originalSectionKind: H1FragmentRecord["sectionKind"]; exportedSectionKind: "metadata";
  };
}
type OriginalMapping = Omit<Mapping, "exportedFile" | "exportedLine">;
function fail(code: string): never { throw new Error("H1 staging compatibility export: " + code); }
function object(value: unknown): value is Record<string, unknown> { return value !== null && typeof value === "object" && !Array.isArray(value); }
function contains(parent: string, candidate: string): boolean {
  const rel = relative(parent, candidate);
  return rel === "" || rel !== ".." && !rel.startsWith(".." + sep) && !rel.startsWith(sep);
}
function readBounded(path: string): Buffer {
  const fd = openSync(inside(path), constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const before = fstatSync(fd); if (!before.isFile() || before.size > MAX_FILE) fail("input-file-bound");
    const buffer = Buffer.alloc(before.size + 1); let length = 0;
    while (length < buffer.length) { const n = readSync(fd, buffer, length, buffer.length - length, null); if (!n) break; length += n; }
    const after = fstatSync(fd);
    if (length !== before.size || after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs) fail("input-changed-during-read");
    return buffer.subarray(0, length);
  } finally { closeSync(fd); }
}
function utf8(raw: Buffer): string {
  try { return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw); }
  catch { return fail("invalid-UTF8-input"); }
}
function collect(root: string): Member[] {
  const members: Member[] = [];
  for (const entry of LAYOUT) {
    const path = inside(join(root, entry.path));
    if (!existsSync(path)) { if (!entry.directory) fail("required-inventory-missing"); continue; }
    if (!entry.directory) { members.push({ path: entry.path, type: entry.type }); continue; }
    for (const child of readdirSync(path, { withFileTypes: true })) {
      if (!child.isFile() || child.isSymbolicLink() || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}\.jsonl$/.test(child.name)) fail("unexpected-main-member");
      members.push({ path: join(entry.path, child.name), type: entry.type });
      if (members.length > MAX_INPUT_FILES) fail("input-file-count-bound");
    }
  }
  return members.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
}
function identity(record: StagingRecord): string {
  if (record.recordType === "h1.source") return record.sourceId;
  if (record.recordType === "h1.fragment") return record.fragmentId;
  if (record.recordType === "h1.method_candidate") return record.methodId;
  return record.recordType === "h1.report_inventory" ? record.reportId : record.cardId;
}
function verifyGraph(records: StagingRecord[], reclassified: ReadonlySet<string>, snapshotDigest: string): void {
  const sources = new Map(records.filter((r): r is H1SourceRecord => r.recordType === "h1.source").map(r => [r.sourceId, r]));
  const inventories = new Map(records.filter((r): r is H1ReportInventoryRecord => r.recordType === "h1.report_inventory").map(r => [r.reportId, r]));
  const fragments = new Map(records.filter((r): r is H1FragmentRecord => r.recordType === "h1.fragment").map(r => [r.fragmentId, r]));
  const cards = new Map(records.filter((r): r is H1ReportCardRecord => r.recordType === "h1.report_card").map(r => [r.cardId, r]));
  if (!sources.size || !inventories.size) fail("empty-inventory");
  for (const source of sources.values()) if (!inventories.get(source.reportId)?.sourceIds.includes(source.sourceId)) fail("source-inventory-binding");
  for (const fragment of fragments.values()) if (sources.get(fragment.sourceId)?.reportId !== fragment.reportId) fail("fragment-source-binding");
  for (const inventory of inventories.values()) {
    if (inventory.inputDigest !== snapshotDigest) fail("inventory-generation-input-pin");
    if (!inventory.sourceIds.every(id => sources.get(id)?.reportId === inventory.reportId)) fail("inventory-source-binding");
    if (inventory.selectedSourceIds.length && !inventory.selectedSourceIds.some(id => sources.get(id)?.contentAvailability === inventory.contentAvailability)) fail("inventory-availability-binding");
    const card = inventory.reportCardId === null ? undefined : cards.get(inventory.reportCardId);
    if (inventory.reportCardId !== null && !card || inventory.processingStatus === "processed" && !card || card && card.reportId !== inventory.reportId || ["pending", "skipped", "quarantined"].includes(inventory.processingStatus) && inventory.reportCardId !== null) fail("inventory-card-binding");
  }
  const byReport = new Map<string, H1ReportCardRecord>();
  for (const card of cards.values()) {
    if (byReport.has(card.reportId)) fail("duplicate-report-card"); byReport.set(card.reportId, card);
    const inventory = inventories.get(card.reportId);
    if (!inventory || inventory.reportCardId !== card.cardId || inventory.contentAvailability !== card.contentAvailability || !card.sourceIds.every(id => inventory.selectedSourceIds.includes(id)) || !card.sourceIds.some(id => sources.get(id)?.contentAvailability === card.contentAvailability)) fail("card-inventory-binding");
    const evidence = new Map(card.evidence.map(entry => [entry.key, fragments.get(entry.fragmentId)]));
    for (const fragment of evidence.values()) if (!fragment || fragment.reportId !== card.reportId || !card.sourceIds.includes(fragment.sourceId)) fail("card-evidence-binding");
    for (const key of TECHNICAL) {
      const fact = card.facts[key]; if (fact.value === null) continue;
      if (fact.evidenceKeys.some(key => reclassified.has(evidence.get(key)!.fragmentId))) fail("technical-card-relies-on-reclassified-evidence");
      if (UNSUPPORTED[card.contentAvailability]) fail("technical-card-content-required");
    }
    verifyH1TechnicalFactEvidence(card, fragments, sources);
  }
  for (const search of records.filter((r): r is H1SearchCardRecord => r.recordType === "h1.search_card")) {
    const card = cards.get(search.reportCardId);
    if (!card || card.reportId !== search.reportId || card.contentAvailability !== search.contentAvailability || !search.fragmentIds.every(id => {
      const fragment = fragments.get(id); return fragment?.reportId === search.reportId && card.sourceIds.includes(fragment.sourceId);
    })) fail("search-card-binding");
  }
  for (const method of records.filter((r): r is H1MethodCandidateRecord => r.recordType === "h1.method_candidate")) {
    if (method.evidence.some(entry => reclassified.has(entry.fragmentId))) fail("technical-method-relies-on-reclassified-evidence");
    for (const reportId of method.sourceReportIds) {
      const card = byReport.get(reportId);
      if (!card || UNSUPPORTED[card.contentAvailability] || !method.evidence.some(entry => entry.reportId === reportId)) fail("method-source-report-binding");
    }
    for (const entry of method.evidence) {
      const fragment = fragments.get(entry.fragmentId), card = byReport.get(entry.reportId), source = fragment && sources.get(fragment.sourceId);
      if (!fragment || !card || !source || fragment.reportId !== entry.reportId || !card.sourceIds.includes(fragment.sourceId) || fragment.sectionKind === "metadata" || fragment.excerptBytes < 1 || UNSUPPORTED[source.contentAvailability]) fail("technical-method-content-required");
    }
  }
}

/**
 * Explicit, deterministic compatibility export; all inputs are read-only.
 * Only source-proven unavailable converted sections may change kind. Exact spans,
 * raw/excerpt hashes, semantic text, review state and original main bytes survive.
 * This is not validation approval, admission, publication or a native-API importer.
 */
export function exportH1StagingCompatibility(input: H1StagingBridgeInput): H1StagingBridgeExport {
  if (!input || typeof input.directory !== "string" || !input.directory || typeof input.exportDirectory !== "string" || !input.exportDirectory || !HASH.test(input.generationManifestSha256)) fail("explicit-directories-and-generation-pin-required");
  const root = inside(input.directory), output = inside(input.exportDirectory);
  if (contains(root, output) || contains(output, root)) fail("export-overlaps-input-staging");
  if (existsSync(output)) fail("export-directory-already-exists");
  const bound = new Map<string, { sha256: string; bytes: number }>(); let inputBytes = 0;
  const bind = (path: string, expected?: string): Buffer => {
    const absolute = inside(path), raw = readBounded(absolute), digest = sha256(raw), prior = bound.get(absolute);
    if (expected !== undefined && digest !== expected || prior && (prior.sha256 !== digest || prior.bytes !== raw.length)) fail("input-pin-or-drift");
    if (!prior) { inputBytes += raw.length; if (inputBytes > MAX_TOTAL) fail("input-total-bound"); bound.set(absolute, { sha256: digest, bytes: raw.length }); }
    return raw;
  };
  const runPath = join(root, "run.json"), runRaw = bind(runPath, input.generationManifestSha256);
  let run: unknown; try { run = JSON.parse(utf8(runRaw)); } catch { return fail("invalid-generation-manifest"); }
  if (!object(run) || run.schemaVersion !== 1 || run.recordType !== "h1.run_manifest" || !object(run.inputPointer) || !Array.isArray(run.outputFiles) || run.outputFiles.length > 100000) fail("invalid-generation-manifest");
  const inputPointer = run.inputPointer;
  if (typeof inputPointer.sha256 !== "string" || !HASH.test(inputPointer.sha256) || typeof inputPointer.artifactSha256 !== "string" || !HASH.test(inputPointer.artifactSha256) || typeof inputPointer.path !== "string" || typeof inputPointer.artifact !== "string") fail("invalid-generation-input-pin");
  const pointerPath = inside(inputPointer.path), pointerRaw = bind(pointerPath, inputPointer.sha256);
  let pointer: unknown; try { pointer = JSON.parse(utf8(pointerRaw)); } catch { return fail("invalid-generation-pointer"); }
  if (!object(pointer) || pointer.schemaVersion !== 1 || typeof pointer.artifact !== "string" || inside(pointer.artifact) !== inside(inputPointer.artifact) || pointer.sha256 !== inputPointer.artifactSha256) fail("generation-pointer-binding");
  const catalog = new StagingSourceCatalog(pointerPath);
  if (catalog.snapshotDigest !== inputPointer.artifactSha256) fail("generation-snapshot-binding");
  catalog.assertExportDisjoint(output);
  const declared = new Map<string, string>();
  const outputEntries: unknown[] = run.outputFiles;
  for (const entry of outputEntries) {
    if (!object(entry) || typeof entry.path !== "string" || !entry.path || entry.path.startsWith("/") || entry.path.includes("\\") || entry.path.split("/").some(part => !part || part === "." || part === "..") || typeof entry.sha256 !== "string" || !HASH.test(entry.sha256) || declared.has(entry.path)) fail("generation-output-manifest-entry");
    declared.set(entry.path, entry.sha256);
  }
  const members = collect(root), loaded: LoadedMember[] = [], originals: StagingRecord[] = [], seen = new Set<string>(), mainFiles: MainBinding[] = [];
  for (const member of members) {
    const expected = declared.get(member.path); if (!expected) fail("main-member-not-generation-pinned");
    const raw = bind(join(root, member.path), expected), text = utf8(raw);
    if (text.startsWith("\uFEFF") || text && !text.endsWith("\n")) fail("JSONL-framing");
    const lines = text ? text.slice(0, -1).split("\n") : [], records: StagingRecord[] = [];
    for (const line of lines) {
      if (!line.trim()) fail("blank-JSONL-record"); if (originals.length >= MAX_RECORDS) fail("input-record-bound");
      const record = parseStagingJson(line); if (record.recordType !== member.type) fail("record-layout-mismatch");
      const key = record.recordType + ":" + identity(record); if (seen.has(key)) fail("duplicate-record-identity"); seen.add(key);
      records.push(record); originals.push(record);
    }
    loaded.push({ ...member, raw, lines, records, mappings: [] }); mainFiles.push({ ...member, sha256: sha256(raw), bytes: raw.length });
  }
  const actual = new Set(members.map(member => member.path));
  for (const name of declared.keys()) if (LAYOUT.some(entry => entry.directory ? name.startsWith(entry.path + "/") : name === entry.path) && !actual.has(name)) fail("generation-main-member-missing");
  for (const record of originals) if (record.recordType === "h1.source") catalog.verifySource(record);
  const exported: StagingRecord[] = [], reclassified = new Set<string>();
  const fragmentKinds = new Map<string, H1FragmentRecord["sectionKind"]>(), exportedIds = new Set<string>();
  for (const record of originals) if (record.recordType === "h1.fragment") fragmentKinds.set(record.fragmentId, record.sectionKind);
  for (const member of loaded) for (let index = 0; index < member.records.length; index++) {
    const original = member.records[index]; let record = original, omittedMethodAliases: string[] | undefined;
    if (original.recordType === "h1.fragment") {
      const converted = catalog.reclassifyUnavailableFragment(original);
      if (converted) { record = converted; reclassified.add(original.fragmentId); }
      catalog.verifyFragment(record as H1FragmentRecord);
      fragmentKinds.set(original.fragmentId, (record as H1FragmentRecord).sectionKind);
    }
    if (original.recordType === "h1.method_candidate") {
      const used = new Set(original.sourceMechanism.evidenceKeys);
      for (const check of original.controlledChecks) for (const key of check.evidenceKeys) used.add(key);
      for (const condition of original.falsePositiveConditions) for (const key of condition.evidenceKeys) used.add(key);
      const retained: H1MethodCandidateRecord["evidence"] = [], omitted: string[] = [];
      for (const entry of original.evidence) {
        if (fragmentKinds.get(entry.fragmentId) === "metadata" && !used.has(entry.key)) omitted.push(entry.key);
        else retained.push(entry);
      }
      if (omitted.length) {
        const { methodId: _previousId, ...payload } = original;
        const projected = { ...payload, evidence: retained };
        record = { ...projected, methodId: "mth_" + sha256(canonicalStaging(projected)).slice(0, 16) };
        omittedMethodAliases = omitted;
      }
    }
    // Fragment kind is outside its ID; method evidence projection gets a new CAN identity.
    const checked = parseStagingRecord(record);
    if (identity(checked) !== identity(original) && !omittedMethodAliases) fail("unexpected-identity-change");
    const exportedKey = checked.recordType + ":" + identity(checked);
    if (exportedIds.has(exportedKey)) fail("exported-identity-collision");
    exportedIds.add(exportedKey);
    const mapping: OriginalMapping = { recordType: original.recordType, file: member.path, line: index + 1, originalId: identity(original), exportedId: identity(checked), originalRecordSha256: sha256(canonicalStaging(original)), exportedRecordSha256: sha256(canonicalStaging(checked)), change: omittedMethodAliases ? "unused-method-metadata-evidence-omitted" : record === original ? "unchanged" : "unavailable-source-fragment-to-metadata" };
    if (record !== original && original.recordType === "h1.fragment") {
      mapping.proof = { sourceId: original.sourceId, sourceSha256: original.sourceSha256, sectionSha256: original.sectionSha256, sectionPointer: original.sectionPointer, startByte: original.startByte, endByte: original.endByte, excerptSha256: original.excerptSha256, excerptBytes: original.excerptBytes, originalSectionKind: original.sectionKind, exportedSectionKind: "metadata" };
    }
    if (omittedMethodAliases && original.recordType === "h1.method_candidate" && checked.recordType === "h1.method_candidate") {
      mapping.methodEvidenceProjection = { omittedAliases: omittedMethodAliases, originalMethodId: original.methodId, exportedMethodId: checked.methodId };
    }
    if (record !== original) member.lines[index] = canonicalStaging(checked);
    member.mappings.push(mapping); exported.push(checked);
  }
  verifyGraph(exported, reclassified, catalog.snapshotDigest);
  const unchanged = (): void => {
    if (canonical(collect(root)) !== canonical(members)) fail("staging-membership-drift");
    for (const [path, pin] of bound) bind(path, pin.sha256);
    catalog.assertUnchanged();
  };
  unchanged();
  const files: ExportBinding[] = [], pending: { path: string; raw: Buffer }[] = []; let outputBytes = 0;
  const stage = (path: string, raw: Buffer, kind: ExportBinding["kind"]): void => {
    outputBytes += raw.length; if (raw.length > MAX_FILE || outputBytes > MAX_TOTAL) fail("export-byte-bound");
    pending.push({ path, raw }); files.push({ path, sha256: sha256(raw), bytes: raw.length, kind });
  };
  stage("original/run.json", runRaw, "original-generation");
  stage("original/raw-input-pointer.json", pointerRaw, "original-raw-pointer");
  const exportedFiles: MainBinding[] = [], mappings: Mapping[] = [];
  for (const member of loaded) stage(join("original", member.path), member.raw, "original-main");
  const stageMain = (path: string, raw: Buffer, type: StagingRecordType): void => {
    if (exportedFiles.length >= MAX_EXPORTED_FILES) fail("exported-main-file-count-bound");
    stage(join("staging", path), raw, "exported-main");
    exportedFiles.push({ path, type, sha256: sha256(raw), bytes: raw.length });
  };
  for (const entry of LAYOUT) {
    const inputs = loaded.filter(member => member.type === entry.type);
    if (!entry.directory) {
      const member = inputs[0]; if (!member || inputs.length !== 1) fail("inventory-layout-mismatch");
      stageMain(entry.path, member.raw, entry.type);
      for (let index = 0; index < member.mappings.length; index++) mappings.push({ ...member.mappings[index], exportedFile: entry.path, exportedLine: index + 1 });
      continue;
    }
    let shardIndex = 0, shardSize = 0, rows: string[] = [];
    const flush = (): void => {
      if (!rows.length) return;
      stageMain(join(entry.path, `${String(shardIndex).padStart(5, "0")}.jsonl`), Buffer.from(rows.join("\n") + "\n"), entry.type);
      shardIndex++; shardSize = 0; rows = [];
    };
    for (const member of inputs) for (let index = 0; index < member.lines.length; index++) {
      const text = member.lines[index], bytes = Buffer.byteLength(text) + 1;
      if (bytes > SHARD_BYTES) fail("exported-row-exceeds-shard-bound");
      if (rows.length && (rows.length >= SHARD_RECORDS || shardSize + bytes > SHARD_BYTES)) flush();
      const path = join(entry.path, `${String(shardIndex).padStart(5, "0")}.jsonl`);
      mappings.push({ ...member.mappings[index], exportedFile: path, exportedLine: rows.length + 1 });
      rows.push(text); shardSize += bytes;
    }
    flush();
  }
  exportedFiles.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  const mappingPaths: string[] = [];
  for (let index = 0; index < mappings.length; index += 1000) {
    const path = `mapping/${String(mappingPaths.length).padStart(5, "0")}.jsonl`;
    stage(path, Buffer.from(mappings.slice(index, index + 1000).map(canonical).join("\n") + "\n"), "record-mapping"); mappingPaths.push(path);
  }
  const manifest: H1StagingBridgeManifest = {
    schemaVersion: 1, kind: "h1-staging-compatibility-export", bridgeVersion: 2,
    input: { directory: relative(ROOT, root), generationManifest: { path: relative(ROOT, runPath), sha256: input.generationManifestSha256, bytes: runRaw.length }, rawSnapshotPointer: { path: relative(ROOT, pointerPath), sha256: sha256(pointerRaw), bytes: pointerRaw.length }, rawSnapshotDigest: catalog.snapshotDigest, mainFiles, stagingDigest: sha256(canonical(mainFiles)) },
    stagingDirectory: "staging", exportedStagingDigest: sha256(canonical(exportedFiles)), records: exported.length, reclassifiedFragments: reclassified.size, mappingPaths, files,
    limits: { inputFiles: MAX_INPUT_FILES, inputFileBytes: MAX_FILE, inputTotalBytes: MAX_TOTAL, records: MAX_RECORDS, exportedMainFiles: MAX_EXPORTED_FILES, shardRecords: SHARD_RECORDS, shardBytes: SHARD_BYTES },
    shardingOrder: "input-file-lexicographic-then-line-within-record-type",
    private: true, reviewed: false, admitted: false, activated: false, sharedPublicationAllowed: false, semanticCorrectnessIndependentlyVerified: false,
    modelCalls: 0, networkRequests: 0, inputWrites: 0,
    requiredNextSteps: ["fresh-staging-check", "explicit-operator-review", "explicit-private-reference-admission"],
    limitations: ["Original main staging JSONL, generation manifest and raw input pointer are retained byte-for-byte; other producer artifacts remain at their original pinned paths.", "Exported non-inventory records are deterministically resharded; mappings bind every original and exported record location and canonical hash.", "Mechanical provenance and graph checks do not establish semantic truth, current disclosure status, rights, or operator approval.", "Fragment IDs exclude sectionKind; changed record hashes and exported staging layout require fresh validation and review.", "This Git-mirror-only bridge does not accept native HackerOne API receipts or manufacture Git provenance."],
  };
  const manifestRaw = Buffer.from(canonical(manifest) + "\n"), manifestSha256 = sha256(manifestRaw);
  if (manifestRaw.length > MAX_FILE || outputBytes + manifestRaw.length + 65 > MAX_TOTAL) fail("export-manifest-bound");
  // No existing destination is reused, even for an identical export. No completion
  // manifest exists until all copied inputs have passed the final drift check.
  ensureDirectory(dirname(output)); mkdirSync(inside(output), { mode: 0o700 });
  try {
    for (const file of pending) writeExclusive(join(output, file.path), file.raw);
    unchanged();
    writeExclusive(join(output, "export-manifest.json"), manifestRaw);
    writeExclusive(join(output, "export-manifest.json.sha256"), manifestSha256 + "\n");
  } catch (error) { rmSync(inside(output), { recursive: true, force: true }); throw error; }
  return { exportDirectory: relative(ROOT, output), stagingDirectory: relative(ROOT, join(output, "staging")), manifestPath: relative(ROOT, join(output, "export-manifest.json")), manifestSha256, manifest };
}

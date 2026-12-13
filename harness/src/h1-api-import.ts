import { constants, closeSync, existsSync, fstatSync, linkSync, lstatSync, openSync, readdirSync, readSync, renameSync, unlinkSync } from "node:fs";
import { basename, dirname, join, relative } from "node:path";
import { H1_API_MAX_MANIFEST, H1_API_MAX_RESPONSE, H1_API_NAMESPACE, h1ApiEndpoint, h1ApiFetchEvidence, h1ReportId, normalizeH1Report, parseH1ApiManifest, parseH1ApiReceipt, verifyH1ApiBinding, type H1ApiManifest, type H1ApiManifestEntry, type H1Availability, type H1FetchEvidence, type H1ReportRecord } from "./h1-format";
import { H1Store, type H1FetchRecord } from "./h1-store";
import { directory, inside, ROOT, sha256, writeExclusive } from "./paths";
import { canonical } from "./skill-review";

export interface H1ApiImportInput {
  manifestPath: string;
  expectedManifestSha256: string;
  cacheDir?: string;
  /** No write of any kind occurs unless apply is explicitly true. */
  apply?: boolean;
  reportIds?: string[];
  maxReports?: number;
}
export interface H1ApiImportResult {
  schemaVersion: 1;
  kind: "hackerone-official-api-local-import";
  sourceNamespace: typeof H1_API_NAMESPACE;
  generation: string;
  manifestSha256: string;
  dryRun: boolean;
  cacheDir: string;
  entries: number;
  selectedReports: number;
  skippedListings: number;
  skippedUnselected: number;
  imported: number;
  reused: number;
  publicBodyRecords: number;
  withheldBodyRecords: number;
  availabilityCounts: Partial<Record<H1Availability, number>>;
  records: { reportId: string; responseSha256: string; availability: H1Availability; publicConfirmed: boolean;
    action: "dry-run" | "imported" | "reused"; recordId: string | null; rawStored: boolean }[];
  modelCalls: 0;
  semanticStagingEligible: false;
  redistributionAllowed: false;
  limitations: string[];
}
export interface H1ApiReferenceArtifacts {
  apiFetch: H1FetchEvidence;
  members: { path: string; bytes: Uint8Array; sha256: string }[];
}
const NAMESPACE_FILE = ".api-source-namespace.json";
const NAMESPACE = { schemaVersion: 1, kind: "hackerone-api-cache-namespace", sourceNamespace: H1_API_NAMESPACE };
const NAMESPACE_BYTES = Buffer.from(canonical(NAMESPACE)), INITIALIZATION_PREFIX = ".api-source-namespace.init.";
interface NamespaceBinding { manifestSha256: string; selectionSha256: string }
interface NamespaceInitialization {
  directory: string; intentText: string; intent: Buffer | null; marker: Buffer | null; stage: Buffer | null; linked: boolean;
}
function fail(): never { throw new Error("Official HackerOne API import failed its local source/namespace/manifest binding; no source text is included in this error"); }
function object(value: unknown): value is Record<string, unknown> { return Boolean(value && typeof value === "object" && !Array.isArray(value)); }
function readBytes(path: string, maximum: number, links = 1): Buffer {
  const fd = openSync(inside(path), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = fstatSync(fd); if (!before.isFile() || before.nlink !== links || before.size > maximum) fail();
    const bytes = Buffer.alloc(before.size + 1); let length = 0;
    while (length < bytes.length) { const count = readSync(fd, bytes, length, bytes.length - length, null); if (!count) break; length += count; }
    const after = fstatSync(fd);
    if (length !== before.size || after.size !== before.size || after.nlink !== links || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs) fail();
    return bytes.subarray(0, length);
  } finally { closeSync(fd); }
}
function utf8(bytes: Uint8Array): string {
  try { return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes); } catch { return fail(); }
}
function json(bytes: Uint8Array): unknown { try { return JSON.parse(utf8(bytes)); } catch { return fail(); } }
function member(root: string, path: string): string {
  const absolute = inside(join(root, path)); if (relative(root, absolute) !== path) fail(); return absolute;
}
function bytesForEntry(root: string, entry: H1ApiManifestEntry): { raw: Buffer; receiptBytes: Buffer } {
  const receiptBytes = readBytes(member(root, entry.receiptPath), 16384); parseH1ApiReceipt(receiptBytes, entry);
  const raw = readBytes(member(root, entry.rawPath), H1_API_MAX_RESPONSE);
  if (raw.length !== entry.bytes || sha256(raw) !== entry.sourceSha256) fail();
  return { raw, receiptBytes };
}
function checkIntent(root: string, manifest: H1ApiManifest): void {
  const bytes = readBytes(join(root, "intent.json"), H1_API_MAX_MANIFEST); if (sha256(bytes) !== manifest.intentSha256) fail();
  const intent = json(bytes);
  if (!object(intent) || intent.schemaVersion !== 1 || intent.kind !== "hackerone-official-api-acquisition-intent" || intent.generation !== manifest.generation ||
    intent.modelCalls !== 0 || intent.redistributionAllowed !== false || !object(intent.config)) fail();
  const config = intent.config, mode = config.mode;
  if (!["hacker-public", "hacker-own", "hacker-reports", "customer"].includes(typeof mode === "string" ? mode : "") || !Array.isArray(config.fixedQuery) || !Array.isArray(config.reportIds)) fail();
  const fixed: [string, string][] = [];
  for (const pair of config.fixedQuery as unknown[]) {
    if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== "string" || typeof pair[1] !== "string") fail();
    fixed.push([pair[0], pair[1]]);
  }
  const selected = new Set<string>();
  for (const id of config.reportIds as unknown[]) { if (typeof id !== "string") fail(); selected.add(h1ReportId(id)); }
  if (mode === "hacker-reports" && !selected.size || mode !== "hacker-reports" && selected.size) fail();
  if (mode === "customer" && !fixed.some(([key]) => key === "filter[program][]" || key === "filter[inbox_ids][]")) fail();
  const listPath = mode === "customer" ? "/v1/reports" : mode === "hacker-public" ? "/v1/hackers/hacktivity" : mode === "hacker-own" ? "/v1/hackers/me/reports" : null;
  if (config.listPath !== listPath) fail();
  for (const entry of manifest.receipts) {
    const endpoint = h1ApiEndpoint(entry.endpoint), url = new URL(entry.endpoint);
    if (endpoint.kind === "report") {
      if (!url.pathname.startsWith(mode === "customer" ? "/v1/reports/" : "/v1/hackers/reports/") || mode === "hacker-reports" && !selected.has(endpoint.reportId!)) fail();
    } else {
      if (url.pathname !== listPath || canonical([...url.searchParams].filter(([key]) => key !== "page[number]" && key !== "page[size]").sort()) !== canonical([...fixed].sort())) fail();
    }
  }
}
function namespaceIntent(cacheDir: string, binding: NamespaceBinding, previous: string | null): string {
  const text = canonical({ schemaVersion: 1, kind: "hackerone-api-cache-initialization", sourceNamespace: H1_API_NAMESPACE,
    cachePath: relative(ROOT, cacheDir), ...binding, previousNamespaceSha256: previous });
  if (Buffer.byteLength(text) > 1024) fail();
  return text;
}
function prefix(bytes: Buffer, complete: Buffer): boolean { return bytes.length < complete.length && complete.subarray(0, bytes.length).equals(bytes); }
/** A pinned journal directory is the only allowed companion to an incomplete, otherwise empty namespace. */
function checkNamespace(cacheDir: string, binding: NamespaceBinding): NamespaceInitialization | null {
  const names = existsSync(cacheDir) ? readdirSync(inside(cacheDir)) : [];
  const initializations = names.filter(name => /^\.api-source-namespace\.init\.[a-f0-9]{64}$/.test(name));
  if (initializations.length > 1 || names.some(name => ![NAMESPACE_FILE, "reports", "api-provenance", ...initializations].includes(name))) fail();
  for (const name of ["reports", "api-provenance", ...initializations]) {
    if (names.includes(name) && !lstatSync(inside(join(cacheDir, name))).isDirectory()) fail();
  }
  const initDir = initializations.length ? join(cacheDir, initializations[0]) : null;
  const artifacts = initDir ? readdirSync(initDir) : [];
  if (artifacts.length > 2048 || artifacts.some(name => !["intent.json", "namespace.json", "previous.json"].includes(name) && !/^(intent|namespace)\.[a-f0-9]{64}\.partial$/.test(name))) fail();
  const markerPath = join(cacheDir, NAMESPACE_FILE), stagePath = initDir ? join(initDir, "namespace.json") : null;
  let linked = false;
  if (names.includes(NAMESPACE_FILE) && stagePath && artifacts.includes("namespace.json")) {
    const markerStat = lstatSync(inside(markerPath)), stageStat = lstatSync(inside(stagePath));
    linked = markerStat.isFile() && stageStat.isFile() && markerStat.nlink === 2 && stageStat.nlink === 2 && markerStat.dev === stageStat.dev && markerStat.ino === stageStat.ino;
  }
  const marker = names.includes(NAMESPACE_FILE) ? readBytes(markerPath, 1024, linked ? 2 : 1) : null;
  const stage = stagePath && artifacts.includes("namespace.json") ? readBytes(stagePath, 1024, linked ? 2 : 1) : null;
  const complete = marker?.equals(NAMESPACE_BYTES) === true;
  if (marker && !complete && !prefix(marker, NAMESPACE_BYTES) || stage && !stage.equals(NAMESPACE_BYTES) && !prefix(stage, NAMESPACE_BYTES)) fail();
  if (linked && (!complete || !stage?.equals(NAMESPACE_BYTES))) fail();
  if (!initDir) {
    if (complete) { new H1Store({ directory: cacheDir }).assertApiNamespace(); return null; }
    if (names.some(name => name !== NAMESPACE_FILE)) fail();
    const intentText = namespaceIntent(cacheDir, binding, marker === null ? null : sha256(marker));
    return { directory: join(cacheDir, INITIALIZATION_PREFIX + sha256(intentText)), intentText, intent: null, marker, stage: null, linked: false };
  }
  const intent = artifacts.includes("intent.json") ? readBytes(join(initDir, "intent.json"), 1024) : null;
  const previous = artifacts.includes("previous.json") ? readBytes(join(initDir, "previous.json"), 1024) : null;
  if (previous && !prefix(previous, NAMESPACE_BYTES)) fail();
  const committed = complete && stage === null;
  let intentText: string;
  if (committed) {
    if (!intent) fail();
    const value = json(intent);
    if (!object(value) || typeof value.manifestSha256 !== "string" || !/^[a-f0-9]{64}$/.test(value.manifestSha256) ||
      typeof value.selectionSha256 !== "string" || !/^[a-f0-9]{64}$/.test(value.selectionSha256) ||
      value.previousNamespaceSha256 !== (previous === null ? null : sha256(previous))) fail();
    intentText = namespaceIntent(cacheDir, { manifestSha256: value.manifestSha256, selectionSha256: value.selectionSha256 }, value.previousNamespaceSha256 as string | null);
    if (utf8(intent) !== intentText) fail();
  } else {
    if (names.some(name => name !== NAMESPACE_FILE && name !== initializations[0]) || complete && !linked || marker && !complete && previous !== null) fail();
    const prior = marker && !complete ? marker : previous;
    intentText = namespaceIntent(cacheDir, binding, prior === null ? null : sha256(prior));
    const intentComplete = intent?.equals(Buffer.from(intentText)) === true;
    if (intent && !intentComplete && !prefix(intent, Buffer.from(intentText))) fail();
    if (!intentComplete && (previous !== null || stage !== null || complete || artifacts.some(name => name.startsWith("namespace.")))) fail();
    if (marker && !complete && (stage !== null || artifacts.some(name => name.startsWith("namespace.")))) fail();
  }
  if (initializations[0] !== INITIALIZATION_PREFIX + sha256(intentText)) fail();
  for (const name of artifacts) {
    const match = /^(intent|namespace)\.([a-f0-9]{64})\.partial$/.exec(name);
    if (!match) continue;
    const bytes = readBytes(join(initDir, name), 1024), expected = match[1] === "intent" ? Buffer.from(intentText) : NAMESPACE_BYTES;
    if (sha256(bytes) !== match[2] || !prefix(bytes, expected)) fail();
  }
  if (committed) { new H1Store({ directory: cacheDir }).assertApiNamespace(); return null; }
  return { directory: initDir, intentText, intent, marker, stage, linked };
}
function preserveInitialization(path: string, initDir: string, kind: "intent" | "namespace", bytes: Buffer): void {
  if (!readBytes(path, 1024).equals(bytes)) fail();
  const audit = inside(join(initDir, `${kind}.${sha256(bytes)}.partial`));
  if (existsSync(audit)) {
    if (!readBytes(audit, 1024).equals(bytes)) fail();
    unlinkSync(inside(path));
  } else renameSync(inside(path), audit);
}
function initializeNamespace(cacheDir: string, binding: NamespaceBinding): void {
  let state = checkNamespace(cacheDir, binding); if (!state) return;
  directory(state.directory);
  state = checkNamespace(cacheDir, binding); if (!state) return;
  const intentPath = join(state.directory, "intent.json"), stagePath = join(state.directory, "namespace.json"), markerPath = join(cacheDir, NAMESPACE_FILE);
  if (state.intent === null || !state.intent.equals(Buffer.from(state.intentText))) {
    if (state.intent !== null) preserveInitialization(intentPath, state.directory, "intent", state.intent);
    writeExclusive(intentPath, state.intentText);
  }
  if (state.marker !== null && !state.marker.equals(NAMESPACE_BYTES)) {
    const previous = inside(join(state.directory, "previous.json"));
    if (existsSync(previous) || !readBytes(markerPath, 1024).equals(state.marker)) fail();
    renameSync(inside(markerPath), previous);
  }
  state = checkNamespace(cacheDir, binding); if (!state) return;
  if (state.stage !== null && !state.stage.equals(NAMESPACE_BYTES)) {
    preserveInitialization(stagePath, state.directory, "namespace", state.stage);
    state.stage = null;
  }
  if (state.stage === null) writeExclusive(stagePath, NAMESPACE_BYTES);
  state = checkNamespace(cacheDir, binding);
  if (!state || !state.stage?.equals(NAMESPACE_BYTES)) fail();
  // Exclusive linking publishes a complete marker without ever replacing an existing namespace.
  // A crash before unlink leaves exactly this verified inode pair, recoverable only with the same pins.
  if (!state.linked) linkSync(inside(stagePath), inside(markerPath));
  state = checkNamespace(cacheDir, binding);
  if (!state?.linked) fail();
  unlinkSync(inside(stagePath));
}
function preparedReport(root: string, manifestText: string, manifest: H1ApiManifest, manifestSha256: string, index: number): { reportId: string; normalized: H1ReportRecord; raw: Buffer; receiptBytes: Buffer } {
  const entry = manifest.receipts[index], endpoint = h1ApiEndpoint(entry.endpoint);
  if (endpoint.kind !== "report" || !endpoint.reportId) fail();
  const { raw, receiptBytes } = bytesForEntry(root, entry), receipt = parseH1ApiReceipt(receiptBytes, entry);
  const fetch = h1ApiFetchEvidence(manifest, manifestSha256, receipt, index);
  verifyH1ApiBinding(endpoint.reportId, fetch, raw, { manifest: manifestText, receipt: receiptBytes });
  return { reportId: endpoint.reportId, normalized: normalizeH1Report(endpoint.reportId, { body: utf8(raw), fetch }), raw, receiptBytes };
}

/**
 * Local-only, dry-run-first acquisition import. No network, credential access, model, shared database or staging writes.
 * Explicit apply may resume an otherwise empty initialization against its exact manifest, selection and cache-path pins.
 * Interrupted prefix bytes stay in the closed initialization journal as audit members; a committed namespace is never replaced.
 */
export function importH1ApiGeneration(input: H1ApiImportInput): H1ApiImportResult {
  if (!input || Object.keys(input).some(key => !["manifestPath", "expectedManifestSha256", "cacheDir", "apply", "reportIds", "maxReports"].includes(key)) ||
    typeof input.manifestPath !== "string" || typeof input.expectedManifestSha256 !== "string" || !/^[a-f0-9]{64}$/.test(input.expectedManifestSha256) ||
    input.apply !== undefined && typeof input.apply !== "boolean" || input.cacheDir !== undefined && typeof input.cacheDir !== "string") fail();
  const maximum = input.maxReports ?? 100000;
  if (!Number.isSafeInteger(maximum) || maximum < 1 || maximum > 100000) fail();
  let selected: Set<string> | undefined;
  if (input.reportIds !== undefined) {
    if (!Array.isArray(input.reportIds) || !input.reportIds.length || input.reportIds.length > maximum || input.reportIds.some(id => typeof id !== "string")) fail();
    selected = new Set(input.reportIds.map(h1ReportId)); if (selected.size !== input.reportIds.length) fail();
  }
  const manifestPath = inside(input.manifestPath), root = dirname(dirname(manifestPath));
  if (basename(dirname(manifestPath)) !== "manifests" || basename(manifestPath) !== input.expectedManifestSha256 + ".json") fail();
  const manifestText = utf8(readBytes(manifestPath, H1_API_MAX_MANIFEST)), manifest = parseH1ApiManifest(manifestText, input.expectedManifestSha256);
  if (basename(root) !== manifest.generation) fail();
  checkIntent(root, manifest);
  const cacheDir = inside(input.cacheDir ?? "research/corpus/hackerone/api-reference-cache");
  if (cacheDir === root || relative(root, cacheDir).split(/[\\/]/)[0] !== ".." || root === cacheDir || relative(cacheDir, root).split(/[\\/]/)[0] !== "..") fail();
  const indices: number[] = [], reportIds = new Set<string>(); let skippedListings = 0, skippedUnselected = 0;
  // Preflight the entire selected set before creating a cache or writing a single record.
  for (const [index, entry] of manifest.receipts.entries()) {
    const endpoint = h1ApiEndpoint(entry.endpoint);
    if (endpoint.kind === "listing") { bytesForEntry(root, entry); skippedListings++; continue; }
    if (selected && !selected.has(endpoint.reportId!)) { skippedUnselected++; continue; }
    if (reportIds.has(endpoint.reportId!)) fail(); reportIds.add(endpoint.reportId!);
    if (reportIds.size > maximum) fail();
    preparedReport(root, manifestText, manifest, input.expectedManifestSha256, index); indices.push(index);
  }
  if (selected && [...selected].some(id => !reportIds.has(id))) fail();
  const namespaceBinding = { manifestSha256: input.expectedManifestSha256, selectionSha256: sha256(canonical([...reportIds].sort())) };
  checkNamespace(cacheDir, namespaceBinding);
  const result: H1ApiImportResult = { schemaVersion: 1, kind: "hackerone-official-api-local-import", sourceNamespace: H1_API_NAMESPACE, generation: manifest.generation,
    manifestSha256: input.expectedManifestSha256, dryRun: input.apply !== true, cacheDir, entries: manifest.receipts.length, selectedReports: indices.length, skippedListings, skippedUnselected,
    imported: 0, reused: 0, publicBodyRecords: 0, withheldBodyRecords: 0, availabilityCounts: {}, records: [], modelCalls: 0, semanticStagingEligible: false, redistributionAllowed: false,
    limitations: ["Pins bind exact local collector manifest, receipt and response bytes; they are not signed remote authenticity or license attestations.",
      "Only native detail resources with documented disclosure evidence expose selected public reference pointers. Token possession and HTTP200 confer no public-body rights.",
      "Whole raw native envelopes may include private relationships and are kept only in the isolated private cache. Generated, unknown-attribution and triage summaries are not exported.",
      "Hacktivity and own/customer list responses remain acquisition metadata, never technical source bodies. Existing Git-only semantic staging v1 is ineligible.",
      "Private, unknown and unavailable observations store only redacted metadata and hashes. An interrupted apply can be resumed against the same immutable pins without duplicating records."] };
  if (input.apply === true) initializeNamespace(cacheDir, namespaceBinding);
  const store = new H1Store({ directory: cacheDir });
  for (const index of indices) {
    // Read again at the commit boundary so changed source files cannot use preflight trust.
    const prepared = preparedReport(root, manifestText, manifest, input.expectedManifestSha256, index), normalized = prepared.normalized;
    const publicBody = normalized.publicConfirmed && normalized.sections.length > 0 && ["full_description", "summary_only"].includes(normalized.availability);
    result.availabilityCounts[normalized.availability] = (result.availabilityCounts[normalized.availability] ?? 0) + 1;
    if (publicBody) result.publicBodyRecords++; else result.withheldBodyRecords++;
    let record: H1FetchRecord | null = null, reused = false;
    if (input.apply === true) {
      const imported = store.recordApiFetch({ reportId: prepared.reportId, normalized, raw: prepared.raw, apiProof: { manifest: manifestText, receipt: prepared.receiptBytes } });
      record = imported.record; reused = imported.reused;
      if (reused) result.reused++; else result.imported++;
    }
    result.records.push({ reportId: prepared.reportId, responseSha256: normalized.access.responseSha256, availability: normalized.availability, publicConfirmed: normalized.publicConfirmed,
      action: input.apply !== true ? "dry-run" : reused ? "reused" : "imported", recordId: record?.recordId ?? null, rawStored: record?.rawStored ?? false });
  }
  return result;
}

/** Portable private proof members for runtime preservation; never inline these envelopes into model context. */
export function readH1ApiReferenceArtifacts(store: H1Store, record: H1FetchRecord): H1ApiReferenceArtifacts | null {
  if (record.transport !== "official-api") { if (record.api !== undefined) fail(); return null; }
  if (!record.api || !record.rawStored || !record.paths.raw || !record.publicConfirmed) fail();
  const committed = store.findApiFetch(record.reportId, record.api); if (!committed || canonical(committed) !== canonical(record)) fail();
  const proof = store.apiProof(record), manifestBytes = typeof proof.manifest === "string" ? Buffer.from(proof.manifest) : Buffer.from(proof.manifest),
    receiptBytes = typeof proof.receipt === "string" ? Buffer.from(proof.receipt) : Buffer.from(proof.receipt);
  const manifest = parseH1ApiManifest(manifestBytes, record.api.manifestSha256), entry = manifest.receipts[record.api.receiptIndex]; if (!entry) fail();
  const receipt = parseH1ApiReceipt(receiptBytes, entry), apiFetch = h1ApiFetchEvidence(manifest, record.api.manifestSha256, receipt, record.api.receiptIndex);
  const raw = readBytes(record.paths.raw, 1024 * 1024), normalizedBytes = readBytes(record.paths.normalized, 2 * 1024 * 1024);
  verifyH1ApiBinding(record.reportId, apiFetch, raw, proof);
  const normalized = normalizeH1Report(record.reportId, { body: utf8(raw), fetch: apiFetch });
  if (sha256(raw) !== record.responseSha256 || sha256(normalizedBytes) !== record.normalizedSha256 || canonical(normalized) !== utf8(normalizedBytes) ||
    canonical(record.api) !== canonical(apiFetch.api) || record.statusCode !== 200 || record.checkedAt !== apiFetch.checkedAt || !normalized.publicConfirmed || !normalized.sections.length) fail();
  return { apiFetch, members: [
    { path: `evidence/h1-api/manifests/${record.api.manifestSha256}.json`, bytes: manifestBytes, sha256: record.api.manifestSha256 },
    { path: `evidence/h1-api/receipts/${record.api.receiptSha256}.json`, bytes: receiptBytes, sha256: record.api.receiptSha256 },
  ] };
}

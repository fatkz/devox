import { createHash } from "node:crypto";
import { constants, closeSync, fstatSync, openSync, readSync } from "node:fs";
import { join } from "node:path";
import { h1ReportId, normalizeH1Report, type H1Availability, type H1FetchEvidence, type H1ReportRecord } from "./h1-format";
import { H1Store, type H1FetchRecord } from "./h1-store";
import { directory, inside, newId, sha256, writeExclusive } from "./paths";
import { canonical } from "./skill-review";

const LEGACY_REPOSITORY = "zzzteph/bugbounty-monitor";
const JSON_REPOSITORY = "ramosslyz/hackerone_reports_downloader";
const NEW_JSON_REPOSITORY = "zeroc00I/AllVideoPocsFromHackerOne";
const ANDY_REPOSITORY = "AndyYSWoo/CS269I-Cybersecurity", TAMIL_REPOSITORY = "tamilanmkv/HackeroneAllDIsclosedRepots";
const MAX_BODY = 1024 * 1024;
const MAX_BATCH = 64 * MAX_BODY;
const MAX_MANIFEST = 16 * MAX_BODY;
const AVAILABILITY: H1Availability[] = ["full_description", "summary_only", "metadata_only", "private", "js_required", "blocked", "rate_limited", "not_found", "transport_error", "malformed", "redirected", "too_large"];
export interface H1MirrorImportInput {
  batchPath: string;
  cacheDir?: string;
  repository: string;
  commit: string;
  treeSha: string;
  /** Required for the additional JSON mirror; optional strict membership for legacy imports. */
  manifestPath?: string;
  bodyAccess?: "metadata-only" | "private-reference";
}
interface MirrorEntry { path: string; gitBlobSha1: string; body: string; index?: number; expectedBytes?: number }
interface PreparedEntry extends MirrorEntry { reportId: string; responseSha256: string; responseBytes: number; normalized: H1ReportRecord }
export interface H1MirrorImportResult {
  schemaVersion: 1;
  kind: "historical-public-hackerone-mirror-import";
  repository: string;
  commit: string;
  treeSha: string;
  checkedAt: string;
  batchSha256: string;
  manifestPath: string | null;
  manifestSha256: string | null;
  manifestMembershipVerified: boolean;
  entries: number;
  imported: number;
  reused: number;
  skipped: number;
  /** Metadata-only private invalidations, separate from imported public bodies. */
  stateUpdates: number;
  /** Bytes newly retained in the private local public-source archive. */
  rawBytes: number;
  rawBytesReused: number;
  availabilityCounts: Record<H1Availability, number>;
  records: { reportId: string; path: string; gitBlobSha1: string; responseSha256: string; responseBytes: number; sourceUrl: string;
    availability: H1Availability; action: "imported" | "reused" | "skipped"; recordId: string | null; rawStored: boolean; reason: string | null }[];
  bodyAccess: "metadata-only" | "private-reference";
  artifact: string;
  limitations: string[];
}
function boundedText(path: string, maximum: number): string {
  const fd = openSync(inside(path), constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = fstatSync(fd); if (!stat.isFile() || stat.size > maximum) throw new Error("Mirror input is not a bounded regular project file");
    const bytes = Buffer.alloc(stat.size + 1); let length = 0;
    while (length < bytes.length) { const count = readSync(fd, bytes, length, bytes.length - length, null); if (!count) break; length += count; }
    if (length !== stat.size) throw new Error("Mirror input changed during bounded read");
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes.subarray(0, length));
  } finally { closeSync(fd); }
}
function parseJson(text: string, message: string): any {
  try { return JSON.parse(text); } catch { throw new Error(message); }
}
function allowedPath(repository: string, path: unknown): path is string {
  return typeof path === "string" && path.length <= 512 && (repository === LEGACY_REPOSITORY
    ? /^reports\/(?:[A-Za-z0-9_-]+\/){0,7}[1-9][0-9]{0,19}\.json$/.test(path)
    : repository === JSON_REPOSITORY ? /^json_reports\/report_[1-9][0-9]{0,19}\.json$/.test(path)
    : repository === NEW_JSON_REPOSITORY || repository === TAMIL_REPOSITORY ? /^jsonReports\/[1-9][0-9]{0,19}\.json$/.test(path)
    : repository === ANDY_REPOSITORY && /^data\/json\/reports\/[1-9][0-9]{0,19}\.json$/.test(path));
}
function readEntries(text: string, repository: string): MirrorEntry[] {
  const trimmed = text.replace(/^\uFEFF/, "").trim();
  if (!trimmed) throw new Error("Mirror batch is empty");
  let entries: unknown[];
  if (trimmed.startsWith("[")) {
    const parsed = parseJson(trimmed, "Malformed mirror batch JSON"); if (!Array.isArray(parsed)) throw new Error("Mirror batch array required"); entries = parsed;
  } else {
    const lines = trimmed.split(/\r?\n/).filter(line => line.trim());
    if (lines.length > 128) throw new Error("Mirror batch exceeds128 entries"); entries = lines.map(line => parseJson(line, "Malformed mirror batch JSONL entry"));
  }
  if (!entries.length || entries.length > 128) throw new Error("Mirror batch requires1..128 entries");
  return entries.map(entry => {
    if (!entry || typeof entry !== "object" || Array.isArray(entry) || Object.keys(entry).some(key => !["path", "gitBlobSha1", "body", "index", "expectedBytes"].includes(key))) throw new Error("Invalid mirror batch entry shape");
    const value = entry as MirrorEntry;
    if (!allowedPath(repository, value.path) ||
      typeof value.gitBlobSha1 !== "string" || !/^[a-f0-9]{40}$/.test(value.gitBlobSha1) || typeof value.body !== "string" ||
      value.index !== undefined && (!Number.isSafeInteger(value.index) || value.index < 0 || value.index >= 100000) ||
      value.expectedBytes !== undefined && (!Number.isSafeInteger(value.expectedBytes) || value.expectedBytes < 0 || value.expectedBytes > MAX_BODY)) throw new Error("Invalid mirror path/blob/body");
    return value;
  });
}
interface ManifestBinding { path: string; sha256: string }
function bindManifest(input: H1MirrorImportInput, entries: MirrorEntry[]): ManifestBinding | null {
  if (input.manifestPath === undefined) {
    if (input.repository !== LEGACY_REPOSITORY) throw new Error("The additional JSON mirror requires a pinned local manifestPath");
    return null;
  }
  if (typeof input.manifestPath !== "string") throw new Error("Invalid mirror manifestPath");
  const path = inside(input.manifestPath), text = boundedText(path, MAX_MANIFEST), manifest = parseJson(text, "Malformed mirror manifest JSON");
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest) || manifest.schemaVersion !== 1 || manifest.repository !== input.repository ||
    manifest.commit !== input.commit || manifest.treeSha !== input.treeSha || manifest.truncated !== false || !Array.isArray(manifest.files) ||
    !manifest.files.length || manifest.files.length > 100000) throw new Error("Mirror manifest repository/commit/tree/file set binding differs");
  const files = new Map<string, { sha: string; size: number; index: number }>();
  for (const [index, file] of manifest.files.entries()) {
    if (!file || typeof file !== "object" || Array.isArray(file) || file.type !== "blob" || !allowedPath(input.repository, file.path) ||
      typeof file.sha !== "string" || !/^[a-f0-9]{40}$/.test(file.sha) || !Number.isSafeInteger(file.size) || file.size < 0 || file.size > MAX_BATCH ||
      files.has(file.path)) throw new Error("Invalid or duplicate mirror manifest source file");
    files.set(file.path, { sha: file.sha, size: file.size, index });
  }
  for (const entry of entries) {
    const file = files.get(entry.path);
    if (!file || file.sha !== entry.gitBlobSha1 || file.size !== Buffer.byteLength(entry.body) ||
      entry.expectedBytes !== undefined && entry.expectedBytes !== file.size || entry.index !== undefined && entry.index !== file.index) {
      throw new Error("Mirror batch path/blob/size/index is not a member of the pinned manifest");
    }
  }
  return { path, sha256: sha256(text) };
}
function prepare(entry: MirrorEntry, input: H1MirrorImportInput, checkedAt: string, manifest: ManifestBinding | null): PreparedEntry {
  const source = Buffer.from(entry.body);
  if (source.length > MAX_BODY || source.toString("utf8") !== entry.body) throw new Error("Mirror source body exceeds1MiB or cannot preserve exact UTF-8");
  if (entry.expectedBytes !== undefined && source.length !== entry.expectedBytes) throw new Error("Mirror source size differs from pinned tree size");
  const gitHash = createHash("sha1").update(`blob ${source.length}\0`).update(source).digest("hex");
  if (gitHash !== entry.gitBlobSha1) throw new Error("Mirror git blob SHA1 differs from exact source bytes");
  const reportId = h1ReportId(entry.path.match(/\/(?:report_)?([1-9][0-9]{0,19})\.json$/)![1]);
  let payload = parseJson(entry.body.replace(/^\uFEFF/, "").trim(), "Malformed mirror report JSON; no source text is included in errors");
  if ([LEGACY_REPOSITORY, JSON_REPOSITORY].includes(input.repository) && payload?.report && typeof payload.report === "object" && !Array.isArray(payload.report)) payload = payload.report;
  if (!payload || typeof payload !== "object" || Array.isArray(payload) || h1ReportId(payload.id) !== reportId) throw new Error("Mirror payload report ID differs from numeric filename");
  const fetch: H1FetchEvidence = {
    url: `https://hackerone.com/reports/${reportId}.json`, checkedAt, statusCode: null, contentType: "application/json", transport: "operator-file", knownPublicId: false,
    mirror: { repository: input.repository, commit: input.commit, treeSha: input.treeSha, path: entry.path, gitBlobSha1: entry.gitBlobSha1,
      ...(manifest ? { manifestSha256: manifest.sha256 } : {}) },
  };
  const normalized = normalizeH1Report(reportId, { body: entry.body, fetch });
  return { ...entry, reportId, responseSha256: sha256(source), responseBytes: source.length, normalized };
}
function sealedNormalized(previous: H1FetchRecord): H1ReportRecord {
  const storedText = boundedText(previous.paths.normalized, MAX_BODY * 2);
  if (sha256(storedText) !== previous.normalizedSha256) throw new Error("Existing mirror normalized cache failed integrity verification");
  return parseJson(storedText, "Malformed sealed mirror normalized cache") as H1ReportRecord;
}
function reusable(previous: H1FetchRecord | null, entry: PreparedEntry): H1FetchRecord | null {
  if (!previous || previous.transport !== "operator-file" || previous.responseSha256 !== entry.responseSha256 || !previous.rawStored) return null;
  sealedNormalized(previous);
  const { responseSha256: _digest, ...fetch } = entry.normalized.access;
  const sameSource = normalizeH1Report(entry.reportId, { body: entry.body, fetch: { ...fetch, checkedAt: previous.checkedAt } });
  if (sha256(canonical(sameSource)) !== previous.normalizedSha256) return null;
  // Validate the original immutable bytes as well as the metadata seal before reuse.
  if (!previous.paths.raw || sha256(Buffer.from(boundedText(previous.paths.raw, MAX_BODY))) !== entry.responseSha256) throw new Error("Existing mirror source bytes failed integrity verification");
  return previous;
}

/** Import existing pinned mirror bytes as historical local references; no HTTP, model or shared DB writes. */
export function importH1MirrorBatch(input: H1MirrorImportInput): H1MirrorImportResult {
  if (!input || ![LEGACY_REPOSITORY, JSON_REPOSITORY, NEW_JSON_REPOSITORY, ANDY_REPOSITORY, TAMIL_REPOSITORY].includes(input.repository) || typeof input.commit !== "string" || typeof input.treeSha !== "string" ||
    !/^[a-f0-9]{40}$/.test(input.commit) || !/^[a-f0-9]{40}$/.test(input.treeSha)) throw new Error("A pinned approved mirror repository/commit/tree is required");
  if (input.bodyAccess !== undefined && !["metadata-only", "private-reference"].includes(input.bodyAccess)) throw new Error("Unknown mirror body access mode");
  const text = boundedText(input.batchPath, MAX_BATCH), checkedAt = new Date().toISOString(), rawEntries = readEntries(text, input.repository), manifest = bindManifest(input, rawEntries);
  const entries = rawEntries.map(entry => prepare(entry, input, checkedAt, manifest));
  const paths = new Set<string>(), ids = new Set<string>();
  for (const entry of entries) { if (paths.has(entry.path) || ids.has(entry.reportId)) throw new Error("Duplicate mirror path/report ID in one batch"); paths.add(entry.path); ids.add(entry.reportId); }
  const cacheDir = directory(input.cacheDir ?? "research/corpus/hackerone-cache"), store = new H1Store({ directory: cacheDir, bodyAccess: input.bodyAccess ?? "metadata-only" });
  const result: H1MirrorImportResult = {
    schemaVersion: 1, kind: "historical-public-hackerone-mirror-import", repository: input.repository, commit: input.commit, treeSha: input.treeSha, checkedAt, batchSha256: sha256(text),
    manifestPath: manifest?.path ?? null, manifestSha256: manifest?.sha256 ?? null, manifestMembershipVerified: Boolean(manifest),
    entries: entries.length, imported: 0, reused: 0, skipped: 0, stateUpdates: 0, rawBytes: 0, rawBytesReused: 0, availabilityCounts: Object.fromEntries(AVAILABILITY.map(value => [value, 0])) as Record<H1Availability, number>, records: [],
    bodyAccess: input.bodyAccess ?? "metadata-only", artifact: join(cacheDir, "mirror-imports", `${newId("mirror_import")}.json`),
    limitations: ["Source bytes are a historical public GitHub mirror, not a fresh HackerOne HTTP retrieval. checkedAt is local import time; statusCode is null and transport is operator-file.",
      "The importer verifies git blob SHA1, original-byte SHA256 and report-ID/path agreement. When a manifest is supplied, all selected paths/blobs/sizes/indexes are bound to its exact bytes and repository/commit/tree before writes. A local manifest is operator-supplied provenance, not independent network membership attestation.",
      "Only source-confirmed public/disclosed report bodies are retained. Explicit private or unconfirmed source bodies are skipped with hash-only audit. The pre-existing operator batch remains under its owner's lifecycle policy.",
      "Historical mirror imports do not replace any latest anonymous HTTP observation. An explicit private mirror observation invalidates a previous mirror latest record through metadata only; old immutable public bytes are not exported through latest-state reads.",
      "Unknown-license public text stays in a private local reference archive. No shared knowledge DB, model, skill publication, attachment fetching or reproduction is performed.",
      "Successful batch entries are individually immutable and resumable. A process interruption may leave partial imports; repeating identical source bytes reuses their sealed cache records."] };
  for (const entry of entries) {
    const normalized = entry.normalized, safePublic = normalized.publicConfirmed && ["full_description", "summary_only"].includes(normalized.availability) && normalized.sections.length > 0;
    result.availabilityCounts[normalized.availability]++;
    const audit = { reportId: entry.reportId, path: entry.path, gitBlobSha1: entry.gitBlobSha1, responseSha256: entry.responseSha256, responseBytes: entry.responseBytes,
      sourceUrl: `https://github.com/${input.repository}/blob/${input.commit}/${entry.path}`, availability: normalized.availability, action: "skipped" as "imported" | "reused" | "skipped", recordId: null as string | null, rawStored: false, reason: null as string | null };
    const latest = store.latest(entry.reportId);
    if (latest?.transport === "anonymous-http") { result.skipped++; audit.reason = "primary-latest-authoritative"; result.records.push(audit); continue; }
    if (!safePublic) {
      result.skipped++; audit.reason = normalized.availability === "private" ? "explicit-private-source-body-not-copied" : "no-confirmed-public-report-section-to-archive";
      if (normalized.availability === "private" && latest && sealedNormalized(latest).access.mirror) {
        const { responseSha256: _digest, ...fetch } = normalized.access;
        const candidate = normalizeH1Report(entry.reportId, { body: entry.body, fetch: { ...fetch, checkedAt: latest.checkedAt } });
        if (sha256(canonical(candidate)) === latest.normalizedSha256) { audit.recordId = latest.recordId; }
        else { audit.recordId = store.recordFetch({ reportId: entry.reportId, normalized }).recordId; result.stateUpdates++; }
        audit.reason = "explicit-private-source-body-not-copied;mirror-latest-invalidated";
      }
      result.records.push(audit); continue;
    }
    const previous = reusable(latest, entry);
    const record = previous ?? store.recordFetch({ reportId: entry.reportId, normalized, raw: entry.body });
    audit.action = previous ? "reused" : "imported"; audit.recordId = record.recordId; audit.rawStored = record.rawStored;
    if (previous) { result.reused++; result.rawBytesReused += record.responseBytes ?? 0; }
    else { result.imported++; result.rawBytes += record.rawStored ? entry.responseBytes : 0; }
    result.records.push(audit);
  }
  writeExclusive(result.artifact, JSON.stringify(result, null, 2) + "\n"); return result;
}

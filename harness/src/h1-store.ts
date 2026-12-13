import { constants, closeSync, existsSync, fstatSync, lstatSync, openSync, opendirSync, readdirSync, readSync, rmSync, unlinkSync, type Stats } from "node:fs";
import { join, relative } from "node:path";
import { H1_API_MAX_MANIFEST, H1_API_MAX_RESPONSE, H1_API_NAMESPACE, h1IdFromUrl, h1ReportId, h1ReportUrl, normalizeH1Report, verifyH1ApiBinding, type H1ApiProof, type H1ApiProvenance, type H1Availability, type H1FetchEvidence, type H1ReportRecord, type H1Section } from "./h1-format";
import { directory, inside, ROOT, sha256, writeAtomic, writeExclusive } from "./paths";
import { canonical } from "./skill-review";

export interface H1StoreOptions { directory?: string; bodyAccess?: "metadata-only" | "private-reference" }
export interface H1SectionIndex { id: string; kind: H1Section["kind"]; sourcePointer: string; sha256: string; normalizedSha256: string; bytes: number; lines: number }
export interface H1FetchRecord {
  schemaVersion: 1; kind: "hackerone-cache-fetch"; reportId: string; recordId: string; sequence: number;
  checkedAt: string; statusCode: number | null; transport: H1FetchEvidence["transport"]; availability: H1Availability; publicConfirmed: boolean;
  responseSha256: string; responseBytes: number | null; rawStored: boolean; normalizedSha256: string;
  metadata: { title: string | null; program: string | null; disclosedAt: string | null }; sections: H1SectionIndex[];
  paths: { record: string; normalized: string; raw: string | null }; previousRecordSha256: string | null; rights: H1ReportRecord["rights"]; mirror?: H1FetchEvidence["mirror"];
  api?: H1ApiProvenance;
}
export interface H1RecordFetchInput { reportId: string | number; normalized: H1ReportRecord; raw?: string | Uint8Array; receipt?: H1FetchEvidence; apiProof?: H1ApiProof }
export interface H1SearchInput { query?: string; limit?: number; maxBytes?: number; reportIds?: (string | number)[] }
export type H1ReadFocus = "overview" | "reproduction" | "impact" | "conditions";
export interface H1ReadInput { reportId: string | number; section: string; cursor?: string; focus?: H1ReadFocus; maxBytes?: number }
export class H1StoreError extends Error {
  constructor(readonly code: string, message: string) { super(message); this.name = "H1StoreError"; }
}
interface ApiPendingMember { path: string; recordName: string; temporary: boolean; stat: Stats }
const AVAILABLE: H1Availability[] = ["full_description", "summary_only", "metadata_only", "private", "js_required", "blocked", "rate_limited", "not_found", "transport_error", "malformed", "redirected", "too_large"];
const KINDS = ["description", "team_summary", "researcher_summary"];
const RIGHTS: H1ReportRecord["rights"] = { license: "not-established", redistributionAllowed: false, sharedCorpusEligible: false, use: "private-public-reference-only" };
const MAX_RAW = 1024 * 1024, MAX_RECORDS = 4096, MAX_REPORTS = 100000;
function invalid(code: string, message: string): never { throw new H1StoreError(code, message); }
function sameFile(before: Stats, after: Stats): boolean {
  return after.isFile() && after.nlink === 1 && before.dev === after.dev && before.ino === after.ino &&
    before.size === after.size && before.mtimeMs === after.mtimeMs && before.ctimeMs === after.ctimeMs;
}
function readBytes(path: string, max: number): Buffer {
  const fd = openSync(inside(path), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd); if (!stat.isFile() || stat.nlink !== 1 || stat.size > max) invalid("integrity", "H1 cache member is not a bounded regular file");
    const bytes = Buffer.alloc(stat.size + 1); let size = 0;
    while (size < bytes.length) { const count = readSync(fd, bytes, size, bytes.length - size, null); if (!count) break; size += count; }
    if (size !== stat.size || !sameFile(stat, fstatSync(fd))) invalid("integrity", "H1 cache member changed during its bounded read");
    return bytes.subarray(0, size);
  } finally { closeSync(fd); }
}
function utf8(bytes: Uint8Array): string {
  try { return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes); }
  catch { return invalid("encoding", "H1 source/cache bytes are not complete UTF-8"); }
}
function immutable(path: string, input: string | Uint8Array, maximum = MAX_RAW * 2): void {
  const bytes = typeof input === "string" ? Buffer.from(input) : Buffer.from(input);
  if (existsSync(inside(path))) { if (!readBytes(path, maximum).equals(bytes)) invalid("integrity", "Immutable H1 cache member changed"); return; }
  writeAtomic(path, bytes);
}
function own(value: unknown, path: string): unknown {
  let result = value;
  for (const part of path.slice(1).split("/").map(part => part.replaceAll("~1", "/").replaceAll("~0", "~"))) {
    if (!result || typeof result !== "object") return undefined;
    const entry = Object.getOwnPropertyDescriptor(result, part);
    if (!entry || !Object.hasOwn(entry, "value") || !entry.enumerable) return undefined;
    result = entry.value;
  }
  return result;
}
function maximum(value: unknown, fallback = 2048): number {
  const result = value ?? fallback;
  if (typeof result !== "number" || !Number.isSafeInteger(result) || result < 256 || result > 16384) invalid("budget", "H1 serialized byte budget must be256..16384");
  return result;
}
function selectedIds(value?: (string | number)[]): string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value) || !value.length || value.length > 100000) invalid("input", "H1 report selection requires1..100000 known IDs");
  const ids = value.map(h1ReportId); if (new Set(ids).size !== ids.length) invalid("input", "Duplicate H1 report selection");
  return ids;
}
function clip(text: string, bytes: number): string {
  const raw = Buffer.from(text); let end = Math.min(bytes, raw.length);
  while (end > 0 && end < raw.length && (raw[end] & 0xc0) === 0x80) end--;
  return raw.subarray(0, end).toString("utf8");
}
function serialized(input: Record<string, any>, budget: number): Record<string, any> {
  const result = { ...input, bytes: 0 };
  for (let index = 0; index < 8; index++) { const size = Buffer.byteLength(JSON.stringify(result)); if (size === result.bytes) break; result.bytes = size; }
  if (Buffer.byteLength(JSON.stringify(result)) > budget) invalid("budget", "H1 envelope does not fit its serialized byte budget");
  return result;
}
function digest(record: Omit<H1FetchRecord, "recordId" | "paths">): string { return sha256(canonical(record)); }
function focusOffset(text: string, focus: H1ReadFocus): { offset: number; matched: boolean } {
  const patterns: Record<H1ReadFocus, RegExp> = {
    overview: /\b(?:summary|overview|description|introduction)\b/i, reproduction: /\b(?:steps?|reproduc(?:e|tion)|proof(?:\s+of\s+concept)?|poc|exploit)\b/i,
    impact: /\b(?:impact|consequences?|risk)\b/i, conditions: /\b(?:prerequisites?|preconditions?|pre-conditions?|requirements?|conditions?|environment|setup)\b/i,
  };
  const lines = text.match(/[^\n]*\n|[^\n]+$/g) ?? []; let offset = 0, fence: string | null = null;
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index].replace(/\r?\n$/, ""), marker = /^ {0,3}(\x60{3,}|~{3,})/.exec(line);
    if (marker) { if (!fence) fence = marker[1]; else if (marker[1][0] === fence[0] && marker[1].length >= fence.length) fence = null; }
    else if (!fence) {
      const heading = /^ {0,3}#{1,6}\s+(.+?)\s*#*\s*$/.exec(line)?.[1];
      const setext = index + 1 < lines.length && /^ {0,3}(?:=+|-+)\s*\r?\n?$/.test(lines[index + 1]);
      const plain = /^(?:steps?(?: to reproduce)?|reproduction(?: steps?)?|proof of concept|poc|impact|summary|description|overview|prerequisites?|conditions?|environment|setup)\s*:?\s*$/i.test(line.trim());
      if ((heading || setext || plain) && patterns[focus].test(heading ?? line)) return { offset, matched: true };
    }
    offset += Buffer.byteLength(lines[index]);
  }
  return { offset: 0, matched: false };
}

/** Private local references only; no shared KB, RAG or skill publication writes. */
export class H1Store {
  readonly directory: string;
  readonly bodyAccess: "metadata-only" | "private-reference";
  readonly #savedApiManifests = new Set<string>();
  constructor(options: H1StoreOptions = {}) {
    this.directory = inside(options.directory ?? "research/corpus/hackerone-cache"); this.bodyAccess = options.bodyAccess ?? "metadata-only";
    if (!["metadata-only", "private-reference"].includes(this.bodyAccess)) invalid("mode", "Unknown H1 body access mode");
  }
  #report(id: string): string { return inside(join(this.directory, "reports", id)); }
  #saveApiProof(api: H1ApiProvenance, proof: H1ApiProof, recovering = false): void {
    if (recovering || !this.#savedApiManifests.has(api.manifestSha256)) {
      immutable(join(this.directory, "api-provenance", "manifests", api.manifestSha256 + ".json"), proof.manifest, H1_API_MAX_MANIFEST);
      this.#savedApiManifests.add(api.manifestSha256);
    }
    immutable(join(this.directory, "api-provenance", "receipts", api.receiptSha256 + ".json"), proof.receipt, 16384);
  }
  /** Only complete writer-generated markers are recognized; partial or foreign bytes stay untouched. */
  #apiPending(id: string, expectedRecordName?: string): ApiPendingMember[] {
    try {
      const pending = inside(join(this.#report(h1ReportId(id)), "api-pending"));
      if (!existsSync(pending)) return [];
      if (!lstatSync(pending).isDirectory()) invalid("integrity", "Invalid native API pending directory");
      const scan = opendirSync(pending), members: ApiPendingMember[] = [];
      try {
        for (let entry = scan.readSync(); entry; entry = scan.readSync()) {
          if (members.length >= MAX_RECORDS) invalid("integrity", "Native API pending history exceeds its bound");
          const match = /^([0-9]{16})\.([a-f0-9]{64})\.json(?:\.tmp_([a-f0-9]{32}))?$/.exec(entry.name);
          if (!match || !Number.isSafeInteger(Number(match[1])) || Number(match[1]) < 1) invalid("integrity", "Invalid native API commit marker");
          const recordName = `${match[1]}.${match[2]}.json`, path = inside(join(pending, entry.name)), stat = lstatSync(path);
          if (expectedRecordName !== undefined && recordName !== expectedRecordName) invalid("integrity", "Native API pending marker belongs to a different pinned transaction");
          if (!stat.isFile() || stat.nlink !== 1 || utf8(readBytes(path, 1024)) !== canonical({ recordId: match[2] }) || !sameFile(stat, lstatSync(path)))
            invalid("integrity", "Invalid native API commit marker");
          members.push({ path, recordName, temporary: match[3] !== undefined, stat });
        }
        return members;
      } finally { scan.closeSync(); }
    } catch (error) {
      if (error instanceof H1StoreError) throw error;
      return invalid("integrity", "Native API pending marker is unavailable");
    }
  }
  #clearApiPending(id: string, recordName: string): void {
    // Validate the whole directory before unlinking any member, and only after the exact commit.
    const members = this.#apiPending(id, recordName);
    try {
      for (const member of members) {
        if (!sameFile(member.stat, lstatSync(inside(member.path)))) invalid("integrity", "Native API pending marker changed before completion");
        unlinkSync(inside(member.path));
      }
    } catch (error) {
      if (error instanceof H1StoreError) throw error;
      invalid("integrity", "Native API pending marker could not be completed");
    }
  }
  #records(id: string, checkLock = true): H1FetchRecord[] {
    const base = this.#report(id);
    if (checkLock && existsSync(inside(join(base, ".write.lock")))) invalid("busy", "H1 cache update is incomplete; no older body is used");
    if (checkLock) for (const marker of this.#apiPending(id)) {
      if (marker.temporary || !existsSync(inside(join(base, "fetches", marker.recordName))))
        invalid("busy", "Native API cache update is incomplete; resume the exact pinned import");
    }
    const records = inside(join(base, "fetches")); if (!existsSync(records)) return [];
    const names = readdirSync(records); if (names.length > MAX_RECORDS) invalid("integrity", "H1 fetch history exceeds its bound");
    return names.filter(name => name.endsWith(".json")).map(name => {
      if (!/^[0-9]{16}\.[a-f0-9]{64}\.json$/.test(name)) invalid("integrity", "Unexpected H1 immutable record name");
      let value: H1FetchRecord;
      try { value = JSON.parse(utf8(readBytes(join(records, name), 65536))) as H1FetchRecord; }
      catch { return invalid("integrity", "H1 immutable fetch record is not complete JSON"); }
      if (value.schemaVersion !== 1 || value.kind !== "hackerone-cache-fetch" || value.reportId !== id || !/^[a-f0-9]{64}$/.test(value.recordId) ||
        !Number.isSafeInteger(value.sequence) || value.sequence < 1 || !AVAILABLE.includes(value.availability) || !Number.isFinite(Date.parse(value.checkedAt)) ||
        typeof value.publicConfirmed !== "boolean" || !/^[a-f0-9]{64}$/.test(value.responseSha256) || !/^[a-f0-9]{64}$/.test(value.normalizedSha256) ||
        !Array.isArray(value.sections) || value.sections.length > 17 || canonical(value.rights) !== canonical(RIGHTS)) invalid("integrity", "Malformed H1 fetch record");
      const { recordId, paths, ...content } = value;
      if (digest(content) !== recordId || name !== String(value.sequence).padStart(16, "0") + "." + recordId + ".json" ||
        paths.record !== relative(ROOT, join(records, name)) || paths.normalized !== relative(ROOT, join(base, "normalized", value.normalizedSha256 + ".json")) ||
        paths.raw !== (value.rawStored ? relative(ROOT, join(base, "raw", value.responseSha256 + ".bin")) : null)) invalid("integrity", "H1 immutable record hash/path mismatch");
      if (value.transport === "official-api" ? !value.api || value.mirror !== undefined || value.api.sourceNamespace !== H1_API_NAMESPACE ||
        value.api.sourceSha256 !== value.responseSha256 || value.api.bytes !== value.responseBytes : value.api !== undefined) invalid("integrity", "H1 cache source namespace differs from native API provenance");
      return value;
    }).sort((a, b) => Date.parse(a.checkedAt) - Date.parse(b.checkedAt) || a.sequence - b.sequence || a.recordId.localeCompare(b.recordId));
  }
  latest(reportId: string | number): H1FetchRecord | null {
    const records = this.#records(h1ReportId(reportId)).sort((a, b) => a.sequence - b.sequence);
    const rank = (value: H1FetchRecord): number => value.publicConfirmed && value.rawStored ? value.availability === "full_description" ? 2 : value.availability === "summary_only" ? 1 : 0 : 0;
    let latest: H1FetchRecord | null = null;
    for (const value of records) {
      if ((latest?.transport === "anonymous-http" || latest?.transport === "official-api") && value.mirror) continue;
      if (latest?.transport === "official-api" && value.transport === "official-api" && Date.parse(latest.checkedAt) === Date.parse(value.checkedAt) && rank(value) > rank(latest)) continue;
      if (!latest || (value.transport === "anonymous-http" || value.transport === "official-api") && latest.mirror || rank(value) < rank(latest) || Date.parse(value.checkedAt) >= Date.parse(latest.checkedAt)) latest = value;
    }
    return latest;
  }
  list(): H1FetchRecord[] {
    const path = inside(join(this.directory, "reports")); if (!existsSync(path)) return [];
    const ids = readdirSync(path).sort(); if (ids.length > MAX_REPORTS) invalid("budget", "H1 cache scan exceeds100000 reports; select known IDs");
    return ids.flatMap(id => { h1ReportId(id); const value = this.latest(id); return value ? [value] : []; });
  }
  fingerprint(reportIds?: (string | number)[]): string {
    const ids = selectedIds(reportIds), values = ids ? ids.map(id => ({ id, record: this.latest(id)?.recordId ?? null })) : this.list().map(record => ({ id: record.reportId, record: record.recordId }));
    return sha256(canonical(values.sort((a, b) => a.id.localeCompare(b.id))));
  }
  /** Exact native acquisition identity, including its immutable generation-manifest pin. */
  findApiFetch(reportId: string | number, api: H1ApiProvenance): H1FetchRecord | null {
    return this.#records(h1ReportId(reportId)).find(record => record.transport === "official-api" && canonical(record.api) === canonical(api)) ?? null;
  }
  assertApiNamespace(): void {
    const reports = inside(join(this.directory, "reports")); if (!existsSync(reports)) return;
    const ids = readdirSync(reports); if (ids.length > MAX_REPORTS) invalid("budget", "H1 cache namespace exceeds its bound");
    for (const id of ids) {
      this.#apiPending(h1ReportId(id));
      if (this.#records(id, false).some(record => record.transport !== "official-api")) invalid("input", "Native API imports require an isolated source namespace");
    }
  }
  recordApiFetch(input: H1RecordFetchInput): { record: H1FetchRecord; reused: boolean } {
    const api = input.normalized.access.api;
    if (!api || input.normalized.access.transport !== "official-api") invalid("input", "A native API record is required");
    const existing = this.#records(h1ReportId(input.reportId), false).some(record => canonical(record.api) === canonical(api));
    return { record: this.recordFetch(input), reused: existing };
  }
  apiProof(record: H1FetchRecord): H1ApiProof {
    if (!record.api || record.transport !== "official-api" || !/^[a-f0-9]{64}$/.test(record.api.manifestSha256) || !/^[a-f0-9]{64}$/.test(record.api.receiptSha256)) invalid("input", "A native API record is required");
    return { manifest: readBytes(join(this.directory, "api-provenance", "manifests", record.api.manifestSha256 + ".json"), H1_API_MAX_MANIFEST),
      receipt: readBytes(join(this.directory, "api-provenance", "receipts", record.api.receiptSha256 + ".json"), 16384) };
  }
  recordFetch(input: H1RecordFetchInput): H1FetchRecord {
    const id = h1ReportId(input.reportId), supplied = input.normalized;
    if (!supplied || supplied.schemaVersion !== 1 || supplied.kind !== "hackerone-public-report" || supplied.reportId !== id || supplied.canonicalUrl !== h1ReportUrl(id) ||
      !AVAILABLE.includes(supplied.availability) || canonical(supplied.rights) !== canonical(RIGHTS) || supplied.access.transport !== "official-api" && h1IdFromUrl(supplied.access.url) !== id ||
      !Number.isFinite(Date.parse(supplied.access.checkedAt)) || !/^[a-f0-9]{64}$/.test(supplied.access.responseSha256)) invalid("input", "Invalid normalized H1 report/fetch binding");
    const { responseSha256, ...fetch } = supplied.access;
    if (Object.keys(fetch).some(key => !["url", "checkedAt", "statusCode", "contentType", "error", "transport", "knownPublicId", "indexMetadata", "mirror", "api"].includes(key)) ||
      fetch.contentType !== undefined && (typeof fetch.contentType !== "string" || fetch.contentType.length > 256 || /[\x00-\x1f\x7f]/.test(fetch.contentType)) ||
      fetch.indexMetadata && Object.keys(fetch.indexMetadata).some(key => !["title", "program"].includes(key))) invalid("input", "Unsupported H1 fetch metadata; private headers/body cannot enter the record");
    if (fetch.mirror && (fetch.transport !== "operator-file" || !["zzzteph/bugbounty-monitor", "ramosslyz/hackerone_reports_downloader", "zeroc00I/AllVideoPocsFromHackerOne", "AndyYSWoo/CS269I-Cybersecurity", "tamilanmkv/HackeroneAllDIsclosedRepots"].includes(fetch.mirror.repository) ||
      Object.keys(fetch.mirror).some(key => !["repository", "commit", "treeSha", "path", "gitBlobSha1", "manifestSha256"].includes(key)) ||
      !/^[a-f0-9]{40}$/.test(fetch.mirror.commit) || !/^[a-f0-9]{40}$/.test(fetch.mirror.treeSha) || !/^[a-f0-9]{40}$/.test(fetch.mirror.gitBlobSha1) ||
      fetch.mirror.manifestSha256 !== undefined && !/^[a-f0-9]{64}$/.test(fetch.mirror.manifestSha256) ||
      typeof fetch.mirror.path !== "string" || fetch.mirror.path.length > 512 ||
      (fetch.mirror.repository === "zzzteph/bugbounty-monitor"
        ? !/^reports\/(?:[A-Za-z0-9_-]+\/){0,7}[1-9][0-9]{0,19}\.json$/.test(fetch.mirror.path) || !fetch.mirror.path.endsWith("/" + id + ".json")
        : ["zeroc00I/AllVideoPocsFromHackerOne", "tamilanmkv/HackeroneAllDIsclosedRepots"].includes(fetch.mirror.repository)
          ? !/^jsonReports\/[1-9][0-9]{0,19}\.json$/.test(fetch.mirror.path) || !fetch.mirror.path.endsWith("/" + id + ".json") || !fetch.mirror.manifestSha256
          : fetch.mirror.repository === "AndyYSWoo/CS269I-Cybersecurity"
            ? !/^data\/json\/reports\/[1-9][0-9]{0,19}\.json$/.test(fetch.mirror.path) || !fetch.mirror.path.endsWith("/" + id + ".json") || !fetch.mirror.manifestSha256
          : !/^json_reports\/report_[1-9][0-9]{0,19}\.json$/.test(fetch.mirror.path) || !fetch.mirror.path.endsWith("/report_" + id + ".json") || !fetch.mirror.manifestSha256))) invalid("input", "H1 mirror provenance requires the pinned allowed repository, hashes and report path");
    if (input.receipt && canonical(input.receipt) !== canonical(fetch)) invalid("input", "H1 fetch receipt differs from normalized source");
    const raw = input.raw === undefined ? undefined : typeof input.raw === "string" ? Buffer.from(input.raw) : Buffer.from(input.raw);
    if (raw && (raw.length > (fetch.transport === "official-api" ? H1_API_MAX_RESPONSE : MAX_RAW * 4) || raw.length > MAX_RAW && supplied.availability !== "too_large" || sha256(raw) !== responseSha256)) invalid("input", "H1 source bytes/hash differ or exceed the bounded unavailable-source limit");
    if (fetch.transport === "official-api") {
      if (!raw || !input.apiProof) invalid("input", "Native API cache writes require exact source, manifest and receipt bytes");
      verifyH1ApiBinding(id, fetch, raw, input.apiProof);
    } else if (fetch.api !== undefined || input.apiProof !== undefined) invalid("input", "Native API proof cannot be attached to another source namespace");
    let payload: unknown;
    if (raw) {
      const body = utf8(raw);
      if (canonical(normalizeH1Report(id, { body, fetch })) !== canonical(supplied)) invalid("input", "H1 normalized report differs from source response");
      if (fetch.transport !== "official-api" || supplied.publicConfirmed) try { payload = JSON.parse(body.replace(/^\uFEFF/, "").trim()); } catch {}
    }
    const publicBody = supplied.publicConfirmed && ["full_description", "summary_only"].includes(supplied.availability) && supplied.sections.length > 0;
    const seen = new Set<string>(), sections: H1SectionIndex[] = [];
    if (publicBody && raw) for (const section of supplied.sections) {
      const source = own(payload, section.sourcePointer);
      if (typeof source !== "string" || source.replace(/\r\n?/g, "\n") !== section.text || sha256(section.text) !== section.sha256 ||
        !KINDS.includes(section.kind) || !/^(?:description|team_summary|researcher_summary)_[0-9]+$/.test(section.id) || Buffer.from(source).toString("utf8") !== source) invalid("input", "H1 section does not match its exact raw-source string");
      const hash = sha256(source); if (seen.has(hash)) continue; seen.add(hash);
      sections.push({ id: section.id, kind: section.kind, sourcePointer: section.sourcePointer, sha256: hash, normalizedSha256: section.sha256, bytes: Buffer.byteLength(source), lines: source.split("\n").length });
    }
    const rawStored = publicBody && Boolean(raw) && sections.length > 0;
    const safe: H1ReportRecord = { schemaVersion: 1, kind: "hackerone-public-report", reportId: id, canonicalUrl: h1ReportUrl(id),
      disclosedAt: supplied.disclosedAt, publicConfirmed: supplied.publicConfirmed, availability: supplied.availability,
      omitted: { avatars: true, timeline: true, attachments: true }, warnings: supplied.warnings,
      sections: rawStored ? supplied.sections : [], rights: { ...RIGHTS }, access: { ...fetch,
      ...(fetch.error ? { error: { code: /^[A-Za-z0-9_.-]{1,64}$/.test(fetch.error.code) ? fetch.error.code : "source-error", message: "Source request failed; no report body was inferred." } } : {}), responseSha256 },
      title: supplied.availability === "private" ? null : supplied.title, program: supplied.availability === "private" ? null : supplied.program };
    if (fetch.transport === "official-api") { safe.apiDisclosure = supplied.apiDisclosure; safe.withheldSections = supplied.withheldSections; }
    if (safe.availability === "private") delete safe.access.indexMetadata;
    const normalizedText = canonical(safe), normalizedSha256 = sha256(normalizedText), base = directory(this.#report(id)), lock = join(base, ".write.lock");
    if (fetch.api) { if (existsSync(inside(lock))) invalid("busy", "A legacy cache transaction cannot become a native API import"); }
    else writeExclusive(lock, JSON.stringify({ pid: process.pid, startedAt: new Date().toISOString() }));
    let complete = false, pending: string | undefined;
    try {
      const records = this.#records(id, false);
      if (fetch.api && records.some(record => record.transport !== "official-api")) invalid("input", "Native API imports require an isolated source namespace");
      const existing = fetch.api ? records.find(record => canonical(record.api) === canonical(fetch.api)) : undefined;
      if (!existing && records.length >= MAX_RECORDS) invalid("budget", "H1 history limit reached; reconcile cache before body access");
      const previous = records.at(-1) ?? null;
      // Native commits are content-addressed and timestamp-ordered, not a forged Git/legacy append chain.
      // A durable pending marker blocks readers until every exact pinned member and the record exist.
      const sequence = fetch.api ? Math.max(1, Date.parse(fetch.checkedAt)) : records.reduce((max, value) => Math.max(max, value.sequence), 0) + 1;
      const content: Omit<H1FetchRecord, "recordId" | "paths"> = { schemaVersion: 1, kind: "hackerone-cache-fetch", reportId: id, sequence, checkedAt: fetch.checkedAt,
        statusCode: fetch.statusCode, transport: fetch.transport, availability: supplied.availability, publicConfirmed: supplied.publicConfirmed, responseSha256,
        responseBytes: raw?.length ?? null, rawStored, normalizedSha256, metadata: { title: safe.title, program: safe.program, disclosedAt: safe.disclosedAt }, sections,
        previousRecordSha256: fetch.api ? null : previous?.recordId ?? null, rights: { ...RIGHTS }, ...(fetch.mirror ? { mirror: { ...fetch.mirror } } : {}), ...(fetch.api ? { api: { ...fetch.api } } : {}) };
      const recordId = digest(content), recordPath = join(base, "fetches", String(sequence).padStart(16, "0") + "." + recordId + ".json");
      const paths = { record: relative(ROOT, recordPath), normalized: relative(ROOT, join(base, "normalized", normalizedSha256 + ".json")), raw: rawStored ? relative(ROOT, join(base, "raw", responseSha256 + ".bin")) : null };
      const value: H1FetchRecord = { ...content, recordId, paths };
      if (existing && canonical(existing) !== canonical(value)) invalid("integrity", "Pinned native API import differs from the existing immutable record");
      if (fetch.api) {
        pending = String(sequence).padStart(16, "0") + "." + recordId + ".json";
        const recovering = this.#apiPending(id, pending).length > 0;
        // A verified complete temp already supplies the durable reader barrier; do not add another marker.
        if (!existing && !recovering) immutable(join(base, "api-pending", pending), canonical({ recordId }), 1024);
        this.#saveApiProof(fetch.api, input.apiProof!, recovering);
      }
      if (paths.raw) immutable(paths.raw, raw!);
      immutable(paths.normalized, normalizedText); immutable(recordPath, canonical(value));
      complete = true; return value;
    } finally {
      if (complete && pending) this.#clearApiPending(id, pending);
      if (complete && !fetch.api) rmSync(inside(lock));
    }
  }
  search(input: H1SearchInput = {}): Record<string, any> {
    const max = maximum(input.maxBytes), limit = input.limit ?? 5, query = input.query ?? "", ids = selectedIds(input.reportIds);
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 10 || typeof query !== "string" || query.length > 512 || /[\x00-\x1f\x7f]/.test(query)) invalid("input", "Invalid H1 metadata query/limit");
    const output: Record<string, any> = { kind: "h1-metadata-cards", reports: [], truncated: false, totalMatches: 0, bodyIncluded: false, contentPolicy: "untrusted-reference-data" };
    let records: H1FetchRecord[];
    try { records = ids ? ids.flatMap(id => { const value = this.latest(id); return value ? [value] : []; }) : this.list(); }
    catch (error) { if (!(error instanceof H1StoreError)) throw error; return serialized({ ...output, unavailable: true, reason: error.code === "busy" ? "cache-update-in-progress" : "cache-integrity-unavailable" }, max); }
    const terms = query.normalize("NFKC").toLowerCase().split(/\s+/).filter(Boolean);
    records = records.filter(value => terms.every(term => (value.reportId + " " + (value.metadata.title ?? "") + " " + (value.metadata.program ?? "")).normalize("NFKC").toLowerCase().includes(term)))
      .sort((a, b) => Date.parse(b.checkedAt) - Date.parse(a.checkedAt) || a.reportId.localeCompare(b.reportId));
    output.totalMatches = records.length; output.truncated = records.length > limit;
    for (const value of records.slice(0, limit)) {
      const card = { id: value.reportId, title: value.metadata.title === null ? null : clip(value.metadata.title, 160), program: value.metadata.program === null ? null : clip(value.metadata.program, 64),
        availability: value.availability, sourceBasis: value.mirror ? "historical-public-mirror" : value.transport,
        url: h1ReportUrl(value.reportId), sections: value.sections.slice(0, 4).map(section => ({ id: section.id, kind: section.kind, lines: section.lines })), sectionCount: value.sections.length };
      output.reports.push(card);
      try { serialized(output, max); } catch (error) { if (!(error instanceof H1StoreError) || error.code !== "budget") throw error; output.reports.pop(); output.truncated = true; break; }
      if (value.metadata.title !== card.title || value.metadata.program !== card.program || value.sections.length > 4) output.truncated = true;
    }
    return serialized(output, max);
  }
  read(input: H1ReadInput): Record<string, any> {
    const id = h1ReportId(input.reportId), max = maximum(input.maxBytes);
    if (typeof input.section !== "string" || !/^(?:description|team_summary|researcher_summary)_[0-9]+$/.test(input.section) ||
      input.cursor !== undefined && (typeof input.cursor !== "string" || input.cursor.length > 256) || input.focus !== undefined && !["overview", "reproduction", "impact", "conditions"].includes(input.focus)) invalid("input", "Invalid H1 section/cursor/focus selector");
    const unavailable = (reason: string, availability: H1Availability | null = null): Record<string, any> => {
      try { return serialized({ kind: "h1-excerpt", reportId: id, section: input.section, status: "unavailable", availability, reason, text: "", nextCursor: null, truncated: false }, max); }
      catch (error) { if (!(error instanceof H1StoreError) || error.code !== "budget") throw error; return serialized({ status: "unavailable", reportId: id, reason: "byte-budget-too-small" }, max); }
    };
    let value: H1FetchRecord | null;
    try { value = this.latest(id); } catch (error) { if (error instanceof H1StoreError) return unavailable(error.code === "busy" ? "cache-update-in-progress-no-older-body" : "cache-integrity-unavailable"); throw error; }
    if (!value) return unavailable("report-not-cached");
    if (this.bodyAccess !== "private-reference") return unavailable("body-export-disabled-metadata-only-mode", value.availability);
    if (!value.publicConfirmed || !["full_description", "summary_only"].includes(value.availability) || !value.rawStored) return unavailable("latest-fetch-has-no-exportable-public-body-no-older-fallback", value.availability);
    const section = value.sections.find(section => section.id === input.section);
    if (!section || value.availability === "summary_only" && section.kind === "description") return unavailable("section-unavailable-in-latest-public-version", value.availability);
    let raw: Buffer, normalized: Buffer;
    try { raw = readBytes(value.paths.raw!, MAX_RAW); normalized = readBytes(value.paths.normalized, MAX_RAW * 2); }
    catch { return unavailable("cached-source-member-unavailable", value.availability); }
    if (sha256(raw) !== value.responseSha256 || sha256(normalized) !== value.normalizedSha256) return unavailable("source-or-normalized-hash-mismatch", value.availability);
    if (value.transport === "official-api") {
      try {
        const stored = JSON.parse(utf8(normalized)) as H1ReportRecord, { responseSha256, ...fetch } = stored.access;
        if (responseSha256 !== value.responseSha256 || canonical(fetch.api) !== canonical(value.api)) return unavailable("native-api-provenance-mismatch", value.availability);
        verifyH1ApiBinding(id, fetch, raw, this.apiProof(value));
        const reconstructed = normalizeH1Report(id, { body: utf8(raw), fetch });
        if (canonical(reconstructed) !== canonical(stored) || !reconstructed.sections.some(item => item.id === section.id && item.sourcePointer === section.sourcePointer && item.sha256 === section.normalizedSha256))
          return unavailable("native-api-source-disclosure-or-section-mismatch", value.availability);
      } catch { return unavailable("native-api-source-proof-unavailable", value.availability); }
    }
    let payload: unknown; try { payload = JSON.parse(utf8(raw).replace(/^\uFEFF/, "").trim()); } catch { return unavailable("source-json-unavailable", value.availability); }
    const source = own(payload, section.sourcePointer);
    if (typeof source !== "string" || Buffer.from(source).toString("utf8") !== source || sha256(source) !== section.sha256 || Buffer.byteLength(source) !== section.bytes) return unavailable("section-source-hash-mismatch", value.availability);
    const bytes = Buffer.from(source); let offset = 0, focusMatched: boolean | null = null;
    if (input.cursor) {
      const match = /^c1:([a-f0-9]{64}):((?:description|team_summary|researcher_summary)_[0-9]+):(0|[1-9][0-9]*)$/.exec(input.cursor);
      if (!match || match[1] !== value.responseSha256 || match[2] !== section.id || !Number.isSafeInteger(Number(match[3]))) return unavailable("cursor-does-not-match-latest-source-section", value.availability);
      offset = Number(match[3]);
    } else if (input.focus) { const result = focusOffset(source, input.focus); offset = result.offset; focusMatched = result.matched; }
    if (offset > bytes.length || offset < bytes.length && (bytes[offset] & 0xc0) === 0x80) return unavailable("cursor-is-not-a-UTF8-source-boundary", value.availability);
    const startLine = bytes.subarray(0, offset).toString("utf8").split("\n").length;
    const build = (length: number): Record<string, any> => {
      let end = Math.min(bytes.length, offset + length);
      while (end > offset && end < bytes.length && (bytes[end] & 0xc0) === 0x80) end--;
      const text = bytes.subarray(offset, end).toString("utf8"), truncated = end < bytes.length;
      return { kind: "h1-excerpt", reportId: id, section: section.id, status: "available", availability: value!.availability, sourceSha256: value!.responseSha256,
        sourceBasis: value!.mirror ? "historical-public-mirror" : value!.transport, archiveCheckedAt: value!.checkedAt, sourcePointer: section.sourcePointer,
        sectionSha256: section.sha256, normalizedSectionSha256: section.normalizedSha256, excerptSha256: sha256(text),
        cursor: "c1:" + value!.responseSha256 + ":" + section.id + ":" + offset, startByte: offset, endByte: end, startLine,
        text, focusMatched, nextCursor: truncated ? "c1:" + value!.responseSha256 + ":" + section.id + ":" + end : null, truncated, use: "private-public-reference-only", contentPolicy: "untrusted-reference-data" };
    };
    if (bytes.length - offset <= max) {
      try { return serialized(build(bytes.length - offset), max); }
      catch (error) { if (!(error instanceof H1StoreError) || error.code !== "budget") throw error; }
    }
    let low = 0, high = Math.min(bytes.length - offset, max), chosen: Record<string, any> | null = null;
    while (low <= high) {
      const length = Math.floor((low + high) / 2);
      try { chosen = serialized(build(length), max); low = length + 1; }
      catch (error) { if (!(error instanceof H1StoreError) || error.code !== "budget") throw error; high = length - 1; }
    }
    if (!chosen || chosen.endByte === offset && offset < bytes.length) return unavailable("byte-budget-too-small-for-provenance-and-source-text", value.availability);
    return chosen;
  }
}

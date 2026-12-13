import { createHash } from "node:crypto";
import { constants, closeSync, fstatSync, openSync, readSync } from "node:fs";
import { join, relative } from "node:path";
import { inside, sha256 } from "./paths";
import { canonical } from "./skill-review";
import { H1_API_MAX_MANIFEST, h1ApiFetchEvidence, normalizeH1Report, parseH1ApiManifest, parseH1ApiReceipt, verifyH1ApiBinding } from "./h1-format";

const MAX_SOURCE = 1024 * 1024;
const RIGHTS = { license: "not-established", redistributionAllowed: false, sharedCorpusEligible: false, use: "private-public-reference-only" };
const TRANSPORTS: Readonly<Record<string, true>> = { "operator-file": true, "anonymous-http": true, "recorded-web": true, "synthetic-test": true, "official-api": true };
const JSON_BASES: Readonly<Record<string, true>> = { "historical-public-mirror": true, ...TRANSPORTS };
export interface H1ReferenceEvidenceInput { dir: string; receipt: Record<string, unknown>; recorded: ReadonlyMap<string, string> }
export class H1ReferenceEvidenceError extends Error {
  constructor() { super("Portable HackerOne reference evidence does not match its recorded source"); this.name = "H1ReferenceEvidenceError"; }
}
function fail(): never { throw new H1ReferenceEvidenceError(); }
function object(value: unknown): value is Record<string, any> { return Boolean(value && typeof value === "object" && !Array.isArray(value)); }
function id(value: unknown): string {
  if (typeof value !== "string" || !/^[1-9][0-9]{0,19}$/.test(value)) fail(); return value;
}
function hash(value: unknown): string { if (typeof value !== "string" || !/^[a-f0-9]{64}$/.test(value)) fail(); return value; }
function sourceId(value: unknown): string {
  if (typeof value === "number" && Number.isSafeInteger(value) && value > 0) return id(String(value)); return id(value);
}
function readMember(input: H1ReferenceEvidenceInput, key: string, maximum: number): Buffer {
  const expected = input.recorded.get(key); hash(expected);
  const dir = inside(input.dir), path = inside(join(dir, key)); if (relative(dir, path) !== key) fail();
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = fstatSync(fd); if (!stat.isFile() || stat.size > maximum) fail();
    const bytes = Buffer.alloc(stat.size + 1); let size = 0;
    while (size < bytes.length) { const count = readSync(fd, bytes, size, bytes.length - size, null); if (!count) break; size += count; }
    if (size !== stat.size) fail(); const result = Buffer.from(bytes.subarray(0, size)); if (sha256(result) !== expected) fail(); return result;
  } finally { closeSync(fd); }
}
function utf8(bytes: Uint8Array): string { return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes); }
function parseSource(text: string): any {
  const value = JSON.parse(text.replace(/^\uFEFF/, "")), pending = [{ value, depth: 0 }]; let nodes = 0;
  while (pending.length) { const item = pending.pop()!; if (++nodes > 50000 || item.depth > 32) fail(); if (item.value && typeof item.value === "object") for (const child of Object.values(item.value)) pending.push({ value: child, depth: item.depth + 1 }); }
  return value;
}
function canonicalReportUrl(value: unknown, reportId: string): void {
  if (typeof value !== "string") fail(); const url = new URL(value);
  if (url.origin !== "https://hackerone.com" || url.username || url.password || url.search || url.hash || !new RegExp(`^/reports/${reportId}(?:\\.json)?$`).test(url.pathname)) fail();
}
function checkMirror(value: unknown, reportId: string, extension: string): void {
  if (value === null || value === undefined) { if (extension !== "json") fail(); return; }
  if (!object(value) || typeof value.commit !== "string" || !/^[a-f0-9]{40}$/.test(value.commit) || typeof value.treeSha !== "string" || !/^[a-f0-9]{40}$/.test(value.treeSha) || typeof value.path !== "string" || value.path.length > 512) fail();
  const repositories = extension === "md" ? ["ajaysenr/HackerOne-Disclosed-Reports"] : extension === "txt" ? ["aldaor/HackerOneReports"] : ["zzzteph/bugbounty-monitor", "ramosslyz/hackerone_reports_downloader", "zeroc00I/AllVideoPocsFromHackerOne", "AndyYSWoo/CS269I-Cybersecurity", "tamilanmkv/HackeroneAllDIsclosedRepots"];
  if (!repositories.includes(value.repository)) fail();
  const strict = ["zeroc00I/AllVideoPocsFromHackerOne", "AndyYSWoo/CS269I-Cybersecurity", "tamilanmkv/HackeroneAllDIsclosedRepots"].includes(value.repository);
  const validPath = extension === "md" ? value.path === `reports/${reportId}.md` : extension === "txt" ? new RegExp(`^(?:[A-Za-z0-9_-]+/){0,7}${reportId}\\.txt$`).test(value.path) : value.repository === "ramosslyz/hackerone_reports_downloader" ? value.path === `json_reports/report_${reportId}.json` : value.repository === "AndyYSWoo/CS269I-Cybersecurity" ? value.path === `data/json/reports/${reportId}.json` : strict ? value.path === `jsonReports/${reportId}.json` : new RegExp(`^reports/(?:[A-Za-z0-9_-]+/){0,7}${reportId}\\.json$`).test(value.path);
  if (!validPath) fail(); if (value.manifestSha256 !== undefined || strict) hash(value.manifestSha256);
}
function jsonSection(raw: string, result: Record<string, any>, metadata: Record<string, any>): string {
  const strictMirror = ["zeroc00I/AllVideoPocsFromHackerOne", "AndyYSWoo/CS269I-Cybersecurity", "tamilanmkv/HackeroneAllDIsclosedRepots"].includes(metadata.mirror?.repository);
  let payload = parseSource(raw), prefix = "";
  if (!object(payload)) fail(); if (!strictMirror && object(payload.report)) { payload = payload.report; prefix = "/report"; }
  if (sourceId(payload.id) !== result.reportId || payload.public === false || payload.publicly_disclosed === false || metadata.publicConfirmed !== true || typeof metadata.knownPublicIndex !== "boolean") fail();
  const explicit = payload.public === true || payload.publicly_disclosed === true, disclosed = payload.disclosed_at ?? payload.disclosedAt;
  const date = typeof disclosed === "string" && disclosed.length <= 64 && Number.isFinite(Date.parse(disclosed));
  const indexedAnonymous = metadata.knownPublicIndex && metadata.collectionTransport === "anonymous-http";
  if (strictMirror && payload.public !== true) fail();
  if (!explicit && (metadata.mirror?.repository === "ramosslyz/hackerone_reports_downloader" || !date && !indexedAnonymous)) fail();
  const rows: { section: string; pointer: string; text: string }[] = [], seen = new Set<string>();
  const add = (kind: string, value: unknown, pointer: string): void => {
    if (typeof value !== "string" || !value.trim()) return;
    if (Buffer.from(value).toString("utf8") !== value) fail(); const normalizedHash = sha256(value.replace(/\r\n?/g, "\n")); if (seen.has(normalizedHash)) return; seen.add(normalizedHash);
    rows.push({ section: `${kind}_${rows.length}`, pointer, text: value });
  };
  const snake = typeof payload.vulnerability_information === "string";
  add("description", snake ? payload.vulnerability_information : payload.vulnerabilityInformation, prefix + (snake ? "/vulnerability_information" : "/vulnerabilityInformation"));
  if (Array.isArray(payload.summaries)) for (const [index, summary] of payload.summaries.slice(0, 16).entries()) add(summary?.category === "team" ? "team_summary" : "researcher_summary", summary?.content, `${prefix}/summaries/${index}/content`);
  const selected = rows.find(row => row.section === result.section && row.pointer === result.sourcePointer);
  if (!selected || result.availability !== (rows.some(row => row.section.startsWith("description_")) ? "full_description" : "summary_only")) fail();
  if (result.normalizedSectionSha256 !== undefined && hash(result.normalizedSectionSha256) !== sha256(selected.text.replace(/\r\n?/g, "\n"))) fail();
  return selected.text;
}
function nativeApiSection(input: H1ReferenceEvidenceInput, raw: string, result: Record<string, unknown>, metadata: Record<string, unknown>): string {
  const fields = ["reportId", "sourceSha256", "sourceBasis", "mirror", "gitBlobSha1", "sourceField", "publicConfirmed", "knownPublicIndex", "collectionTransport", "archiveCheckedAt", "rights", "representation", "apiFetch"];
  if (Object.keys(metadata).length !== fields.length || Object.keys(metadata).some(key => !fields.includes(key)) ||
    metadata.mirror !== null || metadata.gitBlobSha1 !== null || result.mirror !== undefined || result.gitBlobSha1 !== undefined ||
    metadata.publicConfirmed !== true || metadata.knownPublicIndex !== false || !object(metadata.apiFetch) || !object(metadata.apiFetch.api)) fail();
  const api = metadata.apiFetch.api, manifestHash = hash(api.manifestSha256), receiptHash = hash(api.receiptSha256);
  if (typeof api.receiptIndex !== "number" || !Number.isSafeInteger(api.receiptIndex) || api.receiptIndex < 0) fail();
  const manifestBytes = readMember(input, `evidence/h1-api/manifests/${manifestHash}.json`, H1_API_MAX_MANIFEST);
  const manifest = parseH1ApiManifest(manifestBytes, manifestHash), entry = manifest.receipts[api.receiptIndex];
  if (!entry || entry.receiptSha256 !== receiptHash) fail();
  const receiptBytes = readMember(input, `evidence/h1-api/receipts/${receiptHash}.json`, 16384), receipt = parseH1ApiReceipt(receiptBytes, entry);
  const fetch = h1ApiFetchEvidence(manifest, manifestHash, receipt, api.receiptIndex), reportId = id(result.reportId);
  if (canonical(fetch) !== canonical(metadata.apiFetch) || fetch.checkedAt !== metadata.archiveCheckedAt) fail();
  verifyH1ApiBinding(reportId, fetch, raw, { manifest: manifestBytes, receipt: receiptBytes });
  const normalized = normalizeH1Report(reportId, { body: raw, fetch });
  if (!normalized.publicConfirmed || normalized.availability !== result.availability) fail();
  const section = normalized.sections.find(section => section.id === result.section && section.sourcePointer === result.sourcePointer);
  if (!section || hash(result.normalizedSectionSha256) !== section.sha256) fail();
  let source: unknown = parseSource(raw);
  for (const part of section.sourcePointer.slice(1).split("/")) {
    if (!source || typeof source !== "object" || !Object.hasOwn(source, part)) fail();
    const descriptor = Object.getOwnPropertyDescriptor(source, part);
    if (!descriptor || !Object.hasOwn(descriptor, "value")) fail();
    source = descriptor.value;
  }
  if (typeof source !== "string" || Buffer.from(source).toString("utf8") !== source || source.replace(/\r\n?/g, "\n") !== section.text) fail();
  return source;
}
function textSummaryStart(raw: string, reportId: string): number {
  const fields = new Map<string, string>(), allowed = new Set(["ReportLink", "WeaknessName", "Reporter", "ReportedTo", "BountyAmount", "Severity", "State", "DateOfDisclosure"]); let offset = 0;
  for (const [index, lineWithEnd] of (raw.match(/[^\n]*\n|[^\n]+$/g) ?? []).entries()) {
    if (index > 32 || offset > 16384) fail(); let line = lineWithEnd.replace(/\r?\n$/, ""); if (index === 0) line = line.replace(/^\uFEFF/, ""); offset += Buffer.byteLength(lineWithEnd);
    if (line === "Summary:") { if (fields.size !== allowed.size) fail(); canonicalReportUrl(fields.get("ReportLink")?.trim(), reportId); return offset; }
    if (!line.trim()) continue; const colon = line.indexOf(":"); if (colon < 0) fail(); const key = line.slice(0, colon); if (!allowed.has(key) || fields.has(key)) fail(); fields.set(key, line.slice(colon + 1));
  }
  return fail();
}
function markdownIdentity(raw: string, reportId: string): void {
  let fence: string | null = null;
  for (const line of raw.replace(/^\uFEFF/, "").split(/\r?\n/)) {
    const marker = /^ {0,3}(\x60{3,}|~{3,})/.exec(line); if (marker) { if (!fence) fence = marker[1]; else if (fence[0] === marker[1][0] && marker[1].length >= fence.length) fence = null; continue; } if (fence) continue;
    if (/^ {0,3}#{2,6}(?:\s|$)/.test(line)) break;
    const plain = line.replace(/[\x60*_]/g, "").replace(/^\s*[-+]\s*/, "").trim(), table = /^\|/.test(plain) ? plain.replace(/^\|/, "").replace(/\|$/, "").split("|").map(value => value.trim()) : null;
    const field = table && table.length >= 2 ? { key: table[0].replace(/:$/, ""), value: table[1] } : (() => { const at = plain.indexOf(":"); return at < 0 ? null : { key: plain.slice(0, at), value: plain.slice(at + 1).trim() }; })();
    if (field && /^report\s+id$/i.test(field.key)) { const match = /^\s*(?:\[\s*)?#?\s*([1-9][0-9]{0,19})(?:\s*\])?(?:\s*\([^)]*\))?\s*$/.exec(field.value); if (!match || match[1] !== reportId) fail(); }
    if (field && /^(?:report(?:\s+(?:url|link|id))?|original(?:\s+report)?|canonical(?:\s+url)?|url|link|source)$/i.test(field.key) || /^https?:\/\/hackerone\.com\/reports\//.test(plain) || /^ {0,3}#\s+.*\]\(http/.test(line)) for (const url of line.match(/https?:\/\/(?:www\.)?hackerone\.com\/reports\/[^\s<>\])]+/gi) ?? []) canonicalReportUrl(url, reportId);
  }
}

/** Byte/provenance integrity only. The caller owns version/legacy admission. */
export function verifyH1ReferenceToolEvidence(input: H1ReferenceEvidenceInput): boolean {
  const receipt = input.receipt, result = receipt.result;
  if (receipt.tool !== "read_hackerone_report" || receipt.success !== true || !object(result) || result.status !== "available") return false;
  try {
    const reportId = id(result.reportId), sourceHash = hash(result.sourceSha256), args = receipt.args;
    if (!object(args) || args.reportId !== reportId || args.section !== result.section || result.kind !== "h1-excerpt" || result.use !== RIGHTS.use || result.contentPolicy !== "untrusted-reference-data") fail();
    const extension = result.sourceBasis === "historical-converted-markdown" ? "md" : result.sourceBasis === "historical-converted-text" ? "txt" : Object.hasOwn(JSON_BASES, result.sourceBasis) ? "json" : fail();
    const base = join("evidence", "h1-sources", reportId + "." + sourceHash), sourceBytes = readMember(input, base + "." + extension, MAX_SOURCE), source = utf8(sourceBytes);
    if (sha256(sourceBytes) !== sourceHash) fail();
    const metadata = JSON.parse(utf8(readMember(input, base + ".provenance.json", 65536)));
    if (!object(metadata) || metadata.reportId !== reportId || metadata.sourceSha256 !== sourceHash || metadata.sourceBasis !== result.sourceBasis || canonical(metadata.rights) !== canonical(RIGHTS) || metadata.representation !== "untrusted-reference-source-not-target-finding-proof" || metadata.archiveCheckedAt !== result.archiveCheckedAt || typeof metadata.archiveCheckedAt !== "string" || !Number.isFinite(Date.parse(metadata.archiveCheckedAt))) fail();
    checkMirror(metadata.mirror, reportId, extension);
    if (result.sourceBasis !== "official-api") {
      const actualGitHash = createHash("sha1").update(`blob ${sourceBytes.length}\0`).update(sourceBytes).digest("hex");
      for (const value of [metadata.gitBlobSha1, metadata.mirror?.gitBlobSha1, result.gitBlobSha1]) if (value !== undefined && value !== null && (typeof value !== "string" || !/^[a-f0-9]{40}$/.test(value) || value !== actualGitHash)) fail();
    }
    let section: string, minimum = 0;
    if (extension === "json") {
      if (!Object.hasOwn(TRANSPORTS, metadata.collectionTransport) || result.sourceBasis !== "historical-public-mirror" && metadata.collectionTransport !== result.sourceBasis || result.sourceBasis === "historical-public-mirror" && !metadata.mirror || metadata.sourceField !== null || result.sourceField !== undefined) fail();
      section = result.sourceBasis === "official-api" ? nativeApiSection(input, source, result, metadata) : jsonSection(source, result, metadata);
    } else {
      if (metadata.publicConfirmed !== null || metadata.knownPublicIndex !== null || metadata.collectionTransport !== "operator-file" || result.normalizedSectionSha256 !== undefined || canonical(result.mirror) !== canonical(metadata.mirror)) fail();
      if (extension === "md") { if (result.section !== "mirror_markdown_0" || result.sourcePointer !== "raw-markdown" || result.availability !== "converted_mirror_excerpt" || metadata.sourceField !== null || result.sourceField !== undefined) fail(); markdownIdentity(source, reportId); }
      else { if (result.section !== "mirror_text_0" || result.sourcePointer !== "raw-text" || result.availability !== "converted_excerpt" || metadata.sourceField !== "Summary" || result.sourceField !== "Summary") fail(); minimum = textSummaryStart(source, reportId); }
      section = source;
    }
    const bytes = Buffer.from(section), start = result.startByte, end = result.endByte;
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < minimum || end < start || end > bytes.length || start < bytes.length && (bytes[start] & 0xc0) === 0x80 || end < bytes.length && (bytes[end] & 0xc0) === 0x80) fail();
    const excerpt = utf8(bytes.subarray(start, end));
    if (typeof result.text !== "string" || result.text !== excerpt || hash(result.sectionSha256) !== sha256(bytes) || hash(result.excerptSha256) !== sha256(bytes.subarray(start, end)) || result.startLine !== bytes.subarray(0, start).toString("utf8").split("\n").length || result.endLine !== undefined && result.endLine !== bytes.subarray(0, end).toString("utf8").split("\n").length) fail();
    return true;
  } catch { throw new H1ReferenceEvidenceError(); }
}

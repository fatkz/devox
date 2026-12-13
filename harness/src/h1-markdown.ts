import { createHash } from "node:crypto";
import { constants, closeSync, existsSync, fstatSync, openSync, readdirSync, readSync, rmSync } from "node:fs";
import { join, relative } from "node:path";
import { h1IdFromUrl, h1ReportId, h1ReportUrl } from "./h1-format";
import { directory, inside, newId, ROOT, sha256, writeExclusive } from "./paths";
import { canonical } from "./skill-review";

const REPOSITORY = "ajaysenr/HackerOne-Disclosed-Reports", MAX_BODY = 1024 * 1024, MAX_REPORTS = 100000;
const AVAILABILITY = "converted_mirror_excerpt" as const, BASIS = "historical-converted-markdown" as const;
const RIGHTS = { license: "not-established", redistributionAllowed: false, sharedCorpusEligible: false, use: "private-public-reference-only" } as const;
const REPRESENTATION = "Converted mirror Markdown may contain metadata or abbreviations. It is not original HackerOne JSON; current HackerOne availability was not reverified.";
const FORMATS = {
  markdown: { repository: REPOSITORY, extension: "md", kind: "hackerone-converted-markdown-reference", importKind: "hackerone-converted-markdown-import", availability: AVAILABILITY, basis: BASIS, section: "mirror_markdown_0", sectionKind: "converted_markdown", pointer: "raw-markdown", representation: REPRESENTATION },
  text: { repository: "aldaor/HackerOneReports", extension: "txt", kind: "hackerone-converted-text-reference", importKind: "hackerone-converted-text-import", availability: "converted_excerpt", basis: "historical-converted-text", section: "mirror_text_0", sectionKind: "converted_text", pointer: "raw-text", representation: "Historical converted text from the source field Summary. Its original extraction semantics are unknown; it is not original HackerOne JSON, an attested original description or a team summary. Current HackerOne availability was not reverified." },
} as const;
type Format = typeof FORMATS[keyof typeof FORMATS];
export type H1MarkdownFocus = "overview" | "reproduction" | "impact" | "conditions";
export type H1MarkdownDetailsAvailability = "present" | "explicitly-unavailable" | "external-links-only" | "unknown";
export type H1MarkdownSummaryAvailability = "present" | "explicitly-unavailable" | "unknown";
interface SourceRange { startByte: number; endByte: number }
export interface H1MarkdownOptions { directory?: string; bodyAccess?: "metadata-only" | "private-reference" }
export interface H1MarkdownRecord {
  schemaVersion: 1; kind: Format["kind"]; reportId: string; recordId: string; sequence: number; checkedAt: string;
  availability: Format["availability"]; sourceBasis: Format["basis"]; canonicalUrl: string; sourceSha256: string; sourceBytes: number; gitBlobSha1: string;
  manifestSha256: string; mirror: { repository: string; commit: string; treeSha: string; path: string };
  detailsAvailability: H1MarkdownDetailsAvailability; programSummaryAvailability: H1MarkdownSummaryAvailability;
  sourceSections: { programSummary?: SourceRange; vulnerabilityDetails?: SourceRange; summary?: SourceRange };
  sourceField?: "Summary"; convertedContentAvailability?: "present" | "external-links-only" | "unknown"; sourceHeaders?: Record<string, string>;
  metadata: { title: string | null; program: string | null; disclosedAt: null };
  sections: { id: Format["section"]; kind: Format["sectionKind"]; sha256: string; bytes: number; lines: number }[];
  paths: { record: string; raw: string }; previousRecordSha256: string | null; rights: typeof RIGHTS; representation: string;
}
export interface H1MarkdownSearchInput { query?: string; limit?: number; maxBytes?: number; reportIds?: (string | number)[] }
export interface H1MarkdownReadInput { reportId: string | number; section: string; focus?: H1MarkdownFocus; cursor?: string; maxBytes?: number }
export interface H1MarkdownImportInput { batchPath: string; manifestPath: string; directory?: string }
export interface H1MarkdownImportResult {
  schemaVersion: 1; kind: Format["importKind"]; entries: number; imported: number; reused: number; rawBytes: number;
  manifestSha256: string; batchSha256: string; artifact: string;
  records: { reportId: string; recordId: string; sourceSha256: string; action: "imported" | "reused"; availability: Format["availability"] }[];
  representation: string; rights: typeof RIGHTS;
}
export class H1MarkdownError extends Error {
  constructor(readonly code: string, message: string) { super(message); this.name = "H1MarkdownError"; }
}
function invalid(code: string, message: string): never { throw new H1MarkdownError(code, message); }
function formatFor(repository: unknown): Format {
  if (repository === FORMATS.markdown.repository) return FORMATS.markdown;
  if (repository === FORMATS.text.repository) return FORMATS.text;
  return invalid("input", "Only the two approved converted-reference repository descriptors are supported");
}
function pathId(format: Format, path: unknown): string | null {
  if (typeof path !== "string" || path.length > 512) return null;
  const match = (format.extension === "md" ? /^reports\/([1-9][0-9]{0,19})\.md$/ : /^(?:[A-Za-z0-9_-]+\/){0,7}([1-9][0-9]{0,19})\.txt$/).exec(path);
  return match ? h1ReportId(match[1]) : null;
}
function readBytes(path: string, max: number): Buffer {
  const fd = openSync(inside(path), constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = fstatSync(fd); if (!stat.isFile() || stat.size > max) invalid("integrity", "Markdown reference input is not a bounded regular project file");
    const bytes = Buffer.alloc(stat.size + 1); let size = 0;
    while (size < bytes.length) { const count = readSync(fd, bytes, size, bytes.length - size, null); if (!count) break; size += count; }
    if (size !== stat.size) invalid("integrity", "Markdown reference input changed during its bounded read");
    return Buffer.from(bytes.subarray(0, size));
  } finally { closeSync(fd); }
}
function utf8(bytes: Uint8Array): string { try { return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes); } catch { return invalid("encoding", "Markdown source is not complete UTF-8"); } }
function parse(text: string): any { try { return JSON.parse(text.replace(/^\uFEFF/, "")); } catch { return invalid("input", "Malformed Markdown manifest/batch/record JSON; source text is withheld from errors"); } }
function hash(value: unknown): string { return sha256(canonical(value)); }
function maximum(value: unknown, fallback = 2048): number {
  const result = value ?? fallback;
  if (typeof result !== "number" || !Number.isSafeInteger(result) || result < 256 || result > 16384) invalid("budget", "Markdown serialized byte budget must be256..16384"); return result;
}
function selected(input?: (string | number)[]): string[] | undefined {
  if (input === undefined) return undefined;
  if (!Array.isArray(input) || !input.length || input.length > MAX_REPORTS) invalid("input", "Markdown report selection requires1..100000 known IDs");
  const ids = input.map(h1ReportId); if (new Set(ids).size !== ids.length) invalid("input", "Duplicate Markdown report selection"); return ids;
}
function clip(value: string, max: number): string {
  const bytes = Buffer.from(value); let end = Math.min(bytes.length, max); while (end > 0 && end < bytes.length && (bytes[end] & 0xc0) === 0x80) end--; return bytes.subarray(0, end).toString("utf8");
}
function envelope(value: Record<string, any>, max: number): Record<string, any> {
  const result = { ...value, bytes: 0 };
  for (let count = 0; count < 8; count++) { const bytes = Buffer.byteLength(JSON.stringify(result)); if (bytes === result.bytes) break; result.bytes = bytes; }
  if (Buffer.byteLength(JSON.stringify(result)) > max) invalid("budget", "Markdown serialized envelope exceeds its byte budget"); return result;
}
function focusOffset(text: string, focus: H1MarkdownFocus): { offset: number; matched: boolean } {
  const patterns = { overview: /\b(?:summary|overview|description|introduction)\b/i, reproduction: /\b(?:steps?|reproduc(?:e|tion)|proof(?:\s+of\s+concept)?|poc|exploit)\b/i,
    impact: /\b(?:impact|consequences?|risk)\b/i, conditions: /\b(?:prerequisites?|preconditions?|pre-conditions?|requirements?|conditions?|environment|setup)\b/i };
  const lines = text.match(/[^\n]*\n|[^\n]+$/g) ?? []; let offset = 0, fence: string | null = null;
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index].replace(/\r?\n$/, ""), marker = /^ {0,3}(\x60{3,}|~{3,})/.exec(line);
    if (marker) { if (!fence) fence = marker[1]; else if (fence[0] === marker[1][0] && marker[1].length >= fence.length) fence = null; }
    else if (!fence) {
      const atx = /^ {0,3}#{1,6}\s+(.+?)\s*#*\s*$/.exec(line)?.[1], setext = index + 1 < lines.length && /^ {0,3}(?:=+|-+)\s*\r?\n?$/.test(lines[index + 1]);
      const plain = /^(?:steps?(?: to reproduce)?|reproduction(?: steps?)?|proof of concept|poc|impact|summary|description|overview|prerequisites?|conditions?|environment|setup)\s*:?\s*$/i.test(line.trim());
      if ((atx || setext || plain) && patterns[focus].test(atx ?? line)) return { offset, matched: true };
    }
    offset += Buffer.byteLength(lines[index]);
  }
  return { offset: 0, matched: false };
}
function sourceMetadata(body: string, id: string): string | null {
  let title: string | null = null, fence: string | null = null;
  for (const line of body.replace(/^\uFEFF/, "").split(/\r?\n/)) {
    const marker = /^ {0,3}(\x60{3,}|~{3,})/.exec(line);
    if (marker) { if (!fence) fence = marker[1]; else if (fence[0] === marker[1][0] && marker[1].length >= fence.length) fence = null; continue; }
    if (fence) continue;
    // The mirror's identity table belongs to the initial header. Later report
    // links are ordinary reference content, including standalone related URLs.
    if (/^ {0,3}#{2,6}(?:\s|$)/.test(line)) break;
    const heading = /^ {0,3}#\s+(.+?)\s*#*\s*$/.exec(line)?.[1]; if (!title && heading) title = clip(heading.trim(), 512);
    const plain = line.replace(/[\x60*_]/g, "").replace(/^\s*[-+]\s*/, "").trim();
    const table = /^\s*\|/.test(plain) ? plain.replace(/^\|/, "").replace(/\|$/, "").split("|").map(value => value.trim()) : null;
    const field = table && table.length >= 2 ? { key: table[0].replace(/:$/, "").trim(), value: table[1] } : (() => {
      const match = /^([^:]+):\s*(.*)$/.exec(plain); return match ? { key: match[1].trim(), value: match[2] } : null;
    })();
    if (field && /^report\s+id$/i.test(field.key)) {
      const number = /^\s*(?:\[\s*)?#?\s*([1-9][0-9]{0,19})(?:\s*\])?(?:\s*\([^)]*\))?\s*$/.exec(field.value);
      if (!number || h1ReportId(number[1]) !== id) invalid("input", "Converted Markdown report ID metadata differs from numeric filename");
    }
    const canonical = Boolean(field && /^(?:report(?:\s+(?:url|link|id))?|original(?:\s+report)?|canonical(?:\s+url)?|url|link|source)$/i.test(field.key)) || /^https?:\/\/hackerone\.com\/reports\//i.test(plain) || Boolean(heading?.includes("](http"));
    if (canonical) for (const url of line.match(/https?:\/\/(?:www\.)?hackerone\.com\/reports\/[^\s<>\])]+/gi) ?? []) {
      let found: string; try { found = h1IdFromUrl(url); } catch { return invalid("input", "Noncanonical report URL in converted Markdown identity metadata"); }
      if (found !== id) invalid("input", "Converted Markdown canonical report URL differs from numeric filename");
    }
  }
  return title;
}
function sourceAvailability(body: string): Pick<H1MarkdownRecord, "detailsAvailability" | "programSummaryAvailability" | "sourceSections"> {
  const lines = body.match(/[^\n]*\n|[^\n]+$/g) ?? [], length = Buffer.byteLength(body);
  let offset = 0, fence: string | null = null, summary: (SourceRange & { contentStart: number }) | undefined, details: (SourceRange & { contentStart: number }) | undefined;
  for (const raw of lines) {
    const line = raw.replace(/\r?\n$/, ""), marker = /^ {0,3}(\x60{3,}|~{3,})/.exec(line);
    if (marker) { if (!fence) fence = marker[1]; else if (fence[0] === marker[1][0] && marker[1].length >= fence.length) fence = null; }
    else if (!fence && !details) {
      if (/^ {0,3}##\s+Program Summary\s*#*\s*$/i.test(line) && !summary) summary = { startByte: offset, contentStart: offset + Buffer.byteLength(raw), endByte: length };
      else if (/^ {0,3}##\s+Vulnerability Details\s*#*\s*$/i.test(line)) {
        details = { startByte: offset, contentStart: offset + Buffer.byteLength(raw), endByte: length }; if (summary) summary.endByte = offset;
      }
    }
    offset += Buffer.byteLength(raw);
  }
  const raw = Buffer.from(body), text = (range?: SourceRange & { contentStart: number }): string => range ? raw.subarray(range.contentStart, range.endByte).toString("utf8").trim() : "";
  const summaryText = text(summary), detailsText = text(details);
  const onlyLinks = (value: string): boolean => {
    const lines = value.split(/\r?\n/).map(line => line.trim()).filter(Boolean); if (!lines.length) return false;
    return lines.every(line => {
      const content = line.replace(/^(?:[-*+]\s+|\d+[.)]\s+)/, "");
      const link = /^(?:<(https?:\/\/[^\s<>]+)>|(https?:\/\/\S+)|\[[^\]]*\]\((https?:\/\/[^\s)]+)\))$/.exec(content);
      if (!link) return false; try { const url = new URL(link[1] ?? link[2] ?? link[3]); return ["http:", "https:"].includes(url.protocol); } catch { return false; }
    });
  };
  return { detailsAvailability: !detailsText ? "unknown" : detailsText === "*No vulnerability information available.*" ? "explicitly-unavailable" : onlyLinks(detailsText) ? "external-links-only" : "present",
    programSummaryAvailability: !summaryText ? "unknown" : ["*No program summary available.*", "> *No official summary provided by the program.*"].includes(summaryText) ? "explicitly-unavailable" : "present",
    sourceSections: { ...(summary ? { programSummary: { startByte: summary.startByte, endByte: summary.endByte } } : {}), ...(details ? { vulnerabilityDetails: { startByte: details.startByte, endByte: details.endByte } } : {}) } };
}
const TEXT_HEADERS = ["ReportLink", "WeaknessName", "Reporter", "ReportedTo", "BountyAmount", "Severity", "State", "DateOfDisclosure"] as const;
function textSource(body: string, id: string): Pick<H1MarkdownRecord, "detailsAvailability" | "programSummaryAvailability" | "sourceSections" | "sourceField" | "convertedContentAvailability" | "sourceHeaders"> & { title: string | null; program: string | null } {
  const lines = body.match(/[^\n]*\n|[^\n]+$/g) ?? [], sourceHeaders: Record<string, string> = {};
  let offset = 0, contentStart: number | null = null;
  for (const [index, raw] of lines.entries()) {
    if (index > 32 || offset > 16384) invalid("input", "Converted text source header exceeds its bounded format contract");
    let line = raw.replace(/\r?\n$/, ""); if (index === 0) line = line.replace(/^\uFEFF/, ""); offset += Buffer.byteLength(raw);
    if (line === "Summary:") { contentStart = offset; break; }
    if (!line.trim()) continue;
    const colon = line.indexOf(":"); if (colon < 0) invalid("input", "Converted text header requires known first-colon fields before Summary");
    const key = line.slice(0, colon), value = line.slice(colon + 1);
    if (!(TEXT_HEADERS as readonly string[]).includes(key) || Object.hasOwn(sourceHeaders, key) || value.length > 4096) invalid("input", "Unknown, duplicate or oversized converted text header");
    sourceHeaders[key] = value;
  }
  if (contentStart === null || TEXT_HEADERS.some(key => !Object.hasOwn(sourceHeaders, key))) invalid("input", "Converted text is missing required header fields or standalone Summary marker");
  let reportId: string; try { reportId = h1IdFromUrl(sourceHeaders.ReportLink.trim()); } catch { return invalid("input", "Converted text ReportLink is not a canonical HackerOne report URL"); }
  if (reportId !== id) invalid("input", "Converted text ReportLink differs from manifest numeric report ID");
  const summary = Buffer.from(body).subarray(contentStart).toString("utf8");
  let title: string | null = null, fence: string | null = null;
  for (const line of summary.split(/\r?\n/)) {
    const marker = /^ {0,3}(\x60{3,}|~{3,})/.exec(line);
    if (marker) { if (!fence) fence = marker[1]; else if (fence[0] === marker[1][0] && marker[1].length >= fence.length) fence = null; continue; }
    if (!fence) { const heading = /^ {0,3}#\s+(.+?)\s*#*\s*$/.exec(line)?.[1]; if (heading) { title = clip(heading.trim(), 512); break; } }
  }
  const onlyUrls = summary.trim() && summary.trim().split(/\s+/).every(value => { try { return /^https?:\/\/\S+$/.test(value) && ["http:", "https:"].includes(new URL(value).protocol); } catch { return false; } });
  return { title, program: sourceHeaders.ReportedTo.trim() ? clip(sourceHeaders.ReportedTo.trim(), 128) : null, sourceHeaders,
    sourceField: "Summary", convertedContentAvailability: !summary.trim() ? "unknown" : onlyUrls ? "external-links-only" : "present",
    detailsAvailability: "unknown", programSummaryAvailability: "unknown", sourceSections: { summary: { startByte: contentStart, endByte: Buffer.byteLength(body) } } };
}

/** Separate private archive: converted Markdown is never promoted to original H1 JSON. */
export class H1MarkdownStore {
  readonly directory: string;
  readonly bodyAccess: "metadata-only" | "private-reference";
  constructor(options: H1MarkdownOptions = {}) {
    this.directory = inside(options.directory ?? "research/corpus/hackerone/markdown-references"); this.bodyAccess = options.bodyAccess ?? "metadata-only";
    if (!["metadata-only", "private-reference"].includes(this.bodyAccess)) invalid("mode", "Unknown Markdown body access mode");
  }
  private records(id: string): H1MarkdownRecord[] {
    const base = join(this.directory, "reports", id), path = inside(join(base, "records"));
    if (existsSync(inside(join(base, ".write.lock")))) invalid("busy", "Markdown cache update is incomplete; no older body is used");
    if (!existsSync(path)) return [];
    const names = readdirSync(path); if (names.length > 4096) invalid("integrity", "Markdown report history exceeds its bound");
    const records = names.map(name => {
      if (!/^[0-9]{16}\.[a-f0-9]{64}\.json$/.test(name)) invalid("integrity", "Unexpected immutable Markdown record name");
      const record = parse(utf8(readBytes(join(path, name), 65536))) as H1MarkdownRecord;
      const format = formatFor(record.mirror?.repository);
      if (record.schemaVersion !== 1 || record.kind !== format.kind || record.reportId !== id || record.availability !== format.availability || record.sourceBasis !== format.basis ||
        !Number.isSafeInteger(record.sequence) || record.sequence < 1 || !Number.isFinite(Date.parse(record.checkedAt)) || !/^[a-f0-9]{64}$/.test(record.sourceSha256) ||
        !Number.isSafeInteger(record.sourceBytes) || record.sourceBytes < 0 || record.sourceBytes > MAX_BODY || !/^[a-f0-9]{40}$/.test(record.gitBlobSha1) ||
        !/^[a-f0-9]{64}$/.test(record.manifestSha256) || record.canonicalUrl !== h1ReportUrl(id) || canonical(record.rights) !== canonical(RIGHTS) ||
        !/^[a-f0-9]{40}$/.test(record.mirror.commit) || !/^[a-f0-9]{40}$/.test(record.mirror.treeSha) || pathId(format, record.mirror.path) !== id ||
        record.representation !== format.representation || !Array.isArray(record.sections) || record.sections.length !== 1 || record.sections[0].id !== format.section || record.sections[0].sha256 !== record.sourceSha256 ||
        !["present", "explicitly-unavailable", "external-links-only", "unknown"].includes(record.detailsAvailability) || !["present", "explicitly-unavailable", "unknown"].includes(record.programSummaryAvailability) ||
        !record.sourceSections || Object.keys(record.sourceSections).some(key => !(format.extension === "txt" ? ["summary"] : ["programSummary", "vulnerabilityDetails"]).includes(key)) || Object.values(record.sourceSections).some(range => !range || !Number.isSafeInteger(range.startByte) || !Number.isSafeInteger(range.endByte) || range.startByte < 0 || range.endByte < range.startByte || range.endByte > record.sourceBytes) ||
        record.sections[0].kind !== format.sectionKind || record.sections[0].bytes !== record.sourceBytes || !Number.isSafeInteger(record.sections[0].lines) || record.sections[0].lines < 1 ||
        !record.metadata || record.metadata.program !== null && (format.extension === "md" || typeof record.metadata.program !== "string" || Buffer.byteLength(record.metadata.program) > 128) || record.metadata.disclosedAt !== null || record.metadata.title !== null && (typeof record.metadata.title !== "string" || Buffer.byteLength(record.metadata.title) > 512) ||
        format.extension === "txt" && (record.sourceField !== "Summary" || !["present", "external-links-only", "unknown"].includes(record.convertedContentAvailability ?? "") || !record.sourceSections.summary ||
          !record.sourceHeaders || Object.keys(record.sourceHeaders).length !== TEXT_HEADERS.length || TEXT_HEADERS.some(key => typeof record.sourceHeaders![key] !== "string" || record.sourceHeaders![key].length > 4096))) invalid("integrity", "Malformed converted reference record");
      const { recordId, paths, ...content } = record;
      if (hash(content) !== recordId || name !== String(record.sequence).padStart(16, "0") + "." + recordId + ".json" || !paths || paths.record !== relative(ROOT, join(path, name)) || paths.raw !== relative(ROOT, join(base, "raw", record.sourceSha256 + "." + format.extension))) invalid("integrity", "Markdown immutable record hash/path mismatch");
      return record;
    }).sort((a, b) => a.sequence - b.sequence);
    for (let at = 0; at < records.length; at++) if (records[at].sequence !== at + 1 || records[at].previousRecordSha256 !== (records[at - 1]?.recordId ?? null)) invalid("integrity", "Markdown record history chain is incomplete");
    return records;
  }
  latest(reportId: string | number): H1MarkdownRecord | null { return this.records(h1ReportId(reportId)).at(-1) ?? null; }
  list(): H1MarkdownRecord[] {
    const path = inside(join(this.directory, "reports")); if (!existsSync(path)) return [];
    const ids = readdirSync(path).sort(); if (ids.length > MAX_REPORTS) invalid("budget", "Markdown archive exceeds100000 reports");
    return ids.flatMap(id => { const record = this.latest(h1ReportId(id)); return record ? [record] : []; });
  }
  fingerprint(reportIds?: (string | number)[]): string {
    const ids = selected(reportIds), records = ids ? ids.map(id => ({ id, record: this.latest(id)?.recordId ?? null })) : this.list().map(record => ({ id: record.reportId, record: record.recordId }));
    return hash(records.sort((a, b) => a.id.localeCompare(b.id)));
  }
  search(input: H1MarkdownSearchInput = {}): Record<string, any> {
    const max = maximum(input.maxBytes), query = input.query ?? "", limit = input.limit ?? 5, ids = selected(input.reportIds);
    if (typeof query !== "string" || query.length > 512 || /[\x00-\x1f\x7f]/.test(query) || !Number.isSafeInteger(limit) || limit < 1 || limit > 10) invalid("input", "Invalid Markdown metadata query/limit");
    const output = { kind: "h1-metadata-cards", reports: [] as Record<string, unknown>[], truncated: false, totalMatches: 0, bodyIncluded: false, contentPolicy: "untrusted-reference-data" };
    let records: H1MarkdownRecord[];
    try { records = ids ? ids.flatMap(id => { const record = this.latest(id); return record ? [record] : []; }) : this.list(); }
    catch (error) { if (!(error instanceof H1MarkdownError)) throw error; return envelope({ ...output, unavailable: true, reason: error.code === "busy" ? "cache-update-in-progress" : "cache-integrity-unavailable" }, max); }
    const terms = query.normalize("NFKC").toLowerCase().split(/\s+/).filter(Boolean);
    records = records.filter(record => terms.every(term => `${record.reportId} ${record.metadata.title ?? ""} ${record.metadata.program ?? ""}`.normalize("NFKC").toLowerCase().includes(term))).sort((a, b) => Date.parse(b.checkedAt) - Date.parse(a.checkedAt) || a.reportId.localeCompare(b.reportId));
    output.totalMatches = records.length; output.truncated = records.length > limit;
    for (const record of records.slice(0, limit)) {
      output.reports.push({ id: record.reportId, title: record.metadata.title === null ? null : clip(record.metadata.title, 160), program: record.metadata.program === null ? null : clip(record.metadata.program, 64), availability: record.availability, sourceBasis: record.sourceBasis, url: record.canonicalUrl,
        detailsAvailability: record.detailsAvailability, programSummaryAvailability: record.programSummaryAvailability,
        ...(record.sourceField ? { sourceField: record.sourceField, convertedContentAvailability: record.convertedContentAvailability } : {}),
        sections: record.sections.map(section => ({ id: section.id, kind: section.kind, lines: section.lines })), sectionCount: 1 });
      try { envelope(output, max); } catch (error) { if (!(error instanceof H1MarkdownError) || error.code !== "budget") throw error; output.reports.pop(); output.truncated = true; break; }
      if (record.metadata.title !== null && Buffer.byteLength(record.metadata.title) > 160) output.truncated = true;
    }
    return envelope(output, max);
  }
  read(input: H1MarkdownReadInput): Record<string, any> {
    const id = h1ReportId(input.reportId), max = maximum(input.maxBytes);
    if (input.section !== FORMATS.markdown.section && input.section !== FORMATS.text.section || input.cursor !== undefined && (typeof input.cursor !== "string" || input.cursor.length > 256) || input.focus !== undefined && !["overview", "reproduction", "impact", "conditions"].includes(input.focus)) invalid("input", "Invalid converted reference section/cursor/focus");
    let format: Format = input.section === FORMATS.text.section ? FORMATS.text : FORMATS.markdown;
    const unavailable = (reason: string, extra: Record<string, unknown> = {}) => {
      try { return envelope({ kind: "h1-excerpt", reportId: id, section: input.section, status: "unavailable", availability: format.availability, sourceBasis: format.basis, reason, text: "", nextCursor: null, truncated: false, ...extra }, max); }
      catch (error) { if (!(error instanceof H1MarkdownError) || error.code !== "budget") throw error; return envelope({ status: "unavailable", reportId: id, reason: "byte-budget-too-small" }, max); }
    };
    if (this.bodyAccess !== "private-reference") return unavailable("body-export-disabled-metadata-only-mode");
    let record: H1MarkdownRecord | null;
    try { record = this.latest(id); } catch (error) { if (error instanceof H1MarkdownError) return unavailable(error.code === "busy" ? "cache-update-in-progress-no-older-body" : "cache-integrity-unavailable"); throw error; }
    if (!record) return unavailable("converted-markdown-not-cached");
    const actualFormat = formatFor(record.mirror.repository);
    if (actualFormat.section !== input.section) return unavailable("section-unavailable-in-latest-converted-version"); format = actualFormat;
    let raw: Buffer;
    try { raw = readBytes(record.paths.raw, MAX_BODY); } catch { return unavailable("cached-converted-source-unavailable"); }
    if (sha256(raw) !== record.sourceSha256 || raw.length !== record.sourceBytes || createHash("sha1").update(`blob ${raw.length}\0`).update(raw).digest("hex") !== record.gitBlobSha1) return unavailable("converted-source-hash-mismatch");
    let body: string; try { body = utf8(raw); } catch { return unavailable("converted-source-encoding-unavailable"); }
    if ((input.focus === "reproduction" || input.focus === "conditions") && record.detailsAvailability === "explicitly-unavailable") return unavailable("converted-vulnerability-details-explicitly-unavailable", { availableSummary: record.programSummaryAvailability === "present", detailsAvailability: record.detailsAvailability, programSummaryAvailability: record.programSummaryAvailability });
    const textRange = format.extension === "txt" ? record.sourceSections.summary! : { startByte: 0, endByte: raw.length };
    let offset = textRange.startByte, endOfRange = textRange.endByte, focusMatched: boolean | null = null;
    if (input.cursor) {
      const match = /^m1:([a-f0-9]{64}):(0|[1-9][0-9]*)(?::(0|[1-9][0-9]*))?$/.exec(input.cursor);
      if (!match || match[1] !== record.sourceSha256 || !Number.isSafeInteger(Number(match[2])) || match[3] !== undefined && !Number.isSafeInteger(Number(match[3]))) return unavailable("cursor-does-not-match-latest-converted-source"); offset = Number(match[2]); endOfRange = match[3] === undefined ? raw.length : Number(match[3]);
    } else if (input.focus === "overview" && record.programSummaryAvailability === "present" && record.sourceSections.programSummary) {
      offset = record.sourceSections.programSummary.startByte; endOfRange = record.sourceSections.programSummary.endByte; focusMatched = true;
    } else if (input.focus) { const location = focusOffset(format.extension === "txt" ? raw.subarray(textRange.startByte, textRange.endByte).toString("utf8") : body, input.focus); offset = textRange.startByte + location.offset; focusMatched = location.matched; }
    if (endOfRange > raw.length || offset > endOfRange || format.extension === "txt" && (offset < textRange.startByte || endOfRange > textRange.endByte) || offset < raw.length && (raw[offset] & 0xc0) === 0x80 || endOfRange < raw.length && (raw[endOfRange] & 0xc0) === 0x80) return unavailable("cursor-is-not-a-UTF8-source-boundary");
    const build = (length: number): Record<string, any> => {
      let end = Math.min(endOfRange, offset + length); while (end > offset && end < raw.length && (raw[end] & 0xc0) === 0x80) end--;
      const text = raw.subarray(offset, end).toString("utf8"), truncated = end < endOfRange;
      return { kind: "h1-excerpt", reportId: id, section: format.section, status: "available", availability: format.availability, sourceBasis: format.basis,
        sourceSha256: record!.sourceSha256, sectionSha256: record!.sourceSha256, excerptSha256: sha256(text), gitBlobSha1: record!.gitBlobSha1, mirror: record!.mirror,
        detailsAvailability: record!.detailsAvailability, programSummaryAvailability: record!.programSummaryAvailability,
        ...(record!.sourceField ? { sourceField: record!.sourceField, convertedContentAvailability: record!.convertedContentAvailability } : {}),
        archiveCheckedAt: record!.checkedAt, sourcePointer: format.pointer, cursor: `m1:${record!.sourceSha256}:${offset}:${endOfRange}`, startByte: offset, endByte: end,
        startLine: raw.subarray(0, offset).toString("utf8").split("\n").length, endLine: raw.subarray(0, end).toString("utf8").split("\n").length,
        text, focusMatched, nextCursor: truncated ? `m1:${record!.sourceSha256}:${end}:${endOfRange}` : null, truncated, representation: format.representation, use: RIGHTS.use, contentPolicy: "untrusted-reference-data" };
    };
    let low = 0, high = Math.min(endOfRange - offset, max), chosen: Record<string, any> | null = null;
    while (low <= high) { const length = Math.floor((low + high) / 2); try { chosen = envelope(build(length), max); low = length + 1; } catch (error) { if (!(error instanceof H1MarkdownError) || error.code !== "budget") throw error; high = length - 1; } }
    return !chosen || chosen.endByte === offset && offset < endOfRange ? unavailable("byte-budget-too-small-for-converted-provenance-and-text") : chosen;
  }
}

/** Local manifest-bound conversion archive only. Never fetches or executes source text. */
export function importH1ConvertedBatch(input: H1MarkdownImportInput, expectedSource?: "markdown" | "text"): H1MarkdownImportResult {
  const manifestBytes = readBytes(input.manifestPath, 16 * MAX_BODY), manifest = parse(utf8(manifestBytes)), manifestSha256 = sha256(manifestBytes);
  const format = formatFor(manifest.repository);
  if (expectedSource !== undefined && FORMATS[expectedSource] !== format) invalid("input", "Converted reference manifest does not match the explicit source wrapper");
  if (manifest.schemaVersion !== 1 || manifest.truncated !== false || typeof manifest.commit !== "string" || !/^[a-f0-9]{40}$/.test(manifest.commit) || typeof manifest.treeSha !== "string" || !/^[a-f0-9]{40}$/.test(manifest.treeSha) || !Array.isArray(manifest.files) || manifest.files.length > MAX_REPORTS) invalid("input", "A complete pinned approved converted-reference manifest is required");
  const members = new Map<string, { reportId: string; sha: string; size: number; index: number }>(), ids = new Set<string>();
  for (const [index, file] of manifest.files.entries()) {
    if (!file || !pathId(format, file.path) || typeof file.sha !== "string" || !/^[a-f0-9]{40}$/.test(file.sha) || !Number.isSafeInteger(file.size) || file.size < 0 || file.size > MAX_BODY || file.type !== undefined && file.type !== "blob" || file.mode !== undefined && file.mode !== "100644") invalid("input", "Invalid pinned converted-reference manifest member");
    const reportId = pathId(format, file.path)!;
    if (file.reportId !== undefined && h1ReportId(file.reportId) !== reportId || file.canonicalReportUrl !== undefined && h1IdFromUrl(file.canonicalReportUrl) !== reportId || members.has(file.path) || ids.has(reportId)) invalid("input", "Conflicting Markdown manifest report identity");
    members.set(file.path, { reportId, sha: file.sha, size: file.size, index }); ids.add(reportId);
  }
  const batchBytes = readBytes(input.batchPath, 64 * MAX_BODY), batchText = utf8(batchBytes).replace(/^\uFEFF/, "").trim();
  const lines = batchText.startsWith("[") ? [] : batchText.split(/\r?\n/).filter(Boolean);
  if (lines.length > 128) invalid("input", "Markdown batch exceeds128 source entries");
  const entries = batchText.startsWith("[") ? parse(batchText) : lines.map(parse);
  if (!Array.isArray(entries) || !entries.length || entries.length > 128) invalid("input", "Markdown batch requires1..128 source entries");
  const seen = new Set<string>();
  const prepared = entries.map(entry => {
    if (!entry || typeof entry !== "object" || Array.isArray(entry) || Object.keys(entry).some(key => !["index", "path", "gitBlobSha1", "expectedBytes", "body"].includes(key)) || typeof entry.path !== "string" || typeof entry.body !== "string") invalid("input", "Invalid converted-Markdown batch entry");
    const member = members.get(entry.path), raw = Buffer.from(entry.body);
    if (!member || seen.has(member.reportId) || entry.index !== member.index || entry.gitBlobSha1 !== member.sha || entry.expectedBytes !== member.size || raw.length !== member.size || raw.length > MAX_BODY || raw.toString("utf8") !== entry.body || createHash("sha1").update(`blob ${raw.length}\0`).update(raw).digest("hex") !== member.sha) invalid("input", "Converted Markdown bytes/path/blob do not match the pinned manifest");
    seen.add(member.reportId);
    const metadata: ReturnType<typeof textSource> = format.extension === "txt" ? textSource(entry.body, member.reportId) : { title: sourceMetadata(entry.body, member.reportId), program: null, ...sourceAvailability(entry.body) };
    return { ...member, path: entry.path, raw, sourceSha256: sha256(raw), lines: entry.body.split("\n").length, ...metadata };
  });
  const store = new H1MarkdownStore({ directory: input.directory }), archive = directory(store.directory);
  const result: H1MarkdownImportResult = { schemaVersion: 1, kind: format.importKind, entries: prepared.length, imported: 0, reused: 0, rawBytes: 0, manifestSha256, batchSha256: sha256(batchBytes),
    artifact: join(archive, "imports", `${newId(format.extension === "md" ? "markdown_import" : "text_import")}.json`), records: [], representation: format.representation, rights: RIGHTS };
  for (const entry of prepared) {
    const previous = store.latest(entry.reportId);
    if (previous?.sourceSha256 === entry.sourceSha256 && previous.manifestSha256 === manifestSha256 && previous.gitBlobSha1 === entry.sha && previous.metadata.title === entry.title && previous.metadata.program === entry.program &&
      previous.detailsAvailability === entry.detailsAvailability && previous.programSummaryAvailability === entry.programSummaryAvailability && canonical(previous.sourceSections) === canonical(entry.sourceSections) &&
      previous.sourceField === entry.sourceField && previous.convertedContentAvailability === entry.convertedContentAvailability && canonical(previous.sourceHeaders ?? null) === canonical(entry.sourceHeaders ?? null)) {
      if (!readBytes(previous.paths.raw, MAX_BODY).equals(entry.raw)) invalid("integrity", "Existing immutable converted Markdown source differs");
      result.reused++; result.records.push({ reportId: entry.reportId, recordId: previous.recordId, sourceSha256: entry.sourceSha256, action: "reused", availability: format.availability }); continue;
    }
    const base = directory(join(archive, "reports", entry.reportId)), lock = join(base, ".write.lock"); writeExclusive(lock, JSON.stringify({ pid: process.pid, at: new Date().toISOString() }));
    try {
      const recordDirectory = inside(join(base, "records"));
      if ((existsSync(recordDirectory) ? readdirSync(recordDirectory).length : 0) !== (previous?.sequence ?? 0)) invalid("busy", "Concurrent Markdown history update; retry the unchanged batch after the other importer completes");
      const content: Omit<H1MarkdownRecord, "recordId" | "paths"> = { schemaVersion: 1, kind: format.kind, reportId: entry.reportId, sequence: (previous?.sequence ?? 0) + 1, checkedAt: new Date().toISOString(),
        availability: format.availability, sourceBasis: format.basis, canonicalUrl: h1ReportUrl(entry.reportId), sourceSha256: entry.sourceSha256, sourceBytes: entry.raw.length, gitBlobSha1: entry.sha, manifestSha256,
        mirror: { repository: manifest.repository, commit: manifest.commit, treeSha: manifest.treeSha, path: entry.path }, metadata: { title: entry.title, program: entry.program, disclosedAt: null },
        detailsAvailability: entry.detailsAvailability, programSummaryAvailability: entry.programSummaryAvailability, sourceSections: entry.sourceSections,
        ...(entry.sourceField ? { sourceField: entry.sourceField, convertedContentAvailability: entry.convertedContentAvailability, sourceHeaders: entry.sourceHeaders } : {}),
        sections: [{ id: format.section, kind: format.sectionKind, sha256: entry.sourceSha256, bytes: entry.raw.length, lines: entry.lines }], previousRecordSha256: previous?.recordId ?? null, rights: RIGHTS, representation: format.representation };
      const recordId = hash(content), recordPath = join(base, "records", String(content.sequence).padStart(16, "0") + "." + recordId + ".json"), rawPath = join(base, "raw", entry.sourceSha256 + "." + format.extension);
      if (existsSync(inside(rawPath))) { if (!readBytes(rawPath, MAX_BODY).equals(entry.raw)) invalid("integrity", "Immutable converted Markdown raw file changed"); } else writeExclusive(rawPath, entry.raw);
      const record: H1MarkdownRecord = { ...content, recordId, paths: { record: relative(ROOT, recordPath), raw: relative(ROOT, rawPath) } };
      writeExclusive(recordPath, canonical(record)); result.imported++; result.rawBytes += entry.raw.length;
      result.records.push({ reportId: entry.reportId, recordId, sourceSha256: entry.sourceSha256, action: "imported", availability: format.availability });
    } finally { rmSync(inside(lock)); }
  }
  writeExclusive(result.artifact, JSON.stringify(result, null, 2) + "\n"); return result;
}

/** Existing Markdown-only entry point retains its source contract. */
export function importH1MarkdownBatch(input: H1MarkdownImportInput): H1MarkdownImportResult { return importH1ConvertedBatch(input, "markdown"); }
export { H1MarkdownStore as H1ConvertedStore };
export type H1ConvertedRecord = H1MarkdownRecord;
export type H1ConvertedImportInput = H1MarkdownImportInput;
export type H1ConvertedImportResult = H1MarkdownImportResult;

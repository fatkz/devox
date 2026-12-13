import { constants, closeSync, fstatSync, openSync, readSync } from "node:fs";
import { createHash } from "node:crypto";
import { join, relative, sep } from "node:path";
import { inside, sha256 } from "./paths";
import { canonicalStaging, parseStagingRecord, type H1FragmentRecord, type H1SourceRecord, type H1ReportCardRecord } from "./h1-staging-schema";

const FILE_MAX = 64 * 1024 * 1024, TOTAL_MAX = 512 * 1024 * 1024, RECORD_MAX = 100000;
const HASH = /^[a-f0-9]{64}$/, GIT = /^[a-f0-9]{40}$/;
const FORMATS: Record<string, H1SourceRecord["sourceFormat"]> = {
  "zzzteph/bugbounty-monitor": "h1_json", "ramosslyz/hackerone_reports_downloader": "h1_json",
  "zeroc00I/AllVideoPocsFromHackerOne": "h1_json",
  "AndyYSWoo/CS269I-Cybersecurity": "h1_json", "tamilanmkv/HackeroneAllDIsclosedRepots": "h1_json",
  "ajaysenr/HackerOne-Disclosed-Reports": "converted_markdown", "aldaor/HackerOneReports": "historical_text",
};
type Range = { start: number; end: number; content?: number; contentBearing?: boolean };
interface Member { path: string; id: string; sha: string; size: number; index: number }
interface Group { directory: string; repository: string; commit: string; treeSha: string; manifestPath: string; manifestSha256: string; format: H1SourceRecord["sourceFormat"]; members: Map<string, Member> }
interface Batch { group: Group; rows: { member: Member; raw: Buffer | null }[] }
interface SectionProof { section: Buffer; sha256: string; contentBearing?: boolean; linePrefix?: Uint32Array }
interface JsonSectionProof extends SectionProof { kind: H1FragmentRecord["sectionKind"]; contentBearing: boolean }
interface Verified {
  record: H1SourceRecord; encoded: string; raw: Buffer; payload: Record<string, unknown> | null; prefix: string; publicFlag: boolean | null;
  ranges: Partial<Record<H1FragmentRecord["sectionKind"], Range[]>>; metadata: Record<string, string[]>;
  jsonSections?: Map<string, JsonSectionProof>; rawSection?: SectionProof;
}
function invalid(code: string): never { throw new Error("H1 staging source proof: " + code); }
function object(value: any): boolean { return value !== null && typeof value === "object" && !Array.isArray(value); }
function scalar(value: string): boolean {
  for (let i = 0; i < value.length; i++) { const c = value.charCodeAt(i); if (c >= 0xd800 && c <= 0xdbff) { const low = value.charCodeAt(++i); if (!(low >= 0xdc00 && low <= 0xdfff)) return false; } else if (c >= 0xdc00 && c <= 0xdfff) return false; }
  return true;
}
function utf8(bytes: Uint8Array): string { try { return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes); } catch { return invalid("invalid-UTF8-source"); } }
function json(bytes: Uint8Array): any { try { return JSON.parse(utf8(bytes).replace(/^\uFEFF/, "")); } catch { return invalid("malformed-source-JSON"); } }
function path(value: unknown): string { if (typeof value !== "string" || !value || value.length > 4096) invalid("invalid-project-path"); try { return inside(value); } catch { return invalid("outside-or-symlinked-project-path"); } }
function child(base: string, file: string): boolean { const rel = relative(base, file); return Boolean(rel) && rel !== ".." && !rel.startsWith(".." + sep) && !rel.startsWith(sep); }
function filenameId(repository: string, value: unknown): string {
  if (typeof value !== "string" || value.length > 2048) return invalid("invalid-source-member-path");
  const expression = repository === "zzzteph/bugbounty-monitor" ? /^reports\/(?:[A-Za-z0-9_-]+\/){0,7}([1-9][0-9]{0,63})\.json$/ :
    repository === "ramosslyz/hackerone_reports_downloader" ? /^json_reports\/report_([1-9][0-9]{0,63})\.json$/ :
    ["zeroc00I/AllVideoPocsFromHackerOne", "tamilanmkv/HackeroneAllDIsclosedRepots"].includes(repository) ? /^jsonReports\/([1-9][0-9]{0,63})\.json$/ :
    repository === "AndyYSWoo/CS269I-Cybersecurity" ? /^data\/json\/reports\/([1-9][0-9]{0,63})\.json$/ :
    repository === "ajaysenr/HackerOne-Disclosed-Reports" ? /^reports\/([1-9][0-9]{0,63})\.md$/ : /^(?:[A-Za-z0-9_-]+\/){0,8}([1-9][0-9]{0,63})\.txt$/;
  const match = expression.exec(value); if (!match) invalid("source-path-format-mismatch"); return match[1];
}
function bodyBytes(row: any, member: Member): Buffer | null {
  if (!object(row) || row.path !== member.path || row.gitBlobSha1 !== member.sha || row.expectedBytes !== undefined && row.expectedBytes !== member.size || row.index !== undefined && row.index !== member.index) invalid("batch-manifest-member-mismatch");
  if (typeof row.body !== "string") { if (row.withheld === true && row.actualGitBlobSha1 === member.sha) return null; return invalid("source-body-unavailable"); }
  if (!scalar(row.body)) invalid("invalid-source-scalar"); const raw = Buffer.from(row.body);
  if (raw.length !== member.size || createHash("sha1").update(`blob ${raw.length}\0`).update(raw).digest("hex") !== member.sha) invalid("source-byte-or-Git-blob-mismatch");
  return raw;
}
function lines(raw: Buffer): { text: string; start: number; end: number }[] {
  let start = 0; return (utf8(raw).match(/[^\n]*\n|[^\n]+$/g) ?? []).map(text => { const value = { text: text.replace(/\r?\n$/, ""), start, end: start + Buffer.byteLength(text) }; start = value.end; return value; });
}
function onlyLinks(value: string): boolean {
  const nonempty = value.split(/\r?\n/).map(line => line.trim()).filter(Boolean); if (!nonempty.length) return false;
  // Closed "Please check:" and "See <URL>" introductions are references, not technical prose.
  nonempty[0] = nonempty[0].replace(/^please[ \t]+check[ \t]*:[ \t]*/i, "")
    .replace(/^see[ \t]+(?=(?:https?:\/\/|<https?:\/\/|\[[^\]]*\]\(https?:\/\/))/i, "");
  if (!nonempty[0]) nonempty.shift();
  return nonempty.length > 0 && nonempty.every(line => { const clean = line.replace(/^(?:[-*>]|[0-9]+\.)\s+/, ""), link = /^\[[^\]]*\]\((https?:\/\/[^\s)]+)\)$/.exec(clean)?.[1] ?? /^<(https?:\/\/[^\s<>]+)>$/.exec(clean)?.[1] ?? clean;
    if (!/^https?:\/\/\S+$/.test(link)) return false; try { return ["http:", "https:"].includes(new URL(link).protocol); } catch { return false; } });
}
function jsonPayload(raw: Buffer, reportId: string, flatOnly = false): { payload: any; prefix: string; flag: boolean | null } {
  let payload = json(raw); const stack: { value: any; depth: number }[] = [{ value: payload, depth: 0 }]; let nodes = 0;
  while (stack.length) { const { value, depth } = stack.pop()!; if (++nodes > 200000 || depth > 64) invalid("source-JSON-structure-bound");
    if (typeof value === "string" && !scalar(value) || typeof value === "number" && !Number.isFinite(value)) invalid("invalid-source-scalar");
    if (value && typeof value === "object") for (const child of Object.values(value)) stack.push({ value: child, depth: depth + 1 }); }
  let prefix = ""; if (!flatOnly && object(payload?.report)) { payload = payload.report; prefix = "/report"; }
  if (!object(payload) || !["string", "number"].includes(typeof payload.id) || typeof payload.id === "number" && !Number.isSafeInteger(payload.id) || String(payload.id) !== reportId) invalid("raw-report-ID-mismatch");
  return { payload, prefix, flag: payload.public === false || payload.publicly_disclosed === false ? false : payload.public === true || payload.publicly_disclosed === true ? true : null };
}
function strings(...values: unknown[]): string[] { return values.filter((value): value is string => typeof value === "string"); }
function cwes(...values: unknown[]): string[] { return values.flatMap(value => typeof value === "string" ? (value.match(/\bCWE-[1-9][0-9]*\b/gi) ?? []).map(id => id.toUpperCase()) : Array.isArray(value) ? cwes(...value) : []); }
function convertedContent(value: string): string {
  const text = value.trim();
  return /^(?:\*No program summary available\.\*|>\s*\*No official summary provided by the program\.\*|\*No vulnerability information available\.\*|see title\.?|n\/a|none|-|—)$/i.test(text) ||
    /^(`{3,}|~{3,})\s+\1$/.test(text) ? "" : text;
}
function contentBearing(value: string): boolean { return Boolean(convertedContent(value)) && !onlyLinks(value); }
function fenceMarker(text: string, current: string | null): string | null | undefined {
  const match = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(text);
  if (!match) return undefined;
  if (current) return match[1][0] === current[0] && match[1].length >= current.length && !match[2].trim() ? null : current;
  return match[1][0] === "`" && match[2].includes("`") ? undefined : match[1];
}
function markdown(raw: Buffer, reportId: string): { metadata: Record<string, string[]>; ranges: Verified["ranges"]; details: string; summary: string } {
  const sourceLines = lines(raw), metadata: Record<string, string[]> = {}, ranges: Verified["ranges"] = { metadata: [] };
  const names: Record<string, string> = { Program: "program", Severity: "severity", Weakness: "weaknessLabel", Disclosed: "disclosedAt", "CVE IDs": "cveIds", "Report ID": "reportId",
    Bounty: "bounty", Votes: "votes", Reporter: "reporter", Asset: "asset", Reported: "reportedAt", Resolution: "resolution" };
  let fence: string | null = null, summary: { start: number; content: number } | undefined, details: { start: number; content: number } | undefined;
  let headerOpen = true, headerEnd = 0, headerField = false;
  for (const line of sourceLines) {
    const marker = fenceMarker(line.text, fence);
    if (marker !== undefined) { fence = marker; headerOpen = false; continue; } if (fence) continue;
    if (!summary && !details && /^ {0,3}##\s+Program Summary\s*#*\s*$/i.test(line.text)) summary = { start: line.start, content: line.end };
    if (!details && /^ {0,3}##\s+Vulnerability Details\s*#*\s*$/i.test(line.text)) details = { start: line.start, content: line.end };
    if (details || summary) { headerOpen = false; continue; }
    if (!headerOpen) continue;
    const title = /^\uFEFF? {0,3}#\s+(.+?)\s*#*\s*$/.exec(line.text)?.[1];
    const reportHeader = /^(?:\*\*)?(?:Report URL|Report Link|ReportLink|Report)(?:\*\*)?\s*:\s*(?:\*\*)?\s*https:\/\/hackerone\.com\/reports\/([1-9][0-9]*)\s*$/i.exec(line.text);
    const cell = /^\|\s*\*\*([^*]+)\*\*\s*\|\s*(.*?)\s*\|\s*$/.exec(line.text), key = cell && Object.hasOwn(names, cell[1]) ? names[cell[1]] : undefined;
    if (title && !metadata.title) {
      for (const link of title.matchAll(/\]\(https:\/\/hackerone\.com\/reports\/([1-9][0-9]*)\)/g)) if (link[1] !== reportId) invalid("converted-report-ID-mismatch");
      metadata.title = [title, title.replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")];
    } else if (reportHeader) {
      if (reportHeader[1] !== reportId) invalid("converted-report-ID-mismatch");
    } else if (cell && key) {
      const display = cell[2].replace(/\[([^\]]+)\]\([^)]*\)/g, "$1");
      if (key === "reportId") { const link = /^\[([1-9][0-9]*)\]\(https:\/\/hackerone\.com\/reports\/([1-9][0-9]*)\)$/.exec(cell[2]);
        if (link ? link[1] !== reportId || link[2] !== reportId : cell[2] !== reportId) invalid("converted-report-ID-mismatch"); }
      metadata[key] = [cell[2], display];
    } else if (!line.text.trim() || /^\|\s*\|\s*\|\s*$/.test(line.text) || /^\|\s*:?-{3,}:?\s*\|\s*:?-{3,}:?\s*\|\s*$/.test(line.text)) {
      headerEnd = line.end; continue;
    } else { headerOpen = false; continue; }
    headerField = true; headerEnd = line.end; ranges.metadata!.push({ start: line.start, end: line.end });
  }
  // Only a contiguous, recognized initial header may include table scaffolding and blank lines.
  if (headerField) ranges.metadata!.push({ start: 0, end: headerEnd });
  const summaryText = convertedContent(summary ? raw.subarray(summary.content, details?.start ?? raw.length).toString("utf8") : "");
  const detailsText = convertedContent(details ? raw.subarray(details.content).toString("utf8") : "");
  for (const [kind, section, end, text] of [
    ["converted_program_summary", summary, details?.start ?? raw.length, summaryText],
    ["converted_details", details, raw.length, detailsText],
  ] as const) {
    if (!section) continue;
    const range = { start: section.start, content: section.content, end, contentBearing: contentBearing(text) };
    ranges[kind] = [range];
    // Missing sections remain provable as metadata, never as technical support.
    if (!range.contentBearing) ranges.metadata!.push(range);
  }
  return { metadata, ranges, summary: summaryText, details: detailsText };
}
function historical(raw: Buffer, reportId: string): { metadata: Record<string, string[]>; ranges: Verified["ranges"]; summary: string } {
  const allowed = ["ReportLink", "WeaknessName", "Reporter", "ReportedTo", "BountyAmount", "Severity", "State", "DateOfDisclosure"], fields: Record<string, string> = {}; let content: number | undefined;
  for (const [index, line] of lines(raw).entries()) { if (index > 32 || line.start > 16384) invalid("historical-header-bound"); const text = index === 0 ? line.text.replace(/^\uFEFF/, "") : line.text;
    if (text === "Summary:") { content = line.end; break; } if (!text.trim()) continue; const colon = text.indexOf(":"); if (colon < 0) invalid("historical-header-shape"); const key = text.slice(0, colon);
    if (!allowed.includes(key) || Object.hasOwn(fields, key)) invalid("historical-header-shape"); fields[key] = text.slice(colon + 1); }
  if (content === undefined || allowed.some(key => !Object.hasOwn(fields, key)) || fields.ReportLink.trim() !== `https://hackerone.com/reports/${reportId}`) invalid("historical-report-ID-or-header-mismatch");
  const summary = raw.subarray(content).toString("utf8"); let title: string | undefined, fence: string | null = null;
  for (const line of summary.split(/\r?\n/)) { const marker = fenceMarker(line, fence); if (marker !== undefined) { fence = marker; continue; }
    if (!fence) { title = /^#\s+(.+?)\s*#*\s*$/.exec(line)?.[1]; if (title) break; } }
  const available = contentBearing(summary);
  const range = { start: content, content, end: raw.length, contentBearing: available };
  return { metadata: { title: title ? [title] : [], program: [fields.ReportedTo, fields.ReportedTo.trim()], disclosedAt: [fields.DateOfDisclosure, fields.DateOfDisclosure.trim()], severity: [fields.Severity, fields.Severity.trim()], weaknessLabel: [fields.WeaknessName, fields.WeaknessName.trim()], cweIds: cwes(...Object.values(fields), summary) },
    ranges: { metadata: [{ start: 0, end: content }, ...(!available ? [range] : [])], historical_summary: [range] }, summary: convertedContent(summary) };
}

function describeSource(record: H1SourceRecord, raw: Buffer): Verified {
  if (!Object.hasOwn(FORMATS, record.locator.repository) || FORMATS[record.locator.repository] !== record.sourceFormat || filenameId(record.locator.repository, record.locator.path) !== record.reportId) invalid("source-repository-format-or-path-mismatch");
  if (!Buffer.isBuffer(raw) || raw.length > FILE_MAX || record.sourceSha256 !== sha256(raw) || record.sourceBytes !== raw.length) invalid("source-body-SHA-or-size-mismatch");
  if (createHash("sha1").update(`blob ${raw.length}\0`).update(raw).digest("hex") !== record.locator.gitBlobSha1) invalid("source-byte-or-Git-blob-mismatch");
  const verified: Verified = { record, encoded: canonicalStaging(record), raw, payload: null, prefix: "", publicFlag: null, ranges: {}, metadata: {} }; let description = "", summary = "";
  if (record.sourceFormat === "h1_json") {
    const strictMirror = ["zeroc00I/AllVideoPocsFromHackerOne", "AndyYSWoo/CS269I-Cybersecurity", "tamilanmkv/HackeroneAllDIsclosedRepots"].includes(record.locator.repository);
    const value = jsonPayload(raw, record.reportId, strictMirror); verified.payload = value.payload; verified.prefix = value.prefix; const p = value.payload;
    verified.publicFlag = strictMirror && value.flag !== false ? p.public === true ? true : null : value.flag;
    verified.metadata = { title: strings(p.title), program: strings(p.team?.handle, p.team?.name, p.team?.profile?.name), disclosedAt: strings(p.disclosed_at, p.disclosedAt), severity: strings(p.severity_rating, p.severity?.rating), weaknessLabel: strings(p.weakness?.name), cweIds: cwes(p.cwe_ids, p.weakness?.cwe_id, p.weakness?.cwe_ids, p.weakness?.external_id) };
    description = typeof p.vulnerability_information === "string" ? p.vulnerability_information : typeof p.vulnerabilityInformation === "string" ? p.vulnerabilityInformation : "";
    summary = Array.isArray(p.summaries) ? p.summaries.flatMap((s: any) => typeof s?.content === "string" && s.content.trim() ? [s.content] : []).join("\n") : "";
  } else if (record.sourceFormat === "converted_markdown") { const value = markdown(raw, record.reportId); verified.metadata = value.metadata; verified.ranges = value.ranges; description = value.details; summary = value.summary; }
  else { const value = historical(raw, record.reportId); verified.metadata = value.metadata; verified.ranges = value.ranges; summary = value.summary; }
  // Explicit identifiers in these original fields are source-stated labels, never taxonomy inference.
  verified.metadata.cweIds = cwes(...Object.values(verified.metadata), description, summary);
  if (record.sourcePublicFlag !== verified.publicFlag) invalid("source-public-flag-mismatch");
  if (verified.publicFlag === false ? record.contentAvailability !== "private_explicit" : record.contentAvailability === "private_explicit") invalid("explicit-private-availability-mismatch");
  if (record.contentAvailability === "description_present" && (!contentBearing(description) || record.sourceFormat === "h1_json" && verified.publicFlag !== true) ||
    record.contentAvailability === "summary_only" && (!contentBearing(summary) || record.sourceFormat === "h1_json" && verified.publicFlag !== true) ||
    record.contentAvailability === "external_reference_only" && !onlyLinks(description.trim() ? description : summary)) invalid("source-content-availability-upgrade");
  for (const [key, value] of Object.entries(record.sourceMetadata)) {
    if (key === "cweIds") { const known = new Set(verified.metadata.cweIds ?? cwes(...(verified.metadata.weaknessLabel ?? []))); if ((value as string[]).some(id => !known.has(id))) invalid("invented-source-metadata"); }
    else if (value !== null && !(verified.metadata[key] ?? []).includes(value as string)) invalid("invented-source-metadata");
  }
  return verified;
}
export const H1_TECHNICAL_FACT_FIELDS = ["affectedVersions", "rootCause", "preconditions", "actors", "trustBoundary", "operation", "discoveryMethod", "sourceReproduction", "sourceProof", "sourceImpact", "sourceMitigation", "sourceFalsePositiveNotes"] as const;
const NONTECHNICAL_AVAILABILITY: Readonly<Record<string, true>> = { metadata_only: true, private_explicit: true, external_reference_only: true };

/** Every technical citation must carry content, including records already labelled metadata. */
export function verifyH1TechnicalFactEvidence(card: H1ReportCardRecord, fragments: ReadonlyMap<string, H1FragmentRecord>, sources: ReadonlyMap<string, H1SourceRecord>): void {
  const aliases = new Map<string, H1FragmentRecord | undefined>();
  for (const entry of card.evidence) aliases.set(entry.key, fragments.get(entry.fragmentId));
  for (const name of H1_TECHNICAL_FACT_FIELDS) {
    const fact = card.facts[name]; if (fact.value === null) continue;
    if (NONTECHNICAL_AVAILABILITY[card.contentAvailability] || !fact.evidenceKeys.length) invalid("technical-fact-content-required");
    for (const key of fact.evidenceKeys) {
      const fragment = aliases.get(key), source = fragment && sources.get(fragment.sourceId);
      if (!fragment || !source || fragment.reportId !== card.reportId || source.reportId !== card.reportId || !card.sourceIds.includes(source.sourceId) ||
        fragment.sectionKind === "metadata" || fragment.excerptBytes < 1 || NONTECHNICAL_AVAILABILITY[source.contentAvailability] ||
        source.sourcePublicFlag === false || source.sourceFormat === "h1_json" && source.sourcePublicFlag !== true) invalid("technical-fact-content-required");
    }
  }
}

function jsonFragmentSection(fragment: H1FragmentRecord, source: Verified): JsonSectionProof {
  if (fragment.coordinateSpace !== "json-string-utf8" || !fragment.sectionPointer.startsWith(source.prefix + "/")) invalid("fragment-coordinate-space-mismatch");
  const pointer = fragment.sectionPointer.slice(source.prefix.length); let kind: H1FragmentRecord["sectionKind"] | undefined;
  if (["/vulnerability_information", "/vulnerabilityInformation"].includes(pointer)) kind = "description";
  const summary = /^\/summaries\/(0|[1-9][0-9]*)\/content$/.exec(pointer);
  if (summary) {
    const summaries = source.payload?.summaries;
    const entry: unknown = Array.isArray(summaries) ? summaries[Number(summary[1])] : undefined;
    const category = entry !== null && typeof entry === "object" && "category" in entry ? entry.category : undefined;
    kind = category === "team" ? "team_summary" : category === "researcher" ? "researcher_summary" : "unknown_summary";
  }
  if (/^\/(?:title|url|disclosed_at|disclosedAt|severity_rating|severity\/rating|weakness\/(?:name|cwe_id)|(?:cwe_ids|weakness\/cwe_ids)\/(?:0|[1-9][0-9]*)|team\/(?:handle|name|profile\/name))$/.test(pointer)) kind = "metadata";
  if (!kind || source.publicFlag !== true && kind !== "metadata") invalid("fragment-section-kind-or-public-policy");
  const previous = source.jsonSections?.get(pointer);
  if (previous) return previous;
  let value: unknown = source.payload;
  for (const key of pointer.slice(1).split("/").map(key => key.replaceAll("~1", "/").replaceAll("~0", "~"))) {
    if (!value || typeof value !== "object" || !Object.hasOwn(value, key)) invalid("fragment-pointer-unavailable");
    value = Reflect.get(value, key);
  }
  if (typeof value !== "string" || !scalar(value)) invalid("fragment-pointer-not-scalar-string");
  const section = Buffer.from(value);
  const checked: JsonSectionProof = { kind, section, sha256: sha256(section), contentBearing: contentBearing(value) };
  (source.jsonSections ??= new Map()).set(pointer, checked);
  return checked;
}

const CONVERTED_SECTION_KINDS = ["converted_program_summary", "converted_details", "historical_summary"] as const;
function unavailableConvertedSpan(fragment: H1FragmentRecord, source: Verified): Range | undefined {
  for (const kind of CONVERTED_SECTION_KINDS) for (const range of source.ranges[kind] ?? []) {
    if (fragment.startByte < range.start || fragment.endByte > range.end) continue;
    const content = source.raw.subarray(Math.max(fragment.startByte, range.content ?? range.start), fragment.endByte).toString("utf8");
    if (!contentBearing(content)) return range;
  }
  return undefined;
}

/** Sparse prefix counts avoid rescanning an entire section for every fragment. */
function sectionLine(proof: SectionProof, offset: number): number {
  const width = 4096;
  if (!proof.linePrefix) {
    const prefix = new Uint32Array(Math.ceil(proof.section.length / width) + 1);
    let count = 0;
    for (let start = 0, block = 0; start < proof.section.length; start += width, block++) {
      prefix[block] = count;
      const end = Math.min(start + width, proof.section.length);
      for (let index = start; index < end; index++) if (proof.section[index] === 10) count++;
    }
    prefix[prefix.length - 1] = count;
    proof.linePrefix = prefix;
  }
  const block = Math.floor(offset / width);
  let count = proof.linePrefix[block];
  for (let index = block * width; index < offset; index++) if (proof.section[index] === 10) count++;
  return count + 1;
}

function checkFragment(fragment: H1FragmentRecord, source: Verified): void {
  if (fragment.sourceId !== source.record.sourceId || fragment.reportId !== source.record.reportId || fragment.sourceSha256 !== source.record.sourceSha256) invalid("fragment-source-not-verified");
  let proof: SectionProof, contentStart = fragment.startByte, metadataProjection = false;
  if (source.record.sourceFormat === "h1_json") {
    const original = jsonFragmentSection(fragment, source);
    proof = original;
    if (fragment.sectionKind !== original.kind) {
      if (fragment.sectionKind !== "metadata" || original.kind === "metadata") invalid("fragment-section-kind-or-public-policy");
      metadataProjection = true;
    }
    if (fragment.sectionKind !== "metadata" && !original.contentBearing) invalid("fragment-content-unavailable");
  } else {
    const pointer = source.record.sourceFormat === "converted_markdown" ? "raw-markdown" : "raw-text";
    const range = (source.ranges[fragment.sectionKind] ?? []).find(range => fragment.startByte >= range.start && fragment.endByte <= range.end)
      ?? (fragment.sectionKind === "metadata" ? unavailableConvertedSpan(fragment, source) : undefined);
    if (fragment.coordinateSpace !== "raw-source-utf8" || fragment.sectionPointer !== pointer || !range) invalid("fragment-converted-range-or-kind");
    if (fragment.sectionKind !== "metadata" && !range.contentBearing) invalid("fragment-converted-content-unavailable");
    if (fragment.sectionKind !== "metadata") contentStart = Math.max(fragment.startByte, range.content ?? range.start);
    proof = source.rawSection ??= { section: source.raw, sha256: source.record.sourceSha256 };
  }
  const section = proof.section;
  if (proof.sha256 !== fragment.sectionSha256 || fragment.endByte > section.length ||
    fragment.startByte < section.length && (section[fragment.startByte] & 0xc0) === 0x80 || fragment.endByte < section.length && (section[fragment.endByte] & 0xc0) === 0x80) invalid("fragment-section-hash-or-UTF8-span");
  const excerpt = section.subarray(fragment.startByte, fragment.endByte); if (excerpt.length !== fragment.excerptBytes || sha256(excerpt) !== fragment.excerptSha256 || fragment.text !== null && !excerpt.equals(Buffer.from(fragment.text))) invalid("fragment-exact-excerpt-mismatch");
  if (metadataProjection && contentBearing(excerpt.toString("utf8"))) invalid("fragment-metadata-projection-requires-unavailable-content");
  if (fragment.sectionKind !== "metadata" && !contentBearing(section.subarray(contentStart, fragment.endByte).toString("utf8"))) invalid("fragment-content-unavailable");
  if (fragment.lineStart !== null &&
    (fragment.lineStart !== sectionLine(proof, fragment.startByte) || fragment.lineEnd !== sectionLine(proof, Math.max(fragment.startByte, fragment.endByte - 1)))) invalid("fragment-line-coordinates-mismatch");
}
function portableSource(input: H1SourceRecord, raw: Buffer): Verified {
  const source = parseStagingRecord(input); if (source.recordType !== "h1.source") invalid("source-record-required");
  return describeSource(source, raw);
}
/** Pure byte/field checks only. The caller separately binds the copied manifest and review. */
export function verifyPortableStagingSource(source: H1SourceRecord, raw: Buffer): void { portableSource(source, raw); }
/** Pure exact-section proof against copied bytes, without reading original paths or caches. */
export function verifyPortableStagingFragment(source: H1SourceRecord, input: H1FragmentRecord, raw: Buffer): void {
  const fragment = parseStagingRecord(input); if (fragment.recordType !== "h1.fragment") invalid("fragment-record-required");
  checkFragment(fragment, portableSource(source, raw));
}

/** Fully verifies one owned source snapshot and every independently bound fragment. */
export function verifyPortableStagingSourceFragments(source: H1SourceRecord, fragments: readonly H1FragmentRecord[], raw: Buffer): Buffer {
  if (!Buffer.isBuffer(raw) || raw.length > FILE_MAX) invalid("file-bound-or-nonregular-source");
  if (!Array.isArray(fragments) || fragments.length > 200000) invalid("fragment-count-bound");
  const owned = Buffer.from(raw), verified = portableSource(source, owned);
  for (const input of fragments) {
    const fragment = parseStagingRecord(input);
    if (fragment.recordType !== "h1.fragment") invalid("fragment-record-required");
    checkFragment(fragment, verified);
  }
  return owned;
}

/** Read-only mechanical binding to snapshot bytes. Admission MUST finish with assertUnchanged(). */
export class StagingSourceCatalog {
  readonly snapshotDigest: string;
  #declared = new Set<string>(); #bound = new Map<string, { hash: string; size: number }>(); #total = 0; #retainedBytes = 0;
  #batches = new Map<string, Batch>(); #verified = new Map<string, Verified>();
  get declaredReportIds(): ReadonlySet<string> { return new Set(this.#declared); }
  constructor(snapshotPath = "research/corpus/hackerone/raw-download-latest.json") {
    const pointer = json(this.#read(snapshotPath)); if (!object(pointer) || pointer.schemaVersion !== 1 || typeof pointer.artifact !== "string" || !HASH.test(pointer.sha256)) invalid("invalid-snapshot-pointer");
    const artifact = json(this.#read(pointer.artifact, pointer.sha256)); this.snapshotDigest = pointer.sha256;
    Object.defineProperty(this, "snapshotDigest", { value: pointer.sha256, writable: false, configurable: false, enumerable: true });
    if (!object(artifact) || artifact.schemaVersion !== 1 || !Array.isArray(artifact.sourceGroups) || !artifact.sourceGroups.length || artifact.sourceGroups.length > 16) invalid("invalid-raw-snapshot-groups");
    let sourceCount = 0, rowCount = 0, batchCount = 0; const directories = new Set<string>();
    for (const declared of artifact.sourceGroups) {
      if (!object(declared) || !Object.hasOwn(FORMATS, declared.repository) || !GIT.test(declared.commit) || !GIT.test(declared.treeSha) || !HASH.test(declared.manifestSha256) || !Array.isArray(declared.batchProofs)) invalid("unapproved-or-unpinned-source-group");
      batchCount += declared.batchProofs.length; if (batchCount > RECORD_MAX) invalid("batch-count-bound");
      const directory = path(declared.directory), manifestPath = path(declared.manifestPath); if (directories.has(directory) || !child(directory, manifestPath)) invalid("source-group-path-binding"); directories.add(directory);
      const manifest = json(this.#read(manifestPath, declared.manifestSha256));
      if (!object(manifest) || manifest.schemaVersion !== 1 || manifest.repository !== declared.repository || manifest.commit !== declared.commit || manifest.treeSha !== declared.treeSha || manifest.truncated !== false || !Array.isArray(manifest.files)) invalid("source-manifest-pin-mismatch");
      sourceCount += manifest.files.length; if (sourceCount > RECORD_MAX) invalid("source-count-bound");
      const group: Group = { directory, repository: declared.repository, commit: declared.commit, treeSha: declared.treeSha, manifestPath, manifestSha256: declared.manifestSha256, format: FORMATS[declared.repository], members: new Map() };
      for (const [index, file] of manifest.files.entries()) {
        if (!object(file) || file.type !== "blob" || !GIT.test(file.sha) || !Number.isSafeInteger(file.size) || file.size < 0 || file.size > FILE_MAX || group.members.has(file.path)) invalid("invalid-manifest-member");
        const id = filenameId(group.repository, file.path); group.members.set(file.path, { path: file.path, id, sha: file.sha, size: file.size, index });
      }
      for (const proof of declared.batchProofs) {
        if (!object(proof) || !HASH.test(proof.sha256)) invalid("invalid-batch-proof"); const batchPath = path(proof.path);
        if (!child(join(directory, "batches"), batchPath) || this.#batches.has(batchPath)) invalid("batch-path-binding");
        const rows = this.#rows(this.#read(batchPath, proof.sha256)); rowCount += rows.length; if (rowCount > RECORD_MAX || proof.rows !== undefined && proof.rows !== rows.length) invalid("batch-row-count-bound-or-mismatch");
        const members = rows.map(row => { const member = group.members.get(row?.path); if (!member) return invalid("batch-source-not-in-manifest"); const raw = bodyBytes(row, member);
          this.#retainedBytes += raw?.length ?? 0; if (this.#retainedBytes > TOTAL_MAX) invalid("retained-source-byte-bound");
          this.#declared.add(member.id); return { member, raw }; });
        this.#batches.set(batchPath, { group, rows: members });
      }
    }
  }
  #read(value: string, expected?: string): Buffer {
    const file = path(value); let fd: number | undefined;
    try { fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW); const stat = fstatSync(fd); if (!stat.isFile() || stat.size > FILE_MAX) return invalid("file-bound-or-nonregular-source");
      const raw = Buffer.alloc(stat.size + 1); let length = 0; while (length < raw.length) { const count = readSync(fd, raw, length, raw.length - length, null); if (!count) break; length += count; }
      if (length !== stat.size) return invalid("source-file-changed-during-read"); const bytes = raw.subarray(0, length), hash = sha256(bytes), previous = this.#bound.get(file);
      if (expected !== undefined && hash !== expected || previous && (previous.hash !== hash || previous.size !== length)) return invalid("bound-source-file-drift");
      if (!previous) { if (this.#total + length > TOTAL_MAX) return invalid("total-source-byte-bound"); this.#total += length; this.#bound.set(file, { hash, size: length }); } return bytes;
    } catch (error) { if (error instanceof Error && error.message.startsWith("H1 staging source proof:")) throw error; return invalid("source-file-unavailable"); }
    finally { if (fd !== undefined) closeSync(fd); }
  }
  #rows(raw: Buffer): any[] { const result = utf8(raw).split("\n").filter(line => line.trim()).map(line => json(Buffer.from(line))); if (result.length > RECORD_MAX) invalid("batch-row-bound"); return result; }
  verifySource(input: H1SourceRecord): void {
    const record = parseStagingRecord(input) as H1SourceRecord; if (record.recordType !== "h1.source") invalid("source-record-required"); const encoded = canonicalStaging(record), old = this.#verified.get(record.sourceId);
    if (old?.encoded === encoded) return;
    const locator = record.locator, batchPath = path(locator.batchPath), batch = this.#batches.get(batchPath), entry = batch?.rows[locator.recordIndex];
    if (!batch || !entry?.raw) invalid("source-locator-row-unavailable"); const { group } = batch;
    if (locator.repository !== group.repository || locator.commit !== group.commit || locator.treeSha !== group.treeSha || path(locator.manifestPath) !== group.manifestPath || locator.manifestSha256 !== group.manifestSha256 ||
      locator.path !== entry.member.path || locator.gitBlobSha1 !== entry.member.sha || record.reportId !== entry.member.id || record.sourceFormat !== group.format) invalid("source-locator-provenance-mismatch");
    this.#verified.set(record.sourceId, describeSource(record, entry.raw));
  }
  verifyFragment(input: H1FragmentRecord): void {
    const fragment = parseStagingRecord(input) as H1FragmentRecord; if (fragment.recordType !== "h1.fragment") invalid("fragment-record-required"); const source = this.#verified.get(fragment.sourceId);
    if (!source) invalid("fragment-source-not-verified");
    checkFragment(fragment, source);
  }
  /** Explicit export-only projection; byte verification never silently reclassifies evidence. */
  reclassifyUnavailableFragment(input: H1FragmentRecord): H1FragmentRecord | null {
    const fragment = parseStagingRecord(input); if (fragment.recordType !== "h1.fragment") invalid("fragment-record-required");
    const source = this.#verified.get(fragment.sourceId); if (!source) invalid("fragment-source-not-verified");
    if (fragment.sectionKind === "metadata") return null;
    if (source.record.sourceFormat === "h1_json") {
      const original = jsonFragmentSection(fragment, source);
      if (original.kind !== fragment.sectionKind) invalid("fragment-section-kind-or-public-policy");
      if (contentBearing(original.section.subarray(fragment.startByte, fragment.endByte).toString("utf8"))) return null;
      const projected = { ...fragment, sectionKind: "metadata" as const };
      checkFragment(projected, source);
      return parseStagingRecord(projected) as H1FragmentRecord;
    }
    const range = source.ranges[fragment.sectionKind]?.find(range => fragment.startByte >= range.start && fragment.endByte <= range.end);
    if (!range || contentBearing(source.raw.subarray(Math.max(fragment.startByte, range.content ?? range.start), fragment.endByte).toString("utf8"))) return null;
    const converted = { ...fragment, sectionKind: "metadata" as const };
    checkFragment(converted, source);
    return parseStagingRecord(converted) as H1FragmentRecord;
  }
  /** Protect every pinned raw input when an explicit compatibility export chooses its destination. */
  assertExportDisjoint(directory: string): void {
    const output = path(directory);
    for (const file of this.#bound.keys()) if (file === output || child(output, file)) invalid("export-overlaps-source-input");
    for (const { group } of this.#batches.values()) if (output === group.directory || child(group.directory, output) || child(output, group.directory)) invalid("export-overlaps-source-input");
  }
  assertUnchanged(): void { for (const [file, bound] of this.#bound) this.#read(file, bound.hash); }
}

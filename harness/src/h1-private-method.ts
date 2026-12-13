import { loadReviewedH1Bundle, type VerifiedH1Bundle } from "./h1-reviewed-bundle";
import { renderPrivateH1Skill } from "./h1-private-skill";
import { canonicalStaging, parseStagingRecord, type H1MethodCandidateRecord, type H1SourceRecord, type H1FragmentRecord } from "./h1-staging-schema";
import { sha256 } from "./paths";
import { assertH1PortableSnapshotBounds, decodeH1ReviewedSubset } from "./h1-reviewed-evidence";
import { canonical } from "./skill-review";

export type PrivateH1MethodFocus = "overview" | "reproduction" | "conditions" | "impact";
export interface PrivateH1MethodOptions { manifestPath: string; sha256: string; methodIds: string[]; bodyAccess?: "metadata-only" | "private-reference"; verifiedBundle?: VerifiedH1Bundle }
export interface PrivateH1MethodReadInput { reportId: string; methodId: string; focus?: PrivateH1MethodFocus; cursor?: string; maxBytes?: number }
export interface PrivateH1MethodSearchInput { query: string; limit?: number; maxBytes?: number; reportIds?: string[]; isEligible?: (sourceReportId: string) => boolean }
export interface PrivateH1PortableRecords { recordMerkleRoot: string; records: readonly { record: unknown }[]; privateSkills?: readonly { methodId: string; raw: Buffer }[] }
interface Atom { pointer: string; value: unknown; unknown?: boolean }
interface ViewContext { bundleSha256: string; recordMerkleRoot: string; methods: ReadonlyMap<string, H1MethodCandidateRecord>; sources: ReadonlyMap<string, H1SourceRecord>; fragments: ReadonlyMap<string, H1FragmentRecord>; skillHashes: ReadonlyMap<string, string> }
const BASIS = "operator-approved-derived-method", USE = "private-public-reference-only", TRUST = "untrusted-reference-data", REVIEW = "operator-declared-not-identity-attested";
function fail(message: string): never { throw new Error("Private HackerOne method: " + message); }
function methodId(value: unknown): string { if (typeof value !== "string" || !/^mth_[a-f0-9]{16}$/.test(value)) fail("invalid canonical method ID"); return value; }
function reportId(value: unknown): string { if (typeof value !== "string" || !/^[1-9][0-9]{0,63}$/.test(value)) fail("invalid positive report ID"); return value; }
function maximum(value: unknown, fallback = 3072): number { const n = value ?? fallback; if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 256 || n > 16384) fail("serialized byte budget must be256..16384"); return n; }
function closed(input: object, keys: string[]): void { if (Object.keys(input).some(key => !keys.includes(key))) fail("unsupported request field"); }
function serialized(value: Record<string, any>): Record<string, any> { const result = { ...value, bytes: 0 }; for (let i = 0; i < 8; i++) { const n = Buffer.byteLength(JSON.stringify(result)); if (n === result.bytes) break; result.bytes = n; } return result; }
function fits(value: unknown, max: number): boolean { return Buffer.byteLength(JSON.stringify(value)) <= max; }
function unavailable(report: string, method: string, max: number, reason: string, extra: Record<string, unknown> = {}): Record<string, any> {
  const value = serialized({ kind: "h1-private-method", status: "unavailable", reportId: report, methodId: method, reason, nextCursor: null, ...extra });
  return fits(value, max) ? value : serialized({ status: "unavailable", reportId: report, reason: "byte-budget-too-small" });
}
function atoms(method: H1MethodCandidateRecord, focus: PrivateH1MethodFocus): Atom[] {
  const list = (pointer: string, entries: readonly unknown[]): Atom[] => entries.length ? entries.map((value, index) => ({ pointer: `${pointer}/${index}`, value })) : [{ pointer, value: [] }];
  if (focus === "overview") return [{ pointer: "/title", value: method.title }, { pointer: "/supportLevel", value: method.supportLevel }, { pointer: "/invariant", value: method.invariant },
    { pointer: "/sourceMechanism", value: method.sourceMechanism, unknown: method.sourceMechanism.value === null || method.sourceMechanism.basis === "not-stated" }];
  if (focus === "reproduction") return list("/controlledChecks", method.controlledChecks);
  if (focus === "conditions") return [...Object.entries(method.applicability).flatMap(([key, values]) => list("/applicability/" + key, values)), ...list("/stopConditions", method.stopConditions), ...list("/capabilityNeeds", method.capabilityNeeds)];
  return [...list("/falsePositiveConditions", method.falsePositiveConditions), ...list("/limitations", method.limitations)];
}
function usedAliases(value: unknown, keys = new Set<string>()): Set<string> {
  if (Array.isArray(value)) for (const item of value) usedAliases(item, keys);
  else if (value && typeof value === "object") for (const [key, item] of Object.entries(value)) { if (key === "evidenceKeys" && Array.isArray(item)) for (const alias of item) keys.add(alias); else usedAliases(item, keys); }
  return keys;
}
function renderRead(input: PrivateH1MethodReadInput, context: ViewContext): Record<string, any> {
  if (!input || typeof input !== "object" || Array.isArray(input)) fail("read input must be an object"); closed(input, ["reportId", "methodId", "focus", "cursor", "maxBytes"]);
  const anchor = reportId(input.reportId), selected = methodId(input.methodId), focus = input.focus ?? "overview", max = maximum(input.maxBytes);
  if (!["overview", "reproduction", "conditions", "impact"].includes(focus)) fail("unknown method focus");
  const method = context.methods.get(selected); if (!method) return unavailable(anchor, selected, max, "method-not-selected");
  if (!method.sourceReportIds.includes(anchor)) fail("anchor report is outside the method source set");
  const methodSha256 = sha256(canonicalStaging(method)), values = atoms(method, focus), cursor = (index: number) => `pm1:${context.bundleSha256}:${methodSha256}:${anchor}:${focus}:${index}`;
  let start = 0;
  if (input.cursor !== undefined) {
    if (typeof input.cursor !== "string" || input.cursor.length > 512) fail("invalid method cursor");
    const match = /^pm1:([a-f0-9]{64}):([a-f0-9]{64}):([1-9][0-9]{0,63}):(overview|reproduction|conditions|impact):(0|[1-9][0-9]*)$/.exec(input.cursor);
    if (!match || match[1] !== context.bundleSha256 || match[2] !== methodSha256 || match[3] !== anchor || match[4] !== focus || !Number.isSafeInteger(Number(match[5])) || Number(match[5]) > values.length) fail("cursor does not match bundle/method/anchor/focus"); start = Number(match[5]);
  }
  const unknownFields = values.filter(value => value.unknown).map(value => value.pointer), known = values.filter(value => !value.unknown), privateSkillSha256 = context.skillHashes.get(selected);
  if (!privateSkillSha256) fail("selected method has no verified private skill bytes");
  const build = (indexes: number[], next: number): Record<string, any> => {
    const fields = indexes.map(index => ({ pointer: values[index].pointer, value: values[index].value })), aliases = usedAliases(fields), view = { fields, unknownFields };
    const evidence = method.evidence.filter(item => aliases.has(item.key)).sort((a, b) => a.key < b.key ? -1 : a.key > b.key ? 1 : 0).map(item => {
      const fragment = context.fragments.get(item.fragmentId), source = fragment && context.sources.get(fragment.sourceId);
      if (!fragment || !source || fragment.reportId !== item.reportId || source.reportId !== item.reportId || !method.sourceReportIds.includes(item.reportId)) fail("method evidence source is missing or unrelated");
      return { key: item.key, reportId: item.reportId, fragmentId: fragment.fragmentId, sourceId: source.sourceId, sourceSha256: source.sourceSha256, sectionSha256: fragment.sectionSha256, excerptSha256: fragment.excerptSha256 };
    });
    if (evidence.length !== aliases.size) fail("selected field has undeclared method evidence");
    while (next < values.length && values[next].unknown) next++;
    const included = new Set(fields.map(value => value.pointer)), omitted = known.filter(value => !included.has(value.pointer)).map(value => value.pointer);
    return serialized({ kind: "h1-private-method", status: "available", sourceBasis: BASIS, reportId: anchor, section: "private_method_" + selected, methodId: selected, methodSha256, privateSkillSha256,
      bundleSha256: context.bundleSha256, recordMerkleRoot: context.recordMerkleRoot, sourceReports: { count: method.sourceReportIds.length, sha256: sha256(canonicalStaging(method.sourceReportIds)) },
      focus, view, evidence, viewSha256: sha256(canonical(view)), cursor: cursor(start), nextCursor: next < values.length ? cursor(next) : null,
      truncated: omitted.length > 0, omittedFields: omitted.slice(0, 8), omittedFieldCount: omitted.length, omittedFieldsSha256: sha256(canonical(omitted)), omittedFieldListTruncated: omitted.length > 8,
      use: USE, contentPolicy: TRUST, reviewKind: REVIEW, semanticVerified: false, rights: { license: "not-established", redistributionAllowed: false, sharedCorpusEligible: false }, sharedPublicationAllowed: false });
  };
  const indexes: number[] = []; let index = start;
  for (; index < values.length; index++) {
    if (values[index].unknown) continue;
    if (fits(build([...indexes, index], index + 1), max)) { indexes.push(index); continue; }
    if (indexes.length && fits(build([index], index + 1), max)) break;
  }
  if (!indexes.length) return unavailable(anchor, selected, max, "whole-method-fields-exceed-byte-budget", { unknownFields, omittedFieldCount: known.length });
  const result = build(indexes, index); return fits(result, max) ? JSON.parse(JSON.stringify(result)) : unavailable(anchor, selected, max, "byte-budget-too-small");
}

/** Host-only selected private data reader. It installs no tools, SDK skills or workflows. */
export class PrivateH1MethodReader {
  readonly bodyAccess: "metadata-only" | "private-reference";
  private readonly bundle: VerifiedH1Bundle;
  private readonly context: ViewContext;
  constructor(options: PrivateH1MethodOptions) {
    if (!options || typeof options.manifestPath !== "string" || !/^[a-f0-9]{64}$/.test(options.sha256) || !Array.isArray(options.methodIds) || !options.methodIds.length || options.methodIds.length > 32) fail("a pinned bundle and1..32 explicitly selected methods are required");
    const ids = options.methodIds.map(methodId); if (new Set(ids).size !== ids.length) fail("duplicate selected method ID");
    this.bodyAccess = options.bodyAccess ?? "metadata-only"; if (!["metadata-only", "private-reference"].includes(this.bodyAccess)) fail("unknown body access mode");
    this.bundle = options.verifiedBundle ?? loadReviewedH1Bundle({ manifestPath: options.manifestPath, sha256: options.sha256 });
    if (this.bundle.manifestSha256 !== options.sha256) fail("verified bundle does not match the configured pin");
    this.context = this.bundle.withReadOperation(() => {
      const methods = new Map<string, H1MethodCandidateRecord>(), skillHashes = new Map<string, string>();
      for (const id of ids.sort()) { const method = this.bundle.methods.get(id); if (!method) fail("selected method is not in the admitted bundle"); methods.set(id, method); skillHashes.set(id, sha256(this.bundle.privateSkill(id))); }
      return { bundleSha256: this.bundle.manifestSha256, recordMerkleRoot: this.bundle.recordMerkleRoot, methods, sources: this.bundle.sources, fragments: this.bundle.fragments, skillHashes };
    });
  }
  fingerprint(): string { return this.bundle.withReadOperation(() => this.bundle.manifestSha256); }
  selectedMethodIds(): readonly string[] { return this.bundle.withReadOperation(() => [...this.context.methods.keys()]); }
  sourceReportIds(id: string): readonly string[] {
    return this.bundle.withReadOperation(() => {
      const method = this.context.methods.get(methodId(id)); if (!method) fail("method is not explicitly selected"); return [...method.sourceReportIds];
    });
  }
  searchSections(anchor: string, query = "", maxBytes = 1024): Record<string, any> {
    reportId(anchor); const max = maximum(maxBytes, 1024); if (typeof query !== "string" || query.length > 256) fail("invalid short metadata query"); canonicalStaging(query);
    return this.bundle.withReadOperation(() => {
    const terms = query.normalize("NFKC").toLowerCase().split(/\s+/).filter(Boolean), methods = [...this.context.methods.values()].filter(method => method.sourceReportIds.includes(anchor) && terms.every(term => `${method.methodId} ${method.title} ${method.sourceReportIds.join(" ")}`.normalize("NFKC").toLowerCase().includes(term)));
    const output: Record<string, any> = { sections: [], totalMatches: methods.length, truncated: false };
    for (const method of methods) {
      let section: Record<string, any> = { id: "private_method_" + method.methodId, kind: "private_method_candidate", methodId: method.methodId, title: method.title };
      if (!fits(serialized({ ...output, sections: [...output.sections, section] }), max)) section = { id: section.id, kind: section.kind, methodId: method.methodId, titleOmitted: true };
      if (!fits(serialized({ ...output, sections: [...output.sections, section] }), max)) { output.truncated = true; break; }
      output.sections.push(section); if (section.titleOmitted) output.truncated = true;
    }
    return serialized(output);
    });
  }
  search(input: PrivateH1MethodSearchInput): Record<string, any> {
    if (!input || typeof input !== "object" || Array.isArray(input)) fail("search input must be an object"); closed(input, ["query", "limit", "maxBytes", "reportIds", "isEligible"]);
    const max = maximum(input.maxBytes, 2048), limit = input.limit ?? 3;
    if (typeof input.query !== "string" || input.query.length > 256 || /[\x00-\x1f\x7f]/.test(input.query) || !Number.isSafeInteger(limit) || limit < 1 || limit > 5 || input.isEligible !== undefined && typeof input.isEligible !== "function") fail("invalid bounded metadata search"); canonicalStaging(input.query);
    let scope: Set<string> | undefined;
    if (input.reportIds !== undefined) { if (!Array.isArray(input.reportIds) || !input.reportIds.length || input.reportIds.length > 100000) fail("invalid report scope"); scope = new Set(input.reportIds.map(reportId)); if (scope.size !== input.reportIds.length) fail("duplicate report scope"); }
    return this.bundle.withReadOperation(() => {
    const terms = input.query.normalize("NFKC").toLowerCase().split(/\s+/).filter(Boolean), eligible = new Map<string, boolean>(), groups = new Map<string, H1MethodCandidateRecord[]>();
    for (const method of this.context.methods.values()) {
      if (!terms.every(term => `${method.methodId} ${method.title} ${method.sourceReportIds.join(" ")}`.normalize("NFKC").toLowerCase().includes(term))) continue;
      if (!method.sourceReportIds.every(id => { if (scope && !scope.has(id)) return false; if (!eligible.has(id)) eligible.set(id, !input.isEligible || input.isEligible(id)); return eligible.get(id); })) continue;
      const anchor = method.sourceReportIds[0], found = groups.get(anchor); if (found) found.push(method); else groups.set(anchor, [method]);
    }
    const output: Record<string, any> = { kind: "h1-metadata-cards", reports: [], totalMatches: groups.size, truncated: groups.size > limit, bodyIncluded: false, sourceBasis: BASIS, contentPolicy: TRUST, semanticVerified: false, reviewKind: REVIEW, use: USE };
    for (const [anchor, methods] of [...groups].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).slice(0, limit)) {
      const card: Record<string, any> = { id: anchor, title: methods[0].title, sourceBasis: BASIS, semanticVerified: false, reviewKind: REVIEW, methodCount: methods.length,
        sections: [...methods.map(method => ({ id: "private_method_" + method.methodId, kind: "private_method_candidate", methodId: method.methodId })), { id: "reviewed_report_0", kind: "reviewed_report_card" }], sectionCount: methods.length + 1 };
      while (!fits(serialized({ ...output, reports: [...output.reports, card] }), max) && card.sections.length > 2) { card.sections.splice(card.sections.length - 2, 1); card.sectionCount = card.sections.length; output.truncated = true; }
      if (!fits(serialized({ ...output, reports: [...output.reports, card] }), max)) { card.title = null; card.titleOmitted = true; output.truncated = true; }
      if (!fits(serialized({ ...output, reports: [...output.reports, card] }), max)) { output.truncated = true; break; }
      output.reports.push(card);
    }
    const result = serialized(output);
    return fits(result, max) ? JSON.parse(JSON.stringify(result)) : serialized({ kind: "h1-metadata-cards", reports: [], totalMatches: groups.size, truncated: true, bodyIncluded: false, reason: "byte-budget-too-small" });
    });
  }
  read(input: PrivateH1MethodReadInput): Record<string, any> {
    return this.bundle.withReadOperation(() => {
    if (this.bodyAccess !== "private-reference") return unavailable(reportId(input.reportId), methodId(input.methodId), maximum(input.maxBytes), "body-export-disabled-metadata-only-mode");
    return renderRead(input, this.context);
    });
  }
  getProofSnapshot(input: PrivateH1MethodReadInput): Record<string, any> {
    return this.bundle.withReadOperation(() => {
    const result = this.read(input); if (result.status !== "available") fail("portable proof requires an available private method read");
    const subset = this.bundle.exportSubset([result.methodId]);
    const { manifestBytes, reviewBytes, reviewChecksumBytes, validationBytes, validationChecksumBytes, sources, sourceManifests, privateSkills, ...metadata } = subset;
    const wire = { ...metadata, manifestBase64: manifestBytes.toString("base64"), reviewBase64: reviewBytes.toString("base64"), reviewChecksumBase64: reviewChecksumBytes.toString("base64"), validationBase64: validationBytes.toString("base64"), validationChecksumBase64: validationChecksumBytes.toString("base64"),
      sources: sources.map(source => ({ sourceId: source.sourceId, rawBase64: source.raw.toString("base64") })), sourceManifests: sourceManifests.map(source => ({ sha256: source.sha256, rawBase64: source.raw.toString("base64") })),
      ...(privateSkills === undefined ? {} : { privateSkills: privateSkills.map(skill => ({ methodId: skill.methodId, rawBase64: skill.raw.toString("base64") })) }) };
    const snapshot = { schemaVersion: 1, kind: "h1-private-method-proof-snapshot", readInput: { reportId: input.reportId, methodId: input.methodId, focus: result.focus, cursor: result.cursor, maxBytes: input.maxBytes ?? 3072 }, result, bundle: wire };
    assertH1PortableSnapshotBounds(snapshot); decodeH1ReviewedSubset(snapshot.bundle);
    return snapshot;
    });
  }
}

/** View recomputation only; membership, review and raw-source proofs are verified by the caller. */
export function recomputePrivateH1MethodRead(input: PrivateH1MethodReadInput, subset: PrivateH1PortableRecords, bundleSha256: string): Record<string, any> {
  if (!/^[a-f0-9]{64}$/.test(bundleSha256) || !subset || !/^[a-f0-9]{64}$/.test(subset.recordMerkleRoot) || !Array.isArray(subset.records) || subset.records.length > 200000) fail("invalid portable record set");
  const methods = new Map<string, H1MethodCandidateRecord>(), sources = new Map<string, H1SourceRecord>(), fragments = new Map<string, H1FragmentRecord>(), skillHashes = new Map<string, string>();
  for (const entry of subset.records) { const record = parseStagingRecord(entry.record); if (record.recordType === "h1.method_candidate") { if (methods.has(record.methodId)) fail("duplicate portable method"); methods.set(record.methodId, record); } else if (record.recordType === "h1.source") sources.set(record.sourceId, record); else if (record.recordType === "h1.fragment") fragments.set(record.fragmentId, record); }
  for (const method of methods.values()) {
    const skill = subset.privateSkills?.find(skill => skill.methodId === method.methodId), expected = Buffer.from(renderPrivateH1Skill(method));
    if (!skill || !Buffer.isBuffer(skill.raw) || !skill.raw.equals(expected)) fail("private skill bytes do not match the canonical method"); skillHashes.set(method.methodId, sha256(skill.raw));
  }
  return renderRead(input, { bundleSha256, recordMerkleRoot: subset.recordMerkleRoot, methods, sources, fragments, skillHashes });
}

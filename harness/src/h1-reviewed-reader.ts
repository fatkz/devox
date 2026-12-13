import { loadReviewedH1Bundle, type VerifiedH1Bundle, type VerifiedH1Subset } from "./h1-reviewed-bundle";
import { canonicalStaging, type H1ReportCardRecord, type H1SearchCardRecord, type H1SourceRecord, type H1FragmentRecord, type StagingFact, parseStagingRecord } from "./h1-staging-schema";
import { sha256 } from "./paths";

export type ReviewedH1Focus = "overview" | "reproduction" | "impact" | "conditions";
export interface ReviewedH1ReaderOptions { manifestPath: string; sha256: string; bodyAccess?: "metadata-only" | "private-reference"; verifiedBundle?: VerifiedH1Bundle }
export interface ReviewedH1SearchInput { query: string; limit?: number; maxBytes?: number; reportIds?: string[]; isEligible?: (reportId: string) => boolean }
export interface ReviewedH1ReadInput { reportId: string; section: "reviewed_report_0"; focus?: ReviewedH1Focus; cursor?: string; maxBytes?: number }
type FactName = keyof H1ReportCardRecord["facts"];
const FIELDS: Record<ReviewedH1Focus, readonly FactName[]> = {
  overview: ["summary", "vulnerabilityFamily", "affectedComponent", "rootCause", "trustBoundary", "operation"],
  reproduction: ["preconditions", "actors", "discoveryMethod", "sourceReproduction", "sourceProof"],
  impact: ["sourceImpact", "sourceMitigation", "sourceFalsePositiveNotes"],
  conditions: ["preconditions", "actors", "affectedVersions", "sourceFalsePositiveNotes"],
};
const BASIS = "operator-approved-derived-data", USE = "private-public-reference-only", TRUST = "untrusted-reference-data", REVIEW = "operator-declared-not-identity-attested";
function invalid(message: string): never { throw new Error("Reviewed HackerOne reference: " + message); }
function id(value: unknown): string { if (typeof value !== "string" || !/^[1-9][0-9]{0,63}$/.test(value)) invalid("report ID must be a positive decimal string"); return value; }
function budget(value: unknown, fallback = 2048): number { const size = value ?? fallback; if (typeof size !== "number" || !Number.isSafeInteger(size) || size < 256 || size > 16384) invalid("serialized byte budget must be256..16384"); return size; }
function serialize(value: Record<string, any>): Record<string, any> {
  const result = { ...value, bytes: 0 };
  for (let index = 0; index < 8; index++) { const bytes = Buffer.byteLength(JSON.stringify(result)); if (bytes === result.bytes) break; result.bytes = bytes; }
  return result;
}
function fits(value: Record<string, any>, maximum: number): boolean { return Buffer.byteLength(JSON.stringify(value)) <= maximum; }
function closed(input: object, fields: string[]): void { if (Object.keys(input).some(key => !fields.includes(key))) invalid("unsupported request field"); }

type ReadViewBundle = Pick<VerifiedH1Subset, "manifestSha256" | "recordMerkleRoot" | "reportCards" | "searchCards" | "fragments" | "sources">;

/** One pure view-selection implementation serves the reader and proof verifier. */
class ReviewedH1ReadView {
  readonly bodyAccess: "metadata-only" | "private-reference";
  protected readonly cards = new Map<string, H1ReportCardRecord>();
  constructor(protected readonly bundle: ReadViewBundle, bodyAccess: "metadata-only" | "private-reference") {
    this.bodyAccess = bodyAccess;
    if (!["metadata-only", "private-reference"].includes(bodyAccess)) invalid("unknown body access mode");
    for (const card of bundle.reportCards.values()) {
      if (this.cards.has(card.reportId)) invalid("multiple approved report cards claim the same report ID");
      this.cards.set(card.reportId, card);
    }
  }
  private unavailable(reportId: string, maximum: number, reason: string, extra: Record<string, unknown> = {}): Record<string, any> {
    const result = serialize({ kind: "h1-reviewed-card", reportId, section: "reviewed_report_0", status: "unavailable", reason, nextCursor: null, ...extra });
    return fits(result, maximum) ? result : serialize({ status: "unavailable", reportId, reason: "byte-budget-too-small" });
  }
  private input(input: ReviewedH1ReadInput): { reportId: string; focus: ReviewedH1Focus; maximum: number; start: number; card: H1ReportCardRecord | undefined; cardSha256: string | null } {
    if (!input || typeof input !== "object" || Array.isArray(input)) invalid("read input must be an object");
    closed(input, ["reportId", "section", "focus", "cursor", "maxBytes"]);
    const reportId = id(input.reportId), focus = input.focus ?? "overview", maximum = budget(input.maxBytes);
    if (input.section !== "reviewed_report_0" || !Object.hasOwn(FIELDS, focus) || input.cursor !== undefined && (typeof input.cursor !== "string" || input.cursor.length > 256)) invalid("invalid reviewed card section/focus/cursor");
    const card = this.cards.get(reportId), cardSha256 = card ? sha256(canonicalStaging(card)) : null;
    let start = 0;
    if (input.cursor !== undefined) {
      const match = /^r1:([a-f0-9]{64}):([a-f0-9]{64}):(overview|reproduction|impact|conditions):(0|[1-9][0-9]*)$/.exec(input.cursor);
      if (!match || match[1] !== this.bundle.manifestSha256 || match[2] !== cardSha256 || match[3] !== focus || !Number.isSafeInteger(Number(match[4])) || Number(match[4]) > FIELDS[focus].length) invalid("cursor does not match the immutable bundle/card/focus");
      start = Number(match[4]);
    }
    return { reportId, focus, maximum, start, card, cardSha256 };
  }
  private cursor(cardSha256: string, focus: ReviewedH1Focus, start: number): string { return `r1:${this.bundle.manifestSha256}:${cardSha256}:${focus}:${start}`; }
  read(input: ReviewedH1ReadInput): Record<string, any> {
    const { reportId, focus, maximum, start, card, cardSha256 } = this.input(input);
    if (this.bodyAccess !== "private-reference") return this.unavailable(reportId, maximum, "body-export-disabled-metadata-only-mode");
    if (!card || !cardSha256) return this.unavailable(reportId, maximum, "report-has-no-approved-derived-card");
    const fields = FIELDS[focus], unknownFields = fields.filter(field => card.facts[field].value === null || card.facts[field].basis === "not-stated"), known = fields.filter(field => !unknownFields.includes(field));
    const build = (names: FactName[], next: number): Record<string, any> => {
      const facts = Object.fromEntries(names.map(name => [name, card.facts[name]])) as Partial<Record<FactName, StagingFact>>;
      const aliases = new Set(names.flatMap(name => card.facts[name].evidenceKeys));
      const evidence = card.evidence.filter(entry => aliases.has(entry.key)).sort((a, b) => a.key < b.key ? -1 : a.key > b.key ? 1 : 0).map(entry => {
        const fragment = this.bundle.fragments.get(entry.fragmentId), source = fragment && this.bundle.sources.get(fragment.sourceId);
        if (!fragment || !source || fragment.reportId !== reportId || source.reportId !== reportId || !card.sourceIds.includes(source.sourceId)) invalid("selected fact evidence is outside its approved source set");
        return { key: entry.key, reportId, fragmentId: fragment.fragmentId, sourceId: source.sourceId, sourceSha256: source.sourceSha256, sectionSha256: fragment.sectionSha256, excerptSha256: fragment.excerptSha256 };
      });
      while (next < fields.length && unknownFields.includes(fields[next])) next++;
      const view = { facts, unknownFields }, omittedFields = known.filter(field => !names.includes(field));
      return serialize({ kind: "h1-reviewed-card", status: "available", sourceBasis: BASIS, reportId, section: "reviewed_report_0", cardId: card.cardId,
        cardSha256, bundleSha256: this.bundle.manifestSha256, recordMerkleRoot: this.bundle.recordMerkleRoot, contentAvailability: card.contentAvailability, analysisStatus: card.analysisStatus,
        focus, view, evidence, viewSha256: sha256(canonicalStaging(view)), cursor: this.cursor(cardSha256, focus, start), nextCursor: next < fields.length ? this.cursor(cardSha256, focus, next) : null,
        truncated: omittedFields.length > 0, omittedFields, use: USE, contentPolicy: TRUST, reviewKind: REVIEW, semanticVerified: false });
    };
    const names: FactName[] = []; let index = start;
    for (; index < fields.length; index++) {
      const field = fields[index]; if (unknownFields.includes(field)) continue;
      if (fits(build([...names, field], index + 1), maximum)) { names.push(field); continue; }
      if (names.length && fits(build([field], index + 1), maximum)) break;
      // This whole fact cannot fit even on an empty page: advance past it.
    }
    if (!names.length) return this.unavailable(reportId, maximum, known.length ? "whole-facts-exceed-byte-budget" : "no-stated-facts-in-focus", { unknownFields, omittedFields: known, truncated: known.length > 0 });
    const result = build(names, index);
    if (!fits(result, maximum)) return this.unavailable(reportId, maximum, "byte-budget-too-small-for-whole-facts");
    // Results are detached from the loader's validated immutable records.
    return JSON.parse(JSON.stringify(result));
  }
}

/** Private derived reference data only. This class has no tools or source network. */
export class ReviewedH1Reader extends ReviewedH1ReadView {
  private readonly fullBundle: ReturnType<typeof loadReviewedH1Bundle>;
  constructor(options: ReviewedH1ReaderOptions) {
    if (!options || typeof options.manifestPath !== "string" || !/^[a-f0-9]{64}$/.test(options.sha256)) invalid("a pinned reviewed bundle manifest is required");
    const loaded = options.verifiedBundle ?? loadReviewedH1Bundle({ manifestPath: options.manifestPath, sha256: options.sha256 });
    if (loaded.manifestSha256 !== options.sha256) invalid("shared verified bundle differs from the configured pin");
    const bodyAccess = loaded.withReadOperation(() => options.bodyAccess ?? "metadata-only");
    super(loaded, bodyAccess); this.fullBundle = loaded;
  }
  override read(input: ReviewedH1ReadInput) {
    return this.fullBundle.withReadOperation(() => super.read(input));
  }
  fingerprint(): string { return this.fullBundle.withReadOperation(() => this.bundle.manifestSha256); }
  search(input: ReviewedH1SearchInput): Record<string, any> {
    if (!input || typeof input !== "object" || Array.isArray(input)) invalid("search input must be an object");
    closed(input, ["query", "limit", "maxBytes", "reportIds", "isEligible"]);
    const maximum = budget(input.maxBytes), limit = input.limit ?? 5;
    if (typeof input.query !== "string" || input.query.length > 256 || /[\x00-\x1f\x7f]/.test(input.query) || !Number.isSafeInteger(limit) || limit < 1 || limit > 5 || input.isEligible !== undefined && typeof input.isEligible !== "function") invalid("invalid bounded metadata search");
    canonicalStaging(input.query); // Reject invalid scalar Unicode without normalizing source strings.
    let allowed: Set<string> | undefined;
    if (input.reportIds !== undefined) {
      if (!Array.isArray(input.reportIds) || !input.reportIds.length || input.reportIds.length > 100000) invalid("report selection requires1..100000 IDs");
      allowed = new Set(input.reportIds.map(id)); if (allowed.size !== input.reportIds.length) invalid("duplicate report selection");
    }
    return this.fullBundle.withReadOperation(() => {
    const terms = input.query.normalize("NFKC").toLowerCase().split(/\s+/).filter(Boolean), selected = new Map<string, H1SearchCardRecord>();
    const searches = [...this.bundle.searchCards.values()].sort((a, b) => a.cardId < b.cardId ? -1 : a.cardId > b.cardId ? 1 : 0);
    for (const card of searches) {
      if (allowed && !allowed.has(card.reportId)) continue;
      const report = this.cards.get(card.reportId); if (!report || report.cardId !== card.reportCardId) invalid("search card has no admitted report card");
      const haystack = [card.reportId, card.title ?? "", card.headline ?? "", ...card.keywords, ...card.preconditions].join(" ").normalize("NFKC").toLowerCase();
      if (terms.every(term => haystack.includes(term)) && !selected.has(card.reportId) && (!input.isEligible || input.isEligible(card.reportId))) selected.set(card.reportId, card);
    }
    const ordered = [...selected.values()].sort((a, b) => a.reportId < b.reportId ? -1 : a.reportId > b.reportId ? 1 : 0);
    const output: Record<string, any> = { kind: "h1-metadata-cards", reports: [], totalMatches: ordered.length, truncated: ordered.length > limit, bodyIncluded: false,
      sourceBasis: BASIS, reviewKind: REVIEW, semanticVerified: false, use: USE, contentPolicy: TRUST };
    for (const card of ordered.slice(0, limit)) {
      const rendered = { id: card.reportId, title: card.title, headline: card.headline, keywords: card.keywords, preconditions: card.preconditions, availability: card.contentAvailability,
        cardId: card.cardId, reportCardId: card.reportCardId, sourceBasis: BASIS, reviewKind: REVIEW, semanticVerified: false,
        sections: [{ id: "reviewed_report_0", kind: "reviewed_report_card" }], sectionCount: 1 };
      if (Buffer.byteLength(JSON.stringify(rendered)) > 1536) { output.truncated = true; continue; }
      output.reports.push(rendered);
      if (!fits(serialize(output), maximum)) { output.reports.pop(); output.truncated = true; break; }
    }
    const result = serialize(output);
    if (fits(result, maximum)) return JSON.parse(JSON.stringify(result));
    return serialize({ kind: "h1-metadata-cards", reports: [], truncated: true, totalMatches: ordered.length, bodyIncluded: false, reason: "byte-budget-too-small" });
    });
  }
  reportIds(): readonly string[] { return this.fullBundle.withReadOperation(() => [...this.cards.keys()].sort()); }
  sourceHashes(reportId: string): readonly string[] {
    return this.fullBundle.withReadOperation(() => {
    const card = this.cards.get(id(reportId));
    return card ? [...new Set(card.sourceIds.map(sourceId => { const source = this.bundle.sources.get(sourceId); if (!source) invalid("approved source is missing"); return source.sourceSha256; }))].sort() : [];
    });
  }
  sourceHashIndex(): ReadonlyMap<string, readonly string[]> {
    return this.fullBundle.withReadOperation(() => new Map([...this.cards].map(([reportId, card]) => [reportId, [...new Set(card.sourceIds.map(sourceId => {
      const source = this.bundle.sources.get(sourceId); if (!source) invalid("approved source is missing"); return source.sourceSha256;
    }))].sort()])));
  }
  getProofSnapshot(input: ReviewedH1ReadInput): Record<string, any> {
    return this.fullBundle.withReadOperation(() => {
    const result = this.read(input);
    if (result.status !== "available") invalid("portable proof requires an available private-reference read");
    const recordIds = [...new Set<string>([result.cardId, ...result.evidence.flatMap((entry: any) => [entry.fragmentId, entry.sourceId])])];
    const subset = this.fullBundle.exportSubset(recordIds);
    const { manifestBytes, reviewBytes, reviewChecksumBytes, validationBytes, validationChecksumBytes, sources, sourceManifests, ...metadata } = subset;
    const portable = { ...metadata, manifestBase64: manifestBytes.toString("base64"), reviewBase64: reviewBytes.toString("base64"), reviewChecksumBase64: reviewChecksumBytes.toString("base64"),
      validationBase64: validationBytes.toString("base64"), validationChecksumBase64: validationChecksumBytes.toString("base64"),
      sources: sources.map(source => ({ sourceId: source.sourceId, rawBase64: source.raw.toString("base64") })), sourceManifests: sourceManifests.map(source => ({ sha256: source.sha256, rawBase64: source.raw.toString("base64") })) };
    return { schemaVersion: 1, kind: "h1-reviewed-proof-snapshot", readInput: { reportId: result.reportId, section: "reviewed_report_0", focus: result.focus, cursor: result.cursor, maxBytes: input.maxBytes ?? 2048 }, result, bundle: portable };
    });
  }
}

export interface ReviewedH1PortableRecords { recordMerkleRoot: string; records: readonly { record: unknown }[] }
/** Recompute only; the caller must independently validate membership/source/review proofs first. */
export function recomputeReviewedH1Read(input: ReviewedH1ReadInput, subset: ReviewedH1PortableRecords, bundleSha256: string): Record<string, any> {
  if (!/^[a-f0-9]{64}$/.test(bundleSha256) || !subset || !/^[a-f0-9]{64}$/.test(subset.recordMerkleRoot) || !Array.isArray(subset.records) || subset.records.length > 100000) invalid("invalid portable record set");
  const reportCards = new Map<string, H1ReportCardRecord>(), searchCards = new Map<string, H1SearchCardRecord>(), sources = new Map<string, H1SourceRecord>(), fragments = new Map<string, H1FragmentRecord>();
  for (const entry of subset.records) {
    const record = parseStagingRecord(entry.record);
    if (record.recordType === "h1.report_card") { if (reportCards.has(record.cardId)) invalid("duplicate portable record"); reportCards.set(record.cardId, record); }
    else if (record.recordType === "h1.search_card") { if (searchCards.has(record.cardId)) invalid("duplicate portable record"); searchCards.set(record.cardId, record); }
    else if (record.recordType === "h1.source") { if (sources.has(record.sourceId)) invalid("duplicate portable record"); sources.set(record.sourceId, record); }
    else if (record.recordType === "h1.fragment") { if (fragments.has(record.fragmentId)) invalid("duplicate portable record"); fragments.set(record.fragmentId, record); }
    else if (record.recordType !== "h1.report_inventory") invalid("method candidates are not readable reference data");
  }
  return new ReviewedH1ReadView({ manifestSha256: bundleSha256, recordMerkleRoot: subset.recordMerkleRoot, reportCards, searchCards, sources, fragments }, "private-reference").read(input);
}

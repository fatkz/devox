import type { RoutedAttackPack } from "./attack-packs";
import type { EngagementConfig } from "./engagement-contract";
import type { H1ReadInput } from "./h1-runtime";
import { canonical } from "./skill-review";
import { sha256 } from "./paths";
import type { Receipt } from "./types";

export interface EvidenceRoutingSources {
  searchKnowledge?(query: string, limit: number): unknown;
  searchHackerone?(query: string, limit: number): unknown;
  readHackerone?(input: H1ReadInput): unknown;
}

export interface RoutedKnowledgeEvidence {
  attempted: boolean;
  query: string | null;
  matchedExtractions: number;
  extraction: Record<string, unknown> | null;
  reason: string | null;
}

export interface RoutedHackerOneEvidence {
  attempted: boolean;
  query: string | null;
  matchedReports: number;
  selectedReportId: string | null;
  selectedSection: string | null;
  search: Record<string, unknown> | null;
  read: Record<string, unknown> | null;
  reason: string | null;
}

export interface EvidenceRouteResult {
  schemaVersion: 1;
  id: string;
  observationReceiptId: string;
  attackPackIds: string[];
  contentPolicy: "untrusted-reference-data-never-authority-or-finding-proof";
  knowledge: RoutedKnowledgeEvidence;
  hackerone: RoutedHackerOneEvidence;
  bytes: number;
  digest: string;
}

function object(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : null;
}

function distinct(values: readonly string[]): string[] {
  return [...new Set(values.map(value => value.trim()).filter(Boolean))];
}

function routeQuery(packs: readonly RoutedAttackPack[], receipt: Receipt, kind: "knowledge" | "hackerone", technologyHints: readonly string[]): string {
  const pathname = new URL(receipt.url).pathname;
  const pathTerms = pathname.split(/[^A-Za-z0-9]+/).filter(part => part.length > 1 && !/^\d+$/.test(part)).slice(0, 4);
  if (kind === "hackerone") {
    const generic: Readonly<Record<string, true>> = { rest: true, json: true, api: true, http: true, https: true, html: true };
    const declaredHint = technologyHints.map(value => value.normalize("NFKC").toLowerCase()).find(value => !generic[value] && /^[a-z0-9_.-]{2,64}$/.test(value));
    const vulnerabilityTerm = packs[0]?.pack.vulnerabilityClasses[0]?.split(/[^A-Za-z0-9]+/).find(Boolean);
    return declaredHint ?? vulnerabilityTerm ?? pathTerms[0] ?? packs[0]!.pack.id;
  }
  const declared = packs.flatMap(value => value.pack.retrieval.knowledgeQueries.slice(0, 1));
  return distinct([...technologyHints, ...pathTerms, ...declared]).join(" ").slice(0, 480);
}

function compactExtraction(value: unknown): Record<string, unknown> | null {
  const row = object(value);
  if (!row) return null;
  return Object.fromEntries(["extractionId", "sourceId", "cweId", "vulnClass", "targetTechnology", "rootCause", "preconditions", "discoveryMethod", "verificationProof", "falsePositiveConditions", "bypassTechnique", "bypassValidityConstraints", "verifiedByHuman"].flatMap(key => Object.hasOwn(row, key) ? [[key, row[key]]] : []));
}

function compactH1Search(value: unknown): { report: Record<string, unknown> | null; matched: number } {
  const row = object(value), reports = Array.isArray(row?.reports) ? row.reports.map(object).filter((entry): entry is Record<string, unknown> => entry !== null) : [];
  const source = reports[0];
  if (!source) return { report: null, matched: Number(row?.totalMatches ?? 0) || 0 };
  const report = Object.fromEntries(["id", "title", "headline", "keywords", "preconditions", "sections"].flatMap(key => Object.hasOwn(source, key) ? [[key, source[key]]] : []));
  return { report, matched: Number(row?.totalMatches ?? reports.length) || reports.length };
}

function sectionFrom(report: Record<string, unknown> | null, preferMethod: boolean): { reportId: string; section: string } | null {
  if (!report || typeof report.id !== "string" || !Array.isArray(report.sections)) return null;
  const sections = report.sections.map(object).filter((entry): entry is Record<string, unknown> => entry !== null && typeof entry.id === "string");
  const selected = preferMethod ? sections.find(section => String(section.id).startsWith("private_method_")) ?? sections.find(section => section.id === "reviewed_report_0") ?? sections[0]
    : sections.find(section => section.id === "reviewed_report_0") ?? sections.find(section => !String(section.id).startsWith("private_method_")) ?? sections[0];
  return selected ? { reportId: report.id, section: String(selected.id) } : null;
}

function routedH1Read(value: unknown): Record<string, unknown> | null {
  const row = object(value);
  return row ? structuredClone(row) : null;
}

function fit(result: Omit<EvidenceRouteResult, "bytes" | "digest">, maximum: number): EvidenceRouteResult {
  const mutable = structuredClone(result) as Omit<EvidenceRouteResult, "bytes" | "digest">;
  const removals: Array<() => void> = [
    () => { if (mutable.knowledge.extraction) delete mutable.knowledge.extraction.bypassValidityConstraints; },
    () => { if (mutable.knowledge.extraction) delete mutable.knowledge.extraction.bypassTechnique; },
    () => { if (mutable.knowledge.extraction) delete mutable.knowledge.extraction.discoveryMethod; },
    () => { if (mutable.knowledge.extraction) delete mutable.knowledge.extraction.verificationProof; },
    () => { if (mutable.hackerone.search) delete mutable.hackerone.search.keywords; },
    () => { if (mutable.hackerone.search) delete mutable.hackerone.search.preconditions; },
    () => { if (mutable.knowledge.extraction) delete mutable.knowledge.extraction.falsePositiveConditions; },
    () => { mutable.hackerone.search = null; },
  ];
  let serialized = canonical(mutable);
  for (const remove of removals) {
    if (Buffer.byteLength(serialized) <= maximum) break;
    remove(); serialized = canonical(mutable);
  }
  if (Buffer.byteLength(serialized) > maximum) throw new Error("Mandatory evidence route exceeds its configured byte bound");
  const digest = sha256(serialized);
  return { ...mutable, bytes: Buffer.byteLength(serialized), digest };
}

export function routeEvidence(config: EngagementConfig, receipt: Receipt, packs: readonly RoutedAttackPack[], sources: EvidenceRoutingSources, profile: "rag" | "skill-rag", knowledgeConfigured: boolean, hackeroneConfigured: boolean): EvidenceRouteResult {
  if (!packs.length || receipt.error || receipt.status === null || !receipt.bodyPath) throw new Error("Evidence routing requires a functional body-backed target observation and an applicable attack pack");
  let knowledgeEvidence: RoutedKnowledgeEvidence = { attempted: false, query: null, matchedExtractions: 0, extraction: null, reason: "Exclusive HackerOne profile has no shared knowledge catalog" };
  if (knowledgeConfigured) {
    if (!sources.searchKnowledge) throw new Error("Configured knowledge routing lacks a bound admitted catalog");
    const knowledgeQuery = routeQuery(packs, receipt, "knowledge", config.technologyHints), knowledgeRaw = sources.searchKnowledge(knowledgeQuery, config.evidence.knowledgeLimit), knowledge = object(knowledgeRaw);
    const extractions = Array.isArray(knowledge?.extractions) ? knowledge.extractions : [];
    knowledgeEvidence = { attempted: true, query: knowledgeQuery, matchedExtractions: extractions.length, extraction: compactExtraction(extractions[0]), reason: null };
  }
  let hackerone: RoutedHackerOneEvidence = { attempted: false, query: null, matchedReports: 0, selectedReportId: null, selectedSection: null, search: null, read: null, reason: hackeroneConfigured ? "HackerOne routing callbacks are unavailable" : "No HackerOne source is configured" };
  if (hackeroneConfigured) {
    if (!sources.searchHackerone || !sources.readHackerone) throw new Error("Configured HackerOne routing lacks a bound local reader");
    let query = routeQuery(packs, receipt, "hackerone", config.technologyHints);
    let searched = sources.searchHackerone(query, config.evidence.hackeroneLimit);
    if (object(searched)?.status === "already_delivered") {
      const pathname = new URL(receipt.url).pathname;
      const pathTerms = pathname.split(/[^A-Za-z0-9]+/).filter(part => part.length > 1 && !/^\d+$/.test(part)).slice(0, 3);
      const altQuery = distinct([query, ...pathTerms]).join(" ").slice(0, 256);
      if (altQuery && altQuery !== query) {
        query = altQuery;
        searched = sources.searchHackerone(query, config.evidence.hackeroneLimit);
      }
    }
    const compact = compactH1Search(searched);
    const selected = sectionFrom(compact.report, profile === "skill-rag");
    const preferredFocus = packs[0]!.pack.retrieval.focus;
    let read = selected ? sources.readHackerone({ ...selected, focus: preferredFocus, maxBytes: 2048 }) : null;
    const firstRead = object(read);
    if (selected && preferredFocus !== "overview" && firstRead?.status === "unavailable" && firstRead.reason === "no-stated-facts-in-focus") {
      read = sources.readHackerone({ ...selected, focus: "overview", maxBytes: 2048 });
    }
    hackerone = { attempted: true, query, matchedReports: compact.matched, selectedReportId: selected?.reportId ?? null, selectedSection: selected?.section ?? null,
      search: compact.report, read: routedH1Read(read), reason: selected ? null : "No eligible selected report section matched the routed query" };
  }
  const attackPackIds = packs.map(value => value.pack.id), base = { schemaVersion: 1 as const,
    id: `route_${sha256(canonical({ observationReceiptId: receipt.id, attackPackIds, generation: receipt.actor.generation })).slice(0, 32)}`,
    observationReceiptId: receipt.id, attackPackIds, contentPolicy: "untrusted-reference-data-never-authority-or-finding-proof" as const,
    knowledge: knowledgeEvidence, hackerone };
  return fit(base, config.evidence.maxRouteBytes);
}

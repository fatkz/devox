import { sha256 } from "./paths";

export type ContentAvailability = "description_present" | "summary_only" | "metadata_only" | "external_reference_only" | "unconfirmed" | "private_explicit";
export interface StagingRights { license: "not-established"; redistributionAllowed: false; sharedCorpusEligible: false }
export interface StagingReview { status: "unreviewed"; verifiedByHuman: false }
export interface StagingFact { value: string | null; basis: "direct" | "supported-inference" | "not-stated"; evidenceKeys: string[]; note: string | null }
export interface StagingLocator { batchPath: string; recordIndex: number; repository: string; commit: string; treeSha: string; path: string; gitBlobSha1: string; manifestPath: string; manifestSha256: string }
export interface H1SourceRecord {
  schemaVersion: 1; recordType: "h1.source"; sourceId: string; reportId: string; canonicalUrl: string;
  sourceFormat: "h1_json" | "converted_markdown" | "historical_text"; sourceSha256: string; sourceBytes: number; locator: StagingLocator;
  contentAvailability: ContentAvailability; sourcePublicFlag: boolean | null; currentUpstreamStatus: "not_revalidated";
  sourceMetadata: { title: string | null; program: string | null; disclosedAt: string | null; severity: string | null; weaknessLabel: string | null; cweIds: string[] };
  rights: StagingRights; trust: "untrusted-reference-data";
}
export interface H1ReportInventoryRecord { schemaVersion: 1; recordType: "h1.report_inventory"; reportId: string; sourceIds: string[]; selectedSourceIds: string[]; contentAvailability: ContentAvailability; processingStatus: "pending" | "processed" | "partial" | "skipped" | "quarantined"; reason: string | null; inputDigest: string; reportCardId: string | null }
export interface H1FragmentRecord {
  schemaVersion: 1; recordType: "h1.fragment"; fragmentId: string; reportId: string; sourceId: string; sourceSha256: string; sectionKey: string;
  sectionKind: "description" | "team_summary" | "researcher_summary" | "unknown_summary" | "converted_details" | "converted_program_summary" | "historical_summary" | "metadata";
  sectionPointer: string; coordinateSpace: "json-string-utf8" | "raw-source-utf8"; sectionSha256: string; startByte: number; endByte: number;
  lineStart: number | null; lineEnd: number | null; text: string | null; excerptSha256: string; excerptBytes: number; inDefaultContext: boolean;
}
export const STAGING_FACT_FIELDS = ["summary", "vulnerabilityFamily", "affectedComponent", "affectedVersions", "rootCause", "preconditions", "actors", "trustBoundary", "operation", "discoveryMethod", "sourceReproduction", "sourceProof", "sourceImpact", "sourceMitigation", "sourceFalsePositiveNotes"] as const;
export interface H1ReportCardRecord {
  schemaVersion: 1; recordType: "h1.report_card"; cardId: string; reportId: string; sourceIds: string[]; contentAvailability: ContentAvailability; analysisStatus: "supported" | "partial" | "insufficient";
  evidence: { key: string; fragmentId: string }[]; facts: Record<typeof STAGING_FACT_FIELDS[number], StagingFact>; limitations: string[]; openQuestions: string[]; relatedReportIds: string[];
  review: StagingReview; admission: "staging_only"; contentSha256: string;
}
export interface H1SearchCardRecord {
  schemaVersion: 1; recordType: "h1.search_card"; cardId: string; reportId: string; title: string | null; contentAvailability: ContentAvailability; headline: string | null;
  keywords: string[]; preconditions: string[]; reportCardId: string; fragmentIds: string[]; reviewStatus: "unreviewed"; admission: "staging_only";
}
export interface H1MethodCandidateRecord {
  schemaVersion: 1; recordType: "h1.method_candidate"; methodId: string; title: string; sourceReportIds: string[]; supportLevel: "single-report" | "multiple-reports";
  evidence: { key: string; reportId: string; fragmentId: string }[];
  applicability: { features: string[]; preconditions: string[]; requiredActors: string[]; unsupportedConditions: string[] };
  invariant: string; sourceMechanism: StagingFact;
  controlledChecks: { order: number; purpose: string; kind: "observation" | "control"; basis: "source-stated" | "analyst-proposed"; evidenceKeys: string[]; expectedEvidence: string[] }[];
  falsePositiveConditions: { text: string; basis: "source-stated" | "analyst-proposed"; evidenceKeys: string[] }[];
  stopConditions: string[]; capabilityNeeds: string[]; limitations: string[]; review: StagingReview; admission: "staging_only"; sharedPublicationAllowed: false;
}
export type StagingRecord = H1SourceRecord | H1ReportInventoryRecord | H1FragmentRecord | H1ReportCardRecord | H1SearchCardRecord | H1MethodCandidateRecord;
export type StagingRecordType = StagingRecord["recordType"];
export interface StagingJsonSchema { [key: string]: unknown }
type Schema = { type?: string | string[]; const?: unknown; enum?: unknown[]; properties?: Record<string, Schema>; required?: string[]; additionalProperties?: false; items?: Schema; maxItems?: number; minItems?: number; uniqueItems?: boolean; minLength?: number; maxLength?: number; pattern?: string; minimum?: number; maximum?: number; [key: string]: unknown };
const MAX_ROW = 65536, MAX_DEPTH = 20, MAX_NODES = 10000, MAX_ARRAY = 256, MAX_STRING = 32768;
const ID = "^[1-9][0-9]{0,63}$", HASH = "^[a-f0-9]{64}$", SOURCE = "^src_[a-f0-9]{64}$", FRAGMENT = "^frg_[a-f0-9]{64}$", REPORT_CARD = "^rpt_[1-9][0-9]{0,63}_[a-f0-9]{16}$";
const availability = ["description_present", "summary_only", "metadata_only", "external_reference_only", "unconfirmed", "private_explicit"];
function invalid(message: string): never { throw new Error("Invalid H1 staging record: " + message); }
function scalar(value: string): boolean { for (let i = 0; i < value.length; i++) { const code = value.charCodeAt(i); if (code >= 0xd800 && code <= 0xdbff) { const low = value.charCodeAt(++i); if (!(low >= 0xdc00 && low <= 0xdfff)) return false; } else if (code >= 0xdc00 && code <= 0xdfff) return false; } return true; }
function checked(value: unknown): unknown {
  let nodes = 0; const stack = new Set<object>();
  const visit = (entry: unknown, depth: number): unknown => {
    if (++nodes > MAX_NODES || depth > MAX_DEPTH) invalid("JSON node/depth bound exceeded");
    if (entry === null || typeof entry === "boolean") return entry;
    if (typeof entry === "string") { if (!scalar(entry) || entry.length > MAX_STRING) invalid("string is not bounded scalar Unicode"); return entry; }
    if (typeof entry === "number") { if (!Number.isSafeInteger(entry)) invalid("only finite safe integers are allowed"); return entry; }
    if (!entry || typeof entry !== "object" || stack.has(entry)) invalid("value is not acyclic JSON");
    const array = Array.isArray(entry), proto = Object.getPrototypeOf(entry);
    if (array ? proto !== Array.prototype : proto !== Object.prototype && proto !== null) invalid("only plain JSON containers are allowed");
    if (Object.getOwnPropertySymbols(entry).length) invalid("symbol properties are not JSON");
    stack.add(entry);
    try {
      if (array) {
        if (entry.length > MAX_ARRAY || Object.keys(entry).length !== entry.length || Object.getOwnPropertyNames(entry).length !== entry.length + 1) invalid("array is sparse, extended or exceeds its bound");
        const result: unknown[] = [];
        for (let index = 0; index < entry.length; index++) { const descriptor = Object.getOwnPropertyDescriptor(entry, String(index)); if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, "value")) invalid("array accessor is not JSON"); result.push(visit(descriptor.value, depth + 1)); }
        return result;
      }
      const keys = Object.getOwnPropertyNames(entry); if (keys.length > 128) invalid("object key bound exceeded");
      const result = Object.create(null) as Record<string, unknown>;
      for (const key of keys) {
        if (!/^[\x20-\x7e]*$/.test(key)) invalid("v1 object keys must be ASCII");
        const descriptor = Object.getOwnPropertyDescriptor(entry, key); if (!descriptor?.enumerable || !Object.hasOwn(descriptor, "value")) invalid("object accessor is not JSON");
        result[key] = visit(descriptor.value, depth + 1);
      }
      return result;
    } finally { stack.delete(entry); }
  };
  return visit(value, 0);
}
function can(value: any): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  return Array.isArray(value) ? "[" + value.map(can).join(",") + "]" : "{" + Object.keys(value).sort().map(key => JSON.stringify(key) + ":" + can(value[key])).join(",") + "}";
}
/** CAN from the prompt: no LF, string normalization or forced ASCII escaping. */
export function canonicalStaging(value: unknown): string { const result = can(checked(value)); if (Buffer.byteLength(result) > MAX_ROW) invalid("serialized record exceeds64KiB"); return result; }
const str = (max = 4096, min = 0, pattern?: string): Schema => ({ type: "string", minLength: min, maxLength: max, ...(pattern ? { pattern } : {}) });
const nullable = (schema: Schema): Schema => ({ ...schema, type: [String(schema.type), "null"] });
const integer = (min = 0): Schema => ({ type: "integer", minimum: min, maximum: Number.MAX_SAFE_INTEGER });
const literal = (value: unknown): Schema => ({ const: value });
const enumeration = (values: unknown[]): Schema => ({ enum: values });
const array = (items: Schema, max = MAX_ARRAY, min = 0, unique = false): Schema => ({ type: "array", items, minItems: min, maxItems: max, ...(unique ? { uniqueItems: true } : {}) });
const object = (properties: Record<string, Schema>): Schema => ({ type: "object", properties, required: Object.keys(properties), additionalProperties: false });
const strings = (max = 64, itemLength = 2048): Schema => array(str(itemLength), max);
const sourceIds = (min = 0): Schema => array(str(68, 68, SOURCE), MAX_ARRAY, min, true);
const reportIds = (min = 0): Schema => array(str(64, 1, ID), MAX_ARRAY, min, true);
const fragments = (max = MAX_ARRAY): Schema => array(str(68, 68, FRAGMENT), max, 0, true);
const aliases = (): Schema => array(str(64, 1, "^[A-Za-z][A-Za-z0-9_-]{0,63}$"), MAX_ARRAY, 0, true);
const fact: Schema = { ...object({ value: nullable(str()), basis: enumeration(["direct", "supported-inference", "not-stated"]), evidenceKeys: aliases(), note: nullable(str()) }), allOf: [
  { if: { properties: { basis: { const: "not-stated" } } }, then: { properties: { value: { const: null }, evidenceKeys: { maxItems: 0 } } } },
  { if: { properties: { basis: { enum: ["direct", "supported-inference"] } } }, then: { properties: { value: { type: "string", minLength: 1 }, evidenceKeys: { minItems: 1 } } } },
  { if: { properties: { basis: { const: "supported-inference" } } }, then: { properties: { note: { type: "string", minLength: 1 } } } },
] };
const review = object({ status: literal("unreviewed"), verifiedByHuman: literal(false) });
const rights = object({ license: literal("not-established"), redistributionAllowed: literal(false), sharedCorpusEligible: literal(false) });
const schemas: Record<StagingRecordType, Schema> = {
  "h1.source": object({ schemaVersion: literal(1), recordType: literal("h1.source"), sourceId: str(68, 68, SOURCE), reportId: str(64, 1, ID), canonicalUrl: str(128, 1), sourceFormat: enumeration(["h1_json", "converted_markdown", "historical_text"]), sourceSha256: str(64, 64, HASH), sourceBytes: integer(),
    locator: object({ batchPath: str(2048, 1), recordIndex: integer(), repository: str(256, 3, "^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$"), commit: str(40, 40, "^[a-f0-9]{40}$"), treeSha: str(40, 40, "^[a-f0-9]{40}$"), path: str(2048, 1), gitBlobSha1: str(40, 40, "^[a-f0-9]{40}$"), manifestPath: str(2048, 1), manifestSha256: str(64, 64, HASH) }),
    contentAvailability: enumeration(availability), sourcePublicFlag: { type: ["boolean", "null"] }, currentUpstreamStatus: literal("not_revalidated"), sourceMetadata: object({ title: nullable(str()), program: nullable(str()), disclosedAt: nullable(str()), severity: nullable(str()), weaknessLabel: nullable(str()), cweIds: array(str(32, 5, "^CWE-[1-9][0-9]{0,15}$"), 64, 0, true) }), rights, trust: literal("untrusted-reference-data") }),
  "h1.report_inventory": object({ schemaVersion: literal(1), recordType: literal("h1.report_inventory"), reportId: str(64, 1, ID), sourceIds: sourceIds(), selectedSourceIds: sourceIds(), contentAvailability: enumeration(availability), processingStatus: enumeration(["pending", "processed", "partial", "skipped", "quarantined"]), reason: nullable(str()), inputDigest: str(64, 64, HASH), reportCardId: nullable(str(128, 1, REPORT_CARD)) }),
  "h1.fragment": object({ schemaVersion: literal(1), recordType: literal("h1.fragment"), fragmentId: str(68, 68, FRAGMENT), reportId: str(64, 1, ID), sourceId: str(68, 68, SOURCE), sourceSha256: str(64, 64, HASH), sectionKey: str(256, 1), sectionKind: enumeration(["description", "team_summary", "researcher_summary", "unknown_summary", "converted_details", "converted_program_summary", "historical_summary", "metadata"]), sectionPointer: str(2048, 1), coordinateSpace: enumeration(["json-string-utf8", "raw-source-utf8"]), sectionSha256: str(64, 64, HASH), startByte: integer(), endByte: integer(), lineStart: nullable(integer(1)), lineEnd: nullable(integer(1)), text: nullable({ ...str(2048), "x-maxUtf8Bytes": 2048 }), excerptSha256: str(64, 64, HASH), excerptBytes: integer(), inDefaultContext: { type: "boolean" } }),
  "h1.report_card": object({ schemaVersion: literal(1), recordType: literal("h1.report_card"), cardId: str(128, 1, REPORT_CARD), reportId: str(64, 1, ID), sourceIds: sourceIds(1), contentAvailability: enumeration(availability), analysisStatus: enumeration(["supported", "partial", "insufficient"]), evidence: array(object({ key: str(64, 1, "^[A-Za-z][A-Za-z0-9_-]{0,63}$"), fragmentId: str(68, 68, FRAGMENT) })), facts: object(Object.fromEntries(STAGING_FACT_FIELDS.map(key => [key, fact]))), limitations: strings(), openQuestions: strings(), relatedReportIds: reportIds(), review, admission: literal("staging_only"), contentSha256: str(64, 64, HASH) }),
  "h1.search_card": { ...object({ schemaVersion: literal(1), recordType: literal("h1.search_card"), cardId: str(128, 1, "^sch_[1-9][0-9]{0,63}_[a-f0-9]{16}$"), reportId: str(64, 1, ID), title: nullable(str(512)), contentAvailability: enumeration(availability), headline: nullable(str(512)), keywords: array(str(96, 1), 8, 0, true), preconditions: array(str(256, 1), 2), reportCardId: str(128, 1, REPORT_CARD), fragmentIds: fragments(3), reviewStatus: literal("unreviewed"), admission: literal("staging_only") }), "x-maxSerializedUtf8Bytes": 1536 },
  "h1.method_candidate": object({ schemaVersion: literal(1), recordType: literal("h1.method_candidate"), methodId: str(20, 20, "^mth_[a-f0-9]{16}$"), title: str(512, 1), sourceReportIds: reportIds(1), supportLevel: enumeration(["single-report", "multiple-reports"]), evidence: array(object({ key: str(64, 1, "^[A-Za-z][A-Za-z0-9_-]{0,63}$"), reportId: str(64, 1, ID), fragmentId: str(68, 68, FRAGMENT) })), applicability: object({ features: strings(), preconditions: strings(), requiredActors: strings(), unsupportedConditions: strings() }), invariant: str(2048, 1), sourceMechanism: fact,
    controlledChecks: array(object({ order: integer(1), purpose: str(2048, 1), kind: enumeration(["observation", "control"]), basis: enumeration(["source-stated", "analyst-proposed"]), evidenceKeys: aliases(), expectedEvidence: strings() }), 64), falsePositiveConditions: array(object({ text: str(2048, 1), basis: enumeration(["source-stated", "analyst-proposed"]), evidenceKeys: aliases() }), 64), stopConditions: strings(), capabilityNeeds: strings(), limitations: strings(), review, admission: literal("staging_only"), sharedPublicationAllowed: literal(false) }),
};
schemas["h1.source"].allOf = [{ if: { properties: { sourcePublicFlag: { const: false } } }, then: { properties: { contentAvailability: { const: "private_explicit" } } } }];
schemas["h1.fragment"].allOf = [{ if: { properties: { text: { const: null } } }, then: { properties: { inDefaultContext: { const: false } } } }];
schemas["h1.method_candidate"].allOf = [{ if: { properties: { supportLevel: { const: "single-report" } } }, then: { properties: { sourceReportIds: { minItems: 1, maxItems: 1 } } }, else: { properties: { sourceReportIds: { minItems: 2 } } } }];
for (const name of ["controlledChecks", "falsePositiveConditions"]) schemas["h1.method_candidate"].properties![name].items!.allOf = [{ if: { properties: { basis: { const: "source-stated" } } }, then: { properties: { evidenceKeys: { minItems: 1 } } } }];
function validate(value: any, schema: Schema): void {
  if (Object.hasOwn(schema, "const") && value !== schema.const || schema.enum && !schema.enum.includes(value)) invalid("constant/enum differs from staging-only contract");
  if (schema.type) {
    const actual = value === null ? "null" : Array.isArray(value) ? "array" : typeof value === "number" ? "integer" : typeof value;
    if (!(Array.isArray(schema.type) ? schema.type : [schema.type]).includes(actual)) invalid("field type differs from schema");
    if (value === null) return;
  }
  if (typeof value === "string" && (schema.minLength !== undefined && value.length < schema.minLength || schema.maxLength !== undefined && value.length > schema.maxLength || schema.pattern && !new RegExp(schema.pattern).test(value))) invalid("string field shape/length differs from schema");
  if (typeof value === "number" && (schema.minimum !== undefined && value < schema.minimum || schema.maximum !== undefined && value > schema.maximum)) invalid("integer field is outside bounds");
  if (Array.isArray(value)) {
    if (value.length < (schema.minItems ?? 0) || value.length > (schema.maxItems ?? MAX_ARRAY) || schema.uniqueItems && new Set(value.map(can)).size !== value.length) invalid("array bound/uniqueness differs from schema");
    for (const entry of value) if (schema.items) validate(entry, schema.items);
  } else if (value && typeof value === "object") {
    const properties = schema.properties ?? {};
    if (Object.keys(value).some(key => !Object.hasOwn(properties, key)) || Object.keys(properties).some(key => !Object.hasOwn(value, key))) invalid("missing or unknown record field");
    for (const [key, child] of Object.entries(properties)) validate(value[key], child);
  }
}
function sorted(values: string[]): void { if (values.some((value, index) => index > 0 && values[index - 1] >= value)) invalid("source/report/fragment ID set must be uniquely sorted"); }
function payload(value: Record<string, unknown>, omitted: string[]): Record<string, unknown> { return Object.fromEntries(Object.entries(value).filter(([key]) => !omitted.includes(key))); }
function evidenceFacts(facts: StagingFact[], evidence: { key: string }[]): void {
  const keys = new Set(evidence.map(entry => entry.key)); if (keys.size !== evidence.length) invalid("duplicate evidence alias");
  for (const fact of facts) {
    if (fact.evidenceKeys.some(key => !keys.has(key))) invalid("fact references undeclared evidence alias");
    if (fact.basis === "not-stated") { if (fact.value !== null || fact.evidenceKeys.length) invalid("not-stated fact must have null value and empty evidence"); }
    else if (fact.value === null || !fact.value.trim() || !fact.evidenceKeys.length || fact.basis === "supported-inference" && !fact.note?.trim()) invalid("supported fact needs value, evidence and inference explanation");
  }
}
/** Mechanical record gate only. Source provenance/cross-record references are verified separately. */
export function parseStagingRecord(value: unknown): StagingRecord {
  const encoded = canonicalStaging(value), record = JSON.parse(encoded) as StagingRecord;
  if (!record || typeof record !== "object" || !Object.hasOwn(schemas, record.recordType)) invalid("unknown recordType");
  validate(record, schemas[record.recordType]);
  if (record.recordType === "h1.source") {
    if (record.canonicalUrl !== "https://hackerone.com/reports/" + record.reportId || record.sourceId !== "src_" + sha256([record.locator.repository, record.locator.commit, record.locator.path, record.sourceSha256].join("\n"))) invalid("source identity/hash differs");
    if (record.sourcePublicFlag === false && record.contentAvailability !== "private_explicit") invalid("explicit private source must remain private_explicit");
  } else if (record.recordType === "h1.report_inventory") {
    sorted(record.sourceIds); sorted(record.selectedSourceIds);
    if (record.selectedSourceIds.some(id => !record.sourceIds.includes(id)) || record.reportCardId !== null && !record.reportCardId.startsWith("rpt_" + record.reportId + "_")) invalid("inventory selection/card binding differs");
  } else if (record.recordType === "h1.fragment") {
    if (record.endByte < record.startByte || record.excerptBytes !== record.endByte - record.startByte || (record.lineStart === null) !== (record.lineEnd === null) || record.lineStart !== null && record.lineEnd! < record.lineStart) invalid("fragment coordinate/length relationship differs");
    if (record.coordinateSpace === "json-string-utf8" ? !/^\/(?:[^~]|~[01])*$/.test(record.sectionPointer) : !["raw-markdown", "raw-text"].includes(record.sectionPointer)) invalid("fragment pointer does not match coordinate space");
    if (record.text === null ? record.inDefaultContext : Buffer.byteLength(record.text) > 2048 || Buffer.byteLength(record.text) !== record.excerptBytes || sha256(record.text) !== record.excerptSha256) invalid("fragment text/hash/byte/default-context relationship differs");
    if (record.fragmentId !== "frg_" + sha256(canonicalStaging([record.sourceId, record.sectionPointer, record.startByte, record.endByte, record.excerptSha256]))) invalid("fragment deterministic ID differs");
  } else if (record.recordType === "h1.report_card") {
    sorted(record.sourceIds); sorted(record.relatedReportIds); evidenceFacts(Object.values(record.facts), record.evidence);
    const digest = sha256(canonicalStaging(payload(record as unknown as Record<string, unknown>, ["cardId", "contentSha256"])));
    if (record.contentSha256 !== digest || record.cardId !== `rpt_${record.reportId}_${digest.slice(0, 16)}`) invalid("report card CAN hash/ID differs");
  } else if (record.recordType === "h1.search_card") {
    sorted(record.fragmentIds);
    if (Buffer.byteLength(encoded) > 1536) invalid("complete search card exceeds1536 UTF-8 bytes");
    if (!record.reportCardId.startsWith("rpt_" + record.reportId + "_") || record.cardId !== `sch_${record.reportId}_${sha256(canonicalStaging(payload(record as unknown as Record<string, unknown>, ["cardId"]))).slice(0, 16)}`) invalid("search card CAN ID/report binding differs");
  } else {
    sorted(record.sourceReportIds); evidenceFacts([record.sourceMechanism], record.evidence);
    if (record.supportLevel !== (record.sourceReportIds.length === 1 ? "single-report" : "multiple-reports") || record.evidence.some(entry => !record.sourceReportIds.includes(entry.reportId))) invalid("method support/source report binding differs");
    const keys = new Set(record.evidence.map(entry => entry.key)), orders = new Set<number>();
    for (const check of [...record.controlledChecks, ...record.falsePositiveConditions]) {
      if (check.evidenceKeys.some(key => !keys.has(key)) || check.basis === "source-stated" && !check.evidenceKeys.length) invalid("method check evidence/basis differs");
      if ("order" in check) { if (orders.has(check.order)) invalid("duplicate controlled-check order"); orders.add(check.order); }
    }
    if (record.methodId !== "mth_" + sha256(canonicalStaging(payload(record as unknown as Record<string, unknown>, ["methodId"]))).slice(0, 16)) invalid("method CAN ID differs");
  }
  return record;
}

/** Decode a single bounded JSON record, rejecting decoded duplicate object keys. */
export function parseStagingJson(input: string): StagingRecord {
  if (typeof input !== "string" || !scalar(input) || Buffer.byteLength(input) > MAX_ROW) invalid("JSON input is not bounded scalar UTF-8");
  let cursor = 0, nodes = 0;
  const ws = () => { while (/[\x20\t\r\n]/.test(input[cursor] ?? "") && cursor < input.length) cursor++; };
  const string = (): string => {
    const start = cursor++; if (input[start] !== '"') invalid("JSON object key/string expected");
    while (cursor < input.length) {
      const char = input[cursor++];
      if (char === '"') { try { return JSON.parse(input.slice(start, cursor)); } catch { return invalid("invalid JSON string escape"); } }
      if (char === "\\") cursor++; else if (char.charCodeAt(0) < 0x20) invalid("unescaped JSON string control character");
    }
    return invalid("unterminated JSON string");
  };
  const value = (depth: number): unknown => {
    if (++nodes > MAX_NODES || depth > MAX_DEPTH) invalid("JSON node/depth bound exceeded"); ws(); const char = input[cursor];
    if (char === '"') return string();
    if (char === "{") {
      cursor++; ws(); const result = Object.create(null) as Record<string, unknown>, keys = new Set<string>();
      if (input[cursor] === "}") { cursor++; return result; }
      for (;;) {
        ws(); const key = string(); if (keys.has(key) || keys.size >= 128) invalid("duplicate JSON object key or key bound exceeded"); keys.add(key); ws(); if (input[cursor++] !== ":") invalid("JSON colon expected"); result[key] = value(depth + 1); ws(); const separator = input[cursor++]; if (separator === "}") return result; if (separator !== ",") invalid("JSON object separator expected");
      }
    }
    if (char === "[") {
      cursor++; ws(); const result: unknown[] = []; if (input[cursor] === "]") { cursor++; return result; }
      for (;;) { if (result.length >= MAX_ARRAY) invalid("JSON array bound exceeded"); result.push(value(depth + 1)); ws(); const separator = input[cursor++]; if (separator === "]") return result; if (separator !== ",") invalid("JSON array separator expected"); }
    }
    for (const [token, literalValue] of [["true", true], ["false", false], ["null", null]] as const) if (input.startsWith(token, cursor)) { cursor += token.length; return literalValue; }
    const number = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(input.slice(cursor));
    if (!number) return invalid("JSON value expected"); cursor += number[0].length; const result = Number(number[0]); if (!Number.isSafeInteger(result)) invalid("JSON number is not a finite safe integer"); return result;
  };
  const result = value(0); ws(); if (cursor !== input.length) invalid("trailing JSON data");
  const record = parseStagingRecord(result);
  if (record.recordType === "h1.search_card" && Buffer.byteLength(input.trim()) > 1536) invalid("complete serialized search card exceeds1536 UTF-8 bytes");
  return record;
}

/** JSON Schema structure plus explicit annotations for CAN/UTF-8/local checks. */
export function stageSchemas(): Record<StagingRecordType, StagingJsonSchema> {
  return Object.fromEntries(Object.entries(schemas).map(([type, schema]) => [type, JSON.parse(JSON.stringify({ $schema: "https://json-schema.org/draft/2020-12/schema", $id: `urn:h1:semantic-staging:v1:${type}`, ...schema,
    "x-maxSerializedUtf8Bytes": type === "h1.search_card" ? 1536 : MAX_ROW, "x-maxDepth": MAX_DEPTH, "x-maxNodes": MAX_NODES,
    $comment: "Apply parseStagingRecord/parseStagingJson for scalar Unicode, CAN identities, conditional fact/default-context rules, exact UTF-8 budgets and per-record evidence aliases. Cross-record/source provenance is a separate gate. No publication/runtime admission is granted." }))])) as Record<StagingRecordType, StagingJsonSchema>;
}

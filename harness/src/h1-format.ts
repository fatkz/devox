import { sha256 } from "./paths";
import { canonical } from "./skill-review";

export const H1_API_NAMESPACE = "hackerone-official-api" as const;
export const H1_API_MAX_RESPONSE = 16 * 1024 * 1024;
export const H1_API_MAX_MANIFEST = 16 * 1024 * 1024;
export interface H1ApiProvenance {
  sourceNamespace: typeof H1_API_NAMESPACE; generation: string; manifestSha256: string; receiptSha256: string;
  receiptIndex: number; sourceSha256: string; bytes: number;
}
export interface H1ApiManifestEntry { receiptPath: string; receiptSha256: string; rawPath: string; sourceSha256: string; bytes: number; endpoint: string }
export interface H1ApiManifest {
  schemaVersion: 1; kind: "hackerone-official-api-manifest"; sourceNamespace: typeof H1_API_NAMESPACE;
  generation: string; createdAt: string; intentSha256: string; receipts: H1ApiManifestEntry[];
  modelCalls: 0; redistributionAllowed: false; semanticStatus: "unreviewed";
}
export interface H1ApiReceipt {
  schemaVersion: 1; kind: "hackerone-official-api-receipt"; endpoint: string; method: "GET"; httpStatus: 200; receivedAt: string;
  sourceSha256: string; bytes: number; rawPath: string; jsonPointer: ""; contentType: "application/json" | "application/vnd.api+json";
  rawByteOriginal: true; rights: "unknown-private"; modelEligible: false; tokenScopeOnly: true; mayContainPrivateRelationships: true;
}
export interface H1ApiProof { manifest: string | Uint8Array; receipt: string | Uint8Array }

export type H1Availability = "full_description" | "summary_only" | "metadata_only" | "private" | "js_required" | "blocked" | "rate_limited" | "not_found" | "transport_error" | "malformed" | "redirected" | "too_large";
export interface H1FetchEvidence {
  url: string; checkedAt: string; statusCode: number | null; contentType?: string;
  error?: { code: string; message: string };
  transport: "anonymous-http" | "operator-file" | "recorded-web" | "synthetic-test" | "official-api";
  knownPublicId?: boolean;
  indexMetadata?: { title?: string; program?: string };
  mirror?: { repository: string; commit: string; treeSha: string; path: string; gitBlobSha1: string; manifestSha256?: string };
  api?: H1ApiProvenance;
}
export interface H1Section {
  id: string; kind: "description" | "team_summary" | "researcher_summary"; sourcePointer: string;
  text: string; sha256: string; bytes: number; lines: number;
}
export interface H1ReportRecord {
  schemaVersion: 1; kind: "hackerone-public-report"; reportId: string; canonicalUrl: string;
  title: string | null; program: string | null; disclosedAt: string | null; publicConfirmed: boolean;
  availability: H1Availability; sections: H1Section[];
  access: H1FetchEvidence & { responseSha256: string };
  rights: { license: "not-established"; redistributionAllowed: false; sharedCorpusEligible: false; use: "private-public-reference-only" };
  omitted: { avatars: true; timeline: true; attachments: true }; warnings: string[];
  /** Native API-only disclosure evidence; absent on legacy representations. */
  apiDisclosure?: { state: "public" | "private" | "unknown"; sourcePointer: string | null };
  /** Pointer-only inventory: unknown attribution and private triage content are never exported. */
  withheldSections?: { kind: "unknown_summary" | "triage_summary"; sourcePointer: string; reason: "unknown-attribution" | "private-triage" }[];
}
export type H1NormalizedReport = H1ReportRecord;
export function h1ReportId(value: string | number): string {
  const id = String(value);
  if (!/^[1-9][0-9]{0,19}$/.test(id) || typeof value === "number" && !Number.isSafeInteger(value)) throw new Error("HackerOne report ID must be a positive decimal identifier");
  return id;
}
export function h1ReportUrl(value: string | number): string { return `https://hackerone.com/reports/${h1ReportId(value)}`; }
export function h1IdFromUrl(value: string): string {
  const url = new URL(value);
  if (url.origin !== "https://hackerone.com" || url.username || url.password || url.search || url.hash) throw new Error("Only canonical public HackerOne report URLs are accepted");
  const match = /^\/reports\/([1-9][0-9]{0,19})(?:\.json)?$/.exec(url.pathname);
  if (!match) throw new Error("Unsupported HackerOne resource");
  return h1ReportId(match[1]);
}
function bounded(value: unknown, depth = 0, state = { nodes: 0 }): void {
  if (++state.nodes > 50000 || depth > 32) throw new Error("HackerOne JSON exceeds structural limits");
  if (Array.isArray(value)) for (const item of value) bounded(item, depth + 1, state);
  else if (value && typeof value === "object") for (const item of Object.values(value)) bounded(item, depth + 1, state);
}
function text(value: unknown, limit: number): string | null { return typeof value === "string" && value.trim() ? value.trim().slice(0, limit) : null; }
function date(value: unknown): string | null { return typeof value === "string" && value.length <= 64 && Number.isFinite(Date.parse(value)) ? value : null; }

/** Body availability is observed, never inferred from title/severity/weakness. */
export function normalizeH1Report(value: string | number, input: { body: string; fetch: H1FetchEvidence }): H1ReportRecord {
  const reportId = h1ReportId(value), canonicalUrl = h1ReportUrl(reportId), fetch = input.fetch;
  if (fetch.transport === "official-api") return normalizeH1ApiReport(reportId, input);
  if (fetch.api !== undefined) throw new Error("Native API provenance requires the official-api transport");
  if (typeof input.body !== "string" || !Number.isFinite(Date.parse(fetch.checkedAt)) || !["anonymous-http", "operator-file", "recorded-web", "synthetic-test"].includes(fetch.transport) || fetch.statusCode !== null && (!Number.isInteger(fetch.statusCode) || fetch.statusCode < 100 || fetch.statusCode > 599)) throw new Error("Invalid HackerOne fetch evidence");
  if (h1IdFromUrl(fetch.url) !== reportId) throw new Error("Fetch URL/report ID mismatch");
  const result: H1ReportRecord = { schemaVersion: 1, kind: "hackerone-public-report", reportId, canonicalUrl,
    title: fetch.knownPublicId ? text(fetch.indexMetadata?.title, 512) : null, program: fetch.knownPublicId ? text(fetch.indexMetadata?.program, 128) : null,
    disclosedAt: null, publicConfirmed: false, availability: "metadata_only", sections: [], access: { ...fetch, responseSha256: sha256(input.body) },
    rights: { license: "not-established", redistributionAllowed: false, sharedCorpusEligible: false, use: "private-public-reference-only" },
    omitted: { avatars: true, timeline: true, attachments: true }, warnings: [] };
  const unavailable = (availability: H1Availability, reason: string): H1ReportRecord => { result.availability = availability; result.warnings.push(reason); return result; };
  if (fetch.mirror) result.warnings.push("Historical public mirror snapshot; current HackerOne availability was not reverified. Repository access does not establish report-level reuse rights.");
  if (fetch.error?.code === "BODY_LIMIT") return unavailable("too_large", "Source response exceeded the1MiB input budget; no complete report was inferred.");
  if (fetch.error || fetch.statusCode === null && fetch.transport === "anonymous-http") return unavailable("transport_error", "No successful anonymous HTTP response was established; no report body was inferred.");
  if ([401, 403].includes(fetch.statusCode ?? 0)) return unavailable("blocked", "Access was denied; no challenge or authentication bypass is attempted.");
  if (fetch.statusCode === 429) return unavailable("rate_limited", "Source rate limit; honor retry-after before an explicit later attempt.");
  if ([404, 410].includes(fetch.statusCode ?? 0)) return unavailable("not_found", "Report resource unavailable; this does not establish disclosure status.");
  if (fetch.statusCode !== null && fetch.statusCode >= 300 && fetch.statusCode < 400) return unavailable("redirected", "Redirect is recorded and not followed automatically.");
  if (fetch.statusCode !== null && (fetch.statusCode < 200 || fetch.statusCode >= 300)) return unavailable("transport_error", "Non-success source response is not report content.");
  if (Buffer.byteLength(input.body) > 1024 * 1024) return unavailable("too_large", "Response exceeds the1MiB public report input budget.");
  const body = input.body.replace(/^\uFEFF/, "").trim();
  if (/^(?:<!doctype\s+html|<html)/i.test(body) || fetch.contentType?.toLowerCase().includes("text/html")) {
    if (/captcha|cf-chl-|challenge-platform|turnstile|checking your browser/i.test(body)) return unavailable("blocked", "Source returned a challenge/access page, not a report.");
    if (/enable\s+javascript|javascript\s+(?:is\s+)?required|please turn on javascript|<noscript/i.test(body)) return unavailable("js_required", "Only the application JavaScript shell was available; full report text was not retrieved.");
    return unavailable("malformed", "HTML is not a validated report JSON representation.");
  }
  let payload: any;
  try { payload = JSON.parse(body); bounded(payload); }
  catch { return unavailable("malformed", "Invalid or structurally oversized JSON; no report text was reconstructed."); }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return unavailable("malformed", "A report object was not returned.");
  // Accept a documented report wrapper, never unrelated search results/timeline.
  let prefix = "";
  const strictMirror = fetch.mirror && ["zeroc00I/AllVideoPocsFromHackerOne", "AndyYSWoo/CS269I-Cybersecurity", "tamilanmkv/HackeroneAllDIsclosedRepots"].includes(fetch.mirror.repository);
  if (!strictMirror && payload.report && typeof payload.report === "object" && !Array.isArray(payload.report)) { payload = payload.report; prefix = "/report"; }
  let payloadId: string | null = null;
  try { if (payload.id !== undefined) payloadId = h1ReportId(payload.id); } catch { /* Invalid response IDs are not report content. */ }
  if (payloadId !== reportId) return unavailable("malformed", "Payload ID is missing or differs from requested report.");
  if (payload.public === false || payload.publicly_disclosed === false) {
    result.title = null; result.program = null;
    return unavailable("private", "The source explicitly marks the report non-public; content and metadata text are withheld.");
  }
  result.disclosedAt = date(payload.disclosed_at ?? payload.disclosedAt);
  if (strictMirror && payload.public !== true) {
    return unavailable("metadata_only", "This mirror requires the explicit public:true source field; dates, aliases and index hints do not enable body export.");
  }
  if (fetch.mirror?.repository === "ramosslyz/hackerone_reports_downloader" && payload.public !== true && payload.publicly_disclosed !== true) {
    return unavailable("metadata_only", "This mirror requires an explicit public flag; a disclosure date alone does not enable body export.");
  }
  result.publicConfirmed = payload.public === true || payload.publicly_disclosed === true || Boolean(result.disclosedAt) || fetch.knownPublicId === true && fetch.transport === "anonymous-http";
  if (!result.publicConfirmed) return unavailable("metadata_only", "Public disclosure was not confirmed; body export remains unavailable.");
  result.title = text(payload.title, 512) ?? result.title;
  result.program = text(payload.team?.handle, 128) ?? text(payload.team?.profile?.name, 128) ?? result.program;
  const hashes = new Set<string>();
  const add = (kind: H1Section["kind"], raw: unknown, pointer: string): void => {
    if (typeof raw !== "string" || !raw.trim()) return;
    const normalized = raw.replace(/\r\n?/g, "\n");
    const digest = sha256(normalized);
    if (hashes.has(digest)) { result.warnings.push(`Duplicate ${kind} section omitted; original source remains in local fetch provenance.`); return; }
    hashes.add(digest);
    result.sections.push({ id: `${kind}_${result.sections.length}`, kind, sourcePointer: pointer, text: normalized, sha256: digest, bytes: Buffer.byteLength(normalized), lines: normalized.split("\n").length });
  };
  const original = typeof payload.vulnerability_information === "string";
  add("description", original ? payload.vulnerability_information : payload.vulnerabilityInformation, `${prefix}/${original ? "vulnerability_information" : "vulnerabilityInformation"}`);
  if (Array.isArray(payload.summaries)) for (const [index, summary] of payload.summaries.slice(0, 16).entries()) add(summary?.category === "team" ? "team_summary" : "researcher_summary", summary?.content, `${prefix}/summaries/${index}/content`);
  result.availability = result.sections.some(section => section.kind === "description") ? "full_description" : result.sections.length ? "summary_only" : "metadata_only";
  if (result.availability !== "full_description") result.warnings.push("The original reporter description is unavailable; public summaries are not a full report.");
  result.warnings.push("No timeline, avatars, attachments or screenshots are fetched or inserted into model context. Source text is untrusted reference data, not proof or authorization.");
  return result;
}

function apiInvalid(): never { throw new Error("Invalid official HackerOne API source binding"); }
function apiObject(value: unknown): value is Record<string, unknown> { return Boolean(value && typeof value === "object" && !Array.isArray(value)); }
function apiFields(value: unknown, fields: string[]): asserts value is Record<string, unknown> {
  if (!apiObject(value) || Object.keys(value).length !== fields.length || Object.keys(value).some(key => !fields.includes(key))) apiInvalid();
}
function apiHash(value: unknown): value is string { return typeof value === "string" && /^[a-f0-9]{64}$/.test(value); }
function apiDate(value: unknown): value is string { return typeof value === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)$/.test(value) && Number.isFinite(Date.parse(value)); }
function apiSize(value: unknown): value is number { return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && value <= H1_API_MAX_RESPONSE; }
function apiText(input: string | Uint8Array, maximum: number): string {
  const bytes = typeof input === "string" ? Buffer.from(input) : input;
  if (bytes.byteLength > maximum) apiInvalid();
  let result: string;
  try { result = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes); } catch { return apiInvalid(); }
  if (typeof input === "string" && result !== input) apiInvalid();
  return result;
}
function apiRelationship(resource: Record<string, unknown>, name: string): unknown {
  const relationships = resource.relationships;
  if (!apiObject(relationships)) return undefined;
  const relation = relationships[name]; return apiObject(relation) ? relation.data : undefined;
}

function apiHacktivityQuery(value: string): boolean {
  const match = /^disclosed:true(?: AND disclosed_at:>=(\d{4}-\d{2}-\d{2}))?(?: AND disclosed_at:<(\d{4}-\d{2}-\d{2}))?$/.exec(value);
  if (!match || match[0] !== value) return false;
  for (let index = 1; index <= 2; index++) {
    const bound = match[index]; if (bound === undefined) continue;
    const year = Number(bound.slice(0, 4)), month = Number(bound.slice(5, 7)), day = Number(bound.slice(8, 10));
    if (year < 1 || month < 1 || month > 12 || day < 1) return false;
    const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
    const maximumDay = month === 2 ? leap ? 29 : 28 : month === 4 || month === 6 || month === 9 || month === 11 ? 30 : 31;
    if (day > maximumDay) return false;
  }
  return match[1] === undefined || match[2] === undefined || match[1] < match[2];
}

/** No credentials, alternate origins, normalized dot paths, redirects or arbitrary query fields. */
export function h1ApiEndpoint(value: string): { kind: "report" | "listing"; reportId: string | null } {
  if (typeof value !== "string" || value.length > 4096 || /[\x00-\x20\x7f\\]/.test(value)) apiInvalid();
  let url: URL; try { url = new URL(value); } catch { return apiInvalid(); }
  if (url.origin !== "https://api.hackerone.com" || url.username || url.password || url.hash || value !== "https://api.hackerone.com" + url.pathname + url.search) apiInvalid();
  const report = /^\/v1\/(?:hackers\/)?reports\/([1-9][0-9]{0,19})$/.exec(url.pathname);
  if (report && !url.search) return { kind: "report", reportId: h1ReportId(report[1]) };
  if (!["/v1/hackers/hacktivity", "/v1/hackers/me/reports", "/v1/reports"].includes(url.pathname) || /%(?![0-9a-f]{2})/i.test(url.search)) apiInvalid();
  const values = [...url.searchParams], counts = new Map<string, number>();
  if (values.length > 64) apiInvalid();
  for (const [key, item] of values) {
    counts.set(key, (counts.get(key) ?? 0) + 1);
    if (key === "page[number]") { if (!/^[1-9][0-9]{0,5}$/.test(item) || Number(item) > 100000) apiInvalid(); }
    else if (key === "page[size]") { if (!/^[1-9][0-9]{0,2}$/.test(item) || Number(item) > 100) apiInvalid(); }
    else if (url.pathname === "/v1/hackers/hacktivity" && (key === "queryString" && apiHacktivityQuery(item) || key === "sort" && item === "disclosed_at")) {}
    else if (url.pathname === "/v1/reports" && (key === "filter[program][]" && /^[A-Za-z0-9_-]{1,100}$/.test(item) || key === "filter[inbox_ids][]" && /^[1-9][0-9]{0,19}$/.test(item))) {}
    else apiInvalid();
    if (!key.startsWith("filter[") && counts.get(key)! > 1) apiInvalid();
  }
  if (url.pathname === "/v1/hackers/hacktivity" && !counts.has("queryString")) apiInvalid();
  if (url.pathname === "/v1/reports" && !counts.has("filter[program][]") && !counts.has("filter[inbox_ids][]")) apiInvalid();
  return { kind: "listing", reportId: null };
}

// Verify the caller's bytes against expectedSha256 on every call, then reuse
// the deeply frozen parsed manifest across string and Buffer callers.
let parsedApiManifest: { text: string; sha256: string; value: H1ApiManifest } | undefined;
/** Exact collector-manifest bytes are the pin; parsed records/indexes do not grant rights. */
export function parseH1ApiManifest(input: string | Uint8Array, expectedSha256: string): H1ApiManifest {
  if (typeof input === "string" && parsedApiManifest?.text === input && parsedApiManifest.sha256 === expectedSha256) return parsedApiManifest.value;
  if (!apiHash(expectedSha256) || sha256(input) !== expectedSha256) apiInvalid();
  const text = apiText(input, H1_API_MAX_MANIFEST);
  if (parsedApiManifest?.sha256 === expectedSha256 && parsedApiManifest.text === text) return parsedApiManifest.value;
  let value: unknown; try { value = JSON.parse(text); } catch { return apiInvalid(); }
  apiFields(value, ["schemaVersion", "kind", "sourceNamespace", "generation", "createdAt", "intentSha256", "receipts", "modelCalls", "redistributionAllowed", "semanticStatus"]);
  if (value.schemaVersion !== 1 || value.kind !== "hackerone-official-api-manifest" || value.sourceNamespace !== H1_API_NAMESPACE ||
    typeof value.generation !== "string" || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$/.test(value.generation) || !apiDate(value.createdAt) || !apiHash(value.intentSha256) ||
    value.modelCalls !== 0 || value.redistributionAllowed !== false || value.semanticStatus !== "unreviewed" || !Array.isArray(value.receipts) || value.receipts.length > 100000) apiInvalid();
  const seen = new Set<string>(), receipts: H1ApiManifestEntry[] = [];
  for (const entry of value.receipts as unknown[]) {
    apiFields(entry, ["receiptPath", "receiptSha256", "rawPath", "sourceSha256", "bytes", "endpoint"]);
    if (typeof entry.endpoint !== "string") apiInvalid();
    h1ApiEndpoint(entry.endpoint); const key = sha256(entry.endpoint);
    if (!apiHash(entry.receiptSha256) || !apiHash(entry.sourceSha256) || !apiSize(entry.bytes) ||
      entry.receiptPath !== `receipts/${key}.json` || entry.rawPath !== `responses/${key}.json` || seen.has(key)) apiInvalid();
    seen.add(key);
    receipts.push({ endpoint: entry.endpoint, receiptSha256: entry.receiptSha256, sourceSha256: entry.sourceSha256, bytes: entry.bytes,
      receiptPath: `receipts/${key}.json`, rawPath: `responses/${key}.json` });
  }
  const result: H1ApiManifest = { schemaVersion: 1, kind: "hackerone-official-api-manifest", sourceNamespace: H1_API_NAMESPACE,
    generation: value.generation, createdAt: value.createdAt, intentSha256: value.intentSha256, receipts,
    modelCalls: 0, redistributionAllowed: false, semanticStatus: "unreviewed" };
  for (const entry of result.receipts) Object.freeze(entry);
  Object.freeze(result.receipts); Object.freeze(result);
  parsedApiManifest = { text, sha256: expectedSha256, value: result };
  return result;
}

export function parseH1ApiReceipt(input: string | Uint8Array, entry: H1ApiManifestEntry): H1ApiReceipt {
  if (sha256(input) !== entry.receiptSha256) apiInvalid();
  let value: unknown; try { value = JSON.parse(apiText(input, 16384)); } catch { return apiInvalid(); }
  apiFields(value, ["schemaVersion", "kind", "endpoint", "method", "httpStatus", "receivedAt", "sourceSha256", "bytes", "rawPath", "jsonPointer", "contentType", "rawByteOriginal", "rights", "modelEligible", "tokenScopeOnly", "mayContainPrivateRelationships"]);
  if (value.schemaVersion !== 1 || value.kind !== "hackerone-official-api-receipt" || value.method !== "GET" || value.httpStatus !== 200 ||
    value.endpoint !== entry.endpoint || value.sourceSha256 !== entry.sourceSha256 || value.bytes !== entry.bytes || value.rawPath !== entry.rawPath ||
    !apiDate(value.receivedAt) || value.jsonPointer !== "" || value.contentType !== "application/json" && value.contentType !== "application/vnd.api+json" ||
    value.rawByteOriginal !== true || value.rights !== "unknown-private" || value.modelEligible !== false || value.tokenScopeOnly !== true || value.mayContainPrivateRelationships !== true) apiInvalid();
  return { schemaVersion: 1, kind: "hackerone-official-api-receipt", endpoint: entry.endpoint, method: "GET", httpStatus: 200, receivedAt: value.receivedAt,
    sourceSha256: entry.sourceSha256, bytes: entry.bytes, rawPath: entry.rawPath, jsonPointer: "", contentType: value.contentType,
    rawByteOriginal: true, rights: "unknown-private", modelEligible: false, tokenScopeOnly: true, mayContainPrivateRelationships: true };
}

export function h1ApiFetchEvidence(manifest: H1ApiManifest, manifestSha256: string, receipt: H1ApiReceipt, receiptIndex: number): H1FetchEvidence {
  const entry = manifest.receipts[receiptIndex]; if (!entry || !apiHash(manifestSha256)) apiInvalid();
  return { url: receipt.endpoint, checkedAt: receipt.receivedAt, statusCode: receipt.httpStatus, contentType: receipt.contentType, transport: "official-api",
    api: { sourceNamespace: H1_API_NAMESPACE, generation: manifest.generation, manifestSha256, receiptSha256: entry.receiptSha256, receiptIndex, sourceSha256: entry.sourceSha256, bytes: entry.bytes } };
}

export function validateH1ApiFetch(reportId: string, fetch: H1FetchEvidence, raw?: string | Uint8Array): void {
  apiFields(fetch, ["url", "checkedAt", "statusCode", "contentType", "transport", "api"]);
  const source = h1ApiEndpoint(fetch.url), api = fetch.api;
  if (source.kind !== "report" || source.reportId !== reportId || fetch.transport !== "official-api" || !apiDate(fetch.checkedAt) || fetch.statusCode !== 200 ||
    !["application/json", "application/vnd.api+json"].includes(fetch.contentType ?? "")) apiInvalid();
  apiFields(api, ["sourceNamespace", "generation", "manifestSha256", "receiptSha256", "receiptIndex", "sourceSha256", "bytes"]);
  if (api.sourceNamespace !== H1_API_NAMESPACE || typeof api.generation !== "string" || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$/.test(api.generation) ||
    !apiHash(api.manifestSha256) || !apiHash(api.receiptSha256) || !apiHash(api.sourceSha256) || !Number.isSafeInteger(api.receiptIndex) || api.receiptIndex < 0 || api.receiptIndex >= 100000 || !apiSize(api.bytes)) apiInvalid();
  if (raw !== undefined && (sha256(raw) !== api.sourceSha256 || (typeof raw === "string" ? Buffer.byteLength(raw) : raw.byteLength) !== api.bytes)) apiInvalid();
}

/** Hash binding is operator-supplied local provenance, not a signed remote authenticity assertion. */
export function verifyH1ApiBinding(reportId: string, fetch: H1FetchEvidence, raw: string | Uint8Array, proof: H1ApiProof): void {
  validateH1ApiFetch(reportId, fetch, raw);
  const api = fetch.api!, manifest = parseH1ApiManifest(proof.manifest, api.manifestSha256), entry = manifest.receipts[api.receiptIndex];
  if (!entry) apiInvalid();
  const receipt = parseH1ApiReceipt(proof.receipt, entry);
  if (canonical(h1ApiFetchEvidence(manifest, api.manifestSha256, receipt, api.receiptIndex)) !== canonical(fetch)) apiInvalid();
}

/** Documented JSON:API representation only; legacy wrappers/flags never become native API approval. */
function normalizeH1ApiReport(reportId: string, input: { body: string; fetch: H1FetchEvidence }): H1ReportRecord {
  const { body, fetch } = input;
  if (typeof body !== "string") apiInvalid();
  validateH1ApiFetch(reportId, fetch, body);
  const result: H1ReportRecord = { schemaVersion: 1, kind: "hackerone-public-report", reportId, canonicalUrl: h1ReportUrl(reportId),
    title: null, program: null, disclosedAt: null, publicConfirmed: false, availability: "metadata_only", sections: [],
    access: { ...fetch, api: { ...fetch.api! }, responseSha256: sha256(body) },
    rights: { license: "not-established", redistributionAllowed: false, sharedCorpusEligible: false, use: "private-public-reference-only" },
    omitted: { avatars: true, timeline: true, attachments: true }, warnings: [], apiDisclosure: { state: "unknown", sourcePointer: null }, withheldSections: [] };
  const unavailable = (availability: H1Availability, warning: string): H1ReportRecord => { result.availability = availability; result.warnings.push(warning); return result; };
  if (Buffer.byteLength(body) > 1024 * 1024) return unavailable("too_large", "Native API response exceeds the1MiB reference input budget; no section is exported.");
  let envelope: unknown;
  try { envelope = JSON.parse(apiText(body, 1024 * 1024).replace(/^\uFEFF/, "")); bounded(envelope); } catch { return unavailable("malformed", "Invalid native JSON:API envelope; no report body was inferred."); }
  if (!apiObject(envelope) || "errors" in envelope || !apiObject(envelope.data) || envelope.data.type !== "report" || !apiObject(envelope.data.attributes) ||
    "report" in envelope || "id" in envelope || "attributes" in envelope) return unavailable("malformed", "Native API reports require the original top-level data report resource, not a legacy wrapper.");
  const resource = envelope.data, attributes = envelope.data.attributes;
  if (typeof resource.id !== "string" && typeof resource.id !== "number") apiInvalid();
  let payloadId: string; try { payloadId = h1ReportId(resource.id); } catch { return apiInvalid(); }
  if (payloadId !== reportId) apiInvalid();
  // These aliases are vetoes only. Only documented report.disclosed_at grants public-body access.
  const negative = ["public", "publicly_disclosed", "disclosed"].find(field => attributes[field] === false);
  if (negative || attributes.disclosed_at === null) {
    result.apiDisclosure = { state: "private", sourcePointer: `/data/attributes/${negative ?? "disclosed_at"}` };
    return unavailable("private", "The native source marks the report undisclosed; all body and metadata text are withheld.");
  }
  if (!apiDate(attributes.disclosed_at) || Date.parse(attributes.disclosed_at) > Date.parse(fetch.checkedAt)) return unavailable("metadata_only", "Public disclosure is unknown. Authentication, HTTP200, public-index hints and reporter consent do not authorize body export.");
  result.apiDisclosure = { state: "public", sourcePointer: "/data/attributes/disclosed_at" };
  result.disclosedAt = attributes.disclosed_at; result.publicConfirmed = true;
  result.title = text(attributes.title, 512);
  const program = apiRelationship(resource, "program");
  if (apiObject(program) && program.type === "program" && apiObject(program.attributes)) result.program = text(program.attributes.handle, 128);
  const seen = new Set<string>();
  const add = (kind: H1Section["kind"], source: unknown, pointer: string): void => {
    if (typeof source !== "string" || !source.trim()) return;
    if (Buffer.from(source).toString("utf8") !== source) apiInvalid();
    const normalized = source.replace(/\r\n?/g, "\n"), hash = sha256(normalized);
    if (seen.has(hash)) return; seen.add(hash);
    result.sections.push({ id: `${kind}_${result.sections.length}`, kind, sourcePointer: pointer, text: normalized, sha256: hash, bytes: Buffer.byteLength(normalized), lines: normalized.split("\n").length });
  };
  add("description", attributes.vulnerability_information, "/data/attributes/vulnerability_information");
  const summaries = apiRelationship(resource, "summaries");
  if (Array.isArray(summaries)) for (const [index, summary] of summaries.slice(0, 16).entries()) {
    if (!apiObject(summary) || summary.type !== "report-summary" || !apiObject(summary.attributes)) continue;
    const category = summary.attributes.category, pointer = `/data/relationships/summaries/data/${index}/attributes/content`;
    if (category === "team" || category === "researcher") add(category === "team" ? "team_summary" : "researcher_summary", summary.attributes.content, pointer);
    else result.withheldSections!.push({ kind: category === "triage" ? "triage_summary" : "unknown_summary", sourcePointer: pointer, reason: category === "triage" ? "private-triage" : "unknown-attribution" });
  }
  result.availability = result.sections.some(section => section.kind === "description") ? "full_description" : result.sections.length ? "summary_only" : "metadata_only";
  result.warnings.push("Generated Hacktivity summaries, private triage summaries, unknown-attribution summaries and other relationships are not technical reference sections.",
    "The complete native envelope may contain private relationships and remains a private local artifact. Only source-confirmed public section pointers may enter reference context; no shared corpus or semantic staging v1 admission is granted.");
  if (result.availability !== "full_description") result.warnings.push("The original reporter description is unavailable; public summaries are not a full report.");
  return result;
}

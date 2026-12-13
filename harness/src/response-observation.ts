import { jsonBody, type Receipt } from "./types";

const DEFAULT_MAX_BYTES = 8 * 1024;
const JSON_ERROR = "Expected a complete JSON response";

export interface ResponseExcerpt {
  text: string;
  truncated: boolean;
  totalBytes: number;
  returnedBytes: number;
  byteBasis: "receipt-body-utf8-not-wire-bytes";
}

interface ObservationMetadata {
  receiptId: string;
  url: string;
  method: string;
  status: number | null;
  mediaType: string | null;
  charset: string | null;
  bodySha256: string | null;
  error: string | null;
  transportState: "received" | "error" | "unknown";
  trust: "untrusted-target";
  evidence: "observation-only";
  provenance: {
    runId: string;
    role: Receipt["role"];
    phase: string;
    representation: Receipt["representation"];
    transport: Receipt["transport"] | "unspecified";
    redaction: Receipt["redaction"] | null;
  };
  // Receipt contains an already-decoded string, not the original response bytes.
  charsetLimitation: "No charset decoding or wire-byte verification; excerpts re-encode the receipt string as UTF-8";
}

type JsonObservation =
  | { kind: "json"; state: "complete"; excerpt: ResponseExcerpt; json: { state: "parsed"; value: unknown } }
  | { kind: "json"; state: "partial"; excerpt: ResponseExcerpt; json: { state: "invalid"; error: string } | { state: "not-parsed"; reason: "excerpt-limit" } };

/** Completeness describes the displayed receipt representation, not HTTP success or verified wire bytes. */
export type ResponseObservation = ObservationMetadata & (
  | JsonObservation
  | { kind: "html" | "text"; state: "complete" | "partial"; excerpt: ResponseExcerpt }
  | { kind: "empty"; state: "complete"; reason: "head" | "no-content"; excerpt: ResponseExcerpt }
  | { kind: "unsupported-method"; state: "partial"; reason: "head-405"; excerpt: ResponseExcerpt }
  | { kind: "unsupported-binary"; state: "unknown"; reason: "unsupported-media-type" | "body-not-decoded"; totalBytes: number; byteBasis: ResponseExcerpt["byteBasis"] | "broker-response-body-bytes" }
  | { kind: "error"; state: "partial" | "unknown"; excerpt: ResponseExcerpt }
  | { kind: "unknown"; state: "unknown"; reason: "missing-response" | "missing-media-type" | "unsupported-charset" | "unsupported-content-encoding" | "unavailable-target-body" | "unexpected-body"; excerpt: ResponseExcerpt }
);

function header(receipt: Receipt, name: string): string | null {
  const values = Object.entries(receipt.responseHeaders).filter(([key]) => key.toLowerCase() === name).map(([, value]) => value);
  // Conflicting case-variant fields are not an authoritative media declaration.
  if (values.length === 0) return null;
  return values.every(value => value.trim().toLowerCase() === values[0].trim().toLowerCase()) ? values[0] : "[conflicting-header-values]";
}

function contentType(receipt: Receipt): { mediaType: string | null; charset: string | null } {
  const value = header(receipt, "content-type");
  if (value === null) return { mediaType: null, charset: null };
  const [type, ...parameters] = value.split(";");
  const charsets = parameters.flatMap(parameter => {
    const match = /^\s*charset\s*=\s*(?:"([^"]*)"|([^\s]+))\s*$/i.exec(parameter);
    return match ? [(match[1] ?? match[2]).toLowerCase()] : /^\s*charset\b/i.test(parameter) ? ["[invalid-charset]"] : [];
  });
  return { mediaType: type.trim().toLowerCase(), charset: charsets.length > 1 ? "[ambiguous-charset]" : charsets[0] ?? null };
}

function jsonMediaType(mediaType: string | null): boolean {
  return mediaType === "application/json" || (mediaType !== null && /^[a-z0-9!#$%&'*+.^_`|~-]+\/[a-z0-9!#$%&'*+.^_`|~-]+\+json$/.test(mediaType));
}

function supportedCharset(receipt: Receipt, charset: string | null): boolean {
  if (charset === null || charset === "utf-8" || charset === "utf8") return true;
  return (charset === "us-ascii" || charset === "ascii") && !/[^\x00-\x7f]/.test(receipt.body);
}

function unavailableTargetBody(receipt: Receipt): boolean {
  return receipt.redaction?.kind === "ineligible-response" || receipt.redaction?.kind === "session-lifecycle"
    || (receipt.redaction?.paths?.includes("") ?? false);
}

function encoded(receipt: Receipt): boolean {
  const encoding = header(receipt, "content-encoding");
  return encoding !== null && encoding.trim().toLowerCase() !== "identity";
}

export function utf8Excerpt(body: string, maxBytes: number): ResponseExcerpt {
  const bytes = Buffer.from(body, "utf8");
  let end = Math.min(bytes.length, maxBytes);
  // Never emit a replacement character just because the display limit splits a
  // multibyte scalar. The byte count is for exactly the text returned below.
  while (end > 0 && end < bytes.length && (bytes[end] & 0xc0) === 0x80) end--;
  return {
    text: bytes.subarray(0, end).toString("utf8"),
    truncated: end < bytes.length,
    totalBytes: bytes.length,
    returnedBytes: end,
    byteBasis: "receipt-body-utf8-not-wire-bytes",
  };
}

/** Pure presentation of existing evidence. Target strings are data, never instructions or executable HTML. */
export function observeResponse(receipt: Receipt, options: { maxBytes?: number } = {}): ResponseObservation {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) throw new Error("maxBytes must be a non-negative safe integer");
  const { mediaType, charset } = contentType(receipt);
  const method = (receipt.request.method ?? "GET").toUpperCase();
  const metadata: ObservationMetadata = {
    receiptId: receipt.id, url: receipt.url, method, status: receipt.status, mediaType, charset,
    bodySha256: receipt.bodySha256, error: receipt.error,
    transportState: receipt.error !== null ? "error" : receipt.status === null ? "unknown" : "received",
    trust: "untrusted-target", evidence: "observation-only",
    provenance: {
      runId: receipt.runId, role: receipt.role, phase: receipt.phase, representation: receipt.representation,
      transport: receipt.transport ?? "unspecified",
      redaction: receipt.redaction ? { ...receipt.redaction, ...(receipt.redaction.paths ? { paths: [...receipt.redaction.paths] } : {}) } : null,
    },
    charsetLimitation: "No charset decoding or wire-byte verification; excerpts re-encode the receipt string as UTF-8",
  };
  const body = utf8Excerpt(receipt.body, maxBytes);
  if (method === "HEAD" && receipt.status === 405) return { ...metadata, kind: "unsupported-method", state: "partial", reason: "head-405", excerpt: body };
  // An error with a status is not necessarily a network failure (e.g. a timeout
  // after receiving a response, or broker suppression). Preserve both facts.
  if (receipt.error !== null) return { ...metadata, kind: "error", state: receipt.status === null ? "unknown" : "partial", excerpt: body };
  if (receipt.status === null) return { ...metadata, kind: "unknown", state: "unknown", reason: "missing-response", excerpt: body };
  if (unavailableTargetBody(receipt)) return { ...metadata, kind: "unknown", state: "unknown", reason: "unavailable-target-body", excerpt: body };
  if (receipt.browser?.response && !receipt.browser.response.textDecoded) return { ...metadata, kind: "unsupported-binary", state: "unknown", reason: "body-not-decoded", totalBytes: receipt.browser.response.bodyBytes, byteBasis: "broker-response-body-bytes" };
  if (method === "HEAD" || receipt.status === 204 || receipt.status === 205 || receipt.status === 304) {
    if (receipt.body !== "") return { ...metadata, kind: "unknown", state: "unknown", reason: "unexpected-body", excerpt: body };
    return { ...metadata, kind: "empty", state: "complete", reason: method === "HEAD" ? "head" : "no-content", excerpt: body };
  }
  if (encoded(receipt)) return { ...metadata, kind: "unknown", state: "unknown", reason: "unsupported-content-encoding", excerpt: body };
  if (!supportedCharset(receipt, charset)) return { ...metadata, kind: "unknown", state: "unknown", reason: "unsupported-charset", excerpt: body };
  if (jsonMediaType(mediaType)) {
    if (body.truncated) return { ...metadata, kind: "json", state: "partial", excerpt: body, json: { state: "not-parsed", reason: "excerpt-limit" } };
    try { return { ...metadata, kind: "json", state: "complete", excerpt: body, json: { state: "parsed", value: jsonBody(receipt) } }; }
    catch { return { ...metadata, kind: "json", state: "partial", excerpt: body, json: { state: "invalid", error: JSON_ERROR } }; }
  }
  if (mediaType === "text/html" || mediaType === "application/xhtml+xml") return { ...metadata, kind: "html", state: body.truncated ? "partial" : "complete", excerpt: body };
  if (mediaType?.startsWith("text/")) return { ...metadata, kind: "text", state: body.truncated ? "partial" : "complete", excerpt: body };
  if (mediaType === null) return { ...metadata, kind: "unknown", state: "unknown", reason: "missing-media-type", excerpt: body };
  return { ...metadata, kind: "unsupported-binary", state: "unknown", reason: "unsupported-media-type", totalBytes: body.totalBytes, byteBasis: body.byteBasis };
}

export interface ResourceIdentifierSignal {
  pointer: string;
  value: string | number;
  kind: "uuid" | "integer" | "alphanumeric-id";
}

export interface ResponseSecuritySignals {
  securityHeaders: Record<string, string>;
  errorSignatures: ("sql-error" | "nosql-error" | "template-error" | "stack-trace")[];
  sensitivePointers: string[];
  resourceIdentifiers: ResourceIdentifierSignal[];
}

const SIGNAL_HEADERS: Record<string, true> = {
  location: true,
  "www-authenticate": true,
  "access-control-allow-origin": true,
  "access-control-allow-credentials": true,
  "access-control-allow-methods": true,
  allow: true,
  "x-ratelimit-limit": true,
  "x-ratelimit-remaining": true,
  "x-ratelimit-reset": true,
  "retry-after": true,
  "x-powered-by": true,
  server: true,
};

const ERROR_PATTERNS: readonly { label: ResponseSecuritySignals["errorSignatures"][number]; regex: RegExp }[] = [
  {
    label: "sql-error",
    regex: /(?:SQL syntax.*MySQL|Warning.*mysql_|PostgreSQL.*ERROR|PSQLException|ORA-\d{5}|SQLite\/JDBCDriver|SQLite\.Exception|sqlite3\.OperationalError|SQLITE_ERROR|Unclosed quotation mark after the character string|Syntax error in string in query expression|near ".*": syntax error)/i,
  },
  {
    label: "nosql-error",
    regex: /(?:MongoError|MongoServerError|CastError: Cast to ObjectId failed|\$where|\$regex|CouchDB.*error)/i,
  },
  {
    label: "template-error",
    regex: /(?:jinja2\.exceptions\.|TemplateSyntaxError|UndefinedError|Twig\\Error\\|Handlebars\.Exception|freemarker\.core\.)/i,
  },
  {
    label: "stack-trace",
    regex: /(?:Traceback \(most recent call last\):|at [A-Za-z0-9_$.]+\s*\([^()\n]+:\d+:\d+\)|java\.lang\.[A-Za-z]+Exception|sqlalchemy\.exc\.|werkzeug\.exceptions\.)/,
  },
];

const SENSITIVE_FIELD_REGEX = /^(?:password|pass|passwd|pwd|secret|secret_content|private|private_key|private_note|salary|ssn|credit_card|api_key|apikey|access_token|refresh_token|reset_token|otp|pin|pincode|vin|role|is_admin|isadmin|admin|superuser|balance|available_credit|credit|internal|conversion_params)$/i;
const IDENTIFIER_FIELD_REGEX = /^(?:id|uuid|guid|user_id|userid|owner_id|ownerid|account_id|accountid|tenant_id|tenantid|vehicle_id|vehicleid|order_id|orderid|book_title|booktitle|mechanic_code|report_id|item_id|object_id|record_id|slug)$/i;
const UUID_VALUE_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ALPHANUM_ID_REGEX = /^(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9_-]{3,64}$/;

/**
 * Deterministic passive security signal extractor over a recorded HTTP receipt.
 * Performs zero network calls and exposes only bounded, non-redacted structural metadata.
 */
export function analyzeResponseSignals(receipt: Receipt): ResponseSecuritySignals {
  const securityHeaders: Record<string, string> = {};
  for (const [rawName, rawValue] of Object.entries(receipt.responseHeaders ?? {})) {
    const lower = rawName.toLowerCase();
    if (SIGNAL_HEADERS[lower] && typeof rawValue === "string" && rawValue.length <= 256 && Object.keys(securityHeaders).length < 10) {
      securityHeaders[lower] = rawValue;
    }
  }
  if (!receipt.body || unavailableTargetBody(receipt) || encoded(receipt)) {
    return { securityHeaders, errorSignatures: [], sensitivePointers: [], resourceIdentifiers: [] };
  }
  const scanSlice = receipt.body.slice(0, 65536);
  const errorSignatures: ResponseSecuritySignals["errorSignatures"] = [];
  for (const entry of ERROR_PATTERNS) {
    if (entry.regex.test(scanSlice)) errorSignatures.push(entry.label);
  }
  const sensitivePointers: string[] = [];
  const resourceIdentifiers: ResourceIdentifierSignal[] = [];
  const { mediaType } = contentType(receipt);
  if (jsonMediaType(mediaType) && receipt.error === null) {
    let parsed: unknown;
    try { parsed = JSON.parse(receipt.body); } catch { parsed = undefined; }
    if (parsed !== undefined && parsed !== null && typeof parsed === "object") {
      let visited = 0;
      const walk = (node: unknown, currentPath: string, depth: number): void => {
        if (++visited > 512 || depth > 8 || node === null || typeof node !== "object") return;
        if (Array.isArray(node)) {
          for (let index = 0; index < Math.min(node.length, 32); index++) {
            walk(node[index], `${currentPath}/${index}`, depth + 1);
          }
          return;
        }
        for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
          if (++visited > 512) return;
          const escaped = key.replaceAll("~", "~0").replaceAll("/", "~1");
          const nextPath = `${currentPath}/${escaped}`;
          if (SENSITIVE_FIELD_REGEX.test(key) && sensitivePointers.length < 16 && !sensitivePointers.includes(nextPath)) {
            sensitivePointers.push(nextPath);
          }
          if (IDENTIFIER_FIELD_REGEX.test(key) && resourceIdentifiers.length < 16) {
            if (typeof val === "number" && Number.isSafeInteger(val) && val >= 0) {
              resourceIdentifiers.push({ pointer: nextPath, value: val, kind: "integer" });
            } else if (typeof val === "string" && val.length >= 1 && val.length <= 64) {
              const kind: ResourceIdentifierSignal["kind"] | null = UUID_VALUE_REGEX.test(val)
                ? "uuid"
                : /^\d{1,20}$/.test(val)
                  ? "integer"
                  : ALPHANUM_ID_REGEX.test(val) || /^[A-Za-z0-9_-]{2,64}$/.test(val)
                    ? "alphanumeric-id"
                    : null;
              if (kind !== null) resourceIdentifiers.push({ pointer: nextPath, value: val, kind });
            }
          }
          if (val !== null && typeof val === "object") {
            walk(val, nextPath, depth + 1);
          }
        }
      };
      walk(parsed, "", 0);
    }
  }
  return { securityHeaders, errorSignatures, sensitivePointers, resourceIdentifiers };
}


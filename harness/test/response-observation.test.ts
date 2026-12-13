import { expect, test } from "bun:test";
import { analyzeResponseSignals, observeResponse } from "../src/response-observation";
import { jsonBody, type Receipt } from "../src/types";

function receipt(overrides: Partial<Receipt> = {}): Receipt {
  return {
    id: "receipt-fixture", runId: "run-fixture", role: "researcher", phase: "discovery",
    startedAt: "2026-01-01T00:00:00Z", finishedAt: "2026-01-01T00:00:01Z",
    request: { target: "owned-fixture", actor: "anonymous", path: "/", method: "GET" },
    actor: { id: "anonymous", generation: 0 }, url: "https://owned.invalid/",
    status: 200, responseHeaders: { "content-type": "text/plain; charset=utf-8" },
    bodyPath: null, bodySha256: "recorded-body-hash", body: "fixture", error: null,
    representation: "node-http-body-not-packet-capture", transport: "injected-host-test",
    ...overrides,
  };
}

test.each([
  [0, "", 0], [1, "A", 1], [2, "A", 1], [3, "Aé", 3], [4, "Aé", 3],
  [5, "Aé", 3], [6, "Aé€", 6], [7, "Aé€", 6], [8, "Aé€", 6],
  [9, "Aé€", 6], [10, "Aé€😀", 10], [11, "Aé€😀Z", 11], [12, "Aé€😀Z", 11],
] as const)("UTF-8 excerpt limit %i preserves whole scalars and exact byte accounting", (limit, text, returnedBytes) => {
  const result = observeResponse(receipt({ body: "Aé€😀Z" }), { maxBytes: limit });
  expect(result.kind).toBe("text");
  if (result.kind !== "text") throw new Error("Expected text observation");
  expect(result.excerpt).toEqual({ text, totalBytes: 11, returnedBytes, truncated: returnedBytes < 11, byteBasis: "receipt-body-utf8-not-wire-bytes" });
  expect(Buffer.byteLength(result.excerpt.text, "utf8")).toBe(returnedBytes);
  expect(result.state).toBe(returnedBytes < 11 ? "partial" : "complete");
});

test("invalid observation byte limits fail explicitly", () => {
  for (const maxBytes of [-1, 0.5, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1]) {
    expect(() => observeResponse(receipt(), { maxBytes })).toThrow("maxBytes must be a non-negative safe integer");
  }
});

test.each(["application/json", "Application/Problem+JSON", "application/vnd.api+json", "model/fixture+json"])("case-insensitive header and media type %s parses complete JSON", mediaType => {
  const source = receipt({ body: '{"label":"é😀","nested":[1,true,null]}', responseHeaders: { "CoNtEnT-TyPe": `${mediaType}; CHARSET="UTF-8"` } });
  const result = observeResponse(source);
  expect(result.kind).toBe("json");
  if (result.kind !== "json") throw new Error("Expected JSON observation");
  expect(result.state).toBe("complete");
  expect(result.json).toEqual({ state: "parsed", value: { label: "é😀", nested: [1, true, null] } });
  expect(result.mediaType).toBe(mediaType.toLowerCase());
  expect(result.charset).toBe("utf-8");
  expect(jsonBody(source)).toEqual({ label: "é😀", nested: [1, true, null] });
});

test.each(["null", "false", "0", '"value"', "[]"])("JSON scalar or container %s is not mistaken for a parse failure", body => {
  const source = receipt({ body, responseHeaders: { "content-type": "application/json" } });
  const result = observeResponse(source);
  if (result.kind !== "json") throw new Error("Expected JSON observation");
  expect(result.json.state).toBe("parsed");
  expect(jsonBody(source)).toEqual(JSON.parse(body));
});

test.each(['{"incomplete":', "<html>not JSON</html>", "", "{invalid}"])("malformed or mislabeled JSON stays a parse failure: %s", body => {
  const source = receipt({ body, responseHeaders: { "content-type": "application/json" } });
  const result = observeResponse(source);
  if (result.kind !== "json") throw new Error("Expected JSON parse failure");
  expect(result.state).toBe("partial");
  expect(result.json).toEqual({ state: "invalid", error: "Expected a complete JSON response" });
  expect(result.excerpt.text).toBe(body);
  expect(() => jsonBody(source)).toThrow("Expected a complete JSON response");
});

test("truncated JSON is not parsed or converted into a partial object; checker gate sees the complete body", () => {
  const source = receipt({ body: '{"label":"é😀"}', responseHeaders: { "content-type": "application/json" } });
  const result = observeResponse(source, { maxBytes: 11 });
  if (result.kind !== "json") throw new Error("Expected JSON observation");
  expect(result.state).toBe("partial");
  expect(result.json).toEqual({ state: "not-parsed", reason: "excerpt-limit" });
  expect(result.excerpt.truncated).toBe(true);
  expect(result.excerpt.returnedBytes).toBeLessThanOrEqual(11);
  expect(jsonBody(source)).toEqual({ label: "é😀" });
});

test.each(["text/html", "application/xhtml+xml"])("GET %s stays an untrusted HTML observation, not a finding", mediaType => {
  const html = '<html><script>throw new Error("must not execute")</script><div>{"reflected":"marker"}</div></html>';
  const source = receipt({ body: html, responseHeaders: { "CONTENT-TYPE": mediaType } });
  const result = observeResponse(source);
  expect(result).toMatchObject({ kind: "html", status: 200, transportState: "received", trust: "untrusted-target", evidence: "observation-only" });
  if (result.kind !== "html") throw new Error("Expected HTML observation");
  expect(result.excerpt.text).toBe(html);
  expect(Object.hasOwn(result, "json")).toBe(false);
  expect(Object.hasOwn(result, "finding")).toBe(false);
});

test("JSON-looking plain text is not promoted to JSON", () => {
  const source = receipt({ body: '{"admin":true}' });
  expect(observeResponse(source).kind).toBe("text");
});

test.each([200, 403])("empty HEAD %i preserves status without requiring JSON", status => {
  const source = receipt({ request: { target: "owned-fixture", actor: "anonymous", path: "/", method: "head" }, status, body: "", responseHeaders: { "content-type": "application/json" } });
  const result = observeResponse(source);
  expect(result).toMatchObject({ kind: "empty", reason: "head", state: "complete", status, method: "HEAD", transportState: "received" });
});

test("HEAD 405 is unsupported-method, not success or a fabricated network error", () => {
  const source = receipt({ request: { target: "owned-fixture", actor: "anonymous", path: "/", method: "HEAD" }, status: 405, body: "" });
  expect(observeResponse(source)).toMatchObject({ kind: "unsupported-method", reason: "head-405", state: "partial", status: 405, error: null, transportState: "received" });
  expect(observeResponse({ ...source, error: "existing receipt diagnostic" })).toMatchObject({ kind: "unsupported-method", error: "existing receipt diagnostic" });
});

test("204 is empty; unexpected protocol bodies are not discarded or called complete", () => {
  const source = receipt({ status: 204, body: "" });
  expect(observeResponse(source)).toMatchObject({ kind: "empty", reason: "no-content", state: "complete" });
  expect(observeResponse({ ...source, body: "unexpected" })).toMatchObject({ kind: "unknown", reason: "unexpected-body", excerpt: { text: "unexpected" } });
});

test("HTTP target failure is still a received response; broker errors retain their diagnostic and partial body", () => {
  expect(observeResponse(receipt({ status: 500, body: "target failed" }))).toMatchObject({ kind: "text", status: 500, transportState: "received" });
  const failed = receipt({ status: null, error: "fixture connection failure", body: "" });
  expect(observeResponse(failed)).toMatchObject({ kind: "error", state: "unknown", status: null, error: "fixture connection failure" });
  expect(() => jsonBody(failed)).toThrow("fixture connection failure");
  expect(observeResponse(receipt({ error: "deadline after response", body: "partial", status: 200 }))).toMatchObject({ kind: "error", state: "partial", status: 200, excerpt: { text: "partial" } });
  expect(observeResponse(receipt({ status: null, error: null }))).toMatchObject({ kind: "unknown", reason: "missing-response" });
});

test("binary observations do not expose or reinterpret decoded binary as text or JSON", () => {
  const source = receipt({ body: "\u0000\ufffdPNG", responseHeaders: { "content-type": "image/png" } });
  const result = observeResponse(source, { maxBytes: 1 });
  expect(result).toMatchObject({ kind: "unsupported-binary", state: "unknown", mediaType: "image/png", totalBytes: 7, byteBasis: "receipt-body-utf8-not-wire-bytes" });
  expect(Object.hasOwn(result, "excerpt")).toBe(false);
});

test("unknown media, unsupported charsets and encodings preserve their limitations without guessing", () => {
  expect(observeResponse(receipt({ responseHeaders: {} }))).toMatchObject({ kind: "unknown", reason: "missing-media-type" });
  for (const responseHeaders of [
    { "content-type": "application/json; charset=iso-8859-1" },
    { "content-type": "application/json; charset=utf-8; charset=ascii" },
    { "content-type": "application/json; charset=us-ascii" },
    { "content-type": "application/json; charset=" },
  ]) {
    const source = receipt({ body: '{"label":"é"}', responseHeaders });
    expect(observeResponse(source)).toMatchObject({ kind: "unknown", reason: "unsupported-charset" });
  }
  const compressed = receipt({ body: "{}", responseHeaders: { "content-type": "application/json", "Content-Encoding": "gzip" } });
  expect(observeResponse(compressed)).toMatchObject({ kind: "unknown", reason: "unsupported-content-encoding" });
});

test("synthetic suppression JSON is not treated as target JSON, and original receipts remain unchanged", () => {
  const source = receipt({ body: '{"responseEvidenceSuppressed":true}', responseHeaders: { "content-type": "application/json" }, redaction: { kind: "ineligible-response", rawBodyStored: false, paths: [""] } });
  const before = JSON.stringify(source);
  const result = observeResponse(source);
  expect(result).toMatchObject({ kind: "unknown", reason: "unavailable-target-body", receiptId: source.id, bodySha256: source.bodySha256, url: source.url, method: "GET", provenance: { runId: source.runId, role: "researcher", phase: "discovery", transport: "injected-host-test", redaction: source.redaction } });
  expect(result.charsetLimitation).toContain("No charset decoding or wire-byte verification");
  if (result.provenance.redaction?.paths) result.provenance.redaction.paths.push("/not-original");
  expect(JSON.stringify(source)).toBe(before);
});

test("passive security signals extract allowlisted headers, DBMS/NoSQL/template/stack errors, sensitive pointers and resource IDs", () => {
  const jsonSource = receipt({
    body: JSON.stringify({
      id: 42,
      uuid: "04e99214-d77c-4c30-b061-fde0771f78c3",
      book_title: "bookTitle42",
      secret_content: "top-secret",
      nested: { password: "pw", salary: 120000, owner_id: "user-9" },
    }),
    responseHeaders: {
      "content-type": "application/json",
      Location: "/login",
      "WWW-Authenticate": "Bearer realm=\"api\"",
      "X-RateLimit-Remaining": "0",
      "Set-Cookie": "[redacted]",
    },
  });
  const signals = analyzeResponseSignals(jsonSource);
  expect(signals.securityHeaders).toEqual({
    location: "/login",
    "www-authenticate": "Bearer realm=\"api\"",
    "x-ratelimit-remaining": "0",
  });
  expect(signals.sensitivePointers).toEqual(["/secret_content", "/nested/password", "/nested/salary"]);
  expect(signals.resourceIdentifiers).toEqual([
    { pointer: "/id", value: 42, kind: "integer" },
    { pointer: "/uuid", value: "04e99214-d77c-4c30-b061-fde0771f78c3", kind: "uuid" },
    { pointer: "/book_title", value: "bookTitle42", kind: "alphanumeric-id" },
    { pointer: "/nested/owner_id", value: "user-9", kind: "alphanumeric-id" },
  ]);

  const errorSource = receipt({
    status: 500,
    body: "Traceback (most recent call last):\nsqlite3.OperationalError: near \"'\": syntax error\njinja2.exceptions.TemplateSyntaxError\nMongoError: $where not allowed",
    responseHeaders: { "content-type": "text/plain" },
  });
  const errorSignals = analyzeResponseSignals(errorSource);
  expect(errorSignals.errorSignatures).toEqual(["sql-error", "nosql-error", "template-error", "stack-trace"]);

  const suppressed = receipt({
    body: '{"password":"hidden"}',
    responseHeaders: { "content-type": "application/json" },
    redaction: { kind: "ineligible-response", rawBodyStored: false, paths: [""] },
  });
  expect(analyzeResponseSignals(suppressed)).toEqual({
    securityHeaders: {},
    errorSignatures: [],
    sensitivePointers: [],
    resourceIdentifiers: [],
  });
});

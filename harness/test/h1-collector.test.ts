import { describe, expect, test } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { anonymousH1Http, collectH1Reports, listH1Candidates, planH1Collection, type H1HttpAdapter, type H1HttpRequest, type H1HttpResponse } from "../src/h1-collector";
import { H1Store } from "../src/h1-store";
import { directory, inside, newId, readProject, sha256, writeExclusive } from "../src/paths";

// All HTTP in this suite is an injected synthetic adapter; no source sockets or LLMs.
const epoch = Date.parse("2026-10-26T00:00:00.000Z");
const bytes = (body: string): Uint8Array => Buffer.from(body);
const response = (body: string, status = 200, headers: Record<string, string> = { "content-type": "application/json" }): H1HttpResponse => ({ status, headers, body: bytes(body) });
const full = (id: string, description = "## Steps to reproduce\r\n1. Select an owned object.\r\n## Impact\r\nSynthetic fixture only."): H1HttpResponse => response(JSON.stringify({ id, public: true, title: "Synthetic report", vulnerability_information: description }));
const robots = (body = "User-agent: *\nAllow: /reports/\n"): H1HttpResponse => response(body, 200, { "content-type": "text/plain" });
function fixture(handler: (url: string, request: H1HttpRequest, index: number) => H1HttpResponse | Promise<H1HttpResponse> = url => url.endsWith("/robots.txt") ? robots() : full(url.match(/reports\/(\d+)/)![1])) {
  const root = directory(`.state/harness/tests/${newId("h1collector")}`), cacheDir = join(root, "cache"), stateDirectory = join(root, "state");
  let clock = epoch;
  const calls: { url: string; request: H1HttpRequest; at: number }[] = [];
  const transport: H1HttpAdapter = async (url, request) => { calls.push({ url, request, at: clock }); return await handler(url, request, calls.length - 1); };
  return { root, cacheDir, stateDirectory, calls, runtime: { transport, now: () => clock, sleep: async (milliseconds: number) => { clock += milliseconds; }, stateDirectory },
    advance: (milliseconds: number) => { clock += milliseconds; }, clock: () => clock, store: () => new H1Store({ directory: cacheDir, bodyAccess: "private-reference" }) };
}
function sourceJson(f: ReturnType<typeof fixture>, id: string): any { return JSON.parse(readProject(f.store().latest(id)!.paths.normalized)); }
function files(path: string): string[] {
  return readdirSync(inside(path), { withFileTypes: true }).flatMap(entry => entry.isDirectory() ? files(join(path, entry.name)) : [join(path, entry.name)]);
}

describe("bounded known-ID public-reference collector (synthetic transport)", () => {
  test("fetches only robots and exact report JSON, persists exact bytes, and enforces at most1RPS", async () => {
    const f = fixture(), result = await collectH1Reports({ reportIds: [123, "456"], cacheDir: f.cacheDir }, f.runtime);
    expect(result.transport).toBe("synthetic-test"); expect(result.requests).toBe(3); expect(result.stopReason).toBeNull();
    expect(f.calls.map(call => call.url)).toEqual(["https://hackerone.com/robots.txt", "https://hackerone.com/reports/123.json", "https://hackerone.com/reports/456.json"]);
    expect(f.calls[1].at - f.calls[0].at).toBeGreaterThanOrEqual(1000); expect(f.calls[2].at - f.calls[1].at).toBeGreaterThanOrEqual(1000);
    expect(f.calls[1].request.headers["User-Agent"]).toContain("PublicReportReferenceCollector");
    expect(Object.keys(f.calls[1].request.headers).sort()).toEqual(["Accept", "User-Agent"]); expect(f.calls[1].request.maxBytes).toBe(1024 * 1024);
    const latest = f.store().latest("123")!; expect(latest.availability).toBe("full_description"); expect(latest.rawStored).toBe(true); expect(latest.transport).toBe("synthetic-test");
    expect(sha256(readFileSync(inside(latest.paths.raw!)))).toBe(latest.responseSha256);
    expect(sourceJson(f, "123").rights.sharedCorpusEligible).toBe(false); expect(sourceJson(f, "123").access.knownPublicId).toBe(false);
    expect(JSON.parse(readProject(result.artifact)).records.length).toBe(2);
  });

  test("reuses full and partial cache by default; refresh adds an immutable fetch version", async () => {
    const f = fixture(url => url.endsWith("/robots.txt") ? robots() : url.includes("/11.") ? full("11") : response(JSON.stringify({ id: "12", public: true, summaries: [{ category: "team", content: "A public team summary only." }] })));
    const first = await collectH1Reports({ reportIds: [11, 12], cacheDir: f.cacheDir }, f.runtime), original = f.store().latest("11")!;
    const cached = await collectH1Reports({ reportIds: [11, 12], cacheDir: f.cacheDir }, f.runtime);
    expect(first.records.map(value => value.availability)).toEqual(["full_description", "summary_only"]); expect(cached.requests).toBe(0); expect(cached.records.map(value => value.action)).toEqual(["cached", "cached"]);
    const refreshed = await collectH1Reports({ reportIds: [11], cacheDir: f.cacheDir, refresh: true }, f.runtime), next = f.store().latest("11")!;
    expect(refreshed.requests).toBe(1); expect(next.recordId).not.toBe(original.recordId); expect(next.previousRecordSha256).toBe(original.recordId); expect(readProject(original.paths.record)).toContain(original.recordId);
  });

  test("new denied response replaces available latest state without stale fallback", async () => {
    let deny = false;
    const f = fixture(url => url.endsWith("/robots.txt") ? robots() : deny ? response("DENIED_BODY_MUST_NOT_PERSIST", 403, { "content-type": "text/plain", "set-cookie": "SECRET" }) : full("21"));
    await collectH1Reports({ reportIds: [21], cacheDir: f.cacheDir }, f.runtime); deny = true;
    const result = await collectH1Reports({ reportIds: [21, 22], cacheDir: f.cacheDir, refresh: true }, f.runtime);
    expect(result.stopReason).toBe("blocked"); expect(result.records[1].action).toBe("skipped"); expect(f.store().latest(21)!.availability).toBe("blocked"); expect(f.store().latest(21)!.rawStored).toBe(false);
    expect(JSON.stringify(f.store().read({ reportId: 21, section: "description_0", maxBytes: 2048 }))).not.toContain("owned object");
    const persisted = files(f.cacheDir).map(path => readFileSync(inside(path)).toString("utf8")).join("\n");
    expect(persisted).not.toContain("DENIED_BODY_MUST_NOT_PERSIST"); expect(persisted).not.toContain('"set-cookie"'); expect(persisted).not.toContain('"SECRET"');
  });

  test("disallowed robots stops report fetching and specific agent allow overrides wildcard group", async () => {
    const denied = fixture(() => robots("User-agent: *\nDisallow: /reports/\n"));
    const stopped = await collectH1Reports({ reportIds: [31], cacheDir: denied.cacheDir }, denied.runtime);
    expect(stopped.requests).toBe(1); expect(stopped.stopReason).toBe("robots-disallow-or-unknown-policy"); expect(denied.store().latest(31)).toBeNull();
    const permitted = fixture(url => url.endsWith("/robots.txt") ? robots("User-agent: *\nDisallow: /\nUser-agent: PublicReportReferenceCollector\nAllow: /reports/\nDisallow: /reports/32.json$\nAllow: /reports/32.json$\n") : full("32"));
    expect((await collectH1Reports({ reportIds: [32], cacheDir: permitted.cacheDir }, permitted.runtime)).records[0].availability).toBe("full_description");
  });

  test("unavailable and HTML robots fail closed, while explicit404 is labeled no-file", async () => {
    for (const policy of [response("upstream failure", 500), response("denied", 403), response("<html>challenge</html>", 200, { "content-type": "text/html" }), robots("not a policy")]) {
      const f = fixture(() => policy), result = await collectH1Reports({ reportIds: [41], cacheDir: f.cacheDir }, f.runtime);
      expect(result.requests).toBe(1); expect(result.records[0].action).toBe("skipped"); expect(f.store().latest(41)).toBeNull();
    }
    const f = fixture(url => url.endsWith("/robots.txt") ? response("no file", 404, { "content-type": "text/plain" }) : full("42"));
    const result = await collectH1Reports({ reportIds: [42], cacheDir: f.cacheDir }, f.runtime);
    expect(result.records[0].availability).toBe("full_description"); expect(JSON.parse(readProject(result.robotsReceipt!)).policy.issue).toBe("explicit-robots-404-no-file");
  });

  test("crawl-delay applies before the first report and is shared across cache directories", async () => {
    const f = fixture(url => url.endsWith("/robots.txt") ? robots("User-agent: *\nAllow: /\nCrawl-delay: 5\n") : full(url.match(/reports\/(\d+)/)![1]));
    await collectH1Reports({ reportIds: [51, 52], cacheDir: f.cacheDir }, f.runtime);
    expect(f.calls[1].at - f.calls[0].at).toBeGreaterThanOrEqual(5000); expect(f.calls[2].at - f.calls[1].at).toBeGreaterThanOrEqual(5000);
    await collectH1Reports({ reportIds: [53], cacheDir: join(f.root, "other-cache") }, f.runtime);
    for (let index = 1; index < f.calls.length; index++) expect(f.calls[index].at - f.calls[index - 1].at).toBeGreaterThanOrEqual(5000);
  });

  test("429 persists Retry-After and blocks other IDs/caches without retry loops", async () => {
    let limited = true;
    const f = fixture(url => url.endsWith("/robots.txt") ? robots() : limited ? response("slow down", 429, { "retry-after": "7200", "content-type": "text/plain" }) : full(url.match(/reports\/(\d+)/)![1]));
    const first = await collectH1Reports({ reportIds: [61, 62], cacheDir: f.cacheDir }, f.runtime);
    expect(first.requests).toBe(2); expect(first.stopReason).toBe("rate_limited"); expect(Date.parse(first.records[0].nextAttemptAt!) - f.clock()).toBe(7200000);
    const second = await collectH1Reports({ reportIds: [63], cacheDir: join(f.root, "another-cache"), retryUnavailable: true }, f.runtime);
    expect(second.requests).toBe(0); expect(second.stopReason).toBe("rate_limited"); expect(f.calls.length).toBe(2);
    f.advance(7200000); limited = false;
    expect((await collectH1Reports({ reportIds: [61], cacheDir: f.cacheDir, retryUnavailable: true }, f.runtime)).records[0].availability).toBe("full_description");
  });

  test("unavailable records require explicit retry after due even when refresh is requested", async () => {
    const f = fixture(url => url.endsWith("/robots.txt") ? robots() : response("missing", 404));
    await collectH1Reports({ reportIds: [71], cacheDir: f.cacheDir }, f.runtime);
    expect((await collectH1Reports({ reportIds: [71], cacheDir: f.cacheDir, refresh: true, retryUnavailable: true }, f.runtime)).requests).toBe(0);
    f.advance(86400000);
    expect((await collectH1Reports({ reportIds: [71], cacheDir: f.cacheDir, refresh: true }, f.runtime)).requests).toBe(0);
    expect((await collectH1Reports({ reportIds: [71], cacheDir: f.cacheDir, retryUnavailable: true }, f.runtime)).requests).toBe(2);
  });

  test("manual redirects, denied/challenge pages and JS shells stop with honest availability", async () => {
    for (const [source, expected] of [
      [response("", 302, { location: "https://other.invalid/" }), "redirected"],
      [response("<html>cf-chl-captcha</html>", 200, { "content-type": "text/html" }), "blocked"],
      [response("<html><noscript>Please enable JavaScript</noscript></html>", 200, { "content-type": "text/html" }), "js_required"],
    ] as const) {
      const f = fixture(url => url.endsWith("/robots.txt") ? robots() : source), result = await collectH1Reports({ reportIds: [81, 82], cacheDir: f.cacheDir }, f.runtime);
      expect(result.stopReason).toBe(expected); expect(result.requests).toBe(2); expect(result.records[1].action).toBe("skipped"); expect(f.store().latest(81)!.rawStored).toBe(false); expect(f.calls.every(call => call.url.startsWith("https://hackerone.com/"))).toBe(true);
    }
  });

  test("oversized and invalid UTF8 responses become unavailable receipts without raw body", async () => {
    for (const source of [response("x".repeat(1024 * 1024 + 1)), { status: 200, headers: {}, body: new Uint8Array([0xff, 0xfe, 0x41]) }]) {
      const f = fixture(url => url.endsWith("/robots.txt") ? robots() : source), result = await collectH1Reports({ reportIds: [91], cacheDir: f.cacheDir }, f.runtime);
      expect(result.requests).toBe(2); expect(result.records[0].availability).toBe(source.body.length > 1024 * 1024 ? "too_large" : "transport_error"); expect(f.store().latest(91)!.rawStored).toBe(false);
      const audit = JSON.parse(readProject(files(join(f.cacheDir, "collector", "fetches"))[0]));
      expect(audit.originalBodyBytes).toBe(Math.min(source.body.length, 1024 * 1024)); expect(audit.error.code).toBe(source.body.length > 1024 * 1024 ? "BODY_LIMIT" : "INVALID_UTF8");
    }
  });

  test("finite HTTP timeout records unavailable robots once and does not infer report bodies", async () => {
    const f = fixture(async () => await new Promise<H1HttpResponse>(() => {}));
    const result = await collectH1Reports({ reportIds: [101], cacheDir: f.cacheDir, timeoutMs: 5 }, f.runtime);
    expect(result.requests).toBe(1); expect(result.stopReason).toBe("robots-policy-incomplete"); expect(f.store().latest(101)).toBeNull(); expect(f.calls[0].request.signal.aborted).toBe(true);
  });

  test("limits physical requests and total wait without claiming unrun reports were measured", async () => {
    const f = fixture(), limited = await collectH1Reports({ reportIds: [111, 112], cacheDir: f.cacheDir, maxRequests: 1 }, f.runtime);
    expect(limited.requests).toBe(1); expect(limited.stopReason).toBe("request-budget-exhausted"); expect(limited.records.every(value => value.action === "skipped")).toBe(true);
    const delayed = fixture(url => url.endsWith("/robots.txt") ? robots("User-agent: *\nCrawl-delay: 600\nAllow: /\n") : full("113"));
    const stopped = await collectH1Reports({ reportIds: [113], cacheDir: delayed.cacheDir, maxTotalMs: 1000 }, delayed.runtime);
    expect(stopped.requests).toBe(1); expect(stopped.stopReason).toBe("wait-budget-exhausted"); expect(delayed.store().latest(113)).toBeNull();
  });

  test("local public CSV handles scheme-less exact URLs and exposes only known bounded plans", async () => {
    const f = fixture(), csv = join(f.root, "public-index.csv");
    writeExclusive(csv, 'program,title,link,upvotes\nExample,"Title, with comma",hackerone.com/reports/121,2\nExample,"Second ""quote""",https://hackerone.com/reports/122.json,1\nExample,Duplicate,hackerone.com/reports/121,0\n');
    const list = listH1Candidates({ reportIds: [121], indexCsvPath: csv });
    expect(list.map(value => value.reportId)).toEqual(["121", "122"]); expect(list.every(value => value.knownPublicId)).toBe(true); expect(list[0].indexSha256).toBe(sha256(readProject(csv)));
    const plan = planH1Collection({ indexCsvPath: csv, offset: 1, limit: 1 }); expect(plan.selectedReportIds).toEqual(["122"]); expect(plan.selection.totalKnownIds).toBe(2); expect(plan.selection.nextOffset).toBeNull();
    await collectH1Reports({ indexCsvPath: csv, offset: 0, limit: 1, cacheDir: f.cacheDir }, f.runtime);
    expect(sourceJson(f, "121").access.knownPublicId).toBe(true); expect(sourceJson(f, "121").access.indexMetadata.title).toBe("Title, with comma");
    const audit = JSON.parse(readProject(files(join(f.cacheDir, "collector", "fetches"))[0])); expect(audit.knownPublicIdBasis).toBe("operator-supplied-public-index-csv"); expect(audit.indexSha256).toBe(list[0].indexSha256);
  });

  test("public index is not enough to promote synthetic or explicitly private body", async () => {
    const f = fixture(url => url.endsWith("/robots.txt") ? robots() : response(JSON.stringify({ id: url.includes("/131.") ? "131" : "132", ...(url.includes("/132.") ? { public: false } : {}), title: "PRIVATE_TITLE_SENTINEL", vulnerability_information: "PRIVATE_TEXT_SENTINEL" })));
    const csv = join(f.root, "index.csv"); writeExclusive(csv, "id,title\n131,Index title\n132,Old title\n");
    const result = await collectH1Reports({ indexCsvPath: csv, cacheDir: f.cacheDir }, f.runtime);
    expect(result.records.map(value => value.availability)).toEqual(["metadata_only", "private"]); expect(f.store().latest(131)!.rawStored).toBe(false); expect(f.store().latest(132)!.metadata.title).toBeNull();
    const persisted = files(f.cacheDir).map(path => readFileSync(inside(path)).toString("utf8")).join("\n"); expect(persisted).not.toContain("PRIVATE_TEXT_SENTINEL"); expect(persisted).not.toContain("PRIVATE_TITLE_SENTINEL");
  });

  test("IDs and URL inputs cannot name alternate resources, hosts or schemes", async () => {
    for (const reportUrls of [["http://hackerone.com/reports/1"], ["https://hackerone.com.evil.invalid/reports/1"], ["https://hackerone.com/graphql"], ["https://hackerone.com/reports/1?token=x"], ["https://user:pass@hackerone.com/reports/1"], ["hackerone.com/reports/1"]]) {
      expect(() => listH1Candidates({ reportUrls })).toThrow();
    }
    for (const reportIds of [["01"], ["1-9"], ["/1"], [0], [Number.MAX_SAFE_INTEGER + 1]]) expect(() => listH1Candidates({ reportIds })).toThrow();
    expect(() => listH1Candidates({})).toThrow();
    const f = fixture(); await expect(collectH1Reports({ reportIds: [1], cacheDir: f.cacheDir, limit: 33 }, f.runtime)).rejects.toThrow();
    await expect(collectH1Reports({ reportIds: [1], cacheDir: f.cacheDir, maxRequests: 34 }, f.runtime)).rejects.toThrow(); expect(f.calls.length).toBe(0);
  });

  test("CSV structural/path bounds and contradictory IDs fail before network", () => {
    const f = fixture();
    for (const value of ["id,url\n1,https://hackerone.com/reports/2\n", 'id,title\n1,"quoted"junk\n', "id,url\n1,hackerone.com.evil.invalid/reports/1\n", "title\nno IDs\n", 'id,title\n1,"unclosed\n']) {
      const path = join(f.root, newId("bad") + ".csv"); writeExclusive(path, value); expect(() => listH1Candidates({ indexCsvPath: path })).toThrow();
    }
    const big = join(f.root, "big.csv"); writeExclusive(big, "x".repeat(4 * 1024 * 1024 + 1)); expect(() => listH1Candidates({ indexCsvPath: big })).toThrow();
    expect(() => listH1Candidates({ indexCsvPath: "/etc/passwd" })).toThrow(); expect(f.calls.length).toBe(0);
    const many = join(f.root, "known.csv"); writeExclusive(many, "id\n" + Array.from({ length: 50 }, (_value, at) => String(at + 1)).join("\n"));
    const plan = planH1Collection({ indexCsvPath: many }); expect(plan.selectedReportIds.length).toBe(32); expect(plan.selection.totalKnownIds).toBe(50); expect(plan.selection.nextOffset).toBe(32); expect(plan.selection.omittedIds).toBe(18);
  });

  test("cached robots source provenance is not silently promoted to anonymous HTTP", async () => {
    const f = fixture(); await collectH1Reports({ reportIds: [141], cacheDir: f.cacheDir }, f.runtime);
    const latestPath = join(f.cacheDir, "collector", "robots-latest.json"), pointer = JSON.parse(readProject(latestPath)), record = JSON.parse(readProject(pointer.path));
    record.transport = "anonymous-http";
    const policyPath = join(f.root, "foreign-policy.json"), policyText = JSON.stringify(record); writeExclusive(policyPath, policyText);
    // A source with a different provenance cannot supply this synthetic run's robots decision.
    const { writeFileSync } = await import("node:fs"); writeFileSync(inside(latestPath), JSON.stringify({ path: policyPath, sha256: sha256(policyText) }));
    const next = await collectH1Reports({ reportIds: [142], cacheDir: f.cacheDir }, f.runtime); expect(next.requests).toBe(2);
  });

  test("default anonymous adapter fixes GET/manual redirect/no credentials and bounds stream bytes", async () => {
    const previous = globalThis.fetch; let observed: RequestInit | undefined;
    globalThis.fetch = (async (_url: unknown, input?: RequestInit) => { observed = input; return new Response("abcdef", { status: 302, headers: { location: "https://other.invalid/" } }); }) as typeof fetch;
    try {
      const controller = new AbortController(), result = await anonymousH1Http("https://hackerone.com/reports/151.json", { headers: { "User-Agent": "Synthetic adapter test" }, signal: controller.signal, maxBytes: 3 });
      expect(observed?.method).toBe("GET"); expect(observed?.credentials).toBe("omit"); expect(observed?.redirect).toBe("manual"); expect(observed?.signal).toBe(controller.signal); expect(result.status).toBe(302); expect(result.truncated).toBe(true); expect(Buffer.from(result.body).toString()).toBe("abc");
    } finally { globalThis.fetch = previous; }
  });
});

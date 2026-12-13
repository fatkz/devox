import { afterEach, beforeEach, expect, test } from "bun:test";
import { existsSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { H1Store, H1StoreError } from "../src/h1-store";
import { normalizeH1Report, type H1FetchEvidence } from "../src/h1-format";
import { directory, newId, ROOT, sha256, writeExclusive } from "../src/paths";

let work: string, tick: number;
beforeEach(() => { work = directory(join(ROOT, ".state/harness/tests", newId("h1_store"))); tick = Date.parse("2026-10-26T00:00:00Z"); });
afterEach(() => rmSync(work, { recursive: true, force: true }));
function store(bodyAccess: "metadata-only" | "private-reference" = "metadata-only") { return new H1Store({ directory: join(work, "cache"), bodyAccess }); }
function response(id = "123", description = "Original public PoC text", extra: Record<string, unknown> = {}) {
  return JSON.stringify({ id, public: true, disclosed_at: "2025-01-01T00:00:00Z", title: "Owned-object authorization report " + id, team: { handle: "public-program" },
    vulnerability_information: description, timeline: [{ private_body: "TIMELINE_SHOULD_NOT_PREFILL" }], avatar: "AVATAR_SHOULD_NOT_PREFILL", weakness: { cwe_id: "CWE-SHOULD-NOT-PREFILL" }, ...extra });
}
function save(cache: H1Store, id: string, body: string, overrides: Partial<H1FetchEvidence> = {}, raw = true) {
  const fetch: H1FetchEvidence = { url: "https://hackerone.com/reports/" + id + ".json", checkedAt: new Date(tick++).toISOString(), statusCode: 200, contentType: "application/json", transport: "synthetic-test", knownPublicId: true,
    indexMetadata: { title: "Known public report " + id, program: "known-program" }, ...overrides };
  const normalized = normalizeH1Report(id, { body, fetch });
  return cache.recordFetch({ reportId: id, normalized, ...(raw ? { raw: Buffer.from(body) } : {}) });
}
function bytes(value: unknown) { return Buffer.byteLength(JSON.stringify(value)); }
function files(path: string): string {
  return readdirSync(path, { withFileTypes: true }).map(entry => entry.isDirectory() ? files(join(path, entry.name)) : readFileSync(join(path, entry.name)).toString("utf8")).join("\n");
}

test("metadata-only is default and compact cards never prefill body/timeline/avatar/CWE", () => {
  const cache = store(), record = save(cache, "123", response("123", "PUBLIC_SOURCE_POC_ONLY_ON_EXPLICIT_READ"));
  expect(record.rawStored).toBe(true); expect(existsSync(join(ROOT, record.paths.raw!))).toBe(true);
  const found = cache.search({ query: "authorization", maxBytes: 2048 });
  expect(found.reports[0].id).toBe("123"); expect(found.bodyIncluded).toBe(false); expect(bytes(found)).toBe(found.bytes);
  for (const hidden of ["PUBLIC_SOURCE_POC_ONLY_ON_EXPLICIT_READ", "TIMELINE_SHOULD_NOT_PREFILL", "AVATAR_SHOULD_NOT_PREFILL", "CWE-SHOULD-NOT-PREFILL", "vulnerability_information"]) expect(JSON.stringify(found)).not.toContain(hidden);
  const read = cache.read({ reportId: "123", section: "description_0" });
  expect(read.status).toBe("unavailable"); expect(read.text).toBe(""); expect(read.reason).toContain("metadata-only");
  expect(record.rights.sharedCorpusEligible).toBe(false); expect(record.rights.redistributionAllowed).toBe(false);
});

test("explicit private references page original UTF-8/CRLF/code text with complete serialized-byte budgets and exact hashes", () => {
  const cache = store("private-reference"), fence = String.fromCharCode(96).repeat(3);
  const description = "# Overview\r\n" + "中文🧪 source payload\r\n".repeat(140) + fence + "http\r\nGET /objects/owned-b HTTP/1.1\r\nX-Test: a\\b\r\n" + fence + "\r\n";
  const body = response("123", description), record = save(cache, "123", body), pieces: string[] = [];
  let cursor: string | undefined;
  for (let index = 0; index < 100; index++) {
    const part = cache.read({ reportId: "123", section: "description_0", cursor, maxBytes: 1400 });
    expect(part.status).toBe("available"); expect(bytes(part)).toBe(part.bytes); expect(part.bytes).toBeLessThanOrEqual(1400);
    expect(part.text).not.toContain("\uFFFD"); expect(part.sourceSha256).toBe(sha256(body)); expect(part.sectionSha256).toBe(sha256(description));
    expect(part.excerptSha256).toBe(sha256(part.text)); pieces.push(part.text);
    if (!part.nextCursor) { expect(part.truncated).toBe(false); break; }
    expect(part.endByte).toBeGreaterThan(part.startByte); cursor = part.nextCursor;
  }
  expect(pieces.join("")).toBe(description);
  expect(record.sections[0].sha256).not.toBe(record.sections[0].normalizedSha256);
});

test("full excerpt fits at its exact envelope budget instead of wasting another cursor roundtrip", () => {
  const cache = store("private-reference"); save(cache, "123", response("123", "short public source section"));
  const whole = cache.read({ reportId: "123", section: "description_0", maxBytes: 16384 });
  const exact = cache.read({ reportId: "123", section: "description_0", maxBytes: whole.bytes });
  expect(exact.text).toBe(whole.text); expect(exact.truncated).toBe(false); expect(exact.nextCursor).toBe(null); expect(exact.bytes).toBeLessThanOrEqual(whole.bytes);
});

test("latest blocked/private/summary visibility never falls back to an older full description", () => {
  const cache = store("private-reference"), when = "2026-10-26T00:00:00Z";
  const original = save(cache, "123", response("123", "OLD_PUBLIC_DESCRIPTION"), { checkedAt: when });
  const oldCursor = cache.read({ reportId: "123", section: "description_0" }).cursor;
  const denied = save(cache, "123", "<html>ACCESS_DENIED_BODY_NOT_STORED</html>", { statusCode: 403, contentType: "text/html", checkedAt: when });
  expect(denied.sequence).toBeGreaterThan(original.sequence); expect(cache.latest("123")!.availability).toBe("blocked");
  expect(cache.read({ reportId: "123", section: "description_0", cursor: oldCursor }).status).toBe("unavailable");
  expect(denied.rawStored).toBe(false); expect(denied.paths.raw).toBe(null); expect(files(work)).not.toContain("ACCESS_DENIED_BODY_NOT_STORED");
  save(cache, "123", response("123", "PRIVATE_DESCRIPTION_MUST_NOT_BE_CACHED", { public: false, title: "PRIVATE_TITLE_MUST_NOT_BE_CACHED" }), { checkedAt: "2026-10-26T00:00:02Z" });
  expect(cache.latest("123")!.availability).toBe("private"); expect(cache.latest("123")!.metadata.title).toBe(null);
  expect(files(work)).not.toContain("PRIVATE_DESCRIPTION_MUST_NOT_BE_CACHED"); expect(files(work)).not.toContain("PRIVATE_TITLE_MUST_NOT_BE_CACHED");
  save(cache, "123", response("123", "", { summaries: [{ category: "team", content: "Only this public team summary is available." }] }), { checkedAt: "2026-10-26T00:00:03Z" });
  expect(cache.latest("123")!.availability).toBe("summary_only"); expect(cache.read({ reportId: "123", section: "description_0" }).status).toBe("unavailable");
  expect(cache.read({ reportId: "123", section: "team_summary_0" }).text).toContain("Only this public team summary");
});

test("an old operator archive cannot silently restore body access over a newer denied fetch", () => {
  const cache = store("private-reference");
  save(cache, "123", response(), { checkedAt: "2026-10-26T00:00:00Z" });
  save(cache, "123", "denied", { checkedAt: "2026-10-26T00:00:10Z", statusCode: 403 });
  save(cache, "123", response(), { checkedAt: "2026-10-26T00:00:01Z", transport: "operator-file" });
  expect(cache.latest("123")!.availability).toBe("blocked"); expect(cache.read({ reportId: "123", section: "description_0" }).status).toBe("unavailable");
});

test("historical mirror private observations revoke old mirror access even when import clock moves backwards", () => {
  const cache = store("private-reference"), mirror = { repository: "zzzteph/bugbounty-monitor", commit: "a".repeat(40), treeSha: "b".repeat(40), path: "reports/123.json", gitBlobSha1: "c".repeat(40) };
  const publicValue = save(cache, "123", response(), { transport: "operator-file", statusCode: null, checkedAt: "2030-01-01T00:00:00Z", mirror });
  expect(JSON.parse(readFileSync(join(ROOT, publicValue.paths.normalized), "utf8")).access.mirror).toEqual(mirror);
  save(cache, "123", response("123", "private-source-not-cached", { public: false }), { transport: "operator-file", statusCode: null, checkedAt: "2026-10-26T00:00:00Z", mirror });
  expect(cache.latest("123")!.availability).toBe("private"); expect(cache.read({ reportId: "123", section: "description_0" }).status).toBe("unavailable");
});

test("unconfirmed disclosure and missing raw source bytes produce no body export", () => {
  const cache = store("private-reference");
  const unknown = JSON.stringify({ id: "123", title: "Unknown disclosure", vulnerability_information: "UNKNOWN_BODY_NOT_CACHED" });
  save(cache, "123", unknown, { knownPublicId: false }); expect(cache.latest("123")!.publicConfirmed).toBe(false);
  expect(cache.read({ reportId: "123", section: "description_0" }).status).toBe("unavailable"); expect(files(work)).not.toContain("UNKNOWN_BODY_NOT_CACHED");
  save(cache, "124", response("124"), {}, false); expect(cache.latest("124")!.rawStored).toBe(false);
  expect(cache.read({ reportId: "124", section: "description_0" }).status).toBe("unavailable");
});

test("metadata allowlist and total serialized budgets keep unrelated cached reports out of runtime search", () => {
  const cache = store();
  for (const id of ["123", "124", "125", "126", "127", "128"]) save(cache, id, response(id, "poc", { title: "中文🧪".repeat(100) + " " + id }));
  const one = cache.search({ reportIds: ["124"], maxBytes: 2048 }); expect(one.reports.map((value: any) => value.id)).toEqual(["124"]);
  const compact = cache.search({ limit: 5, maxBytes: 800 }); expect(bytes(compact)).toBeLessThanOrEqual(800); expect(compact.bytes).toBe(bytes(compact)); expect(compact.truncated).toBe(true);
  expect(JSON.stringify(compact)).not.toContain("\uFFFD");
  expect(() => cache.search({ reportIds: ["123", "123"] })).toThrow(); expect(() => cache.search({ maxBytes: 255 })).toThrow();
});

test("focus finds original headings outside code fences and unmatched focus explicitly starts at line1", () => {
  const cache = store("private-reference"), fence = String.fromCharCode(96).repeat(3);
  const body = "# Overview\r\nIntro\r\n" + fence + "text\r\n# Impact\r\nNot a heading outside this code payload.\r\n" + fence + "\r\n## Steps to Reproduce\r\nPOST /owned HTTP/1.1\r\n## Impact\r\nReal source impact.\r\n";
  save(cache, "123", response("123", body));
  const repro = cache.read({ reportId: "123", section: "description_0", focus: "reproduction" });
  expect(repro.focusMatched).toBe(true); expect(repro.text.startsWith("## Steps to Reproduce\r\n")).toBe(true);
  expect(repro.startByte).toBe(Buffer.byteLength(body.slice(0, body.indexOf("## Steps to Reproduce"))));
  const impact = cache.read({ reportId: "123", section: "description_0", focus: "impact" }); expect(impact.text.startsWith("## Impact\r\nReal")).toBe(true);
  const missing = cache.read({ reportId: "123", section: "description_0", focus: "conditions" });
  expect(missing.focusMatched).toBe(false); expect(missing.startLine).toBe(1); expect(missing.text).toBe(body);
});

test("cursor source/section and UTF-8 boundaries are checked without synthesizing a new source excerpt", () => {
  const cache = store("private-reference"); save(cache, "123", response("123", "🧪" + "x".repeat(4000)));
  const first = cache.read({ reportId: "123", section: "description_0" });
  expect(cache.read({ reportId: "123", section: "description_0", cursor: first.cursor.replace(/:0$/, ":1") }).status).toBe("unavailable");
  save(cache, "123", response("123", "New public source version"), { checkedAt: "2026-10-26T00:00:05Z" });
  expect(cache.read({ reportId: "123", section: "description_0", cursor: first.nextCursor }).reason).toContain("cursor");
  const tiny = cache.read({ reportId: "123", section: "description_0", maxBytes: 256 }); expect(tiny.status).toBe("unavailable"); expect(bytes(tiny)).toBeLessThanOrEqual(256);
});

test("repeated source sections are deduplicated and metadata accessors expose no section text", () => {
  const cache = store(), text = "Repeated identical original source section";
  const value = save(cache, "123", response("123", text, { summaries: [{ category: "team", content: text }, { category: "researcher", content: text }] }));
  expect(value.sections).toHaveLength(1); expect(JSON.stringify(cache.latest("123"))).not.toContain(text);
  expect(cache.search().reports[0].sections[0]).toEqual({ id: "description_0", kind: "description", lines: 1 });
});

test("source/normalized corruption and interrupted cache updates deny body access rather than using old full text", () => {
  const cache = store("private-reference"), value = save(cache, "123", response());
  writeFileSync(join(ROOT, value.paths.raw!), "changed");
  expect(cache.read({ reportId: "123", section: "description_0" }).status).toBe("unavailable");
  const fresh = save(cache, "124", response("124"));
  writeFileSync(join(ROOT, fresh.paths.normalized), "{}");
  expect(cache.read({ reportId: "124", section: "description_0" }).status).toBe("unavailable");
  save(cache, "125", response("125")); writeExclusive(join(work, "cache/reports/125/.write.lock"), "interrupted");
  expect(cache.read({ reportId: "125", section: "description_0" }).reason).toContain("cache-update");
  const unavailable = cache.search({ reportIds: ["125"], maxBytes: 512 }); expect(unavailable.unavailable).toBe(true); expect(bytes(unavailable)).toBeLessThanOrEqual(512);
});

test("fetch metadata/version hashes, known IDs and rights cannot be replaced with an invented report", () => {
  const cache = store(), raw = response(), fetch: H1FetchEvidence = { url: "https://hackerone.com/reports/123.json", checkedAt: "2026-10-26T00:00:00Z", statusCode: 200, transport: "synthetic-test" };
  const normalized = normalizeH1Report("123", { body: raw, fetch });
  expect(() => cache.recordFetch({ reportId: "124", normalized, raw })).toThrow();
  expect(() => cache.recordFetch({ reportId: "123", normalized, raw: "different source" })).toThrow();
  expect(() => cache.recordFetch({ reportId: "123", normalized: { ...normalized, rights: { ...normalized.rights, sharedCorpusEligible: true } as any }, raw })).toThrow();
  for (const id of ["0", "00123", "../123", "123.json", "https://hackerone.com/reports/123"]) expect(() => cache.latest(id)).toThrow();
  save(cache, "123", raw); const latest = cache.latest("123")!;
  writeFileSync(join(ROOT, latest.paths.record), "{}");
  expect(() => cache.latest("123")).toThrow(H1StoreError); expect(cache.read({ reportId: "123", section: "description_0" }).status).toBe("unavailable");
});

test("fingerprints are deterministic, include absent IDs, and follow latest visibility even with no body access", () => {
  const cache = store(), before = cache.fingerprint(["123", "124"]);
  expect(cache.fingerprint(["124", "123"])).toBe(before);
  save(cache, "123", response()); const publicHash = cache.fingerprint(["123", "124"]); expect(publicHash).not.toBe(before);
  save(cache, "123", "denied", { statusCode: 403 }); expect(cache.fingerprint(["123", "124"])).not.toBe(publicHash);
  expect(cache.fingerprint(["123", "124"])).toBe(cache.fingerprint(["124", "123"]));
});

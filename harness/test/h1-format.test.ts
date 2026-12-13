import { expect, test } from "bun:test";
import { h1IdFromUrl, h1ReportId, h1ReportUrl, normalizeH1Report, type H1FetchEvidence } from "../src/h1-format";
import { sha256 } from "../src/paths";

// Public/synthetic JSON fixtures only; no source/network/account operation.
function fetch(change: Partial<H1FetchEvidence> = {}): H1FetchEvidence {
  return { url: "https://hackerone.com/reports/123.json", checkedAt: "2026-10-26T00:00:00Z", statusCode: 200,
    contentType: "application/json", transport: "synthetic-test", ...change };
}
function report(change: Record<string, unknown> = {}) {
  return JSON.stringify({ id: 123, public: true, title: "Public ownership authorization example", team: { handle: "synthetic-program" },
    vulnerability_information: "## Steps to reproduce\nUse only the declared owned fixture.\n## Impact\nSynthetic protected marker.", ...change });
}
function normalize(body = report(), change: Partial<H1FetchEvidence> = {}) { return normalizeH1Report("123", { body, fetch: fetch(change) }); }

test("full public description has exact source pointer/hash and never includes avatar/timeline/weakness payload", () => {
  const body = report({ avatar: "OMIT-AVATAR-URL", timeline: [{ content: "OMIT-TIMELINE-DATA" }], weakness: { cwe_id: "OMIT-CWE-GRAPH" }, attachments: [{ url: "OMIT-ATTACHMENT-URL" }] });
  const value = normalize(body);
  expect(value.availability).toBe("full_description"); expect(value.publicConfirmed).toBe(true); expect(value.reportId).toBe("123");
  expect(value.canonicalUrl).toBe("https://hackerone.com/reports/123");
  expect(value.sections[0].sourcePointer).toBe("/vulnerability_information"); expect(value.sections[0].sha256).toBe(sha256(value.sections[0].text));
  expect(value.sections[0].bytes).toBe(Buffer.byteLength(value.sections[0].text)); expect(value.access.responseSha256).toBe(sha256(body));
  for (const valueToOmit of ["OMIT-AVATAR-URL", "OMIT-TIMELINE-DATA", "OMIT-CWE-GRAPH", "OMIT-ATTACHMENT-URL"]) expect(JSON.stringify(value)).not.toContain(valueToOmit);
  expect(value.omitted).toEqual({ avatars: true, timeline: true, attachments: true });
});

test("summary-only availability does not fabricate an unavailable original description", () => {
  const value = normalize(report({ vulnerability_information: null, summaries: [{ category: "team", content: "Team public disclosure summary" }, { category: "researcher", content: "Researcher public follow-up" }] }));
  expect(value.availability).toBe("summary_only"); expect(value.sections.map(section => section.kind)).toEqual(["team_summary", "researcher_summary"]);
  expect(value.sections.map(section => section.sourcePointer)).toEqual(["/summaries/0/content", "/summaries/1/content"]);
  expect(value.warnings.join(" ")).toContain("not a full report");
});

test("public metadata with no body remains metadata-only", () => {
  const value = normalize(report({ vulnerability_information: "", summaries: [] }));
  expect(value.publicConfirmed).toBe(true); expect(value.availability).toBe("metadata_only"); expect(value.sections).toHaveLength(0);
});

test("explicit non-public status wins over a public flag, disclosure date and known index hint", () => {
  for (const change of [{ public: false, disclosed_at: "2025-01-01T00:00:00Z" }, { publicly_disclosed: false, public: true }]) {
    const value = normalize(report({ ...change, title: "PRIVATE-TITLE", vulnerability_information: "PRIVATE-BODY" }), { knownPublicId: true, indexMetadata: { title: "Known index title", program: "known-program" } });
    expect(value.availability).toBe("private"); expect(value.publicConfirmed).toBe(false); expect(value.sections).toHaveLength(0);
    expect(value.title).toBe(null); expect(value.program).toBe(null);
    expect(JSON.stringify(value)).not.toContain("PRIVATE-BODY"); expect(JSON.stringify(value)).not.toContain("PRIVATE-TITLE");
  }
});

test("unknown disclosure cannot export a body from operator-file or recorded-web hints alone", () => {
  const body = JSON.stringify({ id: "123", title: "Unconfirmed payload title", vulnerability_information: "UNCONFIRMED-DESCRIPTION" });
  for (const transport of ["operator-file", "recorded-web", "synthetic-test"] as const) {
    const value = normalize(body, { knownPublicId: true, indexMetadata: { title: "Known index only" }, transport });
    expect(value.availability).toBe("metadata_only"); expect(value.publicConfirmed).toBe(false); expect(value.sections).toHaveLength(0);
    expect(value.title).toBe("Known index only"); expect(JSON.stringify(value)).not.toContain("UNCONFIRMED-DESCRIPTION");
  }
  const anonymous = normalize(body, { knownPublicId: true, transport: "anonymous-http" });
  expect(anonymous.publicConfirmed).toBe(true); expect(anonymous.availability).toBe("full_description");
});

test("a disclosure date can confirm public provenance but invalid dates cannot", () => {
  const base = { id: "123", title: "Date disclosure", vulnerability_information: "Source text" };
  const known = normalize(JSON.stringify({ ...base, disclosed_at: "2025-01-01T00:00:00Z" }), { transport: "operator-file" });
  expect(known.publicConfirmed).toBe(true); expect(known.disclosedAt).toBe("2025-01-01T00:00:00Z");
  const invalid = normalize(JSON.stringify({ ...base, disclosed_at: "not-a-date" }), { transport: "operator-file" });
  expect(invalid.publicConfirmed).toBe(false); expect(invalid.sections).toHaveLength(0);
});

test("fetch failures and HTTP denial/rate-limit/missing/redirect statuses never become report text", () => {
  const cases: [number, string][] = [[401, "blocked"], [403, "blocked"], [429, "rate_limited"], [404, "not_found"], [410, "not_found"], [301, "redirected"], [302, "redirected"], [500, "transport_error"]];
  for (const [statusCode, availability] of cases) {
    const value = normalize(report(), { statusCode });
    expect(value.availability).toBe(availability); expect(value.sections).toHaveLength(0); expect(value.publicConfirmed).toBe(false);
  }
  expect(normalize(report(), { statusCode: null, transport: "anonymous-http" }).availability).toBe("transport_error");
  expect(normalize(report(), { error: { code: "TIMEOUT", message: "Synthetic request timeout" } }).availability).toBe("transport_error");
});

test("JavaScript shells and access challenges are metadata observations, never reconstructed reports", () => {
  for (const body of ["<!doctype html><html><noscript>Please enable JavaScript</noscript></html>", "<html>JavaScript required to load the application.</html>"]) {
    const value = normalize(body, { contentType: "text/html", knownPublicId: true, indexMetadata: { title: "Public index title" } });
    expect(value.availability).toBe("js_required"); expect(value.sections).toHaveLength(0); expect(value.title).toBe("Public index title");
  }
  for (const body of ["<html>Checking your browser captcha</html>", "<html><script src='/cdn-cgi/challenge-platform/'></script></html>"]) expect(normalize(body, { contentType: "text/html" }).availability).toBe("blocked");
  expect(normalize("<html>Unrelated page</html>", { contentType: "text/html" }).availability).toBe("malformed");
});

test("malformed JSON, mismatched IDs and unsupported structures cannot become body sections", () => {
  for (const body of ["not-json", "[]", "null", JSON.stringify({ public: true, vulnerability_information: "No ID" }), report({ id: 124 }), report({ id: "00123" })]) {
    const value = normalize(body); expect(value.availability).toBe("malformed"); expect(value.sections).toHaveLength(0);
  }
  let nested: any = "leaf"; for (let index = 0; index < 40; index++) nested = { nested };
  expect(normalize(report({ nested })).availability).toBe("malformed");
  expect(normalize(report({ largeStructure: Array.from({ length: 50001 }, () => null) })).availability).toBe("malformed");
});

test("UTF-8 input limits and explicit BODY_LIMIT preserve unavailable provenance rather than partial content", () => {
  const oversized = report({ vulnerability_information: "界".repeat(400000) });
  expect(Buffer.byteLength(oversized)).toBeGreaterThan(1024 * 1024);
  const value = normalize(oversized); expect(value.availability).toBe("too_large"); expect(value.sections).toHaveLength(0);
  const limited = normalize("partial source cannot be a report", { statusCode: null, error: { code: "BODY_LIMIT", message: "one MiB exceeded" } });
  expect(limited.availability).toBe("too_large"); expect(limited.access.responseSha256).toBe(sha256("partial source cannot be a report")); expect(limited.sections).toHaveLength(0);
});

test("normalized CRLF duplicates are collapsed while raw response hash and wrapper source pointers remain exact", () => {
  const text = "## Reproduction\r\n中文🧪 payload\r\n";
  const body = JSON.stringify({ report: { id: "123", public: true, title: "Wrapped", vulnerability_information: text, summaries: [{ category: "team", content: text.replace(/\r\n/g, "\n") }] } });
  const value = normalize("\uFEFF" + body);
  expect(value.sections).toHaveLength(1); expect(value.sections[0].text).toBe("## Reproduction\n中文🧪 payload\n");
  expect(value.sections[0].sourcePointer).toBe("/report/vulnerability_information"); expect(value.access.responseSha256).toBe(sha256("\uFEFF" + body));
  expect(value.warnings.join(" ")).toContain("Duplicate");
});

test("mirror provenance and public availability never create license, redistribution or shared publication rights", () => {
  const mirror = { repository: "zzzteph/bugbounty-monitor", commit: "a".repeat(40), treeSha: "b".repeat(40), path: "reports/123.json", gitBlobSha1: "c".repeat(40) };
  const value = normalize(report(), { transport: "operator-file", statusCode: null, mirror });
  expect(value.access.mirror).toEqual(mirror); expect(value.warnings.join(" ")).toContain("Historical public mirror");
  expect(value.warnings.join(" ")).toContain("current HackerOne availability was not reverified");
  expect(value.rights).toEqual({ license: "not-established", redistributionAllowed: false, sharedCorpusEligible: false, use: "private-public-reference-only" });
});

test("numeric IDs and canonical URL helpers cannot enumerate or point to another service", () => {
  expect(h1ReportId(123)).toBe("123"); expect(h1ReportUrl("123")).toBe("https://hackerone.com/reports/123");
  expect(h1IdFromUrl("https://hackerone.com/reports/123.json")).toBe("123");
  for (const id of ["0", "00123", "-1", "1e3", "123.json", "../123", "123\n", Number.MAX_SAFE_INTEGER + 1]) expect(() => h1ReportId(id)).toThrow();
  for (const url of ["http://hackerone.com/reports/123", "https://hackerone.com.evil.invalid/reports/123", "https://user@hackerone.com/reports/123", "https://hackerone.com/reports/123?key=value", "https://hackerone.com/reports/123#data", "https://hackerone.com/other/123"]) expect(() => h1IdFromUrl(url)).toThrow();
  expect(() => normalize(report(), { url: "https://hackerone.com/reports/124.json" })).toThrow();
  expect(() => normalize(report(), { checkedAt: "invalid" })).toThrow();
});

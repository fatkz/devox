import { afterEach, expect, test } from "bun:test";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { H1_API_NAMESPACE, h1ApiEndpoint, parseH1ApiManifest, type H1ApiManifest, type H1ApiReceipt } from "../src/h1-format";
import { importH1ApiGeneration } from "../src/h1-api-import";
import { directory, newId, sha256, writeExclusive } from "../src/paths";

// Synthetic local-only fixtures. These tests do not authenticate or request any API page.
const roots = new Set<string>();
afterEach(() => { for (const root of roots) rmSync(root, { recursive: true, force: true }); roots.clear(); });
const ORIGIN = "https://api.hackerone.com", CHECKED = "2026-10-26T00:00:00.000Z";
function endpoint(query: string, plus = false): string {
  const encoded = encodeURIComponent(query);
  return `${ORIGIN}/v1/hackers/hacktivity?queryString=${plus ? encoded.replaceAll("%20", "+") : encoded}&sort=disclosed_at&page%5Bnumber%5D=1&page%5Bsize%5D=50`;
}
function acquisition(query: string, fixedQuery = query, plus = false) {
  const root = directory(`.state/harness/tests/${newId("h1_api_query")}`); roots.add(root);
  const generation = "synthetic-date-window", base = directory(join(root, generation)), cacheDir = join(root, "private-cache");
  const intent = JSON.stringify({ schemaVersion: 1, kind: "hackerone-official-api-acquisition-intent", generation, createdAt: CHECKED,
    config: { mode: "hacker-public", listPath: "/v1/hackers/hacktivity", fixedQuery: [["queryString", fixedQuery], ["sort", "disclosed_at"]], reportIds: [] },
    modelCalls: 0, redistributionAllowed: false }) + "\n";
  writeExclusive(join(base, "intent.json"), intent);
  const url = endpoint(query, plus), key = sha256(url), raw = "{\r\n  \"data\": []\r\n}\r\n";
  const receipt: H1ApiReceipt = { schemaVersion: 1, kind: "hackerone-official-api-receipt", endpoint: url, method: "GET", httpStatus: 200, receivedAt: CHECKED,
    sourceSha256: sha256(raw), bytes: Buffer.byteLength(raw), rawPath: `responses/${key}.json`, jsonPointer: "", contentType: "application/json",
    rawByteOriginal: true, rights: "unknown-private", modelEligible: false, tokenScopeOnly: true, mayContainPrivateRelationships: true };
  const receiptText = JSON.stringify(receipt) + "\n", receiptPath = `receipts/${key}.json`;
  writeExclusive(join(base, receipt.rawPath), raw); writeExclusive(join(base, receiptPath), receiptText);
  const manifest: H1ApiManifest = { schemaVersion: 1, kind: "hackerone-official-api-manifest", sourceNamespace: H1_API_NAMESPACE, generation, createdAt: CHECKED,
    intentSha256: sha256(intent), receipts: [{ endpoint: url, receiptPath, receiptSha256: sha256(receiptText), rawPath: receipt.rawPath, sourceSha256: sha256(raw), bytes: Buffer.byteLength(raw) }],
    modelCalls: 0, redistributionAllowed: false, semanticStatus: "unreviewed" };
  const manifestText = JSON.stringify(manifest, null, 2) + "\n", expectedManifestSha256 = sha256(manifestText), manifestPath = join(base, "manifests", expectedManifestSha256 + ".json");
  writeExclusive(manifestPath, manifestText);
  return { url, raw, rawPath: join(base, receipt.rawPath), manifest, manifestText, input: { manifestPath, expectedManifestSha256, cacheDir } };
}

test("public Hacktivity accepts only ordered inclusive-from/exclusive-before calendar windows", () => {
  for (const query of ["disclosed:true", "disclosed:true AND disclosed_at:>=2020-01-01", "disclosed:true AND disclosed_at:<2021-01-01",
    "disclosed:true AND disclosed_at:>=2020-02-29 AND disclosed_at:<2020-03-01", "disclosed:true AND disclosed_at:>=2000-02-29",
    "disclosed:true AND disclosed_at:>=0001-01-01 AND disclosed_at:<9999-12-31"])
    expect(h1ApiEndpoint(endpoint(query))).toEqual({ kind: "listing", reportId: null });
});

test("date windows reject impossible Gregorian dates and non-increasing bounds", () => {
  for (const date of ["0000-01-01", "1900-02-29", "2100-02-29", "2023-02-29", "2024-02-30", "2024-04-31", "2024-00-01", "2024-13-01", "2024-01-00", "2024-1-01", "10000-01-01"]) {
    expect(() => h1ApiEndpoint(endpoint(`disclosed:true AND disclosed_at:>=${date}`))).toThrow();
    expect(() => h1ApiEndpoint(endpoint(`disclosed:true AND disclosed_at:<${date}`))).toThrow();
  }
  for (const query of ["disclosed:true AND disclosed_at:>=2024-01-01 AND disclosed_at:<2024-01-01", "disclosed:true AND disclosed_at:>=2025-01-01 AND disclosed_at:<2024-01-01"])
    expect(() => h1ApiEndpoint(endpoint(query))).toThrow();
});

test("window grammar cannot relax disclosure, add operators or filters, reorder bounds or tolerate trailing input", () => {
  for (const query of ["disclosed:false", "disclosed:*", "disclosed:true OR disclosed:false", "disclosed_at:>=2020-01-01", "disclosed:true AND team:other",
    "disclosed:true AND disclosed_at:>2020-01-01", "disclosed:true AND disclosed_at:<=2021-01-01", "disclosed:true AND disclosed_at:<2021-01-01 AND disclosed_at:>=2020-01-01",
    "disclosed:true AND disclosed_at:>=2020-01-01 AND disclosed_at:>=2021-01-01", "disclosed:true and disclosed_at:>=2020-01-01", " disclosed:true", "disclosed:true ", "disclosed:true\n",
    "disclosed:true AND disclosed_at:>=2020-01-01T00:00:00Z", "disclosed:true AND disclosed_at:>=2020-01-01 OR disclosed:false", "disclosed%3Atrue"])
    expect(() => h1ApiEndpoint(endpoint(query))).toThrow();
});

test("date filters remain origin-bound and require one explicit public query on Hacktivity only", () => {
  const url = endpoint("disclosed:true AND disclosed_at:>=2020-01-01");
  for (const invalid of [`${ORIGIN}/v1/hackers/hacktivity?sort=disclosed_at`, url + "&queryString=disclosed%3Atrue", url + "&filter%5Bprivate%5D=true",
    url.replace(ORIGIN, "http://api.hackerone.com"), url.replace(ORIGIN, "https://api.hackerone.com.invalid"), url.replace(ORIGIN, "https://user@api.hackerone.com"),
    url.replace("/hackers/hacktivity", "/hackers/me/reports"), url.replace("/hackers/hacktivity", "/reports")])
    expect(() => h1ApiEndpoint(invalid)).toThrow();
});

test("local window manifests retain exact URL encodings, source bytes and pins without dry-run writes", () => {
  const query = "disclosed:true AND disclosed_at:>=2020-01-01 AND disclosed_at:<2021-01-01", percent = acquisition(query), plus = acquisition(query, query, true);
  expect(percent.url).not.toBe(plus.url); expect(sha256(percent.url)).not.toBe(sha256(plus.url));
  for (const fixture of [percent, plus]) {
    const manifest = parseH1ApiManifest(fixture.manifestText, fixture.input.expectedManifestSha256);
    expect(manifest.receipts[0].endpoint).toBe(fixture.url); expect(manifest.receipts[0].sourceSha256).toBe(sha256(fixture.raw));
    const result = importH1ApiGeneration(fixture.input);
    expect(result.dryRun).toBe(true); expect(result.skippedListings).toBe(1); expect(result.selectedReports).toBe(0); expect(result.semanticStagingEligible).toBe(false);
    expect(existsSync(fixture.input.cacheDir)).toBe(false); expect(readFileSync(fixture.rawPath, "utf8")).toBe(fixture.raw);
  }
});

test("native importer keeps exact fixedQuery intent binding across otherwise-valid date windows", () => {
  const fixture = acquisition("disclosed:true AND disclosed_at:>=2020-01-01", "disclosed:true AND disclosed_at:>=2021-01-01");
  expect(() => importH1ApiGeneration(fixture.input)).toThrow(); expect(existsSync(fixture.input.cacheDir)).toBe(false);
});

import { afterEach, expect, test } from "bun:test";
import { existsSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { H1_API_NAMESPACE, h1ApiEndpoint, h1ApiFetchEvidence, normalizeH1Report, parseH1ApiManifest, parseH1ApiReceipt, verifyH1ApiBinding, type H1ApiManifest, type H1ApiReceipt, type H1FetchEvidence } from "../src/h1-format";
import { importH1ApiGeneration, readH1ApiReferenceArtifacts, type H1ApiReferenceArtifacts } from "../src/h1-api-import";
import { H1Store } from "../src/h1-store";
import { H1ReferenceEvidenceError, verifyH1ReferenceToolEvidence } from "../src/h1-reference-evidence";
import { directory, inside, newId, sha256, writeExclusive } from "../src/paths";
import { canonical } from "../src/skill-review";
import { Database } from "bun:sqlite";
import { HttpBroker } from "../src/broker";
import { parseH1Config } from "../src/h1-config";
import { H1Runtime } from "../src/h1-runtime";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { isolateProcess, STATE } from "../src/paths";
import { verifyRun } from "../src/report";
import { RunStore } from "../src/store";

// Synthetic source bytes only: no API authentication, SSH, network, providers or source execution.
const roots = new Set<string>();
afterEach(() => { for (const root of roots) rmSync(root, { recursive: true, force: true }); roots.clear(); });
const CHECKED = "2026-10-26T00:00:00.000Z", DISCLOSED = "2025-01-01T00:00:00.000Z";
const DESCRIPTION = "## Reproduction\r\n漢字🧪 synthetic source\r\n## Impact\r\nOwned fixture only.\r\n";
function body(id = "123", attributes: Record<string, unknown> = {}, summaries: unknown[] = [], extraRelationships: Record<string, unknown> = {}): string {
  return JSON.stringify({ data: { id, type: "report", attributes: { title: "Synthetic public report", disclosed_at: DISCLOSED, vulnerability_information: DESCRIPTION, ...attributes },
    relationships: { program: { data: { type: "program", attributes: { handle: "synthetic-program" } } }, summaries: { data: summaries }, ...extraRelationships } } }, null, 2) + "\n";
}
function summary(category: unknown, content: string): unknown { return { id: "1", type: "report-summary", attributes: { category, content } }; }
interface Source { id: string; raw?: string; endpoint?: string; checkedAt?: string }
interface PortableEvidenceFixture {
  result: Record<string, unknown>; metadata: Record<string, unknown>; native: H1ApiReferenceArtifacts;
  recorded: Map<string, string>; saveMetadata(): void;
}
function fixture(sources: Source[] = [{ id: "123" }], listing = false) {
  const root = directory(`.state/harness/tests/${newId("h1_native_api")}`); roots.add(root);
  const generation = "synthetic-native-20261026", generationDir = directory(join(root, generation)), cacheDir = join(root, "private-cache");
  const intentText = JSON.stringify({ schemaVersion: 1, kind: "hackerone-official-api-acquisition-intent", generation, createdAt: CHECKED,
    config: { mode: listing ? "hacker-public" : "hacker-reports", listPath: listing ? "/v1/hackers/hacktivity" : null,
      fixedQuery: listing ? [["queryString", "disclosed:true"], ["sort", "disclosed_at"]] : [], reportIds: listing ? [] : sources.map(source => source.id),
      pageSize: 25, intervalSeconds: 1, usernameVariable: "SYNTHETIC_USERNAME_VARIABLE", tokenVariable: "SYNTHETIC_TOKEN_VARIABLE", maxAttempts: 4, timeoutSeconds: 30, maxResponseBytes: 16777216 },
    known: {}, officialDocumentation: ["https://api.hackerone.com/hacker-reference/"], scope: "synthetic selected endpoints only", modelCalls: 0, redistributionAllowed: false }, null, 2) + "\n";
  writeExclusive(join(generationDir, "intent.json"), intentText);
  const rows = sources.map(source => {
    const endpoint = source.endpoint ?? `https://api.hackerone.com/v1/hackers/reports/${source.id}`, raw = source.raw ?? body(source.id), key = sha256(endpoint);
    const receipt: H1ApiReceipt = { schemaVersion: 1, kind: "hackerone-official-api-receipt", endpoint, method: "GET", httpStatus: 200, receivedAt: source.checkedAt ?? CHECKED,
      sourceSha256: sha256(raw), bytes: Buffer.byteLength(raw), rawPath: `responses/${key}.json`, jsonPointer: "", contentType: "application/json", rawByteOriginal: true,
      rights: "unknown-private", modelEligible: false, tokenScopeOnly: true, mayContainPrivateRelationships: true };
    const receiptText = JSON.stringify(receipt, null, 2) + "\n", receiptPath = `receipts/${key}.json`;
    writeExclusive(join(generationDir, receipt.rawPath), raw); writeExclusive(join(generationDir, receiptPath), receiptText);
    return { id: source.id, raw, receipt, receiptText, receiptPath };
  });
  const manifest: H1ApiManifest = { schemaVersion: 1, kind: "hackerone-official-api-manifest", sourceNamespace: H1_API_NAMESPACE, generation, createdAt: CHECKED,
    intentSha256: sha256(intentText), receipts: rows.map(row => ({ receiptPath: row.receiptPath, receiptSha256: sha256(row.receiptText), rawPath: row.receipt.rawPath,
      sourceSha256: row.receipt.sourceSha256, bytes: row.receipt.bytes, endpoint: row.receipt.endpoint })), modelCalls: 0, redistributionAllowed: false, semanticStatus: "unreviewed" };
  const pin = (value: unknown = manifest) => {
    const manifestText = JSON.stringify(value, null, 2) + "\n", expectedManifestSha256 = sha256(manifestText), manifestPath = join(generationDir, "manifests", expectedManifestSha256 + ".json");
    if (!existsSync(manifestPath)) writeExclusive(manifestPath, manifestText);
    return { manifestText, expectedManifestSha256, manifestPath, cacheDir };
  };
  const pinned = pin();
  const fetch = (index = 0): H1FetchEvidence => h1ApiFetchEvidence(manifest, pinned.expectedManifestSha256, rows[index].receipt, index);
  const proof = (index = 0) => ({ manifest: pinned.manifestText, receipt: rows[index].receiptText });
  const input = { manifestPath: pinned.manifestPath, expectedManifestSha256: pinned.expectedManifestSha256, cacheDir };
  return { root, generationDir, cacheDir, rows, manifest, pinned, pin, fetch, proof, input };
}

function portable(raw = body(), section = "description_0") {
  const f = fixture([{ id: "123", raw }]); importH1ApiGeneration({ ...f.input, apply: true });
  const store = new H1Store({ directory: f.cacheDir, bodyAccess: "private-reference" }), record = store.latest("123")!;
  const result: Record<string, unknown> = store.read({ reportId: "123", section, maxBytes: 4096 });
  const native = readH1ApiReferenceArtifacts(store, record)!;
  const dir = directory(join(f.root, "portable-run")), recorded = new Map<string, string>();
  for (const member of native.members) { writeExclusive(join(dir, member.path), member.bytes); recorded.set(member.path, member.sha256); }
  const base = `evidence/h1-sources/123.${record.responseSha256}`, sourceKey = base + ".json", metadataKey = base + ".provenance.json";
  writeExclusive(join(dir, sourceKey), readFileSync(inside(record.paths.raw!))); recorded.set(sourceKey, record.responseSha256);
  const metadata: Record<string, unknown> = { reportId: "123", sourceSha256: record.responseSha256, sourceBasis: "official-api", mirror: null, gitBlobSha1: null,
    sourceField: null, publicConfirmed: true, knownPublicIndex: false, collectionTransport: "official-api", archiveCheckedAt: record.checkedAt, rights: record.rights,
    representation: "untrusted-reference-source-not-target-finding-proof", apiFetch: native.apiFetch };
  writeExclusive(join(dir, metadataKey), canonical(metadata)); recorded.set(metadataKey, sha256(canonical(metadata)));
  const receipt = { tool: "read_hackerone_report", success: true, args: { reportId: "123", section }, result };
  return { ...f, store, record, result, native, dir, metadata, metadataKey, recorded, receipt,
    saveMetadata: () => { writeFileSync(join(dir, metadataKey), canonical(metadata)); recorded.set(metadataKey, sha256(canonical(metadata))); },
    verify: () => verifyH1ReferenceToolEvidence({ dir, recorded, receipt }) };
}

test("native JSON:API uses original pointers and leaves legacy wrapper normalization unchanged", () => {
  const f = fixture(), normalized = normalizeH1Report("123", { body: f.rows[0].raw, fetch: f.fetch() });
  expect(normalized.sections[0].sourcePointer).toBe("/data/attributes/vulnerability_information");
  expect(normalized.sections[0].text).toBe(DESCRIPTION.replace(/\r\n/g, "\n"));
  expect(normalized.access.responseSha256).toBe(sha256(f.rows[0].raw)); expect(normalized.apiDisclosure).toEqual({ state: "public", sourcePointer: "/data/attributes/disclosed_at" });
  expect(normalized.access.mirror).toBeUndefined(); expect(normalized.rights.sharedCorpusEligible).toBe(false);
  const legacyRaw = JSON.stringify({ report: { id: "123", public: true, vulnerability_information: DESCRIPTION } });
  const legacy = normalizeH1Report("123", { body: legacyRaw, fetch: { url: "https://hackerone.com/reports/123.json", checkedAt: CHECKED, statusCode: null, transport: "operator-file" } });
  expect(legacy.sections[0].sourcePointer).toBe("/report/vulnerability_information"); expect(legacy.apiDisclosure).toBeUndefined();
  for (const raw of [legacyRaw, JSON.stringify({ id: "123", public: true, vulnerability_information: DESCRIPTION }), JSON.stringify({ report: JSON.parse(f.rows[0].raw) })]) {
    const other = fixture([{ id: "123", raw }]); expect(normalizeH1Report("123", { body: raw, fetch: other.fetch() }).availability).toBe("malformed");
  }
});

test("endpoint origin, path, ID, status and raw SHA are exact rather than provenance labels", () => {
  const f = fixture();
  for (const url of ["http://api.hackerone.com/v1/hackers/reports/123", "https://api.hackerone.com.evil.invalid/v1/hackers/reports/123", "https://user@api.hackerone.com/v1/hackers/reports/123", "https://api.hackerone.com:443/v1/hackers/reports/123", "https://api.hackerone.com/v1/hackers/../hackers/reports/123", "https://api.hackerone.com/v1/hackers/reports/123?token=synthetic", "https://api.hackerone.com/v1/reports"])
    expect(() => h1ApiEndpoint(url)).toThrow();
  for (const fetch of [{ ...f.fetch(), url: "https://api.hackerone.com/v1/hackers/reports/456" }, { ...f.fetch(), statusCode: 201 }, { ...f.fetch(), statusCode: 403 }, { ...f.fetch(), api: { ...f.fetch().api!, sourceSha256: "a".repeat(64) } }])
    expect(() => normalizeH1Report("123", { body: f.rows[0].raw, fetch })).toThrow();
  const mismatch = fixture([{ id: "123", raw: body("456") }]);
  expect(() => importH1ApiGeneration({ ...mismatch.input, apply: true })).toThrow(); expect(existsSync(mismatch.cacheDir)).toBe(false);
  expect(() => verifyH1ApiBinding("123", f.fetch(), f.rows[0].raw + " ", f.proof())).toThrow();
});

test("documented disclosure governs public/private/unknown and explicit false always vetoes", () => {
  for (const attributes of [{ disclosed_at: null, public: true }, { disclosed_at: undefined, public: true, publicly_disclosed: true },
    { disclosed_at: undefined, reporter_agreed_on_going_public_at: DISCLOSED, last_public_activity_at: DISCLOSED }, { public: false }, { publicly_disclosed: false }, { disclosed: false }]) {
    const f = fixture([{ id: "123", raw: body("123", { ...attributes, title: "PRIVATE-TITLE-MARKER", vulnerability_information: "PRIVATE-BODY-MARKER" }) }]);
    const result = importH1ApiGeneration({ ...f.input, apply: true }), store = new H1Store({ directory: f.cacheDir, bodyAccess: "private-reference" }), record = store.latest("123")!;
    expect(result.withheldBodyRecords).toBe(1); expect(record.publicConfirmed).toBe(false); expect(record.rawStored).toBe(false);
    expect(record.metadata.title).toBeNull(); expect(record.metadata.program).toBeNull(); expect(record.sections).toHaveLength(0);
    expect(store.read({ reportId: "123", section: "description_0" }).status).toBe("unavailable");
    const cached = readFileSync(inside(record.paths.normalized), "utf8"); expect(cached).not.toContain("PRIVATE-TITLE-MARKER"); expect(cached).not.toContain("PRIVATE-BODY-MARKER");
    expect(readFileSync(join(f.generationDir, f.rows[0].receipt.rawPath), "utf8")).toBe(f.rows[0].raw);
  }
  const publicFixture = fixture(); expect(normalizeH1Report("123", { body: publicFixture.rows[0].raw, fetch: publicFixture.fetch() }).publicConfirmed).toBe(true);
});

test("team and researcher pointers are exact while unknown attribution and private triage have pointer-only inventory", () => {
  const raw = body("123", {}, [summary("team", "TEAM-PUBLIC"), summary("researcher", "RESEARCHER-PUBLIC"), summary(undefined, "UNKNOWN-ATTRIBUTION-BODY"), summary("future-party", "UNKNOWN-FUTURE-BODY"), summary("triage", "PRIVATE-TRIAGE-BODY")]);
  const f = fixture([{ id: "123", raw }]), normalized = normalizeH1Report("123", { body: raw, fetch: f.fetch() });
  expect(normalized.sections.map(section => section.kind)).toEqual(["description", "team_summary", "researcher_summary"]);
  expect(normalized.sections[1].sourcePointer).toBe("/data/relationships/summaries/data/0/attributes/content");
  expect(normalized.sections[2].sourcePointer).toBe("/data/relationships/summaries/data/1/attributes/content");
  expect(normalized.withheldSections).toEqual([
    { kind: "unknown_summary", sourcePointer: "/data/relationships/summaries/data/2/attributes/content", reason: "unknown-attribution" },
    { kind: "unknown_summary", sourcePointer: "/data/relationships/summaries/data/3/attributes/content", reason: "unknown-attribution" },
    { kind: "triage_summary", sourcePointer: "/data/relationships/summaries/data/4/attributes/content", reason: "private-triage" },
  ]);
  for (const sentinel of ["UNKNOWN-ATTRIBUTION-BODY", "UNKNOWN-FUTURE-BODY", "PRIVATE-TRIAGE-BODY"]) expect(JSON.stringify(normalized)).not.toContain(sentinel);
});

test("generated Hacktivity summaries and authenticated listing bodies never become original technical source", () => {
  const generated = { report_generated_content: { data: { type: "report_generated_content", attributes: { hacktivity_summary: "GENERATED-NOT-TECHNICAL-SOURCE" } } } };
  const f = fixture([{ id: "123", raw: body("123", { vulnerability_information: undefined }, [], generated) }]);
  const normalized = normalizeH1Report("123", { body: f.rows[0].raw, fetch: f.fetch() });
  expect(normalized.availability).toBe("metadata_only"); expect(normalized.sections).toHaveLength(0); expect(JSON.stringify(normalized)).not.toContain("GENERATED-NOT-TECHNICAL-SOURCE");
  const endpoint = "https://api.hackerone.com/v1/hackers/hacktivity?page%5Bnumber%5D=1&page%5Bsize%5D=25&queryString=disclosed%3Atrue&sort=disclosed_at";
  const list = fixture([{ id: "123", endpoint, raw: JSON.stringify({ data: [{ id: "123", type: "report", attributes: { disclosed: true, title: "Activity card" }, relationships: generated }] }) }], true);
  const imported = importH1ApiGeneration(list.input); expect(imported.skippedListings).toBe(1); expect(imported.selectedReports).toBe(0); expect(existsSync(list.cacheDir)).toBe(false);
  expect(() => normalizeH1Report("123", { body: list.rows[0].raw, fetch: list.fetch() })).toThrow();
});

test("receipt and manifest closed schemas reject auth metadata, status forgery and rights escalation", () => {
  const f = fixture();
  for (const extra of [{ authorization: "SYNTHETIC-DO-NOT-PERSIST" }, { httpStatus: 201 }, { rights: "public-domain" }, { modelEligible: true }, { tokenScopeOnly: false }]) {
    const receiptText = JSON.stringify({ ...f.rows[0].receipt, ...extra }), entry = { ...f.manifest.receipts[0], receiptSha256: sha256(receiptText) };
    expect(() => parseH1ApiReceipt(receiptText, entry)).toThrow();
  }
  for (const extra of [{ sourceNamespace: "git-mirror" }, { redistributionAllowed: true }, { semanticStatus: "approved" }, { authorization: "SYNTHETIC-DO-NOT-PERSIST" }]) {
    const text = JSON.stringify({ ...f.manifest, ...extra }); expect(() => parseH1ApiManifest(text, sha256(text))).toThrow();
  }
  const normalized = normalizeH1Report("123", { body: f.rows[0].raw, fetch: f.fetch() }), store = new H1Store({ directory: f.cacheDir });
  expect(() => store.recordFetch({ reportId: "123", normalized, raw: f.rows[0].raw })).toThrow();
  const escalated = structuredClone(normalized);
  Object.defineProperty(escalated.rights, "sharedCorpusEligible", { value: true });
  expect(() => store.recordFetch({ reportId: "123", normalized: escalated, raw: f.rows[0].raw, apiProof: f.proof() })).toThrow();
  const forgedFetch = { ...f.fetch(), authorization: "SYNTHETIC-DO-NOT-PERSIST" };
  expect(() => normalizeH1Report("123", { body: f.rows[0].raw, fetch: forgedFetch })).toThrow();
});

test("dry run is side-effect free; apply and exact pinned reruns are idempotent in an isolated cache", () => {
  const f = fixture([{ id: "123" }, { id: "456", raw: body("456", { disclosed_at: null }) }]);
  const dry = importH1ApiGeneration(f.input); expect(dry.dryRun).toBe(true); expect(dry.imported).toBe(0); expect(existsSync(f.cacheDir)).toBe(false);
  const applied = importH1ApiGeneration({ ...f.input, apply: true }); expect(applied.imported).toBe(2); expect(applied.publicBodyRecords).toBe(1); expect(applied.withheldBodyRecords).toBe(1);
  const repeated = importH1ApiGeneration({ ...f.input, apply: true }); expect(repeated.imported).toBe(0); expect(repeated.reused).toBe(2);
  expect(repeated.records.map(record => record.recordId)).toEqual(applied.records.map(record => record.recordId));
  expect(readdirSync(join(f.cacheDir, "reports", "123", "fetches"))).toHaveLength(1);
  expect(repeated.semanticStagingEligible).toBe(false); expect(repeated.modelCalls).toBe(0); expect(repeated.redistributionAllowed).toBe(false);
  const store = new H1Store({ directory: f.cacheDir }); expect(store.read({ reportId: "123", section: "description_0" }).status).toBe("unavailable");
  for (const record of store.list()) { expect(record.mirror).toBeUndefined(); expect(JSON.stringify(record)).not.toContain("SYNTHETIC_TOKEN_VARIABLE"); }
});

test("partial selection resumes without duplicates and incomplete deterministic native commits fail closed until replayed", () => {
  const f = fixture([{ id: "123" }, { id: "456" }]);
  importH1ApiGeneration({ ...f.input, apply: true, reportIds: ["123"] });
  const resumed = importH1ApiGeneration({ ...f.input, apply: true }); expect(resumed.imported).toBe(1); expect(resumed.reused).toBe(1);
  const store = new H1Store({ directory: f.cacheDir, bodyAccess: "private-reference" }), record = store.latest("456")!;
  writeExclusive(join(f.cacheDir, "reports", "456", "api-pending", basename(record.paths.record)), canonical({ recordId: record.recordId }));
  rmSync(inside(record.paths.record));
  expect(store.read({ reportId: "456", section: "description_0" }).status).toBe("unavailable");
  const recovered = importH1ApiGeneration({ ...f.input, apply: true }); expect(recovered.imported).toBe(1); expect(recovered.reused).toBe(1);
  expect(store.latest("456")!.recordId).toBe(record.recordId); expect(store.read({ reportId: "456", section: "description_0", maxBytes: 4096 }).status).toBe("available");
});

test("manifest filename, raw hash, receipt hash, paths, selected IDs and cache namespace cannot be substituted", () => {
  const f = fixture(); expect(() => importH1ApiGeneration({ ...f.input, expectedManifestSha256: "f".repeat(64), apply: true })).toThrow();
  expect(() => importH1ApiGeneration({ ...f.input, reportIds: ["999"] })).toThrow();
  writeFileSync(join(f.generationDir, f.rows[0].receipt.rawPath), f.rows[0].raw + " ");
  expect(() => importH1ApiGeneration({ ...f.input, apply: true })).toThrow(); expect(existsSync(f.cacheDir)).toBe(false);
  const receiptFixture = fixture(); writeFileSync(join(receiptFixture.generationDir, receiptFixture.rows[0].receiptPath), "{}");
  expect(() => importH1ApiGeneration(receiptFixture.input)).toThrow();
  const pathFixture = fixture(), forged = { ...pathFixture.manifest, receipts: [{ ...pathFixture.manifest.receipts[0], rawPath: "../responses/escape.json" }] }, pin = pathFixture.pin(forged);
  expect(() => importH1ApiGeneration({ ...pathFixture.input, manifestPath: pin.manifestPath, expectedManifestSha256: pin.expectedManifestSha256 })).toThrow();
  const namespace = fixture(); directory(namespace.cacheDir); writeExclusive(join(namespace.cacheDir, "unrelated-user-file"), "untouched");
  expect(() => importH1ApiGeneration({ ...namespace.input, apply: true })).toThrow(); expect(readFileSync(join(namespace.cacheDir, "unrelated-user-file"), "utf8")).toBe("untouched");
});

test("source and receipt symlinks cannot bypass project-local regular-file bounds", () => {
  const f = fixture(), sourcePath = join(f.generationDir, f.rows[0].receipt.rawPath), copyPath = join(f.root, "source-copy.json");
  writeExclusive(copyPath, f.rows[0].raw); rmSync(sourcePath); symlinkSync(copyPath, sourcePath);
  expect(() => importH1ApiGeneration({ ...f.input, apply: true })).toThrow(); expect(existsSync(f.cacheDir)).toBe(false);
});

test("portable native proof reconstructs original UTF8/CRLF pointers without a cache or normalized payload", () => {
  const f = portable(); expect(f.result.status).toBe("available"); expect(f.result.text).toBe(DESCRIPTION);
  expect(f.result.sectionSha256).toBe(sha256(DESCRIPTION)); expect(f.result.normalizedSectionSha256).toBe(sha256(DESCRIPTION.replace(/\r\n/g, "\n")));
  expect(f.result.sourcePointer).toBe("/data/attributes/vulnerability_information"); expect(f.result.sourceBasis).toBe("official-api");
  rmSync(f.cacheDir, { recursive: true }); rmSync(f.generationDir, { recursive: true }); expect(f.verify()).toBe(true);
  expect(JSON.stringify(f.metadata)).not.toContain("SYNTHETIC_USERNAME_VARIABLE"); expect(JSON.stringify(f.metadata)).not.toContain("SYNTHETIC_TOKEN_VARIABLE");
});

test("portable proof rejects forged pointers, section content, API provenance and missing collector pins", () => {
  for (const mutate of [
    (f: PortableEvidenceFixture) => { f.result.sourcePointer = "/vulnerability_information"; },
    (f: PortableEvidenceFixture) => { f.result.sourcePointer = "/data/relationships/report_generated_content/data/attributes/hacktivity_summary"; },
    (f: PortableEvidenceFixture) => { f.result.text = "FORGED-SOURCE"; f.result.excerptSha256 = sha256("FORGED-SOURCE"); },
    (f: PortableEvidenceFixture) => { f.metadata.apiFetch = { ...f.native.apiFetch, statusCode: 201 }; f.saveMetadata(); },
    (f: PortableEvidenceFixture) => { f.metadata.apiFetch = { ...f.native.apiFetch, api: { ...f.native.apiFetch.api!, sourceNamespace: "git-mirror" } }; f.saveMetadata(); },
    (f: PortableEvidenceFixture) => { f.metadata.authorization = "SYNTHETIC-DO-NOT-PERSIST"; f.saveMetadata(); },
    (f: PortableEvidenceFixture) => { f.metadata.gitBlobSha1 = "a".repeat(40); f.saveMetadata(); },
    (f: PortableEvidenceFixture) => { f.recorded.delete(f.native.members[0].path); },
    (f: PortableEvidenceFixture) => { f.recorded.delete(f.native.members[1].path); },
  ]) { const f = portable(); mutate(f); expect(f.verify).toThrow(H1ReferenceEvidenceError); }
});

test("native summary portable verification selects only the original report-summary pointer", () => {
  const f = portable(body("123", {}, [summary("team", "Public team summary\r\n漢字"), summary("unrecognized", "WITHHELD-SUMMARY")]), "team_summary_1");
  expect(f.result.text).toBe("Public team summary\r\n漢字"); expect(f.result.sourcePointer).toBe("/data/relationships/summaries/data/0/attributes/content"); expect(f.verify()).toBe(true);
  f.result.sourcePointer = "/data/relationships/summaries/data/1/attributes/content"; expect(f.verify).toThrow(H1ReferenceEvidenceError);
});

test("runtime-preserved native evidence survives removal of acquisition and cache files", async () => {
  isolateProcess();
  const f = fixture(); importH1ApiGeneration({ ...f.input, apply: true });
  const offline = createOfflineSystemFixture("fixed"), prior = new Map<string, string | undefined>();
  for (const [key, value] of Object.entries(offline.env)) { prior.set(key, process.env[key]); process.env[key] = value; }
  const config = { ...offline.config, profile: "rag" as const, cases: [], model: undefined, labReset: undefined, targetState: undefined,
    hackerone: parseH1Config({ directory: f.cacheDir, reportIds: ["123"], bodyAccess: "private-reference" }) };
  const run = new RunStore(config); roots.add(run.dir);
  const broker = new HttpBroker(config, run, { transport: offline.targetTransport });
  try {
    const runtime = new H1Runtime(config.hackerone, run);
    await broker.request({ target: "offline-api", actor: "owner", path: "/meta", method: "GET" }, "researcher", newId("native_fixture_observation"));
    const card = runtime.search("123", 1) as { reports: { id: string }[] };
    expect(card.reports.map(value => value.id)).toEqual(["123"]);
    const args = { reportId: "123", section: "description_0", maxBytes: 2048 };
    const value = runtime.read(args) as Record<string, unknown>;
    expect(value.status).toBe("available"); expect(value.text).toBe(DESCRIPTION);
    // SDK module-loading boundary: static import would capture operator HOME before isolateProcess().
    const { writeToolReceipt } = await import("../src/omp"), now = new Date().toISOString();
    await writeToolReceipt(run, { tool: "read_hackerone_report", role: "researcher", toolCallId: newId("native_fixture_read"),
      startedAt: now, finishedAt: now, success: true, error: null, args, result: value });
    run.finish("completed");
    rmSync(f.cacheDir, { recursive: true }); rmSync(f.generationDir, { recursive: true });
    const report = verifyRun(run.id) as Record<string, unknown>;
    const evidence = report.h1ReferenceEvidence;
    if (!evidence || typeof evidence !== "object") throw new Error("Missing native reference evidence");
    expect(Reflect.get(evidence, "availableReadsVerified")).toBe(1);
    expect(report.eventSealVerified).toBe(true); expect(report.recordsSealVerified).toBe(true);
    expect(report.accepted).toEqual([]);
    expect(offline.statistics.networkCalls).toBe(0); expect(offline.statistics.modelCallbacks).toBe(0);
  } finally {
    broker.close(); run.close();
    const traffic = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true });
    try { traffic.query("DELETE FROM dispatches WHERE program=?").run(config.programId); traffic.query("DELETE FROM policies WHERE program=?").run(config.programId); }
    finally { traffic.close(); }
    for (const [key, value] of prior) { if (value === undefined) delete process.env[key]; else process.env[key] = value; }
  }
});

test("future or malformed disclosure timestamps cannot authorize native body export", () => {
  for (const disclosed_at of ["not-a-date", "2027-01-01T00:00:00Z"]) {
    const f = fixture([{ id: "123", raw: body("123", { disclosed_at }) }]);
    const normalized = normalizeH1Report("123", { body: f.rows[0].raw, fetch: f.fetch() });
    expect(normalized.publicConfirmed).toBe(false); expect(normalized.sections).toHaveLength(0); expect(normalized.apiDisclosure?.state).toBe("unknown");
  }
});

test("native top-level flags cannot replace documented attributes or override explicit private state", () => {
  const raw = JSON.stringify({ ...JSON.parse(body("123", { disclosed_at: null })), public: true, disclosed_at: DISCLOSED });
  const f = fixture([{ id: "123", raw }]), normalized = normalizeH1Report("123", { body: raw, fetch: f.fetch() });
  expect(normalized.availability).toBe("private"); expect(normalized.sections).toHaveLength(0);
});

test("native private observations defeat same-time public snapshots and reimporting old pins cannot revive them", () => {
  const publicSource = fixture(), privateSource = fixture([{ id: "123", raw: body("123", { disclosed_at: null }) }]);
  importH1ApiGeneration({ ...publicSource.input, apply: true });
  importH1ApiGeneration({ ...privateSource.input, cacheDir: publicSource.cacheDir, apply: true });
  const store = new H1Store({ directory: publicSource.cacheDir, bodyAccess: "private-reference" });
  expect(store.latest("123")!.availability).toBe("private");
  expect(importH1ApiGeneration({ ...publicSource.input, apply: true }).reused).toBe(1);
  expect(store.read({ reportId: "123", section: "description_0" }).status).toBe("unavailable");
});

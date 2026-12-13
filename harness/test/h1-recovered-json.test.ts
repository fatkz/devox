import { afterEach, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { directory, newId, ROOT, sha256, writeJson } from "../src/paths";
import { importH1MirrorBatch } from "../src/h1-mirror-import";
import { H1Store } from "../src/h1-store";
import { normalizeH1Report } from "../src/h1-format";
import { prepareH1Ingest, executeH1Ingest } from "../src/h1-ingest";
import { canonicalStaging, type H1SourceRecord, type H1FragmentRecord } from "../src/h1-staging-schema";
import { StagingSourceCatalog, verifyPortableStagingSource, verifyPortableStagingFragment } from "../src/h1-staging-source";
import { verifyH1ReferenceToolEvidence } from "../src/h1-reference-evidence";

// Contract fixtures only. No real report interpretation, network, model or shared SQL.
const REPO = "zeroc00I/AllVideoPocsFromHackerOne", COMMIT = "effc44aeb80630e3300ee57a7389269fe78dc8dc", TREE = "16af3ed629e3702e903f344b8b64c905c24fd95e";
const ADDITIONAL = [
  { repository: "AndyYSWoo/CS269I-Cybersecurity", commit: "5edc7581765bf6fb893eaf90acd66db57571de28", treeSha: "826f6cc314078869758482ca17d622c491b8fd24", path: "data/json/reports/9031.json" },
  { repository: "tamilanmkv/HackeroneAllDIsclosedRepots", commit: "c361ca488e48bf7d43da6ea8e8fcbf3b7f1e6085", treeSha: "29087b03a7344fa5a174539fd969e9e2eeec4f46", path: "jsonReports/9031.json" },
];
const roots = new Set<string>(); afterEach(() => { for (const root of roots) rmSync(root, { recursive: true, force: true }); roots.clear(); });
const description = "Synthetic source ç漢字\r\n", checkedAt = "2026-10-26T00:00:00.000Z";
const git = (body: string) => createHash("sha1").update(`blob ${Buffer.byteLength(body)}\0`).update(body).digest("hex");
function fixture(extra: Record<string, unknown> = {}, sourcePath = "jsonReports/9031.json", repository = REPO) {
  const pin = ADDITIONAL.find(pin => pin.repository === repository), commit = pin?.commit ?? COMMIT, treeSha = pin?.treeSha ?? TREE;
  const root = directory(`.state/harness/tests/${newId("recovered_json")}`); roots.add(root);
  const body = JSON.stringify({ id: "9031", public: true, title: "Synthetic source", vulnerability_information: description, ...extra });
  const rawDir = directory(join(root, "raw")), batchPath = join(directory(join(rawDir, "batches")), "00000.jsonl"), manifestPath = join(rawDir, "tree-manifest.json"), snapshotPath = join(root, "snapshot.json"), pointerPath = join(root, "latest.json"), cacheDir = join(root, "cache");
  const row = { index: 0, path: sourcePath, gitBlobSha1: git(body), expectedBytes: Buffer.byteLength(body), body };
  const manifest = { schemaVersion: 1, repository, commit, treeSha, truncated: false, files: [{ path: sourcePath, sha: row.gitBlobSha1, size: row.expectedBytes, type: "blob", mode: "100644" }] };
  const seal = () => {
    writeJson(manifestPath, manifest); writeFileSync(batchPath, JSON.stringify(row) + "\n");
    writeJson(snapshotPath, { schemaVersion: 1, sourceGroups: [{ directory: rawDir, repository, commit, treeSha, manifestPath, manifestSha256: sha256(readFileSync(manifestPath)), batchProofs: [{ path: batchPath, sha256: sha256(readFileSync(batchPath)), rows: 1 }] }] });
    writeJson(pointerPath, { schemaVersion: 1, kind: "raw-download-latest-pointer", artifact: snapshotPath, sha256: sha256(readFileSync(snapshotPath)) });
  }; seal();
  const mirror = () => ({ repository, commit, treeSha, path: sourcePath, gitBlobSha1: row.gitBlobSha1, manifestSha256: sha256(readFileSync(manifestPath)) });
  const input = { batchPath, cacheDir, repository, commit, treeSha, manifestPath };
  const source = (publicFlag: boolean | null = true, availability: H1SourceRecord["contentAvailability"] = "description_present"): H1SourceRecord => ({ schemaVersion: 1, recordType: "h1.source", sourceId: "src_" + sha256([repository, commit, sourcePath, sha256(body)].join("\n")), reportId: "9031", canonicalUrl: "https://hackerone.com/reports/9031", sourceFormat: "h1_json", sourceSha256: sha256(body), sourceBytes: Buffer.byteLength(body),
    locator: { batchPath: relative(ROOT, batchPath), recordIndex: 0, manifestPath: relative(ROOT, manifestPath), ...mirror() }, contentAvailability: availability, sourcePublicFlag: publicFlag, currentUpstreamStatus: "not_revalidated", sourceMetadata: { title: null, program: null, disclosedAt: null, severity: null, weaknessLabel: null, cweIds: [] }, rights: { license: "not-established", redistributionAllowed: false, sharedCorpusEligible: false }, trust: "untrusted-reference-data" });
  return { root, body, batchPath, manifestPath, snapshotPath, pointerPath, cacheDir, row, manifest, seal, mirror, input, source };
}
function fragment(source: H1SourceRecord): H1FragmentRecord {
  const value: H1FragmentRecord = { schemaVersion: 1, recordType: "h1.fragment", fragmentId: "", reportId: source.reportId, sourceId: source.sourceId, sourceSha256: source.sourceSha256, sectionKey: "description", sectionKind: "description", sectionPointer: "/vulnerability_information", coordinateSpace: "json-string-utf8", sectionSha256: sha256(description), startByte: 0, endByte: Buffer.byteLength(description), lineStart: null, lineEnd: null, text: description, excerptSha256: sha256(description), excerptBytes: Buffer.byteLength(description), inDefaultContext: true };
  value.fragmentId = "frg_" + sha256(canonicalStaging([value.sourceId, value.sectionPointer, value.startByte, value.endByte, value.excerptSha256])); return value;
}
function evidence(f: ReturnType<typeof fixture>) {
  const result = { kind: "h1-excerpt", status: "available", reportId: "9031", section: "description_0", sourceBasis: "historical-public-mirror", sourceSha256: sha256(f.body), archiveCheckedAt: checkedAt, sourcePointer: "/vulnerability_information", availability: "full_description", startByte: 0, endByte: Buffer.byteLength(description), startLine: 1, sectionSha256: sha256(description), excerptSha256: sha256(description), text: description, use: "private-public-reference-only", contentPolicy: "untrusted-reference-data" };
  const base = join("evidence", "h1-sources", "9031." + result.sourceSha256), rawPath = base + ".json", provenancePath = base + ".provenance.json";
  directory(join(f.root, "evidence", "h1-sources")); writeFileSync(join(f.root, rawPath), f.body);
  const metadata = { reportId: "9031", sourceSha256: result.sourceSha256, sourceBasis: result.sourceBasis, archiveCheckedAt: checkedAt, mirror: f.mirror(), gitBlobSha1: f.row.gitBlobSha1, sourceField: null, publicConfirmed: true, knownPublicIndex: true, collectionTransport: "operator-file", rights: { license: "not-established", redistributionAllowed: false, sharedCorpusEligible: false, use: "private-public-reference-only" }, representation: "untrusted-reference-source-not-target-finding-proof" };
  writeJson(join(f.root, provenancePath), metadata);
  return { dir: f.root, receipt: { tool: "read_hackerone_report", success: true, args: { reportId: "9031", section: "description_0" }, result }, recorded: new Map([[rawPath, sha256(readFileSync(join(f.root, rawPath)))], [provenancePath, sha256(readFileSync(join(f.root, provenancePath)))]]), metadata, provenancePath };
}

test("verified jsonReports numeric paths import with manifest/Git bindings, private defaults and no primary authority grant", () => {
  const f = fixture(), result = importH1MirrorBatch(f.input), record = new H1Store({ directory: f.cacheDir }).latest("9031")!;
  expect(result.imported).toBe(1); expect(result.manifestMembershipVerified).toBe(true); expect(result.manifestSha256).toBe(f.mirror().manifestSha256);
  expect(record.mirror).toEqual(f.mirror()); expect(record.transport).toBe("operator-file"); expect(record.statusCode).toBeNull(); expect(record.rights.redistributionAllowed).toBe(false); expect(record.rights.sharedCorpusEligible).toBe(false);
  expect(new H1Store({ directory: f.cacheDir }).read({ reportId: "9031", section: "description_0" }).status).toBe("unavailable");
  expect(new H1Store({ directory: f.cacheDir, bodyAccess: "private-reference" }).read({ reportId: "9031", section: "description_0" }).status).toBe("available");
  expect(importH1MirrorBatch(f.input).reused).toBe(1);
});

test("new mirror body export requires literal public true, with false flags overriding aliases/dates/index hints", () => {
  for (const extra of [{ public: false }, { public: undefined, disclosed_at: "2020-01-01" }, { public: undefined, publicly_disclosed: true }, { public: "true", disclosed_at: "2020-01-01" }, { public: true, publicly_disclosed: false }]) {
    const f = fixture(extra), result = importH1MirrorBatch(f.input);
    expect(result.imported).toBe(0); expect(result.skipped).toBe(1); expect(result.records[0].rawStored).toBe(false); expect(result.rawBytes).toBe(0);
    const normalized = normalizeH1Report("9031", { body: f.body, fetch: { url: "https://hackerone.com/reports/9031.json", checkedAt, statusCode: null, transport: "operator-file", knownPublicId: true, mirror: f.mirror() } });
    expect(normalized.publicConfirmed).toBe(false); expect(normalized.sections).toEqual([]);
  }
});

test("new historical mirror cannot replace a current primary denial and direct store writes still require the manifest hash", () => {
  const f = fixture(), store = new H1Store({ directory: f.cacheDir }), denied = JSON.stringify({ id: "9031", public: false });
  const prior = store.recordFetch({ reportId: "9031", normalized: normalizeH1Report("9031", { body: denied, fetch: { url: "https://hackerone.com/reports/9031.json", checkedAt, statusCode: 200, transport: "anonymous-http" } }) });
  const result = importH1MirrorBatch(f.input); expect(result.imported).toBe(0); expect(result.records[0].reason).toBe("primary-latest-authoritative"); expect(store.latest("9031")!.recordId).toBe(prior.recordId);
  const other = fixture(), mirror = { ...other.mirror(), manifestSha256: undefined }, normalized = normalizeH1Report("9031", { body: other.body, fetch: { url: "https://hackerone.com/reports/9031.json", checkedAt, statusCode: null, transport: "operator-file", mirror } });
  expect(() => new H1Store({ directory: other.cacheDir }).recordFetch({ reportId: "9031", raw: other.body, normalized })).toThrow("allowed repository");
});

test("manifest pins/membership and exact source path/ID reject before any cache write", () => {
  const missing = fixture(); expect(() => importH1MirrorBatch({ ...missing.input, manifestPath: undefined })).toThrow("manifestPath"); expect(existsSync(missing.cacheDir)).toBe(false);
  for (const path of ["jsonreports/9031.json", "jsonReports/report_9031.json", "jsonReports/sub/9031.json", "jsonReports/09031.json", "../jsonReports/9031.json", "reports/9031.json"]) {
    const f = fixture({}, path); expect(() => importH1MirrorBatch(f.input)).toThrow(); expect(existsSync(f.cacheDir)).toBe(false);
  }
  for (const mutate of [(f: ReturnType<typeof fixture>) => f.manifest.commit = "a".repeat(40), (f: ReturnType<typeof fixture>) => f.manifest.treeSha = "a".repeat(40), (f: ReturnType<typeof fixture>) => f.manifest.truncated = true,
    (f: ReturnType<typeof fixture>) => { f.row.gitBlobSha1 = f.manifest.files[0].sha = "0".repeat(40); }, (f: ReturnType<typeof fixture>) => f.row.index = 1, (f: ReturnType<typeof fixture>) => f.manifest.files.push({ ...f.manifest.files[0] })]) {
    const f = fixture(); mutate(f); f.seal(); expect(() => importH1MirrorBatch(f.input)).toThrow(); expect(existsSync(f.cacheDir)).toBe(false);
  }
  const wrongId = fixture({ id: "9032" }); expect(() => importH1MirrorBatch(wrongId.input)).toThrow("ID differs"); expect(existsSync(wrongId.cacheDir)).toBe(false);
  const unknown = fixture({}, "jsonReports/9031.json", "unknown/AllVideoPocsFromHackerOne"); expect(() => importH1MirrorBatch(unknown.input)).toThrow("approved");
});

test("snapshot ingest recognizes new JSON source without changing original raw bindings", () => {
  const f = fixture(), before = [f.batchPath, f.manifestPath, f.pointerPath].map(path => sha256(readFileSync(path))), plan = prepareH1Ingest({ snapshotPath: f.pointerPath, cacheDir: f.cacheDir, directory: join(f.root, "plans") });
  expect(plan.rows).toBe(1); expect(plan.batches).toBe(1); expect(existsSync(f.cacheDir)).toBe(false);
  const done = executeH1Ingest({ ingestId: plan.ingestId, directory: join(f.root, "plans") }); expect(done.status).toBe("completed"); expect(done.imported).toBe(1); expect(done.networkRequests).toBe(0); expect(done.modelCalls).toBe(0);
  expect([f.batchPath, f.manifestPath, f.pointerPath].map(path => sha256(readFileSync(path)))).toEqual(before);
});

test("catalog and pure staging verification share new path/Git/public policy and exact decoded fragments", () => {
  const f = fixture(), catalog = new StagingSourceCatalog(f.pointerPath), source = f.source(), proof = fragment(source), raw = Buffer.from(f.body);
  expect(() => catalog.verifySource(source)).not.toThrow(); expect(() => catalog.verifyFragment(proof)).not.toThrow(); expect(() => catalog.assertUnchanged()).not.toThrow();
  expect(() => verifyPortableStagingSource(source, raw)).not.toThrow(); expect(() => verifyPortableStagingFragment(source, proof, raw)).not.toThrow();
  expect(() => verifyPortableStagingSource({ ...source, locator: { ...source.locator, gitBlobSha1: "0".repeat(40) } }, raw)).toThrow("Git");
  for (const extra of [{ public: undefined, disclosed_at: "2020-01-01" }, { public: undefined, publicly_disclosed: true }]) {
    const unknown = fixture(extra), s = unknown.source(null, "unconfirmed"), bytes = Buffer.from(unknown.body), c = new StagingSourceCatalog(unknown.pointerPath);
    expect(() => c.verifySource(s)).not.toThrow(); expect(() => verifyPortableStagingSource(s, bytes)).not.toThrow();
    expect(() => verifyPortableStagingFragment(s, fragment(s), bytes)).toThrow("public-policy"); expect(() => c.verifyFragment(fragment(s))).toThrow("public-policy");
    expect(() => verifyPortableStagingSource(unknown.source(), bytes)).toThrow("public-flag");
  }
});

test("independent raw evidence verifier accepts the new closed provenance and denies alias/date-only body promotion", () => {
  const f = fixture(), input = evidence(f); expect(verifyH1ReferenceToolEvidence(input)).toBe(true);
  for (const extra of [{ public: false }, { public: undefined, disclosed_at: "2020-01-01" }, { public: undefined, publicly_disclosed: true }]) { const other = fixture(extra); expect(() => verifyH1ReferenceToolEvidence(evidence(other))).toThrow(); }
  for (const mutate of [(m: any) => delete m.mirror.manifestSha256, (m: any) => m.mirror.repository = "unknown/mirror", (m: any) => m.mirror.path = "reports/9031.json"]) {
    const negative = fixture(), e = evidence(negative); mutate(e.metadata); writeJson(join(e.dir, e.provenancePath), e.metadata); e.recorded.set(e.provenancePath, sha256(readFileSync(join(e.dir, e.provenancePath)))); expect(() => verifyH1ReferenceToolEvidence(e)).toThrow();
  }
});

test("legacy JSON public evidence semantics and the unknown-repository gate remain unchanged", () => {
  for (const [repository, path, extra] of [["zzzteph/bugbounty-monitor", "reports/9031.json", { public: undefined, disclosed_at: "2020-01-01" }], ["ramosslyz/hackerone_reports_downloader", "json_reports/report_9031.json", { public: undefined, publicly_disclosed: true }]] as const) {
    const f = fixture(extra, path, repository); expect(importH1MirrorBatch(f.input).imported).toBe(1);
  }
  const f = fixture(), normalized = normalizeH1Report("9031", { body: f.body, fetch: { url: "https://hackerone.com/reports/9031.json", checkedAt, statusCode: null, transport: "operator-file", mirror: { ...f.mirror(), repository: "unknown/mirror" } } });
  expect(() => new H1Store({ directory: f.cacheDir }).recordFetch({ reportId: "9031", raw: f.body, normalized })).toThrow("allowed repository");
});

test("both additional verified flat-JSON contracts cross importer, ingest, staging and evidence with the same explicit-public restriction", () => {
  for (const pin of ADDITIONAL) {
    const f = fixture({}, pin.path, pin.repository), result = importH1MirrorBatch(f.input);
    expect(result.imported).toBe(1); expect(result.commit).toBe(pin.commit); expect(result.treeSha).toBe(pin.treeSha);
    const plan = prepareH1Ingest({ snapshotPath: f.pointerPath, cacheDir: join(f.root, "ingest-cache"), directory: join(f.root, "plans") });
    expect(executeH1Ingest({ ingestId: plan.ingestId, directory: join(f.root, "plans") }).status).toBe("completed");
    const s = f.source(), c = new StagingSourceCatalog(f.pointerPath); c.verifySource(s); expect(() => c.verifyFragment(fragment(s))).not.toThrow();
    expect(() => verifyPortableStagingFragment(s, fragment(s), Buffer.from(f.body))).not.toThrow(); expect(verifyH1ReferenceToolEvidence(evidence(f))).toBe(true);
    for (const flags of [{ public: false }, { public: undefined, publicly_disclosed: true, disclosed_at: "2020-01-01" }]) {
      const negative = fixture(flags, pin.path, pin.repository), imported = importH1MirrorBatch(negative.input);
      expect(imported.imported).toBe(0); expect(imported.rawBytes).toBe(0); expect(() => verifyH1ReferenceToolEvidence(evidence(negative))).toThrow();
      const source = negative.source(flags.public === false ? false : null, flags.public === false ? "private_explicit" : "unconfirmed"), raw = Buffer.from(negative.body);
      expect(() => verifyPortableStagingSource(source, raw)).not.toThrow(); expect(() => verifyPortableStagingFragment(source, fragment(source), raw)).toThrow("public-policy");
    }
    const wrong = fixture({}, pin.repository === ADDITIONAL[0].repository ? "jsonReports/9031.json" : "data/json/reports/9031.json", pin.repository);
    expect(() => importH1MirrorBatch(wrong.input)).toThrow(); expect(existsSync(wrong.cacheDir)).toBe(false);
  }
});

test("new flat contracts cannot inherit nested report permissions or identities while legacy wrapper support is preserved", () => {
  const nested = { id: "9031", public: true, vulnerability_information: "NESTED_PERMISSION_SENTINEL" };
  for (const pin of [{ repository: REPO, path: "jsonReports/9031.json" }, ...ADDITIONAL]) {
    const f = fixture({ public: false, report: nested }, pin.path, pin.repository), result = importH1MirrorBatch(f.input);
    expect(result.imported).toBe(0); expect(result.records[0].availability).toBe("private"); expect(() => verifyH1ReferenceToolEvidence(evidence(f))).toThrow();
    const source = f.source(false, "private_explicit"), raw = Buffer.from(f.body); expect(() => verifyPortableStagingSource(source, raw)).not.toThrow(); expect(() => verifyPortableStagingFragment(source, fragment(source), raw)).toThrow("public-policy");
    const wrapped = fixture({ id: undefined, public: undefined, vulnerability_information: undefined, report: nested }, pin.path, pin.repository);
    expect(() => importH1MirrorBatch(wrapped.input)).toThrow(); expect(existsSync(wrapped.cacheDir)).toBe(false);
    expect(() => prepareH1Ingest({ snapshotPath: wrapped.pointerPath, cacheDir: wrapped.cacheDir, directory: join(wrapped.root, "plans") })).toThrow();
    const top = fixture({ report: { id: "9999", public: false } }, pin.path, pin.repository); expect(importH1MirrorBatch(top.input).imported).toBe(1);
  }
  const legacy = fixture({ id: undefined, public: undefined, report: nested }, "reports/9031.json", "zzzteph/bugbounty-monitor"); expect(importH1MirrorBatch(legacy.input).imported).toBe(1);
});

import { afterEach, expect, test } from "bun:test";
import { existsSync, linkSync, lstatSync, readFileSync, readdirSync, readlinkSync, rmdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { H1_API_NAMESPACE, verifyH1ApiBinding, type H1ApiManifest, type H1ApiReceipt } from "../src/h1-format";
import { importH1ApiGeneration, readH1ApiReferenceArtifacts, type H1ApiImportInput } from "../src/h1-api-import";
import { H1Store, type H1FetchRecord } from "../src/h1-store";
import { directory, inside, newId, sha256, writeExclusive } from "../src/paths";
import { canonical } from "../src/skill-review";

// Synthetic local files only. The oracle supplies the real content-addressed transaction identity.
const roots = new Set<string>();
afterEach(() => { for (const root of roots) rmSync(root, { recursive: true, force: true }); roots.clear(); });
const CHECKED = "2026-10-26T00:00:00.000Z", DESCRIPTION = "## Reproduction\r\nSynthetic pending-marker recovery.\r\n## Impact\r\nOwned fixture only.\r\n";
const TEMP_ID = "0123456789abcdef0123456789abcdef";
interface Fixture {
  root: string; input: H1ApiImportInput; cacheDir: string; oracle: H1Store; record: H1FetchRecord; store: H1Store;
  pendingDir: string; name: string; marker: string; temp: string; raw: string; manifestText: string; receiptText: string;
}
function fixture(): Fixture {
  const root = directory(`.state/harness/tests/${newId("h1_pending_recovery")}`); roots.add(root);
  const generation = "synthetic-pending-20261026", generationDir = directory(join(root, generation)), cacheDir = join(root, "private-cache");
  const intentText = JSON.stringify({ schemaVersion: 1, kind: "hackerone-official-api-acquisition-intent", generation, createdAt: CHECKED,
    config: { mode: "hacker-reports", listPath: null, fixedQuery: [], reportIds: ["123"] }, modelCalls: 0, redistributionAllowed: false });
  writeExclusive(join(generationDir, "intent.json"), intentText);
  const endpoint = "https://api.hackerone.com/v1/hackers/reports/123", key = sha256(endpoint);
  const raw = JSON.stringify({ data: { id: "123", type: "report", attributes: { title: "Synthetic pending recovery", disclosed_at: "2025-01-01T00:00:00.000Z", vulnerability_information: DESCRIPTION } } });
  const receipt: H1ApiReceipt = { schemaVersion: 1, kind: "hackerone-official-api-receipt", endpoint, method: "GET", httpStatus: 200, receivedAt: CHECKED,
    sourceSha256: sha256(raw), bytes: Buffer.byteLength(raw), rawPath: `responses/${key}.json`, jsonPointer: "", contentType: "application/json", rawByteOriginal: true,
    rights: "unknown-private", modelEligible: false, tokenScopeOnly: true, mayContainPrivateRelationships: true };
  const receiptText = JSON.stringify(receipt), receiptPath = `receipts/${key}.json`;
  writeExclusive(join(generationDir, receipt.rawPath), raw); writeExclusive(join(generationDir, receiptPath), receiptText);
  const manifest: H1ApiManifest = { schemaVersion: 1, kind: "hackerone-official-api-manifest", sourceNamespace: H1_API_NAMESPACE, generation, createdAt: CHECKED,
    intentSha256: sha256(intentText), receipts: [{ receiptPath, receiptSha256: sha256(receiptText), rawPath: receipt.rawPath, sourceSha256: receipt.sourceSha256, bytes: receipt.bytes, endpoint }],
    modelCalls: 0, redistributionAllowed: false, semanticStatus: "unreviewed" };
  const manifestText = JSON.stringify(manifest), expectedManifestSha256 = sha256(manifestText), manifestPath = join(generationDir, "manifests", expectedManifestSha256 + ".json");
  writeExclusive(manifestPath, manifestText);
  const input = { manifestPath, expectedManifestSha256, cacheDir }, oracleDir = join(root, "oracle-cache");
  importH1ApiGeneration({ ...input, cacheDir: oracleDir, apply: true });
  const oracle = new H1Store({ directory: oracleDir, bodyAccess: "private-reference" }), record = oracle.latest("123")!;
  writeExclusive(join(cacheDir, ".api-source-namespace.json"), readFileSync(join(oracleDir, ".api-source-namespace.json")));
  const pendingDir = directory(join(cacheDir, "reports", "123", "api-pending")), name = basename(record.paths.record), marker = canonical({ recordId: record.recordId });
  const temp = join(pendingDir, name + ".tmp_" + TEMP_ID), store = new H1Store({ directory: cacheDir, bodyAccess: "private-reference" });
  return { root, input, cacheDir, oracle, record, store, pendingDir, name, marker, temp, raw, manifestText, receiptText };
}
function expectDenied(f: Fixture): void {
  const result = f.store.read({ reportId: "123", section: "description_0", maxBytes: 4096 });
  expect(result.status).toBe("unavailable"); expect(result.text).toBe("");
  const search = f.store.search({ reportIds: ["123"], maxBytes: 4096 });
  expect(search.unavailable).toBe(true); expect(search.reports).toEqual([]);
  expect(() => f.store.fingerprint(["123"])).toThrow();
}
function fetchNames(f: Fixture): string[] {
  const path = join(f.cacheDir, "reports", "123", "fetches"); return existsSync(path) ? readdirSync(path) : [];
}
function expectReadable(f: Fixture): void {
  const record = f.store.latest("123")!;
  expect(record.recordId).toBe(f.record.recordId); expect(record.transport).toBe("official-api");
  expect(f.store.search({ query: "Synthetic pending", reportIds: ["123"], maxBytes: 4096 }).reports.map((item: { id: string }) => item.id)).toEqual(["123"]);
  const read = f.store.read({ reportId: "123", section: "description_0", maxBytes: 4096 });
  expect(read.status).toBe("available"); expect(read.text).toBe(DESCRIPTION); expect(read.sourceBasis).toBe("official-api");
  expect(f.store.fingerprint(["123"])).toBe(f.oracle.fingerprint(["123"]));
  const proof = readH1ApiReferenceArtifacts(f.store, record)!;
  expect(proof.members.map(member => sha256(member.bytes))).toEqual([sha256(f.manifestText), sha256(f.receiptText)]);
  verifyH1ApiBinding("123", proof.apiFetch, f.raw, f.store.apiProof(record));
  expect(fetchNames(f)).toEqual([f.name]);
  expect(new H1Store({ directory: f.cacheDir }).read({ reportId: "123", section: "description_0" }).status).toBe("unavailable");
}

test("exact pinned replay recovers the pending atomic-temp pre-rename crash window for all consumers", () => {
  const f = fixture();
  // Exact filesystem prefix of writeAtomic(pending): complete temp bytes, no canonical marker,
  // no proof, raw, normalized or fetch member yet. No production helper is mocked.
  writeExclusive(f.temp, f.marker);
  expect(fetchNames(f)).toEqual([]); expect(existsSync(join(f.cacheDir, "api-provenance"))).toBe(false);
  expectDenied(f);
  const dry = importH1ApiGeneration(f.input); expect(dry.dryRun).toBe(true); expect(dry.imported).toBe(0);
  expect(readFileSync(f.temp, "utf8")).toBe(f.marker); expect(fetchNames(f)).toEqual([]);
  const applied = importH1ApiGeneration({ ...f.input, apply: true }); expect(applied.imported).toBe(1); expect(applied.reused).toBe(0);
  expectReadable(f); expect(readdirSync(f.pendingDir)).toEqual([]);
  const repeated = importH1ApiGeneration({ ...f.input, apply: true }); expect(repeated.imported).toBe(0); expect(repeated.reused).toBe(1);
  expectReadable(f);
});

test("already committed pinned replay removes only its exact pending markers without duplicating or replacing members", () => {
  const f = fixture(); importH1ApiGeneration({ ...f.input, apply: true });
  const record = f.store.latest("123")!, members = [record.paths.record, record.paths.normalized, record.paths.raw!,
    join(f.cacheDir, "api-provenance", "manifests", record.api!.manifestSha256 + ".json"), join(f.cacheDir, "api-provenance", "receipts", record.api!.receiptSha256 + ".json")];
  const before = members.map(path => ({ path, bytes: readFileSync(inside(path)), inode: lstatSync(inside(path)).ino }));
  writeExclusive(f.temp, f.marker); writeExclusive(join(f.pendingDir, f.name), f.marker); expectDenied(f);
  const anotherTemp = join(f.pendingDir, f.name + ".tmp_" + "a".repeat(32)); writeExclusive(anotherTemp, f.marker);
  const replay = importH1ApiGeneration({ ...f.input, apply: true }); expect(replay.imported).toBe(0); expect(replay.reused).toBe(1);
  expectReadable(f); expect(readdirSync(f.pendingDir)).toEqual([]);
  for (const member of before) { expect(readFileSync(inside(member.path))).toEqual(member.bytes); expect(lstatSync(inside(member.path)).ino).toBe(member.inode); }
});

test("matching pending temp is not cleared when another pending artifact is unrelated", () => {
  const f = fixture(), foreign = join(f.pendingDir, "unrelated-user-file");
  writeExclusive(f.temp, f.marker); writeExclusive(foreign, "untouched");
  expect(() => importH1ApiGeneration({ ...f.input, apply: true })).toThrow();
  expect(readFileSync(f.temp, "utf8")).toBe(f.marker); expect(readFileSync(foreign, "utf8")).toBe("untouched");
  expect(fetchNames(f)).toEqual([]); expectDenied(f);
});

test("pending history count is bounded before replay writes or deletes anything", () => {
  const f = fixture();
  for (let index = 0; index <= 4096; index++) writeExclusive(join(f.pendingDir, f.name + ".tmp_" + index.toString(16).padStart(32, "0")), f.marker);
  expect(() => importH1ApiGeneration({ ...f.input, apply: true })).toThrow();
  expect(readdirSync(f.pendingDir)).toHaveLength(4097); expect(fetchNames(f)).toEqual([]);
  expect(readFileSync(join(f.pendingDir, f.name + ".tmp_" + "0".repeat(32)), "utf8")).toBe(f.marker); expectDenied(f);
});

for (const kind of ["unrelated-name", "malformed-temp-name", "other-record", "other-sequence", "other-record-body", "wrong-namespace-body", "malformed-json", "partial-temp", "empty-temp", "oversized-temp", "malformed-canonical", "partial-canonical", "empty-canonical"] as const) {
  test(`pending replay retains and denies ${kind} rather than reporting successful recovery`, () => {
    const f = fixture(), other = "f".repeat(64);
    let path = f.temp, bytes = f.marker;
    if (kind === "unrelated-name") path = join(f.pendingDir, "unrelated-user-file");
    if (kind === "malformed-temp-name") path = join(f.pendingDir, f.name + ".tmp_not-an-atomic-id");
    if (kind === "other-record") { path = join(f.pendingDir, f.name.replace(f.record.recordId, other) + ".tmp_" + TEMP_ID); bytes = canonical({ recordId: other }); }
    if (kind === "other-sequence") path = join(f.pendingDir, "0000000000000001." + f.record.recordId + ".json.tmp_" + TEMP_ID);
    if (kind === "other-record-body") bytes = canonical({ recordId: other });
    if (kind === "wrong-namespace-body") bytes = canonical({ recordId: f.record.recordId, sourceNamespace: "git-mirror" });
    if (kind === "malformed-json") bytes = "not-json";
    if (kind === "partial-temp") bytes = f.marker.slice(0, -1);
    if (kind === "empty-temp") bytes = "";
    if (kind === "oversized-temp") bytes = "x".repeat(1025);
    if (kind === "malformed-canonical") { path = join(f.pendingDir, f.name); bytes = "{}"; }
    if (kind === "partial-canonical") { path = join(f.pendingDir, f.name); bytes = f.marker.slice(0, -1); }
    if (kind === "empty-canonical") { path = join(f.pendingDir, f.name); bytes = ""; }
    writeExclusive(path, bytes); expectDenied(f);
    expect(() => importH1ApiGeneration({ ...f.input, apply: true })).toThrow();
    expect(readFileSync(path, "utf8")).toBe(bytes); expect(fetchNames(f)).toEqual([]); expectDenied(f);
  });
}

for (const kind of ["symlink", "hardlink", "directory"] as const) {
  test(`pending replay refuses a ${kind} without following or deleting the path`, () => {
    const f = fixture(), original = join(f.root, "owned-marker.json"); writeExclusive(original, f.marker);
    if (kind === "symlink") symlinkSync(original, f.temp);
    else if (kind === "hardlink") linkSync(original, f.temp);
    else { directory(f.temp); writeExclusive(join(f.temp, "owned-child"), "untouched"); }
    expect(() => importH1ApiGeneration({ ...f.input, apply: true })).toThrow();
    expect(readFileSync(original, "utf8")).toBe(f.marker); expect(fetchNames(f)).toEqual([]);
    if (kind === "symlink") { expect(lstatSync(f.temp).isSymbolicLink()).toBe(true); expect(readlinkSync(f.temp)).toBe(original); }
    else if (kind === "hardlink") expect(lstatSync(f.temp).nlink).toBe(2);
    else expect(readFileSync(join(f.temp, "owned-child"), "utf8")).toBe("untouched");
    expectDenied(f);
  });
}

test("pending directory itself cannot be a non-directory or a symlink to another owned directory", () => {
  for (const kind of ["file", "symlink"] as const) {
    const f = fixture(); rmdirSync(f.pendingDir);
    const original = directory(join(f.root, "owned-pending")); writeExclusive(join(original, basename(f.temp)), f.marker);
    if (kind === "file") writeExclusive(f.pendingDir, "untouched"); else symlinkSync(original, f.pendingDir);
    expect(() => importH1ApiGeneration({ ...f.input, apply: true })).toThrow(); expect(fetchNames(f)).toEqual([]);
    expect(readFileSync(join(original, basename(f.temp)), "utf8")).toBe(f.marker);
    if (kind === "file") expect(readFileSync(f.pendingDir, "utf8")).toBe("untouched"); else expect(readlinkSync(f.pendingDir)).toBe(original);
    expectDenied(f);
  }
});

for (const member of ["raw", "normalized", "manifest", "receipt", "record"] as const) {
  test(`pending recovery preserves denial and tampered committed ${member} bytes`, () => {
    const f = fixture(); importH1ApiGeneration({ ...f.input, apply: true });
    const record = f.store.latest("123")!, paths = { raw: record.paths.raw!, normalized: record.paths.normalized, record: record.paths.record,
      manifest: join(f.cacheDir, "api-provenance", "manifests", record.api!.manifestSha256 + ".json"), receipt: join(f.cacheDir, "api-provenance", "receipts", record.api!.receiptSha256 + ".json") };
    const changed = Buffer.concat([readFileSync(inside(paths[member])), Buffer.from("tampered")]);
    writeFileSync(inside(paths[member]), changed); writeExclusive(f.temp, f.marker);
    expect(() => importH1ApiGeneration({ ...f.input, apply: true })).toThrow();
    expect(readFileSync(inside(paths[member]))).toEqual(changed); expect(readFileSync(f.temp, "utf8")).toBe(f.marker);
    expect(fetchNames(f)).toEqual([f.name]); expectDenied(f);
  });
}

test("recovery rechecks a previously cached manifest before clearing a matching pending temp", () => {
  const f = fixture(); importH1ApiGeneration({ ...f.input, apply: true });
  const record = f.store.latest("123")!, input = { reportId: "123", normalized: JSON.parse(readFileSync(inside(record.paths.normalized), "utf8")),
    raw: f.raw, apiProof: { manifest: f.manifestText, receipt: f.receiptText } };
  expect(f.store.recordApiFetch(input).reused).toBe(true);
  const manifestPath = join(f.cacheDir, "api-provenance", "manifests", record.api!.manifestSha256 + ".json"), changed = f.manifestText + "tampered";
  writeFileSync(manifestPath, changed); writeExclusive(f.temp, f.marker);
  expect(() => f.store.recordApiFetch(input)).toThrow();
  expect(readFileSync(manifestPath, "utf8")).toBe(changed); expect(readFileSync(f.temp, "utf8")).toBe(f.marker);
  expect(fetchNames(f)).toEqual([f.name]); expectDenied(f);
});

test("matching provenance alone cannot recover a self-consistent but non-pinned committed record identity", () => {
  const f = fixture(); importH1ApiGeneration({ ...f.input, apply: true });
  const original = f.store.latest("123")!, { recordId: originalId, paths: originalPaths, ...originalContent } = original;
  const content = { ...originalContent, statusCode: 201 }, recordId = sha256(canonical(content)), name = f.name.replace(originalId, recordId);
  const record = { ...content, recordId, paths: { ...originalPaths, record: originalPaths.record.replace(originalId, recordId) } }, changed = canonical(record);
  rmSync(inside(original.paths.record)); writeExclusive(record.paths.record, changed);
  const temp = join(f.pendingDir, name + ".tmp_" + TEMP_ID), marker = canonical({ recordId }); writeExclusive(temp, marker);
  expect(() => importH1ApiGeneration({ ...f.input, apply: true })).toThrow();
  expect(readFileSync(inside(record.paths.record), "utf8")).toBe(changed); expect(readFileSync(temp, "utf8")).toBe(marker);
  expect(fetchNames(f)).toEqual([name]); expectDenied(f);
});

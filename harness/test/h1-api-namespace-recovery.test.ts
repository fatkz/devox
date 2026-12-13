import { afterEach, expect, spyOn, test } from "bun:test";
import { existsSync, lstatSync, readFileSync, readdirSync, readlinkSync, rmSync, symlinkSync } from "node:fs";
import * as fs from "node:fs";
import { join } from "node:path";
import { importH1ApiGeneration, type H1ApiImportInput } from "../src/h1-api-import";
import { H1_API_NAMESPACE, normalizeH1Report, type H1ApiManifest, type H1ApiReceipt } from "../src/h1-format";
import { H1Store } from "../src/h1-store";
import { directory, newId, sha256, writeExclusive } from "../src/paths";
import { canonical } from "../src/skill-review";

// All source bytes and interrupted artifacts are synthetic and project-local.
const roots = new Set<string>();
afterEach(() => { for (const root of roots) rmSync(root, { recursive: true, force: true }); roots.clear(); });
const NAMESPACE_FILE = ".api-source-namespace.json";
const NAMESPACE_TEXT = canonical({ schemaVersion: 1, kind: "hackerone-api-cache-namespace", sourceNamespace: H1_API_NAMESPACE });
const DESCRIPTION = "## Reproduction\nSynthetic initialization recovery.\n## Impact\nOwned fixture only.\n";
const CHECKED = "2026-10-26T00:00:00.000Z";
interface Fixture { root: string; generationDir: string; cacheDir: string; raw: string; manifest: H1ApiManifest; input: H1ApiImportInput }
function fixture(ids = ["123"]): Fixture {
  const root = directory(`.state/harness/tests/${newId("h1_namespace_recovery")}`); roots.add(root);
  const generation = "synthetic-namespace-recovery", generationDir = directory(join(root, generation)), cacheDir = join(root, "private-cache");
  const intentText = JSON.stringify({ schemaVersion: 1, kind: "hackerone-official-api-acquisition-intent", generation,
    config: { mode: "hacker-reports", listPath: null, fixedQuery: [], reportIds: ids }, modelCalls: 0, redistributionAllowed: false });
  writeExclusive(join(generationDir, "intent.json"), intentText);
  const rows = ids.map(id => {
    const endpoint = `https://api.hackerone.com/v1/hackers/reports/${id}`, key = sha256(endpoint);
    const raw = JSON.stringify({ data: { type: "report", id, attributes: { title: "Synthetic recovery report", disclosed_at: "2025-01-01T00:00:00.000Z", vulnerability_information: DESCRIPTION } } });
    const receipt: H1ApiReceipt = { schemaVersion: 1, kind: "hackerone-official-api-receipt", endpoint, method: "GET", httpStatus: 200, receivedAt: CHECKED,
      sourceSha256: sha256(raw), bytes: Buffer.byteLength(raw), rawPath: `responses/${key}.json`, jsonPointer: "", contentType: "application/json", rawByteOriginal: true,
      rights: "unknown-private", modelEligible: false, tokenScopeOnly: true, mayContainPrivateRelationships: true };
    const receiptText = JSON.stringify(receipt), receiptPath = `receipts/${key}.json`;
    writeExclusive(join(generationDir, receipt.rawPath), raw); writeExclusive(join(generationDir, receiptPath), receiptText);
    return { raw, entry: { receiptPath, receiptSha256: sha256(receiptText), rawPath: receipt.rawPath, sourceSha256: receipt.sourceSha256, bytes: receipt.bytes, endpoint } };
  });
  const manifest: H1ApiManifest = { schemaVersion: 1, kind: "hackerone-official-api-manifest", sourceNamespace: H1_API_NAMESPACE, generation, createdAt: CHECKED,
    intentSha256: sha256(intentText), receipts: rows.map(row => row.entry), modelCalls: 0, redistributionAllowed: false, semanticStatus: "unreviewed" };
  const manifestText = JSON.stringify(manifest), expectedManifestSha256 = sha256(manifestText), manifestPath = join(generationDir, "manifests", expectedManifestSha256 + ".json");
  writeExclusive(manifestPath, manifestText);
  return { root, generationDir, cacheDir, raw: rows[0].raw, manifest, input: { manifestPath, expectedManifestSha256, cacheDir } };
}
function snapshot(path: string): unknown {
  if (!existsSync(path)) return null;
  const stat = lstatSync(path);
  const metadata = { mode: stat.mode, ino: stat.ino, size: stat.size, mtimeMs: stat.mtimeMs, ctimeMs: stat.ctimeMs };
  if (stat.isSymbolicLink()) return { ...metadata, link: readlinkSync(path) };
  if (stat.isDirectory()) return { ...metadata, children: Object.fromEntries(readdirSync(path).sort().map(name => [name, snapshot(join(path, name))])) };
  return { ...metadata, bytes: readFileSync(path).toString("hex") };
}
function regularFiles(path: string): string[] {
  return readdirSync(path).flatMap(name => { const child = join(path, name), stat = lstatSync(child); return stat.isDirectory() ? regularFiles(child) : stat.isFile() ? [child] : []; });
}

function interruptWrite(input: H1ApiImportInput, member: "intent.json" | "namespace.json", bytes: number | ((content: Buffer) => number)): string {
  const originalOpen = fs.openSync, originalWrite = fs.writeFileSync;
  let watched: number | null = null, target = "";
  const opened = spyOn(fs, "openSync").mockImplementation((path, flags, mode) => {
    const fd = originalOpen(path, flags, mode);
    if (typeof flags === "number" && (flags & fs.constants.O_CREAT) !== 0 && String(path).includes("/.api-source-namespace.init.") && String(path).endsWith("/" + member)) {
      watched = fd; target = String(path);
    }
    return fd;
  });
  const written = spyOn(fs, "writeFileSync").mockImplementation((path, data, options) => {
    if (path === watched) {
      const content = typeof data === "string" ? Buffer.from(data) : Buffer.from(data.buffer, data.byteOffset, data.byteLength);
      originalWrite(path, content.subarray(0, typeof bytes === "number" ? bytes : bytes(content)), options);
      throw new Error("SYNTHETIC_INITIALIZATION_INTERRUPTION");
    }
    return originalWrite(path, data, options);
  });
  try { expect(() => importH1ApiGeneration({ ...input, apply: true })).toThrow("SYNTHETIC_INITIALIZATION_INTERRUPTION"); }
  finally { written.mockRestore(); opened.mockRestore(); }
  expect(target).not.toBe(""); return target;
}
function recover(f: Fixture, input = f.input, ids = ["123"]): void {
  const interrupted = snapshot(f.root);
  for (let attempt = 0; attempt < 2; attempt++) {
    expect(importH1ApiGeneration(input)).toMatchObject({ dryRun: true, imported: 0, reused: 0, selectedReports: ids.length });
    expect(snapshot(f.root)).toEqual(interrupted);
  }
  const applied = importH1ApiGeneration({ ...input, apply: true });
  expect(applied.imported).toBe(ids.length); expect(applied.reused).toBe(0);
  const store = new H1Store({ directory: f.cacheDir, bodyAccess: "private-reference" });
  for (const id of ids) {
    expect(store.latest(id)?.transport).toBe("official-api");
    expect(store.read({ reportId: id, section: "description_0", maxBytes: 4096 })).toMatchObject({ status: "available", text: DESCRIPTION });
    expect(new H1Store({ directory: f.cacheDir }).read({ reportId: id, section: "description_0" }).status).toBe("unavailable");
    expect(readdirSync(join(f.cacheDir, "reports", id, "fetches"))).toHaveLength(1);
  }
  const committed = snapshot(f.root), fingerprint = store.fingerprint();
  for (const apply of [false, true, true]) {
    const result = importH1ApiGeneration({ ...input, apply });
    expect(result.imported).toBe(0); expect(result.reused).toBe(apply ? ids.length : 0);
    expect(snapshot(f.root)).toEqual(committed); expect(store.fingerprint()).toBe(fingerprint);
  }
}

for (const partial of ["", NAMESPACE_TEXT.slice(0, 31)]) {
  test(`explicit apply recovers ${partial.length ? "partial" : "empty"} initial namespace without changing dry runs`, () => {
    const f = fixture(), marker = join(directory(f.cacheDir), NAMESPACE_FILE); writeExclusive(marker, partial);
    const before = snapshot(f.root);
    for (let attempt = 0; attempt < 2; attempt++) {
      const dry = importH1ApiGeneration(f.input);
      expect(dry.dryRun).toBe(true); expect(dry.imported).toBe(0); expect(dry.selectedReports).toBe(1); expect(snapshot(f.root)).toEqual(before);
    }
    const applied = importH1ApiGeneration({ ...f.input, apply: true });
    expect(applied.imported).toBe(1); expect(applied.reused).toBe(0); expect(applied.publicBodyRecords).toBe(1);
    expect(readFileSync(marker, "utf8")).toBe(NAMESPACE_TEXT);
    expect(regularFiles(f.cacheDir).some(path => path !== marker && readFileSync(path, "utf8") === partial)).toBe(true);
    const store = new H1Store({ directory: f.cacheDir, bodyAccess: "private-reference" }), record = store.latest("123")!;
    expect(store.read({ reportId: "123", section: "description_0", maxBytes: 4096 })).toMatchObject({ status: "available", text: DESCRIPTION });
    expect(new H1Store({ directory: f.cacheDir }).read({ reportId: "123", section: "description_0" }).status).toBe("unavailable");
    const fingerprint = store.fingerprint(), committed = snapshot(f.cacheDir);
    for (let attempt = 0; attempt < 2; attempt++) {
      const reused = importH1ApiGeneration({ ...f.input, apply: true });
      expect(reused.imported).toBe(0); expect(reused.reused).toBe(1); expect(reused.records[0].recordId).toBe(record.recordId);
      expect(store.fingerprint()).toBe(fingerprint); expect(snapshot(f.cacheDir)).toEqual(committed);
    }
    expect(readdirSync(join(f.cacheDir, "reports", "123", "fetches"))).toHaveLength(1);
    expect(readFileSync(join(f.generationDir, f.manifest.receipts[0].rawPath), "utf8")).toBe(f.raw);
  });
}

test("namespace initialization refuses foreign bytes and mixed cache artifacts without changing them", () => {
  const cases: ((f: Fixture) => void)[] = [
    f => writeExclusive(join(directory(f.cacheDir), NAMESPACE_FILE), "FOREIGN-NAMESPACE-BYTES"),
    f => writeExclusive(join(directory(f.cacheDir), NAMESPACE_FILE), NAMESPACE_TEXT.slice(0, 31) + "foreign"),
    f => writeExclusive(join(directory(f.cacheDir), NAMESPACE_FILE), canonical({ schemaVersion: 1, kind: "hackerone-api-cache-namespace", sourceNamespace: "legacy" })),
    f => writeExclusive(join(directory(f.cacheDir), "unknown-entry"), "untouched"),
    f => { writeExclusive(join(directory(f.cacheDir), NAMESPACE_FILE), ""); writeExclusive(join(f.cacheDir, "unknown-entry"), "untouched"); },
    f => { writeExclusive(join(directory(f.cacheDir), NAMESPACE_FILE), ""); writeExclusive(join(f.cacheDir, "reports", "123", "legacy.json"), "legacy-untouched"); },
    f => { const target = join(f.root, "namespace-target"); writeExclusive(target, ""); symlinkSync(target, join(directory(f.cacheDir), NAMESPACE_FILE)); },
    f => { writeExclusive(join(directory(f.cacheDir), NAMESPACE_FILE), ""); const target = directory(join(f.root, "reports-target")); symlinkSync(target, join(f.cacheDir, "reports")); },
    f => { writeExclusive(join(directory(f.cacheDir), NAMESPACE_FILE), NAMESPACE_TEXT); writeExclusive(join(f.cacheDir, "unknown-entry"), "untouched"); },
    f => { writeExclusive(join(directory(f.cacheDir), NAMESPACE_FILE), NAMESPACE_TEXT); directory(join(f.cacheDir, ".api-source-namespace.init.malformed")); },
    f => {
      const raw = JSON.stringify({ report: { id: "123", public: true, vulnerability_information: "Synthetic legacy source" } });
      const normalized = normalizeH1Report("123", { body: raw, fetch: { url: "https://hackerone.com/reports/123.json", checkedAt: CHECKED, statusCode: null, transport: "operator-file" } });
      new H1Store({ directory: f.cacheDir }).recordFetch({ reportId: "123", normalized, raw });
      writeExclusive(join(f.cacheDir, NAMESPACE_FILE), "");
    },
  ];
  for (const prepare of cases) {
    const f = fixture(); prepare(f); const before = snapshot(f.root);
    for (const apply of [false, false, true, true]) {
      expect(() => importH1ApiGeneration({ ...f.input, apply })).toThrow(); expect(snapshot(f.root)).toEqual(before);
    }
  }
});

for (const member of ["intent.json", "namespace.json"] as const) {
  for (const bytes of [0, 37]) {
    test(`real ${member} write interrupted after ${bytes} bytes recovers without losing the interrupted bytes`, () => {
      const f = fixture(), interruptedPath = interruptWrite(f.input, member, bytes), partial = readFileSync(interruptedPath);
      expect(partial.length).toBe(bytes); expect(existsSync(join(f.cacheDir, NAMESPACE_FILE))).toBe(false);
      recover(f);
      expect(regularFiles(f.cacheDir).some(path => path.endsWith(".partial") && readFileSync(path).equals(partial))).toBe(true);
    });
  }
}

test("a journal interrupted inside a UTF8 cache-path character is preserved and recovered as bytes", () => {
  const f = fixture(); f.cacheDir = join(f.root, "private-cache-漢字"); f.input = { ...f.input, cacheDir: f.cacheDir };
  const interrupted = interruptWrite(f.input, "intent.json", content => {
    const offset = content.indexOf(Buffer.from("漢")); expect(offset).toBeGreaterThan(0); return offset + 1;
  });
  const partial = readFileSync(interrupted);
  expect(() => new TextDecoder("utf-8", { fatal: true }).decode(partial)).toThrow();
  recover(f);
  expect(regularFiles(f.cacheDir).some(path => path.endsWith(".partial") && readFileSync(path).equals(partial))).toBe(true);
});

for (const point of ["directory-created", "before-publish", "after-publish", "after-unlink", "after-legacy-archive"] as const) {
  test(`namespace replay survives ${point} interruption at the actual filesystem boundary`, () => {
    const f = fixture(), marker = join(f.cacheDir, NAMESPACE_FILE), originalMkdir = fs.mkdirSync, originalLink = fs.linkSync,
      originalUnlink = fs.unlinkSync, originalRename = fs.renameSync;
    if (point === "after-legacy-archive") writeExclusive(join(directory(f.cacheDir), NAMESPACE_FILE), NAMESPACE_TEXT.slice(0, 31));
    let interrupted = false;
    const stop = () => { interrupted = true; throw new Error("SYNTHETIC_INITIALIZATION_INTERRUPTION"); };
    const mkdir = spyOn(fs, "mkdirSync").mockImplementation((path, options) => {
      const result = originalMkdir(path, options);
      if (point === "directory-created" && String(path).startsWith(join(f.cacheDir, ".api-source-namespace.init."))) stop();
      return result;
    });
    const link = spyOn(fs, "linkSync").mockImplementation((source, destination) => {
      if (destination === marker && point === "before-publish") stop();
      originalLink(source, destination);
      if (destination === marker && point === "after-publish") stop();
    });
    const unlink = spyOn(fs, "unlinkSync").mockImplementation(path => {
      originalUnlink(path);
      if (point === "after-unlink" && String(path).endsWith("/namespace.json")) stop();
    });
    const rename = spyOn(fs, "renameSync").mockImplementation((source, destination) => {
      originalRename(source, destination);
      if (point === "after-legacy-archive" && source === marker) stop();
    });
    try { expect(() => importH1ApiGeneration({ ...f.input, apply: true })).toThrow("SYNTHETIC_INITIALIZATION_INTERRUPTION"); }
    finally { rename.mockRestore(); unlink.mockRestore(); link.mockRestore(); mkdir.mockRestore(); }
    expect(interrupted).toBe(true);
    if (point === "after-publish") expect(lstatSync(marker).nlink).toBe(2);
    expect(existsSync(join(f.cacheDir, "reports"))).toBe(false);
    recover(f);
    expect(lstatSync(marker).nlink).toBe(1);
    if (point === "after-legacy-archive") expect(regularFiles(f.cacheDir).some(path => path.endsWith("/previous.json") && readFileSync(path, "utf8") === NAMESPACE_TEXT.slice(0, 31))).toBe(true);
  });
}

for (const member of ["intent.json", "namespace.json"] as const) {
  test(`recovery also resumes an interruption while archiving partial ${member}`, () => {
    const f = fixture(), partialPath = interruptWrite(f.input, member, 37), partial = readFileSync(partialPath), originalRename = fs.renameSync;
    let archived = "";
    const rename = spyOn(fs, "renameSync").mockImplementation((source, destination) => {
      originalRename(source, destination);
      if (source === partialPath) { archived = String(destination); throw new Error("SYNTHETIC_AUDIT_INTERRUPTION"); }
    });
    try { expect(() => importH1ApiGeneration({ ...f.input, apply: true })).toThrow("SYNTHETIC_AUDIT_INTERRUPTION"); }
    finally { rename.mockRestore(); }
    expect(archived).not.toBe(""); expect(readFileSync(archived)).toEqual(partial); expect(existsSync(partialPath)).toBe(false);
    recover(f); expect(readFileSync(archived)).toEqual(partial);
  });
}

test("incomplete initialization binds exact manifest, report selection and cache path before any repair", () => {
  const f = fixture(["123", "456"]), input = { ...f.input, reportIds: ["123"] };
  interruptWrite(input, "namespace.json", 37);
  const alternateText = JSON.stringify(f.manifest, null, 2), alternateSha256 = sha256(alternateText), alternatePath = join(f.generationDir, "manifests", alternateSha256 + ".json");
  writeExclusive(alternatePath, alternateText);
  const copiedCache = join(f.root, "copied-cache"); fs.cpSync(f.cacheDir, copiedCache, { recursive: true, dereference: false });
  const before = snapshot(f.root);
  for (const other of [
    { ...input, manifestPath: alternatePath, expectedManifestSha256: alternateSha256 },
    f.input,
    { ...input, cacheDir: copiedCache },
  ]) {
    for (const apply of [false, true]) {
      expect(() => importH1ApiGeneration({ ...other, apply })).toThrow(); expect(snapshot(f.root)).toEqual(before);
    }
  }
  recover(f, input);
  const expanded = importH1ApiGeneration({ ...f.input, apply: true });
  expect(expanded.imported).toBe(1); expect(expanded.reused).toBe(1);
  expect(new H1Store({ directory: f.cacheDir, bodyAccess: "private-reference" }).read({ reportId: "456", section: "description_0", maxBytes: 4096 }).status).toBe("available");
});

test("unrelated or modified initialization members never authorize a repair or mutation", () => {
  const mutations: ((f: Fixture, stage: string) => void)[] = [
    (_f, stage) => fs.writeFileSync(stage, NAMESPACE_TEXT.slice(0, 20) + "FOREIGN"),
    (_f, stage) => fs.writeFileSync(join(stage, "..", "intent.json"), "{}"),
    (_f, stage) => writeExclusive(join(stage, "..", "unknown.json"), "untouched"),
    (_f, stage) => writeExclusive(join(stage, "..", `namespace.${sha256("FOREIGN")}.partial`), "FOREIGN"),
    (_f, stage) => writeExclusive(join(stage, "..", "previous.json"), NAMESPACE_TEXT.slice(0, 31)),
    (_f, stage) => { fs.unlinkSync(join(stage, "..", "intent.json")); },
    (f, _stage) => { directory(join(f.cacheDir, ".api-source-namespace.init." + "a".repeat(64))); },
    (_f, stage) => { rmSync(stage); directory(stage); },
    (f, stage) => { const target = join(f.root, "stage-target"); writeExclusive(target, ""); rmSync(stage); symlinkSync(target, stage); },
    (f, _stage) => writeExclusive(join(f.cacheDir, "reports", "123", "uncommitted-user-data"), "untouched"),
    (f, _stage) => { const target = directory(join(f.root, "unknown-target")); symlinkSync(target, join(f.cacheDir, "api-provenance")); },
    (f, _stage) => writeExclusive(join(f.cacheDir, NAMESPACE_FILE), NAMESPACE_TEXT.slice(0, 31)),
  ];
  for (const mutate of mutations) {
    const f = fixture(), stage = interruptWrite(f.input, "namespace.json", 37); mutate(f, stage);
    const before = snapshot(f.root);
    for (const apply of [false, false, true, true]) {
      expect(() => importH1ApiGeneration({ ...f.input, apply })).toThrow(); expect(snapshot(f.root)).toEqual(before);
    }
  }
});

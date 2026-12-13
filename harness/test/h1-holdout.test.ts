import { afterEach, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseH1Config } from "../src/h1-config";
import { normalizeH1Report } from "../src/h1-format";
import { guardH1ReferenceHoldout } from "../src/h1-holdout";
import { H1MarkdownStore, importH1MarkdownBatch } from "../src/h1-markdown";
import { h1ReferenceFingerprint } from "../src/h1-runtime";
import { H1Store } from "../src/h1-store";
import { directory, inside, newId, sha256, writeExclusive } from "../src/paths";

// Pure, project-local public-data fixtures; no network/model/shared DB writes.
const roots = new Set<string>();
afterEach(() => { for (const path of roots) rmSync(path, { recursive: true, force: true }); roots.clear(); });
function fixture(bodyAccess: "metadata-only" | "private-reference" = "private-reference", reportIds: string[] | "all-local" = "all-local") {
  const root = directory(`.state/harness/tests/${newId("h1_holdout")}`); roots.add(root);
  const config = parseH1Config({ directory: join(root, "cache"), bodyAccess, reportIds });
  const archive = new H1Store({ directory: config.directory }), manifestPath = join(root, "holdout.json");
  const manifest = '{"evaluation_only":"HOLDOUT_LABEL_SENTINEL"}'; writeExclusive(manifestPath, manifest);
  let sequence = 0;
  const save = (id: string, text = "Ordinary public report", status = 200, publicFlag = true) => {
    const body = JSON.stringify({ report: { id, public: publicFlag, title: "Authorization example", vulnerability_information: text } });
    return archive.recordFetch({ reportId: id, raw: body, normalized: normalizeH1Report(id, { body, fetch: {
      url: `https://hackerone.com/reports/${id}.json`, checkedAt: `2026-10-26T12:00:${String(++sequence).padStart(2, "0")}.000Z`, statusCode: status, transport: "synthetic-test",
    } }) });
  };
  const check = (digests = [sha256(manifest), sha256("normalized manifest"), sha256("canonical manifest")], path = manifestPath, expectedFingerprint = h1ReferenceFingerprint(config)) =>
    guardH1ReferenceHoldout({ config, expectedFingerprint, manifestPath: path, digests });
  const markdown = (id: string, body: string) => {
    const gitBlobSha1 = createHash("sha1").update(`blob ${Buffer.byteLength(body)}\0`).update(body).digest("hex"), path = `reports/${id}.md`;
    const batchPath = join(root, newId("batch") + ".jsonl"), sourceManifestPath = join(root, newId("mirror") + ".json");
    writeExclusive(batchPath, JSON.stringify({ index: 0, path, gitBlobSha1, expectedBytes: Buffer.byteLength(body), body }));
    writeExclusive(sourceManifestPath, JSON.stringify({ schemaVersion: 1, repository: "ajaysenr/HackerOne-Disclosed-Reports", commit: "a".repeat(40), treeSha: "b".repeat(40), truncated: false,
      files: [{ path, type: "blob", mode: "100644", sha: gitBlobSha1, size: Buffer.byteLength(body) }] }));
    const directory = join(config.directory, "markdown-references");
    importH1MarkdownBatch({ batchPath, manifestPath: sourceManifestPath, directory });
    return new H1MarkdownStore({ directory }).latest(id)!;
  };
  return { root, config, archive, manifest, manifestPath, save, check, markdown };
}

test("exact nested source section, normalized section and full JSON response matches violate holdout", () => {
  const f = fixture(), text = f.manifest + "\r\n", record = f.save("111", text);
  expect(record.sections[0].sourcePointer).toBe("/report/vulnerability_information");
  for (const digest of [sha256(text), sha256(text.replace(/\r\n/g, "\n")), record.responseSha256]) {
    expect(() => f.check([digest, sha256("unused one"), sha256("unused two")])).toThrow("holdout violated");
  }
});

test("exact converted source hashes violate holdout only without a primary JSON record", () => {
  const f = fixture(); f.markdown("111", f.manifest);
  expect(() => f.check()).toThrow("holdout violated");
  f.save("111", "Unrelated primary JSON");
  const result = f.check(); expect(result.referencesChecked).toBe(1); expect(result.exactMatches).toBe(0);
});

test("exact manifest in a converted Markdown summary or details field violates holdout", () => {
  for (const heading of ["Program Summary", "Vulnerability Details"]) {
    const f = fixture(); f.markdown("111", `# Public converted report\r\n## ${heading}\r\n\r\n${f.manifest}\r\n\r\n`);
    expect(() => f.check()).toThrow("holdout violated");
  }
});

test("converted exact source field comparison includes CRLF normalization without matching mere label markers", () => {
  const f = fixture(), field = '{\r\n  "evaluation_only": "HOLDOUT_LABEL_SENTINEL"\r\n}\r\n';
  f.markdown("111", `# Converted report\r\n## Program Summary\r\n${field}\r\n`);
  expect(() => f.check([sha256(field.replace(/\r\n/g, "\n").trim()), sha256("x"), sha256("y")])).toThrow("holdout violated");
  const unrelated = fixture(); unrelated.markdown("111", "# Converted report\n## Program Summary\nHOLDOUT_LABEL_SENTINEL is a literal marker in this unrelated prose.\n");
  expect(unrelated.check().exactMatches).toBe(0);
  expect(JSON.stringify(unrelated.check())).not.toContain("HOLDOUT_LABEL_SENTINEL");
});

test("converted source corruption is rejected before trusting matching range metadata", () => {
  const f = fixture(), record = f.markdown("111", `# Converted report\n## Program Summary\n${f.manifest}\n`);
  writeFileSync(inside(record.paths.raw), "X".repeat(record.sourceBytes));
  expect(() => f.check()).toThrow("source integrity");
});

test("latest private and blocked JSON do not admit older public bodies or converted fallback", () => {
  const f = fixture(); f.save("111", f.manifest); f.save("111", "Private", 200, false); f.markdown("111", f.manifest);
  f.save("222", f.manifest); f.save("222", "Forbidden", 403);
  const result = f.check(); expect(result.referencesChecked).toBe(0); expect(result.exactMatches).toBe(0);
});

test("metadata-only explicitly skips body admission even when cached sources match", () => {
  const f = fixture("metadata-only"); f.save("111", f.manifest); f.markdown("222", f.manifest);
  const result = f.check(); expect(result.referencesChecked).toBe(0); expect(result.exactMatches).toBe(0);
  expect(result.scope).toBe("metadata-only-no-body-admission"); expect(JSON.stringify(result)).not.toContain("HOLDOUT_LABEL_SENTINEL");
});

test("explicit report selection excludes unrelated cached holdout content", () => {
  const f = fixture("private-reference", ["111"]); f.save("111"); f.save("222", f.manifest); f.markdown("333", f.manifest);
  expect(f.check().referencesChecked).toBe(1);
  expect(() => guardH1ReferenceHoldout({ config: { ...f.config, reportIds: "all-local" }, expectedFingerprint: h1ReferenceFingerprint({ ...f.config, reportIds: "all-local" }),
    manifestPath: f.manifestPath, digests: [sha256(f.manifest), sha256("x"), sha256("y")] })).toThrow("holdout violated");
});

test("manifest inside archive, malformed digest controls and stale fingerprint fail closed", () => {
  const f = fixture(); f.save("111");
  expect(() => f.check(undefined, join(f.config.directory, "labels.json"))).toThrow("outside");
  expect(() => f.check(undefined, f.manifestPath, "0".repeat(64))).toThrow("archive changed");
  expect(() => f.check([sha256("only one")])).toThrow("three exact");
  expect(() => f.check([sha256("a"), sha256("b"), "bad"])).toThrow("three exact");
});

test("archive append during enumeration is rejected by the final fingerprint check", () => {
  const f = fixture(); f.save("111"); const fingerprint = h1ReferenceFingerprint(f.config), original = H1Store.prototype.list;
  let calls = 0;
  H1Store.prototype.list = function () {
    const result = original.call(this);
    if (this.directory === f.config.directory && ++calls === 2) f.save("222");
    return result;
  };
  try { expect(() => f.check(undefined, f.manifestPath, fingerprint)).toThrow("archive changed"); expect(calls).toBeGreaterThanOrEqual(3); }
  finally { H1Store.prototype.list = original; }
});

test("converted subsection source version drift is rejected after enumeration", () => {
  const f = fixture(); f.markdown("111", "# Converted report\n## Program Summary\nUnrelated summary.\n");
  const fingerprint = h1ReferenceFingerprint(f.config), original = H1MarkdownStore.prototype.list;
  let calls = 0;
  H1MarkdownStore.prototype.list = function () {
    const result = original.call(this);
    if (this.directory === join(f.config.directory, "markdown-references") && ++calls === 2) f.markdown("111", "# Converted report\n## Program Summary\nNew source version.\n");
    return result;
  };
  try { expect(() => f.check(undefined, f.manifestPath, fingerprint)).toThrow("archive changed"); expect(calls).toBeGreaterThanOrEqual(3); }
  finally { H1MarkdownStore.prototype.list = original; }
});

import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { importH1MirrorBatch, type H1MirrorImportInput } from "../src/h1-mirror-import";
import { H1Store } from "../src/h1-store";
import { normalizeH1Report } from "../src/h1-format";
import { directory, inside, newId, readProject, sha256, writeExclusive, writeJson } from "../src/paths";

// Synthetic report bytes, Git hashes and store observations only; no network/LLM.
const repository = "zzzteph/bugbounty-monitor", commit = "a".repeat(40), treeSha = "b".repeat(40);
function blob(id: string, payload: Record<string, unknown> = {}): { path: string; gitBlobSha1: string; body: string } {
  const body = JSON.stringify({ id, public: true, title: "Synthetic report title", vulnerability_information: "## Steps to reproduce\r\nOwned fixture only.\r\n## Impact\r\nSynthetic reference.", ...payload });
  return { path: `reports/authn/authentication_bypass/2025/${id}.json`, gitBlobSha1: createHash("sha1").update(`blob ${Buffer.byteLength(body)}\0`).update(body).digest("hex"), body };
}
function fixture(entries: (ReturnType<typeof blob> & { index?: number; expectedBytes?: number })[] = [blob("123")]) {
  const root = directory(`.state/harness/tests/${newId("h1mirror")}`), cacheDir = join(root, "cache"), batchPath = join(root, "batch.jsonl");
  writeExclusive(batchPath, entries.map(entry => JSON.stringify(entry)).join("\n") + "\n");
  const input: H1MirrorImportInput = { batchPath, cacheDir, repository, commit, treeSha };
  return { root, input, cacheDir, batchPath, store: () => new H1Store({ directory: cacheDir, bodyAccess: "private-reference" }) };
}
function allText(path: string): string {
  return readdirSync(inside(path), { withFileTypes: true }).map(entry => entry.isDirectory() ? allText(join(path, entry.name)) : readFileSync(inside(join(path, entry.name))).toString("utf8")).join("\n");
}

test("imports exact original bytes as historical operator-file references with pinned provenance", () => {
  const entry = blob("123"), f = fixture([entry]), result = importH1MirrorBatch(f.input), record = f.store().latest("123")!;
  expect(result.entries).toBe(1); expect(result.imported).toBe(1); expect(result.reused).toBe(0); expect(result.skipped).toBe(0); expect(result.rawBytes).toBe(Buffer.byteLength(entry.body));
  expect(result.bodyAccess).toBe("metadata-only"); expect(record.transport).toBe("operator-file"); expect(record.statusCode).toBeNull(); expect(record.responseSha256).toBe(sha256(entry.body)); expect(record.rawStored).toBe(true);
  expect(readFileSync(inside(record.paths.raw!)).toString("utf8")).toBe(entry.body);
  const normalized = JSON.parse(readProject(record.paths.normalized));
  expect(normalized.access.url).toBe("https://hackerone.com/reports/123.json"); expect(normalized.access.knownPublicId).toBe(false); expect(normalized.access.mirror).toEqual({ repository, commit, treeSha, path: entry.path, gitBlobSha1: entry.gitBlobSha1 });
  expect(normalized.rights.redistributionAllowed).toBe(false); expect(normalized.rights.sharedCorpusEligible).toBe(false); expect(result.limitations.join(" ")).toContain("not a fresh HackerOne HTTP retrieval");
  expect(JSON.parse(readProject(result.artifact)).records[0].sourceUrl).toBe(`https://github.com/${repository}/blob/${commit}/${entry.path}`);
});

test("same source hash and exact provenance reuse immutable records across batch repeats", () => {
  const f = fixture(), first = importH1MirrorBatch(f.input), record = f.store().latest(123)!, second = importH1MirrorBatch(f.input);
  expect(first.imported).toBe(1); expect(second.imported).toBe(0); expect(second.reused).toBe(1); expect(second.rawBytes).toBe(0); expect(second.rawBytesReused).toBe(record.responseBytes); expect(f.store().latest(123)!.recordId).toBe(record.recordId);
  expect(readdirSync(inside(join(f.cacheDir, "reports", "123", "fetches"))).length).toBe(1); expect(first.artifact).not.toBe(second.artifact);
  const changed = importH1MirrorBatch({ ...f.input, commit: "c".repeat(40) }); expect(changed.imported).toBe(1); expect(changed.reused).toBe(0); expect(f.store().latest(123)!.previousRecordSha256).toBe(record.recordId);
});

test("public summaries remain partial and original CRLF PoC bytes remain exact", () => {
  const entry = blob("234", { vulnerability_information: null, summaries: [{ category: "team", content: "## Summary\r\nA public summary, not the original report." }] }), f = fixture([entry]);
  const result = importH1MirrorBatch({ ...f.input, bodyAccess: "private-reference" }), record = f.store().latest("234")!;
  expect(result.availabilityCounts.summary_only).toBe(1); expect(record.availability).toBe("summary_only"); expect(record.sections[0].kind).toBe("team_summary");
  const text = JSON.stringify(f.store().read({ reportId: "234", section: record.sections[0].id, maxBytes: 4096 })); expect(text).toContain("public summary"); expect(text).toContain("\\r\\n");
});

test("unconfirmed/private body text is not copied to normalized/cache/audit outputs", () => {
  const entries = [blob("345", { public: false, title: "PRIVATE_TITLE_SENTINEL", vulnerability_information: "PRIVATE_BODY_SENTINEL" }), blob("346", { public: undefined, disclosed_at: null, title: "UNCONFIRMED_TITLE_SENTINEL", vulnerability_information: "UNCONFIRMED_BODY_SENTINEL" })], f = fixture(entries);
  const result = importH1MirrorBatch(f.input);
  expect(result.imported).toBe(0); expect(result.skipped).toBe(2); expect(result.rawBytes).toBe(0); expect(result.availabilityCounts.private).toBe(1); expect(result.availabilityCounts.metadata_only).toBe(1); expect(f.store().latest(345)).toBeNull(); expect(f.store().latest(346)).toBeNull();
  const persisted = allText(f.cacheDir); expect(persisted).not.toContain("PRIVATE_BODY_SENTINEL"); expect(persisted).not.toContain("PRIVATE_TITLE_SENTINEL"); expect(persisted).not.toContain("UNCONFIRMED_BODY_SENTINEL"); expect(persisted).not.toContain("UNCONFIRMED_TITLE_SENTINEL"); expect(persisted).toContain(sha256(entries[0].body));
});

test("source disclosed timestamp can establish a public body while explicit false overrides it", () => {
  const f = fixture([blob("401", { public: undefined, disclosed_at: "2024-06-01T00:00:00Z" }), blob("402", { public: false, disclosed_at: "2024-06-01T00:00:00Z", vulnerability_information: "DENIED" })]);
  const result = importH1MirrorBatch(f.input); expect(result.imported).toBe(1); expect(result.skipped).toBe(1); expect(f.store().latest(401)!.rawStored).toBe(true); expect(f.store().latest(402)).toBeNull();
});

test("historical mirrors preserve any latest anonymous HTTP authority including denied observations", () => {
  const f = fixture([blob("501"), blob("502")]);
  for (const [id, status] of [["501", 403], ["502", 200]] as const) {
    const body = status === 403 ? "synthetic denied source" : blob(id).body;
    f.store().recordFetch({ reportId: id, raw: body, normalized: normalizeH1Report(id, { body, fetch: { url: `https://hackerone.com/reports/${id}.json`, checkedAt: "2026-10-25T00:00:00Z", statusCode: status, transport: "anonymous-http" } }) });
  }
  const before = f.store().fingerprint([501, 502]), result = importH1MirrorBatch(f.input);
  expect(result.imported).toBe(0); expect(result.skipped).toBe(2); expect(result.records.every(record => record.reason === "primary-latest-authoritative")).toBe(true); expect(f.store().fingerprint([501, 502])).toBe(before); expect(f.store().latest(501)!.availability).toBe("blocked");
});

test("private mirror invalidates prior mirror visibility without copying private bytes and is resumable", () => {
  const f = fixture([blob("601")]); importH1MirrorBatch(f.input); const publicRecord = f.store().latest(601)!;
  const privateBlob = blob("601", { public: false, vulnerability_information: "NEVER_COPY_PRIVATE_NEW_BODY" });
  writeFileSync(inside(f.batchPath), JSON.stringify(privateBlob) + "\n");
  const result = importH1MirrorBatch({ ...f.input, commit: "d".repeat(40) }), privateRecord = f.store().latest(601)!;
  expect(result.imported).toBe(0); expect(result.skipped).toBe(1); expect(result.stateUpdates).toBe(1); expect(privateRecord.availability).toBe("private"); expect(privateRecord.rawStored).toBe(false); expect(privateRecord.metadata.title).toBeNull(); expect(privateRecord.previousRecordSha256).toBe(publicRecord.recordId);
  expect(JSON.stringify(f.store().read({ reportId: 601, section: "description_0", maxBytes: 2048 }))).not.toContain("Owned fixture"); expect(allText(f.cacheDir)).not.toContain("NEVER_COPY_PRIVATE_NEW_BODY");
  const again = importH1MirrorBatch({ ...f.input, commit: "d".repeat(40) }); expect(again.stateUpdates).toBe(0); expect(f.store().latest(601)!.recordId).toBe(privateRecord.recordId);
});

test("a changed git blob or payload ID rejects whole batch before partial source writes", () => {
  for (const bad of [{ ...blob("702"), gitBlobSha1: "0".repeat(40) }, { ...blob("703"), path: "reports/704.json" }]) {
    const f = fixture([blob("701"), bad]); expect(() => importH1MirrorBatch(f.input)).toThrow(); expect(f.store().latest(701)).toBeNull();
  }
});

test("downloader index and pinned tree size metadata are bounded and verified", () => {
  const entry = blob("750"), f = fixture([{ ...entry, index: 0, expectedBytes: Buffer.byteLength(entry.body) }]);
  expect(importH1MirrorBatch(f.input).imported).toBe(1);
  const wrongSize = fixture([{ ...entry, expectedBytes: Buffer.byteLength(entry.body) + 1 }]); expect(() => importH1MirrorBatch(wrongSize.input)).toThrow("pinned tree size");
  const wrongIndex = fixture([{ ...entry, index: -1 }]); expect(() => importH1MirrorBatch(wrongIndex.input)).toThrow();
});

test("strict numeric report paths, duplicate IDs and pinned-repository metadata are required", () => {
  for (const path of ["../reports/801.json", "reports/../../801.json", "reports/README.md", "reports/01.json", "reports/801.json?token=x", "https://hackerone.com/reports/801.json"]) {
    const f = fixture([{ ...blob("801"), path }]); expect(() => importH1MirrorBatch(f.input)).toThrow();
  }
  const duplicate = fixture([blob("802"), { ...blob("802"), path: "reports/other/802.json" }]); expect(() => importH1MirrorBatch(duplicate.input)).toThrow();
  const f = fixture(); expect(() => importH1MirrorBatch({ ...f.input, repository: "other/unknown" })).toThrow(); expect(() => importH1MirrorBatch({ ...f.input, commit: "main" })).toThrow(); expect(() => importH1MirrorBatch({ ...f.input, treeSha: "b".repeat(39) })).toThrow(); expect(() => importH1MirrorBatch({ ...f.input, batchPath: "/etc/passwd" })).toThrow();
});

test("128-entry batch and1MiB exact-source limits are enforced", () => {
  const tooMany = fixture(Array.from({ length: 129 }, (_entry, index) => blob(String(index + 1000)))); expect(() => importH1MirrorBatch(tooMany.input)).toThrow();
  const huge = fixture([blob("900", { vulnerability_information: "a".repeat(1024 * 1024) })]); expect(() => importH1MirrorBatch(huge.input)).toThrow();
  const empty = fixture(); writeFileSync(inside(empty.batchPath), "\n"); expect(() => importH1MirrorBatch(empty.input)).toThrow();
  const malformed = fixture(); writeFileSync(inside(malformed.batchPath), "{broken\n"); expect(() => importH1MirrorBatch(malformed.input)).toThrow();
});

test("array batch form and report wrapper preserve original source pointers", () => {
  const initial = blob("999"), body = JSON.stringify({ report: JSON.parse(initial.body) }), wrapped = { ...initial, body, gitBlobSha1: createHash("sha1").update(`blob ${Buffer.byteLength(body)}\0`).update(body).digest("hex") }, f = fixture();
  writeFileSync(inside(f.batchPath), JSON.stringify([wrapped])); const result = importH1MirrorBatch(f.input);
  expect(result.imported).toBe(1); expect(f.store().latest(999)!.sections[0].sourcePointer).toBe("/report/vulnerability_information");
});

test("idempotent reuse checks sealed normalized and original source bytes", () => {
  const f = fixture(); importH1MirrorBatch(f.input); const record = f.store().latest(123)!;
  writeFileSync(inside(record.paths.raw!), "tampered"); expect(() => importH1MirrorBatch(f.input)).toThrow("source bytes failed integrity");
  const other = fixture(); importH1MirrorBatch(other.input); writeFileSync(inside(other.store().latest(123)!.paths.normalized), "{}"); expect(() => importH1MirrorBatch(other.input)).toThrow("normalized cache failed integrity");
});

const additionalRepository = "ramosslyz/hackerone_reports_downloader";
function additionalFixture(payload: Record<string, unknown> = {}, count = 1) {
  const entries = Array.from({ length: count }, (_, index) => ({ ...blob(String(2000 + index), payload), path: `json_reports/report_${2000 + index}.json`, index }));
  const f = fixture(entries), manifestPath = join(f.root, "tree-manifest.json");
  const manifest = { schemaVersion: 1, repository: additionalRepository, commit, treeSha, truncated: false,
    files: entries.map(entry => ({ path: entry.path, sha: entry.gitBlobSha1, size: Buffer.byteLength(entry.body), type: "blob" })) };
  writeJson(manifestPath, manifest);
  return { ...f, entries, manifest, manifestPath, input: { ...f.input, repository: additionalRepository, manifestPath } };
}

test("additional JSON mirror requires the pinned local manifest before any cache write", () => {
  const f = additionalFixture(), { manifestPath: _path, ...unbound } = f.input;
  expect(() => importH1MirrorBatch(unbound)).toThrow("requires a pinned local manifestPath"); expect(existsSync(inside(f.cacheDir))).toBe(false);
  const result = importH1MirrorBatch(f.input), normalized = JSON.parse(readProject(f.store().latest(2000)!.paths.normalized));
  expect(result.imported).toBe(1); expect(result.manifestMembershipVerified).toBe(true); expect(result.manifestSha256).toBe(sha256(readProject(f.manifestPath)));
  expect(normalized.access.mirror).toEqual({ repository: additionalRepository, commit, treeSha, path: f.entries[0].path,
    gitBlobSha1: f.entries[0].gitBlobSha1, manifestSha256: result.manifestSha256 });
  expect(normalized.access.transport).toBe("operator-file"); expect(normalized.access.statusCode).toBeNull(); expect(normalized.access.knownPublicId).toBe(false);
  expect(normalized.rights.sharedCorpusEligible).toBe(false); expect(normalized.rights.redistributionAllowed).toBe(false);
  expect(importH1MirrorBatch(f.input).reused).toBe(1);
});

test("additional source manifest rejects wrong repository, pins, truncation, membership, blob, size and index", () => {
  const mutations = [
    (m: any) => { m.repository = repository; }, (m: any) => { m.commit = "c".repeat(40); }, (m: any) => { m.treeSha = "c".repeat(40); },
    (m: any) => { m.truncated = true; }, (m: any) => { m.files[1].path = "json_reports/report_9999.json"; },
    (m: any) => { m.files[1].sha = "0".repeat(40); }, (m: any) => { m.files[1].size++; }, (m: any) => { m.files.reverse(); },
    (m: any) => { m.files.push(m.files[0]); }, (m: any) => { m.files[1].type = "tree"; },
  ];
  for (const mutate of mutations) {
    const f = additionalFixture({}, 2); mutate(f.manifest); writeJson(f.manifestPath, f.manifest);
    expect(() => importH1MirrorBatch(f.input)).toThrow(); expect(existsSync(inside(f.cacheDir))).toBe(false);
  }
});

test("additional repository path shape cannot authorize legacy paths, leading zero IDs or other repositories", () => {
  for (const path of ["reports/2000.json", "json_reports/2000.json", "json_reports/report_02000.json", "json_reports/a/report_2000.json", "json_reports/report_2000.json?x=1", "../json_reports/report_2000.json"]) {
    const f = additionalFixture(); writeFileSync(inside(f.batchPath), JSON.stringify({ ...f.entries[0], path }) + "\n");
    expect(() => importH1MirrorBatch(f.input)).toThrow(); expect(existsSync(inside(f.cacheDir))).toBe(false);
  }
  const f = additionalFixture(); expect(() => importH1MirrorBatch({ ...f.input, repository: "unknown/raw-mirror" })).toThrow("approved mirror");
  const legacy = fixture([{ ...blob("2000"), path: "json_reports/report_2000.json" }]); expect(() => importH1MirrorBatch(legacy.input)).toThrow();
});

test("manifest file is project-local regular UTF8 JSON; symlink or malformed input cannot dispatch a partial import", () => {
  const f = additionalFixture(); expect(() => importH1MirrorBatch({ ...f.input, manifestPath: "/etc/passwd" })).toThrow();
  const link = join(f.root, "manifest-link.json"); symlinkSync(f.manifestPath, inside(link)); expect(() => importH1MirrorBatch({ ...f.input, manifestPath: link })).toThrow("Symlinked");
  writeFileSync(inside(f.manifestPath), "{broken"); expect(() => importH1MirrorBatch(f.input)).toThrow("Malformed mirror manifest"); expect(existsSync(inside(f.cacheDir))).toBe(false);
});

test("manifest validation is available without changing legacy unbound record provenance", () => {
  const f = fixture(), entry = blob("123"), manifestPath = join(f.root, "manifest.json");
  writeJson(manifestPath, { schemaVersion: 1, repository, commit, treeSha, truncated: false, files: [{ path: entry.path, sha: entry.gitBlobSha1, size: Buffer.byteLength(entry.body), type: "blob" }] });
  const unbound = importH1MirrorBatch(f.input); expect(unbound.manifestMembershipVerified).toBe(false); expect(unbound.manifestSha256).toBeNull();
  const bound = importH1MirrorBatch({ ...f.input, manifestPath }); expect(bound.imported).toBe(1); expect(bound.manifestMembershipVerified).toBe(true);
  expect(f.store().latest(123)!.mirror!.manifestSha256).toBe(bound.manifestSha256);
});

test("additional unknown public flag remains unavailable even with a disclosed timestamp; private bodies stay hash-only", () => {
  for (const payload of [{ public: undefined, disclosed_at: "2024-06-01T00:00:00Z", vulnerability_information: "UNKNOWN_SOURCE_BODY_SENTINEL" },
    { public: false, disclosed_at: "2024-06-01T00:00:00Z", vulnerability_information: "PRIVATE_SOURCE_BODY_SENTINEL" }]) {
    const f = additionalFixture(payload), result = importH1MirrorBatch(f.input);
    expect(result.imported).toBe(0); expect(result.skipped).toBe(1); expect(result.rawBytes).toBe(0); expect(f.store().latest(2000)).toBeNull();
    expect(allText(f.cacheDir)).not.toContain(payload.vulnerability_information); expect(allText(f.cacheDir)).toContain(sha256(f.entries[0].body));
  }
});

test("additional source copies exact raw bytes while only source report sections enter its normalized view", () => {
  const f = additionalFixture({ vulnerability_information: "", summaries: [{ category: "team", content: "Actual source summary only.\r\nNo original description." }],
    activities: [{ message: "ACTIVITY_MUST_NOT_PREFILL" }], attachments: [{ url: "https://not-fetched.invalid/ATTACHMENT_MUST_NOT_PREFILL" }] });
  const result = importH1MirrorBatch(f.input), record = f.store().latest(2000)!; expect(result.availabilityCounts.summary_only).toBe(1);
  expect(readProject(record.paths.raw!)).toBe(f.entries[0].body); const normalized = readProject(record.paths.normalized);
  expect(normalized).not.toContain("ACTIVITY_MUST_NOT_PREFILL"); expect(normalized).not.toContain("ATTACHMENT_MUST_NOT_PREFILL");
  expect(record.sections.map(section => section.kind)).toEqual(["team_summary"]);
});

test("store rejects unbound, wrong-ID and wrong-repository additional mirror provenance", () => {
  const f = additionalFixture(), entry = f.entries[0];
  for (const mirror of [
    { repository: additionalRepository, commit, treeSha, path: entry.path, gitBlobSha1: entry.gitBlobSha1 },
    { repository: additionalRepository, commit, treeSha, path: "json_reports/report_2001.json", gitBlobSha1: entry.gitBlobSha1, manifestSha256: "a".repeat(64) },
    { repository: "unknown/mirror", commit, treeSha, path: entry.path, gitBlobSha1: entry.gitBlobSha1, manifestSha256: "a".repeat(64) },
    { repository: additionalRepository, commit, treeSha, path: entry.path, gitBlobSha1: entry.gitBlobSha1, manifestSha256: "bad" },
  ]) {
    const normalized = normalizeH1Report("2000", { body: entry.body, fetch: { url: "https://hackerone.com/reports/2000.json", checkedAt: "2026-10-26T00:00:00Z", statusCode: null, transport: "operator-file", mirror } });
    expect(() => f.store().recordFetch({ reportId: "2000", normalized, raw: entry.body })).toThrow("mirror provenance");
  }
});

import { afterEach, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { executeH1Ingest, prepareH1Ingest } from "../src/h1-ingest";
import { normalizeH1Report } from "../src/h1-format";
import { H1MarkdownStore } from "../src/h1-markdown";
import { H1Store } from "../src/h1-store";
import { directory, inside, newId, sha256, writeExclusive } from "../src/paths";
import { canonical } from "../src/skill-review";

// Mechanical, project-local control fixtures only. No network/model/semantic
// corpus work or production cache/database/installed OMP changes are performed.
const roots = new Set<string>();
afterEach(() => { for (const root of roots) rmSync(root, { recursive: true, force: true }); roots.clear(); });
type Kind = "json" | "additional" | "markdown" | "text";
const repos = { json: "zzzteph/bugbounty-monitor", additional: "ramosslyz/hackerone_reports_downloader", markdown: "ajaysenr/HackerOne-Disclosed-Reports", text: "aldaor/HackerOneReports" };
function fixture(definitions: { kind: Kind; count?: number; batchSize?: number; annotation?: boolean }[] = [{ kind: "json", count: 2 }]) {
  const root = directory(`.state/harness/tests/${newId("h1_ingest")}`); roots.add(root);
  const cacheDir = join(root, "cache"), journal = join(root, "ingests"), snapshotPath = join(root, "snapshot.json"), pointerPath = join(root, "latest.json");
  const inputs = new Map<string, Buffer>(), sourceGroups: any[] = []; let nextId = 111;
  const put = (path: string, value: string) => { writeExclusive(path, value); inputs.set(path, Buffer.from(value)); };
  for (const [groupIndex, definition] of definitions.entries()) {
    const sourceDirectory = join(root, `source-${groupIndex}`), repository = repos[definition.kind];
    const rows = Array.from({ length: definition.count ?? 1 }, (_, index) => {
      const id = String(nextId++), path = definition.kind === "json" ? `reports/example/${id}.json` : definition.kind === "additional" ? `json_reports/report_${id}.json` : definition.kind === "markdown" ? `reports/${id}.md` : `Example/${id}.txt`;
      const body = definition.kind === "markdown" ? `# Converted report ${id}\r\n## Program Summary\r\nEXACT_ORIGINAL_ç漢字_${id}\r\n`
        : definition.kind === "text" ? `ReportLink: https://hackerone.com/reports/${id}\r\nWeaknessName: fixture\r\nReporter: fixture\r\nReportedTo: fixture\r\nBountyAmount: none\r\nSeverity: fixture\r\nState: disclosed\r\nDateOfDisclosure: fixture\r\nSummary:\r\nEXACT_ORIGINAL_ç漢字_${id}\r\n`
        : JSON.stringify({ id, public: true, title: "Public fixture report", vulnerability_information: `EXACT_ORIGINAL_ç漢字_${id}\r\n` });
      return { index, path, gitBlobSha1: createHash("sha1").update(`blob ${Buffer.byteLength(body)}\0`).update(body).digest("hex"), expectedBytes: Buffer.byteLength(body), body, ...(definition.annotation ? { availability: "mechanical-legacy-annotation" } : {}) };
    });
    const manifestPath = join(sourceDirectory, "tree-manifest.json"), commit = "a".repeat(40), treeSha = "b".repeat(40);
    const manifestText = JSON.stringify({ schemaVersion: 1, repository, commit, treeSha, truncated: false, files: rows.map(row => ({ path: row.path, type: "blob", mode: "100644", sha: row.gitBlobSha1, size: row.expectedBytes })) }); put(manifestPath, manifestText);
    const batchProofs: any[] = [], size = definition.batchSize ?? 1;
    for (let offset = 0; offset < rows.length; offset += size) {
      const path = join(sourceDirectory, "batches", `${String(batchProofs.length).padStart(5, "0")}.jsonl`), selected = rows.slice(offset, offset + size), value = selected.map(row => JSON.stringify(row)).join("\n") + "\n"; put(path, value);
      batchProofs.push({ path, sha256: sha256(value), rows: selected.length });
    }
    sourceGroups.push({ directory: sourceDirectory, repository, commit, treeSha, manifestPath, manifestSha256: sha256(manifestText), batchProofs });
  }
  const snapshot = { schemaVersion: 1, kind: "raw-report-download-resume-final", sourceGroups };
  const refresh = () => { writeFileSync(inside(snapshotPath), JSON.stringify(snapshot)); writeFileSync(inside(pointerPath), JSON.stringify({ schemaVersion: 1, kind: "raw-download-latest-pointer", artifact: snapshotPath, sha256: sha256(readFileSync(snapshotPath)) })); };
  refresh();
  const prepare = () => prepareH1Ingest({ snapshotPath: pointerPath, cacheDir, directory: journal });
  const execute = (input: Parameters<typeof executeH1Ingest>[0] = {}) => executeH1Ingest({ directory: journal, ...input });
  return { root, cacheDir, journal, snapshot, snapshotPath, pointerPath, sourceGroups, inputs, refresh, prepare, execute };
}
function json(path: string): any { return JSON.parse(readFileSync(inside(path), "utf8")); }

test("prepare is reviewable and cache-free; immutable views remove only annotation and preserve exact source bytes", () => {
  const f = fixture([{ kind: "json", count: 2, annotation: true }]), plan = f.prepare(), raw = json(plan.planPath);
  expect(plan.status).toBe("partial"); expect(plan.completedBatches).toBe(0); expect(plan.rows).toBe(2); expect(plan.annotationsRemoved).toBe(2);
  expect(plan.modelCalls).toBe(0); expect(plan.networkRequests).toBe(0); expect(plan.semanticInterpretationPerformed).toBe(false); expect(existsSync(f.cacheDir)).toBe(false);
  const source = JSON.parse(readFileSync(raw.batches[0].source.path, "utf8")), view = JSON.parse(readFileSync(raw.batches[0].view.path, "utf8"));
  expect(Object.keys(view).sort()).toEqual(["body", "expectedBytes", "gitBlobSha1", "index", "path"]); expect(view.body).toBe(source.body);
  for (const [path, bytes] of f.inputs) expect(readFileSync(path).equals(bytes)).toBe(true);
});

test("bounded one-batch apply resumes to completion and rechecking completed plan does not append cache versions", () => {
  const f = fixture(), plan = f.prepare(), first = f.execute();
  expect(first.status).toBe("partial"); expect(first.completedRows).toBe(1); expect(first.pendingBatches).toBe(1); expect(first.defaultBodyAccess).toBe("metadata-only");
  const record = new H1Store({ directory: f.cacheDir }).latest("111")!;
  expect(new H1Store({ directory: f.cacheDir }).read({ reportId: "111", section: "description_0" }).reason).toContain("metadata-only");
  const done = f.execute({ ingestId: plan.ingestId }); expect(done.status).toBe("completed"); expect(done.completedRows).toBe(2); expect(done.imported).toBe(2);
  expect(f.execute().completedBatches).toBe(2); expect(new H1Store({ directory: f.cacheDir }).latest("111")!.recordId).toBe(record.recordId);
  for (const [path, bytes] of f.inputs) expect(readFileSync(path).equals(bytes)).toBe(true);
});

test("all four pinned sources dispatch to JSON or shared converted cache without licensing or semantic promotion", () => {
  const f = fixture([{ kind: "json" }, { kind: "additional" }, { kind: "markdown" }, { kind: "text" }]); f.prepare();
  const done = f.execute({ maxBatches: 4 }); expect(done.status).toBe("completed"); expect(done.sourceRepositories).toBe(4); expect(done.imported).toBe(4);
  const converted = new H1MarkdownStore({ directory: join(f.cacheDir, "markdown-references"), bodyAccess: "private-reference" });
  expect(converted.latest("113")!.sourceBasis).toBe("historical-converted-markdown"); expect(converted.latest("114")!.sourceBasis).toBe("historical-converted-text");
  expect(converted.read({ reportId: "114", section: "mirror_text_0", maxBytes: 2048 }).text).toContain("EXACT_ORIGINAL_ç漢字_114");
  expect(done.rights.sharedCorpusEligible).toBe(false); expect(done.rights.redistributionAllowed).toBe(false);
  expect(done.knownLicenseRows).toBe(0); expect(done.unknownLicenseRows).toBe(4);
});

test("existing primary HTTP observation remains authoritative when the historical JSON batch is applied", () => {
  const f = fixture([{ kind: "json" }]); f.prepare();
  const body = JSON.stringify({ id: "111", public: true, title: "Synthetic primary", vulnerability_information: "PRIMARY_FIXTURE_SENTINEL" });
  const archive = new H1Store({ directory: f.cacheDir }), prior = archive.recordFetch({ reportId: "111", raw: body, normalized: normalizeH1Report("111", { body, fetch: {
    url: "https://hackerone.com/reports/111.json", checkedAt: "2026-10-26T12:00:00.000Z", statusCode: 200, transport: "anonymous-http",
  } }) });
  const result = f.execute(); expect(result.status).toBe("completed"); expect(result.skipped).toBe(1); expect(result.imported).toBe(0); expect(archive.latest("111")!.recordId).toBe(prior.recordId);
});

test("source drift or sealed view drift denies resume before any cache write", () => {
  for (const target of ["source", "view"] as const) {
    const f = fixture(), prepared = f.prepare(), plan = json(prepared.planPath), path = plan.batches[0][target].path;
    writeFileSync(inside(path), readFileSync(path, "utf8") + "\n");
    expect(() => f.execute()).toThrow("SHA256 changed"); expect(existsSync(f.cacheDir)).toBe(false);
  }
});

test("bad manifest containment/hash, proof rows, duplicate IDs and unknown row extras fail preparation", () => {
  for (const mutation of ["path", "hash", "rows", "extra", "duplicate"] as const) {
    const f = fixture(), group = f.sourceGroups[0];
    if (mutation === "path") group.manifestPath = join(f.root, "unlisted.json");
    if (mutation === "hash") group.manifestSha256 = "0".repeat(64);
    if (mutation === "rows") group.batchProofs[0].rows = 2;
    if (mutation === "extra") { const path = group.batchProofs[0].path, row = JSON.parse(readFileSync(path, "utf8")); row.arbitraryInstruction = "untrusted"; writeFileSync(path, JSON.stringify(row) + "\n"); group.batchProofs[0].sha256 = sha256(readFileSync(path)); }
    if (mutation === "duplicate") { const path = group.batchProofs[1].path; writeFileSync(path, readFileSync(group.batchProofs[0].path)); group.batchProofs[1].sha256 = sha256(readFileSync(path)); }
    f.refresh(); expect(() => f.prepare()).toThrow(); expect(existsSync(f.cacheDir)).toBe(false);
  }
});

test("failed partial local cache batch retries idempotently and records uncertainty without source text", () => {
  const f = fixture([{ kind: "json", count: 2, batchSize: 2 }]); f.prepare();
  const original = H1Store.prototype.recordFetch; let calls = 0;
  H1Store.prototype.recordFetch = function (input) { if (++calls === 2) throw new Error("synthetic interruption"); return original.call(this, input); };
  let failed: ReturnType<typeof executeH1Ingest>;
  try { failed = f.execute(); } finally { H1Store.prototype.recordFetch = original; }
  expect(failed!.status).toBe("error"); expect(failed!.partialCacheWritesPossible).toBe(true); expect(failed!.completedRows).toBe(0);
  const first = new H1Store({ directory: f.cacheDir }).latest("111")!.recordId;
  const done = f.execute(); expect(done.status).toBe("completed"); expect(done.interruptedBatches).toBe(1); expect(done.reused).toBe(1); expect(done.imported).toBe(1);
  expect(new H1Store({ directory: f.cacheDir }).latest("111")!.recordId).toBe(first); expect(JSON.stringify(done)).not.toContain("EXACT_ORIGINAL");
});

test("unknown/live journal locks and cache write locks are not autohealed", () => {
  const f = fixture(), plan = f.prepare(), lockPath = join(plan.planPath, "..", ".execute.lock");
  writeExclusive(lockPath, "{}"); expect(() => f.execute()).toThrow("Unknown ingest lock"); expect(readFileSync(lockPath, "utf8")).toBe("{}"); rmSync(lockPath);
  writeExclusive(lockPath, JSON.stringify({ schemaVersion: 1, ingestId: plan.ingestId, planDigest: plan.planDigest, pid: process.pid, owner: newId("owner") }));
  expect(() => f.execute()).toThrow("live process"); rmSync(lockPath);
  const cacheLock = join(f.cacheDir, "reports", "111", ".write.lock"); writeExclusive(cacheLock, "operator review required");
  expect(f.execute().status).toBe("error"); expect(readFileSync(cacheLock, "utf8")).toBe("operator review required");
});

test("only this journal's plan-bound proven-dead owner lock can be recovered", () => {
  const f = fixture([{ kind: "json" }]), plan = f.prepare(), lockPath = join(plan.planPath, "..", ".execute.lock"), pid = 2147483647;
  try { process.kill(pid, 0); throw new Error("fixture PID unexpectedly exists"); } catch (error) { expect((error as NodeJS.ErrnoException).code).toBe("ESRCH"); }
  writeExclusive(lockPath, JSON.stringify({ schemaVersion: 1, ingestId: plan.ingestId, planDigest: plan.planDigest, pid, owner: newId("owner") }));
  expect(f.execute().status).toBe("completed"); expect(existsSync(lockPath)).toBe(false);
});

test("completed importer evidence drift is rejected before applying a pending batch", () => {
  const f = fixture(), planned = f.prepare(); f.execute();
  const progress = json(planned.progressPath), audit = json(progress.completed[0].result.path);
  writeFileSync(inside(audit.importerArtifact.path), "{}");
  expect(() => f.execute()).toThrow("audit changed"); expect(new H1Store({ directory: f.cacheDir }).latest("112")).toBeNull();
});

test("pending successful result reconciles without rerunning its cache batch", () => {
  const f = fixture(), planned = f.prepare(); f.execute();
  const progress = json(planned.progressPath), result = json(progress.completed[0].result.path);
  const intentPath = join(planned.planPath, "..", "attempts", result.attempt + ".intent.json");
  progress.active = { batch: 0, attempt: result.attempt, intent: { path: intentPath, sha256: sha256(readFileSync(intentPath)) }, resultPath: progress.completed[0].result.path, bodyAccess: "metadata-only" };
  progress.completed = []; progress.status = "partial"; const { stateSha256: _ignored, ...unsigned } = progress; progress.stateSha256 = sha256(canonical(unsigned)); writeFileSync(planned.progressPath, JSON.stringify(progress));
  const record = new H1Store({ directory: f.cacheDir }).latest("111")!.recordId;
  expect(f.execute().status).toBe("completed"); expect(new H1Store({ directory: f.cacheDir }).latest("111")!.recordId).toBe(record);
});

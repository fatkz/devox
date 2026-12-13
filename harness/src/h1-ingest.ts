import { createHash } from "node:crypto";
import { constants, closeSync, existsSync, fstatSync, openSync, readSync, rmSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { h1ReportId } from "./h1-format";
import { importH1ConvertedBatch } from "./h1-markdown";
import { importH1MirrorBatch } from "./h1-mirror-import";
import { directory, inside, newId, sha256, writeExclusive, writeJson } from "./paths";
import { canonical } from "./skill-review";

const BASE = "research/corpus/hackerone-ingest", DEFAULT = "research/corpus/hackerone/raw-download-latest.json";
const MiB = 1024 * 1024, MAX_BATCHES = 2048, MAX_ROWS = 100000, MAX_TOTAL = 512 * MiB;
const REPOSITORIES = ["zzzteph/bugbounty-monitor", "ramosslyz/hackerone_reports_downloader", "ajaysenr/HackerOne-Disclosed-Reports", "aldaor/HackerOneReports", "zeroc00I/AllVideoPocsFromHackerOne", "AndyYSWoo/CS269I-Cybersecurity", "tamilanmkv/HackeroneAllDIsclosedRepots"] as const;
type Mode = "metadata-only" | "private-reference";
type SourceKind = "json" | "markdown" | "text";
interface Binding { path: string; sha256: string }
interface Group { directory: string; repository: string; commit: string; treeSha: string; manifest: Binding; manifestView: Binding; sourceKind: SourceKind }
interface Batch { index: number; group: number; source: Binding; view: Binding; rows: number; rawBytes: number; reportIds: string[]; annotationsRemoved: number }
export interface H1IngestPrepareInput { snapshotPath?: string; cacheDir?: string; directory?: string }
export interface H1IngestExecuteInput { ingestId?: string; directory?: string; maxBatches?: number; maxTotalMs?: number; bodyAccess?: Mode }
export interface H1IngestPlan {
  schemaVersion: 1; kind: "hackerone-private-cache-ingest-plan"; ingestId: string; createdAt: string; cacheDir: string;
  pointer: Binding | null; snapshot: Binding; groups: Group[]; batches: Batch[]; rows: number; rawBytes: number; planDigest: string;
}
interface Active { batch: number; attempt: string; intent: Binding; resultPath: string; bodyAccess: Mode }
interface Completed { batch: number; result: Binding; imported: number; reused: number; skipped: number; stateUpdates: number; rawBytes: number }
interface Progress {
  schemaVersion: 1; kind: "hackerone-private-cache-ingest-progress"; ingestId: string; planDigest: string;
  status: "partial" | "completed" | "error"; completed: Completed[]; active: Active | null; interruptedBatches: number;
  stopReason: string | null; updatedAt: string; stateSha256: string;
}
export interface H1IngestSummary {
  schemaVersion: 1; kind: "hackerone-private-cache-ingest-summary"; ingestId: string; planDigest: string;
  status: Progress["status"]; rows: number; rawBytes: number; batches: number; sourceGroups: number; sourceRepositories: number;
  completedBatches: number; completedRows: number; pendingBatches: number; imported: number; reused: number; skipped: number; stateUpdates: number; newlyRetainedRawBytes: number;
  annotationsRemoved: number; interruptedBatches: number; partialCacheWritesPossible: boolean; stopReason: string | null;
  planPath: string; progressPath: string; cacheDir: string; defaultBodyAccess: "metadata-only";
  rights: { license: "not-established"; redistributionAllowed: false; sharedCorpusEligible: false; use: "private-public-reference-only" };
  knownLicenseRows: 0; unknownLicenseRows: number;
  modelCalls: 0; semanticInterpretationPerformed: false; networkRequests: 0; corpusAtomic: false;
  timeBudgetScope: "between-batch-admission-only";
}
const RIGHTS = { license: "not-established", redistributionAllowed: false, sharedCorpusEligible: false, use: "private-public-reference-only" } as const;
function fail(message: string): never { throw new Error(message); }
function bounded(path: string, max: number): Buffer {
  const fd = openSync(inside(path), constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = fstatSync(fd); if (!stat.isFile() || stat.size > max) fail("Ingest input is not a bounded regular project file");
    const bytes = Buffer.alloc(stat.size + 1); let size = 0;
    while (size < bytes.length) { const count = readSync(fd, bytes, size, bytes.length - size, null); if (!count) break; size += count; }
    if (size !== stat.size) fail("Ingest input changed during bounded read");
    return bytes.subarray(0, size);
  } finally { closeSync(fd); }
}
function text(bytes: Buffer): string { try { return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes); } catch { return fail("Ingest input is not complete UTF-8"); } }
function parse(bytes: Buffer): any { try { return JSON.parse(text(bytes).replace(/^\uFEFF/, "")); } catch { return fail("Malformed ingest JSON; source content is withheld from errors"); } }
function hash(value: unknown): string { return sha256(canonical(value)); }
function integer(value: unknown, min: number, max: number): value is number { return Number.isSafeInteger(value) && Number(value) >= min && Number(value) <= max; }
function hex(value: unknown, length = 64): value is string { return typeof value === "string" && new RegExp(`^[a-f0-9]{${length}}$`).test(value); }
function beneath(base: string, path: string): string {
  const result = inside(path), location = relative(inside(base), result);
  if (!location || location === ".." || location.startsWith(`..${sep}`)) fail("Ingest source path is outside its declared directory");
  return result;
}
function sourceKind(repository: string): SourceKind {
  if (!REPOSITORIES.includes(repository as typeof REPOSITORIES[number])) fail("Ingest source repository is not approved");
  return repository === REPOSITORIES[2] ? "markdown" : repository === REPOSITORIES[3] ? "text" : "json";
}
function reportId(repository: string, path: unknown): string {
  if (typeof path !== "string" || path.length > 512) fail("Invalid ingest source member path");
  const pattern = repository === REPOSITORIES[0] ? /^reports\/(?:[A-Za-z0-9_-]+\/){0,7}([1-9][0-9]{0,19})\.json$/
    : repository === REPOSITORIES[1] ? /^json_reports\/report_([1-9][0-9]{0,19})\.json$/
    : repository === REPOSITORIES[4] || repository === REPOSITORIES[6] ? /^jsonReports\/([1-9][0-9]{0,19})\.json$/
    : repository === REPOSITORIES[5] ? /^data\/json\/reports\/([1-9][0-9]{0,19})\.json$/
    : repository === REPOSITORIES[2] ? /^reports\/([1-9][0-9]{0,19})\.md$/
    : /^(?:[A-Za-z0-9_-]+\/){1,7}([1-9][0-9]{0,19})\.txt$/;
  const match = pattern.exec(path); if (!match) fail("Invalid numeric report path for pinned ingest repository");
  return h1ReportId(match[1]);
}
function paths(base: string, id: string) {
  if (!/^h1ingest_[a-f0-9]{32}$/.test(id)) fail("Invalid H1 ingest ID");
  const root = inside(join(base, id)); return { root, plan: join(root, "plan.json"), progress: join(root, "progress.json") };
}
function state(progress: Omit<Progress, "stateSha256">): Progress { return { ...progress, stateSha256: hash(progress) }; }
function save(path: string, progress: Progress): void { const { stateSha256: _ignored, ...unsigned } = progress; Object.assign(progress, state(unsigned)); writeJson(path, progress); }
function summary(plan: H1IngestPlan, progress: Progress, base: string): H1IngestSummary {
  const p = paths(base, plan.ingestId), sum = (key: keyof Completed) => progress.completed.reduce((total, row) => total + Number(row[key]), 0);
  return { schemaVersion: 1, kind: "hackerone-private-cache-ingest-summary", ingestId: plan.ingestId, planDigest: plan.planDigest, status: progress.status,
    rows: plan.rows, rawBytes: plan.rawBytes, batches: plan.batches.length, sourceGroups: plan.groups.length, sourceRepositories: new Set(plan.groups.map(group => group.repository)).size,
    completedBatches: progress.completed.length, completedRows: progress.completed.reduce((total, row) => total + plan.batches[row.batch].rows, 0), pendingBatches: plan.batches.length - progress.completed.length,
    imported: sum("imported"), reused: sum("reused"), skipped: sum("skipped"), stateUpdates: sum("stateUpdates"), newlyRetainedRawBytes: sum("rawBytes"),
    annotationsRemoved: plan.batches.reduce((total, batch) => total + batch.annotationsRemoved, 0), interruptedBatches: progress.interruptedBatches,
    partialCacheWritesPossible: Boolean(progress.active), stopReason: progress.stopReason, planPath: p.plan, progressPath: p.progress, cacheDir: plan.cacheDir, defaultBodyAccess: "metadata-only",
    rights: RIGHTS, knownLicenseRows: 0, unknownLicenseRows: plan.rows, modelCalls: 0, semanticInterpretationPerformed: false, networkRequests: 0, corpusAtomic: false, timeBudgetScope: "between-batch-admission-only" };
}

/** Plan and mechanical immutable input views only. The reference cache is not opened. */
export function prepareH1Ingest(input: H1IngestPrepareInput = {}): H1IngestSummary {
  const snapshotPath = inside(input.snapshotPath ?? DEFAULT), first = bounded(snapshotPath, 4 * MiB), entry = parse(first);
  let pointer: Binding | null = null, snapshot: Binding, snapshotBytes: Buffer;
  if (entry?.kind === "raw-download-latest-pointer") {
    if (entry.schemaVersion !== 1 || typeof entry.artifact !== "string" || !hex(entry.sha256)) fail("Invalid raw download latest pointer");
    const artifact = beneath(dirname(snapshotPath), entry.artifact); snapshotBytes = bounded(artifact, 4 * MiB);
    if (sha256(snapshotBytes) !== entry.sha256) fail("Raw download pointer artifact SHA256 differs");
    pointer = { path: snapshotPath, sha256: sha256(first) }; snapshot = { path: artifact, sha256: entry.sha256 };
  } else { snapshotBytes = first; snapshot = { path: snapshotPath, sha256: sha256(first) }; }
  const source = parse(snapshotBytes);
  if (source?.schemaVersion !== 1 || !Array.isArray(source.sourceGroups) || !source.sourceGroups.length || source.sourceGroups.length > 16) fail("A bounded raw download sourceGroups snapshot is required");
  const base = inside(input.directory ?? BASE), id = newId("h1ingest"), p = paths(base, id), cacheDir = inside(input.cacheDir ?? "research/corpus/hackerone");
  const groups: Group[] = [], batches: Batch[] = [], views = new Map<string, Buffer>(), ids = new Set<string>(), batchPaths = new Set<string>();
  let totalBytes = 0;
  for (const raw of source.sourceGroups) {
    if (!raw || typeof raw.directory !== "string" || typeof raw.repository !== "string" || !hex(raw.commit, 40) || !hex(raw.treeSha, 40) || typeof raw.manifestPath !== "string" || !hex(raw.manifestSha256) || !Array.isArray(raw.batchProofs) || !raw.batchProofs.length) fail("Invalid pinned ingest source group");
    const kind = sourceKind(raw.repository), groupIndex = groups.length, sourceDirectory = inside(raw.directory), manifestPath = beneath(sourceDirectory, raw.manifestPath);
    const manifestBytes = bounded(manifestPath, 16 * MiB); if (sha256(manifestBytes) !== raw.manifestSha256) fail("Ingest manifest SHA256 differs from snapshot");
    const manifest = parse(manifestBytes);
    if (manifest?.schemaVersion !== 1 || manifest.repository !== raw.repository || manifest.commit !== raw.commit || manifest.treeSha !== raw.treeSha || manifest.truncated !== false || !Array.isArray(manifest.files) || !manifest.files.length || manifest.files.length > MAX_ROWS) fail("Ingest manifest source binding differs");
    const files = new Map<string, { index: number; sha: string; size: number; id: string }>();
    for (const [index, file] of manifest.files.entries()) {
      if (!file || !hex(file.sha, 40) || !integer(file.size, 0, MiB) || kind === "json" && file.type !== "blob" || file.type !== undefined && file.type !== "blob" || file.mode !== undefined && file.mode !== "100644") fail("Invalid pinned ingest manifest member");
      const report = reportId(raw.repository, file.path);
      if (files.has(file.path) || file.reportId !== undefined && h1ReportId(file.reportId) !== report || file.canonicalReportUrl !== undefined && file.canonicalReportUrl !== `https://hackerone.com/reports/${report}`) fail("Duplicate or conflicting ingest manifest member");
      files.set(file.path, { index, sha: file.sha, size: file.size, id: report });
    }
    const manifestView = { path: join(p.root, "inputs", `group-${groupIndex}.manifest.json`), sha256: raw.manifestSha256 };
    views.set(manifestView.path, manifestBytes);
    groups.push({ directory: sourceDirectory, repository: raw.repository, commit: raw.commit, treeSha: raw.treeSha, sourceKind: kind, manifest: { path: manifestPath, sha256: raw.manifestSha256 }, manifestView });
    for (const proof of raw.batchProofs) {
      if (batches.length >= MAX_BATCHES || !proof || typeof proof.path !== "string" || !hex(proof.sha256) || !integer(proof.rows, 1, 128)) fail("Invalid pinned ingest batch proof");
      const batchPath = beneath(join(sourceDirectory, "batches"), proof.path);
      if (!/^[0-9]{5}\.jsonl$/.test(relative(join(sourceDirectory, "batches"), batchPath)) || batchPaths.has(batchPath)) fail("Ingest batch proof is duplicate or outside the pinned batch file set");
      batchPaths.add(batchPath);
      const rawBytes = bounded(batchPath, 64 * MiB); if (sha256(rawBytes) !== proof.sha256) fail("Ingest batch SHA256 differs from snapshot");
      const lines = text(rawBytes).replace(/^\uFEFF/, "").trim().split(/\r?\n/).filter(line => line.trim());
      if (lines.length !== proof.rows) fail("Ingest batch row count differs from proof");
      let bytes = 0, annotationsRemoved = 0; const selected: string[] = [];
      const normalized = lines.map(line => {
        const row = parse(Buffer.from(line));
        if (!row || typeof row !== "object" || Array.isArray(row) || Object.keys(row).some(key => !["index", "path", "gitBlobSha1", "expectedBytes", "body", "availability"].includes(key)) || !integer(row.index, 0, MAX_ROWS - 1) || typeof row.body !== "string" || !hex(row.gitBlobSha1, 40) || !integer(row.expectedBytes, 0, MiB) || row.availability !== undefined && (typeof row.availability !== "string" || row.availability.length > 64)) fail("Invalid ingest batch row; only mechanical availability annotation may be omitted");
        const member = files.get(row.path), rawBody = Buffer.from(row.body);
        if (!member || row.index !== member.index || row.gitBlobSha1 !== member.sha || row.expectedBytes !== member.size || rawBody.length !== member.size || rawBody.toString("utf8") !== row.body || createHash("sha1").update(`blob ${rawBody.length}\0`).update(rawBody).digest("hex") !== member.sha) fail("Ingest batch bytes/path/blob/index do not match pinned manifest");
        if (kind === "json") {
          let body = parse(rawBody); if ([REPOSITORIES[0], REPOSITORIES[1]].includes(raw.repository) && body?.report && typeof body.report === "object") body = body.report;
          if (!body || h1ReportId(body.id) !== member.id) fail("Ingest JSON report identity differs from filename");
        }
        if (ids.has(member.id)) fail("Duplicate report ID across ingest batches/source groups; explicit source precedence is required");
        ids.add(member.id); selected.push(member.id); bytes += rawBody.length; if (Object.hasOwn(row, "availability")) annotationsRemoved++;
        return { index: row.index, path: row.path, gitBlobSha1: row.gitBlobSha1, expectedBytes: row.expectedBytes, body: row.body };
      });
      totalBytes += bytes; if (ids.size > MAX_ROWS || totalBytes > MAX_TOTAL) fail("Ingest corpus exceeds bounded row/raw-byte limits");
      const view = Buffer.from(normalized.map(row => JSON.stringify(row)).join("\n") + "\n"), index = batches.length;
      const viewBinding = { path: join(p.root, "inputs", `batch-${index}.jsonl`), sha256: sha256(view) }; views.set(viewBinding.path, view);
      batches.push({ index, group: groupIndex, source: { path: batchPath, sha256: proof.sha256 }, view: viewBinding, rows: proof.rows, rawBytes: bytes, reportIds: selected, annotationsRemoved });
    }
  }
  // Recheck all original bindings before publishing a reviewable immutable plan.
  const originals = [...(pointer ? [pointer] : []), snapshot, ...groups.map(group => group.manifest), ...batches.map(batch => batch.source)];
  for (const binding of originals) if (sha256(bounded(binding.path, binding === snapshot || binding === pointer ? 4 * MiB : 64 * MiB)) !== binding.sha256) fail("Ingest source changed during plan preparation");
  const unsigned: Omit<H1IngestPlan, "planDigest"> = { schemaVersion: 1, kind: "hackerone-private-cache-ingest-plan", ingestId: id, createdAt: new Date().toISOString(), cacheDir, pointer, snapshot, groups, batches, rows: ids.size, rawBytes: totalBytes };
  const plan = { ...unsigned, planDigest: hash(unsigned) };
  const progress = state({ schemaVersion: 1, kind: "hackerone-private-cache-ingest-progress", ingestId: id, planDigest: plan.planDigest, status: "partial", completed: [], active: null, interruptedBatches: 0, stopReason: "dry-run-plan-only-no-cache-writes", updatedAt: new Date().toISOString() });
  const latestPath = join(base, "latest.json");
  if (existsSync(inside(latestPath))) { const previous = parse(bounded(latestPath, 4096)); if (previous?.schemaVersion !== 1 || previous.kind !== "hackerone-private-cache-ingest-latest" || Object.keys(previous).some(key => !["schemaVersion", "kind", "ingestId", "planDigest"].includes(key)) || !hex(previous.planDigest) || !/^h1ingest_[a-f0-9]{32}$/.test(previous.ingestId)) fail("Unknown ingest latest pointer will not be overwritten"); }
  directory(p.root); for (const [path, value] of views) writeExclusive(path, value);
  writeExclusive(p.plan, JSON.stringify(plan, null, 2) + "\n"); writeExclusive(p.progress, JSON.stringify(progress, null, 2) + "\n");
  writeJson(latestPath, { schemaVersion: 1, kind: "hackerone-private-cache-ingest-latest", ingestId: id, planDigest: plan.planDigest });
  return summary(plan, progress, base);
}

function load(base: string, id?: string) {
  const latest = id ? null : parse(bounded(join(base, "latest.json"), 4096));
  if (latest && (latest.schemaVersion !== 1 || latest.kind !== "hackerone-private-cache-ingest-latest" || !hex(latest.planDigest))) fail("Invalid ingest latest pointer");
  const p = paths(base, id ?? latest.ingestId), plan = parse(bounded(p.plan, 16 * MiB)) as H1IngestPlan, { planDigest, ...unsigned } = plan;
  if (plan.schemaVersion !== 1 || plan.kind !== "hackerone-private-cache-ingest-plan" || plan.ingestId !== (id ?? latest.ingestId) || !hex(planDigest) || hash(unsigned) !== planDigest || latest && latest.planDigest !== planDigest || !Array.isArray(plan.groups) || !plan.groups.length || plan.groups.length > 16 || !Array.isArray(plan.batches) || !plan.batches.length || plan.batches.length > MAX_BATCHES || !integer(plan.rows, 1, MAX_ROWS) || !integer(plan.rawBytes, 0, MAX_TOTAL)) fail("Ingest immutable plan integrity mismatch");
  inside(plan.cacheDir); const allIds = new Set<string>();
  for (const [index, group] of plan.groups.entries()) {
    if (sourceKind(group.repository) !== group.sourceKind || !hex(group.commit, 40) || !hex(group.treeSha, 40) || !hex(group.manifest.sha256) || group.manifestView.path !== join(p.root, "inputs", `group-${index}.manifest.json`) || group.manifestView.sha256 !== group.manifest.sha256) fail("Invalid ingest plan source binding");
    beneath(group.directory, group.manifest.path);
  }
  for (const [index, batch] of plan.batches.entries()) {
    if (batch.index !== index || !integer(batch.group, 0, plan.groups.length - 1) || !integer(batch.rows, 1, 128) || !integer(batch.rawBytes, 0, 128 * MiB) || !hex(batch.source.sha256) || !hex(batch.view.sha256) || batch.view.path !== join(p.root, "inputs", `batch-${index}.jsonl`) || !Array.isArray(batch.reportIds) || batch.reportIds.length !== batch.rows || !integer(batch.annotationsRemoved, 0, batch.rows)) fail("Invalid ingest plan batch binding");
    beneath(join(plan.groups[batch.group].directory, "batches"), batch.source.path);
    for (const value of batch.reportIds) { const report = h1ReportId(value); if (allIds.has(report)) fail("Duplicate planned ingest report ID"); allIds.add(report); }
  }
  if (allIds.size !== plan.rows || plan.batches.reduce((sum, batch) => sum + batch.rawBytes, 0) !== plan.rawBytes) fail("Ingest plan totals differ");
  const progress = parse(bounded(p.progress, 4 * MiB)) as Progress, { stateSha256, ...stateContent } = progress;
  if (progress.schemaVersion !== 1 || progress.kind !== "hackerone-private-cache-ingest-progress" || progress.ingestId !== plan.ingestId || progress.planDigest !== planDigest || !hex(stateSha256) || hash(stateContent) !== stateSha256 || !["partial", "completed", "error"].includes(progress.status) || !Array.isArray(progress.completed) || progress.completed.length > plan.batches.length || !integer(progress.interruptedBatches, 0, 1000000)) fail("Ingest progress integrity mismatch");
  for (const [index, row] of progress.completed.entries()) if (row.batch !== index || !row.result || typeof row.result.path !== "string" || !/^attempt_[a-f0-9]{32}\.result\.json$/.test(relative(join(p.root, "attempts"), inside(row.result.path))) || !hex(row.result.sha256) || ![row.imported, row.reused, row.skipped, row.stateUpdates, row.rawBytes].every(value => integer(value, 0, MAX_TOTAL))) fail("Invalid completed ingest progress");
  if (progress.active && (progress.active.batch !== progress.completed.length || progress.active.batch >= plan.batches.length || !/^attempt_[a-f0-9]{32}$/.test(progress.active.attempt) || !["metadata-only", "private-reference"].includes(progress.active.bodyAccess) || progress.active.intent.path !== join(p.root, "attempts", progress.active.attempt + ".intent.json") || progress.active.resultPath !== join(p.root, "attempts", progress.active.attempt + ".result.json") || !hex(progress.active.intent.sha256))) fail("Invalid active ingest journal binding");
  if (progress.status === "completed" && (progress.completed.length !== plan.batches.length || progress.active)) fail("Completed ingest state lacks all batch results");
  return { root: p.root, planPath: p.plan, progressPath: p.progress, plan, progress };
}
function verifyInputs(plan: H1IngestPlan): void {
  const bindings = [...(plan.pointer ? [plan.pointer] : []), plan.snapshot, ...plan.groups.flatMap(group => [group.manifest, group.manifestView]), ...plan.batches.flatMap(batch => [batch.source, batch.view])];
  for (const binding of bindings) if (!binding || !hex(binding.sha256) || sha256(bounded(binding.path, 64 * MiB)) !== binding.sha256) fail("Ingest source/input SHA256 changed; prepare a new plan before cache writes");
}
function acquire(root: string, plan: H1IngestPlan): () => void {
  const path = join(root, ".execute.lock");
  if (existsSync(inside(path))) {
    const previous = parse(bounded(path, 4096));
    if (previous?.schemaVersion !== 1 || previous.ingestId !== plan.ingestId || previous.planDigest !== plan.planDigest || Object.keys(previous).some(key => !["schemaVersion", "ingestId", "planDigest", "pid", "owner"].includes(key)) || !integer(previous.pid, 1, 2147483647) || !/^owner_[a-f0-9]{32}$/.test(previous.owner)) fail("Unknown ingest lock will not be changed");
    try { process.kill(previous.pid, 0); fail("Ingest is owned by a live process"); } catch (error) { if ((error as NodeJS.ErrnoException).code !== "ESRCH") throw error; }
    rmSync(inside(path)); // Only this journal's proven-dead, plan-bound owner.
  }
  const value = JSON.stringify({ schemaVersion: 1, ingestId: plan.ingestId, planDigest: plan.planDigest, pid: process.pid, owner: newId("owner") }); writeExclusive(path, value);
  return () => { if (bounded(path, 4096).toString("utf8") !== value) fail("Ingest execution ownership changed"); rmSync(inside(path)); };
}
function applyResult(plan: H1IngestPlan, progress: Progress, active: Active): void {
  const content = bounded(active.resultPath, 4 * MiB), result = parse(content);
  if (result?.schemaVersion !== 1 || result.kind !== "hackerone-private-cache-ingest-batch-result" || result.planDigest !== plan.planDigest || result.batch !== active.batch || result.attempt !== active.attempt || result.intentSha256 !== active.intent.sha256 || !hex(result.importerArtifact?.sha256) || sha256(bounded(result.importerArtifact.path, 16 * MiB)) !== result.importerArtifact.sha256 || result.entries !== plan.batches[active.batch].rows || ![result.imported, result.reused, result.skipped, result.stateUpdates, result.rawBytes].every(value => integer(value, 0, MAX_TOTAL)) || result.imported + result.reused + result.skipped !== result.entries) fail("Ingest batch result integrity mismatch");
  progress.completed.push({ batch: active.batch, result: { path: active.resultPath, sha256: sha256(content) }, imported: result.imported, reused: result.reused, skipped: result.skipped, stateUpdates: result.stateUpdates, rawBytes: result.rawBytes });
  progress.active = null; progress.status = progress.completed.length === plan.batches.length ? "completed" : "partial"; progress.stopReason = null;
}

/** Bounded sequential local cache application. Replays may reuse immutable entries. */
export function executeH1Ingest(input: H1IngestExecuteInput = {}): H1IngestSummary {
  const maxBatches = input.maxBatches ?? 1, maxMs = input.maxTotalMs ?? 60000, mode = input.bodyAccess ?? "metadata-only";
  if (!integer(maxBatches, 1, MAX_BATCHES) || !integer(maxMs, 1, 60000) || !["metadata-only", "private-reference"].includes(mode)) fail("Invalid ingest batch/time/body-access bounds");
  const started = performance.now(), base = inside(input.directory ?? BASE), initial = load(base, input.ingestId);
  verifyInputs(initial.plan); const release = acquire(initial.root, initial.plan);
  try {
    const { plan, progress, root, progressPath } = load(base, initial.plan.ingestId);
    verifyInputs(plan);
    for (const completed of progress.completed) {
      const bytes = bounded(completed.result.path, 4 * MiB), audit = parse(bytes);
      if (completed.result.path !== join(root, "attempts", audit.attempt + ".result.json") || sha256(bytes) !== completed.result.sha256 || audit.planDigest !== plan.planDigest || audit.batch !== completed.batch || !hex(audit.importerArtifact?.sha256) || sha256(bounded(beneath(plan.cacheDir, audit.importerArtifact.path), 16 * MiB)) !== audit.importerArtifact.sha256 || ["imported", "reused", "skipped", "stateUpdates", "rawBytes"].some(key => audit[key] !== completed[key as keyof Completed])) fail("Completed ingest audit changed");
    }
    if (progress.active) {
      const active = progress.active;
      if (sha256(bounded(active.intent.path, 4096)) !== active.intent.sha256) fail("Ingest intent changed");
      if (existsSync(inside(active.resultPath))) { applyResult(plan, progress, active); save(progressPath, progress); }
      else { progress.interruptedBatches++; progress.active = null; progress.status = "partial"; progress.stopReason = "interrupted-local-cache-batch-retry-pending"; save(progressPath, progress); }
    }
    for (let count = 0; count < maxBatches && progress.status !== "completed"; count++) {
      if (performance.now() - started >= maxMs) { progress.stopReason = "ingest-time-budget-exhausted"; break; }
      const batch = plan.batches[progress.completed.length], group = plan.groups[batch.group];
      // Every apply uses sealed mechanical views; originals are rechecked first.
      for (const binding of [plan.snapshot, ...(plan.pointer ? [plan.pointer] : []), group.manifest, group.manifestView, batch.source, batch.view]) if (sha256(bounded(binding.path, 64 * MiB)) !== binding.sha256) fail("Ingest source changed before batch cache writes");
      const attempt = newId("attempt"), intentPath = join(root, "attempts", attempt + ".intent.json"), intent = { schemaVersion: 1, kind: "hackerone-private-cache-ingest-batch-intent", planDigest: plan.planDigest, batch: batch.index, attempt, sourceSha256: batch.source.sha256, viewSha256: batch.view.sha256, manifestSha256: group.manifest.sha256, bodyAccess: mode, createdAt: new Date().toISOString() };
      const intentText = JSON.stringify(intent, null, 2) + "\n"; writeExclusive(intentPath, intentText);
      const active: Active = { batch: batch.index, attempt, intent: { path: intentPath, sha256: sha256(intentText) }, resultPath: join(root, "attempts", attempt + ".result.json"), bodyAccess: mode };
      progress.active = active; progress.status = "partial"; progress.stopReason = null; save(progressPath, progress);
      try {
        const result = group.sourceKind === "json" ? importH1MirrorBatch({ batchPath: batch.view.path, manifestPath: group.manifestView.path, cacheDir: plan.cacheDir, repository: group.repository, commit: group.commit, treeSha: group.treeSha, bodyAccess: mode })
          : importH1ConvertedBatch({ batchPath: batch.view.path, manifestPath: group.manifestView.path, directory: join(plan.cacheDir, "markdown-references") }, group.sourceKind);
        const json = result as unknown as { skipped?: number; stateUpdates?: number };
        const audit = { schemaVersion: 1, kind: "hackerone-private-cache-ingest-batch-result", planDigest: plan.planDigest, batch: batch.index, attempt,
          intentSha256: active.intent.sha256, importerArtifact: { path: result.artifact, sha256: sha256(bounded(result.artifact, 16 * MiB)) }, entries: result.entries,
          imported: result.imported, reused: result.reused, skipped: json.skipped ?? 0, stateUpdates: json.stateUpdates ?? 0, rawBytes: result.rawBytes };
        writeExclusive(active.resultPath, JSON.stringify(audit, null, 2) + "\n"); applyResult(plan, progress, active); save(progressPath, progress);
      } catch {
        progress.status = "error"; progress.stopReason = "batch-import-error; partial-cache-writes-possible; inspect-intent-and-cache-before-resume";
        writeExclusive(join(root, "attempts", attempt + ".error.json"), JSON.stringify({ schemaVersion: 1, planDigest: plan.planDigest, batch: batch.index, attempt, error: "local-cache-import-failed;source-text-withheld", partialCacheWritesPossible: true }) + "\n");
        save(progressPath, progress); return summary(plan, progress, base);
      }
    }
    if (progress.status === "partial" && !progress.stopReason) progress.stopReason = "ingest-batch-budget-exhausted";
    progress.updatedAt = new Date().toISOString(); save(progressPath, progress); return summary(plan, progress, base);
  } finally { release(); }
}

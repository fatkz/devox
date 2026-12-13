import { constants, closeSync, existsSync, fstatSync, openSync, readSync, rmSync } from "node:fs";
import { join } from "node:path";
import { collectH1Reports, listH1Candidates, planH1Collection, type H1CollectResult, type H1CollectorRuntime } from "./h1-collector";
import type { H1Availability } from "./h1-format";
import { directory, inside, newId, sha256, writeExclusive, writeJson } from "./paths";

const BASE = "research/corpus/hackerone-bulk", MAX_INDEX = 4 * 1024 * 1024, MAX_JSON = 24 * 1024 * 1024;
const BLOCKING = new Set(["blocked", "rate_limited", "js_required", "redirected", "transport_error"]);
const AVAILABILITY = new Set(["full_description", "summary_only", "metadata_only", "private", "js_required", "blocked", "rate_limited", "not_found", "transport_error", "malformed", "redirected", "too_large"]);
const BUDGET = new Set(["wait-budget-exhausted", "collector-time-budget-exhausted", "request-budget-exhausted"]);
export interface H1BulkPrepareInput { indexCsvPath: string; cacheDir?: string; directory?: string }
export interface H1BulkExecuteInput { queueId?: string; directory?: string; maxBatches?: number; maxTotalMs?: number; retryUnavailable?: boolean }
export interface H1BulkPlan {
  schemaVersion: 1; kind: "hackerone-known-index-bulk-plan"; queueId: string; createdAt: string;
  indexCsvPath: string; indexSnapshot: string; indexSha256: string; cacheDir: string;
  reportIds: string[]; batchSize: 32; planDigest: string;
}
interface Checked { action: "cached" | "fetched"; availability: H1Availability; recordId: string }
interface ActiveBatch { id: string; offset: number; selectedReportIds: string[]; intentPath: string; resultPath: string }
interface Progress {
  schemaVersion: 1; kind: "hackerone-known-index-bulk-progress"; queueId: string; planDigest: string;
  status: "partial" | "blocked" | "completed-checked"; checked: Record<string, Checked>;
  batches: number; recordedRequests: number; interruptedBatches: number;
  activeBatch: ActiveBatch | null; lastBatchArtifact: string | null; stopReason: string | null; updatedAt: string;
}
interface BatchAudit { schemaVersion: 1; kind: "hackerone-bulk-batch-result"; planDigest: string; batchId: string; offset: number; collectorArtifactSha256: string; result: H1CollectResult }
export interface H1BulkSummary {
  schemaVersion: 1; kind: "hackerone-known-index-bulk-summary"; queueId: string; planDigest: string;
  status: Progress["status"]; totalKnownIds: number; checked: number; pending: number;
  cached: number; fetched: number; availability: Partial<Record<H1Availability, number>>;
  batches: number; recordedRequests: number; interruptedBatches: number; requestCountComplete: boolean;
  stopReason: string | null; planPath: string; progressPath: string; cacheDir: string;
  completeness: "checked-known-index-only; unavailable-is-not-full-content; no-guarantee-of-all-HackerOne-disclosures";
  modelCalls: 0;
}
function integer(value: unknown, fallback: number, maximum: number, label: string): number {
  const n = value ?? fallback;
  if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 1 || n > maximum) throw new Error(`Invalid bulk ${label}`);
  return n;
}
function bytes(path: string, maximum: number): Buffer {
  const fd = openSync(inside(path), constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = fstatSync(fd); if (!stat.isFile() || stat.size > maximum) throw new Error("Bulk input must be a bounded regular project file");
    const value = Buffer.alloc(Math.min(maximum + 1, stat.size + 1)); let length = 0;
    while (length < value.length) { const count = readSync(fd, value, length, value.length - length, null); if (!count) break; length += count; }
    if (length > maximum || length > stat.size) throw new Error("Bulk input grew beyond its byte budget"); return value.subarray(0, length);
  } finally { closeSync(fd); }
}
function json<T>(path: string): T { return JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes(path, MAX_JSON))) as T; }
function planDigest(plan: Omit<H1BulkPlan, "planDigest">): string { return sha256(JSON.stringify(plan)); }
function paths(base: string, queueId: string): { root: string; plan: string; progress: string } {
  if (!/^h1bulk_[a-f0-9]{32}$/.test(queueId)) throw new Error("Invalid H1 bulk queue ID");
  const root = inside(join(base, queueId)); return { root, plan: join(root, "plan.json"), progress: join(root, "progress.json") };
}
function summary(plan: H1BulkPlan, progress: Progress, base: string): H1BulkSummary {
  const values = Object.values(progress.checked), availability: Partial<Record<H1Availability, number>> = {};
  for (const value of values) availability[value.availability] = (availability[value.availability] ?? 0) + 1;
  const p = paths(base, plan.queueId);
  return { schemaVersion: 1, kind: "hackerone-known-index-bulk-summary", queueId: plan.queueId, planDigest: plan.planDigest,
    status: progress.status, totalKnownIds: plan.reportIds.length, checked: values.length, pending: plan.reportIds.length - values.length,
    cached: values.filter(value => value.action === "cached").length, fetched: values.filter(value => value.action === "fetched").length, availability,
    batches: progress.batches, recordedRequests: progress.recordedRequests, interruptedBatches: progress.interruptedBatches,
    requestCountComplete: progress.interruptedBatches === 0, stopReason: progress.stopReason, planPath: p.plan, progressPath: p.progress, cacheDir: plan.cacheDir,
    completeness: "checked-known-index-only; unavailable-is-not-full-content; no-guarantee-of-all-HackerOne-disclosures", modelCalls: 0 };
}
/** Freeze the complete explicit CSV frontier. Preparation makes no network/model calls. */
export function prepareH1Bulk(input: H1BulkPrepareInput): H1BulkSummary {
  if (!input || typeof input.indexCsvPath !== "string") throw new Error("A local explicit public index CSV is required");
  const indexCsvPath = inside(input.indexCsvPath), original = bytes(indexCsvPath, MAX_INDEX), candidates = listH1Candidates({ indexCsvPath });
  if (!candidates.length || candidates.length > 50000 || candidates.some(candidate => candidate.indexSha256 !== sha256(original))) throw new Error("Bulk index changed during preparation or exceeds its ID bound");
  const base = directory(input.directory ?? BASE), queueId = newId("h1bulk"), p = paths(base, queueId);
  directory(p.root); const indexSnapshot = join(p.root, "index.csv"); writeExclusive(indexSnapshot, original);
  const value: Omit<H1BulkPlan, "planDigest"> = { schemaVersion: 1, kind: "hackerone-known-index-bulk-plan", queueId, createdAt: new Date().toISOString(),
    indexCsvPath, indexSnapshot, indexSha256: sha256(original), cacheDir: inside(input.cacheDir ?? "research/corpus/hackerone-cache"), reportIds: candidates.map(candidate => candidate.reportId), batchSize: 32 };
  const plan = { ...value, planDigest: planDigest(value) };
  const progress: Progress = { schemaVersion: 1, kind: "hackerone-known-index-bulk-progress", queueId, planDigest: plan.planDigest,
    status: "partial", checked: {}, batches: 0, recordedRequests: 0, interruptedBatches: 0, activeBatch: null, lastBatchArtifact: null, stopReason: null, updatedAt: new Date().toISOString() };
  writeExclusive(p.plan, JSON.stringify(plan, null, 2) + "\n"); writeJson(p.progress, progress);
  writeJson(join(base, "latest.json"), { queueId, planDigest: plan.planDigest });
  return summary(plan, progress, base);
}
function load(base: string, queueId?: string): { plan: H1BulkPlan; progress: Progress; root: string; progressPath: string } {
  const latest = queueId ? null : json<{ queueId: string; planDigest: string }>(join(base, "latest.json"));
  const p = paths(base, queueId ?? latest!.queueId), plan = json<H1BulkPlan>(p.plan), { planDigest: digest, ...unsigned } = plan;
  if (plan.schemaVersion !== 1 || plan.kind !== "hackerone-known-index-bulk-plan" || plan.queueId !== (queueId ?? latest!.queueId) ||
    digest !== planDigest(unsigned) || latest && latest.planDigest !== digest || plan.batchSize !== 32 || !Array.isArray(plan.reportIds) || !plan.reportIds.length || plan.reportIds.length > 50000 ||
    new Set(plan.reportIds).size !== plan.reportIds.length || plan.reportIds.some(id => typeof id !== "string" || !/^[1-9][0-9]{0,19}$/.test(id))) throw new Error("Bulk immutable plan integrity mismatch");
  if (inside(plan.indexSnapshot) !== join(p.root, "index.csv")) throw new Error("Bulk index snapshot is not bound to this queue");
  inside(plan.cacheDir); checkIndex(plan);
  const ids = listH1Candidates({ indexCsvPath: plan.indexSnapshot }).map(candidate => candidate.reportId);
  if (JSON.stringify(ids) !== JSON.stringify(plan.reportIds)) throw new Error("Bulk plan IDs differ from the frozen explicit index");
  const progress = json<Progress>(p.progress);
  if (progress.schemaVersion !== 1 || progress.kind !== "hackerone-known-index-bulk-progress" || progress.queueId !== plan.queueId || progress.planDigest !== digest ||
    !["partial", "blocked", "completed-checked"].includes(progress.status) || !progress.checked || typeof progress.checked !== "object" || Array.isArray(progress.checked) ||
    ![progress.batches, progress.recordedRequests, progress.interruptedBatches].every(value => Number.isSafeInteger(value) && value >= 0)) throw new Error("Bulk progress is not bound to its plan");
  const known = new Set(plan.reportIds);
  for (const [id, record] of Object.entries(progress.checked)) if (!known.has(id) || !record || !["cached", "fetched"].includes(record.action) ||
    !AVAILABILITY.has(record.availability) || !/^[a-f0-9]{64}$/.test(record.recordId)) throw new Error("Bulk progress contains a non-checked or unknown report");
  return { plan, progress, root: p.root, progressPath: p.progress };
}
function checkIndex(plan: H1BulkPlan): void {
  if (sha256(bytes(plan.indexCsvPath, MAX_INDEX)) !== plan.indexSha256 || sha256(bytes(plan.indexSnapshot, MAX_INDEX)) !== plan.indexSha256) throw new Error("Bulk index SHA256 changed; prepare a new queue instead of silently changing the frontier");
}
function lock(root: string): () => void {
  const path = join(root, ".execute.lock"), identity = JSON.stringify({ pid: process.pid, token: newId("owner") });
  if (existsSync(inside(path))) {
    const previous = json<{ pid: number }>(path); if (!Number.isSafeInteger(previous.pid) || previous.pid < 1) throw new Error("Invalid bulk queue owner record");
    try { process.kill(previous.pid, 0); throw new Error("Bulk queue is owned by a live process"); }
    catch (error) { if ((error as NodeJS.ErrnoException).code !== "ESRCH") throw error; }
    rmSync(inside(path));
  }
  writeExclusive(path, identity);
  return () => { if (bytes(path, 4096).toString("utf8") !== identity) throw new Error("Bulk queue ownership changed"); rmSync(inside(path)); };
}
function selected(plan: H1BulkPlan, offset: number): string[] { return planH1Collection({ indexCsvPath: plan.indexSnapshot, offset, limit: 32 }).selectedReportIds; }
function applyBatch(plan: H1BulkPlan, progress: Progress, active: ActiveBatch, audit: BatchAudit): Progress["status"] {
  if (audit.schemaVersion !== 1 || audit.kind !== "hackerone-bulk-batch-result" || audit.planDigest !== plan.planDigest || audit.batchId !== active.id || audit.offset !== active.offset ||
    audit.collectorArtifactSha256 !== sha256(bytes(audit.result.artifact, MAX_JSON)) || JSON.stringify(json<H1CollectResult>(audit.result.artifact)) !== JSON.stringify(audit.result) || JSON.stringify(audit.result.selectedReportIds) !== JSON.stringify(active.selectedReportIds) ||
    JSON.stringify(active.selectedReportIds) !== JSON.stringify(selected(plan, active.offset)) || !Number.isSafeInteger(audit.result.requests) || audit.result.requests < 0 || audit.result.requests > 33) throw new Error("Bulk batch audit integrity mismatch");
  const wanted = new Set(active.selectedReportIds), seen = new Set<string>();
  for (const record of audit.result.records) {
    if (!wanted.has(record.reportId) || seen.has(record.reportId)) throw new Error("Bulk batch returned duplicate or unrelated reports"); seen.add(record.reportId);
    if (record.action !== "fetched" && record.action !== "cached") continue;
    if (record.availability === null || !AVAILABILITY.has(record.availability) || !record.recordId || !/^[a-f0-9]{64}$/.test(record.recordId)) throw new Error("Bulk checked record lacks real cache provenance");
    progress.checked[record.reportId] = { action: record.action, availability: record.availability, recordId: record.recordId };
  }
  if (seen.size !== wanted.size) throw new Error("Bulk collector omitted selected report status");
  progress.batches++; progress.recordedRequests += audit.result.requests; progress.lastBatchArtifact = active.resultPath; progress.activeBatch = null;
  progress.stopReason = audit.result.stopReason ?? audit.result.records.find(record => record.availability && BLOCKING.has(record.availability))?.availability ?? null;
  progress.status = progress.stopReason && !BUDGET.has(progress.stopReason) ? "blocked" : "partial";
  if (Object.keys(progress.checked).length === plan.reportIds.length && progress.status !== "blocked") progress.status = "completed-checked";
  progress.updatedAt = new Date().toISOString();
  return progress.status;
}
/** Resume read-only known-ID collection in bounded sequential batches. Unattempted IDs remain pending. */
export async function executeH1Bulk(input: H1BulkExecuteInput = {}, runtime: H1CollectorRuntime = {}): Promise<H1BulkSummary> {
  const maxBatches = integer(input.maxBatches, 1, 1000, "batch count"), maximumMs = integer(input.maxTotalMs, 60000, 60000, "time budget");
  if (input.retryUnavailable !== undefined && typeof input.retryUnavailable !== "boolean") throw new Error("Invalid bulk retryUnavailable flag");
  if (!runtime.transport && (runtime.now || runtime.sleep || runtime.stateDirectory)) throw new Error("Bulk clock/state overrides are host-test-only");
  const base = inside(input.directory ?? BASE), initial = load(base, input.queueId), release = lock(initial.root);
  try {
    const { plan, progress, root, progressPath } = load(base, initial.plan.queueId), clock = runtime.now ?? Date.now, started = clock();
    if (!Number.isSafeInteger(started) || started < 0) throw new Error("Invalid bulk clock");
    if (progress.activeBatch) {
      const active = progress.activeBatch;
      if (!/^batch_[a-f0-9]{32}$/.test(active.id) || inside(active.resultPath) !== join(root, "batches", `${active.id}.result.json`) ||
        inside(active.intentPath) !== join(root, "batches", `${active.id}.intent.json`)) throw new Error("Invalid interrupted bulk batch binding");
      if (existsSync(inside(active.resultPath))) {
        const status = applyBatch(plan, progress, active, json<BatchAudit>(active.resultPath)); writeJson(progressPath, progress);
        if (progress.stopReason || status === "completed-checked") return summary(plan, progress, base);
      }
      else { progress.interruptedBatches++; progress.activeBatch = null; progress.status = "partial"; progress.stopReason = "interrupted-read-only-batch-retry-pending"; }
      writeJson(progressPath, progress);
    }
    for (let count = 0; count < maxBatches; count++) {
      const elapsed = clock() - started; if (!Number.isSafeInteger(elapsed) || elapsed < 0) throw new Error("Invalid bulk elapsed clock");
      if (elapsed >= maximumMs) { progress.stopReason = "bulk-time-budget-exhausted"; progress.status = "partial"; break; }
      const offset = plan.reportIds.findIndex(id => !Object.hasOwn(progress.checked, id));
      if (offset < 0) { if (progress.status !== "blocked") progress.status = "completed-checked"; break; }
      checkIndex(plan);
      const id = newId("batch"), active: ActiveBatch = { id, offset, selectedReportIds: selected(plan, offset), intentPath: join(root, "batches", `${id}.intent.json`), resultPath: join(root, "batches", `${id}.result.json`) };
      writeExclusive(active.intentPath, JSON.stringify({ schemaVersion: 1, kind: "hackerone-bulk-readonly-batch-intent", planDigest: plan.planDigest, ...active, createdAt: new Date().toISOString() }, null, 2) + "\n");
      progress.activeBatch = active; progress.status = "partial"; progress.stopReason = null; writeJson(progressPath, progress);
      let result: H1CollectResult;
      try { result = await collectH1Reports({ indexCsvPath: plan.indexSnapshot, offset, limit: 32, cacheDir: plan.cacheDir, maxRequests: 33, retryUnavailable: input.retryUnavailable, maxTotalMs: Math.max(1, maximumMs - elapsed), timeoutMs: Math.min(10000, Math.max(1, maximumMs - elapsed)) }, runtime); }
      catch (error) {
        progress.interruptedBatches++; progress.activeBatch = null; progress.status = "blocked"; progress.stopReason = "collector-error; inspect immutable batch intent and cache before resuming";
        progress.updatedAt = new Date().toISOString(); writeJson(progressPath, progress); throw error;
      }
      const audit: BatchAudit = { schemaVersion: 1, kind: "hackerone-bulk-batch-result", planDigest: plan.planDigest, batchId: id, offset,
        collectorArtifactSha256: sha256(bytes(result.artifact, MAX_JSON)), result };
      writeExclusive(active.resultPath, JSON.stringify(audit, null, 2) + "\n"); const status = applyBatch(plan, progress, active, audit); writeJson(progressPath, progress);
      if (progress.stopReason || status === "completed-checked") break;
    }
    if (progress.status === "partial" && !progress.stopReason) progress.stopReason = "bulk-batch-budget-exhausted";
    progress.updatedAt = new Date().toISOString(); writeJson(progressPath, progress); return summary(plan, progress, base);
  } finally { release(); }
}

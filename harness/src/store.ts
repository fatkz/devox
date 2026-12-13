import { Database } from "bun:sqlite";
import { randomBytes } from "node:crypto";
import { join, relative } from "node:path";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { directory, inside, newId, readProject, ROOT, RUNS, sha256, writeExclusive, writeJson } from "./paths";
import type { Receipt, RunConfig, RunStatus, Validation } from "./types";
import { modelUsage } from "./model-ledger";
import { canonical } from "./skill-review";
import type { BrowserOperation } from "./browser-research-types";
import { assertBrowserOperation, loadBrowserOperations, verifyBrowserValidation } from "./browser-research-evidence";
import { nativeSummaryUsage } from "./research-usage";
import { isNativeCodexModel } from "./types";

/** Logical finished-run records, stable across SQLite copying/VACUUM. */
export function finishedRunRecordsDigest(db: Database): string {
  const tables = ["model_attempts", "cases", "receipts", "validations", "proposals"] as const;
  // Static table names only. Snapshot immutable meta too, excluding the
  // controller lease whose post-seal release is a normal lifecycle operation.
  const rows = Object.fromEntries(tables.map(table => [table, db.query(`SELECT * FROM ${table} ORDER BY id`).all()]));
  rows.meta = db.query("SELECT * FROM meta WHERE key <> 'controller_lease' ORDER BY key").all();
  return sha256(canonical(rows));
}

export class RunStore {
  readonly id: string;
  readonly dir: string;
  readonly db: Database;
  readonly key: Buffer;
  readonly researcherId: string;
  readonly validatorId: string;
  readonly generation: number;

  constructor(readonly config: RunConfig, resumeId?: string) {
    this.id = resumeId ?? newId("run");
    if (!/^run_[a-f0-9]{32}$/.test(this.id)) throw new Error("Invalid run id");
    this.dir = directory(join(RUNS, this.id));
    const dbPath = inside(join(this.dir, "run.sqlite"));
    if (resumeId && !existsSync(dbPath)) throw new Error("Cannot resume a missing run");
    this.db = new Database(dbPath, { create: !resumeId, readwrite: true });
    this.db.exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;
      CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY,at TEXT NOT NULL,kind TEXT NOT NULL,data TEXT NOT NULL,previous_hash TEXT NOT NULL,hash TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS receipts(id TEXT PRIMARY KEY,role TEXT NOT NULL,phase TEXT NOT NULL,payload TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS validations(id TEXT PRIMARY KEY,case_id TEXT NOT NULL,verdict TEXT NOT NULL,payload TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS proposals(id TEXT PRIMARY KEY,payload TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY,state TEXT NOT NULL DEFAULT 'not_attempted',revision INTEGER NOT NULL DEFAULT 0,lease_id TEXT,validation_id TEXT);
      CREATE TABLE IF NOT EXISTS model_attempts(id TEXT PRIMARY KEY,state TEXT NOT NULL,reserved_tokens INTEGER NOT NULL,reserved_cost REAL,input_tokens INTEGER,output_tokens INTEGER,cost REAL,metadata TEXT NOT NULL);`);
    const digest = sha256(JSON.stringify(config));
    if (resumeId && this.get("config_digest") !== digest) throw new Error("Run configuration changed; start a new run rather than silently reusing evidence");
    if (resumeId && this.get("store_schema") !== "2") throw new Error("Unsupported run store schema; preserve this run and start a new one");
    if (!resumeId) {
      this.set("store_schema", "2");
      this.set("config_digest", digest);
      this.set("started_at", new Date().toISOString());
      this.set("mode", "research");
      writeExclusive(join(this.dir, "config.private.json"), JSON.stringify(config, null, 2));
      writeExclusive(join(this.dir, "run.key"), randomBytes(32));
      for (const c of config.cases) this.db.query("INSERT INTO cases(id) VALUES(?)").run(c.id);
    }
    this.key = readFileSync(inside(join(this.dir, "run.key")));
    this.generation = Number(this.get("generation") ?? 0) + 1;
    this.set("generation", String(this.generation));
    this.researcherId = `researcher_${this.id}_${this.generation}`;
    this.validatorId = `validator_${this.id}_${this.generation}`;
    this.set("status", "running");
    this.event(resumeId ? "run_resumed" : "run_started", { configDigest: digest, generation: this.generation, profile: config.profile });
  }
  get(key: string): string | null {
    const row = this.db.query("SELECT value FROM meta WHERE key=?").get(key) as { value: string } | null;
    return row?.value ?? null;
  }
  set(key: string, value: string): void { this.db.query("INSERT INTO meta VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(key, value); }
  event(kind: string, data: unknown): void {
    let eventData = data;
    if (kind === "tool_execution_receipted") {
      if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error("Invalid tool receipt event");
      const entry = data as Record<string, unknown>;
      if (typeof entry.id !== "string" || !/^tool_[0-9a-f]{32}$/.test(entry.id)) throw new Error("Invalid tool receipt event id");
      const path = join(this.dir, "evidence", entry.id, "receipt.json");
      const serialized = readProject(path);
      const receipt = JSON.parse(serialized) as Record<string, unknown>;
      if (receipt.schemaVersion !== 1 || receipt.id !== entry.id || receipt.runId !== this.id || receipt.generation !== this.generation || receipt.role !== "researcher" ||
        ["tool", "role", "toolCallId", "success", "error"].some(field => receipt[field] !== entry[field])) throw new Error("Tool receipt does not match its execution event");
      const receiptSha256 = sha256(serialized);
      if (readProject(join(this.dir, "evidence", entry.id, "receipt.sha256")).trim() !== receiptSha256) throw new Error("Tool receipt checksum mismatch before event recording");
      eventData = { ...entry, receiptSha256 };
    }
    const append = this.db.transaction(() => {
      const previous = this.db.query("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").get() as { hash: string } | null;
      const at = new Date().toISOString();
      const payload = JSON.stringify(eventData);
      const previousHash = previous?.hash ?? "";
      const hash = sha256(JSON.stringify({ at, kind, payload, previousHash }));
      this.db.query("INSERT INTO events(at,kind,data,previous_hash,hash) VALUES(?,?,?,?,?)").run(at, kind, payload, previousHash, hash);
    });
    append.immediate();
  }
  receipt(receipt: Receipt, requestHeaders: Record<string, string>): void {
    const receiptDir = directory(join(this.dir, "evidence", receipt.id));
    const safeHeaders = Object.fromEntries(Object.entries(requestHeaders).map(([key, value]) => [
      key,
      /^(authorization|cookie|proxy-authorization)$/i.test(key) ? `[redacted:${sha256(value).slice(0, 12)}]` : value,
    ]));
    writeExclusive(join(receiptDir, "request.private.json"), JSON.stringify({
      ...receipt.request, url: receipt.url, headers: safeHeaders, credentialRef: receipt.actor.id,
      credentialTag: receipt.actor.credentialTag, representation: receipt.representation,
    }, null, 2));
    writeExclusive(join(receiptDir, "receipt.json"), JSON.stringify(receipt, null, 2));
    this.db.query("INSERT INTO receipts VALUES(?,?,?,?)").run(receipt.id, receipt.role, receipt.phase, JSON.stringify(receipt));
    this.event("http_receipt", { id: receipt.id, role: receipt.role, phase: receipt.phase, status: receipt.status, error: receipt.error, bodySha256: receipt.bodySha256, actor: receipt.actor });
  }
  getReceipt(id: string): Receipt | null {
    const row = this.db.query("SELECT payload FROM receipts WHERE id=?").get(id) as { payload: string } | null;
    return row ? JSON.parse(row.payload) as Receipt : null;
  }
  proposal(proposal: unknown): string {
    const id = newId("candidate");
    this.db.query("INSERT INTO proposals VALUES(?,?)").run(id, JSON.stringify(proposal));
    this.event("candidate_proposed", { id, proposal });
    return id;
  }
  beginCase(caseId: string, phaseId = newId("validation")): { id: string; revision: number } {
    const lease = this.db.transaction(() => {
      const row = this.db.query("SELECT state,revision,lease_id FROM cases WHERE id=?").get(caseId) as { state: string; revision: number; lease_id: string | null } | null;
      if (!row || !["not_attempted", "inconclusive"].includes(row.state)) throw new Error("Case is missing, terminal, or already leased");
      if (row.lease_id) {
        const mutation = this.db.query("SELECT 1 FROM events WHERE kind='target_dispatch_admitted' AND json_extract(data,'$.phase')=? AND json_extract(data,'$.method') NOT IN ('GET','HEAD','OPTIONS') LIMIT 1").get(row.lease_id);
        if (mutation) throw new Error("Unresolved side-effecting case requires operator state reconciliation and a fresh run; blind replay is blocked");
      }
      const revision = row.revision + 1;
      const changed = this.db.query("UPDATE cases SET state='validating',revision=?,lease_id=? WHERE id=? AND revision=? AND state=?").run(revision, phaseId, caseId, row.revision, row.state);
      if (changed.changes !== 1) throw new Error("Stale case revision");
      return { id: phaseId, revision };
    }).immediate();
    this.event("case_leased", { caseId, leaseId: lease.id, revision: lease.revision });
    return lease;
  }
  bindBrowserEvidence(): void {
    if (!this.config.browser) throw new Error("Browser evidence is not approved");
    const previous = this.get("browser_evidence_version");
    if (previous !== null && previous !== "1") throw new Error("Unsupported browser evidence protocol");
    if (this.get("browser_binding_generation") === String(this.generation)) return;
    this.set("browser_evidence_version", "1"); this.set("browser_binding_generation", String(this.generation));
    this.event("browser_protocol_bound", { schemaVersion: 1, runId: this.id, generation: this.generation, source: "contained-browser-with-broker-authority" });
  }
  browserOperations(): Map<string, BrowserOperation> {
    const receipts = new Map((this.db.query("SELECT id,payload FROM receipts").all() as { id: string; payload: string }[]).map(row => [row.id, JSON.parse(row.payload) as Receipt]));
    return loadBrowserOperations({ config: this.config, runId: this.id, events: this.db.query("SELECT seq,kind,data FROM events ORDER BY seq").all() as { seq: number; kind: string; data: string }[], receipts, read: path => readFileSync(inside(join(this.dir, path))), sealed: true });
  }
  browserOperation(operation: BrowserOperation): void {
    if (this.get("status") !== "running" || this.get("browser_binding_generation") !== String(this.generation) || operation.runId !== this.id || operation.generation !== this.generation) throw new Error("Browser operation is outside the live run binding");
    const receipts = new Map((this.db.query("SELECT id,payload FROM receipts").all() as { id: string; payload: string }[]).map(row => [row.id, JSON.parse(row.payload) as Receipt]));
    assertBrowserOperation(operation, this.config, receipts, path => readFileSync(inside(join(this.dir, path))));
    const serialized = JSON.stringify(operation, null, 2);
    writeExclusive(join(this.dir, "evidence", operation.id, "operation.json"), serialized);
    this.event("browser_operation_recorded", { id: operation.id, sha256: sha256(serialized) });
  }
  validation(result: Validation): void {
    if (result.validatedBy !== this.validatorId || result.discoveredBy === result.validatedBy) throw new Error("Invalid independent validator identity");
    const recipe = this.config.cases.find(test => test.id === result.caseId);
    if (!recipe) throw new Error("Validation references an undeclared case");
    if (recipe.kind === "browser-execution" || result.browser) {
      const receipts = new Map((this.db.query("SELECT id,payload FROM receipts").all() as { id: string; payload: string }[]).map(row => [row.id, JSON.parse(row.payload) as Receipt]));
      verifyBrowserValidation(result, recipe, this.config, this.browserOperations(), receipts);
    }
    if (result.verdict === "confirmed") {
      const required = ["positiveControls", "preconditions", "freshActorBinding", "forbiddenEffect", "negativeControls", "completeEvidence"];
      if (required.some(key => result.checks[key] !== true) || new Set(result.receiptIds).size !== result.receiptIds.length || result.receiptIds.length < 3) throw new Error("Confirmed findings require complete distinct proof and all semantic checks");
      for (const id of result.receiptIds) {
        const receipt = this.getReceipt(id);
        if (!receipt || receipt.runId !== this.id || receipt.role !== "validator" || receipt.phase !== result.id || receipt.error) throw new Error("Validation references incomplete or unrelated execution");
      }
    }
    this.db.transaction(() => {
      const state = this.db.query("SELECT state,revision,lease_id FROM cases WHERE id=?").get(result.caseId) as { state: string; revision: number; lease_id: string | null } | null;
      if (!state || state.state !== "validating" || state.revision !== result.caseRevision || state.lease_id !== result.leaseId || result.id !== result.leaseId) throw new Error("Stale or unrelated validation lease");
      this.db.query("INSERT INTO validations VALUES(?,?,?,?)").run(result.id, result.caseId, result.verdict, JSON.stringify(result));
      this.db.query("UPDATE cases SET state=?,validation_id=? WHERE id=? AND revision=? AND lease_id=?").run(result.verdict, result.id, result.caseId, result.caseRevision, result.leaseId);
    }).immediate();
    this.event("validation_recorded", result);
  }
  summary(): Record<string, unknown> {
    const cases = this.db.query("SELECT * FROM cases ORDER BY id").all();
    const validations = (this.db.query("SELECT payload FROM validations ORDER BY rowid").all() as { payload: string }[]).map(r => JSON.parse(r.payload));
    const modelAttempts = this.db.query("SELECT id,state,reserved_tokens,reserved_cost,input_tokens,output_tokens,cost FROM model_attempts ORDER BY rowid").all();
    const observed = this.db.query("SELECT DISTINCT json_extract(payload,'$.request.target') AS target,json_extract(payload,'$.request.path') AS path,json_extract(payload,'$.request.method') AS method,json_extract(payload,'$.actor.id') AS actor,json_extract(payload,'$.actor.tenantId') AS tenant FROM receipts WHERE json_extract(payload,'$.status') IS NOT NULL").all();
    let timeBudget: unknown = null;
    if (this.config.timeBudget) try { timeBudget = JSON.parse(this.get("time_budget") ?? "null"); } catch { /* Retain failed-run reporting when budget state was rejected before dispatch. */ }
    const native = this.get("mode") === "research" && isNativeCodexModel(this.config.model);
    return { schemaVersion: 1, runId: this.id, mode: this.get("mode"), status: this.get("status"), generation: this.generation, profile: this.config.profile, cases, validations, modelAttempts: native ? null : modelAttempts, modelUsage: native ? nativeSummaryUsage(this.db) : modelUsage(this.db), modelAttemptRecords: native ? "sealed-single-authority-export" : "run-local-authority", coverage: { declaredCases: cases.length, observed, exhaustive: false }, artifacts: relative(ROOT, this.dir), targetSourceAvailable: false,
      ...(this.config.timeBudget ? { timeBudget, failureKind: this.get("failure_kind"), cleanupFailureKind: this.get("cleanup_failure_kind") } : {}) };
  }
  finish(requested: RunStatus = "completed"): Record<string, unknown> {
    const open = this.db.query("SELECT COUNT(*) AS n FROM cases WHERE state NOT IN ('confirmed','ruled_out')").get() as { n: number };
    const native = this.get("mode") === "research" && isNativeCodexModel(this.config.model);
    const usage = native ? nativeSummaryUsage(this.db) : modelUsage(this.db);
    const unresolved = !["provider-reported", "not-used"].includes(String(usage.usageCertainty));
    const uncertain = native ? unresolved ? null : 0 : (this.db.query("SELECT COUNT(*) AS n FROM model_attempts WHERE state<>'settled'").get() as { n: number }).n;
    const status = requested === "completed" && (open.n > 0 || unresolved) ? "partial" : requested;
    this.set("status", status);
    this.set("finished_at", new Date().toISOString());
    this.event("run_finished", { status, casesUnresolved: open.n, modelAttemptsUnreconciled: uncertain });
    const summary = this.summary();
    writeJson(join(this.dir, "summary.json"), summary);
    this.seal();
    return summary;
  }
  seal(): void {
    const events = this.db.query("SELECT seq,kind,data,hash FROM events ORDER BY seq").all() as { seq: number; kind: string; data: string; hash: string }[];
    const last = events.at(-1);
    const status = this.get("status");
    if (!last || last.kind !== "run_finished" || !["completed", "partial", "failed"].includes(status ?? "") || JSON.parse(last.data).status !== status) throw new Error("A sealed run requires a terminal event matching its status");
    // Old tool events cannot be given execution-time byte binding after the
    // fact. Preserve legacy reportability across resume instead of claiming an
    // automatic assurance upgrade by snapshotting their current files.
    const legacyToolHistory = events.some(event => event.kind === "tool_execution_receipted" &&
      !Object.hasOwn(JSON.parse(event.data), "receiptSha256"));
    const files: { path: string; bytes: number; sha256: string }[] = [];
    const visit = (dir: string): void => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const path = inside(join(dir, entry.name));
        if (entry.isSymbolicLink()) throw new Error("Evidence contains a symlink");
        if (entry.isDirectory()) visit(path);
        else if (entry.isFile()) { const bytes = readFileSync(path); files.push({ path: relative(this.dir, path), bytes: bytes.length, sha256: sha256(bytes) }); }
      }
    };
    if (existsSync(join(this.dir, "evidence"))) visit(join(this.dir, "evidence"));
    writeJson(join(this.dir, "evidence-manifest.json"), { schemaVersion: legacyToolHistory ? 1 : 2, runId: this.id, generation: this.generation, configDigest: this.get("config_digest"),
      ...(!legacyToolHistory ? { eventSeal: { count: events.length, lastSeq: last.seq, hash: last.hash, status },
        timing: { startedAt: this.get("started_at"), finishedAt: this.get("finished_at") },
        recordsDigest: finishedRunRecordsDigest(this.db) } : {}),
      representation: "Node HTTP observed body/headers, not packet/wire capture; hashes are integrity checks, not signatures", files });
  }
  close(): void {
    try {
      try {
        this.db.exec("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=DELETE");
      } catch (error) {
        if (!error || typeof error !== "object" || Reflect.get(error, "code") !== "SQLITE_BUSY") throw error;
        // Another verifier/fixture may hold a read snapshot. Preserve the WAL
        // sidecars rather than turning a completed run into a cleanup failure.
      }
    } finally {
      this.db.close();
    }
  }
}

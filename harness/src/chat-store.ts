import { Database } from "bun:sqlite";
import { chmodSync, existsSync } from "node:fs";
import { dirname, join, relative, sep, isAbsolute } from "node:path";
import { parseChatBudget, type ChatConfig } from "./chat-config";
import { ModelLedger, modelUsage, type ModelLedgerStore } from "./model-ledger";
import { directory, inside, newId, readProject, sha256, STATE, writeExclusive } from "./paths";
import { canonical } from "./skill-review";
import type { ModelBudget, RunConfig } from "./types";
import { parseConfig } from "./config";

/** Resolve private auth paths without opening or advancing the spending account. */
export function privateChatProfile(config: Pick<ChatConfig, "profileId" | "provider">, options: { create?: boolean } = {}): {
  dir: string; agentDir: string; authFile: string; authLock: string;
} {
  if ((config.provider !== "openai-codex" && config.provider !== "anthropic") || !/^[a-z][a-z0-9-]{0,47}$/.test(config.profileId)) throw new Error("Invalid private chat profile");
  const resolvePath = options.create === false ? inside : directory;
  const dir = resolvePath(join(STATE, "interactive/profiles", config.profileId));
  const agentDir = resolvePath(join(dir, "agent"));
  return { dir, agentDir, authFile: inside(join(agentDir, "auth.db")), authLock: inside(join(agentDir, "auth-operation.lock")) };
}

/** One durable spending account for all native sessions, branches, children and helpers. */
export class ChatAccount implements ModelLedgerStore {
  readonly db: Database;
  readonly dir: string;
  readonly agentDir: string;
  readonly generation: number;
  readonly ledger: ModelLedger;
  private closed = false;
  private historyScope?: { directory: string; assertCurrent(): void };

  constructor(readonly config: ChatConfig) {
    const profile = privateChatProfile(config);
    this.dir = profile.dir;
    this.agentDir = profile.agentDir;
    const path = inside(join(this.dir, "account.sqlite"));
    this.db = new Database(path, { create: true });
    chmodSync(path, 0o600);
    try {
      this.db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY,at TEXT NOT NULL,kind TEXT NOT NULL,data TEXT NOT NULL,previous_hash TEXT NOT NULL,hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS model_attempts(id TEXT PRIMARY KEY,state TEXT NOT NULL,reserved_tokens INTEGER NOT NULL,reserved_cost REAL,input_tokens INTEGER,output_tokens INTEGER,cost REAL,metadata TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS chats(id TEXT PRIMARY KEY,workspace TEXT NOT NULL,worker_digest TEXT NOT NULL,session_file TEXT NOT NULL,created_at TEXT NOT NULL,updated_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS research_approvals(id TEXT PRIMARY KEY,chat_id TEXT NOT NULL REFERENCES chats(id),config_digest TEXT NOT NULL,config_path TEXT NOT NULL,approved_at TEXT NOT NULL,claimed INTEGER NOT NULL DEFAULT 0,run_id TEXT UNIQUE);`);
      for (const suffix of ["-wal", "-shm"]) if (existsSync(`${path}${suffix}`)) chmodSync(`${path}${suffix}`, 0o600);
      this.generation = this.db.transaction(() => {
        const grant = canonical({ provider: config.provider, budget: config.budget });
        const previous = this.get("grant");
        if (previous !== null && previous !== grant) throw new Error("Usage authorization changed; retain this account and explicitly approve a new grant, not an automatic budget reset");
        if (previous === null) this.set("grant", grant);
        const generation = Number(this.get("generation") ?? "0") + 1;
        this.set("generation", String(generation));
        return generation;
      }).immediate();
      this.ledger = new ModelLedger(this, config.budget);
      this.event("interactive_account_opened", { generation: this.generation, provider: config.provider, budget: config.budget });
    } catch (error) { this.db.close(); throw error; }
  }

  get(key: string): string | null {
    return (this.db.query("SELECT value FROM meta WHERE key=?").get(key) as { value: string } | null)?.value ?? null;
  }
  set(key: string, value: string): void {
    this.db.query("INSERT INTO meta VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(key, value);
  }
  event(kind: string, data: unknown): void {
    this.db.transaction(() => appendAccountEvent(this.db, kind, data)).immediate();
  }
  admitHistoryScope(directoryPath: string, assertCurrent: () => void): void {
    assertCurrent();
    const path = inside(directoryPath);
    const rel = relative(join(this.agentDir, 'workbench'), path);
    const parts = rel.split(sep);
    if (isAbsolute(rel) || parts.length !== 4 || !/^[a-f0-9]{64}$/.test(parts[0]!) || parts[1] !== 'epochs' || !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(parts[2]!) || parts[3] !== 'sessions') throw new Error('History scope is not an exact admitted workbench epoch');
    this.historyScope = { directory: path, assertCurrent };
  }
  recordSession(id: string, sessionFile: string, workspace: string): void {
    if (!/^[a-zA-Z0-9_-]{1,128}$/.test(id) || workspace !== this.config.workspace) throw new Error("Session identity or workspace does not match this host");
    const scope = this.historyScope;
    if (!scope) throw new Error('An exact workbench history epoch must be admitted first');
    scope.assertCurrent();
    const path = inside(sessionFile);
    if (dirname(path) !== scope.directory) throw new Error('Native root history must remain in its exact admitted epoch bucket');
    const workerDigest = sha256(canonical(this.config.worker));
    const prior = this.db.query("SELECT workspace,worker_digest,session_file FROM chats WHERE id=?").get(id) as { workspace: string; worker_digest: string; session_file: string } | null;
    if (prior && (prior.workspace !== workspace || prior.worker_digest !== workerDigest || prior.session_file !== path)) throw new Error("A chat session cannot silently change workspace, execution backend or history identity");
    const now = new Date().toISOString();
    this.db.query("INSERT INTO chats VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET updated_at=excluded.updated_at").run(id, workspace, workerDigest, path, now, now);
  }
  sessions(): { id: string; workspace: string; workerDigest: string; sessionFile: string }[] {
    return this.db.query("SELECT id,workspace,worker_digest AS workerDigest,session_file AS sessionFile FROM chats ORDER BY updated_at DESC").all() as { id: string; workspace: string; workerDigest: string; sessionFile: string }[];
  }
  revokeResearchApprovals(chatId: string): void {
    this.db.query('UPDATE research_approvals SET claimed=1 WHERE chat_id=? AND claimed=0 AND run_id IS NULL').run(chatId);
  }

  /** Only the operator-side command calls this; never expose it as a model tool. */
  approveResearch(chatId: string, config: RunConfig): { id: string; configDigest: string; path: string } {
    config = parseConfig(config);
    if (!this.db.query("SELECT 1 FROM chats WHERE id=?").get(chatId)) throw new Error("Unknown approving chat session");
    const id = newId("approval"), serialized = canonical(config), configDigest = sha256(serialized);
    const path = inside(join(this.dir, "approvals", `${id}.json`));
    writeExclusive(path, serialized);
    this.db.query("INSERT INTO research_approvals(id,chat_id,config_digest,config_path,approved_at) VALUES(?,?,?,?,?)").run(id, chatId, configDigest, path, new Date().toISOString());
    this.event("research_scope_approved", { id, chatId, configDigest });
    return { id, configDigest, path };
  }
  claimResearch(id: string): RunConfig {
    return this.db.transaction(() => {
      const row = this.db.query("SELECT config_digest,config_path,claimed FROM research_approvals WHERE id=?").get(id) as { config_digest: string; config_path: string; claimed: number } | null;
      if (!row || row.claimed !== 0) throw new Error("Research approval is missing or already consumed");
      const serialized = readProject(row.config_path);
      if (sha256(serialized) !== row.config_digest) throw new Error("Approved research snapshot changed");
      this.db.query("UPDATE research_approvals SET claimed=1 WHERE id=?").run(id);
      this.event("research_approval_claimed", { id });
      return parseConfig(JSON.parse(serialized));
    }).immediate();
  }
  researchApproval(id: string): { id: string; chatId: string; configDigest: string; claimed: boolean; runId: string | null; config: RunConfig } {
    if (!/^approval_[a-f0-9]{32}$/.test(id)) throw new Error("Invalid research approval identity");
    const row = this.db.query("SELECT chat_id,config_digest,config_path,claimed,run_id FROM research_approvals WHERE id=?").get(id) as { chat_id: string; config_digest: string; config_path: string; claimed: number; run_id: string | null } | null;
    if (!row) throw new Error("Unknown research approval");
    const serialized = readProject(row.config_path);
    if (sha256(serialized) !== row.config_digest) throw new Error("Approved research snapshot changed");
    const config = parseConfig(JSON.parse(serialized));
    if (sha256(canonical(config)) !== row.config_digest) throw new Error("Parsed research configuration differs from its approved snapshot");
    return { id, chatId: row.chat_id, configDigest: row.config_digest, claimed: row.claimed === 1, runId: row.run_id, config };
  }
  researchRun(runId: string): ReturnType<ChatAccount["researchApproval"]> {
    if (!/^run_[a-f0-9]{32}$/.test(runId)) throw new Error("Invalid research run identity");
    const row = this.db.query("SELECT id FROM research_approvals WHERE run_id=?").get(runId) as { id: string } | null;
    if (!row) throw new Error("Research run is not linked to this chat account");
    return this.researchApproval(row.id);
  }
  linkRun(approvalId: string, runId: string): void {
    if (!/^run_[a-f0-9]{32}$/.test(runId)) throw new Error("Invalid research run identity");
    const changed = this.db.query("UPDATE research_approvals SET run_id=? WHERE id=? AND claimed=1 AND run_id IS NULL").run(runId, approvalId);
    if (changed.changes !== 1) throw new Error("Research approval is missing or already consumed");
    this.event("research_run_linked", { approvalId, runId });
  }
  usage(): Record<string, unknown> { return modelUsage(this.db); }
  close(): void { if (!this.closed) { this.closed = true; this.db.close(); } }
}

export interface ChatGrantSnapshot {
  grant: { provider: ChatConfig["provider"]; budget: ModelBudget };
  digest: string;
}
export interface ChatGrantStatus {
  schemaVersion: 1;
  profileId: string;
  accountFile: string;
  configuredStoreRole: "coordination" | "execution-authority";
  generation: number | null;
  current: ChatGrantSnapshot | null;
  proposed: ChatGrantSnapshot;
  usage: Record<string, unknown> | null;
  outputReview: {
    digest: string; error: string | null; retainedUnreconciledAttempts: number;
    violations: { id: string; inputTokens: number | null; outputTokens: number | null; admittedInputTokens: number; admittedOutputTokens: number }[];
  } | null;
  extensionError: string | null;
}

function appendAccountEvent(db: Database, kind: string, data: unknown): string {
  const previous = (db.query("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").get() as { hash: string } | null)?.hash ?? "";
  const at = new Date().toISOString(), payload = JSON.stringify(data);
  const hash = sha256(JSON.stringify({ at, kind, payload, previousHash: previous }));
  db.query("INSERT INTO events(at,kind,data,previous_hash,hash) VALUES(?,?,?,?,?)").run(at, kind, payload, previous, hash);
  return hash;
}

function grantSnapshot(input: unknown): ChatGrantSnapshot {
  if (!input || typeof input !== "object" || Array.isArray(input)) throw new Error("Invalid stored usage grant");
  const raw = input as Record<string, unknown>;
  if (Object.keys(raw).some(key => !["provider", "budget"].includes(key)) || (raw.provider !== "openai-codex" && raw.provider !== "anthropic")) throw new Error("Invalid usage grant provider or fields");
  const grant: ChatGrantSnapshot["grant"] = { provider: raw.provider as ChatConfig["provider"], budget: parseChatBudget(raw.budget) };
  return { grant, digest: sha256(canonical(grant)) };
}

function storedGrant(db: Database): ChatGrantSnapshot {
  const row = db.query("SELECT value FROM meta WHERE key='grant'").get() as { value: string } | null;
  if (!row) throw new Error("Existing account has no stored usage grant");
  const snapshot = grantSnapshot(JSON.parse(row.value));
  if (canonical(snapshot.grant) !== row.value) throw new Error("Stored usage grant is not canonical");
  return snapshot;
}

function grantExtensionError(previous: ChatGrantSnapshot | null, proposed: ChatGrantSnapshot): string | null {
  if (!previous) return "An existing spending account is required; grant approval cannot create or reset one";
  if (previous.grant.provider !== proposed.grant.provider) return "Grant extension cannot change provider";
  const old = previous.grant.budget, next = proposed.grant.budget;
  if (canonical(old.pricing ?? null) !== canonical(next.pricing ?? null)) return "Grant extension cannot change pricing";
  if ((old.maxCostUsd === undefined) !== (next.maxCostUsd === undefined)) return "Grant extension cannot change USD-cap mode";
  for (const key of ["maxRequests", "maxOutputTokens", "maxTotalTokens"] as const) {
    if (next[key] < old[key]) return `Grant extension cannot decrease ${key}`;
  }
  if (old.maxCostUsd !== undefined && (next.maxCostUsd === undefined || next.maxCostUsd < old.maxCostUsd)) return "Grant extension cannot decrease maxCostUsd";
  if (previous.digest === proposed.digest) return "Grant extension must increase at least one limit";
  return null;
}

function grantLocation(config: ChatConfig): Pick<ChatGrantStatus, "profileId" | "accountFile" | "configuredStoreRole"> {
  const profile = privateChatProfile(config, { create: false });
  return { profileId: config.profileId, accountFile: inside(join(profile.dir, "account.sqlite")),
    configuredStoreRole: config.worker.kind === "ssh-linux" ? "coordination" : "execution-authority" };
}

function outputBoundaryReview(db: Database, proposed: ChatGrantSnapshot): ChatGrantStatus["outputReview"] {
  const marker = (db.query("SELECT value FROM meta WHERE key='model_budget_breached'").get() as { value: string } | null)?.value;
  if (marker !== "1") return null;
  const rows = db.query("SELECT id,state,reserved_tokens,input_tokens,output_tokens,metadata FROM model_attempts ORDER BY rowid").all() as {
    id: string; state: string; reserved_tokens: number; input_tokens: number | null; output_tokens: number | null; metadata: string;
  }[];
  const entries = rows.map(row => ({ row, metadata: JSON.parse(row.metadata) as Record<string, any> }));
  const breached = entries.filter(entry => entry.metadata.usageBoundaryViolation === true);
  const violations = breached.map(({ row, metadata }) => ({ id: row.id, inputTokens: row.input_tokens, outputTokens: row.output_tokens,
    admittedInputTokens: metadata.inputTokens as number, admittedOutputTokens: metadata.outputTokens as number }));
  const activeRuns = db.query("SELECT key,value FROM meta WHERE key LIKE 'model_run:%' ORDER BY key").all() as { key: string; value: string }[];
  const latestEvent = (db.query("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").get() as { hash: string } | null)?.hash ?? "";
  let error: string | null = null;
  if (!breached.length) error = "The boundary marker has no provider-reported output overrun to review";
  else if (rows.some(row => row.state === "reserved") || activeRuns.some(row => JSON.parse(row.value).open !== false)) error = "Retire all in-flight attempts and native research grants before output review";
  else if (breached.some(({ row, metadata }) => row.state !== "unreconciled" || metadata.transport !== "native-node-http" ||
    metadata.attribution?.provider !== "openai-codex" || metadata.usageCertainty !== "provider-reported" ||
    ![row.input_tokens, row.output_tokens, metadata.inputTokens, metadata.outputTokens].every(value => Number.isSafeInteger(value) && value >= 0) ||
    row.input_tokens! > metadata.inputTokens || row.output_tokens! <= metadata.outputTokens ||
    !Number.isSafeInteger(row.input_tokens! + row.output_tokens!))) error = "Only complete native provider-reported output-only overruns can be reviewed";
  else if (violations.some(row => row.outputTokens! > proposed.grant.budget.maxOutputTokens)) error = "The proposed output reservation does not cover the observed overrun";
  const tokens = rows.reduce((sum, row) => sum + (row.state === "settled" ? Number(row.input_tokens) + Number(row.output_tokens) : row.reserved_tokens), 0);
  if (!error && (!Number.isSafeInteger(tokens) || tokens > proposed.grant.budget.maxTotalTokens || rows.length > proposed.grant.budget.maxRequests)) error = "The proposed cumulative grant does not cover retained usage and reservations";
  const digest = sha256(canonical({ kind: "native-output-boundary-review", proposed: proposed.digest, latestEvent, activeRuns,
    rows: rows.map(row => ({ ...row, metadata: sha256(row.metadata) })) }));
  return { digest, error, violations, retainedUnreconciledAttempts: rows.filter(row => row.state === "unreconciled").length };
}

function grantStatus(db: Database | null, config: ChatConfig): ChatGrantStatus {
  const proposed = grantSnapshot({ provider: config.provider, budget: config.budget });
  const current = db ? storedGrant(db) : null;
  const rawGeneration = db ? ((db.query("SELECT value FROM meta WHERE key='generation'").get() as { value: string } | null)?.value ?? null) : null;
  const generation = rawGeneration === null ? null : Number(rawGeneration);
  if (db && (!Number.isSafeInteger(generation) || Number(generation) < 1)) throw new Error("Existing spending generation is invalid");
  return { schemaVersion: 1, ...grantLocation(config), generation, current, proposed,
    usage: db ? modelUsage(db) : null, outputReview: db ? outputBoundaryReview(db, proposed) : null, extensionError: grantExtensionError(current, proposed) };
}

/** Offline inspection: no ChatAccount construction, profile creation, event or generation advance. */
export function readChatGrantStatus(config: ChatConfig): ChatGrantStatus {
  const { accountFile } = grantLocation(config);
  if (!existsSync(accountFile)) return grantStatus(null, config);
  const db = new Database(accountFile, { readonly: true });
  try {
    db.exec("PRAGMA query_only=ON");
    return db.transaction(() => grantStatus(db, config)).deferred();
  } finally { db.close(); }
}

/** Operator-side CLI only; never expose this function as a model tool or ledger RPC. */
export function approveChatGrantExtension(config: ChatConfig, expectedOldDigest: string, proposedNewDigest: string, expectedOutputReviewDigest?: string): {
  profileId: string; accountFile: string; configuredStoreRole: ChatGrantStatus["configuredStoreRole"]; generation: number; previousGrantDigest: string; grantDigest: string; approvalEventHash: string;
} {
  if (typeof expectedOldDigest !== "string" || typeof proposedNewDigest !== "string" || !/^[a-f0-9]{64}$/.test(expectedOldDigest) || !/^[a-f0-9]{64}$/.test(proposedNewDigest)) throw new Error("Grant approval requires exact lowercase SHA-256 digests");
  const location = grantLocation(config);
  if (!existsSync(location.accountFile)) throw new Error("Existing spending account is missing; approval cannot create or reset it");
  const proposed = grantSnapshot({ provider: config.provider, budget: config.budget });
  if (proposed.digest !== proposedNewDigest) throw new Error("The proposed grant digest differs from the selected configuration");
  const db = new Database(location.accountFile, { readwrite: true, create: false });
  try {
    db.exec("PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000");
    return db.transaction(() => {
      const before = grantStatus(db, config);
      const current = before.current;
      if (!current || before.generation === null) throw new Error("Existing spending account is missing its grant or generation");
      if (current.digest !== expectedOldDigest) throw new Error("Stale expected-old grant digest; inspect and approve the current grant explicitly");
      if (before.proposed.digest !== proposedNewDigest) throw new Error("The proposed grant digest changed");
      if (before.extensionError) throw new Error(before.extensionError);
      if (before.outputReview) {
        if (expectedOutputReviewDigest !== before.outputReview.digest) throw new Error("Explicit current output-review digest is required; inspect the current boundary snapshot");
        if (before.outputReview.error) throw new Error(before.outputReview.error);
      } else if (expectedOutputReviewDigest !== undefined) throw new Error("No output boundary violation requires this review");
      const next = canonical(before.proposed.grant), previous = canonical(current.grant);
      const changed = db.query("UPDATE meta SET value=? WHERE key='grant' AND value=?").run(next, previous);
      if (changed.changes !== 1) throw new Error("Stale usage grant; no extension was approved");
      if (before.outputReview && db.query("UPDATE meta SET value='0' WHERE key='model_budget_breached' AND value='1'").run().changes !== 1) throw new Error("Output boundary marker changed during approval");
      const approvalEventHash = appendAccountEvent(db, "interactive_grant_extended", {
        profileId: config.profileId, generation: before.generation, expectedOldDigest, proposedNewDigest,
        previousGrant: current.grant, grant: before.proposed.grant,
        ...(before.outputReview ? { outputReview: before.outputReview, policy: "Retain every attempt, reservation and unknown usage; no replay or retrospective run acceptance" } : {}),
      });
      return { ...location, generation: before.generation,
        previousGrantDigest: expectedOldDigest, grantDigest: proposedNewDigest, approvalEventHash };
    }).immediate();
  } finally { db.close(); }
}

import type { Database } from "bun:sqlite";
import { newId } from "./paths";
import type { ModelBudget } from "./types";
import { canonical } from "./skill-review";

export class ModelAdmissionError extends Error {}
interface Totals { attempts: number; tokens: number; cost: number; unknown: number }

export interface ModelLedgerStore {
  readonly db: Database;
  readonly generation: number;
  get(key: string): string | null;
  set(key: string, value: string): void;
  event(kind: string, data: unknown): void;
}

export interface ModelAttemptAttribution {
  chatId?: string;
  runId?: string;
  runGeneration?: number;
  /** Opaque host-owned generation IDs, never model-selected task names. */
  agentId?: string;
  parentAgentId?: string;
  sessionId?: string;
  parentSessionId?: string;
  provider?: string;
  nativeInvocationId?: string;
  purposeSource?: "native-callsite" | "unknown";
  modelGrantRevision?: number;
}

export interface ModelAttemptInput {
  inputTokens: number;
  outputTokens: number;
  purpose: string;
  model: string;
  attribution?: ModelAttemptAttribution;
  transport?: "native-node-http" | "injected-host-fixture";
}

export interface ModelAttemptUsage {
  inputTokens: number;
  outputTokens: number;
  providerRequestId?: string | null;
}
export interface ModelUsageAuthority {
  reserve(input: ModelAttemptInput): { id: string } | Promise<{ id: string }>;
  settle(id: string, usage: ModelAttemptUsage): void | Promise<void>;
  unreconciled(id: string, reason: string, detail?: Record<string, unknown>): void | Promise<void>;
  stateOf(id: string): string | undefined | Promise<string | undefined>;
}

export const MAX_MODEL_AUTHORITY_MESSAGE_BYTES = 512 * 1024;
export interface ModelRunGrant {
  schemaVersion: 1;
  runId: string; chatId: string; approvalId: string; authProfileId: string; authAccountTag: string;
  configDigest: string; approvedConfigDigest: string;
  provider: "openai-codex" | "anthropic"; model: string; timeoutMs: number;
  budget: { maxRequests: number; maxOutputTokens: number; maxTotalTokens: number };
}
export interface ModelAttemptRecord {
  id: string; state: "reserved" | "settled" | "unreconciled";
  reserved_tokens: number; reserved_cost: number | null;
  input_tokens: number | null; output_tokens: number | null; cost: number | null; metadata: string;
}
export interface ModelRunSnapshot {
  schemaVersion: 1; source: "single-usage-authority-export"; authorityId: string;
  grant: ModelRunGrant; generation: number; closed: boolean; attempts: ModelAttemptRecord[];
}
export interface ModelRunAuthority extends ModelUsageAuthority {
  openRun(grant: ModelRunGrant, generation: number): void | Promise<void>;
  readRun(runId: string, generation: number): ModelRunSnapshot | Promise<ModelRunSnapshot>;
  closeRun(runId: string, generation: number): ModelRunSnapshot | Promise<ModelRunSnapshot>;
}
/** Narrow the existing object; never construct another ledger or reservation. */
export function requireModelRunAuthority(authority: ModelUsageAuthority): ModelRunAuthority {
  const value = authority as ModelUsageAuthority & Partial<ModelRunAuthority>;
  if (typeof value.openRun !== "function" || typeof value.readRun !== "function" || typeof value.closeRun !== "function") throw new ModelAdmissionError("Existing usage authority lacks research-run capability");
  return value as ModelRunAuthority;
}
interface ModelRunState { grant: ModelRunGrant; generation: number; open: boolean }
function modelObject(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new ModelAdmissionError("Invalid native authority data");
  return value as Record<string, unknown>;
}
export function parseModelRunGrant(input: unknown): ModelRunGrant {
  const g = modelObject(input), b = modelObject(g.budget);
  if (g.schemaVersion !== 1 || Object.keys(g).some(key => !["schemaVersion", "runId", "chatId", "approvalId", "authProfileId", "authAccountTag", "configDigest", "approvedConfigDigest", "provider", "model", "timeoutMs", "budget"].includes(key)) ||
      typeof g.runId !== "string" || !/^run_[a-f0-9]{32}$/.test(g.runId) || typeof g.chatId !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(g.chatId) ||
      typeof g.approvalId !== "string" || !/^approval_[a-f0-9]{32}$/.test(g.approvalId) || typeof g.authProfileId !== "string" || !/^[a-z][a-z0-9-]{0,47}$/.test(g.authProfileId) ||
      [g.authAccountTag, g.configDigest, g.approvedConfigDigest].some(value => typeof value !== "string" || !/^[a-f0-9]{64}$/.test(value)) ||
      (g.provider !== "openai-codex" && g.provider !== "anthropic") || typeof g.model !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(g.model) ||
      !Number.isSafeInteger(g.timeoutMs) || Number(g.timeoutMs) < 1 || Number(g.timeoutMs) > 300000 ||
      Object.keys(b).some(key => !["maxRequests", "maxOutputTokens", "maxTotalTokens"].includes(key)) ||
      [b.maxRequests, b.maxOutputTokens, b.maxTotalTokens].some(value => !Number.isSafeInteger(value) || Number(value) < 1) ||
      Number(b.maxRequests) > 32 || Number(b.maxOutputTokens) > Number(b.maxTotalTokens)) throw new ModelAdmissionError("Invalid native research usage grant");
  return JSON.parse(canonical(g)) as ModelRunGrant;
}
export function validateModelRunSnapshot(input: unknown): ModelRunSnapshot {
  const s = modelObject(input), grant = parseModelRunGrant(s.grant);
  if (s.schemaVersion !== 1 || s.source !== "single-usage-authority-export" ||
      Object.keys(s).some(key => !["schemaVersion", "source", "authorityId", "grant", "generation", "closed", "attempts"].includes(key)) ||
      typeof s.authorityId !== "string" || !/^authority_[a-f0-9]{32}$/.test(s.authorityId) || !Number.isSafeInteger(s.generation) || Number(s.generation) < 1 ||
      typeof s.closed !== "boolean" || !Array.isArray(s.attempts) || s.attempts.length > grant.budget.maxRequests) throw new ModelAdmissionError("Invalid native authority export");
  const ids = new Set<string>();
  for (const item of s.attempts) {
    const row = modelObject(item);
    if (typeof row.id !== "string" || !/^attempt_[a-f0-9]{32}$/.test(row.id) || ids.has(row.id) || (row.state !== "reserved" && row.state !== "settled" && row.state !== "unreconciled") ||
        Object.keys(row).some(key => !["id", "state", "reserved_tokens", "reserved_cost", "input_tokens", "output_tokens", "cost", "metadata"].includes(key)) ||
        !Number.isSafeInteger(row.reserved_tokens) || Number(row.reserved_tokens) < 0 || row.reserved_cost !== null || row.cost !== null ||
        [row.input_tokens, row.output_tokens].some(value => value !== null && (!Number.isSafeInteger(value) || Number(value) < 0)) ||
        (row.input_tokens === null) !== (row.output_tokens === null) || typeof row.metadata !== "string" || Buffer.byteLength(row.metadata) > 4096) throw new ModelAdmissionError("Invalid native authority attempt");
    ids.add(row.id);
    const m = modelObject(JSON.parse(row.metadata)), a = modelObject(m.attribution);
    if (a.chatId !== grant.chatId || a.runId !== grant.runId || a.provider !== grant.provider || m.model !== grant.model ||
        !Number.isSafeInteger(a.runGeneration) || Number(a.runGeneration) < 1 || Number(a.runGeneration) > Number(s.generation) ||
        !Number.isSafeInteger(a.modelGrantRevision) || Number(a.modelGrantRevision) < 1 ||
        typeof a.agentId !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(a.agentId) ||
        typeof a.nativeInvocationId !== "string" || !/^[a-f0-9-]{36}$/i.test(a.nativeInvocationId) ||
        (a.purposeSource !== "native-callsite" && a.purposeSource !== "unknown") ||
        typeof m.purpose !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(m.purpose) ||
        !Number.isSafeInteger(m.inputTokens) || Number(m.inputTokens) < 0 || !Number.isSafeInteger(m.outputTokens) || Number(m.outputTokens) < 0 ||
        Number(m.outputTokens) > grant.budget.maxOutputTokens || !Number.isSafeInteger(Number(m.inputTokens) + Number(m.outputTokens)) ||
        (m.transport !== "native-node-http" && m.transport !== "injected-host-fixture") || m.pricing !== null || m.pricingKnown !== false) throw new ModelAdmissionError("Native authority attempt exceeds its frozen grant");
    if (Number(row.reserved_tokens) < Number(m.inputTokens) + Number(m.outputTokens) ||
        row.state === "reserved" && row.input_tokens !== null) throw new ModelAdmissionError("Native attempt changed its original reservation");
    if (row.state === "settled" && (row.input_tokens === null || m.usageCertainty !== "provider-reported" || m.usageBoundaryViolation !== false)) throw new ModelAdmissionError("Settled native attempt lacks real usage");
    if (row.input_tokens !== null) {
      const actual = Number(row.input_tokens) + Number(row.output_tokens);
      if (!Number.isSafeInteger(actual) || Number(row.reserved_tokens) < actual || m.usageCertainty !== "provider-reported" ||
          (Number(row.input_tokens) > Number(m.inputTokens) || Number(row.output_tokens) > Number(m.outputTokens)) && (row.state !== "unreconciled" || m.usageBoundaryViolation !== true)) throw new ModelAdmissionError("Native usage overrun was not retained truthfully");
    }
  }
  return JSON.parse(canonical(s)) as ModelRunSnapshot;
}
export function summarizeModelAttempts(rows: readonly ModelAttemptRecord[]): Record<string, unknown> {
  let input = 0, output = 0, held = 0, knownCost = 0, unknownCost = 0, unresolved = 0;
  for (const row of rows) { input += row.input_tokens ?? 0; output += row.output_tokens ?? 0; knownCost += row.cost ?? 0;
    if (row.cost === null) unknownCost++; if (row.state !== "settled") { unresolved++; held += row.reserved_tokens; } }
  return { admittedAttempts: rows.length, observedInputTokens: input, observedOutputTokens: output, heldReservationTokens: held,
    usageCertainty: unresolved ? "partial-or-unknown" : rows.length ? "provider-reported" : "not-used",
    totalCostUsd: unknownCost ? null : knownCost, observedKnownCostUsd: knownCost, costUnknownAttempts: unknownCost,
    costCertainty: unknownCost ? "unknown-price-or-usage" : rows.length ? "configured-price" : "not-used" };
}

/** Reservations include every unresolved physical attempt, across restarts. */
export class ModelLedger implements ModelRunAuthority {
  private readonly budget: ModelBudget;
  constructor(private readonly store: ModelLedgerStore, budget: ModelBudget) {
    this.budget = Object.freeze({ ...budget, ...(budget.pricing ? { pricing: Object.freeze({ ...budget.pricing }) } : {}) });
  }

  private nativeRun(runId: string, generation?: number): ModelRunState {
    if (!/^run_[a-f0-9]{32}$/.test(runId)) throw new ModelAdmissionError("Invalid native run identity");
    const encoded = this.store.get(`model_run:${runId}`);
    if (!encoded) throw new ModelAdmissionError("Native run has no authority grant");
    const value = modelObject(JSON.parse(encoded)), grant = parseModelRunGrant(value.grant);
    if (grant.runId !== runId || !Number.isSafeInteger(value.generation) || Number(value.generation) < 1 || typeof value.open !== "boolean" ||
        Object.keys(value).some(key => !["grant", "generation", "open"].includes(key)) || generation !== undefined && generation !== value.generation) throw new ModelAdmissionError("Stale native run usage generation");
    return { grant, generation: Number(value.generation), open: value.open };
  }
  openRun(input: ModelRunGrant, generation: number): void {
    const grant = parseModelRunGrant(input);
    if (!Number.isSafeInteger(generation) || generation < 1 || grant.budget.maxRequests > this.budget.maxRequests ||
        grant.budget.maxOutputTokens > this.budget.maxOutputTokens || grant.budget.maxTotalTokens > this.budget.maxTotalTokens) throw new ModelAdmissionError("Research sublimit exceeds the existing account grant");
    this.store.db.transaction(() => {
      const previous = this.store.get(`model_run:${grant.runId}`);
      if (previous) { const state = this.nativeRun(grant.runId);
        if (state.open) throw new ModelAdmissionError("Previous native run generation must be closed before resume");
        if (canonical(state.grant) !== canonical(grant) || generation !== state.generation + 1) throw new ModelAdmissionError("Native grant or generation changed");
      } else if (generation !== 1) throw new ModelAdmissionError("A missing native authority cannot mint a resume grant");
      if (!this.store.get("model_usage_authority_id")) this.store.set("model_usage_authority_id", newId("authority"));
      this.store.set(`model_run:${grant.runId}`, canonical({ grant, generation, open: true }));
      this.store.event("native_research_usage_opened", { runId: grant.runId, generation, grant });
    }).immediate();
  }
  readRun(runId: string, generation: number): ModelRunSnapshot {
    return this.store.db.transaction(() => {
      const state = this.nativeRun(runId, generation), authorityId = this.store.get("model_usage_authority_id");
      if (!authorityId) throw new ModelAdmissionError("Missing usage authority identity");
      const attempts = this.store.db.query("SELECT * FROM model_attempts WHERE json_extract(metadata,'$.attribution.runId')=? ORDER BY rowid").all(runId);
      return validateModelRunSnapshot({ schemaVersion: 1, source: "single-usage-authority-export", authorityId,
        grant: state.grant, generation: state.generation, closed: !state.open, attempts });
    }).deferred();
  }
  closeRun(runId: string, generation: number): ModelRunSnapshot {
    return this.store.db.transaction(() => {
      const state = this.nativeRun(runId, generation);
      if (state.open) { this.store.set(`model_run:${runId}`, canonical({ ...state, open: false })); this.store.event("native_research_usage_closed", { runId, generation }); }
      return this.readRun(runId, generation);
    }).immediate();
  }

  heldReservations(): { tokens: number; cost: number | null; count: number } {
    const row = this.store.db.query("SELECT COUNT(*) AS count,COALESCE(SUM(reserved_tokens),0) AS tokens,COALESCE(SUM(reserved_cost),0) AS cost,COALESCE(SUM(reserved_cost IS NULL),0) AS unknown FROM model_attempts WHERE state<>'settled'").get() as Totals & { count: number };
    return { tokens: row.tokens, cost: row.unknown ? null : row.cost, count: row.count };
  }
  reserve(input: ModelAttemptInput): { id: string } {
    const model = this.budget;
    if (![input.inputTokens, input.outputTokens].every(value => Number.isSafeInteger(value) && value >= 0) ||
      input.outputTokens > model.maxOutputTokens) throw new ModelAdmissionError("Invalid model token reservation");
    return this.store.db.transaction(() => {
      if (this.store.get("model_budget_breached") === "1") throw new ModelAdmissionError("A prior provider usage boundary violation blocks further attempts");
      const totals = this.store.db.query("SELECT COUNT(*) AS attempts,COALESCE(SUM(CASE WHEN state='settled' THEN input_tokens+output_tokens ELSE reserved_tokens END),0) AS tokens,COALESCE(SUM(CASE WHEN state='settled' THEN cost ELSE reserved_cost END),0) AS cost,COALESCE(SUM(CASE WHEN state='settled' THEN cost IS NULL ELSE reserved_cost IS NULL END),0) AS unknown FROM model_attempts").get() as Totals;
      const attribution = input.attribution;
      if (attribution?.runId !== undefined) {
        if (!Number.isSafeInteger(attribution.runGeneration) || Number(attribution.runGeneration) < 1) throw new ModelAdmissionError("Native reservation requires its run generation");
        const state = this.nativeRun(attribution.runId, attribution.runGeneration), grant = state.grant;
        if (!state.open || attribution.chatId !== grant.chatId || attribution.provider !== grant.provider || input.model !== grant.model) throw new ModelAdmissionError("Native attribution is outside its active grant");
        const used = this.store.db.query("SELECT COUNT(*) AS attempts,COALESCE(SUM(CASE WHEN state='settled' THEN input_tokens+output_tokens ELSE reserved_tokens END),0) AS tokens FROM model_attempts WHERE json_extract(metadata,'$.attribution.runId')=?").get(attribution.runId) as { attempts: number; tokens: number };
        if (used.attempts >= grant.budget.maxRequests || input.outputTokens > grant.budget.maxOutputTokens ||
            !Number.isSafeInteger(used.tokens + input.inputTokens + input.outputTokens) || used.tokens + input.inputTokens + input.outputTokens > grant.budget.maxTotalTokens) throw new ModelAdmissionError("Native research model sublimit exhausted");
      }
      const tokens = input.inputTokens + input.outputTokens;
      const pricing = input.attribution?.provider === "openai-codex" ? undefined : model.pricing;
      const cost = pricing ? (input.inputTokens * pricing.inputPerMillion + input.outputTokens * pricing.outputPerMillion) / 1_000_000 : null;
      if (cost !== null && !Number.isFinite(cost)) throw new ModelAdmissionError("Configured model pricing exceeds representable cost");
      if (totals.attempts >= model.maxRequests) throw new ModelAdmissionError("Model request budget exhausted");
      if (!Number.isSafeInteger(tokens) || tokens + totals.tokens > model.maxTotalTokens) throw new ModelAdmissionError("Model token budget exhausted");
      if (model.maxCostUsd !== undefined && (cost === null || totals.unknown > 0 || !Number.isFinite(cost) || totals.cost + cost > model.maxCostUsd)) throw new ModelAdmissionError("Model cost budget is exhausted or cannot be reconciled");
      const id = newId("attempt");
      const metadata = { ...input, generation: this.store.generation, pricing: pricing ?? null, pricingKnown: cost !== null, reservationBasis: "utf8-bytes-plus-chat-framing-and-output-cap", reservedAt: new Date().toISOString() };
      this.store.db.query("INSERT INTO model_attempts VALUES(?,?,?,?,?,?,?,?)").run(id, "reserved", tokens, cost, null, null, null, JSON.stringify(metadata));
      this.store.event("model_attempt_reserved", { id, reservedTokens: tokens, reservedCost: cost, ...metadata });
      return { id };
    }).immediate();
  }
  settle(id: string, usage: ModelAttemptUsage): void {
    if (![usage.inputTokens, usage.outputTokens].every(value => Number.isSafeInteger(value) && value >= 0)) throw new ModelAdmissionError("Provider usage is not nonnegative integer token counts");
    let violation = false;
    this.store.db.transaction(() => {
      const row = this.store.db.query("SELECT state,reserved_tokens,reserved_cost,metadata FROM model_attempts WHERE id=?").get(id) as { state: string; reserved_tokens: number; reserved_cost: number | null; metadata: string } | null;
      if (!row || row.state !== "reserved") throw new ModelAdmissionError("Model attempt is missing or already reconciled");
      const metadata = JSON.parse(row.metadata) as ModelAttemptInput & { pricing?: ModelBudget["pricing"] | null };
      const actualTokens = usage.inputTokens + usage.outputTokens;
      // The attempt owns its price, even after a chat model/profile switch.
      // Pre-interactive run ledgers have no price snapshot and retain their pinned run price.
      const pricing = Object.hasOwn(metadata, "pricing") ? metadata.pricing : this.budget.pricing;
      const cost = pricing ? (usage.inputTokens * pricing.inputPerMillion + usage.outputTokens * pricing.outputPerMillion) / 1_000_000 : null;
      violation = usage.inputTokens > metadata.inputTokens || usage.outputTokens > metadata.outputTokens || !Number.isSafeInteger(actualTokens);
      this.store.db.query("UPDATE model_attempts SET state=?,reserved_tokens=?,reserved_cost=?,input_tokens=?,output_tokens=?,cost=?,metadata=? WHERE id=?").run(
        violation ? "unreconciled" : "settled", Math.max(row.reserved_tokens, actualTokens), cost === null ? row.reserved_cost : Math.max(row.reserved_cost ?? cost, cost), usage.inputTokens, usage.outputTokens, cost,
        JSON.stringify({ ...metadata, providerRequestId: usage.providerRequestId ?? null, usageCertainty: "provider-reported", costCertainty: cost === null ? "unknown-price" : "configured-price", usageBoundaryViolation: violation, settledAt: new Date().toISOString() }), id,
      );
      if (violation) this.store.set("model_budget_breached", "1");
      this.store.event(violation ? "model_usage_boundary_violation" : "model_attempt_settled", { id, ...usage, cost, usageCertainty: "provider-reported", costCertainty: cost === null ? "unknown-price" : "configured-price" });
    }).immediate();
    if (violation) throw new ModelAdmissionError("Provider usage exceeded its admitted bound; no further attempt is allowed");
  }
  unreconciled(id: string, reason: string, detail: Record<string, unknown> = {}): void {
    this.store.db.transaction(() => {
      const row = this.store.db.query("SELECT metadata FROM model_attempts WHERE id=? AND state='reserved'").get(id) as { metadata: string } | null;
      if (!row) return;
      const existing = JSON.parse(row.metadata) as Record<string, unknown>;
      this.store.db.query("UPDATE model_attempts SET state='unreconciled',metadata=? WHERE id=? AND state='reserved'").run(
        JSON.stringify({ ...detail, ...existing, unreconciledReason: reason, unreconciledAt: new Date().toISOString() }), id,
      );
      this.store.event("model_attempt_unreconciled", { id, reason, ...detail });
    }).immediate();
  }
  stateOf(id: string): string | undefined {
    return (this.store.db.query("SELECT state FROM model_attempts WHERE id=?").get(id) as { state: string } | null)?.state;
  }
}

export function modelUsage(db: Database): Record<string, unknown> {
  const row = db.query("SELECT COUNT(*) AS attempts,COALESCE(SUM(input_tokens),0) AS input_tokens,COALESCE(SUM(output_tokens),0) AS output_tokens,COALESCE(SUM(state<>'settled'),0) AS unresolved,COALESCE(SUM(CASE WHEN state<>'settled' THEN reserved_tokens ELSE 0 END),0) AS held_tokens,COALESCE(SUM(cost IS NULL),0) AS unknown_cost,COALESCE(SUM(cost),0) AS known_cost FROM model_attempts").get() as { attempts: number; input_tokens: number; output_tokens: number; unresolved: number; held_tokens: number; unknown_cost: number; known_cost: number };
  return { admittedAttempts: row.attempts, observedInputTokens: row.input_tokens, observedOutputTokens: row.output_tokens, heldReservationTokens: row.held_tokens, usageCertainty: row.unresolved ? "partial-or-unknown" : row.attempts ? "provider-reported" : "not-used", totalCostUsd: row.unknown_cost ? null : row.known_cost, observedKnownCostUsd: row.known_cost, costUnknownAttempts: row.unknown_cost, costCertainty: row.unknown_cost ? "unknown-price-or-usage" : row.attempts ? "configured-price" : "not-used" };
}

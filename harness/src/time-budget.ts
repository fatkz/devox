import { AsyncLocalStorage } from "node:async_hooks";
import type { RunStore } from "./store";
import type { RequestSpec, Role } from "./types";
import { newId } from "./paths";
import { canonical } from "./skill-review";

export interface TimeBudgetConfig { schemaVersion: 1; maxSeconds: number; cleanupSeconds: number }
export interface BudgetClock { wallNow(): number; monotonicNow(): number }
export interface BudgetWindow { timeoutMs: number; signal: AbortSignal; check(): number; dispose(): void }
export type TimeBudgetErrorCode = "exhausted" | "clock-regressed" | "clock-invalid" | "cleanup-denied" | "closed" | "invalid-state" | "invalid-config";
export class TimeBudgetError extends Error {
  constructor(readonly code: TimeBudgetErrorCode, message = "Run time budget rejected the operation") { super(message); this.name = "TimeBudgetError"; }
}
export interface TimeBudgetSnapshot {
  schemaVersion: 1; runId: string; generation: number; maxSeconds: number; cleanupSeconds: number;
  startedWallMs: number; deadlineWallMs: number; remainingMs: number; lastWallMs: number; mainClosed: boolean;
  clockFault: "clock-regressed" | "clock-invalid" | null;
  stop: { code: "exhausted" | "clock-regressed" | "clock-invalid"; scope: "work" | "cleanup"; generation: number; observedWallMs: number } | null;
  cleanup: { intentId: string; generation: number; startedWallMs: number; deadlineWallMs: number; remainingMs: number; status: "active" | "closed" | "interrupted" } | null;
}
interface CleanupGrant { budget: RunTimeBudget; generation: number; token: object }
interface ManagedWindow { abort: (reason: TimeBudgetError) => void; dispose: () => void; cleanup: boolean }
const cleanupContext = new AsyncLocalStorage<CleanupGrant>();
const instances = new WeakMap<RunStore, { budget: RunTimeBudget; clock: BudgetClock }>();
const defaultClock: BudgetClock = { wallNow: () => Date.now(), monotonicNow: () => performance.now() };
const KEY = "time_budget";
const finiteTime = (value: unknown): value is number => typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= Number.MAX_SAFE_INTEGER;
const exactRequest = (request: RequestSpec): string => canonical({ ...request, method: request.method ?? "GET" });

/** Host-owned elapsed-time admission. Local clocks are not remote attestation. */
export class RunTimeBudget {
  #state: TimeBudgetSnapshot;
  #lastMono: number;
  #anchorMono: number;
  #anchorWall: number;
  #chargedElapsed = 0;
  #closed = false;
  #grant: CleanupGrant | null = null;
  #windows = new Set<ManagedWindow>();
  #stopping = new Set<"work" | "cleanup">();
  constructor(private readonly store: RunStore, private readonly config: TimeBudgetConfig, private readonly clock: BudgetClock = defaultClock) {
    if (config.schemaVersion !== 1 || !Number.isInteger(config.maxSeconds) || config.maxSeconds < 1 || config.maxSeconds > 86400 || !Number.isInteger(config.cleanupSeconds) || config.cleanupSeconds < 0 || config.cleanupSeconds > 60 || config.cleanupSeconds > 0 && !store.config.labReset) throw new TimeBudgetError("invalid-config", "Invalid run time budget configuration");
    if (!this.#running()) throw new TimeBudgetError("closed", "A time budget can only bind a running run");
    const now = this.#readClock(); this.#lastMono = this.#anchorMono = now.mono; this.#anchorWall = now.wall;
    const previous = store.get(KEY);
    if (previous) {
      let state: TimeBudgetSnapshot; try { state = JSON.parse(previous); } catch { throw new TimeBudgetError("invalid-state", "Stored run time budget is malformed"); }
      const numbers = [state.startedWallMs, state.deadlineWallMs, state.remainingMs, state.lastWallMs];
      if (state.schemaVersion !== 1 || state.runId !== store.id || state.maxSeconds !== config.maxSeconds || state.cleanupSeconds !== config.cleanupSeconds || !Number.isInteger(state.generation) || state.generation < 1 || state.generation > store.generation || numbers.some(value => !finiteTime(value)) || state.deadlineWallMs !== state.startedWallMs + config.maxSeconds * 1000 || state.remainingMs > config.maxSeconds * 1000 || state.lastWallMs < state.startedWallMs || typeof state.mainClosed !== "boolean" || ![null, "clock-regressed", "clock-invalid"].includes(state.clockFault)) throw new TimeBudgetError("invalid-state", "Stored run time budget does not match this run");
      if (state.stop !== null && (!state.stop || !["exhausted", "clock-regressed", "clock-invalid"].includes(state.stop.code) || !["work", "cleanup"].includes(state.stop.scope) || !Number.isInteger(state.stop.generation) || state.stop.generation < 1 || state.stop.generation > store.generation || !finiteTime(state.stop.observedWallMs) || state.stop.observedWallMs < state.startedWallMs || state.stop.observedWallMs > state.lastWallMs)) throw new TimeBudgetError("invalid-state", "Stored run time budget stop is invalid");
      if (state.cleanup && (!/^cleanup_[a-f0-9]{32}$/.test(state.cleanup.intentId) || !Number.isInteger(state.cleanup.generation) || state.cleanup.generation < 1 || state.cleanup.generation > store.generation || ![state.cleanup.startedWallMs, state.cleanup.deadlineWallMs, state.cleanup.remainingMs].every(finiteTime) || state.cleanup.startedWallMs < state.startedWallMs || state.cleanup.deadlineWallMs !== state.deadlineWallMs + config.cleanupSeconds * 1000 || !["active", "closed", "interrupted"].includes(state.cleanup.status) || !state.mainClosed || state.cleanup.remainingMs > (config.maxSeconds + config.cleanupSeconds) * 1000)) throw new TimeBudgetError("invalid-state", "Stored cleanup intent is invalid");
      this.#state = state;
      if (state.clockFault) throw new TimeBudgetError(state.clockFault, "Run time budget previously observed an invalid clock");
      state.generation = store.generation;
      if (now.wall < state.lastWallMs) this.#fault("clock-regressed");
      const gap = now.wall - state.lastWallMs;
      state.remainingMs = Math.max(0, Math.min(state.remainingMs - gap, state.deadlineWallMs - now.wall));
      state.lastWallMs = now.wall; state.generation = store.generation;
      if (state.cleanup) { state.cleanup.remainingMs = 0; if (state.cleanup.status === "active") state.cleanup.status = "interrupted"; }
    } else {
      this.#state = { schemaVersion: 1, runId: store.id, generation: store.generation, maxSeconds: config.maxSeconds, cleanupSeconds: config.cleanupSeconds,
        startedWallMs: now.wall, deadlineWallMs: now.wall + config.maxSeconds * 1000, remainingMs: config.maxSeconds * 1000, lastWallMs: now.wall, mainClosed: false, clockFault: null, stop: null, cleanup: null };
    }
    this.#persist(); store.event("time_budget_bound", this.snapshot());
  }
  #running(): boolean { try { return this.store.get("status") === "running"; } catch { return false; } }
  #readClock(): { wall: number; mono: number } {
    let wall: number, mono: number;
    try { wall = this.clock.wallNow(); mono = this.clock.monotonicNow(); } catch { throw new TimeBudgetError("clock-invalid", "Run budget clock is unavailable"); }
    if (!finiteTime(wall) || !finiteTime(mono)) throw new TimeBudgetError("clock-invalid", "Run budget clock returned an invalid time");
    return { wall, mono };
  }
  #persist(): void { if (!this.#closed && this.#running()) this.store.set(KEY, JSON.stringify(this.#state)); }
  #stop(code: "exhausted" | "clock-regressed" | "clock-invalid", scope: "work" | "cleanup"): void {
    if (this.#closed || !this.#running()) return;
    if (!this.#state.stop) {
      this.#state.stop = { code, scope, generation: this.store.generation, observedWallMs: this.#state.lastWallMs };
      this.#persist(); this.store.event("time_budget_stopped", this.#state.stop);
    }
    // Preserve the first durable stop while cancelling later exhausted cleanup
    // siblings too. Abort listeners can reenter check(), so guard broadcasts.
    if (code === "exhausted" && !this.#stopping.has(scope)) {
      this.#stopping.add(scope);
      try { for (const window of this.#windows) if (window.cleanup === (scope === "cleanup")) window.abort(new TimeBudgetError("exhausted", "Shared run time budget is exhausted")); }
      finally { this.#stopping.delete(scope); }
    }
  }
  #fault(code: "clock-regressed" | "clock-invalid"): never {
    this.#state.clockFault = code; this.#state.remainingMs = 0; this.#state.mainClosed = true;
    if (this.#state.cleanup) this.#state.cleanup.remainingMs = 0;
    this.#persist(); this.#stop(code, this.#state.cleanup?.status === "active" ? "cleanup" : "work"); const error = new TimeBudgetError(code, "Run budget clock failed; a fresh run is required");
    for (const window of this.#windows) window.abort(error);
    throw error;
  }
  #observe(): void {
    if (this.#closed || !this.#running()) throw new TimeBudgetError("closed", "Run time budget is closed");
    if (this.#state.clockFault) throw new TimeBudgetError(this.#state.clockFault, "Run budget clock previously failed");
    let now: { wall: number; mono: number }; try { now = this.#readClock(); } catch { return this.#fault("clock-invalid"); }
    if (now.wall < this.#state.lastWallMs || now.mono < this.#lastMono) this.#fault("clock-regressed");
    const totalElapsed = Math.max(now.wall - this.#anchorWall, now.mono - this.#anchorMono);
    const elapsed = Math.max(0, totalElapsed - this.#chargedElapsed); this.#chargedElapsed = totalElapsed;
    this.#state.remainingMs = Math.max(0, Math.min(this.#state.remainingMs - elapsed, this.#state.deadlineWallMs - now.wall));
    if (this.#state.cleanup?.status === "active") this.#state.cleanup.remainingMs = Math.max(0, Math.min(this.#state.cleanup.remainingMs - elapsed, this.#state.cleanup.deadlineWallMs - now.wall));
    this.#state.lastWallMs = now.wall; this.#lastMono = now.mono; this.#persist();
  }
  #remaining(value: number, scope: "work" | "cleanup" = "work"): number {
    if (value < 1) {
      if (scope === "work") this.#state.remainingMs = 0; else if (this.#state.cleanup) this.#state.cleanup.remainingMs = 0;
      this.#persist(); this.#stop("exhausted", scope); throw new TimeBudgetError("exhausted", "Run time budget is exhausted");
    }
    return Math.floor(value);
  }
  assertWork(_purpose: string): number {
    this.#observe();
    if (this.#state.mainClosed) throw new TimeBudgetError("cleanup-denied", "Normal work is closed for cleanup");
    return this.#remaining(this.#state.remainingMs);
  }
  #window(check: () => number, cleanup: boolean): BudgetWindow {
    const timeoutMs = check(), controller = new AbortController(); let disposed = false;
    const abort = (reason: TimeBudgetError) => { if (!controller.signal.aborted) controller.abort(reason); };
    const timer = setTimeout(() => {
      if (controller.signal.aborted) return;
      if (!this.#closed && this.#running()) {
        if (!cleanup && this.#state.mainClosed) { abort(new TimeBudgetError("cleanup-denied", "Normal work closed for cleanup")); return; }
        try { this.#observe(); } catch (error) { abort(error instanceof TimeBudgetError ? error : new TimeBudgetError("closed")); return; }
        if (cleanup && this.#state.cleanup) this.#state.cleanup.remainingMs = 0; else this.#state.remainingMs = 0;
        this.#persist(); this.#stop("exhausted", cleanup ? "cleanup" : "work");
      }
      abort(new TimeBudgetError("exhausted", "Run time budget window expired"));
    }, timeoutMs);
    (timer as unknown as { unref?: () => void }).unref?.();
    const managed: ManagedWindow = { abort, cleanup, dispose: () => { if (disposed) return; disposed = true; clearTimeout(timer); this.#windows.delete(managed); } };
    this.#windows.add(managed);
    return { timeoutMs, signal: controller.signal, check: () => {
      if (disposed) throw new TimeBudgetError("closed", "Run time budget window is disposed");
      try { const remaining = check(); if (controller.signal.aborted) throw controller.signal.reason; return remaining; }
      catch (error) { const reason = error instanceof TimeBudgetError ? error : new TimeBudgetError("closed"); abort(reason); throw reason; }
    }, dispose: managed.dispose };
  }
  workWindow(purpose: string): BudgetWindow { return this.#window(() => this.assertWork(purpose), false); }
  #cleanupAllowed(spec: RequestSpec, role: Role, phase: string, lifecycle?: "login" | "refresh" | "logout"): boolean {
    if (role !== "validator") return false;
    const reset = [...(this.store.config.labReset?.steps ?? []), ...(this.store.config.labReset?.verification ?? [])].map(step => step.request);
    const state = (this.store.config.targetState?.observations ?? []).map(step => step.request);
    if (lifecycle) {
      if (lifecycle === "logout" || !new RegExp(`^session_${lifecycle}_[a-f0-9]{32}$`).test(phase)) return false;
      const actor = this.store.config.actors.find(actor => actor.id === spec.actor), endpoint = actor?.session?.[lifecycle];
      return Boolean(actor && endpoint && [...reset, ...state].some(request => request.actor === actor.id) && actor.session!.target === spec.target && endpoint.path === spec.path && endpoint.method === (spec.method ?? "GET"));
    }
    const requests = /^lab_reset_after_[a-f0-9]{32}$/.test(phase) ? reset : /^target_state_after_[a-f0-9]{32}$/.test(phase) ? state : [];
    if (requests.some(request => exactRequest(request) === exactRequest(spec))) return true;
    return requests.some(request => {
      const actor = this.store.config.actors.find(actor => actor.id === request.actor);
      return actor && exactRequest(spec) === exactRequest({ target: request.target, actor: actor.id, path: actor.identityPath, method: "GET" });
    });
  }
  #assertTarget(spec: RequestSpec, role: Role, phase: string, lifecycle?: "login" | "refresh" | "logout"): number {
    const grant = cleanupContext.getStore();
    if (grant?.budget !== this || grant !== this.#grant || grant.generation !== this.store.generation) return this.assertWork("target");
    this.#observe();
    if (this.#state.cleanup?.status !== "active" || !this.#cleanupAllowed(spec, role, phase, lifecycle)) throw new TimeBudgetError("cleanup-denied", "Request is outside the explicit cleanup grant");
    return this.#remaining(this.#state.cleanup.remainingMs, "cleanup");
  }
  targetWindow(spec: RequestSpec, role: Role, phase: string, lifecycle?: "login" | "refresh" | "logout"): BudgetWindow {
    const frozen = JSON.parse(canonical(spec)) as RequestSpec;
    return this.#window(() => this.#assertTarget(frozen, role, phase, lifecycle), Boolean(this.#grant && cleanupContext.getStore() === this.#grant));
  }
  async withCleanup<T>(callback: () => Promise<T>): Promise<T> {
    this.#observe();
    if (typeof callback !== "function" || this.#state.cleanup || this.#state.mainClosed || this.config.cleanupSeconds > 0 && !this.store.config.labReset) throw new TimeBudgetError("cleanup-denied", "Cleanup cannot be started or repeated");
    const deadline = this.#state.deadlineWallMs + this.config.cleanupSeconds * 1000;
    const remaining = Math.max(0, Math.min(this.#state.remainingMs + this.config.cleanupSeconds * 1000, deadline - this.#state.lastWallMs));
    this.#remaining(remaining, "cleanup");
    this.#state.mainClosed = true; this.#state.cleanup = { intentId: newId("cleanup"), generation: this.store.generation, startedWallMs: this.#state.lastWallMs, deadlineWallMs: deadline, remainingMs: remaining, status: "active" };
    this.#persist(); this.store.event("time_budget_cleanup_started", this.snapshot());
    for (const window of [...this.#windows]) if (!window.cleanup) { window.abort(new TimeBudgetError("cleanup-denied", "Normal work closed for cleanup")); window.dispose(); }
    const grant: CleanupGrant = { budget: this, generation: this.store.generation, token: {} }; this.#grant = grant;
    try { return await cleanupContext.run(grant, callback); }
    finally {
      this.#grant = null;
      for (const window of [...this.#windows]) if (window.cleanup) { window.abort(new TimeBudgetError("cleanup-denied", "Cleanup grant ended")); window.dispose(); }
      if (!this.#closed && this.#running()) {
        try { this.#observe(); } finally { this.#state.cleanup!.status = "closed"; this.#persist(); }
        this.store.event("time_budget_cleanup_closed", this.snapshot());
      }
    }
  }
  checkpoint(): TimeBudgetSnapshot { this.#observe(); return this.snapshot(); }
  snapshot(): TimeBudgetSnapshot { return JSON.parse(JSON.stringify(this.#state)); }
  /** Timers only; callers checkpoint before sealing. No post-seal metadata writes. */
  close(): void { if (this.#closed) return; this.#closed = true; this.#grant = null; for (const window of [...this.#windows]) { window.abort(new TimeBudgetError("closed", "Run time budget closed")); window.dispose(); } }
}

export function initializeTimeBudget(store: RunStore, clock?: BudgetClock): RunTimeBudget | undefined {
  const config = (store.config as RunStore["config"] & { timeBudget?: TimeBudgetConfig }).timeBudget;
  if (!config) return undefined;
  const previous = instances.get(store);
  if (previous) { if (clock && previous.clock !== clock) throw new TimeBudgetError("invalid-config", "A run budget clock cannot be replaced"); return previous.budget; }
  const selectedClock = clock ?? defaultClock, budget = new RunTimeBudget(store, config, selectedClock); instances.set(store, { budget, clock: selectedClock }); return budget;
}
export function timeBudgetFor(store: RunStore): RunTimeBudget | undefined { return initializeTimeBudget(store); }

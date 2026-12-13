import { randomUUID } from "node:crypto";
import type { ChildProcessWithoutNullStreams } from "node:child_process";
import { MAX_MODEL_AUTHORITY_MESSAGE_BYTES, validateModelRunSnapshot, type ModelAttemptInput, type ModelAttemptUsage, type ModelRunAuthority, type ModelRunGrant, type ModelRunSnapshot } from "./model-ledger";
import type { RemoteWorkspaceConnection } from "./remote-workspace";

interface PendingRequest {
  resolve(value: unknown): void;
  reject(error: Error): void;
  timer: NodeJS.Timeout;
  read?: ReadExpectation;
}

type AuthorityOperation = "reserve" | "settle" | "unreconciled" | "stateOf" | "usage" | "openRun" | "readRun" | "closeRun";
type ReadExpectation = { op: "usage" } | { op: "stateOf" } | { op: "readRun"; runId: string; generation: number };

function validateRead(value: unknown, expected: ReadExpectation): unknown {
  if (expected.op === "usage") {
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Unknown shared usage summary");
  } else if (expected.op === "stateOf") {
    if (value !== null && value !== "reserved" && value !== "settled" && value !== "unreconciled") {
      throw new Error("Unknown usage attempt state");
    }
  } else {
    const snapshot = validateModelRunSnapshot(value);
    if (snapshot.grant.runId !== expected.runId || snapshot.generation !== expected.generation) {
      throw new Error("VM usage export has a different research identity");
    }
    return snapshot;
  }
  return value;
}

/** Mac and Linux share one VM ledger; a new UI/SSH process never mints another grant. */
export class RemoteModelLedger implements ModelRunAuthority {
  private readonly process: ChildProcessWithoutNullStreams;
  private readonly stop: () => void;
  private readonly pending = new Map<string, PendingRequest>();
  private readonly expiredReads = new Map<string, ReadExpectation>();
  private terminal: Error | undefined;
  private buffer = Buffer.alloc(0);
  private diagnostics = "";
  constructor(connection: Pick<RemoteWorkspaceConnection, "openLedger">) {
    const channel = connection.openLedger();
    this.process = channel.process; this.stop = channel.close;
    this.process.on("error", error => this.fail(error));
    this.process.stdin.on("error", error => this.fail(error));
    this.process.stderr.on("data", (chunk: Buffer) => {
      if (this.diagnostics.length < 2048) this.diagnostics += chunk.toString("utf8").slice(0, 2048 - this.diagnostics.length);
    });
    this.process.once("close", () => this.fail(new Error(`Shared VM usage authority disconnected${this.diagnostics ? `: ${this.diagnostics}` : ""}`)));
    this.process.stdout.on("data", (chunk: Buffer) => {
      if (this.terminal) return;
      try {
        this.buffer = Buffer.concat([this.buffer, chunk]);
        let end: number;
        while ((end = this.buffer.indexOf(10)) >= 0) {
          if (end > MAX_MODEL_AUTHORITY_MESSAGE_BYTES) throw new Error("Usage authority response exceeds byte bound");
          const response = JSON.parse(this.buffer.subarray(0, end).toString("utf8"));
          this.buffer = this.buffer.subarray(end + 1);
          if (!response || typeof response !== "object" || Array.isArray(response) || typeof response.id !== "string" ||
            typeof response.ok !== "boolean") throw new Error("Invalid usage authority response");
          if (Object.keys(response).some(key => key !== "id" && key !== "ok" && key !== (response.ok ? "value" : "error")) ||
              response.ok && !Object.hasOwn(response, "value") ||
              !response.ok && (typeof response.error !== "string" || response.error.length >= 2048)) {
            throw new Error("Invalid usage authority response payload");
          }
          // A late read is still protocol-validated, but cannot settle another caller.
          const expired = this.expiredReads.get(response.id);
          if (expired) {
            if (response.ok) validateRead(response.value, expired);
            this.expiredReads.delete(response.id);
            continue;
          }
          const request = this.pending.get(response.id);
          if (!request) throw new Error("Usage authority response has no matching request");
          const value = response.ok && request.read ? validateRead(response.value, request.read) : response.value;
          this.pending.delete(response.id); clearTimeout(request.timer);
          if (response.ok) request.resolve(value);
          else request.reject(new Error(response.error));
        }
        if (this.buffer.length > MAX_MODEL_AUTHORITY_MESSAGE_BYTES) throw new Error("Usage authority response exceeds byte bound");
      } catch (error) { this.fail(error instanceof Error ? error : new Error("Invalid usage authority protocol")); }
    });
  }
  private fail(error: Error): void {
    if (this.terminal) return;
    this.terminal = error;
    for (const request of this.pending.values()) { clearTimeout(request.timer); request.reject(error); }
    this.pending.clear();
    this.expiredReads.clear();
    this.stop();
  }
  private request(op: AuthorityOperation, args: object, read?: ReadExpectation): Promise<unknown> {
    if (this.terminal) return Promise.reject(this.terminal);
    if (this.pending.size + this.expiredReads.size >= 32) return Promise.reject(new Error("Too many pending usage admissions"));
    const id = randomUUID(), line = JSON.stringify({ schemaVersion: 1, id, op, args }) + "\n";
    if (Buffer.byteLength(line) > MAX_MODEL_AUTHORITY_MESSAGE_BYTES) return Promise.reject(new Error("Usage authority request exceeds byte bound"));
    const result = Promise.withResolvers<unknown>();
    const timer = setTimeout(() => {
      const request = this.pending.get(id);
      if (!request) return;
      if (!read) {
        this.fail(new Error("Usage authority acknowledgement is unknown; no automatic replay is allowed"));
        return;
      }
      // Read failure is visible, but cannot revoke separately acknowledged spending.
      this.pending.delete(id);
      this.expiredReads.set(id, read);
      request.reject(new Error(`Read-only usage authority ${op} request timed out; no operation was replayed`));
    }, 15_000);
    this.pending.set(id, { resolve: result.resolve, reject: result.reject, timer, read });
    this.process.stdin.write(line);
    return result.promise;
  }
  async reserve(input: ModelAttemptInput): Promise<{ id: string }> {
    const result = await this.request("reserve", input);
    if (!result || typeof result !== "object" || !("id" in result) || typeof result.id !== "string" ||
      !/^attempt_[a-f0-9]{32}$/.test(result.id)) {
      const error = new Error("Usage admission response is unknown; no physical attempt is allowed"); this.fail(error); throw error;
    }
    return { id: result.id };
  }
  async settle(id: string, usage: ModelAttemptUsage): Promise<void> {
    await this.request("settle", { attemptId: id, ...usage });
  }
  async unreconciled(id: string, reason: string, detail: Record<string, unknown> = {}): Promise<void> {
    await this.request("unreconciled", { attemptId: id, reason, detail });
  }
  async stateOf(id: string): Promise<string | undefined> {
    const state = await this.request("stateOf", { attemptId: id }, { op: "stateOf" });
    return state === null ? undefined : state as string;
  }
  async usage(): Promise<Record<string, unknown>> {
    return await this.request("usage", {}, { op: "usage" }) as Record<string, unknown>;
  }
  async openRun(grant: ModelRunGrant, generation: number): Promise<void> { await this.request("openRun", { grant, generation }); }
  async readRun(runId: string, generation: number): Promise<ModelRunSnapshot> {
    // An acknowledged read-only rejection is not a lost mutation acknowledgement.
    // Transport/protocol failures already terminate the channel in request().
    return await this.request("readRun", { runId, generation }, { op: "readRun", runId, generation }) as ModelRunSnapshot;
  }
  async closeRun(runId: string, generation: number): Promise<ModelRunSnapshot> {
    try {
      const snapshot = validateModelRunSnapshot(await this.request("closeRun", { runId, generation }));
      if (snapshot.grant.runId !== runId || snapshot.generation !== generation || !snapshot.closed) throw new Error("VM research usage closure is unknown");
      return snapshot;
    } catch (error) { this.fail(new Error("VM research usage closure is unavailable")); throw error; }
  }
  close(): void { this.fail(new Error("Shared usage channel closed")); }
}

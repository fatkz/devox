import { createHash, randomUUID } from "node:crypto";
import { realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import type {
  AgentToolResult,
  AgentToolUpdateCallback,
} from "@oh-my-pi/pi-agent-core";
import type { ToolDefinition } from "@oh-my-pi/pi-coding-agent/extensibility/extensions/types";
import type { BashResult } from "@oh-my-pi/pi-coding-agent/exec/bash-executor";
import type { PythonResult } from "@oh-my-pi/pi-coding-agent/eval/py/executor";
import type { UserExecutionHost } from "@oh-my-pi/pi-coding-agent/session/user-execution-host";
import { Settings } from "@oh-my-pi/pi-coding-agent/config/settings";
import {
  BUILTIN_TOOLS,
  type ToolSession,
} from "@oh-my-pi/pi-coding-agent/tools";
import { workspaceRuntimePaths } from "./runtime-paths";
import {
  spawnIsolatedWorker,
  type IsolatedWorker,
  type IsolatedWorkerOptions,
  type WorkspaceAccess,
} from "./worker-isolation";
import {
  workspaceSettings,
  type WorkspaceJobBridge,
  type WorkspaceJobEvent,
  type WorkspacePrivateGrant,
  type WorkspaceProtocolRequest,
} from "./workspace-scope";
import { WORKSPACE_VIDEO_OPERATION_MS, validWorkspaceVideoRequest, validWorkspaceVideoResult, type WorkspaceVideoRequest, type WorkspaceVideoResult } from "./workspace-video";

export const WORKSPACE_TOOL_PROVENANCE =
  Symbol.for("controlled-research-harness.workspace-tool.v1");

const names = ["read", "glob", "grep", "edit", "write", "bash"] as const;
const protocolVersion = 4;
const maxSourceBytes = 4 * 1024 * 1024;
const maxSourceEntries = 512;

export type WorkspaceSourceRequest =
  | { operation: "read"; path: string; maxBytes: number }
  | { operation: "list"; path: string; maxEntries: number }
  | WorkspaceVideoRequest;

export type WorkspaceSourceResult =
  | {
      kind: "file";
      path: string;
      bytes: number;
      sha256: string;
      data: string;
    }
  | {
      kind: "directory";
      path: string;
      entries: Array<{ name: string; directory: boolean }>;
    }
  | WorkspaceVideoResult;

export interface WorkspaceExecutionOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
  onChunk?: (chunk: string) => void;
}

export interface WorkspaceBashOptions extends WorkspaceExecutionOptions {
  /** Supply the actual native chat/session ID for user !/!! execution. */
  sessionId?: string;
}

export interface WorkspacePythonOptions extends WorkspaceExecutionOptions {
  /** Actual native chat/session ID, not a generated model-agent session. */
  sessionId: string;
  /** Dispose the owned native kernel before executing this cell. */
  reset?: boolean;
}

export interface WorkspaceToolsOptions {
  workspace: string;
  workspaceAccess?: WorkspaceAccess;
  signal?: AbortSignal;
  startupTimeoutMs?: number;
  requestTimeoutMs?: number;
  maxMessageBytes?: number;
  maxOutputBytes?: number;
  lifetimeMs?: number;
  maxExecutionMs?: number;

  /**
   * Guest interpreter path from trusted backend registration.
   * This adds no mount. The interpreter must already be executable inside
   * the admitted Linux sandbox.
   */
  pythonInterpreter?: string;

  /** A fresh bridge for each admitted native root/child session. */
  jobs?: WorkspaceJobBridge;

  /**
   * Standalone, unbound executor completion delivery. Admitted SDK sessions
   * instead use jobs + attachHostSession and native owner delivery sinks.
   */
  onBackgroundResult?: (result: { jobId: string; text: string }) => void;

  /** Host-admitted Linux backend, including the registered SSH launcher. */
  spawnWorker?: (options: IsolatedWorkerOptions) => IsolatedWorker;
}

export interface WorkspaceTools {
  readonly workspace: string;
  readonly workspaceAccess: WorkspaceAccess;
  /** Terminal request-cancellation retirement, not an unexpected transport failure. */
  readonly retiredByCancellation: boolean;
  tools: ToolDefinition[];

  executeBash(
    command: string,
    options?: WorkspaceBashOptions,
  ): Promise<BashResult>;

  /** Retains its native kernel in a separately owned, contained worker. */
  executePython(
    code: string,
    options: WorkspacePythonOptions,
  ): Promise<PythonResult>;

  /**
   * Drops the old owned Python kernel before adopting another actual chat.
   * Same-ID adoption is idempotent. An in-flight user execution must first
   * be cancelled through the native UserExecutionHost signal.
   */
  adoptSession(sessionId: string, signal?: AbortSignal): Promise<void>;

  /** Host-only, binary-safe source retrieval. Never a model tool. */
  source(
    request: WorkspaceSourceRequest,
    signal?: AbortSignal,
  ): Promise<WorkspaceSourceResult>;

  /** Called from the SDK's trusted attachHostTools hook. */
  attachHostSession(
    session: ToolSession,
    grant: WorkspacePrivateGrant,
  ): Promise<void>;

  close(): Promise<void>;
}

type WireRecord = Record<string, unknown>;
type CallKind = "tool" | "bash" | "python" | "source" | "control";

interface Pending {
  kind: CallKind;
  cancelRequested: boolean;
  onUpdate?: AgentToolUpdateCallback;
  onChunk?: (chunk: string) => void;
  sessionId?: string;
  receive(message: WireRecord): void;
  reject(error: Error): void;
  cleanup(): void;
}

interface CallOptions<T> {
  kind: CallKind;
  packet: WireRecord;
  reply: string;
  validate(value: unknown): value is T;
  signal?: AbortSignal;
  timeoutMs?: number;
  onUpdate?: AgentToolUpdateCallback;
  onChunk?: (chunk: string) => void;
  sessionId?: string;
  cancelled?: (value: T) => boolean;
}

function record(value: unknown): value is WireRecord {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function positive(
  value: number | undefined,
  fallback: number,
  label: string,
): number {
  const result = value ?? fallback;
  if (!Number.isSafeInteger(result) || result < 1 || result > 2_147_000_000) {
    throw new Error(`${label} must be a positive bounded safe integer`);
  }
  return result;
}

function abortError(): Error {
  return new DOMException("Workspace execution cancelled", "AbortError");
}

function validSessionId(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= 256 &&
    !/[\x00-\x20\x7f/\\]/.test(value)
  );
}

function executionSummary(value: unknown): value is WireRecord {
  if (!record(value)) return false;
  return (
    typeof value.output === "string" &&
    typeof value.cancelled === "boolean" &&
    typeof value.truncated === "boolean" &&
    (value.exitCode === undefined || Number.isSafeInteger(value.exitCode)) &&
    ["totalLines", "totalBytes", "outputLines", "outputBytes"].every(
      key => Number.isSafeInteger(value[key]) && Number(value[key]) >= 0,
    )
  );
}

function bashResult(value: unknown): value is BashResult {
  return (
    executionSummary(value) &&
    (value.timedOut === undefined || typeof value.timedOut === "boolean")
  );
}

function pythonResult(value: unknown): value is PythonResult {
  return (
    executionSummary(value) &&
    typeof value.stdinRequested === "boolean" &&
    Array.isArray(value.displayOutputs) &&
    value.displayOutputs.every(
      output =>
        record(output) &&
        ["image", "view", "status"].includes(String(output.type)),
    )
  );
}

function toolResult(value: unknown): value is AgentToolResult {
  return record(value) && Array.isArray(value.content);
}

function relativeSourcePath(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length <= 8192 &&
    !value.startsWith("/") &&
    !/[\x00-\x1f\x7f\\]/.test(value) &&
    !value.includes("://") &&
    (value === "" ||
      value.split("/").every(part => part !== "" && part !== "." && part !== ".."))
  );
}

function sourceResult(
  value: unknown,
  request: WorkspaceSourceRequest,
): value is WorkspaceSourceResult {
  if (!record(value) || !relativeSourcePath(value.path)) return false;
  if (request.operation === "video") return validWorkspaceVideoResult(value, request);

  if (request.operation === "read") {
    if (
      value.kind !== "file" ||
      !Number.isSafeInteger(value.bytes) ||
      Number(value.bytes) < 0 ||
      Number(value.bytes) > request.maxBytes ||
      typeof value.data !== "string" ||
      typeof value.sha256 !== "string" ||
      !/^[a-f0-9]{64}$/.test(value.sha256)
    ) {
      return false;
    }
    const expectedLength = 4 * Math.ceil(Number(value.bytes) / 3);
    if (
      value.data.length !== expectedLength ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value.data)
    ) {
      return false;
    }
    const bytes = Buffer.from(value.data, "base64");
    return (
      bytes.length === value.bytes &&
      createHash("sha256").update(bytes).digest("hex") === value.sha256
    );
  }

  if (
    value.kind !== "directory" ||
    !Array.isArray(value.entries) ||
    value.entries.length > request.maxEntries
  ) {
    return false;
  }

  const seen = new Set<string>();
  for (const entry of value.entries) {
    if (
      !record(entry) ||
      typeof entry.name !== "string" ||
      entry.name.length === 0 ||
      entry.name.length > 255 ||
      /[/\\\x00-\x1f\x7f]/.test(entry.name) ||
      entry.name === "." ||
      entry.name === ".." ||
      typeof entry.directory !== "boolean" ||
      seen.has(entry.name)
    ) {
      return false;
    }
    seen.add(entry.name);
  }
  return true;
}

/**
 * SDK metadata remains in the host; all execution remains in the Linux worker.
 * The worker imports no runtime harness modules other than its exact bootstrap.
 */
export function createWorkspaceTools(
  options: WorkspaceToolsOptions,
): Promise<WorkspaceTools> {
  return createWorkspaceExecutor(options, "tools");
}

async function createWorkspaceExecutor(
  options: WorkspaceToolsOptions,
  mode: "tools" | "python",
): Promise<WorkspaceTools> {
  if (!options.spawnWorker && process.platform !== "linux") {
    throw new Error(
      "Workspace tools require an admitted Linux worker backend; local macOS execution is disabled",
    );
  }

  const workspace = realpathSync(options.workspace);
  const workspaceAccess = options.workspaceAccess === undefined ? "read-write" : options.workspaceAccess;
  if (workspaceAccess !== "read-only" && workspaceAccess !== "read-write") throw new Error("Invalid workspace access grant");
  const maxMessageBytes = positive(
    options.maxMessageBytes,
    8 * 1024 * 1024,
    "maxMessageBytes",
  );
  if (maxMessageBytes < 1024) {
    throw new Error("maxMessageBytes must be at least 1024");
  }
  const requestTimeoutMs = positive(
    options.requestTimeoutMs,
    120_000,
    "requestTimeoutMs",
  );
  const startupTimeoutMs = positive(
    options.startupTimeoutMs,
    30_000,
    "startupTimeoutMs",
  );
  const maxExecutionMs = positive(
    options.maxExecutionMs,
    120_000,
    "maxExecutionMs",
  );
  const lifetimeMs = positive(options.lifetimeMs, 86_400_000, "lifetimeMs");
  const maxOutputBytes = positive(options.maxOutputBytes, 64 * 1024 * 1024, "maxOutputBytes");
  const pythonInterpreter = options.pythonInterpreter ?? "/usr/bin/python3";
  const spawnWorker = options.spawnWorker ?? spawnIsolatedWorker;

  const executable = realpathSync(process.execPath);
  const bootstrap = realpathSync(join(import.meta.dir, "workspace-worker.ts"));
  const worker = spawnWorker({
    workspace,
    workspaceAccess,
    executable,
    args: [
      "--no-env-file",
      "--no-install",
      "--config=/dev/null",
      bootstrap,
      String(maxMessageBytes),
    ],
    readOnlyPaths: [bootstrap, executable, ...workspaceRuntimePaths()],
    signal: options.signal,
    timeoutMs: lifetimeMs,
    maxOutputBytes,
  });

  const pending = new Map<string, Pending>();
  const ready = Promise.withResolvers<void>();
  const exited = Promise.withResolvers<void>();
  // Owner failure may arrive after an operation has already become terminal.
  // Neither that first terminal error nor a late consumer may hide this receipt.
  const reaped = worker.reaped;
  if (reaped) void reaped.catch(() => {});
  void exited.promise.catch(() => {});
  let terminal: Error | undefined;
  let retiredByCancellation = false;
  let handshaken = false;
  let stdout = Buffer.alloc(0);
  let stderr = "";
  let adoptedSession: string | undefined;
  let adoptionTail = Promise.resolve();
  let attached = false;
  let pythonExecutor: WorkspaceTools | undefined;
  let pythonOpening: Promise<WorkspaceTools> | undefined;
  let pythonCalls = 0;
  let closing: Promise<void> | undefined;
  const pythonLifetime = mode === "tools" ? new AbortController() : undefined;

  const fail = (error: Error, cancellation = false): void => {
    if (terminal) return;
    terminal = error;
    retiredByCancellation = cancellation;
    pythonLifetime?.abort(error);
    options.jobs?.fail(error);
    ready.reject(error);
    for (const call of pending.values()) {
      call.cleanup();
      call.reject(error);
    }
    pending.clear();
    try { worker.dispose(); }
    catch (cleanupError) { exited.reject(cleanupError); }
  };

  const abort = () => fail(abortError());
  options.signal?.addEventListener("abort", abort, { once: true });
  worker.process.on("error", error => fail(error));
  worker.process.stdin.on("error", error => fail(error));
  worker.process.once("close", (code, signal) => {
    fail(
      new Error(
        `Workspace worker exited (${signal ?? code ?? "unknown"})${
          stderr ? `: ${stderr}` : ""
        }`,
      ),
    );
    options.signal?.removeEventListener("abort", abort);
    if (reaped) void reaped.then(exited.resolve, exited.reject);
    else exited.resolve();
  });
  worker.process.stderr.on("data", (chunk: Buffer) => {
    if (stderr.length < 8192) {
      stderr += chunk.toString("utf8").slice(0, 8192 - stderr.length);
    }
  });

  async function rejectAfterReap(error: unknown): Promise<never> {
    try {
      await exited.promise;
    } catch (reapError) {
      if (reapError === error) throw error;
      throw new AggregateError(
        [error, reapError],
        "Workspace operation and owner cleanup failed",
        { cause: error },
      );
    }
    throw error;
  }

  function call<T>(spec: CallOptions<T>): Promise<T> {
    if (terminal) return Promise.reject(terminal);
    if (spec.signal?.aborted) return Promise.reject(abortError());
    if (pending.size + pythonCalls >= 32) {
      return Promise.reject(new Error("Too many pending workspace calls"));
    }

    const id = randomUUID();
    const line = JSON.stringify({ ...spec.packet, id }) + "\n";
    if (Buffer.byteLength(line) > maxMessageBytes) {
      return Promise.reject(
        new Error("Workspace request exceeds message bound"),
      );
    }

    const result = Promise.withResolvers<T>();
    let cancellationDeadline: NodeJS.Timeout | undefined;

    const cancel = () => {
      const current = pending.get(id);
      if (!current || current.cancelRequested) return;
      current.cancelRequested = true;
      worker.process.stdin.write(
        JSON.stringify({ type: "cancel", id }) + "\n",
      );
      if (spec.kind === "bash" || spec.kind === "python") {
        // Native execution gets an opportunity to return its actual cancellation
        // result. A nonresponsive bridge is an error, never a manufactured result.
        cancellationDeadline = setTimeout(
          () => fail(abortError(), true),
          7000,
        );
      } else {
        fail(abortError(), true);
      }
    };

    const deadline = setTimeout(
      () => fail(new Error(`Workspace ${spec.kind} request timed out`)),
      spec.timeoutMs ?? requestTimeoutMs,
    );

    const cleanup = () => {
      clearTimeout(deadline);
      clearTimeout(cancellationDeadline);
      spec.signal?.removeEventListener("abort", cancel);
    };

    pending.set(id, {
      kind: spec.kind,
      cancelRequested: false,
      onUpdate: spec.onUpdate,
      onChunk: spec.onChunk,
      sessionId: spec.sessionId,
      cleanup,
      reject: result.reject,
      receive: message => {
        if (message.type !== spec.reply || !spec.validate(message.result)) {
          throw new Error("Malformed workspace worker response");
        }
        const value = message.result;
        const current = pending.get(id)!;
        pending.delete(id);
        cleanup();

        if (
          (spec.kind === "bash" || spec.kind === "python") &&
          (current.cancelRequested || spec.cancelled?.(value))
        ) {
          // Resolve the genuine native result only after the isolation owner
          // has reaped the worker, kernel, and arbitrary descendants.
          const cancellation = abortError();
          fail(cancellation, true);
          void exited.promise.then(
            () => result.resolve(value),
            reapError => result.reject(new AggregateError(
              [cancellation, reapError],
              "Native workspace cancellation and owner cleanup failed",
              // Retain the validated native partial result without returning
              // an unconfirmed cancellation as successful completion.
              { cause: value },
            )),
          );
        } else {
          result.resolve(value);
        }
      },
    });

    spec.signal?.addEventListener("abort", cancel, { once: true });
    worker.process.stdin.write(line);
    if (spec.signal?.aborted) cancel();
    return result.promise;
  }

  worker.process.stdout.on("data", (chunk: Buffer) => {
    if (terminal) return;
    try {
      stdout = Buffer.concat([stdout, chunk]);
      let end: number;
      while ((end = stdout.indexOf(10)) >= 0) {
        if (end > maxMessageBytes) {
          throw new Error("Workspace response exceeds message bound");
        }
        const message: unknown = JSON.parse(
          stdout.subarray(0, end).toString("utf8"),
        );
        stdout = stdout.subarray(end + 1);
        if (!record(message)) {
          throw new Error("Malformed workspace worker response");
        }

        if (message.type === "ready") {
          if (
            handshaken ||
            message.protocol !== protocolVersion ||
            JSON.stringify(message.names) !== JSON.stringify(names)
          ) {
            throw new Error("Invalid workspace worker handshake");
          }
          handshaken = true;
          ready.resolve();
          continue;
        }
        if (!handshaken) {
          throw new Error("Workspace response preceded its handshake");
        }

        if (message.type === "workspace-job") {
          if (!options.jobs || !attached) {
            throw new Error("Workspace job has no attached native owner");
          }
          options.jobs.accept(message as unknown as WorkspaceJobEvent);
          continue;
        }
        if (message.type === "background") {
          if (
            attached ||
            typeof message.jobId !== "string" ||
            typeof message.text !== "string"
          ) {
            throw new Error("Invalid standalone workspace completion");
          }
          options.onBackgroundResult?.({
            jobId: message.jobId,
            text: message.text,
          });
          continue;
        }

        const current =
          typeof message.id === "string" ? pending.get(message.id) : undefined;
        if (!current) throw new Error("Unknown workspace request ID");

        if (message.type === "progress") {
          if (current.kind !== "tool" || !toolResult(message.result)) {
            throw new Error("Invalid native tool progress");
          }
          current.onUpdate?.(message.result);
          continue;
        }
        if (message.type === "user-chunk") {
          if (
            (current.kind !== "bash" && current.kind !== "python") ||
            message.language !== current.kind ||
            typeof message.chunk !== "string" ||
            (current.kind === "python" &&
              message.sessionId !== current.sessionId)
          ) {
            throw new Error("Invalid user execution progress");
          }
          current.onChunk?.(message.chunk);
          continue;
        }
        if (message.type === "error") {
          if (
            typeof message.name !== "string" ||
            typeof message.message !== "string"
          ) {
            throw new Error("Malformed workspace error");
          }
          pending.delete(message.id as string);
          current.cleanup();
          const error = new Error(message.message) as Error & { code?: string };
          error.name = message.name;
          if (
            typeof message.code === "string" &&
            /^[A-Z][A-Z0-9_]{0,31}$/.test(message.code)
          ) {
            error.code = message.code;
          }
          if (current.cancelRequested) {
            // Host-observed cancellation, not classification by error.name.
            // This request was removed above so fail() cannot reject it early.
            fail(error, true);
            void exited.promise.then(
              () => current.reject(error),
              reapError => current.reject(new AggregateError(
                [error, reapError],
                "Workspace cancellation error and owner reaping failed",
              )),
            );
          } else {
            current.reject(error);
          }
          continue;
        }
        current.receive(message);
      }
      if (stdout.length > maxMessageBytes) {
        throw new Error("Workspace response exceeds message bound");
      }
    } catch (error) {
      fail(error instanceof Error ? error : new Error(String(error)));
    }
  });

  const nativeCall = (
    name: string,
    params: Record<string, unknown>,
    signal?: AbortSignal,
    update?: AgentToolUpdateCallback,
    serviceId?: string,
    toolCallId: string = randomUUID(),
  ) => call<AgentToolResult>({
    kind: "tool",
    packet: {
      type: "execute",
      name,
      toolCallId,
      params,
      serviceId,
    },
    reply: "result",
    validate: toolResult,
    signal,
    onUpdate: update,
  });

  const remoteProtocol = (
    request: WorkspaceProtocolRequest,
    signal?: AbortSignal,
    update?: AgentToolUpdateCallback,
  ) => nativeCall(
    request.operation,
    {
      path: request.path,
      ...(request.content === undefined ? {} : { content: request.content }),
    },
    signal,
    update,
    request.serviceId,
  );

  options.jobs?.connect({
    protocol: remoteProtocol,
    cancelAndReap: async request => {
      let response: AgentToolResult | undefined;
      let failed = false;
      let original: unknown;
      try {
        response = await remoteProtocol(request);
      } catch (error) {
        failed = true;
        original = error;
      }
      // A matching non-error native reply acknowledges the owned kill.
      // Failed replies and exceptions must not authorize replacement.
      const acknowledged = !failed && response !== undefined &&
        (response.isError === undefined || response.isError === false);
      fail(
        failed && original instanceof Error
          ? original
          : new Error(acknowledged
            ? "Workspace scope closed after owned cancellation"
            : "Workspace scope closed after failed owned cancellation"),
        acknowledged,
      );
      try {
        await exited.promise;
      } catch (reapError) {
        if (failed) {
          throw new AggregateError(
            [original, reapError],
            "Owned cancellation and owner reaping failed",
          );
        }
        if (!acknowledged && response !== undefined) {
          throw new AggregateError(
            [response, reapError],
            "Owned cancellation error response and owner reaping failed",
          );
        }
        throw reapError;
      }
      if (failed) throw original;
      return response!;
    },
  });

  const session: ToolSession = {
    cwd: workspace,
    hasUI: false,
    hasEditTool: true,
    enableLsp: false,
    enableMCP: false,
    enableIrc: false,
    restrictToolNames: true,
    skills: [],
    getSessionFile: () => null,
    getSessionSpawns: () => "",
    settings: options.jobs
      ? workspaceSettings(options.jobs.ceilings, true)
      : Settings.isolated({
          "edit.mode": "hashline",
          "launch.enabled": false,
          "tools.maxTimeout": Math.ceil(maxExecutionMs / 1000),
        }),
    isToolActive: name =>
      names.some(candidate => candidate === name) ||
      name === "wait" && options.jobs !== undefined,
  };

  const startup = setTimeout(
    () => fail(new Error("Workspace startup timed out")),
    startupTimeoutMs,
  );

  function serializeAdoption<T>(operation: () => Promise<T>): Promise<T> {
    const result = adoptionTail.then(operation);
    adoptionTail = result.then(() => {}, () => {});
    return result;
  }

  async function closePythonExecutor(expected = pythonExecutor): Promise<void> {
    if (!expected) return;
    await expected.close();
    if (pythonExecutor === expected) pythonExecutor = undefined;
  }

  async function getPythonExecutor(): Promise<WorkspaceTools> {
    if (terminal) throw terminal;
    if (pythonExecutor) return pythonExecutor;
    pythonOpening ??= createWorkspaceExecutor({
      workspace,
      workspaceAccess,
      signal: pythonLifetime!.signal,
      startupTimeoutMs,
      requestTimeoutMs,
      maxMessageBytes,
      maxOutputBytes,
      lifetimeMs,
      maxExecutionMs,
      pythonInterpreter,
      spawnWorker,
    }, "python");
    const opening = pythonOpening;
    try {
      const executor = await opening;
      if (terminal) {
        try { await executor.close(); }
        catch (cleanupError) {
          throw new AggregateError([terminal, cleanupError], "Python startup and isolation cleanup failed");
        }
        throw terminal;
      }
      pythonExecutor = executor;
      return executor;
    } finally {
      if (pythonOpening === opening) pythonOpening = undefined;
    }
  }

  async function adoptNativeSession(sessionId: string, signal?: AbortSignal): Promise<void> {
    if (!validSessionId(sessionId)) throw new Error("An actual native session ID is required");
    if (terminal) throw terminal;
    signal?.throwIfAborted();
    if (adoptedSession === sessionId) return;
    if (pythonCalls || [...pending.values()].some(
      entry => entry.kind === "python" || entry.kind === "bash",
    )) {
      throw new Error("Cancel active user execution before changing its native chat session");
    }
    await closePythonExecutor();
    signal?.throwIfAborted();
    await call({
      kind: "control",
      packet: { type: "adopt-session", sessionId },
      reply: "ack",
      validate: (value): value is WireRecord =>
        record(value) &&
        value.operation === "adopt-session" &&
        value.sessionId === sessionId,
      signal,
    });
    adoptedSession = sessionId;
  }

  const adoptSession = (sessionId: string, signal?: AbortSignal): Promise<void> =>
    serializeAdoption(() => adoptNativeSession(sessionId, signal));

  const executionTimeout = (value: number | undefined): number => {
    const timeout = value ?? maxExecutionMs;
    if (
      !Number.isSafeInteger(timeout) ||
      timeout <= 0 ||
      timeout > maxExecutionMs
    ) {
      throw new Error("Execution timeout exceeds the host ceiling");
    }
    return timeout;
  };

  try {
    if (worker.isolation !== "linux-bwrap" && worker.isolation !== "darwin-seatbelt") {
      throw new Error("Workspace execution requires an admitted local or Linux backend");
    }
    if (options.signal?.aborted) abort();
    await ready.promise;

    await call({
      kind: "control",
      packet: {
        type: "initialize",
        maxExecutionMs,
        pythonInterpreter,
      },
      reply: "ack",
      validate: (value): value is WireRecord =>
        record(value) && value.operation === "initialize",
      timeoutMs: startupTimeoutMs,
    });

    const tools: ToolDefinition[] = [];
    if (mode === "tools") {
      for (const name of names) {
        const native = await BUILTIN_TOOLS[name](session);
        if (!native) throw new Error(`Native metadata unavailable: ${name}`);
        const definition: ToolDefinition = {
          name,
          label: native.label,
          get description() { return native.description; },
          get parameters() { return native.parameters; },
          strict: native.strict,
          loadMode: native.loadMode,
          approval: native.approval,
          execute: async (toolCallId, params, signal, update, context) => {
            if (terminal) throw terminal;
            if (attached) {
              options.jobs!.assertCurrent();
              if (name === "read" || name === "write" || name === "edit") {
                const delegated = await options.jobs!.protocol(
                  name,
                  toolCallId,
                  params as Record<string, unknown>,
                  signal,
                  update,
                  context,
                );
                if (delegated) return delegated;
              }
            }
            return nativeCall(
              name,
              params as Record<string, unknown>,
              signal,
              update,
              undefined,
              toolCallId,
            );
          },
        };

        // No native execute/speculation/shell hook is copied into the host.
        for (const key of [
          "customFormat",
          "customWireName",
          "examples",
          "concurrency",
          "formatApprovalDetails",
        ] as const) {
          const value = native[key];
          if (value !== undefined) {
            Object.defineProperty(definition, key, {
              value,
              enumerable: true,
            });
          }
        }
        Object.defineProperty(definition, WORKSPACE_TOOL_PROVENANCE, {
          value: Object.freeze({
            workspace,
            workspaceAccess,
            sdk: "18.12.6",
            isolation: worker.isolation,
            scopeId: options.jobs?.generation,
          }),
          enumerable: true,
        });
        tools.push(definition);
      }
    }

    return {
      workspace,
      workspaceAccess,
      get retiredByCancellation() { return retiredByCancellation; },
      tools,
      adoptSession,

      executeBash: async (command, execution = {}) => {
        if (typeof command !== "string") {
          throw new Error("User bash command must be a string");
        }
        execution.signal?.throwIfAborted();
        if (execution.sessionId !== undefined) {
          await adoptSession(execution.sessionId, execution.signal);
        }
        const timeoutMs = executionTimeout(execution.timeoutMs);
        return call<BashResult>({
          kind: "bash",
          packet: {
            type: "user-bash",
            command,
            timeoutMs,
            sessionId: execution.sessionId ?? adoptedSession,
          },
          reply: "bash-result",
          validate: bashResult,
          signal: execution.signal,
          onChunk: execution.onChunk,
          timeoutMs: Math.max(requestTimeoutMs, timeoutMs + 8000),
          cancelled: value => value.cancelled,
        });
      },

      executePython: async (code, execution) => {
        if (typeof code !== "string" || !execution || !validSessionId(execution.sessionId)) {
          throw new Error("Python execution requires code and the actual native session ID");
        }
        execution.signal?.throwIfAborted();
        const timeoutMs = executionTimeout(execution.timeoutMs);
        if (mode === "tools") {
          const executor = await serializeAdoption(async () => {
            await adoptNativeSession(execution.sessionId, execution.signal);
            execution.signal?.throwIfAborted();
            if (pending.size + pythonCalls >= 32) throw new Error("Too many pending workspace calls");
            pythonCalls++;
            try { return await getPythonExecutor(); }
            catch (error) { pythonCalls--; throw error; }
          });
          try {
            let result: PythonResult;
            try {
              result = await executor.executePython(code, execution);
            } catch (error) {
              try { await closePythonExecutor(executor); }
              catch (cleanupError) {
                throw new AggregateError([error, cleanupError], "Python execution and isolation cleanup failed");
              }
              throw error;
            }
            // The private executor keeps the existing native-result + confirmed
            // OS-owner reap path. Only its kernel subtree is retired, not the
            // main workspace worker or its independently running native jobs.
            if (result.cancelled || execution.signal?.aborted) await closePythonExecutor(executor);
            return result;
          } finally {
            pythonCalls--;
          }
        }
        await adoptSession(execution.sessionId, execution.signal);
        return call<PythonResult>({
          kind: "python",
          packet: {
            type: "user-python",
            code,
            sessionId: execution.sessionId,
            timeoutMs,
            reset: execution.reset === true,
          },
          reply: "python-result",
          validate: pythonResult,
          signal: execution.signal,
          onChunk: execution.onChunk,
          sessionId: execution.sessionId,
          timeoutMs: Math.max(requestTimeoutMs, timeoutMs + 8000),
          cancelled: value => value.cancelled,
        });
      },

      source: async (request, signal) => {
        if (
          !request ||
          typeof request.path !== "string" ||
          request.path.length > 8192 ||
          /[\x00-\x1f\x7f]/.test(request.path)
        ) {
          throw new Error("Invalid workspace source path");
        }
        const valid =
          request.operation === "video"
            ? workspaceAccess === "read-only" && validWorkspaceVideoRequest(request)
            : request.operation === "read"
            ? Number.isSafeInteger(request.maxBytes) &&
              request.maxBytes >= 1 &&
              request.maxBytes <= maxSourceBytes
            : request.operation === "list" &&
              Number.isSafeInteger(request.maxEntries) &&
              request.maxEntries >= 1 &&
              request.maxEntries <= maxSourceEntries;
        if (!valid) throw new Error("Invalid or ungranted workspace source operation");
        return call<WorkspaceSourceResult>({
          kind: "source",
          packet: { type: "source", request },
          reply: "source-result",
          validate: (value): value is WorkspaceSourceResult =>
            sourceResult(value, request),
          signal,
          timeoutMs: request.operation === "video" ? Math.max(requestTimeoutMs, WORKSPACE_VIDEO_OPERATION_MS + 5000) : requestTimeoutMs,
        });
      },

      attachHostSession: (nativeSession, grant) => serializeAdoption(async () => {
        if (!options.jobs) {
          throw new Error("Admitted sessions require a fresh native job bridge");
        }
        if (attached) throw new Error("Workspace native session already attached");
        if (pythonCalls) throw new Error("Attach the native owner before starting Python execution");
        await closePythonExecutor();
        const configuration = await options.jobs.attach(nativeSession, grant);
        await call({
          kind: "control",
          packet: { type: "configure", configuration },
          reply: "ack",
          validate: (value): value is WireRecord =>
            record(value) && value.operation === "configure",
          timeoutMs: startupTimeoutMs,
        });
        // Keep the native caller's live host-pinned settings; only the worker
        // receives the bounded execution configuration above.
        adoptedSession = configuration.identity.sessionId;
        attached = true;
      }),

      close: () => closing ??= (async () => {
        fail(new Error("Workspace tools closed"));
        // A startup already owns an isolated worker before it returns its API.
        // Drain that acquisition as well as both independent resource owners.
        await adoptionTail;
        const results = await Promise.allSettled([closePythonExecutor(), exited.promise]);
        const failures = results.filter((value): value is PromiseRejectedResult => value.status === "rejected").map(value => value.reason);
        if (failures.length) throw new AggregateError(failures, "Workspace execution cleanup failed");
      })(),
    };
  } catch (error) {
    fail(error instanceof Error ? error : new Error(String(error)));
    return rejectAfterReap(error);
  } finally {
    clearTimeout(startup);
  }
}

/**
 * Native SDK user execution is authoritative: errors reject and cannot fall
 * through to host shell/Python. The SDK owns history/exclusion semantics.
 */
export function createWorkspaceUserExecutionHost(
  workspace: WorkspaceTools,
): UserExecutionHost {
  return {
    bash: (command, context) => {
      if (resolve(context.cwd) !== workspace.workspace) {
        throw new Error("User bash cwd is outside the admitted workspace");
      }
      return workspace.executeBash(command, {
        sessionId: context.sessionId,
        signal: context.signal,
        onChunk: context.onChunk,
      });
    },
    python: (code, context) => {
      if (resolve(context.cwd) !== workspace.workspace) {
        throw new Error("User Python cwd is outside the admitted workspace");
      }
      return workspace.executePython(code, {
        sessionId: context.sessionId,
        signal: context.signal,
        onChunk: context.onChunk,
      });
    },
  };
}

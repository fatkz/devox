import { randomUUID } from "node:crypto";
import { realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import type {
  AgentToolResult,
  AgentToolUpdateCallback,
} from "@oh-my-pi/pi-agent-core";
import { Settings } from "@oh-my-pi/pi-coding-agent/config/settings";
import type { ToolDefinition } from "@oh-my-pi/pi-coding-agent/extensibility/extensions/types";
import { LspTool } from "@oh-my-pi/pi-coding-agent/lsp/tool";
import { lspSchema } from "@oh-my-pi/pi-coding-agent/lsp/types";
import { LSP_READONLY_ACTIONS } from "@oh-my-pi/pi-coding-agent/lsp/servers";
import type { LspParams } from "@oh-my-pi/pi-tui/tools/lsp";
import {
  validateAdmittedLspServers,
  validateLspGrant,
  type AdmittedLspServer,
  type LspAction,
  type LspCommit,
  type LspServerState,
} from "./lsp-policy";
import {
  spawnIsolatedWorker,
  type IsolatedWorker,
  type IsolatedWorkerOptions,
  type WorkspaceAccess,
} from "./worker-isolation";
import { workspaceRuntimePaths } from "./runtime-paths";

export {
  createTypescriptLspServer,
  type AdmittedLspServer,
  type LspAction,
  type LspCommit,
  type LspServerState,
} from "./lsp-policy";

export const LSP_TOOL_PROVENANCE = Symbol.for(
  "controlled-research-harness.lsp-tool.v1",
);

export interface LspMutationRequest {
  toolCallId: string;
  params: LspParams;
  signal: AbortSignal;
}

export interface LspIntegrationOptions {
  workspace: string;
  guestWorkspace?: string;
  workspaceAccess: WorkspaceAccess;
  actions: readonly LspAction[];
  servers: readonly AdmittedLspServer[];
  spawnWorker?: (options: IsolatedWorkerOptions) => IsolatedWorker;
  isActionAllowed?: (action: LspAction) => boolean;
  approveMutation?: (
    request: LspMutationRequest,
  ) => boolean | Promise<boolean>;
  onStatus?: (servers: readonly LspServerState[]) => void;
  onServerProgress?: (event: {
    server: string;
    generation: number;
    progress: unknown;
  }) => void;
  signal?: AbortSignal;
  startupTimeoutMs?: number;
  requestTimeoutMs?: number;
  closeTimeoutMs?: number;
  lifetimeMs?: number;
  maxMessageBytes?: number;
  maxOutputBytes?: number;
}

export interface LspIntegration {
  tools: ToolDefinition[];
  status(): LspServerState[];
  commits(): LspCommit[];
  close(): Promise<void>;
}

interface Pending {
  id: string;
  resolve(result: AgentToolResult): void;
  reject(error: Error): void;
  cleanup(): void;
  update?: AgentToolUpdateCallback;
  cancellation?: Error;
}

function positive(
  value: number | undefined,
  fallback: number,
  label: string,
): number {
  const result = value ?? fallback;
  if (!Number.isSafeInteger(result) || result < 1) {
    throw new Error(`${label} must be a positive safe integer`);
  }
  return result;
}

function resultShape(value: unknown): value is AgentToolResult {
  return (
    !!value &&
    typeof value === "object" &&
    Array.isArray((value as AgentToolResult).content)
  );
}

export async function createLspIntegration(
  options: LspIntegrationOptions,
): Promise<LspIntegration> {
  options.signal?.throwIfAborted();
  if (!options.spawnWorker && process.platform !== "linux") {
    throw new Error(
      "LSP requires an admitted Linux worker backend; local macOS execution is disabled",
    );
  }

  const servers = validateAdmittedLspServers(options.servers);
  const grant = validateLspGrant({
    workspaceAccess: options.workspaceAccess,
    actions: options.actions,
  });
  const maximum = positive(options.maxMessageBytes, 8 * 1024 * 1024, "maxMessageBytes");
  if (maximum < 4096) throw new Error("maxMessageBytes must be at least 4096");
  const startupTimeoutMs = positive(options.startupTimeoutMs, 30_000, "startupTimeoutMs");
  const requestTimeoutMs = positive(options.requestTimeoutMs, 120_000, "requestTimeoutMs");
  const closeTimeoutMs = positive(options.closeTimeoutMs, 5000, "closeTimeoutMs");
  const lifetimeMs = positive(options.lifetimeMs, 86_400_000, "lifetimeMs");
  const maxOutputBytes = positive(options.maxOutputBytes, 64 * 1024 * 1024, "maxOutputBytes");

  const executable = realpathSync(process.execPath);
  const bootstrap = realpathSync(join(import.meta.dir, "lsp-worker.ts"));
  const policyFile = realpathSync(join(import.meta.dir, "lsp-policy.ts"));
  const readOnlyPaths = [
    ...new Set([
      executable,
      bootstrap,
      policyFile,
      ...workspaceRuntimePaths(),
      ...servers.flatMap(server => [
        server.executable,
        ...(server.readOnlyPaths ?? []),
      ]),
    ]),
  ];

  let worker: IsolatedWorker;
  try {
    worker = (options.spawnWorker ?? spawnIsolatedWorker)({
      workspace: options.workspace,
      guestWorkspace: options.guestWorkspace,
      workspaceAccess: grant.workspaceAccess,
      executable,
      args: [
        "--no-env-file",
        "--no-install",
        "--config=/dev/null",
        bootstrap,
        String(maximum),
      ],
      readOnlyPaths,
      timeoutMs: lifetimeMs,
      maxOutputBytes,
    });
  } catch (error) {
    throw new Error(
      `LSP runtime prerequisite unavailable; provision approved executables/runtime mounts separately, without autoinstall (${String(error)})`,
    );
  }

  const ready = Promise.withResolvers<void>();
  const exited = Promise.withResolvers<void>();
  const shutdown = new AbortController();
  let pending: Pending | undefined;
  let terminal: Error | undefined;
  let initialized = false;
  let disposed = false;
  let workerClosed = false;
  let closeCall: Promise<void> | undefined;
  let closeTimer: NodeJS.Timeout | undefined;
  let startupTimer: NodeJS.Timeout | undefined;
  let cleanupFailure: unknown;
  let stdout = Buffer.alloc(0);
  let stderr = "";
  let writes = Promise.resolve();
  const commits: LspCommit[] = [];
  const requestIds = new Set<string>();
  const sequences = new Map<string, number>();
  let states: LspServerState[] = servers.map(server => ({
    name: server.name,
    executable: server.executable,
    fileTypes: [...server.fileTypes],
    status: "available",
    generation: 0,
  }));

  const copyStates = (): LspServerState[] =>
    states.map(state => ({ ...state, fileTypes: [...state.fileTypes] }));

  const publish = (): void => {
    options.onStatus?.(copyStates());
  };

  const dispose = (): void => {
    if (disposed) return;
    disposed = true;
    try {
      worker.dispose();
    } catch (error) {
      cleanupFailure = error;
    }
  };

  const send = (message: unknown): Promise<void> => {
    const line = JSON.stringify(message) + "\n";
    if (Buffer.byteLength(line) > maximum) {
      return Promise.reject(new Error("LSP request exceeds message bound"));
    }
    writes = writes.then(async () => {
      if (workerClosed) throw new Error("LSP worker is closed");
      const written = Promise.withResolvers<void>();
      worker.process.stdin.write(line, error =>
        error ? written.reject(error) : written.resolve(),
      );
      await written.promise;
    });
    return writes;
  };

  const markTerminal = (error: Error): void => {
    if (terminal) return;
    terminal = error;
    shutdown.abort(error);
    clearTimeout(startupTimer);
    ready.reject(error);
    states = states.map(state => ({ ...state, status: "closing" }));
    try {
      publish();
    } catch (publishError) {
      cleanupFailure ??= publishError;
    }
  };

  const finish = (error: Error, graceful: boolean): Promise<void> => {
    markTerminal(error);
    if (closeCall) return closeCall;

    closeCall = (async () => {
      const deadline = Promise.withResolvers<never>();
      const timer = setTimeout(
        () =>
          deadline.reject(
            new Error("LSP isolation backend did not confirm exit"),
          ),
        closeTimeoutMs + 5000,
      );
      closeTimer = setTimeout(dispose, closeTimeoutMs);

      const closing = (async () => {
        if (graceful && !workerClosed) {
          try {
            await send({ type: "close" });
          } catch {
            dispose();
          }
        } else {
          dispose();
        }
        await exited.promise;
      })();

      try {
        await Promise.race([closing, deadline.promise]);
      } catch (closeError) {
        if (cleanupFailure) {
          throw new AggregateError(
            [closeError, cleanupFailure],
            "LSP close and isolation cleanup failed",
          );
        }
        throw closeError;
      } finally {
        clearTimeout(timer);
        clearTimeout(closeTimer);
      }

      if (cleanupFailure) throw cleanupFailure;
    })();

    void closeCall.catch(() => {});
    return closeCall;
  };

  const fail = (error: Error): void => {
    const call = pending;
    pending = undefined;
    call?.cleanup();
    call?.reject(error);
    void finish(error, false);
  };

  const onClose = (): void => {
    if (workerClosed) return;
    workerClosed = true;
    clearTimeout(startupTimer);
    clearTimeout(closeTimer);
    options.signal?.removeEventListener("abort", onAbort);
    const error =
      terminal ??
      new Error(
        `LSP worker exited${stderr ? `: ${stderr}` : ""}`,
      );
    markTerminal(error);
    const call = pending;
    pending = undefined;
    call?.cleanup();
    call?.reject(call.cancellation ?? error);
    states = states.map(state => ({ ...state, status: "closed" }));
    try {
      publish();
    } catch (error) {
      cleanupFailure ??= error;
    }
    dispose();
    exited.resolve();
  };

  const onAbort = (): void => {
    void finish(
      new DOMException("LSP session cancelled", "AbortError"),
      true,
    );
  };

  worker.process.once("error", error => fail(error));
  worker.process.once("close", onClose);
  worker.process.stdin.on("error", error => {
    if (!terminal) fail(error);
  });
  worker.process.stderr.on("data", (chunk: Buffer) => {
    if (stderr.length < 8192) {
      stderr += chunk.toString("utf8").slice(0, 8192 - stderr.length);
    }
  });
  worker.process.stdout.on("data", (chunk: Buffer) => {
    try {
      stdout = Buffer.concat([stdout, chunk]);
      let end: number;
      while ((end = stdout.indexOf(10)) >= 0) {
        if (end > maximum) throw new Error("LSP response exceeds message bound");
        const message = JSON.parse(stdout.subarray(0, end).toString("utf8"));
        stdout = stdout.subarray(end + 1);
        if (!message || typeof message !== "object" || Array.isArray(message)) {
          throw new Error("Malformed LSP worker message");
        }

        if (message.type === "status") {
          if (!Array.isArray(message.servers) || message.servers.length !== servers.length) {
            throw new Error("Invalid LSP server status");
          }
          states = message.servers.map((state: LspServerState, index: number) => {
            const admitted = servers[index]!;
            if (
              !state ||
              state.name !== admitted.name ||
              state.executable !== admitted.executable ||
              JSON.stringify(state.fileTypes) !== JSON.stringify(admitted.fileTypes) ||
              !["available", "connecting", "ready", "error", "closing", "closed"].includes(state.status) ||
              !Number.isSafeInteger(state.generation) ||
              state.generation < 0 ||
              (state.workerPid !== undefined &&
                (!Number.isSafeInteger(state.workerPid) || state.workerPid < 1)) ||
              (state.error !== undefined && typeof state.error !== "string")
            ) {
              throw new Error("Unadmitted LSP server status identity");
            }
            return { ...state, fileTypes: [...state.fileTypes] };
          });
          publish();
          continue;
        }

        if (message.type === "server-progress") {
          if (
            !servers.some(server => server.name === message.server) ||
            !Number.isSafeInteger(message.generation) ||
            message.generation < 1
          ) {
            throw new Error("Unadmitted LSP progress identity");
          }
          options.onServerProgress?.({
            server: message.server,
            generation: message.generation,
            progress: message.progress,
          });
          continue;
        }

        if (message.type === "commit") {
          const commit = message.commit as LspCommit;
          if (
            !commit ||
            !requestIds.has(commit.requestId) ||
            commit.sequence !== (sequences.get(commit.requestId) ?? 0) + 1 ||
            !["apply", "recovery"].includes(commit.phase) ||
            !["write", "mkdir", "mkdtemp", "rename", "delete"].includes(commit.kind) ||
            !Array.isArray(commit.paths) ||
            commit.paths.length < 1 ||
            commit.paths.length > 2 ||
            commit.paths.some(path => typeof path !== "string") ||
            commits.length >= 10_000
          ) {
            throw new Error("Invalid or excessive completed LSP mutation receipt");
          }
          sequences.set(commit.requestId, commit.sequence);
          commits.push({ ...commit, paths: [...commit.paths] });
          continue;
        }

        if (message.type === "ready") {
          if (
            initialized ||
            terminal ||
            message.protocol !== 2 ||
            states.some(state => state.status !== "ready")
          ) {
            throw new Error("Invalid LSP worker handshake");
          }
          initialized = true;
          clearTimeout(startupTimer);
          ready.resolve();
          continue;
        }

        if (message.type === "startup-error") {
          throw new Error(String(message.message));
        }

        if (message.type === "closed") {
          if (
            !Number.isSafeInteger(message.unsettledCommits) ||
            message.unsettledCommits < 0
          ) {
            throw new Error("Invalid LSP close acknowledgement");
          }
          if (message.unsettledCommits > 0) {
            cleanupFailure = new Error(
              `LSP closed with ${message.unsettledCommits} guarded syscall(s) lacking completion facts; inspect workspace before resuming`,
            );
          }
          dispose();
          continue;
        }

        const call = pending;
        if (!call || call.id !== message.id || !initialized) {
          throw new Error("Unknown LSP worker request ID");
        }
        if (message.type === "progress" && resultShape(message.result)) {
          if (!call.cancellation) call.update?.(message.result);
          continue;
        }
        if (
          (message.type === "result" && resultShape(message.result)) ||
          (message.type === "error" &&
            typeof message.message === "string" &&
            typeof message.name === "string")
        ) {
          pending = undefined;
          call.cleanup();
          if (call.cancellation) {
            call.reject(call.cancellation);
            void finish(call.cancellation, true);
          } else if (message.type === "result") {
            call.resolve(message.result);
          } else {
            const error = new Error(message.message);
            error.name = message.name;
            call.reject(error);
          }
          continue;
        }
        throw new Error("Malformed LSP worker response");
      }
      if (stdout.length > maximum) throw new Error("LSP response exceeds message bound");
    } catch (error) {
      fail(error instanceof Error ? error : new Error(String(error)));
    }
  });

  options.signal?.addEventListener("abort", onAbort, { once: true });
  if (worker.process.exitCode !== null) onClose();

  startupTimer = setTimeout(
    () => fail(new Error("LSP startup prerequisite/deadline failure")),
    startupTimeoutMs,
  );

  try {
    if (options.signal?.aborted) onAbort();
    if (!terminal) {
      await send({ type: "initialize", servers, grant, startupTimeoutMs });
    }
    await ready.promise;

    const native = new LspTool({
      cwd: resolve(options.guestWorkspace ?? options.workspace),
      hasUI: false,
      hasEditTool: grant.workspaceAccess === "read-write",
      lspReadOnly: grant.workspaceAccess === "read-only",
      enableLsp: true,
      enableMCP: false,
      enableIrc: false,
      restrictToolNames: true,
      skills: [],
      settings: Settings.isolated({
        "launch.enabled": false,
        "lsp.shared": false,
      }),
      getSessionFile: () => null,
      getSessionSpawns: () => "",
      isToolActive: name => name === "lsp",
    });

    const definition: ToolDefinition = {
      name: native.name,
      label: native.label,
      description: native.description,
      parameters: native.parameters,
      strict: native.strict,
      loadMode: native.loadMode,
      approval: native.approval,
      formatApprovalDetails: native.formatApprovalDetails,
      execute: (toolCallId, raw, signal, onUpdate) => {
        if (terminal) return Promise.reject(terminal);
        if (pending) return Promise.reject(new Error("LSP worker is busy"));

        let params: LspParams;
        try {
          params = lspSchema.assert(JSON.parse(JSON.stringify(raw))) as LspParams;
          if (
            !grant.actions.includes(params.action) ||
            options.isActionAllowed?.(params.action) === false
          ) {
            throw new Error("LSP action is outside the live host grant");
          }
          if (
            !LSP_READONLY_ACTIONS.has(params.action) &&
            grant.workspaceAccess !== "read-write"
          ) {
            throw new Error("Read-only workspace grant cannot execute LSP write-tier actions");
          }
        } catch (error) {
          return Promise.reject(error);
        }

        const completion = Promise.withResolvers<AgentToolResult>();
        const controller = new AbortController();
        const combined = AbortSignal.any([
          shutdown.signal,
          controller.signal,
          ...(signal ? [signal] : []),
        ]);
        const id = randomUUID();
        requestIds.add(id);

        const cancel = (): void => {
          const call = pending;
          if (!call || call.id !== id || call.cancellation) return;
          call.cancellation =
            combined.reason instanceof Error
              ? combined.reason
              : new DOMException("LSP request cancelled", "AbortError");
          void send({ type: "cancel", id }).catch(error =>
            fail(error instanceof Error ? error : new Error(String(error))),
          );
          void finish(call.cancellation, true);
        };

        const timeout = setTimeout(
          () => controller.abort(new Error("LSP request timed out")),
          requestTimeoutMs,
        );
        pending = {
          id,
          resolve: completion.resolve,
          reject: completion.reject,
          update: onUpdate,
          cleanup: () => {
            clearTimeout(timeout);
            combined.removeEventListener("abort", cancel);
          },
        };
        combined.addEventListener("abort", cancel, { once: true });

        void (async () => {
          try {
            combined.throwIfAborted();
            const writeTier = !LSP_READONLY_ACTIONS.has(params.action);
            if (
              writeTier &&
              (!options.approveMutation ||
                (await options.approveMutation({
                  toolCallId,
                  params: JSON.parse(JSON.stringify(params)) as LspParams,
                  signal: combined,
                })) !== true)
            ) {
              throw new Error("LSP mutation requires operator approval");
            }
            combined.throwIfAborted();
            if (
              options.isActionAllowed?.(params.action) === false ||
              terminal ||
              pending?.id !== id
            ) {
              throw new Error("LSP action grant expired before dispatch");
            }
            await send({
              type: "execute",
              id,
              toolCallId,
              params,
              approved: writeTier,
            });
          } catch (error) {
            const call = pending;
            if (!call || call.id !== id) return;
            pending = undefined;
            call.cleanup();
            call.reject(error instanceof Error ? error : new Error(String(error)));
          }
        })();

        if (combined.aborted) cancel();
        return completion.promise;
      },
    };

    Object.defineProperty(definition, LSP_TOOL_PROVENANCE, { value: true });

    return {
      tools: [definition],
      status: copyStates,
      commits: () => commits.map(commit => ({ ...commit, paths: [...commit.paths] })),
      close: () => finish(new Error("LSP integration closed"), true),
    };
  } catch (error) {
    const original = error instanceof Error ? error : new Error(String(error));
    try {
      await finish(original, false);
    } catch (cleanupError) {
      throw new AggregateError(
        [original, cleanupError],
        "LSP startup and cleanup failed",
      );
    }
    throw original;
  } finally {
    clearTimeout(startupTimer);
  }
}

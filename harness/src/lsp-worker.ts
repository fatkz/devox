import { once } from "node:events";
import { setImmediate as waitForNextTurn } from "node:timers/promises";
import {
  accessSync,
  constants,
  lstatSync,
  realpathSync,
} from "node:fs";
import { Settings } from "@oh-my-pi/pi-coding-agent/config/settings";
import {
  getActiveOrPendingClient,
  getOrCreateClient,
  setSharedLspEnabled,
  shutdownAll,
} from "@oh-my-pi/pi-coding-agent/lsp/client";
import { installLspHostPolicy } from "@oh-my-pi/pi-coding-agent/lsp/host-policy";
import { LspTool } from "@oh-my-pi/pi-coding-agent/lsp/tool";
import { lspSchema } from "@oh-my-pi/pi-coding-agent/lsp/types";
import type {
  LspClient,
  ServerConfig,
} from "@oh-my-pi/pi-coding-agent/lsp/types";
import type { LspParams } from "@oh-my-pi/pi-tui/tools/lsp";
import { initThemeSync } from "@oh-my-pi/pi-tui/theme";
import {
  LspPolicy,
  validateAdmittedLspServers,
  validateLspGrant,
  workspaceLspPath,
  type AdmittedLspServer,
  type LspGrant,
  type LspServerState,
} from "./lsp-policy";

const maximum = Number(process.argv[2]);
if (!Number.isSafeInteger(maximum) || maximum < 4096) {
  throw new Error("Invalid LSP IPC message bound");
}
// Native headless aggregate/reload formatting uses the same packaged symbols.
initThemeSync("unicode", false, "dark", "dark");

const workspace = realpathSync(process.cwd());
const lifetime = new AbortController();
let phase: "new" | "initializing" | "ready" | "closing" | "closed" = "new";
let servers: AdmittedLspServer[] = [];
let states: LspServerState[] = [];
let grant: LspGrant;
let policy: LspPolicy | undefined;
let uninstall: (() => void) | undefined;
let initialization: Promise<void> | undefined;
let execution: Promise<void> | undefined;
let active: { id: string; controller: AbortController } | undefined;
let stopping: Promise<void> | undefined;
let output = Promise.resolve();
let queuedBytes = 0;
let nextGeneration = 0;

const instances = new Map<string, LspClient>();
const generations = new WeakMap<LspClient, number>();
const configs: Record<string, ServerConfig> = Object.create(null);

function send(message: unknown): void {
  const line = JSON.stringify(message) + "\n";
  const bytes = Buffer.byteLength(line);
  if (bytes > maximum || queuedBytes + bytes > maximum * 4) {
    throw new Error("LSP worker output exceeds message/queue bound");
  }
  queuedBytes += bytes;
  output = output.then(async () => {
    if (!process.stdout.write(line)) await once(process.stdout, "drain");
    queuedBytes -= bytes;
  });
  void output.catch(() => process.exit(1));
}

function reportStatus(): void {
  send({ type: "status", servers: states });
}

function observe(client: LspClient): string {
  const name = policy!.rememberClient(client);
  if (!generations.has(client)) generations.set(client, ++nextGeneration);
  if (instances.get(name) !== client) {
    instances.set(name, client);
    void client.proc.exited.then(
      () => {
        if (instances.get(name) !== client || phase === "closed") return;
        states = states.map(state =>
          state.name === name
            ? {
                ...state,
                status: phase === "closing" ? "closing" : "error",
                error:
                  phase === "closing"
                    ? undefined
                    : "Admitted language-server process exited",
              }
            : state,
        );
        reportStatus();
      },
      error => {
        if (instances.get(name) !== client || phase === "closed") return;
        states = states.map(state =>
          state.name === name
            ? { ...state, status: "error", error: String(error) }
            : state,
        );
        reportStatus();
      },
    );
  }

  states = states.map(state =>
    state.name === name
      ? {
          ...state,
          status: phase === "closing" ? "closing" : client.status,
          generation: generations.get(client)!,
          workerPid: client.proc.pid,
          error: undefined,
        }
      : state,
  );
  return name;
}

async function refreshStatus(): Promise<void> {
  for (const [name, config] of Object.entries(configs)) {
    try {
      const client = await getActiveOrPendingClient(
        config,
        workspace,
        AbortSignal.timeout(500),
      );
      if (client && client.proc.exitCode === null) {
        observe(client);
      } else if (phase !== "closing" && phase !== "closed") {
        states = states.map(state =>
          state.name === name
            ? {
                ...state,
                status: "error",
                error: state.error ?? "Admitted language server is not active",
              }
            : state,
        );
      }
    } catch (error) {
      if (phase !== "closing" && phase !== "closed") {
        states = states.map(state =>
          state.name === name
            ? { ...state, status: "error", error: String(error) }
            : state,
        );
      }
    }
  }
  reportStatus();
}

function normalizeParams(raw: unknown, signal: AbortSignal): LspParams {
  const params = lspSchema.assert(raw) as LspParams;
  if (params.file && params.file !== "*") {
    params.file = workspaceLspPath(workspace, params.file, signal);
  }
  if (params.action === "rename_file" && params.new_name) {
    params.new_name = workspaceLspPath(workspace, params.new_name, signal);
  }
  if (params.payload !== undefined) {
    const payload = JSON.parse(params.payload);
    const visit = (value: unknown, depth: number): void => {
      if (depth > 32) throw new Error("LSP payload nesting exceeds bound");
      if (typeof value === "string" && value.startsWith("file:")) {
        workspaceLspPath(workspace, value, signal);
      }
      if (value && typeof value === "object") {
        for (const [key, child] of Object.entries(value)) {
          if (
            typeof child === "string" &&
            (/uri$/i.test(key) || /^(path|fileName|filePath)$/i.test(key))
          ) {
            workspaceLspPath(workspace, child, signal);
          }
          visit(child, depth + 1);
        }
      }
    };
    visit(payload, 0);
  }
  return params;
}

async function initialize(message: Record<string, unknown>): Promise<void> {
  if (phase !== "new") throw new Error("Duplicate LSP initialization");
  phase = "initializing";
  servers = validateAdmittedLspServers(
    message.servers as AdmittedLspServer[],
  );
  grant = validateLspGrant(message.grant as LspGrant);

  const startupTimeoutMs = Number(message.startupTimeoutMs);
  if (!Number.isSafeInteger(startupTimeoutMs) || startupTimeoutMs < 1) {
    throw new Error("Invalid LSP startup deadline");
  }

  for (const server of servers) {
    lifetime.signal.throwIfAborted();
    try {
      if (
        realpathSync(server.executable) !== server.executable ||
        !lstatSync(server.executable).isFile()
      ) {
        throw new Error("not an exact regular executable");
      }
      lifetime.signal.throwIfAborted();
      accessSync(server.executable, constants.X_OK);
    } catch (error) {
      throw new Error(
        `LSP prerequisite missing for ${server.name}: provision executable and exact runtime separately; no automatic installation (${String(error)})`,
      );
    }

    configs[server.name] = {
      command: server.executable,
      resolvedCommand: server.executable,
      args: server.args,
      fileTypes: server.fileTypes,
      rootMarkers: ["."],
      languageId: server.languageId,
      initOptions: server.initOptions,
      settings: server.settings,
    };
  }

  states = servers.map(server => ({
    name: server.name,
    executable: server.executable,
    fileTypes: [...server.fileTypes],
    status: "connecting",
    generation: 0,
  }));

  policy = new LspPolicy({
    workspace,
    grant,
    configs,
    signal: lifetime.signal,
    onCommit: commit => send({ type: "commit", commit }),
  });
  const runtimePolicy = policy;

  uninstall = installLspHostPolicy({
    configuration: cwd => runtimePolicy.configuration(cwd),
    beforeSpawn: (config, cwd) => {
      runtimePolicy.beforeSpawn(config, cwd);
      const name = Object.entries(configs).find(([, value]) => value === config)![0];
      states = states.map(state =>
        state.name === name
          ? { ...state, status: "connecting", error: undefined }
          : state,
      );
      reportStatus();
    },
    allowServerEdit: context => runtimePolicy.allowServerEdit(context),
    beforeWorkspaceEdit: (edit, context) =>
      runtimePolicy.beforeWorkspaceEdit(edit, context),
    beforeRenameFiles: (references, source, dest, context) =>
      runtimePolicy.beforeRenameFiles(references, source, dest, context),
    beforeCommit: (mutation, context, mutationPhase) =>
      runtimePolicy.beforeCommit(mutation, context, mutationPhase),
    afterCommit: (mutation, context) =>
      runtimePolicy.afterCommit(mutation, context),
    onProgress: (client, progress) => {
      const server = observe(client);
      send({
        type: "server-progress",
        server,
        generation: generations.get(client)!,
        progress,
      });
    },
  });

  setSharedLspEnabled(false);
  reportStatus();
  const startupSignal = AbortSignal.any([
    lifetime.signal,
    AbortSignal.timeout(startupTimeoutMs),
  ]);

  const results = await Promise.allSettled(
    Object.entries(configs).map(async ([name, config]) => {
      try {
        observe(await getOrCreateClient(config, workspace, undefined, startupSignal));
      } catch (error) {
        states = states.map(state =>
          state.name === name
            ? { ...state, status: "error", error: String(error) }
            : state,
        );
        reportStatus();
        throw error;
      }
    }),
  );

  lifetime.signal.throwIfAborted();
  const failures = results.filter(
    (result): result is PromiseRejectedResult => result.status === "rejected",
  );
  if (failures.length) {
    throw new AggregateError(
      failures.map(result => result.reason),
      "Admitted LSP initialization failed; provision its runtime separately",
    );
  }

  phase = "ready";
  reportStatus();
  send({ type: "ready", protocol: 2 });
}

async function execute(message: Record<string, unknown>): Promise<void> {
  const id = message.id;
  if (
    phase !== "ready" ||
    active ||
    typeof id !== "string" ||
    !/^[a-zA-Z0-9-]{1,128}$/.test(id) ||
    typeof message.toolCallId !== "string" ||
    message.toolCallId.length > 1024
  ) {
    throw new Error("Invalid or concurrent LSP request");
  }

  const controller = new AbortController();
  active = { id, controller };
  const signal = AbortSignal.any([controller.signal, lifetime.signal]);

  try {
    const params = normalizeParams(message.params, signal);
    const operation = policy!.begin(id, params, message.approved === true, signal);
    const tool = new LspTool({
      cwd: workspace,
      hasUI: false,
      hasEditTool: grant.workspaceAccess === "read-write",
      lspReadOnly: grant.workspaceAccess === "read-only",
      enableLsp: true,
      enableMCP: false,
      enableIrc: false,
      restrictToolNames: true,
      skills: [],
      rules: [],
      activeRules: [],
      contextFiles: [],
      settings: Settings.isolated({
        "launch.enabled": false,
        "lsp.shared": false,
      }),
      getSessionFile: () => null,
      getSessionSpawns: () => "",
      isToolActive: name => name === "lsp",
    });

    const result = await policy!.run(operation, () =>
      tool.execute(
        message.toolCallId as string,
        params,
        signal,
        result => send({ type: "progress", id, result }),
      ),
    );

    await refreshStatus();
    send({ type: "result", id, result });
  } catch (error) {
    await refreshStatus();
    send({
      type: "error",
      id,
      name: error instanceof Error ? error.name : "Error",
      message: error instanceof Error ? error.message : String(error),
    });
  } finally {
    active = undefined;
  }
}

function stop(): Promise<void> {
  if (stopping) return stopping;
  phase = "closing";
  policy?.close();
  active?.controller.abort();
  lifetime.abort();
  states = states.map(state => ({ ...state, status: "closing" }));
  reportStatus();

  stopping = (async () => {
    await Promise.allSettled(
      [initialization, execution].filter(
        (task): task is Promise<void> => task !== undefined,
      ),
    );
    await shutdownAll();

    // An already-submitted syscall may complete after its caller was aborted.
    // Keep receiving afterCommit facts before acknowledging close. The SDK has
    // no failure callback for guarded syscalls, so a missing completion remains
    // explicitly uncertain rather than becoming a fabricated "no writes".
    const deadline = Date.now() + 1000;
    while (policy && policy.unsettledCommits() > 0 && Date.now() < deadline) {
      await waitForNextTurn();
    }

    states = states.map(state => ({ ...state, status: "closed" }));
    phase = "closed";
    reportStatus();
    send({
      type: "closed",
      unsettledCommits: policy?.unsettledCommits() ?? 0,
    });
    uninstall?.();
    await output;
    process.stdin.destroy();
  })();
  return stopping;
}

let pending = Buffer.alloc(0);
try {
  for await (const chunk of process.stdin) {
    pending = Buffer.concat([
      pending,
      Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk),
    ]);
    let end: number;
    while ((end = pending.indexOf(10)) >= 0) {
      if (end > maximum) throw new Error("LSP IPC request exceeds bound");
      const message = JSON.parse(pending.subarray(0, end).toString("utf8"));
      pending = pending.subarray(end + 1);
      if (!message || typeof message !== "object" || Array.isArray(message)) {
        throw new Error("Malformed LSP IPC message");
      }

      if (message.type === "initialize") {
        if (initialization) throw new Error("Duplicate LSP initialization");
        initialization = initialize(message);
        void initialization.catch(error => {
          send({
            type: "startup-error",
            message: error instanceof Error ? error.message : String(error),
          });
          void stop();
        });
      } else if (message.type === "execute") {
        if (execution && active) throw new Error("Concurrent LSP request");
        execution = execute(message);
        void execution.catch(error => {
          process.stderr.write(`${String(error)}\n`);
          void stop();
        });
      } else if (message.type === "cancel") {
        if (active?.id === message.id) active.controller.abort();
      } else if (message.type === "close") {
        void stop();
      } else {
        throw new Error("Unknown LSP IPC message");
      }
    }
    if (pending.length > maximum) throw new Error("LSP IPC request exceeds bound");
  }
  if (pending.length) throw new Error("Truncated LSP IPC request");
} finally {
  await stop();
}

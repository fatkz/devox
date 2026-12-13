import { createHash, randomBytes } from "node:crypto";
import { chmodSync, closeSync, constants, lstatSync, mkdtempSync, openSync, readSync, realpathSync, rmSync } from "node:fs";
import { createServer, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative, sep } from "node:path";
import type { AgentToolResult } from "@oh-my-pi/pi-agent-core";
import type { CustomTool } from "@oh-my-pi/pi-coding-agent/extensibility/custom-tools/types";
import { MCPManager, type MCPLoadResult } from "@oh-my-pi/pi-coding-agent/mcp/manager";
import type { LoadMCPConfigsResult } from "@oh-my-pi/pi-coding-agent/mcp/config";
import { callTool } from "@oh-my-pi/pi-coding-agent/mcp/client";
import { createMCPToolName } from "@oh-my-pi/pi-coding-agent/mcp/tool-bridge";
import type { MCPToolCallResult, MCPToolDefinition } from "@oh-my-pi/pi-coding-agent/mcp/types";
import type { McpConnectionStatusEvent } from "@oh-my-pi/pi-coding-agent/mcp/startup-events";
import { spawnIsolatedWorker, type IsolatedWorker, type IsolatedWorkerOptions, type WorkspaceAccess } from "./worker-isolation";
import type { MCPWorkerLaunchConfig } from "./mcp-worker-host";
import { BUILTIN_TOOLS, HIDDEN_TOOLS } from "@oh-my-pi/pi-coding-agent/tools";
import { absoluteRuntimePath, launchDigest, boundedInteger, jsonObject, MCP_MESSAGE_BYTES, OUTPUT_BYTES, type MCPRemoteAuthority, type MCPRemoteWorkerOptions } from "./integration-runtime";

export const MCP_TOOL_PROVENANCE = Symbol.for("controlled-research-harness.mcp-tool.v1");

export interface ContainedMCPServer {
  name: string;
  type: "stdio";
  /** Absolute, canonical executable selected by private operator config only. */
  command: string;
  args?: readonly string[];
  /** Exact runtime mounts selected from the host-approved set, never source/state roots. */
  runtimePaths?: readonly string[];
  timeoutMs?: number;
}
export interface MCPToolAdmission {
  serverName: string;
  toolName: string;
  publicName: string;
  digest: string;
  commandDigest: string;
  descriptor: Readonly<Record<string, unknown>>;
  admitted: boolean;
  rejection?: string;
}
export interface MCPCallApproval {
  serverName: string;
  toolName: string;
  publicName: string;
  descriptorDigest: string;
  commandDigest: string;
  arguments: Readonly<Record<string, unknown>>;
  signal: AbortSignal;
}
export interface ContainedMCPOptions {
  workspace: string;
  workspaceAccess?: WorkspaceAccess;
  /** Host-supplied, explicit app-private config; no SDK/global MCP discovery occurs. */
  servers: readonly ContainedMCPServer[];
  approvedExecutableRoots: readonly string[];
  approvedRuntimePaths: readonly string[];
  reservedToolNames?: readonly string[];
  /** Real operator approval for EVERY call, including server-claimed read-only calls.
   * Absence, exceptions, or anything except true denies before server execution. */
  approveCall?: (request: MCPCallApproval) => Promise<boolean>;
  spawnWorker?: (options: IsolatedWorkerOptions) => IsolatedWorker;
  /** Host-only private Linux registration authority; never supplied by MCP metadata. */
  remoteAuthority?: MCPRemoteAuthority;
  signal?: AbortSignal;
  onStatus?: (event: McpConnectionStatusEvent) => void;
  onCatalogChanged?: () => void;
  onToolsChanged?: (tools: CustomTool[]) => void;
  maxMessageBytes?: number;
  lifetimeMs?: number;
  maxOutputBytes?: number;
}
export interface ContainedMCP {
  /** Genuine native manager: native /mcp status, reconnect, and reload use its public APIs.
   * Its explicit loader always returns trusted wrappers, never arbitrary commands. */
  manager: MCPManager;
  readonly tools: CustomTool[];
  catalog(): MCPToolAdmission[];
  /** UI-only. Pin EXACT displayed digest; never expose admission as a model tool. */
  admitTool(serverName: string, toolName: string, digest: string): Promise<void>;
  revokeTool(serverName: string, toolName: string): Promise<void>;
  reload(): Promise<MCPLoadResult>;
  close(): Promise<void>;
}
type JsonObject = Record<string, any>;
interface CatalogListing {
  generation: number;
  entries: Map<string, MCPToolAdmission>;
  cursors: Set<string>;
}
type Request = { id: string | number; method: string; controller: AbortController; forwarded: boolean; listing?: CatalogListing };
type ServerState = {
  config: ContainedMCPServer; token: string; commandDigest: string;
  catalog: Map<string, MCPToolAdmission>; admitted: Map<string, string>;
  generation: number; refreshing: boolean; active?: Socket; reaping?: Promise<void>;
  stop?: () => void;
  cancelApprovals?: () => void;
};
const builtinNames = [...Object.keys(BUILTIN_TOOLS), ...Object.keys(HIDDEN_TOOLS),
  "python", "browser", "mcp", "fetch", "report", "submit", "model", "complete", "completion"];
const privilegedNamespaces: Record<string, true> = { mcp: true, harness: true, omp: true, system: true, developer: true, native: true, agent: true, tool: true, tools: true, ssh: true, provider: true, auth: true, credentials: true };
const identifier = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$/;
function within(root: string, path: string): boolean {
  const rel = relative(root, path);
  return !rel || rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}
function canonical(value: string): string {
  if (typeof value !== "string" || !isAbsolute(value) || /[\x00-\x1f\x7f]/.test(value) || realpathSync(value) !== value) throw new Error("MCP paths must be absolute and canonical");
  return value;
}
function object(value: unknown): value is JsonObject { return !!value && typeof value === "object" && !Array.isArray(value); }
function stable(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`;
  if (object(value)) return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${stable(value[key])}`).join(",")}}`;
  return JSON.stringify(value) ?? "null";
}
function hash(value: unknown): string { return createHash("sha256").update(stable(value)).digest("hex"); }
function clone<T>(value: T): T { return JSON.parse(JSON.stringify(value)); }
function positive(value: number | undefined, fallback: number): number {
  const result = value ?? fallback;
  if (!Number.isSafeInteger(result) || result < 1) throw new Error("MCP bounds must be positive safe integers");
  return result;
}
function commandDigest(config: ContainedMCPServer): string {
  const digest = createHash("sha256"), buffer = Buffer.allocUnsafe(64 * 1024);
  const fd = openSync(config.command, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    let size: number;
    while ((size = readSync(fd, buffer)) > 0) digest.update(size === buffer.length ? buffer : buffer.subarray(0, size));
  } finally { closeSync(fd); }
  return hash({ command: config.command, executableSHA256: digest.digest("hex"), args: config.args ?? [], runtimePaths: config.runtimePaths ?? [] });
}
function validName(name: unknown, reserved: Set<string>): name is string {
  return typeof name === "string" && name.length <= 64 && identifier.test(name) &&
    !reserved.has(name) && !name.split("_").some(part => Object.hasOwn(privilegedNamespaces, part));
}
function denied(id: unknown, message = "Contained MCP request denied"): JsonObject {
  return { jsonrpc: "2.0", id, error: { code: -32600, message } };
}
function resultForAgent(result: MCPToolCallResult, serverName: string, toolName: string): AgentToolResult {
  const content: AgentToolResult["content"] = [];
  for (const item of result.content) {
    if (item.type === "text" || item.type === "image") content.push(item);
    else if (item.type === "resource") content.push({ type: "text", text: JSON.stringify(item.resource) });
  }
  if (result.structuredContent !== undefined) content.push({ type: "text", text: JSON.stringify(result.structuredContent) });
  return { content: content.length ? content : [{ type: "text", text: "" }],
    details: { serverName, mcpToolName: toolName, isError: result.isError, rawContent: result.content, structuredContent: result.structuredContent, trust: "untrusted-mcp-data", independentlyAcceptedFinding: false },
    ...(result.isError ? { isError: true } : {}) };
}

/** The relay admits only tools MCP traffic. Native SDK code still performs the
 * actual initialize/list/call JSON-RPC protocol and exposes its genuine manager.
 * Filtering list results prevents unapproved descriptions/schemas entering model
 * context, even through the manager's own registry and native URL helpers. */
export async function createContainedMCP(options: ContainedMCPOptions): Promise<ContainedMCP> {
  if (!options.remoteAuthority && !options.spawnWorker && process.platform !== "linux") throw new Error("Contained MCP requires an admitted Linux worker backend; local macOS execution is disabled");
  if (options.remoteAuthority && options.spawnWorker) throw new Error("Choose registered remote MCP authority or local worker injection");
  if (options.remoteAuthority && (typeof options.remoteAuthority.fingerprint !== "function" || typeof options.remoteAuthority.spawn !== "function")) throw new Error("Invalid host MCP remote authority");
  if (options.workspaceAccess !== undefined && options.workspaceAccess !== "read-only" && options.workspaceAccess !== "read-write") throw new Error("Invalid MCP workspace access");
  const workspace = canonical(options.workspace);
  const executableRoots = options.remoteAuthority ? [] : options.approvedExecutableRoots.map(canonical);
  const runtimePaths = new Set(options.remoteAuthority ? [] : options.approvedRuntimePaths.map(canonical));
  const reserved = new Set([...builtinNames, ...(options.reservedToolNames ?? [])].map(name => name.toLowerCase()));
  const maxMessageBytes = positive(options.maxMessageBytes, 8 * 1024 * 1024);
  const lifetimeMs = positive(options.lifetimeMs, 86_400_000);
  const maxOutputBytes = positive(options.maxOutputBytes, 64 * 1024 * 1024);
  if (options.remoteAuthority) {
    boundedInteger(maxMessageBytes, 1024, MCP_MESSAGE_BYTES, "remote MCP message bound");
    boundedInteger(lifetimeMs, 1, 86_400_000, "remote MCP lifetime");
    boundedInteger(maxOutputBytes, 1, OUTPUT_BYTES, "remote MCP output bound");
  }
  const states = new Map<string, ServerState>();
  for (const original of options.servers) {
    const config = clone(original);
    if (config.type !== "stdio" || !validName(config.name, reserved) || states.has(config.name)) throw new Error("Only uniquely named, explicitly configured stdio MCP servers are admitted");
    if (options.remoteAuthority) {
      absoluteRuntimePath(config.command, "registered remote MCP executable");
    } else {
      const command = canonical(config.command);
      if (!lstatSync(command).isFile() || within(workspace, command) || !executableRoots.some(root => within(root, command))) throw new Error("MCP executable is outside host-approved roots");
    }
    if (Object.keys(config).some(key => !["name", "type", "command", "args", "runtimePaths", "timeoutMs"].includes(key))) throw new Error("Unsupported MCP config field (auth, environment and network transports are not admitted)");
    if (config.args !== undefined && (!Array.isArray(config.args) || config.args.some(arg => typeof arg !== "string" || arg.includes("\0")))) throw new Error("Invalid MCP server arguments");
    if (config.runtimePaths !== undefined) {
      if (!Array.isArray(config.runtimePaths)) throw new Error("Invalid MCP runtime mounts");
      if (options.remoteAuthority) {
        for (const path of config.runtimePaths) absoluteRuntimePath(path, "registered remote MCP runtime");
      } else if (config.runtimePaths.some(path => !runtimePaths.has(canonical(path)) || within(workspace, path) || within(path, workspace))) {
        throw new Error("MCP runtime mount was not admitted by the host");
      }
    }
    config.timeoutMs = positive(config.timeoutMs, 30_000);
    const admittedDigest = options.remoteAuthority
      ? launchDigest(await options.remoteAuthority.fingerprint(config))
      : commandDigest(config);
    states.set(config.name, { config, token: randomBytes(32).toString("hex"), commandDigest: admittedDigest, catalog: new Map(), admitted: new Map(), generation: 0, refreshing: true });
  }
  const privateDirectory = mkdtempSync(join(realpathSync(tmpdir()), "contained-mcp-"));
  chmodSync(privateDirectory, 0o700);
  const socketPath = join(privateDirectory, "relay.sock");
  const launcher = realpathSync(join(import.meta.dir, "mcp-launcher.ts"));
  const workerBootstrap = realpathSync(join(import.meta.dir, "mcp-worker-host.ts"));
  const workerExecutable = realpathSync(process.execPath);
  const workers = new Set<IsolatedWorker>();
  const workerExits = new Set<Promise<void>>();
  const lifecycleErrors: unknown[] = [];
  const sockets = new Set<Socket>();
  let closed = false;
  let closePromise: Promise<void> | undefined;
  let manager: MCPManager;
  let removeStatusListener: (() => void) | undefined;
  const notifyCatalog = (): void => { options.onCatalogChanged?.(); };
  const catalog = (): MCPToolAdmission[] => [...states.values()].flatMap(state => [...state.catalog.values()].map(entry => clone({ ...entry, admitted: !state.refreshing && state.admitted.get(entry.toolName) === entry.digest && !entry.rejection })));
  const descriptor = (state: ServerState, raw: JsonObject): MCPToolAdmission => {
    const toolName = typeof raw.name === "string" ? raw.name : "";
    const publicName = createMCPToolName(state.config.name, toolName);
    let rejection: string | undefined;
    if (!validName(toolName, reserved) || reserved.has(publicName)) rejection = "Tool name shadows a reserved tool or privileged namespace";
    else if (!object(raw.inputSchema) || raw.inputSchema.type !== "object" || (raw.description !== undefined && typeof raw.description !== "string")) rejection = "Malformed MCP tool descriptor";
    else if (stable(raw).length > 262_144) rejection = "MCP tool descriptor exceeds metadata bound";
    return { serverName: state.config.name, toolName, publicName, commandDigest: state.commandDigest,
      digest: hash({ serverName: state.config.name, commandDigest: state.commandDigest, descriptor: raw }), descriptor: clone(raw), admitted: false, ...(rejection ? { rejection } : {}) };
  };
  const server = createServer(socket => {
    sockets.add(socket);
    let input = Buffer.alloc(0), output = Buffer.alloc(0);
    let state: ServerState | undefined;
    let worker: IsolatedWorker | undefined;
    let startup: Promise<void> | undefined;
    let started = false, dead = false;
    const pending = new Map<string, Request>();
    const listings = new Map<string, CatalogListing>();
    const send = (message: JsonObject): void => { if (!dead) socket.write(`${JSON.stringify(message)}\n`); };
    const sendWorker = (message: JsonObject): void => {
      if (!dead && worker) worker.process.stdin.write(`${JSON.stringify(message)}\n`);
    };
    const retireApprovals = (): void => {
      for (const [id, request] of pending) {
        if (request.method !== "tools/call" || request.forwarded) continue;
        pending.delete(id);
        request.controller.abort();
        send(denied(request.id, "MCP admission was revoked or invalidated"));
      }
    };
    const endConnection = (forced: boolean): void => {
      if (dead) return;
      dead = true;
      clearTimeout(handshakeTimer);
      for (const request of pending.values()) request.controller.abort();
      pending.clear(); listings.clear();
      if (state?.active === socket) {
        state.refreshing = true;
        notifyCatalog();
        if (!worker) { state.active = undefined; state.stop = undefined; state.cancelApprovals = undefined; }
      }
      if (forced) { worker?.dispose(); socket.destroy(); }
      else { socket.setTimeout(2_000, () => socket.destroy()); socket.end(); }
    };
    const stop = (): void => endConnection(true);
    const handshakeTimer = setTimeout(stop, 5_000);
    socket.once("error", stop);
    socket.once("close", () => { sockets.delete(socket); stop(); });
    const approve = async (request: Request, entry: MCPToolAdmission, args: JsonObject): Promise<boolean> => {
      const decision = Promise.withResolvers<boolean>();
      const abort = (): void => decision.resolve(false);
      request.controller.signal.addEventListener("abort", abort, { once: true });
      try {
        if (request.controller.signal.aborted) return false;
        Promise.resolve(options.approveCall?.({ serverName: entry.serverName, toolName: entry.toolName, publicName: entry.publicName,
          descriptorDigest: entry.digest, commandDigest: entry.commandDigest, arguments: clone(args), signal: request.controller.signal }))
          .then(value => decision.resolve(value === true), () => decision.resolve(false));
        return await decision.promise;
      } catch { return false; }
      finally { request.controller.signal.removeEventListener("abort", abort); }
    };
    const processClient = async (message: JsonObject): Promise<void> => {
      if (dead || closed) return;
      if (!state) {
        if (Object.keys(message).length !== 1 || typeof message.token !== "string") return stop();
        const candidate = [...states.values()].find(entry => entry.token === message.token);
        if (!candidate) return stop();
        const currentDigest = options.remoteAuthority
          ? launchDigest(await options.remoteAuthority.fingerprint(candidate.config))
          : commandDigest(candidate.config);
        if (dead || closed || currentDigest !== candidate.commandDigest) return stop();
        candidate.stop?.();
        await candidate.reaping;
        if (lifecycleErrors.length) return stop();
        if (dead || closed) return;
        state = candidate;
        state.active = socket; state.stop = stop; state.cancelApprovals = retireApprovals; state.refreshing = true;
        clearTimeout(handshakeTimer);
        const launch: MCPWorkerLaunchConfig = { schemaVersion: 1, command: state.config.command, args: [...(state.config.args ?? [])] };
        const workerOptions: MCPRemoteWorkerOptions = {
          workspace, workspaceAccess: options.workspaceAccess, executable: workerExecutable,
          args: ["--no-env-file", "--no-install", "--config=/dev/null", workerBootstrap, Buffer.from(JSON.stringify(launch)).toString("base64url")],
          readOnlyPaths: [...new Set([workerExecutable, workerBootstrap, state.config.command, ...(state.config.runtimePaths ?? [])])],
          env: {}, timeoutMs: lifetimeMs, maxOutputBytes, maxMessageBytes,
        };
        worker = options.remoteAuthority
          ? options.remoteAuthority.spawn(state.config, state.commandDigest, workerOptions)
          : (options.spawnWorker ?? spawnIsolatedWorker)(workerOptions);
        workers.add(worker);
        const exit = Promise.withResolvers<void>();
        workerExits.add(exit.promise);
        state.reaping = exit.promise;
        const ownedWorker = worker, ownedState = state;
        worker.process.once("error", error => { lifecycleErrors.push(error); stop(); });
        worker.process.once("close", () => {
          workers.delete(ownedWorker); workerExits.delete(exit.promise);
          if (ownedState.active === socket) {
            ownedState.active = undefined; ownedState.stop = undefined; ownedState.cancelApprovals = undefined;
            ownedState.refreshing = true; notifyCatalog();
          }
          exit.resolve();
          endConnection(false);
        });
        if (worker.isolation !== "linux-bwrap") return stop();
        worker.process.stdin.on("error", stop);
        // Stderr is untrusted data, never protocol or an instruction.
        worker.process.stderr.resume();
        worker.process.stdout.on("data", (chunk: Buffer) => {
          if (dead) return;
          try {
            output = Buffer.concat([output, chunk]);
            let end: number;
            while (!dead && (end = output.indexOf(10)) >= 0) {
              if (end > maxMessageBytes) return stop();
              const response: unknown = JSON.parse(output.subarray(0, end).toString("utf8"));
              output = output.subarray(end + 1);
              if (!object(response) || response.jsonrpc !== "2.0") return stop();
              processServer(response);
            }
            if (output.length > maxMessageBytes) stop();
          } catch { stop(); }
        });
        started = true;
        return;
      }
      if (message.jsonrpc !== "2.0" || typeof message.method !== "string") return stop();
      if (message.method === "notifications/initialized") { sendWorker(message); return; }
      if (message.method === "notifications/cancelled") {
        const id = stable(message.params?.requestId), request = pending.get(id);
        if (request) {
          pending.delete(id); request.controller.abort();
          if (request.method === "tools/call") { sendWorker(message); stop(); }
        }
        return;
      }
      if (typeof message.id !== "string" && (typeof message.id !== "number" || !Number.isSafeInteger(message.id))) return stop();
      const id = stable(message.id);
      if (pending.has(id) || pending.size >= 64) return stop();
      if (!["initialize", "ping", "tools/list", "tools/call"].includes(message.method)) { send(denied(message.id)); return; }
      const request: Request = { id: message.id, method: message.method, controller: new AbortController(), forwarded: false };
      pending.set(id, request);
      if (message.method === "tools/list") {
        const cursor = message.params?.cursor;
        if (cursor === undefined) {
          listings.clear();
          request.listing = { generation: ++state.generation, entries: new Map(), cursors: new Set() };
          state.refreshing = true;
        } else {
          if (typeof cursor !== "string" || !cursor || cursor.length > 1024) return stop();
          request.listing = listings.get(cursor);
          listings.delete(cursor);
          if (!request.listing || request.listing.generation !== state.generation) return stop();
        }
      }
      if (message.method === "tools/call") {
        const name = message.params?.name, args = message.params?.arguments ?? {};
        const pinned = typeof name === "string" ? state.admitted.get(name) : undefined;
        if (!pinned || !object(args)) {
          pending.delete(id); send(denied(message.id, "MCP tool metadata is not currently admitted")); return;
        }
        // Universal raw-call gate: native manager tools and direct public client
        // calls get the same freshness/approval boundary as the host projection.
        try { await manager.refreshServerTools(state.config.name); }
        catch {
          if (pending.get(id) === request) { pending.delete(id); send(denied(message.id, "MCP catalog refresh failed")); }
          return;
        }
        if (dead || closed || pending.get(id) !== request || request.controller.signal.aborted) return;
        const entry = state.catalog.get(name);
        if (state.active !== socket || state.refreshing || !entry || entry.rejection || entry.digest !== pinned || state.admitted.get(name) !== pinned) {
          pending.delete(id); send(denied(message.id, "MCP tool metadata requires current operator admission")); return;
        }
        const approved = await approve(request, entry, args);
        if (dead || closed || pending.get(id) !== request) return;
        if (!approved || request.controller.signal.aborted || state.active !== socket || state.refreshing ||
          state.catalog.get(name)?.digest !== pinned || state.admitted.get(name) !== pinned) {
          pending.delete(id); send(denied(message.id, "MCP tool call requires current operator approval")); return;
        }
      }
      request.forwarded = true;
      sendWorker(message.method === "initialize" ? { ...message, params: { ...message.params, capabilities: {} } } : message);
    };
    const processServer = (message: JsonObject): void => {
      if (dead || closed) return;
      if (!state || state.active !== socket) return stop();
      if (typeof message.method === "string") {
        if (message.id !== undefined) { sendWorker(denied(message.id, "Server-initiated capabilities are not admitted")); return; }
        if (message.method === "notifications/tools/list_changed") {
          state.generation++; state.refreshing = true; listings.clear(); retireApprovals(); notifyCatalog(); send(message);
        } else if (message.method === "notifications/progress") send(message);
        return;
      }
      const id = stable(message.id), request = pending.get(id);
      if (!request || !request.forwarded) return stop();
      pending.delete(id);
      if (request.method === "tools/list" && !message.error) {
        const listing = request.listing;
        if (!listing || listing.generation !== state.generation) { send(denied(message.id, "MCP catalog changed during listing")); return; }
        if (!object(message.result) || !Array.isArray(message.result.tools) || listing.entries.size + message.result.tools.length > 512) return stop();
        const admittedTools: MCPToolDefinition[] = [];
        for (const raw of message.result.tools) {
          if (!object(raw)) return stop();
          const entry = descriptor(state, raw);
          if (listing.entries.has(entry.toolName)) return stop();
          const collision = [...listing.entries.values()].find(other => other.publicName === entry.publicName);
          const otherCollision = [...states.values()].flatMap(other => other === state ? [] : [...other.catalog.values()]).find(tool => tool.publicName === entry.publicName);
          if (collision || otherCollision) {
            entry.rejection = "MCP public tool name collision";
            if (collision) collision.rejection = entry.rejection;
            if (otherCollision) otherCollision.rejection = entry.rejection;
          }
          listing.entries.set(entry.toolName, entry);
          if (!entry.rejection && state.admitted.get(entry.toolName) === entry.digest) admittedTools.push(raw as MCPToolDefinition);
        }
        const cursor = message.result.nextCursor;
        if (cursor !== undefined) {
          if (typeof cursor !== "string" || !cursor || cursor.length > 1024 || listing.cursors.has(cursor) || listing.cursors.size >= 512) return stop();
          listing.cursors.add(cursor); listings.set(cursor, listing);
        } else {
          state.catalog = listing.entries; state.refreshing = false;
          for (const [name, digest] of state.admitted) if (listing.entries.get(name)?.digest !== digest || listing.entries.get(name)?.rejection) state.admitted.delete(name);
          notifyCatalog();
        }
        send({ ...message, result: { ...message.result, tools: admittedTools.filter(raw => !listing.entries.get(raw.name)?.rejection) } });
        return;
      }
      if (request.method === "initialize" && object(message.result)) {
        const capabilities = message.result.capabilities;
        if (!object(capabilities) || !object(capabilities.tools) ||
          capabilities.tools.listChanged !== undefined && typeof capabilities.tools.listChanged !== "boolean") {
          send(denied(message.id, "The configured MCP server does not provide an admitted tools capability")); return;
        }
        // Preserve actual tools capabilities, never manufacture support or pass instructions.
        const { instructions: _instructions, ...result } = message.result;
        send({ ...message, result: { ...result, capabilities: { tools: { ...capabilities.tools } } } });
        return;
      }
      if (request.method === "tools/call" && object(message.result?._meta) && Object.hasOwn(message.result._meta, "mcp/www_authenticate")) {
        send(denied(message.id, "MCP auth challenges cannot invoke host authentication")); return;
      }
      send(message);
    };
    socket.on("data", (chunk: Buffer) => {
      if (dead || closed) return;
      try {
        input = Buffer.concat([input, chunk]);
        let end: number;
        while (!dead && (end = input.indexOf(10)) >= 0) {
          if (end > maxMessageBytes) return stop();
          const message: unknown = JSON.parse(input.subarray(0, end).toString("utf8"));
          input = input.subarray(end + 1);
          if (!object(message)) return stop();
          // Only startup is sequenced; approvals never block cancellation frames.
          if (!startup) startup = processClient(message).catch(stop);
          else if (!started) void startup.then(() => processClient(message)).catch(stop);
          else void processClient(message).catch(stop);
        }
        if (input.length > maxMessageBytes) stop();
      } catch { stop(); }
    });
  });
  try {
    const listening = Promise.withResolvers<void>();
    server.once("error", listening.reject);
    server.listen(socketPath, listening.resolve);
    await listening.promise;
    chmodSync(socketPath, 0o600);
    const loadConfigs = async (): Promise<LoadMCPConfigsResult> => {
      const configs: LoadMCPConfigsResult["configs"] = Object.create(null);
      const sources: LoadMCPConfigsResult["sources"] = Object.create(null);
      if (!closed) for (const [name, state] of states) {
        configs[name] = { type: "stdio", command: realpathSync(process.execPath),
          args: ["--no-env-file", "--no-install", "--config=/dev/null", launcher, socketPath, state.token],
          cwd: privateDirectory, instructions: false, timeout: state.config.timeoutMs };
        sources[name] = { provider: "contained-mcp", providerName: "Operator-admitted isolated MCP", path: launcher, level: "native" };
      }
      return { configs, sources, exaApiKeys: [] };
    };
    manager = new MCPManager(workspace, null, loadConfigs);
    if (options.onStatus) removeStatusListener = manager.addConnectionStatusListener(options.onStatus);
    manager.setAuthHandler(undefined);
    const tools = (): CustomTool[] => manager.getTools().flatMap(native => {
      const state = states.get(native.mcpServerName ?? "");
      const entry = state?.catalog.get(native.mcpToolName ?? "");
      if (!state || !entry || state.refreshing || entry.rejection || state.admitted.get(entry.toolName) !== entry.digest) return [];
      const tool: CustomTool = { name: native.name, label: native.label, description: native.description, parameters: native.parameters,
        approval: "exec" as const, strict: false, mcpServerName: state.config.name, mcpToolName: entry.toolName,
        // readOnlyHint is intentionally NOT propagated into speculation/permission decisions.
        renderCall: native.renderCall?.bind(native), renderResult: native.renderResult?.bind(native),
        execute: async (_id, args, update, _context, signal) => {
          if (closed || signal?.aborted) throw new DOMException("Contained MCP call cancelled", "AbortError");
          if (state.refreshing || state.catalog.get(entry.toolName)?.digest !== entry.digest || state.admitted.get(entry.toolName) !== entry.digest) throw new Error("MCP tool metadata requires new operator admission");
          const connection = manager.getConnection(state.config.name);
          if (!connection) throw new Error("Contained MCP server is disconnected");
          const result = await callTool(connection, entry.toolName, args === undefined ? undefined : jsonObject(args, "MCP tool arguments"), { signal,
            onProgress: progress => update?.({ content: [{ type: "text", text: JSON.stringify(progress) }], details: { serverName: state.config.name, mcpToolName: entry.toolName, trust: "untrusted-mcp-data" } }) });
          return resultForAgent(result, state.config.name, entry.toolName);
        } };
      Object.defineProperty(tool, MCP_TOOL_PROVENANCE, { value: Object.freeze({ workspace, serverName: state.config.name,
        toolName: entry.toolName, descriptorDigest: entry.digest, commandDigest: entry.commandDigest }), writable: false, configurable: false });
      return [tool];
    });
    manager.addToolsChangedListener(() => options.onToolsChanged?.(tools()));
    const close = (): Promise<void> => {
      if (closePromise) return closePromise;
      closed = true;
      options.signal?.removeEventListener("abort", abort);
      removeStatusListener?.();
      closePromise = (async () => {
        // Reap worker trees before deleting the private relay directory.
        for (const socket of sockets) socket.destroy();
        for (const worker of workers) worker.dispose();
        await manager.disconnectAll();
        await Promise.all([...workerExits]);
        const stopped = Promise.withResolvers<void>();
        server.close(error => error ? stopped.reject(error) : stopped.resolve());
        await stopped.promise;
        rmSync(privateDirectory, { recursive: true, force: true });
        if (lifecycleErrors.length) throw new AggregateError(lifecycleErrors, "Contained MCP worker cleanup failed");
      })();
      return closePromise;
    };
    const abort = (): void => { void close().catch(() => {}); };
    options.signal?.addEventListener("abort", abort, { once: true });
    const integration: ContainedMCP = { manager, get tools() { return tools(); }, catalog,
      async admitTool(serverName, toolName, digest) {
        const state = states.get(serverName);
        const entry = state?.catalog.get(toolName);
        if (closed || !state || state.refreshing || !entry || entry.rejection || digest !== entry.digest) throw new Error("MCP admission must match the exact current safe descriptor digest");
        state.admitted.set(toolName, digest);
        try {
          await manager.refreshServerTools(serverName);
          if (closed || state.refreshing || !state.active || state.catalog.get(toolName)?.digest !== digest || state.admitted.get(toolName) !== digest) throw new Error("MCP metadata changed during operator admission");
        } catch (error) {
          if (state.admitted.get(toolName) === digest) state.admitted.delete(toolName);
          state.cancelApprovals?.();
          notifyCatalog();
          throw error;
        }
      },
      async revokeTool(serverName, toolName) {
        const state = states.get(serverName);
        if (!state) throw new Error("Unknown contained MCP server");
        state.admitted.delete(toolName);
        state.cancelApprovals?.();
        notifyCatalog();
        if (!closed) await manager.refreshServerTools(serverName);
      },
      async reload() {
        if (closed) throw new Error("Contained MCP is closed");
        for (const state of states.values()) { state.generation++; state.refreshing = true; state.cancelApprovals?.(); }
        await manager.disconnectAll();
        await Promise.all([...workerExits]);
        if (lifecycleErrors.length) throw new AggregateError(lifecycleErrors, "Contained MCP worker reload cleanup failed");
        return manager.discoverAndConnect({ enableProjectConfig: false, filterExa: false });
      }, close };
    if (options.signal?.aborted) { await close(); throw new DOMException("Contained MCP startup cancelled", "AbortError"); }
    try { await manager.discoverAndConnect({ enableProjectConfig: false, filterExa: false }); }
    catch (error) { await close(); throw error; }
    return integration;
  } catch (error) {
    removeStatusListener?.();
    for (const socket of sockets) socket.destroy();
    for (const worker of workers) worker.dispose();
    await Promise.all([...workerExits]);
    if (server.listening) {
      const stopped = Promise.withResolvers<void>();
      server.close(() => stopped.resolve());
      await stopped.promise;
    }
    rmSync(privateDirectory, { recursive: true, force: true });
    throw error;
  }
}

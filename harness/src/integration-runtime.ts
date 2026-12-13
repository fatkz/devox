import { posix } from "node:path";
import type { AdmittedLspServer } from "./lsp-policy";
import type {
  IsolatedWorker,
  IsolatedWorkerOptions,
  WorkspaceAccess,
} from "./worker-isolation";

export const WORKER_PREFIX = [
  "--no-env-file",
  "--no-install",
  "--config=/dev/null",
] as const;

export const WORKER_BOOTSTRAPS = {
  workspace: "workspace-worker.ts",
  browser: "browser-worker.ts",
  lsp: "lsp-worker.ts",
  mcp: "mcp-worker-host.ts",
} as const;

export const HEADER_BYTES = 64 * 1024;
export const METADATA_BYTES = 256 * 1024;
export const MESSAGE_BYTES = 16 * 1024 * 1024;
export const MCP_MESSAGE_BYTES = 8 * 1024 * 1024;
export const OUTPUT_BYTES = 64 * 1024 * 1024;
export const INPUT_BYTES = 64 * 1024 * 1024;

export type WorkerKind = keyof typeof WORKER_BOOTSTRAPS;

export interface BrowserRuntimeLimits {
  requestTimeoutMs: number;
  operationTimeoutMs: number;
  maxRequestBytes: number;
  maxResponseBytes: number;
  maxDomChars: number;
  maxEvaluationChars: number;
  maxRequests: number;
  maxMessageBytes: number;
}

export interface RegisteredMCPServer {
  name: string;
  type: "stdio";
  command: string;
  args?: readonly string[];
  runtimePaths?: readonly string[];
  timeoutMs?: number;
}

export interface MCPRemoteWorkerOptions extends IsolatedWorkerOptions {
  maxMessageBytes: number;
}

/** Host-only authority. Never exposed as model tools or server capabilities. */
export interface MCPRemoteAuthority {
  fingerprint(server: RegisteredMCPServer): Promise<string>;
  spawn(
    server: RegisteredMCPServer,
    digest: string,
    workerOptions: MCPRemoteWorkerOptions,
  ): IsolatedWorker;
}

interface RemoteLaunchBase {
  schemaVersion: 2;
  projectRoot: string;
  workspace: string;
  guestWorkspace: string;
  workspaceAccess: WorkspaceAccess;
  maxMessageBytes: number;
  timeoutMs: number;
  maxOutputBytes: number;
}

export type RemoteLaunch = RemoteLaunchBase & (
  | { kind: "workspace" }
  | { kind: "browser"; limits: BrowserRuntimeLimits }
  | { kind: "lsp" }
  | { kind: "mcp"; serverName: string; digest: string }
);

export interface RuntimeScope {
  projectRoot: string;
  workspace: string;
  guestWorkspace: string;
}

export type RuntimeControlRequest = RuntimeScope & {
  schemaVersion: 1;
} & (
  | { op: "metadata" }
  | { op: "fingerprint"; serverName: string }
);

export interface RegisteredMCPMetadata {
  server: RegisteredMCPServer;
  commandDigest: string;
}

export interface IntegrationRuntimeMetadata extends RuntimeScope {
  schemaVersion: 1;
  platform: "linux";
  node: { executable: string; sha256: string };
  lspServers: AdmittedLspServer[];
  mcpServers: RegisteredMCPMetadata[];
}

export function jsonObject(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`${label} must be an object`);
  }
  return value as Record<string, unknown>;
}

export function exactKeys(
  value: Record<string, unknown>,
  expected: readonly string[],
  label: string,
): void {
  const actual = Object.keys(value);
  if (actual.length !== expected.length || actual.some(key => !expected.includes(key))) {
    throw new Error(`Unexpected ${label} fields`);
  }
}

export function boundedInteger(
  value: unknown,
  minimum: number,
  maximum: number,
  label: string,
): number {
  if (!Number.isSafeInteger(value) || Number(value) < minimum || Number(value) > maximum) {
    throw new Error(`Invalid ${label}`);
  }
  return Number(value);
}

export function absoluteRuntimePath(value: unknown, label = "runtime path"): string {
  if (typeof value !== "string" || value.length > 4096 ||
      !posix.isAbsolute(value) || value === "/" ||
      /[\x00-\x1f\x7f]/.test(value) || posix.normalize(value) !== value) {
    throw new Error(`Invalid ${label}`);
  }
  return value;
}

export function registeredServerName(value: unknown): string {
  if (typeof value !== "string" || value.length > 64 ||
      !/^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$/.test(value)) {
    throw new Error("Invalid registered integration name");
  }
  return value;
}

export function launchDigest(value: unknown): string {
  if (typeof value !== "string" || !/^[a-f0-9]{64}$/.test(value)) {
    throw new Error("Invalid registered launch digest");
  }
  return value;
}

export function stableJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  if (value && typeof value === "object") {
    const object = value as Record<string, unknown>;
    return `{${Object.keys(object).sort().map(
      key => `${JSON.stringify(key)}:${stableJson(object[key])}`,
    ).join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

export function sameRegisteredServer(
  left: RegisteredMCPServer,
  right: RegisteredMCPServer,
): boolean {
  const normalize = (server: RegisteredMCPServer) => ({
    name: server.name,
    type: server.type,
    command: server.command,
    args: server.args ?? [],
    runtimePaths: [...(server.runtimePaths ?? [])].sort(),
    timeoutMs: server.timeoutMs ?? 30_000,
  });
  return stableJson(normalize(left)) === stableJson(normalize(right));
}

export function parseBrowserRuntimeLimits(value: unknown): BrowserRuntimeLimits {
  const raw = jsonObject(value, "browser limits");
  const maxima = {
    requestTimeoutMs: 120_000,
    operationTimeoutMs: 120_000,
    maxRequestBytes: 1024 * 1024,
    maxResponseBytes: 8 * 1024 * 1024,
    maxDomChars: 128 * 1024,
    maxEvaluationChars: 64 * 1024,
    maxRequests: 2048,
    maxMessageBytes: MESSAGE_BYTES,
  };
  exactKeys(raw, Object.keys(maxima), "browser limits");
  for (const [name, maximum] of Object.entries(maxima)) {
    boundedInteger(raw[name], 1, maximum, `browser ${name}`);
  }
  const limits = raw as unknown as BrowserRuntimeLimits;
  const expected = Math.ceil(
    Math.max(limits.maxRequestBytes, limits.maxResponseBytes) / 3,
  ) * 4 + 1024 * 1024;
  if (limits.maxMessageBytes !== expected) {
    throw new Error("Browser message bound does not match its body bounds");
  }
  return { ...limits };
}

export function parseRemoteLaunch(value: unknown, projectRoot: string): RemoteLaunch {
  const raw = jsonObject(value, "remote launch");
  const common = [
    "schemaVersion", "kind", "projectRoot", "workspace", "guestWorkspace",
    "workspaceAccess", "maxMessageBytes", "timeoutMs", "maxOutputBytes",
  ];
  if (typeof raw.kind !== "string" || !Object.hasOwn(WORKER_BOOTSTRAPS, raw.kind)) {
    throw new Error("Unadmitted remote worker kind");
  }
  const extra = raw.kind === "browser" ? ["limits"] :
    raw.kind === "mcp" ? ["serverName", "digest"] : [];
  exactKeys(raw, [...common, ...extra], "remote launch");
  if (raw.schemaVersion !== 2 || raw.projectRoot !== projectRoot) {
    throw new Error("Remote launch does not match this deployment");
  }
  absoluteRuntimePath(raw.workspace, "physical workspace");
  absoluteRuntimePath(raw.guestWorkspace, "logical workspace");
  if (raw.workspaceAccess !== "read-only" && raw.workspaceAccess !== "read-write") {
    throw new Error("Missing admitted workspace access");
  }
  boundedInteger(raw.maxMessageBytes, 1024, MESSAGE_BYTES, "message bound");
  boundedInteger(raw.timeoutMs, 1, 86_400_000, "worker lifetime");
  boundedInteger(raw.maxOutputBytes, 1, OUTPUT_BYTES, "output bound");
  if (raw.kind === "browser") {
    const limits = parseBrowserRuntimeLimits(raw.limits);
    if (limits.maxMessageBytes !== raw.maxMessageBytes || raw.workspaceAccess !== "read-only") {
      throw new Error("Browser requires matching bounds and a read-only workspace");
    }
  } else {
    boundedInteger(raw.maxMessageBytes, 1024, MCP_MESSAGE_BYTES, "worker message bound");
  }
  if (raw.kind === "mcp") {
    registeredServerName(raw.serverName);
    launchDigest(raw.digest);
  }
  return raw as unknown as RemoteLaunch;
}

export function parseRuntimeControlRequest(
  value: unknown,
  projectRoot: string,
): RuntimeControlRequest {
  const raw = jsonObject(value, "runtime control request");
  const common = ["schemaVersion", "op", "projectRoot", "workspace", "guestWorkspace"];
  if (raw.op !== "metadata" && raw.op !== "fingerprint") {
    throw new Error("Unknown runtime control operation");
  }
  exactKeys(
    raw,
    raw.op === "fingerprint" ? [...common, "serverName"] : common,
    "runtime control request",
  );
  if (raw.schemaVersion !== 1 || raw.projectRoot !== projectRoot) {
    throw new Error("Runtime request does not match this deployment");
  }
  absoluteRuntimePath(raw.workspace, "physical workspace");
  absoluteRuntimePath(raw.guestWorkspace, "logical workspace");
  if (raw.op === "fingerprint") registeredServerName(raw.serverName);
  return raw as unknown as RuntimeControlRequest;
}

export function parseRegisteredMCPMetadata(value: unknown): RegisteredMCPMetadata {
  const raw = jsonObject(value, "registered MCP metadata");
  exactKeys(raw, ["server", "commandDigest"], "registered MCP metadata");
  launchDigest(raw.commandDigest);
  const server = jsonObject(raw.server, "registered MCP launch");
  exactKeys(
    server,
    ["name", "type", "command", "args", "runtimePaths", "timeoutMs"],
    "registered MCP launch",
  );
  registeredServerName(server.name);
  if (server.type !== "stdio") throw new Error("Only registered stdio MCP is admitted");
  absoluteRuntimePath(server.command, "registered MCP executable");
  if (!Array.isArray(server.args) || server.args.length > 128 ||
      server.args.some(argument => typeof argument !== "string" ||
        argument.length > 8192 || /[\x00-\x1f\x7f]/.test(argument))) {
    throw new Error("Invalid registered MCP arguments");
  }
  if (!Array.isArray(server.runtimePaths) || server.runtimePaths.length > 2048) {
    throw new Error("Invalid registered MCP runtime mounts");
  }
  for (const path of server.runtimePaths) absoluteRuntimePath(path);
  boundedInteger(server.timeoutMs, 1, 120_000, "MCP timeout");
  return JSON.parse(JSON.stringify(raw)) as RegisteredMCPMetadata;
}

/** Remote paths remain data: no Mac filesystem lookup follows this parser. */
export function parseIntegrationRuntimeMetadata(
  value: unknown,
  expected: RuntimeScope,
): IntegrationRuntimeMetadata {
  const raw = jsonObject(value, "integration metadata");
  exactKeys(
    raw,
    [
      "schemaVersion", "platform", "projectRoot", "workspace", "guestWorkspace",
      "node", "lspServers", "mcpServers",
    ],
    "integration metadata",
  );
  if (raw.schemaVersion !== 1 || raw.platform !== "linux" ||
      raw.projectRoot !== expected.projectRoot || raw.workspace !== expected.workspace ||
      raw.guestWorkspace !== expected.guestWorkspace) {
    throw new Error("Integration metadata has the wrong execution identity");
  }
  const node = jsonObject(raw.node, "Linux Node metadata");
  exactKeys(node, ["executable", "sha256"], "Linux Node metadata");
  absoluteRuntimePath(node.executable);
  launchDigest(node.sha256);

  if (!Array.isArray(raw.lspServers) || raw.lspServers.length > 1) {
    throw new Error("Invalid admitted LSP metadata");
  }
  for (const value of raw.lspServers) {
    const server = jsonObject(value, "admitted TypeScript server");
    exactKeys(
      server,
      ["name", "executable", "args", "fileTypes", "initOptions", "readOnlyPaths"],
      "admitted TypeScript server",
    );
    if (server.name !== "typescript-language-server" ||
        server.executable !== node.executable || !Array.isArray(server.args) ||
        server.args.length !== 2 || server.args[1] !== "--stdio") {
      throw new Error("Unexpected TypeScript runtime launch");
    }
    absoluteRuntimePath(server.args[0], "TLS entrypoint");
    if (stableJson(server.fileTypes) !== stableJson([".ts", ".tsx", ".js", ".jsx"])) {
      throw new Error("Unexpected TypeScript file types");
    }
    const initialization = jsonObject(server.initOptions, "TLS initialization");
    exactKeys(
      initialization,
      ["tsserver", "disableAutomaticTypingAcquisition"],
      "TLS initialization",
    );
    const tsserver = jsonObject(initialization.tsserver, "TypeScript runtime");
    exactKeys(tsserver, ["path"], "TypeScript runtime");
    absoluteRuntimePath(tsserver.path, "TypeScript server");
    if (initialization.disableAutomaticTypingAcquisition !== true) {
      throw new Error("Automatic typing acquisition is not admitted");
    }
    if (!Array.isArray(server.readOnlyPaths) || server.readOnlyPaths.length > 2048) {
      throw new Error("Invalid TypeScript runtime mounts");
    }
    for (const path of server.readOnlyPaths) absoluteRuntimePath(path);
  }

  if (!Array.isArray(raw.mcpServers) || raw.mcpServers.length > 16) {
    throw new Error("Invalid registered MCP metadata");
  }
  const names = new Set<string>();
  for (const value of raw.mcpServers) {
    const entry = parseRegisteredMCPMetadata(value);
    if (names.has(entry.server.name)) throw new Error("Duplicate registered MCP metadata");
    names.add(entry.server.name);
  }
  return JSON.parse(JSON.stringify(raw)) as IntegrationRuntimeMetadata;
}

import { AsyncLocalStorage } from "node:async_hooks";
import { createHash } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
} from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { stableStringifyJson } from "@oh-my-pi/pi-utils";
import { lspSchema } from "@oh-my-pi/pi-coding-agent/lsp/types";
import { LSP_READONLY_ACTIONS } from "@oh-my-pi/pi-coding-agent/lsp/servers";
import type {
  LspEditContext,
  LspHostPolicy,
  LspMutation,
  LspMutationPhase,
} from "@oh-my-pi/pi-coding-agent/lsp/host-policy";
import type { RenameReferenceEdit } from "@oh-my-pi/pi-coding-agent/lsp/edits";
import type {
  LspClient,
  PendingRequest,
  ServerConfig,
  TextEdit,
  WorkspaceEdit,
} from "@oh-my-pi/pi-coding-agent/lsp/types";
import type { LspParams } from "@oh-my-pi/pi-tui/tools/lsp";
import type { WorkspaceAccess } from "./worker-isolation";

export type LspAction = LspParams["action"];

export interface AdmittedLspServer {
  name: string;
  executable: string;
  args: string[];
  fileTypes: string[];
  languageId?: string;
  initOptions?: Record<string, unknown>;
  settings?: Record<string, unknown>;
  readOnlyPaths?: string[];
}

export interface LspGrant {
  workspaceAccess: WorkspaceAccess;
  actions: readonly LspAction[];
}

export interface LspServerState {
  name: string;
  executable: string;
  fileTypes: string[];
  status: "available" | "connecting" | "ready" | "error" | "closing" | "closed";
  generation: number;
  workerPid?: number;
  error?: string;
}

export interface LspCommit {
  requestId: string;
  sequence: number;
  phase: LspMutationPhase;
  kind: LspMutation["kind"];
  paths: string[];
}

export interface TypescriptLspRuntime {
  nodeExecutable: string;
  languageServerRoot: string;
  typescriptRoot: string;
}

/**
 * These are operator-provided Linux paths. Do not realpath them on a Mac:
 * the registered VM backend owns their resolution, pins, and runtime mounts.
 */
export function createTypescriptLspServer(
  runtime: TypescriptLspRuntime,
): AdmittedLspServer {
  for (const path of Object.values(runtime)) absoluteTextPath(path);
  return {
    name: "typescript-language-server",
    executable: runtime.nodeExecutable,
    args: [join(runtime.languageServerRoot, "lib/cli.mjs"), "--stdio"],
    fileTypes: [".ts", ".tsx", ".js", ".jsx"],
    initOptions: {
      tsserver: {
        path: join(runtime.typescriptRoot, "lib/tsserver.js"),
        logVerbosity: "off",
        trace: "off",
      },
      disableAutomaticTypingAcquisition: true,
      plugins: [],
    },
    readOnlyPaths: [runtime.languageServerRoot, runtime.typescriptRoot],
  };
}

export function validateLspGrant(grant: LspGrant): LspGrant {
  if (
    !grant ||
    (grant.workspaceAccess !== "read-only" &&
      grant.workspaceAccess !== "read-write") ||
    !Array.isArray(grant.actions) ||
    grant.actions.length > 32
  ) {
    throw new Error("Invalid host LSP grant");
  }

  const actions = new Set<LspAction>();
  for (const action of grant.actions) {
    const parsed = lspSchema.assert({ action }) as LspParams;
    actions.add(parsed.action);
  }

  return {
    workspaceAccess: grant.workspaceAccess,
    actions: [...actions],
  };
}

function absoluteTextPath(value: string): string {
  if (
    typeof value !== "string" ||
    !isAbsolute(value) ||
    resolve(value) !== value ||
    /[\x00-\x1f\x7f]/.test(value)
  ) {
    throw new Error("LSP runtime paths must be exact absolute paths");
  }
  return value;
}

function jsonData(value: unknown, depth = 0): void {
  if (depth > 32) throw new Error("LSP admission nesting exceeds bound");
  if (value === null || typeof value === "string" || typeof value === "boolean") {
    return;
  }
  if (typeof value === "number" && Number.isFinite(value)) return;
  if (Array.isArray(value)) {
    for (const item of value) jsonData(item, depth + 1);
    return;
  }
  if (
    value &&
    typeof value === "object" &&
    (Object.getPrototypeOf(value) === Object.prototype ||
      Object.getPrototypeOf(value) === null)
  ) {
    for (const [key, child] of Object.entries(value)) {
      if (["__proto__", "prototype", "constructor"].includes(key)) {
        throw new Error("Unsafe LSP admission key");
      }
      jsonData(child, depth + 1);
    }
    return;
  }
  throw new Error("LSP admission must contain only finite JSON data");
}

export function validateAdmittedLspServers(
  input: readonly AdmittedLspServer[],
): AdmittedLspServer[] {
  if (!Array.isArray(input) || input.length < 1 || input.length > 16) {
    throw new Error("Admit between 1 and 16 explicit stdio LSP servers");
  }

  const names = new Set<string>();
  const identities = new Set<string>();

  return input.map((server: AdmittedLspServer) => {
    if (
      !server ||
      typeof server !== "object" ||
      Object.keys(server).some(
        key =>
          ![
            "name",
            "executable",
            "args",
            "fileTypes",
            "languageId",
            "initOptions",
            "settings",
            "readOnlyPaths",
          ].includes(key),
      )
    ) {
      throw new Error("Unsupported LSP server admission metadata");
    }
    if (
      typeof server.name !== "string" ||
      !/^[a-zA-Z0-9_-]{1,80}$/.test(server.name) ||
      names.has(server.name)
    ) {
      throw new Error("Invalid or duplicate LSP server name");
    }
    names.add(server.name);
    absoluteTextPath(server.executable);

    for (const values of [
      server.args,
      server.fileTypes,
      server.readOnlyPaths ?? [],
    ]) {
      if (
        !Array.isArray(values) ||
        values.length > 128 ||
        values.some(
          value =>
            typeof value !== "string" ||
            value.length > 8192 ||
            /[\x00-\x1f\x7f]/.test(value),
        )
      ) {
        throw new Error("Invalid LSP launch metadata");
      }
    }

    for (const path of server.readOnlyPaths ?? []) absoluteTextPath(path);
    if (
      server.fileTypes.length === 0 ||
      server.fileTypes.some(value => !/^\.?[a-zA-Z0-9_-]+$/.test(value))
    ) {
      throw new Error("Invalid LSP file types");
    }
    if (
      server.languageId !== undefined &&
      !/^[a-zA-Z0-9_-]{1,80}$/.test(server.languageId)
    ) {
      throw new Error("Invalid LSP language ID");
    }

    const data = {
      name: server.name,
      executable: server.executable,
      args: server.args,
      fileTypes: server.fileTypes,
      ...(server.languageId === undefined
        ? {}
        : { languageId: server.languageId }),
      ...(server.initOptions === undefined
        ? {}
        : { initOptions: server.initOptions }),
      ...(server.settings === undefined ? {} : { settings: server.settings }),
      readOnlyPaths: server.readOnlyPaths ?? [],
    };

    jsonData(data);
    const encoded = JSON.stringify(data);
    if (Buffer.byteLength(encoded) > 256 * 1024) {
      throw new Error("LSP admission exceeds metadata bound");
    }

    const identity = stableStringifyJson([
      server.executable,
      server.args,
      server.initOptions ?? null,
      server.settings ?? null,
      server.languageId ?? null,
    ]);
    if (identities.has(identity)) {
      throw new Error("Duplicate native LSP client identity");
    }
    identities.add(identity);
    return JSON.parse(encoded) as AdmittedLspServer;
  });
}

function within(root: string, path: string): boolean {
  const rel = relative(root, path);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

/** WorkspaceEdit URIs have one spelling: canonical, local file URLs only. */
export function canonicalLspUri(workspace: string, value: string): string {
  if (typeof value !== "string" || !value.startsWith("file:///")) {
    throw new Error("WorkspaceEdit requires a canonical local file URI");
  }
  const url = new URL(value);
  if (url.protocol !== "file:" || url.host || url.search || url.hash) {
    throw new Error("WorkspaceEdit requires a canonical local file URI");
  }
  const path = fileURLToPath(url);
  if (
    resolve(path) !== path ||
    pathToFileURL(path).href !== value ||
    !within(workspace, path)
  ) {
    throw new Error("Noncanonical or outside-workspace LSP URI");
  }
  return value;
}

/** This also accepts native/model relative file parameters, but not URI aliases. */
export function workspaceLspPath(
  workspace: string,
  value: string,
  signal?: AbortSignal,
): string {
  if (typeof value !== "string" || /[\x00-\x1f\x7f]/.test(value)) {
    throw new Error("Invalid LSP workspace path");
  }

  let path: string;
  if (value.startsWith("file:")) {
    path = fileURLToPath(canonicalLspUri(workspace, value));
  } else {
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(value)) {
      throw new Error("Only workspace file paths are permitted");
    }
    if (value.split(/[\\/]/).some(part => part === "." || part === "..")) {
      throw new Error("LSP path traversal is not permitted");
    }
    path = resolve(workspace, value);
  }
  if (!within(workspace, path)) {
    throw new Error("LSP path is outside the admitted workspace");
  }

  for (let cursor = path; ; cursor = dirname(cursor)) {
    signal?.throwIfAborted();
    try {
      const stat = lstatSync(cursor);
      if (stat.isSymbolicLink()) throw new Error("Symlinked LSP paths are denied");
      signal?.throwIfAborted();
      if (realpathSync(cursor) !== cursor) {
        throw new Error("Noncanonical LSP filesystem path");
      }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    if (cursor === workspace) break;
  }
  return path;
}

interface FileImage {
  kind: "file";
  sha256: string;
  syncedHash: number | bigint;
  bytes: number;
}
type Image = FileImage | { kind: "directory" } | { kind: "blocked" };
type Snapshot = Map<string, Image>;

const MAX_ENTRIES = 20_000;
const MAX_BYTES = 128 * 1024 * 1024;
const MAX_FILE_BYTES = 16 * 1024 * 1024;
const MAX_COMMITS = 4096;

function textImage(text: string): FileImage {
  return {
    kind: "file",
    sha256: createHash("sha256").update(text).digest("hex"),
    syncedHash: Bun.hash(text),
    bytes: Buffer.byteLength(text),
  };
}

function sameImage(a: Image | undefined, b: Image | undefined): boolean {
  if (!a || !b) return a === b;
  return (
    a.kind === b.kind &&
    (a.kind !== "file" ||
      (b.kind === "file" && a.sha256 === b.sha256 && a.bytes === b.bytes))
  );
}

/**
 * Never follows a symlink leaf. Directory/symlink races are additionally bounded
 * by the worker's mount authority; this is not an atomic filesystem CAS.
 */
function scan(
  workspace: string,
  root: string,
  signal?: AbortSignal,
): Snapshot {
  workspaceLspPath(workspace, root, signal);
  const result: Snapshot = new Map();
  let entries = 0;
  let bytes = 0;

  const visit = (path: string): void => {
    signal?.throwIfAborted();
    let stat;
    try {
      stat = lstatSync(path);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
      throw error;
    }

    if (++entries > MAX_ENTRIES) {
      throw new Error("LSP revision scan exceeds 20000 entries");
    }
    if (stat.isSymbolicLink() || (!stat.isFile() && !stat.isDirectory())) {
      result.set(path, { kind: "blocked" });
      return;
    }
    if (stat.isDirectory()) {
      result.set(path, { kind: "directory" });
      signal?.throwIfAborted();
      const children = readdirSync(path);
      for (const child of children) visit(join(path, child));
      return;
    }

    if (stat.nlink !== 1) {
      result.set(path, { kind: "blocked" });
      return;
    }
    if (stat.size > MAX_FILE_BYTES || (bytes += stat.size) > MAX_BYTES) {
      throw new Error("LSP revision scan exceeds file/byte bounds");
    }

    signal?.throwIfAborted();
    const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
    try {
      signal?.throwIfAborted();
      const pinned = fstatSync(fd);
      if (!pinned.isFile() || pinned.nlink !== 1 || pinned.size > MAX_FILE_BYTES) {
        throw new Error("LSP revision requires an unaliased regular file");
      }
      signal?.throwIfAborted();
      const content = readFileSync(fd);
      if (content.length > MAX_FILE_BYTES) {
        throw new Error("LSP file grew beyond its revision bound");
      }
      result.set(path, {
        kind: "file",
        sha256: createHash("sha256").update(content).digest("hex"),
        syncedHash: Bun.hash(content.toString("utf8")),
        bytes: content.length,
      });
    } finally {
      // Descriptor cleanup must not be suppressed by cancellation.
      closeSync(fd);
    }
  };

  visit(root);
  return result;
}

interface RenameGrant {
  source: string;
  dest: string;
  overwrite: boolean;
}
interface Reservation {
  dir: string;
  targets: Set<string>;
  occupied: boolean;
  disposable: boolean;
}
interface Undo {
  mutation: LspMutation;
  reservation?: Reservation;
}
interface PendingCommit {
  mutation: LspMutation;
  phase: LspMutationPhase;
  source?: Snapshot;
  missing?: string[];
  reservation?: Reservation;
  undo?: Undo;
  uncertain: boolean;
}

export class LspOperation {
  readonly writes = new Set<string>();
  readonly creates = new Map<string, boolean>();
  readonly renames: RenameGrant[] = [];
  readonly deletes = new Map<string, boolean>();
  readonly reservations = new Map<string, Reservation>();
  readonly undo: Undo[] = [];
  readonly completed: LspMutation[] = [];
  readonly origins = new Map<string, Set<LspClient>>();
  readonly oldCommands = new Set<PendingRequest>();
  readonly pending = new Map<LspEditContext, PendingCommit>();
  finished = false;

  constructor(
    readonly id: string,
    readonly params: LspParams,
    readonly approved: boolean,
    readonly signal: AbortSignal,
    readonly mutates: boolean,
    readonly expected: Snapshot,
  ) {}
}

function sameMutation(a: LspMutation, b: LspMutation): boolean {
  if (a.kind !== b.kind) return false;
  switch (a.kind) {
    case "write":
      return (
        b.kind === "write" &&
        a.path === b.path &&
        a.before === b.before &&
        a.after === b.after &&
        a.exclusive === b.exclusive
      );
    case "mkdir":
      return b.kind === "mkdir" && a.path === b.path;
    case "mkdtemp":
      return b.kind === "mkdtemp" && a.prefix === b.prefix;
    case "rename":
      return b.kind === "rename" && a.source === b.source && a.dest === b.dest;
    case "delete":
      return (
        b.kind === "delete" &&
        a.path === b.path &&
        a.recursive === b.recursive
      );
  }
}

function validateTextEdits(edits: TextEdit[]): void {
  if (!Array.isArray(edits) || edits.length > MAX_COMMITS) {
    throw new Error("Invalid or excessive LSP text edits");
  }
  for (const edit of edits) {
    if (
      !edit ||
      typeof edit.newText !== "string" ||
      edit.insertTextFormat === 2 ||
      !edit.range ||
      !edit.range.start ||
      !edit.range.end
    ) {
      throw new Error("Invalid LSP text edit");
    }
    const { start, end } = edit.range;
    for (const value of [
      start.line,
      start.character,
      end.line,
      end.character,
    ]) {
      if (!Number.isSafeInteger(value) || value < 0) {
        throw new Error("Invalid LSP text position");
      }
    }
    if (
      end.line < start.line ||
      (end.line === start.line && end.character < start.character)
    ) {
      throw new Error("Reversed LSP text range");
    }
  }
}

export interface LspPolicyOptions {
  workspace: string;
  grant: LspGrant;
  configs: Record<string, ServerConfig>;
  signal: AbortSignal;
  onCommit?: (commit: LspCommit) => void;
}

/**
 * The current operation is used only to admit a new context. Bound contexts,
 * signals, pending syscalls, expected postimages, and recovery remain attached
 * to their originating operation, including after cancellation or completion.
 */
export class LspPolicy implements LspHostPolicy {
  readonly workspace: string;
  readonly grant: LspGrant;
  private readonly storage = new AsyncLocalStorage<LspOperation>();
  private readonly contexts = new WeakMap<LspEditContext, LspOperation>();
  private readonly signals = new WeakMap<AbortSignal, LspOperation>();
  private readonly clients = new Set<LspClient>();
  private readonly operations = new Set<LspOperation>();
  private current?: LspOperation;
  private closing = false;

  constructor(private readonly options: LspPolicyOptions) {
    this.workspace = absoluteTextPath(options.workspace);
    this.grant = validateLspGrant(options.grant);
    workspaceLspPath(this.workspace, this.workspace, options.signal);
  }

  configuration(cwd: string) {
    if (cwd !== this.workspace) throw new Error("Outside-workspace LSP configuration");
    return { servers: this.options.configs };
  }

  beforeSpawn(config: ServerConfig, cwd: string): void {
    this.options.signal.throwIfAborted();
    this.storage.getStore()?.signal.throwIfAborted();
    if (
      this.closing ||
      cwd !== this.workspace ||
      !Object.values(this.options.configs).includes(config)
    ) {
      throw new Error("Unadmitted LSP stdio spawn");
    }
  }

  rememberClient(client: LspClient): string {
    const admitted = Object.entries(this.options.configs).find(
      ([, config]) => config === client.config,
    );
    if (!admitted || client.cwd !== this.workspace) {
      throw new Error("Unadmitted originating LSP client");
    }
    this.clients.add(client);
    return admitted[0];
  }

  private retire(operation: LspOperation): void {
    if (!operation.finished) return;
    for (const pending of operation.pending.values()) {
      if (pending.uncertain) return;
    }
    this.operations.delete(operation);
  }

  begin(
    id: string,
    params: LspParams,
    approved: boolean,
    signal: AbortSignal,
  ): LspOperation {
    signal.throwIfAborted();
    if (this.closing || this.current) throw new Error("LSP operation unavailable");
    if (this.unsettledCommits() > 0) {
      throw new Error(
        "An earlier LSP mutation lacks a completion fact; close and inspect the workspace before resuming",
      );
    }
    if (!this.grant.actions.includes(params.action)) {
      throw new Error("LSP action is outside the host grant");
    }
    const writeTier = !LSP_READONLY_ACTIONS.has(params.action);
    if (
      writeTier &&
      (this.grant.workspaceAccess !== "read-write" || !approved)
    ) {
      throw new Error("LSP write-tier action requires a RW operator grant");
    }

    const mutates =
      ((params.action === "rename" || params.action === "rename_file") &&
        params.apply !== false) ||
      (params.action === "code_actions" && params.apply === true);

    const operation = new LspOperation(
      id,
      params,
      approved,
      signal,
      mutates,
      mutates ? scan(this.workspace, this.workspace, signal) : new Map(),
    );
    for (const client of this.clients) {
      for (const request of client.pendingRequests.values()) {
        if (request.method === "workspace/executeCommand") {
          operation.oldCommands.add(request);
        }
      }
    }
    this.operations.add(operation);
    this.current = operation;
    return operation;
  }

  async run<T>(operation: LspOperation, body: () => Promise<T>): Promise<T> {
    if (this.current !== operation) throw new Error("Wrong LSP operation owner");
    return this.storage.run(operation, async () => {
      try {
        return await body();
      } finally {
        operation.finished = true;
        if (this.current === operation) this.current = undefined;
        this.retire(operation);
      }
    });
  }

  close(): void {
    this.closing = true;
  }

  unsettledCommits(): number {
    let count = 0;
    for (const operation of this.operations) {
      for (const pending of operation.pending.values()) {
        if (pending.uncertain) count++;
      }
    }
    return count;
  }

  private bind(context: LspEditContext, operation: LspOperation): void {
    if (context.cwd !== this.workspace) {
      throw new Error("Outside-workspace LSP mutation context");
    }
    if (context.client) this.rememberClient(context.client);
    const previous = this.contexts.get(context);
    if (previous && previous !== operation) throw new Error("LSP context owner changed");
    if (context.signal) {
      const owner = this.signals.get(context.signal);
      if (owner && owner !== operation && !owner.finished) throw new Error("LSP signal owner changed during an active operation");
      this.signals.set(context.signal, operation);
    }
    this.contexts.set(context, operation);
  }

  private operation(
    context: LspEditContext,
    phase: LspMutationPhase,
  ): LspOperation {
    const operation =
      this.contexts.get(context) ??
      this.storage.getStore() ??
      (context.signal ? this.signals.get(context.signal) : undefined);

    if (!operation) throw new Error("LSP mutation has no originating operation");
    this.bind(context, operation);
    if (
      !operation.mutates ||
      !operation.approved ||
      this.grant.workspaceAccess !== "read-write"
    ) {
      throw new Error("LSP mutation has no operator authority");
    }
    if (phase === "apply") {
      if (operation.finished || this.closing) {
        throw new Error("LSP operation no longer accepts mutations");
      }
      operation.signal.throwIfAborted();
      context.signal?.throwIfAborted();
      this.options.signal.throwIfAborted();
    }
    return operation;
  }

  allowServerEdit(context: LspEditContext): boolean {
    const operation = this.current;
    if (
      !operation ||
      operation.finished ||
      !operation.approved ||
      !operation.mutates ||
      operation.params.action !== "code_actions" ||
      operation.params.apply !== true ||
      this.grant.workspaceAccess !== "read-write" ||
      operation.signal.aborted ||
      context.signal?.aborted ||
      !context.signal ||
      !context.client ||
      context.cwd !== this.workspace
    ) {
      return false;
    }

    this.rememberClient(context.client);
    const commands = [...context.client.pendingRequests.values()].filter(
      request => request.method === "workspace/executeCommand",
    );
    if (
      commands.length !== 1 ||
      commands[0]!.signal !== context.signal ||
      operation.oldCommands.has(commands[0]!)
    ) {
      return false;
    }
    this.bind(context, operation);
    return true;
  }

  private assertCurrent(
    operation: LspOperation,
    path: string,
    subtree: boolean,
    signal?: AbortSignal,
  ): void {
    workspaceLspPath(this.workspace, path, signal);
    const actual = scan(this.workspace, path, signal);
    const expected = new Map(
      [...operation.expected].filter(([candidate]) =>
        subtree ? within(path, candidate) : candidate === path,
      ),
    );

    if (!subtree) {
      for (const candidate of [...actual.keys()]) {
        if (candidate !== path) actual.delete(candidate);
      }
    }
    if (
      actual.size !== expected.size ||
      [...expected].some(
        ([candidate, image]) =>
          image.kind === "blocked" ||
          !sameImage(image, actual.get(candidate)),
      ) ||
      [...actual.values()].some(image => image.kind === "blocked")
    ) {
      throw new Error("Stale LSP workspace revision or descendant set");
    }

    for (let parent = dirname(path); within(this.workspace, parent); parent = dirname(parent)) {
      const current = scan(this.workspace, parent, signal).get(parent);
      if (!sameImage(current, operation.expected.get(parent))) {
        throw new Error("Stale LSP workspace ancestor");
      }
      if (parent === this.workspace) break;
    }
  }

  private overlay(
    operation: LspOperation,
    client: LspClient,
    path: string,
    version?: number | null,
  ): void {
    this.rememberClient(client);
    let info: { version: number; syncedHash?: number | bigint } | undefined;

    for (const [key, candidate] of client.openFiles) {
      const candidatePath = key.startsWith("file:")
        ? fileURLToPath(canonicalLspUri(this.workspace, key))
        : workspaceLspPath(this.workspace, key, operation.signal);
      if (candidatePath !== path) continue;
      if (info) throw new Error("Ambiguous originating-client document aliases");
      info = candidate;
    }

    if (version !== undefined && version !== null) {
      if (!Number.isSafeInteger(version) || version < 0 || info?.version !== version) {
        throw new Error("Stale originating-client document version");
      }
    }

    if (info) {
      const image = operation.expected.get(path);
      if (
        image?.kind !== "file" ||
        info.syncedHash === undefined ||
        info.syncedHash !== image.syncedHash
      ) {
        throw new Error("Stale originating-client document overlay");
      }
    }

    const origins = operation.origins.get(path) ?? new Set<LspClient>();
    origins.add(client);
    operation.origins.set(path, origins);
  }

  beforeWorkspaceEdit(edit: WorkspaceEdit, context: LspEditContext): WorkspaceEdit {
    const operation = this.operation(context, "apply");
    if (!context.client) throw new Error("WorkspaceEdit has no originating client");

    jsonData(edit);
    const prepared = JSON.parse(JSON.stringify(edit)) as WorkspaceEdit;
    if (
      Object.values(prepared.changeAnnotations ?? {}).some(
        annotation => annotation.needsConfirmation,
      )
    ) {
      throw new Error("LSP edit requires additional operator confirmation");
    }

    const path = (uri: string, subtree = false): string => {
      const canonical = canonicalLspUri(this.workspace, uri);
      const value = workspaceLspPath(this.workspace, canonical, context.signal);
      if (value === this.workspace) throw new Error("LSP cannot replace the workspace root");
      this.assertCurrent(operation, value, subtree, context.signal);
      return value;
    };

    const text = (uri: string, edits: TextEdit[], version?: number | null): void => {
      validateTextEdits(edits);
      const value = path(uri);
      this.overlay(operation, context.client!, value, version);
      operation.writes.add(value);
    };

    if (prepared.changes !== undefined) {
      if (
        !prepared.changes ||
        typeof prepared.changes !== "object" ||
        Array.isArray(prepared.changes)
      ) {
        throw new Error("Invalid WorkspaceEdit changes");
      }
      for (const [uri, edits] of Object.entries(prepared.changes)) text(uri, edits);
    }

    if (prepared.documentChanges !== undefined) {
      if (!Array.isArray(prepared.documentChanges)) {
        throw new Error("Invalid WorkspaceEdit documentChanges");
      }
      for (const change of prepared.documentChanges) {
        if ("textDocument" in change) {
          text(change.textDocument.uri, change.edits, change.textDocument.version);
        } else if (change.kind === "create") {
          const value = path(change.uri);
          operation.writes.add(value);
          operation.creates.set(value, change.options?.overwrite === true);
        } else if (change.kind === "rename") {
          const source = path(change.oldUri, true);
          const dest = path(change.newUri, true);
          if (source !== dest && (within(source, dest) || within(dest, source))) {
            throw new Error("Overlapping LSP rename subtrees");
          }
          operation.renames.push({
            source,
            dest,
            overwrite: change.options?.overwrite === true,
          });
        } else if (change.kind === "delete") {
          operation.deletes.set(path(change.uri, true), change.options?.recursive === true);
        } else {
          throw new Error("Unknown LSP document operation");
        }
      }
    }

    return prepared;
  }

  beforeRenameFiles(
    references: readonly RenameReferenceEdit[],
    source: string,
    dest: string,
    context: LspEditContext,
  ): void {
    const operation = this.operation(context, "apply");
    if (operation.params.action !== "rename_file") {
      throw new Error("File rename has no matching approved action");
    }
    source = workspaceLspPath(this.workspace, source, context.signal);
    dest = workspaceLspPath(this.workspace, dest, context.signal);
    if (
      source !== workspaceLspPath(this.workspace, operation.params.file!, context.signal) ||
      dest !== workspaceLspPath(this.workspace, operation.params.new_name!, context.signal) ||
      source === this.workspace ||
      dest === this.workspace ||
      within(source, dest) ||
      within(dest, source)
    ) {
      throw new Error("File rename differs from its operator-approved paths");
    }

    this.assertCurrent(operation, source, true, context.signal);
    this.assertCurrent(operation, dest, true, context.signal);
    if (!operation.expected.has(source) || operation.expected.has(dest)) {
      throw new Error("File rename source/destination revision is invalid");
    }
    if (!operation.renames.some(pair => pair.source === source && pair.dest === dest)) {
      operation.renames.push({ source, dest, overwrite: false });
    }

    for (const reference of references) {
      const value = workspaceLspPath(this.workspace, reference.filePath, context.signal);
      validateTextEdits(reference.edits);
      this.assertCurrent(operation, value, false, context.signal);
      for (const origin of operation.origins.get(value) ?? []) {
        this.overlay(operation, origin, value);
      }
      operation.writes.add(value);
    }
  }

  beforeCommit(
    mutation: LspMutation,
    context: LspEditContext,
    phase: LspMutationPhase,
  ): void {
    const operation = this.operation(context, phase);
    const signal = phase === "apply" ? context.signal ?? operation.signal : undefined;
    const pending: PendingCommit = {
      mutation: { ...mutation },
      phase,
      uncertain: true,
    };

    if (operation.completed.length >= MAX_COMMITS) {
      throw new Error("LSP mutation count exceeds bound");
    }

    if (phase === "recovery" && mutation.kind !== "delete") {
      const undo = [...operation.undo].reverse().find(entry =>
        sameMutation(entry.mutation, mutation),
      );
      if (!undo) throw new Error("LSP recovery is not a recorded exact inverse");
      pending.undo = undo;
      pending.reservation = undo.reservation;
    }

    switch (mutation.kind) {
      case "write": {
        const path = workspaceLspPath(this.workspace, mutation.path, signal);
        this.assertCurrent(operation, path, false, signal);
        const previous = operation.expected.get(path);
        const nextBytes = Buffer.byteLength(mutation.after);
        if (nextBytes > MAX_FILE_BYTES) {
          throw new Error("LSP write exceeds the file revision bound");
        }

        let projectedBytes = nextBytes;
        for (const [candidate, image] of operation.expected) {
          if (candidate !== path && image.kind === "file") {
            projectedBytes += image.bytes;
          }
        }
        if (
          projectedBytes > MAX_BYTES ||
          (!previous && operation.expected.size >= MAX_ENTRIES)
        ) {
          throw new Error("LSP write exceeds workspace revision bounds");
        }

        if (mutation.before !== undefined) {
          if (!sameImage(previous, textImage(mutation.before))) {
            throw new Error("LSP write preimage differs from expected postimage");
          }
        } else {
          if (
            phase !== "apply" ||
            !operation.creates.has(path) ||
            mutation.exclusive !== !operation.creates.get(path)
          ) {
            throw new Error("LSP create differs from its approved resource operation");
          }
          if (mutation.exclusive && previous) pending.uncertain = false;
        }
        if (phase === "apply" && !operation.writes.has(path)) {
          throw new Error("Unapproved LSP write target");
        }
        break;
      }

      case "mkdir": {
        if (phase !== "apply") throw new Error("Unapproved LSP recovery mkdir");
        const path = workspaceLspPath(this.workspace, mutation.path, signal);
        const needed = [
          ...operation.writes,
          ...operation.renames.map(pair => pair.dest),
        ].some(target => within(path, dirname(target)));
        if (!needed) throw new Error("Unapproved LSP directory creation");
        this.assertCurrent(operation, path, false, signal);
        const missing: string[] = [];
        for (let cursor = path; !operation.expected.has(cursor); cursor = dirname(cursor)) {
          if (!within(this.workspace, cursor)) {
            throw new Error("LSP mkdir escapes workspace");
          }
          missing.unshift(cursor);
        }
        if (operation.expected.size + missing.length > MAX_ENTRIES) {
          throw new Error("LSP directory creation exceeds the revision entry bound");
        }
        pending.missing = missing;
        pending.uncertain = missing.length > 0;
        break;
      }

      case "mkdtemp": {
        if (phase !== "apply") throw new Error("Unapproved LSP recovery reservation");
        const prefix = workspaceLspPath(this.workspace, mutation.prefix, signal);
        const targets = operation.renames
          .filter(
            pair =>
              pair.overwrite &&
              join(dirname(pair.dest), ".omp-displaced-") === prefix &&
              operation.expected.has(pair.dest),
          )
          .map(pair => pair.dest);
        if (!targets.length) throw new Error("Unapproved LSP holding directory");
        this.assertCurrent(operation, dirname(prefix), false, signal);
        if (operation.expected.size >= MAX_ENTRIES) {
          throw new Error("LSP reservation exceeds the revision entry bound");
        }
        pending.reservation = {
          dir: "",
          targets: new Set(targets),
          occupied: false,
          disposable: false,
        };
        break;
      }

      case "rename": {
        const source = workspaceLspPath(this.workspace, mutation.source, signal);
        const dest = workspaceLspPath(this.workspace, mutation.dest, signal);
        if (
          source === this.workspace ||
          dest === this.workspace ||
          within(source, dest) ||
          within(dest, source)
        ) {
          throw new Error("Invalid LSP physical rename");
        }

        if (phase === "apply") {
          const semantic = operation.renames.some(
            pair => pair.source === source && pair.dest === dest,
          );
          const reservation = [...operation.reservations.values()].find(
            item =>
              item.targets.has(source) &&
              dest === join(item.dir, source.slice(source.lastIndexOf(sep) + 1)) &&
              !item.occupied,
          );
          if (!semantic && !reservation) throw new Error("Unapproved LSP physical rename");
          pending.reservation = reservation;
        }
        this.assertCurrent(operation, source, true, signal);
        this.assertCurrent(operation, dest, true, signal);
        if (!operation.expected.has(source)) throw new Error("Missing LSP rename preimage");
        pending.source = new Map(
          [...operation.expected].filter(([path]) => within(source, path)),
        );
        break;
      }

      case "delete": {
        const path = workspaceLspPath(this.workspace, mutation.path, signal);
        if (path === this.workspace) throw new Error("LSP cannot delete its workspace root");
        const reservation = operation.reservations.get(path);
        if (phase === "recovery") {
          if (
            !reservation ||
            (reservation.occupied && !reservation.disposable) ||
            !mutation.recursive
          ) {
            throw new Error("LSP recovery cannot delete an unretired holding subtree");
          }
          pending.reservation = reservation;
        } else if (
          !operation.deletes.has(path) ||
          operation.deletes.get(path) !== mutation.recursive
        ) {
          throw new Error("Unapproved LSP delete");
        }
        this.assertCurrent(operation, path, true, signal);
        break;
      }
    }

    // A later guard on the same SDK context supersedes a failed/no-op syscall
    // that did not produce afterCommit. A still-running syscall cannot reach
    // that next guard in the SDK's sequential mutation executor.
    operation.pending.set(context, pending);
    this.operations.add(operation);
    if (phase === "apply") {
      operation.signal.throwIfAborted();
      context.signal?.throwIfAborted();
    }
  }

  afterCommit(mutation: LspMutation, context: LspEditContext): void {
    const operation = this.contexts.get(context);
    const pending = operation?.pending.get(context);
    if (!operation || !pending || !sameMutation(pending.mutation, mutation)) {
      throw new Error("Completed LSP syscall has no matching retained guard");
    }

    // No abort/current-operation check here: the syscall has already completed.
    operation.completed.push({ ...mutation });
    operation.pending.delete(context);

    switch (mutation.kind) {
      case "write":
        operation.expected.set(mutation.path, textImage(mutation.after));
        if (pending.phase === "apply" && mutation.before !== undefined) {
          operation.undo.push({
            mutation: {
              kind: "write",
              path: mutation.path,
              before: mutation.after,
              after: mutation.before,
            },
          });
        }
        break;

      case "mkdir": {
        const first = mutation.createdFrom;
        const missing = pending.missing ?? [];
        if (!first || !missing.includes(first)) {
          throw new Error("LSP mkdir completion reports an unexpected created ancestor");
        }
        for (const path of missing.slice(missing.indexOf(first))) {
          operation.expected.set(path, { kind: "directory" });
        }
        break;
      }

      case "mkdtemp": {
        const path = mutation.path;
        if (
          !path ||
          dirname(path) !== dirname(mutation.prefix) ||
          !path.startsWith(mutation.prefix) ||
          path === mutation.prefix ||
          resolve(path) !== path ||
          operation.expected.has(path)
        ) {
          throw new Error("LSP reservation completion reports an invalid kernel path");
        }
        const reservation = pending.reservation!;
        reservation.dir = path;
        operation.reservations.set(path, reservation);
        operation.expected.set(path, { kind: "directory" });
        break;
      }

      case "rename": {
        for (const path of [...operation.expected.keys()]) {
          if (within(mutation.source, path) || within(mutation.dest, path)) {
            operation.expected.delete(path);
          }
        }
        for (const [path, image] of pending.source!) {
          operation.expected.set(
            resolve(mutation.dest, relative(mutation.source, path)),
            image,
          );
        }

        if (pending.phase === "apply") {
          operation.undo.push({
            mutation: {
              kind: "rename",
              source: mutation.dest,
              dest: mutation.source,
            },
            reservation: pending.reservation,
          });
          if (pending.reservation) pending.reservation.occupied = true;
          for (const reservation of operation.reservations.values()) {
            if (reservation.targets.has(mutation.dest) && reservation.occupied) {
              reservation.disposable = true;
            }
          }
        } else if (pending.reservation) {
          pending.reservation.occupied = false;
        }
        break;
      }

      case "delete":
        for (const path of [...operation.expected.keys()]) {
          if (within(mutation.path, path)) operation.expected.delete(path);
        }
        operation.reservations.delete(mutation.path);
        break;
    }

    if (pending.undo) {
      const index = operation.undo.indexOf(pending.undo);
      if (index >= 0) operation.undo.splice(index, 1);
    }

    this.retire(operation);

    const paths =
      mutation.kind === "rename"
        ? [mutation.source, mutation.dest]
        : mutation.kind === "mkdtemp"
          ? [mutation.path!]
          : [mutation.path];

    this.options.onCommit?.({
      requestId: operation.id,
      sequence: operation.completed.length,
      phase: pending.phase,
      kind: mutation.kind,
      paths,
    });
  }
}

import { existsSync, lstatSync, mkdirSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { inside, ROOT, STATE } from "./paths";
import type { ModelBudget } from "./types";

export interface SSHWorkerBackend {
  kind: "ssh-linux";
  destination: string;
  port: number;
  projectRoot: string;
  workspace: string;
  bun: string;
  knownHosts: string;
}
export type WorkerBackend = { kind: "local-linux" } | { kind: "local" } | SSHWorkerBackend;

export interface ChatConfig {
  schemaVersion: 1;
  kind: "interactive-workbench";
  workspace: string;
  profileId: string;
  provider: "openai-codex" | "anthropic";
  model?: string;
  budget: ModelBudget;
  worker: WorkerBackend;
}

function record(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error(`${label} must be an object`);
  return value as Record<string, unknown>;
}
function keys(value: Record<string, unknown>, allowed: string[], label: string): void {
  if (Object.keys(value).some(key => !allowed.includes(key))) throw new Error(`Unknown ${label} field`);
}
function integer(value: unknown, label: string): number {
  if (!Number.isSafeInteger(value) || Number(value) <= 0) throw new Error(`${label} must be a positive safe integer`);
  return Number(value);
}
function within(root: string, path: string): boolean {
  const rel = relative(root, path);
  return rel === "" || rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}

/** The operator workspace is not the harness installation or its private state. */
export interface WorkspacePathOptions { create?: boolean }
export function workspacePath(input: string, options: WorkspacePathOptions = {}): string {
  if (!input || /[\x00-\x1f\x7f]/.test(input)) throw new Error("Invalid workspace path");
  const path = resolve(isAbsolute(input) ? input : join(ROOT, input));
  const workspaces = join(ROOT, "harness/workspaces");
  if (within(path, ROOT) || within(ROOT, path) && !within(workspaces, path) || within(STATE, path)) {
    throw new Error("Choose a workspace separate from harness code, evidence, credentials and corpora");
  }
  // Reject symlinks before creating anything; a missing leaf does not waive parent checks.
  let cursor = path;
  while (!existsSync(cursor)) {
    try {
      if (lstatSync(cursor).isSymbolicLink()) throw new Error("Symlinked workspace ancestors are not permitted");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    const parent = dirname(cursor);
    if (parent === cursor) throw new Error("Workspace has no existing parent");
    cursor = parent;
  }
  if (realpathSync(cursor) !== cursor) throw new Error("Symlinked workspace ancestors are not permitted");
  if (!lstatSync(cursor).isDirectory()) throw new Error("Workspace is not a directory");
  if (options.create !== false) mkdirSync(path, { recursive: true, mode: 0o700 });
  if (existsSync(path) && (realpathSync(path) !== path || !lstatSync(path).isDirectory())) throw new Error("Invalid workspace directory");
  return path;
}
function parseWorker(value: unknown): WorkerBackend {
  if (value === undefined) return { kind: "local-linux" };
  const raw = record(value, "worker backend");
  if (raw.kind === "local-linux") {
    keys(raw, ["kind"], "worker backend");
    return { kind: "local-linux" };
  }
  if (raw.kind === "local") {
    keys(raw, ["kind"], "worker backend");
    return { kind: "local" };
  }
  keys(raw, ["kind", "destination", "port", "projectRoot", "workspace", "bun", "knownHosts"], "worker backend");
  if (raw.kind !== "ssh-linux" || typeof raw.destination !== "string" ||
    !/^[a-z_][a-z0-9_-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*$/.test(raw.destination)) throw new Error("Invalid SSH worker destination");
  const port = integer(raw.port ?? 22, "SSH port");
  if (port > 65535) throw new Error("Invalid SSH worker port");
  for (const key of ["projectRoot", "workspace", "bun"]) {
    if (typeof raw[key] !== "string" || !/^\/[a-zA-Z0-9_./@+-]+$/.test(raw[key] as string) ||
      (raw[key] as string).split("/").some(part => part === "." || part === "..")) throw new Error(`Invalid remote ${key}`);
  }
  const root = (raw.projectRoot as string).replace(/\/+$/, ""), workspace = raw.workspace as string;
  if (!root || !workspace.startsWith(`${root}/harness/workspaces/`) || workspace.endsWith("/")) throw new Error("Remote workspace must be an explicit child of the deployed harness workspace root");
  if (typeof raw.knownHosts !== "string") throw new Error("An enrolled SSH host key file is required");
  const knownHosts = inside(raw.knownHosts);
  return { kind: "ssh-linux", destination: raw.destination, port, projectRoot: root, workspace, bun: raw.bun as string, knownHosts };
}

export function parseChatBudget(value: unknown): ModelBudget {
  const b = record(value, "chat budget");
  keys(b, ["maxRequests", "maxOutputTokens", "maxTotalTokens", "maxCostUsd", "pricing"], "chat budget");
  const budget: ModelBudget = {
    maxRequests: integer(b.maxRequests, "maxRequests"), maxOutputTokens: integer(b.maxOutputTokens, "maxOutputTokens"),
    maxTotalTokens: integer(b.maxTotalTokens, "maxTotalTokens"),
  };
  if (budget.maxOutputTokens > budget.maxTotalTokens) throw new Error("Output reservation exceeds the total budget");
  if (b.pricing !== undefined) {
    const p = record(b.pricing, "pricing"); keys(p, ["inputPerMillion", "outputPerMillion"], "pricing");
    for (const price of [p.inputPerMillion, p.outputPerMillion]) {
      if (typeof price !== "number" || !Number.isFinite(price) || price < 0) throw new Error("Invalid configured price");
    }
    budget.pricing = { inputPerMillion: Number(p.inputPerMillion), outputPerMillion: Number(p.outputPerMillion) };
  }
  if (b.maxCostUsd !== undefined) {
    if (typeof b.maxCostUsd !== "number" || !Number.isFinite(b.maxCostUsd) || b.maxCostUsd <= 0 || !budget.pricing) throw new Error("USD caps require a positive limit and explicit prices");
    budget.maxCostUsd = b.maxCostUsd;
  }
  return budget;
}

/** Explicit, non-research configuration: no target, actor, case, witness or dummy key. */
export function parseChatConfig(value: unknown, options: { createWorkspace?: boolean } = {}): ChatConfig {
  const raw = record(value, "chat config");
  keys(raw, ["schemaVersion", "kind", "workspace", "profileId", "provider", "model", "budget", "worker"], "chat config");
  if (raw.schemaVersion !== 1 || raw.kind !== "interactive-workbench") throw new Error("Unsupported chat config");
  if (typeof raw.profileId !== "string" || !/^[a-z][a-z0-9-]{0,47}$/.test(raw.profileId)) throw new Error("Invalid private profile id");
  if (raw.provider !== "openai-codex" && raw.provider !== "anthropic") throw new Error("The interactive profile requires the Codex or Anthropic provider");
  if (raw.model !== undefined && (typeof raw.model !== "string" || !raw.model.trim() || raw.model.length > 128)) throw new Error("Invalid chat model selector");
  if (typeof raw.workspace !== "string") throw new Error("A workspace is required");
  const budget = parseChatBudget(raw.budget);
  return { schemaVersion: 1, kind: "interactive-workbench", workspace: workspacePath(raw.workspace, { create: options.createWorkspace !== false }), profileId: raw.profileId,
    provider: raw.provider as "openai-codex" | "anthropic", ...(raw.model === undefined ? {} : { model: raw.model as string }), budget, worker: parseWorker(raw.worker) };
}

export function initialChatConfig(workspace = join(ROOT, "harness/workspaces/default")): ChatConfig {
  return parseChatConfig({ schemaVersion: 1, kind: "interactive-workbench", workspace, profileId: "codex",
    provider: "openai-codex", budget: { maxRequests: 20, maxOutputTokens: 4096, maxTotalTokens: 100000 } });
}

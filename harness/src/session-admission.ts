import { isAbsolute, relative, resolve, sep } from "node:path";
import type { ApiKeyResolver, AuthApiKeyOptions } from "@oh-my-pi/pi-ai";
import type { ApiKeyResolverModel, ApiKeyResolverOptions } from "@oh-my-pi/pi-coding-agent/config/api-key-resolver";
import type { ToolSession } from "@oh-my-pi/pi-coding-agent/tools";
import { ModelAttribution, type ModelSessionLease, type RootModelSessionLease } from "./model-attribution";
import { WorkspaceJobBridge, type WorkspacePrivateGrant } from "./workspace-scope";
import { LSP_READONLY_ACTIONS } from "@oh-my-pi/pi-coding-agent/lsp/servers";
import type { Api, Model } from "@oh-my-pi/pi-ai";
import {
  installSessionHostPolicy,
  customToolToDefinition,
  type CreateAgentSessionOptions,
  type SessionHostModelChange,
  type SessionHostParent,
  type SessionHostTaskPreparation,
} from "@oh-my-pi/pi-coding-agent/sdk";
import type { AgentSession } from "@oh-my-pi/pi-coding-agent/session/agent-session";
import { AgentRegistry, type AgentRef } from "@oh-my-pi/pi-coding-agent/registry/agent-registry";
import { AgentLifecycleManager } from '@oh-my-pi/pi-coding-agent/registry/agent-lifecycle';
import { SessionAccountPoolScope } from "@oh-my-pi/pi-coding-agent/config/account-pools";
import type { ModelRegistry } from "@oh-my-pi/pi-coding-agent/config/model-registry";
import { Settings } from "@oh-my-pi/pi-coding-agent/config/settings";
import { CHAT_MODEL_ROLE_IDS, KIND_ROLE_IDS } from "@oh-my-pi/pi-coding-agent/config/model-roles";
import type { ToolDefinition } from "@oh-my-pi/pi-coding-agent/extensibility/extensions/types";
import type { ExtensionFactory } from "@oh-my-pi/pi-coding-agent/extensibility/extensions/types";
import { loadBundledAgents } from "@oh-my-pi/pi-coding-agent/task/agents";
import type { AgentDefinition } from "@oh-my-pi/pi-coding-agent/task/types";
import {
  createWorkspaceTools,
  WORKSPACE_TOOL_PROVENANCE,
  type WorkspaceTools,
  type WorkspaceToolsOptions,
} from "./workspace-tools";
import {
  MCP_TOOL_PROVENANCE,
  type ContainedMCP,
  type MCPToolAdmission,
} from "./mcp-integration";

export type SessionContext = "workbench" | "research";
export type WorkspaceAccess = "read-only" | "read-write";

export interface OperatorAccount {
  provider: string;
  /** AuthStorage.sessions.restrict identity key, not an access token. */
  identityKey: string;
  /** Native selected OAuth account forwarded in chatgpt-account-id. */
  accountId?: string;
}

type ExplicitContext = Pick<CreateAgentSessionOptions,
  "skills" | "skillLoader" | "rules" | "contextFiles" | "promptTemplates" | "slashCommands" | "userAttachments"
>;

export interface ChildCapabilities {
  /** Session-specific contained adapters, e.g. LSP/browser/context tools. */
  tools: readonly ToolDefinition[];
  /**
   * Optional independently scoped MCP execution authority.
   * A read-only child never borrows the root's writable MCP process.
   */
  mcp?: ContainedMCP;
  context?: Partial<ExplicitContext>;
  close(): Promise<void>;
}

export interface ChildCapabilityRequest {
  workspace: string;
  workspaceAccess: WorkspaceAccess;
  signal: AbortSignal;
  parent: AgentSession;
  agentId: string;
  depth: number;
  requestedToolNames: readonly string[];
}

export interface WorkbenchAdmissionOptions {
  workspace: string;
  scopeRootId: string;
  attribution: ModelAttribution;
  workspacePrivateGrant(session: ToolSession, assertCurrent: () => void): WorkspacePrivateGrant | Promise<WorkspacePrivateGrant>;
  rootWorkspace: WorkspaceTools;
  workspaceAccess?: WorkspaceAccess;
  workspaceOptions?: Omit<WorkspaceToolsOptions, "workspace" | "workspaceAccess" | "signal" | "jobs">;
  /**
   * Explicit native state capabilities only. This is a hard maximum, not a
   * request to activate every name. Include yield when task delegation is granted.
   */
  nativeToolNames: readonly string[];
  /** Explicit parent-owned contained definitions, never filesystem discovery. */
  rootTools?: readonly ToolDefinition[];
  mcp?: ContainedMCP;
  isOperatorModelAllowed(model: Model<Api>): boolean;
  /** UI/private authority; undefined permits setup/login but no inference/children. */
  getOperatorAccount(): OperatorAccount | undefined;
  guardNativeCall?(name: string, params: unknown): void;
  allowRetainedChild?(sessionFile: string): boolean;
  recordChildSession?(session: AgentSession): void;
  createChildCapabilities?: (request: ChildCapabilityRequest) => Promise<ChildCapabilities>;
}

export interface WorkbenchAdmission {
  refreshAccount(): void;
  invalidateContext(session: AgentSession): Promise<void>;
  close(): Promise<void>;
}

const FS_TOOLS = new Set(["read", "glob", "grep", "edit", "write", "bash"]);
const READ_TOOLS = new Set([
  "read", "glob", "grep", "wait", "yield", "ask", "todo",
  "context_notes", "new_context", "recall", "reflect", "lsp",
]);
const NATIVE_STATE = new Set([
  "ask", "todo", "goal", "task", "wait", "yield",
  "context_notes", "new_context", "learn", "manage_skill",
  "recall", "reflect", "retain", "memory_edit", "checkpoint", "rewind",
]);
const MAX_DEPTH = 2;
const MAX_CHILDREN = 4;
const PLAN_TOOLS = new Set([
  "read", "glob", "grep", "write", "edit", "lsp", "task", "wait", "yield",
  "ask", "todo", "context_notes", "new_context", "recall", "reflect",
]);
const issued = new WeakMap<CreateAgentSessionOptions, { context: SessionContext; modelOwnerLease?: RootModelSessionLease }>();
const generations = new WeakMap<object, Admission>();
const admissions = new Set<Admission>();
let outstandingRoots = 0;
let uninstallPolicy: (() => void) | undefined;
let owner: Owner | undefined;

interface Owner {
  options: WorkbenchAdmissionOptions;
  closing: boolean;
  children: number;
  closePromise?: Promise<void>;
}

interface Admission {
  context: SessionContext;
  owner?: Owner;
  parent?: Admission;
  parentSessionId?: string;
  children: Set<Admission>;
  token: object;
  id: string;
  depth: number;
  access: WorkspaceAccess;
  registry: AgentRegistry;
  baseRegistry: ModelRegistry;
  proposed: Readonly<CreateAgentSessionOptions>;
  grant: Set<string>;
  controller: AbortController;
  model?: Model<Api>;
  account?: OperatorAccount;
  session?: AgentSession;
  ref?: AgentRef;
  workspace?: WorkspaceTools;
  capabilities?: ChildCapabilities;
  executionMcp?: ContainedMCP;
  mcpPins: Map<string, MCPToolAdmission>;
  accountScope?: SessionAccountPoolScope;
  accountScopeKey?: string;
  accountRegistry?: ModelRegistry;
  closing: boolean;
  modelLease?: ModelSessionLease;
  transitioning?: boolean;
  rootModelLease?: RootModelSessionLease;
  cleanup?: Promise<void>;
  cleaned: ReturnType<typeof Promise.withResolvers<void>>;
}

function object(value: unknown): value is Record<PropertyKey, unknown> {
  return value !== null && typeof value === "object";
}
function within(root: string, path: string): boolean {
  const part = relative(resolve(root), resolve(path));
  return !part || part !== ".." && !part.startsWith(`..${sep}`) && !isAbsolute(part);
}
function canonicalName(value: string): string {
  const name = value.startsWith("xd://") ? value.slice(5) : value;
  if (!/^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/.test(name)) throw new Error("Invalid canonical tool name");
  return name;
}
function names(values: readonly string[]): Set<string> {
  return new Set(values.map(canonicalName));
}
function selector(model: Model<Api> | undefined): string | undefined {
  return model ? `${model.provider}/${model.id}` : undefined;
}
function sameModel(left: Model<Api> | undefined, right: Model<Api> | undefined): boolean {
  return left === right || !!left && !!right &&
    left.provider === right.provider && left.id === right.id &&
    left.api === right.api && left.baseUrl === right.baseUrl &&
    left.requestModelId === right.requestModelId &&
    left.transport === right.transport &&
    JSON.stringify(left.remoteCompaction ?? null) === JSON.stringify(right.remoteCompaction ?? null);
}
function currentModel(record: Admission): Model<Api> | undefined {
  return record.parent || record.context === "research" ? record.model : record.session?.model ?? record.model;
}
function account(record: Admission): OperatorAccount | undefined {
  return record.parent ? record.account : record.owner?.options.getOperatorAccount();
}
function assertLive(record: Admission): void {
  if (record.closing || record.controller.signal.aborted) throw new Error("Session admission is closed");
  if (record.transitioning) throw new Error('Session context is being retired');
  if (record.owner?.closing) throw new Error("Workbench admission is closing");
  if (record.ref && (
    record.registry.get(record.id) !== record.ref ||
    record.ref.session !== record.session ||
    record.ref.status === "aborted"
  )) throw new Error("Session registry generation changed");
  if (record.parent) {
    assertLive(record.parent);
    if (record.parent.session?.sessionManager.getSessionId() !== record.parentSessionId) {
      throw new Error("Parent journal generation changed");
    }
  }
}
function assertSelectedModel(record: Admission, model: Model<Api> | undefined): void {
  assertLive(record);
  if (!model || !sameModel(model, currentModel(record))) {
    throw new Error("Helper or child model differs from its admitted operator model");
  }
}
function modelAllowed(record: Admission, model: Model<Api>): boolean {
  if (record.parent || record.context === "research") return sameModel(model, record.model);
  return record.owner?.options.isOperatorModelAllowed(model) === true;
}
function validateModelChange(record: Admission, model: Model<Api> | undefined, reason: SessionHostModelChange): void {
  assertLive(record);
  if (!model) {
    if (!record.parent && record.context === "workbench" && !record.model && !record.session?.model) return;
    throw new Error("An admitted model cannot be cleared");
  }
  if (!modelAllowed(record, model)) throw new Error("Model is outside the host model grant");
  if (!record.parent && record.context === "workbench") {
    if (reason === "automatic" && !sameModel(model, currentModel(record))) {
      throw new Error("Automatic model fallback is not admitted");
    }
    record.rootModelLease?.authorizeModel(model);
    if (reason === "initial") record.model = model;
  }
}
function approvedCatalog(mcp: ContainedMCP | undefined): Map<string, MCPToolAdmission> {
  return new Map((mcp?.catalog() ?? []).filter(entry => entry.admitted && !entry.rejection)
    .map(entry => [entry.publicName, entry]));
}
function sameMcp(left: MCPToolAdmission | undefined, right: MCPToolAdmission | undefined): boolean {
  return !!left && !!right && left.publicName === right.publicName &&
    left.serverName === right.serverName && left.toolName === right.toolName &&
    left.digest === right.digest && left.commandDigest === right.commandDigest;
}
function mcpAllowed(record: Admission, name: string): boolean {
  const authority = approvedCatalog(record.owner?.options.mcp).get(name);
  const execution = approvedCatalog(record.executionMcp).get(name);
  if (!sameMcp(authority, execution)) return false;
  return !record.parent || sameMcp(record.mcpPins.get(name), authority);
}
function planning(record: Admission): boolean {
  for (let current: Admission | undefined = record; current; current = current.parent) {
    if (current.context === "workbench" && current.session?.getPlanModeState()?.enabled) return true;
  }
  return false;
}
function guardModeCall(record: Admission, name: string, input: unknown): void {
  if (!planning(record)) return;
  name = canonicalName(name);
  if (!PLAN_TOOLS.has(name) || record.parent && (name === "write" || name === "edit")) {
    throw new Error("Plan mode permits read-only exploration and the root's private local:// plan artifacts only");
  }
  if (name === "lsp" && (!object(input) || typeof input.action !== "string" || !LSP_READONLY_ACTIONS.has(input.action))) {
    throw new Error("Plan mode permits only read-only LSP actions");
  }
}
function allowed(record: Admission, name: string): boolean {
  try {
    name = canonicalName(name);
    assertLive(record);
    if (record.parent && !allowed(record.parent, name)) return false;
    if (name === "task" && (record.context === "research" || record.depth >= MAX_DEPTH)) return false;
    if (record.context === "workbench" && mcpAllowed(record, name)) {
      return !record.parent || record.grant.has(name);
    }
    if (!record.grant.has(name)) return false;
    if (record.access === "read-only" && !READ_TOOLS.has(name)) return false;
    return record.proposed.isToolAllowed?.(name) !== false;
  } catch { return false; }
}
function grantNames(record: Admission): Set<string> {
  const result = new Set([...record.grant].filter(name => allowed(record, name)));
  if (!record.parent && record.context === "workbench") {
    for (const name of approvedCatalog(record.owner?.options.mcp).keys()) {
      if (allowed(record, name)) result.add(name);
    }
  }
  return result;
}
function validateWorkspaceTool(tool: ToolDefinition, workspace: string): void {
  const proof = (tool as unknown as Record<PropertyKey, unknown>)[WORKSPACE_TOOL_PROVENANCE];
  if (!object(proof) || proof.workspace !== workspace || proof.sdk !== "18.12.6" ||
      typeof proof.isolation !== "string" || !proof.isolation) {
    throw new Error(`Workspace provenance missing or mismatched: ${tool.name}`);
  }
}
function copyProof(source: object, target: object, symbol: symbol): void {
  const proof = (source as Record<PropertyKey, unknown>)[symbol];
  if (proof !== undefined) Object.defineProperty(target, symbol, { get: () => Reflect.get(source, symbol) });
}
function guardTool(record: Admission, tool: ToolDefinition): ToolDefinition {
  const wrapped: ToolDefinition = {
    ...tool,
    execute: async (id, params, signal, update, context) => {
      record.owner?.options.guardNativeCall?.(tool.name, params);
      guardModeCall(record, tool.name, params);
      if (!allowed(record, tool.name)) throw new Error(`Tool grant revoked: ${tool.name}`);
      const effective = signal ? AbortSignal.any([signal, record.controller.signal]) : record.controller.signal;
      effective.throwIfAborted();
      return tool.execute(id, params, effective, update, context);
    },
  };
  copyProof(tool, wrapped, WORKSPACE_TOOL_PROVENANCE);
  copyProof(tool, wrapped, MCP_TOOL_PROVENANCE);
  return wrapped;
}
function mcpDefinitions(record: Admission): ToolDefinition[] {
  const catalog = approvedCatalog(record.executionMcp);
  return (record.executionMcp?.tools ?? []).flatMap(tool => {
    const pin = catalog.get(tool.name);
    const proof = (tool as unknown as Record<PropertyKey, unknown>)[MCP_TOOL_PROVENANCE];
    if (!pin || !object(proof) ||
        proof.workspace !== record.owner?.options.workspace ||
        proof.serverName !== pin.serverName || proof.toolName !== pin.toolName ||
        proof.descriptorDigest !== pin.digest || proof.commandDigest !== pin.commandDigest ||
        tool.mcpServerName !== pin.serverName || tool.mcpToolName !== pin.toolName) {
      throw new Error(`MCP provenance missing or mismatched: ${tool.name}`);
    }
    if (!allowed(record, tool.name)) return [];
    const definition = customToolToDefinition(tool);
    copyProof(tool, definition, MCP_TOOL_PROVENANCE);
    return [guardTool(record, definition)];
  });
}
function catalogue(record: Admission): AgentDefinition[] {
  if (record.context === "research") return [];
  return loadBundledAgents().filter(agent => agent.name !== "seance").map(original => {
    const agent = structuredClone(original);
    delete agent.autoloadSkills;
    delete agent.prewalk;
    agent.model = ["@task"];
    if (agent.tools) agent.tools = agent.tools.filter(name => allowed(record, name));
    agent.spawns = record.depth < MAX_DEPTH && allowed(record, "task") ? "*" : [];
    return agent;
  });
}
function checkPreparation(record: Admission, request: SessionHostTaskPreparation): void {
  assertLive(record);
  if (record.context !== "workbench" || !allowed(record, "task")) {
    throw new Error("This session has no descendant grant");
  }
  if (record.depth >= MAX_DEPTH) throw new Error("Host child depth limit reached");
  if (record.owner!.children >= MAX_CHILDREN) throw new Error("Host child capacity exhausted");
  if (request.isolated || request.historicalSource || request.kind === "seance" ||
      request.agent === "seance" || request.autoloadSkills?.length ||
      request.customToolNames?.length) {
    throw new Error("Filesystem seance, autoload, inline tools and native local worktrees are not admitted");
  }
  if (!catalogue(record).some(agent => agent.name === request.agent)) {
    throw new Error("Only the explicit bundled agent catalogue is admitted");
  }
  const active = currentModel(record);
  if (!active) throw new Error("Select an operator model before creating children");
  const requested = typeof request.model === "string" ? [request.model] : request.model ?? [];
  for (const value of requested) {
    if (value !== active.id && value !== selector(active) &&
        !CHAT_MODEL_ROLE_IDS.some(role => value === `@${role}`)) {
      throw new Error("A child model override is outside the admitted operator model");
    }
  }
}
function pinnedSettings(base: Settings, record: Admission): Settings {
  const fixed: Record<string, unknown> = {
    "retry.modelFallback": false,
    "retry.fallbackChains": {},
    "task.maxConcurrency": MAX_CHILDREN,
    "task.maxRecursionDepth": MAX_DEPTH,
    "task.isolation.enabled": false,
    "task.agentModelOverrides": {},
    "task.agentAccountPools": {},
    "tools.speculativeExecution.enabled": false,
    "eval.tools.enabled": false,
    "plan.autosaveDir": resolve(record.proposed.agentDir!, "plans"),
    // Native URL publication can execute host uploaders before beforeSend.
    // This host admits reviewed inline images/contained video previews only.
    "images.urls.enabled": false,
  };
  const cache: Settings["valueCache"] = [];
  let revision = 0, lastBase = -1, lastSelector: string | undefined;
  let roles: Record<string, string> = {};
  const update = (): void => {
    const active = selector(currentModel(record));
    if (lastBase === base.revision && active === lastSelector) return;
    lastBase = base.revision; lastSelector = active; revision++;
    roles = {};
    if (active) {
      for (const role of [...CHAT_MODEL_ROLE_IDS, ...Object.keys(base.getModelRoles())]) {
        if (!KIND_ROLE_IDS.some(kind => kind === role)) roles[role] = active;
      }
    }
  };
  const bound = new Map<PropertyKey, unknown>();
  return new Proxy(base, {
    get(target, property) {
      if (property === "revision") { update(); return revision; }
      if (property === "valueCache") return cache;
      if (property === "rawValue") return (setting: Parameters<Settings["rawValue"]>[0]) => {
        update();
        if (setting.id === "modelRoles") return roles;
        return Object.hasOwn(fixed, setting.id) ? fixed[setting.id] : target.rawValue(setting);
      };
      if (property === "getModelRoles") return () => { update(); return { ...roles }; };
      if (property === "getModelRole") return (role: string) => {
        update();
        return KIND_ROLE_IDS.some(kind => kind === role) ? undefined : lastSelector;
      };
      if (property === "overlay") return (overrides?: Readonly<Record<string, unknown>>) =>
        pinnedSettings(target.overlay(overrides), record);
      if (property === "restoreOverlay") return (...args: Parameters<Settings["restoreOverlay"]>) =>
        pinnedSettings(target.restoreOverlay(...args), record);
      if (property === "cloneForCwd") return async (...args: Parameters<Settings["cloneForCwd"]>) =>
        pinnedSettings(await target.cloneForCwd(...args), record);
      if (property === "writeValue") return (...args: Parameters<Settings["writeValue"]>) => {
        const [setting, value] = args;
        if (Object.hasOwn(fixed, setting.id) &&
            JSON.stringify(value) !== JSON.stringify(fixed[setting.id])) {
          throw new Error(`Setting is bounded by the host grant: ${setting.id}`);
        }
        return target.writeValue(...args);
      };
      const value: unknown = Reflect.get(target, property, target);
      if (typeof value !== "function") return value;
      if (!bound.has(property)) bound.set(property, value.bind(target));
      return bound.get(property);
    },
  });
}
function nativeRegistry(record: Admission): ModelRegistry {
  if (record.context === "research") return record.baseRegistry;
  const identity = account(record);
  if (!identity || !identity.provider || !identity.identityKey) {
    throw new Error("No operator-admitted OAuth account is selected");
  }
  const key = `${identity.provider}\0${identity.identityKey}`;
  if (key !== record.accountScopeKey) {
    record.accountScope?.release();
    record.accountScope = new SessionAccountPoolScope(record.baseRegistry.authStorage,
      { [identity.provider]: [identity.identityKey] },
      record.session?.sessionId ?? record.proposed.providerSessionId ??
        record.proposed.sessionManager?.getSessionId() ?? record.id);
    record.accountRegistry = record.accountScope.registry(record.baseRegistry);
    record.accountScopeKey = key;
  }
  return record.accountRegistry!;
}
function registryView(record: Admission): ModelRegistry {
  const target = record.baseRegistry;
  const bound = new Map<PropertyKey, unknown>();
  const pool = (kind: unknown, available: boolean): Model<Api>[] => {
    if (record.parent || record.context === "research") {
      const selected = currentModel(record);
      return selected && (kind === undefined || kind === "all" || kind === "chat") ? [selected] : [];
    }
    return (available ? target.getAvailable(kind as never) : target.getAll(kind as never))
      .filter(model => modelAllowed(record, model));
  };
  const assertSlice = (provider: string, id?: string, baseUrl?: string): Model<Api> => {
    const model = currentModel(record);
    if (!model || provider !== model.provider || id !== undefined && id !== model.id ||
        baseUrl !== undefined && baseUrl !== model.baseUrl) {
      throw new Error("Credential request is outside the admitted model");
    }
    assertSelectedModel(record, model);
    return model;
  };
  const resolver = (value: string | ApiKeyResolverModel, optionsOrSession?: ApiKeyResolverOptions | string): ApiKeyResolver => {
    const options = typeof optionsOrSession === "string" ? { sessionId: optionsOrSession } : optionsOrSession ?? {};
    const model = assertSlice(typeof value === "string" ? value : value.provider,
      typeof value === "string" ? options.modelId : value.id,
      typeof value === "string" ? options.baseUrl : value.baseUrl);
    return async request => {
      assertSelectedModel(record, model);
      const before = account(record)?.identityKey;
      const resolveKey = nativeRegistry(record).resolver(model, options.sessionId);
      const result = await resolveKey(request);
      assertSelectedModel(record, model);
      if (before !== account(record)?.identityKey) throw new Error("Operator account changed during credential resolution");
      return result;
    };
  };
  return new Proxy(target, {
    get(object, property) {
      if (property === "getAll") return (kind?: unknown) => pool(kind, false);
      if (property === "getAvailable") return (kind?: unknown) => pool(kind, true);
      if (property === "getAvailableForProviders") return (providers: ReadonlySet<string>, kind?: unknown) =>
        pool(kind, true).filter(model => providers.has(model.provider));
      if (property === "getProviderModels") return (provider: string) =>
        pool("all", false).filter(model => model.provider === provider);
      if (property === "find") return (provider: string, id: string) =>
        pool("all", false).find(model => model.provider === provider && model.id === id);
      if (property === "hasConfiguredAuth") return (model: Model<Api>) =>
        modelAllowed(record, model) && target.hasConfiguredAuth(model);
      if (property === "refreshSelectedModelMetadata") return async (model: Model<Api>) => {
        if (!modelAllowed(record, model)) throw new Error("Model selection is outside the host grant");
        const result = await target.refreshSelectedModelMetadata(model);
        if (!modelAllowed(record, result)) throw new Error("Discovered model route is outside the host grant");
        return result;
      };
      if (property === "resolver") return resolver;
      if (property === "getApiKey") return async (model: Model<Api>, id?: string, options?: { signal?: AbortSignal }) => {
        assertLive(record);
        if (!modelAllowed(record, model)) throw new Error("Model is outside the host grant");
        return nativeRegistry(record).getApiKey(model, id, options);
      };
      if (property === "getApiKeyWithCredentialForProvider") return async (provider: string, id?: string, options?: AuthApiKeyOptions) => {
        assertSlice(provider, options?.modelId, options?.baseUrl);
        return nativeRegistry(record).getApiKeyWithCredentialForProvider(provider, id, options);
      };
      if (property === "getApiKeyForProvider") return async (provider: string, id?: string, options?: AuthApiKeyOptions) => {
        const model = currentModel(record);
        if (!model || provider !== model.provider) return undefined;
        return nativeRegistry(record).getApiKeyForProvider(provider, id, options);
      };
      if (property === "getApiKeyAndHeaders") return async (model: Model<Api>) => {
        assertSelectedModel(record, model);
        return nativeRegistry(record).getApiKeyAndHeaders(model);
      };
      const value: unknown = Reflect.get(object, property, object);
      if (typeof value !== "function") return value;
      if (!bound.has(property)) bound.set(property, value.bind(object));
      return bound.get(property);
    },
  });
}
function ensurePolicy(): void {
  uninstallPolicy ??= installSessionHostPolicy(admit);
}
function maybeUninstall(): void {
  if (owner || admissions.size || outstandingRoots) return;
  uninstallPolicy?.(); uninstallPolicy = undefined;
}

/** Issue exactly the final native options object; copied/unissued objects are not roots. */
export function issueRootSession<T extends CreateAgentSessionOptions>(options: T, context: SessionContext, modelOwnerLease?: RootModelSessionLease): T {
  if (context !== "workbench" && context !== "research") throw new Error("Unknown session context");
  if (issued.has(options)) throw new Error("Native root options were already issued");
  if (modelOwnerLease && (context !== "research" || modelOwnerLease.agentId !== (options.agentId ?? options.parentTaskPrefix ?? "Main"))) throw new Error("Research model owner differs from its private native root");
  if (context === "research" && (options.model?.provider === "openai-codex" || options.model?.provider === "anthropic") && !modelOwnerLease) throw new Error("Native research requires a private model owner lease");
  ensurePolicy();
  issued.set(options, { context, modelOwnerLease }); outstandingRoots++;
  return Object.freeze(options);
}

async function release(record: Admission): Promise<void> {
  if (record.cleanup) return record.cleanup;
  record.closing = true;
  record.controller.abort(new DOMException("Session admission closed", "AbortError"));
  record.cleanup = (async () => {
    const errors: unknown[] = [];
    for (const child of [...record.children]) {
      try {
        if (child.session) await child.session.dispose();
        else await child.cleaned.promise;
      } catch (error) { errors.push(error); }
    }
    for (const resource of [record.capabilities, record.parent ? record.workspace : undefined]) {
      try { await resource?.close(); } catch (error) { errors.push(error); }
    }
    try { record.modelLease?.close(); } catch (error) { errors.push(error); }
    try { record.accountScope?.release(); } catch (error) { errors.push(error); }
    if (!record.parent) {
      try { await record.proposed.hostCleanup?.(); } catch (error) { errors.push(error); }
    }
    record.parent?.children.delete(record);
    if (record.parent) record.owner!.children--;
    admissions.delete(record);
    record.session = undefined;
    record.cleaned.resolve();
    maybeUninstall();
    if (errors.length) throw new AggregateError(errors, "Session admission cleanup failed");
  })();
  return record.cleanup;
}

function parentFor(proposed: Readonly<CreateAgentSessionOptions>): Admission {
  const link = proposed.hostParent;
  const parent = link ? generations.get(link.generation) : undefined;
  if (!link || !parent || parent.ref !== link.ref ||
      parent.session?.sessionManager.getSessionId() !== link.sessionId) {
    throw new Error("Unknown or stale native parent generation");
  }
  assertLive(parent);
  if (parent.context !== "workbench" || !allowed(parent, "task")) throw new Error("Parent has no descendant grant");
  if (proposed.parentAgentId !== link.ref.id) throw new Error("Native parent identity mismatch");
  if (proposed.agentRegistry && proposed.agentRegistry !== parent.registry) throw new Error("Child registry differs from its parent");
  return parent;
}

async function admit(proposed: Readonly<CreateAgentSessionOptions>): Promise<CreateAgentSessionOptions> {
  const issuance = issued.get(proposed);
  const context = issuance?.context;
  if (context) { issued.delete(proposed); outstandingRoots--; }
  const parent = context ? undefined : parentFor(proposed);
  const activeOwner = parent?.owner ?? (context === "workbench" ? owner : undefined);
  if (context === "workbench" && (!activeOwner || activeOwner.closing)) throw new Error("Workbench admission is not installed");
  if (!context && !["child", "warm", "cold", "tan"].includes(proposed.hostCreationKind ?? "")) {
    throw new Error("Unknown native child creation path");
  }
  const agentDir = parent ? parent.proposed.agentDir : proposed.agentDir;
  if (!proposed.authStorage || !proposed.modelRegistry || !proposed.settings || !proposed.cwd || !agentDir) {
    throw new Error("Native sessions require explicit private authority and context");
  }
  const depth = parent ? parent.depth + 1 : 0;
  if (depth > MAX_DEPTH || proposed.taskDepth !== undefined &&
      (!Number.isSafeInteger(proposed.taskDepth) || proposed.taskDepth !== depth)) {
    throw new Error("Invalid or excessive native task depth");
  }
  if (parent && activeOwner!.children >= MAX_CHILDREN) throw new Error("Host child capacity exhausted");
  if (parent && resolve(proposed.cwd) !== resolve(activeOwner!.options.workspace)) throw new Error("Child workspace changed");
  const id = proposed.agentId ?? proposed.parentTaskPrefix ?? "Main";
  const registry = parent?.registry ?? (context === "workbench" ? AgentRegistry.global() : proposed.agentRegistry);
  if (!registry || context === "research" && registry === AgentRegistry.global()) throw new Error("Research requires a private registry");
  if (parent) {
    const expected = proposed.expectedAgentRef;
    const current = registry.get(id);
    if (proposed.hostCreationKind === "warm" || proposed.hostCreationKind === "cold") {
      if (!expected || current !== expected || current.parentId !== parent.id || current.session ||
          !current.sessionFile || proposed.sessionManager?.getSessionFile() !== current.sessionFile ||
          !within(parent.proposed.agentDir!, current.sessionFile) ||
          activeOwner!.options.allowRetainedChild?.(current.sessionFile) !== true) {
        throw new Error("Revival identity, journal or registry generation mismatch");
      }
    } else if (current || expected) throw new Error("Fresh child id is already registered");
  } else if (registry.get(id)) throw new Error("Root id is already registered");
  if (context === "research" && (
    proposed.restrictToolNames !== true || proposed.allowRestrictedCustomTools !== true ||
    proposed.enableMCP !== false || proposed.enableLsp !== false || proposed.hasUI ||
    proposed.spawns !== ""
  )) throw new Error("Research root is not a restricted nonspawning session");

  const inherited = parent ? grantNames(parent) : names(proposed.toolNames ?? []);
  const requested = parent && proposed.toolNames !== undefined ? names(proposed.toolNames) : inherited;
  const grant = new Set([...requested].filter(name => inherited.has(name)));
  if (context === "workbench" && grant.has("task") && activeOwner!.options.nativeToolNames.includes("yield")) grant.add("yield");
  const access: WorkspaceAccess = parent
    ? planning(parent) || parent.access === "read-only" || proposed.hostReadOnly ||
      [...grant].every(name => READ_TOOLS.has(name)) ? "read-only" : "read-write"
    : activeOwner?.options.workspaceAccess ?? "read-write";
  if (access === "read-only") for (const name of grant) if (!READ_TOOLS.has(name) && !approvedCatalog(activeOwner?.options.mcp).has(name)) grant.delete(name);
  if (depth >= MAX_DEPTH) grant.delete("task");

  const record: Admission = {
    context: context ?? "workbench", owner: activeOwner, parent,
    parentSessionId: proposed.hostParent?.sessionId, children: new Set(), token: {},
    id, depth, access, registry, baseRegistry: parent?.baseRegistry ?? proposed.modelRegistry,
    proposed: parent && proposed.agentDir !== agentDir ? { ...proposed, agentDir } : proposed,
    grant, controller: new AbortController(),
    model: parent ? currentModel(parent) : proposed.model,
    account: parent ? account(parent) : undefined,
    mcpPins: new Map(), closing: false, cleaned: Promise.withResolvers<void>(),
  };
  if (parent && (!record.model || !record.account)) throw new Error("Select an operator model and account before creating children");
  const thinkingLevel = parent ? parent.session!.thinkingLevel : proposed.thinkingLevel;
  admissions.add(record); generations.set(record.token, record);
  if (parent) { activeOwner!.children++; parent.children.add(record); }

  try {
    if (record.context === "workbench") {
      const ownership = {
        agentId: id,
        isCurrent: (generation: object) => !record.closing && !record.controller.signal.aborted && record.registry.get(id) === generation,
        canDispatch: (generation: object) => {
          try { assertLive(record); } catch { return false; }
          return record.registry.get(id) === generation && !!record.session && !record.session.isDisposed;
        },
      };
      if (parent) {
        if (!parent.ref) throw new Error("Child inference requires its admitted real parent ref");
        parent.modelLease!.bind({ agentId: parent.id, sessionId: parent.session!.sessionManager.getSessionId(), generation: parent.ref });
        record.modelLease = activeOwner!.options.attribution.issueChild(parent.ref, ownership);
      } else {
        const chatId = proposed.sessionManager?.getSessionId();
        if (!chatId) throw new Error("Workbench ownership requires a real native journal identity");
        record.rootModelLease = activeOwner!.options.attribution.issueRoot({
          ...ownership, chatId, model: record.model, accountId: account(record)?.accountId,
          currentChatId: () => record.session?.sessionManager.getSessionId() ?? proposed.sessionManager!.getSessionId(),
        });
        record.modelLease = record.rootModelLease;
      }
    } else if (issuance?.modelOwnerLease) {
      record.rootModelLease = issuance.modelOwnerLease;
      record.modelLease = record.rootModelLease;
    }
    const definitions: ToolDefinition[] = [];
    let explicitContext: Partial<ExplicitContext> = {};
    if (record.context === "workbench") {
      const configuration = activeOwner!.options;
      if (parent) {
        const signal = proposed.hostAbortSignal
          ? AbortSignal.any([proposed.hostAbortSignal, record.controller.signal])
          : record.controller.signal;
        signal.throwIfAborted();
        record.workspace = await createWorkspaceTools({
          ...configuration.workspaceOptions, workspace: configuration.workspace,
          workspaceAccess: access, signal,
          jobs: new WorkspaceJobBridge(configuration.scopeRootId, { maxJobs: 4, maxTimeoutSeconds: 120, maxReadySeconds: 30 }),
        });
        record.capabilities = await configuration.createChildCapabilities?.({
          workspace: configuration.workspace, workspaceAccess: access, signal,
          parent: parent.session!, agentId: id, depth,
          requestedToolNames: [...grant],
        });
        explicitContext = record.capabilities?.context ?? {};
      } else record.workspace = configuration.rootWorkspace;

      const workspaceTools = record.workspace.tools;
      for (const tool of workspaceTools) {
        validateWorkspaceTool(tool, configuration.workspace);
        if (allowed(record, tool.name)) definitions.push(guardTool(record, tool));
      }
      const extra = parent ? record.capabilities?.tools ?? [] : configuration.rootTools ?? [];
      for (const tool of extra) {
        if (FS_TOOLS.has(tool.name) || MCP_TOOL_PROVENANCE in tool) throw new Error("Contained adapters cannot replace workspace or MCP provenance");
        if (!grant.has(tool.name)) continue;
        definitions.push(guardTool(record, tool));
      }
      record.executionMcp = parent
        ? record.capabilities?.mcp ?? (access === "read-write" ? configuration.mcp : undefined)
        : configuration.mcp;
      if (parent && access === "read-only" && record.executionMcp === configuration.mcp) {
        throw new Error("A read-only child cannot borrow a writable MCP server");
      }
      const liveCatalog = approvedCatalog(configuration.mcp);
      for (const name of grant) {
        const entry = liveCatalog.get(name);
        if (entry) record.mcpPins.set(name, entry);
      }
      definitions.push(...mcpDefinitions(record));

      const available = new Set([...definitions.map(tool => tool.name), ...configuration.nativeToolNames]);
      for (const name of grant) {
        if (!available.has(name)) throw new Error(`No admitted implementation for child tool: ${name}`);
      }
      if (!parent) {
        const known = new Set<object>([
          ...configuration.rootWorkspace.tools, ...(configuration.rootTools ?? []),
          ...(configuration.mcp?.tools ?? []),
        ]);
        if ((proposed.customTools ?? []).some(tool => !known.has(tool))) {
          throw new Error("Root supplied an unprovenanced tool implementation");
        }
      }
    }

    const view = registryView(record);
    const settings = pinnedSettings(proposed.settings, record);
    const register: ExtensionFactory = api => {
      for (const tool of definitions) api.registerTool(tool);
      api.on('tool_call', event => {
        try {
          record.owner?.options.guardNativeCall?.(event.toolName, event.input);
          guardModeCall(record, event.toolName, event.input);
          if (!allowed(record, event.toolName)) return { block: true, reason: 'Tool is outside this native admission' };
        } catch (error) { return { block: true, reason: error instanceof Error ? error.message : String(error) }; }
      });
    };
    const originalGetApiKey = context === "research" ? proposed.getApiKey : undefined;
    const getApiKey: NonNullable<CreateAgentSessionOptions["getApiKey"]> = async model => {
      assertSelectedModel(record, model);
      const value = originalGetApiKey ? await originalGetApiKey(model) : view.resolver(model, record.session?.sessionId);
      assertSelectedModel(record, model);
      if (typeof value !== "function") return value;
      return async request => {
        assertSelectedModel(record, model);
        const result = await value(request);
        assertSelectedModel(record, model);
        return result;
      };
    };
    return {
      ...proposed,
      ...explicitContext,
      cwd: parent ? activeOwner!.options.workspace : proposed.cwd,
      agentRegistry: registry,
      expectedAgentRef: parent ? proposed.expectedAgentRef ?? null : null,
      taskDepth: depth,
      agentDir,
      authStorage: record.baseRegistry.authStorage,
      modelRegistry: view,
      getApiKey,
      oauthAccountPools: record.context === "research" ? proposed.oauthAccountPools : undefined,
      model: record.model,
      thinkingLevel,
      modelPattern: undefined,
      modelPatternAuthFallback: undefined,
      modelPatternFallbackRole: undefined,
      modelPatternDefaultFallbackChain: [],
      rebindModelAfterDiscovery: false,
      settings,
      prewalk: undefined,
      deferredPrewalk: undefined,
      suppressAutoPrewalk: true,
      allowSessionModelFallback: false,
      agentDefinitions: catalogue(record),
      inheritedSessionAgents: [],
      toolNames: [...(parent ? grant : names(proposed.toolNames ?? []))].filter(name => allowed(record, name)),
      isToolAllowed: name => allowed(record, name),
      customTools: record.context === "research" ? proposed.customTools : [],
      mcpTools: [],
      extensions: record.context === "research"
        ? proposed.extensions
        : [...(parent ? [] : proposed.extensions ?? []), register],
      preloadedExtensions: undefined,
      preloadedPreparedExtensions: [],
      deferredExtensionPaths: [],
      additionalExtensionPaths: [],
      disableExtensionDiscovery: true,
      preloadedExtensionPaths: [],
      preloadedCustomToolPaths: [],
      extensionRoots: () => ({ explicit: [], mode: "explicit-only", configured: [], configuredLevel: settings.extensionsSourceLevel() }),
      skills: explicitContext.skills ?? proposed.skills ?? [],
      rules: explicitContext.rules ?? proposed.rules ?? [],
      contextFiles: explicitContext.contextFiles ?? proposed.contextFiles ?? [],
      promptTemplates: explicitContext.promptTemplates ?? proposed.promptTemplates ?? [],
      slashCommands: explicitContext.slashCommands ?? proposed.slashCommands ?? [],
      enableMCP: record.context === "workbench" && !!record.executionMcp,
      mcpManager: record.executionMcp?.manager,
      enableLsp: false,
      enableIrc: record.context === "workbench" && proposed.enableIrc !== false,
      skipPythonPreflight: true,
      cacheWarming: false,
      bindProcessState: !parent && context === "workbench" ? proposed.bindProcessState : false,
      spawns: record.context === "workbench" && allowed(record, "task") ? "*" : "",
      hostAdmissionToken: record.token,
      bindInferenceOwner: record.modelLease?.bind ?? proposed.bindInferenceOwner,
      parentInferenceRef: parent?.ref ?? proposed.parentInferenceRef,
      attachHostTools: record.context === "workbench" ? async nativeSession => {
        assertLive(record);
        const grant = await activeOwner!.options.workspacePrivateGrant(nativeSession, () => assertLive(record));
        await record.workspace!.attachHostSession(nativeSession, grant);
        if (!parent) await proposed.attachHostTools?.(nativeSession);
        assertLive(record);
      } : proposed.attachHostTools,
      beforeTaskPreparation: request => checkPreparation(record, request),
      validateModelChange: (model, reason) => validateModelChange(record, model, reason),
      hostSessionReady: async (session, ref) => {
        assertLive(record);
        if (registry.get(id) !== ref || ref.session !== session ||
            ref.parentId !== (parent ? parent.id : undefined)) throw new Error("Native registration changed during startup");
        record.session = session; record.ref = ref;
        if (parent && session.thinkingLevel !== thinkingLevel) throw new Error("Native child effort differs from its admitted parent selection");
        if (parent) activeOwner!.options.recordChildSession?.(session);
        if (!record.model && session.model) validateModelChange(record, session.model, "initial");
        for (const name of session.getActiveToolNames()) {
          if (!allowed(record, name)) throw new Error(`Native startup exposed an unadmitted tool: ${name}`);
        }
        if (context) await proposed.hostSessionReady?.(session, ref);
      },
      hostCleanup: () => release(record),
    };
  } catch (error) {
    // The root workspace belongs to the UI owner, not this failed admission.
    if (!parent) record.workspace = undefined;
    try { await release(record); }
    catch (cleanupError) { throw new AggregateError([error, cleanupError], "Admission and cleanup failed"); }
    throw error;
  }
}

async function retireDescendants(root: Admission): Promise<void> {
  const children: Admission[] = [];
  const collect = (record: Admission): void => { for (const child of record.children) { children.push(child); collect(child); } };
  collect(root);
  for (const child of children) { child.controller.abort(); child.modelLease?.close(); }
  const refs = root.registry.list(), visible = new Set([root.id]);
  for (let changed = true; changed;) {
    changed = false;
    for (const ref of refs) if (ref.parentId && visible.has(ref.parentId) && !visible.has(ref.id)) { visible.add(ref.id); changed = true; }
  }
  const operations: Promise<unknown>[] = children.map(child => child.session ? child.session.dispose() : child.cleaned.promise);
  for (const ref of refs) if (ref.id !== root.id && visible.has(ref.id)) {
    const live = ref.session;
    operations.push(AgentLifecycleManager.global().release(ref.id, ref, { tombstone: true }));
    if (live) operations.push(live.dispose());
  }
  const results = await Promise.allSettled(operations);
  const failures = results.flatMap(result => result.status === 'rejected' ? [result.reason] : []);
  if (failures.length) throw new AggregateError(failures, 'Native descendant retirement failed');
}

export function installWorkbenchAdmission(options: WorkbenchAdmissionOptions): WorkbenchAdmission {
  if (owner) throw new Error("Workbench admission is already installed");
  for (const name of options.nativeToolNames) {
    if (!NATIVE_STATE.has(name)) throw new Error(`Native host capability is not admitted: ${name}`);
  }
  const current: Owner = { options, children: 0, closing: false };
  owner = current; ensurePolicy();
  return {
    async invalidateContext(session) {
      const record = [...admissions].find(value => value.owner === current && !value.parent && value.session === session);
      if (!record) throw new Error('Unknown native workbench root');
      assertLive(record);
      record.rootModelLease!.invalidate();
      record.transitioning = true;
      try {
        await retireDescendants(record);
        record.accountScope?.release(); record.accountScope = undefined;
        record.accountRegistry = undefined; record.accountScopeKey = undefined;
      } finally { record.transitioning = false; }
    },
    refreshAccount() {
      for (const record of admissions) if (record.owner === current && !record.parent && !record.closing) {
        record.rootModelLease?.authorizeAccount(account(record)?.accountId);
      }
    },
    close() {
      return current.closePromise ??= (async () => {
        current.closing = true;
        const owned = [...admissions].filter(record => record.owner === current);
        for (const record of owned) record.controller.abort();
        const roots = owned.filter(record => !record.parent);
        const results = await Promise.allSettled(roots.flatMap(record => [
          retireDescendants(record), record.session ? record.session.dispose() : record.cleaned.promise,
        ]));
        if (owner === current) owner = undefined;
        maybeUninstall();
        const failures = results.flatMap(result => result.status === "rejected" ? [result.reason] : []);
        if (failures.length) throw new AggregateError(failures, "Workbench admission close failed");
      })();
    },
  };
}

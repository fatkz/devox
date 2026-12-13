import { AgentRegistry, createAgentSession, type CreateAgentSessionOptions, type CreateAgentSessionResult } from "@oh-my-pi/pi-coding-agent";
import { join, relative, isAbsolute } from "node:path";
import { inside, STATE } from "./paths";
import { workspacePath } from "./chat-config";
import { issueRootSession } from "./session-admission";
import type { RootModelSessionLease } from "./model-attribution";

export interface HarnessSessionOptions extends CreateAgentSessionOptions {
  context: "workbench" | "research";
  authOwnership: "borrowed" | "owned";
  modelOwnerLease?: RootModelSessionLease;
  cwd: string;
  agentDir: string;
  settings: NonNullable<CreateAgentSessionOptions["settings"]>;
  authStorage: NonNullable<CreateAgentSessionOptions["authStorage"]>;
  modelRegistry: NonNullable<CreateAgentSessionOptions["modelRegistry"]>;
  skills: NonNullable<CreateAgentSessionOptions["skills"]>;
  rules: NonNullable<CreateAgentSessionOptions["rules"]>;
  contextFiles: NonNullable<CreateAgentSessionOptions["contextFiles"]>;
  promptTemplates: NonNullable<CreateAgentSessionOptions["promptTemplates"]>;
  slashCommands: NonNullable<CreateAgentSessionOptions["slashCommands"]>;
}
export interface HarnessSession extends CreateAgentSessionResult { close(): Promise<void> }

/** One shared native lifecycle; callers explicitly retain or transfer auth ownership. */
export async function createHarnessSession(options: HarnessSessionOptions): Promise<HarnessSession> {
  const { context, authOwnership, modelOwnerLease, ...native } = options;
  if (authOwnership !== "borrowed" && authOwnership !== "owned") throw new Error("Explicit native auth ownership is required");
  const agentDir = inside(options.agentDir);
  const privateRoot = context === "research" ? inside("harness/runs") : join(STATE, "interactive/profiles");
  const rel = relative(privateRoot, agentDir);
  if (!rel || rel === ".." || rel.startsWith("../") || isAbsolute(rel)) throw new Error("Native credentials and history require an app-private profile");
  const cwd = context === "workbench" ? workspacePath(options.cwd) : inside(options.cwd);
  if (context === "research" && (!options.restrictToolNames || !options.allowRestrictedCustomTools || options.enableMCP !== false || options.enableLsp !== false || options.hasUI || options.spawns !== "")) throw new Error("Research sessions require the restricted host-owned capability registry");
  if (context === "workbench" && options.agentRegistry && options.agentRegistry !== AgentRegistry.global()) throw new Error("Workbench sessions require the native global registry");
  if (context === "research" && options.agentRegistry === AgentRegistry.global()) throw new Error("Research cannot own the global workbench registry");

  let authClose: Promise<void> | undefined;
  const closeOwnedAuth = async (): Promise<void> => {
    if (authOwnership === "owned") await (authClose ??= options.authStorage.dispose());
  };
  const previousCleanup = options.hostCleanup;
  const finalOptions: CreateAgentSessionOptions = {
    ...native, cwd, agentDir,
    agentRegistry: context === "workbench" ? AgentRegistry.global() : options.agentRegistry ?? new AgentRegistry(),
    disableExtensionDiscovery: true, preloadedExtensionPaths: [], preloadedCustomToolPaths: [],
    cacheWarming: false, allowSessionModelFallback: false,
    bindProcessState: context === "research" ? false : options.bindProcessState,
    spawns: context === "research" ? "" : options.spawns,
    hostCleanup: async () => {
      const errors: unknown[] = [];
      try { await previousCleanup?.(); } catch (error) { errors.push(error); }
      try { await closeOwnedAuth(); } catch (error) { errors.push(error); }
      if (errors.length) throw new AggregateError(errors, "Native host cleanup failed");
    },
  };
  try {
    const result = await createAgentSession(issueRootSession(finalOptions, context, modelOwnerLease));
    let closing: Promise<void> | undefined;
    return { ...result, close() {
      return closing ??= (async () => {
        const errors: unknown[] = [];
        try { await result.session.dispose(); } catch (error) { errors.push(error); }
        try { await closeOwnedAuth(); } catch (error) { errors.push(error); }
        if (errors.length) throw new AggregateError(errors, "Native session close failed");
      })();
    } };
  } catch (error) {
    try { await closeOwnedAuth(); }
    catch (cleanupError) { throw new AggregateError([error, cleanupError], "Native startup and owned-auth cleanup failed"); }
    throw error;
  }
}

import { createHash, randomUUID } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative, isAbsolute, sep } from 'node:path';
import { AgentRegistry, Settings, type AgentSession, type ToolDefinition } from '@oh-my-pi/pi-coding-agent';
import { AgentStorage } from '@oh-my-pi/pi-coding-agent/session/agent-storage';
import type { ToolSession } from '@oh-my-pi/pi-coding-agent/tools';
import { getMemoryRoot } from '@oh-my-pi/pi-coding-agent/memories';
import { LSP_READONLY_ACTIONS } from '@oh-my-pi/pi-coding-agent/lsp/servers';
import { resolveCredentialIdentityKey, type Api, type Model } from '@oh-my-pi/pi-ai';
import { resolveCodexResponsesUrl } from '@oh-my-pi/pi-ai/providers/openai-codex-responses';
import { setAgentDir } from '@oh-my-pi/pi-utils';
import type { ChatConfig } from './chat-config';
import type { ChatAccount } from './chat-store';
import { CodexGateway } from './codex-gateway';
import { RemoteWorkspaceConnection } from './remote-workspace';
import { RemoteModelLedger } from './remote-ledger';
import { integrationRuntimeMetadata } from './linux-integration-runtime';
import { parseIntegrationRuntimeMetadata, type IntegrationRuntimeMetadata } from './integration-runtime';
import { openPrivateProviderAuth, type PrivateProviderAuth } from './private-auth';
import { WorkbenchContext, type WorkbenchNativeContext, type WorkbenchSkillSelection } from './workbench-context';
import { WorkbenchActorSecrets, readPrivateOperatorJSON } from './workbench-actor-secrets';
import { JournalWorkspace } from './workbench-workspace';
import { createWorkspaceTools, createWorkspaceUserExecutionHost, type WorkspaceTools } from './workspace-tools';
import type { WorkspacePrivateGrant } from './workspace-scope';
import { createContainedMCP, type ContainedMCP } from './mcp-integration';
import { createLspIntegration, type LspAction, type LspIntegration } from './lsp-integration';
import { installWorkbenchAdmission, type WorkbenchAdmission, type ChildCapabilityRequest } from './session-admission';
import { createConversationalResearch, type ConversationalResearchProgram, type ResearchHandle, type ExperimentHandle } from './conversational-research';
import type { NativeResearchAccount } from './research-inputs';
import { canonical } from './skill-review';
import { directory, inside, ROOT, sha256 } from './paths';
import { spawnIsolatedWorker } from './worker-isolation';
import { OperatorChannel, RootHistory } from './interactive-controls';

export type WorkbenchAction = { kind: 'login' | 'logout' | 'refresh' | 'account' | 'reload' | 'clear-memory' | 'quit' };
const nativeState = ['ask', 'todo', 'goal', 'task', 'wait', 'yield', 'context_notes', 'new_context', 'recall', 'reflect', 'retain', 'memory_edit', 'checkpoint', 'rewind'];
const lspActions: LspAction[] = ['diagnostics', 'definition', 'references', 'hover', 'symbols', 'rename', 'rename_file', 'code_actions', 'type_definition', 'implementation', 'status', 'reload', 'capabilities', 'request'];
const approvalMode = (['always-ask', 'always-ask-cached', 'write', 'yolo'] as const).find(mode => mode === process.env.DEVOX_APPROVAL) ?? 'always-ask-cached';
const privateSettings = {
  enabledProviders: ['openai-codex'], 'providers.openaiWebsockets': 'off', 'providers.cacheWarming': 'off',
  'tools.approvalMode': approvalMode, 'tools.speculativeExecution.enabled': false,
  includeWorkspaceTree: false, 'task.maxConcurrency': 4, 'task.maxRecursionDepth': 2,
  'skills.enableCodexUser': false, 'skills.enableClaudeUser': false, 'skills.enableClaudeProject': false,
  'skills.enablePiUser': false, 'skills.enablePiProject': false, 'skills.enableAgentsUser': false, 'skills.enableAgentsProject': false,
  'statusLine.showHookStatus': true,
  'images.urls.enabled': false,
};
export async function closeIndependently(label: string, operations: readonly (() => unknown | Promise<unknown>)[]): Promise<void> {
  const results = await Promise.allSettled(operations.map(async operation => { await operation(); }));
  const failures = results.flatMap(result => result.status === 'rejected' ? [result.reason] : []);
  if (failures.length) throw new AggregateError(failures, label);
}

export interface WorkbenchBackend {
  readonly gateway: CodexGateway;
  readonly connection?: RemoteWorkspaceConnection;
  readonly metadata: IntegrationRuntimeMetadata;
  usage(): Promise<Record<string, unknown>>;
  refreshMetadata(): Promise<void>;
  subscribe(listener: () => void): () => void;
  close(): Promise<void>;
}
/** Application lifetime, not UI/history/memory-epoch lifetime. */
export async function openWorkbenchBackend(config: ChatConfig, account: ChatAccount): Promise<WorkbenchBackend> {
  let connection: RemoteWorkspaceConnection | undefined, ledger: RemoteModelLedger | undefined;
  let disposeGateway: (() => void) | undefined, baseSettings: Settings | undefined, closing: Promise<void> | undefined;
  const listeners = new Set<() => void>();
  let metadata: IntegrationRuntimeMetadata;
  const refreshMetadata = async (): Promise<void> => {
    if (connection) metadata = await connection.integrationMetadata(config.workspace);
    else {
      const scope = { projectRoot: ROOT, workspace: config.workspace, guestWorkspace: config.workspace };
      if (process.platform === 'linux') {
        metadata = parseIntegrationRuntimeMetadata(integrationRuntimeMetadata({ schemaVersion: 1, op: 'metadata', ...scope }), scope);
      } else if (config.worker.kind === 'local') {
        // macOS local worker: seatbelt-isolated workspace tools only; contained LSP/MCP are not provisioned on this platform yet.
        // platform is typed "linux" for the shared metadata shape; empty server lists keep the Linux integration paths inert here.
        metadata = { schemaVersion: 1, platform: 'linux', ...scope,
          node: { executable: process.execPath, sha256: createHash('sha256').update(readFileSync(process.execPath)).digest('hex') },
          lspServers: [], mcpServers: [] };
      } else {
        throw new Error('The workbench requires the explicitly registered Linux backend');
      }
    }
  };
  const close = (): Promise<void> => closing ??= (async () => {
    const failures: unknown[] = [];
    for (const operation of [
      () => { baseSettings?.cancelPendingSaves(); },
      () => AgentStorage.close(),
      () => { disposeGateway?.(); },
      () => { ledger?.close(); },
      () => connection?.close(),
    ]) { try { await operation(); } catch (error) { failures.push(error); } }
    listeners.clear();
    if (failures.length) throw new AggregateError(failures, 'Workbench backend cleanup failed');
  })();
  try {
    setAgentDir(account.agentDir);
    baseSettings = await Settings.init({ cwd: account.agentDir, agentDir: account.agentDir,       overrides: { ...privateSettings, enabledProviders: [config.provider], 'memory.backend': 'off' } });
    if (config.worker.kind === 'ssh-linux') {
      connection = new RemoteWorkspaceConnection(config.worker);
      ledger = new RemoteModelLedger(connection);
      await ledger.usage();
    }
    await refreshMetadata();
    const gateway = new CodexGateway({ config, ledger: ledger ?? account.ledger, event(kind, data) {
      account.event(kind, data);
      for (const listener of listeners) listener();
    } });
    disposeGateway = gateway.install();
    return { gateway, connection, get metadata() { return metadata; }, refreshMetadata,
      usage: () => ledger ? ledger.usage() : Promise.resolve(account.usage()),
      subscribe(listener) { listeners.add(listener); return () => { listeners.delete(listener); }; }, close };
  } catch (error) {
    try { await close(); } catch (cleanup) { throw new AggregateError([error, cleanup], 'Workbench backend startup and cleanup failed'); }
    throw error;
  }
}

class LiveLsp {
  tools: ToolDefinition[] = [];
  private integration?: LspIntegration;
  private tail: Promise<unknown> = Promise.resolve();
  private closed = false;
  private constructor(private readonly create: () => Promise<LspIntegration>, readonly configured: boolean, readonly registration: string) {}
  static async open(create: () => Promise<LspIntegration>, configured: boolean, registration: string): Promise<LiveLsp> {
    const result = new LiveLsp(create, configured, registration);
    if (configured) {
      const first = await result.get();
      result.tools = first.tools.map(tool => ({ ...tool, execute: async (...args) => {
        const current = (await result.get()).tools.find(value => value.name === tool.name);
        if (!current) throw new Error('LSP tool registration changed');
        return current.execute(...args);
      } }));
    }
    return result;
  }
  private serial<T>(operation: () => Promise<T>): Promise<T> {
    const result = this.tail.then(operation, operation);
    this.tail = result.then(() => undefined, () => undefined); return result;
  }
  private get(): Promise<LspIntegration> {
    return this.serial(async () => {
      if (this.closed) throw new Error('LSP capability is retired');
      if (!this.configured) throw new Error(`No admitted LSP server is registered. Provision ${this.registration}, then use /reload-plugins.`);
      return this.integration ??= await this.create();
    });
  }
  status() { return { configured: this.configured, registration: this.registration, servers: this.integration?.status() ?? [] }; }
  async setup(): Promise<void> { await this.get(); }
  retire(): Promise<void> { return this.serial(async () => { const previous = this.integration; this.integration = undefined; await previous?.close(); }); }
  async reload(): Promise<void> { await this.retire(); await this.get(); }
  close(): Promise<void> { this.closed = true; return this.retire(); }
}

function programsFrom(path: string): ConversationalResearchProgram[] {
  const input = readPrivateOperatorJSON(path);
  if (input === undefined) return [];
  if (!input || typeof input !== 'object' || Array.isArray(input) || !('schemaVersion' in input) || input.schemaVersion !== 1 || !('programs' in input) || !Array.isArray(input.programs) || input.programs.length > 32 || Object.keys(input).some(key => !['schemaVersion', 'programs'].includes(key))) {
    throw new Error('Invalid private research-program document');
  }
  // createConversationalResearch validates complete programs and parsed RunConfig values.
  return input.programs as ConversationalResearchProgram[];
}
interface AccountPin extends NativeResearchAccount { credentialId: number }
function accountRows(auth: PrivateProviderAuth, provider: string): Array<AccountPin & { label: string }> {
  return auth.storage.credentials.list(provider).flatMap(row => {
    if (row.disabledCause || row.credential.type !== 'oauth' || !row.credential.accountId || !/^[A-Za-z0-9_-]{1,256}$/.test(row.credential.accountId)) return [];
    const identityKey = resolveCredentialIdentityKey(provider, row.credential);
    if (!identityKey) return [];
    return [{ credentialId: row.id, identityKey, accountId: row.credential.accountId,
      label: `row ${row.id}: ${row.credential.email ?? row.credential.accountId}` }];
  });
}
function initialAccount(account: ChatAccount, auth: PrivateProviderAuth, provider: string): AccountPin | undefined {
  const rows = accountRows(auth, provider), encoded = account.get('workbench:oauth-selection');
  if (encoded) {
    const pin = JSON.parse(encoded) as AccountPin;
    return rows.find(row => row.credentialId === pin.credentialId && row.identityKey === pin.identityKey && row.accountId === pin.accountId);
  }
  if (rows.length !== 1) return undefined;
  const { label: _label, ...pin } = rows[0]!;
  account.set('workbench:oauth-selection', JSON.stringify(pin)); return pin;
}

export interface WorkbenchRuntime {
  config: ChatConfig; account: ChatAccount; backend: WorkbenchBackend; operator: OperatorChannel;
  context: WorkbenchContext; nativeContext: WorkbenchNativeContext; settings: Settings; auth: PrivateProviderAuth;
  model?: Model<Api>; history: RootHistory; workspace: JournalWorkspace; lsp: LiveLsp; mcp: ContainedMCP;
  research: ReturnType<typeof createConversationalResearch>; programs: readonly ConversationalResearchProgram[];
  programFile: string; actorSecrets: WorkbenchActorSecrets; nativeToolNames: readonly string[]; tools: ToolDefinition[];
  execution: ReturnType<typeof createWorkspaceUserExecutionHost>;
  bindRoot(session: AgentSession): void; currentChatId(): string; selectedAccount(): NativeResearchAccount | undefined;
  beforeHistory(): Promise<void>; afterHistory(): Promise<void>; revoke(): void;
  selectSkills(names: 'all' | readonly string[], expectedRevision: string, chatId: string): Promise<WorkbenchSkillSelection>;
  performAuth(action: WorkbenchAction['kind']): Promise<void>;
  trackResearch(handle: ResearchHandle): Promise<string>; cancelResearch(runId: string): Promise<void>;
  trackExperiment(handle: ExperimentHandle): Promise<string>;
  status(): Promise<Record<string, unknown>>; quiesce(): Promise<void>; close(): Promise<void>;
  request(action: WorkbenchAction): void;
}
export async function createWorkbenchRuntime(input: {
  config: ChatConfig; account: ChatAccount; backend: WorkbenchBackend; operator: OperatorChannel;
  modelHint?: { provider: string; id: string }; request(action: WorkbenchAction): void;
}): Promise<WorkbenchRuntime> {
  const { config, account, backend, operator } = input;
  const scopeRootId = randomUUID();
  let source: WorkspaceTools | undefined, context: WorkbenchContext | undefined, settings: Settings | undefined;
  let auth: PrivateProviderAuth | undefined, workspace: JournalWorkspace | undefined, lsp: LiveLsp | undefined;
  let mcp: ContainedMCP | undefined, admission: WorkbenchAdmission | undefined;
  let research: ReturnType<typeof createConversationalResearch> | undefined, history: RootHistory | undefined;
  let root: AgentSession | undefined, accepting = true, revoked = false, closing: Promise<void> | undefined, quiescing: Promise<void> | undefined;
  let skillsChanging = false, skillContextReady = true;
  let unsubscribeAuth: (() => void) | undefined;
  const running = new Map<string, ResearchHandle>();
  const programFile = inside(join(account.dir, 'research-programs.json'));
  const actorSecrets = new WorkbenchActorSecrets(inside(join(account.dir, 'research-secrets.json')));
  let selected: AccountPin | undefined;
  const currentChatId = (): string => {
    if (!root || root.isDisposed) throw new Error('The native root session is not live');
    return root.sessionManager.getSessionId();
  };
  const selectedAccount = (): NativeResearchAccount | undefined => {
    if (!accepting || !auth || !selected) return undefined;
    const actual = accountRows(auth, config.provider).find(row => row.credentialId === selected!.credentialId && row.identityKey === selected!.identityKey && row.accountId === selected!.accountId);
    return actual ? { identityKey: actual.identityKey, accountId: actual.accountId } : undefined;
  };
  const revision = (chatId: string): string => account.get(`workbench:context-revision:${chatId}`) ?? '0';
  const invalidatePrivateContext = (): void => {
    if (!root) return;
    const chatId = root.sessionManager.getSessionId();
    account.set(`workbench:context-revision:${chatId}`, String(Number(revision(chatId)) + 1));
    account.revokeResearchApprovals(chatId);
    context?.invalidateUploads();
  };
  const revoke = (): void => {
    if (revoked) return;
    revoked = true; accepting = false;
    invalidatePrivateContext();
    admission?.refreshAccount();
    operator.sessionChanged();
  };
  const quiesce = (): Promise<void> => {
    if (!quiescing) {
      revoke();
      quiescing = closeIndependently('Workbench producer retirement failed', [
        () => admission?.close(), () => research?.close(), () => workspace?.close(), () => lsp?.close(), () => mcp?.close(),
      ]);
    }
    return quiescing;
  };
  const close = (): Promise<void> => closing ??= (async () => {
    const failures: unknown[] = [];
    for (const operation of [
      quiesce,
      () => { unsubscribeAuth?.(); },
      () => context?.close(),
      () => source?.close(),
      () => auth?.close(),
      () => actorSecrets.close(),
      () => { settings?.cancelPendingSaves(); },
    ]) { try { await operation(); } catch (error) { failures.push(error); } }
    if (failures.length) throw new AggregateError(failures, 'Workbench runtime cleanup failed');
  })();
  try {
    setAgentDir(account.agentDir);
    source = await createWorkspaceTools({ workspace: config.workspace, workspaceAccess: 'read-only', spawnWorker: backend.connection ? backend.connection.spawnWorkspace : spawnIsolatedWorker });
    const approved = directory(join(account.agentDir, 'approved-skills'));
    const skillRoots = readdirSync(approved, { withFileTypes: true }).map(entry => {
      if (!entry.isDirectory() || entry.isSymbolicLink() || !/^[a-z][a-z0-9-]{0,47}$/.test(entry.name)) throw new Error('Approved skill roots must be explicit named real directories');
      return { id: entry.name, path: inside(join(approved, entry.name)) };
    });
    context = new WorkbenchContext({ mode: 'workbench', profileDir: account.agentDir,
      workspaces: [{ id: 'main', logicalRoot: config.workspace, remote: !!backend.connection,
        identity: sha256(canonical({ worker: config.worker, workspace: config.workspace, guestWorkspace: backend.metadata.guestWorkspace })), access: source }],
      skillRoots, selection: 'all', grants: { memory: true, learn: true, manageSkills: true, harvestWorkbenchRollouts: true },
      approveUpload: review => operator.upload(review, directory(join(context!.agentDir, 'upload-previews'))),
      knownSecrets: () => [...actorSecrets.knownSecrets(), ...(auth?.storage.credentials.list(config.provider).flatMap(row => row.credential.type === 'oauth' ? [row.credential.access, row.credential.refresh] : []) ?? [])],
    });
    settings = await Settings.loadIsolated({ cwd: context.agentDir, agentDir: context.agentDir, overrides: { ...privateSettings, enabledProviders: [config.provider], ...context.settingsOverrides } });
    auth = await openPrivateProviderAuth(config, { settings });
    selected = initialAccount(account, auth, config.provider);
    setAgentDir(context.agentDir);
    const nativeContext = await context.nativeContext();
    history = new RootHistory(config, account, context);
    const makeGrant = async (native: ToolSession, assertCurrent: () => void): Promise<WorkspacePrivateGrant> => {
      context!.assertCurrent(); assertCurrent();
      const artifactManager = native.getArtifactManager?.();
      if (!artifactManager) throw new Error('Native artifact manager is not available for workspace attachment');
      const artifact = directory(artifactManager.dir);
      const memory = directory(getMemoryRoot(context!.agentDir, config.workspace));
      const assert = (): void => { context!.assertCurrent(); assertCurrent(); };
      const read = source!.tools.find(tool => tool.name === 'read');
      if (!read) throw new Error('Read-only source adapter has no real native read implementation');
      return {
        privateRoot: context!.agentDir, artifactDirectories: [artifact], localArtifactsDirectory: artifact, memoryRoot: memory, assertCurrent: assert,
        resolveSource: async (uri, signal) => {
          assert(); signal?.throwIfAborted();
          const result = await context!.readNativeSource(uri);
          assert(); signal?.throwIfAborted();
          if (result.content.some(part => part.type !== 'text')) throw new Error('Instruction source returned non-text content');
          const content = result.content.map(part => part.type === 'text' ? part.text : '').join('\n');
          return { url: uri, content, contentType: 'text/plain', immutable: true,
            notes: [JSON.stringify({ sourceDataOnly: true, provenance: result.details })] };
        },
        readWorkspaceSource: async (id, params, signal, update, callContext) => {
          assert(); signal?.throwIfAborted();
          const path = params.path;
          if (typeof path !== 'string' || !path.startsWith('workspace://main/')) throw new Error('Workspace source is outside the declared read-only namespace');
          const result = await read.execute(id, { ...params, path: path.slice('workspace://main/'.length) }, signal, update, callContext);
          assert(); signal?.throwIfAborted(); return result;
        },
      };
    };
    workspace = await JournalWorkspace.open({ workspace: config.workspace, spawnWorker: backend.connection ? backend.connection.spawnWorkspace : spawnIsolatedWorker }, scopeRootId, makeGrant);
    const registration = backend.connection ? `${config.worker.kind === 'ssh-linux' ? config.worker.projectRoot : ROOT}/.state/harness/integrations/linux.json` : join(ROOT, '.state/harness/integrations/linux.json');
    const createLsp = (access: 'read-only' | 'read-write', signal?: AbortSignal) => createLspIntegration({
      workspace: config.workspace, guestWorkspace: backend.metadata.guestWorkspace, workspaceAccess: access,
      actions: access === 'read-only' ? lspActions.filter(action => LSP_READONLY_ACTIONS.has(action)) : lspActions,
      servers: backend.metadata.lspServers, ...(backend.connection ? { spawnWorker: backend.connection.spawnLsp } : {}), signal,
      approveMutation: request => operator.confirm('Approve this contained LSP mutation?', { toolCallId: request.toolCallId, params: request.params, workspace: config.workspace }, request.signal),
    });
    lsp = await LiveLsp.open(() => createLsp('read-write'), backend.metadata.lspServers.length > 0, registration);
    const createMcp = (access: 'read-only' | 'read-write', signal?: AbortSignal) => createContainedMCP({
      workspace: config.workspace, workspaceAccess: access, servers: backend.metadata.mcpServers.map(value => value.server),
      approvedExecutableRoots: backend.connection ? [] : [...new Set(backend.metadata.mcpServers.map(value => dirname(value.server.command)))],
      approvedRuntimePaths: backend.connection ? [] : [...new Set(backend.metadata.mcpServers.flatMap(value => value.server.runtimePaths ?? []))],
      ...(backend.connection ? { remoteAuthority: backend.connection.remoteAuthority } : { spawnWorker: spawnIsolatedWorker }), signal,
      approveCall: request => operator.confirm('Approve this untrusted MCP call?', {
        server: request.serverName, tool: request.toolName, publicName: request.publicName,
        descriptorDigest: request.descriptorDigest, commandDigest: request.commandDigest,
        arguments: request.arguments, workspace: config.workspace, authority: 'Contained workspace only; no target or provider authority',
      }, request.signal),
    });
    mcp = await createMcp('read-write');
    await mcp.manager.waitForStartup(30_000);
    const programs = programsFrom(programFile);
    research = createConversationalResearch({ account, gateway: backend.gateway, programs,
      browser: { workspace: config.workspace, ...(backend.connection ? { spawnWorker: backend.connection.spawnBrowser } : {}) },
      currentModel: chatId => accepting && !skillsChanging && skillContextReady && root && !root.isDisposed && root.sessionManager.getSessionId() === chatId && root.model ? { provider: root.model.provider, id: root.model.id } : undefined,
      currentAccount: chatId => account.sessions().some(row => row.id === chatId) ? selectedAccount() : undefined,
      withActorSecrets: (config, operation) => actorSecrets.withSecrets(config, operation),
      review: async review => {
        actorSecrets.assertConfigured(account.config.provider === 'openai-codex'
          ? account.researchApproval.bind(account) && researchConfigForReview(review.proposalId)
          : researchConfigForReview(review.proposalId));
        const approved = await operator.confirm('Approve this exact immutable research scope?', review);
        return approved ? { approved: true, digest: review.digest } : { approved: false };
      },
      reviewExperiment: async (review, frozen) => {
        actorSecrets.assertConfigured(frozen);
        const currentSharedUsage = await backend.usage();
        const approved = await operator.confirm('Approve every trial of this immutable comparison?', { ...review, currentSharedUsage });
        return approved ? { approved: true, digest: review.digest } : { approved: false };
      },
    });
    function researchConfigForReview(proposalId: string) {
      const encoded = account.get(`research_proposal:${proposalId}`);
      if (!encoded) {
        // Resume reviews use approval IDs, whose configuration is already sealed.
        return account.researchApproval(proposalId).config;
      }
      const proposal = JSON.parse(encoded) as { programId: string };
      const program = programs.find(value => value.id === proposal.programId);
      if (!program) throw new Error('Research program is no longer configured');
      return program.config;
    }
    const proposalTool = research.proposalTool();
    if (!programs.length) proposalTool.description += `\nNo operator program is configured. Use /scope setup; provision ${programFile} and /reload-plugins. No target or fallback program is supplied.`;
    const nativeToolNames = [...new Set([...nativeState, ...context.nativeToolNames])];
    const tools = [...workspace.tools, ...lsp.tools, proposalTool];
    const childFileKey = (file: string): string => `workbench:child:${sha256(file)}`;
    const createChildCapabilities = async (request: ChildCapabilityRequest) => {
      let childLsp: LspIntegration | undefined, childMcp: ContainedMCP | undefined, closed: Promise<void> | undefined;
      const close = (): Promise<void> => closed ??= closeIndependently('Child integration cleanup failed', [() => childMcp?.close(), () => childLsp?.close()]);
      try {
        request.signal.throwIfAborted();
        if (request.requestedToolNames.includes('lsp')) childLsp = await createLsp(request.workspaceAccess, request.signal);
        const requestedMcp = mcp!.catalog().filter(entry => entry.admitted && request.requestedToolNames.includes(entry.publicName));
        if (requestedMcp.length) {
          childMcp = await createMcp(request.workspaceAccess, request.signal);
          await childMcp.manager.waitForStartup(30_000);
          for (const pin of requestedMcp) {
            const current = childMcp.catalog().find(entry => entry.serverName === pin.serverName && entry.toolName === pin.toolName);
            if (!current || current.digest !== pin.digest || current.commandDigest !== pin.commandDigest || current.rejection) throw new Error('Child MCP descriptor differs from the operator-admitted root descriptor');
            await childMcp.admitTool(pin.serverName, pin.toolName, pin.digest);
          }
        }
        const extra = [...(childLsp?.tools ?? [])];
        if (request.requestedToolNames.includes(proposalTool.name)) {
          const childProposalTool: typeof proposalTool = { ...proposalTool, execute: async (_id, params, signal) => {
            request.signal.throwIfAborted(); signal?.throwIfAborted();
            if (typeof params.proposal !== 'string' || Buffer.byteLength(params.proposal) > 16384) throw new Error('Bounded proposal JSON required');
            const value = research!.model.propose(currentChatId(), JSON.parse(params.proposal));
            return { content: [{ type: 'text', text: JSON.stringify(value) }] };
          } };
          extra.push(childProposalTool);
        }
        request.signal.throwIfAborted();
        return { tools: extra, mcp: childMcp, context: nativeContext, close };
      } catch (error) {
        try { await close(); } catch (cleanup) { throw new AggregateError([error, cleanup], 'Child startup and cleanup failed'); }
        throw error;
      }
    };
    admission = installWorkbenchAdmission({ workspace: config.workspace, scopeRootId, attribution: backend.gateway.attribution,
      rootWorkspace: workspace, workspaceAccess: 'read-write', workspacePrivateGrant: makeGrant,
      workspaceOptions: { spawnWorker: backend.connection ? backend.connection.spawnWorkspace : spawnIsolatedWorker },
      nativeToolNames, rootTools: [...lsp.tools, proposalTool], mcp,
      guardNativeCall: (name, params) => {
        if (skillsChanging || !skillContextReady) throw new Error('Workbench skill context is not ready; finish /skills select or /reload-plugins');
        context!.guardNativeCall(name, params);
      },
      isOperatorModelAllowed: model => {
        const native = auth!.registry.find(model.provider, model.id);
        if (model.provider !== config.provider || !native || native.api !== model.api || native.baseUrl !== model.baseUrl || native.requestModelId !== model.requestModelId) return false;
        if (config.provider === 'openai-codex') return model.api === 'openai-codex-responses' && resolveCodexResponsesUrl(model.baseUrl) === resolveCodexResponsesUrl(undefined);
        return true;
      },
      getOperatorAccount: () => { const value = !skillsChanging && skillContextReady ? selectedAccount() : undefined; return value ? { provider: config.provider, ...value } : undefined; },
      allowRetainedChild: file => {
        const encoded = account.get(childFileKey(file));
        if (!encoded || !root) return false;
        const binding = JSON.parse(encoded) as { chatId: string; revision: string };
        return binding.chatId === currentChatId() && binding.revision === revision(binding.chatId);
      },
      recordChildSession: session => {
        const file = session.sessionManager.getSessionFile();
        if (!file) throw new Error('Admitted child has no native history identity');
        const part = relative(context!.agentDir, file);
        if (!part || part === '..' || part.startsWith(`..${sep}`) || isAbsolute(part)) throw new Error('Child history escaped its admitted epoch');
        const chatId = currentChatId();
        account.set(childFileKey(file), JSON.stringify({ chatId, revision: revision(chatId) }));
      }, createChildCapabilities,
    });
    unsubscribeAuth = auth.storage.credentials.onGeneration(() => { admission?.refreshAccount(); });
    const requestedModel = input.modelHint?.provider === config.provider ? input.modelHint.id : config.model;
    const model = requestedModel ? auth.registry.find(config.provider, requestedModel) : undefined;
    if (requestedModel && !model) throw new Error('The explicitly selected model is absent from the private native Codex catalogue');
    const trackResearch = async (handle: ResearchHandle): Promise<string> => {
      const chatId = currentChatId(), runId = await handle.started;
      running.set(runId, handle); account.set(`workbench:last-research:${chatId}`, runId);
      void handle.completion.then(report => { running.delete(runId); operator.notify(JSON.stringify(report, null, 2)); }, error => { running.delete(runId); operator.notify(error instanceof Error ? error.message : String(error), 'error'); });
      return runId;
    };
    const trackExperiment = async (handle: ExperimentHandle): Promise<string> => {
      const chatId = currentChatId(), id = await handle.started;
      account.set(`workbench:last-experiment:${chatId}`, id);
      void handle.completion.then(report => operator.notify(JSON.stringify(report, null, 2)),
        error => operator.notify(error instanceof Error ? error.message : String(error), 'error'));
      return id;
    };
    const runtime: WorkbenchRuntime = {
      config, account, backend, operator, context, nativeContext, settings, auth, model, history, workspace, lsp, mcp, research, programs, programFile, actorSecrets, nativeToolNames, tools,
      execution: createWorkspaceUserExecutionHost(workspace), currentChatId, selectedAccount, request: input.request,
      bindRoot(session) {
        const ref = AgentRegistry.global().get('Main');
        if (!ref || ref.kind !== 'main' || ref.session !== session || root && root !== session) throw new Error('Workbench root is not the genuine current native main registration');
        context!.assertNativeSession(session); root = session; history!.record(session.sessionManager); operator.bind(session);
      },
      async selectSkills(names, expectedRevision, chatId) {
        if (skillsChanging) throw new Error('An admitted skill selection is already being applied');
        const current = root;
        const assertSelectionOwner = (): void => {
          if (!accepting || root !== current || !current || current.isDisposed || current.sessionManager.getSessionId() !== chatId) throw new Error('Skill selection belongs to a retired native root or journal');
          context!.assertCurrent();
        };
        assertSelectionOwner();
        const reviewed = context!.skillSelection();
        if (reviewed.revision !== expectedRevision) throw new Error('Admitted skill sources changed during review; reopen /skills select');
        const requested = new Set(names === 'all' ? reviewed.skills.map(skill => skill.name) : names);
        let unchanged = true, selectedCount = 0;
        for (const skill of reviewed.skills) {
          if (skill.selected) selectedCount++;
          if (skill.selected !== requested.has(skill.name)) unchanged = false;
        }
        if (requested.size !== selectedCount) unchanged = false;
        if (skillContextReady && unchanged) return reviewed;
        skillsChanging = true; skillContextReady = false;
        let failed = false, operationFailure: unknown;
        try {
          // Revoke only this workbench's model admission. Already isolated research
          // retains selectedAccount() and its immutable private run authority.
          admission!.refreshAccount();
          invalidatePrivateContext();
          account.db.query("DELETE FROM meta WHERE key LIKE 'research_proposal:%' AND json_extract(value,'$.chatId')=?").run(chatId);
          operator.sessionChanged();
          await closeIndependently('Native skill-context retirement failed', [
            () => current!.abort({ goalReason: 'internal', reason: 'Operator changed admitted skills' }),
            () => admission!.invalidateContext(current!),
          ]);
          assertSelectionOwner();
          // Public native refresh rediscovery detects a source changed while the
          // operator dialog was open. No waitForIdle inside its own command callback.
          await current!.refreshSkills();
          assertSelectionOwner();
          context!.selectSkills(names, expectedRevision);
          await current!.refreshSkills();
          assertSelectionOwner();
          nativeContext.skills = [...current!.skills];
          const applied = context!.skillSelection();
          skillContextReady = true;
          return applied;
        } catch (error) {
          failed = true; operationFailure = error; throw error;
        } finally {
          skillsChanging = false;
          try { admission!.refreshAccount(); }
          catch (error) {
            skillContextReady = false;
            if (failed) throw new AggregateError([operationFailure, error], 'Skill selection and model-admission restoration failed');
            throw error;
          }
        }
      },
      async beforeHistory() {
        if (!root || !accepting) throw new Error('No live workbench history transition authority');
        invalidatePrivateContext(); operator.sessionChanged();
        await admission!.invalidateContext(root);
        await closeIndependently('Journal-owned capability retirement failed', [() => workspace!.retire(), () => lsp!.retire(), async () => { await mcp!.reload(); }]);
      },
      async afterHistory() {
        if (!root || !accepting) return;
        context!.assertNativeSession(root); history!.record(root.sessionManager);
        await workspace!.ready();
        await workspace!.adoptSession(root.sessionManager.getSessionId());
      }, revoke, quiesce, close, trackResearch, trackExperiment,
      async cancelResearch(runId) {
        research!.operator.cancel(currentChatId(), runId);
        const handle = running.get(runId);
        if (handle) await handle.completion;
      },
      async performAuth(action) {
        if (!quiescing) throw new Error('Retire every root, child, helper and research operation before changing private authentication');
        await quiescing;
        if (action === 'login') {
          await operator.login(auth!);
          account.set('workbench:oauth-selection', '');
        } else if (action === 'logout') {
          await auth!.logout(); account.set('workbench:oauth-selection', '');
        } else if (action === 'refresh') await auth!.refresh();
        else if (action !== 'account') throw new Error('Unknown private authentication action');
        if (action === 'account' || action === 'login') {
          const rows = accountRows(auth!, config.provider);
          const chosen = rows.length === 1 ? rows[0] : rows.find(row => row.label === undefined);
          const label = chosen?.label ?? await operator.select('Choose the private account', rows.map(row => row.label));
          const row = rows.find(value => value.label === label);
          if (row) { const { label: _label, ...pin } = row; account.set('workbench:oauth-selection', JSON.stringify(pin)); }
        }
        operator.notify(JSON.stringify(await auth!.status(), null, 2));
      },
      async status() {
        return { mode: 'interactive-workbench', worker: config.worker.kind, workspace: config.workspace,
          nativeSessionId: root?.sessionManager.getSessionId() ?? null, contextEpoch: context!.epoch,
          memoryRoot: context!.agentDir, auth: await auth!.status(), accountSelected: !!selectedAccount(),
          skillContext: { ready: skillContextReady && !skillsChanging, selection: context!.skillSelection() },
          model: root?.model ? { provider: root.model.provider, id: root.model.id } : null,
          budget: config.budget, usage: await backend.usage(), workbenchTargetTraffic: 'denied',
          researchPrograms: programs.map(program => ({ id: program.id, label: program.label, profiles: program.profiles, targets: program.config.targets,
            engagement: program.config.engagement ? { id: program.config.engagement.id, revision: program.config.engagement.revision, attackPackIds: program.config.engagement.attackPackIds } : null })),
          researchSetup: { programFile, actorSecretsFile: actorSecrets.path, ambientActorEnvironmentInherited: false },
          mcp: { registeredServers: backend.metadata.mcpServers.map(value => value.server.name), catalog: mcp!.catalog() }, lsp: lsp!.status(),
          tokenLimit: 'admission-and-provider-observed; a native Codex response can exceed its reservation', pricing: 'subscription-price-unknown' };
      },
    };
    return runtime;
  } catch (error) {
    try { await close(); } catch (cleanup) { throw new AggregateError([error, cleanup], 'Workbench runtime startup and cleanup failed'); }
    throw error;
  }
}

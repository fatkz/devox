import { randomUUID } from 'node:crypto';
import { existsSync, realpathSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { Image, Text, matchesKey } from '@oh-my-pi/pi-tui';
import { LoginDialogComponent } from '@oh-my-pi/pi-tui/overlays/login-dialog';
import type { AgentSession, ExtensionCommandContext, ExtensionContext, ExtensionFactory, ExtensionUIContext } from '@oh-my-pi/pi-coding-agent';
import type { CustomTool } from '@oh-my-pi/pi-coding-agent/extensibility/custom-tools/types';
import type { ReadonlySessionManager } from '@oh-my-pi/pi-coding-agent/session/session-manager';
import type { SessionHeader } from '@oh-my-pi/pi-coding-agent/session/session-entries';
import { visitEntriesFromFileStream } from '@oh-my-pi/pi-coding-agent/session/session-loader';
import { parseSlashCommand } from '@oh-my-pi/pi-coding-agent/slash-commands/helpers/parse';
import { cfgToolsApprovalMode } from '@oh-my-pi/pi-coding-agent/tools/settings';
import { openPath } from '@oh-my-pi/pi-coding-agent/utils/open';
import type { ChatConfig } from './chat-config';
import type { ChatAccount } from './chat-store';
import type { PrivateProviderAuth } from './private-auth';
import type { UploadReview, WorkbenchContext } from './workbench-context';
import type { WorkbenchRuntime, WorkbenchAction } from './workbench-runtime';
import { MCP_TOOL_PROVENANCE, type ContainedMCP } from './mcp-integration';
import { canonical } from './skill-review';
import { directory, sha256, writeExclusive } from './paths';

/** Native UI only; values and approvals are never user/model messages. */
export class OperatorChannel {
  private ui?: ExtensionUIContext;
  private session?: AgentSession;
  private setup = false;
  private generation = 0;
  private readonly lifetime = new AbortController();
  private journal = new AbortController();
  private tail: Promise<unknown> = Promise.resolve();
  attach(ui: ExtensionUIContext | undefined): void { this.ui = ui; }
  bind(session: AgentSession): void { this.session = session; this.setup = false; }
  beginSetup(): void { this.setup = true; }
  sessionChanged(): void { this.generation++; this.journal.abort(); this.journal = new AbortController(); }
  notify(message: string, type: 'info' | 'warning' | 'error' = 'info'): void { this.ui?.notify(message, type); }
  status(message: string | undefined): void {
    this.ui?.setStatus('harness', message);
    this.ui?.setStatus('harness-pricing', message === undefined ? undefined :
      'Subscription price unknown; native S/$ are catalogue-equivalent estimates');
  }
  private serial<T>(fallback: T, operation: (ui: ExtensionUIContext, signal: AbortSignal) => Promise<T>, signal?: AbortSignal): Promise<T> {
    const generation = this.generation, journal = this.journal.signal;
    const run = async (): Promise<T> => {
      const ui = this.ui, session = this.session;
      if (!ui || this.lifetime.signal.aborted || journal.aborted || signal?.aborted || generation !== this.generation || !this.setup && (!session || session.isDisposed)) return fallback;
      const combined = AbortSignal.any([this.lifetime.signal, journal, ...(signal ? [signal] : [])]);
      const invoke = () => operation(ui, combined);
      const result = !this.setup && session && !session.isDisposed ? await session.waitForUser(invoke) : await invoke();
      return combined.aborted || generation !== this.generation ? fallback : result;
    };
    const result = this.tail.then(run, run);
    this.tail = result.then(() => undefined, () => undefined); return result;
  }
  confirm(title: string, value: unknown, signal?: AbortSignal): Promise<boolean> {
    return this.serial(false, (ui, combined) => ui.confirm(title, JSON.stringify(value, null, 2), { signal: combined }), signal);
  }
  select(title: string, labels: string[]): Promise<string | undefined> {
    if (!labels.length) return Promise.resolve(undefined);
    return this.serial<string | undefined>(undefined, (ui, signal) => ui.select(title, labels, { signal }));
  }
  async login(auth: PrivateProviderAuth): Promise<void> {
    let operation: Promise<unknown> | undefined, failure: unknown;
    const completed = await this.serial(false, (ui, signal) => ui.custom<boolean>((tui, _theme, _keys, done) => {
      let settled = false;
      const finish = (success: boolean): void => { if (!settled) { settled = true; done(success); } };
      const dialog = new LoginDialogComponent(tui, 'openai-codex', () => finish(false), openPath);
      const abort = (): void => { auth.cancel(); finish(false); };
      signal.addEventListener('abort', abort, { once: true });
      operation = auth.login({
        signal: AbortSignal.any([signal, dialog.signal]),
        onAuth: info => dialog.showAuth(info.url, info.instructions, info.launchUrl),
        onPrompt: prompt => dialog.showPrompt(prompt),
        onManualCodeInput: cancellation => dialog.showManualInput('Paste the private Codex callback URL or code', cancellation),
        onProgress: () => dialog.showProgress('Completing app-private Codex authorization…'),
      }).then(value => { finish(true); return value; }, error => { failure = error; finish(false); throw error; })
        .finally(() => { signal.removeEventListener('abort', abort); });
      void operation.catch(() => {});
      return dialog;
    }));
    if (!completed) auth.cancel();
    if (!operation) throw new Error('Private OAuth dialog was not started');
    try { await operation; } catch { throw failure instanceof Error ? failure : new Error('Private Codex login did not complete'); }
    if (!completed) throw new Error('Private Codex login cancelled');
  }
  upload(review: UploadReview, previewDirectory: string): Promise<boolean> {
    const { signal, image, ...metadata } = review;
    return this.serial(false, (ui, combined) => ui.custom<boolean>((tui, theme, _keys, done) => {
      const title = new Text(`Approve exact bytes for ${review.model.provider}/${review.model.id}?\n${JSON.stringify(metadata, null, 2)}\nY approve · N/Esc deny${image ? ' · V open exact private image' : ''}`, 1, 1);
      const picture = image ? new Image(image.data, image.mimeType, { fallbackColor: text => theme.fg('dim', text) }, { requestRender: () => tui.requestRender(), maxWidthCells: 80, maxHeightCells: 24 }) : undefined;
      let preview: string | undefined, finished = false;
      const finish = (approved: boolean): void => { if (!finished) { finished = true; done(approved); } };
      const abort = (): void => finish(false);
      combined.addEventListener('abort', abort, { once: true });
      return {
        render(width) { return [...title.render(width), ...(picture?.render(width) ?? [])]; },
        handleInput(data) {
          if (matchesKey(data, 'escape') || data.toLowerCase() === 'n') finish(false);
          else if (data.toLowerCase() === 'y') finish(!combined.aborted);
          else if (data.toLowerCase() === 'v' && image) {
            if (!preview) {
              const bytes = Buffer.from(image.data, 'base64');
              if (sha256(bytes) !== review.sha256 || bytes.length !== review.bytes) throw new Error('Upload preview differs from reviewed bytes');
              const extension = image.mimeType === 'image/png' ? 'png' : image.mimeType === 'image/jpeg' ? 'jpg' : image.mimeType === 'image/gif' ? 'gif' : 'webp';
              preview = join(directory(previewDirectory), `${review.sha256}.${extension}`);
              if (!existsSync(preview)) writeExclusive(preview, bytes);
            }
            openPath(preview);
          }
        },
        invalidate() { title.invalidate(); picture?.invalidate(); },
        dispose() { combined.removeEventListener('abort', abort); picture?.releaseRenderCaches(); },
      };
    }), signal);
  }
  close(): void {
    this.lifetime.abort(); this.journal.abort(); this.status(undefined);
    this.ui = undefined; this.session = undefined;
  }
}

export class LiveWorkbenchGrant {
  private readonly base: Set<string>;
  private mcp = new Set<string>();
  private closed = false;
  constructor(names: readonly string[]) { this.base = new Set(names); }
  readonly allows = (name: string): boolean => !this.closed && (this.base.has(name) || this.mcp.has(name));
  names(): string[] { return [...this.mcp]; }
  replace(names: readonly string[]): void {
    if (names.some(name => !name.startsWith('mcp__') || this.base.has(name))) throw new Error('Invalid manager-owned MCP grant');
    this.mcp = new Set(names);
  }
  close(): void { this.closed = true; this.mcp.clear(); }
}
export class McpSessionBridge {
  private committed: CustomTool[];
  private tail: Promise<void> = Promise.resolve();
  private closed = false;
  constructor(private readonly mcp: ContainedMCP, private readonly session: AgentSession, private readonly grant: LiveWorkbenchGrant, private readonly workspace: string) {
    this.committed = [...mcp.tools]; mcp.manager.setOnToolsChanged(() => this.sync());
  }
  sync(): Promise<void> {
    const operation = this.tail.catch(() => {}).then(async () => {
      if (this.closed || this.session.isDisposed) return;
      const next = [...this.mcp.tools], catalog = this.mcp.catalog();
      for (const tool of next) {
        const proof = Reflect.get(tool, MCP_TOOL_PROVENANCE) as Record<string, unknown> | undefined;
        const entry = catalog.find(value => value.publicName === tool.name);
        if (!proof || proof.workspace !== this.workspace || !entry?.admitted || entry.rejection || proof.serverName !== entry.serverName || proof.toolName !== entry.toolName || proof.descriptorDigest !== entry.digest || proof.commandDigest !== entry.commandDigest || tool.mcpServerName !== entry.serverName || tool.mcpToolName !== entry.toolName) throw new Error('MCP tool lacks current contained descriptor and command provenance');
      }
      const previous = this.committed, previousNames = this.grant.names();
      this.grant.replace([...new Set([...previousNames, ...next.map(tool => tool.name)])]);
      try { await this.session.refreshMCPTools(next); this.grant.replace(next.map(tool => tool.name)); this.committed = next; }
      catch (error) {
        try { await this.session.refreshMCPTools(previous); this.grant.replace(previousNames); }
        catch (rollback) { this.grant.replace([]); throw new AggregateError([error, rollback], 'MCP registration and rollback failed'); }
        throw error;
      }
    });
    this.tail = operation; return operation;
  }
  settle(): Promise<void> { return this.tail; }
  close(): void { this.closed = true; this.grant.replace([]); }
}

export class RootHistory {
  readonly directory: string;
  private readonly workerDigest: string;
  constructor(private readonly config: ChatConfig, private readonly account: ChatAccount, private readonly context: WorkbenchContext) {
    this.directory = realpathSync(context.sessionsDir); this.workerDigest = sha256(canonical(config.worker));
    account.admitHistoryScope(this.directory, () => context.assertCurrent());
  }
  record(manager: ReadonlySessionManager): void {
    this.context.assertCurrent();
    const file = manager.getSessionFile();
    if (!file) return;
    if (manager.getCwd() !== this.config.workspace || manager.getRecordedCwd() !== undefined && manager.getRecordedCwd() !== this.config.workspace || manager.getSessionDir() !== this.directory || dirname(file) !== this.directory || existsSync(file) && realpathSync(file) !== file) throw new Error('Native root history escaped its admitted workspace epoch');
    this.account.recordSession(manager.getSessionId(), file, this.config.workspace);
  }
  roots() {
    this.context.assertCurrent();
    return this.account.sessions().filter(row => row.workspace === this.config.workspace && row.workerDigest === this.workerDigest && dirname(row.sessionFile) === this.directory && existsSync(row.sessionFile) && realpathSync(row.sessionFile) === row.sessionFile);
  }
  async validateFile(file: string) {
    const row = this.roots().find(value => value.sessionFile === file);
    if (!row) throw new Error('History is not an admitted direct root in the current context epoch');
    let header: SessionHeader | undefined;
    await visitEntriesFromFileStream(file, entry => { if (entry.type === 'session') header = entry; return false; }, { maxBytes: 1024 * 1024, maxRecords: 2, throwIfMissing: true });
    if (!header || header.id !== row.id || header.cwd !== this.config.workspace || header.additionalDirectories?.length) throw new Error('Native root history header does not match its private admission');
    return row;
  }
  async select(id?: string, recent = false) {
    const row = id ? this.roots().find(value => value.id === id) : recent ? this.roots()[0] : undefined;
    if (id && !row) throw new Error('Unknown or retired private root session');
    return row ? this.validateFile(row.sessionFile) : undefined;
  }
}

const controlled = new Set(['harness', 'auth', 'login', 'logout', 'resume', 'session', 'mcp', 'lsp', 'scope', 'engagement', 'coverage', 'findings', 'report', 'skills', 'memory', 'permission', 'reload-plugins', 'quit', 'q', 'exit']);
const approvalModes = ['always-ask', 'always-ask-cached', 'write', 'yolo'] as const;
const nativeModeCommands = new Set(['plan', 'plan-review', 'goal', 'guided-goal']);
const nativeCommands = new Set(['help', 'model', 'switch', 'effort', 'new', 'branch', 'fork', 'tree', 'compact', 'clear', 'name', 'status', 'usage', 'copy', 'export', 'settings', 'hotkeys', ...nativeModeCommands]);
export function createWorkbenchControls(runtime: WorkbenchRuntime, grant: LiveWorkbenchGrant) {
  const { operator, account, config } = runtime;
  let session: AgentSession | undefined, bridge: McpSessionBridge | undefined, closed = false;
  let paint = 0;
  const tickets = new Map<string, { name: string; args: string; chatId: string }>();
  const refresh = async (): Promise<void> => {
    const generation = ++paint;
    let state: Record<string, unknown>;
    try { state = await runtime.status(); }
    catch (error) {
      if (!closed && generation === paint) {
        operator.status(`Harness | ${config.worker.kind} | ? / ${config.budget.maxRequests} calls (usage unavailable) | workbench target traffic denied`);
      }
      throw error;
    }
    if (closed || generation !== paint) return;
    const usage = state.usage as Record<string, unknown>;
    operator.status(`Harness | ${config.worker.kind} | ${usage.admittedAttempts ?? '?'} / ${config.budget.maxRequests} calls | workbench target traffic denied`);
  };
  const lastRun = (value?: string): string => {
    const id = value || account.get(`workbench:last-research:${runtime.currentChatId()}`);
    if (!id) throw new Error('Specify an owned run ID'); return id;
  };
  const lastExperiment = (value?: string): string => {
    const id = value || account.get(`workbench:last-experiment:${runtime.currentChatId()}`);
    if (!id) throw new Error('Specify an owned experiment ID'); return id;
  };
  const request = (kind: WorkbenchAction['kind']): void => { tickets.clear(); runtime.request({ kind }); };
  const dispatch = async (name: string, args: string, context: ExtensionCommandContext): Promise<void> => {
    if (!session || session.isDisposed || context.agent.kind !== 'main') throw new Error('This control requires the live native root operator channel');
    const [verb = '', ...rest] = args.trim().split(/\s+/), detail = rest.join(' '), chatId = runtime.currentChatId();
    if (name === 'quit' || name === 'q' || name === 'exit') { request('quit'); return; }
    if (name === 'login' || name === 'logout') { if (args && args !== 'openai-codex') throw new Error('Only the app-private Codex provider is configured'); request(name); return; }
    if (name === 'auth') {
      if (!verb || verb === 'status') operator.notify(JSON.stringify(await runtime.auth.status(), null, 2));
      else if (['login', 'logout', 'refresh', 'account'].includes(verb) && !detail) { request(verb as 'login' | 'logout' | 'refresh' | 'account'); return; }
      else throw new Error('Use /auth status, login, logout, refresh, or account');
    } else if (name === 'permission') {
      if (!verb) operator.notify(`Approval mode: ${cfgToolsApprovalMode.get(runtime.settings)}. Use /permission <${approvalModes.join('|')}> (yolo = approve everything).`);
      else if ((approvalModes as readonly string[]).includes(verb)) {
        cfgToolsApprovalMode.override(runtime.settings, verb as typeof approvalModes[number]);
        operator.notify(`Approval mode set to '${verb}' for this session.${verb === 'yolo' ? ' Tool prompts are now auto-approved; the research scope approval still applies.' : ''}`);
      } else throw new Error(`Use /permission <${approvalModes.join('|')}>`);
    } else if (name === 'harness') operator.notify(JSON.stringify(await runtime.status(), null, 2));
    else if (name === 'engagement') {
      if (!verb || verb === 'list' || verb === 'setup') operator.notify(JSON.stringify({ programs: runtime.programs.map(program => ({
        id: program.id, label: program.label, profiles: program.profiles, engagement: program.config.engagement ?? null,
      })), instructions: 'Select an engagement-enabled registered program, then use /scope propose and the existing exact approval/start flow.' }, null, 2));
      else if (verb === 'status' && rest.length <= 1) operator.notify(JSON.stringify(await runtime.research.operator.engagement(chatId, lastRun(rest[0])), null, 2));
      else if (verb === 'summary' && rest.length <= 1) operator.notify(JSON.stringify(await runtime.research.operator.engagementPortfolio(chatId, rest[0]), null, 2));
      else throw new Error('Use /engagement [list|setup|status [run-id]|summary [engagement-id]]');
    } else if (name === 'coverage') {
      if (rest.length <= 1) operator.notify(JSON.stringify(await runtime.research.operator.coverage(chatId, lastRun(rest[0])), null, 2));
      else throw new Error('Use /coverage [run-id]');
    } else if (name === 'findings') {
      if (rest.length <= 1) operator.notify(JSON.stringify(await runtime.research.operator.findings(chatId, lastRun(rest[0])), null, 2));
      else throw new Error('Use /findings [run-id]');
    } else if (name === 'report') {
      if (rest.length <= 1) operator.notify(JSON.stringify(await runtime.research.operator.report(chatId, lastRun(rest[0])), null, 2));
      else throw new Error('Use /report [run-id]');
    }
    else if (name === 'resume' || name === 'session') {
      const rows = runtime.history.roots();
      const id = args.trim() || await operator.select('Compatible native roots in this epoch', rows.map(row => row.id));
      if (id) { const row = await runtime.history.select(id); if (row) await context.switchSession(row.sessionFile); }
    } else if (name === 'skills') {
      const reviewed = runtime.context.skillSelection();
      const apply = async (names: 'all' | readonly string[]): Promise<void> => {
        const selection = await runtime.selectSkills(names, reviewed.revision, chatId);
        tickets.clear();
        operator.notify(JSON.stringify({ selection, previousTranscriptRetained: true, historyIsNotUnlearned: true }, null, 2));
      };
      if (verb === 'list' && !detail) operator.notify(JSON.stringify(reviewed, null, 2));
      else if ((!verb || verb === 'select') && !detail) {
        let chosen = new Set(reviewed.skills.filter(skill => skill.selected).map(skill => skill.name));
        for (;;) {
          const applyLabel = 'Apply selection (interrupt current workbench turn)', cancelLabel = 'Cancel';
          const allLabel = 'Select all currently admitted skills', noneLabel = 'Select none';
          const rows = reviewed.skills.map(skill => ({ name: skill.name,
            label: `[${chosen.has(skill.name) ? 'x' : ' '}] ${skill.name} | ${skill.source} | ${skill.sha256.slice(0, 12)}` }));
          const answer = await operator.select('Admitted skill selection — prior transcript is retained', [applyLabel, cancelLabel, allLabel, noneLabel, ...rows.map(row => row.label)]);
          if (!answer || answer === cancelLabel) break;
          if (answer === applyLabel) { await apply([...chosen]); break; }
          if (answer === allLabel) chosen = new Set(reviewed.skills.map(skill => skill.name));
          else if (answer === noneLabel) chosen.clear();
          else {
            const row = rows.find(value => value.label === answer);
            if (!row) throw new Error('Native skill selection is outside the reviewed catalogue');
            if (chosen.has(row.name)) chosen.delete(row.name); else chosen.add(row.name);
          }
        }
      } else if (verb === 'all' && !detail) await apply('all');
      else if (verb === 'none' && !detail) await apply([]);
      else if ((verb === 'enable' || verb === 'disable') && detail) {
        if (!reviewed.skills.some(skill => skill.name === detail)) throw new Error('Name an already admitted skill from /skills list');
        const chosen = new Set(reviewed.skills.filter(skill => skill.selected).map(skill => skill.name));
        if (verb === 'enable') chosen.add(detail); else chosen.delete(detail);
        await apply([...chosen]);
      } else throw new Error('Use /skills [select|list|all|none|enable <name>|disable <name>]. Installation still requires an explicit app-private approved root.');
    } else if (name === 'reload-plugins') { request('reload'); return; }
    else if (name === 'memory') {
      if (!verb || verb === 'status') operator.notify(JSON.stringify({ epoch: runtime.context.epoch, agentDir: runtime.context.agentDir, sessionsDir: runtime.context.sessionsDir }, null, 2));
      else if (verb === 'clear' && !detail) {
        if (await operator.confirm('Clear this admitted native memory epoch?', { oldEpoch: runtime.context.epoch, effect: 'Retire all roots, descendants, helpers and research operations; erase epoch memory and managed skills; start a new native transcript without harvesting retired history' })) { request('clear-memory'); return; }
      } else throw new Error('Use /memory status or /memory clear');
    } else if (name === 'lsp') {
      if (!verb || verb === 'status') operator.notify(JSON.stringify(runtime.lsp.status(), null, 2));
      else if (verb === 'setup' && !detail) { await runtime.lsp.setup(); operator.notify(JSON.stringify(runtime.lsp.status(), null, 2)); }
      else if (verb === 'reload' && !detail) { await runtime.lsp.reload(); operator.notify(JSON.stringify(runtime.lsp.status(), null, 2)); }
      else throw new Error('Use /lsp status, setup, or reload');
    } else if (name === 'mcp') {
      if (!verb || ['status', 'list', 'catalog'].includes(verb)) operator.notify(JSON.stringify({ readiness: await runtime.mcp.manager.waitForStartup(30_000), catalog: runtime.mcp.catalog() }, null, 2));
      else if (verb === 'reload' && !detail) { await runtime.mcp.reload(); await bridge!.sync(); operator.notify(JSON.stringify(runtime.mcp.catalog(), null, 2)); }
      else if (['admit', 'revoke'].includes(verb) && rest.length === 2) {
        const entry = runtime.mcp.catalog().find(value => value.serverName === rest[0] && value.toolName === rest[1]);
        if (!entry || entry.rejection) throw new Error(entry?.rejection ?? 'Unknown MCP descriptor');
        if (verb === 'revoke') await runtime.mcp.revokeTool(entry.serverName, entry.toolName);
        else if (await operator.confirm('Admit this exact untrusted MCP descriptor?', { server: entry.serverName, tool: entry.toolName, descriptorDigest: entry.digest, commandDigest: entry.commandDigest, descriptor: entry.descriptor, everyCallStillRequiresApproval: true })) {
          const current = runtime.mcp.catalog().find(value => value.publicName === entry.publicName);
          if (!current || current.digest !== entry.digest || current.commandDigest !== entry.commandDigest || current.rejection) throw new Error('MCP descriptor changed during review');
          await runtime.mcp.admitTool(entry.serverName, entry.toolName, entry.digest);
        }
        await bridge!.sync();
      } else throw new Error('Contained MCP supports status/catalog, reload, admit <server> <tool>, revoke <server> <tool>; stock command/auth installation is not admitted');
    } else if (name === 'scope') {
      if (verb === 'setup') operator.notify(JSON.stringify({ programFile: runtime.programFile, actorSecretsFile: runtime.actorSecrets.path, programs: runtime.programs.map(program => ({ id: program.id, label: program.label, profiles: program.profiles, targets: program.config.targets })), ambientActorEnvironmentInherited: false, instructions: 'Provision owner-private program and origin-bound actor-secret JSON files, then /reload-plugins. Programs must name real targets, actors and checker recipes. No target/model/credential fallback is supplied.' }, null, 2));
      else if (verb === 'propose' && detail) {
        if (!runtime.programs.length) throw new Error(`No operator program is configured. Use /scope setup; provision ${runtime.programFile} and /reload-plugins.`);
        const programId = await operator.select('Choose the operator-registered program', runtime.programs.map(program => program.id));
        const program = runtime.programs.find(value => value.id === programId);
        if (program) {
          const label = program.profiles.length === 1 ? program.profiles[0] : await operator.select('Choose the research profile', [...program.profiles]);
          const profile = program.profiles.find(value => value === label);
          if (profile) operator.notify(JSON.stringify(runtime.research.model.propose(chatId, { programId: program.id, objective: detail, profile }), null, 2));
        }
      } else if (verb === 'compare' && rest.length >= 3) {
        const handle = await runtime.research.operator.compare(chatId, { programId: rest[0]!, objective: rest.slice(2).join(' ') }, Number(rest[1]));
        if (handle) operator.notify(`Controlled comparison started: ${await runtime.trackExperiment(handle)}`);
      } else if (verb === 'compare-status' && rest.length <= 1) {
        operator.notify(JSON.stringify(runtime.research.operator.comparisonReport(chatId, lastExperiment(rest[0])), null, 2));
      } else if (verb === 'compare-cancel' && rest.length <= 1) {
        operator.notify(JSON.stringify(await runtime.research.operator.cancelExperiment(chatId, lastExperiment(rest[0])), null, 2));
      } else if (verb === 'approve' && rest.length === 1) operator.notify(JSON.stringify(await runtime.research.operator.approve(chatId, rest[0]!), null, 2));
      else if (verb === 'start' && rest.length === 1) {
        runtime.actorSecrets.assertConfigured(account.researchApproval(rest[0]!).config);
        operator.notify(`Research run started: ${await runtime.trackResearch(runtime.research.operator.start(chatId, rest[0]!))}`);
      } else if (verb === 'resume' && rest.length === 1) {
        runtime.actorSecrets.assertConfigured(account.researchRun(rest[0]!).config);
        operator.notify(`Research run resumed: ${await runtime.trackResearch(await runtime.research.operator.resume(chatId, rest[0]!))}`);
      } else if (verb === 'cancel' && rest.length <= 1) { await runtime.cancelResearch(lastRun(rest[0])); operator.notify('Owned research operation settled after cancellation; inspect its sealed report.'); }
      else if (verb === 'report' && rest.length <= 1) operator.notify(JSON.stringify(await runtime.research.operator.report(chatId, lastRun(rest[0])), null, 2));
      else if ((!verb || verb === 'status') && rest.length <= 1) operator.notify(JSON.stringify(await runtime.research.operator.status(chatId, lastRun(rest[0])), null, 2));
      else throw new Error('Use /scope setup, propose <objective>, approve <proposal-id>, start <approval-id>, resume <run-id>, status [run-id], cancel [run-id], report [run-id], compare <program-id> <repetitions> <objective>, compare-status [experiment-id], compare-cancel [experiment-id]');
    }
    await refresh();
  };
  const extension: ExtensionFactory = api => {
    api.registerCommand('harness-control', { description: 'One-use root operator dispatch', handler: async (ticket, context) => {
      const value = tickets.get(ticket); tickets.delete(ticket);
      if (!value || value.chatId !== runtime.currentChatId()) throw new Error('Missing, stale or consumed root operator control');
      try { await dispatch(value.name, value.args, context); } catch (error) { operator.notify(error instanceof Error ? error.message : String(error), 'error'); }
    } });
    api.on('input', (event, context) => {
      const command = parseSlashCommand(event.text);
      if (command?.name === 'harness-control') return { handled: true };
      if (command && nativeModeCommands.has(command.name) &&
          (event.source !== 'interactive' || context.agent.kind !== 'main' || !session || session.isDisposed)) {
        operator.notify('Native planning and goal controls require original live root operator input', 'warning');
        return { handled: true };
      }
      if (command && controlled.has(command.name)) {
        if (event.source !== 'interactive' || context.agent.kind !== 'main' || event.images?.length) { operator.notify('This action requires original root operator input without attachments', 'warning'); return { handled: true }; }
        tickets.clear(); const ticket = randomUUID();
        tickets.set(ticket, { name: command.name, args: command.args, chatId: context.sessionManager.getSessionId() });
        return { text: `/harness-control ${ticket}`, images: [] };
      }
      if (command && !nativeCommands.has(command.name) && !session?.skills.some(skill => command.name === `skill:${skill.name}` || command.name === 'skill' && command.args.split(/\s+/, 1)[0] === skill.name)) {
        operator.notify('That stock command is outside the admitted workbench UI', 'warning'); return { handled: true };
      }
    });
    const before = async (context: ExtensionContext): Promise<void> => { if (context.agent.kind === 'main') { tickets.clear(); await runtime.beforeHistory(); } };
    const after = async (context: ExtensionContext): Promise<void> => { if (context.agent.kind === 'main') { await runtime.afterHistory(); await bridge?.sync(); await refresh(); } };
    api.on('session_start', (_event, context) => after(context));
    api.on('session_before_switch', async (event, context) => {
      if (context.agent.kind !== 'main') return;
      if (event.targetSessionFile) { try { await runtime.history.validateFile(event.targetSessionFile); } catch (error) { operator.notify(error instanceof Error ? error.message : String(error), 'error'); return { cancel: true }; } }
      await before(context);
    });
    api.on('session_before_branch', (_event, context) => before(context));
    api.on('session_before_tree', (_event, context) => before(context));
    api.on('session_switch', (_event, context) => after(context));
    api.on('session_branch', (_event, context) => after(context));
    api.on('session_tree', (_event, context) => after(context));
    api.on('tool_call', event => {
      try {
        runtime.context.guardNativeCall(event.toolName, event.input);
        if (!grant.allows(event.toolName)) return { block: true, reason: 'Tool is outside the live workbench grant' };
      } catch (error) { return { block: true, reason: error instanceof Error ? error.message : String(error) }; }
    });
    api.on('before_agent_start', (_event, context) => {
      if (context.cwd !== config.workspace) throw new Error('Workspace changed outside explicit host configuration');
      if (context.agent.kind === 'main' && !runtime.selectedAccount()) throw new Error('Private Codex account setup is required. Use /auth status, /login, or /auth account. No model request was authorized.');
    });
    api.on('agent_end', (_event, context) => context.agent.kind === 'main' ? refresh() : undefined);
  };
  return { extension, refresh,
    bind(current: AgentSession, currentBridge?: McpSessionBridge) { session = current; if (currentBridge) bridge = currentBridge; },
    close() { closed = true; paint++; tickets.clear(); session = undefined; bridge = undefined; },
  };
}

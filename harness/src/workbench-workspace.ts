import type { ToolDefinition } from '@oh-my-pi/pi-coding-agent';
import type { ToolSession } from '@oh-my-pi/pi-coding-agent/tools';
import { createWorkspaceTools, WORKSPACE_TOOL_PROVENANCE, type WorkspaceTools, type WorkspaceToolsOptions } from './workspace-tools';
import { WorkspaceJobBridge, type WorkspacePrivateGrant } from './workspace-scope';

async function closeScope(worker: WorkspaceTools | undefined, bridge: WorkspaceJobBridge | undefined): Promise<void> {
  const results = await Promise.allSettled([
    Promise.resolve().then(() => bridge?.retire()),
    Promise.resolve().then(() => worker?.close()),
  ]);
  const failures = results.flatMap(result => result.status === 'rejected' ? [result.reason] : []);
  if (failures.length) throw new AggregateError(failures, 'Contained workspace retirement failed');
}

/** Stable native tool registration; each journal gets a real new worker and bridge. */
export class JournalWorkspace implements WorkspaceTools {
  readonly workspace: string;
  readonly workspaceAccess = 'read-write' as const;
  tools: ToolDefinition[] = [];
  private worker?: WorkspaceTools;
  private bridge?: WorkspaceJobBridge;
  private native?: ToolSession;
  private admissionCurrent?: () => void;
  private version = 0;
  private closed = false;
  private tail: Promise<unknown> = Promise.resolve();
  private closing?: Promise<void>;
  private readonly replacements = new WeakMap<WorkspaceTools, Promise<void>>();
  get retiredByCancellation(): boolean {
    return this.worker?.retiredByCancellation === true;
  }
  private constructor(
    private readonly options: Omit<WorkspaceToolsOptions, 'workspaceAccess' | 'jobs'>,
    private readonly rootId: string,
    private readonly makeGrant: (session: ToolSession, current: () => void) => Promise<WorkspacePrivateGrant>,
  ) { this.workspace = options.workspace; }

  static async open(
    options: Omit<WorkspaceToolsOptions, 'workspaceAccess' | 'jobs'>,
    rootId: string,
    makeGrant: (session: ToolSession, current: () => void) => Promise<WorkspacePrivateGrant>,
  ): Promise<JournalWorkspace> {
    const value = new JournalWorkspace(options, rootId, makeGrant);
    try {
      const first = await value.get();
      value.tools = first.tools.map(definition => {
        const tool: ToolDefinition = {
          ...definition,
          execute: (...args) => value.run(async worker => {
            const current = worker.tools.find(item => item.name === definition.name);
            if (!current) throw new Error('Contained workspace tool catalogue changed');
            return current.execute(...args);
          }, args[2]),
        };
        Object.defineProperty(tool, WORKSPACE_TOOL_PROVENANCE, {
          enumerable: true,
          get: () => {
            const current = value.worker?.tools.find(item => item.name === definition.name);
            if (!current || value.closed) throw new Error('Workspace scope is not live');
            return Reflect.get(current, WORKSPACE_TOOL_PROVENANCE);
          },
        });
        return tool;
      });
      return value;
    } catch (error) {
      try { await value.close(); } catch (cleanup) { throw new AggregateError([error, cleanup], 'Workspace startup and cleanup failed'); }
      throw error;
    }
  }
  private serial<T>(operation: () => Promise<T>): Promise<T> {
    const result = this.tail.then(operation, operation);
    this.tail = result.then(() => undefined, () => undefined);
    return result;
  }
  private get(): Promise<WorkspaceTools>;
  private get(replacement: { worker: WorkspaceTools; version: number }): Promise<WorkspaceTools | undefined>;
  private get(replacement?: { worker: WorkspaceTools; version: number }): Promise<WorkspaceTools | undefined> {
    const version = replacement?.version ?? this.version;
    return this.serial(async () => {
      if (replacement) {
        if (this.closed || version !== this.version ||
            this.worker !== replacement.worker ||
            !replacement.worker.retiredByCancellation) return undefined;
        // Keep provenance available until an admitted replacement is published.
        await closeScope(replacement.worker, this.bridge);
        if (this.closed || version !== this.version ||
            this.worker !== replacement.worker) return undefined;
      } else {
        if (this.closed || version !== this.version) throw new Error('Workspace journal capability was retired');
        if (this.worker) return this.worker;
      }
      const bridge = new WorkspaceJobBridge(this.rootId, { maxJobs: 4, maxTimeoutSeconds: 120, maxReadySeconds: 30 });
      let worker: WorkspaceTools | undefined;
      const current = (): void => {
        if (this.closed || version !== this.version) throw new Error('Workspace journal capability was retired');
        this.admissionCurrent?.();
      };
      try {
        current();
        worker = await createWorkspaceTools({ ...this.options, workspaceAccess: 'read-write', jobs: bridge });
        current();
        if (this.native) {
          const grant = await this.makeGrant(this.native, current);
          current();
          await worker.attachHostSession(this.native, grant);
          const sessionId = this.native.getSessionId?.();
          if (!sessionId) throw new Error('Workspace adoption requires the actual native journal ID');
          await worker.adoptSession(sessionId);
        }
        current();
        this.worker = worker; this.bridge = bridge;
        return worker;
      } catch (error) {
        try { await closeScope(worker, bridge); } catch (cleanup) { throw new AggregateError([error, cleanup], 'Workspace opening and cleanup failed'); }
        throw error;
      }
    });
  }

  private replaceCancelled(worker: WorkspaceTools, version: number): Promise<void> {
    const existing = this.replacements.get(worker);
    if (existing) return existing;
    const replacement = this.get({ worker, version }).then(() => undefined);
    // Concurrent operations share this replacement, including a failed acquisition.
    this.replacements.set(worker, replacement);
    return replacement;
  }

  private async run<T>(
    operation: (worker: WorkspaceTools) => Promise<T>,
    signal?: AbortSignal,
  ): Promise<T> {
    signal?.throwIfAborted();
    const version = this.version;
    const worker = await this.get();
    let result!: T;
    let failed = false;
    let original: unknown;
    try {
      if (this.closed || version !== this.version || this.worker !== worker) {
        throw new Error('Workspace journal capability was retired');
      }
      this.admissionCurrent?.();
      signal?.throwIfAborted();
      result = await operation(worker);
    } catch (error) {
      failed = true;
      original = error;
    }
    try {
      if (worker.retiredByCancellation) await this.replaceCancelled(worker, version);
    } catch (replacementError) {
      if (failed) {
        throw new AggregateError(
          [original, replacementError],
          'Workspace operation and cancelled-scope replacement failed',
        );
      }
      throw replacementError;
    }
    if (failed) throw original;
    return result;
  }
  async attachHostSession(session: ToolSession, grant: WorkspacePrivateGrant): Promise<void> {
    const worker = await this.get();
    await this.serial(async () => {
      if (this.native || this.closed) throw new Error('Workspace native attachment is already bound or retired');
      grant.assertCurrent();
      this.native = session; this.admissionCurrent = grant.assertCurrent;
      await worker.attachHostSession(session, grant);
    });
  }
  async ready(): Promise<void> { await this.get(); }
  retire(): Promise<void> {
    this.version++;
    return this.serial(async () => {
      const worker = this.worker, bridge = this.bridge;
      this.worker = undefined; this.bridge = undefined;
      await closeScope(worker, bridge);
    });
  }
  async executeBash(command: string, options?: Parameters<WorkspaceTools['executeBash']>[1]) {
    if (options?.sessionId && this.native?.getSessionId?.() !== options.sessionId) throw new Error('User shell belongs to another native journal');
    return this.run(worker => worker.executeBash(command, options), options?.signal);
  }
  async executePython(code: string, options: Parameters<WorkspaceTools['executePython']>[1]) {
    if (this.native?.getSessionId?.() !== options.sessionId) throw new Error('User Python belongs to another native journal');
    return this.run(worker => worker.executePython(code, options), options.signal);
  }
  async adoptSession(sessionId: string, signal?: AbortSignal): Promise<void> {
    if (this.native && this.native.getSessionId?.() !== sessionId) throw new Error('Cannot adopt a foreign native journal');
    await this.run(worker => worker.adoptSession(sessionId, signal), signal);
  }
  async source(request: Parameters<WorkspaceTools['source']>[0], signal?: AbortSignal) {
    return this.run(worker => worker.source(request, signal), signal);
  }
  close(): Promise<void> {
    if (!this.closing) { this.closed = true; this.closing = this.retire(); }
    return this.closing;
  }
}

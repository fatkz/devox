import { closeSync, constants, existsSync, fstatSync, openSync, readSync } from 'node:fs';
import type { RunConfig } from './types';

/** Read only an explicitly provisioned, bounded, operator-private regular file. */
export function readPrivateOperatorJSON(path: string, maximum = 256 * 1024): unknown | undefined {
  if (!existsSync(path)) return undefined;
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = fstatSync(fd);
    if (!before.isFile() || before.nlink !== 1 || before.uid !== process.getuid?.() || (before.mode & 0o077) !== 0 || before.size > maximum) {
      throw new Error('Operator configuration must be a bounded, single-linked, owner-private regular file');
    }
    const bytes = Buffer.allocUnsafe(before.size + 1);
    let length = 0;
    while (length < bytes.length) {
      const count = readSync(fd, bytes, length, bytes.length - length, length);
      if (!count) break;
      length += count;
    }
    const after = fstatSync(fd);
    if (length !== before.size || after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs || after.nlink !== 1) {
      throw new Error('Operator configuration changed while being read');
    }
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, length)));
  } finally { closeSync(fd); }
}

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid private actor-secret configuration');
  return value as Record<string, unknown>;
}
function references(config: RunConfig): string[] {
  const result = new Set<string>();
  for (const actor of config.actors) {
    if (actor.tokenEnv) result.add(actor.tokenEnv);
    for (const endpoint of [actor.session?.login, actor.session?.refresh, actor.session?.logout]) {
      for (const reference of Object.values(endpoint?.bodyEnv ?? {})) result.add(reference);
    }
  }
  return [...result].sort();
}
interface ProgramSecrets { origins: ReadonlySet<string>; values: ReadonlyMap<string, string> }

/**
 * Native-launcher credential route. It never imports ambient OMP/provider auth.
 * Only the existing dedicated HARNESS_ACTOR references of one approved program
 * are installed, for the complete lifetime of its broker/checker operation.
 * Contained workers independently scrub HARNESS variables from their environments.
 */
export class WorkbenchActorSecrets {
  private readonly programs = new Map<string, ProgramSecrets>();
  private readonly secrets = new Set<string>();
  private active = false;
  private closed = false;
  constructor(readonly path: string) {
    const input = readPrivateOperatorJSON(path);
    if (input === undefined) return;
    const root = object(input);
    if (root.schemaVersion !== 1 || Object.keys(root).some(key => !['schemaVersion', 'programs'].includes(key)) || !Array.isArray(root.programs) || root.programs.length > 32) {
      throw new Error('Invalid private actor-secret document');
    }
    for (const value of root.programs) {
      const item = object(value);
      if (Object.keys(item).some(key => !['programId', 'origins', 'values'].includes(key)) || typeof item.programId !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(item.programId) || this.programs.has(item.programId) || !Array.isArray(item.origins) || !item.origins.length || item.origins.length > 8) {
        throw new Error('Invalid private actor-secret program binding');
      }
      const origins = new Set<string>();
      for (const origin of item.origins) {
        if (typeof origin !== 'string') throw new Error('Invalid actor-secret origin');
        const url = new URL(origin);
        if (!['http:', 'https:'].includes(url.protocol) || url.origin !== origin || url.username || url.password || url.search || url.hash) throw new Error('Actor secrets require exact canonical target origins');
        origins.add(origin);
      }
      const values = new Map<string, string>();
      for (const [reference, secret] of Object.entries(object(item.values))) {
        if (!/^HARNESS_ACTOR_[A-Z0-9_]{1,114}$/.test(reference) || typeof secret !== 'string' || !secret.length || Buffer.byteLength(secret) > 8192 || secret.includes('\0')) throw new Error('Invalid dedicated actor-secret entry');
        values.set(reference, secret); this.secrets.add(secret);
      }
      if (values.size > 128) throw new Error('Too many actor-secret references');
      this.programs.set(item.programId, { origins, values });
    }
  }
  knownSecrets(): readonly string[] { return [...this.secrets]; }
  assertConfigured(config: RunConfig): void {
    if (this.closed) throw new Error('Private actor-secret authority is closed');
    const required = references(config);
    if (!required.length) return;
    const program = this.programs.get(config.programId);
    if (!program || config.targets.some(target => !program.origins.has(target.origin)) || required.some(reference => !program.values.has(reference))) {
      throw new Error(`Dedicated actor credentials are not configured for this exact program and target scope. Provision ${this.path}, then use /reload-plugins. Ambient HARNESS_ACTOR variables are not inherited by the safe launcher.`);
    }
    for (const reference of required) if (process.env[reference] !== undefined) throw new Error('Ambient or overlapping actor-secret authority is not admitted by the native workbench');
  }
  async withSecrets<T>(config: RunConfig, operation: () => Promise<T>): Promise<T> {
    this.assertConfigured(config);
    if (this.active) throw new Error('An actor-secret lease is already active');
    this.active = true;
    const required = references(config), values = this.programs.get(config.programId)?.values;
    try {
      for (const reference of required) process.env[reference] = values!.get(reference)!;
      return await operation();
    } finally {
      for (const reference of required) delete process.env[reference];
      this.active = false;
    }
  }
  close(): void {
    if (this.active) throw new Error('Retire the research operation before closing its actor-secret authority');
    this.closed = true; this.programs.clear(); this.secrets.clear();
  }
}

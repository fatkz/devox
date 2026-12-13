import type { Database } from 'bun:sqlite';
import { join } from 'node:path';
import { summarizeModelAttempts, validateModelRunSnapshot, type ModelRunSnapshot } from './model-ledger';
import { readProject, sha256, writeExclusive } from './paths';
import { canonical } from './skill-review';
import type { RunStore } from './store';
import { isNativeCodexModel, type ConversationRunBinding, type RunConfig } from './types';

interface UsageDescriptor {
  schemaVersion: 1;
  path: string;
  sha256: string;
  authorityId: string;
  generation: number;
  usage: Record<string, unknown>;
}
interface EventRecord { kind: string; data: string }

function object(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid native usage evidence');
  return value as Record<string, unknown>;
}
function descriptor(input: unknown): UsageDescriptor {
  const value = object(input);
  if (value.schemaVersion !== 1 || !Number.isSafeInteger(value.generation) || Number(value.generation) < 1 ||
      value.path !== `evidence/model-usage/generation-${value.generation}.json` ||
      typeof value.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(value.sha256) ||
      typeof value.authorityId !== 'string' || !/^authority_[a-f0-9]{32}$/.test(value.authorityId) ||
      !value.usage || typeof value.usage !== 'object' || Array.isArray(value.usage) ||
      Object.keys(value).some(key => !['schemaVersion', 'path', 'sha256', 'authorityId', 'generation', 'usage'].includes(key))) {
    throw new Error('Invalid native usage export descriptor');
  }
  return value as unknown as UsageDescriptor;
}
export function unavailableNativeUsage(): Record<string, unknown> {
  return { admittedAttempts: null, observedInputTokens: null, observedOutputTokens: null,
    heldReservationTokens: null, usageCertainty: 'authority-export-unavailable', totalCostUsd: null,
    observedKnownCostUsd: null, costUnknownAttempts: null, costCertainty: 'unknown-price-or-usage' };
}
export function nativeUsageDescriptor(db: Database): UsageDescriptor | undefined {
  const row = db.query("SELECT value FROM meta WHERE key='native_model_usage'").get() as { value: string } | null;
  return row ? descriptor(JSON.parse(row.value)) : undefined;
}
export function nativeSummaryUsage(db: Database): Record<string, unknown> {
  const generation = db.query("SELECT value FROM meta WHERE key='generation'").get() as { value: string } | null;
  const current = nativeUsageDescriptor(db);
  return current && current.generation === Number(generation?.value)
    ? current.usage : unavailableNativeUsage();
}
export function recordNativeUsage(store: RunStore, input: ModelRunSnapshot): void {
  const snapshot = validateModelRunSnapshot(input);
  if (!snapshot.closed || snapshot.grant.runId !== store.id || snapshot.generation !== store.generation ||
      snapshot.grant.configDigest !== store.get('config_digest')) {
    throw new Error('Cannot seal unrelated or still-open model usage');
  }
  const path = `evidence/model-usage/generation-${store.generation}.json`;
  const serialized = canonical(snapshot);
  writeExclusive(join(store.dir, path), serialized);
  const value: UsageDescriptor = { schemaVersion: 1, path, sha256: sha256(serialized),
    authorityId: snapshot.authorityId, generation: snapshot.generation,
    usage: summarizeModelAttempts(snapshot.attempts) };
  store.set('native_model_usage', canonical(value));
  store.set('native_model_usage_failure', '');
  store.event('native_model_usage_exported', value);
}

export function verifyConversationBinding(config: RunConfig, meta: Record<string, string>, events: readonly EventRecord[]): ConversationRunBinding | null {
  if (!meta.conversation_run) {
    if (meta.mode === 'research' && isNativeCodexModel(config.model)) throw new Error('Native research lacks operator approval lineage');
    return null;
  }
  const value = object(JSON.parse(meta.conversation_run));
  if (value.schemaVersion !== 1 || typeof value.chatId !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(value.chatId) ||
      typeof value.approvalId !== 'string' || !/^approval_[a-f0-9]{32}$/.test(value.approvalId) ||
      typeof value.authProfileId !== 'string' || !/^[a-z][a-z0-9-]{0,47}$/.test(value.authProfileId) ||
      value.approvedConfigDigest !== sha256(canonical(config)) ||
      Object.keys(value).some(key => !['schemaVersion', 'chatId', 'approvalId', 'authProfileId', 'approvedConfigDigest'].includes(key)) ||
      isNativeCodexModel(config.model) && value.authProfileId !== config.model.authProfileId) {
    throw new Error('Research approval/configuration binding differs');
  }
  const binding = value as unknown as ConversationRunBinding;
  let generation = 0;
  const bound = new Set<number>();
  for (const event of events) {
    if (!['run_started', 'run_resumed', 'conversation_run_bound', 'target_dispatch_admitted', 'model_attempt_reserved'].includes(event.kind)) continue;
    const data = object(JSON.parse(event.data));
    if (event.kind === 'run_started' || event.kind === 'run_resumed') generation = Number(data.generation);
    if (event.kind === 'conversation_run_bound') {
      if (!Number.isSafeInteger(generation) || generation < 1 || data.generation !== generation ||
          bound.has(generation) || canonical(data.binding) !== canonical(binding)) {
        throw new Error('Invalid or duplicate conversational generation binding');
      }
      bound.add(generation);
    }
    if (['target_dispatch_admitted', 'model_attempt_reserved'].includes(event.kind) && !bound.has(generation)) {
      throw new Error('Research traffic preceded its operator approval/run binding');
    }
  }
  if (!bound.has(Number(meta.generation))) throw new Error('Current research generation has no approval binding');
  return binding;
}

export function verifyNativeUsage(dir: string, runId: string, config: RunConfig, meta: Record<string, string>, db: Database,
  events: readonly EventRecord[], recorded: ReadonlyMap<string, string>): {
    attempts: ModelRunSnapshot['attempts'] | null; usage: Record<string, unknown>; evidence: Record<string, unknown>;
  } {
  if (!isNativeCodexModel(config.model) || meta.mode !== 'research') throw new Error('Not native controlled research');
  const binding = verifyConversationBinding(config, meta, events)!;
  if ((db.query('SELECT COUNT(*) AS n FROM model_attempts').get() as { n: number }).n !== 0) {
    throw new Error('Native research contains a second run-local model ledger');
  }
  const model = config.model;
  const expectedGrant = { schemaVersion: 1, runId, chatId: binding.chatId, approvalId: binding.approvalId,
    authProfileId: binding.authProfileId, authAccountTag: model.authAccountTag,
    configDigest: meta.config_digest, approvedConfigDigest: binding.approvedConfigDigest,
    provider: model.provider, model: model.id, timeoutMs: Math.round(model.timeoutSeconds * 1000),
    budget: { maxRequests: model.maxRequests, maxOutputTokens: model.maxOutputTokens, maxTotalTokens: model.maxTotalTokens } };
  const exports = new Map<number, { descriptor: UsageDescriptor; snapshot: ModelRunSnapshot }>();
  let authorityId: string | undefined;
  for (const event of events) {
    if (event.kind !== 'native_model_usage_exported') continue;
    const entry = descriptor(JSON.parse(event.data));
    if (exports.has(entry.generation) || entry.generation > Number(meta.generation) || recorded.get(entry.path) !== entry.sha256) {
      throw new Error('Native usage export lacks a distinct sealed generation');
    }
    const snapshot = validateModelRunSnapshot(JSON.parse(readProject(join(dir, entry.path))));
    if (!snapshot.closed || snapshot.generation !== entry.generation || snapshot.authorityId !== entry.authorityId ||
        authorityId !== undefined && authorityId !== snapshot.authorityId ||
        canonical(snapshot.grant) !== canonical(expectedGrant) ||
        canonical(summarizeModelAttempts(snapshot.attempts)) !== canonical(entry.usage)) {
      throw new Error('Native usage export changed its authority, grant or summary');
    }
    authorityId = snapshot.authorityId;
    exports.set(entry.generation, { descriptor: entry, snapshot });
  }
  const current = nativeUsageDescriptor(db);
  const exported = exports.get(Number(meta.generation));
  if (!current || current.generation !== Number(meta.generation) || !exported) {
    if (meta.status === 'completed' || !meta.native_model_usage_failure) throw new Error('Native run lacks its current authoritative usage export');
    return { attempts: null, usage: unavailableNativeUsage(), evidence: { verified: false,
      source: 'single-usage-authority', reason: 'current-export-unavailable', priorExportsVerified: exports.size } };
  }
  if (canonical(current) !== canonical(exported.descriptor)) throw new Error('Native usage metadata differs from its sealed export event');
  const snapshot = exported.snapshot;
  const reservations = new Map<string, Record<string, unknown>>();
  const terminal = new Map<string, Record<string, unknown>>();
  let generation = 0;
  for (const event of events) {
    if (!['run_started', 'run_resumed', 'model_attempt_reserved', 'codex_terminal_usage_observed'].includes(event.kind)) continue;
    const data = object(JSON.parse(event.data));
    if (event.kind === 'run_started' || event.kind === 'run_resumed') generation = Number(data.generation);
    if (event.kind === 'model_attempt_reserved') {
      const a = object(data.attribution);
      if (data.source !== 'single-usage-authority' || typeof data.id !== 'string' || reservations.has(data.id) ||
          data.generation !== generation || a.runGeneration !== generation) throw new Error('Invalid native physical reservation link');
      reservations.set(data.id, data);
    }
    if (event.kind === 'codex_terminal_usage_observed') {
      if (typeof data.attemptId !== 'string' || terminal.has(data.attemptId) || !reservations.has(data.attemptId)) {
        throw new Error('Invalid or duplicate native terminal usage observation');
      }
      terminal.set(data.attemptId, data);
    }
  }
  if (reservations.size !== snapshot.attempts.length) throw new Error('Authority attempts and execution-time admission links differ');
  let currentGenerationAttempts = 0;
  let unresolved = false;
  for (const row of snapshot.attempts) {
    const metadata = object(JSON.parse(row.metadata));
    const attribution = object(metadata.attribution);
    if (attribution.runGeneration === snapshot.generation) currentGenerationAttempts++;
    if (row.state !== 'settled') unresolved = true;
    const admission = reservations.get(row.id);
    if (!admission || admission.model !== metadata.model || admission.purpose !== metadata.purpose ||
        admission.inputTokens !== metadata.inputTokens || admission.outputTokens !== metadata.outputTokens ||
        canonical(admission.attribution) !== canonical(attribution) || admission.transport !== metadata.transport) {
      throw new Error('Native attempt differs from its execution-time authority link');
    }
    if (row.input_tokens !== null || row.output_tokens !== null) {
      const observed = terminal.get(row.id);
      if (!observed || observed.inputTokens !== row.input_tokens || observed.outputTokens !== row.output_tokens) {
        throw new Error('Charged native usage lacks its physical terminal observation');
      }
    }
  }
  if (meta.status === 'completed' && (currentGenerationAttempts === 0 || unresolved)) {
    throw new Error('Completed native research lacks fully reconciled current-generation inference');
  }
  return { attempts: snapshot.attempts, usage: summarizeModelAttempts(snapshot.attempts), evidence: {
    verified: true, source: snapshot.source, authorityId: snapshot.authorityId,
    artifact: current.path, sha256: current.sha256, secondReservation: false, liveAuthorityRequeried: false,
    assurance: 'sealed-host-observed-authority-records-not-a-signature-or-independent-provider-attestation',
    terminalObservationsWithoutAuthoritativeSettlement: snapshot.attempts.filter(row => row.input_tokens === null && terminal.has(row.id)).map(row => ({
      attemptId: row.id, inputTokens: terminal.get(row.id)!.inputTokens, outputTokens: terminal.get(row.id)!.outputTokens,
      authorityReservationStillHeld: true,
    })),
  } };
}

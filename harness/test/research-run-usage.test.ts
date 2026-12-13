import { expect, test } from 'bun:test';
import { Database } from 'bun:sqlite';
import { randomUUID } from 'node:crypto';
import { ModelLedger, modelUsage, validateModelRunSnapshot, type ModelLedgerStore, type ModelRunGrant } from '../src/model-ledger';
import { newId } from '../src/paths';

function fixture() {
  const db = new Database(':memory:');
  db.exec('CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT); CREATE TABLE model_attempts(id TEXT PRIMARY KEY,state TEXT,reserved_tokens INTEGER,reserved_cost REAL,input_tokens INTEGER,output_tokens INTEGER,cost REAL,metadata TEXT)');
  const store: ModelLedgerStore = { db, generation: 1,
    get: key => (db.query('SELECT value FROM meta WHERE key=?').get(key) as { value: string } | null)?.value ?? null,
    set: (key, value) => { db.query('INSERT INTO meta VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run(key, value); },
    event: () => {} };
  const ledger = new ModelLedger(store, { maxRequests: 10, maxOutputTokens: 20, maxTotalTokens: 1000,
    pricing: { inputPerMillion: 1, outputPerMillion: 2 } });
  const grant: ModelRunGrant = { schemaVersion: 1, runId: newId('run'), chatId: 'operator', approvalId: newId('approval'),
    authProfileId: 'owned-fixture', authAccountTag: 'a'.repeat(64), configDigest: 'b'.repeat(64), approvedConfigDigest: 'c'.repeat(64),
    provider: 'openai-codex', model: 'gpt-6.1-sol', timeoutMs: 1000,
    budget: { maxRequests: 2, maxOutputTokens: 20, maxTotalTokens: 100 } };
  const input = (generation = 1) => ({ inputTokens: 40, outputTokens: 20, purpose: 'turn', model: grant.model,
    transport: 'injected-host-fixture' as const, attribution: { chatId: grant.chatId, runId: grant.runId, runGeneration: generation,
      provider: 'openai-codex', agentId: 'owned_generation', nativeInvocationId: randomUUID(),
      modelGrantRevision: 1, purposeSource: 'native-callsite' as const } });
  return { db, ledger, grant, input };
}

test('run reservations compete inside the same authority and release only actual unused tokens', async () => {
  const f = fixture();
  try {
    f.ledger.openRun(f.grant, 1);
    const results = await Promise.allSettled([Promise.resolve().then(() => f.ledger.reserve(f.input())), Promise.resolve().then(() => f.ledger.reserve(f.input()))]);
    const admitted = results.find((value): value is PromiseFulfilledResult<{ id: string }> => value.status === 'fulfilled');
    expect(results.map(value => value.status).sort()).toEqual(['fulfilled', 'rejected']);
    if (!admitted) throw new Error('Missing admitted attempt');
    f.ledger.settle(admitted.value.id, { inputTokens: 10, outputTokens: 5 });
    const second = f.ledger.reserve(f.input());
    expect(f.ledger.readRun(f.grant.runId, 1).attempts.map(row => row.id)).toEqual([admitted.value.id, second.id]);
    expect(modelUsage(f.db)).toMatchObject({ admittedAttempts: 2, observedInputTokens: 10, observedOutputTokens: 5, heldReservationTokens: 60, totalCostUsd: null });
    expect(f.db.query('SELECT reserved_cost,cost FROM model_attempts ORDER BY rowid').all()).toEqual([
      { reserved_cost: null, cost: null }, { reserved_cost: null, cost: null },
    ]);
  } finally { f.db.close(); }
});

test('closing and resuming a run neither resets its sublimit nor authorizes an old generation', () => {
  const f = fixture();
  try {
    f.ledger.openRun(f.grant, 1);
    const first = f.ledger.reserve(f.input()); f.ledger.settle(first.id, { inputTokens: 10, outputTokens: 5 });
    expect(() => f.ledger.openRun(f.grant, 2)).toThrow('closed');
    const closed = f.ledger.closeRun(f.grant.runId, 1);
    expect(closed.closed).toBe(true);
    expect(() => f.ledger.reserve(f.input())).toThrow('active');
    f.ledger.openRun(f.grant, 2);
    expect(() => f.ledger.reserve(f.input())).toThrow('generation');
    const second = f.ledger.reserve(f.input(2)); f.ledger.unreconciled(second.id, 'owned-lost-acknowledgement');
    f.ledger.closeRun(f.grant.runId, 2); f.ledger.openRun(f.grant, 3);
    expect(() => f.ledger.reserve(f.input(3))).toThrow('sublimit');
    expect(f.ledger.readRun(f.grant.runId, 3).attempts.map(row => row.id)).toEqual([first.id, second.id]);
    expect(f.ledger.heldReservations()).toMatchObject({ count: 1, tokens: 60 });
  } finally { f.db.close(); }
});

test('authority exports reject attribution laundering and preserve truthful provider overruns', () => {
  const f = fixture();
  try {
    f.ledger.openRun(f.grant, 1);
    expect(() => f.ledger.reserve({ ...f.input(), attribution: { ...f.input().attribution, runGeneration: undefined } })).toThrow('generation');
    const attempt = f.ledger.reserve(f.input());
    expect(() => f.ledger.settle(attempt.id, { inputTokens: 10, outputTokens: 21 })).toThrow('admitted bound');
    const snapshot = f.ledger.closeRun(f.grant.runId, 1);
    expect(snapshot.attempts[0]).toMatchObject({ state: 'unreconciled', input_tokens: 10, output_tokens: 21 });
    const forged = structuredClone(snapshot);
    forged.attempts[0].metadata = JSON.stringify({ ...JSON.parse(forged.attempts[0].metadata), attribution: { ...f.input().attribution, chatId: 'other' } });
    expect(() => validateModelRunSnapshot(forged)).toThrow('grant');
    expect(() => f.ledger.reserve(f.input())).toThrow('boundary violation');
  } finally { f.db.close(); }
});

test('a portable export cannot erase an outstanding reservation', () => {
  const f = fixture();
  try {
    f.ledger.openRun(f.grant, 1);
    f.ledger.reserve(f.input());
    const snapshot = f.ledger.closeRun(f.grant.runId, 1);
    const row = snapshot.attempts[0];
    if (!row) throw new Error('Missing real authority reservation');
    const forged = { ...snapshot, attempts: [{ ...row, reserved_tokens: 0 }] };
    expect(() => validateModelRunSnapshot(forged)).toThrow();
    expect(f.ledger.heldReservations()).toMatchObject({ count: 1, tokens: 60 });
    expect(validateModelRunSnapshot(snapshot)).toEqual(snapshot);
  } finally { f.db.close(); }
});

test('native export enums require their actual JSON string representation', () => {
  const f = fixture();
  try {
    f.ledger.openRun(f.grant, 1);
    f.ledger.reserve(f.input());
    const snapshot = f.ledger.closeRun(f.grant.runId, 1);
    const row = snapshot.attempts[0];
    if (!row) throw new Error('Missing real authority reservation');
    const metadata = JSON.parse(row.metadata) as Record<string, unknown>;
    const attribution = metadata.attribution as Record<string, unknown>;
    const forged = [
      { ...snapshot, attempts: [{ ...row, state: [row.state] }] },
      { ...snapshot, attempts: [{ ...row, metadata: JSON.stringify({ ...metadata, transport: [metadata.transport] }) }] },
      { ...snapshot, attempts: [{ ...row, metadata: JSON.stringify({ ...metadata,
        attribution: { ...attribution, purposeSource: [attribution.purposeSource] } }) }] },
    ];
    for (const value of forged) expect(() => validateModelRunSnapshot(value)).toThrow();
    expect(validateModelRunSnapshot(snapshot)).toEqual(snapshot);
  } finally { f.db.close(); }
});

import { afterEach, expect, test } from 'bun:test';
import { rejects } from 'node:assert/strict';
import { createServer, type ServerResponse } from 'node:http';
import { streamSimple } from '@oh-my-pi/pi-ai';
import { CodexGateway } from '../src/codex-gateway';
import { modelHttpStream } from '../src/model-http-stream';
import { modelUsage } from '../src/model-ledger';
import { account, clearTransportOwners, dispatchTransportFixture, endpoint, fixtureAccountId, fixtureNativeKey, fixtureSessionId, model, nativeReply, runTransportFixture } from './helpers/codex-ownership';

afterEach(clearTransportOwners);
const input = () => ({ method: 'POST', headers: { 'content-type': 'application/json',
  authorization: `Bearer ${fixtureNativeKey}`, 'chatgpt-account-id': fixtureAccountId, session_id: fixtureSessionId },
  body: JSON.stringify({ model: model.id, stream: true, input: [] }) });
async function listen(handler: (response: ServerResponse) => void) {
  let requests = 0;
  const closed = Promise.withResolvers<void>();
  const server = createServer((request, response) => {
    requests++; request.resume(); response.on('close', () => closed.resolve()); handler(response);
  });
  const ready = Promise.withResolvers<void>();
  server.listen(0, '127.0.0.1', () => ready.resolve()); await ready.promise;
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Owned untyped-SSE listener missing');
  return { url: new URL(`http://127.0.0.1:${address.port}/responses`), closed: closed.promise,
    requests: () => requests, close() { server.closeAllConnections(); server.close(); } };
}

test('native SDK consumes a verified Codex stream without MIME metadata and settles one real fixture request', async () => {
  const a = account();
  const owned = await listen(response => response.end(': owned keepalive\n\n' + nativeReply()));
  let transportHadMime = true;
  const gateway = new CodexGateway(a, { fixtureTransport: async request => {
    const response = await modelHttpStream({ ...request, url: owned.url });
    transportHadMime = response.headers.has('content-type'); return response;
  } });
  const uninstall = gateway.install();
  try {
    const result = await runTransportFixture(gateway, () => streamSimple(model,
      { messages: [{ role: 'user', content: 'Owned ordinary message', timestamp: 1 }] },
      { apiKey: fixtureNativeKey, sessionId: fixtureSessionId }).result());
    expect(result.stopReason).toBe('stop');
    expect(result.content.filter(part => part.type === 'text').map(part => part.text).join('')).toBe('owned native reply');
    expect(transportHadMime).toBe(false);
    expect(owned.requests()).toBe(1);
    expect(modelUsage(a.db)).toMatchObject({ admittedAttempts: 1, observedInputTokens: 20, observedOutputTokens: 10, heldReservationTokens: 0 });
  } finally { uninstall(); owned.close(); a.close(); }
});

test('untyped markup reaches neither the native consumer nor a fabricated usage settlement', async () => {
  const a = account();
  const owned = await listen(response => response.end('<html>owned non-SSE response</html>'));
  const gateway = new CodexGateway(a, { fixtureTransport: request => modelHttpStream({ ...request, url: owned.url }) });
  try {
    const response = await dispatchTransportFixture(gateway, model, endpoint, input());
    const reader = response.body!.getReader();
    await rejects(reader.read());
    await owned.closed;
    expect(owned.requests()).toBe(1);
    expect(a.db.query('SELECT state,input_tokens,output_tokens FROM model_attempts').get()).toEqual({ state: 'unreconciled', input_tokens: null, output_tokens: null });
    expect(a.ledger.heldReservations().count).toBe(1);
    expect(modelUsage(a.db).totalCostUsd).toBeNull();
  } finally { owned.close(); a.close(); }
});

test('an undeclared SSE prelude cannot buffer beyond its independent admission ceiling', async () => {
  const a = account();
  const comments = (':' + 'x'.repeat(62) + '\n\n').repeat(17000);
  const owned = await listen(response => response.end(comments));
  const gateway = new CodexGateway(a, { fixtureTransport: request => modelHttpStream({ ...request, url: owned.url }) });
  try {
    const response = await dispatchTransportFixture(gateway, model, endpoint, input());
    await rejects(response.body!.getReader().read());
    await owned.closed;
    expect(owned.requests()).toBe(1);
    expect(a.db.query('SELECT state,input_tokens,output_tokens FROM model_attempts').get()).toEqual({ state: 'unreconciled', input_tokens: null, output_tokens: null });
    expect(a.ledger.heldReservations().count).toBe(1);
  } finally { owned.close(); a.close(); }
});

test('cancelling a comment-only untyped stream closes its socket without exposing a prelude', async () => {
  const a = account();
  const written = Promise.withResolvers<void>();
  const owned = await listen(response => { response.write(': owned pending prelude\n\n'); written.resolve(); });
  const abort = new AbortController();
  const gateway = new CodexGateway(a, { fixtureTransport: request => modelHttpStream({ ...request, url: owned.url }) });
  try {
    const response = await dispatchTransportFixture(gateway, model, endpoint, { ...input(), signal: abort.signal });
    const pending = response.body!.getReader().read();
    await written.promise;
    abort.abort();
    await rejects(pending);
    await owned.closed;
    expect(owned.requests()).toBe(1);
    expect(a.db.query('SELECT state,input_tokens,output_tokens FROM model_attempts').get()).toEqual({ state: 'unreconciled', input_tokens: null, output_tokens: null });
    expect(a.ledger.heldReservations().count).toBe(1);
  } finally { owned.close(); a.close(); }
});

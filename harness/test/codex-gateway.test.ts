import { afterEach, expect, test } from "bun:test";
import { createServer } from "node:http";
import { streamSimple } from "@oh-my-pi/pi-ai";
import { transportFetch } from "@oh-my-pi/pi-ai/utils/transport-fetch";
import { buildCompactionV2Request, requestCompactionV2Streaming, requestOpenAiRemoteCompaction, requestRemoteCompaction } from "@oh-my-pi/pi-agent-core/compaction/openai";
import { CodexGateway, type CodexGatewayOptions } from "../src/codex-gateway";
import { modelUsage } from "../src/model-ledger";
import { modelHttpStream } from "../src/model-http-stream";
import { account, clearTransportOwners, dispatchTransportFixture, endpoint, fixtureNativeKey, fixtureSessionId, model, nativeReply, runTransportFixture, terminal } from "./helpers/codex-ownership";

afterEach(clearTransportOwners);
function init(extra: Record<string, unknown> = {}, signal?: AbortSignal): RequestInit {
  return { method: "POST", headers: { "content-type": "application/json", authorization: "Bearer owned-oauth-secret", "chatgpt-account-id": "owned-account-secret", session_id: "session_owned" },
    body: JSON.stringify({ model: model.id, stream: true, input: [{ role: "user", content: "owned-private-prompt" }], ...extra }), signal };
}
function fixture(text = terminal(), status = 200): CodexGatewayOptions {
  return { fixtureTransport: async () => new Response(text, { status, headers: { "content-type": "text/event-stream" } }) };
}


test("concurrent sessions cannot dispatch sockets against the same remaining shared reservation", async () => {
  const a = account({ maxTotalTokens: 2400 });
  let sockets = 0;
  const server = createServer((_request, response) => { sockets++; response.writeHead(200, { "content-type": "text/event-stream" }); response.write(": open\n\n"); });
  const listening = Promise.withResolvers<void>();
  server.listen(0, "127.0.0.1", () => listening.resolve()); await listening.promise;
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Missing owned fixture");
  const options: CodexGatewayOptions = { fixtureTransport: request => modelHttpStream({ ...request, url: new URL(`http://127.0.0.1:${address.port}/responses`) }) };
  try {
    const results = await Promise.allSettled([dispatchTransportFixture(new CodexGateway(a, options), model, endpoint, init()), dispatchTransportFixture(new CodexGateway(a, options), model, endpoint, init())]);
    expect(results.filter(result => result.status === "fulfilled")).toHaveLength(1);
    expect(results.filter(result => result.status === "rejected")).toHaveLength(1);
    expect(sockets).toBe(1);
    for (const result of results) if (result.status === "fulfilled") await result.value.body!.cancel();
    expect(a.ledger.heldReservations().count).toBe(1);
  } finally { server.closeAllConnections(); server.close(); a.close(); }
});

test("native streaming parser and stamped caller fetch use one admitted physical attempt", async () => {
  const a = account(); let callerFetches = 0;
  const gateway = new CodexGateway(a, fixture(nativeReply()));
  const dispose = gateway.install();
  try {
    const caller = transportFetch(model, async () => { callerFetches++; throw new Error("Unapproved caller transport"); });
    const result = await runTransportFixture(gateway, () => streamSimple(model, { messages: [{ role: "user", content: "Owned native input", timestamp: 1 }] },
      { apiKey: fixtureNativeKey, fetch: caller, sessionId: "session_owned" }).result());
    expect(result.stopReason).toBe("stop");
    expect(result.content.filter(part => part.type === "text").map(part => part.text).join("")).toBe("owned native reply");
    expect(callerFetches).toBe(0);
    expect(modelUsage(a.db)).toMatchObject({ admittedAttempts: 1, observedInputTokens: 20, observedOutputTokens: 10, heldReservationTokens: 0 });
  } finally { dispose(); a.close(); }
});

test("native remote compaction cannot bypass managed provider admission", async () => {
  const a = account();
  let unauthorizedFetches = 0;
  const gateway = new CodexGateway(a, fixture());
  const dispose = gateway.install();
  const unapproved = async () => { unauthorizedFetches++; return new Response('{"summary":"unapproved"}'); };
  try {
    await expect(runTransportFixture(gateway, () => requestRemoteCompaction("http://127.0.0.1:9/summarize",
      { systemPrompt: "Owned instruction", prompt: "Owned conversation", maxTokens: 50 }, undefined, { fetch: unapproved }))).rejects.toThrow("attributed model");
    await expect(runTransportFixture(gateway, () => requestRemoteCompaction("http://127.0.0.1:9/chat/completions",
      { systemPrompt: "Owned instruction", prompt: "Owned conversation", maxTokens: 50 }, undefined, { model, fetch: unapproved }))).rejects.toThrow("endpoint");
    await expect(runTransportFixture(gateway, () => requestOpenAiRemoteCompaction({ ...model, remoteCompaction: { enabled: true, endpoint: "http://127.0.0.1:9/responses/compact" } },
      "owned-fixture-key", [{ type: "message", role: "user", content: [{ type: "input_text", text: "Owned conversation" }] }],
      "Owned instruction", undefined, { fetch: unapproved }))).rejects.toThrow("endpoint");
    expect(unauthorizedFetches).toBe(0);
    expect(modelUsage(a.db).admittedAttempts).toBe(0);
  } finally { dispose(); a.close(); }
});

test("native V2 compaction default and explicit official transports share physical accounting", async () => {
  const a = account(); let callerFetches = 0;
  const compactItem = { id: "cmp_owned", type: "compaction", encrypted_content: "owned-encrypted-fixture" };
  const wire = `data: ${JSON.stringify({ type: "response.output_item.done", output_index: 0, item: compactItem })}\n\n${terminal()}`;
  const gateway = new CodexGateway(a, fixture(wire));
  const dispose = gateway.install();
  try {
    for (const remoteCompaction of [undefined, { v2Endpoint: endpoint }, { streamingEndpoint: endpoint }, { v2Endpoint: "" }]) {
      const selected = { ...model, remoteCompaction };
      const request = buildCompactionV2Request(selected, [{ type: "message", role: "user", content: [{ type: "input_text", text: "Owned conversation" }] }],
        "Owned compaction instruction", { sessionId: "session_owned" });
      const result = await runTransportFixture(gateway, () => requestCompactionV2Streaming(selected, fixtureNativeKey, request, undefined,
        { fetch: async () => { callerFetches++; throw new Error("Unapproved caller transport"); } }));
      expect(result.compactionItem).toEqual(compactItem);
    }
    expect(callerFetches).toBe(0);
    expect(modelUsage(a.db)).toMatchObject({ admittedAttempts: 4, observedInputTokens: 80, observedOutputTokens: 40, heldReservationTokens: 0 });
    const unsupported = { ...model, remoteCompaction: { v2Endpoint: "http://127.0.0.1:9/responses" } };
    await expect(runTransportFixture(gateway, () => requestCompactionV2Streaming(unsupported, fixtureNativeKey,
      buildCompactionV2Request(unsupported, [], "Owned instruction"), undefined,
      { fetch: async () => { callerFetches++; throw new Error("Unapproved caller transport"); } }))).rejects.toThrow("endpoint");
    expect(callerFetches).toBe(0);
    expect(modelUsage(a.db).admittedAttempts).toBe(4);
  } finally { dispose(); a.close(); }
});

test("provider totals include cached input and reasoning once; subscription pricing stays unknown", async () => {
  const a = account();
  try {
    await (await dispatchTransportFixture(new CodexGateway(a, fixture()), model, endpoint, init())).text();
    expect(modelUsage(a.db)).toMatchObject({ admittedAttempts: 1, observedInputTokens: 20, observedOutputTokens: 10, heldReservationTokens: 0, totalCostUsd: null, costCertainty: "unknown-price-or-usage" });
    const durable = JSON.stringify({ events: a.events, rows: a.db.query("SELECT * FROM model_attempts").all() });
    for (const secret of ["owned-oauth-secret", "owned-account-secret", "owned-private-prompt", "authorization", "max_output_tokens"]) expect(durable).not.toContain(secret);
    expect(durable).toContain('"hardOutputTokenLimit":false');
    expect(durable).toContain('"transport":"injected-host-fixture"');
  } finally { a.close(); }
});

test("terminal usage is parsed incrementally across UTF8, CRLF and JSON boundaries", async () => {
  const a = account();
  const text = `data: ${JSON.stringify({ type: "response.output_text.delta", delta: "ş🔒" })}\r\n\r\n${terminal().replaceAll("\n", "\r\n")}`;
  const bytes = Buffer.from(text);
  const options: CodexGatewayOptions = { fixtureTransport: async () => new Response(new ReadableStream<Uint8Array>({
    start(controller) { for (let index = 0; index < bytes.length; index++) controller.enqueue(bytes.subarray(index, index + 1)); controller.close(); },
  }), { headers: { "content-type": "text/event-stream" } }) };
  try {
    const result = await dispatchTransportFixture(new CodexGateway(a, options), model, endpoint, init());
    expect(await result.text()).toBe(text);
    expect(modelUsage(a.db).observedOutputTokens).toBe(10);
  } finally { a.close(); }
});

test("real streamed socket chunks reach consumers before terminal usage arrives", async () => {
  const a = account(); const release = Promise.withResolvers<void>();
  const first = `data: ${JSON.stringify({ type: "response.output_text.delta", delta: "first" })}\n\n`;
  const server = createServer((_request, response) => { response.writeHead(200, { "content-type": "text/event-stream" }); response.write(first); void release.promise.then(() => response.end(terminal())); });
  const ready = Promise.withResolvers<void>(); server.listen(0, "127.0.0.1", () => ready.resolve()); await ready.promise;
  const address = server.address(); if (!address || typeof address === "string") throw new Error("No fixture port");
  const gateway = new CodexGateway(a, { fixtureTransport: request => modelHttpStream({ ...request, url: new URL(`http://127.0.0.1:${address.port}/responses`) }) });
  try {
    const result = await dispatchTransportFixture(gateway, model, endpoint, init()); const reader = result.body!.getReader();
    expect(new TextDecoder().decode((await reader.read()).value)).toBe(first);
    expect(modelUsage(a.db).usageCertainty).toBe("partial-or-unknown");
    release.resolve(); while (!(await reader.read()).done) { /* Drain real socket to clean EOF. */ }
    expect(modelUsage(a.db).observedOutputTokens).toBe(10);
  } finally { release.resolve(); server.closeAllConnections(); server.close(); a.close(); }
});

test("redirects, HTTP failures and each explicit retry retain separate physical reservations", async () => {
  const a = account(); let calls = 0;
  const gateway = new CodexGateway(a, { fixtureTransport: async () => { calls++; return calls === 1 ? new Response("redirect", { status: 307, headers: { location: "https://unowned.invalid" } }) : calls === 2 ? new Response("rate limited", { status: 429 }) : new Response(terminal(), { headers: { "content-type": "text/event-stream" } }); } });
  try {
    const redirect = await dispatchTransportFixture(gateway, model, endpoint, init()); expect(redirect.status).toBe(307); expect(await redirect.text()).toBe("redirect");
    const retry = await dispatchTransportFixture(gateway, model, endpoint, init()); expect(retry.status).toBe(429); await retry.text();
    await (await dispatchTransportFixture(gateway, model, endpoint, init())).text();
    expect(calls).toBe(3);
    expect(modelUsage(a.db)).toMatchObject({ admittedAttempts: 3 });
    expect(a.db.query("SELECT state FROM model_attempts ORDER BY rowid").all()).toEqual([{ state: "unreconciled" }, { state: "unreconciled" }, { state: "settled" }]);
  } finally { a.close(); }
});

for (const [label, text] of [
  ["missing", 'data: {"type":"response.output_text.delta","delta":"partial"}\n\n'],
  ["unterminated", terminal().trimEnd()], ["malformed", "data: not-json\n\n"],
  ["incomplete", 'data: {"type":"response.incomplete","response":{"usage":{"input_tokens":0,"output_tokens":0}}}\n\n'],
  ["missing counts", 'data: {"type":"response.completed","response":{"usage":{}}}\n\n'],
  ["failed", 'data: {"type":"response.failed","response":{"usage":{"input_tokens":0,"output_tokens":0}}}\n\n'],
  ["oversize event", `data: ${"x".repeat(1024 * 1024)}\n\n`],
] as const) test(`${label} usage never releases an unknown reservation`, async () => {
  const a = account();
  try {
    const result = await dispatchTransportFixture(new CodexGateway(a, fixture(text)), model, endpoint, init());
    await expect(result.text()).rejects.toThrow();
    expect(a.ledger.heldReservations().count).toBe(1);
    expect(a.db.query("SELECT input_tokens,state FROM model_attempts").get()).toEqual({ input_tokens: null, state: "unreconciled" });
  } finally { a.close(); }
});

test("cancellation before terminal usage closes stream and retains reservation", async () => {
  const a = account(); let cancelled = false;
  const options: CodexGatewayOptions = { fixtureTransport: async () => new Response(new ReadableStream<Uint8Array>({
    start(controller) { controller.enqueue(Buffer.from('data: {"type":"response.created"}\n\n')); }, cancel() { cancelled = true; },
  }), { headers: { "content-type": "text/event-stream" } }) };
  try {
    const controller = new AbortController();
    const result = await dispatchTransportFixture(new CodexGateway(a, options), model, endpoint, init({}, controller.signal));
    const reader = result.body!.getReader(); await reader.read(); controller.abort();
    await expect(reader.read()).rejects.toThrow();
    expect(cancelled).toBe(true);
    expect(a.ledger.heldReservations().count).toBe(1);
    expect(a.db.query("SELECT state FROM model_attempts").get()).toEqual({ state: "unreconciled" });
  } finally { a.close(); }
});

test("observed output overrun is recorded and prevents all subsequent admission", async () => {
  const a = account(); let calls = 0;
  const gateway = new CodexGateway(a, { fixtureTransport: async () => { calls++; return new Response(terminal(20, 101), { headers: { "content-type": "text/event-stream" } }); } });
  try {
    await expect((await dispatchTransportFixture(gateway, model, endpoint, init())).text()).rejects.toThrow();
    await expect(dispatchTransportFixture(gateway, model, endpoint, init())).rejects.toThrow();
    expect(calls).toBe(1);
    expect(modelUsage(a.db).observedOutputTokens).toBe(101);
  } finally { a.close(); }
});

test("forged wire metadata cannot relabel admitted transport ownership or purpose", async () => {
  const a = account(); const gateway = new CodexGateway(a, fixture());
  try {
    await (await dispatchTransportFixture(gateway, model, endpoint, init({ client_metadata: { session_id: "child_owned", "x-codex-turn-metadata": JSON.stringify({ request_kind: "compaction", session_id: "child_owned", parent_thread_id: "parent_owned", parent_turn_id: "turn_parent" }) } }))).text();
    await (await dispatchTransportFixture(gateway, model, endpoint, init())).text();
    const attempts = a.events.filter(event => event.kind === "codex_physical_attempt").map(event => event.data);
    expect(attempts[0]).toMatchObject({ sessionId: fixtureSessionId, parentSessionId: null, requestKind: "unknown", purposeSource: "unknown" });
    expect(attempts[1]).toMatchObject({ sessionId: fixtureSessionId, requestKind: "unknown" });
  } finally { a.close(); }
});

test("untrusted origins, control endpoints and compressed/unsupported inputs fail before reservation", async () => {
  const a = account(); let calls = 0;
  const gateway = new CodexGateway(a, { fixtureTransport: async () => { calls++; throw new Error("must not dispatch"); } });
  try {
    for (const url of ["https://unowned.invalid/backend-api/codex/responses", `${endpoint}/compact`, `${endpoint}?q=x`, endpoint.replace("https://", "https://user:secret@")]) await expect(dispatchTransportFixture(gateway, model, url, init())).rejects.toThrow();
    await expect(dispatchTransportFixture(gateway, { ...model, baseUrl: "https://unowned.invalid" }, endpoint, init())).rejects.toThrow();
    await expect(dispatchTransportFixture(gateway, { ...model, provider: "openai" }, endpoint, init())).rejects.toThrow();
    await expect(dispatchTransportFixture(gateway, model, endpoint, { ...init(), headers: { "content-type": "application/json", "content-encoding": "gzip" } })).rejects.toThrow();
    await expect(dispatchTransportFixture(gateway, model, endpoint, { ...init(), body: new Blob(["{}"] ) })).rejects.toThrow();
    await expect(dispatchTransportFixture(gateway, model, endpoint, init({ stream: false }))).rejects.toThrow();
    expect(calls).toBe(0); expect(modelUsage(a.db).admittedAttempts).toBe(0);
  } finally { a.close(); }
});

test("gateway deadline bounds even an unresponsive injected host transport", async () => {
  const a = account();
  const pending = Promise.withResolvers<Response>();
  const lateProducerClosed = Promise.withResolvers<void>();
  let signal: AbortSignal | undefined;
  try {
    const gateway = new CodexGateway(a, { timeoutMs: 30, fixtureTransport: async request => { signal = request.signal; return pending.promise; } });
    await expect(dispatchTransportFixture(gateway, model, endpoint, init())).rejects.toThrow();
    expect(signal?.aborted).toBe(true);
    expect(a.db.query("SELECT state FROM model_attempts").get()).toEqual({ state: "unreconciled" });
    expect(a.ledger.heldReservations().count).toBe(1);
  } finally {
    pending.resolve(new Response(new ReadableStream<Uint8Array>({ cancel() { lateProducerClosed.resolve(); } })));
    try { await lateProducerClosed.promise; } finally { a.close(); }
  }
});

test("aborted admission consumes no request budget and dispatches no transport", async () => {
  const a = account(); let calls = 0;
  try {
    const gateway = new CodexGateway(a, { fixtureTransport: async () => { calls++; return new Response(null); } });
    await expect(dispatchTransportFixture(gateway, model, endpoint, init({}, AbortSignal.abort()))).rejects.toThrow();
    expect(calls).toBe(0);
    expect(modelUsage(a.db).admittedAttempts).toBe(0);
  } finally { a.close(); }
});

test("owned socket terminal report settles before forwarding, without EOF, and survives consumer cancellation", async () => {
  const a = account();
  const reserveEntered = Promise.withResolvers<void>(), reserveRelease = Promise.withResolvers<void>();
  const settleEntered = Promise.withResolvers<void>(), settleRelease = Promise.withResolvers<void>();
  const socketClosed = Promise.withResolvers<void>();
  let socketCalls = 0, terminalDelivered = false;
  const server = createServer((_request, response) => {
    socketCalls++;
    response.writeHead(200, { "content-type": "text/event-stream" });
    response.write(terminal()); // Deliberately never end: native consumers may stop at this frame.
    response.on("close", () => socketClosed.resolve());
  });
  const ready = Promise.withResolvers<void>(); server.listen(0, "127.0.0.1", () => ready.resolve()); await ready.promise;
  const address = server.address(); if (!address || typeof address === "string") throw new Error("No fixture port");
  const gateway = new CodexGateway({ config: { budget: a.config.budget }, event: a.event, ledger: {
    reserve: async input => { reserveEntered.resolve(); await reserveRelease.promise; return a.ledger.reserve(input); },
    settle: async (id, usage) => { settleEntered.resolve(); await settleRelease.promise; a.ledger.settle(id, usage); },
    unreconciled: async (id, reason, detail) => { a.ledger.unreconciled(id, reason, detail); },
    stateOf: async id => a.ledger.stateOf(id),
  } }, { fixtureTransport: request => modelHttpStream({ ...request, url: new URL(`http://127.0.0.1:${address.port}/responses`) }) });
  try {
    const pending = dispatchTransportFixture(gateway, model, endpoint, init());
    await reserveEntered.promise;
    expect(socketCalls).toBe(0);
    reserveRelease.resolve();
    const result = await pending;
    const reader = result.body!.getReader();
    const read = reader.read().then(part => { terminalDelivered = true; return part; });
    await settleEntered.promise;
    expect(terminalDelivered).toBe(false);
    expect(a.db.query("SELECT state FROM model_attempts").get()).toEqual({ state: "reserved" });
    settleRelease.resolve();
    expect(new TextDecoder().decode((await read).value)).toBe(terminal());
    expect(a.db.query("SELECT state FROM model_attempts").get()).toEqual({ state: "settled" });
    await reader.cancel();
    await socketClosed.promise;
    expect(modelUsage(a.db)).toMatchObject({ admittedAttempts: 1, observedInputTokens: 20, observedOutputTokens: 10, heldReservationTokens: 0 });
    expect(a.events.find(event => event.kind === "codex_terminal_usage_observed")?.data).toMatchObject({
      usageCertainty: "provider-reported-terminal-event", responseBodyCompleteness: "not-established",
    });
  } finally {
    reserveRelease.resolve(); settleRelease.resolve();
    server.closeAllConnections(); server.close(); a.close();
  }
});

test("malformed trailing stream evidence cannot erase an already observed terminal usage report", async () => {
  const a = account();
  try {
    const result = await dispatchTransportFixture(new CodexGateway(a, fixture(`${terminal()}data: invalid-json\n\n`)), model, endpoint, init());
    await expect(result.text()).rejects.toThrow();
    expect(modelUsage(a.db)).toMatchObject({ observedInputTokens: 20, observedOutputTokens: 10, heldReservationTokens: 0 });
    expect(a.events.find(event => event.kind === "codex_response_stream_error_after_usage")?.data).toMatchObject({
      usageCertainty: "provider-reported-terminal-event", responseBodyCompleteness: "invalid-or-incomplete",
    });
  } finally { a.close(); }
});

test("asynchronous settlement transport failure stays held, records a safe error, and blocks future sockets", async () => {
  const a = account(); let socketCalls = 0;
  const gateway = new CodexGateway({ config: { budget: a.config.budget }, event: a.event, ledger: {
    reserve: async input => a.ledger.reserve(input),
    settle: async () => { throw new Error("owned-private-remote-credential"); },
    unreconciled: async (id, reason, detail) => { a.ledger.unreconciled(id, reason, detail); },
    stateOf: async id => a.ledger.stateOf(id),
  } }, { fixtureTransport: async () => { socketCalls++; return new Response(terminal(), { headers: { "content-type": "text/event-stream" } }); } });
  try {
    await expect((await dispatchTransportFixture(gateway, model, endpoint, init())).text()).rejects.toThrow();
    await expect(dispatchTransportFixture(gateway, model, endpoint, init())).rejects.toThrow();
    expect(socketCalls).toBe(1);
    expect(a.ledger.heldReservations().count).toBe(1);
    expect(a.db.query("SELECT state,input_tokens FROM model_attempts").get()).toEqual({ state: "reserved", input_tokens: null });
    expect(a.events.find(event => event.kind === "codex_usage_authority_error")?.data).toMatchObject({ operation: "settle", furtherAdmissionClosed: true });
    expect(JSON.stringify(a.events)).not.toContain("owned-private-remote-credential");
  } finally { a.close(); }
});

test("asynchronous unknown-usage reconciliation failure is handled and never settles missing usage as zero", async () => {
  const a = account();
  const gateway = new CodexGateway({ config: { budget: a.config.budget }, event: a.event, ledger: {
    reserve: async input => a.ledger.reserve(input),
    settle: async (id, usage) => { a.ledger.settle(id, usage); },
    unreconciled: async () => { throw new Error("owned-private-remote-detail"); },
    stateOf: async id => a.ledger.stateOf(id),
  } }, fixture('data: {"type":"response.created"}\n\n'));
  try {
    await expect((await dispatchTransportFixture(gateway, model, endpoint, init())).text()).rejects.toThrow();
    expect(a.ledger.heldReservations().count).toBe(1);
    expect(a.db.query("SELECT state,input_tokens,output_tokens FROM model_attempts").get()).toEqual({ state: "reserved", input_tokens: null, output_tokens: null });
    await expect(dispatchTransportFixture(gateway, model, endpoint, init())).rejects.toThrow();
    expect(a.events.find(event => event.kind === "codex_usage_authority_error")?.data).toMatchObject({ operation: "unreconciled", furtherAdmissionClosed: true });
    expect(JSON.stringify(a.events)).not.toContain("owned-private-remote-detail");
  } finally { a.close(); }
});

for (const [label, headers, reason] of [
  ["non-SSE content", { "content-type": "text/html" }, "unsupported_response_content_type"],
  ["encoded SSE", { "content-type": "text/event-stream", "content-encoding": "gzip" }, "unsupported_response_encoding"],
] as const) {
  test(`rejected owned ${label} closes its socket and retains unknown usage with its specific cause`, async () => {
    const a = account();
    const socketClosed = Promise.withResolvers<void>();
    let physical = 0;
    const server = createServer((request, response) => {
      physical++;
      request.resume();
      response.writeHead(200, headers);
      response.write("owned unsupported representation");
      response.on("close", () => socketClosed.resolve());
    });
    const ready = Promise.withResolvers<void>();
    server.listen(0, "127.0.0.1", () => ready.resolve());
    await ready.promise;
    const address = server.address();
    if (!address || typeof address === "string") throw new Error("No owned representation-test listener");
    const gateway = new CodexGateway(a, { fixtureTransport: request => modelHttpStream({
      ...request, url: new URL(`http://127.0.0.1:${address.port}/responses`),
    }) });
    try {
      await expect(dispatchTransportFixture(gateway, model, endpoint, init())).rejects.toThrow();
      await socketClosed.promise;
      expect(physical).toBe(1);
      const rows = a.db.query("SELECT state,reserved_tokens,input_tokens,output_tokens,metadata FROM model_attempts").all() as {
        state: string; reserved_tokens: number; input_tokens: number | null; output_tokens: number | null; metadata: string;
      }[];
      expect(rows).toHaveLength(1);
      const row = rows[0]!;
      expect(row.state).toBe("unreconciled");
      expect(row.input_tokens).toBeNull();
      expect(row.output_tokens).toBeNull();
      expect(JSON.parse(row.metadata).unreconciledReason).toBe(reason);
      expect(a.ledger.heldReservations()).toMatchObject({ count: 1, tokens: row.reserved_tokens, cost: null });
      expect(row.reserved_tokens).toBeGreaterThan(0);
      expect(modelUsage(a.db)).toMatchObject({ usageCertainty: "partial-or-unknown", totalCostUsd: null });
    } finally {
      server.closeAllConnections();
      server.close();
      a.close();
    }
  }, 10000);
}

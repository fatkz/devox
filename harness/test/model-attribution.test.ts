import { expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import type { Api, Model } from "@oh-my-pi/pi-ai";
import { runNativeInference } from "@oh-my-pi/pi-ai/utils/inference-context";
import { CodexGateway } from "../src/codex-gateway";
import type { ModelLedger, ModelUsageAuthority } from "../src/model-ledger";
import { ModelAdmissionError, modelUsage } from "../src/model-ledger";
import { modelHttpStream } from "../src/model-http-stream";
import type { ModelBudget } from "../src/types";
import { account, endpoint, fixtureAccountId, fixtureNativeKey, model, object, terminal } from "./helpers/codex-ownership";

function request(extra: Record<string, unknown> = {}, accountId = fixtureAccountId): RequestInit {
  return { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${fixtureNativeKey}`, "chatgpt-account-id": accountId },
    body: JSON.stringify({ model: model.id, stream: true, input: [{ role: "user", content: "owned attribution input" }], ...extra }) };
}
async function fixture(budget: Partial<ModelBudget> = {}, authority?: (ledger: ModelLedger) => ModelUsageAuthority) {
  const a = account(budget);
  let calls = 0;
  const server = createServer((_request, response) => {
    calls++;
    response.writeHead(200, { "content-type": "text/event-stream" });
    response.end(terminal());
  });
  const ready = Promise.withResolvers<void>();
  server.once("error", ready.reject);
  server.listen(0, "127.0.0.1", ready.resolve);
  try { await ready.promise; } catch (error) { a.close(); throw error; }
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Missing owned attribution socket");
  const gateway = new CodexGateway({ config: a.config, ledger: authority ? authority(a.ledger) : a.ledger, event: a.event }, {
    fixtureTransport: input => modelHttpStream({ ...input, url: new URL(`http://127.0.0.1:${address.port}/responses`) }),
  });
  return { a, gateway, calls: () => calls, async close() {
    const closed = Promise.withResolvers<void>();
    server.close(error => error ? closed.reject(error) : closed.resolve());
    try { await closed.promise; } finally { a.close(); }
  } };
}
function bind(gateway: CodexGateway, selection: { model?: Model<Api>; accountId?: string }) {
  const generation = Object.freeze({});
  const sessionId = randomUUID();
  let live = true;
  const lease = gateway.attribution.issueRoot({
    agentId: "Main", chatId: sessionId, ...selection,
    isCurrent: value => value === generation,
    canDispatch: value => live && value === generation,
  });
  const owner = lease.bind({ agentId: "Main", sessionId, generation });
  return { generation, sessionId, lease, owner, markDisposed: () => { live = false; } };
}

function delayedAuthority(entered: ReturnType<typeof Promise.withResolvers<void>>, release: ReturnType<typeof Promise.withResolvers<void>>) {
  return (ledger: ModelLedger): ModelUsageAuthority => ({
    reserve: async input => { const reserved = ledger.reserve(input); entered.resolve(); await release.promise; return reserved; },
    settle: (id, usage) => ledger.settle(id, usage),
    unreconciled: (id, reason, detail) => ledger.unreconciled(id, reason, detail),
    stateOf: id => ledger.stateOf(id),
  });
}

test("wire labels and an arbitrary ALS object cannot manufacture native ownership", async () => {
  const f = await fixture();
  const forged = request({ client_metadata: { session_id: "borrowed", "x-codex-turn-metadata": JSON.stringify({ request_kind: "compaction", session_id: "borrowed" }) } });
  try {
    await expect(f.gateway.dispatch(model, endpoint, forged)).rejects.toThrow("admitted native session owner");
    await expect(runNativeInference(Object.freeze({}), "turn", () => f.gateway.dispatch(model, endpoint, forged))).rejects.toThrow("admitted native session owner");
    expect(f.calls()).toBe(0);
    expect(modelUsage(f.a.db).admittedAttempts).toBe(0);
  } finally { await f.close(); }
});

test("setup has no inference grant until the actual model and account are authorized", async () => {
  const f = await fixture();
  const root = bind(f.gateway, {});
  const send = (selected = model, init = request()) => runNativeInference(root.lease.bind({ agentId: "Main", sessionId: root.sessionId, generation: root.generation }), "turn", () => f.gateway.dispatch(selected, endpoint, init));
  try {
    await expect(send()).rejects.toThrow("operator-admitted inference model");
    root.lease.authorizeModel(model);
    await expect(send()).rejects.toThrow("unapproved Codex account");
    root.lease.authorizeAccount(fixtureAccountId);
    await expect(send({ ...model, id: "unapproved-model" })).rejects.toThrow("unapproved model");
    await expect(send(model, request({ model: "unapproved-wire-model" }))).rejects.toThrow("unapproved model");
    await expect(send(model, request({}, "another-owned-account"))).rejects.toThrow("unapproved Codex account");
    expect(f.calls()).toBe(0);
    expect(modelUsage(f.a.db).admittedAttempts).toBe(0);
    expect(await (await send()).text()).toBe(terminal());
    expect(f.calls()).toBe(1);
    expect(modelUsage(f.a.db)).toMatchObject({ admittedAttempts: 1, observedInputTokens: 20, observedOutputTokens: 10, heldReservationTokens: 0, totalCostUsd: null });
  } finally { root.lease.close(); await f.close(); }
});

test("account revocation during asynchronous reserve prevents the socket and keeps its real held attempt", async () => {
  const entered = Promise.withResolvers<void>(), release = Promise.withResolvers<void>();
  const f = await fixture({ maxRequests: 1 }, delayedAuthority(entered, release));
  const root = bind(f.gateway, { model, accountId: fixtureAccountId });
  const pending = runNativeInference(root.owner, "turn", () => f.gateway.dispatch(model, endpoint, request()));
  void pending.catch(() => {});
  try {
    await entered.promise;
    expect(f.a.rows().map(row => row.state)).toEqual(["reserved"]);
    root.lease.authorizeAccount(undefined);
    release.resolve();
    await expect(pending).rejects.toBeInstanceOf(Error);
    expect(f.calls()).toBe(0);
    expect(f.a.rows().map(row => ({ state: row.state, input: row.input_tokens, output: row.output_tokens }))).toEqual([{ state: "unreconciled", input: null, output: null }]);
    expect(f.a.ledger.heldReservations().count).toBe(1);
    root.lease.authorizeAccount(fixtureAccountId);
    const reauthorized = root.lease.bind({ agentId: "Main", sessionId: root.sessionId, generation: root.generation });
    await expect(runNativeInference(reauthorized, "turn", () => f.gateway.dispatch(model, endpoint, request()))).rejects.toBeInstanceOf(ModelAdmissionError);
    expect(f.calls()).toBe(0);
    expect(modelUsage(f.a.db).admittedAttempts).toBe(1);
  } finally { release.resolve(); root.lease.close(); await f.close(); }
});

test("retained owners and reserved stamps cannot dispatch after the native journal is rebound", async () => {
  const entered = Promise.withResolvers<void>(), release = Promise.withResolvers<void>();
  const f = await fixture({ maxRequests: 2 }, delayedAuthority(entered, release));
  const root = bind(f.gateway, { model, accountId: fixtureAccountId });
  const pending = runNativeInference(root.owner, "helper", () => f.gateway.dispatch(model, endpoint, request()));
  void pending.catch(() => {});
  try {
    await entered.promise;
    const nextSessionId = randomUUID();
    const nextOwner = root.lease.bind({ agentId: "Main", sessionId: nextSessionId, generation: root.generation });
    release.resolve();
    await expect(pending).rejects.toBeInstanceOf(Error);
    await expect(runNativeInference(root.owner, "helper", () => f.gateway.dispatch(model, endpoint, request()))).rejects.toThrow("journal");
    expect(f.calls()).toBe(0);
    expect(f.a.rows().map(row => row.state)).toEqual(["unreconciled"]);
    await (await runNativeInference(nextOwner, "turn", () => f.gateway.dispatch(model, endpoint, request()))).text();
    const rows = f.a.rows();
    expect(rows.map(row => row.state)).toEqual(["unreconciled", "settled"]);
    expect(object(object(JSON.parse(rows[1]!.metadata)).attribution).sessionId).toBe(nextSessionId);
    expect(f.calls()).toBe(1);
  } finally { release.resolve(); root.lease.close(); await f.close(); }
});

test("a disposed native generation cannot use its previously issued owner", async () => {
  const f = await fixture();
  const root = bind(f.gateway, { model, accountId: fixtureAccountId });
  try {
    root.markDisposed();
    await expect(runNativeInference(root.owner, "helper", () => f.gateway.dispatch(model, endpoint, request()))).rejects.toThrow("admitted live native session");
    expect(f.calls()).toBe(0);
    expect(modelUsage(f.a.db).admittedAttempts).toBe(0);
  } finally { root.lease.close(); await f.close(); }
});

import { Database } from "bun:sqlite";
import type { Api, Model } from "@oh-my-pi/pi-ai";
import { buildModel } from "@oh-my-pi/pi-catalog/build";
import { resolveCodexResponsesUrl } from "@oh-my-pi/pi-ai/providers/openai-codex-responses";
import { runNativeInference } from "@oh-my-pi/pi-ai/utils/inference-context";
import type { CodexGateway } from "../../src/codex-gateway";
import { ModelLedger, type ModelLedgerStore } from "../../src/model-ledger";
import type { RootModelSessionLease } from "../../src/model-attribution";
import type { ModelBudget } from "../../src/types";

export const endpoint = resolveCodexResponsesUrl(undefined);
export const fixtureSessionId = "00000000-0000-4000-8000-000000000001";
export const fixtureAccountId = "owned-account-secret";
export const fixtureNativeKey = `e30.${Buffer.from(JSON.stringify({
  "https://api.openai.com/auth": { chatgpt_account_id: fixtureAccountId },
})).toString("base64url")}.engineering-fixture`;

export const model: Model<Api> = buildModel({
  id: "codex-protocol-fixture", name: "Owned Codex protocol fixture", provider: "openai-codex",
  api: "openai-codex-responses", baseUrl: endpoint, reasoning: false, input: ["text"],
  contextWindow: 128000, maxTokens: 100,
  cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
});

export interface AttemptRow {
  id: string;
  state: string;
  reserved_tokens: number;
  input_tokens: number | null;
  output_tokens: number | null;
  metadata: string;
}

export function account(budget: Partial<ModelBudget> = {}, observe?: (kind: string, data: unknown) => void) {
  const db = new Database(":memory:");
  db.exec("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT); CREATE TABLE model_attempts(id TEXT PRIMARY KEY,state TEXT,reserved_tokens INTEGER,reserved_cost REAL,input_tokens INTEGER,output_tokens INTEGER,cost REAL,metadata TEXT)");
  const events: { kind: string; data: unknown }[] = [];
  const store: ModelLedgerStore = {
    db, generation: 1,
    get: key => (db.query("SELECT value FROM meta WHERE key=?").get(key) as { value: string } | null)?.value ?? null,
    set: (key, value) => { db.query("INSERT INTO meta VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(key, value); },
    event: (kind, data) => { events.push({ kind, data }); observe?.(kind, data); },
  };
  const config: { budget: ModelBudget } = { budget: { maxRequests: 20, maxOutputTokens: 100, maxTotalTokens: 100_000, ...budget } };
  const ledger = new ModelLedger(store, config.budget);
  return {
    config, ledger, event: store.event, db, events,
    rows: () => db.query<AttemptRow, []>("SELECT * FROM model_attempts ORDER BY rowid").all(),
    close: () => db.close(),
  };
}

export function terminal(input = 20, output = 10): string {
  return `data: ${JSON.stringify({ type: "response.completed", response: {
    id: "resp_owned", status: "completed", usage: {
      input_tokens: input, output_tokens: output,
      input_tokens_details: { cached_tokens: 5 }, output_tokens_details: { reasoning_tokens: 4 },
    },
  } })}\n\n`;
}

export function nativeReply(): string {
  const item = { id: "msg_owned", type: "message", role: "assistant", status: "completed",
    content: [{ type: "output_text", text: "owned native reply", annotations: [] }] };
  const events = [
    { type: "response.created", response: { id: "resp_owned", status: "in_progress", output: [] } },
    { type: "response.output_item.added", output_index: 0, item: { ...item, status: "in_progress", content: [] } },
    { type: "response.content_part.added", item_id: item.id, output_index: 0, content_index: 0, part: { type: "output_text", text: "", annotations: [] } },
    { type: "response.output_text.delta", item_id: item.id, output_index: 0, content_index: 0, delta: "owned native reply" },
    { type: "response.output_text.done", item_id: item.id, output_index: 0, content_index: 0, text: "owned native reply" },
    { type: "response.output_item.done", output_index: 0, item },
    { type: "response.completed", response: { id: "resp_owned", status: "completed", output: [item], usage: { input_tokens: 20, output_tokens: 10 } } },
  ];
  return events.map(event => `data: ${JSON.stringify(event)}\n\n`).join("");
}

export function object(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error("Expected owned fixture object");
  return value;
}

// These lower-level parser/transport tests have an explicit engineering host
// generation, not a claimed SDK child/title/advisor invocation. Production
// dispatch remains unchanged, including its mandatory private-stamp checks.
let bindings = new WeakMap<CodexGateway, { owner: object; lease: RootModelSessionLease }>();
const leases = new Set<RootModelSessionLease>();
export function runTransportFixture<T>(gateway: CodexGateway, operation: () => T): T {
  let binding = bindings.get(gateway);
  if (!binding) {
    const generation = Object.freeze({});
    const lease = gateway.attribution.issueRoot({
      agentId: "Main", chatId: fixtureSessionId, model, accountId: fixtureAccountId,
      isCurrent: value => value === generation,
      canDispatch: value => value === generation,
    });
    binding = { lease, owner: lease.bind({ agentId: "Main", sessionId: fixtureSessionId, generation }) };
    bindings.set(gateway, binding);
    leases.add(lease);
  }
  return runNativeInference(binding.owner, "unknown", operation);
}
export function dispatchTransportFixture(gateway: CodexGateway, selected: Model<Api>, input: string | URL | Request, init?: RequestInit): Promise<Response> {
  return runTransportFixture(gateway, () => gateway.dispatch(selected, input, init));
}
export function clearTransportOwners(): void {
  for (const lease of leases) lease.close();
  leases.clear();
  bindings = new WeakMap();
}

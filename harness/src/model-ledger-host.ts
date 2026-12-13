import { once } from "node:events";
import { ChatAccount } from "./chat-store";
import { parseChatConfig } from "./chat-config";
import { isolateProcess, readProject } from "./paths";
import { MAX_MODEL_AUTHORITY_MESSAGE_BYTES, parseModelRunGrant, type ModelAttemptInput } from "./model-ledger";


function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid model-ledger request");
  return value as Record<string, unknown>;
}
function attemptId(value: unknown): string {
  if (typeof value !== "string" || !/^attempt_[a-f0-9]{32}$/.test(value)) throw new Error("Invalid model attempt identity");
  return value;
}
function serve(raw: unknown, account: ChatAccount): unknown {
  const request = object(raw), args = object(request.args);
  if (request.schemaVersion !== 1 || typeof request.id !== "string" || !/^[a-f0-9-]{36}$/.test(request.id) ||
    Object.keys(request).some(key => !["schemaVersion", "id", "op", "args"].includes(key))) throw new Error("Invalid model-ledger envelope");
  switch (request.op) {
    case "openRun": {
      if (Object.keys(args).some(key => !["grant", "generation"].includes(key)) || !Number.isSafeInteger(args.generation) || Number(args.generation) < 1) throw new Error("Invalid research usage opening");
      account.ledger.openRun(parseModelRunGrant(args.grant), Number(args.generation)); return null;
    }
    case "readRun":
    case "closeRun": {
      if (Object.keys(args).some(key => !["runId", "generation"].includes(key)) || typeof args.runId !== "string" || !/^run_[a-f0-9]{32}$/.test(args.runId) || !Number.isSafeInteger(args.generation) || Number(args.generation) < 1) throw new Error("Invalid research usage query");
      return request.op === "closeRun" ? account.ledger.closeRun(args.runId, Number(args.generation)) : account.ledger.readRun(args.runId, Number(args.generation));
    }
    case "reserve": {
      if (Object.keys(args).some(key => !["inputTokens", "outputTokens", "purpose", "model", "attribution", "transport"].includes(key)) ||
        typeof args.model !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(args.model) ||
        typeof args.purpose !== "string" || !/^[a-zA-Z0-9_-]{1,64}$/.test(args.purpose)) throw new Error("Invalid reservation attribution");
      if (args.transport !== undefined && args.transport !== "native-node-http" && args.transport !== "injected-host-fixture") throw new Error("Invalid reservation transport");
      if (args.attribution !== undefined) {
        const attribution = object(args.attribution);
        const allowed = new Set(["chatId", "runId", "runGeneration", "agentId", "parentAgentId", "sessionId", "parentSessionId", "provider", "nativeInvocationId", "purposeSource", "modelGrantRevision"]);
        if (Object.keys(attribution).some(key => !allowed.has(key))) throw new Error("Invalid reservation attribution");
        for (const [key, value] of Object.entries(attribution)) {
          if (key === "runGeneration" || key === "modelGrantRevision") {
            if (!Number.isSafeInteger(value) || Number(value) < 1) throw new Error("Invalid attribution generation");
          } else if (key === "purposeSource") {
            if (value !== "native-callsite" && value !== "unknown") throw new Error("Invalid purpose provenance");
          } else if (typeof value !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(value)) throw new Error("Invalid reservation attribution");
        }
        if (attribution.provider !== undefined && attribution.provider !== "openai-codex" && attribution.provider !== "anthropic") throw new Error("Invalid reservation provider");
      }
      return account.ledger.reserve(args as unknown as ModelAttemptInput);
    }
    case "settle": {
      if (Object.keys(args).some(key => !["attemptId", "inputTokens", "outputTokens", "providerRequestId"].includes(key)) ||
        args.providerRequestId !== undefined && args.providerRequestId !== null && (typeof args.providerRequestId !== "string" || !/^[a-zA-Z0-9_-]{1,128}$/.test(args.providerRequestId))) throw new Error("Invalid settlement");
      account.ledger.settle(attemptId(args.attemptId), { inputTokens: args.inputTokens as number, outputTokens: args.outputTokens as number, providerRequestId: args.providerRequestId as string | null | undefined });
      return null;
    }
    case "unreconciled": {
      if (Object.keys(args).some(key => !["attemptId", "reason", "detail"].includes(key)) || typeof args.reason !== "string" ||
        !/^[a-zA-Z0-9_-]{1,128}$/.test(args.reason)) throw new Error("Invalid reconciliation diagnostic");
      const detail = args.detail === undefined ? {} : object(args.detail);
      if (Object.keys(detail).some(key => key !== "transport") || Object.values(detail).some(value => value !== "native-node-http" && value !== "injected-host-fixture")) throw new Error("Invalid reconciliation provenance");
      account.ledger.unreconciled(attemptId(args.attemptId), args.reason, detail);
      return null;
    }
    case "stateOf": {
      if (Object.keys(args).some(key => key !== "attemptId")) throw new Error("Invalid model state query");
      return account.ledger.stateOf(attemptId(args.attemptId)) ?? null;
    }
    case "usage": {
      if (Object.keys(args).length) throw new Error("Usage query takes no arguments");
      return account.usage();
    }
    default: throw new Error("Unknown model-ledger operation");
  }
}
/** Serve the selected operator-owned account without import-time state mutation. */
export async function serveModelLedger(config: unknown): Promise<void> {
  if (process.platform !== "linux") throw new Error("The shared usage authority requires the approved Linux host");
  isolateProcess();
  const account = new ChatAccount(parseChatConfig(config));
  const maxBytes = MAX_MODEL_AUTHORITY_MESSAGE_BYTES;
  let pending = Buffer.alloc(0);
  try {
    for await (const chunk of process.stdin) {
      pending = Buffer.concat([pending, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)]);
      let end: number;
      while ((end = pending.indexOf(10)) >= 0) {
        if (end > maxBytes) throw new Error("Model-ledger request exceeds byte bound");
        const line = pending.subarray(0, end); pending = pending.subarray(end + 1);
        let request: Record<string, unknown> | undefined;
        let response: unknown;
        try {
          request = object(JSON.parse(line.toString("utf8")));
          response = { id: request.id, ok: true, value: serve(request, account) };
        } catch (error) {
          if (!request || typeof request.id !== "string" || !/^[a-f0-9-]{36}$/.test(request.id)) throw new Error("Malformed model-ledger protocol");
          response = { id: request.id, ok: false, error: error instanceof Error ? error.message : "Usage authority rejected the operation" };
        }
        let serialized = JSON.stringify(response) + "\n";
        if (Buffer.byteLength(serialized) > maxBytes) serialized = JSON.stringify({ id: request!.id, ok: false, error: "Usage authority response exceeds byte bound" }) + "\n";
        if (!process.stdout.write(serialized)) await once(process.stdout, "drain");
      }
      if (pending.length > maxBytes) throw new Error("Model-ledger request exceeds byte bound");
    }
    if (pending.length) throw new Error("Truncated model-ledger request");
  } finally { account.close(); }
}

if (import.meta.main) await serveModelLedger(JSON.parse(readProject("harness/configs/interactive-linux.json")));

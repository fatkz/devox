import { AsyncLocalStorage } from "node:async_hooks";
import type { Api, Model } from "@oh-my-pi/pi-ai";
import { resolveCodexResponsesUrl } from "@oh-my-pi/pi-ai/providers/openai-codex-responses";
import { installInferenceTransportPolicy, type InferenceTransportPolicy } from "@oh-my-pi/pi-ai/utils/transport-fetch";
import { ModelAdmissionError, parseModelRunGrant, requireModelRunAuthority, type ModelAttemptInput, type ModelAttemptUsage, type ModelRunGrant, type ModelRunSnapshot, type ModelUsageAuthority } from "./model-ledger";
import type { ModelBudget } from "./types";
import { modelHttpStream, MODEL_ATTEMPT_TIMEOUT_MS, MODEL_REQUEST_MAX_BYTES, MODEL_RESPONSE_MAX_BYTES, type ModelHttpStreamRequest } from "./model-http-stream";
import { ModelAttribution, type ModelGenerationAdmission, type RootModelSessionLease } from "./model-attribution";
import { parseAnthropicUsage } from "./anthropic-usage";

const MAX_EVENT_BYTES = 1024 * 1024;
const MAX_EVENTS = 100_000;
const OFFICIAL_ENDPOINT = resolveCodexResponsesUrl(undefined);
type Usage = ModelAttemptUsage;
export interface CodexGatewayAccount {
  readonly config: { readonly budget: ModelBudget };
  readonly ledger: ModelUsageAuthority;
  event(kind: string, data: unknown): void;
}

export interface CodexGatewayOptions {
  /** Host-owned fixture seam. Never model settings or SDK-supplied `next`. */
  fixtureTransport?: (request: ModelHttpStreamRequest) => Promise<Response>;
  timeoutMs?: number;
}

interface ResearchDispatchScope {
  readonly grant: ModelRunGrant;
  readonly generation: number;
  readonly installation: AbortController;
  readonly controller: AbortController;
  readonly signal: AbortSignal;
  readonly pending: Set<Promise<void>>;
  readonly leases: RootModelSessionLease[];
  readonly failures: Error[];
  readonly record: (kind: string, data: unknown) => void;
  accepting: boolean;
  used: boolean;
  closing?: Promise<ModelRunSnapshot>;
}

export interface NativeResearchScope {
  run<T>(operation: () => Promise<T>): Promise<T>;
  snapshot(): Promise<ModelRunSnapshot>;
  finish(): Promise<ModelRunSnapshot>;
  issueSession(input: ModelGenerationAdmission & { model: Model<Api>; accountId: string }): RootModelSessionLease;
}

function record(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}
function identity(value: unknown): string | undefined {
  return typeof value === "string" && /^[a-zA-Z0-9_-]{1,128}$/.test(value) ? value : undefined;
}

/** Incremental bounded observer; it never stores prompt/output text or event objects. */
class CodexUsageObserver {
  private readonly decoder = new TextDecoder("utf-8", { fatal: true });
  private line = "";
  private data: string[] = [];
  private eventBytes = 0;
  private bytes = 0;
  private events = 0;
  private cr = false;
  private terminal = false;
  private usage: Usage | undefined;
  private nativeEventSeen = false;
  get reportedUsage(): Usage | undefined { return this.usage; }
  get hasNativeEvent(): boolean { return this.nativeEventSeen; }

  push(chunk: Uint8Array): void {
    this.bytes += chunk.byteLength;
    if (this.bytes > MODEL_RESPONSE_MAX_BYTES) throw new Error("response_too_large");
    this.text(this.decoder.decode(chunk, { stream: true }));
  }
  private text(text: string): void {
    // CR, LF and CRLF are SSE line endings, including when split across chunks.
    let start = 0;
    for (let index = 0; index < text.length; index++) {
      const char = text[index];
      if (this.cr) {
        this.cr = false;
        if (char === "\n") { start = index + 1; continue; }
      }
      if (char !== "\r" && char !== "\n") continue;
      this.line += text.slice(start, index);
      this.consumeLine();
      this.cr = char === "\r";
      start = index + 1;
    }
    this.line += text.slice(start);
    if (Buffer.byteLength(this.line) + this.eventBytes > MAX_EVENT_BYTES) throw new Error("event_too_large");
  }
  private consumeLine(): void {
    const line = this.line;
    this.line = "";
    this.eventBytes += Buffer.byteLength(line) + 1;
    if (this.eventBytes > MAX_EVENT_BYTES) throw new Error("event_too_large");
    if (line !== "") {
      if (line.startsWith("data:")) this.data.push(line.slice(5).replace(/^ /, ""));
      return;
    }
    this.eventBytes = 0;
    if (++this.events > MAX_EVENTS) throw new Error("too_many_events");
    if (!this.data.length) return;
    const data = this.data.join("\n");
    this.data = [];
    if (data === "[DONE]") {
      if (!this.terminal) throw new Error("missing_terminal_usage");
      return;
    }
    const event = record(JSON.parse(data));
    if (!event || typeof event.type !== "string") throw new Error("invalid_sse_event");
    if (this.terminal) throw new Error("events_after_terminal");
    if (event.type === "error" || event.type === "response.failed" || event.type === "response.incomplete") throw new Error("provider_error_or_incomplete");
    if (event.type !== "response.completed" && event.type !== "response.done") {
      if (event.type.startsWith("response.")) this.nativeEventSeen = true;
      return;
    }
    const response = record(event.response);
    const usage = record(response?.usage);
    if (!response || response.error != null || response.incomplete_details != null || (response.status !== undefined && response.status !== "completed") || !usage ||
      ![usage.input_tokens, usage.output_tokens].every(n => typeof n === "number" && Number.isSafeInteger(n) && n >= 0) ||
      !Number.isSafeInteger(Number(usage.input_tokens) + Number(usage.output_tokens))) throw new Error("invalid_terminal_usage");
    // Native totals already INCLUDE cache hits and reasoning. Do not add or subtract details.
    const cached = record(usage.input_tokens_details)?.cached_tokens;
    const reasoning = record(usage.output_tokens_details)?.reasoning_tokens;
    for (const [detail, total] of [[cached, usage.input_tokens], [reasoning, usage.output_tokens]]) {
      if (detail !== undefined && (typeof detail !== "number" || !Number.isSafeInteger(detail) || detail < 0 || detail > Number(total))) throw new Error("invalid_usage_details");
    }
    this.terminal = true;
    this.usage = { inputTokens: Number(usage.input_tokens), outputTokens: Number(usage.output_tokens), providerRequestId: identity(response.id) ?? null };
    this.nativeEventSeen = true;
  }
  finish(): Usage {
    this.text(this.decoder.decode());
    // An unterminated frame is not a complete event, even if it contains valid JSON.
    if (this.line || this.data.length || !this.usage) throw new Error("missing_or_incomplete_terminal_usage");
    return this.usage;
  }
}

export class CodexGateway implements InferenceTransportPolicy {
  readonly attribution = new ModelAttribution();
  private readonly timeoutMs: number;
  private authorityFailed = false;
  private installation: AbortController | undefined;
  private readonly researchContext = new AsyncLocalStorage<ResearchDispatchScope>();
  constructor(private readonly account: CodexGatewayAccount, private readonly options: CodexGatewayOptions = {}) {
    this.timeoutMs = options.timeoutMs ?? MODEL_ATTEMPT_TIMEOUT_MS;
    if (!Number.isSafeInteger(this.timeoutMs) || this.timeoutMs <= 0 || this.timeoutMs > MODEL_ATTEMPT_TIMEOUT_MS) throw new Error("Invalid Codex deadline");
  }
  get transportProvenance(): "native-node-http" | "injected-host-fixture" {
    return this.options.fixtureTransport ? "injected-host-fixture" : "native-node-http";
  }
  install(): () => void {
    if (this.installation) throw new Error("This Codex gateway is already installed");
    const installation = new AbortController();
    const dispose = installInferenceTransportPolicy(this);
    this.installation = installation;
    return () => {
      if (this.installation !== installation) return;
      this.installation = undefined;
      try { installation.abort(); } finally { dispose(); }
    };
  }
  allowWebSockets(): boolean { return false; }

  async openResearch(
    input: ModelRunGrant,
    generation: number,
    signal: AbortSignal | undefined,
    record: (kind: string, data: unknown) => void,
  ): Promise<NativeResearchScope> {
    const installation = this.installation;
    if (!installation || this.authorityFailed) throw new Error("Research requires this already-installed healthy Codex gateway");
    signal?.throwIfAborted();
    if (!Number.isSafeInteger(generation) || generation < 1) throw new Error("Invalid native research generation");
    const grant = parseModelRunGrant(input);
    Object.freeze(grant.budget);
    Object.freeze(grant);
    const authority = requireModelRunAuthority(this.account.ledger);
    await authority.openRun(grant, generation);

    const controller = new AbortController();
    const scope: ResearchDispatchScope = {
      grant, generation, installation, controller,
      signal: AbortSignal.any(signal ? [controller.signal, installation.signal, signal] : [controller.signal, installation.signal]),
      pending: new Set(), leases: [], failures: [], record, accepting: false, used: false,
    };
    const finish = (): Promise<ModelRunSnapshot> => {
      if (scope.closing) return scope.closing;
      const result = Promise.withResolvers<ModelRunSnapshot>();
      // Publish the single closing promise before revocation or abort callbacks can re-enter.
      scope.closing = result.promise;
      scope.accepting = false;
      for (const lease of scope.leases) {
        try { lease.close(); }
        catch { scope.failures.push(new Error("Native research owner revocation failed")); }
      }
      scope.leases.length = 0;
      try { controller.abort(); }
      catch { scope.failures.push(new Error("Native research producer cancellation failed")); }
      void (async (): Promise<ModelRunSnapshot> => {
        // Admission is already stopped. These entries remain until producer cleanup and
        // every acknowledged reserve/settle/unreconciled operation have completed.
        await Promise.all(scope.pending);
        let snapshot: ModelRunSnapshot | undefined;
        try { snapshot = await authority.closeRun(grant.runId, generation); }
        catch {
          this.authorityFailed = true;
          scope.failures.push(new Error("Native research usage closure was not acknowledged"));
        }
        if (scope.failures.length) throw new AggregateError(scope.failures, "Native research accounting or cleanup failed");
        if (!snapshot) throw new Error("Native research usage closure has no authoritative snapshot");
        return snapshot;
      })().then(result.resolve, result.reject);
      return result.promise;
    };

    if (scope.signal.aborted || this.installation !== installation || this.authorityFailed) {
      const failure = new Error("Research was cancelled or its gateway changed during opening");
      try { await finish(); }
      catch (cleanup) { throw new AggregateError([failure, cleanup], "Native research opening cleanup failed"); }
      throw failure;
    }

    return {
      run: async <T>(operation: () => Promise<T>): Promise<T> => {
        if (scope.used || scope.closing || scope.signal.aborted || this.installation !== installation || this.authorityFailed) {
          throw new Error("Research model scope is consumed, cancelled or unavailable");
        }
        scope.used = true;
        scope.accepting = true;
        try { return await this.researchContext.run(scope, operation); }
        finally { scope.accepting = false; }
      },
      snapshot: async () => authority.readRun(grant.runId, generation),
      finish,
      issueSession: input => {
        this.assertResearchActive(scope);
        const { agentId, model, accountId, isCurrent, canDispatch } = input;
        if (model.provider !== grant.provider || model.api !== "openai-codex-responses" || model.id !== grant.model ||
          model.baseUrl && resolveCodexResponsesUrl(model.baseUrl) !== OFFICIAL_ENDPOINT) {
          throw new Error("Research session model differs from its approved native grant");
        }
        const lease = this.attribution.issueRoot({
          agentId, model, accountId, chatId: grant.chatId,
          research: { runId: grant.runId, runGeneration: generation },
          isCurrent: value => !scope.closing && !scope.signal.aborted && this.installation === installation && isCurrent(value),
          canDispatch: value => scope.accepting && !scope.closing && !scope.signal.aborted &&
            this.installation === installation && !this.authorityFailed && canDispatch(value),
        });
        scope.leases.push(lease);
        return lease;
      },
    };
  }

  async researchSnapshot(runId: string, generation: number): Promise<ModelRunSnapshot> {
    return requireModelRunAuthority(this.account.ledger).readRun(runId, generation);
  }

  private assertResearchActive(scope: ResearchDispatchScope): void {
    if (!scope.accepting || scope.closing || scope.signal.aborted || this.installation !== scope.installation || this.authorityFailed) {
      throw new Error("Research model scope is not accepting inference");
    }
  }

  /**
   * Non-Codex (Anthropic/Claude) research-run dispatch. Reserves a ledger attempt, delegates the
   * HTTP to the SDK's native transport, buffers the streamed response, parses the provider-reported
   * token usage from the Anthropic Messages SSE events and settles the attempt with that exact
   * usage. If no usage can be parsed the attempt is settled UNRECONCILED (partial-or-unknown)
   * rather than faked. Buffering is acceptable here because research runs consume each model
   * response in full; interactive chat keeps native streaming via the `next` delegation above.
   */
  private async dispatchNonCodexResearch(
    model: Model<Api>,
    input: string | URL | Request,
    init: RequestInit | undefined,
    next: (input: string | URL | Request, init?: RequestInit) => Promise<Response>,
    scope: ResearchDispatchScope,
  ): Promise<Response> {
    this.assertResearchActive(scope);
    const stamp = this.attribution.capture();
    const attribution = stamp.attribution;
    if (attribution.runId !== scope.grant.runId || attribution.runGeneration !== scope.generation ||
      attribution.chatId !== scope.grant.chatId || attribution.provider !== scope.grant.provider ||
      model.provider !== scope.grant.provider || model.id !== scope.grant.model) {
      throw new Error("Native inference owner differs from the active research grant");
    }
    const bodyBytes = typeof init?.body === "string" ? Buffer.byteLength(init.body)
      : init?.body instanceof Uint8Array ? init.body.byteLength
      : init?.body instanceof ArrayBuffer ? init.body.byteLength : 0;
    const inputTokens = bodyBytes + 1024;
    const outputTokens = Math.min(this.account.config.budget.maxOutputTokens, scope.grant.budget.maxOutputTokens);
    const completion = Promise.withResolvers<void>();
    scope.pending.add(completion.promise);
    const done = (): void => { scope.pending.delete(completion.promise); completion.resolve(); };
    let attempt: { id: string };
    try {
      attempt = await this.account.ledger.reserve({ inputTokens, outputTokens, purpose: stamp.purpose,
        model: model.id, attribution, transport: this.transportProvenance });
    } catch (error) { done(); throw error; }
    try {
      scope.record("non_codex_attempt_reserved", { id: attempt.id, generation: scope.generation,
        inputTokens, outputTokens, model: model.id, provider: model.provider });
    } catch { /* evidence is best-effort for the delegated path */ }
    try {
      const response = await next(input, init);
      const buffer = await response.arrayBuffer();
      const usage = parseAnthropicUsage(new TextDecoder("utf-8").decode(new Uint8Array(buffer)));
      try {
        if (usage) await this.account.ledger.settle(attempt.id, { inputTokens: usage.inputTokens, outputTokens: usage.outputTokens });
        else await this.account.ledger.unreconciled(attempt.id, "non_codex_usage_absent", { transport: this.transportProvenance });
      } catch {
        await Promise.resolve(this.account.ledger.unreconciled(attempt.id, "non_codex_settle_failed", { transport: this.transportProvenance })).catch(() => {});
      }
      const headers = new Headers(response.headers);
      headers.delete("content-encoding");
      headers.delete("content-length");
      return new Response(buffer, { status: response.status, statusText: response.statusText, headers });
    } catch (error) {
      await Promise.resolve(this.account.ledger.unreconciled(attempt.id, "non_codex_dispatch_failed", { transport: this.transportProvenance })).catch(() => {});
      throw error;
    } finally { done(); }
  }

  async dispatch(model: Model<Api>, input: string | URL | Request, init: RequestInit | undefined, next: (input: string | URL | Request, init?: RequestInit) => Promise<Response>): Promise<Response> {
    // Non-Codex (Anthropic/Claude): interactive chat delegates to the native transport; a metered
    // research run reserves a ledger attempt and settles it unreconciled. Only the Codex provider
    // uses the controlled Codex responses path and exact usage ledger below.
    if (model.provider !== "openai-codex") {
      const researchScope = this.researchContext.getStore();
      if (!researchScope) return next(input, init);
      return this.dispatchNonCodexResearch(model, input, init, next, researchScope);
    }
    if (this.authorityFailed) throw new Error("Codex usage authority reconciliation failed; further admission is closed");
    const stamp = this.attribution.capture();
    const scope = this.researchContext.getStore();
    if (scope) {
      this.assertResearchActive(scope);
      const attribution = stamp.attribution;
      if (attribution.runId !== scope.grant.runId || attribution.runGeneration !== scope.generation ||
        attribution.chatId !== scope.grant.chatId || attribution.provider !== scope.grant.provider ||
        model.provider !== scope.grant.provider || model.id !== scope.grant.model) {
        throw new Error("Native inference owner differs from the active research grant");
      }
    } else if (stamp.attribution.runId !== undefined || stamp.attribution.runGeneration !== undefined) {
      throw new Error("Native research inference requires its active host scope");
    }
    if (model.provider !== "openai-codex" || model.api !== "openai-codex-responses" || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(model.id)) throw new Error("Codex provider/model is not admitted");
    if (model.baseUrl && resolveCodexResponsesUrl(model.baseUrl) !== OFFICIAL_ENDPOINT) throw new Error("Codex model origin is not admitted");
    const url = new URL(input instanceof Request ? input.url : input);
    if (url.href !== OFFICIAL_ENDPOINT || url.username || url.password || url.search || url.hash) throw new Error("Codex endpoint is not admitted");
    const method = init?.method ?? (input instanceof Request ? input.method : "GET");
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
    if (method.toUpperCase() !== "POST" || !/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(headers.get("content-type") ?? "")) throw new Error("Unsupported Codex request representation");
    const encoding = headers.get("content-encoding");
    if (encoding && encoding.trim().toLowerCase() !== "identity") throw new Error("Compressed Codex requests are not admitted");
    let headerBytes = 0;
    headers.forEach((value, name) => { headerBytes += Buffer.byteLength(name) + Buffer.byteLength(value) + 4; });
    if (headerBytes > 64 * 1024) throw new Error("Codex request headers exceed byte bound");
    const raw = init?.body;
    // Never consume an unbounded Request/Blob/stream or guess the size of compressed data.
    let body: Uint8Array;
    if (typeof raw === "string") {
      if (Buffer.byteLength(raw) > MODEL_REQUEST_MAX_BYTES) throw new Error("Codex request exceeds byte bound");
      body = Buffer.from(raw, "utf8");
    } else if (raw instanceof Uint8Array) body = raw;
    else if (raw instanceof ArrayBuffer) body = new Uint8Array(raw);
    else throw new Error("Unsupported Codex request body");
    if (body.byteLength > MODEL_REQUEST_MAX_BYTES) throw new Error("Codex request exceeds byte bound");
    // Freeze mutable caller buffers before any asynchronous work or reservation.
    if (typeof raw !== "string") body = Uint8Array.from(body);
    let payload: Record<string, unknown> | undefined;
    try { payload = record(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body))); } catch { throw new Error("Invalid Codex JSON payload"); }
    if (!payload || payload.stream !== true) throw new Error("Only native streaming Codex responses are admitted");
    this.attribution.assertRequest(stamp, model, payload, headers);
    let wireEffort = record(payload.reasoning)?.effort;
    if (Array.isArray(payload.input)) for (const item of payload.input) {
      const entry = record(item), reasoning = entry?.type === "configuration_update" ? record(entry.reasoning) : undefined;
      if (reasoning && Object.hasOwn(reasoning, "effort")) wireEffort = reasoning.effort;
    }
    const requestedReasoningEffort = wireEffort === "none" || wireEffort === "minimal" || wireEffort === "low" ||
      wireEffort === "medium" || wireEffort === "high" || wireEffort === "xhigh" || wireEffort === "max" ? wireEffort : null;
    const requestKind = stamp.purpose;
    const { sessionId, parentSessionId, agentId, parentAgentId } = stamp.attribution;
    // One UTF-8 byte per possible token is intentionally conservative. Serialized tool/message
    // framing is already included; per-structure overhead also covers native template framing.
    let structures = 0;
    const pending: unknown[] = [payload];
    while (pending.length) {
      const value = pending.pop();
      if (value && typeof value === "object") {
        structures++;
        for (const child of Object.values(value)) if (child && typeof child === "object") pending.push(child);
      }
    }
    const inputTokens = body.byteLength + 1024 + structures * 64;
    const requestSignal = init?.signal ?? (input instanceof Request ? input.signal : undefined) ?? undefined;
    const signal = scope ? requestSignal ? AbortSignal.any([requestSignal, scope.signal]) : scope.signal : requestSignal;
    if (signal?.aborted) throw new Error("Codex request aborted before admission");
    if (scope) this.assertResearchActive(scope);
    const provenance = this.transportProvenance;
    const outputTokens = scope ? Math.min(this.account.config.budget.maxOutputTokens, scope.grant.budget.maxOutputTokens) : this.account.config.budget.maxOutputTokens;
    const timeoutMs = scope ? Math.min(this.timeoutMs, scope.grant.timeoutMs) : this.timeoutMs;
    const attemptInput: ModelAttemptInput = { inputTokens, outputTokens, purpose: requestKind, model: model.id,
      attribution: stamp.attribution, transport: provenance };
    const completion = scope ? Promise.withResolvers<void>() : undefined;
    const complete = scope && completion ? (): void => {
      scope.pending.delete(completion.promise);
      completion.resolve();
    } : undefined;
    if (scope && completion) scope.pending.add(completion.promise);
    let attempt: { id: string };
    try { attempt = await this.account.ledger.reserve(attemptInput); }
    catch (error) { complete?.(); throw error; }
    let terminalReported = false;
    let reconciliationFailed = false;
    let unknownRequested = false;
    let reconciliation = Promise.resolve();
    const authorityFailure = (operation: "settle" | "unreconciled"): void => {
      this.authorityFailed = true;
      reconciliationFailed = true;
      scope?.failures.push(new Error(`Codex ${operation} reconciliation was not acknowledged`));
      // Remote exceptions may contain SSH/HTTP material; persist only fixed operation codes.
      try { this.account.event("codex_usage_authority_error", { attemptId: attempt.id, operation, transport: provenance, furtherAdmissionClosed: true }); } catch { /* Admission remains closed even if local evidence storage also fails. */ }
    };
    const unknown = (reason: string): Promise<void> => {
      if (terminalReported || unknownRequested) return reconciliation;
      unknownRequested = true;
      reconciliation = reconciliation.then(async () => {
        // A complete provider terminal report does not depend on HTTP EOF or caller drain.
        if (!terminalReported) await this.account.ledger.unreconciled(attempt.id, reason, { transport: provenance });
      }).catch(() => { authorityFailure("unreconciled"); });
      return reconciliation;
    };
    const settleTerminal = async (usage: Usage): Promise<void> => {
      if (terminalReported) return;
      terminalReported = true;
      const settlement = reconciliation.then(async () => {
        try { await this.account.ledger.settle(attempt.id, usage); }
        catch (error) {
          if (!(error instanceof ModelAdmissionError) && !(error instanceof Error && error.message.includes("exceeded its admitted bound"))) {
            authorityFailure("settle");
          }
          throw new Error("Codex terminal usage settlement failed");
        }
      });
      // Cancellation/transport callbacks must also await an in-flight remote settlement.
      reconciliation = settlement.catch(() => {});
      const observation = { attemptId: attempt.id, ...usage, generation: scope?.generation,
        usageCertainty: "provider-reported-terminal-event", responseBodyCompleteness: "not-established", transport: provenance };
      let evidenceFailed = false;
      try { this.account.event("codex_terminal_usage_observed", observation); } catch { evidenceFailed = true; }
      if (scope) {
        try { scope.record("codex_terminal_usage_observed", observation); } catch { evidenceFailed = true; }
      }
      if (evidenceFailed) scope?.failures.push(new Error("Native terminal usage evidence could not be recorded"));
      // A failed evidence writer must not erase a provider report or skip its settlement.
      await settlement;
      if (evidenceFailed) throw new Error("Codex terminal usage evidence could not be recorded");
    };
    let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
    let pendingResponse: Promise<Response> | undefined;
    let draining: Promise<void> | undefined;
    let timer: NodeJS.Timeout | undefined;
    let streamController: ReadableStreamDefaultController<Uint8Array> | undefined;
    const physicalAbort = new AbortController();
    const stopped = Promise.withResolvers<Response>();
    // A pre-socket revocation can finish without ever entering Promise.race below.
    void stopped.promise.catch(() => {});
    let finished = false;
    const cleanup = (): void => { clearTimeout(timer); signal?.removeEventListener("abort", abort); };
    const drain = (): Promise<void> => draining ??= Promise.resolve().then(async () => {
      cleanup();
      physicalAbort.abort();
      let response: Response | undefined;
      // Defer this read until transport invocation has returned, including re-entrant abort.
      try { response = await pendingResponse; } catch { /* Transport failure is delivered through the guarded response path. */ }
      // An already errored stream rejects cancel; the physical abort has still closed
      // the owned Node producer. Await cancellation before retiring the pending entry.
      if (reader) await reader.cancel().catch(() => {});
      else if (response?.body) await response.body.cancel().catch(() => {});
      await reconciliation;
    }).catch(error => {
      this.authorityFailed = true;
      scope?.failures.push(new Error("Native Codex producer cleanup failed"));
      throw error;
    }).finally(() => complete?.());
    const stop = (reason: "aborted" | "deadline_exceeded"): void => {
      if (finished) return;
      finished = true;
      cleanup();
      const reconciled = unknown(reason);
      physicalAbort.abort();
      const error = new Error(`Codex response ${reason}`);
      // Close sockets immediately; deliver cancellation after asynchronous reconciliation.
      void reconciled.then(() => {
        stopped.reject(error);
        streamController?.error(error);
      }).catch(() => { authorityFailure("unreconciled"); });
      void drain().catch(() => {}); // Failure is recorded before the pending producer retires.
    };
    const abort = (): void => stop("aborted");
    signal?.addEventListener("abort", abort, { once: true });
    timer = setTimeout(() => stop("deadline_exceeded"), timeoutMs);
    try {
      if (scope) {
        try { scope.record("model_attempt_reserved", { source: "single-usage-authority", id: attempt.id,
          generation: scope.generation, ...attemptInput }); }
        catch {
          scope.failures.push(new Error("Native reservation evidence could not be recorded"));
          throw new Error("Native reservation evidence could not be recorded");
        }
      }
      this.account.event("codex_physical_attempt", { attemptId: attempt.id, model: attemptInput.model, provider: "openai-codex", api: "openai-codex-responses",
        wireModel: payload.model, requestedReasoningEffort,
        sessionId: sessionId ?? null, parentSessionId: parentSessionId ?? null, agentId: agentId ?? null, parentAgentId: parentAgentId ?? null,
        chatId: stamp.attribution.chatId ?? null, runId: stamp.attribution.runId ?? null, requestKind,
        purposeSource: stamp.attribution.purposeSource, nativeInvocationId: stamp.attribution.nativeInvocationId,
        modelGrantRevision: stamp.attribution.modelGrantRevision,
        transport: provenance, requestBytes: body.byteLength, inputReservation: inputTokens,
        outputReservation: outputTokens, hardOutputTokenLimit: false,
        outputLimitLimitation: "Native Codex ignores output caps; one in-flight response may exceed reservation before future admission closes" });
      if (signal?.aborted) {
        // Cancellation while the remote reserve was awaiting its acknowledgement is still held.
        finished = true; cleanup(); await unknown("aborted_before_socket");
        throw new Error("Codex request aborted after admission");
      }
      try { this.attribution.assertCurrent(stamp); if (scope) this.assertResearchActive(scope); }
      catch {
        finished = true; cleanup(); await unknown("attribution_revoked_before_socket");
        throw new Error("Inference ownership changed before physical dispatch");
      }
      const transport = this.options.fixtureTransport ?? modelHttpStream;
      pendingResponse = transport({ url, headers, body, signal: physicalAbort.signal, timeoutMs,
        onFailure: reason => { void unknown(reason); } });
      const response = await Promise.race([pendingResponse, stopped.promise]);
      if (finished) throw new Error("Codex response aborted");
      if (!response.ok) await unknown("http_status");
      if (!response.body) {
        if (response.ok) await unknown("missing_response_body");
        finished = true; cleanup();
        await drain();
        if (reconciliationFailed) throw new Error("Codex usage authority reconciliation failed");
        return response;
      }
      reader = response.body.getReader();
      const contentType = response.headers.get("content-type");
      if (response.ok) {
        if (contentType !== null && !/^text\/event-stream(?:\s*;|$)/i.test(contentType)) {
          await unknown("unsupported_response_content_type");
          throw new Error("Unsupported Codex response content type");
        }
        if (![null, "identity"].includes(response.headers.get("content-encoding"))) {
          await unknown("unsupported_response_encoding");
          throw new Error("Unsupported Codex response encoding");
        }
      }
      const observer = response.ok ? new CodexUsageObserver() : undefined;
      // Native SSE may arrive without declared MIME metadata. Require a bounded native event
      // before exposing those bytes; never invent headers or accept an HTML/JSON fallback.
      let prelude: Uint8Array[] | undefined = response.ok && contentType === null ? [] : undefined;
      let preludeBytes = 0;
      let responseBytes = 0;
      const stream = new ReadableStream<Uint8Array>({
        start(controller) { streamController = controller; },
        pull: async controller => {
          if (finished) return;
          try {
            for (;;) {
              const part = await reader!.read();
              if (finished) return;
              if (part.done) {
                if (observer) await settleTerminal(observer.finish());
                await reconciliation;
                if (reconciliationFailed) throw new Error("Codex usage authority reconciliation failed");
                if (finished) return;
                finished = true; cleanup(); await drain(); controller.close();
                return;
              }
              responseBytes += part.value.byteLength;
              if (responseBytes > MODEL_RESPONSE_MAX_BYTES) throw new Error("response_too_large");
              let malformed = false;
              try { observer?.push(part.value); } catch { malformed = true; }
              // Settle before native consumers can see or cancel a terminal report.
              if (observer?.reportedUsage) await settleTerminal(observer.reportedUsage);
              if (malformed) throw new Error("invalid_sse_evidence");
              if (prelude) {
                preludeBytes += part.value.byteLength;
                if (preludeBytes > MAX_EVENT_BYTES) throw new Error("untyped_sse_prelude_too_large");
                prelude.push(part.value);
                if (!observer?.hasNativeEvent) continue;
                for (const chunk of prelude) if (!finished) controller.enqueue(chunk);
                prelude = undefined;
              } else if (!finished) controller.enqueue(part.value);
              return;
            }
          } catch {
            if (finished) return;
            finished = true; cleanup();
            void unknown("invalid_or_incomplete_response");
            await drain();
            try {
              if (terminalReported) this.account.event("codex_response_stream_error_after_usage", { attemptId: attempt.id,
                usageCertainty: "provider-reported-terminal-event", responseBodyCompleteness: "invalid-or-incomplete", transport: provenance });
            } finally { controller.error(new Error("Codex response or usage reconciliation failed")); }
          }
        },
        cancel: async () => {
          if (!finished) { finished = true; cleanup(); void unknown("cancelled"); }
          await drain();
          if (reconciliationFailed) throw new Error("Codex usage authority reconciliation failed");
        },
      }, { highWaterMark: 0 });
      return new Response(stream, { status: response.status, headers: response.headers });
    } catch {
      if (!finished) { finished = true; cleanup(); await unknown("transport_or_representation_error"); }
      // Deliver the reconciled deadline/cancellation even if a trusted producer
      // has not acknowledged abort yet. Keep its drain tracked for scope.finish().
      if (physicalAbort.signal.aborted) void drain().catch(() => {});
      else await drain();
      throw new Error("Codex physical attempt failed");
    }
  }
}

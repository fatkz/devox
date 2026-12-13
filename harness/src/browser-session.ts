import { randomUUID } from "node:crypto";
import { realpathSync } from "node:fs";
import { join } from "node:path";
import { spawnIsolatedWorker, type IsolatedWorker, type IsolatedWorkerOptions } from "./worker-isolation";

export interface BrowserHeader { name: string; value: string }
export interface BrowserRequest {
  requestId: string;
  url: string;
  method: string;
  /** Credentials/cookies and hop-by-hop headers are never forwarded. The host
   * binds the actor; browser-supplied Origin/Referer remain untrusted inputs. */
  headers: Readonly<Record<string, string>>;
  body: Uint8Array;
  resourceType: string;
  navigation: boolean;
}
export type BrowserResponse =
  | { kind: "response"; status: number; headers: readonly BrowserHeader[]; body: Uint8Array; receiptId: string }
  | { kind: "blocked"; reason: string; receiptId: string };
export interface BrowserTraffic {
  requestId: string; url: string; method: string; resourceType: string;
  outcome: "fulfilled" | "blocked" | "cancelled";
  receiptId?: string; status?: number; reason?: string;
  /** CDP acknowledged delivery, not merely completion of the host HTTP call. */
  delivered: boolean;
}
export interface BrowserSnapshot {
  url: string; title: string; text: string; dom: string; truncated: boolean;
}
export interface BrowserEvidence {
  /** Cumulative, host-owned receipt links for this fresh browser session. */
  traffic: readonly BrowserTraffic[];
  unsupported: readonly string[];
  /** Transport completeness only, never a vulnerability verdict. */
  evidenceEligible: boolean;
}
export interface BrowserProof<T> extends BrowserEvidence { value: T }
export interface BrowserSessionOptions {
  workspace: string;
  request(request: BrowserRequest, signal: AbortSignal): Promise<BrowserResponse>;
  spawnWorker?: (options: IsolatedWorkerOptions) => IsolatedWorker;
  signal?: AbortSignal;
  startupTimeoutMs?: number;
  requestTimeoutMs?: number;
  operationTimeoutMs?: number;
  lifetimeMs?: number;
  maxRequestBytes?: number;
  maxResponseBytes?: number;
  maxDomChars?: number;
  maxEvaluationChars?: number;
  maxRequests?: number;
}
export interface BrowserSession {
  readonly browserVersion: string;
  navigate(url: string, options?: { signal?: AbortSignal }): Promise<BrowserProof<BrowserSnapshot>>;
  snapshot(options?: { signal?: AbortSignal }): Promise<BrowserProof<BrowserSnapshot>>;
  /** JavaScript executes in the page's main world, not Bun or the host. Results
   * must be bounded JSON; CDP, files, process and screenshots are not exposed. */
  evaluate(source: string, options?: { signal?: AbortSignal }): Promise<BrowserProof<unknown>>;
  /** Host-owned receipts remain inspectable after a failed/terminated renderer. */
  evidence(): BrowserEvidence;
  close(): Promise<void>;
}
export interface BrowserLimits {
  requestTimeoutMs: number; operationTimeoutMs: number; maxRequestBytes: number;
  maxResponseBytes: number; maxDomChars: number; maxEvaluationChars: number; maxRequests: number; maxMessageBytes: number;
}
const headerNames = /^(?:accept|accept-language|content-type|origin|referer|range|if-none-match|if-modified-since|sec-fetch-(?:dest|mode|site|user))$/i;
function record(value: unknown): value is Record<string, unknown> { return !!value && typeof value === "object" && !Array.isArray(value); }
function limit(value: number | undefined, fallback: number, maximum: number, name: string): number {
  const result = value ?? fallback;
  if (!Number.isSafeInteger(result) || result < 1 || result > maximum) throw new Error(`Invalid browser ${name}`);
  return result;
}
function httpUrl(value: unknown): string {
  if (typeof value !== "string" || value.length > 8192 || /[\x00-\x20\x7f]/.test(value)) throw new Error("Browser URL must be bounded HTTP(S)");
  const url = new URL(value);
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) throw new Error("Browser URL must be credential-free HTTP(S)");
  return url.href;
}
function receipt(value: unknown): value is string { return typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}$/.test(value); }
function base64(value: unknown, maximum: number): Buffer {
  if (typeof value !== "string" || value.length > Math.ceil(maximum / 3) * 4 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) throw new Error("Invalid bounded browser body");
  const bytes = Buffer.from(value, "base64");
  if (bytes.length > maximum) throw new Error("Browser body exceeds bound");
  return bytes;
}
function safeRequest(value: unknown, limits: BrowserLimits): BrowserRequest {
  if (!record(value) || !receipt(value.requestId) || typeof value.method !== "string" || !/^[A-Z]{1,20}$/.test(value.method) ||
    !record(value.headers) || typeof value.resourceType !== "string" || value.resourceType.length > 64 || typeof value.navigation !== "boolean") throw new Error("Malformed browser request");
  const headers: Record<string, string> = {};
  let bytes = 0;
  for (const [name, content] of Object.entries(value.headers)) {
    if (!headerNames.test(name) || typeof content !== "string" || /[\x00-\x1f\x7f]/.test(content)) throw new Error("Unsafe browser request header");
    bytes += name.length + Buffer.byteLength(content);
    if (bytes > 8192) throw new Error("Browser request headers exceed bound");
    headers[name.toLowerCase()] = content;
  }
  return { requestId: value.requestId, url: httpUrl(value.url), method: value.method, headers,
    body: base64(value.bodyBase64, limits.maxRequestBytes), resourceType: value.resourceType, navigation: value.navigation };
}
function snapshotShape(value: unknown, maxChars: number): value is BrowserSnapshot {
  return record(value) && typeof value.url === "string" && value.url.length <= 8192 && typeof value.title === "string" && value.title.length <= 1024 &&
    typeof value.text === "string" && typeof value.dom === "string" && value.text.length + value.dom.length <= maxChars && typeof value.truncated === "boolean";
}

/** Fixed worker entry points are the complete source mount set. No SDK loader,
 * shared browser daemon, dependency tree, user profile or global OMP is needed. */
export function browserRuntimePaths(): string[] {
  return ["browser-worker.ts", "browser-cdp.ts"].map(name => realpathSync(join(import.meta.dir, name)));
}

export async function createBrowserSession(options: BrowserSessionOptions): Promise<BrowserSession> {
  if (!options.spawnWorker && process.platform !== "linux") throw new Error("Browser requires an admitted Linux worker backend; local macOS launch is disabled");
  if (typeof options.request !== "function") throw new Error("Browser requires a host request authority");
  const limits: BrowserLimits = {
    requestTimeoutMs: limit(options.requestTimeoutMs, 15_000, 120_000, "requestTimeoutMs"),
    operationTimeoutMs: limit(options.operationTimeoutMs, 30_000, 120_000, "operationTimeoutMs"),
    maxRequestBytes: limit(options.maxRequestBytes, 256 * 1024, 1024 * 1024, "maxRequestBytes"),
    maxResponseBytes: limit(options.maxResponseBytes, 2 * 1024 * 1024, 8 * 1024 * 1024, "maxResponseBytes"),
    maxDomChars: limit(options.maxDomChars, 64 * 1024, 128 * 1024, "maxDomChars"),
    maxEvaluationChars: limit(options.maxEvaluationChars, 32 * 1024, 64 * 1024, "maxEvaluationChars"),
    maxRequests: limit(options.maxRequests, 256, 2048, "maxRequests"),
    maxMessageBytes: 0,
  };
  limits.maxMessageBytes = Math.ceil(Math.max(limits.maxResponseBytes, limits.maxRequestBytes) / 3) * 4 + 1024 * 1024;
  const executable = realpathSync(process.execPath);
  const runtime = browserRuntimePaths();
  const worker = (options.spawnWorker ?? spawnIsolatedWorker)({ workspace: options.workspace, workspaceAccess: "read-only", executable,
    args: ["--no-env-file", "--no-install", "--config=/dev/null", runtime[0]!, JSON.stringify(limits)],
    readOnlyPaths: [executable, ...runtime], signal: options.signal,
    timeoutMs: limit(options.lifetimeMs, 30 * 60_000, 86_400_000, "lifetimeMs"), maxOutputBytes: 64 * 1024 * 1024 });
  if (worker.isolation !== "linux-bwrap") { worker.dispose(); throw new Error("Browser requires Linux bwrap containment"); }
  const ready = Promise.withResolvers<string>();
  const exited = Promise.withResolvers<void>();
  const calls = new Map<string, { kind: "snapshot" | "evaluate" | "navigate"; resolve(value: unknown): void; reject(error: Error): void; cleanup(): void }>();
  const requests = new Map<string, AbortController>();
  const traffic: BrowserTraffic[] = [];
  const unsupported = new Set<string>();
  let terminal: Error | undefined;
  let initialized = false;
  let closing = false;
  let buffer = Buffer.alloc(0);
  let diagnostic = "";
  const fail = (error: Error): void => {
    if (terminal) return;
    terminal = error;
    ready.reject(error);
    for (const call of calls.values()) { call.cleanup(); call.reject(error); }
    calls.clear();
    for (const controller of requests.values()) controller.abort(error);
    requests.clear();
    worker.dispose();
  };
  const cancelled = () => fail(new DOMException("Browser session cancelled", "AbortError"));
  const send = (message: object): void => {
    if (terminal) throw terminal;
    const line = JSON.stringify(message) + "\n";
    if (Buffer.byteLength(line) > limits.maxMessageBytes) throw new Error("Browser IPC message exceeds bound");
    worker.process.stdin.write(line);
  };
  const serve = async (raw: unknown): Promise<void> => {
    const request = safeRequest(raw, limits);
    if (traffic.length >= limits.maxRequests || requests.size >= 16 || requests.has(request.requestId) || traffic.some(item => item.requestId === request.requestId)) throw new Error("Browser traffic count/concurrency bound exceeded");
    const controller = new AbortController();
    requests.set(request.requestId, controller);
    const event: BrowserTraffic = { requestId: request.requestId, url: request.url, method: request.method,
      resourceType: request.resourceType, outcome: "blocked", delivered: false };
    traffic.push(event);
    const timeout = setTimeout(() => controller.abort(new Error("Browser host request timed out")), limits.requestTimeoutMs);
    const abortGate = Promise.withResolvers<never>();
    const onAbort = () => abortGate.reject(controller.signal.reason ?? new Error("Browser host request cancelled"));
    controller.signal.addEventListener("abort", onAbort, { once: true });
    try {
      const response = await Promise.race([options.request(request, controller.signal), abortGate.promise]);
      if (!record(response) || !receipt(response.receiptId)) throw new Error("Browser authority returned no valid receipt");
      event.receiptId = response.receiptId;
      if (response.kind === "blocked") {
        if (typeof response.reason !== "string" || response.reason.length > 2048) throw new Error("Invalid browser denial");
        event.reason = response.reason;
        send({ type: "http-response", requestId: request.requestId, kind: "blocked", reason: response.reason, receiptId: response.receiptId });
      } else if (response.kind === "response") {
        if (!Number.isSafeInteger(response.status) || response.status < 200 || response.status > 599 || response.status === 101 ||
          !(response.body instanceof Uint8Array) || response.body.byteLength > limits.maxResponseBytes || !Array.isArray(response.headers) || response.headers.length > 64) throw new Error("Invalid bounded browser response");
        let headerBytes = 0;
        const headers: BrowserHeader[] = [];
        for (const header of response.headers) {
          if (!record(header) || typeof header.name !== "string" || !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(header.name) ||
            typeof header.value !== "string" || /[\x00-\x1f\x7f]/.test(header.value)) throw new Error("Invalid browser response header");
          headerBytes += header.name.length + Buffer.byteLength(header.value);
          if (headerBytes > 16_384) throw new Error("Browser response headers exceed bound");
          // Fetch.fulfillRequest owns transport framing. Preserve target security
          // headers, cookies, content encoding and duplicate application headers.
          if (!/^(?:connection|keep-alive|proxy-authenticate|proxy-authorization|te|trailer|transfer-encoding|upgrade|content-length)$/i.test(header.name)) headers.push({ name: header.name, value: header.value });
        }
        event.outcome = "fulfilled"; event.status = response.status;
        send({ type: "http-response", requestId: request.requestId, kind: "response", status: response.status,
          headers, bodyBase64: Buffer.from(response.body).toString("base64"), receiptId: response.receiptId });
      } else throw new Error("Unknown browser authority decision");
    } catch (error) {
      event.outcome = controller.signal.aborted ? "cancelled" : "blocked";
      event.status = undefined; event.reason = error instanceof Error ? error.message.slice(0, 1024) : "Host request authority failed";
      if (!terminal) send({ type: "http-response", requestId: request.requestId, kind: "blocked", reason: event.reason });
    } finally {
      clearTimeout(timeout); controller.signal.removeEventListener("abort", onAbort); requests.delete(request.requestId);
    }
  };
  worker.process.once("error", fail);
  worker.process.once("close", (code, signal) => {
    if (!closing) fail(new Error(`Browser worker exited (${signal ?? code ?? "unknown"})${diagnostic ? `: ${diagnostic}` : ""}`));
    options.signal?.removeEventListener("abort", cancelled);
    exited.resolve();
  });
  worker.process.stderr.on("data", (chunk: Buffer) => {
    if (diagnostic.length < 4096) diagnostic += chunk.toString("utf8").slice(0, 4096 - diagnostic.length);
  });
  worker.process.stdin.on("error", fail);
  worker.process.stdout.on("data", (chunk: Buffer) => {
    if (terminal) return;
    try {
      buffer = Buffer.concat([buffer, chunk]);
      let end: number;
      while ((end = buffer.indexOf(10)) >= 0) {
        if (end > limits.maxMessageBytes) throw new Error("Browser IPC response exceeds bound");
        const message: unknown = JSON.parse(buffer.subarray(0, end).toString("utf8"));
        buffer = buffer.subarray(end + 1);
        if (!record(message)) throw new Error("Malformed browser IPC response");
        if (message.type === "fatal" && typeof message.message === "string") throw new Error(message.message.slice(0, 4096));
        if (message.type === "ready") {
          if (initialized || message.protocol !== 1 || typeof message.browserVersion !== "string" || message.browserVersion.length > 256) throw new Error("Invalid browser handshake");
          initialized = true; ready.resolve(message.browserVersion); continue;
        }
        if (!initialized) throw new Error("Browser responded before handshake");
        if (message.type === "http-request") { void serve(message.request).catch(fail); continue; }
        if (message.type === "http-cancel" && typeof message.requestId === "string") {
          const controller = requests.get(message.requestId);
          if (!controller) throw new Error("Unknown browser request cancellation");
          controller.abort(new Error("Browser request cancelled"));
          continue;
        }
        if (message.type === "unsupported" && typeof message.reason === "string" && message.reason.length <= 2048) {
          if (unsupported.size >= 128) throw new Error("Browser unsupported-event bound exceeded");
          unsupported.add(message.reason); continue;
        }
        if (message.type === "http-settled" && typeof message.requestId === "string") {
          const event = traffic.find(item => item.requestId === message.requestId);
          if (!event || event.delivered) throw new Error("Unknown browser delivery receipt");
          event.delivered = true; continue;
        }
        const call = typeof message.id === "string" ? calls.get(message.id) : undefined;
        if (!call) throw new Error("Unknown browser operation response");
        if (message.type === "error" && typeof message.message === "string") {
          calls.delete(String(message.id)); call.cleanup(); call.reject(new Error(message.message.slice(0, 2048))); continue;
        }
        if (message.type !== "result" || (call.kind !== "evaluate" && !snapshotShape(message.value, limits.maxDomChars))) throw new Error("Malformed browser operation result");
        if (call.kind === "evaluate" && JSON.stringify(message.value).length > limits.maxEvaluationChars) throw new Error("Browser evaluation result exceeds bound");
        calls.delete(String(message.id)); call.cleanup(); call.resolve(message.value);
      }
      if (buffer.length > limits.maxMessageBytes) throw new Error("Browser IPC response exceeds bound");
    } catch (error) { fail(error instanceof Error ? error : new Error(String(error))); }
  });
  options.signal?.addEventListener("abort", cancelled, { once: true });
  const startup = setTimeout(() => fail(new Error("Contained Chromium startup timed out; strict Linux IPC policy remains unchanged")),
    limit(options.startupTimeoutMs, 30_000, 120_000, "startupTimeoutMs"));
  if (options.signal?.aborted) cancelled();
  try {
    const evidence = (): BrowserEvidence => {
      const receipts = traffic.map(event => ({ ...event }));
      return { traffic: receipts, unsupported: [...unsupported], evidenceEligible: !terminal && unsupported.size === 0 && receipts.length > 0 &&
        requests.size === 0 && receipts.every(event => event.outcome === "fulfilled" && event.delivered && !!event.receiptId) };
    };
    const browserVersion = await ready.promise;
    const invoke = async (kind: "snapshot" | "evaluate" | "navigate", payload: object, signal?: AbortSignal): Promise<BrowserProof<unknown>> => {
      if (terminal) throw terminal;
      if (signal?.aborted) throw new DOMException("Browser operation cancelled", "AbortError");
      if (calls.size > 0) throw new Error("Browser operations are serialized");
      const id = randomUUID();
      const result = Promise.withResolvers<unknown>();
      const abort = () => fail(new DOMException("Browser operation cancelled", "AbortError"));
      const timer = setTimeout(() => fail(new Error("Browser operation timed out")), limits.operationTimeoutMs);
      calls.set(id, { kind, ...result, cleanup: () => { clearTimeout(timer); signal?.removeEventListener("abort", abort); } });
      signal?.addEventListener("abort", abort, { once: true });
      try { send({ type: kind, id, ...payload }); } catch (error) { fail(error instanceof Error ? error : new Error(String(error))); }
      if (signal?.aborted) abort();
      const value = await result.promise;
      return { value, ...evidence() };
    };
    const dom = async (kind: "snapshot" | "navigate", payload: object, signal?: AbortSignal): Promise<BrowserProof<BrowserSnapshot>> => {
      const result = await invoke(kind, payload, signal);
      if (!snapshotShape(result.value, limits.maxDomChars)) throw new Error("Invalid browser DOM result");
      return { ...result, value: result.value };
    };
    return { browserVersion, evidence,
      navigate: async (url, call) => dom("navigate", { url: httpUrl(url) }, call?.signal),
      snapshot: call => dom("snapshot", {}, call?.signal),
      evaluate: (source, call) => {
        if (typeof source !== "string" || Buffer.byteLength(source) > limits.maxEvaluationChars) return Promise.reject(new Error("Browser evaluation exceeds source bound"));
        return invoke("evaluate", { source }, call?.signal);
      },
      close: async () => {
        closing = true;
        fail(new Error("Browser session closed"));
        await exited.promise;
      },
    };
  } catch (error) { closing = true; fail(error instanceof Error ? error : new Error(String(error))); await exited.promise; throw error; }
  finally { clearTimeout(startup); }
}

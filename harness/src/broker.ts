import { request as httpRequest, type IncomingHttpHeaders } from "node:http";
import { request as httpsRequest } from "node:https";
import { createHmac } from "node:crypto";
import { AsyncLocalStorage } from "node:async_hooks";
import { join, relative } from "node:path";
import { authorize, privateAddress, PolicyError, RequestAdmission } from "./policy";
import { directory, newId, sha256, writeExclusive } from "./paths";
import { RunStore } from "./store";
import { jsonBody, pointer, type Actor, type Receipt, type RequestSpec, type Role, type RunConfig } from "./types";
import { ActorSession, type SessionCredentials, type SessionOperation, type SessionSnapshot, type SessionTransportRequest, type SessionTransportResponse } from "./session";
import { canonical } from "./skill-review";
import { labResetLoopbackHostname } from "./lab-reset";
import { changedJsonPointers, redactedPointer, redactKnownSecrets } from "./redaction";
import { timeBudgetFor } from "./time-budget";
import type { BrowserHeader, BrowserRequest, BrowserResponse } from "./browser-session";
import type { BrowserReceiptEvidence } from "./browser-research-types";

const MAX_BODY = 1024 * 1024;
export interface ResponseData { status: number; headers: Record<string, string>; rawHeaders: string[]; body: Buffer }
export interface HttpBrokerOptions { transport?: typeof sendPinned; signal?: AbortSignal }
interface BrowserExchange { operationId: string; sessionId: string; request: BrowserRequest; receipt?: Receipt; response?: ResponseData }
interface SendOptions {
  credentials?: { headers: Record<string, string>; tag: string };
  lifecycle?: SessionTransportRequest;
  onPrivateResponse?: (value: Omit<SessionTransportResponse, "receiptId">) => void;
  redactor?: ActorSession;
  sessionActor?: Actor;
  revocationCheck?: boolean;
  browser?: BrowserExchange;
}
interface TargetWindow { timeoutMs: number; signal: AbortSignal; check(): number; dispose(): void }
function abortReason(window: TargetWindow): Error {
  try { window.check(); } catch (error) { if (error instanceof Error) return error; }
  return window.signal.reason instanceof Error ? window.signal.reason : new PolicyError("Run target time window was aborted");
}
/** Losing operations may settle later, but cannot write receipts or resume work. */
function withinWindow<T>(start: () => Promise<T>, window?: TargetWindow): Promise<T> {
  if (!window) return start();
  window.check();
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const finish = (callback: () => void): void => { if (settled) return; settled = true; window.signal.removeEventListener("abort", abort); callback(); };
    const abort = (): void => finish(() => reject(abortReason(window)));
    window.signal.addEventListener("abort", abort, { once: true });
    if (window.signal.aborted) { abort(); return; }
    let pending: Promise<T>;
    try { window.check(); pending = start(); } catch (error) { finish(() => reject(error)); return; }
    pending.then(value => finish(() => resolve(value)), error => finish(() => reject(error)));
  });
}
function setCookies(raw: string[]): string[] {
  const values: string[] = [];
  for (let index = 0; index + 1 < raw.length; index += 2) if (raw[index].toLowerCase() === "set-cookie") values.push(raw[index + 1]);
  return values;
}

async function sendPinned(url: URL, addresses: { address: string; family: number }[], method: string, headers: Record<string, string>, body: string | Uint8Array | undefined, timeoutSeconds: number, signal?: AbortSignal): Promise<ResponseData> {
  if (signal?.aborted) throw signal.reason instanceof Error ? signal.reason : new PolicyError("HTTP request was aborted before dispatch");
  const address = addresses.find(a => a.family === 4) ?? addresses[0];
  const { promise, resolve, reject } = Promise.withResolvers<ResponseData>();
  const send = url.protocol === "https:" ? httpsRequest : httpRequest;
  const req = send({
    protocol: url.protocol, hostname: address.address, port: Number(url.port || (url.protocol === "https:" ? 443 : 80)),
    path: url.pathname + url.search, method, headers: { ...headers, Host: url.host },
    servername: url.hostname.replace(/^\[|\]$/g, ""), agent: false,
  }, res => {
    const chunks: Buffer[] = [];
    let size = 0;
    res.on("data", (part: Buffer) => {
      size += part.length;
      if (size > MAX_BODY) { res.destroy(new Error("Response exceeds complete-evidence byte limit")); return; }
      chunks.push(Buffer.from(part));
    });
    res.on("aborted", () => reject(new Error("HTTP response was aborted before completion")));
    res.on("error", reject);
    res.on("end", () => {
      const normalized: Record<string, string> = {};
      for (const [key, value] of Object.entries(res.headers as IncomingHttpHeaders)) if (value !== undefined) normalized[key] = Array.isArray(value) ? value.join(", ") : value;
      resolve({ status: res.statusCode ?? 0, headers: normalized, rawHeaders: res.rawHeaders, body: Buffer.concat(chunks, size) });
    });
  });
  const timer = setTimeout(() => req.destroy(new Error("HTTP wall-clock deadline exceeded")), timeoutSeconds * 1000);
  const abort = (): void => { req.destroy(signal?.reason instanceof Error ? signal.reason : new Error("HTTP request was aborted")); };
  const cleanup = (): void => { clearTimeout(timer); signal?.removeEventListener("abort", abort); };
  req.on("error", reject);
  req.on("close", cleanup);
  signal?.addEventListener("abort", abort, { once: true });
  if (signal?.aborted) abort();
  if (body !== undefined) req.write(body);
  req.end();
  return promise.finally(cleanup);
}

const BROWSER_REQUEST_HEADERS = /^(?:accept|accept-language|content-type|origin|referer|range|if-none-match|if-modified-since|sec-fetch-(?:dest|mode|site|user))$/i;
const BROWSER_FRAMING_HEADERS = /^(?:connection|keep-alive|proxy-authenticate|proxy-authorization|te|trailer|transfer-encoding|upgrade|content-length)$/i;
function browserResponseHeaders(raw: string[]): BrowserHeader[] {
  const headers: BrowserHeader[] = [];
  for (let index = 0; index + 1 < raw.length; index += 2) if (!BROWSER_FRAMING_HEADERS.test(raw[index])) headers.push({ name: raw[index], value: raw[index + 1] });
  return headers;
}

export class HttpBroker {
  private readonly admission: RequestAdmission;
  private readonly sessions = new Map<string, ActorSession>();
  #legacySecrets = new Set<string>();
  private readonly transport: typeof sendPinned;
  private readonly injectedTransport: boolean;
  private readonly shutdown = new AbortController();
  private readonly signal: AbortSignal;
  private readonly browserSignals = new AsyncLocalStorage<AbortSignal>();
  constructor(readonly config: RunConfig, readonly store: RunStore, options: HttpBrokerOptions = {}) {
    this.signal = options.signal ? AbortSignal.any([options.signal, this.shutdown.signal]) : this.shutdown.signal;
    this.transport = options.transport ?? sendPinned; this.injectedTransport = Boolean(options.transport);
    const budget = timeBudgetFor(store);
    store.set("target_transport_source", this.injectedTransport ? "injected-host-test" : "node-http");
    this.admission = new RequestAdmission(config, { signal: this.signal, check: () => { this.signal.throwIfAborted(); return budget?.assertWork("traffic-init"); } });
    for (const actor of config.actors) if (actor.tokenEnv) { const value = process.env[actor.tokenEnv]; if (value && Buffer.byteLength(value) <= 8192) this.#legacySecrets.add(value); }
  }

  private targetWindow(spec: RequestSpec, role: Role, phase: string, operation?: SessionOperation): TargetWindow {
    this.signal.throwIfAborted();
    const timed = timeBudgetFor(this.store)?.targetWindow(spec, role, phase, operation);
    const browser = this.browserSignals.getStore();
    const signals = [this.signal, ...(timed ? [timed.signal] : []), ...(browser ? [browser] : [])];
    const signal = AbortSignal.any(signals);
    return { timeoutMs: timed?.timeoutMs ?? Math.ceil(this.config.timeoutSeconds * 1000), signal, check: () => { signal.throwIfAborted(); return timed?.check() ?? Math.ceil(this.config.timeoutSeconds * 1000); }, dispose: () => timed?.dispose() };
  }
  redactBrowserObservation(value: string): string { return this.redactSecrets(value); }
  private browserRequestEvidence(id: string, exchange: BrowserExchange): BrowserReceiptEvidence {
    const bytes = exchange.request.body, text = Buffer.from(bytes).toString("utf8");
    const storedVerbatim = this.redactSecrets(text) === text;
    const path = storedVerbatim ? relative(this.store.dir, join(this.store.dir, "evidence", id, "request.body.bin")) : null;
    if (path) writeExclusive(join(this.store.dir, path), bytes);
    const headers = Object.fromEntries(Object.entries(exchange.request.headers).map(([name, value]) => [name, this.redactSecrets(value)]));
    return { operationId: exchange.operationId, sessionId: exchange.sessionId, requestId: exchange.request.requestId, resourceType: exchange.request.resourceType, navigation: exchange.request.navigation, requestBody: { path, sha256: sha256(bytes), bytes: bytes.byteLength, storedVerbatim }, requestHeaders: { values: headers, sha256: sha256(canonical(exchange.request.headers)), storedVerbatim: canonical(headers) === canonical(exchange.request.headers) } };
  }
  private browserFailure(spec: RequestSpec, role: Role, phase: string, exchange: BrowserExchange, caught: unknown): Receipt {
    if (exchange.receipt) return exchange.receipt;
    const id = newId("http"), now = new Date().toISOString();
    const receipt: Receipt = { id, runId: this.store.id, role, phase, startedAt: now, finishedAt: now, request: spec, actor: { id: spec.actor, generation: this.store.generation, ...(spec.actor === "anonymous" ? { credentialTag: "anonymous" } : {}) }, url: exchange.request.url, status: null, responseHeaders: {}, bodyPath: null, bodySha256: null, body: "", error: this.redactSecrets(caught instanceof Error ? caught.message : String(caught)), representation: "node-http-body-not-packet-capture", browser: this.browserRequestEvidence(id, exchange), ...(this.injectedTransport ? { transport: "injected-host-test" as const } : {}) };
    this.store.receipt(receipt, {}); exchange.receipt = receipt; return receipt;
  }
  async browserRequest(request: BrowserRequest, binding: { target: string; actor: string; sessionId: string; operationId: string }, role: Role, phase: string, signal: AbortSignal): Promise<BrowserResponse> {
    const exchange: BrowserExchange = { request, sessionId: binding.sessionId, operationId: binding.operationId };
    let spec: RequestSpec = { target: binding.target, actor: binding.actor, path: "/", method: request.method };
    return this.browserSignals.run(signal, async () => {
      try {
        if (this.config.browser?.schemaVersion !== 1) throw new PolicyError("Browser target execution is not enabled");
        if (!/^browser_[a-f0-9]{32}$/.test(binding.sessionId) || !/^browserop_[a-f0-9]{32}$/.test(binding.operationId)) throw new PolicyError("Invalid host browser binding");
        const target = this.config.targets.find(item => item.id === binding.target), url = new URL(request.url);
        spec = { ...spec, path: url.pathname + url.search };
        if (!target || url.origin !== target.origin || url.username || url.password || url.hash || !["http:", "https:"].includes(url.protocol)) throw new PolicyError("Browser destination is outside its bound target");
        if (!/^[A-Z]{1,20}$/.test(request.method)) throw new PolicyError("Invalid browser method");
        if (request.body.byteLength > MAX_BODY || ["GET", "HEAD"].includes(request.method) && request.body.byteLength !== 0) throw new PolicyError("Unsupported browser request body");
        for (const [name, value] of Object.entries(request.headers)) if (!BROWSER_REQUEST_HEADERS.test(name) || /[\x00-\x1f\x7f]/.test(value)) throw new PolicyError("Browser supplied an unapproved request header");
        const receipt = await this.requestWithOptions(spec, role, phase, { browser: exchange });
        if (receipt.error !== null || !exchange.response) return { kind: "blocked", reason: (receipt.error ?? "Browser response is unavailable").slice(0, 2048), receiptId: receipt.id };
        return { kind: "response", status: exchange.response.status, headers: browserResponseHeaders(exchange.response.rawHeaders), body: exchange.response.body, receiptId: receipt.id };
      } catch (error) {
        const receipt = this.browserFailure(spec, role, phase, exchange, error);
        return { kind: "blocked", reason: this.redactSecrets(error instanceof Error ? error.message : String(error)).slice(0, 2048), receiptId: receipt.id };
      }
    });
  }
  private actor(id: string): Actor | null {
    if (id === "anonymous") return null;
    const actor = this.config.actors.find(a => a.id === id);
    if (!actor) throw new PolicyError("Unknown actor handle");
    return actor;
  }
  private legacyCredentials(actor: Actor | null): { headers: Record<string, string>; tag: string } {
    if (actor === null) return { headers: {}, tag: "anonymous" };
    const token = actor.tokenEnv ? process.env[actor.tokenEnv] : undefined;
    if (!token || Buffer.byteLength(token) > 8192 || /[\r\n]/.test(token)) throw new PolicyError(`Missing or invalid dedicated credential reference for actor ${actor.id}`);
    this.#legacySecrets.add(token);
    return { headers: { Authorization: `Bearer ${token}` }, tag: createHmac("sha256", this.store.key).update(token).digest("hex") };
  }
  /** Persist/model-facing diagnostics use the same known-secret policy as bodies. */
  private redactSecrets(value: string, extra: string[] = []): string {
    let safe = value;
    for (const manager of this.sessions.values()) safe = manager.redact(safe);
    return redactKnownSecrets(safe, [...extra, ...this.#legacySecrets]);
  }
  private session(actor: Actor): ActorSession {
    if (!actor.session) throw new PolicyError("Actor has no lifecycle session");
    const existing = this.sessions.get(actor.id); if (existing) return existing;
    const target = this.config.targets.find(target => target.id === actor.session!.target)!;
    const previous = this.store.get(`session:${actor.id}`);
    const manager = new ActorSession(actor.session, { actorId: actor.id, userId: actor.userId, tenantId: actor.tenantId, role: actor.role,
      runId: this.store.id, generation: this.store.generation, key: this.store.key, targetOrigin: target.origin, allowInsecureLocal: target.allowLocal },
      async request => this.lifecycle(actor, request), { previous: previous ? JSON.parse(previous) : undefined, onTransition: snapshot => {
        this.store.set(`session:${actor.id}`, JSON.stringify(snapshot)); this.store.event("session_transition", snapshot);
      } });
    this.sessions.set(actor.id, manager); return manager;
  }
  private async lifecycle(actor: Actor, operation: SessionTransportRequest): Promise<SessionTransportResponse> {
    if (operation.headers.Cookie && actor.session?.mode === "cookie") {
      const path = new URL(operation.request.path, this.config.targets.find(target => target.id === actor.session!.target)!.origin).pathname, prefix = actor.session.cookiePath!;
      if (!(prefix === "/" || path === prefix || path.startsWith(prefix + "/"))) throw new PolicyError("Lifecycle cookie would leave its configured path");
    }
    let privateResponse: Omit<SessionTransportResponse, "receiptId"> | undefined;
    const tag = createHmac("sha256", this.store.key).update(canonical(operation.headers)).digest("hex");
    const receipt = await this.send(operation.request, "validator", newId(`session_${operation.operation}`), { id: actor.id, generation: this.store.generation, credentialTag: tag }, {
      credentials: { headers: operation.headers, tag }, lifecycle: operation,
      onPrivateResponse: result => { privateResponse = result; },
    });
    return { receiptId: receipt.id, status: receipt.status, error: receipt.error, json: privateResponse?.json, setCookies: privateResponse?.setCookies };
  }
  async sessionOperation(actorId: string, operation: SessionOperation): Promise<SessionSnapshot> {
    this.signal.throwIfAborted();
    const actor = this.actor(actorId); if (!actor?.session) throw new PolicyError("Session lifecycle requires a configured owned actor");
    const budget = timeBudgetFor(this.store), endpoint = actor.session[operation];
    const window = endpoint ? this.targetWindow({ target: actor.session.target, actor: actor.id, path: endpoint.path, method: endpoint.method, ...(endpoint.body ? { body: endpoint.body } : {}) }, "validator", newId(`session_${operation}`), operation) : undefined;
    try {
      if (window) window.check(); else budget?.assertWork("session-" + operation);
      const manager = this.session(actor), result = await (operation === "login" ? manager.login() : operation === "refresh" ? manager.refresh() : manager.logout());
      window?.check(); return result;
    } catch (error) { window?.check(); throw error; }
    finally { window?.dispose(); }
  }
  sessionSnapshots(): SessionSnapshot[] { return [...this.sessions.values()].map(session => session.snapshot()); }
  async logoutAndCheck(actorId: string): Promise<{ snapshot: SessionSnapshot; receipt: Receipt; outcome: "identity-still-readable" | "denial-observed-without-declared-identity" | "inconclusive" }> {
    const actor = this.actor(actorId); if (!actor?.session?.logout) throw new PolicyError("Logout check requires an explicitly configured owned session logout");
    const phase = newId("session_revocation");
    const window = this.targetWindow({ target: actor.session.target, actor: actor.id, path: actor.identityPath, method: "GET" }, "validator", phase);
    try {
      window?.check();
      const manager = this.session(actor); await manager.ensure();
      window?.check();
      const frozen: SessionCredentials = manager.credentials(actor.session.target, actor.identityPath);
      const snapshot = await manager.logout();
      window?.check();
      const receipt = await this.send({ target: actor.session.target, actor: actor.id, path: actor.identityPath, method: "GET" }, "validator", phase,
        { id: actor.id, generation: this.store.generation, credentialTag: frozen.tag }, { credentials: frozen, redactor: manager, sessionActor: actor, revocationCheck: true });
      let outcome: "identity-still-readable" | "denial-observed-without-declared-identity" | "inconclusive" = "inconclusive";
      if (!receipt.error && receipt.bodyPath && receipt.status !== null && receipt.status < 500 && !Object.values(actor.identityFields).some(path => redactedPointer(receipt, path))) {
        try {
          const body = jsonBody(receipt);
          const same = pointer(body, actor.identityFields.userId) === actor.userId && pointer(body, actor.identityFields.tenantId) === actor.tenantId && pointer(body, actor.identityFields.role) === actor.role;
          if (same) outcome = "identity-still-readable";
          else if ([401, 403].includes(receipt.status)) outcome = "denial-observed-without-declared-identity";
        } catch { /* A non-JSON or empty denial isn't a declared identity witness. */ }
      }
      this.store.event("session_logout_identity_check", { actorId, receiptId: receipt.id, outcome, scope: "configured-identity-endpoint-only-not-universal-revocation" });
      window?.check();
      return { snapshot, receipt, outcome };
    } catch (error) { window?.check(); throw error; }
    finally { window?.dispose(); }
  }
  private reserveTargetRequest(): void {
    this.store.db.transaction(() => {
      const used = Number(this.store.get("target_dispatch_count") ?? 0);
      if (used >= this.config.maxRequests) throw new PolicyError("Run-wide target request budget exhausted");
      this.store.set("target_dispatch_count", String(used + 1));
    }).immediate();
  }
  private async send(spec: RequestSpec, role: Role, phase: string, actorEvidence: Receipt["actor"], options: SendOptions = {}): Promise<Receipt> {
    const window = this.targetWindow(spec, role, phase, options.lifecycle?.operation);
    try {
      const startedAt = new Date().toISOString();
      const id = newId("http");
      const browserEvidence = options.browser ? this.browserRequestEvidence(id, options.browser) : undefined;
      let url = "";
      let result: ResponseData | null = null;
      let error: string | null = null;
      let headers: Record<string, string> = {};
      let bodyText = "";
      let bodyPath: string | null = null;
      let bodySha256: string | null = null;
      let responseHeaders: Record<string, string> = {};
      let redaction: Receipt["redaction"];
      let windowError: unknown;
      const observeWindow = (): void => { try { window?.check(); } catch (error) { windowError = error; } };
      try {
        window?.check();
        const approved = await withinWindow(() => authorize(this.config, spec), window);
        window?.check();
        url = approved.url.toString();
        const actor = this.actor(spec.actor);
        if (/^lab_reset_(?:before|after)_/.test(phase) && approved.addresses.some(address => !labResetLoopbackHostname(address.address))) throw new PolicyError("Lab reset DNS resolution is not loopback; mutation denied");
        if (actor?.session && approved.url.protocol === "http:" && (!approved.target.allowLocal || approved.addresses.some(address => !privateAddress(address.address)))) throw new PolicyError("HTTP session credentials require an explicitly allowed pinned private/local destination");
        const current = options.lifecycle || options.revocationCheck ? options.credentials! : actor?.session ? this.session(actor).credentials(spec.target, spec.path) : this.legacyCredentials(actor);
        if (options.credentials && options.credentials.tag !== current.tag) throw new PolicyError("Credential changed after identity verification");
        const credential = options.credentials ?? current;
        if (actorEvidence.credentialTag && actorEvidence.credentialTag !== credential.tag) throw new PolicyError("Credential changed after identity verification");
        headers = { Accept: options.browser ? "*/*" : "application/json", "Accept-Encoding": "identity", "Cache-Control": "no-cache", ...(options.browser ? options.browser.request.headers : {}), ...credential.headers };
        const wireBody = options.lifecycle ? options.lifecycle.wireBody : spec.body;
        const payload: string | Uint8Array | undefined = options.browser ? options.browser.request.body.byteLength ? options.browser.request.body : undefined : wireBody === undefined ? undefined : JSON.stringify(wireBody);
        if (payload !== undefined) {
          const length = typeof payload === "string" ? Buffer.byteLength(payload) : payload.byteLength;
          if (length > MAX_BODY) throw new PolicyError("Request body exceeds pilot limit");
          if (!options.browser) headers["Content-Type"] = "application/json";
          headers["Content-Length"] = String(length);
        }
        await this.admission.acquire(approved.url.hostname, window ? { signal: window.signal, check: () => window.check() } : undefined);
        if (!options.lifecycle && !options.revocationCheck) {
          const fresh = actor?.session ? this.session(actor).credentials(spec.target, spec.path) : this.legacyCredentials(actor);
          if (fresh.tag !== credential.tag) throw new PolicyError("Credential changed while awaiting traffic admission; dispatch denied");
        }
        window?.check();
        this.reserveTargetRequest();
        this.store.event("target_dispatch_admitted", { id, role, phase, target: spec.target, actor: spec.actor, method: (spec.method ?? "GET").toUpperCase(), url, ...(this.injectedTransport ? { transport: "injected-host-test" } : {}) });
        result = await withinWindow(() => {
          const timeoutSeconds = window ? Math.min(this.config.timeoutSeconds, window.check() / 1000) : this.config.timeoutSeconds;
          return this.transport(approved.url, approved.addresses, (spec.method ?? "GET").toUpperCase(), headers, payload, timeoutSeconds, window?.signal);
        }, window);
        // A response already observed when the clock expires remains evidence,
        // but is never eligible for identity/session/checker success.
        observeWindow();
        const cookies = setCookies(result.rawHeaders);
        const configuredCookieNames = new Set(this.config.actors.flatMap(actor => actor.session?.cookieNames ?? []));
        const newCookieValues = cookies.map(value => value.split(";", 1)[0]).flatMap(pair => {
          const at = pair.indexOf("=");
          if (at <= 0) return [];
          const name = pair.slice(0, at).trim(), value = pair.slice(at + 1);
          return value && (configuredCookieNames.has(name) || value.length >= 12) ? [value] : [];
        });
        if (options.browser) for (const value of newCookieValues) this.#legacySecrets.add(value);
        const protect = (text: string): string => this.redactSecrets(text, newCookieValues);
        const protectHeaderName = (name: string, index: number): string => {
          let safe = name;
          for (const manager of this.sessions.values()) safe = Object.keys(manager.redactHeaders({ [safe]: "" }))[0];
          return [...newCookieValues, ...this.#legacySecrets].some(secret => secret && name.toLowerCase().includes(secret.toLowerCase())) ? `x-redacted-header-${index}` : safe;
        };
        responseHeaders = options.lifecycle ? {} : Object.fromEntries(Object.entries(result.headers).map(([name, value], index) => [protectHeaderName(name, index), /^(set-cookie|authorization|cookie|proxy-authorization)$/i.test(name) ? "[redacted]" : protect(value)]));
        const safeRawHeaders = options.lifecycle ? [] : result.rawHeaders.map((value, index) => index % 2 === 0 ? protectHeaderName(value, index) : /^(set-cookie|authorization|cookie|proxy-authorization)$/i.test(result!.rawHeaders[index - 1]) ? "[redacted]" : protect(value));
        let decoded = "";
        let undecodable = false;
        try { decoded = new TextDecoder("utf-8", { fatal: true, ignoreBOM: Boolean(options.browser) }).decode(result.body); }
        catch { if (!options.browser) error = "Response is not complete UTF-8 JSON evidence"; undecodable = true; }
        let bytes = result.body;
        if (options.browser && browserEvidence) {
          bodyText = undecodable ? "" : protect(decoded);
          const bodyChanged = !undecodable && bodyText !== decoded;
          if (bodyChanged) bytes = Buffer.from(bodyText);
          const binarySecret = undecodable && protect(result.body.toString("utf8")) !== result.body.toString("utf8");
          const headersChanged = canonical(responseHeaders) !== canonical(result.headers) || JSON.stringify(safeRawHeaders) !== JSON.stringify(result.rawHeaders);
          if (bodyChanged || headersChanged) redaction = { kind: "session-response", rawBodyStored: !bodyChanged, paths: bodyChanged ? changedJsonPointers(decoded, bodyText) : [] };
          if (binarySecret) { bytes = Buffer.from(JSON.stringify({ responseEvidenceSuppressed: true, reason: "known-secret-in-binary" })); redaction = { kind: "ineligible-response", rawBodyStored: false, paths: [""] }; }
          const delivered = browserResponseHeaders(result.rawHeaders), safeDelivered = browserResponseHeaders(safeRawHeaders);
          browserEvidence.response = { bodySha256: sha256(result.body), bodyBytes: result.body.length, bodyStoredVerbatim: bytes.equals(result.body), headers: safeDelivered, headersSha256: sha256(canonical(delivered)), headersStoredVerbatim: canonical(safeDelivered) === canonical(delivered), textDecoded: !undecodable, framing: "fetch-fulfill-filter-v1" };
        } else if (options.lifecycle) {
          let json: unknown;
          try { json = decoded ? JSON.parse(decoded) : undefined; } catch { /* Manager validates the private response format. */ }
          if (!windowError) options.onPrivateResponse?.({ status: result.status, error, json, setCookies: cookies });
          bodyText = JSON.stringify({ sessionResponseRedacted: true }); bytes = Buffer.from(bodyText);
          redaction = { kind: "session-lifecycle", rawBodyStored: false, operation: options.lifecycle.operation, paths: [""] };
        } else {
          bodyText = protect(decoded);
          const bodyChanged = bodyText !== decoded;
          if (bodyChanged || !Buffer.from(decoded).equals(result.body)) bytes = Buffer.from(bodyText);
          const headersChanged = canonical(responseHeaders) !== canonical(result.headers) || JSON.stringify(safeRawHeaders) !== JSON.stringify(result.rawHeaders);
          if (bodyChanged || headersChanged) redaction = { kind: "session-response", rawBodyStored: bytes.equals(result.body), paths: changedJsonPointers(decoded, bodyText) };
          else if (!Buffer.from(decoded).equals(result.body)) redaction = { kind: "response-normalization", rawBodyStored: false, paths: [] };
          if (options.sessionActor?.session?.mode === "cookie" && cookies.length && !options.revocationCheck) {
            const sent = new Map((credential.headers.Cookie ?? "").split(/;\s*/).filter(Boolean).map(part => { const at = part.indexOf("="); return [part.slice(0, at), part.slice(at + 1)]; }));
            if (cookies.some(cookie => { const pair = cookie.split(";", 1)[0]; const at = pair.indexOf("="); return options.sessionActor!.session!.cookieNames!.includes(pair.slice(0, at)) && sent.get(pair.slice(0, at)) !== pair.slice(at + 1); })) {
              error = "Cookie rotated outside the configured lifecycle; fresh identity cannot be bound to a later probe";
              bodyText = JSON.stringify({ sessionResponseRedacted: true, reason: "unconfigured-cookie-rotation" }); bytes = Buffer.from(bodyText);
              redaction = { kind: "session-response", rawBodyStored: false, paths: [""] };
            }
          }
        }
        if (!options.browser && !options.lifecycle && (undecodable || result.headers["content-encoding"] && result.headers["content-encoding"] !== "identity")) {
          bodyText = JSON.stringify({ responseEvidenceSuppressed: true, reason: undecodable ? "invalid-utf8" : "unsupported-content-encoding" }); bytes = Buffer.from(bodyText);
          redaction = { kind: "ineligible-response", rawBodyStored: false, paths: [""] };
        }
        const evidenceDir = directory(join(this.store.dir, "evidence", id));
        writeExclusive(join(evidenceDir, "response.body.bin"), bytes);
        writeExclusive(join(evidenceDir, "response.headers.json"), JSON.stringify({ status: result.status, rawHeaders: safeRawHeaders }, null, 2));
        bodyPath = relative(this.store.dir, join(evidenceDir, "response.body.bin"));
        bodySha256 = sha256(bytes);
        if (!options.browser && result.status >= 300 && result.status < 400) {
          // No redirect transport is available to the model. A redirected request is not proof.
          error = "Redirect not followed by the strict pilot profile; destination requires a separate scoped request";
        }
        if (!options.browser && result.headers["content-encoding"] && result.headers["content-encoding"] !== "identity") error = "Encoded response suppressed and not eligible for JSON semantic validation";
      } catch (caught) {
        observeWindow();
        const safe = this.redactSecrets(caught instanceof Error ? caught.message : String(caught));
        // A failed lifecycle response may contain newly issued material that the
        // manager never got to register. Keep those private details wholly out.
        error = options.lifecycle ? "Session lifecycle request failed; private transport details suppressed" : safe;
      }
      observeWindow();
      if (windowError) error = options.lifecycle ? "Session lifecycle request failed; time-budget window is unavailable; private transport details suppressed" : this.redactSecrets(windowError instanceof Error ? windowError.message : "Run target time budget expired; response is ineligible");
      const receipt: Receipt = {
        id, runId: this.store.id, role, phase, startedAt, finishedAt: new Date().toISOString(), request: spec,
        actor: actorEvidence, url, status: result?.status ?? null, responseHeaders,
        bodyPath, bodySha256, body: bodyText, error, representation: "node-http-body-not-packet-capture",
        ...(redaction ? { redaction } : {}),
        ...(browserEvidence ? { browser: browserEvidence } : {}),
        ...(this.injectedTransport ? { transport: "injected-host-test" as const } : {}),
      };
      this.store.receipt(receipt, headers);
      if (options.browser) { options.browser.receipt = receipt; if (result && error === null) options.browser.response = result; }
      return receipt;
    } finally { window?.dispose(); }
  }
  private async requestWithOptions(spec: RequestSpec, role: Role, phase: string, options: SendOptions = {}): Promise<Receipt> {
    const window = this.targetWindow(spec, role, phase);
    try {
      window?.check();
      const method = (spec.method ?? "GET").toUpperCase();
      if (role === "researcher" && !["GET", "HEAD"].includes(method)) throw new PolicyError("Researcher pilot capability is read-only; state-changing recipes belong to the independent validator");
      const actor = this.actor(spec.actor);
      if (actor === null) { const receipt = await this.send(spec, role, phase, { id: "anonymous", generation: this.store.generation, credentialTag: "anonymous" }, options); window?.check(); return receipt; }
      let manager: ActorSession | undefined;
      let credential: { headers: Record<string, string>; tag: string };
      if (actor.session) {
        manager = this.session(actor); await manager.ensure(); window?.check(); credential = manager.credentials(spec.target, spec.path);
        if (manager.credentials(spec.target, actor.identityPath).tag !== credential.tag) throw new PolicyError("Session identity/probe credentials do not match");
      } else credential = this.legacyCredentials(actor);
      const identity = await this.send({ target: spec.target, actor: actor.id, path: actor.identityPath, method: "GET" }, role, phase, {
        id: actor.id, generation: this.store.generation, credentialTag: credential.tag,
      }, { credentials: credential, redactor: manager, sessionActor: actor });
      window?.check();
      if (identity.error || identity.status !== 200) throw new PolicyError("Fresh identity request failed; no authorization probe was sent");
      const body = jsonBody(identity);
      if (Object.values(actor.identityFields).some(path => redactedPointer(identity, path))) throw new PolicyError("Fresh identity fields were redacted; no probe is authorized");
      const observed = {
        userId: pointer(body, actor.identityFields.userId), tenantId: pointer(body, actor.identityFields.tenantId), role: pointer(body, actor.identityFields.role),
      };
      if (observed.userId !== actor.userId || observed.tenantId !== actor.tenantId || observed.role !== actor.role) {
        this.store.event("actor_identity_mismatch", { actor: actor.id, identityReceiptId: identity.id, matches: {
          userId: observed.userId === actor.userId, tenantId: observed.tenantId === actor.tenantId, role: observed.role === actor.role,
        } });
        throw new PolicyError("Observed account, role or tenant does not match the declared actor");
      }
      const receipt = await this.send(spec, role, phase, {
        id: actor.id, userId: actor.userId, tenantId: actor.tenantId, role: actor.role,
        generation: this.store.generation, credentialTag: credential.tag, identityReceiptId: identity.id,
      }, { ...options, credentials: credential, redactor: manager, sessionActor: actor });
      window?.check(); return receipt;
    } catch (error) { window?.check(); throw error; }
    finally { window?.dispose(); }
  }
  async request(spec: RequestSpec, role: Role, phase: string): Promise<Receipt> { return this.requestWithOptions(spec, role, phase); }
  close(): void { if (!this.shutdown.signal.aborted) this.shutdown.abort(new Error("Target broker closed")); this.admission.close(); }
}

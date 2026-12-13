import { createHmac } from "node:crypto";
import { parseWitness, type JsonValue } from "./witness";
import type { RequestSpec } from "./types";
import { redactKnownSecrets } from "./redaction";

export type SessionOperation = "login" | "refresh" | "logout";
export type SessionState = "empty" | "authenticating" | "active" | "refreshing" | "logging-out" | "logged-out" | "blocked";
export interface SessionEndpoint {
  path: string;
  method: "POST" | "DELETE";
  expectStatus: number[];
  body?: { [key: string]: JsonValue };
  bodyEnv?: Record<string, string>;
  refreshTokenBodyPointer?: string;
}
export interface SessionConfig {
  schemaVersion: 1;
  target: string;
  mode: "bearer" | "cookie";
  login: SessionEndpoint;
  refresh?: SessionEndpoint;
  logout?: SessionEndpoint;
  accessTokenPointer?: string;
  refreshTokenPointer?: string;
  expiresInPointer?: string;
  lifetimeSeconds: number;
  refreshSkewSeconds: number;
  maxLifecycleRequests: number;
  cookieNames?: string[];
  cookiePath?: string;
}
export interface SessionParseContext {
  actorId?: string;
  targets?: readonly { id: string; origin: string; pathPrefixes: string[]; methods: string[]; allowLocal?: boolean }[];
}
export interface SessionBinding {
  actorId: string;
  userId: string;
  tenantId: string;
  role: string;
  runId: string;
  generation: number;
  key: Uint8Array;
  targetOrigin: string;
  allowInsecureLocal?: boolean;
}
export interface SessionTransportRequest {
  operation: SessionOperation;
  /** Safe canonical request for receipts. This body never contains env/token values. */
  request: RequestSpec;
  /** Host-only wire material. It must never be persisted, logged or sent to a model. */
  wireBody?: JsonValue;
  headers: Record<string, string>;
  sensitiveResponsePointers: string[];
  redactSetCookie: true;
  responseEvidencePolicy: "entire-lifecycle-body-redacted";
}
export interface SessionTransportResponse {
  receiptId: string;
  status: number | null;
  error: string | null;
  /** Private raw decoded response. Only this in-memory manager may consume it. */
  json?: unknown;
  /** Individual raw Set-Cookie header values, never a comma-joined header. */
  setCookies?: readonly string[];
}
export type SessionTransport = (request: SessionTransportRequest) => Promise<SessionTransportResponse>;
export interface SessionCredentials {
  headers: Record<string, string>;
  tag: string;
  credentialGeneration: number;
  expiresAt: number;
}
export interface SessionSnapshot {
  schemaVersion: 1;
  kind: "owned-account-session-state";
  actorId: string;
  target: string;
  runId: string;
  generation: number;
  declaredIdentity: { userId: string; tenantId: string; role: string };
  identityBasis: "operator-declared-awaiting-fresh-broker-identity";
  mode: "bearer" | "cookie";
  state: SessionState;
  credentialGeneration: number;
  credentialPresent: boolean;
  cookies: { name: string; path: string; hostOnly: true; secure: boolean; httpOnly: boolean; sameSite: "strict" | "lax" | "none" | "unspecified" | "unrecognized"; expiresAt: number | null }[];
  expiresAt: number | null;
  expiryBasis: "operator-lifetime" | "response-duration-bounded-by-operator" | null;
  lifecycleAttempts: number;
  lastOperation: SessionOperation | null;
  lastReceiptId: string | null;
  lastStatus: number | null;
  operationInFlight: boolean;
  requiresReconciliation: boolean;
  serverLogoutAcknowledged: boolean;
  logoutProofBasis: "not-observed" | "configured-endpoint-acknowledgement-not-revocation";
}
export interface SessionOptions {
  env?: Record<string, string | undefined>;
  now?: () => number;
  onTransition?: (snapshot: SessionSnapshot) => void;
  previous?: SessionSnapshot;
}
export class SessionError extends Error {
  constructor(readonly code: string, message: string) { super(message); this.name = "SessionError"; }
}
interface SessionCookie { value: string; expiresAt: number | null; secure: boolean; httpOnly: boolean; sameSite: "strict" | "lax" | "none" | "unspecified" | "unrecognized" }

const MAX_SECRET_BYTES = 8192;
const ENV = /^HARNESS_ACTOR_[A-Z0-9_]+$/;
const TOKEN = /^[A-Za-z0-9._~+\/=-]+$/;
const COOKIE_NAME = /^[A-Za-z0-9_.-]{1,64}$/;
const PRIVATE_INPUT = "[redacted-session-input]";
const PRIVATE_REFRESH = "[redacted-session-refresh-token]";
const SESSION_SECRET = "[redacted-session-secret]";

function fail(message: string): never { throw new SessionError("configuration", message); }
function plain(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
    ![Object.prototype, null].includes(Object.getPrototypeOf(value))) fail(label + " must be a plain object");
  if (Object.getOwnPropertySymbols(value).length) fail(label + " cannot contain symbols");
  const result: Record<string, unknown> = {};
  for (const key of Object.getOwnPropertyNames(value)) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key)!;
    if (!Object.hasOwn(descriptor, "value") || !descriptor.enumerable) fail(label + " cannot contain accessors or hidden properties");
    Object.defineProperty(result, key, { value: descriptor.value, enumerable: true, writable: true });
  }
  return result;
}
function text(value: unknown, label: string, max = 512): string {
  if (typeof value !== "string" || !value.trim() || value.length > max || /[\x00-\x1f\x7f]/.test(value)) fail("Invalid " + label);
  return value;
}
function integer(value: unknown, fallback: number, label: string, min: number, max: number): number {
  const result = value === undefined ? fallback : value;
  if (typeof result !== "number" || !Number.isSafeInteger(result) || result < min || result > max) fail("Invalid " + label);
  return result;
}
function pointerText(value: unknown, label: string): string {
  const result = text(value, label);
  if (!result.startsWith("/") || /~(?![01])/.test(result)) fail("Invalid " + label);
  if (result.slice(1).split("/").some(part => ["__proto__", "prototype", "constructor"].includes(part.replaceAll("~1", "/").replaceAll("~0", "~")))) fail("Reserved session body pointer");
  return result;
}
function readPointer(value: unknown, path: string): unknown {
  let current = value;
  for (const part of path.slice(1).split("/").map(part => part.replaceAll("~1", "/").replaceAll("~0", "~"))) {
    if (!current || typeof current !== "object") return undefined;
    if (Array.isArray(current) && (!/^(0|[1-9][0-9]*)$/.test(part) || !Number.isSafeInteger(Number(part)) || Number(part) >= current.length)) return undefined;
    const descriptor = Object.getOwnPropertyDescriptor(current, part);
    if (!descriptor || !Object.hasOwn(descriptor, "value") || !descriptor.enumerable) return undefined;
    current = descriptor.value;
  }
  return current;
}
function replacePointer(value: unknown, path: string, replacement: JsonValue): void {
  const tokens = path.slice(1).split("/").map(part => part.replaceAll("~1", "/").replaceAll("~0", "~"));
  let current: unknown = value;
  for (const part of tokens.slice(0, -1)) current = readPointer(current, "/" + part.replaceAll("~", "~0").replaceAll("/", "~1"));
  if (!current || typeof current !== "object") fail("Session body replacement requires an existing field");
  const last = tokens.at(-1)!;
  const descriptor = Object.getOwnPropertyDescriptor(current, last);
  if (!descriptor || !Object.hasOwn(descriptor, "value") || !descriptor.enumerable) fail("Session body replacement requires an existing data field");
  Object.defineProperty(current, last, { value: replacement, enumerable: true, configurable: true, writable: true });
}
function cloneJson(value: unknown): JsonValue {
  const parsed = parseWitness({ pointer: "/body", equals: value });
  if (!("equals" in parsed)) fail("Session input must be JSON data");
  return parsed.equals;
}
function cloneBody(value: unknown): { [key: string]: JsonValue } {
  plain(value, "Session body");
  const result = cloneJson(value);
  if (result === null || Array.isArray(result) || typeof result !== "object") fail("Session body must be a JSON object");
  return result;
}
function pathText(value: unknown): string {
  const path = text(value, "session path", 1024);
  if (!path.startsWith("/") || path.startsWith("//") || /[\\#]/.test(path) || /%(?:2f|5c|00)/i.test(path)) fail("Session path must be an unambiguous target-relative path");
  const url = new URL(path, "https://session.invalid");
  if (url.origin !== "https://session.invalid" || url.pathname !== path.split("?")[0]) fail("Session path cannot normalize outside its declared path");
  return path;
}
function allowedKeys(raw: Record<string, unknown>, allowed: string[], label: string): void {
  if (Object.keys(raw).some(key => !allowed.includes(key))) fail("Unsupported " + label + " field");
}
function endpoint(value: unknown, operation: SessionOperation): SessionEndpoint {
  const raw = plain(value, "Session endpoint");
  allowedKeys(raw, ["path", "method", "expectStatus", "body", "bodyEnv", "refreshTokenBodyPointer"], "session endpoint");
  const method = raw.method === undefined ? "POST" : text(raw.method, "session method").toUpperCase();
  if (method !== "POST" && !(operation === "logout" && method === "DELETE")) fail("Lifecycle endpoints allow POST, or DELETE for logout");
  const statuses = raw.expectStatus === undefined ? [200] : cloneJson(raw.expectStatus);
  if (!Array.isArray(statuses) || !statuses.length || statuses.length > 8 || statuses.some(status => !Number.isInteger(status) || Number(status) < 200 || Number(status) > 299)) fail("Lifecycle expected statuses must be successful HTTP responses");
  const result: SessionEndpoint = { path: pathText(raw.path), method, expectStatus: [...new Set(statuses as number[])] };
  if (raw.body !== undefined) result.body = cloneBody(raw.body);
  if (raw.bodyEnv !== undefined) {
    const refs = plain(raw.bodyEnv, "Session environment inputs");
    if (!Object.keys(refs).length || Object.keys(refs).length > 16 || !result.body) fail("Session environment inputs require a bounded body template");
    result.bodyEnv = {};
    for (const [pathValue, env] of Object.entries(refs)) {
      const path = pointerText(pathValue, "session input pointer");
      if (typeof env !== "string" || env.length > 128 || !ENV.test(env)) fail("Session inputs require dedicated HARNESS_ACTOR_* references");
      if (readPointer(result.body, path) !== null) fail("Session private inputs must replace existing null placeholders");
      result.bodyEnv[path] = env;
    }
  }
  if (raw.refreshTokenBodyPointer !== undefined) {
    if (operation === "login" || !result.body) fail("Refresh-token input is only allowed in refresh/logout body templates");
    result.refreshTokenBodyPointer = pointerText(raw.refreshTokenBodyPointer, "refresh-token body pointer");
    if (readPointer(result.body, result.refreshTokenBodyPointer) !== null || result.bodyEnv?.[result.refreshTokenBodyPointer]) fail("Refresh-token input must have a distinct null placeholder");
  }
  return result;
}

/** Config contains only operator-declared public literals and dedicated env references. */
export function parseSession(value: unknown, context: SessionParseContext = {}): SessionConfig {
  const raw = plain(value, "Session");
  allowedKeys(raw, ["schemaVersion", "target", "mode", "login", "refresh", "logout", "accessTokenPointer", "refreshTokenPointer", "expiresInPointer", "lifetimeSeconds", "refreshSkewSeconds", "maxLifecycleRequests", "cookieNames", "cookiePath"], "session");
  if (raw.schemaVersion !== 1 || !["bearer", "cookie"].includes(String(raw.mode))) fail("Unsupported session version/mode");
  const result: SessionConfig = { schemaVersion: 1, target: text(raw.target, "session target", 128), mode: raw.mode as SessionConfig["mode"],
    login: endpoint(raw.login, "login"), lifetimeSeconds: integer(raw.lifetimeSeconds, 300, "session lifetime", 1, 86400),
    refreshSkewSeconds: integer(raw.refreshSkewSeconds, 5, "session refresh skew", 0, 3600),
    maxLifecycleRequests: integer(raw.maxLifecycleRequests, 8, "session lifecycle cap", 1, 64) };
  if (result.refreshSkewSeconds >= result.lifetimeSeconds) fail("Session refresh skew must be smaller than operator lifetime");
  for (const operation of ["refresh", "logout"] as const) if (raw[operation] !== undefined) result[operation] = endpoint(raw[operation], operation);
  for (const key of ["accessTokenPointer", "refreshTokenPointer", "expiresInPointer"] as const) if (raw[key] !== undefined) result[key] = pointerText(raw[key], key);
  if (result.mode === "bearer") {
    if (!result.accessTokenPointer || raw.cookieNames !== undefined || raw.cookiePath !== undefined) fail("Bearer sessions require an access-token pointer and no cookie fields");
  } else {
    const names = cloneJson(raw.cookieNames);
    if (result.accessTokenPointer || !Array.isArray(names) || !names.length || names.length > 8 ||
      names.some(name => typeof name !== "string" || !COOKIE_NAME.test(name)) || new Set(names).size !== names.length) fail("Cookie sessions require 1–8 distinct allowed cookie names and no access-token pointer");
    result.cookieNames = [...names] as string[];
    result.cookiePath = raw.cookiePath === undefined ? "/" : pathText(raw.cookiePath);
    if (result.cookiePath.includes("?") || result.cookiePath !== "/" && result.cookiePath.endsWith("/")) fail("Cookie path must be a stable path prefix");
    for (const operation of [result.refresh, result.logout].filter(Boolean) as SessionEndpoint[]) if (!cookiePathMatches(operation.path, result.cookiePath)) fail("Refresh/logout endpoints must be inside the configured cookie path");
  }
  if ([result.refresh, result.logout].some(operation => operation?.refreshTokenBodyPointer) && !result.refreshTokenPointer) fail("Refresh-token body use requires a response refresh-token pointer");
  if (result.accessTokenPointer && result.accessTokenPointer === result.refreshTokenPointer) fail("Access and refresh token response pointers must differ");
  const target = context.targets?.find(target => target.id === result.target);
  if (context.targets && !target) fail("Unknown session target");
  if (target) {
    const url = new URL(target.origin);
    if (url.protocol !== "https:" && !(url.protocol === "http:" && target.allowLocal === true)) fail("Credential lifecycle requires HTTPS or an explicit local lab target");
    for (const operation of [result.login, result.refresh, result.logout].filter(Boolean) as SessionEndpoint[]) {
      const path = new URL(operation.path, url).pathname;
      if (!target.methods.includes(operation.method) || !target.pathPrefixes.some(prefix => prefix === "/" || path === prefix.replace(/\/$/, "") || path.startsWith(prefix.replace(/\/$/, "") + "/"))) fail("Session lifecycle endpoint is outside declared method/path policy");
    }
  }
  if (context.actorId !== undefined) text(context.actorId, "session actor", 128);
  return result;
}

function cookiePathMatches(path: string, prefix: string): boolean {
  const normalized = new URL(path, "https://session.invalid").pathname;
  return prefix === "/" || normalized === prefix || normalized.startsWith(prefix + "/");
}
function headerSecret(value: unknown, label: string): string {
  if (typeof value !== "string" || !value.length || Buffer.byteLength(value) > MAX_SECRET_BYTES || !TOKEN.test(value)) throw new SessionError("invalid_response", "Session response contains no valid " + label);
  return value;
}
function cookieSecret(value: string): string {
  if (!value.length || Buffer.byteLength(value) > MAX_SECRET_BYTES || !/^[\x21-\x7e]+$/.test(value) || /[;,\\"]/.test(value)) throw new SessionError("invalid_response", "Session response contains an unsupported cookie value");
  return value;
}

/**
 * In-memory actor/target-bound session. No physical transport exists here.
 * The adapter MUST use the normal broker scope/RPS/quota/pinning/receipts and
 * redact the entire lifecycle body plus all Set-Cookie before persistence.
 */
export class ActorSession {
  #config: SessionConfig;
  #binding: SessionBinding;
  #transport: SessionTransport;
  #env: Record<string, string | undefined>;
  #now: () => number;
  #transition?: SessionOptions["onTransition"];
  #state: SessionState = "empty";
  #access: string | null = null;
  #refreshToken: string | null = null;
  #cookies = new Map<string, SessionCookie>();
  #knownSecrets = new Set<string>();
  #expiresAt: number | null = null;
  #expiryBasis: SessionSnapshot["expiryBasis"] = null;
  #credentialGeneration = 0;
  #attempts = 0;
  #operation: SessionOperation | null = null;
  #receiptId: string | null = null;
  #status: number | null = null;
  #flight: Promise<SessionSnapshot> | null = null;
  #serverLogout = false;

  constructor(config: SessionConfig, binding: SessionBinding, transport: SessionTransport, options: SessionOptions = {}) {
    this.#config = parseSession(config);
    const origin = new URL(binding.targetOrigin);
    if (!["https:", "http:"].includes(origin.protocol) || origin.origin !== binding.targetOrigin || origin.username || origin.password ||
      origin.protocol === "http:" && binding.allowInsecureLocal !== true) fail("Session binding requires an exact HTTPS origin or explicit local lab origin");
    if (!/^run_[0-9a-f]{32}$/.test(binding.runId) || !Number.isSafeInteger(binding.generation) || binding.generation < 1 || !(binding.key instanceof Uint8Array) || binding.key.byteLength < 32) fail("Invalid session run/generation/key binding");
    for (const [key, value] of Object.entries({ actorId: binding.actorId, userId: binding.userId, tenantId: binding.tenantId, role: binding.role })) text(value, "session " + key);
    this.#binding = { ...binding, key: Uint8Array.from(binding.key) };
    this.#transport = transport; this.#env = options.env ?? process.env; this.#now = options.now ?? Date.now; this.#transition = options.onTransition;
    if (options.previous) {
      const prior = cloneJson(options.previous) as unknown as SessionSnapshot;
      if (prior.schemaVersion !== 1 || prior.kind !== "owned-account-session-state" || prior.actorId !== binding.actorId || prior.target !== config.target || prior.runId !== binding.runId ||
        !Number.isSafeInteger(prior.generation) || prior.generation >= binding.generation || !Number.isSafeInteger(prior.credentialGeneration) || prior.credentialGeneration < 0 ||
        prior.mode !== config.mode || !["empty", "authenticating", "active", "refreshing", "logging-out", "logged-out", "blocked"].includes(prior.state) ||
        !Number.isSafeInteger(prior.lifecycleAttempts) || prior.lifecycleAttempts < 0 || typeof prior.operationInFlight !== "boolean" || typeof prior.requiresReconciliation !== "boolean" ||
        prior.declaredIdentity.userId !== binding.userId || prior.declaredIdentity.tenantId !== binding.tenantId || prior.declaredIdentity.role !== binding.role) fail("Previous session snapshot is not a prior generation of this actor/run");
      this.#credentialGeneration = prior.credentialGeneration;
      this.#attempts = prior.lifecycleAttempts;
      if (prior.operationInFlight || prior.requiresReconciliation || ["authenticating", "refreshing", "logging-out", "blocked"].includes(prior.state)) {
        this.#state = "blocked";
        this.#notify();
      }
      // Safe prior state never restores credentials or expiry: resume logs in anew.
    }
  }
  snapshot(): SessionSnapshot {
    return { schemaVersion: 1, kind: "owned-account-session-state", actorId: this.#binding.actorId, target: this.#config.target,
      runId: this.#binding.runId, generation: this.#binding.generation,
      declaredIdentity: { userId: this.#binding.userId, tenantId: this.#binding.tenantId, role: this.#binding.role },
      identityBasis: "operator-declared-awaiting-fresh-broker-identity", mode: this.#config.mode, state: this.#state,
      credentialGeneration: this.#credentialGeneration, credentialPresent: this.#access !== null || this.#cookies.size > 0,
      cookies: [...this.#cookies].sort(([a], [b]) => a.localeCompare(b)).map(([name, entry]) => ({ name, path: this.#config.cookiePath!, hostOnly: true,
        secure: entry.secure, httpOnly: entry.httpOnly, sameSite: entry.sameSite, expiresAt: entry.expiresAt })),
      expiresAt: this.#expiresAt, expiryBasis: this.#expiryBasis, lifecycleAttempts: this.#attempts, lastOperation: this.#operation,
      lastReceiptId: this.#receiptId, lastStatus: this.#status, operationInFlight: ["authenticating", "refreshing", "logging-out"].includes(this.#state),
      requiresReconciliation: this.#state === "blocked", serverLogoutAcknowledged: this.#serverLogout,
      logoutProofBasis: this.#serverLogout ? "configured-endpoint-acknowledgement-not-revocation" : "not-observed" };
  }
  toJSON(): SessionSnapshot { return this.snapshot(); }
  #notify(): void {
    try { this.#transition?.(this.snapshot()); }
    catch { this.#clear(); this.#state = "blocked"; throw new SessionError("recording_failed", "Session transition could not be recorded; no further lifecycle dispatch is allowed"); }
  }
  #clear(): void { this.#access = null; this.#refreshToken = null; this.#cookies.clear(); this.#expiresAt = null; this.#expiryBasis = null; this.#serverLogout = false; }
  #clock(): number {
    const now = this.#now();
    if (!Number.isSafeInteger(now) || now < 0) throw new SessionError("clock", "Invalid session clock");
    return now;
  }
  #usable(): boolean { return this.#state === "active" && this.#expiresAt !== null && this.#clock() + this.#config.refreshSkewSeconds * 1000 < this.#expiresAt; }
  #denyTerminal(): void {
    if (this.#state === "blocked") throw new SessionError("reconciliation_required", "Session lifecycle is unresolved; reconcile the target and start a fresh run");
    if (this.#state === "logged-out") throw new SessionError("logged_out", "Session is logged out; a new explicit login or run is required");
  }
  async ensure(): Promise<SessionSnapshot> {
    if (this.#flight) await this.#flight;
    this.#denyTerminal();
    if (this.#usable()) return this.snapshot();
    return this.#launch(this.#state === "active" && this.#config.refresh ? "refresh" : "login");
  }
  async login(): Promise<SessionSnapshot> {
    if (this.#flight) {
      if (this.#operation === "login") return this.#flight;
      throw new SessionError("busy", "Another session lifecycle operation is in progress");
    }
    if (this.#state === "blocked") this.#denyTerminal();
    if (this.#usable()) return this.snapshot();
    return this.#launch("login");
  }
  async refresh(): Promise<SessionSnapshot> {
    if (this.#flight) {
      if (this.#operation === "refresh") return this.#flight;
      throw new SessionError("busy", "Another session lifecycle operation is in progress");
    }
    this.#denyTerminal();
    if (this.#state !== "active" || !this.#config.refresh) throw new SessionError("not_refreshable", "Session has no active refresh lifecycle");
    return this.#launch("refresh");
  }
  async logout(): Promise<SessionSnapshot> {
    if (this.#flight) throw new SessionError("busy", "Another session lifecycle operation is in progress");
    if (this.#state === "blocked") this.#denyTerminal();
    if (this.#state === "logged-out") return this.snapshot();
    if (this.#state === "empty") { this.#clear(); this.#state = "logged-out"; this.#operation = "logout"; this.#notify(); return this.snapshot(); }
    if (!this.#config.logout) throw new SessionError("not_configured", "No server logout endpoint is configured");
    return this.#launch("logout");
  }
  #launch(operation: SessionOperation): Promise<SessionSnapshot> {
    if (this.#flight) return this.#flight;
    const flight = this.#perform(operation);
    this.#flight = flight.finally(() => { this.#flight = null; });
    return this.#flight;
  }
  #privateHeaders(path: string): Record<string, string> {
    if (this.#config.mode === "bearer") return this.#access ? { Authorization: "Bearer " + this.#access } : {};
    if (!cookiePathMatches(path, this.#config.cookiePath!)) throw new SessionError("cookie_scope", "Session cookies are outside their configured path");
    return this.#cookies.size ? { Cookie: [...this.#cookies.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([name, entry]) => name + "=" + entry.value).join("; ") } : {};
  }
  credentials(target: string, path: string): SessionCredentials {
    if (target !== this.#config.target) throw new SessionError("target_scope", "Session credentials cannot be forwarded to another target");
    pathText(path);
    if (!this.#usable()) throw new SessionError("expired_or_inactive", "Session credentials require an active unexpired lifecycle");
    const headers = this.#privateHeaders(path);
    if (!Object.keys(headers).length) throw new SessionError("missing_credentials", "Session has no usable credentials");
    const tag = createHmac("sha256", this.#binding.key).update(JSON.stringify({ actor: this.#binding.actorId, user: this.#binding.userId,
      tenant: this.#binding.tenantId, role: this.#binding.role, runId: this.#binding.runId, generation: this.#binding.generation,
      target: this.#config.target, origin: this.#binding.targetOrigin, credentialGeneration: this.#credentialGeneration, headers })).digest("hex");
    return { headers: { ...headers }, tag, credentialGeneration: this.#credentialGeneration, expiresAt: this.#expiresAt! };
  }
  /** Known issued credentials only; declared user IDs must remain verifiable. */
  redact(text: string): string {
    return redactKnownSecrets(text, [...this.#knownSecrets]);
  }
  redactHeaders(headers: Record<string, string>): Record<string, string> {
    const secrets = [...this.#knownSecrets].map(value => value.toLowerCase());
    return Object.fromEntries(Object.entries(headers).map(([name, value], index) => [secrets.some(secret => name.toLowerCase().includes(secret)) ? "x-redacted-session-header-" + index : name,
      /^(set-cookie|authorization|cookie|proxy-authorization)$/i.test(name) ? SESSION_SECRET : this.redact(value)]));
  }
  #materialize(endpoint: SessionEndpoint): { safe?: JsonValue; wire?: JsonValue } {
    const safe = endpoint.body ? cloneBody(endpoint.body) : undefined;
    const wire = endpoint.body ? cloneBody(endpoint.body) : undefined;
    for (const [path, reference] of Object.entries(endpoint.bodyEnv ?? {})) {
      const value = this.#env[reference];
      if (typeof value !== "string" || !value.length || Buffer.byteLength(value) > MAX_SECRET_BYTES || value.includes("\0")) throw new SessionError("missing_input", "Missing or invalid dedicated session input reference");
      // Explicit actor identity labels already appear in config and must remain
      // available to the broker's fresh whoami proof. All other private input
      // values remain masked if a later ordinary target response echoes them.
      if (![this.#binding.actorId, this.#binding.userId, this.#binding.tenantId, this.#binding.role].includes(value)) this.#knownSecrets.add(value);
      replacePointer(wire, path, value); replacePointer(safe, path, PRIVATE_INPUT);
    }
    if (endpoint.refreshTokenBodyPointer) {
      if (!this.#refreshToken) throw new SessionError("missing_refresh_token", "Session has no refresh token for the configured lifecycle");
      replacePointer(wire, endpoint.refreshTokenBodyPointer, this.#refreshToken); replacePointer(safe, endpoint.refreshTokenBodyPointer, PRIVATE_REFRESH);
    }
    return { safe, wire };
  }
  #expiry(response: SessionTransportResponse): { at: number; basis: NonNullable<SessionSnapshot["expiryBasis"]> } {
    let seconds = this.#config.lifetimeSeconds;
    let basis: NonNullable<SessionSnapshot["expiryBasis"]> = "operator-lifetime";
    if (this.#config.expiresInPointer) {
      const observed = readPointer(response.json, this.#config.expiresInPointer);
      if (typeof observed !== "number" || !Number.isSafeInteger(observed) || observed <= this.#config.refreshSkewSeconds) throw new SessionError("invalid_response", "Session response contains no valid expiry duration");
      seconds = Math.min(observed, seconds); basis = "response-duration-bounded-by-operator";
    }
    const at = this.#clock() + seconds * 1000;
    if (!Number.isSafeInteger(at)) throw new SessionError("invalid_response", "Session expiry is not representable");
    return { at, basis };
  }
  #installCookies(response: SessionTransportResponse, requestPath: string, expiry: number, fresh: boolean): { cookies: Map<string, SessionCookie>; expiresAt: number } {
    if (!Array.isArray(response.setCookies) || response.setCookies.length > 16) throw new SessionError("invalid_response", "Cookie session response has no bounded Set-Cookie list");
    const cookies = fresh ? new Map<string, SessionCookie>() : new Map(this.#cookies);
    for (const [name, entry] of cookies) if (entry.expiresAt !== null && entry.expiresAt <= this.#clock()) cookies.delete(name);
    let expiresAt = expiry, bytes = 0;
    for (const header of response.setCookies) {
      if (typeof header !== "string" || (bytes += Buffer.byteLength(header)) > 32768 || /[\x00-\x1f\x7f]/.test(header)) throw new SessionError("invalid_response", "Invalid private Set-Cookie response");
      const pieces = header.split(";").map(value => value.trim());
      const equal = pieces[0].indexOf("=");
      if (equal <= 0) throw new SessionError("invalid_response", "Malformed private Set-Cookie response");
      const name = pieces[0].slice(0, equal);
      if (!this.#config.cookieNames!.includes(name)) continue;
      const attributes = new Map<string, string>();
      for (const piece of pieces.slice(1)) {
        const index = piece.indexOf("="), key = (index < 0 ? piece : piece.slice(0, index)).toLowerCase();
        if (attributes.has(key)) throw new SessionError("invalid_response", "Duplicate session cookie attribute");
        attributes.set(key, index < 0 ? "" : piece.slice(index + 1));
      }
      if (attributes.has("domain")) throw new SessionError("cookie_scope", "This isolated session profile accepts host-only cookies");
      if (attributes.has("secure") && !this.#binding.targetOrigin.startsWith("https://")) throw new SessionError("cookie_scope", "Secure session cookie cannot be used over local HTTP");
      const defaultPath = new URL(requestPath, this.#binding.targetOrigin).pathname.replace(/\/[^/]*$/, "") || "/";
      const path = attributes.get("path") ?? defaultPath;
      if (path !== this.#config.cookiePath) throw new SessionError("cookie_scope", "Session cookie path differs from its configured scope");
      let expiryValue: number | null = null;
      if (attributes.has("max-age")) {
        const raw = attributes.get("max-age")!;
        if (!/^-?[0-9]+$/.test(raw) || !Number.isSafeInteger(Number(raw))) throw new SessionError("invalid_response", "Invalid session cookie Max-Age");
        expiryValue = this.#clock() + Number(raw) * 1000;
      } else if (attributes.has("expires")) {
        expiryValue = Date.parse(attributes.get("expires")!);
        if (!Number.isFinite(expiryValue)) throw new SessionError("invalid_response", "Invalid session cookie Expires");
      }
      if (expiryValue !== null && expiryValue <= this.#clock() || pieces[0].slice(equal + 1) === "") { cookies.delete(name); continue; }
      if (expiryValue !== null) {
        if (!Number.isSafeInteger(expiryValue)) throw new SessionError("invalid_response", "Session cookie expiry is not representable");
        expiresAt = Math.min(expiresAt, expiryValue);
      }
      const site = attributes.get("samesite")?.toLowerCase();
      const sameSite = site === undefined ? "unspecified" : site === "strict" || site === "lax" || site === "none" ? site : "unrecognized";
      const value = cookieSecret(pieces[0].slice(equal + 1)); cookies.set(name, { value, expiresAt: expiryValue,
        secure: attributes.has("secure"), httpOnly: attributes.has("httponly"), sameSite }); this.#knownSecrets.add(value);
    }
    for (const entry of cookies.values()) if (entry.expiresAt !== null) expiresAt = Math.min(expiresAt, entry.expiresAt);
    if (this.#config.cookieNames!.some(name => !cookies.has(name)) || expiresAt <= this.#clock() + this.#config.refreshSkewSeconds * 1000) throw new SessionError("invalid_response", "Session response does not establish all required unexpired cookies");
    return { cookies, expiresAt };
  }
  async #perform(operation: SessionOperation): Promise<SessionSnapshot> {
    const endpoint = this.#config[operation];
    if (!endpoint) throw new SessionError("not_configured", "Session lifecycle endpoint is not configured");
    try {
      this.#operation = operation; this.#receiptId = null; this.#status = null; this.#serverLogout = false;
      if (this.#attempts >= this.#config.maxLifecycleRequests) throw new SessionError("budget", "Session lifecycle attempt budget exhausted");
      const body = this.#materialize(endpoint);
      const headers = operation === "login" ? {} : this.#privateHeaders(endpoint.path);
      this.#attempts++;
      this.#state = operation === "login" ? "authenticating" : operation === "refresh" ? "refreshing" : "logging-out"; this.#notify();
      const response = await this.#transport({ operation, request: { target: this.#config.target, actor: this.#binding.actorId,
        path: endpoint.path, method: endpoint.method, ...(body.safe === undefined ? {} : { body: body.safe }) },
        ...(body.wire === undefined ? {} : { wireBody: body.wire }), headers, sensitiveResponsePointers:
          [this.#config.accessTokenPointer, this.#config.refreshTokenPointer].filter((value): value is string => Boolean(value)),
        redactSetCookie: true, responseEvidencePolicy: "entire-lifecycle-body-redacted" });
      if (!response || !/^http_[0-9a-f]{32}$/.test(response.receiptId) || response.status !== null && (!Number.isInteger(response.status) || response.status < 100 || response.status > 599)) throw new SessionError("transport", "Session transport returned no valid durable receipt/status");
      this.#receiptId = response.receiptId; this.#status = response.status;
      if (response.error !== null || response.status === null || !endpoint.expectStatus.includes(response.status)) throw new SessionError("operation_failed", "Session lifecycle response was not the declared successful exchange");
      if (operation === "logout") {
        this.#clear(); this.#credentialGeneration++; this.#state = "logged-out"; this.#serverLogout = true; this.#notify(); return this.snapshot();
      }
      const expiry = this.#expiry(response);
      const refresh = this.#config.refreshTokenPointer ? readPointer(response.json, this.#config.refreshTokenPointer) : undefined;
      const nextRefresh = refresh === undefined && operation === "refresh" ? this.#refreshToken : refresh === undefined ? null : headerSecret(refresh, "refresh token");
      if ([this.#config.refresh, this.#config.logout].some(value => value?.refreshTokenBodyPointer) && !nextRefresh) throw new SessionError("invalid_response", "Session response did not establish its required refresh token");
      if (this.#config.mode === "bearer") {
        const access = headerSecret(readPointer(response.json, this.#config.accessTokenPointer!), "access token");
        this.#access = access; this.#knownSecrets.add(access); this.#expiresAt = expiry.at;
      } else {
        const installed = this.#installCookies(response, endpoint.path, expiry.at, operation === "login");
        this.#cookies = installed.cookies; this.#expiresAt = installed.expiresAt;
      }
      this.#refreshToken = nextRefresh; if (nextRefresh) this.#knownSecrets.add(nextRefresh);
      this.#expiryBasis = expiry.basis; this.#credentialGeneration++; this.#state = "active"; this.#notify(); return this.snapshot();
    } catch (error) {
      this.#clear(); this.#state = "blocked";
      if (error instanceof SessionError && error.code === "recording_failed") throw error;
      this.#notify();
      // Never forward raw transport/provider errors: they can echo private material.
      throw error instanceof SessionError ? error : new SessionError("uncertain_transport", "Session lifecycle execution is uncertain; reconcile the target and start a fresh run");
    }
  }
}

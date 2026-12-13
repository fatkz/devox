import { parseSession, type SessionConfig, type SessionOperation, type SessionSnapshot } from "./session";
import { canonical } from "./skill-review";
import { parseWitness, type JsonValue } from "./witness";
import type { Actor, Receipt, RequestSpec, RunConfig } from "./types";

interface EvidenceEvent { kind: string; data: string }
interface Transition { index: number; snapshot: SessionSnapshot }
export interface SessionLifecycleEvidence {
  actorId: string;
  target: string;
  operation: SessionOperation;
  generation: number;
  phaseId: string;
  receiptId: string;
  status: number | null;
  outcome: "configured-endpoint-acknowledged" | "failed-or-incomplete";
  dispatchObserved: boolean;
  responseBodyRedacted: boolean;
  proofBasis: "redacted-host-lifecycle-receipt-not-authentication-or-revocation";
}
export interface SessionEvidence {
  schemaVersion: 1;
  kind: "owned-session-evidence";
  configuredActors: string[];
  lifecycle: SessionLifecycleEvidence[];
  sessions: { actorId: string; snapshot: SessionSnapshot | null; currentGeneration: boolean; stateBasis: "manager-reported-not-authentication-proof"; unresolved: boolean }[];
  verifiedPhaseIds: string[];
  unresolvedActors: string[];
  assurance: { sealed: boolean; basis: "sealed-receipt-transition-and-redaction-shape" | "unsealed-or-legacy-provisional"; authenticationProven: false; remoteRevocationProven: false; rawWireRedactionCryptographicallyProven: false };
  limitations: string[];
}
export class SessionEvidenceError extends Error {
  constructor(message: string) { super(message); this.name = "SessionEvidenceError"; }
}

const PHASE = /^session_(login|refresh|logout)_[0-9a-f]{32}$/;
const RECEIPT = /^http_[0-9a-f]{32}$/;
const STATES = ["empty", "authenticating", "active", "refreshing", "logging-out", "logged-out", "blocked"];
const SNAPSHOT_FIELDS = ["schemaVersion", "kind", "actorId", "target", "runId", "generation", "declaredIdentity", "identityBasis", "mode", "state", "credentialGeneration", "credentialPresent", "cookies", "expiresAt", "expiryBasis", "lifecycleAttempts", "lastOperation", "lastReceiptId", "lastStatus", "operationInFlight", "requiresReconciliation", "serverLogoutAcknowledged", "logoutProofBasis"];
const COOKIE_FIELDS = ["name", "path", "hostOnly", "secure", "httpOnly", "sameSite", "expiresAt"];
const INFLIGHT: Record<SessionOperation, string> = { login: "authenticating", refresh: "refreshing", logout: "logging-out" };
function invalid(message: string): never { throw new SessionEvidenceError(message); }
function json(value: unknown): JsonValue {
  const parsed = parseWitness({ pointer: "/session", equals: value });
  if (!("equals" in parsed)) invalid("Invalid JSON session evidence");
  return parsed.equals;
}
function record(value: unknown, fields: string[], label: string): Record<string, unknown> {
  const copied = json(value);
  if (!copied || typeof copied !== "object" || Array.isArray(copied) || Object.keys(copied).length !== fields.length || Object.keys(copied).some(field => !fields.includes(field))) invalid("Malformed " + label + " fields");
  return copied as Record<string, unknown>;
}
function parsedEvent(event: EvidenceEvent): Record<string, any> {
  let value: unknown;
  try { value = JSON.parse(event.data); } catch { invalid("Invalid session-related event JSON"); }
  if (!value || typeof value !== "object" || Array.isArray(value)) invalid("Invalid session-related event data");
  return value as Record<string, any>;
}
function finiteTime(value: unknown): boolean { return value === null || typeof value === "number" && Number.isSafeInteger(value) && value >= 0; }
function currentRequest(actor: Actor, config: SessionConfig, operation: SessionOperation): RequestSpec {
  const endpoint = config[operation];
  if (!endpoint) invalid("Lifecycle receipt uses an unconfigured operation");
  const body = endpoint.body === undefined ? undefined : JSON.parse(JSON.stringify(endpoint.body));
  const replace = (path: string, value: string): void => {
    const tokens = path.slice(1).split("/").map(token => token.replaceAll("~1", "/").replaceAll("~0", "~"));
    let parent = body;
    for (const token of tokens.slice(0, -1)) parent = parent[token];
    Object.defineProperty(parent, tokens.at(-1)!, { value, enumerable: true, writable: true, configurable: true });
  };
  for (const path of Object.keys(endpoint.bodyEnv ?? {})) replace(path, "[redacted-session-input]");
  if (endpoint.refreshTokenBodyPointer) replace(endpoint.refreshTokenBodyPointer, "[redacted-session-refresh-token]");
  return { target: config.target, actor: actor.id, path: endpoint.path, method: endpoint.method, ...(body === undefined ? {} : { body }) };
}
function snapshot(value: unknown, actor: Actor, config: SessionConfig, runId: string, generation: number): SessionSnapshot {
  const raw = record(value, SNAPSHOT_FIELDS, "session snapshot");
  const declared = record(raw.declaredIdentity, ["userId", "tenantId", "role"], "session declared identity");
  if (raw.schemaVersion !== 1 || raw.kind !== "owned-account-session-state" || raw.actorId !== actor.id || raw.target !== config.target || raw.runId !== runId ||
    !Number.isSafeInteger(raw.generation) || Number(raw.generation) < 1 || Number(raw.generation) > generation || raw.mode !== config.mode ||
    declared.userId !== actor.userId || declared.tenantId !== actor.tenantId || declared.role !== actor.role ||
    raw.identityBasis !== "operator-declared-awaiting-fresh-broker-identity" || !STATES.includes(String(raw.state))) invalid("Session snapshot actor/run/identity binding mismatch");
  if (!Number.isSafeInteger(raw.lifecycleAttempts) || Number(raw.lifecycleAttempts) < 0 || Number(raw.lifecycleAttempts) > config.maxLifecycleRequests ||
    !Number.isSafeInteger(raw.credentialGeneration) || Number(raw.credentialGeneration) < 0 || Number(raw.credentialGeneration) > Number(raw.lifecycleAttempts) ||
    typeof raw.credentialPresent !== "boolean" || typeof raw.operationInFlight !== "boolean" || typeof raw.requiresReconciliation !== "boolean" ||
    typeof raw.serverLogoutAcknowledged !== "boolean" || !finiteTime(raw.expiresAt) ||
    ![null, "operator-lifetime", "response-duration-bounded-by-operator"].includes(raw.expiryBasis as any) ||
    ![null, "login", "refresh", "logout"].includes(raw.lastOperation as any) ||
    raw.lastReceiptId !== null && (typeof raw.lastReceiptId !== "string" || !RECEIPT.test(raw.lastReceiptId)) ||
    raw.lastStatus !== null && (!Number.isInteger(raw.lastStatus) || Number(raw.lastStatus) < 100 || Number(raw.lastStatus) > 599)) invalid("Invalid session counters, status or timing metadata");
  if ((raw.expiresAt === null) !== (raw.expiryBasis === null)) invalid("Session expiry metadata is inconsistent");
  const inFlight = ["authenticating", "refreshing", "logging-out"].includes(String(raw.state));
  if (raw.operationInFlight !== inFlight || raw.requiresReconciliation !== (raw.state === "blocked")) invalid("Session state reconciliation flags are inconsistent");
  if (inFlight && (raw.lastOperation === null || INFLIGHT[raw.lastOperation as SessionOperation] !== raw.state || raw.lastReceiptId !== null || raw.lastStatus !== null)) invalid("In-flight session operation metadata is inconsistent");
  if (raw.state === "active" && (!raw.credentialPresent || raw.expiresAt === null || !["login", "refresh"].includes(String(raw.lastOperation)) || raw.lastReceiptId === null)) invalid("Active session lacks a manager-acknowledged credential lifecycle");
  if (["empty", "logged-out", "blocked"].includes(String(raw.state)) && (raw.credentialPresent || raw.expiresAt !== null)) invalid("Inactive session snapshot claims retained credentials");
  if (raw.state === "logged-out" && raw.lastOperation !== "logout") invalid("Logged-out session has no logout disposition");
  if (raw.serverLogoutAcknowledged && (raw.state !== "logged-out" || raw.lastOperation !== "logout" || raw.lastReceiptId === null) ||
    raw.logoutProofBasis !== (raw.serverLogoutAcknowledged ? "configured-endpoint-acknowledgement-not-revocation" : "not-observed")) invalid("Logout acknowledgement was promoted to unsupported proof");
  if (!Array.isArray(raw.cookies) || raw.cookies.length > 8 || config.mode === "bearer" && raw.cookies.length) invalid("Malformed session cookie metadata");
  const names = new Set<string>();
  for (const value of raw.cookies) {
    const cookie = record(value, COOKIE_FIELDS, "session cookie metadata");
    if (typeof cookie.name !== "string" || !config.cookieNames?.includes(cookie.name) || names.has(cookie.name) || cookie.path !== config.cookiePath || cookie.hostOnly !== true ||
      typeof cookie.secure !== "boolean" || typeof cookie.httpOnly !== "boolean" ||
      !["strict", "lax", "none", "unspecified", "unrecognized"].includes(String(cookie.sameSite)) || !finiteTime(cookie.expiresAt)) invalid("Session cookie metadata expanded its configured scope");
    names.add(cookie.name);
  }
  if (config.mode === "cookie" && raw.state === "active" && config.cookieNames!.some(name => !names.has(name))) invalid("Active cookie session is missing a configured cookie");
  return raw as unknown as SessionSnapshot;
}

/**
 * Pure verification over the caller's already-checked sealed read snapshot.
 * Markers prove a recorded redaction shape, not recovery of private wire
 * credentials. Fresh broker identity receipts establish actual actor identity.
 */
export function verifySessionEvidence(config: RunConfig, runId: string, generation: number, meta: Record<string, string>, receipts: Map<string, Receipt>, events: EvidenceEvent[], sealed: boolean): SessionEvidence {
  if (!/^run_[0-9a-f]{32}$/.test(runId) || !Number.isSafeInteger(generation) || generation < 1) invalid("Invalid session evidence run/generation");
  const actors = new Map(config.actors.filter(actor => actor.session).map(actor => [actor.id, actor]));
  const configs = new Map([...actors].map(([id, actor]) => [id, parseSession(actor.session, { actorId: id, targets: config.targets })]));
  const transitions = new Map<string, Transition[]>();
  for (const [index, event] of events.entries()) {
    if (event.kind !== "session_transition") continue;
    const raw = parsedEvent(event);
    const actor = actors.get(raw.actorId), configured = configs.get(raw.actorId);
    if (!actor || !configured) invalid("Session transition references an actor without configured lifecycle");
    const current = snapshot(raw, actor, configured, runId, generation);
    const history = transitions.get(actor.id) ?? [], prior = history.at(-1)?.snapshot;
    if (prior && (current.generation < prior.generation || current.lifecycleAttempts < prior.lifecycleAttempts || current.credentialGeneration < prior.credentialGeneration)) invalid("Session transition history regressed its generation/counters");
    history.push({ index, snapshot: current }); transitions.set(actor.id, history);
  }
  for (const key of Object.keys(meta).filter(key => key.startsWith("session:"))) if (!actors.has(key.slice("session:".length))) invalid("Session metadata references an unconfigured actor");
  const lifecycle: SessionLifecycleEvidence[] = [];
  const receiptLinks = new Map<string, { receipt: Receipt; summary: SessionLifecycleEvidence; eventIndex: number }>();
  const phaseIds = new Set<string>(), usedStarts = new Set<number>();
  for (const [id, receipt] of receipts) {
    const candidate = /^session_(?:login|refresh|logout)_/.test(receipt.phase) || receipt.redaction?.kind === "session-lifecycle";
    if (!candidate) continue;
    const phase = PHASE.exec(receipt.phase);
    const actor = actors.get(receipt.request.actor), configured = configs.get(receipt.request.actor);
    if (!phase || !actor || !configured || !RECEIPT.test(id) || receipt.id !== id || receipt.runId !== runId || receipt.role !== "validator" ||
      receipt.actor.id !== actor.id || receipt.actor.identityReceiptId || receipt.actor.userId !== undefined || receipt.actor.tenantId !== undefined || receipt.actor.role !== undefined ||
      !Number.isSafeInteger(receipt.actor.generation) || receipt.actor.generation < 1 || receipt.actor.generation > generation || !/^[0-9a-f]{64}$/.test(receipt.actor.credentialTag ?? "") ||
      phaseIds.has(receipt.phase)) invalid("Malformed or unrelated lifecycle HTTP receipt");
    phaseIds.add(receipt.phase);
    const operation = phase[1] as SessionOperation;
    const expected = currentRequest(actor, configured, operation);
    if (canonical(receipt.request) !== canonical(expected)) invalid("Lifecycle request differs from its configured redacted endpoint/body");
    const target = config.targets.find(target => target.id === configured.target)!;
    const noResponse = receipt.status === null;
    if (receipt.url !== new URL(expected.path, target.origin).href && !(noResponse && receipt.url === "")) invalid("Lifecycle receipt recorded a different target URL");
    if (receipt.error !== null && typeof receipt.error !== "string" || !noResponse && (!Number.isInteger(receipt.status) || receipt.status! < 100 || receipt.status! > 599)) invalid("Malformed lifecycle status/error");
    if (!receipt.responseHeaders || typeof receipt.responseHeaders !== "object" || Array.isArray(receipt.responseHeaders)) invalid("Malformed lifecycle response headers");
    const responses = events.map((event, index) => ({ event, index })).filter(({ event }) => event.kind === "http_receipt" && parsedEvent(event).id === id);
    if (responses.length !== 1) invalid("Lifecycle receipt is not bound to exactly one HTTP event");
    const http = parsedEvent(responses[0].event);
    if (http.role !== receipt.role || http.phase !== receipt.phase || http.status !== receipt.status || http.error !== receipt.error ||
      http.bodySha256 !== receipt.bodySha256 || canonical(http.actor) !== canonical(receipt.actor)) invalid("Lifecycle HTTP event differs from its receipt");
    const dispatches = events.map((event, index) => ({ event, index })).filter(({ event }) => event.kind === "target_dispatch_admitted" && parsedEvent(event).id === id);
    if (dispatches.length > 1 || !noResponse && dispatches.length !== 1) invalid("Lifecycle response has no unique dispatch admission");
    if (dispatches.length) {
      const dispatch = parsedEvent(dispatches[0].event);
      if (dispatches[0].index >= responses[0].index || dispatch.role !== "validator" || dispatch.phase !== receipt.phase || dispatch.target !== configured.target || dispatch.actor !== actor.id ||
        dispatch.method !== expected.method || dispatch.url !== receipt.url) invalid("Lifecycle dispatch admission differs from its HTTP receipt");
    }
    const history = transitions.get(actor.id) ?? [];
    const start = history.filter(value => value.index < (dispatches[0]?.index ?? responses[0].index) && value.snapshot.generation === receipt.actor.generation &&
      value.snapshot.state === INFLIGHT[operation] && value.snapshot.lastOperation === operation).at(-1);
    if (!start || usedStarts.has(start.index)) invalid("Lifecycle receipt has no unique prior manager operation admission");
    usedStarts.add(start.index);
    let responseBodyRedacted = false;
    if (noResponse && receipt.bodyPath === null) {
      if (receipt.bodySha256 !== null || receipt.body !== "" || !receipt.error || Object.keys(receipt.responseHeaders).length) invalid("No-response lifecycle record contains unsupported payload data");
      if (receipt.redaction !== undefined && (receipt.redaction.kind !== "session-lifecycle" || receipt.redaction.rawBodyStored !== false || receipt.redaction.operation !== operation)) invalid("Malformed failed lifecycle redaction marker");
    } else {
      if (!receipt.bodyPath || !/^[0-9a-f]{64}$/.test(receipt.bodySha256 ?? "") || receipt.redaction?.kind !== "session-lifecycle" ||
        receipt.redaction.rawBodyStored !== false || receipt.redaction.operation !== operation) invalid("Lifecycle response lacks full-body redaction metadata");
      let body: unknown;
      try { body = JSON.parse(receipt.body); } catch { invalid("Lifecycle response is not the canonical redaction sentinel"); }
      if (canonical(body) !== canonical({ sessionResponseRedacted: true }) || Object.values(receipt.responseHeaders).some(value => value !== "[redacted-session-header]")) invalid("Lifecycle response payload/header values were not fully masked");
      responseBodyRedacted = true;
    }
    const acknowledged = receipt.error === null && receipt.status !== null && configured[operation]!.expectStatus.includes(receipt.status);
    const summary: SessionLifecycleEvidence = { actorId: actor.id, target: configured.target, operation, generation: receipt.actor.generation,
      phaseId: receipt.phase, receiptId: id, status: receipt.status, outcome: acknowledged ? "configured-endpoint-acknowledged" : "failed-or-incomplete",
      dispatchObserved: dispatches.length === 1, responseBodyRedacted, proofBasis: "redacted-host-lifecycle-receipt-not-authentication-or-revocation" };
    lifecycle.push(summary); receiptLinks.set(id, { receipt, summary, eventIndex: responses[0].index });
  }
  for (const history of transitions.values()) for (const { index, snapshot: current } of history) {
    if (current.lastReceiptId === null) {
      if (current.lastStatus !== null || current.state === "active" || current.serverLogoutAcknowledged) invalid("Session snapshot claims an acknowledgement without a receipt");
      continue;
    }
    const link = receiptLinks.get(current.lastReceiptId);
    if (!link || link.eventIndex >= index || link.summary.actorId !== current.actorId || link.summary.generation !== current.generation ||
      link.summary.operation !== current.lastOperation || link.summary.status !== current.lastStatus) invalid("Session transition acknowledgement is detached from its lifecycle receipt");
    if ((current.state === "active" || current.serverLogoutAcknowledged) && link.summary.outcome !== "configured-endpoint-acknowledged") invalid("Session transition claims success from a failed lifecycle exchange");
  }
  const sessions: SessionEvidence["sessions"] = [];
  for (const [actorId, actor] of actors) {
    const history = transitions.get(actorId) ?? [], latest = history.at(-1)?.snapshot ?? null;
    const stored = meta["session:" + actorId];
    if (latest && !stored || !latest && stored) invalid("Latest session metadata/transition is missing");
    let canonicalStored: SessionSnapshot | null = null;
    if (stored) {
      let raw: unknown; try { raw = JSON.parse(stored); } catch { invalid("Malformed latest session metadata"); }
      canonicalStored = snapshot(raw, actor, configs.get(actorId)!, runId, generation);
      if (canonical(canonicalStored) !== canonical(latest)) invalid("Latest session metadata differs from its final transition");
    }
    sessions.push({ actorId, snapshot: canonicalStored, currentGeneration: canonicalStored?.generation === generation,
      stateBasis: "manager-reported-not-authentication-proof", unresolved: Boolean(canonicalStored && (canonicalStored.operationInFlight || canonicalStored.requiresReconciliation)) });
  }
  return { schemaVersion: 1, kind: "owned-session-evidence", configuredActors: [...actors.keys()], lifecycle,
    sessions, verifiedPhaseIds: sealed ? [...phaseIds] : [], unresolvedActors: sessions.filter(value => value.unresolved).map(value => value.actorId),
    assurance: { sealed, basis: sealed ? "sealed-receipt-transition-and-redaction-shape" : "unsealed-or-legacy-provisional",
      authenticationProven: false, remoteRevocationProven: false, rawWireRedactionCryptographicallyProven: false },
    limitations: [
      "Lifecycle records acknowledge only configured host endpoints; fresh broker identity receipts establish actual actor identity.",
      "A successful logout endpoint acknowledgement does not prove old credentials were remotely revoked.",
      "Redaction markers validate recorded receipt shape; private wire bodies cannot be reconstructed or cryptographically audited from these records.",
      "Raw auxiliary header files are outside this pure verifier's inputs and require the caller's artifact validation.",
      "Prior-generation snapshots remain historical declarations; they do not authenticate the current run generation.",
    ] };
}

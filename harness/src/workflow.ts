import type { HttpBroker } from "./broker";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { inside, sha256 } from "./paths";
import { canonical } from "./skill-review";
import type { RunStore } from "./store";
import { jsonBody, type Receipt, type RequestSpec, type RunConfig, type Target } from "./types";
import { parseWitness, type JsonValue, type LegacyWitness, type WitnessSpec } from "./witness";
import { redactedPointer } from "./redaction";

export interface WorkflowCapture {
  name: string;
  pointer: string;
  type: "identifier" | "json";
  allowedActors?: string[];
  allowedTargets?: string[];
}
export interface WorkflowRequestTemplate {
  target: string;
  actor: string;
  path: string;
  method: string;
  body?: JsonValue;
}
export interface WorkflowControlTemplate extends WorkflowRequestTemplate {
  resourceBinding?: "independent-owned";
  reason?: string;
  witness?: WitnessSpec;
}
export interface WorkflowStep {
  id: string;
  stage: "prepare" | "probe" | "observe";
  request: WorkflowRequestTemplate;
  expectStatus: number[];
  expect?: Record<string, JsonValue>;
  captures?: WorkflowCapture[];
}
export interface WorkflowSpec { schemaVersion: 1; id: string; steps: WorkflowStep[] }
export interface WorkflowContext { caseId: string; leaseId: string; caseRevision: number }
export interface WorkflowCaptureProvenance {
  name: string;
  sourceStep: string;
  receiptId: string;
  receiptDigest: string;
  bodySha256: string;
  pointer: string;
  type: "identifier" | "json";
  actor: { id: string; userId: string | null; tenantId: string | null; role: string | null; generation: number };
  target: string;
  allowedActors: string[];
  allowedTargets: string[];
  valueDigest: string;
}
export interface WorkflowResult {
  planDigest: string;
  receipts: Receipt[];
  probe: Receipt;
  observation: Receipt;
  steps: { stepId: string; stage: WorkflowStep["stage"]; requestDigest: string; receiptId: string; captured: string[] }[];
  captures: WorkflowCaptureProvenance[];
  resolveWitness: (template: unknown) => WitnessSpec;
  resolveRequest: (template: unknown) => RequestSpec;
}
export class WorkflowExecutionError extends Error {
  readonly receipts: Receipt[];
  constructor(message: string, receipts: Receipt[]) { super(message); this.name = "WorkflowExecutionError"; this.receipts = [...receipts]; }
}
interface CaptureValue { value: JsonValue; provenance: WorkflowCaptureProvenance }
type Scope = Pick<RunConfig, "targets" | "actors">;

const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$/;
const NAME = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;
const TOKEN = /\{\{([A-Za-z][A-Za-z0-9_-]{0,63})\}\}/g;
const MUTATIONS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

function fail(message: string): never { throw new Error(`Workflow: ${message}`); }
function clone(value: unknown): JsonValue { return (parseWitness({ pointer: "/workflow", equals: value }) as LegacyWitness).equals; }
function object(value: unknown, required: string[], optional: string[], label: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail(`${label} must be a plain object`);
  const raw = value as Record<string, unknown>;
  if (required.some(key => !Object.hasOwn(raw, key)) || Object.keys(raw).some(key => !required.includes(key) && !optional.includes(key))) fail(`${label} has missing or unsupported fields`);
  return raw;
}
function name(value: unknown, label: string): string { if (typeof value !== "string" || !NAME.test(value)) fail(`invalid ${label}`); return value; }
function pointerText(value: unknown): string {
  if (typeof value !== "string" || !value.startsWith("/") || value.length > 512 || /~(?![01])/.test(value)) fail("invalid capture/expect JSON pointer");
  return value;
}
function ownPointer(value: unknown, path: string): unknown {
  let current = value;
  for (const key of path.slice(1).split("/").map(part => part.replaceAll("~1", "/").replaceAll("~0", "~"))) {
    if (current === null || typeof current !== "object") return undefined;
    if (Array.isArray(current) && (!/^(?:0|[1-9][0-9]*)$/.test(key) || !Number.isSafeInteger(Number(key)) || Number(key) >= current.length)) return undefined;
    const entry = Object.getOwnPropertyDescriptor(current, key);
    if (!entry || !Object.hasOwn(entry, "value") || !entry.enumerable) return undefined;
    current = entry.value;
  }
  return current;
}
function frozen<T>(value: T): T {
  if (value && typeof value === "object") { Object.values(value).forEach(frozen); Object.freeze(value); }
  return value;
}
function grant(value: unknown, allowed: string[], label: string): string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value) || !value.length || value.length > 16 || value.some(item => typeof item !== "string" || !allowed.includes(item)) || new Set(value).size !== value.length) fail(`invalid ${label}`);
  return [...value] as string[];
}
function targetFor(scope: Scope, id: string): Target { const target = scope.targets.find(value => value.id === id); if (!target) fail("unknown target"); return target; }
function scopedPath(target: Target, path: string, method: string): void {
  if (typeof path !== "string" || path.length > 4096 || !path.startsWith("/") || path.startsWith("//") || /[\\\x00-\x1f\x7f#]/.test(path) || /%(?:2f|5c|00)/i.test(path)) fail("invalid target-relative workflow path");
  const url = new URL(path, target.origin);
  if (url.origin !== target.origin || !target.methods.includes(method) || !target.pathPrefixes.some(prefix => prefix === "/" || url.pathname === prefix.replace(/\/$/, "") || url.pathname.startsWith(prefix.replace(/\/$/, "") + "/"))) fail("materialized request is outside declared target policy");
}
function references(value: JsonValue | undefined, visit: (key: string) => void): void {
  if (!value || typeof value !== "object") return;
  if (!Array.isArray(value) && Object.hasOwn(value, "$capture")) {
    if (Object.keys(value).length !== 1 || typeof value.$capture !== "string") fail("body/expect capture marker must contain only $capture");
    visit(name(value.$capture, "capture reference")); return;
  }
  for (const item of Object.values(value)) references(item, visit);
}

/** Parse a bounded operator recipe. This grants no model-facing capability. */
export function parseWorkflow(value: unknown, scope: Scope): WorkflowSpec {
  const raw = object(clone(value), ["schemaVersion", "id", "steps"], [], "workflow");
  if (raw.schemaVersion !== 1) fail("unsupported schemaVersion");
  if (!Array.isArray(raw.steps) || !raw.steps.length || raw.steps.length > 16) fail("requires 1–16 steps");
  const actors = ["anonymous", ...scope.actors.map(actor => actor.id)], targets = scope.targets.map(target => target.id);
  const available = new Map<string, { actor: string; target: string; capture: WorkflowCapture }>();
  const steps: WorkflowStep[] = [];
  let probeSeen = false, observeSeen = false;
  for (const item of raw.steps) {
    const step = object(item, ["id", "stage", "request", "expectStatus"], ["expect", "captures"], "step");
    const id = name(step.id, "step id");
    if (steps.some(value => value.id === id)) fail("duplicate step id");
    if (!["prepare", "probe", "observe"].includes(String(step.stage))) fail("invalid step stage");
    const stage = step.stage as WorkflowStep["stage"];
    if (observeSeen || stage === "prepare" && probeSeen || stage === "probe" && probeSeen || stage === "observe" && !probeSeen) fail("requires prepare*, one probe, and optional final observe");
    if (stage === "probe") probeSeen = true;
    if (stage === "observe") observeSeen = true;
    const input = object(step.request, ["target", "actor", "path"], ["method", "body"], "request");
    const target = typeof input.target === "string" ? targetFor(scope, input.target) : fail("invalid target");
    if (typeof input.actor !== "string" || !actors.includes(input.actor)) fail("unknown actor");
    const actor = input.actor;
    const method = input.method === undefined ? "GET" : typeof input.method === "string" ? input.method.toUpperCase() : fail("invalid method");
    if (!["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].includes(method) || stage === "observe" && method !== "GET") fail("unsupported method or non-GET observation");
    if (typeof input.path !== "string") fail("invalid request path");
    const reference = (key: string, inPath = false): void => {
      const source = available.get(key);
      if (!source) fail(`capture ${key} is missing or not from an earlier response`);
      if (!(source.capture.allowedActors ?? [source.actor]).includes(actor) || !(source.capture.allowedTargets ?? [source.target]).includes(target.id)) fail(`capture ${key} has no explicit cross-actor/target grant`);
      if (inPath && source.capture.type !== "identifier") fail("path references require identifier captures");
    };
    const dummy = input.path.replace(TOKEN, (_match, key) => { reference(key, true); return "captured-id"; });
    if (dummy.includes("{{") || dummy.includes("}}")) fail("invalid path placeholder");
    scopedPath(target, dummy, method);
    const body = Object.hasOwn(input, "body") ? input.body as JsonValue : undefined;
    if (["GET", "HEAD"].includes(method) && body !== undefined) fail("GET/HEAD bodies are unsupported");
    references(body, key => reference(key));
    if (!Array.isArray(step.expectStatus) || !step.expectStatus.length || step.expectStatus.length > 8 || step.expectStatus.some(status => !Number.isInteger(status) || Number(status) < 100 || Number(status) > 599) || new Set(step.expectStatus).size !== step.expectStatus.length) fail("invalid expected statuses");
    let expect: Record<string, JsonValue> | undefined;
    if (step.expect !== undefined) {
      expect = object(step.expect, [], Object.keys(step.expect as object), "expect") as Record<string, JsonValue>;
      if (Object.keys(expect).length > 32) fail("too many expected fields");
      for (const [path, value] of Object.entries(expect)) { pointerText(path); references(value, key => reference(key)); }
    }
    const captures: WorkflowCapture[] = [];
    if (step.captures !== undefined) {
      if (!Array.isArray(step.captures) || step.captures.length > 8) fail("too many captures in a step");
      for (const item of step.captures) {
        const value = object(item, ["name", "pointer"], ["type", "allowedActors", "allowedTargets"], "capture");
        const capture: WorkflowCapture = { name: name(value.name, "capture name"), pointer: pointerText(value.pointer), type: value.type === undefined ? "identifier" : value.type as WorkflowCapture["type"] };
        if (!["identifier", "json"].includes(capture.type)) fail("unsupported capture type");
        const allowedActors = grant(value.allowedActors, actors, "capture actors"), allowedTargets = grant(value.allowedTargets, targets, "capture targets");
        if (allowedActors) capture.allowedActors = allowedActors;
        if (allowedTargets) capture.allowedTargets = allowedTargets;
        if (available.has(capture.name) || available.size >= 32) fail("duplicate or too many capture names");
        available.set(capture.name, { actor, target: target.id, capture }); captures.push(capture);
      }
    }
    steps.push({ id, stage, request: { target: target.id, actor, path: input.path, method, ...(body === undefined ? {} : { body }) }, expectStatus: step.expectStatus as number[], ...(expect ? { expect } : {}), ...(captures.length ? { captures } : {}) });
  }
  if (!probeSeen) fail("a workflow requires exactly one probe");
  return frozen({ schemaVersion: 1, id: name(raw.id, "workflow id"), steps });
}

export function workflowRequests(spec: WorkflowSpec): WorkflowRequestTemplate[] { return spec.steps.map(step => step.request); }
export function workflowHasMutations(spec: WorkflowSpec): boolean { return spec.steps.some(step => MUTATIONS.has(step.request.method)); }

function witnessMarker(value: JsonValue): string | null {
  if (!value || typeof value !== "object" || Array.isArray(value) || !Object.hasOwn(value, "$capture")) return null;
  if (Object.keys(value).length !== 1 || typeof value.$capture !== "string") fail("witness capture marker must contain only $capture");
  return name(value.$capture, "witness capture reference");
}
function witnessCaptureNames(spec: WitnessSpec): string[] {
  const values = "all" in spec ? spec.all.flatMap(predicate => predicate.op === "equals" ? [predicate.value] : []) : [spec.equals];
  return [...new Set(values.flatMap(value => { const key = witnessMarker(value); return key === null ? [] : [key]; }))];
}
/** Dynamic comparison values must be established before the attack, not captured from its result. */
export function validateWorkflowWitness(workflow: WorkflowSpec, template: unknown): WitnessSpec {
  const spec = parseWitness(template);
  for (const key of witnessCaptureNames(spec)) {
    const source = workflow.steps.find(step => step.captures?.some(capture => capture.name === key));
    if (!source || source.stage !== "prepare") fail(`witness capture ${key} must originate in a prepare step before the probe`);
  }
  return spec;
}

/** Validate a read-only control against prior response captures and explicit grants. */
export function validateWorkflowControl(workflow: WorkflowSpec, template: unknown, scope: Scope): WorkflowControlTemplate {
  const spec = parseWorkflow(workflow, scope);
  const raw = object(clone(template), ["target", "actor", "path"], ["method", "body", "resourceBinding", "reason", "witness"], "workflow control");
  const target = typeof raw.target === "string" ? targetFor(scope, raw.target) : fail("invalid control target");
  const actors = ["anonymous", ...scope.actors.map(actor => actor.id)];
  if (typeof raw.actor !== "string" || !actors.includes(raw.actor)) fail("unknown control actor");
  const actor = raw.actor;
  const method = raw.method === undefined ? "GET" : typeof raw.method === "string" ? raw.method.toUpperCase() : fail("invalid control method");
  if (!["GET", "HEAD", "OPTIONS"].includes(method)) fail("dynamic workflow controls are read-only GET/HEAD/OPTIONS");
  if (typeof raw.path !== "string") fail("invalid control path");
  const definitions = new Map(spec.steps.flatMap(step => (step.captures ?? []).map(capture => [capture.name, { step, capture }] as const)));
  const used = new Set<string>();
  const reference = (key: string, inPath = false): void => {
    const source = definitions.get(key);
    if (!source || source.step.stage !== "prepare") fail(`control capture ${key} must come from a prepare step before the probe`);
    if (!(source.capture.allowedActors ?? [source.step.request.actor]).includes(actor) || !(source.capture.allowedTargets ?? [source.step.request.target]).includes(target.id)) fail(`control capture ${key} has no explicit actor/target grant`);
    if (inPath && source.capture.type !== "identifier") fail("control paths require identifier captures");
    used.add(key);
  };
  const dummy = raw.path.replace(TOKEN, (_match, key) => { reference(key, true); return "captured-id"; });
  if (dummy.includes("{{") || dummy.includes("}}")) fail("invalid control path placeholder");
  scopedPath(target, dummy, method);
  const body = Object.hasOwn(raw, "body") ? raw.body as JsonValue : undefined;
  if (["GET", "HEAD"].includes(method) && body !== undefined) fail("GET/HEAD control bodies are unsupported");
  references(body, key => reference(key));
  let resourceBinding: "independent-owned" | undefined, reason: string | undefined, witness: WitnessSpec | undefined;
  if (raw.resourceBinding !== undefined) {
    if (raw.resourceBinding !== "independent-owned" || typeof raw.reason !== "string" || !raw.reason.trim() || raw.reason.length > 512 || /[\x00-\x1f\x7f]/.test(raw.reason) || raw.witness === undefined) fail("independent-owned controls require a bounded explicit reason and separate witness");
    if (![...used].some(key => { const source = definitions.get(key)!; return source.capture.type === "identifier" && source.step.request.actor !== "anonymous"; })) fail("independent-owned control requires a prepare identifier from a configured owned actor");
    resourceBinding = "independent-owned"; reason = raw.reason; witness = validateWorkflowWitness(spec, raw.witness);
  } else {
    if (raw.reason !== undefined || raw.witness !== undefined) fail("control reason/witness requires an explicit independent-owned resourceBinding");
    const observed = spec.steps.find(step => step.stage === "observe") ?? spec.steps.find(step => step.stage === "probe")!;
    const required = [...observed.request.path.matchAll(TOKEN)].map(match => match[1]);
    for (const key of required) if (!used.has(key)) fail(`control must reference observed resource capture ${key} or explicitly declare an independent-owned resource`);
    const stable = (path: string): string => path.replace(TOKEN, (_match, key) => `captured-${key}`);
    if (target.id !== observed.request.target || new URL(stable(raw.path), target.origin).href !== new URL(stable(observed.request.path), targetFor(scope, observed.request.target).origin).href) fail("default control must address the exact observed resource route; use explicit independent-owned policy for alternatives");
  }
  return frozen({ target: target.id, actor, path: raw.path, method, ...(body === undefined ? {} : { body }), ...(resourceBinding ? { resourceBinding, reason, witness } : {}) });
}

function assertLease(store: RunStore, context: WorkflowContext): void {
  const row = store.db.query("SELECT state,revision,lease_id FROM cases WHERE id=?").get(context.caseId) as { state: string; revision: number; lease_id: string } | null;
  if (!row || row.state !== "validating" || row.revision !== context.caseRevision || row.lease_id !== context.leaseId || Number(store.get("generation")) !== store.generation || store.get("status") !== "running") fail("requires the current running case revision/lease");
}
function completeEvidence(store: RunStore, receipt: Receipt): void {
  if (!receipt.bodySha256 || !/^[0-9a-f]{64}$/.test(receipt.bodySha256) || receipt.bodyPath !== join("evidence", receipt.id, "response.body.bin")) fail("requires an exact complete receipt body artifact");
  const body = readFileSync(inside(join(store.dir, receipt.bodyPath)));
  if (sha256(body) !== receipt.bodySha256 || body.toString("utf8") !== receipt.body) fail("receipt body artifact changed or is incomplete");
}
function actorEvidence(store: RunStore, receipt: Receipt, request: RequestSpec, phase: string, usedIdentity: Set<string>): void {
  if (!/^http_[0-9a-f]{32}$/.test(receipt.id) || receipt.runId !== store.id || receipt.role !== "validator" || receipt.phase !== phase || receipt.actor.id !== request.actor || receipt.actor.generation !== store.generation || canonical(receipt.request) !== canonical(request) || canonical(store.getReceipt(receipt.id)) !== canonical(receipt)) fail("receipt is missing, stale or unrelated to this materialized request");
  if (receipt.error || receipt.status === null || !receipt.bodyPath || !receipt.bodySha256 || !/^[0-9a-f]{64}$/.test(receipt.bodySha256)) fail("requires complete HTTP evidence");
  completeEvidence(store, receipt);
  const target = targetFor(store.config, request.target);
  if (receipt.url !== new URL(request.path, target.origin).href) fail("recorded response URL differs from materialized target");
  if (request.actor === "anonymous") {
    if (receipt.actor.identityReceiptId || receipt.actor.userId || receipt.actor.tenantId || receipt.actor.role || receipt.actor.credentialTag !== "anonymous") fail("anonymous receipt carries another actor identity");
    return;
  }
  const declared = store.config.actors.find(actor => actor.id === request.actor)!;
  const identity = receipt.actor.identityReceiptId ? store.getReceipt(receipt.actor.identityReceiptId) : null;
  if (!identity || !/^http_[0-9a-f]{32}$/.test(identity.id) || identity.id === receipt.id || usedIdentity.has(identity.id) || identity.actor.identityReceiptId || identity.runId !== store.id || identity.role !== "validator" || ![phase, `${phase}:identity`].includes(identity.phase) || identity.actor.id !== declared.id || identity.actor.generation !== store.generation || identity.error || identity.status !== 200 || !identity.bodyPath || !identity.bodySha256 ||
    identity.request.target !== request.target || identity.request.actor !== declared.id || identity.request.path !== declared.identityPath || (identity.request.method ?? "GET") !== "GET" || identity.url !== new URL(declared.identityPath, target.origin).href ||
    !/^[0-9a-f]{64}$/.test(receipt.actor.credentialTag ?? "") || identity.actor.credentialTag !== receipt.actor.credentialTag || receipt.actor.userId !== declared.userId || receipt.actor.tenantId !== declared.tenantId || receipt.actor.role !== declared.role) fail("requires a fresh separately bound actor identity for every step");
  const body = jsonBody(identity);
  completeEvidence(store, identity);
  if (Object.values(declared.identityFields).some(path => redactedPointer(identity, path))) fail("fresh identity fields intersect redacted response data");
  if (ownPointer(body, declared.identityFields.userId) !== declared.userId || ownPointer(body, declared.identityFields.tenantId) !== declared.tenantId || ownPointer(body, declared.identityFields.role) !== declared.role) fail("observed source actor/tenant/role differs from declaration");
  usedIdentity.add(identity.id);
}
function identifier(value: JsonValue): string {
  if (typeof value === "string" && IDENTIFIER.test(value)) return value;
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) return String(value);
  return fail("identifier capture must be a bounded ID string or nonnegative safe integer");
}
function captured(name: string, request: WorkflowRequestTemplate, values: Map<string, CaptureValue>, store: RunStore): CaptureValue {
  const value = values.get(name);
  if (!value) fail(`capture ${name} is unavailable`);
  const source = store.getReceipt(value.provenance.receiptId);
  if (!source || sha256(canonical(source)) !== value.provenance.receiptDigest || !value.provenance.allowedActors.includes(request.actor) || !value.provenance.allowedTargets.includes(request.target)) fail(`capture ${name} source or actor/target binding changed`);
  completeEvidence(store, source);
  return value;
}
function materialize(value: JsonValue, request: WorkflowRequestTemplate, captures: Map<string, CaptureValue>, store: RunStore): JsonValue {
  if (!value || typeof value !== "object") return value;
  if (!Array.isArray(value) && Object.hasOwn(value, "$capture")) return captured(String(value.$capture), request, captures, store).value;
  if (Array.isArray(value)) return value.map(item => materialize(item, request, captures, store));
  return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, materialize(item, request, captures, store)]));
}

/** Execute only an operator-authored validator recipe under its existing lease. */
export async function executeWorkflow(specification: unknown, broker: Pick<HttpBroker, "request">, store: RunStore, context: WorkflowContext): Promise<WorkflowResult> {
  const spec = parseWorkflow(specification, store.config);
  const planDigest = sha256(canonical(spec));
  const configDigest = sha256(canonical(store.config));
  assertLease(store, context);
  if (store.db.query("SELECT 1 FROM events WHERE kind='workflow_started' AND json_extract(data,'$.leaseId')=? LIMIT 1").get(context.leaseId)) fail("this lease already started a workflow; automatic replay is denied");
  if (store.db.query("SELECT 1 FROM events WHERE kind='workflow_step_intent' AND json_extract(data,'$.caseId')=? AND json_extract(data,'$.leaseId')<>? AND json_extract(data,'$.mutation')=1 LIMIT 1").get(context.caseId, context.leaseId)) fail("prior workflow mutation intent requires external state reconciliation and a fresh run");
  const binding = { caseId: context.caseId, leaseId: context.leaseId, caseRevision: context.caseRevision, generation: store.generation, planDigest, workflowId: spec.id, configDigest };
  store.event("workflow_started", binding);
  const values = new Map<string, CaptureValue>(), receipts: Receipt[] = [], steps: WorkflowResult["steps"] = [], usedIdentity = new Set<string>();
  let probe: Receipt | undefined, observation: Receipt | undefined;
  try {
    for (const step of spec.steps) {
      assertLease(store, context);
      if (sha256(canonical(store.config)) !== configDigest) fail("run configuration changed during workflow execution");
      const usedCaptures = new Set<string>();
      const path = step.request.path.replace(TOKEN, (_match, key) => { usedCaptures.add(key); return encodeURIComponent(identifier(captured(key, step.request, values, store).value)); });
      references(step.request.body, key => { usedCaptures.add(key); captured(key, step.request, values, store); });
      for (const value of Object.values(step.expect ?? {})) references(value, key => { usedCaptures.add(key); captured(key, step.request, values, store); });
      scopedPath(targetFor(store.config, step.request.target), path, step.request.method);
      const request: RequestSpec = { target: step.request.target, actor: step.request.actor, path, method: step.request.method,
        ...(step.request.body === undefined ? {} : { body: clone(materialize(step.request.body, step.request, values, store)) }) };
      const requestDigest = sha256(canonical(request));
      store.event("workflow_step_intent", { ...binding, stepId: step.id, stage: step.stage, method: request.method, mutation: MUTATIONS.has(request.method!), requestDigest,
        sourceCaptures: [...usedCaptures].sort().map(name => ({ name, receiptId: values.get(name)!.provenance.receiptId, valueDigest: values.get(name)!.provenance.valueDigest })) });
      const receipt = await broker.request(request, "validator", context.leaseId);
      receipts.push(receipt);
      assertLease(store, context);
      if (sha256(canonical(store.config)) !== configDigest) fail("run configuration changed while a workflow request was in flight");
      actorEvidence(store, receipt, request, context.leaseId, usedIdentity);
      if (!step.expectStatus.includes(receipt.status!)) fail(`unexpected status at ${step.id}`);
      const body = step.expect || step.captures?.length ? jsonBody(receipt) : undefined;
      for (const [path, expectation] of Object.entries(step.expect ?? {})) {
        if (redactedPointer(receipt, path)) fail(`expected state intersects redacted data at ${step.id} ${path}`);
        const actual = ownPointer(body, path);
        if (actual === undefined || canonical(actual) !== canonical(materialize(expectation, step.request, values, store))) fail(`expected state missing or different at ${step.id} ${path}`);
      }
      const names: string[] = [];
      for (const capture of step.captures ?? []) {
        if (redactedPointer(receipt, capture.pointer)) fail(`capture ${capture.name} intersects redacted response data`);
        const found = ownPointer(body, capture.pointer);
        if (found === undefined) fail(`capture ${capture.name} is missing at ${step.id}`);
        const value = frozen(clone(found));
        if (capture.type === "identifier") identifier(value);
        const provenance: WorkflowCaptureProvenance = { name: capture.name, sourceStep: step.id, receiptId: receipt.id, receiptDigest: sha256(canonical(receipt)), bodySha256: receipt.bodySha256!, pointer: capture.pointer, type: capture.type,
          actor: { id: receipt.actor.id, userId: receipt.actor.userId ?? null, tenantId: receipt.actor.tenantId ?? null, role: receipt.actor.role ?? null, generation: store.generation }, target: request.target,
          allowedActors: capture.allowedActors ?? [request.actor], allowedTargets: capture.allowedTargets ?? [request.target], valueDigest: sha256(canonical(value)) };
        values.set(capture.name, { value, provenance }); names.push(capture.name);
      }
      const result = { stepId: step.id, stage: step.stage, requestDigest, receiptId: receipt.id, captured: names };
      steps.push(result);
      store.event("workflow_step_observed", { ...binding, ...result, bodySha256: receipt.bodySha256, captures: names.map(name => values.get(name)!.provenance) });
      if (step.stage === "probe") probe = receipt;
      if (step.stage === "observe") observation = receipt;
    }
    store.event("workflow_completed", { ...binding, receiptIds: receipts.map(receipt => receipt.id), probeReceiptId: probe!.id, observationReceiptId: (observation ?? probe!).id });
    const resolveWitness = (template: unknown): WitnessSpec => {
      assertLease(store, context);
      if (sha256(canonical(store.config)) !== configDigest) fail("run configuration changed before witness resolution");
      const parsed = validateWorkflowWitness(spec, template);
      const names = witnessCaptureNames(parsed);
      const resolve = (value: JsonValue): JsonValue => {
        const key = witnessMarker(value);
        if (key === null) return value;
        const source = values.get(key);
        const receipt = source ? store.getReceipt(source.provenance.receiptId) : null;
        if (!source || !receipt || sha256(canonical(receipt)) !== source.provenance.receiptDigest) fail(`witness capture ${key} source changed or is missing`);
        completeEvidence(store, receipt);
        if (redactedPointer(receipt, source.provenance.pointer)) fail(`witness capture ${key} intersects redacted response data`);
        return source.value;
      };
      const result = frozen(parseWitness("all" in parsed ? { schemaVersion: 1, all: parsed.all.map(predicate => predicate.op === "equals" ? { ...predicate, value: resolve(predicate.value) } : predicate) } : { pointer: parsed.pointer, equals: resolve(parsed.equals) }));
      store.event("workflow_witness_resolved", { ...binding, templateDigest: sha256(canonical(parsed)), resolvedWitnessDigest: sha256(canonical(result)), captures: names.map(key => values.get(key)!.provenance) });
      return result;
    };
    const resolveRequest = (template: unknown): RequestSpec => {
      assertLease(store, context);
      if (sha256(canonical(store.config)) !== configDigest) fail("run configuration changed before control resolution");
      const parsed = validateWorkflowControl(spec, template, store.config);
      const used = new Set<string>();
      const path = parsed.path.replace(TOKEN, (_match, key) => { used.add(key); return encodeURIComponent(identifier(captured(key, parsed, values, store).value)); });
      references(parsed.body, key => { used.add(key); captured(key, parsed, values, store); });
      scopedPath(targetFor(store.config, parsed.target), path, parsed.method);
      const request: RequestSpec = { target: parsed.target, actor: parsed.actor, path, method: parsed.method,
        ...(parsed.body === undefined ? {} : { body: clone(materialize(parsed.body, parsed, values, store)) }) };
      store.event("workflow_control_resolved", { ...binding, templateDigest: sha256(canonical(parsed)), requestDigest: sha256(canonical(request)),
        resourceBinding: parsed.resourceBinding ?? "same-observed-resource", reason: parsed.reason ?? null, witnessTemplateDigest: parsed.witness ? sha256(canonical(parsed.witness)) : null,
        captures: [...used].sort().map(key => values.get(key)!.provenance) });
      return request;
    };
    return { planDigest, receipts, probe: probe!, observation: observation ?? probe!, steps, captures: [...values.values()].map(value => value.provenance), resolveWitness, resolveRequest };
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    const phaseRows = store.db.query("SELECT id FROM receipts WHERE phase=? OR phase=? ORDER BY rowid").all(context.leaseId, `${context.leaseId}:identity`) as { id: string }[];
    store.event("workflow_failed", { ...binding, receiptIds: receipts.map(receipt => receipt.id), allPhaseReceiptIds: phaseRows.map(row => row.id), completedSteps: steps.map(step => step.stepId), reason });
    throw new WorkflowExecutionError(reason, receipts);
  }
}

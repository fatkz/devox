import type { HttpBroker } from "./broker";
import { newId, sha256 } from "./paths";
import { canonical } from "./skill-review";
import type { RunStore } from "./store";
import { jsonBody, pointer, type ExpectedStep, type Receipt, type RequestSpec, type RunConfig, type Target } from "./types";
import { evaluateWitness, parseWitness } from "./witness";
import { redactedPointer } from "./redaction";

export interface LabResetContract {
  schemaVersion: 1;
  id: string;
  revision: string;
  authorization: "operator-owned-loopback-lab";
  steps: ExpectedStep[];
  verification: ExpectedStep[];
}
export type LabResetConfig = Pick<RunConfig, "targets" | "actors" | "targetState"> & { labReset?: LabResetContract };
interface StepProof {
  index: number;
  kind: "reset" | "verification";
  name: string;
  requestDigest: string;
  receiptId: string;
  bodySha256: string;
  identityReceiptId: string | null;
  identityBodySha256: string | null;
}
export interface LabResetPhaseProof {
  schemaVersion: 1;
  stage: "before" | "after";
  phaseId: string;
  generation: number;
  contractDigest: string;
  state: "started" | "completed" | "failed";
  startedAt: string;
  finishedAt?: string;
  executions: StepProof[];
  receiptIds: string[];
  postconditionDigest?: string;
  error?: string;
}
export class LabResetError extends Error {
  readonly requiresReconciliation = true;
  constructor(message: string) { super(message); this.name = "LabResetError"; }
}
const MUTATIONS = ["POST", "PUT", "PATCH", "DELETE"];
const WORK_KINDS = ["model_attempt_reserved", "model_attempt_settled", "model_usage_boundary_violation", "model_attempt_unreconciled", "candidate_proposed", "case_leased", "validation_recorded", "tool_execution_receipted"];
function text(value: unknown, label: string, maximum = 128): string {
  if (typeof value !== "string" || !value.trim() || value.length > maximum || /[\x00-\x1f\x7f]/.test(value)) throw new LabResetError(`Invalid ${label}`);
  return value;
}
function object(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new LabResetError(`${label} must be an object`);
  return value as Record<string, unknown>;
}
function fields(row: Record<string, unknown>, allowed: string[], required: string[], label: string): void {
  if (Object.keys(row).some(key => !allowed.includes(key)) || required.some(key => !Object.hasOwn(row, key))) throw new LabResetError(`${label} has missing or unsupported fields`);
}
function pointerText(value: string): void {
  if (!value.startsWith("/") || value.length > 512 || /~(?![01])/.test(value)) throw new LabResetError("Invalid lab-reset postcondition pointer");
}
export function labResetLoopbackHostname(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, "").toLowerCase().replace(/^::ffff:/, "");
  return host === "localhost" || host === "::1" || /^(?:0+:){7}0*1$/.test(host) || /^127(?:\.(?:0|[1-9][0-9]{0,2})){3}$/.test(host) && host.split(".").every(value => Number(value) <= 255);
}
function targetFor(config: Pick<RunConfig, "targets" | "actors">, request: RequestSpec): Target {
  const target = config.targets.find(target => target.id === request.target);
  if (!target || target.allowLocal !== true || !labResetLoopbackHostname(new URL(target.origin).hostname)) throw new LabResetError("Lab reset requires an explicitly allowed operator-owned loopback target");
  return target;
}
function scoped(config: Pick<RunConfig, "targets" | "actors">, request: RequestSpec): Target {
  const target = targetFor(config, request);
  const path = text(request.path, "reset request path", 2048), method = text(request.method, "reset request method").toUpperCase();
  if (!path.startsWith("/") || path.startsWith("//") || /[\\\x00-\x1f\x7f#]/.test(path) || /%(?:2f|5c|00)/i.test(path)) throw new LabResetError("Lab reset accepts only unambiguous scoped relative paths");
  const url = new URL(path, target.origin);
  if (url.pathname !== path.split("?")[0] || url.origin !== target.origin || !target.methods.includes(method) || !target.pathPrefixes.some(prefix => prefix === "/" || url.pathname === prefix.replace(/\/$/, "") || url.pathname.startsWith(prefix.replace(/\/$/, "") + "/"))) throw new LabResetError("Lab-reset request is normalized ambiguously or outside declared target policy");
  if (request.actor !== "anonymous" && !config.actors.some(actor => actor.id === request.actor)) throw new LabResetError("Unknown lab-reset actor");
  return target;
}

/** Declarative selected postconditions only: no code, captures, free URLs or headers. */
export function parseLabReset(value: unknown, config: Pick<RunConfig, "targets" | "actors">): LabResetContract {
  // Reuse bounded plain-JSON cloning: no getters/cycles/prototype data and <=64KiB.
  const clone = parseWitness({ pointer: "/reset", equals: value });
  if (!("equals" in clone)) throw new LabResetError("Invalid lab-reset JSON");
  const raw = object(clone.equals, "Lab-reset contract");
  fields(raw, ["schemaVersion", "id", "revision", "authorization", "steps", "verification"], ["schemaVersion", "id", "revision", "authorization", "steps", "verification"], "Lab-reset contract");
  if (raw.schemaVersion !== 1 || raw.authorization !== "operator-owned-loopback-lab") throw new LabResetError("Lab reset requires version1 and explicit operator-owned-loopback-lab authorization");
  const names = new Set<string>();
  const steps = (input: unknown, kind: "reset" | "verification"): ExpectedStep[] => {
    if (!Array.isArray(input) || !input.length || input.length > 8) throw new LabResetError("Lab reset requires 1–8 reset and verification steps each");
    return input.map(value => {
      const step = object(value, "Lab-reset step");
      fields(step, ["name", "request", "expectStatus", "expect"], ["name", "request", "expectStatus"], "Lab-reset step");
      const name = text(step.name, "reset step name");
      if (names.has(name)) throw new LabResetError("Lab-reset step names must be unique across reset and verification");
      names.add(name);
      const rawRequest = object(step.request, "Lab-reset request");
      fields(rawRequest, ["target", "actor", "path", "method", "body"], ["target", "actor", "path", "method"], "Lab-reset request");
      const request: RequestSpec = { target: text(rawRequest.target, "reset target"), actor: text(rawRequest.actor, "reset actor"), path: text(rawRequest.path, "reset path", 2048), method: text(rawRequest.method, "reset method").toUpperCase(),
        ...(rawRequest.body === undefined ? {} : { body: rawRequest.body }) };
      scoped(config, request);
      if (kind === "reset" ? !MUTATIONS.includes(request.method!) : request.method !== "GET" || request.body !== undefined) throw new LabResetError("Reset steps must mutate explicitly; verification steps must be body-free GET");
      const actor = config.actors.find(actor => actor.id === request.actor);
      if (actor) scoped(config, { target: request.target, actor: actor.id, path: actor.identityPath, method: "GET" });
      if (!Array.isArray(step.expectStatus) || !step.expectStatus.length || step.expectStatus.length > 8 || step.expectStatus.some(status => !Number.isInteger(status) || Number(status) < 200 || Number(status) >= 300) || new Set(step.expectStatus).size !== step.expectStatus.length) throw new LabResetError("Lab-reset expected statuses must be distinct successful HTTP statuses");
      const expect = step.expect === undefined ? undefined : object(step.expect, "Lab-reset expected state");
      if (kind === "verification" && (!expect || !Object.keys(expect).length)) throw new LabResetError("Reset verification requires nonempty explicit selected JSON postconditions");
      if (Object.keys(expect ?? {}).length > 32) throw new LabResetError("At most32 reset postcondition pointers per step");
      for (const path of Object.keys(expect ?? {})) pointerText(path);
      return { name, request, expectStatus: step.expectStatus as number[], ...(expect ? { expect } : {}) };
    });
  };
  return { schemaVersion: 1, id: text(raw.id, "reset id"), revision: text(raw.revision, "reset revision"), authorization: "operator-owned-loopback-lab", steps: steps(raw.steps, "reset"), verification: steps(raw.verification, "verification") };
}
export function labResetDigest(contract: LabResetContract): string { return sha256(canonical(contract)); }
export function labResetRequestMinimum(config: LabResetConfig): number {
  if (!config.labReset) return 0;
  return [...config.labReset.steps, ...config.labReset.verification].reduce((count, step) => count + (step.request.actor === "anonymous" ? 1 : 2), 0) * 2;
}
function planned(contract: LabResetContract): { step: ExpectedStep; kind: "reset" | "verification" }[] {
  return [...contract.steps.map(step => ({ step, kind: "reset" as const })), ...contract.verification.map(step => ({ step, kind: "verification" as const }))];
}
function inspectStep(config: LabResetConfig, runId: string, generation: number, phaseId: string, entry: { step: ExpectedStep; kind: "reset" | "verification" }, index: number, receipt: Receipt, lookup: (id: string) => Receipt | null): { proof: StepProof; values: unknown[] } {
  const { step, kind } = entry, target = scoped(config, step.request);
  if (receipt.runId !== runId || receipt.role !== "validator" || receipt.phase !== phaseId || receipt.actor.generation !== generation || receipt.actor.id !== step.request.actor ||
    canonical({ ...receipt.request, method: receipt.request.method ?? "GET" }) !== canonical(step.request) || receipt.url !== new URL(step.request.path, target.origin).href ||
    receipt.error || receipt.status === null || !step.expectStatus.includes(receipt.status) || !receipt.bodyPath || !/^[0-9a-f]{64}$/.test(receipt.bodySha256 ?? "")) throw new LabResetError(`Lab-reset request/status/complete evidence mismatch: ${step.name}`);
  const actor = config.actors.find(actor => actor.id === step.request.actor);
  let identity: Receipt | null = null;
  if (actor) {
    identity = receipt.actor.identityReceiptId ? lookup(receipt.actor.identityReceiptId) : null;
    if (!identity || identity.id === receipt.id || identity.runId !== runId || identity.role !== "validator" || identity.phase !== phaseId || identity.actor.id !== actor.id || identity.actor.generation !== generation || identity.actor.identityReceiptId ||
      canonical({ ...identity.request, method: identity.request.method ?? "GET" }) !== canonical({ target: step.request.target, actor: actor.id, path: actor.identityPath, method: "GET" }) || identity.url !== new URL(actor.identityPath, target.origin).href ||
      identity.error || identity.status !== 200 || !identity.bodyPath || !/^[0-9a-f]{64}$/.test(identity.bodySha256 ?? "") || !/^[0-9a-f]{64}$/.test(receipt.actor.credentialTag ?? "") || identity.actor.credentialTag !== receipt.actor.credentialTag ||
      receipt.actor.userId !== actor.userId || receipt.actor.tenantId !== actor.tenantId || receipt.actor.role !== actor.role) throw new LabResetError(`Lab-reset fresh identity is missing or unrelated: ${step.name}`);
    const body = jsonBody(identity);
    if (Object.values(actor.identityFields).some(path => redactedPointer(identity!, path))) throw new LabResetError("Lab-reset identity intersects redacted data");
    if (pointer(body, actor.identityFields.userId) !== actor.userId || pointer(body, actor.identityFields.tenantId) !== actor.tenantId || pointer(body, actor.identityFields.role) !== actor.role) throw new LabResetError(`Lab-reset identity values differ: ${step.name}`);
  }
  const values: unknown[] = [];
  if (Object.keys(step.expect ?? {}).length) {
    const body = jsonBody(receipt); let bytes = 0;
    for (const [path, expected] of Object.entries(step.expect!)) {
      if (redactedPointer(receipt, path)) throw new LabResetError("Lab-reset postcondition intersects redacted data");
      if (!evaluateWitness(body, { pointer: path, equals: expected })) throw new LabResetError(`Lab-reset selected postcondition missing or different: ${step.name} ${path}`);
      const actual = pointer(body, path);
      bytes += Buffer.byteLength(canonical(actual));
      if (bytes > 65536) throw new LabResetError("Lab-reset selected postconditions exceed64KiB");
      values.push({ path, value: actual });
    }
  }
  return { proof: { index, kind, name: step.name, requestDigest: sha256(canonical(step.request)), receiptId: receipt.id, bodySha256: receipt.bodySha256!, identityReceiptId: identity?.id ?? null, identityBodySha256: identity?.bodySha256 ?? null }, values };
}

/** Each stage has one durable lifetime intent; missing completion never authorizes replay. */
export async function executeLabReset(config: LabResetConfig, store: RunStore, broker: Pick<HttpBroker, "request">, stage: "before" | "after"): Promise<LabResetPhaseProof> {
  if (!config.labReset || !["before", "after"].includes(stage)) throw new LabResetError("No valid lab-reset stage configured");
  const contract = parseLabReset(config.labReset, config), digest = labResetDigest(contract), key = `lab_reset_${stage}`;
  const intent: LabResetPhaseProof = { schemaVersion: 1, stage, phaseId: newId(`lab_reset_${stage}`), generation: store.generation, contractDigest: digest, state: "started", startedAt: new Date().toISOString(), executions: [], receiptIds: [] };
  store.db.transaction(() => {
    if (store.get(key) !== null) throw new LabResetError("Lab-reset stage already has an intent/result; reconcile state and start a fresh run instead of automatic retry");
    if (stage === "before" && store.get("lab_reset_after") !== null) throw new LabResetError("Lab-reset cleanup history cannot be detached and replayed as a new pre-reset");
    if (stage === "before") {
      if (config.targetState && store.get("target_state_before")) throw new LabResetError("Lab pre-reset cannot follow an already recorded selected-state baseline");
      const boundary = store.db.query("SELECT MAX(seq) AS seq FROM events WHERE kind IN ('run_started','run_resumed') AND json_extract(data,'$.generation')=?").get(store.generation) as { seq: number | null };
      const work = store.db.query(`SELECT 1 FROM events WHERE seq>? AND kind IN (${WORK_KINDS.map(() => "?").join(",")}) LIMIT 1`).get(boundary.seq ?? 0, ...WORK_KINDS);
      if (work) throw new LabResetError("Lab pre-reset must precede model/checker work; no mutation was dispatched");
    }
    if (stage === "after") {
      if (config.targetState && store.get("target_state_after")) throw new LabResetError("Lab cleanup reset cannot follow a recorded final selected-state observation");
      const before = store.get("lab_reset_before");
      if (!before) throw new LabResetError("Cleanup reset requires a completed before reset");
      const parsed = JSON.parse(before) as LabResetPhaseProof;
      if (parsed.state !== "completed" || parsed.generation !== store.generation || parsed.contractDigest !== digest) throw new LabResetError("Cleanup reset cannot reuse failed/interrupted/stale pre-reset evidence");
    }
    store.set(key, JSON.stringify(intent)); store.event("lab_reset_started", intent);
  }).immediate();
  const selected: unknown[] = [];
  try {
    for (const [index, entry] of planned(contract).entries()) {
      store.event("lab_reset_step_started", { stage, phaseId: intent.phaseId, generation: store.generation, index, kind: entry.kind, name: entry.step.name, requestDigest: sha256(canonical(entry.step.request)) });
      const receipt = await broker.request(entry.step.request, "validator", intent.phaseId);
      const checked = inspectStep(config, store.id, store.generation, intent.phaseId, entry, index, receipt, id => store.getReceipt(id));
      intent.executions.push(checked.proof);
      if (entry.kind === "verification") selected.push({ name: entry.step.name, request: entry.step.request, values: checked.values });
      intent.receiptIds.push(...(checked.proof.identityReceiptId ? [checked.proof.identityReceiptId] : []), checked.proof.receiptId);
      if (new Set(intent.receiptIds).size !== intent.receiptIds.length) throw new LabResetError("Lab reset cannot reuse request or identity evidence");
      store.set(key, JSON.stringify(intent)); store.event("lab_reset_step_completed", { stage, phaseId: intent.phaseId, generation: store.generation, ...checked.proof });
    }
    intent.state = "completed"; intent.finishedAt = new Date().toISOString(); intent.postconditionDigest = sha256(canonical({ contractDigest: digest, selected }));
    store.db.transaction(() => { store.set(key, JSON.stringify(intent)); store.event("lab_reset_completed", intent); }).immediate();
    return intent;
  } catch (error) {
    intent.state = "failed"; intent.finishedAt = new Date().toISOString(); intent.error = error instanceof Error ? error.message : String(error);
    intent.receiptIds = (store.db.query("SELECT id FROM receipts WHERE phase=? ORDER BY rowid").all(intent.phaseId) as { id: string }[]).map(row => row.id);
    store.db.transaction(() => { store.set(key, JSON.stringify(intent)); store.event("lab_reset_failed", intent); }).immediate();
    throw error;
  }
}

export function verifyLabReset(config: LabResetConfig, runId: string, generation: number, meta: Record<string, string>, receipts: Map<string, Receipt>, events: { kind: string; data: string }[], sealed: boolean): Record<string, any> {
  if (!config.labReset) return { required: false, verified: false, before: null, after: null, verifiedPhaseIds: [], scope: "no-lab-reset-claim" };
  const contract = parseLabReset(config.labReset, config), digest = labResetDigest(contract);
  const facts = events.map((event, index) => ({ ...event, index, value: JSON.parse(event.data) }));
  const checked = (stage: "before" | "after"): (LabResetPhaseProof & { verified: boolean; observedReceiptIds?: string[]; startedEventIndex: number; terminalEventIndex: number | null }) | null => {
    if (!meta[`lab_reset_${stage}`]) return null;
    const record = JSON.parse(meta[`lab_reset_${stage}`]) as LabResetPhaseProof;
    if (record.schemaVersion !== 1 || record.stage !== stage || !new RegExp(`^lab_reset_${stage}_[0-9a-f]{32}$`).test(record.phaseId) || !Number.isSafeInteger(record.generation) || record.generation < 1 || record.generation > generation || record.contractDigest !== digest ||
      !["started", "completed", "failed"].includes(record.state) || !Number.isFinite(Date.parse(record.startedAt)) || !Array.isArray(record.executions) || !Array.isArray(record.receiptIds) || new Set(record.receiptIds).size !== record.receiptIds.length) throw new LabResetError("Malformed lab-reset phase metadata");
    const starts = facts.filter(event => event.kind === "lab_reset_started" && event.value.phaseId === record.phaseId);
    const boundaries = facts.filter(event => ["run_started", "run_resumed"].includes(event.kind) && event.value.generation === record.generation);
    const initial = { schemaVersion: 1, stage, phaseId: record.phaseId, generation: record.generation, contractDigest: digest, state: "started", startedAt: record.startedAt, executions: [], receiptIds: [] };
    if (starts.length !== 1 || boundaries.length !== 1 || starts[0].index <= boundaries[0].index || canonical(starts[0].value) !== canonical(initial)) throw new LabResetError("Lab-reset phase lacks a unique durable generation intent");
    for (const id of record.receiptIds) {
      const receipt = receipts.get(id);
      if (!receipt || receipt.runId !== runId || receipt.role !== "validator" || receipt.phase !== record.phaseId || receipt.actor.generation !== record.generation) throw new LabResetError("Lab-reset phase references unrelated HTTP evidence");
    }
    const terminals = facts.filter(event => ["lab_reset_completed", "lab_reset_failed"].includes(event.kind) && event.value.phaseId === record.phaseId);
    if (record.state !== "started" && (terminals.length !== 1 || canonical(terminals[0].value) !== canonical(record) || terminals[0].index <= starts[0].index || terminals[0].kind !== `lab_reset_${record.state}`)) throw new LabResetError("Lab-reset terminal phase metadata differs from its event");
    if (record.state === "started" && terminals.length) throw new LabResetError("Interrupted lab-reset intent disagrees with a terminal event");
    if (record.state !== "completed") return { ...record, verified: false, observedReceiptIds: [...receipts.values()].filter(receipt => receipt.phase === record.phaseId).map(receipt => receipt.id), startedEventIndex: starts[0].index, terminalEventIndex: terminals[0]?.index ?? null };
    const plan = planned(contract), selected: unknown[] = [], expectedIds: string[] = [];
    if (record.executions.length !== plan.length || !record.finishedAt || !Number.isFinite(Date.parse(record.finishedAt))) throw new LabResetError("Incomplete completed lab-reset proof");
    let prior = starts[0].index;
    for (const [index, entry] of plan.entries()) {
      const proof = record.executions[index], receipt = receipts.get(proof.receiptId);
      if (!receipt) throw new LabResetError("Missing lab-reset main receipt");
      const actual = inspectStep(config, runId, record.generation, record.phaseId, entry, index, receipt, id => receipts.get(id) ?? null);
      if (canonical(proof) !== canonical(actual.proof)) throw new LabResetError("Lab-reset proof differs from its request/body/identity evidence");
      const begin = facts.filter(event => event.kind === "lab_reset_step_started" && event.value.phaseId === record.phaseId && event.value.index === index);
      const end = facts.filter(event => event.kind === "lab_reset_step_completed" && event.value.phaseId === record.phaseId && event.value.index === index);
      const expectedStart = { stage, phaseId: record.phaseId, generation: record.generation, index, kind: entry.kind, name: entry.step.name, requestDigest: sha256(canonical(entry.step.request)) };
      if (begin.length !== 1 || end.length !== 1 || canonical(begin[0].value) !== canonical(expectedStart) || canonical(end[0].value) !== canonical({ stage, phaseId: record.phaseId, generation: record.generation, ...proof }) || begin[0].index <= prior || end[0].index <= begin[0].index) throw new LabResetError("Lab-reset step intent/result chronology is incomplete or changed");
      const ids = [...(proof.identityReceiptId ? [proof.identityReceiptId] : []), proof.receiptId];
      for (const id of ids) {
        const http = facts.filter(event => event.kind === "http_receipt" && event.value.id === id);
        if (http.length !== 1 || http[0].value.phase !== record.phaseId || http[0].index <= begin[0].index || http[0].index >= end[0].index) throw new LabResetError("Lab-reset HTTP evidence is outside its durable step intent");
        const dispatch = facts.filter(event => event.kind === "target_dispatch_admitted" && event.value.id === id);
        if (dispatch.length > 1 || dispatch.length === 1 && (dispatch[0].value.phase !== record.phaseId || dispatch[0].index <= begin[0].index || dispatch[0].index >= http[0].index)) throw new LabResetError("Lab-reset dispatch is not enclosed by its durable step intent");
      }
      if (proof.identityReceiptId && facts.find(event => event.kind === "http_receipt" && event.value.id === proof.identityReceiptId)!.index >= facts.find(event => event.kind === "http_receipt" && event.value.id === proof.receiptId)!.index) throw new LabResetError("Lab-reset identity must precede its main request");
      expectedIds.push(...ids); prior = end[0].index;
      if (entry.kind === "verification") selected.push({ name: entry.step.name, request: entry.step.request, values: actual.values });
    }
    const actualPhaseIds = [...receipts.values()].filter(receipt => receipt.phase === record.phaseId).map(receipt => receipt.id).sort();
    if (facts.some(event => event.kind === "target_dispatch_admitted" && event.value.phase === record.phaseId && !expectedIds.includes(event.value.id))) throw new LabResetError("Lab-reset phase contains an unplanned dispatch");
    if (new Set(expectedIds).size !== expectedIds.length || canonical(record.receiptIds) !== canonical(expectedIds) || canonical(actualPhaseIds) !== canonical([...expectedIds].sort()) || record.postconditionDigest !== sha256(canonical({ contractDigest: digest, selected })) || terminals[0].index <= prior) throw new LabResetError("Lab-reset selected postconditions or complete phase receipt set changed");
    return { ...record, verified: sealed && record.generation === generation, startedEventIndex: starts[0].index, terminalEventIndex: terminals[0].index };
  };
  const before = checked("before"), after = checked("after");
  if (after && (!before || before.state !== "completed" || before.generation !== after.generation || before.terminalEventIndex === null || after.startedEventIndex <= before.terminalEventIndex)) throw new LabResetError("Lab-reset cleanup does not follow a completed same-generation pre-reset");
  const workKinds = new Set(WORK_KINDS);
  const currentStart = facts.find(event => ["run_started", "run_resumed"].includes(event.kind) && event.value.generation === generation)?.index ?? facts.length;
  if (before?.verified) for (const event of facts.filter(event => event.index > currentStart && workKinds.has(event.kind))) if (event.index <= before.terminalEventIndex!) throw new LabResetError("Model/checker work preceded completed lab pre-reset");
  if (after?.verified) for (const event of facts.filter(event => event.index > currentStart && workKinds.has(event.kind))) if (event.index >= after.startedEventIndex) throw new LabResetError("Model/checker work followed lab cleanup reset intent");
  if (config.targetState) {
    const stateDigest = sha256(canonical(config.targetState));
    const stateBefore = facts.filter(event => event.kind === "target_state_observed" && event.value.generation === generation && event.value.phase === "before" && event.value.contractDigest === stateDigest);
    const stateAfter = facts.filter(event => event.kind === "target_state_observed" && event.value.generation === generation && event.value.phase === "after" && event.value.contractDigest === stateDigest);
    if (stateBefore.length > 1 || stateAfter.length > 1) throw new LabResetError("Lab-reset boundary has ambiguous selected-state observations");
    if (before?.verified && stateBefore.length && before.terminalEventIndex! >= stateBefore[0].index) throw new LabResetError("Lab pre-reset was not completed before selected-state baseline observation");
    if (after?.verified && (stateBefore.length && after.startedEventIndex <= stateBefore[0].index || stateAfter.length && after.terminalEventIndex! >= stateAfter[0].index)) throw new LabResetError("Lab cleanup reset is outside the selected-state observation window");
  }
  const verifiedPhaseIds = [before, after].filter(record => record?.verified).map(record => record!.phaseId);
  return { required: true, verified: Boolean(before?.verified && after?.verified), contractId: contract.id, revision: contract.revision, contractDigest: digest,
    before, after, verifiedPhaseIds, requiresReconciliation: [before, after].some(record => record && record.state !== "completed"),
    scope: "declared-operator-owned-loopback-lab-steps-and-selected-postconditions-only; no-blanket-reset-or-ownership-guarantee" };
}

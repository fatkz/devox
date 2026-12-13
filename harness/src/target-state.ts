import type { HttpBroker } from "./broker";
import { newId, sha256 } from "./paths";
import { canonical } from "./skill-review";
import type { RunStore } from "./store";
import { jsonBody, pointer, type Receipt, type RunConfig, type TargetStateContract } from "./types";
import { redactedPointer } from "./redaction";

export interface TargetStateRecord {
  schemaVersion: 1;
  contractDigest: string;
  phase: "before" | "after";
  phaseId: string;
  generation: number;
  fingerprint: string;
  observations: { name: string; receiptId: string; bodySha256: string; identityReceiptId: string | null; pointers: string[] }[];
  observedAt: string;
}

export function targetStateDigest(contract: TargetStateContract): string { return sha256(canonical(contract)); }
export function targetStateRequestMinimum(config: RunConfig): number {
  return (config.targetState?.observations.reduce((count, step) => count + (step.request.actor === "anonymous" ? 1 : 2), 0) ?? 0) * 2;
}

function jsonValue(value: unknown, depth = 0): boolean {
  if (depth > 32) return false;
  if (value === null || typeof value === "string" || typeof value === "boolean") return true;
  if (typeof value === "number") return Number.isFinite(value);
  if (Array.isArray(value)) return value.every(item => jsonValue(item, depth + 1));
  if (value && typeof value === "object") return Object.values(value).every(item => jsonValue(item, depth + 1));
  return false;
}

/** Recomputed identically at observation time and from sealed HTTP receipts. */
function compute(config: RunConfig, runId: string, generation: number, phaseId: string, receipts: Receipt[], lookup: (id: string) => Receipt | null): Pick<TargetStateRecord, "fingerprint" | "observations"> {
  const contract = config.targetState!;
  if (receipts.length !== contract.observations.length || new Set(receipts.map(receipt => receipt.id)).size !== receipts.length) throw new Error("Incomplete or reused target-state observation set");
  const selected: unknown[] = [];
  const observations = contract.observations.map((step, index) => {
    const receipt = receipts[index];
    const target = config.targets.find(target => target.id === step.request.target)!;
    if (receipt.runId !== runId || receipt.role !== "validator" || receipt.phase !== phaseId || receipt.actor.generation !== generation ||
      receipt.actor.id !== step.request.actor || canonical({ ...receipt.request, method: receipt.request.method ?? "GET" }) !== canonical(step.request) ||
      receipt.url !== new URL(step.request.path, target.origin).href || receipt.error || receipt.status === null || !step.expectStatus.includes(receipt.status) ||
      !receipt.bodyPath || !receipt.bodySha256 || !/^[0-9a-f]{64}$/.test(receipt.bodySha256)) throw new Error(`Target-state request/status/evidence mismatch: ${step.name}`);
    const actor = config.actors.find(actor => actor.id === step.request.actor);
    if (actor) {
      const identity = receipt.actor.identityReceiptId ? lookup(receipt.actor.identityReceiptId) : null;
      if (!identity || identity.id === receipt.id || Boolean(identity.actor.identityReceiptId) || identity.runId !== runId || identity.role !== "validator" || identity.phase !== phaseId || identity.actor.id !== actor.id || identity.actor.generation !== generation ||
        identity.request.target !== step.request.target || identity.request.path !== actor.identityPath || (identity.request.method ?? "GET") !== "GET" || identity.error || identity.status !== 200 ||
        identity.url !== new URL(actor.identityPath, target.origin).href ||
        !identity.bodyPath || !identity.bodySha256 || identity.actor.credentialTag !== receipt.actor.credentialTag || !receipt.actor.credentialTag ||
        receipt.actor.userId !== actor.userId || receipt.actor.tenantId !== actor.tenantId || receipt.actor.role !== actor.role) throw new Error(`Target-state fresh identity is missing or stale: ${step.name}`);
      const observed = jsonBody(identity);
      if (Object.values(actor.identityFields).some(path => redactedPointer(identity, path))) throw new Error("Target-state identity intersects redacted data");
      if (pointer(observed, actor.identityFields.userId) !== actor.userId || pointer(observed, actor.identityFields.tenantId) !== actor.tenantId || pointer(observed, actor.identityFields.role) !== actor.role) throw new Error(`Target-state identity values differ: ${step.name}`);
    } else if (step.request.actor !== "anonymous") throw new Error("Unknown target-state actor");
    const body = jsonBody(receipt);
    for (const [path, expected] of Object.entries(step.expect ?? {})) {
      if (redactedPointer(receipt, path)) throw new Error("Target-state expected value intersects redacted data");
      const actual = pointer(body, path);
      if (actual === undefined || !jsonValue(expected) || canonical(actual) !== canonical(expected)) throw new Error(`Target-state expected value missing or different: ${step.name} ${path}`);
    }
    let selectedBytes = 0;
    const values = step.fingerprintPointers.map(path => {
      if (redactedPointer(receipt, path)) throw new Error("Target-state fingerprint intersects redacted data");
      const value = pointer(body, path);
      if (value === undefined || !jsonValue(value)) throw new Error(`Target-state fingerprint field is missing or invalid: ${step.name} ${path}`);
      selectedBytes += Buffer.byteLength(canonical(value)) + Buffer.byteLength(path);
      if (selectedBytes > 65536) throw new Error(`Target-state selected values exceed the 64 KiB observation limit: ${step.name}`);
      return { path, value };
    });
    selected.push({ name: step.name, request: step.request, actor: { id: receipt.actor.id, userId: receipt.actor.userId ?? null, tenantId: receipt.actor.tenantId ?? null, role: receipt.actor.role ?? null }, values });
    return { name: step.name, receiptId: receipt.id, bodySha256: receipt.bodySha256, identityReceiptId: receipt.actor.identityReceiptId ?? null, pointers: step.fingerprintPointers };
  });
  return { fingerprint: sha256(canonical({ contractDigest: targetStateDigest(contract), selected })), observations };
}

export function beginTargetStateCycle(store: RunStore): void {
  for (const key of ["target_state_before", "target_state_after", "target_state_failure"]) store.set(key, "");
}

export async function observeTargetState(config: RunConfig, store: RunStore, broker: Pick<HttpBroker, "request">, phase: "before" | "after"): Promise<TargetStateRecord> {
  if (!config.targetState) throw new Error("No target-state contract configured");
  const phaseId = newId(`target_state_${phase}`);
  const receipts: Receipt[] = [];
  try {
    for (const step of config.targetState.observations) receipts.push(await broker.request(step.request, "validator", phaseId));
    const data = compute(config, store.id, store.generation, phaseId, receipts, id => store.getReceipt(id));
    const record: TargetStateRecord = { schemaVersion: 1, contractDigest: targetStateDigest(config.targetState), phase, phaseId, generation: store.generation, ...data, observedAt: new Date().toISOString() };
    store.set(`target_state_${phase}`, JSON.stringify(record));
    store.event("target_state_observed", record);
    return record;
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    const ids = store.db.query("SELECT id FROM receipts WHERE phase=? ORDER BY rowid").all(phaseId) as { id: string }[];
    store.set("target_state_failure", reason);
    store.event("target_state_observation_failed", { phase, phaseId, generation: store.generation, contractDigest: targetStateDigest(config.targetState), receiptIds: ids.map(row => row.id), reason });
    throw error;
  }
}

export function verifyTargetState(config: RunConfig, runId: string, generation: number, meta: Record<string, string>, receipts: Map<string, Receipt>, events: { kind: string; data: string }[], sealed: boolean, prerequisites: { phaseIds?: string[] } = {}): Record<string, any> {
  if (!config.targetState) return { required: false, verified: false, status: "not-configured", scope: "no-target-state-equivalence-claim" };
  const contractDigest = targetStateDigest(config.targetState);
  const read = (phase: "before" | "after"): TargetStateRecord | null => {
    if (!meta[`target_state_${phase}`]) return null;
    const record = JSON.parse(meta[`target_state_${phase}`]) as TargetStateRecord;
    if (record.schemaVersion !== 1 || record.phase !== phase || record.generation !== generation || record.contractDigest !== contractDigest || !new RegExp(`^target_state_${phase}_[0-9a-f]{32}$`).test(record.phaseId) || !Number.isFinite(Date.parse(record.observedAt)) || !Array.isArray(record.observations)) throw new Error("Invalid target-state observation record");
    const observed = record.observations.map(observation => {
      const receipt = receipts.get(observation.receiptId);
      if (!receipt) throw new Error("Target-state record references a missing receipt");
      return receipt;
    });
    const actual = compute(config, runId, generation, record.phaseId, observed, id => receipts.get(id) ?? null);
    if (record.fingerprint !== actual.fingerprint || canonical(record.observations) !== canonical(actual.observations)) throw new Error("Target-state fingerprint/provenance differs from its HTTP receipts");
    const matching = events.filter(event => event.kind === "target_state_observed" && JSON.parse(event.data).phaseId === record.phaseId);
    if (matching.length !== 1 || canonical(JSON.parse(matching[0].data)) !== canonical(record)) throw new Error("Target-state observation is not bound to exactly one event");
    return record;
  };
  const before = read("before"), after = read("after");
  const failures = events.filter(event => event.kind === "target_state_observation_failed").map(event => JSON.parse(event.data)).filter(value => value.generation === generation);
  for (const failure of failures) {
    if (failure.contractDigest !== contractDigest || !Array.isArray(failure.receiptIds)) throw new Error("Malformed target-state failure provenance");
    for (const id of failure.receiptIds) {
      const receipt = receipts.get(id);
      if (!receipt || receipt.runId !== runId || receipt.role !== "validator" || receipt.phase !== failure.phaseId || receipt.actor.generation !== generation) throw new Error("Target-state failure references unrelated evidence");
    }
  }
  let orderVerified = false;
  if (before && after) {
    const beforeIndex = events.findIndex(event => event.kind === "target_state_observed" && JSON.parse(event.data).phaseId === before.phaseId);
    const afterIndex = events.findIndex(event => event.kind === "target_state_observed" && JSON.parse(event.data).phaseId === after.phaseId);
    const starts = events.map((event, index) => ({ event, index })).filter(({ event }) => ["run_started", "run_resumed"].includes(event.kind) && JSON.parse(event.data).generation === generation);
    if (starts.length !== 1 || beforeIndex <= starts[0].index || afterIndex <= beforeIndex) throw new Error("Target-state observations have invalid generation/phase chronology");
    const workKinds = new Set(["model_attempt_reserved", "model_attempt_settled", "model_usage_boundary_violation", "model_attempt_unreconciled", "candidate_proposed", "case_leased", "validation_recorded", "tool_execution_receipted", "workflow_started", "workflow_step_intent", "workflow_step_observed", "workflow_completed", "workflow_witness_resolved", "workflow_failed"]);
    const approvedPrerequisites = new Set(prerequisites.phaseIds ?? []);
    const ordinaryHttp = (event: { kind: string; data: string }): boolean => ["target_dispatch_admitted", "http_receipt"].includes(event.kind) && ![before.phaseId, after.phaseId].includes(JSON.parse(event.data).phase) && !approvedPrerequisites.has(JSON.parse(event.data).phase);
    let lastWorkIndex = beforeIndex;
    for (let index = starts[0].index + 1; index < events.length; index++) if (workKinds.has(events[index].kind) || ordinaryHttp(events[index])) lastWorkIndex = Math.max(lastWorkIndex, index);
    for (let index = starts[0].index + 1; index < events.length; index++) {
      const event = events[index];
      const data = JSON.parse(event.data);
      if ((workKinds.has(event.kind) || ordinaryHttp(event)) && (index <= beforeIndex || index >= afterIndex)) throw new Error("Model/checker/HTTP work falls outside target-state observations");
      if (["target_dispatch_admitted", "http_receipt"].includes(event.kind) && data.phase === before.phaseId && index >= beforeIndex) throw new Error("Before-state HTTP evidence was recorded after its observation");
      if (["target_dispatch_admitted", "http_receipt"].includes(event.kind) && data.phase === after.phaseId && (index <= lastWorkIndex || index >= afterIndex)) throw new Error("After-state HTTP evidence was captured before work finished or has invalid chronology");
    }
    orderVerified = true;
  }
  const equal = Boolean(before && after && before.fingerprint === after.fingerprint);
  return { required: true, contractId: config.targetState.id, revision: config.targetState.revision, contractDigest,
    verified: sealed && equal && orderVerified && !meta.target_state_failure, orderVerified: sealed && orderVerified,
    status: equal && !meta.target_state_failure ? "selected-observations-equal" : "incomplete-or-different",
    before, after, failures, failure: meta.target_state_failure || null, scope: "selected-declared-HTTP-observations-only; no-reset-atomic-or-continuous-state-guarantee" };
}

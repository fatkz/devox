import { newId } from "./paths";
import { HttpBroker } from "./broker";
import { RunStore } from "./store";
import { jsonBody, pointer, sameValue, type CaseSpec, type ExpectedStep, type Receipt, type Validation } from "./types";
import { evaluateWitness } from "./witness";
import type { Witness } from "./types";
import { executeWorkflow, WorkflowExecutionError } from "./workflow";
import { redactedPointer } from "./redaction";
import { validateBrowserCase } from "./browser-checker";
import type { BrowserExecutionOptions } from "./browser-research";

function assertStep(step: ExpectedStep, receipt: Receipt): void {
  if (receipt.error || receipt.status === null || !step.expectStatus.includes(receipt.status)) throw new Error(`Positive/precondition step failed: ${step.name}`);
  for (const [path, expected] of Object.entries(step.expect ?? {})) {
    if (redactedPointer(receipt, path)) throw new Error(`Positive/precondition value intersects redaction: ${step.name}`);
    if (!sameValue(pointer(jsonBody(receipt), path), expected)) throw new Error(`Expected state not observed: ${step.name} ${path}`);
  }
}
function hasWitness(witness: Witness, receipt: Receipt): boolean {
  if (receipt.error) throw new Error(receipt.error);
  if (receipt.status === null || receipt.status >= 500) throw new Error("Target error is not evidence of correct authorization");
  if ((receipt.status < 200 || receipt.status >= 300) && ![401, 403, 404, 409].includes(receipt.status)) throw new Error(`HTTP ${receipt.status} is not a conclusive authorization/state response`);
  const paths = "all" in witness ? witness.all.map(predicate => predicate.pointer) : [witness.pointer];
  if (paths.some(path => redactedPointer(receipt, path))) throw new Error("Protected witness intersects redacted data; semantic proof is incomplete");
  // A denial status can still carry protected data; status alone cannot erase a witness,
  // while a non-JSON or empty denial body does not contain the JSON witness.
  let body: unknown;
  try { body = jsonBody(receipt); }
  catch (error) {
    if ([401, 403, 404, 409].includes(receipt.status)) return false;
    throw error;
  }
  return evaluateWitness(body, witness);
}

export async function validateCase(test: CaseSpec, broker: HttpBroker, store: RunStore, discoveredBy: string | null, browserOptions: BrowserExecutionOptions = {}): Promise<Validation> {
  if (test.kind === "browser-execution") return validateBrowserCase(test, broker, store, discoveredBy, browserOptions);
  const id = newId("validation");
  const lease = store.beginCase(test.id, id);
  const receipts: Receipt[] = [];
  const checks: Record<string, boolean> = { positiveControls: false, preconditions: false, freshActorBinding: false, forbiddenEffect: false, negativeControls: false, completeEvidence: false };
  let verdict: Validation["verdict"] = "inconclusive";
  let reason = "Required proof is incomplete";
  let witness = test.witness;
  let workflowResult: Awaited<ReturnType<typeof executeWorkflow>> | undefined;
  try {
    for (const step of test.positive) {
      const receipt = await broker.request(step.request, "validator", id);
      receipts.push(receipt);
      assertStep(step, receipt);
    }
    checks.positiveControls = true;
    for (const step of test.before ?? []) {
      const receipt = await broker.request(step.request, "validator", id);
      receipts.push(receipt);
      assertStep(step, receipt);
    }
    checks.preconditions = true;
    let observation: Receipt;
    if (test.workflow) {
      const result = await executeWorkflow(test.workflow, broker, store, { caseId: test.id, leaseId: lease.id, caseRevision: lease.revision });
      workflowResult = result;
      receipts.push(...result.receipts);
      witness = result.resolveWitness(test.witness);
      observation = result.observation;
    } else {
      const probe = await broker.request(test.probe, "validator", id);
      receipts.push(probe);
      if (probe.error) throw new Error(probe.error);
      observation = test.observe ? await broker.request(test.observe, "validator", id) : probe;
      if (observation !== probe) receipts.push(observation);
    }
    checks.forbiddenEffect = hasWitness(witness, observation);
    let negativeExplainEffect = false;
    for (const request of test.negative) {
      const materialized = workflowResult ? workflowResult.resolveRequest(request) : request;
      const controlWitness = workflowResult && request.witness ? workflowResult.resolveWitness(request.witness) : witness;
      const control = await broker.request(materialized, "validator", id);
      receipts.push(control);
      if (hasWitness(controlWitness, control)) negativeExplainEffect = true;
    }
    checks.freshActorBinding = receipts.every(receipt => receipt.actor.generation === store.generation && (receipt.actor.id === "anonymous" || Boolean(receipt.actor.identityReceiptId && receipt.actor.userId && receipt.actor.tenantId && receipt.actor.role)));
    checks.negativeControls = !negativeExplainEffect;
    checks.completeEvidence = receipts.every(receipt => !receipt.error && receipt.bodyPath !== null && receipt.bodySha256 !== null);
    if (!checks.completeEvidence || !checks.freshActorBinding) throw new Error("Complete, fresh actor-bound evidence is required for a verdict");
    if (negativeExplainEffect) { verdict = "ruled_out"; reason = "A negative/public control reproduces the alleged protected effect"; }
    else if (!checks.forbiddenEffect) { verdict = "ruled_out"; reason = "The independent probe did not produce the forbidden state/data witness"; }
    else if (Object.values(checks).every(Boolean)) { verdict = "confirmed"; reason = "Fresh actor-bound probe produced the declared forbidden witness; positive and negative controls support the invariant violation"; }
  } catch (error) {
    if (error instanceof WorkflowExecutionError) for (const receipt of error.receipts) if (!receipts.some(current => current.id === receipt.id)) receipts.push(receipt);
    reason = error instanceof Error ? error.message : String(error);
  }
  const result: Validation = { id, caseId: test.id, caseRevision: lease.revision, leaseId: lease.id, discoveredBy, validatedBy: store.validatorId, verdict, reason, receiptIds: receipts.map(r => r.id), checks, timestamp: new Date().toISOString() };
  store.validation(result);
  return result;
}

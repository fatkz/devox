import { canonical } from "./skill-review";
import { newId, sha256 } from "./paths";
import { runBrowserOperation, type BrowserExecutionOptions } from "./browser-research";
import { browserArms, materializeBrowserRequest, newBrowserChallenge } from "./browser-execution-witness";
import { browserOperationReceiptIds, deriveBrowserVerdict } from "./browser-research-evidence";
import type { BrowserCaseSpec, BrowserOperation } from "./browser-research-types";
import type { HttpBroker } from "./broker";
import type { RunStore } from "./store";
import type { Receipt, Validation } from "./types";

export async function validateBrowserCase(test: BrowserCaseSpec, broker: HttpBroker, store: RunStore, discoveredBy: string | null, options: BrowserExecutionOptions = {}): Promise<Validation> {
  const id = newId("validation"), lease = store.beginCase(test.id, id), operations: BrowserOperation[] = [];
  const recipeSha256 = sha256(canonical(test));
  for (const arm of browserArms(test)) {
    const challenge = newBrowserChallenge(), target = store.config.targets.find(item => item.id === arm.request.target);
    if (!target) throw new Error("Browser checker target is absent");
    const request = materializeBrowserRequest(arm.request, target.origin, test.browser.parameter, challenge);
    const operation = await runBrowserOperation(store, broker, request, "validator", id, { caseId: test.id, caseRevision: lease.revision, arm: arm.arm, index: arm.index, recipeSha256, challenge }, test.browser.settleMs, options);
    operations.push(operation);
    if (!operation.deliveryComplete) break;
  }
  const receipts = new Map((store.db.query("SELECT id,payload FROM receipts").all() as { id: string; payload: string }[]).map(row => [row.id, JSON.parse(row.payload) as Receipt]));
  const derived = deriveBrowserVerdict(test, operations, store.config, receipts, { runId: store.id, validationId: id, caseRevision: lease.revision, generation: store.generation });
  const result: Validation = { id, caseId: test.id, caseRevision: lease.revision, leaseId: lease.id, discoveredBy, validatedBy: store.validatorId, ...derived, receiptIds: browserOperationReceiptIds(operations, receipts), browser: { schemaVersion: 1, operationIds: operations.map(item => item.id) }, timestamp: new Date().toISOString() };
  store.validation(result);
  return result;
}

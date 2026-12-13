import { canonical } from "./skill-review";
import { sha256 } from "./paths";
import { observeResponse, utf8Excerpt } from "./response-observation";
import { redactedPointer } from "./redaction";
import { jsonBody, pointer, type CaseSpec, type Receipt, type RunConfig, type Validation } from "./types";
import type { BrowserCaseSpec, BrowserOperation } from "./browser-research-types";
import { browserArms, browserExecutionObserved, materializeBrowserRequest } from "./browser-execution-witness";

export type EvidenceReader = (path: string) => Uint8Array;
export interface BrowserEvent { seq: number; kind: string; data: string }
const OPERATION_ID = /^browserop_[a-f0-9]{32}$/;
const SESSION_ID = /^browser_[a-f0-9]{32}$/;
const HASH = /^[a-f0-9]{64}$/;
function object(value: unknown): value is Record<string, unknown> { return value !== null && typeof value === "object" && !Array.isArray(value); }
function text(value: unknown): value is string { return typeof value === "string" && value.length > 0; }
function integer(value: unknown, minimum = 0): value is number { return typeof value === "number" && Number.isSafeInteger(value) && value >= minimum; }
function sameUrl(left: string, right: string): boolean { const a = new URL(left), b = new URL(right); a.hash = ""; b.hash = ""; return a.href === b.href; }
function shape(value: unknown): value is BrowserOperation {
  if (!object(value) || value.schemaVersion !== 1 || !text(value.id) || !OPERATION_ID.test(value.id) || !text(value.sessionId) || !SESSION_ID.test(value.sessionId) || !text(value.runId) || !integer(value.generation, 1) || !["researcher", "validator"].includes(String(value.role)) || value.operation !== "navigate-and-snapshot") return false;
  if (![value.phase, value.target, value.actor, value.path, value.requestedUrl, value.startedAt, value.finishedAt].every(text) || !Number.isFinite(Date.parse(String(value.startedAt))) || !Number.isFinite(Date.parse(String(value.finishedAt)))) return false;
  if (value.browserVersion !== null && typeof value.browserVersion !== "string" || value.error !== null && typeof value.error !== "string") return false;
  for (const key of ["navigationComplete", "snapshotComplete", "shutdownComplete", "snapshotRedacted", "deliveryComplete"]) if (typeof value[key] !== "boolean") return false;
  if (value.snapshot !== null) {
    const snapshot = value.snapshot;
    if (!object(snapshot) || ![snapshot.url, snapshot.title, snapshot.text, snapshot.dom].every(item => typeof item === "string") || typeof snapshot.truncated !== "boolean") return false;
    if (String(snapshot.url).length > 8192 || String(snapshot.title).length > 1024 || String(snapshot.dom).length + String(snapshot.text).length > 65536) return false;
  }
  if (value.conditions !== null) {
    const c = value.conditions;
    if (!object(c) || !text(c.caseId) || !integer(c.caseRevision, 1) || !["positive", "probe", "fixed", "negative"].includes(String(c.arm)) || !integer(c.index) || !text(c.recipeSha256) || !HASH.test(c.recipeSha256) || !object(c.challenge) || typeof c.challenge.slot !== "string" || !/^harness_exec_[a-f0-9]{32}$/.test(c.challenge.slot) || typeof c.challenge.nonce !== "string" || !/^[a-f0-9]{32}$/.test(c.challenge.nonce)) return false;
  }
  const e = value.evidence;
  if (!object(e) || !Array.isArray(e.traffic) || e.traffic.length > 256 || !Array.isArray(e.unsupported) || e.unsupported.length > 128 || !e.unsupported.every(item => typeof item === "string" && item.length <= 2048) || typeof e.eligibleAtObservation !== "boolean" || typeof e.stableThroughShutdown !== "boolean" || e.completeness !== "quiescent-operation-boundary-not-all-future-page-activity") return false;
  return e.traffic.every(item => object(item) && text(item.requestId) && item.requestId.length <= 256 && text(item.url) && item.url.length <= 8192 && typeof item.method === "string" && /^[A-Z]{1,20}$/.test(item.method) && typeof item.resourceType === "string" && item.resourceType.length <= 64 && ["fulfilled", "blocked", "cancelled"].includes(String(item.outcome)) && typeof item.delivered === "boolean" && (item.receiptId === undefined || typeof item.receiptId === "string") && (item.status === undefined || integer(item.status, 200) && item.status <= 599) && (item.reason === undefined || typeof item.reason === "string"));
}
export function browserOperationReceiptIds(operations: readonly BrowserOperation[], receipts: ReadonlyMap<string, Receipt>): string[] {
  const ids = new Set<string>();
  for (const operation of operations) for (const traffic of operation.evidence.traffic) {
    if (!traffic.receiptId) continue;
    ids.add(traffic.receiptId);
    const identity = receipts.get(traffic.receiptId)?.actor.identityReceiptId;
    if (identity && receipts.has(identity)) ids.add(identity);
  }
  return [...ids].sort();
}
export function browserDeliveryComplete(operation: BrowserOperation, receipts: ReadonlyMap<string, Receipt>): boolean {
  return operation.error === null && Date.parse(operation.finishedAt) >= Date.parse(operation.startedAt) && operation.navigationComplete && operation.snapshotComplete && operation.shutdownComplete && operation.evidence.eligibleAtObservation && operation.evidence.stableThroughShutdown && operation.evidence.unsupported.length === 0 && operation.evidence.traffic.length > 0 && operation.evidence.traffic.every(traffic => {
    const receipt = traffic.receiptId ? receipts.get(traffic.receiptId) : undefined, browser = receipt?.browser;
    return traffic.outcome === "fulfilled" && traffic.delivered && !!receipt && receipt.error === null && !!receipt.bodyPath && !!receipt.bodySha256 && !!browser && browser.requestBody.storedVerbatim && browser.requestHeaders.storedVerbatim && browser.response?.bodyStoredVerbatim === true && browser.response.headersStoredVerbatim;
  });
}
export function assertBrowserOperation(value: unknown, config: RunConfig, receipts: ReadonlyMap<string, Receipt>, read: EvidenceReader): asserts value is BrowserOperation {
  if (!config.browser || !shape(value)) throw new Error("Invalid browser operation record");
  const operation = value;
  const target = config.targets.find(item => item.id === operation.target);
  if (!target || !["anonymous", ...config.actors.map(item => item.id)].includes(operation.actor)) throw new Error("Browser operation exceeds its target/actor grant");
  if (new URL(operation.path, target.origin).href !== operation.requestedUrl) throw new Error("Browser navigation input is not bound to its target");
  if (operation.role === "researcher" && operation.conditions !== null || operation.role === "validator" && operation.conditions === null) throw new Error("Browser researcher/checker conditions are mixed");
  const seen = new Set<string>();
  for (const traffic of operation.evidence.traffic) {
    if (seen.has(traffic.requestId)) throw new Error("Duplicate browser request lineage");
    seen.add(traffic.requestId);
    if (!traffic.receiptId) {
      // A worker can stop before a broker receipt exists. Retain the failed
      // observation, but it can never support delivery or a finding.
      if (traffic.outcome === "fulfilled" || traffic.delivered || traffic.status !== undefined) throw new Error("Browser delivery claims an absent HTTP receipt");
      continue;
    }
    const receipt = receipts.get(traffic.receiptId), browser = receipt?.browser;
    if (!receipt || !browser || receipt.runId !== operation.runId || receipt.role !== operation.role || receipt.phase !== operation.phase || receipt.actor.generation !== operation.generation || receipt.request.target !== operation.target || receipt.request.actor !== operation.actor || receipt.actor.id !== operation.actor || receipt.url !== traffic.url || (receipt.request.method ?? "GET").toUpperCase() !== traffic.method || browser.operationId !== operation.id || browser.sessionId !== operation.sessionId || browser.requestId !== traffic.requestId || browser.resourceType !== traffic.resourceType) throw new Error("Browser traffic is linked to unrelated HTTP execution");
    const body = browser.requestBody;
    if (!HASH.test(body.sha256) || !integer(body.bytes)) throw new Error("Invalid browser request-body provenance");
    if (body.storedVerbatim) {
      const path = `evidence/${receipt.id}/request.body.bin`;
      if (body.path !== path) throw new Error("Invalid browser request-body path");
      const bytes = read(path);
      if (bytes.byteLength !== body.bytes || sha256(bytes) !== body.sha256) throw new Error("Browser request-body integrity mismatch");
    } else if (body.path !== null) throw new Error("Suppressed browser request body claims raw storage");
    if (browser.requestHeaders.storedVerbatim && sha256(canonical(browser.requestHeaders.values)) !== browser.requestHeaders.sha256) throw new Error("Browser request-header integrity mismatch");
    if (Object.keys(browser.requestHeaders.values).some(name => /^(?:authorization|cookie|proxy-authorization)$/i.test(name))) throw new Error("Browser-supplied credentials entered the broker adapter");
    if (traffic.outcome === "fulfilled") {
      const response = browser.response;
      if (!response || receipt.error !== null || traffic.status !== receipt.status || !receipt.bodyPath || !receipt.bodySha256 || response.framing !== "fetch-fulfill-filter-v1" || !HASH.test(response.bodySha256) || !HASH.test(response.headersSha256) || !integer(response.bodyBytes)) throw new Error("Delivered browser response lacks HTTP evidence");
      if (response.bodyStoredVerbatim) {
        const bytes = read(receipt.bodyPath);
        if (bytes.byteLength !== response.bodyBytes || sha256(bytes) !== response.bodySha256 || receipt.bodySha256 !== response.bodySha256) throw new Error("Browser delivered-body integrity mismatch");
      }
      if (response.headersStoredVerbatim && sha256(canonical(response.headers)) !== response.headersSha256) throw new Error("Browser delivered-header integrity mismatch");
      if (!response.textDecoded && receipt.body !== "") throw new Error("Undecoded browser response claims a text body");
    } else if (traffic.status !== undefined) throw new Error("Blocked browser traffic was recast as an HTTP response");
  }
  for (const receipt of receipts.values()) if (receipt.browser?.operationId === operation.id && !operation.evidence.traffic.some(item => item.receiptId === receipt.id)) throw new Error("Browser HTTP execution is missing from delivery evidence");
  if (operation.deliveryComplete !== browserDeliveryComplete(operation, receipts)) throw new Error("Browser delivery-completeness claim is inconsistent");
}
function freshActor(receipt: Receipt, config: RunConfig, receipts: ReadonlyMap<string, Receipt>): boolean {
  if (receipt.actor.id === "anonymous") return receipt.actor.credentialTag === "anonymous";
  const actor = config.actors.find(item => item.id === receipt.actor.id), identity = receipt.actor.identityReceiptId ? receipts.get(receipt.actor.identityReceiptId) : undefined;
  if (!actor || !identity || identity.error !== null || identity.status !== 200 || identity.runId !== receipt.runId || identity.role !== receipt.role || identity.phase !== receipt.phase || identity.actor.generation !== receipt.actor.generation || identity.actor.id !== actor.id || identity.actor.credentialTag !== receipt.actor.credentialTag || identity.request.target !== receipt.request.target || identity.request.path !== actor.identityPath || (identity.request.method ?? "GET") !== "GET" || receipt.actor.userId !== actor.userId || receipt.actor.tenantId !== actor.tenantId || receipt.actor.role !== actor.role || Object.values(actor.identityFields).some(path => redactedPointer(identity, path))) return false;
  try { const body = jsonBody(identity); return pointer(body, actor.identityFields.userId) === actor.userId && pointer(body, actor.identityFields.tenantId) === actor.tenantId && pointer(body, actor.identityFields.role) === actor.role; } catch { return false; }
}
export function deriveBrowserVerdict(test: BrowserCaseSpec, operations: readonly BrowserOperation[], config: RunConfig, receipts: ReadonlyMap<string, Receipt>, binding: { runId: string; validationId: string; caseRevision: number; generation: number }): Pick<Validation, "checks" | "verdict" | "reason"> {
  const checks: Record<string, boolean> = { positiveControls: false, preconditions: false, freshActorBinding: false, forbiddenEffect: false, negativeControls: false, completeEvidence: false, browserDelivery: false };
  const arms = browserArms(test), recipeSha256 = sha256(canonical(test));
  if (operations.length > arms.length) throw new Error("Unexpected browser checker operation");
  const challenges = new Set<string>(), sessions = new Set<string>();
  const observed: { arm: string; executed: boolean | null; usable: boolean; delivered: boolean }[] = [];
  for (const [index, operation] of operations.entries()) {
    const arm = arms[index], conditions = operation.conditions;
    if (!conditions || operation.role !== "validator" || operation.runId !== binding.runId || operation.phase !== binding.validationId || operation.generation !== binding.generation || conditions.caseId !== test.id || conditions.caseRevision !== binding.caseRevision || conditions.arm !== arm.arm || conditions.index !== arm.index || conditions.recipeSha256 !== recipeSha256 || sessions.has(operation.sessionId) || challenges.has(conditions.challenge.slot) || challenges.has(conditions.challenge.nonce)) throw new Error("Browser checker operation has unrelated or reused conditions");
    sessions.add(operation.sessionId); challenges.add(conditions.challenge.slot); challenges.add(conditions.challenge.nonce);
    const target = config.targets.find(item => item.id === arm.request.target);
    if (!target) throw new Error("Browser checker target is absent");
    const request = materializeBrowserRequest(arm.request, target.origin, test.browser.parameter, conditions.challenge);
    if (operation.target !== request.target || operation.actor !== request.actor || operation.path !== request.path || operation.requestedUrl !== new URL(request.path, target.origin).href) throw new Error("Browser checker did not execute its materialized recipe");
    const linked = operation.evidence.traffic.flatMap(item => item.receiptId && receipts.has(item.receiptId) ? [receipts.get(item.receiptId)!] : []);
    const initial = linked.find(receipt => receipt.browser?.navigation && sameUrl(receipt.url, operation.requestedUrl));
    const final = operation.snapshot ? linked.findLast(receipt => receipt.browser?.navigation && sameUrl(receipt.url, operation.snapshot!.url)) : undefined;
    const mediaType = final ? Object.entries(final.responseHeaders).find(([name]) => name.toLowerCase() === "content-type")?.[1].split(";", 1)[0].trim().toLowerCase() : undefined;
    const statusesUsable = linked.every(receipt => receipt.status !== null && (receipt === final ? arm.expectStatus.includes(receipt.status) : receipt.status >= 200 && receipt.status < 400));
    const delivered = browserDeliveryComplete(operation, receipts);
    const usable = delivered && !operation.snapshotRedacted && operation.snapshot !== null && !operation.snapshot.truncated && !!initial && !!final && ["text/html", "application/xhtml+xml"].includes(mediaType ?? "") && statusesUsable;
    observed.push({ arm: arm.arm, executed: browserExecutionObserved(operation.snapshot, conditions.challenge), usable, delivered });
  }
  const allPresent = operations.length === arms.length;
  checks.browserDelivery = allPresent && observed.every(item => item.delivered);
  checks.completeEvidence = allPresent && observed.every(item => item.usable);
  checks.preconditions = checks.completeEvidence;
  // Identity receipts remain in the sealed closure, but cannot recursively
  // require an identity receipt of their own. Bind each actual browser exchange
  // to its independently checked identity response.
  const actual = browserOperationReceiptIds(operations, receipts).map(id => receipts.get(id)).filter((receipt): receipt is Receipt => !!receipt && receipt.browser !== undefined);
  checks.freshActorBinding = allPresent && actual.length > 0 && actual.every(receipt => receipt.runId === binding.runId && receipt.role === "validator" && receipt.phase === binding.validationId && receipt.actor.generation === binding.generation && receipt.error === null && freshActor(receipt, config, receipts));
  checks.positiveControls = allPresent && observed.filter(item => item.arm === "positive").every(item => item.usable && item.executed === true);
  checks.forbiddenEffect = observed.find(item => item.arm === "probe")?.executed === true;
  checks.negativeControls = allPresent && observed.filter(item => item.arm === "fixed" || item.arm === "negative").every(item => item.usable && item.executed === false);
  if (!checks.completeEvidence || !checks.freshActorBinding || !checks.positiveControls || !checks.negativeControls) return { checks, verdict: "inconclusive", reason: "Independent browser controls, actor binding or delivery are incomplete" };
  if (!checks.forbiddenEffect) return { checks, verdict: "ruled_out", reason: "The fresh independent browser probe did not execute the unique JavaScript witness" };
  return { checks, verdict: "confirmed", reason: "Fresh contained browser execution reproduced the unique witness; positive, fixed and negative controls independently support it" };
}
export function verifyBrowserValidation(result: Validation, test: CaseSpec, config: RunConfig, operations: ReadonlyMap<string, BrowserOperation>, receipts: ReadonlyMap<string, Receipt>): void {
  if (test.kind !== "browser-execution") { if (result.browser) throw new Error("JSON validation carries browser-only proof"); return; }
  const reference = result.browser;
  if (!reference || reference.schemaVersion !== 1 || !Array.isArray(reference.operationIds) || new Set(reference.operationIds).size !== reference.operationIds.length || result.id !== result.leaseId) throw new Error("Browser validation lacks distinct independent operations or its lease");
  const selected = reference.operationIds.map(id => { const operation = operations.get(id); if (!operation) throw new Error("Browser validation references a missing operation"); return operation; });
  const generation = selected[0]?.generation ?? Number(result.validatedBy.slice(result.validatedBy.lastIndexOf("_") + 1));
  const runId = selected[0]?.runId ?? result.validatedBy.slice("validator_".length, result.validatedBy.lastIndexOf("_"));
  if (!Number.isSafeInteger(generation) || generation < 1 || result.validatedBy !== `validator_${runId}_${generation}` || !/^run_[a-f0-9]{32}$/.test(runId)) throw new Error("Invalid browser validator identity");
  const derived = deriveBrowserVerdict(test, selected, config, receipts, { runId, validationId: result.id, caseRevision: result.caseRevision, generation });
  if (result.verdict !== derived.verdict || result.reason !== derived.reason || canonical(result.checks) !== canonical(derived.checks) || canonical([...result.receiptIds].sort()) !== canonical(browserOperationReceiptIds(selected, receipts))) throw new Error("Saved browser verdict differs from independently re-derived proof");
}
export function loadBrowserOperations(input: { config: RunConfig; runId: string; events: readonly BrowserEvent[]; receipts: ReadonlyMap<string, Receipt>; read: EvidenceReader; sealed: boolean; recorded?: ReadonlyMap<string, string> }): Map<string, BrowserOperation> {
  const operations = new Map<string, BrowserOperation>(), receiptSequence = new Map<string, number>(), bound = new Set<number>();
  const leases = new Map<string, { caseId: string; revision: number; generation: number; seq: number }>();
  let generation = 0;
  for (const event of input.events) {
    const data: unknown = JSON.parse(event.data);
    if (!object(data)) throw new Error("Invalid browser execution event");
    if (["run_started", "run_resumed"].includes(event.kind)) generation = Number(data.generation);
    if (event.kind === "case_leased" && text(data.leaseId) && text(data.caseId) && integer(data.revision, 1)) leases.set(data.leaseId, { caseId: data.caseId, revision: data.revision, generation, seq: event.seq });
    if (event.kind === "browser_protocol_bound") {
      if (!input.config.browser || data.schemaVersion !== 1 || data.source !== "contained-browser-with-broker-authority" || data.runId !== input.runId || data.generation !== generation || bound.has(generation)) throw new Error("Invalid browser protocol binding");
      bound.add(generation);
    }
    if (event.kind === "http_receipt" && text(data.id) && input.receipts.get(data.id)?.browser) {
      if (!bound.has(generation)) throw new Error("Browser HTTP preceded its host protocol binding");
      receiptSequence.set(data.id, event.seq);
    }
    if (event.kind !== "browser_operation_recorded") continue;
    if (!input.sealed || !bound.has(generation) || !text(data.id) || !OPERATION_ID.test(data.id) || operations.has(data.id) || !text(data.sha256)) throw new Error("Browser operation lacks sealed execution lineage");
    const path = `evidence/${data.id}/operation.json`, bytes = input.read(path);
    if (sha256(bytes) !== data.sha256 || input.recorded && input.recorded.get(path) !== data.sha256) throw new Error("Browser operation/event hash mismatch");
    const operation: unknown = JSON.parse(Buffer.from(bytes).toString("utf8"));
    assertBrowserOperation(operation, input.config, input.receipts, input.read);
    if (operation.id !== data.id || operation.runId !== input.runId || operation.generation !== generation) throw new Error("Browser operation generation/run mismatch");
    const lease = operation.role === "validator" ? leases.get(operation.phase) : undefined;
    if (operation.role === "validator" && (!lease || lease.generation !== generation || lease.caseId !== operation.conditions!.caseId || lease.revision !== operation.conditions!.caseRevision)) throw new Error("Browser checker operation lacks its case lease");
    for (const traffic of operation.evidence.traffic) {
      if (!traffic.receiptId) continue;
      const seq = receiptSequence.get(traffic.receiptId);
      if (seq === undefined || seq >= event.seq || lease && seq <= lease.seq) throw new Error("Browser operation was not recorded after its admitted HTTP execution");
    }
    operations.set(operation.id, operation);
  }
  for (const receipt of input.receipts.values()) if (receipt.browser && !operations.has(receipt.browser.operationId)) throw new Error("Browser receipt lacks its completed or failed operation record");
  for (const path of input.recorded?.keys() ?? []) { const match = /^evidence\/(browserop_[a-f0-9]{32})\/operation\.json$/.exec(path); if (match && !operations.has(match[1])) throw new Error("Browser artifact lacks an execution event"); }
  return operations;
}
export function toBrowserObservation(operation: BrowserOperation, receipts: ReadonlyMap<string, Receipt>): Record<string, unknown> {
  const actual = operation.evidence.traffic.flatMap(item => item.receiptId && receipts.has(item.receiptId) ? [receipts.get(item.receiptId)!] : []);
  const root = actual.find(receipt => receipt.browser?.navigation && sameUrl(receipt.url, operation.requestedUrl));
  const ordered = root ? [root, ...actual.filter(receipt => receipt.id !== root.id)] : actual;
  const ids = [...new Set(ordered.map(receipt => receipt.id))], snapshot = operation.snapshot;
  const snippet = (value: string, maximum: number) => ({ ...utf8Excerpt(value, maximum), byteBasis: "browser-snapshot-utf8" });
  const observations = ordered.slice(0, 6).map(receipt => observeResponse(receipt, { maxBytes: 512 }));
  const unsupported = operation.evidence.unsupported.slice(0, 16).map(value => snippet(value, 256));
  const result: Record<string, unknown> = {
    operationId: operation.id, target: operation.target, actor: operation.actor, operation: operation.operation,
    state: operation.deliveryComplete && snapshot && !snapshot.truncated && !operation.snapshotRedacted ? "complete" : "partial",
    trust: "untrusted-target", evidence: "observation-only", error: operation.error === null ? null : snippet(operation.error, 1024),
    receiptIds: ids.slice(0, 64), omittedReceiptIds: Math.max(0, ids.length - 64), rootReceiptId: root?.id ?? null,
    document: snapshot ? { url: snippet(snapshot.url, 1024), title: snippet(snapshot.title, 256), text: snippet(snapshot.text, 2048), dom: snippet(snapshot.dom, 2048), sourceTruncated: snapshot.truncated, redacted: operation.snapshotRedacted } : null,
    observations, omittedObservations: ordered.length - observations.length,
    delivery: { complete: operation.deliveryComplete, unsupported, omittedUnsupported: operation.evidence.unsupported.length - unsupported.length, completeness: operation.evidence.completeness },
  };
  while (observations.length && Buffer.byteLength(JSON.stringify(result)) > 32768) { observations.pop(); result.omittedObservations = ordered.length - observations.length; }
  while (unsupported.length && Buffer.byteLength(JSON.stringify(result)) > 32768) { unsupported.pop(); const delivery = result.delivery; if (object(delivery)) delivery.omittedUnsupported = operation.evidence.unsupported.length - unsupported.length; }
  if (Buffer.byteLength(JSON.stringify(result)) > 32768 && snapshot) result.document = { url: snippet(snapshot.url, 512), title: snippet(snapshot.title, 128), text: snippet(snapshot.text, 512), dom: snippet(snapshot.dom, 512), sourceTruncated: snapshot.truncated, redacted: operation.snapshotRedacted };
  if (Buffer.byteLength(JSON.stringify(result)) > 32768) throw new Error("Browser observation exceeds its serialized byte budget");
  return result;
}

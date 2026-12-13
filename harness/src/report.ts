import { Database } from "bun:sqlite";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { inside, readProject, RUNS, sha256 } from "./paths";
import type { CaseSpec, Receipt, Validation } from "./types";
import { modelUsage } from "./model-ledger";
import { canonical } from "./skill-review";
import { finishedRunRecordsDigest } from "./store";
import { verifyTargetState } from "./target-state";
import { verifyLabReset } from "./lab-reset";
import { verifySessionEvidence } from "./session-evidence";
import { verifyH1ReferenceToolEvidence } from "./h1-reference-evidence";
import { verifyH1ReviewedToolEvidence } from "./h1-reviewed-evidence";
import { verifyH1PrivateMethodToolEvidence } from "./h1-private-method-evidence";
import { loadBrowserOperations, toBrowserObservation, verifyBrowserValidation } from "./browser-research-evidence";
import { isNativeCodexModel } from "./types";
import { verifyConversationBinding, verifyNativeUsage } from "./research-usage";
import { verifyEngagementState } from "./engagement";

interface EvidenceManifest {
  schemaVersion: 1 | 2;
  runId: string;
  generation: number;
  configDigest: string;
  files: { path: string; bytes: number; sha256: string }[];
  eventSeal?: { count: number; lastSeq: number; hash: string; status: string };
  timing?: { startedAt: string | null; finishedAt: string | null };
  recordsDigest?: string;
}
interface StoredEvent { seq: number; at: string; kind: string; data: string; previous_hash: string; hash: string }
interface ReferenceChecks { version: 1 | 2 | 3 | null; verifiedReads: number; rawVerifiedReads: number; reviewedVerifiedReads: number; methodVerifiedReads: number }

function timing(meta: Record<string, string>): { startedAt: string | null; finishedAt: string | null; durationMs: number | null; timingCertainty: string } {
  const startedAt = meta.started_at ?? null;
  const finishedAt = meta.finished_at ?? null;
  const start = startedAt === null ? NaN : Date.parse(startedAt);
  const finish = finishedAt === null ? NaN : Date.parse(finishedAt);
  const durationMs = finish - start;
  const valid = Number.isFinite(start) && Number.isFinite(finish) && Number.isSafeInteger(durationMs) && durationMs >= 0;
  return { startedAt, finishedAt, durationMs: valid ? durationMs : null,
    timingCertainty: valid ? "recorded-wall-clock" : "invalid-or-missing" };
}
function timeBudgetView(config: import("./types").RunConfig, meta: Record<string, string>, events: StoredEvent[]): Record<string, unknown> | undefined {
  if (!config.timeBudget) return undefined;
  const read = (value: string | undefined): any => { if (!value || value.length > 32768) return null; try { return JSON.parse(value); } catch { return null; } };
  const state = read(meta.time_budget), stop = read(meta.time_budget_stop);
  const times = state ? [state.startedWallMs, state.deadlineWallMs, state.remainingMs, state.lastWallMs] : [];
  const shapeValid = Boolean(state && state.schemaVersion === 1 && state.runId === meta.run_id && state.generation === Number(meta.generation)
    && state.maxSeconds === config.timeBudget.maxSeconds && state.cleanupSeconds === config.timeBudget.cleanupSeconds
    && times.every(value => typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= Number.MAX_SAFE_INTEGER)
    && state.deadlineWallMs === state.startedWallMs + state.maxSeconds * 1000 && state.remainingMs <= state.maxSeconds * 1000 && state.lastWallMs >= state.startedWallMs);
  const bound = shapeValid && events.some(event => { if (event.kind !== "time_budget_bound") return false; const data = read(event.data); return data?.runId === state.runId && data.generation === state.generation && data.deadlineWallMs === state.deadlineWallMs; });
  let generation = 0; const boundGenerations = new Set<number>();
  for (const event of events) {
    const data = read(event.data);
    if (["run_started", "run_resumed"].includes(event.kind)) generation = Number(data?.generation);
    if (event.kind === "time_budget_bound" && data?.runId === meta.run_id && data.generation === generation
      && data.maxSeconds === config.timeBudget.maxSeconds && data.cleanupSeconds === config.timeBudget.cleanupSeconds
      && data.deadlineWallMs === data.startedWallMs + data.maxSeconds * 1000) boundGenerations.add(generation);
    if (["target_dispatch_admitted", "model_attempt_reserved"].includes(event.kind) && !boundGenerations.has(generation)) throw new Error("A time-budgeted dispatch lacks its durable time budget binding");
  }
  return { policy: config.timeBudget, bound, recordedState: state, controllerStop: stop,
    clockSource: meta.time_budget_clock_source ?? "not-established", assurance: "sealed-host-clock-observations-not-independent-time-attestation-or-hard-real-time-preemption" };
}

function verifyToolLinks(dir: string, runId: string, events: StoredEvent[], recorded: Map<string, string>, sealed: boolean, config: import("./types").RunConfig, references: ReferenceChecks): number {
  const permitted = new Set(["target_request", "propose_finding"]);
  if (config.profile !== "baseline" && !config.hackerone?.exclusive) permitted.add("search_knowledge");
  if (config.profile !== "baseline" && config.hackerone) { permitted.add("search_hackerone_reports"); permitted.add("read_hackerone_report"); }
  if (config.browser) permitted.add("browser_target");
  const tools = new Map<string, { entry: Record<string, unknown>; generation: number }>();
  let generation = 0;
  for (const event of events) {
    const data = JSON.parse(event.data) as Record<string, unknown>;
    if (["run_started", "run_resumed"].includes(event.kind)) generation = Number(data.generation);
    if (event.kind !== "tool_execution_receipted") continue;
    if (typeof data.id !== "string" || !/^tool_[0-9a-f]{32}$/.test(data.id) || tools.has(data.id)) throw new Error("Invalid or duplicate tool execution event");
    tools.set(data.id, { entry: data, generation });
  }
  // Legacy v1 only promised file hashes and an internally linked event prefix.
  // Keep it reportable, but never promote its tools to the new sealed assurance.
  if (!sealed) {
    if (references.version !== null) throw new Error("Portable H1 source evidence requires sealed v2 tool lineage");
    return tools.size;
  }
  for (const [id, { entry, generation: expectedGeneration }] of tools) {
    const path = join("evidence", id, "receipt.json");
    const checksumPath = join("evidence", id, "receipt.sha256");
    if (!recorded.has(path) || !recorded.has(checksumPath) || entry.receiptSha256 !== recorded.get(path) ||
      readProject(join(dir, checksumPath)).trim() !== recorded.get(path)) throw new Error(`Tool receipt/event hash mismatch: ${id}`);
    const receipt = JSON.parse(readProject(join(dir, path))) as Record<string, unknown>;
    if (receipt.schemaVersion !== 1 || receipt.id !== id || receipt.runId !== runId || receipt.generation !== expectedGeneration ||
      !Number.isSafeInteger(expectedGeneration) || expectedGeneration < 1 || receipt.role !== "researcher" || receipt.representation !== "host-observed-tool-execution" ||
      !permitted.has(String(receipt.tool)) ||
      typeof receipt.toolCallId !== "string" || !receipt.toolCallId || typeof receipt.success !== "boolean" ||
      receipt.error !== null && typeof receipt.error !== "string" ||
      ["tool", "role", "toolCallId", "success", "error"].some(field => receipt[field] !== entry[field])) throw new Error(`Tool receipt metadata/lineage mismatch: ${id}`);
    const result = receipt.result as Record<string, unknown> | undefined;
    if (receipt.tool === "read_hackerone_report" && receipt.success === true && result?.status === "available") {
      if (references.version !== null && (!config.hackerone || config.hackerone.bodyAccess !== "private-reference" || typeof result.reportId !== "string" || !/^[1-9][0-9]{0,63}$/.test(result.reportId)
        || config.hackerone.reportIds !== "all-local" && !config.hackerone.reportIds.includes(result.reportId))) throw new Error("Available HackerOne evidence exceeds the configured reference access scope");
      if (result.kind === "h1-private-method") {
        if (references.version !== 3 || !config.hackerone?.reviewedBundle) throw new Error("Private H1 method evidence requires its bound protocol3 configuration");
        if (verifyH1PrivateMethodToolEvidence({ dir, receipt, recorded, expectedBundleSha256: config.hackerone.reviewedBundle.sha256, profile: config.profile,
          bodyAccess: config.hackerone.bodyAccess, methodIds: config.hackerone.methodIds ?? [], reportIds: config.hackerone.reportIds })) { references.methodVerifiedReads++; references.verifiedReads++; }
      } else if (result.kind === "h1-reviewed-card") {
        if (![2, 3].includes(references.version ?? 0) || !config.hackerone?.reviewedBundle) throw new Error("Reviewed H1 evidence requires its bound protocol2 configuration");
        if (verifyH1ReviewedToolEvidence({ dir, receipt, recorded, expectedBundleSha256: config.hackerone.reviewedBundle.sha256 })) { references.reviewedVerifiedReads++; references.verifiedReads++; }
      } else if (references.version !== null) {
        if (result.kind !== "h1-excerpt") throw new Error("Unknown available HackerOne reference kind");
        if (verifyH1ReferenceToolEvidence({ dir, receipt, recorded })) { references.rawVerifiedReads++; references.verifiedReads++; }
      }
    }
  }
  for (const path of recorded.keys()) {
    const match = /^evidence\/([^/]+)\/receipt\.json$/.exec(path);
    if (match?.[1].startsWith("tool_") && !tools.has(match[1])) throw new Error(`Tool artifact lacks an execution event: ${match[1]}`);
  }
  return tools.size;
}

export function runDirectory(runId: string): string {
  if (!/^run_[a-f0-9]{32}$/.test(runId)) throw new Error("Invalid run id");
  return inside(join(RUNS, runId));
}
export function verifyRun(runId: string): Record<string, unknown> {
  const dir = runDirectory(runId);
  const manifestText = readProject(join(dir, "evidence-manifest.json"));
  const manifest = JSON.parse(manifestText) as EvidenceManifest;
  if (![1, 2].includes(manifest.schemaVersion) || manifest.runId !== runId || !Array.isArray(manifest.files)) throw new Error("Invalid evidence manifest");
  const recorded = new Map<string, string>();
  for (const file of manifest.files) {
    if (typeof file.path !== "string" || isAbsolute(file.path) || !file.path.startsWith(`evidence${sep}`) || recorded.has(file.path)) throw new Error("Invalid/duplicate manifest member");
    const path = inside(resolve(dir, file.path));
    if (relative(dir, path) !== file.path) throw new Error("Manifest member escapes its run");
    const bytes = readFileSync(path);
    if (bytes.length !== file.bytes || sha256(bytes) !== file.sha256) throw new Error(`Evidence integrity mismatch: ${file.path}`);
    recorded.set(file.path, file.sha256);
  }
  const visit = (path: string): void => {
    for (const entry of readdirSync(path, { withFileTypes: true })) {
      const child = inside(join(path, entry.name));
      if (entry.isSymbolicLink()) throw new Error("Symlinked evidence is not valid");
      if (entry.isDirectory()) visit(child);
      else if (!entry.isFile() || !recorded.has(relative(dir, child))) throw new Error("Evidence member is absent from the manifest");
    }
  };
  if (existsSync(inside(join(dir, "evidence")))) visit(join(dir, "evidence"));
  const db = new Database(inside(join(dir, "run.sqlite")), { readonly: true });
  let readSnapshot = false;
  try {
    db.exec("PRAGMA query_only=ON");
    db.exec("BEGIN");
    readSnapshot = true;
    const meta = Object.fromEntries((db.query("SELECT key,value FROM meta").all() as { key: string; value: string }[]).map(row => [row.key, row.value]));
    if (meta.status === "running" || Number(meta.generation) !== manifest.generation || meta.config_digest !== manifest.configDigest) throw new Error("Run is unsealed or generation/configuration does not match");
    const config = JSON.parse(readProject(join(dir, "config.private.json")));
    if (sha256(JSON.stringify(config)) !== manifest.configDigest) throw new Error("Run configuration integrity mismatch");
    let previousHash = "";
    const events = db.query("SELECT seq,at,kind,data,previous_hash,hash FROM events ORDER BY seq").all() as StoredEvent[];
    for (const [index, event] of events.entries()) {
      if (event.seq !== index + 1) throw new Error(`Event sequence is not contiguous at ${event.seq}`);
      const expected = sha256(JSON.stringify({ at: event.at, kind: event.kind, payload: event.data, previousHash }));
      if (event.previous_hash !== previousHash || event.hash !== expected) throw new Error(`Event chain integrity mismatch at ${event.seq}`);
      previousHash = event.hash;
    }
    const eventSealVerified = manifest.schemaVersion === 2;
    if (eventSealVerified) {
      const seal = manifest.eventSeal;
      const last = events.at(-1);
      if (!seal || !last || seal.count !== events.length || seal.lastSeq !== last.seq || seal.hash !== last.hash ||
        seal.status !== meta.status || !["completed", "partial", "failed"].includes(meta.status) ||
        last.kind !== "run_finished" || JSON.parse(last.data).status !== meta.status) throw new Error("Event seal or terminal event/status mismatch");
      if (!manifest.timing || manifest.timing.startedAt !== (meta.started_at ?? null) || manifest.timing.finishedAt !== (meta.finished_at ?? null)) throw new Error("Sealed run timing metadata mismatch");
      if (typeof manifest.recordsDigest !== "string" || !/^[0-9a-f]{64}$/.test(manifest.recordsDigest) ||
        finishedRunRecordsDigest(db) !== manifest.recordsDigest) throw new Error("Finished-run record seal mismatch");
    }
    const referenceVersion = meta.h1_reference_evidence_version;
    const referenceBindings = events.filter(event => event.kind === "h1_reference_evidence_bound");
    let referenceGeneration = 0; const referenceBindingGenerations = new Map<number, number>();
    for (const event of events) {
      if (["run_started", "run_resumed"].includes(event.kind)) referenceGeneration = Number(JSON.parse(event.data).generation);
      if (event.kind === "h1_reference_evidence_bound") referenceBindingGenerations.set(event.seq, referenceGeneration);
    }
    const firstReferenceTool = events.find(event => event.kind === "tool_execution_receipted" && ["search_hackerone_reports", "read_hackerone_report"].includes(JSON.parse(event.data).tool));
    if ((referenceVersion !== undefined && referenceVersion !== "1" && referenceVersion !== "2" && referenceVersion !== "3") || (referenceVersion === undefined && referenceBindings.length > 0)
      || (referenceVersion === "1" && (!referenceBindings.length || referenceBindings.some(event => JSON.parse(event.data).schemaVersion !== 1)))
      || (["2", "3"].includes(referenceVersion ?? "") && (!config.hackerone?.reviewedBundle || !referenceBindings.length || referenceBindings.some(event => { const binding = JSON.parse(event.data); return referenceBindingGenerations.get(event.seq) !== 1 || binding.schemaVersion !== Number(referenceVersion) || binding.source !== (referenceVersion === "3" ? "portable-original-card-and-private-method-bytes" : "portable-original-and-operator-approved-derived-bytes") || binding.findingProof !== false; })
        || firstReferenceTool !== undefined && referenceBindings[0].seq > firstReferenceTool.seq))
      || (referenceVersion === "3" && (!Array.isArray(config.hackerone?.methodIds) || !config.hackerone.methodIds.length || config.hackerone.methodIds.length > 32 || config.hackerone.methodIds.some((id: unknown) => typeof id !== "string" || !/^mth_[a-f0-9]{16}$/.test(id)) || new Set(config.hackerone.methodIds).size !== config.hackerone.methodIds.length))
      || (referenceVersion !== undefined && referenceVersion !== "3" && Boolean(config.hackerone?.methodIds?.length))
      || (!["2", "3"].includes(referenceVersion ?? "") && [...recorded.keys()].some(path => path.startsWith("evidence/h1-reviewed/")))
      || (referenceVersion !== "3" && [...recorded.keys()].some(path => path.startsWith("evidence/h1-methods/")))) throw new Error("H1 reference evidence protocol metadata and binding events differ");
    const references: ReferenceChecks = { version: referenceVersion === "1" ? 1 : referenceVersion === "2" ? 2 : referenceVersion === "3" ? 3 : null, verifiedReads: 0, rawVerifiedReads: 0, reviewedVerifiedReads: 0, methodVerifiedReads: 0 };
    const toolReceipts = verifyToolLinks(dir, runId, events, recorded, eventSealVerified, config, references);
    const receipts = new Map((db.query("SELECT id,payload FROM receipts").all() as { id: string; payload: string }[]).map(row => [row.id, JSON.parse(row.payload) as Receipt]));
    if (eventSealVerified) {
      const linked = new Set<string>();
      for (const event of events) {
        if (event.kind !== "http_receipt") continue;
        const data = JSON.parse(event.data) as Record<string, unknown> | null;
        if (!data || typeof data.id !== "string" || linked.has(data.id)) throw new Error("Invalid or duplicate HTTP receipt event");
        const receipt = receipts.get(data.id);
        if (!receipt) throw new Error(`HTTP receipt event lacks a record: ${data.id}`);
        if (receipt.id !== data.id || receipt.runId !== runId ||
          ["role", "phase", "status", "error", "bodySha256"].some(field => data[field] !== receipt[field as keyof Receipt]) ||
          canonical(data.actor) !== canonical(receipt.actor)) throw new Error(`HTTP receipt/event mismatch: ${data.id}`);
        linked.add(data.id);
      }
      if (linked.size !== receipts.size) throw new Error("HTTP receipt lacks an event");
    }
    for (const [id, receipt] of receipts) {
      const path = join("evidence", id, "receipt.json");
      if (!recorded.has(path) || readProject(join(dir, path)).trim() !== JSON.stringify(receipt, null, 2)) throw new Error(`Receipt metadata mismatch: ${id}`);
      if (receipt.bodyPath && (!recorded.has(receipt.bodyPath) || recorded.get(receipt.bodyPath) !== receipt.bodySha256)) throw new Error(`Receipt body mismatch: ${id}`);
      if (receipt.bodyPath && receipt.body && Buffer.from(readFileSync(inside(join(dir, receipt.bodyPath)))).toString("utf8") !== receipt.body) throw new Error(`Receipt body representation mismatch: ${id}`);
      if (receipt.redaction?.kind === "session-lifecycle" && receipt.status !== null) {
        const headersPath = join("evidence", id, "response.headers.json");
        if (!recorded.has(headersPath)) throw new Error("Redacted lifecycle response lacks header evidence");
        const headers = JSON.parse(readProject(join(dir, headersPath)));
        if (headers.status !== receipt.status || !Array.isArray(headers.rawHeaders) || headers.rawHeaders.length !== 0) throw new Error("Lifecycle headers were not fully suppressed");
      }
    }
    const browserOperations = loadBrowserOperations({ config, runId, events, receipts, read: path => { if (!recorded.has(path)) throw new Error("Browser evidence is absent from the manifest"); return readFileSync(inside(join(dir, path))); }, sealed: eventSealVerified, recorded });
    for (const event of events) {
      if (event.kind !== "tool_execution_receipted") continue;
      const data = JSON.parse(event.data);
      if (data.tool !== "browser_target") continue;
      const tool = JSON.parse(readProject(join(dir, "evidence", data.id, "receipt.json")));
      if (tool.result === null) continue;
      const operation = browserOperations.get(tool.result.operationId);
      if (!operation || operation.role !== "researcher" || operation.generation !== tool.generation || operation.runId !== runId) throw new Error("Browser tool result references unrelated checker/target execution");
      const observation = JSON.stringify(toBrowserObservation(operation, receipts));
      if (tool.result.observationSha256 !== sha256(observation) || tool.result.observationBytes !== Buffer.byteLength(observation) || tool.result.state !== JSON.parse(observation).state) throw new Error("Browser tool observation differs from its executed evidence");
    }
    const labReset = verifyLabReset(config, runId, Number(meta.generation), meta, receipts, events, eventSealVerified);
    const sessions = verifySessionEvidence(config, runId, Number(meta.generation), meta, receipts, events, eventSealVerified);
    const prerequisites = [...sessions.verifiedPhaseIds, ...(labReset.before?.verified ? [labReset.before.phaseId] : [])];
    const cases = db.query("SELECT id,state,revision,validation_id FROM cases ORDER BY id").all() as { id: string; state: string; revision: number; validation_id: string | null }[];
    const validations = new Map((db.query("SELECT id,payload FROM validations").all() as { id: string; payload: string }[]).map(row => [row.id, JSON.parse(row.payload) as Validation]));
    if (eventSealVerified) {
      const validationEvents = new Map<string, Validation>();
      for (const event of events.filter(event => event.kind === "validation_recorded")) {
        const result = JSON.parse(event.data) as Validation;
        if (validationEvents.has(result.id)) throw new Error("Duplicate validation event");
        validationEvents.set(result.id, result);
      }
      if (validationEvents.size !== validations.size || [...validations].some(([id, result]) => result.id !== id ||
        canonical(validationEvents.get(id)) !== canonical(result))) throw new Error("Validation record differs from its sealed event");
    }
    for (const result of validations.values()) {
      const recipe = config.cases.find((test: CaseSpec) => test.id === result.caseId);
      if (!recipe) throw new Error("Validation references an undeclared checker recipe");
      verifyBrowserValidation(result, recipe, config, browserOperations, receipts);
    }
    const accepted: Validation[] = [];
    for (const test of cases) {
      if (test.state !== "confirmed") continue;
      const result = validations.get(test.validation_id ?? "");
      if (!result || result.verdict !== "confirmed" || result.caseId !== test.id || result.caseRevision !== test.revision || result.validatedBy === result.discoveredBy || !result.validatedBy.startsWith(`validator_${runId}_`)) throw new Error("Invalid accepted-case lineage");
      if (["positiveControls", "preconditions", "freshActorBinding", "forbiddenEffect", "negativeControls", "completeEvidence"].some(key => result.checks[key] !== true)) throw new Error("Accepted case lacks semantic checks");
      for (const id of result.receiptIds) {
        const receipt = receipts.get(id);
        if (!receipt || receipt.runId !== runId || receipt.role !== "validator" || receipt.phase !== result.id || receipt.error || !receipt.bodyPath) throw new Error("Accepted case lacks complete validator evidence");
      }
      accepted.push(result);
    }
    const conversation = verifyConversationBinding(config, meta, events);
    const nativeUsage = meta.mode === "research" && isNativeCodexModel(config.model) ? verifyNativeUsage(dir, runId, config, meta, db, events, recorded) : undefined;
    const engagement = verifyEngagementState(config, db, events, dir, recorded, runId, Number(meta.generation), meta.mode);
    return {
      schemaVersion: 1, runId, mode: meta.mode, status: meta.status, profile: meta.profile ?? config.profile,
      evidenceManifestDigest: sha256(manifestText),
      experimentContext: meta.experiment_context ? JSON.parse(meta.experiment_context) : null,
      targetState: verifyTargetState(config, runId, Number(meta.generation), meta, receipts, events, eventSealVerified, { phaseIds: prerequisites }),
      labReset, sessions,
      ...(config.browser ? { browserExecution: { protocolVersion: 1, operations: browserOperations.size, completeOperations: [...browserOperations.values()].filter(operation => operation.deliveryComplete).length, incompleteOperations: [...browserOperations.values()].filter(operation => !operation.deliveryComplete).length, validationSemanticsRechecked: true, assurance: "sealed-host-contained-browser-observations-not-signatures-or-remote-attestation", completeness: "quiescent-operation-boundary-not-all-future-page-activity" } } : {}),
      integrity: "verified-local-hashes-and-event-chain-not-signature", eventSealVerified, recordsSealVerified: eventSealVerified,
      evidenceAssurance: eventSealVerified ? "sealed-records-event-chain-and-tool-receipt-links" : "legacy-v1-unanchored-event-chain-and-unverified-records-tool-links",
      ...timing(meta), evidenceFiles: recorded.size, receipts: receipts.size, toolReceipts, events: events.length,
      accepted, cases, coverage: { declaredCases: cases.length, resolvedCases: cases.filter(c => ["confirmed", "ruled_out"].includes(c.state)).length, observedHttpRequests: events.filter(e => e.kind === "target_dispatch_admitted").length, notClaimed: "exhaustive endpoint/role/tenant/workflow coverage" },
      transportAssurance: [...receipts.values()].some(receipt => receipt.transport === "injected-host-test") ? "includes-injected-host-test-recordings" : "node-http-receipt-representations-not-packet-capture",
      hostExecutionOverrides: meta.execution_overrides ?? null,
      modelTransportSource: meta.model_transport_source ?? null,
      targetTransportSource: meta.target_transport_source ?? null,
      conversation,
      modelAttempts: nativeUsage ? nativeUsage.attempts : db.query("SELECT id,state,reserved_tokens,reserved_cost,input_tokens,output_tokens,cost FROM model_attempts ORDER BY rowid").all(),
      modelUsage: nativeUsage ? nativeUsage.usage : modelUsage(db),
      ...(nativeUsage ? { modelUsageAuthority: nativeUsage.evidence } : {}),
      ...(config.hackerone && config.profile !== "baseline" ? { h1ReferenceEvidence: { protocolVersion: references.version,
        availableReadsVerified: references.version !== null ? references.verifiedReads : null,
        ...([2, 3].includes(references.version ?? 0) ? { rawAvailableReadsVerified: references.rawVerifiedReads, reviewedAvailableReadsVerified: references.reviewedVerifiedReads } : {}),
        ...(references.version === 3 ? { methodAvailableReadsVerified: references.methodVerifiedReads } : {}),
        ...(engagement && engagement.summary.verifiedRoutedHackeroneReads !== null ? { engagementRoutedAvailableReadsVerified: engagement.summary.verifiedRoutedHackeroneReads } : {}),
        assurance: references.version === 3 ? "verified-source-card-and-private-method-byte-links" : references.version === 2 ? "verified-source-and-operator-approved-card-byte-links" : references.version === 1 ? "verified-portable-source-excerpt-byte-links" : "legacy-context-hash-links-only",
        sourceSemanticsVerified: false, currentUpstreamStateVerified: false, findingProof: false } } : {}),
      ...(config.timeBudget ? { timeBudget: timeBudgetView(config, { ...meta, run_id: runId }, events), failureKind: meta.failure_kind ?? null, cleanupFailureKind: meta.cleanup_failure_kind ?? null } : {}),
      ...(engagement ? { engagement } : {}),
      failure: meta.failure ?? null, targetSourceAvailable: false,
      cleanupFailure: meta.cleanup_failure ?? null,
    };
  } finally {
    try { if (readSnapshot) db.exec("ROLLBACK"); } finally { db.close(); }
  }
}

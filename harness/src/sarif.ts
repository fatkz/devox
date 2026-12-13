import { constants, closeSync, existsSync, fstatSync, openSync, readdirSync, readSync } from "node:fs";
import { isAbsolute, join, relative, sep } from "node:path";
import { canonical } from "./skill-review";
import { directory, inside, ROOT, sha256, writeExclusive } from "./paths";
import { runDirectory, verifyRun } from "./report";
import { endpointMatches } from "./taxonomy";
import type { CaseSpec, Receipt, RunConfig, Validation } from "./types";

// Independent implementation of the OASIS SARIF2.1.0 fields used here. No
// upstream harness implementation or external schema dependency is imported.
export const SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cos02/schemas/sarif-schema-2.1.0.json";
const EXPORT_FORMAT_VERSION = 1;
const LIMITATIONS = [
  "Only independently accepted cases in this verified run are exported. Zero results do not establish that vulnerabilities are absent; recorded scope is not exhaustive.",
  "All results use warning as an unscored display level. No CVSS, CWE, severity assessment, source-code line or remediation is inferred.",
  "Endpoint query values, fragments and URL userinfo are omitted. Origin and pathname can still reveal private endpoint names; review those before external sharing.",
  "Raw bodies, headers, credentials, source report text and free-text case/proposal/validation descriptions are omitted. Receipt IDs and digests refer to the original private evidence package.",
  "This export is derived from local manifest/event/record seals, not a digital signature, packet capture, live model attestation or a fresh target test.",
];
const TIME_CODES = new Set(["exhausted", "clock-regressed", "clock-invalid", "cleanup-denied", "closed", "invalid-state", "invalid-config"]);
function timeLimitSummary(config: RunConfig, report: Record<string, any>): Record<string, unknown> | undefined {
  if (!config.timeBudget) return undefined;
  const policy = config.timeBudget;
  if (policy.schemaVersion !== 1 || !Number.isSafeInteger(policy.maxSeconds) || policy.maxSeconds < 1 || policy.maxSeconds > 86400 || !Number.isSafeInteger(policy.cleanupSeconds) || policy.cleanupSeconds < 0 || policy.cleanupSeconds > 60) throw new Error("SARIF time policy is not a bounded versioned contract");
  const budget = report.timeBudget;
  const code = (value: unknown): string | null => typeof value === "string" && TIME_CODES.has(value) ? value : null;
  const kind = (value: unknown): string | null => typeof value === "string" && value.startsWith("time_budget:") ? code(value.slice("time_budget:".length)) : null;
  const clock = budget?.clockSource;
  return { policy: { schemaVersion: 1, maxSeconds: policy.maxSeconds, cleanupSeconds: policy.cleanupSeconds }, bindingEstablished: budget?.bound === true,
    clockSource: ["host-wall-and-monotonic-clocks", "injected-host-test-clock"].includes(clock) ? clock : "not-established",
    stopCode: code(budget?.controllerStop?.code ?? budget?.recordedState?.stop?.code),
    stopPhase: ["work", "cleanup"].includes(budget?.controllerStop?.phase) ? budget.controllerStop.phase : null,
    failureCode: kind(report.failureKind), cleanupFailureCode: kind(report.cleanupFailureKind),
    assurance: "sealed-host-clock-observations-not-independent-time-attestation-or-hard-real-time-preemption" };
}
export interface VerifiedSARIFInput { runId: string; outputDirectory?: string }
export interface VerifiedSARIFResult {
  schemaVersion: 1; kind: "verified-run-sarif-export"; runId: string; runStatus: "completed" | "partial" | "failed";
  results: number; sourceManifestDigest: string; exportDigest: string; sarifPath: string; provenancePath: string;
  sarifSha256: string; provenanceSha256: string; reused: boolean; limitations: string[];
}
interface ReceiptProof { receiptId: string; receiptSha256: string; bodySha256: string }
function readBounded(path: string, maximum = 16 * 1024 * 1024): string {
  const fd = openSync(inside(path), constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = fstatSync(fd); if (!stat.isFile() || stat.size > maximum) throw new Error("SARIF source is not a bounded regular project file");
    const bytes = Buffer.alloc(stat.size + 1); let size = 0;
    while (size < bytes.length) { const count = readSync(fd, bytes, size, bytes.length - size, null); if (!count) break; size += count; }
    if (size !== stat.size) throw new Error("SARIF source changed during read");
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes.subarray(0, size));
  } finally { closeSync(fd); }
}
function json(text: string): any { try { return JSON.parse(text); } catch { throw new Error("SARIF source JSON is invalid; source text is withheld"); } }
function digest(value: unknown): string { return sha256(canonical(value)); }
function integer(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw new Error("Invalid verified SARIF coverage count"); return value;
}
function sha(value: unknown): string {
  if (typeof value !== "string" || !/^[a-f0-9]{64}$/.test(value)) throw new Error("Invalid verified SARIF source digest"); return value;
}
function safeEndpoint(receipt: Receipt, config: RunConfig): string {
  const target = config.targets.find(target => target.id === receipt.request.target);
  const url = new URL(receipt.url);
  if (!target || !["http:", "https:"].includes(url.protocol) || new URL(target.origin).origin !== url.origin || url.pathname.length > 8192) throw new Error("Accepted endpoint is not bound to its declared target");
  return url.origin + url.pathname;
}
function immutable(path: string, content: string): boolean {
  if (existsSync(inside(path))) { if (readBounded(path) !== content) throw new Error("Existing immutable SARIF export differs; it was not overwritten"); return true; }
  writeExclusive(path, content); return false;
}

/** Operator-only export. Never runs a target/model or changes a sealed run. */
export function exportVerifiedSARIF(input: VerifiedSARIFInput): VerifiedSARIFResult {
  const report = verifyRun(input.runId) as Record<string, any>;
  if (!report.eventSealVerified || !report.recordsSealVerified || !["completed", "partial", "failed"].includes(report.status) || !Array.isArray(report.accepted) || report.accepted.length > 4096) throw new Error("SARIF export requires a terminal run with verified v2 event and record seals");
  const runId = input.runId, runDir = runDirectory(runId), sourceManifestDigest = sha(report.evidenceManifestDigest);
  const manifestText = readBounded(join(runDir, "evidence-manifest.json"));
  if (sha256(manifestText) !== sourceManifestDigest) throw new Error("Run manifest changed after verification");
  const manifest = json(manifestText);
  if (manifest.schemaVersion !== 2 || manifest.runId !== runId || !Array.isArray(manifest.files)) throw new Error("SARIF export requires a verified v2 evidence manifest");
  const config = json(readBounded(join(runDir, "config.private.json"))) as RunConfig;
  if (sha256(JSON.stringify(config)) !== manifest.configDigest || !Array.isArray(config.cases) || !Array.isArray(config.targets)) throw new Error("SARIF configuration binding changed");
  const packageInfo = json(readBounded(join(ROOT, "harness/package.json"), 65536));
  if (typeof packageInfo.version !== "string" || !/^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?$/.test(packageInfo.version) || packageInfo.version.length > 64) throw new Error("Harness version is not a bounded semantic version");
  const members = new Map<string, string>(manifest.files.map((file: any) => [file.path, sha(file.sha256)]));
  const cases = new Map<string, CaseSpec>();
  for (const test of config.cases) { if (typeof test.id !== "string" || cases.has(test.id)) throw new Error("Invalid accepted-case configuration"); cases.set(test.id, test); }
  const accepted = [...report.accepted as Validation[]].sort((a, b) => a.caseId < b.caseId ? -1 : a.caseId > b.caseId ? 1 : 0);
  const rules: Record<string, any>[] = [], results: Record<string, any>[] = [], evidence: Record<string, any>[] = [];
  const seen = new Set<string>(); let receiptCount = 0;
  for (const validation of accepted) {
    const test = cases.get(validation.caseId);
    if (!test || seen.has(validation.caseId) || validation.verdict !== "confirmed" || typeof test.vulnClass !== "string" || !/^validation_[a-f0-9]{32}$/.test(validation.id) || !Array.isArray(validation.receiptIds)) throw new Error("Accepted case is not bound to a unique verified validation");
    seen.add(validation.caseId);
    const receipts: Receipt[] = [], proofs: ReceiptProof[] = [];
    for (const id of validation.receiptIds) {
      if (!/^http_[a-f0-9]{32}$/.test(id) || ++receiptCount > 65536) throw new Error("Invalid or excessive accepted receipt references");
      const member = join("evidence", id, "receipt.json"), text = readBounded(join(runDir, member)), receiptDigest = sha256(text), receipt = json(text) as Receipt;
      if (members.get(member) !== receiptDigest || receipt.id !== id || receipt.runId !== runId || receipt.role !== "validator" || receipt.phase !== validation.id || receipt.error || !receipt.bodyPath || members.get(receipt.bodyPath) !== receipt.bodySha256) throw new Error("Accepted receipt changed or does not belong to its sealed validation");
      receipts.push(receipt); proofs.push({ receiptId: id, receiptSha256: receiptDigest, bodySha256: sha(receipt.bodySha256) });
    }
    const probe = receipts.find(receipt => receipt.request.target === test.probe.target && receipt.request.actor === test.probe.actor && (receipt.request.method ?? "GET") === (test.probe.method ?? "GET") && endpointMatches(test.matchPath, new URL(receipt.url).pathname));
    if (!probe) throw new Error("Accepted case has no exact recorded probe endpoint");
    const endpoint = safeEndpoint(probe, config), method = probe.request.method ?? "GET";
    const caseDigest = digest({ caseId: test.id, rawClass: test.vulnClass }), ruleId = "harness.case/" + caseDigest;
    const fingerprint = digest({ caseDigest, endpoint, method, actor: test.probe.actor });
    const ruleIndex = rules.length;
    rules.push({ id: ruleId, name: "ConfirmedOperatorCase" + caseDigest, shortDescription: { text: "Independently confirmed operator-authored case; severity unscored." } });
    results.push({ ruleId, ruleIndex, kind: "fail", level: "warning",
      message: { text: "Independent checker confirmed this operator-authored case. Severity was not scored; receipt evidence digests are recorded in the provenance sidecar." },
      locations: [{ physicalLocation: { artifactLocation: { uri: endpoint } } }],
      webRequest: { method, target: endpoint }, partialFingerprints: { "acceptedCase/v1": fingerprint },
      properties: { validationId: validation.id, caseDigest, severityAssessment: "unscored", locationSemantics: "observed-http-endpoint-not-source-code-location", receiptIds: proofs.map(proof => proof.receiptId) } });
    evidence.push({ fingerprint, ruleId, validationId: validation.id, caseDigest, receipts: proofs });
  }
  const coverage = { declaredCases: integer(report.coverage?.declaredCases), resolvedCases: integer(report.coverage?.resolvedCases), observedHttpRequests: integer(report.coverage?.observedHttpRequests), exhaustive: false };
  const timeLimit = timeLimitSummary(config, report);
  const sourceContext = { manifestSha256: sourceManifestDigest, configDigest: sha(manifest.configDigest), recordsDigest: sha(manifest.recordsDigest),
    eventSeal: { count: integer(manifest.eventSeal?.count), lastSeq: integer(manifest.eventSeal?.lastSeq), hash: sha(manifest.eventSeal?.hash), status: report.status }, generation: integer(manifest.generation) };
  const assurance = { integrity: "verified-local-hashes-and-seals-not-signature", targetTransport: report.transportAssurance === "includes-injected-host-test-recordings" ? "includes-injected-host-test-recordings" : "node-http-receipt-representations-not-packet-capture",
    modelTransport: report.modelTransportSource === "host-injected-protocol-fixture" ? "host-injected-protocol-fixture" : report.modelTransportSource === "configured-openai-compatible-endpoint" ? "configured-endpoint-not-model-weights-attestation" : "not-established" };
  const sarif = { $schema: SARIF_SCHEMA, version: "2.1.0", runs: [{ tool: { driver: { name: "controlled-research-harness", version: packageInfo.version, rules } },
    invocations: [{ executionSuccessful: report.status === "completed" }], results,
    properties: { runId, runStatus: report.status, sourceManifestDigest, acceptedResults: results.length, coverage, assurance, ...(timeLimit ? { timeBudget: timeLimit } : {}), claims: { noVulnerabilities: false, severityScored: false, modelDiscoveryBenchmark: false }, limitations: LIMITATIONS } }] };
  const sarifText = canonical(sarif) + "\n", sarifSha256 = sha256(sarifText);
  const provenanceContent = { schemaVersion: 1, kind: "verified-run-sarif-provenance", runId, runStatus: report.status,
    exporter: { name: "controlled-research-harness", version: packageInfo.version, formatVersion: EXPORT_FORMAT_VERSION },
    source: sourceContext, acceptedResults: results.length, coverage, assurance, ...(timeLimit ? { timeBudget: timeLimit } : {}), evidence, limitations: LIMITATIONS };
  const exportDigest = digest({ sourceManifestDigest, sarifSha256, provenanceContentDigest: digest(provenanceContent), formatVersion: EXPORT_FORMAT_VERSION });
  const provenanceText = canonical({ ...provenanceContent, exportDigest, sarifSha256 }) + "\n", provenanceSha256 = sha256(provenanceText);
  const repeated = verifyRun(runId) as Record<string, any>;
  if (!repeated.eventSealVerified || !repeated.recordsSealVerified || repeated.evidenceManifestDigest !== sourceManifestDigest) throw new Error("Verified run changed during SARIF export");
  const exportRoot = inside(join("harness/exports", runId)), requested = inside(input.outputDirectory ?? exportRoot), child = relative(exportRoot, requested);
  if (child === ".." || child.startsWith(".." + sep) || isAbsolute(child)) throw new Error("SARIF output must remain under this run's harness/exports directory");
  const output = directory(join(requested, exportDigest));
  if (readdirSync(output).some(name => !["report.sarif", "provenance.json"].includes(name))) throw new Error("Unexpected member in immutable SARIF export directory");
  const sarifPath = join(output, "report.sarif"), provenancePath = join(output, "provenance.json");
  const reusedSarif = immutable(sarifPath, sarifText), reusedProvenance = immutable(provenancePath, provenanceText);
  return { schemaVersion: 1, kind: "verified-run-sarif-export", runId, runStatus: report.status, results: results.length, sourceManifestDigest, exportDigest,
    sarifPath: relative(ROOT, sarifPath), provenancePath: relative(ROOT, provenancePath), sarifSha256, provenanceSha256, reused: reusedSarif && reusedProvenance, limitations: [...LIMITATIONS] };
}

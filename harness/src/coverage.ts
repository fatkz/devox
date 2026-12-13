import { Database } from "bun:sqlite";
import { join } from "node:path";
import { parseConfig } from "./config";
import { inside, readProject, sha256 } from "./paths";
import { runDirectory, verifyRun } from "./report";
import { finishedRunRecordsDigest } from "./store";
import { canonical } from "./skill-review";
import { pointer, type Actor, type Receipt, type RunConfig } from "./types";

type Purpose = "research" | "validation" | "target-state" | "lab-reset" | "session" | "identity" | "unbound";
type Binding = "anonymous" | "verified-receipt-chain" | "unverified";
interface Counts { receipts: number; responses: number; completeTransportResponses: number; noResponse: number }
interface EndpointActor {
  actorId: string;
  declared: { userId: string; tenantId: string; role: string } | null;
  observedIdentity: { userId: string; tenantId: string; role: string } | null;
  counts: Record<Purpose, Counts>;
  receiptIds: string[];
}
export interface CoverageEndpoint {
  key: string;
  target: string;
  method: string;
  path: string;
  originDigest: string;
  queryDigest: string | null;
  queryParameterNames: string[];
  policy: { withinDeclaredRequestPolicy: boolean; issues: string[] };
  counts: Record<Purpose, Counts>;
  statuses: Record<string, number>;
  actors: EndpointActor[];
}
interface MatrixRow {
  endpointKey: string;
  actorId: string;
  declaredTenantId: string | null;
  declaredRole: string | null;
  researcherResponses: number;
  validatorResponses: number;
  observedFunctionalResponse: boolean;
}
export interface CoverageInventory {
  schemaVersion: 1;
  kind: "observed-http-coverage-inventory";
  runId: string;
  status: unknown;
  profile: unknown;
  evidenceManifestDigest: string;
  assurance: { eventSealVerified: boolean; recordsSealVerified: boolean; evidenceAssurance: unknown; provisionalLegacyRecords: boolean };
  summary: { httpReceipts: number; httpReceiptsByRole: { researcher: number; validator: number }; respondedReceipts: number; noResponseReceipts: number; unresolvedEndpointReceipts: number; observedEndpointVariants: number; functionalResponseEndpointVariants: number; unobservedActorEndpointPairs: number; counts: Record<Purpose, Counts> };
  declaredActors: { actorId: string; userId: string | null; tenantId: string | null; role: string | null }[];
  endpoints: CoverageEndpoint[];
  identityObservations: { receiptId: string; actorId: string; role: Receipt["role"]; generation: number; status: number | null; observedIdentityMatchesDeclaration: boolean }[];
  matrix: MatrixRow[];
  gaps: MatrixRow[];
  payload: { matrixScope: "declared-actors-by-observed-functional-response-endpoint-variants"; matrixRows: number; matrixRowsOmitted: number; gapRowsOmitted: number };
  limitations: string[];
}

const PURPOSES: Purpose[] = ["research", "validation", "target-state", "lab-reset", "session", "identity", "unbound"];
const MAX_MATRIX_ROWS = 10000;
const emptyCounts = (): Counts => ({ receipts: 0, responses: 0, completeTransportResponses: 0, noResponse: 0 });
const countsByPurpose = (): Record<Purpose, Counts> => Object.fromEntries(PURPOSES.map(purpose => [purpose, emptyCounts()])) as Record<Purpose, Counts>;
function add(counts: Counts, receipt: Receipt): void {
  counts.receipts++;
  if (receipt.status === null) counts.noResponse++;
  else {
    counts.responses++;
    if (receipt.error === null && receipt.bodyPath !== null && receipt.bodySha256 !== null) counts.completeTransportResponses++;
  }
}
function expectedIdentity(actor: Actor): { userId: string; tenantId: string; role: string } {
  return { userId: actor.userId, tenantId: actor.tenantId, role: actor.role };
}
function identityMatches(receipt: Receipt, actor: Actor, config: RunConfig): boolean {
  if (receipt.status !== 200 || receipt.error !== null || receipt.bodyPath === null || receipt.bodySha256 === null) return false;
  const target = config.targets.find(value => value.id === receipt.request.target);
  if (!target || receipt.url !== new URL(actor.identityPath, target.origin).href || !endpoint(receipt, config)?.policy.withinDeclaredRequestPolicy) return false;
  try {
    const body = JSON.parse(receipt.body);
    return pointer(body, actor.identityFields.userId) === actor.userId && pointer(body, actor.identityFields.tenantId) === actor.tenantId && pointer(body, actor.identityFields.role) === actor.role;
  } catch { return false; }
}
function requestUrl(receipt: Receipt, config: RunConfig): URL | null {
  const target = config.targets.find(value => value.id === receipt.request.target);
  if (!target || typeof receipt.request.path !== "string") return null;
  try { return new URL(receipt.request.path, target.origin); } catch { return null; }
}
function isIdentity(receipt: Receipt, actor: Actor | undefined, config: RunConfig, referenced: Set<string>): boolean {
  if (!actor || receipt.actor.identityReceiptId || (receipt.request.method ?? "GET").toUpperCase() !== "GET") return false;
  const url = requestUrl(receipt, config);
  const target = config.targets.find(value => value.id === receipt.request.target);
  if (!url || !target) return false;
  // Shape identifies failed identity checks too. A separate, actor-bound probe
  // against /whoami carries identityReceiptId and is not swallowed as identity.
  return url.href === new URL(actor.identityPath, target.origin).href && (referenced.has(receipt.id) || !receipt.actor.userId && !receipt.actor.tenantId && !receipt.actor.role);
}
function binding(receipt: Receipt, actor: Actor | undefined, receipts: Map<string, Receipt>, config: RunConfig): Binding {
  if (receipt.request.actor === "anonymous" && receipt.actor.id === "anonymous") return "anonymous";
  if (!actor || receipt.actor.id !== actor.id || receipt.request.actor !== actor.id || !receipt.actor.identityReceiptId) return "unverified";
  const identity = receipts.get(receipt.actor.identityReceiptId);
  const phaseMatches = identity && (identity.phase === receipt.phase || identity.phase === `${receipt.phase}:identity`);
  if (!identity || !phaseMatches || identity.runId !== receipt.runId || identity.role !== receipt.role || identity.request.target !== receipt.request.target || identity.request.actor !== actor.id ||
    identity.actor.id !== actor.id || identity.actor.generation !== receipt.actor.generation || identity.actor.identityReceiptId ||
    !/^[0-9a-f]{64}$/.test(receipt.actor.credentialTag ?? "") || identity.actor.credentialTag !== receipt.actor.credentialTag ||
    !isIdentity(identity, actor, config, new Set([identity.id])) || !identityMatches(identity, actor, config) ||
    receipt.actor.userId !== actor.userId || receipt.actor.tenantId !== actor.tenantId || receipt.actor.role !== actor.role) return "unverified";
  return "verified-receipt-chain";
}
function endpoint(receipt: Receipt, config: RunConfig): Omit<CoverageEndpoint, "counts" | "statuses" | "actors"> | null {
  const target = config.targets.find(value => value.id === receipt.request.target);
  const method = (receipt.request.method ?? "GET").toUpperCase();
  if (!target || !/^[A-Z]+$/.test(method)) return null;
  const requested = requestUrl(receipt, config);
  if (!requested) return null;
  let url = requested;
  if (receipt.url) {
    try { url = new URL(receipt.url); } catch { return null; }
  } else if (receipt.status !== null) return null;
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.hash) return null;
  const issues: string[] = [];
  const path = receipt.request.path;
  if (!path.startsWith("/") || path.startsWith("//") || /[\\\x00-\x1f\x7f#]/.test(path) || /%(?:2f|5c|00)/i.test(path)) issues.push("invalid-or-ambiguous-relative-path");
  if (url.origin !== target.origin || url.href !== requested.href) issues.push("recorded-origin-or-request-target-mismatch");
  if (!target.methods.includes(method)) issues.push("method-outside-declared-policy");
  if (!target.pathPrefixes.some(prefix => prefix === "/" || url.pathname === prefix.replace(/\/$/, "") || url.pathname.startsWith(prefix.replace(/\/$/, "") + "/"))) issues.push("path-outside-declared-policy");
  const originDigest = sha256(url.origin);
  const queryDigest = url.search ? sha256(url.search) : null;
  return { key: sha256(canonical({ target: target.id, originDigest, method, path: url.pathname, queryDigest })), target: target.id, method, path: url.pathname,
    originDigest, queryDigest, queryParameterNames: [...new Set(url.searchParams.keys())].sort(), policy: { withinDeclaredRequestPolicy: issues.length === 0, issues } };
}

/** Only observed host receipts are inventoried. This performs no target/DNS/model request. */
export function inspectCoverage(runId: string): CoverageInventory {
  const report = verifyRun(runId);
  const dir = runDirectory(runId);
  const manifestText = readProject(join(dir, "evidence-manifest.json"));
  if (sha256(manifestText) !== report.evidenceManifestDigest) throw new Error("Coverage manifest changed after verification");
  const manifest = JSON.parse(manifestText) as { schemaVersion: number; generation: number; configDigest: string; recordsDigest?: string; files: { path: string; sha256: string }[] };
  const configText = readProject(join(dir, "config.private.json"));
  const rawConfig = JSON.parse(configText);
  if (sha256(JSON.stringify(rawConfig)) !== manifest.configDigest) throw new Error("Coverage config differs from its verified manifest");
  const config = parseConfig(rawConfig);
  const strong = report.eventSealVerified === true && report.recordsSealVerified === true;
  const db = new Database(inside(join(dir, "run.sqlite")), { readonly: true });
  let receipts: Receipt[];
  try {
    db.exec("PRAGMA query_only=ON; BEGIN");
    if (strong && finishedRunRecordsDigest(db) !== manifest.recordsDigest) throw new Error("Coverage records changed after verification");
    const rows = db.query("SELECT id,role,phase,payload FROM receipts ORDER BY id").all() as { id: string; role: string; phase: string; payload: string }[];
    const metadata = new Map(manifest.files.filter(file => /^evidence\/http_[0-9a-f]{32}\/receipt\.json$/.test(file.path)).map(file => [file.path.split("/")[1], file]));
    if (rows.length !== Number(report.receipts) || rows.length !== metadata.size) throw new Error("Coverage HTTP records/files differ from the verified receipt set");
    receipts = rows.map(row => {
      const receipt = JSON.parse(row.payload) as Receipt;
      const file = metadata.get(row.id);
      if (!file || receipt.id !== row.id || receipt.runId !== runId || receipt.role !== row.role || receipt.phase !== row.phase || !["researcher", "validator"].includes(row.role) ||
        receipt.actor?.id !== receipt.request?.actor || !Number.isSafeInteger(receipt.actor?.generation) || receipt.actor.generation < 1 || receipt.actor.generation > manifest.generation ||
        receipt.status !== null && (!Number.isInteger(receipt.status) || receipt.status < 100 || receipt.status > 599)) throw new Error("Malformed or unrelated coverage HTTP record");
      const serialized = readProject(join(dir, file.path));
      if (sha256(serialized) !== file.sha256 || serialized.trim() !== JSON.stringify(receipt, null, 2)) throw new Error("Coverage receipt file changed after verification");
      return receipt;
    });
  } finally { try { db.exec("ROLLBACK"); } finally { db.close(); } }
  const byId = new Map(receipts.map(receipt => [receipt.id, receipt]));
  const referenced = new Set(receipts.flatMap(receipt => receipt.actor.identityReceiptId ? [receipt.actor.identityReceiptId] : []));
  const endpoints = new Map<string, CoverageEndpoint>();
  const counts = countsByPurpose();
  const identityObservations: CoverageInventory["identityObservations"] = [];
  let unresolvedEndpointReceipts = 0;
  for (const receipt of receipts) {
    const actor = config.actors.find(value => value.id === receipt.actor.id);
    const identity = isIdentity(receipt, actor, config, referenced);
    const actorBinding = binding(receipt, actor, byId, config);
    const statePhase = /^target_state_(?:before|after)_[0-9a-f]{32}(?::identity)?$/.test(receipt.phase);
    const resetPhase = /^lab_reset_(?:before|after)_[0-9a-f]{32}$/.test(receipt.phase);
    const sessionPhase = /^session_(?:login|refresh|logout|revocation|check_[a-z_]+)_[0-9a-f]{32}$/.test(receipt.phase);
    const purpose: Purpose = identity ? "identity" : sessionPhase ? "session" : actorBinding === "unverified" ? "unbound" : resetPhase ? "lab-reset" : statePhase ? "target-state" : receipt.role === "researcher" ? "research" : "validation";
    add(counts[purpose], receipt);
    if (identity) identityObservations.push({ receiptId: receipt.id, actorId: actor!.id, role: receipt.role, generation: receipt.actor.generation, status: receipt.status,
      observedIdentityMatchesDeclaration: identityMatches(receipt, actor!, config) });
    const route = endpoint(receipt, config);
    if (!route) { unresolvedEndpointReceipts++; continue; }
    let current = endpoints.get(route.key);
    if (!current) { current = { ...route, counts: countsByPurpose(), statuses: {}, actors: [] }; endpoints.set(route.key, current); }
    // Any out-of-policy observation makes this exact endpoint variant explicit.
    current.policy.withinDeclaredRequestPolicy &&= route.policy.withinDeclaredRequestPolicy;
    current.policy.issues = [...new Set([...current.policy.issues, ...route.policy.issues])].sort();
    add(current.counts[purpose], receipt);
    if (receipt.status !== null) current.statuses[String(receipt.status)] = (current.statuses[String(receipt.status)] ?? 0) + 1;
    const actorId = actor?.id ?? (receipt.actor.id === "anonymous" ? "anonymous" : "undeclared-actor");
    let observed = current.actors.find(value => value.actorId === actorId);
    if (!observed) { observed = { actorId, declared: actor ? expectedIdentity(actor) : null, observedIdentity: null, counts: countsByPurpose(), receiptIds: [] }; current.actors.push(observed); }
    add(observed.counts[purpose], receipt); observed.receiptIds.push(receipt.id);
    if (actor && (actorBinding === "verified-receipt-chain" || identity && identityMatches(receipt, actor, config))) observed.observedIdentity = expectedIdentity(actor);
  }
  const sorted = [...endpoints.values()].sort((a, b) => a.target.localeCompare(b.target) || a.path.localeCompare(b.path) || a.method.localeCompare(b.method) || a.key.localeCompare(b.key));
  for (const route of sorted) route.actors.sort((a, b) => a.actorId.localeCompare(b.actorId));
  const declaredActors = [...config.actors.map(actor => ({ actorId: actor.id, ...expectedIdentity(actor) })), { actorId: "anonymous", userId: null, tenantId: null, role: null }];
  const functional = sorted.filter(route => route.policy.withinDeclaredRequestPolicy && route.counts.research.responses + route.counts.validation.responses > 0);
  const matrix: MatrixRow[] = [], gaps: MatrixRow[] = [];
  let matrixRows = 0, gapRows = 0;
  for (const route of functional) for (const actor of declaredActors) {
    const observed = route.actors.find(value => value.actorId === actor.actorId);
    const researcherResponses = observed?.counts.research.responses ?? 0, validatorResponses = observed?.counts.validation.responses ?? 0;
    const row = { endpointKey: route.key, actorId: actor.actorId, declaredTenantId: actor.tenantId, declaredRole: actor.role, researcherResponses, validatorResponses,
      observedFunctionalResponse: researcherResponses + validatorResponses > 0 };
    matrixRows++; if (matrix.length < MAX_MATRIX_ROWS) matrix.push(row);
    if (!row.observedFunctionalResponse) { gapRows++; if (gaps.length < MAX_MATRIX_ROWS) gaps.push(row); }
  }
  const responded = receipts.filter(receipt => receipt.status !== null).length;
  return { schemaVersion: 1, kind: "observed-http-coverage-inventory", runId, status: report.status, profile: report.profile,
    evidenceManifestDigest: String(report.evidenceManifestDigest), assurance: { eventSealVerified: report.eventSealVerified === true, recordsSealVerified: report.recordsSealVerified === true,
      evidenceAssurance: report.evidenceAssurance, provisionalLegacyRecords: !strong },
    summary: { httpReceipts: receipts.length, httpReceiptsByRole: { researcher: receipts.filter(receipt => receipt.role === "researcher").length, validator: receipts.filter(receipt => receipt.role === "validator").length }, respondedReceipts: responded, noResponseReceipts: receipts.length - responded, unresolvedEndpointReceipts,
      observedEndpointVariants: sorted.filter(route => PURPOSES.some(purpose => route.counts[purpose].responses > 0)).length,
      functionalResponseEndpointVariants: functional.length, unobservedActorEndpointPairs: gapRows, counts },
    declaredActors, endpoints: sorted, identityObservations, matrix, gaps,
    payload: { matrixScope: "declared-actors-by-observed-functional-response-endpoint-variants", matrixRows, matrixRowsOmitted: matrixRows - matrix.length, gapRowsOmitted: gapRows - gaps.length },
    limitations: ["Only recorded host HTTP observations are inventoried; no exhaustive endpoint, role, tenant or workflow coverage is claimed.",
      "Identity and target-state checks do not count as functional research/validation probes. Missing responses are not proof that a request was dispatched or an endpoint exists.",
      "Actor binding requires a matching recorded identity response; declared accounts and model statements alone are not observed identity evidence.",
      "Policy checks here are static origin/path/method checks; DNS, network admission and checker semantics are not replayed.",
      "Paths are exact normalized URL paths with no inferred templates. Query values, bodies, headers and credential tags are omitted; query hashes preserve exact variants and are not secrecy guarantees against guessing.",
      "Actor-by-endpoint gaps cover only endpoint variants with an in-policy functional response; they are observations to investigate, not vulnerability or no-vulnerability conclusions.",
      ...(!strong ? ["Legacy records have weaker unanchored assurance; this inventory is provisional and does not upgrade them to a strong record seal."] : [])] };
}

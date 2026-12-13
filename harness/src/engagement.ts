import type { Database } from "bun:sqlite";
import { join } from "node:path";
import { attackPack, attackPackMatchesClass, routeAttackPacks, type AttackPackCapability, type RoutedAttackPack } from "./attack-packs";
import type { EngagementConfig } from "./engagement-contract";
import { routeEvidence, type EvidenceRouteResult, type EvidenceRoutingSources } from "./evidence-router";
import { canonical } from "./skill-review";
import { directory, inside, readProject, sha256, writeExclusive } from "./paths";
import type { RunStore } from "./store";
import type { Proposal, Receipt, RunConfig, RunStatus, Validation } from "./types";
import { verifyH1ReferenceToolEvidence } from "./h1-reference-evidence";
import { verifyH1ReviewedToolEvidence } from "./h1-reviewed-evidence";
import { verifyH1PrivateMethodToolEvidence } from "./h1-private-method-evidence";

export const ENGAGEMENT_STATE_KEY = "engagement_state_v1";

export type EngagementPhase = "authorized" | "reconnaissance" | "evidence-routing" | "testing" | "validation" | "coverage" | "reporting" | "closed";
export type EngagementUnitStatus = "observed" | "evidence-ready" | "testing" | "candidate" | "confirmed" | "ruled-out" | "inconclusive" | "unsupported" | "blocked";
export type EngagementFindingStatus = "candidate" | "confirmed" | "ruled-out" | "inconclusive";

export interface EngagementUnit {
  id: string;
  generation: number;
  attackPackId: string;
  target: string;
  method: string;
  path: string;
  queryParameterNames: string[];
  score: number;
  matchedSignals: string[];
  status: EngagementUnitStatus;
  observationReceiptIds: string[];
  routeId: string | null;
  candidateIds: string[];
  validationId: string | null;
  outcomeReason: string | null;
  missingCapabilities: AttackPackCapability[];
}

export interface EngagementRouteRecord {
  id: string;
  digest: string;
  bytes: number;
  observationReceiptId: string;
  unitIds: string[];
  attackPackIds: string[];
  knowledgeAttempted: boolean;
  knowledgeMatches: number;
  hackeroneAttempted: boolean;
  hackeroneMatches: number;
  selectedHackeroneReportId: string | null;
  selectedHackeroneSection: string | null;
  hackeroneReadStatus: string | null;
  hackeroneReason: string | null;
  artifact: string;
}

export interface EngagementFinding {
  id: string;
  fingerprint: string;
  unitId: string;
  attackPackId: string;
  vulnerabilityClass: string;
  target: string;
  path: string;
  actor: string;
  candidateIds: string[];
  status: EngagementFindingStatus;
  validationId: string | null;
  reason: string | null;
  reportable: boolean;
}

export interface EngagementState {
  schemaVersion: 1;
  engagementId: string;
  engagementRevision: string;
  configDigest: string;
  runId: string;
  generation: number;
  stateRevision: number;
  phase: EngagementPhase;
  startedAt: string;
  updatedAt: string;
  closedAt: string | null;
  units: EngagementUnit[];
  routes: EngagementRouteRecord[];
  findings: EngagementFinding[];
}

export interface EngagementReport {
  schemaVersion: 1;
  engagementId: string;
  revision: string;
  phase: EngagementPhase;
  stateRevision: number;
  attackPackIds: string[];
  units: EngagementUnit[];
  routes: EngagementRouteRecord[];
  findings: EngagementFinding[];
  summary: {
    units: number;
    terminalUnits: number;
    confirmed: number;
    ruledOut: number;
    inconclusive: number;
    unsupported: number;
    blocked: number;
    reportableFindings: number;
    knowledgeRoutes: number;
    hackeroneRoutes: number;
    verifiedRoutedHackeroneReads: number | null;
  };
  assurance: string;
  limitations: string[];
}

interface StoredEvent { seq: number; kind: string; data: string }

const TERMINAL_UNITS: Readonly<Partial<Record<EngagementUnitStatus, true>>> = Object.freeze({ confirmed: true, "ruled-out": true, inconclusive: true, unsupported: true, blocked: true });
const ENGAGEMENT_PHASES: Readonly<Partial<Record<EngagementPhase, true>>> = Object.freeze({ authorized: true, reconnaissance: true, "evidence-routing": true, testing: true, validation: true, coverage: true, reporting: true, closed: true });
const UNIT_STATUSES: Readonly<Partial<Record<EngagementUnitStatus, true>>> = Object.freeze({ observed: true, "evidence-ready": true, testing: true, candidate: true, confirmed: true, "ruled-out": true, inconclusive: true, unsupported: true, blocked: true });
const FINDING_STATUSES: Readonly<Partial<Record<EngagementFindingStatus, true>>> = Object.freeze({ candidate: true, confirmed: true, "ruled-out": true, inconclusive: true });

function configDigest(config: EngagementConfig): string { return sha256(canonical(config)); }

function routePath(routeId: string): string { return join("evidence", "engagement", `${routeId}.json`); }

function queryNames(url: URL): string[] { return [...new Set([...url.searchParams.keys()])].sort(); }

function unitId(generation: number, packId: string, target: string, method: string, path: string, parameters: readonly string[]): string {
  return `unit_${sha256(canonical({ generation, packId, target, method, path, parameters })).slice(0, 32)}`;
}

function findingFingerprint(unit: EngagementUnit, proposal: Proposal): string {
  const path = new URL(proposal.path, "https://scope.invalid").pathname;
  return sha256(canonical({ packId: unit.attackPackId, vulnerabilityClass: proposal.classification?.canonical ?? proposal.vulnClass,
    target: proposal.target, path, method: unit.method, queryParameterNames: unit.queryParameterNames, actor: proposal.actor }));
}

function capabilities(config: RunConfig): Set<AttackPackCapability> {
  const result = new Set<AttackPackCapability>();
  if (config.targets.some(target => target.methods.some(method => method === "GET" || method === "HEAD"))) result.add("read-only-http");
  if (config.actors.length >= 2) result.add("multi-actor");
  if (config.actors.length) result.add("stateful-session");
  if (config.browser) result.add("browser");
  return result;
}

function report(state: EngagementState, config: EngagementConfig): EngagementReport {
  const count = (status: EngagementUnitStatus): number => state.units.filter(unit => unit.status === status).length;
  return {
    schemaVersion: 1,
    engagementId: state.engagementId,
    revision: state.engagementRevision,
    phase: state.phase,
    stateRevision: state.stateRevision,
    attackPackIds: [...config.attackPackIds],
    units: structuredClone(state.units),
    routes: structuredClone(state.routes),
    findings: structuredClone(state.findings),
    summary: {
      units: state.units.length,
      terminalUnits: state.units.filter(unit => TERMINAL_UNITS[unit.status] === true).length,
      confirmed: count("confirmed"),
      ruledOut: count("ruled-out"),
      inconclusive: count("inconclusive"),
      unsupported: count("unsupported"),
      blocked: count("blocked"),
      reportableFindings: state.findings.filter(finding => finding.reportable).length,
      knowledgeRoutes: state.routes.filter(route => route.knowledgeAttempted).length,
      hackeroneRoutes: state.routes.filter(route => route.hackeroneAttempted).length,
      verifiedRoutedHackeroneReads: null,
    },
    assurance: "sealed-run-local engagement state, evidence-route artifacts, candidate lineage and independent validations",
    limitations: [
      "Unsupported and blocked units are explicit unresolved coverage, never true negatives.",
      "Reference routing supplies untrusted context and never grants target authority or proves a finding.",
      "Attack packs requiring unavailable mutation, concurrency, OOB, WebSocket or upload capabilities remain blocked.",
    ],
  };
}

export class EngagementController {
  private state: EngagementState;
  private readonly engagement: EngagementConfig;
  private readonly caps: Set<AttackPackCapability>;

  constructor(private readonly config: RunConfig, private readonly store: RunStore, private readonly sources: EvidenceRoutingSources) {
    if (!config.engagement) throw new Error("EngagementController requires an explicit engagement configuration");
    this.engagement = config.engagement;
    this.caps = capabilities(config);
    const encoded = store.get(ENGAGEMENT_STATE_KEY);
    if (!encoded) {
      const now = new Date().toISOString();
      this.state = { schemaVersion: 1, engagementId: this.engagement.id, engagementRevision: this.engagement.revision,
        configDigest: configDigest(this.engagement), runId: store.id, generation: store.generation, stateRevision: 0,
        phase: "authorized", startedAt: now, updatedAt: now, closedAt: null, units: [], routes: [], findings: [] };
      this.persist("engagement_started", { attackPackIds: this.engagement.attackPackIds, evidenceMode: this.engagement.evidence.mode });
    } else {
      this.state = JSON.parse(encoded) as EngagementState;
      this.assertState(false);
      if (this.state.generation >= store.generation) throw new Error("Engagement resume generation did not advance");
      for (const unit of this.state.units) if (TERMINAL_UNITS[unit.status] !== true) {
        unit.status = "blocked"; unit.outcomeReason = "Previous-generation unit requires a fresh target observation";
      }
      this.state.generation = store.generation; this.state.phase = "authorized"; this.state.closedAt = null;
      this.persist("engagement_resumed", { previousUnitsPreserved: this.state.units.length, freshObservationRequired: true });
    }
  }

  private assertState(requireClosed: boolean): void {
    const value = this.state;
    if (value.schemaVersion !== 1 || value.runId !== this.store.id || value.engagementId !== this.engagement.id || value.engagementRevision !== this.engagement.revision || value.configDigest !== configDigest(this.engagement) || !Number.isSafeInteger(value.generation) || value.generation < 1 || value.generation > this.store.generation || !Number.isSafeInteger(value.stateRevision) || value.stateRevision < 0 || ENGAGEMENT_PHASES[value.phase] !== true || !Array.isArray(value.units) || value.units.length > this.engagement.maxUnits || !Array.isArray(value.routes) || value.routes.length > this.engagement.maxUnits || !Array.isArray(value.findings) || value.findings.length > this.engagement.maxUnits) throw new Error("Invalid or changed engagement state");
    if (requireClosed && value.phase !== "closed") throw new Error("Sealed run engagement is not closed");
    for (const values of [value.units, value.routes, value.findings]) if (new Set(values.map(entry => entry.id)).size !== values.length) throw new Error("Duplicate engagement state identity");
    for (const unit of value.units) if (!/^unit_[a-f0-9]{32}$/.test(unit.id) || !Number.isSafeInteger(unit.generation) || unit.generation < 1 || unit.generation > this.store.generation || UNIT_STATUSES[unit.status] !== true || !Array.isArray(unit.observationReceiptIds) || !Array.isArray(unit.candidateIds) || !Array.isArray(unit.missingCapabilities)) throw new Error("Invalid engagement coverage unit");
    for (const route of value.routes) if (!/^route_[a-f0-9]{32}$/.test(route.id) || !/^[a-f0-9]{64}$/.test(route.digest) || !Number.isSafeInteger(route.bytes) || route.bytes < 1 || !Array.isArray(route.unitIds) || !Array.isArray(route.attackPackIds)) throw new Error("Invalid engagement route record");
    for (const finding of value.findings) if (!/^finding_[a-f0-9]{32}$/.test(finding.id) || !/^[a-f0-9]{64}$/.test(finding.fingerprint) || FINDING_STATUSES[finding.status] !== true || !Array.isArray(finding.candidateIds) || finding.reportable !== (finding.status === "confirmed")) throw new Error("Invalid engagement finding record");
  }

  private persist(kind: string, data: Record<string, unknown>): void {
    this.state.stateRevision++; this.state.updatedAt = new Date().toISOString();
    this.store.set(ENGAGEMENT_STATE_KEY, canonical(this.state));
    this.store.event(kind, { ...data, engagementId: this.engagement.id, generation: this.store.generation,
      stateRevision: this.state.stateRevision, stateDigest: sha256(canonical(this.state)) });
  }

  private transition(phase: EngagementPhase): void {
    const order: EngagementPhase[] = ["authorized", "reconnaissance", "evidence-routing", "testing", "validation", "coverage", "reporting", "closed"];
    if (order.indexOf(phase) < order.indexOf(this.state.phase)) throw new Error(`Engagement phase cannot move backward: ${this.state.phase} -> ${phase}`);
    this.state.phase = phase;
  }

  private isIdentity(receipt: Receipt): boolean {
    const path = new URL(receipt.url).pathname;
    return this.config.actors.some(actor => actor.id === receipt.actor.id && actor.identityPath === path);
  }

  observe(receipt: Receipt): Record<string, unknown> {
    if (receipt.runId !== this.store.id || receipt.role !== "researcher" || receipt.actor.generation !== this.store.generation) throw new Error("Engagement observation is stale or unrelated");
    if (receipt.error || receipt.status === null || !receipt.bodyPath || this.isIdentity(receipt)) return { schemaVersion: 1, status: this.isIdentity(receipt) ? "identity-observation" : "non-functional-observation", routed: false };
    const url = new URL(receipt.url), method = (receipt.request.method ?? "GET").toUpperCase();
    if (this.state.phase === "authorized") this.transition("reconnaissance");
    else if (!["reconnaissance", "evidence-routing", "testing"].includes(this.state.phase)) throw new Error(`Target observation is not allowed during engagement phase ${this.state.phase}`);
    const routed = routeAttackPacks(this.engagement.attackPackIds, { path: receipt.url, method, queryParameterNames: queryNames(url), technologyHints: this.engagement.technologyHints, capabilities: this.caps });
    const active: EngagementUnit[] = [];
    for (const blocked of routed.blocked) {
      const id = unitId(this.store.generation, blocked.packId, receipt.request.target, method, url.pathname, queryNames(url));
      let unit = this.state.units.find(value => value.id === id);
      if (!unit) {
        if (this.state.units.length >= this.engagement.maxUnits) throw new Error("Engagement coverage-unit bound exhausted");
        unit = { id, generation: this.store.generation, attackPackId: blocked.packId, target: receipt.request.target, method, path: url.pathname,
          queryParameterNames: queryNames(url), score: blocked.score, matchedSignals: blocked.matchedSignals, status: "blocked", observationReceiptIds: [receipt.id], routeId: null,
          candidateIds: [], validationId: null, outcomeReason: `Missing capabilities: ${blocked.missingCapabilities.join(", ")}`, missingCapabilities: blocked.missingCapabilities };
        this.state.units.push(unit);
      } else if (!unit.observationReceiptIds.includes(receipt.id)) unit.observationReceiptIds.push(receipt.id);
    }
    for (const match of routed.applicable) {
      const id = unitId(this.store.generation, match.pack.id, receipt.request.target, method, url.pathname, queryNames(url));
      let unit = this.state.units.find(value => value.id === id);
      if (!unit) {
        if (this.state.units.length >= this.engagement.maxUnits) throw new Error("Engagement coverage-unit bound exhausted");
        unit = { id, generation: this.store.generation, attackPackId: match.pack.id, target: receipt.request.target, method, path: url.pathname,
          queryParameterNames: queryNames(url), score: match.score, matchedSignals: match.matchedSignals, status: "observed", observationReceiptIds: [], routeId: null,
          candidateIds: [], validationId: null, outcomeReason: null, missingCapabilities: [] };
        this.state.units.push(unit);
      }
      if (!unit.observationReceiptIds.includes(receipt.id)) unit.observationReceiptIds.push(receipt.id);
      active.push(unit);
    }
    if (!active.length) {
      this.persist("engagement_observation_classified", { receiptId: receipt.id, applicableUnits: 0, blockedPacks: routed.blocked.map(value => value.packId) });
      return { schemaVersion: 1, status: routed.blocked.length ? "capability-blocked" : "no-applicable-attack-pack", routed: false,
        blocked: routed.blocked.map(value => ({ attackPackId: value.packId, missingCapabilities: value.missingCapabilities })) };
    }
    const existingRoute = active.map(unit => unit.routeId).find((id): id is string => id !== null);
    if (existingRoute) {
      this.transition("testing"); this.persist("engagement_observation_reused", { receiptId: receipt.id, unitIds: active.map(unit => unit.id), routeId: existingRoute });
      const route = this.state.routes.find(value => value.id === existingRoute)!;
      return { schemaVersion: 1, status: "already-routed", routed: true, unitIds: active.map(unit => unit.id), route: { id: route.id, digest: route.digest, bytes: route.bytes } };
    }
    if (this.config.profile === "baseline") {
      for (const unit of active) unit.status = "testing";
      this.transition("testing"); this.persist("engagement_baseline_units_ready", { receiptId: receipt.id, unitIds: active.map(unit => unit.id) });
      return { schemaVersion: 1, status: "baseline-no-retrieval", routed: false, unitIds: active.map(unit => unit.id), attackPackIds: active.map(unit => unit.attackPackId) };
    }
    if (this.state.phase === "reconnaissance") this.transition("evidence-routing");
    const matches: RoutedAttackPack[] = active.map(unit => ({ pack: attackPack(unit.attackPackId), score: unit.score, matchedSignals: unit.matchedSignals }));
    const routedEvidence = routeEvidence(this.engagement, receipt, matches, this.sources, this.config.profile, !this.config.hackerone?.exclusive, Boolean(this.config.hackerone));
    const artifact = routePath(routedEvidence.id), serialized = JSON.stringify(routedEvidence, null, 2);
    directory(inside(join(this.store.dir, "evidence", "engagement")));
    writeExclusive(join(this.store.dir, artifact), serialized);
    const record: EngagementRouteRecord = { id: routedEvidence.id, digest: routedEvidence.digest, bytes: routedEvidence.bytes, observationReceiptId: receipt.id,
      unitIds: active.map(unit => unit.id), attackPackIds: routedEvidence.attackPackIds, knowledgeAttempted: routedEvidence.knowledge.attempted,
      knowledgeMatches: routedEvidence.knowledge.matchedExtractions, hackeroneAttempted: routedEvidence.hackerone.attempted,
      hackeroneMatches: routedEvidence.hackerone.matchedReports, selectedHackeroneReportId: routedEvidence.hackerone.selectedReportId,
      selectedHackeroneSection: routedEvidence.hackerone.selectedSection, hackeroneReadStatus: typeof routedEvidence.hackerone.read?.status === "string" ? String(routedEvidence.hackerone.read.status) : null,
      hackeroneReason: typeof routedEvidence.hackerone.read?.reason === "string" ? String(routedEvidence.hackerone.read.reason) : routedEvidence.hackerone.reason, artifact };
    this.state.routes.push(record);
    for (const unit of active) { unit.routeId = record.id; unit.status = "evidence-ready"; }
    this.transition("testing");
    this.persist("engagement_evidence_routed", { routeId: record.id, routeDigest: record.digest, routeBytes: record.bytes, artifact,
      observationReceiptId: receipt.id, unitIds: record.unitIds, knowledgeMatches: record.knowledgeMatches, hackeroneAttempted: record.hackeroneAttempted, hackeroneMatches: record.hackeroneMatches });
    return { schemaVersion: 1, status: "evidence-routed", routed: true, unitIds: active.map(unit => unit.id), evidence: routedEvidence };
  }

  assertCandidate(proposal: Proposal): string {
    if (!["testing", "validation"].includes(this.state.phase)) throw new Error(`Candidate is not allowed during engagement phase ${this.state.phase}`);
    const pathname = new URL(proposal.path, "https://scope.invalid").pathname;
    const unit = this.state.units.find(value => value.generation === this.store.generation && value.target === proposal.target && value.path === pathname && value.status !== "blocked" && value.observationReceiptIds.some(id => proposal.receiptIds.includes(id)) && attackPackMatchesClass(attackPack(value.attackPackId), proposal.vulnClass));
    if (!unit) throw new Error("Candidate is outside the engagement's observed attack-pack coverage");
    if (this.config.profile !== "baseline") {
      const route = unit.routeId ? this.state.routes.find(value => value.id === unit.routeId) : undefined;
      const missingKnowledge = !this.config.hackerone?.exclusive && !route?.knowledgeAttempted;
      const missingHackerOne = Boolean(this.config.hackerone) && !route?.hackeroneAttempted;
      if (!route || missingKnowledge || missingHackerOne) throw new Error("Candidate requires the mandatory evidence route for this observed unit");
    }
    return unit.id;
  }

  recordCandidate(unitId: string, candidateId: string, proposal: Proposal): string {
    if (!/^candidate_[a-f0-9]{32}$/.test(candidateId)) throw new Error("Invalid engagement candidate identity");
    const unit = this.state.units.find(value => value.id === unitId);
    if (!unit || unit.generation !== this.store.generation || TERMINAL_UNITS[unit.status] === true) throw new Error("Candidate unit is unavailable or terminal");
    if (!unit.candidateIds.includes(candidateId)) unit.candidateIds.push(candidateId);
    unit.status = "candidate";
    const fingerprint = findingFingerprint(unit, proposal), existing = this.state.findings.find(value => value.fingerprint === fingerprint);
    if (existing) {
      existing.candidateIds.push(candidateId);
      this.persist("engagement_candidate_deduplicated", { unitId, candidateId, findingId: existing.id, fingerprint });
      return existing.id;
    }
    const finding: EngagementFinding = { id: `finding_${fingerprint.slice(0, 32)}`, fingerprint, unitId, attackPackId: unit.attackPackId,
      vulnerabilityClass: proposal.classification?.canonical ?? proposal.vulnClass, target: proposal.target, path: unit.path, actor: proposal.actor,
      candidateIds: [candidateId], status: "candidate", validationId: null, reason: null, reportable: false };
    this.state.findings.push(finding); this.transition("validation");
    this.persist("engagement_candidate_recorded", { unitId, candidateId, findingId: finding.id, fingerprint });
    return finding.id;
  }

  recordValidation(proposal: Proposal, validation: Validation): void {
    if (!["validation", "coverage"].includes(this.state.phase)) throw new Error(`Validation is not allowed during engagement phase ${this.state.phase}`);
    const unit = this.state.units.find(value => value.generation === this.store.generation && value.target === proposal.target && value.path === new URL(proposal.path, "https://scope.invalid").pathname && value.candidateIds.length && value.observationReceiptIds.some(id => proposal.receiptIds.includes(id)) && attackPackMatchesClass(attackPack(value.attackPackId), proposal.vulnClass));
    if (!unit) throw new Error("Validation has no current engagement candidate unit");
    const finding = this.state.findings.find(value => value.unitId === unit.id && value.fingerprint === findingFingerprint(unit, proposal));
    if (!finding) throw new Error("Validation has no engagement finding lineage");
    unit.validationId = validation.id; unit.outcomeReason = validation.reason;
    finding.validationId = validation.id; finding.reason = validation.reason;
    if (validation.verdict === "confirmed") { unit.status = "confirmed"; finding.status = "confirmed"; finding.reportable = true; }
    else if (validation.verdict === "ruled_out") { unit.status = "ruled-out"; finding.status = "ruled-out"; }
    else { unit.status = "inconclusive"; finding.status = "inconclusive"; }
    this.transition("coverage");
    this.persist("engagement_validation_recorded", { unitId: unit.id, findingId: finding.id, validationId: validation.id, verdict: validation.verdict, reportable: finding.reportable });
  }

  markUnmatchedCandidate(proposal: Proposal): void {
    const finding = this.state.findings.find(value => {
      const unit = this.state.units.find(unit => unit.id === value.unitId);
      return unit !== undefined && value.fingerprint === findingFingerprint(unit, proposal);
    });
    if (!finding || finding.status !== "candidate") return;
    const unit = this.state.units.find(value => value.id === finding.unitId)!;
    unit.status = "inconclusive"; unit.outcomeReason = "No operator-authored checker recipe matched this candidate";
    finding.status = "inconclusive"; finding.reason = unit.outcomeReason;
    this.persist("engagement_candidate_unmatched", { unitId: unit.id, findingId: finding.id });
  }

  finishTurn(): void {
    if (!["reconnaissance", "testing", "validation", "coverage"].includes(this.state.phase)) throw new Error(`Research turn cannot finish during engagement phase ${this.state.phase}`);
    for (const unit of this.state.units) if (unit.generation === this.store.generation && TERMINAL_UNITS[unit.status] !== true && unit.status !== "candidate") {
      unit.status = "unsupported"; unit.outcomeReason = "Research turn ended without an evidence-supported candidate";
    }
    for (const finding of this.state.findings) if (finding.status === "candidate") {
      finding.status = "inconclusive"; finding.reason = "Candidate did not reach an independent terminal checker verdict";
      const unit = this.state.units.find(value => value.id === finding.unitId);
      if (unit) { unit.status = "inconclusive"; unit.outcomeReason = finding.reason; }
    }
    this.transition("reporting"); this.persist("engagement_turn_completed", { summary: report(this.state, this.engagement).summary });
  }

  close(runStatus: RunStatus): void {
    for (const unit of this.state.units) if (unit.generation === this.store.generation && TERMINAL_UNITS[unit.status] !== true) {
      unit.status = runStatus === "failed" ? "blocked" : "unsupported";
      unit.outcomeReason = runStatus === "failed" ? "Run failed before this unit reached a supported outcome" : "Unit ended without a terminal checker verdict";
    }
    this.transition("closed"); this.state.closedAt = new Date().toISOString();
    this.persist("engagement_closed", { runStatus, summary: report(this.state, this.engagement).summary });
  }

  snapshot(): EngagementReport { return report(this.state, this.engagement); }
}

export function createEngagementController(config: RunConfig, store: RunStore, sources: EvidenceRoutingSources): EngagementController | undefined {
  return config.engagement ? new EngagementController(config, store, sources) : undefined;
}

export function verifyEngagementState(config: RunConfig, db: Database, events: readonly StoredEvent[], runDir: string, recorded: ReadonlyMap<string, string>, runId: string, generation: number, mode: string): EngagementReport | null {
  const row = db.query("SELECT value FROM meta WHERE key=?").get(ENGAGEMENT_STATE_KEY) as { value: string } | null;
  const engagementEvents = events.filter(event => event.kind.startsWith("engagement_"));
  if (mode !== "research" || !config.engagement) {
    if (row || engagementEvents.length) throw new Error("Run mode or configuration unexpectedly contains engagement state");
    return null;
  }
  if (!row) throw new Error("Engagement-enabled run lacks engagement state");
  const state = JSON.parse(row.value) as EngagementState;
  if (state.schemaVersion !== 1 || state.runId !== runId || !/^run_[a-f0-9]{32}$/.test(state.runId) || state.engagementId !== config.engagement.id || state.engagementRevision !== config.engagement.revision || state.configDigest !== configDigest(config.engagement) || state.generation !== generation || state.phase !== "closed" || !Number.isSafeInteger(state.stateRevision) || state.stateRevision < 1 || !Array.isArray(state.units) || state.units.length > config.engagement.maxUnits || !Array.isArray(state.routes) || state.routes.length > config.engagement.maxUnits || !Array.isArray(state.findings) || state.findings.length > config.engagement.maxUnits) throw new Error("Invalid sealed engagement state");
  const closed = [...engagementEvents].reverse().find(event => event.kind === "engagement_closed" && JSON.parse(event.data).generation === generation);
  if (!closed || JSON.parse(closed.data).stateDigest !== sha256(canonical(state))) throw new Error("Engagement final state differs from its sealed close event");
  const candidates = new Set((db.query("SELECT id FROM proposals").all() as { id: string }[]).map(value => value.id));
  const validations = new Set((db.query("SELECT id FROM validations").all() as { id: string }[]).map(value => value.id));
  let verifiedRoutedHackeroneReads = 0;
  for (const route of state.routes) {
    if (!/^route_[a-f0-9]{32}$/.test(route.id) || !/^[a-f0-9]{64}$/.test(route.digest) || route.bytes < 1 || !route.unitIds.length || !route.attackPackIds.length) throw new Error("Malformed engagement evidence route");
    const path = routePath(route.id), serialized = readProject(join(runDir, path)), payload = JSON.parse(serialized) as EvidenceRouteResult;
    const { bytes: routedBytes, digest: routedDigest, ...routedContent } = payload;
    const routedCanonical = canonical(routedContent);
    if (sha256(routedCanonical) !== routedDigest || Buffer.byteLength(routedCanonical) !== routedBytes) throw new Error("Engagement evidence route content digest is invalid");
    if (!recorded.has(path) || recorded.get(path) !== sha256(Buffer.from(serialized)) || payload.id !== route.id || payload.digest !== route.digest || payload.bytes !== route.bytes || payload.observationReceiptId !== route.observationReceiptId || canonical(payload.attackPackIds) !== canonical(route.attackPackIds)) throw new Error("Engagement evidence route differs from its sealed artifact");
    const event = engagementEvents.find(value => value.kind === "engagement_evidence_routed" && JSON.parse(value.data).routeId === route.id);
    if (!event || JSON.parse(event.data).routeDigest !== route.digest) throw new Error("Engagement route lacks its sealed event linkage");
    const read = payload.hackerone.read;
    if (read?.status === "available") {
      if (!config.hackerone) throw new Error("Routed HackerOne evidence exceeds the configured source scope");
      const receipt: Record<string, unknown> = { tool: "read_hackerone_report", success: true,
        args: { reportId: payload.hackerone.selectedReportId, section: payload.hackerone.selectedSection, focus: read.focus ?? attackPack(route.attackPackIds[0]!).retrieval.focus, maxBytes: 2048 },
        result: read };
      const common = { dir: runDir, receipt, recorded };
      let verified = false;
      if (read.kind === "h1-private-method") {
        if (!config.hackerone.reviewedBundle) throw new Error("Routed private method lacks an approved bundle");
        verified = verifyH1PrivateMethodToolEvidence({ ...common, expectedBundleSha256: config.hackerone.reviewedBundle.sha256,
          profile: config.profile, bodyAccess: config.hackerone.bodyAccess, methodIds: config.hackerone.methodIds ?? [], reportIds: config.hackerone.reportIds });
      } else if (read.kind === "h1-reviewed-card") {
        if (!config.hackerone.reviewedBundle) throw new Error("Routed reviewed card lacks an approved bundle");
        verified = verifyH1ReviewedToolEvidence({ ...common, expectedBundleSha256: config.hackerone.reviewedBundle.sha256 });
      } else verified = verifyH1ReferenceToolEvidence(common);
      if (!verified) throw new Error("Routed HackerOne read lacks portable source proof");
      verifiedRoutedHackeroneReads++;
    }
  }
  for (const unit of state.units) {
    attackPack(unit.attackPackId);
    if (!/^unit_[a-f0-9]{32}$/.test(unit.id) || TERMINAL_UNITS[unit.status] !== true || unit.routeId && !state.routes.some(route => route.id === unit.routeId) || unit.candidateIds.some(id => !candidates.has(id)) || unit.validationId && !validations.has(unit.validationId)) throw new Error("Malformed or nonterminal engagement coverage unit");
  }
  for (const finding of state.findings) {
    if (!/^finding_[a-f0-9]{32}$/.test(finding.id) || !state.units.some(unit => unit.id === finding.unitId) || finding.candidateIds.some(id => !candidates.has(id)) || finding.validationId && !validations.has(finding.validationId) || finding.reportable !== (finding.status === "confirmed")) throw new Error("Malformed engagement finding lineage");
  }
  const result = report(state, config.engagement);
  result.summary.verifiedRoutedHackeroneReads = verifiedRoutedHackeroneReads;
  return result;
}

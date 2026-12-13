import { afterEach, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { attackPack, attackPacks, routeAttackPacks } from "../src/attack-packs";
import { parseConfig } from "../src/config";
import { EngagementController, type EngagementReport } from "../src/engagement";
import { directory, newId, sha256, writeExclusive } from "../src/paths";
import { verifyRun } from "../src/report";
import { RunStore } from "../src/store";
import type { Proposal, Receipt, RunConfig, Validation } from "../src/types";

const stores = new Set<RunStore>();

afterEach(() => {
  for (const store of stores) {
    try { store.close(); } catch { /* test may close explicitly */ }
    rmSync(store.dir, { recursive: true, force: true });
  }
  stores.clear();
});

function config(profile: "baseline" | "rag" | "skill-rag" = "rag"): RunConfig {
  return parseConfig({
    schemaVersion: 1,
    programId: "synthetic-engagement",
    profile,
    objective: "Exercise host-routed blackbox engagement contracts without network or model execution",
    targets: [{ id: "api", origin: "http://127.0.0.1:9", pathPrefixes: ["/objects", "/whoami"], methods: ["GET", "HEAD"], allowLocal: true }],
    actors: [
      { id: "owner", userId: "owned-owner", tenantId: "tenant-a", role: "member", tokenEnv: "HARNESS_ACTOR_OWNER", identityPath: "/whoami", identityFields: { userId: "/id", tenantId: "/tenant", role: "/role" } },
      { id: "other", userId: "owned-other", tenantId: "tenant-b", role: "member", tokenEnv: "HARNESS_ACTOR_OTHER", identityPath: "/whoami", identityFields: { userId: "/id", tenantId: "/tenant", role: "/role" } },
    ],
    cases: [], rate: { globalRps: 1, perHostRps: 1 }, maxRequests: 32, timeoutSeconds: 1,
    knowledgeDb: "deliverables/vuln_knowledge_base.db", skillIds: [],
    engagement: { schemaVersion: 1, id: "synthetic-blackbox", revision: "1", attackPackIds: ["bola", "business-logic"], technologyHints: ["rest", "json"], maxUnits: 8,
      evidence: { schemaVersion: 1, mode: "required-after-functional-observation", knowledgeLimit: 1, hackeroneLimit: 1, maxRouteBytes: 4096 } },
  });
}

function storeFor(value: RunConfig): RunStore {
  const store = new RunStore(value); stores.add(store); return store;
}

function receipt(store: RunStore, actor = "other", path = "/objects/123"): Receipt {
  const id = newId("http"), body = JSON.stringify({ owner_id: "owned-owner", private_marker: "synthetic-marker" });
  const bodyPath = `evidence/${id}/response.body.bin`; directory(join(store.dir, "evidence", id)); writeExclusive(join(store.dir, bodyPath), body);
  const row: Receipt = { id, runId: store.id, role: "researcher", phase: newId("discovery"), startedAt: new Date().toISOString(), finishedAt: new Date().toISOString(),
    request: { target: "api", actor, path, method: "GET" }, actor: { id: actor, userId: `owned-${actor}`, tenantId: actor === "owner" ? "tenant-a" : "tenant-b", role: "member", generation: store.generation, credentialTag: sha256(actor), identityReceiptId: newId("http") },
    url: `http://127.0.0.1:9${path}`, status: 200, responseHeaders: { "content-type": "application/json" }, bodyPath, bodySha256: sha256(body), body, error: null, representation: "node-http-body-not-packet-capture" };
  store.receipt(row, { Authorization: "Bearer synthetic-private-token" }); return row;
}

function sources() {
  return {
    searchKnowledge: (query: string) => ({ extractions: [{ extractionId: "ext-synthetic", sourceId: "source-synthetic", vulnClass: "BOLA", rootCause: "Object ownership is not checked", preconditions: "Two owned accounts", discoveryMethod: "Compare the same object across actors", verificationProof: "Independent actor-bound response", falsePositiveConditions: "Public object or shared tenant" }], query }),
  };
}

function proposal(row: Receipt): Proposal {
  return { vulnClass: "IDOR/BOLA", target: "api", path: "/objects/123", actor: row.actor.id, receiptIds: [row.id], description: "A different owned actor received the private object marker" };
}
interface RoutedObservation {
  status: string;
  routed?: boolean;
  evidence?: { knowledge?: { matchedExtractions?: number } };
}
function routedObservation(value: Record<string, unknown>): RoutedObservation {
  if (typeof value.status !== "string") throw new Error("Missing routed engagement status");
  const evidence = value.evidence;
  if (evidence !== undefined && (!evidence || typeof evidence !== "object" || Array.isArray(evidence))) throw new Error("Invalid routed engagement evidence");
  return value as unknown as RoutedObservation;
}
function engagementReport(value: unknown): EngagementReport {
  if (!value || typeof value !== "object" || Array.isArray(value) || !("summary" in value)) throw new Error("Missing verified engagement report");
  return value as EngagementReport;
}

test("attack-pack registry is versioned and capability routing blocks unsupported mutation packs", () => {
  expect(attackPacks().length).toBeGreaterThanOrEqual(18);
  expect(attackPack("bola").schemaVersion).toBe(1);
  expect(Object.isFrozen(attackPack("bola").signals.pathTokens)).toBe(true);
  expect(() => routeAttackPacks(["bola", "bola"], { path: "/objects/1", method: "GET", queryParameterNames: [], technologyHints: [], capabilities: new Set(["read-only-http", "multi-actor"]) })).toThrow("distinct");
  const routed = routeAttackPacks(["bola"], { path: "https://scope.invalid/objects/123", method: "GET", queryParameterNames: [], technologyHints: ["rest"], capabilities: new Set(["read-only-http", "multi-actor"]) });
  expect(routed.applicable.map(value => value.pack.id)).toContain("bola");
  const blocked = routeAttackPacks(["business-logic"], { path: "https://scope.invalid/checkout", method: "POST", queryParameterNames: [], technologyHints: [], capabilities: new Set(["read-only-http"]) });
  expect(blocked.blocked.find(value => value.packId === "business-logic")?.missingCapabilities ?? []).toContain("mutation-approval");
});

test("engagement configuration requires registered packs and mandatory evidence routing", () => {
  expect(config().engagement).toMatchObject({ id: "synthetic-blackbox", evidence: { mode: "required-after-functional-observation" } });
  const valid = config(), invalidMode = { ...valid, engagement: { ...valid.engagement!, evidence: { ...valid.engagement!.evidence, mode: "optional" } } };
  expect(() => parseConfig(invalidMode)).toThrow("mandatory");
  const invalidPack = { ...valid, engagement: { ...valid.engagement!, attackPackIds: ["unknown-pack"] } };
  expect(() => parseConfig(invalidPack)).toThrow("Unknown attack pack");
});

test("functional observations receive mandatory bounded evidence and unsupported units are not negatives", () => {
  const value = config(), store = storeFor(value), engagement = new EngagementController(value, store, sources());
  const routed = routedObservation(engagement.observe(receipt(store)));
  expect(routed).toMatchObject({ status: "evidence-routed", routed: true });
  expect(routed.evidence?.knowledge?.matchedExtractions).toBe(1);
  engagement.finishTurn(); engagement.close("completed");
  const snapshot = engagement.snapshot();
  expect(snapshot.summary).toMatchObject({ units: 1, unsupported: 1, blocked: 0, confirmed: 0, ruledOut: 0, reportableFindings: 0, knowledgeRoutes: 1 });
  store.finish("completed");
  const verified = verifyRun(store.id);
  expect(engagementReport(verified.engagement).summary).toMatchObject({ unsupported: 1, blocked: 0, verifiedRoutedHackeroneReads: 0 });
  expect(verified.status).toBe("completed");
});
test("baseline engagement records coverage without opening knowledge or HackerOne routing", () => {
  const value = config("baseline"), store = storeFor(value);
  const engagement = new EngagementController(value, store, { searchKnowledge: () => { throw new Error("baseline opened knowledge"); } });
  const row = receipt(store), routed = routedObservation(engagement.observe(row));
  expect(routed).toMatchObject({ status: "baseline-no-retrieval", routed: false });
  const candidate = proposal(row), unitId = engagement.assertCandidate(candidate), candidateId = store.proposal(candidate);
  engagement.recordCandidate(unitId, candidateId, candidate);
  expect(engagement.snapshot().summary).toMatchObject({ knowledgeRoutes: 0, hackeroneRoutes: 0 });
});

test("non-baseline candidates require a routed observed unit and duplicates retain one finding fingerprint", () => {
  const value = config(), store = storeFor(value), engagement = new EngagementController(value, store, sources()), row = receipt(store), candidate = proposal(row);
  expect(() => engagement.assertCandidate(candidate)).toThrow("phase authorized");
  engagement.observe(row);
  const unitId = engagement.assertCandidate(candidate), first = store.proposal(candidate), findingId = engagement.recordCandidate(unitId, first, candidate);
  const second = store.proposal(candidate); expect(engagement.recordCandidate(unitId, second, candidate)).toBe(findingId);
  expect(() => engagement.observe(receipt(store, "other", "/objects/456"))).toThrow("phase validation");
  const snapshot = engagement.snapshot();
  expect(snapshot.findings).toHaveLength(1); expect(snapshot.findings[0].candidateIds).toEqual([first, second]);
});

test.each([
  ["confirmed", "confirmed", true],
  ["ruled_out", "ruled-out", false],
  ["inconclusive", "inconclusive", false],
] as const)("independent %s validation maps to a reportable-safe finding lifecycle", (verdict, status, reportable) => {
  const value = config(), store = storeFor(value), engagement = new EngagementController(value, store, sources()), row = receipt(store), candidate = proposal(row);
  engagement.observe(row); const unitId = engagement.assertCandidate(candidate), id = store.proposal(candidate); engagement.recordCandidate(unitId, id, candidate);
  const validation: Validation = { id: newId("validation"), caseId: "synthetic", caseRevision: 1, leaseId: newId("validation"), discoveredBy: store.researcherId, validatedBy: store.validatorId,
    verdict, reason: "Synthetic independent decision for lifecycle behavior", receiptIds: [], checks: {}, timestamp: new Date().toISOString() };
  validation.leaseId = validation.id; engagement.recordValidation(candidate, validation);
  expect(engagement.snapshot().findings[0]).toMatchObject({ status, reportable, validationId: validation.id });
});

test("resume blocks old nonterminal units and requires a fresh generation observation", () => {
  const value = config(), first = storeFor(value), initial = new EngagementController(value, first, sources()); initial.observe(receipt(first));
  const id = first.id; first.close(); stores.delete(first);
  const resumed = new RunStore(value, id); stores.add(resumed); const next = new EngagementController(value, resumed, sources());
  expect(next.snapshot().units.filter(unit => unit.generation === 1).every(unit => unit.status === "blocked")).toBe(true);
  const routed = routedObservation(next.observe(receipt(resumed))); expect(routed.status).toBe("evidence-routed");
  expect(next.snapshot().units.some(unit => unit.generation === 2 && unit.status === "evidence-ready")).toBe(true);
});

test("resume refuses malformed persisted engagement state before any new observation", () => {
  const value = config(), first = storeFor(value), initial = new EngagementController(value, first, sources()); initial.observe(receipt(first));
  const encoded = JSON.parse(first.get("engagement_state_v1")!) as { units: Array<Record<string, unknown>> };
  encoded.units[0]!.status = "invented-terminal-state"; first.set("engagement_state_v1", JSON.stringify(encoded));
  const id = first.id; first.close(); stores.delete(first);
  const resumed = new RunStore(value, id); stores.add(resumed);
  expect(() => new EngagementController(value, resumed, sources())).toThrow("Invalid engagement coverage unit");
});

test("mixed-alphanumeric resource IDs route to bola and read-only SQLi probes are capability-admitted", () => {
  const bolaRouted = routeAttackPacks(["bola", "bopla"], {
    path: "https://scope.invalid/books/v1/bookTitle42",
    method: "GET",
    queryParameterNames: [],
    technologyHints: ["rest", "json"],
    capabilities: new Set(["read-only-http", "multi-actor"]),
  });
  expect(bolaRouted.applicable[0]?.pack.id).toBe("bola");
  expect(bolaRouted.applicable[0]?.matchedSignals).toContain("path:object-identifier");
  const sqliRouted = routeAttackPacks(["sql-injection", "structured-injection"], {
    path: "https://scope.invalid/users/v1/lookup?q=admin",
    method: "GET",
    queryParameterNames: ["q"],
    technologyHints: ["sqlite"],
    capabilities: new Set(["read-only-http"]),
  });
  expect(sqliRouted.applicable.map(entry => entry.pack.id)).toContain("sql-injection");
});

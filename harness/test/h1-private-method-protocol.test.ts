import { afterEach, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { newId, sha256, writeExclusive } from "../src/paths";
import { RunStore } from "../src/store";
import { verifyRun } from "../src/report";
import type { Profile, RunConfig } from "../src/types";
import { H1Store } from "../src/h1-store";
import { normalizeH1Report } from "../src/h1-format";
import { ReviewedH1Reader } from "../src/h1-reviewed-reader";
import { PrivateH1MethodReader } from "../src/h1-private-method";
import { createReviewedFixture } from "./helpers/h1-reviewed-fixture";

// Sealed synthetic host receipts only. No model, HTTP or shared knowledge database access.
const stores: RunStore[] = [], roots = new Set<string>(), fixtures: ReturnType<typeof createReviewedFixture>[] = [];
afterEach(() => { for (const store of stores.splice(0)) store.close(); for (const root of roots) rmSync(root, { recursive: true, force: true }); roots.clear(); for (const f of fixtures.splice(0)) f.cleanup(); });
const methodId = "mth_" + "a".repeat(16);
function setup(options: { profile?: Profile; bodyAccess?: "metadata-only" | "private-reference"; reportIds?: string[] | "all-local"; methodIds?: string[] | null; pin?: { manifestPath: string; sha256: string }; bundle?: boolean } = {}): RunStore {
  const config: RunConfig = { schemaVersion: 1, programId: newId("private_method_protocol"), profile: options.profile ?? "skill-rag", objective: "Synthetic private method evidence recording",
    targets: [{ id: "synthetic", origin: "http://127.0.0.1:9", pathPrefixes: ["/"], methods: ["GET"], allowLocal: true }], actors: [], cases: [], rate: { globalRps: 1, perHostRps: 1 }, maxRequests: 1, timeoutSeconds: 1,
    knowledgeDb: "deliverables/vuln_knowledge_base.db", skillIds: [], hackerone: { directory: ".state/harness/synthetic-unused-cache", reportIds: options.reportIds ?? ["111"], bodyAccess: options.bodyAccess ?? "private-reference", exclusive: true, maxSearchCalls: 2, maxReadCalls: 8, maxContextBytes: 32768,
      ...(options.methodIds === null ? {} : { methodIds: options.methodIds ?? [methodId] }), ...(options.bundle === false ? {} : { reviewedBundle: options.pin ?? { manifestPath: ".state/harness/synthetic-unused-bundle/manifest.json", sha256: "a".repeat(64) } }) } };
  const store = new RunStore(config); stores.push(store); roots.add(store.dir); return store;
}
function bind(store: RunStore, version = "3", schemaVersion = Number(version)): void {
  store.set("h1_reference_evidence_version", version); store.event("h1_reference_evidence_bound", { schemaVersion,
    source: schemaVersion === 3 ? "portable-original-card-and-private-method-bytes" : schemaVersion === 2 ? "portable-original-and-operator-approved-derived-bytes" : "portable-original-source-bytes", findingProof: false });
}
function receipt(store: RunStore, result: Record<string, unknown>, args: Record<string, unknown> = { reportId: "111", section: "private_method_" + methodId, maxBytes: 4096 }): void {
  const id = newId("tool"), tool = "read_hackerone_report", role = "researcher", toolCallId = newId("synthetic_method_call"), at = new Date().toISOString();
  const payload = { schemaVersion: 1, id, runId: store.id, generation: store.generation, tool, role, toolCallId, startedAt: at, finishedAt: at, success: true, error: null, args, result, representation: "host-observed-tool-execution" }, text = JSON.stringify(payload, null, 2);
  writeExclusive(join(store.dir, "evidence", id, "receipt.json"), text); writeExclusive(join(store.dir, "evidence", id, "receipt.sha256"), sha256(text) + "\n");
  store.event("tool_execution_receipted", { id, tool, role, toolCallId, success: true, error: null });
}

test("protocol3 exposes separate raw/card/method zero counts without interpreting control receipts", () => {
  const store = setup(); bind(store); receipt(store, { kind: "h1-private-method", status: "unavailable", reportId: "111" }); store.finish();
  const report = verifyRun(store.id) as Record<string, any>;
  expect(report.h1ReferenceEvidence).toEqual({ protocolVersion: 3, availableReadsVerified: 0, rawAvailableReadsVerified: 0, reviewedAvailableReadsVerified: 0, methodAvailableReadsVerified: 0,
    assurance: "verified-source-card-and-private-method-byte-links", sourceSemanticsVerified: false, currentUpstreamStateVerified: false, findingProof: false });
  expect(report.accepted).toHaveLength(0); expect(report.recordsSealVerified).toBe(true);
});

test("protocol3 requires a pinned bundle and a nonempty closed explicit method selection", () => {
  for (const options of [{ bundle: false }, { methodIds: null }, { methodIds: [] }, { methodIds: [methodId, methodId] }, { methodIds: ["mth_bad"] }]) {
    const store = setup(options); bind(store); store.finish(); expect(() => verifyRun(store.id)).toThrow("protocol metadata");
  }
});

test("private method bindings cannot be removed, downgraded, mixed, or introduced only on resume", () => {
  for (const version of [undefined, "1", "2", "4"]) {
    const store = setup(); bind(store); if (version === undefined) store.db.query("DELETE FROM meta WHERE key='h1_reference_evidence_version'").run(); else store.set("h1_reference_evidence_version", version); store.finish(); expect(() => verifyRun(store.id)).toThrow("protocol metadata");
  }
  const mixed = setup(); bind(mixed); mixed.event("h1_reference_evidence_bound", { schemaVersion: 2, source: "portable-original-and-operator-approved-derived-bytes", findingProof: false }); mixed.finish(); expect(() => verifyRun(mixed.id)).toThrow("protocol metadata");
  const late = setup(); receipt(late, { status: "unavailable" }); bind(late); late.finish(); expect(() => verifyRun(late.id)).toThrow("protocol metadata");
  const first = setup(); first.finish(); first.close(); stores.splice(stores.indexOf(first), 1); const resumed = new RunStore(first.config, first.id); stores.push(resumed); bind(resumed); resumed.finish(); expect(() => verifyRun(resumed.id)).toThrow("protocol metadata");
});

test("private method proof directories cannot appear beneath any lower protocol", () => {
  for (const version of [undefined, "1", "2"]) {
    const store = setup({ methodIds: null }); if (version !== undefined) bind(store, version); writeExclusive(join(store.dir, "evidence", "h1-methods", "a".repeat(64) + ".proof.json"), "{}"); store.finish(); expect(() => verifyRun(store.id)).toThrow("protocol metadata");
  }
});

test("private available methods cannot pass RAG, metadata-only, unselected-method or anchor-scope configurations", () => {
  for (const options of [{ profile: "rag" as const }, { bodyAccess: "metadata-only" as const }, { methodIds: ["mth_" + "b".repeat(16)] }, { reportIds: ["222"] }]) {
    const store = setup(options); bind(store); receipt(store, { kind: "h1-private-method", status: "available", reportId: "111", methodId, bundleSha256: "a".repeat(64) }); store.finish(); expect(() => verifyRun(store.id)).toThrow();
  }
  const lower = setup({ methodIds: null }); bind(lower, "2"); receipt(lower, { kind: "h1-private-method", status: "available", reportId: "111", methodId }); lower.finish(); expect(() => verifyRun(lower.id)).toThrow("bound protocol3");
});

test("protocol3 counts independently reconstructed raw, reviewed-card and private-method reads after originals are removed", () => {
  const f = createReviewedFixture(); fixtures.push(f); f.persist(); const methodId = f.method.methodId, pin = f.admit([methodId]), store = setup({ pin, methodIds: [methodId] }); bind(store);
  const reader = new PrivateH1MethodReader({ ...pin, methodIds: [methodId], bodyAccess: "private-reference" }), methodInput = { reportId: "111", methodId, maxBytes: 4096 }, methodSnapshot = reader.getProofSnapshot(methodInput), methodResult = methodSnapshot.result;
  writeExclusive(join(store.dir, "evidence", "h1-methods", sha256(JSON.stringify(methodResult)) + ".proof.json"), JSON.stringify(methodSnapshot)); receipt(store, methodResult, { reportId: "111", section: "private_method_" + methodId, maxBytes: 4096 });
  const cardReader = new ReviewedH1Reader({ ...pin, bodyAccess: "private-reference" }), cardInput = { reportId: "111", section: "reviewed_report_0" as const, maxBytes: 4096 }, cardSnapshot = cardReader.getProofSnapshot(cardInput), cardResult = cardSnapshot.result;
  expect(Object.hasOwn(cardSnapshot.bundle, "privateSkills")).toBe(false); writeExclusive(join(store.dir, "evidence", "h1-reviewed", sha256(JSON.stringify(cardResult)) + ".proof.json"), JSON.stringify(cardSnapshot)); receipt(store, cardResult, cardInput);
  const body = f.raws.get(f.sources[0].sourceId)!.toString("utf8"), checkedAt = "2026-10-26T00:00:00.000Z", archive = new H1Store({ directory: join(f.root, "cache"), bodyAccess: "private-reference" });
  archive.recordFetch({ reportId: "111", raw: body, normalized: normalizeH1Report("111", { body, fetch: { url: "https://hackerone.com/reports/111.json", checkedAt, statusCode: 200, transport: "synthetic-test", knownPublicId: false } }) });
  const rawArgs = { reportId: "111", section: "description_0", maxBytes: 2048 }, rawResult = archive.read(rawArgs) as Record<string, any>, rawBase = join(store.dir, "evidence", "h1-sources", "111." + rawResult.sourceSha256);
  writeExclusive(rawBase + ".json", body); writeExclusive(rawBase + ".provenance.json", JSON.stringify({ reportId: "111", sourceSha256: rawResult.sourceSha256, sourceBasis: rawResult.sourceBasis, mirror: null, gitBlobSha1: null, sourceField: null, publicConfirmed: true, knownPublicIndex: false, collectionTransport: "synthetic-test", archiveCheckedAt: checkedAt,
    rights: { license: "not-established", redistributionAllowed: false, sharedCorpusEligible: false, use: "private-public-reference-only" }, representation: "untrusted-reference-source-not-target-finding-proof" })); receipt(store, rawResult, rawArgs);
  f.cleanup(); store.finish(); const report = verifyRun(store.id) as Record<string, any>;
  expect(report.h1ReferenceEvidence).toEqual({ protocolVersion: 3, availableReadsVerified: 3, rawAvailableReadsVerified: 1, reviewedAvailableReadsVerified: 1, methodAvailableReadsVerified: 1,
    assurance: "verified-source-card-and-private-method-byte-links", sourceSemanticsVerified: false, currentUpstreamStateVerified: false, findingProof: false });
  expect(report.accepted).toHaveLength(0); expect(report.modelAttempts).toHaveLength(0); expect(report.receipts).toBe(0); expect(report.eventSealVerified).toBe(true); expect(report.recordsSealVerified).toBe(true);
});
